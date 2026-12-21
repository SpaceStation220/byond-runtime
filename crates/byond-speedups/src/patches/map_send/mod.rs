//! Eight patches that cut work out of map sending (`send_maps`) while BYOND's
//! own code still writes every message: five ported from dmfast 8.2.1 plus
//! three native fast paths for HUD syncing, empty `client.images` walks, and
//! per-worker flat hash lookups over tracked atoms:
//!
//! - `seen_sweep`: the per-tick clear of the seen flag sweeps the node pool in
//!   memory order instead of walking the list in id order (`seenclear`);
//! - `unchanged_check`: the per-atom "did it change?" check answers an
//!   unchanged atom without building a temporary node first (`mapskip`);
//! - `track_index`: builds a per-worker thread-local flat hash table during
//!   `seen_sweep` so `unchanged_check` finds pre-existing nodes in one L1 probe
//!   instead of a red-black tree descent;
//! - `walk_starts`: each of the writer's ten walks over a client's list starts
//!   at the first node it can find, or is skipped (`treeskip`);
//! - `turf_prefetch`: the turf loop asks the CPU to load the turfs a few steps
//!   ahead (`turfpf`);
//! - `message_pool_reuse`: a map thread's 256-message pool takes a kept array
//!   instead of a fresh one each tick (`msgpool`);
//! - `hud_sync`: caches a dense per-client shadow of `client.screen` so
//!   `client_hud_list_sync` returns `0` without chasing scattered `HudNode`s on
//!   unchanged ticks and updates mutated nodes in place on dirty ticks;
//! - `image_vis_skip`: tracks images with non-empty `vis_contents` and skips
//!   the per-client `client.images` walk in `send_maps_client` when none exist
//!   (or checks only the active ids via the RB-tree when few do).
//!
//! Names and layouts follow byond-re's map sending notes. The first
//! four read the per-client tracked-atom containers: a red-black tree keyed by
//! atom id, with every node also on a list in id order.

mod hud_sync;
mod image_vis_skip;
mod message_pool_reuse;
mod seen_sweep;
mod track_index;
mod turf_prefetch;
mod unchanged_check;
mod walk_starts;

use crate::{
	byond::on_game_thread,
	check::MismatchLog,
	code::{InstallCtx, detour, expect_mask},
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use std::{
	mem,
	sync::atomic::{
		AtomicBool, AtomicU64, AtomicUsize,
		Ordering::{Acquire, Relaxed, Release},
	},
};

/// Container: the first node in id order.
const CONTAINER_FIRST: usize = 0x04;
/// Node: the next node in id order, and its change flags (u16).
const NODE_NEXT: usize = 0x0C;
const NODE_FLAGS: usize = 0x4C;
/// The flag the scan sets on every atom it sees in a tick.
const SEEN: u16 = 0x10;

/// `map_changes_consume` entry mask (`cmp byte ptr [abs], 0; push edi; push
/// esi; push ebx; jnz +0Ah`). Shared by `track_index` and `image_vis_skip`.
const MAP_CHANGES_ENTRY: &str = "80 3D ?? ?? ?? ?? 00 57 56 53 75 0A";

type MapChangesConsume = unsafe extern "C" fn();

static TICK_HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);
static ORIG_MAP_CHANGES: AtomicUsize = AtomicUsize::new(0);
/// Monotonic generation bumped at the start of every `send_maps` tick and on
/// `world.Reboot()`. Starts at 1 so 0 is always invalid.
static TICK_GEN: AtomicU64 = AtomicU64::new(1);

#[inline(always)]
fn tick_gen() -> u64 {
	TICK_GEN.load(Acquire)
}

unsafe extern "C" fn hook_map_changes_consume() {
	// SAFETY: trampoline stored before detour enabled.
	let original: MapChangesConsume = unsafe { mem::transmute(ORIG_MAP_CHANGES.load(Relaxed)) };
	unsafe { original() };
	TICK_GEN.fetch_add(1, Release);
	image_vis_skip::on_tick();
}

/// Installs the single shared `map_changes_consume` detour if not already in
/// place. Coexists with `byond-tracy` in both load orders: `byond-tracy`
/// patches the call site inside `send_maps`, not `map_changes_consume`'s entry.
fn ensure_tick_hook(ctx: &InstallCtx) -> Result<(), String> {
	if TICK_HOOK_INSTALLED.load(Relaxed) {
		return Ok(());
	}
	let map_changes = ctx.resolve(SPEEDUPS_CATALOG, "map_changes_consume")?;
	expect_mask(
		map_changes,
		MAP_CHANGES_ENTRY,
		"map_changes_consume's entry",
	)?;
	ctx.pin_library()?;
	detour(
		map_changes,
		hook_map_changes_consume as *const () as usize,
		&ORIG_MAP_CHANGES,
		"map_changes_consume",
	)?;
	TICK_HOOK_INSTALLED.store(true, Relaxed);
	Ok(())
}

/// Check-mode counters for one patch. `worker_checks` counts the checks that
/// ran on a map worker thread rather than the game thread.
struct Checks {
	name: &'static str,
	checked: AtomicU64,
	mismatched: AtomicU64,
	worker_checks: AtomicU64,
	log: MismatchLog,
}

impl Checks {
	const fn new(name: &'static str) -> Self {
		Self {
			name,
			checked: AtomicU64::new(0),
			mismatched: AtomicU64::new(0),
			worker_checks: AtomicU64::new(0),
			log: MismatchLog::new(name),
		}
	}

	/// Counts one check. The first mismatch goes to stderr.
	fn record(&self, matched: bool, what: impl FnOnce() -> String) {
		self.checked.fetch_add(1, Relaxed);
		if !on_game_thread() {
			self.worker_checks.fetch_add(1, Relaxed);
		}
		if matched {
			return;
		}
		self.mismatched.fetch_add(1, Relaxed);
		self.log.log_once(what);
	}

	fn summary(&self) -> String {
		format!(
			"{0}_checked={1} {0}_mismatched={2} {0}_worker_checks={3}",
			self.name,
			self.checked.load(Relaxed),
			self.mismatched.load(Relaxed),
			self.worker_checks.load(Relaxed),
		)
	}
}

/// Each patch installs or fails on its own; `track_index` installs before
/// `unchanged_check` so `unchanged_check` knows whether to route lookups
/// through it.
pub fn install(ctx: &InstallCtx) -> Vec<Result<(), String>> {
	vec![
		track_index::install(ctx),
		seen_sweep::install(ctx),
		unchanged_check::install(ctx),
		walk_starts::install(ctx),
		turf_prefetch::install(ctx),
		message_pool_reuse::install(ctx),
		hud_sync::install(ctx),
		image_vis_skip::install(ctx),
	]
}

pub fn on_reboot() {
	TICK_GEN.fetch_add(1, Release);
	hud_sync::on_reboot();
	image_vis_skip::on_reboot();
}

pub fn summary() -> String {
	[
		seen_sweep::summary(),
		unchanged_check::summary(),
		track_index::summary(),
		walk_starts::summary(),
		turf_prefetch::summary(),
		message_pool_reuse::summary(),
		hud_sync::summary(),
		image_vis_skip::summary(),
	]
	.join(" ")
}
