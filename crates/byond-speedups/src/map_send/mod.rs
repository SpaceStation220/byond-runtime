//! Seven patches that cut work out of map sending (`send_maps`) while BYOND's
//! own code still writes every message: five ported from dmfast 8.2.1 plus two
//! native fast paths for HUD syncing and empty `client.images` walks:
//!
//! - `seen_sweep`: the per-tick clear of the seen flag sweeps the node pool in
//!   memory order instead of walking the list in id order (`seenclear`);
//! - `unchanged_check`: the per-atom "did it change?" check answers an
//!   unchanged atom without building a temporary node first (`mapskip`);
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
//! three read the per-client tracked-atom containers: a red-black tree keyed by
//! atom id, with every node also on a list in id order.

mod hud_sync;
mod image_vis_skip;
mod message_pool_reuse;
mod seen_sweep;
mod turf_prefetch;
mod unchanged_check;
mod walk_starts;

use std::{
	io::Write,
	sync::atomic::{
		AtomicBool, AtomicI32, AtomicU64,
		Ordering::{Relaxed, SeqCst},
	},
};

/// Container: the first node in id order.
const CONTAINER_FIRST: usize = 0x04;
/// Node: the next node in id order, and its change flags (u16).
const NODE_NEXT: usize = 0x0C;
const NODE_FLAGS: usize = 0x4C;
/// The flag the scan sets on every atom it sees in a tick.
const SEEN: u16 = 0x10;
/// An obj or mob's serial plus change counter, which a node keeps a copy of.
const ATOM_SERIAL: usize = 0xA0;

/// # Safety
/// `address` is readable memory holding a `T`.
unsafe fn read<T: Copy>(address: usize) -> T {
	// SAFETY: as the caller promises.
	unsafe { (address as *const T).read_unaligned() }
}

/// # Safety
/// `address` is writable memory holding a `T`.
unsafe fn write<T: Copy>(address: usize, value: T) {
	// SAFETY: as the caller promises.
	unsafe { (address as *mut T).write_unaligned(value) }
}

/// The thread that ran the install, which is BYOND's game thread.
static GAME_THREAD: AtomicI32 = AtomicI32::new(0);

/// Check-mode counters for one patch. `worker_checks` counts the checks that
/// ran on a map worker thread rather than the game thread.
struct Checks {
	name: &'static str,
	checked: AtomicU64,
	mismatched: AtomicU64,
	worker_checks: AtomicU64,
	reported: AtomicBool,
}

impl Checks {
	const fn new(name: &'static str) -> Self {
		Self {
			name,
			checked: AtomicU64::new(0),
			mismatched: AtomicU64::new(0),
			worker_checks: AtomicU64::new(0),
			reported: AtomicBool::new(false),
		}
	}

	/// Counts one check. The first mismatch goes to stderr; a write error is
	/// not worth a panic here.
	fn record(&self, matched: bool, what: impl FnOnce() -> String) {
		self.checked.fetch_add(1, Relaxed);
		// SAFETY: gettid has no preconditions.
		if unsafe { libc::gettid() } != GAME_THREAD.load(Relaxed) {
			self.worker_checks.fetch_add(1, Relaxed);
		}
		if matched {
			return;
		}
		self.mismatched.fetch_add(1, Relaxed);
		if !self.reported.swap(true, SeqCst) {
			let _ = writeln!(
				std::io::stderr(),
				"byond-speedups: {} mismatch: {}",
				self.name,
				what()
			);
		}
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

/// Each patch installs or fails on its own; none depends on another.
pub fn install() -> Vec<Result<(), String>> {
	// SAFETY: gettid has no preconditions.
	GAME_THREAD.store(unsafe { libc::gettid() }, Relaxed);
	vec![
		seen_sweep::install(),
		unchanged_check::install(),
		walk_starts::install(),
		turf_prefetch::install(),
		message_pool_reuse::install(),
		hud_sync::install(),
		image_vis_skip::install(),
	]
}

pub fn on_reboot() {
	hud_sync::on_reboot();
	image_vis_skip::on_reboot();
}

pub fn summary() -> String {
	[
		seen_sweep::summary(),
		unchanged_check::summary(),
		walk_starts::summary(),
		turf_prefetch::summary(),
		message_pool_reuse::summary(),
		hud_sync::summary(),
		image_vis_skip::summary(),
	]
	.join(" ")
}
