// SPDX-License-Identifier: MPL-2.0

//! Per-turf and per-area cache of the four sight properties `turf_sight_props`
//! reads for `view()`, `oview()`, `viewers()`, `oviewers()`, `hearers()`,
//! `ohearers()`, and `dview()`.
//!
//! Stock `server_view_calc_read_props` calls `turf_sight_props` for every cell
//! in the view rectangle on every call, chasing the turf slot, its area, its
//! appearance, and every direct mob and obj with its appearance. This keeps an
//! 8-byte lazy-dirty entry per map cell and a 4-byte lazy-dirty entry per area,
//! so area opacity/luminosity changes stay O(1) and pure visual edits or
//! transparent/unlit movable steps never dirty a cell.
//!
//! Also fixes BYOND's stale-result bug for `hearers()` and `viewers()` when
//! called twice in a row from the same center, skips unseen cells in
//! `hearers_collect_turf`, and reuses `view_calc_compute`'s wall-corner
//! scratch buffer.

mod cache;
mod hearers_skip;
mod install;
mod invalidation;

use crate::{GameThreadCell, check::MismatchLog};
pub use install::install;
use std::sync::{
	OnceLock,
	atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
};

type TurfSightPropsFn =
	unsafe extern "C" fn(u32, u32, *mut u8, *mut u8, *mut u8, *mut u8) -> *mut u8;
type TurfIdIfTurfFn = unsafe extern "C" fn(u32, u32) -> u32;
type AppearanceDecRefFn = unsafe extern "C" fn(u32);
type TurfNotifyFn = unsafe extern "C" fn(u32, u32);

struct Globals {
	appearance_manager: usize,
	map_cell_count: usize,
	map_cell_to_turf_slot: usize,
	turf_slot_table: usize,
	area_table_ptr: usize,
	area_table_count: usize,
	atom_a_table_ptr: usize,
	atom_a_table_count: usize,
	atom_b_table_ptr: usize,
	atom_b_table_count: usize,
	image_tracking_cell_flags: usize,
	cell_image_tracking_buckets: usize,
	cell_hash_bucket_mask: usize,
	turf_sight_props: TurfSightPropsFn,
	turf_id_if_turf: TurfIdIfTurfFn,
	appearance_dec_ref: AppearanceDecRefFn,
	turf_notify_clients: TurfNotifyFn,
}

static CACHE: GameThreadCell<cache::CacheState> = GameThreadCell::new(cache::CacheState::new());
static GLOBALS: OnceLock<Globals> = OnceLock::new();
static MODE_CHECK: AtomicBool = AtomicBool::new(false);
static INSTALLED: AtomicBool = AtomicBool::new(false);
static MODE_LABEL: OnceLock<&'static str> = OnceLock::new();

static READ_PROPS_ORIG: AtomicUsize = AtomicUsize::new(0);
static SET_LOCS_APPEARANCE_ORIG: AtomicUsize = AtomicUsize::new(0);
static TURF_SET_AREA_ORIG: AtomicUsize = AtomicUsize::new(0);
static OBJ_LINK_ORIG: AtomicUsize = AtomicUsize::new(0);
static MOB_LINK_ORIG: AtomicUsize = AtomicUsize::new(0);
static OBJ_UNLINK_ORIG: AtomicUsize = AtomicUsize::new(0);
static MOB_UNLINK_ORIG: AtomicUsize = AtomicUsize::new(0);
static MAP_RESIZE_ORIG: AtomicUsize = AtomicUsize::new(0);

static HITS: AtomicU64 = AtomicU64::new(0);
static REFILLS: AtomicU64 = AtomicU64::new(0);
static INVALIDATIONS: AtomicU64 = AtomicU64::new(0);
static FILTERED: AtomicU64 = AtomicU64::new(0);
static RESETS: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static MISMATCHES: AtomicU64 = AtomicU64::new(0);
static UNSEEN_SKIPPED: AtomicU64 = AtomicU64::new(0);
static SCRATCH_REUSED: AtomicU64 = AtomicU64::new(0);
static MISMATCH_LOG: MismatchLog = MismatchLog::new("sight_cache");

/// Drops cached entries on a world reboot even if glibc hands back identical
/// pointers for the map tables.
pub fn on_reboot() {
	if INSTALLED.load(Relaxed) {
		// SAFETY: called from `byond_speedups_init` on the game thread.
		unsafe {
			CACHE.get_mut().force_reset = true;
		}
	}
}

pub fn summary() -> String {
	let label = MODE_LABEL.get().copied().unwrap_or("off");
	format!(
		"sight_cache_mode={label} sight_cache_hits={} sight_cache_refills={} \
		 sight_cache_invalidations={} sight_cache_filtered={} sight_cache_resets={} \
		 sight_cache_checked={} sight_cache_mismatches={} sight_cache_unseen_skipped={} \
		 sight_cache_scratch_reused={}",
		HITS.load(Relaxed),
		REFILLS.load(Relaxed),
		INVALIDATIONS.load(Relaxed),
		FILTERED.load(Relaxed),
		RESETS.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHES.load(Relaxed),
		UNSEEN_SKIPPED.load(Relaxed),
		SCRATCH_REUSED.load(Relaxed),
	)
}
