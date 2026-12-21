// SPDX-License-Identifier: MPL-2.0

//! Replaces BYOND's built-in pathfinder (`pathfind_step_dir`, backing
//! `step_to`, `get_step_to`, `get_steps_to`, and `walk_to`) with a flat
//! tile-grid A* for plain tile movers.
//!
//! Stock `pathfind_step_dir` allocates four red-black trees per call, tests
//! every candidate step linearly against all discovered obstacle boxes, and
//! backtracks by searching the closed tree. For non-pixel `obj`/`mob` movers
//! on a turf heading to a non-pixel `turf`/`obj`/`mob` at `speed == 0.0`,
//! this runs A* over a single reusable flat grid with a generation counter
//! (O(1) clear, zero per-call heap allocations), caching BYOND's single-turf
//! passability check once per unique tile. Anything else - pixel movers,
//! `pixloc` targets, non-zero speed, non-square `icon_size`, or encountering
//! a pixel-mover atom on a scanned turf - falls back to stock's trampoline.

mod astar;
mod byond_bridge;
mod install;
mod tracy;

use crate::{GameThreadCell, code::Mode};
pub use install::install;
use std::{
	ffi::c_void,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

#[repr(C)]
#[derive(Clone, Copy)]
struct Value {
	tag: u32,
	data: u32,
}

#[repr(C)]
struct OutDirVec {
	data: *mut u8,
	len: i32,
	cap: i32,
}

type PathfindFn = unsafe extern "C" fn(*mut c_void, Value, Value, i32, f32, *mut OutDirVec) -> i32;
type ShuffleDirsFn = unsafe extern "C" fn(*mut c_void, u32) -> i32;
type CoordsFromTurfFn = unsafe extern "C" fn(u32, u32, *mut u16, *mut u16, *mut u16) -> i32;
type ObjCanEnterFn = unsafe extern "C" fn(u32, u32, u32, u32) -> i32;
type MobBlockedFn = unsafe extern "C" fn(u32, u32, u32, u32) -> i32;
type IterInitFn = unsafe extern "C" fn(*mut u8, u32, u32) -> i32;
type IterNextFn = unsafe extern "C" fn(*mut u8, *mut Value, u32) -> i32;
type AtomIsPixelFn = unsafe extern "C" fn(u32, u32, u32) -> bool;

struct Targets {
	mode: Mode,
	/// True if another detour (such as `byond-tracy`) was already sitting on
	/// `pathfind_step_dir` when we installed, so we sit outside it and open
	/// `LOC_PATHFIND_STEP_DIR` ourselves on the fast path.
	owns_outer_zone: bool,
	appearance_manager: *const *const u8,
	shuffle_dirs: ShuffleDirsFn,
	coords_from_turf: CoordsFromTurfFn,
	obj_can_enter: ObjCanEnterFn,
	mob_blocked: MobBlockedFn,
	iter_init: IterInitFn,
	iter_next: IterNextFn,
	atom_is_pixel: AtomIsPixelFn,
	world_maxx: *const i16,
	world_maxy: *const i16,
	world_maxz: *const i16,
	obj_count: *const u32,
	obj_table: *const *const *const Value,
	mob_count: *const u32,
	mob_table: *const *const *const Value,
}

// SAFETY: only read after init on DreamDaemon's game thread.
unsafe impl Send for Targets {}
unsafe impl Sync for Targets {}

enum Bail {
	Pixel,
	Other,
}

static TARGETS: OnceLock<Targets> = OnceLock::new();
static ORIGINAL: AtomicUsize = AtomicUsize::new(0);

static FAST: AtomicU64 = AtomicU64::new(0);
static FALLBACK_PIXEL: AtomicU64 = AtomicU64::new(0);
static FALLBACK_OTHER: AtomicU64 = AtomicU64::new(0);
static CHECK_MATCHED: AtomicU64 = AtomicU64::new(0);
static CHECK_MISMATCHED: AtomicU64 = AtomicU64::new(0);

static WORKSPACE: GameThreadCell<astar::Workspace> = GameThreadCell::new(astar::Workspace::new());

pub fn summary() -> String {
	let mode_str = TARGETS.get().map_or("off", |t| t.mode.as_str());
	format!(
		"pathfind={mode_str} pathfind_fast={} pathfind_fallback_pixel={} \
		 pathfind_fallback_other={} pathfind_check_matched={} pathfind_check_mismatched={}",
		FAST.load(Relaxed),
		FALLBACK_PIXEL.load(Relaxed),
		FALLBACK_OTHER.load(Relaxed),
		CHECK_MATCHED.load(Relaxed),
		CHECK_MISMATCHED.load(Relaxed),
	)
}

unsafe fn call_stock(
	this_ptr: *mut c_void,
	ref_val: Value,
	trg_val: Value,
	min_tiles: i32,
	speed: f32,
	out_dirs: *mut OutDirVec,
) -> i32 {
	// SAFETY: ORIGINAL was stored before enabling the detour.
	unsafe {
		let orig: PathfindFn = std::mem::transmute(ORIGINAL.load(Relaxed));
		orig(this_ptr, ref_val, trg_val, min_tiles, speed, out_dirs)
	}
}

unsafe fn write_out_dirs(out_dirs: *mut OutDirVec, path: &[u8]) {
	// SAFETY: caller owns `out_dirs`, and BYOND frees `data` with C `free()`
	// when `cap != 0`.
	unsafe {
		let vec = &mut *out_dirs;
		vec.len = 0;
		if path.is_empty() {
			return;
		}
		let needed = path.len() as i32;
		if vec.cap < needed || vec.data.is_null() {
			let buf = libc::malloc(path.len()) as *mut u8;
			if buf.is_null() {
				return;
			}
			if vec.cap > 0 && !vec.data.is_null() {
				libc::free(vec.data as *mut c_void);
			}
			vec.data = buf;
			vec.cap = needed;
		}
		std::ptr::copy_nonoverlapping(path.as_ptr(), vec.data, path.len());
		vec.len = needed;
	}
}

fn record_bail(bail: Bail) {
	match bail {
		Bail::Pixel => FALLBACK_PIXEL.fetch_add(1, Relaxed),
		Bail::Other => FALLBACK_OTHER.fetch_add(1, Relaxed),
	};
}

unsafe extern "C" fn hook_pathfind(
	this_ptr: *mut c_void,
	ref_val: Value,
	trg_val: Value,
	min_tiles: i32,
	speed: f32,
	out_dirs: *mut OutDirVec,
) -> i32 {
	let Some(t) = TARGETS.get() else {
		// SAFETY: fallback to stock trampoline.
		return unsafe { call_stock(this_ptr, ref_val, trg_val, min_tiles, speed, out_dirs) };
	};
	// SAFETY: check negative cap sentinel before touching caller's buffer.
	if !out_dirs.is_null() && unsafe { (*out_dirs).cap < 0 } {
		FALLBACK_OTHER.fetch_add(1, Relaxed);
		return unsafe { call_stock(this_ptr, ref_val, trg_val, min_tiles, speed, out_dirs) };
	}

	let min_i16 = min_tiles as i16;
	let outer_zone = t
		.owns_outer_zone
		.then(|| tracy::TracyZone::open(tracy::LOC_PATHFIND_STEP_DIR));
	let spec = {
		let setup = tracy::TracyZone::open(tracy::LOC_PATHFIND_SETUP);
		match unsafe { byond_bridge::try_build_spec(t, ref_val, trg_val, min_i16, speed) } {
			Ok(s) => s,
			Err(bail) => {
				drop(setup);
				drop(outer_zone);
				record_bail(bail);
				let _fb = tracy::TracyZone::open(tracy::LOC_PATHFIND_FALLBACK);
				return unsafe {
					call_stock(this_ptr, ref_val, trg_val, min_tiles, speed, out_dirs)
				};
			}
		}
	};

	// SAFETY: `pathfind_step_dir` runs non-reentrantly on DreamDaemon's game
	// thread.
	let ws = unsafe { WORKSPACE.get_mut() };
	ws.path_buf.clear();
	if let Some(ref s) = spec
		&& let Err(bail) = unsafe { astar::run_astar(t, this_ptr, ref_val, trg_val, s, ws) }
	{
		drop(outer_zone);
		record_bail(bail);
		let _fb = tracy::TracyZone::open(tracy::LOC_PATHFIND_FALLBACK);
		return unsafe { call_stock(this_ptr, ref_val, trg_val, min_tiles, speed, out_dirs) };
	}

	FAST.fetch_add(1, Relaxed);

	if t.mode == Mode::Check {
		let ok = if out_dirs.is_null() {
			let stock_dir = unsafe {
				call_stock(
					this_ptr,
					ref_val,
					trg_val,
					min_tiles,
					speed,
					std::ptr::null_mut(),
				)
			};
			astar::verify_check_mode(spec.as_ref(), &ws.path_buf, stock_dir, None)
		} else {
			let mut stock_vec = OutDirVec {
				data: std::ptr::null_mut(),
				len: 0,
				cap: 0,
			};
			let stock_dir =
				unsafe { call_stock(this_ptr, ref_val, trg_val, min_tiles, speed, &mut stock_vec) };
			let stock_slice = if stock_vec.len > 0 && !stock_vec.data.is_null() {
				// SAFETY: stock just populated `data[0..len]`.
				unsafe { std::slice::from_raw_parts(stock_vec.data, stock_vec.len as usize) }
			} else {
				&[]
			};
			let matched =
				astar::verify_check_mode(spec.as_ref(), &ws.path_buf, stock_dir, Some(stock_slice));
			if stock_vec.cap != 0 && !stock_vec.data.is_null() {
				// SAFETY: stock allocated `data` with C `malloc`.
				unsafe { libc::free(stock_vec.data as *mut c_void) };
			}
			matched
		};
		if ok {
			CHECK_MATCHED.fetch_add(1, Relaxed);
		} else {
			let n = CHECK_MISMATCHED.fetch_add(1, Relaxed);
			if n < 10 {
				eprintln!(
					"byond-speedups pathfind mismatch #{}: fast_len={} min={}",
					n + 1,
					ws.path_buf.len(),
					min_i16
				);
			}
		}
	}

	if out_dirs.is_null() {
		ws.path_buf.first().copied().unwrap_or(0) as i32
	} else {
		// SAFETY: caller passed a valid `OutDirVec`.
		unsafe { write_out_dirs(out_dirs, &ws.path_buf) };
		0
	}
}
