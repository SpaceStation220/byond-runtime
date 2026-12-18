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

use crate::code::{
	self, Mode, detour, expect_mask, live, rel32_target, require_checked_build, resolve,
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use std::{
	cell::RefCell,
	cmp::Ordering,
	collections::BinaryHeap,
	ffi::c_void,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

const NODE_CAP: u32 = 1000;
const MAX_WINDOW: i32 = 257;
const MAX_LOC_HOPS: u32 = 32;

const STATE_UNSEEN: u8 = 0;
const STATE_OPEN: u8 = 1;
const STATE_CLOSED: u8 = 2;

const PASS_UNKNOWN: u8 = 0;
const PASS_OPEN: u8 = 1;
const PASS_BLOCKED: u8 = 2;

const TAG_TURF: u8 = 1;
const TAG_OBJ: u8 = 2;
const TAG_MOB: u8 = 3;

// Must match `EngineLoc` / `byond_tracy_speedups_begin` in byond-tracy.
const LOC_PATHFIND_STEP_DIR: u32 = 23;
const LOC_PATHFIND_SETUP: u32 = 24;
const LOC_PATHFIND_TILE_CHECK: u32 = 25;
const LOC_PATHFIND_PIXEL_SCAN: u32 = 26;
const LOC_PATHFIND_FALLBACK: u32 = 27;

type TracyBeginFn = unsafe extern "C" fn(u32) -> u64;
type TracyEndFn = unsafe extern "C" fn(u64);

struct TracyHooks {
	begin: TracyBeginFn,
	end: TracyEndFn,
}

static TRACY: OnceLock<Option<TracyHooks>> = OnceLock::new();

fn tracy() -> Option<&'static TracyHooks> {
	TRACY
		.get_or_init(|| {
			// SAFETY: `dlsym(RTLD_DEFAULT, ...)` on static NUL-terminated
			// names.
			unsafe {
				let begin = libc::dlsym(libc::RTLD_DEFAULT, c"byond_tracy_speedups_begin".as_ptr());
				let end = libc::dlsym(libc::RTLD_DEFAULT, c"byond_tracy_speedups_end".as_ptr());
				if begin.is_null() || end.is_null() {
					return None;
				}
				Some(TracyHooks {
					begin: std::mem::transmute::<*mut c_void, TracyBeginFn>(begin),
					end: std::mem::transmute::<*mut c_void, TracyEndFn>(end),
				})
			}
		})
		.as_ref()
}

struct TracyZone {
	token: u64,
	end: Option<TracyEndFn>,
}

impl TracyZone {
	#[inline]
	fn open(loc: u32) -> Self {
		let Some(hooks) = tracy() else {
			return Self {
				token: 0,
				end: None,
			};
		};
		// SAFETY: game-thread call into byond-tracy's exported C ABI.
		let token = unsafe { (hooks.begin)(loc) };
		Self {
			token,
			end: (token != 0).then_some(hooks.end),
		}
	}
}

impl Drop for TracyZone {
	#[inline]
	fn drop(&mut self) {
		if let Some(end) = self.end {
			// SAFETY: matches the token returned by
			// `byond_tracy_speedups_begin`.
			unsafe { end(self.token) };
		}
	}
}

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

static TARGETS: OnceLock<Targets> = OnceLock::new();
static ORIGINAL: AtomicUsize = AtomicUsize::new(0);

static FAST: AtomicU64 = AtomicU64::new(0);
static FALLBACK_PIXEL: AtomicU64 = AtomicU64::new(0);
static FALLBACK_OTHER: AtomicU64 = AtomicU64::new(0);
static CHECK_MATCHED: AtomicU64 = AtomicU64::new(0);
static CHECK_MISMATCHED: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct Cell {
	epoch: u32,
	g: u16,
	state: u8,
	pass: u8,
	parent_dir: u8,
}

impl Default for Cell {
	fn default() -> Self {
		Self {
			epoch: 0,
			g: u16::MAX,
			state: STATE_UNSEEN,
			pass: PASS_UNKNOWN,
			parent_dir: 0,
		}
	}
}

#[derive(Clone, Copy)]
struct HeapNode {
	f: f32,
	h: f32,
	g: u16,
	x: i16,
	y: i16,
}

impl PartialEq for HeapNode {
	fn eq(&self, other: &Self) -> bool {
		self.f.to_bits() == other.f.to_bits() && self.h.to_bits() == other.h.to_bits()
	}
}

impl Eq for HeapNode {}

impl PartialOrd for HeapNode {
	fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
		Some(self.cmp(other))
	}
}

impl Ord for HeapNode {
	fn cmp(&self, other: &Self) -> Ordering {
		// BinaryHeap is a max-heap; reverse so smallest f (then smallest h)
		// pops first.
		other
			.f
			.total_cmp(&self.f)
			.then_with(|| other.h.total_cmp(&self.h))
	}
}

struct Workspace {
	cells: Vec<Cell>,
	epoch: u32,
	heap: BinaryHeap<HeapNode>,
	path_buf: Vec<u8>,
}

impl Workspace {
	fn new() -> Self {
		Self {
			cells: Vec::new(),
			epoch: 0,
			heap: BinaryHeap::with_capacity(256),
			path_buf: Vec::with_capacity(64),
		}
	}

	fn prepare(&mut self, len: usize) -> u32 {
		if self.cells.len() < len {
			self.cells.resize(len, Cell::default());
		}
		self.epoch = self.epoch.wrapping_add(1);
		if self.epoch == 0 {
			for cell in &mut self.cells {
				cell.epoch = 0;
			}
			self.epoch = 1;
		}
		self.heap.clear();
		self.path_buf.clear();
		self.epoch
	}
}

thread_local! {
	static WORKSPACE: RefCell<Workspace> = RefCell::new(Workspace::new());
}

enum Bail {
	Pixel,
	Other,
}

fn read_u32_imm(address: usize) -> usize {
	let bytes = live(address, 4);
	u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize
}

/// `BYOND_SPEEDUPS_PATHFIND=on|check|off` (default `on`).
pub fn install() -> Result<(), String> {
	let mode = code::mode("BYOND_SPEEDUPS_PATHFIND")?;
	if mode == Mode::Off {
		return Ok(());
	}
	let (module, build) = code::byond_module()?;
	require_checked_build(build, "pathfind")?;
	let pf = resolve(&module, build, SPEEDUPS_CATALOG, "pathfind_step_dir")?;

	// Extract every helper and global directly from verified 516.1687 sites
	// inside `pathfind_step_dir` and its callees.
	expect_mask(
		pf + 0x008F,
		"A1 ?? ?? ?? ?? 83 EC 04",
		"pathfind appearance_manager",
	)?;
	expect_mask(
		pf + 0x055C,
		"E8 ?? ?? ?? ?? 8B 85 58",
		"pathfind box_scanner call",
	)?;
	expect_mask(
		pf + 0x0DA7,
		"E8 ?? ?? ?? ?? 83 C4 10",
		"pathfind shuffle_dirs call",
	)?;
	let appearance_manager = read_u32_imm(pf + 0x008F + 1) as *const *const u8;
	let box_scanner = rel32_target(pf + 0x055C);
	let shuffle_dirs_addr = rel32_target(pf + 0x0DA7);

	expect_mask(
		box_scanner + 0x0055,
		"E8 ?? ?? ?? ?? 83 C4 20",
		"box_scanner coords_from_turf",
	)?;
	expect_mask(
		box_scanner + 0x0364,
		"E8 ?? ?? ?? ?? 8B 4C 24",
		"box_scanner turf_at_coords",
	)?;
	expect_mask(
		box_scanner + 0x03CF,
		"E8 ?? ?? ?? ?? 83 C4 10",
		"box_scanner obj_can_enter",
	)?;
	expect_mask(
		box_scanner + 0x05B6,
		"E8 ?? ?? ?? ?? 83 C4 10",
		"box_scanner iter_init",
	)?;
	expect_mask(
		box_scanner + 0x05CF,
		"E8 ?? ?? ?? ?? 83 C4 10",
		"box_scanner iter_next",
	)?;
	expect_mask(
		box_scanner + 0x0611,
		"E8 ?? ?? ?? ?? 83 C4 10",
		"box_scanner atom_is_pixel",
	)?;
	expect_mask(
		box_scanner + 0x0782,
		"E8 ?? ?? ?? ?? 83 C4 10",
		"box_scanner mob_blocked",
	)?;

	let coords_from_turf_addr = rel32_target(box_scanner + 0x0055);
	let turf_at_coords = rel32_target(box_scanner + 0x0364);
	let obj_can_enter_addr = rel32_target(box_scanner + 0x03CF);
	let iter_init_addr = rel32_target(box_scanner + 0x05B6);
	let iter_next_addr = rel32_target(box_scanner + 0x05CF);
	let atom_is_pixel_addr = rel32_target(box_scanner + 0x0611);
	let mob_blocked_addr = rel32_target(box_scanner + 0x0782);

	expect_mask(
		turf_at_coords + 0x0007,
		"0F BF 1D ?? ?? ?? ??",
		"turf_at_coords maxx",
	)?;
	expect_mask(
		turf_at_coords + 0x0023,
		"0F BF 3D ?? ?? ?? ??",
		"turf_at_coords maxy",
	)?;
	expect_mask(
		turf_at_coords + 0x0048,
		"0F BF 2D ?? ?? ?? ??",
		"turf_at_coords maxz",
	)?;
	let world_maxx = read_u32_imm(turf_at_coords + 0x0007 + 3) as *const i16;
	let world_maxy = read_u32_imm(turf_at_coords + 0x0023 + 3) as *const i16;
	let world_maxz = read_u32_imm(turf_at_coords + 0x0048 + 3) as *const i16;

	expect_mask(
		atom_is_pixel_addr + 0x0022,
		"39 15 ?? ?? ?? ?? 0F 86",
		"atom_is_pixel mob_count",
	)?;
	expect_mask(
		atom_is_pixel_addr + 0x002E,
		"A1 ?? ?? ?? ?? 8B 0C 90",
		"atom_is_pixel mob_table",
	)?;
	expect_mask(
		atom_is_pixel_addr + 0x00E0,
		"39 15 ?? ?? ?? ?? 76 E8",
		"atom_is_pixel obj_count",
	)?;
	expect_mask(
		atom_is_pixel_addr + 0x00E8,
		"A1 ?? ?? ?? ?? 8B 0C 90",
		"atom_is_pixel obj_table",
	)?;
	let mob_count = read_u32_imm(atom_is_pixel_addr + 0x0022 + 2) as *const u32;
	let mob_table = read_u32_imm(atom_is_pixel_addr + 0x002E + 1) as *const *const *const Value;
	let obj_count = read_u32_imm(atom_is_pixel_addr + 0x00E0 + 2) as *const u32;
	let obj_table = read_u32_imm(atom_is_pixel_addr + 0x00E8 + 1) as *const *const *const Value;

	let owns_outer_zone = live(pf, 1)[0] == 0xE9;

	// SAFETY: each address was just resolved from a verified call site in
	// libbyond.so.
	let targets = unsafe {
		Targets {
			mode,
			owns_outer_zone,
			appearance_manager,
			shuffle_dirs: std::mem::transmute::<usize, ShuffleDirsFn>(shuffle_dirs_addr),
			coords_from_turf: std::mem::transmute::<usize, CoordsFromTurfFn>(coords_from_turf_addr),
			obj_can_enter: std::mem::transmute::<usize, ObjCanEnterFn>(obj_can_enter_addr),
			mob_blocked: std::mem::transmute::<usize, MobBlockedFn>(mob_blocked_addr),
			iter_init: std::mem::transmute::<usize, IterInitFn>(iter_init_addr),
			iter_next: std::mem::transmute::<usize, IterNextFn>(iter_next_addr),
			atom_is_pixel: std::mem::transmute::<usize, AtomIsPixelFn>(atom_is_pixel_addr),
			world_maxx,
			world_maxy,
			world_maxz,
			obj_count,
			obj_table,
			mob_count,
			mob_table,
		}
	};

	let _ = TARGETS.set(targets);
	code::pin_library()?;
	detour(
		pf,
		hook_pathfind as *const () as usize,
		&ORIGINAL,
		"pathfind_step_dir",
	)?;
	Ok(())
}

pub fn summary() -> String {
	let mode_str = match TARGETS.get().map(|t| t.mode) {
		Some(Mode::On) => "on",
		Some(Mode::Check) => "check",
		Some(Mode::Off) | None => "off",
	};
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

unsafe fn atom_loc(t: &Targets, tag: u8, id: u32) -> Option<Value> {
	// SAFETY: table/count pointers are BYOND's own globals.
	unsafe {
		let (count, table) = match tag {
			TAG_OBJ => (*t.obj_count, *t.obj_table),
			TAG_MOB => (*t.mob_count, *t.mob_table),
			_ => return None,
		};
		if id >= count || table.is_null() {
			return None;
		}
		let atom = *table.add(id as usize);
		if atom.is_null() {
			return None;
		}
		Some(*atom)
	}
}

unsafe fn resolve_trg_turf(t: &Targets, mut val: Value) -> Option<Value> {
	for _ in 0..MAX_LOC_HOPS {
		let tag = val.tag as u8;
		if tag == TAG_TURF {
			return Some(val);
		}
		if tag == TAG_OBJ || tag == TAG_MOB {
			// SAFETY: caller is on the game thread.
			val = unsafe { atom_loc(t, tag, val.data)? };
		} else {
			return None;
		}
	}
	None
}

#[inline]
fn dir_delta(dir: u8) -> (i32, i32) {
	let dx = if (dir & 4) != 0 {
		1
	} else if (dir & 8) != 0 {
		-1
	} else {
		0
	};
	let dy = if (dir & 1) != 0 {
		1
	} else if (dir & 2) != 0 {
		-1
	} else {
		0
	};
	(dx, dy)
}

#[inline]
fn cheb_to_box(x: i32, y: i32, min_x: i32, max_x: i32, min_y: i32, max_y: i32) -> i32 {
	let dx = if x < min_x {
		min_x - x
	} else if x > max_x {
		x - max_x
	} else {
		0
	};
	let dy = if y < min_y {
		min_y - y
	} else if y > max_y {
		y - max_y
	} else {
		0
	};
	dx.max(dy)
}

#[inline]
fn heuristic(x: i32, y: i32, tx: i32, ty: i32, cheb: i32) -> f32 {
	if cheb == 0 {
		-1.0e20
	} else {
		let dx = (x - tx) as f32;
		let dy = (y - ty) as f32;
		(dx * dx + dy * dy).sqrt()
	}
}

unsafe fn check_tile_passable(
	t: &Targets,
	turf_id: u32,
	ref_tag: u8,
	ref_id: u32,
	trg_tag: u8,
	trg_id: u32,
) -> Result<bool, Bail> {
	// SAFETY: BYOND single-turf helpers and contents iterator are plain cdecl
	// on the game thread.
	unsafe {
		let passable = {
			let _zone = TracyZone::open(LOC_PATHFIND_TILE_CHECK);
			match ref_tag {
				TAG_OBJ => (t.obj_can_enter)(TAG_TURF as u32, turf_id, ref_id, 1) != 0,
				TAG_MOB => (t.mob_blocked)(TAG_TURF as u32, turf_id, ref_id, 1) == 0,
				_ => return Err(Bail::Other),
			}
		};
		if !passable {
			return Ok(false);
		}
		let _scan_zone = TracyZone::open(LOC_PATHFIND_PIXEL_SCAN);
		let mut iter_buf = [0u8; 48];
		(t.iter_init)(iter_buf.as_mut_ptr(), TAG_TURF as u32, turf_id);
		let mut item = Value { tag: 0, data: 0 };
		while (t.iter_next)(iter_buf.as_mut_ptr(), &mut item, 0) != 0 {
			let item_tag = item.tag as u8;
			if (item_tag == ref_tag && item.data == ref_id)
				|| (item_tag == trg_tag && item.data == trg_id)
			{
				continue;
			}
			if (t.atom_is_pixel)(item_tag as u32, item.data, 0) {
				return Err(Bail::Pixel);
			}
		}
		Ok(true)
	}
}

struct SearchSpec {
	sx: i32,
	sy: i32,
	sz: i32,
	tx: i32,
	ty: i32,
	t_min_x: i32,
	t_max_x: i32,
	t_min_y: i32,
	t_max_y: i32,
	min_tiles: i16,
	maxx: i32,
	maxy: i32,
}

unsafe fn try_build_spec(
	t: &Targets,
	ref_val: Value,
	trg_val: Value,
	min_tiles: i16,
	speed: f32,
) -> Result<Option<SearchSpec>, Bail> {
	if speed != 0.0 {
		return Err(Bail::Other);
	}
	let ref_tag = ref_val.tag as u8;
	let trg_tag = trg_val.tag as u8;
	if ref_tag != TAG_OBJ && ref_tag != TAG_MOB {
		return Err(Bail::Other);
	}
	if trg_tag != TAG_TURF && trg_tag != TAG_OBJ && trg_tag != TAG_MOB {
		return Err(Bail::Other);
	}
	// SAFETY: game-thread calls into BYOND's globals and helpers.
	unsafe {
		if (t.atom_is_pixel)(ref_tag as u32, ref_val.data, 0) {
			return Err(Bail::Pixel);
		}
		if (trg_tag == TAG_OBJ || trg_tag == TAG_MOB)
			&& (t.atom_is_pixel)(trg_tag as u32, trg_val.data, 0)
		{
			return Err(Bail::Pixel);
		}
		let am = *t.appearance_manager;
		if am.is_null() {
			return Err(Bail::Other);
		}
		let icon_w = *(am.add(0x434) as *const u16) as i32;
		let icon_h = *(am.add(0x43A) as *const u16) as i32;
		let min_scale = *(am.add(0x43C) as *const u16) as i32;
		if icon_w <= 0 || icon_w != icon_h || icon_w != min_scale {
			return Err(Bail::Other);
		}
		let ref_loc = atom_loc(t, ref_tag, ref_val.data).ok_or(Bail::Other)?;
		if ref_loc.tag as u8 != TAG_TURF {
			return Err(Bail::Other);
		}
		let trg_turf = resolve_trg_turf(t, trg_val).ok_or(Bail::Other)?;

		let (mut sx, mut sy, mut sz) = (0u16, 0u16, 0u16);
		let (mut tx, mut ty, mut tz) = (0u16, 0u16, 0u16);
		if (t.coords_from_turf)(ref_loc.tag, ref_loc.data, &mut sx, &mut sy, &mut sz) == 0 {
			return Err(Bail::Other);
		}
		if (t.coords_from_turf)(trg_turf.tag, trg_turf.data, &mut tx, &mut ty, &mut tz) == 0 {
			return Err(Bail::Other);
		}
		let maxx = *t.world_maxx as i32;
		let maxy = *t.world_maxy as i32;
		let maxz = *t.world_maxz as i32;
		if maxx <= 0 || maxy <= 0 || maxz <= 0 {
			return Err(Bail::Other);
		}
		if sz != tz || (sz as i32) >= maxz {
			return Ok(None);
		}

		let (sx, sy, sz) = (sx as i32, sy as i32, sz as i32);
		let (tx, ty) = (tx as i32, ty as i32);
		let cheb0 = (tx - sx).abs().max((ty - sy).abs());
		let dist0_px = if cheb0 == 0 { -1 } else { (cheb0 - 1) * icon_w };
		let min_px = (min_tiles as i32) * icon_w;
		if min_px > dist0_px {
			return Ok(None);
		}

		let view_owner = *(am.add(0x0C) as *const *const u8);
		if view_owner.is_null() {
			return Err(Bail::Other);
		}
		let world_view_x = *(view_owner.add(0x60) as *const u16) as i32;
		if world_view_x == 0 {
			return Ok(None);
		}
		let max_tiles = (2 * world_view_x - 1) as i16 as i32;
		let inflate_tiles = if dist0_px > max_tiles * icon_w {
			let inf = (cheb0 - 1) - max_tiles;
			if inf * icon_w > u16::MAX as i32 {
				return Err(Bail::Other);
			}
			inf
		} else {
			0
		};
		Ok(Some(SearchSpec {
			sx,
			sy,
			sz,
			tx,
			ty,
			t_min_x: tx - inflate_tiles,
			t_max_x: tx + inflate_tiles,
			t_min_y: ty - inflate_tiles,
			t_max_y: ty + inflate_tiles,
			min_tiles,
			maxx,
			maxy,
		}))
	}
}

unsafe fn run_astar(
	t: &Targets,
	this_ptr: *mut c_void,
	ref_val: Value,
	trg_val: Value,
	spec: &SearchSpec,
	ws: &mut Workspace,
) -> Result<(), Bail> {
	let ref_tag = ref_val.tag as u8;
	let trg_tag = trg_val.tag as u8;

	// Clamp workspace window to the map, centered on start when the map is
	// wider than MAX_WINDOW.
	let win_w = spec.maxx.min(MAX_WINDOW);
	let win_h = spec.maxy.min(MAX_WINDOW);
	let win_x0 = if spec.maxx <= MAX_WINDOW {
		0
	} else {
		(spec.sx - MAX_WINDOW / 2).clamp(0, spec.maxx - win_w)
	};
	let win_y0 = if spec.maxy <= MAX_WINDOW {
		0
	} else {
		(spec.sy - MAX_WINDOW / 2).clamp(0, spec.maxy - win_h)
	};

	let mut best_dir: u8 = 0;
	if spec.sx < spec.t_min_x {
		best_dir |= 4;
	} else if spec.sx > spec.t_max_x {
		best_dir |= 8;
	}
	if spec.sy < spec.t_min_y {
		best_dir |= 1;
	} else if spec.sy > spec.t_max_y {
		best_dir |= 2;
	}
	// SAFETY: updates `this_ptr + 0x30` with 8 shuffled directions, matching
	// stock.
	let dirs = unsafe {
		(t.shuffle_dirs)(this_ptr, best_dir as u32);
		let mut d = [0u8; 8];
		std::ptr::copy_nonoverlapping((this_ptr as *const u8).add(0x30), d.as_mut_ptr(), 8);
		d
	};

	let epoch = ws.prepare((win_w * win_h) as usize);
	let idx = |x: i32, y: i32| -> usize { ((y - win_y0) * win_w + (x - win_x0)) as usize };

	let s_idx = idx(spec.sx, spec.sy);
	ws.cells[s_idx] = Cell {
		epoch,
		g: 0,
		state: STATE_OPEN,
		pass: PASS_OPEN,
		parent_dir: 0,
	};
	let start_cheb = cheb_to_box(
		spec.sx,
		spec.sy,
		spec.t_min_x,
		spec.t_max_x,
		spec.t_min_y,
		spec.t_max_y,
	);
	let start_h = heuristic(spec.sx, spec.sy, spec.tx, spec.ty, start_cheb);
	ws.heap.push(HeapNode {
		f: start_h,
		h: start_h,
		g: 0,
		x: spec.sx as i16,
		y: spec.sy as i16,
	});

	let mut closed_count = 0u32;
	let mut best_closed = (spec.sx, spec.sy, start_h);
	let mut goal_pos: Option<(i32, i32)> = None;
	let z_base = spec.sz * spec.maxy;

	while let Some(node) = ws.heap.pop() {
		let x = node.x as i32;
		let y = node.y as i32;
		let c_idx = idx(x, y);
		let cur = ws.cells[c_idx];
		if cur.state == STATE_CLOSED || node.g > cur.g {
			continue;
		}

		let cheb = cheb_to_box(x, y, spec.t_min_x, spec.t_max_x, spec.t_min_y, spec.t_max_y);
		if spec.min_tiles >= 0 && cheb <= spec.min_tiles as i32 {
			goal_pos = Some((x, y));
			break;
		}
		if closed_count >= NODE_CAP {
			break;
		}
		ws.cells[c_idx].state = STATE_CLOSED;
		closed_count += 1;
		if node.h < best_closed.2 {
			best_closed = (x, y, node.h);
		}

		let ng = node.g + 1;
		for &dir in &dirs {
			let (dx, dy) = dir_delta(dir);
			let nx = x + dx;
			let ny = y + dy;
			if nx < 0 || nx >= spec.maxx || ny < 0 || ny >= spec.maxy {
				continue;
			}
			if nx < win_x0 || nx >= win_x0 + win_w || ny < win_y0 || ny >= win_y0 + win_h {
				return Err(Bail::Other);
			}
			let n_idx = idx(nx, ny);
			let n_cell = &mut ws.cells[n_idx];
			if n_cell.epoch != epoch {
				*n_cell = Cell {
					epoch,
					g: u16::MAX,
					state: STATE_UNSEEN,
					pass: PASS_UNKNOWN,
					parent_dir: 0,
				};
			}
			if n_cell.state == STATE_CLOSED {
				continue;
			}
			if n_cell.pass == PASS_UNKNOWN {
				let turf_id = (nx + spec.maxx * (ny + z_base)) as u32;
				// SAFETY: game-thread passability check.
				let ok = unsafe {
					check_tile_passable(t, turf_id, ref_tag, ref_val.data, trg_tag, trg_val.data)?
				};
				n_cell.pass = if ok { PASS_OPEN } else { PASS_BLOCKED };
			}
			if n_cell.pass == PASS_BLOCKED {
				continue;
			}
			if ng < n_cell.g {
				n_cell.g = ng;
				n_cell.parent_dir = dir;
				n_cell.state = STATE_OPEN;
				let n_cheb = cheb_to_box(
					nx,
					ny,
					spec.t_min_x,
					spec.t_max_x,
					spec.t_min_y,
					spec.t_max_y,
				);
				let nh = heuristic(nx, ny, spec.tx, spec.ty, n_cheb);
				ws.heap.push(HeapNode {
					f: ng as f32 + nh,
					h: nh,
					g: ng,
					x: nx as i16,
					y: ny as i16,
				});
			}
		}
	}

	let (mut cx, mut cy) = goal_pos.unwrap_or((best_closed.0, best_closed.1));
	while cx != spec.sx || cy != spec.sy {
		let dir = ws.cells[idx(cx, cy)].parent_dir;
		if dir == 0 {
			ws.path_buf.clear();
			break;
		}
		ws.path_buf.push(dir);
		let (dx, dy) = dir_delta(dir);
		cx -= dx;
		cy -= dy;
	}
	ws.path_buf.reverse();
	Ok(())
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

fn verify_check_mode(
	spec: Option<&SearchSpec>,
	fast_path: &[u8],
	stock_dir: i32,
	stock_path: Option<&[u8]>,
) -> bool {
	let fast_nonempty = !fast_path.is_empty();
	let stock_nonempty = match stock_path {
		Some(sp) => !sp.is_empty(),
		None => stock_dir != 0,
	};
	if fast_nonempty != stock_nonempty {
		return false;
	}
	let (Some(spec), Some(sp)) = (spec, stock_path) else {
		return true;
	};
	if !fast_nonempty {
		return true;
	}
	let walk = |steps: &[u8]| -> (i32, i32) {
		let (mut x, mut y) = (spec.sx, spec.sy);
		for &d in steps {
			let (dx, dy) = dir_delta(d);
			x += dx;
			y += dy;
		}
		(x, y)
	};
	let (fx, fy) = walk(fast_path);
	let (sx, sy) = walk(sp);
	let f_cheb = cheb_to_box(
		fx,
		fy,
		spec.t_min_x,
		spec.t_max_x,
		spec.t_min_y,
		spec.t_max_y,
	);
	let s_cheb = cheb_to_box(
		sx,
		sy,
		spec.t_min_x,
		spec.t_max_x,
		spec.t_min_y,
		spec.t_max_y,
	);
	let s_reached = spec.min_tiles >= 0 && s_cheb <= spec.min_tiles as i32;
	let f_reached = spec.min_tiles >= 0 && f_cheb <= spec.min_tiles as i32;
	if s_reached {
		f_reached && fast_path.len() <= sp.len()
	} else {
		let fh = heuristic(fx, fy, spec.tx, spec.ty, f_cheb);
		let sh = heuristic(sx, sy, spec.tx, spec.ty, s_cheb);
		f_reached || fh <= sh + 1e-3
	}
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
	let _outer_zone = t
		.owns_outer_zone
		.then(|| TracyZone::open(LOC_PATHFIND_STEP_DIR));
	let spec = {
		let _setup = TracyZone::open(LOC_PATHFIND_SETUP);
		match unsafe { try_build_spec(t, ref_val, trg_val, min_i16, speed) } {
			Ok(s) => s,
			Err(Bail::Pixel) => {
				drop(_setup);
				drop(_outer_zone);
				FALLBACK_PIXEL.fetch_add(1, Relaxed);
				let _fb = TracyZone::open(LOC_PATHFIND_FALLBACK);
				return unsafe {
					call_stock(this_ptr, ref_val, trg_val, min_tiles, speed, out_dirs)
				};
			}
			Err(Bail::Other) => {
				drop(_setup);
				drop(_outer_zone);
				FALLBACK_OTHER.fetch_add(1, Relaxed);
				let _fb = TracyZone::open(LOC_PATHFIND_FALLBACK);
				return unsafe {
					call_stock(this_ptr, ref_val, trg_val, min_tiles, speed, out_dirs)
				};
			}
		}
	};

	WORKSPACE.with(|cell| {
		let mut ws = cell.borrow_mut();
		ws.path_buf.clear();
		if let Some(ref s) = spec {
			match unsafe { run_astar(t, this_ptr, ref_val, trg_val, s, &mut ws) } {
				Ok(()) => {}
				Err(Bail::Pixel) => {
					drop(_outer_zone);
					FALLBACK_PIXEL.fetch_add(1, Relaxed);
					let _fb = TracyZone::open(LOC_PATHFIND_FALLBACK);
					return unsafe {
						call_stock(this_ptr, ref_val, trg_val, min_tiles, speed, out_dirs)
					};
				}
				Err(Bail::Other) => {
					drop(_outer_zone);
					FALLBACK_OTHER.fetch_add(1, Relaxed);
					let _fb = TracyZone::open(LOC_PATHFIND_FALLBACK);
					return unsafe {
						call_stock(this_ptr, ref_val, trg_val, min_tiles, speed, out_dirs)
					};
				}
			}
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
				verify_check_mode(spec.as_ref(), &ws.path_buf, stock_dir, None)
			} else {
				let mut stock_vec = OutDirVec {
					data: std::ptr::null_mut(),
					len: 0,
					cap: 0,
				};
				let stock_dir = unsafe {
					call_stock(this_ptr, ref_val, trg_val, min_tiles, speed, &mut stock_vec)
				};
				let stock_slice = if stock_vec.len > 0 && !stock_vec.data.is_null() {
					// SAFETY: stock just populated `data[0..len]`.
					unsafe { std::slice::from_raw_parts(stock_vec.data, stock_vec.len as usize) }
				} else {
					&[]
				};
				let matched =
					verify_check_mode(spec.as_ref(), &ws.path_buf, stock_dir, Some(stock_slice));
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
	})
}
