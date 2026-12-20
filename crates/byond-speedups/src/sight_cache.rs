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
//! called twice in a row from the same center: `view_fill_turf_grid` only
//! zeroes `result_flags` when `params_dirty` is set, so we zero `result_flags`
//! here whenever `params_dirty` is clear.

use crate::code::{
	JMP, Mode, byond_module, detour, expect_mask, mode, pin_library, point_call_at, rel32,
	rel32_target, require_checked_build, resolve, write_code,
};
use byond_catalog::linux::{
	CATALOG, CENSUS_CATALOG, JIT_CATALOG, RECORDER_CATALOG, SPEEDUPS_CATALOG,
};
use byond_scan::{Module, Recipe, resolve_recipe};
use retour::RawDetour;
use std::{
	arch::naked_asm,
	cell::{RefCell, UnsafeCell},
	io::Write,
	mem, ptr,
	sync::{
		OnceLock,
		atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

const NO_ID: u32 = 0xFFFF;

const CELL_OPAQUE: u8 = 1 << 0;
const CELL_SLOT_NULL: u8 = 1 << 1;
const CELL_DIRTY: u8 = 1 << 7;

const AREA_OPAQUE: u8 = 1 << 0;
const AREA_LIT: u8 = 1 << 1;
const AREA_DIRTY: u8 = 1 << 7;

// Offsets verified on 516.1687 Linux.
const CALC_CELLS_SHIFT: usize = 0x0A;
const CALC_CELLS_PTR: usize = 0x0C;
const CALC_CENTER_IX: usize = 0x22;
const CALC_CENTER_IY: usize = 0x24;
const CALC_SEE_INFRARED: usize = 0x2F;
const CALC_SEE_THRU: usize = 0x30;
const CALC_PARAMS_DIRTY: usize = 0x32;
const CALC_SEE_IN_DARK: usize = 0x36;
const CALC_TURF_SHIFT: usize = 0x3E;
const CALC_TURF_GRID: usize = 0x40;
const CALC_RESULT_W: usize = 0x44;
const CALC_RESULT_H_POW2: usize = 0x48;
const CALC_RESULT_FLAGS: usize = 0x4C;

const APP_MGR_TABLE: usize = 0x40;
const APP_MGR_CAP: usize = 0x44;
const APP_FLAGS: usize = 0x48;
const APP_INFRA: usize = 0x52;
const APP_LUM: usize = 0x53;

const SLOT_APP_ID: usize = 0x04;
const SLOT_AREA_ID: usize = 0x08;
const AREA_APP_ID: usize = 0x04;

const ATOM_LOC_TAG: usize = 0x00;
const ATOM_LOC_DATA: usize = 0x04;
const ATOM_NEXT: usize = 0x48;
const ATOM_APP_ID: usize = 0x64;

const NODE_CELL_ID: usize = 0x00;
const NODE_NEXT: usize = 0x04;
const NODE_OBJ_HEAD: usize = 0x08;
const NODE_MOB_HEAD: usize = 0x0C;

// Call-site offsets inside `turf_replace` and `area_delete` on 516.1687 Linux.
// Patching inside `turf_replace` avoids colliding with replay-recorder's entry
// detour and 36-byte recipe mask; patching post-Del calls inside `area_delete`
// keeps Rust frames off the stack while `Del()` runs.
const TURF_REPLACE_ID_CALL: usize = 0x118;
const AREA_DELETE_APP_DEC_CALL: usize = 0x130;
const AREA_DELETE_TURF_NOTIFY_CALL: usize = 0x22B;

// Wall-corner scratch buffer sites inside `view_calc_compute` on 516.1687
// Linux: stock runs `operator new[]` (+0xBDC), `memset` (+0xBEE), a second
// duplicate `memset` (+0xBF6), and `operator delete[]` (+0xF65) on every call.
const VIEW_CALC_SCRATCH_ALLOC: usize = 0xBDC;
const VIEW_CALC_DUP_MEMSET: usize = 0xBF6;
const VIEW_CALC_SCRATCH_FREE: usize = 0xF65;
// Replaces `push ebx; push 0; push esi; call memset` (9 bytes) while keeping
// the stack pointer identical for the `mov eax, [esp+0x80]` right after.
const SKIP_DUP_MEMSET: [u8; 9] = [0x83, 0xEC, 0x0C, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CellEntry {
	flags: u8,
	local_light: u8,
	/// Max of `0` and signed `i8` `infra_luminosity` over turf + direct
	/// mobs/objs.
	local_infra: u8,
	_pad: u8,
	area_id: u32,
}

impl CellEntry {
	const DIRTY: Self = Self {
		flags: CELL_DIRTY,
		local_light: 0,
		local_infra: 0,
		_pad: 0,
		area_id: u32::MAX,
	};
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AreaEntry {
	flags: u8,
	/// Raw byte from `area_app + 0x52`, matching `movzx` in `turf_sight_props`.
	area_infra: u8,
}

impl AreaEntry {
	const DIRTY: Self = Self {
		flags: AREA_DIRTY,
		area_infra: 0,
	};
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SightTuple {
	transparent: u8,
	light: u8,
	area_lit: u8,
	infra: u8,
}

struct CacheState {
	cells: Vec<CellEntry>,
	areas: Vec<AreaEntry>,
	cell_count: u32,
	cell_slots_ptr: usize,
	slot_table_ptr: usize,
	area_table_ptr: usize,
	force_reset: bool,
}

impl CacheState {
	const fn new() -> Self {
		Self {
			cells: Vec::new(),
			areas: Vec::new(),
			cell_count: 0,
			cell_slots_ptr: 0,
			slot_table_ptr: 0,
			area_table_ptr: 0,
			force_reset: true,
		}
	}

	fn reset_for(
		&mut self,
		cell_count: u32,
		cell_slots: usize,
		slot_table: usize,
		area_table: usize,
	) {
		self.cells.clear();
		self.cells.resize(cell_count as usize, CellEntry::DIRTY);
		self.areas.clear();
		self.cell_count = cell_count;
		self.cell_slots_ptr = cell_slots;
		self.slot_table_ptr = slot_table;
		self.area_table_ptr = area_table;
		self.force_reset = false;
		RESETS.fetch_add(1, Relaxed);
	}

	#[inline]
	fn mark_cell_dirty(&mut self, cell_id: u32) {
		if let Some(entry) = self.cells.get_mut(cell_id as usize) {
			entry.flags |= CELL_DIRTY;
			INVALIDATIONS.fetch_add(1, Relaxed);
		}
	}

	#[inline]
	fn mark_area_dirty(&mut self, area_id: u32) {
		if let Some(entry) = self.areas.get_mut(area_id as usize) {
			entry.flags |= AREA_DIRTY;
			INVALIDATIONS.fetch_add(1, Relaxed);
		}
	}
}

/// Game-thread-only container: every hook here runs strictly on the main game
/// thread (verified statically against `send_maps_client`).
struct GameThreadCell(UnsafeCell<CacheState>);

// SAFETY: only touched on DreamDaemon's game thread.
unsafe impl Sync for GameThreadCell {}

static CACHE: GameThreadCell = GameThreadCell(UnsafeCell::new(CacheState::new()));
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
static LOGGED_MISMATCH: AtomicBool = AtomicBool::new(false);

thread_local! {
	static WALL_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// # Safety
/// `addr` must be readable and hold a `T`.
#[inline]
unsafe fn read<T: Copy>(addr: usize) -> T {
	unsafe { (addr as *const T).read_unaligned() }
}

/// Drops cached entries on a world reboot even if glibc hands back identical
/// pointers for the map tables.
pub fn on_reboot() {
	if INSTALLED.load(Relaxed) {
		// SAFETY: called from `byond_speedups_init` on the game thread.
		unsafe {
			(*CACHE.0.get()).force_reset = true;
		}
	}
}

pub fn install() -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_SIGHT_CACHE")?;
	let label = match selected {
		Mode::Off => "off",
		Mode::On => "on",
		Mode::Check => "check",
	};
	let _ = MODE_LABEL.set(label);
	if selected == Mode::Off {
		return Ok(());
	}
	let (module, build) = byond_module()?;
	require_checked_build(build, "sight_cache")?;
	pin_library()?;

	let read_props = resolve(
		&module,
		build,
		SPEEDUPS_CATALOG,
		"server_view_calc_read_props",
	)?;
	let turf_sight_props_addr = resolve(&module, build, SPEEDUPS_CATALOG, "turf_sight_props")?;
	let set_locs_appearance = resolve(&module, build, SPEEDUPS_CATALOG, "set_locs_appearance")?;
	let turf_set_area = resolve(&module, build, SPEEDUPS_CATALOG, "turf_set_area")?;
	let turf_replace = resolve(&module, build, RECORDER_CATALOG, "turf_replace")?;
	let area_delete = resolve(&module, build, SPEEDUPS_CATALOG, "area_delete")?;
	let obj_link = resolve(&module, build, SPEEDUPS_CATALOG, "obj_link_to_loc")?;
	let mob_link = resolve(&module, build, SPEEDUPS_CATALOG, "mob_link_to_loc")?;
	let obj_unlink = resolve(&module, build, SPEEDUPS_CATALOG, "obj_unlink_from_loc")?;
	let mob_unlink = resolve(&module, build, SPEEDUPS_CATALOG, "mob_unlink_from_loc")?;
	let map_resize = resolve(&module, build, SPEEDUPS_CATALOG, "map_resize")?;
	let hearers_collect = resolve(&module, build, SPEEDUPS_CATALOG, "hearers_collect_turf")?;
	let view_calc_compute = resolve(&module, build, SPEEDUPS_CATALOG, "view_calc_compute")?;

	let turf_replace_id_site = turf_replace + TURF_REPLACE_ID_CALL;
	let area_delete_dec_site = area_delete + AREA_DELETE_APP_DEC_CALL;
	let area_delete_notify_site = area_delete + AREA_DELETE_TURF_NOTIFY_CALL;
	let scratch_alloc_site = view_calc_compute + VIEW_CALC_SCRATCH_ALLOC;
	let scratch_dup_memset_site = view_calc_compute + VIEW_CALC_DUP_MEMSET;
	let scratch_free_site = view_calc_compute + VIEW_CALC_SCRATCH_FREE;

	// Verify every target is stock before mutating any byte.
	expect_mask(
		read_props,
		"55 57 56 53 83 EC 2C",
		"server_view_calc_read_props",
	)?;
	expect_mask(
		set_locs_appearance,
		"55 57 56 53 89 C3 83 EC 1C",
		"set_locs_appearance",
	)?;
	expect_mask(turf_set_area, "56 53 83 EC 3C", "turf_set_area")?;
	expect_mask(
		turf_replace_id_site,
		"E8 ?? ?? ?? ?? 8B 15 ?? ?? ?? ?? 8D 3C 82",
		"turf_replace turf_id_if_turf call",
	)?;
	expect_mask(
		area_delete_dec_site,
		"E8 ?? ?? ?? ?? 8B 45 DC 83 C4 10",
		"area_delete appearance_dec_ref call",
	)?;
	expect_mask(
		area_delete_notify_site,
		"E8 ?? ?? ?? ?? 8B 15 ?? ?? ?? ?? 83 C3 01",
		"area_delete turf_notify_clients call",
	)?;
	expect_mask(
		obj_link,
		"55 57 89 D7 56 53 89 C3 83 EC 3C",
		"obj_link_to_loc",
	)?;
	expect_mask(
		mob_link,
		"55 57 89 D7 56 53 89 C3 83 EC 3C",
		"mob_link_to_loc",
	)?;
	expect_mask(obj_unlink, "3B 05 ?? ?? ?? ?? 0F 83", "obj_unlink_from_loc")?;
	expect_mask(mob_unlink, "3B 05 ?? ?? ?? ?? 0F 83", "mob_unlink_from_loc")?;
	expect_mask(
		map_resize,
		"55 89 E5 57 56 53 81 EC CC 00 00 00",
		"map_resize",
	)?;
	expect_mask(
		hearers_collect,
		"55 66 0F 6E C0 66 0F 6E CA 57",
		"hearers_collect_turf",
	)?;
	expect_mask(
		scratch_alloc_site,
		"E8 ?? ?? ?? ?? 89 44 24 1C 83 C4 0C 89 C6 53 6A 00 50 E8 ?? ?? ?? ?? 83 C4 0C 53 6A 00 \
		 56 E8 ?? ?? ?? ??",
		"view_calc_compute wall-corner alloc/memset",
	)?;
	expect_mask(
		scratch_free_site,
		"E8 ?? ?? ?? ?? 83 C4 10 E9 ?? ?? ?? ??",
		"view_calc_compute wall-corner free",
	)?;

	let turf_id_if_turf_addr = rel32_target(turf_replace_id_site);
	let appearance_dec_ref_addr = rel32_target(area_delete_dec_site);
	let turf_notify_addr = rel32_target(area_delete_notify_site);

	// `area_table_ptr` and `atom_{a,b}_table_ptr` are derived from
	// `obj_type_table`.
	let obj_type_table = resolve(&module, build, CATALOG, "obj_type_table")?;
	let resolve_from_ott = |name: &str| -> Result<usize, String> {
		resolve_with(&module, build, CATALOG, name, |dep| {
			(dep == "obj_type_table").then_some(obj_type_table)
		})
	};

	// SAFETY: addresses resolved and verified by `byond-catalog` +
	// `expect_mask`.
	let globals = Globals {
		appearance_manager: resolve(&module, build, RECORDER_CATALOG, "appearance_manager")?,
		map_cell_count: resolve(&module, build, JIT_CATALOG, "map_cell_count")?,
		map_cell_to_turf_slot: resolve(&module, build, RECORDER_CATALOG, "map_cell_to_turf_slot")?,
		turf_slot_table: resolve(&module, build, RECORDER_CATALOG, "turf_slot_table")?,
		area_table_ptr: resolve_from_ott("area_table_ptr")?,
		area_table_count: resolve(&module, build, SPEEDUPS_CATALOG, "area_table_count")?,
		atom_a_table_ptr: resolve_from_ott("atom_a_table_ptr")?,
		atom_a_table_count: resolve(&module, build, SPEEDUPS_CATALOG, "atom_a_table_count")?,
		atom_b_table_ptr: resolve_from_ott("atom_b_table_ptr")?,
		atom_b_table_count: resolve(&module, build, SPEEDUPS_CATALOG, "atom_b_table_count")?,
		image_tracking_cell_flags: resolve(
			&module,
			build,
			SPEEDUPS_CATALOG,
			"image_tracking_cell_flags",
		)?,
		cell_image_tracking_buckets: resolve(
			&module,
			build,
			CENSUS_CATALOG,
			"cell_image_tracking_buckets",
		)?,
		cell_hash_bucket_mask: resolve(&module, build, CENSUS_CATALOG, "cell_hash_bucket_mask")?,
		turf_sight_props: unsafe {
			std::mem::transmute::<usize, TurfSightPropsFn>(turf_sight_props_addr)
		},
		turf_id_if_turf: unsafe {
			std::mem::transmute::<usize, TurfIdIfTurfFn>(turf_id_if_turf_addr)
		},
		appearance_dec_ref: unsafe {
			std::mem::transmute::<usize, AppearanceDecRefFn>(appearance_dec_ref_addr)
		},
		turf_notify_clients: unsafe {
			std::mem::transmute::<usize, TurfNotifyFn>(turf_notify_addr)
		},
	};
	let _ = GLOBALS.set(globals);
	MODE_CHECK.store(selected == Mode::Check, Relaxed);

	// Install invalidation hooks first, then the reader.
	detour(
		set_locs_appearance,
		set_locs_appearance_trampoline as *const () as usize,
		&SET_LOCS_APPEARANCE_ORIG,
		"set_locs_appearance",
	)?;
	detour(
		turf_set_area,
		turf_set_area_trampoline as *const () as usize,
		&TURF_SET_AREA_ORIG,
		"turf_set_area",
	)?;
	point_call_at(
		turf_replace_id_site,
		turf_replace_id_hook as *const () as usize,
	)?;
	point_call_at(
		area_delete_dec_site,
		area_delete_dec_hook as *const () as usize,
	)?;
	point_call_at(
		area_delete_notify_site,
		area_delete_notify_hook as *const () as usize,
	)?;
	detour(
		obj_link,
		obj_link_trampoline as *const () as usize,
		&OBJ_LINK_ORIG,
		"obj_link_to_loc",
	)?;
	detour(
		mob_link,
		mob_link_trampoline as *const () as usize,
		&MOB_LINK_ORIG,
		"mob_link_to_loc",
	)?;
	detour(
		obj_unlink,
		obj_unlink_trampoline as *const () as usize,
		&OBJ_UNLINK_ORIG,
		"obj_unlink_from_loc",
	)?;
	detour(
		mob_unlink,
		mob_unlink_trampoline as *const () as usize,
		&MOB_UNLINK_ORIG,
		"mob_unlink_from_loc",
	)?;
	detour(
		map_resize,
		map_resize_trampoline as *const () as usize,
		&MAP_RESIZE_ORIG,
		"map_resize",
	)?;
	detour(
		read_props,
		server_view_calc_read_props_hook as *const () as usize,
		&READ_PROPS_ORIG,
		"server_view_calc_read_props",
	)?;

	// Skip `hearers_collect_turf` immediately when `cell_flags` (`[esp+24]`)
	// lacks bit 2 (`seen`): stock walks every obj and mob chain and discards
	// every item.
	install_hearers_unseen_skip(hearers_collect)?;

	// Reuse a thread-local scratch buffer for `view_calc_compute`'s wall-corner
	// pass and drop its duplicate `memset`.
	point_call_at(scratch_alloc_site, wall_corner_alloc as *const () as usize)?;
	write_code(scratch_dup_memset_site, &SKIP_DUP_MEMSET)?;
	point_call_at(scratch_free_site, wall_corner_free as *const () as usize)?;

	INSTALLED.store(true, Relaxed);
	Ok(())
}

fn build_hearers_unseen_skip_bytes(counter_addr: usize) -> [u8; 22] {
	let lo = (counter_addr as u32).to_le_bytes();
	let hi = ((counter_addr + 4) as u32).to_le_bytes();
	[
		// test byte ptr [esp + 24], 2
		0xF6, 0x44, 0x24, 0x18, 0x02,
		// jnz +15 (past add + adc + ret into the jmp trampoline)
		0x75, 0x0F, // add dword ptr [lo], 1
		0x83, 0x05, lo[0], lo[1], lo[2], lo[3], 0x01, // adc dword ptr [hi], 0
		0x83, 0x15, hi[0], hi[1], hi[2], hi[3], 0x00, // ret
		0xC3,
	]
}

fn install_hearers_unseen_skip(hearers_collect: usize) -> Result<(), String> {
	// `RawDetour::new` checks that the destination address is executable before
	// returning the trampoline, so allocate RWX first and drop write permission
	// once the stub is written.
	let mut page = region::alloc(1, region::Protection::READ_WRITE_EXECUTE)
		.map_err(|err| format!("could not allocate hearers skip stub page: {err}"))?;
	let base = page.as_mut_ptr::<u8>();
	let stub_addr = base as usize;
	// SAFETY: `hearers_collect` entry checked by `expect_mask`; `stub_addr` is
	// populated before the detour is enabled.
	let hearers_detour =
		unsafe { RawDetour::new(hearers_collect as *const (), stub_addr as *const ()) }
			.map_err(|err| format!("could not build the hearers_collect_turf detour: {err}"))?;
	let trampoline = hearers_detour.trampoline() as *const () as usize;
	let prefix = build_hearers_unseen_skip_bytes(&raw const UNSEEN_SKIPPED as usize);
	let mut stub = [0u8; 27];
	stub[..22].copy_from_slice(&prefix);
	stub[22] = JMP;
	stub[23..27].copy_from_slice(&rel32(stub_addr + 22, trampoline));
	// SAFETY: fresh page we own; `stub` is 27 bytes, well inside a page.
	unsafe {
		ptr::copy_nonoverlapping(stub.as_ptr(), base, stub.len());
		region::protect(base, page.len(), region::Protection::READ_EXECUTE)
			.map_err(|err| format!("could not make hearers skip stub executable: {err}"))?;
	}
	mem::forget(page);
	// SAFETY: stub page is now RX and stays alive for the process lifetime.
	unsafe { hearers_detour.enable() }
		.map_err(|err| format!("could not enable the hearers_collect_turf detour: {err}"))?;
	mem::forget(hearers_detour);
	Ok(())
}

extern "C" fn wall_corner_alloc(bytes: usize) -> *mut u8 {
	SCRATCH_REUSED.fetch_add(1, Relaxed);
	WALL_SCRATCH.with(|cell| {
		let mut buf = cell.borrow_mut();
		let need = bytes.max(4);
		if buf.len() < need {
			buf.resize(need, 0);
		}
		buf.as_mut_ptr()
	})
}

extern "C" fn wall_corner_free(_ptr: *mut u8) {}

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

/// Raw sight-affecting fields of an appearance: `(opaque_bit, luminosity,
/// infra_luminosity)`. Returns `(0, 0, 0)` when `app_id` is out of bounds or
/// null, matching `turf_sight_props`.
#[inline]
unsafe fn appearance_sight_raw(g: &Globals, app_id: u32) -> (u8, u8, u8) {
	let mgr: usize = unsafe { read(g.appearance_manager) };
	if mgr == 0 {
		return (0, 0, 0);
	}
	let cap: u32 = unsafe { read(mgr + APP_MGR_CAP) };
	if app_id >= cap {
		return (0, 0, 0);
	}
	let table: usize = unsafe { read(mgr + APP_MGR_TABLE) };
	let app: usize = unsafe { read(table + 4 * app_id as usize) };
	if app == 0 {
		return (0, 0, 0);
	}
	let flags: u32 = unsafe { read(app + APP_FLAGS) };
	let lum: u8 = unsafe { read(app + APP_LUM) };
	let infra: u8 = unsafe { read(app + APP_INFRA) };
	((flags & 1) as u8, lum, infra)
}

#[inline]
fn movable_affects_sight(raw: (u8, u8, u8)) -> bool {
	raw.0 != 0 || raw.1 != 0 || (raw.2 as i8) > 0
}

#[inline]
fn area_entry_from_raw(raw: (u8, u8, u8)) -> AreaEntry {
	let lit = if (raw.1 as i8) > 0 { AREA_LIT } else { 0 };
	AreaEntry {
		flags: (raw.0 & AREA_OPAQUE) | lit,
		area_infra: raw.2,
	}
}

fn resolve_with(
	module: &Module,
	build: u32,
	catalog: &'static [Recipe],
	name: &str,
	lookup: impl Fn(&str) -> Option<usize>,
) -> Result<usize, String> {
	let recipe = catalog
		.iter()
		.find(|recipe| recipe.name == name && recipe.versions.contains(build))
		.ok_or_else(|| format!("{name} has no recipe checked on 516.{build}"))?;
	resolve_recipe(module, recipe, lookup).map_err(|err| format!("{name}: {err}"))
}

#[inline]
fn combine_sight(cell: CellEntry, area: AreaEntry) -> SightTuple {
	if (cell.flags & CELL_SLOT_NULL) != 0 {
		return SightTuple {
			transparent: 1,
			light: 0,
			area_lit: 0,
			infra: 0,
		};
	}
	let opaque = (cell.flags & CELL_OPAQUE) | (area.flags & AREA_OPAQUE);
	let infra = if cell.local_infra > area.area_infra {
		cell.local_infra
	} else {
		area.area_infra
	};
	SightTuple {
		transparent: u8::from(opaque == 0),
		light: cell.local_light,
		area_lit: (area.flags >> 1) & 1,
		infra,
	}
}

#[inline]
fn update_local_infra(cur: &mut u8, raw_infra: u8) {
	let signed = raw_infra as i8;
	if signed > 0 && (signed as u8) > *cur {
		*cur = signed as u8;
	}
}

unsafe fn compute_cell_local(
	g: &Globals,
	cell_id: u32,
	cell_slots: usize,
	slot_table: usize,
) -> CellEntry {
	let slot_idx: u32 = unsafe { read(cell_slots + 4 * cell_id as usize) };
	let slot: usize = unsafe { read(slot_table + 4 * slot_idx as usize) };
	if slot == 0 {
		return CellEntry {
			flags: CELL_SLOT_NULL,
			local_light: 0,
			local_infra: 0,
			_pad: 0,
			area_id: u32::MAX,
		};
	}

	let area_id: u32 = unsafe { read(slot + SLOT_AREA_ID) };
	let turf_app_id: u32 = unsafe { read(slot + SLOT_APP_ID) };

	let mut flags: u8 = 0;
	let mut local_light: u8 = 0;
	let mut local_infra: u8 = 0;

	if turf_app_id != NO_ID {
		let (op, lum, infra) = unsafe { appearance_sight_raw(g, turf_app_id) };
		flags |= op;
		local_light = lum;
		update_local_infra(&mut local_infra, infra);
	}

	let tracking_flags: usize = unsafe { read(g.image_tracking_cell_flags) };
	if tracking_flags != 0 && unsafe { read::<u8>(tracking_flags + cell_id as usize) } != 0 {
		let mask: u16 = unsafe { read(g.cell_hash_bucket_mask) };
		let buckets: usize = unsafe { read(g.cell_image_tracking_buckets) };
		if buckets != 0 {
			let mut node: usize = unsafe { read(buckets + 4 * ((cell_id as u16) & mask) as usize) };
			while node != 0 {
				if unsafe { read::<u32>(node + NODE_CELL_ID) } == cell_id {
					let mob_count: u32 = unsafe { read(g.atom_b_table_count) };
					let mob_table: usize = unsafe { read(g.atom_b_table_ptr) };
					let mut mob_id: u32 = unsafe { read(node + NODE_MOB_HEAD) };
					while mob_id != NO_ID && mob_id < mob_count {
						let mob: usize = unsafe { read(mob_table + 4 * mob_id as usize) };
						if mob == 0 {
							break;
						}
						let app_id: u32 = unsafe { read(mob + ATOM_APP_ID) };
						let (op, lum, infra) = unsafe { appearance_sight_raw(g, app_id) };
						flags |= op;
						if lum > local_light {
							local_light = lum;
						}
						update_local_infra(&mut local_infra, infra);
						mob_id = unsafe { read(mob + ATOM_NEXT) };
					}

					let obj_count: u32 = unsafe { read(g.atom_a_table_count) };
					let obj_table: usize = unsafe { read(g.atom_a_table_ptr) };
					let mut obj_id: u32 = unsafe { read(node + NODE_OBJ_HEAD) };
					while obj_id != NO_ID && obj_id < obj_count {
						let obj: usize = unsafe { read(obj_table + 4 * obj_id as usize) };
						if obj == 0 {
							break;
						}
						let app_id: u32 = unsafe { read(obj + ATOM_APP_ID) };
						let (op, lum, infra) = unsafe { appearance_sight_raw(g, app_id) };
						flags |= op;
						if lum > local_light {
							local_light = lum;
						}
						update_local_infra(&mut local_infra, infra);
						obj_id = unsafe { read(obj + ATOM_NEXT) };
					}
					break;
				}
				node = unsafe { read(node + NODE_NEXT) };
			}
		}
	}

	CellEntry {
		flags,
		local_light,
		local_infra,
		_pad: 0,
		area_id,
	}
}

#[inline]
unsafe fn get_area_entry(g: &Globals, state: &mut CacheState, area_id: u32) -> AreaEntry {
	let area_count: u32 = unsafe { read(g.area_table_count) };
	if area_id >= area_count {
		return AreaEntry {
			flags: 0,
			area_infra: 0,
		};
	}
	let idx = area_id as usize;
	if idx >= state.areas.len() {
		state.areas.resize(idx + 1, AreaEntry::DIRTY);
	}
	let entry = state.areas[idx];
	if (entry.flags & AREA_DIRTY) == 0 {
		return entry;
	}
	let area_table: usize = unsafe { read(g.area_table_ptr) };
	let area: usize = unsafe { read(area_table + 4 * idx) };
	let computed = if area == 0 {
		AreaEntry {
			flags: 0,
			area_infra: 0,
		}
	} else {
		let app_id: u32 = unsafe { read(area + AREA_APP_ID) };
		area_entry_from_raw(unsafe { appearance_sight_raw(g, app_id) })
	};
	state.areas[idx] = computed;
	computed
}

unsafe extern "C" fn server_view_calc_read_props_hook(
	calc: *mut u8,
	x1: i32,
	x2: i32,
	y1: i32,
	y2: i32,
	max_light_out: *mut u8,
) -> i32 {
	let x1 = x1 as i16;
	let x2 = x2 as i16;
	let y1 = y1 as i16;
	let y2 = y2 as i16;
	if x1 > x2 || y1 > y2 {
		return 0;
	}

	let g = GLOBALS.get().expect("sight_cache globals initialized");
	// SAFETY: game thread only.
	let state = unsafe { &mut *CACHE.0.get() };

	let cell_count: u32 = unsafe { read(g.map_cell_count) };
	let cell_slots: usize = unsafe { read(g.map_cell_to_turf_slot) };
	let slot_table: usize = unsafe { read(g.turf_slot_table) };
	let area_table: usize = unsafe { read(g.area_table_ptr) };
	if state.force_reset
		|| state.cell_count != cell_count
		|| state.cell_slots_ptr != cell_slots
		|| state.slot_table_ptr != slot_table
		|| state.area_table_ptr != area_table
	{
		state.reset_for(cell_count, cell_slots, slot_table, area_table);
	}

	// Fix BYOND's stale `hearers()`/`viewers()` result_flags bug on same-center
	// calls where `view_fill_turf_grid` skipped its memset.
	let params_dirty: u8 = unsafe { read(calc as usize + CALC_PARAMS_DIRTY) };
	if params_dirty == 0 {
		let res_flags: *mut u8 = unsafe { read(calc as usize + CALC_RESULT_FLAGS) };
		let res_w: u16 = unsafe { read(calc as usize + CALC_RESULT_W) };
		let res_h_pow2: u16 = unsafe { read(calc as usize + CALC_RESULT_H_POW2) };
		if !res_flags.is_null() {
			unsafe {
				ptr::write_bytes(res_flags, 0, usize::from(res_w) * usize::from(res_h_pow2));
			}
		}
	}

	let cells_shift: u8 = unsafe { read(calc as usize + CALC_CELLS_SHIFT) };
	let cells_base: usize = unsafe { read(calc as usize + CALC_CELLS_PTR) };
	let turf_shift: u8 = unsafe { read(calc as usize + CALC_TURF_SHIFT) };
	let turf_base: usize = unsafe { read(calc as usize + CALC_TURF_GRID) };
	let center_ix: i16 = unsafe { read(calc as usize + CALC_CENTER_IX) };
	let center_iy: i16 = unsafe { read(calc as usize + CALC_CENTER_IY) };
	let see_in_dark: u8 = unsafe { read(calc as usize + CALC_SEE_IN_DARK) };
	let see_thru: u8 = unsafe { read(calc as usize + CALC_SEE_THRU) };
	let see_infrared: u8 = unsafe { read(calc as usize + CALC_SEE_INFRARED) };
	let check = MODE_CHECK.load(Relaxed);

	let mut max_light = unsafe { *max_light_out };
	let mut hits: u64 = 0;
	let mut refills: u64 = 0;
	let mut checked: u64 = 0;
	let mut mismatches: u64 = 0;

	let mut ix = x1;
	while ix <= x2 {
		let ix_i = isize::from(ix);
		let y1_i = isize::from(y1);
		let mut cell_ptr = (cells_base as isize + 12 * (y1_i + (ix_i << cells_shift))) as *mut u8;
		let mut turf_ptr = (turf_base as isize + 8 * (y1_i + (ix_i << turf_shift))) as *const u8;

		let mut iy = y1;
		while iy <= y2 {
			let tag: u8 = unsafe { *turf_ptr };
			let data: u32 = unsafe { read(turf_ptr as usize + 4) };

			let props = if tag == 1 && data < cell_count {
				let mut entry = state.cells[data as usize];
				if (entry.flags & CELL_DIRTY) != 0 {
					entry = unsafe { compute_cell_local(g, data, cell_slots, slot_table) };
					state.cells[data as usize] = entry;
					refills += 1;
				} else {
					hits += 1;
				}
				if (entry.flags & CELL_SLOT_NULL) != 0 {
					SightTuple {
						transparent: 1,
						light: 0,
						area_lit: 0,
						infra: 0,
					}
				} else {
					let area = unsafe { get_area_entry(g, state, entry.area_id) };
					combine_sight(entry, area)
				}
			} else {
				SightTuple {
					transparent: 1,
					light: 0,
					area_lit: 0,
					infra: 0,
				}
			};

			if check {
				let mut st_transparent: u8 = 0;
				let mut st_light: u8 = 0;
				let mut st_area_lit: u8 = 0;
				let mut st_infra: u8 = 0;
				unsafe {
					(g.turf_sight_props)(
						u32::from(tag),
						data,
						&raw mut st_transparent,
						&raw mut st_light,
						&raw mut st_area_lit,
						&raw mut st_infra,
					);
				}
				checked += 1;
				let stock = SightTuple {
					transparent: st_transparent,
					light: st_light,
					area_lit: st_area_lit,
					infra: st_infra,
				};
				if props != stock {
					mismatches += 1;
					if !LOGGED_MISMATCH.swap(true, Relaxed) {
						let _ = writeln!(
							std::io::stderr(),
							"byond-speedups: sight_cache mismatch on tag={tag} cell={data}: \
							 cached={props:?} stock={stock:?}"
						);
					}
				}
			}

			let mut light = props.light;
			if ix == center_ix && iy == center_iy && see_in_dark > light {
				light = see_in_dark;
			}
			let transparent = if see_thru != 0 { 1 } else { props.transparent };
			let infra = if see_infrared != 0 { props.infra } else { 0 };

			unsafe {
				*cell_ptr.add(8) = light;
				*cell_ptr.add(9) = props.area_lit;
				*cell_ptr.add(10) = transparent;
				*cell_ptr.add(11) = infra;
			}
			if light > max_light {
				max_light = light;
			}

			iy += 1;
			cell_ptr = unsafe { cell_ptr.add(12) };
			turf_ptr = unsafe { turf_ptr.add(8) };
		}
		ix += 1;
	}

	unsafe {
		*max_light_out = max_light;
	}
	HITS.fetch_add(hits, Relaxed);
	REFILLS.fetch_add(refills, Relaxed);
	if check {
		CHECKED.fetch_add(checked, Relaxed);
		MISMATCHES.fetch_add(mismatches, Relaxed);
	}
	1
}

// Pre-hooks: run before BYOND's original so a C++ exception (`runtime_error`)
// never unwinds through a Rust frame, and preserve every register + stack slot
// via PIC-safe `push 0; ...; mov [ebp+4], eax; ...; ret` tail-jumps.

extern "C" fn on_set_locs_appearance(tag_word: u32, id: u32, new_app: u32) -> usize {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	// SAFETY: game thread only.
	let state = unsafe { &mut *CACHE.0.get() };
	let tag = (tag_word & 0xFF) as u8;

	match tag {
		1 | 19 | 54 | 55 | 75 | 78 => {
			let cell_count: u32 = unsafe { read(g.map_cell_count) };
			if id < cell_count {
				let cell_slots: usize = unsafe { read(g.map_cell_to_turf_slot) };
				let slot_table: usize = unsafe { read(g.turf_slot_table) };
				let slot_idx: u32 = unsafe { read(cell_slots + 4 * id as usize) };
				let slot: usize = unsafe { read(slot_table + 4 * slot_idx as usize) };
				if slot == 0 {
					state.mark_cell_dirty(id);
				} else {
					let old_app: u32 = unsafe { read(slot + SLOT_APP_ID) };
					if old_app == new_app {
						FILTERED.fetch_add(1, Relaxed);
					} else {
						let old_raw = if old_app == NO_ID {
							(0, 0, 0)
						} else {
							unsafe { appearance_sight_raw(g, old_app) }
						};
						let new_raw = if new_app == NO_ID {
							(0, 0, 0)
						} else {
							unsafe { appearance_sight_raw(g, new_app) }
						};
						if old_raw != new_raw {
							state.mark_cell_dirty(id);
						} else {
							FILTERED.fetch_add(1, Relaxed);
						}
					}
				}
			}
		}
		2 | 18 | 52 | 53 | 76 | 79 => {
			let count: u32 = unsafe { read(g.atom_a_table_count) };
			if id < count {
				let table: usize = unsafe { read(g.atom_a_table_ptr) };
				let obj: usize = unsafe { read(table + 4 * id as usize) };
				if obj != 0 {
					let loc_tag: u8 = unsafe { read(obj + ATOM_LOC_TAG) };
					if loc_tag == 1 || loc_tag == 24 {
						let old_app: u32 = unsafe { read(obj + ATOM_APP_ID) };
						if old_app == new_app
							|| unsafe { appearance_sight_raw(g, old_app) }
								== unsafe { appearance_sight_raw(g, new_app) }
						{
							FILTERED.fetch_add(1, Relaxed);
						} else {
							let cell_id: u32 = unsafe { read(obj + ATOM_LOC_DATA) };
							state.mark_cell_dirty(cell_id);
						}
					}
				}
			}
		}
		3 | 17 | 50 | 51 | 77 | 80 => {
			let count: u32 = unsafe { read(g.atom_b_table_count) };
			if id < count {
				let table: usize = unsafe { read(g.atom_b_table_ptr) };
				let mob: usize = unsafe { read(table + 4 * id as usize) };
				if mob != 0 {
					let loc_tag: u8 = unsafe { read(mob + ATOM_LOC_TAG) };
					if loc_tag == 1 || loc_tag == 24 {
						let old_app: u32 = unsafe { read(mob + ATOM_APP_ID) };
						if old_app == new_app
							|| unsafe { appearance_sight_raw(g, old_app) }
								== unsafe { appearance_sight_raw(g, new_app) }
						{
							FILTERED.fetch_add(1, Relaxed);
						} else {
							let cell_id: u32 = unsafe { read(mob + ATOM_LOC_DATA) };
							state.mark_cell_dirty(cell_id);
						}
					}
				}
			}
		}
		4 | 20 | 56 | 57 => {
			let count: u32 = unsafe { read(g.area_table_count) };
			if id < count {
				let table: usize = unsafe { read(g.area_table_ptr) };
				let area: usize = unsafe { read(table + 4 * id as usize) };
				if area != 0 {
					let old_app: u32 = unsafe { read(area + AREA_APP_ID) };
					if old_app == new_app
						|| unsafe { appearance_sight_raw(g, old_app) }
							== unsafe { appearance_sight_raw(g, new_app) }
					{
						FILTERED.fetch_add(1, Relaxed);
					} else {
						state.mark_area_dirty(id);
					}
				}
			}
		}
		_ => {}
	}

	SET_LOCS_APPEARANCE_ORIG.load(Relaxed)
}

extern "C" fn on_turf_set_area(turf_tag: u32, turf_data: u32) -> usize {
	if (turf_tag & 0xFF) == 1 {
		// SAFETY: game thread only.
		unsafe {
			(*CACHE.0.get()).mark_cell_dirty(turf_data);
		}
	}
	TURF_SET_AREA_ORIG.load(Relaxed)
}

extern "C" fn turf_replace_id_hook(turf_tag: u32, turf_data: u32) -> u32 {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	// SAFETY: original `turf_id_if_turf`, 4-instruction cdecl helper.
	let cell_id = unsafe { (g.turf_id_if_turf)(turf_tag, turf_data) };
	// SAFETY: game thread only.
	unsafe {
		(*CACHE.0.get()).mark_cell_dirty(cell_id);
	}
	cell_id
}

extern "C" fn area_delete_dec_hook(old_app: u32) {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	// SAFETY: original `appearance_dec_ref`, post-Del.
	unsafe {
		(g.appearance_dec_ref)(old_app);
		let state = &mut *CACHE.0.get();
		state.areas.clear();
		INVALIDATIONS.fetch_add(1, Relaxed);
	}
}

extern "C" fn area_delete_notify_hook(turf_tag: u32, turf_data: u32) {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	if (turf_tag & 0xFF) == 1 {
		// SAFETY: game thread only.
		unsafe {
			(*CACHE.0.get()).mark_cell_dirty(turf_data);
		}
	}
	// SAFETY: original `turf_notify_clients`, post-Del.
	unsafe {
		(g.turf_notify_clients)(turf_tag, turf_data);
	}
}

#[inline]
unsafe fn maybe_dirty_movable_loc(
	g: &Globals,
	table_ptr_addr: usize,
	table_count_addr: usize,
	atom_id: u32,
	loc_tag: u8,
	cell_id: u32,
) {
	if loc_tag != 1 && loc_tag != 24 {
		return;
	}
	let count: u32 = unsafe { read(table_count_addr) };
	if atom_id >= count {
		return;
	}
	let table: usize = unsafe { read(table_ptr_addr) };
	let atom: usize = unsafe { read(table + 4 * atom_id as usize) };
	if atom == 0 {
		return;
	}
	let app_id: u32 = unsafe { read(atom + ATOM_APP_ID) };
	if movable_affects_sight(unsafe { appearance_sight_raw(g, app_id) }) {
		unsafe {
			(*CACHE.0.get()).mark_cell_dirty(cell_id);
		}
	} else {
		FILTERED.fetch_add(1, Relaxed);
	}
}

extern "C" fn on_obj_link(obj_id: u32, loc_tag: u32, loc_data: u32) -> usize {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	unsafe {
		maybe_dirty_movable_loc(
			g,
			g.atom_a_table_ptr,
			g.atom_a_table_count,
			obj_id,
			(loc_tag & 0xFF) as u8,
			loc_data,
		);
	}
	OBJ_LINK_ORIG.load(Relaxed)
}

extern "C" fn on_mob_link(mob_id: u32, loc_tag: u32, loc_data: u32) -> usize {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	unsafe {
		maybe_dirty_movable_loc(
			g,
			g.atom_b_table_ptr,
			g.atom_b_table_count,
			mob_id,
			(loc_tag & 0xFF) as u8,
			loc_data,
		);
	}
	MOB_LINK_ORIG.load(Relaxed)
}

extern "C" fn on_obj_unlink(obj_id: u32) -> usize {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	let count: u32 = unsafe { read(g.atom_a_table_count) };
	if obj_id < count {
		let table: usize = unsafe { read(g.atom_a_table_ptr) };
		let obj: usize = unsafe { read(table + 4 * obj_id as usize) };
		if obj != 0 {
			let loc_tag: u8 = unsafe { read(obj + ATOM_LOC_TAG) };
			if loc_tag == 1 || loc_tag == 24 {
				let app_id: u32 = unsafe { read(obj + ATOM_APP_ID) };
				if movable_affects_sight(unsafe { appearance_sight_raw(g, app_id) }) {
					let cell_id: u32 = unsafe { read(obj + ATOM_LOC_DATA) };
					unsafe {
						(*CACHE.0.get()).mark_cell_dirty(cell_id);
					}
				} else {
					FILTERED.fetch_add(1, Relaxed);
				}
			}
		}
	}
	OBJ_UNLINK_ORIG.load(Relaxed)
}

extern "C" fn on_mob_unlink(mob_id: u32) -> usize {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	let count: u32 = unsafe { read(g.atom_b_table_count) };
	if mob_id < count {
		let table: usize = unsafe { read(g.atom_b_table_ptr) };
		let mob: usize = unsafe { read(table + 4 * mob_id as usize) };
		if mob != 0 {
			let loc_tag: u8 = unsafe { read(mob + ATOM_LOC_TAG) };
			if loc_tag == 1 || loc_tag == 24 {
				let app_id: u32 = unsafe { read(mob + ATOM_APP_ID) };
				if movable_affects_sight(unsafe { appearance_sight_raw(g, app_id) }) {
					let cell_id: u32 = unsafe { read(mob + ATOM_LOC_DATA) };
					unsafe {
						(*CACHE.0.get()).mark_cell_dirty(cell_id);
					}
				} else {
					FILTERED.fetch_add(1, Relaxed);
				}
			}
		}
	}
	MOB_UNLINK_ORIG.load(Relaxed)
}

extern "C" fn on_map_resize() -> usize {
	// SAFETY: game thread only.
	unsafe {
		(*CACHE.0.get()).force_reset = true;
	}
	MAP_RESIZE_ORIG.load(Relaxed)
}

macro_rules! regparm3_prehook {
	($trampoline:ident, $handler:ident) => {
		#[unsafe(naked)]
		unsafe extern "C" fn $trampoline() {
			naked_asm!(
				"push 0",
				"push ebp",
				"mov ebp, esp",
				"push ecx",
				"push edx",
				"push eax",
				"and esp, -16",
				"sub esp, 16",
				"mov [esp], eax",
				"mov [esp + 4], edx",
				"mov [esp + 8], ecx",
				"call {handler}",
				"mov [ebp + 4], eax",
				"lea esp, [ebp - 12]",
				"pop eax",
				"pop edx",
				"pop ecx",
				"pop ebp",
				"ret",
				handler = sym $handler,
			);
		}
	};
}

macro_rules! regparm1_prehook {
	($trampoline:ident, $handler:ident) => {
		#[unsafe(naked)]
		unsafe extern "C" fn $trampoline() {
			naked_asm!(
				"push 0",
				"push ebp",
				"mov ebp, esp",
				"push ecx",
				"push edx",
				"push eax",
				"and esp, -16",
				"sub esp, 16",
				"mov [esp], eax",
				"call {handler}",
				"mov [ebp + 4], eax",
				"lea esp, [ebp - 12]",
				"pop eax",
				"pop edx",
				"pop ecx",
				"pop ebp",
				"ret",
				handler = sym $handler,
			);
		}
	};
}

regparm3_prehook!(set_locs_appearance_trampoline, on_set_locs_appearance);
regparm3_prehook!(obj_link_trampoline, on_obj_link);
regparm3_prehook!(mob_link_trampoline, on_mob_link);
regparm1_prehook!(obj_unlink_trampoline, on_obj_unlink);
regparm1_prehook!(mob_unlink_trampoline, on_mob_unlink);

#[unsafe(naked)]
unsafe extern "C" fn turf_set_area_trampoline() {
	naked_asm!(
		"push 0",
		"push ebp",
		"mov ebp, esp",
		"push ecx",
		"push edx",
		"push eax",
		"and esp, -16",
		"sub esp, 16",
		"mov eax, [ebp + 12]",
		"mov edx, [ebp + 16]",
		"mov [esp], eax",
		"mov [esp + 4], edx",
		"call {handler}",
		"mov [ebp + 4], eax",
		"lea esp, [ebp - 12]",
		"pop eax",
		"pop edx",
		"pop ecx",
		"pop ebp",
		"ret",
		handler = sym on_turf_set_area,
	);
}

#[unsafe(naked)]
unsafe extern "C" fn map_resize_trampoline() {
	naked_asm!(
		"push 0",
		"push ebp",
		"mov ebp, esp",
		"push ecx",
		"push edx",
		"push eax",
		"and esp, -16",
		"call {handler}",
		"mov [ebp + 4], eax",
		"lea esp, [ebp - 12]",
		"pop eax",
		"pop edx",
		"pop ecx",
		"pop ebp",
		"ret",
		handler = sym on_map_resize,
	);
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Literal mirror of stock `turf_sight_props`'s signed/unsigned rules.
	fn stock_combine(
		area: Option<(u8, u8, u8)>,
		turf: Option<(u8, u8, u8)>,
		movables: &[(u8, u8, u8)],
	) -> SightTuple {
		let mut flags: u8 = 0;
		let mut light: u8 = 0;
		let mut area_lit: u8 = 0;
		let mut infra: u8 = 0;

		if let Some((op, lum, inf)) = area {
			flags = op & 1;
			area_lit = u8::from((lum as i8) > 0);
			infra = inf;
		}
		if let Some((op, lum, inf)) = turf {
			flags |= op & 1;
			light = lum;
			if i32::from(infra) < i32::from(inf as i8) {
				infra = inf;
			}
		}
		for &(op, lum, inf) in movables {
			flags |= op & 1;
			if lum > light {
				light = lum;
			}
			if i32::from(infra) < i32::from(inf as i8) {
				infra = inf;
			}
		}
		SightTuple {
			transparent: u8::from((flags & 1) == 0),
			light,
			area_lit,
			infra,
		}
	}

	#[test]
	fn infra_signedness_matches_stock_for_all_byte_pairs() {
		for area_infra in 0u8..=255 {
			let area_entry = area_entry_from_raw((0, 1, area_infra));
			for other_infra in 0u8..=255 {
				let mut local_infra = 0u8;
				update_local_infra(&mut local_infra, other_infra);
				let cell = CellEntry {
					flags: 0,
					local_light: 0,
					local_infra,
					_pad: 0,
					area_id: 0,
				};
				let got = combine_sight(cell, area_entry);
				let expected =
					stock_combine(Some((0, 1, area_infra)), Some((0, 0, other_infra)), &[]);
				assert_eq!(
					got, expected,
					"area_infra={area_infra} other_infra={other_infra}"
				);
			}
		}
	}

	#[test]
	fn area_lit_and_movable_filter_match_stock() {
		for lum in 0u8..=255 {
			let area = area_entry_from_raw((0, lum, 0));
			let cell = CellEntry {
				flags: 0,
				local_light: 0,
				local_infra: 0,
				_pad: 0,
				area_id: 0,
			};
			assert_eq!(
				combine_sight(cell, area),
				stock_combine(Some((0, lum, 0)), Some((0, 0, 0)), &[]),
			);
		}
		// Any movable rejected by `movable_affects_sight` must be a no-op
		// against every possible base cell/area state.
		for infra in 0u8..=255 {
			let raw = (0, 0, infra);
			if !movable_affects_sight(raw) {
				for base_infra in [0u8, 1, 5, 127, 128, 255] {
					assert_eq!(
						stock_combine(Some((0, 1, base_infra)), Some((0, 2, 0)), &[]),
						stock_combine(Some((0, 1, base_infra)), Some((0, 2, 0)), &[raw]),
					);
				}
			}
		}
	}

	#[test]
	fn hearers_unseen_skip_stub_decodes_cleanly() {
		use iced_x86::{Code, Decoder, DecoderOptions};

		let base: u64 = 0x1000_0000;
		let counter: usize = 0x2000_0100;
		let mut bytes = build_hearers_unseen_skip_bytes(counter).to_vec();
		bytes.extend_from_slice(&[0xE9, 0x00, 0x00, 0x00, 0x00]);

		let mut decoder = Decoder::with_ip(32, &bytes, base, DecoderOptions::NONE);
		let test_ins = decoder.decode();
		assert_eq!(test_ins.code(), Code::Test_rm8_imm8);
		assert_eq!(test_ins.memory_displacement32(), 24);
		assert_eq!(test_ins.immediate8(), 2);

		let jnz_ins = decoder.decode();
		assert_eq!(jnz_ins.code(), Code::Jne_rel8_32);
		assert_eq!(jnz_ins.near_branch_target(), base + 22);

		let add_ins = decoder.decode();
		assert_eq!(add_ins.code(), Code::Add_rm32_imm8);
		assert_eq!(add_ins.memory_displacement32(), counter as u32);

		let adc_ins = decoder.decode();
		assert_eq!(adc_ins.code(), Code::Adc_rm32_imm8);
		assert_eq!(adc_ins.memory_displacement32(), (counter + 4) as u32);

		let ret_ins = decoder.decode();
		assert_eq!(ret_ins.code(), Code::Retnd);

		let jmp_ins = decoder.decode();
		assert_eq!(jmp_ins.code(), Code::Jmp_rel32_32);
		assert_eq!(jmp_ins.ip(), base + 22);
	}
}
