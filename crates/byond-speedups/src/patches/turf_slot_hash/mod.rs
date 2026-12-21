// SPDX-License-Identifier: MPL-2.0

//! Hash-table replacement for BYOND's fixed 1,024-bucket
//! `turf_slot_intern_hash` on 516.1687 Linux.
//!
//! Every turf appearance, underlay, overlay, luminosity, type, or area change
//! interns a 4-dword `(type_id, appearance_id, area_id, overlay_misc_id)` key
//! via `turf_slot_intern`. Stock BYOND chains all slots into 1,024 buckets
//! (~58k live slots on Monkestation -> ~56-node chains) and scans
//! `turf_slot_table` linearly from index 0 to reuse freed slots.
//!
//! Behind `BYOND_SPEEDUPS_TURF_SLOT_HASH` (`on` / `check` / `off`, default
//! `on`):
//! - detours `turf_slot_intern`, `turf_slot_free`, and `cell_hash_tables_free`;
//! - keeps an open-addressed `HashMap<SlotKey, u32>` with an explicit 64-bit
//!   mixer (so `hashbrown`'s top-7-bit `h2` control tag stays populated on
//!   32-bit x86) plus an O(1) `free_slots` stack;
//! - answers hits without touching `turf_slot_table` or `BYOND_TurfSlot`, skips
//!   linear free-slot scans on misses, and avoids BYOND's 65,536th-entry
//!   (`0xFFFF`) slot leak bug when `turf_slot_gc(1)` trims `turf_slot_count`
//!   back to `0xFFFF` at capacity `0x10000`.

mod install;

use crate::{
	GameThreadCell,
	byond::{NO_ID, lookup_appearance, on_game_thread, read, write},
	check::{MismatchLog, bump},
	code::Mode,
};
pub use install::install;
use std::{
	arch::naked_asm,
	collections::HashMap,
	ffi::c_void,
	hash::{BuildHasher, Hash, Hasher},
	mem,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

const APP_BOUNDS_FLAGS: usize = 0xC6;
const SLOT_HARD_CAP: u32 = 0x00FF_FFFF;
const SLOT_GROW_STEP: u32 = 0x1000;
const SLOT_GC_MASK: u32 = 0x7FFF;
const BUG_FLAG_MAP_CELLS: u32 = 0x800;

/// 4-dword intern key: `(type_id, appearance_id, area_id, overlay_misc_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SlotKey(pub [u32; 4]);

impl Hash for SlotKey {
	#[inline]
	fn hash<H: Hasher>(&self, state: &mut H) {
		let a = u64::from(self.0[0]) | (u64::from(self.0[1]) << 32);
		let b = u64::from(self.0[2]) | (u64::from(self.0[3]) << 32);
		state.write_u64(a);
		state.write_u64(b);
	}
}

/// Fast 64-bit mixer for 32-bit x86: `FxHasher` only fills the low 32 bits on
/// `i686`, leaving `hashbrown`'s top-7-bit `h2` control tag all zero.
#[derive(Clone, Copy, Default)]
pub(super) struct SlotBuildHasher;

pub(super) struct SlotHasher {
	lo: u32,
	hi: u32,
}

impl BuildHasher for SlotBuildHasher {
	type Hasher = SlotHasher;

	#[inline]
	fn build_hasher(&self) -> Self::Hasher {
		SlotHasher {
			lo: 0x243F_6A88,
			hi: 0x85A3_08D3,
		}
	}
}

impl Hasher for SlotHasher {
	#[inline]
	fn write(&mut self, bytes: &[u8]) {
		for &b in bytes {
			self.lo = self.lo.wrapping_mul(0x9E37_79B1).wrapping_add(u32::from(b));
			self.hi = self.hi.wrapping_mul(0x85EB_CA77).wrapping_add(u32::from(b));
		}
	}

	#[inline]
	fn write_u64(&mut self, i: u64) {
		let x = i as u32;
		let y = (i >> 32) as u32;
		self.lo = (self.lo ^ x).wrapping_mul(0x9E37_79B1) ^ y.wrapping_mul(0x85EB_CA6B);
		self.hi = (self.hi ^ y).wrapping_mul(0xC2B2_AE35) ^ x.wrapping_mul(0x27D4_EB2F);
	}

	#[inline]
	fn finish(&self) -> u64 {
		let lo = self.lo ^ (self.lo >> 16);
		let hi = self.hi ^ (self.hi >> 15);
		(u64::from(hi) << 32) | u64::from(lo)
	}
}

/// Linux 516.1687 `BYOND_TurfSlot` layout (24 bytes).
#[repr(C)]
pub(super) struct TurfSlotRecord {
	pub type_id: u32,
	pub appearance_id: u32,
	pub area_id: u32,
	pub overlay_misc_id: u32,
	pub pinned: u8,
	pub flags: u8,
	pub _pad: [u8; 2],
	pub next_index: u32,
}

const _: () = assert!(mem::size_of::<TurfSlotRecord>() == 24);

type TurfSlotInternFn = unsafe extern "C" fn(*const TurfSlotRecord) -> u32;
type TurfSlotFreeFn = unsafe extern "C" fn(u32);
type CellHashTablesFreeFn = unsafe extern "C" fn();
type TurfSlotGcFn = unsafe extern "C" fn(u8);
type RefCheckedFn = unsafe extern "C" fn(u32);
type BugPrinterFn = unsafe extern "C" fn(usize, u32, u32);

pub(super) struct Globals {
	pub mode: Mode,
	pub turf_slot_table: usize,
	pub turf_slot_count: usize,
	pub turf_slot_capacity: usize,
	pub turf_slot_free_count: usize,
	pub appearance_manager: usize,
	pub turf_slot_gc: TurfSlotGcFn,
	pub appearance_inc_ref: usize,
	pub appearance_inc_ref_checked: RefCheckedFn,
	pub appearance_list_inc_ref: usize,
	pub appearance_dec_ref: usize,
	pub appearance_dec_ref_checked: RefCheckedFn,
	pub appearance_list_dec_ref: usize,
	pub bug_printer: BugPrinterFn,
	pub map_cells_str: usize,
}

pub(super) struct TableState {
	pub map: HashMap<SlotKey, u32, SlotBuildHasher>,
	pub free_slots: Vec<u32>,
}

impl TableState {
	const fn new() -> Self {
		Self {
			map: HashMap::with_hasher(SlotBuildHasher),
			free_slots: Vec::new(),
		}
	}
}

pub(super) static GLOBALS: OnceLock<Globals> = OnceLock::new();
pub(super) static STATE: GameThreadCell<TableState> = GameThreadCell::new(TableState::new());
pub(super) static ORIG_INTERN: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_FREE: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_FREE_TABLES: AtomicUsize = AtomicUsize::new(0);

static MISMATCH_LOG: MismatchLog = MismatchLog::new("turf_slot_hash");

pub(super) static MODE_TAG: AtomicUsize = AtomicUsize::new(0);
pub(super) static INSTALLED: AtomicUsize = AtomicUsize::new(0);
static HITS: AtomicU64 = AtomicU64::new(0);
static MISSES: AtomicU64 = AtomicU64::new(0);
static FREE_REUSED: AtomicU64 = AtomicU64::new(0);
static FREES: AtomicU64 = AtomicU64::new(0);
static RESETS: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static MISMATCHED: AtomicU64 = AtomicU64::new(0);

/// Returns the live slot count owned by our hash table when installed in `on`
/// mode, so `byond_speedups_turf_slots` does not walk the zeroed stock buckets.
pub fn active_slot_count() -> Option<usize> {
	if INSTALLED.load(Relaxed) == 0 {
		return None;
	}
	let g = GLOBALS.get()?;
	if g.mode != Mode::On {
		return None;
	}
	// SAFETY: `byond_speedups_turf_slots` runs on the game thread outside
	// `turf_slot_intern` / `turf_slot_free`.
	Some(unsafe { STATE.get_mut().map.len() })
}

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"turf_slot_hash_mode={mode_name} turf_slot_hash_installed={} turf_slot_hash_hits={} \
		 turf_slot_hash_misses={} turf_slot_hash_free_reused={} turf_slot_hash_frees={} \
		 turf_slot_hash_resets={} turf_slot_hash_checked={} turf_slot_hash_mismatched={}",
		INSTALLED.load(Relaxed),
		HITS.load(Relaxed),
		MISSES.load(Relaxed),
		FREE_REUSED.load(Relaxed),
		FREES.load(Relaxed),
		RESETS.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHED.load(Relaxed),
	)
}

#[unsafe(naked)]
unsafe extern "C" fn call_regparm1(_target: usize, _arg: u32) {
	naked_asm!("mov ecx, [esp + 4]", "mov eax, [esp + 8]", "jmp ecx",);
}

#[inline]
pub(super) unsafe fn read_record_key(rec: usize) -> SlotKey {
	// SAFETY: `rec` points to a live 24-byte `BYOND_TurfSlot` or stack key.
	unsafe {
		SlotKey([
			read::<u32>(rec),
			read::<u32>(rec + 4),
			read::<u32>(rec + 8),
			read::<u32>(rec + 12),
		])
	}
}

/// Allocates a slot index matching stock `turf_slot_intern`'s free-slot reuse,
/// periodic `turf_slot_gc(1)` at nonzero `0x8000` capacity boundaries, hard cap
/// at `0xFFFFFF`, and `0x1000`-slot table growth - without the stock `0xFFFF`
/// leak bug when GC trims `turf_slot_count` back to `0xFFFF`.
///
/// Must be called with NO live borrow of `STATE`, because `turf_slot_gc(1)`
/// calls back into `hook_turf_slot_free`.
unsafe fn alloc_slot(g: &Globals) -> Option<u32> {
	loop {
		// 1. Free-slot reuse when `turf_slot_free_count != 0`.
		let free_count = unsafe { read::<u32>(g.turf_slot_free_count) };
		if free_count != 0 {
			let count = unsafe { read::<u32>(g.turf_slot_count) };
			let table = unsafe { read::<usize>(g.turf_slot_table) };
			let reused = {
				// SAFETY: main-thread only, borrow dropped before returning or
				// calling any BYOND function.
				let state = unsafe { STATE.get_mut() };
				let mut found = None;
				while let Some(slot) = state.free_slots.pop() {
					if slot < count
						&& slot != NO_ID
						&& table != 0
						&& unsafe { read::<usize>(table + 4 * slot as usize) } == 0
					{
						found = Some(slot);
						break;
					}
				}
				found
			};
			if let Some(slot) = reused {
				unsafe { write::<u32>(g.turf_slot_free_count, free_count - 1) };
				bump(&FREE_REUSED);
				return Some(slot);
			}
			// `turf_slot_gc` trims trailing nulls without decrementing
			// `turf_slot_free_count`, so once our stack has no live holes below
			// `count`, zero the counter just like stock's exhausted scan.
			unsafe { write::<u32>(g.turf_slot_free_count, 0) };
		}

		// 2. Append / grow loop.
		let mut count = unsafe { read::<u32>(g.turf_slot_count) };
		let cap = unsafe { read::<u32>(g.turf_slot_capacity) };

		if count == NO_ID && count < cap {
			let table = unsafe { read::<usize>(g.turf_slot_table) };
			unsafe {
				write::<usize>(table + 4 * NO_ID as usize, 0);
				count = NO_ID + 1;
				write::<u32>(g.turf_slot_count, count);
			}
		}

		if count < cap {
			unsafe { write::<u32>(g.turf_slot_count, count + 1) };
			return Some(count);
		}

		// Periodic GC at nonzero `0x8000` capacity boundaries.
		if cap != 0 && (cap & SLOT_GC_MASK) == 0 {
			unsafe { (g.turf_slot_gc)(1) };
			if unsafe { read::<u32>(g.turf_slot_free_count) } != 0 {
				continue;
			}
			count = unsafe { read::<u32>(g.turf_slot_count) };
		}

		// Hard cap check (`0xFFFFFF`).
		if count > SLOT_HARD_CAP {
			unsafe { (g.turf_slot_gc)(1) };
			if unsafe { read::<u32>(g.turf_slot_free_count) } != 0 {
				continue;
			}
			unsafe { (g.bug_printer)(g.map_cells_str, BUG_FLAG_MAP_CELLS, SLOT_HARD_CAP) };
			return None;
		}

		// Grow `turf_slot_table` by 4,096 pointers.
		let new_cap = unsafe { read::<u32>(g.turf_slot_capacity) } + SLOT_GROW_STEP;
		let old_table = unsafe { read::<usize>(g.turf_slot_table) };
		// SAFETY: BYOND allocates and frees `turf_slot_table` with libc.
		let new_table = unsafe { libc::realloc(old_table as *mut c_void, 4 * new_cap as usize) };
		if new_table.is_null() {
			return None;
		}
		unsafe {
			write::<u32>(g.turf_slot_capacity, new_cap);
			write::<usize>(g.turf_slot_table, new_table as usize);
		}
	}
}

unsafe fn intern_on(g: &Globals, key_ptr: *const TurfSlotRecord) -> u32 {
	let key = unsafe { read_record_key(key_ptr as usize) };
	let pinned = unsafe { (*key_ptr).pinned };

	// Fast path: hit in our flat hash table (zero BYOND table derefs).
	{
		// SAFETY: main-thread only, borrow dropped before any BYOND call.
		let state = unsafe { STATE.get_mut() };
		if let Some(&slot) = state.map.get(&key) {
			bump(&HITS);
			return slot;
		}
	}

	bump(&MISSES);

	// Acquire references before allocating a slot, matching stock order.
	let app_id = key.0[1];
	if app_id != NO_ID {
		if on_game_thread() {
			unsafe { call_regparm1(g.appearance_inc_ref, app_id) };
		} else {
			unsafe { (g.appearance_inc_ref_checked)(app_id) };
		}
	}
	unsafe { call_regparm1(g.appearance_list_inc_ref, key.0[3]) };

	let Some(slot) = (unsafe { alloc_slot(g) }) else {
		return NO_ID;
	};

	// SAFETY: BYOND frees individual `BYOND_TurfSlot` records via libc `free`.
	let rec_ptr = unsafe { libc::malloc(mem::size_of::<TurfSlotRecord>()) as *mut TurfSlotRecord };
	if rec_ptr.is_null() {
		return NO_ID;
	}

	let overhang_bit = unsafe { lookup_appearance(g.appearance_manager, app_id) }
		.map_or(0u8, |app| unsafe { read::<u8>(app + APP_BOUNDS_FLAGS) } & 1);

	unsafe {
		rec_ptr.write(TurfSlotRecord {
			type_id: key.0[0],
			appearance_id: key.0[1],
			area_id: key.0[2],
			overlay_misc_id: key.0[3],
			pinned,
			flags: overhang_bit,
			_pad: [0, 0],
			next_index: NO_ID,
		});
		let table = read::<usize>(g.turf_slot_table);
		write::<usize>(table + 4 * slot as usize, rec_ptr as usize);
	}

	// SAFETY: no BYOND calls occur while holding `STATE`.
	unsafe { STATE.get_mut().map.insert(key, slot) };
	slot
}

unsafe fn intern_check(key_ptr: *const TurfSlotRecord) -> u32 {
	let key = unsafe { read_record_key(key_ptr as usize) };
	let expected = {
		// SAFETY: borrow dropped before calling stock `turf_slot_intern`.
		let state = unsafe { STATE.get_mut() };
		state.map.get(&key).copied()
	};

	// SAFETY: trampoline stored before detour enabled.
	let orig: TurfSlotInternFn = unsafe { mem::transmute(ORIG_INTERN.load(Relaxed)) };
	let actual = unsafe { orig(key_ptr) };

	bump(&CHECKED);
	// SAFETY: borrow re-acquired after stock returned.
	let state = unsafe { STATE.get_mut() };
	match expected {
		Some(exp) => {
			bump(&HITS);
			if actual != exp {
				bump(&MISMATCHED);
				MISMATCH_LOG.log_once(|| {
					format!(
						"intern hit mismatch for key={:?}: expected slot {exp}, stock returned \
						 {actual}",
						key.0
					)
				});
				if actual != NO_ID {
					state.map.insert(key, actual);
				}
			}
		}
		None => {
			bump(&MISSES);
			if actual != NO_ID {
				state.map.insert(key, actual);
			}
		}
	}
	actual
}

pub(super) unsafe extern "C" fn hook_turf_slot_intern(key_ptr: *const TurfSlotRecord) -> u32 {
	let g = GLOBALS.get().expect("turf_slot_hash globals initialized");
	match g.mode {
		Mode::On => unsafe { intern_on(g, key_ptr) },
		Mode::Check => unsafe { intern_check(key_ptr) },
		Mode::Off => unreachable!("turf_slot_hash installed in off mode"),
	}
}

pub(super) unsafe extern "C" fn hook_turf_slot_free(slot: u32) {
	let g = GLOBALS.get().expect("turf_slot_hash globals initialized");
	if g.mode == Mode::Check {
		let pre = if slot != NO_ID {
			let table = unsafe { read::<usize>(g.turf_slot_table) };
			if table != 0 {
				let rec = unsafe { read::<usize>(table + 4 * slot as usize) };
				if rec != 0 {
					Some(unsafe { read_record_key(rec) })
				} else {
					None
				}
			} else {
				None
			}
		} else {
			None
		};
		// SAFETY: trampoline stored before detour enabled.
		let orig: TurfSlotFreeFn = unsafe { mem::transmute(ORIG_FREE.load(Relaxed)) };
		unsafe { orig(slot) };
		if let Some(key) = pre {
			bump(&FREES);
			let state = unsafe { STATE.get_mut() };
			match state.map.get(&key).copied() {
				Some(mapped) if mapped == slot => {
					state.map.remove(&key);
				}
				other => {
					bump(&MISMATCHED);
					MISMATCH_LOG.log_once(|| {
						format!(
							"free mismatch for slot {slot} key={:?}: map had {other:?}",
							key.0
						)
					});
				}
			}
		}
		return;
	}

	if slot == NO_ID {
		return;
	}
	let table = unsafe { read::<usize>(g.turf_slot_table) };
	if table == 0 {
		return;
	}
	let rec = unsafe { read::<usize>(table + 4 * slot as usize) };
	if rec == 0 {
		return;
	}

	let key = unsafe { read_record_key(rec) };
	{
		// SAFETY: borrow dropped before calling BYOND refcount helpers.
		let state = unsafe { STATE.get_mut() };
		if state.map.get(&key).copied() == Some(slot) {
			state.map.remove(&key);
		}
		state.free_slots.push(slot);
	}

	unsafe {
		write::<usize>(table + 4 * slot as usize, 0);
	}

	let app_id = key.0[1];
	if app_id != NO_ID {
		if on_game_thread() {
			unsafe { call_regparm1(g.appearance_dec_ref, app_id) };
		} else {
			unsafe { (g.appearance_dec_ref_checked)(app_id) };
		}
	}
	unsafe {
		call_regparm1(g.appearance_list_dec_ref, key.0[3]);
		libc::free(rec as *mut c_void);
		let free_count = read::<u32>(g.turf_slot_free_count);
		write::<u32>(g.turf_slot_free_count, free_count + 1);
	}
	bump(&FREES);
}

pub(super) unsafe extern "C" fn hook_cell_hash_tables_free() {
	// SAFETY: trampoline stored before detour enabled.
	let orig: CellHashTablesFreeFn = unsafe { mem::transmute(ORIG_FREE_TABLES.load(Relaxed)) };
	unsafe { orig() };
	// SAFETY: world teardown runs on the game thread with no other borrows.
	let state = unsafe { STATE.get_mut() };
	state.map.clear();
	state.free_slots.clear();
	bump(&RESETS);
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn slot_hasher_populates_both_halves() {
		let bh = SlotBuildHasher;
		let mut top7_seen = [false; 128];
		for app in 0..4096u32 {
			let hash = bh.hash_one(SlotKey([12, app, 3, NO_ID]));
			top7_seen[(hash >> 57) as usize] = true;
		}
		let distinct = top7_seen.iter().filter(|&&b| b).count();
		assert!(
			distinct > 100,
			"expected broad top-7-bit h2 spread, got only {distinct}/128"
		);
	}
}
