// SPDX-License-Identifier: MPL-2.0

//! Per-cell and per-area sight-property cache state and the
//! `server_view_calc_read_props` hook.

use super::{
	CACHE, CHECKED, GLOBALS, Globals, HITS, INVALIDATIONS, MISMATCH_LOG, MISMATCHES, MODE_CHECK,
	REFILLS, RESETS,
};
use crate::byond::{APP_FLAGS, ATOM_APP_ID, ATOM_NEXT, NO_ID, TAG_TURF, lookup_appearance, read};
use std::{ptr, sync::atomic::Ordering::Relaxed};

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

const APP_INFRA: usize = 0x52;
const APP_LUM: usize = 0x53;

pub(super) const SLOT_APP_ID: usize = 0x04;
const SLOT_AREA_ID: usize = 0x08;
pub(super) const AREA_APP_ID: usize = 0x04;

const NODE_CELL_ID: usize = 0x00;
const NODE_NEXT: usize = 0x04;
const NODE_OBJ_HEAD: usize = 0x08;
const NODE_MOB_HEAD: usize = 0x0C;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CellEntry {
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
pub(super) struct AreaEntry {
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

impl SightTuple {
	const CLEAR: Self = Self {
		transparent: 1,
		light: 0,
		area_lit: 0,
		infra: 0,
	};
}

pub(super) struct CacheState {
	pub cells: Vec<CellEntry>,
	pub areas: Vec<AreaEntry>,
	cell_count: u32,
	cell_slots_ptr: usize,
	slot_table_ptr: usize,
	area_table_ptr: usize,
	pub force_reset: bool,
}

impl CacheState {
	pub const fn new() -> Self {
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
	pub fn mark_cell_dirty(&mut self, cell_id: u32) {
		if let Some(entry) = self.cells.get_mut(cell_id as usize) {
			entry.flags |= CELL_DIRTY;
			INVALIDATIONS.fetch_add(1, Relaxed);
		}
	}

	#[inline]
	pub fn mark_area_dirty(&mut self, area_id: u32) {
		if let Some(entry) = self.areas.get_mut(area_id as usize) {
			entry.flags |= AREA_DIRTY;
			INVALIDATIONS.fetch_add(1, Relaxed);
		}
	}
}

/// Raw sight-affecting fields of an appearance: `(opaque_bit, luminosity,
/// infra_luminosity)`. Returns `(0, 0, 0)` when `app_id` is out of bounds or
/// null, matching `turf_sight_props`.
#[inline]
pub(super) unsafe fn appearance_sight_raw(g: &Globals, app_id: u32) -> (u8, u8, u8) {
	let Some(app) = (unsafe { lookup_appearance(g.appearance_manager, app_id) }) else {
		return (0, 0, 0);
	};
	let flags: u32 = unsafe { read(app + APP_FLAGS) };
	let lum: u8 = unsafe { read(app + APP_LUM) };
	let infra: u8 = unsafe { read(app + APP_INFRA) };
	((flags & 1) as u8, lum, infra)
}

#[inline]
pub(super) fn movable_affects_sight(raw: (u8, u8, u8)) -> bool {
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

#[inline]
fn combine_sight(cell: CellEntry, area: AreaEntry) -> SightTuple {
	if (cell.flags & CELL_SLOT_NULL) != 0 {
		return SightTuple::CLEAR;
	}
	let opaque = (cell.flags & CELL_OPAQUE) | (area.flags & AREA_OPAQUE);
	let infra = cell.local_infra.max(area.area_infra);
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

#[inline]
unsafe fn accumulate_atom_chain(
	g: &Globals,
	table_ptr_addr: usize,
	table_count_addr: usize,
	mut atom_id: u32,
	flags: &mut u8,
	local_light: &mut u8,
	local_infra: &mut u8,
) {
	let count: u32 = unsafe { read(table_count_addr) };
	let table: usize = unsafe { read(table_ptr_addr) };
	while atom_id != NO_ID && atom_id < count {
		let atom: usize = unsafe { read(table + 4 * atom_id as usize) };
		if atom == 0 {
			break;
		}
		let app_id: u32 = unsafe { read(atom + ATOM_APP_ID) };
		let (op, lum, infra) = unsafe { appearance_sight_raw(g, app_id) };
		*flags |= op;
		if lum > *local_light {
			*local_light = lum;
		}
		update_local_infra(local_infra, infra);
		atom_id = unsafe { read(atom + ATOM_NEXT) };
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
					let mob_head: u32 = unsafe { read(node + NODE_MOB_HEAD) };
					unsafe {
						accumulate_atom_chain(
							g,
							g.atom_b_table_ptr,
							g.atom_b_table_count,
							mob_head,
							&mut flags,
							&mut local_light,
							&mut local_infra,
						);
					}
					let obj_head: u32 = unsafe { read(node + NODE_OBJ_HEAD) };
					unsafe {
						accumulate_atom_chain(
							g,
							g.atom_a_table_ptr,
							g.atom_a_table_count,
							obj_head,
							&mut flags,
							&mut local_light,
							&mut local_infra,
						);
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

pub(super) unsafe extern "C" fn server_view_calc_read_props_hook(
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
	let state = unsafe { CACHE.get_mut() };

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

			let props = if tag == TAG_TURF && data < cell_count {
				let mut entry = state.cells[data as usize];
				if (entry.flags & CELL_DIRTY) != 0 {
					entry = unsafe { compute_cell_local(g, data, cell_slots, slot_table) };
					state.cells[data as usize] = entry;
					refills += 1;
				} else {
					hits += 1;
				}
				if (entry.flags & CELL_SLOT_NULL) != 0 {
					SightTuple::CLEAR
				} else {
					let area = unsafe { get_area_entry(g, state, entry.area_id) };
					combine_sight(entry, area)
				}
			} else {
				SightTuple::CLEAR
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
					MISMATCH_LOG.log_once(|| {
						format!("on tag={tag} cell={data}: cached={props:?} stock={stock:?}")
					});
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

#[cfg(test)]
mod tests {
	use super::{
		CellEntry, SightTuple, area_entry_from_raw, combine_sight, movable_affects_sight,
		update_local_infra,
	};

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
}
