// SPDX-License-Identifier: MPL-2.0

//! Cache-invalidation pre-hooks and call-site hooks for `sight_cache`.
//!
//! Pre-hooks run before BYOND's original so a C++ exception (`runtime_error`)
//! never unwinds through a Rust frame, preserving every register and stack slot
//! via PIC-safe `push 0; ...; mov [ebp+4], eax; ...; ret` tail-jumps.

use super::{
	CACHE, FILTERED, GLOBALS, Globals, INVALIDATIONS, MAP_RESIZE_ORIG, MOB_LINK_ORIG,
	MOB_UNLINK_ORIG, OBJ_LINK_ORIG, OBJ_UNLINK_ORIG, SET_LOCS_APPEARANCE_ORIG, TURF_SET_AREA_ORIG,
	cache::{AREA_APP_ID, CacheState, SLOT_APP_ID, appearance_sight_raw, movable_affects_sight},
};
use crate::byond::{ATOM_APP_ID, ATOM_LOC_DATA, ATOM_LOC_TAG, NO_ID, TAG_TURF, read, table_entry};
use std::{arch::naked_asm, sync::atomic::Ordering::Relaxed};

#[inline]
fn is_turf_loc(loc_tag: u8) -> bool {
	loc_tag == TAG_TURF || loc_tag == 24
}

#[inline]
unsafe fn dirty_movable_if_sight_changed(
	g: &Globals,
	state: &mut CacheState,
	table_ptr_addr: usize,
	table_count_addr: usize,
	atom_id: u32,
	new_app: u32,
) {
	let Some(atom) = (unsafe { table_entry(table_ptr_addr, table_count_addr, atom_id) }) else {
		return;
	};
	let loc_tag: u8 = unsafe { read(atom + ATOM_LOC_TAG) };
	if !is_turf_loc(loc_tag) {
		return;
	}
	let old_app: u32 = unsafe { read(atom + ATOM_APP_ID) };
	if old_app == new_app
		|| unsafe { appearance_sight_raw(g, old_app) }
			== unsafe { appearance_sight_raw(g, new_app) }
	{
		FILTERED.fetch_add(1, Relaxed);
	} else {
		let cell_id: u32 = unsafe { read(atom + ATOM_LOC_DATA) };
		state.mark_cell_dirty(cell_id);
	}
}

extern "C" fn on_set_locs_appearance(tag_word: u32, id: u32, new_app: u32) -> usize {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	// SAFETY: game thread only.
	let state = unsafe { CACHE.get_mut() };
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
		2 | 18 | 52 | 53 | 76 | 79 => unsafe {
			dirty_movable_if_sight_changed(
				g,
				state,
				g.atom_a_table_ptr,
				g.atom_a_table_count,
				id,
				new_app,
			);
		},
		3 | 17 | 50 | 51 | 77 | 80 => unsafe {
			dirty_movable_if_sight_changed(
				g,
				state,
				g.atom_b_table_ptr,
				g.atom_b_table_count,
				id,
				new_app,
			);
		},
		4 | 20 | 56 | 57 => {
			if let Some(area) = unsafe { table_entry(g.area_table_ptr, g.area_table_count, id) } {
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
		_ => {}
	}

	SET_LOCS_APPEARANCE_ORIG.load(Relaxed)
}

extern "C" fn on_turf_set_area(turf_tag: u32, turf_data: u32) -> usize {
	if (turf_tag & 0xFF) == u32::from(TAG_TURF) {
		// SAFETY: game thread only.
		unsafe {
			CACHE.get_mut().mark_cell_dirty(turf_data);
		}
	}
	TURF_SET_AREA_ORIG.load(Relaxed)
}

pub(super) extern "C" fn turf_replace_id_hook(turf_tag: u32, turf_data: u32) -> u32 {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	// SAFETY: original `turf_id_if_turf`, 4-instruction cdecl helper.
	let cell_id = unsafe { (g.turf_id_if_turf)(turf_tag, turf_data) };
	// SAFETY: game thread only.
	unsafe {
		CACHE.get_mut().mark_cell_dirty(cell_id);
	}
	cell_id
}

pub(super) extern "C" fn area_delete_dec_hook(old_app: u32) {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	// SAFETY: original `appearance_dec_ref`, post-Del.
	unsafe {
		(g.appearance_dec_ref)(old_app);
		let state = CACHE.get_mut();
		state.areas.clear();
		INVALIDATIONS.fetch_add(1, Relaxed);
	}
}

pub(super) extern "C" fn area_delete_notify_hook(turf_tag: u32, turf_data: u32) {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	if (turf_tag & 0xFF) == u32::from(TAG_TURF) {
		// SAFETY: game thread only.
		unsafe {
			CACHE.get_mut().mark_cell_dirty(turf_data);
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
	if !is_turf_loc(loc_tag) {
		return;
	}
	let Some(atom) = (unsafe { table_entry(table_ptr_addr, table_count_addr, atom_id) }) else {
		return;
	};
	let app_id: u32 = unsafe { read(atom + ATOM_APP_ID) };
	if movable_affects_sight(unsafe { appearance_sight_raw(g, app_id) }) {
		unsafe {
			CACHE.get_mut().mark_cell_dirty(cell_id);
		}
	} else {
		FILTERED.fetch_add(1, Relaxed);
	}
}

#[inline]
unsafe fn maybe_dirty_unlinking_movable(
	g: &Globals,
	table_ptr_addr: usize,
	table_count_addr: usize,
	atom_id: u32,
) {
	let Some(atom) = (unsafe { table_entry(table_ptr_addr, table_count_addr, atom_id) }) else {
		return;
	};
	let loc_tag: u8 = unsafe { read(atom + ATOM_LOC_TAG) };
	if !is_turf_loc(loc_tag) {
		return;
	}
	let app_id: u32 = unsafe { read(atom + ATOM_APP_ID) };
	if movable_affects_sight(unsafe { appearance_sight_raw(g, app_id) }) {
		let cell_id: u32 = unsafe { read(atom + ATOM_LOC_DATA) };
		unsafe {
			CACHE.get_mut().mark_cell_dirty(cell_id);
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
	unsafe {
		maybe_dirty_unlinking_movable(g, g.atom_a_table_ptr, g.atom_a_table_count, obj_id);
	}
	OBJ_UNLINK_ORIG.load(Relaxed)
}

extern "C" fn on_mob_unlink(mob_id: u32) -> usize {
	let g = GLOBALS.get().expect("sight_cache globals initialized");
	unsafe {
		maybe_dirty_unlinking_movable(g, g.atom_b_table_ptr, g.atom_b_table_count, mob_id);
	}
	MOB_UNLINK_ORIG.load(Relaxed)
}

extern "C" fn on_map_resize() -> usize {
	// SAFETY: game thread only.
	unsafe {
		CACHE.get_mut().force_reset = true;
	}
	MAP_RESIZE_ORIG.load(Relaxed)
}

macro_rules! regparm3_prehook {
	($trampoline:ident, $handler:ident) => {
		#[unsafe(naked)]
		pub(super) unsafe extern "C" fn $trampoline() {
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
		pub(super) unsafe extern "C" fn $trampoline() {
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
pub(super) unsafe extern "C" fn turf_set_area_trampoline() {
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
pub(super) unsafe extern "C" fn map_resize_trampoline() {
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
