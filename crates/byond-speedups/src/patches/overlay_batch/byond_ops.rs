// SPDX-License-Identifier: MPL-2.0

//! Low-level BYOND list, image, misc-id-array, and appearance helpers plus
//! `regparm` call wrappers for `overlay_batch`.

use super::Globals;
use crate::byond::{
	APP_FLAGS, NO_ID, TAG_APPEARANCE, TAG_AREA, TAG_AREA_TYPE, TAG_ICON, TAG_IMAGE, TAG_IMAGE_TYPE,
	TAG_MOB, TAG_MOB_TYPE, TAG_NULL, TAG_OBJ, TAG_OBJ_TYPE, TAG_STRING, TAG_TURF, TAG_TURF_TYPE,
	lookup_appearance, read, table_entry,
};
use std::{arch::naked_asm, mem, ptr, slice};

// Offsets verified on 516.1687 Linux.
const LIST_VECTOR_PTR: usize = 0x00;
const LIST_LENGTH: usize = 0x0C;

const IMAGE_APP_ID: usize = 0x00;
const IMAGE_MUTABLE_BLOCK: usize = 0x34;

const MA_PENDING_UNDERLAYS: usize = 236;
const MA_PENDING_OVERLAYS: usize = 240;
const MA_PENDING_VERBS: usize = 244;
const MA_PENDING_VIS_CONTENTS: usize = 248;
const MA_PENDING_FILTERS: usize = 252;
const MA_CACHED_APP_ID: usize = 256;

const APP_SIZE: usize = 236;
const APP_TREE_TAG: usize = 0x18;
const APP_PAYLOAD_START: usize = 0x1C;
const APP_PAYLOAD_LEN: usize = 200;
const APP_COLOR_MATRIX: usize = 0xE4;
const APP_REFCOUNT: usize = 0xE8;

const FLAG_DIR_SET: u32 = 0x200;
const FLAG_DIR_OVERRIDE: u32 = 0x20000;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct RawValue {
	pub tag: u32,
	pub data: u32,
}

#[repr(C)]
struct MiscRecord {
	len: u16,
	_pad: u16,
	refcount: u32,
	data: *mut u32,
}

#[unsafe(naked)]
unsafe extern "C" fn call_misc_id_list_intern(_target: usize, _rec: *mut MiscRecord) -> u32 {
	naked_asm!("mov ecx, [esp + 4]", "mov eax, [esp + 8]", "jmp ecx",);
}

#[unsafe(naked)]
unsafe extern "C" fn call_appearance_clear_dir_flag(_target: usize, _id: u32, _dir: u32) -> u32 {
	naked_asm!(
		"mov ecx, [esp + 4]",
		"mov eax, [esp + 8]",
		"mov edx, [esp + 12]",
		"jmp ecx",
	);
}

#[unsafe(naked)]
pub(super) unsafe extern "C" fn call_set_locs_appearance(
	_target: usize,
	_tag: u32,
	_id: u32,
	_app_id: u32,
) {
	naked_asm!(
		"mov eax, [esp + 8]",
		"mov edx, [esp + 12]",
		"mov ecx, [esp + 16]",
		"jmp dword ptr [esp + 4]",
	);
}

#[unsafe(naked)]
pub(super) unsafe extern "C" fn call_stock_list_op(
	_target: usize,
	_lhs_tag: u32,
	_lhs_data: u32,
	_rhs_tag: u32,
	_rhs_data: u32,
) -> u32 {
	naked_asm!(
		"push ebp",
		"mov ebp, esp",
		"and esp, -16",
		"sub esp, 8",
		"push dword ptr [ebp + 24]",
		"push dword ptr [ebp + 20]",
		"mov eax, [ebp + 12]",
		"mov edx, [ebp + 16]",
		"call dword ptr [ebp + 8]",
		"mov esp, ebp",
		"pop ebp",
		"ret",
	);
}

pub(super) unsafe fn read_plain_list(g: &Globals, list_id: u32) -> Option<&'static [RawValue]> {
	unsafe {
		let list = table_entry(g.list_table_ptr, g.list_table_count, list_id)?;
		let len = read::<u32>(list + LIST_LENGTH) as usize;
		if len == 0 {
			return Some(&[]);
		}
		let vec_ptr = read::<usize>(list + LIST_VECTOR_PTR) as *const RawValue;
		if vec_ptr.is_null() {
			return Some(&[]);
		}
		Some(slice::from_raw_parts(vec_ptr, len))
	}
}

pub(super) unsafe fn image_safe_to_read(g: &Globals, img_id: u32) -> bool {
	unsafe {
		let Some(img) = table_entry(g.image_table_ptr, g.image_table_count, img_id) else {
			return true;
		};
		let block = read::<usize>(img + IMAGE_MUTABLE_BLOCK);
		if block == 0 {
			return true;
		}
		if read::<u32>(block + MA_CACHED_APP_ID) != NO_ID {
			return true;
		}
		// Uncached mutable_appearance with no pending lists/filters only calls
		// `appearance_intern` and cannot raise a DM runtime error.
		read::<u32>(block + MA_PENDING_UNDERLAYS) == NO_ID
			&& read::<u32>(block + MA_PENDING_OVERLAYS) == NO_ID
			&& read::<u32>(block + MA_PENDING_VERBS) == NO_ID
			&& read::<u32>(block + MA_PENDING_VIS_CONTENTS) == NO_ID
			&& read::<u32>(block + MA_PENDING_FILTERS) == NO_ID
	}
}

pub(super) unsafe fn elem_safe_to_resolve(g: &Globals, tag: u8, data: u32) -> bool {
	match tag {
		TAG_APPEARANCE | TAG_NULL | TAG_TURF | TAG_OBJ | TAG_MOB | TAG_AREA | TAG_STRING
		| TAG_MOB_TYPE | TAG_OBJ_TYPE | TAG_TURF_TYPE | TAG_AREA_TYPE | TAG_ICON
		| TAG_IMAGE_TYPE => true,
		TAG_IMAGE => unsafe { image_safe_to_read(g, data) },
		_ => false,
	}
}

pub(super) unsafe fn resolve_elem_id(g: &Globals, tag: u8, data: u32) -> u32 {
	match tag {
		TAG_APPEARANCE => data,
		TAG_NULL => NO_ID,
		TAG_IMAGE => unsafe {
			let Some(img) = table_entry(g.image_table_ptr, g.image_table_count, data) else {
				return NO_ID;
			};
			let block = read::<usize>(img + IMAGE_MUTABLE_BLOCK);
			if block == 0 {
				return read::<u32>(img + IMAGE_APP_ID);
			}
			let cached = read::<u32>(block + MA_CACHED_APP_ID);
			if cached != NO_ID {
				return cached;
			}
			(g.overlay_resolve_value)(u32::from(tag), data)
		},
		_ => unsafe { (g.overlay_resolve_value)(u32::from(tag), data) },
	}
}

pub(super) unsafe fn normalize_dir_flag(g: &Globals, raw_id: u32) -> u32 {
	let Some(app) = (unsafe { lookup_appearance(g.appearance_manager, raw_id) }) else {
		return raw_id;
	};
	let flags = unsafe { read::<u32>(app + APP_FLAGS) };
	if (flags & FLAG_DIR_SET) != 0 && (flags & FLAG_DIR_OVERRIDE) == 0 {
		unsafe { call_appearance_clear_dir_flag(g.appearance_clear_dir_flag, raw_id, 0) }
	} else {
		raw_id
	}
}

pub(super) unsafe fn read_misc_ids(g: &Globals, misc_id: u32) -> &'static [u32] {
	unsafe {
		let Some(rec) = table_entry(g.byond_miscs, g.byond_miscs_len, misc_id) else {
			return &[];
		};
		let rec = rec as *const MiscRecord;
		let count = usize::from((*rec).len);
		if count == 0 || (*rec).data.is_null() {
			return &[];
		}
		slice::from_raw_parts((*rec).data, count)
	}
}

pub(super) unsafe fn intern_misc_ids(g: &Globals, ids: &[u32]) -> Option<u32> {
	if ids.is_empty() {
		return Some(NO_ID);
	}
	unsafe {
		let rec = libc::malloc(mem::size_of::<MiscRecord>()) as *mut MiscRecord;
		if rec.is_null() {
			return None;
		}
		let buf = libc::malloc(mem::size_of_val(ids)) as *mut u32;
		if buf.is_null() {
			libc::free(rec as *mut libc::c_void);
			return None;
		}
		ptr::copy_nonoverlapping(ids.as_ptr(), buf, ids.len());
		(*rec).len = ids.len() as u16;
		(*rec)._pad = 0;
		(*rec).refcount = 0;
		(*rec).data = buf;
		Some(call_misc_id_list_intern(g.misc_id_list_intern, rec))
	}
}

pub(super) unsafe fn intern_appearance_with_misc(
	g: &Globals,
	owner_app: *const u8,
	misc_offset: usize,
	new_misc_id: u32,
) -> u32 {
	#[repr(C, align(16))]
	struct Candidate([u8; APP_SIZE]);

	let mut cand = Candidate([0u8; APP_SIZE]);
	let base = cand.0.as_mut_ptr();
	unsafe {
		*(base.add(APP_TREE_TAG) as *mut i16) = -1;
		ptr::copy_nonoverlapping(
			owner_app.add(APP_PAYLOAD_START),
			base.add(APP_PAYLOAD_START),
			APP_PAYLOAD_LEN,
		);
		(g.color_matrix_copy_ctor)(base.add(APP_COLOR_MATRIX), owner_app.add(APP_COLOR_MATRIX));
		*(base.add(APP_REFCOUNT) as *mut u32) = 0;
		*(base.add(misc_offset) as *mut u32) = new_misc_id;

		(g.appearance_update_bounds)(base);
		let mgr = *(g.appearance_manager as *const *mut u8);
		let new_app_id = (g.appearance_intern)(mgr, base);
		(g.color_matrix_dtor)(base.add(APP_COLOR_MATRIX));
		new_app_id
	}
}
