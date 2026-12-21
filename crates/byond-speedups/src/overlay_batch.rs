// SPDX-License-Identifier: MPL-2.0

//! Batched `overlays += list(...)`, `overlays -= list(...)`,
//! `underlays += list(...)`, and `underlays -= list(...)`.
//!
//! Stock `list_append_all` and `list_subtract_all` only have fast paths for
//! `/list` and `/alist`. For overlay and underlay targets they copy the
//! right-hand list and call `append_to_list` or `remove_from_list` once per
//! element, which allocates and copies the `byond_miscs` id array, interns it,
//! recursively recomputes appearance bounds over all overlays, interns a
//! throwaway appearance, and updates the owner atom on every single item.
//!
//! This hooks both entry points on 516.1687 Linux. When the left-hand side is
//! an overlay or underlay container and the right-hand side is a plain `/list`
//! whose elements can be resolved without raising a DM runtime error, it
//! resolves all elements up front, builds and interns the final `byond_miscs`
//! id array once, recomputes bounds once, interns the final appearance once,
//! and calls `set_locs_appearance` once. Any container or element shape that
//! might raise or run DM code tail-jumps to stock with no Rust frame on the
//! stack.

use crate::code::{
	Mode, byond_module, detour, expect_mask, mode, pin_library, require_checked_build, resolve,
};
use byond_catalog::linux::{
	CATALOG, JIT_CATALOG, LIST_OPS_CATALOG, RECORDER_CATALOG, SPEEDUPS_CATALOG,
};
use byond_scan::resolve_recipe;
use std::{
	arch::naked_asm,
	io::Write,
	mem, ptr, slice,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

const NO_ID: u32 = 0xFFFF;
const TAG_NULL: u8 = 0x00;
const TAG_TURF: u8 = 0x01;
const TAG_OBJ: u8 = 0x02;
const TAG_MOB: u8 = 0x03;
const TAG_AREA: u8 = 0x04;
const TAG_STRING: u8 = 0x06;
const TAG_MOB_TYPE: u8 = 0x08;
const TAG_OBJ_TYPE: u8 = 0x09;
const TAG_TURF_TYPE: u8 = 0x0A;
const TAG_AREA_TYPE: u8 = 0x0B;
const TAG_ICON: u8 = 0x0C;
const TAG_IMAGE: u8 = 0x0D;
const TAG_LIST: u8 = 0x0F;
const TAG_APPEARANCE: u8 = 0x3A;
const TAG_IMAGE_TYPE: u8 = 0x3F;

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

const APP_MGR_TABLE: usize = 0x40;
const APP_MGR_CAP: usize = 0x44;

const APP_SIZE: usize = 236;
const APP_TREE_TAG: usize = 0x18;
const APP_PAYLOAD_START: usize = 0x1C;
const APP_PAYLOAD_LEN: usize = 200;
const APP_OVERLAYS_MISC: usize = 0x38;
const APP_UNDERLAYS_MISC: usize = 0x3C;
const APP_FLAGS: usize = 0x48;
const APP_COLOR_MATRIX: usize = 0xE4;
const APP_REFCOUNT: usize = 0xE8;

const FLAG_DIR_SET: u32 = 0x200;
const FLAG_DIR_OVERRIDE: u32 = 0x20000;

const APPEND_ENTRY_MASK: &str = "55 89 E5 57 56 53 83 EC ??";
const SUBTRACT_ENTRY_MASK: &str = "55 57 56 89 D6 53 89 C3";

#[repr(C)]
#[derive(Clone, Copy)]
struct RawValue {
	tag: u32,
	data: u32,
}

#[repr(C)]
struct MiscRecord {
	len: u16,
	_pad: u16,
	refcount: u32,
	data: *mut u32,
}

type ValueToAppFn = unsafe extern "C" fn(u32, u32) -> u32;
type UpdateBoundsFn = unsafe extern "C" fn(*mut u8);
type AppearanceInternFn = unsafe extern "C" fn(*mut u8, *mut u8) -> u32;
type ColorMatrixCopyCtorFn = unsafe extern "C" fn(*mut u8, *const u8);
type ColorMatrixDtorFn = unsafe extern "C" fn(*mut u8);

struct Globals {
	mode: Mode,
	list_table_ptr: usize,
	list_table_count: usize,
	image_table_ptr: usize,
	image_table_count: usize,
	byond_miscs: usize,
	byond_miscs_len: usize,
	appearance_manager: usize,
	value_get_appearance_id: ValueToAppFn,
	overlay_resolve_value: ValueToAppFn,
	appearance_clear_dir_flag: usize,
	misc_id_list_intern: usize,
	appearance_update_bounds: UpdateBoundsFn,
	appearance_intern: AppearanceInternFn,
	set_locs_appearance: usize,
	color_matrix_copy_ctor: ColorMatrixCopyCtorFn,
	color_matrix_dtor: ColorMatrixDtorFn,
}

static GLOBALS: OnceLock<Globals> = OnceLock::new();
static ORIG_APPEND: AtomicUsize = AtomicUsize::new(0);
static ORIG_SUBTRACT: AtomicUsize = AtomicUsize::new(0);

static INSTALLED: AtomicU64 = AtomicU64::new(0);
static MODE_TAG: AtomicU64 = AtomicU64::new(0);
static ADD_HITS: AtomicU64 = AtomicU64::new(0);
static ADD_ITEMS: AtomicU64 = AtomicU64::new(0);
static SUB_HITS: AtomicU64 = AtomicU64::new(0);
static SUB_ITEMS: AtomicU64 = AtomicU64::new(0);
static FALLBACKS: AtomicU64 = AtomicU64::new(0);
static MISMATCHES: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
	Overlay,
	Underlay,
}

impl Kind {
	const fn misc_offset(self) -> usize {
		match self {
			Self::Overlay => APP_OVERLAYS_MISC,
			Self::Underlay => APP_UNDERLAYS_MISC,
		}
	}
}

#[inline]
const fn classify_lhs(tag: u8) -> Option<Kind> {
	match tag {
		0x32 | 0x34 | 0x36 | 0x38 | 0x40 => Some(Kind::Overlay),
		0x33 | 0x35 | 0x37 | 0x39 | 0x41 => Some(Kind::Underlay),
		_ => None,
	}
}

#[inline]
fn is_image_list_tag(tag: u8) -> bool {
	tag == 0x40 || tag == 0x41
}

/// Installs the batched overlay/underlay hooks on `list_append_all` and
/// `list_subtract_all`.
pub fn install() -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_OVERLAY_BATCH")?;
	MODE_TAG.store(
		match selected {
			Mode::Off => 0,
			Mode::On => 1,
			Mode::Check => 2,
		},
		Relaxed,
	);
	if selected == Mode::Off {
		return Ok(());
	}

	let (module, build) = byond_module()?;
	require_checked_build(build, "overlay_batch")?;

	let obj_type_table = resolve(&module, build, CATALOG, "obj_type_table")?;
	let resolve_from_ott = |name: &str| -> Result<usize, String> {
		let recipe = CATALOG
			.iter()
			.find(|r| r.name == name && r.versions.contains(build))
			.ok_or_else(|| format!("{name} has no recipe checked on 516.{build}"))?;
		resolve_recipe(&module, recipe, |dep| {
			(dep == "obj_type_table").then_some(obj_type_table)
		})
		.map_err(|err| format!("{name}: {err}"))
	};

	let list_append_all = resolve(&module, build, LIST_OPS_CATALOG, "list_append_all")?;
	let list_subtract_all = resolve(&module, build, SPEEDUPS_CATALOG, "list_subtract_all")?;
	let list_table_ptr = resolve_from_ott("list_table_ptr")?;
	let image_table_ptr = resolve_from_ott("image_table_ptr")?;
	let byond_miscs = resolve(&module, build, JIT_CATALOG, "byond_miscs")?;
	let byond_miscs_len = resolve(&module, build, SPEEDUPS_CATALOG, "byond_miscs_len")?;
	let appearance_manager = resolve(&module, build, RECORDER_CATALOG, "appearance_manager")?;
	let value_get_appearance_id =
		resolve(&module, build, SPEEDUPS_CATALOG, "value_get_appearance_id")?;
	let overlay_resolve_value = resolve(&module, build, SPEEDUPS_CATALOG, "overlay_resolve_value")?;
	let appearance_clear_dir_flag = resolve(
		&module,
		build,
		SPEEDUPS_CATALOG,
		"appearance_clear_dir_flag",
	)?;
	let misc_id_list_intern = resolve(&module, build, SPEEDUPS_CATALOG, "misc_id_list_intern")?;
	let appearance_update_bounds =
		resolve(&module, build, SPEEDUPS_CATALOG, "appearance_update_bounds")?;
	let appearance_intern = resolve(&module, build, SPEEDUPS_CATALOG, "appearance_intern")?;
	let set_locs_appearance = resolve(&module, build, SPEEDUPS_CATALOG, "set_locs_appearance")?;

	let color_matrix_copy_ctor = module
		.find_export(c"_ZN17SharedColorMatrixC1ERKS_")
		.ok_or_else(|| "overlay_batch: SharedColorMatrix copy ctor export not found".to_owned())?;
	let color_matrix_dtor = module
		.find_export(c"_ZN17SharedColorMatrixD1Ev")
		.ok_or_else(|| "overlay_batch: SharedColorMatrix dtor export not found".to_owned())?;

	expect_mask(list_append_all, APPEND_ENTRY_MASK, "list_append_all")?;
	expect_mask(list_subtract_all, SUBTRACT_ENTRY_MASK, "list_subtract_all")?;
	pin_library()?;

	// SAFETY: resolved entry points on checked build 516.1687 Linux with
	// signatures verified in IDA.
	let globals = unsafe {
		Globals {
			mode: selected,
			list_table_ptr,
			list_table_count: list_table_ptr - 4,
			image_table_ptr,
			image_table_count: image_table_ptr - 4,
			byond_miscs,
			byond_miscs_len,
			appearance_manager,
			value_get_appearance_id: mem::transmute::<usize, ValueToAppFn>(value_get_appearance_id),
			overlay_resolve_value: mem::transmute::<usize, ValueToAppFn>(overlay_resolve_value),
			appearance_clear_dir_flag,
			misc_id_list_intern,
			appearance_update_bounds: mem::transmute::<usize, UpdateBoundsFn>(
				appearance_update_bounds,
			),
			appearance_intern: mem::transmute::<usize, AppearanceInternFn>(appearance_intern),
			set_locs_appearance,
			color_matrix_copy_ctor: mem::transmute::<usize, ColorMatrixCopyCtorFn>(
				color_matrix_copy_ctor,
			),
			color_matrix_dtor: mem::transmute::<usize, ColorMatrixDtorFn>(color_matrix_dtor),
		}
	};
	let _ = GLOBALS.set(globals);

	detour(
		list_append_all,
		append_shim as *const () as usize,
		&ORIG_APPEND,
		"list_append_all",
	)?;
	detour(
		list_subtract_all,
		subtract_shim as *const () as usize,
		&ORIG_SUBTRACT,
		"list_subtract_all",
	)?;

	INSTALLED.store(1, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"overlay_batch_mode={mode_name} overlay_batch_installed={} overlay_batch_add_hits={} \
		 overlay_batch_add_items={} overlay_batch_sub_hits={} overlay_batch_sub_items={} \
		 overlay_batch_fallbacks={} overlay_batch_mismatches={}",
		INSTALLED.load(Relaxed),
		ADD_HITS.load(Relaxed),
		ADD_ITEMS.load(Relaxed),
		SUB_HITS.load(Relaxed),
		SUB_ITEMS.load(Relaxed),
		FALLBACKS.load(Relaxed),
		MISMATCHES.load(Relaxed),
	)
}

#[unsafe(naked)]
unsafe extern "C" fn append_shim() {
	naked_asm!(
		"push 0",
		"push ebp",
		"mov ebp, esp",
		"push edx",
		"push eax",
		"mov ecx, [ebp + 12]",
		"mov edx, [ebp + 16]",
		"and esp, -16",
		"sub esp, 16",
		"mov [esp], eax",
		"mov eax, [ebp - 4]",
		"mov [esp + 4], eax",
		"mov [esp + 8], ecx",
		"mov [esp + 12], edx",
		"call {handler}",
		"test eax, eax",
		"jnz 2f",
		"lea esp, [ebp - 8]",
		"add esp, 4",
		"pop edx",
		"pop ebp",
		"add esp, 4",
		"ret",
		"2:",
		"mov [ebp + 4], eax",
		"lea esp, [ebp - 8]",
		"pop eax",
		"pop edx",
		"pop ebp",
		"ret",
		handler = sym handle_append,
	);
}

#[unsafe(naked)]
unsafe extern "C" fn subtract_shim() {
	naked_asm!(
		"push 0",
		"push ebp",
		"mov ebp, esp",
		"push edx",
		"push eax",
		"mov ecx, [ebp + 12]",
		"mov edx, [ebp + 16]",
		"and esp, -16",
		"sub esp, 16",
		"mov [esp], eax",
		"mov eax, [ebp - 4]",
		"mov [esp + 4], eax",
		"mov [esp + 8], ecx",
		"mov [esp + 12], edx",
		"call {handler}",
		"test eax, eax",
		"jnz 2f",
		"lea esp, [ebp - 8]",
		"add esp, 4",
		"pop edx",
		"pop ebp",
		"add esp, 4",
		"ret",
		"2:",
		"mov [ebp + 4], eax",
		"lea esp, [ebp - 8]",
		"pop eax",
		"pop edx",
		"pop ebp",
		"ret",
		handler = sym handle_subtract,
	);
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
unsafe extern "C" fn call_set_locs_appearance(_target: usize, _tag: u32, _id: u32, _app_id: u32) {
	naked_asm!(
		"mov eax, [esp + 8]",
		"mov edx, [esp + 12]",
		"mov ecx, [esp + 16]",
		"jmp dword ptr [esp + 4]",
	);
}

#[unsafe(naked)]
unsafe extern "C" fn call_stock_list_op(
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

/// Returns `0` when handled, or `ORIG_APPEND` to tail-jump to stock.
unsafe extern "C" fn handle_append(
	lhs_tag: u32,
	lhs_data: u32,
	rhs_tag: u32,
	rhs_data: u32,
) -> usize {
	let Some(kind) = classify_lhs(lhs_tag as u8) else {
		return ORIG_APPEND.load(Relaxed);
	};
	let Some(g) = GLOBALS.get() else {
		return ORIG_APPEND.load(Relaxed);
	};
	// SAFETY: on the game thread with validated 516.1687 Linux globals.
	if unsafe {
		run_batch(
			g,
			kind,
			true,
			lhs_tag as u8,
			lhs_data,
			rhs_tag as u8,
			rhs_data,
		)
	} {
		0
	} else {
		FALLBACKS.fetch_add(1, Relaxed);
		ORIG_APPEND.load(Relaxed)
	}
}

/// Returns `0` when handled, or `ORIG_SUBTRACT` to tail-jump to stock.
unsafe extern "C" fn handle_subtract(
	lhs_tag: u32,
	lhs_data: u32,
	rhs_tag: u32,
	rhs_data: u32,
) -> usize {
	let Some(kind) = classify_lhs(lhs_tag as u8) else {
		return ORIG_SUBTRACT.load(Relaxed);
	};
	let Some(g) = GLOBALS.get() else {
		return ORIG_SUBTRACT.load(Relaxed);
	};
	// SAFETY: on the game thread with validated 516.1687 Linux globals.
	if unsafe {
		run_batch(
			g,
			kind,
			false,
			lhs_tag as u8,
			lhs_data,
			rhs_tag as u8,
			rhs_data,
		)
	} {
		0
	} else {
		FALLBACKS.fetch_add(1, Relaxed);
		ORIG_SUBTRACT.load(Relaxed)
	}
}

/// Returns `true` if the batch fast path handled the operation (or verified it
/// in `Check` mode), `false` if we must fall back to stock without mutating.
unsafe fn run_batch(
	g: &Globals,
	kind: Kind,
	is_append: bool,
	lhs_tag: u8,
	lhs_data: u32,
	rhs_tag: u8,
	rhs_data: u32,
) -> bool {
	if rhs_tag != TAG_LIST {
		return false;
	}

	// Read rhs `/list` directly; a missing/bad list must fall back so stock
	// raises `"bad list"`.
	let Some(rhs_slice) = (unsafe { read_plain_list(g, rhs_data) }) else {
		return false;
	};

	if rhs_slice.is_empty() {
		if is_append {
			ADD_HITS.fetch_add(1, Relaxed);
		} else {
			SUB_HITS.fetch_add(1, Relaxed);
		}
		if g.mode == Mode::Check {
			// Empty list is a pure no-op; verify stock agrees without touching
			// any throwing path.
			let orig = if is_append {
				ORIG_APPEND.load(Relaxed)
			} else {
				ORIG_SUBTRACT.load(Relaxed)
			};
			unsafe {
				call_stock_list_op(
					orig,
					u32::from(lhs_tag),
					lhs_data,
					u32::from(rhs_tag),
					rhs_data,
				);
			}
		}
		return true;
	}

	// If lhs is an image overlay/underlay (`0x40`/`0x41`) with an uncached
	// mutable block, `value_get_appearance_id` would call
	// `mutable_appearance_intern` which can raise on bad pending filters.
	if is_image_list_tag(lhs_tag) && !unsafe { image_safe_to_read(g, lhs_data) } {
		return false;
	}

	// Snapshot rhs elements and verify every element can be resolved without
	// raising a C++ exception before mutating anything.
	let mut raw_elems: Vec<(u8, u32)> = Vec::with_capacity(rhs_slice.len());
	for &val in rhs_slice {
		let tag = val.tag as u8;
		if !unsafe { elem_safe_to_resolve(g, tag, val.data) } {
			return false;
		}
		raw_elems.push((tag, val.data));
	}

	let owner_app_id = unsafe { (g.value_get_appearance_id)(u32::from(lhs_tag), lhs_data) };

	// Resolve every element to `(raw_id, norm_id)` matching `sub_315960` +
	// `sub_2DC690(id, 0)` before reading the current misc slice.
	let mut resolved: Vec<(u32, u32)> = Vec::with_capacity(raw_elems.len());
	for &(tag, data) in &raw_elems {
		let raw_id = unsafe { resolve_elem_id(g, tag, data) };
		let norm_id = unsafe { normalize_dir_flag(g, raw_id) };
		resolved.push((raw_id, norm_id));
	}

	// Re-fetch owner_app after resolving elements in case the appearance table
	// grew during interning.
	let Some(owner_app) = (unsafe { lookup_appearance(g, owner_app_id) }) else {
		if is_append {
			ADD_HITS.fetch_add(1, Relaxed);
		} else {
			SUB_HITS.fetch_add(1, Relaxed);
		}
		return true;
	};

	let misc_offset = kind.misc_offset();
	let old_misc_id = unsafe { *(owner_app.add(misc_offset) as *const u32) };
	let old_ids = unsafe { read_misc_ids(g, old_misc_id) };

	if is_append && old_ids.len() + raw_elems.len() > usize::from(u16::MAX) {
		return false;
	}

	let new_ids: Vec<u32>;
	let changed: bool;
	if is_append {
		let mut out = Vec::with_capacity(old_ids.len() + resolved.len());
		out.extend_from_slice(old_ids);
		for &(_, norm_id) in &resolved {
			out.push(norm_id);
		}
		new_ids = out;
		changed = true;
	} else {
		let mut out = old_ids.to_vec();
		let mut any = false;
		for &(raw_id, norm_id) in &resolved {
			if let Some(pos) = out.iter().rposition(|&id| id == norm_id) {
				out.remove(pos);
				any = true;
			} else if kind == Kind::Overlay
				&& raw_id != norm_id
				&& let Some(pos) = out.iter().rposition(|&id| id == raw_id)
			{
				out.remove(pos);
				any = true;
			}
		}
		new_ids = out;
		changed = any;
	}

	let new_app_id = if !changed {
		owner_app_id
	} else {
		let Some(new_misc_id) = (unsafe { intern_misc_ids(g, &new_ids) }) else {
			return false;
		};
		// Re-fetch owner_app in case interning grew the appearance table.
		let Some(owner_app) = (unsafe { lookup_appearance(g, owner_app_id) }) else {
			return true;
		};
		let cur_misc_id = unsafe { *(owner_app.add(misc_offset) as *const u32) };
		if new_misc_id == cur_misc_id {
			owner_app_id
		} else {
			unsafe { intern_appearance_with_misc(g, owner_app, misc_offset, new_misc_id) }
		}
	};

	if is_append {
		ADD_HITS.fetch_add(1, Relaxed);
		ADD_ITEMS.fetch_add(raw_elems.len() as u64, Relaxed);
	} else {
		SUB_HITS.fetch_add(1, Relaxed);
		SUB_ITEMS.fetch_add(raw_elems.len() as u64, Relaxed);
	}

	if g.mode == Mode::Check {
		let orig = if is_append {
			ORIG_APPEND.load(Relaxed)
		} else {
			ORIG_SUBTRACT.load(Relaxed)
		};
		unsafe {
			call_stock_list_op(
				orig,
				u32::from(lhs_tag),
				lhs_data,
				u32::from(rhs_tag),
				rhs_data,
			);
		}
		let stock_app_id = unsafe { (g.value_get_appearance_id)(u32::from(lhs_tag), lhs_data) };
		if new_app_id != stock_app_id {
			MISMATCHES.fetch_add(1, Relaxed);
			let op = if is_append { "append" } else { "subtract" };
			let _ = writeln!(
				std::io::stderr(),
				"byond-speedups: overlay_batch {op} mismatch lhs=({lhs_tag:#x},{lhs_data}) len={} \
				 before={owner_app_id} fast={new_app_id} stock={stock_app_id}",
				raw_elems.len(),
			);
		}
		return true;
	}

	if new_app_id != owner_app_id {
		unsafe {
			call_set_locs_appearance(
				g.set_locs_appearance,
				u32::from(lhs_tag),
				lhs_data,
				new_app_id,
			);
		}
	}
	true
}

unsafe fn read_plain_list(g: &Globals, list_id: u32) -> Option<&'static [RawValue]> {
	unsafe {
		let count = *(g.list_table_count as *const u32);
		if list_id >= count {
			return None;
		}
		let table = *(g.list_table_ptr as *const *const *const u8);
		if table.is_null() {
			return None;
		}
		let list = *table.add(list_id as usize);
		if list.is_null() {
			return None;
		}
		let len = *(list.add(LIST_LENGTH) as *const u32) as usize;
		if len == 0 {
			return Some(&[]);
		}
		let vec_ptr = *(list.add(LIST_VECTOR_PTR) as *const *const RawValue);
		if vec_ptr.is_null() {
			return Some(&[]);
		}
		Some(slice::from_raw_parts(vec_ptr, len))
	}
}

unsafe fn image_safe_to_read(g: &Globals, img_id: u32) -> bool {
	unsafe {
		let count = *(g.image_table_count as *const u32);
		if img_id >= count {
			return true;
		}
		let table = *(g.image_table_ptr as *const *const *const u8);
		if table.is_null() {
			return true;
		}
		let img = *table.add(img_id as usize);
		if img.is_null() {
			return true;
		}
		let block = *(img.add(IMAGE_MUTABLE_BLOCK) as *const *const u8);
		if block.is_null() {
			return true;
		}
		if *(block.add(MA_CACHED_APP_ID) as *const u32) != NO_ID {
			return true;
		}
		// Uncached mutable_appearance with no pending lists/filters only calls
		// `appearance_intern` and cannot raise a DM runtime error.
		*(block.add(MA_PENDING_UNDERLAYS) as *const u32) == NO_ID
			&& *(block.add(MA_PENDING_OVERLAYS) as *const u32) == NO_ID
			&& *(block.add(MA_PENDING_VERBS) as *const u32) == NO_ID
			&& *(block.add(MA_PENDING_VIS_CONTENTS) as *const u32) == NO_ID
			&& *(block.add(MA_PENDING_FILTERS) as *const u32) == NO_ID
	}
}

unsafe fn elem_safe_to_resolve(g: &Globals, tag: u8, data: u32) -> bool {
	match tag {
		TAG_APPEARANCE | TAG_NULL | TAG_TURF | TAG_OBJ | TAG_MOB | TAG_AREA | TAG_STRING
		| TAG_MOB_TYPE | TAG_OBJ_TYPE | TAG_TURF_TYPE | TAG_AREA_TYPE | TAG_ICON
		| TAG_IMAGE_TYPE => true,
		TAG_IMAGE => unsafe { image_safe_to_read(g, data) },
		_ => false,
	}
}

unsafe fn resolve_elem_id(g: &Globals, tag: u8, data: u32) -> u32 {
	match tag {
		TAG_APPEARANCE => data,
		TAG_NULL => NO_ID,
		TAG_IMAGE => unsafe {
			let count = *(g.image_table_count as *const u32);
			if data >= count {
				return NO_ID;
			}
			let table = *(g.image_table_ptr as *const *const *const u8);
			if table.is_null() {
				return NO_ID;
			}
			let img = *table.add(data as usize);
			if img.is_null() {
				return NO_ID;
			}
			let block = *(img.add(IMAGE_MUTABLE_BLOCK) as *const *const u8);
			if block.is_null() {
				return *(img.add(IMAGE_APP_ID) as *const u32);
			}
			let cached = *(block.add(MA_CACHED_APP_ID) as *const u32);
			if cached != NO_ID {
				return cached;
			}
			(g.overlay_resolve_value)(u32::from(tag), data)
		},
		_ => unsafe { (g.overlay_resolve_value)(u32::from(tag), data) },
	}
}

unsafe fn lookup_appearance(g: &Globals, app_id: u32) -> Option<*const u8> {
	unsafe {
		let mgr = *(g.appearance_manager as *const *const u8);
		if mgr.is_null() {
			return None;
		}
		let cap = *(mgr.add(APP_MGR_CAP) as *const u32);
		if app_id >= cap {
			return None;
		}
		let table = *(mgr.add(APP_MGR_TABLE) as *const *const *const u8);
		if table.is_null() {
			return None;
		}
		let app = *table.add(app_id as usize);
		if app.is_null() { None } else { Some(app) }
	}
}

unsafe fn normalize_dir_flag(g: &Globals, raw_id: u32) -> u32 {
	let Some(app) = (unsafe { lookup_appearance(g, raw_id) }) else {
		return raw_id;
	};
	let flags = unsafe { *(app.add(APP_FLAGS) as *const u32) };
	if (flags & FLAG_DIR_SET) != 0 && (flags & FLAG_DIR_OVERRIDE) == 0 {
		unsafe { call_appearance_clear_dir_flag(g.appearance_clear_dir_flag, raw_id, 0) }
	} else {
		raw_id
	}
}

unsafe fn read_misc_ids(g: &Globals, misc_id: u32) -> &'static [u32] {
	unsafe {
		let len = *(g.byond_miscs_len as *const u32);
		if misc_id >= len {
			return &[];
		}
		let table = *(g.byond_miscs as *const *const *const MiscRecord);
		if table.is_null() {
			return &[];
		}
		let rec = *table.add(misc_id as usize);
		if rec.is_null() {
			return &[];
		}
		let count = usize::from((*rec).len);
		if count == 0 || (*rec).data.is_null() {
			return &[];
		}
		slice::from_raw_parts((*rec).data, count)
	}
}

unsafe fn intern_misc_ids(g: &Globals, ids: &[u32]) -> Option<u32> {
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

unsafe fn intern_appearance_with_misc(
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
