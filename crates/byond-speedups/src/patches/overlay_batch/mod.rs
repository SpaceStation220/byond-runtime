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

mod batch;
mod byond_ops;
mod install;

use crate::code::Mode;
pub use install::install;
use std::{
	arch::naked_asm,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

const APP_OVERLAYS_MISC: usize = 0x38;
const APP_UNDERLAYS_MISC: usize = 0x3C;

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

/// Entry shim for `list_append_all` / `list_subtract_all`: forwards `(eax,
/// edx, [esp+4], [esp+8])` to `$handler`. If `$handler` returns `0` the fast
/// path handled it; otherwise it returns the trampoline address to tail-jump to
/// with no Rust frame left on the stack.
macro_rules! list_op_shim {
	($name:ident, $handler:ident) => {
		#[unsafe(naked)]
		unsafe extern "C" fn $name() {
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
				handler = sym $handler,
			);
		}
	};
}

list_op_shim!(append_shim, handle_append);
list_op_shim!(subtract_shim, handle_subtract);

unsafe fn handle_op(
	is_append: bool,
	orig: &AtomicUsize,
	lhs_tag: u32,
	lhs_data: u32,
	rhs_tag: u32,
	rhs_data: u32,
) -> usize {
	let Some(kind) = classify_lhs(lhs_tag as u8) else {
		return orig.load(Relaxed);
	};
	let Some(g) = GLOBALS.get() else {
		return orig.load(Relaxed);
	};
	// SAFETY: on the game thread with validated 516.1687 Linux globals.
	if unsafe {
		batch::run_batch(
			g,
			kind,
			is_append,
			lhs_tag as u8,
			lhs_data,
			rhs_tag as u8,
			rhs_data,
		)
	} {
		0
	} else {
		FALLBACKS.fetch_add(1, Relaxed);
		orig.load(Relaxed)
	}
}

/// Returns `0` when handled, or `ORIG_APPEND` to tail-jump to stock.
unsafe extern "C" fn handle_append(
	lhs_tag: u32,
	lhs_data: u32,
	rhs_tag: u32,
	rhs_data: u32,
) -> usize {
	unsafe { handle_op(true, &ORIG_APPEND, lhs_tag, lhs_data, rhs_tag, rhs_data) }
}

/// Returns `0` when handled, or `ORIG_SUBTRACT` to tail-jump to stock.
unsafe extern "C" fn handle_subtract(
	lhs_tag: u32,
	lhs_data: u32,
	rhs_tag: u32,
	rhs_data: u32,
) -> usize {
	unsafe { handle_op(false, &ORIG_SUBTRACT, lhs_tag, lhs_data, rhs_tag, rhs_data) }
}
