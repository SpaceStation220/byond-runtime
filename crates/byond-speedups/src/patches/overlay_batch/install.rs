// SPDX-License-Identifier: MPL-2.0

//! Target resolution, stock entry verification, and detour installation for
//! `overlay_batch`.

use super::{
	AppearanceInternFn, ColorMatrixCopyCtorFn, ColorMatrixDtorFn, GLOBALS, Globals, INSTALLED,
	MODE_TAG, ORIG_APPEND, ORIG_SUBTRACT, UpdateBoundsFn, ValueToAppFn, append_shim, subtract_shim,
};
use crate::code::{InstallCtx, Mode, detour, expect_mask, mode};
use byond_catalog::linux::{JIT_CATALOG, LIST_OPS_CATALOG, RECORDER_CATALOG, SPEEDUPS_CATALOG};
use std::{mem, sync::atomic::Ordering::Relaxed};

const APPEND_ENTRY_MASK: &str = "55 89 E5 57 56 53 83 EC ??";
const SUBTRACT_ENTRY_MASK: &str = "55 57 56 89 D6 53 89 C3";

/// Installs the batched overlay/underlay hooks on `list_append_all` and
/// `list_subtract_all`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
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

	let (module, _) = ctx.checked_byond("overlay_batch")?;

	let list_append_all = ctx.resolve(LIST_OPS_CATALOG, "list_append_all")?;
	let list_subtract_all = ctx.resolve(SPEEDUPS_CATALOG, "list_subtract_all")?;
	let list_table_ptr = ctx.resolve_from_ott("list_table_ptr")?;
	let image_table_ptr = ctx.resolve_from_ott("image_table_ptr")?;
	let byond_miscs = ctx.resolve(JIT_CATALOG, "byond_miscs")?;
	let byond_miscs_len = ctx.resolve(SPEEDUPS_CATALOG, "byond_miscs_len")?;
	let appearance_manager = ctx.resolve(RECORDER_CATALOG, "appearance_manager")?;
	let value_get_appearance_id = ctx.resolve(SPEEDUPS_CATALOG, "value_get_appearance_id")?;
	let overlay_resolve_value = ctx.resolve(SPEEDUPS_CATALOG, "overlay_resolve_value")?;
	let appearance_clear_dir_flag = ctx.resolve(SPEEDUPS_CATALOG, "appearance_clear_dir_flag")?;
	let misc_id_list_intern = ctx.resolve(SPEEDUPS_CATALOG, "misc_id_list_intern")?;
	let appearance_update_bounds = ctx.resolve(SPEEDUPS_CATALOG, "appearance_update_bounds")?;
	let appearance_intern = ctx.resolve(SPEEDUPS_CATALOG, "appearance_intern")?;
	let set_locs_appearance = ctx.resolve(SPEEDUPS_CATALOG, "set_locs_appearance")?;

	let color_matrix_copy_ctor = module
		.find_export(c"_ZN17SharedColorMatrixC1ERKS_")
		.ok_or_else(|| "overlay_batch: SharedColorMatrix copy ctor export not found".to_owned())?;
	let color_matrix_dtor = module
		.find_export(c"_ZN17SharedColorMatrixD1Ev")
		.ok_or_else(|| "overlay_batch: SharedColorMatrix dtor export not found".to_owned())?;

	expect_mask(list_append_all, APPEND_ENTRY_MASK, "list_append_all")?;
	expect_mask(list_subtract_all, SUBTRACT_ENTRY_MASK, "list_subtract_all")?;
	ctx.pin_library()?;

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
