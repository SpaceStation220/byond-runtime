// SPDX-License-Identifier: MPL-2.0

//! Target resolution, stock byte verification, and hook installation for
//! `sight_cache`.

use super::{
	AppearanceDecRefFn, GLOBALS, Globals, INSTALLED, MAP_RESIZE_ORIG, MOB_LINK_ORIG,
	MOB_UNLINK_ORIG, MODE_CHECK, MODE_LABEL, OBJ_LINK_ORIG, OBJ_UNLINK_ORIG, READ_PROPS_ORIG,
	SET_LOCS_APPEARANCE_ORIG, TURF_SET_AREA_ORIG, TurfIdIfTurfFn, TurfNotifyFn, TurfSightPropsFn,
	cache::server_view_calc_read_props_hook,
	hearers_skip::{
		SKIP_DUP_MEMSET, install_hearers_unseen_skip, wall_corner_alloc, wall_corner_free,
	},
	invalidation::{
		area_delete_dec_hook, area_delete_notify_hook, map_resize_trampoline, mob_link_trampoline,
		mob_unlink_trampoline, obj_link_trampoline, obj_unlink_trampoline,
		set_locs_appearance_trampoline, turf_replace_id_hook, turf_set_area_trampoline,
	},
};
use crate::code::{
	InstallCtx, Mode, detour, expect_mask, mode, point_call_at, rel32_target, write_code,
};
use byond_catalog::linux::{CENSUS_CATALOG, JIT_CATALOG, RECORDER_CATALOG, SPEEDUPS_CATALOG};
use std::{mem, sync::atomic::Ordering::Relaxed};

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

pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_SIGHT_CACHE")?;
	let _ = MODE_LABEL.set(selected.as_str());
	if selected == Mode::Off {
		return Ok(());
	}
	ctx.checked_byond("sight_cache")?;
	ctx.pin_library()?;

	let read_props = ctx.resolve(SPEEDUPS_CATALOG, "server_view_calc_read_props")?;
	let turf_sight_props_addr = ctx.resolve(SPEEDUPS_CATALOG, "turf_sight_props")?;
	let set_locs_appearance = ctx.resolve(SPEEDUPS_CATALOG, "set_locs_appearance")?;
	let turf_set_area = ctx.resolve(SPEEDUPS_CATALOG, "turf_set_area")?;
	let turf_replace = ctx.resolve(RECORDER_CATALOG, "turf_replace")?;
	let area_delete = ctx.resolve(SPEEDUPS_CATALOG, "area_delete")?;
	let obj_link = ctx.resolve(SPEEDUPS_CATALOG, "obj_link_to_loc")?;
	let mob_link = ctx.resolve(SPEEDUPS_CATALOG, "mob_link_to_loc")?;
	let obj_unlink = ctx.resolve(SPEEDUPS_CATALOG, "obj_unlink_from_loc")?;
	let mob_unlink = ctx.resolve(SPEEDUPS_CATALOG, "mob_unlink_from_loc")?;
	let map_resize = ctx.resolve(SPEEDUPS_CATALOG, "map_resize")?;
	let hearers_collect = ctx.resolve(SPEEDUPS_CATALOG, "hearers_collect_turf")?;
	let view_calc_compute = ctx.resolve(SPEEDUPS_CATALOG, "view_calc_compute")?;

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

	// SAFETY: addresses resolved and verified by `byond-catalog` +
	// `expect_mask`.
	let globals = Globals {
		appearance_manager: ctx.resolve(RECORDER_CATALOG, "appearance_manager")?,
		map_cell_count: ctx.resolve(JIT_CATALOG, "map_cell_count")?,
		map_cell_to_turf_slot: ctx.resolve(RECORDER_CATALOG, "map_cell_to_turf_slot")?,
		turf_slot_table: ctx.resolve(RECORDER_CATALOG, "turf_slot_table")?,
		area_table_ptr: ctx.resolve_from_ott("area_table_ptr")?,
		area_table_count: ctx.resolve(SPEEDUPS_CATALOG, "area_table_count")?,
		atom_a_table_ptr: ctx.resolve_from_ott("atom_a_table_ptr")?,
		atom_a_table_count: ctx.resolve(SPEEDUPS_CATALOG, "atom_a_table_count")?,
		atom_b_table_ptr: ctx.resolve_from_ott("atom_b_table_ptr")?,
		atom_b_table_count: ctx.resolve(SPEEDUPS_CATALOG, "atom_b_table_count")?,
		image_tracking_cell_flags: ctx.resolve(SPEEDUPS_CATALOG, "image_tracking_cell_flags")?,
		cell_image_tracking_buckets: ctx.resolve(CENSUS_CATALOG, "cell_image_tracking_buckets")?,
		cell_hash_bucket_mask: ctx.resolve(CENSUS_CATALOG, "cell_hash_bucket_mask")?,
		turf_sight_props: unsafe {
			mem::transmute::<usize, TurfSightPropsFn>(turf_sight_props_addr)
		},
		turf_id_if_turf: unsafe { mem::transmute::<usize, TurfIdIfTurfFn>(turf_id_if_turf_addr) },
		appearance_dec_ref: unsafe {
			mem::transmute::<usize, AppearanceDecRefFn>(appearance_dec_ref_addr)
		},
		turf_notify_clients: unsafe { mem::transmute::<usize, TurfNotifyFn>(turf_notify_addr) },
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

	install_hearers_unseen_skip(hearers_collect)?;

	point_call_at(scratch_alloc_site, wall_corner_alloc as *const () as usize)?;
	write_code(scratch_dup_memset_site, &SKIP_DUP_MEMSET)?;
	point_call_at(scratch_free_site, wall_corner_free as *const () as usize)?;

	INSTALLED.store(true, Relaxed);
	Ok(())
}
