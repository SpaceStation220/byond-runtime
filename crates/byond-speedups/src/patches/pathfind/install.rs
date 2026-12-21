// SPDX-License-Identifier: MPL-2.0

//! Target resolution, stock-site verification, and detour installation for
//! `pathfind`.

use super::{
	AtomIsPixelFn, CoordsFromTurfFn, IterInitFn, IterNextFn, MobBlockedFn, ORIGINAL, ObjCanEnterFn,
	ShuffleDirsFn, TARGETS, Targets, Value, hook_pathfind,
};
use crate::code::{self, InstallCtx, JMP, Mode, detour, expect_mask, live, operand, rel32_target};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use std::mem;

/// `BYOND_SPEEDUPS_PATHFIND=on|check|off` (default `on`).
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let mode = code::mode("BYOND_SPEEDUPS_PATHFIND")?;
	if mode == Mode::Off {
		return Ok(());
	}
	ctx.checked_byond("pathfind")?;
	let pf = ctx.resolve(SPEEDUPS_CATALOG, "pathfind_step_dir")?;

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
	let appearance_manager = operand(pf + 0x008F + 1) as *const *const u8;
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
	let world_maxx = operand(turf_at_coords + 0x0007 + 3) as *const i16;
	let world_maxy = operand(turf_at_coords + 0x0023 + 3) as *const i16;
	let world_maxz = operand(turf_at_coords + 0x0048 + 3) as *const i16;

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
	let mob_count = operand(atom_is_pixel_addr + 0x0022 + 2) as *const u32;
	let mob_table = operand(atom_is_pixel_addr + 0x002E + 1) as *const *const *const Value;
	let obj_count = operand(atom_is_pixel_addr + 0x00E0 + 2) as *const u32;
	let obj_table = operand(atom_is_pixel_addr + 0x00E8 + 1) as *const *const *const Value;

	let owns_outer_zone = live(pf, 1)[0] == JMP;

	// SAFETY: each address was just resolved from a verified call site in
	// libbyond.so.
	let targets = unsafe {
		Targets {
			mode,
			owns_outer_zone,
			appearance_manager,
			shuffle_dirs: mem::transmute::<usize, ShuffleDirsFn>(shuffle_dirs_addr),
			coords_from_turf: mem::transmute::<usize, CoordsFromTurfFn>(coords_from_turf_addr),
			obj_can_enter: mem::transmute::<usize, ObjCanEnterFn>(obj_can_enter_addr),
			mob_blocked: mem::transmute::<usize, MobBlockedFn>(mob_blocked_addr),
			iter_init: mem::transmute::<usize, IterInitFn>(iter_init_addr),
			iter_next: mem::transmute::<usize, IterNextFn>(iter_next_addr),
			atom_is_pixel: mem::transmute::<usize, AtomIsPixelFn>(atom_is_pixel_addr),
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
	ctx.pin_library()?;
	detour(
		pf,
		hook_pathfind as *const () as usize,
		&ORIGINAL,
		"pathfind_step_dir",
	)?;
	Ok(())
}
