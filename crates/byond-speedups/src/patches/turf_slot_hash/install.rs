// SPDX-License-Identifier: MPL-2.0

//! Target resolution, stock byte verification, initial seeding, and detour
//! installation for `BYOND_SPEEDUPS_TURF_SLOT_HASH` (516.1687 Linux).

use super::{
	BugPrinterFn, GLOBALS, Globals, INSTALLED, MODE_TAG, ORIG_FREE, ORIG_FREE_TABLES, ORIG_INTERN,
	RefCheckedFn, STATE, TurfSlotGcFn, hook_cell_hash_tables_free, hook_turf_slot_free,
	hook_turf_slot_intern, read_record_key,
};
use crate::{
	byond::{NO_ID, read, write},
	code::{InstallCtx, Mode, detour, expect_mask, mode, operand, rel32_target},
};
use byond_catalog::linux::{RECORDER_CATALOG, SPEEDUPS_CATALOG, TRACY_CATALOG};
use std::{mem, sync::atomic::Ordering::Relaxed};

const STOCK_BUCKETS: usize = 1024;

// Verified on 516.1687 Linux (`0x312990`, `0x312710`, `0x30FD00`).
const INTERN_ENTRY_MASK: &str = "55 57 56 53 83 EC 1C 8B 6C 24 30";
const INTERN_REFS_MASK: &str =
	"89 F0 E8 ?? ?? ?? ?? 8B 7D 0C 89 F8 E8 ?? ?? ?? ?? A1 ?? ?? ?? ?? 8B 35 ?? ?? ?? ??";
const INTERN_CAP_MASK: &str = "8B 15 ?? ?? ?? ?? 39 C2";
const INTERN_INC_CHECKED_MASK: &str = "56 68 ?? ?? ?? ?? 50";
const INTERN_BUG_MASK: &str = "68 ?? ?? ?? ?? E8 ?? ?? ?? ??";

const FREE_ENTRY_MASK: &str = "55 57 56 53 83 EC 0C 8B 4C 24 20 81 F9 FF FF 00 00";
const FREE_REFS_MASK: &str = "89 D8 E8 ?? ?? ?? ?? 8B 46 0C E8 ?? ?? ?? ??";
const FREE_DEC_CHECKED_MASK: &str = "53 68 ?? ?? ?? ?? 50";

const FREE_TABLES_ENTRY_MASK: &str = "55 57 31 FF 56 53 83 EC 0C";

/// Installs the hash-table replacement for `turf_slot_intern` and
/// `turf_slot_free`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_TURF_SLOT_HASH")?;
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

	ctx.checked_byond("turf_slot_hash")?;

	let turf_slot_intern = ctx.resolve(SPEEDUPS_CATALOG, "turf_slot_intern")?;
	let turf_slot_free = ctx.resolve(SPEEDUPS_CATALOG, "turf_slot_free")?;
	let cell_hash_tables_free = ctx.resolve(SPEEDUPS_CATALOG, "cell_hash_tables_free")?;
	let turf_slot_intern_hash = ctx.resolve(SPEEDUPS_CATALOG, "turf_slot_intern_hash")?;
	let turf_slot_table = ctx.resolve(RECORDER_CATALOG, "turf_slot_table")?;
	let appearance_manager = ctx.resolve(RECORDER_CATALOG, "appearance_manager")?;
	let turf_slot_gc = ctx.resolve(TRACY_CATALOG, "turf_slot_gc")?;

	expect_mask(turf_slot_intern, INTERN_ENTRY_MASK, "turf_slot_intern")?;
	expect_mask(
		turf_slot_intern + 0xCA,
		INTERN_REFS_MASK,
		"turf_slot_intern refcount calls",
	)?;
	expect_mask(
		turf_slot_intern + 0x21F,
		INTERN_CAP_MASK,
		"turf_slot_intern capacity load",
	)?;
	expect_mask(
		turf_slot_intern + 0x2CF,
		INTERN_INC_CHECKED_MASK,
		"turf_slot_intern checked inc ref",
	)?;
	expect_mask(
		turf_slot_intern + 0x30E,
		INTERN_BUG_MASK,
		"turf_slot_intern cap bug printer",
	)?;

	expect_mask(turf_slot_free, FREE_ENTRY_MASK, "turf_slot_free")?;
	expect_mask(
		turf_slot_free + 0xAF,
		FREE_REFS_MASK,
		"turf_slot_free refcount calls",
	)?;
	expect_mask(
		turf_slot_free + 0x107,
		FREE_DEC_CHECKED_MASK,
		"turf_slot_free checked dec ref",
	)?;

	expect_mask(
		cell_hash_tables_free,
		FREE_TABLES_ENTRY_MASK,
		"cell_hash_tables_free",
	)?;

	ctx.pin_library()?;

	let appearance_inc_ref = rel32_target(turf_slot_intern + 0xCC);
	let appearance_list_inc_ref = rel32_target(turf_slot_intern + 0xD6);
	let turf_slot_free_count = operand(turf_slot_intern + 0xDC);
	let turf_slot_count = operand(turf_slot_intern + 0xE2);
	let turf_slot_capacity = operand(turf_slot_intern + 0x221);
	let appearance_inc_ref_checked = operand(turf_slot_intern + 0x2D1);
	let map_cells_str = operand(turf_slot_intern + 0x30F);
	let bug_printer = rel32_target(turf_slot_intern + 0x313);

	let appearance_dec_ref = rel32_target(turf_slot_free + 0xB1);
	let appearance_list_dec_ref = rel32_target(turf_slot_free + 0xB9);
	let appearance_dec_ref_checked = operand(turf_slot_free + 0x109);

	// SAFETY: all targets verified against 516.1687 Linux stock masks above.
	let globals = unsafe {
		Globals {
			mode: selected,
			turf_slot_table,
			turf_slot_count,
			turf_slot_capacity,
			turf_slot_free_count,
			appearance_manager,
			turf_slot_gc: mem::transmute::<usize, TurfSlotGcFn>(turf_slot_gc),
			appearance_inc_ref,
			appearance_inc_ref_checked: mem::transmute::<usize, RefCheckedFn>(
				appearance_inc_ref_checked,
			),
			appearance_list_inc_ref,
			appearance_dec_ref,
			appearance_dec_ref_checked: mem::transmute::<usize, RefCheckedFn>(
				appearance_dec_ref_checked,
			),
			appearance_list_dec_ref,
			bug_printer: mem::transmute::<usize, BugPrinterFn>(bug_printer),
			map_cells_str,
		}
	};
	let _ = GLOBALS.set(globals);

	// Seed our hash table and free-slot stack from whatever the `.dmb` load
	// already populated before `byond_speedups_init` ran.
	unsafe {
		let count = read::<u32>(turf_slot_count);
		let table = read::<usize>(turf_slot_table);
		let state = STATE.get_mut();
		state.map.clear();
		state.free_slots.clear();
		if count > 0 && table != 0 {
			state.map.reserve(count as usize);
			for slot in 0..count {
				if slot == NO_ID {
					continue;
				}
				let rec = read::<usize>(table + 4 * slot as usize);
				if rec == 0 {
					state.free_slots.push(slot);
				} else {
					let key = read_record_key(rec);
					state.map.entry(key).or_insert(slot);
				}
			}
		}
	}

	detour(
		turf_slot_intern,
		hook_turf_slot_intern as *const () as usize,
		&ORIG_INTERN,
		"turf_slot_intern",
	)?;
	detour(
		turf_slot_free,
		hook_turf_slot_free as *const () as usize,
		&ORIG_FREE,
		"turf_slot_free",
	)?;
	detour(
		cell_hash_tables_free,
		hook_cell_hash_tables_free as *const () as usize,
		&ORIG_FREE_TABLES,
		"cell_hash_tables_free",
	)?;

	// In `on` mode BYOND's 1,024-bucket array is no longer maintained. Empty it
	// so `byond-tracy`'s periodic bucket walk sees 0 chains instead of chasing
	// slots freed later by `turf_slot_gc`.
	if selected == Mode::On {
		for bucket in 0..STOCK_BUCKETS {
			unsafe { write::<u32>(turf_slot_intern_hash + 4 * bucket, NO_ID) };
		}
	}

	INSTALLED.store(1, Relaxed);
	Ok(())
}
