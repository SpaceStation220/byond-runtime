// SPDX-License-Identifier: MPL-2.0

//! Target resolution, stock byte verification, initial seeding, and detour
//! installation for `BYOND_SPEEDUPS_APPEARANCE_HASH` (516.1687 Linux).

use super::{
	APP_ID_OFF, AppearanceCompareFn, GLOBALS, Globals, INSTALLED, MODE_TAG, ORIG_CLEAR,
	ORIG_FIND_INSERT, ORIG_INSERT_DUP, ORIG_RELEASE, STATE, hash_appearance, hook_clear,
	hook_find_insert, hook_insert_dup, hook_release,
};
use crate::{
	byond::{APP_MGR_CAP, APP_MGR_TABLE, read},
	code::{InstallCtx, Mode, detour, expect_mask, mode, rel32_target},
};
use byond_catalog::linux::{RECORDER_CATALOG, SPEEDUPS_CATALOG};
use std::{mem, sync::atomic::Ordering::Relaxed};

// Verified on 516.1687 Linux (`0x417B60`, `0x419B20`, `0x41A940`, `0x41A620`,
// `0x419390`).
const INTERN_CALL_FIND_INSERT_MASK: &str = "FF 75 0C 57 E8 ?? ?? ?? ?? 83 C4 10";
const INTERN_CALL_RELEASE_MASK: &str = "53 57 E8 ?? ?? ?? ?? 83 C4 10";
const INTERN_CALL_INSERT_DUP_MASK: &str = "FF 75 0C 57 E8 ?? ?? ?? ?? 89 C3";
const FIND_INSERT_ENTRY_MASK: &str = "55 57 56 53 83 EC 0C 8B 7C 24 20 8B 6C 24 24";
const FIND_INSERT_CALL_CMP_MASK: &str = "53 55 E8 ?? ?? ?? ?? 83 C4 10";
const INSERT_DUP_ENTRY_MASK: &str = "55 57 56 53 83 EC 14 8B 74 24 28";
const RELEASE_ENTRY_MASK: &str = "57 31 D2 56 53 8B 44 24 14 8B 5C 24 10";
const CLEAR_ENTRY_MASK: &str = "55 57 56 53 83 EC 1C 8B 5C 24 30";

/// Installs the shadow hash table for `appearance_intern`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_APPEARANCE_HASH")?;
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

	ctx.checked_byond("appearance_hash")?;

	let appearance_intern = ctx.resolve(SPEEDUPS_CATALOG, "appearance_intern")?;
	let appearance_tree_clear = ctx.resolve(SPEEDUPS_CATALOG, "appearance_tree_clear")?;
	let appearance_manager = ctx.resolve(RECORDER_CATALOG, "appearance_manager")?;

	expect_mask(
		appearance_intern + 0x19,
		INTERN_CALL_FIND_INSERT_MASK,
		"appearance_intern find_or_insert call",
	)?;
	expect_mask(
		appearance_intern + 0x6E,
		INTERN_CALL_RELEASE_MASK,
		"appearance_intern release call",
	)?;
	expect_mask(
		appearance_intern + 0x12A,
		INTERN_CALL_INSERT_DUP_MASK,
		"appearance_intern insert_dup call",
	)?;

	let find_insert = rel32_target(appearance_intern + 0x1D);
	let slot_release = rel32_target(appearance_intern + 0x70);
	let insert_dup = rel32_target(appearance_intern + 0x12E);

	expect_mask(
		find_insert,
		FIND_INSERT_ENTRY_MASK,
		"appearance_tree_find_insert",
	)?;
	expect_mask(
		find_insert + 0x32,
		FIND_INSERT_CALL_CMP_MASK,
		"appearance_tree_find_insert compare call",
	)?;
	expect_mask(
		insert_dup,
		INSERT_DUP_ENTRY_MASK,
		"appearance_tree_insert_dup",
	)?;
	expect_mask(slot_release, RELEASE_ENTRY_MASK, "appearance_slot_release")?;
	expect_mask(
		appearance_tree_clear,
		CLEAR_ENTRY_MASK,
		"appearance_tree_clear",
	)?;

	let compare = rel32_target(find_insert + 0x34);

	ctx.pin_library()?;

	// SAFETY: `compare` verified via stock mask above.
	let globals = Globals {
		mode: selected,
		appearance_manager,
		compare: unsafe { mem::transmute::<usize, AppearanceCompareFn>(compare) },
	};
	let _ = GLOBALS.set(globals);

	// Seed any appearances already interned before `byond_speedups_init` ran.
	unsafe {
		let mgr = read::<usize>(appearance_manager);
		let state = STATE.get_mut();
		state.clear();
		if mgr != 0 {
			let cap = read::<u32>(mgr + APP_MGR_CAP);
			let table = read::<usize>(mgr + APP_MGR_TABLE);
			if cap > 0 && table != 0 {
				state.reserve(cap as usize);
				for id in 0..cap {
					let node = read::<usize>(table + 4 * id as usize);
					if node == 0 {
						continue;
					}
					if let Some(hash) = hash_appearance(node) {
						let node_id = read::<u32>(node + APP_ID_OFF);
						state.insert(hash, node_id, node);
					}
				}
			}
		}
	}

	detour(
		find_insert,
		hook_find_insert as *const () as usize,
		&ORIG_FIND_INSERT,
		"appearance_tree_find_insert",
	)?;
	detour(
		insert_dup,
		hook_insert_dup as *const () as usize,
		&ORIG_INSERT_DUP,
		"appearance_tree_insert_dup",
	)?;
	detour(
		slot_release,
		hook_release as *const () as usize,
		&ORIG_RELEASE,
		"appearance_slot_release",
	)?;
	detour(
		appearance_tree_clear,
		hook_clear as *const () as usize,
		&ORIG_CLEAR,
		"appearance_tree_clear",
	)?;

	INSTALLED.store(1, Relaxed);
	Ok(())
}
