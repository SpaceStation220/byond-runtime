// SPDX-License-Identifier: MPL-2.0

//! Target resolution, stock byte verification, initial seeding, and hook
//! installation for `BYOND_SPEEDUPS_CLIENT_NOTIFY` (516.1687 Linux).

use super::{
	ClientByIndexFn, ClientValueSetFindFn, GLOBALS, Globals, INSTALLED, ImageBuildPacketFn,
	MODE_TAG, NotifyState, ORIG_SCREEN_FLAG, ORIG_SET_CLEAR, ORIG_SET_INSERT, ORIG_SET_REMOVE,
	ORIG_SET_TAKE, STATE, hook_image_notify, hook_set_clear, hook_set_insert_node, hook_set_remove,
	hook_set_take, trampoline_screen_flag,
};
use crate::{
	GameThreadCell,
	code::{
		InstallCtx, JMP, Mode, StubPage, detour, expect_mask, mode, operand, rel32_target,
		write_rel32_branch,
	},
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use std::{mem, sync::atomic::Ordering::Relaxed};

// Verified on 516.1687 Linux (`0x2DB800`, `0x359C50`, `0x42E060`, `0x42CF80`,
// `0x42D040`, `0x42D0E0`).
const SCREEN_FLAG_ENTRY_MASK: &str = "55 66 0F 6E C0 66 0F 6E CA 57 66 0F 62 C1 56 53 83 EC 2C";
const SCREEN_FLAG_APP_MGR_MASK: &str = "A1 ?? ?? ?? ?? 0F 29 04 24 3B 48 44";
const SCREEN_FLAG_CLIENT_CNT_MASK: &str = "66 83 3D ?? ?? ?? ?? 00 74";
const SCREEN_FLAG_CLIENT_BY_IDX_MASK: &str = "50 E8 ?? ?? ?? ?? 83 C4 10 89 C3";
const SCREEN_FLAG_SET_FIND_MASK: &str = "50 E8 ?? ?? ?? ?? 83 C4 10 85 C0";

// Patch point inside `image_notify_clients` at `+0x0A` (past
// `replay-recorder`'s 5-byte entry detour at `+0x00`).
const IMAGE_NOTIFY_PATCH_OFF: usize = 0x0A;
const IMAGE_NOTIFY_PATCH_LEN: usize = 7;
const IMAGE_NOTIFY_RESUME_OFF: usize = 0x11;
const IMAGE_NOTIFY_EPILOGUE_OFF: usize = 0xAE;
const IMAGE_NOTIFY_PATCH_BYTES: [u8; 7] = [0x8D, 0x44, 0x24, 0x18, 0x83, 0xEC, 0x04];
const IMAGE_NOTIFY_BUILD_MASK: &str = "53 E8 ?? ?? ?? ?? B8 35 00 00 00";
const IMAGE_NOTIFY_BUF_MASK: &str = "66 A3 ?? ?? ?? ?? 74";
const IMAGE_NOTIFY_SEND_MASK: &str = "E8 ?? ?? ?? ?? 83 8B 98 00 00 00 08";
const IMAGE_NOTIFY_EPILOGUE_MASK: &str = "83 C4 20 5B 5E 5F C3";

const SET_INSERT_ENTRY_MASK: &str = "55 57 56 53 83 EC 14 8B 74 24 28";
const SET_REMOVE_ENTRY_MASK: &str = "56 53 83 EC 44 8B 74 24 50";
const SET_TAKE_ENTRY_MASK: &str = "56 53 83 EC 34 8B 74 24 40";
const SET_CLEAR_ENTRY_MASK: &str = "55 57 56 53 83 EC 2C 8B 74 24 40";

/// Installs the `client.screen` / `client.images` reverse index.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_CLIENT_NOTIFY")?;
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

	ctx.checked_byond("client_notify")?;

	let screen_flag = ctx.resolve(SPEEDUPS_CATALOG, "clients_flag_screen_atom_changed")?;
	let image_notify = ctx.resolve(SPEEDUPS_CATALOG, "image_notify_clients")?;
	let set_insert = ctx.resolve(SPEEDUPS_CATALOG, "client_value_set_insert_node")?;
	let set_remove = ctx.resolve(SPEEDUPS_CATALOG, "client_value_set_remove")?;
	let set_take = ctx.resolve(SPEEDUPS_CATALOG, "client_value_set_take")?;
	let set_clear = ctx.resolve(SPEEDUPS_CATALOG, "client_value_set_clear")?;

	expect_mask(
		screen_flag,
		SCREEN_FLAG_ENTRY_MASK,
		"clients_flag_screen_atom_changed",
	)?;
	expect_mask(
		screen_flag + 0x13,
		SCREEN_FLAG_APP_MGR_MASK,
		"clients_flag_screen_atom_changed appearance_manager",
	)?;
	expect_mask(
		screen_flag + 0x40,
		SCREEN_FLAG_CLIENT_CNT_MASK,
		"clients_flag_screen_atom_changed client_table_count",
	)?;
	expect_mask(
		screen_flag + 0x56,
		SCREEN_FLAG_CLIENT_BY_IDX_MASK,
		"clients_flag_screen_atom_changed client_by_index",
	)?;
	expect_mask(
		screen_flag + 0x98,
		SCREEN_FLAG_SET_FIND_MASK,
		"clients_flag_screen_atom_changed set_find",
	)?;

	expect_mask(
		image_notify + IMAGE_NOTIFY_PATCH_OFF,
		"8D 44 24 18 83 EC 04",
		"image_notify_clients patch site (+0x0A)",
	)?;
	expect_mask(
		image_notify + 0x25,
		IMAGE_NOTIFY_BUILD_MASK,
		"image_notify_clients packet builder",
	)?;
	expect_mask(
		image_notify + 0x3B,
		IMAGE_NOTIFY_BUF_MASK,
		"image_notify_clients packet buffer",
	)?;
	expect_mask(
		image_notify + 0x99,
		IMAGE_NOTIFY_SEND_MASK,
		"image_notify_clients send call",
	)?;
	expect_mask(
		image_notify + IMAGE_NOTIFY_EPILOGUE_OFF,
		IMAGE_NOTIFY_EPILOGUE_MASK,
		"image_notify_clients epilogue",
	)?;

	expect_mask(
		set_insert,
		SET_INSERT_ENTRY_MASK,
		"client_value_set_insert_node",
	)?;
	expect_mask(set_remove, SET_REMOVE_ENTRY_MASK, "client_value_set_remove")?;
	expect_mask(set_take, SET_TAKE_ENTRY_MASK, "client_value_set_take")?;
	expect_mask(set_clear, SET_CLEAR_ENTRY_MASK, "client_value_set_clear")?;

	ctx.pin_library()?;

	let appearance_manager = operand(screen_flag + 0x14);
	let client_table_count = operand(screen_flag + 0x43);
	let client_by_index = rel32_target(screen_flag + 0x57);
	let set_find = rel32_target(screen_flag + 0x99);

	let image_build_packet = rel32_target(image_notify + 0x26);
	let image_packet_buf = operand(image_notify + 0x3D);
	let image_send_to_client = rel32_target(image_notify + 0x99);

	// SAFETY: all targets verified against 516.1687 Linux stock masks above.
	let globals = unsafe {
		Globals {
			mode: selected,
			appearance_manager,
			client_table_count,
			client_by_index: mem::transmute::<usize, ClientByIndexFn>(client_by_index),
			set_find: mem::transmute::<usize, ClientValueSetFindFn>(set_find),
			image_build_packet: mem::transmute::<usize, ImageBuildPacketFn>(image_build_packet),
			image_packet_buf,
			image_send_to_client,
		}
	};
	let _ = GLOBALS.set(globals);
	let _ = STATE.set(GameThreadCell::new(NotifyState::new()));

	// Seed any clients already connected before `byond_speedups_init` ran.
	let g = GLOBALS.get().expect("client_notify globals initialized");
	unsafe {
		STATE
			.get()
			.expect("client_notify state")
			.get_mut()
			.seed_all(g)
	};

	// Build the `image_notify_clients + 0x0A` stub before patching any code:
	//   push ebx
	//   mov eax, hook_image_notify
	//   call eax
	//   add esp, 4
	//   test eax, eax
	//   jz +5                    ; 0 -> run stock (`Mode::Check`)
	//   jmp epilogue             ; 1 -> handled (`Mode::On`)
	//   <original 7 bytes>
	//   jmp resume
	let mut stubs = StubPage::new()?;
	let hook_addr = (hook_image_notify as *const () as usize as u32).to_le_bytes();
	let epilogue_addr = image_notify + IMAGE_NOTIFY_EPILOGUE_OFF;
	let resume_addr = image_notify + IMAGE_NOTIFY_RESUME_OFF;
	let stub_start = stubs.push_code(&[&[0x53, 0xB8], &hook_addr, &[
		0xFF, 0xD0, 0x83, 0xC4, 0x04, 0x85, 0xC0, 0x74, 0x05,
	]]);
	let _ = stubs.push(&[], epilogue_addr);
	let _ = stubs.push(&[&IMAGE_NOTIFY_PATCH_BYTES], resume_addr);
	stubs.finish()?;

	detour(
		set_insert,
		hook_set_insert_node as *const () as usize,
		&ORIG_SET_INSERT,
		"client_value_set_insert_node",
	)?;
	detour(
		set_remove,
		hook_set_remove as *const () as usize,
		&ORIG_SET_REMOVE,
		"client_value_set_remove",
	)?;
	detour(
		set_take,
		hook_set_take as *const () as usize,
		&ORIG_SET_TAKE,
		"client_value_set_take",
	)?;
	detour(
		set_clear,
		hook_set_clear as *const () as usize,
		&ORIG_SET_CLEAR,
		"client_value_set_clear",
	)?;
	detour(
		screen_flag,
		trampoline_screen_flag as *const () as usize,
		&ORIG_SCREEN_FLAG,
		"clients_flag_screen_atom_changed",
	)?;
	write_rel32_branch(
		image_notify + IMAGE_NOTIFY_PATCH_OFF,
		JMP,
		stub_start,
		IMAGE_NOTIFY_PATCH_LEN,
	)?;

	INSTALLED.store(1, Relaxed);
	Ok(())
}
