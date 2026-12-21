// SPDX-License-Identifier: MPL-2.0

//! Hook installation for `BYOND_SPEEDUPS_ICON_EXTRACT` (516.1687 Linux).

use super::{
	ExtractIconFn, FrameDtorFn, GLOBALS, Globals, GraphicAllocFramesFn, GraphicDtorFn,
	GraphicSortFn, INSTALLED, IconAllocGraphicsFn, IconAssignFn, IconClearFn, IconCopyCtorFn,
	IconDtorFn, IconMetricFn, IconOpsEvalFn, MODE_TAG, MaterializeSlotFn, ORIG_EXTRACT_ICON,
	ORIG_ICON_OPS_EVAL, OpDeleteFn, OpNewFn, hook_extract_icon, hook_icon_ops_eval,
	hook_materialize_and_extract_slot, hook_new_icon_extract,
};
use crate::code::{self, InstallCtx, Mode, expect_mask, rel32, write_code};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use byond_scan::Module;
use retour::RawDetour;
use std::{ffi::CStr, mem, sync::atomic::Ordering::Relaxed};

const EXTRACT_ICON_EXPORT: &CStr = c"_Z11extractIconP6DMIconPKciii";
const ICON_CLEAR_EXPORT: &CStr = c"_ZN6DMIcon5clearEv";
const ICON_ASSIGN_EXPORT: &CStr = c"_ZN6DMIconaSERKS_";
const ICON_COPY_CTOR_EXPORT: &CStr = c"_ZN6DMIconC1ERKS_";
const ICON_DTOR_EXPORT: &CStr = c"_ZN6DMIconD2Ev";
const ICON_ALLOC_GRAPHICS_EXPORT: &CStr = c"_ZN6DMIcon16AllocateGraphicsEi";
const ICON_WIDTH_IN_TILES_EXPORT: &CStr = c"_ZN6DMIcon12widthInTilesEv";
const ICON_TILE_WIDTH_EXPORT: &CStr = c"_ZN6DMIcon9tileWidthEv";
const ICON_TILE_HEIGHT_EXPORT: &CStr = c"_ZN6DMIcon10tileHeightEv";
const GRAPHIC_DTOR_EXPORT: &CStr = c"_ZN9DMGraphicD1Ev";
const GRAPHIC_SORT_EXPORT: &CStr = c"_ZN9DMGraphic4sortEv";
const GRAPHIC_ALLOC_FRAMES_EXPORT: &CStr = c"_ZN9DMGraphic14AllocateFramesEi";
const FRAME_DTOR_EXPORT: &CStr = c"_ZN7DMFrameD1Ev";
const ICON_CONTEXT_CHECK_EXPORT: &CStr = c"_ZN11IconContext5CheckEm";

const EXTRACT_ICON_ENTRY_MASK: &str =
	"55 57 56 53 81 EC 98 00 00 00 FF B4 24 AC 00 00 00 E8 ?? ?? ?? ??";
const ICON_OPS_EVAL_ENTRY_MASK: &str = "55 BA 10 00 00 00 89 E5 57 31 FF 56 53 81 EC B8 00 00 00";

/// 35 bytes at `new_icon_extract_site` (`0x428F15`..`0x428F38`).
const NEW_ICON_EXTRACT_STOCK: &str = "58 5A 8B 55 E4 52 56 E8 ?? ?? ?? ?? 58 89 73 18 FF 75 D8 57 \
                                      FF 75 DC FF 75 E0 56 E8 ?? ?? ?? ?? 83 C4 20";

/// 63 bytes at `icon_ops_extract_site` (`0x574561`..`0x5745A0`).
const ICON_OPS_EXTRACT_STOCK: &str = "83 EC 08 FF 75 14 53 E8 ?? ?? ?? ?? 83 C4 10 84 C0 0F 84 ?? \
                                      ?? ?? ?? 89 F0 83 EC 0C 0F BE F0 0F BE 85 60 FF FF FF 56 50 \
                                      0F BE 85 70 FF FF FF 50 57 FF 73 08 E8 ?? ?? ?? ?? 8D B6 00 \
                                      00 00 00";

fn find_export(module: &Module, name: &CStr) -> Result<usize, String> {
	module
		.find_export(name)
		.ok_or_else(|| format!("icon_extract: missing export {}", name.to_string_lossy()))
}

fn find_cxx_alloc(name: &CStr) -> Result<usize, String> {
	// SAFETY: `dlsym(RTLD_DEFAULT, ...)` resolves libstdc++'s dynamic `operator
	// new`/`operator delete` matching the symbols imported by `libbyond.so`.
	let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
	if ptr.is_null() {
		return Err(format!(
			"icon_extract: missing dynamic symbol {}",
			name.to_string_lossy()
		));
	}
	Ok(ptr as usize)
}

/// Builds the 35-byte replacement for `new_icon_extract_site` (`0x428F15`).
/// Entry state: `esp = orig_esp - 0x10` (16-byte aligned), `esi = dst`,
/// `ebx = wrapper`, `[ebp-1Ch] = src`, `[ebp-20h] = state`, `[ebp-24h] = dir`,
/// `edi = frame`, `[ebp-28h] = moving`. Exit state: `esp = orig_esp`.
fn build_new_icon_extract_patch(site: usize, target: usize) -> [u8; 35] {
	let disp = rel32(site + 0x14, target);
	let mut code = [0x90u8; 35];
	#[rustfmt::skip]
	let head: [u8; 28] = [
		0x89, 0x73, 0x18,                   // mov [ebx+18h], esi
		0x83, 0xEC, 0x08,                   // sub esp, 8
		0xFF, 0x75, 0xD8,                   // push dword ptr [ebp-28h] (moving)
		0x57,                               // push edi                 (frame)
		0xFF, 0x75, 0xDC,                   // push dword ptr [ebp-24h] (dir)
		0xFF, 0x75, 0xE0,                   // push dword ptr [ebp-20h] (state)
		0xFF, 0x75, 0xE4,                   // push dword ptr [ebp-1Ch] (src)
		0x56,                               // push esi                 (dst)
		0xE8, disp[0], disp[1], disp[2], disp[3], // call hook_new_icon_extract
		0x83, 0xC4, 0x30,                   // add esp, 30h
	];
	code[..28].copy_from_slice(&head);
	code
}

/// Builds the 63-byte replacement for `icon_ops_extract_site` (`0x574561`).
/// Entry state: `esp = orig_esp` (16-byte aligned), `ebx = slot`,
/// `[ebp+14h] = ctx_cb`, `edi = state`, `[ebp-90h] = i8 dir`,
/// `[ebp-0A0h] = i8 frame`, `esi = u8 moving`. Exit state at `site + 0x3F`:
/// `esp = orig_esp - 0x20`, `eax = ret` (ready for `or [ebp-98h], eax; add esp,
/// 20h`).
fn build_icon_ops_extract_patch(site: usize, target: usize) -> [u8; 63] {
	let disp = rel32(site + 0x1E, target);
	let mut code = [0xCCu8; 63];
	#[rustfmt::skip]
	let head: [u8; 37] = [
		0x83, 0xEC, 0x08,                         // sub esp, 8
		0x89, 0xF0,                               // mov eax, esi
		0x0F, 0xBE, 0xC0,                         // movsx eax, al
		0x50,                                     // push eax                      (moving)
		0x0F, 0xBE, 0x85, 0x60, 0xFF, 0xFF, 0xFF, // movsx eax, byte ptr [ebp-A0h]
		0x50,                                     // push eax                      (frame)
		0x0F, 0xBE, 0x85, 0x70, 0xFF, 0xFF, 0xFF, // movsx eax, byte ptr [ebp-90h]
		0x50,                                     // push eax                      (dir)
		0x57,                                     // push edi                      (state)
		0xFF, 0x75, 0x14,                         // push dword ptr [ebp+14h]      (ctx_cb)
		0x53,                                     // push ebx                      (slot)
		0xE8, disp[0], disp[1], disp[2], disp[3], // call hook_materialize_and_extract_slot
		0xEB, 0x1A,                               // jmp short +0x1A (-> site + 0x3F)
	];
	code[..37].copy_from_slice(&head);
	code
}

/// `BYOND_SPEEDUPS_ICON_EXTRACT` (`on` / `check` / `off`, default `on`).
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let mode = code::mode("BYOND_SPEEDUPS_ICON_EXTRACT")?;
	MODE_TAG.store(
		match mode {
			Mode::Off => 0,
			Mode::On => 1,
			Mode::Check => 2,
		},
		Relaxed,
	);
	if mode == Mode::Off {
		return Ok(());
	}
	let (module, build) = ctx.checked_byond("icon extract")?;

	let extract_icon_addr = find_export(module, EXTRACT_ICON_EXPORT)?;
	let icon_ops_eval_addr = ctx.resolve(SPEEDUPS_CATALOG, "icon_ops_eval")?;
	let icon_ops_extract_site = ctx.resolve(SPEEDUPS_CATALOG, "icon_ops_extract_site")?;
	let materialize_slot_addr = code::resolve_with(
		module,
		build,
		SPEEDUPS_CATALOG,
		"icon_ops_materialize_slot",
		|dep| (dep == "icon_ops_extract_site").then_some(icon_ops_extract_site),
	)?;
	let new_icon_extract_site = ctx.resolve(SPEEDUPS_CATALOG, "new_icon_extract_site")?;

	let op_new_addr = find_cxx_alloc(c"_Znwj")?;
	let op_delete_addr = find_cxx_alloc(c"_ZdlPvj")?;
	let icon_clear_addr = find_export(module, ICON_CLEAR_EXPORT)?;
	let icon_assign_addr = find_export(module, ICON_ASSIGN_EXPORT)?;
	let icon_copy_ctor_addr = find_export(module, ICON_COPY_CTOR_EXPORT)?;
	let icon_dtor_addr = find_export(module, ICON_DTOR_EXPORT)?;
	let icon_alloc_graphics_addr = find_export(module, ICON_ALLOC_GRAPHICS_EXPORT)?;
	let icon_width_in_tiles_addr = find_export(module, ICON_WIDTH_IN_TILES_EXPORT)?;
	let icon_tile_width_addr = find_export(module, ICON_TILE_WIDTH_EXPORT)?;
	let icon_tile_height_addr = find_export(module, ICON_TILE_HEIGHT_EXPORT)?;
	let graphic_dtor_addr = find_export(module, GRAPHIC_DTOR_EXPORT)?;
	let graphic_sort_addr = find_export(module, GRAPHIC_SORT_EXPORT)?;
	let graphic_alloc_frames_addr = find_export(module, GRAPHIC_ALLOC_FRAMES_EXPORT)?;
	let frame_dtor_addr = find_export(module, FRAME_DTOR_EXPORT)?;
	let icon_context_base_check = find_export(module, ICON_CONTEXT_CHECK_EXPORT)?;

	expect_mask(
		extract_icon_addr,
		EXTRACT_ICON_ENTRY_MASK,
		"extractIcon entry",
	)?;
	expect_mask(
		icon_ops_eval_addr,
		ICON_OPS_EVAL_ENTRY_MASK,
		"icon_ops_eval entry",
	)?;
	expect_mask(
		new_icon_extract_site,
		NEW_ICON_EXTRACT_STOCK,
		"new_icon_extract_site",
	)?;
	expect_mask(
		icon_ops_extract_site,
		ICON_OPS_EXTRACT_STOCK,
		"icon_ops_extract_site",
	)?;

	let new_icon_patch = build_new_icon_extract_patch(
		new_icon_extract_site,
		hook_new_icon_extract as *const () as usize,
	);
	let icon_ops_patch = build_icon_ops_extract_patch(
		icon_ops_extract_site,
		hook_materialize_and_extract_slot as *const () as usize,
	);

	ctx.pin_library()?;

	// SAFETY: all addresses resolved from verified 516.1687 exports/recipes and
	// checked with `expect_mask` above.
	let globals = unsafe {
		Globals {
			mode,
			op_new: mem::transmute::<usize, OpNewFn>(op_new_addr),
			op_delete: mem::transmute::<usize, OpDeleteFn>(op_delete_addr),
			icon_clear: mem::transmute::<usize, IconClearFn>(icon_clear_addr),
			icon_assign: mem::transmute::<usize, IconAssignFn>(icon_assign_addr),
			icon_copy_ctor: mem::transmute::<usize, IconCopyCtorFn>(icon_copy_ctor_addr),
			icon_dtor: mem::transmute::<usize, IconDtorFn>(icon_dtor_addr),
			icon_alloc_graphics: mem::transmute::<usize, IconAllocGraphicsFn>(
				icon_alloc_graphics_addr,
			),
			icon_width_in_tiles: mem::transmute::<usize, IconMetricFn>(icon_width_in_tiles_addr),
			icon_tile_width: mem::transmute::<usize, IconMetricFn>(icon_tile_width_addr),
			icon_tile_height: mem::transmute::<usize, IconMetricFn>(icon_tile_height_addr),
			graphic_dtor: mem::transmute::<usize, GraphicDtorFn>(graphic_dtor_addr),
			graphic_sort: mem::transmute::<usize, GraphicSortFn>(graphic_sort_addr),
			graphic_alloc_frames: mem::transmute::<usize, GraphicAllocFramesFn>(
				graphic_alloc_frames_addr,
			),
			frame_dtor: mem::transmute::<usize, FrameDtorFn>(frame_dtor_addr),
			icon_context_base_check,
			materialize_slot: mem::transmute::<usize, MaterializeSlotFn>(materialize_slot_addr),
		}
	};
	let _ = GLOBALS.set(globals);

	// SAFETY: prologues matched; library is pinned for process lifetime.
	unsafe {
		let d1 = RawDetour::new(
			extract_icon_addr as *const (),
			hook_extract_icon as ExtractIconFn as *const (),
		)
		.map_err(|e| format!("icon_extract: extractIcon detour failed: {e}"))?;
		ORIG_EXTRACT_ICON.store(d1.trampoline() as *const () as usize, Relaxed);
		d1.enable()
			.map_err(|e| format!("icon_extract: extractIcon enable failed: {e}"))?;
		mem::forget(d1);

		let d2 = RawDetour::new(
			icon_ops_eval_addr as *const (),
			hook_icon_ops_eval as IconOpsEvalFn as *const (),
		)
		.map_err(|e| format!("icon_extract: icon_ops_eval detour failed: {e}"))?;
		ORIG_ICON_OPS_EVAL.store(d2.trampoline() as *const () as usize, Relaxed);
		d2.enable()
			.map_err(|e| format!("icon_extract: icon_ops_eval enable failed: {e}"))?;
		mem::forget(d2);
	}

	write_code(new_icon_extract_site, &new_icon_patch)?;
	write_code(icon_ops_extract_site, &icon_ops_patch)?;

	INSTALLED.store(1, Relaxed);
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::{build_icon_ops_extract_patch, build_new_icon_extract_patch};
	use iced_x86::{Decoder, DecoderOptions, Mnemonic};

	#[test]
	fn new_icon_extract_patch_decodes_cleanly() {
		let site = 0x1042_8F15usize;
		let target = 0x1080_1234usize;
		let bytes = build_new_icon_extract_patch(site, target);
		let mut dec = Decoder::with_ip(32, &bytes, site as u64, DecoderOptions::NONE);
		let mut insns = Vec::new();
		while dec.can_decode() {
			insns.push(dec.decode());
		}
		assert_eq!(insns[0].mnemonic(), Mnemonic::Mov);
		assert_eq!(insns[1].mnemonic(), Mnemonic::Sub);
		// 6 pushes -> call -> add esp, 30h
		for insn in &insns[2..8] {
			assert_eq!(insn.mnemonic(), Mnemonic::Push);
		}
		assert_eq!(insns[8].mnemonic(), Mnemonic::Call);
		assert_eq!(insns[8].near_branch32(), target as u32);
		assert_eq!(insns[9].mnemonic(), Mnemonic::Add);
		assert_eq!(insns[9].immediate8to32(), 0x30);
		for insn in &insns[10..] {
			assert_eq!(insn.mnemonic(), Mnemonic::Nop);
		}
		assert_eq!(dec.ip(), (site + bytes.len()) as u64);
	}

	#[test]
	fn icon_ops_extract_patch_decodes_and_jumps_to_tail() {
		let site = 0x1057_4561usize;
		let target = 0x1080_5678usize;
		let bytes = build_icon_ops_extract_patch(site, target);
		let mut dec = Decoder::with_ip(32, &bytes[..37], site as u64, DecoderOptions::NONE);
		let mut insns = Vec::new();
		while dec.can_decode() {
			insns.push(dec.decode());
		}
		let call = insns
			.iter()
			.find(|i| i.mnemonic() == Mnemonic::Call)
			.expect("patch must contain call");
		assert_eq!(call.near_branch32(), target as u32);
		let jmp = insns.last().unwrap();
		assert_eq!(jmp.mnemonic(), Mnemonic::Jmp);
		assert_eq!(jmp.near_branch32(), (site + bytes.len()) as u32);
	}
}
