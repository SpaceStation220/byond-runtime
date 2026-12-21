// SPDX-License-Identifier: MPL-2.0

//! Hook installation for `BYOND_SPEEDUPS_ICON_RSC` (516.1687 Linux).

use super::{
	GLOBALS, Globals, INSTALLED, IconDefaultCtorFn, IconToPixelsFn, MODE_TAG, ORIG_ICON_SAVE_RSC,
	ORIG_WRITE_ICON, ReadIconFn, hook_write_icon, icon_save_rsc_shim,
};
use crate::{
	code::{InstallCtx, JMP, Mode, NOP, detour, expect_mask, mode, rel32, write_code},
	patches::{
		icon_blend::{GraphicSortFn, IconDtorFn},
		icon_extract::IconMetricFn,
	},
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use byond_scan::Module;
use fearless_simd::Level;
use std::{ffi::CStr, mem, sync::atomic::Ordering::Relaxed};

const WRITE_ICON_MASK: &str = "56 53 83 EC 14 8B 5C 24 28 8B 74 24 24 85 DB";
const ICON_SAVE_RSC_MASK: &str = "55 89 E5 57 56 8D 85 24 FF FF FF 53 81 EC 08 01 00 00";

/// Offset inside `icon_save_rsc` (`0x427F10`) to the `jz loc_4283D3` guard
/// (`0x4284EA`) right before stock's RB-tree eviction scan and insert.
const CACHE_GUARD_OFFSET: usize = 0x5DA;
/// Target `LABEL_48` (`0x4283D3`) relative to `icon_save_rsc` (`0x427F10`).
const LABEL_48_OFFSET: usize = 0x4C3;
/// Exact bytes at `icon_save_rsc + 0x5DA`:
/// `jz loc_4283D3; mov eax, [ebp+0Ch]; cmp dword ptr [eax+0ECh], 3E8h`.
const CACHE_GUARD_MASK: &str = "0F 84 E3 FE FF FF 8B 45 0C 81 B8 EC 00 00 00 E8 03 00 00";

fn find_export(module: &Module, symbol: &CStr, label: &str) -> Result<usize, String> {
	module
		.find_export(symbol)
		.ok_or_else(|| format!("icon_rsc: {label} export not found"))
}

/// Installs the `/icon/RscFile` detours (`writeIcon` + `icon_save_rsc`).
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_ICON_RSC")?;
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

	let (module, _) = ctx.checked_byond("icon_rsc")?;

	let write_icon = find_export(
		module,
		c"_Z9writeIconP8_IO_FILE8IconTypeP6DMIcon",
		"writeIcon",
	)?;
	let read_icon = find_export(
		module,
		c"_Z8readIconP8_IO_FILEP6DMIconimP19IconContextCallback",
		"readIcon",
	)?;
	let icon_to_pixels = find_export(
		module,
		c"_Z12iconToPixelsP6DMIconPP7ColRGBAPiS4_h",
		"iconToPixels",
	)?;
	let icon_full_width = find_export(module, c"_ZN6DMIcon9fullWidthEv", "DMIcon::fullWidth")?;
	let icon_full_height = find_export(module, c"_ZN6DMIcon10fullHeightEv", "DMIcon::fullHeight")?;
	let icon_num_tiles = find_export(module, c"_ZN6DMIcon8numTilesEv", "DMIcon::numTiles")?;
	let graphic_sort = find_export(module, c"_ZN9DMGraphic4sortEv", "DMGraphic::sort")?;
	let icon_default_ctor = find_export(module, c"_ZN6DMIconC2Ev", "DMIcon::DMIcon()")?;
	let icon_dtor = find_export(module, c"_ZN6DMIconD2Ev", "DMIcon::~DMIcon")?;

	let icon_save_rsc = ctx.resolve(SPEEDUPS_CATALOG, "icon_save_rsc")?;

	expect_mask(write_icon, WRITE_ICON_MASK, "writeIcon")?;
	expect_mask(icon_save_rsc, ICON_SAVE_RSC_MASK, "icon_save_rsc")?;
	let cache_guard = icon_save_rsc + CACHE_GUARD_OFFSET;
	expect_mask(cache_guard, CACHE_GUARD_MASK, "icon_save_rsc cache guard")?;

	ctx.pin_library()?;

	// SAFETY: exported cdecl symbols on checked build 516.1687 Linux with
	// prototypes verified in IDA.
	let globals = unsafe {
		Globals {
			mode: selected,
			level: Level::new(),
			icon_to_pixels: mem::transmute::<usize, IconToPixelsFn>(icon_to_pixels),
			icon_full_width: mem::transmute::<usize, IconMetricFn>(icon_full_width),
			icon_full_height: mem::transmute::<usize, IconMetricFn>(icon_full_height),
			icon_num_tiles: mem::transmute::<usize, IconMetricFn>(icon_num_tiles),
			graphic_sort: mem::transmute::<usize, GraphicSortFn>(graphic_sort),
			read_icon: mem::transmute::<usize, ReadIconFn>(read_icon),
			icon_default_ctor: mem::transmute::<usize, IconDefaultCtorFn>(icon_default_ctor),
			icon_dtor: mem::transmute::<usize, IconDtorFn>(icon_dtor),
		}
	};
	let _ = GLOBALS.set(globals);

	// In `Mode::On`, bypass stock's RB-tree eviction scan and insert inside
	// `icon_save_rsc` so our O(1) LRU cache owns caching and stock's RB-tree
	// stays empty. In `Mode::Check`, leave stock's RB-tree intact so cache
	// hits can be cross-checked against stock.
	if selected == Mode::On {
		let disp = rel32(cache_guard, icon_save_rsc + LABEL_48_OFFSET);
		let patch = [JMP, disp[0], disp[1], disp[2], disp[3], NOP];
		write_code(cache_guard, &patch)?;
	}

	detour(
		write_icon,
		hook_write_icon as *const () as usize,
		&ORIG_WRITE_ICON,
		"writeIcon",
	)?;
	detour(
		icon_save_rsc,
		icon_save_rsc_shim as *const () as usize,
		&ORIG_ICON_SAVE_RSC,
		"icon_save_rsc",
	)?;

	INSTALLED.store(1, Relaxed);
	Ok(())
}
