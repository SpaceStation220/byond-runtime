// SPDX-License-Identifier: MPL-2.0

//! Export resolution, prologue checks, and detour installation for
//! `icon_blend`.

use super::{
	FrameAssignFn, GLOBALS, Globals, GraphicResizeFn, GraphicSortFn, INSTALLED, IconCopyCtorFn,
	IconDtorFn, MODE_TAG, ORIG_ADD_COL, ORIG_ADD_ICON, ORIG_AND_ICON, ORIG_MULT_COL,
	ORIG_MULT_ICON, ORIG_OR_COL, ORIG_OR_ICON, ORIG_OVERLAY_COL, ORIG_OVERLAY_ICON, ORIG_SUB_COL,
	ORIG_SUB_ICON, ORIG_UNDERLAY_COL, ORIG_UNDERLAY_ICON, PixBitsClearFn, PixBitsCloneFn,
	hook_add_col, hook_add_icon, hook_and_icon, hook_mult_col, hook_mult_icon, hook_or_col,
	hook_or_icon, hook_overlay_col, hook_overlay_icon, hook_sub_col, hook_sub_icon,
	hook_underlay_col, hook_underlay_icon,
};
use crate::code::{InstallCtx, Mode, detour, expect_mask, mode};
use byond_scan::Module;
use std::{
	ffi::CStr,
	mem,
	sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

const ICON_ICON_MASK: &str = "55 57 56 53 83 EC 0C 8B 44 24";
const COL_WIDE_STACK_MASK: &str = "55 57 56 53 81 EC ?? ?? 00 00";
const COL_SMALL_STACK_MASK: &str = "55 57 56 53 83 EC 2C 8B ?? 24";

fn find_export(module: &Module, symbol: &CStr, label: &str) -> Result<usize, String> {
	module
		.find_export(symbol)
		.ok_or_else(|| format!("icon_blend: {label} export not found"))
}

struct Target {
	symbol: &'static CStr,
	label: &'static str,
	mask: &'static str,
	hook: usize,
	orig: &'static AtomicUsize,
}

/// Installs the `/icon/Blend` detours for all 13 exported `*IconIcon` and
/// `*IconCol` functions.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_ICON_BLEND")?;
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

	let (module, _) = ctx.checked_byond("icon_blend")?;

	let graphic_sort = find_export(module, c"_ZN9DMGraphic4sortEv", "DMGraphic::sort")?;
	let graphic_resize = find_export(module, c"_ZN9DMGraphic6resizeEiic", "DMGraphic::resize")?;
	let frame_assign = find_export(module, c"_ZN7DMFrameaSERKS_", "DMFrame::operator=")?;
	let pixbits_clone = find_export(
		module,
		c"_ZN13PixBitsShared5CloneEv",
		"PixBitsShared::Clone",
	)?;
	let pixbits_clear = find_export(
		module,
		c"_ZN13PixBitsShared5clearEv",
		"PixBitsShared::clear",
	)?;
	let icon_copy_ctor = find_export(
		module,
		c"_ZN6DMIconC1ERKS_",
		"DMIcon::DMIcon(const DMIcon&)",
	)?;
	let icon_dtor = find_export(module, c"_ZN6DMIconD2Ev", "DMIcon::~DMIcon")?;

	let targets = [
		Target {
			symbol: c"_Z11addIconIconP6DMIconS0_ssb",
			label: "addIconIcon",
			mask: ICON_ICON_MASK,
			hook: hook_add_icon as *const () as usize,
			orig: &ORIG_ADD_ICON,
		},
		Target {
			symbol: c"_Z11subIconIconP6DMIconS0_ssb",
			label: "subIconIcon",
			mask: ICON_ICON_MASK,
			hook: hook_sub_icon as *const () as usize,
			orig: &ORIG_SUB_ICON,
		},
		Target {
			symbol: c"_Z12multIconIconP6DMIconS0_ssb",
			label: "multIconIcon",
			mask: ICON_ICON_MASK,
			hook: hook_mult_icon as *const () as usize,
			orig: &ORIG_MULT_ICON,
		},
		Target {
			symbol: c"_Z10orIconIconP6DMIconS0_ssb",
			label: "orIconIcon",
			mask: ICON_ICON_MASK,
			hook: hook_or_icon as *const () as usize,
			orig: &ORIG_OR_ICON,
		},
		Target {
			symbol: c"_Z15overlayIconIconP6DMIconS0_ssb",
			label: "overlayIconIcon",
			mask: ICON_ICON_MASK,
			hook: hook_overlay_icon as *const () as usize,
			orig: &ORIG_OVERLAY_ICON,
		},
		Target {
			symbol: c"_Z16underlayIconIconP6DMIconS0_ssb",
			label: "underlayIconIcon",
			mask: ICON_ICON_MASK,
			hook: hook_underlay_icon as *const () as usize,
			orig: &ORIG_UNDERLAY_ICON,
		},
		Target {
			symbol: c"_Z11andIconIconP6DMIconS0_ssb",
			label: "andIconIcon",
			mask: ICON_ICON_MASK,
			hook: hook_and_icon as *const () as usize,
			orig: &ORIG_AND_ICON,
		},
		Target {
			symbol: c"_Z10addIconColP6DMIcon7ColRGBA",
			label: "addIconCol",
			mask: COL_WIDE_STACK_MASK,
			hook: hook_add_col as *const () as usize,
			orig: &ORIG_ADD_COL,
		},
		Target {
			symbol: c"_Z10subIconColP6DMIcon7ColRGBA",
			label: "subIconCol",
			mask: COL_WIDE_STACK_MASK,
			hook: hook_sub_col as *const () as usize,
			orig: &ORIG_SUB_COL,
		},
		Target {
			symbol: c"_Z9orIconColP6DMIcon7ColRGBA",
			label: "orIconCol",
			mask: COL_WIDE_STACK_MASK,
			hook: hook_or_col as *const () as usize,
			orig: &ORIG_OR_COL,
		},
		Target {
			symbol: c"_Z11multIconColP6DMIcon7ColRGBA",
			label: "multIconCol",
			mask: COL_SMALL_STACK_MASK,
			hook: hook_mult_col as *const () as usize,
			orig: &ORIG_MULT_COL,
		},
		Target {
			symbol: c"_Z14overlayIconColP6DMIcon7ColRGBA",
			label: "overlayIconCol",
			mask: COL_SMALL_STACK_MASK,
			hook: hook_overlay_col as *const () as usize,
			orig: &ORIG_OVERLAY_COL,
		},
		Target {
			symbol: c"_Z15underlayIconColP6DMIcon7ColRGBA",
			label: "underlayIconCol",
			mask: COL_SMALL_STACK_MASK,
			hook: hook_underlay_col as *const () as usize,
			orig: &ORIG_UNDERLAY_COL,
		},
	];

	// Resolve and verify every target before writing any detour.
	let mut resolved = Vec::with_capacity(targets.len());
	for target in &targets {
		let addr = find_export(module, target.symbol, target.label)?;
		expect_mask(addr, target.mask, target.label)?;
		resolved.push((addr, target));
	}

	ctx.pin_library()?;

	// SAFETY: exported cdecl symbols on checked build 516.1687 Linux with
	// prototypes verified in IDA.
	let globals = unsafe {
		Globals {
			mode: selected,
			graphic_sort: mem::transmute::<usize, GraphicSortFn>(graphic_sort),
			graphic_resize: mem::transmute::<usize, GraphicResizeFn>(graphic_resize),
			frame_assign: mem::transmute::<usize, FrameAssignFn>(frame_assign),
			pixbits_clone: mem::transmute::<usize, PixBitsCloneFn>(pixbits_clone),
			pixbits_clear: mem::transmute::<usize, PixBitsClearFn>(pixbits_clear),
			icon_copy_ctor: mem::transmute::<usize, IconCopyCtorFn>(icon_copy_ctor),
			icon_dtor: mem::transmute::<usize, IconDtorFn>(icon_dtor),
		}
	};
	let _ = GLOBALS.set(globals);

	for (addr, target) in resolved {
		detour(addr, target.hook, target.orig, target.label)?;
	}

	INSTALLED.store(1, Relaxed);
	Ok(())
}
