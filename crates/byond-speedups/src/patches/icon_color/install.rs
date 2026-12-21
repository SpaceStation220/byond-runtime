// SPDX-License-Identifier: MPL-2.0

//! Export resolution, prologue checks, and detour installation for
//! `icon_color`.

use super::{
	GLOBALS, Globals, INSTALLED, MODE_TAG, ORIG_MAP_ICON_COL, ORIG_MULT_ICON, ORIG_SUBST_ICON_COL,
	hook_map_icon_col, hook_mult_icon, hook_subst_icon_col,
};
use crate::{
	code::{InstallCtx, Mode, detour, expect_mask, mode},
	patches::icon_blend::{IconCopyCtorFn, IconDtorFn, PixBitsCloneFn},
};
use byond_scan::Module;
use std::{
	ffi::CStr,
	mem,
	sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

const MAP_ICON_COL_MASK: &str = "55 57 56 53 81 EC BC 05 00 00";
const SUBST_ICON_COL_MASK: &str = "55 57 56 53 83 EC 2C 8B 4C 24";
const MULT_ICON_MASK: &str = "55 57 56 53 81 EC 6C 04 00 00";

fn find_export(module: &Module, symbol: &CStr, label: &str) -> Result<usize, String> {
	module
		.find_export(symbol)
		.ok_or_else(|| format!("icon_color: {label} export not found"))
}

struct Target {
	symbol: &'static CStr,
	label: &'static str,
	mask: &'static str,
	hook: usize,
	orig: &'static AtomicUsize,
}

/// Installs the `/icon/MapColors`, `/icon/SwapColor`, and `/icon/SetIntensity`
/// detours.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let selected = mode("BYOND_SPEEDUPS_ICON_COLOR")?;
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

	let (module, _) = ctx.checked_byond("icon_color")?;

	let pixbits_clone = find_export(
		module,
		c"_ZN13PixBitsShared5CloneEv",
		"PixBitsShared::Clone",
	)?;
	let icon_copy_ctor = find_export(
		module,
		c"_ZN6DMIconC1ERKS_",
		"DMIcon::DMIcon(const DMIcon&)",
	)?;
	let icon_dtor = find_export(module, c"_ZN6DMIconD2Ev", "DMIcon::~DMIcon")?;

	let targets = [
		Target {
			symbol: c"_Z10mapIconColP6DMIconPfb",
			label: "mapIconCol",
			mask: MAP_ICON_COL_MASK,
			hook: hook_map_icon_col as *const () as usize,
			orig: &ORIG_MAP_ICON_COL,
		},
		Target {
			symbol: c"_Z12substIconColP6DMIcon7ColRGBAS1_h",
			label: "substIconCol",
			mask: SUBST_ICON_COL_MASK,
			hook: hook_subst_icon_col as *const () as usize,
			orig: &ORIG_SUBST_ICON_COL,
		},
		Target {
			symbol: c"_Z8multIconP6DMIconfff",
			label: "multIcon",
			mask: MULT_ICON_MASK,
			hook: hook_mult_icon as *const () as usize,
			orig: &ORIG_MULT_ICON,
		},
	];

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
			pixbits_clone: mem::transmute::<usize, PixBitsCloneFn>(pixbits_clone),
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
