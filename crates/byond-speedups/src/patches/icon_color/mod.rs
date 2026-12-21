// SPDX-License-Identifier: MPL-2.0

//! Faster `/icon/MapColors`, `/icon/SwapColor`, and `/icon/SetIntensity`.
//!
//! Stock 516.1687 Linux hits three bottlenecks across these icon color ops:
//! - `mapIconCol` runs a scalar x87 loop for 20-float RGBA matrices and GCC's
//!   SSE2 16-pixel unpack-with-48-scalar-byte-spills expansion for 12-float RGB
//!   matrices;
//! - `substIconCol` clones every frame's `PixBits` before checking if the old
//!   color even appears, then scans pixels one byte at a time;
//! - `multIcon` uses the same SSE2 16-pixel / 48-scalar-spill expansion as
//!   12-float `mapIconCol`.
//!
//! This hooks all three exported entry points behind
//! `BYOND_SPEEDUPS_ICON_COLOR`, using native-width SIMD via `fearless_simd`
//! (SSE2 / SSE4.2 / AVX2 / AVX-512) and skipping copy-on-write clones when a
//! frame is unchanged.

mod install;
mod pixels;

use super::icon_blend::{DmIcon, IconCopyCtorFn, IconDtorFn, PixBitsCloneFn, icons_equal};
use crate::code::Mode;
pub use install::install;
use std::{
	mem::{self, MaybeUninit},
	ptr, slice,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

pub(super) type MapIconColFn = unsafe extern "C" fn(*mut DmIcon, *mut f32, u8) -> i32;
pub(super) type SubstIconColFn = unsafe extern "C" fn(*mut DmIcon, u32, u32, u8) -> i32;
pub(super) type MultIconFn = unsafe extern "C" fn(*mut DmIcon, f32, f32, f32) -> i32;

pub(super) struct Globals {
	pub mode: Mode,
	pub pixbits_clone: PixBitsCloneFn,
	pub icon_copy_ctor: IconCopyCtorFn,
	pub icon_dtor: IconDtorFn,
}

pub(super) static GLOBALS: OnceLock<Globals> = OnceLock::new();

pub(super) static ORIG_MAP_ICON_COL: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_SUBST_ICON_COL: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_MULT_ICON: AtomicUsize = AtomicUsize::new(0);

pub(super) static INSTALLED: AtomicU64 = AtomicU64::new(0);
pub(super) static MODE_TAG: AtomicU64 = AtomicU64::new(0);
pub(super) static MAP_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static SWAP_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static INTENSITY_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static FRAMES_PROCESSED: AtomicU64 = AtomicU64::new(0);
pub(super) static CLONES_SKIPPED: AtomicU64 = AtomicU64::new(0);
pub(super) static MISMATCHES: AtomicU64 = AtomicU64::new(0);

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"icon_color_mode={mode_name} icon_color_installed={} icon_color_map_hits={} \
		 icon_color_swap_hits={} icon_color_intensity_hits={} icon_color_frames={} \
		 icon_color_clones_skipped={} icon_color_mismatches={}",
		INSTALLED.load(Relaxed),
		MAP_HITS.load(Relaxed),
		SWAP_HITS.load(Relaxed),
		INTENSITY_HITS.load(Relaxed),
		FRAMES_PROCESSED.load(Relaxed),
		CLONES_SKIPPED.load(Relaxed),
		MISMATCHES.load(Relaxed),
	)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SwapMode {
	RgbaToRgba,
	RgbToRgba,
	RgbKeepAlpha,
}

/// Calls `f` on every non-empty frame of `icon`, skipping
/// `PixBitsShared::Clone` when `refcount == 1` (stock `Clone` is a no-op at
/// refcount 1).
#[inline]
unsafe fn for_each_frame_mut<F>(g: &Globals, icon: *mut DmIcon, mut f: F)
where
	F: FnMut(&mut [u32]),
{
	// SAFETY: `icon` is a live, non-null `DMIcon*` passed by BYOND.
	unsafe {
		let num_graphics = (*icon).num_graphics;
		if num_graphics <= 0 {
			return;
		}
		let graphics = slice::from_raw_parts((*icon).graphics, num_graphics as usize);
		for &gr in graphics {
			let num_frames = (*gr).num_frames;
			if num_frames <= 0 {
				continue;
			}
			let frames = slice::from_raw_parts((*gr).frames, num_frames as usize);
			for &frame in frames {
				let bits_ro = &*(*frame).pixbits;
				if bits_ro.pixel_count <= 0 || bits_ro.pixels.is_null() {
					continue;
				}
				let bits = if bits_ro.refcount > 1 {
					let cloned = (g.pixbits_clone)(ptr::addr_of_mut!((*frame).pixbits));
					&*(*cloned)
				} else {
					bits_ro
				};
				if bits.pixel_count <= 0 || bits.pixels.is_null() {
					continue;
				}
				FRAMES_PROCESSED.fetch_add(1, Relaxed);
				let buf = slice::from_raw_parts_mut(bits.pixels, bits.pixel_count as usize);
				f(buf);
			}
		}
	}
}

unsafe fn count_shared_frames(icon: *const DmIcon) -> u64 {
	// SAFETY: `icon` is a live, non-null `DMIcon*`.
	unsafe {
		let num_graphics = (*icon).num_graphics;
		if num_graphics <= 0 {
			return 0;
		}
		let mut shared = 0u64;
		let graphics = slice::from_raw_parts((*icon).graphics, num_graphics as usize);
		for &gr in graphics {
			let num_frames = (*gr).num_frames;
			if num_frames <= 0 {
				continue;
			}
			let frames = slice::from_raw_parts((*gr).frames, num_frames as usize);
			for &frame in frames {
				let bits = &*(*frame).pixbits;
				if bits.pixel_count > 0 && bits.refcount > 1 {
					shared += 1;
				}
			}
		}
		shared
	}
}

fn is_identity_rgb(m: &[f32; 12]) -> bool {
	m[0] == 1.0
		&& m[1] == 0.0
		&& m[2] == 0.0
		&& m[3] == 0.0
		&& m[4] == 1.0
		&& m[5] == 0.0
		&& m[6] == 0.0
		&& m[7] == 0.0
		&& m[8] == 1.0
		&& m[9] == 0.0
		&& m[10] == 0.0
		&& m[11] == 0.0
}

fn is_identity_rgba(m: &[f32; 20]) -> bool {
	m[0] == 1.0
		&& m[1] == 0.0
		&& m[2] == 0.0
		&& m[3] == 0.0
		&& m[4] == 0.0
		&& m[5] == 1.0
		&& m[6] == 0.0
		&& m[7] == 0.0
		&& m[8] == 0.0
		&& m[9] == 0.0
		&& m[10] == 1.0
		&& m[11] == 0.0
		&& m[12] == 0.0
		&& m[13] == 0.0
		&& m[14] == 0.0
		&& m[15] == 1.0
		&& m[16] == 0.0
		&& m[17] == 0.0
		&& m[18] == 0.0
		&& m[19] == 0.0
}

unsafe fn map_icon_col_fast(g: &Globals, icon: *mut DmIcon, mat: *mut f32, has_alpha: u8) -> i32 {
	if icon.is_null() {
		return 0;
	}
	MAP_HITS.fetch_add(1, Relaxed);
	// SAFETY: BYOND passes a live `DMIcon*` and a 12- or 20-float buffer, and
	// stock `mapIconCol` scales the translation column in place by 255.0.
	unsafe {
		if has_alpha != 0 {
			let raw = slice::from_raw_parts_mut(mat, 20);
			for v in &mut raw[16..20] {
				*v *= 255.0;
			}
			let mut m = [0.0f32; 20];
			m.copy_from_slice(raw);
			if is_identity_rgba(&m) {
				let skipped = count_shared_frames(icon);
				if skipped > 0 {
					CLONES_SKIPPED.fetch_add(skipped, Relaxed);
				}
				return 1;
			}
			for_each_frame_mut(g, icon, |buf| pixels::map_colors_rgba(buf, &m));
		} else {
			let raw = slice::from_raw_parts_mut(mat, 12);
			for v in &mut raw[9..12] {
				*v *= 255.0;
			}
			let mut m = [0.0f32; 12];
			m.copy_from_slice(raw);
			if is_identity_rgb(&m) {
				let skipped = count_shared_frames(icon);
				if skipped > 0 {
					CLONES_SKIPPED.fetch_add(skipped, Relaxed);
				}
				return 1;
			}
			for_each_frame_mut(g, icon, |buf| pixels::map_colors_rgb(buf, &m));
		}
	}
	1
}

unsafe fn subst_icon_col_fast(
	g: &Globals,
	icon: *mut DmIcon,
	mut old_col: u32,
	mut new_col: u32,
	match_alpha: u8,
) -> i32 {
	if icon.is_null() {
		return 0;
	}
	if (old_col >> 24) == 0 {
		old_col = 0;
		if (new_col >> 24) == 0 {
			return 0;
		}
	} else if (new_col >> 24) == 0 {
		new_col = 0;
	}
	if old_col == new_col {
		return 0;
	}

	SWAP_HITS.fetch_add(1, Relaxed);
	let mode = if match_alpha != 0 {
		SwapMode::RgbaToRgba
	} else if (new_col >> 24) == 0 {
		SwapMode::RgbToRgba
	} else {
		SwapMode::RgbKeepAlpha
	};

	let mut any_changed = false;
	// SAFETY: `icon` is a live, non-null `DMIcon*`.
	unsafe {
		let num_graphics = (*icon).num_graphics;
		if num_graphics <= 0 {
			return 0;
		}
		let graphics = slice::from_raw_parts((*icon).graphics, num_graphics as usize);
		for &gr in graphics {
			let num_frames = (*gr).num_frames;
			if num_frames <= 0 {
				continue;
			}
			let frames = slice::from_raw_parts((*gr).frames, num_frames as usize);
			for &frame in frames {
				let bits_ro = &*(*frame).pixbits;
				if bits_ro.pixel_count <= 0 || bits_ro.pixels.is_null() {
					continue;
				}
				if bits_ro.refcount > 1 {
					let ro = slice::from_raw_parts(bits_ro.pixels, bits_ro.pixel_count as usize);
					if !pixels::swap_color_any_match(mode, ro, old_col) {
						CLONES_SKIPPED.fetch_add(1, Relaxed);
						continue;
					}
					let cloned = (g.pixbits_clone)(ptr::addr_of_mut!((*frame).pixbits));
					let bits = &*(*cloned);
					if bits.pixel_count <= 0 || bits.pixels.is_null() {
						continue;
					}
					FRAMES_PROCESSED.fetch_add(1, Relaxed);
					let buf = slice::from_raw_parts_mut(bits.pixels, bits.pixel_count as usize);
					if pixels::swap_color_slice(mode, buf, old_col, new_col) {
						any_changed = true;
					}
				} else {
					FRAMES_PROCESSED.fetch_add(1, Relaxed);
					let buf =
						slice::from_raw_parts_mut(bits_ro.pixels, bits_ro.pixel_count as usize);
					if pixels::swap_color_slice(mode, buf, old_col, new_col) {
						any_changed = true;
					}
				}
			}
		}
	}
	i32::from(any_changed)
}

unsafe fn mult_icon_fast(g: &Globals, icon: *mut DmIcon, r: f32, g_in: f32, b_in: f32) -> i32 {
	if icon.is_null() || r < 0.0 {
		return 0;
	}
	let gv = if g_in < 0.0 { r } else { g_in };
	let bv = if b_in < 0.0 { r } else { b_in };

	INTENSITY_HITS.fetch_add(1, Relaxed);
	if r == 1.0 && gv == 1.0 && bv == 1.0 {
		let skipped = unsafe { count_shared_frames(icon) };
		if skipped > 0 {
			CLONES_SKIPPED.fetch_add(skipped, Relaxed);
		}
		return 1;
	}
	unsafe {
		for_each_frame_mut(g, icon, |buf| pixels::set_intensity(buf, r, gv, bv));
	}
	1
}

pub(super) unsafe extern "C" fn hook_map_icon_col(
	icon: *mut DmIcon,
	mat: *mut f32,
	has_alpha: u8,
) -> i32 {
	let Some(g) = GLOBALS.get() else {
		let orig: MapIconColFn = unsafe { mem::transmute(ORIG_MAP_ICON_COL.load(Relaxed)) };
		return unsafe { orig(icon, mat, has_alpha) };
	};
	if g.mode == Mode::Check && !icon.is_null() {
		let orig: MapIconColFn = unsafe { mem::transmute(ORIG_MAP_ICON_COL.load(Relaxed)) };
		let len = if has_alpha != 0 { 20 } else { 12 };
		let mut stock_mat = [0.0f32; 20];
		unsafe {
			stock_mat[..len].copy_from_slice(slice::from_raw_parts(mat, len));
		}
		let mut stock_dst = MaybeUninit::<DmIcon>::uninit();
		unsafe { (g.icon_copy_ctor)(stock_dst.as_mut_ptr(), icon) };
		let stock_ptr = stock_dst.as_mut_ptr();
		let fast_ret = unsafe { map_icon_col_fast(g, icon, mat, has_alpha) };
		let stock_ret = unsafe { orig(stock_ptr, stock_mat.as_mut_ptr(), has_alpha) };
		let mat_same = unsafe {
			let fast_mat = slice::from_raw_parts(mat, len);
			fast_mat
				.iter()
				.zip(&stock_mat[..len])
				.all(|(a, b)| a.to_bits() == b.to_bits())
		};
		let same = fast_ret == stock_ret && mat_same && unsafe { icons_equal(icon, stock_ptr) };
		if !same {
			MISMATCHES.fetch_add(1, Relaxed);
		}
		unsafe { (g.icon_dtor)(stock_ptr) };
		return fast_ret;
	}
	unsafe { map_icon_col_fast(g, icon, mat, has_alpha) }
}

pub(super) unsafe extern "C" fn hook_subst_icon_col(
	icon: *mut DmIcon,
	old_col: u32,
	new_col: u32,
	match_alpha: u8,
) -> i32 {
	let Some(g) = GLOBALS.get() else {
		let orig: SubstIconColFn = unsafe { mem::transmute(ORIG_SUBST_ICON_COL.load(Relaxed)) };
		return unsafe { orig(icon, old_col, new_col, match_alpha) };
	};
	if g.mode == Mode::Check && !icon.is_null() {
		let orig: SubstIconColFn = unsafe { mem::transmute(ORIG_SUBST_ICON_COL.load(Relaxed)) };
		let mut stock_dst = MaybeUninit::<DmIcon>::uninit();
		unsafe { (g.icon_copy_ctor)(stock_dst.as_mut_ptr(), icon) };
		let stock_ptr = stock_dst.as_mut_ptr();
		let fast_ret = unsafe { subst_icon_col_fast(g, icon, old_col, new_col, match_alpha) };
		let stock_ret = unsafe { orig(stock_ptr, old_col, new_col, match_alpha) };
		let same = fast_ret == stock_ret && unsafe { icons_equal(icon, stock_ptr) };
		if !same {
			MISMATCHES.fetch_add(1, Relaxed);
		}
		unsafe { (g.icon_dtor)(stock_ptr) };
		return fast_ret;
	}
	unsafe { subst_icon_col_fast(g, icon, old_col, new_col, match_alpha) }
}

pub(super) unsafe extern "C" fn hook_mult_icon(
	icon: *mut DmIcon,
	r: f32,
	g_in: f32,
	b_in: f32,
) -> i32 {
	let Some(g) = GLOBALS.get() else {
		let orig: MultIconFn = unsafe { mem::transmute(ORIG_MULT_ICON.load(Relaxed)) };
		return unsafe { orig(icon, r, g_in, b_in) };
	};
	if g.mode == Mode::Check && !icon.is_null() {
		let orig: MultIconFn = unsafe { mem::transmute(ORIG_MULT_ICON.load(Relaxed)) };
		let mut stock_dst = MaybeUninit::<DmIcon>::uninit();
		unsafe { (g.icon_copy_ctor)(stock_dst.as_mut_ptr(), icon) };
		let stock_ptr = stock_dst.as_mut_ptr();
		let fast_ret = unsafe { mult_icon_fast(g, icon, r, g_in, b_in) };
		let stock_ret = unsafe { orig(stock_ptr, r, g_in, b_in) };
		let same = fast_ret == stock_ret && unsafe { icons_equal(icon, stock_ptr) };
		if !same {
			MISMATCHES.fetch_add(1, Relaxed);
		}
		unsafe { (g.icon_dtor)(stock_ptr) };
		return fast_ret;
	}
	unsafe { mult_icon_fast(g, icon, r, g_in, b_in) }
}
