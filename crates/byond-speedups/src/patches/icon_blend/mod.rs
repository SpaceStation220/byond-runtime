// SPDX-License-Identifier: MPL-2.0

//! Faster `/icon/Blend` pixel and state blending.
//!
//! Stock `*IconIcon` blending (`sub_565860`) sorts every source `DMGraphic`
//! inside the inner state-matching loop (O(N * M) sorts and `strcmp`s across
//! multi-state icons), calls `PixBitsShared::Clone` before checking clip bounds
//! or empty source overlap, and blends one pixel at a time through a 64 KB
//! lookup table (`byte_7FDE20`). Stock `*IconCol` blending either uses the same
//! 64 KB table per pixel (`mult`, `overlay`, `underlay`) or GCC's 16-pixel
//! unpack-and-scalar-store expansion (`add`, `sub`, `or`).
//!
//! This hooks all 13 exported `*IconIcon` and `*IconCol` entry points on
//! 516.1687 Linux:
//! - skips `DMGraphic::sort` when a graphic's frames are already in canonical
//!   `(frame, dir)` order;
//! - indexes multi-state source icons in a hash map instead of scanning and
//!   re-sorting every state for each destination state;
//! - delays `PixBitsShared::Clone` until after clipping (and skips cloning a
//!   shared frame when an overlay/underlay/or source rect is all transparent);
//! - blends native-width SIMD pixels via `fearless_simd` with integer `mul255`
//!   (bit-exact to BYOND's `InitAlphaTable` for all 65,536 byte pairs) and fast
//!   transparent / binary-alpha paths.

mod blend;
mod install;
mod pixels;

use crate::code::Mode;
pub use install::install;
use std::{
	ffi::c_char,
	mem::{self, MaybeUninit},
	slice,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

#[repr(C)]
pub(super) struct DmIcon {
	pub icon_type: i32,
	pub has_size_flag: u8,
	pub unk5: u8,
	pub _pad: [u8; 2],
	pub graphics: *mut *mut DmGraphic,
	pub num_graphics: i32,
	pub tile_width: i32,
	pub tile_height: i32,
	pub refcount: i32,
}

#[repr(C)]
pub(super) struct DmGraphic {
	pub frames: *mut *mut DmFrame,
	pub num_frames: i32,
	pub dirs: i32,
	pub frame_count: i32,
	pub flags: u8,
	pub _pad: [u8; 3],
	pub name: *mut c_char,
	pub loop_count: i32,
	pub index: i32,
}

#[repr(C)]
pub(super) struct DmFrame {
	pub pixbits: *mut PixBits,
	pub hotspot: i32,
	pub unk8: i32,
	pub unk_c: i32,
	pub has_unk_c: u8,
	pub _pad: [u8; 3],
	pub dir: i32,
	pub frame: i32,
	pub delay: f32,
}

#[repr(C)]
pub(super) struct PixBits {
	pub pixels: *mut u32,
	pub width: i32,
	pub height: i32,
	pub pixel_count: i32,
	pub bounds_lo: u32,
	pub bounds_hi: u32,
	pub has_bounds: u8,
	pub _pad: [u8; 3],
	pub refcount: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum IconMode {
	AddAnd,
	Sub,
	Mult,
	Or,
	Overlay,
	Underlay,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ColMode {
	Add,
	Sub,
	Or,
	Mult,
	Overlay,
	Underlay,
}

pub(super) type IconIconFn = unsafe extern "C" fn(*mut DmIcon, *mut DmIcon, i16, i16, u8) -> i32;
pub(super) type IconColFn = unsafe extern "C" fn(*mut DmIcon, u32) -> i32;
pub(super) type GraphicSortFn = unsafe extern "C" fn(*mut DmGraphic) -> i32;
pub(super) type GraphicResizeFn = unsafe extern "C" fn(*mut DmGraphic, i32, i32, i8) -> i32;
pub(super) type FrameAssignFn = unsafe extern "C" fn(*mut DmFrame, *const DmFrame) -> *mut DmFrame;
pub(super) type PixBitsCloneFn = unsafe extern "C" fn(*mut *mut PixBits) -> *mut *mut PixBits;
pub(super) type PixBitsClearFn = unsafe extern "C" fn(*mut *mut PixBits) -> *mut u8;
pub(super) type IconCopyCtorFn = unsafe extern "C" fn(*mut DmIcon, *const DmIcon);
pub(super) type IconDtorFn = unsafe extern "C" fn(*mut DmIcon);

pub(super) struct Globals {
	pub mode: Mode,
	pub graphic_sort: GraphicSortFn,
	pub graphic_resize: GraphicResizeFn,
	pub frame_assign: FrameAssignFn,
	pub pixbits_clone: PixBitsCloneFn,
	pub pixbits_clear: PixBitsClearFn,
	pub icon_copy_ctor: IconCopyCtorFn,
	pub icon_dtor: IconDtorFn,
}

pub(super) static GLOBALS: OnceLock<Globals> = OnceLock::new();

pub(super) static ORIG_ADD_ICON: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_SUB_ICON: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_MULT_ICON: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_OR_ICON: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_OVERLAY_ICON: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_UNDERLAY_ICON: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_AND_ICON: AtomicUsize = AtomicUsize::new(0);

pub(super) static ORIG_ADD_COL: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_SUB_COL: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_OR_COL: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_MULT_COL: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_OVERLAY_COL: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_UNDERLAY_COL: AtomicUsize = AtomicUsize::new(0);

pub(super) static INSTALLED: AtomicU64 = AtomicU64::new(0);
pub(super) static MODE_TAG: AtomicU64 = AtomicU64::new(0);
pub(super) static ICON_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static COL_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static FRAMES_BLENDED: AtomicU64 = AtomicU64::new(0);
pub(super) static SORTS_SKIPPED: AtomicU64 = AtomicU64::new(0);
pub(super) static CLONES_SKIPPED: AtomicU64 = AtomicU64::new(0);
pub(super) static FALLBACKS: AtomicU64 = AtomicU64::new(0);
pub(super) static MISMATCHES: AtomicU64 = AtomicU64::new(0);

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"icon_blend_mode={mode_name} icon_blend_installed={} icon_blend_icon_hits={} \
		 icon_blend_col_hits={} icon_blend_frames={} icon_blend_sorts_skipped={} \
		 icon_blend_clones_skipped={} icon_blend_fallbacks={} icon_blend_mismatches={}",
		INSTALLED.load(Relaxed),
		ICON_HITS.load(Relaxed),
		COL_HITS.load(Relaxed),
		FRAMES_BLENDED.load(Relaxed),
		SORTS_SKIPPED.load(Relaxed),
		CLONES_SKIPPED.load(Relaxed),
		FALLBACKS.load(Relaxed),
		MISMATCHES.load(Relaxed),
	)
}

pub(super) unsafe fn icons_equal(a: *const DmIcon, b: *const DmIcon) -> bool {
	// SAFETY: callers pass live DMIcon pointers produced by BYOND or our hook.
	unsafe {
		let a = &*a;
		let b = &*b;
		if a.num_graphics != b.num_graphics {
			return false;
		}
		if a.num_graphics <= 0 {
			return true;
		}
		let ag = slice::from_raw_parts(a.graphics, a.num_graphics as usize);
		let bg = slice::from_raw_parts(b.graphics, b.num_graphics as usize);
		for (&ga, &gb) in ag.iter().zip(bg) {
			let ga = &*ga;
			let gb = &*gb;
			if ga.num_frames != gb.num_frames
				|| ga.dirs != gb.dirs
				|| ga.frame_count != gb.frame_count
				|| ga.flags != gb.flags
			{
				return false;
			}
			if ga.num_frames <= 0 {
				continue;
			}
			let af = slice::from_raw_parts(ga.frames, ga.num_frames as usize);
			let bf = slice::from_raw_parts(gb.frames, gb.num_frames as usize);
			for (&fa, &fb) in af.iter().zip(bf) {
				let fa = &*fa;
				let fb = &*fb;
				if fa.dir != fb.dir
					|| fa.frame != fb.frame
					|| fa.delay.to_bits() != fb.delay.to_bits()
				{
					return false;
				}
				let pa = &*fa.pixbits;
				let pb = &*fb.pixbits;
				if pa.width != pb.width
					|| pa.height != pb.height
					|| pa.pixel_count != pb.pixel_count
				{
					return false;
				}
				if pa.pixel_count > 0 {
					let sa = slice::from_raw_parts(pa.pixels, pa.pixel_count as usize);
					let sb = slice::from_raw_parts(pb.pixels, pb.pixel_count as usize);
					if sa != sb {
						return false;
					}
				}
			}
		}
		true
	}
}

unsafe fn run_icon_hook(
	mode: IconMode,
	orig_slot: &AtomicUsize,
	dst: *mut DmIcon,
	src: *mut DmIcon,
	x: i16,
	y: i16,
	size_only: u8,
) -> i32 {
	let Some(g) = GLOBALS.get() else {
		// SAFETY: trampoline is initialized before the detour is enabled.
		let orig: IconIconFn = unsafe { mem::transmute(orig_slot.load(Relaxed)) };
		return unsafe { orig(dst, src, x, y, size_only) };
	};
	if size_only != 0 {
		FALLBACKS.fetch_add(1, Relaxed);
		let orig: IconIconFn = unsafe { mem::transmute(orig_slot.load(Relaxed)) };
		return unsafe { orig(dst, src, x, y, size_only) };
	}
	if g.mode == Mode::Check && !dst.is_null() {
		let orig: IconIconFn = unsafe { mem::transmute(orig_slot.load(Relaxed)) };
		let mut stock_dst = MaybeUninit::<DmIcon>::uninit();
		// SAFETY: copy ctor initializes `stock_dst` from live `dst`.
		unsafe { (g.icon_copy_ctor)(stock_dst.as_mut_ptr(), dst) };
		let stock_ptr = stock_dst.as_mut_ptr();
		let stock_src = if dst == src { stock_ptr } else { src };
		let fast_ret = unsafe { blend::blend_icon_icon(g, dst, src, mode, x, y) };
		let stock_ret = unsafe { orig(stock_ptr, stock_src, x, y, size_only) };
		let same = fast_ret == stock_ret && unsafe { icons_equal(dst, stock_ptr) };
		if !same {
			MISMATCHES.fetch_add(1, Relaxed);
		}
		unsafe { (g.icon_dtor)(stock_ptr) };
		return fast_ret;
	}
	unsafe { blend::blend_icon_icon(g, dst, src, mode, x, y) }
}

unsafe fn run_col_hook(
	mode: ColMode,
	orig_slot: &AtomicUsize,
	dst: *mut DmIcon,
	color: u32,
) -> i32 {
	let Some(g) = GLOBALS.get() else {
		let orig: IconColFn = unsafe { mem::transmute(orig_slot.load(Relaxed)) };
		return unsafe { orig(dst, color) };
	};
	if g.mode == Mode::Check && !dst.is_null() {
		let orig: IconColFn = unsafe { mem::transmute(orig_slot.load(Relaxed)) };
		let mut stock_dst = MaybeUninit::<DmIcon>::uninit();
		unsafe { (g.icon_copy_ctor)(stock_dst.as_mut_ptr(), dst) };
		let stock_ptr = stock_dst.as_mut_ptr();
		let fast_ret = unsafe { blend::blend_icon_col(g, dst, color, mode) };
		let stock_ret = unsafe { orig(stock_ptr, color) };
		let same = fast_ret == stock_ret && unsafe { icons_equal(dst, stock_ptr) };
		if !same {
			MISMATCHES.fetch_add(1, Relaxed);
		}
		unsafe { (g.icon_dtor)(stock_ptr) };
		return fast_ret;
	}
	unsafe { blend::blend_icon_col(g, dst, color, mode) }
}

pub(super) unsafe extern "C" fn hook_add_icon(
	dst: *mut DmIcon,
	src: *mut DmIcon,
	x: i16,
	y: i16,
	size_only: u8,
) -> i32 {
	unsafe { run_icon_hook(IconMode::AddAnd, &ORIG_ADD_ICON, dst, src, x, y, size_only) }
}

pub(super) unsafe extern "C" fn hook_sub_icon(
	dst: *mut DmIcon,
	src: *mut DmIcon,
	x: i16,
	y: i16,
	size_only: u8,
) -> i32 {
	unsafe { run_icon_hook(IconMode::Sub, &ORIG_SUB_ICON, dst, src, x, y, size_only) }
}

pub(super) unsafe extern "C" fn hook_mult_icon(
	dst: *mut DmIcon,
	src: *mut DmIcon,
	x: i16,
	y: i16,
	size_only: u8,
) -> i32 {
	unsafe { run_icon_hook(IconMode::Mult, &ORIG_MULT_ICON, dst, src, x, y, size_only) }
}

pub(super) unsafe extern "C" fn hook_or_icon(
	dst: *mut DmIcon,
	src: *mut DmIcon,
	x: i16,
	y: i16,
	size_only: u8,
) -> i32 {
	unsafe { run_icon_hook(IconMode::Or, &ORIG_OR_ICON, dst, src, x, y, size_only) }
}

pub(super) unsafe extern "C" fn hook_overlay_icon(
	dst: *mut DmIcon,
	src: *mut DmIcon,
	x: i16,
	y: i16,
	size_only: u8,
) -> i32 {
	unsafe {
		run_icon_hook(
			IconMode::Overlay,
			&ORIG_OVERLAY_ICON,
			dst,
			src,
			x,
			y,
			size_only,
		)
	}
}

pub(super) unsafe extern "C" fn hook_underlay_icon(
	dst: *mut DmIcon,
	src: *mut DmIcon,
	x: i16,
	y: i16,
	size_only: u8,
) -> i32 {
	unsafe {
		run_icon_hook(
			IconMode::Underlay,
			&ORIG_UNDERLAY_ICON,
			dst,
			src,
			x,
			y,
			size_only,
		)
	}
}

pub(super) unsafe extern "C" fn hook_and_icon(
	dst: *mut DmIcon,
	src: *mut DmIcon,
	x: i16,
	y: i16,
	size_only: u8,
) -> i32 {
	unsafe { run_icon_hook(IconMode::AddAnd, &ORIG_AND_ICON, dst, src, x, y, size_only) }
}

pub(super) unsafe extern "C" fn hook_add_col(dst: *mut DmIcon, color: u32) -> i32 {
	unsafe { run_col_hook(ColMode::Add, &ORIG_ADD_COL, dst, color) }
}

pub(super) unsafe extern "C" fn hook_sub_col(dst: *mut DmIcon, color: u32) -> i32 {
	unsafe { run_col_hook(ColMode::Sub, &ORIG_SUB_COL, dst, color) }
}

pub(super) unsafe extern "C" fn hook_or_col(dst: *mut DmIcon, color: u32) -> i32 {
	unsafe { run_col_hook(ColMode::Or, &ORIG_OR_COL, dst, color) }
}

pub(super) unsafe extern "C" fn hook_mult_col(dst: *mut DmIcon, color: u32) -> i32 {
	unsafe { run_col_hook(ColMode::Mult, &ORIG_MULT_COL, dst, color) }
}

pub(super) unsafe extern "C" fn hook_overlay_col(dst: *mut DmIcon, color: u32) -> i32 {
	unsafe { run_col_hook(ColMode::Overlay, &ORIG_OVERLAY_COL, dst, color) }
}

pub(super) unsafe extern "C" fn hook_underlay_col(dst: *mut DmIcon, color: u32) -> i32 {
	unsafe { run_col_hook(ColMode::Underlay, &ORIG_UNDERLAY_COL, dst, color) }
}
