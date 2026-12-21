// SPDX-License-Identifier: MPL-2.0

//! Portable native-width SIMD (SSE2 / SSE4.2 / AVX2 / AVX-512 via
//! `fearless_simd`) and scalar RGBA8888 pixel-blending kernels, bit-exact to
//! BYOND's `InitAlphaTable` (`byte_7FDE20`) and `sub_564F50`..`sub_5656A0` /
//! `*IconCol`.

use super::{ColMode, IconMode};
use fearless_simd::{
	Bytes, Level, Select, Simd, SimdBase, SimdInt, SimdMask, SimdNarrow, SimdWiden, dispatch,
};
use fearless_simd_macros::simd;
use std::slice;

/// Exact equivalent of BYOND's `byte_7FDE20[256 * a + b]` (`InitAlphaTable`:
/// `(int)((double)(float)((double)a / 255.0 * (float)b) + 0.5)`) across all
/// 65,536 `(a, b)` byte pairs.
#[inline]
pub(crate) const fn mul255(a: u8, b: u8) -> u8 {
	let t = (a as u32) * (b as u32) + 128;
	((t + (t >> 8)) >> 8) as u8
}

#[inline]
const fn rgba(r: u8, g: u8, b: u8, a: u8) -> u32 {
	u32::from_le_bytes([r, g, b, a])
}

#[inline]
const fn unpack(px: u32) -> (u8, u8, u8, u8) {
	let [r, g, b, a] = px.to_le_bytes();
	(r, g, b, a)
}

#[inline]
fn blend_icon_pixel_scalar(mode: IconMode, dst: u32, src: u32) -> u32 {
	let (dr, dg, db, da) = unpack(dst);
	let (sr, sg, sb, sa) = unpack(src);
	match mode {
		IconMode::AddAnd => {
			if da == 0 {
				dst
			} else if sa == 0 {
				src
			} else {
				rgba(
					dr.saturating_add(sr),
					dg.saturating_add(sg),
					db.saturating_add(sb),
					mul255(da, sa),
				)
			}
		}
		IconMode::Sub => {
			if da == 0 {
				dst
			} else if sa == 0 {
				src
			} else {
				rgba(
					dr.saturating_sub(sr),
					dg.saturating_sub(sg),
					db.saturating_sub(sb),
					mul255(da, sa),
				)
			}
		}
		IconMode::Mult => {
			if da == 0 {
				dst
			} else if sa == 0 {
				src
			} else {
				rgba(
					mul255(dr, sr),
					mul255(dg, sg),
					mul255(db, sb),
					mul255(da, sa),
				)
			}
		}
		IconMode::Or => {
			if sa == 0 {
				dst
			} else if da == 0 {
				src
			} else {
				rgba(
					dr.saturating_add(sr),
					dg.saturating_add(sg),
					db.saturating_add(sb),
					255 - mul255(255 - da, 255 - sa),
				)
			}
		}
		IconMode::Overlay => {
			if sa == 0 {
				dst
			} else if sa == 255 || da == 0 {
				src
			} else {
				let inv = 255 - sa;
				rgba(
					mul255(sa, sr).saturating_add(mul255(inv, dr)),
					mul255(sa, sg).saturating_add(mul255(inv, dg)),
					mul255(sa, sb).saturating_add(mul255(inv, db)),
					255 - mul255(inv, 255 - da),
				)
			}
		}
		IconMode::Underlay => {
			if da == 0 {
				src
			} else if sa == 0 || da == 255 {
				dst
			} else {
				let inv = 255 - da;
				rgba(
					mul255(inv, sr).saturating_add(mul255(da, dr)),
					mul255(inv, sg).saturating_add(mul255(da, dg)),
					mul255(inv, sb).saturating_add(mul255(da, db)),
					255 - mul255(inv, 255 - sa),
				)
			}
		}
	}
}

#[inline]
fn blend_col_pixel_scalar(mode: ColMode, dst: u32, color: u32) -> u32 {
	let (dr, dg, db, da) = unpack(dst);
	let (cr, cg, cb, ca) = unpack(color);
	match mode {
		ColMode::Add => {
			let a = if ca == 255 { da } else { mul255(ca, da) };
			rgba(
				dr.saturating_add(cr),
				dg.saturating_add(cg),
				db.saturating_add(cb),
				a,
			)
		}
		ColMode::Sub => {
			let a = if ca == 255 { da } else { mul255(ca, da) };
			rgba(
				dr.saturating_sub(cr),
				dg.saturating_sub(cg),
				db.saturating_sub(cb),
				a,
			)
		}
		ColMode::Mult => {
			let a = if ca == 255 { da } else { mul255(ca, da) };
			rgba(mul255(dr, cr), mul255(dg, cg), mul255(db, cb), a)
		}
		ColMode::Or => {
			if da == 0 {
				color
			} else if ca == 255 {
				rgba(
					dr.saturating_add(cr),
					dg.saturating_add(cg),
					db.saturating_add(cb),
					255,
				)
			} else {
				rgba(
					dr.saturating_add(cr),
					dg.saturating_add(cg),
					db.saturating_add(cb),
					255 - mul255(255 - ca, 255 - da),
				)
			}
		}
		ColMode::Overlay => {
			if ca == 255 {
				color | 0xFF00_0000
			} else if da == 0 {
				color
			} else {
				let inv = 255 - ca;
				rgba(
					mul255(ca, cr).saturating_add(mul255(inv, dr)),
					mul255(ca, cg).saturating_add(mul255(inv, dg)),
					mul255(ca, cb).saturating_add(mul255(inv, db)),
					255 - mul255(inv, 255 - da),
				)
			}
		}
		ColMode::Underlay => {
			if da == 255 {
				dst
			} else if da == 0 {
				color
			} else {
				let inv = 255 - da;
				rgba(
					mul255(inv, cr).saturating_add(mul255(da, dr)),
					mul255(inv, cg).saturating_add(mul255(da, dg)),
					mul255(inv, cb).saturating_add(mul255(da, db)),
					255 - mul255(inv, 255 - ca),
				)
			}
		}
	}
}

#[simd]
fn mul255_u16<S: Simd>(a: S::u16s, b: S::u16s) -> S::u16s {
	// Max `a * b` is 65025, `+ 128` is 65153, `+ (t >> 8)` is 65407 <= 65535.
	let t = a * b + 128u16;
	(t + (t >> 8)) >> 8
}

#[simd]
fn mul255_px<S: Simd>(a: S::u32s, b: S::u32s) -> S::u32s {
	let (a_lo, a_hi) = a.bitcast::<S::u8s>().widen();
	let (b_lo, b_hi) = b.bitcast::<S::u8s>().widen();
	mul255_u16::<S>(a_lo, b_lo)
		.relaxed_narrow(mul255_u16::<S>(a_hi, b_hi))
		.bitcast()
}

/// Blends `top` over `bot` using BYOND's overlay formula:
/// `rgb = sat_add(mul255(top.a, top.rgb), mul255(255 - top.a, bot.rgb))`
/// `a   = 255 - mul255(255 - top.a, 255 - bot.a)`.
/// Exact for `top.a == 0` (returns `bot`) and `top.a == 255` (returns `top`);
/// caller only has to override pixels where `bot.a == 0 && top.a != 0`.
#[simd]
fn over_px<S: Simd>(top: S::u32s, bot: S::u32s) -> S::u32s {
	// Replicate each pixel's alpha byte into all four bytes of its u32 lane.
	let a = top >> 24;
	let a2 = a | (a << 8);
	let a_splat: S::u8s = (a2 | (a2 << 16)).bitcast();

	// Zero top.a in the RGB factor and invert bot.a so the same `inv * bot_mod`
	// computes `mul255(inv, bot.rgb)` on RGB and `mul255(inv, 255 - bot.a)` on
	// A.
	let top_rgb: S::u8s = (top & 0x00FF_FFFF_u32).bitcast();
	let bot_mod: S::u8s = (bot ^ 0xFF00_0000_u32).bitcast();

	let (ta_lo, ta_hi) = a_splat.widen();
	let inv_lo = ta_lo ^ 255u16;
	let inv_hi = ta_hi ^ 255u16;

	let (tr_lo, tr_hi) = top_rgb.widen();
	let (br_lo, br_hi) = bot_mod.widen();

	let sum_lo = mul255_u16::<S>(ta_lo, tr_lo) + mul255_u16::<S>(inv_lo, br_lo);
	let sum_hi = mul255_u16::<S>(ta_hi, tr_hi) + mul255_u16::<S>(inv_hi, br_hi);
	sum_lo.saturating_narrow(sum_hi).bitcast::<S::u32s>() ^ 0xFF00_0000_u32
}

#[simd]
fn row_all_transparent_simd<S: Simd>(simd: S, row: &[u32]) -> bool {
	let n = S::u32s::LEN;
	let mut acc = S::u32s::splat(simd, 0);
	let mut chunks = row.chunks_exact(n);
	for chunk in &mut chunks {
		acc |= S::u32s::from_slice(simd, chunk) & 0xFF00_0000_u32;
	}
	if !acc.simd_eq(0u32).all_true() {
		return false;
	}
	chunks.remainder().iter().all(|&px| (px >> 24) == 0)
}

#[simd]
fn rect_all_transparent_simd<S: Simd>(
	simd: S,
	src: *const u32,
	w: usize,
	h: usize,
	stride: usize,
) -> bool {
	for row in 0..h {
		// SAFETY: caller guarantees `h` rows of `w` pixels at stride `stride`.
		let line = unsafe { slice::from_raw_parts(src.add(row * stride), w) };
		if !row_all_transparent_simd(simd, line) {
			return false;
		}
	}
	true
}

pub(crate) unsafe fn rect_all_transparent(
	src: *const u32,
	w: usize,
	h: usize,
	stride: usize,
) -> bool {
	dispatch!(Level::new(), simd => rect_all_transparent_simd(simd, src, w, h, stride))
}

#[simd]
fn blend_icon_overlay_row<S: Simd>(simd: S, dst: &mut [u32], src: &[u32]) {
	let n = S::u32s::LEN;
	let mut d_chunks = dst.chunks_exact_mut(n);
	let mut s_chunks = src.chunks_exact(n);
	for (dc, sc) in (&mut d_chunks).zip(&mut s_chunks) {
		let sv = S::u32s::from_slice(simd, sc);
		let sa = sv & 0xFF00_0000_u32;
		let sa_zero = sa.simd_eq(0u32);
		if sa_zero.all_true() {
			continue;
		}
		let sa_full = sa.simd_eq(0xFF00_0000_u32);
		if sa_full.all_true() {
			sv.store_slice(dc);
			continue;
		}
		let dv = S::u32s::from_slice(simd, dc);
		if (sa_zero | sa_full).all_true() {
			sa_full.select(sv, dv).store_slice(dc);
			continue;
		}
		let blended = over_px::<S>(sv, dv);
		let da_zero = (dv & 0xFF00_0000_u32).simd_eq(0u32);
		let copy_src = da_zero & !sa_zero;
		copy_src.select(sv, blended).store_slice(dc);
	}
	for (d, &s) in d_chunks
		.into_remainder()
		.iter_mut()
		.zip(s_chunks.remainder())
	{
		*d = blend_icon_pixel_scalar(IconMode::Overlay, *d, s);
	}
}

#[simd]
fn blend_icon_underlay_row<S: Simd>(simd: S, dst: &mut [u32], src: &[u32]) {
	let n = S::u32s::LEN;
	let mut d_chunks = dst.chunks_exact_mut(n);
	let mut s_chunks = src.chunks_exact(n);
	for (dc, sc) in (&mut d_chunks).zip(&mut s_chunks) {
		let dv = S::u32s::from_slice(simd, dc);
		let da = dv & 0xFF00_0000_u32;
		let da_full = da.simd_eq(0xFF00_0000_u32);
		if da_full.all_true() {
			continue;
		}
		let sv = S::u32s::from_slice(simd, sc);
		let da_zero = da.simd_eq(0u32);
		if da_zero.all_true() {
			sv.store_slice(dc);
			continue;
		}
		if (da_zero | da_full).all_true() {
			da_zero.select(sv, dv).store_slice(dc);
			continue;
		}
		let sa_zero = (sv & 0xFF00_0000_u32).simd_eq(0u32);
		let blended = over_px::<S>(dv, sv);
		let keep_dst = sa_zero & !da_zero;
		keep_dst.select(dv, blended).store_slice(dc);
	}
	for (d, &s) in d_chunks
		.into_remainder()
		.iter_mut()
		.zip(s_chunks.remainder())
	{
		*d = blend_icon_pixel_scalar(IconMode::Underlay, *d, s);
	}
}

#[simd]
fn blend_icon_add_sub_row<S: Simd>(simd: S, is_sub: bool, dst: &mut [u32], src: &[u32]) {
	let n = S::u32s::LEN;
	let mode = if is_sub {
		IconMode::Sub
	} else {
		IconMode::AddAnd
	};
	let mut d_chunks = dst.chunks_exact_mut(n);
	let mut s_chunks = src.chunks_exact(n);
	for (dc, sc) in (&mut d_chunks).zip(&mut s_chunks) {
		let dv = S::u32s::from_slice(simd, dc);
		let da_zero = (dv & 0xFF00_0000_u32).simd_eq(0u32);
		if da_zero.all_true() {
			continue;
		}
		let sv = S::u32s::from_slice(simd, sc);
		let sa_zero = (sv & 0xFF00_0000_u32).simd_eq(0u32);
		let rgb: S::u32s = if is_sub {
			dv.bitcast::<S::u8s>()
				.saturating_sub(sv.bitcast::<S::u8s>())
				.bitcast()
		} else {
			dv.bitcast::<S::u8s>()
				.saturating_add(sv.bitcast::<S::u8s>())
				.bitcast()
		};
		let prod = mul255_px::<S>(dv, sv);
		let blended = (rgb & 0x00FF_FFFF_u32) | (prod & 0xFF00_0000_u32);
		let after_sa = sa_zero.select(sv, blended);
		da_zero.select(dv, after_sa).store_slice(dc);
	}
	for (d, &s) in d_chunks
		.into_remainder()
		.iter_mut()
		.zip(s_chunks.remainder())
	{
		*d = blend_icon_pixel_scalar(mode, *d, s);
	}
}

#[simd]
fn blend_icon_mult_row<S: Simd>(simd: S, dst: &mut [u32], src: &[u32]) {
	let n = S::u32s::LEN;
	let mut d_chunks = dst.chunks_exact_mut(n);
	let mut s_chunks = src.chunks_exact(n);
	for (dc, sc) in (&mut d_chunks).zip(&mut s_chunks) {
		let dv = S::u32s::from_slice(simd, dc);
		let da_zero = (dv & 0xFF00_0000_u32).simd_eq(0u32);
		if da_zero.all_true() {
			continue;
		}
		let sv = S::u32s::from_slice(simd, sc);
		let sa_zero = (sv & 0xFF00_0000_u32).simd_eq(0u32);
		let prod = mul255_px::<S>(dv, sv);
		let after_sa = sa_zero.select(sv, prod);
		da_zero.select(dv, after_sa).store_slice(dc);
	}
	for (d, &s) in d_chunks
		.into_remainder()
		.iter_mut()
		.zip(s_chunks.remainder())
	{
		*d = blend_icon_pixel_scalar(IconMode::Mult, *d, s);
	}
}

#[simd]
fn blend_icon_or_row<S: Simd>(simd: S, dst: &mut [u32], src: &[u32]) {
	let n = S::u32s::LEN;
	let mut d_chunks = dst.chunks_exact_mut(n);
	let mut s_chunks = src.chunks_exact(n);
	for (dc, sc) in (&mut d_chunks).zip(&mut s_chunks) {
		let sv = S::u32s::from_slice(simd, sc);
		let sa_zero = (sv & 0xFF00_0000_u32).simd_eq(0u32);
		if sa_zero.all_true() {
			continue;
		}
		let dv = S::u32s::from_slice(simd, dc);
		let da_zero = (dv & 0xFF00_0000_u32).simd_eq(0u32);
		let rgb: S::u32s = dv
			.bitcast::<S::u8s>()
			.saturating_add(sv.bitcast::<S::u8s>())
			.bitcast();
		let inv_d = dv ^ 0xFF00_0000_u32;
		let inv_s = sv ^ 0xFF00_0000_u32;
		let out_a = mul255_px::<S>(inv_d, inv_s) ^ 0xFF00_0000_u32;
		let blended = (rgb & 0x00FF_FFFF_u32) | (out_a & 0xFF00_0000_u32);
		let after_da = da_zero.select(sv, blended);
		sa_zero.select(dv, after_da).store_slice(dc);
	}
	for (d, &s) in d_chunks
		.into_remainder()
		.iter_mut()
		.zip(s_chunks.remainder())
	{
		*d = blend_icon_pixel_scalar(IconMode::Or, *d, s);
	}
}

#[simd]
#[allow(clippy::too_many_arguments)]
fn blend_icon_rect_simd<S: Simd>(
	simd: S,
	mode: IconMode,
	dst: *mut u32,
	src: *const u32,
	w: usize,
	h: usize,
	dst_stride: usize,
	src_stride: usize,
) {
	for row in 0..h {
		// SAFETY: caller guarantees `dst` and `src` do not overlap across a
		// shifted self-blend (handled by the scalar path) and have `w` valid
		// pixels per row.
		let (d_row, s_row) = unsafe {
			(
				slice::from_raw_parts_mut(dst.add(row * dst_stride), w),
				slice::from_raw_parts(src.add(row * src_stride), w),
			)
		};
		match mode {
			IconMode::Overlay => blend_icon_overlay_row(simd, d_row, s_row),
			IconMode::Underlay => blend_icon_underlay_row(simd, d_row, s_row),
			IconMode::AddAnd => blend_icon_add_sub_row(simd, false, d_row, s_row),
			IconMode::Sub => blend_icon_add_sub_row(simd, true, d_row, s_row),
			IconMode::Mult => blend_icon_mult_row(simd, d_row, s_row),
			IconMode::Or => blend_icon_or_row(simd, d_row, s_row),
		}
	}
}

#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn blend_icon_rect(
	mode: IconMode,
	dst: *mut u32,
	src: *const u32,
	w: usize,
	h: usize,
	dst_stride: usize,
	src_stride: usize,
	aliased_shifted: bool,
) {
	// Self-blends with a non-zero shift depend on exact left-to-right pixel
	// order.
	if !aliased_shifted {
		dispatch!(
			Level::new(),
			simd => blend_icon_rect_simd(simd, mode, dst, src, w, h, dst_stride, src_stride)
		);
		return;
	}
	for row in 0..h {
		let dp = unsafe { dst.add(row * dst_stride) };
		let sp = unsafe { src.add(row * src_stride) };
		for x in 0..w {
			unsafe {
				let p = dp.add(x);
				*p = blend_icon_pixel_scalar(mode, *p, *sp.add(x));
			}
		}
	}
}

#[simd]
fn blend_col_add_sub_simd<S: Simd>(simd: S, is_sub: bool, buf: &mut [u32], color: u32) {
	let n = S::u32s::LEN;
	let ca = (color >> 24) as u8;
	let cv_rgb: S::u8s = S::u32s::splat(simd, color & 0x00FF_FFFF_u32).bitcast();
	let mut chunks = buf.chunks_exact_mut(n);

	if ca == 255 {
		for chunk in &mut chunks {
			let dv: S::u8s = S::u32s::from_slice(simd, chunk).bitcast();
			// `cv_rgb` has alpha = 0 so saturating add/sub leaves alpha
			// untouched.
			let out = if is_sub {
				dv.saturating_sub(cv_rgb)
			} else {
				dv.saturating_add(cv_rgb)
			};
			out.bitcast::<S::u32s>().store_slice(chunk);
		}
	} else {
		let ca_vec = S::u32s::splat(simd, u32::from(ca) << 24);
		for chunk in &mut chunks {
			let dv = S::u32s::from_slice(simd, chunk);
			let rgb: S::u32s = if is_sub {
				dv.bitcast::<S::u8s>().saturating_sub(cv_rgb).bitcast()
			} else {
				dv.bitcast::<S::u8s>().saturating_add(cv_rgb).bitcast()
			};
			let alpha = mul255_px::<S>(dv, ca_vec);
			((rgb & 0x00FF_FFFF_u32) | (alpha & 0xFF00_0000_u32)).store_slice(chunk);
		}
	}

	let mode = if is_sub { ColMode::Sub } else { ColMode::Add };
	for px in chunks.into_remainder() {
		*px = blend_col_pixel_scalar(mode, *px, color);
	}
}

#[simd]
fn blend_col_mult_simd<S: Simd>(simd: S, buf: &mut [u32], color: u32) {
	// `mul255(da, 255) == da`, so one vector handles both `ca == 255` and `ca <
	// 255`.
	let n = S::u32s::LEN;
	let cv: S::u8s = S::u32s::splat(simd, color).bitcast();
	let (c_lo, c_hi) = cv.widen();
	let mut chunks = buf.chunks_exact_mut(n);
	for chunk in &mut chunks {
		let dv: S::u8s = S::u32s::from_slice(simd, chunk).bitcast();
		let (d_lo, d_hi) = dv.widen();
		mul255_u16::<S>(d_lo, c_lo)
			.relaxed_narrow(mul255_u16::<S>(d_hi, c_hi))
			.bitcast::<S::u32s>()
			.store_slice(chunk);
	}
	for px in chunks.into_remainder() {
		*px = blend_col_pixel_scalar(ColMode::Mult, *px, color);
	}
}

#[simd]
fn blend_col_or_simd<S: Simd>(simd: S, buf: &mut [u32], color: u32) {
	let n = S::u32s::LEN;
	let ca = (color >> 24) as u8;
	let cv_rgb: S::u8s = S::u32s::splat(simd, color & 0x00FF_FFFF_u32).bitcast();
	let cv_full = S::u32s::splat(simd, color);
	let mut chunks = buf.chunks_exact_mut(n);

	if ca == 255 {
		for chunk in &mut chunks {
			let dv = S::u32s::from_slice(simd, chunk);
			let da_zero = (dv & 0xFF00_0000_u32).simd_eq(0u32);
			let added = dv
				.bitcast::<S::u8s>()
				.saturating_add(cv_rgb)
				.bitcast::<S::u32s>()
				| 0xFF00_0000_u32;
			da_zero.select(cv_full, added).store_slice(chunk);
		}
	} else {
		let inv_ca = S::u32s::splat(simd, u32::from(255 - ca) << 24);
		for chunk in &mut chunks {
			let dv = S::u32s::from_slice(simd, chunk);
			let da_zero = (dv & 0xFF00_0000_u32).simd_eq(0u32);
			let rgb: S::u32s = dv.bitcast::<S::u8s>().saturating_add(cv_rgb).bitcast();
			let inv_d = dv ^ 0xFF00_0000_u32;
			let out_a = mul255_px::<S>(inv_d, inv_ca) ^ 0xFF00_0000_u32;
			let blended = (rgb & 0x00FF_FFFF_u32) | (out_a & 0xFF00_0000_u32);
			da_zero.select(cv_full, blended).store_slice(chunk);
		}
	}

	for px in chunks.into_remainder() {
		*px = blend_col_pixel_scalar(ColMode::Or, *px, color);
	}
}

#[simd]
fn blend_col_overlay_simd<S: Simd>(simd: S, buf: &mut [u32], color: u32) {
	let (cr, cg, cb, ca) = unpack(color);
	if ca == 255 {
		buf.fill(color | 0xFF00_0000);
		return;
	}
	let n = S::u32s::LEN;
	let cv_full = S::u32s::splat(simd, color);
	let inv_u16 = S::u16s::splat(simd, u16::from(255 - ca));
	let premul = rgba(mul255(ca, cr), mul255(ca, cg), mul255(ca, cb), 0);
	let (premul_lo, premul_hi) = S::u32s::splat(simd, premul).bitcast::<S::u8s>().widen();
	let mut chunks = buf.chunks_exact_mut(n);

	for chunk in &mut chunks {
		let dv = S::u32s::from_slice(simd, chunk);
		let da_zero = (dv & 0xFF00_0000_u32).simd_eq(0u32);
		if da_zero.all_true() {
			cv_full.store_slice(chunk);
			continue;
		}
		let dv_mod: S::u8s = (dv ^ 0xFF00_0000_u32).bitcast();
		let (d_lo, d_hi) = dv_mod.widen();
		let sum_lo = premul_lo + mul255_u16::<S>(inv_u16, d_lo);
		let sum_hi = premul_hi + mul255_u16::<S>(inv_u16, d_hi);
		let blended = sum_lo.saturating_narrow(sum_hi).bitcast::<S::u32s>() ^ 0xFF00_0000_u32;
		da_zero.select(cv_full, blended).store_slice(chunk);
	}

	for px in chunks.into_remainder() {
		*px = blend_col_pixel_scalar(ColMode::Overlay, *px, color);
	}
}

#[simd]
fn blend_col_underlay_simd<S: Simd>(simd: S, buf: &mut [u32], color: u32) {
	let n = S::u32s::LEN;
	let cv_full = S::u32s::splat(simd, color);
	let mut chunks = buf.chunks_exact_mut(n);

	for chunk in &mut chunks {
		let dv = S::u32s::from_slice(simd, chunk);
		let da = dv & 0xFF00_0000_u32;
		let da_full = da.simd_eq(0xFF00_0000_u32);
		if da_full.all_true() {
			continue;
		}
		let da_zero = da.simd_eq(0u32);
		if da_zero.all_true() {
			cv_full.store_slice(chunk);
			continue;
		}
		if (da_zero | da_full).all_true() {
			da_zero.select(cv_full, dv).store_slice(chunk);
			continue;
		}
		over_px::<S>(dv, cv_full).store_slice(chunk);
	}

	for px in chunks.into_remainder() {
		*px = blend_col_pixel_scalar(ColMode::Underlay, *px, color);
	}
}

#[simd]
fn blend_col_slice_simd<S: Simd>(simd: S, mode: ColMode, buf: &mut [u32], color: u32) {
	match mode {
		ColMode::Add => blend_col_add_sub_simd(simd, false, buf, color),
		ColMode::Sub => blend_col_add_sub_simd(simd, true, buf, color),
		ColMode::Mult => blend_col_mult_simd(simd, buf, color),
		ColMode::Or => blend_col_or_simd(simd, buf, color),
		ColMode::Overlay => blend_col_overlay_simd(simd, buf, color),
		ColMode::Underlay => blend_col_underlay_simd(simd, buf, color),
	}
}

pub(crate) fn blend_col_slice(mode: ColMode, buf: &mut [u32], color: u32) {
	dispatch!(Level::new(), simd => blend_col_slice_simd(simd, mode, buf, color));
}

#[cfg(test)]
mod tests {
	use super::{
		ColMode, IconMode, blend_col_pixel_scalar, blend_col_slice, blend_icon_pixel_scalar,
		blend_icon_rect, mul255, rect_all_transparent, rgba,
	};

	#[test]
	fn mul255_matches_byond_init_alpha_table_for_all_pairs() {
		for a in 0..=255u16 {
			let f = ((a as f64) / 255.0) as f32;
			for b in 0..=255u16 {
				let prod = f * (b as f32);
				let byond = ((prod as f64) + 0.5).clamp(0.0, 255.0) as u8;
				assert_eq!(mul255(a as u8, b as u8), byond, "mismatch at ({a}, {b})");
			}
		}
	}

	fn sample_pixels() -> Vec<u32> {
		let vals = [0u8, 1, 64, 127, 128, 191, 254, 255];
		let mut out = Vec::new();
		for &a in &vals {
			for &r in &[0u8, 1, 127, 200, 255] {
				let g = r.wrapping_mul(3).wrapping_add(a);
				let b = r.wrapping_mul(7).wrapping_add(13);
				out.push(rgba(r, g, b, a));
			}
		}
		out
	}

	#[test]
	fn icon_icon_simd_matches_scalar_for_all_modes_and_widths() {
		let samples = sample_pixels();
		let modes = [
			IconMode::AddAnd,
			IconMode::Sub,
			IconMode::Mult,
			IconMode::Or,
			IconMode::Overlay,
			IconMode::Underlay,
		];
		for mode in modes {
			for &w in &[1usize, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 32, 33] {
				let h = 5usize;
				let dst_stride = w + 3;
				let src_stride = w + 2;
				let mut dst_simd = vec![0xDEAD_BEEFu32; dst_stride * h];
				let mut src = vec![0u32; src_stride * h];
				for row in 0..h {
					for col in 0..w {
						let idx_d = (row * 19 + col * 7) % samples.len();
						let idx_s = (row * 29 + col * 11 + 3) % samples.len();
						dst_simd[row * dst_stride + col] = samples[idx_d];
						src[row * src_stride + col] = samples[idx_s];
					}
				}
				let mut dst_scalar = dst_simd.clone();
				unsafe {
					blend_icon_rect(
						mode,
						dst_simd.as_mut_ptr(),
						src.as_ptr(),
						w,
						h,
						dst_stride,
						src_stride,
						false,
					);
				}
				for row in 0..h {
					for col in 0..w {
						let d = dst_scalar[row * dst_stride + col];
						let s = src[row * src_stride + col];
						dst_scalar[row * dst_stride + col] = blend_icon_pixel_scalar(mode, d, s);
					}
				}
				assert_eq!(dst_simd, dst_scalar, "width {w}");
			}
		}
	}

	#[test]
	fn icon_col_simd_matches_scalar_for_all_modes_and_alphas() {
		let samples = sample_pixels();
		let modes = [
			ColMode::Add,
			ColMode::Sub,
			ColMode::Mult,
			ColMode::Or,
			ColMode::Overlay,
			ColMode::Underlay,
		];
		let colors = [
			rgba(0, 0, 0, 1),
			rgba(255, 255, 255, 1),
			rgba(12, 128, 250, 127),
			rgba(200, 150, 100, 128),
			rgba(255, 0, 128, 254),
			rgba(255, 100, 50, 255),
			rgba(0, 0, 0, 255),
		];
		for mode in modes {
			for &color in &colors {
				for &len in &[1usize, 2, 3, 4, 5, 8, 9, 15, 16, 17, 33, samples.len()] {
					let mut simd = samples[..len].to_vec();
					let mut scalar = simd.clone();
					blend_col_slice(mode, &mut simd, color);
					for px in &mut scalar {
						*px = blend_col_pixel_scalar(mode, *px, color);
					}
					assert_eq!(simd, scalar, "color={color:#010x} len={len}");
				}
			}
		}
	}

	#[test]
	fn rect_all_transparent_detects_single_nonzero_pixel_in_tail_or_body() {
		let mut buf = [rgba(255, 128, 64, 0); 11 * 4];
		assert!(unsafe { rect_all_transparent(buf.as_ptr(), 9, 4, 11) });
		// Nonzero alpha in padding outside width does not count.
		buf[10] = rgba(0, 0, 0, 1);
		assert!(unsafe { rect_all_transparent(buf.as_ptr(), 9, 4, 11) });
		// Tail pixel inside width does count.
		buf[3 * 11 + 8] = rgba(0, 0, 0, 1);
		assert!(!unsafe { rect_all_transparent(buf.as_ptr(), 9, 4, 11) });
	}
}
