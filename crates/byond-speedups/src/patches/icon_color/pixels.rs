// SPDX-License-Identifier: MPL-2.0

//! Portable native-width SIMD (SSE2 / SSE4.2 / AVX2 / AVX-512 via
//! `fearless_simd`) and scalar RGBA8888 pixel kernels for `mapIconCol`,
//! `substIconCol`, and `multIcon`.

use super::SwapMode;
use fearless_simd::{
	Level, Select, Simd, SimdBase, SimdFloat, SimdInt, SimdMask, SimdNarrow, SimdWiden, dispatch,
};
use fearless_simd_macros::simd;

/// `0.5 - 2^-25` (`0x3EFF_FFFF`). Adding this in `f32` and truncating to `i32`
/// matches `((double)x + 0.5) as i32` clamped to `[0, 255]` for every `f32`
/// bit pattern, avoiding the single `0.5 - 2^-25 + 0.5 -> 1.0` round-up.
const HALF_M1_F32: f32 = f32::from_bits(0x3EFF_FFFF);

/// First `f64` value that overflows signed 32-bit `cvttsd2si` to `i32::MIN`
/// (which stock's branchless clamp maps to 0).
const I32_OVERFLOW_F64: f64 = 2_147_483_648.0;

#[inline]
const fn stock_vec_prefix(len: usize) -> usize {
	// Stock GCC's auto-vectorized SSE2 loop in `mapIconCol` (12-float) and
	// `multIcon` runs on 16-pixel chunks while `len - 1 > 15` (i.e. `len >=
	// 17`), leaving the last 1..=16 pixels for the x87 tail.
	if len >= 17 { (len - 1) & !15 } else { 0 }
}

#[inline]
fn f64_to_u8_stock(v: f64) -> u8 {
	// Matches `cvttsd2si` + `v & (~v >> 31)` + clamp to 255: NaN, negative, and
	// `>= 2^31` all become 0.
	if (0.0..I32_OVERFLOW_F64).contains(&v) {
		let i = v as i32;
		if i > 255 { 255 } else { i as u8 }
	} else {
		0
	}
}

#[inline]
fn map_rgb_pixel_tail(px: u32, m: &[f32; 12]) -> u32 {
	let [r, g, b, a] = px.to_le_bytes();
	let rf = f64::from(r);
	let gf = f64::from(g);
	let bf = f64::from(b);
	let or = f64_to_u8_stock(
		f64::from(m[3]) * gf + f64::from(m[0]) * rf + f64::from(m[6]) * bf + f64::from(m[9]) + 0.5,
	);
	let og = f64_to_u8_stock(
		f64::from(m[4]) * gf + f64::from(m[1]) * rf + f64::from(m[7]) * bf + f64::from(m[10]) + 0.5,
	);
	let ob = f64_to_u8_stock(
		f64::from(m[5]) * gf + f64::from(m[2]) * rf + f64::from(m[8]) * bf + f64::from(m[11]) + 0.5,
	);
	u32::from_le_bytes([or, og, ob, a])
}

#[inline]
fn map_rgba_pixel_scalar(px: u32, m: &[f32; 20]) -> u32 {
	let [r, g, b, a] = px.to_le_bytes();
	let rf = f64::from(r);
	let gf = f64::from(g);
	let bf = f64::from(b);
	let af = f64::from(a);
	let or = f64_to_u8_stock(
		f64::from(m[0]) * rf
			+ f64::from(m[4]) * gf
			+ f64::from(m[8]) * bf
			+ f64::from(m[12]) * af
			+ f64::from(m[16])
			+ 0.5,
	);
	let og = f64_to_u8_stock(
		f64::from(m[1]) * rf
			+ f64::from(m[5]) * gf
			+ f64::from(m[9]) * bf
			+ f64::from(m[13]) * af
			+ f64::from(m[17])
			+ 0.5,
	);
	let ob = f64_to_u8_stock(
		f64::from(m[2]) * rf
			+ f64::from(m[6]) * gf
			+ f64::from(m[10]) * bf
			+ f64::from(m[14]) * af
			+ f64::from(m[18])
			+ 0.5,
	);
	let oa = f64_to_u8_stock(
		rf * f64::from(m[3])
			+ gf * f64::from(m[7])
			+ bf * f64::from(m[11])
			+ af * f64::from(m[15])
			+ f64::from(m[19])
			+ 0.5,
	);
	u32::from_le_bytes([or, og, ob, oa])
}

#[inline]
fn set_intensity_pixel_tail(px: u32, r_scale: f64, g_scale: f64, b_scale: f64) -> u32 {
	let [r, g, b, a] = px.to_le_bytes();
	let or = f64_to_u8_stock(f64::from(r) * r_scale + 0.5);
	let og = f64_to_u8_stock(f64::from(g) * g_scale + 0.5);
	let ob = f64_to_u8_stock(f64::from(b) * b_scale + 0.5);
	u32::from_le_bytes([or, og, ob, a])
}

#[simd]
fn f32_to_u8_i32<S: Simd>(simd: S, x: S::f32s) -> S::u32s {
	let half = S::f32s::splat(simd, HALF_M1_F32);
	let zero = S::i32s::splat(simd, 0);
	let max255 = S::i32s::splat(simd, 255);
	(x + half)
		.to_int::<S::i32s>()
		.max(zero)
		.min(max255)
		.cast_unsigned()
}

#[simd]
fn f64_pair_to_u8_fast<S: Simd>(simd: S, lo: S::f64s, hi: S::f64s) -> S::u32s {
	let zero = S::f64s::splat(simd, 0.0);
	let max255 = S::f64s::splat(simd, 255.0);
	let lo_c = lo.max(zero).min(max255).floor();
	let hi_c = hi.max(zero).min(max255).floor();
	lo_c.narrow(hi_c).to_int::<S::i32s>().cast_unsigned()
}

#[simd]
fn f64_pair_to_u8_checked<S: Simd>(simd: S, lo: S::f64s, hi: S::f64s) -> S::u32s {
	let zero = S::f64s::splat(simd, 0.0);
	let max255 = S::f64s::splat(simd, 255.0);
	let limit = S::f64s::splat(simd, I32_OVERFLOW_F64);
	let lo_ok = lo.simd_ge(zero) & lo.simd_lt(limit);
	let hi_ok = hi.simd_ge(zero) & hi.simd_lt(limit);
	let lo_c = lo_ok.select(lo.min(max255).floor(), zero);
	let hi_c = hi_ok.select(hi.min(max255).floor(), zero);
	lo_c.narrow(hi_c).to_int::<S::i32s>().cast_unsigned()
}

#[simd]
fn map_colors_rgb_simd<S: Simd>(simd: S, buf: &mut [u32], m: &[f32; 12]) {
	let n = S::u32s::LEN;
	let vec_len = stock_vec_prefix(buf.len());
	let (head, tail) = buf.split_at_mut(vec_len);

	// `vec_len` is a multiple of 16, so SSE2 (4), AVX2 (8), and AVX-512 (16)
	// divide `head` with no remainder. Broadcast matrix entries on demand to
	// stay within 32-bit x86's 8 SIMD registers.
	for chunk in head.chunks_exact_mut(n) {
		let px = S::u32s::from_slice(simd, chunk);
		let r: S::f32s = (px & 0xFF_u32).cast_signed().to_float();
		let g: S::f32s = ((px >> 8) & 0xFF_u32).cast_signed().to_float();
		let b: S::f32s = ((px >> 16) & 0xFF_u32).cast_signed().to_float();

		let out_r = (((r * m[0]) + (g * m[3])) + (b * m[6])) + m[9];
		let mut out = (px & 0xFF00_0000_u32) | f32_to_u8_i32(simd, out_r);
		let out_g = (((r * m[1]) + (g * m[4])) + (b * m[7])) + m[10];
		out |= f32_to_u8_i32(simd, out_g) << 8;
		let out_b = (((g * m[5]) + (r * m[2])) + (b * m[8])) + m[11];
		out |= f32_to_u8_i32(simd, out_b) << 16;
		out.store_slice(chunk);
	}

	for px in tail {
		*px = map_rgb_pixel_tail(*px, m);
	}
}

#[simd]
fn map_colors_rgba_simd<S: Simd>(simd: S, buf: &mut [u32], m: &[f32; 20]) {
	let n = S::u32s::LEN;
	let md = m.map(f64::from);
	let alpha_unchanged = m[3] == 0.0
		&& m[7] == 0.0
		&& m[11] == 0.0
		&& m[15] == 1.0
		&& m[19] == 0.0
		&& m[12] == 0.0
		&& m[13] == 0.0
		&& m[14] == 0.0;
	// If every entry is bounded by 1e6, `255 * 4 * 1e6 + 1e6 + 0.5 < 2^31`, so
	// no lane can produce NaN or overflow `i32`.
	let bounded = md.iter().all(|&v| v.abs() <= 1_000_000.0);
	let half = S::f64s::splat(simd, 0.5);

	let mut chunks = buf.chunks_exact_mut(n);
	if alpha_unchanged && bounded {
		for chunk in &mut chunks {
			let px = S::u32s::from_slice(simd, chunk);
			let (r_lo, r_hi) = (px & 0xFF_u32).cast_signed().to_float::<S::f32s>().widen();
			let (g_lo, g_hi) = ((px >> 8) & 0xFF_u32)
				.cast_signed()
				.to_float::<S::f32s>()
				.widen();
			let (b_lo, b_hi) = ((px >> 16) & 0xFF_u32)
				.cast_signed()
				.to_float::<S::f32s>()
				.widen();

			let or_lo = (((r_lo * md[0]) + (g_lo * md[4])) + (b_lo * md[8])) + md[16] + half;
			let or_hi = (((r_hi * md[0]) + (g_hi * md[4])) + (b_hi * md[8])) + md[16] + half;
			let mut out = (px & 0xFF00_0000_u32) | f64_pair_to_u8_fast(simd, or_lo, or_hi);

			let og_lo = (((r_lo * md[1]) + (g_lo * md[5])) + (b_lo * md[9])) + md[17] + half;
			let og_hi = (((r_hi * md[1]) + (g_hi * md[5])) + (b_hi * md[9])) + md[17] + half;
			out |= f64_pair_to_u8_fast(simd, og_lo, og_hi) << 8;

			let ob_lo = (((r_lo * md[2]) + (g_lo * md[6])) + (b_lo * md[10])) + md[18] + half;
			let ob_hi = (((r_hi * md[2]) + (g_hi * md[6])) + (b_hi * md[10])) + md[18] + half;
			out |= f64_pair_to_u8_fast(simd, ob_lo, ob_hi) << 16;
			out.store_slice(chunk);
		}
	} else if bounded {
		for chunk in &mut chunks {
			let px = S::u32s::from_slice(simd, chunk);
			let (r_lo, r_hi) = (px & 0xFF_u32).cast_signed().to_float::<S::f32s>().widen();
			let (g_lo, g_hi) = ((px >> 8) & 0xFF_u32)
				.cast_signed()
				.to_float::<S::f32s>()
				.widen();
			let (b_lo, b_hi) = ((px >> 16) & 0xFF_u32)
				.cast_signed()
				.to_float::<S::f32s>()
				.widen();
			let (a_lo, a_hi) = (px >> 24).cast_signed().to_float::<S::f32s>().widen();

			let or_lo = ((((r_lo * md[0]) + (g_lo * md[4])) + (b_lo * md[8])) + (a_lo * md[12]))
				+ md[16]
				+ half;
			let or_hi = ((((r_hi * md[0]) + (g_hi * md[4])) + (b_hi * md[8])) + (a_hi * md[12]))
				+ md[16]
				+ half;
			let mut out = f64_pair_to_u8_fast(simd, or_lo, or_hi);

			let og_lo = ((((r_lo * md[1]) + (g_lo * md[5])) + (b_lo * md[9])) + (a_lo * md[13]))
				+ md[17]
				+ half;
			let og_hi = ((((r_hi * md[1]) + (g_hi * md[5])) + (b_hi * md[9])) + (a_hi * md[13]))
				+ md[17]
				+ half;
			out |= f64_pair_to_u8_fast(simd, og_lo, og_hi) << 8;

			let ob_lo = ((((r_lo * md[2]) + (g_lo * md[6])) + (b_lo * md[10])) + (a_lo * md[14]))
				+ md[18]
				+ half;
			let ob_hi = ((((r_hi * md[2]) + (g_hi * md[6])) + (b_hi * md[10])) + (a_hi * md[14]))
				+ md[18]
				+ half;
			out |= f64_pair_to_u8_fast(simd, ob_lo, ob_hi) << 16;

			let oa_lo = ((((r_lo * md[3]) + (g_lo * md[7])) + (b_lo * md[11])) + (a_lo * md[15]))
				+ md[19]
				+ half;
			let oa_hi = ((((r_hi * md[3]) + (g_hi * md[7])) + (b_hi * md[11])) + (a_hi * md[15]))
				+ md[19]
				+ half;
			out |= f64_pair_to_u8_fast(simd, oa_lo, oa_hi) << 24;
			out.store_slice(chunk);
		}
	} else {
		for chunk in &mut chunks {
			let px = S::u32s::from_slice(simd, chunk);
			let (r_lo, r_hi) = (px & 0xFF_u32).cast_signed().to_float::<S::f32s>().widen();
			let (g_lo, g_hi) = ((px >> 8) & 0xFF_u32)
				.cast_signed()
				.to_float::<S::f32s>()
				.widen();
			let (b_lo, b_hi) = ((px >> 16) & 0xFF_u32)
				.cast_signed()
				.to_float::<S::f32s>()
				.widen();
			let (a_lo, a_hi) = (px >> 24).cast_signed().to_float::<S::f32s>().widen();

			let or_lo = ((((r_lo * md[0]) + (g_lo * md[4])) + (b_lo * md[8])) + (a_lo * md[12]))
				+ md[16]
				+ half;
			let or_hi = ((((r_hi * md[0]) + (g_hi * md[4])) + (b_hi * md[8])) + (a_hi * md[12]))
				+ md[16]
				+ half;
			let mut out = f64_pair_to_u8_checked(simd, or_lo, or_hi);

			let og_lo = ((((r_lo * md[1]) + (g_lo * md[5])) + (b_lo * md[9])) + (a_lo * md[13]))
				+ md[17]
				+ half;
			let og_hi = ((((r_hi * md[1]) + (g_hi * md[5])) + (b_hi * md[9])) + (a_hi * md[13]))
				+ md[17]
				+ half;
			out |= f64_pair_to_u8_checked(simd, og_lo, og_hi) << 8;

			let ob_lo = ((((r_lo * md[2]) + (g_lo * md[6])) + (b_lo * md[10])) + (a_lo * md[14]))
				+ md[18]
				+ half;
			let ob_hi = ((((r_hi * md[2]) + (g_hi * md[6])) + (b_hi * md[10])) + (a_hi * md[14]))
				+ md[18]
				+ half;
			out |= f64_pair_to_u8_checked(simd, ob_lo, ob_hi) << 16;

			let oa_lo = ((((r_lo * md[3]) + (g_lo * md[7])) + (b_lo * md[11])) + (a_lo * md[15]))
				+ md[19]
				+ half;
			let oa_hi = ((((r_hi * md[3]) + (g_hi * md[7])) + (b_hi * md[11])) + (a_hi * md[15]))
				+ md[19]
				+ half;
			out |= f64_pair_to_u8_checked(simd, oa_lo, oa_hi) << 24;
			out.store_slice(chunk);
		}
	}

	for px in chunks.into_remainder() {
		*px = map_rgba_pixel_scalar(*px, m);
	}
}

pub(crate) fn map_colors_rgb(buf: &mut [u32], m: &[f32; 12]) {
	dispatch!(Level::new(), simd => map_colors_rgb_simd(simd, buf, m));
}

pub(crate) fn map_colors_rgba(buf: &mut [u32], m: &[f32; 20]) {
	dispatch!(Level::new(), simd => map_colors_rgba_simd(simd, buf, m));
}

#[inline]
fn swap_pixel_matches(mode: SwapMode, px: u32, old_col: u32) -> bool {
	let old_zero_a = (old_col >> 24) == 0;
	match mode {
		SwapMode::RgbaToRgba => {
			if old_zero_a {
				(px >> 24) == 0
			} else {
				px == old_col
			}
		}
		SwapMode::RgbToRgba | SwapMode::RgbKeepAlpha => {
			(old_zero_a && (px >> 24) == 0) || (px & 0x00FF_FFFF) == (old_col & 0x00FF_FFFF)
		}
	}
}

#[inline]
fn swap_pixel_replace(mode: SwapMode, px: u32, new_col: u32) -> u32 {
	match mode {
		SwapMode::RgbaToRgba | SwapMode::RgbToRgba => new_col,
		SwapMode::RgbKeepAlpha => (px & 0xFF00_0000) | (new_col & 0x00FF_FFFF),
	}
}

#[simd]
fn swap_lane_mask<S: Simd>(
	simd: S,
	mode: SwapMode,
	px: S::u32s,
	old_col: u32,
	old_vec: S::u32s,
) -> <S::u32s as SimdBase<S>>::Mask {
	let old_zero_a = (old_col >> 24) == 0;
	match mode {
		SwapMode::RgbaToRgba => {
			if old_zero_a {
				(px & 0xFF00_0000_u32).simd_eq(S::u32s::splat(simd, 0))
			} else {
				px.simd_eq(old_vec)
			}
		}
		SwapMode::RgbToRgba | SwapMode::RgbKeepAlpha => {
			let rgb_eq = (px & 0x00FF_FFFF_u32).simd_eq(old_vec);
			if old_zero_a {
				rgb_eq | (px & 0xFF00_0000_u32).simd_eq(S::u32s::splat(simd, 0))
			} else {
				rgb_eq
			}
		}
	}
}

#[simd]
fn swap_color_any_match_simd<S: Simd>(simd: S, mode: SwapMode, buf: &[u32], old_col: u32) -> bool {
	let n = S::u32s::LEN;
	let old_target = match mode {
		SwapMode::RgbaToRgba => old_col,
		SwapMode::RgbToRgba | SwapMode::RgbKeepAlpha => old_col & 0x00FF_FFFF,
	};
	let old_vec = S::u32s::splat(simd, old_target);
	let mut chunks = buf.chunks_exact(n);
	for chunk in &mut chunks {
		let px = S::u32s::from_slice(simd, chunk);
		if swap_lane_mask(simd, mode, px, old_col, old_vec).any_true() {
			return true;
		}
	}
	chunks
		.remainder()
		.iter()
		.any(|&px| swap_pixel_matches(mode, px, old_col))
}

#[simd]
fn swap_color_slice_simd<S: Simd>(
	simd: S,
	mode: SwapMode,
	buf: &mut [u32],
	old_col: u32,
	new_col: u32,
) -> bool {
	let n = S::u32s::LEN;
	let old_target = match mode {
		SwapMode::RgbaToRgba => old_col,
		SwapMode::RgbToRgba | SwapMode::RgbKeepAlpha => old_col & 0x00FF_FFFF,
	};
	let old_vec = S::u32s::splat(simd, old_target);
	let new_vec = S::u32s::splat(simd, match mode {
		SwapMode::RgbaToRgba | SwapMode::RgbToRgba => new_col,
		SwapMode::RgbKeepAlpha => new_col & 0x00FF_FFFF,
	});
	let mut changed = false;
	let mut chunks = buf.chunks_exact_mut(n);
	for chunk in &mut chunks {
		let px = S::u32s::from_slice(simd, chunk);
		let m = swap_lane_mask(simd, mode, px, old_col, old_vec);
		if m.any_true() {
			changed = true;
			let repl = match mode {
				SwapMode::RgbaToRgba | SwapMode::RgbToRgba => new_vec,
				SwapMode::RgbKeepAlpha => (px & 0xFF00_0000_u32) | new_vec,
			};
			m.select(repl, px).store_slice(chunk);
		}
	}
	for px in chunks.into_remainder() {
		if swap_pixel_matches(mode, *px, old_col) {
			changed = true;
			*px = swap_pixel_replace(mode, *px, new_col);
		}
	}
	changed
}

pub(crate) fn swap_color_any_match(mode: SwapMode, buf: &[u32], old_col: u32) -> bool {
	dispatch!(Level::new(), simd => swap_color_any_match_simd(simd, mode, buf, old_col))
}

pub(crate) fn swap_color_slice(
	mode: SwapMode,
	buf: &mut [u32],
	old_col: u32,
	new_col: u32,
) -> bool {
	dispatch!(Level::new(), simd => swap_color_slice_simd(simd, mode, buf, old_col, new_col))
}

#[simd]
fn set_intensity_simd<S: Simd>(simd: S, buf: &mut [u32], r: f32, g: f32, b: f32) {
	let n = S::u32s::LEN;
	if r == 0.0 && g == 0.0 && b == 0.0 {
		let mut chunks = buf.chunks_exact_mut(n);
		for chunk in &mut chunks {
			let px = S::u32s::from_slice(simd, chunk);
			(px & 0xFF00_0000_u32).store_slice(chunk);
		}
		for px in chunks.into_remainder() {
			*px &= 0xFF00_0000;
		}
		return;
	}

	let vec_len = stock_vec_prefix(buf.len());
	let (head, tail) = buf.split_at_mut(vec_len);
	let vr = S::f32s::splat(simd, r);
	let vg = S::f32s::splat(simd, g);
	let vb = S::f32s::splat(simd, b);

	for chunk in head.chunks_exact_mut(n) {
		let px = S::u32s::from_slice(simd, chunk);
		let cr: S::f32s = (px & 0xFF_u32).cast_signed().to_float();
		let cg: S::f32s = ((px >> 8) & 0xFF_u32).cast_signed().to_float();
		let cb: S::f32s = ((px >> 16) & 0xFF_u32).cast_signed().to_float();

		let pr = f32_to_u8_i32(simd, cr * vr);
		let pg = f32_to_u8_i32(simd, cg * vg);
		let pb = f32_to_u8_i32(simd, cb * vb);
		(pr | (pg << 8) | (pb << 16) | (px & 0xFF00_0000_u32)).store_slice(chunk);
	}

	let r64 = f64::from(r);
	let g64 = f64::from(g);
	let b64 = f64::from(b);
	for px in tail {
		*px = set_intensity_pixel_tail(*px, r64, g64, b64);
	}
}

pub(crate) fn set_intensity(buf: &mut [u32], r: f32, g: f32, b: f32) {
	dispatch!(Level::new(), simd => set_intensity_simd(simd, buf, r, g, b));
}

#[cfg(test)]
mod tests {
	use super::{
		HALF_M1_F32, SwapMode, f64_to_u8_stock, map_colors_rgb, map_colors_rgba,
		map_rgb_pixel_tail, map_rgba_pixel_scalar, set_intensity, set_intensity_pixel_tail,
		stock_vec_prefix, swap_color_any_match, swap_color_slice, swap_pixel_matches,
		swap_pixel_replace,
	};

	const fn rgba(r: u8, g: u8, b: u8, a: u8) -> u32 {
		u32::from_le_bytes([r, g, b, a])
	}

	fn sample_buf(len: usize) -> Vec<u32> {
		let vals = [0u8, 1, 50, 127, 128, 200, 254, 255];
		(0..len)
			.map(|i| {
				let r = vals[i % vals.len()];
				let g = vals[(i * 3 + 1) % vals.len()];
				let b = vals[(i * 5 + 2) % vals.len()];
				let a = vals[(i * 7 + 3) % vals.len()];
				rgba(r, g, b, a)
			})
			.collect()
	}

	#[test]
	fn half_m1_f32_matches_f64_plus_half_around_all_boundaries() {
		for k in -2i32..=260 {
			let base = ((k as f32) - 0.5).to_bits();
			for delta in -4i32..=4 {
				let x = f32::from_bits(base.wrapping_add(delta as u32));
				let expected = f64_to_u8_stock(f64::from(x) + 0.5);
				let fast_i = (x + HALF_M1_F32) as i32;
				let fast = fast_i.clamp(0, 255) as u8;
				assert_eq!(fast, expected, "mismatch at x={x:?} (k={k}, d={delta})");
			}
		}
	}

	#[test]
	fn map_colors_rgb_matches_stock_split_precision_across_lengths() {
		let matrices: [[f32; 12]; 3] = [
			[
				0.3, 0.3, 0.3, 0.59, 0.59, 0.59, 0.11, 0.11, 0.11, 0.0, 0.0, 0.0,
			],
			[
				-1.0, 0.0, 0.25, 0.1, -0.5, 0.75, 0.0, 0.33, -0.2, 255.0, 12.75, -25.5,
			],
			[
				0.01, 0.0, 0.0, 0.0, 0.01, 0.0, 0.0, 0.0, 0.01, 0.0, 0.0, 0.0,
			],
		];
		for m in &matrices {
			for &len in &[0usize, 1, 3, 4, 8, 15, 16, 17, 32, 33, 64, 1024] {
				let mut fast = sample_buf(len);
				let mut expected = fast.clone();
				map_colors_rgb(&mut fast, m);

				let prefix = stock_vec_prefix(len);
				for px in &mut expected[..prefix] {
					let [r, g, b, a] = px.to_le_bytes();
					let (rf, gf, bf) = (r as f32, g as f32, b as f32);
					let or = f64_to_u8_stock(
						f64::from((((rf * m[0]) + (gf * m[3])) + (bf * m[6])) + m[9]) + 0.5,
					);
					let og = f64_to_u8_stock(
						f64::from((((rf * m[1]) + (gf * m[4])) + (bf * m[7])) + m[10]) + 0.5,
					);
					let ob = f64_to_u8_stock(
						f64::from((((gf * m[5]) + (rf * m[2])) + (bf * m[8])) + m[11]) + 0.5,
					);
					*px = rgba(or, og, ob, a);
				}
				for px in &mut expected[prefix..] {
					*px = map_rgb_pixel_tail(*px, m);
				}
				assert_eq!(fast, expected, "rgb len={len}");
			}
		}
	}

	#[test]
	fn map_colors_rgba_matches_scalar_for_general_and_alpha_identity() {
		let matrices: [[f32; 20]; 4] = [
			[
				0.3, 0.3, 0.3, 0.0, 0.59, 0.59, 0.59, 0.0, 0.11, 0.11, 0.11, 0.0, 0.0, 0.0, 0.0,
				1.0, 0.0, 0.0, 0.0, 0.0,
			],
			[
				0.8, 0.1, 0.05, 0.2, 0.05, 0.7, 0.1, -0.1, 0.1, 0.05, 0.9, 0.3, 0.25, -0.25, 0.5,
				0.6, 25.5, -12.75, 51.0, 10.2,
			],
			[
				-1.0, 0.0, 0.0, 0.0, 0.0, -1.0, 0.0, 0.0, 0.0, 0.0, -1.0, 0.0, 0.0, 0.0, 0.0, -1.0,
				255.0, 255.0, 255.0, 255.0,
			],
			// Overflow and NaN handling: must clamp to 0 like `cvttsd2si`.
			[
				1e12,
				f32::NAN,
				-1e12,
				1.0,
				0.0,
				0.0,
				0.0,
				0.0,
				0.0,
				0.0,
				0.0,
				0.0,
				0.0,
				0.0,
				0.0,
				1.0,
				0.0,
				0.0,
				0.0,
				0.0,
			],
		];
		for m in &matrices {
			for &len in &[0usize, 1, 2, 3, 4, 7, 8, 15, 16, 17, 33] {
				let mut fast = sample_buf(len);
				let mut expected = fast.clone();
				map_colors_rgba(&mut fast, m);
				for px in &mut expected {
					*px = map_rgba_pixel_scalar(*px, m);
				}
				assert_eq!(fast, expected, "rgba len={len}");
			}
		}
	}

	#[test]
	fn swap_color_simd_matches_scalar_all_modes() {
		let modes = [
			SwapMode::RgbaToRgba,
			SwapMode::RgbToRgba,
			SwapMode::RgbKeepAlpha,
		];
		let pairs = [
			(rgba(50, 127, 200, 255), rgba(10, 20, 30, 255)),
			(rgba(0, 0, 0, 0), rgba(10, 20, 30, 128)),
			(rgba(255, 0, 1, 254), rgba(0, 0, 0, 0)),
			(rgba(123, 45, 67, 89), rgba(1, 2, 3, 4)),
		];
		for mode in modes {
			for &(old_col, new_col) in &pairs {
				for &len in &[0usize, 1, 3, 4, 7, 8, 15, 16, 17, 33] {
					let mut fast = sample_buf(len);
					let mut expected = fast.clone();
					let any_fast = swap_color_any_match(mode, &fast, old_col);
					let changed_fast = swap_color_slice(mode, &mut fast, old_col, new_col);
					let mut changed_exp = false;
					for px in &mut expected {
						if swap_pixel_matches(mode, *px, old_col) {
							changed_exp = true;
							*px = swap_pixel_replace(mode, *px, new_col);
						}
					}
					assert_eq!(any_fast, changed_exp, "any_match len={len}");
					assert_eq!(changed_fast, changed_exp, "changed len={len}");
					assert_eq!(fast, expected, "pixels len={len}");
				}
			}
		}
	}

	#[test]
	fn set_intensity_matches_stock_split_precision_across_lengths() {
		let scales = [
			(0.0f32, 0.0f32, 0.0f32),
			(0.01, 0.01, 0.01),
			(0.5, 1.25, 2.75),
			(1e12, f32::NAN, 0.33333334),
		];
		for &(r, g, b) in &scales {
			for &len in &[0usize, 1, 3, 4, 8, 15, 16, 17, 32, 33, 1024] {
				let mut fast = sample_buf(len);
				let mut expected = fast.clone();
				set_intensity(&mut fast, r, g, b);

				let prefix = stock_vec_prefix(len);
				for px in &mut expected[..prefix] {
					let [cr, cg, cb, ca] = px.to_le_bytes();
					let or = f64_to_u8_stock(f64::from((cr as f32) * r) + 0.5);
					let og = f64_to_u8_stock(f64::from((cg as f32) * g) + 0.5);
					let ob = f64_to_u8_stock(f64::from((cb as f32) * b) + 0.5);
					*px = rgba(or, og, ob, ca);
				}
				for px in &mut expected[prefix..] {
					*px = set_intensity_pixel_tail(*px, f64::from(r), f64::from(g), f64::from(b));
				}
				assert_eq!(fast, expected, "intensity ({r}, {g}, {b}) len={len}");
			}
		}
	}
}
