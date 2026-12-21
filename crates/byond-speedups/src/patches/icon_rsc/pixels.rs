// SPDX-License-Identifier: MPL-2.0

//! Portable SIMD (`fearless_simd`) pixel analysis, palette indexing, bit
//! packing, and RGBA PNG scanline filtering for `icon_rsc`.

use fearless_simd::{Level, Simd, SimdBase, SimdMask, SimdWiden, dispatch};
use fearless_simd_macros::simd;

/// Result of scanning an RGBA8888 pixel buffer's alpha channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AlphaClass {
	/// At least one pixel has `1 <= alpha <= 254`, so the PNG cannot use
	/// BYOND's single-transparent-entry palette format and must emit RGBA8888.
	pub has_semi: bool,
	/// At least one pixel has `alpha == 0`.
	pub has_transparent: bool,
}

#[simd]
fn classify_alpha_simd<S: Simd>(simd: S, pixels: &[u32]) -> AlphaClass {
	let n = S::u32s::LEN;
	let one = S::u32s::splat(simd, 1);
	let mask_fe = S::u32s::splat(simd, 0xFE);
	let mut min_a = S::u32s::splat(simd, 255);
	let mut semi_acc = S::u32s::splat(simd, 0);

	// Check in 1024-pixel blocks so large semi-transparent RGBA images bail
	// early instead of scanning the entire sheet.
	let chunks = pixels.chunks_exact(n);
	let rem = chunks.remainder();
	let mut block_iters = 0usize;
	for chunk in chunks {
		let px = S::u32s::from_slice(simd, chunk);
		let a = px >> 24;
		min_a = min_a.min(a);
		// `(a + 1) & 0xFE` is 0 iff `a == 0` (`1 & 0xFE == 0`) or `a == 255`
		// (`256 & 0xFE == 0`), and nonzero for every `1..=254`.
		semi_acc |= (a + one) & mask_fe;
		block_iters += 1;
		if block_iters == 64 {
			block_iters = 0;
			if !semi_acc.simd_eq(0u32).all_true() {
				return AlphaClass {
					has_semi: true,
					has_transparent: min_a.simd_eq(0u32).any_true(),
				};
			}
		}
	}

	let mut has_semi = !semi_acc.simd_eq(0u32).all_true();
	let mut has_transparent = min_a.simd_eq(0u32).any_true();
	for &px in rem {
		let a = px >> 24;
		if ((a + 1) & 0xFE) != 0 {
			has_semi = true;
		}
		if a == 0 {
			has_transparent = true;
		}
	}
	AlphaClass {
		has_semi,
		has_transparent,
	}
}

pub(super) fn classify_alpha(level: Level, pixels: &[u32]) -> AlphaClass {
	dispatch!(level, simd => classify_alpha_simd(simd, pixels))
}

const PAL_HASH_SIZE: usize = 1024;
const PAL_HASH_MASK: usize = PAL_HASH_SIZE - 1;

/// Reusable generation-stamped hash table and RGB palette storage for up to
/// 256 colors. Avoids per-call `memset` and heap allocation.
pub(super) struct PaletteScratch {
	keys: [u32; PAL_HASH_SIZE],
	vals: [u8; PAL_HASH_SIZE],
	stamps: [u32; PAL_HASH_SIZE],
	epoch: u32,
	pub rgb: [u8; 256 * 3],
}

impl PaletteScratch {
	pub fn new() -> Self {
		Self {
			keys: [0; PAL_HASH_SIZE],
			vals: [0; PAL_HASH_SIZE],
			stamps: [0; PAL_HASH_SIZE],
			epoch: 0,
			rgb: [0; 256 * 3],
		}
	}

	#[inline]
	fn next_epoch(&mut self) -> u32 {
		self.epoch = self.epoch.wrapping_add(1);
		if self.epoch == 0 {
			self.stamps.fill(0);
			self.epoch = 1;
		}
		self.epoch
	}
}

/// Indexes a binary-alpha (`alpha` is 0 or 255 for every pixel) RGBA8888 image
/// into a 1..=256 entry palette in a single pass.
///
/// When `has_transparent` is true, palette entry 0 is reserved for transparent
/// (`tRNS = [0]`), so every transparent pixel maps to index 0 directly without
/// hashing or a second remapping pass. Returns `None` if the image has more
/// than 256 unique entries.
pub(super) fn build_palette(
	pixels: &[u32],
	has_transparent: bool,
	scratch: &mut PaletteScratch,
	indices: &mut Vec<u8>,
) -> Option<usize> {
	let epoch = scratch.next_epoch();
	indices.clear();
	indices.reserve(pixels.len());

	let mut count = 0usize;
	if has_transparent {
		scratch.rgb[0] = 0;
		scratch.rgb[1] = 0;
		scratch.rgb[2] = 0;
		count = 1;
	}

	// Sentinel with alpha=1 cannot match any binary-alpha pixel.
	let mut prev_px = 0x0100_0000_u32;
	let mut prev_idx = 0u8;

	// SAFETY: we reserved `pixels.len()` bytes and write one byte per pixel.
	let out_ptr = indices.as_mut_ptr();
	let mut out_i = 0usize;

	for &px in pixels {
		let idx = if px < 0x0100_0000 {
			0u8
		} else if px == prev_px {
			prev_idx
		} else {
			let mut slot = (px.wrapping_mul(0x9E37_79B1) >> 22) as usize;
			let found = loop {
				if scratch.stamps[slot] != epoch {
					if count == 256 {
						return None;
					}
					let idx = count as u8;
					scratch.stamps[slot] = epoch;
					scratch.keys[slot] = px;
					scratch.vals[slot] = idx;
					let base = count * 3;
					scratch.rgb[base] = px as u8;
					scratch.rgb[base + 1] = (px >> 8) as u8;
					scratch.rgb[base + 2] = (px >> 16) as u8;
					count += 1;
					break idx;
				}
				if scratch.keys[slot] == px {
					break scratch.vals[slot];
				}
				slot = (slot + 1) & PAL_HASH_MASK;
			};
			prev_px = px;
			prev_idx = found;
			found
		};
		// SAFETY: `out_i < pixels.len() <= indices.capacity()`.
		unsafe { *out_ptr.add(out_i) = idx };
		out_i += 1;
	}

	// SAFETY: initialized all `pixels.len()` bytes above.
	unsafe { indices.set_len(out_i) };
	Some(count.max(1))
}

/// Optimal PNG bit depth for an indexed palette of `num_colors` entries.
#[inline]
pub(super) const fn palette_bit_depth(num_colors: usize) -> u8 {
	if num_colors <= 2 {
		1
	} else if num_colors <= 4 {
		2
	} else if num_colors <= 16 {
		4
	} else {
		8
	}
}

/// Packs 8-bit palette indices into PNG scanlines with filter `0` (`None`).
///
/// Filtering palette indices with Sub/Up/Avg/Paeth performs arithmetic on
/// arbitrary index numbers and hurts both encoding speed and compression.
pub(super) fn pack_indexed_scanlines(
	indices: &[u8],
	width: usize,
	height: usize,
	bit_depth: u8,
	out: &mut Vec<u8>,
) {
	let row_bytes = (width * usize::from(bit_depth)).div_ceil(8);
	out.clear();
	out.reserve(height * (1 + row_bytes));

	for y in 0..height {
		let row = &indices[y * width..(y + 1) * width];
		out.push(0);
		match bit_depth {
			8 => out.extend_from_slice(row),
			4 => {
				let (pairs, rem) = row.as_chunks::<2>();
				for &[a, b] in pairs {
					out.push((a << 4) | b);
				}
				if let Some(&last) = rem.first() {
					out.push(last << 4);
				}
			}
			2 => {
				let (quads, rem) = row.as_chunks::<4>();
				for &[a, b, c, d] in quads {
					out.push((a << 6) | (b << 4) | (c << 2) | d);
				}
				if !rem.is_empty() {
					let mut byte = 0u8;
					for (i, &v) in rem.iter().enumerate() {
						byte |= v << (6 - 2 * i);
					}
					out.push(byte);
				}
			}
			1 => {
				let (octs, rem) = row.as_chunks::<8>();
				for &[a, b, c, d, e, f, g, h] in octs {
					out.push(
						(a << 7)
							| (b << 6)
							| (c << 5)
							| (d << 4)
							| (e << 3)
							| (f << 2)
							| (g << 1)
							| h,
					);
				}
				if !rem.is_empty() {
					let mut byte = 0u8;
					for (i, &v) in rem.iter().enumerate() {
						byte |= v << (7 - i);
					}
					out.push(byte);
				}
			}
			_ => unreachable!("invalid PNG palette bit depth"),
		}
	}
}

#[inline]
fn abs_i8_byte(b: u8) -> u32 {
	u32::from(b.min(b.wrapping_neg()))
}

#[simd]
fn accum_abs_u16<S: Simd>(simd: S, v: S::u8s, acc: S::u16s) -> S::u16s {
	let zero = S::u8s::splat(simd, 0);
	let (lo, hi) = v.min(zero - v).widen();
	acc + lo + hi
}

#[inline]
fn hsum_u16<S: Simd>(v: S::u16s) -> u32 {
	let mut sum = 0u32;
	for &lane in v.as_slice() {
		sum += u32::from(lane);
	}
	sum
}

/// Evaluates `None` and `Sub` (`bpp = 4`) on row 0 and appends the lower-cost
/// filtered scanline to `out`.
#[simd]
fn filter_rgba_row0_simd<S: Simd>(simd: S, cur: &[u8], sub_buf: &mut [u8], out: &mut Vec<u8>) {
	let len = cur.len();
	let n = S::u8s::LEN;

	let mut score_none = 0u32;
	let mut score_sub = 0u32;

	// First pixel (4 bytes): Sub equals None because left neighbor is 0.
	let head = len.min(4);
	for i in 0..head {
		let b = cur[i];
		sub_buf[i] = b;
		let a = abs_i8_byte(b);
		score_none += a;
		score_sub += a;
	}

	// Each u16 lane adds at most 2 * 128 = 256 per vector iteration, so 255
	// iterations fit without overflow (`255 * 256 = 65280 <= 65535`).
	let mut acc_none = S::u16s::splat(simd, 0);
	let mut acc_sub = S::u16s::splat(simd, 0);
	let mut batch = 0u32;

	let mut i = head;
	while i + n <= len {
		let c = S::u8s::from_slice(simd, &cur[i..i + n]);
		let l = S::u8s::from_slice(simd, &cur[i - 4..i - 4 + n]);
		let s = c - l;
		s.store_slice(&mut sub_buf[i..i + n]);
		acc_none = accum_abs_u16(simd, c, acc_none);
		acc_sub = accum_abs_u16(simd, s, acc_sub);
		batch += 1;
		if batch == 255 {
			score_none += hsum_u16::<S>(acc_none);
			score_sub += hsum_u16::<S>(acc_sub);
			acc_none = S::u16s::splat(simd, 0);
			acc_sub = S::u16s::splat(simd, 0);
			batch = 0;
		}
		i += n;
	}
	score_none += hsum_u16::<S>(acc_none);
	score_sub += hsum_u16::<S>(acc_sub);
	while i < len {
		let c = cur[i];
		let s = c.wrapping_sub(cur[i - 4]);
		sub_buf[i] = s;
		score_none += abs_i8_byte(c);
		score_sub += abs_i8_byte(s);
		i += 1;
	}

	if score_sub < score_none {
		out.push(1);
		out.extend_from_slice(sub_buf);
	} else {
		out.push(0);
		out.extend_from_slice(cur);
	}
}

/// Evaluates `None`, `Sub` (`bpp = 4`), and `Up` on row `y > 0` in one SIMD
/// pass and appends the lowest-cost filtered scanline to `out`.
#[simd]
fn filter_rgba_row_simd<S: Simd>(
	simd: S,
	cur: &[u8],
	prev: &[u8],
	sub_buf: &mut [u8],
	up_buf: &mut [u8],
	out: &mut Vec<u8>,
) {
	let len = cur.len();
	let n = S::u8s::LEN;

	let mut score_none = 0u32;
	let mut score_sub = 0u32;
	let mut score_up = 0u32;

	let head = len.min(4);
	for i in 0..head {
		let c = cur[i];
		let u = c.wrapping_sub(prev[i]);
		sub_buf[i] = c;
		up_buf[i] = u;
		let ac = abs_i8_byte(c);
		score_none += ac;
		score_sub += ac;
		score_up += abs_i8_byte(u);
	}

	let mut acc_none = S::u16s::splat(simd, 0);
	let mut acc_sub = S::u16s::splat(simd, 0);
	let mut acc_up = S::u16s::splat(simd, 0);
	let mut batch = 0u32;

	let mut i = head;
	while i + n <= len {
		let c = S::u8s::from_slice(simd, &cur[i..i + n]);
		let l = S::u8s::from_slice(simd, &cur[i - 4..i - 4 + n]);
		let p = S::u8s::from_slice(simd, &prev[i..i + n]);
		let s = c - l;
		let u = c - p;
		s.store_slice(&mut sub_buf[i..i + n]);
		u.store_slice(&mut up_buf[i..i + n]);
		acc_none = accum_abs_u16(simd, c, acc_none);
		acc_sub = accum_abs_u16(simd, s, acc_sub);
		acc_up = accum_abs_u16(simd, u, acc_up);
		batch += 1;
		if batch == 255 {
			score_none += hsum_u16::<S>(acc_none);
			score_sub += hsum_u16::<S>(acc_sub);
			score_up += hsum_u16::<S>(acc_up);
			acc_none = S::u16s::splat(simd, 0);
			acc_sub = S::u16s::splat(simd, 0);
			acc_up = S::u16s::splat(simd, 0);
			batch = 0;
		}
		i += n;
	}
	score_none += hsum_u16::<S>(acc_none);
	score_sub += hsum_u16::<S>(acc_sub);
	score_up += hsum_u16::<S>(acc_up);
	while i < len {
		let c = cur[i];
		let s = c.wrapping_sub(cur[i - 4]);
		let u = c.wrapping_sub(prev[i]);
		sub_buf[i] = s;
		up_buf[i] = u;
		score_none += abs_i8_byte(c);
		score_sub += abs_i8_byte(s);
		score_up += abs_i8_byte(u);
		i += 1;
	}

	if score_up <= score_sub && score_up < score_none {
		out.push(2);
		out.extend_from_slice(up_buf);
	} else if score_sub < score_none {
		out.push(1);
		out.extend_from_slice(sub_buf);
	} else {
		out.push(0);
		out.extend_from_slice(cur);
	}
}

/// Filters an RGBA8888 pixel buffer into PNG scanlines (`height * (1 + 4 *
/// width)` bytes) using SIMD adaptive `None` / `Sub` / `Up` selection.
pub(super) fn filter_rgba_scanlines(
	level: Level,
	pixels: &[u32],
	width: usize,
	height: usize,
	sub_buf: &mut Vec<u8>,
	up_buf: &mut Vec<u8>,
	out: &mut Vec<u8>,
) {
	let row_bytes = width * 4;
	out.clear();
	out.reserve(height * (1 + row_bytes));
	if height == 0 || row_bytes == 0 {
		for _ in 0..height {
			out.push(0);
		}
		return;
	}
	sub_buf.resize(row_bytes, 0);
	up_buf.resize(row_bytes, 0);

	// SAFETY: `pixels` holds `width * height` `u32` values in native LE
	// `[r, g, b, a]` byte order.
	let bytes =
		unsafe { std::slice::from_raw_parts(pixels.as_ptr().cast::<u8>(), pixels.len() * 4) };

	let row0 = &bytes[..row_bytes];
	dispatch!(level, simd => filter_rgba_row0_simd(simd, row0, sub_buf, out));
	for y in 1..height {
		let prev = &bytes[(y - 1) * row_bytes..y * row_bytes];
		let cur = &bytes[y * row_bytes..(y + 1) * row_bytes];
		dispatch!(level, simd => filter_rgba_row_simd(simd, cur, prev, sub_buf, up_buf, out));
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn rgba(r: u8, g: u8, b: u8, a: u8) -> u32 {
		u32::from_le_bytes([r, g, b, a])
	}

	fn unfilter_rgba(scanlines: &[u8], width: usize, height: usize) -> Vec<u8> {
		let row_bytes = width * 4;
		let mut out = vec![0u8; height * row_bytes];
		for y in 0..height {
			let src = &scanlines[y * (1 + row_bytes)..(y + 1) * (1 + row_bytes)];
			let filter = src[0];
			let data = &src[1..];
			let dst_off = y * row_bytes;
			for i in 0..row_bytes {
				let left = if i >= 4 { out[dst_off + i - 4] } else { 0 };
				let up = if y > 0 {
					out[(y - 1) * row_bytes + i]
				} else {
					0
				};
				out[dst_off + i] = match filter {
					0 => data[i],
					1 => data[i].wrapping_add(left),
					2 => data[i].wrapping_add(up),
					other => panic!("unexpected filter {other}"),
				};
			}
		}
		out
	}

	#[test]
	fn classify_alpha_detects_binary_and_semi() {
		let level = Level::new();
		let opaque = vec![rgba(10, 20, 30, 255); 100];
		assert_eq!(classify_alpha(level, &opaque), AlphaClass {
			has_semi: false,
			has_transparent: false,
		});

		let mut binary = opaque.clone();
		binary[73] = rgba(99, 88, 77, 0);
		assert_eq!(classify_alpha(level, &binary), AlphaClass {
			has_semi: false,
			has_transparent: true,
		});

		// Semi-transparent in SIMD tail
		let mut semi_tail = binary.clone();
		semi_tail[99] = rgba(1, 2, 3, 1);
		assert!(classify_alpha(level, &semi_tail).has_semi);

		// Semi-transparent at 254 in large buffer (> 1024 pixels)
		let mut big = vec![rgba(10, 20, 30, 255); 2055];
		big[1500] = rgba(10, 20, 30, 254);
		assert!(classify_alpha(level, &big).has_semi);
	}

	#[test]
	fn palette_reserves_zero_for_transparent_and_bails_at_257() {
		let mut scratch = PaletteScratch::new();
		let mut indices = Vec::new();
		// Different RGB values with alpha=0 must all map to index 0.
		let pixels = [
			rgba(10, 20, 30, 255),
			rgba(255, 0, 0, 0),
			rgba(10, 20, 30, 255),
			rgba(0, 255, 0, 0),
			rgba(40, 50, 60, 255),
		];
		let n = build_palette(&pixels, true, &mut scratch, &mut indices).expect("fits in palette");
		assert_eq!(n, 3);
		assert_eq!(indices, [1, 0, 1, 0, 2]);
		assert_eq!(&scratch.rgb[0..9], [0, 0, 0, 10, 20, 30, 40, 50, 60]);

		// Exactly 256 colors succeeds; 257th returns None.
		let mut exact256: Vec<u32> = (0..256).map(|i| rgba(i as u8, 0, 0, 255)).collect();
		assert_eq!(
			build_palette(&exact256, false, &mut scratch, &mut indices),
			Some(256)
		);
		exact256.push(rgba(0, 1, 0, 255));
		assert_eq!(
			build_palette(&exact256, false, &mut scratch, &mut indices),
			None
		);
	}

	#[test]
	fn pack_indexed_all_bit_depths() {
		let mut out = Vec::new();
		// 1-bit, odd width 9 (2 bytes/row)
		let row1 = [1, 0, 1, 1, 0, 0, 1, 0, 1];
		pack_indexed_scanlines(&row1, 9, 1, 1, &mut out);
		assert_eq!(out, [0, 0b1011_0010, 0b1000_0000]);

		// 2-bit, width 5 (2 bytes/row)
		let row2 = [3, 2, 1, 0, 2];
		pack_indexed_scanlines(&row2, 5, 1, 2, &mut out);
		assert_eq!(out, [0, 0b11_10_01_00, 0b10_00_00_00]);

		// 4-bit, width 3 (2 bytes/row)
		let row4 = [0xA, 0x5, 0xF];
		pack_indexed_scanlines(&row4, 3, 1, 4, &mut out);
		assert_eq!(out, [0, 0xA5, 0xF0]);

		// 8-bit
		let row8 = [10, 20, 30];
		pack_indexed_scanlines(&row8, 3, 1, 8, &mut out);
		assert_eq!(out, [0, 10, 20, 30]);
	}

	#[test]
	fn filter_rgba_round_trips_across_widths() {
		let level = Level::new();
		let mut sub = Vec::new();
		let mut up = Vec::new();
		let mut out = Vec::new();
		for &(w, h) in &[(1, 1), (3, 4), (16, 8), (32, 32), (37, 19)] {
			let pixels: Vec<u32> = (0..w * h)
				.map(|i| {
					let x = (i % w) as u8;
					let y = (i / w) as u8;
					rgba(
						x.wrapping_mul(7),
						y.wrapping_mul(11),
						(x ^ y).wrapping_mul(3),
						128,
					)
				})
				.collect();
			filter_rgba_scanlines(level, &pixels, w, h, &mut sub, &mut up, &mut out);
			let decoded = unfilter_rgba(&out, w, h);
			let expected: Vec<u8> = pixels.iter().flat_map(|p| p.to_le_bytes()).collect();
			assert_eq!(decoded, expected, "mismatch for {w}x{h}");
		}
	}
}
