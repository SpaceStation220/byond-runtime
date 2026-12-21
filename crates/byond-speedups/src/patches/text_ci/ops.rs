// SPDX-License-Identifier: MPL-2.0

//! Portable native-width SIMD (SSE2 / SSE4.2 / AVX2 / AVX-512 via
//! `fearless_simd`) and scalar kernels for case-insensitive ASCII search,
//! replacement, and casing, plus BYOND 516.1687 bounds normalization.

use fearless_simd::{Level, Select, Simd, SimdBase, SimdInt, SimdMask, dispatch, i8x16, u8x16};
use fearless_simd_macros::simd;

/// Bounds normalization matching `findtext_impl` (`0x3B3B30..0x3B3B99`) for
/// `world_dm_format_version > 0x200` and `hay.flags == 0`.
/// Returns `Some((start_byte, end_byte))` with `start_byte <= end_byte <=
/// hay_len`.
#[inline]
#[must_use]
pub(super) fn normalize_find_bounds(hay_len: i32, start: i32, end: i32) -> Option<(usize, usize)> {
	let mut s = start.wrapping_sub(1);
	if (s | end) == 0 {
		return Some((0, hay_len as usize));
	}
	if hay_len < s {
		return None;
	}
	if s < 0 {
		s = start.wrapping_add(hay_len);
		if s < 0 {
			s = 0;
		}
	}
	if end == 0 {
		return Some((s as usize, hay_len as usize));
	}
	let mut e = end.wrapping_sub(1);
	if hay_len <= e {
		return Some((s as usize, hay_len as usize));
	}
	if e < 0 {
		e = e.wrapping_add(hay_len).wrapping_add(1);
		if e < 0 {
			return None;
		}
	}
	if s > e {
		return None;
	}
	Some((s as usize, e as usize))
}

/// Bounds normalization matching `replacetext_impl` (`0x3BCD40..0x3BCD99`) for
/// non-UTF-8 byte indexing. Returns `Some((start_byte, end_byte))` with
/// `start_byte + needle_len <= end_byte <= hay_len`.
#[inline]
#[must_use]
pub(super) fn normalize_replace_bounds(
	hay_len: i32,
	needle_len: i32,
	start: i32,
	end: i32,
) -> Option<(usize, usize)> {
	let mut e = end.wrapping_sub(1);
	if hay_len < e {
		e = hay_len;
	} else if e < 0 {
		e = e.wrapping_add(hay_len).wrapping_add(1);
		if e < 0 {
			return None;
		}
	}
	let mut s = start.wrapping_sub(1);
	if hay_len < s {
		return None;
	}
	if s < 0 {
		let shifted = s.wrapping_add(hay_len).wrapping_add(1);
		s = if shifted < 0 { 0 } else { shifted };
	}
	if s.wrapping_add(needle_len) > e {
		return None;
	}
	Some((s as usize, e as usize))
}

/// Returns `(mask, key)` such that `(b | mask) == key` iff `b` matches `target`
/// under C-locale ASCII case folding, with zero false positives across all 256
/// byte values.
#[inline]
const fn ci_byte_key(target: u8) -> (u8, u8) {
	if target.is_ascii_alphabetic() {
		(0x20, target | 0x20)
	} else {
		(0x00, target)
	}
}

/// Case-insensitive ASCII substring search matching BYOND's C-locale `toupper`
/// loop on all 256 byte values. `needle` must be non-empty.
#[inline]
#[must_use]
pub(super) fn find_ascii_ci(hay: &[u8], needle: &[u8], level: Level) -> Option<usize> {
	let nlen = needle.len();
	debug_assert!(nlen > 0);
	if nlen > hay.len() {
		return None;
	}
	let (f_mask, f_key) = ci_byte_key(needle[0]);
	if nlen == 1 {
		if hay.len() < 16 {
			return hay.iter().position(|&b| (b | f_mask) == f_key);
		}
		return dispatch!(level, simd => find_byte_simd(simd, hay, f_mask, f_key));
	}
	let last_off = nlen - 1;
	let (l_mask, l_key) = ci_byte_key(needle[last_off]);
	let mid = &needle[1..last_off];
	let span = hay.len() - last_off;
	if span < 16 {
		return find_multi_scalar(hay, 0, span, last_off, f_mask, f_key, l_mask, l_key, mid);
	}
	dispatch!(level, simd => find_multi_simd(simd, hay, last_off, f_mask, f_key, l_mask, l_key, mid))
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn find_multi_scalar(
	hay: &[u8],
	start: usize,
	span: usize,
	last_off: usize,
	f_mask: u8,
	f_key: u8,
	l_mask: u8,
	l_key: u8,
	mid: &[u8],
) -> Option<usize> {
	for pos in start..span {
		if (hay[pos] | f_mask) == f_key
			&& (hay[pos + last_off] | l_mask) == l_key
			&& (mid.is_empty() || hay[pos + 1..pos + last_off].eq_ignore_ascii_case(mid))
		{
			return Some(pos);
		}
	}
	None
}

#[simd]
fn find_byte_simd<S: Simd>(simd: S, hay: &[u8], mask: u8, key: u8) -> Option<usize> {
	let v_mask = S::u8s::splat(simd, mask);
	let v_key = S::u8s::splat(simd, key);
	let mut i = 0usize;
	while i + S::u8s::LEN <= hay.len() {
		let chunk = S::u8s::from_slice(simd, &hay[i..i + S::u8s::LEN]);
		let bits = (chunk | v_mask).simd_eq(v_key).to_bitmask();
		if bits != 0 {
			return Some(i + bits.trailing_zeros() as usize);
		}
		i += S::u8s::LEN;
	}
	if S::u8s::LEN > 16 && i + 16 <= hay.len() {
		let m16 = u8x16::splat(simd, mask);
		let k16 = u8x16::splat(simd, key);
		while i + 16 <= hay.len() {
			let chunk = u8x16::from_slice(simd, &hay[i..i + 16]);
			let bits = (chunk | m16).simd_eq(k16).to_bitmask();
			if bits != 0 {
				return Some(i + bits.trailing_zeros() as usize);
			}
			i += 16;
		}
	}
	hay[i..]
		.iter()
		.position(|&b| (b | mask) == key)
		.map(|rel| i + rel)
}

#[simd]
#[allow(clippy::too_many_arguments)]
fn find_multi_simd<S: Simd>(
	simd: S,
	hay: &[u8],
	last_off: usize,
	f_mask: u8,
	f_key: u8,
	l_mask: u8,
	l_key: u8,
	mid: &[u8],
) -> Option<usize> {
	let span = hay.len() - last_off;
	let v_fmask = S::u8s::splat(simd, f_mask);
	let v_fkey = S::u8s::splat(simd, f_key);
	let v_lmask = S::u8s::splat(simd, l_mask);
	let v_lkey = S::u8s::splat(simd, l_key);
	let mut i = 0usize;
	while i + S::u8s::LEN <= span {
		let c_first = S::u8s::from_slice(simd, &hay[i..i + S::u8s::LEN]);
		let c_last = S::u8s::from_slice(simd, &hay[i + last_off..i + last_off + S::u8s::LEN]);
		let m = (c_first | v_fmask).simd_eq(v_fkey) & (c_last | v_lmask).simd_eq(v_lkey);
		let mut bits = m.to_bitmask();
		while bits != 0 {
			let cand = i + bits.trailing_zeros() as usize;
			if mid.is_empty() || hay[cand + 1..cand + last_off].eq_ignore_ascii_case(mid) {
				return Some(cand);
			}
			bits &= bits - 1;
		}
		i += S::u8s::LEN;
	}
	if S::u8s::LEN > 16 && i + 16 <= span {
		let fm16 = u8x16::splat(simd, f_mask);
		let fk16 = u8x16::splat(simd, f_key);
		let lm16 = u8x16::splat(simd, l_mask);
		let lk16 = u8x16::splat(simd, l_key);
		while i + 16 <= span {
			let c_first = u8x16::from_slice(simd, &hay[i..i + 16]);
			let c_last = u8x16::from_slice(simd, &hay[i + last_off..i + last_off + 16]);
			let m = (c_first | fm16).simd_eq(fk16) & (c_last | lm16).simd_eq(lk16);
			let mut bits = m.to_bitmask();
			while bits != 0 {
				let cand = i + bits.trailing_zeros() as usize;
				if mid.is_empty() || hay[cand + 1..cand + last_off].eq_ignore_ascii_case(mid) {
					return Some(cand);
				}
				bits &= bits - 1;
			}
			i += 16;
		}
	}
	find_multi_scalar(hay, i, span, last_off, f_mask, f_key, l_mask, l_key, mid)
}

/// Replaces every case-insensitive ASCII match of `needle` inside
/// `hay[start..end]`, matching BYOND's `replacetext_impl` case-adjustment rule.
/// Writes the NUL-terminated result into `out` and returns `true` if at least
/// one match was replaced, or `false` (leaving `out` untouched) on zero
/// matches.
#[must_use]
pub(super) fn replace_ascii_ci(
	hay: &[u8],
	needle: &[u8],
	repl: &[u8],
	start: usize,
	end: usize,
	level: Level,
	out: &mut Vec<u8>,
) -> bool {
	debug_assert!(!needle.is_empty() && start <= end && end <= hay.len());
	let Some(first_rel) = find_ascii_ci(&hay[start..end], needle, level) else {
		return false;
	};
	let first_abs = start + first_rel;
	let nlen = needle.len();
	let auto_case = !repl.is_empty() && needle[0].is_ascii_lowercase();
	let allow_all_upper = repl.len() > 1 && nlen > 1;

	out.clear();
	let extra = repl.len().saturating_sub(nlen);
	out.reserve(hay.len() + extra + 1);
	out.extend_from_slice(&hay[..first_abs]);
	push_replacement(
		out,
		&hay[first_abs..first_abs + nlen],
		repl,
		auto_case,
		allow_all_upper,
		level,
	);

	let mut cursor = first_abs + nlen;
	while cursor + nlen <= end {
		let Some(rel) = find_ascii_ci(&hay[cursor..end], needle, level) else {
			break;
		};
		let abs = cursor + rel;
		out.extend_from_slice(&hay[cursor..abs]);
		push_replacement(
			out,
			&hay[abs..abs + nlen],
			repl,
			auto_case,
			allow_all_upper,
			level,
		);
		cursor = abs + nlen;
	}
	out.extend_from_slice(&hay[cursor..]);
	out.push(0);
	true
}

/// Matches stock `replacetext_impl`'s non-UTF-8 case adjustment
/// (`0x3BCEDA`..`0x3BCF30`):
/// - first matched byte not uppercase -> `repl` verbatim;
/// - else if `repl.len() > 1 && needle.len() > 1 && matched[1]` uppercase ->
///   `AddUpper(repl)`;
/// - else -> `toupper(repl[0])` followed by `&repl[1..]`.
#[inline]
fn push_replacement(
	out: &mut Vec<u8>,
	matched: &[u8],
	repl: &[u8],
	auto_case: bool,
	allow_all_upper: bool,
	level: Level,
) {
	if !auto_case || !matched[0].is_ascii_uppercase() {
		out.extend_from_slice(repl);
		return;
	}
	if allow_all_upper && matched[1].is_ascii_uppercase() {
		let base = out.len();
		out.resize(base + repl.len(), 0);
		transform_case_ascii(repl, &mut out[base..], true, level);
		return;
	}
	out.push(repl[0].to_ascii_uppercase());
	out.extend_from_slice(&repl[1..]);
}

/// Returns the index of the first ASCII byte that `uppertext` (`to_upper ==
/// true`) or `lowertext` (`to_upper == false`) would change, or `None` if the
/// entire slice is already in the target case.
#[inline]
#[must_use]
pub(super) fn find_first_case_change(bytes: &[u8], to_upper: bool, level: Level) -> Option<usize> {
	let base = if to_upper { b'a' } else { b'A' };
	if bytes.len() < 16 {
		return bytes.iter().position(|&b| b.wrapping_sub(base) < 26);
	}
	dispatch!(level, simd => scan_case_simd(simd, bytes, base))
}

/// Converts ASCII letters in `src` to uppercase (`to_upper == true`) or
/// lowercase (`to_upper == false`), writing into `dst` (same length).
#[inline]
pub(super) fn transform_case_ascii(src: &[u8], dst: &mut [u8], to_upper: bool, level: Level) {
	debug_assert_eq!(src.len(), dst.len());
	let base = if to_upper { b'a' } else { b'A' };
	if src.len() < 16 {
		for (d, &s) in dst.iter_mut().zip(src) {
			*d = if s.wrapping_sub(base) < 26 {
				s ^ 0x20
			} else {
				s
			};
		}
		return;
	}
	dispatch!(level, simd => transform_case_simd(simd, src, dst, base));
}

#[simd]
fn scan_case_simd<S: Simd>(simd: S, bytes: &[u8], base: u8) -> Option<usize> {
	// Shift `base..base + 26` to `-128..-102` so a single signed `< -102`
	// tests the entire 26-letter range across all 256 byte values.
	let sub_c = S::u8s::splat(simd, base.wrapping_add(128));
	let lim_c = S::i8s::splat(simd, -102);
	let mut i = 0usize;
	while i + S::u8s::LEN <= bytes.len() {
		let v = S::u8s::from_slice(simd, &bytes[i..i + S::u8s::LEN]);
		let bits = (v - sub_c).cast_signed().simd_lt(lim_c).to_bitmask();
		if bits != 0 {
			return Some(i + bits.trailing_zeros() as usize);
		}
		i += S::u8s::LEN;
	}
	if S::u8s::LEN > 16 && i + 16 <= bytes.len() {
		let sub16 = u8x16::splat(simd, base.wrapping_add(128));
		let lim16 = i8x16::splat(simd, -102);
		while i + 16 <= bytes.len() {
			let v = u8x16::from_slice(simd, &bytes[i..i + 16]);
			let bits = (v - sub16).cast_signed().simd_lt(lim16).to_bitmask();
			if bits != 0 {
				return Some(i + bits.trailing_zeros() as usize);
			}
			i += 16;
		}
	}
	bytes[i..]
		.iter()
		.position(|&b| b.wrapping_sub(base) < 26)
		.map(|rel| i + rel)
}

#[simd]
fn transform_case_simd<S: Simd>(simd: S, src: &[u8], dst: &mut [u8], base: u8) {
	let sub_c = S::u8s::splat(simd, base.wrapping_add(128));
	let lim_c = S::i8s::splat(simd, -102);
	let bit20 = S::u8s::splat(simd, 0x20);
	let mut i = 0usize;
	while i + S::u8s::LEN <= src.len() {
		let v = S::u8s::from_slice(simd, &src[i..i + S::u8s::LEN]);
		let mask = (v - sub_c).cast_signed().simd_lt(lim_c);
		mask.select(v ^ bit20, v)
			.store_slice(&mut dst[i..i + S::u8s::LEN]);
		i += S::u8s::LEN;
	}
	if S::u8s::LEN > 16 && i + 16 <= src.len() {
		let sub16 = u8x16::splat(simd, base.wrapping_add(128));
		let lim16 = i8x16::splat(simd, -102);
		let bit16 = u8x16::splat(simd, 0x20);
		while i + 16 <= src.len() {
			let v = u8x16::from_slice(simd, &src[i..i + 16]);
			let mask = (v - sub16).cast_signed().simd_lt(lim16);
			mask.select(v ^ bit16, v).store_slice(&mut dst[i..i + 16]);
			i += 16;
		}
	}
	for (d, &s) in dst[i..].iter_mut().zip(&src[i..]) {
		*d = if s.wrapping_sub(base) < 26 {
			s ^ 0x20
		} else {
			s
		};
	}
}

#[cfg(test)]
mod tests {
	use super::{
		find_ascii_ci, find_first_case_change, normalize_find_bounds, normalize_replace_bounds,
		replace_ascii_ci, transform_case_ascii,
	};
	use fearless_simd::Level;

	fn test_levels() -> [Level; 2] {
		[Level::baseline(), Level::new()]
	}

	fn scalar_find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
		hay.windows(needle.len())
			.position(|w| w.eq_ignore_ascii_case(needle))
	}

	#[test]
	fn find_ascii_ci_matches_scalar_across_lengths_and_byte_values() {
		// Every non-zero byte 1..=255 including punctuation, digits, letters,
		// and 0xFF macros
		let full: Vec<u8> = (1u8..=255).collect();
		for level in test_levels() {
			for nlen in [1, 2, 3, 7, 16, 32, 33, 64, 65] {
				for start in [0, 1, 15, 16, 31, 32, 63, 64, 96, 120, 180] {
					if start + nlen > full.len() {
						continue;
					}
					let mut needle = full[start..start + nlen].to_vec();
					for (idx, b) in needle.iter_mut().enumerate() {
						if idx % 2 == 1 && b.is_ascii_alphabetic() {
							*b ^= 0x20;
						}
					}
					assert_eq!(
						find_ascii_ci(&full, &needle, level),
						scalar_find_ci(&full, &needle),
						"level={level:?} nlen={nlen} start={start}"
					);
				}
			}
			// Absent needle with matching first and last bytes (exercises
			// middle mismatch)
			let hay = b"abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbc_aXXXXXc_tail_0123456789abcdef";
			assert_eq!(find_ascii_ci(hay, b"AxxxxxC", level), Some(36));
			assert_eq!(find_ascii_ci(hay, b"AyyyC", level), None);
			// Single-byte non-letter must not fold 0x20 bit (`@` 0x40 vs `` `
			// `` 0x60)
			assert_eq!(
				find_ascii_ci(b"````````````````````````````````@", b"@", level),
				Some(32)
			);
			assert_eq!(
				find_ascii_ci(b"@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@`", b"`", level),
				Some(32)
			);
			assert_eq!(
				find_ascii_ci(b"\xFF\x01hello\xFF\x2D", b"\xFF\x2D", level),
				Some(7)
			);
		}
	}

	#[test]
	fn case_scan_and_transform_exact_on_all_256_bytes() {
		let all_bytes: Vec<u8> = (0u8..=255).collect();
		for level in test_levels() {
			for to_upper in [true, false] {
				let expected: Vec<u8> = all_bytes
					.iter()
					.map(|&b| {
						if to_upper {
							b.to_ascii_uppercase()
						} else {
							b.to_ascii_lowercase()
						}
					})
					.collect();
				let mut out = vec![0u8; all_bytes.len()];
				transform_case_ascii(&all_bytes, &mut out, to_upper, level);
				assert_eq!(out, expected, "level={level:?} to_upper={to_upper}");
				assert_eq!(
					find_first_case_change(&all_bytes, to_upper, level),
					Some(if to_upper {
						b'a' as usize
					} else {
						b'A' as usize
					})
				);
				assert_eq!(find_first_case_change(&expected, to_upper, level), None);

				// Every alignment & tail length 0..130 (covers SSE2, AVX2,
				// AVX-512 tails)
				for len in 0..130 {
					let mut buf = vec![b'0'; len];
					assert_eq!(find_first_case_change(&buf, to_upper, level), None);
					if len > 0 {
						let target = if to_upper { b'z' } else { b'Z' };
						buf[len - 1] = target;
						assert_eq!(find_first_case_change(&buf, to_upper, level), Some(len - 1));
					}
				}
			}
		}
	}

	#[test]
	fn bounds_normalization_matches_byond_edge_cases() {
		assert_eq!(normalize_find_bounds(10, 1, 0), Some((0, 10)));
		assert_eq!(normalize_find_bounds(10, 0, 0), Some((10, 10)));
		assert_eq!(normalize_find_bounds(5, -20, 0), Some((0, 5)));
		assert_eq!(normalize_find_bounds(5, 1, -20), None);
		assert_eq!(normalize_find_bounds(5, i32::MIN, 0), None);
		assert_eq!(normalize_find_bounds(5, 1, i32::MIN), Some((0, 5)));
		assert_eq!(normalize_find_bounds(10, 6, 4), None);

		assert_eq!(normalize_replace_bounds(10, 2, 1, 0), Some((0, 10)));
		assert_eq!(normalize_replace_bounds(10, 2, 0, 0), None);
		assert_eq!(normalize_replace_bounds(10, 2, 10, 0), None);
		assert_eq!(normalize_replace_bounds(10, 2, 9, 0), Some((8, 10)));
		assert_eq!(normalize_replace_bounds(5, 1, i32::MIN, 0), None);
		assert_eq!(normalize_replace_bounds(5, 1, 1, i32::MIN), Some((0, 5)));
	}

	#[test]
	fn replace_case_adjustment_matches_stock_byond_rules() {
		let level = Level::new();
		let mut out = Vec::new();
		assert!(replace_ascii_ci(
			b"foo Foo FOO FOo fOO",
			b"foo",
			b"bAr",
			0,
			19,
			level,
			&mut out
		));
		assert_eq!(&out[..out.len() - 1], b"bAr BAr BAR BAR bAr");

		assert!(replace_ascii_ci(
			b"FOO Foo foo",
			b"Foo",
			b"bar",
			0,
			11,
			level,
			&mut out
		));
		assert_eq!(&out[..out.len() - 1], b"bar bar bar");

		assert!(replace_ascii_ci(
			b"A a", b"a", b"xyz", 0, 3, level, &mut out
		));
		assert_eq!(&out[..out.len() - 1], b"Xyz xyz");

		let saved = out.clone();
		assert!(!replace_ascii_ci(
			b"hello", b"xyz", b"123", 0, 5, level, &mut out
		));
		assert_eq!(out, saved);
	}
}
