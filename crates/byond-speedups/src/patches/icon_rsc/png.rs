// SPDX-License-Identifier: MPL-2.0

//! Fast DMI/PNG encoder replacing `writeIcon` (`0x54F330`) + `sub_576D30` for
//! PNG/DMI icon types (`0`, `1`, `3`).
//!
//! Keeps all scratch buffers and the `zlib_rs::Deflate` state resident in
//! `GameThreadCell` so steady-state encodes do zero heap allocations and emit
//! one `fwrite`.

use super::{
	DIRECT_FRAMES, Globals, PALETTE_HITS, RGBA_HITS, SORTS_SKIPPED,
	pixels::{
		PaletteScratch, build_palette, classify_alpha, filter_rgba_scanlines,
		pack_indexed_scanlines, palette_bit_depth,
	},
};
use crate::patches::{
	icon_blend::{DmGraphic, DmIcon},
	icon_extract::is_graphic_sorted,
};
use fearless_simd::Level;
use std::{
	ffi::{CStr, c_void},
	io::Write,
	ptr, slice,
	sync::atomic::Ordering::Relaxed,
};
use zlib_rs::{Deflate, DeflateFlush, Status, crc32};

const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// `zlib-rs` compression level 2 (`fast` strategy): huge speedup over BYOND's
/// scalar 2007 libpng+zlib level 6 while producing comparable or smaller PNGs
/// (especially on palette icons where skipping libpng's 5-filter pass improves
/// compression).
const ZLIB_LEVEL: i32 = 2;

/// Reusable scratch buffers and deflate compressor owned by DreamDaemon's game
/// thread.
pub(super) struct PngScratch {
	pub deflate: Deflate,
	pub palette: PaletteScratch,
	pub rgba_sheet: Vec<u32>,
	pub crop_sheet: Vec<u32>,
	pub indices: Vec<u8>,
	pub scanlines: Vec<u8>,
	pub filter_sub: Vec<u8>,
	pub filter_up: Vec<u8>,
	pub dmi_meta: Vec<u8>,
	pub ztxt_data: Vec<u8>,
	pub zlib_out: Vec<u8>,
	pub png_out: Vec<u8>,
}

impl PngScratch {
	pub fn new() -> Self {
		Self {
			deflate: Deflate::new(ZLIB_LEVEL, true, 15),
			palette: PaletteScratch::new(),
			rgba_sheet: Vec::new(),
			crop_sheet: Vec::new(),
			indices: Vec::new(),
			scanlines: Vec::new(),
			filter_sub: Vec::new(),
			filter_up: Vec::new(),
			dmi_meta: Vec::new(),
			ztxt_data: Vec::new(),
			zlib_out: Vec::new(),
			png_out: Vec::new(),
		}
	}
}

/// Formats `f32` matching BYOND's `sprintf(buf, "%f", (double)delay)` followed
/// by `sub_5751A0` (strip trailing `'0'`s after `'.'`, and strip `'.'` if no
/// fractional digits remain).
pub(super) fn format_delay(out: &mut Vec<u8>, delay: f32) {
	let start = out.len();
	let _ = write!(out, "{:.6}", f64::from(delay));
	let written = &out[start..];
	if let Some(dot_rel) = written.iter().position(|&b| b == b'.') {
		let dot = start + dot_rel;
		if !out[dot + 1..].iter().any(|&b| b == b'e' || b == b'E') {
			let mut end = out.len();
			while end > dot + 1 && out[end - 1] == b'0' {
				end -= 1;
			}
			if end == dot + 1 {
				end = dot;
			}
			out.truncate(end);
		}
	}
}

/// Formats the `# BEGIN DMI\n...# END DMI\n` description text into `out`,
/// matching `sub_576D30` (`0x576D30`) byte-for-byte. Sorts any unsorted
/// `DMGraphic` via stock `DMGraphic::sort`.
unsafe fn format_dmi_metadata(g: &Globals, icon: &mut DmIcon, num_tiles: i32, out: &mut Vec<u8>) {
	out.clear();
	out.extend_from_slice(b"# BEGIN DMI\nversion = 4.0\n\twidth = ");
	let _ = write!(
		out,
		"{}\n\theight = {}\n",
		icon.tile_width, icon.tile_height
	);

	let step = if num_tiles > 1 {
		(num_tiles + 1) as usize
	} else {
		1usize
	};

	if icon.num_graphics > 0 {
		// SAFETY: `icon.graphics` holds `icon.num_graphics` live `DMGraphic*`.
		let graphics = unsafe { slice::from_raw_parts(icon.graphics, icon.num_graphics as usize) };
		let mut idx = 0usize;
		while idx < graphics.len() {
			let gp = graphics[idx];
			let gr = unsafe { &*gp };
			if unsafe { is_graphic_sorted(gr) } {
				SORTS_SKIPPED.fetch_add(1, Relaxed);
			} else {
				unsafe { (g.graphic_sort)(gp) };
			}
			let gr = unsafe { &*gp };
			out.extend_from_slice(b"state = \"");
			if !gr.name.is_null() {
				let name = unsafe { CStr::from_ptr(gr.name).to_bytes() };
				for &b in name {
					if b == b'"' || b == b'\\' {
						out.push(b'\\');
					}
					out.push(b);
				}
			}
			let _ = write!(
				out,
				"\"\n\tdirs = {}\n\tframes = {}\n",
				gr.dirs, gr.frame_count
			);

			if gr.frame_count > 1 {
				if gr.num_frames > 0 && gr.dirs > 0 {
					let frames =
						unsafe { slice::from_raw_parts(gr.frames, gr.num_frames as usize) };
					let mut fi = 0usize;
					while fi < frames.len() {
						if fi == 0 {
							out.extend_from_slice(b"\tdelay = ");
						} else {
							out.push(b',');
						}
						let delay = unsafe { (*frames[fi]).delay };
						format_delay(out, delay);
						fi += gr.dirs as usize;
					}
				}
				out.push(b'\n');
			}

			if gr.loop_count != 0 {
				let _ = writeln!(out, "\tloop = {}", gr.loop_count);
			}
			if (gr.flags & 1) != 0 {
				out.extend_from_slice(b"\trewind = 1\n");
			}
			if (gr.flags & 2) != 0 {
				out.extend_from_slice(b"\tmovement = 1\n");
			}

			let expected = gr.frame_count.saturating_mul(gr.dirs);
			if expected > 0 && !gr.frames.is_null() {
				let frames = unsafe { slice::from_raw_parts(gr.frames, expected as usize) };
				for (i, &fp) in frames.iter().enumerate() {
					let fr = unsafe { &*fp };
					let hs = fr.hotspot;
					if hs >= 0 {
						let pb = unsafe { &*fr.pixbits };
						if hs < pb.pixel_count && pb.width > 0 {
							let _ = writeln!(
								out,
								"\thotspot = {},{},{}",
								hs % pb.width,
								hs / pb.width,
								i + 1,
							);
						}
					}
				}
			}

			idx += step;
		}
	}

	out.extend_from_slice(b"# END DMI\n");
	icon.icon_type = 1;
}

/// Compresses `input` into `out` as a zlib stream using the reusable `deflate`
/// compressor. Returns `false` only on unexpected zlib failure.
fn compress_zlib(deflate: &mut Deflate, input: &[u8], out: &mut Vec<u8>) -> bool {
	deflate.reset();
	out.clear();
	let bound = zlib_rs::compress_bound(input.len()).max(64);
	out.resize(bound, 0);

	let mut in_off = 0usize;
	let mut out_off = 0usize;
	loop {
		match deflate.compress(&input[in_off..], &mut out[out_off..], DeflateFlush::Finish) {
			Ok(Status::StreamEnd) => {
				out.truncate(deflate.total_out() as usize);
				return true;
			}
			Ok(Status::Ok | Status::BufError) => {
				in_off = deflate.total_in() as usize;
				out_off = deflate.total_out() as usize;
				let new_len = out.len().saturating_mul(2).max(out_off + 256);
				out.resize(new_len, 0);
			}
			Err(_) => return false,
		}
	}
}

fn push_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
	out.extend_from_slice(&(data.len() as u32).to_be_bytes());
	out.extend_from_slice(chunk_type);
	out.extend_from_slice(data);
	let crc = crc32::crc32(crc32::crc32(0, chunk_type), data);
	out.extend_from_slice(&crc.to_be_bytes());
}

/// Encodes `pixels` (`width * height` RGBA8888 `u32`s) and optional DMI
/// `description` into a complete PNG in `scratch.png_out`.
pub(super) fn encode_png_pixels(
	level: Level,
	pixels: &[u32],
	width: usize,
	height: usize,
	description: Option<&[u8]>,
	scratch: &mut PngScratch,
) -> bool {
	let alpha = classify_alpha(level, pixels);
	let palette_len = if !alpha.has_semi {
		build_palette(
			pixels,
			alpha.has_transparent,
			&mut scratch.palette,
			&mut scratch.indices,
		)
	} else {
		None
	};

	let (bit_depth, color_type, has_trns) = if let Some(n) = palette_len {
		PALETTE_HITS.fetch_add(1, Relaxed);
		let bd = palette_bit_depth(n);
		pack_indexed_scanlines(&scratch.indices, width, height, bd, &mut scratch.scanlines);
		(bd, 3u8, alpha.has_transparent)
	} else {
		RGBA_HITS.fetch_add(1, Relaxed);
		filter_rgba_scanlines(
			level,
			pixels,
			width,
			height,
			&mut scratch.filter_sub,
			&mut scratch.filter_up,
			&mut scratch.scanlines,
		);
		(8u8, 6u8, false)
	};

	if !compress_zlib(
		&mut scratch.deflate,
		&scratch.scanlines,
		&mut scratch.zlib_out,
	) {
		return false;
	}

	scratch.png_out.clear();
	scratch
		.png_out
		.reserve(64 + scratch.zlib_out.len() + description.map_or(0, |d| d.len() + 32));
	scratch.png_out.extend_from_slice(&PNG_SIG);

	// IHDR
	let mut ihdr = [0u8; 13];
	ihdr[0..4].copy_from_slice(&(width as u32).to_be_bytes());
	ihdr[4..8].copy_from_slice(&(height as u32).to_be_bytes());
	ihdr[8] = bit_depth;
	ihdr[9] = color_type;
	push_chunk(&mut scratch.png_out, b"IHDR", &ihdr);

	// DMI metadata zTXt chunk (written before PLTE/IDAT just like libpng's
	// png_write_info).
	if let Some(desc) = description {
		scratch.ztxt_data.clear();
		scratch.ztxt_data.extend_from_slice(b"Description\0\0");
		let prefix_len = scratch.ztxt_data.len();
		let bound = zlib_rs::compress_bound(desc.len()).max(64);
		scratch.ztxt_data.resize(prefix_len + bound, 0);
		scratch.deflate.reset();
		let mut in_off = 0usize;
		let mut out_off = prefix_len;
		loop {
			match scratch.deflate.compress(
				&desc[in_off..],
				&mut scratch.ztxt_data[out_off..],
				DeflateFlush::Finish,
			) {
				Ok(Status::StreamEnd) => {
					scratch
						.ztxt_data
						.truncate(prefix_len + scratch.deflate.total_out() as usize);
					break;
				}
				Ok(Status::Ok | Status::BufError) => {
					in_off = scratch.deflate.total_in() as usize;
					out_off = prefix_len + scratch.deflate.total_out() as usize;
					let new_len = scratch.ztxt_data.len().saturating_mul(2).max(out_off + 256);
					scratch.ztxt_data.resize(new_len, 0);
				}
				Err(_) => return false,
			}
		}
		push_chunk(&mut scratch.png_out, b"zTXt", &scratch.ztxt_data);
	}

	// PLTE + optional 1-byte tRNS for index 0.
	if let Some(n) = palette_len {
		push_chunk(&mut scratch.png_out, b"PLTE", &scratch.palette.rgb[..n * 3]);
		if has_trns {
			push_chunk(&mut scratch.png_out, b"tRNS", &[0u8]);
		}
	}

	push_chunk(&mut scratch.png_out, b"IDAT", &scratch.zlib_out);
	push_chunk(&mut scratch.png_out, b"IEND", &[]);
	true
}

/// Packs a single-tile (`num_tiles == 1`) multi-frame icon into
/// `scratch.rgba_sheet` using `(cols, rows)` computed by `iconToPixels(icon,
/// null, ...)`. Returns `false` if any graphic has the continuation flag (`4`)
/// set or invalid dimensions.
unsafe fn pack_single_tile_sheet(
	icon: &DmIcon,
	full_w: usize,
	full_h: usize,
	cols: usize,
	rows: usize,
	sheet: &mut Vec<u32>,
) -> bool {
	let sheet_w = cols * full_w;
	let sheet_h = rows * full_h;
	let total_pixels = sheet_w * sheet_h;
	sheet.clear();
	sheet.resize(total_pixels, 0);

	let graphics = unsafe { slice::from_raw_parts(icon.graphics, icon.num_graphics as usize) };
	let mut tile_idx = 0usize;
	for &gp in graphics {
		let gr: &DmGraphic = unsafe { &*gp };
		if (gr.flags & 4) != 0 {
			return false;
		}
		let count = gr.frame_count.saturating_mul(gr.dirs);
		if count <= 0 {
			continue;
		}
		let frames = unsafe { slice::from_raw_parts(gr.frames, count as usize) };
		for &fp in frames {
			let pb = unsafe { &*(*fp).pixbits };
			let cell_col = tile_idx % cols;
			let cell_row = tile_idx / cols;
			let dst_x = cell_col * full_w;
			let dst_y = cell_row * full_h;
			let src_pixels = unsafe { slice::from_raw_parts(pb.pixels, full_w * full_h) };
			for y in 0..full_h {
				let src_off = y * full_w;
				let dst_off = (dst_y + y) * sheet_w + dst_x;
				sheet[dst_off..dst_off + full_w]
					.copy_from_slice(&src_pixels[src_off..src_off + full_w]);
			}
			tile_idx += 1;
		}
	}
	true
}

/// Encodes `icon` (`icon_type` in `0 | 1 | 3`) into `scratch.png_out`.
///
/// Returns `Some(true)` on success, `Some(false)` when stock `writeIcon` would
/// fail (`0`), or `None` to fall back to stock `writeIcon` for unusual shapes
/// (e.g. zero-dimension icons).
pub(super) unsafe fn encode_dmicon_to_png(
	g: &Globals,
	icon_type: i32,
	icon: *mut DmIcon,
	scratch: &mut PngScratch,
) -> Option<bool> {
	let icon_ref = unsafe { &mut *icon };
	icon_ref.icon_type = icon_type;

	let full_w = unsafe { (g.icon_full_width)(icon) };
	let full_h = unsafe { (g.icon_full_height)(icon) };
	let num_tiles = unsafe { (g.icon_num_tiles)(icon) };

	// Format DMI metadata first (sorts any unsorted DMGraphics before pixel
	// packing, matching stock `sub_576D30` which sorts before PNG encoding,
	// though note stock runs `iconToPixels` before `sub_576D30`!).
	// Wait: stock `writeIcon` runs `iconToPixels` BEFORE `sub_576D30` calls
	// `DMGraphic::sort`! Preserve that exact order: extract pixels FIRST, then
	// format DMI metadata (which sorts graphics).
	let mut owned_c_pixels: *mut u32 = ptr::null_mut();
	let mut direct_pixels: Option<&[u32]> = None;
	let mut use_rgba_sheet = false;
	let mut sheet_w: i32;
	let mut sheet_h: i32;

	if icon_ref.num_graphics == 0 {
		if full_w <= 0 || full_h <= 0 {
			return None;
		}
		sheet_w = full_w;
		sheet_h = full_h;
		scratch.rgba_sheet.clear();
		scratch.rgba_sheet.resize((full_w * full_h) as usize, 0);
		use_rgba_sheet = true;
	} else if num_tiles == 1 && icon_ref.has_size_flag != 0 {
		// Fast single-frame direct path: zero `iconToPixels` copy!
		let single_direct = if icon_ref.num_graphics == 1 && full_w > 0 && full_h > 0 {
			let gr = unsafe { &**icon_ref.graphics };
			if (gr.flags & 4) == 0 && gr.frame_count == 1 && gr.dirs == 1 && gr.num_frames >= 1 {
				let fp = unsafe { *gr.frames };
				if !fp.is_null() {
					let pb = unsafe { &*(*fp).pixbits };
					if pb.width == full_w
						&& pb.height == full_h
						&& pb.pixel_count >= full_w * full_h
						&& !pb.pixels.is_null()
					{
						Some(unsafe {
							slice::from_raw_parts(pb.pixels, (full_w * full_h) as usize)
						})
					} else {
						None
					}
				} else {
					None
				}
			} else {
				None
			}
		} else {
			None
		};

		if let Some(px) = single_direct {
			DIRECT_FRAMES.fetch_add(1, Relaxed);
			direct_pixels = Some(px);
			sheet_w = full_w;
			sheet_h = full_h;
		} else {
			sheet_w = 0;
			sheet_h = 0;
			let ok =
				unsafe { (g.icon_to_pixels)(icon, ptr::null_mut(), &mut sheet_w, &mut sheet_h, 1) };
			if ok == 0 {
				return Some(false);
			}
			if sheet_w <= 0 || sheet_h <= 0 || full_w <= 0 || full_h <= 0 {
				return None;
			}
			let cols = (sheet_w / full_w) as usize;
			let rows = (sheet_h / full_h) as usize;
			if cols * (full_w as usize) != sheet_w as usize
				|| rows * (full_h as usize) != sheet_h as usize
			{
				return None;
			}
			if !unsafe {
				pack_single_tile_sheet(
					icon_ref,
					full_w as usize,
					full_h as usize,
					cols,
					rows,
					&mut scratch.rgba_sheet,
				)
			} {
				return Some(false);
			}
			use_rgba_sheet = true;
		}
	} else {
		// Multi-tile legacy icon: let stock `iconToPixels` assemble the sheet,
		// then encode with our fast PNG encoder and free the C buffer.
		sheet_w = 0;
		sheet_h = 0;
		let ok =
			unsafe { (g.icon_to_pixels)(icon, &mut owned_c_pixels, &mut sheet_w, &mut sheet_h, 1) };
		if ok == 0 {
			return Some(false);
		}
		if sheet_w <= 0 || sheet_h <= 0 || owned_c_pixels.is_null() {
			if !owned_c_pixels.is_null() {
				unsafe { libc::free(owned_c_pixels.cast::<c_void>()) };
			}
			return None;
		}
	}

	// Build optional DMI description (matching `sub_576D30`: `icon_type == 3`
	// crops to fullWidth x fullHeight and omits Description; `0` and `1` emit
	// Description and set `icon.icon_type = 1`).
	let mut dst_w = sheet_w as usize;
	let mut dst_h = sheet_h as usize;
	let mut cropped = false;
	let has_desc = if icon_type == 3 {
		let cw = if full_w > 0 && full_w < sheet_w {
			full_w as usize
		} else {
			dst_w
		};
		let ch = if full_h > 0 && full_h < sheet_h {
			full_h as usize
		} else {
			dst_h
		};
		if cw < dst_w || ch < dst_h {
			let src: &[u32] = if let Some(px) = direct_pixels {
				px
			} else if use_rgba_sheet {
				&scratch.rgba_sheet
			} else {
				unsafe { slice::from_raw_parts(owned_c_pixels, dst_w * dst_h) }
			};
			scratch.crop_sheet.clear();
			scratch.crop_sheet.resize(cw * ch, 0);
			for y in 0..ch {
				scratch.crop_sheet[y * cw..(y + 1) * cw]
					.copy_from_slice(&src[y * dst_w..y * dst_w + cw]);
			}
			dst_w = cw;
			dst_h = ch;
			cropped = true;
		}
		false
	} else {
		unsafe { format_dmi_metadata(g, icon_ref, num_tiles, &mut scratch.dmi_meta) };
		true
	};

	// Re-borrow the final pixel slice (avoiding simultaneous mutable borrows
	// of `scratch`).
	let ok = if cropped {
		let pixels = std::mem::take(&mut scratch.crop_sheet);
		let desc = if has_desc {
			Some(std::mem::take(&mut scratch.dmi_meta))
		} else {
			None
		};
		let res = encode_png_pixels(g.level, &pixels, dst_w, dst_h, desc.as_deref(), scratch);
		scratch.crop_sheet = pixels;
		if let Some(d) = desc {
			scratch.dmi_meta = d;
		}
		res
	} else if let Some(px) = direct_pixels {
		let desc = if has_desc {
			Some(std::mem::take(&mut scratch.dmi_meta))
		} else {
			None
		};
		let res = encode_png_pixels(g.level, px, dst_w, dst_h, desc.as_deref(), scratch);
		if let Some(d) = desc {
			scratch.dmi_meta = d;
		}
		res
	} else if use_rgba_sheet {
		let pixels = std::mem::take(&mut scratch.rgba_sheet);
		let desc = if has_desc {
			Some(std::mem::take(&mut scratch.dmi_meta))
		} else {
			None
		};
		let res = encode_png_pixels(g.level, &pixels, dst_w, dst_h, desc.as_deref(), scratch);
		scratch.rgba_sheet = pixels;
		if let Some(d) = desc {
			scratch.dmi_meta = d;
		}
		res
	} else {
		let px = unsafe { slice::from_raw_parts(owned_c_pixels, dst_w * dst_h) };
		let desc = if has_desc {
			Some(std::mem::take(&mut scratch.dmi_meta))
		} else {
			None
		};
		let res = encode_png_pixels(g.level, px, dst_w, dst_h, desc.as_deref(), scratch);
		if let Some(d) = desc {
			scratch.dmi_meta = d;
		}
		res
	};

	if !owned_c_pixels.is_null() {
		unsafe { libc::free(owned_c_pixels.cast::<c_void>()) };
	}
	Some(ok)
}

#[cfg(test)]
mod tests {
	use super::*;
	use zlib_rs::{Inflate, InflateFlush};

	fn inflate_zlib(data: &[u8]) -> Vec<u8> {
		let mut inf = Inflate::new(true, 15);
		let mut out = vec![0u8; 64 * 1024];
		let status = inf
			.decompress(data, &mut out, InflateFlush::Finish)
			.expect("valid zlib");
		assert_eq!(status, Status::StreamEnd);
		out.truncate(inf.total_out() as usize);
		out
	}

	fn parse_chunks(png: &[u8]) -> Vec<([u8; 4], Vec<u8>)> {
		assert_eq!(&png[..8], &PNG_SIG);
		let mut pos = 8;
		let mut chunks = Vec::new();
		while pos < png.len() {
			let len = u32::from_be_bytes(png[pos..pos + 4].try_into().unwrap()) as usize;
			let ty: [u8; 4] = png[pos + 4..pos + 8].try_into().unwrap();
			let data = png[pos + 8..pos + 8 + len].to_vec();
			let got_crc =
				u32::from_be_bytes(png[pos + 8 + len..pos + 12 + len].try_into().unwrap());
			let want_crc = crc32::crc32(crc32::crc32(0, &ty), &data);
			assert_eq!(got_crc, want_crc, "bad CRC for chunk {:?}", ty);
			chunks.push((ty, data));
			pos += 12 + len;
		}
		chunks
	}

	#[test]
	fn format_delay_matches_byond_stripping() {
		let fmt = |v: f32| {
			let mut b = Vec::new();
			format_delay(&mut b, v);
			String::from_utf8(b).unwrap()
		};
		assert_eq!(fmt(1.0), "1");
		assert_eq!(fmt(10.0), "10");
		assert_eq!(fmt(0.5), "0.5");
		assert_eq!(fmt(1.25), "1.25");
		assert_eq!(fmt(0.1), "0.1");
		assert_eq!(fmt(0.0), "0");
	}

	#[test]
	fn encode_palette_and_rgba_png_structure_valid() {
		let level = Level::new();
		let mut scratch = PngScratch::new();

		// 4x4 palette PNG with transparency and DMI description.
		let mut pal_px = vec![0u32; 16];
		pal_px[0] = u32::from_le_bytes([255, 0, 0, 255]);
		pal_px[5] = u32::from_le_bytes([0, 255, 0, 255]);
		let meta = b"# BEGIN DMI\nversion = 4.0\n# END DMI\n";
		assert!(encode_png_pixels(
			level,
			&pal_px,
			4,
			4,
			Some(meta),
			&mut scratch
		));
		let chunks = parse_chunks(&scratch.png_out);
		assert_eq!(chunks[0].0, *b"IHDR");
		assert_eq!(chunks[0].1[8], 2); // 3 colors -> 2-bit
		assert_eq!(chunks[0].1[9], 3); // palette
		assert_eq!(chunks[1].0, *b"zTXt");
		assert!(chunks[1].1.starts_with(b"Description\0\0"));
		assert_eq!(inflate_zlib(&chunks[1].1[13..]), meta);
		assert_eq!(chunks[2].0, *b"PLTE");
		assert_eq!(chunks[2].1.len(), 9);
		assert_eq!(chunks[3].0, *b"tRNS");
		assert_eq!(chunks[3].1, [0]);
		assert_eq!(chunks[4].0, *b"IDAT");
		assert_eq!(inflate_zlib(&chunks[4].1).len(), 4 * (1 + 1)); // 4 rows * (filter + 1 byte)
		assert_eq!(chunks[5].0, *b"IEND");

		// 4x4 semi-transparent RGBA PNG.
		let rgba_px = vec![u32::from_le_bytes([10, 20, 30, 128]); 16];
		assert!(encode_png_pixels(level, &rgba_px, 4, 4, None, &mut scratch));
		let chunks = parse_chunks(&scratch.png_out);
		assert_eq!(chunks[0].0, *b"IHDR");
		assert_eq!(chunks[0].1[8], 8);
		assert_eq!(chunks[0].1[9], 6); // RGBA
		assert_eq!(chunks[1].0, *b"IDAT");
		assert_eq!(inflate_zlib(&chunks[1].1).len(), 4 * (1 + 16));
		assert_eq!(chunks[2].0, *b"IEND");
	}
}
