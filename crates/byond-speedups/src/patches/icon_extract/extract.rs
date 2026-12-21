// SPDX-License-Identifier: MPL-2.0

//! In-place `O(N)` `extractIcon` and direct read-only `clone_and_extract`.

use super::{DmFrame, DmGraphic, DmIcon, Globals, SORTS_SKIPPED, STATES_SKIPPED};
use std::{
	ffi::{CStr, c_char},
	io::Write,
	mem, ptr, slice,
	sync::atomic::Ordering::Relaxed,
};

#[inline]
unsafe fn graphic_name_bytes<'a>(g: *const DmGraphic) -> &'a [u8] {
	// SAFETY: `g` is a live `DMGraphic` whose `name` is null or a
	// NUL-terminated C string.
	unsafe {
		let p = (*g).name;
		if p.is_null() {
			b""
		} else {
			CStr::from_ptr(p).to_bytes()
		}
	}
}

/// Checks `DMGraphic::sort`'s exact frame order: in-bounds frames (`frame <
/// frame_count && dir < dirs`) before out-of-bounds, then `(frame, dir)`
/// ascending. Returns `false` if any frame pointer is null so stock sort runs.
#[inline]
pub(crate) unsafe fn is_graphic_sorted(g: &DmGraphic) -> bool {
	if g.num_frames <= 1 {
		return true;
	}
	let dirs = g.dirs;
	let frame_count = g.frame_count;
	// SAFETY: `g.frames` holds `g.num_frames` `DMFrame*` slots.
	let frames = unsafe { slice::from_raw_parts(g.frames, g.num_frames as usize) };
	let key = |fp: *mut DmFrame| -> Option<(bool, i32, i32)> {
		if fp.is_null() {
			return None;
		}
		let f = unsafe { &*fp };
		let oob = f.frame >= frame_count || f.dir >= dirs;
		Some((oob, f.frame, f.dir))
	};
	let Some(mut prev) = key(frames[0]) else {
		return false;
	};
	for &fp in &frames[1..] {
		let Some(cur) = key(fp) else {
			return false;
		};
		if cur < prev {
			return false;
		}
		prev = cur;
	}
	true
}

/// Formats `"{},{}\0"` for multi-tile continuation states and returns a
/// `strdup`-allocated C string matching stock `snprintf(s, 0x50, "%d,%d",
/// ...)`.
unsafe fn alloc_subtile_name(subtile_idx: i32, width_in_tiles: i32) -> *mut c_char {
	let mut buf = [0u8; 80];
	let (x, y) = if width_in_tiles > 0 {
		(subtile_idx % width_in_tiles, subtile_idx / width_in_tiles)
	} else {
		(0, 0)
	};
	let _ = write!(&mut buf[..79], "{x},{y}");
	unsafe { libc::strdup(buf.as_ptr().cast()) }
}

/// Pre-check matching stock `extractIcon` (`0x55B900`) before `LABEL_5`.
/// Returns `None` when stock returns `0` without modifying the icon, or
/// `Some(extract_subtile)` (`v44`) when extraction should proceed.
unsafe fn precheck_extract(
	icon: *const DmIcon,
	state: *const c_char,
	dir: i32,
	frame: i32,
	moving: i32,
) -> Option<bool> {
	if state.is_null() {
		if dir < 0 && frame < 0 && moving < 0 {
			return None;
		}
		return Some(false);
	}
	let icon_ref = unsafe { &*icon };
	let n = icon_ref.num_graphics;
	if n == 0 {
		return None;
	}
	if n < 0 {
		return Some(false);
	}
	let target = unsafe { CStr::from_ptr(state).to_bytes() };
	let graphics = unsafe { slice::from_raw_parts(icon_ref.graphics, n as usize) };
	let first = graphics
		.iter()
		.copied()
		.find(|&gp| unsafe { graphic_name_bytes(gp) } == target)?;
	let extract_subtile = icon_ref.has_size_flag == 0 && (unsafe { (*first).flags } & 4) != 0;
	Some(extract_subtile)
}

#[inline]
unsafe fn destroy_graphic(g: &Globals, gp: *mut DmGraphic) {
	unsafe {
		(g.graphic_dtor)(gp);
		(g.op_delete)(gp.cast(), mem::size_of::<DmGraphic>());
	}
}

#[inline]
unsafe fn destroy_frame(g: &Globals, fp: *mut DmFrame) {
	unsafe {
		(g.frame_dtor)(fp);
		(g.op_delete)(fp.cast(), mem::size_of::<DmFrame>());
	}
}

/// Single-pass `O(N)` replacement for `extractIcon(icon, state, dir, frame,
/// moving)`. Avoids `DMIcon::remove`'s `O(N^2)` pointer/index shifting and
/// skips `DMGraphic::sort` when frames are already ordered.
pub(super) unsafe fn extract_in_place(
	g: &Globals,
	icon: *mut DmIcon,
	state: *const c_char,
	dir: i32,
	frame: i32,
	moving: i32,
) -> i32 {
	let width_in_tiles = unsafe { (g.icon_width_in_tiles)(icon) };
	let Some(extract_subtile) = (unsafe { precheck_extract(icon, state, dir, frame, moving) })
	else {
		return 0;
	};

	let icon_ref = unsafe { &mut *icon };
	icon_ref.icon_type = 1;
	let move_filter = if moving >= 0 {
		if moving != 0 { 2 } else { 0 }
	} else {
		moving
	};
	let target = if state.is_null() {
		None
	} else {
		Some(unsafe { CStr::from_ptr(state).to_bytes() })
	};

	let old_n = icon_ref.num_graphics;
	let mut kept_n = 0usize;
	let mut removed_before = 0i32;
	let mut subtile_idx = 0i32;
	let mut prev_kept = false;

	if old_n > 0 {
		let graphics = unsafe { slice::from_raw_parts_mut(icon_ref.graphics, old_n as usize) };
		for i in 0..(old_n as usize) {
			let gp = graphics[i];
			let gr = unsafe { &mut *gp };
			let g_flags = gr.flags;

			if move_filter >= 0 && i32::from(g_flags & 2) != move_filter {
				unsafe { destroy_graphic(g, gp) };
				removed_before += 1;
				// Note: stock preserves `prev_kept` (`v7`) on movement
				// mismatch.
				continue;
			}

			let rename_matched;
			if (g_flags & 4) != 0 && !extract_subtile {
				if !prev_kept {
					unsafe { destroy_graphic(g, gp) };
					removed_before += 1;
					continue;
				}
				rename_matched = target.is_some();
			} else {
				if (g_flags & 4) == 0 {
					subtile_idx = 0;
				}
				if let Some(t) = target {
					if unsafe { graphic_name_bytes(gp) } != t {
						unsafe { destroy_graphic(g, gp) };
						removed_before += 1;
						prev_kept = false;
						continue;
					}
					let has_dup = graphics[..kept_n].iter().any(|&kp| {
						let kf = unsafe { (*kp).flags };
						((kf & 4) | ((kf ^ g_flags) & 2)) == 0
					});
					if has_dup {
						unsafe { destroy_graphic(g, gp) };
						removed_before += 1;
						prev_kept = false;
						continue;
					}
					rename_matched = true;
				} else {
					rename_matched = false;
				}
			}

			if unsafe { is_graphic_sorted(gr) } {
				SORTS_SKIPPED.fetch_add(1, Relaxed);
			} else {
				unsafe { (g.graphic_sort)(gp) };
			}

			if gr.dirs <= dir || gr.frame_count <= frame {
				unsafe { destroy_graphic(g, gp) };
				removed_before += 1;
				// Stock sets `v7 = 1` here even though the graphic is dropped.
				prev_kept = true;
				continue;
			}

			let old_nf = gr.num_frames;
			let mut kept_f = 0usize;
			if old_nf > 0 {
				let frames = unsafe { slice::from_raw_parts_mut(gr.frames, old_nf as usize) };
				for fi in 0..(old_nf as usize) {
					let fp = frames[fi];
					let keep = !fp.is_null() && {
						let fr = unsafe { &*fp };
						fr.frame < gr.frame_count
							&& fr.dir < gr.dirs
							&& (dir < 0 || fr.dir == dir)
							&& (frame < 0 || fr.frame == frame)
					};
					if keep {
						let fr = unsafe { &mut *fp };
						if dir >= 0 {
							fr.dir = 0;
						}
						if frame >= 0 {
							fr.frame = 0;
						}
						if kept_f < fi {
							frames[kept_f] = fp;
							frames[fi] = ptr::null_mut();
						}
						kept_f += 1;
					} else if !fp.is_null() {
						unsafe { destroy_frame(g, fp) };
						frames[fi] = ptr::null_mut();
					}
				}
			}
			if frame >= 0 {
				gr.frame_count = i32::from(kept_f != 0);
			}
			if dir >= 0 {
				gr.dirs = i32::from(kept_f != 0);
			}
			if (kept_f as i32) < old_nf {
				gr.num_frames = kept_f as i32;
				unsafe { (g.graphic_alloc_frames)(gp, kept_f as i32) };
			}

			if !extract_subtile && rename_matched {
				if (gr.flags & 4) == 0 {
					unsafe { libc::free(gr.name.cast()) };
					gr.name = ptr::null_mut();
				} else {
					let new_name = unsafe { alloc_subtile_name(subtile_idx, width_in_tiles) };
					unsafe { libc::free(gr.name.cast()) };
					gr.name = new_name;
					subtile_idx += 1;
				}
			} else if target.is_some() {
				unsafe { libc::free(gr.name.cast()) };
				gr.name = ptr::null_mut();
			}

			if extract_subtile {
				gr.flags &= !4;
			}
			if move_filter >= 0 {
				gr.flags &= !2;
			}
			gr.index = gr.index.wrapping_sub(removed_before);
			graphics[kept_n] = gp;
			kept_n += 1;
			prev_kept = true;
		}

		if removed_before > 0 {
			STATES_SKIPPED.fetch_add(removed_before as u64, Relaxed);
		}
		icon_ref.num_graphics = kept_n as i32;
		if (kept_n as i32) < old_n {
			unsafe { (g.icon_alloc_graphics)(icon, kept_n as i32) };
		}
	}

	if extract_subtile {
		icon_ref.tile_width = unsafe { (g.icon_tile_width)(icon) };
		icon_ref.tile_height = unsafe { (g.icon_tile_height)(icon) };
	}
	1
}

/// Allocates a single `DMFrame` sharing `src_f.pixbits` (incrementing its
/// refcount) with `dir` and `frame` rewritten for extraction.
unsafe fn clone_frame(
	g: &Globals,
	src_f: &DmFrame,
	filter_dir: i32,
	filter_frame: i32,
) -> *mut DmFrame {
	let dst_fp = unsafe { (g.op_new)(mem::size_of::<DmFrame>()) as *mut DmFrame };
	unsafe {
		(*src_f.pixbits).refcount += 1;
		dst_fp.write(DmFrame {
			pixbits: src_f.pixbits,
			hotspot: src_f.hotspot,
			unk8: src_f.unk8,
			unk_c: if src_f.has_unk_c != 0 { src_f.unk_c } else { 0 },
			has_unk_c: src_f.has_unk_c,
			_pad: [0; 3],
			dir: if filter_dir >= 0 { 0 } else { src_f.dir },
			frame: if filter_frame >= 0 { 0 } else { src_f.frame },
			delay: src_f.delay,
		});
	}
	dst_fp
}

/// Directly clones only the states and frames that survive `extractIcon` from
/// read-only `src` into `dst`.
///
/// When `dst_is_uninit` is true, `dst` points to raw 28-byte storage from
/// `operator new(0x1C)` (matching `DMIcon::DMIcon(const DMIcon&)`); otherwise
/// `dst` is a live `DMIcon` that gets cleared first (matching
/// `DMIcon::operator=`).
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn clone_and_extract(
	g: &Globals,
	dst: *mut DmIcon,
	src: *const DmIcon,
	dst_is_uninit: bool,
	state: *const c_char,
	dir: i32,
	frame: i32,
	moving: i32,
) -> i32 {
	if !dst_is_uninit && ptr::eq(dst, src) {
		return unsafe { extract_in_place(g, dst, state, dir, frame, moving) };
	}

	if dst_is_uninit {
		// Exact field initialization performed by `DMIcon::DMIcon(const
		// DMIcon&)`.
		unsafe {
			dst.write(DmIcon {
				icon_type: 1,
				has_size_flag: 0,
				unk5: 0,
				_pad: [0; 2],
				graphics: ptr::null_mut(),
				num_graphics: 0,
				tile_width: 0,
				tile_height: 0,
				refcount: 1,
			});
		}
	} else {
		unsafe { (g.icon_clear)(dst) };
	}

	let width_in_tiles = unsafe { (g.icon_width_in_tiles)(src) };
	let Some(extract_subtile) = (unsafe { precheck_extract(src, state, dir, frame, moving) })
	else {
		// Missing state or no filter: stock returns 0 and leaves `dst` as a
		// full copy.
		unsafe { (g.icon_assign)(dst, src) };
		return 0;
	};

	let src_ref = unsafe { &*src };
	let dst_ref = unsafe { &mut *dst };
	dst_ref.icon_type = 1;
	dst_ref.has_size_flag = src_ref.has_size_flag;
	dst_ref.tile_width = src_ref.tile_width;
	dst_ref.tile_height = src_ref.tile_height;

	let move_filter = if moving >= 0 {
		if moving != 0 { 2 } else { 0 }
	} else {
		moving
	};
	let target = if state.is_null() {
		None
	} else {
		Some(unsafe { CStr::from_ptr(state).to_bytes() })
	};

	let old_n = src_ref.num_graphics;
	let mut kept_graphics: Vec<*mut DmGraphic> = Vec::new();
	let mut removed_before = 0i32;
	let mut subtile_idx = 0i32;
	let mut prev_kept = false;

	if old_n > 0 {
		let src_graphics = unsafe { slice::from_raw_parts(src_ref.graphics, old_n as usize) };
		for &sgp in src_graphics {
			let sg = unsafe { &*sgp };
			let g_flags = sg.flags;

			if move_filter >= 0 && i32::from(g_flags & 2) != move_filter {
				removed_before += 1;
				continue;
			}

			let rename_matched;
			if (g_flags & 4) != 0 && !extract_subtile {
				if !prev_kept {
					removed_before += 1;
					continue;
				}
				rename_matched = target.is_some();
			} else {
				if (g_flags & 4) == 0 {
					subtile_idx = 0;
				}
				if let Some(t) = target {
					if unsafe { graphic_name_bytes(sgp) } != t {
						removed_before += 1;
						prev_kept = false;
						continue;
					}
					let has_dup = kept_graphics.iter().any(|&kp| {
						let kf = unsafe { (*kp).flags };
						((kf & 4) | ((kf ^ g_flags) & 2)) == 0
					});
					if has_dup {
						removed_before += 1;
						prev_kept = false;
						continue;
					}
					rename_matched = true;
				} else {
					rename_matched = false;
				}
			}

			if sg.dirs <= dir || sg.frame_count <= frame {
				removed_before += 1;
				prev_kept = true;
				continue;
			}

			// Collect surviving source frames in canonical `(frame, dir)` order
			// without mutating `src`.
			let mut matched_src_frames: Vec<*const DmFrame> = Vec::new();
			let sorted = unsafe { is_graphic_sorted(sg) };
			if sorted {
				SORTS_SKIPPED.fetch_add(1, Relaxed);
			}
			if sg.num_frames > 0 {
				let src_frames =
					unsafe { slice::from_raw_parts(sg.frames, sg.num_frames as usize) };
				for &fp in src_frames {
					if fp.is_null() {
						continue;
					}
					let fr = unsafe { &*fp };
					if fr.frame < sg.frame_count
						&& fr.dir < sg.dirs
						&& (dir < 0 || fr.dir == dir)
						&& (frame < 0 || fr.frame == frame)
					{
						matched_src_frames.push(fp);
					}
				}
				if !sorted && matched_src_frames.len() > 1 {
					matched_src_frames.sort_by_key(|&fp| {
						let fr = unsafe { &*fp };
						(fr.frame, fr.dir)
					});
				}
			}

			let kept_f = matched_src_frames.len();
			let dst_frames_ptr = if kept_f == 0 {
				ptr::null_mut()
			} else {
				let raw = unsafe {
					libc::malloc(kept_f * mem::size_of::<*mut DmFrame>()) as *mut *mut DmFrame
				};
				let dst_slice = unsafe { slice::from_raw_parts_mut(raw, kept_f) };
				for (slot, &sfp) in dst_slice.iter_mut().zip(&matched_src_frames) {
					*slot = unsafe { clone_frame(g, &*sfp, dir, frame) };
				}
				raw
			};

			let new_name = if !extract_subtile && rename_matched {
				if (sg.flags & 4) == 0 {
					ptr::null_mut()
				} else {
					let s = unsafe { alloc_subtile_name(subtile_idx, width_in_tiles) };
					subtile_idx += 1;
					s
				}
			} else if target.is_some() || sg.name.is_null() {
				ptr::null_mut()
			} else {
				unsafe { libc::strdup(sg.name) }
			};

			let mut new_flags = sg.flags;
			if extract_subtile {
				new_flags &= !4;
			}
			if move_filter >= 0 {
				new_flags &= !2;
			}

			let dst_gp = unsafe { (g.op_new)(mem::size_of::<DmGraphic>()) as *mut DmGraphic };
			unsafe {
				dst_gp.write(DmGraphic {
					frames: dst_frames_ptr,
					num_frames: kept_f as i32,
					dirs: if dir >= 0 {
						i32::from(kept_f != 0)
					} else {
						sg.dirs
					},
					frame_count: if frame >= 0 {
						i32::from(kept_f != 0)
					} else {
						sg.frame_count
					},
					flags: new_flags,
					_pad: [0; 3],
					name: new_name,
					loop_count: sg.loop_count,
					index: sg.index.wrapping_sub(removed_before),
				});
			}

			kept_graphics.push(dst_gp);
			prev_kept = true;
		}
	}

	if removed_before > 0 {
		STATES_SKIPPED.fetch_add(removed_before as u64, Relaxed);
	}

	let kept_n = kept_graphics.len();
	dst_ref.num_graphics = kept_n as i32;
	dst_ref.graphics = if kept_n == 0 {
		ptr::null_mut()
	} else {
		let raw = unsafe {
			libc::malloc(kept_n * mem::size_of::<*mut DmGraphic>()) as *mut *mut DmGraphic
		};
		unsafe { ptr::copy_nonoverlapping(kept_graphics.as_ptr(), raw, kept_n) };
		raw
	};

	if extract_subtile {
		dst_ref.tile_width = unsafe { (g.icon_tile_width)(dst) };
		dst_ref.tile_height = unsafe { (g.icon_tile_height)(dst) };
	}
	1
}
