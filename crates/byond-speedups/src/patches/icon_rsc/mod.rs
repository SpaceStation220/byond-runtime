// SPDX-License-Identifier: MPL-2.0

//! Faster `/icon/RscFile` (`writeIcon` DMI/PNG encoding + `icon_save_rsc`
//! op-buffer LRU cache).
//!
//! Turning a dynamic `/icon` into a resource file (`I.RscFile()`, `fcopy`,
//! `browse_rsc`, `atom.icon = I`, savefiles, icon cache eviction) hits two
//! bottlenecks in stock 516.1687 Linux:
//!
//! 1. Materialized icons (`op-buffer > 256` bytes, mutated `'?'` icons, or
//!    `force_dmi = 1`) run `writeIcon` -> `iconToPixels` -> `sub_576D30`, which
//!    allocates a full RGBA sheet, runs a scalar Bob Jenkins hash over every
//!    pixel, allocates one `malloc` buffer per scanline, then calls ancient
//!    `libpng 1.2.18` + `zlib` level 6 in `libext.so` (where
//!    `png_write_find_filter` brute-forces all 5 PNG filters in scalar C even
//!    on palette-indexed images).
//! 2. Lazy icons (`op-buffer <= 256` bytes) run `sub_427F10`, which `malloc`s a
//!    copy of the op-buffer on every lookup and, once the cache reaches 1,000
//!    entries, linearly walks all 1,001 linked-list nodes to evict the oldest
//!    entry on every single miss.
//!
//! Behind `BYOND_SPEEDUPS_ICON_RSC` (`on` / `check` / `off`, default `on`),
//! this patch:
//! - hooks `writeIcon` for PNG/DMI types (`0`, `1`, `3`), skipping
//!   `iconToPixels` on single-frame icons, classifying alpha and filtering RGBA
//!   scanlines with `fearless_simd`, building palettes in one pass with
//!   transparent pre-mapped to index 0, compressing with reusable
//!   `zlib_rs::Deflate`, and writing one contiguous `fwrite`;
//! - hooks `icon_save_rsc` (`sub_427F10`) with a zero-alloc bare-resource fast
//!   path and an O(1) `FxHashMap` + doubly-linked LRU/TTL cache, bypassing
//!   stock's RB-tree eviction scan in `on` mode.

mod cache;
mod install;
mod pixels;
mod png;

use crate::{
	GameThreadCell,
	byond::{self, NO_ID, TAG_ICON, TAG_NULL},
	code::Mode,
	patches::{
		icon_blend::{DmIcon, GraphicSortFn, IconDtorFn},
		icon_extract::{IconMetricFn, IconOpsBuf, icons_equal},
	},
};
use cache::OpRscCache;
use fearless_simd::Level;
pub use install::install;
use png::{PngScratch, encode_dmicon_to_png};
use std::{
	arch::naked_asm,
	ffi::c_void,
	mem::{self, MaybeUninit},
	ptr, slice,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};
use zlib_rs::{Inflate, InflateFlush, Status};

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ByondVal {
	pub tag: u8,
	pub _pad: [u8; 3],
	pub data: u32,
}

impl ByondVal {
	#[inline]
	const fn rsc(id: u32) -> Self {
		if id == NO_ID {
			Self {
				tag: TAG_NULL,
				_pad: [0; 3],
				data: 0,
			}
		} else {
			Self {
				tag: TAG_ICON,
				_pad: [0; 3],
				data: id,
			}
		}
	}
}

#[repr(C)]
pub(super) struct IconEntry {
	pub cached_rsc: ByondVal,
	pub ops: IconOpsBuf,
	pub applied_len: u16,
	pub _pad: u16,
	pub dmicon: *mut DmIcon,
}

pub(super) type WriteIconFn = unsafe extern "C" fn(*mut libc::FILE, i32, *mut DmIcon) -> i32;
pub(super) type ReadIconFn =
	unsafe extern "C" fn(*mut libc::FILE, *mut DmIcon, i32, u32, *mut c_void) -> i32;
pub(super) type IconToPixelsFn =
	unsafe extern "C" fn(*mut DmIcon, *mut *mut u32, *mut i32, *mut i32, u8) -> i32;
pub(super) type IconDefaultCtorFn = unsafe extern "C" fn(*mut DmIcon);

pub(super) struct Globals {
	pub mode: Mode,
	pub level: Level,
	pub icon_to_pixels: IconToPixelsFn,
	pub icon_full_width: IconMetricFn,
	pub icon_full_height: IconMetricFn,
	pub icon_num_tiles: IconMetricFn,
	pub graphic_sort: GraphicSortFn,
	pub read_icon: ReadIconFn,
	pub icon_default_ctor: IconDefaultCtorFn,
	pub icon_dtor: IconDtorFn,
}

pub(super) static GLOBALS: OnceLock<Globals> = OnceLock::new();

pub(super) static ORIG_WRITE_ICON: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_ICON_SAVE_RSC: AtomicUsize = AtomicUsize::new(0);

static PNG_SCRATCH: GameThreadCell<Option<PngScratch>> = GameThreadCell::new(None);
static OP_CACHE: GameThreadCell<Option<OpRscCache>> = GameThreadCell::new(None);

pub(super) static MODE_TAG: AtomicUsize = AtomicUsize::new(0);
pub(super) static INSTALLED: AtomicUsize = AtomicUsize::new(0);
pub(super) static PNG_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static PALETTE_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static RGBA_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static DIRECT_FRAMES: AtomicU64 = AtomicU64::new(0);
pub(super) static SORTS_SKIPPED: AtomicU64 = AtomicU64::new(0);
pub(super) static PNG_FALLBACKS: AtomicU64 = AtomicU64::new(0);
pub(super) static BARE_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static CACHE_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
pub(super) static MISMATCHES: AtomicU64 = AtomicU64::new(0);

pub fn on_reboot() {
	if INSTALLED.load(Relaxed) == 0 || !byond::on_game_thread() {
		return;
	}
	// SAFETY: called on DreamDaemon's game thread during `byond_speedups_init`,
	// with no active `hook_icon_save_rsc` frame.
	unsafe {
		if let Some(cache) = OP_CACHE.get_mut().as_mut() {
			cache.clear();
		}
	}
}

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"icon_rsc_mode={mode_name} icon_rsc_installed={} icon_rsc_png_hits={} \
		 icon_rsc_palette_hits={} icon_rsc_rgba_hits={} icon_rsc_direct_frames={} \
		 icon_rsc_sorts_skipped={} icon_rsc_png_fallbacks={} icon_rsc_bare_hits={} \
		 icon_rsc_cache_hits={} icon_rsc_cache_misses={} icon_rsc_mismatches={}",
		INSTALLED.load(Relaxed),
		PNG_HITS.load(Relaxed),
		PALETTE_HITS.load(Relaxed),
		RGBA_HITS.load(Relaxed),
		DIRECT_FRAMES.load(Relaxed),
		SORTS_SKIPPED.load(Relaxed),
		PNG_FALLBACKS.load(Relaxed),
		BARE_HITS.load(Relaxed),
		CACHE_HITS.load(Relaxed),
		CACHE_MISSES.load(Relaxed),
		MISMATCHES.load(Relaxed),
	)
}

#[inline]
unsafe fn call_orig_write_icon(stream: *mut libc::FILE, icon_type: i32, icon: *mut DmIcon) -> i32 {
	let addr = ORIG_WRITE_ICON.load(Relaxed);
	let orig: WriteIconFn = unsafe { mem::transmute(addr) };
	unsafe { orig(stream, icon_type, icon) }
}

/// Calls BYOND's `icon_save_rsc` (`sub_427F10`) trampoline, which uses i386
/// SysV hidden-pointer `sret` (`ret 4`, popping the first argument slot).
#[unsafe(naked)]
unsafe extern "C" fn call_orig_icon_save_rsc(
	target: usize,
	out: *mut ByondVal,
	mgr: *mut c_void,
	entry: *mut IconEntry,
) -> *mut ByondVal {
	naked_asm!(
		"mov eax, [esp + 4]",
		"push dword ptr [esp + 16]",
		"push dword ptr [esp + 16]",
		"push dword ptr [esp + 16]",
		"call eax",
		"add esp, 8",
		"ret",
	);
}

/// Naked `ret 4` sret entry shim for `icon_save_rsc` (`sub_427F10`).
#[unsafe(naked)]
pub(super) unsafe extern "C" fn icon_save_rsc_shim() {
	naked_asm!(
		"push dword ptr [esp + 12]",
		"push dword ptr [esp + 12]",
		"push dword ptr [esp + 12]",
		"call {hook}",
		"add esp, 12",
		"ret 4",
		hook = sym hook_icon_save_rsc,
	);
}

/// Extracts the decompressed `Description` `zTXt` payload from a PNG buffer,
/// for `Mode::Check` metadata verification.
fn extract_png_description(png: &[u8]) -> Option<Vec<u8>> {
	if png.len() < 8 {
		return None;
	}
	let mut pos = 8usize;
	while pos + 12 <= png.len() {
		let len = u32::from_be_bytes(png[pos..pos + 4].try_into().ok()?) as usize;
		let ty = &png[pos + 4..pos + 8];
		if pos + 12 + len > png.len() {
			return None;
		}
		let data = &png[pos + 8..pos + 8 + len];
		if ty == b"zTXt" && data.starts_with(b"Description\0\0") {
			let mut inf = Inflate::new(true, 15);
			let mut out = vec![0u8; (data.len() * 4).max(256)];
			let mut in_off = 13usize;
			let mut out_off = 0usize;
			loop {
				match inf.decompress(&data[in_off..], &mut out[out_off..], InflateFlush::Finish) {
					Ok(Status::StreamEnd) => {
						out.truncate(inf.total_out() as usize);
						return Some(out);
					}
					Ok(Status::Ok | Status::BufError) => {
						in_off = 13 + inf.total_in() as usize;
						out_off = inf.total_out() as usize;
						let new_len = out.len().saturating_mul(2).max(out_off + 256);
						out.resize(new_len, 0);
					}
					Err(_) => return None,
				}
			}
		}
		pos += 12 + len;
	}
	None
}

/// Decodes a PNG buffer using BYOND's own `readIcon` into a fresh `DmIcon`.
unsafe fn decode_with_read_icon(
	g: &Globals,
	bytes: &[u8],
	has_size_flag: u8,
	icon_size_word: u32,
) -> Option<DmIcon> {
	if bytes.is_empty() {
		return None;
	}
	let stream = unsafe {
		libc::fmemopen(
			bytes.as_ptr().cast_mut().cast::<c_void>(),
			bytes.len(),
			c"rb".as_ptr(),
		)
	};
	if stream.is_null() {
		return None;
	}
	let mut icon = MaybeUninit::<DmIcon>::uninit();
	unsafe {
		(g.icon_default_ctor)(icon.as_mut_ptr());
		(*icon.as_mut_ptr()).has_size_flag = has_size_flag;
	}
	let ok = unsafe {
		(g.read_icon)(
			stream,
			icon.as_mut_ptr(),
			516,
			icon_size_word,
			ptr::null_mut(),
		)
	};
	unsafe { libc::fclose(stream) };
	if ok == 0 {
		unsafe { (g.icon_dtor)(icon.as_mut_ptr()) };
		return None;
	}
	Some(unsafe { icon.assume_init() })
}

/// Verifies our encoded PNG against stock `writeIcon` by decoding both with
/// BYOND's own `readIcon` and comparing both the decoded `DMIcon` and the raw
/// DMI `Description` text.
unsafe fn verify_write_icon(
	g: &Globals,
	icon_type: i32,
	icon: *mut DmIcon,
	fast_ok: bool,
	fast_png: &[u8],
	fast_meta: Option<&[u8]>,
) {
	let mut stock_ptr: *mut libc::c_char = ptr::null_mut();
	let mut stock_len: libc::size_t = 0;
	let mem_stream = unsafe { libc::open_memstream(&mut stock_ptr, &mut stock_len) };
	if mem_stream.is_null() {
		return;
	}
	let stock_ok = unsafe { call_orig_write_icon(mem_stream, icon_type, icon) } != 0;
	unsafe { libc::fclose(mem_stream) };

	let mut matched = fast_ok == stock_ok;
	if matched && fast_ok {
		let stock_bytes = if stock_ptr.is_null() {
			&[][..]
		} else {
			unsafe { slice::from_raw_parts(stock_ptr.cast::<u8>(), stock_len) }
		};
		if let Some(want_meta) = fast_meta {
			let stock_meta = extract_png_description(stock_bytes);
			if stock_meta.as_deref() != Some(want_meta) {
				matched = false;
			}
		}
		if matched {
			let icon_ref = unsafe { &*icon };
			let icon_size_word = ((icon_ref.tile_height as u32 & 0xFFFF) << 16)
				| (icon_ref.tile_width as u32 & 0xFFFF);
			let fast_dec = unsafe {
				decode_with_read_icon(g, fast_png, icon_ref.has_size_flag, icon_size_word)
			};
			let stock_dec = unsafe {
				decode_with_read_icon(g, stock_bytes, icon_ref.has_size_flag, icon_size_word)
			};
			match (fast_dec, stock_dec) {
				(Some(mut a), Some(mut b)) => {
					if !unsafe { icons_equal(&a, &b) } {
						matched = false;
					}
					unsafe {
						(g.icon_dtor)(&mut a);
						(g.icon_dtor)(&mut b);
					}
				}
				(Some(mut a), None) => {
					matched = false;
					unsafe { (g.icon_dtor)(&mut a) };
				}
				(None, Some(mut b)) => {
					matched = false;
					unsafe { (g.icon_dtor)(&mut b) };
				}
				(None, None) => {}
			}
		}
	}

	if !stock_ptr.is_null() {
		unsafe { libc::free(stock_ptr.cast::<c_void>()) };
	}
	if !matched {
		MISMATCHES.fetch_add(1, Relaxed);
	}
}

pub(super) unsafe extern "C" fn hook_write_icon(
	stream: *mut libc::FILE,
	icon_type: i32,
	icon: *mut DmIcon,
) -> i32 {
	if icon.is_null() {
		return 1;
	}
	let Some(g) = GLOBALS.get() else {
		return unsafe { call_orig_write_icon(stream, icon_type, icon) };
	};
	if !matches!(icon_type, 0 | 1 | 3) || !byond::on_game_thread() {
		return unsafe { call_orig_write_icon(stream, icon_type, icon) };
	}

	let orig_icon_type = unsafe { (*icon).icon_type };
	// SAFETY: single-threaded game thread access; `encode_dmicon_to_png` never
	// calls back into `writeIcon`.
	let scratch = unsafe { PNG_SCRATCH.get_mut().get_or_insert_with(PngScratch::new) };

	let Some(fast_ok) = (unsafe { encode_dmicon_to_png(g, icon_type, icon, scratch) }) else {
		unsafe { (*icon).icon_type = orig_icon_type };
		PNG_FALLBACKS.fetch_add(1, Relaxed);
		return unsafe { call_orig_write_icon(stream, icon_type, icon) };
	};

	PNG_HITS.fetch_add(1, Relaxed);

	if g.mode == Mode::Check {
		let fast_png = scratch.png_out.clone();
		let fast_meta = (icon_type != 3).then(|| scratch.dmi_meta.clone());
		let post_icon_type = unsafe { (*icon).icon_type };
		unsafe {
			verify_write_icon(g, icon_type, icon, fast_ok, &fast_png, fast_meta.as_deref());
			(*icon).icon_type = post_icon_type;
		}
		if !fast_ok {
			return 0;
		}
		let written = unsafe {
			libc::fwrite(
				fast_png.as_ptr().cast::<c_void>(),
				1,
				fast_png.len(),
				stream,
			)
		};
		return i32::from(written == fast_png.len());
	}

	if !fast_ok {
		return 0;
	}
	let written = unsafe {
		libc::fwrite(
			scratch.png_out.as_ptr().cast::<c_void>(),
			1,
			scratch.png_out.len(),
			stream,
		)
	};
	i32::from(written == scratch.png_out.len())
}

unsafe extern "C" fn hook_icon_save_rsc(
	out: *mut ByondVal,
	mgr: *mut c_void,
	entry: *mut IconEntry,
) -> *mut ByondVal {
	let orig = ORIG_ICON_SAVE_RSC.load(Relaxed);
	let Some(g) = GLOBALS.get() else {
		return unsafe { call_orig_icon_save_rsc(orig, out, mgr, entry) };
	};
	if entry.is_null() || !byond::on_game_thread() {
		return unsafe { call_orig_icon_save_rsc(orig, out, mgr, entry) };
	}

	let ops = unsafe { &(*entry).ops };
	let ops_len = ops.len;
	let ops_ptr = ops.ptr;

	// Fast path 1: bare 6-byte resource reference `[1, le32 rsc_id, dirs]`,
	// matching `sub_571910`. Skips all four stack object ctors/dtors in
	// `sub_427F10`.
	if ops_len == 6 && !ops_ptr.is_null() {
		let bytes = unsafe { slice::from_raw_parts(ops_ptr, 6) };
		if bytes[0] == 1 {
			let rsc_id = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
			if rsc_id != NO_ID {
				BARE_HITS.fetch_add(1, Relaxed);
				if g.mode == Mode::Check {
					let ret = unsafe { call_orig_icon_save_rsc(orig, out, mgr, entry) };
					let got = unsafe { *out };
					if got.tag != TAG_ICON || got.data != rsc_id {
						MISMATCHES.fetch_add(1, Relaxed);
					}
					return ret;
				}
				unsafe { *out = ByondVal::rsc(rsc_id) };
				return out;
			}
		}
	}

	// Only cache entries whose op-buffer is NOT `'?'` (materialized/mutated in
	// place), matching `sub_427F10`'s `v56` condition.
	let cacheable = if ops_len == 0 {
		true
	} else if ops_len > 0 && !ops_ptr.is_null() {
		unsafe { *ops_ptr != b'?' }
	} else {
		false
	};

	if !cacheable {
		return unsafe { call_orig_icon_save_rsc(orig, out, mgr, entry) };
	}

	let ops_slice: &[u8] = if ops_len == 0 {
		&[]
	} else {
		unsafe { slice::from_raw_parts(ops_ptr, ops_len as usize) }
	};
	let now = unsafe { libc::time(ptr::null_mut()) as i64 };

	let cached = unsafe {
		OP_CACHE
			.get_mut()
			.get_or_insert_with(OpRscCache::new)
			.get(ops_slice, now)
	};
	if let Some(rsc_id) = cached {
		CACHE_HITS.fetch_add(1, Relaxed);
		if g.mode == Mode::Check {
			let ret = unsafe { call_orig_icon_save_rsc(orig, out, mgr, entry) };
			let got = unsafe { *out };
			if got.tag != TAG_ICON || got.data != rsc_id {
				MISMATCHES.fetch_add(1, Relaxed);
			}
			return ret;
		}
		unsafe { *out = ByondVal::rsc(rsc_id) };
		return out;
	}

	// Snapshot the op-buffer BEFORE calling original `sub_427F10`, because
	// stock overwrites `entry->ops` with `[1, rsc_id, dirs]` before returning.
	CACHE_MISSES.fetch_add(1, Relaxed);
	let mut stack_buf = [0u8; 256];
	let mut heap_buf = Vec::new();
	let snapshot: &[u8] = if ops_slice.len() <= stack_buf.len() {
		stack_buf[..ops_slice.len()].copy_from_slice(ops_slice);
		&stack_buf[..ops_slice.len()]
	} else {
		heap_buf.extend_from_slice(ops_slice);
		&heap_buf
	};

	let ret = unsafe { call_orig_icon_save_rsc(orig, out, mgr, entry) };
	let val = unsafe { *out };
	if val.tag == TAG_ICON && val.data != NO_ID {
		let now_after = unsafe { libc::time(ptr::null_mut()) as i64 };
		// SAFETY: no active borrow of `OP_CACHE` across
		// `call_orig_icon_save_rsc`.
		unsafe {
			OP_CACHE
				.get_mut()
				.get_or_insert_with(OpRscCache::new)
				.insert(snapshot, val.data, now_after);
		}
	}
	ret
}
