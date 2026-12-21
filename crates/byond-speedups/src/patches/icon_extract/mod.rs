// SPDX-License-Identifier: MPL-2.0

//! Faster single-state icon extraction and lazy icon materialization.
//!
//! Extracting a state/direction/frame from a multi-state `.dmi` (the hot core
//! of `/proc/getFlatIcon` and `new /icon(dmi, state, dir)` followed by `Blend`)
//! hits two bottlenecks in stock 516.1687 Linux:
//!
//! 1. `extractIcon` removes every non-matching `DMGraphic` one at a time via
//!    `DMIcon::remove`, which linearly scans the array and shifts every
//!    remaining pointer and `index` field on every removal (`O(N^2)`), and
//!    unconditionally calls `DMGraphic::sort` on kept states even when their
//!    frames are already sorted.
//! 2. Both materialized `new /icon(src, state, dir, ...)` (`sub_428CE0`) and
//!    lazy op-buffer evaluation (`sub_573ED0` leading load+extract and nested
//!    `case 0x40` slots) copy the entire cached `DMIcon` (every state and
//!    frame) via `DMIcon::DMIcon(const DMIcon&)` / `DMIcon::operator=` right
//!    before `extractIcon` drops every non-matching state.
//!
//! This patch hooks all four sites behind `BYOND_SPEEDUPS_ICON_EXTRACT`:
//! - replaces `extractIcon` with single-pass `O(N)` compaction and a sorted
//!   fast path;
//! - intercepts materialized `new /icon(...)` and lazy `icon_ops_eval`
//!   leading/nested `extractIcon` sites to clone only the matching states and
//!   frames directly from the read-only source `DMIcon` (sharing `PixBits`
//!   refcounts without copying or freeing dropped states).

mod extract;
mod install;

use super::icon_blend::{DmFrame, DmGraphic, DmIcon, PixBits};
use crate::code::Mode;
pub(super) use extract::is_graphic_sorted;
pub use install::install;
use std::{
	ffi::{CStr, c_char, c_void},
	mem::{self, MaybeUninit},
	ptr, slice,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

#[repr(C)]
pub(super) struct IconOpsBuf {
	pub ptr: *const u8,
	pub len: i32,
	pub cap: i32,
}

#[repr(C)]
pub(super) struct IconStackSlot {
	pub tag: u8,
	pub flags: u8,
	pub _pad: [u8; 2],
	pub val: u32,
	pub dmicon: *mut DmIcon,
	pub ctx: *mut c_void,
}

pub(super) type ExtractIconFn =
	unsafe extern "C" fn(*mut DmIcon, *const c_char, i32, i32, i32) -> i32;
pub(super) type IconOpsEvalFn =
	unsafe extern "C" fn(*const IconOpsBuf, i32, *mut DmIcon, *mut c_void, u8, u8) -> i32;
pub(super) type MaterializeSlotFn = unsafe extern "C" fn(*mut IconStackSlot, *mut c_void) -> u8;
pub(super) type IconContextCheckFn = unsafe extern "C" fn(*mut c_void, u32) -> *const DmIcon;
pub(super) type OpNewFn = unsafe extern "C" fn(usize) -> *mut c_void;
pub(super) type OpDeleteFn = unsafe extern "C" fn(*mut c_void, usize);
pub(super) type IconClearFn = unsafe extern "C" fn(*mut DmIcon) -> *mut DmIcon;
pub(super) type IconAssignFn = unsafe extern "C" fn(*mut DmIcon, *const DmIcon) -> *mut DmIcon;
pub(super) type IconCopyCtorFn = unsafe extern "C" fn(*mut DmIcon, *const DmIcon);
pub(super) type IconDtorFn = unsafe extern "C" fn(*mut DmIcon);
pub(super) type IconAllocGraphicsFn = unsafe extern "C" fn(*mut DmIcon, i32) -> *mut c_void;
pub(super) type IconMetricFn = unsafe extern "C" fn(*const DmIcon) -> i32;
pub(super) type GraphicDtorFn = unsafe extern "C" fn(*mut DmGraphic);
pub(super) type GraphicSortFn = unsafe extern "C" fn(*mut DmGraphic) -> i32;
pub(super) type GraphicAllocFramesFn = unsafe extern "C" fn(*mut DmGraphic, i32) -> *mut c_void;
pub(super) type FrameDtorFn = unsafe extern "C" fn(*mut DmFrame);

pub(super) struct Globals {
	pub mode: Mode,
	pub op_new: OpNewFn,
	pub op_delete: OpDeleteFn,
	pub icon_clear: IconClearFn,
	pub icon_assign: IconAssignFn,
	pub icon_copy_ctor: IconCopyCtorFn,
	pub icon_dtor: IconDtorFn,
	pub icon_alloc_graphics: IconAllocGraphicsFn,
	pub icon_width_in_tiles: IconMetricFn,
	pub icon_tile_width: IconMetricFn,
	pub icon_tile_height: IconMetricFn,
	pub graphic_dtor: GraphicDtorFn,
	pub graphic_sort: GraphicSortFn,
	pub graphic_alloc_frames: GraphicAllocFramesFn,
	pub frame_dtor: FrameDtorFn,
	pub icon_context_base_check: usize,
	pub materialize_slot: MaterializeSlotFn,
}

pub(super) static GLOBALS: OnceLock<Globals> = OnceLock::new();

pub(super) static ORIG_EXTRACT_ICON: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_ICON_OPS_EVAL: AtomicUsize = AtomicUsize::new(0);

pub(super) static MODE_TAG: AtomicUsize = AtomicUsize::new(0);
pub(super) static INSTALLED: AtomicUsize = AtomicUsize::new(0);
pub(super) static DIRECT_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static LAZY_HEAD_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static LAZY_SLOT_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static MAT_NEW_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static STATES_SKIPPED: AtomicU64 = AtomicU64::new(0);
pub(super) static SORTS_SKIPPED: AtomicU64 = AtomicU64::new(0);
pub(super) static MISMATCHES: AtomicU64 = AtomicU64::new(0);

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"icon_extract_mode={mode_name} icon_extract_installed={} icon_extract_direct_hits={} \
		 icon_extract_lazy_head_hits={} icon_extract_lazy_slot_hits={} \
		 icon_extract_mat_new_hits={} icon_extract_states_skipped={} \
		 icon_extract_sorts_skipped={} icon_extract_mismatches={}",
		INSTALLED.load(Relaxed),
		DIRECT_HITS.load(Relaxed),
		LAZY_HEAD_HITS.load(Relaxed),
		LAZY_SLOT_HITS.load(Relaxed),
		MAT_NEW_HITS.load(Relaxed),
		STATES_SKIPPED.load(Relaxed),
		SORTS_SKIPPED.load(Relaxed),
		MISMATCHES.load(Relaxed),
	)
}

pub(super) unsafe fn icons_equal(a: *const DmIcon, b: *const DmIcon) -> bool {
	// SAFETY: callers pass live DMIcon pointers produced by BYOND or our hook.
	unsafe {
		let a = &*a;
		let b = &*b;
		if a.icon_type != b.icon_type
			|| a.has_size_flag != b.has_size_flag
			|| a.num_graphics != b.num_graphics
			|| a.tile_width != b.tile_width
			|| a.tile_height != b.tile_height
		{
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
				|| ga.loop_count != gb.loop_count
				|| ga.index != gb.index
			{
				return false;
			}
			if ga.name.is_null() != gb.name.is_null() {
				return false;
			}
			if !ga.name.is_null()
				&& CStr::from_ptr(ga.name).to_bytes() != CStr::from_ptr(gb.name).to_bytes()
			{
				return false;
			}
			if ga.num_frames <= 0 {
				continue;
			}
			let af = slice::from_raw_parts(ga.frames, ga.num_frames as usize);
			let bf = slice::from_raw_parts(gb.frames, gb.num_frames as usize);
			for (&fa, &fb) in af.iter().zip(bf) {
				if fa.is_null() != fb.is_null() {
					return false;
				}
				if fa.is_null() {
					continue;
				}
				let fa = &*fa;
				let fb = &*fb;
				if fa.hotspot != fb.hotspot
					|| fa.unk8 != fb.unk8
					|| fa.has_unk_c != fb.has_unk_c
					|| (fa.has_unk_c != 0 && fa.unk_c != fb.unk_c)
					|| fa.dir != fb.dir
					|| fa.frame != fb.frame
					|| fa.delay.to_bits() != fb.delay.to_bits()
				{
					return false;
				}
				let pa: &PixBits = &*fa.pixbits;
				let pb: &PixBits = &*fb.pixbits;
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

/// Calls `IconContext::Check(rsrc_id)` on the `IconContext*` stored at
/// `ctx_cb + 0x20`, matching `sub_571BD0`'s cache lookup. Returns null when
/// `ctx_cb` has no custom `Check` override or the resource is not cached yet.
unsafe fn lookup_cached_icon(g: &Globals, ctx_cb: *mut c_void, rsrc_id: u32) -> *const DmIcon {
	if ctx_cb.is_null() || rsrc_id == 0xFFFF {
		return ptr::null();
	}
	// SAFETY: `IconContextCallback` stores `IconContext*` at byte offset +32.
	let icon_ctx = unsafe { *(ctx_cb as *const *mut c_void).add(8) };
	if icon_ctx.is_null() {
		return ptr::null();
	}
	// SAFETY: `IconContext` has a vtable pointer at +0 with `Check` at slot 2
	// (+8).
	let vtable = unsafe { *(icon_ctx as *const *const usize) };
	if vtable.is_null() {
		return ptr::null();
	}
	let check_addr = unsafe { *vtable.add(2) };
	if check_addr == 0 || check_addr == g.icon_context_base_check {
		return ptr::null();
	}
	let check_fn: IconContextCheckFn = unsafe { mem::transmute(check_addr) };
	unsafe { check_fn(icon_ctx, rsrc_id) }
}

#[allow(clippy::too_many_arguments)]
unsafe fn verify_clone_extract(
	g: &Globals,
	fast_dst: *const DmIcon,
	fast_ret: i32,
	src: *const DmIcon,
	state: *const c_char,
	dir: i32,
	frame: i32,
	moving: i32,
) {
	let orig: ExtractIconFn = unsafe { mem::transmute(ORIG_EXTRACT_ICON.load(Relaxed)) };
	let mut stock_dst = MaybeUninit::<DmIcon>::uninit();
	unsafe { (g.icon_copy_ctor)(stock_dst.as_mut_ptr(), src) };
	let stock_ptr = stock_dst.as_mut_ptr();
	let stock_ret = unsafe { orig(stock_ptr, state, dir, frame, moving) };
	let same = fast_ret == stock_ret && unsafe { icons_equal(fast_dst, stock_ptr) };
	if !same {
		MISMATCHES.fetch_add(1, Relaxed);
	}
	unsafe { (g.icon_dtor)(stock_ptr) };
}

pub(super) unsafe extern "C" fn hook_extract_icon(
	icon: *mut DmIcon,
	state: *const c_char,
	dir: i32,
	frame: i32,
	moving: i32,
) -> i32 {
	let Some(g) = GLOBALS.get() else {
		let orig: ExtractIconFn = unsafe { mem::transmute(ORIG_EXTRACT_ICON.load(Relaxed)) };
		return unsafe { orig(icon, state, dir, frame, moving) };
	};
	if icon.is_null() {
		let orig: ExtractIconFn = unsafe { mem::transmute(ORIG_EXTRACT_ICON.load(Relaxed)) };
		return unsafe { orig(icon, state, dir, frame, moving) };
	}
	DIRECT_HITS.fetch_add(1, Relaxed);
	if g.mode == Mode::Check {
		let orig: ExtractIconFn = unsafe { mem::transmute(ORIG_EXTRACT_ICON.load(Relaxed)) };
		let mut stock_dst = MaybeUninit::<DmIcon>::uninit();
		unsafe { (g.icon_copy_ctor)(stock_dst.as_mut_ptr(), icon) };
		let stock_ptr = stock_dst.as_mut_ptr();
		let fast_ret = unsafe { extract::extract_in_place(g, icon, state, dir, frame, moving) };
		let stock_ret = unsafe { orig(stock_ptr, state, dir, frame, moving) };
		let same = fast_ret == stock_ret && unsafe { icons_equal(icon, stock_ptr) };
		if !same {
			MISMATCHES.fetch_add(1, Relaxed);
		}
		unsafe { (g.icon_dtor)(stock_ptr) };
		return fast_ret;
	}
	unsafe { extract::extract_in_place(g, icon, state, dir, frame, moving) }
}

/// Parses a leading `[0x01 rsrc_id] ([0x05 state\0] | [0x04 _] | [0x03 _])
/// [0x40 dir frame moving]` sequence starting at `off` in `buf`.
struct LeadingExtract {
	rsrc_id: u32,
	state: *const c_char,
	dir: i32,
	frame: i32,
	moving: i32,
	next_off: usize,
}

unsafe fn parse_leading_extract(buf: &[u8], off: usize) -> Option<LeadingExtract> {
	// Opcode 0x01: 1-byte tag + 4-byte LE resource id + 1 pad byte = 6 bytes.
	if off + 6 > buf.len() || buf[off] != 0x01 {
		return None;
	}
	let rsrc_id = u32::from_le_bytes([buf[off + 1], buf[off + 2], buf[off + 3], buf[off + 4]]);
	if rsrc_id == 0xFFFF {
		return None;
	}
	let mut pos = off + 6;
	let state = match *buf.get(pos)? {
		0x05 => {
			let start = pos + 1;
			let nul_rel = buf[start..].iter().position(|&b| b == 0)?;
			pos = start + nul_rel + 1;
			// SAFETY: `start` is in bounds and NUL-terminated inside `buf`.
			unsafe { buf.as_ptr().add(start) as *const c_char }
		}
		0x03 | 0x04 => {
			if pos + 5 > buf.len() {
				return None;
			}
			pos += 5;
			ptr::null()
		}
		_ => return None,
	};
	// Opcode 0x40: tag + i8 dir + i8 frame + i8 moving = 4 bytes.
	if pos + 4 > buf.len() || buf[pos] != 0x40 {
		return None;
	}
	let dir = i32::from(buf[pos + 1] as i8);
	let frame = i32::from(buf[pos + 2] as i8);
	let moving = i32::from(buf[pos + 3] as i8);
	let next_off = pos + 4;
	// If the very next opcode is `0x06` (dup), resuming with `has_prev = 1`
	// would leave `stack[0].tag == 1` instead of `2` for `sub_5722F0`; let
	// stock run those rare self-blends.
	if buf.get(next_off).copied() == Some(0x06) {
		return None;
	}
	Some(LeadingExtract {
		rsrc_id,
		state,
		dir,
		frame,
		moving,
		next_off,
	})
}

pub(super) unsafe extern "C" fn hook_icon_ops_eval(
	ops: *const IconOpsBuf,
	start_off: i32,
	dst: *mut DmIcon,
	ctx_cb: *mut c_void,
	has_prev: u8,
	size_only: u8,
) -> i32 {
	let orig: IconOpsEvalFn = unsafe { mem::transmute(ORIG_ICON_OPS_EVAL.load(Relaxed)) };
	let Some(g) = GLOBALS.get() else {
		return unsafe { orig(ops, start_off, dst, ctx_cb, has_prev, size_only) };
	};
	if has_prev != 0 || dst.is_null() || ops.is_null() || ctx_cb.is_null() || start_off < 0 {
		return unsafe { orig(ops, start_off, dst, ctx_cb, has_prev, size_only) };
	}
	let ops_ref = unsafe { &*ops };
	if ops_ref.ptr.is_null() || ops_ref.len <= start_off {
		return unsafe { orig(ops, start_off, dst, ctx_cb, has_prev, size_only) };
	}
	let buf = unsafe { slice::from_raw_parts(ops_ref.ptr, ops_ref.len as usize) };
	let Some(lead) = (unsafe { parse_leading_extract(buf, start_off as usize) }) else {
		return unsafe { orig(ops, start_off, dst, ctx_cb, has_prev, size_only) };
	};
	let cached = unsafe { lookup_cached_icon(g, ctx_cb, lead.rsrc_id) };
	if cached.is_null() || ptr::eq(cached, dst) {
		return unsafe { orig(ops, start_off, dst, ctx_cb, has_prev, size_only) };
	}
	LAZY_HEAD_HITS.fetch_add(1, Relaxed);
	let fast_ret = unsafe {
		extract::clone_and_extract(
			g,
			dst,
			cached,
			false,
			lead.state,
			lead.dir,
			lead.frame,
			lead.moving,
		)
	};
	if g.mode == Mode::Check {
		unsafe {
			verify_clone_extract(
				g,
				dst,
				fast_ret,
				cached,
				lead.state,
				lead.dir,
				lead.frame,
				lead.moving,
			);
		}
	}
	// If no more opcodes follow, skip allocating `sub_573ED0`'s op-stack.
	if lead.next_off >= buf.len() || buf[lead.next_off] == 0 {
		return fast_ret;
	}
	let rest_ret = unsafe { orig(ops, lead.next_off as i32, dst, ctx_cb, 1, size_only) };
	fast_ret | rest_ret
}

pub(super) unsafe extern "C" fn hook_new_icon_extract(
	dst: *mut DmIcon,
	src: *const DmIcon,
	state: *const c_char,
	dir: i32,
	frame: i32,
	moving: i32,
) -> i32 {
	let Some(g) = GLOBALS.get() else {
		return 0;
	};
	MAT_NEW_HITS.fetch_add(1, Relaxed);
	let fast_ret =
		unsafe { extract::clone_and_extract(g, dst, src, true, state, dir, frame, moving) };
	if g.mode == Mode::Check {
		unsafe { verify_clone_extract(g, dst, fast_ret, src, state, dir, frame, moving) };
	}
	fast_ret
}

pub(super) unsafe extern "C" fn hook_materialize_and_extract_slot(
	slot: *mut IconStackSlot,
	ctx_cb: *mut c_void,
	state: *const c_char,
	dir: i32,
	frame: i32,
	moving: i32,
) -> i32 {
	let Some(g) = GLOBALS.get() else {
		return 0;
	};
	let slot_ref = unsafe { &mut *slot };

	// Fast case A: lazy resource id pushed by opcode 0x01 (`a3 == null`).
	if slot_ref.tag == 1 && (slot_ref.flags & 3) == 0 && slot_ref.dmicon.is_null() {
		let cached = unsafe { lookup_cached_icon(g, ctx_cb, slot_ref.val) };
		if !cached.is_null() {
			let fresh = unsafe { (g.op_new)(mem::size_of::<DmIcon>()) as *mut DmIcon };
			if !fresh.is_null() {
				LAZY_SLOT_HITS.fetch_add(1, Relaxed);
				let fast_ret = unsafe {
					extract::clone_and_extract(g, fresh, cached, true, state, dir, frame, moving)
				};
				if g.mode == Mode::Check {
					unsafe {
						verify_clone_extract(g, fresh, fast_ret, cached, state, dir, frame, moving);
					}
				}
				slot_ref.tag = 2;
				slot_ref.flags = 3;
				slot_ref.val = 0xFFFF;
				slot_ref.dmicon = fresh;
				slot_ref.ctx = if ctx_cb.is_null() {
					ptr::null_mut()
				} else {
					unsafe { *(ctx_cb as *const *mut c_void).add(8) }
				};
				return fast_ret;
			}
		}
	}

	// Fast case B: borrowed unowned `DMIcon*` (`tag == 2, flags & 3 == 0`).
	if slot_ref.tag == 2 && (slot_ref.flags & 3) == 0 && !slot_ref.dmicon.is_null() {
		let cached = slot_ref.dmicon as *const DmIcon;
		let fresh = unsafe { (g.op_new)(mem::size_of::<DmIcon>()) as *mut DmIcon };
		if !fresh.is_null() {
			LAZY_SLOT_HITS.fetch_add(1, Relaxed);
			let fast_ret = unsafe {
				extract::clone_and_extract(g, fresh, cached, true, state, dir, frame, moving)
			};
			if g.mode == Mode::Check {
				unsafe {
					verify_clone_extract(g, fresh, fast_ret, cached, state, dir, frame, moving);
				}
			}
			slot_ref.tag = 2;
			slot_ref.flags = 3;
			slot_ref.val = 0xFFFF;
			slot_ref.dmicon = fresh;
			return fast_ret;
		}
	}

	// Fallback: let stock materialize the slot (color icon, uncached file,
	// already-owned mutable icon, etc.), then run our fast `extractIcon`.
	if unsafe { (g.materialize_slot)(slot, ctx_cb) } == 0 {
		return 0;
	}
	unsafe { hook_extract_icon((*slot).dmicon, state, dir, frame, moving) }
}
