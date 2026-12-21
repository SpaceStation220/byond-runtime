// Copyright (c) 2026, Greytide Worldwide
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice,
//    this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
// 3. Neither the name of the copyright holder nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! Ported from dmfast's `turfpf` (Linux, 8.2.1).
//!
//! Each turf in view costs `send_maps_client` a chain of cache misses: the
//! turf hash bucket, the chain node, the obj and mob id lists, and each id
//! through its table to the thing. The turf loop's call of
//! `cell_tracking_node_lookup` goes through a stub that reads the loop's frame
//! and touches the turfs ahead in scan order, nearest first and deepest. It
//! only reads, with the bounds checks of BYOND's own lookups; the frame values
//! only choose which turfs.

use super::Checks;
use crate::{
	byond::{ATOM_NEXT, ATOM_SERIAL, NO_ID, read},
	code::{
		InstallCtx, Mode, branch_target, expect_mask, mode, operand, point_call_at, rel32_target,
	},
};
use byond_catalog::linux::{IMAGE_CLEANUP_CATALOG, SPEEDUPS_CATALOG};
use gnu2_tls::gnu2_tls;
use std::{
	arch::{
		naked_asm,
		x86::{_MM_HINT_T0, _mm_prefetch},
	},
	cell::Cell,
	sync::{
		OnceLock,
		atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
	},
};

/// Prefetch stages: the turfs `1 + STEP * i` ahead (`i < STAGES`), each
/// `STAGES - 1 - i` levels deep.
const STAGES: u32 = 8;
const STEP: u32 = 3;
/// A turf's hash chain node: turf id, next node, first obj id, first mob id.
const CHAIN_NEXT: usize = 0x04;
const CHAIN_OBJS: usize = 0x08;
const CHAIN_MOBS: usize = 0x0C;

/// Offsets from the loop, read on 1687: the turf flags operand, the lookup
/// call, the `jne` to the out-of-line obj and mob list walks, the
/// `world.maxx` operand, and the `jne` back to the row head.
const FLAGS_OPERAND: usize = 0x10;
const LOOKUP_CALL: usize = 0x1E;
const OBJ_JNE: usize = 0x38;
const MOB_JNE: usize = 0x4C;
const MAXX_OPERAND: usize = 0xA1;
const ROW_JNE: usize = 0xC6;

/// The loop from its next-turf step: turf `ebx` without its flag goes to the
/// next; the lookup; the obj list (+8) and mob list (+0Ch) out of line; per
/// turf the rest; then `ebx = world.maxx - width + row end`, and back to the
/// row head while rows are left.
const TURF_LOOP: &str =
	"83 C3 01 3B 9D 78 FB FF FF 0F 84 8F 00 00 00 A1 ?? ?? ?? ?? 80 3C 18 00 74 E6 83 EC 0C 53 E8 \
	 ?? ?? ?? ?? 83 C4 10 89 85 ?? FB FF FF 85 C0 74 D0 8B 40 08 3D FF FF 00 00 0F 85 ?? ?? ?? ?? \
	 8B 85 ?? FB FF FF 8B 40 0C 3D FF FF 00 00 0F 85 ?? ?? ?? ?? 8B B5 ?? FB FF FF 8B 46 14 85 C0 \
	 74 A1 83 EC 04 56 53 83 C3 01 FF B5 ?? FB FF FF E8 ?? ?? ?? ?? 59 8B 56 14 FF B5 7C FB FF FF \
	 8B 85 ?? FB FF FF 8D 8D B0 FB FF FF E8 ?? ?? ?? ?? 83 C4 10 01 C7 3B 9D 78 FB FF FF 0F 85 71 \
	 FF FF FF 0F BF 05 ?? ?? ?? ?? 66 83 AD 3C FB FF FF 01 0F B7 B5 3C FB FF FF 89 C3 2B 9D 38 FB \
	 FF FF 03 9D 78 FB FF FF 66 83 FE FF 0F 85 ?? ?? ?? ??";
/// The row head right before the loop: row end `[ebp-488h]` = width
/// `[ebp-4C8h]` + `ebx`; no turfs: out; else the first turf. 1687's form of
/// dmfast's three.
const ROW_HEAD: &str = "8B B5 38 FB FF FF 01 DE 66 83 BD 10 FB FF FF 00 89 B5 78 FB FF FF 75 1E \
                        E9 ?? ?? ?? ?? 8D B4 26 00 00 00 00 8D 76 00";
/// `cell_tracking_node_lookup`: id below the turf count (+6), flag byte set
/// (+0Dh), bucket `[buckets (+20h) + (mask (+1Ah, u16) & id) * 4]`, then the
/// chain by +0 id and +4 next; else 0.
const LOOKUP: &str = "8B 54 24 04 39 15 ?? ?? ?? ?? 76 ?? A1 ?? ?? ?? ?? 80 3C 10 00 74 ?? 0F B7 \
                      05 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 21 D0 0F B7 C0 8B 04 81 85 C0 75 0F EB 11 \
                      8D B6 00 00 00 00 8B 40 04 85 C0 74 11 3B 10 75 F5 C3";
/// An out-of-line id list walk: the first id into `[ebp-498h]`, then a `jmp`
/// (+0Ch) to its by-id call (+9).
const LIST: &str = "89 9D ?? FB FF FF 89 85 68 FB FF FF EB";
const LIST_CALL: &str = "83 EC 0C FF B5 68 FB FF FF E8";
/// Obj or mob by id: id below the count (+6) ? table (+0Eh) `[id]` : 0.
const BY_ID: &str = "8B 44 24 04 39 05 ?? ?? ?? ?? 76 ?? 8B 15 ?? ?? ?? ?? 8B 04 82 C3";

/// BYOND's globals the lookups read: turf count (u32), turf flags (byte array
/// pointer), hash mask (u16), buckets (pointer array pointer), the mob and obj
/// tables (count u32, pointer array pointer), `world.maxx` (i16), and the
/// lookup the stub runs after prefetching.
struct Globals {
	turfs: usize,
	flags: usize,
	mask: usize,
	buckets: usize,
	mobs: (usize, usize),
	objs: (usize, usize),
	maxx: usize,
	lookup: usize,
}

static GLOBALS: OnceLock<Globals> = OnceLock::new();
static INSTALLED: AtomicBool = AtomicBool::new(false);
static CHECK: AtomicBool = AtomicBool::new(false);
static CHECKS: Checks = Checks::new("map_turf_prefetch");
/// Check mode: calls that follow the previous one's scan, so [`check`] could
/// predict their turfs left.
static FOLLOWED: AtomicU64 = AtomicU64::new(0);

/// The previous call on this thread: (frame, turf, turfs left in its row,
/// row width, rows left).
#[gnu2_tls]
static LAST: Cell<(usize, u32, u32, u32, u32)> = const { Cell::new((0, 0, 0, 0, 0)) };

fn touch(address: usize) {
	// SAFETY: a prefetch hint never faults.
	unsafe { _mm_prefetch::<_MM_HINT_T0>(address as *const i8) }
}

/// The stub's call: turf `turf` (`ebx`), and the loop's frame (`ebp`). Returns
/// the lookup for the stub to jump to.
extern "C" fn enter(turf: u32, frame: usize) -> usize {
	let globals = GLOBALS.get().expect("set before the call is pointed here");
	// SAFETY: `frame` is the turf loop's frame (only the stub calls this):
	// row end at -488h, row width at -4C8h, rows left (u16) at -4C4h. The
	// globals were read at install, and every read is bounds-checked as
	// BYOND's own lookups are.
	unsafe {
		let left = read::<u32>(frame - 0x488)
			.wrapping_sub(turf)
			.wrapping_sub(1);
		let width = read::<u32>(frame - 0x4C8);
		let rows = u32::from(read::<u16>(frame - 0x4C4));
		let maxx = read::<i16>(globals.maxx) as u32;
		if CHECK.load(Relaxed) {
			check(maxx, turf, frame, left, width, rows);
		}
		if width == 0 {
			return globals.lookup;
		}
		let turfs = read::<u32>(globals.turfs);
		let flags = read::<usize>(globals.flags);
		let buckets = read::<usize>(globals.buckets);
		let mask = read::<u16>(globals.mask);
		let row_gap = maxx.wrapping_sub(width);
		for stage in 0..STAGES {
			let ahead = 1 + STEP * stage;
			let wrap_rows = if ahead > left {
				(ahead - left - 1) / width + 1
			} else {
				0
			};
			// `rows` is the number of rows remaining *after* the current row
			// (`sub word [ebp-4C4h], 1; cmp si, -1; jne`), so `wrap_rows ==
			// rows` is the last row in view and anything past it leaves the
			// viewport.
			if wrap_rows > rows {
				break;
			}
			let target = turf
				.wrapping_add(ahead)
				.wrapping_add(wrap_rows.wrapping_mul(row_gap));
			if target < turfs && read::<u8>(flags + target as usize) != 0 {
				let slot = buckets + usize::from(mask & target as u16) * 4;
				fetch(globals, target, slot, STAGES - 1 - stage);
			}
		}
		globals.lookup
	}
}

/// Prefetches turf `turf`'s contents `depth` levels past its bucket `slot`: 0
/// the slot, then its chain nodes, then the turf's first mob and obj (table
/// slot, thing), then the next objs.
///
/// # Safety
/// `slot` is `turf`'s bucket in the turf hash.
unsafe fn fetch(globals: &Globals, turf: u32, slot: usize, mut depth: u32) {
	if depth == 0 {
		return touch(slot);
	}
	// SAFETY: a live bucket and its chain (caller).
	unsafe {
		let mut node = read::<usize>(slot);
		while node != 0 {
			depth -= 1;
			if depth == 0 {
				return touch(node);
			}
			if read::<u32>(node) == turf {
				if depth < 3 {
					things(globals.mobs, read(node + CHAIN_MOBS), depth - 1);
				}
				return things(globals.objs, read(node + CHAIN_OBJS), depth - 1);
			}
			node = read(node + CHAIN_NEXT);
		}
	}
}

/// Prefetches `depth` levels down the id list from `id`: 0 the table slot, 1
/// the thing, 2 the next one's slot, and so on.
///
/// # Safety
/// `count` and `table` are BYOND's mob or obj table globals.
unsafe fn things((count, table): (usize, usize), mut id: u32, mut depth: u32) {
	// SAFETY: ids bounds-checked against the table's count, as BYOND's by-id
	// lookup does.
	unsafe {
		while id != NO_ID && id < read::<u32>(count) {
			let slot = read::<usize>(table) + id as usize * 4;
			if depth == 0 {
				return touch(slot);
			}
			let thing = read::<usize>(slot);
			if thing == 0 {
				return;
			}
			if depth == 1 {
				touch(thing + ATOM_NEXT);
				return touch(thing + ATOM_SERIAL);
			}
			id = read(thing + ATOM_NEXT);
			depth -= 2;
		}
	}
}

/// The turfs left must be below the row width, and must follow from the
/// previous call's on this thread in the same frame when `turf` is further
/// along that scan: in the same row, fewer by the distance; in the next row,
/// counted from its start, `maxx - width` past the previous row's end.
fn check(maxx: u32, turf: u32, frame: usize, left: u32, width: u32, rows: u32) {
	let (last_frame, last_turf, last_left, last_width, last_rows) =
		LAST.with(|last| last.replace((frame, turf, left, width, rows)));
	let row_start = last_turf
		.wrapping_add(last_left)
		.wrapping_add(1)
		.wrapping_add(maxx.wrapping_sub(width));
	let want = if last_frame != frame || last_width != width || turf <= last_turf {
		None
	} else if rows == last_rows && turf - last_turf <= last_left {
		Some(last_left - (turf - last_turf))
	} else if rows == last_rows.wrapping_sub(1) & 0xFFFF
		&& turf >= row_start
		&& turf - row_start < width
	{
		Some(width - 1 - (turf - row_start))
	} else {
		None
	};
	if want.is_some() {
		FOLLOWED.fetch_add(1, Relaxed);
	}
	CHECKS.record(left < width && want.is_none_or(|want| want == left), || {
		format!("turf {turf}: {left} left of a {width} wide row, expected {want:?}")
	});
}

/// [`enter`] (`ebx`, `ebp`) on a 16-byte aligned stack (`esi` keeps the entry
/// `esp`), then the lookup with the call's own stack. Clobbers only `eax`,
/// `ecx`, `edx` and the flags, like the cdecl call it replaces.
#[unsafe(naked)]
unsafe extern "C" fn stub() {
	naked_asm!(
		"push esi",
		"mov esi, esp",
		"and esp, -16",
		"sub esp, 8",
		"push ebp",
		"push ebx",
		"call {enter}",
		"mov esp, esi",
		"pop esi",
		"jmp eax",
		enter = sym enter,
	)
}

/// The table (count, pointer array) of the obj or mob list walk the `jne` at
/// `jne` leads to.
fn list_table(jne: usize, what: &str) -> Result<(usize, usize), String> {
	let list = branch_target(jne);
	expect_mask(list, LIST, what)?;
	let call = branch_target(list + 0x0C);
	expect_mask(call, LIST_CALL, what)?;
	let by_id = rel32_target(call + 9);
	expect_mask(by_id, BY_ID, what)?;
	Ok((operand(by_id + 0x06), operand(by_id + 0x0E)))
}

/// `BYOND_SPEEDUPS_MAP_TURF_PREFETCH`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let mode = mode("BYOND_SPEEDUPS_MAP_TURF_PREFETCH")?;
	if mode == Mode::Off {
		return Ok(());
	}
	ctx.checked_byond("map turf prefetch")?;
	let turf_loop = ctx.resolve(SPEEDUPS_CATALOG, "send_maps_turf_loop")?;
	let lookup = ctx.resolve(IMAGE_CLEANUP_CATALOG, "cell_tracking_node_lookup")?;
	expect_mask(turf_loop, TURF_LOOP, "send_maps_client's turf loop")?;
	let head = branch_target(turf_loop + ROW_JNE);
	if head + ROW_HEAD.split_whitespace().count() != turf_loop {
		return Err(format!(
			"send_maps_client's turf loop: unexpected row head at {head:#x}"
		));
	}
	expect_mask(head, ROW_HEAD, "send_maps_client's turf loop row head")?;
	let call = turf_loop + LOOKUP_CALL;
	if rel32_target(call) != lookup {
		return Err(format!(
			"send_maps_client's turf loop: the call at {call:#x} is not cell_tracking_node_lookup"
		));
	}
	expect_mask(lookup, LOOKUP, "cell_tracking_node_lookup")?;
	if operand(lookup + 0x0D) != operand(turf_loop + FLAGS_OPERAND) {
		return Err("cell_tracking_node_lookup: not the turf loop's turf flags".to_owned());
	}
	let globals = Globals {
		turfs: operand(lookup + 0x06),
		flags: operand(lookup + 0x0D),
		mask: operand(lookup + 0x1A),
		buckets: operand(lookup + 0x20),
		mobs: list_table(turf_loop + MOB_JNE, "the turf loop's mob list")?,
		objs: list_table(turf_loop + OBJ_JNE, "the turf loop's obj list")?,
		maxx: operand(turf_loop + MAXX_OPERAND),
		lookup,
	};
	ctx.pin_library()?;
	GLOBALS
		.set(globals)
		.map_err(|_| "map turf prefetch installed twice".to_owned())?;
	CHECK.store(mode == Mode::Check, Relaxed);
	point_call_at(call, stub as *const () as usize)?;
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!(
		"map_turf_prefetch={} {} map_turf_prefetch_followed={}",
		u8::from(INSTALLED.load(Relaxed)),
		CHECKS.summary(),
		FOLLOWED.load(Relaxed)
	)
}
