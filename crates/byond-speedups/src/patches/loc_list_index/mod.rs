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

//! Ported from dmfast's `locidx` (Linux, 8.2.1), covering six scans where
//! dmfast covers four.
//!
//! `view()`, `range()` and their `o` forms build their result in a vector of
//! values, appending through `add_to_loc_list`
//! (`cdecl (Value v, Value **data, u32 *capacity, u32 *count)`).
//! Before most appends an inlined loop scans the whole vector for the value,
//! so building a list of N things costs N squared.
//! This keeps a hash set of the one vector the game thread is building, and
//! answers the scans of a vector of 256 or more values from it.

mod index;
mod install;
mod sites;

use crate::{byond::on_game_thread, check::MismatchLog};
use index::{Index, NONE, Seen, key};
pub use install::install;
use parking_lot::Mutex;
use rustc_hash::FxHashSet;
use sites::{SITES, Ty};
use std::{
	arch::naked_asm,
	mem, slice,
	sync::{
		OnceLock,
		atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

/// Vectors shorter than this keep BYOND's scan, which is cheaper than the
/// trip through [`scan_entry`] there.
const SMALL: u32 = 256;

static INDEX: Mutex<Index> = Mutex::new(Index {
	seen: None,
	keys: FxHashSet::with_hasher(rustc_hash::FxBuildHasher),
});
/// [`Index::tracked`], kept where the append filter on the stub page reads it.
static TRACKED: AtomicUsize = AtomicUsize::new(NONE);
/// `add_to_loc_list`'s trampoline, which the append filter jumps through.
static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
/// Set once every jump is in; until then [`scan`] answers as BYOND would.
static ENABLED: AtomicBool = AtomicBool::new(false);
static CHECK: AtomicBool = AtomicBool::new(false);
/// Per site: FOUND and MISSING.
static EXITS: OnceLock<[(usize, usize); SITES.len()]> = OnceLock::new();

static REBUILDS: AtomicU64 = AtomicU64::new(0);
static OTHER_THREAD: AtomicU64 = AtomicU64::new(0);
static TRACKED_GROWS: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static MISMATCHED: AtomicU64 = AtomicU64::new(0);
static MISMATCH_LOG: MismatchLog = MismatchLog::new("loc_list_index");
static FOUND: [AtomicU64; SITES.len()] = [const { AtomicU64::new(0) }; SITES.len()];
static MISSING: [AtomicU64; SITES.len()] = [const { AtomicU64::new(0) }; SITES.len()];

fn publish(index: &Index) {
	TRACKED.store(index.tracked(), Relaxed);
}

type Append = unsafe extern "C" fn(u32, u32, *mut usize, *mut u32, *mut u32);

/// Where the append filter sends an append through the tracked `&data`.
unsafe extern "C" fn append_tracked(
	ty: u32,
	value: u32,
	pdata: *mut usize,
	capacity: *mut u32,
	pcount: *mut u32,
) {
	// SAFETY: the trampoline stored before the detour went live, called with
	// BYOND's own arguments: live slots for the vector's data, capacity and
	// count, and after the call `data` holds `count` values.
	unsafe {
		let original: Append = mem::transmute(ORIGINAL.load(Relaxed));
		if !on_game_thread() {
			OTHER_THREAD.fetch_add(1, Relaxed);
			let mut index = INDEX.lock();
			index.seen = None;
			publish(&index);
			drop(index);
			return original(ty, value, pdata, capacity, pcount);
		}
		let before = Seen {
			pdata: pdata as usize,
			pcount: pcount as usize,
			data: *pdata,
			count: *pcount,
		};
		original(ty, value, pdata, capacity, pcount);
		let after = Seen {
			data: *pdata,
			count: *pcount,
			..before
		};
		let stored = (after.count == before.count.wrapping_add(1))
			.then(|| *(after.data as *const [u32; 2]).add(before.count as usize));
		let mut index = INDEX.lock();
		index.appended(before, after, stored, [ty, value]);
		if index.seen.is_some() && after.data != before.data {
			TRACKED_GROWS.fetch_add(1, Relaxed);
		}
		publish(&index);
	}
}

/// What `pushad` stored: `edi`, `esi`, `ebp`, `esp`, `ebx`, `edx`, `ecx`,
/// `eax`.
type Regs = [u32; 8];

/// One scan of a vector of [`SMALL`] or more values: site `site`'s registers
/// `regs`, and `stack` the `esp` its loop runs with. Returns FOUND or
/// MISSING.
///
/// # Safety
/// Only [`scan_entry`] calls this, with a site's registers as they were at
/// `L`.
unsafe extern "C" fn scan(site: usize, regs: &Regs, stack: usize) -> usize {
	let info = &SITES[site];
	let (found, missing) = EXITS.get().expect("set before any jump is written")[site];
	let ty = match info.ty {
		Ty::Reg(reg) => regs[reg.slot()],
		Ty::Imm(ty) => u32::from(ty),
	};
	let value = regs[info.value.slot()];
	let data = regs[info.data.slot()] as usize;
	let count = regs[info.count.slot()];
	// SAFETY: BYOND loaded `data` and `count` to scan exactly these values,
	// and `&data` and `&count` from these stack slots (`Site`).
	let (values, now) = unsafe {
		let now = Seen {
			pdata: *((stack + info.pdata) as *const usize),
			pcount: *((stack + info.pcount) as *const usize),
			data,
			count,
		};
		(
			slice::from_raw_parts(data as *const [u32; 2], count as usize),
			now,
		)
	};
	let wanted = key([ty, value]);
	let stock = || values.iter().any(|&pair| key(pair) == wanted);
	let pick = |hit: bool| if hit { found } else { missing };
	if !ENABLED.load(Relaxed) {
		return pick(stock());
	}
	if !on_game_thread() {
		OTHER_THREAD.fetch_add(1, Relaxed);
		return pick(stock());
	}
	let mut index = INDEX.lock();
	if index.track(now, values) {
		REBUILDS.fetch_add(1, Relaxed);
		publish(&index);
	}
	let hit = index.keys.contains(&wanted);
	drop(index);
	let counter = if hit { &FOUND } else { &MISSING };
	counter[site].fetch_add(1, Relaxed);
	if !CHECK.load(Relaxed) {
		return pick(hit);
	}
	let stock = stock();
	CHECKED.fetch_add(1, Relaxed);
	if stock != hit {
		MISMATCHED.fetch_add(1, Relaxed);
		MISMATCH_LOG.log_once(|| {
			format!(
				"{} on {count} values: set says {hit}, BYOND {stock}",
				info.name
			)
		});
	}
	pick(stock)
}

/// From a site's stub, with the site number pushed: [`scan`] on a 16-byte
/// aligned stack, then a jump to its answer with every register but `eax` as
/// it was, `xmm0`-`xmm7` included.
#[unsafe(naked)]
unsafe extern "C" fn scan_entry() {
	naked_asm!(
		"pushad",
		"mov ebp, esp",
		"and esp, -16",
		"sub esp, 144",
		"movaps [esp + 16], xmm0",
		"movaps [esp + 32], xmm1",
		"movaps [esp + 48], xmm2",
		"movaps [esp + 64], xmm3",
		"movaps [esp + 80], xmm4",
		"movaps [esp + 96], xmm5",
		"movaps [esp + 112], xmm6",
		"movaps [esp + 128], xmm7",
		"mov eax, [ebp + 32]",
		"mov [esp], eax",
		"mov [esp + 4], ebp",
		"lea eax, [ebp + 36]",
		"mov [esp + 8], eax",
		"call {scan}",
		"movaps xmm0, [esp + 16]",
		"movaps xmm1, [esp + 32]",
		"movaps xmm2, [esp + 48]",
		"movaps xmm3, [esp + 64]",
		"movaps xmm4, [esp + 80]",
		"movaps xmm5, [esp + 96]",
		"movaps xmm6, [esp + 112]",
		"movaps xmm7, [esp + 128]",
		"mov esp, ebp",
		"mov [esp + 28], eax",
		"popad",
		"lea esp, [esp + 4]",
		"jmp eax",
		scan = sym scan,
	)
}

pub fn summary() -> String {
	let sites = SITES.iter().enumerate().map(|(number, site)| {
		format!(
			"loc_list_index_{0}_found={1} loc_list_index_{0}_missing={2}",
			site.name,
			FOUND[number].load(Relaxed),
			MISSING[number].load(Relaxed)
		)
	});
	[format!(
		"loc_list_index={} loc_list_index_rebuilds={} loc_list_index_other_thread={} \
		 loc_list_index_tracked_grows={} loc_list_index_checked={} loc_list_index_mismatched={}",
		u8::from(ENABLED.load(Relaxed)),
		REBUILDS.load(Relaxed),
		OTHER_THREAD.load(Relaxed),
		TRACKED_GROWS.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHED.load(Relaxed)
	)]
	.into_iter()
	.chain(sites)
	.collect::<Vec<_>>()
	.join(" ")
}
