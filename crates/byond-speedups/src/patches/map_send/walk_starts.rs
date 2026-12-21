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

//! Ported from dmfast's `treeskip` (Linux, 8.2.1).
//!
//! `send_client_atom_deltas` walks a client's whole list (in id order) ten
//! times: once for the nodes not seen this tick (they are removed), once for
//! flag 2, and once for each of the flags 1, 4, 8, 40h, 80h, 100h, 400h and
//! 800h. Most walks find nothing. [`scan`], at the first walk, notes in one
//! pass the first unseen node and the first seen node carrying each flag; each
//! later walk starts there, or on an empty list when there is none. A walk on
//! an empty list does what one that finds nothing does: it writes the same
//! count of 0 and nothing else.
//!
//! Nothing between the scan and a walk sets a flag except the flag-2 walk,
//! which sets 4 on the nodes it finds, so the scan counts a node with 2 as
//! having 4. The rest only clears flags and removes unseen nodes, which leaves
//! the others in place, and every unseen node is removed before the flag walks
//! (or the send stops for the tick at 250 of them).
//!
//! The list loads are replaced by calls of three small stubs. They only make
//! relative calls into this library, so they can stay plain Rust functions.
//! This runs on the map worker threads too, so the per-send state is
//! thread-local.

use super::{CONTAINER_FIRST, Checks, NODE_FLAGS, NODE_NEXT, SEEN};
use crate::{
	byond::read,
	code::{CALL, InstallCtx, Mode, expect_stock, live, mode, write_rel32_branch},
};
use byond_catalog::linux::TRACY_CATALOG;
use gnu2_tls::gnu2_tls;
use std::{
	arch::naked_asm,
	cell::Cell,
	sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
};

/// The flag whose walk sets [`PLACED_SETS`] on the nodes it finds.
const PLACED: u16 = 0x02;
const PLACED_SETS: u16 = 0x04;

/// Offsets from `send_client_atom_deltas`, read on 1687.
///
/// The unseen walk: `mov eax,[esi+4] ; add esp,10h ; lea esi,[ebx+4] ; test
/// eax,eax`; the last two are replaced.
const UNSEEN_SITE: usize = 0x4A;
const UNSEEN_STOCK: (usize, &[u8]) = (6, &[
	0x8B, 0x46, 0x04, 0x83, 0xC4, 0x10, 0x8D, 0x73, 0x04, 0x85, 0xC0,
]);
/// The flag-2 walk: `mov eax,[esp+20h] ; mov edx,0FAh ; add esp,10h ; mov
/// eax,[eax+4] ; mov word [esp+20h],dx`; the last is replaced.
const PLACED_SITE: usize = 0x165;
#[rustfmt::skip]
const PLACED_STOCK: (usize, &[u8]) = (15, &[
	0x8B, 0x44, 0x24, 0x20, 0xBA, 0xFA, 0x00, 0x00, 0x00, 0x83, 0xC4, 0x10, 0x8B, 0x40, 0x04,
	0x66, 0x89, 0x54, 0x24, 0x20,
]);
const PLACED_LOOP: usize = 0x191;
/// What the flag-2 walk does to the nodes it finds: flags & ~22h | 4.
const PLACED_STORE: usize = 0x270;
const PLACED_STORE_STOCK: [u8; 10] = [0x83, 0xE0, 0xDD, 0x83, 0xC8, 0x04, 0x66, 0x89, 0x47, 0x4C];
/// The flag-4 walk: `mov eax,[esp+20h] ; add esp,10h ; mov eax,[eax+4] ; test
/// eax,eax`; the last two are replaced.
const FIRST_FLAG_STOCK: (usize, &[u8]) = (7, &[
	0x8B, 0x44, 0x24, 0x20, 0x83, 0xC4, 0x10, 0x8B, 0x40, 0x04, 0x85, 0xC0,
]);
/// The other flag walks: `mov eax,[esp+10h] ; mov eax,[eax+4] ; test eax,eax`;
/// the last two are replaced.
const FLAG_STOCK: (usize, &[u8]) = (4, &[0x8B, 0x44, 0x24, 0x10, 0x8B, 0x40, 0x04, 0x85, 0xC0]);
/// Each flag walk's list load and the loop that tests its flag.
const FLAG_WALKS: [(usize, usize); 8] = [
	(0xC90, 0xCB5),
	(0xD8F, 0xDB1),
	(0xE2B, 0xE55),
	(0xEB7, 0xEE5),
	(0xF47, 0xF75),
	(0xFD7, 0x1005),
	(0x1067, 0x1095),
	(0x1153, 0x117D),
];

type Stub = unsafe extern "C" fn();

/// The flags the walks test, each with its stub.
const STUBS: [(u16, Stub); 8] = [
	(0x001, flag_stub::<0x001>),
	(0x004, flag_stub::<0x004>),
	(0x008, flag_stub::<0x008>),
	(0x040, flag_stub::<0x040>),
	(0x080, flag_stub::<0x080>),
	(0x100, flag_stub::<0x100>),
	(0x400, flag_stub::<0x400>),
	(0x800, flag_stub::<0x800>),
];

static INSTALLED: AtomicBool = AtomicBool::new(false);
static CHECK: AtomicBool = AtomicBool::new(false);
static CHECKS: Checks = Checks::new("map_walk_starts");
/// Check mode: flag walks that started past the list's first node, or were
/// skipped.
static LATE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct WalkStarts {
	found: u16,
	firsts: [usize; 16],
}

impl WalkStarts {
	const EMPTY: Self = Self {
		found: 0,
		firsts: [0; 16],
	};
}

/// The flags some seen node of the list this thread is sending carries,
/// and the first seen node with each flag by bit, from [`scan`].
#[gnu2_tls]
static STARTS: Cell<WalkStarts> = const { Cell::new(WalkStarts::EMPTY) };

/// The unseen walk's start, from the list's first node: notes the seen nodes'
/// flags, and returns the first unseen node (none: 0).
///
/// # Safety
/// `first` heads a live list only this thread uses.
unsafe extern "C" fn scan(first: usize) -> usize {
	let mut state = WalkStarts::EMPTY;
	let mut unseen = 0;
	let mut node = first;
	while node != 0 {
		// SAFETY: a live node (caller).
		let mut flags = unsafe { read::<u16>(node + NODE_FLAGS) };
		if flags & SEEN == 0 {
			if unseen == 0 {
				unseen = node;
			}
		} else {
			if flags & PLACED != 0 {
				flags |= PLACED_SETS;
			}
			let mut new = flags & !state.found;
			state.found |= new;
			while new != 0 {
				state.firsts[new.trailing_zeros() as usize] = node;
				new &= new - 1;
			}
		}
		// SAFETY: as above.
		node = unsafe { read(node + NODE_NEXT) };
	}
	STARTS.set(state);
	unseen
}

/// `flag`'s walk's start, from the list's first node: the first node that may
/// carry the flag (none: 0).
///
/// # Safety
/// `first` heads the live list [`scan`] last ran on, only this thread uses.
unsafe extern "C" fn walk(first: usize, flag: u32) -> usize {
	let flag = flag as u16;
	let state = STARTS.get();
	let start = if state.found & flag != 0 {
		state.firsts[flag.trailing_zeros() as usize]
	} else {
		0
	};
	if !CHECK.load(Relaxed) {
		return start;
	}
	// SAFETY: as the caller promises.
	unsafe { checked(first, start, flag) }
}

/// `start` if no node before it (all of them when it is 0) carries `flag`,
/// else `first`, counted as a mismatch.
///
/// # Safety
/// `first` heads a live list only this thread uses.
unsafe fn checked(first: usize, start: usize, flag: u16) -> usize {
	if start != first {
		LATE.fetch_add(1, Relaxed);
	}
	let mut node = first;
	while node != start {
		if node == 0 {
			CHECKS.record(false, || {
				format!("flag {flag:#x}: start {start:#x} is not on the list")
			});
			return first;
		}
		// SAFETY: a live node (caller).
		let flags = unsafe { read::<u16>(node + NODE_FLAGS) };
		if flags & flag != 0 {
			CHECKS.record(false, || {
				format!("flag {flag:#x} on a node (flags {flags:#x}) before the start")
			});
			return first;
		}
		// SAFETY: as above.
		node = unsafe { read(node + NODE_NEXT) };
	}
	CHECKS.record(true, String::new);
	start
}

/// The unseen walk's `lea esi,[ebx+4] ; test eax,eax` with `eax` = [`scan`]
/// of the list in `eax`. Keeps `ebx`, `ecx` and `edx`, and calls [`scan`] on
/// a 16-byte aligned stack.
#[unsafe(naked)]
unsafe extern "C" fn unseen_stub() {
	naked_asm!(
		"lea esi, [ebx + 4]",
		"push ebx",
		"push ecx",
		"push edx",
		"mov ebx, esp",
		"and esp, -16",
		"sub esp, 12",
		"push eax",
		"call {scan}",
		"mov esp, ebx",
		"pop edx",
		"pop ecx",
		"pop ebx",
		"test eax, eax",
		"ret",
		scan = sym scan,
	)
}

/// The flag-2 walk's `mov word [esp+20h],dx` (+4 for the return address) with
/// `eax` = [`walk`] of the list in `eax` for flag 2; as [`unseen_stub`].
#[unsafe(naked)]
unsafe extern "C" fn placed_stub() {
	naked_asm!(
		"mov word ptr [esp + 0x24], dx",
		"push ebx",
		"push ecx",
		"push edx",
		"mov ebx, esp",
		"and esp, -16",
		"sub esp, 8",
		"push {flag}",
		"push eax",
		"call {walk}",
		"mov esp, ebx",
		"pop edx",
		"pop ecx",
		"pop ebx",
		"ret",
		flag = const PLACED,
		walk = sym walk,
	)
}

/// A flag walk's list load (`eax` = the container): `eax` = [`walk`] of the
/// list for `FLAG`, and `test eax,eax`; as [`unseen_stub`].
#[unsafe(naked)]
unsafe extern "C" fn flag_stub<const FLAG: u32>() {
	naked_asm!(
		"push ebx",
		"push ecx",
		"push edx",
		"mov ebx, esp",
		"and esp, -16",
		"sub esp, 8",
		"push {flag}",
		"push dword ptr [eax + {first}]",
		"call {walk}",
		"mov esp, ebx",
		"pop edx",
		"pop ecx",
		"pop ebx",
		"test eax, eax",
		"ret",
		flag = const FLAG,
		first = const CONTAINER_FIRST,
		walk = sym walk,
	)
}

/// The flag a walk's loop at `at` tests: `test byte [eax+4Ch or 4Dh],imm8 ;
/// je`.
fn flag_at(at: usize) -> Result<u16, String> {
	let [opcode, modrm, displacement, imm, je] = live(at, 5) else {
		unreachable!("five bytes")
	};
	if *opcode != 0xF6 || *modrm != 0x40 || !matches!(displacement, 0x4C | 0x4D) || *je != 0x74 {
		return Err(format!(
			"send_client_atom_deltas: unexpected flag walk loop at {at:#x}"
		));
	}
	Ok(u16::from(*imm) << (8 * (displacement - 0x4C)))
}

fn expect_site(deltas: usize, site: usize, (back, stock): (usize, &[u8])) -> Result<(), String> {
	expect_stock(
		deltas + site - back,
		stock,
		"a send_client_atom_deltas walk",
	)
}

fn call_at(site: usize, stub: Stub) -> Result<(), String> {
	write_rel32_branch(site, CALL, stub as *const () as usize, 5)
}

/// `BYOND_SPEEDUPS_MAP_WALK_STARTS`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let mode = mode("BYOND_SPEEDUPS_MAP_WALK_STARTS")?;
	if mode == Mode::Off {
		return Ok(());
	}
	ctx.checked_byond("map walk starts")?;
	let deltas = ctx.resolve(TRACY_CATALOG, "send_client_atom_deltas")?;
	expect_site(deltas, UNSEEN_SITE, UNSEEN_STOCK)?;
	expect_site(deltas, PLACED_SITE, PLACED_STOCK)?;
	if flag_at(deltas + PLACED_LOOP)? != PLACED {
		return Err("send_client_atom_deltas: the flag-2 walk does not test flag 2".to_owned());
	}
	expect_stock(
		deltas + PLACED_STORE,
		&PLACED_STORE_STOCK,
		"send_client_atom_deltas' flag-2 store",
	)?;
	let mut walks = Vec::with_capacity(FLAG_WALKS.len());
	for (index, (site, loop_at)) in FLAG_WALKS.into_iter().enumerate() {
		let stock = if index == 0 {
			FIRST_FLAG_STOCK
		} else {
			FLAG_STOCK
		};
		expect_site(deltas, site, stock)?;
		let flag = flag_at(deltas + loop_at)?;
		let stub = STUBS
			.iter()
			.find(|(stub_flag, _)| *stub_flag == flag)
			.ok_or_else(|| format!("send_client_atom_deltas: a walk tests flag {flag:#x}"))?
			.1;
		walks.push((deltas + site, flag, stub));
	}
	let mut flags: Vec<u16> = walks.iter().map(|walk| walk.1).collect();
	flags.sort_unstable();
	if !flags.iter().eq(STUBS.iter().map(|stub| &stub.0)) {
		return Err(format!(
			"send_client_atom_deltas: unexpected walk flags {flags:x?}"
		));
	}
	ctx.pin_library()?;

	CHECK.store(mode == Mode::Check, Relaxed);
	// the scan first, so no walk ever runs on flags no scan noted
	call_at(deltas + UNSEEN_SITE, unseen_stub)?;
	call_at(deltas + PLACED_SITE, placed_stub)?;
	for (site, _, stub) in walks {
		call_at(site, stub)?;
	}
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!(
		"map_walk_starts={} {} map_walk_starts_late={}",
		u8::from(INSTALLED.load(Relaxed)),
		CHECKS.summary(),
		LATE.load(Relaxed)
	)
}
