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

//! Runtime lookup cache, check-mode shadow tables, and lookup/merge hooks for
//! `procshare`.

use super::{
	CHECK, CHECKED, LOAD, MERGE, MERGES, MISMATCH_LOG, MISMATCHED, REMEMBERED, STOCK_LOOKUP,
	WALKED,
	tables::{Table, Types, byond_entries, find, split_own, stand_in, walk},
};
use crate::{
	GameThreadCell,
	byond::{NO_ID, on_game_thread},
	check::bump,
	patches::proc_name_lookup::{Entry, answer},
};
use parking_lot::{Mutex, MutexGuard};
use rustc_hash::FxHashMap;
use std::{arch::naked_asm, mem, ptr, sync::atomic::Ordering::Relaxed};

const SLOT_BITS: u32 = 14;

type StockLookup = unsafe extern "C" fn(usize, u32, u32, u32) -> u32;

/// A remembered walk: from the table at `table`, `name` was `entry` (null for
/// none) during load `load`.
#[derive(Clone, Copy)]
struct Slot {
	table: usize,
	name: u32,
	load: u32,
	entry: *const Entry,
}

static SLOTS: GameThreadCell<[Slot; 1 << SLOT_BITS]> = GameThreadCell::new(
	[Slot {
		table: 0,
		name: 0,
		load: 0,
		entry: ptr::null(),
	}; 1 << SLOT_BITS],
);

/// The walk's answer for `name` from the table at `map`, remembered.
///
/// # Safety
/// The game thread, with built tables.
unsafe fn remembered(types: Types, map: usize, name: u32) -> Option<&'static Entry> {
	let load = LOAD.load(Relaxed);
	let hash = (map as u32 ^ name.wrapping_mul(0x9E37_79B9)).wrapping_mul(0x85EB_CA6B);
	// SAFETY: the game thread is the slots' only user (caller).
	let slot = unsafe { &mut SLOTS.get_mut()[(hash >> (32 - SLOT_BITS)) as usize] };
	if (slot.table, slot.name, slot.load) == (map, name, load) {
		bump(&REMEMBERED);
		// SAFETY: remembered during this load, whose tables are still live.
		return unsafe { slot.entry.as_ref() };
	}
	bump(&WALKED);
	// SAFETY: built tables (caller).
	let entry = unsafe {
		walk(
			types,
			types.type_of(map as *const Table),
			name,
			byond_entries,
		)
	};
	*slot = Slot {
		table: map,
		name,
		load,
		entry: entry.map_or(ptr::null(), ptr::from_ref),
	};
	entry
}

/// Check mode's shrunk tables, by type id, for the load they were built in.
/// A type with none is answered from BYOND's table: a root, whose table is all
/// its own names, or one not built yet.
pub(super) struct Shadows {
	load: u32,
	pub tables: FxHashMap<usize, Vec<Entry>>,
}

// SAFETY: the entries point at BYOND's proc id arrays, plain memory any thread
// can read, and the shadows are only reached through their lock.
unsafe impl Send for Shadows {}

static SHADOWS: Mutex<Option<Shadows>> = Mutex::new(None);

/// The shadows, emptied first if a teardown has started since they were built:
/// they share BYOND's proc id arrays, which it is freeing.
pub(super) fn shadows() -> MutexGuard<'static, Option<Shadows>> {
	let load = LOAD.load(Relaxed);
	let mut guard = SHADOWS.lock();
	if guard.as_ref().is_none_or(|shadows| shadows.load != load) {
		*guard = Some(Shadows {
			load,
			tables: FxHashMap::default(),
		});
	}
	guard
}

/// The answer from the walk over the shadows.
///
/// # Safety
/// The table at `map` is built, and so are its parents'.
unsafe fn shadow_answer(types: Types, map: usize, name: u32, depth: u32, flag: u32) -> u32 {
	let guard = shadows();
	let tables = &guard.as_ref().expect("filled by shadows()").tables;
	// SAFETY: built tables (caller); the shadows' arrays are BYOND's, live
	// until the next teardown, which empties them first.
	unsafe {
		walk(
			types,
			types.type_of(map as *const Table),
			name,
			|ty, table| {
				tables
					.get(&ty)
					.map_or_else(|| table.entries(), Vec::as_slice)
			},
		)
		.map_or(NO_ID, |entry| answer(entry, depth, flag))
	}
}

/// Stands in for BYOND's lookup where it reads a type's table: `cdecl (map,
/// name, depth, flag) -> proc id or 0xFFFF`. What an entry answers is BYOND's
/// own logic.
///
/// # Safety
/// `map` is a type's live table (BYOND passes it).
pub(super) unsafe extern "C" fn lookup(map: usize, name: u32, depth: u32, flag: u32) -> u32 {
	// SAFETY: a type's live table (caller); a built one's parents are built.
	unsafe {
		let types = Types::now();
		let table = &*(map as *const Table);
		if CHECK.load(Relaxed) {
			let stock = mem::transmute::<usize, StockLookup>(STOCK_LOOKUP.load(Relaxed))(
				map, name, depth, flag,
			);
			if table.built != 0 && on_game_thread() {
				compare(
					stock,
					shadow_answer(types, map, name, depth, flag),
					name,
					depth,
					flag,
				);
			}
			return stock;
		}
		let entry = if table.built == 0 {
			// still being built, and stock reads only it too
			find(table.entries(), name)
		} else if on_game_thread() {
			remembered(types, map, name)
		} else {
			walk(types, types.type_of(table), name, byond_entries)
		};
		entry.map_or(NO_ID, |entry| answer(entry, depth, flag))
	}
}

fn compare(stock: u32, ours: u32, name: u32, depth: u32, flag: u32) {
	bump(&CHECKED);
	if ours == stock {
		return;
	}
	bump(&MISMATCHED);
	MISMATCH_LOG.log_once(|| {
		format!("name {name:#x} depth {depth} flag {flag}: ours {ours:#x}, BYOND {stock:#x}")
	});
}

/// Replaces the builder's merge of the parent's table `src` into `dst`, which
/// holds the type's own names so far.
///
/// # Safety
/// BYOND passes the table being built and its parent's, which is built, as are
/// its parents'.
unsafe extern "C" fn merge(dst: *mut Table, src: *const Table) {
	bump(&MERGES);
	let merge = MERGE.load(Relaxed);
	// SAFETY: as the caller's; BYOND's merge with its own kind of arguments.
	unsafe {
		let types = Types::now();
		if CHECK.load(Relaxed) {
			// the builder's own skip, which install wrote out
			if (*src).count != 0 {
				call_merge(merge, dst, src);
			}
			let ty = types.type_of(dst);
			let mut guard = shadows();
			let tables = &mut guard.as_mut().expect("filled by shadows()").tables;
			let (own, _) = split_own(types, ty, (*dst).entries(), |ty, table| {
				tables
					.get(&ty)
					.map_or_else(|| table.entries(), Vec::as_slice)
			});
			tables.insert(ty, own);
			return;
		}
		let mut answers = stand_in(types, types.type_of(src), (*dst).entries());
		// merging nothing does nothing, which is what the builder's skip is for
		if answers.is_empty() {
			return;
		}
		let stand_in = Table {
			entries: answers.as_mut_ptr(),
			count: answers.len() as u16,
			built: 1,
		};
		call_merge(merge, dst, &stand_in);
	}
}

/// Calls BYOND's merge (`eax` the table built, `edx` the one merged in) on a
/// 16-byte aligned stack.
///
/// # Safety
/// `merge` is BYOND's merge, with its arguments.
#[unsafe(naked)]
unsafe extern "C" fn call_merge(merge: usize, dst: *mut Table, src: *const Table) {
	naked_asm!(
		"push esi",
		"mov esi, esp",
		"mov ecx, [esi + 8]",
		"mov eax, [esi + 12]",
		"mov edx, [esi + 16]",
		"and esp, -16",
		"call ecx",
		"mov esp, esi",
		"pop esi",
		"ret",
	)
}

/// The builder's merge call lands here (`eax` the table built, `edx` the
/// parent's): [`merge`] on a 16-byte aligned stack. Clobbers what the stock
/// merge may: `eax`, `ecx`, `edx` and the flags.
///
/// # Safety
/// Only called from the builder's merge call.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn merge_stub() {
	naked_asm!(
		"push esi",
		"mov esi, esp",
		"and esp, -16",
		"sub esp, 8",
		"push edx",
		"push eax",
		"call {merge}",
		"mov esp, esi",
		"pop esi",
		"ret",
		merge = sym merge,
	)
}
