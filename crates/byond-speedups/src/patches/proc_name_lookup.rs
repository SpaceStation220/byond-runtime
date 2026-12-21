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

//! Ported from dmfast's `procname` (Linux, 8.2.1).
//!
//! Calling a proc by name (`call(x, "f")()`, `hascall()`, a global proc, the
//! `operator""()` a text conversion looks for) goes through
//! `lookup_proc_id_in_name_map`, which binary-searches a map's array of 12-byte
//! entries sorted by name (a string id). On a type with hundreds of procs most
//! of the steps miss the cache.
//!
//! A table of 4096 slots remembers, per (map, name), where the last search for
//! it ended: the index it was found at, or where it would go if the map has no
//! such name. A slot is a hint and nothing more. Every lookup reads the array
//! as it is now and believes the hint only if the neighbors prove it:
//!
//! - the entry at the index holds the name: that is the entry, since a map's
//!   names are unique;
//! - the entry before is below the name and the entry at the index is above it
//!   (or either end of the array): no entry has the name, since the array is
//!   sorted;
//! - anything else is searched, and the result remembered.
//!
//! So a slot written by another (map, name), a map that was rebuilt or freed
//! and reused, or a stale index all cost a search and never change an answer.
//! dmfast remembers only hits and runs the whole search again for every name a
//! map lacks (`hascall()` on a missing proc, a type with no `operator""()`).
//!
//! BYOND's function keeps its bytes (our recipes and auxtools find it by
//! them). Its callers move: three `call`s, and the `jmp` at the end of the
//! dispatcher's global-proc arm, which passes the caller's own argument slots
//! on as a tail call.

use crate::{
	byond::NO_ID,
	check::{MismatchLog, bump},
	code::{
		CALL, InstallCtx, JMP, Mode, live, mode, pinned_branch_sites, point_call_at, rel32_target,
	},
	patches::procshare,
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use std::{
	mem, slice,
	sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering::Relaxed},
};

/// The `call`s and `jmp`s to the lookup, as read on 516.1687.
const CALLS: usize = 3;
const JUMPS: usize = 1;

const SLOT_BITS: u32 = 12;

/// A proc name in a map: the name's string id, the proc ids that override it
/// (one per level of `..()`), and a flag that hides the name from callers that
/// ask to skip flagged entries.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Entry {
	pub(crate) name: u32,
	pub(crate) overrides: *const u32,
	pub(crate) override_count: u16,
	pub(crate) flag: u8,
}

const _: () = assert!(size_of::<Entry>() == 12);

/// The start of a map: its entries, sorted by name, and how many there are.
#[repr(C)]
struct Map {
	entries: *const Entry,
	count: u16,
}

/// What a slot's index proves about a name, read from the array as it is now.
#[derive(Debug, PartialEq, Eq)]
enum Spot {
	Found(usize),
	Absent,
	Unknown,
}

/// Where the last search for a (map, name) ended, hashed by both. Entry 0 is a
/// valid hint too: it only gets believed if the neighbors say so.
static SLOTS: [AtomicU16; 1 << SLOT_BITS] = [const { AtomicU16::new(0) }; 1 << SLOT_BITS];

static STOCK: AtomicUsize = AtomicUsize::new(0);
static CHECK: AtomicBool = AtomicBool::new(false);
static INSTALLED: AtomicBool = AtomicBool::new(false);
static MOVED: AtomicUsize = AtomicUsize::new(0);
static MISMATCH_LOG: MismatchLog = MismatchLog::new("proc_name_lookup");

static FOUND: AtomicU64 = AtomicU64::new(0);
static ABSENT: AtomicU64 = AtomicU64::new(0);
static SEARCHED: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static MISMATCHED: AtomicU64 = AtomicU64::new(0);

type StockLookup = unsafe extern "C" fn(usize, u32, u32, u32) -> u32;

fn slot(map: usize, name: u32) -> &'static AtomicU16 {
	let hash = (map as u32 ^ name.wrapping_mul(0x9E37_79B9)).wrapping_mul(0x85EB_CA6B);
	&SLOTS[(hash >> (32 - SLOT_BITS)) as usize]
}

/// What `index` says about `name` in the sorted `entries`.
fn judge(entries: &[Entry], name: u32, index: usize) -> Spot {
	if index > entries.len() {
		return Spot::Unknown;
	}
	if entries.get(index).is_some_and(|entry| entry.name == name) {
		return Spot::Found(index);
	}
	let above_previous = index == 0 || entries[index - 1].name < name;
	let below_next = entries.get(index).is_none_or(|entry| name < entry.name);
	if above_previous && below_next {
		Spot::Absent
	} else {
		Spot::Unknown
	}
}

/// What BYOND returns for `entry`: the override `depth` levels deep, unless the
/// entry is flagged and the caller's `flag` is set, or nothing overrides that
/// deep. Both arguments are read as one byte, as BYOND reads them.
///
/// # Safety
/// `entry` belongs to a live map.
pub(crate) unsafe fn answer(entry: &Entry, depth: u32, flag: u32) -> u32 {
	let (depth, flag) = (usize::from(depth as u8), flag as u8);
	if (entry.flag != 0 && flag != 0) || depth >= usize::from(entry.override_count) {
		return NO_ID;
	}
	// SAFETY: `depth` is below the entry's override count.
	unsafe { *entry.overrides.add(depth) }
}

/// BYOND's lookup, answered from a slot when the array proves it.
///
/// # Safety
/// `map` is a live map.
unsafe fn find(map: usize, name: u32, depth: u32, flag: u32) -> u32 {
	// SAFETY: a live map (caller): its entry array holds `count` entries.
	unsafe {
		let map = map as *const Map;
		let count = usize::from((*map).count);
		// an empty map can have no entry array at all
		if count == 0 {
			return NO_ID;
		}
		let entries = slice::from_raw_parts((*map).entries, count);
		let slot = slot(map as usize, name);
		let found = match judge(entries, name, usize::from(slot.load(Relaxed))) {
			Spot::Found(index) => {
				bump(&FOUND);
				Some(index)
			}
			Spot::Absent => {
				bump(&ABSENT);
				None
			}
			Spot::Unknown => {
				bump(&SEARCHED);
				let searched = entries.binary_search_by_key(&name, |entry| entry.name);
				let (Ok(end) | Err(end)) = searched;
				slot.store(end as u16, Relaxed);
				searched.ok()
			}
		};
		found.map_or(NO_ID, |index| answer(&entries[index], depth, flag))
	}
}

/// Stands in for BYOND's lookup at each of its callers: `cdecl (map, name,
/// depth, flag) -> proc id or 0xFFFF`.
///
/// # Safety
/// `map` is a live map (BYOND passes it).
unsafe extern "C" fn lookup(map: usize, name: u32, depth: u32, flag: u32) -> u32 {
	// SAFETY: a live map (caller).
	let ours = unsafe { find(map, name, depth, flag) };
	if !CHECK.load(Relaxed) {
		return ours;
	}
	// SAFETY: BYOND's own function, which still has its stock bytes.
	let stock = unsafe {
		mem::transmute::<usize, StockLookup>(STOCK.load(Relaxed))(map, name, depth, flag)
	};
	bump(&CHECKED);
	if ours != stock {
		bump(&MISMATCHED);
		MISMATCH_LOG.log_once(|| {
			format!("name {name:#x} depth {depth} flag {flag}: ours {ours:#x}, BYOND {stock:#x}")
		});
	}
	stock
}

/// `BYOND_SPEEDUPS_PROC_NAME_LOOKUP`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	const PATCH: &str = "proc name lookup";
	let mode = mode("BYOND_SPEEDUPS_PROC_NAME_LOOKUP")?;
	if mode == Mode::Off {
		return Ok(());
	}
	let (module, _) = ctx.checked_byond(PATCH)?;
	let stock = ctx.resolve(SPEEDUPS_CATALOG, "lookup_proc_id_in_name_map")?;

	let mut sites = Vec::new();
	for (opcode, pinned, kind) in [(CALL, CALLS, "call"), (JMP, JUMPS, "jmp")] {
		let what = format!("{PATCH} `{kind}`");
		for site in pinned_branch_sites(module, opcode, stock, pinned, &what)? {
			// procshare answers lookups in a type's table itself
			if procshare::lookup_site() == Some(site) {
				continue;
			}
			if live(site, 1)[0] != opcode || rel32_target(site) != stock {
				return Err(format!(
					"{what} at {site:#x} is not BYOND's stock code (already patched by something \
					 else?)"
				));
			}
			sites.push(site);
		}
	}
	ctx.pin_library()?;

	STOCK.store(stock, Relaxed);
	CHECK.store(mode == Mode::Check, Relaxed);
	// Each write is correct on its own, so a failure halfway leaves working
	// code.
	for site in sites {
		point_call_at(site, lookup as *const () as usize)?;
		MOVED.fetch_add(1, Relaxed);
	}
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!(
		"proc_name_lookup={} proc_name_lookup_sites={} proc_name_lookup_found={} \
		 proc_name_lookup_absent={} proc_name_lookup_searched={} proc_name_lookup_checked={} \
		 proc_name_lookup_mismatched={}",
		u8::from(INSTALLED.load(Relaxed)),
		MOVED.load(Relaxed),
		FOUND.load(Relaxed),
		ABSENT.load(Relaxed),
		SEARCHED.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHED.load(Relaxed)
	)
}

#[cfg(test)]
mod tests {
	use super::{Entry, Map, NO_ID, SLOTS, Spot, find, judge};
	use std::sync::atomic::Ordering::Relaxed;

	/// Each entry: name, override count, flagged. A name's overrides are
	/// `name * 100 + level`.
	const ENTRIES: [(u32, u16, bool); 5] = [
		(10, 2, false),
		(20, 3, false),
		(30, 2, true),
		(40, 0, false),
		(50, 1, false),
	];

	/// The vectors are only here to keep what the map points at alive.
	struct Fake {
		_overrides: Vec<Vec<u32>>,
		_entries: Vec<Entry>,
		map: Map,
	}

	fn fake() -> Fake {
		let overrides: Vec<Vec<u32>> = ENTRIES
			.iter()
			.map(|&(name, count, _)| {
				(0..u32::from(count))
					.map(|level| name * 100 + level)
					.collect()
			})
			.collect();
		let entries: Vec<Entry> = ENTRIES
			.iter()
			.zip(&overrides)
			.map(|(&(name, override_count, flagged), list)| Entry {
				name,
				overrides: list.as_ptr(),
				override_count,
				flag: u8::from(flagged),
			})
			.collect();
		let map = Map {
			entries: entries.as_ptr(),
			count: entries.len() as u16,
		};
		Fake {
			_overrides: overrides,
			_entries: entries,
			map,
		}
	}

	/// What BYOND answers, by a linear scan instead of its binary search and
	/// slots.
	fn stock(name: u32, depth: u32, flag: u32) -> u32 {
		let Some(&(_, count, flagged)) = ENTRIES.iter().find(|entry| entry.0 == name) else {
			return NO_ID;
		};
		let (level, flag) = (depth as u8, flag as u8);
		if (flagged && flag != 0) || u16::from(level) >= count {
			return NO_ID;
		}
		name * 100 + u32::from(level)
	}

	fn entry(name: u32) -> Entry {
		Entry {
			name,
			overrides: std::ptr::null(),
			override_count: 0,
			flag: 0,
		}
	}

	#[test]
	fn a_slot_only_counts_when_the_neighbors_agree() {
		let entries: Vec<Entry> = [10, 20, 30].map(entry).into();
		assert_eq!(judge(&entries, 20, 1), Spot::Found(1));
		// below the first, between two, above the last
		assert_eq!(judge(&entries, 5, 0), Spot::Absent);
		assert_eq!(judge(&entries, 25, 2), Spot::Absent);
		assert_eq!(judge(&entries, 35, 3), Spot::Absent);
		// a hint left by another name, or from before the array changed
		assert_eq!(judge(&entries, 25, 1), Spot::Unknown);
		assert_eq!(judge(&entries, 25, 3), Spot::Unknown);
		assert_eq!(judge(&entries, 5, 1), Spot::Unknown);
		assert_eq!(judge(&entries, 35, 2), Spot::Unknown);
		assert_eq!(judge(&entries, 20, 4), Spot::Unknown);
		assert_eq!(judge(&entries, 20, 0xFFFF), Spot::Unknown);
		assert_eq!(judge(&[], 20, 0), Spot::Absent);
	}

	#[test]
	fn whatever_the_slots_hold_the_answers_are_stocks() {
		let fake = fake();
		let map = &fake.map as *const Map as usize;
		let names = [0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, u32::MAX];
		for hint in [0, 1, 2, 4, 5, 6, 0xFFFF] {
			for slot in &SLOTS {
				slot.store(hint, Relaxed);
			}
			// twice, so the second pass runs from what the first one stored
			for _ in 0..2 {
				for name in names {
					for depth in [0, 1, 2, 255, 256] {
						for flag in [0, 1, 256] {
							// SAFETY: the fake map and its entries outlive the
							// call.
							let got = unsafe { find(map, name, depth, flag) };
							assert_eq!(
								got,
								stock(name, depth, flag),
								"name {name} depth {depth} flag {flag} hint {hint}"
							);
						}
					}
				}
			}
		}
	}
}
