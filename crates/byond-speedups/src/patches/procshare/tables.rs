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

//! Type proc-name table representation, ancestor walking, shrinking, and
//! stand-in parent table generation.

use super::GLOBALS;
use crate::{byond::read, patches::proc_name_lookup::Entry};
use std::{ptr, slice};

/// A type's record: its parent's type id at +4, or 0xFFFF for none.
const TYPE_SIZE: usize = 0x94;
const TYPE_PARENT: usize = 4;

pub(super) type FreeShared = unsafe extern "C" fn(*const u32);

/// A type's proc name table: 8 bytes per type id in `type_proc_name_maps`.
#[repr(C)]
pub(super) struct Table {
	pub entries: *mut Entry,
	pub count: u16,
	pub built: u8,
}

const _: () = assert!(size_of::<Table>() == 8);

impl Table {
	/// # Safety
	/// A live table.
	pub(super) unsafe fn entries(&self) -> &[Entry] {
		// an empty table can have no array at all
		if self.count == 0 {
			return &[];
		}
		// SAFETY: `count` entries at `entries` (caller).
		unsafe { slice::from_raw_parts(self.entries, usize::from(self.count)) }
	}
}

pub(super) fn find(entries: &[Entry], name: u32) -> Option<&Entry> {
	entries
		.binary_search_by_key(&name, |entry| entry.name)
		.ok()
		.map(|index| &entries[index])
}

/// Two entries for one name answer the same.
pub(super) fn same(a: &Entry, b: &Entry) -> bool {
	(a.overrides, a.override_count, a.flag) == (b.overrides, b.override_count, b.flag)
}

/// BYOND's types as the walk sees them: each one's table and parent.
#[derive(Clone, Copy)]
pub(super) struct Types {
	pub tables: *mut Table,
	pub records: *const u8,
	pub count: usize,
}

impl Types {
	/// # Safety
	/// The globals' addresses are BYOND's.
	pub(super) unsafe fn now() -> Self {
		let globals = GLOBALS.get().expect("procshare installed");
		// SAFETY: BYOND's globals (caller).
		unsafe {
			Self {
				tables: read::<usize>(globals.tables) as *mut Table,
				records: read::<usize>(globals.types) as *const u8,
				count: read::<usize>(globals.count),
			}
		}
	}

	/// # Safety
	/// Live tables.
	unsafe fn table(self, ty: usize) -> Option<&'static Table> {
		// SAFETY: within the count (caller: live).
		(ty < self.count).then(|| unsafe { &*self.tables.add(ty) })
	}

	/// # Safety
	/// `ty` is a type.
	pub(super) unsafe fn parent(self, ty: usize) -> usize {
		// SAFETY: a type's record (caller).
		unsafe { read::<u32>(self.records as usize + ty * TYPE_SIZE + TYPE_PARENT) as usize }
	}

	/// The type whose table is at `table`.
	pub(super) fn type_of(self, table: *const Table) -> usize {
		(table as usize - self.tables as usize) / size_of::<Table>()
	}
}

/// The entry for `name` in type `ty`'s entries or, failing that, the nearest
/// ancestor's that has one. `entries_of` says what a type holds.
///
/// # Safety
/// Live tables, and entries `entries_of` keeps alive.
pub(super) unsafe fn walk<'a>(
	types: Types,
	mut ty: usize,
	name: u32,
	entries_of: impl Fn(usize, &'static Table) -> &'a [Entry],
) -> Option<&'a Entry> {
	// SAFETY: live tables (caller).
	while let Some(table) = unsafe { types.table(ty) } {
		if let Some(entry) = find(entries_of(ty, table), name) {
			return Some(entry);
		}
		// SAFETY: `ty` is a type.
		ty = unsafe { types.parent(ty) };
	}
	None
}

pub(super) fn byond_entries(_: usize, table: &'static Table) -> &'static [Entry] {
	// SAFETY: a live table, which every caller of `walk` promises.
	unsafe { table.entries() }
}

/// Splits `entries` (a table of type `ty`, sorted) into those a walk from its
/// parent would not answer the same, and those it would.
///
/// # Safety
/// As [`walk`].
pub(super) unsafe fn split_own<'a>(
	types: Types,
	ty: usize,
	entries: &[Entry],
	entries_of: impl Fn(usize, &'static Table) -> &'a [Entry] + Copy,
) -> (Vec<Entry>, Vec<Entry>) {
	// SAFETY: as the caller's.
	let parent = unsafe { types.parent(ty) };
	entries.iter().partition(|entry| {
		// SAFETY: as the caller's.
		unsafe { walk(types, parent, entry.name, entries_of) }
			.is_none_or(|inherited| !same(entry, inherited))
	})
}

/// What the parent's whole table would hold for each of `own`'s names: the
/// stand-in the builder's merge gets.
///
/// # Safety
/// As [`walk`].
pub(super) unsafe fn stand_in(types: Types, parent: usize, own: &[Entry]) -> Vec<Entry> {
	own.iter()
		// SAFETY: as the caller's.
		.filter_map(|entry| unsafe { walk(types, parent, entry.name, byond_entries) }.copied())
		.collect()
}

/// Shrinks type `ty`'s table to its own entries, giving back the dropped
/// entries' shares of their proc id arrays. Returns how many it dropped.
///
/// # Safety
/// Built tables, `table` type `ty`'s, and `free_shared` BYOND's `FreeShared`.
pub(super) unsafe fn shrink(
	types: Types,
	ty: usize,
	table: &mut Table,
	free_shared: FreeShared,
) -> usize {
	// SAFETY: as the caller's.
	let (own, inherited) = unsafe { split_own(types, ty, table.entries(), byond_entries) };
	if inherited.is_empty() {
		return 0;
	}
	// SAFETY: every entry holds one share of its array (the teardown gives back
	// one per entry), and an inherited one's parent holds another, so none of
	// these frees an array. The entry array is a libc block: BYOND grows it
	// with `realloc` and frees it with `free`.
	unsafe {
		for entry in &inherited {
			free_shared(entry.overrides);
		}
		ptr::copy_nonoverlapping(own.as_ptr(), table.entries, own.len());
		table.count = own.len() as u16;
		if own.is_empty() {
			libc::free(table.entries.cast());
			table.entries = ptr::null_mut();
		} else {
			let shrunk = libc::realloc(table.entries.cast(), own.len() * size_of::<Entry>());
			// a failed shrink leaves the old block, which still holds them
			if !shrunk.is_null() {
				table.entries = shrunk.cast();
			}
		}
	}
	inherited.len()
}

#[cfg(test)]
mod tests {
	use super::{
		Entry, TYPE_PARENT, TYPE_SIZE, Table, Types, byond_entries, find, same, shrink, stand_in,
		walk,
	};
	use crate::{byond::NO_ID, patches::proc_name_lookup::answer};
	use std::{
		ptr,
		sync::atomic::{AtomicUsize, Ordering::Relaxed},
	};

	const NO_PARENT: u32 = 0xFFFF;

	/// A name a type defines: the name, its own proc ids and its flag.
	type Own = (u32, &'static [u32], u8);

	/// Per type: its parent and own names. Type 1 defines nothing, so its
	/// children inherit through an empty table; type 4 overrides a flagged name
	/// without the flag.
	const TREE: [(u32, &[Own]); 6] = [
		(NO_PARENT, &[
			(10, &[100], 0),
			(20, &[200], 1),
			(70, &[700, 701], 0),
		]),
		(0, &[]),
		(1, &[(10, &[102], 0), (40, &[402], 0)]),
		(2, &[(50, &[503], 0)]),
		(0, &[(20, &[204], 0), (60, &[604], 1)]),
		(3, &[(10, &[105], 0), (70, &[705], 0)]),
	];
	const NAMES: [u32; 9] = [5, 10, 20, 40, 50, 60, 70, 80, 0xFFFF_FFFF];

	static RELEASED: AtomicUsize = AtomicUsize::new(0);

	unsafe extern "C" fn release(_: *const u32) {
		RELEASED.fetch_add(1, Relaxed);
	}

	/// Keeps every proc id array alive for the test.
	struct Arrays(Vec<Vec<u32>>);

	impl Arrays {
		fn add(&mut self, ids: Vec<u32>) -> *const u32 {
			self.0.push(ids);
			self.0.last().expect("just pushed").as_ptr()
		}
	}

	/// BYOND's merge, as read on 1687: a name both have gets a new array of the
	/// type's ids then the parent's, an inherited one a copy of the parent's
	/// entry (same array), and parent entries with no procs are skipped.
	fn merged(own: &[Entry], parent: &[Entry], arrays: &mut Arrays) -> Vec<Entry> {
		let mut out: Vec<Entry> = own
			.iter()
			.map(
				|entry| match find(parent, entry.name).filter(|p| p.override_count != 0) {
					Some(p) => {
						// SAFETY: the arrays are alive in `arrays`.
						let ids: Vec<u32> = unsafe {
							std::slice::from_raw_parts(entry.overrides, entry.override_count.into())
								.iter()
								.chain(std::slice::from_raw_parts(
									p.overrides,
									p.override_count.into(),
								))
								.copied()
								.collect()
						};
						let count = ids.len() as u16;
						Entry {
							overrides: arrays.add(ids),
							override_count: count,
							..*entry
						}
					}
					None => *entry,
				},
			)
			.collect();
		out.extend(
			parent
				.iter()
				.filter(|p| p.override_count != 0 && find(own, p.name).is_none()),
		);
		out.sort_by_key(|entry| entry.name);
		out
	}

	/// The tree's tables as stock builds them, each array a libc block like
	/// BYOND's, and the type records holding the parents.
	fn stock_tables(arrays: &mut Arrays) -> (Vec<Vec<Entry>>, Vec<Table>, Vec<u8>) {
		let mut full: Vec<Vec<Entry>> = Vec::new();
		for (parent, own) in TREE {
			let own: Vec<Entry> = own
				.iter()
				.map(|&(name, ids, flag)| Entry {
					name,
					overrides: arrays.add(ids.to_vec()),
					override_count: ids.len() as u16,
					flag,
				})
				.collect();
			let table = match full.get(parent as usize) {
				Some(parent) => merged(&own, parent, arrays),
				None => own,
			};
			full.push(table);
		}
		let tables = full
			.iter()
			.map(|entries| {
				// SAFETY: a fresh block for a copy of the entries.
				let block = unsafe {
					let block =
						libc::malloc(entries.len().max(1) * size_of::<Entry>()).cast::<Entry>();
					ptr::copy_nonoverlapping(entries.as_ptr(), block, entries.len());
					block
				};
				Table {
					entries: block,
					count: entries.len() as u16,
					built: 1,
				}
			})
			.collect();
		let mut records = vec![0u8; TREE.len() * TYPE_SIZE];
		for (ty, (parent, _)) in TREE.iter().enumerate() {
			let at = ty * TYPE_SIZE + TYPE_PARENT;
			records[at..at + 4].copy_from_slice(&parent.to_le_bytes());
		}
		(full, tables, records)
	}

	fn answers(entry: Option<&Entry>) -> Vec<u32> {
		[0, 1, 2, 3, 256]
			.into_iter()
			.flat_map(|depth| [0, 1, 256].map(|flag| (depth, flag)))
			// SAFETY: the arrays are alive for the test.
			.map(|(depth, flag)| entry.map_or(NO_ID, |entry| unsafe { answer(entry, depth, flag) }))
			.collect()
	}

	#[test]
	fn shrunk_tables_answer_as_stock_and_rebuild_the_same() {
		let mut arrays = Arrays(Vec::new());
		let (full, mut tables, records) = stock_tables(&mut arrays);
		let types = Types {
			tables: tables.as_mut_ptr(),
			records: records.as_ptr(),
			count: tables.len(),
		};
		let inherited: usize = TREE
			.iter()
			.zip(&full)
			.map(|((_, own), entries)| entries.len() - own.len())
			.sum();
		let mut dropped = 0;
		for (ty, table) in tables.iter_mut().enumerate() {
			// SAFETY: the fake tables, whose arrays are libc blocks.
			dropped += unsafe { shrink(types, ty, table, release) };
		}
		assert!(inherited > 0);
		assert_eq!(dropped, inherited);
		assert_eq!(RELEASED.load(Relaxed), inherited);
		for (ty, (_, own)) in TREE.iter().enumerate() {
			assert_eq!(
				tables[ty].count as usize,
				own.len(),
				"type {ty} kept more than its own"
			);
		}

		for (ty, stock) in full.iter().enumerate() {
			for name in NAMES {
				// SAFETY: the fake tables.
				let ours = unsafe { walk(types, ty, name, byond_entries) };
				assert_eq!(
					answers(ours),
					answers(find(stock, name)),
					"type {ty} name {name}"
				);
			}
		}

		// What a later load's merge gets from the shrunk parents is what the
		// stock parent table holds for the type's own names.
		for (ty, (parent, own)) in TREE.iter().enumerate() {
			let Some(stock_parent) = full.get(*parent as usize) else {
				continue;
			};
			let own: Vec<Entry> = full[ty]
				.iter()
				.filter(|entry| own.iter().any(|&(name, ..)| name == entry.name))
				.copied()
				.collect();
			// SAFETY: the fake tables.
			let got = unsafe { stand_in(types, *parent as usize, &own) };
			let want: Vec<&Entry> = own
				.iter()
				.filter_map(|e| find(stock_parent, e.name))
				.collect();
			assert_eq!(got.len(), want.len(), "type {ty}");
			assert!(
				got.iter()
					.zip(want)
					.all(|(a, b)| a.name == b.name && same(a, b))
			);
		}

		for table in &tables {
			// SAFETY: libc blocks from `stock_tables` and `shrink`.
			unsafe { libc::free(table.entries.cast()) };
		}
	}
}
