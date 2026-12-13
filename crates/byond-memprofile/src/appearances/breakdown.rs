// SPDX-License-Identifier: MPL-2.0
//! A shared appearance costs one record even when thousands of atoms use it.

use super::{GetMisc, NONE, symbols};
use byond_heap::{
	globals,
	walk::{Holder, HolderKind},
};
use rustc_hash::FxHashMap;
use std::hash::Hash;

const NO_ROOM: &str = "not enough memory for appearance groups";
type Counts<K> = FxHashMap<K, u64>;
type Pair = (u32, u32);

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Uses {
	pub direct: u64,
	pub overlays: u64,
	pub underlays: u64,
}

impl Uses {
	pub fn total(self) -> u64 {
		self.direct + self.overlays + self.underlays
	}
}

#[derive(Debug)]
pub struct Breakdown {
	pub(super) listed: u64,
	pub(super) icons: Vec<(u32, u64)>,
	pub(super) states: Vec<(Pair, u64)>,
	pub(super) holders: Vec<(Pair, Uses)>,
	pub(super) skipped: Vec<&'static str>,
}

// Expand a layer list once per (appearance, type) pair so tiles with
// identical layers don't repeat the same work across the whole map.
#[derive(Default)]
pub(crate) struct Attachments {
	by_type: Counts<Pair>,
	failed: bool,
}

fn entry<K: Eq + Hash, V: Default>(
	map: &mut FxHashMap<K, V>,
	key: K,
) -> Result<&mut V, &'static str> {
	if map.len() == map.capacity() {
		map.try_reserve(1).map_err(|_| NO_ROOM)?;
	}
	Ok(map.entry(key).or_default())
}

fn ranked<K: Ord, V>(
	map: FxHashMap<K, V>,
	count: impl Fn(&V) -> u64,
) -> Result<Vec<(K, V)>, &'static str> {
	let mut rows = Vec::new();
	rows.try_reserve_exact(map.len()).map_err(|_| NO_ROOM)?;
	rows.extend(map);
	rows.sort_unstable_by(|(a, x), (b, y)| count(y).cmp(&count(x)).then(a.cmp(b)));
	Ok(rows)
}

impl Attachments {
	fn add(&mut self, appearance: u32, type_id: u32) {
		if self.failed || appearance == NONE {
			return;
		}
		match entry(&mut self.by_type, (appearance, type_id)) {
			Ok(n) => *n += 1,
			Err(_) => self.failed = true,
		}
	}

	pub(crate) unsafe fn visit(&mut self, holder: &Holder, instance: *const u8) {
		// The second obj/mob id at +108 caches the same look with pixel
		// offsets on 516.1687. Count each atom only once.
		let offset = match holder.kind {
			HolderKind::AtomA | HolderKind::AtomB => 100,
			HolderKind::Image => 0,
			HolderKind::Area => 4,
			HolderKind::Datum
			| HolderKind::Client
			| HolderKind::Turf
			| HolderKind::List
			| HolderKind::Alist
			| HolderKind::GlobalVar => return,
		};
		self.add(unsafe { field(instance, offset) }, holder.type_id);
	}

	unsafe fn turfs(&mut self, [count, cells, slots]: [usize; 3]) -> bool {
		// SAFETY: The recorder's three map globals describe the same
		// quiescent map. One slot can back many current cells.
		let count = unsafe { (count as *const u32).read() };
		if count == 0 {
			return true;
		}
		let cells = unsafe { (cells as *const *const u32).read() };
		let slots = unsafe { (slots as *const *const *const u8).read() };
		if cells.is_null() || slots.is_null() {
			return false;
		}
		for cell in 0..count as usize {
			let slot = unsafe { cells.add(cell).read() };
			if slot == NONE {
				continue;
			}
			let turf = unsafe { slots.add(slot as usize).read() };
			if !turf.is_null() {
				unsafe { self.add(field(turf, 4), field(turf, 0)) };
			}
		}
		true
	}

	pub(crate) unsafe fn finish(mut self) -> Result<Breakdown, &'static str> {
		let syms = symbols().ok_or("appearance manager unavailable")?;
		let mut skipped = Vec::new();
		for (available, name) in [
			(globals::atom_a_available(), "objects"),
			(globals::atom_b_available(), "mobs"),
			(globals::area_available(), "areas"),
			(globals::image_available(), "images"),
			(
				syms.turfs.is_some_and(|map| unsafe { self.turfs(map) }),
				"turfs",
			),
			(syms.misc.is_some(), "overlays and underlays"),
		] {
			if !available {
				skipped.push(name);
			}
		}
		if self.failed {
			return Err(NO_ROOM);
		}
		// SAFETY: Only called after a successful pool reading on this thread.
		// The id table contains nulls for free slots.
		// The reserved id must never be followed as an attachment.
		let manager = unsafe { (syms.manager as *const *const u8).read() };
		let len = unsafe { field(manager, 68) } as usize;
		let table = unsafe { manager.add(64).cast::<*const *const u8>().read() };
		if table.is_null() || len > 0x100_0000 {
			return Err("appearance id table unavailable");
		}
		let table = unsafe { std::slice::from_raw_parts(table, len) };
		unsafe { self.group(table, syms.misc, skipped) }
	}

	unsafe fn group(
		self,
		table: &[*const u8],
		misc: Option<GetMisc>,
		skipped: Vec<&'static str>,
	) -> Result<Breakdown, &'static str> {
		let mut icons = Counts::default();
		let mut states = Counts::default();
		let mut listed = 0;
		for (id, &record) in table.iter().enumerate() {
			if record.is_null() || id == NONE as usize {
				continue;
			}
			let icon = unsafe { field(record, 48) };
			let state = unsafe { field(record, 52) };
			listed += 1;
			*entry(&mut icons, icon)? += 1;
			*entry(&mut states, (icon, state))? += 1;
		}

		let mut holders = FxHashMap::<Pair, Uses>::default();
		let lookup = |id: u32| {
			table
				.get(id as usize)
				.copied()
				.filter(|p| id != NONE && !p.is_null())
		};
		for ((id, type_id), n) in self.by_type {
			let Some(record) = lookup(id) else { continue };
			let icon = unsafe { field(record, 48) };
			entry(&mut holders, (icon, type_id))?.direct += n;
			let Some(misc) = misc else { continue };
			for offset in [56, 60] {
				let list = unsafe { field(record, offset) };
				let Some(ids) = (unsafe { layer_ids(misc, list) }) else {
					continue;
				};
				for child in ids.filter_map(lookup) {
					let child_icon = unsafe { field(child, 48) };
					let uses = entry(&mut holders, (child_icon, type_id))?;
					if offset == 56 {
						uses.overlays += n;
					} else {
						uses.underlays += n;
					}
				}
			}
		}
		Ok(Breakdown {
			listed,
			icons: ranked(icons, |n| *n)?,
			states: ranked(states, |n| *n)?,
			holders: ranked(holders, |uses| uses.total())?,
			skipped,
		})
	}
}

// SAFETY: Only iterate while the parent appearance owns the layer list.
unsafe fn layer_ids(misc: GetMisc, id: u32) -> Option<impl Iterator<Item = u32>> {
	if id == NONE {
		return None;
	}
	let item = unsafe { misc(id) };
	if item.is_null() {
		return None;
	}
	let count = unsafe { item.cast::<u16>().read() };
	if count == 0 {
		return None;
	}
	let ids = unsafe { item.add(8).cast::<*const u32>().read() };
	if ids.is_null() {
		return None;
	}
	Some((0..usize::from(count)).map(move |index| unsafe { ids.add(index).read() }))
}

unsafe fn field(record: *const u8, offset: usize) -> u32 {
	unsafe { record.add(offset).cast::<u32>().read() }
}

#[cfg(test)]
mod tests {
	use super::{Attachments, NONE};
	use crate::{
		appearances::{AppearanceStats, report},
		bytes::APPEARANCE_BASE,
		census::Census,
		test_world::resolver,
	};

	#[repr(C)]
	struct Layers {
		count: u32,
		padding: u32,
		ids: &'static [u32; 3],
	}

	unsafe extern "C" fn misc(_: u32) -> *const u8 {
		static LAYERS: Layers = Layers {
			count: 3,
			padding: 0,
			ids: &[2, NONE, 2],
		};
		std::ptr::from_ref(&LAYERS).cast()
	}

	#[test]
	fn shared_looks_charge_once_but_each_attachment_counts() {
		let mut records = [[NONE; 16]; 3];
		records[0][12..16].copy_from_slice(&[10, 2, 0, NONE]);
		records[1][12..16].copy_from_slice(&[10, 2, NONE, 0]);
		records[2][12..16].copy_from_slice(&[11, 2, NONE, NONE]);
		let mut table = records
			.iter()
			.map(|r| r.as_ptr().cast())
			.collect::<Vec<_>>();
		table.push(std::ptr::null());
		let mut attached = Attachments::default();
		attached.add(0, 1);
		attached.add(0, 1);
		attached.add(1, 1);
		attached.add(0, 2);
		let data = unsafe { attached.group(&table, Some(misc), Vec::new()) }.unwrap();
		assert_eq!(data.icons, [(10, 2), (11, 1)]);
		assert_eq!(data.states, [((10, 2), 2), ((11, 2), 1)]);
		let holder = |icon, ty| {
			data.holders
				.iter()
				.find(|(key, _)| *key == (icon, ty))
				.unwrap()
				.1
		};
		assert_eq!(holder(10, 1).direct, 3);
		assert_eq!(holder(11, 1).overlays, 4);
		assert_eq!(holder(11, 1).underlays, 2);
		assert_eq!(holder(11, 2).overlays, 2);
		let census = Census {
			appearances: AppearanceStats::from_pool(4, 1, 256, 4096),
			appearance_details: Some(Ok(data)),
			..Census::default()
		};
		let summary = serde_json::to_value(report::summary(&census, &resolver())).unwrap();
		assert_eq!(
			summary["icons"][0]["bytes"],
			(2 * APPEARANCE_BASE).to_string()
		);
		assert_eq!(summary["unlisted"], "1");
	}
}
