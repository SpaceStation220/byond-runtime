//! A census shaped like a real tgstation world, for tests to render.
//!
//! One fixture rather than one per formatter. The text report and the JSON
//! report have to be comparable to each other - that is the whole point of
//! `json_and_text_agree_on_the_top_rows` - and two hand-built worlds would
//! drift apart the first time someone tuned one of them.
//!
//! Its rendered form is the sample in the crate README; regenerate that with
//! `cargo nextest run -p byond-memprofile sample_report -- --nocapture`.

use byond_heap::walk::{HolderKind, ListWalkStatus, StringTableStats, TableStats};
use rustc_hash::FxHashMap;

use crate::census::{
	Census, ListEntry, Lists, OwnerEdge, OwnerSite, TYPE_ID_CLIENT, TYPE_ID_NONE, TypeTotals,
};

// Typepath ids.
pub const T_HUMAN: u32 = 1;
pub const T_SHEET: u32 = 2;
pub const T_REAGENT: u32 = 3;
pub const T_REAGENTS: u32 = 4;
pub const T_MACHINES_SS: u32 = 5;
pub const T_LIGHT: u32 = 6;
pub const T_AREA_STATION: u32 = 7;

// String ids.
pub const S_PROCESSING: u32 = 100;
pub const S_REAGENT_LIST: u32 = 101;
pub const S_CLIENTS: u32 = 102;
pub const S_CACHED: u32 = 103;
pub const S_NAME: u32 = 104;
pub const S_DATUM_FLAGS: u32 = 105;
pub const S_LIGHT_RANGE: u32 = 106;
pub const S_STATUS_EFFECTS: u32 = 107;

pub fn strings(id: u32) -> Option<String> {
	Some(
		match id {
			S_PROCESSING => "processing_machines",
			S_REAGENT_LIST => "reagent_list",
			S_CLIENTS => "clients",
			S_CACHED => "cached",
			S_NAME => "name",
			S_DATUM_FLAGS => "datum_flags",
			S_LIGHT_RANGE => "light_range",
			S_STATUS_EFFECTS => "status_effects",
			_ => return None,
		}
		.to_string(),
	)
}

pub fn typepaths(id: u32) -> Option<String> {
	Some(
		match id {
			T_HUMAN => "/mob/living/carbon/human",
			T_SHEET => "/obj/item/stack/sheet/metal",
			T_REAGENT => "/datum/reagent",
			T_REAGENTS => "/datum/reagents",
			T_MACHINES_SS => "/datum/controller/subsystem/machines",
			T_LIGHT => "/obj/machinery/light",
			T_AREA_STATION => "/area/station/hallway",
			_ => return None,
		}
		.to_string(),
	)
}

/// The two fake tables as one [`crate::resolve::Resolver`], which is what every
/// formatter takes now - see `crate::resolve` for why the closure pair went
/// away.
pub fn resolver() -> impl crate::resolve::Resolver {
	crate::resolve::Pair {
		string: strings,
		typepath: typepaths,
	}
}

/// A walked list, as an `(id, entry)` pair - a `ListEntry` carries no id of its
/// own any more, because in the inventory the id *is* the index.
pub fn list(id: u32, length: u32, allocated: u32, ref_count: u32, assoc: u32) -> (u32, ListEntry) {
	(id, ListEntry {
		length,
		allocated,
		ref_count: ref_count as u16,
		assoc_nodes: assoc,
		capacity_sane: true,
		status: Some(ListWalkStatus::Walked),
	})
}

/// A list holding nothing. `allocated` is the interesting knob: 0 is a list
/// born empty or bulk-cleared, non-zero is one left holding a vector remnant -
/// byond-re's list layouts say which paths leave which.
pub fn empty_list(id: u32, allocated: u32, ref_count: u32) -> (u32, ListEntry) {
	let (id, entry) = list(id, 0, allocated, ref_count, 0);
	(id, ListEntry {
		status: Some(ListWalkStatus::Empty),
		..entry
	})
}

pub fn var_edge(type_id: u32, var_name_id: u32, list_id: u32) -> OwnerEdge {
	OwnerEdge {
		site: OwnerSite::Var {
			kind: HolderKind::Datum,
			holder_id: 0,
			type_id,
			var_name_id,
		},
		list_id,
	}
}

/// Slots in this sample world's list table. Real worlds run to millions; the
/// shape is what matters here, not the scale.
pub const LIST_SLOTS: usize = 8_192;

pub fn world() -> (Census, Vec<OwnerEdge>) {
	let mut c = Census {
		bytes_available: true,
		..Census::default()
	};

	let types: &[(u32, u64, u64)] = &[
		(T_SHEET, 18_412, 4_120_688),
		(T_REAGENT, 9_004, 612_272),
		(T_LIGHT, 1_866, 502_952),
		(T_HUMAN, 47, 21_432),
		(T_REAGENTS, 3_301, 224_468),
		// 212 areas at the 60-byte base plus a 4-slot VarBlock, and 47 clients
		// at the 1208-byte base (516.1687) plus a 6-slot one. Both were `0`
		// until the base sizes were traced on 2026-08-02; a fixture that still
		// said `0` would keep the README sample advertising a `not costed` row
		// that can no longer happen.
		(T_AREA_STATION, 212, 26_288),
		(TYPE_ID_CLIENT, 47, 61_288),
		(TYPE_ID_NONE, 634, 62_320),
	];
	for (id, count, bytes) in types {
		c.by_type.insert(*id, TypeTotals {
			count: *count,
			self_bytes: *bytes,
		});
	}
	c.by_kind.insert(HolderKind::Area, TypeTotals {
		count: 212,
		self_bytes: 26_288,
	});
	c.by_kind.insert(HolderKind::Client, TypeTotals {
		count: 47,
		self_bytes: 61_288,
	});
	c.by_kind.insert(HolderKind::Image, TypeTotals {
		count: 634,
		self_bytes: 62_320,
	});

	let vars: &[(u32, u64)] = &[
		(S_NAME, 26_744),
		(S_DATUM_FLAGS, 11_902),
		(S_LIGHT_RANGE, 1_866),
		(S_REAGENT_LIST, 3_301),
	];
	c.var_histogram = vars.iter().copied().collect::<FxHashMap<_, _>>();

	c.lists = Lists::from_entries(LIST_SLOTS, [
		list(1, 4_812, 6_144, 1, 0),
		list(2, 47, 64, 1, 0),
		list(3, 12, 16, 1, 0),
		list(4, 1_024, 1_024, 1, 512),
		list(5, 88, 128, 3, 0),
		list(6, 2_204, 2_560, 1, 0),
		// Four empties, deliberately shaped so every column of the empty view
		// has something to say. 8 is the one worth acting on: emptied, but
		// still sitting on room for 16 elements - a remnant that size is one
		// BYOND really does leave, measured on 516.1669. 10 is reached by
		// nothing, so `empty_attributed` comes out short of the total and the
		// "charged" line is not trivially equal.
		empty_list(7, 0, 1),
		empty_list(8, 16, 1),
		empty_list(9, 0, 1),
		empty_list(10, 0, 1),
	]);

	for (kind, count) in [
		(HolderKind::Datum, 24_000),
		(HolderKind::AtomA, 32_768),
		(HolderKind::AtomB, 512),
		(HolderKind::List, 8_192),
	] {
		c.tables.push((kind, TableStats {
			table_count: count,
			..Default::default()
		}));
		c.table_overhead_bytes += 4 * count as u64;
	}

	// Keep the README example on Windows sizes even when rendered on Linux.
	c.turfs_walked = true;
	c.turf_node_bytes = 6_144; // 128 modified turfs at the 24-byte base + vars
	c.alists_walked = true;
	c.tables.push((HolderKind::Alist, TableStats {
		table_count: 64,
		live_objects: 9,
		..Default::default()
	}));
	c.table_overhead_bytes += 4 * 64;
	c.alist_assoc_nodes = 22;
	c.suspended_walked = true;
	c.client_waits_walked = true;
	c.proc_frames = 3;
	c.proc_frame_bytes = 936; // 3 frames, one with a live iterator
	c.strings = Some(StringTableStats {
		slots: 512,
		live: 398,
		char_bytes: 6_204,
	});
	c.appearances = Some(crate::appearances::AppearanceStats {
		live: 8_000,
		live_bytes: 1_920_000,
		unused_bytes: 46_080,
		id_table_bytes: 32_768,
	});

	let edges = vec![
		var_edge(T_MACHINES_SS, S_PROCESSING, 1),
		OwnerEdge {
			site: OwnerSite::Global {
				var_name_id: S_CLIENTS,
			},
			list_id: 2,
		},
		var_edge(T_REAGENTS, S_REAGENT_LIST, 3),
		OwnerEdge {
			site: OwnerSite::ListIndex {
				parent: 3,
				index: 3,
			},
			list_id: 4,
		},
		OwnerEdge {
			site: OwnerSite::ListAssoc {
				parent: 4,
				key: byond_heap::raw_types::Value {
					tag: 6,
					data: S_CACHED,
				},
			},
			list_id: 5,
		},
		// A second /datum/reagents whose reagent_list is empty. Shares a row
		// with list 3 above, so one group row carries both a real rollup and an
		// empty count - the two sets of columns have to stay independent.
		var_edge(T_REAGENTS, S_REAGENT_LIST, 7),
		var_edge(T_HUMAN, S_STATUS_EFFECTS, 8),
		var_edge(T_HUMAN, S_STATUS_EFFECTS, 9),
		// lists 6 and 10 are deliberately reached by nothing - the orphan line
		// is part of the output and worth seeing.
	];
	(c, edges)
}
