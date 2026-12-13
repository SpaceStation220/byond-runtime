//! Census to wire types.
//!
//! Resolution is injected the same way [`crate::report`] injects it, so every
//! builder here is pure and testable against fake tables. Row *ordering* comes
//! from `report`'s shared helpers rather than being re-derived - two formatters
//! that each sort "biggest first" their own way is how a text export and a JSON
//! export come to disagree about which row is row one.

// Both `Write`s, picked by receiver - the sinks are `io::Write`, the owner
// buffer is a `String` and so `fmt::Write`, which cannot fail.
use std::{fmt::Write as _, io::Write};

use byond_heap::walk::{HolderKind, ListWalkStatus};

use super::{
	Jsonl, Limits,
	rows::{
		AppearanceBreakdown, BaseSizeRow, BaseSizesPayload, CensusHeader, CensusPayload,
		CensusWithoutOwnersPayload, CompatPayload, CompatRow, DiffPayload, DiffRow, Footer,
		ListCounts, ListGroupRow, ListRow, ListsHeader, ListsPayload, RetainedReport, RetainedRow,
		SkipCounts, StorageRow, TypeRow, Unattributed, VarRow, VarsHeader, VarsPayload, site_tag,
	},
};
use crate::{
	bytes::{self, IMAGE_BASE_VERIFIED, Sizing, VAR_ENTRY_BYTES},
	census::{Census, ListEntry},
	compat, legend,
	owners::{self, OwnerPaths, PathScratch},
	report,
	resolve::{self, Resolver},
	retained::{Retained, VarKey, VarTotals},
	snapshot::Diff,
};

// ---------- individual rows ------------------------------------------------

fn type_row(
	census: &Census,
	type_id: u32,
	count: u64,
	self_bytes: u64,
	resolver: &impl Resolver,
) -> TypeRow {
	TypeRow {
		typepath: resolve::type_name(type_id, resolver),
		count,
		self_bytes,
		// Mirrors the text report's `not costed`: every costed instance has at
		// least a base size, so zero bytes against a non-zero count means a
		// kind whose base was never traced. Reporting `"0"` with `costed:
		// false` says "unknown", where a bare `"0"` would read as "free".
		costed: census.bytes_available && !(self_bytes == 0 && count > 0),
	}
}

/// One list's row. `id` comes in alongside the entry because a [`ListEntry`] no
/// longer carries one - it is the index the inventory found it at.
///
/// `scratch` is the caller's, and every caller here holds one across the whole
/// export. The row has to *own* its `owner` text - serde does - so that one
/// allocation per row is unavoidable; the path-rendering working buffer behind
/// it is not, and on a four-million-row dump that is the difference between one
/// allocation a row and about ten.
fn list_row(
	id: u32,
	entry: &ListEntry,
	paths: &OwnerPaths<'_>,
	resolver: &impl Resolver,
	scratch: &mut PathScratch,
	sizing: Sizing,
) -> ListRow {
	let mut owner = String::new();
	if paths.contains(id) {
		owners::render_path_into(&mut owner, scratch, id, paths, resolver);
	} else {
		let _ = write!(owner, "list#{id}");
	}
	ListRow {
		list_id: id,
		owner,
		owner_site: site_tag(paths.get(id)),
		length: entry.length,
		allocated: entry.allocated,
		ref_count: u32::from(entry.ref_count),
		assoc_nodes: entry.assoc_nodes,
		bytes: entry.bytes(sizing),
		capacity_sane: entry.capacity_sane,
		// Every entry the inventory hands out has a status - `Lists::iter` and
		// `Lists::get` skip the slots that do not. The fallback is unreachable
		// rather than a real state, and says so.
		walk_status: entry.status.map_or("unknown", ListWalkStatus::as_str),
	}
}

fn var_row(var_name_id: u32, count: u64, resolver: &impl Resolver) -> VarRow {
	VarRow {
		name: owners::var_name(var_name_id, resolver),
		count,
		bytes: count * VAR_ENTRY_BYTES,
	}
}

fn diff_row(delta: &crate::snapshot::TypeDelta, resolver: &impl Resolver) -> DiffRow {
	DiffRow {
		typepath: resolve::type_name(delta.type_id, resolver),
		count_before: delta.count_before,
		count_after: delta.count_after,
		count_change: delta.count_change(),
		bytes_before: delta.bytes_before,
		bytes_after: delta.bytes_after,
		bytes_change: delta.bytes_change(),
	}
}

// ---------- headers --------------------------------------------------------

/// One row per storage class [`crate::report::format_storage`] prints. Same
/// content, structured rather than formatted - see that function for why each
/// row's meaning depends on `walked`.
#[must_use]
pub fn storage_rows(census: &Census, sizing: Sizing) -> Vec<StorageRow> {
	let mut rows = vec![StorageRow {
		label: "table_pointer_arrays",
		appearance: None,
		bytes: census.table_overhead_bytes,
		count: 0,
		walked: true,
	}];
	rows.push(StorageRow {
		label: "alist_records",
		appearance: None,
		bytes: census.alist_record_bytes(),
		count: census.table(HolderKind::Alist).live_objects as u64,
		walked: census.alists_walked,
	});
	rows.push(StorageRow {
		label: "alist_trees",
		appearance: None,
		bytes: census.alist_tree_bytes(sizing),
		count: census.alist_assoc_nodes,
		walked: census.alists_walked,
	});
	rows.push(StorageRow {
		label: "turf_var_nodes",
		appearance: None,
		bytes: census.turf_node_bytes,
		count: census.table(HolderKind::Turf).live_objects as u64,
		walked: census.turfs_walked,
	});
	rows.push(match &census.strings {
		Some(stats) => StorageRow {
			label: "string_table",
			appearance: None,
			bytes: bytes::string_table_bytes(stats.live as u64, stats.char_bytes),
			count: stats.live as u64,
			walked: true,
		},
		None => StorageRow {
			label: "string_table",
			appearance: None,
			bytes: 0,
			count: 0,
			walked: false,
		},
	});
	rows.push(StorageRow {
		label: "suspended_proc_frames",
		appearance: None,
		bytes: census.proc_frame_bytes,
		count: census.proc_frames,
		walked: census.suspended_walked,
	});
	rows.push(StorageRow {
		label: "appearances",
		bytes: census.appearances.map_or(0, |stats| stats.total_bytes()),
		count: census.appearances.map_or(0, |stats| stats.live),
		walked: census.appearances.is_some(),
		appearance: census.appearances.map(|stats| AppearanceBreakdown {
			live_bytes: stats.live_bytes,
			unused_bytes: stats.unused_bytes,
			id_table_bytes: stats.id_table_bytes,
		}),
	});
	rows
}

/// The base-size legend for one build. No census involved - this is the same
/// answer before and after a walk, which is why it has its own export.
#[must_use]
pub fn base_sizes_payload(build: u32) -> BaseSizesPayload {
	BaseSizesPayload {
		sizes: legend::base_sizes(build)
			.into_iter()
			.map(|size| BaseSizeRow {
				label: size.label,
				bytes: size.bytes,
				note: size.note,
			})
			.collect(),
	}
}

#[must_use]
pub fn footer(census: &Census, sizing: Sizing, resolver: &impl Resolver) -> Footer {
	// Every kind that ever reaches `visit_instance` now has a traced base size
	// (area and client were the last two, 2026-08-02), so this is a guard
	// against the next one that does not rather than something that fires
	// today - same reasoning as `report::format_type_breakdown`'s `not costed`
	// fallback, which this mirrors. Only meaningful on platforms with byte
	// formulas.
	let uncosted_instances = if census.bytes_available {
		census
			.by_kind
			.values()
			.filter(|t| t.count > 0 && t.self_bytes == 0)
			.map(|t| t.count)
			.sum()
	} else {
		0
	};
	Footer {
		table_pointer_bytes: census.table_overhead_bytes,
		exclusions: report::exclusions(census),
		orphan_sources: report::orphan_sources(census),
		uncosted_instances,
		bytes_available: census.bytes_available,
		image_base_verified: IMAGE_BASE_VERIFIED,
		turfs_walked: census.turfs_walked,
		alists_walked: census.alists_walked,
		storage: storage_rows(census, sizing),
		appearance_details: crate::appearances::report::summary(census, resolver),
	}
}

/// The half of the lists header that needs no owner graph.
///
/// Its own function because a census that could not resolve owners still has
/// every one of these numbers, and reports them - see
/// [`census_payload_without_owners`].
#[must_use]
pub fn list_counts(census: &Census, sizing: Sizing) -> ListCounts {
	// One walk of the inventory, not two: `Census::unwalked_lists` is itself a
	// `list_skips` pass, and this runs over four million entries on a real
	// world.
	let skips = census.list_skips();
	let empty = census.empty_stats();
	debug_assert_eq!(
		skips.empty, empty.count,
		"the two passes disagree about what an empty list is"
	);
	ListCounts {
		lists_total: census.lists.live(),
		list_bytes: census.list_bytes(sizing),
		unwalked_lists: skips.failed(),
		skipped: SkipCounts {
			walked: skips.walked,
			empty: skips.empty,
			no_vector: skips.no_vector,
			length_absurd: skips.length_absurd,
			over_capacity: skips.over_capacity,
		},
		list_references: census.owner_edges_seen,
		empty_bytes: empty.bytes,
		empty_capacity_bytes: empty.capacity_bytes,
		empty_with_capacity: empty.with_capacity,
		empty_capacity_slots: empty.capacity_slots,
	}
}

#[must_use]
pub fn lists_header(
	census: &Census,
	paths: &OwnerPaths<'_>,
	retained: &Retained,
	sizing: Sizing,
) -> ListsHeader {
	ListsHeader {
		counts: list_counts(census, sizing),
		orphan_lists: owners::orphans(census.lists.iter().map(|(id, _)| id), paths).count(),
		groups_total: retained.by_var.len(),
		empty_attributed: retained.empty_attributed(),
		empty_groups_total: retained.empty_groups_total(),
	}
}

#[must_use]
pub fn vars_header(census: &Census) -> VarsHeader {
	let var_rows_total: u64 = census.var_histogram.values().sum();
	VarsHeader {
		var_rows_total,
		var_bytes: var_rows_total * VAR_ENTRY_BYTES,
		vars_total: census.var_histogram.len(),
	}
}

#[must_use]
pub fn retained_report(
	retained: &Retained,
	resolver: &impl Resolver,
	limit: usize,
) -> RetainedReport {
	let rows = report::sorted_retained(retained);
	RetainedReport {
		by_type: rows
			.iter()
			.take(limit)
			.map(|(type_id, bytes)| RetainedRow {
				typepath: resolve::type_name(*type_id, resolver),
				bytes: *bytes,
			})
			.collect(),
		by_type_truncated: rows.len() > limit,
		unattributed: unattributed(retained),
	}
}

#[must_use]
fn unattributed(retained: &Retained) -> Unattributed {
	Unattributed {
		shared_bytes: retained.shared_bytes,
		global_bytes: retained.global_bytes,
		alist_bytes: retained.alist_bytes,
		orphan_bytes: retained.orphan_bytes,
		deep_bytes: retained.deep_bytes,
		unattributed_bytes: retained.unattributed_bytes(),
	}
}

/// Cap on grouped rows handed back to DM in one string.
///
/// Generous because the row count is bounded by how many distinct `type::var`
/// pairs a codebase declares rather than by the size of the world - a tgstation
/// world has a few thousand, and that does not grow as the heap does. Still a
/// cap: `?var_N` fallbacks against an unresolvable string table could in
/// principle manufacture more.
const MAX_GROUP_ROWS: usize = 5_000;

/// One row per `type::var` pair. Ordering comes from
/// `report::sorted_var_groups` rather than being re-derived here - see this
/// module's doc.
fn group_rows(
	rows: &[(VarKey, VarTotals)],
	resolver: &impl Resolver,
	limit: usize,
) -> (Vec<ListGroupRow>, bool) {
	let taken = rows
		.iter()
		.take(limit)
		.map(|(key, totals)| list_group_row(key, totals, resolver))
		.collect();
	(taken, rows.len() > limit)
}

fn list_group_row(key: &VarKey, totals: &VarTotals, resolver: &impl Resolver) -> ListGroupRow {
	ListGroupRow {
		typepath: resolve::type_name(key.type_id, resolver),
		var: owners::var_name(key.var_name_id, resolver),
		lists: totals.lists,
		direct_lists: totals.direct_lists,
		elements: totals.elements,
		assoc_nodes: totals.assoc_nodes,
		bytes: totals.bytes,
		empty_rank: totals.empty_rank(),
		empty_lists: totals.empty_lists,
		empty_direct: totals.empty_direct,
		empty_bytes: totals.empty_bytes,
		empty_capacity: totals.empty_capacity,
	}
}

/// Both grouped views: every `type::var` pair biggest-first, then the subset of
/// them holding empty lists, most-empties-first.
///
/// Built together off **one** copy of `retained.by_var`. They used to be two
/// functions that each collected and sorted the whole map independently - the
/// second view is a filtered subset of the first, so the copy was pure waste.
/// The orderings still come from `report` rather than being re-derived here.
fn grouped_views(
	retained: &Retained,
	resolver: &impl Resolver,
	limit: usize,
) -> ((Vec<ListGroupRow>, bool), (Vec<ListGroupRow>, bool)) {
	let mut rows: Vec<(VarKey, VarTotals)> = retained
		.by_var
		.iter()
		.map(|(key, totals)| (*key, *totals))
		.collect();
	report::sort_var_groups(&mut rows);
	let lists = group_rows(&rows, resolver, limit);
	// Destructive: it drops every pair with no empties. Has to come second.
	report::retain_empty_groups(&mut rows);
	(lists, group_rows(&rows, resolver, limit))
}

#[must_use]
pub fn census_header(
	census: &Census,
	paths: &OwnerPaths<'_>,
	retained: &Retained,
	resolver: &impl Resolver,
	sizing: Sizing,
	limits: Limits,
) -> CensusHeader {
	CensusHeader {
		total_instances: census.total_instances(),
		total_self_bytes: census.total_self_bytes(),
		types_total: census.by_type.len(),
		lists: lists_header(census, paths, retained, sizing),
		vars: vars_header(census),
		retained: retained_report(retained, resolver, limits.retained),
		footer: footer(census, sizing, resolver),
	}
}

// ---------- payloads -------------------------------------------------------

fn type_rows(census: &Census, resolver: &impl Resolver, limit: usize) -> (Vec<TypeRow>, bool) {
	let rows = report::sorted_types(census);
	let taken = rows
		.iter()
		.take(limit)
		.map(|(id, count, bytes)| type_row(census, *id, *count, *bytes, resolver))
		.collect();
	(taken, rows.len() > limit)
}

/// The capped list section, as owned rows.
///
/// `limit` must stay a real cap - this collects one `ListRow` of owned
/// `String`s per row, so a dump-sized limit would build a row per list in the
/// world and undo everything `report::top_lists` does one line above it. Every
/// production caller is safe: `lists_payload` is only reached with a limit
/// already clamped to `MAX_JSON_LIST_ROWS`, and `census_payload` only with
/// `Limits::summary`. The dump route is [`dump_lists`], which streams a row at
/// a time and keeps none of them.
fn list_rows(
	census: &Census,
	paths: &OwnerPaths<'_>,
	resolver: &impl Resolver,
	sizing: Sizing,
	limit: usize,
) -> (Vec<ListRow>, bool) {
	let mut scratch = PathScratch::default();
	let taken: Vec<ListRow> = report::top_lists(census, sizing, limit)
		.map(|(id, entry)| list_row(id, entry, paths, resolver, &mut scratch, sizing))
		.collect();
	// Off what was actually written, not off `limit` - `top_lists` yields the
	// whole inventory when the limit is really a dump request.
	let truncated = census.lists.live() > taken.len();
	(taken, truncated)
}

fn var_rows(census: &Census, resolver: &impl Resolver, limit: usize) -> (Vec<VarRow>, bool) {
	let rows = report::sorted_vars(census);
	let taken = rows
		.iter()
		.take(limit)
		.map(|(id, count)| var_row(*id, *count, resolver))
		.collect();
	(taken, rows.len() > limit)
}

#[must_use]
pub fn lists_payload(
	census: &Census,
	paths: &OwnerPaths<'_>,
	retained: &Retained,
	resolver: &impl Resolver,
	sizing: Sizing,
	limit: usize,
) -> ListsPayload {
	let (lists, lists_truncated) = list_rows(census, paths, resolver, sizing, limit);
	// Not `limit`. That bounds the *list* rows, which come off a table with
	// millions of entries; there is one group row per `type::var` pair, so the
	// whole table is thousands of rows at worst. Capping the grouped view at
	// 500 would truncate it for no memory reason, and hide exactly the long
	// tail of small-but-numerous lists it exists to surface. The empty view
	// takes the same cap for the same reason, and is a filtered subset of the
	// other, so it can only ever be smaller.
	let ((list_groups, list_groups_truncated), (empty_groups, empty_groups_truncated)) =
		grouped_views(retained, resolver, limit.max(MAX_GROUP_ROWS));
	ListsPayload {
		header: lists_header(census, paths, retained, sizing),
		lists,
		lists_truncated,
		list_groups,
		list_groups_truncated,
		empty_groups,
		empty_groups_truncated,
		unattributed: unattributed(retained),
	}
}

#[must_use]
pub fn vars_payload(census: &Census, resolver: &impl Resolver, limit: usize) -> VarsPayload {
	let (vars, vars_truncated) = var_rows(census, resolver, limit);
	VarsPayload {
		header: vars_header(census),
		vars,
		vars_truncated,
	}
}

#[must_use]
pub fn census_payload(
	census: &Census,
	paths: &OwnerPaths<'_>,
	retained: &Retained,
	resolver: &impl Resolver,
	sizing: Sizing,
	limits: Limits,
) -> CensusPayload {
	let (types, types_truncated) = type_rows(census, resolver, limits.types);
	let (lists, lists_truncated) = list_rows(census, paths, resolver, sizing, limits.lists);
	let (vars, vars_truncated) = var_rows(census, resolver, limits.vars);
	CensusPayload {
		header: census_header(census, paths, retained, resolver, sizing, limits),
		types,
		types_truncated,
		lists,
		lists_truncated,
		vars,
		vars_truncated,
	}
}

/// The census a world too big to attribute still gets.
///
/// Everything here comes off counters the walk keeps regardless of the
/// ownership graph, so it is exactly as true as a healthy census. What is
/// missing is missing rather than zeroed - see [`CensusWithoutOwnersPayload`]
/// for why that distinction is the whole point of having a second type.
///
/// `reason` is the caller's, not this function's: what a caller loses differs
/// by export, and the sentence a DM admin reads should say which of the two
/// ways the graph failed happened - over the edge ceiling, or no inventory at
/// all.
#[must_use]
pub fn census_payload_without_owners(
	census: &Census,
	reason: &str,
	resolver: &impl Resolver,
	sizing: Sizing,
	limits: Limits,
) -> CensusWithoutOwnersPayload {
	let (types, types_truncated) = type_rows(census, resolver, limits.types);
	let (vars, vars_truncated) = var_rows(census, resolver, limits.vars);
	CensusWithoutOwnersPayload {
		owners_unavailable: reason.to_string(),
		total_instances: census.total_instances(),
		total_self_bytes: census.total_self_bytes(),
		types_total: census.by_type.len(),
		list_counts: list_counts(census, sizing),
		var_totals: vars_header(census),
		footer: footer(census, sizing, resolver),
		types,
		types_truncated,
		vars,
		vars_truncated,
	}
}

/// The diff section. `None` is the first-ever call, which has no baseline to
/// compare against - reported as a flag rather than as a wall of zeroes that
/// look like "nothing moved".
#[must_use]
pub fn diff_payload(diff: Option<&Diff>, resolver: &impl Resolver, limit: usize) -> DiffPayload {
	let Some(diff) = diff else {
		return DiffPayload {
			no_baseline: true,
			list_count_change: 0,
			list_bytes_change: 0,
			appearance_count_change: None,
			appearance_bytes_change: None,
			types_total: 0,
			types: Vec::new(),
			types_truncated: false,
		};
	};
	DiffPayload {
		no_baseline: false,
		list_count_change: diff.list_count_change,
		list_bytes_change: diff.list_bytes_change,
		appearance_count_change: diff.appearances.map(|change| change.count.to_string()),
		appearance_bytes_change: diff.appearances.map(|change| change.bytes.to_string()),
		types_total: diff.types.len(),
		types: diff
			.types
			.iter()
			.take(limit)
			.map(|delta| diff_row(delta, resolver))
			.collect(),
		types_truncated: diff.types.len() > limit,
	}
}

#[must_use]
pub fn compat_payload(census: &Census, byond_raw: Option<String>) -> CompatPayload {
	CompatPayload {
		memprofile: compat::objects_section(census)
			.into_iter()
			.map(|row| CompatRow {
				label: row.label,
				bytes: row.bytes,
				count: row.count,
			})
			.collect(),
		byond_available: byond_raw.is_some(),
		byond_raw,
	}
}

// ---------- JSONL dumps ----------------------------------------------------

/// Every list, streamed. Peak memory is the writer's buffer plus one rendered
/// row, not the whole report - which is the only way a four-million-list world
/// is dumpable at all inside a 32-bit DreamDaemon.
pub fn dump_lists<W: Write>(
	out: &mut W,
	census: &Census,
	paths: &OwnerPaths<'_>,
	retained: &Retained,
	resolver: &impl Resolver,
	sizing: Sizing,
	limit: usize,
) -> std::io::Result<u64> {
	let mut dump = Jsonl::open(out, "lists", lists_header(census, paths, retained, sizing))?;
	// One working buffer for every row in the dump - see `list_row`.
	let mut scratch = PathScratch::default();
	for (id, entry) in report::top_lists(census, sizing, limit) {
		dump.row(
			"list",
			&list_row(id, entry, paths, resolver, &mut scratch, sizing),
		)?;
	}
	// Captured before the groups go out. The caller turns this into DM's
	// "wrote N of M lists" receipt, and counting group rows in N would make
	// that sentence false - M is a list count.
	let list_rows = dump.rows();

	// Every group, uncapped: there is one row per `type::var` pair rather than
	// per list, so this is thousands of rows at worst even on a world whose
	// list dump is millions.
	let (groups, _) = group_rows(&report::sorted_var_groups(retained), resolver, usize::MAX);
	for group in &groups {
		dump.row("list_group", group)?;
	}
	Ok(list_rows)
}

/// The header followed by every typepath, list, var and appearance group.
pub fn dump_census<W: Write>(
	out: &mut W,
	census: &Census,
	paths: &OwnerPaths<'_>,
	retained: &Retained,
	resolver: &impl Resolver,
	sizing: Sizing,
) -> std::io::Result<u64> {
	let limits = Limits::all();
	let header = census_header(census, paths, retained, resolver, sizing, limits);
	let mut dump = Jsonl::open(out, "census", header)?;
	for (id, count, bytes) in report::sorted_types(census) {
		dump.row("type", &type_row(census, id, count, bytes, resolver))?;
	}
	let mut scratch = PathScratch::default();
	for (id, entry) in report::top_lists(census, sizing, limits.lists) {
		dump.row(
			"list",
			&list_row(id, entry, paths, resolver, &mut scratch, sizing),
		)?;
	}
	for (id, count) in report::sorted_vars(census) {
		dump.row("var", &var_row(id, count, resolver))?;
	}
	crate::appearances::report::dump(&mut dump, census, resolver)?;
	Ok(dump.rows())
}

#[cfg(test)]
mod tests {
	use byond_heap::walk::TableStats;
	use rustc_hash::FxHashMap;
	use serde_json::Value;

	use super::*;
	use crate::{
		bytes::LIST_BASE,
		census::{OwnerEdge, OwnerSite, TypeTotals},
		json,
		owners::resolve_from_slice,
		snapshot::{Snapshot, TypeDelta},
		test_world::{self, LIST_SLOTS, empty_list, list, resolver},
	};

	/// `typepath::var` for a group row, which no longer carries the joined
	/// form - see [`ListGroupRow`]. Every assertion below that used to read
	/// `r.owner` goes through this, so they still pin the same string.
	fn pair(row: &ListGroupRow) -> String {
		format!("{}::{}", row.typepath, row.var)
	}

	/// A world whose string and typepath tables answer nothing, for the
	/// fallback tests. Both halves have to be present - a resolver is one
	/// value now.
	fn nothing_resolves() -> impl Resolver {
		crate::resolve::Pair {
			string: |_: u32| None,
			typepath: |_: u32| None,
		}
	}

	/// The sample world, resolved. Every test below starts here so the JSON and
	/// the text report are describing the same heap.
	fn fixture() -> (Census, Vec<crate::census::OwnerEdge>) {
		test_world::world()
	}

	/// The attribution pass the lists payload now needs for its grouped rows.
	fn attributed(census: &Census, paths: &OwnerPaths<'_>) -> Retained {
		crate::retained::attribute(&census.lists, paths, Sizing::True)
			.expect("a fixture-sized table always fits")
	}

	#[test]
	fn storage_rows_carry_the_walked_flag_not_just_bytes() {
		let mut c = Census::default();
		c.tables.push((HolderKind::Alist, TableStats {
			table_count: 40,
			live_objects: 5,
			..Default::default()
		}));
		c.alist_assoc_nodes = 3;
		c.alists_walked = true;
		// Turfs, strings, and suspended procs never ran.
		let rows = storage_rows(&c, Sizing::True);

		let alist_records = rows.iter().find(|r| r.label == "alist_records").unwrap();
		assert!(alist_records.walked);
		assert_eq!(alist_records.bytes, 8 * 5);
		assert_eq!(alist_records.count, 5);

		let alist_trees = rows.iter().find(|r| r.label == "alist_trees").unwrap();
		assert!(alist_trees.walked);
		assert_eq!(alist_trees.bytes, Sizing::True.assoc_node_bytes() * 3);

		let turf = rows.iter().find(|r| r.label == "turf_var_nodes").unwrap();
		assert!(!turf.walked);
		assert_eq!(turf.bytes, 0);

		let strings_row = rows.iter().find(|r| r.label == "string_table").unwrap();
		assert!(!strings_row.walked);

		let appearances = rows.iter().find(|r| r.label == "appearances").unwrap();
		assert!(!appearances.walked);
		assert!(appearances.appearance.is_none());

		let procs = rows
			.iter()
			.find(|r| r.label == "suspended_proc_frames")
			.unwrap();
		assert!(!procs.walked);
	}

	fn decode(text: &str) -> Value {
		serde_json::from_str(text).unwrap_or_else(|err| panic!("must decode: {err}\n{text}"))
	}

	fn census_json(limits: Limits) -> Value {
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let retained = crate::retained::attribute(&census.lists, &paths, Sizing::True)
			.expect("8k slots always fit");
		let payload = census_payload(
			&census,
			&paths,
			&retained,
			&resolver(),
			Sizing::True,
			limits,
		);
		decode(&json::ok("census", payload))
	}

	#[test]
	fn json_output_matches_dm_shim_contract() {
		// Every key `memprofile.dm` reads. A rename here is a silent `null` in
		// DM, so this test is the contract - same guard
		// `datum_refscanner::output` keeps over its own shim.
		let parsed = census_json(Limits::summary());
		for key in [
			"ok",
			"kind",
			"total_instances",
			"total_self_bytes",
			"types_total",
			"types",
			"types_truncated",
			"lists_total",
			"list_bytes",
			"orphan_lists",
			"unwalked_lists",
			"skipped",
			"groups_total",
			"empty_bytes",
			"empty_capacity_bytes",
			"empty_with_capacity",
			"empty_capacity_slots",
			"empty_attributed",
			"empty_groups_total",
			"lists",
			"lists_truncated",
			"var_rows_total",
			"var_bytes",
			"vars_total",
			"vars",
			"vars_truncated",
			"retained",
			"footer",
		] {
			assert!(parsed.get(key).is_some(), "census lost the `{key}` key");
		}
		for key in ["typepath", "count", "self_bytes", "costed"] {
			assert!(
				parsed["types"][0].get(key).is_some(),
				"type row lost `{key}`"
			);
		}
		for key in [
			"list_id",
			"owner",
			"owner_site",
			"length",
			"allocated",
			"ref_count",
			"assoc_nodes",
			"bytes",
			"capacity_sane",
			"walk_status",
		] {
			assert!(
				parsed["lists"][0].get(key).is_some(),
				"list row lost `{key}`"
			);
		}
		for key in [
			"walked",
			"empty",
			"no_vector",
			"length_absurd",
			"over_capacity",
		] {
			assert!(
				parsed["skipped"].get(key).is_some(),
				"skip breakdown lost `{key}`"
			);
		}
		for key in ["name", "count", "bytes"] {
			assert!(parsed["vars"][0].get(key).is_some(), "var row lost `{key}`");
		}
		for key in [
			"by_type",
			"shared_bytes",
			"global_bytes",
			"alist_bytes",
			"orphan_bytes",
			"deep_bytes",
			"unattributed_bytes",
		] {
			assert!(
				parsed["retained"].get(key).is_some(),
				"retained lost `{key}`"
			);
		}
		for key in [
			"table_pointer_bytes",
			"exclusions",
			"orphan_sources",
			"uncosted_instances",
			"bytes_available",
			"image_base_verified",
			"turfs_walked",
			"alists_walked",
			"storage",
		] {
			assert!(parsed["footer"].get(key).is_some(), "footer lost `{key}`");
		}
		assert!(
			parsed["footer"]["storage"]
				.as_array()
				.is_some_and(|a| !a.is_empty()),
			"footer.storage should be a non-empty array"
		);
		for key in ["label", "bytes", "count", "walked"] {
			assert!(
				parsed["footer"]["storage"][0].get(key).is_some(),
				"storage row lost `{key}`"
			);
		}
	}

	#[test]
	fn every_report_parses_as_json() {
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");

		let lists = decode(&json::ok(
			"lists",
			lists_payload(
				&census,
				&paths,
				&attributed(&census, &paths),
				&resolver(),
				Sizing::True,
				40,
			),
		));
		assert_eq!(lists["kind"], "lists");
		assert_eq!(
			lists["lists"].as_array().unwrap().len(),
			census.lists.live()
		);
		// The grouped arrays only exist on this payload, so the census contract
		// test above cannot reach them - pin their shape here instead.
		for key in [
			"list_groups",
			"list_groups_truncated",
			"empty_groups",
			"empty_groups_truncated",
		] {
			assert!(lists.get(key).is_some(), "lists lost the `{key}` key");
		}
		for key in [
			"typepath",
			"var",
			"lists",
			"direct_lists",
			"elements",
			"assoc_nodes",
			"bytes",
			"empty_rank",
			"empty_lists",
			"empty_direct",
			"empty_bytes",
			"empty_capacity",
		] {
			assert!(
				lists["list_groups"][0].get(key).is_some(),
				"group row lost `{key}`"
			);
			assert!(
				lists["empty_groups"][0].get(key).is_some(),
				"empty group row lost `{key}`"
			);
		}

		let vars = decode(&json::ok(
			"var_histogram",
			vars_payload(&census, &resolver(), 40),
		));
		assert_eq!(vars["vars_total"], "4");

		let compat = decode(&json::ok("byond_compat", compat_payload(&census, None)));
		assert_eq!(compat["byond_available"], Value::Bool(false));
		// Five always, plus a sixth "alists" row now that the sample world has
		// live alists - see `compat::objects_section`'s doc on why that row is
		// conditional.
		assert_eq!(compat["memprofile"].as_array().unwrap().len(), 6);
		assert!(
			compat.get("byond_raw").is_none(),
			"an absent report is an absent key, not a null"
		);

		let diff = decode(&json::ok("diff", diff_payload(None, &resolver(), 40)));
		assert_eq!(diff["no_baseline"], Value::Bool(true));
		assert!(diff["types"].as_array().unwrap().is_empty());
	}

	#[test]
	fn a_census_without_owners_omits_every_attribution_rather_than_zeroing_it() {
		// The failure this shape exists to avoid. `orphan_lists: 0` is not "no
		// orphans", it is a claim about every list in the world made by a
		// census that resolved none of them, and it looks exactly like data.
		// Same for an empty `lists` array, which reads as "this world holds
		// no lists".
		let (census, _) = fixture();
		let degraded = decode(&json::ok(
			"census",
			census_payload_without_owners(
				&census,
				"owner attribution ran out of room",
				&resolver(),
				Sizing::True,
				Limits::summary(),
			),
		));

		assert_eq!(degraded["kind"], "census");
		assert_eq!(
			degraded["ok"],
			Value::Bool(true),
			"a partial answer is not a failure - `ok: false` would make a caller throw away the \
			 four sections that are still true"
		);
		assert!(
			degraded["owners_unavailable"].is_string(),
			"the flag that tells the two census shapes apart"
		);
		for key in [
			"lists",
			"lists_truncated",
			"orphan_lists",
			"groups_total",
			"empty_attributed",
			"empty_groups_total",
			"retained",
		] {
			assert!(
				degraded.get(key).is_none(),
				"`{key}` is an owner claim and must be absent, not zero"
			);
		}

		// And everything that does *not* need the graph is still here, at its
		// real value - that is the entire point of answering at all.
		for key in [
			"total_instances",
			"total_self_bytes",
			"types_total",
			"types",
			"vars",
			"footer",
			"lists_total",
			"list_bytes",
			"list_references",
			"skipped",
			"empty_bytes",
		] {
			assert!(degraded.get(key).is_some(), "the census lost `{key}`");
		}
		let healthy = census_json(Limits::summary());
		for key in ["lists_total", "list_bytes", "list_references", "skipped"] {
			assert_eq!(
				degraded[key], healthy[key],
				"`{key}` needs no owner graph, so it should read the same either way"
			);
		}
	}

	#[test]
	fn the_base_size_legend_hands_back_numbers_not_strings() {
		// The one place the exact-string rule does not apply, so pin it: a
		// consumer that ran `text2num()` on these would work by accident, and a
		// consumer that did not would break the day this changed shape.
		let legend = decode(&json::ok("base_sizes", base_sizes_payload(1687)));
		assert_eq!(legend["kind"], "base_sizes");
		let rows = legend["sizes"].as_array().expect("sizes is an array");
		assert!(!rows.is_empty());
		for row in rows {
			assert!(
				row["bytes"].is_number(),
				"{} came back as {:?}",
				row["label"],
				row["bytes"]
			);
			assert!(row["label"].is_string());
		}
	}

	#[test]
	fn the_legend_charges_the_client_by_build() {
		let client_bytes = |build| {
			decode(&json::ok("base_sizes", base_sizes_payload(build)))["sizes"]
				.as_array()
				.expect("sizes is an array")
				.iter()
				.find(|row| row["label"] == "/client")
				.expect("the legend lists /client")["bytes"]
				.as_u64()
				.expect("a number")
		};
		assert!(
			client_bytes(1687) > client_bytes(1682),
			"1684 grew the client struct, and the export is the only thing telling a consumer so"
		);
	}

	#[test]
	fn bytes_and_ids_are_strings() {
		// The whole reason this module exists: DM's `json_decode` is exact only
		// to 2^24, so a plain number here would round a list id into a
		// different list. Strings survive the trip; the caller decides when
		// to `text2num`.
		let parsed = census_json(Limits::summary());
		for pointer in [
			"/total_instances",
			"/total_self_bytes",
			"/list_bytes",
			"/lists_total",
			"/var_bytes",
			"/types/0/count",
			"/types/0/self_bytes",
			"/lists/0/list_id",
			"/lists/0/bytes",
			"/lists/0/length",
			"/vars/0/count",
			"/retained/shared_bytes",
			"/footer/table_pointer_bytes",
			"/footer/storage/0/bytes",
			"/footer/storage/0/count",
		] {
			let value = parsed.pointer(pointer).expect(pointer);
			assert!(value.is_string(), "{pointer} is {value}, wanted a string");
		}
		// ...and the small structural fields stay numbers, so a consumer can
		// sort and compare them without parsing first.
		for pointer in ["/lists/0/ref_count", "/lists/0/assoc_nodes"] {
			assert!(
				parsed.pointer(pointer).expect(pointer).is_number(),
				"{pointer} should stay a number"
			);
		}
		// Exact, not merely stringly typed: the biggest list in the sample
		// world is 6144 slots plus the 24-byte header.
		let (census, _) = fixture();
		let (_, biggest) = report::top_lists(&census, Sizing::True, 1)
			.next()
			.expect("the sample world has lists");
		assert_eq!(
			parsed["lists"][0]["bytes"].as_str().unwrap(),
			biggest.bytes(Sizing::True).to_string()
		);
	}

	#[test]
	fn json_and_text_agree_on_the_top_rows() {
		// Both reports go through `report::top_lists`, and this is what that
		// sharing buys. If they ever cut at different rows, or order them
		// differently, comparing a JSON census against the text one - which is
		// how anyone would debug this crate - would quietly compare two
		// different things.
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let limit = crate::report::DEFAULT_LIMIT;

		let text = report::format_lists(
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			limit,
		);
		let text_owners: Vec<&str> = text
			.lines()
			// The grouped section is indented the same way and comes last, so cut
			// at its heading rather than scraping its rows as if they were lists.
			.take_while(|line| !line.starts_with(report::LIST_GROUPS_HEADING))
			.filter(|line| line.starts_with('\t'))
			.map(|line| {
				line.trim_start()
					.split("  ")
					.next()
					.expect("an owner label")
			})
			.collect();

		let payload = lists_payload(
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			limit,
		);
		let json_owners: Vec<&str> = payload.lists.iter().map(|row| row.owner.as_str()).collect();

		assert_eq!(text_owners, json_owners);
		assert_eq!(
			payload.header.orphan_lists, 2,
			"lists 6 and 10 are held by nothing"
		);
		// The orphan is named the same way in both, rather than being dropped.
		assert!(json_owners.contains(&"list#6"));
	}

	#[test]
	fn the_grouped_view_rolls_nested_lists_onto_the_var_that_roots_them() {
		// The fixture's list 3 hangs off `/datum/reagents::reagent_list`, with
		// lists 4 and 5 nested under it. The per-list rows show three separate
		// entries; the whole point of the grouped view is that they are one
		// var's cost.
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let payload = lists_payload(
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			40,
		);

		let row = payload
			.list_groups
			.iter()
			.find(|r| pair(r) == "/datum/reagents::reagent_list")
			.expect("the reagents var should have a row");
		assert_eq!(row.typepath, "/datum/reagents");
		assert_eq!(row.var, "reagent_list");
		assert!(
			row.lists > row.direct_lists,
			"nested lists should push the rollup past the instance count: {row:?}"
		);
		assert_eq!(
			payload.header.groups_total,
			payload.list_groups.len(),
			"nothing was truncated at this limit"
		);
		assert!(!payload.list_groups_truncated);

		// Sorted biggest-first, same as every other section.
		let bytes: Vec<u64> = payload.list_groups.iter().map(|r| r.bytes).collect();
		let mut sorted = bytes.clone();
		sorted.sort_unstable_by(|a, b| b.cmp(a));
		assert_eq!(bytes, sorted);
	}

	#[test]
	fn the_empty_view_is_ordered_by_count_rather_than_by_bytes() {
		// The whole reason `empty_groups` is its own array. Ordered by bytes,
		// `status_effects` - two empties, one of them still holding a 32-slot
		// vector - would sit below vars whose *non-empty* lists are far bigger.
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let payload = lists_payload(
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			40,
		);

		let counts: Vec<u64> = payload.empty_groups.iter().map(|r| r.empty_rank).collect();
		let mut sorted = counts.clone();
		sorted.sort_unstable_by(|a, b| b.cmp(a));
		assert_eq!(counts, sorted, "most empties first");
		// The shipped rank has to be the one the ordering used, or a panel
		// re-sorting on it lands somewhere else than the array it was handed.
		assert!(
			payload
				.empty_groups
				.iter()
				.all(|r| r.empty_rank == r.empty_direct.max(r.empty_lists))
		);

		let top = payload.empty_groups.first().expect("two vars hold empties");
		assert_eq!(pair(top), "/mob/living/carbon/human::status_effects");
		assert_eq!(top.empty_direct, 2);
		assert_eq!(top.empty_capacity, 16, "list 8 kept a vector remnant");
		assert_eq!(top.empty_bytes, 2 * LIST_BASE + 8 * 16);

		// Every row here holds at least one, rather than trailing zeroes.
		assert!(payload.empty_groups.iter().all(|r| r.empty_direct > 0));
		assert!(!payload.empty_groups_truncated);
	}

	#[test]
	fn a_var_whose_empties_are_all_nested_still_ranks_by_how_many() {
		// The case ranking on `empty_direct` alone gets wrong: `holder` owns
		// one list, and that list is full of empties. Every empty hangs off
		// the *list*, so `empty_direct` is 0 - and this is still the row
		// someone hunting empty lists wants above a var with a single direct
		// one.
		let (mut census, mut edges) = fixture();
		const T_HOLDER: u32 = 90;
		const S_GRID: u32 = 190;
		const PARENT: u32 = 500;

		census.lists.add(list(PARENT, 6, 8, 1, 0));
		edges.push(OwnerEdge {
			site: OwnerSite::Var {
				kind: HolderKind::Datum,
				holder_id: 7,
				type_id: T_HOLDER,
				var_name_id: S_GRID,
			},
			list_id: PARENT,
		});
		for i in 0..6u32 {
			census.lists.add(empty_list(PARENT + 1 + i, 0, 1));
			edges.push(OwnerEdge {
				site: OwnerSite::ListIndex {
					parent: PARENT,
					index: i,
				},
				list_id: PARENT + 1 + i,
			});
		}

		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let payload = lists_payload(
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			40,
		);

		let top = payload.empty_groups.first().expect("rows exist");
		assert_eq!(
			pair(top),
			"?type_90::?var_190",
			"the nested row ranks first"
		);
		assert_eq!(top.empty_direct, 0, "nothing hangs off the var itself");
		assert_eq!(top.empty_lists, 6);
		// And the rows that only `empty_direct` can see must not vanish.
		assert!(
			payload
				.empty_groups
				.iter()
				.any(|r| pair(r) == "/datum/reagents::reagent_list"),
			"a directly-held empty still has a row"
		);
	}

	#[test]
	fn the_empty_columns_stay_independent_of_the_rollup_on_a_shared_row() {
		// `/datum/reagents::reagent_list` holds list 3 (12 elements, with two
		// more nested under it) *and* the empty list 7. A row that let one set
		// of columns leak into the other would be wrong in both directions.
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let payload = lists_payload(
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			40,
		);

		let row = payload
			.empty_groups
			.iter()
			.find(|r| pair(r) == "/datum/reagents::reagent_list")
			.expect("the reagents var holds an empty too");
		assert_eq!(row.empty_direct, 1, "only list 7 is empty");
		assert_eq!(row.empty_bytes, LIST_BASE, "a bare empty is header only");
		assert_eq!(row.empty_capacity, 0);
		assert!(row.elements > 0, "its non-empty list still has contents");
		assert!(row.bytes > row.empty_bytes);
	}

	#[test]
	fn the_empty_header_counts_every_pair_not_the_shipped_page() {
		// `empty_attributed` is summed over the whole map on purpose: derived
		// from a capped array instead, a truncated page would make the "held by
		// no named var" gap look like a coverage failure that is not there.
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let retained = attributed(&census, &paths);
		let one_row = lists_payload(&census, &paths, &retained, &resolver(), Sizing::True, 1);
		let every_row = lists_payload(&census, &paths, &retained, &resolver(), Sizing::True, 40);

		assert_eq!(
			one_row.header.empty_attributed, every_row.header.empty_attributed,
			"the header must not move when the page shrinks"
		);
		// Three of the fixture's four empties hang off a named var; list 10 is
		// reached by nothing, so the gap is real and non-zero.
		assert_eq!(one_row.header.empty_attributed, 3);
		assert_eq!(one_row.header.counts.skipped.empty, 4);
	}

	#[test]
	fn the_empty_header_prices_capacity_apart_from_headers() {
		// "Holds nothing" reads as "costs nothing". These are the keys that say
		// otherwise, and the split is what tells a bare empty apart from one
		// still sitting on a vector someone could release.
		let (census, _) = fixture();
		let empty = census.empty_stats();

		assert_eq!(empty.count, 4);
		assert_eq!(empty.with_capacity, 1, "only list 8 kept its vector");
		assert_eq!(empty.capacity_slots, 16);
		assert_eq!(empty.capacity_bytes, 8 * 16);
		assert_eq!(empty.bytes, 4 * LIST_BASE + 8 * 16);
		assert_eq!(
			empty.count,
			census.list_skips().empty,
			"the two passes have to agree about what an empty list is"
		);
	}

	#[test]
	fn the_grouped_view_says_what_it_could_not_charge_to_a_row() {
		// Rows that sum to less than the total, with nothing saying where the
		// rest went, read as a complete accounting when they are not.
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let payload = lists_payload(
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			40,
		);

		let charged: u64 = payload.list_groups.iter().map(|r| r.bytes).sum();
		let u = &payload.unattributed;
		assert_eq!(
			charged + u.unattributed_bytes,
			payload.header.counts.list_bytes,
			"every byte is either on a row or in a named give-up bucket"
		);
		assert_eq!(
			u.unattributed_bytes,
			u.shared_bytes + u.global_bytes + u.alist_bytes + u.orphan_bytes + u.deep_bytes
		);
		assert!(u.orphan_bytes > 0, "list 6 is held by nothing");
	}

	#[test]
	fn an_orphan_is_tagged_as_one_rather_than_guessed_at() {
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let payload = lists_payload(
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			40,
		);
		let by_id = |id: u32| {
			payload
				.lists
				.iter()
				.find(|row| row.list_id == id)
				.unwrap_or_else(|| panic!("list {id} should be in the report"))
		};
		assert_eq!(by_id(6).owner_site, "orphan");
		assert_eq!(by_id(1).owner_site, "var");
		assert_eq!(by_id(2).owner_site, "global");
		assert_eq!(by_id(4).owner_site, "list_index");
		assert_eq!(by_id(5).owner_site, "list_assoc");
	}

	#[test]
	fn jsonl_rows_match_the_returned_rows() {
		// The file path and the DM path have to describe the same heap. They
		// run through different writers, so nothing but this test says so.
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");

		let mut buf = Vec::new();
		let rows = dump_lists(
			&mut buf,
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			usize::MAX,
		)
		.expect("a Vec cannot fail");
		assert_eq!(rows, census.lists.live() as u64);

		let text = String::from_utf8(buf).expect("every writer emits UTF-8");
		let mut lines = text.lines();
		let header = decode(lines.next().expect("line 1 is the header"));
		assert_eq!(header["kind"], "lists");
		assert_eq!(header["lists_total"], census.lists.live().to_string());
		assert!(
			header.get("lists").is_none(),
			"the header carries totals only - the rows are the lines after it"
		);

		let dumped: Vec<Value> = lines.map(decode).collect();
		let returned = lists_payload(
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			40,
		);

		// A dump carries both sections, tagged by `row` the same way a census
		// dump tags its three - so split on the tag rather than assuming the
		// file is nothing but list rows.
		let list_lines: Vec<&Value> = dumped.iter().filter(|l| l["row"] == "list").collect();
		assert_eq!(list_lines.len(), returned.lists.len());
		// Matched on `list_id` rather than zipped, because the two paths order
		// their rows differently on purpose: a dump goes in list-id order and
		// allocates nothing, while a capped report ranks biggest-first out of a
		// bounded heap. Same lists, same values per list, different sequence -
		// see `report::top_lists`. Zipping them was what made this test read as
		// "the orders agree", which was never the property worth having.
		let dumped_ids: Vec<u32> = list_lines
			.iter()
			.map(|l| {
				l["list_id"]
					.as_str()
					.expect("ids are stringly typed - see the row struct")
					.parse()
					.expect("a numeric id")
			})
			.collect();
		for row in &returned.lists {
			let at = dumped_ids
				.iter()
				.position(|id| *id == row.list_id)
				.unwrap_or_else(|| panic!("list {} is missing from the dump", row.list_id));
			assert_eq!(list_lines[at]["owner"], row.owner);
			assert_eq!(list_lines[at]["bytes"], row.bytes.to_string());
		}
		assert!(
			dumped_ids.windows(2).all(|w| w[0] < w[1]),
			"the dump is in list-id order: {dumped_ids:?}"
		);

		let group_lines: Vec<&Value> = dumped.iter().filter(|l| l["row"] == "list_group").collect();
		assert_eq!(group_lines.len(), returned.list_groups.len());
		for (line, row) in group_lines.iter().zip(&returned.list_groups) {
			assert_eq!(line["typepath"], row.typepath);
			assert_eq!(line["var"], row.var);
			assert_eq!(line["bytes"], row.bytes.to_string());
		}
		assert_eq!(
			dumped.len(),
			list_lines.len() + group_lines.len(),
			"every line is one of the two kinds"
		);
	}

	#[test]
	fn a_census_dump_tags_each_row_with_its_section() {
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let retained = crate::retained::attribute(&census.lists, &paths, Sizing::True)
			.expect("8k slots always fit");

		let mut buf = Vec::new();
		dump_census(
			&mut buf,
			&census,
			&paths,
			&retained,
			&resolver(),
			Sizing::True,
		)
		.expect("a Vec cannot fail");

		let text = String::from_utf8(buf).expect("every writer emits UTF-8");
		let mut counts: FxHashMap<String, usize> = FxHashMap::default();
		for line in text.lines().skip(1) {
			let row = decode(line);
			*counts
				.entry(
					row["row"]
						.as_str()
						.expect("every row is tagged")
						.to_string(),
				)
				.or_default() += 1;
		}
		assert_eq!(counts["type"], census.by_type.len());
		assert_eq!(counts["list"], census.lists.live());
		assert_eq!(counts["var"], census.var_histogram.len());
	}

	#[test]
	fn a_dump_survives_a_real_file_round_trip() {
		// The in-memory tests above write into a `Vec`, which cannot
		// short-write and cannot fail to flush. This one goes through
		// `crate::to_file` - the same `File::create` + `BufWriter` +
		// explicit-flush path a DM caller takes - and reads the bytes back
		// off disk, because a truncated file is the failure mode that would
		// otherwise look exactly like success.
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let retained = crate::retained::attribute(&census.lists, &paths, Sizing::True)
			.expect("8k slots always fit");

		let path = std::env::temp_dir().join("byond_memprofile_census_roundtrip.jsonl");
		let path = path.to_str().expect("a UTF-8 temp path");
		let rows = crate::to_file(path, |out| {
			dump_census(out, &census, &paths, &retained, &resolver(), Sizing::True)
		})
		.expect("the temp directory is writable");

		let text = std::fs::read_to_string(path).expect("the file exists");
		let lines: Vec<&str> = text.lines().collect();
		assert_eq!(
			lines.len() as u64,
			rows + 1,
			"every row reached the disk, plus the header"
		);
		for line in &lines {
			decode(line);
		}
		let header = decode(lines[0]);
		assert_eq!(header["kind"], "census");
		assert_eq!(
			header["total_instances"],
			census.total_instances().to_string()
		);
		let _ = std::fs::remove_file(path);
	}

	#[test]
	fn a_short_dump_says_so_in_its_receipt() {
		// A file path lifts the string ceiling but still honours an explicit
		// row count, so a dump can be short. Reporting only the rows written
		// would make a partial file read exactly like a complete one - the
		// same failure `memprofile_byond_compat` exists to catch elsewhere.
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let total = census.lists.live() as u64;

		let mut buf = Vec::new();
		let rows = dump_lists(
			&mut buf,
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			2,
		)
		.expect("a Vec cannot fail");
		assert_eq!(rows, 2);

		let short = decode(&json::ok(
			"lists",
			json::Receipt::new("x.jsonl", rows, total),
		));
		assert_eq!(short["rows"], "2");
		assert_eq!(short["total"], total.to_string());
		assert_eq!(short["truncated"], Value::Bool(true));

		let whole = decode(&json::ok(
			"lists",
			json::Receipt::new("x.jsonl", total, total),
		));
		assert_eq!(whole["truncated"], Value::Bool(false));
	}

	#[test]
	fn control_characters_survive() {
		// A var name is a BYOND string read raw. `datum_refscanner` shipped a
		// hand-rolled escaper that turned one of these into invalid JSON and
		// crashed `json_decode` server-side; nothing here builds JSON by hand,
		// and this is the test that keeps it that way.
		let nasty = "weird\"name\nwith\ttabs\\and\u{1}control";
		let mut census = Census::default();
		census.var_histogram.insert(7, 3);
		let named = crate::resolve::Pair {
			string: |id: u32| (id == 7).then(|| nasty.to_string()),
			typepath: |_: u32| None,
		};

		let parsed = decode(&json::ok(
			"var_histogram",
			vars_payload(&census, &named, 40),
		));
		assert_eq!(parsed["vars"][0]["name"], nasty);
	}

	#[test]
	fn an_unresolvable_name_falls_back_rather_than_vanishing() {
		let mut census = Census::default();
		census.var_histogram.insert(998, 1);
		census.by_type.insert(999, TypeTotals {
			count: 2,
			self_bytes: 0,
		});
		let none = nothing_resolves();

		let vars = decode(&json::ok("var_histogram", vars_payload(&census, &none, 40)));
		assert_eq!(vars["vars"][0]["name"], "?var_998");

		let (types, _) = type_rows(&census, &none, 40);
		assert_eq!(types[0].typepath, "?type_999");
	}

	#[test]
	fn a_counted_but_uncosted_type_is_flagged_rather_than_reading_as_free() {
		// `"self_bytes": "0"` against a live count means "nothing charged
		// this", not "this costs nothing". The text report writes `not
		// costed`; here it is a flag.
		//
		// Built locally rather than off the sample world: area and client were
		// the last two kinds without a traced base size and got theirs on
		// 2026-08-02, so no row of a real Windows census is uncosted any
		// more. The flag still has to work for whatever kind is next.
		let mut c = Census {
			bytes_available: true,
			..Census::default()
		};
		c.by_type.insert(7, TypeTotals {
			count: 12,
			self_bytes: 0,
		});
		c.by_type.insert(8, TypeTotals {
			count: 3,
			self_bytes: 240,
		});
		let (rows, _) = type_rows(&c, &nothing_resolves(), 40);

		let uncosted = rows.iter().find(|r| r.count == 12).expect("the zero row");
		assert_eq!(uncosted.self_bytes, 0);
		assert!(!uncosted.costed);

		let costed = rows.iter().find(|r| r.count == 3).expect("the charged row");
		assert!(costed.costed);
	}

	#[test]
	fn the_sample_worlds_areas_and_clients_carry_real_byte_figures() {
		// Guards the fixture itself. It said `0` for both until their base
		// sizes were traced, which is what put a `not costed` row in the
		// README sample.
		let parsed = census_json(Limits::summary());
		let types = parsed["types"].as_array().expect("an array");
		for path in ["/area/station/hallway", "/client (no typepath)"] {
			let row = types
				.iter()
				.find(|row| row["typepath"] == path)
				.unwrap_or_else(|| panic!("the sample world has {path}"));
			assert_eq!(row["costed"], Value::Bool(true), "{path}");
			assert_ne!(row["self_bytes"], "0", "{path}");
		}
	}

	#[test]
	fn truncation_is_reported_rather_than_silent() {
		// A consumer that cannot tell "these are all the lists" from "these are
		// the first two" will draw a chart that is quietly wrong.
		let (census, edges) = fixture();
		let paths = resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");

		let capped = lists_payload(
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			2,
		);
		assert!(capped.lists_truncated);
		assert_eq!(capped.lists.len(), 2);
		assert_eq!(capped.header.counts.lists_total, census.lists.live());

		let whole = lists_payload(
			&census,
			&paths,
			&attributed(&census, &paths),
			&resolver(),
			Sizing::True,
			usize::MAX,
		);
		assert!(!whole.lists_truncated);
	}

	#[test]
	fn a_diff_carries_before_after_and_the_change() {
		let before = Snapshot {
			by_type: [(1, TypeTotals {
				count: 400,
				self_bytes: 11_200,
			})]
			.into_iter()
			.collect(),
			list_count: 100,
			list_bytes: 5_000,
			appearances: None,
		};
		let after = Snapshot {
			by_type: [(1, TypeTotals {
				count: 90_000,
				self_bytes: 2_520_000,
			})]
			.into_iter()
			.collect(),
			list_count: 250,
			list_bytes: 4_000,
			appearances: None,
		};
		let diff = crate::snapshot::diff(&before, &after);
		let parsed = decode(&json::ok(
			"diff",
			diff_payload(Some(&diff), &resolver(), 40),
		));

		assert_eq!(parsed["no_baseline"], Value::Bool(false));
		assert_eq!(parsed["list_count_change"], "150");
		// Signed and negative, and still a string - DM has no 64-bit integer.
		assert_eq!(parsed["list_bytes_change"], "-1000");
		let row = &parsed["types"][0];
		assert_eq!(row["count_before"], "400");
		assert_eq!(row["count_after"], "90000");
		assert_eq!(row["count_change"], "89600");
		assert_eq!(row["bytes_change"], "2508800");
	}

	#[test]
	fn a_type_that_vanished_reports_a_negative_change() {
		let delta = TypeDelta {
			type_id: test_world::T_REAGENT,
			count_before: 10,
			count_after: 0,
			bytes_before: 680,
			bytes_after: 0,
		};
		let row = diff_row(&delta, &resolver());
		assert_eq!(row.typepath, "/datum/reagent");
		assert_eq!(row.count_change, -10);
		assert_eq!(row.bytes_change, -680);
	}
}
