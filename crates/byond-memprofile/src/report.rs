//! Turning a census into something readable.
//!
//! Resolution is injected everywhere as a [`crate::resolve::Resolver`]: the
//! formatting is pure and unit-tested against fake tables, and
//! `resolve::Live` is the one implementation that reads BYOND.
//!
//! Every section here is a `write_*` streaming into a caller's sink, with a
//! `format_*` twin that runs it into a buffer. [`format_full`] runs all of them
//! into **one** buffer - each section used to be built as its own `String` and
//! copied in, so the whole report existed twice at the moment it was largest.

// Both `Write`s, anonymously. Every `write!` here picks by receiver: the sinks
// are `io::Write`, the reusable name buffers are `String`, which is
// `fmt::Write` and cannot fail - hence the `let _ =` on those few.
use std::{collections::BinaryHeap, fmt::Write as _, io::Write};

use byond_heap::walk::HolderKind;

use crate::{
	bytes::{IMAGE_BASE_VERIFIED, Sizing},
	census::{Census, ListEntry, ListsIter},
	owners::{self, OwnerPaths, PathScratch},
	resolve::{Resolver, type_name_into},
	retained::{Retained, VarKey, VarTotals},
	snapshot::Diff,
};

/// Run a section writer into a buffer and hand back the text.
///
/// Every `format_*` here is this over its `write_*` twin. The writers are the
/// real ones: [`format_full`] runs all of them into a single buffer, where each
/// section used to be built as its own owned `String` and then copied in - the
/// whole report materialised twice, on a path whose whole problem is that it is
/// already too big to hand to DM.
///
/// `Vec<u8>` rather than `String` because the lists section streams to a file
/// through [`std::io::Write`], and one sink type for every section beats an
/// adapter between two. `String::from_utf8` validates but does not copy, so the
/// buffer is handed over rather than duplicated.
fn collect(body: impl FnOnce(&mut Vec<u8>) -> std::io::Result<()>) -> String {
	let mut buf = Vec::new();
	body(&mut buf).expect("writing to a Vec cannot fail");
	String::from_utf8(buf).expect("every formatter emits UTF-8")
}

/// What this census does **not** account for. Printed with every total, because
/// a number that looks like a full accounting but silently excludes half the
/// heap is worse than no number.
///
/// Each table can fail to resolve independently on a given build.
pub(crate) fn exclusions(census: &Census) -> String {
	let mut parts: Vec<&str> = Vec::new();
	if !census.turfs_walked {
		parts.push("turf storage");
	}
	if !census.alists_walked {
		parts.push("alist storage");
	}
	if census.strings.is_none() {
		parts.push("the string table");
	}
	parts.push("the map");
	parts.push("the misc/id array");
	if census.appearances.is_none() {
		parts.push("appearances");
	}
	if !census.suspended_walked {
		parts.push("suspended proc frames");
	}
	if !census.client_waits_walked {
		parts.push("procs waiting on a reply");
	}
	parts.push("running or queued procs");
	join_and(&parts)
}

/// `["a", "b", "c"]` -> `"a, b, and c"`. Matches the hand-written list this
/// replaced, so the footer's wording did not change shape - only its length.
fn join_and(parts: &[&str]) -> String {
	match parts {
		[] => String::new(),
		[only] => (*only).to_string(),
		_ => {
			let (last, rest) = parts.split_last().expect("non-empty, matched above");
			format!("{}, and {last}", rest.join(", "))
		}
	}
}

/// Storage classes that can hold a list reference but that the walk does not
/// visit, so a list held *only* there is reported as an orphan.
///
/// Enumerated rather than hand-waved, because "either a leak or a blind spot"
/// is not an actionable sentence. Confirmed against 516.1669 Windows; see the
/// crate README for addresses and the ranking.
///
/// Turf var blocks, alist trees and waiting procs are walked only where the
/// census recipes resolve, so [`orphan_sources`] adds them back when they did
/// not. Parked frames are walked whole, callees included; what is left is the
/// running call chain and the native state BYOND keeps for it on
/// `proc_queue_head`, neither of which outlives the call that holds it.
pub const ORPHAN_SOURCES: &str = "running or queued proc frames, or a /pointer or /callee ref";

/// [`ORPHAN_SOURCES`], plus whichever of the census-only classes did not
/// actually run on this build.
///
/// The gap is real again on a build where the signatures fail, and for any
/// caller that did not opt into the census recipe list - so the disclosure has
/// to follow the run rather than the source tree.
pub(crate) fn orphan_sources(census: &Census) -> String {
	let mut out = String::new();
	if !census.turfs_walked {
		out.push_str("turf var blocks, ");
	}
	if !census.alists_walked {
		out.push_str("alist trees, ");
	}
	if !census.client_waits_walked {
		out.push_str("procs waiting on a reply, ");
	}
	out.push_str(ORPHAN_SOURCES);
	out
}

/// Rows past this are cut. A tgstation world has thousands of typepaths and
/// nobody reads past the top of the list.
///
/// `pub(crate)` so `lib.rs` can use the same bound for
/// `memprofile_var_histogram` and `memprofile_diff` - those exports used to
/// pass `usize::MAX`, which is bounded in practice (a world has thousands of
/// typepaths and var names, not millions) but had no reason to stay unbounded
/// once `memprofile_lists` needed a real limit next to it.
pub(crate) const DEFAULT_LIMIT: usize = 40;

pub(crate) fn human(bytes: u64) -> String {
	const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
	let mut value = bytes as f64;
	let mut unit = 0;
	while value >= 1024.0 && unit < UNITS.len() - 1 {
		value /= 1024.0;
		unit += 1;
	}
	if unit == 0 {
		format!("{bytes} B")
	} else {
		format!("{value:.2} {}", UNITS[unit])
	}
}

/// Typepaths in report order: `(type_id, count, self_bytes)`, biggest first.
///
/// Shared with [`crate::json`] rather than sorted twice. Two formatters that
/// each sort "biggest first" their own way is exactly how a JSON export and a
/// text export come to disagree about which row is row one.
pub(crate) fn sorted_types(census: &Census) -> Vec<(u32, u64, u64)> {
	let mut rows: Vec<(u32, u64, u64)> = census
		.by_type
		.iter()
		.map(|(id, t)| (*id, t.count, t.self_bytes))
		.collect();
	// By bytes when we have them, else by count - sorting by a column of zeroes
	// would just print in hash order.
	if census.bytes_available {
		rows.sort_unstable_by(|a, b| b.2.cmp(&a.2).then(b.1.cmp(&a.1)).then(a.0.cmp(&b.0)));
	} else {
		rows.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
	}
	rows
}

/// Var names in report order: `(var_name_id, rows)`, most rows first.
pub(crate) fn sorted_vars(census: &Census) -> Vec<(u32, u64)> {
	let mut rows: Vec<(u32, u64)> = census
		.var_histogram
		.iter()
		.map(|(id, n)| (*id, *n))
		.collect();
	rows.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
	rows
}

/// Retained typepaths in report order: `(type_id, bytes)`, biggest first.
pub(crate) fn sorted_retained(retained: &Retained) -> Vec<(u32, u64)> {
	let mut rows: Vec<(u32, u64)> = retained.by_type.iter().map(|(id, b)| (*id, *b)).collect();
	rows.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
	rows
}

/// Requested-row count above which [`top_lists`] stops ranking.
///
/// Ranking `n` rows costs `n` heap entries, so the cap on how many rows a
/// caller can ask for *is* the cap on how much memory ranking takes: 65,536
/// rows is about 1.5 MB, and it is 1.5 MB whether the world holds ten lists or
/// four million. Every capped caller is comfortably under it - the no-file text
/// ceiling is 25,000 rows, the JSON one 8,000, and an uncapped report is 40 -
/// so in practice this only ever catches a caller asking for a dump.
///
/// A constant rather than the `usize::MAX` `"all"` produces, because a file
/// target honours an explicit count as-is (see `parse_list_args`), so
/// `memprofile_lists(4000000, "data/lists.txt")` is a dump written as a number
/// and would otherwise rank four million rows.
pub(crate) const RANKED_ROW_CEILING: usize = 65_536;

/// One list in the bounded top-K heap.
///
/// Carries `bytes` precomputed rather than calling `ListEntry::bytes` inside
/// the comparison, which the old full sort did twice per compare across tens of
/// millions of compares.
///
/// **Its `Ord` is deliberately the reverse of report order**, so that
/// `BinaryHeap`'s max is the row nearest the cut and `pop` evicts the worst row
/// kept. That also makes `into_sorted_vec` - which sorts ascending - hand back
/// report order directly, with no second reversal.
///
/// `PartialEq` compares ids alone where `Ord` compares all three fields. The
/// two agree because [`crate::census::Lists::iter`] yields each id exactly
/// once, so no two rows here can share one - equal ids means the same row.
pub(crate) struct Ranked<'a> {
	bytes: u64,
	length: u32,
	id: u32,
	entry: &'a ListEntry,
}

impl Ord for Ranked<'_> {
	fn cmp(&self, other: &Self) -> std::cmp::Ordering {
		// Report order is bytes descending, then length descending, then id
		// ascending. Each arm here is that comparison flipped.
		other
			.bytes
			.cmp(&self.bytes)
			.then(other.length.cmp(&self.length))
			.then(self.id.cmp(&other.id))
	}
}

impl PartialOrd for Ranked<'_> {
	fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
		Some(self.cmp(other))
	}
}

impl PartialEq for Ranked<'_> {
	fn eq(&self, other: &Self) -> bool {
		self.id == other.id
	}
}

impl Eq for Ranked<'_> {}

/// What [`top_lists`] hands back, on either of its two contracts.
pub(crate) enum TopLists<'a> {
	/// A real limit: fully ordered, biggest first, out of a bounded heap.
	Ranked(std::vec::IntoIter<Ranked<'a>>),
	/// A dump: the inventory itself, in list-id order, allocating nothing.
	InOrder(ListsIter<'a>),
}

impl<'a> Iterator for TopLists<'a> {
	type Item = (u32, &'a ListEntry);

	fn next(&mut self) -> Option<Self::Item> {
		match self {
			Self::Ranked(rows) => rows.next().map(|row| (row.id, row.entry)),
			Self::InOrder(lists) => lists.next(),
		}
	}
}

/// Lists to report, on one of two contracts depending on `limit`.
///
/// **A real limit** (at most [`RANKED_ROW_CEILING`]) gets a fully ordered
/// top-K - biggest bytes first, ties on length then id - out of a heap holding
/// at most `limit` rows. That is what the text report and the JSON summary
/// read, and their output is unchanged. Collecting every list first to print
/// forty rows cost 32 MB on a four-million-list world; the heap for those forty
/// rows is under a kilobyte.
///
/// **A dump** (anything larger) gets the inventory in list-id order and
/// allocates nothing at all. Ranking it would mean holding a row per list,
/// which is the allocation this whole path exists to avoid - and the dump is
/// one JSON object per line, so whatever reads it back can sort on a machine
/// with memory to spare. The `limit` is not applied on this path: asking for
/// more rows than the ceiling means asking for all of them.
///
/// The two contracts differ in *order*, never in *content*: a ranked call
/// yields the true top `limit`, a dump yields every live list exactly once.
/// Both skip empty table slots, because both go through
/// [`crate::census::Lists::iter`].
///
/// Shared with [`crate::json`] for the same reason [`sorted_types`] is.
pub(crate) fn top_lists(census: &Census, sizing: Sizing, limit: usize) -> TopLists<'_> {
	if limit > RANKED_ROW_CEILING {
		return TopLists::InOrder(census.lists.iter());
	}
	if limit == 0 {
		return TopLists::Ranked(Vec::new().into_iter());
	}

	// Exact, so the heap never doubles, and bounded twice over: by the ceiling
	// above and by the world. This is the one infallible allocation on the
	// path, and it is in the same size class as the `format!` calls below
	// rather than in the class of the world-sized arrays `dense` and `paged`
	// exist for.
	let mut heap: BinaryHeap<Ranked<'_>> =
		BinaryHeap::with_capacity(limit.min(census.lists.live()) + 1);
	for (id, entry) in census.lists.iter() {
		let row = Ranked {
			bytes: entry.bytes(sizing),
			length: entry.length,
			id,
			entry,
		};
		// Once the heap is full its max is the row nearest the cut, so anything
		// worse than that can never make the report - skipping those turns most
		// of the walk into one comparison per list instead of a push and a
		// pop.
		if heap.len() == limit && heap.peek().is_some_and(|worst| row >= *worst) {
			continue;
		}
		heap.push(row);
		if heap.len() > limit {
			heap.pop();
		}
	}
	// Ascending in heap order, which is report order - see `Ranked`'s `Ord`.
	TopLists::Ranked(heap.into_sorted_vec().into_iter())
}

/// Feature 1: instance counts and bytes per typepath, biggest first.
pub fn write_type_breakdown<W: Write>(
	out: &mut W,
	census: &Census,
	resolver: &impl Resolver,
	limit: usize,
) -> std::io::Result<()> {
	let rows = sorted_types(census);

	writeln!(
		out,
		"instances: {} live, {} typepaths",
		census.total_instances(),
		census.by_type.len()
	)?;
	if !census.bytes_available {
		writeln!(
			out,
			"# byte formulas are verified on Windows only - counts shown, bytes omitted"
		)?;
	}
	let shown = rows.len().min(limit);
	// One buffer for every row's name, cleared and refilled - the whole reason
	// the resolver appends rather than returning. Same pattern in every writer
	// below that names something per row.
	let mut name = String::new();
	for (type_id, count, bytes) in rows.iter().take(limit) {
		name.clear();
		type_name_into(&mut name, *type_id, resolver);
		if !census.bytes_available {
			writeln!(out, "\t{name}  {count} x")?;
			continue;
		}
		// Every costed instance has at least a base size, so zero bytes against
		// a non-zero count means a kind whose base was never traced. Area and
		// client were the last two and got theirs on 2026-08-02, which leaves
		// this branch as a guard against the next one rather than something
		// that fires today. Printing `0 B` would read as "these are free",
		// which is the exact impression the footer exists to prevent.
		if *bytes == 0 && *count > 0 {
			writeln!(out, "\t{name}  {count} x  not costed")?;
		} else {
			writeln!(out, "\t{name}  {count} x  {}", human(*bytes))?;
		}
	}
	if rows.len() > shown {
		writeln!(out, "\t... {} more typepaths", rows.len() - shown)?;
	}
	Ok(())
}

/// [`write_type_breakdown`], collected into a `String`.
pub fn format_type_breakdown(census: &Census, resolver: &impl Resolver, limit: usize) -> String {
	collect(|out| write_type_breakdown(out, census, resolver, limit))
}

/// Feature 4: which var names cost the most `VarArrayEntry` rows.
pub fn write_var_histogram<W: Write>(
	out: &mut W,
	census: &Census,
	resolver: &impl Resolver,
	limit: usize,
) -> std::io::Result<()> {
	let rows = sorted_vars(census);
	let total: u64 = rows.iter().map(|(_, n)| n).sum();
	writeln!(
		out,
		"var rows: {total} set away from their type default, {} B",
		total * crate::bytes::VAR_ENTRY_BYTES
	)?;
	let mut name = String::new();
	for (var_name_id, count) in rows.iter().take(limit) {
		name.clear();
		owners::push_var_name(&mut name, *var_name_id, resolver);
		writeln!(
			out,
			"\t{name}  {count} x  {}",
			human(count * crate::bytes::VAR_ENTRY_BYTES)
		)?;
	}
	if rows.len() > limit {
		writeln!(out, "\t... {} more var names", rows.len() - limit)?;
	}
	Ok(())
}

/// [`write_var_histogram`], collected into a `String`.
pub fn format_var_histogram(census: &Census, resolver: &impl Resolver, limit: usize) -> String {
	collect(|out| write_var_histogram(out, census, resolver, limit))
}

/// Feature 2: the payoff. Biggest lists, each named by who holds it.
///
/// Streams to `out` rather than building one `String` in memory. On a world
/// with millions of lists, `format_lists` used to hold the whole rendered
/// report twice - once here, once again when `byond_return` copied it into a
/// `CString` - which is the same shape of failure `owners::resolve_owner_paths`
/// had. [`format_lists`] is a thin wrapper for callers that still want a
/// `String`; [`crate::memprofile_lists`] writes straight to a file for a world
/// too big to hand back to DM at all.
pub fn write_lists<W: Write>(
	out: &mut W,
	census: &Census,
	paths: &OwnerPaths<'_>,
	retained: &Retained,
	resolver: &impl Resolver,
	sizing: Sizing,
	limit: usize,
) -> std::io::Result<()> {
	let orphans = owners::orphans(census.lists.iter().map(|(id, _)| id), paths).count();
	writeln!(
		out,
		"lists: {} live, {}",
		census.lists.live(),
		human(census.list_bytes(sizing))
	)?;
	if orphans > 0 {
		writeln!(
			out,
			"# {orphans} lists reached by no named root - a leak, or held only in: {}",
			orphan_sources(census)
		)?;
	}
	let skips = census.list_skips();
	// No `#` marker: an empty list is a normal list, and this line exists so a
	// reader can see that the large number below is not the failure count.
	//
	// It carries bytes because "holds nothing" reads as "costs nothing", and on
	// a real world this is one of the larger numbers in the report: 24 bytes of
	// header apiece, several hundred thousand times over.
	let empty = census.empty_stats();
	if empty.count > 0 {
		write!(
			out,
			"{} of them hold nothing, {}",
			empty.count,
			human(empty.bytes)
		)?;
		if empty.with_capacity > 0 {
			write!(
				out,
				" - {} still holding room for {} elements",
				empty.with_capacity, empty.capacity_slots
			)?;
		}
		writeln!(out)?;
	}
	// Spelled out per reason rather than summed. "N failed the sanity guards"
	// told a reader nothing they could act on, and hid the difference between a
	// slot caught mid-resize and one that is genuinely corrupt.
	for (count, why) in [
		(skips.no_vector, "claim a length but point at no storage"),
		(
			skips.over_capacity,
			"say they hold more than they have room for - mid-resize, or corrupt",
		),
		(
			skips.length_absurd,
			"report an impossible length (over 8 million)",
		),
	] {
		if count > 0 {
			writeln!(out, "# {count} lists {why} - contents not read")?;
		}
	}
	// Counted while writing rather than read off a collected `Vec`: `top_lists`
	// hands back an iterator so that the dump path never materialises one.
	//
	// The two buffers are the hot part of this loop. A four-million-row dump
	// renders one ownership path per row, and the `Vec<String>`-and-join form
	// that used to cost about ten allocations a row costs none at all once
	// these have grown to the longest path in the report.
	let mut shown = 0usize;
	let mut owner = String::new();
	let mut scratch = PathScratch::default();
	for (id, entry) in top_lists(census, sizing, limit) {
		shown += 1;
		owner.clear();
		if paths.contains(id) {
			owners::render_path_into(&mut owner, &mut scratch, id, paths, resolver);
		} else {
			let _ = write!(owner, "list#{id}");
		}
		writeln!(
			out,
			"\t{owner}  {} elems  {}",
			entry.length,
			human(entry.bytes(sizing))
		)?;
	}
	if census.lists.live() > shown {
		writeln!(out, "\t... {} more lists", census.lists.live() - shown)?;
	}
	// Both grouped sections off **one** copy of `retained.by_var`. They are two
	// orderings of the same rows - the second is a filtered subset of the first
	// - so collecting the map twice was pure waste.
	// `json::build::grouped_views` does the same thing for the same reason.
	let mut groups = sorted_var_groups(retained);
	write_list_groups(out, retained, &groups, resolver, limit)?;
	// Destructive: it drops every pair with no empties. Has to come second.
	retain_empty_groups(&mut groups);
	write_empty_groups(out, retained, &groups, empty.count, resolver, limit)?;
	Ok(())
}

/// Heading the grouped section starts with.
///
/// A const because its rows are indented exactly like the per-list ones above
/// them, so anything reading this report back has to cut on the heading to tell
/// the two apart.
pub const LIST_GROUPS_HEADING: &str = "lists by type var";

/// The same lists, rolled up by the var holding them.
///
/// Worth having in the text report too: the per-list rows above are capped and
/// sorted by size, so a var whose cost is spread over thousands of small lists
/// appears in neither the panel's page nor this one without it.
fn write_list_groups<W: Write>(
	out: &mut W,
	retained: &Retained,
	rows: &[(VarKey, VarTotals)],
	resolver: &impl Resolver,
	limit: usize,
) -> std::io::Result<()> {
	if retained.by_var.is_empty() {
		return Ok(());
	}
	writeln!(out, "{LIST_GROUPS_HEADING}: {} pairs", rows.len())?;
	let mut pair = String::new();
	for (key, totals) in rows.iter().take(limit) {
		push_var_pair(&mut pair, *key, resolver);
		writeln!(
			out,
			"\t{pair}  {} lists over {} instances  {} elems  {}",
			totals.lists,
			totals.direct_lists,
			totals.elements,
			human(totals.bytes)
		)?;
	}
	if rows.len() > limit {
		writeln!(out, "\t... {} more pairs", rows.len() - limit)?;
	}
	// Printed unconditionally when non-zero: rows that sum to less than the
	// total, with no line saying where the rest went, read as a complete
	// accounting when they are not.
	if retained.unattributed_bytes() > 0 {
		writeln!(
			out,
			"# {} could not be charged to any pair: {} shared, {} globals, {} alists, {} \
			 orphaned, {} too deeply nested",
			human(retained.unattributed_bytes()),
			human(retained.shared_bytes),
			human(retained.global_bytes),
			human(retained.alist_bytes),
			human(retained.orphan_bytes),
			human(retained.deep_bytes)
		)?;
	}
	Ok(())
}

/// `typepath::varname` - the label both grouped sections put in front of a row.
///
/// Clears `out` and refills it, so one buffer serves a whole section. The two
/// callers have to agree character for character: their rows are indented
/// identically and a reader tells the sections apart by their headings, so a
/// pair spelled two ways would look like two different vars.
///
/// The JSON group rows carry `typepath` and `var` as separate fields and no
/// joined form - see [`crate::json::rows::ListGroupRow`], which used to carry
/// this exact string as a third field that said nothing the other two did not.
fn push_var_pair(out: &mut String, key: VarKey, resolver: &impl Resolver) {
	out.clear();
	type_name_into(out, key.type_id, resolver);
	out.push_str("::");
	owners::push_var_name(out, key.var_name_id, resolver);
}

/// `type::var` pairs, biggest first. Ties broken on the key so two identical
/// captures print in the same order - see [`crate::json::build`], which sorts
/// the same way for the same reason.
#[must_use]
pub fn sorted_var_groups(retained: &Retained) -> Vec<(VarKey, VarTotals)> {
	let mut rows: Vec<(VarKey, VarTotals)> = retained
		.by_var
		.iter()
		.map(|(key, totals)| (*key, *totals))
		.collect();
	sort_var_groups(&mut rows);
	rows
}

/// [`sorted_var_groups`]'s ordering, applied to rows a caller already has.
///
/// Split out so the two grouped views can share one copy of `by_var` - see
/// [`retain_empty_groups`], and `json::build::lists_payload`, which is the
/// caller that wanted both orderings back to back and was collecting the whole
/// map twice to get them.
pub fn sort_var_groups(rows: &mut [(VarKey, VarTotals)]) {
	rows.sort_unstable_by(|a, b| {
		b.1.bytes
			.cmp(&a.1.bytes)
			.then_with(|| a.0.type_id.cmp(&b.0.type_id))
			.then_with(|| a.0.var_name_id.cmp(&b.0.var_name_id))
	});
}

/// Heading the empty section starts with.
///
/// A const for the same reason [`LIST_GROUPS_HEADING`] is: its rows are
/// indented exactly like the two sections above it, so anything reading this
/// report back has to cut on the heading to tell them apart.
pub const EMPTY_GROUPS_HEADING: &str = "empty lists by type var";

/// Which vars hold the empty lists.
///
/// Needed in the text report for the same reason [`write_list_groups`] is,
/// only more so: the per-list rows are sorted by size and capped, and a bare
/// empty list is the smallest row a world has, so *none* of them ever appear
/// above. Without this the text report can say a world has 300,000 empty lists
/// and nothing at all about where they are.
fn write_empty_groups<W: Write>(
	out: &mut W,
	retained: &Retained,
	rows: &[(VarKey, VarTotals)],
	empty_total: usize,
	resolver: &impl Resolver,
	limit: usize,
) -> std::io::Result<()> {
	if rows.is_empty() {
		return Ok(());
	}
	let attributed = retained.empty_attributed();
	writeln!(
		out,
		"{EMPTY_GROUPS_HEADING}: {} pairs, {attributed} of {empty_total} charged",
		rows.len()
	)?;
	let mut pair = String::new();
	for (key, totals) in rows.iter().take(limit) {
		let rank = totals.empty_rank();
		push_var_pair(&mut pair, *key, resolver);
		write!(out, "\t{pair}  {rank} empty")?;
		// The headline count is the rank, so when the two counters disagree the
		// row has to say which one it came from - "0 empty" on the row sorted
		// first would read as a bug rather than as "they are all nested".
		if totals.empty_direct < rank {
			write!(out, " ({} directly, rest nested)", totals.empty_direct)?;
		} else if totals.empty_lists < rank {
			write!(
				out,
				" ({} chargeable, rest held more than once)",
				totals.empty_lists
			)?;
		}
		write!(out, "  {}", human(totals.empty_bytes))?;
		// Suppressed at zero rather than printed as "room for 0 elems": every
		// row on a healthy world would carry it, and the clause is only worth
		// the width when it names capacity someone could go release.
		if totals.empty_capacity > 0 {
			write!(out, "  room for {} elems", totals.empty_capacity)?;
		}
		writeln!(out)?;
	}
	if rows.len() > limit {
		writeln!(out, "\t... {} more pairs", rows.len() - limit)?;
	}
	Ok(())
}

/// Cut `rows` down to the `type::var` pairs holding empty lists and put them in
/// most-empties-first order, in place.
///
/// The counterpart to [`sort_var_groups`], and deliberately destructive: both
/// grouped views come off one copy of `retained.by_var`, so a caller sorts and
/// renders the biggest-first view and then hands the same `Vec` to this. There
/// is no collecting form - having one meant the map was copied twice for two
/// views of the same rows.
///
/// A separate ordering rather than a re-sort of [`sort_var_groups`] because the
/// two answer different questions: that one is biggest-first, and a var holding
/// two hundred bare 24-byte empties sits at the very bottom of it. Pairs with
/// no empties are dropped rather than trailing the list as zeroes.
///
/// Ties break on `empty_bytes` and then the key, so two captures of an
/// unchanged world print in the same order - same discipline as its sibling.
///
/// Ranked on [`VarTotals::empty_rank`] rather than on `empty_direct` alone,
/// because neither counter sees every row: a var holding one list full of
/// 8,000 empties has `empty_direct == 0`, and a var holding a shared empty has
/// `empty_lists == 0`. Sorting on either one buries the other.
pub fn retain_empty_groups(rows: &mut Vec<(VarKey, VarTotals)>) {
	rows.retain(|(_, totals)| totals.has_empty());
	rows.sort_unstable_by(|a, b| {
		b.1.empty_rank()
			.cmp(&a.1.empty_rank())
			.then_with(|| b.1.empty_bytes.cmp(&a.1.empty_bytes))
			.then_with(|| a.0.type_id.cmp(&b.0.type_id))
			.then_with(|| a.0.var_name_id.cmp(&b.0.var_name_id))
	});
}

/// [`write_lists`], collected into a `String`. Keeps the existing signature for
/// callers that want one - every test below is written against this.
pub fn format_lists(
	census: &Census,
	paths: &OwnerPaths<'_>,
	retained: &Retained,
	resolver: &impl Resolver,
	sizing: Sizing,
	limit: usize,
) -> String {
	collect(|out| write_lists(out, census, paths, retained, resolver, sizing, limit))
}

/// Feature 3: list bytes charged to whoever retains them.
pub fn write_retained<W: Write>(
	out: &mut W,
	retained: &Retained,
	resolver: &impl Resolver,
	limit: usize,
) -> std::io::Result<()> {
	let rows = sorted_retained(retained);

	writeln!(out, "retained list bytes (refcount-1 approximation):")?;
	let mut name = String::new();
	for (type_id, bytes) in rows.iter().take(limit) {
		name.clear();
		type_name_into(&mut name, *type_id, resolver);
		writeln!(out, "\t{name}  {}", human(*bytes))?;
	}
	// Named honestly rather than spread across types - this is what the
	// approximation gives up on.
	writeln!(
		out,
		"\t<shared>  {}\n\t<globals>  {}\n\t<alists>  {}\n\t<orphaned>  {}\n\t<too deep>  {}",
		human(retained.shared_bytes),
		human(retained.global_bytes),
		human(retained.alist_bytes),
		human(retained.orphan_bytes),
		human(retained.deep_bytes)
	)
}

/// [`write_retained`], collected into a `String`.
pub fn format_retained(retained: &Retained, resolver: &impl Resolver, limit: usize) -> String {
	collect(|out| write_retained(out, retained, resolver, limit))
}

/// Feature 5: what moved between two censuses.
pub fn write_diff<W: Write>(
	out: &mut W,
	diff: &Diff,
	resolver: &impl Resolver,
	limit: usize,
) -> std::io::Result<()> {
	writeln!(
		out,
		"diff: lists {:+}, list bytes {:+}",
		diff.list_count_change, diff.list_bytes_change
	)?;
	if let Some(change) = diff.appearances {
		writeln!(
			out,
			"\tappearances {:+}, appearance bytes {:+}",
			change.count, change.bytes
		)?;
	}
	if diff.types.is_empty() {
		return writeln!(out, "\tno typepath changed");
	}
	let mut name = String::new();
	for delta in diff.types.iter().take(limit) {
		name.clear();
		type_name_into(&mut name, delta.type_id, resolver);
		writeln!(
			out,
			"\t{name}  {} -> {} ({:+})",
			delta.count_before,
			delta.count_after,
			delta.count_change()
		)?;
	}
	if diff.types.len() > limit {
		writeln!(out, "\t... {} more typepaths", diff.types.len() - limit)?;
	}
	Ok(())
}

/// [`write_diff`], collected into a `String`.
pub fn format_diff(diff: &Diff, resolver: &impl Resolver, limit: usize) -> String {
	collect(|out| write_diff(out, diff, resolver, limit))
}

/// Feature 6: raw bytes belonging to no typepath - table pointer arrays, and
/// every conditionally-walked storage class. Each row says whether its pass
/// actually ran, since `0 B` and "not walked" mean very different things: the
/// former is a real answer, the latter is an unanswered question.
pub fn write_storage<W: Write>(
	out: &mut W,
	census: &Census,
	sizing: Sizing,
) -> std::io::Result<()> {
	writeln!(out, "storage:")?;
	writeln!(
		out,
		"\ttable pointer arrays: {}",
		human(census.table_overhead_bytes)
	)?;
	if census.alists_walked {
		let records = census.table(HolderKind::Alist).live_objects as u64;
		writeln!(
			out,
			"\talist records: {} ({records} live)",
			human(census.alist_record_bytes())
		)?;
		writeln!(
			out,
			"\talist trees: {} ({} nodes)",
			human(census.alist_tree_bytes(sizing)),
			census.alist_assoc_nodes
		)?;
	} else {
		writeln!(
			out,
			"\talist records: not walked\n\talist trees: not walked"
		)?;
	}
	if census.turfs_walked {
		writeln!(out, "\tturf var nodes: {}", human(census.turf_node_bytes))?;
	} else {
		writeln!(out, "\tturf var nodes: not walked")?;
	}
	match &census.strings {
		Some(stats) => writeln!(
			out,
			"\tstring table: {} ({} live / {} slots)",
			human(crate::bytes::string_table_bytes(
				stats.live as u64,
				stats.char_bytes
			)),
			stats.live,
			stats.slots
		)?,
		None => writeln!(out, "\tstring table: not resolved")?,
	}
	match census.appearances {
		Some(stats) => writeln!(
			out,
			"\tappearances: {} ({} live using {}, {} unused, {} id table)",
			human(stats.total_bytes()),
			stats.live,
			human(stats.live_bytes),
			human(stats.unused_bytes),
			human(stats.id_table_bytes),
		)?,
		None => writeln!(out, "\tappearances: not resolved")?,
	}
	if census.suspended_walked {
		writeln!(
			out,
			"\tparked proc frames: {} ({} frames)",
			human(census.proc_frame_bytes),
			census.proc_frames
		)?;
	} else {
		writeln!(out, "\tparked proc frames: not walked")?;
	}
	Ok(())
}

/// [`write_storage`], collected into a `String`.
pub fn format_storage(census: &Census, sizing: Sizing) -> String {
	collect(|out| write_storage(out, census, sizing))
}

/// The whole report.
///
/// Every section streams into one buffer. Each used to be built as its own
/// owned `String` and then copied in, so the whole report - which on a real
/// world is already at the edge of what DM can be handed - existed twice at
/// once.
pub fn format_full(
	census: &Census,
	paths: &OwnerPaths<'_>,
	retained: &Retained,
	resolver: &impl Resolver,
	sizing: Sizing,
) -> String {
	collect(|out| {
		write_type_breakdown(out, census, resolver, DEFAULT_LIMIT)?;
		writeln!(out)?;
		write_lists(
			out,
			census,
			paths,
			retained,
			resolver,
			sizing,
			DEFAULT_LIMIT,
		)?;
		writeln!(out)?;
		write_var_histogram(out, census, resolver, DEFAULT_LIMIT)?;
		writeln!(out)?;
		write_retained(out, retained, resolver, DEFAULT_LIMIT)?;
		writeln!(out)?;
		write_storage(out, census, sizing)?;
		crate::appearances::report::write(out, census, resolver)?;
		writeln!(out)?;
		write_footer(out, census)
	})
}

/// The report minus the two sections that read owner edges.
///
/// The typepath breakdown, the var histogram, the storage table and the footer
/// all come off counters the walk keeps regardless of the ownership graph, so
/// they are exactly as true here as in [`format_full`]. Dropping them too
/// because the graph did not fit would throw away most of the answer on the
/// worlds that most need one.
///
/// `reason` goes where the lists section would be rather than in the footer:
/// the footer is about what the walk never counted, and this is about what it
/// counted and then could not attribute.
pub fn format_without_owners(
	census: &Census,
	reason: &str,
	resolver: &impl Resolver,
	sizing: Sizing,
) -> String {
	collect(|out| {
		write_type_breakdown(out, census, resolver, DEFAULT_LIMIT)?;
		writeln!(out)?;
		writeln!(out, "lists and retained: not reported - {reason}")?;
		writeln!(out)?;
		write_var_histogram(out, census, resolver, DEFAULT_LIMIT)?;
		writeln!(out)?;
		write_storage(out, census, sizing)?;
		crate::appearances::report::write(out, census, resolver)?;
		writeln!(out)?;
		write_footer(out, census)
	})
}

/// The honesty section. Every total above is partial, and this says how.
pub fn write_footer<W: Write>(out: &mut W, census: &Census) -> std::io::Result<()> {
	writeln!(out, "not counted: {}", exclusions(census))?;
	// A client's byte figure is a floor: the base size and VarBlock are traced,
	// but its secondary allocations are not followed. Areas are complete - an
	// area owns nothing beyond its VarBlock - so they are no longer named here.
	let clients = census
		.by_kind
		.get(&HolderKind::Client)
		.map_or(0, |t| t.count);
	if clients > 0 && census.bytes_available {
		writeln!(
			out,
			"# {clients} clients charge their struct and vars only - a client's own buffers are \
			 not followed"
		)?;
	}
	if !IMAGE_BASE_VERIFIED && census.by_kind.contains_key(&HolderKind::Image) {
		writeln!(
			out,
			"# image bytes use BYOND's 80-byte constant, which has no confirmed allocation site"
		)?;
	}
	Ok(())
}

/// [`write_footer`], collected into a `String`.
pub fn format_footer(census: &Census) -> String {
	collect(|out| write_footer(out, census))
}

#[cfg(test)]
mod tests {
	use byond_heap::walk::{ListWalkStatus, TableStats};

	use super::*;
	use crate::{
		census::{ListEntry, Lists, OwnerEdge, OwnerSite, TypeTotals},
		test_world,
	};

	/// The attribution pass the list report now needs. Built per call rather
	/// than cached - these fixtures are a handful of lists.
	fn attributed(census: &Census, paths: &OwnerPaths<'_>) -> Retained {
		crate::retained::attribute(&census.lists, paths, Sizing::True)
			.expect("a fixture-sized table always fits")
	}

	/// The two fake tables as one [`Resolver`], which is what every formatter
	/// takes now - see `crate::resolve` for why the closure pair went away.
	fn resolver() -> impl Resolver {
		crate::resolve::Pair {
			string: strings,
			typepath: typepaths,
		}
	}

	fn strings(id: u32) -> Option<String> {
		match id {
			10 => Some("reagent_list".to_string()),
			11 => Some("clients".to_string()),
			_ => None,
		}
	}

	fn typepaths(id: u32) -> Option<String> {
		match id {
			3 => Some("/datum/reagents".to_string()),
			4 => Some("/obj/item".to_string()),
			_ => None,
		}
	}

	fn census() -> Census {
		let mut c = Census {
			bytes_available: true,
			// Sized before anything is added: `Lists` is indexed by list id, so
			// a default-empty one has no slot to put a fixture in.
			lists: Lists::try_new(test_world::LIST_SLOTS).expect("8k slots always fit"),
			..Census::default()
		};
		c.by_type.insert(3, TypeTotals {
			count: 900,
			self_bytes: 90_000,
		});
		c.by_type.insert(4, TypeTotals {
			count: 5,
			self_bytes: 500,
		});
		c.var_histogram.insert(10, 4000);
		c.var_histogram.insert(11, 3);
		c.lists.add((1, ListEntry {
			length: 4812,
			allocated: 5000,
			ref_count: 1,
			assoc_nodes: 0,
			capacity_sane: true,
			status: Some(ListWalkStatus::Walked),
		}));
		c.tables.push((HolderKind::Datum, TableStats {
			table_count: 1000,
			..Default::default()
		}));
		c.table_overhead_bytes = 4000;
		c
	}

	#[test]
	fn the_breakdown_is_ordered_by_bytes_not_hash_order() {
		let text = format_type_breakdown(&census(), &resolver(), 10);
		let reagents = text.find("/datum/reagents").unwrap();
		let item = text.find("/obj/item").unwrap();
		assert!(reagents < item, "biggest first:\n{text}");
		assert!(text.contains("905 live"));
	}

	#[test]
	fn counts_only_when_bytes_are_unavailable() {
		let mut c = census();
		c.bytes_available = false;
		let text = format_type_breakdown(&c, &resolver(), 10);
		assert!(text.contains("bytes omitted"), "{text}");
		assert!(!text.contains("KB"), "no byte column:\n{text}");
	}

	#[test]
	fn a_list_is_named_by_its_owner_rather_than_its_id() {
		let edges = [OwnerEdge {
			site: OwnerSite::Var {
				kind: HolderKind::Datum,
				holder_id: 0,
				type_id: 3,
				var_name_id: 10,
			},
			list_id: 1,
		}];
		let paths = owners::resolve_from_slice(&edges, 64).expect("64 slots always fit");
		let text = format_lists(
			&census(),
			&paths,
			&attributed(&census(), &paths),
			&resolver(),
			Sizing::True,
			10,
		);
		assert!(
			text.contains("/datum/reagents::reagent_list  4812 elems"),
			"{text}"
		);
		assert!(!text.contains("list#1"));
	}

	#[test]
	fn an_unowned_list_falls_back_to_its_id_and_is_counted_as_an_orphan() {
		let text = format_lists(
			&census(),
			&OwnerPaths::default(),
			&attributed(&census(), &OwnerPaths::default()),
			&resolver(),
			Sizing::True,
			10,
		);
		assert!(text.contains("list#1"), "{text}");
		assert!(text.contains("1 lists reached by no named root"), "{text}");
	}

	#[test]
	fn write_lists_and_format_lists_agree() {
		// `format_lists` is a thin wrapper over `write_lists` now - the same
		// census through both entry points has to come out byte-for-byte, or
		// the sink refactor silently changed what DM sees.
		let paths = OwnerPaths::default();
		let mut buf = Vec::new();
		write_lists(
			&mut buf,
			&census(),
			&paths,
			&attributed(&census(), &paths),
			&resolver(),
			Sizing::True,
			10,
		)
		.expect("writing to a Vec cannot fail");
		let streamed = String::from_utf8(buf).expect("emits UTF-8");
		let collected = format_lists(
			&census(),
			&paths,
			&attributed(&census(), &paths),
			&resolver(),
			Sizing::True,
			10,
		);
		assert_eq!(streamed, collected);
	}

	#[test]
	fn a_limited_report_still_shows_the_true_top_rows_in_order() {
		// `write_lists` keeps the top rows in a bounded heap whose `Ord` is
		// report order reversed, then reads them back out with
		// `into_sorted_vec`. Two things can go wrong independently: evicting
		// the wrong rows (caught by comparing against a real full sort), or
		// keeping the right rows but getting the reversal wrong somewhere, so
		// heap order leaks through instead of report order (caught by pinning
		// the exact rank of a tie - a heap only ever promises its max, never
		// the order of the rest). List 1 and list 5 tie on bytes with their
		// id and length running opposite ways - id 1 < id 5, but length 1 <
		// length 5 - so an id-only, or a "whatever order they happened to
		// land in", result would disagree with the real one, which breaks the
		// tie on length.
		let mut c = Census {
			bytes_available: true,
			lists: Lists::try_new(test_world::LIST_SLOTS).expect("8k slots always fit"),
			..Census::default()
		};
		let entry = |id: u32, length: u32, allocated: u32| {
			(id, ListEntry {
				length,
				allocated,
				ref_count: 1,
				assoc_nodes: 0,
				capacity_sane: true,
				status: Some(ListWalkStatus::Walked),
			})
		};
		c.lists.add(entry(0, 900, 900)); // always first, nothing else comes close
		c.lists.add(entry(1, 1, 500)); // ties list 5 on bytes: smaller id, smaller length
		c.lists.add(entry(5, 500, 500)); // ties list 1 on bytes: bigger id, bigger length
		for filler in 10..40u32 {
			c.lists.add(entry(filler, 1, 1)); // far behind - just pads past the cut
		}

		let full = format_lists(
			&c,
			&OwnerPaths::default(),
			&attributed(&c, &OwnerPaths::default()),
			&resolver(),
			Sizing::True,
			c.lists.live(),
		);
		let limited = format_lists(
			&c,
			&OwnerPaths::default(),
			&attributed(&c, &OwnerPaths::default()),
			&resolver(),
			Sizing::True,
			3,
		);

		let rows = |text: &str| -> Vec<String> {
			text.lines()
				.filter(|l| l.starts_with('\t') && !l.contains("more lists"))
				.map(str::to_string)
				.collect()
		};
		let full_rows = rows(&full);
		let limited_rows = rows(&limited);

		assert_eq!(limited_rows.len(), 3, "the cut has to actually cut");
		assert_eq!(
			&full_rows[..3],
			&limited_rows[..],
			"must match a real full sort"
		);
		assert!(
			limited_rows[1].starts_with("\tlist#5"),
			"the length tie-break must still win over id order: {limited_rows:?}"
		);

		// Same census past the ranking ceiling: every list, id order, no heap.
		// Built here rather than in its own test so both contracts are checked
		// against one fixture and cannot silently start describing two.
		let dumped: Vec<u32> = top_lists(&c, Sizing::True, RANKED_ROW_CEILING + 1)
			.map(|(id, _)| id)
			.collect();
		assert_eq!(dumped.len(), c.lists.live(), "a dump drops nothing");
		assert!(
			dumped.windows(2).all(|w| w[0] < w[1]),
			"a dump is in list-id order: {dumped:?}"
		);
		assert_ne!(
			dumped[1], 5,
			"and that is genuinely a different order from the ranked one"
		);
	}

	#[test]
	fn a_zero_row_limit_yields_nothing_rather_than_everything() {
		// `limit == 0` sits right beside the "a limit this large means a dump"
		// branch, and the natural off-by-one there is a heap that immediately
		// evicts everything - or worse, one that treats zero as unbounded.
		let c = census();
		assert_eq!(top_lists(&c, Sizing::True, 0).count(), 0);
		assert!(c.lists.live() > 0, "the fixture has to have lists to drop");
	}

	#[test]
	fn the_orphan_line_names_turfs_and_alists_only_when_they_were_not_walked() {
		// The half that matters. Turf and alist coverage is conditional -
		// absent on Linux, on a build where the signatures miss, and for a
		// caller that did not opt in - so a report that always printed the
		// short list would be claiming coverage it does not have, and one
		// that always printed the long list would make the fix invisible.
		let mut skipped = census();
		skipped.turfs_walked = false;
		skipped.alists_walked = false;
		let text = format_lists(
			&skipped,
			&OwnerPaths::default(),
			&attributed(&skipped, &OwnerPaths::default()),
			&resolver(),
			Sizing::True,
			10,
		);
		assert!(text.contains("turf var blocks"), "{text}");
		assert!(text.contains("alist trees"), "{text}");

		let mut walked = census();
		walked.turfs_walked = true;
		walked.alists_walked = true;
		let text = format_lists(
			&walked,
			&OwnerPaths::default(),
			&attributed(&walked, &OwnerPaths::default()),
			&resolver(),
			Sizing::True,
			10,
		);
		assert!(!text.contains("turf var blocks"), "{text}");
		assert!(!text.contains("alist trees"), "{text}");
		// The residual is still disclosed - closing gaps is not closing all of
		// them, and /pointer and /callee can never be enumerated at all.
		// `vis_contents`/`vis_locs` left this list on 2026-08-02: the walk
		// traverses them now, so naming them would be claiming a gap that is
		// not there.
		assert!(!text.contains("vis_contents"), "{text}");
		assert!(text.contains("running or queued proc frames"), "{text}");
		assert!(text.contains("/callee"), "{text}");
	}

	#[test]
	fn one_walked_one_not_names_only_the_one_that_is_still_blind() {
		let mut c = census();
		c.turfs_walked = true;
		c.alists_walked = false;
		let text = format_lists(
			&c,
			&OwnerPaths::default(),
			&attributed(&c, &OwnerPaths::default()),
			&resolver(),
			Sizing::True,
			10,
		);
		assert!(!text.contains("turf var blocks"), "{text}");
		assert!(text.contains("alist trees"), "{text}");
	}

	#[test]
	fn the_footer_always_names_what_is_excluded() {
		let text = format_footer(&census());
		assert!(text.contains("turf storage"), "{text}");
		assert!(text.contains("the map"), "{text}");
	}

	#[test]
	fn exclusions_drops_a_class_once_its_walk_actually_ran() {
		let mut c = census();
		assert!(exclusions(&c).contains("turf storage"));
		assert!(exclusions(&c).contains("alist storage"));
		assert!(exclusions(&c).contains("the string table"));
		assert!(exclusions(&c).contains("appearances"));
		assert!(exclusions(&c).contains("suspended proc frames"));
		assert!(exclusions(&c).contains("procs waiting on a reply"));

		c.turfs_walked = true;
		c.alists_walked = true;
		c.suspended_walked = true;
		c.client_waits_walked = true;
		c.strings = Some(byond_heap::walk::StringTableStats::default());
		c.appearances = Some(crate::appearances::AppearanceStats::default());
		let text = exclusions(&c);
		assert!(!text.contains("turf storage"), "{text}");
		assert!(!text.contains("alist storage"), "{text}");
		assert!(!text.contains("the string table"), "{text}");
		assert!(!text.contains("appearances"), "{text}");
		assert!(!text.contains("suspended proc frames"), "{text}");
		assert!(!text.contains("procs waiting on a reply"), "{text}");
		// Nothing walks these, so they never come off the list.
		assert!(text.contains("the map"), "{text}");
		assert!(text.contains("the misc/id array"), "{text}");
		assert!(text.contains("running or queued procs"), "{text}");
	}

	#[test]
	fn storage_rows_state_whether_their_pass_ran() {
		let mut c = census();
		c.turf_node_bytes = 240;
		c.alist_assoc_nodes = 3;
		let text = format_storage(&c, Sizing::True);
		assert!(text.contains("alist records: not walked"), "{text}");
		assert!(text.contains("alist trees: not walked"), "{text}");
		assert!(text.contains("turf var nodes: not walked"), "{text}");
		assert!(text.contains("string table: not resolved"), "{text}");
		assert!(text.contains("appearances: not resolved"), "{text}");
		assert!(text.contains("parked proc frames: not walked"), "{text}");

		c.turfs_walked = true;
		c.alists_walked = true;
		c.suspended_walked = true;
		c.strings = Some(byond_heap::walk::StringTableStats {
			slots: 200,
			live: 140,
			char_bytes: 3000,
		});
		c.proc_frames = 2;
		c.appearances = Some(crate::appearances::AppearanceStats::default());
		c.proc_frame_bytes = 624;
		let text = format_storage(&c, Sizing::True);
		assert!(text.contains("turf var nodes: 240 B"), "{text}");
		assert!(text.contains("140 live / 200 slots"), "{text}");
		assert!(
			text.contains("parked proc frames: 624 B (2 frames)"),
			"{text}"
		);
		assert!(!text.contains("not walked"), "{text}");
		assert!(!text.contains("not resolved"), "{text}");
	}

	#[test]
	fn clients_are_flagged_as_a_floor_and_areas_are_not() {
		// Areas got a traced base size on 2026-08-02 and own nothing past their
		// VarBlock, so an area total is complete. A client's is not: its base
		// and vars are traced, the 26 buffers `client_teardown` frees are
		// not. Only the incomplete one earns a footer line.
		let mut c = census();
		c.bytes_available = true;
		c.by_kind.insert(HolderKind::Area, TypeTotals {
			count: 12,
			self_bytes: 720,
		});
		assert!(!format_footer(&c).contains("clients charge"), "areas alone");

		c.by_kind.insert(HolderKind::Client, TypeTotals {
			count: 4,
			self_bytes: 4800,
		});
		let text = format_footer(&c);
		assert!(
			text.contains("4 clients charge their struct and vars only"),
			"{text}"
		);
	}

	#[test]
	fn the_client_floor_note_stays_off_where_no_bytes_are_charged_at_all() {
		// Off Windows nothing is costed, so a note about *which* client bytes
		// are missing would imply the rest were counted.
		let mut c = census();
		c.bytes_available = false;
		c.by_kind.insert(HolderKind::Client, TypeTotals {
			count: 4,
			self_bytes: 0,
		});
		assert!(!format_footer(&c).contains("clients charge"));
	}

	#[test]
	fn the_image_base_caveat_tracks_whether_it_is_actually_verified() {
		// The image base traced to `malloc(0x50)` at 0x20C4B0 on 2026-08-02, so
		// this disclosure is off today. Asserted against the flag rather than
		// against today's answer, so the footer stays honest if a future build
		// puts the constant back in doubt.
		let mut c = census();
		c.by_kind.insert(HolderKind::Image, TypeTotals {
			count: 3,
			self_bytes: 240,
		});
		assert_eq!(
			format_footer(&c).contains("no confirmed allocation site"),
			!IMAGE_BASE_VERIFIED
		);
		// Never mentioned when the world has no images to mislead about.
		assert!(!format_footer(&census()).contains("no confirmed allocation site"));
	}

	#[test]
	fn the_var_histogram_leads_with_the_most_expensive_var() {
		let text = format_var_histogram(&census(), &resolver(), 10);
		let list_pos = text.find("reagent_list").unwrap();
		let clients_pos = text.find("clients").unwrap();
		assert!(list_pos < clients_pos, "{text}");
		assert!(text.contains("4003 set away"), "{text}");
	}

	#[test]
	fn human_bytes_scale_but_stay_exact_under_a_kilobyte() {
		assert_eq!(human(0), "0 B");
		assert_eq!(human(999), "999 B");
		assert_eq!(human(1024), "1.00 KB");
		assert_eq!(human(1024 * 1024), "1.00 MB");
	}

	#[test]
	fn the_retained_report_names_what_it_could_not_attribute() {
		let mut r = Retained {
			shared_bytes: 4096,
			orphan_bytes: 128,
			..Retained::default()
		};
		r.by_type.insert(3, 90_000);
		let text = format_retained(&r, &resolver(), 10);
		assert!(text.contains("/datum/reagents"), "{text}");
		assert!(text.contains("<shared>  4.00 KB"), "{text}");
		assert!(text.contains("<orphaned>  128 B"), "{text}");
	}
}

/// A rendered sample of the full report, over a census shaped like a real
/// tgstation world.
///
/// This is documentation that cannot go stale: it runs the actual formatters,
/// and one of the tests below compares the result against the copy pasted into
/// the crate README, so a change to the output shape fails rather than leaving
/// two versions of the truth. Print a fresh one to paste with
/// `cargo nextest run -p byond-memprofile sample_report -- --nocapture`.
#[cfg(test)]
mod sample_report {
	use super::*;
	use crate::{
		retained,
		test_world::{self, LIST_SLOTS, resolver},
	};

	#[test]
	fn sample_report_renders() {
		let (census, edges) = test_world::world();
		let paths = owners::resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let ret =
			retained::attribute(&census.lists, &paths, Sizing::True).expect("8k slots always fit");
		let text = format_full(&census, &paths, &ret, &resolver(), Sizing::True);
		println!(
			"
{text}"
		);

		// The three things that make the report worth reading at all.
		assert!(text.contains("/datum/controller/subsystem/machines::processing_machines"));
		assert!(text.contains("GLOB.clients"));
		assert!(text.contains("/datum/reagents::reagent_list -> [3] -> assoc[\"cached\"]"));
		// ...and the honesty lines. `not costed` is deliberately not among
		// them: area and client were the last kinds without a traced base
		// size, so a sample world that still produced one would be
		// advertising a state the walk can no longer reach.
		assert!(text.contains("not counted:"));
		assert!(text.contains("reached by no named root"));
		assert!(text.contains("clients charge their struct and vars only"));
		assert!(!text.contains("not costed"), "{text}");
	}

	#[test]
	fn the_readme_sample_is_the_report_this_fixture_actually_renders() {
		// "Documentation that cannot go stale" was only true of the printed
		// form - nothing compared the copy pasted into the README against a
		// fresh render, and it silently drifted for weeks after an assoc node
		// went from 24 bytes to 32 and the block was never regenerated. It is
		// a real diff now.
		let (census, edges) = test_world::world();
		let paths = owners::resolve_from_slice(&edges, LIST_SLOTS).expect("8k slots always fit");
		let ret =
			retained::attribute(&census.lists, &paths, Sizing::True).expect("8k slots always fit");
		let rendered = format_full(&census, &paths, &ret, &resolver(), Sizing::True);

		// Anchored on the heading, not on "the first fenced block" - the README
		// opens with a three-line teaser and closes with the memory-budget
		// table, both of which are also `text` fences.
		let readme = include_str!("../README.md");
		let block = readme
			.split_once("## What a report looks like")
			.and_then(|(_, rest)| rest.split_once("\n```text\n"))
			.and_then(|(_, rest)| rest.split_once("\n```"))
			.map(|(block, _)| block)
			.expect("the README still has a sample-report section with a fenced block");

		assert_eq!(
			block.trim_end(),
			rendered.trim_end(),
			"the README sample no longer matches the render - regenerate it with `cargo nextest \
			 run -p byond-memprofile sample_report -- --nocapture`"
		);
	}

	#[test]
	fn the_degraded_report_keeps_every_section_that_needs_no_owner_edges() {
		let (census, _) = test_world::world();
		let text = format_without_owners(
			&census,
			"budget of 4 edges reached",
			&resolver(),
			Sizing::True,
		);

		// The point of degrading rather than failing: four of the six sections
		// are built from counters no owner edge feeds, and they are all still
		// here.
		assert!(text.contains("/obj/machinery/light"), "{text}");
		assert!(text.contains("var rows:"), "{text}");
		assert!(text.contains("storage:"), "{text}");
		assert!(text.contains("not counted:"), "{text}");
		// And the two that are gone say why, in place, rather than going quiet.
		assert!(text.contains("lists and retained: not reported"), "{text}");
		assert!(text.contains("budget of 4 edges reached"), "{text}");
	}

	#[test]
	fn the_degraded_report_never_names_an_owner() {
		// The failure this guards is a confidently wrong answer, not a missing
		// one: a truncated edge list re-parents lists rather than dropping
		// them, so an owner path surviving into this render would be actively
		// misleading. Orphan counts are owner claims too - "no named root
		// reaches this" is false when the edges that reached it were the ones
		// dropped.
		let (census, _) = test_world::world();
		let text = format_without_owners(&census, "budget reached", &resolver(), Sizing::True);

		// The three shapes an owner claim takes: a global root, an ownership
		// chain, and the orphan verdict.
		assert!(!text.contains("GLOB."), "{text}");
		assert!(!text.contains(" -> "), "{text}");
		assert!(!text.contains("reached by no named root"), "{text}");
		// A var *name* is not an owner claim, and the histogram still earns its
		// place - guarding that keeps the test from being tightened into
		// forbidding the section outright.
		assert!(text.contains("reagent_list"), "{text}");
	}
}
