//! Naming lists by who holds them.
//!
//! `list#42` is useless; `/datum/reagents::reagent_list -> [3] ->
//! assoc["cached"]` is the whole point of the tool. Every list-typed `Value`
//! the walk found is an edge `owner -> list`, so labeling a list is a
//! shortest-path problem from the set of *named* roots - a global var, or
//! `typepath::varname` on an instance.
//!
//! Shortest wins because a list reachable both directly from
//! `GLOB.machines` and via six nested lists should be called `GLOB.machines`.

// Every `write!` here targets a `String`, whose `fmt::Write` impl cannot fail -
// hence the `let _ =` at each call. Threading a `fmt::Result` out of path
// rendering would be error handling for an error that has no way to happen.
use crate::{
	bitset::BitSet,
	census::{OwnerEdge, OwnerSite},
	dense,
	paged::Paged,
	resolve::{self, Resolver},
};
use byond_heap::{
	raw_types::Value,
	walk::{HolderKind, VisField},
};
use std::fmt::Write as _;

/// No edge labels this list. Safe as a sentinel because a real index is
/// bounded by `edges.len()`, which [`resolve_owner_paths`] refuses above
/// `u32::MAX`.
const UNLABELED: u32 = u32::MAX;

/// How a list was reached: the predecessor edge on its shortest path from a
/// named root. Chaining these back yields the full path.
///
/// Stored as a dense array of **edge indices**, keyed by list id. List ids are
/// dense indices into BYOND's list table (`walk::walk_lists` iterates
/// `0..count`), so the `FxHashMap<u32, OwnerSite>` this replaced was a hash map
/// emulating an array at roughly five times the cost: 21 bytes per bucket
/// against 4 per slot, plus a rehash that has to hold the old and new tables at
/// once. On a four-million-list world that doubling step asked for 176 MB
/// inside a 32-bit DreamDaemon and aborted the server.
///
/// Indices rather than `OwnerSite` copies because the sites already exist in
/// `Census::owner_edges`; a second copy would be another 16 bytes per list for
/// nothing.
#[derive(Debug)]
pub struct OwnerPaths<'a> {
	edges: &'a Paged<OwnerEdge>,
	/// list id -> index into `edges` of the winning edge, or [`UNLABELED`].
	by_list: Vec<u32>,
}

impl<'a> OwnerPaths<'a> {
	/// The edge that labels this list, if any.
	#[must_use]
	pub fn get(&self, list_id: u32) -> Option<&'a OwnerSite> {
		let index = *self.by_list.get(list_id as usize)?;
		if index == UNLABELED {
			return None;
		}
		Some(&self.edges.get(index as usize)?.site)
	}

	/// Whether a named root reaches this list.
	#[must_use]
	pub fn contains(&self, list_id: u32) -> bool {
		self.get(list_id).is_some()
	}

	/// How many lists carry a label. Walks the array, so call it once.
	#[must_use]
	pub fn labeled_count(&self) -> usize {
		self.by_list.iter().filter(|i| **i != UNLABELED).count()
	}

	/// Size of the list table these paths were resolved against. Consumers that
	/// need their own dense array key it off this, so they agree on the bound.
	#[must_use]
	pub fn list_count(&self) -> usize {
		self.by_list.len()
	}
}

/// What [`OwnerPaths::default`] borrows. A `Paged` is not something a reference
/// can be conjured from, so "no owners were resolved" needs a real empty one to
/// point at.
static NO_EDGES: Paged<OwnerEdge> = Paged::new();

impl Default for OwnerPaths<'_> {
	fn default() -> Self {
		Self {
			edges: &NO_EDGES,
			by_list: Vec::new(),
		}
	}
}

/// What to call the object a `Var` or `VisVector` edge hangs off.
///
/// Shared by both because they name the same thing - one atom - and letting
/// them drift would mean `/obj/foo::bar` and `?type_6::vis_contents[0]` for the
/// same instance in the same report.
fn holder_name_into(
	out: &mut String,
	kind: HolderKind,
	type_id: u32,
	holder_id: u32,
	resolver: &impl Resolver,
) {
	if resolver.typepath_into(type_id, out) {
		return;
	}
	match kind {
		HolderKind::Image => out.push_str("/image"),
		HolderKind::Client => {
			let _ = write!(out, "client#{holder_id}");
		}
		// The cell id, which is what a mapper can actually go look at. The
		// typepath lookup bounds-checks before indexing, so the TYPE_ID_TURF
		// sentinel lands here rather than reading garbage.
		HolderKind::Turf => {
			let _ = write!(out, "turf#{holder_id}");
		}
		_ => resolve::push_unresolved(out, "type", type_id),
	}
}

/// The parent of a list-to-list edge, when both of its ends are inside the
/// table.
///
/// The bound is load-bearing twice over. `parent` indexes the adjacency
/// offsets and `list_id` indexes `by_list`, so an out-of-range id would either
/// panic or silently size a multi-gigabyte array. It is also a correctness
/// filter: `list_id` is `Value.data` taken raw in `census::record_owner`, so a
/// garbage varblock slot that masks to tag 15 mints an id no `ListEntry` ever
/// matches. Those were labeled and then never looked up.
fn list_to_list(edge: &OwnerEdge, list_count: usize) -> Option<usize> {
	let parent = match edge.site {
		OwnerSite::ListIndex { parent, .. } | OwnerSite::ListAssoc { parent, .. } => {
			parent as usize
		}
		OwnerSite::Var { .. }
		| OwnerSite::Global { .. }
		| OwnerSite::ClientSlot { .. }
		| OwnerSite::AlistValue { .. }
		| OwnerSite::ProcSlot { .. }
		| OwnerSite::VisVector { .. } => return None,
	};
	if parent >= list_count || edge.list_id as usize >= list_count {
		return None;
	}
	Some(parent)
}

/// Label every reachable list with the first edge on its shortest path from a
/// named root.
///
/// `list_count` is BYOND's list table size, from
/// `Census::table(HolderKind::List).table_count`. Every id outside it is
/// dropped - see [`list_to_list`].
///
/// Pure and order-deterministic: edges are consumed in walk order, so the same
/// heap always produces the same labels. Lists absent from the result are
/// orphans - see [`orphans`].
///
/// # Which of two equally close holders wins
///
/// **Edge order** - the earlier edge in the walk. That is a rule worth stating
/// because it changed: this used to run a queue, where the winner was whichever
/// *parent* had been labeled first, and the per-parent edge order only broke
/// ties within one parent. Both rules pick a genuine shortest path, so the
/// printed holder is a real holder either way; a list held equally closely by
/// two different vars can now be filed under the other one.
///
/// # What it costs, and why
///
/// One sweep of the edge list per level of nesting, against the single sweep a
/// queue needed. In exchange the scratch is two bit arrays - about a megabyte
/// together on a four-million-list world, against roughly forty-two for the
/// forward adjacency index and the queue they replaced. Memory beats speed in a
/// 32-bit DreamDaemon, and `census`'s named-root dedup has already made the
/// edge list much shorter than it used to be.
///
/// It terminates because every sweep either labels a list nobody had labeled
/// yet or ends with an empty frontier, so there are at most as many sweeps as
/// there are lists. Real worlds nest a handful deep; the cost is a real one
/// only on a world whose lists nest thousands deep, which would already be
/// pathological for reasons that have nothing to do with this function.
///
/// The scratch is not the peak, though. `by_list` is one contiguous `Vec<u32>`
/// sized to the whole list table - 16 MB at four million lists - and it is the
/// largest single allocation left here. Paging it is a separate job.
pub fn resolve_owner_paths(
	edges: &Paged<OwnerEdge>,
	list_count: usize,
) -> Result<OwnerPaths<'_>, String> {
	// Every index below is a `u32`, and `UNLABELED` is the top of that range.
	// Unreachable on a 32-bit target - 20 bytes times four billion does not fit
	// in the address space - but the assumption should be stated, not implied.
	if edges.len() >= UNLABELED as usize {
		return Err(format!(
			"{} owner edges overflows the u32 index space",
			edges.len()
		));
	}

	let mut by_list = dense::try_filled(list_count, UNLABELED)?;
	if list_count == 0 {
		return Ok(OwnerPaths { edges, by_list });
	}

	// The whole working set: which lists the current level reached, and which
	// the next one is reaching. One bit each, swapped rather than reallocated.
	//
	// What this replaced was a forward adjacency index in CSR form - an offsets
	// array over the whole table, plus one edge index per list-to-list edge -
	// and a queue reserved to the full list count. Together about 42 MB on a
	// four-million-list world, all of it there so the search could find a
	// parent's children without re-reading the edge list. Re-reading the edge
	// list is cheaper than owning that, on the one target this ships to.
	let mut frontier = BitSet::try_new(list_count)?;
	let mut reached = BitSet::try_new(list_count)?;

	// Distance 1: everything a named root points at directly.
	//
	// The `continue` below - "this list already has a label, so ignore this
	// edge" - is what `CensusVisitor::is_duplicate_root` relies on: it drops
	// every named-root edge that would land here, so on a real census this loop
	// mostly sees the first edge per list and the skip is rare. Changing which
	// named root wins means changing that dedup too.
	let mut growing = false;
	for (index, edge) in edges.iter().enumerate() {
		if !edge.site.is_named_root() {
			continue;
		}
		let Some(slot) = by_list.get_mut(edge.list_id as usize) else {
			continue;
		};
		if *slot != UNLABELED {
			continue;
		}
		*slot = index as u32;
		frontier.set(edge.list_id as usize);
		growing = true;
	}

	// Then outward, one level at a time. Each sweep claims every unlabeled
	// list hanging off a list the previous sweep reached, which is what keeps
	// the answer a genuine shortest path - and each list is labeled exactly
	// once, which is what terminates this on a list that holds itself or on a
	// cycle.
	//
	// A list labeled *during* this sweep goes into `reached`, never into
	// `frontier`, so it waits for the next level rather than being followed
	// inside this one. That is the difference between a level-by-level search
	// and a depth-first one.
	while growing {
		growing = false;
		reached.clear_all();
		for (index, edge) in edges.iter().enumerate() {
			let Some(parent) = list_to_list(edge, list_count) else {
				continue;
			};
			if !frontier.get(parent) {
				continue;
			}
			// In range: `list_to_list` bounds both ends of the edge.
			let child = edge.list_id as usize;
			if by_list[child] != UNLABELED {
				continue;
			}
			by_list[child] = index as u32;
			reached.set(child);
			growing = true;
		}
		std::mem::swap(&mut frontier, &mut reached);
	}

	Ok(OwnerPaths { edges, by_list })
}

/// [`resolve_owner_paths`] over a plain slice of edges, for tests.
///
/// The census builds its edge list as a [`Paged`] one `try_push` at a time;
/// test fixtures are array literals. This converts, and leaks the conversion so
/// the returned `OwnerPaths` has something with a `'static` lifetime to borrow.
/// Leaking a few hundred bytes per case in a test binary costs nothing, and the
/// alternative is threading an extra `let` through roughly fifty fixtures for
/// no gain in what any of them actually check.
#[cfg(test)]
pub(crate) fn resolve_from_slice(
	edges: &[OwnerEdge],
	list_count: usize,
) -> Result<OwnerPaths<'static>, String> {
	let paged = Box::leak(Box::new(Paged::try_from_iter(edges.iter().copied())?));
	resolve_owner_paths(paged, list_count)
}

/// Lists no named root reaches. A large count here means either a real leak or
/// a storage class the walk is missing, so it is worth printing rather than
/// quietly rendering as `list#id`.
///
/// An iterator rather than a `Vec`: `report::format_lists` only wants the
/// count, and collecting one on a four-million-list world allocated 14 MB
/// purely to call `.len()` on it.
pub fn orphans<'p>(
	all_list_ids: impl Iterator<Item = u32> + 'p,
	paths: &'p OwnerPaths<'_>,
) -> impl Iterator<Item = u32> + 'p {
	all_list_ids.filter(move |id| !paths.contains(*id))
}

/// Cap on how many hops a rendered path shows before it is truncated. A
/// pathological nest would otherwise produce a single unreadable line.
const MAX_RENDERED_STEPS: usize = 8;

/// Two reusable buffers for [`render_path_into`], so a dump of millions of rows
/// allocates a bounded number of times rather than a bounded number *per row*.
///
/// Rendering is a two-pass job: the ownership chain is walked leaf-first, but a
/// reader wants it root-first, so the hops have to be held somewhere before
/// they can be written out in reverse. Holding them as a `Vec<String>` - which
/// is what this replaced - was two allocations per hop plus one for the join,
/// call it ten per row. Holding them as byte ranges into one scratch buffer is
/// zero per row once the buffer has grown.
///
/// The `ranges` array is fixed at [`MAX_RENDERED_STEPS`] because that is the
/// cap on how many hops ever get rendered - so this whole struct is one heap
/// buffer that only ever grows to the length of the longest path in the report.
#[derive(Debug, Default)]
pub struct PathScratch {
	/// Hop text, leaf-first, concatenated.
	hops: String,
	/// `(start, end)` byte ranges into `hops`, leaf-first.
	ranges: [(u32, u32); MAX_RENDERED_STEPS],
	/// How many of `ranges` are live.
	count: usize,
	/// Whether the chain ran past the cap, so the line opens with `...`.
	truncated: bool,
}

impl PathScratch {
	fn reset(&mut self) {
		self.hops.clear();
		self.count = 0;
		self.truncated = false;
	}

	/// Mark the end of the hop just written into `hops`.
	fn close_hop(&mut self, start: usize) {
		self.ranges[self.count] = (start as u32, self.hops.len() as u32);
		self.count += 1;
	}
}

/// Render one list's ownership path onto `out`, e.g.
/// `/datum/reagents::reagent_list -> [3] -> assoc["cached"]`.
///
/// Appends; it never clears `out`. `scratch` is the caller's reusable working
/// buffer - see [`PathScratch`] - and is reset here, so one buffer can serve a
/// whole report.
///
/// Resolution is injected so this is unit-testable without a live BYOND - same
/// split `datum_refscanner::resolve` uses.
pub fn render_path_into(
	out: &mut String,
	scratch: &mut PathScratch,
	list_id: u32,
	paths: &OwnerPaths<'_>,
	resolver: &impl Resolver,
) {
	scratch.reset();
	let mut current = list_id;

	loop {
		if scratch.count == MAX_RENDERED_STEPS {
			scratch.truncated = true;
			break;
		}
		let start = scratch.hops.len();
		let Some(site) = paths.get(current) else {
			// Only reachable for an orphan, which callers filter out first.
			let _ = write!(scratch.hops, "list#{current}");
			scratch.close_hop(start);
			break;
		};
		let terminal = match site {
			OwnerSite::Var {
				kind,
				type_id,
				var_name_id,
				holder_id,
			} => {
				holder_name_into(&mut scratch.hops, *kind, *type_id, *holder_id, resolver);
				scratch.hops.push_str("::");
				push_var_name(&mut scratch.hops, *var_name_id, resolver);
				true
			}
			OwnerSite::Global { var_name_id } => {
				scratch.hops.push_str("GLOB.");
				if !resolver.string_into(*var_name_id, &mut scratch.hops) {
					resolve::push_unresolved(&mut scratch.hops, "global", *var_name_id);
				}
				true
			}
			OwnerSite::ClientSlot { client_id, slot } => {
				let _ = write!(
					scratch.hops,
					"client#{client_id}.{}",
					client_slot_name(*slot)
				);
				true
			}
			OwnerSite::ListIndex { parent, index } => {
				let _ = write!(scratch.hops, "[{index}]");
				current = *parent;
				false
			}
			OwnerSite::ListAssoc { parent, key } => {
				scratch.hops.push_str("assoc[");
				push_key(&mut scratch.hops, key, resolver);
				scratch.hops.push(']');
				current = *parent;
				false
			}
			// A terminal root: nothing tracks who holds an *alist* yet, so the
			// chain stops here rather than pretending to continue. Still a real
			// answer - `alist#7["cached"]` is something a reader can go find.
			OwnerSite::AlistValue { alist_id, key } => {
				let _ = write!(scratch.hops, "alist#{alist_id}[");
				push_key(&mut scratch.hops, key, resolver);
				scratch.hops.push(']');
				true
			}
			// Terminal, like a `Var`: the atom is the answer, and its own
			// holder is not something a list path is chasing.
			OwnerSite::VisVector {
				kind,
				holder_id,
				type_id,
				which,
				index,
			} => {
				holder_name_into(&mut scratch.hops, *kind, *type_id, *holder_id, resolver);
				let _ = write!(scratch.hops, "::{}[{index}]", which.as_str());
				true
			}
			// Also terminal: a suspended frame is transient, so there is
			// nothing further up the chain to name.
			OwnerSite::ProcSlot {
				proc_id,
				field,
				index,
			} => {
				let _ = write!(scratch.hops, "proc#{proc_id}.{}", field.as_str());
				if field.is_indexed() {
					let _ = write!(scratch.hops, "[{index}]");
				}
				true
			}
		};
		scratch.close_hop(start);
		if terminal {
			break;
		}
	}

	// Collected leaf-first while chasing predecessors; the reader wants
	// root-first, so this is the reverse pass the ranges exist for.
	if scratch.truncated {
		out.push_str("...");
	}
	for index in (0..scratch.count).rev() {
		if scratch.truncated || index + 1 < scratch.count {
			out.push_str(" -> ");
		}
		let (start, end) = scratch.ranges[index];
		out.push_str(&scratch.hops[start as usize..end as usize]);
	}
}

/// [`render_path_into`] into a fresh `String`.
///
/// For the JSON rows, whose `owner` field owns its text either way. Two
/// allocations per row rather than the ten the `Vec<String>` form cost - the
/// streaming text report, which can reuse one buffer, uses the `_into` form and
/// pays neither.
#[must_use]
pub fn render_path(list_id: u32, paths: &OwnerPaths<'_>, resolver: &impl Resolver) -> String {
	let mut out = String::new();
	render_path_into(
		&mut out,
		&mut PathScratch::default(),
		list_id,
		paths,
		resolver,
	);
	out
}

fn push_key(out: &mut String, key: &Value, resolver: &impl Resolver) {
	if key.tag & 0xFF == 0x06 {
		let mark = out.len();
		out.push('"');
		if resolver.string_into(key.data, out) {
			out.push('"');
			return;
		}
		// Not a string after all - rewind past the quote so the raw form below
		// starts clean.
		out.truncate(mark);
	}
	let _ = write!(out, "tag=0x{:X} data={}", key.tag & 0xFF, key.data);
}

/// Append a var name, including the two `vis_*` sentinels.
///
/// The sentinels live at the top of the same id space real names come from (see
/// [`byond_heap::walk::VisField::slot_sentinel`]), so a plain string lookup
/// answers `None` for them and they would render as `?var_4294967290`. Checked
/// before the lookup rather than after, because a fallback that fires on
/// *anything* unresolved would paper over a genuinely missing string too.
pub fn push_var_name(out: &mut String, var_name_id: u32, resolver: &impl Resolver) {
	match var_name_id {
		byond_heap::walk::VIS_CONTENTS_SLOT => out.push_str(VisField::Contents.as_str()),
		byond_heap::walk::VIS_LOCS_SLOT => out.push_str(VisField::Locs.as_str()),
		id => {
			if !resolver.string_into(id, out) {
				resolve::push_unresolved(out, "var", id);
			}
		}
	}
}

/// [`push_var_name`] into a fresh `String`, for the JSON rows that own theirs.
#[must_use]
pub fn var_name(var_name_id: u32, resolver: &impl Resolver) -> String {
	let mut out = String::new();
	push_var_name(&mut out, var_name_id, resolver);
	out
}

fn client_slot_name(slot: u32) -> &'static str {
	match slot {
		byond_heap::walk::CLIENT_SLOT_MOB => "mob",
		byond_heap::walk::CLIENT_SLOT_EYE => "eye",
		byond_heap::walk::CLIENT_SLOT_VIRTUAL_EYE => "virtual_eye",
		byond_heap::walk::CLIENT_SLOT_STATOBJ => "statobj",
		_ => "?slot",
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use byond_heap::walk::{ProcField, VisField};
	use rustc_hash::FxHashMap;

	fn var_edge(type_id: u32, var_name_id: u32, list_id: u32) -> OwnerEdge {
		OwnerEdge {
			site: OwnerSite::Var {
				kind: HolderKind::Datum,
				holder_id: 1,
				type_id,
				var_name_id,
			},
			list_id,
		}
	}

	fn global_edge(var_name_id: u32, list_id: u32) -> OwnerEdge {
		OwnerEdge {
			site: OwnerSite::Global { var_name_id },
			list_id,
		}
	}

	fn index_edge(parent: u32, index: u32, list_id: u32) -> OwnerEdge {
		OwnerEdge {
			site: OwnerSite::ListIndex { parent, index },
			list_id,
		}
	}

	fn assoc_edge(parent: u32, key_data: u32, list_id: u32) -> OwnerEdge {
		OwnerEdge {
			site: OwnerSite::ListAssoc {
				parent,
				key: Value {
					tag: 6,
					data: key_data,
				},
			},
			list_id,
		}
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
			12 => Some("cached".to_string()),
			_ => None,
		}
	}

	fn typepaths(id: u32) -> Option<String> {
		match id {
			3 => Some("/datum/reagents".to_string()),
			_ => None,
		}
	}

	fn render(id: u32, paths: &OwnerPaths<'_>) -> String {
		render_path(id, paths, &resolver())
	}

	/// Stand-in for a world's list table. Every id these tests use is well
	/// inside it, so the bound check is not what any of them are measuring.
	pub(super) const TEST_LISTS: usize = 1024;

	fn resolve(edges: &[OwnerEdge]) -> OwnerPaths<'static> {
		resolve_from_slice(edges, TEST_LISTS).expect("a 1024-slot table always fits")
	}

	#[test]
	fn a_list_on_a_datum_var_is_named_by_typepath_and_var() {
		let edges = [var_edge(3, 10, 42)];
		let paths = resolve(&edges);
		assert_eq!(render(42, &paths), "/datum/reagents::reagent_list");
	}

	#[test]
	fn a_global_list_is_named_with_the_glob_prefix() {
		let edges = [global_edge(11, 7)];
		let paths = resolve(&edges);
		assert_eq!(render(7, &paths), "GLOB.clients");
	}

	#[test]
	fn a_vis_contents_list_is_named_rather_than_orphaned() {
		// The whole point of walking these: a `ValueVector` carries no
		// list-table id, so before the traversal existed a list living only
		// there had no storage class naming it and read as a leak.
		let edges = [OwnerEdge {
			site: OwnerSite::VisVector {
				kind: HolderKind::AtomA,
				holder_id: 12,
				type_id: 3,
				which: VisField::Contents,
				index: 1,
			},
			list_id: 5,
		}];
		let paths = resolve(&edges);
		assert!(paths.contains(5));
		assert_eq!(render(5, &paths), "/datum/reagents::vis_contents[1]");
	}

	#[test]
	fn a_vis_vector_edge_can_head_a_nested_chain() {
		// It is a root, not a terminal special case - a list inside a
		// vis_contents list still renders its full path.
		let edges = [
			OwnerEdge {
				site: OwnerSite::VisVector {
					kind: HolderKind::Image,
					holder_id: 1,
					type_id: 999,
					which: VisField::Locs,
					index: 0,
				},
				list_id: 1,
			},
			index_edge(1, 4, 2),
		];
		let paths = resolve(&edges);
		assert_eq!(render(2, &paths), "/image::vis_locs[0] -> [4]");
	}

	#[test]
	fn a_proc_frame_names_a_list_only_when_nothing_stronger_reaches_it() {
		// `census::run` walks suspended procs last, so a proc-frame edge in the
		// same edge list as a real root must still lose to it, and only wins
		// when it is the sole edge naming a list.
		let proc_edge = |list_id: u32| OwnerEdge {
			site: OwnerSite::ProcSlot {
				proc_id: 9,
				field: ProcField::Local,
				index: 2,
			},
			list_id,
		};
		let edges = [global_edge(11, 7), proc_edge(7), proc_edge(20)];
		let paths = resolve(&edges);
		assert_eq!(render(7, &paths), "GLOB.clients");
		assert_eq!(render(20, &paths), "proc#9.local[2]");
	}

	#[test]
	fn a_proc_frame_slot_without_an_index_prints_none() {
		let edges = [OwnerEdge {
			site: OwnerSite::ProcSlot {
				proc_id: 9,
				field: ProcField::CacheKey,
				index: u32::MAX,
			},
			list_id: 20,
		}];
		assert_eq!(render(20, &resolve(&edges)), "proc#9.cache_key");
	}

	#[test]
	fn nested_lists_render_root_first() {
		// /datum/reagents::reagent_list -> [3] -> assoc["cached"]
		let edges = [
			var_edge(3, 10, 1),
			index_edge(1, 3, 2),
			assoc_edge(2, 12, 3),
		];
		let paths = resolve(&edges);
		assert_eq!(
			render(3, &paths),
			"/datum/reagents::reagent_list -> [3] -> assoc[\"cached\"]"
		);
	}

	#[test]
	fn the_shortest_path_from_a_root_wins() {
		// List 9 is reachable directly from a global and also six hops deep.
		// The short name is the useful one.
		let mut edges = vec![global_edge(11, 9)];
		edges.push(var_edge(3, 10, 1));
		for i in 1..6 {
			edges.push(index_edge(i, 0, i + 1));
		}
		edges.push(index_edge(6, 0, 9));
		let paths = resolve(&edges);
		assert_eq!(render(9, &paths), "GLOB.clients");
	}

	#[test]
	fn a_shallower_root_wins_over_a_deeper_one_discovered_first() {
		// The one property the FIFO rewrite could plausibly break. List 20
		// hangs three hops off list 1 and one hop off list 2; both roots are
		// named, and the *deeper* chain is seeded first. A queue that drained
		// depth-first, or one that lost level ordering, would label 20 with
		// the three-hop path.
		let mut edges = vec![var_edge(3, 10, 1), global_edge(11, 2)];
		edges.push(index_edge(1, 0, 10));
		edges.push(index_edge(10, 0, 11));
		edges.push(index_edge(11, 0, 20));
		edges.push(index_edge(2, 7, 20));
		let paths = resolve(&edges);
		assert_eq!(render(20, &paths), "GLOB.clients -> [7]");
	}

	#[test]
	fn a_cycle_between_lists_terminates() {
		// list 1 holds list 2, list 2 holds list 1. Labeling each list once is
		// what stops the BFS.
		let edges = [var_edge(3, 10, 1), index_edge(1, 0, 2), index_edge(2, 0, 1)];
		let paths = resolve(&edges);
		assert_eq!(paths.labeled_count(), 2);
		assert_eq!(render(2, &paths), "/datum/reagents::reagent_list -> [0]");
	}

	#[test]
	fn a_self_referencing_list_does_not_relabel_itself() {
		let edges = [global_edge(11, 5), index_edge(5, 0, 5)];
		let paths = resolve(&edges);
		assert_eq!(render(5, &paths), "GLOB.clients");
	}

	#[test]
	fn lists_no_named_root_reaches_are_reported_as_orphans() {
		// 100 holds 101, but nothing named holds 100.
		let edges = [index_edge(100, 0, 101)];
		let paths = resolve(&edges);
		assert_eq!(paths.labeled_count(), 0);
		let orphans: Vec<u32> = orphans([100, 101].into_iter(), &paths).collect();
		assert_eq!(orphans, vec![100, 101]);
	}

	#[test]
	fn an_unresolvable_name_falls_back_instead_of_being_dropped() {
		let edges = [var_edge(999, 998, 1)];
		let paths = resolve(&edges);
		assert_eq!(render(1, &paths), "?type_999::?var_998");
	}

	#[test]
	fn one_scratch_buffer_renders_many_paths_without_carrying_anything_over() {
		// The whole point of `PathScratch`: `write_lists` keeps one across
		// every row of a four-million-row dump. A `reset` that missed the hop
		// count or the truncation flag would leave the previous row's hops
		// glued onto this one - and the result would still look like a
		// plausible ownership path.
		//
		// The order matters: a long path first, so a short one after it renders
		// against a scratch that is holding eight stale ranges.
		let mut edges = vec![var_edge(3, 10, 0)];
		for i in 0..50 {
			edges.push(index_edge(i, 0, i + 1));
		}
		edges.push(global_edge(11, 700));
		let paths = resolve(&edges);

		let mut scratch = PathScratch::default();
		let mut out = String::new();
		render_path_into(&mut out, &mut scratch, 50, &paths, &resolver());
		let long = std::mem::take(&mut out);
		render_path_into(&mut out, &mut scratch, 700, &paths, &resolver());
		assert_eq!(out, "GLOB.clients");

		// And one buffer answers the same as a fresh one, both ways round.
		assert_eq!(long, render_path(50, &paths, &resolver()));
		assert_eq!(out, render_path(700, &paths, &resolver()));
	}

	#[test]
	fn rendering_appends_rather_than_replacing() {
		// `write_lists` writes `list#N` into the same buffer for an orphan, and
		// every caller assumes the rendered path lands after whatever is
		// already there rather than clearing it.
		let edges = [global_edge(11, 7)];
		let paths = resolve(&edges);
		let mut out = String::from("held by ");
		render_path_into(
			&mut out,
			&mut PathScratch::default(),
			7,
			&paths,
			&resolver(),
		);
		assert_eq!(out, "held by GLOB.clients");
	}

	#[test]
	fn a_pathological_nest_is_truncated_rather_than_printed_whole() {
		let mut edges = vec![var_edge(3, 10, 0)];
		for i in 0..50 {
			edges.push(index_edge(i, 0, i + 1));
		}
		let paths = resolve(&edges);
		let rendered = render(50, &paths);
		assert!(rendered.starts_with("..."), "got {rendered}");
		assert_eq!(rendered.matches("->").count(), MAX_RENDERED_STEPS);
	}

	#[test]
	fn a_non_string_assoc_key_renders_its_raw_tag_and_data() {
		let edges = [global_edge(11, 1), OwnerEdge {
			site: OwnerSite::ListAssoc {
				parent: 1,
				key: Value {
					tag: 0x2A,
					data: 77,
				},
			},
			list_id: 2,
		}];
		let paths = resolve(&edges);
		assert_eq!(render(2, &paths), "GLOB.clients -> assoc[tag=0x2A data=77]");
	}

	#[test]
	fn an_id_past_the_table_is_dropped_rather_than_labeled() {
		// `list_id` is `Value.data` read raw, so a garbage slot masking to tag
		// 15 mints an id no `ListEntry` matches. Sizing the dense array to
		// hold it would ask for 16 GB; labeling it achieves nothing.
		let edges = [
			var_edge(3, 10, 0xDEAD_BEEF),
			index_edge(0xDEAD_BEEF, 0, 5),
			global_edge(11, 7),
		];
		let paths = resolve_from_slice(&edges, 64).expect("64 slots always fit");
		assert_eq!(paths.list_count(), 64);
		assert!(!paths.contains(0xDEAD_BEEF));
		// The child of the garbage parent is unreachable, but a real root in
		// the same batch still resolves - the filter drops edges, not the
		// whole run.
		assert!(!paths.contains(5));
		assert_eq!(render(7, &paths), "GLOB.clients");
	}

	#[test]
	fn a_table_too_large_to_hold_reports_rather_than_aborting() {
		// The failure this whole rewrite exists to stop being fatal.
		// `usize::MAX` overflows the byte count before an allocator is asked,
		// so it is deterministic rather than a real OOM.
		let err = resolve_from_slice(&[], usize::MAX).expect_err("cannot fit");
		assert!(err.starts_with("out of memory"), "got {err}");
	}

	/// The map-based algorithm this module used to run, kept verbatim as an
	/// oracle for [`the_rewrite_labels_every_list_the_way_the_old_map_did`].
	fn reference_resolve(edges: &[OwnerEdge]) -> FxHashMap<u32, OwnerSite> {
		let mut children: FxHashMap<u32, Vec<(u32, OwnerSite)>> = FxHashMap::default();
		for edge in edges {
			let parent = match edge.site {
				OwnerSite::ListIndex { parent, .. } | OwnerSite::ListAssoc { parent, .. } => parent,
				_ => continue,
			};
			children
				.entry(parent)
				.or_default()
				.push((edge.list_id, edge.site));
		}

		let mut paths: FxHashMap<u32, OwnerSite> = FxHashMap::default();
		let mut frontier: Vec<u32> = Vec::new();
		for edge in edges.iter().filter(|e| e.site.is_named_root()) {
			if paths.contains_key(&edge.list_id) {
				continue;
			}
			paths.insert(edge.list_id, edge.site);
			frontier.push(edge.list_id);
		}
		while !frontier.is_empty() {
			let mut next = Vec::new();
			for parent in &frontier {
				let Some(kids) = children.get(parent) else {
					continue;
				};
				for (child, site) in kids {
					if paths.contains_key(child) {
						continue;
					}
					paths.insert(*child, *site);
					next.push(*child);
				}
			}
			frontier = next;
		}
		paths
	}

	/// How many list-to-list hops separate a list from the named root that
	/// labels it, following the predecessor chain. `None` for an orphan.
	///
	/// The property both algorithms have to agree on. Cannot loop: a
	/// predecessor chain steps strictly closer to a root at every hop, which is
	/// what "shortest path" means.
	fn depth(mut site: impl FnMut(u32) -> Option<OwnerSite>, id: u32) -> Option<usize> {
		let mut current = id;
		let mut hops = 0;
		loop {
			match site(current)? {
				OwnerSite::ListIndex { parent, .. } | OwnerSite::ListAssoc { parent, .. } => {
					current = parent;
					hops += 1;
				}
				_ => return Some(hops),
			}
		}
	}

	/// xorshift32, so a failure below reproduces exactly.
	struct Rng(u32);

	impl Rng {
		fn below(&mut self, n: u32) -> u32 {
			self.0 ^= self.0 << 13;
			self.0 ^= self.0 >> 17;
			self.0 ^= self.0 << 5;
			self.0 % n
		}
	}

	#[test]
	fn a_list_labeled_mid_sweep_waits_for_the_next_level() {
		// The invariant that makes this a breadth-first search rather than a
		// depth-first one, and the exact thing a future reader would "optimise"
		// away to save a sweep. A list labeled during a sweep goes into the
		// *next* frontier, never the current one.
		//
		// It takes a competing shorter path to show the difference - a chain
		// alone comes out the same length either way. So: list 1 is the root,
		// list 9 hangs off list 2 (which is one hop from the root) *and* off
		// list 1 directly, and the two-hop edge is seen first.
		//
		// Sweeping one level at a time, list 2 is labeled this sweep but is
		// not followed until the next, so list 9 is claimed by the direct
		// edge and ends up one hop out. An implementation that let a list
		// join the sweep that labeled it would follow list 2 immediately and
		// file list 9 two hops out, under the wrong holder - a perfectly
		// valid-looking path that is simply not the shortest one.
		let edges = [
			var_edge(3, 10, 1),
			index_edge(1, 0, 2),
			index_edge(2, 5, 9),
			index_edge(1, 7, 9),
		];
		let paths = resolve(&edges);
		assert_eq!(render(9, &paths), "/datum/reagents::reagent_list -> [7]");
	}

	#[test]
	fn two_equally_close_holders_are_settled_by_walk_order() {
		// The one rule the bitset rewrite changed, pinned rather than left to a
		// randomised test to notice. List 9 hangs one hop off list 1 and one
		// hop off list 2, and both of those are named roots - so the answer
		// is a genuine shortest path either way and only the tie-break
		// decides.
		//
		// List 1 is seeded first, so the queue this replaced would have let
		// list 1 claim the child. The level sweep goes in edge order instead,
		// and the edge from list 2 comes first.
		let edges = [
			var_edge(3, 10, 1),
			global_edge(11, 2),
			index_edge(2, 7, 9),
			index_edge(1, 4, 9),
		];
		let paths = resolve(&edges);
		assert_eq!(render(9, &paths), "GLOB.clients -> [7]");
	}

	#[test]
	fn the_rewrite_reaches_every_list_the_old_map_did_at_the_same_distance() {
		// The claim this rewrite rests on is "the paths are still shortest
		// paths and still reach the same lists", and the hand-built graphs
		// above cannot check it: a level that leaks into the one below it
		// only shows up once many parents have varied fan-out. So run both
		// algorithms over a graph big enough to have that shape - cycles,
		// self-references and multiple roots included, all of which fall out
		// of drawing ids at random.
		//
		// Compared on reachability and on distance rather than on the exact
		// winning edge, because the exact edge is precisely what changed: the
		// oracle is the old queue-order rule, and
		// `two_equally_close_holders_are_settled_by_walk_order` is what pins
		// the new one. Distance is the property neither rule is allowed to
		// move.
		const LISTS: u32 = 5_000;
		let mut rng = Rng(0x1234_5678);
		let mut edges = Vec::new();

		for i in 0..800u32 {
			let list_id = rng.below(LISTS);
			edges.push(match i % 4 {
				0 => var_edge(rng.below(50), rng.below(50), list_id),
				1 => global_edge(rng.below(50), list_id),
				2 => OwnerEdge {
					site: OwnerSite::ClientSlot {
						client_id: rng.below(20),
						slot: rng.below(4),
					},
					list_id,
				},
				_ => OwnerEdge {
					site: OwnerSite::AlistValue {
						alist_id: rng.below(30),
						key: Value {
							tag: 6,
							data: rng.below(50),
						},
					},
					list_id,
				},
			});
		}
		for i in 0..20_000u32 {
			let parent = rng.below(LISTS);
			let list_id = rng.below(LISTS);
			edges.push(if i % 2 == 0 {
				index_edge(parent, rng.below(64), list_id)
			} else {
				assoc_edge(parent, rng.below(50), list_id)
			});
		}

		let paths = resolve_from_slice(&edges, LISTS as usize).expect("5k slots always fit");
		let oracle = reference_resolve(&edges);

		assert_eq!(paths.labeled_count(), oracle.len());
		assert!(
			oracle.len() > LISTS as usize / 2,
			"a graph this dense should reach most lists, else the test proves little"
		);
		for id in 0..LISTS {
			assert_eq!(
				paths.get(id).is_some(),
				oracle.contains_key(&id),
				"list {id} is reachable from one algorithm and not the other"
			);
			assert_eq!(
				depth(|list| paths.get(list).copied(), id),
				depth(|list| oracle.get(&list).copied(), id),
				"list {id} sits at a different distance from its root"
			);
		}
	}

	#[test]
	fn an_empty_table_labels_nothing_instead_of_panicking() {
		// `list_available()` false means the walk never ran, so every edge
		// points past a zero-length table.
		let edges = [var_edge(3, 10, 1)];
		let paths = resolve_from_slice(&edges, 0).expect("zero slots is free");
		assert_eq!(paths.labeled_count(), 0);
		assert!(!paths.contains(1));
	}
}
