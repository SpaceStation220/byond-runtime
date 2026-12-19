//! Who still holds one dying `Value`.
//!
//! The traversal itself lives in `byond_heap::walk` - this is the filter that
//! used to be inlined into it. [`VictimVisitor`] sees every value the walk
//! finds and keeps the ones matching the victim, plus every container-to-
//! container edge so [`run`] can expand ownership transitively.

// Moved to `byond_heap::walk` with the traversal, but re-exported here because
// `resolve`, `output` and `hook` all name them through this module, and their
// `Serialize` shape is this crate's JSON contract with refscanner.dm (pinned by
// output.rs's wire-contract test).
pub use byond_heap::walk::{
	CLIENT_SLOT_EYE, CLIENT_SLOT_IMAGES, CLIENT_SLOT_MOB, CLIENT_SLOT_SCREEN, CLIENT_SLOT_STATOBJ,
	CLIENT_SLOT_VIRTUAL_EYE, HolderKind, ProcField, TableStats, VIS_CONTENTS_SLOT, VIS_LOCS_SLOT,
};
use byond_heap::{
	debug_line,
	raw_types::Value,
	walk::{self, HeapVisitor, Site},
};
use indexmap::IndexSet;
use rustc_hash::{FxBuildHasher, FxHashMap};
use serde::Serialize;
use std::fmt;

type FxIndexSet<T> = IndexSet<T, FxBuildHasher>;

/// Tag 15 (`0x0F`) is `/list`. Matches `scanner`'s long-standing literal and
/// `globals.rs`'s comment on `list_table_ptr`.
const TAG_LIST: u32 = 15;
/// Tag `0x55` is `/alist`, whose ids index the alist table.
const TAG_ALIST: u32 = 0x55;

/// A `/list` or an `/alist`. The two have separate id spaces - list #7 and
/// alist #7 are unrelated - so every set and edge in the owner search keys on
/// this rather than on a bare id.
///
/// On the wire it is one key, `list_id` or `alist_id`, so `refscanner.dm` can
/// never read an alist's number as a list's. Rows flatten it in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Container {
	#[serde(rename = "list_id")]
	List(u32),
	#[serde(rename = "alist_id")]
	Alist(u32),
}

/// The text report's spelling of the same key: `list_id=7` or `alist_id=7`.
impl fmt::Display for Container {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Container::List(id) => write!(f, "list_id={id}"),
			Container::Alist(id) => write!(f, "alist_id={id}"),
		}
	}
}

impl Container {
	/// The container a value refers to, if it refers to one. `tag` must be
	/// masked to its low byte already.
	fn from_value(tag: u32, data: u32) -> Option<Self> {
		match tag {
			TAG_LIST => Some(Container::List(data)),
			TAG_ALIST => Some(Container::Alist(data)),
			_ => None,
		}
	}

	/// How an owner row names this container when it is the holder.
	pub fn holder(self) -> (HolderKind, u32) {
		match self {
			Container::List(id) => (HolderKind::List, id),
			Container::Alist(id) => (HolderKind::Alist, id),
		}
	}

	/// The container an owner row's holder is, if the holder is one.
	pub fn from_holder(kind: HolderKind, id: u32) -> Option<Self> {
		match kind {
			HolderKind::List => Some(Container::List(id)),
			HolderKind::Alist => Some(Container::Alist(id)),
			HolderKind::Datum
			| HolderKind::AtomA
			| HolderKind::AtomB
			| HolderKind::Area
			| HolderKind::Image
			| HolderKind::Client
			| HolderKind::GlobalVar
			| HolderKind::Turf => None,
		}
	}
}

fn is_container_tag(raw_tag: u32) -> bool {
	matches!(raw_tag & 0xFF, TAG_LIST | TAG_ALIST)
}

/// Debug-only near-miss cap: data matched but the tag didn't. Bounded because a
/// numeric value equal to a datum id matches thousands of slots on a real
/// world.
const MAX_NEAR_MISSES: usize = 8;

#[derive(Debug, Clone)]
pub struct Finding {
	pub holder_kind: HolderKind,
	pub holder_id: u32,
	pub var_name_id: u32,
	/// ObjTypepath index for datum/atom holders; u32::MAX for global vars.
	pub type_id: u32,
}

/// Where in a container the victim sits.
#[derive(Debug, Clone, Copy)]
pub enum ListSlot {
	/// A `/list` element. An alist has no elements.
	Vector(u32),
	/// An assoc value, in either container.
	Assoc,
	/// An assoc **key**, in either container. For a `/list` the `u32` is how
	/// many `Vector` rows for the same list got folded into this one - see
	/// [`VictimVisitor::fold_list_key_rows`]. Always 0 for an alist, whose keys
	/// have no element slot.
	Key(u32),
}

/// Where in its holder a leaking container sits.
#[derive(Debug, Clone, Copy)]
pub enum ListOwnerSlot {
	/// A named var, a global, a client slot or a vis vector.
	Var,
	/// A `/list` element.
	Vector(u32),
	/// An assoc value, in either container.
	AssocValue { key_tag: u32, key_data: u32 },
	/// An `/alist` key. A `/list` key is also an element, so it shows up as
	/// [`ListOwnerSlot::Vector`] instead.
	AlistKey,
}

#[derive(Debug, Clone)]
pub struct ListFinding {
	pub container: Container,
	pub slot: ListSlot,
	pub length: u32,
	pub ref_count: u32,
}

/// A slot that holds one of the leaking containers found during the scan.
/// When the holder is itself a container, `holder_kind` is `List` or `Alist`.
#[derive(Debug, Clone)]
pub struct ListOwner {
	pub holder_kind: HolderKind,
	pub holder_id: u32,
	/// var_name_id string-table ID; u32::MAX for container owners.
	pub var_name_id: u32,
	/// ObjTypepath index; u32::MAX when not applicable.
	pub type_id: u32,
	/// Which leaking container this slot holds.
	pub held: Container,
	pub slot: ListOwnerSlot,
}

#[derive(Debug, Clone, Copy)]
struct ListEdge {
	parent: Container,
	child: Container,
	slot: ListOwnerSlot,
}

#[derive(Debug, Clone)]
pub struct NearMiss {
	pub holder_kind: HolderKind,
	pub holder_id: u32,
	pub var_name_id: u32,
	pub value_tag: u32,
}

#[derive(Debug, Clone)]
pub struct SuspendedProcFinding {
	pub proc_id: u32,
	/// String ID of the proc path from procdefs[proc_id * 44]; u32::MAX if OOB.
	pub proc_path_id: u32,
	/// String ID for the source filename from EC+0x08; u32::MAX if no context
	/// or no file.
	pub filename_id: u32,
	/// Source line from EC+0x0C; 0 if no context.
	pub line: u32,
	pub field: ProcField,
	/// Which local, argument, loop element or stack slot; u32::MAX when the
	/// field has none ([`ProcField::is_indexed`]).
	pub index: u32,
}

/// A suspended proc slot holding one of the leaking containers. Its own row
/// rather than a [`ListOwner`], because `HolderKind`
/// has no proc variant and folding one in would drop the filename, line, field
/// and local index - which is the whole reason a proc finding is actionable.
#[derive(Debug, Clone)]
pub struct SuspendedProcListOwner {
	pub proc_id: u32,
	pub proc_path_id: u32,
	pub filename_id: u32,
	pub line: u32,
	pub field: ProcField,
	/// Same meaning as [`SuspendedProcFinding::index`].
	pub index: u32,
	/// Which leaking container this slot holds.
	pub held: Container,
}

#[derive(Debug, Default)]
pub struct ScanReport {
	pub findings: Vec<Finding>,
	pub list_findings: Vec<ListFinding>,
	pub list_owners: Vec<ListOwner>,
	pub near_misses: Vec<NearMiss>,
	pub suspended_proc_findings: Vec<SuspendedProcFinding>,
	pub suspended_proc_list_owners: Vec<SuspendedProcListOwner>,
	pub datum: TableStats,
	pub atom_a: TableStats,
	pub atom_b: TableStats,
	pub area: TableStats,
	pub image: TableStats,
	pub client: TableStats,
	pub global_vars: TableStats,
	pub list: TableStats,
	pub turf: TableStats,
	pub alist: TableStats,
}

impl ScanReport {
	/// Whether this scan turned up anything reportable. Near-misses don't
	/// count - they're debug-only diagnostics, not findings.
	pub fn has_findings(&self) -> bool {
		!self.findings.is_empty()
			|| !self.list_findings.is_empty()
			|| !self.list_owners.is_empty()
			|| !self.suspended_proc_findings.is_empty()
			|| !self.suspended_proc_list_owners.is_empty()
	}

	fn stats_mut(&mut self, kind: HolderKind) -> &mut TableStats {
		match kind {
			HolderKind::Datum => &mut self.datum,
			HolderKind::AtomA => &mut self.atom_a,
			HolderKind::AtomB => &mut self.atom_b,
			HolderKind::Area => &mut self.area,
			HolderKind::Image => &mut self.image,
			HolderKind::Client => &mut self.client,
			HolderKind::GlobalVar => &mut self.global_vars,
			HolderKind::List => &mut self.list,
			HolderKind::Turf => &mut self.turf,
			HolderKind::Alist => &mut self.alist,
		}
	}
}

/// Collects everything that still points at one victim `Value`.
///
/// Runs over two passes with different state: during the container pass (the
/// list and alist tables) `list_targets` is empty and the visitor only records
/// edges and direct hits; [`expand_owners`] then fills `list_targets` with the
/// transitive leaking set before the holder passes, which is what lets a datum
/// var holding an *intermediate* list or alist be reported as an owner.
struct VictimVisitor {
	leaked_tag: u32,
	leaked_data: u32,
	list_targets: FxIndexSet<Container>,
	list_edges: Vec<ListEdge>,
	/// Containers found to directly hold the victim, in discovery order.
	leaking: FxIndexSet<Container>,
	report: ScanReport,
}

impl VictimVisitor {
	fn new(leaked_tag: u32, leaked_data: u32) -> Self {
		Self {
			leaked_tag,
			leaked_data,
			list_targets: FxIndexSet::default(),
			list_edges: Vec::new(),
			leaking: FxIndexSet::default(),
			report: ScanReport::default(),
		}
	}

	fn matches_victim(&self, tag: u32, data: u32) -> bool {
		tag == self.leaked_tag && data == self.leaked_data
	}

	/// A named slot (VarBlock entry, global slot, client fixed slot): direct
	/// hit, near-miss, or an owner of a leaking list.
	fn named_slot(
		&mut self,
		holder_kind: HolderKind,
		holder_id: u32,
		type_id: u32,
		var_name_id: u32,
		tag: u32,
		data: u32,
		record_near_miss: bool,
	) {
		if self.matches_victim(tag, data) {
			self.report.findings.push(Finding {
				holder_kind,
				holder_id,
				var_name_id,
				type_id,
			});
		} else if record_near_miss
			&& data == self.leaked_data
			&& self.report.near_misses.len() < MAX_NEAR_MISSES
		{
			self.report.near_misses.push(NearMiss {
				holder_kind,
				holder_id,
				var_name_id,
				value_tag: tag,
			});
		}
		if let Some(held) = Container::from_value(tag, data)
			&& self.list_targets.contains(&held)
		{
			self.report.list_owners.push(ListOwner {
				holder_kind,
				holder_id,
				var_name_id,
				type_id,
				held,
				slot: ListOwnerSlot::Var,
			});
		}
	}

	/// A slot inside a list or alist: a direct hit records the container as
	/// leaking; a value referring to a container records an edge for the owner
	/// BFS.
	fn container_slot(
		&mut self,
		container: Container,
		length: u32,
		ref_count: u32,
		finding_slot: ListSlot,
		edge_slot: ListOwnerSlot,
		tag: u32,
		data: u32,
	) {
		if self.matches_victim(tag, data) {
			self.report.list_findings.push(ListFinding {
				container,
				slot: finding_slot,
				length,
				ref_count,
			});
			self.leaking.insert(container);
		}
		if let Some(child) = Container::from_value(tag, data) {
			self.list_edges.push(ListEdge {
				parent: container,
				child,
				slot: edge_slot,
			});
		}
	}

	/// A key found in a `/list`'s assoc tree.
	///
	/// Records the finding and marks the list leaking, but pushes **no**
	/// `ListEdge`, unlike every other container site. A `/list` key's owning
	/// reference is its `vector_part` slot, which the vector pass already
	/// turned into an identical edge, and a second one would print the same
	/// owner row twice.
	fn list_key_slot(&mut self, list: &walk::ListRef, key: Value) {
		// `leaked_tag` is stored pre-masked (see `run`), the raw key tag is
		// not.
		if !self.matches_victim(key.tag & 0xFF, key.data) {
			return;
		}
		let container = Container::List(list.id);
		self.report.list_findings.push(ListFinding {
			container,
			slot: ListSlot::Key(0),
			length: list.length,
			ref_count: list.ref_count,
		});
		self.leaking.insert(container);
	}

	/// How many containers of one kind directly hold the victim.
	fn leaking_count(&self, kind: HolderKind) -> usize {
		self.leaking
			.iter()
			.filter(|container| container.holder().0 == kind)
			.count()
	}

	/// Collapse each list's `Vector` rows into its `Key` row, recording how
	/// many were folded. Runs once, from `table_done`, by which point the list
	/// table walk has emitted every row it is going to.
	///
	/// A `/list` stores its assoc keys in `vector_part` alongside plain
	/// elements, so a victim used as a key is found twice: once as
	/// "element #N", once as the key. Reporting both is noise, and "element #N"
	/// is the less useful half.
	///
	/// **Per-list, not per-slot, and that is why the count exists.**
	/// `L += D; L += D; L[D] = 1` puts the victim in two vector slots behind
	/// one tree node, so "which slot is the key" has no answer. Dropping both
	/// rows silently would claim one holder where three references live - and
	/// in a leak hunt that is the dangerous direction, because you fix the key
	/// and the datum still leaks.
	fn fold_list_key_rows(&mut self) {
		// `Container` keys, so an alist's key row can never swallow the element
		// rows of the list that happens to share its number.
		let keyed: FxIndexSet<Container> = self
			.report
			.list_findings
			.iter()
			.filter(|f| matches!(f.slot, ListSlot::Key(_)))
			.map(|f| f.container)
			.collect();
		if keyed.is_empty() {
			return;
		}
		let mut folded: FxHashMap<Container, u32> = FxHashMap::default();
		self.report.list_findings.retain(|f| {
			let drop = matches!(f.slot, ListSlot::Vector(_)) && keyed.contains(&f.container);
			if drop {
				*folded.entry(f.container).or_default() += 1;
			}
			!drop
		});
		for f in &mut self.report.list_findings {
			if let ListSlot::Key(count) = &mut f.slot {
				*count = folded.get(&f.container).copied().unwrap_or(0);
			}
		}
	}
}

impl VictimVisitor {
	/// Everything `visit_value` does with a value that can matter. Kept out of
	/// line so the walk loops inline only the filter in front of it.
	#[inline(never)]
	fn visit_value_slow(&mut self, site: Site<'_>, value: Value) {
		let tag = value.tag & 0xFF;
		let data = value.data;
		match site {
			Site::Var {
				holder,
				var_name_id,
			} => self.named_slot(
				holder.kind,
				holder.id,
				holder.type_id,
				var_name_id,
				tag,
				data,
				true,
			),
			Site::GlobalSlot { index, var_name_id } => self.named_slot(
				HolderKind::GlobalVar,
				index,
				u32::MAX,
				var_name_id,
				tag,
				data,
				true,
			),
			// Client fixed slots deliberately record no near-misses: there are
			// four of them per client and they hold mob/world refs that collide
			// with a numeric victim constantly.
			Site::ClientFixedSlot { client_id, slot } => self.named_slot(
				HolderKind::Client,
				client_id,
				u32::MAX,
				slot,
				tag,
				data,
				false,
			),
			Site::ListVector { list, index } => self.container_slot(
				Container::List(list.id),
				list.length,
				list.ref_count,
				ListSlot::Vector(index),
				ListOwnerSlot::Vector(index),
				tag,
				data,
			),
			// Both halves of the node are checked, independently: `A[D] = D`
			// really is two references and reports as two holders.
			Site::ListAssocValue { list, key } => {
				self.container_slot(
					Container::List(list.id),
					list.length,
					list.ref_count,
					ListSlot::Assoc,
					ListOwnerSlot::AssocValue {
						key_tag: key.tag & 0xFF,
						key_data: key.data,
					},
					tag,
					data,
				);
				self.list_key_slot(list, key);
			}
			Site::ProcSlot { proc, field, index } => {
				if self.matches_victim(tag, data) {
					self.report
						.suspended_proc_findings
						.push(SuspendedProcFinding {
							proc_id: proc.proc_id,
							proc_path_id: proc.proc_path_id,
							filename_id: proc.filename_id,
							line: proc.line,
							field,
							index,
						});
				}
				// Same shape as `named_slot`'s owner check, and it only works
				// because the scan walks suspended procs *after*
				// `expand_owners` fills `list_targets` - move that walk above
				// the owner search and every row here quietly vanishes.
				if let Some(held) = Container::from_value(tag, data)
					&& self.list_targets.contains(&held)
				{
					self.report
						.suspended_proc_list_owners
						.push(SuspendedProcListOwner {
							proc_id: proc.proc_id,
							proc_path_id: proc.proc_path_id,
							filename_id: proc.filename_id,
							line: proc.line,
							field,
							index,
							held,
						});
				}
			}
			// A real reference holder, and one nothing else in the walk reaches
			// - a `ValueVector` carries no list-table id, so a datum held only
			// by an atom's `vis_contents` used to report as "no refs found".
			//
			// No near-misses, same reasoning as the client fixed slots: these
			// hold atom refs, whose small dense ids collide with a numeric
			// victim constantly.
			Site::VisVector {
				holder,
				which,
				index: _,
			} => self.named_slot(
				holder.kind,
				holder.id,
				holder.type_id,
				which.slot_sentinel(),
				tag,
				data,
				false,
			),
			// An alist entry is a list entry with an owning key: both halves
			// can hold the victim or a leaking container. The key has nowhere
			// else to live - an alist has no vector part - so this is the
			// only site that will ever see it. `Container::Alist` keeps the
			// alist's id apart from the list with the same number.
			Site::AlistValue { alist, key } => {
				let container = Container::Alist(alist.id);
				self.container_slot(
					container,
					alist.length,
					alist.ref_count,
					ListSlot::Assoc,
					ListOwnerSlot::AssocValue {
						key_tag: key.tag & 0xFF,
						key_data: key.data,
					},
					tag,
					data,
				);
				self.container_slot(
					container,
					alist.length,
					alist.ref_count,
					ListSlot::Key(0),
					ListOwnerSlot::AlistKey,
					key.tag & 0xFF,
					key.data,
				);
			}
		}
	}
}

impl HeapVisitor for VictimVisitor {
	/// Runs for every value in the heap, about 15 million on MetaStation, and
	/// about 89% of them cannot matter: the slow path only acts on a value
	/// whose data equals the victim's, on a value referring to a list or an
	/// alist, or on an assoc key of either kind. Inlining this filter instead
	/// of calling the whole match per value took about 80 ms off a 310 ms scan
	/// on both platforms.
	#[inline(always)]
	fn visit_value(&mut self, site: Site<'_>, value: Value) {
		let key_matters = match site {
			Site::ListAssocValue { key, .. } => key.data == self.leaked_data,
			// An alist key holding a leaking container is an owner, see the
			// `AlistValue` arm.
			Site::AlistValue { key, .. } => {
				key.data == self.leaked_data || is_container_tag(key.tag)
			}
			_ => false,
		};
		if value.data != self.leaked_data && !is_container_tag(value.tag) && !key_matters {
			return;
		}
		self.visit_value_slow(site, value);
	}

	fn table_done(&mut self, kind: HolderKind, stats: &TableStats) {
		let mut stats = *stats;
		match kind {
			HolderKind::List => {
				// The list table is fully walked by now - vector pass and
				// assoc tree both - so every row a list will produce is
				// already in `list_findings`.
				self.fold_list_key_rows();
				// `varblocks` is overloaded in this crate's debug summary to
				// mean "distinct containers of this kind directly holding the
				// victim" - containers have no VarBlock, so the walk's count is
				// always 0 here and this is the only writer.
				stats.varblocks = self.leaking_count(HolderKind::List);
			}
			HolderKind::Alist => stats.varblocks = self.leaking_count(HolderKind::Alist),
			HolderKind::Datum
			| HolderKind::AtomA
			| HolderKind::AtomB
			| HolderKind::Area
			| HolderKind::Image
			| HolderKind::Client
			| HolderKind::GlobalVar
			| HolderKind::Turf => {}
		}
		*self.report.stats_mut(kind) = stats;
	}
}

/// One round of the owner search: every edge whose child is in `frontier`
/// becomes an owner row, and the parents not seen before become the next
/// frontier.
///
/// A row is emitted even when its parent is already known. A container that
/// holds the victim itself *and* holds another leaking container is a real
/// owner of the second one, and skipping known parents dropped that row. Each
/// container is in a frontier once, so no edge is emitted twice.
fn expand_list_owner_edges(
	frontier: &FxIndexSet<Container>,
	known: &mut FxIndexSet<Container>,
	edges: &[ListEdge],
	report: &mut ScanReport,
) -> FxIndexSet<Container> {
	let mut new_owners = FxIndexSet::default();
	for edge in edges {
		// A list inside itself adds a row about nothing.
		if !frontier.contains(&edge.child) || edge.parent == edge.child {
			continue;
		}
		let (holder_kind, holder_id) = edge.parent.holder();
		report.list_owners.push(ListOwner {
			holder_kind,
			holder_id,
			var_name_id: u32::MAX,
			type_id: u32::MAX,
			held: edge.child,
			slot: edge.slot,
		});
		if !known.contains(&edge.parent) {
			new_owners.insert(edge.parent);
		}
	}
	known.extend(new_owners.iter().copied());
	new_owners
}

/// Run the full scan for one leak event.
/// Returns all datum/atom/global/list/alist slots that still hold (leaked_tag,
/// leaked_data), plus all slots transitively holding a list or alist that
/// contains the victim (BFS-expanded across arbitrarily deep chains of both).
///
/// # Safety
///
/// Symbols must be resolved and BYOND must not be mutating its tables
/// concurrently - in practice this means calling it from inside the `erasure`
/// hook, which is where the caller already is.
pub unsafe fn run(leaked_tag: u32, leaked_data: u32) -> ScanReport {
	let mut visitor = VictimVisitor::new(leaked_tag & 0xFF, leaked_data);
	// The container pass finds the lists and alists that directly contain the
	// victim and harvests every container-to-container edge on the way past,
	// so the owner search never rescans; then every other pass runs with the
	// search's result.
	split::scan(&mut visitor, split::scan_threads());
	visitor.report
}

/// Expand the containers the container pass found to the full transitive set
/// that (directly or indirectly) contains the victim, recording each owning
/// container on the way, and hand that set to the passes after it as
/// `list_targets`, so vars holding any intermediate list or alist in the chain
/// are reported as owners.
fn expand_owners(visitor: &mut VictimVisitor) {
	let edges = std::mem::take(&mut visitor.list_edges);
	let mut all_leaking = std::mem::take(&mut visitor.leaking);
	if !all_leaking.is_empty() {
		let t = std::time::Instant::now();
		let mut bfs_rounds = 0u32;
		let mut frontier = all_leaking.clone();
		loop {
			let next =
				expand_list_owner_edges(&frontier, &mut all_leaking, &edges, &mut visitor.report);
			if next.is_empty() {
				break;
			}
			frontier = next;
			bfs_rounds += 1;
		}
		debug_line!(
			"scan lists(owner BFS, {bfs_rounds} rounds): {}ms",
			t.elapsed().as_millis()
		);
	}

	visitor.list_targets = all_leaking;
}

/// Every pass after the owner search, on the calling thread, in the order the
/// threaded scan joins its results in. The threaded scan falls back to this
/// when a turf budget runs out.
///
/// # Safety
///
/// Same as [`run`].
unsafe fn walk_holders_serial(visitor: &mut VictimVisitor) {
	walk::walk_globals(visitor);
	walk::walk_instances(visitor);
	walk::walk_clients(visitor);
	walk::walk_suspended_procs(visitor);
	walk::walk_client_waits(visitor);
	// Last, so these can only take near-miss slots the other walks left
	// unused.
	walk::walk_turfs(visitor);
	walk::walk_turf_vis(visitor);
}

mod holder_pass;
mod list_pass;
#[cfg(test)]
mod scan_over_fake_heap;
mod split;

#[cfg(test)]
mod tests {
	use super::*;

	const L10: Container = Container::List(10);
	const L20: Container = Container::List(20);
	const A30: Container = Container::Alist(30);

	fn edge(parent: Container, child: Container, slot: ListOwnerSlot) -> ListEdge {
		ListEdge {
			parent,
			child,
			slot,
		}
	}

	/// Runs the owner search from `leaking` to the end, the way
	/// `expand_owners` does.
	fn owner_search(leaking: &[Container], edges: &[ListEdge]) -> ScanReport {
		let mut known: FxIndexSet<Container> = leaking.iter().copied().collect();
		let mut frontier = known.clone();
		let mut report = ScanReport::default();
		while !frontier.is_empty() {
			frontier = expand_list_owner_edges(&frontier, &mut known, edges, &mut report);
		}
		report
	}

	fn owner_rows(report: &ScanReport) -> Vec<(HolderKind, u32, Container)> {
		report
			.list_owners
			.iter()
			.map(|o| (o.holder_kind, o.holder_id, o.held))
			.collect()
	}

	#[test]
	fn owner_bfs_expands_from_prebuilt_edges_once_per_parent() {
		// Alist 30 holds list 20 as a value, list 20 holds list 10 twice.
		let edges = vec![
			edge(L20, L10, ListOwnerSlot::Vector(2)),
			edge(A30, L20, ListOwnerSlot::AssocValue {
				key_tag: 6,
				key_data: 123,
			}),
			edge(L20, L10, ListOwnerSlot::Vector(3)),
		];
		let mut known = FxIndexSet::from_iter([L10]);
		let frontier = FxIndexSet::from_iter([L10]);
		let mut report = ScanReport::default();

		let next = expand_list_owner_edges(&frontier, &mut known, &edges, &mut report);
		assert_eq!(next.iter().copied().collect::<Vec<_>>(), vec![L20]);
		assert_eq!(known.iter().copied().collect::<Vec<_>>(), vec![L10, L20]);
		assert_eq!(owner_rows(&report), vec![
			(HolderKind::List, 20, L10),
			(HolderKind::List, 20, L10),
		]);
		assert!(matches!(
			report.list_owners[1].slot,
			ListOwnerSlot::Vector(3)
		));

		let next = expand_list_owner_edges(&next, &mut known, &edges, &mut report);
		assert_eq!(next.iter().copied().collect::<Vec<_>>(), vec![A30]);
		assert_eq!(report.list_owners[2].holder_kind, HolderKind::Alist);
		assert_eq!(report.list_owners[2].holder_id, 30);
		assert!(matches!(
			report.list_owners[2].slot,
			ListOwnerSlot::AssocValue {
				key_tag: 6,
				key_data: 123,
			}
		));

		let next = expand_list_owner_edges(&next, &mut known, &edges, &mut report);
		assert!(next.is_empty());
		assert_eq!(report.list_owners.len(), 3);
	}

	#[test]
	fn a_container_holding_the_victim_still_owns_another_leaking_one() {
		// Alist 30 holds the victim itself and holds list 10, which holds the
		// victim too. Both start out leaking, and "alist 30 owns list 10" is
		// still a real owner row.
		let report = owner_search(&[L10, A30], &[edge(A30, L10, ListOwnerSlot::AlistKey)]);
		assert_eq!(owner_rows(&report), vec![(HolderKind::Alist, 30, L10)]);
	}

	#[test]
	fn a_list_inside_itself_is_not_its_own_owner() {
		let report = owner_search(&[L10], &[edge(L10, L10, ListOwnerSlot::Vector(0))]);
		assert!(report.list_owners.is_empty());
	}

	#[test]
	fn the_owner_search_keeps_a_list_and_an_alist_with_one_number_apart() {
		// Alist 10 leaks; list 10 is held by list 20 and must not be reported
		// as leaking because it shares a number with the alist.
		let report = owner_search(&[Container::Alist(10)], &[edge(
			L20,
			L10,
			ListOwnerSlot::Vector(0),
		)]);
		assert!(report.list_owners.is_empty());
	}

	fn test_list(id: u32, length: u32, ref_count: u32) -> walk::ListRef {
		walk::ListRef {
			id,
			length,
			allocated: length,
			ref_count,
			capacity_sane: true,
		}
	}

	fn test_alist(id: u32) -> walk::AlistRef {
		walk::AlistRef {
			id,
			length: 2,
			ref_count: 3,
		}
	}

	fn holder(kind: HolderKind, id: u32, type_id: u32) -> walk::Holder {
		walk::Holder { kind, id, type_id }
	}

	#[test]
	fn var_slot_records_finding_near_miss_and_owner_the_way_the_inline_scan_did() {
		let mut v = VictimVisitor::new(0x21, 4242);
		v.list_targets.insert(Container::List(99));
		let h = holder(HolderKind::Datum, 7, 3);

		// Exact hit -> finding, no near-miss.
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 11,
			},
			Value {
				tag: 0x21,
				data: 4242,
			},
		);
		// Data matches, tag doesn't -> near-miss only.
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 12,
			},
			Value {
				tag: 0x2A,
				data: 4242,
			},
		);
		// A list value pointing at a targeted list -> owner row.
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 13,
			},
			Value {
				tag: TAG_LIST,
				data: 99,
			},
		);

		assert_eq!(v.report.findings.len(), 1);
		assert_eq!(v.report.findings[0].var_name_id, 11);
		assert_eq!(v.report.findings[0].type_id, 3);
		assert_eq!(v.report.near_misses.len(), 1);
		assert_eq!(v.report.near_misses[0].value_tag, 0x2A);
		assert_eq!(v.report.list_owners.len(), 1);
		assert_eq!(v.report.list_owners[0].held, Container::List(99));
	}

	#[test]
	fn a_var_holding_a_leaking_alist_owns_it() {
		// The other half of following alists: a datum var holding alist 99 is
		// the row that names who keeps the alist alive.
		let mut v = VictimVisitor::new(0x21, 4242);
		v.list_targets.insert(Container::Alist(99));
		let h = holder(HolderKind::Datum, 7, 3);

		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 13,
			},
			Value {
				tag: TAG_ALIST,
				data: 99,
			},
		);
		// List 99 is not leaking, only alist 99 is.
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 14,
			},
			Value {
				tag: TAG_LIST,
				data: 99,
			},
		);

		assert_eq!(v.report.list_owners.len(), 1);
		assert_eq!(v.report.list_owners[0].held, Container::Alist(99));
		assert_eq!(v.report.list_owners[0].var_name_id, 13);
	}

	#[test]
	fn high_tag_bytes_are_masked_off_before_comparing() {
		// BYOND stores flags in the upper three bytes of `tag`; the walk hands
		// values over unmasked, so the mask has to happen here or an exact hit
		// with flags set would be missed.
		let mut v = VictimVisitor::new(0x21, 4242);
		let h = holder(HolderKind::Datum, 1, 0);
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 5,
			},
			Value {
				tag: 0xDEAD_0021,
				data: 4242,
			},
		);
		assert_eq!(v.report.findings.len(), 1);
	}

	#[test]
	fn client_fixed_slots_record_no_near_misses() {
		let mut v = VictimVisitor::new(0x21, 4242);
		v.visit_value(
			Site::ClientFixedSlot {
				client_id: 0,
				slot: CLIENT_SLOT_MOB,
			},
			Value {
				tag: 0x03,
				data: 4242,
			},
		);
		assert!(v.report.findings.is_empty());
		assert!(
			v.report.near_misses.is_empty(),
			"a client's mob slot collides with numeric victims constantly"
		);
	}

	#[test]
	fn near_misses_stop_at_the_cap() {
		let mut v = VictimVisitor::new(0x21, 4242);
		let h = holder(HolderKind::Datum, 1, 0);
		for i in 0..MAX_NEAR_MISSES as u32 + 5 {
			v.visit_value(
				Site::Var {
					holder: &h,
					var_name_id: i,
				},
				Value {
					tag: 0x2A,
					data: 4242,
				},
			);
		}
		assert_eq!(v.report.near_misses.len(), MAX_NEAR_MISSES);
	}

	#[test]
	fn list_slots_record_findings_and_edges_but_never_owners() {
		let mut v = VictimVisitor::new(0x21, 4242);
		let list = test_list(5, 2, 3);

		v.visit_value(
			Site::ListVector {
				list: &list,
				index: 0,
			},
			Value {
				tag: 0x21,
				data: 4242,
			},
		);
		v.visit_value(
			Site::ListVector {
				list: &list,
				index: 1,
			},
			Value {
				tag: TAG_ALIST,
				data: 77,
			},
		);
		v.visit_value(
			Site::ListAssocValue {
				list: &list,
				key: Value { tag: 6, data: 900 },
			},
			Value {
				tag: TAG_LIST,
				data: 88,
			},
		);

		assert_eq!(v.report.list_findings.len(), 1);
		assert_eq!(v.report.list_findings[0].ref_count, 3);
		assert!(matches!(
			v.report.list_findings[0].slot,
			ListSlot::Vector(0)
		));
		assert_eq!(v.leaking.iter().copied().collect::<Vec<_>>(), vec![
			Container::List(5)
		]);
		assert_eq!(v.report.list_owners.len(), 0, "owners come from the BFS");

		// Both container values become edges - an alist element too - and the
		// assoc one carries its key.
		assert_eq!(v.list_edges.len(), 2);
		assert_eq!(v.list_edges[0].child, Container::Alist(77));
		assert_eq!(v.list_edges[1].child, Container::List(88));
		assert!(matches!(v.list_edges[1].slot, ListOwnerSlot::AssocValue {
			key_tag: 6,
			key_data: 900
		}));
	}

	#[test]
	fn list_table_stats_report_distinct_leaking_lists_in_varblocks() {
		let mut v = VictimVisitor::new(0x21, 4242);
		for id in [5, 5, 9] {
			let list = test_list(id, 1, 1);
			v.visit_value(
				Site::ListVector {
					list: &list,
					index: 0,
				},
				Value {
					tag: 0x21,
					data: 4242,
				},
			);
		}
		v.table_done(HolderKind::List, &TableStats {
			table_count: 100,
			live_objects: 40,
			..Default::default()
		});

		assert_eq!(v.report.list_findings.len(), 3, "one row per holding slot");
		assert_eq!(v.report.list.varblocks, 2, "but only two distinct lists");
		assert_eq!(v.report.list.table_count, 100);
	}

	#[test]
	fn suspended_proc_slots_only_record_exact_hits() {
		let mut v = VictimVisitor::new(0x21, 4242);
		let proc = walk::ProcRef {
			proc_id: 3,
			proc_path_id: 40,
			filename_id: 41,
			line: 12,
		};
		v.visit_value(
			Site::ProcSlot {
				proc: &proc,
				field: ProcField::Local,
				index: 2,
			},
			Value {
				tag: 0x21,
				data: 4242,
			},
		);
		v.visit_value(
			Site::ProcSlot {
				proc: &proc,
				field: ProcField::Usr,
				index: u32::MAX,
			},
			Value {
				tag: 0x2A,
				data: 4242,
			},
		);

		assert_eq!(v.report.suspended_proc_findings.len(), 1);
		let f = &v.report.suspended_proc_findings[0];
		assert_eq!(f.field, ProcField::Local);
		assert_eq!(f.index, 2);
		assert_eq!(f.line, 12);
		assert!(
			v.report.near_misses.is_empty(),
			"proc frames never recorded near-misses"
		);
		assert!(
			v.report.suspended_proc_list_owners.is_empty(),
			"a direct hit is not a list owner"
		);
	}

	fn test_proc() -> walk::ProcRef {
		walk::ProcRef {
			proc_id: 3,
			proc_path_id: 40,
			filename_id: 41,
			line: 12,
		}
	}

	#[test]
	fn a_sleeping_proc_slot_holding_a_leaking_list_owns_it() {
		// The hole this change exists for. Before the owner half of the arm, a
		// datum sitting inside a list that only a sleeping proc holds produced
		// no row at all, and the victim read as unreferenced.
		let mut v = VictimVisitor::new(0x21, 4242);
		v.list_targets.insert(Container::List(99));
		let proc = test_proc();

		v.visit_value(
			Site::ProcSlot {
				proc: &proc,
				field: ProcField::Local,
				index: 4,
			},
			Value {
				tag: TAG_LIST,
				data: 99,
			},
		);

		assert_eq!(v.report.suspended_proc_list_owners.len(), 1);
		let owner = &v.report.suspended_proc_list_owners[0];
		assert_eq!(owner.proc_id, 3);
		assert_eq!(owner.proc_path_id, 40);
		assert_eq!(owner.filename_id, 41);
		assert_eq!(owner.line, 12);
		assert_eq!(owner.field, ProcField::Local);
		assert_eq!(owner.index, 4);
		assert_eq!(owner.held, Container::List(99));
		assert!(
			v.report.suspended_proc_findings.is_empty(),
			"the slot holds a list, not the victim"
		);
	}

	#[test]
	fn a_sleeping_proc_slot_holding_an_untargeted_list_owns_nothing() {
		// Every proc frame on a live world holds lists. Only the ones in
		// `list_targets` are on a path to the victim.
		let mut v = VictimVisitor::new(0x21, 4242);
		v.list_targets.insert(Container::List(99));
		let proc = test_proc();

		v.visit_value(
			Site::ProcSlot {
				proc: &proc,
				field: ProcField::Src,
				index: u32::MAX,
			},
			Value {
				tag: TAG_LIST,
				data: 100,
			},
		);
		// Same number as the targeted list, but an alist.
		v.visit_value(
			Site::ProcSlot {
				proc: &proc,
				field: ProcField::Dot,
				index: u32::MAX,
			},
			Value {
				tag: TAG_ALIST,
				data: 99,
			},
		);

		assert!(v.report.suspended_proc_list_owners.is_empty());
	}

	#[test]
	fn a_turf_var_holding_the_victim_is_a_finding() {
		// Turf values arrive as ordinary `Site::Var`s off `walk_varblock`, so a
		// turf holder must report like any other var. Whether the scan walks
		// turfs at all is `scan_over_fake_heap`'s job.
		let mut v = VictimVisitor::new(0x21, 4242);
		let h = holder(HolderKind::Turf, 14732, u32::MAX);

		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 11,
			},
			Value {
				tag: 0x21,
				data: 4242,
			},
		);

		assert_eq!(v.report.findings.len(), 1);
		let f = &v.report.findings[0];
		assert_eq!(f.holder_kind, HolderKind::Turf);
		assert_eq!(f.holder_id, 14732, "turf holder id is the map cell");
		assert_eq!(
			f.var_name_id, 11,
			"turf vars carry real names, unlike alists"
		);
	}

	#[test]
	fn a_datum_held_only_as_an_alist_key_is_an_alist_key_row() {
		// An alist has no vector part, so its BST node's key is the reference's
		// only home. Without the key half of the arm this produced no row and
		// the victim read as unreferenced.
		let mut v = VictimVisitor::new(0x21, 4242);
		let alist = test_alist(7);

		v.visit_value(
			Site::AlistValue {
				alist: &alist,
				key: Value {
					tag: 0x21,
					data: 4242,
				},
			},
			// Deliberately *not* the victim: the value half must contribute
			// nothing, or this passes for the wrong reason.
			Value { tag: 0x2A, data: 1 },
		);

		assert_eq!(v.report.list_findings.len(), 1);
		let f = &v.report.list_findings[0];
		assert_eq!(f.container, Container::Alist(7));
		assert!(matches!(f.slot, ListSlot::Key(0)), "got {:?}", f.slot);
		assert_eq!((f.length, f.ref_count), (2, 3));
		assert_eq!(v.leaking.iter().copied().collect::<Vec<_>>(), vec![
			Container::Alist(7)
		]);
		assert!(
			v.report.near_misses.is_empty(),
			"alist entries record no near-misses, the same as list entries"
		);
	}

	#[test]
	fn an_alist_key_holding_a_list_is_an_edge_for_the_owner_search() {
		let mut v = VictimVisitor::new(0x21, 4242);
		let alist = test_alist(7);

		v.visit_value(
			Site::AlistValue {
				alist: &alist,
				key: Value {
					tag: TAG_LIST,
					data: 99,
				},
			},
			Value { tag: 0x2A, data: 1 },
		);

		assert_eq!(v.list_edges.len(), 1);
		assert_eq!(v.list_edges[0].parent, Container::Alist(7));
		assert_eq!(v.list_edges[0].child, Container::List(99));
		assert!(matches!(v.list_edges[0].slot, ListOwnerSlot::AlistKey));
		assert!(
			v.leaking.is_empty(),
			"holding a list is not holding the victim"
		);
	}

	#[test]
	fn table_stats_count_leaking_lists_and_alists_apart() {
		// `varblocks` per container table is "how many of these hold the
		// victim", so one leaking alist must not show up in the list row.
		let mut v = VictimVisitor::new(0x21, 4242);
		v.leaking.insert(Container::List(1));
		v.leaking.insert(Container::Alist(1));
		v.leaking.insert(Container::Alist(2));
		v.table_done(HolderKind::List, &TableStats::default());
		v.table_done(HolderKind::Alist, &TableStats::default());
		assert_eq!(v.report.list.varblocks, 1);
		assert_eq!(v.report.alist.varblocks, 2);
	}

	#[test]
	fn a_list_key_row_replaces_its_vector_rows_and_counts_them() {
		// `L += D; L += D; L[D] = 1` - two element slots behind one tree node.
		// One row survives, and it says how many it stands for, because
		// claiming a single holder here would mean nulling the key and still
		// leaking.
		let mut v = VictimVisitor::new(0x21, 4242);
		let list = test_list(5, 2, 3);
		let victim = Value {
			tag: 0x21,
			data: 4242,
		};

		v.visit_value(
			Site::ListVector {
				list: &list,
				index: 0,
			},
			victim,
		);
		v.visit_value(
			Site::ListVector {
				list: &list,
				index: 1,
			},
			victim,
		);
		v.visit_value(
			Site::ListAssocValue {
				list: &list,
				key: victim,
			},
			Value { tag: 0x2A, data: 1 },
		);
		v.table_done(HolderKind::List, &TableStats::default());

		assert_eq!(v.report.list_findings.len(), 1, "one row per keyed list");
		assert!(
			matches!(v.report.list_findings[0].slot, ListSlot::Key(2)),
			"got {:?}",
			v.report.list_findings[0].slot
		);
		assert_eq!(
			v.report.list.varblocks, 1,
			"still one distinct leaking list"
		);
	}

	#[test]
	fn a_key_and_value_both_matching_report_two_holders() {
		// `A[D] = D` really is two references, so it has to read as two.
		let mut v = VictimVisitor::new(0x21, 4242);
		let alist = test_alist(7);
		let victim = Value {
			tag: 0x21,
			data: 4242,
		};

		v.visit_value(
			Site::AlistValue {
				alist: &alist,
				key: victim,
			},
			victim,
		);

		assert_eq!(v.report.list_findings.len(), 2);
		assert!(
			matches!(v.report.list_findings[0].slot, ListSlot::Assoc),
			"the value half"
		);
		assert!(
			matches!(v.report.list_findings[1].slot, ListSlot::Key(0)),
			"the key half"
		);
	}

	#[test]
	fn an_alist_key_row_never_folds_the_rows_of_the_list_with_its_number() {
		// List 7 has the victim as an element; alist 7 has it as a key. A fold
		// keyed on the bare number would swallow the list's element row.
		let mut v = VictimVisitor::new(0x21, 4242);
		let list = test_list(7, 1, 1);
		let alist = test_alist(7);
		let victim = Value {
			tag: 0x21,
			data: 4242,
		};

		v.visit_value(
			Site::ListVector {
				list: &list,
				index: 0,
			},
			victim,
		);
		v.visit_value(
			Site::AlistValue {
				alist: &alist,
				key: victim,
			},
			Value { tag: 0x2A, data: 1 },
		);
		v.table_done(HolderKind::List, &TableStats::default());

		let rows: Vec<Container> = v.report.list_findings.iter().map(|f| f.container).collect();
		assert_eq!(rows, vec![Container::List(7), Container::Alist(7)]);
		assert!(matches!(
			v.report.list_findings[0].slot,
			ListSlot::Vector(0)
		));
	}

	#[test]
	fn a_list_key_row_is_left_alone_when_no_vector_row_shares_its_list() {
		// A keyed list whose element rows never matched keeps a 0 payload,
		// which `resolve` floors to 1. Guards the fold against inventing a
		// count.
		let mut v = VictimVisitor::new(0x21, 4242);
		let list = test_list(5, 2, 3);

		v.visit_value(
			Site::ListAssocValue {
				list: &list,
				key: Value {
					tag: 0x21,
					data: 4242,
				},
			},
			Value { tag: 0x2A, data: 1 },
		);
		v.table_done(HolderKind::List, &TableStats::default());

		assert_eq!(v.report.list_findings.len(), 1);
		assert!(matches!(v.report.list_findings[0].slot, ListSlot::Key(0)));
	}

	#[test]
	fn an_alist_value_holding_the_victim_is_an_alist_value_row() {
		let mut v = VictimVisitor::new(0x21, 4242);
		let alist = test_alist(7);

		v.visit_value(
			Site::AlistValue {
				alist: &alist,
				key: Value { tag: 6, data: 123 },
			},
			Value {
				tag: 0x21,
				data: 4242,
			},
		);

		assert!(v.report.findings.is_empty(), "an alist row, not a var row");
		assert_eq!(v.report.list_findings.len(), 1);
		let f = &v.report.list_findings[0];
		assert_eq!(f.container, Container::Alist(7));
		assert!(matches!(f.slot, ListSlot::Assoc));
		assert_eq!((f.length, f.ref_count), (2, 3));
	}

	#[test]
	fn alist_values_holding_containers_are_edges_tagged_as_alists() {
		// An alist holding a list, and an alist holding an alist. Both edges
		// carry the parent as `Container::Alist`, so the owner search can walk
		// up past the alist instead of stopping at it.
		let mut v = VictimVisitor::new(0x21, 4242);
		let alist = test_alist(7);
		for (data_tag, data) in [(TAG_LIST, 99), (TAG_ALIST, 8)] {
			v.visit_value(
				Site::AlistValue {
					alist: &alist,
					key: Value { tag: 6, data: 123 },
				},
				Value {
					tag: data_tag,
					data,
				},
			);
		}

		let edges: Vec<(Container, Container)> =
			v.list_edges.iter().map(|e| (e.parent, e.child)).collect();
		assert_eq!(edges, vec![
			(Container::Alist(7), Container::List(99)),
			(Container::Alist(7), Container::Alist(8)),
		]);
		assert!(matches!(v.list_edges[0].slot, ListOwnerSlot::AssocValue {
			key_tag: 6,
			key_data: 123
		}));
		assert!(v.report.list_owners.is_empty(), "owners come from the BFS");
	}
}
