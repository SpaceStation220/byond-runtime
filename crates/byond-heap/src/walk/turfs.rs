//! The per-turf VarBlock walk - a bucket-chain traversal, not a slot table.
//!
//! Every other walk in this crate indexes a dense pointer array. Turf vars do
//! not live in one: BYOND hangs them off a hash table keyed by map cell, and
//! allocates a node only once a turf has a var written away from its type
//! default. So the population is "modified turfs", not every map cell - but it
//! is unbounded upward on a scripted map, which is why every loop here is
//! budgeted rather than trusted.
//!
//! This is what made turf-held lists show up as orphans in the census: a list
//! stored in a turf var had no visited storage class naming it.
//!
//! Deliberately **no `visit_instance`**. That callback promises a live object
//! of `holder.kind` whose byte formula may read its fields, and a tracking node
//! is not a turf - it is a side table about one. Skipping it keeps the instance
//! counts and the `GetServerMemUsage` comparison exactly where they were; this
//! closes an ownership gap, not a byte gap.

use crate::{
	globals,
	raw_types::TurfVarNode,
	walk::{HeapVisitor, Holder, HolderKind, MIN_PLAUSIBLE_PTR, TableStats, walk_varblock},
};
use std::{
	ops::Range,
	sync::atomic::{AtomicBool, AtomicU32, Ordering},
};

/// Sanity cap on the bucket count. A 937k-cell station needs roughly a million
/// buckets, so this leaves ~4x headroom while still bounding the read at 16 MB.
const MAX_SANE_TURF_BUCKETS: usize = 1 << 22;

/// Per-chain cap. **This is the cycle bound**: a `next` pointer that loops back
/// terminates here rather than spinning, so no visited-set is needed. A real
/// bucket holding 65k colliding turfs would mean the hash is broken anyway.
pub(super) const MAX_TURF_CHAIN_LEN: u32 = 1 << 16;

/// Total node budget across all buckets, so a table full of cyclic chains
/// cannot run `MAX_TURF_CHAIN_LEN * bucket_count` times.
const MAX_TURF_NODES: u32 = 1 << 22;

/// Whether a bucket count can be the length of a real hash table.
///
/// BYOND masks with `count - 1`, so the count is always a power of two. A
/// mis-resolved global almost never is, which makes this the cheapest available
/// check on a wrong operand index - the failure mode `verify_recipes` exists to
/// catch, caught a second time at runtime.
fn bucket_count_sane(count: usize) -> bool {
	count != 0 && count.is_power_of_two() && count <= MAX_SANE_TURF_BUCKETS
}

/// Walk the per-turf var tracking table: a bucket array of singly-linked nodes,
/// one per turf with a var set away from its type default.
///
/// # Safety
///
/// See the module-level safety contract in [`crate::walk`]: symbols resolved,
/// BYOND quiescent.
pub unsafe fn walk_turfs(visitor: &mut impl HeapVisitor) {
	let t = std::time::Instant::now();
	let stats = match turf_bucket_count() {
		Some(count) => walk_turf_range(0..count, &TurfBudget::new(), visitor),
		None => TableStats::default(),
	};
	visitor.table_done(HolderKind::Turf, &stats);
	debug_line!("scan turfs: {}ms", t.elapsed().as_millis());
}

/// How many buckets the turf table has, or `None` when it is unavailable on
/// this build, not allocated yet, or its size fails the sanity check.
///
/// # Safety
///
/// See the module-level safety contract in [`crate::walk`]: symbols resolved,
/// BYOND quiescent.
pub unsafe fn turf_bucket_count() -> Option<usize> {
	if !globals::turf_available() || (*globals::turf_var_table()).is_null() {
		return None;
	}
	bucket_count_from_mask()
}

/// The bucket count both per-cell hash tables share.
///
/// # Safety
///
/// `cell_hash_bucket_mask` must have resolved.
pub(super) unsafe fn bucket_count_from_mask() -> Option<usize> {
	// The array length is `mask + 1` by construction: BYOND stores the mask,
	// increments the same register, stores that as the count, then shifts it
	// into the malloc size. Reading the mask rather than the count is
	// deliberate - see byond_scan's census catalog.
	let mask = *globals::cell_hash_bucket_mask() as usize;
	let count = mask.checked_add(1).filter(|c| bucket_count_sane(*c));
	if count.is_none() {
		debug_line!("walk_turfs: implausible bucket mask {mask:#X}; skipping");
	}
	count
}

/// The node budget for one walk of the turf table, shared by every range of it
/// when the table is split across threads, so the cap stays
/// `MAX_TURF_NODES` for the whole table rather than per range.
pub struct TurfBudget {
	left: AtomicU32,
	cut: AtomicBool,
}

/// How many nodes a range takes from the shared budget at once. A range gives
/// back what it did not use when it finishes, so at most this many per
/// running range sit unused at any moment.
const CLAIM_CHUNK: u32 = 1024;

impl TurfBudget {
	#[must_use]
	pub fn new() -> Self {
		Self::with_nodes(MAX_TURF_NODES)
	}

	/// A budget of `nodes` instead of the real cap, for a caller testing how it
	/// handles [`TurfBudget::cut`] on a small heap.
	#[must_use]
	pub fn with_nodes(nodes: u32) -> Self {
		Self {
			left: AtomicU32::new(nodes),
			cut: AtomicBool::new(false),
		}
	}

	/// Whether some chain was dropped because the budget ran out. With several
	/// ranges walking at once, which nodes went unwalked then depends on
	/// thread timing, so a caller that needs the serial result has to walk
	/// again.
	#[must_use]
	pub fn cut(&self) -> bool {
		self.cut.load(Ordering::Relaxed)
	}

	fn claim(&self, nodes: u32) -> u32 {
		self.left
			.try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
				(left != 0).then(|| left - left.min(nodes))
			})
			.map_or(0, |left| left.min(nodes))
	}
}

impl Default for TurfBudget {
	fn default() -> Self {
		Self::new()
	}
}

/// Nodes one range has taken from a [`TurfBudget`] and not used yet; the
/// unused ones go back on drop.
pub(super) struct NodeClaim<'a> {
	budget: &'a TurfBudget,
	held: u32,
}

impl<'a> NodeClaim<'a> {
	pub(super) fn new(budget: &'a TurfBudget) -> Self {
		Self { budget, held: 0 }
	}

	/// Take one node, or set the budget's `cut` flag and say no.
	pub(super) fn take_one(&mut self) -> bool {
		if self.held == 0 {
			self.held = self.budget.claim(CLAIM_CHUNK);
			if self.held == 0 {
				self.budget.cut.store(true, Ordering::Relaxed);
				return false;
			}
		}
		self.held -= 1;
		true
	}
}

impl Drop for NodeClaim<'_> {
	fn drop(&mut self) {
		self.budget.left.fetch_add(self.held, Ordering::Relaxed);
	}
}

/// Walk the buckets in `buckets` as [`walk_turfs`] walks them, drawing nodes
/// from `budget`, but without calling `table_done`: same contract as
/// [`crate::walk::walk_list_range`], with `table_count` counting buckets.
///
/// # Safety
///
/// See the module-level safety contract in [`crate::walk`]: symbols resolved,
/// BYOND quiescent. `buckets` must lie within `0..turf_bucket_count()`, which
/// must have returned `Some`.
pub unsafe fn walk_turf_range(
	buckets: Range<usize>,
	budget: &TurfBudget,
	visitor: &mut impl HeapVisitor,
) -> TableStats {
	// A 4-byte pointer array, so the caller's `4 * table_count` overhead charge
	// is exactly right. Note BYOND charges 8 * count for this pair of globals
	// because a second, parallel array shares the sizing; we walk only this
	// one.
	let mut stats = TableStats {
		table_count: buckets.len(),
		..TableStats::default()
	};
	let table = *globals::turf_var_table();
	let mut claim = NodeClaim::new(budget);
	// On a map big enough that `map_cell_count >= 520192`, BYOND's own lookup
	// truncates the mask to 16 bits, so buckets above 0xFFFF never get
	// populated. Walking them is still in-bounds - they are just
	// guaranteed-empty - so this costs a pointer read each and nothing else.
	for i in buckets {
		walk_bucket_chain(*table.add(i), &mut claim, &mut stats, visitor);
	}
	stats
}

/// Walk one bucket's chain.
///
/// Split out from [`walk_turf_range`] so a corrupt or cyclic chain can be
/// tested on hand-built nodes - putting a 65k-node cycle in the shared fake
/// heap would poison every other turf assertion's counters.
unsafe fn walk_bucket_chain(
	head: *const TurfVarNode,
	claim: &mut NodeClaim<'_>,
	stats: &mut TableStats,
	visitor: &mut impl HeapVisitor,
) {
	let mut cur = head;
	let mut steps = 0u32;
	while !cur.is_null() {
		// Same backstop as `walk_varblock`'s: a mis-resolved bucket array would
		// hand back small integers, and dereferencing one faults. Drop the
		// chain rather than the whole table - one bad bucket says nothing
		// about the rest.
		if (cur as usize) < MIN_PLAUSIBLE_PTR {
			debug_line!("walk_turfs: bogus chain pointer {cur:p}; dropping bucket");
			return;
		}
		if steps >= MAX_TURF_CHAIN_LEN || !claim.take_one() {
			debug_line!("walk_turfs: chain budget exhausted; dropping rest of bucket");
			return;
		}
		steps += 1;

		let node = &*cur;
		stats.live_objects += 1;
		// SAFETY: `cur` just passed the bogus-pointer and chain-budget checks
		// above and is about to be dereferenced as `node` on the next line.
		unsafe { visitor.visit_storage_node(HolderKind::Turf, cur as *const u8) };
		// No deletion flag on a tracking node - unlike a datum, there is no
		// mid-deletion state to skip, so `skipped_deleting` stays 0 for this
		// table.
		let holder = Holder {
			kind: HolderKind::Turf,
			id: node.cell,
			// Turfs do have a typepath, but it lives on the map cell record
			// rather than on this node, and reaching it would mean walking a
			// structure the census does not otherwise touch. Reported as "no
			// typepath" instead of guessed.
			type_id: u32::MAX,
		};
		let entries = walk_varblock(&raw const node.var_block, &holder, visitor);
		if entries > 0 {
			stats.varblocks += 1;
			stats.var_entries += entries;
		}
		cur = node.next;
	}
}

#[cfg(test)]
mod tests {
	use super::{
		MAX_SANE_TURF_BUCKETS, MAX_TURF_CHAIN_LEN, MAX_TURF_NODES, NodeClaim, TurfBudget,
		bucket_count_sane, walk_bucket_chain,
	};
	use crate::{
		raw_types::{TurfVarNode, Value, VarArrayEntry, VarBlock},
		walk::{HeapVisitor, Site, TableStats},
	};
	use std::sync::atomic::Ordering;

	#[derive(Default)]
	struct Counter {
		values: usize,
	}

	impl HeapVisitor for Counter {
		fn visit_value(&mut self, _site: Site<'_>, _value: Value) {
			self.values += 1;
		}
	}

	#[test]
	fn bucket_count_of_zero_or_non_power_of_two_is_rejected() {
		// BYOND masks with `count - 1`, so a real count is always a power of
		// two. This is the runtime half of the guard against a wrong operand
		// index.
		assert!(bucket_count_sane(1));
		assert!(bucket_count_sane(1024));
		assert!(bucket_count_sane(MAX_SANE_TURF_BUCKETS));
		assert!(!bucket_count_sane(0));
		assert!(!bucket_count_sane(3));
		assert!(!bucket_count_sane(1000));
		assert!(!bucket_count_sane(MAX_SANE_TURF_BUCKETS * 2));
	}

	fn empty_block() -> VarBlock {
		let entries: Vec<VarArrayEntry> = vec![VarArrayEntry {
			var_slot_index: 0,
			var_name_id: 1,
			value_tag: 0x2A,
			value_data: 0,
		}];
		VarBlock {
			var_array_ptr: Box::leak(entries.into_boxed_slice()).as_mut_ptr(),
			var_count: 1,
			var_capacity: 1,
			generation_ctr: 0,
			lock: 0,
			_pad: 0,
			observer_ptr: 0,
		}
	}

	#[test]
	fn turf_chain_cycle_terminates_instead_of_hanging() {
		// A `next` pointing back at its own node. Asserting the budget was
		// *exhausted* rather than merely that we returned: delete the cap and
		// this fails by name instead of as an unattributed CI timeout.
		let node = Box::leak(Box::new(TurfVarNode {
			cell: 1,
			next: std::ptr::null(),
			var_block: empty_block(),
		}));
		node.next = &raw const *node;

		let budget = TurfBudget::new();
		let mut stats = TableStats::default();
		let mut visitor = Counter::default();
		unsafe {
			walk_bucket_chain(
				&raw const *node,
				&mut NodeClaim::new(&budget),
				&mut stats,
				&mut visitor,
			);
		}
		assert_eq!(
			MAX_TURF_NODES - budget.left.load(Ordering::Relaxed),
			MAX_TURF_CHAIN_LEN,
			"the per-chain cap, not the global budget, must be what stops a cycle"
		);
		assert_eq!(stats.live_objects, MAX_TURF_CHAIN_LEN as usize);
		assert!(!budget.cut(), "a chain cap is not the budget running out");
	}

	#[test]
	fn a_bogus_chain_head_is_skipped_rather_than_dereferenced() {
		// What a mis-resolved bucket array looks like. Dereferencing this
		// faults, so "no values visited and no crash" is the whole assertion.
		let budget = TurfBudget::new();
		let mut stats = TableStats::default();
		let mut visitor = Counter::default();
		unsafe {
			walk_bucket_chain(
				0x1234 as *const TurfVarNode,
				&mut NodeClaim::new(&budget),
				&mut stats,
				&mut visitor,
			);
		}
		assert_eq!(visitor.values, 0);
		assert_eq!(stats.live_objects, 0);
		assert_eq!(budget.left.load(Ordering::Relaxed), MAX_TURF_NODES);
	}

	/// A chain of `len` good nodes, each holding one var.
	fn chain(len: usize) -> *const TurfVarNode {
		(0..len).fold(std::ptr::null(), |next, cell| {
			&raw const *Box::leak(Box::new(TurfVarNode {
				cell: cell as u32,
				next,
				var_block: empty_block(),
			}))
		})
	}

	#[test]
	fn a_finished_range_gives_its_unused_nodes_back() {
		// The first claim takes all 3 nodes and uses 1. Without the refund the
		// second range would find the budget empty and drop both its nodes.
		let budget = TurfBudget::with_nodes(3);
		let mut first = TableStats::default();
		let mut second = TableStats::default();
		let mut visitor = Counter::default();
		unsafe {
			walk_bucket_chain(
				chain(1),
				&mut NodeClaim::new(&budget),
				&mut first,
				&mut visitor,
			);
			walk_bucket_chain(
				chain(2),
				&mut NodeClaim::new(&budget),
				&mut second,
				&mut visitor,
			);
		}
		assert_eq!(first.live_objects, 1);
		assert_eq!(second.live_objects, 2);
		assert!(!budget.cut());
	}

	#[test]
	fn running_out_of_budget_sets_cut() {
		let budget = TurfBudget::with_nodes(1);
		let mut stats = TableStats::default();
		let mut visitor = Counter::default();
		unsafe {
			walk_bucket_chain(
				chain(2),
				&mut NodeClaim::new(&budget),
				&mut stats,
				&mut visitor,
			);
		}
		assert_eq!(stats.live_objects, 1);
		assert!(budget.cut());
	}

	#[test]
	fn a_mid_chain_bogus_pointer_drops_the_rest_of_the_bucket() {
		// The first node is real, its `next` is garbage. The good node's rows
		// must still be reported - one bad bucket says nothing about the
		// nodes before it.
		let node = Box::leak(Box::new(TurfVarNode {
			cell: 7,
			next: 0x40 as *const TurfVarNode,
			var_block: empty_block(),
		}));
		let budget = TurfBudget::new();
		let mut stats = TableStats::default();
		let mut visitor = Counter::default();
		unsafe {
			walk_bucket_chain(
				&raw const *node,
				&mut NodeClaim::new(&budget),
				&mut stats,
				&mut visitor,
			);
		}
		assert_eq!(visitor.values, 1);
		assert_eq!(stats.live_objects, 1);
	}
}
