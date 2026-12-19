//! Retained size, approximated by the refcount-1 trick.
//!
//! Exclusive bytes under-report badly: a datum holding a 40 MB list looks 28
//! bytes wide, which is exactly backwards from what someone hunting a leak
//! needs. True retained size wants a dominator tree, which is far more
//! machinery than this deserves.
//!
//! Cheap approximation instead. `RawList.ref_count` is at `+16`. If it is 1 the
//! list has exactly one holder, so its bytes can be charged to that holder and
//! the chain walked upward. If it is greater, ownership is genuinely ambiguous
//! and the bytes go to a `<shared>` bucket that is labeled as unattributed
//! rather than silently spread around.
//!
//! One extra field read, no graph algorithms, and the parts it cannot attribute
//! are visible instead of wrong.

use crate::{
	bitset::BitSet,
	bytes::Sizing,
	census::{Lists, OwnerSite},
	owners::OwnerPaths,
};
use byond_heap::walk::ListWalkStatus;
use rustc_hash::FxHashMap;

/// Cap on how far up an ownership chain to walk before giving up. Matches the
/// render cap so a list that prints as `...` also lands in `<deep>`.
const MAX_CHAIN_HOPS: usize = 64;

/// A `type::var` pair - the key the grouped list view rolls up on.
///
/// `vis_contents`/`vis_locs` are not string-table names, but
/// [`VisField::slot_sentinel`] already maps them into the top of the var-name
/// id space for exactly this reason, so they fit the same 8-byte key rather
/// than needing a variant of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VarKey {
	pub type_id: u32,
	pub var_name_id: u32,
}

// Asserted for the same reason `ListEntry` is, one level down: this is a hash
// map *key*, so `FxHashMap`'s bucket carries it plus the 72-byte `VarTotals`
// plus a control byte. The map caps in the low thousands rather than scaling
// with the list table, so the number here is small - but a third `u32` would
// pad the key to 12 and there is no reason to spend that. `VisField` sentinels
// share the `var_name_id` space precisely so this stays two words.
const _: () = assert!(size_of::<VarKey>() == 8);

/// What one `type::var` pair holds, summed across every instance of that type.
///
/// This is the number the per-list view structurally cannot show: it caps at a
/// couple of thousand rows sorted by size, so a var with 8,000 instances of 2
/// KiB each is 16 MiB that never appears anywhere.
#[derive(Debug, Default, Clone, Copy)]
pub struct VarTotals {
	pub bytes: u64,
	/// Lists rolled up, nested ones included.
	pub lists: u64,
	/// Lists this var holds *directly* - i.e. how many instances have one.
	///
	/// Counted before the shared-list check, so this can exceed what `bytes`
	/// accounts for: a list held twice still has a direct holder, it just has
	/// no single owner its bytes can be charged to.
	pub direct_lists: u64,
	pub elements: u64,
	pub assoc_nodes: u64,
	/// Empty lists rolled up, nested ones included. The empty counterpart of
	/// [`Self::lists`], and charged from the same arm.
	pub empty_lists: u64,
	/// Empty lists this var holds *directly*. Counterpart of
	/// [`Self::direct_lists`], and counted in the same place - before the
	/// shared check, so it does not care about refcounts. That is what makes
	/// it the honest answer to "how many empty lists does this var have":
	/// a var demonstrably holds one whether or not its bytes can be charged.
	pub empty_direct: u64,
	/// Bytes from the rolled-up empties. Counterpart of [`Self::bytes`], so
	/// this can read 0 against a non-zero `empty_direct` for exactly the
	/// reason that pair already can.
	pub empty_bytes: u64,
	/// Elements those empties still have room for - `allocated` summed.
	/// Non-zero means lists left holding a vector remnant, typically 4 slots
	/// each from having been emptied an element at a time rather than in one
	/// `Cut()`. Slots whose capacity failed
	/// the sanity guard contribute nothing, same refusal `bytes` makes via
	/// `capacity_sane`.
	pub empty_capacity: u64,
}

impl VarTotals {
	/// Whether this pair belongs in the empty view at all.
	///
	/// One definition, two callers - the narrowing in
	/// [`crate::report::retain_empty_groups`] and the count in the header. Two
	/// copies of "does this row have empties" is two chances for the notice to
	/// claim a different total than the table it sits above.
	#[must_use]
	pub fn has_empty(&self) -> bool {
		self.empty_direct > 0 || self.empty_lists > 0
	}

	/// How many empty lists this pair is answerable for, for ranking.
	///
	/// The larger of the two counters, because neither one sees every row and
	/// sorting on either alone buries the other:
	///
	/// - a var holding one list that is full of 8,000 empties has `empty_direct
	///   == 0` - the empties hang off the *list*, not the var - yet it is
	///   exactly the row someone hunting empty lists wants first.
	/// - a var holding an empty that is referenced twice has `empty_lists ==
	///   0`, because no single holder can be charged for it.
	///
	/// Not a sum: on the ordinary row, where a var directly holds N
	/// uniquely-held empties, both counters read N and adding them would
	/// double every normal row against the two edge cases above.
	#[must_use]
	pub fn empty_rank(&self) -> u64 {
		self.empty_direct.max(self.empty_lists)
	}
}

/// List bytes, attributed to whoever retains them.
#[derive(Debug, Default)]
pub struct Retained {
	/// Bytes charged to an ObjTypepath index, via a uniquely-owned chain.
	pub by_type: FxHashMap<u32, u64>,
	/// The same attribution, split one level finer - by the var holding it
	/// rather than just the type. Fed from the same `match` arm as `by_type`,
	/// so the two cannot disagree about what was attributable.
	pub by_var: FxHashMap<VarKey, VarTotals>,
	/// Bytes reached from a global var rather than an instance.
	pub global_bytes: u64,
	/// Bytes on a list held more than once. Honestly unattributed - this is the
	/// number the approximation gives up on, so it is reported, not hidden.
	pub shared_bytes: u64,
	/// Bytes on lists no named root reaches.
	pub orphan_bytes: u64,
	/// Bytes whose ownership chain ran past [`MAX_CHAIN_HOPS`].
	pub deep_bytes: u64,
	/// Bytes reached from an alist rather than an instance. Named, but not a
	/// typepath to charge - the same treatment client slots get, and for the
	/// same reason: nothing tracks who holds the alist.
	pub alist_bytes: u64,
}

impl Retained {
	/// Everything the approximation could not pin on a typepath.
	#[must_use]
	pub fn unattributed_bytes(&self) -> u64 {
		self.shared_bytes
			+ self.orphan_bytes
			+ self.deep_bytes
			+ self.global_bytes
			+ self.alist_bytes
	}

	/// Empty lists a named `type::var` holds directly, summed over every pair.
	///
	/// Subtracted from the world's empty count, this is "empty lists no named
	/// var claims" - nested inside another list, sitting in a global, or
	/// orphaned. Summed here, over the whole map, rather than by a consumer
	/// over the rows it was shipped: those rows are capped, and a short sum
	/// would inflate the gap into a coverage failure that is not real.
	///
	/// Uses [`VarTotals::empty_direct`] rather than `empty_lists` so the
	/// subtraction cannot double-count a nested list against its parent's var,
	/// and so refcounts stay out of a question that has nothing to do with
	/// them.
	#[must_use]
	pub fn empty_attributed(&self) -> u64 {
		self.by_var.values().map(|t| t.empty_direct).sum()
	}

	/// Pairs holding at least one empty list - i.e. how many rows the empty
	/// view has before any cap is applied.
	#[must_use]
	pub fn empty_groups_total(&self) -> usize {
		self.by_var.values().filter(|t| t.has_empty()).count()
	}
}

/// Where an ownership chain ended up.
enum Root {
	Var(VarKey),
	Global,
	Alist,
	Shared,
	Orphan,
	TooDeep,
}

/// The `type::var` pair a site names, for the two sites that name one.
///
/// Shared by the chain-climb and the direct-holder count so they cannot key the
/// same list two different ways.
fn var_key(site: &OwnerSite) -> Option<VarKey> {
	match site {
		OwnerSite::Var {
			type_id,
			var_name_id,
			..
		} => Some(VarKey {
			type_id: *type_id,
			var_name_id: *var_name_id,
		}),
		// A list in `vis_contents` is retained by that atom exactly as much as
		// one in a var would be, so it gets a row under the sentinel name.
		OwnerSite::VisVector { type_id, which, .. } => Some(VarKey {
			type_id: *type_id,
			var_name_id: which.slot_sentinel(),
		}),
		OwnerSite::Global { .. }
		| OwnerSite::ListIndex { .. }
		| OwnerSite::ListAssoc { .. }
		| OwnerSite::ClientSlot { .. }
		| OwnerSite::AlistValue { .. }
		| OwnerSite::ProcSlot { .. } => None,
	}
}

/// Chase a list's owner chain to whatever names it.
///
/// A shared list anywhere in the chain poisons the whole thing: if the parent
/// has two holders then the child's bytes cannot be pinned on either, so the
/// answer is `Shared` rather than an arbitrary pick.
fn root_of(list_id: u32, paths: &OwnerPaths<'_>, uniquely_held: &BitSet) -> Root {
	let mut current = list_id;
	for _ in 0..MAX_CHAIN_HOPS {
		let Some(site) = paths.get(current) else {
			return Root::Orphan;
		};
		// The two sites that name a `type::var` both terminate the chain, and
		// `var_key` is the single place that decides which those are - the
		// direct count in `attribute` keys off the same function, so the two
		// cannot disagree about what counts as a var.
		if let Some(key) = var_key(site) {
			return Root::Var(key);
		}
		match site {
			// Handled above. Spelled out rather than wildcarded so that adding
			// an `OwnerSite` variant is still a compile error here.
			OwnerSite::Var { .. } | OwnerSite::VisVector { .. } => return Root::Orphan,
			OwnerSite::Global { .. } => return Root::Global,
			// A client's fixed slots are per-connection, not per-typepath.
			// Treat them like globals: named, but not a type to charge.
			OwnerSite::ClientSlot { .. } => return Root::Global,
			// Same reasoning as a client slot: named, single-frame, not a type.
			OwnerSite::ProcSlot { .. } => return Root::Global,
			// Named but unattributable, like a client slot - except it gets its
			// own bucket so a reader can tell "held by an alist" from "held by
			// a global", which are very different things to go fix.
			OwnerSite::AlistValue { .. } => return Root::Alist,
			OwnerSite::ListIndex { parent, .. } | OwnerSite::ListAssoc { parent, .. } => {
				// The parent has to be uniquely owned too, or this list's bytes
				// are no more attributable than the parent's are. A parent
				// outside the table reads as not-uniquely-held, same as one
				// that was never walked - which is what the ref count 0
				// those slots carried always meant.
				if !uniquely_held.get(*parent as usize) {
					return Root::Shared;
				}
				current = *parent;
			}
		}
	}
	Root::TooDeep
}

/// Attribute every list's bytes to whoever retains them.
///
/// Fails rather than aborts when the ref-count array does not fit - see
/// [`crate::dense`].
pub fn attribute(
	lists: &Lists,
	paths: &OwnerPaths<'_>,
	sizing: Sizing,
) -> Result<Retained, String> {
	// Dense, keyed by list id, for the same reason `OwnerPaths` is: ids are
	// indices into BYOND's list table, so the hash map this replaced spent ~75
	// MB on a four-million-list world emulating an array a fifth its size -
	// and allocated it moments after the map that actually blew up.
	//
	// One *bit* per list rather than the ref count itself, because the only
	// question anything asks of it is `== 1` (see `root_of`). That is 0.5 MB
	// against 16 MB on a four-million-list world. Storing the count would let a
	// future reader ask "how many holders does list N have", which sounds
	// useful and is not: `ListEntry::ref_count` answers that directly, and
	// this array only ever exists to answer it about a *parent* mid-chain.
	let mut uniquely_held = BitSet::try_new(paths.list_count())?;
	for (id, entry) in lists.iter() {
		if entry.ref_count == 1 {
			uniquely_held.set(id as usize);
		}
	}

	let mut out = Retained::default();
	for (id, entry) in lists.iter() {
		let bytes = entry.bytes(sizing);

		// Counted before the shared check below, deliberately: a list held
		// twice still has a direct holder, so the var should say "8,000
		// instances have one of me" even when none of those bytes can be
		// charged to it.
		if let Some(key) = paths.get(id).and_then(var_key) {
			let totals = out.by_var.entry(key).or_default();
			totals.direct_lists += 1;
			if entry.status == Some(ListWalkStatus::Empty) {
				totals.empty_direct += 1;
			}
		}

		// Held more than once: stop here rather than guessing which holder to
		// charge. A ref_count of 0 is a slot mid-teardown, equally
		// unattributable.
		if entry.ref_count != 1 {
			out.shared_bytes += bytes;
			continue;
		}
		match root_of(id, paths, &uniquely_held) {
			Root::Var(key) => {
				// Both, from the one arm - `by_type` is what the Overview's
				// retained section has always shown, and rolling it up from
				// `by_var` afterwards would be a second chance to disagree.
				*out.by_type.entry(key.type_id).or_default() += bytes;
				let totals = out.by_var.entry(key).or_default();
				totals.bytes += bytes;
				totals.lists += 1;
				// Only a walked list's `length` is a real number. A corrupt
				// slot claiming nine million elements would otherwise put
				// that straight into the column, the same way its
				// `allocated` would have gone into `bytes` without
				// `capacity_sane`.
				if entry.status.is_some_and(ListWalkStatus::is_walked) {
					totals.elements += u64::from(entry.length);
				}
				totals.assoc_nodes += u64::from(entry.assoc_nodes);
				if entry.status == Some(ListWalkStatus::Empty) {
					totals.empty_lists += 1;
					totals.empty_bytes += bytes;
					// `bytes` already refused a bogus capacity via
					// `capacity_sane`; the slot count needs the same refusal
					// or one corrupt list owns the column.
					if entry.capacity_sane {
						totals.empty_capacity += u64::from(entry.allocated);
					}
				}
			}
			Root::Global => out.global_bytes += bytes,
			Root::Alist => out.alist_bytes += bytes,
			Root::Shared => out.shared_bytes += bytes,
			Root::Orphan => out.orphan_bytes += bytes,
			Root::TooDeep => out.deep_bytes += bytes,
		}
	}
	Ok(out)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{
		bytes::LIST_BASE,
		census::{ListEntry, OwnerEdge, OwnerSite},
		owners::resolve_from_slice,
	};
	use byond_heap::walk::{HolderKind, ListWalkStatus};

	/// Stand-in for a world's list table, comfortably past every id below.
	const TEST_LISTS: usize = 1024;

	fn resolve(edges: &[OwnerEdge]) -> OwnerPaths<'static> {
		resolve_from_slice(edges, TEST_LISTS).expect("a 1024-slot table always fits")
	}

	/// Attribute over a fixture's `(id, entry)` pairs. Takes a slice rather
	/// than a `Lists` so every fixture below can stay an array literal;
	/// `ListEntry` is `Copy`, so the build is a copy rather than a move.
	fn attributed(lists: &[(u32, ListEntry)], paths: &OwnerPaths<'_>) -> Retained {
		let lists = Lists::from_entries(TEST_LISTS, lists.iter().copied());
		attribute(&lists, paths, Sizing::True).expect("a 1024-slot table always fits")
	}

	fn entry(id: u32, allocated: u32, ref_count: u32) -> (u32, ListEntry) {
		(id, ListEntry {
			length: allocated,
			allocated,
			ref_count: ref_count as u16,
			assoc_nodes: 0,
			capacity_sane: true,
			status: Some(ListWalkStatus::Walked),
		})
	}

	/// A list holding nothing, optionally still sitting on vector capacity it
	/// used to need - i.e. what `Cut()` leaves behind.
	fn empty_entry(id: u32, allocated: u32, ref_count: u32) -> (u32, ListEntry) {
		let (id, entry) = entry(id, allocated, ref_count);
		(id, ListEntry {
			length: 0,
			status: Some(ListWalkStatus::Empty),
			..entry
		})
	}

	fn var_edge(type_id: u32, list_id: u32) -> OwnerEdge {
		OwnerEdge {
			site: OwnerSite::Var {
				kind: HolderKind::Datum,
				holder_id: 1,
				type_id,
				var_name_id: 10,
			},
			list_id,
		}
	}

	fn index_edge(parent: u32, list_id: u32) -> OwnerEdge {
		OwnerEdge {
			site: OwnerSite::ListIndex { parent, index: 0 },
			list_id,
		}
	}

	#[test]
	fn a_uniquely_owned_list_is_charged_to_its_holders_type() {
		let lists = [entry(1, 10, 1)];
		let edges = [var_edge(3, 1)];
		let r = attributed(&lists, &resolve(&edges));
		assert_eq!(r.by_type[&3], LIST_BASE + 80);
		assert_eq!(r.unattributed_bytes(), 0);
	}

	#[test]
	fn a_shared_list_goes_to_the_shared_bucket_not_to_a_type() {
		let lists = [entry(1, 10, 4)];
		let edges = [var_edge(3, 1)];
		let r = attributed(&lists, &resolve(&edges));
		assert!(r.by_type.is_empty());
		assert_eq!(r.shared_bytes, LIST_BASE + 80);
	}

	#[test]
	fn a_nested_uniquely_owned_chain_rolls_up_to_the_root_type() {
		// /datum::var -> list 1 -> list 2, both held once.
		let lists = [entry(1, 2, 1), entry(2, 10, 1)];
		let edges = [var_edge(3, 1), index_edge(1, 2)];
		let r = attributed(&lists, &resolve(&edges));
		assert_eq!(r.by_type[&3], (LIST_BASE + 16) + (LIST_BASE + 80));
	}

	#[test]
	fn a_parent_missing_from_the_inventory_poisons_the_chain_the_same_way_a_shared_one_does() {
		// The one edge the `uniquely_held` bitset has to get right: a parent
		// the walk never produced an entry for sets no bit, so it reads as
		// not-uniquely-held. That is the same answer the `Vec<u32>` this
		// replaced gave, where an unwritten slot kept its 0 and 0 != 1.
		// Charging list 2 to type 3 on the strength of a parent nobody ever
		// looked at would be a confidently wrong attribution.
		let lists = [entry(2, 10, 1)];
		let edges = [var_edge(3, 1), index_edge(1, 2)];
		let r = attributed(&lists, &resolve(&edges));
		assert!(r.by_type.is_empty());
		assert_eq!(r.shared_bytes, LIST_BASE + 80);
	}

	#[test]
	fn a_shared_parent_poisons_the_chain_below_it() {
		// list 2 is held once, but its parent list 1 is held three times - so
		// nothing downstream can be pinned on the root type either.
		let lists = [entry(1, 2, 3), entry(2, 10, 1)];
		let edges = [var_edge(3, 1), index_edge(1, 2)];
		let r = attributed(&lists, &resolve(&edges));
		assert!(r.by_type.is_empty());
		assert_eq!(r.shared_bytes, (LIST_BASE + 16) + (LIST_BASE + 80));
	}

	#[test]
	fn orphans_are_reported_rather_than_charged_anywhere() {
		let lists = [entry(9, 10, 1)];
		let r = attributed(&lists, &resolve(&[]));
		assert_eq!(r.orphan_bytes, LIST_BASE + 80);
		assert!(r.by_type.is_empty());
	}

	#[test]
	fn a_refcount_of_zero_counts_as_unattributable() {
		// Mid-teardown slot: no single holder to charge.
		let lists = [entry(1, 10, 0)];
		let edges = [var_edge(3, 1)];
		assert_eq!(
			attributed(&lists, &resolve(&edges)).shared_bytes,
			LIST_BASE + 80
		);
	}

	#[test]
	fn a_chain_longer_than_the_hop_cap_lands_in_deep_rather_than_looping() {
		let mut edges = vec![var_edge(3, 0)];
		let mut lists = vec![entry(0, 0, 1)];
		for i in 0..MAX_CHAIN_HOPS as u32 + 5 {
			edges.push(index_edge(i, i + 1));
			lists.push(entry(i + 1, 0, 1));
		}
		let r = attributed(&lists, &resolve(&edges));
		assert!(r.deep_bytes > 0, "the tail should give up, not spin");
		assert!(r.by_type[&3] > 0, "the head should still attribute");
	}

	fn key(type_id: u32) -> VarKey {
		VarKey {
			type_id,
			var_name_id: 10,
		}
	}

	#[test]
	fn a_nested_chain_rolls_up_onto_the_root_var_not_just_the_root_type() {
		// /datum::var -> list 1 -> list 2. The inner list is the whole point:
		// per-list rows would show two small entries and never say they are the
		// same var's cost.
		let lists = [entry(1, 2, 1), entry(2, 10, 1)];
		let edges = [var_edge(3, 1), index_edge(1, 2)];
		let r = attributed(&lists, &resolve(&edges));

		let totals = r.by_var[&key(3)];
		assert_eq!(totals.bytes, (LIST_BASE + 16) + (LIST_BASE + 80));
		assert_eq!(totals.lists, 2, "the nested one counts too");
		assert_eq!(totals.direct_lists, 1, "only list 1 hangs off the var");
		assert_eq!(totals.elements, 12);
		// The number the Overview has always shown must not move.
		assert_eq!(r.by_type[&3], totals.bytes);
	}

	#[test]
	fn a_shared_list_still_counts_as_a_direct_holding_even_though_its_bytes_do_not() {
		// Held four times, so nothing can be charged to the var - but the var
		// demonstrably has one, and a row reading zero instances would be
		// wrong.
		let lists = [entry(1, 10, 4)];
		let edges = [var_edge(3, 1)];
		let r = attributed(&lists, &resolve(&edges));

		let totals = r.by_var[&key(3)];
		assert_eq!(totals.direct_lists, 1);
		assert_eq!(totals.bytes, 0);
		assert_eq!(totals.lists, 0);
		assert_eq!(r.shared_bytes, LIST_BASE + 80);
	}

	#[test]
	fn two_instances_of_one_type_roll_into_a_single_var_row() {
		// The case the per-list view cannot show: individually small, jointly
		// the reason a var is worth looking at.
		let lists = [entry(1, 10, 1), entry(2, 10, 1)];
		let edges = [var_edge(3, 1), var_edge(3, 2)];
		let r = attributed(&lists, &resolve(&edges));

		let totals = r.by_var[&key(3)];
		assert_eq!(totals.lists, 2);
		assert_eq!(totals.direct_lists, 2);
		assert_eq!(totals.bytes, (LIST_BASE + 80) * 2);
		assert_eq!(r.by_var.len(), 1, "one row, not one per instance");
	}

	#[test]
	fn a_corrupt_length_does_not_reach_the_element_column() {
		// `bytes` already refuses a bogus `allocated` via `capacity_sane`;
		// `elements` needs the same refusal or one bad slot owns the column.
		let mut corrupt = entry(1, 10, 1);
		corrupt.1.length = 9_000_000;
		corrupt.1.status = Some(ListWalkStatus::LengthAbsurd);
		let edges = [var_edge(3, 1)];
		let r = attributed(&[corrupt], &resolve(&edges));

		assert_eq!(r.by_var[&key(3)].elements, 0);
		assert_eq!(r.by_var[&key(3)].lists, 1, "still counted as a list");
	}

	#[test]
	fn an_empty_list_counts_on_its_var_without_pretending_to_hold_elements() {
		let lists = [empty_entry(1, 0, 1)];
		let edges = [var_edge(3, 1)];
		let r = attributed(&lists, &resolve(&edges));

		let totals = r.by_var[&key(3)];
		assert_eq!(totals.empty_direct, 1);
		assert_eq!(totals.empty_lists, 1);
		assert_eq!(totals.empty_bytes, LIST_BASE, "a bare empty is header only");
		assert_eq!(totals.empty_capacity, 0);
		assert_eq!(totals.elements, 0, "an empty list holds nothing");
		// It is still a list, so the columns that count lists have to say so.
		assert_eq!(totals.lists, 1);
		assert_eq!(totals.direct_lists, 1);
	}

	#[test]
	fn a_cleared_list_still_charges_the_capacity_it_never_released() {
		// The whole reason this view exists: `length` reads 0, but the vector
		// for 64 elements is still allocated and still costing 512 bytes.
		let lists = [empty_entry(1, 64, 1)];
		let edges = [var_edge(3, 1)];
		let r = attributed(&lists, &resolve(&edges));

		let totals = r.by_var[&key(3)];
		assert_eq!(totals.empty_bytes, LIST_BASE + 512);
		assert_eq!(totals.empty_capacity, 64);
		assert_eq!(totals.empty_bytes, totals.bytes, "no non-empty list here");
	}

	#[test]
	fn a_shared_empty_list_still_counts_as_a_direct_holding() {
		// The empty twin of the shared-list test above: held four times, so no
		// bytes can be charged, but the var demonstrably has one and a row
		// reading zero empties would be wrong.
		let lists = [empty_entry(1, 8, 4)];
		let edges = [var_edge(3, 1)];
		let r = attributed(&lists, &resolve(&edges));

		let totals = r.by_var[&key(3)];
		assert_eq!(totals.empty_direct, 1);
		assert_eq!(totals.empty_lists, 0, "nothing to roll up onto the var");
		assert_eq!(totals.empty_bytes, 0);
		assert_eq!(r.shared_bytes, LIST_BASE + 64);
	}

	#[test]
	fn a_corrupt_capacity_does_not_reach_the_empty_capacity_column() {
		// Mirror of `a_corrupt_length_does_not_reach_the_element_column`, for
		// the other column an unsanitised slot could run away with.
		let mut corrupt = empty_entry(1, u32::MAX, 1);
		corrupt.1.capacity_sane = false;
		let edges = [var_edge(3, 1)];
		let r = attributed(&[corrupt], &resolve(&edges));

		let totals = r.by_var[&key(3)];
		assert_eq!(totals.empty_capacity, 0);
		assert_eq!(
			totals.empty_bytes, LIST_BASE,
			"header only, as `bytes` does"
		);
		assert_eq!(totals.empty_lists, 1, "still counted as an empty list");
	}

	#[test]
	fn an_empty_list_nested_in_a_list_rolls_up_onto_the_root_var() {
		// /datum::var -> list 1 -> an empty list. The nested one has no var of
		// its own, so without the rollup it belongs to nobody.
		let lists = [entry(1, 2, 1), empty_entry(2, 16, 1)];
		let edges = [var_edge(3, 1), index_edge(1, 2)];
		let r = attributed(&lists, &resolve(&edges));

		let totals = r.by_var[&key(3)];
		assert_eq!(totals.empty_lists, 1);
		assert_eq!(totals.empty_direct, 0, "the var holds list 1, not list 2");
		assert_eq!(totals.empty_bytes, LIST_BASE + 128);
		assert_eq!(totals.lists, 2, "both still count as lists");
	}

	#[test]
	fn a_list_past_the_owner_bound_is_charged_as_an_orphan_rather_than_panicking() {
		// `attribute` iterates the inventory but sizes `uniquely_held` off
		// `paths.list_count()`, so an id can be a real list and still have no
		// slot in the owner arrays. Indexing rather than a bounds-checked
		// write would panic here, and a panic inside a DM call takes
		// DreamDaemon with it.
		//
		// The two bounds do agree on the live path - both come from one
		// `list_table_count()` read while BYOND is quiescent - but nothing in
		// the types says so, and this is the whole cost of finding out
		// otherwise.
		//
		// This used to reach the same branch with an id past the *inventory*
		// (`u32::MAX - 3`). A dense `Lists` cannot hold one of those at all
		// now, so the surviving version of the risk is the two bounds
		// disagreeing.
		let lists = Lists::from_entries(TEST_LISTS * 2, [entry(9, 10, 1), entry(1_500, 10, 1)]);
		let edges = [var_edge(3, 9)];
		let paths = resolve(&edges);
		assert!(lists.slots() > paths.list_count(), "the point of the test");

		let r = attribute(&lists, &paths, Sizing::True).expect("a 1024-slot table always fits");
		assert_eq!(
			r.by_type[&3],
			LIST_BASE + 80,
			"the in-range list still lands"
		);
		assert_eq!(
			r.orphan_bytes,
			LIST_BASE + 80,
			"the out-of-range one is not"
		);
	}
}
