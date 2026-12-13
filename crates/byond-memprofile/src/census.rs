//! The census visitor: what is in memory, grouped by typepath.
//!
//! One walk produces all of it - the per-typepath breakdown, the var-name
//! histogram, the list inventory and the ownership edges. They ride together
//! because the expensive part is touching the values (about 15 million on
//! tgstation's MetaStation), not the bookkeeping.

use byond_heap::{
	debug_line, globals,
	raw_types::{RawList, Value},
	walk::{self, HeapVisitor, Holder, HolderKind, ListRef, ListWalkStatus, Site, TableStats},
};
use rustc_hash::FxHashMap;

use crate::{
	appearances::{self, AppearanceStats},
	bitset::BitSet,
	bytes::{self, Sizing},
	paged::Paged,
};

/// Tag 15 (`0x0F`) is `/list`. Matches `datum_refscanner` and `globals.rs`.
pub const TAG_LIST: u32 = 15;

/// Images have no ObjTypepath, so they all group under one synthetic bucket.
pub const TYPE_ID_NONE: u32 = u32::MAX;

/// Clients have no ObjTypepath either, and the walk hands them the same
/// `u32::MAX`. Without a bucket of their own every client would be reported as
/// an image.
pub const TYPE_ID_CLIENT: u32 = u32::MAX - 1;

/// Turf vars come off tracking nodes, which carry no ObjTypepath - the typepath
/// lives on the map cell record, which this census never walks. Reported as its
/// own bucket rather than guessed, and kept clear of `TYPE_ID_NONE` for the
/// same reason `TYPE_ID_CLIENT` is.
///
/// Safe as an out-of-range sentinel because `resolve_typepath` bounds-checks
/// against the live `obj_type_count` before indexing, and returns `None` well
/// before this.
pub const TYPE_ID_TURF: u32 = u32::MAX - 2;

/// Which `by_type` bucket an instance belongs in.
fn type_bucket(holder: &Holder) -> u32 {
	match holder.kind {
		HolderKind::Client => TYPE_ID_CLIENT,
		HolderKind::Turf => TYPE_ID_TURF,
		_ => holder.type_id,
	}
}

/// Counts and bytes for one typepath.
#[derive(Debug, Default, Clone, Copy)]
pub struct TypeTotals {
	pub count: u64,
	/// Bytes the instances own outright. Zero when byte reporting is off.
	pub self_bytes: u64,
}

/// One list, as the census sees it.
///
/// **16 bytes, and every one of them is load-bearing.** A real world has
/// millions of these, so one added field is megabytes inside a 32-bit
/// DreamDaemon - see [`Lists`] for the arithmetic and `const _` below for the
/// guard. Three of the fields are the shape they are for that reason alone and
/// would each read more naturally one size up:
///
/// - there is no `id`, because the id **is** the index into [`Lists`]
/// - `ref_count` is a `u16`, not BYOND's `u32`
/// - `status` is an `Option`, which is what carries "is this slot even a list"
#[derive(Debug, Default, Clone, Copy)]
pub struct ListEntry {
	pub length: u32,
	pub allocated: u32,
	/// Assoc BST nodes. `u32` rather than `u64` because `walk_assoc_tree` caps
	/// a single tree at `MAX_ASSOC_NODES_PER_TREE` (2^20) and one list owns
	/// one tree, so this has three orders of magnitude of headroom - and the
	/// eight bytes a `u64` cost added 32 MB across a four-million-list world.
	pub assoc_nodes: u32,
	/// How many holders BYOND's own list header claims, saturating at 65,535.
	///
	/// Narrower than the `u32` BYOND stores because the only *logic* that reads
	/// it asks `== 1` (`retained::attribute`, and the `uniquely_held` bitset it
	/// builds); everything else is display. Saturating is exact for that
	/// question - 1 is never a saturated value - so a list with more than
	/// 65,535 holders reads as 65,535 in the report and as "shared" everywhere
	/// it matters, which is what it is.
	pub ref_count: u16,
	pub capacity_sane: bool,
	/// Whether the contents were read, and if not, why - or `None` for a table
	/// slot the walk never found a list in.
	///
	/// The `None` is what makes the dense inventory work at no cost in bytes: a
	/// fieldless enum leaves `Option` a spare bit pattern to use, so presence
	/// rides in the same byte the reason does. A separate `present: bool` would
	/// push the struct to 20 bytes through padding, which is 16 MB.
	///
	/// Carrying the reason at all is the older point - `Empty` is a normal list
	/// and the other three are a coverage gap, and a report that cannot tell
	/// them apart calls a healthy world corrupt.
	pub status: Option<ListWalkStatus>,
}

impl ListEntry {
	#[must_use]
	pub fn bytes(&self, sizing: Sizing) -> u64 {
		bytes::list_bytes(
			self.allocated,
			u64::from(self.assoc_nodes),
			self.capacity_sane,
			sizing,
		)
	}
}

/// Every list in the world, indexed by list id.
///
/// # Why it is dense, and why it has no `len()`
///
/// List ids are indices into BYOND's list table - `walk::walk_lists` iterates
/// `0..list_table_count()` - so an array keyed by id needs no `id` field and no
/// side map. That deletes three things at once: `ListEntry::id` (4 bytes times
/// millions), the `FxHashMap<u32, u32>` the census used to accumulate
/// assoc-node counts in, and the fold over the whole inventory that used to
/// merge the two. It costs nothing, because the previous `Vec` already
/// *reserved* the full table count up front.
///
/// The catch is that `len()` changes meaning. On the old `Vec` it was "lists
/// the walk found"; on a dense array it is "table slots, live or not". Every
/// one of roughly twenty call sites wanted the first, a real world's table has
/// plenty of empty slots, and the change compiles clean and prints millions of
/// phantom zero-byte rows. So this type deliberately has **no `len()` at all**
/// and forces the choice:
///
/// - [`Lists::live`] - lists the walk actually found. What `len()` used to
///   mean, and what every existing caller wanted.
/// - [`Lists::slots`] - the table size, i.e. the dense bound.
///
/// # Do not swap this back to a `Vec<ListEntry>`
///
/// It would work, and it would cost a 64 MB contiguous allocation where this
/// asks for sixty-four sub-megabyte ones, plus the `id` field and the assoc map
/// back again. `Paged` is doing real work here - see its module doc.
#[derive(Debug, Default)]
pub struct Lists {
	/// One slot per table entry. Absent slots keep `status: None`.
	entries: Paged<ListEntry>,
	/// Slots [`Lists::record`] has filled, so [`Lists::live`] is O(1).
	live: usize,
}

impl Lists {
	/// An inventory sized for a whole list table, or why it did not fit.
	///
	/// All or nothing, unlike the `Vec` this replaced, which could hold a short
	/// prefix: an array addressed by id has no meaningful partial state. That
	/// is a much smaller loss than it sounds, because the request that has to
	/// succeed is now one page rather than the whole table - the old fallback
	/// ("grow as we go") asked the allocator for strictly *more* than the
	/// reservation that had just refused, and was a guaranteed abort rather
	/// than a degradation.
	pub fn try_new(slots: usize) -> Result<Self, String> {
		Ok(Self {
			entries: Paged::try_filled(slots, ListEntry::default())?,
			live: 0,
		})
	}

	/// Size of the list table this was built for - the dense bound.
	#[must_use]
	pub fn slots(&self) -> usize {
		self.entries.len()
	}

	/// How many lists the walk actually found. What `Vec::len` used to mean
	/// here, and what a report saying "N lists live" wants.
	#[must_use]
	pub fn live(&self) -> usize {
		self.live
	}

	/// The list with this id, or `None` for an id past the table or a slot the
	/// walk found nothing in.
	#[must_use]
	pub fn get(&self, id: u32) -> Option<&ListEntry> {
		self.entries
			.get(id as usize)
			.filter(|entry| entry.status.is_some())
	}

	/// Every list the walk found, with its id, in id order.
	///
	/// Skips empty table slots, so this yields [`Lists::live`] items rather
	/// than [`Lists::slots`] - and every entry it hands out has a `Some`
	/// status.
	///
	/// A named [`ListsIter`] rather than `impl Iterator` because
	/// `report::top_lists` stores one inside an enum, and a variant cannot hold
	/// a type that has no name.
	#[must_use]
	pub fn iter(&self) -> ListsIter<'_> {
		ListsIter {
			entries: &self.entries,
			next: 0,
		}
	}

	/// Fill in a slot from the walk.
	///
	/// Deliberately writes *fields* rather than a whole `ListEntry`:
	/// `assoc_nodes` is accumulated separately by [`Lists::count_assoc_node`],
	/// and assigning a fresh entry here would silently zero it. `walk_lists`
	/// happens to call this before walking a list's assoc tree, so today the
	/// order is safe either way - but that ordering lives in another crate,
	/// and this is one line of care against a whole class of silent
	/// undercount.
	fn record(&mut self, list: &ListRef, status: ListWalkStatus) {
		let Some(entry) = self.entries.get_mut(list.id as usize) else {
			return;
		};
		if entry.status.is_none() {
			self.live += 1;
		}
		entry.length = list.length;
		entry.allocated = list.allocated;
		// Saturating rather than truncating: a wrapped count could land on 1
		// and promote a heavily-shared list to "uniquely held", charging its
		// bytes to one arbitrary holder. See the field's own doc.
		entry.ref_count = u16::try_from(list.ref_count).unwrap_or(u16::MAX);
		entry.capacity_sane = list.capacity_sane;
		entry.status = Some(status);
	}

	/// Add one assoc BST node to a list's count.
	///
	/// Saturating for form's sake - `walk_assoc_tree` stops at 2^20 per tree,
	/// so this cannot reach the top of a `u32`.
	fn count_assoc_node(&mut self, id: u32) {
		if let Some(entry) = self.entries.get_mut(id as usize) {
			entry.assoc_nodes = entry.assoc_nodes.saturating_add(1);
		}
	}

	/// Put one already-built list in the inventory.
	///
	/// Test-only, and takes the `(id, entry)` pair the fixture builders hand
	/// back. The real path fills slots through [`Lists::record`] as the walk
	/// finds them; a fixture wants to state the finished shape directly.
	#[cfg(test)]
	pub(crate) fn add(&mut self, (id, entry): (u32, ListEntry)) {
		assert!(entry.status.is_some(), "a fixture list needs a walk status");
		let slot = self
			.entries
			.get_mut(id as usize)
			.expect("fixture list id inside the table");
		if slot.status.is_none() {
			self.live += 1;
		}
		*slot = entry;
	}

	/// [`Lists::add`] in a loop, over a table of `slots`.
	#[cfg(test)]
	pub(crate) fn from_entries(
		slots: usize,
		entries: impl IntoIterator<Item = (u32, ListEntry)>,
	) -> Self {
		let mut out = Self::try_new(slots).expect("a test fixture always fits");
		for pair in entries {
			out.add(pair);
		}
		out
	}
}

/// [`Lists::iter`]: every filled slot, in id order.
///
/// A cursor rather than a `flat_map` over the pages, because it has to be a
/// type with a name - see [`Lists::iter`]. `Paged::get` is a shift and a mask,
/// so walking by index costs the same as walking the pages directly.
#[derive(Debug)]
pub struct ListsIter<'a> {
	entries: &'a Paged<ListEntry>,
	next: usize,
}

impl<'a> Iterator for ListsIter<'a> {
	type Item = (u32, &'a ListEntry);

	fn next(&mut self) -> Option<Self::Item> {
		loop {
			let id = self.next;
			let entry = self.entries.get(id)?;
			self.next += 1;
			if entry.status.is_some() {
				return Some((id as u32, entry));
			}
		}
	}
}

/// Every list, split by what the walk did with it.
///
/// `empty` is kept apart from the three failure counts because it is not a
/// failure - it is the common case, and folding it in is what made the panel
/// report a healthy world as hundreds of thousands of broken slots.
#[derive(Debug, Default, Clone, Copy)]
pub struct ListSkips {
	pub walked: usize,
	pub empty: usize,
	pub no_vector: usize,
	pub length_absurd: usize,
	pub over_capacity: usize,
}

impl ListSkips {
	/// The three counts that mean something is actually wrong.
	///
	/// Which those are lives here and nowhere else - "is `empty` a failure" is
	/// precisely the question this whole split exists to answer, so a second
	/// copy of the answer is a second chance to get it wrong.
	#[must_use]
	pub fn failed(&self) -> usize {
		self.no_vector + self.length_absurd + self.over_capacity
	}
}

/// What the world's empty lists cost.
///
/// An empty list is not free: a 24-byte header, plus a 4-byte list-table slot
/// this does not count, plus whatever vector capacity it kept. Several hundred
/// thousand of those is a real number nobody could previously see.
///
/// The capacity term is small but not zero. Measured on 516.1669, a bulk clear
/// (`Cut()`, `len = 0`) frees a large vector outright, while removing elements
/// one at a time shrinks it to a floor of 4 slots and leaves it there - so the
/// residue is a fixed 32-128 bytes rather than something proportional to how
/// big the list used to be. The table is in byond-re's list layouts.
/// Reported rather than assumed, for exactly that reason.
#[derive(Debug, Default, Clone, Copy)]
pub struct EmptyStats {
	/// Agrees with [`ListSkips::empty`] by construction - both count the same
	/// status over the same inventory.
	pub count: usize,
	pub bytes: u64,
	/// Of [`Self::bytes`], the part that is retained vector capacity rather
	/// than header - what a freshly-made empty list would *not* have cost.
	pub capacity_bytes: u64,
	/// Empty lists with a non-zero `allocated`: cleared, rather than born
	/// empty. The actionable half - a bare empty costs 24 bytes and there is
	/// nothing to go fix.
	pub with_capacity: usize,
	/// Elements those lists still have room for. Slots whose capacity failed
	/// the sanity guard contribute nothing rather than their claimed number.
	pub capacity_slots: u64,
}

/// Where a list-typed `Value` was found. The census keeps all of these; the
/// refscanner keeps only the ones reaching its victim.
#[derive(Debug, Clone, Copy)]
pub enum OwnerSite {
	/// A named var on an instance.
	Var {
		kind: HolderKind,
		holder_id: u32,
		type_id: u32,
		var_name_id: u32,
	},
	/// A global slot.
	Global { var_name_id: u32 },
	/// An element of another list.
	ListIndex { parent: u32, index: u32 },
	/// An assoc value of another list.
	ListAssoc { parent: u32, key: Value },
	/// One of a client's four fixed slots.
	ClientSlot { client_id: u32, slot: u32 },
	/// A value in an alist's assoc tree. Its own id space, separate from the
	/// one `list_table_ptr` indexes. `alist#7["cached"]` is a truthful label
	/// even though nothing yet tracks who holds the alist itself.
	AlistValue { alist_id: u32, key: Value },
	/// A slot in a parked proc frame.
	///
	/// A real but low-priority root: `census::run` walks suspended procs last,
	/// so any list a named var, global, or client slot already claims keeps
	/// that better label, and a frame edge only wins for a list nothing else
	/// reaches.
	ProcSlot {
		proc_id: u32,
		field: walk::ProcField,
		/// Same as `walk::Site::ProcSlot`'s.
		index: u32,
	},
	/// An element of an atom's `vis_contents` / `vis_locs` vector.
	///
	/// A strong root, same standing as [`OwnerSite::Var`] - the atom genuinely
	/// holds the reference, it just does so outside its VarBlock. Charged to
	/// the holder's typepath in `retained` for exactly that reason.
	VisVector {
		kind: HolderKind,
		holder_id: u32,
		type_id: u32,
		which: walk::VisField,
		index: u32,
	},
}

impl OwnerSite {
	/// Whether this site names something a human can act on, as opposed to
	/// being another anonymous list slot.
	///
	/// Lives here rather than in [`crate::owners`] because two places depend on
	/// the answer and they have to agree exactly: `owners::resolve_owner_paths`
	/// seeds its shortest-path search from named roots, and
	/// [`CensusVisitor::is_duplicate_root`] drops the named-root edges that
	/// search could never reach. Two copies drifting apart would silently
	/// change which owner every list is labeled with.
	#[must_use]
	pub fn is_named_root(&self) -> bool {
		match self {
			// An alist counts: `alist#7["cached"]` names something a reader can go look
			// at, same as a client slot does. Not a *complete* answer - who holds the
			// alist is not tracked - but a list held only by one stops being an orphan,
			// which is the whole point of walking them.
			OwnerSite::Var { .. }
			| OwnerSite::Global { .. }
			| OwnerSite::ClientSlot { .. }
			| OwnerSite::AlistValue { .. }
			// A weak root, not a strong one - see the type's own doc - but still a
			// root: it names something (`proc#N.local[i]`), it does not point *from*
			// another list, and `census::run` walking it last already gives every
			// stronger root first pick.
			| OwnerSite::ProcSlot { .. }
			// As strong a root as a `Var`: the atom really does hold the reference,
			// it just keeps it outside its VarBlock.
			| OwnerSite::VisVector { .. } => true,
			OwnerSite::ListIndex { .. } | OwnerSite::ListAssoc { .. } => false,
		}
	}
}

/// `owner -> list_id`, harvested from every storage class.
#[derive(Debug, Clone, Copy)]
pub struct OwnerEdge {
	pub site: OwnerSite,
	pub list_id: u32,
}

// Both of these are per-list or per-edge and a real world has millions of each,
// so a field added carelessly is tens of megabytes inside a 32-bit
// DreamDaemon. `OwnerSite` at 16 is what makes `(u32, OwnerSite)` 20 - the size
// that turned a hash map of these into the 176 MB allocation that aborted a
// live server. Assert rather than trust: `HolderKind`'s spare discriminants are
// the niche the tag hides in, so adding a variant there could silently widen
// every one of them.
const _: () = assert!(size_of::<OwnerSite>() == 16);
const _: () = assert!(size_of::<OwnerEdge>() == 20);
// 4 + 4 + 4 + 2 + 1 + 1. Adding one `u32` here costs 16 MB on a four-million
// -list world, which is why the id lives in the index and the ref count is a
// `u16` - see the type's doc for what each narrowing bought.
const _: () = assert!(size_of::<ListEntry>() == 16);
// The niche that makes "absent slot" free. If `ListWalkStatus` ever gains a
// payload this becomes 2 bytes, `ListEntry` pads to 20, and the inventory
// silently grows by 25% - so it is asserted rather than assumed.
const _: () = assert!(size_of::<Option<ListWalkStatus>>() == 1);
// The two pages this crate actually allocates, spelled as bytes. `Paged`'s own
// tests check the rounding against a stand-in type; these check it against the
// records that ship, because the whole promise is a bounded *largest single
// request* and that is a byte figure, not an element count. A record that grew
// to 17 bytes would halve the page and quietly double the page count; one that
// shrank to 8 would double the page to 2 MB, which is the direction that
// matters on a fragmented 32-bit heap.
const _: () = assert!(Paged::<ListEntry>::page_len() * size_of::<ListEntry>() == 1024 * 1024);
const _: () = assert!(Paged::<OwnerEdge>::page_len() * size_of::<OwnerEdge>() == 640 * 1024);

/// Ceiling on stored owner edges - about 200 MB at 20 bytes each.
///
/// Sized against a 32-bit DreamDaemon's address space, not against any real
/// world's edge count. Nothing bounds how many list-typed values a world holds:
/// there is no table to pre-size against the way `list_table_count` sizes the
/// list inventory, so the only options are a ceiling or an unbounded array. An
/// unbounded `Vec` is what aborted a live Linux 516.1681 server - `Vec::push`
/// grew 4.19M edges to 8.39M, asked the allocator for 160 MB while still
/// holding 80, and `handle_alloc_error` killed the process.
///
/// # Why it is this high, when 2.5M was the number that shipped
///
/// Because 2.5M was set while the edge list was still one `Vec`, and it did not
/// move when [`Paged`] made that irrelevant. Two things changed:
///
/// - **Overflowing is no longer fatal, or even sudden.** `store_edge` goes
///   through `Paged::try_push`, which is fallible and allocates one page at a
///   time, and its failure sets `owner_edges_truncated` - the same degraded
///   state this ceiling produces. So a ceiling set too high does not risk an
///   abort; it risks spending address space and then degrading anyway. That is
///   strictly better than degrading without having tried.
/// - **A real station needs far more than 2.5M.** Measured on Linux 516.1681,
///   2026-08-13: 6.81M list references over 6.11M live lists. At the old
///   ceiling the *list* walk alone (2.94M edges, and it runs first) exhausted
///   the budget before a single named root was seen, so the census reported no
///   owners at all - and `is_duplicate_root` never ran once, because
///   `record_owner` returns on the truncation flag before reaching it.
///
/// The number to weigh it against is the list inventory, which that same world
/// allocated successfully: 6,306,385 slots at 16 bytes is 101 MB. 200 MB of
/// edges on top is a real cost, and it is the cost of answering the question at
/// all on a world that size.
///
/// # What it actually used, once it fit
///
/// Same world, first census that completed: 6,822,336 references seen, 695,385
/// dropped by [`CensusVisitor::is_duplicate_root`], **6,126,951 stored**. So
/// the live headroom is 61% of the ceiling used, not 95% - anyone tempted to
/// trim this to "8M, which is plenty" would be cutting the margin to a third of
/// what it looks like on paper, on the one workload that has ever been
/// measured.
const MAX_OWNER_EDGES: usize = 10_000_000;

/// The one real world anyone has measured, as a floor rather than a comment.
///
/// Linux 516.1681, 2026-08-13: 6,822,336 list references over 6,119,511 live
/// lists. A ceiling under this number is a ceiling that reports no owners at
/// all on a live station - which is not a degradation anyone notices until they
/// run it, because everything else in the report still looks fine.
///
/// It moves between rounds on the same server - two censuses a few minutes
/// apart read 6,813,926 and 6,822,336 - so treat it as a scale, not a constant.
/// The pin is the larger of the two for that reason.
const _: () = assert!(MAX_OWNER_EDGES >= 6_822_336);

// The list inventory used to carry a growth step of its own here, for the case
// where the up-front reservation failed and the `Vec` had to grow as it went.
// `Lists` is allocated whole and never grows, and each of its pages is under a
// megabyte, so there is nothing left to step.

/// Everything one census pass produced.
#[derive(Debug, Default)]
pub struct Census {
	/// Instance totals keyed by ObjTypepath index.
	pub by_type: FxHashMap<u32, TypeTotals>,
	/// The same totals grouped by storage class instead. `compat` needs these -
	/// BYOND reports one row per table, not per typepath - and a datum, an obj
	/// and a mob can share a typepath index.
	pub by_kind: FxHashMap<HolderKind, TypeTotals>,
	/// `var_name_id -> number of VarArrayEntry rows`. Each row is 16 bytes, and
	/// rows only exist for vars set away from their type default, so a var on
	/// `/atom` set on every atom is directly actionable.
	pub var_histogram: FxHashMap<u32, u64>,
	pub lists: Lists,
	/// Paged rather than one `Vec`, so the largest single allocation this crate
	/// ever makes is one page instead of the whole list - see [`Paged`].
	pub owner_edges: Paged<OwnerEdge>,
	/// Every list-typed value the walk saw, whether or not it fit in
	/// `owner_edges`. The only number that says how big the world actually is -
	/// `owner_edges.len()` stops at [`MAX_OWNER_EDGES`] and would otherwise
	/// make a world that overflowed the budget look identical to one that fit.
	///
	/// Also the diagnostic that separates scale from a bad struct offset:
	/// compared against a table's `var_entries` it tracks on a real world and
	/// runs away on a walk reading garbage.
	pub owner_edges_seen: u64,
	/// Named-root edges [`CensusVisitor::is_duplicate_root`] threw away because
	/// an earlier named root had already claimed the same list.
	///
	/// Not a loss: `owners::resolve_owner_paths` labels a list with the *first*
	/// named root that reaches it and ignores every later one, so these edges
	/// could never have changed a single label. On a real world they dominate -
	/// one global list held by eight thousand datums mints eight thousand edges
	/// of which one matters - which is why the number is worth printing rather
	/// than leaving as folklore.
	///
	/// Invariant, whenever [`Census::owner_edges_truncated`] is false:
	/// `owner_edges.len() + owner_edges_deduped == owner_edges_seen`. Every
	/// list-typed value the walk saw either got stored or got deduped. It does
	/// not hold once truncated, because from that point on edges are dropped
	/// for a third reason.
	pub owner_edges_deduped: u64,
	/// Whether the budget cut the edge list short.
	///
	/// Load-bearing for correctness, not just for disclosure. Dropped edges do
	/// not make `owners::resolve_owner_paths` report *fewer* paths - it labels
	/// each list with the first edge that reaches it, so a truncated list
	/// silently re-parents lists to whichever owner happened to survive. Every
	/// consumer of the owners and retained sections has to refuse to render
	/// rather than show a plausible wrong answer.
	pub owner_edges_truncated: bool,
	/// Whether the list inventory could not be allocated at all.
	///
	/// Separate from `owner_edges_truncated` because it is a different loss -
	/// missing rows rather than misattributed ones - but it disqualifies the
	/// same two sections. All-or-nothing since the inventory went dense: an
	/// array addressed by list id cannot hold a prefix, so this means
	/// [`Lists::try_new`] refused and `lists` is empty, not that it is short.
	pub lists_truncated: bool,
	pub tables: Vec<(HolderKind, TableStats)>,
	/// `4 * table_count` summed over every walked table - the pointer arrays
	/// themselves, which belong to no typepath.
	pub table_overhead_bytes: u64,
	/// False on platforms where the byte formulas are unverified; totals then
	/// carry counts only.
	pub bytes_available: bool,
	/// Assoc nodes across every alist. Kept apart from the per-list counts
	/// because alists have their own id space; folding them together would
	/// credit alist 3's nodes to list 3.
	pub alist_assoc_nodes: u64,
	/// Whether `walk_turfs` actually ran. False on a build where the recipes
	/// did not resolve, and on any caller that did not opt into the census
	/// catalog - in both cases turf var blocks are still a blind spot and the
	/// report has to keep saying so.
	pub turfs_walked: bool,
	/// Whether `walk_alists` actually ran. Same reasoning.
	pub alists_walked: bool,
	/// Bytes for every turf var-tracking node's own allocation plus its
	/// VarBlock capacity. Accumulated during the walk via `visit_storage_node`
	/// rather than derived from `TableStats`, because each node's VarBlock
	/// capacity varies and nothing else records it per-node.
	pub turf_node_bytes: u64,
	/// One pass over the string table, or `None` if it never resolved. `Some`
	/// with zeroed fields means the table resolved but is empty; `None` means
	/// it was never read at all - the same distinction `turfs_walked` draws
	/// for turf storage.
	pub strings: Option<walk::StringTableStats>,
	/// The shared pool and its own id table, separate from
	/// `table_overhead_bytes`.
	pub appearances: Option<AppearanceStats>,
	/// Only full reports pay for grouping appearances and counting their users.
	pub appearance_details: Option<Result<appearances::Breakdown, &'static str>>,
	/// Bytes for every parked proc frame visited: sleeping and waiting chains,
	/// callees included. See `bytes::suspended_frame_bytes`.
	pub proc_frame_bytes: u64,
	/// Parked proc frames visited, regardless of byte availability - a count,
	/// like `by_kind`'s, rather than something byte reporting gates.
	pub proc_frames: u64,
	/// Whether `walk_suspended_procs` actually ran. Same reasoning as
	/// `turfs_walked`.
	pub suspended_walked: bool,
	/// Whether `walk_client_waits` actually ran - procs waiting on `input()`,
	/// `shell()`, `Export` and the like.
	pub client_waits_walked: bool,
}

impl Census {
	#[must_use]
	pub fn table(&self, kind: HolderKind) -> TableStats {
		self.tables
			.iter()
			.find(|(k, _)| *k == kind)
			.map(|(_, s)| *s)
			.unwrap_or_default()
	}

	#[must_use]
	pub fn total_instances(&self) -> u64 {
		self.by_type.values().map(|t| t.count).sum()
	}

	#[must_use]
	pub fn total_self_bytes(&self) -> u64 {
		self.by_type.values().map(|t| t.self_bytes).sum()
	}

	#[must_use]
	pub fn list_bytes(&self, sizing: Sizing) -> u64 {
		self.lists.iter().map(|(_, l)| l.bytes(sizing)).sum()
	}

	/// Lists the walk declined to read *because something was wrong with them*.
	/// A non-zero count here is a coverage gap, not a small world.
	///
	/// Empty lists are deliberately not in this number. They used to be, which
	/// made a healthy world report several hundred thousand "failed" slots and
	/// buried the handful that had actually failed.
	#[must_use]
	pub fn unwalked_lists(&self) -> usize {
		self.list_skips().failed()
	}

	/// Every list, split by what the walk did with it.
	///
	/// One pass, and exhaustive: a new [`ListWalkStatus`] variant is a compile
	/// error here rather than a bucket that silently goes uncounted.
	#[must_use]
	pub fn list_skips(&self) -> ListSkips {
		let mut out = ListSkips::default();
		for (_, list) in self.lists.iter() {
			// `Lists::iter` yields only slots the walk filled, so the `None`
			// arm is unreachable rather than a sixth bucket - but spelling
			// it out is what keeps the other five exhaustive.
			let slot = match list.status {
				Some(ListWalkStatus::Walked) => &mut out.walked,
				Some(ListWalkStatus::Empty) => &mut out.empty,
				Some(ListWalkStatus::NoVector) => &mut out.no_vector,
				Some(ListWalkStatus::LengthAbsurd) => &mut out.length_absurd,
				Some(ListWalkStatus::OverCapacity) => &mut out.over_capacity,
				None => continue,
			};
			*slot += 1;
		}
		out
	}

	/// What the world's empty lists cost.
	///
	/// Takes no [`Sizing`], and that is load-bearing rather than an oversight.
	/// The two policies differ only on assoc-node width, and `walk_lists_inner`
	/// skips the assoc walk for an empty list entirely - an assoc entry keeps
	/// its key in `vector_part`, so a node implies `length > 0`. So an empty
	/// list's `assoc_nodes` is always 0 and [`bytes::list_bytes`] reduces to
	/// `LIST_BASE + 8 * allocated`, which both policies agree on.
	#[must_use]
	pub fn empty_stats(&self) -> EmptyStats {
		let mut out = EmptyStats::default();
		for (_, list) in self.lists.iter() {
			if list.status != Some(ListWalkStatus::Empty) {
				continue;
			}
			out.count += 1;
			out.bytes += bytes::LIST_BASE;
			// Same refusal `list_bytes` makes: a slot claiming u32::MAX
			// allocated would otherwise book 34 GB and own every column here.
			if !list.capacity_sane || list.allocated == 0 {
				continue;
			}
			let capacity_bytes = 8 * u64::from(list.allocated);
			out.bytes += capacity_bytes;
			out.capacity_bytes += capacity_bytes;
			out.capacity_slots += u64::from(list.allocated);
			out.with_capacity += 1;
		}
		out
	}

	/// Bytes for every alist's 8-byte record header. `live_objects` comes
	/// straight from the alist table's own stats rather than a duplicate
	/// counter - `walk_alists` already counts a live record every time it
	/// finds a non-null slot.
	#[must_use]
	pub fn alist_record_bytes(&self) -> u64 {
		bytes::alist_record_bytes(self.table(HolderKind::Alist).live_objects as u64)
	}

	/// Bytes for every alist's assoc BST, under the given sizing policy.
	/// Mirrors [`Census::list_bytes`]: the node count is fixed by the walk,
	/// only the per-node constant depends on which question is being answered.
	#[must_use]
	pub fn alist_tree_bytes(&self, sizing: Sizing) -> u64 {
		sizing.assoc_node_bytes() * self.alist_assoc_nodes
	}
}

/// Byte formulas are verified on Windows 516.1669..=1687 and Linux
/// 516.1659..=1687.
///
/// Linux was off until 2026-08-07, correctly: "same data layout" is
/// demonstrably false there (the obj-type prototype stride alone is 152 vs
/// 148), and the formulas had only ever been read off `byondcore.dll`. They now
/// have their own column, re-derived from `libbyond.so` rather than assumed -
/// five constants differ, and [`crate::bytes`] documents each with its own
/// Linux allocation or read site.
///
/// This stays a `const` rather than a scanned capability on purpose: a struct
/// size has no code site to look for, so the only honest gate is "was this
/// platform reversed or not".
pub const BYTES_AVAILABLE: bool = cfg!(any(target_os = "windows", target_os = "linux"));

/// The running BYOND build, for the one byte formula that is version-dependent
/// ([`bytes::client_base`]).
///
/// `byond_scan::version()` caches its own lookup, so this is a relaxed load per
/// client rather than an export resolution. Falls back to 0 - which charges the
/// pre-1684 client size - when `Byond_GetVersion` is missing, since that is the
/// size every build this crate has ever been verified against uses.
fn byond_build() -> u32 {
	byond_scan::version().map_or(0, |(_, build)| build)
}

/// Accumulates a whole-heap census.
///
/// Deliberately not parameterized by [`Sizing`]: the per-instance formulas are
/// identical under both policies, and the one term that differs (assoc node
/// size) is applied at report time from the raw node count. So one census pass
/// answers both the true-bytes and the BYOND-compat question.
pub struct CensusVisitor {
	census: Census,
	attachments: Option<appearances::Attachments>,
	/// One bit per list: has a named root already claimed it?
	///
	/// Drives [`CensusVisitor::is_duplicate_root`]. Empty until
	/// [`CensusVisitor::reserve_dedup`] sizes it, and an empty one simply
	/// dedupes nothing - so a world whose list table count could not be read,
	/// or whose bitset would not allocate, still produces exactly the same
	/// report, just out of a much larger edge list.
	seeded: BitSet,
	/// Stored-edge ceiling, [`MAX_OWNER_EDGES`] outside tests. A field rather
	/// than the constant read directly so a test can exercise the degrade path
	/// without allocating fifty megabytes to reach it.
	owner_budget: usize,
}

impl Default for CensusVisitor {
	fn default() -> Self {
		Self::new()
	}
}

impl CensusVisitor {
	#[must_use]
	pub fn new() -> Self {
		Self {
			census: Census {
				bytes_available: BYTES_AVAILABLE,
				..Census::default()
			},
			seeded: BitSet::default(),
			attachments: None,
			owner_budget: MAX_OWNER_EDGES,
		}
	}

	/// A visitor whose edge budget is small enough for a test to reach.
	#[cfg(test)]
	fn with_owner_budget(budget: usize) -> Self {
		Self {
			owner_budget: budget,
			..Self::new()
		}
	}

	/// Allocate the list inventory from the table count before walking.
	///
	/// Not a reservation any more: [`Lists`] is indexed by list id, so the
	/// slots have to exist before the walk starts writing into them. Costs the
	/// same as the old `Vec::try_reserve_exact` did - and rather less, since a
	/// [`ListEntry`] went from 24 bytes to 16.
	///
	/// On failure the caller flags `lists_truncated` and the walk keeps going
	/// with an empty inventory: every other section of the report is still
	/// worth having, and a bad table count should not turn a working census
	/// into an error.
	pub fn allocate_lists(&mut self, slots: usize) -> Result<(), String> {
		self.census.lists = Lists::try_new(slots)?;
		Ok(())
	}

	/// Size the named-root dedup bitset from the same table count
	/// [`CensusVisitor::allocate_lists`] uses - about 0.5 MB at four million
	/// lists.
	///
	/// Separate from `allocate_lists` because the two failures mean different
	/// things and the caller should say which one happened: a missing inventory
	/// costs the *report* two sections, a missing bitset only makes the edge
	/// list bigger.
	///
	/// Opportunistic, and safe to skip entirely - see
	/// [`CensusVisitor::is_duplicate_root`] for why deduping is a pure
	/// memory saving with no effect on any label.
	pub fn reserve_dedup(&mut self, count: usize) -> Result<(), String> {
		self.seeded = BitSet::try_new(count)?;
		Ok(())
	}

	/// Hand back the census.
	///
	/// Nothing to fold in any more: assoc-node counts used to accumulate in a
	/// side `FxHashMap<u32, u32>` keyed by list id - up to ~30 MB of
	/// transient - and get merged here in a pass over the whole inventory. A
	/// dense [`Lists`] lets `visit_value` add straight to the slot, so both
	/// the map and the pass are gone.
	#[must_use]
	pub fn finish(self) -> Census {
		self.census
	}

	fn record_owner(&mut self, site: OwnerSite, value: Value) {
		if value.tag & 0xFF != TAG_LIST {
			return;
		}
		// Counted before the budget and before the dedup, never inside either:
		// this is what tells a reader how big the world really is, and it is
		// the one number a truncated `owner_edges` cannot reconstruct.
		self.census.owner_edges_seen += 1;
		if self.census.owner_edges_truncated {
			return;
		}
		if self.is_duplicate_root(&site, value.data) {
			self.census.owner_edges_deduped += 1;
			return;
		}
		if let Err(err) = self.store_edge(OwnerEdge {
			site,
			list_id: value.data,
		}) {
			debug_line!("owner edges: {err}; owners and retained will report as incomplete");
			self.census.owner_edges_truncated = true;
		}
	}

	/// Whether this edge is a named-root edge that no consumer could ever read,
	/// because an earlier named root already claimed the same list.
	///
	/// # Why this is free rather than lossy
	///
	/// `owners::resolve_owner_paths` seeds distance 1 by walking the edge list
	/// in order and taking the **first** named-root edge per list; every later
	/// one hits its `if *slot != UNLABELED { continue }` and is discarded.
	/// Nothing else reads a named-root edge - `retained` reads BYOND's own
	/// `ref_count` off the list header rather than counting edges, and
	/// `owners::list_to_list` filters named roots out of the graph entirely.
	/// So the edges dropped here are exactly the ones that were going to be
	/// dropped anyway, one pass later and fifty megabytes further in.
	///
	/// The saving is not small. A single global list held by eight thousand
	/// datums produces eight thousand `OwnerSite::Var` edges at 20 bytes each,
	/// and the report shows one of them.
	///
	/// # Two things that would break it
	///
	/// 1. **Making `resolve_owner_paths` pick a different named root than the
	///    first.** Preferring the "strongest" site kind, say, or the
	///    lexicographically smallest typepath. The edge it wanted would be
	///    gone. The walk order in [`run`] is what encodes the priority instead,
	///    and it says so.
	/// 2. **A second consumer that counts named-root edges** - "how many
	///    holders does this list have" is the obvious one, and the honest
	///    answer to that is `ListEntry::ref_count`, which is BYOND's own and
	///    does not depend on this crate seeing every reference.
	///
	/// If either lands, delete this method rather than working around it, and
	/// expect the edge list to grow by roughly the factor
	/// `owner_edges_deduped / owner_edges.len()` reports.
	fn is_duplicate_root(&mut self, site: &OwnerSite, list_id: u32) -> bool {
		if !site.is_named_root() {
			return false;
		}
		let id = list_id as usize;
		// An id past the table is never deduped: there is no bit to test, and
		// `owners::list_to_list` drops it from the graph regardless. Same
		// branch covers the degrade path, where `seeded` is empty because
		// `reserve_dedup` never ran or failed.
		if id >= self.seeded.len() {
			return false;
		}
		if self.seeded.get(id) {
			return true;
		}
		self.seeded.set(id);
		false
	}

	/// Store one edge, or say why it did not fit.
	///
	/// Two ways to fail and they mean different things - the budget refusing is
	/// this crate declining to hold more, the allocator refusing is the server
	/// genuinely out of address space - so the messages differ.
	///
	/// The budget is checked against the stored count, which is exact:
	/// [`Paged`] never over-allocates the way a `Vec` reservation can, so the
	/// ceiling means what it says.
	fn store_edge(&mut self, edge: OwnerEdge) -> Result<(), String> {
		if self.census.owner_edges.len() >= self.owner_budget {
			return Err(format!("budget of {} edges reached", self.owner_budget));
		}
		self.census.owner_edges.try_push(edge)
	}
}

impl HeapVisitor for CensusVisitor {
	fn visit_value(&mut self, site: Site<'_>, value: Value) {
		match site {
			Site::Var {
				holder,
				var_name_id,
			} => {
				// Feature 4 rides free here: one row per var set away from its
				// type default.
				*self.census.var_histogram.entry(var_name_id).or_default() += 1;
				self.record_owner(
					OwnerSite::Var {
						kind: holder.kind,
						holder_id: holder.id,
						// `type_bucket`, not the raw id, so `retained` charges
						// to the same bucket `visit_instance` counts into.
						// Kinds with no ObjTypepath all carry `u32::MAX`, so
						// the raw id merged them.
						type_id: type_bucket(holder),
						var_name_id,
					},
					value,
				);
			}
			Site::GlobalSlot { var_name_id, .. } => {
				self.record_owner(OwnerSite::Global { var_name_id }, value);
			}
			Site::ClientFixedSlot { client_id, slot } => {
				self.record_owner(OwnerSite::ClientSlot { client_id, slot }, value);
			}
			Site::ListVector { list, index } => {
				self.record_owner(
					OwnerSite::ListIndex {
						parent: list.id,
						index,
					},
					value,
				);
			}
			Site::ListAssocValue { list, key } => {
				// Straight into the list's own slot. This used to go through an
				// `FxHashMap<u32, u32>` and a fold at the end of the walk,
				// purely because the inventory was a `Vec` with no way to
				// find a list by id.
				self.census.lists.count_assoc_node(list.id);
				self.record_owner(
					OwnerSite::ListAssoc {
						parent: list.id,
						key,
					},
					value,
				);
			}
			Site::AlistValue { alist, key } => {
				let alist_id = alist.id;
				// Counted separately from `assoc_nodes`, which is keyed by list
				// id and folded into `lists` - alists have their own id
				// space, so sharing the map would credit alist 3's nodes to
				// list 3.
				self.census.alist_assoc_nodes += 1;
				self.record_owner(OwnerSite::AlistValue { alist_id, key }, value);
			}
			// Suspended proc frames hold no storage of their own, but they are
			// a real (if weak) root: `census::run` walks them last, so a list
			// any named var, global or client slot already claims keeps that
			// label, and this only wins for a list nothing else reaches.
			Site::ProcSlot { proc, field, index } => {
				self.record_owner(
					OwnerSite::ProcSlot {
						proc_id: proc.proc_id,
						field,
						index,
					},
					value,
				);
			}
			// Bytes are already charged - `bytes::value_vector_bytes` bills the
			// vector to its holding atom - so this is purely ownership: a list
			// living only in a `vis_contents` had no storage class naming it.
			Site::VisVector {
				holder,
				which,
				index,
			} => {
				self.record_owner(
					OwnerSite::VisVector {
						kind: holder.kind,
						holder_id: holder.id,
						type_id: type_bucket(holder),
						which,
						index,
					},
					value,
				);
			}
		}
	}

	unsafe fn visit_instance(&mut self, holder: &Holder, instance: *const u8) {
		if let Some(attachments) = &mut self.attachments {
			// SAFETY: The instance is live and its kind determines the layout.
			unsafe { attachments.visit(holder, instance) };
		}
		self.census
			.by_type
			.entry(type_bucket(holder))
			.or_default()
			.count += 1;
		self.census.by_kind.entry(holder.kind).or_default().count += 1;
		if !BYTES_AVAILABLE {
			return;
		}
		// SAFETY: our caller promises `instance` is a live object of
		// `holder.kind` (see `HeapVisitor::visit_instance`), and every
		// formula additionally bounds its own pointer reads.
		let bytes = unsafe {
			match holder.kind {
				HolderKind::Datum => bytes::datum_bytes(instance),
				HolderKind::AtomA => bytes::obj_bytes(instance),
				HolderKind::AtomB => bytes::mob_bytes(instance),
				HolderKind::Image => bytes::image_bytes(instance),
				HolderKind::Area => bytes::area_bytes(instance),
				// The VarBlock offset is scanned per build, not a constant, and
				// the base size changed at 1684 - so both come from the runtime
				// rather than from `bytes.rs`. Charges the struct and its vars
				// only; see `bytes::client_bytes` for what that leaves out.
				//
				// The offset lookup panics on an unresolved symbol table, which
				// the walk cannot reach a client without - but this runs inside
				// a DM export, so a byte formula is the last thing that should
				// be able to abort one. Unresolved falls back to the base
				// alone.
				HolderKind::Client if globals::byond_base_found() => {
					bytes::client_bytes(instance, globals::client_varblock_offset(), byond_build())
				}
				HolderKind::Client => bytes::client_base(byond_build()),
				// Lists and globals never arrive here. Nor do turfs or alists:
				// their walks deliberately do not call `visit_instance`,
				// because a tracking node is not an instance and charging it
				// bytes would move `total_instances` out of step with BYOND's
				// own accounting.
				HolderKind::GlobalVar | HolderKind::List | HolderKind::Turf | HolderKind::Alist => {
					0
				}
			}
		};
		self.census
			.by_type
			.entry(type_bucket(holder))
			.or_default()
			.self_bytes += bytes;
		self.census
			.by_kind
			.entry(holder.kind)
			.or_default()
			.self_bytes += bytes;
	}

	fn visit_list(&mut self, list: &ListRef, _raw: &RawList, status: ListWalkStatus) {
		// No growth check and no truncation flag to set: the inventory was
		// sized for the whole table by `allocate_lists` before the walk
		// began, and a slot outside it is a no-op. `Lists::record` writes
		// fields rather than a whole entry, so it cannot clobber an
		// assoc-node count.
		self.census.lists.record(list, status);
	}

	fn table_done(&mut self, kind: HolderKind, stats: &TableStats) {
		self.census.tables.push((kind, *stats));
		self.census.table_overhead_bytes += bytes::TABLE_SLOT_BYTES * stats.table_count as u64;
		// Edges next to var entries because the ratio is the diagnostic. On a
		// real world edges are a fraction of the vars that produced them; a
		// walk reading a mis-resolved struct offset mints list tags out of
		// garbage and the two numbers separate by orders of magnitude.
		debug_line!(
			"{}: {} live, {} var entries, {} owner edges so far",
			kind.as_str(),
			stats.live_objects,
			stats.var_entries,
			self.census.owner_edges_seen
		);
	}

	unsafe fn visit_storage_node(&mut self, kind: HolderKind, node: *const u8) {
		// The hook's own doc scopes it to turf nodes today; nothing else calls
		// it. A guard rather than a match arm per non-turf `HolderKind` - there
		// is exactly one real case, and the doc is what makes that a fact
		// rather than an assumption.
		if kind != HolderKind::Turf {
			return;
		}
		if !BYTES_AVAILABLE {
			return;
		}
		// SAFETY: `walk::turfs::walk_bucket_chain` calls this with a live
		// `TurfVarNode` pointer, immediately after counting it live.
		self.census.turf_node_bytes += unsafe { bytes::turf_node_bytes(node) };
	}

	unsafe fn visit_proc_frame(&mut self, _proc: &walk::ProcRef, pi: *const u8, ec: *const u8) {
		self.census.proc_frames += 1;
		if !BYTES_AVAILABLE {
			return;
		}
		// SAFETY: `walk::walk_proc_instance` calls this with a live `pi`; `ec`
		// is null or live, and `suspended_frame_bytes` handles both.
		self.census.proc_frame_bytes += unsafe { bytes::suspended_frame_bytes(pi, ec) };
	}
}

/// Run a whole-heap census.
///
/// # Safety
///
/// Same contract as `byond_heap::walk`: symbols resolved, BYOND quiescent. Call
/// only from a DM-invoked export.
pub unsafe fn run() -> Census {
	unsafe { run_with_details(true) }
}

pub(crate) unsafe fn run_with_details(full: bool) -> Census {
	let mut visitor = CensusVisitor::new();
	visitor.census.appearances = unsafe { appearances::read() };
	if full && visitor.census.appearances.is_some() {
		visitor.attachments = Some(appearances::Attachments::default());
	}
	// Both arrays are keyed by list id, so both are sized from the table count
	// before the walk starts. Neither failure is fatal - the rest of the report
	// is still worth having, and a garbage table count should not be the thing
	// that turns a census into an error.
	if globals::list_available() {
		let slots = *globals::list_table_count() as usize;
		if let Err(err) = visitor.allocate_lists(slots) {
			debug_line!("list inventory: {err}; the lists section will not be reported");
			visitor.census.lists_truncated = true;
		}
		// The same count, and the same "opportunistic" contract: without this
		// the census stores every duplicate named-root edge instead of the
		// one that wins, which costs memory and changes nothing else.
		if let Err(err) = visitor.reserve_dedup(slots) {
			debug_line!("could not size the owner-edge dedup ({err}); storing duplicates");
		}
	}
	// Order is load-bearing, not stylistic. `owners::resolve_owner_paths` seeds
	// distance-1 in edge order and labels each list exactly once, so whichever
	// named root emits first wins the label. `/datum/reagents::reagent_list` is
	// a better answer than `turf#4821::held_ref`, which is still better than
	// `alist#7["cached"]` - so turfs and alists go last, and suspended procs
	// last of all: a list a real owner already claims must keep that label
	// over a merely-weak proc-frame one. Swapping any of these lines silently
	// changes what the report calls a list.
	walk::walk_lists(&mut visitor);
	walk::walk_globals(&mut visitor);
	walk::walk_instances(&mut visitor);
	walk::walk_clients(&mut visitor);
	walk::walk_turfs(&mut visitor);
	walk::walk_alists(&mut visitor);
	walk::walk_suspended_procs(&mut visitor);
	walk::walk_client_waits(&mut visitor);
	if let Some(attached) = visitor.attachments.take() {
		visitor.census.appearance_details = Some(unsafe { attached.finish() });
	}
	let mut census = visitor.finish();
	// Read after the walks rather than before: a walk that bailed on an
	// implausible bucket count still reports itself available, and the
	// disclosure should follow whether the traversal ran, not whether the
	// symbol resolved.
	census.turfs_walked = globals::turf_available();
	census.alists_walked = globals::alist_available();
	census.suspended_walked = globals::suspended_available();
	census.client_waits_walked = globals::client_wait_available();
	census.strings = globals::strings_available().then(|| unsafe { walk::string_table_stats() });
	census
}

#[cfg(test)]
mod tests {
	use super::*;

	fn list_ref(id: u32, length: u32, allocated: u32, capacity_sane: bool) -> ListRef {
		ListRef {
			id,
			length,
			allocated,
			ref_count: 1,
			capacity_sane,
		}
	}

	fn raw() -> RawList {
		RawList {
			vector_part: std::ptr::null_mut(),
			assoc_part: std::ptr::null_mut(),
			allocated: 0,
			length: 0,
			ref_count: 0,
			_catch_frame: 0,
		}
	}

	fn holder(kind: HolderKind, id: u32, type_id: u32) -> Holder {
		Holder { kind, id, type_id }
	}

	#[test]
	fn a_turf_storage_node_accumulates_into_turf_node_bytes_only() {
		let mut v = CensusVisitor::new();
		let node = [0u8; 24];
		unsafe { v.visit_storage_node(HolderKind::Turf, node.as_ptr()) };
		let census = v.finish();
		assert_eq!(census.turf_node_bytes, bytes::TURF_NODE_BASE);
	}

	#[test]
	fn a_non_turf_storage_node_is_ignored() {
		// The hook is turf-only today; a kind it was never called with must not
		// silently charge anything.
		let mut v = CensusVisitor::new();
		let node = [0u8; 24];
		unsafe { v.visit_storage_node(HolderKind::Datum, node.as_ptr()) };
		assert_eq!(v.finish().turf_node_bytes, 0);
	}

	#[test]
	fn a_proc_frame_is_counted_and_costed_even_with_no_context() {
		let mut v = CensusVisitor::new();
		let pi = [0u8; 148];
		let proc = walk::ProcRef {
			proc_id: 1,
			proc_path_id: 2,
			filename_id: 3,
			line: 4,
		};
		unsafe {
			v.visit_proc_frame(&proc, pi.as_ptr(), std::ptr::null());
			v.visit_proc_frame(&proc, pi.as_ptr(), std::ptr::null());
		}
		let census = v.finish();
		assert_eq!(census.proc_frames, 2);
		// No context on either frame: BYOND's own formula charges nothing here.
		assert_eq!(census.proc_frame_bytes, 0);
	}

	#[test]
	fn alist_byte_helpers_read_off_table_stats_and_the_shared_node_count() {
		let mut v = CensusVisitor::new();
		v.table_done(HolderKind::Alist, &TableStats {
			table_count: 40,
			live_objects: 5,
			..Default::default()
		});
		let alist = walk::AlistRef {
			id: 0,
			length: 3,
			ref_count: 1,
		};
		for _ in 0..3 {
			v.visit_value(
				Site::AlistValue {
					alist: &alist,
					key: Value { tag: 6, data: 1 },
				},
				Value { tag: 0x2A, data: 0 },
			);
		}
		let census = v.finish();
		assert_eq!(census.alist_record_bytes(), bytes::ALIST_RECORD_BASE * 5);
		assert_eq!(
			census.alist_tree_bytes(Sizing::True),
			Sizing::True.assoc_node_bytes() * 3
		);
		assert_eq!(
			census.alist_tree_bytes(Sizing::ByondCompat),
			Sizing::ByondCompat.assoc_node_bytes() * 3
		);
	}

	#[test]
	fn the_inventory_separates_table_slots_from_lists_the_walk_found() {
		// The distinction the `Lists` newtype exists to force. A real world's
		// table is mostly empty slots, so a caller that wanted "lists live" and
		// got "table size" prints millions of phantom zero-byte rows - and it
		// compiles clean, which is why `len()` is not offered at all.
		let mut v = walking_visitor(64);
		let r = raw();
		for id in [3, 7, 40] {
			v.visit_list(&list_ref(id, 2, 4, true), &r, ListWalkStatus::Walked);
		}
		let census = v.finish();
		assert_eq!(census.lists.slots(), 64);
		assert_eq!(census.lists.live(), 3);
		assert_eq!(
			census.lists.iter().map(|(id, _)| id).collect::<Vec<_>>(),
			vec![3, 7, 40],
			"in id order, and skipping the 61 slots nothing was walked into"
		);
		assert!(census.lists.get(7).is_some());
		assert!(
			census.lists.get(8).is_none(),
			"an empty table slot is not a zero-byte list"
		);
		assert!(census.lists.get(64).is_none(), "past the table entirely");
	}

	#[test]
	fn a_walked_list_keeps_the_assoc_nodes_counted_before_it_was_recorded() {
		// `Lists::record` writes fields rather than assigning a fresh
		// `ListEntry`, so an assoc count that arrived first survives.
		// `walk_lists` happens to call `visit_list` before walking a list's
		// assoc tree today, but that ordering lives in another crate - this
		// pins the guarantee on this side of the boundary, where a
		// whole-entry assignment would silently zero it.
		let mut v = walking_visitor(16);
		let list = list_ref(5, 4, 4, true);
		v.visit_value(
			Site::ListAssocValue {
				list: &list,
				key: Value { tag: 6, data: 1 },
			},
			Value { tag: 0x2A, data: 0 },
		);
		v.visit_list(&list, &raw(), ListWalkStatus::Walked);

		let census = v.finish();
		let entry = census.lists.get(5).expect("walked");
		assert_eq!(entry.assoc_nodes, 1, "not clobbered by the later record");
		assert_eq!(entry.length, 4, "and the record still landed");
	}

	#[test]
	fn a_ref_count_past_a_u16_saturates_rather_than_wrapping() {
		// Narrowing BYOND's `u32` is what gets `ListEntry` to 16 bytes.
		// Wrapping would be the dangerous version: 65,537 holders would read
		// as 1 and `retained` would charge a heavily-shared list's bytes to
		// one arbitrary owner. Saturating cannot land on 1.
		let mut v = walking_visitor(16);
		let mut list = list_ref(2, 1, 1, true);
		list.ref_count = 70_000;
		v.visit_list(&list, &raw(), ListWalkStatus::Walked);

		let census = v.finish();
		let entry = census.lists.get(2).expect("walked");
		assert_eq!(entry.ref_count, u16::MAX);
		assert_ne!(entry.ref_count, 1, "still reads as shared, which it is");
	}

	#[test]
	fn assoc_nodes_are_counted_into_the_list_that_owns_the_tree() {
		let mut v = walking_visitor(16);
		let l5 = list_ref(5, 0, 0, true);
		let l9 = list_ref(9, 0, 0, true);
		let r = raw();
		v.visit_list(&l5, &r, ListWalkStatus::Walked);
		v.visit_list(&l9, &r, ListWalkStatus::Walked);
		for _ in 0..3 {
			v.visit_value(
				Site::ListAssocValue {
					list: &l5,
					key: Value { tag: 6, data: 1 },
				},
				Value { tag: 0x2A, data: 0 },
			);
		}
		let census = v.finish();
		assert_eq!(census.lists.get(5).expect("walked").assoc_nodes, 3);
		assert_eq!(census.lists.get(9).expect("walked").assoc_nodes, 0);
	}

	#[test]
	fn clients_and_images_do_not_share_a_typepath_bucket() {
		// The walk gives both `type_id == u32::MAX` (neither has an
		// ObjTypepath), so keying `by_type` on it directly reported every
		// client as an image.
		let mut v = CensusVisitor::new();
		// A real zeroed instance, not null: `visit_instance` promises a live
		// object and the byte formulas read fields off it.
		let backing = [0u8; 256];
		unsafe {
			let image = holder(HolderKind::Image, 0, TYPE_ID_NONE);
			let client = holder(HolderKind::Client, 0, TYPE_ID_NONE);
			v.visit_instance(&image, backing.as_ptr());
			v.visit_instance(&client, backing.as_ptr());
		}
		let census = v.finish();
		assert_eq!(census.by_type[&TYPE_ID_NONE].count, 1);
		assert_eq!(census.by_type[&TYPE_ID_CLIENT].count, 1);
	}

	#[test]
	fn owner_edges_bucket_typeless_kinds_apart_the_same_way_instances_do() {
		// `visit_instance` has always gone through `type_bucket`; `Site::Var`
		// used to pass `holder.type_id` straight through. Image, client and
		// turf all carry `u32::MAX`, so a client-held list charged its
		// retained bytes to the `/image (no typepath)` row. Same bucketing on
		// both paths or the retained table disagrees with the instance table
		// about what a row means.
		let mut v = CensusVisitor::new();
		let list = Value {
			tag: TAG_LIST,
			data: 1,
		};
		for kind in [HolderKind::Image, HolderKind::Client, HolderKind::Turf] {
			let h = holder(kind, 3, TYPE_ID_NONE);
			v.visit_value(
				Site::Var {
					holder: &h,
					var_name_id: 5,
				},
				list,
			);
		}
		let buckets: Vec<u32> = v
			.finish()
			.owner_edges
			.iter()
			.map(|e| match e.site {
				OwnerSite::Var { type_id, .. } => type_id,
				_ => unreachable!("only Var edges were recorded"),
			})
			.collect();
		assert_eq!(buckets, vec![TYPE_ID_NONE, TYPE_ID_CLIENT, TYPE_ID_TURF]);
	}

	#[test]
	fn only_list_tagged_values_become_owner_edges() {
		let mut v = CensusVisitor::new();
		let h = holder(HolderKind::Datum, 7, 3);
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 11,
			},
			Value {
				tag: TAG_LIST,
				data: 42,
			},
		);
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 12,
			},
			Value {
				tag: 0x2A,
				data: 42,
			},
		);
		let census = v.finish();
		assert_eq!(census.owner_edges.len(), 1);
		let first = census.owner_edges.get(0).expect("one edge was recorded");
		assert_eq!(first.list_id, 42);
	}

	#[test]
	fn high_tag_bytes_are_masked_before_the_list_check() {
		let mut v = CensusVisitor::new();
		let h = holder(HolderKind::Datum, 1, 0);
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 1,
			},
			Value {
				tag: 0xDEAD_000F,
				data: 9,
			},
		);
		assert_eq!(v.finish().owner_edges.len(), 1);
	}

	/// Feed `n` list-typed vars to a visitor whose budget is `budget`.
	fn edges_past_budget(budget: usize, n: u32) -> Census {
		let mut v = CensusVisitor::with_owner_budget(budget);
		let h = holder(HolderKind::Datum, 1, 0);
		for i in 0..n {
			v.visit_value(
				Site::Var {
					holder: &h,
					var_name_id: i,
				},
				Value {
					tag: TAG_LIST,
					data: i,
				},
			);
		}
		v.finish()
	}

	#[test]
	fn the_edge_budget_is_a_whole_number_of_pages_worth_of_headroom() {
		// Not an arbitrary pairing: the ceiling bounds total bytes and `Paged`
		// bounds the single request, and the second only helps if the first is
		// much larger than one page. If someone drops `MAX_OWNER_EDGES` to
		// page-size the two stop being independent limits and the budget
		// message starts firing on worlds that would have fit.
		assert!(MAX_OWNER_EDGES > Paged::<OwnerEdge>::page_len() * 8);
		// ~200 MB of edges, out of pages of under a megabyte each.
		assert!(Paged::<OwnerEdge>::page_len() * size_of::<OwnerEdge>() <= 1 << 20);
	}

	#[test]
	fn a_world_past_the_edge_budget_stops_recording_instead_of_aborting() {
		// The live Linux 516.1681 crash: an unbounded `Vec::push` asked for 160
		// MB mid-walk and `handle_alloc_error` killed DreamDaemon. Storage
		// stops at the budget, the walk carries on, and nothing aborts.
		let census = edges_past_budget(4, 10);
		assert!(census.owner_edges_truncated);
		// Exactly the budget, not merely near it: the ceiling is enforced
		// against the stored count, so an allocator that rounds a reservation
		// up cannot carry it past 4.
		assert_eq!(census.owner_edges.len(), 4);
	}

	#[test]
	fn the_seen_counter_keeps_counting_after_the_budget_stops_storing() {
		// The whole diagnostic value of the counter is that it survives the
		// budget: `owner_edges.len()` saturates, so a world 100x over the
		// ceiling would look identical to one 1x over if this counted stored
		// edges.
		let census = edges_past_budget(4, 10);
		assert_eq!(census.owner_edges_seen, 10);
	}

	#[test]
	fn a_world_inside_the_budget_is_not_flagged() {
		let census = edges_past_budget(64, 10);
		assert!(!census.owner_edges_truncated);
		assert_eq!(census.owner_edges.len(), 10);
		assert_eq!(census.owner_edges_seen, 10);
	}

	/// A visitor shaped like the real `run()` path: both id-keyed arrays sized
	/// for a `list_slots`-entry table.
	///
	/// A bare `CensusVisitor::new()` has neither, which means `visit_list`
	/// writes nowhere and nothing is deduped - the degrade path, and what a
	/// test wants only when it is testing the degrade path.
	fn walking_visitor(list_slots: usize) -> CensusVisitor {
		let mut v = CensusVisitor::new();
		v.allocate_lists(list_slots)
			.expect("a test fixture always fits");
		v.reserve_dedup(list_slots).expect("a few bits always fit");
		v
	}

	/// A `Var` edge from `holder_id` to `list_id` - the commonest named root.
	fn record_var_edge(v: &mut CensusVisitor, holder_id: u32, list_id: u32) {
		let h = holder(HolderKind::Datum, holder_id, 3);
		v.visit_value(
			Site::Var {
				holder: &h,
				var_name_id: 11,
			},
			Value {
				tag: TAG_LIST,
				data: list_id,
			},
		);
	}

	#[test]
	fn a_second_named_root_for_one_list_is_dropped_rather_than_stored() {
		// The saving that makes the edge list fit on a real world: a global
		// list held by thousands of datums mints thousands of edges, and
		// `resolve_owner_paths` labels the list from the first one and ignores
		// every other. Storing them was pure weight.
		let mut v = walking_visitor(16);
		record_var_edge(&mut v, 1, 7);
		record_var_edge(&mut v, 2, 7);
		record_var_edge(&mut v, 3, 7);
		let census = v.finish();
		assert_eq!(census.owner_edges.len(), 1);
		assert_eq!(
			census.owner_edges_seen, 3,
			"the world's real size, unchanged"
		);
		assert_eq!(census.owner_edges_deduped, 2);
	}

	#[test]
	fn the_edge_kept_is_the_one_resolve_owner_paths_would_have_picked() {
		// The claim the whole dedup rests on. Run both: a visitor that dedupes
		// and one that does not, and check they label the list identically.
		// If the tie-break in `resolve_owner_paths` ever stops being "first
		// edge wins", this is what goes red.
		let mut deduped = walking_visitor(16);
		let mut every = CensusVisitor::new();
		for holder_id in 1..=4 {
			record_var_edge(&mut deduped, holder_id, 7);
			record_var_edge(&mut every, holder_id, 7);
		}
		let (deduped, every) = (deduped.finish(), every.finish());
		assert_eq!(every.owner_edges.len(), 4, "the control stored all of them");

		let a = crate::owners::resolve_owner_paths(&deduped.owner_edges, 16).expect("fits");
		let b = crate::owners::resolve_owner_paths(&every.owner_edges, 16).expect("fits");
		let (Some(OwnerSite::Var { holder_id: a, .. }), Some(OwnerSite::Var { holder_id: b, .. })) =
			(a.get(7), b.get(7))
		else {
			panic!("both should label list 7 with a Var edge");
		};
		assert_eq!(a, b);
		assert_eq!(*a, 1u32, "the first named root, not the last");
	}

	#[test]
	fn list_to_list_edges_are_never_deduped() {
		// They are the graph. `resolve_owner_paths` walks every one of them
		// outward from the seeded lists, so dropping a repeat would genuinely
		// lose a path - unlike a repeated named root, which it discards itself.
		let mut v = walking_visitor(16);
		let parent = list_ref(1, 4, 4, true);
		for index in 0..3 {
			v.visit_value(
				Site::ListVector {
					list: &parent,
					index,
				},
				Value {
					tag: TAG_LIST,
					data: 7,
				},
			);
		}
		let census = v.finish();
		assert_eq!(census.owner_edges.len(), 3);
		assert_eq!(census.owner_edges_deduped, 0);
	}

	#[test]
	fn a_list_id_past_the_table_is_stored_rather_than_deduped() {
		// `list_id` is `Value.data` taken raw, so a garbage varblock slot
		// masking to tag 15 mints ids with nothing behind them. There is no
		// bit to test for those, and `owners::list_to_list` drops them from
		// the graph anyway - so they take the ordinary path rather than a
		// special one.
		let mut v = walking_visitor(16);
		record_var_edge(&mut v, 1, 9_999);
		record_var_edge(&mut v, 2, 9_999);
		let census = v.finish();
		assert_eq!(census.owner_edges.len(), 2);
		assert_eq!(census.owner_edges_deduped, 0);
	}

	#[test]
	fn a_visitor_with_no_dedup_bitset_stores_every_edge() {
		// The degrade path: `reserve_dedup` is opportunistic, and a world whose
		// list table count could not be read still has to produce the same
		// report.
		let mut v = CensusVisitor::new();
		record_var_edge(&mut v, 1, 7);
		record_var_edge(&mut v, 2, 7);
		let census = v.finish();
		assert_eq!(census.owner_edges.len(), 2);
		assert_eq!(census.owner_edges_deduped, 0);
	}

	#[test]
	fn every_edge_seen_was_either_stored_or_deduped() {
		// The invariant on `Census::owner_edges_deduped`, stated as an
		// assertion so a third drop reason cannot be added without noticing
		// it breaks the accounting. Mixed roots and list-to-list edges, some
		// duplicated.
		let mut v = walking_visitor(16);
		let parent = list_ref(1, 4, 4, true);
		for i in 0..6 {
			record_var_edge(&mut v, i, 3 + i % 2);
			v.visit_value(
				Site::ListVector {
					list: &parent,
					index: i,
				},
				Value {
					tag: TAG_LIST,
					data: 8,
				},
			);
		}
		let census = v.finish();
		assert!(!census.owner_edges_truncated);
		assert_eq!(
			census.owner_edges.len() as u64 + census.owner_edges_deduped,
			census.owner_edges_seen
		);
		// And it really did both, rather than passing by doing neither.
		assert!(census.owner_edges_deduped > 0);
		assert!(!census.owner_edges.is_empty());
	}

	#[test]
	fn the_list_inventory_grows_through_a_fallible_reserve_rather_than_doubling() {
		// The pre-size is exact, so this path only runs when `reserve_lists`
		// failed - and that used to fall back to organic doubling, which asks
		// the allocator for strictly more than the reserve that just refused.
		// There is no way to make a real allocator refuse here, so what this
		// pins is that the walk still fills the inventory when nothing
		// pre-sized it, and stays unflagged while the allocator is
		// cooperating.
		let mut v = walking_visitor(64);
		let r = raw();
		for id in 0..64 {
			v.visit_list(&list_ref(id, 2, 4, true), &r, ListWalkStatus::Walked);
		}
		let census = v.finish();
		assert!(!census.lists_truncated);
		assert_eq!(census.lists.live(), 64);
	}

	#[test]
	fn the_var_histogram_counts_every_row_including_repeats() {
		let mut v = CensusVisitor::new();
		let a = holder(HolderKind::Datum, 1, 3);
		let b = holder(HolderKind::Datum, 2, 3);
		for h in [&a, &b] {
			v.visit_value(
				Site::Var {
					holder: h,
					var_name_id: 77,
				},
				Value { tag: 0x2A, data: 0 },
			);
		}
		v.visit_value(
			Site::Var {
				holder: &a,
				var_name_id: 78,
			},
			Value { tag: 0x2A, data: 0 },
		);
		let census = v.finish();
		assert_eq!(census.var_histogram[&77], 2);
		assert_eq!(census.var_histogram[&78], 1);
	}

	#[test]
	fn a_corrupt_list_is_kept_in_the_inventory_and_flagged() {
		let mut v = walking_visitor(16);
		let good = list_ref(0, 2, 4, true);
		let corrupt = list_ref(1, 900, u32::MAX, false);
		let r = raw();
		v.visit_list(&good, &r, ListWalkStatus::Walked);
		v.visit_list(&corrupt, &r, ListWalkStatus::LengthAbsurd);

		let census = v.finish();
		assert_eq!(census.unwalked_lists(), 1);
		// The corrupt one contributes its 24-byte header and nothing more,
		// rather than 8 * 0xFFFFFFFF.
		assert_eq!(
			census.lists.get(1).expect("walked").bytes(Sizing::True),
			bytes::LIST_BASE
		);
		assert_eq!(
			census.list_bytes(Sizing::True),
			bytes::LIST_BASE * 2 + 8 * 4
		);
	}

	/// The regression this whole split exists for: a world that is mostly empty
	/// lists used to report every one of them as a failed sanity guard.
	#[test]
	fn empty_lists_are_counted_apart_from_the_ones_that_actually_failed() {
		let mut v = walking_visitor(64);
		let r = raw();
		for id in 0..50 {
			v.visit_list(&list_ref(id, 0, 0, true), &r, ListWalkStatus::Empty);
		}
		v.visit_list(&list_ref(50, 3, 4, true), &r, ListWalkStatus::NoVector);
		v.visit_list(
			&list_ref(51, 900, 1, true),
			&r,
			ListWalkStatus::OverCapacity,
		);
		v.visit_list(
			&list_ref(52, 9_000_000, 9_000_000, false),
			&r,
			ListWalkStatus::LengthAbsurd,
		);
		v.visit_list(&list_ref(53, 2, 4, true), &r, ListWalkStatus::Walked);

		let census = v.finish();
		let skips = census.list_skips();
		assert_eq!(skips.empty, 50);
		assert_eq!(skips.walked, 1);
		assert_eq!(skips.no_vector, 1);
		assert_eq!(skips.over_capacity, 1);
		assert_eq!(skips.length_absurd, 1);
		// Three, not fifty-three. The old count would have been the latter.
		assert_eq!(census.unwalked_lists(), 3);
	}

	#[test]
	fn table_overhead_charges_four_bytes_per_slot_across_every_table() {
		let mut v = CensusVisitor::new();
		v.table_done(HolderKind::Datum, &TableStats {
			table_count: 100,
			..Default::default()
		});
		v.table_done(HolderKind::List, &TableStats {
			table_count: 50,
			..Default::default()
		});
		assert_eq!(v.finish().table_overhead_bytes, 600);
	}

	#[test]
	fn a_proc_frame_slot_becomes_a_low_priority_owner_edge() {
		// A list held only by a suspended frame used to read as an orphan. Now
		// it gets a real (if weak) label - see the `ProcSlot` doc for why
		// `census::run` walks suspended procs last so a better label always
		// wins first.
		let mut v = CensusVisitor::new();
		let proc = walk::ProcRef {
			proc_id: 1,
			proc_path_id: 2,
			filename_id: 3,
			line: 4,
		};
		v.visit_value(
			Site::ProcSlot {
				proc: &proc,
				field: walk::ProcField::Local,
				index: 0,
			},
			Value {
				tag: TAG_LIST,
				data: 42,
			},
		);
		let census = v.finish();
		assert_eq!(census.owner_edges.len(), 1);
		let first = census.owner_edges.get(0).expect("one edge was recorded");
		assert_eq!(first.list_id, 42);
		match first.site {
			OwnerSite::ProcSlot {
				proc_id,
				field,
				index,
			} => {
				assert_eq!(proc_id, 1);
				assert_eq!(field, walk::ProcField::Local);
				assert_eq!(index, 0);
			}
			other => panic!("expected a ProcSlot edge, got {other:?}"),
		}
	}
}
