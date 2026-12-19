//! The heap walk: visit every `Value` BYOND stores, hand each one to a visitor.
//!
//! This was `datum_refscanner`'s scanner until a census needed the same
//! traversal. The filtering is what differed, not the walking - the refscanner
//! compares each value against one victim, the census accounts for all of them
//! - so the filter moved out into [`HeapVisitor`] and the walk stayed here.
//!
//! Storage classes covered, in the order a caller normally drives them:
//! lists (vector + assoc BST), global slots, datum/obj/mob/area/image
//! VarBlocks, client fixed slots + VarBlock, and suspended proc frames.
//!
//! There is no single `walk()` entry point on purpose. `datum_refscanner` has
//! to run its owner BFS *between* the list pass and the instance passes, so
//! each storage class is its own call and the caller sequences them.
//!
//! # Guards
//!
//! Every loop here is bounded and every table is gated on its
//! `globals::*_available()` predicate, because a whole-heap walk dereferences
//! far more slots than a one-shot victim scan and meets corrupt data much more
//! often. The specific backstops are commented at their sites; none of them are
//! decorative, each one is a crash that already happened.
//!
//! # Safety
//!
//! Every `walk_*` entry point shares one contract, so it is stated once here
//! rather than repeated on each:
//!
//! 1. [`crate::symbols::init`] must have succeeded. Unresolved tables are
//!    skipped rather than dereferenced, but that check reads the resolved
//!    table, so it has to exist.
//! 2. **BYOND must not be mutating its heap concurrently.** Nothing below takes
//!    a lock, so a walk racing an allocation reads a torn table. Call these
//!    only while DM is stopped: from a BYOND thread inside a hook body or a DM
//!    export, or from threads that call starts and joins before it returns
//!    (`std::thread::scope`). Never from a thread that runs while DM does.
//!
//! Corrupt-but-quiescent data is handled: bad pointers, impossible lengths and
//! cyclic assoc trees are all bounded rather than trusted.

use crate::{
	globals,
	raw_types::{AssocNode, RawList, Value, ValueVector, VarBlock},
};
use serde::Serialize;
use std::{ops::Range, time::Instant};

/// Which storage class a walk is reporting on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HolderKind {
	Datum,
	AtomA,
	AtomB,
	Area,
	Image,
	Client,
	GlobalVar,
	List,
	/// Per-turf VarBlock nodes. Reached only by a caller that opted into
	/// [`crate::symbols::ExtraCatalog::Census`] - both the census and
	/// `datum_refscanner` do.
	Turf,
	/// The `/alist` table. Same opt-in as [`HolderKind::Turf`].
	Alist,
}

impl HolderKind {
	#[must_use]
	pub fn as_str(self) -> &'static str {
		match self {
			HolderKind::Datum => "datum",
			HolderKind::AtomA => "atom_a",
			HolderKind::AtomB => "atom_b",
			HolderKind::Area => "area",
			HolderKind::Image => "image",
			HolderKind::Client => "client",
			HolderKind::GlobalVar => "global_var",
			HolderKind::List => "list",
			HolderKind::Turf => "turf",
			HolderKind::Alist => "alist",
		}
	}
}

/// Which slot of a parked proc frame a value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcField {
	Src,
	Usr,
	Dot,
	Local,
	Arg,
	/// The copy of the list the innermost running `for` loop walks.
	Loop,
	/// The copy an enclosing `for` loop walks, saved while a nested one runs.
	OuterLoop,
	/// The operand stack, i.e. an expression the proc was halfway through.
	Stack,
	Cache,
	CacheKey,
	/// A `client_wait_table` entry's own Value, reported on its outermost
	/// frame: an `input()`'s `in` source, or a number.
	WaitValue,
	/// The entry's owner, normally the client being waited on.
	WaitOwner,
}

impl ProcField {
	#[must_use]
	pub fn as_str(self) -> &'static str {
		match self {
			ProcField::Src => "src",
			ProcField::Usr => "usr",
			ProcField::Dot => "dot",
			ProcField::Local => "local",
			ProcField::Arg => "arg",
			ProcField::Loop => "loop",
			ProcField::OuterLoop => "outer_loop",
			ProcField::Stack => "stack",
			ProcField::Cache => "cache",
			ProcField::CacheKey => "cache_key",
			ProcField::WaitValue => "wait_value",
			ProcField::WaitOwner => "wait_owner",
		}
	}

	/// Whether [`Site::ProcSlot`]'s `index` means anything for this field.
	#[must_use]
	pub fn is_indexed(self) -> bool {
		match self {
			ProcField::Local
			| ProcField::Arg
			| ProcField::Loop
			| ProcField::OuterLoop
			| ProcField::Stack => true,
			ProcField::Src
			| ProcField::Usr
			| ProcField::Dot
			| ProcField::Cache
			| ProcField::CacheKey
			| ProcField::WaitValue
			| ProcField::WaitOwner => false,
		}
	}
}

/// Which of an atom's two `vis_*` vectors a value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VisField {
	Contents,
	Locs,
}

impl VisField {
	#[must_use]
	pub fn as_str(self) -> &'static str {
		match self {
			VisField::Contents => "vis_contents",
			VisField::Locs => "vis_locs",
		}
	}
}

/// Client fixed-slot findings have no real var_name_id (clients aren't
/// datums, there's no VarBlock entry for these four slots) - these sentinels
/// repurpose the id space above any real string-table index (bounded by
/// strings_len(), nowhere close to u32::MAX) to label which slot matched.
///
/// The catalog names the offsets of the middle three by where they were found
/// (`client_slot_a_offset`, `client_slot_b_offset`,
/// `client_world_slot_offset`); these name the DM var each one is.
pub const CLIENT_SLOT_MOB: u32 = u32::MAX - 1;
pub const CLIENT_SLOT_EYE: u32 = u32::MAX - 2;
pub const CLIENT_SLOT_VIRTUAL_EYE: u32 = u32::MAX - 3;
pub const CLIENT_SLOT_STATOBJ: u32 = u32::MAX - 4;
/// An item of `client.screen`, and an item of `client.images`. Same trick, but
/// one visit per item rather than one fixed slot.
pub const CLIENT_SLOT_SCREEN: u32 = u32::MAX - 8;
pub const CLIENT_SLOT_IMAGES: u32 = u32::MAX - 9;

/// Same sentinel trick for the two `vis_*` vectors. Unlike the client slots
/// these hang off kinds that *do* have real var names, so a consumer must key
/// off the sentinel value rather than off `HolderKind` - which is sound for
/// the same reason the client ones are: a real id is bounded by
/// `strings_len()` and nowhere near the top of the range.
pub const VIS_CONTENTS_SLOT: u32 = u32::MAX - 5;
pub const VIS_LOCS_SLOT: u32 = u32::MAX - 6;

impl VisField {
	/// The `*_SLOT` sentinel that stands in for this field's var name.
	#[must_use]
	pub fn slot_sentinel(self) -> u32 {
		match self {
			VisField::Contents => VIS_CONTENTS_SLOT,
			VisField::Locs => VIS_LOCS_SLOT,
		}
	}
}

/// The object whose VarBlock is currently being walked.
#[derive(Debug, Clone, Copy)]
pub struct Holder {
	pub kind: HolderKind,
	pub id: u32,
	/// ObjTypepath index; `u32::MAX` where the kind has none (image, client).
	pub type_id: u32,
}

/// The list whose contents are currently being walked.
#[derive(Debug, Clone, Copy)]
pub struct ListRef {
	pub id: u32,
	pub length: u32,
	/// Capacity of the vector part. **Check `capacity_sane` before doing
	/// arithmetic with this** - nothing in BYOND bounds it.
	pub allocated: u32,
	pub ref_count: u32,
	/// False when `allocated` is implausibly large, i.e. the slot is corrupt.
	///
	/// This exists because a census multiplies `allocated` by 8 to get bytes,
	/// and the walk's own guard does not bound it - a single corrupt slot would
	/// otherwise book tens of gigabytes and read as a real leak.
	pub capacity_sane: bool,
}

/// The alist whose entries are currently being walked. The `/alist` twin of
/// [`ListRef`], minus the capacity fields: an alist has no vector part.
#[derive(Debug, Clone, Copy)]
pub struct AlistRef {
	pub id: u32,
	/// Entries in the tree, counted by walking it, with the same caps as the
	/// walk itself. A tree that hits a cap reads short, which only makes a
	/// finding's `length` low, never a walk wrong.
	pub length: u32,
	pub ref_count: u32,
}

/// Why a list's contents were or were not read.
///
/// Four outcomes rather than one bool, because [`ListWalkStatus::Empty`] is not
/// a failure - an empty list is a perfectly normal list - and folding it in
/// with the other three is what made a healthy world report several hundred
/// thousand "corrupt" slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ListWalkStatus {
	/// Contents read.
	Walked,
	/// `length == 0`. Normal, and the common case by a wide margin.
	Empty,
	/// Claims a length but `vector_part` is null - there is nothing to read.
	NoVector,
	/// `length` past [`MAX_SANE_LIST_LEN`]; reading it would run off the end of
	/// the real allocation.
	LengthAbsurd,
	/// `length > allocated`, i.e. caught mid-resize or corrupt.
	OverCapacity,
}

impl ListWalkStatus {
	#[must_use]
	pub fn is_walked(self) -> bool {
		matches!(self, ListWalkStatus::Walked)
	}

	/// The wire tag. Lives here rather than in a consumer's serializer so the
	/// spelling cannot drift between the JSON report and the text one.
	#[must_use]
	pub fn as_str(self) -> &'static str {
		match self {
			ListWalkStatus::Walked => "walked",
			ListWalkStatus::Empty => "empty",
			ListWalkStatus::NoVector => "no_vector",
			ListWalkStatus::LengthAbsurd => "length_absurd",
			ListWalkStatus::OverCapacity => "over_capacity",
		}
	}
}

/// The parked proc frame currently being walked.
#[derive(Debug, Clone, Copy)]
pub struct ProcRef {
	pub proc_id: u32,
	/// String ID of the proc path from procdefs[proc_id]; `u32::MAX` if OOB.
	pub proc_path_id: u32,
	/// String ID of the source filename from EC+0x08, through
	/// [`frame_file_id`]; `u32::MAX` if no context or no file.
	pub filename_id: u32,
	/// Source line from EC+0x0C; 0 if no context.
	pub line: u32,
}

/// Where a `Value` lives. One variant per storage class the walk visits.
///
/// The per-container parts are passed by reference so the hot inner loops add
/// a pointer rather than a struct copy per element.
#[derive(Debug, Clone, Copy)]
pub enum Site<'a> {
	/// A VarArrayEntry inside some object's VarBlock.
	Var {
		holder: &'a Holder,
		var_name_id: u32,
	},
	/// A slot in the flat global value array.
	GlobalSlot { index: u32, var_name_id: u32 },
	/// One of the four fixed Value slots in a client struct, or one item of its
	/// `client.screen` or `client.images`. `slot` is one of the `CLIENT_SLOT_*`
	/// sentinels.
	ClientFixedSlot { client_id: u32, slot: u32 },
	/// An element of a list's dense vector part.
	ListVector { list: &'a ListRef, index: u32 },
	/// The owning value of an assoc BST node. The key is non-owning and already
	/// appears in the vector part, so it is reported here only as context.
	ListAssocValue { list: &'a ListRef, key: Value },
	/// The owning value of an *alist* BST node, with its owning key. Alists are
	/// their own id space - `alist.id` indexes the alist table, never
	/// `list_table_ptr` - so this cannot be folded into `ListAssocValue`
	/// without the two id spaces colliding in any map a consumer keys on it.
	/// Unlike a `/list`, the key has no other home, so it is an owning
	/// reference too.
	AlistValue { alist: &'a AlistRef, key: Value },
	/// A slot in a parked proc frame.
	ProcSlot {
		proc: &'a ProcRef,
		field: ProcField,
		/// Which local, argument, loop element or stack slot when
		/// [`ProcField::is_indexed`]; `u32::MAX` otherwise.
		index: u32,
	},
	/// An element of an atom's `vis_contents` or `vis_locs` vector.
	///
	/// These hold refcounted `Value`s but live in a [`crate::raw_types::
	/// ValueVector`], not a list, so nothing else in the walk would ever reach
	/// one - see that type's doc for why they are not `RawList`s.
	VisVector {
		holder: &'a Holder,
		which: VisField,
		index: u32,
	},
}

/// Per-table counters the walk accumulates on the caller's behalf.
#[derive(Debug, Default, Clone, Copy)]
pub struct TableStats {
	pub table_count: usize,
	pub live_objects: usize,
	pub skipped_deleting: usize,
	pub varblocks: usize,
	pub var_entries: usize,
}

/// What a tool does with the values the walk finds.
///
/// Implementations are taken by `impl Trait`, never `dyn`, so every call site
/// monomorphizes - this runs over about 15 million values on tgstation's
/// MetaStation and a vtable hop per value would show. Monomorphizing is not
/// enough by itself: a `visit_value` too big to inline still costs a call per
/// value, which was about 80 ms of datum-refscanner's 310 ms scan. Keep the
/// per-value part small and move the rare work out of line.
pub trait HeapVisitor {
	/// Every `Value` the walk finds, wherever it lives. The only required
	/// method.
	fn visit_value(&mut self, site: Site<'_>, value: Value);

	/// Called once per live instance, before its VarBlock is walked.
	///
	/// # Safety
	///
	/// The walk guarantees `instance` is a live, non-null object of
	/// `holder.kind`, so reading the fields that kind's layout defines is
	/// sound. Marked `unsafe` because that guarantee is the walk's to make and
	/// the implementor's to rely on - it is not something the type system
	/// shows.
	unsafe fn visit_instance(&mut self, _holder: &Holder, _instance: *const u8) {}

	/// Called once per live list, before its contents are walked.
	///
	/// `status` says whether the contents were read and, when they were not,
	/// which of the four reasons applied. A census that reports totals has to
	/// tell an empty list from a corrupt one - they mean opposite things about
	/// whether the number can be trusted - so the reason is passed rather than
	/// inferred.
	fn visit_list(&mut self, _list: &ListRef, _raw: &RawList, _status: ListWalkStatus) {}

	/// Called once per VarBlock actually walked, with the number of entries in
	/// it. Not called for a null, empty, or rejected VarBlock.
	fn visit_varblock(&mut self, _holder: &Holder, _entries: usize) {}

	/// Called once per turf var-tracking node, after it is counted as live.
	///
	/// `node` is the `TurfVarNode`, not a turf - see the module doc on
	/// [`turfs`] for why there is no matching `visit_instance`. This exists so
	/// a census can charge the node's own bytes (BYOND charges VarBlock
	/// *capacity* here, which `visit_varblock` cannot report since it only
	/// sees `var_count`).
	///
	/// # Safety
	///
	/// The walk guarantees `node` is a live, non-null `TurfVarNode` - same
	/// guarantee `visit_instance` makes, for the same reason.
	unsafe fn visit_storage_node(&mut self, _kind: HolderKind, _node: *const u8) {}

	/// Called once per suspended proc frame, before its slots are walked.
	///
	/// # Safety
	///
	/// The walk guarantees `pi` is a live, non-null `ProcInstance`. `ec` is
	/// either null or a live `ExecutionContext` - both are valid to receive
	/// without further checking.
	unsafe fn visit_proc_frame(&mut self, _proc: &ProcRef, _pi: *const u8, _ec: *const u8) {}

	/// Called once per table when its walk finishes, including tables that were
	/// skipped as unavailable (with zeroed stats).
	fn table_done(&mut self, _kind: HolderKind, _stats: &TableStats) {}
}

/// Hard cap on assoc BST nodes visited per tree, list or alist. Guards against
/// a corrupt left-pointer cycle spinning forever inside the erasure hook - the
/// `depth` cap below only bounds right-recursion, the left spine is a plain
/// `while` loop that a cycle would make infinite.
const MAX_ASSOC_NODES_PER_TREE: u32 = 1 << 20;

/// Sanity cap on a list's reported length - guards against a corrupted slot
/// where `length` (and `allocated`) are both huge, which would otherwise walk
/// way past the real allocation.
const MAX_SANE_LIST_LEN: usize = 8_000_000;

/// Below this, a "pointer" is garbage rather than a heap address - no real
/// allocation lives in the bottom 64KB. What a mis-resolved struct offset or
/// global looks like when it lands in a pointer field.
pub(crate) const MIN_PLAUSIBLE_PTR: usize = 0x10000;

/// Walk one object's VarBlock. Returns the number of entries visited, which is
/// 0 for a null, empty, or rejected block.
pub(crate) unsafe fn walk_varblock(
	vb: *const VarBlock,
	holder: &Holder,
	visitor: &mut impl HeapVisitor,
) -> usize {
	let var_count = (*vb).var_count as usize;
	let entries = (*vb).var_array_ptr;
	if entries.is_null() || var_count == 0 {
		return 0;
	}
	// Backstop against a mis-resolved struct offset feeding us a non-pointer
	// field as `var_array_ptr` (a wrong client varblock offset once put a small
	// integer here and crashed the deref). No real heap allocation lives in the
	// bottom 64KB, so treat that as garbage and skip rather than fault. Loud on
	// purpose: a silent skip would turn a bad offset into a false "no refs
	// found".
	if (entries as usize) < MIN_PLAUSIBLE_PTR {
		debug_line!(
			"walk_varblock: bogus var_array_ptr {:p} for {} #{}; skipping",
			entries,
			holder.kind.as_str(),
			holder.id
		);
		return 0;
	}
	for i in 0..var_count {
		let entry = &*entries.add(i);
		visitor.visit_value(
			Site::Var {
				holder,
				var_name_id: entry.var_name_id,
			},
			Value {
				tag: entry.value_tag,
				data: entry.value_data,
			},
		);
	}
	visitor.visit_varblock(holder, var_count);
	var_count
}

/// Walk one `vis_contents` / `vis_locs` vector's live elements. Returns the
/// number visited, which is 0 for a null, empty, or rejected vector.
///
/// The guards mirror `walk_list_range`'s, because the failure modes are the
/// same: `count > allocated` is mid-resize garbage, and an implausible `count`
/// is a corrupt slot. What differs is that nothing else in the walk will ever
/// reach this storage - a `ValueVector` carries no list-table id - so a slot
/// dropped here is a reference that goes unreported rather than one found by
/// another route.
unsafe fn walk_vis_vector(
	instance: *const u8,
	offset: usize,
	which: VisField,
	holder: &Holder,
	visitor: &mut impl HeapVisitor,
) -> usize {
	let vector = *(instance.add(offset) as *const *const ValueVector);
	// Covers null too: 0 is below the floor. Same backstop as
	// `walk_varblock`'s, and the same reason - a mis-resolved offset lands a
	// small integer here.
	if (vector as usize) < MIN_PLAUSIBLE_PTR {
		return 0;
	}
	let vec = &*vector;
	let count = vec.count as usize;
	if vec.data.is_null()
		|| count == 0
		|| count > vec.allocated as usize
		|| count > MAX_SANE_LIST_LEN
	{
		return 0;
	}
	if (vec.data as usize) < MIN_PLAUSIBLE_PTR {
		debug_line!(
			"walk_vis_vector: bogus {} data {:p} for {} #{}; skipping",
			which.as_str(),
			vec.data,
			holder.kind.as_str(),
			holder.id
		);
		return 0;
	}
	for i in 0..count {
		visitor.visit_value(
			Site::VisVector {
				holder,
				which,
				index: i as u32,
			},
			*vec.data.add(i),
		);
	}
	count
}

/// Walk the datum table plus the four atom-family tables (obj, mob, area,
/// image), in that order.
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
pub unsafe fn walk_instances(visitor: &mut impl HeapVisitor) {
	let t = Instant::now();
	walk_instance_table(HolderKind::Datum, visitor);
	debug_line!("scan datums: {}ms", t.elapsed().as_millis());

	for spec in &ATOM_SCANS {
		if !(spec.avail)() {
			debug_line!("scan {}: skipped (unavailable on this build)", spec.name);
			visitor.table_done(spec.kind, &TableStats::default());
			continue;
		}
		let t = Instant::now();
		walk_instance_table(spec.kind, visitor);
		debug_line!("scan {}: {}ms", spec.name, t.elapsed().as_millis());
	}
}

unsafe fn walk_instance_table(kind: HolderKind, visitor: &mut impl HeapVisitor) {
	let stats = match instance_table_len(kind) {
		Some(count) => walk_instance_range(kind, 0..count, visitor),
		None => TableStats::default(),
	};
	visitor.table_done(kind, &stats);
}

/// How many slots the datum table or one of the four atom tables has, or
/// `None` when it is unavailable on this build, not allocated yet, or `kind`
/// is not one of those five.
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
pub unsafe fn instance_table_len(kind: HolderKind) -> Option<usize> {
	if kind == HolderKind::Datum {
		if !globals::datum_available() || (*globals::datum_table_ptr()).is_null() {
			return None;
		}
		return Some(*globals::datum_table_count() as usize);
	}
	let spec = atom_scan(kind)?;
	if !(spec.avail)() || (*(spec.table_ptr)()).is_null() {
		return None;
	}
	Some(*(spec.count_ptr)() as usize)
}

/// Walk the instances of `kind` whose ids fall in `ids`, exactly as
/// [`walk_instances`] walks them, but without calling `table_done`: same
/// contract as [`walk_list_range`]. A `kind` outside the five instance tables
/// walks nothing.
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
/// `ids` must lie within `0..instance_table_len(kind)`, which must have
/// returned `Some`.
pub unsafe fn walk_instance_range(
	kind: HolderKind,
	ids: Range<usize>,
	visitor: &mut impl HeapVisitor,
) -> TableStats {
	if kind == HolderKind::Datum {
		return walk_datum_range(ids, visitor);
	}
	match atom_scan(kind) {
		Some(spec) => walk_atom_range(spec, ids, visitor),
		None => TableStats::default(),
	}
}

fn atom_scan(kind: HolderKind) -> Option<&'static AtomScanSpec> {
	ATOM_SCANS.iter().find(|spec| spec.kind == kind)
}

unsafe fn walk_datum_range(ids: Range<usize>, visitor: &mut impl HeapVisitor) -> TableStats {
	let mut stats = TableStats {
		table_count: ids.len(),
		..TableStats::default()
	};
	let table = *globals::datum_table_ptr();
	for id in ids {
		let datum = *table.add(id);
		if datum.is_null() {
			continue;
		}
		stats.live_objects += 1;
		let holder = Holder {
			kind: HolderKind::Datum,
			id: id as u32,
			type_id: (*datum).type_id,
		};
		// Reported before the deletion check, because a datum mid-deletion is
		// still in memory and BYOND's own accounting counts it (case 33 skips
		// only null slots). A census that dropped them would disagree with
		// `GetServerMemUsage` on any world with SSgarbage running, and the
		// mismatch would look like a missed table.
		visitor.visit_instance(&holder, datum as *const u8);
		// Its VarBlock is another matter: mid-deletion or holding the re-entry
		// guard, we do not walk its vars.
		if (*datum).refcount == 0x70000000 || (*datum).flags & 0x10 != 0 {
			stats.skipped_deleting += 1;
			continue;
		}
		let vb = &(*datum).var_block as *const VarBlock;
		let scanned = walk_varblock(vb, &holder, visitor);
		if scanned != 0 {
			stats.varblocks += 1;
			stats.var_entries += scanned;
		}
	}
	stats
}

unsafe fn walk_atom_range(
	spec: &AtomScanSpec,
	ids: Range<usize>,
	visitor: &mut impl HeapVisitor,
) -> TableStats {
	let mut stats = TableStats {
		table_count: ids.len(),
		..TableStats::default()
	};
	let table = *(spec.table_ptr)();
	for id in ids {
		let obj = *table.add(id);
		if obj.is_null() {
			continue;
		}
		stats.live_objects += 1;
		let holder = Holder {
			kind: spec.kind,
			id: id as u32,
			type_id: match spec.type_offset {
				Some(off) => *(obj.add(off) as *const u32),
				None => u32::MAX,
			},
		};
		visitor.visit_instance(&holder, obj);
		let vb = obj.add(spec.varblock_offset) as *const VarBlock;
		let scanned = walk_varblock(vb, &holder, visitor);
		if scanned != 0 {
			stats.varblocks += 1;
			stats.var_entries += scanned;
		}
		// After the VarBlock, deliberately. Both are distance-1 roots for the
		// owner BFS and the first edge to reach a list wins its label, so a
		// real var name beats `vis_contents[3]` on the same instance.
		if let Some((contents, locs)) = spec.vis_offsets {
			walk_vis_vector(obj, contents, VisField::Contents, &holder, visitor);
			walk_vis_vector(obj, locs, VisField::Locs, &holder, visitor);
		}
	}
	stats
}

/// Walk the flat global value array.
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
pub unsafe fn walk_globals(visitor: &mut impl HeapVisitor) {
	let t = Instant::now();
	walk_globals_inner(visitor);
	debug_line!("scan globals: {}ms", t.elapsed().as_millis());
}

unsafe fn walk_globals_inner(visitor: &mut impl HeapVisitor) {
	let mut stats = TableStats::default();
	if !globals::global_vars_available() {
		visitor.table_done(HolderKind::GlobalVar, &stats);
		return;
	}
	let values = *globals::global_values_ptr();
	let count = *globals::global_value_count() as usize;
	// Stats land only after the null check - a null table means we walked
	// nothing, so stats shouldn't claim `count` entries were scanned.
	if values.is_null() {
		visitor.table_done(HolderKind::GlobalVar, &stats);
		return;
	}
	stats.table_count = count;
	stats.var_entries = count;
	let names = *globals::variable_names_ptr();
	for id in 0..count {
		let value = *values.add(id);
		if value.tag & 0xFF != 0 || value.data != 0 {
			stats.live_objects += 1;
		}
		let var_name_id = if names.is_null() {
			u32::MAX
		} else {
			*names.add(id)
		};
		visitor.visit_value(
			Site::GlobalSlot {
				index: id as u32,
				var_name_id,
			},
			value,
		);
	}
	visitor.table_done(HolderKind::GlobalVar, &stats);
}

/// Which container an assoc BST hangs off. Lists and alists share the node
/// layout, the traversal and the owning value at `+8`; only the reported site
/// differs, so the walker takes the owner rather than being duplicated.
#[derive(Clone, Copy)]
pub(crate) enum AssocOwner<'a> {
	List(&'a ListRef),
	Alist(&'a AlistRef),
}

/// Walk an assoc BST, visiting the owning value at `+8` of each node.
/// Mirrors assoc_tree_free (0x10D150 on 1669 W): recurse right (+20), then
/// check this node, then iterate left (+16). `depth` guards recursion depth in
/// corrupt trees (limit: 512 levels); `visited` guards the left-spine walk
/// against cycles (limit: MAX_ASSOC_NODES_PER_TREE total nodes for this tree).
pub(crate) unsafe fn walk_assoc_tree(
	root: *const AssocNode,
	owner: AssocOwner<'_>,
	depth: u32,
	visited: &mut u32,
	visitor: &mut impl HeapVisitor,
) {
	if depth > 512 {
		return;
	}
	let mut cur = root;
	while !cur.is_null() {
		if *visited >= MAX_ASSOC_NODES_PER_TREE {
			return;
		}
		*visited += 1;
		let node = &*cur;
		// Recurse right subtree first (matching assoc_tree_free order).
		walk_assoc_tree(node.right, owner, depth + 1, visited, visitor);
		// `owner` is loop-invariant, so this predicts perfectly - cheaper than
		// threading a site constructor closure through, which would also fight
		// the borrow checker over `Site<'a>` holding `&'a ListRef`.
		let site = match owner {
			AssocOwner::List(list) => Site::ListAssocValue {
				list,
				key: node.key,
			},
			AssocOwner::Alist(alist) => Site::AlistValue {
				alist,
				key: node.key,
			},
		};
		visitor.visit_value(site, node.value);
		// Iterate left subtree.
		cur = node.left;
	}
}

/// Walk every list's vector part and assoc BST.
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
pub unsafe fn walk_lists(visitor: &mut impl HeapVisitor) {
	let t = Instant::now();
	walk_lists_inner(visitor);
	debug_line!("scan lists: {}ms", t.elapsed().as_millis());
}

unsafe fn walk_lists_inner(visitor: &mut impl HeapVisitor) {
	let stats = match list_table_len() {
		Some(count) => walk_list_range(0..count, visitor),
		None => TableStats::default(),
	};
	visitor.table_done(HolderKind::List, &stats);
}

/// How many slots the list table has, or `None` when it is unavailable on
/// this build or not allocated yet.
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
pub unsafe fn list_table_len() -> Option<usize> {
	if !globals::list_available() || (*globals::list_table_ptr()).is_null() {
		return None;
	}
	Some(*globals::list_table_count() as usize)
}

/// Walk the lists whose ids fall in `ids`, exactly as [`walk_lists`] walks
/// them, but without calling `table_done`: the range's stats come back
/// instead, with `table_count` set to `ids.len()`, so a caller that splits the
/// table across threads can sum the ranges and report the table once.
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
/// `ids` must lie within `0..list_table_len()`, which must have returned
/// `Some`.
pub unsafe fn walk_list_range(ids: Range<usize>, visitor: &mut impl HeapVisitor) -> TableStats {
	let mut stats = TableStats {
		table_count: ids.len(),
		..TableStats::default()
	};
	let table_base = *globals::list_table_ptr();

	for id in ids {
		let raw_list = *table_base.add(id) as *const RawList;
		if raw_list.is_null() {
			continue;
		}
		stats.live_objects += 1;

		let raw = &*raw_list;
		let length = raw.length as usize;
		let allocated = raw.allocated as usize;
		let vector_part = raw.vector_part;

		// Ordered deliberately. Empty comes first because a length-0 list
		// legally has a null `vector_part`, so testing for null first would
		// label every empty list `NoVector`. Absurd length beats
		// over-capacity because a slot reading both ways is corrupt, not
		// mid-resize. The loop below is bounded by `length`, so a corrupt
		// huge `length` is the actual risk here - `allocated` is handled
		// separately by `capacity_sane`.
		let status = match () {
			() if length == 0 => ListWalkStatus::Empty,
			() if vector_part.is_null() => ListWalkStatus::NoVector,
			() if length > MAX_SANE_LIST_LEN => ListWalkStatus::LengthAbsurd,
			() if length > allocated => ListWalkStatus::OverCapacity,
			() => ListWalkStatus::Walked,
		};

		let list = ListRef {
			id: id as u32,
			length: raw.length,
			allocated: raw.allocated,
			ref_count: raw.ref_count,
			// `allocated` is never bounded by the walk (nothing iterates over
			// it), so a consumer doing byte arithmetic gets told whether to
			// trust it.
			capacity_sane: allocated <= MAX_SANE_LIST_LEN,
		};
		visitor.visit_list(&list, raw, status);

		// Only a walked list has anything below it worth reading.
		//
		// `Empty` skipping the assoc walk too is deliberate, not an oversight:
		// an assoc list keeps its *keys* in `vector_part`, so an entry
		// implies a key implies `length > 0`. A length-0 list with a non-null
		// `assoc_part` is therefore an inconsistent slot, and
		// `walk_assoc_tree` guards its node pointers with `is_null()` alone -
		// no `MIN_PLAUSIBLE_PTR` check - so following one would trade nothing
		// on a well-formed heap for a wild dereference on a malformed one,
		// several hundred thousand times per census.
		match status {
			ListWalkStatus::Empty
			| ListWalkStatus::NoVector
			| ListWalkStatus::LengthAbsurd
			| ListWalkStatus::OverCapacity => continue,
			ListWalkStatus::Walked => {
				stats.var_entries += length;
				for i in 0..length {
					visitor.visit_value(
						Site::ListVector {
							list: &list,
							index: i as u32,
						},
						*vector_part.add(i),
					);
				}
			}
		}

		// Walk assoc BST values (keys are already in vector_part; values are
		// not).
		let assoc_root = (*raw_list).assoc_part;
		if !assoc_root.is_null() {
			let mut visited = 0u32;
			walk_assoc_tree(
				assoc_root,
				AssocOwner::List(&list),
				0,
				&mut visited,
				visitor,
			);
		}
	}
	stats
}

/// Walk every alist's assoc BST.
///
/// `/alist` is BYOND's second associative container, with an id space entirely
/// separate from `/list`. The table is a 4-byte pointer array; each live slot
/// points at an 8-byte record whose `+0` is an assoc BST root of exactly the
/// shape a list's is, so this is a table loop feeding the existing walker. A
/// free slot is a NULL pointer.
///
/// Unlike lists there is no vector part, so the keys have no other home: an
/// alist key is an owning reference, and the visit hands over both halves of
/// each node.
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
pub unsafe fn walk_alists(visitor: &mut impl HeapVisitor) {
	let t = Instant::now();
	walk_alists_inner(visitor);
	debug_line!("scan alists: {}ms", t.elapsed().as_millis());
}

unsafe fn walk_alists_inner(visitor: &mut impl HeapVisitor) {
	let stats = match alist_table_len() {
		Some(count) => walk_alist_range(0..count, visitor),
		None => TableStats::default(),
	};
	visitor.table_done(HolderKind::Alist, &stats);
}

/// How many slots the alist table has, or `None` when it is unavailable on
/// this build, not allocated yet, or its count fails the sanity check.
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
pub unsafe fn alist_table_len() -> Option<usize> {
	if !globals::alist_available() || (*globals::alist_table_ptr()).is_null() {
		return None;
	}
	let count = *globals::alist_table_count() as usize;
	// An arbitrary bound, and deliberately labeled as one. Unlike the turf
	// bucket count - where BYOND's own `& mask` establishes a power of two, so
	// `bucket_count_sane` can check something real - nothing cross-checks this
	// field, so there is no invariant to test and the number below is only "far
	// past any plausible world, still cheap to reject".
	//
	// It is also stricter than the sibling walks rather than matching them: the
	// list, datum and atom loops bound their *elements* but trust their table
	// counts outright. Worth revisiting for all of them together rather than
	// quietly diverging here, but a 32 MB pointer deref is the kind of thing
	// worth refusing in the meantime.
	if count > MAX_SANE_LIST_LEN {
		debug_line!("walk_alists: implausible alist count {count}; skipping");
		return None;
	}
	Some(count)
}

/// Walk the alists whose ids fall in `ids`, exactly as [`walk_alists`] walks
/// them, but without calling `table_done`: same contract as
/// [`walk_list_range`].
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
/// `ids` must lie within `0..alist_table_len()`, which must have returned
/// `Some`.
pub unsafe fn walk_alist_range(ids: Range<usize>, visitor: &mut impl HeapVisitor) -> TableStats {
	// A 4-byte pointer array, so `table_done`'s `4 * table_count` charge is
	// exactly right - and it happens to be BYOND's own prefix term for the
	// alists row too.
	let mut stats = TableStats {
		table_count: ids.len(),
		..TableStats::default()
	};
	let table_base = *globals::alist_table_ptr();
	for id in ids {
		let record = *table_base.add(id);
		if record.is_null() {
			continue;
		}
		stats.live_objects += 1;
		let root = *(record.add(globals::ALIST_ENTRY_ROOT_OFFSET) as *const *const AssocNode);
		if root.is_null() {
			continue;
		}
		let mut alist = AlistRef {
			id: id as u32,
			length: 0,
			ref_count: *(record.add(globals::ALIST_ENTRY_REF_COUNT_OFFSET) as *const u32),
		};
		// Fresh budget per alist, exactly as the list walk does: the cap is
		// per-tree, so one pathological tree must not silence the rest.
		let mut counted = 0u32;
		walk_assoc_tree(
			root,
			AssocOwner::Alist(&alist),
			0,
			&mut counted,
			&mut EntryCounter,
		);
		alist.length = counted;
		let mut visited = 0u32;
		walk_assoc_tree(root, AssocOwner::Alist(&alist), 0, &mut visited, visitor);
		stats.var_entries += visited as usize;
	}
	stats
}

/// Counts a tree's entries for [`AlistRef::length`] by running the real walk
/// with a visitor that ignores the values, so the count obeys the same caps.
struct EntryCounter;

impl HeapVisitor for EntryCounter {
	fn visit_value(&mut self, _site: Site<'_>, _value: Value) {}
}

/// Walk the client table: four fixed Value slots per client, then its VarBlock.
/// Fixed slots have no DM var name, so they carry a `CLIENT_SLOT_*` sentinel;
/// clients have no ObjTypepath index either, so `type_id` is `u32::MAX`.
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
pub unsafe fn walk_clients(visitor: &mut impl HeapVisitor) {
	let t = Instant::now();
	walk_clients_inner(visitor);
	debug_line!("scan clients: {}ms", t.elapsed().as_millis());
}

unsafe fn walk_clients_inner(visitor: &mut impl HeapVisitor) {
	let mut stats = TableStats::default();
	if !globals::client_available() {
		visitor.table_done(HolderKind::Client, &stats);
		return;
	}
	let table = *globals::client_table_ptr();
	if table.is_null() {
		visitor.table_done(HolderKind::Client, &stats);
		return;
	}
	let count = globals::client_table_count_value() as usize;
	stats.table_count = count;
	let fixed_slots = [
		(globals::client_mob_offset(), CLIENT_SLOT_MOB),
		(globals::client_slot_a_offset(), CLIENT_SLOT_EYE),
		(globals::client_slot_b_offset(), CLIENT_SLOT_VIRTUAL_EYE),
		(globals::client_world_slot_offset(), CLIENT_SLOT_STATOBJ),
	];
	let varblock_offset = globals::client_varblock_offset();
	for id in 0..count {
		let client = *table.add(id);
		if client.is_null() {
			continue;
		}
		stats.live_objects += 1;
		for &(offset, slot) in &fixed_slots {
			let value = Value {
				tag: *(client.add(offset) as *const u32),
				data: *(client.add(offset + 4) as *const u32),
			};
			visitor.visit_value(
				Site::ClientFixedSlot {
					client_id: id as u32,
					slot,
				},
				value,
			);
		}
		if globals::client_screen_available() {
			walk_client_container(client.add(globals::client_screen_offset()), |value| {
				visitor.visit_value(
					Site::ClientFixedSlot {
						client_id: id as u32,
						slot: CLIENT_SLOT_SCREEN,
					},
					value,
				)
			});
		}
		if globals::client_images_available() {
			walk_client_container(client.add(globals::client_images_offset()), |value| {
				visitor.visit_value(
					Site::ClientFixedSlot {
						client_id: id as u32,
						slot: CLIENT_SLOT_IMAGES,
					},
					value,
				)
			});
		}
		let holder = Holder {
			kind: HolderKind::Client,
			id: id as u32,
			type_id: u32::MAX,
		};
		visitor.visit_instance(&holder, client);
		let vb = client.add(varblock_offset) as *const VarBlock;
		let scanned = walk_varblock(vb, &holder, visitor);
		if scanned != 0 {
			stats.varblocks += 1;
			stats.var_entries += scanned;
		}
	}
	visitor.table_done(HolderKind::Client, &stats);
}

/// Hands `each` every item of a `client.screen` or `client.images` container
/// (byond-re's atom instance layouts, "The screen and images containers").
/// Items live in a paged pool of 44-byte nodes; a freed node is marked
/// `0xFFFF` at `+24`, and slots past the count were never handed out.
///
/// # Safety
///
/// `container` must point at a live container inside a client struct.
unsafe fn walk_client_container(container: *const u8, mut each: impl FnMut(Value)) {
	let count = *(container.add(16) as *const u32);
	let pages = *(container.add(20) as *const u32) as usize;
	let page_table = *(container.add(24) as *const *const u8);
	let per_page = *(container.add(40) as *const u32) as usize + 1;
	let mut handed = 0;
	for page in 0..pages {
		let first = *(page_table.add(8 * page) as *const *const u8);
		if first.is_null() {
			continue;
		}
		for slot in 0..per_page {
			if handed == count {
				return;
			}
			let node = first.add(44 * slot);
			if *(node.add(24) as *const u16) == 0xFFFF {
				continue;
			}
			each(Value {
				tag: *(node.add(28) as *const u32),
				data: *(node.add(32) as *const u32),
			});
			handed += 1;
		}
	}
}

/// One entry in the atom-table scan table below - the four tables
/// (obj/mob/area/image) share `walk_atom_range`'s shape and only differ in
/// which globals and offsets feed it.
struct AtomScanSpec {
	name: &'static str,
	table_ptr: fn() -> *const *const *const u8,
	count_ptr: fn() -> *const u32,
	/// Whether this table resolved on the running build - see globals. When
	/// false the walk is skipped entirely (its base is 0 and would crash on
	/// deref).
	avail: fn() -> bool,
	kind: HolderKind,
	varblock_offset: usize,
	type_offset: Option<usize>,
	/// `(vis_contents, vis_locs)` offsets, or `None` for a family that has
	/// neither. Areas are the `None` case - reading obj's `+80`/`+84` off a
	/// 60-byte area would run past the allocation.
	vis_offsets: Option<(usize, usize)>,
}

static ATOM_SCANS: [AtomScanSpec; 4] = [
	AtomScanSpec {
		name: "atom_a",
		table_ptr: globals::atom_a_table_ptr,
		count_ptr: globals::atom_a_table_count,
		avail: globals::atom_a_available,
		kind: HolderKind::AtomA,
		varblock_offset: globals::ATOM_VARBLOCK_OFFSET,
		type_offset: Some(globals::ATOM_TYPE_FIELD_OFFSET),
		vis_offsets: Some((
			globals::ATOM_VIS_CONTENTS_OFFSET,
			globals::ATOM_VIS_LOCS_OFFSET,
		)),
	},
	AtomScanSpec {
		name: "atom_b",
		table_ptr: globals::atom_b_table_ptr,
		count_ptr: globals::atom_b_table_count,
		avail: globals::atom_b_available,
		kind: HolderKind::AtomB,
		varblock_offset: globals::ATOM_VARBLOCK_OFFSET,
		type_offset: Some(globals::ATOM_TYPE_FIELD_OFFSET),
		vis_offsets: Some((
			globals::ATOM_VIS_CONTENTS_OFFSET,
			globals::ATOM_VIS_LOCS_OFFSET,
		)),
	},
	AtomScanSpec {
		name: "area",
		table_ptr: globals::area_table_ptr,
		count_ptr: globals::area_table_count,
		avail: globals::area_available,
		kind: HolderKind::Area,
		varblock_offset: globals::AREA_VARBLOCK_OFFSET,
		type_offset: Some(globals::AREA_TYPE_FIELD_OFFSET),
		// An area has neither field; see the struct's doc.
		vis_offsets: None,
	},
	AtomScanSpec {
		name: "image",
		table_ptr: globals::image_table_ptr,
		count_ptr: globals::image_table_count,
		avail: globals::image_available,
		kind: HolderKind::Image,
		varblock_offset: globals::IMAGE_VARBLOCK_OFFSET,
		type_offset: None,
		vis_offsets: Some((
			globals::IMAGE_VIS_CONTENTS_OFFSET,
			globals::IMAGE_VIS_LOCS_OFFSET,
		)),
	},
];

mod frames;
mod strings;
mod turf_vis;
mod turfs;
pub use frames::{walk_client_waits, walk_suspended_procs};
pub use strings::{StringTableStats, string_table_stats};
pub use turf_vis::{turf_vis_bucket_count, walk_turf_vis, walk_turf_vis_range};
pub use turfs::{TurfBudget, turf_bucket_count, walk_turf_range, walk_turfs};

#[cfg(test)]
mod walk_over_fake_heap;

#[cfg(test)]
mod tests {
	use super::*;

	/// A well-formed `ListRef` for tests that only care about traversal, not
	/// about the sanity flags.
	fn test_list(id: u32, length: u32) -> ListRef {
		ListRef {
			id,
			length,
			allocated: length,
			ref_count: 1,
			capacity_sane: true,
		}
	}

	/// Records every value it is handed, so a test can assert on traversal
	/// order without a live BYOND process.
	#[derive(Default)]
	struct Recorder {
		seen: Vec<(u32, u32)>,
	}

	impl HeapVisitor for Recorder {
		fn visit_value(&mut self, _site: Site<'_>, value: Value) {
			self.seen.push((value.tag, value.data));
		}
	}

	#[test]
	fn client_container_walk_skips_freed_nodes_and_stops_at_the_count() {
		// One page of four 44-byte nodes (eleven u32s each). Node 1 was freed,
		// so the two live items are nodes 0 and 2, and node 3 sits past the
		// count.
		let mut nodes = [0u32; 4 * 11];
		for (node, data) in [(0, 100), (1, 999), (2, 200), (3, 300)] {
			nodes[node * 11 + 7] = 2;
			nodes[node * 11 + 8] = data;
		}
		nodes[11 + 6] = 0xFFFF;
		let page_table = [nodes.as_ptr() as usize, 0];
		let mut container = [0u32; 12];
		container[4] = 2;
		container[5] = 1;
		container[6] = page_table.as_ptr() as u32;
		container[10] = 3;

		let mut seen = Vec::new();
		unsafe {
			walk_client_container(container.as_ptr() as *const u8, |value| {
				seen.push((value.tag, value.data))
			})
		};
		assert_eq!(seen, [(2, 100), (2, 200)]);
	}

	#[test]
	fn assoc_tree_left_cycle_terminates_instead_of_hanging() {
		// Two nodes pointing at each other through `left` - a corrupt tree that
		// would spin the old unbounded `while cur = node.left` loop forever.
		// `right` stays null so recursion depth never grows; only the
		// node-visit budget can stop this.
		let a = Box::into_raw(Box::new(AssocNode {
			key: Value { tag: 0, data: 0 },
			value: Value { tag: 0, data: 0 },
			left: std::ptr::null_mut(),
			right: std::ptr::null_mut(),
		}));
		let b = Box::into_raw(Box::new(AssocNode {
			key: Value { tag: 0, data: 0 },
			value: Value { tag: 0, data: 0 },
			left: std::ptr::null_mut(),
			right: std::ptr::null_mut(),
		}));
		unsafe {
			(*a).left = b;
			(*b).left = a;
		}

		let list = test_list(0, 0);
		let mut visitor = Recorder::default();
		let mut visited = 0u32;
		unsafe {
			walk_assoc_tree(a, AssocOwner::List(&list), 0, &mut visited, &mut visitor);
		}
		// The only way this test finishes at all is the budget kicking in - an
		// unbounded left spine on a two-node cycle never returns on its own.
		assert!(visited >= MAX_ASSOC_NODES_PER_TREE);

		unsafe {
			drop(Box::from_raw(a));
			drop(Box::from_raw(b));
		}
	}

	#[test]
	fn assoc_tree_visits_right_subtree_before_its_parent() {
		// assoc_tree_free recurses right, then handles the node, then
		// iterates left. The census's owner edges and the refscanner's findings
		// are both order-sensitive, so pin the order down here rather than
		// discovering a change against a live world.
		let right = Box::into_raw(Box::new(AssocNode {
			key: Value { tag: 6, data: 1 },
			value: Value { tag: 15, data: 30 },
			left: std::ptr::null_mut(),
			right: std::ptr::null_mut(),
		}));
		let left = Box::into_raw(Box::new(AssocNode {
			key: Value { tag: 6, data: 2 },
			value: Value { tag: 15, data: 10 },
			left: std::ptr::null_mut(),
			right: std::ptr::null_mut(),
		}));
		let root = Box::into_raw(Box::new(AssocNode {
			key: Value { tag: 6, data: 3 },
			value: Value { tag: 15, data: 20 },
			left,
			right,
		}));

		let list = test_list(7, 3);
		let mut visitor = Recorder::default();
		let mut visited = 0u32;
		unsafe {
			walk_assoc_tree(root, AssocOwner::List(&list), 0, &mut visited, &mut visitor);
		}

		assert_eq!(visitor.seen, vec![(15, 30), (15, 20), (15, 10)]);
		// One budget for the whole tree, shared across the right-recursion -
		// all three nodes count against it, which is what makes it a real
		// cap.
		assert_eq!(visited, 3);

		unsafe {
			drop(Box::from_raw(root));
			drop(Box::from_raw(left));
			drop(Box::from_raw(right));
		}
	}
}
