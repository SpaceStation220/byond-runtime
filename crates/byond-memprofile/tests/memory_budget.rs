//! What this crate costs to run, measured rather than reasoned about.
//!
//! Every memory decision in `byond_memprofile` is one a future edit can undo
//! without a single other test going red: a `Paged` swapped back to a `Vec`, a
//! bitset widened to a `Vec<u32>`, a bounded top-K replaced by "collect and
//! sort". All of those compile, pass, and print the same report. This is the
//! test that notices.
//!
//! # Why its own binary
//!
//! It installs a `#[global_allocator]`, and peak memory is a process-wide
//! number. In the unit-test binary every other test would be allocating on
//! other threads at the same time, so the peak would be whatever the scheduler
//! felt like that run. One test in one process, and the counters mean
//! something.
//!
//! # Why a synthetic world rather than `byond_heap::test_heap`
//!
//! Two reasons. `test_heap` is `#[cfg(test)]` inside `byond_heap`, so nothing
//! here can reach it. And its list table is seven slots: a `Vec` and a `Paged`
//! cost the same at seven lists, so a fixture that size would pass whatever
//! anyone did to the code. That fixture is built to cover every *branch* the
//! walk takes, which is a different job and a good one.
//!
//! So this drives `CensusVisitor` through the same public `HeapVisitor` methods
//! `byond_heap::walk` calls, over a world big enough that the structures
//! separate - see [`LIST_SLOTS`].
//!
//! # What it can and cannot catch
//!
//! Catches: any world-sized array that stops being paged or stops being a bit
//! per list, and any stage that starts holding a row per list.
//!
//! Each stage carries its own budget rather than only the total, and the budget
//! is on a **peak** rather than on live bytes, because both of those are
//! load-bearing. Most of what is being guarded is transient - the scratch
//! inside `resolve_owner_paths` and `retained::attribute` is gone before either
//! returns, so live bytes never see it - and a 780 KB regression is 8% of the
//! total peak and 25x a 33 KB stage.
//!
//! Does **not** catch allocation *churn* directly. Freeing something at once
//! costs no peak, and fragmentation - the thing that actually makes the next
//! big request fail in a 32-bit process - is not a number a counter inside that
//! process can see. [`DUMP_ALLOCS_PER_ROW`] is the proxy: allocations per
//! rendered row, which is the shape per-row `String` minting takes.

use byond_heap::{
	raw_types::{RawList, Value},
	walk::{HeapVisitor, Holder, HolderKind, ListRef, ListWalkStatus, Site, TableStats},
};
use byond_memprofile::{
	bytes::Sizing,
	census::{Census, CensusVisitor, ListEntry, TAG_LIST},
	owners, paged, report,
	resolve::Resolver,
	retained,
};
use std::{
	alloc::{GlobalAlloc, Layout, System},
	fmt::Write as _,
	io,
	sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

// ---------- the counting allocator -----------------------------------------

/// Live bytes right now: every `alloc` we saw minus every `dealloc`.
static LIVE: AtomicUsize = AtomicUsize::new(0);
/// High-water mark of [`LIVE`] since the last [`reset`].
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// High-water mark of [`LIVE`] since the last [`Stats::stage`].
///
/// Separate from [`PEAK`] because most of what this test guards is *transient*.
/// `resolve_owner_paths`'s two bitsets and the forward index they replaced are
/// both gone by the time it returns, so a stage's live-bytes delta says nothing
/// about either - the difference only ever exists while the function runs.
static STAGE_PEAK: AtomicUsize = AtomicUsize::new(0);
/// Biggest single request since the last [`reset`] - the number that decides
/// whether a fragmented 32-bit heap can answer at all.
static LARGEST: AtomicUsize = AtomicUsize::new(0);
/// How many requests, of any size. The churn proxy.
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

/// `System`, with a tally.
///
/// `realloc` delegates to `System::realloc` rather than falling back to
/// alloc-copy-dealloc, and that choice shapes every number below: a real
/// in-place extension shows as a size delta and **no transient double-hold**,
/// so `PEAK` slightly understates a growing `Vec`. That is deliberate - it
/// measures what the allocator actually did - and it is exactly why the
/// assertions lean on `LARGEST`, which counts the full `new_size` a realloc
/// asked for whether or not it got it in place.
struct Counting;

fn record(size: usize) {
	ALLOCS.fetch_add(1, Relaxed);
	LARGEST.fetch_max(size, Relaxed);
	grew(size);
}

fn grew(size: usize) {
	let live = LIVE.fetch_add(size, Relaxed) + size;
	PEAK.fetch_max(live, Relaxed);
	STAGE_PEAK.fetch_max(live, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
	unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
		let ptr = unsafe { System.alloc(layout) };
		if !ptr.is_null() {
			record(layout.size());
		}
		ptr
	}

	unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
		let ptr = unsafe { System.alloc_zeroed(layout) };
		if !ptr.is_null() {
			record(layout.size());
		}
		ptr
	}

	unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
		LIVE.fetch_sub(layout.size(), Relaxed);
		unsafe { System.dealloc(ptr, layout) };
	}

	unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
		let out = unsafe { System.realloc(ptr, layout, new_size) };
		if out.is_null() {
			return out;
		}
		ALLOCS.fetch_add(1, Relaxed);
		LARGEST.fetch_max(new_size, Relaxed);
		if new_size >= layout.size() {
			grew(new_size - layout.size());
		} else {
			LIVE.fetch_sub(layout.size() - new_size, Relaxed);
		}
		out
	}
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Start the measurement here. `LIVE` keeps counting - it is the process's real
/// live total and resetting it would make every later reading a fiction - but
/// both peaks restart from it and the two per-window counters go to zero.
fn reset() {
	let live = LIVE.load(Relaxed);
	PEAK.store(live, Relaxed);
	STAGE_PEAK.store(live, Relaxed);
	LARGEST.store(0, Relaxed);
	ALLOCS.store(0, Relaxed);
}

#[derive(Debug, Clone, Copy)]
struct Stats {
	live: usize,
	peak: usize,
	largest: usize,
	allocs: usize,
}

impl Stats {
	/// Every counter, as of now. The first reading of the run is this and
	/// nothing else, because there is no previous stage to close.
	fn now() -> Self {
		Self {
			live: LIVE.load(Relaxed),
			peak: PEAK.load(Relaxed),
			largest: LARGEST.load(Relaxed),
			allocs: ALLOCS.load(Relaxed),
		}
	}

	/// Close one stage and open the next. Returns the new reading and what the
	/// stage that just finished cost, relative to `before`.
	fn stage(before: Stats) -> (Stats, Stage) {
		let now = Self::now();
		let stage = Stage {
			// Above where the stage *started*, so it counts what the stage held
			// at its worst moment - the transient scratch included.
			peak: STAGE_PEAK.load(Relaxed).saturating_sub(before.live),
			live: now.live.saturating_sub(before.live),
			allocs: now.allocs - before.allocs,
		};
		STAGE_PEAK.store(now.live, Relaxed);
		(now, stage)
	}
}

/// What one stage of the pipeline cost.
#[derive(Debug, Clone, Copy)]
struct Stage {
	/// Its high-water mark, held plus transient. The number the budgets are on.
	peak: usize,
	/// What it is still holding when the next stage starts.
	live: usize,
	allocs: usize,
}

// ---------- the synthetic world --------------------------------------------

/// Lists in the fixture's table, all of them live.
///
/// Sized against two competing constraints. Big enough that the structures
/// separate: a `Vec<u32>` of ref counts is 800 KB here against a 25 KB bitset,
/// and the top-K heap is a kilobyte against 1.6 MB of collected rows. Small
/// enough that `owners::by_list` - one contiguous `Vec<u32>` over the whole
/// table, and the one world-sized array that is still not paged - stays under a
/// page at 4 bytes each, so [`largest_single_allocation`] is testing the paging
/// and not that one known exception.
///
/// A real station runs to millions. The numbers here are a *shape*, not a
/// forecast; the README says which of its figures are measured at this size and
/// which are arithmetic at four million.
const LIST_SLOTS: usize = 200_000;

/// How many instances hold list 0 by name.
///
/// The shape `CensusVisitor::is_duplicate_root` exists for: one global list
/// referenced by thousands of datums mints thousands of 20-byte edges, of which
/// `resolve_owner_paths` reads exactly one.
const POPULAR_HOLDERS: u32 = 30_000;

/// Lists left reachable by nothing, so the orphan count is a real number.
const ORPHAN_STRIDE: u32 = 1_000;

fn list_value(id: u32) -> Value {
	Value {
		tag: TAG_LIST,
		data: id,
	}
}

/// A `ListRef` for id `id`. Only `id` matters where this is used as a parent.
fn list_ref(id: u32, length: u32) -> ListRef {
	ListRef {
		id,
		length,
		allocated: length.next_power_of_two(),
		// Every fiftieth list has a second holder, so `retained` takes its
		// `<shared>` branch rather than charging everything to one var.
		ref_count: if id.is_multiple_of(50) { 2 } else { 1 },
		capacity_sane: true,
	}
}

/// Feed a whole world through the visitor, exactly as `byond_heap::walk` would.
fn build_census() -> Census {
	let mut visitor = CensusVisitor::new();
	visitor
		.allocate_lists(LIST_SLOTS)
		.expect("the fixture inventory fits");
	visitor
		.reserve_dedup(LIST_SLOTS)
		.expect("the fixture dedup bitset fits");

	// `visit_list` never reads it - the inventory is filled from the `ListRef`.
	let raw = RawList {
		vector_part: std::ptr::null_mut(),
		assoc_part: std::ptr::null_mut(),
		allocated: 0,
		length: 0,
		ref_count: 0,
		_catch_frame: 0,
	};

	for id in 0..LIST_SLOTS as u32 {
		let empty = id % 7 == 0;
		let list = list_ref(id, if empty { 0 } else { 1 + id % 64 });
		visitor.visit_list(
			&list,
			&raw,
			if empty {
				ListWalkStatus::Empty
			} else {
				ListWalkStatus::Walked
			},
		);

		if id % 4 == 0 {
			// A named root: some datum's var holds this list directly.
			let holder = Holder {
				kind: HolderKind::Datum,
				id,
				type_id: 1 + id % 200,
			};
			visitor.visit_value(
				Site::Var {
					holder: &holder,
					var_name_id: 1_000 + id % 8,
				},
				list_value(id),
			);
		} else if id % ORPHAN_STRIDE != ORPHAN_STRIDE - 1 {
			// Nested inside another list. **Deliberately shallow** - three
			// levels, no more. `resolve_owner_paths` runs one sweep of the
			// whole edge list per level of nesting, so a chain `parent = id
			// - 1` would be 200,000 sweeps over 200,000 edges and this test
			// would never finish.
			let parent = list_ref(if id % 4 == 3 { id - 1 } else { id - id % 4 }, 4);
			visitor.visit_value(
				Site::ListVector {
					list: &parent,
					index: id % 4,
				},
				list_value(id),
			);
		}
	}

	for holder_id in 0..POPULAR_HOLDERS {
		let holder = Holder {
			kind: HolderKind::Datum,
			id: holder_id,
			type_id: 7,
		};
		visitor.visit_value(
			Site::Var {
				holder: &holder,
				var_name_id: 1_234,
			},
			list_value(0),
		);
	}

	// What `list_slots` reads to size every per-list array. Forgetting this is
	// the fixture's one silent failure: `resolve_owner_paths` would get a table
	// size of zero, return an empty result, and the whole test would pass
	// having measured nothing.
	visitor.table_done(HolderKind::List, &TableStats {
		table_count: LIST_SLOTS,
		live_objects: LIST_SLOTS,
		..TableStats::default()
	});
	visitor.finish()
}

/// Name tables that answer from a format string rather than a table.
///
/// Written in place, like `resolve::Live`. `resolve::Pair` would be shorter and
/// would mint a `String` per lookup, which would put the fixture's own churn
/// into the number this test exists to read.
struct FakeNames;

impl Resolver for FakeNames {
	fn string_into(&self, id: u32, out: &mut String) -> bool {
		let _ = write!(out, "var_{id}");
		true
	}

	fn typepath_into(&self, id: u32, out: &mut String) -> bool {
		let _ = write!(out, "/datum/thing_{id}");
		true
	}
}

/// A sink that keeps only the line count, so the dump path can be rendered in
/// full without the output itself becoming the peak.
#[derive(Default)]
struct LineCount(usize);

impl io::Write for LineCount {
	fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
		self.0 += buf.iter().filter(|b| **b == b'\n').count();
		Ok(buf.len())
	}

	fn flush(&mut self) -> io::Result<()> {
		Ok(())
	}
}

// ---------- the budget ------------------------------------------------------

/// One `Paged` page, the largest block anything here is supposed to ask for.
const PAGE_BYTES: usize = paged::Paged::<ListEntry>::page_len() * size_of::<ListEntry>();

// `owners::by_list` is a contiguous `Vec<u32>` over the whole table - the one
// world-sized array here that is still not paged, 16 MB on a four-million-list
// world. The fixture is sized to keep it under a page so the largest-allocation
// assertion below is a statement about everything *else*.
//
// Const rather than a second `#[test]`: tests in one binary share a process, so
// a second test function would be allocating on another thread while the one
// below is reading a peak. `census.rs` carries the matching assertions on the
// page sizes themselves, where they fail the build rather than the test run.
const _: () = assert!(LIST_SLOTS * size_of::<u32>() < PAGE_BYTES);

/// Every budget below is `measured * headroom`, and the measured figure is in
/// its doc. They are not noisy numbers: one thread, one fixture, and a
/// deterministic allocator, so the same commit prints the same table every run.
/// Headroom is there for a legitimate change, not for variance - if one of
/// these fires, something really did get bigger.
const fn kib(n: usize) -> usize {
	n * 1024
}

/// Building the census. Measured 8,601 KB: the list inventory (four 1 MB pages
/// for 200,000 slots) plus the edge list (seven 640 KB pages for ~200,000
/// edges). Both are `Paged`, so neither is one block - which is what
/// [`PAGE_BYTES`] checks, not this.
const WALK_PEAK: usize = kib(10_000);

/// Requests the census makes, measured 25 - the pages, plus a handful of hash
/// maps doubling. **Flat in the number of lists**, and that is the property:
/// the `FxHashMap<u32, u32>` of assoc-node counts this used to keep was one
/// entry per list, and a per-list `String` or `Vec` anywhere in the walk would
/// show up here as thousands.
const WALK_ALLOCS: usize = 64;

/// Naming every list. Measured 830 KB: `owners::by_list` at 781 KB, plus the
/// two frontier bitsets at 24 KB each.
///
/// The forward adjacency index and queue this replaced would be roughly 3 MB at
/// this fixture size, and they were transient - gone before the function
/// returned - so nothing but a stage peak can see them.
const OWNERS_PEAK: usize = kib(1_200);

/// Charging list bytes to holders. Measured 33 KB: the `uniquely_held` bitset
/// at 24 KB plus the `by_var` map. A `Vec<u32>` of ref counts - what the bitset
/// replaced, and the obvious "I need the actual count" edit - is 781 KB here.
const RETAINED_PEAK: usize = kib(96);

/// A 500-row report. Measured 68 KB, nearly all of it the rendered text.
///
/// `top_lists` keeps 500 rows in a bounded heap. Collecting the inventory and
/// sorting it - which is what it did, and the obvious way to write it - is 1.6
/// MB at this fixture size and grows with the world rather than with the
/// report.
const RANKED_PEAK: usize = kib(256);

/// Dumping every list. Measured 4 KB, and that is the whole point: the dump
/// path holds no rows at all, so its working set does not grow with the world.
const DUMP_PEAK: usize = kib(64);

/// Allocations per rendered row on the dump path. Measured 1.00 -
/// `report::human` formats a byte count into a fresh `String` once per row, and
/// nothing else allocates: the owner path and its hops are rendered into two
/// buffers that are reused for the whole dump.
///
/// The `Vec<String>`-of-hops-and-join form those buffers replaced cost about
/// ten. A ceiling of two catches that coming back while leaving room for
/// `human`.
const DUMP_ALLOCS_PER_ROW: usize = 2;

/// The whole pipeline, everything alive at once. Measured 9,432 KB.
///
/// A backstop rather than the real guard: it is dominated by the two paged
/// arrays, so a 781 KB regression in a 33 KB stage is 8% here and invisible.
/// That is why each stage carries its own budget.
const TOTAL_PEAK: usize = kib(12_288);

fn kb(bytes: usize) -> String {
	format!("{:.1} KB", bytes as f64 / 1024.0)
}

/// Assert one stage's high-water mark, naming what it means if it fired.
#[track_caller]
fn within(stage: Stage, budget: usize, what: &str) {
	assert!(
		stage.peak <= budget,
		"{what} peaked at {}, over its {} budget - see the const's doc for what that stage is \
		 supposed to hold",
		kb(stage.peak),
		kb(budget)
	);
}

#[test]
fn the_census_pipeline_stays_inside_its_memory_budget() {
	reset();
	let base = Stats::now();

	let census = build_census();
	let (at, walked) = Stats::stage(base);

	let paths = owners::resolve_owner_paths(&census.owner_edges, LIST_SLOTS)
		.expect("the fixture edge list fits");
	let (at, named) = Stats::stage(at);

	let retained = retained::attribute(&census.lists, &paths, Sizing::True)
		.expect("the fixture attribution fits");
	let (at, charged) = Stats::stage(at);

	// The capped report: what `memprofile_lists()` with no arguments renders.
	let text = report::format_lists(&census, &paths, &retained, &FakeNames, Sizing::True, 500);
	let (at, ranked) = Stats::stage(at);

	// The dump: one line per list, streamed rather than held.
	let mut sink = LineCount::default();
	report::write_lists(
		&mut sink,
		&census,
		&paths,
		&retained,
		&FakeNames,
		Sizing::True,
		usize::MAX,
	)
	.expect("a counting sink cannot fail");
	let (end, dumped) = Stats::stage(at);

	// Everything above is measured; from here on printing and formatting are
	// free to allocate.
	let rows = [
		("census built       ", walked),
		("owner paths        ", named),
		("retained attributed", charged),
		("report, 500 rows   ", ranked),
		("dump, every row    ", dumped),
	];
	let mut table = String::new();
	for (name, stage) in rows {
		let _ = writeln!(
			table,
			"\t{name}   {:>10}   {:>10}   {:>11}",
			kb(stage.peak),
			kb(stage.live),
			stage.allocs
		);
	}
	println!(
		"\nmemory budget over a synthetic {LIST_SLOTS}-list world\n\tstage                  stage \
		 peak   still held   allocations\n{table}\n\tpeak {} above a {} baseline, largest single \
		 allocation {}\n\t{} dump lines, {:.2} allocations per line, {} bytes of report text\n",
		kb(end.peak - base.live),
		kb(base.live),
		kb(end.largest),
		sink.0,
		dumped.allocs as f64 / sink.0 as f64,
		text.len(),
	);

	// ---- the fixture actually did the work ---------------------------------
	//
	// First, because every number above is meaningless if it did not. A census
	// that resolved no owner paths allocates almost nothing and would sail
	// through a budget assertion.
	assert_eq!(census.lists.live(), LIST_SLOTS, "every slot was walked");
	assert!(
		!census.owner_edges_truncated,
		"the fixture is inside budget"
	);
	assert_eq!(
		census.owner_edges_deduped,
		u64::from(POPULAR_HOLDERS),
		"every extra holder of list 0 was a duplicate root"
	);
	assert_eq!(
		census.owner_edges.len() as u64 + census.owner_edges_deduped,
		census.owner_edges_seen,
		"every edge seen was stored or deduped"
	);
	assert!(
		paths.labeled_count() > LIST_SLOTS * 9 / 10,
		"nearly every list should be named: {} of {LIST_SLOTS}",
		paths.labeled_count()
	);
	assert!(
		!retained.by_var.is_empty() && retained.shared_bytes > 0,
		"attribution ran and found both charged and shared bytes"
	);
	assert!(
		sink.0 > LIST_SLOTS,
		"the dump rendered a line per list: {} lines",
		sink.0
	);
	assert!(text.len() > 10_000, "the capped report rendered rows");

	// ---- the budget ---------------------------------------------------------
	//
	// The one threshold that needs no calibration: it is a constant this code
	// sets, not a number a world decides. A `Paged` swapped back to a `Vec`
	// puts the whole edge list or the whole inventory into one request and
	// this is what says so.
	assert!(
		end.largest <= PAGE_BYTES,
		"largest single allocation was {}, over the {} page ceiling - something world-sized \
		 stopped being paged",
		kb(end.largest),
		kb(PAGE_BYTES)
	);

	within(walked, WALK_PEAK, "building the census");
	within(named, OWNERS_PEAK, "resolving owner paths");
	within(charged, RETAINED_PEAK, "attributing retained bytes");
	within(ranked, RANKED_PEAK, "rendering a 500-row report");
	within(dumped, DUMP_PEAK, "dumping every list");
	assert!(
		walked.allocs <= WALK_ALLOCS,
		"the walk made {} allocations for {LIST_SLOTS} lists - it is supposed to be flat in the \
		 list count",
		walked.allocs
	);
	assert!(
		dumped.allocs <= sink.0 * DUMP_ALLOCS_PER_ROW,
		"the dump made {} allocations for {} rows, over {DUMP_ALLOCS_PER_ROW} per row",
		dumped.allocs,
		sink.0
	);
	assert!(
		end.peak - base.live <= TOTAL_PEAK,
		"the whole pipeline peaked at {}, over its {} budget",
		kb(end.peak - base.live),
		kb(TOTAL_PEAK)
	);
}
