//! The whole scan on one set of threads.
//!
//! The scan has two phases with the owner search between them: the list and
//! alist tables, then every other pass, which needs the search's result. The
//! same threads do both. Each helper walks container ranges, hands its parts
//! over, and waits; the calling thread joins the container parts, runs the
//! owner search, and wakes the helpers for the second phase.

use super::{
	VictimVisitor, expand_owners,
	holder_pass::{HolderJobs, merge_holder_parts},
	list_pass::{ContainerJobs, merge_container_parts},
	walk_holders_serial,
};
use byond_heap::{debug_line, walk::TableStats};
use std::{
	num::NonZero,
	ops::Range,
	panic,
	sync::{OnceLock, mpsc},
	thread,
	time::Instant,
};

/// Equal id ranges are not equal work (the first of 16 list ranges took 20 ms
/// against 10 to 12 for most others), so cut more ranges than threads and let
/// whichever thread is free take the next one.
const RANGES_PER_THREAD: usize = 8;

/// `count` cut into ranges of at most `cap`, `RANGES_PER_THREAD` per thread.
pub(super) fn ranges(
	count: usize,
	threads: usize,
	cap: usize,
) -> impl Iterator<Item = Range<usize>> {
	let len = count.div_ceil(threads * RANGES_PER_THREAD).clamp(1, cap);
	(0..count)
		.step_by(len)
		.map(move |start| start..(start + len).min(count))
}

/// The most threads the split was measured with.
const MAX_THREADS: usize = 16;

pub(super) fn scan_threads() -> usize {
	thread::available_parallelism()
		.map_or(1, NonZero::get)
		.min(MAX_THREADS)
}

pub(super) fn add_stats(sum: &mut TableStats, part: &TableStats) {
	sum.table_count += part.table_count;
	sum.live_objects += part.live_objects;
	sum.skipped_deleting += part.skipped_deleting;
	sum.varblocks += part.varblocks;
	sum.var_entries += part.var_entries;
}

/// Run the whole scan into `visitor` on up to `threads` threads, the calling
/// one included, with the same result as one thread walking it.
///
/// # Safety
///
/// Same as [`super::run`]: symbols resolved, and BYOND stopped for the whole
/// call. The helper threads are joined before this returns.
pub(super) unsafe fn scan(visitor: &mut VictimVisitor, threads: usize) {
	scan_with(visitor, threads, HolderJobs::new(threads));
}

/// [`scan`] with the holder jobs built by the caller, so a test can give them
/// a turf budget small enough to run out.
///
/// # Safety
///
/// Same as [`scan`].
pub(super) unsafe fn scan_with(visitor: &mut VictimVisitor, threads: usize, holders: HolderJobs) {
	let t = Instant::now();
	let containers = ContainerJobs::new(threads);
	let (tag, data) = (visitor.leaked_tag, visitor.leaked_data);
	let targets = OnceLock::new();
	let (parts_tx, parts_rx) = mpsc::channel();
	let helper = |go: mpsc::Receiver<()>, parts: mpsc::Sender<_>| {
		// SAFETY: the caller keeps BYOND stopped until this thread is joined.
		let _ = parts.send(unsafe { containers.drain(tag, data) });
		// Dropped before waiting, so the caller's read below ends even if a
		// helper panics before sending.
		drop(parts);
		// An error means the caller is unwinding: nothing left to do.
		if go.recv().is_err() {
			return Vec::new();
		}
		let targets = targets.get().expect("set before any go is sent");
		// SAFETY: as above.
		unsafe { holders.drain(tag, data, targets) }
	};
	let (holder_parts, started) = thread::scope(|s| {
		// `Scope::spawn` panics when the OS refuses a thread, and a panic here
		// takes DreamDaemon down. This thread drains both phases too, so a
		// helper that never started only costs speed.
		let helpers: Vec<_> = (1..threads)
			.map_while(|_| {
				let (go_tx, go_rx) = mpsc::channel();
				let parts = parts_tx.clone();
				thread::Builder::new()
					.spawn_scoped(s, move || helper(go_rx, parts))
					.ok()
					.map(|handle| (handle, go_tx))
			})
			.collect();
		drop(parts_tx);
		let started = helpers.len() + 1;

		let mut container_parts = containers.drain(tag, data);
		container_parts.extend(parts_rx.iter().flatten());
		merge_container_parts(visitor, &containers.jobs, container_parts);
		debug_line!(
			"scan lists and alists ({started} threads, {} ranges): {}ms",
			containers.jobs.len(),
			t.elapsed().as_millis()
		);

		expand_owners(visitor);
		let t = Instant::now();
		let _ = targets.set(visitor.list_targets.clone());
		for (_, go) in &helpers {
			let _ = go.send(());
		}
		let mut parts = holders.drain(tag, data, &visitor.list_targets);
		for (handle, _) in helpers {
			parts.extend(handle.join().unwrap_or_else(|p| panic::resume_unwind(p)));
		}
		debug_line!(
			"scan holders ({started} threads, {} jobs): {}ms",
			holders.jobs.len(),
			t.elapsed().as_millis()
		);
		(parts, started)
	});
	if holders.cut() {
		// Which turf nodes went unwalked depended on thread timing, so the
		// parts are not the serial scan's. Only happens within a few thousand
		// nodes of a table's 4,194,304 cap.
		debug_line!("scan holders: turf budget ran out on {started} threads; walking again on one");
		drop(holder_parts);
		walk_holders_serial(visitor);
		return;
	}
	merge_holder_parts(&mut visitor.report, holder_parts);
}
