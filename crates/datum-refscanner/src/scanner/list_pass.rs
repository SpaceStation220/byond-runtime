//! The container pass - the list table, then the alist table - split into id
//! ranges for [`super::split`]'s threads.
//!
//! Each range gets its own `VictimVisitor`, and the results are joined in
//! queue order, which reproduces the serial walk's report exactly: during this
//! pass the visitor only writes `list_findings`, `list_edges` and `leaking`,
//! and every row for one container comes from the range holding it.

use super::{
	VictimVisitor,
	split::{add_stats, ranges},
};
use byond_heap::walk::{self, HeapVisitor, HolderKind, TableStats};
use std::{
	ops::Range,
	sync::atomic::{AtomicUsize, Ordering},
};

#[derive(Debug)]
pub(super) enum ContainerJob {
	Lists(Range<usize>),
	Alists(Range<usize>),
}

/// One walked job: its index in the queue, its stats, and the visitor that saw
/// it.
pub(super) type ContainerPart = (usize, TableStats, VictimVisitor);

/// Both container tables cut into ranges, lists first, for any number of
/// threads to take from.
pub(super) struct ContainerJobs {
	pub(super) jobs: Vec<ContainerJob>,
	next: AtomicUsize,
}

impl ContainerJobs {
	/// # Safety
	///
	/// Same as [`super::run`]: symbols resolved, and BYOND stopped.
	pub(super) unsafe fn new(threads: usize) -> Self {
		// A table with no jobs still gets reported by the merge, with zeroed
		// stats, the way the serial walks do for an unavailable one.
		let lists = walk::list_table_len().unwrap_or(0);
		let alists = walk::alist_table_len().unwrap_or(0);
		let jobs = ranges(lists, threads, usize::MAX)
			.map(ContainerJob::Lists)
			.chain(ranges(alists, threads, usize::MAX).map(ContainerJob::Alists))
			.collect();
		Self {
			jobs,
			next: AtomicUsize::new(0),
		}
	}

	/// Walk jobs until none are left, and return the ones this thread took.
	///
	/// # Safety
	///
	/// Same as [`super::run`], and BYOND stays stopped until every thread
	/// calling this has been joined.
	pub(super) unsafe fn drain(&self, tag: u32, data: u32) -> Vec<ContainerPart> {
		let mut done = Vec::new();
		loop {
			let index = self.next.fetch_add(1, Ordering::Relaxed);
			let Some(job) = self.jobs.get(index) else {
				return done;
			};
			let mut part = VictimVisitor::new(tag, data);
			// SAFETY: each range lies inside the table length the walk
			// reported when the queue was built.
			let stats = unsafe {
				match job {
					ContainerJob::Lists(ids) => walk::walk_list_range(ids.clone(), &mut part),
					ContainerJob::Alists(ids) => walk::walk_alist_range(ids.clone(), &mut part),
				}
			};
			done.push((index, stats, part));
		}
	}
}

/// Join the walked jobs into `visitor` in queue order, whatever order they
/// finished in, then report each table once: the list table after its last
/// range, so its key rows fold before any alist row arrives, then the alist
/// table.
pub(super) fn merge_container_parts(
	visitor: &mut VictimVisitor,
	jobs: &[ContainerJob],
	mut parts: Vec<ContainerPart>,
) {
	parts.sort_unstable_by_key(|(index, ..)| *index);
	// The edge buffer is about 12 MB on MetaStation; growing it by doubling
	// would copy most of that again.
	visitor
		.list_edges
		.reserve(parts.iter().map(|(_, _, p)| p.list_edges.len()).sum());
	visitor.report.list_findings.reserve(
		parts
			.iter()
			.map(|(_, _, p)| p.report.list_findings.len())
			.sum(),
	);
	let mut list_stats = TableStats::default();
	let mut alist_stats = TableStats::default();
	let mut lists_done = false;
	for (index, part_stats, part) in parts {
		match jobs[index] {
			ContainerJob::Lists(_) => add_stats(&mut list_stats, &part_stats),
			ContainerJob::Alists(_) => {
				if !lists_done {
					visitor.table_done(HolderKind::List, &list_stats);
					lists_done = true;
				}
				add_stats(&mut alist_stats, &part_stats);
			}
		}
		visitor
			.report
			.list_findings
			.extend(part.report.list_findings);
		visitor.list_edges.extend(part.list_edges);
		visitor.leaking.extend(part.leaking);
	}
	if !lists_done {
		visitor.table_done(HolderKind::List, &list_stats);
	}
	visitor.table_done(HolderKind::Alist, &alist_stats);
}
