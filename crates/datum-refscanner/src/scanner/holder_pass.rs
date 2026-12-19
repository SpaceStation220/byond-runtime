//! Every pass after the owner search, as one queue of jobs for
//! [`super::split`]'s threads.
//!
//! The jobs are in the serial scan's pass order, with the datum, atom and both
//! turf tables cut into ranges. Each job's rows come back as their own
//! `ScanReport`, and [`merge_holder_parts`] appends them in job order, which is
//! the order the serial scan would have found them in.

use super::{
	Container, FxIndexSet, MAX_NEAR_MISSES, ScanReport, VictimVisitor,
	split::{add_stats, ranges},
};
use byond_heap::walk::{self, HeapVisitor, HolderKind, TurfBudget};
use std::{
	mem,
	ops::Range,
	sync::atomic::{AtomicUsize, Ordering},
};

/// Equal bucket ranges are far from equal work: on a map of 520,192 cells or
/// more BYOND only fills the buckets below 0x10000 (MetaStation: all 780,300
/// nodes in the first half of 131,072 buckets). On few threads an even cut
/// would leave every node to a handful of big ranges.
const MAX_TURF_RANGE: usize = 1024;

/// Every kind a holder job can report stats for: all but `List` and `Alist`,
/// whose stats the container pass owns.
const HOLDER_KINDS: [HolderKind; 8] = [
	HolderKind::Datum,
	HolderKind::AtomA,
	HolderKind::AtomB,
	HolderKind::Area,
	HolderKind::Image,
	HolderKind::Client,
	HolderKind::GlobalVar,
	HolderKind::Turf,
];

#[derive(Debug)]
pub(super) enum Job {
	Globals,
	Instances(HolderKind, Range<usize>),
	Clients,
	SuspendedProcs,
	ClientWaits,
	Turfs(Range<usize>),
	TurfVis(Range<usize>),
}

/// One finished job: its index in the queue and the rows it found.
pub(super) type HolderPart = (usize, ScanReport);

pub(super) struct HolderJobs {
	pub(super) jobs: Vec<Job>,
	/// The turf var table's node budget.
	pub(super) budget: TurfBudget,
	/// The cell-tracking table's, kept apart so one table's nodes cannot use
	/// up the other's.
	pub(super) vis_budget: TurfBudget,
	next: AtomicUsize,
}

impl HolderJobs {
	/// # Safety
	///
	/// Same as [`super::run`]: symbols resolved, and BYOND stopped.
	pub(super) unsafe fn new(threads: usize) -> Self {
		let mut jobs = vec![Job::Globals];
		for kind in [
			HolderKind::Datum,
			HolderKind::AtomA,
			HolderKind::AtomB,
			HolderKind::Area,
			HolderKind::Image,
		] {
			// A table with no jobs reports zeroed stats, as the serial walk
			// does for an unavailable one.
			let count = walk::instance_table_len(kind).unwrap_or(0);
			jobs.extend(ranges(count, threads, usize::MAX).map(|ids| Job::Instances(kind, ids)));
		}
		jobs.extend([Job::Clients, Job::SuspendedProcs, Job::ClientWaits]);
		let buckets = walk::turf_bucket_count().unwrap_or(0);
		jobs.extend(ranges(buckets, threads, MAX_TURF_RANGE).map(Job::Turfs));
		let vis_buckets = walk::turf_vis_bucket_count().unwrap_or(0);
		jobs.extend(ranges(vis_buckets, threads, MAX_TURF_RANGE).map(Job::TurfVis));
		Self {
			jobs,
			budget: TurfBudget::new(),
			vis_budget: TurfBudget::new(),
			next: AtomicUsize::new(0),
		}
	}

	/// Whether either turf table ran out of nodes, which makes the threaded
	/// result depend on timing.
	pub(super) fn cut(&self) -> bool {
		self.budget.cut() || self.vis_budget.cut()
	}

	/// Run jobs until none are left, and return the ones this thread took.
	///
	/// # Safety
	///
	/// Same as [`super::run`], and BYOND stays stopped until every thread
	/// calling this has been joined.
	pub(super) unsafe fn drain(
		&self,
		tag: u32,
		data: u32,
		targets: &FxIndexSet<Container>,
	) -> Vec<HolderPart> {
		let mut v = VictimVisitor::new(tag, data);
		v.list_targets = targets.clone();
		let mut done = Vec::new();
		loop {
			let index = self.next.fetch_add(1, Ordering::Relaxed);
			let Some(job) = self.jobs.get(index) else {
				return done;
			};
			// SAFETY: passed on from the caller; the job's range came from
			// the table length the walk reported.
			unsafe { run_job(job, self, &mut v) };
			done.push((index, mem::take(&mut v.report)));
		}
	}
}

/// # Safety
///
/// Same as [`super::run`]. A range job's range must lie within its table.
pub(super) unsafe fn run_job(job: &Job, jobs: &HolderJobs, v: &mut VictimVisitor) {
	match job {
		Job::Globals => walk::walk_globals(v),
		Job::Instances(kind, ids) => {
			let stats = walk::walk_instance_range(*kind, ids.clone(), v);
			v.table_done(*kind, &stats);
		}
		Job::Clients => walk::walk_clients(v),
		Job::SuspendedProcs => walk::walk_suspended_procs(v),
		Job::ClientWaits => walk::walk_client_waits(v),
		Job::Turfs(buckets) => {
			let stats = walk::walk_turf_range(buckets.clone(), &jobs.budget, v);
			v.table_done(HolderKind::Turf, &stats);
		}
		Job::TurfVis(buckets) => walk::walk_turf_vis_range(buckets.clone(), &jobs.vis_budget, v),
	}
}

/// Append the jobs' rows to `report` in job order, whatever order they
/// finished in, and add up their stats. Each job kept its own first
/// `MAX_NEAR_MISSES` near-misses, so the first that many of the joined list
/// are the ones the serial scan keeps.
pub(super) fn merge_holder_parts(report: &mut ScanReport, mut parts: Vec<HolderPart>) {
	parts.sort_unstable_by_key(|(index, _)| *index);
	for (_, mut part) in parts {
		report.findings.append(&mut part.findings);
		report.list_owners.append(&mut part.list_owners);
		report.near_misses.append(&mut part.near_misses);
		report
			.suspended_proc_findings
			.append(&mut part.suspended_proc_findings);
		report
			.suspended_proc_list_owners
			.append(&mut part.suspended_proc_list_owners);
		for kind in HOLDER_KINDS {
			add_stats(report.stats_mut(kind), part.stats_mut(kind));
		}
	}
	report.near_misses.truncate(MAX_NEAR_MISSES);
}

#[cfg(test)]
mod tests {
	use super::{HolderKind, MAX_NEAR_MISSES, ScanReport, merge_holder_parts};
	use crate::scanner::NearMiss;

	#[test]
	fn near_misses_keep_the_first_ones_in_job_order() {
		// Three jobs that each kept 5, out of order. The serial scan would have
		// kept job 0's five and job 1's first three.
		let part = |job: u32| ScanReport {
			near_misses: (0..5)
				.map(|i| NearMiss {
					holder_kind: HolderKind::Datum,
					holder_id: job * 10 + i,
					var_name_id: 0,
					value_tag: 0x2A,
				})
				.collect(),
			..ScanReport::default()
		};
		let mut report = ScanReport::default();
		merge_holder_parts(&mut report, vec![(2, part(2)), (0, part(0)), (1, part(1))]);
		let ids: Vec<u32> = report.near_misses.iter().map(|n| n.holder_id).collect();
		assert_eq!(ids, [0, 1, 2, 3, 4, 10, 11, 12]);
		assert_eq!(ids.len(), MAX_NEAR_MISSES);
	}
}
