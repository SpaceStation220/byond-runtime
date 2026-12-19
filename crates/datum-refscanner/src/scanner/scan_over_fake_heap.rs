//! End-to-end `scanner::run` tests against `byond_heap`'s synthetic heap.
//!
//! The unit tests next door cover the owner BFS with hand-built edges. These
//! drive the whole scan - container pass, BFS, then every holder pass - over
//! real tables, which is what pins the parts a code diff cannot show: that a
//! victim reachable only through an atom's `vis_locs` or a turf's
//! `vis_contents` is still reported, that a datum mid-deletion is not, and that
//! a var holding an *intermediate* list or alist two hops from the victim
//! comes back as an owner.
//!
//! The fixture leaves Client, Strings and ObjType unavailable, so the client
//! path stays uncovered here - that needs a live DreamDaemon. ProcDefs is
//! unavailable too, which is deliberate: a sleeping proc frame then reports
//! `u32::MAX` for its path, exercising the branch that has no procdef table.

use super::{
	Container, HolderKind, ListOwnerSlot, ListSlot, ProcField, ScanReport, VIS_CONTENTS_SLOT,
	VIS_LOCS_SLOT, VictimVisitor, expand_owners,
	holder_pass::{HolderJobs, Job, merge_holder_parts, run_job},
	list_pass::{ContainerJob, merge_container_parts},
	run, split, walk_holders_serial,
};
use byond_heap::{
	test_heap::{
		self, CALLEE_LINE, CALLEE_PROC_ID, GLOBAL_CLIENTS, GLOBAL_MEOW, PROC_FILENAME, PROC_ID,
		TYPE_OBJ, TYPE_REAGENTS, VAR_ALIST, VAR_HELD_REF, VAR_NAME, VAR_REAGENT_LIST, VICTIM,
		WAITING_PROC_ID,
	},
	walk::{self, TurfBudget},
};

/// Every direct hit, as (holder kind, holder id, var name id).
fn direct_hits(report: &ScanReport) -> Vec<(HolderKind, u32, u32)> {
	let mut hits: Vec<_> = report
		.findings
		.iter()
		.map(|f| (f.holder_kind, f.holder_id, f.var_name_id))
		.collect();
	hits.sort_by_key(|(kind, id, var)| (format!("{kind:?}"), *id, *var));
	hits
}

/// Owners of `held`, as (holder kind, holder id).
fn owners_of(report: &ScanReport, held: Container) -> Vec<(HolderKind, u32)> {
	let mut owners: Vec<_> = report
		.list_owners
		.iter()
		.filter(|o| o.held == held)
		.map(|o| (o.holder_kind, o.holder_id))
		.collect();
	owners.sort_by_key(|(kind, id)| (format!("{kind:?}"), *id));
	owners
}

fn scan() -> ScanReport {
	test_heap::heap();
	unsafe { run(VICTIM.tag, VICTIM.data) }
}

#[test]
fn reports_every_direct_holder_and_skips_the_datum_mid_deletion() {
	let report = scan();

	// Datum 2 holds the victim in exactly the same var as datum 0, and is the
	// only difference between them - so its absence here is the deletion guard
	// doing its job, not an accident of the fixture.
	assert_eq!(direct_hits(&report), vec![
		(HolderKind::AtomA, 0, VAR_HELD_REF),
		// The same obj's vis_locs. No list id exists for a ValueVector, so
		// this site is the only one that will ever see it.
		(HolderKind::AtomA, 0, VIS_LOCS_SLOT),
		(HolderKind::Datum, 0, VAR_HELD_REF),
		(HolderKind::GlobalVar, 1, GLOBAL_MEOW),
		// Turf cell 5, whose VarBlock is reached through the bucket chain.
		(HolderKind::Turf, 5, VAR_HELD_REF),
		// Turf cell 21, from the other per-cell table: its vis_contents.
		(HolderKind::Turf, 21, VIS_CONTENTS_SLOT),
	],);

	let datum_0 = report
		.findings
		.iter()
		.find(|f| f.holder_kind == HolderKind::Datum)
		.expect("datum finding");
	assert_eq!(datum_0.type_id, TYPE_REAGENTS);
	let obj = report
		.findings
		.iter()
		.find(|f| f.holder_kind == HolderKind::AtomA)
		.expect("obj finding");
	assert_eq!(obj.type_id, TYPE_OBJ);
}

#[test]
fn reports_the_list_and_the_alist_that_directly_contain_the_victim() {
	let report = scan();

	assert_eq!(report.list_findings.len(), 2);
	let list = &report.list_findings[0];
	assert_eq!(list.container, Container::List(1));
	assert!(matches!(list.slot, ListSlot::Vector(0)));
	assert_eq!(list.length, 2);
	assert_eq!(list.ref_count, 2);
	// Alist 0's right-hand node value, with the alist's own length and count.
	let alist = &report.list_findings[1];
	assert_eq!(alist.container, Container::Alist(0));
	assert!(matches!(alist.slot, ListSlot::Assoc));
	assert_eq!(alist.length, 3);
	assert_eq!(alist.ref_count, 1);
	// The crate's debug summary overloads `varblocks` to mean "distinct
	// containers of this kind holding the victim".
	assert_eq!(report.list.varblocks, 1);
	assert_eq!(report.alist.varblocks, 1);
}

#[test]
fn chases_owners_through_a_list_of_lists() {
	let report = scan();

	// list 0 holds list 1 at index 1, which is what makes list 0 leak too.
	assert_eq!(owners_of(&report, Container::List(1)), vec![
		(HolderKind::Datum, 0),
		(HolderKind::List, 0),
		(HolderKind::Turf, 5),
	]);
	let via_list = report
		.list_owners
		.iter()
		.find(|o| o.holder_kind == HolderKind::List && o.held == Container::List(1))
		.expect("list-to-list owner");
	assert!(matches!(via_list.slot, ListOwnerSlot::Vector(1)));

	// Holders of list 0 are only reachable once the BFS has added list 0 to the
	// leaking set - nothing in list 0 is the victim, it just contains list 1.
	assert_eq!(owners_of(&report, Container::List(0)), vec![
		(HolderKind::Alist, 2),
		(HolderKind::Datum, 3),
		(HolderKind::GlobalVar, 0),
	]);

	let datum_var = report
		.list_owners
		.iter()
		.find(|o| o.holder_kind == HolderKind::Datum && o.held == Container::List(1))
		.expect("datum var owner");
	assert_eq!(datum_var.var_name_id, VAR_REAGENT_LIST);
	assert!(matches!(datum_var.slot, ListOwnerSlot::Var));

	let global = report
		.list_owners
		.iter()
		.find(|o| o.holder_kind == HolderKind::GlobalVar)
		.expect("global owner");
	assert_eq!(global.var_name_id, GLOBAL_CLIENTS);

	let machine = report
		.list_owners
		.iter()
		.find(|o| o.holder_kind == HolderKind::Datum && o.held == Container::List(0))
		.expect("machine datum owner");
	assert_eq!(machine.var_name_id, VAR_NAME);
}

#[test]
fn chases_owners_up_through_alists() {
	// victim -> alist 0 -> alist 2 -> datum 3. Alist 2 also holds list 0. With
	// alists outside the owner search the chain stopped at "alist 2 holds alist
	// 0" and nothing said datum 3 keeps it all alive.
	let report = scan();

	assert_eq!(owners_of(&report, Container::Alist(0)), vec![(
		HolderKind::Alist,
		2
	)]);
	assert_eq!(owners_of(&report, Container::Alist(2)), vec![(
		HolderKind::Datum,
		3
	)]);
	let machine = report
		.list_owners
		.iter()
		.find(|o| o.held == Container::Alist(2))
		.expect("datum 3 holds alist 2");
	assert_eq!(machine.var_name_id, VAR_ALIST);
	let via_alist = report
		.list_owners
		.iter()
		.find(|o| o.held == Container::Alist(0))
		.expect("alist 2 holds alist 0");
	assert!(matches!(via_alist.slot, ListOwnerSlot::AssocValue {
		key_tag: 6,
		key_data: 914
	}));
}

#[test]
fn a_victim_nothing_holds_reports_nothing() {
	test_heap::heap();
	// Same tag as the real victim, so this is the data comparison being tested
	// and not the tag one.
	let report = unsafe { run(VICTIM.tag, VICTIM.data + 1) };
	assert!(!report.has_findings());
	// The walk still ran - an empty report because nothing was scanned would
	// pass the assertion above for the wrong reason.
	assert_eq!(report.datum.table_count, test_heap::heap().datum_slots);
	assert_eq!(report.datum.skipped_deleting, 1);
}

/// Everything the container pass leaves behind for the owner search and the
/// report.
fn container_pass_state(v: &VictimVisitor) -> String {
	format!("{:?}", (&v.report, &v.list_edges, &v.leaking))
}

fn serial_container_pass(v: &mut VictimVisitor) {
	unsafe {
		walk::walk_lists(v);
		walk::walk_alists(v);
	}
}

#[test]
fn ranges_merged_out_of_order_still_match_the_serial_walk() {
	// One list or alist per range, walked back to front, so the parts reach
	// the merge in the worst order. The fixture's edges come from different
	// ranges and both tables, so a merge that skipped the sort would reorder
	// them, and one that reported the list table late would fold too late.
	test_heap::heap();
	let mut serial = VictimVisitor::new(VICTIM.tag & 0xFF, VICTIM.data);
	serial_container_pass(&mut serial);
	let expected = container_pass_state(&serial);

	let lists = unsafe { walk::list_table_len() }.expect("fake heap has a list table");
	let alists = unsafe { walk::alist_table_len() }.expect("fake heap has an alist table");
	let jobs: Vec<ContainerJob> = (0..lists)
		.map(|id| ContainerJob::Lists(id..id + 1))
		.chain((0..alists).map(|id| ContainerJob::Alists(id..id + 1)))
		.collect();
	let parts = jobs
		.iter()
		.enumerate()
		.rev()
		.map(|(index, job)| {
			let mut part = VictimVisitor::new(VICTIM.tag & 0xFF, VICTIM.data);
			let stats = unsafe {
				match job {
					ContainerJob::Lists(ids) => walk::walk_list_range(ids.clone(), &mut part),
					ContainerJob::Alists(ids) => walk::walk_alist_range(ids.clone(), &mut part),
				}
			};
			(index, stats, part)
		})
		.collect();
	let mut v = VictimVisitor::new(VICTIM.tag & 0xFF, VICTIM.data);
	merge_container_parts(&mut v, &jobs, parts);
	assert_eq!(container_pass_state(&v), expected);
}

/// The whole scan's report on one thread, through the serial walks.
fn serial_scan() -> String {
	test_heap::heap();
	let mut v = VictimVisitor::new(VICTIM.tag & 0xFF, VICTIM.data);
	serial_container_pass(&mut v);
	expand_owners(&mut v);
	unsafe { walk_holders_serial(&mut v) };
	format!("{:?}", v.report)
}

#[test]
fn a_threaded_scan_matches_the_serial_scan() {
	// 3 threads cut 7 lists, 3 alists, 4 datum slots and both tables of 4 turf
	// buckets into ranges of one, so an off-by-one at a range end drops or
	// repeats a slot.
	let expected = serial_scan();
	let mut v = VictimVisitor::new(VICTIM.tag & 0xFF, VICTIM.data);
	unsafe { split::scan(&mut v, 3) };
	assert_eq!(format!("{:?}", v.report), expected);
}

#[test]
fn holder_jobs_merged_out_of_order_still_match_the_serial_scan() {
	// Run on one thread, back to front, because with this few slots the
	// calling thread can take every job before a helper starts, which would
	// hide a merge that skipped the sort.
	let expected = serial_scan();
	let mut v = VictimVisitor::new(VICTIM.tag & 0xFF, VICTIM.data);
	serial_container_pass(&mut v);
	expand_owners(&mut v);
	let jobs = unsafe { HolderJobs::new(3) };
	for wanted in [
		|job: &Job| matches!(job, Job::Instances(HolderKind::Datum, _)),
		|job: &Job| matches!(job, Job::TurfVis(_)),
	] {
		assert!(
			jobs.jobs.iter().filter(|job| wanted(job)).count() > 1,
			"the datum table and the cell-tracking table must be cut into ranges"
		);
	}
	let parts = (0..jobs.jobs.len())
		.rev()
		.map(|index| {
			let mut part = VictimVisitor::new(VICTIM.tag & 0xFF, VICTIM.data);
			part.list_targets = v.list_targets.clone();
			unsafe { run_job(&jobs.jobs[index], &jobs, &mut part) };
			(index, part.report)
		})
		.collect();
	merge_holder_parts(&mut v.report, parts);
	assert_eq!(format!("{:?}", v.report), expected);
}

#[test]
fn a_threaded_scan_whose_turf_budget_runs_out_still_matches_the_serial_scan() {
	// One node for a table of three, so some range drops nodes the serial scan
	// walks, and the scan has to notice and walk again.
	let expected = serial_scan();
	let mut v = VictimVisitor::new(VICTIM.tag & 0xFF, VICTIM.data);
	let mut jobs = unsafe { HolderJobs::new(3) };
	jobs.budget = TurfBudget::with_nodes(1);
	unsafe { split::scan_with(&mut v, 3, jobs) };
	assert_eq!(format!("{:?}", v.report), expected);
}

#[test]
fn a_threaded_scan_whose_turf_vis_budget_runs_out_still_matches_the_serial_scan() {
	// The same for the cell-tracking table, whose budget is its own: one node
	// for two, the empty cell 25 takes it, and only a retry keyed on this
	// budget gets turf 21's vis_contents row back.
	let expected = serial_scan();
	let mut v = VictimVisitor::new(VICTIM.tag & 0xFF, VICTIM.data);
	let mut jobs = unsafe { HolderJobs::new(3) };
	jobs.vis_budget = TurfBudget::with_nodes(1);
	unsafe { split::scan_with(&mut v, 3, jobs) };
	assert_eq!(format!("{:?}", v.report), expected);
}

/// The sleeping proc's owner rows, as (field, local index, held container).
fn proc_owners(report: &ScanReport) -> Vec<(ProcField, u32, Container)> {
	report
		.suspended_proc_list_owners
		.iter()
		.map(|o| (o.field, o.index, o.held))
		.collect()
}

#[test]
fn a_sleeping_procs_usr_holding_the_victim_is_still_a_direct_finding() {
	let report = scan();

	assert_eq!(report.suspended_proc_findings.len(), 3);
	let f = &report.suspended_proc_findings[0];
	assert_eq!(f.proc_id, PROC_ID);
	assert_eq!(f.field, ProcField::Usr);
	assert_eq!(f.filename_id, PROC_FILENAME);
	assert_eq!(f.line, 12);
	assert_eq!(
		f.proc_path_id,
		u32::MAX,
		"no procdef table on the fake heap, so the path is unresolvable"
	);
}

#[test]
fn a_callee_parked_under_the_queued_frame_reports_under_its_own_proc() {
	// The second finding is the callee's argument, one frame down the chain.
	// The `block()` loop's counter block holds the victim's bits too, and must
	// not add a third.
	let report = scan();

	let f = &report.suspended_proc_findings[1];
	assert_eq!(f.proc_id, CALLEE_PROC_ID);
	assert_eq!(f.line, CALLEE_LINE);
	assert_eq!(f.field, ProcField::Arg);
	assert_eq!(f.index, 0);
}

#[test]
fn a_proc_waiting_on_a_reply_reports_what_its_wait_entry_holds() {
	let report = scan();

	let f = &report.suspended_proc_findings[2];
	assert_eq!(f.proc_id, WAITING_PROC_ID);
	assert_eq!(f.field, ProcField::WaitValue);
}

#[test]
fn a_sleeping_proc_holding_a_leaking_list_owns_it_one_hop_and_two() {
	let report = scan();

	// `src` holds list 1, which contains the victim outright. `.` holds list 0,
	// which only contains list 1 - that one exists solely because the owner BFS
	// ran before the suspended walk, so it is the ordering assertion. local #1
	// holds list 3, which holds nothing, and must be absent. The running loop's
	// copy holds list 1 at element 1.
	assert_eq!(proc_owners(&report), vec![
		(ProcField::Src, u32::MAX, Container::List(1)),
		(ProcField::Dot, u32::MAX, Container::List(0)),
		(ProcField::Loop, 1, Container::List(1)),
	]);

	let two_hop = &report.suspended_proc_list_owners[1];
	assert_eq!(two_hop.proc_id, PROC_ID);
	assert_eq!(two_hop.filename_id, PROC_FILENAME);
	assert_eq!(two_hop.line, 12);
}
