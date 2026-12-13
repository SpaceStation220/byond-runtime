//! Census diffing.
//!
//! "Between round start and round end `/datum/reagent` went 400 -> 90,000" is
//! what actually finds a leak. Absolute numbers rarely do - a big type is
//! usually just a big type.

use parking_lot::Mutex;
use rustc_hash::FxHashMap;

use crate::{
	appearances::AppearanceStats,
	bytes::Sizing,
	census::{Census, TypeTotals},
};

/// The reduced form of a census that a diff needs. Kept instead of the whole
/// thing so a snapshot does not pin the owner-edge list, which is by far the
/// biggest part and is meaningless once the world has moved on.
#[derive(Debug, Default, Clone)]
pub struct Snapshot {
	pub by_type: FxHashMap<u32, TypeTotals>,
	pub list_count: u64,
	pub list_bytes: u64,
	pub appearances: Option<AppearanceStats>,
}

impl Snapshot {
	#[must_use]
	pub fn of(census: &Census, sizing: Sizing) -> Self {
		Self {
			by_type: census.by_type.clone(),
			list_count: census.lists.live() as u64,
			list_bytes: census.list_bytes(sizing),
			appearances: census.appearances,
		}
	}
}

/// One typepath's movement between two snapshots.
#[derive(Debug, Clone, Copy)]
pub struct TypeDelta {
	pub type_id: u32,
	pub count_before: u64,
	pub count_after: u64,
	pub bytes_before: u64,
	pub bytes_after: u64,
}

impl TypeDelta {
	#[must_use]
	pub fn count_change(&self) -> i64 {
		self.count_after as i64 - self.count_before as i64
	}

	#[must_use]
	pub fn bytes_change(&self) -> i64 {
		self.bytes_after as i64 - self.bytes_before as i64
	}
}

/// Pool space can stay allocated when the live count drops.
#[derive(Debug, Clone, Copy)]
pub struct AppearanceDelta {
	pub count: i64,
	pub bytes: i64,
}

/// What changed between two censuses.
#[derive(Debug, Default)]
pub struct Diff {
	/// Types whose count or bytes moved, biggest count growth first. Types that
	/// did not move at all are dropped - they are noise in a leak hunt.
	pub types: Vec<TypeDelta>,
	pub list_count_change: i64,
	pub list_bytes_change: i64,
	/// Only comparable if both censuses could read the manager.
	pub appearances: Option<AppearanceDelta>,
}

/// Compare two snapshots.
///
/// Covers types present in either side, so both a new type appearing and a type
/// vanishing entirely show up.
#[must_use]
pub fn diff(before: &Snapshot, after: &Snapshot) -> Diff {
	let mut types: Vec<TypeDelta> = before
		.by_type
		.keys()
		.chain(after.by_type.keys())
		.collect::<std::collections::BTreeSet<_>>()
		.into_iter()
		.map(|type_id| {
			let b = before.by_type.get(type_id).copied().unwrap_or_default();
			let a = after.by_type.get(type_id).copied().unwrap_or_default();
			TypeDelta {
				type_id: *type_id,
				count_before: b.count,
				count_after: a.count,
				bytes_before: b.self_bytes,
				bytes_after: a.self_bytes,
			}
		})
		.filter(|d| d.count_change() != 0 || d.bytes_change() != 0)
		.collect();

	// Growth first - that is what a leak looks like. Ties break on type id so
	// the output is stable across runs.
	types.sort_by(|a, b| {
		b.count_change()
			.cmp(&a.count_change())
			.then(b.bytes_change().cmp(&a.bytes_change()))
			.then(a.type_id.cmp(&b.type_id))
	});

	Diff {
		types,
		list_count_change: after.list_count as i64 - before.list_count as i64,
		list_bytes_change: after.list_bytes as i64 - before.list_bytes as i64,
		appearances: before
			.appearances
			.zip(after.appearances)
			.map(|(b, a)| AppearanceDelta {
				count: a.live as i64 - b.live as i64,
				bytes: a.total_bytes() as i64 - b.total_bytes() as i64,
			}),
	}
}

/// The previous census, kept in the DLL so `memprofile_diff` has something to
/// compare against.
///
/// **One baseline, shared by every diff export.** `memprofile_diff` and
/// `memprofile_diff_json` both go through [`record`], so whichever runs first
/// consumes the baseline and installs its own. A wrapper that logs the text
/// report and then emits JSON gets a second reading of roughly zero - not
/// wrong, but meaningless. Reset with `memprofile_clear()`.
static PREVIOUS: Mutex<Option<Snapshot>> = Mutex::new(None);

/// Store this census as the new baseline, returning the diff against the old
/// one. `Ok(None)` on the first call - there is nothing to compare to yet.
///
/// Refuses outright on a census whose list inventory did not fit, the same way
/// [`crate::owner_paths`] refuses on a truncated edge list and for the same
/// reason: the numbers that survive are not smaller, they are wrong.
/// `Lists::try_new` is all-or-nothing, so `lists.live()` reads 0 and a diff
/// against a healthy baseline would report every list in the world as having
/// vanished - a leak hunter's worst possible false positive. This is the one
/// export that does not go through `owner_paths`, so the check has to live
/// here.
pub fn record(census: &Census, sizing: Sizing) -> Result<Option<Diff>, String> {
	if census.lists_truncated {
		return Err(
			"the list inventory did not fit in memory, so every list would read as vanished"
				.to_string(),
		);
	}
	let snapshot = Snapshot::of(census, sizing);
	let mut guard = PREVIOUS.lock();
	let result = guard.as_ref().map(|previous| diff(previous, &snapshot));
	*guard = Some(snapshot);
	Ok(result)
}

/// Forget the baseline.
pub fn clear() {
	*PREVIOUS.lock() = None;
}

#[cfg(test)]
mod tests {
	use super::*;

	fn snap(entries: &[(u32, u64, u64)]) -> Snapshot {
		Snapshot {
			by_type: entries
				.iter()
				.map(|(t, count, self_bytes)| {
					(*t, TypeTotals {
						count: *count,
						self_bytes: *self_bytes,
					})
				})
				.collect(),
			..Snapshot::default()
		}
	}

	#[test]
	fn unchanged_types_are_dropped_from_the_diff() {
		let a = snap(&[(1, 100, 2800), (2, 5, 140)]);
		let d = diff(&a, &a);
		assert!(d.types.is_empty());
	}

	#[test]
	fn growth_is_listed_before_shrinkage() {
		let before = snap(&[(1, 400, 0), (2, 900, 0)]);
		let after = snap(&[(1, 90_000, 0), (2, 100, 0)]);
		let d = diff(&before, &after);
		assert_eq!(d.types.len(), 2);
		assert_eq!(d.types[0].type_id, 1);
		assert_eq!(d.types[0].count_change(), 89_600);
		assert_eq!(d.types[1].count_change(), -800);
	}

	#[test]
	fn a_type_that_appears_or_vanishes_still_shows_up() {
		let before = snap(&[(1, 10, 100)]);
		let after = snap(&[(2, 7, 70)]);
		let d = diff(&before, &after);
		let ids: Vec<u32> = d.types.iter().map(|t| t.type_id).collect();
		assert_eq!(ids, vec![2, 1], "the new type grew, the old one vanished");
		assert_eq!(d.types[1].count_after, 0);
		assert_eq!(d.types[1].count_change(), -10);
	}

	#[test]
	fn a_pure_byte_change_is_kept_even_when_the_count_holds() {
		// A type whose instances each grew a var array is exactly the case a
		// count-only diff would miss.
		let before = snap(&[(1, 10, 280)]);
		let after = snap(&[(1, 10, 5000)]);
		let d = diff(&before, &after);
		assert_eq!(d.types.len(), 1);
		assert_eq!(d.types[0].count_change(), 0);
		assert_eq!(d.types[0].bytes_change(), 4720);
	}

	#[test]
	fn recording_twice_consumes_the_baseline_both_times() {
		// Pinned rather than discovered. Two diff exports share one `PREVIOUS`,
		// so calling both back to back gives the second one a baseline that is
		// seconds old and a report of ~nothing. That is the documented
		// behavior
		// - if it ever changes, someone changed it on purpose.
		clear();
		let mut census = Census::default();
		census.by_type.insert(1, TypeTotals {
			count: 400,
			self_bytes: 11_200,
		});

		assert!(
			record(&census, Sizing::True)
				.expect("a healthy census")
				.is_none(),
			"the first call has nothing to compare against"
		);
		census.by_type.insert(1, TypeTotals {
			count: 90_000,
			self_bytes: 2_520_000,
		});
		let first = record(&census, Sizing::True)
			.expect("a healthy census")
			.expect("the growth shows up once");
		assert_eq!(first.types[0].count_change(), 89_600);

		let second = record(&census, Sizing::True)
			.expect("a healthy census")
			.expect("a baseline exists now");
		assert!(
			second.types.is_empty(),
			"the second reader diffs against the first reader's census, not the caller's"
		);
		clear();
	}

	#[test]
	fn a_census_whose_inventory_did_not_fit_is_refused_rather_than_diffed() {
		// `Lists::try_new` is all-or-nothing, so a failed inventory leaves
		// `lists.live()` at 0. Diffing that against a healthy baseline reports
		// every list in the world as vanished, which is the most alarming thing
		// this tool could possibly say and would be entirely made up. It is
		// also the one export that does not go through `owner_paths`, so
		// nothing else would have caught it.
		clear();
		let healthy = Census::default();
		record(&healthy, Sizing::True).expect("a healthy census");

		let starved = Census {
			lists_truncated: true,
			..Census::default()
		};
		let err = record(&starved, Sizing::True).expect_err("must refuse");
		assert!(err.contains("vanished"), "got {err}");
		clear();
	}

	#[test]
	fn list_totals_are_diffed_alongside_the_types() {
		let before = Snapshot {
			list_count: 100,
			list_bytes: 5000,
			..Default::default()
		};
		let after = Snapshot {
			list_count: 250,
			list_bytes: 4000,
			..Default::default()
		};
		let d = diff(&before, &after);
		assert_eq!(d.list_count_change, 150);
		assert_eq!(d.list_bytes_change, -1000);
	}
}
