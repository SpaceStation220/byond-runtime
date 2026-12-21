//! What the hooks counted, for `byond_speedups_stats`.

use super::walk::Fallback;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

static REBUILDS: AtomicU64 = AtomicU64::new(0);
static FAST: AtomicU64 = AtomicU64::new(0);
static FALLBACKS: [AtomicU64; Fallback::ALL.len()] =
	[const { AtomicU64::new(0) }; Fallback::ALL.len()];
static CHECK_MATCHED: AtomicU64 = AtomicU64::new(0);
static CHECK_MISMATCHED: AtomicU64 = AtomicU64::new(0);
static WALK_US: AtomicU64 = AtomicU64::new(0);
static TOTAL_US: AtomicU64 = AtomicU64::new(0);

/// One finished rebuild: the time the walk took, and the whole rebuild with it.
pub fn rebuild(walk_us: u64, total_us: u64) {
	REBUILDS.fetch_add(1, Relaxed);
	WALK_US.fetch_add(walk_us, Relaxed);
	TOTAL_US.fetch_add(total_us, Relaxed);
}

/// The sort was skipped and the walk's order used.
pub fn fast() {
	FAST.fetch_add(1, Relaxed);
}

pub fn fallback(reason: Fallback) {
	FALLBACKS[reason as usize].fetch_add(1, Relaxed);
}

/// Check mode: did the walk equal what BYOND's sort produced.
pub fn check(matched: bool) {
	let counter = if matched {
		&CHECK_MATCHED
	} else {
		&CHECK_MISMATCHED
	};
	counter.fetch_add(1, Relaxed);
}

/// One line of `key=value` pairs.
pub fn summary() -> String {
	let mut line = format!(
		"rebuilds={} fast={} check_matched={} check_mismatched={} walk_us={} total_us={}",
		REBUILDS.load(Relaxed),
		FAST.load(Relaxed),
		CHECK_MATCHED.load(Relaxed),
		CHECK_MISMATCHED.load(Relaxed),
		WALK_US.load(Relaxed),
		TOTAL_US.load(Relaxed),
	);
	for reason in Fallback::ALL {
		line.push_str(&format!(
			" {}={}",
			reason.name(),
			FALLBACKS[reason as usize].load(Relaxed)
		));
	}
	line
}
