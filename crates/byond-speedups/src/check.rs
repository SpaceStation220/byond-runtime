// SPDX-License-Identifier: MPL-2.0

//! Shared check-mode mismatch logging so every patch prints only its first
//! disagreement to stderr instead of flooding logs.

use std::{
	io::Write,
	sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
};

/// Prints the first mismatch for a patch to stderr, swallowing write errors.
pub struct MismatchLog {
	name: &'static str,
	reported: AtomicBool,
}

impl MismatchLog {
	pub const fn new(name: &'static str) -> Self {
		Self {
			name,
			reported: AtomicBool::new(false),
		}
	}

	/// Logs `detail` once per process; subsequent calls are a cheap no-op.
	pub fn log_once(&self, detail: impl FnOnce() -> String) {
		if !self.reported.swap(true, SeqCst) {
			let _ = writeln!(
				std::io::stderr(),
				"byond-speedups: {} mismatch: {}",
				self.name,
				detail()
			);
		}
	}
}

/// Non-atomic bump for hot game-thread stat counters where a rare cross-thread
/// race losing one tick of a stat is fine.
#[inline]
pub fn bump(counter: &AtomicU64) {
	counter.store(
		counter
			.load(std::sync::atomic::Ordering::Relaxed)
			.wrapping_add(1),
		std::sync::atomic::Ordering::Relaxed,
	);
}
