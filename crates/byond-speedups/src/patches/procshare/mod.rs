// Copyright (c) 2026, Greytide Worldwide
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice,
//    this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
// 3. Neither the name of the copyright holder nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! Ported from dmfast's `procshare` (Linux, 8.2.1).
//!
//! When a world loads, BYOND builds a proc name table for every type: the
//! sorted 12-byte entries `lookup_proc_id_in_name_map` searches, holding the
//! type's own proc and verb names merged with its parent's whole table. So each
//! table repeats every name its ancestors have. dmfast puts that at about
//! 460 MB on tgstation, of which the types' own names are about 2 MB.
//!
//! Here a table keeps only the entries its parents would not answer the same,
//! and the one lookup that reads a type's table (after
//! `get_type_proc_name_map`, in `resolve_proc_id_on_type_hierarchy`) walks up
//! the parents until a table has the name.

mod hooks;
mod install;
mod tables;

use crate::check::MismatchLog;
pub use install::install;
use std::sync::{
	OnceLock,
	atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed},
};

/// Addresses of BYOND's globals.
struct Globals {
	tables: usize,
	types: usize,
	count: usize,
}

static GLOBALS: OnceLock<Globals> = OnceLock::new();
static CHECK: AtomicBool = AtomicBool::new(false);
static INSTALLED: AtomicBool = AtomicBool::new(false);
/// The lookup call moved to [`hooks::lookup`], which `proc_name_lookup` leaves
/// alone.
static LOOKUP_SITE: AtomicUsize = AtomicUsize::new(0);
static STOCK_LOOKUP: AtomicUsize = AtomicUsize::new(0);
static MERGE: AtomicUsize = AtomicUsize::new(0);
/// Bumped by the teardown stub once per table freed.
static LOAD: AtomicU32 = AtomicU32::new(0);
static MISMATCH_LOG: MismatchLog = MismatchLog::new("procshare");

static DROPPED: AtomicU64 = AtomicU64::new(0);
static MERGES: AtomicU64 = AtomicU64::new(0);
static REMEMBERED: AtomicU64 = AtomicU64::new(0);
static WALKED: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static MISMATCHED: AtomicU64 = AtomicU64::new(0);

/// The lookup call procshare moved, once it has.
pub fn lookup_site() -> Option<usize> {
	Some(LOOKUP_SITE.load(Relaxed)).filter(|&site| site != 0)
}

/// Entries in BYOND's type tables now. Reads every table, so stats only.
fn entries_now() -> usize {
	if !INSTALLED.load(Relaxed) {
		return 0;
	}
	// SAFETY: installed, so the globals are BYOND's; called from DM on the game
	// thread, which is the only one that writes the tables.
	unsafe {
		let types = tables::Types::now();
		(0..types.count)
			.map(|ty| usize::from((*types.tables.add(ty)).count))
			.sum()
	}
}

pub fn summary() -> String {
	format!(
		"procshare={} procshare_dropped={} procshare_entries={} procshare_merges={} \
		 procshare_remembered={} procshare_walked={} procshare_frees={} procshare_checked={} \
		 procshare_mismatched={}",
		u8::from(INSTALLED.load(Relaxed)),
		DROPPED.load(Relaxed),
		entries_now(),
		MERGES.load(Relaxed),
		REMEMBERED.load(Relaxed),
		WALKED.load(Relaxed),
		LOAD.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHED.load(Relaxed)
	)
}
