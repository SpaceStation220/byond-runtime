//! The patch itself, for 516.1687 on 32-bit Linux. Two edits that are never
//! undone:
//!
//! - a detour on `rebalance_strings`, which walks the old tree before the real
//!   rebuild starts;
//! - the one `call sort_string_indices` inside `rebalance_strings`, rewritten
//!   to call `sort_shim`. Not a detour on the sort itself: it calls itself
//!   three times, and those calls must stay BYOND's.

use super::{
	stats,
	walk::{Fallback, StringEntry, walk},
};
use crate::{
	GameThreadCell,
	check::MismatchLog,
	code::{CALL, InstallCtx, Mode, detour, mode, point_call_at, rel32_target},
};
use byond_catalog::linux::{CATALOG, COUNT_DELTA, SPEEDUPS_CATALOG, TRACY_CATALOG};
use std::{
	arch::naked_asm,
	mem, slice,
	sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
	time::Instant,
};

/// The `byond_strings` global: a pointer to the array of entry pointers. The
/// length sits `COUNT_DELTA` bytes from it.
static TABLE_GLOBAL: AtomicUsize = AtomicUsize::new(0);
/// `rebalance_strings` as it was before the detour.
static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
static REAL_SORT: AtomicUsize = AtomicUsize::new(0);
static CHECK: AtomicBool = AtomicBool::new(false);
static MISMATCH_LOG: MismatchLog = MismatchLog::new("string_rebuild");

/// What the walk found for the rebuild now running on the game thread.
static WALK: GameThreadCell<Option<Result<Vec<u32>, Fallback>>> = GameThreadCell::new(None);

/// BYOND's rebuild, with a walk of the old tree in front of it.
extern "C" fn rebalance_hook() {
	let started = Instant::now();
	let global = TABLE_GLOBAL.load(Relaxed);
	// SAFETY: `global` is the resolved `byond_strings`, and its length sits at
	// a fixed offset from it; both are plain reads on the game thread.
	let walked = unsafe {
		let table = *(global as *const *const *const StringEntry);
		let len = *((global as isize + COUNT_DELTA) as *const u32);
		walk(table, len)
	};
	let walk_us = started.elapsed().as_micros() as u64;
	// SAFETY: `rebalance_strings` runs non-reentrantly on the game thread.
	unsafe { *WALK.get_mut() = Some(walked) };
	// A C++ exception cannot unwind through this frame, but nothing in the
	// rebuild throws on a path that is not already out of memory.
	let original: extern "C" fn() = unsafe { mem::transmute(ORIGINAL.load(Relaxed)) };
	original();
	// the sort is skipped for 0 or 1 strings, which would leave the walk here
	// SAFETY: game thread, `original()` has returned.
	unsafe { WALK.get_mut().take() };
	stats::rebuild(walk_us, started.elapsed().as_micros() as u64);
}

/// Enters with the array in `eax` and the count in `edx`, like the sort it
/// stands in for, and returns having kept `ebx`, `esi`, `edi` and `ebp`.
#[unsafe(naked)]
unsafe extern "C" fn sort_shim() {
	naked_asm!(
		"push ebp",
		"mov ebp, esp",
		// the Rust side assumes a 16 byte aligned stack at its call
		"and esp, -16",
		"sub esp, 16",
		"mov [esp], eax",
		"mov [esp + 4], edx",
		"call {body}",
		"mov esp, ebp",
		"pop ebp",
		"ret",
		body = sym sort_body,
	)
}

/// BYOND's sort wants the array in `eax`, the count in `edx`, and nothing on
/// the stack. `sort` is its address, taken as an argument so this holds no
/// absolute reference to a static, which a shared library cannot have in code.
#[unsafe(naked)]
unsafe extern "C" fn call_real_sort(_array: *mut u32, _count: i32, _sort: usize) {
	naked_asm!(
		"mov eax, [esp + 4]",
		"mov edx, [esp + 8]",
		"mov ecx, [esp + 12]",
		"jmp ecx",
	)
}

extern "C" fn sort_body(array: *mut u32, count: i32) {
	// SAFETY: called on the game thread from `rebalance_strings`.
	let walked = unsafe { WALK.get_mut().take() };
	let real_sort = REAL_SORT.load(Relaxed);
	let len = count as usize;

	if CHECK.load(Relaxed) {
		// SAFETY: BYOND's sort on its own array, then a read of the result.
		let sorted = unsafe {
			call_real_sort(array, count, real_sort);
			slice::from_raw_parts(array, len)
		};
		match walked {
			Some(Ok(ids)) => {
				let matched = ids == sorted;
				stats::check(matched);
				if !matched {
					report_mismatch(sorted, &ids);
				}
			}
			Some(Err(reason)) => stats::fallback(reason),
			None => stats::fallback(Fallback::NoWalk),
		}
		return;
	}

	let reason = match walked {
		Some(Ok(ids)) if ids.len() == len => {
			// SAFETY: BYOND's array holds `count` ids.
			unsafe { array.copy_from_nonoverlapping(ids.as_ptr(), len) };
			stats::fast();
			return;
		}
		Some(Ok(_)) => Fallback::CountMismatch,
		Some(Err(reason)) => reason,
		None => Fallback::NoWalk,
	};
	stats::fallback(reason);
	// SAFETY: BYOND's sort on its own array.
	unsafe { call_real_sort(array, count, real_sort) };
}

/// Only the first one, to stderr.
fn report_mismatch(sorted: &[u32], walked: &[u32]) {
	MISMATCH_LOG.log_once(|| {
		let first = sorted.iter().zip(walked).position(|(a, b)| a != b);
		format!(
			"the walk differs from BYOND's sort: {} against {} ids, first difference at {first:?}",
			walked.len(),
			sorted.len(),
		)
	});
}

/// The call has to be the one `rebalance_strings` makes to the sort, and close
/// to the start of it.
fn check_call_site(rebalance: usize, site: usize, sort: usize) -> Result<(), String> {
	if !(rebalance..rebalance + 0x400).contains(&site) {
		return Err(format!(
			"the sort call at {site:#x} is not inside rebalance_strings"
		));
	}
	let opcode = crate::code::live(site, 1)[0];
	let target = rel32_target(site);
	if opcode != CALL || target != sort {
		return Err(format!(
			"{site:#x} is not a call to sort_string_indices ({sort:#x}): opcode {opcode:#x}, \
			 target {target:#x}"
		));
	}
	Ok(())
}

pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	// check: always runs BYOND's sort, then compares its answer with the walk
	let mode = mode("BYOND_SPEEDUPS_STRING_REBUILD")?;
	if mode == Mode::Off {
		return Ok(());
	}
	let rebalance = ctx.resolve(TRACY_CATALOG, "rebalance_strings")?;
	let sort = ctx.resolve(SPEEDUPS_CATALOG, "sort_string_indices")?;
	let site = ctx.resolve(SPEEDUPS_CATALOG, "rebalance_strings_sort_call")?;
	let table = ctx.resolve(CATALOG, "byond_strings")?;
	check_call_site(rebalance, site, sort)?;
	ctx.pin_library()?;

	TABLE_GLOBAL.store(table, Relaxed);
	REAL_SORT.store(sort, Relaxed);
	CHECK.store(mode == Mode::Check, Relaxed);
	// The call first: with no walk in front of it the shim just runs BYOND's
	// sort, so a failure of the detour below leaves nothing broken.
	point_call_at(site, sort_shim as *const () as usize)?;
	detour(
		rebalance,
		rebalance_hook as *const () as usize,
		&ORIGINAL,
		"rebalance_strings",
	)
}
