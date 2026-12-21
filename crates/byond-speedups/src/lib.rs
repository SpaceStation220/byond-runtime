//! DreamDaemon speed patches that have nothing to do with compiling procs, all
//! for 516.1687 on 32-bit Linux:
//!
//! - a cheaper string tree rebuild (`string_rebuild`);
//! - value arguments read as two halves in the ref count and var read functions
//!   (`split_value_loads`);
//! - an integer test for the truth of a number (`integer_truth_test`);
//! - seven cuts in map sending (`map_send`);
//! - a hash set that answers the "is it already in the list" scans of `view()`,
//!   `range()` and their `o` forms (`loc_list_index`);
//! - new turf var records linked at the tail of their chain, not the head
//!   (`turf_var_tail_insert`);
//! - a remembered position for each proc name looked up in a type's proc map
//!   (`proc_name_lookup`);
//! - each type's proc name table cut down to the names it defines, with lookups
//!   walking up its parents (`procshare`);
//! - icon copies that share each source frame's pixels without first making and
//!   freeing a zeroed buffer per frame (`icon_frame_share`);
//! - a flat tile-grid A* replacement for BYOND's built-in pathfinder
//!   (`pathfind`, backing `step_to`, `get_step_to`, `get_steps_to`, and
//!   `walk_to`);
//! - a per-turf and per-area sight-property cache behind `view()`, `oview()`,
//!   `viewers()`, `oviewers()`, `hearers()`, `ohearers()`, and `dview()`
//!   (`sight_cache`);
//! - batched `overlays +=` / `-=` and `underlays +=` / `-=` list updates
//!   (`overlay_batch`);
//! - not a speedup: a guard that stops a stale player connection from taking
//!   over the hub connection's socket, which drops other players with a
//!   sequence number error (`hub_socket_guard`).
//!
//! It also carries a probe, not a patch, that reads how long the turf slot
//! hash's chains are (`turf_slot_probe`, 516.1659 to 516.1690).
//!
//! Loaded standalone, DM calls `byond_speedups_init` once, before anything else
//! patches DreamDaemon. Linked into dmeow, its init calls [`install`]. Each
//! patch has its own switch, read from the environment: see the README.

use std::{
	cell::RefCell,
	ffi::{CString, c_char, c_int},
	sync::OnceLock,
};

#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod code;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod hub_socket_guard;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod icon_frame_share;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod integer_truth_test;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod loc_list_index;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod map_send;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod overlay_batch;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod pathfind;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod proc_name_lookup;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod procshare;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod sight_cache;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod split_value_loads;
mod string_rebuild;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod turf_slot_probe;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod turf_var_tail_insert;

/// Installs every patch, once. Each one installs or fails on its own; the
/// error lists every failure. Later calls return the first call's answer, so a
/// world reboot that runs the init again is harmless.
pub fn install() -> Result<(), String> {
	static RESULT: OnceLock<Result<(), String>> = OnceLock::new();
	RESULT.get_or_init(install_all).clone()
}

#[cfg(all(target_os = "linux", target_arch = "x86"))]
fn install_all() -> Result<(), String> {
	let errors: Vec<String> = [
		string_rebuild::install(),
		split_value_loads::install_refcount(),
		split_value_loads::install_var_read(),
		integer_truth_test::install(),
		hub_socket_guard::install(),
		loc_list_index::install(),
		turf_var_tail_insert::install(),
		icon_frame_share::install(),
		// before proc_name_lookup, which leaves it the call it takes
		procshare::install(),
		proc_name_lookup::install(),
		pathfind::install(),
		sight_cache::install(),
		overlay_batch::install(),
	]
	.into_iter()
	.chain(map_send::install())
	.filter_map(Result::err)
	.collect();
	if errors.is_empty() {
		Ok(())
	} else {
		Err(errors.join("; "))
	}
}

#[cfg(not(all(target_os = "linux", target_arch = "x86")))]
fn install_all() -> Result<(), String> {
	Err("byond-speedups' patches only exist for 32-bit Linux".to_owned())
}

/// The split-load stub that stands in for a stock `inc_ref_count`,
/// `dec_ref_count` or `get_variable` entry, once its patch is in. For code
/// that calls those through a function pointer instead of a `call` in BYOND.
#[cfg(all(target_os = "linux", target_arch = "x86"))]
pub fn fast_entry(stock: usize) -> Option<usize> {
	split_value_loads::fast_entry(stock)
}

thread_local! {
	static RETURN: RefCell<CString> = RefCell::new(CString::default());
}

fn byond_return(text: String) -> *const c_char {
	RETURN.with(|cell| {
		*cell.borrow_mut() = CString::new(text).unwrap_or_default();
		cell.borrow().as_ptr()
	})
}

fn summary() -> String {
	#[cfg(all(target_os = "linux", target_arch = "x86"))]
	return format!(
		"{} {} {} {} {} {} {} {} {} {} {} {} {}",
		string_rebuild::summary(),
		split_value_loads::summary(),
		integer_truth_test::summary(),
		map_send::summary(),
		hub_socket_guard::summary(),
		loc_list_index::summary(),
		turf_var_tail_insert::summary(),
		icon_frame_share::summary(),
		proc_name_lookup::summary(),
		procshare::summary(),
		pathfind::summary(),
		sight_cache::summary(),
		overlay_batch::summary()
	);
	#[cfg(not(all(target_os = "linux", target_arch = "x86")))]
	string_rebuild::summary()
}

// call_ext(dll, "byond_speedups_init")()
// Returns "SUCCESS" or why the patches were not installed.
#[unsafe(no_mangle)]
pub extern "C" fn byond_speedups_init(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	#[cfg(all(target_os = "linux", target_arch = "x86"))]
	{
		sight_cache::on_reboot();
		map_send::on_reboot();
	}
	byond_return(install().map_or_else(|err| err, |()| "SUCCESS".to_owned()))
}

// call_ext(dll, "byond_speedups_stats")()
// One line of `key=value` pairs, from every patch.
#[unsafe(no_mangle)]
pub extern "C" fn byond_speedups_stats(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	byond_return(summary())
}

// call_ext(dll, "byond_speedups_turf_slots")()
// One line of `key=value` pairs about the turf slot hash's chains. Reads every
// map cell, so a few milliseconds on a station map: call it on purpose, not
// every tick.
#[unsafe(no_mangle)]
pub extern "C" fn byond_speedups_turf_slots(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	#[cfg(all(target_os = "linux", target_arch = "x86"))]
	return byond_return(turf_slot_probe::probe());
	#[cfg(not(all(target_os = "linux", target_arch = "x86")))]
	byond_return("turf_slot_probe_error=\"only exists for 32-bit Linux\"".to_owned())
}
