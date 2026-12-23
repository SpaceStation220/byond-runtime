//! DreamDaemon speed patches that have nothing to do with compiling procs, all
//! for 516.1687 / 516.1694 on 32-bit Linux:
//!
//! - a cheaper string tree rebuild (`patches::string_rebuild`);
//! - value arguments read as two halves in the ref count and var read functions
//!   (`patches::split_value_loads`);
//! - an integer test for the truth of a number (`patches::integer_truth_test`);
//! - seven cuts in map sending (`patches::map_send`);
//! - a hash set that answers the "is it already in the list" scans of `view()`,
//!   `range()` and their `o` forms (`patches::loc_list_index`);
//! - new turf var records linked at the tail of their chain, not the head
//!   (`patches::turf_var_tail_insert`);
//! - a remembered position for each proc name looked up in a type's proc map
//!   (`patches::proc_name_lookup`);
//! - each type's proc name table cut down to the names it defines, with lookups
//!   walking up its parents (`patches::procshare`);
//! - icon copies that share each source frame's pixels without first making and
//!   freeing a zeroed buffer per frame (`patches::icon_frame_share`);
//! - a flat tile-grid A* replacement for BYOND's built-in pathfinder
//!   (`patches::pathfind`, backing `step_to`, `get_step_to`, `get_steps_to`,
//!   and `walk_to`);
//! - a per-turf and per-area sight-property cache behind `view()`, `oview()`,
//!   `viewers()`, `oviewers()`, `hearers()`, `ohearers()`, and `dview()`
//!   (`patches::sight_cache`);
//! - batched `overlays +=` / `-=` and `underlays +=` / `-=` list updates
//!   (`patches::overlay_batch`);
//! - SIMD pixel blending and indexed state matching for `/icon/Blend`
//!   (`patches::icon_blend`);
//! - SIMD pixel transforms and lazy clone skipping for `/icon/MapColors`,
//!   `/icon/SwapColor`, and `/icon/SetIntensity` (`patches::icon_color`);
//! - single-pass `extractIcon` and direct clone-and-extract for lazy and
//!   materialized single-state icon copies (`patches::icon_extract`);
//! - SIMD PNG/DMI encoding (`writeIcon`) and O(1) LRU op-buffer caching for
//!   `/icon/RscFile` (`patches::icon_rsc`);
//! - SIMD case-insensitive ASCII paths for `findtext`, `replacetext`,
//!   `uppertext`, and `lowertext` (`patches::text_ci`);
//! - an open-addressed hash table replacing BYOND's fixed 1,024-bucket turf
//!   slot hash and linear free-slot scan (`patches::turf_slot_hash`);
//! - a shadow hash table for `appearance_intern`'s global red-black tree
//!   (`patches::appearance_hash`);
//! - reverse owner indices for `clients_flag_screen_atom_changed` and
//!   `image_notify_clients` (`patches::client_notify`);
//! - not a speedup: a guard that stops a stale player connection from taking
//!   over the hub connection's socket, which drops other players with a
//!   sequence number error (`patches::hub_socket_guard`).
//!
//! It also carries a probe, not a patch, that reads how long the turf slot
//! hash's chains are (`turf_slot_probe`, 516.1659 to 516.1694).
//!
//! Loaded standalone, DM calls `byond_speedups_init` once, before anything else
//! patches DreamDaemon. Linked into dmeow, its init calls [`install`]. Each
//! patch has its own switch, read from the environment or `byond-runtime.toml`:
//! see the README.

use std::{
	cell::UnsafeCell,
	ffi::{CString, c_char, c_int},
	sync::OnceLock,
};

/// Static storage owned exclusively by DreamDaemon's main game thread.
///
/// Preferred over `thread_local!` for game-thread-only state because 32-bit
/// x86 PIC shared libraries route every `thread_local!` access through
/// `__tls_get_addr`.
pub(crate) struct GameThreadCell<T>(UnsafeCell<T>);

// SAFETY: callers uphold that all accesses happen on DreamDaemon's game thread
// without overlapping mutable borrows.
unsafe impl<T> Sync for GameThreadCell<T> {}

impl<T> GameThreadCell<T> {
	pub const fn new(value: T) -> Self {
		Self(UnsafeCell::new(value))
	}

	/// # Safety
	/// Must only be called on DreamDaemon's game thread with no other live
	/// reference to the inner value.
	#[inline]
	#[allow(clippy::mut_from_ref)]
	pub unsafe fn get_mut(&self) -> &mut T {
		// SAFETY: caller guarantees single-threaded, non-reentrant access.
		unsafe { &mut *self.0.get() }
	}
}

#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod byond;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod check;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod code;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod config;
mod patches;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod turf_slot_probe;

/// Installs every patch, once. Each one installs or fails on its own; the
/// error lists every failure. Later calls return the first call's answer, so a
/// world reboot that runs the init again is harmless.
pub fn install() -> Result<(), String> {
	static RESULT: OnceLock<Result<(), String>> = OnceLock::new();
	RESULT.get_or_init(patches::install_all).clone()
}

/// The split-load stub that stands in for a stock `inc_ref_count`,
/// `dec_ref_count` or `get_variable` entry, once its patch is in. For code
/// that calls those through a function pointer instead of a `call` in BYOND.
#[cfg(all(target_os = "linux", target_arch = "x86"))]
pub fn fast_entry(stock: usize) -> Option<usize> {
	patches::fast_entry(stock)
}

static RETURN: GameThreadCell<Option<CString>> = GameThreadCell::new(None);

fn byond_return(text: String) -> *const c_char {
	// SAFETY: `call_ext` entry points run sequentially on DreamDaemon's game
	// thread.
	let slot = unsafe { RETURN.get_mut() };
	slot.insert(CString::new(text).unwrap_or_default()).as_ptr()
}

// call_ext(dll, "byond_speedups_init")()
// Returns "SUCCESS" or why the patches were not installed.
#[unsafe(no_mangle)]
pub extern "C" fn byond_speedups_init(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	#[cfg(all(target_os = "linux", target_arch = "x86"))]
	patches::on_reboot();
	byond_return(install().map_or_else(|err| err, |()| "SUCCESS".to_owned()))
}

// call_ext(dll, "byond_speedups_stats")()
// One line of `key=value` pairs, from every patch.
#[unsafe(no_mangle)]
pub extern "C" fn byond_speedups_stats(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	byond_return(patches::summary())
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
