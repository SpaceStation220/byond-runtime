//! Makes DM's `world.cpu` and `world.map_cpu` return the newest per-tick sample
//! instead of BYOND's average of the last 16 ticks: the numbers auxcpu reads,
//! with no library call per read. 516.1659 to 516.1690 on 32-bit Linux.
//!
//! Loaded standalone, DM calls `byond_world_cpu_init` once. Linked into another
//! library, that library calls [`install`].

use std::{
	cell::RefCell,
	ffi::{CString, c_char, c_int},
	sync::OnceLock,
};

#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod code;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod patch;

/// Installs the patch, once. Later calls return the first call's answer, so a
/// world reboot that runs the init again is harmless. Call it from the game
/// thread: it rewrites code that thread runs.
pub fn install() -> Result<(), String> {
	static RESULT: OnceLock<Result<(), String>> = OnceLock::new();
	RESULT.get_or_init(install_once).clone()
}

#[cfg(all(target_os = "linux", target_arch = "x86"))]
fn install_once() -> Result<(), String> {
	patch::install()
}

#[cfg(not(all(target_os = "linux", target_arch = "x86")))]
fn install_once() -> Result<(), String> {
	Err("byond-world-cpu's patch only exists for 32-bit Linux".to_owned())
}

thread_local! {
	static RETURN: RefCell<CString> = RefCell::new(CString::default());
}

// call_ext(lib, "byond_world_cpu_init")()
// Returns "SUCCESS" or why the patch was not installed.
#[unsafe(no_mangle)]
pub extern "C" fn byond_world_cpu_init(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	let text = install().map_or_else(|err| err, |()| "SUCCESS".to_owned());
	RETURN.with(|cell| {
		*cell.borrow_mut() = CString::new(text).unwrap_or_default();
		cell.borrow().as_ptr()
	})
}
