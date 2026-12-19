//! The three exports the C byond-tracy has (`init`, `destroy`, `flush`), so a
//! codebase written against `prof.dll` / `libprof.so` can load this library
//! under that name with no DM changes.
//!
//! The DM side never calls `auxtools_init` for the old library, so `init` has
//! to bring auxtools up itself. It also has to hand back a path that starts
//! with `.`, because that is how the DM tells a path from an error.

use crate::capture::{
	arg, byond_return, default_path, flush_capture, is_running, start_capture, stop_capture,
};
use auxtools::internals::init_auxtools;
use std::ffi::{c_char, c_int};

fn init_and_start(split_mib: String) -> Result<String, String> {
	if is_running() {
		return Err("already initialized".to_owned());
	}
	// SAFETY: BYOND calls `init` through call_ext, on its own thread.
	unsafe { init_auxtools() }.map_err(|err| format!("byond_tracy: FAILED ({err})"))?;
	let path = format!("./{}", default_path());
	// the prefix keeps a file error ("./data/...: Access denied") from reading
	// as a path to the DM
	start_capture(path.clone(), String::new(), split_mib)
		.map_err(|err| format!("byond_tracy: {err}"))?;
	Ok(path)
}

fn zero_or_why(result: Result<(), String>) -> *const c_char {
	byond_return(result.map_or_else(|err| err, |()| "0".to_owned()))
}

// call_ext(dll, "init")("block", split_mib)
// Starts auxtools and a capture to `./data/profiler/<unix ms>.utracy`. Returns
// that path, "already initialized", or why it failed. The old library's "block"
// argument waited for a live Tracy client; this one writes a file, so it is
// ignored. `split_mib` is optional and works as in `byond_tracy_start`; with
// it, the returned path is the base the numbered parts hang off.
#[unsafe(no_mangle)]
pub extern "C" fn init(argc: c_int, argv: *const *const c_char) -> *const c_char {
	byond_return(init_and_start(arg(argc, argv, 1)).unwrap_or_else(|err| err))
}

// call_ext(dll, "destroy")()
// Finishes the capture. The hooks stay in, so a later `init` works. Returns "0"
// or why it failed.
#[unsafe(no_mangle)]
pub extern "C" fn destroy(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	zero_or_why(stop_capture())
}

// call_ext(dll, "flush")()
// Returns "0" or why it failed.
#[unsafe(no_mangle)]
pub extern "C" fn flush(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	zero_or_why(flush_capture())
}
