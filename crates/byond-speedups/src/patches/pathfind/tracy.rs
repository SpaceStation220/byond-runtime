// SPDX-License-Identifier: MPL-2.0

//! Optional dynamic `byond-tracy` zone hooks resolved via `dlsym` so
//! `pathfind` reports inner zones when `byond-tracy` is loaded without taking
//! a build-time dependency on it.

use std::{ffi::c_void, sync::OnceLock};

// Must match `EngineLoc` / `byond_tracy_speedups_begin` in byond-tracy.
pub const LOC_PATHFIND_STEP_DIR: u32 = 23;
pub const LOC_PATHFIND_SETUP: u32 = 24;
pub const LOC_PATHFIND_TILE_CHECK: u32 = 25;
pub const LOC_PATHFIND_PIXEL_SCAN: u32 = 26;
pub const LOC_PATHFIND_FALLBACK: u32 = 27;

type TracyBeginFn = unsafe extern "C" fn(u32) -> u64;
type TracyEndFn = unsafe extern "C" fn(u64);

struct TracyHooks {
	begin: TracyBeginFn,
	end: TracyEndFn,
}

static TRACY: OnceLock<Option<TracyHooks>> = OnceLock::new();

fn tracy() -> Option<&'static TracyHooks> {
	TRACY
		.get_or_init(|| {
			// SAFETY: `dlsym(RTLD_DEFAULT, ...)` on static NUL-terminated
			// names.
			unsafe {
				let begin = libc::dlsym(libc::RTLD_DEFAULT, c"byond_tracy_speedups_begin".as_ptr());
				let end = libc::dlsym(libc::RTLD_DEFAULT, c"byond_tracy_speedups_end".as_ptr());
				if begin.is_null() || end.is_null() {
					return None;
				}
				Some(TracyHooks {
					begin: std::mem::transmute::<*mut c_void, TracyBeginFn>(begin),
					end: std::mem::transmute::<*mut c_void, TracyEndFn>(end),
				})
			}
		})
		.as_ref()
}

pub struct TracyZone {
	token: u64,
	end: Option<TracyEndFn>,
}

impl TracyZone {
	#[inline]
	pub fn open(loc: u32) -> Self {
		let Some(hooks) = tracy() else {
			return Self {
				token: 0,
				end: None,
			};
		};
		// SAFETY: game-thread call into byond-tracy's exported C ABI.
		let token = unsafe { (hooks.begin)(loc) };
		Self {
			token,
			end: (token != 0).then_some(hooks.end),
		}
	}
}

impl Drop for TracyZone {
	#[inline]
	fn drop(&mut self) {
		if let Some(end) = self.end {
			// SAFETY: matches the token returned by
			// `byond_tracy_speedups_begin`.
			unsafe { end(self.token) };
		}
	}
}
