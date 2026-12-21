// SPDX-License-Identifier: MPL-2.0

//! Fast SIMD case-insensitive ASCII paths for `findtext`, `replacetext`,
//! `uppertext`, and `lowertext` (plus `findtext_char` and `replacetext_char`
//! on non-UTF-8 strings) on 516.1687 Linux.
//!
//! Stock 516.1687 Linux calls glibc `toupper()` twice per haystack byte in
//! `findtext_impl` and `replacetext_impl` (recomputing `toupper(needle[0])` on
//! every mismatch), and in `UpperText` / `LowerText` unconditionally `strdup`s
//! the string, loops byte-by-byte calling `islower`+`toupper` /
//! `isupper`+`tolower`, and interns+frees even when nothing changed.
//!
//! Behind `BYOND_SPEEDUPS_TEXT_CI` (`on` / `check` / `off`, default `on`):
//! - detours `findtext_impl` and `replacetext_impl` with naked tail-jump shims
//!   (falling back cleanly to stock with zero Rust frames for `Ex` variants,
//!   UTF-8 strings, empty needles, proc-callback or non-string replacements, or
//!   pre-514 worlds);
//! - patches the non-empty `UpperText` and `LowerText` blocks in `exec_proc`
//!   with a SIMD scan (returning `entry->id` directly on no-op), stack/scratch
//!   transform, and borrowing `get_string_id` interning.

mod install;
mod ops;

use crate::{
	GameThreadCell,
	byond::{self, TAG_NULL, TAG_STRING},
	check::{MismatchLog, bump},
	code::Mode,
};
use fearless_simd::Level;
pub use install::install;
use std::{
	arch::naked_asm,
	ffi::c_char,
	mem::MaybeUninit,
	slice,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

const TAG_NUMBER: u8 = 0x2A;
const NO_STRING_ID: u32 = 0xFFFF;
const DM_FORMAT_514: u32 = 0x200;

/// BYOND 516.1687 Linux `StringTableEntry` layout (`0x20` bytes).
#[repr(C)]
pub(super) struct StringEntry {
	pub data: *const c_char, // +0x00
	pub id: u32,             // +0x04
	pub left: usize,         // +0x08
	pub right: usize,        // +0x0C
	pub refcount: u32,       // +0x10
	pub crc32: u32,          // +0x14
	pub len: u32,            // +0x18 (cached strlen; 0 if unpopulated or empty)
	pub flags: u8,           // +0x1C (0 = ASCII/macros, 2 = UTF-8)
	pub static_flag: u8,     // +0x1D
	pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct RawValue {
	pub tag: u32,
	pub data: u32,
}

pub(super) type GetStringEntryFn = unsafe extern "C" fn(u32) -> *mut StringEntry;
pub(super) type Utf8CaseInplaceFn = unsafe extern "C" fn(*mut c_char) -> i32;

pub(super) struct Globals {
	pub mode: Mode,
	pub level: Level,
	pub dm_format_version_addr: usize,
	pub get_string_table_entry: GetStringEntryFn,
	pub get_string_id: usize,
	pub utf8_to_upper: Utf8CaseInplaceFn,
	pub utf8_to_lower: Utf8CaseInplaceFn,
}

pub(super) static GLOBALS: OnceLock<Globals> = OnceLock::new();
pub(super) static ORIG_FINDTEXT: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REPLACETEXT: AtomicUsize = AtomicUsize::new(0);

static SCRATCH: GameThreadCell<Vec<u8>> = GameThreadCell::new(Vec::new());
static MISMATCH_LOG: MismatchLog = MismatchLog::new("text_ci");

pub(super) static MODE_TAG: AtomicUsize = AtomicUsize::new(0);
pub(super) static INSTALLED: AtomicUsize = AtomicUsize::new(0);
static FIND_HITS: AtomicU64 = AtomicU64::new(0);
static FIND_FALLBACKS: AtomicU64 = AtomicU64::new(0);
static REPLACE_HITS: AtomicU64 = AtomicU64::new(0);
static REPLACE_NOOPS: AtomicU64 = AtomicU64::new(0);
static REPLACE_FALLBACKS: AtomicU64 = AtomicU64::new(0);
static UPPER_HITS: AtomicU64 = AtomicU64::new(0);
static UPPER_NOOPS: AtomicU64 = AtomicU64::new(0);
static LOWER_HITS: AtomicU64 = AtomicU64::new(0);
static LOWER_NOOPS: AtomicU64 = AtomicU64::new(0);
static CASE_FALLBACKS: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static MISMATCHES: AtomicU64 = AtomicU64::new(0);

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"text_ci_mode={mode_name} text_ci_installed={} text_ci_find_hits={} \
		 text_ci_find_fallbacks={} text_ci_replace_hits={} text_ci_replace_noops={} \
		 text_ci_replace_fallbacks={} text_ci_upper_hits={} text_ci_upper_noops={} \
		 text_ci_lower_hits={} text_ci_lower_noops={} text_ci_case_fallbacks={} \
		 text_ci_checked={} text_ci_mismatches={}",
		INSTALLED.load(Relaxed),
		FIND_HITS.load(Relaxed),
		FIND_FALLBACKS.load(Relaxed),
		REPLACE_HITS.load(Relaxed),
		REPLACE_NOOPS.load(Relaxed),
		REPLACE_FALLBACKS.load(Relaxed),
		UPPER_HITS.load(Relaxed),
		UPPER_NOOPS.load(Relaxed),
		LOWER_HITS.load(Relaxed),
		LOWER_NOOPS.load(Relaxed),
		CASE_FALLBACKS.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHES.load(Relaxed),
	)
}

/// Returns the byte slice for a non-null `StringEntry`, populating its cached
/// `len` field on demand just like stock BYOND.
#[inline]
unsafe fn entry_bytes<'a>(entry: *mut StringEntry) -> Option<&'a [u8]> {
	// SAFETY: caller verified `entry` is non-null.
	let e = unsafe { &mut *entry };
	if e.data.is_null() {
		return None;
	}
	let mut len = e.len as usize;
	if len == 0 {
		// SAFETY: `e.data` is a NUL-terminated BYOND string.
		if unsafe { *e.data } != 0 {
			len = unsafe { libc::strlen(e.data) };
			e.len = len as u32;
		}
	}
	// SAFETY: `e.data` has at least `len` valid bytes before NUL.
	Some(unsafe { slice::from_raw_parts(e.data.cast::<u8>(), len) })
}

#[inline]
fn write_number_value(out: *mut RawValue, n: f32) {
	// SAFETY: `out` is the caller's return slot; BYOND only reads the low tag
	// byte (`*out = 0x2A`), matching `make_number_value`.
	unsafe {
		(*(out as *mut u8)) = TAG_NUMBER;
		(*out).data = n.to_bits();
	}
}

#[inline]
fn write_string_value(out: *mut RawValue, id: u32) {
	// Matches `make_typed_value(out, id, TAG_STRING)`: `0xFFFF` becomes null.
	// SAFETY: `out` is the caller's return slot.
	unsafe {
		if id == NO_STRING_ID {
			(*(out as *mut u8)) = TAG_NULL;
			(*out).data = 0;
		} else {
			(*(out as *mut u8)) = TAG_STRING;
			(*out).data = id;
		}
	}
}

/// Calls `get_string_id(s, encoding, strip, borrow)` (`regparm(3)` + 1 stack
/// arg, plain `ret`) with a 16-byte aligned stack.
#[unsafe(naked)]
unsafe extern "C" fn call_get_string_id(
	_func: usize,
	_s: *const c_char,
	_encoding: i32,
	_strip: u32,
	_borrow: u32,
) -> u32 {
	naked_asm!(
		"push ebp",
		"mov ebp, esp",
		"sub esp, 20",
		"mov eax, [ebp + 12]",
		"mov edx, [ebp + 16]",
		"mov ecx, [ebp + 20]",
		"push dword ptr [ebp + 24]",
		"call dword ptr [ebp + 8]",
		"mov esp, ebp",
		"pop ebp",
		"ret",
	);
}

#[unsafe(naked)]
unsafe extern "C" fn call_orig_findtext(
	_orig: usize,
	_out: *mut RawValue,
	_hay_id: u32,
	_needle_id: u32,
	_start: i32,
	_end: i32,
	_case_sensitive: u32,
	_char_mode: u32,
) -> *mut RawValue {
	naked_asm!(
		"push ebp",
		"mov ebp, esp",
		"sub esp, 8",
		"push dword ptr [ebp + 36]",
		"push dword ptr [ebp + 32]",
		"push dword ptr [ebp + 28]",
		"push dword ptr [ebp + 24]",
		"mov eax, [ebp + 12]",
		"mov edx, [ebp + 16]",
		"mov ecx, [ebp + 20]",
		"call dword ptr [ebp + 8]",
		"mov esp, ebp",
		"pop ebp",
		"ret",
	);
}

#[unsafe(naked)]
#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn call_orig_replacetext(
	_orig: usize,
	_out: *mut RawValue,
	_hay_id: u32,
	_needle_id: u32,
	_repl_tag: u32,
	_repl_data: u32,
	_start: i32,
	_end: i32,
	_case_sensitive: u32,
	_char_mode: u32,
) -> *mut RawValue {
	naked_asm!(
		"push ebp",
		"mov ebp, esp",
		"sub esp, 16",
		"push dword ptr [ebp + 44]",
		"push dword ptr [ebp + 40]",
		"push dword ptr [ebp + 36]",
		"push dword ptr [ebp + 32]",
		"push dword ptr [ebp + 28]",
		"push dword ptr [ebp + 24]",
		"mov eax, [ebp + 12]",
		"mov edx, [ebp + 16]",
		"mov ecx, [ebp + 20]",
		"call dword ptr [ebp + 8]",
		"mov esp, ebp",
		"pop ebp",
		"ret",
	);
}

/// Entry shim for `findtext_impl`: forwards `(eax, edx, ecx, stack[0..4])` to
/// `handle_findtext`. Returns `0` when handled (restoring `out` in `eax`), or
/// the stock trampoline to tail-jump with no Rust frame left on the stack.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn findtext_shim() {
	naked_asm!(
		"push 0",
		"push ebp",
		"mov ebp, esp",
		"push ecx",
		"push edx",
		"push eax",
		"and esp, -16",
		"sub esp, 32",
		"mov [esp], eax",
		"mov [esp + 4], edx",
		"mov [esp + 8], ecx",
		"mov eax, [ebp + 12]",
		"mov [esp + 12], eax",
		"mov eax, [ebp + 16]",
		"mov [esp + 16], eax",
		"mov eax, [ebp + 20]",
		"mov [esp + 20], eax",
		"mov eax, [ebp + 24]",
		"mov [esp + 24], eax",
		"call {handler}",
		"test eax, eax",
		"jnz 2f",
		"mov eax, [ebp - 12]",
		"mov esp, ebp",
		"pop ebp",
		"add esp, 4",
		"ret",
		"2:",
		"mov [ebp + 4], eax",
		"lea esp, [ebp - 12]",
		"pop eax",
		"pop edx",
		"pop ecx",
		"pop ebp",
		"ret",
		handler = sym handle_findtext,
	);
}

/// Entry shim for `replacetext_impl`: forwards `(eax, edx, ecx, stack[0..6])`
/// to `handle_replacetext`. Returns `0` when handled, or tail-jumps to stock
/// with no Rust frame left on the stack.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn replacetext_shim() {
	naked_asm!(
		"push 0",
		"push ebp",
		"mov ebp, esp",
		"push ecx",
		"push edx",
		"push eax",
		"and esp, -16",
		"sub esp, 48",
		"mov [esp], eax",
		"mov [esp + 4], edx",
		"mov [esp + 8], ecx",
		"mov eax, [ebp + 12]",
		"mov [esp + 12], eax",
		"mov eax, [ebp + 16]",
		"mov [esp + 16], eax",
		"mov eax, [ebp + 20]",
		"mov [esp + 20], eax",
		"mov eax, [ebp + 24]",
		"mov [esp + 24], eax",
		"mov eax, [ebp + 28]",
		"mov [esp + 28], eax",
		"mov eax, [ebp + 32]",
		"mov [esp + 32], eax",
		"call {handler}",
		"test eax, eax",
		"jnz 2f",
		"mov eax, [ebp - 12]",
		"mov esp, ebp",
		"pop ebp",
		"add esp, 4",
		"ret",
		"2:",
		"mov [ebp + 4], eax",
		"lea esp, [ebp - 12]",
		"pop eax",
		"pop edx",
		"pop ecx",
		"pop ebp",
		"ret",
		handler = sym handle_replacetext,
	);
}

unsafe extern "C" fn handle_findtext(
	out: *mut RawValue,
	hay_id: u32,
	needle_id: u32,
	start: i32,
	end: i32,
	case_sensitive: u32,
	char_mode: u32,
) -> usize {
	if (case_sensitive as u8) != 0 {
		bump(&FIND_FALLBACKS);
		return ORIG_FINDTEXT.load(Relaxed);
	}
	let Some(g) = GLOBALS.get() else {
		return ORIG_FINDTEXT.load(Relaxed);
	};
	// SAFETY: `dm_format_version_addr` is BYOND's `world_dm_format_version`.
	if unsafe { byond::read::<u32>(g.dm_format_version_addr) } <= DM_FORMAT_514 {
		bump(&FIND_FALLBACKS);
		return ORIG_FINDTEXT.load(Relaxed);
	}
	let hay_entry = unsafe { (g.get_string_table_entry)(hay_id) };
	let needle_entry = unsafe { (g.get_string_table_entry)(needle_id) };
	if hay_entry.is_null() || needle_entry.is_null() {
		bump(&FIND_FALLBACKS);
		return ORIG_FINDTEXT.load(Relaxed);
	}
	// Require both strings to have `flags == 0`: this guarantees both the
	// non-UTF-8 search loop and byte-based indexing even when `char_mode != 0`.
	// SAFETY: both pointers are non-null `StringEntry` records.
	if unsafe { (*hay_entry).flags != 0 || (*needle_entry).flags != 0 } {
		bump(&FIND_FALLBACKS);
		return ORIG_FINDTEXT.load(Relaxed);
	}
	let (Some(hay), Some(needle)) = (unsafe { entry_bytes(hay_entry) }, unsafe {
		entry_bytes(needle_entry)
	}) else {
		bump(&FIND_FALLBACKS);
		return ORIG_FINDTEXT.load(Relaxed);
	};
	if needle.is_empty() {
		bump(&FIND_FALLBACKS);
		return ORIG_FINDTEXT.load(Relaxed);
	}

	let pos = match ops::normalize_find_bounds(hay.len() as i32, start, end) {
		Some((s, e)) => ops::find_ascii_ci(&hay[s..e], needle, g.level)
			.map_or(0.0f32, |rel| ((s + rel + 1) as i32) as f32),
		None => 0.0f32,
	};
	write_number_value(out, pos);
	bump(&FIND_HITS);

	if g.mode == Mode::Check {
		bump(&CHECKED);
		let mut stock = MaybeUninit::<RawValue>::zeroed();
		unsafe {
			call_orig_findtext(
				ORIG_FINDTEXT.load(Relaxed),
				stock.as_mut_ptr(),
				hay_id,
				needle_id,
				start,
				end,
				case_sensitive,
				char_mode,
			);
			let stock_val = stock.assume_init();
			let fast_val = *out;
			if (fast_val.tag as u8) != (stock_val.tag as u8) || fast_val.data != stock_val.data {
				bump(&MISMATCHES);
				MISMATCH_LOG.log_once(|| {
					format!(
						"findtext hay_id={hay_id} needle_id={needle_id} start={start} end={end} \
						 char_mode={char_mode}: fast=({:#x}, {}) stock=({:#x}, {})",
						fast_val.tag as u8,
						f32::from_bits(fast_val.data),
						stock_val.tag as u8,
						f32::from_bits(stock_val.data),
					)
				});
			}
		}
	}
	0
}

#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn handle_replacetext(
	out: *mut RawValue,
	hay_id: u32,
	needle_id: u32,
	repl_tag: u32,
	repl_data: u32,
	start: i32,
	end: i32,
	case_sensitive: u32,
	char_mode: u32,
) -> usize {
	if (case_sensitive as u8) != 0 || (repl_tag as u8) != TAG_STRING {
		bump(&REPLACE_FALLBACKS);
		return ORIG_REPLACETEXT.load(Relaxed);
	}
	let Some(g) = GLOBALS.get() else {
		return ORIG_REPLACETEXT.load(Relaxed);
	};
	// SAFETY: `dm_format_version_addr` is BYOND's `world_dm_format_version`.
	if unsafe { byond::read::<u32>(g.dm_format_version_addr) } <= DM_FORMAT_514 {
		bump(&REPLACE_FALLBACKS);
		return ORIG_REPLACETEXT.load(Relaxed);
	}
	let hay_entry = unsafe { (g.get_string_table_entry)(hay_id) };
	let needle_entry = unsafe { (g.get_string_table_entry)(needle_id) };
	let repl_entry = unsafe { (g.get_string_table_entry)(repl_data) };
	if hay_entry.is_null() || needle_entry.is_null() || repl_entry.is_null() {
		bump(&REPLACE_FALLBACKS);
		return ORIG_REPLACETEXT.load(Relaxed);
	}
	// Stock `replacetext_impl` uses UTF-8 search only when `needle.flags == 2`,
	// and UTF-8 char-indexing only when `hay.flags != 0 && char_mode != 0`.
	// SAFETY: all three pointers are non-null `StringEntry` records.
	let (hay_flags, needle_flags, repl_flags) = unsafe {
		(
			(*hay_entry).flags,
			(*needle_entry).flags,
			(*repl_entry).flags,
		)
	};
	if needle_flags != 0 || (hay_flags != 0 && (char_mode as u8) != 0) {
		bump(&REPLACE_FALLBACKS);
		return ORIG_REPLACETEXT.load(Relaxed);
	}
	let (Some(hay), Some(needle), Some(repl)) = (
		unsafe { entry_bytes(hay_entry) },
		unsafe { entry_bytes(needle_entry) },
		unsafe { entry_bytes(repl_entry) },
	) else {
		bump(&REPLACE_FALLBACKS);
		return ORIG_REPLACETEXT.load(Relaxed);
	};
	if needle.is_empty() {
		bump(&REPLACE_FALLBACKS);
		return ORIG_REPLACETEXT.load(Relaxed);
	}

	let result_id =
		match ops::normalize_replace_bounds(hay.len() as i32, needle.len() as i32, start, end) {
			None => {
				bump(&REPLACE_NOOPS);
				hay_id
			}
			Some((s, e)) => {
				// SAFETY: `replacetext_impl` runs sequentially on the game
				// thread, and this fast path never invokes DM callbacks or
				// re-enters itself.
				let scratch = unsafe { SCRATCH.get_mut() };
				if ops::replace_ascii_ci(hay, needle, repl, s, e, g.level, scratch) {
					// Pure 7-bit ASCII output is guaranteed to have
					// `DetectEncoding == 0`, so pass `encoding = 0` to skip
					// `DetectEncoding`; otherwise `-1` matches stock's
					// auto-detection verbatim.
					let encoding =
						if hay_flags == 0 && repl_flags == 0 && hay.is_ascii() && repl.is_ascii() {
							0
						} else {
							-1
						};
					unsafe {
						call_get_string_id(
							g.get_string_id,
							scratch.as_ptr().cast::<c_char>(),
							encoding,
							0,
							1,
						)
					}
				} else {
					bump(&REPLACE_NOOPS);
					hay_id
				}
			}
		};

	write_string_value(out, result_id);
	bump(&REPLACE_HITS);

	if g.mode == Mode::Check {
		bump(&CHECKED);
		let mut stock = MaybeUninit::<RawValue>::zeroed();
		unsafe {
			call_orig_replacetext(
				ORIG_REPLACETEXT.load(Relaxed),
				stock.as_mut_ptr(),
				hay_id,
				needle_id,
				repl_tag,
				repl_data,
				start,
				end,
				case_sensitive,
				char_mode,
			);
			let stock_val = stock.assume_init();
			let fast_val = *out;
			if (fast_val.tag as u8) != (stock_val.tag as u8) || fast_val.data != stock_val.data {
				bump(&MISMATCHES);
				MISMATCH_LOG.log_once(|| {
					format!(
						"replacetext hay_id={hay_id} needle_id={needle_id} repl_id={repl_data} \
						 start={start} end={end} char_mode={char_mode}: fast=({:#x}, {:#x}) \
						 stock=({:#x}, {:#x})",
						fast_val.tag as u8, fast_val.data, stock_val.tag as u8, stock_val.data,
					)
				});
			}
		}
	}
	0
}

pub(super) unsafe extern "C" fn hook_uppertext(entry: *mut StringEntry) -> u32 {
	unsafe { run_case_hook(entry, true) }
}

pub(super) unsafe extern "C" fn hook_lowertext(entry: *mut StringEntry) -> u32 {
	unsafe { run_case_hook(entry, false) }
}

unsafe fn run_case_hook(entry: *mut StringEntry, to_upper: bool) -> u32 {
	let g = GLOBALS
		.get()
		.expect("text_ci globals initialized before hook");
	// SAFETY: `UpperText` / `LowerText` jump here only for non-empty strings.
	let flags = unsafe { (*entry).flags };
	if flags == 2 {
		bump(&CASE_FALLBACKS);
		return unsafe { stock_case_convert(g, entry, to_upper) };
	}
	let Some(bytes) = (unsafe { entry_bytes(entry) }) else {
		bump(&CASE_FALLBACKS);
		return unsafe { (*entry).id };
	};

	let fast_id = match ops::find_first_case_change(bytes, to_upper, g.level) {
		None => {
			if to_upper {
				bump(&UPPER_NOOPS);
				bump(&UPPER_HITS);
			} else {
				bump(&LOWER_NOOPS);
				bump(&LOWER_HITS);
			}
			unsafe { (*entry).id }
		}
		Some(first_diff) => {
			if to_upper {
				bump(&UPPER_HITS);
			} else {
				bump(&LOWER_HITS);
			}
			const STACK_BUF: usize = 512;
			if bytes.len() < STACK_BUF {
				let mut buf = [0u8; STACK_BUF];
				buf[..first_diff].copy_from_slice(&bytes[..first_diff]);
				ops::transform_case_ascii(
					&bytes[first_diff..],
					&mut buf[first_diff..bytes.len()],
					to_upper,
					g.level,
				);
				buf[bytes.len()] = 0;
				unsafe {
					call_get_string_id(
						g.get_string_id,
						buf.as_ptr().cast::<c_char>(),
						i32::from(flags as i8),
						0,
						1,
					)
				}
			} else {
				// SAFETY: runs sequentially on the game thread, no re-entry.
				let scratch = unsafe { SCRATCH.get_mut() };
				scratch.resize(bytes.len() + 1, 0);
				scratch[..first_diff].copy_from_slice(&bytes[..first_diff]);
				ops::transform_case_ascii(
					&bytes[first_diff..],
					&mut scratch[first_diff..bytes.len()],
					to_upper,
					g.level,
				);
				scratch[bytes.len()] = 0;
				unsafe {
					call_get_string_id(
						g.get_string_id,
						scratch.as_ptr().cast::<c_char>(),
						i32::from(flags as i8),
						0,
						1,
					)
				}
			}
		}
	};

	if g.mode == Mode::Check {
		bump(&CHECKED);
		let stock_id = unsafe { stock_case_convert(g, entry, to_upper) };
		if fast_id != stock_id {
			bump(&MISMATCHES);
			MISMATCH_LOG.log_once(|| {
				format!(
					"{} entry_id={} flags={}: fast_id={fast_id} stock_id={stock_id}",
					if to_upper { "uppertext" } else { "lowertext" },
					unsafe { (*entry).id },
					flags,
				)
			});
		}
	}
	fast_id
}

/// Exact reproduction of stock `UpperText` / `LowerText` for UTF-8 fallback
/// and `check` mode verification.
unsafe fn stock_case_convert(g: &Globals, entry: *mut StringEntry, to_upper: bool) -> u32 {
	// SAFETY: `entry` is a valid BYOND `StringEntry` with NUL-terminated
	// `data`.
	unsafe {
		let dup = libc::strdup((*entry).data);
		let flags = (*entry).flags;
		if flags == 2 {
			if to_upper {
				(g.utf8_to_upper)(dup);
			} else {
				(g.utf8_to_lower)(dup);
			}
		} else {
			let mut p = dup;
			while *p != 0 {
				let c = i32::from(*p);
				if to_upper {
					if libc::islower(c) != 0 {
						*p = libc::toupper(c) as c_char;
					}
				} else if libc::isupper(c) != 0 {
					*p = libc::tolower(c) as c_char;
				}
				p = p.add(1);
			}
		}
		// `borrow = 0` adopts/frees `dup`, matching `sub_2E2AC0(dup, flags)`.
		call_get_string_id(g.get_string_id, dup, i32::from(flags as i8), 0, 0)
	}
}
