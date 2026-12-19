//! Names for `call_ext` zones.
//!
//! A zone's location is a small id into [`NAMES`]. The writer reads that table
//! to put each name in the file ahead of the first zone that uses it.
//!
//! Windows knows both names at the one call that resolves and invokes, so it
//! looks the pair up per call. Linux and `load_ext` handles only see a resolved
//! target when they invoke, so the resolve step remembers which names each
//! target came from. That target is the native function pointer on Linux and
//! the handle's reference id on Windows.

use crate::zones::{self, GameThreadOnly};
use auxtools::{
	StringId,
	internals::raw_types::{funcs::get_string_table_entry, strings::StringEntry},
	raw_types::values::ValueTag,
};
use std::{cell::RefCell, collections::HashMap, sync::Mutex};

/// A world has a few dozen library functions at most. Past this the zones fall
/// back to the unnamed id rather than growing without bound.
const MAX_NAMES: usize = 4096;
const UNNAMED_FUNCTION: &[u8] = b"call_ext";

type Bytes = Box<[u8]>;

/// Library and function, as written in DM. Id `n` is entry `n - 1`.
static NAMES: Mutex<Vec<(Bytes, Bytes)>> = Mutex::new(Vec::new());

#[derive(Default)]
struct Known {
	/// Library, then function, so a lookup needs no allocation.
	by_name: HashMap<Bytes, HashMap<Bytes, u32>>,
	by_target: HashMap<usize, u32>,
}

static KNOWN: GameThreadOnly<RefCell<Option<Known>>> = GameThreadOnly(RefCell::new(None));

fn with_known<T>(f: impl FnOnce(&mut Known) -> T) -> T {
	f(KNOWN.0.borrow_mut().get_or_insert_default())
}

/// Id 0 is the unnamed one, so a zone always has something to show.
pub(crate) fn name_of(id: u32) -> (Vec<u8>, Vec<u8>) {
	let names = NAMES.lock().unwrap();
	match id.checked_sub(1).and_then(|at| names.get(at as usize)) {
		Some((library, function)) => (library.to_vec(), function.to_vec()),
		None => (Vec::new(), UNNAMED_FUNCTION.to_vec()),
	}
}

pub(crate) fn intern(library: &[u8], function: &[u8]) -> u32 {
	with_known(|known| {
		if let Some(&id) = known
			.by_name
			.get(library)
			.and_then(|functions| functions.get(function))
		{
			return id;
		}
		let mut names = NAMES.lock().unwrap();
		if names.len() >= MAX_NAMES {
			return 0;
		}
		names.push((library.into(), function.into()));
		let id = names.len() as u32;
		known
			.by_name
			.entry(library.into())
			.or_default()
			.insert(function.into(), id);
		id
	})
}

/// Borrow a DM string's bytes. `None` for anything that is not a string.
///
/// Not `StringRef`: that takes a reference count and asserts the lookup, and
/// this runs inside a detour where a panic aborts the server.
unsafe fn string_bytes<'a>(tag: u32, data: u32) -> Option<&'a [u8]> {
	if tag & 0xFF != ValueTag::String {
		return None;
	}
	let mut entry: *mut StringEntry = std::ptr::null_mut();
	if unsafe { get_string_table_entry(&mut entry, StringId::new(data)) } != 1 || entry.is_null() {
		return None;
	}
	Some(unsafe { std::ffi::CStr::from_ptr((*entry).data) }.to_bytes())
}

/// 0 unless both operands are strings.
fn intern_operands(library: (u32, u32), function: (u32, u32)) -> u32 {
	let library = unsafe { string_bytes(library.0, library.1) };
	let function = unsafe { string_bytes(function.0, function.1) };
	match (library, function) {
		(Some(library), Some(function)) => intern(library, function),
		_ => 0,
	}
}

/// The id a zone opened right now should carry, or 0 while nothing records and
/// the id would be thrown away.
fn recording_only(id: impl FnOnce() -> u32) -> u32 {
	if zones::is_recording() { id() } else { 0 }
}

/// Windows `call_ext_invoke`, which sees both names on every call.
#[cfg(windows)]
#[unsafe(no_mangle)]
extern "C" fn byond_tracy_external_named(
	library_tag: u32,
	library_data: u32,
	function_tag: u32,
	function_data: u32,
) -> u32 {
	recording_only(|| intern_operands((library_tag, library_data), (function_tag, function_data)))
}

/// Windows `load_ext`: remember which names the new handle came from. This runs
/// whether or not a capture is recording, because the handle can outlive the
/// capture's start.
#[cfg(windows)]
#[unsafe(no_mangle)]
extern "C" fn byond_tracy_external_handle_made(
	handle_id: u32,
	library_tag: u32,
	library_data: u32,
	function_tag: u32,
	function_data: u32,
) {
	let id = intern_operands((library_tag, library_data), (function_tag, function_data));
	with_known(|known| known.by_target.insert(handle_id as usize, id));
}

#[cfg(windows)]
#[unsafe(no_mangle)]
extern "C" fn byond_tracy_external_handle(handle_id: u32) -> u32 {
	recording_only(|| target_id(handle_id as usize))
}

/// Linux `ext_lib_resolve_function`, which BYOND runs for every `call_ext`, so
/// the common case is one lookup by pointer and no string is read.
#[cfg(not(windows))]
#[unsafe(no_mangle)]
extern "C" fn byond_tracy_external_resolved(
	target: usize,
	library_tag: u32,
	library_data: u32,
	function_tag: u32,
	function_data: u32,
) {
	if with_known(|known| known.by_target.contains_key(&target)) {
		return;
	}
	let id = intern_operands((library_tag, library_data), (function_tag, function_data));
	if id != 0 {
		with_known(|known| known.by_target.insert(target, id));
	}
}

#[cfg(not(windows))]
#[unsafe(no_mangle)]
extern "C" fn byond_tracy_external_pointer(target: usize) -> u32 {
	recording_only(|| target_id(target))
}

fn target_id(target: usize) -> u32 {
	with_known(|known| known.by_target.get(&target).copied().unwrap_or(0))
}
