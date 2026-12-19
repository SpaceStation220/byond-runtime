//! String and typepath lookups against the live BYOND tables.
//!
//! Only the parts that read BYOND live here. How a consumer *labels* what it
//! found - `GLOB.` prefixes, client fixed-slot names, JSON row shapes - is that
//! consumer's output contract, not a property of the heap.

use crate::globals;
use std::{ffi::CStr, os::raw::c_char};

/// Look up a BYOND string-table ID and return the interned string value.
/// Safe to call outside the hook (string IDs are stable; table is never freed).
/// Returns None when the index is out of range or the entry pointer is null.
///
/// # Safety
///
/// [`crate::symbols::init`] must have run. The string table is then read
/// through the resolved globals: an out-of-range id, a null slot and a null
/// `char*` are all checked and yield `None`, and an unavailable string table
/// short-circuits before any dereference. What the caller must guarantee is
/// that BYOND is not concurrently reallocating the table - call this only
/// while DM is stopped, from a BYOND thread (a hook body or a DM-invoked
/// export) or a thread that call starts and joins, never from one that runs
/// while DM does.
pub unsafe fn resolve_string(id: u32) -> Option<String> {
	let mut out = String::new();
	resolve_string_into(id, &mut out).then_some(out)
}

/// [`resolve_string`], appended to a buffer the caller owns.
///
/// The form the bulk callers want. A four-million-row list dump resolves
/// several names per row, and every one of them through [`resolve_string`] is a
/// `String` minted and dropped - not peak memory, but heap churn, and in a
/// 32-bit process fragmentation is what makes the *next* big request fail.
///
/// Appends nothing and answers `false` when the id does not resolve, so a
/// caller can fall back on the same buffer without first having to undo a
/// partial write. The only case that allocates is a name that is not valid
/// UTF-8, where `from_utf8_lossy` has to build the replacement-char copy; a
/// valid name is borrowed and copied straight in.
///
/// # Safety
///
/// Same contract as [`resolve_string`].
pub unsafe fn resolve_string_into(id: u32, out: &mut String) -> bool {
	let Some(cstr) = string_at(id) else {
		return false;
	};
	out.push_str(&String::from_utf8_lossy(cstr.to_bytes()));
	true
}

/// The interned `CStr` for a string id, with every table guard applied.
///
/// # Safety
///
/// Same contract as [`resolve_string`], plus: the returned `CStr` borrows
/// BYOND's own storage with an unbounded lifetime, so it must not outlive the
/// call that produced it.
unsafe fn string_at<'a>(id: u32) -> Option<&'a CStr> {
	if !globals::strings_available() {
		return None;
	}
	let len = *globals::strings_len() as usize;
	if id as usize >= len {
		return None;
	}
	let table = *globals::strings_table();
	if table.is_null() {
		return None;
	}
	let entry = *table.add(id as usize);
	if entry.is_null() {
		return None;
	}
	// StringEntry+0 is the char* value
	let str_ptr = *(entry as *const *const u8);
	if str_ptr.is_null() {
		return None;
	}
	Some(CStr::from_ptr(str_ptr as *const c_char))
}

/// Look up a typepath string for an ObjTypepath index.
/// Returns None for global vars (type_id == u32::MAX) or out-of-range indices.
///
/// # Safety
///
/// Same contract as [`resolve_string`], which this calls: symbols resolved, and
/// no concurrent BYOND mutation of the type or string tables.
pub unsafe fn resolve_typepath(type_id: u32) -> Option<String> {
	let mut out = String::new();
	resolve_typepath_into(type_id, &mut out).then_some(out)
}

/// [`resolve_typepath`], appended to a buffer the caller owns. Same reasoning
/// as [`resolve_string_into`], which this forwards to.
///
/// # Safety
///
/// Same contract as [`resolve_string`].
pub unsafe fn resolve_typepath_into(type_id: u32, out: &mut String) -> bool {
	if type_id == u32::MAX {
		return false;
	}
	if !globals::obj_type_available() {
		return false;
	}
	let count = *globals::obj_type_count() as usize;
	if type_id as usize >= count {
		return false;
	}
	// Each entry is OBJ_TYPE_ENTRY_SIZE bytes; offset +0 is the StringId (u32).
	// obj_type_table global holds a char* to the flat array - dereference once.
	let base = *globals::obj_type_table();
	if base.is_null() {
		return false;
	}
	let string_id = *(base.add(type_id as usize * globals::OBJ_TYPE_ENTRY_SIZE) as *const u32);
	resolve_string_into(string_id, out)
}

/// Renders an assoc BST key for debug/JSON output: resolved string if it's a
/// string-tag key, otherwise the raw tag/data pair.
///
/// # Safety
///
/// Same contract as [`resolve_string`]. A non-string key tag never touches the
/// string table at all and is formatted from the passed-in values alone.
pub unsafe fn format_assoc_key(key_tag: u32, key_data: u32) -> String {
	if key_tag == 0x06
		&& let Some(key) = resolve_string(key_data)
	{
		return format!(r#""{key}""#);
	}
	format!("tag=0x{key_tag:X} data={key_data}")
}
