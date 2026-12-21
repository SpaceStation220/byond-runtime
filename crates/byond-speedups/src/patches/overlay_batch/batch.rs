// SPDX-License-Identifier: MPL-2.0

//! Batched overlay/underlay append and subtract fast path + check-mode
//! verifier.

use super::{
	ADD_HITS, ADD_ITEMS, Globals, Kind, MISMATCHES, ORIG_APPEND, ORIG_SUBTRACT, SUB_HITS,
	SUB_ITEMS,
	byond_ops::{
		call_set_locs_appearance, call_stock_list_op, elem_safe_to_resolve, image_safe_to_read,
		intern_appearance_with_misc, intern_misc_ids, normalize_dir_flag, read_misc_ids,
		read_plain_list, resolve_elem_id,
	},
};
use crate::{
	byond::{TAG_LIST, lookup_appearance, read},
	code::Mode,
};
use std::{io::Write, sync::atomic::Ordering::Relaxed};

#[inline]
fn is_image_list_tag(tag: u8) -> bool {
	tag == 0x40 || tag == 0x41
}

/// Returns `true` if the batch fast path handled the operation (or verified it
/// in `Check` mode), `false` if we must fall back to stock without mutating.
pub(super) unsafe fn run_batch(
	g: &Globals,
	kind: Kind,
	is_append: bool,
	lhs_tag: u8,
	lhs_data: u32,
	rhs_tag: u8,
	rhs_data: u32,
) -> bool {
	if rhs_tag != TAG_LIST {
		return false;
	}

	// Read rhs `/list` directly; a missing/bad list must fall back so stock
	// raises `"bad list"`.
	let Some(rhs_slice) = (unsafe { read_plain_list(g, rhs_data) }) else {
		return false;
	};

	if rhs_slice.is_empty() {
		if is_append {
			ADD_HITS.fetch_add(1, Relaxed);
		} else {
			SUB_HITS.fetch_add(1, Relaxed);
		}
		if g.mode == Mode::Check {
			// Empty list is a pure no-op; verify stock agrees without touching
			// any throwing path.
			let orig = if is_append {
				ORIG_APPEND.load(Relaxed)
			} else {
				ORIG_SUBTRACT.load(Relaxed)
			};
			unsafe {
				call_stock_list_op(
					orig,
					u32::from(lhs_tag),
					lhs_data,
					u32::from(rhs_tag),
					rhs_data,
				);
			}
		}
		return true;
	}

	// If lhs is an image overlay/underlay (`0x40`/`0x41`) with an uncached
	// mutable block, `value_get_appearance_id` would call
	// `mutable_appearance_intern` which can raise on bad pending filters.
	if is_image_list_tag(lhs_tag) && !unsafe { image_safe_to_read(g, lhs_data) } {
		return false;
	}

	// Snapshot rhs elements and verify every element can be resolved without
	// raising a C++ exception before mutating anything.
	let mut raw_elems: Vec<(u8, u32)> = Vec::with_capacity(rhs_slice.len());
	for &val in rhs_slice {
		let tag = val.tag as u8;
		if !unsafe { elem_safe_to_resolve(g, tag, val.data) } {
			return false;
		}
		raw_elems.push((tag, val.data));
	}

	let owner_app_id = unsafe { (g.value_get_appearance_id)(u32::from(lhs_tag), lhs_data) };

	// Resolve every element to `(raw_id, norm_id)` matching `sub_315960` +
	// `sub_2DC690(id, 0)` before reading the current misc slice.
	let mut resolved: Vec<(u32, u32)> = Vec::with_capacity(raw_elems.len());
	for &(tag, data) in &raw_elems {
		let raw_id = unsafe { resolve_elem_id(g, tag, data) };
		let norm_id = unsafe { normalize_dir_flag(g, raw_id) };
		resolved.push((raw_id, norm_id));
	}

	// Re-fetch owner_app after resolving elements in case the appearance table
	// grew during interning.
	let Some(owner_app) = (unsafe { lookup_appearance(g.appearance_manager, owner_app_id) }) else {
		if is_append {
			ADD_HITS.fetch_add(1, Relaxed);
		} else {
			SUB_HITS.fetch_add(1, Relaxed);
		}
		return true;
	};

	let misc_offset = kind.misc_offset();
	let old_misc_id = unsafe { read::<u32>(owner_app + misc_offset) };
	let old_ids = unsafe { read_misc_ids(g, old_misc_id) };

	if is_append && old_ids.len() + raw_elems.len() > usize::from(u16::MAX) {
		return false;
	}

	let (new_ids, changed) = if is_append {
		let mut out = Vec::with_capacity(old_ids.len() + resolved.len());
		out.extend_from_slice(old_ids);
		for &(_, norm_id) in &resolved {
			out.push(norm_id);
		}
		(out, true)
	} else {
		let mut out = old_ids.to_vec();
		let mut any = false;
		for &(raw_id, norm_id) in &resolved {
			if let Some(pos) = out.iter().rposition(|&id| id == norm_id) {
				out.remove(pos);
				any = true;
			} else if kind == Kind::Overlay
				&& raw_id != norm_id
				&& let Some(pos) = out.iter().rposition(|&id| id == raw_id)
			{
				out.remove(pos);
				any = true;
			}
		}
		(out, any)
	};

	let new_app_id = if !changed {
		owner_app_id
	} else {
		let Some(new_misc_id) = (unsafe { intern_misc_ids(g, &new_ids) }) else {
			return false;
		};
		// Re-fetch owner_app in case interning grew the appearance table.
		let Some(owner_app) = (unsafe { lookup_appearance(g.appearance_manager, owner_app_id) })
		else {
			return true;
		};
		let cur_misc_id = unsafe { read::<u32>(owner_app + misc_offset) };
		if new_misc_id == cur_misc_id {
			owner_app_id
		} else {
			unsafe {
				intern_appearance_with_misc(g, owner_app as *const u8, misc_offset, new_misc_id)
			}
		}
	};

	if is_append {
		ADD_HITS.fetch_add(1, Relaxed);
		ADD_ITEMS.fetch_add(raw_elems.len() as u64, Relaxed);
	} else {
		SUB_HITS.fetch_add(1, Relaxed);
		SUB_ITEMS.fetch_add(raw_elems.len() as u64, Relaxed);
	}

	if g.mode == Mode::Check {
		let orig = if is_append {
			ORIG_APPEND.load(Relaxed)
		} else {
			ORIG_SUBTRACT.load(Relaxed)
		};
		unsafe {
			call_stock_list_op(
				orig,
				u32::from(lhs_tag),
				lhs_data,
				u32::from(rhs_tag),
				rhs_data,
			);
		}
		let stock_app_id = unsafe { (g.value_get_appearance_id)(u32::from(lhs_tag), lhs_data) };
		if new_app_id != stock_app_id {
			MISMATCHES.fetch_add(1, Relaxed);
			let op = if is_append { "append" } else { "subtract" };
			let _ = writeln!(
				std::io::stderr(),
				"byond-speedups: overlay_batch {op} mismatch lhs=({lhs_tag:#x},{lhs_data}) len={} \
				 before={owner_app_id} fast={new_app_id} stock={stock_app_id}",
				raw_elems.len(),
			);
		}
		return true;
	}

	if new_app_id != owner_app_id {
		unsafe {
			call_set_locs_appearance(
				g.set_locs_appearance,
				u32::from(lhs_tag),
				lhs_data,
				new_app_id,
			);
		}
	}
	true
}
