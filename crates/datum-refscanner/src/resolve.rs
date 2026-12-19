//! This crate's output rows, built on `byond_heap`'s live lookups.
//!
//! `resolve_string` / `resolve_typepath` moved to `byond_heap::resolve` - they
//! read BYOND and every consumer needs them. What stays here is how
//! `datum_refscanner` *labels* what it found, which is a contract with
//! `refscanner.dm` rather than a fact about the heap.

use crate::{
	hook::StoredResults,
	scanner::{
		CLIENT_SLOT_EYE, CLIENT_SLOT_IMAGES, CLIENT_SLOT_MOB, CLIENT_SLOT_SCREEN,
		CLIENT_SLOT_STATOBJ, CLIENT_SLOT_VIRTUAL_EYE, Container, HolderKind, ListOwnerSlot,
		ListSlot, ProcField, VIS_CONTENTS_SLOT, VIS_LOCS_SLOT,
	},
};
use byond_heap::resolve::{resolve_string, resolve_typepath};
use serde::Serialize;

fn client_slot_label(var_name_id: u32) -> Option<&'static str> {
	match var_name_id {
		CLIENT_SLOT_MOB => Some("mob"),
		CLIENT_SLOT_EYE => Some("eye"),
		CLIENT_SLOT_VIRTUAL_EYE => Some("virtual_eye"),
		CLIENT_SLOT_STATOBJ => Some("statobj"),
		CLIENT_SLOT_SCREEN => Some("screen"),
		CLIENT_SLOT_IMAGES => Some("images"),
		_ => None,
	}
}

/// The `vis_*` sentinels, which - unlike the client ones - hang off kinds that
/// also have real var names, so this is keyed on the value alone. Safe for the
/// same reason: a real string id is bounded by `strings_len()`.
fn vis_field_label(var_name_id: u32) -> Option<&'static str> {
	match var_name_id {
		VIS_CONTENTS_SLOT => Some("vis_contents"),
		VIS_LOCS_SLOT => Some("vis_locs"),
		_ => None,
	}
}

/// Resolves a var name for a finding/list_owner into something readable.
/// Client fixed-slot findings carry a sentinel var_name_id (see
/// scanner::CLIENT_SLOT_*) instead of a real string-table id - special-cased
/// here rather than falling through to the `?{id}` fallback.
pub(crate) fn resolve_finding_var_name(
	resolve_string: &impl Fn(u32) -> Option<String>,
	holder_kind: HolderKind,
	holder_id: u32,
	var_name_id: u32,
) -> String {
	if holder_kind == HolderKind::Client
		&& let Some(label) = client_slot_label(var_name_id)
	{
		return label.to_string();
	}
	if let Some(label) = vis_field_label(var_name_id) {
		return label.to_string();
	}
	let fallback = if holder_kind == HolderKind::GlobalVar && var_name_id == u32::MAX {
		format!("?global_slot_{holder_id}")
	} else {
		format!("?{var_name_id}")
	};
	let name = resolve_string(var_name_id).unwrap_or(fallback);
	if holder_kind == HolderKind::GlobalVar {
		format!("GLOB.{name}")
	} else {
		name
	}
}

/// One fully-resolved output row. Both `output::format_text` and
/// `output::format_json` consume the same `Vec<ResolvedRow>` - resolution
/// happens exactly once here, so the two formatters can't drift the way the
/// old duplicated iteration did.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum ResolvedRow {
	Finding {
		holder_kind: HolderKind,
		holder_id: u32,
		#[serde(skip_serializing_if = "Option::is_none")]
		typepath: Option<String>,
		var_name: String,
	},
	ListVector {
		holder_kind: &'static str,
		list_id: u32,
		index: u32,
		length: u32,
		ref_count: u32,
	},
	ListAssocValue {
		holder_kind: &'static str,
		list_id: u32,
		length: u32,
		ref_count: u32,
	},
	ListKey {
		holder_kind: &'static str,
		list_id: u32,
		length: u32,
		ref_count: u32,
		/// How many `element #N` rows for this list this row stands in for. 1
		/// in the ordinary case; more when the victim occupies several vector
		/// slots behind one tree node. `refscanner.dm` only mentions it above
		/// 1.
		folded_vector_rows: u32,
	},
	/// An alist value (`alist_value`) or key (`alist_key`) holding the victim.
	/// The alist twin of `ListAssocValue` and `ListKey`; an alist key has no
	/// element slot, so there is nothing to fold.
	AlistEntry {
		holder_kind: &'static str,
		alist_id: u32,
		length: u32,
		ref_count: u32,
	},
	/// The owner rows below name what they hold with one flattened key,
	/// `list_id` or `alist_id` (see [`Container`]).
	ListOwnerVar {
		holder_kind: &'static str,
		owner_kind: HolderKind,
		holder_id: u32,
		#[serde(skip_serializing_if = "Option::is_none")]
		typepath: Option<String>,
		var_name: String,
		#[serde(flatten)]
		held: Container,
	},
	ListOwnerVector {
		holder_kind: &'static str,
		owner_kind: &'static str,
		holder_id: u32,
		index: u32,
		#[serde(flatten)]
		held: Container,
	},
	/// An assoc value of a list or an alist; `owner_kind` says which.
	ListOwnerAssoc {
		holder_kind: &'static str,
		owner_kind: &'static str,
		holder_id: u32,
		slot: &'static str,
		#[serde(skip_serializing_if = "Option::is_none")]
		key: Option<String>,
		key_tag: u32,
		key_data: u32,
		#[serde(flatten)]
		held: Container,
	},
	/// An alist key. Only alists get this row: a list key is also an element,
	/// and reports as `ListOwnerVector`.
	ListOwnerAlistKey {
		holder_kind: &'static str,
		owner_kind: &'static str,
		holder_id: u32,
		slot: &'static str,
		#[serde(flatten)]
		held: Container,
	},
	SuspendedProc {
		holder_kind: &'static str,
		proc_id: u32,
		proc_name: String,
		filename: String,
		line: u32,
		field: ProcField,
		#[serde(skip_serializing_if = "Option::is_none")]
		index: Option<u32>,
	},
	/// A suspended proc slot holding a leaking list. Its own `holder_kind`
	/// rather than a `list_owner` with a new `owner_kind`, because the shim's
	/// `list_owner` branch routes through `_refscanner_fmt_holder`, which knows
	/// only about datum/atom/global holders.
	SuspendedProcListOwner {
		holder_kind: &'static str,
		proc_id: u32,
		proc_name: String,
		filename: String,
		line: u32,
		field: ProcField,
		#[serde(skip_serializing_if = "Option::is_none")]
		index: Option<u32>,
		#[serde(flatten)]
		held: Container,
	},
}

/// Resolves every entry in `results` into `ResolvedRow`s in one pass. Pure
/// aside from the injected resolvers, so it's directly unit-testable with
/// fake string/typepath tables - no need to stand up a live BYOND process.
pub fn resolve_all(
	results: &StoredResults,
	resolve_string: impl Fn(u32) -> Option<String>,
	resolve_typepath: impl Fn(u32) -> Option<String>,
) -> Vec<ResolvedRow> {
	let mut rows = Vec::with_capacity(
		results.findings.len()
			+ results.list_findings.len()
			+ results.list_owners.len()
			+ results.suspended_proc_findings.len()
			+ results.suspended_proc_list_owners.len(),
	);

	for f in &results.findings {
		rows.push(ResolvedRow::Finding {
			holder_kind: f.holder_kind,
			holder_id: f.holder_id,
			typepath: resolve_typepath(f.type_id),
			var_name: resolve_finding_var_name(
				&resolve_string,
				f.holder_kind,
				f.holder_id,
				f.var_name_id,
			),
		});
	}

	for lf in &results.list_findings {
		let (length, ref_count) = (lf.length, lf.ref_count);
		rows.push(match (lf.container, lf.slot) {
			(Container::List(list_id), ListSlot::Vector(index)) => ResolvedRow::ListVector {
				holder_kind: "list",
				list_id,
				index,
				length,
				ref_count,
			},
			(Container::List(list_id), ListSlot::Assoc) => ResolvedRow::ListAssocValue {
				holder_kind: "list_assoc_value",
				list_id,
				length,
				ref_count,
			},
			(Container::List(list_id), ListSlot::Key(folded)) => ResolvedRow::ListKey {
				holder_kind: "list_key",
				list_id,
				length,
				ref_count,
				// The key's own vector slot is always one of the folded rows,
				// so report at least 1 - a 0 here would read as "the key is not
				// an element", which is the opposite of how a `/list` stores
				// it.
				folded_vector_rows: folded.max(1),
			},
			(Container::Alist(alist_id), ListSlot::Assoc) => ResolvedRow::AlistEntry {
				holder_kind: "alist_value",
				alist_id,
				length,
				ref_count,
			},
			(Container::Alist(alist_id), ListSlot::Key(_)) => ResolvedRow::AlistEntry {
				holder_kind: "alist_key",
				alist_id,
				length,
				ref_count,
			},
			(Container::Alist(_), ListSlot::Vector(_)) => {
				unreachable!("an alist has no elements, so the walk never reports one")
			}
		});
	}

	for owner in &results.list_owners {
		let held = owner.held;
		match owner.slot {
			ListOwnerSlot::Var => rows.push(ResolvedRow::ListOwnerVar {
				holder_kind: "list_owner",
				owner_kind: owner.holder_kind,
				holder_id: owner.holder_id,
				typepath: resolve_typepath(owner.type_id),
				var_name: resolve_finding_var_name(
					&resolve_string,
					owner.holder_kind,
					owner.holder_id,
					owner.var_name_id,
				),
				held,
			}),
			ListOwnerSlot::Vector(idx) => rows.push(ResolvedRow::ListOwnerVector {
				holder_kind: "list_owner",
				owner_kind: "list",
				holder_id: owner.holder_id,
				index: idx,
				held,
			}),
			ListOwnerSlot::AssocValue { key_tag, key_data } => {
				let key = (key_tag == 0x06)
					.then(|| resolve_string(key_data))
					.flatten();
				rows.push(ResolvedRow::ListOwnerAssoc {
					holder_kind: "list_owner",
					owner_kind: owner.holder_kind.as_str(),
					holder_id: owner.holder_id,
					slot: "assoc_value",
					key,
					key_tag,
					key_data,
					held,
				});
			}
			ListOwnerSlot::AlistKey => rows.push(ResolvedRow::ListOwnerAlistKey {
				holder_kind: "list_owner",
				owner_kind: "alist",
				holder_id: owner.holder_id,
				slot: "key",
				held,
			}),
		}
	}

	for spf in &results.suspended_proc_findings {
		let proc_name =
			resolve_string(spf.proc_path_id).unwrap_or_else(|| format!("?proc_{}", spf.proc_id));
		let filename = resolve_string(spf.filename_id).unwrap_or_default();
		rows.push(ResolvedRow::SuspendedProc {
			holder_kind: "suspended_proc",
			proc_id: spf.proc_id,
			proc_name,
			filename,
			line: spf.line,
			field: spf.field,
			index: spf.field.is_indexed().then_some(spf.index),
		});
	}

	for owner in &results.suspended_proc_list_owners {
		let proc_name = resolve_string(owner.proc_path_id)
			.unwrap_or_else(|| format!("?proc_{}", owner.proc_id));
		let filename = resolve_string(owner.filename_id).unwrap_or_default();
		rows.push(ResolvedRow::SuspendedProcListOwner {
			holder_kind: "suspended_proc_list_owner",
			proc_id: owner.proc_id,
			proc_name,
			filename,
			line: owner.line,
			field: owner.field,
			index: owner.field.is_indexed().then_some(owner.index),
			held: owner.held,
		});
	}

	rows
}

/// Same as `resolve_all`, but resolves against the live BYOND string/typepath
/// tables via the crate's unsafe globals. This is the only unsafe entry point
/// - everything above it is pure and covered by unit tests with fake tables.
pub unsafe fn resolve_all_live(results: &StoredResults) -> Vec<ResolvedRow> {
	resolve_all(
		results,
		|id| unsafe { resolve_string(id) },
		|id| unsafe { resolve_typepath(id) },
	)
}

// Re-exported so `hook.rs`'s debug output (which resolves against the live
// tables directly, outside the ResolvedRow path) doesn't need two copies of
// var-name resolution logic.
pub(crate) fn resolve_finding_var_name_live(
	holder_kind: HolderKind,
	holder_id: u32,
	var_name_id: u32,
) -> String {
	resolve_finding_var_name(
		&|id| unsafe { resolve_string(id) },
		holder_kind,
		holder_id,
		var_name_id,
	)
}
