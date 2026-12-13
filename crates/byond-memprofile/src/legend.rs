//! What one row of each kind costs, for a reader trying to make sense of a
//! byte column.
//!
//! Every number here already lives in [`crate::bytes`]; this is the list of
//! them, in the order a person would want to read it. It exists as an export
//! because the alternative is every consumer hardcoding the same constants -
//! which crimson-grid's admin panel did until 2026-08-02, and which quietly
//! goes wrong twice: a constant moves in `bytes.rs` and the copy does not, or
//! the copy never learns that [`bytes::client_base`] is the one size that
//! depends on the running build.
//!
//! # Notes are not decoration
//!
//! A base size is a *floor*. Most kinds are charged this plus something the
//! walk measures per instance (a var block, an assoc tree), and the client is
//! charged this plus buffers the walk does not follow at all. The text report
//! discloses the client case in its footer; the structured reports have no
//! field for it, so [`BaseSize::note`] is where a consumer of the JSON gets
//! the same warning.

use crate::bytes;

/// One base size, and the caveat that keeps it from being read as a total.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseSize {
	/// A DM type path where one exists, or a plain noun for the internal
	/// structures that have none.
	pub label: &'static str,
	pub bytes: u64,
	/// What else a row of this kind is charged, or what is knowingly missing
	/// from it. `None` where the base really is the whole story.
	pub note: Option<&'static str>,
}

/// The legend, in reading order: instances first, then the storage classes,
/// then the two per-slot costs.
///
/// Takes the build for the same reason [`bytes::client_base`] does - the client
/// struct grew eight bytes at 516.1684 and there is no runtime way to detect
/// that, since a struct size has no code site to scan for.
#[must_use]
pub fn base_sizes(build: u32) -> Vec<BaseSize> {
	vec![
		BaseSize {
			label: "/datum",
			bytes: bytes::DATUM_BASE,
			note: Some("plus its var block"),
		},
		BaseSize {
			label: "/obj",
			bytes: bytes::OBJ_BASE,
			note: Some("plus its var block, vis vectors and image chain"),
		},
		BaseSize {
			label: "/mob",
			bytes: bytes::MOB_BASE,
			note: Some("plus its var block, vis vectors and image chain"),
		},
		BaseSize {
			label: "/area",
			bytes: bytes::AREA_BASE,
			note: Some("plus its var block, and that is the whole of it"),
		},
		BaseSize {
			label: "/client",
			bytes: bytes::client_base(build),
			note: Some(
				"a floor, not a total - the struct and its var block are traced, but the buffers \
				 a client owns are not followed",
			),
		},
		BaseSize {
			label: "/image",
			bytes: bytes::IMAGE_BASE,
			note: Some("plus its var block and vis vectors"),
		},
		BaseSize {
			label: "list",
			bytes: bytes::LIST_BASE,
			note: Some("plus 8 bytes per allocated slot, plus its assoc tree"),
		},
		BaseSize {
			label: "assoc node",
			// The one constant the two sizing policies disagree on, so the
			// note names the other number rather than letting a reader diff
			// this panel against BYOND's report and find eight bytes missing.
			bytes: bytes::Sizing::True.assoc_node_bytes(),
			note: Some("one entry of a list's or alist's assoc tree; BYOND's own report says 32"),
		},
		BaseSize {
			label: "alist record",
			bytes: bytes::ALIST_RECORD_BASE,
			note: Some("the assoc tree hanging off it is counted separately"),
		},
		BaseSize {
			label: "turf var node",
			bytes: bytes::TURF_NODE_BASE,
			note: Some("plus its var block"),
		},
		BaseSize {
			label: "string entry",
			bytes: bytes::STRING_ENTRY_BASE,
			note: Some("per live entry, plus its text; a dead slot is null and costs nothing"),
		},
		BaseSize {
			label: "appearance",
			bytes: bytes::APPEARANCE_BASE,
			note: Some(
				"one pool slot, with the id table charged separately in the appearance total",
			),
		},
		BaseSize {
			label: "suspended frame",
			bytes: bytes::SUSPENDED_FRAME_BASE,
			note: Some(
				"the ExecutionContext and ProcInstance only - argument and iterator storage is \
				 charged on top, per frame of a sleeping or waiting chain",
			),
		},
		BaseSize {
			label: "var row",
			bytes: bytes::VAR_ENTRY_BYTES,
			note: Some("one VarArrayEntry, charged against capacity rather than live count"),
		},
		BaseSize {
			label: "table slot",
			bytes: bytes::TABLE_SLOT_BYTES,
			note: Some("one pointer of a table's array, charged whether the slot is live or not"),
		},
	]
}

#[cfg(test)]
mod tests {
	use super::base_sizes;
	use crate::bytes;

	#[test]
	fn the_client_row_follows_the_build_the_way_the_formula_does() {
		let old = base_sizes(1682);
		let new = base_sizes(1687);
		let client = |rows: &[super::BaseSize]| {
			rows.iter()
				.find(|row| row.label == "/client")
				.expect("the legend lists /client")
				.bytes
		};
		assert_eq!(client(&old), bytes::client_base(1682));
		assert_eq!(client(&new), bytes::client_base(1687));
		assert_ne!(
			client(&old),
			client(&new),
			"1684 grew the client struct, so a legend that ignored the build would be wrong on \
			 one of these"
		);
	}

	#[test]
	fn every_row_quotes_a_constant_rather_than_a_literal() {
		// The whole point of the export is that nobody retypes these. A row
		// whose number drifted from `bytes.rs` would be the exact failure this
		// replaced on the DM side.
		let rows = base_sizes(1687);
		let of = |label: &str| {
			rows.iter()
				.find(|row| row.label == label)
				.unwrap_or_else(|| panic!("the legend lists {label}"))
				.bytes
		};
		assert_eq!(of("/datum"), bytes::DATUM_BASE);
		assert_eq!(of("/obj"), bytes::OBJ_BASE);
		assert_eq!(of("/mob"), bytes::MOB_BASE);
		assert_eq!(of("/area"), bytes::AREA_BASE);
		assert_eq!(of("/image"), bytes::IMAGE_BASE);
		assert_eq!(of("list"), bytes::LIST_BASE);
		assert_eq!(of("assoc node"), bytes::Sizing::True.assoc_node_bytes());
		assert_eq!(of("alist record"), bytes::ALIST_RECORD_BASE);
		assert_eq!(of("turf var node"), bytes::TURF_NODE_BASE);
		assert_eq!(of("string entry"), bytes::STRING_ENTRY_BASE);
		assert_eq!(of("suspended frame"), bytes::SUSPENDED_FRAME_BASE);
		assert_eq!(of("var row"), bytes::VAR_ENTRY_BYTES);
		assert_eq!(of("table slot"), bytes::TABLE_SLOT_BYTES);
	}
}
