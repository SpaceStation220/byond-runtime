//! Machine-readable exports.
//!
//! The text reports in [`crate::report`] are written for a human reading
//! `world.log`. Anything that wants to *act* on a census - an in-game watchdog
//! comparing round start to round end, a leak tracker outside the server - has
//! to parse prose whose only contract is "whatever the formatter emitted last".
//! This module is the other half: the same numbers, in a shape with a contract.
//!
//! Same split `datum_refscanner` uses - one resolved row type feeds both the
//! text and the JSON path, so the two cannot drift.
//!
//! # Exact numbers ride as strings
//!
//! BYOND numbers are 32-bit floats, so DM's `json_decode` is only exact to
//! 2^24 (16,777,216). A rounded list id names a *different list*, and a byte
//! report that rounds has given up on the one thing it exists to say. So:
//!
//! | Field class | JSON type |
//! |---|---|
//! | Identities - `list_id`, `type_id`, var name ids | string |
//! | Magnitudes - every `*_bytes`, instance counts, list lengths | string |
//! | Signed deltas - `*_change` | string (DM has no 64-bit integer at all) |
//! | Small structural - `build`, `ref_count`, `assoc_nodes` | number |
//! | Flags | bool |
//!
//! DM callers run `text2num()` on the strings, and above ~16 million should
//! treat them as labels rather than arithmetic.
//!
//! # Two write shapes, one row type
//!
//! A capped report is one JSON object handed back through `call_ext()`. An
//! uncapped dump is **JSON Lines** written to a file: line 1 is the header
//! envelope, every line after it is one row tagged with a `"row"` key. A
//! single-object dump of a real world is hundreds of megabytes, and nothing
//! (this crate's own tests included) can read the first field out of a document
//! that size without holding all of it. `dmeow`'s debug sink reached the same
//! conclusion.

use serde::Serialize;
use std::io::Write;

pub mod build;
pub mod rows;

/// Serializers for values DM cannot hold exactly. See the module note.
///
/// `collect_str` rather than `to_string` so `serde_json` formats straight into
/// the output buffer instead of minting a `String` per field - this runs once
/// per list on a world with millions of them.
pub mod exact {
	use serde::Serializer;

	pub fn serialize_u64<S: Serializer>(value: &u64, s: S) -> Result<S::Ok, S::Error> {
		s.collect_str(value)
	}

	pub fn serialize_u32<S: Serializer>(value: &u32, s: S) -> Result<S::Ok, S::Error> {
		s.collect_str(value)
	}

	pub fn serialize_i64<S: Serializer>(value: &i64, s: S) -> Result<S::Ok, S::Error> {
		s.collect_str(value)
	}

	pub fn serialize_usize<S: Serializer>(value: &usize, s: S) -> Result<S::Ok, S::Error> {
		s.collect_str(value)
	}
}

/// How many rows each section of a report keeps.
///
/// One struct rather than four arguments so the census and the standalone
/// exports cannot disagree about what "the top of the list" means.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
	pub types: usize,
	pub lists: usize,
	pub vars: usize,
	pub retained: usize,
}

impl Limits {
	/// What a report handed back to DM keeps.
	///
	/// [`crate::report::DEFAULT_LIMIT`] on all four, matching
	/// [`crate::report::format_full`] exactly - the JSON census and the text
	/// census have to cut at the same row or comparing them proves nothing.
	#[must_use]
	pub fn summary() -> Self {
		Self {
			types: crate::report::DEFAULT_LIMIT,
			lists: crate::report::DEFAULT_LIMIT,
			vars: crate::report::DEFAULT_LIMIT,
			retained: crate::report::DEFAULT_LIMIT,
		}
	}

	/// Everything. Only ever paired with the JSONL file path - this is the
	/// shape that does not fit in a `CString`.
	#[must_use]
	pub fn all() -> Self {
		Self {
			types: usize::MAX,
			lists: usize::MAX,
			vars: usize::MAX,
			retained: usize::MAX,
		}
	}
}

/// The build these numbers came off, or `None` before `memprofile_init`.
///
/// Deliberately not `symbols::get()`, which panics before init - an error
/// envelope is most useful in exactly the case where nothing resolved.
fn build_number() -> Option<u32> {
	byond_heap::symbols::is_resolved().then(|| byond_heap::symbols::get().build)
}

#[derive(Serialize)]
struct Ok_<T> {
	ok: bool,
	kind: &'static str,
	#[serde(skip_serializing_if = "Option::is_none")]
	build: Option<u32>,
	#[serde(flatten)]
	payload: T,
}

#[derive(Serialize)]
struct Err_<'a> {
	ok: bool,
	kind: &'static str,
	error: &'a str,
}

/// A row on its way into a JSONL file, tagged so a mixed dump can be filtered.
#[derive(Serialize)]
struct Tagged<'a, T> {
	row: &'static str,
	#[serde(flatten)]
	inner: &'a T,
}

/// Wrap a payload in the success envelope.
///
/// Falls back to an error envelope rather than panicking. `serde_json` can only
/// fail here on a payload that is not a map, which none of these are - but this
/// runs inside a live DreamDaemon, where a panic aborts the server at the
/// `extern "C"` export, so "return something the caller can read" beats "prove
/// it cannot happen".
pub fn ok<T: Serialize>(kind: &'static str, payload: T) -> String {
	let envelope = Ok_ {
		ok: true,
		kind,
		build: build_number(),
		payload,
	};
	serde_json::to_string(&envelope)
		.unwrap_or_else(|err| error(kind, &format!("serializing the report failed: {err}")))
}

/// The failure envelope. Always valid JSON, so a DM caller's `json_decode`
/// never has to distinguish "an error" from "not JSON at all" - which is
/// exactly what the text exports make it do today.
#[must_use]
pub fn error(kind: &'static str, message: &str) -> String {
	let envelope = Err_ {
		ok: false,
		kind,
		error: message,
	};
	serde_json::to_string(&envelope).unwrap_or_else(|_| {
		// Only reachable if the message itself cannot be encoded, which
		// `serde_json` handles for any `&str`. Still a literal rather than a
		// second fallible format.
		r#"{"ok":false,"kind":"unknown","error":"the error message could not be encoded"}"#
			.to_string()
	})
}

/// A JSON Lines dump: one header line, then one line per row.
///
/// Holds `&mut W` rather than owning it so the caller keeps the `BufWriter` and
/// can flush it explicitly - `BufWriter::drop` swallows the error, and a full
/// disk on the last partial buffer would otherwise report success on a
/// truncated file.
pub struct Jsonl<'w, W: Write> {
	out: &'w mut W,
	rows: u64,
}

impl<'w, W: Write> Jsonl<'w, W> {
	/// Open a dump by writing the header envelope as line 1.
	pub fn open<T: Serialize>(
		out: &'w mut W,
		kind: &'static str,
		header: T,
	) -> std::io::Result<Self> {
		let envelope = Ok_ {
			ok: true,
			kind,
			build: build_number(),
			payload: header,
		};
		serde_json::to_writer(&mut *out, &envelope)?;
		writeln!(out)?;
		Ok(Self { out, rows: 0 })
	}

	/// Write one row, tagged with `row` so a mixed dump can be filtered.
	pub fn row<T: Serialize>(&mut self, tag: &'static str, value: &T) -> std::io::Result<()> {
		serde_json::to_writer(&mut *self.out, &Tagged {
			row: tag,
			inner: value,
		})?;
		writeln!(self.out)?;
		self.rows += 1;
		Ok(())
	}

	/// How many rows were written, for the receipt the DM caller gets back.
	#[must_use]
	pub fn rows(&self) -> u64 {
		self.rows
	}
}

/// What a DM caller gets back after a dump goes to a file instead.
///
/// Carries `total` next to `rows` for the same reason the text path's receipt
/// says `wrote 500 of 41822 lists`: a file path suppresses the string ceiling
/// but *not* an explicit row count, so a dump can absolutely be short. A
/// receipt that only reported the rows it wrote would read as a complete file,
/// which is the "a missed table looks like a correct scan" failure this crate
/// exists to avoid.
#[derive(Debug, Serialize)]
pub struct Receipt {
	pub wrote: String,
	/// Rows actually written.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub rows: u64,
	/// Rows that existed to write.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub total: u64,
	pub truncated: bool,
}

impl Receipt {
	#[must_use]
	pub fn new(path: &str, rows: u64, total: u64) -> Self {
		Self {
			wrote: path.to_string(),
			rows,
			total,
			truncated: rows < total,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::Value;

	#[test]
	fn an_error_is_still_valid_json() {
		let text = error("census", "memprofile_init has not run, or it failed");
		let parsed: Value = serde_json::from_str(&text).expect("errors must decode");
		assert_eq!(parsed["ok"], Value::Bool(false));
		assert_eq!(parsed["kind"], "census");
		assert!(
			parsed["error"]
				.as_str()
				.unwrap()
				.contains("memprofile_init")
		);
	}

	#[test]
	fn an_error_message_with_quotes_and_newlines_survives() {
		// The failure mode this module exists to not have: `datum_refscanner`
		// shipped a hand-rolled escaper that emitted invalid JSON and crashed
		// `json_decode` on the DM side. Nothing here builds a JSON string by
		// hand.
		let text = error(
			"lists",
			"could not create \"data\\x.txt\":\n\taccess denied",
		);
		let parsed: Value = serde_json::from_str(&text).expect("must still decode");
		assert!(parsed["error"].as_str().unwrap().contains('\n'));
	}

	#[test]
	fn the_envelope_flattens_its_payload_rather_than_nesting_it() {
		#[derive(Serialize)]
		struct P {
			lists: Vec<u8>,
		}
		let text = ok("lists", P { lists: vec![] });
		let parsed: Value = serde_json::from_str(&text).expect("must decode");
		assert_eq!(parsed["ok"], Value::Bool(true));
		assert!(
			parsed["lists"].is_array(),
			"payload keys sit at the top level"
		);
	}

	#[test]
	fn the_build_key_is_absent_rather_than_null_before_init() {
		// Tests run without a resolved symbol table, which is also the state a
		// pre-init DM call is in. `json_decode` gives DM a null for an explicit
		// null, and `islist()` checks downstream read better without it.
		let parsed: Value = serde_json::from_str(&ok("diff", serde_json::json!({}))).unwrap();
		assert!(parsed.get("build").is_none());
	}

	#[test]
	fn a_jsonl_dump_is_a_header_line_then_one_line_per_row() {
		let mut buf = Vec::new();
		let mut dump = Jsonl::open(&mut buf, "lists", serde_json::json!({"lists_total": "3"}))
			.expect("a Vec cannot fail");
		for id in 0..3u32 {
			dump.row("list", &serde_json::json!({ "list_id": id.to_string() }))
				.expect("a Vec cannot fail");
		}
		assert_eq!(dump.rows(), 3);

		let text = String::from_utf8(buf).expect("every writer emits UTF-8");
		let lines: Vec<&str> = text.lines().collect();
		assert_eq!(lines.len(), 4);
		let header: Value = serde_json::from_str(lines[0]).expect("line 1 is the header");
		assert_eq!(header["kind"], "lists");
		assert_eq!(header["lists_total"], "3");
		for (index, line) in lines[1..].iter().enumerate() {
			let row: Value = serde_json::from_str(line).expect("every row parses on its own");
			assert_eq!(row["row"], "list");
			assert_eq!(row["list_id"], index.to_string());
		}
	}

	#[test]
	fn summary_limits_match_the_text_report() {
		// If these drift, `json_and_text_agree_on_the_top_rows` stops testing
		// anything - the two reports would simply be cutting at different rows.
		let limits = Limits::summary();
		assert_eq!(limits.types, crate::report::DEFAULT_LIMIT);
		assert_eq!(limits.lists, crate::report::DEFAULT_LIMIT);
		assert_eq!(limits.vars, crate::report::DEFAULT_LIMIT);
		assert_eq!(limits.retained, crate::report::DEFAULT_LIMIT);
	}
}
