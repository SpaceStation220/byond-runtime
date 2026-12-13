//! Heap census for a running DreamDaemon: what is in memory, and who holds it.
//!
//! `GetServerMemUsage` can tell you lists cost 56 KB. It cannot tell you
//! *which* lists, or who holds them, which is the only version of the question
//! anyone hunting a leak actually has. This walks the whole heap and names
//! owners:
//!
//! ```text
//! /datum/controller/subsystem/machines::processing_machines   4812 elems  38.6 KB
//! GLOB.clients                                                  47 elems     400 B
//! /datum/reagents::reagent_list -> [3] -> assoc["cached"]      1024 elems   8.2 KB
//! ```
//!
//! The traversal is `byond_heap::walk`, shared with `datum_refscanner`. What
//! lives here is the accounting: byte formulas ([`bytes`]), the visitor
//! ([`census`]), owner paths ([`owners`]), retained size ([`retained`]),
//! snapshot diffing ([`snapshot`]), the correctness harness ([`compat`]) and
//! the output ([`report`]).
//!
//! # What it does not count
//!
//! The map, the misc/id array and running or queued procs are always excluded.
//! [`report::exclusions`] also names any tables this run could not read.

#![allow(unsafe_op_in_unsafe_fn)]

use std::{
	cell::RefCell,
	ffi::{CStr, CString},
	io::Write as _,
	os::raw::{c_char, c_int},
};

use byond_heap::{debug_line, globals, logging, symbols, walk::HolderKind};

pub mod appearances;
mod bitset;
pub mod bytes;
pub mod census;
pub mod compat;
mod dense;
pub mod json;
pub mod legend;
pub mod owners;
// Public because `Census::owner_edges` is - a caller reading the edge list has
// to be able to name its type.
pub mod paged;
pub mod report;
pub mod resolve;
pub mod retained;
pub mod snapshot;
#[cfg(test)]
mod test_world;

use bytes::Sizing;

// ---------- DM FFI helpers -------------------------------------------------

static EMPTY: c_char = 0;

thread_local! {
	static RETURN_BUF: RefCell<CString> = RefCell::new(CString::default());
}

fn byond_return(s: Option<String>) -> *const c_char {
	match s {
		None => &EMPTY,
		Some(s) => RETURN_BUF.with(|cell| {
			// `CString::new` needs one more byte for the NUL and gets it with
			// `Vec::reserve_exact(1)`, which aborts the process on failure. On
			// a report already several megabytes long that is a real
			// allocation, and the workspace profile carries `panic =
			// "abort"` - so the memory profiler would kill the server at the
			// very last step. Reserve the byte ourselves so the failure
			// comes back as an empty string instead.
			//
			// It is *not* a saved copy: `reserve_exact` reallocates and copies
			// exactly as `CString::new` would when the buffer is full, and is a
			// no-op for both when it has slack. What changes is the failure
			// mode.
			let mut bytes = s.into_bytes();
			if dense::try_reserve_into(&mut bytes, 1).is_err() {
				*cell.borrow_mut() = CString::default();
				return cell.borrow().as_ptr();
			}
			let cs = CString::new(bytes).unwrap_or_default();
			*cell.borrow_mut() = cs;
			cell.borrow().as_ptr()
		}),
	}
}

/// Every export that touches BYOND gates on this: resolution has to have run
/// before any table is dereferenced.
fn ready() -> Result<(), String> {
	if globals::byond_base_found() {
		return Ok(());
	}
	Err("memprofile_init has not run, or it failed".to_string())
}

/// Take a census and log its shape.
///
/// # Safety
/// Callers are DM exports, so BYOND is quiescent and on its own thread.
unsafe fn refresh(full: bool) -> census::Census {
	// Free the last report *before* the walk, not when the next one is handed
	// back. `byond_return` runs after the new report has been fully built, so
	// dropping there leaves both alive across the whole census - the exact
	// double-hold this avoids, several megabytes of it on a real world.
	//
	// Here rather than in each export because this is the one place they all
	// pass through: `with_census`, `with_census_json`, `write_lists_to_file`,
	// `dump_census_to_file` and `dump_lists_to_file` each call it once, first.
	// Every export that skips it returns something small.
	RETURN_BUF.with(|cell| *cell.borrow_mut() = CString::default());
	let census = census::run_with_details(full);
	debug_line!(
		"census: {} instances across {} typepaths, {} lists in {} table slots, {} list references \
		 ({} stored, {} duplicate roots dropped){}",
		census.total_instances(),
		census.by_type.len(),
		census.lists.live(),
		// Printed next to the live count because their *ratio* is the one
		// number nothing here can answer: the inventory is dense, so it costs
		// `slots * 16` bytes whether or not the slots hold anything, where the
		// sparse `Vec` it replaced cost `live * 24`. Dense is unambiguously
		// better on address space - sixty sub-megabyte pages against one 96 MB
		// block - but whether the *total* went down depends on how empty a real
		// world's list table is, and only a real world knows.
		census.lists.slots(),
		census.owner_edges_seen,
		census.owner_edges.len(),
		// Printed rather than left as folklore: this is the whole saving of
		// `CensusVisitor::is_duplicate_root`, and the only way anyone would
		// notice it had been reverted on a live world.
		census.owner_edges_deduped,
		if census.owner_edges_truncated {
			" (over budget - no owner attribution)"
		} else {
			""
		}
	);
	census
}

/// The world's own name tables, for every export here.
///
/// A zero-sized value rather than the pair of
/// `resolve_string`/`resolve_typepath` closures this used to thread through
/// every formatter - see [`resolve::Resolver`] for why that shape had to go.
const LIVE: resolve::Live = resolve::Live;

/// Run `body` over a fresh census.
///
/// Deliberately not cached. Holding the last census would pin a
/// `Vec<OwnerEdge>` with one entry per list-valued slot on the world - tens of
/// megabytes, alive in the DLL forever - and every answer here wants current
/// numbers anyway. A leak in the leak-finder would be a bad look.
///
/// `body` returns a `Result` so the steps that allocate per-list arrays can
/// report instead of aborting. An allocation failure aborts whatever the panic
/// setting, so one anywhere in here kills DreamDaemon - which is a
/// particularly bad way for a memory profiler to answer the question.
unsafe fn with_census(
	full: bool,
	body: impl FnOnce(&census::Census) -> Result<String, String>,
) -> String {
	match body(&refresh(full)) {
		Ok(text) => text,
		Err(err) => format!("census failed: {err}\n"),
	}
}

/// [`with_census`] for the JSON exports: the failure arm renders an error
/// envelope instead of prose.
///
/// The text exports hand a bare sentence back on failure, which is fine for a
/// human and fatal for `json_decode` - a caller cannot tell "an error" from
/// "not JSON at all". Every export in the `*_json` family returns a decodable
/// object on every path, including this one.
///
/// # Safety
/// Same contract as [`refresh`].
unsafe fn with_census_json(
	kind: &'static str,
	body: impl FnOnce(&census::Census) -> Result<String, String>,
) -> String {
	match body(&refresh(kind == "census")) {
		Ok(text) => text,
		Err(err) => json::error(kind, &format!("census failed: {err}")),
	}
}

/// The list table size every per-list array is keyed off. Taken from the walk's
/// own stats rather than re-read from BYOND, so the arrays and the ids that
/// index them cannot disagree.
fn list_slots(census: &census::Census) -> usize {
	census.table(HolderKind::List).table_count
}

/// Owner paths for a census, or why this world does not get any.
///
/// Every export that renders owner attribution goes through here, so the
/// truncation check cannot be forgotten at one call site out of seven. Refusing
/// rather than rendering what survived is the point: `resolve_owner_paths`
/// labels each list with the first edge that reaches it, so a truncated edge
/// list does not report *fewer* owners, it reports *different* ones - and a
/// confidently wrong owner path is the exact thing this tool exists to not
/// produce.
///
/// Returns the reason bare, with no claim about what it costs. What a caller
/// loses differs - `memprofile_census` drops two sections of six and renders
/// the rest, `memprofile_lists` has nothing left to show - so each frames it.
fn owner_paths(census: &census::Census) -> Result<owners::OwnerPaths<'_>, String> {
	if census.owner_edges_truncated {
		// Reported against what still had to be kept, not against
		// `owner_edges_seen`. The census throws away every named-root reference
		// after the first one per list (`CensusVisitor::is_duplicate_root`), so
		// on a real world `seen` runs far ahead of what attribution actually
		// needs - quoting it here would tell a caller they are ten times
		// further over the ceiling than they are.
		return Err(format!(
			"owner attribution ran out of room at {} stored list references ({} of {} seen were \
			 duplicate holders and cost nothing)",
			census.owner_edges.len(),
			census.owner_edges_deduped,
			census.owner_edges_seen,
		));
	}
	// A short inventory disqualifies the same two sections for a different
	// reason: the rows are missing outright, so every total over them - bytes,
	// orphan counts, retained attribution - is a floor presented as a figure.
	if census.lists_truncated {
		return Err(format!(
			"the list inventory did not fit in memory and stops at {} lists",
			census.lists.live()
		));
	}
	owners::resolve_owner_paths(&census.owner_edges, list_slots(census))
}

/// Row cap for `memprofile_lists()` with no explicit count: the top 500 by
/// bytes, printed straight back to DM. A real world runs to millions of lists,
/// so this has to stay small enough that DM ever sees the string -
/// `MAX_STRING_LIST_ROWS` is the ceiling for a caller-chosen count in the same
/// no-file case.
const DEFAULT_LIST_ROWS: usize = 500;

/// Ceiling on an explicit row count when no file path is given. The rendered
/// report still has to fit in one `CString` DM can read back, so this bounds
/// that string's size regardless of what the caller asked for. Streaming to a
/// file has no such ceiling - see [`write_lists_to_file`]. Chosen as a
/// text-size budget (roughly a few hundred bytes per row, so tens of MB here),
/// not a round number - see [`MAX_JSON_LIST_ROWS`] for the same budget applied
/// to the bulkier JSON format.
const MAX_STRING_LIST_ROWS: usize = 25_000;

/// The same text-size budget as [`MAX_STRING_LIST_ROWS`], applied to
/// `memprofile_lists_json`. Lower in row count because a JSON row carries its
/// own key names and quoted numbers - roughly three times the tab format per
/// list - so this is the same byte ceiling, not a smaller one. Writing to a
/// file has no ceiling on either path.
const MAX_JSON_LIST_ROWS: usize = 8_000;

// Both no-file ceilings have to stay inside the ranking ceiling, or the reports
// they bound stop being ranked at all.
//
// This is the one guard on a genuinely invisible reversion.
// `MAX_STRING_LIST_ROWS` was 100,000 not long ago, and raising it back reads
// like a change to how long a string DM gets handed - but above
// `RANKED_ROW_CEILING` `top_lists` switches to the dump contract, and the
// report keeps printing the right number of real rows in list-id order instead
// of biggest-first. Nothing else would fail.
//
// Module level rather than `const { assert!(..) }` inside a test, which only
// fires only in test builds - the sibling assertion on these two constants
// lives in the test module and would not catch this on a release build.
const _: () = assert!(MAX_STRING_LIST_ROWS <= report::RANKED_ROW_CEILING);
const _: () = assert!(MAX_JSON_LIST_ROWS <= report::RANKED_ROW_CEILING);

/// Read `argv[0..argc]` as UTF-8, lossily. BYOND strings are not guaranteed
/// valid UTF-8, and a mangled argument should fail to parse as a row count
/// rather than panic mid-FFI-call.
unsafe fn dm_args(argc: c_int, argv: *const *const c_char) -> Vec<String> {
	if argv.is_null() || argc <= 0 {
		return Vec::new();
	}
	(0..argc as usize)
		.map(|i| {
			let ptr = *argv.add(i);
			if ptr.is_null() {
				String::new()
			} else {
				CStr::from_ptr(ptr).to_string_lossy().into_owned()
			}
		})
		.collect()
}

/// Which export is parsing, so the `"all"` refusal names a proc the caller can
/// actually run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ListsCaller {
	proc: &'static str,
	example_path: &'static str,
}

const TEXT_LISTS_CALLER: ListsCaller = ListsCaller {
	proc: "memprofile_lists",
	example_path: "data/lists.txt",
};

const JSON_LISTS_CALLER: ListsCaller = ListsCaller {
	proc: "memprofile_lists_json",
	example_path: "data/lists.jsonl",
};

/// `memprofile_lists`'s argument grammar: `(row_limit, output_path)`.
///
/// - No arguments (or an empty first one): [`DEFAULT_LIST_ROWS`], returned to
///   DM.
/// - A number: that many rows. Clamped to [`MAX_STRING_LIST_ROWS`] when no path
///   is given, since that copy has to fit in one `CString`; a file target has
///   no such ceiling, so an explicit count is honoured as-is there.
/// - `"all"`: every list. Refused without a path - that combination is exactly
///   the multi-million-row allocation the rest of this fix exists to remove, so
///   it fails loudly rather than being silently clamped into
///   [`MAX_STRING_LIST_ROWS`] rows the caller did not ask for.
///
/// A free function taking `&[&str]` rather than the raw FFI arguments, so the
/// grammar is testable without a live BYOND.
///
/// `max_string_rows` is the ceiling for the no-file case, which differs by
/// output format - see [`MAX_JSON_LIST_ROWS`]. `caller` names the proc and the
/// file extension in the error, since both exports share this grammar and
/// telling a JSON caller to go run the text proc would be actively unhelpful.
fn parse_list_args<'a>(
	args: &[&'a str],
	max_string_rows: usize,
	caller: ListsCaller,
) -> Result<(usize, Option<&'a str>), String> {
	let path = args.get(1).copied().filter(|p| !p.is_empty());
	let limit = match args.first() {
		None | Some(&"") => DEFAULT_LIST_ROWS,
		Some(&"all") => {
			if path.is_none() {
				return Err(format!(
					"{proc}(\"all\") needs a file to write to - call {proc}(\"all\", \
					 \"{example}\") instead",
					proc = caller.proc,
					example = caller.example_path,
				));
			}
			usize::MAX
		}
		Some(n) => {
			let rows: usize = n
				.parse()
				.map_err(|_| format!("'{n}' is not a row count or \"all\""))?;
			if path.is_none() {
				rows.min(max_string_rows)
			} else {
				rows
			}
		}
	};
	Ok((limit, path))
}

/// The one path argument `memprofile_census_json` takes.
///
/// `call_ext()` pads missing trailing arguments with empty strings rather than
/// omitting them, so an empty string means "no path" - the same rule
/// [`parse_list_args`] applies, spelled out here because this path does not go
/// through it and `File::create("")` fails in a much less helpful way.
fn parse_path_arg<'a>(args: &[&'a str]) -> Option<&'a str> {
	args.first().copied().filter(|p| !p.is_empty())
}

/// Write the lists section straight to a file instead of through DM's return
/// value. Peak memory is the writer's buffer, not the rendered report, so this
/// is the path for a world too big to hand back as a string at all - see
/// [`report::write_lists`].
///
/// # Safety
/// Same contract as [`refresh`]: called from a DM export, so BYOND is
/// quiescent and on its own thread.
unsafe fn write_lists_to_file(path: &str, limit: usize) -> String {
	let census = refresh(false);
	let result = (|| {
		let paths = owner_paths(&census)?;
		let retained = retained::attribute(&census.lists, &paths, Sizing::True)?;
		to_file(path, |out| {
			report::write_lists(out, &census, &paths, &retained, &LIVE, Sizing::True, limit)
				.map(|()| census.lists.live().min(limit))
		})
	})();
	match result {
		Ok(shown) => format!("wrote {shown} of {} lists to {path}\n", census.lists.live()),
		Err(err) => format!("{err}\n"),
	}
}

/// Run `body` against a buffered writer on `path`, flushing before it closes.
///
/// The explicit flush is load-bearing: `BufWriter::drop` flushes too, but it
/// swallows the error, so a full disk on the last partial buffer would report
/// success on a truncated file. That is exactly the "a missed table looks like
/// a correct scan" failure this whole crate exists to avoid. Flushing here
/// makes the drop's flush a no-op, so this is not a double report.
fn to_file<T>(
	path: &str,
	body: impl FnOnce(&mut std::io::BufWriter<std::fs::File>) -> std::io::Result<T>,
) -> Result<T, String> {
	let file =
		std::fs::File::create(path).map_err(|err| format!("could not create {path}: {err}"))?;
	let mut out = std::io::BufWriter::new(file);
	let value = body(&mut out).map_err(|err| format!("writing {path}: {err}"))?;
	out.flush()
		.map_err(|err| format!("flushing {path}: {err}"))?;
	Ok(value)
}

/// A JSONL dump's receipt, or an error envelope if it did not finish.
///
/// `total` is what existed to write, so a caller can tell a complete dump from
/// one an explicit row count cut short - see [`json::Receipt`].
fn dump_receipt(kind: &'static str, path: &str, total: u64, rows: Result<u64, String>) -> String {
	match rows {
		Ok(rows) => json::ok(kind, json::Receipt::new(path, rows, total)),
		Err(err) => json::error(kind, &err),
	}
}

// ---------- DM exports -----------------------------------------------------

// call_ext("byond_memprofile.dll", "memprofile_init")()
// Resolves every byondcore address. Empty string on success, error otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn memprofile_init(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	logging::set_target("byond_memprofile");
	let err = symbols::init_with(symbols::ExtraCatalog::Census).err();
	match &err {
		Some(err) => debug_line!("init failed: {err}"),
		None => {
			appearances::init();
			debug_line!("init ok on build {}", symbols::get().build);
		}
	}
	byond_return(err)
}

// call_ext("byond_memprofile.dll", "memprofile_census")()
// Full report: typepath breakdown, lists with owners, var histogram, retained
// size. Expensive - it walks the entire heap.
#[unsafe(no_mangle)]
pub extern "C" fn memprofile_census(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	if let Err(err) = ready() {
		return byond_return(Some(err));
	}
	let text = unsafe {
		with_census(true, |census| {
			// A world too big to trace list owners still needs the independent
			// totals.
			let attributed = owner_paths(census).and_then(|paths| {
				let retained = retained::attribute(&census.lists, &paths, Sizing::True)?;
				Ok((paths, retained))
			});
			Ok(match attributed {
				Ok((paths, retained)) => {
					report::format_full(census, &paths, &retained, &LIVE, Sizing::True)
				}
				Err(reason) => report::format_without_owners(census, &reason, &LIVE, Sizing::True),
			})
		})
	};
	byond_return(Some(text))
}

/// call_ext("byond_memprofile.dll", "memprofile_lists")()
/// call_ext("byond_memprofile.dll", "memprofile_lists")(row_count_or_"all")
/// call_ext("byond_memprofile.dll", "memprofile_lists")(row_count_or_"all",
/// output_path)
///
/// Just the lists-with-owners section - the part people actually want. Top 500
/// by default; pass a number to see more, or "all" plus a path to dump every
/// list to a file - see [`parse_list_args`].
///
/// # Safety
/// Called from DM's `call_ext()`, which guarantees `argv` is either null or
/// points at `argc` valid, null-terminated C strings - the same trust every
/// other export here places in BYOND. Unlike its siblings this one actually
/// reads `argv`, so it is the one export in this file that has to say so.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memprofile_lists(
	argc: c_int,
	argv: *const *const c_char,
) -> *const c_char {
	if let Err(err) = ready() {
		return byond_return(Some(err));
	}
	let args = unsafe { dm_args(argc, argv) };
	let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
	let (limit, path) = match parse_list_args(&arg_refs, MAX_STRING_LIST_ROWS, TEXT_LISTS_CALLER) {
		Ok(parsed) => parsed,
		Err(err) => return byond_return(Some(err)),
	};
	let text = match path {
		Some(path) => unsafe { write_lists_to_file(path, limit) },
		None => unsafe {
			with_census(false, |census| {
				let paths = owner_paths(census)?;
				let retained = retained::attribute(&census.lists, &paths, Sizing::True)?;
				Ok(report::format_lists(
					census,
					&paths,
					&retained,
					&LIVE,
					Sizing::True,
					limit,
				))
			})
		},
	};
	byond_return(Some(text))
}

// call_ext("byond_memprofile.dll", "memprofile_var_histogram")()
// Which var names cost the most VarArrayEntry rows. Directly actionable: a var
// on /atom set on every atom is a concrete thing to go delete.
#[unsafe(no_mangle)]
pub extern "C" fn memprofile_var_histogram(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	if let Err(err) = ready() {
		return byond_return(Some(err));
	}
	let text = unsafe {
		with_census(false, |census| {
			Ok(report::format_var_histogram(
				census,
				&LIVE,
				report::DEFAULT_LIMIT,
			))
		})
	};
	byond_return(Some(text))
}

// call_ext("byond_memprofile.dll", "memprofile_diff")()
// What moved since the last census. The first call has nothing to compare to.
// Shares one baseline with `memprofile_diff_json` - either export records a new
// one, so calling both back to back leaves the second with nothing to report.
// See `snapshot::PREVIOUS`.
#[unsafe(no_mangle)]
pub extern "C" fn memprofile_diff(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	if let Err(err) = ready() {
		return byond_return(Some(err));
	}
	let text = unsafe {
		with_census(false, |census| {
			Ok(match snapshot::record(census, Sizing::True)? {
				Some(diff) => report::format_diff(&diff, &LIVE, report::DEFAULT_LIMIT),
				None => "baseline recorded - call again to see what moved\n".to_string(),
			})
		})
	};
	byond_return(Some(text))
}

// call_ext("byond_memprofile.dll", "memprofile_byond_compat")()
// This crate's `objects` section next to BYOND's own, for diffing. If the rows
// disagree, the walk is missing a table - without this export a missed table
// looks exactly like a correct scan. Five rows always, plus a sixth for alists
// on a world holding any; BYOND omits that row at a zero count and so does
// `compat::objects_section`.
#[unsafe(no_mangle)]
pub extern "C" fn memprofile_byond_compat(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	if let Err(err) = ready() {
		return byond_return(Some(err));
	}
	let text = unsafe {
		with_census(false, |census| {
			let mut out = String::from("=== byond_memprofile ===\n");
			out.push_str(&compat::format_objects_section(census));
			out.push_str("\n=== byondcore GetServerMemUsage ===\n");
			match compat::byond_report::read() {
				Some(report) => out.push_str(&report),
				None => out.push_str("# unavailable: BYOND's report symbols did not resolve\n"),
			}
			Ok(out)
		})
	};
	byond_return(Some(text))
}

// ---------- DM exports, JSON -----------------------------------------------
//
// One family, one envelope: every export below returns a decodable object on
// every path, errors included. See `json` for the shape and for why byte counts
// and ids come back as strings.

/// call_ext("byond_memprofile.dll", "memprofile_census_json")()
/// call_ext("byond_memprofile.dll", "memprofile_census_json")(output_path)
///
/// The full census, structured. With no path the report is capped at
/// [`json::Limits::summary`] and handed back for `json_decode`. With one it is
/// streamed uncapped to a JSONL file and the caller gets a receipt - a real
/// world's full census does not fit in a `CString`, and a single JSON object
/// that size cannot be read back without holding all of it in memory.
///
/// # Safety
/// Same contract as [`memprofile_lists`]: `call_ext()` guarantees `argv` is
/// null or points at `argc` valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memprofile_census_json(
	argc: c_int,
	argv: *const *const c_char,
) -> *const c_char {
	if let Err(err) = ready() {
		return byond_return(Some(json::error("census", &err)));
	}
	let args = unsafe { dm_args(argc, argv) };
	let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
	let text = match parse_path_arg(&arg_refs) {
		Some(path) => unsafe { dump_census_to_file(path) },
		None => unsafe {
			with_census_json("census", |census| {
				// Keep the same partial report as the text census on large
				// worlds.
				let attributed = owner_paths(census).and_then(|paths| {
					let retained = retained::attribute(&census.lists, &paths, Sizing::True)?;
					Ok((paths, retained))
				});
				Ok(match attributed {
					Ok((paths, retained)) => json::ok(
						"census",
						json::build::census_payload(
							census,
							&paths,
							&retained,
							&LIVE,
							Sizing::True,
							json::Limits::summary(),
						),
					),
					// `ok: true`: this is a partial answer, not a failure, and
					// a consumer that treats it as one throws away the typepath
					// breakdown it did get. `owners_unavailable` is the flag.
					Err(reason) => json::ok(
						"census",
						json::build::census_payload_without_owners(
							census,
							&reason,
							&LIVE,
							Sizing::True,
							json::Limits::summary(),
						),
					),
				})
			})
		},
	};
	byond_return(Some(text))
}

/// call_ext("byond_memprofile.dll", "memprofile_lists_json")()
/// call_ext("byond_memprofile.dll",
/// "memprofile_lists_json")(row_count_or_"all") call_ext("byond_memprofile.dll"
/// , "memprofile_lists_json")(row_count_or_"all", output_path)
///
/// [`memprofile_lists`] with a contract. Same argument grammar, a lower
/// no-file ceiling ([`MAX_JSON_LIST_ROWS`]), and JSONL rather than one object
/// when a path is given.
///
/// # Safety
/// Same contract as [`memprofile_lists`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memprofile_lists_json(
	argc: c_int,
	argv: *const *const c_char,
) -> *const c_char {
	if let Err(err) = ready() {
		return byond_return(Some(json::error("lists", &err)));
	}
	let args = unsafe { dm_args(argc, argv) };
	let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
	let (limit, path) = match parse_list_args(&arg_refs, MAX_JSON_LIST_ROWS, JSON_LISTS_CALLER) {
		Ok(parsed) => parsed,
		Err(err) => return byond_return(Some(json::error("lists", &err))),
	};
	let text = match path {
		Some(path) => unsafe { dump_lists_to_file(path, limit) },
		None => unsafe {
			with_census_json("lists", |census| {
				let paths = owner_paths(census)?;
				// The grouped view is the whole reason this pass runs here:
				// rolling up the capped page of rows below would answer a
				// different question. Fails the capture rather than
				// degrading, same as `resolve_owner_paths` above - its
				// dense array is the larger of the two, so anything that
				// fits it fits this.
				let retained = retained::attribute(&census.lists, &paths, Sizing::True)?;
				Ok(json::ok(
					"lists",
					json::build::lists_payload(
						census,
						&paths,
						&retained,
						&LIVE,
						Sizing::True,
						limit,
					),
				))
			})
		},
	};
	byond_return(Some(text))
}

// call_ext("byond_memprofile.dll", "memprofile_var_histogram_json")()
#[unsafe(no_mangle)]
pub extern "C" fn memprofile_var_histogram_json(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	if let Err(err) = ready() {
		return byond_return(Some(json::error("var_histogram", &err)));
	}
	let text = unsafe {
		with_census_json("var_histogram", |census| {
			Ok(json::ok(
				"var_histogram",
				json::build::vars_payload(census, &LIVE, report::DEFAULT_LIMIT),
			))
		})
	};
	byond_return(Some(text))
}

// call_ext("byond_memprofile.dll", "memprofile_diff_json")()
// Shares one baseline with `memprofile_diff` - either export records a new one.
#[unsafe(no_mangle)]
pub extern "C" fn memprofile_diff_json(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	if let Err(err) = ready() {
		return byond_return(Some(json::error("diff", &err)));
	}
	let text = unsafe {
		with_census_json("diff", |census| {
			let diff = snapshot::record(census, Sizing::True)?;
			Ok(json::ok(
				"diff",
				json::build::diff_payload(diff.as_ref(), &LIVE, report::DEFAULT_LIMIT),
			))
		})
	};
	byond_return(Some(text))
}

// call_ext("byond_memprofile.dll", "memprofile_byond_compat_json")()
// This crate's `objects` rows, structured, next to BYOND's own report - which
// stays the prose it is, because this export exists to diff against it. Five
// rows, or six where the world holds a live alist.
#[unsafe(no_mangle)]
pub extern "C" fn memprofile_byond_compat_json(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	if let Err(err) = ready() {
		return byond_return(Some(json::error("byond_compat", &err)));
	}
	let text = unsafe {
		with_census_json("byond_compat", |census| {
			let byond_raw = compat::byond_report::read();
			Ok(json::ok(
				"byond_compat",
				json::build::compat_payload(census, byond_raw),
			))
		})
	};
	byond_return(Some(text))
}

/// Stream the whole census to a JSONL file.
///
/// # Safety
/// Same contract as [`refresh`].
unsafe fn dump_census_to_file(path: &str) -> String {
	let census = refresh(true);
	let rows = (|| {
		let paths = owner_paths(&census)?;
		let retained = retained::attribute(&census.lists, &paths, Sizing::True)?;
		to_file(path, |out| {
			json::build::dump_census(out, &census, &paths, &retained, &LIVE, Sizing::True)
		})
	})();
	// A census dump is uncapped by construction, so every row it could write it
	// did - `total` is the write count rather than a separate tally.
	let total = rows.as_ref().copied().unwrap_or(0);
	dump_receipt("census", path, total, rows)
}

/// Stream the lists section to a JSONL file.
///
/// # Safety
/// Same contract as [`refresh`].
unsafe fn dump_lists_to_file(path: &str, limit: usize) -> String {
	let census = refresh(false);
	let rows = (|| {
		let paths = owner_paths(&census)?;
		let retained = retained::attribute(&census.lists, &paths, Sizing::True)?;
		to_file(path, |out| {
			json::build::dump_lists(out, &census, &paths, &retained, &LIVE, Sizing::True, limit)
		})
	})();
	// A path lifts the string ceiling but honours an explicit row count, so
	// this dump can genuinely be short - `wrote 2000 of 41822`, same as the
	// text path reports. Without the total the receipt would read as a
	// complete file.
	dump_receipt("lists", path, census.lists.live() as u64, rows)
}

// call_ext("byond_memprofile.dll", "memprofile_base_sizes_json")()
// What one row of each kind costs, so a byte column is legible without anyone
// retyping this crate's constants on the DM side. Static per-init like the
// coverage report, so read it once - the only build-dependent entry is the
// client, and the build cannot change under a running server.
#[unsafe(no_mangle)]
pub extern "C" fn memprofile_base_sizes_json(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	if let Err(err) = ready() {
		return byond_return(Some(json::error("base_sizes", &err)));
	}
	byond_return(Some(json::ok(
		"base_sizes",
		json::build::base_sizes_payload(symbols::get().build),
	)))
}

// call_ext("byond_memprofile.dll", "memprofile_get_coverage")()
// Which tables this build supports, as JSON. Static per-init, so read it once.
// Predates the `ok`/`kind` envelope above and keeps its own shape - the DM shim
// and the README already document those keys.
#[unsafe(no_mangle)]
pub extern "C" fn memprofile_get_coverage(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	byond_return(symbols::coverage_json())
}

// call_ext("byond_memprofile.dll", "memprofile_get_debug")()
#[unsafe(no_mangle)]
pub extern "C" fn memprofile_get_debug(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	byond_return(logging::drain())
}

// call_ext("byond_memprofile.dll", "memprofile_clear")()
// Forgets the diff baseline, the debug buffer, and the last returned report -
// otherwise a multi-MB report string stays pinned in the DLL until the next
// call overwrites it.
#[unsafe(no_mangle)]
pub extern "C" fn memprofile_clear(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	snapshot::clear();
	logging::clear();
	RETURN_BUF.with(|cell| *cell.borrow_mut() = CString::default());
	&EMPTY
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn no_arguments_gives_the_default_row_cap_and_no_file() {
		assert_eq!(
			parse_list_args(&[], MAX_STRING_LIST_ROWS, TEXT_LISTS_CALLER),
			Ok((DEFAULT_LIST_ROWS, None))
		);
	}

	#[test]
	fn an_empty_first_argument_is_treated_as_absent() {
		// DM's `call_ext()` pads missing trailing arguments with empty strings
		// rather than omitting them, so this is the shape a caller who only
		// wants to pass a path actually sends.
		assert_eq!(
			parse_list_args(
				&["", "data/lists.txt"],
				MAX_STRING_LIST_ROWS,
				TEXT_LISTS_CALLER
			),
			Ok((DEFAULT_LIST_ROWS, Some("data/lists.txt")))
		);
	}

	#[test]
	fn a_number_with_no_path_is_honoured_and_clamped() {
		assert_eq!(
			parse_list_args(&["2000"], MAX_STRING_LIST_ROWS, TEXT_LISTS_CALLER),
			Ok((2000, None))
		);
		assert_eq!(
			parse_list_args(&["999999999"], MAX_STRING_LIST_ROWS, TEXT_LISTS_CALLER),
			Ok((MAX_STRING_LIST_ROWS, None)),
			"has to fit in one CString, so an absurd count is clamped rather than trusted"
		);
	}

	#[test]
	fn a_number_with_a_path_is_never_clamped() {
		// The clamp exists only because the no-path case has to fit in one
		// `CString`. A file has no such ceiling.
		assert_eq!(
			parse_list_args(
				&["999999999", "data/lists.txt"],
				MAX_STRING_LIST_ROWS,
				TEXT_LISTS_CALLER
			),
			Ok((999_999_999, Some("data/lists.txt")))
		);
	}

	#[test]
	fn all_without_a_path_is_refused() {
		let err = parse_list_args(&["all"], MAX_STRING_LIST_ROWS, TEXT_LISTS_CALLER)
			.expect_err("this is the OOM this fix removes");
		assert!(err.contains("needs a file"), "got {err}");
	}

	#[test]
	fn all_with_a_path_dumps_everything() {
		assert_eq!(
			parse_list_args(
				&["all", "data/lists.txt"],
				MAX_STRING_LIST_ROWS,
				TEXT_LISTS_CALLER
			),
			Ok((usize::MAX, Some("data/lists.txt")))
		);
	}

	#[test]
	fn a_non_numeric_first_argument_is_a_clear_error_not_a_panic() {
		let err = parse_list_args(&["potato"], MAX_STRING_LIST_ROWS, TEXT_LISTS_CALLER)
			.expect_err("not a number or \"all\"");
		assert!(err.contains("potato"), "got {err}");
	}

	#[test]
	fn the_json_ceiling_is_lower_than_the_text_one() {
		// A JSON row is roughly three times the tab format, and both ceilings
		// exist to bound the same `CString`.
		assert_eq!(
			parse_list_args(&["999999999"], MAX_JSON_LIST_ROWS, JSON_LISTS_CALLER),
			Ok((MAX_JSON_LIST_ROWS, None))
		);
		const { assert!(MAX_JSON_LIST_ROWS < MAX_STRING_LIST_ROWS) };
	}

	#[test]
	fn the_all_refusal_names_the_proc_the_caller_actually_ran() {
		// One grammar, two exports. Telling a JSON caller to go run the text
		// proc and write a .txt would be worse than no message.
		let text = parse_list_args(&["all"], MAX_STRING_LIST_ROWS, TEXT_LISTS_CALLER)
			.expect_err("needs a file");
		assert!(
			text.contains("memprofile_lists(\"all\", \"data/lists.txt\")"),
			"got {text}"
		);

		let json = parse_list_args(&["all"], MAX_JSON_LIST_ROWS, JSON_LISTS_CALLER)
			.expect_err("needs a file");
		assert!(
			json.contains("memprofile_lists_json(\"all\", \"data/lists.jsonl\")"),
			"got {json}"
		);
	}

	#[test]
	fn an_empty_path_argument_means_no_path() {
		// `call_ext()` pads missing trailing arguments with empty strings
		// rather than omitting them, so this is the shape
		// `memprofile_census_json()` with no path actually arrives as.
		// Without the filter it would try to `File::create("")`.
		assert_eq!(parse_path_arg(&[]), None);
		assert_eq!(parse_path_arg(&[""]), None);
		assert_eq!(
			parse_path_arg(&["data/census.jsonl"]),
			Some("data/census.jsonl")
		);
	}
}
