//! Reproduce `GetServerMemUsage`'s `objects` section, so the walk can be
//! proved against BYOND's own arithmetic.
//!
//! This is the correctness harness for everything else in the crate. Without
//! it, a table the walk never visits looks exactly like a correct scan - the
//! numbers are just smaller, and nothing says so.
//!
//! # Why only the `objects` section
//!
//! The census walks all the `objects` tables (mobs, objs, datums, images,
//! lists and alists) over globals `byond_scan` resolves. That makes a match
//! a real statement about the census.
//!
//! The other sections need tables the census skips, including `byond_miscs`
//! for prototypes and `proc_queue_head` for procs.
//! BYOND's prototype section charges only 28 bytes per live appearance on
//! 516.1687.
//! The census measures space reserved for full records instead.
//!
//! # Formula evidence, not the runtime support gate
//!
//! Runtime census support is separately bounded by the platform catalogs; see
//! the crate README. The formula observations below do not widen that gate.
//!
//! Windows 516.1669..=1687 and Linux 516.1659..=1687. Within each platform the
//! formulas are byte-identical at both endpoints; only addresses move. The two
//! platforms do **not** agree - Linux charges an obj 168 and a mob 200 against
//! Windows's 172 and 204 - which is exactly why the rows are built from
//! [`crate::bytes`] rather than from literals here.

use byond_heap::walk::HolderKind;

use crate::{
	bytes::{Sizing, TABLE_SLOT_BYTES},
	census::Census,
};

/// One row of BYOND's `objects` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompatRow {
	/// The label BYOND prints, so rows line up when diffed.
	pub label: &'static str,
	pub bytes: u64,
	/// Live instances. BYOND counts non-null slots, not table capacity.
	pub count: u64,
}

/// The five or six rows, in BYOND's emission order.
///
/// Each opens with the `4 * table_count` pointer-array prefix - that is real
/// under both sizing policies, the array genuinely is allocated - then adds the
/// per-instance terms.
///
/// `alists` is BYOND's own **conditional** row - `get_instance_mem_stats` only
/// emits it when the count is non-zero - so this only pushes a sixth row when
/// the census actually found a live alist.
/// An alist-free world must produce exactly five rows, or the diff finds a
/// phantom mismatch that has nothing to do with the walk being wrong.
#[must_use]
pub fn objects_section(census: &Census) -> Vec<CompatRow> {
	let instance_row = |label, kind: HolderKind| {
		let totals = census.by_kind.get(&kind).copied().unwrap_or_default();
		CompatRow {
			label,
			bytes: TABLE_SLOT_BYTES * census.table(kind).table_count as u64 + totals.self_bytes,
			count: totals.count,
		}
	};

	let mut rows = vec![
		instance_row("mobs", HolderKind::AtomB),
		instance_row("objs", HolderKind::AtomA),
		instance_row("datums", HolderKind::Datum),
		instance_row("images", HolderKind::Image),
		CompatRow {
			label: "lists",
			bytes: TABLE_SLOT_BYTES * census.table(HolderKind::List).table_count as u64
				+ census.list_bytes(Sizing::ByondCompat),
			count: census.lists.live() as u64,
		},
	];

	let alist_records = census.table(HolderKind::Alist).live_objects as u64;
	if alist_records > 0 {
		rows.push(CompatRow {
			label: "alists",
			bytes: TABLE_SLOT_BYTES * census.table(HolderKind::Alist).table_count as u64
				+ census.alist_record_bytes()
				+ census.alist_tree_bytes(Sizing::ByondCompat),
			count: alist_records,
		});
	}
	rows
}

/// Render the rows the way `build_mem_usage_string` does, so the output can be
/// diffed against BYOND's line for line.
///
/// Byte counts are printed raw rather than through BYOND's `format_bytes_human`
/// - "3.32 KB" rounds away exactly the disagreement this export exists to find.
#[must_use]
pub fn format_objects_section(census: &Census) -> String {
	let mut out = String::from("objects:\n");
	for row in objects_section(census) {
		out.push_str(&format!(
			"\t{}: {} B ({})\n",
			row.label, row.bytes, row.count
		));
	}
	out
}

/// Reading BYOND's own `GetServerMemUsage` for comparison.
///
/// Three exported symbols, resolved by name. They live here as private
/// [`byond_scan::Recipe`] literals rather than in `byond_catalog`:
/// appending to that catalog is a **compile error in `datum_refscanner`**,
/// which asserts the catalog is exactly its own list. Export lookup either
/// finds the mangled name or does not, so unlike a signature scan there is no
/// silent-failure mode that would need `verify_recipes` coverage.
#[cfg(any(target_os = "windows", target_os = "linux"))]
pub mod byond_report {
	use std::{
		ffi::{CStr, c_char},
		sync::OnceLock,
	};

	use byond_scan::{Anchor, Extract, Module, Recipe, VersionRange, resolve_recipe};

	/// BYOND's `DMString` is one `char*`. Confirmed against
	/// `byond-memorystats`, the reference implementation, and again on Linux
	/// where the
	/// destructor decrements a refcount at `data[-4]` and frees `data - 8`.
	#[repr(C)]
	struct DMString {
		data: *mut c_char,
	}

	/// MSVC passes `this` in ECX; the Itanium ABI GCC uses on i386 passes it as
	/// an ordinary first stack argument, caller-cleaned. Both Linux bodies are
	/// literally `mov eax, [esp+4]` and out.
	#[cfg(target_os = "windows")]
	type DmStringCtor = unsafe extern "thiscall" fn(this: *mut DMString) -> *mut DMString;
	#[cfg(target_os = "windows")]
	type DmStringDtor = unsafe extern "thiscall" fn(this: *mut DMString);
	#[cfg(target_os = "linux")]
	type DmStringCtor = unsafe extern "C" fn(this: *mut DMString) -> *mut DMString;
	#[cfg(target_os = "linux")]
	type DmStringDtor = unsafe extern "C" fn(this: *mut DMString);

	/// `stdcall` on **both** platforms, and for the same reason rather than by
	/// coincidence: the function returns a `DMString` by value, so it takes a
	/// hidden out-pointer that the callee pops. Windows spells that
	/// `__thiscall` + sret and Linux spells it i386 System V sret, but the
	/// machine code is identical either way - one stack argument in,
	/// `retn 4` out - and `this` is never read, so it need not be pushed.
	///
	/// This is the one place a `extern "C"` declaration would be actively
	/// dangerous rather than merely wrong: the caller would pop the argument
	/// the callee already popped and unwind 4 bytes too far.
	type GetServerMemUsage = unsafe extern "stdcall" fn(out: *mut DMString);

	/// Exported under different manglings, resolved the same way. Linux uses
	/// the `C1`/`D2` aliases because those are the ones `libbyond.so` actually
	/// puts in `.dynsym` - `C2`/`D1` name the same addresses but are local
	/// symbols there, so `dlsym` would miss them. Checked on 516.1659 and
	/// 516.1681.
	#[cfg(target_os = "windows")]
	const NAMES: [&CStr; 3] = [
		c"??0DMString@@QAE@XZ",
		c"??1DMString@@QAE@XZ",
		c"?GetServerMemUsage@DungServer@@QAE?AUDMString@@XZ",
	];
	#[cfg(target_os = "linux")]
	const NAMES: [&CStr; 3] = [
		c"_ZN8DMStringC1Ev",
		c"_ZN8DMStringD2Ev",
		c"_ZN10DungServer17GetServerMemUsageEv",
	];

	const RECIPES: &[Recipe] = &[
		Recipe {
			name: "dmstring_ctor",
			versions: VersionRange::ALL,
			anchor: Anchor::Export(NAMES[0]),
			hops: &[],
			extract: Extract::Entry,
		},
		Recipe {
			name: "dmstring_dtor",
			versions: VersionRange::ALL,
			anchor: Anchor::Export(NAMES[1]),
			hops: &[],
			extract: Extract::Entry,
		},
		Recipe {
			name: "get_server_mem_usage",
			versions: VersionRange::ALL,
			anchor: Anchor::Export(NAMES[2]),
			hops: &[],
			extract: Extract::Entry,
		},
	];

	struct Resolved {
		ctor: usize,
		dtor: usize,
		report: usize,
	}

	static RESOLVED: OnceLock<Option<Resolved>> = OnceLock::new();

	fn resolved() -> Option<&'static Resolved> {
		RESOLVED
			.get_or_init(|| {
				let module = Module::current().ok()?;
				let mut found = [0usize; 3];
				for (slot, recipe) in found.iter_mut().zip(RECIPES) {
					*slot = resolve_recipe(&module, recipe, |_| None).ok()?;
				}
				Some(Resolved {
					ctor: found[0],
					dtor: found[1],
					report: found[2],
				})
			})
			.as_ref()
	}

	/// Call BYOND's own memory report and return it verbatim.
	///
	/// `None` when any of the three symbols is missing, which is the honest
	/// answer - a fabricated report would defeat the point of diffing.
	///
	/// # Safety
	///
	/// Must run on a BYOND thread with the world quiescent. Note the `str`
	/// section of BYOND's report *mutates* state (it lazily fills each
	/// `StringEntry+24` cached length), so this is not a read-only call.
	pub unsafe fn read() -> Option<String> {
		let symbols = resolved()?;
		let ctor: DmStringCtor = std::mem::transmute(symbols.ctor);
		let dtor: DmStringDtor = std::mem::transmute(symbols.dtor);
		let report: GetServerMemUsage = std::mem::transmute(symbols.report);

		let mut out = DMString {
			data: std::ptr::null_mut(),
		};
		ctor(&mut out);
		report(&mut out);
		let text = if out.data.is_null() {
			None
		} else {
			Some(CStr::from_ptr(out.data).to_string_lossy().into_owned())
		};
		// BYOND allocated the buffer, so BYOND frees it. Runs on the null path
		// too - the ctor still built an object.
		dtor(&mut out);
		text
	}
}

/// Anywhere that is neither Windows nor Linux there is no BYOND to ask.
#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub mod byond_report {
	/// Always `None` - see the module note.
	///
	/// # Safety
	/// Trivially safe; the signature matches the real one so callers need no
	/// `cfg`.
	pub unsafe fn read() -> Option<String> {
		None
	}
}

#[cfg(test)]
mod tests {
	use byond_heap::walk::{ListWalkStatus, TableStats};

	use super::*;
	use crate::census::{ListEntry, Lists, TypeTotals};

	fn census_with(
		kinds: &[(HolderKind, u64, u64, usize)],
		lists: Vec<(u32, ListEntry)>,
	) -> Census {
		let mut census = Census::default();
		for (kind, count, self_bytes, table_count) in kinds {
			census.by_kind.insert(*kind, TypeTotals {
				count: *count,
				self_bytes: *self_bytes,
			});
			census.tables.push((*kind, TableStats {
				table_count: *table_count,
				..Default::default()
			}));
		}
		census.lists = Lists::from_entries(1_024, lists);
		census
	}

	fn list(id: u32, allocated: u32, assoc_nodes: u32) -> (u32, ListEntry) {
		(id, ListEntry {
			length: allocated,
			allocated,
			ref_count: 1,
			assoc_nodes,
			capacity_sane: true,
			status: Some(ListWalkStatus::Walked),
		})
	}

	#[test]
	fn every_row_opens_with_the_four_bytes_per_slot_prefix() {
		// Seven of BYOND's twelve cases charge the pointer array before
		// touching an instance. Dropping that prefix was one of the eight
		// errors in the superseded analysis.
		let census = census_with(&[(HolderKind::Datum, 0, 0, 100)], Vec::new());
		let rows = objects_section(&census);
		let datums = rows.iter().find(|r| r.label == "datums").unwrap();
		assert_eq!(datums.bytes, 400, "4 * 100 slots, with no live instances");
		assert_eq!(datums.count, 0);
	}

	#[test]
	fn rows_come_out_in_byonds_emission_order() {
		let rows = objects_section(&Census::default());
		let labels: Vec<&str> = rows.iter().map(|r| r.label).collect();
		assert_eq!(labels, vec!["mobs", "objs", "datums", "images", "lists"]);
	}

	#[test]
	fn alists_is_a_sixth_row_only_when_the_census_found_a_live_one() {
		// BYOND's own row is conditional on a non-zero count - an alist-free
		// world has to produce the same five rows it always did, or the diff
		// reports a mismatch that has nothing to do with the walk.
		let mut empty = Census::default();
		empty.tables.push((HolderKind::Alist, TableStats {
			table_count: 40,
			..Default::default()
		}));
		let labels: Vec<&str> = objects_section(&empty).iter().map(|r| r.label).collect();
		assert_eq!(labels, vec!["mobs", "objs", "datums", "images", "lists"]);

		let mut with_alists = Census::default();
		with_alists.tables.push((HolderKind::Alist, TableStats {
			table_count: 40,
			live_objects: 2,
			..Default::default()
		}));
		with_alists.alist_assoc_nodes = 3;
		let rows = objects_section(&with_alists);
		let labels: Vec<&str> = rows.iter().map(|r| r.label).collect();
		assert_eq!(labels, vec![
			"mobs", "objs", "datums", "images", "lists", "alists"
		]);
		let alists = rows.iter().find(|r| r.label == "alists").unwrap();
		// 4*40 prefix + 8*2 records + 32*3 tree (BYOND's 32-byte compat node)
		assert_eq!(alists.bytes, 160 + 16 + 96);
		assert_eq!(alists.count, 2);
	}

	#[test]
	fn the_list_row_uses_byonds_32_byte_assoc_node() {
		// This is the single term where compat and true bytes diverge, and it
		// is why the compat export exists at all.
		let census = census_with(&[(HolderKind::List, 0, 0, 10)], vec![list(0, 4, 3)]);
		let rows = objects_section(&census);
		let lists = rows.iter().find(|r| r.label == "lists").unwrap();
		// 4*10 prefix + 24 header + 8*4 vector + 32*3 assoc
		assert_eq!(lists.bytes, 40 + 24 + 32 + 96);
		assert_eq!(lists.count, 1);
	}

	#[test]
	fn mobs_and_objs_read_from_their_own_tables_not_a_shared_atom_bucket() {
		// atom_a is objs and atom_b is mobs. Crossing them produces two
		// plausible numbers in the wrong rows, which a diff against BYOND
		// catches and nothing else would.
		let census = census_with(
			&[
				(HolderKind::AtomA, 5, 860, 8),
				(HolderKind::AtomB, 2, 408, 4),
			],
			Vec::new(),
		);
		let rows = objects_section(&census);
		let objs = rows.iter().find(|r| r.label == "objs").unwrap();
		let mobs = rows.iter().find(|r| r.label == "mobs").unwrap();
		assert_eq!((objs.count, objs.bytes), (5, 32 + 860));
		assert_eq!((mobs.count, mobs.bytes), (2, 16 + 408));
	}

	#[test]
	fn the_rendered_section_prints_raw_bytes_so_a_diff_is_exact() {
		let census = census_with(&[(HolderKind::Datum, 1, 28, 2)], Vec::new());
		let text = format_objects_section(&census);
		assert!(text.starts_with("objects:\n"));
		assert!(text.contains("\tdatums: 36 B (1)\n"), "got {text}",);
	}
}
