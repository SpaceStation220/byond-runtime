//! Runtime symbol resolution for the byondcore/libbyond addresses globals.rs
//! needs - a thin driver over `byond_scan`, plus the fallbacks and validators
//! the recipe data alone can't express.
//!
//! The recipe catalog itself lives in `byond_catalog`, so this crate and
//! the `verify_recipes` harness read the same copy instead of two hand-synced
//! ones. Cargo.toml enables only the running target's `catalog-*` feature.
//!
//! Which units a tool treats as required is the *tool's* policy and is not
//! decided here - see [`init`].
//!
//! Each address is resolved one of two ways:
//!   1. A scanned recipe (structured disasm off a uniquely-signaturable named
//!      accessor), exact in-range or separately forward-validated. See
//!      `byond_catalog`.
//!   2. The pinned-build fallback RVA, used *only* when the running build
//!      equals the build those constants were reversed from, and logged loudly.
//!      On any other build a symbol with no recipe resolves to `Unavailable`
//!      rather than to a wrong address, and its unit is skipped.
//!
//! Counts sit adjacent to their table pointer (`ptr + COUNT_DELTA`), so only
//! the base pointers need a recipe or a fallback RVA - see `COUNT_DELTA`.
//!
//! Every unit has a recipe, so the fallback only runs if a recipe fails on the
//! pinned build. Adding a scanned recipe for another symbol is one `Recipe`
//! literal in `byond_catalog` plus wiring its `scanned` key here - see
//! `crates/byond-catalog/README.md`.

// The recipe data itself lives in byond_scan so the verifier harness reads the
// same copy. Cargo.toml enables only this target's `catalog-*` feature, so the
// other platform's catalog isn't even compiled into the cdylib.
#[cfg(target_os = "linux")]
use byond_catalog::linux as catalog;
#[cfg(target_os = "windows")]
use byond_catalog::windows as catalog;
use byond_scan::{
	Module, RecipeApplicability, Register, resolve_recipe_with_trace,
	validation::{
		absolute_reference_count, function_has_value_access, function_references_absolute,
		has_independent_absolute_reference, is_aligned_writable,
		register_displacement_reference_count,
	},
};
#[cfg(any(target_os = "windows", target_os = "linux"))]
use catalog::{CATALOG, CENSUS_CATALOG, COUNT_DELTA};
use std::{
	collections::{HashMap, HashSet},
	sync::OnceLock,
};

const SUPPORTED_VERSION: u32 = 516;

// Build the fallback RVAs and client offsets below were copied from, read off
// verify-recipes' expectation rows for that build.
const PINNED_BUILD: u32 = 1687;

fn delta(base: usize, steps: isize) -> usize {
	(base as isize + steps * COUNT_DELTA) as usize
}

/// The list table is the one table whose count is not simply adjacent.
///
/// Through 516.1685 it sits one slot after the pointer like every other table.
/// On 516.1686 to 1688 it sits two: `get_list_by_id` bounds-checks against
/// ptr+8 there. From 516.1689 it is one slot again. Read off Windows
/// `byondcore.dll` - 1684 `sub_10203F50` compares against 0x430CC0 for a table
/// at 0x430CBC, 1686 `sub_10204290` against 0x430CB4 for a table at 0x430CAC,
/// and 1689 `sub_102047C0` against 0x431CB8 for a table at 0x431CB4. The word
/// in between is an unrelated counter, which 1689 moved to sit after the alist
/// table pointer instead. 1686 also moved the table itself relative to its
/// neighbors, which is why `list_table_ptr` stopped being offset-derived.
///
/// This arithmetic is checked, not just remembered. `byond_scan`'s verify-only
/// `list_table_count` recipe reads the bound out of the field-dispatch window
/// and `verify_recipes` asserts it against a spelled-out address per build, and
/// `list_count_matches_the_recorded_address` below holds this function to those
/// same addresses.
///
/// Linux is deliberately left on the old spacing: `libbyond.so` has not been
/// read for this, and guessing a count offset walks the heap off a wrong bound.
fn list_count(list: usize, build: u32) -> usize {
	let steps = match cfg!(target_os = "windows") && (1686..=1688).contains(&build) {
		true => 2,
		false => 1,
	};
	delta(list, steps)
}

// The two independently-scanned anchors in this block, used by the runtime
// layout guard. These held even on 1659 where image/list had drifted, so the
// guard catches an obj_type mis-scan, NOT layout evolution - the version bound
// above is the real gate.
#[cfg(target_os = "windows")]
const STRINGS_DELTA: isize = 0x28;
#[cfg(target_os = "windows")]
const PROCDEFS_DELTA: isize = 0x48;

#[cfg(target_os = "linux")]
const STRINGS_DELTA: isize = -0x28;
#[cfg(target_os = "linux")]
const PROCDEFS_DELTA: isize = -0x80;

#[cfg(target_os = "windows")]
const FB_CLIENT_MOB_OFFSET: usize = 0x7C;
#[cfg(target_os = "linux")]
const FB_CLIENT_MOB_OFFSET: usize = 0x5C;
#[cfg(target_os = "windows")]
const FB_CLIENT_SLOT_A_OFFSET: usize = 0x84;
#[cfg(target_os = "linux")]
const FB_CLIENT_SLOT_A_OFFSET: usize = 0x64;
#[cfg(target_os = "windows")]
const FB_CLIENT_SLOT_B_OFFSET: usize = 0x94;
#[cfg(target_os = "linux")]
const FB_CLIENT_SLOT_B_OFFSET: usize = 0x74;
#[cfg(target_os = "windows")]
const FB_CLIENT_VARBLOCK_OFFSET: usize = 0xC4;
#[cfg(target_os = "linux")]
const FB_CLIENT_VARBLOCK_OFFSET: usize = 0xA4;
#[cfg(target_os = "windows")]
const FB_CLIENT_WORLD_SLOT_OFFSET: usize = 0x3D4;
#[cfg(target_os = "linux")]
const FB_CLIENT_WORLD_SLOT_OFFSET: usize = 0x3AC;
#[cfg(target_os = "windows")]
const FB_CLIENT_SCREEN_OFFSET: usize = 0x358;
#[cfg(target_os = "linux")]
const FB_CLIENT_SCREEN_OFFSET: usize = 0x334;
#[cfg(target_os = "windows")]
const FB_CLIENT_IMAGES_OFFSET: usize = 0x154;
#[cfg(target_os = "linux")]
const FB_CLIENT_IMAGES_OFFSET: usize = 0x134;

/// Coverage status of one scan unit after resolution.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Coverage {
	/// Resolved from a scanned recipe - works on the running build.
	Scanned,
	/// Resolved past the catalog's latest exact build and accepted only after
	/// the owning scan unit passed its stronger semantic validators.
	ForwardValidated,
	/// Resolved from the pinned-build fallback RVA (build == PINNED_BUILD
	/// only).
	Fallback,
	/// Neither a scanned recipe nor a usable fallback - address stays 0,
	/// skipped.
	#[default]
	Unavailable,
}

/// One table/symbol the scanner covers independently. Partial support means
/// each resolves on its own; the scanner skips the ones that didn't. `EraseRef`
/// is the exception - it's the hook target, so an Unavailable erase_ref refuses
/// to arm. Discriminants double as indices into `Symbols::coverage` (see
/// `ALL_UNITS`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ScanUnit {
	EraseRef,
	Datum,
	AtomA,
	AtomB,
	Area,
	Image,
	Client,
	GlobalVars,
	List,
	Strings,
	ObjType,
	ProcDefs,
	Suspended,
	/// Per-turf VarBlock nodes. Resolved only when the caller asks for
	/// [`ExtraCatalog::Census`] - otherwise it stays `Unavailable`, which is
	/// also what a consumer that never opted in should see.
	Turf,
	/// The `/alist` table. Same opt-in.
	Alist,
	/// Procs parked waiting on an outside reply (`input()`, `shell()`,
	/// `Export`, ...). Same opt-in.
	ClientWait,
	/// Everything in each client's `client.screen`.
	ClientScreen,
	/// Everything in each client's `client.images`.
	ClientImages,
	/// The cell-tracking bucket array, for turf `vis_contents` and `vis_locs`.
	/// Same opt-in as [`ScanUnit::Turf`], and the walk needs that unit too: the
	/// bucket count comes from its mask.
	TurfVis,
}

impl ScanUnit {
	/// Human label used in the coverage report and debug lines.
	pub fn label(self) -> &'static str {
		match self {
			ScanUnit::EraseRef => "erase_ref",
			ScanUnit::Datum => "datum",
			ScanUnit::AtomA => "atom_a",
			ScanUnit::AtomB => "atom_b",
			ScanUnit::Area => "area",
			ScanUnit::Image => "image",
			ScanUnit::Client => "client",
			ScanUnit::GlobalVars => "global_vars",
			ScanUnit::List => "list",
			ScanUnit::Strings => "strings",
			ScanUnit::ObjType => "obj_type",
			ScanUnit::ProcDefs => "procdefs",
			ScanUnit::Suspended => "suspended_procs",
			ScanUnit::Turf => "turfs",
			ScanUnit::Alist => "alists",
			ScanUnit::ClientWait => "client_waits",
			ScanUnit::ClientScreen => "client_screen",
			ScanUnit::ClientImages => "client_images",
			ScanUnit::TurfVis => "turf_vis",
		}
	}
}

/// Every scan unit, in coverage-report order. Length must match
/// `Symbols::coverage`.
pub const ALL_UNITS: [ScanUnit; 19] = [
	ScanUnit::EraseRef,
	ScanUnit::Datum,
	ScanUnit::AtomA,
	ScanUnit::AtomB,
	ScanUnit::Area,
	ScanUnit::Image,
	ScanUnit::Client,
	ScanUnit::GlobalVars,
	ScanUnit::List,
	ScanUnit::Strings,
	ScanUnit::ObjType,
	ScanUnit::ProcDefs,
	ScanUnit::Suspended,
	ScanUnit::Turf,
	ScanUnit::Alist,
	ScanUnit::ClientWait,
	ScanUnit::ClientScreen,
	ScanUnit::ClientImages,
	ScanUnit::TurfVis,
];

/// Every absolute address the scanner and resolver read through globals.rs.
#[derive(Default)]
pub struct Symbols {
	/// Running build number - reported in the coverage JSON.
	pub build: u32,
	/// Per-unit resolution status, indexed by `ScanUnit as usize`.
	pub coverage: [Coverage; 19],
	pub erase_ref: usize,
	pub datum_table_ptr: usize,
	pub datum_table_count: usize,
	pub atom_a_table_ptr: usize,
	pub atom_a_table_count: usize,
	pub atom_b_table_ptr: usize,
	pub atom_b_table_count: usize,
	pub strings_table: usize,
	pub strings_len: usize,
	pub global_values_ptr: usize,
	pub global_value_count: usize,
	pub variable_names_ptr: usize,
	pub obj_type_table: usize,
	pub obj_type_count: usize,
	pub list_table_ptr: usize,
	pub list_table_count: usize,
	pub image_table_ptr: usize,
	pub image_table_count: usize,
	pub area_table_ptr: usize,
	pub area_table_count: usize,
	pub client_table_ptr: usize,
	pub client_table_count: usize,
	pub client_mob_offset: usize,
	pub client_slot_a_offset: usize,
	pub client_slot_b_offset: usize,
	pub client_varblock_offset: usize,
	pub client_world_slot_offset: usize,
	/// Where the `client.screen` container sits in a client struct.
	pub client_screen_offset: usize,
	/// Where the `client.images` container sits in a client struct.
	pub client_images_offset: usize,
	pub suspended_procs_front: usize,
	pub suspended_procs_back: usize,
	pub suspended_procs_buffer: usize,
	pub procdefs_table: usize,
	pub procdefs_len: usize,
	/// Bucket array of per-turf VarBlock nodes. Zero unless the caller asked
	/// for [`ExtraCatalog::Census`].
	pub turf_var_table: usize,
	/// Sizes the turf bucket array **and** the parallel image-tracking one; the
	/// walk reads it as `mask + 1` buckets, which BYOND establishes by
	/// construction (`mov [mask],eax; inc eax; mov [count],eax; shl eax,2;
	/// malloc`). See `byond_scan`'s census catalog comment.
	pub cell_hash_bucket_mask: usize,
	/// Bucket array of cell-tracking nodes, the other table
	/// `cell_hash_bucket_mask` sizes. Zero unless the caller asked for
	/// [`ExtraCatalog::Census`].
	pub cell_image_tracking_buckets: usize,
	pub alist_table_ptr: usize,
	pub alist_table_count: usize,
	/// Contiguous array of wait entries, `CLIENT_WAIT_ENTRY_SIZE` apart. The
	/// count only grows; a freed slot stays in place with a null frame.
	pub client_wait_table: usize,
	pub client_wait_table_count: usize,
}

impl Symbols {
	/// Whether a scan unit resolved to a usable address. `Unavailable` units
	/// are skipped by the scanner/resolver so their 0 base is never
	/// dereferenced.
	fn available(&self, unit: ScanUnit) -> bool {
		self.coverage[unit as usize] != Coverage::Unavailable
	}

	/// True when at least one unit is Unavailable - the scan can't cover
	/// everything on this build. `Fallback` still counts as covered.
	fn incomplete(&self) -> bool {
		self.coverage.contains(&Coverage::Unavailable)
	}

	/// The coverage report consumed by `refscanner_get_coverage`. Bucketed by
	/// status so callers can see exactly what was scanned, fell back, or
	/// skipped.
	fn coverage_json(&self) -> String {
		let mut scanned = Vec::new();
		let mut forward_validated = Vec::new();
		let mut fallback = Vec::new();
		let mut unavailable = Vec::new();
		for unit in ALL_UNITS {
			let label = unit.label();
			match self.coverage[unit as usize] {
				Coverage::Scanned => scanned.push(label),
				Coverage::ForwardValidated => forward_validated.push(label),
				Coverage::Fallback => fallback.push(label),
				Coverage::Unavailable => unavailable.push(label),
			}
		}
		serde_json::json!({
			"build": self.build,
			"complete": !self.incomplete(),
			"scanned": scanned,
			"forward_validated": forward_validated,
			"fallback": fallback,
			"unavailable": unavailable,
		})
		.to_string()
	}
}

// Fallback RVAs for the base pointers, verified against globals.rs. Counts,
// variable_names and suspended_procs_back all derive from these via
// COUNT_DELTA.
struct Fallbacks {
	erase_ref: usize,
	datum_ptr: usize,
	atom_a_ptr: usize,
	atom_b_ptr: usize,
	strings_ptr: usize,
	global_values: usize,
	obj_type_ptr: usize,
	list_ptr: usize,
	image_ptr: usize,
	area_ptr: usize,
	client_ptr: usize,
	suspended_front: usize,
	suspended_buffer: usize,
	procdefs_ptr: usize,
}

#[cfg(target_os = "windows")]
const FB: Fallbacks = Fallbacks {
	erase_ref: 0x1563F0,
	datum_ptr: 0x430BB0,
	atom_a_ptr: 0x430BA0,
	atom_b_ptr: 0x430B98,
	strings_ptr: 0x430BF0,
	global_values: 0x430C9C,
	obj_type_ptr: 0x430BC8,
	list_ptr: 0x430CB4,
	image_ptr: 0x430B64,
	area_ptr: 0x430BA8,
	client_ptr: 0x42F4C4,
	suspended_front: 0x42D918,
	suspended_buffer: 0x42E410,
	procdefs_ptr: 0x430C10,
};

#[cfg(target_os = "linux")]
const FB: Fallbacks = Fallbacks {
	erase_ref: 0x3E6C60,
	datum_ptr: 0x7F8168,
	atom_a_ptr: 0x7F8178,
	atom_b_ptr: 0x7F8180,
	strings_ptr: 0x7F8070,
	global_values: 0x7F7F94,
	obj_type_ptr: 0x7F8098,
	list_ptr: 0x7F8284,
	image_ptr: 0x7F8270,
	area_ptr: 0x7F8170,
	client_ptr: 0x7FC0BC,
	suspended_front: 0x7FAECC,
	suspended_buffer: 0x7FB924,
	procdefs_ptr: 0x7F8018,
};

// The six offset-derived tables trust `obj_type_table + delta`. That's only
// sound while the block layout matches what the deltas were reversed from, so
// re-check it against the two other independently-scanned anchors: `strings`
// must sit at obj_type+0x28 and `procdefs` at obj_type+0x48. This is a cheap
// tripwire for an obj_type mis-scan; it does NOT prove the far slots didn't
// move (they held on 1659 while image/list drifted) - the version bound does
// that.
#[cfg(any(target_os = "windows", target_os = "linux"))]
fn block_layout_intact(obj_type: usize, strings: usize, procdefs: usize) -> bool {
	strings == (obj_type as isize + STRINGS_DELTA) as usize
		&& procdefs == (obj_type as isize + PROCDEFS_DELTA) as usize
}

/// Declare every recipe name this crate looks up by string, and prove at
/// compile time that the catalog still defines it.
///
/// Recipe lookups are keyed by `&str` in half a dozen places here
/// (`unit_recipe_keys`, `DERIVED_KEYS`, the validators, the `base()` call
/// sites). Rename a recipe in `byond_scan` and every one of those quietly stops
/// matching: the unit degrades to `Unavailable`, the scanner skips it, and the
/// only symptom is a quieter coverage report. Nothing fails, which is the worst
/// possible shape for this bug.
///
/// The generated assertions turn that into a build error naming the recipe.
/// Both catalogs define the same 21 names (only `VERIFY_EXTRA` differs between
/// platforms), so one list covers Windows and Linux.
#[cfg(any(target_os = "windows", target_os = "linux"))]
macro_rules! referenced_recipes {
	($($name:literal),+ $(,)?) => {
		const REFERENCED_RECIPES: &[&str] = &[$($name),+];
		$(const _: () = assert!(
			byond_scan::defines(CATALOG, $name),
			concat!(
				"byond_scan's catalog no longer defines the recipe `", $name,
				"`, but datum_refscanner still looks it up by that name",
			),
		);)+
	};
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
referenced_recipes![
	"erase_ref",
	"client_table_ptr",
	"client_mob_offset",
	"client_slot_a_offset",
	"client_slot_b_offset",
	"client_varblock_offset",
	"client_world_slot_offset",
	"byond_strings",
	"obj_type_table",
	"byond_procdefs",
	"datum_table_ptr",
	"atom_a_table_ptr",
	"atom_b_table_ptr",
	"area_table_ptr",
	"image_table_ptr",
	"list_table_ptr",
	"global_values",
	"variable_names",
	"global_values_len",
	"suspended_procs_front",
	"suspended_procs_buffer",
];

// The other direction: a recipe added to CATALOG that nothing here reads is a
// full-image scan whose result is silently thrown away. CATALOG is
// datum_refscanner's own list - dmeow's live in `JIT_CATALOG` and verify-only
// cross-checks in `VERIFY_EXTRA` - so anything landing in it is meant to be
// wired into a `ScanUnit`.
#[cfg(any(target_os = "windows", target_os = "linux"))]
const _: () = {
	assert!(
		REFERENCED_RECIPES.len() == CATALOG.len(),
		"CATALOG and datum_refscanner's referenced_recipes! list have drifted: a recipe was added \
		 to (or removed from) the catalog without wiring it into a ScanUnit here",
	);
	let mut i = 0;
	while i < CATALOG.len() {
		assert!(
			byond_scan::names_contain(REFERENCED_RECIPES, CATALOG[i].name),
			"CATALOG defines a recipe datum_refscanner never reads - add it to \
			 referenced_recipes! and to the matching unit_recipe_keys arm",
		);
		i += 1;
	}
};

// Same guard for the census list, which cannot go through `referenced_recipes!`
// - that macro asserts against CATALOG, and `defines(CATALOG,
//   "turf_var_table")`
// is false by construction.
//
// Both platforms since 2026-08-07: the Linux census set used to be empty (the
// turf and alist globals were only ever reversed on `byondcore.dll`), which is
// why this block was Windows-only. `libbyond.so` now defines the same four
// names off two GCC-shaped anchors, so the same four names must be wired here.
//
// The length assertion is the reverse direction: a recipe added to
// CENSUS_CATALOG without a matching `unit_recipe_keys` entry would resolve on
// every census init and be silently dropped on the floor.
#[cfg(any(target_os = "windows", target_os = "linux"))]
const _: () = {
	assert!(
		byond_scan::defines(CENSUS_CATALOG, "turf_var_table"),
		"byond_scan's census catalog no longer defines `turf_var_table`, but byond_heap still \
		 looks it up by that name",
	);
	assert!(
		byond_scan::defines(CENSUS_CATALOG, "cell_hash_bucket_mask"),
		"byond_scan's census catalog no longer defines `cell_hash_bucket_mask`, but byond_heap \
		 still looks it up by that name",
	);
	assert!(
		byond_scan::defines(CENSUS_CATALOG, "cell_image_tracking_buckets"),
		"byond_scan's census catalog no longer defines `cell_image_tracking_buckets`, but \
		 byond_heap still looks it up by that name",
	);
	assert!(
		byond_scan::defines(CENSUS_CATALOG, "alist_table_ptr"),
		"byond_scan's census catalog no longer defines `alist_table_ptr`, but byond_heap still \
		 looks it up by that name",
	);
	assert!(
		byond_scan::defines(CENSUS_CATALOG, "alist_table_count"),
		"byond_scan's census catalog no longer defines `alist_table_count`, but byond_heap still \
		 looks it up by that name",
	);
	assert!(
		byond_scan::defines(CENSUS_CATALOG, "client_wait_table"),
		"byond_scan's census catalog no longer defines `client_wait_table`, but byond_heap still \
		 looks it up by that name",
	);
	assert!(
		byond_scan::defines(CENSUS_CATALOG, "client_wait_table_count"),
		"byond_scan's census catalog no longer defines `client_wait_table_count`, but byond_heap \
		 still looks it up by that name",
	);
	assert!(
		CENSUS_CATALOG.len() == 9,
		"a recipe was added to CENSUS_CATALOG without wiring it into a ScanUnit here",
	);
	assert!(
		byond_scan::defines(CENSUS_CATALOG, "client_screen_offset"),
		"byond_scan's census catalog no longer defines `client_screen_offset`, but byond_heap \
		 still looks it up by that name",
	);
	assert!(
		byond_scan::defines(CENSUS_CATALOG, "client_images_offset"),
		"byond_scan's census catalog no longer defines `client_images_offset`, but byond_heap \
		 still looks it up by that name",
	);
};

// Drop the offset-derived keys unless the layout guard passes, so `base()`
// falls through to the pinned fallback (which itself refuses on non-pinned
// builds) rather than dereferencing a wrong global.
#[cfg(any(target_os = "windows", target_os = "linux"))]
fn guard_offset_derived(scanned: &mut HashMap<&'static str, usize>, build: u32) {
	// `list_table_ptr` is deliberately absent: it is scanned in its own right
	// since 516.1686 moved it out from under a fixed delta, so a failed
	// obj_type layout check says nothing about it any more.
	const DERIVED_KEYS: &[&str] = &[
		"datum_table_ptr",
		"atom_a_table_ptr",
		"atom_b_table_ptr",
		"area_table_ptr",
		"image_table_ptr",
	];
	let intact = match (
		scanned.get("obj_type_table"),
		scanned.get("byond_strings"),
		scanned.get("byond_procdefs"),
	) {
		(Some(&obj), Some(&strings), Some(&procdefs)) => {
			block_layout_intact(obj, strings, procdefs)
		}
		// Can't verify the anchors -> don't trust the derived offsets.
		_ => false,
	};
	if intact {
		return;
	}
	// Nothing to drop if the derived recipes never ran (out of DERIVED_RANGE).
	if !DERIVED_KEYS.iter().any(|k| scanned.contains_key(k)) {
		return;
	}
	debug_line!(
		"scan: world-state layout guard failed on build {build}; dropping offset-derived tables, \
		 using fallback"
	);
	for key in DERIVED_KEYS {
		scanned.remove(key);
	}
}

fn unit_recipe_keys(unit: ScanUnit) -> &'static [&'static str] {
	match unit {
		ScanUnit::EraseRef => &["erase_ref"],
		ScanUnit::Datum => &["datum_table_ptr"],
		ScanUnit::AtomA => &["atom_a_table_ptr"],
		ScanUnit::AtomB => &["atom_b_table_ptr"],
		ScanUnit::Area => &["area_table_ptr"],
		ScanUnit::Image => &["image_table_ptr"],
		ScanUnit::Client => &[
			"client_table_ptr",
			"client_mob_offset",
			"client_slot_a_offset",
			"client_slot_b_offset",
			"client_varblock_offset",
			"client_world_slot_offset",
		],
		ScanUnit::GlobalVars => &["global_values", "variable_names", "global_values_len"],
		ScanUnit::List => &["list_table_ptr"],
		ScanUnit::Strings => &["byond_strings"],
		ScanUnit::ObjType => &["obj_type_table"],
		ScanUnit::ProcDefs => &["byond_procdefs"],
		ScanUnit::Suspended => &["suspended_procs_front", "suspended_procs_buffer"],
		ScanUnit::Turf => &["turf_var_table", "cell_hash_bucket_mask"],
		ScanUnit::Alist => &["alist_table_ptr", "alist_table_count"],
		ScanUnit::ClientWait => &["client_wait_table", "client_wait_table_count"],
		ScanUnit::ClientScreen => &["client_screen_offset"],
		ScanUnit::ClientImages => &["client_images_offset"],
		ScanUnit::TurfVis => &["cell_image_tracking_buckets"],
	}
}

fn validate_forward_units(
	module: &Module,
	scanned: &mut HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
	forward: &mut HashSet<&'static str>,
	build: u32,
) {
	for unit in ALL_UNITS {
		let keys = unit_recipe_keys(unit);
		if !keys.iter().any(|key| forward.contains(key)) {
			continue;
		}
		match validate_forward_unit(module, scanned, extraction_sites, unit) {
			Ok(()) => debug_line!("scan: {} forward-validated on 516.{build}", unit.label()),
			Err(reason) => {
				debug_line!(
					"scan: {} forward validation failed on 516.{build}: {reason}; dropping unit",
					unit.label()
				);
				for key in keys {
					scanned.remove(key);
					forward.remove(key);
				}
			}
		}
	}
}

fn validate_forward_unit(
	module: &Module,
	scanned: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
	unit: ScanUnit,
) -> Result<(), String> {
	match unit {
		ScanUnit::EraseRef => {
			let erase_ref = required(scanned, "erase_ref")?;
			let client_table = required(scanned, "client_table_ptr")?;
			if !module.is_executable(erase_ref) {
				return Err("entry is not in an executable module section".to_string());
			}
			if !function_references_absolute(module, erase_ref, client_table) {
				return Err(
					"entry does not reference the independently-resolved client table".into(),
				);
			}
			Ok(())
		}
		ScanUnit::Datum => validate_derived_table(module, scanned, "datum_table_ptr"),
		ScanUnit::AtomA => validate_derived_table(module, scanned, "atom_a_table_ptr"),
		ScanUnit::AtomB => validate_derived_table(module, scanned, "atom_b_table_ptr"),
		ScanUnit::Area => validate_derived_table(module, scanned, "area_table_ptr"),
		ScanUnit::Image => validate_derived_table(module, scanned, "image_table_ptr"),
		ScanUnit::Client => validate_client(module, scanned, extraction_sites),
		ScanUnit::GlobalVars => validate_global_vars(module, scanned, extraction_sites),
		ScanUnit::List => validate_derived_table(module, scanned, "list_table_ptr"),
		ScanUnit::Turf => validate_turf(module, scanned, extraction_sites),
		ScanUnit::TurfVis => validate_turf_vis(module, scanned, extraction_sites),
		ScanUnit::Alist => validate_alist(module, scanned, extraction_sites),
		ScanUnit::ClientWait => validate_client_wait(module, scanned, extraction_sites),
		ScanUnit::ClientScreen | ScanUnit::ClientImages => validate_client_lists(scanned),
		ScanUnit::Strings => {
			validate_accessor_table(module, scanned, extraction_sites, "byond_strings")
		}
		ScanUnit::ObjType => {
			validate_accessor_table(module, scanned, extraction_sites, "obj_type_table")
		}
		ScanUnit::ProcDefs => {
			validate_accessor_table(module, scanned, extraction_sites, "byond_procdefs")
		}
		ScanUnit::Suspended => validate_suspended(module, scanned, extraction_sites),
	}
}

fn validate_accessor_table(
	module: &Module,
	scanned: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
	key: &'static str,
) -> Result<(), String> {
	let table = required(scanned, key)?;
	let count = delta(table, 1);
	let site = required(extraction_sites, key)?;
	if !is_aligned_writable(module, table) || !is_aligned_writable(module, count) {
		return Err(format!(
			"{key} or its adjacent count is outside writable module data"
		));
	}
	if !function_references_absolute(module, site, table)
		|| !function_references_absolute(module, site, count)
	{
		return Err(format!(
			"{key} accessor does not reference both table and count"
		));
	}
	Ok(())
}

fn validate_derived_table(
	module: &Module,
	scanned: &HashMap<&'static str, usize>,
	key: &'static str,
) -> Result<(), String> {
	let table = required(scanned, key)?;
	let count = delta(table, 1);
	if !is_aligned_writable(module, table) || !is_aligned_writable(module, count) {
		return Err(format!(
			"{key} or its adjacent count is outside writable module data"
		));
	}
	if absolute_reference_count(module, table, None) == 0 {
		return Err(format!("{key} has no independent executable reference"));
	}
	Ok(())
}

fn validate_global_vars(
	module: &Module,
	scanned: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
) -> Result<(), String> {
	const KEYS: [&str; 3] = ["global_values", "variable_names", "global_values_len"];
	let values = KEYS
		.map(|key| required(scanned, key))
		.into_iter()
		.collect::<Result<Vec<_>, _>>()?;
	if values
		.iter()
		.any(|value| !is_aligned_writable(module, *value))
	{
		return Err("one or more globals are outside writable module data".into());
	}
	let unique: HashSet<usize> = values.iter().copied().collect();
	if unique.len() != values.len() {
		return Err("global loader operands collapsed onto the same address".into());
	}
	for (key, value) in KEYS.into_iter().zip(values) {
		let site = required(extraction_sites, key)?;
		if !has_independent_absolute_reference(module, value, site) {
			return Err(format!(
				"{key} has no read/write witness outside the loader"
			));
		}
	}
	Ok(())
}

fn validate_suspended(
	module: &Module,
	scanned: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
) -> Result<(), String> {
	let front = required(scanned, "suspended_procs_front")?;
	let back = delta(front, 1);
	let buffer = required(scanned, "suspended_procs_buffer")?;
	for value in [front, back, buffer] {
		if !is_aligned_writable(module, value) {
			return Err("queue global is outside writable module data".into());
		}
	}
	if HashSet::<usize>::from([front, back, buffer]).len() != 3 {
		return Err("queue globals are not distinct".into());
	}
	let site = required(extraction_sites, "suspended_procs_front")?;
	for (name, value) in [
		("suspended_procs_front", front),
		("suspended_procs_back", back),
		("suspended_procs_buffer", buffer),
	] {
		if !has_independent_absolute_reference(module, value, site) {
			return Err(format!(
				"{name} has no queue witness outside the enqueue anchor"
			));
		}
	}
	Ok(())
}

/// The turf bucket array plus the mask that sizes it.
///
/// Both come off one allocator signature, so the interesting check is not that
/// they resolved but that they are *different* globals in writable data with a
/// witness outside the anchor - a wrong operand index would hand back the same
/// address twice, or a code address.
fn validate_turf(
	module: &Module,
	scanned: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
) -> Result<(), String> {
	let table = required(scanned, "turf_var_table")?;
	let mask = required(scanned, "cell_hash_bucket_mask")?;
	for value in [table, mask] {
		if !is_aligned_writable(module, value) {
			return Err("turf hash global is outside writable module data".into());
		}
	}
	if table == mask {
		return Err("turf table and bucket mask resolved to the same address".into());
	}
	let site = required(extraction_sites, "turf_var_table")?;
	for (name, value) in [("turf_var_table", table), ("cell_hash_bucket_mask", mask)] {
		if !has_independent_absolute_reference(module, value, site) {
			return Err(format!("{name} has no witness outside the node allocator"));
		}
	}
	Ok(())
}

/// The cell-tracking bucket array. It is a third global off an anchor that
/// reads four, so the checks are that it is writable data, that it is neither
/// of the turf globals (a wrong operand index would hand one of them back), and
/// that something outside its own anchor reads it.
fn validate_turf_vis(
	module: &Module,
	scanned: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
) -> Result<(), String> {
	let buckets = required(scanned, "cell_image_tracking_buckets")?;
	if !is_aligned_writable(module, buckets) {
		return Err("cell-tracking bucket array is outside writable module data".into());
	}
	if [
		scanned.get("turf_var_table"),
		scanned.get("cell_hash_bucket_mask"),
	]
	.contains(&Some(&buckets))
	{
		return Err("cell-tracking buckets resolved to a turf global's address".into());
	}
	let site = required(extraction_sites, "cell_image_tracking_buckets")?;
	if !has_independent_absolute_reference(module, buckets, site) {
		return Err("cell-tracking buckets have no witness outside map_changes_mark_cell".into());
	}
	Ok(())
}

/// The alist table and its count. Same shape as [`validate_client`]'s table
/// half: both must be writable data, adjacent per `COUNT_DELTA`, and both
/// referenced by the anchor that produced them.
fn validate_alist(
	module: &Module,
	scanned: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
) -> Result<(), String> {
	let table = required(scanned, "alist_table_ptr")?;
	let count = required(scanned, "alist_table_count")?;
	for value in [table, count] {
		if !is_aligned_writable(module, value) {
			return Err("alist global is outside writable module data".into());
		}
	}
	// The count is scanned independently rather than derived, so this is a real
	// cross-check of the two operand indices and not a restatement of one.
	if count != delta(table, 1) {
		return Err("alist count is not adjacent to its table pointer".into());
	}
	let site = required(extraction_sites, "alist_table_ptr")?;
	if !function_references_absolute(module, site, table)
		|| !function_references_absolute(module, site, count)
	{
		return Err("alist allocator does not reference both table and count".into());
	}
	Ok(())
}

/// The client-wait table and its count. Same checks as [`validate_alist`]:
/// both are read off one anchor, so adjacency is a real cross-check of the
/// two operand indices.
fn validate_client_wait(
	module: &Module,
	scanned: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
) -> Result<(), String> {
	let table = required(scanned, "client_wait_table")?;
	let count = required(scanned, "client_wait_table_count")?;
	for value in [table, count] {
		if !is_aligned_writable(module, value) {
			return Err("client-wait global is outside writable module data".into());
		}
	}
	if count != delta(table, 1) {
		return Err("client-wait count is not adjacent to its table pointer".into());
	}
	let site = required(extraction_sites, "client_wait_table")?;
	if !has_independent_absolute_reference(module, table, site)
		|| !has_independent_absolute_reference(module, count, site)
	{
		return Err("client-wait globals have no witness outside the counting function".into());
	}
	Ok(())
}

fn validate_client(
	module: &Module,
	scanned: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
) -> Result<(), String> {
	let table = required(scanned, "client_table_ptr")?;
	let count = delta(table, 1);
	let table_site = required(extraction_sites, "client_table_ptr")?;
	if !is_aligned_writable(module, table) || !is_aligned_writable(module, count) {
		return Err("client table or count is outside writable module data".into());
	}
	if !function_references_absolute(module, table_site, table)
		|| !function_references_absolute(module, table_site, count)
	{
		return Err("client accessor does not reference both table and count".into());
	}

	let mob = required(scanned, "client_mob_offset")?;
	let slot_a = required(scanned, "client_slot_a_offset")?;
	let slot_b = required(scanned, "client_slot_b_offset")?;
	let varblock = required(scanned, "client_varblock_offset")?;
	let world = required(scanned, "client_world_slot_offset")?;
	if [mob, slot_a, slot_b, varblock, world]
		.iter()
		.any(|offset| !offset.is_multiple_of(4) || *offset > 0x1000)
	{
		return Err("client layout contains an unaligned or implausibly large offset".into());
	}
	if !(mob < slot_a && slot_a + 8 <= slot_b && slot_b + 8 <= varblock && varblock < world) {
		return Err("client Value/VarBlock offsets violate the verified field order".into());
	}

	#[cfg(target_os = "windows")]
	let value_fields = [
		("client_mob_offset", Register::EDI),
		("client_slot_a_offset", Register::ESI),
		("client_slot_b_offset", Register::ESI),
		("client_world_slot_offset", Register::ESI),
	];
	#[cfg(target_os = "linux")]
	let value_fields = [
		("client_mob_offset", Register::EBX),
		("client_slot_a_offset", Register::EBX),
		("client_slot_b_offset", Register::EBX),
		("client_world_slot_offset", Register::EBX),
	];
	for (key, base) in value_fields {
		let site = required(extraction_sites, key)?;
		let offset = required(scanned, key)?;
		if !function_has_value_access(module, site, base, offset) {
			return Err(format!(
				"{key} is not witnessed as a paired 8-byte Value access"
			));
		}
	}
	if register_displacement_reference_count(module, varblock) < 2 {
		return Err("client VarBlock offset has no independent register-relative witness".into());
	}
	Ok(())
}

// Shape only: both lists are 48-byte containers (a tree plus a pool) that sit
// in order between slot B and the world slot, without overlapping. Nothing here
// counts references to the offsets, since any offset is referenced by some
// unrelated struct somewhere in the binary. Needs the client unit to have
// survived its own validation, because that is what keeps slot B and the world
// slot in `scanned`.
fn validate_client_lists(scanned: &HashMap<&'static str, usize>) -> Result<(), String> {
	const LIST_SIZE: usize = 48;
	let images = required(scanned, "client_images_offset")?;
	let screen = required(scanned, "client_screen_offset")?;
	let slot_b = required(scanned, "client_slot_b_offset")?;
	let world = required(scanned, "client_world_slot_offset")?;
	if !images.is_multiple_of(4) || !screen.is_multiple_of(4) {
		return Err("client list offset is unaligned".into());
	}
	if !(slot_b + 8 <= images && images + LIST_SIZE <= screen && screen + LIST_SIZE <= world) {
		return Err("client list offsets violate the verified field order".into());
	}
	Ok(())
}

fn required(values: &HashMap<&'static str, usize>, key: &'static str) -> Result<usize, String> {
	values
		.get(key)
		.copied()
		.ok_or_else(|| format!("required recipe {key} did not resolve"))
}

static SYMBOLS: OnceLock<Symbols> = OnceLock::new();

/// Resolve every symbol and cache the table. Safe to call more than once - only
/// the first successful resolution is kept.
///
/// Partial support: each table resolves independently (scanned recipe, else
/// pinned fallback, else Unavailable). Unavailable tables are skipped by
/// callers rather than dereferenced, and reported through `coverage_json`.
///
/// Resolution itself has no hard requirements - which units a tool cannot live
/// without is that tool's policy. `datum_refscanner` needs `erase_ref` because
/// it detours it, and checks for that in `hook::try_install_hook`; a census
/// tool never hooks anything and would be wrong to fail on it.
pub fn init() -> Result<(), String> {
	init_with(ExtraCatalog::None)
}

/// Which optional recipe list to resolve on top of `CATALOG`.
///
/// Every extra recipe is a full-image signature scan that `unique_match` cannot
/// early-exit from (it has to prove uniqueness), so a consumer that never reads
/// a symbol should not pay to find it. Both shipping consumers happen to want
/// [`ExtraCatalog::Census`] today - `byond_memprofile` to count turf and alist
/// bytes, `datum_refscanner` because both are reference holders - but the
/// choice stays per-caller, since [`ExtraCatalog::None`] is what a tool needing
/// neither should pay.
///
/// This is a runtime argument rather than a Cargo feature on purpose. Features
/// unify across a workspace build, so `cargo clippy --workspace` would silently
/// switch the census scans on inside the shipped refscanner cdylib - a footgun
/// no comment can guard.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ExtraCatalog {
	None,
	/// The per-turf VarBlock table and the `/alist` table, for the heap census.
	Census,
}

/// [`init`], plus an optional extra recipe list. See [`ExtraCatalog`].
///
/// **First caller wins.** `SYMBOLS` is a `OnceLock`, so in a process that
/// somehow loaded both cdylibs, whichever initialized first would decide
/// whether the census units resolve. That cannot happen today (separate DLLs,
/// separate processes) but it is the kind of thing worth having written down.
pub fn init_with(extra: ExtraCatalog) -> Result<(), String> {
	if SYMBOLS.get().is_some() {
		return Ok(());
	}
	let module = Module::current().map_err(|e| format!("module: {e}"))?;
	let (version, build) = byond_scan::version().unwrap_or((0, 0));

	let mut scanned: HashMap<&'static str, usize> = HashMap::new();
	let mut extraction_sites: HashMap<&'static str, usize> = HashMap::new();
	let mut forward: HashSet<&'static str> = HashSet::new();
	// The census list is chained after CATALOG rather than merged, so an
	// `Anchor::From` in it would still see every base recipe resolved first.
	let census: &[byond_scan::Recipe] = match extra {
		ExtraCatalog::None => &[],
		ExtraCatalog::Census => CENSUS_CATALOG,
	};
	for recipe in CATALOG.iter().chain(census) {
		let Some(applicability) = recipe
			.versions
			.applicability(version, build, SUPPORTED_VERSION)
		else {
			continue;
		};
		match resolve_recipe_with_trace(&module, recipe, |name| scanned.get(name).copied()) {
			Ok(result) => {
				scanned.insert(recipe.name, result.value);
				extraction_sites.insert(recipe.name, result.extraction_address);
				if applicability == RecipeApplicability::ForwardCandidate {
					forward.insert(recipe.name);
				}
			}
			Err(err) => debug_line!("scan: recipe {} failed: {err}", recipe.name),
		}
	}

	#[cfg(any(target_os = "windows", target_os = "linux"))]
	guard_offset_derived(&mut scanned, build);
	validate_forward_units(
		&module,
		&mut scanned,
		&extraction_sites,
		&mut forward,
		build,
	);

	let mut r = Resolver {
		module,
		version,
		build,
		scanned,
		forward,
		coverage: [Coverage::Unavailable; 19],
	};
	let datum = r.base(ScanUnit::Datum, Some("datum_table_ptr"), FB.datum_ptr);
	let atom_a = r.base(ScanUnit::AtomA, Some("atom_a_table_ptr"), FB.atom_a_ptr);
	let atom_b = r.base(ScanUnit::AtomB, Some("atom_b_table_ptr"), FB.atom_b_ptr);
	let strings = r.base(ScanUnit::Strings, Some("byond_strings"), FB.strings_ptr);
	let globals = r.base(
		ScanUnit::GlobalVars,
		Some("global_values"),
		FB.global_values,
	);
	// variable_names and the count scan from the same loader signature as
	// global_values. Off-pinned without a scanned hit they're Unavailable; the
	// `delta(globals, N)` fallback is correct ONLY on the pinned build (1687,
	// where the spacing is +4/+8 on Windows and -4/-8 on Linux). Never
	// make it the primary - the 1679->1682 adjacency flip makes it wrong on
	// 1682/1684.
	let variable_names = r.scanned_or(ScanUnit::GlobalVars, "variable_names", delta(globals, 1));
	let global_value_count =
		r.scanned_or(ScanUnit::GlobalVars, "global_values_len", delta(globals, 2));
	let obj_type = r.base(ScanUnit::ObjType, Some("obj_type_table"), FB.obj_type_ptr);
	let list = r.base(ScanUnit::List, Some("list_table_ptr"), FB.list_ptr);
	let image = r.base(ScanUnit::Image, Some("image_table_ptr"), FB.image_ptr);
	let area = r.base(ScanUnit::Area, Some("area_table_ptr"), FB.area_ptr);
	let client = r.base(ScanUnit::Client, Some("client_table_ptr"), FB.client_ptr);
	let client_slot_a_offset = r.layout_value(
		ScanUnit::Client,
		Some("client_slot_a_offset"),
		FB_CLIENT_SLOT_A_OFFSET,
	);
	let client_slot_b_offset = r.layout_value(
		ScanUnit::Client,
		Some("client_slot_b_offset"),
		FB_CLIENT_SLOT_B_OFFSET,
	);
	let client_varblock_offset = r.layout_value(
		ScanUnit::Client,
		Some("client_varblock_offset"),
		FB_CLIENT_VARBLOCK_OFFSET,
	);
	let client_mob_offset = r.layout_value(
		ScanUnit::Client,
		Some("client_mob_offset"),
		FB_CLIENT_MOB_OFFSET,
	);
	let client_screen_offset = r.layout_value_alone(
		ScanUnit::ClientScreen,
		Some("client_screen_offset"),
		FB_CLIENT_SCREEN_OFFSET,
	);
	let client_images_offset = r.layout_value_alone(
		ScanUnit::ClientImages,
		Some("client_images_offset"),
		FB_CLIENT_IMAGES_OFFSET,
	);
	let client_world_slot_offset = r.layout_value(
		ScanUnit::Client,
		Some("client_world_slot_offset"),
		FB_CLIENT_WORLD_SLOT_OFFSET,
	);
	// Both suspended-proc globals share ScanUnit::Suspended and come from the
	// same signature (SUSPENDED_SIG), so they scan-or-fail together. The
	// second call extends rather than overwrites the unit's coverage, so a
	// partial resolve degrades to the weaker status instead of the second call
	// masking the first. The scanner needs both non-zero before it walks the
	// buffer.
	let susp_front = r.base(
		ScanUnit::Suspended,
		Some("suspended_procs_front"),
		FB.suspended_front,
	);
	let susp_buffer = r.base_extend(
		ScanUnit::Suspended,
		Some("suspended_procs_buffer"),
		FB.suspended_buffer,
	);
	let procdefs = r.base(ScanUnit::ProcDefs, Some("byond_procdefs"), FB.procdefs_ptr);
	let erase_ref = r.base(ScanUnit::EraseRef, Some("erase_ref"), FB.erase_ref);
	// The census pair get no pinned fallback, so `scanned_only` rather than
	// `base`: these were never reversed on the pinned build, and `base(.., 0)`
	// would resolve to `module.base()` and mark the unit *available*, which is
	// exactly the wrong answer. Both globals of each unit extend one coverage
	// status, so "table found, mask missing" degrades to Unavailable instead of
	// letting the second call mask the first.
	let turf_table = r.scanned_only(ScanUnit::Turf, "turf_var_table");
	let cell_hash_bucket_mask = r.scanned_only_extend(ScanUnit::Turf, "cell_hash_bucket_mask");
	let cell_image_tracking_buckets =
		r.scanned_only(ScanUnit::TurfVis, "cell_image_tracking_buckets");
	let alist_table = r.scanned_only(ScanUnit::Alist, "alist_table_ptr");
	let alist_count = r.scanned_only_extend(ScanUnit::Alist, "alist_table_count");
	let client_wait_table = r.scanned_only(ScanUnit::ClientWait, "client_wait_table");
	let client_wait_table_count =
		r.scanned_only_extend(ScanUnit::ClientWait, "client_wait_table_count");
	let coverage = r.coverage;

	let syms = Symbols {
		build,
		coverage,
		erase_ref,
		datum_table_ptr: datum,
		datum_table_count: delta(datum, 1),
		atom_a_table_ptr: atom_a,
		atom_a_table_count: delta(atom_a, 1),
		atom_b_table_ptr: atom_b,
		atom_b_table_count: delta(atom_b, 1),
		strings_table: strings,
		strings_len: delta(strings, 1),
		global_values_ptr: globals,
		variable_names_ptr: variable_names,
		global_value_count,
		obj_type_table: obj_type,
		obj_type_count: delta(obj_type, 1),
		list_table_ptr: list,
		list_table_count: list_count(list, build),
		image_table_ptr: image,
		image_table_count: delta(image, 1),
		area_table_ptr: area,
		area_table_count: delta(area, 1),
		client_table_ptr: client,
		client_table_count: delta(client, 1),
		client_mob_offset,
		client_slot_a_offset,
		client_slot_b_offset,
		client_varblock_offset,
		client_world_slot_offset,
		client_screen_offset,
		client_images_offset,
		suspended_procs_front: susp_front,
		suspended_procs_back: delta(susp_front, 1),
		suspended_procs_buffer: susp_buffer,
		procdefs_table: procdefs,
		procdefs_len: delta(procdefs, 1),
		turf_var_table: turf_table,
		cell_hash_bucket_mask,
		cell_image_tracking_buckets,
		alist_table_ptr: alist_table,
		alist_table_count: alist_count,
		client_wait_table,
		client_wait_table_count,
	};

	if syms.incomplete() {
		let missing: Vec<&str> = ALL_UNITS
			.iter()
			.filter(|u| syms.coverage[**u as usize] == Coverage::Unavailable)
			.map(|u| u.label())
			.collect();
		debug_line!(
			"scan coverage: incomplete on build {build}; unavailable: {}",
			missing.join(", ")
		);
	} else {
		let forward_units: Vec<&str> = ALL_UNITS
			.iter()
			.filter(|unit| syms.coverage[**unit as usize] == Coverage::ForwardValidated)
			.map(|unit| unit.label())
			.collect();
		if forward_units.is_empty() {
			debug_line!("scan coverage: complete on build {build}");
		} else {
			debug_line!(
				"scan coverage: complete but forward-validated on build {build}: {}",
				forward_units.join(", ")
			);
		}
	}

	let _ = SYMBOLS.set(syms);
	Ok(())
}

/// Whether a scan unit resolved to a usable address. Scanner/resolver sites
/// call this before dereferencing a base so an Unavailable (0) global is never
/// read. Returns false before `init` has run.
pub fn available(unit: ScanUnit) -> bool {
	SYMBOLS.get().is_some_and(|s| s.available(unit))
}

/// The coverage report JSON, or None before `init` has run.
pub fn coverage_json() -> Option<String> {
	SYMBOLS.get().map(Symbols::coverage_json)
}

/// Labels of the units that couldn't be resolved on this build, for the
/// human-readable incomplete-scan notice. Empty when complete or before init.
pub fn unavailable_labels() -> Vec<&'static str> {
	let Some(syms) = SYMBOLS.get() else {
		return Vec::new();
	};
	ALL_UNITS
		.iter()
		.filter(|u| syms.coverage[**u as usize] == Coverage::Unavailable)
		.map(|u| u.label())
		.collect()
}

/// The resolved table. Panics if `init` hasn't succeeded - every caller goes
/// through `globals`, which gates on `is_resolved()` first.
pub fn get() -> &'static Symbols {
	SYMBOLS
		.get()
		.expect("symbols::init must succeed before globals are read")
}

pub fn is_resolved() -> bool {
	SYMBOLS.get().is_some()
}

/// Install a hand-built symbol table so the walk can run against a synthetic
/// heap. See `crate::test_heap` - go through `test_heap::heap()`, never here:
/// `SYMBOLS` is a `OnceLock` and cargo runs a crate's tests in one process, so
/// there is only ever one heap and the first caller wins.
#[cfg(any(test, feature = "test-heap"))]
pub fn init_for_test(symbols: Symbols) {
	let _ = SYMBOLS.set(symbols);
}

struct Resolver {
	module: Module,
	version: u32,
	build: u32,
	scanned: HashMap<&'static str, usize>,
	forward: HashSet<&'static str>,
	coverage: [Coverage; 19],
}

impl Resolver {
	/// A base address plus its coverage status: the scanned result if the
	/// recipe resolved (`Scanned`), else the pinned fallback when the build
	/// matches (`Fallback`), else 0 and `Unavailable`. Records the status
	/// under `unit` so the scanner knows to skip an Unavailable table instead
	/// of dereferencing 0.
	fn base(
		&mut self,
		unit: ScanUnit,
		scanned_key: Option<&'static str>,
		fallback_rva: usize,
	) -> usize {
		let (addr, cov) = if let Some(key) = scanned_key
			&& let Some(&addr) = self.scanned.get(key)
		{
			(addr, self.scanned_coverage(key))
		} else if self.version == SUPPORTED_VERSION && self.build == PINNED_BUILD {
			debug_line!(
				"scan: {} unresolved by recipe; using pinned-build fallback",
				unit.label()
			);
			(self.module.base() + fallback_rva, Coverage::Fallback)
		} else {
			(0, Coverage::Unavailable)
		};
		self.coverage[unit as usize] = cov;
		addr
	}

	/// Like [`base`](Self::base), but *extends* the unit's existing coverage
	/// instead of overwriting it - for a second global co-resolving under one
	/// `ScanUnit` (the suspended-procs front/buffer pair). Keeps the unit's
	/// status honest if the two ever diverge, rather than letting the later
	/// call mask the earlier.
	fn base_extend(
		&mut self,
		unit: ScanUnit,
		scanned_key: Option<&'static str>,
		fallback_rva: usize,
	) -> usize {
		let (addr, cov) = if let Some(key) = scanned_key
			&& let Some(&addr) = self.scanned.get(key)
		{
			(addr, self.scanned_coverage(key))
		} else if self.version == SUPPORTED_VERSION && self.build == PINNED_BUILD {
			debug_line!(
				"scan: {} unresolved by recipe; using pinned-build fallback",
				unit.label()
			);
			(self.module.base() + fallback_rva, Coverage::Fallback)
		} else {
			(0, Coverage::Unavailable)
		};
		self.extend_coverage(unit, cov);
		addr
	}

	/// A base address with **no pinned fallback**: the scanned result, or 0 and
	/// `Unavailable`.
	///
	/// For units whose globals were never reversed on the pinned build. Passing
	/// `0` to [`base`](Self::base) would not do: on the pinned build it
	/// resolves to `module.base() + 0` and marks the unit `Fallback`, i.e.
	/// *available*, and the walk would then dereference the module base.
	fn scanned_only(&mut self, unit: ScanUnit, key: &'static str) -> usize {
		let (addr, cov) = self.scanned_only_parts(key);
		self.coverage[unit as usize] = cov;
		addr
	}

	/// Like [`scanned_only`](Self::scanned_only) but *extends* the unit's
	/// coverage, for the second global co-resolving under one `ScanUnit`. Same
	/// reasoning as [`base_extend`](Self::base_extend): assigning here would
	/// let a resolved table mask a missing count.
	fn scanned_only_extend(&mut self, unit: ScanUnit, key: &'static str) -> usize {
		let (addr, cov) = self.scanned_only_parts(key);
		self.extend_coverage(unit, cov);
		addr
	}

	fn scanned_only_parts(&self, key: &'static str) -> (usize, Coverage) {
		match self.scanned.get(key) {
			Some(&addr) => (addr, self.scanned_coverage(key)),
			None => (0, Coverage::Unavailable),
		}
	}

	/// A struct-layout value plus its coverage status. Missing scanned layout
	/// on a non-pinned build downgrades the owning scan unit to Unavailable so
	/// the scanner skips it rather than reading stale offsets.
	fn layout_value(
		&mut self,
		unit: ScanUnit,
		scanned_key: Option<&'static str>,
		fallback_value: usize,
	) -> usize {
		let (value, cov) = self.layout_parts(scanned_key, fallback_value);
		self.extend_coverage(unit, cov);
		value
	}

	/// [`layout_value`](Self::layout_value) for a unit whose only global is
	/// this one value. It assigns the unit's coverage: extending would never
	/// leave the `Unavailable` a unit starts in.
	fn layout_value_alone(
		&mut self,
		unit: ScanUnit,
		scanned_key: Option<&'static str>,
		fallback_value: usize,
	) -> usize {
		let (value, cov) = self.layout_parts(scanned_key, fallback_value);
		self.coverage[unit as usize] = cov;
		value
	}

	fn layout_parts(
		&self,
		scanned_key: Option<&'static str>,
		fallback_value: usize,
	) -> (usize, Coverage) {
		if let Some(key) = scanned_key
			&& let Some(&value) = self.scanned.get(key)
		{
			(value, self.scanned_coverage(key))
		} else if self.version == SUPPORTED_VERSION && self.build == PINNED_BUILD {
			(fallback_value, Coverage::Fallback)
		} else {
			(0, Coverage::Unavailable)
		}
	}

	/// A global that scans on modern builds but derives from an
	/// already-resolved sibling on the pinned build. Prefers the scanned
	/// value; else the derived fallback (only meaningful on PINNED_BUILD -
	/// off-pinned it's a gated 0/garbage marked Unavailable). Extends `unit`'s
	/// coverage so co-resolving globals under one ScanUnit stay consistent.
	fn scanned_or(
		&mut self,
		unit: ScanUnit,
		scanned_key: &'static str,
		derived_fallback: usize,
	) -> usize {
		let (value, cov) = if let Some(&addr) = self.scanned.get(scanned_key) {
			(addr, self.scanned_coverage(scanned_key))
		} else if self.version == SUPPORTED_VERSION && self.build == PINNED_BUILD {
			(derived_fallback, Coverage::Fallback)
		} else {
			(derived_fallback, Coverage::Unavailable)
		};
		self.extend_coverage(unit, cov);
		value
	}

	fn extend_coverage(&mut self, unit: ScanUnit, cov: Coverage) {
		let old = self.coverage[unit as usize];
		self.coverage[unit as usize] = match (old, cov) {
			(Coverage::Unavailable, _) | (_, Coverage::Unavailable) => Coverage::Unavailable,
			(Coverage::Fallback, _) | (_, Coverage::Fallback) => Coverage::Fallback,
			(Coverage::ForwardValidated, _) | (_, Coverage::ForwardValidated) => {
				Coverage::ForwardValidated
			}
			(Coverage::Scanned, Coverage::Scanned) => Coverage::Scanned,
		};
	}

	fn scanned_coverage(&self, key: &'static str) -> Coverage {
		if self.forward.contains(key) {
			Coverage::ForwardValidated
		} else {
			Coverage::Scanned
		}
	}
}

#[cfg(all(test, any(target_os = "windows", target_os = "linux")))]
mod tests {
	use super::{PROCDEFS_DELTA, STRINGS_DELTA, block_layout_intact};

	// Windows 516.1687 anchors: obj_type 0x430BC8, strings +0x28, procdefs
	// +0x48.
	#[cfg(target_os = "windows")]
	const OBJ_TYPE: usize = 0x00430BC8;
	// Linux 516.1687 anchors: obj_type 0x7F8098, strings -0x28, procdefs -0x80.
	#[cfg(target_os = "linux")]
	const OBJ_TYPE: usize = 0x007F8098;

	#[test]
	fn guard_accepts_correct_layout() {
		let strings = (OBJ_TYPE as isize + STRINGS_DELTA) as usize;
		let procdefs = (OBJ_TYPE as isize + PROCDEFS_DELTA) as usize;
		assert!(block_layout_intact(OBJ_TYPE, strings, procdefs));
	}

	#[test]
	fn guard_trips_on_shifted_anchor() {
		// strings one pointer slot early -> the block moved, so the derived
		// offsets would be wrong and the guard must reject.
		let strings = (OBJ_TYPE as isize + STRINGS_DELTA - 4) as usize;
		let procdefs = (OBJ_TYPE as isize + PROCDEFS_DELTA) as usize;
		assert!(!block_layout_intact(OBJ_TYPE, strings, procdefs));
	}

	// (build, list table pointer, its count), from `verify-recipes`'
	// `WIN_LIST_TABLE_RVAS` and `list_table_count` rows: each build where the
	// spacing changes, and the one before it.
	#[cfg(target_os = "windows")]
	#[test]
	fn list_count_matches_the_recorded_address() {
		for (build, table, count) in [
			(1685, 0x430CBC, 0x430CC0),
			(1686, 0x430CAC, 0x430CB4),
			(1688, 0x430CB4, 0x430CBC),
			(1689, 0x431CB4, 0x431CB8),
		] {
			assert_eq!(super::list_count(table, build), count, "516.{build}");
		}
	}
}

// Coverage logic is platform-independent (no live module needed), so it runs on
// any target - unlike the windows/linux layout-guard tests above.
#[cfg(test)]
mod coverage_tests {
	use super::{ALL_UNITS, Coverage, ScanUnit, Symbols};

	// Build a Symbols with every unit Scanned, then apply overrides. Addresses
	// stay 0 (Default), which is fine: availability reads coverage, not
	// addresses.
	fn syms_with(build: u32, overrides: &[(ScanUnit, Coverage)]) -> Symbols {
		let mut coverage = [Coverage::Scanned; 19];
		for (unit, cov) in overrides {
			coverage[*unit as usize] = *cov;
		}
		Symbols {
			build,
			coverage,
			..Default::default()
		}
	}

	#[test]
	fn scan_unit_indices_are_unique_and_dense() {
		// Discriminant-as-index into the coverage array must stay 0..19, no
		// gaps, no collisions - a reordered enum without matching array len
		// would corrupt availability lookups.
		let mut seen = [false; 19];
		for unit in ALL_UNITS {
			let idx = unit as usize;
			assert!(idx < 19, "index out of bounds");
			assert!(!seen[idx], "duplicate index {idx}");
			seen[idx] = true;
		}
		assert!(seen.iter().all(|s| *s), "every slot must be covered");
	}

	#[test]
	fn fallback_counts_as_complete() {
		// A pinned-build run resolves everything via fallback - still complete.
		let s = syms_with(1687, &[(ScanUnit::GlobalVars, Coverage::Fallback)]);
		assert!(!s.incomplete());
		assert!(s.available(ScanUnit::GlobalVars));
	}

	#[test]
	fn unavailable_units_are_skipped_and_flag_incomplete() {
		// The flagship non-pinned case: erase_ref + the tables scan, but
		// global-vars and suspended-procs have no recipe and no fallback ->
		// skipped, incomplete.
		let s = syms_with(1682, &[
			(ScanUnit::GlobalVars, Coverage::Unavailable),
			(ScanUnit::Suspended, Coverage::Unavailable),
		]);
		assert!(s.incomplete());
		assert!(s.available(ScanUnit::EraseRef));
		assert!(s.available(ScanUnit::Datum));
		assert!(!s.available(ScanUnit::GlobalVars));
		assert!(!s.available(ScanUnit::Suspended));
	}

	#[test]
	fn scanned_suspended_is_available_and_complete() {
		// With the SUSPENDED_SIG recipe resolving on a non-pinned build, the
		// unit is Scanned (not fallback-only), so the scan is complete and
		// the buffer walk runs.
		let s = syms_with(1682, &[(ScanUnit::Suspended, Coverage::Scanned)]);
		assert!(!s.incomplete());
		assert!(s.available(ScanUnit::Suspended));
	}

	#[test]
	fn forward_validated_counts_as_available_and_complete() {
		let s = syms_with(1686, &[
			(ScanUnit::Client, Coverage::ForwardValidated),
			(ScanUnit::GlobalVars, Coverage::ForwardValidated),
		]);
		assert!(!s.incomplete());
		assert!(s.available(ScanUnit::Client));
		assert!(s.available(ScanUnit::GlobalVars));
	}

	#[test]
	fn coverage_json_buckets_by_status() {
		let s = syms_with(1682, &[
			(ScanUnit::GlobalVars, Coverage::Unavailable),
			(ScanUnit::EraseRef, Coverage::Fallback),
			(ScanUnit::Client, Coverage::ForwardValidated),
		]);
		let v: serde_json::Value = serde_json::from_str(&s.coverage_json()).unwrap();
		assert_eq!(v["build"], 1682);
		assert_eq!(v["complete"], false);
		let has = |key: &str, label: &str| v[key].as_array().unwrap().iter().any(|x| x == label);
		assert!(has("unavailable", "global_vars"));
		assert!(has("fallback", "erase_ref"));
		assert!(has("forward_validated", "client"));
		assert!(has("scanned", "datum"));
	}
}

#[cfg(test)]
mod forward_validation_tests {
	use super::validate_forward_units;
	use byond_scan::Module;
	use std::collections::{HashMap, HashSet};

	#[test]
	fn failed_forward_unit_drops_only_its_own_recipe_keys() {
		let bytes: &'static [u8] = Box::leak(vec![0xC3].into_boxed_slice());
		let module = Module::from_parts(0, 0x1000, bytes);
		let mut scanned = HashMap::from([("global_values", 0x4000), ("byond_strings", 0x5000)]);
		let sites = HashMap::from([("global_values", 0x1000)]);
		let mut forward = HashSet::from(["global_values"]);

		validate_forward_units(&module, &mut scanned, &sites, &mut forward, 1686);

		assert!(!scanned.contains_key("global_values"));
		assert!(scanned.contains_key("byond_strings"));
		assert!(forward.is_empty());
	}
}
