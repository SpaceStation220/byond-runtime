//! Exports the Rust recipe catalogs as JSON for byond-re's IDA bootstrap.
//!
//! ```text
//! cargo run -p byond-catalog --example dump-catalog > ../byond-re/scripts/recipe_catalog.json
//! cargo run -p byond-catalog --example dump-catalog -- --check ../byond-re/scripts/recipe_catalog.json
//! ```
//!
//! `--check` fails when the committed catalog is stale.

use byond_catalog::{linux, windows};
use byond_scan::{Anchor, Extract, OperandSelect, Recipe, RegMemDispSelect, SignatureTreatment};

fn main() {
	let rendered = render();
	let mut args = std::env::args().skip(1);
	let Some(flag) = args.next() else {
		print!("{rendered}");
		return;
	};
	assert_eq!(flag, "--check", "usage: dump-catalog [--check <path>]");
	let path = args.next().expect("--check needs a path");
	// CRLF and LF catalogs are intentionally different
	let current = std::fs::read_to_string(&path).unwrap_or_default();
	if current == rendered {
		println!("dump-catalog --check:{path} is up to date.");
		return;
	}
	println!("dump-catalog --check:{path} is STALE. Re-run without --check to regenerate.");
	std::process::exit(1);
}

fn render() -> String {
	let mut out = String::with_capacity(64 * 1024);
	out.push_str("{\n");
	out.push_str(
		"\t\"_generated_by\": \"cargo run -p byond-catalog --example \
		 dump-catalog\",\n\t\"_source\": \"crates/byond-catalog/src/ - edit there, never here\",\n",
	);
	platform(
		&mut out,
		"windows",
		windows::COUNT_DELTA,
		&[
			windows::CATALOG,
			windows::CENSUS_CATALOG,
			windows::IMAGE_CLEANUP_CATALOG,
			windows::JIT_CATALOG,
			windows::LIST_OPS_CATALOG,
			windows::TYPE_PREDICATE_CATALOG,
			windows::TRACY_CATALOG,
			windows::SPEEDUPS_CATALOG,
			windows::AUXTOOLS_CATALOG,
			windows::RECORDER_CATALOG,
		],
		windows::VERIFY_EXTRA,
	);
	out.push_str(",\n");
	platform(
		&mut out,
		"linux",
		linux::COUNT_DELTA,
		&[
			linux::CATALOG,
			linux::CENSUS_CATALOG,
			linux::IMAGE_CLEANUP_CATALOG,
			linux::JIT_CATALOG,
			linux::LIST_OPS_CATALOG,
			linux::TRACY_CATALOG,
			linux::SPEEDUPS_CATALOG,
			linux::AUXTOOLS_CATALOG,
			linux::RECORDER_CATALOG,
		],
		linux::VERIFY_EXTRA,
	);
	out.push_str("\n}\n");
	out
}

/// Writes shipped recipes followed by verification-only recipes.
///
/// The generator cannot detect an omitted list, so this order must match
/// `verify_recipes`.
fn platform(
	out: &mut String,
	name: &str,
	count_delta: isize,
	shipped: &[&[Recipe]],
	verify_extra: &[Recipe],
) {
	out.push_str(&format!("\t\"{name}\": {{\n"));
	out.push_str(&format!("\t\t\"count_delta\": {count_delta},\n"));
	out.push_str("\t\t\"recipes\": [\n");
	let shipped_count: usize = shipped.iter().map(|list| list.len()).sum();
	let total = shipped_count + verify_extra.len();
	for (i, recipe) in shipped
		.iter()
		.copied()
		.flatten()
		.chain(verify_extra)
		.enumerate()
	{
		let verify_only = i >= shipped_count;
		out.push_str(&recipe_json(recipe, verify_only));
		out.push_str(if i + 1 == total { "\n" } else { ",\n" });
	}
	out.push_str("\t\t]\n\t}");
}

fn recipe_json(recipe: &Recipe, verify_only: bool) -> String {
	let hops = recipe
		.hops
		.iter()
		.map(usize::to_string)
		.collect::<Vec<_>>()
		.join(", ");
	format!(
		"\t\t\t{{\"name\": {}, \"min\": {}, \"max\": {}, \"verify_only\": {verify_only}, \
		 \"hops\": [{hops}], \"anchor\": {}, \"extract\": {}}}",
		quote(recipe.name),
		recipe.versions.min,
		recipe.versions.max,
		anchor_json(&recipe.anchor),
		extract_json(&recipe.extract),
	)
}

fn anchor_json(anchor: &Anchor) -> String {
	match anchor {
		Anchor::Export(name) => format!(
			"{{\"kind\": \"export\", \"symbol\": {}}}",
			quote(&name.to_string_lossy())
		),
		Anchor::Signature(treatment, mask) => {
			let (kind, offset) = match treatment {
				SignatureTreatment::NoOffset => ("no_offset", 0),
				SignatureTreatment::OffsetByInt(n) => ("offset_by_int", *n),
				SignatureTreatment::OffsetByCall => ("offset_by_call", 0),
				SignatureTreatment::RewindTo { window, .. } => ("rewind_to", *window as isize),
			};
			// The rewind landmark is a mask of its own, so it needs a field the
			// scalar `treatment_offset` cannot carry.
			let rewind = match treatment {
				SignatureTreatment::RewindTo { mask, .. } => {
					format!(", \"rewind_mask\": {}", quote(mask))
				}
				SignatureTreatment::NoOffset
				| SignatureTreatment::OffsetByInt(_)
				| SignatureTreatment::OffsetByCall => String::new(),
			};
			format!(
				"{{\"kind\": \"signature\", \"treatment\": \"{kind}\", \"treatment_offset\": \
				 {offset}{rewind}, \"mask\": {}}}",
				quote(mask)
			)
		}
		Anchor::From(symbol) => format!("{{\"kind\": \"from\", \"symbol\": {}}}", quote(symbol)),
	}
}

fn extract_json(extract: &Extract) -> String {
	match extract {
		Extract::Entry => "{\"kind\": \"entry\"}".to_owned(),
		Extract::AbsMem(select) => {
			format!("{{\"kind\": \"abs_mem\", {}}}", operand_select_json(select))
		}
		Extract::RegMemDisp(select) => format!(
			"{{\"kind\": \"reg_mem_disp\", {}}}",
			reg_mem_disp_json(select)
		),
		Extract::RegMemDispAfterAbsMem { after, select } => format!(
			"{{\"kind\": \"reg_mem_disp_after_abs_mem\", \"after\": {}, {}}}",
			quote(after),
			reg_mem_disp_json(select)
		),
		Extract::Offset(delta) => format!("{{\"kind\": \"offset\", \"delta\": {delta}}}"),
	}
}

fn operand_select_json(select: &OperandSelect) -> String {
	match select {
		OperandSelect::FirstAbsMem => "\"select\": \"first\", \"index\": 0".to_owned(),
		OperandSelect::NthAbsMem(index) => format!("\"select\": \"nth\", \"index\": {index}"),
		OperandSelect::AfterTagCompare(tag) => {
			format!("\"select\": \"after_tag_compare\", \"tag\": {tag}")
		}
	}
}

fn reg_mem_disp_json(select: &RegMemDispSelect) -> String {
	match select {
		RegMemDispSelect::First { base } => {
			format!("\"select\": \"first\", \"base\": \"{base:?}\", \"index\": 0")
		}
		RegMemDispSelect::Nth { base, index } => {
			format!("\"select\": \"nth\", \"base\": \"{base:?}\", \"index\": {index}")
		}
	}
}

/// Escapes the catalog's identifiers, masks, and register names.
fn quote(value: &str) -> String {
	let mut out = String::with_capacity(value.len() + 2);
	out.push('"');
	for ch in value.chars() {
		match ch {
			'"' => out.push_str("\\\""),
			'\\' => out.push_str("\\\\"),
			'\n' => out.push_str("\\n"),
			'\r' => out.push_str("\\r"),
			'\t' => out.push_str("\\t"),
			c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
			c => out.push(c),
		}
	}
	out.push('"');
	out
}
