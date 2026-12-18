//! Checks catalog recipes against a BYOND module and pinned expectations.

use std::collections::HashMap;

use byond_catalog::{linux, windows};
use byond_scan::{Recipe, resolve_recipe_with_trace};

mod expectations;
mod forward;
mod loader;

struct Expect {
	name: &'static str,
	expected: &'static [(u32, usize)],
	kind: ExpectKind,
}

#[derive(Clone, Copy)]
enum ExpectKind {
	Rva,
	Value,
}

fn main() {
	let mut positional = std::env::args().skip(1).filter(|a| !a.starts_with("--"));
	let module_path = positional
		.next()
		.expect("usage: verify-recipes <byondcore.dll | libbyond.so> [build] [--live]");
	let build: u32 = positional
		.next()
		.and_then(|s| s.parse().ok())
		.unwrap_or(1669);
	let live = std::env::args().any(|a| a == "--live");
	let forward_probe = std::env::args().any(|a| a == "--forward-probe");

	let is_linux = module_path.ends_with(".so");
	let (module, source) = if is_linux {
		loader::linux(&module_path, live)
	} else {
		loader::windows(&module_path)
	};
	let (recipe_set, expectations): (Vec<&Recipe>, &[Expect]) = if is_linux {
		(
			linux::CATALOG
				.iter()
				.chain(linux::CENSUS_CATALOG)
				.chain(linux::IMAGE_CLEANUP_CATALOG)
				.chain(linux::JIT_CATALOG)
				.chain(linux::LIST_OPS_CATALOG)
				.chain(linux::TRACY_CATALOG)
				.chain(linux::SPEEDUPS_CATALOG)
				.chain(linux::AUXTOOLS_CATALOG)
				.chain(linux::RECORDER_CATALOG)
				.chain(linux::VERIFY_EXTRA)
				.collect(),
			expectations::EXPECT_LINUX,
		)
	} else {
		(
			windows::CATALOG
				.iter()
				.chain(windows::CENSUS_CATALOG)
				.chain(windows::IMAGE_CLEANUP_CATALOG)
				.chain(windows::JIT_CATALOG)
				.chain(windows::LIST_OPS_CATALOG)
				.chain(windows::TYPE_PREDICATE_CATALOG)
				.chain(windows::TRACY_CATALOG)
				.chain(windows::SPEEDUPS_CATALOG)
				.chain(windows::AUXTOOLS_CATALOG)
				.chain(windows::RECORDER_CATALOG)
				.chain(windows::VERIFY_EXTRA)
				.collect(),
			expectations::EXPECT_WINDOWS,
		)
	};

	let base = module.base();
	println!(
		"module = {module_path} ({source}), base = 0x{base:X}, range_start = 0x{:X}, build arg = \
		 {build}",
		module.range_start()
	);
	match byond_scan::version() {
		Ok((v, b)) => println!("Byond_GetVersion -> version {v}, build {b}"),
		Err(e) => println!("Byond_GetVersion unavailable ({e}) - fine for address resolution"),
	}

	let mut ok = true;
	let mut resolved: HashMap<&'static str, usize> = HashMap::new();
	let mut extraction_sites: HashMap<&'static str, usize> = HashMap::new();
	for recipe in recipe_set {
		let Some(exp) = expectations.iter().find(|e| e.name == recipe.name) else {
			ok = false;
			println!(
				"{:<24} NO EXPECTATION ROW - add one to expectations.rs",
				recipe.name
			);
			continue;
		};
		let in_verified_range = recipe.versions.contains(build);
		let forward_eligible =
			forward_probe && build > recipe.versions.max && recipe.versions.max != u32::MAX;
		if !in_verified_range && !forward_eligible {
			println!(
				"{:<24} skipped (verified builds {}..={}; pass --forward-probe only for a newer \
				 516 build)",
				recipe.name, recipe.versions.min, recipe.versions.max
			);
			continue;
		}
		match resolve_recipe_with_trace(&module, recipe, |name| resolved.get(name).copied()) {
			Ok(result) => {
				let addr = result.value;
				resolved.insert(recipe.name, addr);
				extraction_sites.insert(recipe.name, result.extraction_address);
				let got = match exp.kind {
					ExpectKind::Rva => addr - base,
					ExpectKind::Value => addr,
				};
				let label = match exp.kind {
					ExpectKind::Rva => "RVA",
					ExpectKind::Value => "value",
				};
				match exp.expected.iter().find(|(b, _)| *b == build) {
					Some((_, want)) => {
						let pass = got == *want;
						ok &= pass;
						println!(
							"{:<24} resolved {label} 0x{got:X}  expected(build {build}) \
							 0x{want:X}  {}",
							recipe.name,
							if pass { "OK" } else { "MISMATCH" }
						);
					}
					None if forward_probe => println!(
						"{:<24} resolved {label} 0x{got:X}  (forward probe; no exact expectation)",
						recipe.name,
					),
					None => {
						ok = false;
						println!(
							"{:<24} resolved {label} 0x{got:X}  MISSING EXPECTATION for verified \
							 build {build}",
							recipe.name,
						);
					}
				}
			}
			Err(e) => {
				ok = false;
				println!("{:<18} FAILED: {e}", recipe.name);
			}
		}
	}
	if forward_probe {
		for (unit, result) in
			forward::validate_results(&module, &resolved, &extraction_sites, is_linux)
		{
			match result {
				Ok(()) => println!("{unit:<24} forward validation OK"),
				Err(reason) => {
					ok = false;
					println!("{unit:<24} FORWARD VALIDATION FAILED: {reason}");
				}
			}
		}
	}
	println!(
		"\n{}",
		if ok {
			"all checked recipe expectations passed"
		} else {
			"see mismatches above"
		}
	);
	std::process::exit(i32::from(!ok));
}
