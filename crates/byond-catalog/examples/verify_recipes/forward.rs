use byond_catalog::{linux, windows};
use byond_scan::{
	Module, Register,
	validation::{
		absolute_reference_count, function_has_value_access, function_references_absolute,
		has_independent_absolute_reference, is_aligned_writable,
		register_displacement_reference_count,
	},
};
use std::collections::HashMap;

pub(crate) fn validate_results(
	module: &Module,
	resolved: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
	is_linux: bool,
) -> Vec<(&'static str, Result<(), String>)> {
	vec![
		("erase_ref", validate_erase_ref(module, resolved)),
		(
			"datum",
			validate_derived_table(module, resolved, "datum_table_ptr", is_linux),
		),
		(
			"atom_a",
			validate_derived_table(module, resolved, "atom_a_table_ptr", is_linux),
		),
		(
			"atom_b",
			validate_derived_table(module, resolved, "atom_b_table_ptr", is_linux),
		),
		(
			"area",
			validate_derived_table(module, resolved, "area_table_ptr", is_linux),
		),
		(
			"image",
			validate_derived_table(module, resolved, "image_table_ptr", is_linux),
		),
		(
			"client",
			validate_client(module, resolved, extraction_sites, is_linux),
		),
		("client_lists", validate_client_lists(resolved)),
		(
			"global_vars",
			validate_global_vars(module, resolved, extraction_sites),
		),
		(
			"list",
			validate_derived_table(module, resolved, "list_table_ptr", is_linux),
		),
		(
			"strings",
			validate_accessor_table(
				module,
				resolved,
				extraction_sites,
				"byond_strings",
				is_linux,
			),
		),
		(
			"obj_type",
			validate_accessor_table(
				module,
				resolved,
				extraction_sites,
				"obj_type_table",
				is_linux,
			),
		),
		(
			"procdefs",
			validate_accessor_table(
				module,
				resolved,
				extraction_sites,
				"byond_procdefs",
				is_linux,
			),
		),
		(
			"suspended_procs",
			validate_suspended(module, resolved, extraction_sites, is_linux),
		),
	]
}

fn validate_erase_ref(
	module: &Module,
	resolved: &HashMap<&'static str, usize>,
) -> Result<(), String> {
	let erase_ref = required(resolved, "erase_ref")?;
	let client_table = required(resolved, "client_table_ptr")?;
	if !module.is_executable(erase_ref) {
		return Err("entry is not executable".into());
	}
	if !function_references_absolute(module, erase_ref, client_table) {
		return Err("entry does not reference the client table".into());
	}
	Ok(())
}

fn validate_accessor_table(
	module: &Module,
	resolved: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
	key: &'static str,
	is_linux: bool,
) -> Result<(), String> {
	let table = required(resolved, key)?;
	let count = adjacent(table, is_linux);
	let site = required(extraction_sites, key)?;
	if !is_aligned_writable(module, table) || !is_aligned_writable(module, count) {
		return Err(format!("{key} or count is not writable module data"));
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
	resolved: &HashMap<&'static str, usize>,
	key: &'static str,
	is_linux: bool,
) -> Result<(), String> {
	let table = required(resolved, key)?;
	let count = adjacent(table, is_linux);
	if !is_aligned_writable(module, table) || !is_aligned_writable(module, count) {
		return Err(format!("{key} or count is not writable module data"));
	}
	if absolute_reference_count(module, table, None) == 0 {
		return Err(format!("{key} has no independent code reference"));
	}
	Ok(())
}

fn validate_global_vars(
	module: &Module,
	resolved: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
) -> Result<(), String> {
	const KEYS: [&str; 3] = ["global_values", "variable_names", "global_values_len"];
	let values = [
		required(resolved, KEYS[0])?,
		required(resolved, KEYS[1])?,
		required(resolved, KEYS[2])?,
	];
	if values
		.iter()
		.any(|value| !is_aligned_writable(module, *value))
	{
		return Err("one or more globals are not writable module data".into());
	}
	if values[0] == values[1] || values[0] == values[2] || values[1] == values[2] {
		return Err("global addresses are not distinct".into());
	}
	for (key, value) in KEYS.into_iter().zip(values) {
		let site = required(extraction_sites, key)?;
		if !has_independent_absolute_reference(module, value, site) {
			return Err(format!("{key} is not referenced outside the loader"));
		}
	}
	Ok(())
}

fn validate_suspended(
	module: &Module,
	resolved: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
	is_linux: bool,
) -> Result<(), String> {
	let front = required(resolved, "suspended_procs_front")?;
	let back = required(resolved, "suspended_procs_back")?;
	let buffer = required(resolved, "suspended_procs_buffer")?;
	if back != adjacent(front, is_linux) {
		return Err("front/back adjacency changed".into());
	}
	if [front, back, buffer]
		.iter()
		.any(|value| !is_aligned_writable(module, *value))
	{
		return Err("one or more queue globals are not writable module data".into());
	}
	let site = required(extraction_sites, "suspended_procs_front")?;
	for (key, value) in [
		("suspended_procs_front", front),
		("suspended_procs_back", back),
		("suspended_procs_buffer", buffer),
	] {
		if !has_independent_absolute_reference(module, value, site) {
			return Err(format!(
				"{key} is not referenced outside the enqueue anchor"
			));
		}
	}
	Ok(())
}

fn validate_client(
	module: &Module,
	resolved: &HashMap<&'static str, usize>,
	extraction_sites: &HashMap<&'static str, usize>,
	is_linux: bool,
) -> Result<(), String> {
	validate_accessor_table(
		module,
		resolved,
		extraction_sites,
		"client_table_ptr",
		is_linux,
	)?;
	let mob = required(resolved, "client_mob_offset")?;
	let slot_a = required(resolved, "client_slot_a_offset")?;
	let slot_b = required(resolved, "client_slot_b_offset")?;
	let varblock = required(resolved, "client_varblock_offset")?;
	let world = required(resolved, "client_world_slot_offset")?;
	if [mob, slot_a, slot_b, varblock, world]
		.iter()
		.any(|offset| !offset.is_multiple_of(4) || *offset > 0x1000)
	{
		return Err("client layout has an unaligned or implausible offset".into());
	}
	if !(mob < slot_a && slot_a + 8 <= slot_b && slot_b + 8 <= varblock && varblock < world) {
		return Err("client field order changed".into());
	}
	let value_fields = if is_linux {
		[
			("client_mob_offset", Register::EBX),
			("client_slot_a_offset", Register::EBX),
			("client_slot_b_offset", Register::EBX),
			("client_world_slot_offset", Register::EBX),
		]
	} else {
		[
			("client_mob_offset", Register::EDI),
			("client_slot_a_offset", Register::ESI),
			("client_slot_b_offset", Register::ESI),
			("client_world_slot_offset", Register::ESI),
		]
	};
	for (key, base) in value_fields {
		let site = required(extraction_sites, key)?;
		let offset = required(resolved, key)?;
		if !function_has_value_access(module, site, base, offset) {
			return Err(format!("{key} is not used as an 8-byte Value"));
		}
	}
	if register_displacement_reference_count(module, varblock) < 2 {
		return Err("client VarBlock offset has no second, unrelated use".into());
	}
	Ok(())
}

// Same shape-only check as byond-heap's `validate_client_lists`: the two lists
// are 48-byte containers sitting in order between slot B and the world slot.
fn validate_client_lists(resolved: &HashMap<&'static str, usize>) -> Result<(), String> {
	const LIST_SIZE: usize = 48;
	let images = required(resolved, "client_images_offset")?;
	let screen = required(resolved, "client_screen_offset")?;
	let slot_b = required(resolved, "client_slot_b_offset")?;
	let world = required(resolved, "client_world_slot_offset")?;
	if !images.is_multiple_of(4) || !screen.is_multiple_of(4) {
		return Err("client list offset is unaligned".into());
	}
	if !(slot_b + 8 <= images && images + LIST_SIZE <= screen && screen + LIST_SIZE <= world) {
		return Err("client list offsets violate the verified field order".into());
	}
	Ok(())
}

fn adjacent(address: usize, is_linux: bool) -> usize {
	let delta = if is_linux {
		linux::COUNT_DELTA
	} else {
		windows::COUNT_DELTA
	};
	(address as isize + delta) as usize
}

fn required(values: &HashMap<&'static str, usize>, key: &'static str) -> Result<usize, String> {
	values
		.get(key)
		.copied()
		.ok_or_else(|| format!("required recipe {key} did not resolve"))
}
