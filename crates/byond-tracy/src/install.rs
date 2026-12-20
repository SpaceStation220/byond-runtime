//! Finding the wrapped functions and patching them.

#[cfg(not(target_os = "windows"))]
use byond_catalog::linux::{
	CATALOG, IMAGE_CLEANUP_CATALOG, JIT_CATALOG, SPEEDUPS_CATALOG, TRACY_CATALOG,
};
#[cfg(target_os = "windows")]
use byond_catalog::windows::{
	CATALOG, IMAGE_CLEANUP_CATALOG, JIT_CATALOG, SPEEDUPS_CATALOG, TRACY_CATALOG,
};
use byond_scan::{Module, Recipe, RecipeApplicability, resolve_recipe};
use retour::RawDetour;
use std::{cell::RefCell, ffi::c_void};

const SUPPORTED_VERSION: u32 = 516;

unsafe extern "C" {
	static mut byond_tracy_exec_proc_original: *const c_void;
	static mut byond_tracy_server_tick_original: *const c_void;
	static mut byond_tracy_send_maps_original: *const c_void;

	// Only their addresses are taken, so the signatures here do not matter.
	fn byond_tracy_exec_proc_hook();
	fn byond_tracy_server_tick_hook();
	fn byond_tracy_send_maps_hook();

	static mut byond_tracy_erase_ref_original: *const c_void;
	static mut byond_tracy_erase_image_ref_original: *const c_void;
	static mut byond_tracy_scan_mem_original: *const c_void;
	static mut byond_tracy_json_encode_original: *const c_void;
	static mut byond_tracy_json_decode_original: *const c_void;
	fn byond_tracy_erase_ref_hook();
	fn byond_tracy_erase_image_ref_hook();
	fn byond_tracy_scan_mem_hook();
	fn byond_tracy_json_encode_hook();
	fn byond_tracy_json_decode_hook();
}

#[cfg(target_os = "windows")]
unsafe extern "C" {
	static mut byond_tracy_call_ext_invoke_original: *const c_void;
	static mut byond_tracy_load_ext_make_ref_original: *const c_void;
	static mut byond_tracy_call_ext_loaded_invoke_original: *const c_void;
	fn byond_tracy_call_ext_invoke_hook();
	fn byond_tracy_load_ext_make_ref_hook();
	fn byond_tracy_call_ext_loaded_invoke_hook();
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
	static mut byond_tracy_ext_lib_resolve_function_original: *const c_void;
	static mut byond_tracy_ext_func_invoke_original: *const c_void;
	fn byond_tracy_ext_lib_resolve_function_hook();
	fn byond_tracy_ext_func_invoke_hook();

	static mut byond_tracy_send_maps_client_original: *const c_void;
	fn byond_tracy_send_maps_client_hook();
	static mut byond_tracy_send_client_atom_deltas_original: *const c_void;
	fn byond_tracy_send_client_atom_deltas_hook();
	static mut byond_tracy_send_client_mob_changes_original: *const c_void;
	fn byond_tracy_send_client_mob_changes_hook();
	static mut byond_tracy_send_client_turfmap_original: *const c_void;
	fn byond_tracy_send_client_turfmap_hook();
	static mut byond_tracy_send_client_animations_original: *const c_void;
	fn byond_tracy_send_client_animations_hook();
	static mut byond_tracy_send_maps_thread_dispatch_original: *const c_void;
	fn byond_tracy_send_maps_thread_dispatch_hook();

	static mut byond_tracy_rebalance_strings_original: *const c_void;
	fn byond_tracy_rebalance_strings_hook();
	static mut byond_tracy_turf_slot_gc_original: *const c_void;
	fn byond_tracy_turf_slot_gc_hook();
	static mut byond_tracy_pathfind_step_dir_original: *const c_void;
	fn byond_tracy_pathfind_step_dir_hook();

	fn byond_tracy_patch_rel32(call_site: usize, new_rel32: i32) -> bool;

	static mut byond_tracy_map_changes_consume_target: *const c_void;
	fn byond_tracy_map_changes_consume_call();
	static mut byond_tracy_map_deleted_images_target: *const c_void;
	fn byond_tracy_map_deleted_images_call();
	static mut byond_tracy_map_hud_open_target: *const c_void;
	fn byond_tracy_map_hud_open_call();
	static mut byond_tracy_map_hud_close_target: *const c_void;
	fn byond_tracy_map_hud_close_call();
	static mut byond_tracy_map_statpanel_target: *const c_void;
	fn byond_tracy_map_statpanel_call();
	static mut byond_tracy_map_client_prep_target: *const c_void;
	fn byond_tracy_map_client_prep_call();
	static mut byond_tracy_map_worker_callbacks_target: *const c_void;
	fn byond_tracy_map_worker_callbacks_call();
	static mut byond_tracy_map_update_chunks_target: *const c_void;
	fn byond_tracy_map_update_chunks_call();
	static mut byond_tracy_map_changed_turfs_target: *const c_void;
	fn byond_tracy_map_changed_turfs_call();
	static mut byond_tracy_map_turf_chunk_info_target: *const c_void;
	fn byond_tracy_map_turf_chunk_info_call();
	static mut byond_tracy_map_vis_check_open_target: *const c_void;
	fn byond_tracy_map_vis_check_open_call();
	static mut byond_tracy_map_turf_loop_open_target: *const c_void;
	fn byond_tracy_map_turf_loop_open_call();
	static mut byond_tracy_map_movables_close_target: *const c_void;
	fn byond_tracy_map_movables_close_call();
}

#[cfg(target_os = "linux")]
struct CallPatch {
	site: usize,
	original_rel32: i32,
}

#[cfg(target_os = "linux")]
impl Drop for CallPatch {
	fn drop(&mut self) {
		// SAFETY: `self.site` was verified as an `E8 rel32` instruction when
		// the patch was installed.
		unsafe {
			byond_tracy_patch_rel32(self.site, self.original_rel32);
		}
	}
}

thread_local! {
	// Dropping a `RawDetour` or `CallPatch` disables it.
	static DETOURS: RefCell<Vec<RawDetour>> = const { RefCell::new(Vec::new()) };
	#[cfg(target_os = "linux")]
	static CALL_PATCHES: RefCell<Vec<CallPatch>> = const { RefCell::new(Vec::new()) };
	static SKIPPED_HOOKS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn verified(recipe: &Recipe, version: u32, build: u32) -> bool {
	recipe
		.versions
		.applicability(version, build, SUPPORTED_VERSION)
		== Some(RecipeApplicability::Verified)
}

/// Only builds the recipe was checked on. A forward build could match the mask
/// on a different function, and wrapping the wrong one crashes rather than
/// failing to resolve. `resolved` answers for the recipes this one is anchored
/// on.
fn resolve(
	module: &Module,
	(version, build): (u32, u32),
	name: &str,
	resolved: impl Fn(&str) -> Option<usize>,
) -> Result<usize, String> {
	let recipe = JIT_CATALOG
		.iter()
		.chain(TRACY_CATALOG)
		.chain(SPEEDUPS_CATALOG)
		.chain(CATALOG)
		.chain(IMAGE_CLEANUP_CATALOG)
		.filter(|recipe| recipe.name == name)
		// A name can have one recipe per run of builds. Take the one checked on
		// this build, else the last, so the error names the newest range.
		.max_by_key(|recipe| verified(recipe, version, build))
		.ok_or_else(|| format!("byond_scan has no recipe named {name}"))?;
	if !verified(recipe, version, build) {
		return Err(format!(
			"{name} is not verified on BYOND {version}.{build} (verified 516.{}..=516.{})",
			recipe.versions.min, recipe.versions.max
		));
	}
	resolve_recipe(module, recipe, resolved).map_err(|err| format!("{name}: {err}"))
}

fn detour(
	name: &str,
	address: usize,
	hook: *const (),
	original: *mut *const c_void,
) -> Result<RawDetour, String> {
	let detour = unsafe { RawDetour::new(address as *const (), hook) }
		.map_err(|err| format!("could not build the {name} detour: {err}"))?;
	// Before enabling: the wrapper calls through this the moment it is live.
	unsafe { *original = detour.trampoline() as *const () as *const c_void };
	unsafe { detour.enable() }
		.map_err(|err| format!("could not enable the {name} detour: {err}"))?;
	Ok(detour)
}

/// The hard-delete zones are optional. A build their recipes were not checked
/// on, or a function that cannot be found, costs these zones and nothing else,
/// so a failure here is reported through `skipped_hooks` instead of refusing
/// the whole profiler.
fn install_erasure(module: &Module, build: (u32, u32)) -> (Vec<RawDetour>, Vec<String>) {
	let erase_ref = match resolve(module, build, "erase_ref", |_| None) {
		Ok(address) => address,
		Err(err) => return (Vec::new(), vec![err]),
	};
	let from_erase_ref = |name: &str| (name == "erase_ref").then_some(erase_ref);
	let targets = [
		(
			"erase_ref",
			Ok(erase_ref),
			byond_tracy_erase_ref_hook as *const (),
			&raw mut byond_tracy_erase_ref_original,
		),
		(
			"erase_image_ref",
			resolve(module, build, "erase_image_ref", from_erase_ref),
			byond_tracy_erase_image_ref_hook as *const (),
			&raw mut byond_tracy_erase_image_ref_original,
		),
		(
			"scan_mem",
			resolve(module, build, "scan_mem", from_erase_ref),
			byond_tracy_scan_mem_hook as *const (),
			&raw mut byond_tracy_scan_mem_original,
		),
	];
	let mut detours = Vec::new();
	let mut skipped = Vec::new();
	for (name, address, hook, original) in targets {
		match address.and_then(|address| detour(name, address, hook, original)) {
			Ok(detour) => detours.push(detour),
			Err(err) => skipped.push(err),
		}
	}
	(detours, skipped)
}

/// Optional: `json_encode` and `json_decode` zones on both platforms.
fn install_json(module: &Module, build: (u32, u32)) -> (Vec<RawDetour>, Vec<String>) {
	#[cfg(target_os = "windows")]
	let (encode_name, decode_name) = ("json_encode_value", "json_decode_text");
	#[cfg(not(target_os = "windows"))]
	let (encode_name, decode_name) = ("json_encode_write_value", "json_parse_value");
	let targets = [
		(
			encode_name,
			byond_tracy_json_encode_hook as *const (),
			&raw mut byond_tracy_json_encode_original,
		),
		(
			decode_name,
			byond_tracy_json_decode_hook as *const (),
			&raw mut byond_tracy_json_decode_original,
		),
	];
	let mut detours = Vec::new();
	let mut skipped = Vec::new();
	for (name, hook, original) in targets {
		match resolve(module, build, name, |_| None)
			.and_then(|address| detour(name, address, hook, original))
		{
			Ok(detour) => detours.push(detour),
			Err(err) => skipped.push(err),
		}
	}
	(detours, skipped)
}

/// Optional for the same reason as the hard-delete zones.
#[cfg(target_os = "linux")]
fn install_rebalance_strings(module: &Module, build: (u32, u32)) -> Result<RawDetour, String> {
	let address = resolve(module, build, "rebalance_strings", |_| None)?;
	detour(
		"rebalance_strings",
		address,
		byond_tracy_rebalance_strings_hook as *const (),
		&raw mut byond_tracy_rebalance_strings_original,
	)
}

/// Optional for the same reason as the hard-delete zones.
#[cfg(target_os = "linux")]
fn install_turf_slot_gc(module: &Module, build: (u32, u32)) -> Result<RawDetour, String> {
	let address = resolve(module, build, "turf_slot_gc", |_| None)?;
	detour(
		"turf_slot_gc",
		address,
		byond_tracy_turf_slot_gc_hook as *const (),
		&raw mut byond_tracy_turf_slot_gc_original,
	)
}

/// Optional for the same reason as the hard-delete zones.
#[cfg(target_os = "linux")]
fn install_pathfind_step_dir(module: &Module, build: (u32, u32)) -> Result<RawDetour, String> {
	let address = resolve(module, build, "pathfind_step_dir", |_| None)?;
	detour(
		"pathfind_step_dir",
		address,
		byond_tracy_pathfind_step_dir_hook as *const (),
		&raw mut byond_tracy_pathfind_step_dir_original,
	)
}

/// Optional call-site patches inside `send_maps` and `send_maps_client` on
/// Linux 516.1687. Every site's opcode and original `rel32` is checked before
/// any byte is written, so a conflicting patch leaves all 17 sites untouched.
#[cfg(target_os = "linux")]
fn install_map_subzones(
	send_maps: usize,
	send_maps_client: usize,
) -> Result<Vec<CallPatch>, String> {
	struct Site {
		name: &'static str,
		site: usize,
		expected_rel32: i32,
		wrapper: *const (),
		target: *mut *const c_void,
	}

	let sites = [
		Site {
			name: "map_changes_consume",
			site: send_maps + 0x0035,
			expected_rel32: 0xFFFA_98C6u32 as i32,
			wrapper: byond_tracy_map_changes_consume_call as *const (),
			target: &raw mut byond_tracy_map_changes_consume_target,
		},
		Site {
			name: "map_worker_callbacks_1",
			site: send_maps + 0x0158,
			expected_rel32: 0x0015_AA83u32 as i32,
			wrapper: byond_tracy_map_worker_callbacks_call as *const (),
			target: &raw mut byond_tracy_map_worker_callbacks_target,
		},
		Site {
			name: "map_worker_callbacks_2",
			site: send_maps + 0x0164,
			expected_rel32: 0x0015_AA77u32 as i32,
			wrapper: byond_tracy_map_worker_callbacks_call as *const (),
			target: &raw mut byond_tracy_map_worker_callbacks_target,
		},
		Site {
			name: "map_deleted_images_1",
			site: send_maps + 0x022C,
			expected_rel32: 0xFFFE_7F9Fu32 as i32,
			wrapper: byond_tracy_map_deleted_images_call as *const (),
			target: &raw mut byond_tracy_map_deleted_images_target,
		},
		Site {
			name: "map_hud_open",
			site: send_maps + 0x0360,
			expected_rel32: 0x000C_F1DBu32 as i32,
			wrapper: byond_tracy_map_hud_open_call as *const (),
			target: &raw mut byond_tracy_map_hud_open_target,
		},
		Site {
			name: "map_deleted_images_2",
			site: send_maps + 0x070E,
			expected_rel32: 0xFFFE_7ABDu32 as i32,
			wrapper: byond_tracy_map_deleted_images_call as *const (),
			target: &raw mut byond_tracy_map_deleted_images_target,
		},
		Site {
			name: "map_statpanel_1",
			site: send_maps + 0x0795,
			expected_rel32: 0xFFFE_8936u32 as i32,
			wrapper: byond_tracy_map_statpanel_call as *const (),
			target: &raw mut byond_tracy_map_statpanel_target,
		},
		Site {
			name: "map_hud_close",
			site: send_maps + 0x0920,
			expected_rel32: 0x0012_B39Bu32 as i32,
			wrapper: byond_tracy_map_hud_close_call as *const (),
			target: &raw mut byond_tracy_map_hud_close_target,
		},
		Site {
			name: "map_statpanel_2",
			site: send_maps + 0x097A,
			expected_rel32: 0xFFFE_8751u32 as i32,
			wrapper: byond_tracy_map_statpanel_call as *const (),
			target: &raw mut byond_tracy_map_statpanel_target,
		},
		Site {
			name: "map_client_prep",
			site: send_maps + 0x09DF,
			expected_rel32: 0xFFFF_1B3Cu32 as i32,
			wrapper: byond_tracy_map_client_prep_call as *const (),
			target: &raw mut byond_tracy_map_client_prep_target,
		},
		Site {
			name: "map_statpanel_3",
			site: send_maps + 0x0EA5,
			expected_rel32: 0xFFFE_8226u32 as i32,
			wrapper: byond_tracy_map_statpanel_call as *const (),
			target: &raw mut byond_tracy_map_statpanel_target,
		},
		Site {
			name: "map_vis_check_open",
			site: send_maps_client + 0x0213,
			expected_rel32: 0xFFFF_1A28u32 as i32,
			wrapper: byond_tracy_map_vis_check_open_call as *const (),
			target: &raw mut byond_tracy_map_vis_check_open_target,
		},
		Site {
			name: "map_turf_loop_open",
			site: send_maps_client + 0x067D,
			expected_rel32: 0xFFF8_9FDEu32 as i32,
			wrapper: byond_tracy_map_turf_loop_open_call as *const (),
			target: &raw mut byond_tracy_map_turf_loop_open_target,
		},
		Site {
			name: "map_turf_chunk_info",
			site: send_maps_client + 0x0A65,
			expected_rel32: 0xFFFF_CFD6u32 as i32,
			wrapper: byond_tracy_map_turf_chunk_info_call as *const (),
			target: &raw mut byond_tracy_map_turf_chunk_info_target,
		},
		Site {
			name: "map_update_chunks",
			site: send_maps_client + 0x0BB3,
			expected_rel32: 0xFFFA_3628u32 as i32,
			wrapper: byond_tracy_map_update_chunks_call as *const (),
			target: &raw mut byond_tracy_map_update_chunks_target,
		},
		Site {
			name: "map_changed_turfs",
			site: send_maps_client + 0x0D02,
			expected_rel32: 0xFFFF_D319u32 as i32,
			wrapper: byond_tracy_map_changed_turfs_call as *const (),
			target: &raw mut byond_tracy_map_changed_turfs_target,
		},
		Site {
			name: "map_movables_close",
			site: send_maps_client + 0x10B0,
			expected_rel32: 0x0012_DE8Bu32 as i32,
			wrapper: byond_tracy_map_movables_close_call as *const (),
			target: &raw mut byond_tracy_map_movables_close_target,
		},
	];

	for s in &sites {
		let op = unsafe { *(s.site as *const u8) };
		let rel = unsafe { ((s.site + 1) as *const i32).read_unaligned() };
		if op != 0xE8 || rel != s.expected_rel32 {
			return Err(format!(
				"map subzones: unexpected call at {} (op={op:#04x}, rel={rel:#010x})",
				s.name
			));
		}
	}

	let mut patches = Vec::with_capacity(sites.len());
	for s in &sites {
		let callee = s
			.site
			.wrapping_add(5)
			.wrapping_add(s.expected_rel32 as isize as usize);
		unsafe { *s.target = callee as *const c_void };
		let new_rel = (s.wrapper as usize).wrapping_sub(s.site.wrapping_add(5)) as i32;
		if !unsafe { byond_tracy_patch_rel32(s.site, new_rel) } {
			return Err(format!("map subzones: mprotect failed for {}", s.name));
		}
		patches.push(CallPatch {
			site: s.site,
			original_rel32: s.expected_rel32,
		});
	}
	Ok(patches)
}

/// Why each optional hook was left out, empty when none was.
pub(crate) fn skipped_hooks() -> Vec<String> {
	SKIPPED_HOOKS.with(|skipped| skipped.borrow().clone())
}

/// All applicable hooks or none. Every address resolves before anything is
/// patched, and a failed enable drops the detours already live, which unpatches
/// them.
pub(crate) fn install() -> Result<(), String> {
	if DETOURS.with(|detours| !detours.borrow().is_empty()) {
		return Ok(());
	}
	let build = byond_scan::version().map_err(|err| format!("BYOND version unreadable: {err}"))?;
	let module = Module::current().map_err(|err| format!("BYOND module not found: {err}"))?;

	let targets = [
		(
			"exec_proc",
			byond_tracy_exec_proc_hook as *const (),
			&raw mut byond_tracy_exec_proc_original,
		),
		(
			"server_tick",
			byond_tracy_server_tick_hook as *const (),
			&raw mut byond_tracy_server_tick_original,
		),
		(
			"send_maps",
			byond_tracy_send_maps_hook as *const (),
			&raw mut byond_tracy_send_maps_original,
		),
	];
	#[cfg(target_os = "windows")]
	let targets = {
		let mut targets = targets.to_vec();
		targets.extend([
			(
				"call_ext_invoke",
				byond_tracy_call_ext_invoke_hook as *const (),
				&raw mut byond_tracy_call_ext_invoke_original,
			),
			(
				"load_ext_make_ref",
				byond_tracy_load_ext_make_ref_hook as *const (),
				&raw mut byond_tracy_load_ext_make_ref_original,
			),
			(
				"call_ext_loaded_invoke",
				byond_tracy_call_ext_loaded_invoke_hook as *const (),
				&raw mut byond_tracy_call_ext_loaded_invoke_original,
			),
		]);
		targets
	};
	#[cfg(target_os = "linux")]
	let targets = {
		let mut targets = targets.to_vec();
		targets.extend([
			(
				"ext_lib_resolve_function",
				byond_tracy_ext_lib_resolve_function_hook as *const (),
				&raw mut byond_tracy_ext_lib_resolve_function_original,
			),
			(
				"ext_func_invoke",
				byond_tracy_ext_func_invoke_hook as *const (),
				&raw mut byond_tracy_ext_func_invoke_original,
			),
		]);
		if build == (516, 1687) {
			targets.extend([
				(
					"send_maps_client",
					byond_tracy_send_maps_client_hook as *const (),
					&raw mut byond_tracy_send_maps_client_original,
				),
				(
					"send_client_atom_deltas",
					byond_tracy_send_client_atom_deltas_hook as *const (),
					&raw mut byond_tracy_send_client_atom_deltas_original,
				),
				(
					"send_client_mob_changes",
					byond_tracy_send_client_mob_changes_hook as *const (),
					&raw mut byond_tracy_send_client_mob_changes_original,
				),
				(
					"send_client_turfmap",
					byond_tracy_send_client_turfmap_hook as *const (),
					&raw mut byond_tracy_send_client_turfmap_original,
				),
				(
					"send_client_animations",
					byond_tracy_send_client_animations_hook as *const (),
					&raw mut byond_tracy_send_client_animations_original,
				),
				(
					"send_maps_thread_dispatch",
					byond_tracy_send_maps_thread_dispatch_hook as *const (),
					&raw mut byond_tracy_send_maps_thread_dispatch_original,
				),
			]);
		}
		targets
	};
	let addresses = targets
		.iter()
		.map(|(name, ..)| resolve(&module, build, name, |_| None))
		.collect::<Result<Vec<_>, _>>()?;
	#[cfg(target_os = "linux")]
	let (send_maps_addr, send_maps_client_addr) = {
		let find = |wanted: &str| {
			targets
				.iter()
				.zip(&addresses)
				.find_map(|((name, ..), &addr)| (*name == wanted).then_some(addr))
		};
		(find("send_maps"), find("send_maps_client"))
	};

	let mut detours = Vec::with_capacity(targets.len());
	for ((name, hook, original), address) in targets.into_iter().zip(addresses) {
		detours.push(detour(name, address, hook, original)?);
	}
	let (erasure_detours, mut skipped) = install_erasure(&module, build);
	detours.extend(erasure_detours);
	let (json_detours, json_skipped) = install_json(&module, build);
	detours.extend(json_detours);
	skipped.extend(json_skipped);
	#[cfg(target_os = "linux")]
	let (call_patches, skipped) = {
		let call_patches = match (send_maps_addr, send_maps_client_addr) {
			(Some(send_maps), Some(send_maps_client)) if build == (516, 1687) => {
				match install_map_subzones(send_maps, send_maps_client) {
					Ok(patches) => patches,
					Err(err) => {
						skipped.push(err);
						Vec::new()
					}
				}
			}
			_ => Vec::new(),
		};
		match install_rebalance_strings(&module, build) {
			Ok(detour) => detours.push(detour),
			Err(err) => skipped.push(err),
		}
		match install_turf_slot_gc(&module, build) {
			Ok(detour) => detours.push(detour),
			Err(err) => skipped.push(err),
		}
		match install_pathfind_step_dir(&module, build) {
			Ok(detour) => detours.push(detour),
			Err(err) => skipped.push(err),
		}
		if let Err(err) = crate::turf_slots::init(&module, build) {
			skipped.push(format!("turf slot plots: {err}"));
		}
		(call_patches, skipped)
	};
	DETOURS.with(|cell| *cell.borrow_mut() = detours);
	#[cfg(target_os = "linux")]
	CALL_PATCHES.with(|cell| *cell.borrow_mut() = call_patches);
	SKIPPED_HOOKS.with(|cell| *cell.borrow_mut() = skipped);
	Ok(())
}

pub(crate) fn uninstall() {
	#[cfg(target_os = "linux")]
	CALL_PATCHES.with(|patches| patches.borrow_mut().clear());
	DETOURS.with(|detours| detours.borrow_mut().clear());
}
