// SPDX-License-Identifier: MPL-2.0

//! Patch registry: installs every enabled patch with one shared [`InstallCtx`],
//! forwards world-reboot resets, and collects the `byond_speedups_stats` line.

#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod appearance_hash;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod client_notify;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod hub_socket_guard;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod icon_blend;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod icon_color;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod icon_extract;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod icon_frame_share;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod icon_rsc;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod integer_truth_test;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod loc_list_index;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod map_send;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod overlay_batch;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod pathfind;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod proc_name_lookup;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod procshare;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod sight_cache;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod split_value_loads;
mod string_rebuild;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod text_ci;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
pub(crate) mod turf_slot_hash;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod turf_var_tail_insert;

#[cfg(all(target_os = "linux", target_arch = "x86"))]
use crate::{byond, code::InstallCtx};

#[cfg(all(target_os = "linux", target_arch = "x86"))]
pub fn install_all() -> Result<(), String> {
	byond::init_game_thread();
	crate::config::load()?;
	let ctx = InstallCtx::new();
	let errors: Vec<String> = [
		string_rebuild::install(&ctx),
		split_value_loads::install_refcount(&ctx),
		split_value_loads::install_var_read(&ctx),
		integer_truth_test::install(&ctx),
		hub_socket_guard::install(&ctx),
		loc_list_index::install(&ctx),
		turf_var_tail_insert::install(&ctx),
		icon_frame_share::install(&ctx),
		// before proc_name_lookup, which leaves it the call it takes
		procshare::install(&ctx),
		proc_name_lookup::install(&ctx),
		pathfind::install(&ctx),
		sight_cache::install(&ctx),
		overlay_batch::install(&ctx),
		icon_blend::install(&ctx),
		icon_color::install(&ctx),
		icon_extract::install(&ctx),
		icon_rsc::install(&ctx),
		text_ci::install(&ctx),
		turf_slot_hash::install(&ctx),
		appearance_hash::install(&ctx),
		client_notify::install(&ctx),
	]
	.into_iter()
	.chain(map_send::install(&ctx))
	.filter_map(Result::err)
	.collect();
	if errors.is_empty() {
		Ok(())
	} else {
		Err(errors.join("; "))
	}
}

#[cfg(not(all(target_os = "linux", target_arch = "x86")))]
pub fn install_all() -> Result<(), String> {
	Err("byond-speedups' patches only exist for 32-bit Linux".to_owned())
}

#[cfg(all(target_os = "linux", target_arch = "x86"))]
pub fn fast_entry(stock: usize) -> Option<usize> {
	split_value_loads::fast_entry(stock)
}

#[cfg(all(target_os = "linux", target_arch = "x86"))]
pub fn on_reboot() {
	sight_cache::on_reboot();
	map_send::on_reboot();
	icon_rsc::on_reboot();
	client_notify::on_reboot();
}

pub fn summary() -> String {
	#[cfg(all(target_os = "linux", target_arch = "x86"))]
	return [
		string_rebuild::summary(),
		split_value_loads::summary(),
		integer_truth_test::summary(),
		map_send::summary(),
		hub_socket_guard::summary(),
		loc_list_index::summary(),
		turf_var_tail_insert::summary(),
		icon_frame_share::summary(),
		proc_name_lookup::summary(),
		procshare::summary(),
		pathfind::summary(),
		sight_cache::summary(),
		overlay_batch::summary(),
		icon_blend::summary(),
		icon_color::summary(),
		icon_extract::summary(),
		icon_rsc::summary(),
		text_ci::summary(),
		turf_slot_hash::summary(),
		appearance_hash::summary(),
		client_notify::summary(),
	]
	.join(" ");
	#[cfg(not(all(target_os = "linux", target_arch = "x86")))]
	string_rebuild::summary()
}
