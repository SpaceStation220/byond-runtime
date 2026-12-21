//! Not a patch: reads how long the chains of BYOND's turf slot hash are.
//!
//! A turf slot is one record per distinct (type, appearance, area, ...) a turf
//! has had, and every turf change looks its new key up in a hash with a fixed
//! 1024 buckets. Dead slots stay in their chains until `turf_slot_gc` runs,
//! which is rare, so the chains grow over a round and every lookup walks them.
//! Lighting updates spent most of their time on that walk in a local profile;
//! this tells how long the chains get on a real server.

use crate::{
	byond::{NO_ID, read},
	code::{self, resolve},
};
use byond_catalog::linux::{JIT_CATALOG, RECORDER_CATALOG, SPEEDUPS_CATALOG};
use std::{sync::OnceLock, time::Instant};

const BUCKETS: usize = 1024;
/// Where a slot record keeps the next slot id in its chain.
const NEXT: usize = 0x14;

/// Addresses of the globals, not their values: a map resize moves the arrays.
struct Globals {
	/// `u32[1024]` chain heads.
	hash: usize,
	/// `TurfSlot **`.
	slot_table: usize,
	/// `u32 *`, a slot id per map cell.
	cell_slots: usize,
	/// `u32`, `maxx * maxy * maxz`.
	cell_count: usize,
}

fn globals() -> Result<&'static Globals, String> {
	static GLOBALS: OnceLock<Result<Globals, String>> = OnceLock::new();
	GLOBALS
		.get_or_init(find_globals)
		.as_ref()
		.map_err(Clone::clone)
}

fn find_globals() -> Result<Globals, String> {
	let (module, build) = code::byond_module()?;
	Ok(Globals {
		hash: resolve(&module, build, SPEEDUPS_CATALOG, "turf_slot_intern_hash")?,
		slot_table: resolve(&module, build, RECORDER_CATALOG, "turf_slot_table")?,
		cell_slots: resolve(&module, build, RECORDER_CATALOG, "map_cell_to_turf_slot")?,
		cell_count: resolve(&module, build, JIT_CATALOG, "map_cell_count")?,
	})
}

/// One line of `key=value` pairs. Game thread only: BYOND changes these
/// tables from there without a lock.
pub fn probe() -> String {
	match measure() {
		Ok(line) => line,
		Err(err) => format!("turf_slot_probe_error={err:?}"),
	}
}

fn measure() -> Result<String, String> {
	let globals = globals()?;
	let start = Instant::now();
	// SAFETY: the recipes found these globals, and the game thread is the only
	// writer, so the arrays they point at hold still while this runs.
	let (used, cells) = unsafe {
		let cells: u32 = read(globals.cell_count);
		let cell_slots: usize = read(globals.cell_slots);
		let mut used: Vec<u32> = (0..cells as usize)
			.map(|cell| read::<u32>(cell_slots + 4 * cell))
			.filter(|&slot| slot != NO_ID)
			.collect();
		used.sort_unstable();
		used.dedup();
		(used.len(), cells)
	};
	if let Some(slots) = crate::patches::turf_slot_hash::active_slot_count() {
		return Ok(format!(
			"turf_slots={slots} turf_slots_used={used} turf_slot_cells={cells} \
			 turf_slot_chain_min=0 turf_slot_chain_median=0 turf_slot_chain_p90=0 \
			 turf_slot_chain_max=0 turf_slot_mean_walk=1.0 turf_slot_hash_active=1 \
			 turf_slot_probe_us={}",
			start.elapsed().as_micros(),
		));
	}
	let chains = unsafe {
		let slot_table: usize = read(globals.slot_table);
		let mut chains = [0u32; BUCKETS];
		for (bucket, length) in chains.iter_mut().enumerate() {
			let mut slot: u32 = read(globals.hash + 4 * bucket);
			while slot != NO_ID {
				let record: usize = read(slot_table + 4 * slot as usize);
				if record == 0 {
					return Err(format!("bucket {bucket} links to empty slot {slot}"));
				}
				*length += 1;
				slot = read(record + NEXT);
			}
		}
		chains
	};
	let stats = chain_stats(chains);
	Ok(format!(
		"turf_slots={} turf_slots_used={used} turf_slot_cells={cells} turf_slot_chain_min={} \
		 turf_slot_chain_median={} turf_slot_chain_p90={} turf_slot_chain_max={} \
		 turf_slot_mean_walk={:.1} turf_slot_probe_us={}",
		stats.slots,
		stats.min,
		stats.median,
		stats.p90,
		stats.max,
		stats.mean_walk,
		start.elapsed().as_micros(),
	))
}

#[derive(Debug, PartialEq)]
struct ChainStats {
	slots: u64,
	min: u32,
	median: u32,
	p90: u32,
	max: u32,
	/// How many records a lookup of an existing slot reads, on average.
	mean_walk: f64,
}

/// Median and p90 are `sorted[512]` and `sorted[921]`, the same picks as the
/// script behind the lighting profile, so live numbers compare with its 56 and
/// 106.
fn chain_stats(mut chains: [u32; BUCKETS]) -> ChainStats {
	let slots: u64 = chains.iter().map(|&n| u64::from(n)).sum();
	let walked: u64 = chains
		.iter()
		.map(|&n| u64::from(n) * (u64::from(n) + 1) / 2)
		.sum();
	chains.sort_unstable();
	ChainStats {
		slots,
		min: chains[0],
		median: chains[512],
		p90: chains[921],
		max: chains[BUCKETS - 1],
		mean_walk: if slots == 0 {
			0.0
		} else {
			walked as f64 / slots as f64
		},
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn chain_stats_on_known_lengths() {
		// 400 chains of 1, 500 of 3, 123 of 10 and one of 20, out of order:
		// 3,150 slots, and finding each once walks 400 * 1 + 500 * 6 + 123 * 55
		// + 210 = 10,375 records
		let mut chains = [1u32; BUCKETS];
		chains[..123].fill(10);
		chains[123] = 20;
		chains[124..624].fill(3);
		assert_eq!(chain_stats(chains), ChainStats {
			slots: 3_150,
			min: 1,
			median: 3,
			p90: 10,
			max: 20,
			mean_walk: 10_375.0 / 3_150.0,
		});
	}
}
