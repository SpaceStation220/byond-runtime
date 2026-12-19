//! Graphs of BYOND's turf slot hash while a capture records, and a count of
//! the `turf_slot_gc` runs that shrink it. Linux only, since the recipes for
//! its globals are Linux ones.
//!
//! A turf slot is one record per distinct look a turf has had, and every turf
//! change looks its new key up in a hash with a fixed 1024 buckets. A dead slot
//! stays in its chain until the GC runs, so the chains grow over a round and
//! every lookup walks one. The same walk is `byond-speedups`' turf slot probe.

use crate::{
	format::Severity,
	install::verified,
	plots,
	workers::message,
	zones::{GameThreadOnly, recordings_begun},
};
use byond_catalog::linux::{RECORDER_CATALOG, SPEEDUPS_CATALOG, TRACY_CATALOG};
use byond_scan::{Module, Recipe, resolve_recipe};
use std::{
	cell::Cell,
	sync::{
		OnceLock,
		atomic::{AtomicBool, AtomicU64, Ordering},
	},
	time::{Duration, Instant},
};

const BUCKETS: usize = 1024;
/// Ends a chain.
const NO_SLOT: u32 = 0xFFFF;
/// Where a slot record keeps the next slot id in its chain.
const NEXT: usize = 0x14;
/// One walk costs 2.3 ms with 60,000 slots and 6.6 ms with 115,000 (516.1687,
/// `test/turf_slots.dm`), so a walk a tick would be a visible hitch.
const SAMPLE_EVERY: Duration = Duration::from_secs(30);
/// The GC can run every couple of thousand new slots while a round loads, and
/// each of those would otherwise be followed by a walk of its own.
const GC_SAMPLE_GAP: Duration = Duration::from_secs(1);

/// Addresses of the globals, not their values: a map resize moves the arrays.
struct Globals {
	/// `u32[1024]` chain heads.
	hash: usize,
	/// `TurfSlot **`.
	slot_table: usize,
	/// The tick of the last real `turf_slot_gc` run.
	gc_last_tick: usize,
}

static GLOBALS: OnceLock<Globals> = OnceLock::new();

/// Real `turf_slot_gc` runs, counted by its hook. The next tick samples again,
/// so the drop shows up right after the run and not a full interval later.
static GC_RUNS: AtomicU64 = AtomicU64::new(0);
static GC_SAMPLE_WANTED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, PartialEq)]
struct ChainStats {
	slots: u64,
	min: u32,
	median: u32,
	p90: u32,
	max: u32,
	/// How many records a lookup of an existing slot reads, on average.
	mean_walk: f64,
}

#[derive(Clone, Copy)]
struct Sample {
	stats: ChainStats,
	walk_us: u64,
}

struct Sampler {
	next_at: Cell<Option<Instant>>,
	last_at: Cell<Option<Instant>>,
	/// The capture the last sample belonged to, so a new capture starts with
	/// one.
	generation: Cell<u64>,
	last: Cell<Option<Sample>>,
	/// Walks done so far, for a test that has to wait for the next one.
	walks: Cell<u64>,
	/// A broken chain stops the sampling for the rest of the process.
	broken: Cell<bool>,
}

static SAMPLER: GameThreadOnly<Sampler> = GameThreadOnly(Sampler {
	next_at: Cell::new(None),
	last_at: Cell::new(None),
	generation: Cell::new(0),
	last: Cell::new(None),
	walks: Cell::new(0),
	broken: Cell::new(false),
});

fn find(
	module: &Module,
	(version, build): (u32, u32),
	catalog: &'static [Recipe],
	name: &str,
) -> Result<usize, String> {
	let recipe = catalog
		.iter()
		.find(|recipe| recipe.name == name && verified(recipe, version, build))
		.ok_or_else(|| format!("{name} is not verified on BYOND {version}.{build}"))?;
	resolve_recipe(module, recipe, |_| None).map_err(|err| format!("{name}: {err}"))
}

pub(crate) fn init(module: &Module, build: (u32, u32)) -> Result<(), String> {
	let globals = Globals {
		hash: find(module, build, SPEEDUPS_CATALOG, "turf_slot_intern_hash")?,
		slot_table: find(module, build, RECORDER_CATALOG, "turf_slot_table")?,
		gc_last_tick: find(module, build, TRACY_CATALOG, "turf_slot_gc_last_tick")?,
	};
	// a reinstall in the same process finds the same addresses
	let _ = GLOBALS.set(globals);
	Ok(())
}

/// Called from `State::tick_enter`, which only runs while a capture records.
/// The tick has not started yet and map workers are idle, so BYOND is not
/// changing these tables.
pub(crate) fn on_tick() {
	let Some(globals) = GLOBALS.get() else {
		return;
	};
	let sampler = &SAMPLER.0;
	if sampler.broken.get() {
		return;
	}
	let now = Instant::now();
	let generation = recordings_begun();
	// left set until the gap has passed, so a run inside it still gets its walk
	let gc_wanted = GC_SAMPLE_WANTED.load(Ordering::Relaxed)
		&& sampler
			.last_at
			.get()
			.is_none_or(|at| now >= at + GC_SAMPLE_GAP);
	let due =
		sampler.generation.get() != generation || sampler.next_at.get().is_none_or(|at| now >= at);
	if !gc_wanted && !due {
		return;
	}
	GC_SAMPLE_WANTED.store(false, Ordering::Relaxed);
	sampler.generation.set(generation);
	sampler.last_at.set(Some(now));
	sampler.next_at.set(Some(now + SAMPLE_EVERY));
	let sample = match walk(globals) {
		Ok(sample) => sample,
		Err(err) => {
			sampler.broken.set(true);
			message(
				Severity::Warning,
				format_args!("turf slot plots stopped: {err}"),
			);
			return;
		}
	};
	sampler.last.set(Some(sample));
	sampler.walks.set(sampler.walks.get() + 1);
	plots::plot("turf slots", sample.stats.slots as f64);
	plots::plot("turf slot chain median", f64::from(sample.stats.median));
	plots::plot("turf slot chain p90", f64::from(sample.stats.p90));
	plots::plot("turf slot mean walk", sample.stats.mean_walk);
	plots::plot("turf slot sample us", sample.walk_us as f64);
}

/// The last sample as `byond_tracy_status`'s `turf_slots` value.
pub(crate) fn status() -> serde_json::Value {
	let gc_runs = GC_RUNS.load(Ordering::Relaxed);
	let Some(sample) = SAMPLER.0.last.get() else {
		return serde_json::json!({ "gc_runs": gc_runs, "walks": 0 });
	};
	serde_json::json!({
		"walks": SAMPLER.0.walks.get(),
		"slots": sample.stats.slots,
		"median": sample.stats.median,
		"p90": sample.stats.p90,
		"max": sample.stats.max,
		"mean_walk": sample.stats.mean_walk,
		"sample_us": sample.walk_us,
		"gc_runs": gc_runs,
	})
}

/// What the `turf_slot_gc` hook compares across the call. BYOND calls the
/// function every tick and it mostly returns at once, but a real run stores the
/// tick it ran on. 0 when the globals were not found.
#[unsafe(no_mangle)]
extern "C" fn byond_tracy_turf_slot_gc_tick() -> u32 {
	// SAFETY: the recipe found this global, and it is a `u32`.
	GLOBALS
		.get()
		.map_or(0, |globals| unsafe { read(globals.gc_last_tick) })
}

/// Called by the `turf_slot_gc` hook after a call that really ran.
#[unsafe(no_mangle)]
extern "C" fn byond_tracy_turf_slot_gc_ran() {
	GC_RUNS.fetch_add(1, Ordering::Relaxed);
	GC_SAMPLE_WANTED.store(true, Ordering::Relaxed);
}

/// # Safety
/// `address` is readable and holds a `T`.
unsafe fn read<T: Copy>(address: usize) -> T {
	unsafe { (address as *const T).read_unaligned() }
}

fn walk(globals: &Globals) -> Result<Sample, String> {
	let started = Instant::now();
	let mut chains = [0u32; BUCKETS];
	// SAFETY: the recipes found these globals, and nothing writes the tables
	// between ticks, so the arrays they point at hold still while this runs.
	unsafe {
		let slot_table: usize = read(globals.slot_table);
		for (bucket, length) in chains.iter_mut().enumerate() {
			let mut slot: u32 = read(globals.hash + 4 * bucket);
			while slot != NO_SLOT {
				let record: usize = read(slot_table + 4 * slot as usize);
				if record == 0 {
					return Err(format!("bucket {bucket} links to empty slot {slot}"));
				}
				*length += 1;
				slot = read(record + NEXT);
			}
		}
	}
	Ok(Sample {
		stats: chain_stats(chains),
		walk_us: started.elapsed().as_micros() as u64,
	})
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
