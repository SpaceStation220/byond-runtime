// SPDX-License-Identifier: MPL-2.0

//! Per-worker flat hash index over a client's tracked-atom containers.
//!
//! On every tick, `client_atom_nodes_clear_seen` (`seen_sweep`) already sweeps
//! every live node in a client's obj, mob, and turf containers sequentially in
//! memory order. Reading `node->id` (`+0x1C`, same cache line as `node->color`
//! at `+0x18`) and writing `(id, node_ptr)` into a small thread-local open
//! hash table lets `unchanged_check` find pre-existing tracked nodes in one
//! L1 probe instead of ~10-12 dependent red-black tree pointer chases.
//!
//! Lifetime safety:
//! - `map_changes_consume` (top of `send_maps`, game thread) bumps the shared
//!   tick generation, invalidating every thread's slots before `HUD update` or
//!   any new tick can run (preventing stale pointers across client disconnects
//!   or `world.Reboot()`).
//! - `prune_dead_atom_nodes` (first call inside `send_client_atom_deltas`,
//!   before any node or trailing pool chunk can be freed) invalidates the
//!   container's TLS slot on the current thread so post-delta calls like
//!   `send_client_mob_changes -> msg_append_client_value` never read freed
//!   memory.
//! - Between `client_atom_nodes_clear_seen` and `send_client_atom_deltas`,
//!   `send_maps_client` never erases a tracked node or frees a pool chunk.

use super::{Checks, NODE_FLAGS, tick_gen};
use crate::{
	byond::read,
	code::{InstallCtx, Mode, detour, expect_mask, expect_stock, mode, rel32_target},
};
use byond_catalog::linux::TRACY_CATALOG;
use gnu2_tls::gnu2_tls;
use std::{
	cell::UnsafeCell,
	mem,
	sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering::Relaxed},
};

/// Below this node count an RB-tree is at most 4 hops and already warm in L1,
/// so clearing and populating a hash table would not pay for itself.
const MIN_INDEX_NODES: usize = 16;
/// Minimum hash table capacity (power of two).
const MIN_CAP: usize = 64;
/// 32-bit Fibonacci hashing multiplier; spreads sequential atom IDs cleanly.
const FIB_HASH: u32 = 0x9E37_79B1;
/// Node flag set on newly inserted nodes until section B of
/// `send_client_atom_deltas` sends them.
const NODE_NEW: u16 = 0x20;
/// Number of container slots kept per worker thread (obj, mob, turf).
const SLOT_COUNT: usize = 3;

/// Inside `send_client_atom_deltas` (`+0x3E`): `push esi; call
/// prune_dead_atom_nodes; mov eax, [esi+4]`. Sits before `walk_starts`'s
/// `+0x4A` patch and after `byond-tracy`'s entry detour.
const PRUNE_CALL_SITE: usize = 0x3E;
const PRUNE_CALL_OFFSET: usize = 0x3F;
const PRUNE_CALL_MASK: &str = "56 E8 ?? ?? ?? ?? 8B 46 04";
/// `prune_dead_atom_nodes` prologue (`push esi; push ebx; sub esp, 4; mov esi,
/// [esp+10h]`).
const PRUNE_ENTRY: [u8; 9] = [0x56, 0x53, 0x83, 0xEC, 0x04, 0x8B, 0x74, 0x24, 0x10];

type PruneDead = unsafe extern "C" fn(usize);

const MODE_OFF: u8 = 0;
const MODE_ON: u8 = 1;
const MODE_CHECK: u8 = 2;

static MODE: AtomicU8 = AtomicU8::new(MODE_OFF);
static INSTALLED: AtomicBool = AtomicBool::new(false);
static ORIG_PRUNE: AtomicUsize = AtomicUsize::new(0);
static CHECKS: Checks = Checks::new("map_track_index");
static HITS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lookup {
	/// Container was indexed this tick and `id` mapped to this live node.
	Hit(usize),
	/// Container was indexed this tick and `id` was absent at `seen_sweep`.
	Absent,
	/// Container is not currently indexed on this thread.
	NotIndexed,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Entry {
	id: u32,
	/// 0 marks an empty slot; live 32-bit node pointers are never null.
	node: u32,
}

struct Slot {
	container: usize,
	tick_gen: u64,
	mask: usize,
	shift: u32,
	entries: Vec<Entry>,
}

impl Slot {
	const fn new() -> Self {
		Self {
			container: 0,
			tick_gen: 0,
			mask: 0,
			shift: 0,
			entries: Vec::new(),
		}
	}

	fn prepare(&mut self, container: usize, generation: u64, live_count: usize) {
		let cap = live_count
			.saturating_mul(2)
			.next_power_of_two()
			.max(MIN_CAP);
		if self.entries.len() < cap {
			self.entries.resize(cap, Entry { id: 0, node: 0 });
		}
		self.entries[..cap].fill(Entry { id: 0, node: 0 });
		self.container = container;
		self.tick_gen = generation;
		self.mask = cap - 1;
		self.shift = 32 - cap.trailing_zeros();
	}

	#[inline(always)]
	fn insert(&mut self, id: u32, node: usize) {
		let mut idx = (id.wrapping_mul(FIB_HASH) >> self.shift) as usize;
		let entries = self.entries.as_mut_ptr();
		let mask = self.mask;
		// SAFETY: `cap >= live_count * 2` and `mask = cap - 1`, so an empty
		// slot is guaranteed to exist within `entries[..cap]`.
		unsafe {
			loop {
				let slot = entries.add(idx);
				if (*slot).node == 0 {
					*slot = Entry {
						id,
						node: node as u32,
					};
					return;
				}
				idx = (idx + 1) & mask;
			}
		}
	}

	#[inline(always)]
	fn lookup(&self, id: u32) -> Option<usize> {
		let mut idx = (id.wrapping_mul(FIB_HASH) >> self.shift) as usize;
		let entries = self.entries.as_ptr();
		let mask = self.mask;
		// SAFETY: `mask = cap - 1 < self.entries.len()` and at least half the
		// slots are empty (`node == 0`), so the probe always terminates.
		unsafe {
			loop {
				let entry = *entries.add(idx);
				if entry.node == 0 {
					return None;
				}
				if entry.id == id {
					return Some(entry.node as usize);
				}
				idx = (idx + 1) & mask;
			}
		}
	}
}

struct TlsIndex {
	slots: [Slot; SLOT_COUNT],
	next_evict: usize,
}

impl TlsIndex {
	const fn new() -> Self {
		Self {
			slots: [Slot::new(), Slot::new(), Slot::new()],
			next_evict: 0,
		}
	}

	fn invalidate(&mut self, container: usize) {
		for slot in &mut self.slots {
			if slot.container == container {
				slot.container = 0;
				slot.tick_gen = 0;
			}
		}
	}

	fn pick_slot(&mut self, container: usize, generation: u64) -> &mut Slot {
		if let Some(i) = self.slots.iter().position(|s| s.container == container) {
			return &mut self.slots[i];
		}
		if let Some(i) = self.slots.iter().position(|s| s.tick_gen != generation) {
			return &mut self.slots[i];
		}
		let i = self.next_evict;
		self.next_evict = (i + 1) % SLOT_COUNT;
		&mut self.slots[i]
	}

	#[inline(always)]
	fn lookup(&self, container: usize, generation: u64, id: u32) -> Lookup {
		for slot in &self.slots {
			if slot.container == container && slot.tick_gen == generation {
				return match slot.lookup(id) {
					Some(node) => Lookup::Hit(node),
					None => Lookup::Absent,
				};
			}
		}
		Lookup::NotIndexed
	}
}

#[gnu2_tls]
static INDEX: UnsafeCell<TlsIndex> = const { UnsafeCell::new(TlsIndex::new()) };

/// Whether `BYOND_SPEEDUPS_MAP_TRACK_INDEX` is enabled (`on` or `check`).
#[inline]
pub fn is_enabled() -> bool {
	MODE.load(Relaxed) != MODE_OFF
}

/// Whether `BYOND_SPEEDUPS_MAP_TRACK_INDEX` is in `check` mode.
#[inline]
pub fn is_check_mode() -> bool {
	MODE.load(Relaxed) == MODE_CHECK
}

/// Inlined handle passed to `seen_sweep` while populating one TLS hash slot.
pub struct Inserter<'a>(&'a mut Slot);

impl Inserter<'_> {
	#[inline(always)]
	pub fn insert(&mut self, id: u32, node: usize) {
		self.0.insert(id, node);
	}
}

/// Populates a TLS hash slot for `container` while `fill` sweeps its live
/// nodes. Returns `true` if `fill` ran; returns `false` if `container` is too
/// small to index (still invalidating any stale slot for `container`).
#[inline]
pub fn populate(container: usize, live_count: usize, fill: impl FnOnce(&mut Inserter<'_>)) -> bool {
	let generation = tick_gen();
	INDEX.with(|cell| {
		// SAFETY: thread-local `INDEX` is never accessed re-entrantly; `fill`
		// only reads BYOND node fields and calls our inserter.
		let index = unsafe { &mut *cell.get() };
		if live_count < MIN_INDEX_NODES {
			index.invalidate(container);
			return false;
		}
		let slot = index.pick_slot(container, generation);
		slot.prepare(container, generation, live_count);
		let mut inserter = Inserter(slot);
		fill(&mut inserter);
		true
	})
}

/// Looks up `id` in this thread's flat index for `container`.
#[inline(always)]
pub fn lookup(container: usize, id: u32) -> Lookup {
	let generation = tick_gen();
	INDEX.with(|cell| {
		// SAFETY: thread-local `INDEX` is not mutably borrowed during lookups.
		let index = unsafe { &*cell.get() };
		index.lookup(container, generation, id)
	})
}

/// Clears any TLS slot for `container` on this thread.
#[inline]
pub fn invalidate(container: usize) {
	INDEX.with(|cell| {
		// SAFETY: thread-local `INDEX` is not accessed re-entrantly.
		let index = unsafe { &mut *cell.get() };
		index.invalidate(container);
	});
}

/// Verifies a `track_index` lookup against BYOND's RB-tree result (`tree_node`)
/// in `check` mode.
///
/// # Safety
/// If `tree_node` is `Some(node)`, `node` must be a live node in `container`.
pub unsafe fn record_check(container: usize, id: u32, tree_node: Option<usize>) {
	match lookup(container, id) {
		Lookup::Hit(node) => {
			HITS.fetch_add(1, Relaxed);
			CHECKS.record(tree_node == Some(node), || {
				format!("atom {id:#x}: track_index returned {node:#x}, RB-tree had {tree_node:#x?}")
			});
		}
		Lookup::Absent => {
			// A node present in the RB-tree but absent from the index built at
			// `seen_sweep` must have been inserted during this tick, so its
			// `NEW` bit (0x20) must still be set.
			// SAFETY: caller guarantees `tree_node` is live when `Some`.
			let ok =
				tree_node.is_none_or(|n| unsafe { read::<u16>(n + NODE_FLAGS) } & NODE_NEW != 0);
			CHECKS.record(ok, || {
				format!(
					"atom {id:#x}: track_index reported absent, but RB-tree had pre-existing node \
					 {tree_node:#x?}"
				)
			});
		}
		Lookup::NotIndexed => {}
	}
}

/// Detour on `prune_dead_atom_nodes(container)`: invalidates the container's
/// TLS index before `prune_dead_atom_nodes` or `send_client_atom_deltas` can
/// erase nodes or free trailing pool chunks.
unsafe extern "C" fn hook_prune_dead_atom_nodes(container: usize) {
	invalidate(container);
	// SAFETY: trampoline stored before detour enabled.
	let original: PruneDead = unsafe { mem::transmute(ORIG_PRUNE.load(Relaxed)) };
	unsafe { original(container) };
}

/// `BYOND_SPEEDUPS_MAP_TRACK_INDEX`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let mode = mode("BYOND_SPEEDUPS_MAP_TRACK_INDEX")?;
	if mode == Mode::Off {
		return Ok(());
	}
	ctx.checked_byond("map track index")?;
	let deltas = ctx.resolve(TRACY_CATALOG, "send_client_atom_deltas")?;
	expect_mask(
		deltas + PRUNE_CALL_SITE,
		PRUNE_CALL_MASK,
		"send_client_atom_deltas's prune_dead_atom_nodes call",
	)?;
	let prune = rel32_target(deltas + PRUNE_CALL_OFFSET);
	expect_stock(prune, &PRUNE_ENTRY, "prune_dead_atom_nodes's entry")?;
	super::ensure_tick_hook(ctx)?;
	ctx.pin_library()?;
	detour(
		prune,
		hook_prune_dead_atom_nodes as *const () as usize,
		&ORIG_PRUNE,
		"prune_dead_atom_nodes",
	)?;
	MODE.store(
		if mode == Mode::Check {
			MODE_CHECK
		} else {
			MODE_ON
		},
		Relaxed,
	);
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!(
		"map_track_index={} {} map_track_index_hits={}",
		u8::from(INSTALLED.load(Relaxed)),
		CHECKS.summary(),
		HITS.load(Relaxed),
	)
}

#[cfg(test)]
mod tests {
	use super::{Lookup, MIN_INDEX_NODES, TlsIndex};

	#[test]
	fn insert_lookup_and_invalidate() {
		let mut index = TlsIndex::new();
		let container = 0x1000;
		let generation = 7;
		let count = 2000;

		let slot = index.pick_slot(container, generation);
		slot.prepare(container, generation, count);
		for i in 0..count {
			let id = (i as u32) * 3 + 1;
			let node = 0x2000_0000 + i * 0x5C;
			slot.insert(id, node);
		}

		for i in 0..count {
			let id = (i as u32) * 3 + 1;
			let node = 0x2000_0000 + i * 0x5C;
			assert_eq!(index.lookup(container, generation, id), Lookup::Hit(node));
		}
		assert_eq!(index.lookup(container, generation, 2), Lookup::Absent);
		assert_eq!(
			index.lookup(container, generation + 1, 1),
			Lookup::NotIndexed
		);
		assert_eq!(index.lookup(0x2000, generation, 1), Lookup::NotIndexed);

		index.invalidate(container);
		assert_eq!(index.lookup(container, generation, 1), Lookup::NotIndexed);
	}

	#[test]
	fn three_containers_coexist_without_evicting() {
		let mut index = TlsIndex::new();
		let generation = 3;
		for (c_idx, container) in [0x100usize, 0x200, 0x300].into_iter().enumerate() {
			let slot = index.pick_slot(container, generation);
			slot.prepare(container, generation, MIN_INDEX_NODES);
			for i in 0..MIN_INDEX_NODES {
				slot.insert(
					(c_idx as u32) * 100 + i as u32,
					0x10000 + c_idx * 0x1000 + i * 0x5C,
				);
			}
		}
		for (c_idx, container) in [0x100usize, 0x200, 0x300].into_iter().enumerate() {
			for i in 0..MIN_INDEX_NODES {
				assert_eq!(
					index.lookup(container, generation, (c_idx as u32) * 100 + i as u32),
					Lookup::Hit(0x10000 + c_idx * 0x1000 + i * 0x5C),
				);
			}
		}
	}

	#[test]
	fn fourth_container_evicts_round_robin() {
		let mut index = TlsIndex::new();
		let generation = 5;
		for container in [0x100usize, 0x200, 0x300, 0x400] {
			let slot = index.pick_slot(container, generation);
			slot.prepare(container, generation, MIN_INDEX_NODES);
			slot.insert(container as u32, container + 0x10);
		}
		assert_eq!(index.lookup(0x100, generation, 0x100), Lookup::NotIndexed);
		assert_eq!(index.lookup(0x200, generation, 0x200), Lookup::Hit(0x210));
		assert_eq!(index.lookup(0x300, generation, 0x300), Lookup::Hit(0x310));
		assert_eq!(index.lookup(0x400, generation, 0x400), Lookup::Hit(0x410));
	}
}
