// SPDX-License-Identifier: MPL-2.0

//! Shadow hash table for `appearance_intern`'s global red-black tree on
//! 516.1687 Linux.
//!
//! Stock `appearance_intern` (`0x417B60`) calls `sub_419B20` to look up or
//! insert a 236-byte `BYOND_Appearance` in a single content-ordered RB-tree,
//! descending ~16-18 levels of `appearance_compare` (`sub_2DCFE0`) even on a
//! cache hit.
//!
//! Behind `BYOND_SPEEDUPS_APPEARANCE_HASH` (`on` / `check` / `off`, default
//! `on`):
//! - detours `sub_419B20` (tree find-or-insert), `sub_41A940` (placeholder
//!   boundary insert at id `0xFFFF`), `sub_41A620` (`appearance_slot_release`),
//!   and `sub_419390` (`appearance_tree_clear`);
//! - keeps an open-addressed backward-shift table keyed by a 64-bit hash of the
//!   exact fields `appearance_compare` inspects, confirmed by calling
//!   `appearance_compare(candidate, existing) == 0`;
//! - keeps a parallel `id_to_hash` vec so `appearance_slot_release` can unlink
//!   freed nodes even after `appearance_dec_ref` has zeroed/clobbered their
//!   fields in place.

mod install;

use crate::{
	GameThreadCell,
	byond::read,
	check::{MismatchLog, bump},
	code::Mode,
};
pub use install::install;
use std::{
	mem,
	num::NonZeroU64,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

const APP_ID_OFF: usize = 20;
const APP_COLOR_OFF: usize = 24;
const APP_FREE_SENTINEL: u16 = 0xFFFF;
const TAG_NUMBER: u8 = 0x2A;
const CANONICAL_NAN_BITS: u32 = 0x7FC0_0000;

type TreeFindInsertFn = unsafe extern "C" fn(usize, usize, *mut u8) -> usize;
type TreeInsertDupFn = unsafe extern "C" fn(usize, usize) -> usize;
type SlotReleaseFn = unsafe extern "C" fn(usize, usize) -> i32;
type TreeClearFn = unsafe extern "C" fn(usize);
type AppearanceCompareFn = unsafe extern "C" fn(usize, usize) -> i32;

pub(super) struct Globals {
	pub mode: Mode,
	pub appearance_manager: usize,
	pub compare: AppearanceCompareFn,
}

#[derive(Clone, Copy, Default)]
struct Slot {
	hash: u64,
	node: usize,
}

pub(super) struct ShadowTable {
	slots: Vec<Slot>,
	len: usize,
	/// Parallel to `appearance_id`: `appearance_dec_ref` wipes fields before
	/// `appearance_slot_release`, so removal looks up the hash by id.
	id_to_hash: Vec<Option<NonZeroU64>>,
}

impl ShadowTable {
	const fn new() -> Self {
		Self {
			slots: Vec::new(),
			len: 0,
			id_to_hash: Vec::new(),
		}
	}

	pub(super) fn clear(&mut self) {
		self.slots.fill(Slot::default());
		self.len = 0;
		self.id_to_hash.clear();
	}

	pub(super) fn reserve(&mut self, additional: usize) {
		let needed = self.len.saturating_add(additional);
		let target_cap = (needed.saturating_mul(10) / 7).max(64).next_power_of_two();
		if target_cap > self.slots.len() {
			self.rehash(target_cap);
		}
	}

	fn rehash(&mut self, new_cap: usize) {
		debug_assert!(new_cap.is_power_of_two());
		let mut new_slots = vec![Slot::default(); new_cap];
		let mask = new_cap - 1;
		for slot in &self.slots {
			if slot.node == 0 {
				continue;
			}
			let mut idx = (slot.hash as usize) & mask;
			while new_slots[idx].node != 0 {
				idx = (idx + 1) & mask;
			}
			new_slots[idx] = *slot;
		}
		self.slots = new_slots;
	}

	#[inline]
	fn find(
		&self,
		hash: NonZeroU64,
		candidate: usize,
		compare: AppearanceCompareFn,
	) -> Option<usize> {
		if self.slots.is_empty() {
			return None;
		}
		let h = hash.get();
		let mask = self.slots.len() - 1;
		let mut idx = (h as usize) & mask;
		loop {
			// SAFETY: `idx <= mask < self.slots.len()`.
			let slot = unsafe { *self.slots.get_unchecked(idx) };
			if slot.node == 0 {
				return None;
			}
			if slot.hash == h && unsafe { compare(candidate, slot.node) } == 0 {
				return Some(slot.node);
			}
			idx = (idx + 1) & mask;
		}
	}

	pub(super) fn insert(&mut self, hash: NonZeroU64, id: u32, node: usize) {
		let id_idx = id as usize;
		if self.id_to_hash.len() <= id_idx {
			self.id_to_hash.resize(id_idx + 1, None);
		}
		// If this id was already indexed (e.g. seeded or re-synced in check
		// mode), remove the old slot first so we never duplicate a node
		// pointer.
		if let Some(old_hash) = self.id_to_hash[id_idx] {
			self.remove_slot(old_hash, node);
		}

		if self.len * 10 >= self.slots.len() * 7 {
			let next_cap = (self.slots.len() * 2).max(64);
			self.rehash(next_cap);
		}
		let h = hash.get();
		let mask = self.slots.len() - 1;
		let mut idx = (h as usize) & mask;
		while self.slots[idx].node != 0 {
			if self.slots[idx].node == node {
				self.slots[idx].hash = h;
				self.id_to_hash[id_idx] = Some(hash);
				return;
			}
			idx = (idx + 1) & mask;
		}
		self.slots[idx] = Slot { hash: h, node };
		self.len += 1;
		self.id_to_hash[id_idx] = Some(hash);
	}

	fn remove_by_id(&mut self, id: u32, node: usize) {
		let Some(entry) = self.id_to_hash.get_mut(id as usize) else {
			return;
		};
		let Some(hash) = entry.take() else {
			return;
		};
		self.remove_slot(hash, node);
	}

	fn remove_slot(&mut self, hash: NonZeroU64, node: usize) {
		if self.slots.is_empty() {
			return;
		}
		let h = hash.get();
		let mask = self.slots.len() - 1;
		let mut idx = (h as usize) & mask;
		loop {
			let slot = self.slots[idx];
			if slot.node == 0 {
				return;
			}
			if slot.node == node {
				break;
			}
			idx = (idx + 1) & mask;
		}
		// Backward-shift deletion keeps probe chains contiguous with zero
		// tombstones.
		let mut hole = idx;
		let mut next = (hole + 1) & mask;
		loop {
			let slot = self.slots[next];
			if slot.node == 0 {
				self.slots[hole] = Slot::default();
				self.len -= 1;
				return;
			}
			let ideal = (slot.hash as usize) & mask;
			// Move `next` back into `hole` if `hole` lies in `[ideal, next)`
			// mod cap.
			let dist_next = next.wrapping_sub(ideal) & mask;
			let dist_hole = hole.wrapping_sub(ideal) & mask;
			if dist_hole < dist_next {
				self.slots[hole] = slot;
				hole = next;
			}
			next = (next + 1) & mask;
		}
	}
}

/// Fast 64-bit mixer for 32-bit x86 (same dual-lane design as
/// `turf_slot_hash`).
struct AppHasher {
	lo: u32,
	hi: u32,
}

impl AppHasher {
	#[inline]
	const fn new() -> Self {
		Self {
			lo: 0x243F_6A88,
			hi: 0x85A3_08D3,
		}
	}

	#[inline]
	fn mix32(&mut self, x: u32) {
		self.lo = (self.lo ^ x).wrapping_mul(0x9E37_79B1);
		self.hi = (self.hi.rotate_left(13) ^ x).wrapping_mul(0x85EB_CA77);
	}

	#[inline]
	fn mix64(&mut self, a: u32, b: u32) {
		self.lo = (self.lo ^ a).wrapping_mul(0x9E37_79B1) ^ b.wrapping_mul(0x85EB_CA6B);
		self.hi = (self.hi ^ b).wrapping_mul(0xC2B2_AE35) ^ a.wrapping_mul(0x27D4_EB2F);
	}

	#[inline]
	fn finish(self) -> NonZeroU64 {
		let lo = self.lo ^ (self.lo >> 16);
		let hi = self.hi ^ (self.hi >> 15);
		let h = ((u64::from(hi) << 32) | u64::from(lo)) | 1;
		// SAFETY: bitwise OR with 1 guarantees nonzero.
		unsafe { NonZeroU64::new_unchecked(h) }
	}
}

#[inline]
fn canonical_float_no_nan(v: f32) -> Option<u32> {
	if v.is_nan() {
		return None;
	}
	Some(if v == 0.0 { 0 } else { v.to_bits() })
}

#[inline]
fn canonical_float_nan_eq(v: f32) -> u32 {
	if v.is_nan() {
		CANONICAL_NAN_BITS
	} else if v == 0.0 {
		0
	} else {
		v.to_bits()
	}
}

/// Hashes every field inspected by `appearance_compare` (`sub_2DCFE0`).
///
/// Returns `None` if a float field with IEEE `NaN != NaN` semantics is `NaN`,
/// telling the caller to fall back to stock `sub_419B20`.
///
/// # Safety
/// `app` must point to a readable 236-byte `BYOND_Appearance`.
pub(super) unsafe fn hash_appearance(app: usize) -> Option<NonZeroU64> {
	let mut h = AppHasher::new();

	// Contiguous integer fields `+28..+96` (17 dwords: +28..+80 plus +80..+83
	// bytes and +84/+88/+92). SAFETY: caller guarantees `app` points to a
	// readable 236-byte `BYOND_Appearance`.
	unsafe {
		for off in (28..92).step_by(8) {
			h.mix64(read::<u32>(app + off), read::<u32>(app + off + 4));
		}
		h.mix32(read::<u32>(app + 92));

		// Float fields `+96` and `+100` (`layer`, `plane`): `-0.0 == +0.0`,
		// `NaN != NaN`.
		let f96 = canonical_float_no_nan(read::<f32>(app + 96))?;
		let f100 = canonical_float_no_nan(read::<f32>(app + 100))?;
		h.mix64(f96, f100);

		// Contiguous integer fields `+104, +108, +112`.
		h.mix64(read::<u32>(app + 104), read::<u32>(app + 108));
		h.mix32(read::<u32>(app + 112));

		// Three `Value` fields at `+116`, `+124`, `+132`: `value_cmp` reads
		// only the `u8` tag (ignoring 3 padding bytes) and compares `data` as
		// float when `tag == 0x2A`.
		for off in [116usize, 124, 132] {
			let tag = read::<u8>(app + off);
			let data = if tag == TAG_NUMBER {
				canonical_float_no_nan(read::<f32>(app + off + 4))?
			} else {
				read::<u32>(app + off + 4)
			};
			h.mix64(u32::from(tag), data);
		}

		// Contiguous integer fields `+140, +144, +148`.
		h.mix64(read::<u32>(app + 140), read::<u32>(app + 144));
		h.mix32(read::<u32>(app + 148));

		// Contiguous integer fields `+176..+198` (5 dwords + 1 u16).
		h.mix64(read::<u32>(app + 176), read::<u32>(app + 180));
		h.mix64(read::<u32>(app + 184), read::<u32>(app + 188));
		h.mix64(read::<u32>(app + 192), u32::from(read::<u16>(app + 196)));

		// 6-float transform matrix at `+152` only when `*(u8 *)(app + 181) !=
		// 0`. `MatrixCmp` is raw `memcmp(s1, s2, 24)`, so hash raw bits without
		// `-0.0` folding.
		if read::<u8>(app + 181) != 0 {
			for off in (152..176).step_by(8) {
				h.mix64(read::<u32>(app + off), read::<u32>(app + off + 4));
			}
		}

		// `SharedColorMatrix` pointer at `+228`: null equals only null;
		// non-null compares 20 floats with `-0.0 == +0.0` and `NaN == NaN`.
		let cm_ptr = read::<usize>(app + 228);
		if cm_ptr == 0 {
			h.mix32(0);
		} else {
			h.mix32(1);
			for i in (0..20).step_by(2) {
				let a = canonical_float_nan_eq(read::<f32>(cm_ptr + 4 * i));
				let b = canonical_float_nan_eq(read::<f32>(cm_ptr + 4 * (i + 1)));
				h.mix64(a, b);
			}
		}
	}

	Some(h.finish())
}

pub(super) static GLOBALS: OnceLock<Globals> = OnceLock::new();
pub(super) static STATE: GameThreadCell<ShadowTable> = GameThreadCell::new(ShadowTable::new());
pub(super) static ORIG_FIND_INSERT: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_INSERT_DUP: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_RELEASE: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_CLEAR: AtomicUsize = AtomicUsize::new(0);

static MISMATCH_LOG: MismatchLog = MismatchLog::new("appearance_hash");

pub(super) static MODE_TAG: AtomicUsize = AtomicUsize::new(0);
pub(super) static INSTALLED: AtomicUsize = AtomicUsize::new(0);
static HITS: AtomicU64 = AtomicU64::new(0);
static MISSES: AtomicU64 = AtomicU64::new(0);
static NAN_FALLBACKS: AtomicU64 = AtomicU64::new(0);
static FREES: AtomicU64 = AtomicU64::new(0);
static RESETS: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static MISMATCHED: AtomicU64 = AtomicU64::new(0);

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"appearance_hash_mode={mode_name} appearance_hash_installed={} appearance_hash_hits={} \
		 appearance_hash_misses={} appearance_hash_nan_fallbacks={} appearance_hash_frees={} \
		 appearance_hash_resets={} appearance_hash_checked={} appearance_hash_mismatched={}",
		INSTALLED.load(Relaxed),
		HITS.load(Relaxed),
		MISSES.load(Relaxed),
		NAN_FALLBACKS.load(Relaxed),
		FREES.load(Relaxed),
		RESETS.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHED.load(Relaxed),
	)
}

#[inline]
unsafe fn is_main_tree(g: &Globals, tree: usize) -> bool {
	let mgr = unsafe { read::<usize>(g.appearance_manager) };
	mgr != 0 && tree == mgr + 20
}

pub(super) unsafe extern "C" fn hook_find_insert(
	tree: usize,
	candidate: usize,
	inserted_out: *mut u8,
) -> usize {
	let g = GLOBALS.get().expect("appearance_hash globals initialized");
	// SAFETY: trampoline stored before detour enabled.
	let orig: TreeFindInsertFn = unsafe { mem::transmute(ORIG_FIND_INSERT.load(Relaxed)) };

	if !unsafe { is_main_tree(g, tree) } {
		return unsafe { orig(tree, candidate, inserted_out) };
	}

	let Some(hash) = (unsafe { hash_appearance(candidate) }) else {
		bump(&NAN_FALLBACKS);
		return unsafe { orig(tree, candidate, inserted_out) };
	};

	match g.mode {
		Mode::On => {
			// SAFETY: game-thread only, borrow dropped before any stock call.
			if let Some(node) = unsafe { STATE.get_mut().find(hash, candidate, g.compare) } {
				unsafe { *inserted_out = 0 };
				bump(&HITS);
				return node;
			}
			bump(&MISSES);
			let node = unsafe { orig(tree, candidate, inserted_out) };
			if node != 0 && unsafe { *inserted_out } != 0 {
				let id = unsafe { read::<u32>(node + APP_ID_OFF) };
				unsafe { STATE.get_mut().insert(hash, id, node) };
			}
			node
		}
		Mode::Check => {
			let expected = unsafe { STATE.get_mut().find(hash, candidate, g.compare) };
			let actual = unsafe { orig(tree, candidate, inserted_out) };
			let was_inserted = unsafe { *inserted_out } != 0;
			bump(&CHECKED);
			let state = unsafe { STATE.get_mut() };
			match expected {
				Some(exp) => {
					bump(&HITS);
					if was_inserted || actual != exp {
						bump(&MISMATCHED);
						MISMATCH_LOG.log_once(|| {
							format!(
								"hit mismatch: expected node {exp:#x}, stock returned {actual:#x} \
								 (inserted={was_inserted})"
							)
						});
						if actual != 0 {
							let id = unsafe { read::<u32>(actual + APP_ID_OFF) };
							state.insert(hash, id, actual);
						}
					}
				}
				None => {
					bump(&MISSES);
					if !was_inserted && actual != 0 {
						bump(&MISMATCHED);
						MISMATCH_LOG.log_once(|| {
							let id = unsafe { read::<u32>(actual + APP_ID_OFF) };
							format!(
								"miss mismatch: shadow missed existing node {actual:#x} (id={id})"
							)
						});
						let id = unsafe { read::<u32>(actual + APP_ID_OFF) };
						state.insert(hash, id, actual);
					} else if was_inserted && actual != 0 {
						let id = unsafe { read::<u32>(actual + APP_ID_OFF) };
						state.insert(hash, id, actual);
					}
				}
			}
			actual
		}
		Mode::Off => unreachable!("appearance_hash installed in off mode"),
	}
}

pub(super) unsafe extern "C" fn hook_insert_dup(tree: usize, candidate: usize) -> usize {
	let g = GLOBALS.get().expect("appearance_hash globals initialized");
	// SAFETY: trampoline stored before detour enabled.
	let orig: TreeInsertDupFn = unsafe { mem::transmute(ORIG_INSERT_DUP.load(Relaxed)) };
	let node = unsafe { orig(tree, candidate) };
	if node != 0
		&& unsafe { is_main_tree(g, tree) }
		&& let Some(hash) = unsafe { hash_appearance(node) }
	{
		let id = unsafe { read::<u32>(node + APP_ID_OFF) };
		unsafe { STATE.get_mut().insert(hash, id, node) };
	}
	node
}

pub(super) unsafe extern "C" fn hook_release(tree: usize, node: usize) -> i32 {
	let g = GLOBALS.get().expect("appearance_hash globals initialized");
	let pre_id = if node != 0
		&& unsafe { is_main_tree(g, tree) }
		&& unsafe { read::<u16>(node + APP_COLOR_OFF) } != APP_FREE_SENTINEL
	{
		Some(unsafe { read::<u32>(node + APP_ID_OFF) })
	} else {
		None
	};
	// SAFETY: trampoline stored before detour enabled.
	let orig: SlotReleaseFn = unsafe { mem::transmute(ORIG_RELEASE.load(Relaxed)) };
	let removed = unsafe { orig(tree, node) };
	if removed != 0
		&& let Some(id) = pre_id
	{
		unsafe { STATE.get_mut().remove_by_id(id, node) };
		bump(&FREES);
	}
	removed
}

pub(super) unsafe extern "C" fn hook_clear(tree: usize) {
	let g = GLOBALS.get().expect("appearance_hash globals initialized");
	let clear_shadow = unsafe { is_main_tree(g, tree) };
	// SAFETY: trampoline stored before detour enabled.
	let orig: TreeClearFn = unsafe { mem::transmute(ORIG_CLEAR.load(Relaxed)) };
	unsafe { orig(tree) };
	if clear_shadow {
		unsafe { STATE.get_mut().clear() };
		bump(&RESETS);
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	unsafe extern "C" fn eq_by_ptr(a: usize, b: usize) -> i32 {
		i32::from(a != b)
	}

	#[test]
	fn shadow_table_insert_find_and_backward_shift_delete() {
		let mut t = ShadowTable::new();
		// Deliberately collide hashes modulo table size to exercise
		// backward-shift.
		let h1 = NonZeroU64::new(0x101).unwrap();
		let h2 = NonZeroU64::new(0x201).unwrap();
		let h3 = NonZeroU64::new(0x301).unwrap();
		t.insert(h1, 1, 0x1000);
		t.insert(h2, 2, 0x2000);
		t.insert(h3, 3, 0x3000);

		assert_eq!(t.find(h1, 0x1000, eq_by_ptr), Some(0x1000));
		assert_eq!(t.find(h2, 0x2000, eq_by_ptr), Some(0x2000));
		assert_eq!(t.find(h3, 0x3000, eq_by_ptr), Some(0x3000));

		// Delete middle of collision chain; trailing element must remain
		// reachable.
		t.remove_by_id(2, 0x2000);
		assert_eq!(t.find(h2, 0x2000, eq_by_ptr), None);
		assert_eq!(t.find(h1, 0x1000, eq_by_ptr), Some(0x1000));
		assert_eq!(t.find(h3, 0x3000, eq_by_ptr), Some(0x3000));
		assert_eq!(t.len, 2);

		// Delete head of chain; remaining element still reachable.
		t.remove_by_id(1, 0x1000);
		assert_eq!(t.find(h1, 0x1000, eq_by_ptr), None);
		assert_eq!(t.find(h3, 0x3000, eq_by_ptr), Some(0x3000));
		assert_eq!(t.len, 1);
	}

	#[test]
	fn hash_appearance_canonicalizes_signed_zero_and_ignores_value_padding() {
		let mut a = [0u8; 236];
		let mut b = [0u8; 236];
		// Set +96 (`layer`) to +0.0 vs -0.0
		a[96..100].copy_from_slice(&0.0f32.to_le_bytes());
		b[96..100].copy_from_slice(&(-0.0f32).to_le_bytes());
		// Set padding bytes at +117..+120 differently (ignored by `value_cmp`)
		a[116] = 0x06;
		b[116] = 0x06;
		a[117..120].copy_from_slice(&[0xAA, 0xBB, 0xCC]);
		b[117..120].copy_from_slice(&[0x11, 0x22, 0x33]);

		let ha = unsafe { hash_appearance(a.as_ptr() as usize) };
		let hb = unsafe { hash_appearance(b.as_ptr() as usize) };
		assert_eq!(ha, hb);

		// NaN in +96 returns None so we fall back to stock.
		a[96..100].copy_from_slice(&f32::NAN.to_le_bytes());
		assert!(unsafe { hash_appearance(a.as_ptr() as usize) }.is_none());
	}
}
