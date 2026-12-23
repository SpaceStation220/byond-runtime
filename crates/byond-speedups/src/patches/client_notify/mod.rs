// SPDX-License-Identifier: MPL-2.0

//! Reverse index for `clients_flag_screen_atom_changed` and
//! `image_notify_clients` on 516.1687 Linux.
//!
//! Stock BYOND loops over every connected client (`0..word_7FC0B8`) and probes
//! each client's `client.screen` or `client.images` red-black tree on every
//! visual write to a screen atom or `/image` - and `image_notify_clients` even
//! builds the type-53 update packet before checking whether any client holds
//! the image.
//!
//! Behind `BYOND_SPEEDUPS_CLIENT_NOTIFY` (`on` / `check` / `off`, default
//! `on`):
//! - tracks `client.screen` (`client + 0x334`) and `client.images` (`client +
//!   0x134`) insertions, removals, and bulk clears via `sub_42E060`,
//!   `sub_42CF80`, `sub_42D040`, and `sub_42D0E0` (none of which overlap with
//!   `replay-recorder`'s detours on `0x42D3E0` and `0x42DBE0`);
//! - detours `clients_flag_screen_atom_changed` (`0x2DB800`) to flag only the
//!   owning client(s);
//! - patches `image_notify_clients` (`0x359C50`) at `+0x0A`, past its entry
//!   prologue so `replay-recorder`'s entry detour always runs first in either
//!   load order, then skips packet building and client scans when `image_id`
//!   has no owners.

mod install;

use crate::{
	GameThreadCell,
	byond::{NO_ID, TAG_IMAGE, lookup_appearance, read, write},
	check::{MismatchLog, bump},
	code::Mode,
};
pub use install::install;
use rustc_hash::FxHashMap;
use std::{
	arch::naked_asm,
	mem,
	sync::{
		OnceLock,
		atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

const APP_SCREEN_LOC_OFF: usize = 0x28;
const CLIENT_CHANGE_FLAGS_OFF: usize = 0x98;
const CLIENT_IMAGES_OFF: usize = 0x134;
const CLIENT_SCREEN_OFF: usize = 0x334;
const FLAG_SCREEN_CHANGED: u32 = 2;
const FLAG_IMAGES_CHANGED: u32 = 8;
const IMAGE_UPDATE_MSG_TYPE: u16 = 53;

// `ClientValueSet` paged-pool layout (44-byte nodes, 516.1687 Linux).
const SET_PAGE_COUNT_OFF: usize = 0x14;
const SET_PAGES_PTR_OFF: usize = 0x18;
const SET_PER_PAGE_OFF: usize = 0x20;
const SET_NODE_STRIDE: usize = 44;
const SET_NODE_COLOR_OFF: usize = 24;
const SET_NODE_TAG_OFF: usize = 28;
const SET_NODE_DATA_OFF: usize = 32;
const SET_NODE_FREE_SENTINEL: u16 = 0xFFFF;

type ClientByIndexFn = unsafe extern "C" fn(u32) -> usize;
type ClientValueSetFindFn = unsafe extern "C" fn(usize, u32, u32) -> usize;
type ImageBuildPacketFn = unsafe extern "C" fn(u32);
type SetInsertNodeFn = unsafe extern "C" fn(usize, usize) -> usize;
type SetRemoveFn = unsafe extern "C" fn(usize, u32, u32) -> i32;
type SetTakeFn = unsafe extern "C" fn(usize, u32, u32, usize) -> i32;
type SetClearFn = unsafe extern "C" fn(usize);

pub(super) struct Globals {
	pub mode: Mode,
	pub appearance_manager: usize,
	pub client_table_count: usize,
	pub client_by_index: ClientByIndexFn,
	pub set_find: ClientValueSetFindFn,
	pub image_build_packet: ImageBuildPacketFn,
	pub image_packet_buf: usize,
	pub image_send_to_client: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContainerKind {
	Screen,
	Images,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ContainerOwner {
	kind: ContainerKind,
	client_idx: u16,
}

/// Inline single-owner storage: >99% of screen items and images belong to one
/// client.
enum SmallOwners {
	One(u16),
	Many(Vec<u16>),
}

impl SmallOwners {
	fn add(&mut self, idx: u16) {
		match self {
			Self::One(existing) => {
				if *existing == idx {
					return;
				}
				let mut v = Vec::with_capacity(2);
				if *existing < idx {
					v.push(*existing);
					v.push(idx);
				} else {
					v.push(idx);
					v.push(*existing);
				}
				*self = Self::Many(v);
			}
			Self::Many(v) => {
				if let Err(pos) = v.binary_search(&idx) {
					v.insert(pos, idx);
				}
			}
		}
	}

	/// Removes `idx`; returns `true` if the set is now empty.
	fn remove(&mut self, idx: u16) -> bool {
		match self {
			Self::One(existing) => *existing == idx,
			Self::Many(v) => {
				if let Ok(pos) = v.binary_search(&idx) {
					v.remove(pos);
				}
				match v.as_slice() {
					[] => true,
					[only] => {
						*self = Self::One(*only);
						false
					}
					_ => false,
				}
			}
		}
	}

	fn as_slice(&self) -> &[u16] {
		match self {
			Self::One(x) => std::slice::from_ref(x),
			Self::Many(v) => v.as_slice(),
		}
	}
}

pub(super) struct NotifyState {
	screen_owners: FxHashMap<u64, SmallOwners>,
	image_owners: FxHashMap<u32, SmallOwners>,
	containers: FxHashMap<usize, ContainerOwner>,
}

impl NotifyState {
	fn new() -> Self {
		Self {
			screen_owners: FxHashMap::default(),
			image_owners: FxHashMap::default(),
			containers: FxHashMap::default(),
		}
	}

	fn clear(&mut self) {
		self.screen_owners.clear();
		self.image_owners.clear();
		self.containers.clear();
	}

	#[inline]
	fn screen_key(tag: u8, data: u32) -> u64 {
		(u64::from(tag) << 32) | u64::from(data)
	}

	fn add_entry(&mut self, owner: ContainerOwner, tag: u8, data: u32) {
		match owner.kind {
			ContainerKind::Screen => {
				let key = Self::screen_key(tag, data);
				self.screen_owners
					.entry(key)
					.and_modify(|owners| owners.add(owner.client_idx))
					.or_insert(SmallOwners::One(owner.client_idx));
			}
			ContainerKind::Images => {
				if tag != TAG_IMAGE {
					return;
				}
				self.image_owners
					.entry(data)
					.and_modify(|owners| owners.add(owner.client_idx))
					.or_insert(SmallOwners::One(owner.client_idx));
			}
		}
	}

	fn remove_entry(&mut self, owner: ContainerOwner, tag: u8, data: u32) {
		match owner.kind {
			ContainerKind::Screen => {
				let key = Self::screen_key(tag, data);
				let empty = self
					.screen_owners
					.get_mut(&key)
					.is_some_and(|owners| owners.remove(owner.client_idx));
				if empty {
					self.screen_owners.remove(&key);
				}
			}
			ContainerKind::Images => {
				if tag != TAG_IMAGE {
					return;
				}
				let empty = self
					.image_owners
					.get_mut(&data)
					.is_some_and(|owners| owners.remove(owner.client_idx));
				if empty {
					self.image_owners.remove(&data);
				}
			}
		}
	}

	/// Resolves `container` to `(kind, client_idx)`, caching hits and scanning
	/// live clients on first sight.
	unsafe fn resolve_container(
		&mut self,
		g: &Globals,
		container: usize,
	) -> Option<ContainerOwner> {
		if let Some(&owner) = self.containers.get(&container) {
			return Some(owner);
		}
		let count = unsafe { read::<u16>(g.client_table_count) };
		for idx in 0..count {
			let client = unsafe { (g.client_by_index)(u32::from(idx)) };
			if client == 0 {
				continue;
			}
			let kind = if container == client + CLIENT_SCREEN_OFF {
				Some(ContainerKind::Screen)
			} else if container == client + CLIENT_IMAGES_OFF {
				Some(ContainerKind::Images)
			} else {
				None
			};
			if let Some(kind) = kind {
				let owner = ContainerOwner {
					kind,
					client_idx: idx,
				};
				self.containers.insert(container, owner);
				return Some(owner);
			}
		}
		None
	}

	/// Walks every live node in a `ClientValueSet`'s paged pool and calls `f`.
	unsafe fn walk_live_nodes(container: usize, mut f: impl FnMut(u8, u32)) {
		// SAFETY: `container` is a live `ClientValueSet`.
		unsafe {
			let page_count = read::<u32>(container + SET_PAGE_COUNT_OFF) as usize;
			let pages_ptr = read::<usize>(container + SET_PAGES_PTR_OFF);
			let per_page = read::<u32>(container + SET_PER_PAGE_OFF) as usize;
			if page_count == 0 || pages_ptr == 0 || per_page == 0 {
				return;
			}
			for page_idx in 0..page_count {
				let page = read::<usize>(pages_ptr + 8 * page_idx);
				if page == 0 {
					continue;
				}
				for slot in 0..per_page {
					let node = page + SET_NODE_STRIDE * slot;
					if read::<u16>(node + SET_NODE_COLOR_OFF) == SET_NODE_FREE_SENTINEL {
						continue;
					}
					let tag = read::<u8>(node + SET_NODE_TAG_OFF);
					let data = read::<u32>(node + SET_NODE_DATA_OFF);
					f(tag, data);
				}
			}
		}
	}

	pub(super) unsafe fn seed_all(&mut self, g: &Globals) {
		self.clear();
		let count = unsafe { read::<u16>(g.client_table_count) };
		for idx in 0..count {
			let client = unsafe { (g.client_by_index)(u32::from(idx)) };
			if client == 0 {
				continue;
			}
			let screen_ptr = client + CLIENT_SCREEN_OFF;
			let screen_owner = ContainerOwner {
				kind: ContainerKind::Screen,
				client_idx: idx,
			};
			self.containers.insert(screen_ptr, screen_owner);
			unsafe {
				Self::walk_live_nodes(screen_ptr, |tag, data| {
					self.add_entry(screen_owner, tag, data);
				});
			}

			let images_ptr = client + CLIENT_IMAGES_OFF;
			let images_owner = ContainerOwner {
				kind: ContainerKind::Images,
				client_idx: idx,
			};
			self.containers.insert(images_ptr, images_owner);
			unsafe {
				Self::walk_live_nodes(images_ptr, |tag, data| {
					self.add_entry(images_owner, tag, data);
				});
			}
		}
	}
}

pub(super) static GLOBALS: OnceLock<Globals> = OnceLock::new();
pub(super) static STATE: OnceLock<GameThreadCell<NotifyState>> = OnceLock::new();
pub(super) static ORIG_SCREEN_FLAG: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_SET_INSERT: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_SET_REMOVE: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_SET_TAKE: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_SET_CLEAR: AtomicUsize = AtomicUsize::new(0);

static MISMATCH_LOG: MismatchLog = MismatchLog::new("client_notify");

pub(super) static MODE_TAG: AtomicUsize = AtomicUsize::new(0);
pub(super) static INSTALLED: AtomicUsize = AtomicUsize::new(0);
static SCREEN_EMPTY: AtomicU64 = AtomicU64::new(0);
static SCREEN_HIT: AtomicU64 = AtomicU64::new(0);
static IMAGE_EMPTY: AtomicU64 = AtomicU64::new(0);
static IMAGE_HIT: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static MISMATCHED: AtomicU64 = AtomicU64::new(0);

#[inline]
unsafe fn state_mut() -> &'static mut NotifyState {
	// SAFETY: game-thread only, initialized in `install` before hooks enable.
	unsafe {
		STATE
			.get()
			.expect("client_notify state initialized")
			.get_mut()
	}
}

pub fn on_reboot() {
	if INSTALLED.load(Relaxed) == 0 {
		return;
	}
	let Some(g) = GLOBALS.get() else {
		return;
	};
	// SAFETY: `on_reboot` runs on the game thread before world init.
	unsafe { state_mut().seed_all(g) };
}

pub fn summary() -> String {
	let mode_name = match MODE_TAG.load(Relaxed) {
		0 => "off",
		1 => "on",
		2 => "check",
		_ => "unknown",
	};
	format!(
		"client_notify_mode={mode_name} client_notify_installed={} client_notify_screen_empty={} \
		 client_notify_screen_hit={} client_notify_image_empty={} client_notify_image_hit={} \
		 client_notify_checked={} client_notify_mismatched={}",
		INSTALLED.load(Relaxed),
		SCREEN_EMPTY.load(Relaxed),
		SCREEN_HIT.load(Relaxed),
		IMAGE_EMPTY.load(Relaxed),
		IMAGE_HIT.load(Relaxed),
		CHECKED.load(Relaxed),
		MISMATCHED.load(Relaxed),
	)
}

/// Normalizes `(tag, id)` matching `sub_2DB700`. Returns `None` for turf tags
/// (which call `make_turf_value`), telling the caller to fall back to stock.
#[inline]
fn normalize_screen_value(tag: u8, id: u32) -> Option<(u8, u32)> {
	match tag {
		5 | 21 => Some((5, id & 0xFFFF)),
		17 | 23 | 50 | 51 | 77 | 80 => Some((3, id)),
		18 | 28 | 52 | 53 | 76 | 79 => Some((2, id)),
		19 | 24 | 54 | 55 | 75 | 78 => None,
		20 | 25 | 56 | 57 => Some((4, id)),
		64 | 65 | 67 | 84 => Some((13, id)),
		other => Some((other, id)),
	}
}

#[unsafe(naked)]
unsafe extern "C" fn call_regparm2(_target: usize, _eax: usize, _edx: u32) {
	naked_asm!(
		"mov ecx, [esp + 4]",
		"mov eax, [esp + 8]",
		"mov edx, [esp + 12]",
		"jmp ecx",
	);
}

#[unsafe(naked)]
unsafe extern "C" fn call_regparm3(_target: usize, _eax: u32, _edx: u32, _ecx: u32) {
	naked_asm!(
		"push ebx",
		"mov ebx, [esp + 8]",
		"mov eax, [esp + 12]",
		"mov edx, [esp + 16]",
		"mov ecx, [esp + 20]",
		"call ebx",
		"pop ebx",
		"ret",
	);
}

#[unsafe(naked)]
pub(super) unsafe extern "C" fn trampoline_screen_flag() {
	naked_asm!(
		"push ecx",
		"push edx",
		"push eax",
		"call {hook}",
		"add esp, 12",
		"ret",
		hook = sym hook_screen_flag,
	);
}

unsafe extern "C" fn hook_screen_flag(tag: u32, id: u32, appearance_id: u32) {
	let g = GLOBALS.get().expect("client_notify globals initialized");
	let Some(app) = (unsafe { lookup_appearance(g.appearance_manager, appearance_id) }) else {
		return;
	};
	if unsafe { read::<u32>(app + APP_SCREEN_LOC_OFF) } == NO_ID {
		return;
	}
	let client_count = unsafe { read::<u16>(g.client_table_count) };
	if client_count == 0 {
		return;
	}
	let Some((norm_tag, norm_id)) = normalize_screen_value(tag as u8, id) else {
		unsafe { call_regparm3(ORIG_SCREEN_FLAG.load(Relaxed), tag, id, appearance_id) };
		return;
	};

	let key = NotifyState::screen_key(norm_tag, norm_id);
	match g.mode {
		Mode::On => {
			// Copy owner indices before calling BYOND so we never hold `STATE`
			// across a call.
			let owners: Vec<u16> = {
				let state = unsafe { state_mut() };
				match state.screen_owners.get(&key) {
					None => {
						bump(&SCREEN_EMPTY);
						return;
					}
					Some(SmallOwners::One(idx)) => {
						bump(&SCREEN_HIT);
						let idx = *idx;
						let _ = state;
						let client = unsafe { (g.client_by_index)(u32::from(idx)) };
						if client != 0 {
							let flags = unsafe { read::<u32>(client + CLIENT_CHANGE_FLAGS_OFF) };
							unsafe {
								write::<u32>(
									client + CLIENT_CHANGE_FLAGS_OFF,
									flags | FLAG_SCREEN_CHANGED,
								);
							}
						}
						return;
					}
					Some(SmallOwners::Many(v)) => {
						bump(&SCREEN_HIT);
						v.clone()
					}
				}
			};
			for idx in owners {
				let client = unsafe { (g.client_by_index)(u32::from(idx)) };
				if client != 0 {
					let flags = unsafe { read::<u32>(client + CLIENT_CHANGE_FLAGS_OFF) };
					unsafe {
						write::<u32>(
							client + CLIENT_CHANGE_FLAGS_OFF,
							flags | FLAG_SCREEN_CHANGED,
						);
					}
				}
			}
		}
		Mode::Check => {
			let expected: Vec<u16> = {
				let state = unsafe { state_mut() };
				state
					.screen_owners
					.get(&key)
					.map_or_else(Vec::new, |o| o.as_slice().to_vec())
			};
			if expected.is_empty() {
				bump(&SCREEN_EMPTY);
			} else {
				bump(&SCREEN_HIT);
			}
			let mut actual = Vec::new();
			for idx in 0..client_count {
				let client = unsafe { (g.client_by_index)(u32::from(idx)) };
				if client != 0
					&& unsafe {
						(g.set_find)(client + CLIENT_SCREEN_OFF, u32::from(norm_tag), norm_id)
					} != 0
				{
					actual.push(idx);
				}
			}
			bump(&CHECKED);
			if expected != actual {
				bump(&MISMATCHED);
				MISMATCH_LOG.log_once(|| {
					format!(
						"screen owners mismatch for ({norm_tag:#x}, {norm_id}): \
						 shadow={expected:?}, stock={actual:?}"
					)
				});
			}
			unsafe { call_regparm3(ORIG_SCREEN_FLAG.load(Relaxed), tag, id, appearance_id) };
		}
		Mode::Off => unreachable!("client_notify installed in off mode"),
	}
}

/// Called from our `+0x0A` stub inside `image_notify_clients` (past
/// `replay-recorder`'s entry detour). Returns `1` when handled (`Mode::On`),
/// or `0` to run stock (`Mode::Check`).
pub(super) unsafe extern "C" fn hook_image_notify(image_id: u32) -> i32 {
	let g = GLOBALS.get().expect("client_notify globals initialized");
	match g.mode {
		Mode::On => {
			let single_or_many = {
				let state = unsafe { state_mut() };
				match state.image_owners.get(&image_id) {
					None => {
						bump(&IMAGE_EMPTY);
						return 1;
					}
					Some(SmallOwners::One(idx)) => {
						bump(&IMAGE_HIT);
						Ok(*idx)
					}
					Some(SmallOwners::Many(v)) => {
						bump(&IMAGE_HIT);
						Err(v.clone())
					}
				}
			};
			unsafe {
				(g.image_build_packet)(image_id);
				write::<u16>(g.image_packet_buf, IMAGE_UPDATE_MSG_TYPE);
			}
			match single_or_many {
				Ok(idx) => {
					let client = unsafe { (g.client_by_index)(u32::from(idx)) };
					if client != 0 {
						unsafe {
							call_regparm2(
								g.image_send_to_client,
								g.image_packet_buf,
								u32::from(idx),
							);
							let flags = read::<u32>(client + CLIENT_CHANGE_FLAGS_OFF);
							write::<u32>(
								client + CLIENT_CHANGE_FLAGS_OFF,
								flags | FLAG_IMAGES_CHANGED,
							);
						}
					}
				}
				Err(owners) => {
					for idx in owners {
						let client = unsafe { (g.client_by_index)(u32::from(idx)) };
						if client != 0 {
							unsafe {
								call_regparm2(
									g.image_send_to_client,
									g.image_packet_buf,
									u32::from(idx),
								);
								let flags = read::<u32>(client + CLIENT_CHANGE_FLAGS_OFF);
								write::<u32>(
									client + CLIENT_CHANGE_FLAGS_OFF,
									flags | FLAG_IMAGES_CHANGED,
								);
							}
						}
					}
				}
			}
			1
		}
		Mode::Check => {
			let expected: Vec<u16> = {
				let state = unsafe { state_mut() };
				state
					.image_owners
					.get(&image_id)
					.map_or_else(Vec::new, |o| o.as_slice().to_vec())
			};
			if expected.is_empty() {
				bump(&IMAGE_EMPTY);
			} else {
				bump(&IMAGE_HIT);
			}
			let client_count = unsafe { read::<u16>(g.client_table_count) };
			let mut actual = Vec::new();
			for idx in 0..client_count {
				let client = unsafe { (g.client_by_index)(u32::from(idx)) };
				if client != 0
					&& unsafe {
						(g.set_find)(client + CLIENT_IMAGES_OFF, u32::from(TAG_IMAGE), image_id)
					} != 0
				{
					actual.push(idx);
				}
			}
			bump(&CHECKED);
			if expected != actual {
				bump(&MISMATCHED);
				MISMATCH_LOG.log_once(|| {
					format!(
						"image owners mismatch for image_id={image_id}: shadow={expected:?}, \
						 stock={actual:?}"
					)
				});
			}
			0
		}
		Mode::Off => unreachable!("client_notify installed in off mode"),
	}
}

pub(super) unsafe extern "C" fn hook_set_insert_node(container: usize, template: usize) -> usize {
	let g = GLOBALS.get().expect("client_notify globals initialized");
	// SAFETY: trampoline stored before detour enabled.
	let orig: SetInsertNodeFn = unsafe { mem::transmute(ORIG_SET_INSERT.load(Relaxed)) };
	let node = unsafe { orig(container, template) };
	if node != 0 {
		let tag = unsafe { read::<u8>(node + SET_NODE_TAG_OFF) };
		let data = unsafe { read::<u32>(node + SET_NODE_DATA_OFF) };
		let state = unsafe { state_mut() };
		if let Some(owner) = unsafe { state.resolve_container(g, container) } {
			state.add_entry(owner, tag, data);
		}
	}
	node
}

pub(super) unsafe extern "C" fn hook_set_remove(container: usize, tag_lo: u32, data: u32) -> i32 {
	// SAFETY: trampoline stored before detour enabled.
	let orig: SetRemoveFn = unsafe { mem::transmute(ORIG_SET_REMOVE.load(Relaxed)) };
	let removed = unsafe { orig(container, tag_lo, data) };
	if removed != 0 {
		let state = unsafe { state_mut() };
		if let Some(&owner) = state.containers.get(&container) {
			state.remove_entry(owner, tag_lo as u8, data);
		}
	}
	removed
}

pub(super) unsafe extern "C" fn hook_set_take(
	container: usize,
	tag_lo: u32,
	data: u32,
	out: usize,
) -> i32 {
	// SAFETY: trampoline stored before detour enabled.
	let orig: SetTakeFn = unsafe { mem::transmute(ORIG_SET_TAKE.load(Relaxed)) };
	let removed = unsafe { orig(container, tag_lo, data, out) };
	if removed != 0 {
		let state = unsafe { state_mut() };
		if let Some(&owner) = state.containers.get(&container) {
			state.remove_entry(owner, tag_lo as u8, data);
		}
	}
	removed
}

pub(super) unsafe extern "C" fn hook_set_clear(container: usize) {
	{
		let state = unsafe { state_mut() };
		// Drop from `containers` so a freed/reused client address is
		// re-identified on next insert, and purge every live key owned by this
		// container before stock frees its pool pages.
		if let Some(owner) = state.containers.remove(&container) {
			unsafe {
				NotifyState::walk_live_nodes(container, |tag, data| {
					state.remove_entry(owner, tag, data);
				});
			}
		}
	}
	// SAFETY: trampoline stored before detour enabled.
	let orig: SetClearFn = unsafe { mem::transmute(ORIG_SET_CLEAR.load(Relaxed)) };
	unsafe { orig(container) };
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn small_owners_transitions_and_dedupes() {
		let mut owners = SmallOwners::One(3);
		owners.add(3);
		assert_eq!(owners.as_slice(), &[3]);

		owners.add(1);
		assert_eq!(owners.as_slice(), &[1, 3]);
		owners.add(2);
		assert_eq!(owners.as_slice(), &[1, 2, 3]);
		owners.add(2);
		assert_eq!(owners.as_slice(), &[1, 2, 3]);

		assert!(!owners.remove(2));
		assert_eq!(owners.as_slice(), &[1, 3]);
		assert!(!owners.remove(1));
		assert_eq!(owners.as_slice(), &[3]);
		assert!(!owners.remove(99));
		assert!(owners.remove(3));
	}

	#[test]
	fn normalize_screen_value_matches_byond_tags() {
		assert_eq!(normalize_screen_value(2, 42), Some((2, 42)));
		assert_eq!(normalize_screen_value(18, 42), Some((2, 42)));
		assert_eq!(normalize_screen_value(17, 7), Some((3, 7)));
		assert_eq!(normalize_screen_value(5, 0x1234_5678), Some((5, 0x5678)));
		assert_eq!(normalize_screen_value(64, 9), Some((13, 9)));
		assert_eq!(normalize_screen_value(19, 1), None);
	}
}
