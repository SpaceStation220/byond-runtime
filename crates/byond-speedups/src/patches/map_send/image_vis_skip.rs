// SPDX-License-Identifier: MPL-2.0

//! Skips empty `client.images` walks inside `send_maps_client` (`map vis
//! check`).
//!
//! On every tick, every map worker walks a client's entire `client.images`
//! sorted list (`client + 0x138`) just to check `img->vis_contents != NULL` and
//! call `send_maps_walk_vis_contents`. Ghosts on SS13 carry 1,200+ HUD images
//! with zero `vis_contents`, so every tick burns thousands of pointer chases
//! and `image_table_ptr` lookups for nothing.
//!
//! In 516.1687 Linux, every non-null write to `BYOND_Image.vis_contents`
//! (`+0x24`) goes through `value_get_vis_block(..., create=1)` (used by
//! `vis_contents +=` / `vis_locs +=`) or `value_get_vis_contents(...,
//! create=1)`. We record any image id seen there (plus any already present at
//! init), prune and publish the small sorted list of images with non-empty
//! `vis_contents` once per tick in `map_changes_consume` on the game thread
//! (before worker dispatch), and patch the `client.images` loop entry in
//! `send_maps_client`:
//! - when zero images globally have non-empty `vis_contents`, a 4-instruction
//!   stub skips the loop outright with zero atomic writes or function calls;
//! - when few images have `vis_contents` (`K * 16 < len`), map workers look up
//!   only those ids in `client.images`'s red-black tree in ascending id order
//!   (`O(K log N)`) and call `send_maps_walk_vis_contents` directly;
//! - when many images have `vis_contents` (`K * 16 >= len`), map workers test
//!   each client image id against a published dense bitset of active ids
//!   (scanning `client.images`'s contiguous 44-byte paged pool when dense, or
//!   its sorted linked list when small or sparse), avoiding all `image_by_id`,
//!   `image_table`, and `BYOND_Image` heap dereferences for inactive images.
//!
//! Coexists with `byond-tracy` in both load orders: `byond-tracy` patches the
//! call site of `map_changes_consume` inside `send_maps` (not its entry) and
//! does not touch `send_maps_client + 0x02CF` (`send_maps_image_vis_loop`).

use super::Checks;
use crate::{
	byond::{TAG_IMAGE, read},
	code::{
		InstallCtx, JMP, Mode, StubPage, detour, expect_mask, expect_stock, mode, operand, rel32,
		rel32_target, write_rel32_branch,
	},
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use parking_lot::Mutex;
use std::{
	arch::naked_asm,
	cmp::Ordering,
	mem, slice,
	sync::{
		OnceLock,
		atomic::{
			AtomicBool, AtomicU32, AtomicU64, AtomicUsize,
			Ordering::{Acquire, Relaxed, Release},
		},
	},
};

/// Client offsets on 516.1687 Linux.
const CLIENT_IMAGES: usize = 0x134;
const CLIENT_IMAGES_FIRST: usize = 0x138;
const CLIENT_IMAGES_LEN: usize = 0x144;
/// `client.images` paged RB-tree pool offsets (44-byte nodes, same layout as
/// `client.screen`).
const POOL_PAGE_COUNT: usize = 0x14;
const POOL_PAGES: usize = 0x18;
const POOL_MASK: usize = 0x28;
const POOL_DIRTY_HOLES: usize = 0x2C;
const POOL_NODE_SIZE: usize = 44;
const POOL_NODE_COLOR: usize = 0x18;
const SLOT_FREE: u16 = 0xFFFF;
/// `client.images` RB-tree node offsets.
const TREE_LEFT: usize = 0x00;
const TREE_RIGHT: usize = 0x04;
const TREE_NEXT: usize = 0x0C;
const TREE_TAG: usize = 0x1C;
const TREE_DATA: usize = 0x20;
/// `BYOND_Image.vis_contents` and `BYOND_ValueVector.count`.
const IMAGE_VIS_CONTENTS: usize = 0x24;
const VALUE_VECTOR_COUNT: usize = 0x04;

/// When `active_len * TREE_BREAK_EVEN < client.images.len`, look up each
/// active image in the RB-tree instead of scanning `client.images` against the
/// active bitset.
const TREE_BREAK_EVEN: usize = 16;

/// Below this `client.images` count, walking the sorted linked list with the
/// bitset avoids reading the paged-pool header and never needs sorting.
const LINKED_LIST_CUTOFF: usize = 16;

/// `value_get_vis_block` entry bytes (`push ebx; sub esp, 8; mov ecx,
/// [esp+10h]`).
const GET_VIS_BLOCK_ENTRY: [u8; 8] = [0x53, 0x83, 0xEC, 0x08, 0x8B, 0x4C, 0x24, 0x10];

/// `value_get_vis_contents` entry bytes (`push edi; push esi; push ebx; mov
/// ecx, [esp+10h]`).
const GET_VIS_ENTRY: [u8; 7] = [0x57, 0x56, 0x53, 0x8B, 0x4C, 0x24, 0x10];

/// The `client.images` vis loop in `send_maps_client` (`+0x02CF`):
/// `mov ebx, [eax+138h]; test ebx, ebx; jz ...; call image_by_id (+0x27); ...;
/// call send_maps_walk_vis_contents (+0x4A)`.
const IMAGE_LOOP_MASK: &str =
	"8B 98 38 01 00 00 85 DB 0F 84 ?? ?? ?? ?? 8D B5 BC FB FF FF 89 B5 7C FB FF FF 8D B4 26 00 00 \
	 00 00 83 EC 0C FF 73 20 E8 ?? ?? ?? ?? 83 C4 10 85 C0 74 21 8B 50 24 85 D2 74 1A 83 EC 0C 8B \
	 85 68 FB FF FF 8D 8D B0 FB FF FF 56 E8 ?? ?? ?? ?? 83 C4 10 01 C7 8B 5B 0C 85 DB 75 C6";
const IMAGE_BY_ID_CALL: usize = 0x27;
const WALK_VIS_CALL: usize = 0x4A;

/// `image_by_id`: `mov edx,[esp+4]; xor eax,eax; cmp [count],edx; jbe +8;
/// mov eax,[table]; mov eax,[eax+edx*4]; ret`.
const IMAGE_BY_ID_MASK: &str =
	"8B 54 24 04 31 C0 39 15 ?? ?? ?? ?? 76 08 A1 ?? ?? ?? ?? 8B 04 90 C3";
const IMAGE_COUNT_OPERAND: usize = 0x08;
const IMAGE_TABLE_OPERAND: usize = 0x0F;

/// `send_maps_walk_vis_contents` prologue (`push ebp; push edi; push esi; push
/// ebx; sub esp, 3Ch; mov ebp, [edx+4]`).
const WALK_VIS_PROLOGUE: [u8; 10] = [0x55, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x3C, 0x8B, 0x6A, 0x04];

type GetVisContents = unsafe extern "C" fn(tag: u8, id: u32, create: u8) -> usize;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct ActiveImage {
	id: u32,
	vis_contents: usize,
}

struct Globals {
	image_count: usize,
	image_table: usize,
	walk_vis_contents: usize,
}

struct ActiveSet {
	entries: Vec<ActiveImage>,
	bits: Vec<u64>,
}

impl ActiveSet {
	const fn new() -> Self {
		Self {
			entries: Vec::new(),
			bits: Vec::new(),
		}
	}

	fn clear_bits(&mut self) {
		for entry in &self.entries {
			let word = (entry.id as usize) >> 6;
			if let Some(slot) = self.bits.get_mut(word) {
				*slot &= !(1u64 << (entry.id & 63));
			}
		}
		self.entries.clear();
	}

	fn rebuild_bits(&mut self) -> (u32, u32) {
		let min_id = self.entries[0].id;
		let max_id = self.entries[self.entries.len() - 1].id;
		let needed_words = ((max_id as usize) >> 6) + 1;
		if self.bits.len() < needed_words {
			self.bits.resize(needed_words, 0);
		}
		for entry in &self.entries {
			self.bits[(entry.id as usize) >> 6] |= 1u64 << (entry.id & 63);
		}
		(min_id, max_id)
	}
}

struct ActiveSnapshot<'a> {
	entries: &'a [ActiveImage],
	bits: &'a [u64],
	min_id: u32,
	max_id: u32,
}

impl ActiveSnapshot<'_> {
	#[inline(always)]
	fn contains(&self, id: u32) -> bool {
		if id < self.min_id || id > self.max_id {
			return false;
		}
		let word = (id as usize) >> 6;
		(self.bits[word] >> (id & 63)) & 1 != 0
	}

	/// Looks up `vis_contents` for an `id` already confirmed present by
	/// `contains`.
	#[inline]
	fn vis_contents(&self, id: u32) -> usize {
		let idx = self
			.entries
			.binary_search_by_key(&id, |e| e.id)
			.expect("bitset hit must be in sorted active slice");
		self.entries[idx].vis_contents
	}
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WalkStrategy {
	Targeted,
	BitsetPool,
	BitsetList,
}

static GLOBALS: OnceLock<Globals> = OnceLock::new();
static ORIG_GET_VIS_BLOCK: AtomicUsize = AtomicUsize::new(0);
static ORIG_GET_VIS: AtomicUsize = AtomicUsize::new(0);
static INSTALLED: AtomicBool = AtomicBool::new(false);
static CHECKS: Checks = Checks::new("map_image_vis_skip");
static SKIPPED: AtomicU64 = AtomicU64::new(0);
static TARGETED: AtomicU64 = AtomicU64::new(0);
static BITSET: AtomicU64 = AtomicU64::new(0);
static LAST_ACTIVE_LEN: AtomicUsize = AtomicUsize::new(0);
static MAX_ACTIVE_LEN: AtomicUsize = AtomicUsize::new(0);

/// Fast flag read on the game thread in `map_changes_consume` so the common
/// zero-candidate case never touches the mutex.
static HAS_CANDIDATES: AtomicBool = AtomicBool::new(false);
static CANDIDATES: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// Published read-only snapshot for map worker threads. Written only on the
/// game thread inside `map_changes_consume` (before `send_maps_thread_dispatch`
/// releases workers) and read by workers during `send_maps_client`.
static ACTIVE_SET: Mutex<ActiveSet> = Mutex::new(ActiveSet::new());
static ACTIVE_PTR: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_LEN: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_BITS_PTR: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_BITS_WORDS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_MIN_ID: AtomicU32 = AtomicU32::new(0);
static ACTIVE_MAX_ID: AtomicU32 = AtomicU32::new(0);

#[inline]
fn is_image_tag(tag: u8) -> bool {
	matches!(tag, 0x0D | 0x40 | 0x41 | 0x43 | 0x54)
}

/// Scans the live image table once to pick up any image that already allocated
/// `vis_contents` before `byond_speedups_init` ran (or across a reboot).
///
/// # Safety
/// Called on the game thread with valid `Globals`.
unsafe fn seed_existing_candidates(globals: &Globals) {
	// SAFETY: game thread; `image_table_count` bounds `image_table_ptr`.
	unsafe {
		let count = read::<u32>(globals.image_count) as usize;
		let table = read::<usize>(globals.image_table);
		if count == 0 || table == 0 {
			return;
		}
		let mut found = Vec::new();
		for id in 0..count {
			let img = read::<usize>(table + id * 4);
			if img != 0 && read::<usize>(img + IMAGE_VIS_CONTENTS) != 0 {
				found.push(id as u32);
			}
		}
		if !found.is_empty() {
			let mut cands = CANDIDATES.lock();
			cands.extend(found);
			cands.sort_unstable();
			cands.dedup();
			HAS_CANDIDATES.store(true, Release);
		}
	}
}

/// Resets cached active list on `world.Reboot()` (`byond_speedups_init`).
pub fn on_reboot() {
	if !INSTALLED.load(Relaxed) {
		return;
	}
	ACTIVE_LEN.store(0, Release);
	ACTIVE_PTR.store(0, Release);
	ACTIVE_BITS_PTR.store(0, Release);
	ACTIVE_BITS_WORDS.store(0, Release);
	ACTIVE_MIN_ID.store(0, Relaxed);
	ACTIVE_MAX_ID.store(0, Relaxed);
	LAST_ACTIVE_LEN.store(0, Relaxed);
	MAX_ACTIVE_LEN.store(0, Relaxed);
	CANDIDATES.lock().clear();
	{
		let mut active = ACTIVE_SET.lock();
		active.entries.clear();
		active.bits.clear();
		active.bits.shrink_to_fit();
	}
	HAS_CANDIDATES.store(false, Release);
	if let Some(globals) = GLOBALS.get() {
		// SAFETY: called from `byond_speedups_init` on the game thread.
		unsafe { seed_existing_candidates(globals) };
	}
}

fn record_candidate(id: u32) {
	let mut cands = CANDIDATES.lock();
	if let Err(pos) = cands.binary_search(&id) {
		cands.insert(pos, id);
	}
	HAS_CANDIDATES.store(true, Release);
}

unsafe fn record_on_create(orig: &AtomicUsize, tag: u8, id: u32, create: u8) -> usize {
	// SAFETY: trampoline stored before detour enabled.
	let original: GetVisContents = unsafe { mem::transmute(orig.load(Relaxed)) };
	let ptr = unsafe { original(tag, id, create) };
	if create != 0 && ptr != 0 && is_image_tag(tag) {
		record_candidate(id);
	}
	ptr
}

/// Detour on `value_get_vis_block(tag, id, create)`.
unsafe extern "C" fn hook_get_vis_block(tag: u8, id: u32, create: u8) -> usize {
	unsafe { record_on_create(&ORIG_GET_VIS_BLOCK, tag, id, create) }
}

/// Detour on `value_get_vis_contents(tag, id, create)`.
unsafe extern "C" fn hook_get_vis_contents(tag: u8, id: u32, create: u8) -> usize {
	unsafe { record_on_create(&ORIG_GET_VIS, tag, id, create) }
}

/// Refreshes the worker-readable active slice and bitset on the game thread
/// before `send_maps` dispatches map workers.
fn refresh_active_images(globals: &Globals) {
	if !HAS_CANDIDATES.load(Acquire) && ACTIVE_LEN.load(Relaxed) == 0 {
		return;
	}
	let mut cands = CANDIDATES.lock();
	let mut active = ACTIVE_SET.lock();
	active.clear_bits();
	// SAFETY: game thread, no map workers running inside `map_changes_consume`.
	unsafe {
		let count = read::<u32>(globals.image_count);
		let table = read::<usize>(globals.image_table);
		if count == 0 || table == 0 {
			cands.clear();
		} else {
			cands.retain(|&id| {
				if id >= count {
					return false;
				}
				let img = read::<usize>(table + id as usize * 4);
				if img == 0 {
					return false;
				}
				let vis = read::<usize>(img + IMAGE_VIS_CONTENTS);
				if vis == 0 {
					return false;
				}
				if read::<u32>(vis + VALUE_VECTOR_COUNT) != 0 {
					active.entries.push(ActiveImage {
						id,
						vis_contents: vis,
					});
				}
				true
			});
		}
	}
	let active_len = active.entries.len();
	HAS_CANDIDATES.store(!cands.is_empty(), Release);
	if active_len == 0 {
		ACTIVE_LEN.store(0, Release);
		ACTIVE_PTR.store(0, Relaxed);
		ACTIVE_BITS_PTR.store(0, Relaxed);
		ACTIVE_BITS_WORDS.store(0, Relaxed);
		ACTIVE_MIN_ID.store(0, Relaxed);
		ACTIVE_MAX_ID.store(0, Relaxed);
	} else {
		let (min_id, max_id) = active.rebuild_bits();
		ACTIVE_MIN_ID.store(min_id, Relaxed);
		ACTIVE_MAX_ID.store(max_id, Relaxed);
		ACTIVE_BITS_PTR.store(active.bits.as_ptr() as usize, Relaxed);
		ACTIVE_BITS_WORDS.store(active.bits.len(), Relaxed);
		ACTIVE_PTR.store(active.entries.as_ptr() as usize, Relaxed);
		// Release-publish `ACTIVE_LEN` last so workers' Acquire load sees the
		// updated pointers, bounds, and bitset contents.
		ACTIVE_LEN.store(active_len, Release);
	}
	LAST_ACTIVE_LEN.store(active_len, Relaxed);
	MAX_ACTIVE_LEN.fetch_max(active_len, Relaxed);
}

/// Called from the shared `map_changes_consume` detour on the game thread.
pub fn on_tick() {
	if let Some(globals) = GLOBALS.get() {
		refresh_active_images(globals);
	}
}

/// Calls `send_maps_walk_vis_contents` with its GCC `regparm(3)` + 1 cdecl
/// stack-arg ABI (`eax=client, edx=vis_contents, ecx=obj_dirty,
/// [esp]=mob_dirty`), preserving a 16-byte aligned stack.
#[unsafe(naked)]
unsafe extern "C" fn call_walk_vis_contents(
	func: usize,
	client: usize,
	vis_contents: usize,
	obj_dirty: *mut u16,
	mob_dirty: *mut u16,
) -> u32 {
	naked_asm!(
		"push esi",
		"mov esi, esp",
		"and esp, -16",
		"sub esp, 12",
		"push dword ptr [esi + 24]",
		"mov eax, [esi + 12]",
		"mov edx, [esi + 16]",
		"mov ecx, [esi + 20]",
		"call dword ptr [esi + 8]",
		"mov esp, esi",
		"pop esi",
		"ret",
	)
}

/// Looks up `(TAG_IMAGE, image_id)` in `client.images`'s RB-tree.
///
/// # Safety
/// `client` is a live client pointer.
#[inline]
unsafe fn client_images_contains(client: usize, image_id: u32) -> bool {
	// SAFETY: live RB-tree rooted at `client + CLIENT_IMAGES`.
	unsafe {
		let mut node = read::<usize>(client + CLIENT_IMAGES);
		while node != 0 {
			let key = (read::<u8>(node + TREE_TAG), read::<u32>(node + TREE_DATA));
			match (TAG_IMAGE, image_id).cmp(&key) {
				Ordering::Equal => return true,
				Ordering::Less => node = read::<usize>(node + TREE_LEFT),
				Ordering::Greater => node = read::<usize>(node + TREE_RIGHT),
			}
		}
		false
	}
}

/// Loads the tick's frozen active-image snapshot published by
/// `refresh_active_images`.
///
/// # Safety
/// Must only run during `send_maps_client` while `ACTIVE_SET` is frozen.
unsafe fn load_active_snapshot<'a>() -> Option<ActiveSnapshot<'a>> {
	let len = ACTIVE_LEN.load(Acquire);
	if len == 0 {
		return None;
	}
	let entries_ptr = ACTIVE_PTR.load(Relaxed) as *const ActiveImage;
	let bits_ptr = ACTIVE_BITS_PTR.load(Relaxed) as *const u64;
	let bits_words = ACTIVE_BITS_WORDS.load(Relaxed);
	let min_id = ACTIVE_MIN_ID.load(Relaxed);
	let max_id = ACTIVE_MAX_ID.load(Relaxed);
	// SAFETY: `ACTIVE_LEN` Acquire pairs with `refresh_active_images`'s Release
	// store; `ACTIVE_SET` is immutable while map workers run.
	unsafe {
		Some(ActiveSnapshot {
			entries: slice::from_raw_parts(entries_ptr, len),
			bits: slice::from_raw_parts(bits_ptr, bits_words),
			min_id,
			max_id,
		})
	}
}

/// Scans `client.images`'s contiguous 44-byte paged pool against `snapshot`'s
/// bitset, calling `visit` in ascending `image_id` order. Returns `false` if
/// the pool is sparse or its header is unexpected so the caller can fall back
/// to the sorted linked-list bitset walk.
///
/// # Safety
/// `container` is a live `client.images` container (`client + CLIENT_IMAGES`).
unsafe fn scan_pool_bitset(
	container: usize,
	images_len: usize,
	snapshot: &ActiveSnapshot<'_>,
	visit: &mut impl FnMut(ActiveImage),
) -> bool {
	// SAFETY: live `client.images` container, read-only during
	// `send_maps_client`.
	unsafe {
		let page_count = read::<u32>(container + POOL_PAGE_COUNT) as usize;
		let pages = read::<usize>(container + POOL_PAGES);
		let mask = read::<u32>(container + POOL_MASK) as usize;
		let per_page = mask.wrapping_add(1);
		let capacity = page_count.saturating_mul(per_page);
		let dirty_holes = read::<u32>(container + POOL_DIRTY_HOLES);
		if pages == 0
			|| per_page == 0
			|| !per_page.is_power_of_two()
			|| capacity < images_len
			|| (dirty_holes != 0 && capacity > images_len.saturating_mul(2))
		{
			return false;
		}

		let mut stack_hits = [0u32; 16];
		let mut stack_len = 0usize;
		let mut overflow: Vec<u32> = Vec::new();
		let mut seen = 0usize;

		'pages: for page in 0..page_count {
			let page_ptr = read::<usize>(pages + page * 8);
			if page_ptr == 0 {
				continue;
			}
			let mut slot = page_ptr;
			for _ in 0..per_page {
				if read::<u16>(slot + POOL_NODE_COLOR) != SLOT_FREE {
					let id = read::<u32>(slot + TREE_DATA);
					if snapshot.contains(id) {
						if !overflow.is_empty() {
							overflow.push(id);
						} else if stack_len < stack_hits.len() {
							stack_hits[stack_len] = id;
							stack_len += 1;
						} else {
							overflow.reserve(stack_hits.len() * 2);
							overflow.extend_from_slice(&stack_hits);
							overflow.push(id);
						}
					}
					seen += 1;
					if seen == images_len {
						break 'pages;
					}
				}
				slot += POOL_NODE_SIZE;
			}
		}

		if seen != images_len {
			return false;
		}

		if !overflow.is_empty() {
			overflow.sort_unstable();
			for id in overflow {
				visit(ActiveImage {
					id,
					vis_contents: snapshot.vis_contents(id),
				});
			}
		} else if stack_len > 0 {
			if stack_len > 1 {
				stack_hits[..stack_len].sort_unstable();
			}
			for &id in &stack_hits[..stack_len] {
				visit(ActiveImage {
					id,
					vis_contents: snapshot.vis_contents(id),
				});
			}
		}
		true
	}
}

/// Walks `client.images` in ascending `image_id` order (`client + 0x138` ->
/// `node + 0x0C`), filtering against `snapshot`'s bitset so inactive images
/// never touch `image_table` or `BYOND_Image`.
///
/// # Safety
/// `client` is a live client pointer.
unsafe fn scan_list_bitset(
	client: usize,
	snapshot: &ActiveSnapshot<'_>,
	visit: &mut impl FnMut(ActiveImage),
) {
	// SAFETY: live sorted list at `client + CLIENT_IMAGES_FIRST`.
	unsafe {
		let mut node = read::<usize>(client + CLIENT_IMAGES_FIRST);
		while node != 0 {
			let id = read::<u32>(node + TREE_DATA);
			if snapshot.contains(id) {
				visit(ActiveImage {
					id,
					vis_contents: snapshot.vis_contents(id),
				});
			}
			node = read::<usize>(node + TREE_NEXT);
		}
	}
}

/// Visits every entry in `client.images` present in `snapshot`, in ascending
/// `image_id` order, returning which strategy handled the client.
///
/// # Safety
/// `client` is a live client pointer with `images_len > 0`.
unsafe fn visit_client_active(
	client: usize,
	images_len: usize,
	snapshot: &ActiveSnapshot<'_>,
	mut visit: impl FnMut(ActiveImage),
) -> WalkStrategy {
	// SAFETY: live client container, read-only during `send_maps_client`.
	unsafe {
		if snapshot.entries.len().saturating_mul(TREE_BREAK_EVEN) < images_len {
			for &entry in snapshot.entries {
				if client_images_contains(client, entry.id) {
					visit(entry);
				}
			}
			return WalkStrategy::Targeted;
		}
		if images_len > LINKED_LIST_CUTOFF
			&& scan_pool_bitset(client + CLIENT_IMAGES, images_len, snapshot, &mut visit)
		{
			return WalkStrategy::BitsetPool;
		}
		scan_list_bitset(client, snapshot, &mut visit);
		WalkStrategy::BitsetList
	}
}

/// Called from the `On`-mode stub only when `ACTIVE_LEN > 0`. Returns the `v15`
/// atom count delta for `client.images`.
unsafe extern "C" fn walk_active_images(
	client: usize,
	obj_dirty: *mut u16,
	mob_dirty: *mut u16,
) -> u32 {
	// SAFETY: called from `send_maps_client` while `ACTIVE_SET` is frozen.
	let Some(snapshot) = (unsafe { load_active_snapshot() }) else {
		return 0;
	};
	// SAFETY: live client on map worker or game thread.
	unsafe {
		let images_len = read::<u32>(client + CLIENT_IMAGES_LEN) as usize;
		if images_len == 0 {
			return 0;
		}
		let walk_fn = GLOBALS
			.get()
			.expect("set before stub installed")
			.walk_vis_contents;
		let mut total = 0u32;
		visit_client_active(client, images_len, &snapshot, |entry| {
			total = total.wrapping_add(call_walk_vis_contents(
				walk_fn,
				client,
				entry.vis_contents,
				obj_dirty,
				mob_dirty,
			));
		});
		total
	}
}

/// Check mode: compares the exact sequence of non-empty `(image_id,
/// vis_contents)` entries our fast path would visit against BYOND's stock
/// `client.images` linear walk, then lets BYOND's stock loop run.
unsafe extern "C" fn check_image_vis(client: usize) {
	let globals = GLOBALS.get().expect("set before stub installed");
	// SAFETY: live client and image table, read-only during `send_maps_client`.
	unsafe {
		let images_len = read::<u32>(client + CLIENT_IMAGES_LEN) as usize;
		let mut stock = Vec::new();
		let img_count = read::<u32>(globals.image_count);
		let img_table = read::<usize>(globals.image_table);
		let mut node = read::<usize>(client + CLIENT_IMAGES_FIRST);
		while node != 0 {
			let id = read::<u32>(node + TREE_DATA);
			if id < img_count && img_table != 0 {
				let img = read::<usize>(img_table + id as usize * 4);
				if img != 0 {
					let vis = read::<usize>(img + IMAGE_VIS_CONTENTS);
					if vis != 0 && read::<u32>(vis + VALUE_VECTOR_COUNT) != 0 {
						stock.push(ActiveImage {
							id,
							vis_contents: vis,
						});
					}
				}
			}
			node = read::<usize>(node + TREE_NEXT);
		}

		let mut fast = Vec::new();
		let snapshot = load_active_snapshot();
		let active_len = snapshot.as_ref().map_or(0, |s| s.entries.len());
		match snapshot {
			None => {
				if images_len > 0 {
					SKIPPED.fetch_add(1, Relaxed);
				}
			}
			Some(snapshot) if images_len > 0 => {
				match visit_client_active(client, images_len, &snapshot, |entry| fast.push(entry)) {
					WalkStrategy::Targeted => {
						TARGETED.fetch_add(1, Relaxed);
					}
					WalkStrategy::BitsetPool | WalkStrategy::BitsetList => {
						BITSET.fetch_add(1, Relaxed);
					}
				}
			}
			Some(_) => {}
		}

		CHECKS.record(fast == stock, || {
			format!(
				"client {client:#x}: images_len={images_len}, active_len={active_len}, \
				 fast={fast:?}, stock={stock:?}"
			)
		});
	}
}

/// Builds the `On`-mode stub on `page` and returns its entry address.
fn build_on_stub(page: &mut StubPage, back: usize) -> usize {
	let active_len_addr = (&raw const ACTIVE_LEN as usize as u32).to_le_bytes();
	let start = page.push_code(&[
		// cmp dword ptr [ACTIVE_LEN], 0
		&[0x83, 0x3D],
		&active_len_addr,
		&[0x00],
		// jnz active_path (+7: skips xor ebx,ebx + jmp back)
		&[0x75, 0x07],
		// xor ebx, ebx
		&[0x31, 0xDB],
	]);
	// jmp back_0x351585
	page.push(&[], back);

	// active_path: call walk_active_images(eax, ebp-0x450, ebp-0x444)
	let call_prefix = page.push_code(&[&[
		0x56, // push esi
		0x89, 0xE6, // mov esi, esp
		0x83, 0xE4, 0xF0, // and esp, -16
		0x83, 0xEC, 0x04, // sub esp, 4
		0x8D, 0x95, 0xBC, 0xFB, 0xFF, 0xFF, // lea edx, [ebp-0x444]
		0x52, // push edx
		0x8D, 0x8D, 0xB0, 0xFB, 0xFF, 0xFF, // lea ecx, [ebp-0x450]
		0x51, // push ecx
		0x50, // push eax
		0xE8, // call rel32
	]]);
	let call_site = call_prefix + 24;
	let call_rel = rel32(call_site, walk_active_images as *const () as usize);
	page.push(
		&[&call_rel, &[
			0x89, 0xF4, // mov esp, esi
			0x5E, // pop esi
			0x01, 0xC7, // add edi, eax
			0x31, 0xDB, // xor ebx, ebx
		]],
		back,
	);
	start
}

/// Builds the `Check`-mode stub on `page` and returns its entry address.
fn build_check_stub(page: &mut StubPage, back: usize) -> usize {
	let start = page.push_code(&[&[
		0x56, // push esi
		0x89, 0xE6, // mov esi, esp
		0x83, 0xE4, 0xF0, // and esp, -16
		0x83, 0xEC, 0x0C, // sub esp, 12
		0x50, // push eax
		0xE8, // call rel32
	]]);
	let call_site = start + 10;
	let call_rel = rel32(call_site, check_image_vis as *const () as usize);
	page.push(
		&[&call_rel, &[
			0x89, 0xF4, // mov esp, esi
			0x5E, // pop esi
			0x8B, 0x85, 0x68, 0xFB, 0xFF, 0xFF, // mov eax, [ebp-0x498]
			0x8B, 0x98, 0x38, 0x01, 0x00, 0x00, // mov ebx, [eax+0x138]
		]],
		back,
	);
	start
}

/// `BYOND_SPEEDUPS_MAP_IMAGE_VIS_SKIP`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let mode = mode("BYOND_SPEEDUPS_MAP_IMAGE_VIS_SKIP")?;
	if mode == Mode::Off {
		return Ok(());
	}
	ctx.checked_byond("map image vis skip")?;

	let get_vis_block = ctx.resolve(SPEEDUPS_CATALOG, "value_get_vis_block")?;
	let get_vis = ctx.resolve(SPEEDUPS_CATALOG, "value_get_vis_contents")?;
	let image_loop = ctx.resolve(SPEEDUPS_CATALOG, "send_maps_image_vis_loop")?;

	expect_stock(
		get_vis_block,
		&GET_VIS_BLOCK_ENTRY,
		"value_get_vis_block's entry",
	)?;
	expect_stock(get_vis, &GET_VIS_ENTRY, "value_get_vis_contents's entry")?;
	expect_mask(
		image_loop,
		IMAGE_LOOP_MASK,
		"send_maps_client's client.images loop",
	)?;

	let image_by_id = rel32_target(image_loop + IMAGE_BY_ID_CALL);
	expect_mask(image_by_id, IMAGE_BY_ID_MASK, "image_by_id")?;
	let image_count = operand(image_by_id + IMAGE_COUNT_OPERAND);
	let image_table = operand(image_by_id + IMAGE_TABLE_OPERAND);

	let walk_vis_contents = rel32_target(image_loop + WALK_VIS_CALL);
	expect_stock(
		walk_vis_contents,
		&WALK_VIS_PROLOGUE,
		"send_maps_walk_vis_contents",
	)?;

	ctx.pin_library()?;
	let globals = Globals {
		image_count,
		image_table,
		walk_vis_contents,
	};
	GLOBALS
		.set(globals)
		.map_err(|_| "map image vis skip installed twice".to_owned())?;

	// Hook both `vis_contents` accessors before seeding so no creation can slip
	// between the scan and the hooks.
	detour(
		get_vis_block,
		hook_get_vis_block as *const () as usize,
		&ORIG_GET_VIS_BLOCK,
		"value_get_vis_block",
	)?;
	detour(
		get_vis,
		hook_get_vis_contents as *const () as usize,
		&ORIG_GET_VIS,
		"value_get_vis_contents",
	)?;
	// SAFETY: game thread at init time; `GLOBALS` just populated.
	unsafe { seed_existing_candidates(GLOBALS.get().expect("just set")) };
	refresh_active_images(GLOBALS.get().expect("just set"));

	super::ensure_tick_hook(ctx)?;

	let back = image_loop + 6;
	let mut page = StubPage::new()?;
	let stub = if mode == Mode::Check {
		build_check_stub(&mut page, back)
	} else {
		build_on_stub(&mut page, back)
	};
	page.finish()?;

	write_rel32_branch(image_loop, JMP, stub, 6)?;
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!(
		"map_image_vis_skip={} {} map_image_vis_skip_skipped={} map_image_vis_skip_targeted={} \
		 map_image_vis_skip_bitset={} map_image_vis_skip_active={} \
		 map_image_vis_skip_max_active={}",
		u8::from(INSTALLED.load(Relaxed)),
		CHECKS.summary(),
		SKIPPED.load(Relaxed),
		TARGETED.load(Relaxed),
		BITSET.load(Relaxed),
		LAST_ACTIVE_LEN.load(Relaxed),
		MAX_ACTIVE_LEN.load(Relaxed),
	)
}

#[cfg(test)]
mod tests {
	use super::{
		ActiveImage, ActiveSet, ActiveSnapshot, CLIENT_IMAGES, CLIENT_IMAGES_FIRST,
		CLIENT_IMAGES_LEN, POOL_DIRTY_HOLES, POOL_MASK, POOL_NODE_COLOR, POOL_NODE_SIZE,
		POOL_PAGE_COUNT, POOL_PAGES, SLOT_FREE, TREE_DATA, TREE_NEXT, WalkStrategy,
		build_check_stub, build_on_stub, check_image_vis, visit_client_active, walk_active_images,
	};
	use crate::code::StubPage;
	use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic};

	/// Minimal in-memory `client` + `client.images` paged pool + sorted list
	/// for testing `visit_client_active` without BYOND.
	struct FakeClientImages {
		client: Vec<u32>,
		pages: Vec<Vec<u8>>,
		page_table: Vec<u32>,
		len: usize,
	}

	impl FakeClientImages {
		/// Builds a container with `per_page` slots per page; `slots` holds
		/// `Some(image_id)` for live slots and `None` for freed (`0xFFFF`)
		/// slots.
		fn build(slots: &[Option<u32>], per_page: usize, dirty_holes: u32) -> Self {
			assert!(per_page.is_power_of_two());
			let page_count = slots.len().div_ceil(per_page).max(1);
			let mut pages: Vec<Vec<u8>> = (0..page_count)
				.map(|_| vec![0u8; per_page * POOL_NODE_SIZE])
				.collect();
			for page in &mut pages {
				for slot in 0..per_page {
					let off = slot * POOL_NODE_SIZE + POOL_NODE_COLOR;
					page[off..off + 2].copy_from_slice(&SLOT_FREE.to_le_bytes());
				}
			}

			// Place live nodes into their slots and collect `(id, node_addr)`
			// to wire the sorted `TREE_NEXT` linked list.
			let mut live: Vec<(u32, usize)> = Vec::new();
			for (idx, item) in slots.iter().enumerate() {
				if let Some(id) = *item {
					let page = idx / per_page;
					let off = (idx % per_page) * POOL_NODE_SIZE;
					let buf = &mut pages[page];
					buf[off + POOL_NODE_COLOR..off + POOL_NODE_COLOR + 2]
						.copy_from_slice(&0u16.to_le_bytes());
					buf[off + TREE_DATA..off + TREE_DATA + 4].copy_from_slice(&id.to_le_bytes());
					let addr = buf.as_ptr() as usize + off;
					live.push((id, addr));
				}
			}
			live.sort_unstable_by_key(|&(id, _)| id);

			for pair in live.windows(2) {
				let (_, cur_addr) = pair[0];
				let (_, next_addr) = pair[1];
				// SAFETY: `cur_addr` points into one of our owned page buffers
				// at a 4-byte-aligned node (`POOL_NODE_SIZE = 44`).
				unsafe {
					*((cur_addr + TREE_NEXT) as *mut usize) = next_addr;
				}
			}

			let mut page_table = vec![0u32; page_count * 2];
			for (i, page) in pages.iter().enumerate() {
				page_table[i * 2] = page.as_ptr() as u32;
			}

			let mut client = vec![0u32; (CLIENT_IMAGES + 0x40) / 4];
			let write_u32 = |buf: &mut [u32], byte_off: usize, val: u32| {
				buf[byte_off / 4] = val;
			};
			let first = live.first().map_or(0, |&(_, addr)| addr as u32);
			write_u32(&mut client, CLIENT_IMAGES_FIRST, first);
			write_u32(&mut client, CLIENT_IMAGES_LEN, live.len() as u32);
			write_u32(
				&mut client,
				CLIENT_IMAGES + POOL_PAGE_COUNT,
				page_count as u32,
			);
			write_u32(
				&mut client,
				CLIENT_IMAGES + POOL_PAGES,
				page_table.as_ptr() as u32,
			);
			write_u32(
				&mut client,
				CLIENT_IMAGES + POOL_MASK,
				(per_page - 1) as u32,
			);
			write_u32(&mut client, CLIENT_IMAGES + POOL_DIRTY_HOLES, dirty_holes);

			Self {
				client,
				pages,
				page_table,
				len: live.len(),
			}
		}

		fn client_addr(&self) -> usize {
			// Keep `pages` and `page_table` live for the lifetime of `self`.
			let _ = (&self.pages, &self.page_table);
			self.client.as_ptr() as usize
		}
	}

	fn snapshot_of(set: &ActiveSet, min_id: u32, max_id: u32) -> ActiveSnapshot<'_> {
		ActiveSnapshot {
			entries: &set.entries,
			bits: &set.bits,
			min_id,
			max_id,
		}
	}

	#[test]
	fn active_set_updates_and_clears_stale_bits() {
		let mut set = ActiveSet::new();
		set.entries = vec![
			ActiveImage {
				id: 5,
				vis_contents: 0x1005,
			},
			ActiveImage {
				id: 130,
				vis_contents: 0x1130,
			},
		];
		let (min_id, max_id) = set.rebuild_bits();
		assert_eq!((min_id, max_id), (5, 130));
		let snap = snapshot_of(&set, min_id, max_id);
		assert!(snap.contains(5));
		assert!(snap.contains(130));
		assert!(!snap.contains(4));
		assert!(!snap.contains(64));
		assert!(!snap.contains(131));
		assert_eq!(snap.vis_contents(130), 0x1130);

		set.clear_bits();
		assert!(set.bits.iter().all(|&w| w == 0));

		set.entries = vec![ActiveImage {
			id: 70,
			vis_contents: 0x1070,
		}];
		let (min_id, max_id) = set.rebuild_bits();
		let snap = snapshot_of(&set, min_id, max_id);
		assert!(!snap.contains(5));
		assert!(snap.contains(70));
		assert!(!snap.contains(130));
	}

	#[test]
	fn bitset_pool_scan_handles_holes_order_zero_hits_and_overflow() {
		// 40 active images globally -> 40 * 16 = 640 >= client.images len (40),
		// forcing the bitset path rather than RB-tree probing.
		let mut set = ActiveSet::new();
		for i in 0..40u32 {
			let id = i * 5 + 10;
			set.entries.push(ActiveImage {
				id,
				vis_contents: 0x2000 + id as usize,
			});
		}
		let (min_id, max_id) = set.rebuild_bits();
		let snap = snapshot_of(&set, min_id, max_id);

		// 1) Zero matches across 40 live images with holes (ghost HUD case).
		let mut zero_slots: Vec<Option<u32>> = (0..40u32).map(|i| Some(i * 5 + 11)).collect();
		zero_slots.insert(10, None);
		zero_slots.insert(25, None);
		let fake_zero = FakeClientImages::build(&zero_slots, 16, 1);
		let mut got = Vec::new();
		let strategy = unsafe {
			visit_client_active(fake_zero.client_addr(), fake_zero.len, &snap, |e| {
				got.push(e)
			})
		};
		assert_eq!(strategy, WalkStrategy::BitsetPool);
		assert!(got.is_empty());

		// 2) 20 matching images (> 16 stack buffer -> exercises overflow Vec)
		//    stored in reverse order across multiple pages with holes.
		let mut slots: Vec<Option<u32>> = Vec::new();
		let mut expected = Vec::new();
		for i in (0..20u32).rev() {
			let active_id = i * 5 + 10;
			slots.push(Some(active_id));
			slots.push(Some(active_id + 1)); // inactive
			if i % 4 == 0 {
				slots.push(None); // freed hole
			}
			expected.push(ActiveImage {
				id: active_id,
				vis_contents: 0x2000 + active_id as usize,
			});
		}
		expected.sort_unstable_by_key(|e| e.id);
		let fake = FakeClientImages::build(&slots, 16, 1);
		let mut visited = Vec::new();
		let strategy = unsafe {
			visit_client_active(fake.client_addr(), fake.len, &snap, |e| visited.push(e))
		};
		assert_eq!(strategy, WalkStrategy::BitsetPool);
		assert_eq!(visited, expected);
	}

	#[test]
	fn bitset_list_fallback_runs_for_small_and_sparse_pools() {
		let mut set = ActiveSet::new();
		for id in [20u32, 50, 90, 120] {
			set.entries.push(ActiveImage {
				id,
				vis_contents: 0x3000 + id as usize,
			});
		}
		let (min_id, max_id) = set.rebuild_bits();
		let snap = snapshot_of(&set, min_id, max_id);

		// Small client (4 images <= LINKED_LIST_CUTOFF): uses BitsetList.
		let small = FakeClientImages::build(&[Some(90), Some(15), Some(20), Some(77)], 16, 0);
		let mut got = Vec::new();
		let strategy =
			unsafe { visit_client_active(small.client_addr(), small.len, &snap, |e| got.push(e)) };
		assert_eq!(strategy, WalkStrategy::BitsetList);
		assert_eq!(got, vec![
			ActiveImage {
				id: 20,
				vis_contents: 0x3000 + 20,
			},
			ActiveImage {
				id: 90,
				vis_contents: 0x3000 + 90,
			},
		]);

		// Sparse holey pool (20 live items across 4 pages * 32 = 128 slots >
		// 40): falls back to BitsetList instead of scanning mostly-empty pages.
		let mut sparse_slots = vec![None; 128];
		for i in 0..18u32 {
			sparse_slots[(i * 5) as usize] = Some(1000 + i);
		}
		sparse_slots[120] = Some(120);
		sparse_slots[125] = Some(50);
		let sparse = FakeClientImages::build(&sparse_slots, 32, 1);
		let mut got_sparse = Vec::new();
		let strategy = unsafe {
			visit_client_active(sparse.client_addr(), sparse.len, &snap, |e| {
				got_sparse.push(e)
			})
		};
		assert_eq!(strategy, WalkStrategy::BitsetList);
		assert_eq!(got_sparse, vec![
			ActiveImage {
				id: 50,
				vis_contents: 0x3000 + 50,
			},
			ActiveImage {
				id: 120,
				vis_contents: 0x3000 + 120,
			},
		]);
	}

	#[test]
	fn on_stub_decodes_and_branches_land_on_instructions() {
		let back = 0x0035_1585usize;
		let mut page = StubPage::new().expect("stub page");
		let start = build_on_stub(&mut page, back);
		let bytes = page.bytes();
		let mut decoder = Decoder::with_ip(32, bytes, start as u64, DecoderOptions::NONE);
		let mut insns = Vec::new();
		while decoder.can_decode() {
			let insn = decoder.decode();
			assert_ne!(insn.code(), Code::INVALID, "invalid instruction in on stub");
			insns.push(insn);
		}
		let starts: Vec<u64> = insns.iter().map(|i| i.ip()).collect();
		let calls: Vec<u64> = insns
			.iter()
			.filter(|i| i.mnemonic() == Mnemonic::Call)
			.map(|i| i.near_branch_target())
			.collect();
		assert_eq!(calls, vec![walk_active_images as *const () as usize as u64]);
		for insn in &insns {
			match insn.mnemonic() {
				Mnemonic::Jne => {
					let target = insn.near_branch_target();
					assert!(
						starts.contains(&target),
						"branch at {:#x} targets {target:#x}, not an instruction start",
						insn.ip()
					);
				}
				Mnemonic::Jmp => {
					assert_eq!(insn.near_branch_target(), back as u64);
				}
				_ => {}
			}
		}
	}

	#[test]
	fn check_stub_decodes_and_calls_checker() {
		let back = 0x0035_1585usize;
		let mut page = StubPage::new().expect("stub page");
		let start = build_check_stub(&mut page, back);
		let bytes = page.bytes();
		let mut decoder = Decoder::with_ip(32, bytes, start as u64, DecoderOptions::NONE);
		let mut insns = Vec::new();
		while decoder.can_decode() {
			let insn = decoder.decode();
			assert_ne!(
				insn.code(),
				Code::INVALID,
				"invalid instruction in check stub"
			);
			insns.push(insn);
		}
		let calls: Vec<u64> = insns
			.iter()
			.filter(|i| i.mnemonic() == Mnemonic::Call)
			.map(|i| i.near_branch_target())
			.collect();
		assert_eq!(calls, vec![check_image_vis as *const () as usize as u64]);
		let last = insns.last().expect("non-empty check stub");
		assert_eq!(last.mnemonic(), Mnemonic::Jmp);
		assert_eq!(last.near_branch_target(), back as u64);
	}
}
