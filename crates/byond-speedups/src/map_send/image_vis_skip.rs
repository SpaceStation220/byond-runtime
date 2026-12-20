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
//! - when a few images do have `vis_contents`, map workers look up only those
//!   ids in `client.images`'s red-black tree in ascending id order (`O(K log
//!   N)`) and call `send_maps_walk_vis_contents` directly; if `K * 16 >= len`,
//!   it falls back to BYOND's stock linear walk.
//!
//! Coexists with `byond-tracy` in both load orders: `byond-tracy` patches the
//! call site of `map_changes_consume` inside `send_maps` (not its entry) and
//! does not touch `send_maps_client + 0x02CF` (`send_maps_image_vis_loop`).

use super::{Checks, read};
use crate::code::{
	Mode, StubPage, byond_module, detour, expect_mask, expect_stock, live, mode, pin_library,
	rel32, rel32_target, require_checked_build, resolve, write_code,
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
			AtomicBool, AtomicU64, AtomicUsize,
			Ordering::{Acquire, Relaxed, Release},
		},
	},
};

const TAG_IMAGE: u8 = 0x0D;
/// Client offsets on 516.1687 Linux.
const CLIENT_IMAGES: usize = 0x134;
const CLIENT_IMAGES_FIRST: usize = 0x138;
const CLIENT_IMAGES_LEN: usize = 0x144;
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
/// active image in the RB-tree instead of walking all of `client.images`.
const TREE_BREAK_EVEN: usize = 16;

/// `value_get_vis_block` entry bytes (`push ebx; sub esp, 8; mov ecx,
/// [esp+10h]`).
const GET_VIS_BLOCK_ENTRY: [u8; 8] = [0x53, 0x83, 0xEC, 0x08, 0x8B, 0x4C, 0x24, 0x10];

/// `value_get_vis_contents` entry bytes (`push edi; push esi; push ebx; mov
/// ecx, [esp+10h]`).
const GET_VIS_ENTRY: [u8; 7] = [0x57, 0x56, 0x53, 0x8B, 0x4C, 0x24, 0x10];

/// `map_changes_consume` entry mask (`cmp byte ptr [abs], 0; push edi; push
/// esi; push ebx; jnz +0Ah`).
const MAP_CHANGES_ENTRY: &str = "80 3D ?? ?? ?? ?? 00 57 56 53 75 0A";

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
type MapChangesConsume = unsafe extern "C" fn();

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

static GLOBALS: OnceLock<Globals> = OnceLock::new();
static ORIG_GET_VIS_BLOCK: AtomicUsize = AtomicUsize::new(0);
static ORIG_GET_VIS: AtomicUsize = AtomicUsize::new(0);
static ORIG_MAP_CHANGES: AtomicUsize = AtomicUsize::new(0);
static INSTALLED: AtomicBool = AtomicBool::new(false);
static CHECKS: Checks = Checks::new("map_image_vis_skip");
static SKIPPED: AtomicU64 = AtomicU64::new(0);
static TARGETED: AtomicU64 = AtomicU64::new(0);

/// Fast flag read on the game thread in `map_changes_consume` so the common
/// zero-candidate case never touches the mutex.
static HAS_CANDIDATES: AtomicBool = AtomicBool::new(false);
static CANDIDATES: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// Published read-only snapshot for map worker threads. Written only on the
/// game thread inside `map_changes_consume` (before `send_maps_thread_dispatch`
/// releases workers) and read by workers during `send_maps_client`.
static ACTIVE_STORAGE: Mutex<Vec<ActiveImage>> = Mutex::new(Vec::new());
static ACTIVE_PTR: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_LEN: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn is_image_tag(tag: u8) -> bool {
	matches!(tag, 0x0D | 0x40 | 0x41 | 0x43 | 0x54)
}

fn operand(address: usize) -> usize {
	let bytes = live(address, 4);
	u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize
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
	CANDIDATES.lock().clear();
	ACTIVE_STORAGE.lock().clear();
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

/// Detour on `value_get_vis_block(tag, id, create)`.
unsafe extern "C" fn hook_get_vis_block(tag: u8, id: u32, create: u8) -> usize {
	// SAFETY: trampoline stored before detour enabled.
	let original: GetVisContents = unsafe { mem::transmute(ORIG_GET_VIS_BLOCK.load(Relaxed)) };
	let ptr = unsafe { original(tag, id, create) };
	if create != 0 && ptr != 0 && is_image_tag(tag) {
		record_candidate(id);
	}
	ptr
}

/// Detour on `value_get_vis_contents(tag, id, create)`.
unsafe extern "C" fn hook_get_vis_contents(tag: u8, id: u32, create: u8) -> usize {
	// SAFETY: trampoline stored before detour enabled.
	let original: GetVisContents = unsafe { mem::transmute(ORIG_GET_VIS.load(Relaxed)) };
	let ptr = unsafe { original(tag, id, create) };
	if create != 0 && ptr != 0 && is_image_tag(tag) {
		record_candidate(id);
	}
	ptr
}

/// Refreshes the worker-readable `ACTIVE_PTR` / `ACTIVE_LEN` slice on the game
/// thread before `send_maps` dispatches map workers.
fn refresh_active_images(globals: &Globals) {
	if !HAS_CANDIDATES.load(Acquire) && ACTIVE_LEN.load(Relaxed) == 0 {
		return;
	}
	let mut cands = CANDIDATES.lock();
	let mut active = ACTIVE_STORAGE.lock();
	active.clear();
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
					active.push(ActiveImage {
						id,
						vis_contents: vis,
					});
				}
				true
			});
		}
	}
	HAS_CANDIDATES.store(!cands.is_empty(), Release);
	ACTIVE_PTR.store(active.as_ptr() as usize, Release);
	ACTIVE_LEN.store(active.len(), Release);
}

/// Detour on `map_changes_consume()` (top of `send_maps`, game thread).
unsafe extern "C" fn hook_map_changes_consume() {
	// SAFETY: trampoline stored before detour enabled.
	let original: MapChangesConsume = unsafe { mem::transmute(ORIG_MAP_CHANGES.load(Relaxed)) };
	unsafe { original() };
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

/// Called from the `On`-mode stub only when `ACTIVE_LEN > 0`. Returns `-1` to
/// fall back to BYOND's stock linear loop, or `>= 0` as the `v15` atom count
/// delta when handled directly.
unsafe extern "C" fn walk_active_images(
	client: usize,
	obj_dirty: *mut u16,
	mob_dirty: *mut u16,
) -> i32 {
	let len = ACTIVE_LEN.load(Acquire);
	if len == 0 {
		return 0;
	}
	// SAFETY: live client on map worker or game thread; `ACTIVE_PTR..len` is
	// frozen for the duration of `send_maps`.
	unsafe {
		let images_len = read::<u32>(client + CLIENT_IMAGES_LEN) as usize;
		if images_len == 0 {
			return 0;
		}
		if len.saturating_mul(TREE_BREAK_EVEN) >= images_len {
			return -1;
		}
		let ptr = ACTIVE_PTR.load(Acquire) as *const ActiveImage;
		let active = slice::from_raw_parts(ptr, len);
		let walk_fn = GLOBALS
			.get()
			.expect("set before stub installed")
			.walk_vis_contents;
		let mut total = 0u32;
		for &entry in active {
			if client_images_contains(client, entry.id) {
				total = total.wrapping_add(call_walk_vis_contents(
					walk_fn,
					client,
					entry.vis_contents,
					obj_dirty,
					mob_dirty,
				));
			}
		}
		total as i32
	}
}

/// Check mode: compares the exact sequence of non-empty `(image_id,
/// vis_contents)` entries our fast path would visit against BYOND's stock
/// `client.images` linear walk, then lets BYOND's stock loop run.
unsafe extern "C" fn check_image_vis(client: usize) {
	let globals = GLOBALS.get().expect("set before stub installed");
	let active_len = ACTIVE_LEN.load(Acquire);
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
		if active_len == 0 {
			if images_len > 0 {
				SKIPPED.fetch_add(1, Relaxed);
			}
		} else if images_len > 0 {
			let ptr = ACTIVE_PTR.load(Acquire) as *const ActiveImage;
			let active = slice::from_raw_parts(ptr, active_len);
			if active_len.saturating_mul(TREE_BREAK_EVEN) < images_len {
				TARGETED.fetch_add(1, Relaxed);
			}
			for &entry in active {
				if client_images_contains(client, entry.id) {
					fast.push(entry);
				}
			}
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
	page.push_code(&[&call_rel, &[
		0x89, 0xF4, // mov esp, esi
		0x5E, // pop esi
		0x85, 0xC0, // test eax, eax
		0x78, 0x09, // js fallback (+9: skips add+xor+jmp)
		0x01, 0xC7, // add edi, eax
		0x31, 0xDB, // xor ebx, ebx
	]]);
	page.push(&[], back);

	// fallback: reload eax and run displaced `mov ebx, [eax+138h]`, then jmp
	// back
	page.push(
		&[&[
			0x8B, 0x85, 0x68, 0xFB, 0xFF, 0xFF, // mov eax, [ebp-0x498]
			0x8B, 0x98, 0x38, 0x01, 0x00, 0x00, // mov ebx, [eax+0x138]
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
pub fn install() -> Result<(), String> {
	let mode = mode("BYOND_SPEEDUPS_MAP_IMAGE_VIS_SKIP")?;
	if mode == Mode::Off {
		return Ok(());
	}
	let (module, build) = byond_module()?;
	require_checked_build(build, "map image vis skip")?;

	let get_vis_block = resolve(&module, build, SPEEDUPS_CATALOG, "value_get_vis_block")?;
	let get_vis = resolve(&module, build, SPEEDUPS_CATALOG, "value_get_vis_contents")?;
	let map_changes = resolve(&module, build, SPEEDUPS_CATALOG, "map_changes_consume")?;
	let image_loop = resolve(&module, build, SPEEDUPS_CATALOG, "send_maps_image_vis_loop")?;

	expect_stock(
		get_vis_block,
		&GET_VIS_BLOCK_ENTRY,
		"value_get_vis_block's entry",
	)?;
	expect_stock(get_vis, &GET_VIS_ENTRY, "value_get_vis_contents's entry")?;
	expect_mask(
		map_changes,
		MAP_CHANGES_ENTRY,
		"map_changes_consume's entry",
	)?;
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

	pin_library()?;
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

	detour(
		map_changes,
		hook_map_changes_consume as *const () as usize,
		&ORIG_MAP_CHANGES,
		"map_changes_consume",
	)?;

	let back = image_loop + 6;
	let mut page = StubPage::new()?;
	let stub = if mode == Mode::Check {
		build_check_stub(&mut page, back)
	} else {
		build_on_stub(&mut page, back)
	};
	page.finish()?;

	let mut jmp = [0xE9, 0, 0, 0, 0, 0x90];
	jmp[1..5].copy_from_slice(&rel32(image_loop, stub));
	write_code(image_loop, &jmp)?;
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!(
		"map_image_vis_skip={} {} map_image_vis_skip_skipped={} map_image_vis_skip_targeted={}",
		u8::from(INSTALLED.load(Relaxed)),
		CHECKS.summary(),
		SKIPPED.load(Relaxed),
		TARGETED.load(Relaxed),
	)
}

#[cfg(test)]
mod tests {
	use super::{build_check_stub, build_on_stub, check_image_vis, walk_active_images};
	use crate::code::StubPage;
	use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic};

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
				Mnemonic::Jne | Mnemonic::Js => {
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
