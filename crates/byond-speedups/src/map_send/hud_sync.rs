// SPDX-License-Identifier: MPL-2.0

//! Fast path for `client_hud_list_sync` (`map hud update` inside `send_maps`).
//!
//! Every 16th tick per client, and on any tick where `client[+0x98] & 2` is
//! set (`client.screen` mutated or a screen atom's appearance/vis_contents
//! changed), `send_maps` calls `client_hud_list_sync(&client.hud_head, 0x47,
//! client_idx)`. Stock BYOND clears bit 0 (`seen`) across the whole singly
//! linked list of 24-byte `HudNode`s, walks `client.screen` through the generic
//! iterator, and calls `value_get_appearance_id` plus
//! `value_vis_contents_revision` per item.
//!
//! Almost every entry in `client.screen` on a live server is a static `/obj` or
//! `/mob` (plane masters, relays, HUD buttons). Keeping a dense per-client
//! shadow vector of `(tag, id, appearance_id, vis_contents_rev, node_ptr)` lets
//! us scan `client.screen`'s paged pool directly with one atom-table lookup per
//! item:
//! - unchanged ticks return `0` without touching any of the scattered `HudNode`
//!   heap allocations;
//! - dirty ticks where only `appearance_id` or `vis_contents_rev` changed
//!   update the affected `HudNode`s in place via `appearance_id_assign` and
//!   return `1`, still skipping all unchanged nodes;
//! - structural changes (adds, removes, reorders, pending holes, non-obj/mob
//!   tags, or unsent nodes left behind by socket backpressure) fall back to
//!   stock `client_hud_list_sync` untouched.
//!
//! Detours `client_hud_list_sync`'s entry; `byond-tracy` patches the call site
//! inside `send_maps` (`+0x0360`) and never touches this entry, so both hooks
//! compose in either load order.

use super::{Checks, read, write};
use crate::code::{
	Mode, byond_module, detour, expect_mask, expect_stock, mode, pin_library, rel32_target,
	require_checked_build, resolve,
};
use byond_catalog::linux::{CATALOG, SPEEDUPS_CATALOG};
use byond_scan::resolve_recipe;
use std::{
	cell::RefCell,
	mem,
	sync::{
		OnceLock,
		atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
	},
};

const SCREEN_LIST_TAG: u8 = 0x47;
const TAG_OBJ: u8 = 2;
const TAG_MOB: u8 = 3;
const NONE_APPEARANCE: u32 = 0xFFFF;
const SLOT_FREE: u16 = 0xFFFF;

/// Client struct offsets on 516.1687 Linux.
const CLIENT_HUD_HEAD: usize = 0x330;
const CLIENT_SCREEN: usize = 0x334;

/// `client.screen` paged RB-tree pool offsets (44-byte nodes).
const POOL_LEN: usize = 0x10;
const POOL_PAGE_COUNT: usize = 0x14;
const POOL_PAGES: usize = 0x18;
const POOL_SLOTS_PER_PAGE: usize = 0x20;
const POOL_SHIFT: usize = 0x24;
const POOL_MASK: usize = 0x28;
const POOL_DIRTY_HOLES: usize = 0x2C;
const POOL_NODE_SIZE: usize = 44;
const POOL_NODE_COLOR: usize = 0x18;
const POOL_NODE_TAG: usize = 0x1C;
const POOL_NODE_DATA: usize = 0x20;

/// 24-byte `HudNode` layout at `client + 0x330`.
const HUD_TAG: usize = 0x00;
const HUD_DATA: usize = 0x04;
const HUD_APP_ID: usize = 0x08;
const HUD_VIS_REV: usize = 0x0C;
const HUD_NEXT: usize = 0x10;
const HUD_FLAGS: usize = 0x14;
const HUD_FLAG_SEEN: u8 = 0x01;
const HUD_FLAG_PENDING_SEND: u8 = 0x06; // bit 1 (new) | bit 2 (changed)
const HUD_FLAG_APP_CHANGED: u8 = 0x04;
const HUD_FLAG_VIS_CHANGED: u8 = 0x0C; // bit 2 (changed) | bit 3 (vis_contents)

/// Obj/Mob field offsets (516.1687 Linux, same cache line).
const ATOM_VIS_REV: usize = 0x5C;
const ATOM_APP_ID: usize = 0x64;

/// `client_hud_list_sync` entry bytes (`push ebp; push edi; push esi; push ebx;
/// sub esp, 60h`).
const ENTRY: [u8; 7] = [0x55, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x60];

/// Inside `client_hud_list_sync` (`+0xE3..+0x10F`): the `appearance_id_assign`
/// call at `+0xED` (`+0x0A` from this slice), followed by the `vis_rev` check
/// and `flags |= 1`.
const ASSIGN_BLOCK_OFFSET: usize = 0xE3;
const ASSIGN_CALL_OFFSET: usize = 0xED;
const ASSIGN_BLOCK: &str = "8D 43 08 BF 01 00 00 00 52 50 E8 ?? ?? ?? ?? 80 4B 14 04 83 C4 10 66 \
                            39 6B 0C 74 0D 80 4B 14 0C BF 01 00 00 00 66 89 6B 0C 80 4B 14 01";

/// `appearance_id_assign` entry bytes (`push esi; push ebx; sub esp, 4; mov
/// eax, [esp+10h]; mov ebx, [esp+14h]; mov esi, [eax]; mov [eax], ebx`).
const APPEARANCE_ASSIGN_PROLOGUE: [u8; 17] = [
	0x56, 0x53, 0x83, 0xEC, 0x04, 0x8B, 0x44, 0x24, 0x10, 0x8B, 0x5C, 0x24, 0x14, 0x8B, 0x30, 0x89,
	0x18,
];

type HudListSync = unsafe extern "C" fn(head: *mut usize, tag: u32, data: u32) -> i32;
type AppearanceIdAssign = unsafe extern "C" fn(slot: *mut u32, new_id: u32) -> i32;

struct Globals {
	client_count: usize,
	client_table: usize,
	obj_count: usize,
	obj_table: usize,
	mob_count: usize,
	mob_table: usize,
	appearance_assign: AppearanceIdAssign,
}

static GLOBALS: OnceLock<Globals> = OnceLock::new();
static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
static INSTALLED: AtomicBool = AtomicBool::new(false);
static CHECKS: Checks = Checks::new("map_hud_sync");
static UNCHANGED: AtomicU64 = AtomicU64::new(0);
static IN_PLACE: AtomicU64 = AtomicU64::new(0);
static FALLBACK: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct HudEntry {
	tag: u8,
	vis_rev: u16,
	id: u32,
	app_id: u32,
	node: usize,
}

#[derive(Default)]
struct ClientShadow {
	valid: bool,
	head: usize,
	entries: Vec<HudEntry>,
	pending_nodes: Vec<usize>,
}

struct PendingChange {
	index: usize,
	new_app: u32,
	new_vis: u16,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct NodeSnap {
	ptr: usize,
	tag: u8,
	data: u32,
	app_id: u32,
	vis_rev: u16,
	next: usize,
	flags: u8,
}

struct ThreadState {
	shadows: Vec<ClientShadow>,
	changes: Vec<PendingChange>,
}

impl ThreadState {
	const fn new() -> Self {
		Self {
			shadows: Vec::new(),
			changes: Vec::new(),
		}
	}
}

thread_local! {
	static STATE: RefCell<ThreadState> = const { RefCell::new(ThreadState::new()) };
}

/// Clears cached shadow state when a world reboots on the game thread.
pub fn on_reboot() {
	STATE.with_borrow_mut(|state| {
		state.shadows.clear();
		state.changes.clear();
	});
}

/// # Safety
/// `globals` points at live BYOND table globals.
#[inline]
unsafe fn client_by_index(globals: &Globals, idx: u16) -> usize {
	// SAFETY: bounds-checked against `client_table_count`, matching BYOND.
	unsafe {
		if idx >= read::<u16>(globals.client_count) {
			return 0;
		}
		let table = read::<usize>(globals.client_table);
		if table == 0 {
			return 0;
		}
		read::<usize>(table + usize::from(idx) * 4)
	}
}

/// Single-lookup read of `(appearance_id, vis_contents_rev)` for an obj or mob.
/// Returns `(0xFFFF, 0)` on out-of-bounds or null slot, matching stock
/// `value_get_appearance_id` + `value_vis_contents_revision`.
///
/// # Safety
/// `globals` points at live BYOND table globals.
#[inline]
unsafe fn atom_hud_state(globals: &Globals, tag: u8, id: u32) -> (u32, u16) {
	// SAFETY: bounds-checked against table count, null-checked before read.
	unsafe {
		let (count_addr, table_addr) = if tag == TAG_OBJ {
			(globals.obj_count, globals.obj_table)
		} else {
			(globals.mob_count, globals.mob_table)
		};
		if id >= read::<u32>(count_addr) {
			return (NONE_APPEARANCE, 0);
		}
		let table = read::<usize>(table_addr);
		if table == 0 {
			return (NONE_APPEARANCE, 0);
		}
		let atom = read::<usize>(table + id as usize * 4);
		if atom == 0 {
			return (NONE_APPEARANCE, 0);
		}
		(
			read::<u32>(atom + ATOM_APP_ID),
			read::<u16>(atom + ATOM_VIS_REV),
		)
	}
}

/// Walks the paged pool of `screen` in DM order (`0..len`), calling `visit` on
/// each live `(tag, id)`. Returns `false` if any slot is freed, any page is
/// missing, or the pool geometry is unexpected.
///
/// # Safety
/// `screen` is a live `client.screen` container with `dirty_holes == 0`.
#[inline]
unsafe fn walk_screen_pool(
	screen: usize,
	len: usize,
	mut visit: impl FnMut(usize, u8, u32) -> bool,
) -> bool {
	if len == 0 {
		return true;
	}
	// SAFETY: live `client.screen` container on the game thread.
	unsafe {
		let page_count = read::<u32>(screen + POOL_PAGE_COUNT) as usize;
		let pages = read::<usize>(screen + POOL_PAGES);
		let slots_per_page = read::<u32>(screen + POOL_SLOTS_PER_PAGE) as usize;
		let shift = read::<u32>(screen + POOL_SHIFT);
		let mask = read::<u32>(screen + POOL_MASK) as usize;
		if pages == 0 || shift >= 31 || mask + 1 != (1usize << shift) || slots_per_page != mask + 1
		{
			return false;
		}
		let needed_pages = len.div_ceil(slots_per_page);
		if needed_pages > page_count {
			return false;
		}
		let mut index = 0usize;
		for page in 0..needed_pages {
			let page_ptr = read::<usize>(pages + page * 8);
			if page_ptr == 0 {
				return false;
			}
			let count = (len - index).min(slots_per_page);
			let mut slot = page_ptr;
			for _ in 0..count {
				if read::<u16>(slot + POOL_NODE_COLOR) == SLOT_FREE {
					return false;
				}
				let tag = read::<u8>(slot + POOL_NODE_TAG);
				if tag != TAG_OBJ && tag != TAG_MOB {
					return false;
				}
				let id = read::<u32>(slot + POOL_NODE_DATA);
				if !visit(index, tag, id) {
					return false;
				}
				index += 1;
				slot += POOL_NODE_SIZE;
			}
		}
		true
	}
}

/// Applies collected `changes` in place to existing `HudNode`s and updates
/// `shadow`. Every mutated node is recorded in `shadow.pending_nodes` so the
/// next call verifies `send_maps` cleared `flags & 6` before trusting it.
///
/// # Safety
/// Every node pointer in `shadow.entries` is a live `HudNode`.
unsafe fn apply_changes(
	globals: &Globals,
	shadow: &mut ClientShadow,
	changes: &[PendingChange],
) -> i32 {
	if changes.is_empty() {
		UNCHANGED.fetch_add(1, Relaxed);
		return 0;
	}
	// SAFETY: game thread only; `appearance_id_assign` is stock BYOND's own
	// refcount-updating assignment on `HudNode + 8`.
	unsafe {
		for change in changes {
			let entry = &mut shadow.entries[change.index];
			let node = entry.node;
			let mut flags = read::<u8>(node + HUD_FLAGS);
			if change.new_app != entry.app_id {
				(globals.appearance_assign)((node + HUD_APP_ID) as *mut u32, change.new_app);
				flags |= HUD_FLAG_APP_CHANGED;
				entry.app_id = change.new_app;
			}
			if change.new_vis != entry.vis_rev {
				write(node + HUD_VIS_REV, change.new_vis);
				flags |= HUD_FLAG_VIS_CHANGED;
				entry.vis_rev = change.new_vis;
			}
			flags |= HUD_FLAG_SEEN;
			write(node + HUD_FLAGS, flags);
			shadow.pending_nodes.push(node);
		}
	}
	IN_PLACE.fetch_add(1, Relaxed);
	1
}

/// Attempts the fast path (shadow hit or 1-pass lockstep rebuild). Returns
/// `Some(ret)` when handled completely, or `None` when stock must run (leaving
/// all `HudNode` memory untouched).
///
/// # Safety
/// Called on the game thread with BYOND's arguments to `client_hud_list_sync`.
unsafe fn try_fast_sync(
	globals: &Globals,
	state: &mut ThreadState,
	head_ptr: *mut usize,
	tag: u32,
	data: u32,
) -> Option<i32> {
	if tag as u8 != SCREEN_LIST_TAG {
		return None;
	}
	let client_idx = data as u16;
	// SAFETY: game thread; client and screen container belong to BYOND.
	unsafe {
		let client = client_by_index(globals, client_idx);
		if client == 0 || client + CLIENT_HUD_HEAD != head_ptr as usize {
			return None;
		}
		let screen = client + CLIENT_SCREEN;
		let dirty_holes = read::<u32>(screen + POOL_DIRTY_HOLES);
		let screen_len = read::<u32>(screen + POOL_LEN) as usize;
		let live_head = *head_ptr;

		let slot = usize::from(client_idx);
		if state.shadows.len() <= slot {
			state.shadows.resize_with(slot + 1, ClientShadow::default);
		}
		let shadow = &mut state.shadows[slot];

		if screen_len == 0 && live_head == 0 && dirty_holes == 0 {
			shadow.valid = true;
			shadow.head = 0;
			shadow.entries.clear();
			shadow.pending_nodes.clear();
			UNCHANGED.fetch_add(1, Relaxed);
			return Some(0);
		}

		if dirty_holes != 0 || live_head == 0 || screen_len == 0 {
			shadow.valid = false;
			return None;
		}

		state.changes.clear();

		// Path A: valid shadow matching head and length - never touches
		// unchanged `HudNode` allocations.
		if shadow.valid && shadow.head == live_head && shadow.entries.len() == screen_len {
			let mut pending_clean = true;
			for &node in &shadow.pending_nodes {
				let flags = read::<u8>(node + HUD_FLAGS);
				if (flags & HUD_FLAG_PENDING_SEND) != 0 || (flags & HUD_FLAG_SEEN) == 0 {
					pending_clean = false;
					break;
				}
			}
			if pending_clean {
				shadow.pending_nodes.clear();
				let entries = &shadow.entries;
				let changes = &mut state.changes;
				let ok = walk_screen_pool(screen, screen_len, |index, item_tag, item_id| {
					let entry = entries[index];
					if entry.tag != item_tag || entry.id != item_id {
						return false;
					}
					let (app_id, vis_rev) = atom_hud_state(globals, item_tag, item_id);
					if app_id != entry.app_id || vis_rev != entry.vis_rev {
						changes.push(PendingChange {
							index,
							new_app: app_id,
							new_vis: vis_rev,
						});
					}
					true
				});
				if ok {
					return Some(apply_changes(globals, shadow, &state.changes));
				}
			}
			shadow.valid = false;
			return None;
		}

		// Path B: single-pass lockstep rebuild of `shadow` against `live_head`.
		// Handles the first tick after a structural change without falling back
		// to stock if the linked list is now clean and 1-to-1 with `screen`.
		shadow.valid = false;
		shadow.entries.clear();
		shadow.pending_nodes.clear();
		shadow.entries.reserve(screen_len);
		let mut node = live_head;
		let entries = &mut shadow.entries;
		let changes = &mut state.changes;
		let ok = walk_screen_pool(screen, screen_len, |index, item_tag, item_id| {
			if node == 0 {
				return false;
			}
			let node_tag = read::<u8>(node + HUD_TAG);
			let node_id = read::<u32>(node + HUD_DATA);
			let node_flags = read::<u8>(node + HUD_FLAGS);
			if node_tag != item_tag
				|| node_id != item_id
				|| (node_flags & HUD_FLAG_SEEN) == 0
				|| (node_flags & HUD_FLAG_PENDING_SEND) != 0
			{
				return false;
			}
			let node_app = read::<u32>(node + HUD_APP_ID);
			let node_vis = read::<u16>(node + HUD_VIS_REV);
			entries.push(HudEntry {
				tag: item_tag,
				vis_rev: node_vis,
				id: item_id,
				app_id: node_app,
				node,
			});
			let (app_id, vis_rev) = atom_hud_state(globals, item_tag, item_id);
			if app_id != node_app || vis_rev != node_vis {
				changes.push(PendingChange {
					index,
					new_app: app_id,
					new_vis: vis_rev,
				});
			}
			node = read::<usize>(node + HUD_NEXT);
			true
		});
		if ok && node == 0 {
			shadow.head = live_head;
			shadow.valid = true;
			return Some(apply_changes(globals, shadow, &state.changes));
		}
		shadow.entries.clear();
		None
	}
}

/// # Safety
/// `head` is a valid `HudNode` list head (possibly 0).
unsafe fn snapshot_list(mut node: usize) -> Vec<NodeSnap> {
	let mut out = Vec::new();
	// SAFETY: linked list of live `HudNode`s on the game thread.
	unsafe {
		while node != 0 {
			out.push(NodeSnap {
				ptr: node,
				tag: read(node + HUD_TAG),
				data: read(node + HUD_DATA),
				app_id: read(node + HUD_APP_ID),
				vis_rev: read(node + HUD_VIS_REV),
				next: read(node + HUD_NEXT),
				flags: read(node + HUD_FLAGS),
			});
			node = read(node + HUD_NEXT);
		}
	}
	out
}

unsafe extern "C" fn hook_on(head: *mut usize, tag: u32, data: u32) -> i32 {
	let globals = GLOBALS.get().expect("set before detour enabled");
	let fast = STATE.with_borrow_mut(|state| {
		// SAFETY: called by BYOND on the game thread.
		unsafe { try_fast_sync(globals, state, head, tag, data) }
	});
	if let Some(ret) = fast {
		return ret;
	}
	FALLBACK.fetch_add(1, Relaxed);
	// SAFETY: trampoline stored before detour was enabled.
	let original: HudListSync = unsafe { mem::transmute(ORIGINAL.load(Relaxed)) };
	let ret = unsafe { original(head, tag, data) };
	if tag as u8 == SCREEN_LIST_TAG {
		STATE.with_borrow_mut(|state| {
			let slot = usize::from(data as u16);
			if let Some(shadow) = state.shadows.get_mut(slot) {
				shadow.valid = false;
			}
		});
	}
	ret
}

/// Check mode: runs the fast path, snapshots the resulting list, restores any
/// mutated nodes with refcount-safe `appearance_id_assign`, then runs stock
/// `client_hud_list_sync` and asserts identical return value and node state.
unsafe extern "C" fn hook_check(head: *mut usize, tag: u32, data: u32) -> i32 {
	let globals = GLOBALS.get().expect("set before detour enabled");
	// SAFETY: called by BYOND on the game thread.
	unsafe {
		let original: HudListSync = mem::transmute(ORIGINAL.load(Relaxed));
		let before = snapshot_list(*head);
		let fast = STATE.with_borrow_mut(|state| try_fast_sync(globals, state, head, tag, data));
		let Some(fast_ret) = fast else {
			FALLBACK.fetch_add(1, Relaxed);
			let after_miss = snapshot_list(*head);
			let stock_ret = original(head, tag, data);
			CHECKS.record(after_miss == before, || {
				format!(
					"client {}: fast path mutated nodes before falling back to stock",
					data as u16
				)
			});
			if tag as u8 == SCREEN_LIST_TAG {
				STATE.with_borrow_mut(|state| {
					if let Some(shadow) = state.shadows.get_mut(usize::from(data as u16)) {
						shadow.valid = false;
					}
				});
			}
			return stock_ret;
		};

		let after_fast = snapshot_list(*head);
		if fast_ret != 0 {
			for snap in &before {
				let cur_app = read::<u32>(snap.ptr + HUD_APP_ID);
				if cur_app != snap.app_id {
					(globals.appearance_assign)((snap.ptr + HUD_APP_ID) as *mut u32, snap.app_id);
				}
				write(snap.ptr + HUD_VIS_REV, snap.vis_rev);
				write(snap.ptr + HUD_FLAGS, snap.flags);
			}
		}
		let stock_ret = original(head, tag, data);
		let after_stock = snapshot_list(*head);
		CHECKS.record(fast_ret == stock_ret && after_fast == after_stock, || {
			format!(
				"client {}: fast_ret={fast_ret}, stock_ret={stock_ret}, fast_nodes={}, \
				 stock_nodes={}, lists_equal={}",
				data as u16,
				after_fast.len(),
				after_stock.len(),
				after_fast == after_stock,
			)
		});
		stock_ret
	}
}

/// `BYOND_SPEEDUPS_MAP_HUD_SYNC`.
pub fn install() -> Result<(), String> {
	let mode = mode("BYOND_SPEEDUPS_MAP_HUD_SYNC")?;
	if mode == Mode::Off {
		return Ok(());
	}
	let (module, build) = byond_module()?;
	require_checked_build(build, "map hud sync")?;

	let entry = resolve(&module, build, SPEEDUPS_CATALOG, "client_hud_list_sync")?;
	let client_count = resolve(&module, build, SPEEDUPS_CATALOG, "client_table_count")?;
	let client_table = resolve(&module, build, CATALOG, "client_table_ptr")?;
	let obj_type_table = resolve(&module, build, CATALOG, "obj_type_table")?;
	let resolve_from_ott = |name: &str| -> Result<usize, String> {
		let recipe = CATALOG
			.iter()
			.find(|r| r.name == name && r.versions.contains(build))
			.ok_or_else(|| format!("{name} has no recipe checked on 516.{build}"))?;
		resolve_recipe(&module, recipe, |dep| {
			(dep == "obj_type_table").then_some(obj_type_table)
		})
		.map_err(|err| format!("{name}: {err}"))
	};
	let obj_count = resolve(&module, build, SPEEDUPS_CATALOG, "atom_a_table_count")?;
	let obj_table = resolve_from_ott("atom_a_table_ptr")?;
	let mob_count = resolve(&module, build, SPEEDUPS_CATALOG, "atom_b_table_count")?;
	let mob_table = resolve_from_ott("atom_b_table_ptr")?;

	expect_stock(entry, &ENTRY, "client_hud_list_sync's entry")?;
	expect_mask(
		entry + ASSIGN_BLOCK_OFFSET,
		ASSIGN_BLOCK,
		"client_hud_list_sync's assign path",
	)?;
	let assign_addr = rel32_target(entry + ASSIGN_CALL_OFFSET);
	expect_stock(
		assign_addr,
		&APPEARANCE_ASSIGN_PROLOGUE,
		"appearance_id_assign",
	)?;

	pin_library()?;
	// SAFETY: verified stock `appearance_id_assign` entry (`cdecl (*mut u32,
	// u32) -> i32`).
	let appearance_assign: AppearanceIdAssign = unsafe { mem::transmute(assign_addr) };
	GLOBALS
		.set(Globals {
			client_count,
			client_table,
			obj_count,
			obj_table,
			mob_count,
			mob_table,
			appearance_assign,
		})
		.map_err(|_| "map hud sync installed twice".to_owned())?;

	let target = if mode == Mode::Check {
		hook_check as *const () as usize
	} else {
		hook_on as *const () as usize
	};
	detour(entry, target, &ORIGINAL, "client_hud_list_sync")?;
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!(
		"map_hud_sync={} {} map_hud_sync_unchanged={} map_hud_sync_in_place={} \
		 map_hud_sync_fallback={}",
		u8::from(INSTALLED.load(Relaxed)),
		CHECKS.summary(),
		UNCHANGED.load(Relaxed),
		IN_PLACE.load(Relaxed),
		FALLBACK.load(Relaxed),
	)
}
