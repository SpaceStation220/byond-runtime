// Copyright (c) 2026, Greytide Worldwide
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice,
//    this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
// 3. Neither the name of the copyright holder nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! Ported from dmfast's `seenclear` (Linux, 8.2.1).
//!
//! At the start of each `send_maps_client`, `client_atom_nodes_clear_seen`
//! clears the seen flag on every node of the obj, mob and turf containers by
//! walking their lists in id order: one cache miss per node. This sweeps the
//! container's node pool in memory order instead.
//!
//! Each container allocates its nodes from a pool of its own and puts every
//! one on its list at once, and a free slot holds 0xFFFF where a live node
//! keeps its red-black color (0 or 1). So the pool's live slots are exactly the
//! list. Check mode proves that on every call.

use super::{CONTAINER_FIRST, Checks, NODE_FLAGS, NODE_NEXT, SEEN, track_index, unchanged_check};
use crate::{
	byond::{read, write},
	code::{InstallCtx, JMP, Mode, expect_stock, mode, write_rel32_branch},
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use gnu2_tls::gnu2_tls;
use std::{
	cell::RefCell,
	sync::atomic::{AtomicBool, Ordering::Relaxed},
};

/// The pool: slots per chunk of 0x5C bytes each, and the chunk array, each
/// entry `{first slot, live nodes}`.
const NODE_SIZE: usize = 0x5C;
const CHUNK_COUNT: usize = 0x14;
const CHUNKS: usize = 0x18;
const SLOTS_PER_CHUNK: usize = 0x20;
/// A node's red-black color, 0xFFFF in a free slot, and its atom id.
const NODE_COLOR: usize = 0x18;
const NODE_ID: usize = 0x1C;
const FREE: u16 = 0xFFFF;

/// The whole function: `mov eax,[esp+4] ; mov eax,[eax+4] ; loop { and word
/// [eax+4Ch],0FFEFh ; mov eax,[eax+0Ch] } ; ret`.
#[rustfmt::skip]
const STOCK: [u8; 29] = [
	0x8B, 0x44, 0x24, 0x04, 0x8B, 0x40, 0x04, 0x85, 0xC0, 0x74, 0x11, 0x8D, 0x74, 0x26, 0x00,
	0x90, 0x66, 0x83, 0x60, 0x4C, 0xEF, 0x8B, 0x40, 0x0C, 0x85, 0xC0, 0x75, 0xF4, 0xC3,
];

static INSTALLED: AtomicBool = AtomicBool::new(false);
static CHECKS: Checks = Checks::new("map_seen_sweep");

/// Calls `visit(slot, live)` on each slot of the chunks with live nodes. Unless
/// `all`, a chunk stops after its last live node.
///
/// # Safety
/// `container` is a live container.
unsafe fn each_slot(container: usize, all: bool, mut visit: impl FnMut(usize, bool)) {
	// SAFETY: a live container holds `CHUNK_COUNT` chunks of
	// `SLOTS_PER_CHUNK` slots each.
	unsafe {
		let chunks = read::<u32>(container + CHUNKS) as usize;
		let slots = read::<u32>(container + SLOTS_PER_CHUNK);
		for chunk in 0..read::<u32>(container + CHUNK_COUNT) as usize {
			let mut slot = read::<u32>(chunks + 8 * chunk) as usize;
			let mut live_left = read::<u32>(chunks + 8 * chunk + 4);
			if live_left == 0 || slot == 0 {
				continue;
			}
			for _ in 0..slots {
				let live = read::<u16>(slot + NODE_COLOR) != FREE;
				visit(slot, live);
				if live && !all {
					live_left -= 1;
					if live_left == 0 {
						break;
					}
				}
				slot += NODE_SIZE;
			}
		}
	}
}

/// Sums live node counts across `container`'s chunks (typically 1-10 chunks).
///
/// # Safety
/// `container` is a live container.
unsafe fn total_live(container: usize) -> usize {
	// SAFETY: as `each_slot`.
	unsafe {
		let chunks = read::<u32>(container + CHUNKS) as usize;
		let mut total = 0usize;
		for chunk in 0..read::<u32>(container + CHUNK_COUNT) as usize {
			if read::<u32>(chunks + 8 * chunk) != 0 {
				total += read::<u32>(chunks + 8 * chunk + 4) as usize;
			}
		}
		total
	}
}

/// # Safety
/// `container` is a live container.
unsafe fn sweep(container: usize) {
	// SAFETY: as the caller promises.
	unsafe {
		if track_index::is_enabled() && unchanged_check::is_installed() {
			let live_count = total_live(container);
			if track_index::populate(container, live_count, |inserter| {
				each_slot(container, false, |node, live| {
					if live {
						write(node + NODE_FLAGS, read::<u16>(node + NODE_FLAGS) & !SEEN);
						inserter.insert(read::<u32>(node + NODE_ID), node);
					}
				});
			}) {
				return;
			}
		}
		each_slot(container, false, |node, live| {
			if live {
				write(node + NODE_FLAGS, read::<u16>(node + NODE_FLAGS) & !SEEN);
			}
		});
	}
}

/// BYOND's walk. Returns how many nodes the list holds.
///
/// # Safety
/// `container` is a live container.
unsafe fn walk(container: usize) -> usize {
	// SAFETY: a live container's list of live nodes.
	unsafe {
		let mut listed = 0;
		let mut node = read::<u32>(container + CONTAINER_FIRST) as usize;
		while node != 0 {
			write(node + NODE_FLAGS, read::<u16>(node + NODE_FLAGS) & !SEEN);
			listed += 1;
			node = read::<u32>(node + NODE_NEXT) as usize;
		}
		listed
	}
}

/// Every slot's flags before, and after BYOND's walk.
#[gnu2_tls]
static FLAGS: RefCell<(Vec<u16>, Vec<u16>)> = const { RefCell::new((Vec::new(), Vec::new())) };

/// Runs BYOND's walk and the sweep from the same flags: every slot's flags
/// must come out the same, and the list must hold exactly the live slots. The
/// sweep's result stays.
///
/// # Safety
/// `container` is a live container only this thread uses.
unsafe fn check(container: usize) {
	FLAGS.with_borrow_mut(|(before, walked)| {
		before.clear();
		walked.clear();
		let mut live = 0;
		// SAFETY: a live container (caller); the slots are the same on every
		// pass, since nothing else touches it meanwhile.
		let (listed, same) = unsafe {
			each_slot(container, true, |node, is_live| {
				before.push(read(node + NODE_FLAGS));
				live += usize::from(is_live);
			});
			let listed = walk(container);
			each_slot(container, true, |node, _| {
				walked.push(read(node + NODE_FLAGS))
			});
			let mut saved = before.iter();
			each_slot(container, true, |node, _| {
				if let Some(&flags) = saved.next() {
					write(node + NODE_FLAGS, flags);
				}
			});
			sweep(container);
			let mut expected = walked.iter();
			let mut same = true;
			each_slot(container, true, |node, _| {
				same &= expected.next() == Some(&read::<u16>(node + NODE_FLAGS));
			});
			(listed, same)
		};
		CHECKS.record(listed == live && same, || {
			format!("{listed} nodes listed, {live} live slots, flags the same: {same}")
		});
	});
}

/// Stands in for `client_atom_nodes_clear_seen` (cdecl `container`), and
/// returns 0 as it leaves `eax`.
unsafe extern "C" fn clear_seen(container: usize) -> u32 {
	// SAFETY: BYOND's call: a live container only this thread uses.
	unsafe { sweep(container) };
	0
}

unsafe extern "C" fn clear_seen_checked(container: usize) -> u32 {
	// SAFETY: as `clear_seen`.
	unsafe { check(container) };
	0
}

/// `BYOND_SPEEDUPS_MAP_SEEN_SWEEP`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let mode = mode("BYOND_SPEEDUPS_MAP_SEEN_SWEEP")?;
	if mode == Mode::Off {
		return Ok(());
	}
	ctx.checked_byond("map seen sweep")?;
	let entry = ctx.resolve(SPEEDUPS_CATALOG, "client_atom_nodes_clear_seen")?;
	expect_stock(entry, &STOCK, "client_atom_nodes_clear_seen")?;
	ctx.pin_library()?;
	let target = if mode == Mode::Check {
		clear_seen_checked as *const () as usize
	} else {
		clear_seen as *const () as usize
	};
	write_rel32_branch(entry, JMP, target, 5)?;
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!(
		"map_seen_sweep={} {}",
		u8::from(INSTALLED.load(Relaxed)),
		CHECKS.summary()
	)
}
