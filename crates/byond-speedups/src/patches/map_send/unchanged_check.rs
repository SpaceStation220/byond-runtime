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

//! Ported from dmfast's `mapskip` (Linux, 8.2.1).
//!
//! Every tick, per client, `client_atom_track_update` (cdecl: container, atom
//! id, atom, next-on-tile id) checks each obj and mob in view against the
//! client's container. It builds a 92-byte temporary node first, only to look
//! the id up, inserting it when missing. When the node exists and its serial
//! and next-on-tile id match the atom's, the answer is "nothing changed": set
//! the seen flag and return the flags masked with 0xDCF. On that path the
//! original writes nothing else (the temporary's destructor releases
//! appearance 0xFFFF, which returns at once). So a stub at the entry takes
//! only that path with a read-only tree descent, and runs the original for
//! anything else.
//!
//! dmfast's stub ends in a jump through the address of a static, which this
//! library cannot hold in code, so the same instructions are built at run
//! time on a stub page, followed by the six entry bytes they displace.

use super::{
	Checks, NODE_FLAGS, SEEN,
	track_index::{self, Lookup},
};
use crate::{
	byond::{ATOM_SERIAL, read, write},
	code::{
		InstallCtx, JMP, Mode, StubPage, branch_target, expect_mask, expect_stock, mode,
		rel32_target, write_rel32_branch,
	},
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use std::{
	mem, slice,
	sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
};

/// Node: children, atom id (the tree's key), the atom's next-on-tile id, and
/// the copy of the atom's serial.
const NODE_LEFT: usize = 0x00;
const NODE_RIGHT: usize = 0x04;
const NODE_ID: usize = 0x1C;
const NODE_ON_TILE_NEXT: usize = 0x2C;
const NODE_SERIAL: usize = 0x30;
/// The bytes of a node its initializer writes (the last is the byte at
/// +0x5A): what check mode compares.
const NODE_BYTES: usize = 0x5B;
/// The flags the unchanged path returns.
const RESULT_MASK: u32 = 0xDCF;
/// What the check-mode copy of [`FAST`] returns where the stub would have run
/// the original. Never a real answer: those are masked with [`RESULT_MASK`].
const MISS: u32 = 0xFFFF_FFFF;

/// `push ebp ; mov eax,-1`, moved to the stub page.
const ENTRY: [u8; 6] = [0x55, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF];

/// dmfast's fast path. Every miss jumps to its end (+0x4B), where the stub
/// page carries on with [`ENTRY`].
#[rustfmt::skip]
const FAST: [u8; 0x4B] = [
	0x8B, 0x44, 0x24, 0x04,                   // mov eax,[esp+4]      ; container
	0x8B, 0x00,                               // mov eax,[eax]        ; root
	0x85, 0xC0,                               // test eax,eax
	0x74, 0x41,                               // je miss
	0x8B, 0x54, 0x24, 0x08,                   // mov edx,[esp+8]      ; atom id
	0x3B, 0x50, 0x1C,                         // descend: cmp edx,[eax+1Ch]
	0x72, 0x29,                               // jb left
	0x77, 0x2F,                               // ja right
	0x8B, 0x4C, 0x24, 0x0C,                   // mov ecx,[esp+0Ch]    ; atom
	0x8B, 0x89, 0xA0, 0x00, 0x00, 0x00,       // mov ecx,[ecx+0A0h]   ; its serial
	0x3B, 0x48, 0x30,                         // cmp ecx,[eax+30h]
	0x75, 0x27,                               // jne miss
	0x8B, 0x4C, 0x24, 0x10,                   // mov ecx,[esp+10h]    ; next-on-tile id
	0x3B, 0x48, 0x2C,                         // cmp ecx,[eax+2Ch]
	0x75, 0x1E,                               // jne miss
	0x66, 0x83, 0x48, 0x4C, 0x10,             // or word [eax+4Ch],10h ; seen
	0x0F, 0xB7, 0x40, 0x4C,                   // movzx eax,word [eax+4Ch]
	0x25, 0xCF, 0x0D, 0x00, 0x00,             // and eax,0DCFh
	0xC3,                                     // ret
	0x8B, 0x00,                               // left: mov eax,[eax]
	0x85, 0xC0,                               // test eax,eax
	0x75, 0xCC,                               // jne descend
	0xEB, 0x07,                               // jmp miss
	0x8B, 0x40, 0x04,                         // right: mov eax,[eax+4]
	0x85, 0xC0,                               // test eax,eax
	0x75, 0xC3,                               // jne descend
];

/// The check-mode copy's miss: `mov eax,-1 ; ret`.
const MISS_RETURN: [u8; 6] = [0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xC3];

/// The unchanged path `je` at +0xD6 leads to: serial and next-on-tile id
/// compared (each `jne` to the update path right after the `je`), then the
/// seen flag set and `jmp` to the tail.
const UNCHANGED_PATH: &str = "39 43 30 0F 85 ?? ?? ?? ?? 8B 7D 14 39 7B 2C 0F 85 ?? ?? ?? ?? 0F \
                              B7 43 4C 83 C8 10 66 89 43 4C EB";
/// The tail: flags & 0DCFh, then the temporary's appearance released (call at
/// +0x0F).
const TAIL: &str = "89 C3 81 E3 CF 0D 00 00 8D 45 A8 83 EC 0C 50 E8 ?? ?? ?? ?? 83 C4 10 8D 65 F4 \
                    89 D8 5B 5E 5F 5D C3";
/// That release: 0xFFFF returns at once (`je` at +0x16).
const RELEASE: &str = "53 83 EC 08 8B 44 24 10 8B 18 C7 00 FF FF 00 00 81 FB FF FF 00 00 74";
const RELEASE_NONE: &str = "83 C4 08 5B C3";

type TrackUpdate = unsafe extern "C" fn(usize, u32, usize, u32) -> u32;

static INSTALLED: AtomicBool = AtomicBool::new(false);
static CHECK_UNCHANGED: AtomicBool = AtomicBool::new(false);
static CHECKS: Checks = Checks::new("map_unchanged_check");
static UNCHANGED: AtomicU64 = AtomicU64::new(0);
/// Check mode's original (the moved entry, then the rest) and its copy of
/// [`FAST`].
static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
static PROBE: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub fn is_installed() -> bool {
	INSTALLED.load(Relaxed)
}

/// The node for `id`, found as the stub finds it.
///
/// # Safety
/// `container` is a live container.
unsafe fn find(container: usize, id: u32) -> Option<usize> {
	// SAFETY: a live container (caller): nodes linked through their children.
	unsafe {
		let mut node = read::<usize>(container);
		while node != 0 {
			let key = read::<u32>(node + NODE_ID);
			node = if id < key {
				read(node + NODE_LEFT)
			} else if id > key {
				read(node + NODE_RIGHT)
			} else {
				return Some(node);
			};
		}
		None
	}
}

/// # Safety
/// `node` is a live node.
unsafe fn node_bytes(node: usize) -> [u8; NODE_BYTES] {
	// SAFETY: as the caller promises.
	unsafe { slice::from_raw_parts(node as *const u8, NODE_BYTES) }
		.try_into()
		.expect("NODE_BYTES long")
}

/// `On`-mode entry when `track_index` is active: probes the thread-local flat
/// hash table populated during `seen_sweep`, skips the RB-tree on `Absent`, and
/// falls back to the RB-tree only when the container was not indexed.
unsafe extern "C" fn fast_indexed(
	container: usize,
	id: u32,
	atom: usize,
	on_tile_next: u32,
) -> u32 {
	// SAFETY: BYOND's own arguments: live container only this thread uses, live
	// atom, and `ORIGINAL` stored at install.
	unsafe {
		let node = match track_index::lookup(container, id) {
			Lookup::Hit(node) => Some(node),
			Lookup::Absent => None,
			Lookup::NotIndexed => find(container, id),
		};
		if let Some(node) = node
			&& read::<u32>(node + NODE_SERIAL) == read::<u32>(atom + ATOM_SERIAL)
			&& read::<u32>(node + NODE_ON_TILE_NEXT) == on_tile_next
		{
			let flags = read::<u16>(node + NODE_FLAGS) | SEEN;
			write(node + NODE_FLAGS, flags);
			return u32::from(flags) & RESULT_MASK;
		}
		let original: TrackUpdate = mem::transmute(ORIGINAL.load(Relaxed));
		original(container, id, atom, on_tile_next)
	}
}

/// Check mode's hook. Where the stub would answer, the shipped [`FAST`] bytes
/// run first and must leave the node and result exactly as expected; then the
/// node is put back and BYOND's original must agree. The original runs second
/// because it sets the seen flag too, which would hide a fast path that forgot
/// to. Elsewhere the copy must report a miss and leave the node alone.
unsafe extern "C" fn checked(container: usize, id: u32, atom: usize, on_tile_next: u32) -> u32 {
	// SAFETY: the stub page addresses stored at install, called with BYOND's
	// own arguments: a live container only this thread uses, and a live atom.
	unsafe {
		let original: TrackUpdate = mem::transmute(ORIGINAL.load(Relaxed));
		let serial = read::<u32>(atom + ATOM_SERIAL);
		let found = find(container, id);
		if track_index::is_check_mode() {
			track_index::record_check(container, id, found);
		}
		let unchanged = found.filter(|&node| {
			read::<u32>(node + NODE_SERIAL) == serial
				&& read::<u32>(node + NODE_ON_TILE_NEXT) == on_tile_next
		});
		if !CHECK_UNCHANGED.load(Relaxed) {
			if let Some(node) = unchanged {
				let flags = read::<u16>(node + NODE_FLAGS) | SEEN;
				write(node + NODE_FLAGS, flags);
				return u32::from(flags) & RESULT_MASK;
			}
			return original(container, id, atom, on_tile_next);
		}
		let probe: TrackUpdate = mem::transmute(PROBE.load(Relaxed));
		let Some(node) = unchanged else {
			let before = found.map(|node| node_bytes(node));
			let fast = probe(container, id, atom, on_tile_next);
			let untouched = found
				.zip(before)
				.is_none_or(|(node, b)| node_bytes(node) == b);
			let result = original(container, id, atom, on_tile_next);
			CHECKS.record(fast == MISS && untouched, || {
				format!(
					"atom {id:#x}: the fast path answered {fast:#x} on a miss, node untouched: \
					 {untouched}"
				)
			});
			return result;
		};
		UNCHANGED.fetch_add(1, Relaxed);
		let before = node_bytes(node);
		let mut expected = before;
		let flags = u16::from_le_bytes([before[NODE_FLAGS], before[NODE_FLAGS + 1]]) | SEEN;
		expected[NODE_FLAGS..NODE_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
		let want = u32::from(flags) & RESULT_MASK;

		let fast = probe(container, id, atom, on_tile_next);
		let fast_node = node_bytes(node) == expected;
		(node as *mut u8).copy_from_nonoverlapping(before.as_ptr(), NODE_BYTES);
		let result = original(container, id, atom, on_tile_next);
		let original_node = node_bytes(node) == expected;
		CHECKS.record(
			fast == want && fast_node && result == want && original_node,
			|| {
				format!(
					"atom {id:#x}: expected {want:#x}, fast path {fast:#x} (node right: \
					 {fast_node}), BYOND {result:#x} (node right: {original_node})"
				)
			},
		);
		result
	}
}

/// The unchanged path the stub copies, as dmfast checks it.
fn check_unchanged_path(entry: usize) -> Result<(), String> {
	let path = branch_target(entry + 0xD6);
	expect_mask(
		path,
		UNCHANGED_PATH,
		"client_atom_track_update's unchanged path",
	)?;
	for jne in [path + 0x03, path + 0x0F] {
		if branch_target(jne) != entry + 0xDC {
			return Err(format!(
				"client_atom_track_update: the unchanged path's jne at {jne:#x} does not go to \
				 the update path"
			));
		}
	}
	let tail = branch_target(path + 0x20);
	expect_mask(tail, TAIL, "client_atom_track_update's tail")?;
	let release = rel32_target(tail + 0x0F);
	expect_mask(release, RELEASE, "the appearance release")?;
	expect_mask(
		branch_target(release + 0x16),
		RELEASE_NONE,
		"the appearance release",
	)
}

/// `BYOND_SPEEDUPS_MAP_UNCHANGED_CHECK`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let mode = mode("BYOND_SPEEDUPS_MAP_UNCHANGED_CHECK")?;
	if mode == Mode::Off {
		return Ok(());
	}
	ctx.checked_byond("map unchanged check")?;
	let entry = ctx.resolve(SPEEDUPS_CATALOG, "client_atom_track_update")?;
	expect_stock(entry, &ENTRY, "client_atom_track_update's entry")?;
	check_unchanged_path(entry)?;
	ctx.pin_library()?;

	let mut page = StubPage::new()?;
	let target = if mode == Mode::Check || track_index::is_check_mode() {
		CHECK_UNCHANGED.store(mode == Mode::Check, Relaxed);
		ORIGINAL.store(page.push(&[&ENTRY], entry + ENTRY.len()), Relaxed);
		if mode == Mode::Check {
			PROBE.store(page.push_code(&[&FAST, &MISS_RETURN]), Relaxed);
		}
		checked as *const () as usize
	} else if track_index::is_enabled() {
		ORIGINAL.store(page.push(&[&ENTRY], entry + ENTRY.len()), Relaxed);
		fast_indexed as *const () as usize
	} else {
		page.push(&[&FAST, &ENTRY], entry + ENTRY.len())
	};
	page.finish()?;
	write_rel32_branch(entry, JMP, target, 6)?;
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!(
		"map_unchanged_check={} {} map_unchanged_check_unchanged={}",
		u8::from(INSTALLED.load(Relaxed)),
		CHECKS.summary(),
		UNCHANGED.load(Relaxed)
	)
}
