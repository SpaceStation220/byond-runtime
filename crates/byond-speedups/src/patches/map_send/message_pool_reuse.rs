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

//! Ported from dmfast's `msgpool` (Linux, 8.2.1).
//!
//! A map worker thread does not send its messages itself: it copies each into
//! a slot of a message pool (256 messages of 0x43C bytes, about 270 KB), and
//! the game thread sends them once the workers are done. Every tick each
//! worker that sends anything builds a fresh pool, and the game thread frees
//! it after its last message goes out. Here the pool's destroy keeps its
//! message array (up to [`KEPT`] of them) and frees only the pool, and the
//! next pool built takes a kept array and rebuilds it in place: each message
//! constructed again and the free list linked in order, as a new array would
//! be.
//!
//! A pool is destroyed only once nothing refers to it (every message taken
//! from it came back), and a kept array belongs to no pool until one takes it.
//! Check mode proves the first before keeping an array: every message must be
//! back on the pool's free list.

use super::Checks;
use crate::{
	byond::{read, write},
	code::{InstallCtx, Mode, branch_target, detour, expect_mask, expect_stock, mode, operand},
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use std::{
	mem,
	sync::atomic::{
		AtomicBool, AtomicU64, AtomicUsize,
		Ordering::{Acquire, Relaxed, Release},
	},
};

/// The entries the detours move: `push ebp ; mov eax,-1` for the constructor,
/// `push ebp ; push edi ; push esi ; push ebx ; sub esp,1Ch` for the other two.
const CONSTRUCT_ENTRY: [u8; 6] = [0x55, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF];
const POOL_ENTRY: [u8; 7] = [0x55, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x1C];

/// Messages in a map worker's pool; other pools are left alone.
const SLOTS: usize = 0x100;
/// Pool: its message array (the message count, u32, sits right before it),
/// the free list's head (an index, -1 for none), and its references (its
/// owner's plus one per message taken).
const POOL_ARRAY: usize = 0x00;
const POOL_FREE_HEAD: usize = 0x04;
const POOL_REFS: usize = 0x08;
/// Message: its size, and its pool fields: the pool, its index, the next free
/// index, and the taken flag (u8).
const MESSAGE_SIZE: usize = 0x43C;
const MESSAGE_POOL: usize = 0x42C;
const MESSAGE_INDEX: usize = 0x430;
const MESSAGE_NEXT_FREE: usize = 0x434;
const MESSAGE_TAKEN: usize = 0x438;
/// Arrays kept at most. One pool per map worker is in use per tick.
const KEPT: usize = 8;

/// The constructor reads a new message's +4 and +8 (0 and 0x400) as one
/// qword through the pointer at +0x3E.
const CONSTRUCT_CONSTANT: usize = 0x3E;
const CONSTRUCT_CONSTANT_VALUE: u64 = 0x400 << 32;
/// The release's `je` (+0x2A) when the pool has no array: only the pool's
/// sized delete.
const RELEASE_NO_ARRAY: (usize, &str) = (
	0x2A,
	"83 EC 08 6A 0C FF 74 24 3C E8 ?? ?? ?? ?? 83 C4 10 83 C4 1C 5B 5E 5F 5D C3",
);
/// The destroy's `je` (+0x0F) when the pool has no array: straight out.
const DESTROY_NO_ARRAY: (usize, &str) = (0x0F, "83 C4 1C 5B 5E 5F 5D C3");

type PoolFn = unsafe extern "C" fn(usize);
type ConstructFn = unsafe extern "C" fn(usize, u32);

/// Kept arrays, 0 for an empty place.
static ARRAYS: [AtomicUsize; KEPT] = [const { AtomicUsize::new(0) }; KEPT];
/// The originals, through their detours' trampolines.
static ORIGINAL_CONSTRUCT: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_RELEASE: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_DESTROY: AtomicUsize = AtomicUsize::new(0);

static INSTALLED: AtomicBool = AtomicBool::new(false);
static CHECK: AtomicBool = AtomicBool::new(false);
static CHECKS: Checks = Checks::new("map_message_pool_reuse");
static REUSED: AtomicU64 = AtomicU64::new(0);

fn original_destroy() -> PoolFn {
	// SAFETY: stored at install, before any hook can run.
	unsafe { mem::transmute(ORIGINAL_DESTROY.load(Relaxed)) }
}

/// Whether message `message` holds nothing to free (its buffer +10h and its
/// chained messages +424h, +428h): then its destructor does nothing.
///
/// # Safety
/// `message` is a message.
unsafe fn holds_nothing(message: usize) -> bool {
	// SAFETY: as the caller promises.
	unsafe {
		read::<usize>(message + 0x10) == 0
			&& read::<usize>(message + 0x424) == 0
			&& read::<usize>(message + 0x428) == 0
	}
}

/// Builds message `index` of `pool`'s array in place, as the constructor's
/// inline code does, and links it into the free list.
///
/// # Safety
/// `message` is a message only this thread uses, holding nothing to free.
unsafe fn rebuild_message(message: usize, pool: usize, index: usize) {
	// SAFETY: as the caller promises.
	unsafe {
		write(message, 0x40u32);
		write(message + 0x04, 0u32);
		write(message + 0x08, 0x400u32);
		write(message + 0x0C, message + 0x18);
		write(message + 0x10, 0u32);
		write(message + 0x41B, 0u8);
		write(message + 0x41C, 0u32);
		write(message + 0x420, 4u32);
		write(message + 0x424, 0u32);
		write(message + 0x428, 0u32);
		write(message + MESSAGE_POOL, pool);
		write(message + MESSAGE_INDEX, index as u32);
		write(
			message + MESSAGE_NEXT_FREE,
			if index + 1 < SLOTS {
				index as i32 + 1
			} else {
				-1
			},
		);
		write(message + MESSAGE_TAKEN, 0u8);
	}
}

/// Whether `pool`'s free list holds each message of `array` once, none of them
/// taken.
///
/// # Safety
/// `pool` is a live pool and `array` its array.
unsafe fn all_free(pool: usize, array: usize) -> Result<(), String> {
	let mut seen = [false; SLOTS];
	// SAFETY: a live pool (caller); indices are bounds-checked before use.
	let mut index = unsafe { read::<i32>(pool + POOL_FREE_HEAD) };
	let mut free = 0;
	while index >= 0 {
		let slot = index as usize;
		if slot >= SLOTS || seen[slot] {
			return Err(format!("free list index {index} after {free}"));
		}
		seen[slot] = true;
		free += 1;
		let message = array + slot * MESSAGE_SIZE;
		// SAFETY: message `slot` of the array.
		unsafe {
			if read::<u8>(message + MESSAGE_TAKEN) != 0
				|| read::<usize>(message + MESSAGE_POOL) != pool
			{
				return Err(format!("message {slot} taken or of another pool"));
			}
			index = read(message + MESSAGE_NEXT_FREE);
		}
	}
	if free == SLOTS {
		Ok(())
	} else {
		Err(format!("{free} of {SLOTS} messages free"))
	}
}

/// Before `pool`'s array is destroyed (its last reference gone): keeps the
/// array if it is a map worker's and there is room, and takes it off the pool
/// so the destroy frees only the pool.
///
/// # Safety
/// `pool` is a live pool nothing else refers to.
unsafe fn keep(pool: usize) {
	// SAFETY: a live pool (caller); its array is preceded by its count.
	unsafe {
		let array = read::<usize>(pool + POOL_ARRAY);
		if array == 0 || read::<u32>(array - 4) as usize != SLOTS {
			return;
		}
		if CHECK.load(Relaxed) {
			let free = all_free(pool, array);
			let matched = free.is_ok();
			CHECKS.record(matched, || free.unwrap_err());
			if !matched {
				return;
			}
		}
		if ARRAYS
			.iter()
			.any(|place| place.compare_exchange(0, array, Release, Relaxed).is_ok())
		{
			write(pool + POOL_ARRAY, 0usize);
		}
	}
}

fn take_kept() -> Option<usize> {
	ARRAYS
		.iter()
		.find_map(|place| match place.swap(0, Acquire) {
			0 => None,
			array => Some(array),
		})
}

/// The pool constructor: a kept array when there is one, else the original.
/// A kept message still holding something (never seen) sends the array to
/// BYOND's destroy instead.
unsafe extern "C" fn construct(pool: usize, count: u32) {
	let taken = if count as usize == SLOTS {
		take_kept()
	} else {
		None
	};
	// SAFETY: BYOND's call on a pool being built; a kept array has `SLOTS`
	// messages and belongs to no pool, so only this thread uses it.
	unsafe {
		if let Some(array) = taken {
			let messages = (0..SLOTS).map(|index| array + index * MESSAGE_SIZE);
			if messages.clone().all(|message| holds_nothing(message)) {
				for (index, message) in messages.enumerate() {
					rebuild_message(message, pool, index);
				}
				write(pool + POOL_ARRAY, array);
				write(pool + POOL_FREE_HEAD, 0u32);
				write(pool + POOL_REFS, 1u32);
				REUSED.fetch_add(1, Relaxed);
				return;
			}
			let mut detached = [array, 0, 0];
			original_destroy()(detached.as_mut_ptr() as usize);
		}
		let original: ConstructFn = mem::transmute(ORIGINAL_CONSTRUCT.load(Relaxed));
		original(pool, count);
	}
}

/// The pool release: at the last reference, [`keep`] first.
unsafe extern "C" fn release(pool: usize) {
	// SAFETY: BYOND's call on a live pool; at 1 reference the caller's is the
	// last.
	unsafe {
		if read::<u32>(pool + POOL_REFS) == 1 {
			keep(pool);
		}
		let original: PoolFn = mem::transmute(ORIGINAL_RELEASE.load(Relaxed));
		original(pool);
	}
}

/// The array destroy, once its pool's last reference is gone: [`keep`] first.
unsafe extern "C" fn destroy(pool: usize) {
	// SAFETY: BYOND's call on a pool nothing refers to.
	unsafe {
		keep(pool);
		original_destroy()(pool);
	}
}

/// `BYOND_SPEEDUPS_MAP_MESSAGE_POOL_REUSE`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let mode = mode("BYOND_SPEEDUPS_MAP_MESSAGE_POOL_REUSE")?;
	if mode == Mode::Off {
		return Ok(());
	}
	ctx.checked_byond("map message pool reuse")?;
	let construct_at = ctx.resolve(SPEEDUPS_CATALOG, "message_pool_construct")?;
	let release_at = ctx.resolve(SPEEDUPS_CATALOG, "message_pool_release")?;
	let destroy_at = ctx.resolve(SPEEDUPS_CATALOG, "message_pool_destroy_array")?;
	let constant = operand(construct_at + CONSTRUCT_CONSTANT);
	// SAFETY: the address the constructor reads 8 bytes from.
	if unsafe { read::<u64>(constant) } != CONSTRUCT_CONSTANT_VALUE {
		return Err("message_pool_construct: unexpected message fields".to_owned());
	}
	for (entry, (je, mask), what) in [
		(release_at, RELEASE_NO_ARRAY, "message_pool_release"),
		(destroy_at, DESTROY_NO_ARRAY, "message_pool_destroy_array"),
	] {
		expect_mask(branch_target(entry + je), mask, what)?;
	}
	// the recipes matched the scanner's copy; these are the bytes the detours
	// move, read live
	expect_stock(
		construct_at,
		&CONSTRUCT_ENTRY,
		"message_pool_construct's entry",
	)?;
	expect_stock(release_at, &POOL_ENTRY, "message_pool_release's entry")?;
	expect_stock(
		destroy_at,
		&POOL_ENTRY,
		"message_pool_destroy_array's entry",
	)?;
	ctx.pin_library()?;
	CHECK.store(mode == Mode::Check, Relaxed);
	// the destroy first: the other two hooks call through its trampoline
	detour(
		destroy_at,
		destroy as *const () as usize,
		&ORIGINAL_DESTROY,
		"message_pool_destroy_array",
	)?;
	detour(
		release_at,
		release as *const () as usize,
		&ORIGINAL_RELEASE,
		"message_pool_release",
	)?;
	detour(
		construct_at,
		construct as *const () as usize,
		&ORIGINAL_CONSTRUCT,
		"message_pool_construct",
	)?;
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!(
		"map_message_pool_reuse={} {} map_message_pool_reuse_reused={}",
		u8::from(INSTALLED.load(Relaxed)),
		CHECKS.summary(),
		REUSED.load(Relaxed)
	)
}
