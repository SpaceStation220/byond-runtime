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

//! Ported from dmfast's `turfvar` (Linux, 8.2.1).
//!
//! A turf's changed vars live in 24-byte records hashed into buckets by cell
//! id, and a bucket's chain holds the same x, y on every z-level.
//! `turf_var_node_get_or_create` is the only function that links a record in,
//! and it links at the head, so every record made later in the round sits in
//! front of the station's and each `world.maxz++` rebuild reverses the chains.
//! The search loop at +0x24 is rewritten to remember the last link, so a miss
//! inserts at the tail. Lookups go by key and the heap census walks every
//! record, so what they return does not change.

use crate::code::{self, InstallCtx, expect_stock, write_code};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

/// Where the search loop starts, from the function's entry.
const LOOP: usize = 0x24;

/// `eax = *esi; while (eax && ebx != *eax) eax = eax->next`, with the bucket
/// slot in `esi` and the key in `ebx`.
#[rustfmt::skip]
const STOCK: [u8; 23] = [
	0x8B, 0x06, 0x85, 0xC0, 0x75, 0x0D, 0xEB, 0x1C, 0x8D, 0x74, 0x26, 0x00,
	0x8B, 0x40, 0x04, 0x85, 0xC0, 0x74, 0x11, 0x3B, 0x18, 0x75, 0xF5,
];

/// The same search, but `esi` follows along as the address of the link being
/// read. A miss leaves it on the chain's null tail link (or the bucket slot of
/// an empty chain), which is where the stock insert code at +0x48 stores the
/// new record. The jumps are fixed distances into the stock function: `jz` to
/// +0x48, `je` to +0x3B (its return).
#[rustfmt::skip]
const NEW: [u8; 23] = [
	0x8B, 0x06,             // mov eax,[esi]
	0x85, 0xC0,             // test eax,eax
	0x74, 0x1E,             // jz insert
	0x3B, 0x18,             // cmp ebx,[eax]
	0x74, 0x0D,             // je found
	0x8D, 0x70, 0x04,       // lea esi,[eax+4]
	0xEB, 0xF1,             // jmp the test
	0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
];

static INSTALLED: AtomicBool = AtomicBool::new(false);

/// `BYOND_SPEEDUPS_TURF_VAR_TAIL_INSERT`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	if !code::switch_on("BYOND_SPEEDUPS_TURF_VAR_TAIL_INSERT")? {
		return Ok(());
	}
	ctx.checked_byond("turf var tail insert")?;
	// the recipe matches the whole function, so the jump distances in `NEW`
	// hold
	let entry = ctx.resolve(SPEEDUPS_CATALOG, "turf_var_node_get_or_create")?;
	expect_stock(
		entry + LOOP,
		&STOCK,
		"turf_var_node_get_or_create's search loop",
	)?;
	// a reload would run this again on patched bytes and fail
	ctx.pin_library()?;
	write_code(entry + LOOP, &NEW)?;
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!("turf_var_tail_insert={}", u8::from(INSTALLED.load(Relaxed)))
}
