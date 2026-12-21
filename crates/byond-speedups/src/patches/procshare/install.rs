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

//! Target verification, initial table shrinking, and code patching for
//! `procshare`.

use super::{
	CHECK, DROPPED, GLOBALS, Globals, INSTALLED, LOAD, LOOKUP_SITE, MERGE, STOCK_LOOKUP,
	hooks::{lookup, merge_stub, shadows},
	tables::{FreeShared, Types, byond_entries, shrink, split_own},
};
use crate::code::{
	CALL, InstallCtx, Mode, StubPage, expect_stock, live, mode, operand, pinned_branch_sites,
	point_call_at, rel32_target, write_code, write_rel32_branch,
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use rustc_hash::FxHashMap;
use std::{mem, sync::atomic::Ordering::Relaxed};

/// In the builder: the type count, the types and the tables, each a global's
/// address; the `je` that skips an empty parent table; the merge call.
const BUILDER_GLOBALS: [usize; 3] = [0x0D, 0x24, 0x30];
const SKIP_EMPTY: usize = 0x151;
const SKIP_EMPTY_STOCK: [u8; 2] = [0x74, 0xC5];
const MERGE_CALL: usize = 0x155;
/// In the getter: the type count and the tables.
const GETTER_GLOBALS: [usize; 2] = [0x08, 0x0F];
/// From the getter's one call to the lookup call that follows it.
const GETTER_TO_LOOKUP: usize = 0x10;
/// In the teardown's loop over types: the types, the tables and the type count;
/// the `FreeShared` call; and `lea ebp,[eax+edi*8] ; cmp word [ebp+4],0`
/// (`eax` the tables, `edi` the type id), which becomes a call to a stub doing
/// the same plus the counter bump.
const TEARDOWN_GLOBALS: [usize; 3] = [0x0B, 0x16, 0x8C];
const FREE_SHARED_CALL: usize = 0x45;
const TEARDOWN_SITE: usize = 0x1D;
const TEARDOWN_STOCK: [u8; 8] = [0x8D, 0x2C, 0xF8, 0x66, 0x83, 0x7D, 0x04, 0x00];

/// `BYOND_SPEEDUPS_PROCSHARE`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	const PATCH: &str = "procshare";
	let mode = mode("BYOND_SPEEDUPS_PROCSHARE")?;
	if mode == Mode::Off {
		return Ok(());
	}
	let (module, _) = ctx.checked_byond(PATCH)?;
	let builder = ctx.resolve(SPEEDUPS_CATALOG, "build_type_proc_name_map")?;
	let getter = ctx.resolve(SPEEDUPS_CATALOG, "get_type_proc_name_map")?;
	let teardown = ctx.resolve(SPEEDUPS_CATALOG, "world_free_tables_type_loop")?;
	let stock = ctx.resolve(SPEEDUPS_CATALOG, "lookup_proc_id_in_name_map")?;

	let [count, types, tables] = BUILDER_GLOBALS.map(|offset| operand(builder + offset));
	if GETTER_GLOBALS.map(|offset| operand(getter + offset)) != [count, tables]
		|| TEARDOWN_GLOBALS.map(|offset| operand(teardown + offset)) != [types, tables, count]
	{
		return Err(format!(
			"{PATCH}: the builder, getter and teardown do not use the same tables"
		));
	}
	let site = pinned_branch_sites(module, CALL, getter, 1, "procshare's table getter")?[0]
		+ GETTER_TO_LOOKUP;
	if live(site, 1)[0] != CALL || rel32_target(site) != stock {
		return Err(format!(
			"{PATCH}: the lookup call at {site:#x} after the table getter is not BYOND's stock \
			 code (already patched by something else?)"
		));
	}
	expect_stock(
		builder + SKIP_EMPTY,
		&SKIP_EMPTY_STOCK,
		"procshare's empty table skip",
	)?;
	expect_stock(builder + MERGE_CALL, &[CALL], "procshare's merge call")?;
	expect_stock(
		teardown + TEARDOWN_SITE,
		&TEARDOWN_STOCK,
		"procshare's teardown site",
	)?;
	ctx.pin_library()?;

	let _ = GLOBALS.set(Globals {
		tables,
		types,
		count,
	});
	STOCK_LOOKUP.store(stock, Relaxed);
	MERGE.store(rel32_target(builder + MERGE_CALL), Relaxed);
	CHECK.store(mode == Mode::Check, Relaxed);

	let mut page = StubPage::new()?;
	let stub = page.push_code(&[
		&TEARDOWN_STOCK[..3],
		// lock inc dword [LOAD]
		&[0xF0, 0xFF, 0x05],
		&(LOAD.as_ptr() as u32).to_le_bytes(),
		&TEARDOWN_STOCK[3..],
		&[0xC3],
	]);
	page.finish()?;

	// The lookup moves before any table shrinks: it answers whole and shrunk
	// tables alike, so every state in between is right.
	point_call_at(site, lookup as *const () as usize)?;
	LOOKUP_SITE.store(site, Relaxed);
	// SAFETY: every table is built (the world has loaded), and nothing else
	// runs BYOND code while DM waits on this init.
	unsafe {
		let free_shared: FreeShared = mem::transmute(rel32_target(teardown + FREE_SHARED_CALL));
		let types = Types::now();
		let mut shadow_tables = FxHashMap::default();
		for ty in 0..types.count {
			let table = &mut *types.tables.add(ty);
			if table.built == 0 || types.parent(ty) >= types.count {
				continue;
			}
			if mode == Mode::Check {
				let (own, inherited) = split_own(types, ty, table.entries(), byond_entries);
				DROPPED.fetch_add(inherited.len() as u64, Relaxed);
				shadow_tables.insert(ty, own);
			} else {
				DROPPED.fetch_add(shrink(types, ty, table, free_shared) as u64, Relaxed);
			}
		}
		if mode == Mode::Check {
			shadows().as_mut().expect("filled by shadows()").tables = shadow_tables;
		}
	}
	write_code(builder + SKIP_EMPTY, &[0x66, 0x90])?;
	point_call_at(builder + MERGE_CALL, merge_stub as *const () as usize)?;
	write_rel32_branch(teardown + TEARDOWN_SITE, CALL, stub, TEARDOWN_STOCK.len())?;
	INSTALLED.store(true, Relaxed);
	Ok(())
}
