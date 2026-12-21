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

//! Stub page assembly, detour setup, and jump patching for `loc_list_index`.

use super::{
	CHECK, ENABLED, EXITS, ORIGINAL, SMALL, TRACKED, append_tracked, scan_entry,
	sites::{SITES, check_site},
};
use crate::code::{
	InstallCtx, JMP, Mode, StubPage, detour, expect_stock, mode, rel32, write_rel32_branch,
};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use std::sync::atomic::Ordering::Relaxed;

/// `push edi; push esi; push ebx; sub esp, 10h`, which the detour moves.
const APPEND_ENTRY: [u8; 6] = [0x57, 0x56, 0x53, 0x83, 0xEC, 0x10];

/// `BYOND_SPEEDUPS_LOC_LIST_INDEX`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	let mode = mode("BYOND_SPEEDUPS_LOC_LIST_INDEX")?;
	if mode == Mode::Off {
		return Ok(());
	}
	ctx.checked_byond("view list index")?;
	let append = ctx.resolve(SPEEDUPS_CATALOG, "add_to_loc_list")?;
	expect_stock(append, &APPEND_ENTRY, "add_to_loc_list's entry")?;
	let checked = SITES
		.iter()
		.map(|site| check_site(ctx, site, append))
		.collect::<Result<Vec<_>, _>>()?;
	ctx.pin_library()?;

	let mut page = StubPage::new()?;
	// mov eax, [esp+0Ch]; cmp eax, [TRACKED]; je +6; jmp [ORIGINAL];
	// jmp append_tracked
	let tracked = (TRACKED.as_ptr() as u32).to_le_bytes();
	let original = (ORIGINAL.as_ptr() as u32).to_le_bytes();
	let filter = page.push(
		&[
			&[0x8B, 0x44, 0x24, 0x0C, 0x3B, 0x05],
			&tracked,
			&[0x74, 0x06, 0xFF, 0x25],
			&original,
		],
		append_tracked as *const () as usize,
	);
	// cmp COUNT, SMALL; jb L; push site; jmp scan_entry
	let stubs: Vec<usize> = SITES
		.iter()
		.zip(&checked)
		.enumerate()
		.map(|(number, (site, &(l, _, _)))| {
			let start =
				page.push_code(&[&[0x81, 0xF8 | site.count.number()], &SMALL.to_le_bytes()]);
			page.push(
				&[&[0x0F, 0x82], &rel32(start + 7, l), &[0x6A, number as u8]],
				scan_entry as *const () as usize,
			);
			start
		})
		.collect();
	page.finish()?;

	EXITS
		.set(std::array::from_fn(|number| {
			let (_, found, missing) = checked[number];
			(found, missing)
		}))
		.map_err(|_| "view list index installed twice".to_owned())?;
	CHECK.store(mode == Mode::Check, Relaxed);
	detour(append, filter, &ORIGINAL, "add_to_loc_list")?;
	for ((site, &(l, _, _)), stub) in SITES.iter().zip(&checked).zip(stubs) {
		write_rel32_branch(l - site.jump, JMP, stub, 5)?;
	}
	ENABLED.store(true, Relaxed);
	Ok(())
}
