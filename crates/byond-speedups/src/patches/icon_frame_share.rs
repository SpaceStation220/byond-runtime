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

//! Ported from dmfast's `iconcopy` (Linux, 8.2.1).
//!
//! `DMGraphic::operator=` copies an icon's frames one by one. Each new frame
//! gets `DMFrameBase()`, which makes a pixel holder with a zeroed buffer of the
//! world's icon size, and then at once drops that holder (free, delete) to
//! share the source frame's. The constructor writes nothing else that lives:
//! the frame fields it sets (+4, +8, +10h) are copied over from the source
//! right after. So the constructor call and the holder compare are rewritten
//! in place to jump straight to the loop's own "share the source's holder"
//! block. Every frame ends up as stock leaves it, with no call and no stub.

use crate::code::{self, InstallCtx, expect_mask, write_code};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

/// Where the rewrite starts, from the loop's share block.
const REWRITE: usize = 0x5B;

/// `mov [esp],ebx ; call DMFrameBase() ; add esp,10h ; cmp esi,ebx ; jz ;
/// copy +14h..+1Ch from esi's frame to ebx's ; cmp ebx,esi ; jz`. Then come
/// the drop of the new holder and a jump to the share block.
const STOCK: &str = "89 1C 24 E8 ?? ?? ?? ?? 83 C4 10 39 DE 74 BB D9 46 1C F3 0F 7E 46 14 66 0F \
                     D6 43 14 D9 5B 1C 39 F3 74 A7";

/// The same `+14h..+1Ch` copy, byte for byte (its x87 round trip included),
/// then the share block at +0: `[ebx] = [esi]`, count +1, copy +8, +4, +10h
/// and maybe +0Ch, store the frame, next. `ebx` is fresh from `new`, so the
/// two `jz`s never ran.
#[rustfmt::skip]
const NEW: [u8; 35] = [
	0x83, 0xC4, 0x10,             // add esp,10h
	0xD9, 0x46, 0x1C,             // fld dword [esi+1Ch]
	0xF3, 0x0F, 0x7E, 0x46, 0x14, // movq xmm0,[esi+14h]
	0x66, 0x0F, 0xD6, 0x43, 0x14, // movq [ebx+14h],xmm0
	0xD9, 0x5B, 0x1C,             // fstp dword [ebx+1Ch]
	0xEB, 0x90,                   // jmp share block (+0x70 -> +0)
	0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
];

static INSTALLED: AtomicBool = AtomicBool::new(false);

/// `BYOND_SPEEDUPS_ICON_FRAME_SHARE`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	if !code::switch_on("BYOND_SPEEDUPS_ICON_FRAME_SHARE")? {
		return Ok(());
	}
	ctx.checked_byond("icon frame share")?;
	// the recipe matches the whole loop body, so the jump back to +0 holds
	let share = ctx.resolve(SPEEDUPS_CATALOG, "dmgraphic_assign_frame_loop")?;
	expect_mask(
		share + REWRITE,
		STOCK,
		"DMGraphic::operator='s frame constructor call",
	)?;
	// nothing points into this library, but a reload would run this again on
	// patched bytes and fail
	ctx.pin_library()?;
	write_code(share + REWRITE, &NEW)?;
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!("icon_frame_share={}", u8::from(INSTALLED.load(Relaxed)))
}
