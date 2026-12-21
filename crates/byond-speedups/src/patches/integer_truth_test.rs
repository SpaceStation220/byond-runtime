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

//! Ported from dmfast's `truth` (Linux, 8.2.1).
//!
//! Truth tests on a number (`if(x)`, `x ? a : b`, `!x`) go through
//! `value_is_true` or `value_is_false`, which load the float onto the x87
//! stack to compare it with zero. A number is false exactly when it is +0 or
//! -0, and NaN is true either way, so `bits & 0x7FFFFFFF` gives the same
//! answer. Each function's number branch at +0x40 is rewritten in place.
//! Callers read only `al`.

use crate::code::{self, InstallCtx, expect_stock, write_code};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

/// Where each function's number branch starts.
const NUMBER: usize = 0x40;

/// `value_is_true`'s number branch: `mov [esp],eax ; fld dword [esp] ;
/// mov edx,1 ; fldz ; fucomip st,st1 ; fstp st0 ; setp al ; cmovne eax,edx ;
/// add esp,4 ; ret`.
#[rustfmt::skip]
const TRUE_STOCK: [u8; 27] = [
	0x89, 0x04, 0x24, 0xD9, 0x04, 0x24, 0xBA, 0x01, 0x00, 0x00, 0x00, 0xD9, 0xEE,
	0xDF, 0xE9, 0xDD, 0xD8, 0x0F, 0x9A, 0xC0, 0x0F, 0x45, 0xC2, 0x83, 0xC4, 0x04, 0xC3,
];
#[rustfmt::skip]
const TRUE_NEW: [u8; 27] = [
	0x25, 0xFF, 0xFF, 0xFF, 0x7F, // and eax,7FFFFFFFh
	0x0F, 0x95, 0xC0,             // setne al
	0x0F, 0xB6, 0xC0,             // movzx eax,al
	0x83, 0xC4, 0x04,             // add esp,4
	0xC3,                         // ret
	0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
];

/// `value_is_false`'s number branch, the number in `ecx`: `fldz ;
/// mov [esp],ecx ; fld dword [esp] ; fucomip st,st1 ; fstp st0`, then three
/// jumps back into the function's shared returns.
#[rustfmt::skip]
const FALSE_STOCK: [u8; 23] = [
	0xD9, 0xEE, 0x89, 0x0C, 0x24, 0xD9, 0x04, 0x24, 0xDF, 0xE9, 0xDD, 0xD8,
	0x7A, 0xCB, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x74, 0xE0, 0xEB, 0xC2,
];
#[rustfmt::skip]
const FALSE_NEW: [u8; 23] = [
	0x31, 0xC0,                         // xor eax,eax
	0xF7, 0xC1, 0xFF, 0xFF, 0xFF, 0x7F, // test ecx,7FFFFFFFh
	0x0F, 0x94, 0xC0,                   // sete al
	0x83, 0xC4, 0x04,                   // add esp,4
	0xC3,                               // ret
	0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
];

static INSTALLED: AtomicBool = AtomicBool::new(false);

/// `BYOND_SPEEDUPS_INTEGER_TRUTH_TEST`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	if !code::switch_on("BYOND_SPEEDUPS_INTEGER_TRUTH_TEST")? {
		return Ok(());
	}
	ctx.checked_byond("integer truth test")?;
	// the recipes match the whole function with no wildcards
	let is_true = ctx.resolve(SPEEDUPS_CATALOG, "value_is_true")? + NUMBER;
	let is_false = ctx.resolve(SPEEDUPS_CATALOG, "value_is_false")? + NUMBER;
	expect_stock(is_true, &TRUE_STOCK, "value_is_true's number branch")?;
	expect_stock(is_false, &FALSE_STOCK, "value_is_false's number branch")?;
	// nothing points into this library, but a reload would run this again on
	// patched bytes and fail
	ctx.pin_library()?;
	write_code(is_true, &TRUE_NEW)?;
	write_code(is_false, &FALSE_NEW)?;
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!("integer_truth_test={}", u8::from(INSTALLED.load(Relaxed)))
}
