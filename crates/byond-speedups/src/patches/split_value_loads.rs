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

//! Ported from dmfast's `argload` and `getvar` (Linux, 8.2.1).
//!
//! GCC made five hot functions read their Value argument with one 8-byte
//! load, right after every caller wrote it as two 4-byte halves. The CPU
//! cannot forward two small stores into one big load, so each call waits for
//! the stores to reach the cache. These patches read the halves separately,
//! leaving the same registers behind.
//!
//! - `inc_ref_count`, `dec_ref_count`, `get_variable`: their bytes stay (our
//!   recipes and auxtools find them by those bytes). A stub copies the
//!   prologue, does the split loads and jumps back past the old ones, and every
//!   `call` to the function is pointed at it.
//! - `value_slot_assign` and `get_instance_var`: rewritten in place.
//!
//! The one call to `dec_ref_count` inside the `ByondValue_DecRef` export stays
//! stock: a DLL that loads later scans a copy of BYOND with our writes in it,
//! and its `dec_ref_count` recipe follows exactly that call.

use crate::code::{
	self, CALL, InstallCtx, JMP, StubPage, expect_stock, live, point_call_at, rel32, rel32_target,
	write_code, write_rel32_branch,
};
use byond_catalog::linux::{AUXTOOLS_CATALOG, SPEEDUPS_CATALOG};
use byond_scan::Module;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// `push ebp ; mov ebp,esp ; push esi ; push ebx ; sub esp,20h`, then
/// `movq xmm1,[ebp+8] ; movdqa xmm0,xmm1 ; movd ecx,xmm1 ; psrlq xmm0,32 ;
/// movd eax,xmm0`. Execution goes on at +30.
#[rustfmt::skip]
const INC_STOCK: [u8; 30] = [
	0x55, 0x89, 0xE5, 0x56, 0x53, 0x83, 0xEC, 0x20,
	0xF3, 0x0F, 0x7E, 0x4D, 0x08, 0x66, 0x0F, 0x6F, 0xC1, 0x66, 0x0F, 0x7E, 0xC9,
	0x66, 0x0F, 0x73, 0xD0, 0x20, 0x66, 0x0F, 0x7E, 0xC0,
];
/// The same, with the high half going to `ebx` (`movd ebx,xmm0`).
#[rustfmt::skip]
const DEC_STOCK: [u8; 30] = [
	0x55, 0x89, 0xE5, 0x56, 0x53, 0x83, 0xEC, 0x20,
	0xF3, 0x0F, 0x7E, 0x4D, 0x08, 0x66, 0x0F, 0x6F, 0xC1, 0x66, 0x0F, 0x7E, 0xC9,
	0x66, 0x0F, 0x73, 0xD0, 0x20, 0x66, 0x0F, 0x7E, 0xC3,
];
const REFCOUNT_PROLOGUE: usize = 8;

/// `push ebp ; mov ebp,esp ; push edi ; push esi ; push ebx ; sub esp,5Ch`,
/// then `movq xmm1,[ebp+0Ch] ; mov esi,[ebp+8] ; mov ebx,[ebp+14h] ;
/// movdqa xmm0,xmm1 ; movd edx,xmm1 ; psrlq xmm0,32`. Goes on at +33.
#[rustfmt::skip]
const GET_VARIABLE_STOCK: [u8; 33] = [
	0x55, 0x89, 0xE5, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x5C,
	0xF3, 0x0F, 0x7E, 0x4D, 0x0C, 0x8B, 0x75, 0x08, 0x8B, 0x5D, 0x14,
	0x66, 0x0F, 0x6F, 0xC1, 0x66, 0x0F, 0x7E, 0xCA, 0x66, 0x0F, 0x73, 0xD0, 0x20,
];
const GET_VARIABLE_PROLOGUE: usize = 9;
#[rustfmt::skip]
const GET_VARIABLE_LOADS: [u8; 24] = [
	0x8B, 0x55, 0x0C,             // mov edx,[ebp+0Ch]
	0x66, 0x0F, 0x6E, 0x4D, 0x0C, // movd xmm1,[ebp+0Ch]
	0x66, 0x0F, 0x6E, 0x45, 0x10, // movd xmm0,[ebp+10h]
	0x66, 0x0F, 0x62, 0xC8,       // punpckldq xmm1,xmm0
	0x8B, 0x75, 0x08,             // mov esi,[ebp+8]
	0x8B, 0x5D, 0x14,             // mov ebx,[ebp+14h]
	0x90,
];

/// `value_slot_assign` up to its `call inc_ref_count` at +32. From +7:
/// `movq xmm0,[esp+34h] ; movq xmm1,[eax] ; movq [eax],xmm0 ; movq [esp],xmm0 ;
/// movq [esp+18h],xmm1`.
#[rustfmt::skip]
const ASSIGN_HEAD: [u8; 32] = [
	0x83, 0xEC, 0x2C, 0x8B, 0x44, 0x24, 0x30,
	0xF3, 0x0F, 0x7E, 0x44, 0x24, 0x34, 0xF3, 0x0F, 0x7E, 0x08, 0x66, 0x0F, 0xD6, 0x00,
	0x66, 0x0F, 0xD6, 0x04, 0x24, 0x66, 0x0F, 0xD6, 0x4C, 0x24, 0x18,
];
/// After the call: `movq xmm1,[esp+18h] ; movq [esp+30h],xmm1 ; add esp,2Ch`,
/// then the `jmp dec_ref_count` at +52.
#[rustfmt::skip]
const ASSIGN_TAIL: [u8; 15] = [
	0xF3, 0x0F, 0x7E, 0x4C, 0x24, 0x18, 0x66, 0x0F, 0xD6, 0x4C, 0x24, 0x30,
	0x83, 0xC4, 0x2C,
];
const ASSIGN_CALL: usize = 32;
const ASSIGN_JMP: usize = 52;
const ASSIGN_REWRITE: usize = 7;

/// `get_instance_var` up to its first call at +30. From +7:
/// `movq xmm0,[esp+5Ch] ; mov ebx,[esp+58h] ; movaps [esp+8],xmm0 ;
/// push [esp+0Ch] ; push [esp+0Ch]`.
#[rustfmt::skip]
const VAR_READ_STOCK: [u8; 30] = [
	0x55, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x44,
	0xF3, 0x0F, 0x7E, 0x44, 0x24, 0x5C, 0x8B, 0x5C, 0x24, 0x58, 0x0F, 0x29, 0x44, 0x24, 0x08,
	0xFF, 0x74, 0x24, 0x0C, 0xFF, 0x74, 0x24, 0x0C,
];
const VAR_READ_REWRITE: usize = 7;
const VAR_READ_BACK: usize = 30;
/// The same results with dword and word loads (SSE2 has no dword insert):
/// xmm0 = the Value with its upper half zero, ebx = out, the 16-byte copy at
/// [esp+8], then the two halves pushed from the argument itself. Only the low
/// 8 bytes of the copy are ever read.
#[rustfmt::skip]
const VAR_READ_LOADS: [u8; 37] = [
	0x66, 0x0F, 0x6E, 0x44, 0x24, 0x5C,       // movd xmm0,[esp+5Ch]
	0x66, 0x0F, 0xC4, 0x44, 0x24, 0x60, 0x02, // pinsrw xmm0,[esp+60h],2
	0x66, 0x0F, 0xC4, 0x44, 0x24, 0x62, 0x03, // pinsrw xmm0,[esp+62h],3
	0x8B, 0x5C, 0x24, 0x58,                   // mov ebx,[esp+58h]
	0x0F, 0x29, 0x44, 0x24, 0x08,             // movaps [esp+8],xmm0
	0xFF, 0x74, 0x24, 0x60,                   // push [esp+60h] (the high half)
	0xFF, 0x74, 0x24, 0x60,                   // push [esp+60h] (now the low half)
];

/// Raw `E8` scan counts per checked build. IDA's call xrefs are the same sets.
const INC_CALLS: usize = 324;
const GET_VARIABLE_CALLS: usize = 61;

fn dec_calls(build: u32) -> usize {
	match build {
		1694 => 804,
		_ => 803,
	}
}

/// How far into `ByondValue_DecRef` its call of `dec_ref_count` sits (+0x11C).
const DECREF_EXPORT_SPAN: usize = 0x400;

static INC_REDIRECTED: AtomicUsize = AtomicUsize::new(0);
static DEC_REDIRECTED: AtomicUsize = AtomicUsize::new(0);
static GET_VARIABLE_REDIRECTED: AtomicUsize = AtomicUsize::new(0);
/// Call sites somebody else had already changed, left alone.
static SKIPPED: AtomicUsize = AtomicUsize::new(0);
/// (stock entry, its split-load stub)
static FAST_ENTRIES: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

/// The split-load stub for a stock `inc_ref_count`, `dec_ref_count` or
/// `get_variable` entry, once its patch is in.
pub fn fast_entry(stock: usize) -> Option<usize> {
	FAST_ENTRIES
		.lock()
		.iter()
		.find(|(entry, _)| *entry == stock)
		.map(|(_, fast)| *fast)
}

fn add_fast_entry(stock: usize, fast: usize) {
	FAST_ENTRIES.lock().push((stock, fast));
}

/// `mov ecx,[ebp+8] ; mov hi,[ebp+0Ch] ; movd xmm1,ecx ; movd xmm0,hi ;
/// punpckldq xmm1,xmm0 ; nop4`: ecx = lo, `hi` = hi, xmm1 = lo|hi<<32 and
/// xmm0 = hi, as stock leaves them, no flags touched. `hi` is a register
/// number: 0 for eax, 3 for ebx.
fn refcount_loads(hi: u8) -> [u8; 22] {
	#[rustfmt::skip]
	let bytes = [
		0x8B, 0x4D, 0x08,
		0x8B, 0x45 | hi << 3, 0x0C,
		0x66, 0x0F, 0x6E, 0xC9,
		0x66, 0x0F, 0x6E, 0xC0 | hi,
		0x66, 0x0F, 0x62, 0xC8,
		0x0F, 0x1F, 0x40, 0x00,
	];
	bytes
}

/// `value_slot_assign` from +7 to its tail: the new value moves through
/// ecx/edx and the old one goes straight into the argument slot the tail jump
/// hands `dec_ref_count`, so both calls' loads get forwarded stores. The call
/// is now at +37, returning to +42 (42 bytes).
fn assign_rewrite(site: usize, fast_inc: usize) -> [u8; 42] {
	#[rustfmt::skip]
	const MOVES: [u8; 30] = [
		0x8B, 0x4C, 0x24, 0x34,             // mov ecx,[esp+34h]
		0x8B, 0x54, 0x24, 0x38,             // mov edx,[esp+38h]
		0xF3, 0x0F, 0x7E, 0x08,             // movq xmm1,[eax]
		0x89, 0x08,                         // mov [eax],ecx
		0x89, 0x50, 0x04,                   // mov [eax+4],edx
		0x89, 0x0C, 0x24,                   // mov [esp],ecx
		0x89, 0x54, 0x24, 0x04,             // mov [esp+4],edx
		0x66, 0x0F, 0xD6, 0x4C, 0x24, 0x30, // movq [esp+30h],xmm1
	];
	let call = site + MOVES.len();
	let mut bytes = [0; 42];
	bytes[..30].copy_from_slice(&MOVES);
	bytes[30] = CALL;
	bytes[31..35].copy_from_slice(&rel32(call, fast_inc));
	bytes[35..].copy_from_slice(&[0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00]);
	bytes
}

fn pinned_call_sites(
	module: &Module,
	target: usize,
	pinned: usize,
	what: &str,
) -> Result<Vec<usize>, String> {
	code::pinned_branch_sites(module, CALL, target, pinned, what)
}

/// Points each site still calling `from` at `to`, counting into `moved` as it
/// goes so the stats stay true if a write fails halfway. A site whose live
/// bytes changed since the copy was taken is skipped.
fn redirect(sites: &[usize], from: usize, to: usize, moved: &AtomicUsize) -> Result<(), String> {
	for &site in sites {
		if live(site, 1) != [CALL] || rel32_target(site) != from {
			SKIPPED.fetch_add(1, Relaxed);
			continue;
		}
		point_call_at(site, to)?;
		moved.fetch_add(1, Relaxed);
	}
	Ok(())
}

/// `BYOND_SPEEDUPS_REFCOUNT_SPLIT_LOADS`: `inc_ref_count`, `dec_ref_count`
/// and `value_slot_assign`.
pub fn install_refcount(ctx: &InstallCtx) -> Result<(), String> {
	const PATCH: &str = "refcount split loads";
	if !code::switch_on("BYOND_SPEEDUPS_REFCOUNT_SPLIT_LOADS")? {
		return Ok(());
	}
	let (module, build) = ctx.checked_byond(PATCH)?;
	let inc = ctx.resolve(AUXTOOLS_CATALOG, "inc_ref_count")?;
	let dec = ctx.resolve(AUXTOOLS_CATALOG, "dec_ref_count")?;
	let assign = ctx.resolve(SPEEDUPS_CATALOG, "value_slot_assign")?;
	let decref_export = module
		.find_export(c"ByondValue_DecRef")
		.ok_or("ByondValue_DecRef is not exported")?;

	expect_stock(inc, &INC_STOCK, "inc_ref_count")?;
	expect_stock(dec, &DEC_STOCK, "dec_ref_count")?;
	expect_stock(assign, &ASSIGN_HEAD, "value_slot_assign")?;
	expect_stock(assign + ASSIGN_CALL + 5, &ASSIGN_TAIL, "value_slot_assign")?;
	if live(assign + ASSIGN_CALL, 1) != [CALL]
		|| rel32_target(assign + ASSIGN_CALL) != inc
		|| live(assign + ASSIGN_JMP, 1) != [JMP]
		|| rel32_target(assign + ASSIGN_JMP) != dec
	{
		return Err(format!(
			"{PATCH}: value_slot_assign does not call inc_ref_count and jump to dec_ref_count"
		));
	}
	let inc_sites = pinned_call_sites(module, inc, INC_CALLS, "inc_ref_count")?;
	let dec_sites = pinned_call_sites(module, dec, dec_calls(build), "dec_ref_count")?;
	ctx.pin_library()?;

	let mut page = StubPage::new()?;
	let fast_inc = page.push(
		&[&INC_STOCK[..REFCOUNT_PROLOGUE], &refcount_loads(0)],
		inc + INC_STOCK.len(),
	);
	let fast_dec = page.push(
		&[&DEC_STOCK[..REFCOUNT_PROLOGUE], &refcount_loads(3)],
		dec + DEC_STOCK.len(),
	);
	page.finish()?;

	// Each write below is correct on its own, so a failure halfway leaves
	// working code behind.
	let assign_call = assign + ASSIGN_CALL;
	let inc_sites: Vec<usize> = inc_sites
		.into_iter()
		.filter(|&site| site != assign_call)
		.collect();
	let dec_sites: Vec<usize> = dec_sites
		.into_iter()
		.filter(|site| !(decref_export..decref_export + DECREF_EXPORT_SPAN).contains(site))
		.collect();
	write_code(
		assign + ASSIGN_REWRITE,
		&assign_rewrite(assign + ASSIGN_REWRITE, fast_inc),
	)?;
	point_call_at(assign + ASSIGN_JMP, fast_dec)?;
	add_fast_entry(inc, fast_inc);
	add_fast_entry(dec, fast_dec);
	redirect(&inc_sites, inc, fast_inc, &INC_REDIRECTED)?;
	redirect(&dec_sites, dec, fast_dec, &DEC_REDIRECTED)?;
	Ok(())
}

/// `BYOND_SPEEDUPS_VAR_READ_SPLIT_LOADS`: `get_variable` and
/// `get_instance_var`.
pub fn install_var_read(ctx: &InstallCtx) -> Result<(), String> {
	const PATCH: &str = "var read split loads";
	if !code::switch_on("BYOND_SPEEDUPS_VAR_READ_SPLIT_LOADS")? {
		return Ok(());
	}
	let (module, _) = ctx.checked_byond(PATCH)?;
	let get_variable = ctx.resolve(AUXTOOLS_CATALOG, "get_variable")?;
	let read = ctx.resolve(SPEEDUPS_CATALOG, "get_instance_var")?;

	expect_stock(get_variable, &GET_VARIABLE_STOCK, "get_variable")?;
	expect_stock(read, &VAR_READ_STOCK, "get_instance_var")?;
	if live(read + VAR_READ_BACK, 1) != [CALL] {
		return Err(format!(
			"{PATCH}: get_instance_var has no call at +{VAR_READ_BACK}"
		));
	}
	let sites = pinned_call_sites(module, get_variable, GET_VARIABLE_CALLS, "get_variable")?;
	ctx.pin_library()?;

	let mut page = StubPage::new()?;
	let fast_get_variable = page.push(
		&[
			&GET_VARIABLE_STOCK[..GET_VARIABLE_PROLOGUE],
			&GET_VARIABLE_LOADS,
		],
		get_variable + GET_VARIABLE_STOCK.len(),
	);
	let var_read = page.push(&[&VAR_READ_LOADS], read + VAR_READ_BACK);
	page.finish()?;

	// `jmp var_read`, then NOPs up to the call nothing jumps into
	write_rel32_branch(
		read + VAR_READ_REWRITE,
		JMP,
		var_read,
		VAR_READ_BACK - VAR_READ_REWRITE,
	)?;
	add_fast_entry(get_variable, fast_get_variable);
	redirect(
		&sites,
		get_variable,
		fast_get_variable,
		&GET_VARIABLE_REDIRECTED,
	)?;
	Ok(())
}

/// The `key=value` pairs for `byond_speedups_stats`.
pub fn summary() -> String {
	format!(
		"refcount_split_loads_inc_calls={} refcount_split_loads_dec_calls={} \
		 var_read_split_loads_calls={} skipped_calls={}",
		INC_REDIRECTED.load(Relaxed),
		DEC_REDIRECTED.load(Relaxed),
		GET_VARIABLE_REDIRECTED.load(Relaxed),
		SKIPPED.load(Relaxed),
	)
}

#[cfg(test)]
mod tests {
	use super::dec_calls;

	#[test]
	fn dec_calls_matches_checked_builds() {
		assert_eq!(dec_calls(1687), 803);
		assert_eq!(dec_calls(1694), 804);
	}
}
