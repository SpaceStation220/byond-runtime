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

//! A rewrite of dmfast's `hubsock`, which also guards the seven link kills
//! dmfast leaves alone.
//!
//! The socket library keeps one callback per socket number. A link connecting
//! to the hub remembers its socket's number at `+0x530` until the connect is
//! done. A player link holding a stale copy of the same number can overwrite or
//! remove that callback, so the hub link never hears back, and later closes
//! the number when it belongs to some other player.
//!
//! - `RegisterSocketCallback` gets a detour: nothing but the connect adapter
//!   may register over a pending connect.
//! - The eight `CloseSocket([link+0x530])` / `KillSocket([link+0x530])` calls
//!   in link code go through a stub that only closes a pending connect whose
//!   owner is that link.

use crate::{
	byond::read,
	code::{
		InstallCtx, branch_target, detour, expect_mask, operand, point_call_at, rel32_target,
		switch_on,
	},
};
use byond_scan::{Module, Signature, SignatureTreatment};
use std::{
	arch::naked_asm,
	ffi::CStr,
	mem,
	sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
};

/// `RegisterSocketCallback` from its entry through the table search: entry
/// pointers at `this+8`, count at `this+0xC`, an entry's socket at `+0`.
const REGISTER_HEAD: &str = "55 57 56 53 83 EC 1C 8B 4C 24 3C 8B 44 24 38 8B 54 24 40 8B 7C 24 30 \
                             89 0C 24 8B 4C 24 44 89 44 24 04 8B 5C 24 34 89 54 24 08 89 4C 24 0C \
                             84 C0 75 09 83 FB FF 0F 8D A5 00 00 00 8B 57 0C 8B 4F 08 31 C0 85 D2 \
                             0F 8E E6 00 00 00 8D 74 26 00 90 8B 34 81 85 F6 74 08 3B 1E 0F 84 91 \
                             00 00 00";
/// The `je` to the overwrite of an existing entry.
const REGISTER_FOUND: usize = 0x59;
/// The overwrite: mode at `+0x10`, callback at `+4`, data at `+0xC`. dmfast's
/// `hubsock` jumps out of here, so a match also means it is not installed.
const REGISTER_OVERWRITE: &str =
	"0F B6 44 24 04 88 46 10 8B 44 24 08 89 46 04 8B 44 24 0C 89 46 0C";

/// `OpenClientSocket` filling the `{callback, context}` pair and registering
/// it with the adapter: `mov [eax+4],edi ; mov [eax],ecx ; ... ; push adapter ;
/// push name ; push 8 ; push ebx ; push this ; call RegisterSocketCallback`.
const OPEN_REGISTER: usize = 0x124;
const OPEN_REGISTER_MASK: &str =
	"89 78 04 89 08 5A 59 50 68 ?? ?? ?? ?? FF B4 24 C8 00 00 00 6A 08 53 FF B4 24 CC 00 00 00 E8";
const OPEN_ADAPTER: usize = 9;
const OPEN_CALL: usize = 30;

/// Every close or kill of a link's remembered number: `mov eax,[ebx+530h] ;
/// cmp eax,-1 ; je ; sub esp,8 ; push eax ; push socklib ; call`.
const SITE_MASK: &str = "8B 83 30 05 00 00 83 F8 FF 74 ?? 83 EC 08 50 68 ?? ?? ?? ?? E8";
const SITE_SOCKLIB: usize = 16;
const SITE_CALL: usize = 20;
/// One close (the 60 second timer in `link_close`) and seven kills (`link_kill`
/// and six inlined copies of it).
const CLOSE_SITES: usize = 1;
const KILL_SITES: usize = 7;

/// Socket library: the entry pointer array and its length.
const TABLE: usize = 0x08;
const TABLE_LEN: usize = 0x0C;
/// Entry: its socket number, callback and data.
const ENTRY_SOCKET: usize = 0x00;
const ENTRY_CALLBACK: usize = 0x04;
const ENTRY_DATA: usize = 0x0C;
/// The adapter's data: the user callback, then the user context (the link).
const PAIR_CONTEXT: usize = 0x04;

static ORIGINAL_REGISTER: AtomicUsize = AtomicUsize::new(0);
static ADAPTER: AtomicUsize = AtomicUsize::new(0);
static CLOSE: AtomicUsize = AtomicUsize::new(0);
static KILL: AtomicUsize = AtomicUsize::new(0);
static SITES: AtomicUsize = AtomicUsize::new(0);
static INSTALLED: AtomicBool = AtomicBool::new(false);
static REGISTERS_REFUSED: AtomicU64 = AtomicU64::new(0);
static CLOSES_SKIPPED: AtomicU64 = AtomicU64::new(0);

type RegisterFn = extern "C" fn(usize, i32, u32, usize, usize, usize);
type CloseFn = extern "C" fn(usize, i32);

/// The data of the pending connect on `socket`, if there is one: the first
/// entry for that number has the adapter as its callback.
///
/// # Safety
/// `socklib` is BYOND's socket library, and nothing changes its table during
/// the call (BYOND's own lookups take no lock either).
unsafe fn pending(socklib: usize, socket: i32) -> Option<usize> {
	// SAFETY: as the caller promises.
	unsafe {
		let table = read::<usize>(socklib + TABLE);
		let len = read::<i32>(socklib + TABLE_LEN);
		let entry = (0..len.max(0) as usize)
			.map(|i| read::<usize>(table + i * 4))
			.find(|&entry| entry != 0 && read::<i32>(entry + ENTRY_SOCKET) == socket)?;
		(read::<usize>(entry + ENTRY_CALLBACK) == ADAPTER.load(Relaxed))
			.then(|| read::<usize>(entry + ENTRY_DATA))
	}
}

extern "C" fn register(
	socklib: usize,
	socket: i32,
	mode: u32,
	name: usize,
	callback: usize,
	data: usize,
) {
	// SAFETY: BYOND's own call, on its socket library.
	if callback != ADAPTER.load(Relaxed) && unsafe { pending(socklib, socket) }.is_some() {
		REGISTERS_REFUSED.fetch_add(1, Relaxed);
		return;
	}
	// SAFETY: the trampoline, stored before the detour went live.
	let original: RegisterFn = unsafe { mem::transmute(ORIGINAL_REGISTER.load(Relaxed)) };
	original(socklib, socket, mode, name, callback, data);
}

/// Calls `real` on `socket` only if it is a pending connect owned by `link`.
fn close_if_owned(real: &AtomicUsize, socklib: usize, socket: i32, link: usize) {
	// SAFETY: BYOND's own call, on its socket library; a pending connect's data
	// is the adapter's pair.
	let owned = unsafe {
		pending(socklib, socket).is_some_and(|pair| read::<usize>(pair + PAIR_CONTEXT) == link)
	};
	if !owned {
		CLOSES_SKIPPED.fetch_add(1, Relaxed);
		return;
	}
	// SAFETY: the export the site called before.
	let real: CloseFn = unsafe { mem::transmute(real.load(Relaxed)) };
	real(socklib, socket);
}

extern "C" fn close(socklib: usize, socket: i32, link: usize) {
	close_if_owned(&CLOSE, socklib, socket, link);
}

extern "C" fn kill(socklib: usize, socket: i32, link: usize) {
	close_if_owned(&KILL, socklib, socket, link);
}

/// Stands in for `call CloseSocket`/`KillSocket` with the link (`ebx`) as a
/// third argument. The site's stack is 16-byte aligned at the call, and three
/// pushes plus the return address keep it that way.
macro_rules! socket_close_stub {
	($name:ident, $handler:ident) => {
		#[unsafe(naked)]
		unsafe extern "C" fn $name() {
			naked_asm!(
				"push ebx",
				"push dword ptr [esp+12]",
				"push dword ptr [esp+12]",
				"call {handler}",
				"add esp, 12",
				"ret",
				handler = sym $handler,
			)
		}
	};
}

socket_close_stub!(close_stub, close);
socket_close_stub!(kill_stub, kill);

fn export(module: &Module, name: &CStr) -> Result<usize, String> {
	module
		.find_export(name)
		.ok_or_else(|| format!("hub socket guard: {name:?} is not exported"))
}

/// `BYOND_SPEEDUPS_HUB_SOCKET_GUARD`.
pub fn install(ctx: &InstallCtx) -> Result<(), String> {
	const PATCH: &str = "hub socket guard";
	if !switch_on("BYOND_SPEEDUPS_HUB_SOCKET_GUARD")? {
		return Ok(());
	}
	let (module, build) = ctx.checked_byond(PATCH)?;
	let register_at = export(
		module,
		c"_ZN9SocketLib22RegisterSocketCallbackElhPKcPFvlhPvES2_",
	)?;
	let open_at = export(
		module,
		c"_ZN9SocketLib16OpenClientSocketEP11sockaddr_inPKcPFvlPvES4_S6_",
	)?;
	let close_at = export(module, c"_ZN9SocketLib11CloseSocketEl")?;
	let kill_at = export(module, c"_ZN9SocketLib10KillSocketEl")?;
	let socklib = export(module, c"socklib")?;

	expect_mask(register_at, REGISTER_HEAD, "RegisterSocketCallback")?;
	expect_mask(
		branch_target(register_at + REGISTER_FOUND),
		REGISTER_OVERWRITE,
		"RegisterSocketCallback's overwrite",
	)?;
	let registration = open_at + OPEN_REGISTER;
	expect_mask(
		registration,
		OPEN_REGISTER_MASK,
		"OpenClientSocket's registration",
	)?;
	if rel32_target(registration + OPEN_CALL) != register_at {
		return Err(format!(
			"{PATCH}: OpenClientSocket does not call RegisterSocketCallback"
		));
	}
	let adapter = operand(registration + OPEN_ADAPTER);

	let heads = Signature::new(SignatureTreatment::NoOffset, SITE_MASK)
		.find_all(module, "link socket close")
		.map_err(|err| format!("{PATCH}: {err}"))?;
	let mut sites = Vec::with_capacity(heads.len());
	for head in heads {
		// the scanner's copy matched; these are the live bytes
		expect_mask(head, SITE_MASK, "a link socket close")?;
		if operand(head + SITE_SOCKLIB) != socklib {
			return Err(format!("{PATCH}: the close at {head:#x} is not on socklib"));
		}
		let call = head + SITE_CALL;
		let (from, to) = match rel32_target(call) {
			target if target == close_at => (close_at, close_stub as *const () as usize),
			target if target == kill_at => (kill_at, kill_stub as *const () as usize),
			_ => {
				return Err(format!(
					"{PATCH}: the call at {call:#x} is not CloseSocket or KillSocket"
				));
			}
		};
		sites.push((call, from, to));
	}
	let closes = sites
		.iter()
		.filter(|(_, from, _)| *from == close_at)
		.count();
	let kills = sites.len() - closes;
	if (closes, kills) != (CLOSE_SITES, KILL_SITES) {
		return Err(format!(
			"{PATCH}: {closes} closes and {kills} kills of a link's connecting socket, \
			 516.{build} has {CLOSE_SITES} and {KILL_SITES}"
		));
	}

	ctx.pin_library()?;
	ADAPTER.store(adapter, Relaxed);
	CLOSE.store(close_at, Relaxed);
	KILL.store(kill_at, Relaxed);
	let result = sites
		.iter()
		.try_for_each(|&(call, _, to)| {
			point_call_at(call, to)?;
			SITES.fetch_add(1, Relaxed);
			Ok(())
		})
		.and_then(|()| {
			detour(
				register_at,
				register as *const () as usize,
				&ORIGINAL_REGISTER,
				"RegisterSocketCallback",
			)
		});
	if let Err(err) = result {
		// the closes alone would skip every close of a connect whose entry a
		// stale link overwrote, and leak those sockets
		for &(call, from, _) in &sites[..SITES.load(Relaxed)] {
			let _ = point_call_at(call, from);
		}
		SITES.store(0, Relaxed);
		return Err(err);
	}
	INSTALLED.store(true, Relaxed);
	Ok(())
}

pub fn summary() -> String {
	format!(
		"hub_socket_guard={} hub_socket_guard_sites={} hub_socket_guard_registers_refused={} \
		 hub_socket_guard_closes_skipped={}",
		u8::from(INSTALLED.load(Relaxed)),
		SITES.load(Relaxed),
		REGISTERS_REFUSED.load(Relaxed),
		CLOSES_SKIPPED.load(Relaxed),
	)
}
