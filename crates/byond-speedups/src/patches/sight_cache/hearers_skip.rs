// SPDX-License-Identifier: MPL-2.0

//! Companion view/hearers micro-patches installed alongside `sight_cache`:
//!
//! - Unseen-cell entry skip on `hearers_collect_turf` when `cell_flags`
//!   (`[esp+24]`) lacks bit 2 (`seen`);
//! - Reusable scratch buffer and duplicate-`memset` removal for
//!   `view_calc_compute`'s wall-corner pass (`server_view_calc` is a single
//!   game-thread global on DreamDaemon).

use super::{SCRATCH_REUSED, UNSEEN_SKIPPED};
use crate::{
	GameThreadCell,
	code::{JMP, rel32},
};
use retour::RawDetour;
use std::{mem, ptr, sync::atomic::Ordering::Relaxed};

/// Replaces `push ebx; push 0; push esi; call memset` (9 bytes) while keeping
/// the stack pointer identical for the `mov eax, [esp+0x80]` right after.
pub(super) const SKIP_DUP_MEMSET: [u8; 9] = [0x83, 0xEC, 0x0C, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];

static WALL_SCRATCH: GameThreadCell<Vec<u8>> = GameThreadCell::new(Vec::new());

fn build_hearers_unseen_skip_bytes(counter_addr: usize) -> [u8; 22] {
	let lo = (counter_addr as u32).to_le_bytes();
	let hi = ((counter_addr + 4) as u32).to_le_bytes();
	[
		// test byte ptr [esp + 24], 2
		0xF6, 0x44, 0x24, 0x18, 0x02,
		// jnz +15 (past add + adc + ret into the jmp trampoline)
		0x75, 0x0F, // add dword ptr [lo], 1
		0x83, 0x05, lo[0], lo[1], lo[2], lo[3], 0x01, // adc dword ptr [hi], 0
		0x83, 0x15, hi[0], hi[1], hi[2], hi[3], 0x00, // ret
		0xC3,
	]
}

pub(super) fn install_hearers_unseen_skip(hearers_collect: usize) -> Result<(), String> {
	// `RawDetour::new` checks that the destination address is executable before
	// returning the trampoline, so allocate RWX first and drop write permission
	// once the stub is written.
	let mut page = region::alloc(1, region::Protection::READ_WRITE_EXECUTE)
		.map_err(|err| format!("could not allocate hearers skip stub page: {err}"))?;
	let base = page.as_mut_ptr::<u8>();
	let stub_addr = base as usize;
	// SAFETY: `hearers_collect` entry checked by `expect_mask`; `stub_addr` is
	// populated before the detour is enabled.
	let hearers_detour =
		unsafe { RawDetour::new(hearers_collect as *const (), stub_addr as *const ()) }
			.map_err(|err| format!("could not build the hearers_collect_turf detour: {err}"))?;
	let trampoline = hearers_detour.trampoline() as *const () as usize;
	let prefix = build_hearers_unseen_skip_bytes(&raw const UNSEEN_SKIPPED as usize);
	let mut stub = [0u8; 27];
	stub[..22].copy_from_slice(&prefix);
	stub[22] = JMP;
	stub[23..27].copy_from_slice(&rel32(stub_addr + 22, trampoline));
	// SAFETY: fresh page we own; `stub` is 27 bytes, well inside a page.
	unsafe {
		ptr::copy_nonoverlapping(stub.as_ptr(), base, stub.len());
		region::protect(base, page.len(), region::Protection::READ_EXECUTE)
			.map_err(|err| format!("could not make hearers skip stub executable: {err}"))?;
	}
	mem::forget(page);
	// SAFETY: stub page is now RX and stays alive for the process lifetime.
	unsafe { hearers_detour.enable() }
		.map_err(|err| format!("could not enable the hearers_collect_turf detour: {err}"))?;
	mem::forget(hearers_detour);
	Ok(())
}

pub(super) extern "C" fn wall_corner_alloc(bytes: usize) -> *mut u8 {
	SCRATCH_REUSED.fetch_add(1, Relaxed);
	// SAFETY: `view_calc_compute` on DreamDaemon runs only on the game thread
	// against the single global `server_view_calc`.
	let buf = unsafe { WALL_SCRATCH.get_mut() };
	let need = bytes.max(4);
	if buf.len() < need {
		buf.resize(need, 0);
	}
	buf.as_mut_ptr()
}

pub(super) extern "C" fn wall_corner_free(_ptr: *mut u8) {}

#[cfg(test)]
mod tests {
	use super::build_hearers_unseen_skip_bytes;
	use iced_x86::{Code, Decoder, DecoderOptions};

	#[test]
	fn hearers_unseen_skip_stub_decodes_cleanly() {
		let base: u64 = 0x1000_0000;
		let counter: usize = 0x2000_0100;
		let mut bytes = build_hearers_unseen_skip_bytes(counter).to_vec();
		bytes.extend_from_slice(&[0xE9, 0x00, 0x00, 0x00, 0x00]);

		let mut decoder = Decoder::with_ip(32, &bytes, base, DecoderOptions::NONE);
		let test_ins = decoder.decode();
		assert_eq!(test_ins.code(), Code::Test_rm8_imm8);
		assert_eq!(test_ins.memory_displacement32(), 24);
		assert_eq!(test_ins.immediate8(), 2);

		let jnz_ins = decoder.decode();
		assert_eq!(jnz_ins.code(), Code::Jne_rel8_32);
		assert_eq!(jnz_ins.near_branch_target(), base + 22);

		let add_ins = decoder.decode();
		assert_eq!(add_ins.code(), Code::Add_rm32_imm8);
		assert_eq!(add_ins.memory_displacement32(), counter as u32);

		let adc_ins = decoder.decode();
		assert_eq!(adc_ins.code(), Code::Adc_rm32_imm8);
		assert_eq!(adc_ins.memory_displacement32(), (counter + 4) as u32);

		let ret_ins = decoder.decode();
		assert_eq!(ret_ins.code(), Code::Retnd);

		let jmp_ins = decoder.decode();
		assert_eq!(jmp_ins.code(), Code::Jmp_rel32_32);
		assert_eq!(jmp_ins.ip(), base + 22);
	}
}
