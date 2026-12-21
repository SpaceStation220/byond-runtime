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

//! The six inlined `view()`/`range()` scan sites, their register/stack
//! layouts on 516.1687 Linux, and the `iced-x86` test that proves them against
//! `SPEEDUPS_CATALOG`.

use crate::code::{InstallCtx, branch_target, expect_mask, live, rel32_target};
use byond_catalog::linux::SPEEDUPS_CATALOG;
use byond_scan::{Anchor, Extract};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Reg {
	Ecx,
	Edx,
	Ebx,
	Ebp,
	Esi,
	Edi,
}

impl Reg {
	/// The register's slot in what `pushad` stored.
	pub fn slot(self) -> usize {
		match self {
			Reg::Edi => 0,
			Reg::Esi => 1,
			Reg::Ebp => 2,
			Reg::Ebx => 4,
			Reg::Edx => 5,
			Reg::Ecx => 6,
		}
	}

	/// Its number in an instruction's ModRM byte.
	pub fn number(self) -> u8 {
		match self {
			Reg::Ecx => 1,
			Reg::Edx => 2,
			Reg::Ebx => 3,
			Reg::Ebp => 5,
			Reg::Esi => 6,
			Reg::Edi => 7,
		}
	}
}

/// What a scan compares each value's type byte with: the low byte of a
/// register, or a constant.
#[derive(Clone, Copy)]
pub(super) enum Ty {
	Reg(Reg),
	Imm(u8),
}

/// One scan. Its loop, from `L`: `cmp TYPE, byte [DATA+eax*8]; jne tail;
/// cmp VALUE, [DATA+eax*8+4]; jne tail`, then FOUND; the tail is `add eax, 1;
/// cmp eax, COUNT; jz MISSING`, back into `L`.
pub(super) struct Site {
	/// For the stats.
	pub name: &'static str,
	pub recipe: &'static str,
	/// `jmp short L`, and the tail's `jz`, as distances back from `L`.
	pub jump: usize,
	pub jz: usize,
	pub ty: Ty,
	pub value: Reg,
	pub data: Reg,
	pub count: Reg,
	/// Where `&data` and `&count` sit above `esp` at `L`.
	pub pdata: usize,
	pub pcount: usize,
	/// BYOND's code at MISSING: through the first writes of `eax` and the
	/// flags, ending in the `call add_to_loc_list` that appends the value.
	pub missing: &'static str,
	/// Where FOUND's `jmp` sits (from FOUND) and the code it lands on, through
	/// the first writes of `eax` and the flags, for the scans whose recipe mask
	/// ends there. The others' masks cover those writes.
	pub found_jump: Option<(usize, &'static str)>,
}

impl Site {
	/// FOUND, the code after the loop's second `jne`.
	pub fn found(&self, l: usize) -> usize {
		l + match self.ty {
			Ty::Reg(_) => 11,
			Ty::Imm(_) => 12,
		}
	}
}

const GATHER_MISSING: &str =
	"83 EC 0C FF B4 24 90 00 00 00 FF B4 24 90 00 00 00 FF 74 24 44 FF 74 24 1C FF 74 24 1C E8";
const GATHER_OVERLAP_MISSING: &str =
	"83 EC 0C FF B4 24 90 00 00 00 FF B4 24 90 00 00 00 FF 74 24 44 FF 74 24 2C FF 74 24 2C E8";
/// Where the two overlap scans' FOUND goes: `jnb` past the last overlapping
/// thing to the function's epilogue, which returns `eax` (stock: the loop
/// index, a value no caller uses), else the next one.
const GATHER_OVERLAP_NEXT: &str = "83 C3 01 39 FB 0F 83 69 FE FF FF 8B 44 24 58";

/// From IDA on 1687; `tests` checks every register and offset against the
/// recipe masks.
pub(super) const SITES: [Site; 6] = [
	Site {
		name: "cell_objs",
		recipe: "loc_list_scan_cell_objs",
		jump: 0x10,
		jz: 6,
		ty: Ty::Reg(Reg::Ecx),
		value: Reg::Ebx,
		data: Reg::Edx,
		count: Reg::Ebp,
		pdata: 0x30,
		pcount: 0x84,
		missing: GATHER_MISSING,
		found_jump: None,
	},
	Site {
		name: "cell_mobs",
		recipe: "loc_list_scan_cell_mobs",
		jump: 0x10,
		jz: 6,
		ty: Ty::Reg(Reg::Ecx),
		value: Reg::Ebx,
		data: Reg::Edx,
		count: Reg::Ebp,
		pdata: 0x30,
		pcount: 0x84,
		missing: GATHER_MISSING,
		found_jump: None,
	},
	Site {
		name: "cell_overlap_mobs",
		recipe: "loc_list_scan_cell_overlap_mobs",
		jump: 0x12,
		jz: 6,
		ty: Ty::Imm(3),
		value: Reg::Esi,
		data: Reg::Edx,
		count: Reg::Ecx,
		pdata: 0x30,
		pcount: 0x84,
		missing: GATHER_OVERLAP_MISSING,
		found_jump: None,
	},
	Site {
		name: "cell_overlap_objs",
		recipe: "loc_list_scan_cell_overlap_objs",
		jump: 0x12,
		jz: 2,
		ty: Ty::Imm(2),
		value: Reg::Esi,
		data: Reg::Edx,
		count: Reg::Ecx,
		pdata: 0x30,
		pcount: 0x84,
		missing: GATHER_OVERLAP_MISSING,
		found_jump: Some((0, GATHER_OVERLAP_NEXT)),
	},
	Site {
		name: "view_container",
		recipe: "loc_list_scan_view_container",
		jump: 0x11,
		jz: 6,
		ty: Ty::Reg(Reg::Ebx),
		value: Reg::Esi,
		data: Reg::Ecx,
		count: Reg::Edi,
		pdata: 0x24,
		pcount: 0xB4,
		missing: "89 54 24 28 83 EC 0C FF B4 24 C0 00 00 00 FF B4 24 C0 00 00 00 FF 74 24 38 83 \
		          EC 08 66 0F D6 04 24 E8",
		found_jump: None,
	},
	Site {
		name: "view_area",
		recipe: "loc_list_scan_view_area",
		jump: 0x14,
		jz: 6,
		ty: Ty::Reg(Reg::Ecx),
		value: Reg::Ebx,
		data: Reg::Edx,
		count: Reg::Ebp,
		pdata: 0x24,
		pcount: 0xB4,
		missing: "8B 6C 24 64 8B 5C 24 50 83 EC 0C FF B4 24 C0 00 00 00 FF B4 24 C0 00 00 00 FF \
		          74 24 38 FF 74 24 44 FF 74 24 44 E8",
		found_jump: Some((8, "8B 44 24 48 8A 5C 24 44 83 EC 0C")),
	},
];

/// A scan recipe's mask, and where `L` is in it.
fn recipe_mask(name: &str) -> Result<(&'static str, usize), String> {
	let recipe = SPEEDUPS_CATALOG
		.iter()
		.find(|recipe| recipe.name == name)
		.ok_or_else(|| format!("{name} is not in SPEEDUPS_CATALOG"))?;
	match (&recipe.anchor, &recipe.extract) {
		(Anchor::Signature(_, mask), Extract::Offset(offset)) => Ok((mask, *offset as usize)),
		_ => Err(format!("{name} is not a mask with an offset")),
	}
}

fn mask_len(mask: &str) -> usize {
	mask.split_whitespace().count()
}

/// The target of the `jmp` (short or near) at `at`.
fn jump_target(at: usize) -> Result<usize, String> {
	match live(at, 1)[0] {
		0xEB => Ok(branch_target(at)),
		0xE9 => Ok(rel32_target(at)),
		other => Err(format!("{at:#x}: expected a jmp, found {other:#04x}")),
	}
}

/// Checks a site's code and returns its `L`, FOUND and MISSING.
pub(super) fn check_site(
	ctx: &InstallCtx,
	site: &Site,
	append: usize,
) -> Result<(usize, usize, usize), String> {
	let l = ctx.resolve(SPEEDUPS_CATALOG, site.recipe)?;
	let (mask, offset) = recipe_mask(site.recipe)?;
	expect_mask(l - offset, mask, site.recipe)?;
	let missing = branch_target(l - site.jz);
	expect_mask(missing, site.missing, site.recipe)?;
	let call = missing + mask_len(site.missing) - 1;
	if rel32_target(call) != append {
		return Err(format!(
			"{}: the call at {call:#x} is not add_to_loc_list",
			site.recipe
		));
	}
	let found = site.found(l);
	if let Some((at, next)) = site.found_jump {
		expect_mask(jump_target(found + at)?, next, site.recipe)?;
	}
	Ok((l, found, missing))
}

#[cfg(test)]
mod tests {
	use super::{Reg, SITES, Site, Ty, recipe_mask};
	use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
	use std::collections::HashMap;

	fn reg32(reg: Reg) -> Register {
		match reg {
			Reg::Ecx => Register::ECX,
			Reg::Edx => Register::EDX,
			Reg::Ebx => Register::EBX,
			Reg::Ebp => Register::EBP,
			Reg::Esi => Register::ESI,
			Reg::Edi => Register::EDI,
		}
	}

	fn reg8(reg: Reg) -> Register {
		match reg {
			Reg::Ecx => Register::CL,
			Reg::Edx => Register::DL,
			Reg::Ebx => Register::BL,
			Reg::Ebp | Reg::Esi | Reg::Edi => Register::None,
		}
	}

	/// What a register or stack word holds: the word in stack slot `[esp+N]`,
	/// or what that word points at.
	#[derive(Clone, Copy, PartialEq, Eq, Debug)]
	enum Held {
		Slot(u32),
		Through(u32),
	}

	#[derive(PartialEq, Eq, Debug)]
	enum Other {
		Reg(Register),
		Imm(u8),
	}

	/// A site's recipe mask decoded at ip 0, and `L`.
	fn decode(site: &Site) -> (Vec<Instruction>, usize) {
		let (mask, l) = recipe_mask(site.recipe).expect("a scan recipe");
		// the only wildcards are an absolute address past FOUND
		let bytes: Vec<u8> = mask
			.split_whitespace()
			.map(|token| u8::from_str_radix(token, 16).unwrap_or(0))
			.collect();
		let code = Decoder::with_ip(32, &bytes, 0, DecoderOptions::NONE)
			.into_iter()
			.collect();
		(code, l)
	}

	fn stack_slot(ins: &Instruction) -> Option<u32> {
		(ins.memory_base() == Register::ESP && ins.memory_index() == Register::None)
			.then(|| ins.memory_displacement32())
	}

	/// Follows the moves from the mask's start to `L`: what each register
	/// holds there.
	fn trace(code: &[Instruction], l: usize) -> HashMap<Register, Held> {
		let mut regs = HashMap::new();
		let mut stack = HashMap::new();
		for ins in code.iter().take_while(|ins| (ins.ip32() as usize) < l) {
			let target = ins.op0_register();
			let full = target == target.full_register32();
			match (ins.mnemonic(), ins.op0_kind(), ins.op1_kind()) {
				(Mnemonic::Mov, OpKind::Register, OpKind::Memory) if full => {
					let held = match stack_slot(ins) {
						Some(slot) => Some(*stack.get(&slot).unwrap_or(&Held::Slot(slot))),
						None => match regs.get(&ins.memory_base()) {
							Some(&Held::Slot(slot))
								if ins.memory_index() == Register::None
									&& ins.memory_displacement32() == 0 =>
							{
								Some(Held::Through(slot))
							}
							_ => None,
						},
					};
					match held {
						Some(held) => regs.insert(target, held),
						None => regs.remove(&target),
					};
				}
				(Mnemonic::Mov, OpKind::Register, OpKind::Register) if full => {
					match regs.get(&ins.op1_register()).copied() {
						Some(held) => regs.insert(target, held),
						None => regs.remove(&target),
					};
				}
				(Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Je | Mnemonic::Jmp, ..) => {}
				_ => {
					if ins.op0_kind() == OpKind::Register {
						regs.remove(&target.full_register32());
					}
					if ins.op0_kind() == OpKind::Memory
						&& let Some(slot) = stack_slot(ins)
					{
						let source = ins.op1_register();
						match regs.get(&source).copied() {
							Some(held) if ins.mnemonic() == Mnemonic::Mov => {
								stack.insert(slot, held)
							}
							_ => stack.remove(&slot),
						};
					}
				}
			}
		}
		regs
	}

	/// A loop compare's memory displacement off `DATA + eax*8`, and its other
	/// operand.
	fn compare(ins: &Instruction, data: Register) -> (u32, Other) {
		assert_eq!(ins.mnemonic(), Mnemonic::Cmp);
		assert_eq!(
			(
				ins.memory_base(),
				ins.memory_index(),
				ins.memory_index_scale()
			),
			(data, Register::EAX, 8)
		);
		let other = if ins.op0_kind() == OpKind::Memory {
			match ins.op1_kind() {
				OpKind::Immediate8 => Other::Imm(ins.immediate8()),
				_ => Other::Reg(ins.op1_register()),
			}
		} else {
			Other::Reg(ins.op0_register())
		};
		(ins.memory_displacement32(), other)
	}

	#[test]
	fn masks_match_the_site_table() {
		for site in &SITES {
			let (code, l) = decode(site);
			let at = |ip: usize| {
				code.iter()
					.find(|ins| ins.ip32() as usize == ip)
					.unwrap_or_else(|| panic!("{}: no instruction at +{ip:#x}", site.recipe))
			};
			let jump = at(l - site.jump);
			assert_eq!(
				(jump.mnemonic(), jump.near_branch32() as usize),
				(Mnemonic::Jmp, l),
				"{}",
				site.recipe
			);
			assert_eq!(at(l - site.jz).mnemonic(), Mnemonic::Je, "{}", site.recipe);
			let bound = at(l - site.jz - 2);
			assert_eq!(
				(bound.mnemonic(), bound.op0_register(), bound.op1_register()),
				(Mnemonic::Cmp, Register::EAX, reg32(site.count)),
				"{}",
				site.recipe
			);

			let data = reg32(site.data);
			let first = at(l);
			let ty = match site.ty {
				Ty::Reg(reg) => Other::Reg(reg8(reg)),
				Ty::Imm(ty) => Other::Imm(ty),
			};
			assert_eq!(compare(first, data), (0, ty), "{}", site.recipe);
			let first_jne = at(first.next_ip32() as usize);
			let second = at(first_jne.next_ip32() as usize);
			assert_eq!(
				compare(second, data),
				(4, Other::Reg(reg32(site.value))),
				"{}",
				site.recipe
			);
			let second_jne = at(second.next_ip32() as usize);
			for jne in [first_jne, second_jne] {
				assert_eq!(jne.mnemonic(), Mnemonic::Jne, "{}", site.recipe);
			}
			assert_eq!(
				second_jne.next_ip32() as usize,
				site.found(l),
				"{}",
				site.recipe
			);
			if let Some((offset, _)) = site.found_jump {
				assert_eq!(
					at(site.found(l) + offset).mnemonic(),
					Mnemonic::Jmp,
					"{}",
					site.recipe
				);
			}

			let held = trace(&code, l);
			assert_eq!(
				held.get(&data),
				Some(&Held::Through(site.pdata as u32)),
				"{}: DATA",
				site.recipe
			);
			assert_eq!(
				held.get(&reg32(site.count)),
				Some(&Held::Through(site.pcount as u32)),
				"{}: COUNT",
				site.recipe
			);
		}
	}
}
