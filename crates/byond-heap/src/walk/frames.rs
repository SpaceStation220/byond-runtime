//! Parked proc frames: every `Value` a sleeping proc still holds.
//!
//! A parked frame is a `ProcInstance` plus its `ExecutionContext`, both copies
//! BYOND made when the proc slept. This
//! reads the same slots BYOND's own reference walker does when it nulls a
//! hard-deleted object out of them: `usr`, `src`, the arguments, `.`, the two
//! expression cache registers, the locals, the operand stack, and the list
//! copies every running `for` loop walks.
//!
//! One queue entry is a whole chain, not one frame. When a callee sleeps, its
//! callers that were waiting on it are parked too, and only the outermost copy
//! goes on the queue. Each copy's `parent_context` points *down* at the next
//! callee's copy, so [`walk_frame_chain`] follows that to reach them all.
//!
//! Chains live in two places: `suspended_procs` for procs that slept, and
//! `client_wait_table` for procs waiting on an outside reply (`input()`,
//! `shell()`, `world.Export`, ...).
//!
//! The one frame field left out is the loop's type filter (`EC+0x5C`). BYOND
//! only ever puts a type path or a number there.

use crate::{
	globals,
	raw_types::Value,
	walk::{HeapVisitor, MAX_SANE_LIST_LEN, MIN_PLAUSIBLE_PTR, ProcField, ProcRef, Site},
};
use std::time::Instant;

/// Sanity cap on the suspended-proc buffer span - guards against corrupted
/// front/back globals walking far past the real allocation.
const MAX_SANE_SUSPENDED_PROCS: u32 = 1_000_000;

/// Same idea for the client-wait table. Each entry is one proc waiting on a
/// player or a network reply.
const MAX_SANE_CLIENT_WAITS: usize = 1_000_000;

/// Frames per chain. BYOND's own recursion limit stops a live chain at a few
/// hundred calls, so this only ever ends a corrupt `parent_context` cycle,
/// which would otherwise spin forever inside the `erasure` hook.
const MAX_FRAME_CHAIN: u32 = 1 << 12;

/// Saved outer loops per frame. Same job as [`MAX_FRAME_CHAIN`], for the
/// iterator stack's `next` links.
const MAX_LOOP_NESTING: u32 = 1 << 10;

/// Read the path string ID from procdefs[proc_id]; u32::MAX if OOB or null.
unsafe fn proc_path_id(proc_id: u32) -> u32 {
	if !globals::procdefs_available() {
		return u32::MAX;
	}
	let len = *globals::procdefs_len();
	if proc_id >= len {
		return u32::MAX;
	}
	let table_ptr = *globals::procdefs_table();
	if table_ptr.is_null() {
		return u32::MAX;
	}
	// +0 of each 44-byte entry is the path StringId.
	*(table_ptr.add(proc_id as usize * globals::PROCDEF_ENTRY_SIZE) as *const u32)
}

/// The string id a frame's `filename` word names, or `u32::MAX` for no file.
///
/// A frame that never ran a file marker holds BYOND's "no file" value, and that
/// is not the id of string 65,535.
fn frame_file_id(raw: u32) -> u32 {
	match raw {
		globals::EC_FILENAME_NONE => u32::MAX,
		id => id,
	}
}

unsafe fn read_ptr<T>(base: *const u8, offset: usize) -> *const T {
	*(base.add(offset) as *const *const T)
}

unsafe fn read_value(base: *const u8, offset: usize) -> Value {
	*(base.add(offset) as *const Value)
}

/// Visit `count` Values at `slots`, numbered from 0.
unsafe fn walk_slots(
	proc: &ProcRef,
	field: ProcField,
	slots: *const Value,
	count: usize,
	visitor: &mut impl HeapVisitor,
) {
	if count == 0 || slots.is_null() {
		return;
	}
	// Loud, same as `walk_varblock`: a silent skip would turn a bad offset
	// into a false "no refs found".
	if (slots as usize) < MIN_PLAUSIBLE_PTR || count > MAX_SANE_LIST_LEN {
		debug_line!(
			"walk_slots: bogus {} array {:p} x{count} in proc {}; skipping",
			field.as_str(),
			slots,
			proc.proc_id
		);
		return;
	}
	for i in 0..count {
		visitor.visit_value(
			Site::ProcSlot {
				proc,
				field,
				index: i as u32,
			},
			*slots.add(i),
		);
	}
}

/// One `for` loop's list copy. All of it, not just what is left to walk:
/// elements the loop already passed keep their reference until the array is
/// freed, and a finished top-level loop keeps its whole array until the next
/// loop in the frame starts.
unsafe fn walk_loop(
	proc: &ProcRef,
	field: ProcField,
	array: *const Value,
	allocated: u32,
	length: u32,
	kind: u8,
	visitor: &mut impl HeapVisitor,
) {
	// Every other kind either fills the array with owned Values or leaves it
	// empty, which is why BYOND's own teardown releases `0..length` whatever
	// the kind.
	if kind == globals::ITER_KIND_TURF_BLOCK || length > allocated {
		return;
	}
	walk_slots(proc, field, array, length as usize, visitor);
}

/// Every loop saved under the innermost one. A node is 36 bytes, laid out the
/// same on both platforms.
unsafe fn walk_outer_loops(proc: &ProcRef, ec: *const u8, visitor: &mut impl HeapVisitor) {
	let mut node: *const u8 = read_ptr(ec, globals::EC_ITERATOR_STACK_OFFSET);
	for _ in 0..MAX_LOOP_NESTING {
		if (node as usize) < MIN_PLAUSIBLE_PTR {
			return;
		}
		walk_loop(
			proc,
			ProcField::OuterLoop,
			read_ptr(node, globals::ITER_NODE_ARRAY_OFFSET),
			*(node.add(globals::ITER_NODE_ALLOCATED_OFFSET) as *const u32),
			*(node.add(globals::ITER_NODE_LENGTH_OFFSET) as *const u32),
			*node.add(globals::ITER_NODE_KIND_OFFSET),
			visitor,
		);
		node = read_ptr(node, globals::ITER_NODE_NEXT_OFFSET);
	}
	debug_line!(
		"walk_outer_loops: more than {MAX_LOOP_NESTING} in proc {}",
		proc.proc_id
	);
}

/// Which proc a frame belongs to and where it stopped, plus its context (null
/// when it has none).
unsafe fn frame_identity(pi: *const u8) -> (ProcRef, *const u8) {
	let proc_id = *(pi.add(globals::PROC_INSTANCE_PROC_ID_OFFSET) as *const u32);
	let ec: *const u8 = read_ptr(pi, globals::PROC_INSTANCE_CONTEXT_OFFSET);
	let (filename_id, line) = if ec.is_null() {
		(u32::MAX, 0u32)
	} else {
		(
			frame_file_id(*(ec.add(globals::EC_FILENAME_OFFSET) as *const u32)),
			*(ec.add(globals::EC_LINE_OFFSET) as *const u32),
		)
	};
	let proc = ProcRef {
		proc_id,
		proc_path_id: proc_path_id(proc_id),
		filename_id,
		line,
	};
	(proc, ec)
}

/// Walk one frame and return its context, null when it has none.
unsafe fn walk_proc_instance(pi: *const u8, visitor: &mut impl HeapVisitor) -> *const u8 {
	let (proc, ec) = frame_identity(pi);
	// SAFETY: `pi` came non-null from the caller; `ec` was just read off it
	// and is used null-or-not below the same way.
	unsafe { visitor.visit_proc_frame(&proc, pi, ec) };

	let unindexed = |field| Site::ProcSlot {
		proc: &proc,
		field,
		index: u32::MAX,
	};
	visitor.visit_value(
		unindexed(ProcField::Usr),
		read_value(pi, globals::PROC_INSTANCE_USR_OFFSET),
	);
	visitor.visit_value(
		unindexed(ProcField::Src),
		read_value(pi, globals::PROC_INSTANCE_SRC_OFFSET),
	);
	walk_slots(
		&proc,
		ProcField::Arg,
		read_ptr(pi, globals::PROC_INSTANCE_ARGS_OFFSET),
		*(pi.add(globals::PROC_INSTANCE_ARGS_COUNT_OFFSET) as *const u32) as usize,
		visitor,
	);

	if ec.is_null() {
		return ec;
	}

	visitor.visit_value(
		unindexed(ProcField::Dot),
		read_value(ec, globals::EC_DOT_OFFSET),
	);
	visitor.visit_value(
		unindexed(ProcField::Cache),
		read_value(ec, globals::EC_CACHE_OFFSET),
	);
	visitor.visit_value(
		unindexed(ProcField::CacheKey),
		read_value(ec, globals::EC_CACHE_KEY_OFFSET),
	);
	walk_slots(
		&proc,
		ProcField::Local,
		read_ptr(ec, globals::EC_LOCALS_PTR_OFFSET),
		*(ec.add(globals::EC_LOCALS_COUNT_OFFSET) as *const u16) as usize,
		visitor,
	);
	walk_slots(
		&proc,
		ProcField::Stack,
		read_ptr(ec, globals::EC_STACK_OFFSET),
		*(ec.add(globals::EC_STACK_SIZE_OFFSET) as *const u16) as usize,
		visitor,
	);
	walk_loop(
		&proc,
		ProcField::Loop,
		read_ptr(ec, globals::EC_ITERATOR_OFFSET),
		*(ec.add(globals::EC_ITERATOR_ALLOCATED_OFFSET) as *const u32),
		*(ec.add(globals::EC_ITERATOR_LENGTH_OFFSET) as *const u32),
		*ec.add(globals::EC_ITERATOR_KIND_OFFSET),
		visitor,
	);
	walk_outer_loops(&proc, ec, visitor);
	ec
}

/// Walk a parked chain from its outermost frame down to the innermost one.
///
/// Only for parked copies. A live frame's `parent_context` points *up* at its
/// caller, so this would walk the running call chain instead.
unsafe fn walk_frame_chain(outermost: *const u8, visitor: &mut impl HeapVisitor) {
	let mut pi = outermost;
	for _ in 0..MAX_FRAME_CHAIN {
		let ec = walk_proc_instance(pi, visitor);
		if (ec as usize) < MIN_PLAUSIBLE_PTR {
			return;
		}
		let callee_ec: *const u8 = read_ptr(ec, globals::EC_PARENT_CONTEXT_OFFSET);
		if (callee_ec as usize) < MIN_PLAUSIBLE_PTR {
			return;
		}
		pi = read_ptr(callee_ec, globals::EC_PROC_INSTANCE_OFFSET);
		if (pi as usize) < MIN_PLAUSIBLE_PTR {
			return;
		}
	}
	debug_line!("walk_frame_chain: more than {MAX_FRAME_CHAIN} frames; stopping");
}

/// Walk `buffer[front..back]` of the suspended-proc array. Explicitly not a
/// ring buffer.
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
pub unsafe fn walk_suspended_procs(visitor: &mut impl HeapVisitor) {
	let t = Instant::now();
	walk_suspended_procs_inner(visitor);
	debug_line!("scan suspended procs: {}ms", t.elapsed().as_millis());
}

unsafe fn walk_suspended_procs_inner(visitor: &mut impl HeapVisitor) {
	if !globals::suspended_available() {
		return;
	}
	let front = *globals::suspended_procs_front();
	let back = *globals::suspended_procs_back();
	if front >= back || back - front > MAX_SANE_SUSPENDED_PROCS {
		return;
	}
	// Dereference once: the global holds a pointer to the buffer-pointer field.
	let buffer = *globals::suspended_procs_buffer(); // *const *const u8 (array of ProcInstance ptrs)
	for i in front..back {
		let pi = *buffer.add(i as usize); // *const u8 (ProcInstance raw bytes)
		if pi.is_null() {
			continue;
		}
		walk_frame_chain(pi, visitor);
	}
}

/// Walk every proc parked in `client_wait_table`: the frame chain of each
/// live entry, plus the entry's own two Values.
///
/// # Safety
///
/// See the module-level safety contract: symbols resolved, BYOND quiescent.
pub unsafe fn walk_client_waits(visitor: &mut impl HeapVisitor) {
	let t = Instant::now();
	walk_client_waits_inner(visitor);
	debug_line!("scan client waits: {}ms", t.elapsed().as_millis());
}

unsafe fn walk_client_waits_inner(visitor: &mut impl HeapVisitor) {
	if !globals::client_wait_available() {
		return;
	}
	let table = *globals::client_wait_table();
	let count = *globals::client_wait_table_count() as usize;
	if count == 0 {
		return;
	}
	// The count only grows - a freed slot is reused, never removed - so a
	// count this large is a mis-resolved global, not a busy server.
	if (table as usize) < MIN_PLAUSIBLE_PTR || count > MAX_SANE_CLIENT_WAITS {
		debug_line!("walk_client_waits: bogus table {table:p} x{count}; skipping");
		return;
	}
	for i in 0..count {
		let entry = table.add(i * globals::CLIENT_WAIT_ENTRY_SIZE);
		// What BYOND's own walk skips too: a free slot, or a placeholder filed
		// before its request went out. Both have a null frame.
		let frame: *const u8 = read_ptr(entry, globals::CLIENT_WAIT_FRAME_OFFSET);
		if (frame as usize) < MIN_PLAUSIBLE_PTR {
			continue;
		}
		walk_frame_chain(frame, visitor);
		let (proc, _) = frame_identity(frame);
		for (field, offset) in [
			(ProcField::WaitValue, globals::CLIENT_WAIT_VALUE_OFFSET),
			(ProcField::WaitOwner, globals::CLIENT_WAIT_OWNER_OFFSET),
		] {
			visitor.visit_value(
				Site::ProcSlot {
					proc: &proc,
					field,
					index: u32::MAX,
				},
				read_value(entry, offset),
			);
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_frames_file_word_loses_byonds_no_file() {
		assert_eq!(frame_file_id(202), 202);
		// more than 65,535 strings in a world, so this has to stay an id
		assert_eq!(frame_file_id(0x1_0000), 0x1_0000);
		assert_eq!(frame_file_id(0xFFFF), u32::MAX);
	}
}
