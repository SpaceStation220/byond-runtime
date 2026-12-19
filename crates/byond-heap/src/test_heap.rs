//! A synthetic BYOND heap, so the walk can be tested without DreamDaemon.
//!
//! `walk.rs` reads everything through `globals`, which reads `symbols::get()`.
//! That is one `OnceLock<Symbols>`, and `Symbols` is all-pub, so a test can
//! hand-build tables, leak them, and point a `Symbols` at them. Same trick
//! `byond_scan::validation`'s tests use for fake modules.
//!
//! # One heap per process
//!
//! `SYMBOLS` is a `OnceLock` and cargo runs a crate's tests as threads in one
//! process, so there is exactly one fake heap and every test shares it. Build
//! it through [`heap`], which is `Once`-guarded; never call
//! `symbols::init_for_test` directly from a test.
//!
//! The layout below is deliberately small but covers every shape the walk
//! branches on: null slots, a datum mid-deletion, an empty list, a corrupt
//! list, an assoc BST, and a null `variable_names` array is *not* used so the
//! named path stays exercised.

use crate::{
	globals,
	raw_types::{
		AssocNode, CellTrackingNode, Datum, RawList, TurfVarNode, Value, ValueVector,
		VarArrayEntry, VarBlock,
	},
	symbols::{Coverage, ScanUnit, Symbols},
};
use std::sync::Once;

/// Leak a value and return a stable address for it. Everything the fake heap
/// builds lives for the whole test process on purpose - the walk stores raw
/// pointers into it.
fn leak<T>(value: T) -> *mut T {
	Box::into_raw(Box::new(value))
}

fn leak_slice<T>(values: Vec<T>) -> *mut T {
	Box::leak(values.into_boxed_slice()).as_mut_ptr()
}

/// Type ids used by the fake heap, so assertions can name them.
pub const TYPE_REAGENTS: u32 = 3;
pub const TYPE_MACHINE: u32 = 4;
pub const TYPE_AREA: u32 = 5;
pub const TYPE_OBJ: u32 = 6;

/// String ids for var names, likewise.
pub const VAR_HELD_REF: u32 = 100;
pub const VAR_REAGENT_LIST: u32 = 101;
pub const VAR_NAME: u32 = 102;
pub const VAR_ALIST: u32 = 103;
pub const GLOBAL_CLIENTS: u32 = 200;
pub const GLOBAL_MEOW: u32 = 201;
/// Source filename of the one sleeping proc frame.
pub const PROC_FILENAME: u32 = 202;

/// The sleeping proc's id, and the one sitting below `front` that must never be
/// walked. Seeing [`DECOY_PROC_ID`] in a result means the walk ignored `front`.
pub const PROC_ID: u32 = 3;
pub const DECOY_PROC_ID: u32 = 9999;
/// The callee the sleeping proc was waiting on, parked one level down its
/// chain. Line [`CALLEE_LINE`], same file.
pub const CALLEE_PROC_ID: u32 = 4;
pub const CALLEE_LINE: u32 = 30;
/// The proc parked in the client-wait table. It has no context, so it reports
/// no file and line 0.
pub const WAITING_PROC_ID: u32 = 5;

/// The victim used across the walk tests: a datum-tagged value.
pub const VICTIM: Value = Value {
	tag: 0x21,
	data: 4242,
};

/// List id held **only** by the obj's `vis_contents`. Deliberately outside the
/// fake list table, so nothing else in the walk can reach it - which is the
/// whole point of that traversal, and what makes an assertion on it mean
/// something.
pub const VIS_LIST: u32 = 77;

fn var_block(entries: Vec<VarArrayEntry>) -> VarBlock {
	let count = entries.len() as u16;
	VarBlock {
		var_array_ptr: leak_slice(entries),
		var_count: count,
		var_capacity: count + 2,
		generation_ctr: 0,
		lock: 0,
		_pad: 0,
		observer_ptr: 0,
	}
}

fn entry(var_name_id: u32, value: Value) -> VarArrayEntry {
	VarArrayEntry {
		var_slot_index: 0,
		var_name_id,
		value_tag: value.tag,
		value_data: value.data,
	}
}

fn list_value(id: u32) -> Value {
	Value { tag: 15, data: id }
}

fn alist_value(id: u32) -> Value {
	Value {
		tag: 0x55,
		data: id,
	}
}

/// Build the datum table: 4 slots, one null hole, one mid-deletion.
///
/// - slot 0: `/datum/reagents`, holds the victim in `held_ref` and list 1 in
///   `reagent_list`
/// - slot 1: null (a free slot)
/// - slot 2: mid-deletion, must be skipped entirely
/// - slot 3: `/datum/controller/subsystem/machines`, holds list 0 and alist 2
fn build_datum_table() -> (usize, usize) {
	let d0 = leak(Datum {
		type_id: TYPE_REAGENTS,
		var_block: var_block(vec![
			entry(VAR_HELD_REF, VICTIM),
			entry(VAR_REAGENT_LIST, list_value(1)),
		]),
		flags: 0,
		refcount: 1,
	});
	let d2 = leak(Datum {
		type_id: TYPE_REAGENTS,
		// Would be a finding if it were walked - it must not be.
		var_block: var_block(vec![entry(VAR_HELD_REF, VICTIM)]),
		flags: 0x10, // deletion in progress
		refcount: 1,
	});
	let d3 = leak(Datum {
		type_id: TYPE_MACHINE,
		var_block: var_block(vec![
			entry(VAR_NAME, list_value(0)),
			entry(VAR_ALIST, alist_value(2)),
		]),
		flags: 0,
		refcount: 1,
	});

	let table: Vec<*const Datum> = vec![d0, std::ptr::null(), d2, d3];
	let len = table.len() as u32;
	let array = leak_slice(table);
	(leak(array) as usize, leak(len) as usize)
}

/// A `ValueVector` holding `values`, as `vis_contents` / `vis_locs` do.
///
/// `allocated` is deliberately one past `count`: BYOND grows these in steps, a
/// live one is normally under-full, and the walk must iterate `count` while a
/// byte formula charges `allocated`.
fn value_vector(values: Vec<Value>) -> ValueVector {
	let count = values.len() as u32;
	ValueVector {
		data: leak_slice(values),
		count,
		allocated: count + 1,
		freelist_next: std::ptr::null_mut(),
	}
}

/// One obj in atom table A, with its VarBlock at +48 and type id at +64.
fn build_atom_table() -> (usize, usize) {
	// 128 raw bytes so ATOM_VARBLOCK_OFFSET (48), ATOM_TYPE_FIELD_OFFSET (64)
	// and the vis pair at +80/+84 all land inside the allocation.
	let mut bytes = vec![0u8; 128];
	let vb = var_block(vec![entry(VAR_HELD_REF, VICTIM)]);
	// A list in `vis_contents` and the victim in `vis_locs`. Semantically odd -
	// these normally hold atoms - but it is exactly the case the traversal
	// exists for: a reference reachable through no other storage class.
	let vis_contents = leak(value_vector(vec![list_value(VIS_LIST)]));
	let vis_locs = leak(value_vector(vec![VICTIM]));
	unsafe {
		std::ptr::write_unaligned(bytes.as_mut_ptr().add(48) as *mut VarBlock, vb);
		std::ptr::write_unaligned(bytes.as_mut_ptr().add(64) as *mut u32, TYPE_OBJ);
		std::ptr::write_unaligned(
			bytes.as_mut_ptr().add(80) as *mut *mut ValueVector,
			vis_contents,
		);
		std::ptr::write_unaligned(
			bytes.as_mut_ptr().add(84) as *mut *mut ValueVector,
			vis_locs,
		);
	}
	let obj = Box::leak(bytes.into_boxed_slice()).as_ptr();

	let table: Vec<*const u8> = vec![obj, std::ptr::null()];
	let len = table.len() as u32;
	let array = leak_slice(table);
	(leak(array) as usize, leak(len) as usize)
}

/// One area, VarBlock at +40 and type id at +0.
fn build_area_table() -> (usize, usize) {
	let mut bytes = vec![0u8; 96];
	let vb = var_block(vec![entry(VAR_NAME, Value { tag: 6, data: 7 })]);
	unsafe {
		std::ptr::write_unaligned(bytes.as_mut_ptr().add(40) as *mut VarBlock, vb);
		std::ptr::write_unaligned(bytes.as_mut_ptr() as *mut u32, TYPE_AREA);
	}
	let area = Box::leak(bytes.into_boxed_slice()).as_ptr();
	let table: Vec<*const u8> = vec![area];
	let len = table.len() as u32;
	let array = leak_slice(table);
	(leak(array) as usize, leak(len) as usize)
}

/// Build the list table. Seven slots covering every branch in `walk_lists`, and
/// one per [`crate::walk::ListWalkStatus`] variant:
///
/// - list 0: two elements, the second is list 1 (a list-to-list edge)
/// - list 1: holds the victim, plus an assoc BST whose value is list 2
/// - list 2: `Empty` (length 0) carrying an assoc tree that must **not** be
///   walked - keys live in `vector_part`, so this combination is an
///   inconsistent slot rather than a normal one
/// - list 3: `OverCapacity` (length 900 in a 1-slot allocation)
/// - list 4: absurd `allocated` - `Walked`, but `capacity_sane` is false
/// - list 5: `NoVector` (null `vector_part`, non-zero length), with an assoc
///   tree that must *not* be walked
/// - list 6: `LengthAbsurd` (9M elements, past `MAX_SANE_LIST_LEN`)
fn build_list_table() -> (usize, usize) {
	let l0 = leak(RawList {
		vector_part: leak_slice(vec![Value { tag: 0x2A, data: 1 }, list_value(1)]),
		assoc_part: std::ptr::null_mut(),
		allocated: 4,
		length: 2,
		ref_count: 1,
		_catch_frame: 0,
	});

	let assoc = leak(AssocNode {
		key: Value { tag: 6, data: 900 },
		value: list_value(2),
		left: std::ptr::null_mut(),
		right: std::ptr::null_mut(),
	});
	let l1 = leak(RawList {
		vector_part: leak_slice(vec![VICTIM, Value { tag: 6, data: 900 }]),
		assoc_part: assoc,
		allocated: 2,
		length: 2,
		ref_count: 2,
		_catch_frame: 0,
	});

	// An empty vector part with a live assoc tree - a combination that cannot
	// occur on well-formed data, since an assoc entry's key lives in the
	// vector. Here so the walk is pinned to *not* follow it: the tree walker
	// checks its node pointers for null and nothing else.
	let l2_assoc = leak(AssocNode {
		key: Value { tag: 6, data: 901 },
		value: Value { tag: 0x2A, data: 7 },
		left: std::ptr::null_mut(),
		right: std::ptr::null_mut(),
	});
	let l2 = leak(RawList {
		vector_part: leak_slice(vec![Value { tag: 0, data: 0 }]),
		assoc_part: l2_assoc,
		allocated: 1,
		length: 0,
		ref_count: 1,
		_catch_frame: 0,
	});

	let l3 = leak(RawList {
		vector_part: leak_slice(vec![Value { tag: 0, data: 0 }]),
		// Mid-resize garbage: claims 900 elements in a 1-slot allocation.
		// Walking this is the crash the guard exists to prevent.
		allocated: 1,
		length: 900,
		assoc_part: std::ptr::null_mut(),
		ref_count: 1,
		_catch_frame: 0,
	});

	let l4 = leak(RawList {
		vector_part: leak_slice(vec![Value { tag: 0x2A, data: 5 }]),
		assoc_part: std::ptr::null_mut(),
		// A census would charge 8 * this = ~34 GB if it trusted the number.
		allocated: u32::MAX,
		length: 1,
		ref_count: 1,
		_catch_frame: 0,
	});

	let l5 = leak(RawList {
		// Claims three elements but points at nothing. An assoc tree here must
		// also go unvisited - a slot this wrong is not one to trust further.
		vector_part: std::ptr::null_mut(),
		assoc_part: l2_assoc,
		allocated: 4,
		length: 3,
		ref_count: 1,
		_catch_frame: 0,
	});

	let l6 = leak(RawList {
		vector_part: leak_slice(vec![Value { tag: 0, data: 0 }]),
		assoc_part: std::ptr::null_mut(),
		// Past MAX_SANE_LIST_LEN in both fields, so `length <= allocated` holds
		// and only the absurdity check can catch it.
		allocated: 9_000_000,
		length: 9_000_000,
		ref_count: 1,
		_catch_frame: 0,
	});

	let table: Vec<*const u8> = vec![
		l0 as *const u8,
		l1 as *const u8,
		l2 as *const u8,
		l3 as *const u8,
		l4 as *const u8,
		l5 as *const u8,
		l6 as *const u8,
	];
	let len = table.len() as u32;
	let array = leak_slice(table);
	(leak(array) as usize, leak(len) as usize)
}

/// Build the turf var table. Four buckets - a power of two, because the walk
/// rejects anything else as a mis-resolved global. Covers every branch in
/// `walk_turfs`:
///
/// - bucket 0: empty (null head)
/// - bucket 1: **a collision** - cell 5 then cell 9, so chain-following and
///   visit order are both pinned
/// - bucket 2: cell 12 with an empty VarBlock - the lazily-absent case, where
///   the node exists but has no rows yet
/// - bucket 3: a bogus head pointer, which must be skipped rather than
///   dereferenced
///
/// Returns `(table_addr, mask_addr)` - the walk reads `mask + 1` buckets, which
/// is how BYOND itself sizes the array.
fn build_turf_table() -> (usize, usize) {
	let cell9 = leak(TurfVarNode {
		cell: 9,
		next: std::ptr::null(),
		var_block: var_block(vec![entry(VAR_NAME, Value { tag: 6, data: 7 })]),
	});
	let cell5 = leak(TurfVarNode {
		cell: 5,
		next: cell9,
		// The whole point of closing this blind spot: a turf holding a list.
		var_block: var_block(vec![
			entry(VAR_HELD_REF, VICTIM),
			entry(VAR_REAGENT_LIST, list_value(1)),
		]),
	});
	let cell12 = leak(TurfVarNode {
		cell: 12,
		next: std::ptr::null(),
		var_block: var_block(Vec::new()),
	});

	let buckets: Vec<*const TurfVarNode> = vec![
		std::ptr::null(),
		cell5,
		cell12,
		// Below MIN_PLAUSIBLE_PTR: a mis-resolved global would look like this,
		// and dereferencing it is the fault the backstop exists to prevent.
		0x1234 as *const TurfVarNode,
	];
	let mask = (buckets.len() - 1) as u32;
	let array = leak_slice(buckets);
	(leak(array) as usize, leak(mask) as usize)
}

/// Build the cell-tracking bucket array, sharing the turf table's mask (four
/// buckets):
///
/// - bucket 0: empty
/// - bucket 1: **a collision** - cell 25 with neither vector (the null-pointer
///   case, which is every turf that never had one), then cell 21, whose
///   `vis_contents` holds the victim and whose `vis_locs` holds an unrelated
///   value. The victim sits on the *second* node, so a one-node budget drops it
///   and a scan that does not notice reports less than the serial walk.
/// - bucket 2: a bogus head pointer, which must be skipped rather than
///   dereferenced
/// - bucket 3: empty
fn build_cell_tracking_table() -> usize {
	let cell21 = leak(CellTrackingNode {
		cell: 21,
		next: std::ptr::null(),
		obj_contents_head: 0xFFFF,
		mob_contents_head: 0xFFFF,
		attached_images: 0,
		vis_contents: leak(value_vector(vec![VICTIM])),
		vis_locs: leak(value_vector(vec![Value { tag: 0x2A, data: 9 }])),
	});
	let cell25 = leak(CellTrackingNode {
		cell: 25,
		next: cell21,
		obj_contents_head: 0xFFFF,
		mob_contents_head: 0xFFFF,
		attached_images: 0,
		vis_contents: std::ptr::null(),
		vis_locs: std::ptr::null(),
	});
	let buckets: Vec<*const CellTrackingNode> = vec![
		std::ptr::null(),
		cell25,
		0x1234 as *const CellTrackingNode,
		std::ptr::null(),
	];
	leak(leak_slice(buckets)) as usize
}

/// Build the alist table. Three slots:
///
/// - alist 0: a three-node BST, so traversal order can be compared against the
///   list path's (right, then node, then left)
/// - alist 1: a free slot - a NULL pointer, which is what BYOND leaves behind
/// - alist 2: two nodes, one whose value is list 0 (the alist -> list owner
///   edge) and one whose value is alist 0 (the alist -> alist one). Datum 3
///   holds alist 2, so the chain victim -> alist 0 -> alist 2 -> datum 3 is
///   real.
fn build_alist_table() -> (usize, usize) {
	let left = leak(AssocNode {
		key: Value { tag: 6, data: 910 },
		value: Value { tag: 0x2A, data: 1 },
		left: std::ptr::null_mut(),
		right: std::ptr::null_mut(),
	});
	let right = leak(AssocNode {
		key: Value { tag: 6, data: 912 },
		value: VICTIM,
		left: std::ptr::null_mut(),
		right: std::ptr::null_mut(),
	});
	let root = leak(AssocNode {
		key: Value { tag: 6, data: 911 },
		value: Value { tag: 0x2A, data: 2 },
		left,
		right,
	});
	let a2_right = leak(AssocNode {
		key: Value { tag: 6, data: 914 },
		value: alist_value(0),
		left: std::ptr::null_mut(),
		right: std::ptr::null_mut(),
	});
	let a2_root = leak(AssocNode {
		key: Value { tag: 6, data: 913 },
		value: list_value(0),
		left: std::ptr::null_mut(),
		right: a2_right,
	});
	// Each live slot points at a separate malloc(8): +0 BST root, +4 refcount.
	// Spelled as a struct rather than a `[u32; 2]` so the root stays a real
	// pointer - casting one through u32 would truncate on a 64-bit host and the
	// only symptom would be a test that mysteriously walks nothing.
	#[repr(C)]
	struct AlistRecord {
		root: *const AssocNode,
		ref_count: u32,
	}
	let a0 = leak(AlistRecord { root, ref_count: 1 });
	let a2 = leak(AlistRecord {
		root: a2_root,
		ref_count: 1,
	});

	let table: Vec<*const u8> = vec![a0 as *const u8, std::ptr::null(), a2 as *const u8];
	let len = table.len() as u32;
	let array = leak_slice(table);
	(leak(array) as usize, leak(len) as usize)
}

/// Global slots: one holding a list, one holding the victim, one empty.
fn build_globals() -> (usize, usize, usize) {
	let values = vec![
		list_value(0),
		VICTIM,
		Value { tag: 0, data: 0 }, // dead slot, must not count as live
	];
	let names = vec![GLOBAL_CLIENTS, GLOBAL_MEOW, 0];
	let len = values.len() as u32;
	let values_ptr = leak_slice(values);
	let names_ptr = leak_slice(names);
	(
		leak(values_ptr) as usize,
		leak(names_ptr) as usize,
		leak(len) as usize,
	)
}

/// A zeroed, 8-byte-aligned blob of `size` bytes, for the two structs the
/// suspended-proc walk reads by raw offset rather than through a Rust type.
fn leak_blob(size: usize) -> *mut u8 {
	leak_slice(vec![0u64; size.div_ceil(8)]) as *mut u8
}

unsafe fn write_u32(blob: *mut u8, offset: usize, v: u32) {
	unsafe { std::ptr::write(blob.add(offset) as *mut u32, v) };
}

unsafe fn write_value(blob: *mut u8, offset: usize, v: Value) {
	unsafe { std::ptr::write(blob.add(offset) as *mut Value, v) };
}

/// A number Value, for slots that must be visited but match nothing.
pub fn num(n: u32) -> Value {
	Value { tag: 0x2A, data: n }
}

unsafe fn write_ptr<T>(blob: *mut u8, offset: usize, p: *const T) {
	unsafe { std::ptr::write(blob.add(offset) as *mut *const T, p) };
}

/// One saved outer-loop node over `items`, with `next` as its link.
fn leak_loop_node(kind: u8, items: Vec<Value>, next: *const u8) -> *const u8 {
	let node = leak_blob(36);
	let len = items.len() as u32;
	unsafe {
		write_ptr(node, globals::ITER_NODE_ARRAY_OFFSET, leak_slice(items));
		write_u32(node, globals::ITER_NODE_ALLOCATED_OFFSET, len);
		write_u32(node, globals::ITER_NODE_LENGTH_OFFSET, len);
		*node.add(globals::ITER_NODE_KIND_OFFSET) = kind;
		write_ptr(node, globals::ITER_NODE_NEXT_OFFSET, next);
	}
	node
}

/// One sleeping chain, wired into the list table above so its list chains are
/// real. The outermost frame, `PROC_ID`:
///
/// - `usr` holds the victim outright
/// - `src` holds list 1, which directly contains the victim (one hop)
/// - `.` holds list 0, which holds list 1 (two hops - the transitive case)
/// - local #0 is empty, local #1 holds list 3, which contains nothing. That is
///   the negative arm: a list-typed value alone must not produce a row.
/// - the running loop's copy holds a number, then list 1
/// - one argument, `cache`, `cache_key` and one stack slot, all numbers
/// - two saved outer loops: a list copy, then a two-turf `block()` whose
///   counter block holds the victim's bits. The walk must skip that one.
///
/// Its `parent_context` points down at the callee's copy, `CALLEE_PROC_ID`,
/// whose one argument is the victim. Nothing else holds anything there.
///
/// Fields are written at the `globals::PROC_INSTANCE_*` / `globals::EC_*`
/// offsets the walk itself reads, so the fixture follows the Windows/Linux
/// split in `EC_DOT_OFFSET` and friends for free.
///
/// Returns `(front_addr, back_addr, buffer_addr)`.
fn build_suspended_procs() -> (usize, usize, usize) {
	// 152 bytes: the Windows ExecutionContext. Linux's is 148 and reads lower
	// offsets, so one size covers both.
	let callee_ec = leak_blob(152);
	let callee_pi = leak_blob(144);
	unsafe {
		write_u32(callee_ec, globals::EC_FILENAME_OFFSET, PROC_FILENAME);
		write_u32(callee_ec, globals::EC_LINE_OFFSET, CALLEE_LINE);
		write_ptr(callee_ec, globals::EC_PROC_INSTANCE_OFFSET, callee_pi);

		write_u32(
			callee_pi,
			globals::PROC_INSTANCE_PROC_ID_OFFSET,
			CALLEE_PROC_ID,
		);
		write_ptr(callee_pi, globals::PROC_INSTANCE_CONTEXT_OFFSET, callee_ec);
		write_u32(callee_pi, globals::PROC_INSTANCE_ARGS_COUNT_OFFSET, 1);
		write_ptr(
			callee_pi,
			globals::PROC_INSTANCE_ARGS_OFFSET,
			leak_slice(vec![VICTIM]),
		);
	}

	let turf_block = leak_loop_node(
		globals::ITER_KIND_TURF_BLOCK,
		vec![VICTIM; 6],
		std::ptr::null(),
	);
	let outer_loop = leak_loop_node(5, vec![num(6)], turf_block);

	let ec = leak_blob(152);
	let pi = leak_blob(144);
	unsafe {
		write_u32(ec, globals::EC_FILENAME_OFFSET, PROC_FILENAME);
		write_u32(ec, globals::EC_LINE_OFFSET, 12);
		write_ptr(ec, globals::EC_PROC_INSTANCE_OFFSET, pi);
		write_ptr(ec, globals::EC_PARENT_CONTEXT_OFFSET, callee_ec);
		write_value(ec, globals::EC_DOT_OFFSET, list_value(0));
		write_value(ec, globals::EC_CACHE_OFFSET, num(1));
		write_value(ec, globals::EC_CACHE_KEY_OFFSET, num(2));
		write_ptr(
			ec,
			globals::EC_LOCALS_PTR_OFFSET,
			leak_slice(vec![Value { tag: 0, data: 0 }, list_value(3)]),
		);
		std::ptr::write(ec.add(globals::EC_LOCALS_COUNT_OFFSET) as *mut u16, 2);
		write_ptr(ec, globals::EC_STACK_OFFSET, leak_slice(vec![num(3)]));
		std::ptr::write(ec.add(globals::EC_STACK_SIZE_OFFSET) as *mut u16, 1);
		// Allocated past length, the way BYOND leaves it.
		write_ptr(
			ec,
			globals::EC_ITERATOR_OFFSET,
			leak_slice(vec![num(4), list_value(1), num(0), num(0)]),
		);
		write_u32(ec, globals::EC_ITERATOR_ALLOCATED_OFFSET, 4);
		write_u32(ec, globals::EC_ITERATOR_LENGTH_OFFSET, 2);
		*ec.add(globals::EC_ITERATOR_KIND_OFFSET) = 5;
		write_ptr(ec, globals::EC_ITERATOR_STACK_OFFSET, outer_loop);

		write_u32(pi, globals::PROC_INSTANCE_PROC_ID_OFFSET, PROC_ID);
		write_value(pi, globals::PROC_INSTANCE_USR_OFFSET, VICTIM);
		write_value(pi, globals::PROC_INSTANCE_SRC_OFFSET, list_value(1));
		write_u32(pi, globals::PROC_INSTANCE_ARGS_COUNT_OFFSET, 1);
		write_ptr(
			pi,
			globals::PROC_INSTANCE_ARGS_OFFSET,
			leak_slice(vec![num(7)]),
		);
		write_ptr(pi, globals::PROC_INSTANCE_CONTEXT_OFFSET, ec);
	}

	// Index 0 sits below `front` and must never be walked. A readable decoy
	// rather than a bogus pointer: `walk_suspended_procs` has only a null
	// check, so a bad pointer would fault, and under plain `cargo test`
	// (threads in one process) that takes down the whole crate instead of
	// naming the bug.
	let decoy = leak_blob(144);
	unsafe { write_u32(decoy, globals::PROC_INSTANCE_PROC_ID_OFFSET, DECOY_PROC_ID) };

	let buffer: Vec<*const u8> = vec![decoy as *const u8, pi as *const u8, std::ptr::null()];
	let buffer_ptr = leak_slice(buffer);
	(
		leak(1u32) as usize,
		leak(3u32) as usize,
		leak(buffer_ptr) as usize,
	)
}

/// Two client-wait entries. Slot 0 is free: null frame, but its Value still
/// holds the victim's bits, so walking it by mistake shows up. Slot 1 is a
/// live wait by `WAITING_PROC_ID`, whose entry Value is the victim and whose
/// owner is client 0.
///
/// Returns `(table_addr, count_addr)`.
fn build_client_waits() -> (usize, usize) {
	let size = globals::CLIENT_WAIT_ENTRY_SIZE;
	let table = leak_blob(size * 2);
	let pi = leak_blob(144);
	unsafe {
		write_u32(pi, globals::PROC_INSTANCE_PROC_ID_OFFSET, WAITING_PROC_ID);

		write_value(table, globals::CLIENT_WAIT_VALUE_OFFSET, VICTIM);
		let live = table.add(size);
		write_value(live, globals::CLIENT_WAIT_VALUE_OFFSET, VICTIM);
		write_value(live, globals::CLIENT_WAIT_OWNER_OFFSET, Value {
			tag: 5,
			data: 0,
		});
		write_ptr(live, globals::CLIENT_WAIT_FRAME_OFFSET, pi);
	}
	(leak(table as *const u8) as usize, leak(2u32) as usize)
}

/// Shape of the heap above, so assertions don't restate the layout.
#[derive(Debug, Clone, Copy)]
pub struct FakeHeap {
	pub datum_slots: usize,
	/// Non-null datum slots, including the one mid-deletion.
	pub live_datums: usize,
	/// Datum slots actually walked - the mid-deletion one is skipped.
	pub walked_datums: usize,
	pub list_slots: usize,
	pub global_slots: usize,
	/// Buckets in the turf table - `mask + 1`, and what `table_done` reports.
	pub turf_buckets: usize,
	/// Turf nodes actually reached; the bogus bucket head contributes none.
	pub turf_nodes: usize,
	/// Turf nodes whose VarBlock had rows - the empty one is excluded.
	pub turf_walked_varblocks: usize,
	pub alist_slots: usize,
	/// Alist slots with a non-null record; the free slot is excluded.
	pub live_alists: usize,
	/// Cell-tracking nodes the turf vis walk reaches; the bogus bucket head
	/// contributes none.
	pub turf_vis_nodes: usize,
	/// Sleeping proc frames actually walked - the decoy below `front` and the
	/// null slot above it are not among them.
	pub suspended_procs: usize,
}

const SHAPE: FakeHeap = FakeHeap {
	datum_slots: 4,
	live_datums: 3,
	walked_datums: 2,
	list_slots: 7,
	global_slots: 3,
	turf_buckets: 4,
	turf_nodes: 3,
	turf_walked_varblocks: 2,
	alist_slots: 3,
	live_alists: 2,
	turf_vis_nodes: 2,
	suspended_procs: 1,
};

static BUILD: Once = Once::new();

/// Install the fake heap (once per process) and describe its shape.
///
/// Every test that walks must call this first; it is safe to call from many
/// tests concurrently.
pub fn heap() -> FakeHeap {
	BUILD.call_once(|| {
		let (datum_ptr, datum_count) = build_datum_table();
		let (atom_ptr, atom_count) = build_atom_table();
		let (area_ptr, area_count) = build_area_table();
		let (list_ptr, list_count) = build_list_table();
		let (turf_ptr, turf_mask) = build_turf_table();
		let cell_tracking_ptr = build_cell_tracking_table();
		let (alist_ptr, alist_count) = build_alist_table();
		let (global_values, variable_names, global_count) = build_globals();
		let (suspended_front, suspended_back, suspended_buffer) = build_suspended_procs();
		let (client_wait_table, client_wait_table_count) = build_client_waits();

		let mut coverage = [Coverage::Unavailable; 19];
		for unit in [
			ScanUnit::Datum,
			ScanUnit::AtomA,
			ScanUnit::Area,
			ScanUnit::List,
			ScanUnit::GlobalVars,
			ScanUnit::Turf,
			ScanUnit::TurfVis,
			ScanUnit::Alist,
			ScanUnit::Suspended,
			ScanUnit::ClientWait,
		] {
			coverage[unit as usize] = Coverage::Scanned;
		}
		// AtomB, Image, Client, Strings, ObjType and ProcDefs stay Unavailable
		// on purpose: the walk has to skip them cleanly, and a test asserting
		// "atom_b reported zeros" is asserting exactly that. ProcDefs in
		// particular keeps `proc_path_id`'s unavailable branch live, which is
		// what a sleeping proc frame hits here.

		crate::symbols::init_for_test(Symbols {
			build: 1687,
			coverage,
			erase_ref: 0,
			datum_table_ptr: datum_ptr,
			datum_table_count: datum_count,
			atom_a_table_ptr: atom_ptr,
			atom_a_table_count: atom_count,
			atom_b_table_ptr: 0,
			atom_b_table_count: 0,
			strings_table: 0,
			strings_len: 0,
			global_values_ptr: global_values,
			global_value_count: global_count,
			variable_names_ptr: variable_names,
			obj_type_table: 0,
			obj_type_count: 0,
			list_table_ptr: list_ptr,
			list_table_count: list_count,
			image_table_ptr: 0,
			image_table_count: 0,
			area_table_ptr: area_ptr,
			area_table_count: area_count,
			client_table_ptr: 0,
			client_table_count: 0,
			client_mob_offset: 0,
			client_slot_a_offset: 0,
			client_slot_b_offset: 0,
			client_varblock_offset: 0,
			client_world_slot_offset: 0,
			client_screen_offset: 0,
			client_images_offset: 0,
			suspended_procs_front: suspended_front,
			suspended_procs_back: suspended_back,
			suspended_procs_buffer: suspended_buffer,
			procdefs_table: 0,
			procdefs_len: 0,
			turf_var_table: turf_ptr,
			cell_hash_bucket_mask: turf_mask,
			cell_image_tracking_buckets: cell_tracking_ptr,
			alist_table_ptr: alist_ptr,
			alist_table_count: alist_count,
			client_wait_table,
			client_wait_table_count,
		});
	});
	SHAPE
}
