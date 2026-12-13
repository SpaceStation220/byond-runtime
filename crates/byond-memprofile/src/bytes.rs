//! Per-instance byte formulas.
//!
//! Two policies, one formula set. See byond-re's GetServerMemUsage notes
//! for the derivation - the short version is that BYOND's own accounting uses
//! several stale constants, so a tool has to pick which question it answers:
//!
//! - [`Sizing::True`] reports what is actually allocated, using the real struct
//!   sizes from byond-re's struct layouts.
//! - [`Sizing::ByondCompat`] reproduces `GetServerMemUsage`'s arithmetic
//!   verbatim, wrong constants included, so its output can be diffed against
//!   BYOND's. That diff is the only thing that proves the walk visits the same
//!   set of objects BYOND does - without it a missed table looks identical to a
//!   correct scan.
//!
//! After scoping compat to the `objects` section the two currently produce the
//! **same** number. They differed in one term until 2026-08-04 - an
//! `AssociativeListEntry` was believed to be 24 bytes against BYOND's charged
//! 32 - but the node really is 32 (byond-re's list layouts), so that term
//! went away. The split is kept anyway: the compat diff earns its keep as a
//! coverage check on *which objects* the walk visits, and that does not depend
//! on the two arithmetics disagreeing. The `4 * table_count` pointer-array
//! prefix is real under both (the array is genuinely allocated); true-bytes
//! reports it as its own line rather than smearing it across typepaths.
//!
//! # Formula evidence, not the runtime support gate
//!
//! Runtime census support is separately bounded by the platform catalogs; see
//! the crate README. The formula observations below do not widen that gate.
//!
//! Windows 516.1669..=1687 and Linux 516.1659..=1687, each read off its own
//! binaries. Within a platform every constant here is build-invariant with
//! **one exception**: the client base size grows by 8 at 516.1684, so
//! [`client_base`] takes the running build instead of being a `const`. A second
//! build-dependent constant should be treated as a reason to re-check the rest
//! rather than as a pattern to follow.
//!
//! # Linux
//!
//! Re-derived, not assumed - the superseded claim that instance offsets are
//! platform-independent is false. The following sizes and offsets differ:
//!
//! | Constant | Windows | Linux |
//! |---|---|---|
//! | [`OBJ_BASE`] | 172 | 168 |
//! | [`MOB_BASE`] | 204 | 200 |
//! | [`APPEARANCE_BASE`] | 240 | 236 |
//! | `MOB_EXTRA_CHAIN` | +184 | +180 |
//! | `IMAGE_EXTRA_BYTES` | 272 | 268 |
//! | [`client_base`] | 1200 / 1208 | 1160 / 1168 |
//!
//! plus the two `ExecutionContext` field offsets and its true size (152 Windows
//! / 148 Linux), which ride the documented 4-byte Linux shift
//! (byond-re's execution context layout).
//! Everything else - every VarBlock offset, the whole `vis` pair, both chain
//! strides, the datum/image/list/area/turf-node/string bases and the 32-byte
//! assoc node - is byte-identical on both platforms.
//!
//! The appearance slot size comes from the 516.1687 pool allocation.
//! The other Linux rows come from allocations and field reads in
//! `libbyond.so` on 516.1659, 1681 and 1684.

/// Which set of constants to charge with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sizing {
	/// Real allocated bytes, from byond-re's struct layouts.
	True,
	/// BYOND's own arithmetic, stale constants included.
	ByondCompat,
}

impl Sizing {
	/// 32 under both: an `AssociativeListEntry` is a 32-byte `malloc(0x20)`,
	/// and `assoc_tree_mem_bytes` charges 32, so BYOND is right here. `True`
	/// said 24 until 2026-08-04, from a doc that had only read the teardown
	/// path.
	///
	/// Kept as a `match` rather than folded into a const so the next constant
	/// that *does* diverge has somewhere to go.
	#[must_use]
	pub fn assoc_node_bytes(self) -> u64 {
		match self {
			Sizing::True | Sizing::ByondCompat => 32,
		}
	}
}

// Base sizes, each traced to its allocation site in IDA.
/// `malloc(0x1C)` in the datum allocator.
pub const DATUM_BASE: u64 = 28;
/// `malloc(0xAC)` in `create_obj`.
#[cfg(target_os = "windows")]
pub const OBJ_BASE: u64 = 172;
/// `malloc(0xA8)` in `create_obj` - four bytes smaller than Windows, on every
/// Linux build checked (516.1659 `sub_31C5D0`, 1681 `sub_334450`, 1684
/// `sub_3345F0`). Not a rounding difference: `get_instance_mem_stats` charges
/// exactly 168 there too, and no Linux build allocates `0xAC`.
#[cfg(target_os = "linux")]
pub const OBJ_BASE: u64 = 168;
/// `malloc(0xCC)` in `create_mob`.
#[cfg(target_os = "windows")]
pub const MOB_BASE: u64 = 204;
/// `malloc(0xC8)` in `create_mob` (516.1659 `sub_31CE40`, 1681 `sub_3335F0`,
/// 1684 `sub_333790`). Same four-byte gap as [`OBJ_BASE`], and the mob-only
/// chain at `MOB_EXTRA_CHAIN` moves with it.
#[cfg(target_os = "linux")]
pub const MOB_BASE: u64 = 200;
/// `malloc(0x18)` in the list allocator / Linux `AllocList`.
pub const LIST_BASE: u64 = 24;
/// One pooled record, including its tree links.
/// The slot stride in `appearance_slot_free` matches the allocation on
/// 516.1687.
#[cfg(target_os = "windows")]
pub const APPEARANCE_BASE: u64 = 240;
#[cfg(target_os = "linux")]
pub const APPEARANCE_BASE: u64 = 236;
/// `malloc(0x50)` in the image constructor at `0x20C4B0`, Windows 516.1669.
/// Confirmed 2026-08-02 - see byond-re's atom instance layouts. It was the
/// one base size that had only BYOND's accounting figure behind it; the
/// constructor's highest field write lands at `+0x4C`, exactly size-4.
pub const IMAGE_BASE: u64 = 80;
/// Whether [`IMAGE_BASE`] traces to an allocation site rather than to BYOND's
/// accounting. Now true; `report::format_footer` used it to disclose the gap.
pub const IMAGE_BASE_VERIFIED: bool = true;

/// `malloc(0x3C)` in `create_area` (`0x2125F0`, Win 516.1669), the sole
/// allocation site for `area_table_ptr` entries - the other two writes to that
/// global are world teardown nulling it out. Confirmed 2026-08-02: the
/// constructor `area_init` (`0x206770`) tops out at `[area+56] = 1`, exactly
/// size-4, and `area_delete` calls plain `free` rather than a sized delete.
///
/// Stable across every locally available build: Windows 516.1659, 1669, 1679,
/// 1682, 1684, 1685, 1687 and Linux 516.1675 all `malloc(0x3C)`.
pub const AREA_BASE: u64 = 60;

/// Client base size before the 516.1684 growth: `operator new(0x4B0)` on
/// Windows 516.1659..=1682, `operator new(0x488)` on Linux 516.1659..=1681.
#[cfg(target_os = "windows")]
const CLIENT_BASE_PRE_GROWTH: u64 = 1200;
#[cfg(target_os = "linux")]
const CLIENT_BASE_PRE_GROWTH: u64 = 1160;
/// Client base size after it: `operator new(0x4B8)` on Windows 516.1684..=1687,
/// `operator new(0x490)` on Linux 516.1684..=1687.
#[cfg(target_os = "windows")]
const CLIENT_BASE_POST_GROWTH: u64 = 1208;
#[cfg(target_os = "linux")]
const CLIENT_BASE_POST_GROWTH: u64 = 1168;
/// First build verified to allocate the larger client. Both platforms grow by
/// exactly 8 at the same build, which is the same field insertion
/// byond-re's version split table records from the offset side.
///
/// The gap this leaves is narrower on Linux: 516.1681 is available and still
/// allocates the smaller size, so the Linux change lands in `(1681, 1684]`,
/// against `(1682, 1684]` on Windows. Either way a build inside the gap is
/// charged 8 bytes per client too little, and there is no runtime way to do
/// better: a struct size has no code site to scan for, unlike every address in
/// `byond_scan`'s catalog.
const CLIENT_GROWTH_BUILD: u32 = 1684;

/// Bytes for the client struct itself, before its VarBlock.
///
/// Unlike every other base here this one is **not** constant across builds, so
/// it takes the running build rather than being a `const`. Traced to
/// `client_connection_alloc` (`0x1C7B50` on Win 516.1669), which is the only
/// site that stores into `client_table_ptr`. Three independent witnesses agree
/// on each value: the `operator new` size, the sized `operator delete` on the
/// normal destruction path, and the sized delete in the constructor's SEH
/// unwind funclet - and all three moved together at 1684.
#[must_use]
pub fn client_base(build: u32) -> u64 {
	if build >= CLIENT_GROWTH_BUILD {
		CLIENT_BASE_POST_GROWTH
	} else {
		CLIENT_BASE_PRE_GROWTH
	}
}

/// One `VarArrayEntry`. Both policies agree, and both charge **capacity**, not
/// live count - the array really is `realloc`'d to capacity.
pub const VAR_ENTRY_BYTES: u64 = 16;

/// Each slot of a table's pointer array.
pub const TABLE_SLOT_BYTES: u64 = 4;

// Instance field offsets, Windows 516.1669..=1687.
const OBJ_VARBLOCK: usize = 48;
const OBJ_VIS_CONTENTS: usize = 80;
const OBJ_VIS_LOCS: usize = 84;
const OBJ_IMAGE_CHAIN: usize = 76;
const OBJ_VERBS: usize = 44;
/// The mob-only second image chain. Four bytes earlier on Linux, tracking the
/// four-byte-smaller [`MOB_BASE`] - read off Linux `get_instance_mem_stats`
/// case 3 at 516.1659, 1681 and 1684, all `+ 180`.
#[cfg(target_os = "windows")]
const MOB_EXTRA_CHAIN: usize = 184;
#[cfg(target_os = "linux")]
const MOB_EXTRA_CHAIN: usize = 180;
const IMAGE_VARBLOCK: usize = 8;
const IMAGE_VIS_CONTENTS: usize = 36;
const IMAGE_VIS_LOCS: usize = 40;
const IMAGE_VERBS: usize = 32;
const IMAGE_EXTRA_FLAG: usize = 52;
/// Charged when `img[+52]` is non-null. Real, not a fudge: the constructor
/// fills that field with `operator new(0x110)` at `0x20C804`, and `0x110` is
/// 272. Role of the sub-object is still unidentified.
#[cfg(target_os = "windows")]
const IMAGE_EXTRA_BYTES: u64 = 272;
/// `malloc(0x10C)` - 268 - in the Linux image constructor, which is the same
/// function that `malloc(0x50)`s the image itself (516.1659 `sub_2F0F80`, 1681
/// `sub_2FC7E0`, 1684 `sub_2FC980`). Real there too: `get_instance_mem_stats`
/// charges 268 to match.
#[cfg(target_os = "linux")]
const IMAGE_EXTRA_BYTES: u64 = 268;
const DATUM_VARBLOCK: usize = 4;
/// An area is not an obj - its VarBlock sits at +40, not +48, and it carries
/// none of the `vis_contents` / image-chain / 72-byte-chain fields.
const AREA_VARBLOCK: usize = 40;

/// `VarBlock+6` is `var_capacity`, so a VarBlock at instance offset `n` has its
/// capacity at `n + 6`.
const VARBLOCK_CAPACITY: usize = 6;

/// Bytes per node of the 72-byte chain at `atom+44`, `next` at `+56`.
///
/// BYOND's accounting charges this and the analysis doc calls it the verb
/// chain. That label is wrong - verbs live in a misc at `appearance+64`, and
/// world teardown releases only appearances and strings off these nodes, no
/// `Value`s. What they actually are is unconfirmed; the byte term is BYOND's
/// and is reproduced as-is.
const VERB_NODE_BYTES: u64 = 72;
const VERB_NEXT: usize = 56;
/// Bytes per image-tracking chain node. `next` is at `+4`.
const IMAGE_CHAIN_NODE_BYTES: u64 = 8;
const IMAGE_CHAIN_NEXT: usize = 4;

/// Cycle guard for the singly-linked chains below. A corrupt `next` pointer
/// would otherwise spin forever inside a DM call. Nothing on a real world comes
/// anywhere near this.
const MAX_CHAIN_NODES: u64 = 1_000_000;

/// Reject pointers into the bottom 64KB - no real heap allocation lives there,
/// so this is a mis-resolved offset rather than data. Same backstop the walk
/// uses on `var_array_ptr`.
fn plausible(ptr: *const u8) -> bool {
	!ptr.is_null() && (ptr as usize) >= 0x10000
}

unsafe fn read_ptr(instance: *const u8, offset: usize) -> *const u8 {
	*(instance.add(offset) as *const *const u8)
}

/// `inst[ptr_offset] ? 16 * var_capacity : 0`.
///
/// # Safety
/// `instance` must point at a live object whose layout puts a VarBlock at
/// `varblock_offset`.
pub unsafe fn varblock_bytes(instance: *const u8, varblock_offset: usize) -> u64 {
	if !plausible(read_ptr(instance, varblock_offset)) {
		return 0;
	}
	let capacity = *(instance.add(varblock_offset + VARBLOCK_CAPACITY) as *const u16);
	VAR_ENTRY_BYTES * u64::from(capacity)
}

/// `inst[offset] ? 8 * allocated : 0`, for the `vis_contents` / `vis_locs`
/// containers hanging off atoms, images and turf nodes.
///
/// **These are not `RawList`s**, though they are easy to take for one. A
/// `RawList` is 24
/// bytes with `assoc_part` at `+4` and `length` at `+12`; this is a 16-byte
/// anonymous `{ Value* data; u32 count; u32 allocated; void* freelist_next }`
/// allocated by `sub_1F9710` as `operator new(0x10)` and pooled on a private
/// freelist. It has no list-table id, which is why `get_indexed_element`
/// dispatches it on its own tags (0x4B..0x4D, 0x54) rather than as tag 15.
///
/// The arithmetic is unaffected - `allocated` sits at `+8` in both layouts, so
/// `8 * allocated` is right either way. The name matters because reading
/// `length` or `assoc_part` off one of these would be garbage.
///
/// # Safety
/// `instance + offset` must hold a `ValueVector*` or null.
pub unsafe fn value_vector_bytes(instance: *const u8, offset: usize) -> u64 {
	let vector = read_ptr(instance, offset);
	if !plausible(vector) {
		return 0;
	}
	let allocated = *(vector.add(VALUE_VECTOR_ALLOCATED) as *const u32);
	// Same reasoning as `ListRef::capacity_sane`: nothing bounds this field,
	// and one corrupt slot would otherwise book tens of gigabytes.
	if !allocated_sane(allocated) {
		return 0;
	}
	8 * u64::from(allocated)
}

/// Capacity field of a `ValueVector`. Same offset a `RawList` keeps it at,
/// which is why mislabeling these never produced a wrong number.
const VALUE_VECTOR_ALLOCATED: usize = 8;

/// Whether a `RawList.allocated` is plausible enough to multiply by 8.
#[must_use]
pub fn allocated_sane(allocated: u32) -> bool {
	allocated as usize <= MAX_SANE_ALLOCATED
}

/// Matches the walk's `MAX_SANE_LIST_LEN`.
const MAX_SANE_ALLOCATED: usize = 8_000_000;

/// Count nodes in a singly-linked chain whose `next` sits at `next_offset`.
unsafe fn chain_len(head: *const u8, next_offset: usize) -> u64 {
	let mut node = head;
	let mut count = 0u64;
	while plausible(node) && count < MAX_CHAIN_NODES {
		count += 1;
		node = read_ptr(node, next_offset);
	}
	count
}

/// Bytes for a datum: header plus its var array.
///
/// # Safety
/// `instance` must point at a live `Datum`.
pub unsafe fn datum_bytes(instance: *const u8) -> u64 {
	DATUM_BASE + varblock_bytes(instance, DATUM_VARBLOCK)
}

/// Bytes for an obj (atom table A).
///
/// # Safety
/// `instance` must point at a live obj.
pub unsafe fn obj_bytes(instance: *const u8) -> u64 {
	OBJ_BASE + atom_common_bytes(instance)
}

/// Bytes for a mob (atom table B) - obj's terms plus a second image chain.
///
/// # Safety
/// `instance` must point at a live mob.
pub unsafe fn mob_bytes(instance: *const u8) -> u64 {
	MOB_BASE
		+ atom_common_bytes(instance)
		+ IMAGE_CHAIN_NODE_BYTES * chain_len(read_ptr(instance, MOB_EXTRA_CHAIN), IMAGE_CHAIN_NEXT)
}

unsafe fn atom_common_bytes(instance: *const u8) -> u64 {
	varblock_bytes(instance, OBJ_VARBLOCK)
		+ value_vector_bytes(instance, OBJ_VIS_CONTENTS)
		+ value_vector_bytes(instance, OBJ_VIS_LOCS)
		+ IMAGE_CHAIN_NODE_BYTES * chain_len(read_ptr(instance, OBJ_IMAGE_CHAIN), IMAGE_CHAIN_NEXT)
		+ VERB_NODE_BYTES * chain_len(read_ptr(instance, OBJ_VERBS), VERB_NEXT)
}

/// Bytes for an image.
///
/// Uses [`IMAGE_BASE`], which is not allocation-site verified - see that
/// constant.
///
/// # Safety
/// `instance` must point at a live image.
pub unsafe fn image_bytes(instance: *const u8) -> u64 {
	let extra = if plausible(read_ptr(instance, IMAGE_EXTRA_FLAG)) {
		IMAGE_EXTRA_BYTES
	} else {
		0
	};
	IMAGE_BASE
		+ varblock_bytes(instance, IMAGE_VARBLOCK)
		+ value_vector_bytes(instance, IMAGE_VIS_CONTENTS)
		+ value_vector_bytes(instance, IMAGE_VIS_LOCS)
		+ extra
		+ VERB_NODE_BYTES * chain_len(read_ptr(instance, IMAGE_VERBS), VERB_NEXT)
}

/// Bytes for an area: header plus its var array, and nothing else.
///
/// Deliberately not `atom_common_bytes`. `area_init` writes only +0..+56 and
/// `area_delete` releases only the VarBlock and one appearance id, so an area
/// owns no `vis_contents` vector, no image chain and no 72-byte chain - those
/// are obj/mob/image fields, and reading them off an area would index 4 bytes
/// past the end of the allocation.
///
/// # Safety
/// `instance` must point at a live area.
pub unsafe fn area_bytes(instance: *const u8) -> u64 {
	AREA_BASE + varblock_bytes(instance, AREA_VARBLOCK)
}

/// Bytes for a client: header plus its var array.
///
/// `varblock_offset` is passed in because it is runtime-scanned
/// (`byond_heap::globals::client_varblock_offset`) rather than a fixed
/// constant, and `build` because [`client_base`] is version-dependent.
///
/// **This under-counts, and not slightly.** A client owns a lot of secondary
/// heap the census does not follow: the constructor alone `malloc`s a 512-byte
/// buffer at `client+600`, and `client_teardown` (`0x1C7F80`, Win 516.1669)
/// makes 26 `free` calls. None of those offsets were verified across builds -
/// and the client struct demonstrably changed size at 1684, so they are exactly
/// the kind of thing that would move silently. Base and VarBlock are what is
/// traced, so base and VarBlock are what is charged.
///
/// # Safety
/// `instance` must point at a live client whose layout puts a VarBlock at
/// `varblock_offset`.
pub unsafe fn client_bytes(instance: *const u8, varblock_offset: usize, build: u32) -> u64 {
	client_base(build) + varblock_bytes(instance, varblock_offset)
}

/// The alist record header: `malloc(8)` per live id, holding just the assoc
/// BST root (`globals::ALIST_ENTRY_ROOT_OFFSET`). The tree hanging off it is
/// counted separately, same split a `/list`'s header keeps from its BST.
pub const ALIST_RECORD_BASE: u64 = 8;

/// Bytes for the alist record headers, one call for the whole table rather
/// than per-record - there is no per-record variance to read off the walk.
#[must_use]
pub fn alist_record_bytes(live_records: u64) -> u64 {
	ALIST_RECORD_BASE * live_records
}

/// A turf var-tracking node's own allocation: `malloc(0x18)`,
/// byond-re's atom instance layouts.
pub const TURF_NODE_BASE: u64 = 24;

/// Offset of the embedded VarBlock inside a `TurfVarNode`. Mirrors
/// `byond_heap::globals::TURF_NODE_VARBLOCK_OFFSET`; duplicated here rather
/// than imported so this file stays free of a `byond_heap` dependency, same as
/// every other offset below.
const TURF_NODE_VARBLOCK_OFFSET: usize = 8;

/// Bytes for one turf var-tracking node: its own 24-byte allocation plus the
/// `VarArrayEntry` buffer its embedded VarBlock points at.
///
/// # Safety
/// `node` must point at a live `TurfVarNode`.
pub unsafe fn turf_node_bytes(node: *const u8) -> u64 {
	TURF_NODE_BASE + varblock_bytes(node, TURF_NODE_VARBLOCK_OFFSET)
}

/// A live `StringEntry`. The C byond-tracy's `prof.c` has
/// `_Static_assert(sizeof(struct string) == 28)`, the pre-rounding
/// size, but the allocator's actual return is 32, and this is a real
/// allocation rather than one of BYOND's fudged constants.
pub const STRING_ENTRY_BASE: u64 = 32;

/// Bytes for the string table: [`STRING_ENTRY_BASE`] per live slot plus every
/// live entry's own `char*` buffer.
///
/// A dead slot in `strings_table[id]` is a null pointer with nothing behind
/// it, so it costs 0 here - not the 32 B `GetServerMemUsage` charges for one,
/// since that function synthesizes a fallback entry rather than reading the
/// raw table.
#[must_use]
pub fn string_table_bytes(live: u64, char_bytes: u64) -> u64 {
	STRING_ENTRY_BASE * live + char_bytes
}

/// Real `ExecutionContext` size, Windows 516.1669..=1689 -
/// byond-re's execution context layout.
///
/// **This was 164 until 2026-08-07, and 164 was never a measurement.** It came
/// from `auxtools`' struct, whose trailing `unk_9` filler padded the type out
/// to `0xA4`. The binary says `0x98`: the constructor zero-fills
/// `memset(EC+8, 0, 0x90)`, the frame clone does `malloc(0x98)` + `qmemcpy`,
/// the last field `loop_timeout` ends at `0x98`, and nothing in the image
/// allocates `0xA0` or `0xA4` at all. Measured on 516.1669, 516.1684, 516.1685
/// and 516.1687 (zero-fill, clone `malloc(0x98)` and clone copy length all
/// agree there).
#[cfg(target_os = "windows")]
const EC_TRUE_BASE: u64 = 152;
/// Linux packs `exec_call_flags` into a `u8` at `+0x17` where Windows widens
/// it to a `u32` at `+0x18`, so the struct and every field past it are 4 bytes
/// shorter (byond-re's execution context layout). Same four measurements
/// as the Windows constant: the inlined zero-fill is `rep stosd` with
/// `ecx = 0x23` (`0x8C` bytes from `+8`), the clone does `malloc(0x94)`,
/// `loop_timeout` ends at `0x94`, no site allocates more. Measured on 516.1659,
/// 516.1681, 516.1685 and 516.1687 (zero-fill, clone `malloc(0x94)` and clone
/// copy length all agree there).
#[cfg(target_os = "linux")]
const EC_TRUE_BASE: u64 = 148;
/// Real `ProcInstance` size, both platforms -
/// byond-re's ProcInstance layout.
///
/// **Both halves of a suspended frame were wrong here until 2026-08-07, and
/// BYOND's own accounting was right about both.** This one was 148, from a doc
/// whose evidence turned out to be a render-state function that happens to
/// touch `+140` and `+144` on a different struct; BYOND has exactly one way to
/// get a `ProcInstance` - pop `proc_return_queue` or `malloc(0x90)` - and all
/// six sites across `byondcore.dll` and `libbyond.so` allocate 144.
/// [`EC_TRUE_BASE`] was 12 bytes too large for the matching reason.
///
/// `count_running_proc_instances` charges `152 + 144` as two hardcoded
/// literals, so it never was the "stale" side of the diff this crate used to
/// describe. Both policies now agree on the whole suspended-frame base, and
/// that row shrinks by 16 bytes per frame.
const PI_TRUE_BASE: u64 = 144;

/// One suspended frame's fixed part, before either half's argument storage.
/// The two halves are always charged together - a `ProcInstance` with no
/// `ExecutionContext` contributes nothing at all - so [`crate::legend`] quotes
/// the pair rather than two numbers nothing is ever charged individually.
pub const SUSPENDED_FRAME_BASE: u64 = EC_TRUE_BASE + PI_TRUE_BASE;

/// `ProcInstance+0x84`: `internal_arg_count`
/// (byond-re's ProcInstance layout). `count_running_proc_instances`
/// multiplies this by 8
/// and adds it as extra bytes, which is odd - `internal_arg_count` only ever
/// counts slots inside the *inline* `arg_local_store` that is already part of
/// the 144-byte struct charged above. Reproduced as BYOND computes it rather
/// than corrected: the point of this formula is to match what BYOND's own
/// report would say for a source it does not otherwise expose, not to improve
/// on it.
const PI_ARG_COUNT_OFFSET: usize = 0x84;

/// `ExecutionContext+0x4C` / `+0x54`: `current_iterator` / `iterator_length`,
/// Windows - byond-re's execution context layout.
///
/// Linux is `+0x48` / `+0x50`. That is the same 4-byte shift [`EC_TRUE_BASE`]
/// takes, but it is **read off the Linux site rather than inferred from it**:
/// `count_running_proc_instances` (`sub_377960` @1681) tests `ec[18]` and
/// multiplies `ec[20]`, i.e. `+72` and `+80`. Deriving these by subtracting 4
/// would have been a guess that happened to be right, and the next field will
/// not be.
#[cfg(target_os = "windows")]
const EC_ITERATOR_OFFSET: usize = 0x4C;
#[cfg(target_os = "windows")]
const EC_ITERATOR_LENGTH_OFFSET: usize = 0x54;
#[cfg(target_os = "linux")]
const EC_ITERATOR_OFFSET: usize = 0x48;
#[cfg(target_os = "linux")]
const EC_ITERATOR_LENGTH_OFFSET: usize = 0x50;

/// Cap on `internal_arg_count` / `iterator_length` before a term is dropped
/// rather than multiplied out. Same reasoning as `MAX_SANE_ALLOCATED`: nothing
/// bounds these fields, and a corrupt one would otherwise book absurd totals.
const MAX_SANE_FRAME_COUNT: u32 = 8_000_000;

/// Bytes for one parked proc frame: its `ExecutionContext` and `ProcInstance`.
/// The walk calls this once per frame of a chain, callees included, which is
/// the same `parent_context` walk BYOND's own `count_running_proc_instances`
/// does.
///
/// `0` when `ec` is null: BYOND's own formula only enters its per-EC loop once
/// it has a first context, so a `ProcInstance` that never got one contributes
/// nothing to this term either.
///
/// # Safety
/// `pi` must point at a live `ProcInstance`. `ec`, if non-null, must point at
/// a live `ExecutionContext`.
pub unsafe fn suspended_frame_bytes(pi: *const u8, ec: *const u8) -> u64 {
	if !plausible(ec) {
		return 0;
	}
	let mut total = EC_TRUE_BASE + PI_TRUE_BASE;
	let arg_count = *(pi.add(PI_ARG_COUNT_OFFSET) as *const u32);
	if arg_count <= MAX_SANE_FRAME_COUNT {
		total += 8 * u64::from(arg_count);
	}
	let iterator = read_ptr(ec, EC_ITERATOR_OFFSET);
	if plausible(iterator) {
		let iter_len = *(ec.add(EC_ITERATOR_LENGTH_OFFSET) as *const u32);
		if iter_len <= MAX_SANE_FRAME_COUNT {
			total += 8 * u64::from(iter_len);
		}
	}
	total
}

/// Bytes for a list: header, vector capacity, and its assoc BST.
///
/// `assoc_nodes` is counted by the walk rather than re-traversed here.
/// `capacity_sane` comes from `ListRef` - a false there means the vector term
/// is dropped rather than multiplied out.
#[must_use]
pub fn list_bytes(allocated: u32, assoc_nodes: u64, capacity_sane: bool, sizing: Sizing) -> u64 {
	let vector = if capacity_sane {
		8 * u64::from(allocated)
	} else {
		0
	};
	LIST_BASE + vector + sizing.assoc_node_bytes() * assoc_nodes
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A stack buffer standing in for one of BYOND's structs.
	///
	/// `align(8)` is the whole point. Every formula below reads a `u16`, `u32`
	/// or pointer straight out of these through a raw pointer, and those are
	/// *aligned* dereferences - so a bare `[u8; N]` local, which has alignment
	/// 1 and can land anywhere, would be undefined behavior. The `vec!`s this
	/// replaced only ever worked because the allocator happens to over-align;
	/// clippy's `useless_vec` suggestion to swap them for plain arrays would
	/// have taken away even that.
	#[repr(C, align(8))]
	struct Buf<const N: usize>([u8; N]);

	impl<const N: usize> Buf<N> {
		fn new() -> Self {
			Self([0; N])
		}

		fn as_ptr(&self) -> *const u8 {
			self.0.as_ptr()
		}

		fn as_mut_ptr(&mut self) -> *mut u8 {
			self.0.as_mut_ptr()
		}
	}

	#[test]
	fn the_two_policies_agree_on_every_objects_section_term() {
		// The 24-byte header and the 8-per-slot vector were always shared; the
		// BST node was the last term that could diverge, and it stopped
		// diverging when the real 32-byte node was confirmed. Asserted rather
		// than deleted so a future divergence has to be a deliberate edit
		// here.
		let t = list_bytes(4, 0, true, Sizing::True);
		let c = list_bytes(4, 0, true, Sizing::ByondCompat);
		assert_eq!(t, c, "no assoc nodes means no disagreement");
		assert_eq!(t, LIST_BASE + 32);

		let t = list_bytes(4, 10, true, Sizing::True);
		let c = list_bytes(4, 10, true, Sizing::ByondCompat);
		assert_eq!(t, c, "assoc nodes are 32 bytes under both sizings");
		assert_eq!(t, LIST_BASE + 32 + 10 * 32);
	}

	#[test]
	fn a_corrupt_capacity_drops_the_vector_term_instead_of_booking_34gb() {
		let bytes = list_bytes(u32::MAX, 0, false, Sizing::True);
		assert_eq!(bytes, LIST_BASE);
		assert!(!allocated_sane(u32::MAX));
		assert!(allocated_sane(8_000_000));
	}

	#[test]
	fn varblock_bytes_charges_capacity_not_count() {
		// 16 bytes per *allocated* slot. A datum with 2 live vars in a 6-slot
		// array costs 96, not 32 - three independent sites in BYOND's own
		// accounting confirm it reads VarBlock+6.
		let mut instance = Buf::<32>::new();
		let backing = [0u8; 128];
		let ptr = backing.as_ptr() as usize;
		unsafe {
			// VarBlock at +4: pointer at +4, capacity at +10.
			std::ptr::write_unaligned(instance.as_mut_ptr().add(4) as *mut usize, ptr);
			std::ptr::write_unaligned(instance.as_mut_ptr().add(10) as *mut u16, 6);
			assert_eq!(varblock_bytes(instance.as_ptr(), 4), 96);
			assert_eq!(datum_bytes(instance.as_ptr()), DATUM_BASE + 96);
		}
	}

	#[test]
	fn a_null_varblock_pointer_costs_nothing() {
		let instance = Buf::<32>::new();
		unsafe {
			assert_eq!(varblock_bytes(instance.as_ptr(), 4), 0);
			assert_eq!(datum_bytes(instance.as_ptr()), DATUM_BASE);
		}
	}

	#[test]
	fn a_low_pointer_is_treated_as_garbage_rather_than_dereferenced() {
		// A mis-resolved offset once put a small integer where a pointer
		// belongs. Reading through it faults; charging 0 does not.
		let mut instance = Buf::<32>::new();
		unsafe {
			std::ptr::write_unaligned(instance.as_mut_ptr().add(4) as *mut usize, 0x40);
			assert_eq!(varblock_bytes(instance.as_ptr(), 4), 0);
		}
	}

	#[test]
	fn chain_walking_terminates_on_a_cycle() {
		// Two nodes pointing at each other through `next` at +4.
		let a = Box::into_raw(vec![0u8; 64].into_boxed_slice()) as *mut u8;
		let b = Box::into_raw(vec![0u8; 64].into_boxed_slice()) as *mut u8;
		unsafe {
			std::ptr::write_unaligned(a.add(IMAGE_CHAIN_NEXT) as *mut *const u8, b as *const u8);
			std::ptr::write_unaligned(b.add(IMAGE_CHAIN_NEXT) as *mut *const u8, a as *const u8);
			assert_eq!(chain_len(a, IMAGE_CHAIN_NEXT), MAX_CHAIN_NODES);
			drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(a, 64)));
			drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(b, 64)));
		}
	}

	#[test]
	fn an_area_charges_its_varblock_at_40_not_an_atoms_48() {
		// Copying `atom_common_bytes` over would read +48/+80/+84 off a 60-byte
		// allocation. Prove the formula reads +40 by putting a VarBlock only
		// there: an obj-shaped read finds nothing and returns the bare base.
		let mut instance = Buf::<60>::new();
		let backing = [0u8; 128];
		let ptr = backing.as_ptr() as usize;
		unsafe {
			std::ptr::write_unaligned(instance.as_mut_ptr().add(AREA_VARBLOCK) as *mut usize, ptr);
			std::ptr::write_unaligned(
				instance.as_mut_ptr().add(AREA_VARBLOCK + VARBLOCK_CAPACITY) as *mut u16,
				3,
			);
			assert_eq!(
				area_bytes(instance.as_ptr()),
				AREA_BASE + 3 * VAR_ENTRY_BYTES
			);
			assert_eq!(varblock_bytes(instance.as_ptr(), OBJ_VARBLOCK), 0);
		}
	}

	#[test]
	fn the_client_base_grows_at_1684_and_not_before() {
		// Read off the allocation sites: Windows 1659/1669/1679/1682 allocate
		// 0x4B0 and 1684/1685/1687 allocate 0x4B8; Linux 1659/1675/1681
		// allocate 0x488 and 1684/1687 allocate 0x490. A wrong
		// threshold here is 8 bytes per client on a build nothing
		// cross-checks, so pin both sides of the split.
		assert_eq!(client_base(1659), CLIENT_BASE_PRE_GROWTH);
		assert_eq!(client_base(1669), CLIENT_BASE_PRE_GROWTH);
		assert_eq!(client_base(1681), CLIENT_BASE_PRE_GROWTH);
		assert_eq!(client_base(1684), CLIENT_BASE_POST_GROWTH);
		assert_eq!(client_base(1685), CLIENT_BASE_POST_GROWTH);
		assert_eq!(client_base(1687), CLIENT_BASE_POST_GROWTH);
		assert_eq!(
			CLIENT_BASE_POST_GROWTH - CLIENT_BASE_PRE_GROWTH,
			8,
			"both platforms grow by exactly one inserted 8-byte field"
		);
	}

	#[test]
	fn a_client_takes_its_varblock_offset_from_the_caller() {
		// The offset is scanned per build (196 on Win 1687, 164 on Lin 1687),
		// so the formula must not bake one in.
		let mut instance = Buf::<1208>::new();
		let backing = [0u8; 128];
		let ptr = backing.as_ptr() as usize;
		unsafe {
			std::ptr::write_unaligned(instance.as_mut_ptr().add(196) as *mut usize, ptr);
			std::ptr::write_unaligned(
				instance.as_mut_ptr().add(196 + VARBLOCK_CAPACITY) as *mut u16,
				2,
			);
			assert_eq!(
				client_bytes(instance.as_ptr(), 196, 1687),
				client_base(1687) + 2 * VAR_ENTRY_BYTES
			);
			// Same instance, wrong offset: no VarBlock found, base only.
			assert_eq!(
				client_bytes(instance.as_ptr(), 164, 1687),
				client_base(1687)
			);
		}
	}

	#[test]
	fn alist_records_charge_eight_bytes_each_and_nothing_else() {
		assert_eq!(alist_record_bytes(0), 0);
		assert_eq!(alist_record_bytes(5), 40);
	}

	#[test]
	fn a_turf_node_charges_its_own_24_bytes_plus_varblock_capacity() {
		let mut node = Buf::<24>::new();
		let backing = [0u8; 128];
		let ptr = backing.as_ptr() as usize;
		unsafe {
			std::ptr::write_unaligned(
				node.as_mut_ptr().add(TURF_NODE_VARBLOCK_OFFSET) as *mut usize,
				ptr,
			);
			std::ptr::write_unaligned(
				node.as_mut_ptr()
					.add(TURF_NODE_VARBLOCK_OFFSET + VARBLOCK_CAPACITY) as *mut u16,
				4,
			);
			assert_eq!(
				turf_node_bytes(node.as_ptr()),
				TURF_NODE_BASE + 4 * VAR_ENTRY_BYTES
			);
		}
		// No VarBlock at all: just the node's own 24 bytes.
		let empty = Buf::<24>::new();
		unsafe {
			assert_eq!(turf_node_bytes(empty.as_ptr()), TURF_NODE_BASE);
		}
	}

	#[test]
	fn a_dead_string_slot_costs_nothing_but_a_live_one_costs_its_struct_and_data() {
		// The 32 B disagreement with BYOND is deliberate - see the doc comment.
		assert_eq!(string_table_bytes(0, 0), 0);
		assert_eq!(string_table_bytes(3, 40), 3 * STRING_ENTRY_BASE + 40);
	}

	#[test]
	fn a_frame_with_no_context_costs_nothing() {
		let pi = Buf::<144>::new();
		unsafe {
			assert_eq!(
				suspended_frame_bytes(pi.as_ptr(), std::ptr::null()),
				0,
				"BYOND's own formula never enters its per-EC loop without a first context"
			);
		}
	}

	#[test]
	fn a_frame_with_a_context_charges_both_structs_plus_args_and_iterator() {
		let mut pi = Buf::<144>::new();
		let mut ec = Buf::<128>::new();
		let iter_backing = [0u8; 16];
		unsafe {
			std::ptr::write_unaligned(pi.as_mut_ptr().add(0x84) as *mut u32, 3);
			std::ptr::write_unaligned(
				ec.as_mut_ptr().add(EC_ITERATOR_OFFSET) as *mut usize,
				iter_backing.as_ptr() as usize,
			);
			std::ptr::write_unaligned(
				ec.as_mut_ptr().add(EC_ITERATOR_LENGTH_OFFSET) as *mut u32,
				5,
			);
			let bytes = suspended_frame_bytes(pi.as_ptr(), ec.as_ptr());
			assert_eq!(bytes, EC_TRUE_BASE + PI_TRUE_BASE + 8 * 3 + 8 * 5);
		}
	}

	#[test]
	fn a_context_with_no_iterator_skips_that_term() {
		let pi = Buf::<144>::new();
		let ec = Buf::<128>::new();
		unsafe {
			assert_eq!(
				suspended_frame_bytes(pi.as_ptr(), ec.as_ptr()),
				EC_TRUE_BASE + PI_TRUE_BASE
			);
		}
	}

	#[test]
	fn a_corrupt_frame_count_drops_its_term_instead_of_booking_absurd_bytes() {
		let mut pi = Buf::<144>::new();
		let ec = Buf::<128>::new();
		unsafe {
			std::ptr::write_unaligned(pi.as_mut_ptr().add(0x84) as *mut u32, u32::MAX);
			assert_eq!(
				suspended_frame_bytes(pi.as_ptr(), ec.as_ptr()),
				EC_TRUE_BASE + PI_TRUE_BASE
			);
		}
	}

	#[test]
	fn mob_carries_every_obj_term_plus_its_own() {
		// The mob-only chain at +184 was missing from the superseded formulas.
		// Identical instances apart from the base size and that field must
		// differ by exactly the base delta when the extra chain is empty.
		let instance = Buf::<256>::new();
		unsafe {
			assert_eq!(
				mob_bytes(instance.as_ptr()) - obj_bytes(instance.as_ptr()),
				MOB_BASE - OBJ_BASE
			);
		}
	}
}
