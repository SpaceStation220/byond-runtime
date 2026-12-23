//! Linux (`libbyond.so`) recipe catalog.
//!
//! Non-PIC globals use base-less absolute operands, like the Windows catalog.

use byond_scan::{
	Anchor, Extract, OperandSelect, Recipe, RegMemDispSelect, Register, SignatureTreatment,
	VersionRange,
};

/// Table counts sit one slot before their pointers on Linux.
pub const COUNT_DELTA: isize = -4;

// These deltas were checked across 1659 through 1690. Unlike Windows, image and
// list keep the same offsets over the full range.
const BASE_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};
const DERIVED_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};
const DATUM_DELTA: isize = 0xD0;
const ATOM_A_DELTA: isize = 0xE0;
const ATOM_B_DELTA: isize = 0xE8;
const AREA_DELTA: isize = 0xD8;
const IMAGE_DELTA: isize = 0x1D8;
const LIST_DELTA: isize = 0x1EC;

// A field insertion shifts slot-B, VarBlock, and world by 8 without changing
// the extraction indices.
// 1686 through 1690 read the same five values as 1685, from both the primary
// mask and its second witness.
const CLIENT_LAYOUT_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};

// Loader operands are count=0, global_values=1, and variable_names=2.
const GLOBAL_VARS_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};
const GLOBAL_VARS_SIG: &str = "89 1D ?? ?? ?? ?? 57 E8 ?? ?? ?? ?? 83 C4 10 85 FF 74 08 85 C0 0F \
                               84 ?? ?? ?? ?? 83 EC 0C C1 E3 02 A3 ?? ?? ?? ?? 53 E8 ?? ?? ?? ?? \
                               83 C4 10 85 DB 74 08 85 C0 0F 84 ?? ?? ?? ?? A3 ?? ?? ?? ??";

// The prefix distinguishes this enqueue from dequeue clones. Operands are
// back=0, front=1, buffer=2; back is derived as front - 4.
const SUSPENDED_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};
const SUSPENDED_SIG: &str = "55 57 89 C7 56 53 83 EC ?? 8B 0D ?? ?? ?? ?? 80 48 04 04 8B A8 8C 00 \
                             00 00 A1 ?? ?? ?? ?? 89 4C 24 ?? 8B 35 ?? ?? ?? ??";

pub const CATALOG: &[Recipe] = &[
	Recipe {
		name: "erase_ref",
		// The SSE Value-copy block makes the prologue unique. Frame, globals,
		// and register-allocation bytes vary across the range. The first six
		// bytes (the pushes) are wildcarded because a 5-byte jmp detour from
		// byond-tracy or the ref scanner overwrites them, and whichever DLL
		// loads second would otherwise not find the function.
		versions: BASE_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"?? ?? ?? ?? ?? ?? 83 EC ?? A1 ?? ?? ?? ?? F3 0F 7E 45 08 89 45 C0 A1 ?? ?? ?? ?? 66 \
			 0F 6F C8 66 0F 7E ?? 66 0F D6 45 B8 66 0F 73 D0 20 89 45 B4 A1 ?? ?? ?? ?? 66 0F 7E \
			 45 ?? F3 0F 7E 05 ?? ?? ?? ?? 89 45 B0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// Operands walking forward from the entry are bound=0 and table=1.
	Recipe {
		name: "obj_type_table",
		// 1686 inserted a `cmp eax, 0xFFFF; je` sentinel guard into *both*
		// obj-type accessors, 7 bytes between the bounds check and the stride
		// multiply. No contiguous mask can span that on 1685 and 1686 at once,
		// so each accessor now anchors on one side of the insertion only.
		//
		// This one takes the standalone accessor's entry. It is the same
		// function the long cross-check mask used to cover, shortened to the
		// prologue plus the bound compare - which is unique on every local
		// build on its own. Extraction decodes forward from the entry rather
		// than being confined to the mask, and the inserted `cmp`/`je` carry no
		// memory operand, so the bound=0 / table=1 indices are the same on both
		// sides of the split.
		versions: BASE_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 08 89 4C 24 04 3B 05 ?? ?? ?? ?? 73 ??",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "byond_procdefs",
		// get_procdef_by_id: same as obj_type but with a `6B C0` imm8 stride
		// (0x2C). shared with `get_proc_array_entry` in AUXTOOLS_CATALOG - same
		// function, one wants the table it reads, the other wants its entry
		// point.
		versions: BASE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, PROCDEF_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "byond_strings",
		// The fallback path distinguishes this accessor from the procdef twin.
		versions: BASE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, STRING_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "client_table_ptr",
		// the stat-panel accessor. the 16-bit (`66`-prefixed) id compare at
		// entry is the marker, same as the Windows client anchor.
		versions: BASE_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"66 3B 05 ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? 55 0F B7 C0 57 56 89 D6 53 83 EC 0C 8B 15 ?? \
			 ?? ?? ?? 8B 1C 82",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	// After client_table_ptr, EBX operands are slot-B=0 and slot-A=1. Separate
	// masks follow the shifted world and VarBlock fields.
	Recipe {
		name: "client_slot_a_offset",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::From("erase_ref"),
		hops: &[],
		extract: Extract::RegMemDispAfterAbsMem {
			after: "client_table_ptr",
			select: RegMemDispSelect::Nth {
				base: Register::EBX,
				index: 1,
			},
		},
	},
	Recipe {
		name: "client_slot_b_offset",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::From("erase_ref"),
		hops: &[],
		extract: Extract::RegMemDispAfterAbsMem {
			after: "client_table_ptr",
			select: RegMemDispSelect::Nth {
				base: Register::EBX,
				index: 0,
			},
		},
	},
	Recipe {
		name: "client_varblock_offset",
		// client teardown: `lea eax,[ebx+varblock]; push; call; mov
		// eax,[ebx+38h]`
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8D 83 ?? 00 00 00 50 E8 ?? ?? ?? ?? 8B 43 38",
		),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EBX,
		}),
	},
	Recipe {
		name: "client_mob_offset",
		// The following client type check distinguishes this +0x5C load from an
		// unrelated struct. Nearby mob lookup and back-reference code confirm
		// it.
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"F3 0F 7E 43 ?? 83 E8 02 66 0F D6 45 ?? 83 F8 02",
		),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EBX,
		}),
	},
	Recipe {
		name: "client_world_slot_offset",
		// world write plus dirty-flag store:
		// `mov ds:<flag>,1; movq [ebx+world],xmm0`
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"C7 05 ?? ?? ?? ?? 01 00 00 00 66 0F D6 83 ?? ?? 00 00",
		),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EBX,
		}),
	},
	// derived off obj_type, because these share a getter and none of them has
	// an accessor that masks uniquely. `block_layout_intact` guards them at
	// runtime.
	Recipe {
		name: "datum_table_ptr",
		versions: DERIVED_RANGE,
		anchor: Anchor::From("obj_type_table"),
		hops: &[],
		extract: Extract::Offset(DATUM_DELTA),
	},
	Recipe {
		name: "atom_a_table_ptr",
		versions: DERIVED_RANGE,
		anchor: Anchor::From("obj_type_table"),
		hops: &[],
		extract: Extract::Offset(ATOM_A_DELTA),
	},
	Recipe {
		name: "atom_b_table_ptr",
		versions: DERIVED_RANGE,
		anchor: Anchor::From("obj_type_table"),
		hops: &[],
		extract: Extract::Offset(ATOM_B_DELTA),
	},
	Recipe {
		name: "area_table_ptr",
		versions: DERIVED_RANGE,
		anchor: Anchor::From("obj_type_table"),
		hops: &[],
		extract: Extract::Offset(AREA_DELTA),
	},
	Recipe {
		name: "image_table_ptr",
		versions: DERIVED_RANGE,
		anchor: Anchor::From("obj_type_table"),
		hops: &[],
		extract: Extract::Offset(IMAGE_DELTA),
	},
	Recipe {
		name: "list_table_ptr",
		versions: DERIVED_RANGE,
		anchor: Anchor::From("obj_type_table"),
		hops: &[],
		extract: Extract::Offset(LIST_DELTA),
	},
	// the global-var loader again: all three off one mask, by operand index
	Recipe {
		name: "global_values",
		versions: GLOBAL_VARS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, GLOBAL_VARS_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "variable_names",
		versions: GLOBAL_VARS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, GLOBAL_VARS_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
	Recipe {
		name: "global_values_len",
		versions: GLOBAL_VARS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, GLOBAL_VARS_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// the suspended-procs queue: front and buffer off one mask. back is derived
	// as front-4 (the Linux COUNT_DELTA), like the table counts, and sits in
	// `VERIFY_EXTRA` so the harness still asserts it.
	Recipe {
		name: "suspended_procs_front",
		versions: SUSPENDED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, SUSPENDED_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "suspended_procs_buffer",
		versions: SUSPENDED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, SUSPENDED_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
];

// Linux accessors are ambiguous, so the census recipes use the cell-hash
// initializer and the tagged assoc-root accessor.
// 1686 through 1690 read the same four globals from both witnesses.
const CENSUS_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};

// Alignment padding makes the entry unstable. In this sizing-loop window, the
// mask store is base-less operand 0.
const CELL_HASH_SIG: &str = "D1 E8 8D 54 12 01 75 F8 89 15 ?? ?? ?? ?? 83 C2 01 83 EC 08 8D 1C 95 \
                             00 00 00 00 6A 01 53 89 15 ?? ?? ?? ?? E8 ?? ?? ?? ?? A3 ?? ?? ?? ??";

// Start after the base-less sizing lea, which would count as a
// zero-displacement operand. Here bucket count=0 and turf_var_table=1.
const TURF_TABLE_SIG: &str = "6A 01 53 89 15 ?? ?? ?? ?? E8 ?? ?? ?? ?? A3 ?? ?? ?? ??";

// The 0x0F/0x55 tag dispatch identifies the accessor. Alist operands are
// count=0 and pointer=1.
const ALIST_SIG: &str = "8B 54 24 04 8B 4C 24 08 80 FA 0F 74 ?? 31 C0 80 FA 55 75 ?? 3B 0D ?? ?? \
                         ?? ?? 73 ?? A1 ?? ?? ?? ?? 8B 04 88 85 C0 74 ?? 8B 00 C3";

/// Heap-census recipes. Chain after [`CATALOG`].
pub const CENSUS_CATALOG: &[Recipe] = &[
	Recipe {
		name: "cell_hash_bucket_mask",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CELL_HASH_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "turf_var_table",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TURF_TABLE_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "alist_table_count",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ALIST_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "alist_table_ptr",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ALIST_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "client_wait_table_count",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_WAIT_COUNT_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "client_wait_table",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_WAIT_COUNT_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "cell_image_tracking_buckets",
		versions: CENSUS_RANGE,
		// map_changes_mark_cell: after inserting the cell it looks the cell's
		// node up inline. Operands are map_cell_count=0,
		// image_tracking_cell_flags=1, cell_hash_bucket_mask=2, buckets=3
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 B9 ?? ?? ?? ?? BA ?? ?? ?? ?? B8 ?? ?? ?? ?? 53 83 EC 10 8B 74 24 1C 56 E8 ?? ?? \
			 ?? ?? 83 C4 10 3B 35 ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? A1 ?? ?? ?? ?? 80 3C 30 00 74 ?? \
			 0F B7 05 ?? ?? ?? ?? 8B 15",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(3)),
	},
	Recipe {
		name: "client_screen_offset",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCREEN_FLAG_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EBX,
		}),
	},
	Recipe {
		name: "client_images_offset",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_IMAGES_NOTIFY_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EAX,
		}),
	},
];

// The client-wait table's half of `count_running_proc_instances`: count=0,
// table=1. `imul 0x1C` pins the 28-byte entry, and `[entry+2] & 1` is the
// free-slot flag.
const CLIENT_WAIT_COUNT_SIG: &str =
	"A1 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 01 06 6B F8 1C 01 3B 01 CF 85 C0 74 ?? F6 41 02 01";

// The wait registration loads both globals after spilling its stack args:
// count=0, table=1. The `movq`/`movdqa` loads are esp-relative, not absolute.
const CLIENT_WAIT_REGISTER_SIG: &str = "55 57 89 C7 56 53 83 EC 4C F3 0F 7E 44 24 60 89 4C 24 18 \
                                        31 C9 88 D1 8A 6C 24 70 89 54 24 30 0F 29 44 24 20 F3 0F \
                                        7E 44 24 68 89 CD 8B 0D ?? ?? ?? ?? 88 54 24 1E 66 0F 7E \
                                        C0 0F 29 04 24 66 0F 73 D0 20 88 44 24 1F A1 ?? ?? ?? ??";

// Checked in IDA on 1687. The three function bodies are instruction-identical
// on 1688 and 1689, so the bookkeeping and calling conventions carried over
// unchanged.
const IMAGE_CLEANUP_RANGE: VersionRange = VersionRange {
	min: 1687,
	max: 1694,
};

/// The image cleanup shortcut is intentionally pinned to the builds whose
/// attachment bookkeeping and calling conventions were checked.
pub const IMAGE_CLEANUP_CATALOG: &[Recipe] = &[
	Recipe {
		name: "erase_image_ref",
		versions: IMAGE_CLEANUP_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 53 83 EC ?? 8B 15 ?? ?? ?? ?? 8B 4C 24 ?? 8B 74 24 ?? 85 D2 74 ?? 31 DB EB ?? 8D \
			 74 26 00 90 83 C3 01 39 D3 73 ?? A1 ?? ?? ?? ?? 8B 04 98 85 C0 74 ?? 38 48 18 75 ?? \
			 39 70 1C 75 ?? 89 D8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "image_delete",
		versions: IMAGE_CLEANUP_RANGE,
		anchor: Anchor::From("erase_image_ref"),
		hops: &[0],
		extract: Extract::Entry,
	},
	Recipe {
		name: "cell_tracking_node_lookup",
		versions: IMAGE_CLEANUP_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 54 24 04 39 15 ?? ?? ?? ?? 76 ?? A1 ?? ?? ?? ?? 80 3C 10 00 74 ?? 0F B7 05 ?? ?? \
			 ?? ?? 8B 0D ?? ?? ?? ?? 21 D0 0F B7 C0 8B 04 81 85 C0 75 ?? EB ?? 8D B6 00 00 00 00 \
			 8B 40 04 85 C0 74 ?? 3B 10 75 ?? C3 8D 74 26 00 31 C0 C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
];

// These were derived from Linux code, not ported masks. Call-edge checks pin
// the helpers. GCC inlines values_cut, so Linux exposes the tree helpers needed
// to rebuild it instead of four standalone cut functions.
const FILTER_HANDLE_GROW_SIG: &str = "8B 15 ?? ?? ?? ?? 83 EC 08 89 D0 89 54 24 ?? C1 E8 02 83 C8 \
                                      0F 8D 44 02 01 A3 ?? ?? ?? ?? C1 E0 02 50 FF 35 ?? ?? ?? ?? \
                                      E8 ?? ?? ?? ?? 83 C4 10 8B 54 24 ?? 85 C0 A3 ?? ?? ?? ??";

const JIT_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};

// Narrower than JIT_RANGE: GCC compiled the caller-suspension walk differently
// before 1669. Not just the increment's encoding either - the address-free
// trailer of the mask below (`8B 7B 18 8B 40 1C 89 43 20 8B 76 04`) misses on
// 1659 and 1664 too, so the whole function body changed. Not chased further:
// dmeow is the only consumer and it is pinned to 1687.
const PENDING_NESTED_RANGE: VersionRange = VersionRange {
	min: 1669,
	max: 1694,
};

// Narrower than JIT_RANGE for the same reason, measured the same way: even the
// bare prologue (`55 89 E5 57 56 53 89 C3 83 EC ?? 89 4D ?? 85 C9`) finds
// nothing on 1659 or 1664, so GCC compiled a different body there rather than
// just moving the function. Not chased - dmeow is pinned to 1687.
const TIME2TEXT_RANGE: VersionRange = VersionRange {
	min: 1669,
	max: 1694,
};

// Narrower than JIT_RANGE: the output function's prologue finds nothing on 1659
// or 1664. Not chased - dmeow is pinned to 1687.
const OUTPUT_RANGE: VersionRange = VersionRange {
	min: 1669,
	max: 1694,
};

// The turf-liveness helper behind the inlined atom-liveness ladder. Spans the
// 7-byte `lea esi,[esi+0]` alignment run in the middle of the body, which is
// normally a mask-killer here - the length is what matters and it is 7 on all
// ten local builds, so wildcarding the bytes is enough. Spanning it is worth
// the risk: it pins the `cmp [abs],edx; seta al; ret` tail the value is read
// from. The prologue alone would rest on the `mov eax,1` constant, which two
// sibling functions differ from by only two bytes.
const MAP_CELL_COUNT_SIG: &str = "80 7C 24 04 01 8B 54 24 08 B8 01 00 00 00 74 08 C3 ?? ?? ?? ?? \
                                  ?? ?? ?? 39 15 ?? ?? ?? ?? 0F 97 C0 C3";

// 1690 rewrote the helper with no alignment run: bounds test first, then the
// tag goes through the tag-to-base-kind table, so every tag whose base kind is
// turf gets the bounds test, not only tag 1. Same rewrite as Windows.
const MAP_CELL_COUNT_1690_SIG: &str = "8B 54 24 04 8B 4C 24 08 B8 01 00 00 00 39 0D ?? ?? ?? ?? \
                                       77 0D 0F B6 D2 80 BA ?? ?? ?? ?? 01 0F 95 C0 C3";

// The two recipes 1690 needed a new mask for. JIT_RANGE carries on past them.
const JIT_1689_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1689,
};

const BUILD_1690: VersionRange = VersionRange {
	min: 1690,
	max: 1694,
};

// The world loader storing `maxx * maxy * maxz`. Same reasoning as the Windows
// altsig: the primary recognizes the reader, this recognizes the writer. Starts
// at the `mov [ebp-disp], al` so the preceding `mov [world_maxy], di` is
// outside the window; the frame displacements move per build and are
// wildcarded.
const MAP_CELL_COUNT_STORE_SIG: &str =
	"88 85 ?? ?? ?? ?? 89 15 ?? ?? ?? ?? 89 9D ?? ?? ?? ?? 89 8D ?? ?? ?? ?? 89 0D";

// `locate_turf_at_xyz`'s bounds ladder, which is also where `world_maxx` and
// `world_maxy` show up as the two `movsx` loads. All three recipes anchor on
// it.
const LOCATE_TURF_AT_XYZ_SIG: &str = "55 57 56 53 83 EC 0C 0F BF 1D ?? ?? ?? ?? 0F B7 4C 24 24 8B \
                                      44 24 20 8B 54 24 28 8B 74 24 2C 39 D9 7D ?? 0F BF 3D ?? ?? \
                                      ?? ?? 0F B7 D2 39 FA 7C ??";

/// dmeow JIT recipes, currently resolved on Linux for parity. Chain after
/// [`CATALOG`].
pub const JIT_CATALOG: &[Recipe] = &[
	Recipe {
		name: "exec_proc",
		versions: JIT_RANGE,
		// the interpreter entry. everything that identifies it is in the tail:
		// the `proc_queue_head` load wedged between two `mov [ebp-disp], reg`
		// spills, the `[edx+18h]` read off the incoming ProcInstance, and four
		// zeroed 8-byte Value slots in a row. wildcards are the frame size and
		// the five `ebp`-relative displacements, which move whenever the frame
		// does.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 81 EC ?? ?? ?? ?? 89 85 ?? ?? ?? ?? A1 ?? ?? ?? ?? 89 95 ?? ?? ?? \
			 ?? 89 85 ?? ?? ?? ?? 8B 42 18 C7 85 ?? ?? ?? ?? 00 00 00 00 C7 85 ?? ?? ?? ?? 00 00 \
			 00 00 C7 85 ?? ?? ?? ?? 00 00 00 00 C7 85 ?? ?? ?? ?? 00 00 00 00 85 C0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_is_type",
		// 1659 is out: its copy of this function does not carry the `movq` load
		// of the type Value, so the mask misses there and nothing weaker is
		// unique. dmeow ships against 1687, so the gap costs nothing.
		versions: VersionRange {
			min: 1664,
			max: 1694,
		},
		// `istype`'s value-tag filter, the Linux twin of the Windows function
		// of the same name. GCC emitted it out of line for `ByondValue_IsType`
		// and *also* inlined a copy into exec_proc's IsType handler, so the
		// opcode itself never calls this - dmeow does. It tail-jumps to the
		// descendant core with the arguments left in place. `cmp al, 39h` is
		// its first tag compare - 57, the top of the accepted set's lower half,
		// not its ceiling, which is 88. GCC split the set into
		// compare-and-bitmask arms where MSVC used one byte table, so there is
		// no single gate to match against the Windows mask's `cmp eax, 57h`.
		// Only the branch distance past the compare is wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"53 8B 44 24 08 8B 5C 24 0C F3 0F 7E 44 24 10 3C 39 77 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_is_icon",
		versions: VersionRange {
			min: 1659,
			max: 1694,
		},
		// `isicon`'s predicate, behind opcode 0x28. Unlike the atom checks GCC
		// kept this one out of line; the IsIcon handler is its only caller. It
		// returns the Value through a hidden pointer the callee pops, and only
		// the low byte of the tag is real. The mask runs from the prologue to
		// the datum (0x21) and tag 0x45 compares.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"57 56 53 83 EC 10 8B 44 24 24 8B 5C 24 20 8B 54 24 28 3C 21 74 ?? 3C 45 0F 84",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "copy_list",
		versions: JIT_RANGE,
		// The SSE unpack identifies copy_list. Stop before the tag copy, whose
		// instruction length changes after 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 81 EC ?? ?? ?? ?? F3 0F 7E 4D 0C 8B ?? 14 66 0F 6F C1 66 0F 7E ?? \
			 66 0F 73 D0 20",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "create_alist",
		versions: JIT_RANGE,
		// `u32 (void)`, same job as the Windows one. the `push 8` for the
		// record's malloc is what tells it from the other id allocators;
		// `create_list` asks for a bigger header.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? 57 56 53 85 C0 74 ?? 8B 15 ?? ?? ?? ?? 83 E8 01 A3 ?? ?? ?? ?? 8B 1C \
			 82 81 FB FF FF 00 00 74 ?? 8B 3D ?? ?? ?? ?? 8D 34 9D 00 00 00 00 83 EC 0C 6A 08 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "new_dispatcher",
		versions: JIT_RANGE,
		// Export callers pin the identity. Argument registers move at 1684,
		// while the final stack displacement stays pinned so a resized frame
		// fails loudly.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, NEW_DISPATCHER_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "loop_checks",
		versions: JIT_RANGE,
		// Linux stores loop_count at EC+0x68 over the full range. The A1 moffs
		// load is base-less operand 0.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? 89 73 44 89 5D 18 C7 43 04 00 00 00 00 89 2B 89 43 68 C6 43 6C 00",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// Same increment site as the Windows recipe of this name: the caller-
		// suspension walk, one site rather than the ~30 interpreter tests. GCC
		// writes `add [abs], 1` where MSVC writes `inc`, and it is the only
		// base-less operand in the window - everything else is `[reg+disp8]`.
		// The window starts *after* the 7-byte `lea esi,[esi+0]` alignment pad
		// that precedes it and stops one byte before the following `E8`, so it
		// carries nothing that gets re-picked per build.
		name: "pending_nested_proc_count",
		versions: PENDING_NESTED_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 00 83 05 ?? ?? ?? ?? 01 8B 7B 18 8B 40 1C 89 43 20 8B 76 04 89 F0",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// Same function as the Windows recipe of this name, with the same head:
		// pool pop through `[ebp+18h]`, malloc(0x90) on the cold path,
		// 0x24-dword copy out of `ec->proc_instance`. regparm(1): the context
		// comes in `eax` (the `89 44 24 ??` spill) and the copy goes back in
		// `eax`. Two callers on every build in range, the walk and the Spawn
		// body inlined into `exec_proc`. On 1659 and 1664 the walk calls it
		// from two sites, because GCC unrolled one level of its recursion
		// there. GCC's stack-slot offsets and frame size are wildcarded along
		// with the addresses.
		name: "clone_proc_context_snapshot",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC ?? 8B 2D ?? ?? ?? ?? 89 44 24 ?? 85 ED 0F 84 ?? ?? ?? ?? 8B 45 18 \
			 C7 45 18 00 00 00 00 A3 ?? ?? ?? ?? 8B 44 24 ?? B9 24 00 00 00 89 EF 83 EC ?? 8B 30 \
			 F3 A5",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		// Same function as the Windows recipe of this name, but GCC turned the
		// climb into a loop: one call per park, not one per level, and no
		// `child` argument (it is `edi`, zeroed first). regparm(1), the context
		// in `eax`, the outermost copy back in `eax`. The head jumps over a
		// 7-byte `lea` pad into the loop; the mask runs through the call into
		// `clone_proc_context_snapshot` and the hand-over of the not-suspended
		// byte (`+0x6C`). The counter's address and the call's displacement are
		// wildcarded. PENDING_NESTED_RANGE for the same reason as that recipe.
		name: "snapshot_proc_with_optional_callers",
		versions: PENDING_NESTED_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"57 31 FF 56 89 C6 53 EB 1C 8D B4 26 00 00 00 00 8B 00 83 05 ?? ?? ?? ?? 01 8B 7B 18 \
			 8B 40 1C 89 43 20 8B 76 04 89 F0 E8 ?? ?? ?? ?? 8B 16 8B 48 18 89 C3 0F B6 46 6C 88 \
			 41 6C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		// Same counter as the Windows recipe of this name. GCC also kept one
		// out-of-line copy of the minting code, and this is its whole fast
		// path: load, `old + 1`, compare against `0xFFFF`, write back, `ret`.
		// The four inlined copies take the `0xFFFF` branch with a long `0F 84`
		// jump, so the short `74 11` and the `C3` right after the store keep
		// this to one match. Stops at the `ret`, before the alignment pad. The
		// load is the first base-less operand.
		name: "frame_argslist_id_counter",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? 8D 50 01 3D FF FF 00 00 74 11 89 15 ?? ?? ?? ?? C3",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// Same float as the Windows recipe of this name, on the x87 side:
		// `fmul [abs]` in the `Spawn` handler, then the hand-off to
		// `saturating_float_to_int` and the `mov edi, eax` that keeps the
		// ticks. Up to the multiply alone the window matches 13 handlers that
		// scale a delay the same way; the `edi` store is the `Spawn` one's.
		name: "tick_lag_reciprocal",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"D8 0D ?? ?? ?? ?? 83 EC 10 D9 95 ?? ?? ?? ?? D9 1C 24 E8 ?? ?? ?? ?? 89 C7",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// Same list as the Windows recipe of this name, on the push GCC moved
		// into a cold block of the `Spawn` handler: `or byte [eax+4], 14h`,
		// `exec_proc` (result pointer in `eax`, frame in `edx`), then load the
		// head, store the copy as the head and link the old one into it. The
		// load is the first base-less operand.
		name: "proc_return_queue",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"80 48 04 14 8D BD ?? ?? ?? ?? 89 C2 89 F8 E8 ?? ?? ?? ?? A1 ?? ?? ?? ?? 89 1D ?? ?? \
			 ?? ?? 89 43 18",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// Same function as the Windows recipe of this name. GCC skips the call
		// when `DungServer`'s vtable slot 0x84 still holds the base method, so
		// the head is load singleton, load slot, compare, early `ret`. The
		// singleton and the base method's address are wildcarded.
		name: "call_server_record_proc",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 15 ?? ?? ?? ?? 8B 02 8B 80 84 00 00 00 3D ?? ?? ?? ?? 75 ?? C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		// Same set site as the Windows recipe of this name, in the DMException
		// landing pad GCC moved into `exec_proc`'s cold chunk: the ancestor
		// walk found a catch frame, so store 1 here and the exception value
		// beside it. GCC copies the value with one 8-byte `movq` where MSVC
		// uses two dword stores. The `mov byte [abs], 1` is the first base-less
		// operand - `[edi+4]` carries a base.
		name: "dm_exception_pending",
		versions: JIT_1689_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"F3 0F 7E 47 04 C6 05 ?? ?? ?? ?? 01 66 0F D6 05 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// 1690 stores the flag before loading the value, from `[eax+4]`. Still the
	// only site that sets the flag to 1.
	Recipe {
		name: "dm_exception_pending",
		versions: BUILD_1690,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"C6 05 ?? ?? ?? ?? 01 F3 0F 7E 40 04 66 0F D6 05 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// Same entry decrement as the Windows recipe of this name, as `sub word
		// [abs], 1` where MSVC adds 0FFFFh. The budget is 400 here, not 200, on
		// 1687. Base-less operand 0 again, with the VM flags load after it.
		name: "call_depth_counter",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"66 83 2D ?? ?? ?? ?? 01 A1 ?? ?? ?? ?? 75 ?? A8 02 0F 84",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// `world.maxx * maxy * maxz`. GCC inlined `atom_exists` into
		// `exec_proc`, so dmeow rebuilds the four-arm liveness check itself
		// here, and the turf arm is a bounds test against this and nothing else
		// - no table, no slot read. Windows carries the same recipe purely so
		// the two implementations can be diffed against each other.
		name: "map_cell_count",
		versions: JIT_1689_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MAP_CELL_COUNT_SIG),
		hops: &[],
		// The only base-less operand inside the window: the two `[esp+N]` reads
		// and the padding `lea esi,[esi+0]` all carry a base register.
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "map_cell_count",
		versions: BUILD_1690,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MAP_CELL_COUNT_1690_SIG),
		hops: &[],
		// The `cmp [abs], ecx` comes first; the table read carries `edx`.
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "hardcoded_proc_dispatch",
		versions: JIT_RANGE,
		// the native-builtin `..()` dispatcher. on Windows the prologue is the
		// stock `/GS`+SEH preamble and the recipe has to anchor on a call site;
		// here GCC's regparm(3) head does the job by itself, packing the (ecx,
		// edx) pair into one xmm register (`movd`/`movd`/`punpckldq`) before it
		// touches the stack. wildcarded dwords are the 0x25C-ish frame and the
		// ebp-spill displacements.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 66 0F 6E C9 66 0F 6E C2 66 0F 62 C1 89 E5 57 56 53 81 EC ?? ?? ?? ?? 89 85 ?? ?? \
			 ?? ?? 66 0F 7E C0 8B 75 08 66 0F D6 85 ?? ?? ?? ?? 66 0F 7E 85 ?? ?? ?? ?? 66 0F 73 \
			 D0 20 66 0F 7E C1 F3 0F 7E 45 10 89 B5 ?? ?? ?? ?? 88 85 ?? ?? ?? ?? 66",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "resolve_proc_by_name",
		versions: JIT_RANGE,
		// the name lookup `call_datum_proc_by_name` makes first, followed out
		// of its call site. that function has a twin for the `Call` opcode with
		// the same call; the leading `push 0` (exact) is what tells them apart,
		// the twin pushes 1. wildcards are frame-local displacements.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"6A 00 66 0F D6 45 ?? 0F B6 FB 66 0F 7E 45 ?? 66 0F 73 D0 20 66 0F 7E 45 ?? F3 0F 7E \
			 45 1C 50 89 F8 0F 29 45 ?? FF 75 ?? FF 75 ?? 66 0F 7E 45 ?? E8 ?? ?? ?? ?? 83 C4 10 \
			 84 DB",
		),
		hops: &[0],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_parent_handler",
		versions: VersionRange {
			min: 1659,
			max: 1690,
		},
		// the `..()` handler, which auxtools detours because GCC pasted
		// `call_proc_by_id`'s body into it. regparm(3) head: buffer to edi,
		// frame to esi, call type to ebx, then the frame size (0xD8..0xF8
		// across the range, hence the wildcard) and `push [edx]`, the frame's
		// proc id.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 89 C7 56 89 D6 53 89 CB 81 EC ?? ?? 00 00 C6 44 24 ?? 00 FF 32 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "assoc_tree_sum",
		versions: JIT_RANGE,
		// backs `values_sum()` (opcode 0x188). `55 D9 EE` is `push ebp; fldz`,
		// the 0.0-seeded x87 accumulator, and only the sum opens that way (the
		// product opens `D9 E8`, fld1). the walk calls `value_to_float` on each
		// node's (+8 tag, +0xC data) pair and adds with `fadd [esp+slot]`. GCC
		// unrolled the recursion ~12 levels deep with one real self-call left.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 D9 EE 57 56 53 83 EC ?? D9 5C 24 ?? 8B 74 24 ?? 85 F6 0F 84 ?? ?? ?? ?? 83 EC 08 \
			 8B 44 24 ?? FF 70 0C FF 70 08 E8 ?? ?? ?? ?? D8 44 24 ?? 8B 44 24 ?? 8B 40 14 D9 5C \
			 24 ?? 83 C4 10 85 C0 0F 84",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "assoc_tree_product",
		versions: JIT_RANGE,
		// backs `values_product()` (opcode 0x189). `55 D9 E8` is `push ebp;
		// fld1`, the 1.0 seed. `80 79 08 2A` is the tag==Number filter, which
		// the sum does not have at all, and `D8 49 0C` is the x87 multiply.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 D9 E8 57 56 53 83 EC ?? 8B 4C 24 ?? D9 5C 24 ?? 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 \
			 2A 75 ?? D9 44 24 ?? D8 49 0C D9 5C 24 ?? 8B 41 14 8B 49 10 89 44 24 ?? 85 C0 0F 84",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "assoc_tree_dot",
		versions: JIT_RANGE,
		// backs `values_dot()` (opcode 0x18A). two null-checked roots, each
		// walked down to its leftmost node (`8B 40 10` / `8B 52 10`), then the
		// merge join: both nodes' key (tag, data) pairs pushed for `value_cmp`.
		// the three wildcard runs between the loops are GCC alignment padding
		// (`lea esi,[esi]`-shaped) that the assembler re-picks per build. their
		// *lengths* held across all eight builds, which is the only reason one
		// mask can span them.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 53 83 EC ?? 8B 44 24 ?? 8B 54 24 ?? 85 C0 0F 84 ?? ?? ?? ?? 85 D2 0F 84 ?? ?? ?? \
			 ?? ?? ?? ?? 89 C6 8B 40 10 85 C0 75 ?? ?? ?? ?? ?? ?? ?? ?? 89 D3 8B 52 10 85 D2 75 \
			 ?? D9 EE D9 5C 24 ?? ?? FF 73 04 FF 33 FF 76 04 FF 36 E8 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// assoc-tree building blocks for the `values_cut` quartet GCC inlined away.
	// Windows resolves four standalone cut helpers; here they live inside
	// `exec_proc`, so a Linux dmeow rebuilds the loop and needs these instead.
	// the JIT section header has the whole story.
	//
	// the split matters: the inlined `/alist` arm walks with `assoc_tree_min` /
	// `_successor` / `_remove`, but the `/list` arm - the only one dmeow's
	// guard reaches - uses `assoc_tree_find` + `assoc_tree_detach` +
	// `set_length` instead. read 2026-08-21 on 1687; the four `/list` cut sites
	// all call `assoc_tree_detach` (`0x410E40` there), never
	// `assoc_tree_remove`.
	Recipe {
		name: "value_to_float",
		versions: JIT_RANGE,
		// `(u8 tag, u32 data) -> st0`: fldz; fld [esp+8]; tag==0x2A picks the
		// data bits via fcmovnbe, otherwise 0.0. fifteen pinned bytes and not
		// one relocatable operand.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"D9 EE D9 44 24 08 80 7C 24 04 2A DB C9 DD D9 C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "assoc_tree_min",
		versions: JIT_RANGE,
		// leftmost node: walk +0x10 until null. the wildcard run is the
		// alignment pad after the null check. two near-twins sit right below it
		// - `assoc_tree_successor`, and one further down (`0x410E60` @1681) the
		// in-order predecessor. both are 51 bytes to this one's 32 and branch
		// two ways on a child read right after the same null check, so the mask
		// separates them on that third instruction.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 44 24 04 85 C0 74 ?? ?? ?? ?? ?? ?? ?? ?? ?? 89 C2 8B 40 10 85 C0 75 ?? 89 D0 C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "assoc_tree_successor",
		versions: JIT_RANGE,
		// in-order next: the right subtree's minimum, or climb +0x18 parents
		// while the previous node was its parent's right child.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 44 24 04 85 C0 74 ?? 8B 50 14 85 D2 74 ?? ?? 89 D0 8B 52 10 85 D2 75 ?? C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "assoc_tree_remove",
		versions: JIT_RANGE,
		// erase-and-advance `(alist, &node_slot)`, used by the `/alist` cut
		// arm: unlink the node, splice in a subtree, rebalance, write the
		// detached node back through the slot and return the *next* node in
		// iteration order - which is what lets that arm walk with it. not a
		// plain remove, and not what the `/list` arm calls; see
		// `assoc_tree_detach` below.
		//
		// two wildcarded rel32 branches and a `66 90` pad. the register-choice
		// modrm bytes (`1E`, `4B`, `40`, `7B`) stay pinned - they held across
		// all eight builds, and if GCC ever picks different registers this
		// fails `NotFound` rather than landing on a neighbor.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"57 56 53 8B 74 24 14 8B 1E 85 DB 0F 84 ?? ?? ?? ?? 8B 4B 14 85 C9 0F 84 ?? ?? ?? ?? \
			 89 C8 ?? ?? 89 C2 8B 40 10 85 C0 75 ?? 8B 7B 10 85 FF 75 ?? E9 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "assoc_tree_detach",
		versions: JIT_RANGE,
		// red-black delete `(AssocEntry **root_slot, AssocEntry *node)`, plain
		// cdecl, returning the detached node with `left`/`right`/`parent` all
		// zeroed. it frees nothing - the caller recycles. the `/list` cut arm's
		// four copies each call this with `root_slot = list + 4`.
		//
		// sits just below `assoc_tree_remove` on every build; the two are
		// separate copies of the same delete differing only in signature, so
		// the mask has to separate them on the prologue. it does: this one
		// takes the node by value in a two-argument frame (`53 83 EC 08` then
		// `[esp+0x14]`) where the other opens `57 56 53` and dereferences a
		// slot.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"53 83 EC 08 8B 54 24 14 85 D2 0F 84 ?? ?? ?? ?? 8B 4A 10 85 C9 74 ?? 8B 42 14 85 C0 \
			 74 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "assoc_tree_find",
		versions: JIT_RANGE,
		// `AssocEntry *(AssocEntry *root, u8 key_tag, u32 key_data)`, plain
		// cdecl, null-safe -> null. three-way descent: `value_cmp` for the
		// ordering, then `setnle`/`movzx` picks `+0x10` or `+0x14` by table
		// index rather than branching. that `8B 5C 83 10` (`mov
		// ebx,[ebx+eax*4+0x10]`) is the shape nothing else here has.
		//
		// this is the ordering-based lookup, not a raw 8-byte key compare -
		// which is why an alist collapses `-0.0` and `0.0` onto one node.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"53 83 EC 18 F3 0F 7E 44 24 24 8B 5C 24 20 0F 29 04 24 85 DB 75 ?? EB ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_array_set_length",
		versions: JIT_RANGE,
		// `ValueArray::SetLength(List *l, u32 new_len)`, plain cdecl. the cut
		// arms' trailing truncate. it **releases nothing** - only `memset`,
		// `realloc`, `free` and zero stores - which is the mechanism behind the
		// `/list` cut dropping its removed keys without dec-reffing them.
		//
		// shrink policy, for anyone reasoning about retained capacity: new
		// length 0 frees the vector outright when `allocated > 0x10` and
		// otherwise zeroes it in place; a nonzero shrink below `allocated / 4`
		// reallocs down to `(new_len + 3) & !3`, else keeps the buffer and
		// zeroes the vacated slots.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"57 56 53 8B 5C 24 10 8B 7C 24 14 8B 53 14 85 D2 0F 84 ?? ?? ?? ?? 85 FF 0F 84 ?? ?? \
			 ?? ?? 8B 43 08 39 F8 0F 82 ?? ?? ?? ?? 89 C2 C1 EA 02 39 D7",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_dir",
		versions: JIT_RANGE,
		// The `GetDir` opcode's implementation, same function as the Windows
		// recipe of this name. GCC keeps both incoming Values in xmm and spills
		// them, so the mask is mostly `movq`/`movaps` shape - the frame size
		// and every stack displacement move per build and are wildcarded. It
		// ends on the first call to the dir-specific loc resolver.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 81 EC ?? ?? ?? ?? F3 0F 7E 84 24 ?? ?? ?? ?? 8B 84 24 ?? ?? ?? ?? 8D 6C \
			 24 ?? 83 EC 04 66 0F 7E C6 0F 29 44 24 ?? F3 0F 7E 84 24 ?? ?? ?? ?? 89 44 24 ?? 0F \
			 29 44 24 ?? 66 0F 7E C7 FF 74 24 ?? FF 74 24 ?? 55 E8 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "resolve_map_loc_for_step",
		versions: JIT_RANGE,
		// Walks an atom's `loc` chain down to its map location. Unlike Windows,
		// this one also stands in for `get_dist`'s resolver, which GCC inlined
		// into `exec_proc` - see `runtime/movement.rs` for why substituting it
		// is exact. The `80 FA 56` / `80 FA 22` pair (vector tag, then the 0x22
		// terminal) is what separates it from the dir-specific sibling.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC ?? 8B 74 24 ?? 8B 5C 24 ?? 8B 7C 24 ?? 89 F2 80 FA 56 0F 84 ?? ?? \
			 ?? ?? 89 F5 89 F9 80 FA 22 0F 84 ?? ?? ?? ?? 84 D2 75 ?? E9 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "step_from_map_loc",
		versions: JIT_RANGE,
		// **There are two of these, 0xB0 apart, and the wrong one is 2D.** GCC
		// emitted a second copy that updates x and y but never z, so picking it
		// would make `get_step(turf, UP)` silently return the same turf. Their
		// prologues and first 0x7D bytes are byte-identical, so the primary
		// mask is the tail - it opens on the SOUTH bit test and runs through
		// `test esi, 10h` (UP) and `and esi, 20h` (DOWN), which the 2D twin
		// does not contain at all - and `RewindTo` walks back to the prologue.
		//
		// Window 0xA0: measured on all ten local builds, this function's own
		// prologue sits 125 bytes before the tail match and the twin's sits
		// 301, so 0xA0 reaches exactly one of them. Both distances were
		// identical on every build.
		anchor: Anchor::Signature(
			SignatureTreatment::RewindTo {
				mask: "57 56 53 83 EC ?? F3 0F 7E 44 24 ?? 8B 5C 24 ?? 8B 74 24 ?? 66 0F 7E C0 3C \
				       01 74 ?? C6 03 00 C7 43 04 00 00 00 00 83 C4 ?? 89 D8 5B 5E 5F C2 04 00",
				window: 0xA0,
			},
			"F7 C6 02 00 00 00 0F B7 C0 0F 95 C1 29 CA C1 E2 10 09 D0 89 44 24 ?? 31 C0 F7 C6 10 \
			 00 00 00 0F 95 C0 31 D2 83 E6 20 0F 95 C2 29 D0 66 01 44 24 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "step_in_dir",
		versions: JIT_RANGE,
		// What `step(ref, dir, speed)` runs: plain cdecl whose first argument
		// is an unused `this`. GCC copied this whole body into `step_towards`'s
		// function too, but that copy reads its args at other stack offsets, so
		// the prologue here matches once. It calls `Move()` by name, so it runs
		// DM code and can raise.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC ?? F3 0F 7E 44 24 ?? 8B 5C 24 ?? 0F 29 44 24 04 0F B6 DB 6A 00 FF \
			 74 24 0C FF 74 24 0C E8 ?? ?? ?? ?? 83 C4 10 84 C0 88 44 24 ?? 0F 85",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "step_to",
		versions: JIT_RANGE,
		// What `step_to(ref, trg, min, speed)` runs: plain cdecl, first stack
		// word a `this` the pathfinder really uses (its direction order lives
		// at `this+0x30`). The trailing `0F BF EE` sign-extends min into ebp;
		// step_away's same-shaped body uses `sub esp, 40h` and esi instead.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 70 F3 0F 7E 84 24 88 00 00 00 8B B4 24 98 00 00 00 0F 29 44 24 04 \
			 0F BF EE",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "turf_chebyshev_2d",
		versions: JIT_RANGE,
		// `max(|dx|, |dy|)` between two turfs - the arithmetic core of
		// `get_dist`, needed on Linux only because GCC inlined `get_dist`
		// itself. Despite the name BYOND uses it, z genuinely does not
		// participate: the z comparison happens and its result is discarded, on
		// both platforms. Measured, see the movement tests.
		//
		// The mask is the two `map_coords_from_value` calls plus the coordinate
		// copy that follows, which no sibling repeats.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"53 83 EC ?? F3 0F 7E 44 24 ?? 8D 44 24 ?? 0F 29 44 24 ?? 50 FF 74 24 ?? FF 74 24 ?? \
			 E8 ?? ?? ?? ?? 83 C4 0C 8D 5C 24 ?? 53 FF 74 24 ?? FF 74 24 ?? E8 ?? ?? ?? ?? 8B 44 \
			 24 ?? 89 44 24 ?? 0F B7 44 24 ?? 66 89 44 24 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "ext_lib_resolve_function",
		versions: JIT_RANGE,
		// Half of `call_ext`'s DLL path: library name + function name in, a
		// filled `ExtFuncRef` out, `false` when the lookup failed. GCC split
		// this out of the invoke step, so Linux needs both where Windows needs
		// one.
		//
		// The head is the mask: GCC passes the library `Value` in `eax:edx`, so
		// the function opens by reassembling it with `movd`/`movd`/`punpckldq`
		// before it has even set up `ebp`. Nothing else in the image starts
		// that way. The frame size, the two spill displacements and the
		// guard-variable address are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 66 0F 6E C0 66 0F 6E CA 66 0F 62 C1 89 E5 57 56 53 83 EC ?? 0F 29 45 ?? F3 0F 7E \
			 45 08 0F 29 45 ?? 0F B6 05 ?? ?? ?? ?? 84 C0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "ext_func_invoke",
		versions: VersionRange {
			min: 1659,
			max: 1688,
		},
		// The other half: takes the resolved `ExtFuncRef`, stringifies the
		// arguments, calls the native function and boxes the result. Returns
		// through a hidden leading out pointer, so it ends `ret 4`.
		//
		// The mask is the entry check - load `ref->fn`, bail if null, then read
		// the convention byte at `ref+4` - which is what tells it apart from
		// its neighbors. It stops right after that `movzx`, because 1659
		// compiled the following spill differently and a longer mask misses
		// there.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? 8B 45 0C 8B 5D 10 8B 30 85 F6 0F 84 ?? ?? ?? ?? 0F B6 40 \
			 04",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// 1689 gave it one more argument, a byte the callee sets when the call
	// parked the proc on a `byond,await:` function, so a caller built for the
	// 1688 shape must not call this one. The mask is the same entry check with
	// the new argument's load and its clear in front.
	Recipe {
		name: "ext_func_invoke",
		versions: VersionRange {
			min: 1689,
			max: 1694,
		},
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? 8B 45 18 8B 5D 10 C6 00 00 8B 45 0C 8B 08 85 C9 0F 84 ?? \
			 ?? ?? ?? 0F B6 40 04",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "dmstring_destroy",
		versions: JIT_RANGE,
		// `DMString::~DMString`. `ext_lib_resolve_function` assigns to the
		// message string inside the `ExtFuncRef`, so whoever owns that struct
		// has to destroy it. Exported, so no byte mask is needed.
		anchor: Anchor::Export(c"_ZN8DMStringD1Ev"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_ref_table_lookup",
		versions: VersionRange {
			min: 1659,
			max: 1690,
		},
		// `void *__cdecl (unsigned id)` - the id-to-object table behind every
		// reference-style tag. Returns null when the id is out of range. dmeow
		// needs it both to read a `load_ext` handle's calling convention and to
		// reach the `ExtFuncRef` that `ext_func_invoke` wants.
		//
		// Five instructions long and shaped like every other table accessor, so
		// this anchors on a call site inside `exec_proc` instead: the one that
		// tests the object's kind against 0Bh and then compares a global
		// against 1F3h. The two `CallExtLoaded` (0x17A) sites stopped being
		// tellable apart on 1690, when the arglist one lost its `mov edx, eax`.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 10 85 C0 74 ?? 83 78 08 0B 0F 84 ?? ?? ?? ?? 81 3D ?? ?? ?? ?? \
			 F3 01 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "text_to_path",
		versions: JIT_RANGE,
		// `Value (unsigned string_id)` through a hidden out pointer, `ret 4` -
		// text2path(), and the lookup `call("/proc/foo")()` resolves its string
		// through. Misses come back null. Can only raise on out-of-memory,
		// while caching a result. Its cache-miss body is a separate regparm
		// function; this is the stack-convention wrapper exec_proc calls.
		//
		// The mask is the prologue down to the `cmp id, 9Dh` special case and
		// the cache lookup after it. Match-counts 1 on every local build from
		// 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 53 83 EC 14 8B 74 24 24 8B 5C 24 20 81 FE ?? 00 00 00 74 ?? 8D 44 24 08 83 EC 04 \
			 6A 06 56 50 E8 ?? ?? ?? ?? 58 5A FF 74 24 10 FF 74 24 10 FF 35 ?? ?? ?? ?? E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "typesof_append_args",
		versions: JIT_RANGE,
		// `void (Value *args, u16 n, u32 list_id)` - the body of `typesof()`,
		// called once from the opcode handler. Takes `eax`, `dx` and `ecx`,
		// nothing on the stack. Can raise on out-of-memory and on a bad list
		// id, never runs DM code.
		//
		// The mask is the prologue down to the first spill. Match-counts 1 on
		// every local build from 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"66 85 D2 0F 84 ?? ?? ?? ?? 55 83 EA 01 89 CD 57 0F B7 D2 89 C7 56 8D 44 D0 08 53 83 \
			 EC ?? 89 44 24 04",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "matrix_builtin",
		versions: JIT_RANGE,
		// Same function as the Windows recipe, out of line here too. `Value
		// (Value *args, u32 n, bool drop_ref)` in GCC's register form: `eax` is
		// the hidden return buffer, `edx` the array, `ecx` the count, the flag
		// is the one stack word, and it ends in a plain `ret`. It reads `args[n
		// - 1]` before testing `n`, so it must never be called with 0 (the
		// opcode handler special-cases that).
		//
		// Prologue down to the `cmp ecx, 6` / `je` that starts the six-number
		// arm. The call site is no anchor: the `Database` handler matches it
		// twice over. Match-counts 1 on every local build from 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 89 D6 53 89 C3 81 EC ?? ?? ?? ?? 8B 84 24 ?? ?? ?? ?? 89 4C 24 ?? 89 44 24 \
			 ?? 83 F9 06 0F 84",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "output_to_target",
		versions: OUTPUT_RANGE,
		// Same function as the Windows recipe, out of line here too. `void
		// (Value target, Value control, Value text, bool skip_operator)` in
		// GCC's register form: `target` in `eax:edx`, then `control` at
		// `[esp+4]`, `text` at `[esp+0xC]` and the flag at `[esp+0x14]`, with
		// `ecx` unused, and a plain `ret`. Its frame is stored to with
		// `movaps`, so a caller must hand it a 16-byte aligned stack.
		//
		// The prologue is the two `movd` / `punpckldq` that glue the target
		// into one xmm register, down to the flag test. Match-counts 1 on every
		// local build from 1669. The string `"bad output"` is a second anchor
		// if it ever stops: only this function refers to it.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 66 0F 6E C0 66 0F 6E CA 66 0F 62 C1 89 E5 57 56 53 66 0F 7E C3 81 EC ?? ?? ?? ?? \
			 F3 0F 7E 4D 08 80 7D 18 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// `list2params()` and `params2list()` kept their bodies out of line here.
	// Both hand the `Value` back through a hidden pointer they pop themselves
	// (`ret 4`), with every argument on the stack - the shape GCC gives a plain
	// `Value f(...)` declaration. Both can raise; `list2params` also reaches
	// `format_text`, which can run a datum's `operator""()`.
	Recipe {
		name: "list2params_impl",
		versions: JIT_RANGE,
		// `Value (u32 tag, u32 data)`. The mask is the prologue down to the
		// second call. Match-counts 1 on every local build from 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 8D B5 74 FF FF FF 53 81 EC B8 00 00 00 F3 0F 7E 45 0C 56 0F 29 85 48 \
			 FF FF FF E8 ?? ?? ?? ?? 83 C4 0C 8D 45 88 FF B5 4C FF FF FF FF B5 48 FF FF FF 50 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "params2list_impl",
		versions: JIT_RANGE,
		// `Value (const char *text)`. The mask runs from the prologue through
		// `create_list(0)` and the two `StringEditor` calls after it.
		// Match-counts 1 on every local build from 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC 58 6A 00 E8 ?? ?? ?? ?? 83 C4 0C 6A 0F 89 C7 50 FF 75 08 E8 \
			 ?? ?? ?? ?? 8D 45 DC 50 E8 ?? ?? ?? ?? 8D 45 DC 5A 59 FF 75 0C 50 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// The pieces `html_encode()` and `html_decode()` are rebuilt from. GCC
	// inlined both into `exec_proc`, so there is no body to call; the rebuilds
	// are `call_html_encode_linux` and `call_html_decode_linux` in dmeow's
	// `runtime/byond_calls.cpp`, and they also use the three `string_editor_*`
	// recipes below and `format_text`.
	Recipe {
		name: "string_editor_add_html_encoded",
		versions: JIT_RANGE,
		// `StringEditor::AddHtmlEncoded(const char *, long, bool, bool)`.
		// Exported, so no byte mask is needed.
		anchor: Anchor::Export(c"_ZN12StringEditor14AddHtmlEncodedEPKclbb"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_html_decoded_str",
		versions: JIT_RANGE,
		// `GetHtmlDecodedStr(const char *)`. Exported, so no byte mask is
		// needed.
		anchor: Anchor::Export(c"_Z17GetHtmlDecodedStrPKc"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "strip_format_codes",
		// 1659, 1664 and 1669 have no match for this mask, so the function has
		// another shape there. Nobody looked for it: only the pinned build
		// compiles anything.
		versions: VersionRange {
			min: 1675,
			max: 1694,
		},
		// `(char *text, int flags)` - strips format codes out of a buffer in
		// place. `html_encode()` runs it over its result with flags -1. The
		// mask is the prologue down to the flags range check.
		// Match-counts 1 on every local build from 1675.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"53 83 EC 08 8B 44 24 10 85 C0 0F 84 ?? ?? ?? ?? 83 EC 08 6A FF 50 E8 ?? ?? ?? ?? 83 \
			 C4 10 85 C0 0F 84 ?? ?? ?? ?? 80 78 01 00 0F 84 ?? ?? ?? ?? 8B 4C 24 14 0F B6 10 83 \
			 E9 01 83 F9 FD 0F 87",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// What `animate()` and its no-changes form hand every step to. GCC inlined
	// the argument parser into `exec_proc`, so the step function is the only
	// call; byond-re's opcode notes have the argument rules.
	Recipe {
		name: "animate_add_step",
		versions: JIT_RANGE,
		// Twelve stack dwords, plain cdecl, answers a bool nobody reads.
		// Follows the call in the `NullAnimate` handler, the one caller that
		// pushes ten literal zeros: the call, the reload of the execution
		// context, `add esp, 28h`, and the stack-size bump after it.
		// Match-counts 1 on every local build from 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 83 C4 28 F3 0F 7E 05 ?? ?? ?? ?? 0F B7 51 42 8B 59 \
			 3C 8D 42 01 66 89 41 42",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "last_animated_value",
		versions: JIT_RANGE,
		// The `Value` an `animate()` with no object continues, read as the
		// `push imm32` that hands its address to `value_slot_assign` just
		// before the call into `animate_add_step`. Match-counts 1 on every
		// local build from 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByInt(13),
			"FF B5 ?? ?? FF FF FF B5 ?? ?? FF FF 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 8B 85 ?? ?? FF FF \
			 8A 85 ?? ?? FF FF 66 0F 6E 8D ?? ?? FF FF 66 0F 6E C0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_ref_object_init",
		versions: JIT_RANGE,
		// `void *__cdecl (void *self)` - initializes one of those table objects
		// and registers it, filling in its id. 16 bytes: reference count 1 at
		// `+0`, the id at `+4` (0xFFFF until the registration overwrites it),
		// the payload kind at `+8` and the payload pointer at `+0xC`. The kind
		// picks which destructor BYOND runs on the payload; it is not its
		// length.
		//
		// `LoadExt` (0x179) needs it because GCC inlined the whole boxing step
		// into `exec_proc`, where Windows has `load_ext_make_ref` to call. The
		// mask is the two zeroing stores plus the `movq` that writes the count
		// and the id placeholder together, ending on the tail jump into the
		// registration.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"F3 0F 7E 05 ?? ?? ?? ?? 8B 44 24 04 C7 40 08 00 00 00 00 C7 40 0C 00 00 00 00 66 0F \
			 D6 00 E9 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "json_parse_value",
		versions: JIT_RANGE,
		// The recursive half of `json_decode`. GCC inlined the wrapper BYOND
		// has out of line on Windows (`json_decode_text`) into `exec_proc`
		// twice, so this is all there is to call and dmeow's C++ rebuilds
		// the wrapper around it. Plain cdecl `(state *, Value *out, int depth)`
		// - the state is the first stack argument here, where Windows passes it
		// in `ecx`.
		//
		// The mask is the leading whitespace skip plus the flags-bit-1 comment
		// test that follows it: `[ebx]` is the cursor, `[ebx+9]` the in-key
		// byte. Every jump displacement is wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC 6C 8B 5D 08 8B 13 0F B6 02 84 C0 74 ?? 3C 20 0F 87 ?? ?? ?? \
			 ?? 83 C2 01 89 13 0F B6 02 84 C0 75 ?? 0F B6 43 09 83 E0 01 0F 85 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "json_encode_write_value",
		versions: JIT_RANGE,
		// The recursive half of `json_encode`, same story as `json_parse_value`
		// above. Plain cdecl `(state *, u32 tag, u32 data, int depth)` against
		// Windows' `__thiscall`.
		//
		// The mask is the prologue unpacking the incoming Value out of one
		// `movq` into two frame slots, ending on the `depth > 19` test that
		// makes a deep value encode as the literal `null`. Only that test's
		// displacement is wildcarded - the frame offsets are part of the mask
		// and they held across all ten builds.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC 7C F3 0F 7E 45 0C 8B 7D 14 8B 5D 08 66 0F D6 45 98 66 0F 7E \
			 C0 66 0F 7E 45 90 66 0F 73 D0 20 66 0F 7E 45 94 83 FF 13 0F 8F ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "string_editor_construct",
		versions: JIT_RANGE,
		// `StringEditor::StringEditor()`. The rebuilt `json_encode` wrapper
		// builds two of these on its stack, the output buffer and the
		// pretty-print indent. Exported, so no byte mask is needed.
		anchor: Anchor::Export(c"_ZN12StringEditorC2Ev"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "string_editor_detach_str",
		versions: JIT_RANGE,
		// `StringEditor::DetachStr()`. Hands the built text over as a plain
		// `char *` the caller then owns. Exported, so no byte mask is needed.
		anchor: Anchor::Export(c"_ZN12StringEditor9DetachStrEv"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "string_editor_destroy",
		versions: JIT_RANGE,
		// `StringEditor::~StringEditor`. Both editors have to be destroyed
		// whether the encode finished or raised. Exported, so no byte mask is
		// needed.
		anchor: Anchor::Export(c"_ZN12StringEditorD1Ev"),
		hops: &[],
		extract: Extract::Entry,
	},
	// The seven pieces `fexists()` is rebuilt from. GCC inlined the whole
	// helper into `exec_proc`, so unlike Windows there is nothing single to
	// call - but it inlined no logic, only object lifetimes, and every step is
	// still out of line. The eleven-step reconstruction and each call's
	// argument shape are in byond-re's function table, under the two time and
	// file helpers on Linux. `dmstring_destroy`, `string_editor_construct` and
	// `string_editor_destroy` are above; `DMString`'s constructor needs no
	// recipe, because a zeroed dword is a default-constructed one.
	Recipe {
		name: "dmstring_assign_cstr",
		versions: JIT_RANGE,
		// `DMString::operator=(const char *)`. Takes the path out of the string
		// table. Exported, so no byte mask is needed.
		anchor: Anchor::Export(c"_ZN8DMStringaSEPKc"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "dmstring_assign",
		versions: JIT_RANGE,
		// `DMString::operator=(const DMString &)`. Copies the expanded path
		// back over the original. Exported, so no byte mask is needed.
		anchor: Anchor::Export(c"_ZN8DMStringaSERKS_"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "expand_path_prefixes",
		versions: JIT_RANGE,
		// Expands a leading `~` or `/` into a second `DMString`, returned
		// through an sret pointer pushed ahead of the path. Unnamed and
		// unexported, so it wants a mask.
		//
		// The prologue alone is the commonest shape in the file, so the
		// identifying part is the prefix gate that follows the two object
		// constructions: `movzx eax, [esi]` then `cmp al, 0x2f` / `cmp al,
		// 0x7e`, the `/` and `~` tests. Frame size and both `lea` displacements
		// are concrete - identical on all ten local builds - and the call and
		// jump displacements are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 8D 7D E0 53 8D 5D DC 83 EC 38 8B 75 0C 53 E8 ?? ?? ?? ?? 89 3C 24 E8 \
			 ?? ?? ?? ?? 83 C4 10 85 F6 0F 84 ?? ?? ?? ?? 0F B6 06 3C 2F 0F 84 ?? ?? ?? ?? 3C 7E",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "file_access_allowed",
		versions: JIT_RANGE,
		// `bool (const char *path, int)`, the file-safety check. **This is the
		// one step that raises** - `runtime_error_format("Safety violation:
		// ...")` - which is why the whole rebuild goes through a catching shim.
		//
		// The mask is the opening read of the safety-flag global: load it,
		// `test`/`je` out when it is zero, `test`/`je` out on a null path, then
		// the `lea` of the path string's slot. It stops there because 1690
		// passes the string constructor one more argument.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC 4C 8B 0D ?? ?? ?? ?? 8B 75 08 85 C9 0F 84 ?? ?? ?? ?? 85 F6 \
			 0F 84 ?? ?? ?? ?? 83 EC ?? 8D 7D D0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "string_editor_add_native_path",
		versions: JIT_RANGE,
		// `StringEditor::AddNativePath(const char *)`. Turns the DM path into
		// the platform one `IsFile` is asked about. Exported, so no byte mask
		// is needed.
		anchor: Anchor::Export(c"_ZN12StringEditor13AddNativePathEPKc"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "string_editor_terminate_str",
		versions: JIT_RANGE,
		// `StringEditor::TerminateStr()`. Null-terminates the buffer in place,
		// so the caller reads `editor + 4` afterwards rather than detaching -
		// which is what leaves the destructor free to release it. Exported, so
		// no byte mask is needed.
		anchor: Anchor::Export(c"_ZN12StringEditor12TerminateStrEv"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "is_file",
		versions: JIT_RANGE,
		// `IsFile(const char *)`, the answer itself. Exported, so no byte mask
		// is needed.
		anchor: Anchor::Export(c"_Z6IsFilePKc"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "cpu_clock",
		versions: JIT_RANGE,
		// `TimeLib::CpuClock`, `{0, clock()}` through a callee-popped out
		// pointer. `exec_proc` calls it four times per proc call just to feed
		// `world.Profile()`, and glibc's `clock()` is a real syscall every
		// time, so dmeow swaps it for a vdso clock. All four sites are behind
		// the CPU-profiling flag, so that only costs anything when profiling is
		// on. Exported, so no byte mask is needed. 1690 returns
		// `{0, tv_nsec / 1000}` of the thread CPU clock instead, which drops
		// whole seconds (byond-re's reference/version_splits.md).
		anchor: Anchor::Export(c"_ZN7TimeLib8CpuClockEv"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "format_text",
		versions: JIT_RANGE,
		// The string-interpolation formatter behind opcode 0x02, plain cdecl
		// like Windows. Out of line here too, and its head is distinctive
		// enough to mask directly: the `0xFFFF` sentinel stored right after
		// loading a global. 1690 bumps a nesting counter right after it.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC 58 8B 75 08 8B 3D ?? ?? ?? ?? C7 45 E4 FF FF 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_atom_loc",
		versions: JIT_RANGE,
		// An atom's `loc` as a Value, behind the atom arms of the `IsIn`
		// switch. Returns through a hidden buffer and pops it (`ret 4`), which
		// is why the Rust side goes through a thunk. The three `[esp+disp]`
		// argument loads straight after the prologue and the `cmp al, 3` / `cmp
		// al, 0Dh` / `cmp al, 56h` tag ladder are what identify it; branch
		// displacements are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 0C 8B 44 24 24 8B 5C 24 20 8B 54 24 28 3C 03 0F 84 ?? ?? ?? ?? 76 \
			 ?? 3C 0D 0F 84 ?? ?? ?? ?? 3C 56 75 ?? 3B 15 ?? ?? ?? ?? 73 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_world_tick_usage",
		versions: JIT_RANGE,
		// `world.tick_usage`, same function as the Windows recipe. Frameless,
		// then `TimeLib::Ticks()` minus the u64 `tick_start_ticks` and the
		// inlined u64-to-double conversion starting on the `movd`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 EC 2C E8 ?? ?? ?? ?? 2B 05 ?? ?? ?? ?? 1B 15 ?? ?? ?? ?? 66 0F 6E C0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "time2text",
		versions: TIME2TEXT_RANGE,
		// Same function as the Windows recipe, out of line here too, but it
		// takes its arguments in registers - `eax` is the hidden return buffer,
		// `edx` the Value array, `ecx` the count - so the Rust side goes
		// through a thunk. byond-re's function table has its 516.1687 Linux
		// prototype.
		//
		// Whole mask is address-free: the prologue, then `mov [ebp-disp], ecx`
		// / `test ecx, ecx` / `jle` (the "argc <= 0" arm) and the `cmp byte
		// [edx], 0` that reads args[0]'s tag. Frame size, frame displacement
		// and both jump displacements are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 89 C3 83 EC ?? 89 4D ?? 85 C9 0F 8E ?? ?? ?? ?? 80 3A 00 89 D6 0F \
			 85",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "locate_turf_at_xyz",
		versions: JIT_RANGE,
		// Same function as the Windows recipe and out of line here too, but
		// with i386 System V's struct return: `arg_0` is a hidden `Value *` the
		// callee pops (`retn 4`) and the three coordinates follow it. Arguments
		// are all on the stack, so only the *return* needs the thunk in
		// `abi_linux.cpp`.
		//
		// Same bounds ladder as the Windows mask, in GCC's order: the `movsx`
		// of world_maxx, the four stack reads that pick up the out pointer and
		// the three coordinates, then the x compare, the `movsx` of world_maxy
		// and the y compare. Both global addresses and both jump displacements
		// are wildcarded.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, LOCATE_TURF_AT_XYZ_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		// `world.maxx`, an i16: the first `movsx` of `locate_turf_at_xyz`. The
		// mask has two base-less operands, maxx then maxy, so abs-mem 0 is this
		// and abs-mem 1 is `world_maxy`. GCC lays the globals out the other way
		// round (maxy sits below maxx in memory), so the order here is the
		// code's, not the address's.
		name: "world_maxx",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, LOCATE_TURF_AT_XYZ_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "world_maxy",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, LOCATE_TURF_AT_XYZ_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "locate_one_arg",
		versions: JIT_RANGE,
		// Same function as the Windows recipe, and out of line here too, but
		// with i386 System V's struct return: `arg_0` is a hidden `Value *` the
		// callee pops (`retn 4`) and the tag/data pair follows it.
		//
		// GCC loads that pair as one 8-byte `movq` and dispatches on the low
		// byte, so the mask is the `cmp al, 0x0B` / `cmp al, 5` / `sub 6`
		// ladder that bounds the switch. The four jump displacements are
		// wildcarded; the tag constants are not, since they are what says which
		// tags the switch covers.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 0C F3 0F 7E 44 24 24 8B 5C 24 20 66 0F 7E C0 3C 0B 77 ?? 3C 05 0F \
			 86 ?? ?? ?? ?? 83 E8 06 3C 05 0F 87 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "locate_type_in_container",
		versions: JIT_RANGE,
		// Same function as the Windows recipe, with the same hidden `Value *`
		// return as `locate_one_arg` above. GCC keeps the World-container arm's
		// call to `locate_one_arg`, which is what `check_call_edges.py` pins.
		//
		// The mask is the argument unpacking, which needs no wildcards at all:
		// two `movq` loads of the type and container pairs, the `psrlq 32` that
		// splits a pair into tag and data, and the stack displacements that say
		// which pair is which.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 7C F3 0F 7E 84 24 94 00 00 00 66 0F 7E 44 24 10 0F B6 44 24 10 0F \
			 29 04 24 66 0F 73 D0 20 66 0F 7E 44 24 14 8B 54 24 14 F3 0F 7E 84 24 9C 00 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "obj_type_is_subpath",
		versions: JIT_RANGE,
		// Same function as the Windows recipe: four stack arguments, bool in
		// `al`, no hidden return pointer and so no thunk.
		//
		// The body is the one place in this phase where GCC's output genuinely
		// differs build to build - 1687 loads the wanted pair with `movq` and
		// passes the mapping call its arguments in registers, while 1669 pushes
		// them and takes a different register for the scratch slot. Masking any
		// of that misses four of the ten builds on disk, and not in a range a
		// version bound could express (1664 and 1675 match, 1669 and 1679 do
		// not).
		//
		// So the mask is only the prefix the two shapes share: the four
		// callee-saved pushes, the 0x2C frame, the two argument loads and the
		// `lea` of the scratch slot. That is thin on its own, which is why
		// `check_call_edges.py` carries the `locate_type_in_container` ->
		// `obj_type_is_subpath` edge - the mask says where, the edge says what.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 2C 8B ?? 24 ?? 8B ?? 24 ?? 8D ?? 24 18",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "world_time",
		versions: JIT_RANGE,
		// `world.time`, off `get_effective_world_time`'s fcmov tail
		// (shape-matched against the Windows body, not yet named in the
		// database). The mask starts at the second `fld`, skipping the untaken
		// `world_time_next` one, so `world_time` is the first abs-mem operand
		// seen from the match.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"D9 05 ?? ?? ?? ?? 80 3D ?? ?? ?? ?? 00 DA C9 DD D9 C3",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "var_block_generation_counter",
		versions: JIT_RANGE,
		// The global `u16` every VarBlock write stamps into the block's `+8`
		// and then bumps. Read off the whole VarBlock constructor, which takes
		// a stamp the same way: load the counter, store `counter + 1` back, put
		// the old value in `+8`, zero the rest.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"0F B7 15 ?? ?? ?? ?? 8B 44 24 04 8D 4A 01 C7 00 00 00 00 00 C7 40 04 00 00 00 00 66 \
			 89 0D ?? ?? ?? ?? 66 89 50 08 C7 40 0C 00 00 00 00 C6 40 0A 00 C3",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "mob_type_table",
		versions: JIT_RANGE,
		// `get_mob_type_by_id`, whole: bound the index unsigned against the
		// count, then `table + 16 * index`. A mob stores this index, not a type
		// id. The count is the first abs-mem operand, the table the second.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 44 24 04 39 05 ?? ?? ?? ?? 76 14 C1 E0 04 03 05 ?? ?? ?? ?? C3",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "mtrand_rand_float",
		versions: JIT_RANGE,
		// `MTRand::RandFloat`, returning `f32` in `[0, 1)` and unable to raise.
		// Plain cdecl with the generator on the stack, not a register argument
		// like Windows' thiscall. Exported, so no byte mask is needed.
		anchor: Anchor::Export(c"_ZN6MTRand9RandFloatEv"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "mtrand_rand",
		versions: JIT_RANGE,
		// `MTRand::Rand`, returning the raw `u32`. `pick()` with written out
		// options keeps its low 16 bits. Plain cdecl with the generator on the
		// stack. Exported, and cannot raise.
		anchor: Anchor::Export(c"_ZN6MTRand4RandEv"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "mtrand_rand_double",
		versions: JIT_RANGE,
		// `MTRand::RandDouble`, returning `f64` in `[0, 1)` in st(0). `pick(L)`
		// scales it by the list length. Plain cdecl with the generator on the
		// stack. Exported, and cannot raise.
		anchor: Anchor::Export(c"_ZN6MTRand10RandDoubleEv"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "global_mtrand",
		versions: JIT_RANGE,
		// The generator `rand()`, `prob()` and `rand_seed()` all share, read as
		// the immediate pushed for the `RandFloat` call in the `RandRange`
		// handler. `rand_seed`'s handler loads the same address, which is what
		// the expectation rows are taken from.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByInt(3),
			"C7 04 24 ?? ?? ?? ?? E8 ?? ?? ?? ?? D8 8D ?? ?? ?? ?? D9 1C 24 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// The builders behind `for(x in view/range/block(...))`, IterLoad kinds 7,
	// 8, 13-19. Same cdecl wrappers as Windows,
	// `void (Value center, Value **array, u32 *capacity, u32 *length, int
	// width, int height, u32 filter)`, each tail-jumping into a
	// register-argument body; the wrappers are what dmeow calls.
	//
	// Each of the eight view-family wrappers is its own whole-body mask. Do
	// not reach them by counting calls out of `exec_proc`: GCC moves the
	// IterLoad cases and the expression handlers around per build, and on 1689
	// the call order that held on 1659-1688 lands seven of the eight on a
	// different real function without an error.
	Recipe {
		name: "block_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ITER_BLOCK_CASE_SIG),
		hops: &[0],
		extract: Extract::Entry,
	},
	// `orange` and `range` have expectation rows from 1684 only.
	Recipe {
		name: "orange_list_build",
		versions: ITER_LOOP_LATE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ORANGE_WRAPPER_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "range_list_build",
		versions: ITER_LOOP_LATE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, RANGE_WRAPPER_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "oview_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OVIEW_WRAPPER_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "view_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, VIEW_WRAPPER_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "ohearers_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OHEARERS_WRAPPER_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "hearers_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, HEARERS_WRAPPER_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "oviewers_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OVIEWERS_WRAPPER_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "viewers_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, VIEWERS_WRAPPER_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "filter_handle_table",
		// The table a tag 0x53 filter handle indexes: an array of pointers to
		// 20-byte records. The mask is the realloc that grows it inside
		// filter_handle_new; operands are count=0, count=1, table=2. The two
		// stack offsets are wildcarded because GCC moves them between builds.
		versions: JIT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, FILTER_HANDLE_GROW_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
	Recipe {
		name: "byond_miscs",
		// the misc table a type's flattened var defaults live in. same mask as
		// misc_dec_ref, which loads the count first and the table second
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MISC_DEC_REF_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
];

// None of the loop builders touch the ExecutionContext, so they are not floored
// at 1669.
const ITER_LOOP_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};
const ITER_LOOP_LATE_RANGE: VersionRange = VersionRange {
	min: 1684,
	max: 1694,
};

// The argument setup of IterLoad's kind-19 case and its `block_list_build`
// call, then `add esp, 20h; jmp`. The call is inside the mask, so hop 0 cannot
// slide onto another one.
const ITER_BLOCK_CASE_SIG: &str = "50 89 85 ?? ?? ?? ?? 8D 85 ?? ?? ?? ?? 50 89 85 ?? ?? ?? ?? E8 \
                                   ?? ?? ?? ?? 8B 35 ?? ?? ?? ?? 83 C4 20 E9";
// `view` and `range` shuffle their stack arguments the same way and jump into
// one shared body. They differ in one byte, the flag they store: `00` for
// view, `01` for range. Only the address of the constant they load is
// wildcarded.
const VIEW_WRAPPER_SIG: &str = "55 57 56 53 83 EC 1C F3 0F 7E 05 ?? ?? ?? ?? 8B 44 24 3C 8B 54 24 \
                                40 8B 5C 24 44 8B 74 24 48 66 0F D6 44 24 44 8B 7C 24 30 8B 6C 24 \
                                34 89 44 24 0C 8B 44 24 4C 8B 4C 24 38 89 74 24 3C 89 5C 24 38 89 \
                                44 24 40 8B 44 24 0C 89 54 24 34 89 EA 89 44 24 30 89 F8 C7 44 24 \
                                4C 00 00 00 00 83 C4 1C 5B 5E 5F 5D E9";
const RANGE_WRAPPER_SIG: &str = "55 57 56 53 83 EC 1C F3 0F 7E 05 ?? ?? ?? ?? 8B 44 24 3C 8B 54 \
                                 24 40 8B 5C 24 44 8B 74 24 48 66 0F D6 44 24 44 8B 7C 24 30 8B \
                                 6C 24 34 89 44 24 0C 8B 44 24 4C 8B 4C 24 38 89 74 24 3C 89 5C \
                                 24 38 89 44 24 40 8B 44 24 0C 89 54 24 34 89 EA 89 44 24 30 89 \
                                 F8 C7 44 24 4C 01 00 00 00 83 C4 1C 5B 5E 5F 5D E9";
// The same pair for `oview` and `orange`, which pass the caller's own center
// through instead of loading a constant.
const OVIEW_WRAPPER_SIG: &str = "55 57 56 53 83 EC 1C F3 0F 7E 44 24 30 8B 5C 24 3C 8B 74 24 40 \
                                 8B 7C 24 44 8B 6C 24 48 8B 44 24 4C 66 0F 6F C8 89 5C 24 30 89 \
                                 74 24 34 8B 4C 24 38 66 0F 73 D1 20 89 44 24 40 66 0F 7E CA 89 \
                                 6C 24 3C 89 7C 24 38 66 0F 7E 44 24 0C 8B 44 24 0C C7 44 24 4C \
                                 00 00 00 00 66 0F D6 44 24 44 83 C4 1C 5B 5E 5F 5D E9";
const ORANGE_WRAPPER_SIG: &str = "55 57 56 53 83 EC 1C F3 0F 7E 44 24 30 8B 5C 24 3C 8B 74 24 40 \
                                  8B 7C 24 44 8B 6C 24 48 8B 44 24 4C 66 0F 6F C8 89 5C 24 30 89 \
                                  74 24 34 8B 4C 24 38 66 0F 73 D1 20 89 44 24 40 66 0F 7E CA 89 \
                                  6C 24 3C 89 7C 24 38 66 0F 7E 44 24 0C 8B 44 24 0C C7 44 24 4C \
                                  01 00 00 00 66 0F D6 44 24 44 83 C4 1C 5B 5E 5F 5D E9";
// `ohearers` and `oviewers` are the same bytes up to the final jump, and so
// are `hearers` and `viewers`: each pair differs only in which body it jumps
// into. So these four keep the low two bytes of that jump's distance, which is
// how far the wrapper sits from its body: the same on every local build,
// 1659-1690. If a build moves a wrapper, its mask stops matching.
const OHEARERS_WRAPPER_SIG: &str =
	"55 57 56 53 83 EC 1C 8B 5C 24 38 8B 74 24 40 8B 7C 24 44 8B 6C 24 48 8B 44 24 30 8B 54 24 34 \
	 89 5C 24 0C 8B 4C 24 4C 8B 5C 24 3C 89 7C 24 38 89 6C 24 3C 89 4C 24 40 8B 4C 24 0C 89 74 24 \
	 34 89 5C 24 30 89 54 24 48 88 44 24 44 83 C4 1C 5B 5E 5F 5D E9 19 F9 FF FF";
const OVIEWERS_WRAPPER_SIG: &str =
	"55 57 56 53 83 EC 1C 8B 5C 24 38 8B 74 24 40 8B 7C 24 44 8B 6C 24 48 8B 44 24 30 8B 54 24 34 \
	 89 5C 24 0C 8B 4C 24 4C 8B 5C 24 3C 89 7C 24 38 89 6C 24 3C 89 4C 24 40 8B 4C 24 0C 89 74 24 \
	 34 89 5C 24 30 89 54 24 48 88 44 24 44 83 C4 1C 5B 5E 5F 5D E9 39 F7 FF FF";
const HEARERS_WRAPPER_SIG: &str = "55 57 56 53 83 EC 1C 8B 44 24 30 8B 54 24 34 8B 5C 24 3C 8B 74 \
                                   24 40 8B 7C 24 44 8B 6C 24 48 89 44 24 08 8B 44 24 4C 8B 4C 24 \
                                   38 89 54 24 0C 89 6C 24 3C 8B 54 24 0C 89 44 24 40 8B 44 24 08 \
                                   89 7C 24 38 89 74 24 34 89 5C 24 30 C7 44 24 48 00 00 00 00 C6 \
                                   44 24 44 00 83 C4 1C 5B 5E 5F 5D E9 AC F8 FF FF";
const VIEWERS_WRAPPER_SIG: &str = "55 57 56 53 83 EC 1C 8B 44 24 30 8B 54 24 34 8B 5C 24 3C 8B 74 \
                                   24 40 8B 7C 24 44 8B 6C 24 48 89 44 24 08 8B 44 24 4C 8B 4C 24 \
                                   38 89 54 24 0C 89 6C 24 3C 8B 54 24 0C 89 44 24 40 8B 44 24 08 \
                                   89 7C 24 38 89 74 24 34 89 5C 24 30 C7 44 24 48 00 00 00 00 C6 \
                                   44 24 44 00 83 C4 1C 5B 5E 5F 5D E9 CC F6 FF FF";

// Linux helper order differs from Windows, so bodies and call edges establish
// identity. GCC inlines atom_exists. The old get_length mask actually resolves
// value_is_list; the real length function has its own recipe below.
const LIST_OPS_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};

/// List-operator helpers. Chain after [`CATALOG`]. Consumers keep them optional
/// so one missing helper only disables its operator.
pub const LIST_OPS_CATALOG: &[Recipe] = &[
	Recipe {
		name: "value_is_list",
		versions: LIST_OPS_RANGE,
		// **this is `islist()`**, accepting the same tags as Windows: gate on
		// `dl <= 0x55`, then `0x2C..=0x39` via the (dl-0x2C)<=0xD compare, then
		// `1 << (dl - 0x3C)` against `0x37FBDF0` for the 0x3C..=0x55 half.
		// Number is rejected. the tag-0x3C pointer deref arm with the
		// follow_pointer recursion and the tag-0x53 filters arm with the
		// runtime probe both exist on Windows too. this used to ship as the
		// auxtools `get_length` recipe, which was wrong - see the section
		// header.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 56 53 83 EC ?? F3 0F 7E 4D 08 8B 75 10 66 0F 7E CA 80 FA 55 0F 87 ?? ?? ?? \
			 ?? 80 FA 3B 76 ?? 8D 4A C4 B8 01 00 00 00 D3 E0 89 C1",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_append_all",
		versions: LIST_OPS_RANGE,
		// `+` / `+=` with a container rhs. the ebp-frame head parks both
		// operand tags into locals and `38 C8` compares them - the
		// both-same-tag gate, whose `3C 0F` / `3C 55` arms pick the /list or
		// /alist walk.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? F3 0F 7E 4D 08 89 45 ?? 89 55 ?? 66 0F 7E 4D ?? 8B 75 ?? \
			 66 0F 6F C1 66 0F 73 D0 20 88 45 ?? 89 F1 66 0F 7E 45 ?? 8B 7D ?? 89 55 ?? 38 C8 0F \
			 85",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_keep_one",
		versions: LIST_OPS_RANGE,
		// `&` / `&=` with a non-container rhs. the (eax, edx) pair packed
		// through xmm at entry is shared with a few other regparm helpers; what
		// pins this one is the run of four Value-unpack `movd`/`psrlq 20h`
		// pairs feeding the find-last-match loop.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 66 0F 6E C0 66 0F 6E CA 57 66 0F 62 C1 56 66 0F 7E C0 53 83 EC ?? F3 0F 7E 4C 24 \
			 ?? 0F 29 04 24 66 0F 7E 44 24 ?? 66 0F 73 D0 20 66 0F 7E 44 24 ?? 66 0F 6F C1 66 0F \
			 73 D0 20 66 0F 7E 44 24 ?? 3C 55 0F 84",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// Frame and operand encodings change at 1675, so the two adjacent ranges
	// need separate masks. The long tail distinguishes list_subtract_all.
	Recipe {
		name: "list_intersect",
		versions: VersionRange {
			min: 1659,
			max: 1674,
		},
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 89 D6 53 89 C3 83 EC ?? F3 0F 7E 84 24 ?? ?? ?? ?? 88 44 24 ?? 66 0F 7E 04 \
			 24 0F B6 0C 24 0F 29 44 24 ?? 66 0F 73 D0 20 66 0F 7E 44 24 ?? 38 C8 75 08 3C 55 0F \
			 84 ?? ?? ?? ?? 8D 7C 24 ?? 83 EC 08 BD 01 00 00 00 6A 01 6A 00 6A 01 56 53",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_intersect",
		versions: VersionRange {
			min: 1675,
			max: 1694,
		},
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 89 D6 53 89 C3 83 EC ?? F3 0F 7E 44 24 ?? 88 44 24 ?? 66 0F 7E 44 24 ?? 0F \
			 B6 54 24 ?? 0F 29 44 24 ?? 66 0F 73 D0 20 66 0F 7E 44 24 ?? 38 D0 75 08 3C 55 0F 84 \
			 ?? ?? ?? ?? 8D 7C 24 ?? 83 EC 08 BD 01 00 00 00 6A 01 6A 00 6A 01 56 53",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_union",
		versions: LIST_OPS_RANGE,
		// `|` / `|=` with a container rhs. `38 D8 75 08 3C 55` is the same
		// both-alist gate again, just in different registers. the three pushes
		// `6A 01 6A 00 6A 01` set up the `copy_list(v, 0, 1)` the union copies
		// the rhs through.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 D5 57 89 C7 56 53 83 EC ?? F3 0F 7E 84 24 ?? ?? ?? ?? 88 44 24 ?? 89 54 24 ?? \
			 66 0F 7E C3 0F 29 04 24 66 0F 73 D0 20 38 D8 75 08 3C 55 0F 84 ?? ?? ?? ?? 83 EC 08 \
			 6A 01 6A 00 6A 01 FF 74 24 ?? FF 74 24 ?? 8D 44 24 ?? 50 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_add_unique",
		versions: LIST_OPS_RANGE,
		// `|` / `|=` with a non-container rhs. `3C 0F 74` is the /list fast
		// path (`cmp al, 0Fh; jz`), and that byte is the whole difference from
		// `list_toggle`, which opens `3C 55 74` (`cmp al, 55h; jz`).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 D5 57 56 53 83 EC ?? F3 0F 7E 44 24 ?? 66 0F D6 44 24 ?? 3C 0F 74 ?? 89 C3 3C \
			 55 0F 84 ?? ?? ?? ?? 6A 00 6A 01 FF 74 24 ?? FF 74 24 ?? E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_symdiff",
		versions: LIST_OPS_RANGE,
		// `^` / `^=` with a container rhs. `3A 04 24` (`cmp al, [esp]`) is the
		// both-same-tag gate written a third different way, and that triplet
		// (`38 D0` / `38 D8` / `3A 04 24`) is what separates the three
		// container helpers that share this prologue shape.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 89 D7 56 89 C6 53 83 EC ?? F3 0F 7E 44 24 ?? 0F 29 44 24 ?? 66 0F 7E 04 24 66 \
			 0F 73 D0 20 66 0F 7E 44 24 ?? 3A 04 24 75 08 3C 55 0F 84 ?? ?? ?? ?? 8D 6C 24 ?? 83 \
			 EC 08 6A 01 6A 00 6A 01 FF 74 24 ?? FF 74 24 ?? 55 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_toggle",
		versions: LIST_OPS_RANGE,
		// `^` / `^=` with a non-container rhs. `8D 40 01` (`lea eax,[eax+1]`)
		// turns the 1-based find index into the exclusive end of a one-element
		// Cut, and the tail `E9` jumps into the Cut helper - that is the
		// present-means-remove path. absent falls into the append path before
		// it.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 89 D6 53 83 EC ?? F3 0F 7E 44 24 ?? 0F 29 04 24 3C 55 74 ?? 6A 00 89 C3 6A 01 FF \
			 74 24 ?? FF 74 24 ?? E8 ?? ?? ?? ?? 83 C4 10 89 C1 85 C0 74 ?? 8D 40 01 89 F2 89 44 \
			 24 ?? 83 C4 24 89 D8 5B 5E E9",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_cut",
		versions: LIST_OPS_RANGE,
		// `L.Cut(start, end)`: regparm(3), eax/edx = the list Value, ecx =
		// start, end on the stack, plain `ret`. the Cut list_toggle tail-jumps
		// into. `89 CB` parks start in ebx and `cmp cl, 47h` opens the tag
		// dispatch. raises "list index out of bounds" before touching anything.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 66 0F 6E CA 66 0F 6E C0 57 66 0F 62 C1 56 66 0F 7E C6 53 89 CB 89 F1 83 EC ?? 66 \
			 0F D6 04 24 66 0F 73 D0 20 8B 54 24 ?? 66 0F 7E C7 80 F9 47 0F 87",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_remove_all_item",
		// 1659..=1669 open with a different frame, and nothing here runs there.
		versions: VersionRange {
			min: 1675,
			max: 1694,
		},
		// One item of `L.RemoveAll(...)`: regparm(2), eax/edx = the list Value,
		// the item Value on the stack, count in eax. both Values go through
		// xmm, then `cmp cl, 40h` on the list tag.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 66 0F 6E CA 66 0F 6E C0 57 66 0F 62 C1 56 66 0F 6F C8 66 0F 7E C2 53 66 0F 73 D1 \
			 20 0F B6 CA 66 0F 7E CB 83 EC ?? F3 0F 7E 54 24 ?? 66 0F 6F CA 66 0F 7E D7 66 0F 73 \
			 D1 20 89 F8 88 04 24 66 0F 7E CE 80 F9 40",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_join",
		versions: LIST_OPS_RANGE,
		// `L.Join(glue, start, end)` and jointext(): regparm(3) returning a
		// Value, so eax = the hidden result buffer, edx/ecx = the list Value,
		// then glue, start and end on the stack; plain `ret`. `FF 75 08` pushes
		// the glue id for the string-table lookup.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 66 0F 6E C9 66 0F 6E C2 66 0F 62 C1 89 E5 57 56 8D 7D ?? 53 66 0F 7E C3 81 EC ?? \
			 ?? ?? ?? FF 75 08 66 0F D6 45 ?? 66 0F 73 D0 20 66 0F 7E C6 89 45 ?? E8 ?? ?? ?? ?? \
			 89 3C 24 89 45 ?? E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
];

const TRACY_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};

const TURF_SLOT_GC_SIG: &str = "57 56 53 80 7C 24 10 00 0F 84 ?? ?? ?? ?? 8B 1D ?? ?? ?? ?? A1 ?? \
                                ?? ?? ?? 81 FB FE FF FF 00 0F 86 ?? ?? ?? ?? 83 EC 08 A3 ?? ?? ?? \
                                ?? 6A 01 53";

/// byond_tracy's hook targets. `exec_proc` lives in [`JIT_CATALOG`].
pub const TRACY_CATALOG: &[Recipe] = &[
	Recipe {
		name: "server_tick",
		versions: TRACY_RANGE,
		// No frame pointer: the world-loaded check comes before the pushes.
		// Every relocated call and global is wildcarded, since the file bytes
		// hold the unrelocated values and the loaded image does not.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? 85 C0 0F 84 ?? ?? ?? ?? 57 56 53 83 EC 48 6A 00 68 ?? ?? ?? ?? E8 ?? \
			 ?? ?? ?? 83 C4 10 E8 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 66 0F 6E C0 66 0F 6E CA 66 0F 62 \
			 C1 66 0F D6 04 24",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "send_maps",
		versions: TRACY_RANGE,
		// Opens on a thread-local flag test; the TLS offset is a relocation, so
		// it is wildcarded along with the frame size and branch targets.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 81 EC ?? ?? ?? ?? 65 A1 ?? ?? ?? ?? 80 78 14 00 89 85 ?? ?? ?? ?? \
			 89 85 ?? ?? ?? ?? 0F 85 ?? ?? ?? ?? 80 3D ?? ?? ?? ?? FF 0F 84 ?? ?? ?? ?? E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// Whole-function map phases, verified on Linux 516.1687 to 516.1694.
	Recipe {
		name: "send_maps_client",
		versions: VersionRange {
			min: 1687,
			max: 1694,
		},
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 0F B7 C0 89 E5 57 56 53 81 EC 18 05 00 00 89 85 4C FB FF FF 50 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "send_client_atom_deltas",
		versions: VersionRange {
			min: 1687,
			max: 1694,
		},
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 0F B7 C0 57 56 89 D6 53 89 CB 81 EC 48 04 00 00 89 54 24 1C 89 44 24 34",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "send_client_mob_changes",
		versions: VersionRange {
			min: 1687,
			max: 1694,
		},
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 0F B7 C0 89 E5 57 56 53 81 EC E8 04 00 00 F3 0F 7E 45 08 8B 75 10",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "send_client_turfmap",
		versions: VersionRange {
			min: 1687,
			max: 1694,
		},
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 89 D6 53 81 EC 54 1D 00 00 89 85 C4 E2 FF FF 8D 85 48 E7 FF FF 6A 14",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "send_client_animations",
		versions: VersionRange {
			min: 1687,
			max: 1694,
		},
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 8D B5 BC FB FF FF 53 81 EC 64 04 00 00 F3 0F 7E 45 0C 8B 45 08",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "send_maps_thread_dispatch",
		versions: VersionRange {
			min: 1687,
			max: 1694,
		},
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"53 83 EC 08 8B 5C 24 10 0F B6 43 18 84 C0 74 27 83 EC 08 68 E8 03 00 00 FF 73 10 E8 \
			 ?? ?? ?? ?? 83 C4 10 84 C0 74 E9 8B 03 8B 40 04 3D ?? ?? ?? ?? 75 5D C6 43 18 00 83 \
			 EC 0C FF 74 24 2C FF 74 24 2C FF 74 24 2C FF 74 24 2C 53 E8 ?? ?? ?? ?? 0F B6 43 18 \
			 83 C4 20 84 C0 74 2C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "scan_mem",
		versions: TRACY_RANGE,
		// BYOND's ScanMem: the walker over globals, var blocks and lists that
		// does nearly all of a hard delete's work. erase_ref calls it with flag
		// 8. Not a hop from erase_ref: the walker's call sits past the
		// scanner's 512-instruction limit on 1679 and later, and its index
		// moves before that. This is the map-resize call instead, unique on
		// every build.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 10 E9 3E FA FF FF C7 85 44 FF FF FF 01 00 00 00 BE 01 00 00 00 \
			 C6",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "turf_slot_gc",
		versions: TRACY_RANGE,
		// Frees every turf slot no map cell points at. cdecl, one stack word
		// (0 from server_tick, 1 from turf_slot_intern), no return value.
		// The prologue through the slot count test: the three globals it reads
		// (slot count, current tick, last-GC tick) and the two jump
		// displacements are wildcarded, and `FE FF FF 00` is the slot limit.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TURF_SLOT_GC_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "turf_slot_gc_last_tick",
		versions: TRACY_RANGE,
		// The tick of the last real GC run. server_tick calls the function
		// every tick and it mostly returns at once, so this changing across a
		// call is how a run is told from a no-op. Operands of the same mask are
		// slot count=0, current tick=1, and this one, the store, =2.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TURF_SLOT_GC_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
	Recipe {
		name: "rebalance_strings",
		versions: TRACY_RANGE,
		// Rebuilds the string tree balanced once a lookup misses 1001 times.
		// The prologue up to the table-length load and the call that allocates
		// its index array; the global is wildcarded. The first five bytes
		// (`push ebp; mov ebp, esp; push edi; push esi`) are wildcarded too,
		// like `erase_ref`'s: a speed patch that replaces this rebuild jumps
		// over them, and byond-tracy loading after it would otherwise not find
		// the function.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"?? ?? ?? ?? ?? 53 83 EC 58 8B 3D ?? ?? ?? ?? 8D 04 BD 00 00 00 00 50 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
];

// Checked on 1687 and 1694: every mask below is verified against both builds,
// except the paired `uppertext_site`/`lowertext_site` recipes whose `exec_proc`
// jump offsets shifted in 1694.
const SPEEDUPS_RANGE: VersionRange = VersionRange {
	min: 1687,
	max: 1694,
};

// Wider than the patches: the turf slot probe only reads, and the recipes it
// shares with the recorder and the JIT cover these builds too.
const TURF_SLOT_PROBE_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};

// world.cpu and world.map_cpu: the two 16-sample rings `server_tick` averages
// into them, and the two `get_world_var` cases that hand them to DM. every
// mask below is unique on 515.1644 through 516.1689 too; the range stops at
// 1659 like the rest of the catalog.
const CPU_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};

// Built-in pathfinder (`step_to`, `get_step_to`, `get_steps_to`, `walk_to`).
// Same prologue across 1659..=1690 apart from the frame size moving at 1679.
const PATHFIND_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};

// the post-send sample, from the index store through the `world.map_cpu`
// store. memory operands in order: cpu_index=0, cpu_value_sum=1,
// cpu_value_table=2 (sum and table again at 3 and 4, then a constant at 5),
// world_cpu_value=6, presend_cpu_average=7, world_map_cpu_value=8.
// `server_tick` has a second copy of this block for ticks that skip map
// sending; it indexes with edx instead of ecx, so it does not match.
const CPU_POST_SEND_SIG: &str = "83 E0 0F DE F9 A2 ?? ?? ?? ?? D9 1C 24 D9 04 24 D9 05 ?? ?? ?? \
                                 ?? D8 24 8D ?? ?? ?? ?? D8 C1 D9 15 ?? ?? ?? ?? D9 C9 D9 1C 8D \
                                 ?? ?? ?? ?? D8 0D ?? ?? ?? ?? D9 15 ?? ?? ?? ?? D9 05 ?? ?? ?? \
                                 ?? D9 C1 D8 E1 D9 1D";

// the pre-send sample, up to the `call send_maps`. memory operands in order:
// presend_cpu_value_sum=0, presend_cpu_value_table=1 (both again at 2 and 3,
// then a constant at 4), presend_cpu_index=5, presend_cpu_average=6.
const CPU_PRE_SEND_SIG: &str = "D9 05 ?? ?? ?? ?? D8 24 95 ?? ?? ?? ?? D8 C1 D9 15 ?? ?? ?? ?? D9 \
                                C9 D9 1C 95 ?? ?? ?? ?? D8 0D ?? ?? ?? ?? 31 D2 3C 10 0F 43 C2 A2 \
                                ?? ?? ?? ?? D9 1D ?? ?? ?? ?? E8";

/// byond-speedups' targets. `rebalance_strings` lives in [`TRACY_CATALOG`];
/// `inc_ref_count`, `dec_ref_count` and `get_variable` in [`AUXTOOLS_CATALOG`].
pub const SPEEDUPS_CATALOG: &[Recipe] = &[
	Recipe {
		name: "sort_string_indices",
		versions: SPEEDUPS_RANGE,
		// Takes the id array in eax and the count in edx. Calls itself three
		// times, so this is for checking the call below, never a place to hook.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 89 C7 56 53 83 EC 2C 89 54 24 14 83 FA 20 0F 8E ?? ?? ?? ?? 8B 44 24 14 8B 1F \
			 83 EC 08 8D 48 FF B8 AB AA AA AA F7",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "rebalance_strings_sort_call",
		versions: SPEEDUPS_RANGE,
		// The one call to `sort_string_indices` inside `rebalance_strings`: the
		// array length from the pointer difference, then the call (match + 14).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"39 F2 74 ?? 29 F2 89 F0 C1 FA 02 89 55 ?? E8 ?? ?? ?? ?? 8B 55 ?? A1",
		),
		hops: &[],
		extract: Extract::Offset(14),
	},
	Recipe {
		name: "value_slot_assign",
		versions: SPEEDUPS_RANGE,
		// `void (Value *slot, Value v)`, 57 bytes: stores v, `call
		// inc_ref_count` on it at +32, then tail-jumps to `dec_ref_count` with
		// the old value at +52.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 EC 2C 8B 44 24 30 F3 0F 7E 44 24 34 F3 0F 7E 08 66 0F D6 00 66 0F D6 04 24 66 0F \
			 D6 4C 24 18 E8 ?? ?? ?? ?? F3 0F 7E 4C 24 18 66 0F D6 4C 24 30 83 C4 2C E9 ?? ?? ?? \
			 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_instance_var",
		versions: SPEEDUPS_RANGE,
		// Its first 0x9D bytes have a twin (0x2E8740 on 1687), so this follows
		// one of its callers instead: the call right before `push 0F8h`.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 58 FF 74 24 14 FF 74 24 14 E8 ?? ?? ?? ?? 83 C4 10 D9 1B 68 F8 00 00 \
			 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "lookup_proc_id_in_name_map",
		versions: SPEEDUPS_RANGE,
		// dmfast's `procname` mask: the whole function, no wildcards. cdecl
		// `u32 (map, name, depth, flag)` that binary-searches the map's sorted
		// 12-byte entries and answers with the override at `depth`, or 0xFFFF.
		// The patch moves its callers and replaces its search, so it has to be
		// this exact code. Unique on every local Linux build 1659..=1690; the
		// range stays 1687 because the callers were read there.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 31 DB 83 EC 04 8B 44 24 18 8B 74 24 24 8B 7C 24 1C 8B 6C 24 20 89 34 24 \
			 0F B7 50 04 8B 30 EB 1B 8D 74 26 00 8D 04 13 89 C1 83 E0 FE D1 E9 01 C8 8D 04 86 39 \
			 38 74 1D 76 53 89 CA 39 D3 72 E5 BA FF FF 00 00 83 C4 04 89 D0 5B 5E 5F 5D C3 8D B6 \
			 00 00 00 00 80 78 0A 00 74 06 80 3C 24 00 75 DF 89 EB 0F B7 48 08 BA FF FF 00 00 0F \
			 B6 EB 39 CD 7D D2 8B 40 04 8B 14 A8 83 C4 04 5B 5E 89 D0 5F 5D C3 8D B4 26 00 00 00 \
			 00 8D 76 00 8D 59 01 EB AA",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "build_type_proc_name_map",
		versions: SPEEDUPS_RANGE,
		// dmfast's `procshare` mask, through the `call
		// merge_parent_type_proc_map` opcode at +0x155. cdecl `(type id)`: puts
		// the type's own procs in its table, builds the parent's table, merges
		// it in and sets the built byte. Globals: the type count at +0x0D, the
		// types at +0x24, the tables at +0x30. The `je` at +0x151 that skips an
		// empty parent table is wildcarded, since procshare writes over it.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 1C 8B 44 24 30 3B 05 ?? ?? ?? ?? 73 2A 3D FF FF 00 00 74 23 69 D0 \
			 94 00 00 00 89 D1 03 0D ?? ?? ?? ?? 89 4C 24 0C 74 0F 8B 15 ?? ?? ?? ?? 8D 2C C2 80 \
			 7D 06 00 74 0B 83 C4 1C 5B 5E 5F 5D C3 8D 76 00 8B 41 64 3B 05 ?? ?? ?? ?? 0F 83 B3 \
			 00 00 00 8B 15 ?? ?? ?? ?? 8B 3C 82 85 FF 0F 84 A2 00 00 00 66 83 3F 00 0F 84 98 00 \
			 00 00 89 6C 24 04 31 DB 8D B4 26 00 00 00 00 90 8B 57 08 0F B7 C3 8B 34 82 3B 35 ?? \
			 ?? ?? ?? 0F 83 ?? ?? ?? ?? 6B C6 2C 03 05 ?? ?? ?? ?? 83 EC 04 8B 68 04 8B 40 10 89 \
			 44 24 0C 6A 00 55 FF 74 24 10 E8 ?? ?? ?? ?? 83 C4 10 85 C0 74 3C 83 EC 08 56 50 E8 \
			 ?? ?? ?? ?? 83 C4 10 3C 01 75 2B 8B 44 24 08 39 C5 74 23 83 EC 04 6A 01 50 FF 74 24 \
			 10 E8 ?? ?? ?? ?? 83 C4 10 85 C0 74 0D 83 EC 08 56 50 E8 ?? ?? ?? ?? 83 C4 10 83 C3 \
			 01 66 3B 1F 0F 82 7A FF FF FF 8B 6C 24 04 8B 7C 24 0C 8B 47 04 3D FF FF 00 00 75 10 \
			 C6 45 06 01 83 C4 1C 5B 5E 5F 5D C3 8D 74 26 00 83 EC 0C 50 E8 ?? ?? ?? ?? 8B 47 04 \
			 83 C4 10 3B 05 ?? ?? ?? ?? 77 D9 8B 15 ?? ?? ?? ?? 8D 14 C2 85 D2 74 CC 66 83 7A 04 \
			 00 ?? ?? 89 E8 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_type_proc_name_map",
		versions: SPEEDUPS_RANGE,
		// The whole function: cdecl `(type id)`, `&tables[id]` or null. The
		// type count at +0x08, the tables at +0x0F.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 54 24 04 31 C0 39 15 ?? ?? ?? ?? 72 08 A1 ?? ?? ?? ?? 8D 04 D0 C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "world_free_tables_type_loop",
		versions: SPEEDUPS_RANGE,
		// The loop over types inside `world_free_tables`, dmfast's `procshare`
		// mask: per type, release each entry's proc ids (`FreeShared` at +0x45)
		// and free its proc name table (`free` at +0x69). The types at +0x0B,
		// the tables at +0x16, the type count at +0x8C. The 8 bytes at +0x1D
		// (`lea ebp,[eax+edi*8] ; cmp word [ebp+4],0`) are wildcarded, since
		// procshare writes a call over them.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 EC 0C 31 DB 8B 44 24 18 03 05 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? A1 ?? ?? ?? ?? 83 C4 \
			 10 ?? ?? ?? ?? ?? ?? ?? ?? 74 39 8D B4 26 00 00 00 00 66 90 0F B7 C3 83 EC 0C 83 C3 \
			 01 8D 0C 40 8B 45 00 8D 34 88 FF 76 04 E8 ?? ?? ?? ?? 31 C0 C7 46 04 00 00 00 00 83 \
			 C4 10 66 89 46 08 66 3B 5D 04 72 D0 83 EC 0C FF 75 00 83 C7 01 E8 ?? ?? ?? ?? 31 C0 \
			 C7 45 00 00 00 00 00 81 44 24 1C 94 00 00 00 83 C4 10 66 89 45 04 C6 45 06 00 39 3D \
			 ?? ?? ?? ?? 0F 87",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_is_true",
		versions: SPEEDUPS_RANGE,
		// The whole function, no wildcards: the truth patch rewrites its
		// number branch at +0x40 and must only ever see these bytes.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 EC 04 8B 54 24 08 8B 44 24 0C 84 D2 74 21 80 FA 22 74 1C 80 FA 2A 74 27 85 C0 0F \
			 95 C0 80 FA 06 0F 95 C2 83 C4 04 09 D0 C3 8D B6 00 00 00 00 31 C0 83 C4 04 C3 8D B4 \
			 26 00 00 00 00 8D 76 00 89 04 24 D9 04 24 BA 01 00 00 00 D9 EE DF E9 DD D8 0F 9A C0 \
			 0F 45 C2 83 C4 04 C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_is_false",
		versions: SPEEDUPS_RANGE,
		// Same rule as `value_is_true`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 EC 04 8B 54 24 08 8B 4C 24 0C 84 D2 74 21 80 FA 22 74 1C 80 FA 2A 74 27 85 C9 0F \
			 94 C0 80 FA 06 0F 94 C2 83 C4 04 21 D0 C3 8D B6 00 00 00 00 B8 01 00 00 00 83 C4 04 \
			 C3 8D B4 26 00 00 00 00 D9 EE 89 0C 24 D9 04 24 DF E9 DD D8 7A CB B8 01 00 00 00 74 \
			 E0 EB C2",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "turf_var_node_get_or_create",
		versions: SPEEDUPS_RANGE,
		// dmfast's `turfvar` mask: the whole function up to its first return,
		// calls and globals wildcarded. The patch rewrites the 23-byte search
		// loop at +0x24, so it matches stock code only.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 53 83 EC 1C 52 50 E8 ?? ?? ?? ?? 8B 15 ?? ?? ?? ?? 83 C4 10 89 C3 66 23 05 ?? ?? \
			 ?? ?? 0F B7 C0 8D 34 82 8B 06 85 C0 75 0D EB 1C 8D 74 26 00 8B 40 04 85 C0 74 11 3B \
			 18 75 F5 83 C4 14 5B 5E C3 8D B4 26 00 00 00 00 83 EC 0C 6A 18 E8 ?? ?? ?? ?? 83 C4 \
			 10 85 C0 74 ?? 0F B7 15 ?? ?? ?? ?? 89 18 C7 40 08 00 00 00 00 C7 40 0C 00 00 00 00 \
			 8D 4A 01 66 89 50 10 C7 40 14 00 00 00 00 C6 40 12 00 8B 16 66 89 0D ?? ?? ?? ?? 89 \
			 50 04 89 06 83 C4 14 5B 5E C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "dmgraphic_assign_frame_loop",
		versions: SPEEDUPS_RANGE,
		// The frame copy loop inside `DMGraphic::operator=`, from the block
		// that takes the source frame's pixel holder (+0) through the loop head
		// (+0x3D), the `DMFrameBase()` call (+0x5E) and the holder compare
		// (+0x7C). Only the `new` and constructor displacements are wildcarded:
		// the patch rewrites +0x5B..+0x7E and jumps back to +0, so it matches
		// stock code only.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 06 89 03 83 40 1C 01 8B 46 08 89 43 08 8B 46 04 89 43 04 0F B6 46 10 88 43 10 84 \
			 C0 74 06 8B 46 0C 89 43 0C 8B 45 08 8B 4D E4 83 C7 01 8B 00 89 1C 08 8B 45 08 8B 58 \
			 04 39 FB 7E 7B 83 EC 0C 6A 20 E8 ?? ?? ?? ?? 89 C3 8D 04 BD 00 00 00 00 89 45 E4 8B \
			 45 0C 8B 00 8B 34 B8 89 1C 24 E8 ?? ?? ?? ?? 83 C4 10 39 DE 74 BB D9 46 1C F3 0F 7E \
			 46 14 66 0F D6 43 14 D9 5B 1C 39 F3 74 A7",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "client_atom_nodes_clear_seen",
		versions: SPEEDUPS_RANGE,
		// The whole function, no wildcards: dmfast's `seenclear` mask. The
		// patch writes a jump over its entry, so it matches stock code only.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 44 24 04 8B 40 04 85 C0 74 11 8D 74 26 00 90 66 83 60 4C EF 8B 40 0C 85 C0 75 F4 \
			 C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "client_atom_track_update",
		versions: SPEEDUPS_RANGE,
		// dmfast's `mapskip` mask: entry through the find-or-insert call at
		// +0xBA and the `je` at +0xD6 to the unchanged path. The patch writes a
		// jump over its entry, so it matches stock code only.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 B8 FF FF FF FF BA FF FF 00 00 89 E5 57 56 53 81 EC 90 00 00 00 66 89 45 A0 31 C0 \
			 8B 75 10 89 45 B0 A1 ?? ?? ?? ?? 89 55 B4 0F B7 90 ?? ?? 00 00 C6 45 AC 00 C6 45 E2 \
			 02 66 0F 6E C2 C7 45 A8 FF FF 00 00 66 0F D6 85 70 FF FF FF 0F B7 90 ?? ?? 00 00 0F \
			 B7 80 ?? ?? 00 00 DF AD 70 FF FF FF C7 45 BC 00 00 00 00 C1 E2 10 C7 45 C0 00 00 00 \
			 00 09 D0 31 D2 C7 45 CC 00 00 00 00 89 45 C8 8B 45 0C C7 45 C4 00 00 00 00 89 45 A4 \
			 8D 45 87 50 8D 45 88 C7 45 D4 30 00 00 00 C7 45 D8 00 00 00 00 C7 45 DC FF FF 00 00 \
			 66 89 55 E0 C7 45 B8 00 00 00 00 D9 5D D0 50 FF 75 08 E8 ?? ?? ?? ?? 89 C3 83 C4 10 \
			 85 C0 0F 84 ?? ?? ?? ?? 80 7D 87 00 8B 86 A0 00 00 00 0F 84",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "send_maps_turf_loop",
		versions: SPEEDUPS_RANGE,
		// dmfast's `turfpf` mask: the turf loop inside `send_maps_client`, from
		// its next-turf step. The `cell_tracking_node_lookup` call at +0x1E has
		// its target wildcarded, so the mask still matches after the patch
		// moves it.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 C3 01 3B 9D 78 FB FF FF 0F 84 8F 00 00 00 A1 ?? ?? ?? ?? 80 3C 18 00 74 E6 83 EC \
			 0C 53 E8 ?? ?? ?? ?? 83 C4 10 89 85 ?? FB FF FF 85 C0 74 D0 8B 40 08 3D FF FF 00 00 \
			 0F 85 ?? ?? ?? ?? 8B 85 ?? FB FF FF 8B 40 0C 3D FF FF 00 00 0F 85 ?? ?? ?? ?? 8B B5 \
			 ?? FB FF FF 8B 46 14 85 C0 74 A1 83 EC 04 56 53 83 C3 01 FF B5 ?? FB FF FF E8 ?? ?? \
			 ?? ?? 59 8B 56 14 FF B5 7C FB FF FF 8B 85 ?? FB FF FF 8D 8D B0 FB FF FF E8 ?? ?? ?? \
			 ?? 83 C4 10 01 C7 3B 9D 78 FB FF FF 0F 85 71 FF FF FF 0F BF 05 ?? ?? ?? ?? 66 83 AD \
			 3C FB FF FF 01 0F B7 B5 3C FB FF FF 89 C3 2B 9D 38 FB FF FF 03 9D 78 FB FF FF 66 83 \
			 FE FF 0F 85 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "message_pool_construct",
		versions: SPEEDUPS_RANGE,
		// dmfast's `msgpool` constructor mask: `cdecl (pool, count)`, builds
		// count messages of 0x43C bytes. The patch detours its entry, so it
		// matches stock code only. Misses on 1659 and 1664.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 B8 FF FF FF FF 57 56 53 83 EC 0C 8B 5C 24 20 8B 74 24 24 C7 43 08 01 00 00 00 81 \
			 FE 91 3A 1E 00 77 09 69 C6 3C 04 00 00 83 C0 04 83 EC 0C 50 E8 ?? ?? ?? ?? 89 F2 83 \
			 C4 10 F3 0F 7E 05 ?? ?? ?? ?? 8D 68 04 89 30 89 C7 89 E8 83 EA 01 78 61 31 C9 83 EA \
			 01 C7 40 10 00 00 00 00 66 89 88 22 04 00 00 31 C9 66 89 48 02 B9 40 00 00 00 66 89 \
			 08 B9 04 00 00 00 66 89 88 20 04 00 00 8D 48 18 05 3C 04 00 00 C7 40 E8 00 00 00 00 \
			 C7 40 EC 00 00 00 00 C7 40 E0 00 00 00 00 89 88 D0 FB FF FF 66 0F D6 80 C8 FB FF FF \
			 C6 40 DF 00 83 FA FF 75 9F 89 2B C7 43 04 00 00 00 00 85 F6 7E 73 89 9F 30 04 00 00 \
			 C7 87 34 04 00 00 00 00 00 00 C7 87 38 04 00 00 01 00 00 00 C6 87 3C 04 00 00 00 83 \
			 FE 01 74 3E B8 01 00 00 00 8D B4 26 00 00 00 00 69 D0 3C 04 00 00 8B 0B 89 9C 11 2C \
			 04 00 00 8B 0B 89 84 11 30 04 00 00 8B 0B 83 C0 01 89 84 11 34 04 00 00 8B 0B C6 84 \
			 11 38 04 00 00 00 39 F0 75 CE 69 F6 3C 04 00 00 03 33 C7 46 F8 FF FF FF FF",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "message_pool_release",
		versions: SPEEDUPS_RANGE,
		// `cdecl (pool)`: drops a reference, and at 0 destroys the message
		// array inline and deletes the pool. Same rule as
		// `message_pool_construct`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 1C 8B 44 24 30 8B 54 24 30 8B 40 08 89 44 24 04 83 E8 01 89 42 08 \
			 74 08 83 C4 1C 5B 5E 5F 5D C3 8B 12 85 D2 0F 84 ?? ?? ?? ?? 69 42 FC 3C 04 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "message_pool_destroy_array",
		versions: SPEEDUPS_RANGE,
		// `cdecl (pool)`: destroys each message and frees the array. Same rule
		// as `message_pool_construct`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 1C 8B 44 24 30 8B 10 85 D2 0F 84 ?? ?? ?? ?? 69 42 FC 3C 04 00 00 \
			 8D 0C 02 89 4C 24 04 39 CA 0F 84",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "add_to_loc_list",
		versions: SPEEDUPS_RANGE,
		// `cdecl (Value v, Value **data, u32 *capacity, u32 *count)`: appends
		// to the vector `view()` and friends build their result in. The first 6
		// bytes (`push edi; push esi; push ebx; sub esp, 10h`) are wildcarded:
		// the view list index detours them.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"?? ?? ?? ?? ?? ?? 8B 74 24 2C 8B 5C 24 30 F3 0F 7E 44 24 20 8B 7C 24 28 8B 13 8B 06 \
			 39 C2 72 70",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// The six inlined "append unless already there" scans of the vectors
	// `add_to_loc_list` fills that DM can reach. The hearers and viewers
	// builders each have one more, which no caller's filter lets run. Each mask
	// runs from the loads of the vector's count and data pointers out of their
	// stack slots, through the scan loop, to the first writes of `eax` and the
	// flags after it; each resolves to the loop's compare (`L`). The view list
	// index writes a jump over each one's `jmp short L`, so they match stock
	// code only. The first two miss outside 1686..=1688.
	Recipe {
		name: "loc_list_scan_cell_objs",
		versions: SPEEDUPS_RANGE,
		// `view_collect_cell_contents`, a turf's objs.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 84 24 84 00 00 00 8B 08 85 C9 0F 84 27 02 00 00 8B 44 24 30 89 4C 24 44 89 E9 8B \
			 6C 24 44 8B 10 31 C0 EB 0E 8D 76 00 83 C0 01 39 E8 0F 84 05 02 00 00 38 0C C2 75 F0 \
			 39 5C C2 04 75 EA 8D B4 26 00 00 00 00 8D 76 00 83 EC 0C 56 E8 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Offset(51),
	},
	Recipe {
		name: "loc_list_scan_cell_mobs",
		versions: SPEEDUPS_RANGE,
		// `view_collect_cell_contents`, a turf's mobs.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 84 24 84 00 00 00 8B 08 85 C9 0F 84 A7 00 00 00 8B 44 24 30 89 4C 24 20 89 E9 8B \
			 6C 24 20 8B 10 31 C0 EB 0E 8D 76 00 83 C0 01 39 E8 0F 84 85 00 00 00 3A 0C C2 75 F0 \
			 3B 5C C2 04 75 EA 8D B4 26 00 00 00 00 8D 76 00 83 EC 0C 56 E8 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Offset(51),
	},
	Recipe {
		name: "loc_list_scan_cell_overlap_mobs",
		versions: SPEEDUPS_RANGE,
		// `view_collect_cell_contents`, the mobs (type 3) whose bounds reach
		// into a turf from elsewhere.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 84 24 84 00 00 00 8B 08 0F 29 44 24 10 85 C9 0F 84 E7 00 00 00 8B 44 24 30 8B 10 \
			 31 C0 EB 10 8D 74 26 00 90 83 C0 01 39 C8 0F 84 CD 00 00 00 80 3C C2 03 75 EF 39 74 \
			 C2 04 75 E9 90 83 C3 01 39 FB 0F 83 69 FE FF FF 8B 44 24 58",
		),
		hops: &[],
		extract: Extract::Offset(48),
	},
	Recipe {
		name: "loc_list_scan_cell_overlap_objs",
		versions: SPEEDUPS_RANGE,
		// The same for objs (type 2).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 84 24 84 00 00 00 8B 08 0F 29 44 24 10 85 C9 74 73 8B 44 24 30 8B 10 31 C0 EB 10 \
			 8D B4 26 00 00 00 00 66 90 83 C0 01 39 C8 74 59 80 3C C2 02 75 F3 39 74 C2 04 75 ED \
			 EB 8B",
		),
		hops: &[],
		extract: Extract::Offset(44),
	},
	Recipe {
		name: "loc_list_scan_view_container",
		versions: SPEEDUPS_RANGE,
		// `view_range_list_build`: the container of an eye not on a turf,
		// after the eye's own contents.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 84 24 B4 00 00 00 8B 38 85 FF 0F 84 76 0A 00 00 8B 44 24 24 8B 08 31 C0 EB 0F 8D \
			 74 26 00 83 C0 01 39 F8 0F 84 5D 0A 00 00 38 1C C1 75 F0 39 74 C1 04 75 EA 8D B4 26 \
			 00 00 00 00 8D 76 00 8B 44 24 44 8A 44 24 23 83 EC 0C",
		),
		hops: &[],
		extract: Extract::Offset(42),
	},
	Recipe {
		name: "loc_list_scan_view_area",
		versions: SPEEDUPS_RANGE,
		// `view_range_list_build`: each visible turf's area.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 84 24 B4 00 00 00 8B 00 89 44 24 50 85 C0 0F 84 B9 01 00 00 8B 54 24 24 89 6C 24 \
			 64 31 C0 8B 6C 24 50 89 5C 24 50 8B 12 8B 5C 24 30 EB 12 8D B4 26 00 00 00 00 83 C0 \
			 01 39 E8 0F 84 85 01 00 00 38 0C C2 75 F0 39 5C C2 04 75 EA 8B 6C 24 64 8B 5C 24 50 \
			 E9 F5 FD FF FF",
		),
		hops: &[],
		extract: Extract::Offset(65),
	},
	Recipe {
		name: "turf_slot_intern_hash",
		versions: TURF_SLOT_PROBE_RANGE,
		// `turf_slot_intern`'s 1024 chain heads, `u32` slot ids: the bucket
		// lookup (`and eax, 3FFh`, then `[eax*4 + hash]`) and the chain walk,
		// whose next slot is at record +0x14. A build that changes the bucket
		// count or the link offset stops matching.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"25 FF 03 00 00 8B 1C 85 ?? ?? ?? ?? 8D 0C 85 ?? ?? ?? ?? 89 44 24 ?? 89 4C 24 ?? 81 \
			 FB FF FF 00 00 0F 84 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? EB ?? 8D B4 26 00 00 00 00 90 8B \
			 58 14 81 FB FF FF 00 00 74 ?? 8B 04 99 3B 10 75 EE",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "world_cpu_value",
		versions: CPU_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CPU_POST_SEND_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(6)),
	},
	Recipe {
		name: "world_map_cpu_value",
		versions: CPU_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CPU_POST_SEND_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(8)),
	},
	Recipe {
		name: "cpu_value_table",
		versions: CPU_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CPU_POST_SEND_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
	Recipe {
		name: "cpu_value_sum",
		versions: CPU_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CPU_POST_SEND_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "cpu_index",
		versions: CPU_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CPU_POST_SEND_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "presend_cpu_value_table",
		versions: CPU_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CPU_PRE_SEND_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "presend_cpu_value_sum",
		versions: CPU_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CPU_PRE_SEND_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "presend_cpu_index",
		versions: CPU_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CPU_PRE_SEND_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(5)),
	},
	Recipe {
		name: "presend_cpu_average",
		versions: CPU_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CPU_PRE_SEND_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(6)),
	},
	Recipe {
		name: "send_maps_skip_ticks",
		versions: CPU_RANGE,
		// `movzx ebx, word [skip]`, then the decremented copy stored back
		// before `test bx, bx` decides whether this tick sends maps
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"0F B7 1D ?? ?? ?? ?? 66 0F 6E C0 66 0F 6E CA 8D 43 FF 66 0F 62 C1 66 A3 ?? ?? ?? ?? \
			 66 85 DB 0F 85",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "get_world_var_cpu",
		versions: CPU_RANGE,
		// `get_world_var`'s case 77 (`world.cpu`): `sub esp, 8; push
		// [world_cpu_value]; push ebx; call make_number_value; add esp, 0Ch;
		// jmp exit`, 23 bytes. the push alone also fits other number vars, so
		// the mask starts at the tail of case 78 (`push 27h; push 0; push ebx;
		// call`), which the compiler lays out right before it. match + 21
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 EC 04 6A 27 6A 00 53 E8 ?? ?? ?? ?? 83 C4 0C E9 ?? ?? ?? ?? 83 EC 08 FF 35 ?? ?? \
			 ?? ?? 53 E8 ?? ?? ?? ?? 83 C4 0C E9",
		),
		hops: &[],
		extract: Extract::Offset(21),
	},
	Recipe {
		name: "get_world_var_map_cpu",
		versions: CPU_RANGE,
		// case 315 (`world.map_cpu`), same 23-byte shape as case 77, behind a
		// `world_dm_format_version > 0x201` check (null below 514). match + 16
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"81 3D ?? ?? ?? ?? 01 02 00 00 0F 86 ?? ?? ?? ?? 83 EC 08 FF 35 ?? ?? ?? ?? 53 E8 ?? \
			 ?? ?? ?? 83 C4 0C E9",
		),
		hops: &[],
		extract: Extract::Offset(16),
	},
	Recipe {
		name: "pathfind_step_dir",
		versions: PATHFIND_RANGE,
		// Built-in pathfinder behind `step_to`, `get_step_to`, `get_steps_to`
		// and `walk_to`: plain cdecl `(this, ref, trg, min, speed, out_dirs)`.
		// Only the local frame size (`0x3AC` -> `0x3BC` at 1679) moves across
		// 1659..=1690; matches `step_to`'s second call on every build.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 81 EC ?? 03 00 00 F3 0F 7E 45 0C 8B 4D 24 C6 85 ?? ?? ?? ?? 00 8B \
			 75 1C 0F 29 85 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// Per-turf sight-property cache targets (516.1687 Linux).
	Recipe {
		name: "server_view_calc_read_props",
		versions: SPEEDUPS_RANGE,
		// ServerViewCalc vtable slot 4: cdecl `(calc, x1, x2, y1, y2,
		// max_light) -> i32`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 2C 8B 54 24 44 8B 44 24 48 8B 4C 24 4C 0F B7 7C 24 50 66 89 54 24 \
			 04 8B 74 24 40 66 89 44 24 08 66 89 4C 24 0A 66 89 7C 24 06",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "turf_sight_props",
		versions: SPEEDUPS_RANGE,
		// cdecl `(tag, turf_id, *transparent, *light, *area_lit, *infra) ->
		// *bool`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 24 8B 5C 24 3C 8B 44 24 38 8B 6C 24 44 8B 74 24 4C 53 50 E8 ?? ?? \
			 ?? ?? 83 C4 10 3B 05 ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? 8B 15 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "image_tracking_cell_flags",
		versions: SPEEDUPS_RANGE,
		// `u8 *` indexed by cell_id: nonzero when the cell has a
		// CellTrackingNode. Anchored on `turf_sight_props`'s cell-flag check
		// before its bucket lookup.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? 80 3C 18 00 0F 84 ?? ?? ?? ?? 39 1D ?? ?? ?? ?? 0F 86 ?? ?? ?? ?? 0F \
			 B7 05 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 21 D8 0F B7 C0",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "set_locs_appearance",
		versions: SPEEDUPS_RANGE,
		// regparm(3): `(al=tag, edx=id, ecx=appearance_id)`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 89 C3 83 EC 1C 3C 54 77 13 0F B6 C0 89 D6 89 CF FF 24 85 ?? ?? ?? ?? 8D \
			 74 26 00 90 0F B6 C0 83 EC 08 50 68 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "turf_set_area",
		versions: SPEEDUPS_RANGE,
		// cdecl `(Value turf, u32 area_id)`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 53 83 EC 3C F3 0F 7E 44 24 48 8B 5C 24 50 0F 29 44 24 08 FF 74 24 0C FF 74 24 0C \
			 E8 ?? ?? ?? ?? 83 C4 10 3B 05 ?? ?? ?? ?? 0F 83 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "area_delete",
		versions: SPEEDUPS_RANGE,
		// cdecl `(u32 area_id)`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 8D 45 C4 53 81 EC 88 00 00 00 8B 75 08 50 E8 ?? ?? ?? ?? 83 C4 0C 8D \
			 45 A0 C6 45 C8 00 6A 04 56 50 C7 45 C4 ?? ?? ?? ?? C7 45 CC 00 00 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "obj_link_to_loc",
		versions: SPEEDUPS_RANGE,
		// regparm(3): `(eax=obj_id, edx=loc_tag, ecx=loc_data)`. Disambiguated
		// from `mob_link_to_loc` by the area contents-head offset `add eax,
		// 0x0C` at +0x78.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 89 D7 56 53 89 C3 83 EC 3C A1 ?? ?? ?? ?? 39 C3 73 3C 8B 15 ?? ?? ?? ?? 8B 34 \
			 9A 85 F6 74 2F 89 4C 24 08 89 CD 89 F9 C7 46 48 FF FF 00 00 80 F9 1C 77 1B 0F B6 C9 \
			 FF 24 8D ?? ?? ?? ?? 90 83 EC 0C 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 10 83 C4 3C 5B \
			 5E 5F 5D C3 8D B4 26 00 00 00 00 90 8B 4C 24 08 39 0D ?? ?? ?? ?? 76 E4 A1 ?? ?? ?? \
			 ?? 8B 04 88 85 C0 74 D8 83 C0 0C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "mob_link_to_loc",
		versions: SPEEDUPS_RANGE,
		// regparm(3): `(eax=mob_id, edx=loc_tag, ecx=loc_data)`. Disambiguated
		// from `obj_link_to_loc` by the area contents-head offset `add eax,
		// 0x10` at +0x78.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 89 D7 56 53 89 C3 83 EC 3C A1 ?? ?? ?? ?? 39 C3 73 3C 8B 15 ?? ?? ?? ?? 8B 34 \
			 9A 85 F6 74 2F 89 4C 24 08 89 CD 89 F9 C7 46 48 FF FF 00 00 80 F9 1C 77 1B 0F B6 C9 \
			 FF 24 8D ?? ?? ?? ?? 90 83 EC 0C 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 10 83 C4 3C 5B \
			 5E 5F 5D C3 8D B4 26 00 00 00 00 90 8B 4C 24 08 39 0D ?? ?? ?? ?? 76 E4 A1 ?? ?? ?? \
			 ?? 8B 04 88 85 C0 74 D8 83 C0 10",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "obj_unlink_from_loc",
		versions: SPEEDUPS_RANGE,
		// Anchored through its sole caller pushing TAG_OBJ (0x02), because
		// 516.1694 folded mob_unlink_from_loc's frame size down to 0x20.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"6A 02 FF 74 24 48 55 E8 ?? ?? ?? ?? 5A FF 74 24 0C FF 74 24 0C 8B 54 24 2C 0F B6 44 \
			 24 28 E8 ?? ?? ?? ?? 83 C4 10 84 C0 74 12 31 ED 83 C4 2C 89 E8 5B 5E 5F 5D C3 8D B6 \
			 00 00 00 00 8B 44 24 40 E8 ?? ?? ?? ??",
		),
		hops: &[2],
		extract: Extract::Entry,
	},
	Recipe {
		name: "mob_unlink_from_loc",
		versions: SPEEDUPS_RANGE,
		// Anchored through its sole caller pushing TAG_MOB (0x03).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"6A 03 FF 74 24 48 55 E8 ?? ?? ?? ?? 5A FF 74 24 0C FF 74 24 0C 8B 54 24 2C 0F B6 44 \
			 24 28 E8 ?? ?? ?? ?? 83 C4 10 84 C0 74 12 31 ED 83 C4 2C 89 E8 5B 5E 5F 5D C3 8D B6 \
			 00 00 00 00 8B 44 24 40 E8 ?? ?? ?? ??",
		),
		hops: &[2],
		extract: Extract::Entry,
	},
	Recipe {
		name: "map_resize",
		versions: SPEEDUPS_RANGE,
		// cdecl `(maxx, maxy, maxz)`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 81 EC CC 00 00 00 8B 5D 10 8B 55 08 C6 85 50 FF FF FF 00 0F BF 35 \
			 ?? ?? ?? ?? 8B 4D 0C 0F B7 C2 89 B5 78 FF FF FF 0F B7 F9 66 89 75 9A",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "area_table_count",
		versions: SPEEDUPS_RANGE,
		// `u32` capacity of `area_table_ptr`, extracted from
		// `obj_link_to_loc`'s area arm.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 4C 24 08 39 0D ?? ?? ?? ?? 76 E4 A1 ?? ?? ?? ?? 8B 04 88 85 C0 74 D8 83 C0 0C",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "atom_a_table_count",
		versions: SPEEDUPS_RANGE,
		// `u32` capacity of `atom_a_table_ptr`, from `obj_unlink_from_loc`'s
		// entry bounds check.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"6A 02 FF 74 24 48 55 E8 ?? ?? ?? ?? 5A FF 74 24 0C FF 74 24 0C 8B 54 24 2C 0F B6 44 \
			 24 28 E8 ?? ?? ?? ?? 83 C4 10 84 C0 74 12 31 ED 83 C4 2C 89 E8 5B 5E 5F 5D C3 8D B6 \
			 00 00 00 00 8B 44 24 40 E8 ?? ?? ?? ??",
		),
		hops: &[2],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "atom_b_table_count",
		versions: SPEEDUPS_RANGE,
		// `u32` capacity of `atom_b_table_ptr`, from `mob_unlink_from_loc`'s
		// entry bounds check.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"6A 03 FF 74 24 48 55 E8 ?? ?? ?? ?? 5A FF 74 24 0C FF 74 24 0C 8B 54 24 2C 0F B6 44 \
			 24 28 E8 ?? ?? ?? ?? 83 C4 10 84 C0 74 12 31 ED 83 C4 2C 89 E8 5B 5E 5F 5D C3 8D B6 \
			 00 00 00 00 8B 44 24 40 E8 ?? ?? ?? ??",
		),
		hops: &[2],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "hearers_collect_turf",
		versions: SPEEDUPS_RANGE,
		// Register args (`eax=tag, edx=data, ecx=array`) plus 6 stack dwords;
		// `[esp+24]` is `cell_flags` (bit 2 = seen). Sole caller
		// `hearers_range_list_build`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 66 0F 6E C0 66 0F 6E CA 57 66 0F 62 C1 56 66 0F 7E C0 89 CE 53 0F B6 C0 83 E8 01 \
			 83 EC 2C 8B 4C 24 54 8B 7C 24 50 66 0F D6 44 24 08",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "view_calc_compute",
		versions: SPEEDUPS_RANGE,
		// Base ViewCalc visibility math, cdecl `(this)`. Contains the
		// wall-corner scratch allocation (`+0xBDC`), duplicate `memset`
		// (`+0xBF6`), and free (`+0xF65`).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 5C 8B 44 24 70 C6 44 24 4F 00 0F B7 40 08 66 89 44 24 3E 8B 44 24 \
			 70 8B 40 0C 89 44 24 14 8B 44 24 70 0F B6 40 0A",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "client_table_count",
		versions: SPEEDUPS_RANGE,
		// `u16` length of `client_table_ptr`, operand 0 of the same stat-panel
		// accessor mask `client_table_ptr` uses.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"66 3B 05 ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? 55 0F B7 C0 57 56 89 D6 53 83 EC 0C 8B 15 ?? \
			 ?? ?? ?? 8B 1C 82",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "client_hud_list_sync",
		versions: SPEEDUPS_RANGE,
		// `cdecl (Node **head, u32 tag, u32 client_idx) -> i32`: reconciles a
		// client's HUD linked list (`client + 0x330`) against `client.screen`.
		// Sole caller is `send_maps` (`+0x0360`), which byond-tracy patches at
		// the call site without touching this entry.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 60 8B 6C 24 74 FF 74 24 7C FF 74 24 7C 8D 74 24 2C 56 E8 ?? ?? ?? \
			 ?? 8B 5D 00 83 C4 10 85 DB 74 17",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_get_vis_block",
		versions: SPEEDUPS_RANGE,
		// `cdecl (u8 tag, u32 id, u8 create) -> *mut *mut ValueVector`: returns
		// the address of an atom's or image's `vis_contents` slot (`img +
		// 0x24`), used by `vis_contents +=` / `vis_locs +=` (`sub_3244A0`) with
		// `create=1`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"53 83 EC 08 8B 4C 24 10 8B 44 24 14 8B 54 24 18 80 F9 33 77 5B 80 F9 16 77 1E 8D 59 \
			 FF 80 FB 12 77 3E 80 F9 13 77 39 0F B6 C9 FF 24 8D ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_get_vis_contents",
		versions: SPEEDUPS_RANGE,
		// `cdecl (u8 tag, u32 id, u8 create) -> *mut ValueVector`: second site
		// that allocates and stores `BYOND_Image.vis_contents` (`+0x24`).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"57 56 53 8B 4C 24 10 8B 44 24 14 8B 5C 24 18 80 F9 33 77 4C 80 F9 16 77 17 8D 51 FF \
			 80 FA 12 77 35 80 F9 13 77 30 0F B6 C9 FF 24 8D ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "map_changes_consume",
		versions: SPEEDUPS_RANGE,
		// First thing `send_maps` calls on the game thread before map worker
		// dispatch. byond-tracy wraps its call site at `send_maps + 0x0035`
		// and leaves this entry untouched.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MAP_CHANGES_CONSUME_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "send_maps_image_vis_loop",
		versions: SPEEDUPS_RANGE,
		// `client.images` vis-contents loop inside `send_maps_client`
		// (`+0x02CF`), starting at `mov ebx, [eax+138h]`. Untouched by
		// byond-tracy's `send_maps_client` entry detour and call-site patches.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 98 38 01 00 00 85 DB 0F 84 ?? ?? ?? ?? 8D B5 BC FB FF FF 89 B5 7C FB FF FF 8D B4 \
			 26 00 00 00 00 83 EC 0C FF 73 20 E8 ?? ?? ?? ?? 83 C4 10 85 C0 74 21 8B 50 24 85 D2 \
			 74 1A 83 EC 0C 8B 85 68 FB FF FF 8D 8D B0 FB FF FF 56 E8 ?? ?? ?? ?? 83 C4 10 01 C7 \
			 8B 5B 0C 85 DB 75 C6",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_subtract_all",
		versions: SPEEDUPS_RANGE,
		// `-` / `-=` with a container rhs (`eax` = lhs tag, `edx` = lhs data,
		// stack = rhs Value; returns bool in `eax`). Distinguished from
		// `list_intersect` by the `sub esp, 8; push 1; push 0; push 1`
		// copy_list setup right after the `cmp al, 55h; jz` alist gate.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 89 D6 53 89 C3 83 EC ?? F3 0F 7E 44 24 ?? 88 44 24 ?? 66 0F 7E 04 24 0F B6 \
			 0C 24 0F 29 44 24 ?? 66 0F 73 D0 20 66 0F 7E 44 24 ?? 38 C8 75 08 3C 55 0F 84 ?? ?? \
			 ?? ?? 83 EC 08 6A 01 6A 00 6A 01 FF 74 24 ?? FF 74 24 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "byond_miscs_len",
		versions: SPEEDUPS_RANGE,
		// Length of `byond_miscs`, operand 0 of `MISC_DEC_REF_SIG`.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MISC_DEC_REF_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "value_get_appearance_id",
		versions: SPEEDUPS_RANGE,
		// `cdecl (u32 tag, u32 data) -> u32`: returns the appearance id of any
		// atom, image, typepath, or appearance value (`0xFFFF` on miss).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 56 53 81 EC ?? ?? 00 00 F3 0F 7E 4D 08 66 0F 7E C8 3C 54 77 ?? 66 0F 6F C1 \
			 0F B6 C0 66 0F 73 D0 20 66 0F 7E C3 FF 24 85",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "overlay_resolve_value",
		versions: SPEEDUPS_RANGE,
		// `cdecl (u32 tag, u32 data) -> u32`: turns an overlay/underlay element
		// value into an appearance id, applying an obj/mob's `dir` override.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 53 83 EC ?? F3 0F 7E 44 24 ?? 0F 29 44 24 ?? 66 0F 7E C6 66 0F 73 D0 20 FF 74 24 \
			 ?? 66 0F 7E C3 FF 74 24 ?? E8 ?? ?? ?? ?? 83 C4 10 89 C1",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "appearance_clear_dir_flag",
		versions: SPEEDUPS_RANGE,
		// `eax` = appearance id, `dl` = dir (0): interns a copy of the
		// appearance with its dir and dir-override flag cleared (used when
		// `(flags & 0x200) != 0 && (flags & 0x20000) == 0`).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 81 EC 0C 01 00 00 89 95 ?? ?? FF FF 8B 15 ?? ?? ?? ?? 3B 42 44 0F \
			 83 ?? ?? 00 00 8B 52 40 83 EC 0C 8D 5D ?? 8B 14 82 B8 FF FF",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "misc_id_list_intern",
		versions: SPEEDUPS_RANGE,
		// `eax` = candidate `*mut MiscRecord` (12 bytes): interns a
		// `byond_miscs` `u32` id array, returning its misc id (recycling
		// candidate on hit).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 BA FF FF FF FF 57 89 C7 56 53 83 EC ?? 89 44 24 ?? 8D 44 24 ?? 66 89 54 24 ?? 50 \
			 8D 44 24 ?? 50 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 10 85 C0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "appearance_update_bounds",
		versions: SPEEDUPS_RANGE,
		// `cdecl (Appearance *candidate)`: recomputes `bounds_untransformed`,
		// `bounds`, and `bounds_flags` bit 0 from the candidate's icon,
		// maptext, overlays, and underlays.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC ?? 8B 5C 24 ?? 89 E0 6A 00 68 FF FF 00 00 53 50 E8 ?? ?? ?? ?? 8B \
			 4C 24 ?? 89 8B D4 00 00 00 8B 54 24 ?? 89 93 D8 00 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "appearance_intern",
		versions: SPEEDUPS_RANGE,
		// `cdecl (AppearanceManager *mgr, Appearance *candidate) -> u32`: finds
		// or inserts `candidate` in the intern tree and returns its id.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 8D 85 ?? ?? FF FF 53 81 EC 10 01 00 00 8B 75 08 50 8D 7E 14 FF 75 0C \
			 57 E8 ?? ?? ?? ?? 83 C4 10 80 BD ?? ?? FF FF 00 89 C3 74",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "appearance_tree_clear",
		versions: SPEEDUPS_RANGE,
		// `cdecl (AppearanceTree *tree)`: tears down the 236-byte (`0xEC`)
		// appearance paged pool and RB-tree in bulk on reboot or shutdown.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 1C 8B 5C 24 30 8B 4B 14 8B 43 18 85 C9 0F 84 ?? ?? ?? ?? 31 F6 EB \
			 0A 8D 76 00 83 C6 01 39 CE 73 ?? 8B 14 F0 8D 3C F5 00 00 00 00 85 D2 74 EB 69 4A FC \
			 EC 00 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "clients_flag_screen_atom_changed",
		versions: SPEEDUPS_RANGE,
		// `regparm(3) (u32 tag, u32 id, u32 appearance_id)`: flags every client
		// whose `client.screen` holds the atom when `app->screen_loc !=
		// 0xFFFF`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 66 0F 6E C0 66 0F 6E CA 57 66 0F 62 C1 56 53 83 EC 2C A1 ?? ?? ?? ?? 0F 29 04 24 \
			 3B 48 44 0F 83 ?? ?? ?? ?? 8B 40 40 8B 34 88",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "image_notify_clients",
		versions: SPEEDUPS_RANGE,
		// `cdecl (u32 image_id)`: builds the type-53 image update packet and
		// sends it to every client whose `client.images` holds `image_id`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"57 56 53 83 EC 20 8B 5C 24 30 8D 44 24 18 83 EC 04 6A 0D 53 50 E8 ?? ?? ?? ?? F3 0F \
			 7E 44 24 24 0F 29 44 24 0C 53 E8 ?? ?? ?? ?? B8 35 00 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "client_value_set_insert_node",
		versions: SPEEDUPS_RANGE,
		// `cdecl (ClientValueSet *set, Node *template) -> Node *`: allocates
		// and links a new node into a client's `screen` or `images` RB-tree.
		// Anchored at the call site inside `ClientValueSet::insert` because the
		// callee's prologue matches other RB-tree instantiations.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 10 89 C2 31 C0 85 D2 74 CB 83 EC 08 FF 74 24 24 FF 74 24 24 E8 \
			 ?? ?? ?? ?? 5A 59 FF 74 24 0C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "client_value_set_remove",
		versions: SPEEDUPS_RANGE,
		// `cdecl (ClientValueSet *set, u32 tag, u32 data) -> i32`: removes a
		// key from a `ClientValueSet` and decrements its refcounts.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 53 83 EC 44 8B 74 24 50 F3 0F 7E 44 24 54 8B 1E 66 0F D6 44 24 30 85 DB 75 12 EB \
			 63 8D 76 00 0F 9F C0 0F B6 C0 8B 1C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "client_value_set_take",
		versions: SPEEDUPS_RANGE,
		// `cdecl (ClientValueSet *set, u32 tag, u32 data, Value *out) -> i32`:
		// moves the value out, zeroes the node key, and erases it.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 53 83 EC 34 8B 74 24 40 F3 0F 7E 44 24 44 8B 1E 66 0F D6 44 24 20 85 DB 75 12 EB \
			 73 8D 76 00 0F 9F C0 0F B6 C0 8B 1C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "client_value_set_clear",
		versions: SPEEDUPS_RANGE,
		// `cdecl (ClientValueSet *set)`: clears every live entry and frees all
		// pool pages of a `ClientValueSet` (used by `.Cut()`, `= null`, and
		// `Client::~Client`).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 2C 8B 74 24 40 8B 46 14 8B 5E 18 89 04 24 85 C0 0F 84 ?? ?? ?? ?? \
			 8B 4E 20 31 FF 8B 04 FB 85 C9 0F 84",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// Icon extraction and lazy materialization targets (516.1687 Linux).
	Recipe {
		name: "icon_ops_eval",
		versions: SPEEDUPS_RANGE,
		// `cdecl (IconOpsBuf *ops, int start_off, DMIcon *dst,
		// IconContextCallback *cb, u8 has_prev, u8 size_only) -> int`:
		// evaluates lazy DDMI icon opcodes into `dst`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 BA 10 00 00 00 89 E5 57 31 FF 56 53 81 EC B8 00 00 00 0F B6 45 1C 8B 75 08 89 55 \
			 90 68 04 01 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "icon_ops_extract_site",
		versions: SPEEDUPS_RANGE,
		// Case 0x40 (`extractIcon`) inside `icon_ops_eval`: calls
		// `icon_ops_materialize_slot` then `extractIcon`, 63 bytes before the
		// shared `or [ebp-98h], eax; add esp, 20h` tail. Matches stock code
		// only.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 EC 08 FF 75 14 53 E8 ?? ?? ?? ?? 83 C4 10 84 C0 0F 84 ?? ?? ?? ?? 89 F0 83 EC 0C \
			 0F BE F0 0F BE 85 60 FF FF FF 56 50 0F BE 85 70 FF FF FF 50 57 FF 73 08 E8 ?? ?? ?? \
			 ?? 8D B6 00 00 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "icon_ops_materialize_slot",
		versions: SPEEDUPS_RANGE,
		// `cdecl (IconStackSlot *slot, IconContextCallback *cb) -> u8`:
		// materializes a lazy icon op-stack entry in place. First call inside
		// `icon_ops_extract_site`.
		anchor: Anchor::From("icon_ops_extract_site"),
		hops: &[0],
		extract: Extract::Entry,
	},
	Recipe {
		name: "new_icon_extract_site",
		versions: SPEEDUPS_RANGE,
		// Materialized `new /icon(src, state, dir, frame, moving)` copy+extract
		// sequence (`DMIcon::DMIcon(const DMIcon&)` followed by `extractIcon`),
		// 35 bytes. Matches stock code only.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"58 5A 8B 55 E4 52 56 E8 ?? ?? ?? ?? 58 89 73 18 FF 75 D8 57 FF 75 DC FF 75 E0 56 E8 \
			 ?? ?? ?? ?? 83 C4 20",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "findtext_impl",
		versions: SPEEDUPS_RANGE,
		// `Value *regparm(3) (Value *out, u32 hay_id, u32 needle_id, i32 start,
		// i32 end, u8 case_sensitive, u8 char_mode)`, plain `ret`. Shared body
		// of `findtext`, `findtextEx`, `findtext_char`, and `findtextEx_char`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 89 CF 56 53 89 C3 83 EC 48 8B 44 24 64 8B 74 24 68 89 44 24 1C 52 E8 ?? ?? ?? \
			 ?? 89 3C 24",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "findtext_dm_format_version",
		versions: SPEEDUPS_RANGE,
		// `world_dm_format_version` (`u32`) loaded at `findtext_impl + 0x46`.
		anchor: Anchor::From("findtext_impl"),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "replacetext_impl",
		versions: SPEEDUPS_RANGE,
		// `Value *regparm(3) (Value *out, u32 hay_id, u32 needle_id, u32
		// repl_tag, u32 repl_data, i32 start, i32 end, u8 case_sensitive, u8
		// char_mode)`, plain `ret`. Shared body of `replacetext`,
		// `replacetextEx`, `replacetext_char`, and `replacetextEx_char`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 89 CB 81 EC C8 00 00 00 89 85 48 FF FF FF 8B 45 18 52 F3 0F 7E 45 \
			 08 89 85 7C FF FF FF 88 85 6E FF FF",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "uppertext_site",
		versions: VersionRange {
			min: 1687,
			max: 1687,
		},
		// Non-empty `UpperText` (`0x74`) body inside `exec_proc` (`0x3994AD`,
		// 94 bytes): `strdup`, UTF-8 flag check (`je` to
		// `utf8_to_upper_inplace` branch), then byte-by-byte
		// `islower`+`toupper` loop.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 EC 0C 50 E8 ?? ?? ?? ?? 83 C4 10 80 7F 1C 02 89 85 48 FB FF FF 0F 84 36 79 00 00 \
			 89 C6 0F B6 00 84 C0 0F 84 3A 79 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "uppertext_site",
		versions: VersionRange {
			min: 1694,
			max: 1694,
		},
		// Non-empty `UpperText` (`0x74`) body inside `exec_proc` (`0x3A330A`,
		// 81 bytes before `get_string_id` + join).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 EC 0C 50 E8 ?? ?? ?? ?? 83 C4 10 80 7F 1C 02 89 85 18 FB FF FF 0F 84 11 4B 00 00 \
			 89 C6 0F B6 00 84 C0 74 2C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "lowertext_site",
		versions: VersionRange {
			min: 1687,
			max: 1687,
		},
		// Non-empty `LowerText` (`0x75`) body inside `exec_proc` (`0x39A024`,
		// 94 bytes): `strdup`, UTF-8 flag check (`je` to
		// `utf8_to_lower_inplace` branch), then byte-by-byte
		// `isupper`+`tolower` loop.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 EC 0C 50 E8 ?? ?? ?? ?? 83 C4 10 80 7F 1C 02 89 85 48 FB FF FF 0F 84 93 6A 00 00 \
			 89 C6 0F B6 00 84 C0 0F 84 97 6A 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "lowertext_site",
		versions: VersionRange {
			min: 1694,
			max: 1694,
		},
		// Non-empty `LowerText` (`0x75`) body inside `exec_proc` (`0x3A3428`,
		// 81 bytes before `get_string_id` + join).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 EC 0C 50 E8 ?? ?? ?? ?? 83 C4 10 80 7F 1C 02 89 85 18 FB FF FF 0F 84 4F 5E 00 00 \
			 89 C6 0F B6 00 84 C0 74 2C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "turf_slot_intern",
		versions: SPEEDUPS_RANGE,
		// `u32 cdecl (const TurfSlotKey *)`. Interns a 4-dword turf slot key
		// into BYOND's fixed 1,024-bucket hash table (`turf_slot_intern_hash`).
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 1C 8B 6C 24 30 8B 55 00 8B 75 04 8B 7D 0C 8B 5D 08 89 D1 C1 E1 05 \
			 8D 04 3E 89 1C 24 01 C8 89 D9 C1 E1 0A 01 C8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "turf_slot_free",
		versions: SPEEDUPS_RANGE,
		// `void cdecl (u32 slot)`. Unlinks one slot from
		// `turf_slot_intern_hash`, releases its appearance and misc list refs,
		// frees the 24-byte record, and bumps `turf_slot_free_count`. Sole
		// caller: `turf_slot_gc`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 0C 8B 4C 24 20 81 F9 FF FF 00 00 0F 84 ?? ?? ?? ?? 8B 1D ?? ?? ?? \
			 ?? 8D 3C 8D 00 00 00 00 8D 2C 3B 8B 75 00 85 F6 0F 84 ?? ?? ?? ?? 8B 16 8B 46 0C 03 \
			 46 04 C1 E2 05",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "cell_hash_tables_free",
		versions: SPEEDUPS_RANGE,
		// `void cdecl ()`. Tears down `turf_var_table`,
		// `cell_image_tracking_buckets`, and `turf_slot_table` on world
		// teardown / reboot. Sole caller: `world_free_tables`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 31 FF 56 53 83 EC 0C 8B 1D ?? ?? ?? ?? 85 DB 74 ?? 8D 74 26 00 90 8B 2D ?? ?? \
			 ?? ?? 8D 34 BD 00 00 00 00 01 F5 8B 5D 00 85 DB 74",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "icon_save_rsc",
		versions: SPEEDUPS_RANGE,
		// `Value sret(ret 4) (Value *out, IconManager *mgr, IconEntry *entry)`.
		// Turns a dynamic `/icon` entry into a resource id (DDMI op-buffer or
		// materialized DMI via `writeIcon`) and caches op-buffer keys in the
		// `IconManager + 0xDC` RB-tree.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 8D 85 24 FF FF FF 53 81 EC 08 01 00 00 50 E8 ?? ?? ?? ?? 8D 85 54 FF \
			 FF FF 89 04",
		),
		hops: &[],
		extract: Extract::Entry,
	},
];

// These masks were derived on current Linux builds because auxtools' old Linux
// masks no longer match. Non-unique prologues use verified caller sites, and
// compiler-selected alignment padding stays wildcarded.
const PROCDEF_ACCESSOR_SIG: &str =
	"8B 44 24 04 39 05 ?? ?? ?? ?? 76 ?? 6B C0 ?? 03 05 ?? ?? ?? ?? C3";
const STRING_ACCESSOR_SIG: &str =
	"56 53 83 EC 14 8B 44 24 20 39 05 ?? ?? ?? ?? 76 ?? 8B 15 ?? ?? ?? ?? 8B 04 82";
// shared with `current_execution_context_altsig`: that `A1 ?? ?? ?? ??` is the
// EC global load, operand 0, exactly like Windows.
const NEW_DISPATCHER_SIG: &str =
	"55 57 56 53 83 EC ?? A1 ?? ?? ?? ?? 8B ?? 24 ?? 8B ?? 24 ?? 8B ?? 24 ?? 8B 54 24 7C";
// runtime_error begins with the EC load. The direct dec_ref_count mask checks
// the export hop through a different mechanism.
const DEC_REF_COUNT_PROLOGUE_SIG: &str = "55 89 E5 56 53 83 EC ?? F3 0F 7E 4D 08 66 0F 6F C1 66 0F                                           7E C9 66 0F 73 D0 20 66 0F 7E C3 80 F9 4A 77 ?? 0F B6 C9                                           FF 24 8D ?? ?? ?? ??";
const RUNTIME_ERROR_SIG: &str = "55 89 E5 56 53 83 EC ?? 8B 15 ?? ?? ?? ?? 85 D2 0F 84 ?? ?? ?? \
                                 ?? 0F B6 42 6F 3C 01 76 ?? 31 C9 84 C0 C7 42 10 ?? ?? ?? ?? 0F \
                                 94 C3";

// Keep this separate from BASE_RANGE so auxtools verification cannot widen the
// core catalog implicitly.
const AUXTOOLS_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};
const SET_ASSOC_1659_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1659,
};
const SET_ASSOC_1664_RANGE: VersionRange = VersionRange {
	min: 1664,
	max: 1694,
};
const REMOVE_LEGACY_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1669,
};
const REMOVE_1675_RANGE: VersionRange = VersionRange {
	min: 1675,
	max: 1694,
};

/// auxtools recipes. Chain after [`CATALOG`].
pub const AUXTOOLS_CATALOG: &[Recipe] = &[
	Recipe {
		name: "get_proc_array_entry",
		versions: AUXTOOLS_RANGE,
		// same 35-byte accessor `byond_procdefs` reads its table out of
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, PROCDEF_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_string_table_entry",
		versions: AUXTOOLS_RANGE,
		// Shared with byond_strings; the old auxtools mask no longer matches.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, STRING_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_string_id",
		versions: AUXTOOLS_RANGE,
		// Frameless mkstr, pinned by the 0x01 comparison. The 1669 address
		// matches the reference symbol.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 89 CE 53 89 D3 83 EC ?? 8B 54 24 ?? 88 54 24 ?? 85 C0 0F 84 ?? ?? ?? ?? 89 \
			 44 24 ?? 84 DB 0F 88 ?? ?? ?? ?? 88 5C 24 ?? 80 FB 01 0F 84 ?? ?? ?? ?? 89 F0 84 C0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_proc_by_id",
		versions: AUXTOOLS_RANGE,
		// the 0xAC-byte frame that builds a call record and drops into
		// `exec_proc`. every `mov reg,[esp+disp]` argument load has its
		// displacement wildcarded, because they all move with the frame.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 31 C0 57 56 53 81 EC ?? ?? ?? ?? F3 0F 7E 8C 24 ?? ?? ?? ?? 8B 8C 24 ?? ?? ?? ?? \
			 8A 84 24 ?? ?? ?? ?? 8B 9C 24 ?? ?? ?? ?? F3 0F 7E 84 24",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_datum_proc_by_name",
		versions: AUXTOOLS_RANGE,
		// positive `ebp` displacements are incoming arguments and stay pinned.
		// the negative ones are locals and move with the frame.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 31 C9 89 E5 57 56 8D 45 ?? 53 83 EC ?? F3 0F 7E 45 0C 8B 5D 14 C6 45 ?? 00 8B 55 \
			 18 8B 75 08 6A 00 66 0F D6 45 ?? 0F B6 FB 66 0F 7E 45 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_variable",
		versions: AUXTOOLS_RANGE,
		// `3C 58` is `cmp al, 58h`, the 89-case tag bound, and it is what makes
		// this unique. no frame size has to stay pinned here, unlike Windows.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? F3 0F 7E 4D 0C 8B 75 08 8B 5D 14 66 0F 6F C1 66 0F 7E CA \
			 66 0F 73 D0 20 0F B6 C2 66 0F 7E 45 ?? 3C 58 77 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_variable",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? F3 0F 7E 55 08 8B 7D 10 66 0F 6F C2 66 0F 7E D2 66 0F 73 \
			 D0 20 89 D3 66 0F 7E C6 F3 0F 7E 45 14 89 75 ?? 66 0F 6F C8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "inc_ref_count",
		versions: AUXTOOLS_RANGE,
		// `80 F9 4A` is `cmp cl, 4Ah`, the primary tag table bound. the
		// `66 0F 7E C0` in front of it is the ONLY thing separating this from
		// `dec_ref_count` across the first 48 bytes - see the
		// register-allocation note above.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 56 53 83 EC ?? F3 0F 7E 4D 08 66 0F 6F C1 66 0F 7E C9 66 0F 73 D0 20 66 0F \
			 7E C0 80 F9 4A 77 ?? 0F B6 C9 FF 24 8D ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "dec_ref_count",
		versions: AUXTOOLS_RANGE,
		// ByondValue_DecRef's fifth call is stable across this range. A direct
		// mask in VERIFY_EXTRA checks the call index, since shifted export
		// chains fail silently.
		anchor: Anchor::Export(c"ByondValue_DecRef"),
		hops: &[4],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_assoc_element",
		versions: AUXTOOLS_RANGE,
		// splits from `set_assoc_element` at `+0x0E`: `8B 7D` here (its
		// `mov edi,[ebp+arg_0]`) against the setter's `66 0F 6F`. everything
		// before that is either identical or wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? F3 0F 7E 4D 0C 8B 7D 08 66 0F 6F C1 66 0F 7E C8 66 0F 7E \
			 4D ?? 66 0F 73 D0 20 66 0F 7E 45 ?? 3C 3C 0F 84 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_assoc_element",
		versions: AUXTOOLS_RANGE,
		// The prologue changes after 1659. This caller is unique across the
		// range; its compiler-selected alignment padding is wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 20 E9 ?? ?? ?? ?? ?? ?? ?? ?? 31 C9 EB ?? D9 43 04 BA 01 00 00 \
			 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "create_list",
		versions: AUXTOOLS_RANGE,
		// `81 FB FF FF 00 00` is `cmp ebx, 0FFFFh`, the failure sentinel, and
		// it is what separates this from `new_dispatcher` - both open
		// `55 57 56 53 83 EC ?? A1 ?? ?? ?? ??`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC ?? A1 ?? ?? ?? ?? 8B 7C 24 ?? 85 C0 0F 84 ?? ?? ?? ?? 8B 15 ?? ?? \
			 ?? ?? 83 E8 01 A3 ?? ?? ?? ?? 8B 1C 82 81 FB FF FF 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "append_to_list",
		versions: AUXTOOLS_RANGE,
		// regparm(3): the Value arrives in eax:edx, so the head is a run of
		// `movd`/`punpckldq` rather than stack loads. Opens `56` where
		// `remove_from_list` opens `55`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 66 0F 6E CA 66 0F 6E C0 53 66 0F 62 C1 66 0F 7E C6 66 0F 6F D0 66 0F 73 D0 20 89 \
			 F1 83 EC ?? 66 0F 7E C0 F3 0F 7E 4C 24 ?? 66 0F 6F C1",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "remove_from_list",
		versions: AUXTOOLS_RANGE,
		// Call-site anchored: the prologue mask covers 1659..=1669 and then the
		// head changes at 1675, while this caller is unique on all eight. Its
		// `ebp` displacements are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 85 ?? ?? ?? ?? 01 8B 8D ?? ?? ?? ?? 83 C4 10 83 85 ?? ?? ?? ?? 08 \
			 39",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_length",
		versions: AUXTOOLS_RANGE,
		// Opcode 0x6D and Byond_Length call this function. The old mask
		// resolved value_is_list; this tag-switch gate identifies the real
		// length helper.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? F3 0F 7E 4D 0C 8B 5D 08 66 0F 7E CA 83 EA 0C 80 FA 4B 77 \
			 ?? 66 0F 6F C1 0F B6 D2 66 0F 73 D0 20 66 0F 7E C0 FF 24 95 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_misc_by_id",
		versions: AUXTOOLS_RANGE,
		// The stock accessor body has 17 matches, so this follows a unique
		// caller.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? 83 C4 10 31 DB 85 C0 74 03 0F B7 18 8B 85 ?? ?? ?? \
			 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "to_string",
		versions: AUXTOOLS_RANGE,
		// This is the 89-case interning switch, not the StringEditor function
		// named to_string in the database. Stop before unstable alignment
		// padding.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? 0F B6 45 08 3C 45 77 ?? 3C 27 77 ?? 8D 50 FF 80 FA 26 77 \
			 ?? FF 24 85 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "runtime_error",
		versions: AUXTOOLS_RANGE,
		// auxtools calls this `runtime`. throws through `__cxa_throw` here
		// instead of Windows' `_CxxThrowException`.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, RUNTIME_ERROR_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "current_execution_context",
		versions: AUXTOOLS_RANGE,
		// `runtime_error` opens with `mov edx, [current_execution_context]` to
		// find the error site. nothing touches memory before it, so operand 0.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, RUNTIME_ERROR_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "get_initial_variable",
		versions: AUXTOOLS_RANGE,
		// What `initial(x.field)` runs, the twin of the Windows recipe. This
		// one is regparm(3) where its neighbor `get_variable` is plain cdecl:
		// eax holds the hidden Value return buffer, edx the tag, ecx the data,
		// and the variable-name id arrives on the stack. Only the two short
		// branch distances are wildcarded - the rest is byte-identical
		// 1659..=1690.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 2C 89 44 24 04 89 D0 89 CA 89 D7 89 C1 3C 31 76 ?? 8D 71 BE 89 F3 \
			 80 FB 10 77 ?? BD C1 80 01 00 0F A3 F5 72 ?? 88 C8 FF 74 24 40 57 50 FF 74 24 10 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "vm_dispatch_loop",
		versions: AUXTOOLS_RANGE,
		// This internal exec_proc label moves from +0x1B8 to +0x1C8 at 1675.
		// Start after unstable alignment padding and wildcard EC, stack,
		// ceiling, branch, and jump-table values.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"0F B7 46 ?? 8B 56 ?? 66 89 85 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? C1 E0 02 89 85 ?? ?? ?? \
			 ?? 01 D0 8B 18 81 FB ?? 01 00 00 0F 87 ?? ?? ?? ?? FF 24 9D ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
];

const RECORDER_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1694,
};

// clients_flag_screen_atom_changed: the client lookup returns in EAX and is
// copied to EBX (`mov ebx, eax`), then the screen-changed bit is tested on EAX
// and the atom is checked against the screen set at EBX + field. Starting the
// mask at the `mov` makes it show that EBX is the client; the stack offsets and
// the pushed register are wildcards so a recompile that shuffles them still
// matches.
const CLIENT_SCREEN_FLAG_SIG: &str = "89 C3 85 C0 74 ?? 81 7E 28 FF FF 00 00 74 ?? F6 80 ?? ?? 00 \
                                      00 02 75 ?? 83 EC 04 FF 74 24 ?? FF 74 24 ?? ?? E8 ?? ?? ?? \
                                      ?? 58 8D 83 ?? ?? 00 00 5A";

// image_notify_clients (the Linux twin of Windows'): for each client, looks the
// image up in `client.images` (the lea off EAX, the client), then sets the
// images-changed bit (8) in the change flags. The first EAX operand is the
// images field.
const CLIENT_IMAGES_NOTIFY_SIG: &str =
	"83 C4 10 89 C3 85 C0 74 ?? 83 EC 04 8D 80 ?? ?? 00 00 FF 74 24 ?? FF 74 24 ?? 50 E8 ?? ?? ?? \
	 ?? 83 C4 10 85 C0 74 ?? 89 FA B8 ?? ?? ?? ?? 83 C6 01 E8 ?? ?? ?? ?? 83 8B ?? ?? 00 00 08";

// The tag 0x46 arm of the list-iterator setup (`sub_3C79C0` on 1687): reads the
// client's images list head and count. The first EAX operand is the field.
const CLIENT_IMAGES_ITER_SIG: &str = "50 E8 ?? ?? ?? ?? 83 C4 10 85 C0 0F 84 ?? ?? ?? ?? 8D 90 ?? \
                                      ?? 00 00 89 53 28 8B 80 ?? ?? 00 00 89 43 04 E9";

// get_turf_slot_by_id. Operands are map_cell_count=0, map_cell_to_turf_slot=1,
// turf_slot_table=2.
const TURF_SLOT_BY_ID_SIG: &str =
	"8B 54 24 04 31 C0 39 15 ?? ?? ?? ?? 76 10 A1 ?? ?? ?? ?? 8B 14 90 A1 ?? ?? ?? ?? 8B 04 90 C3";

// Operands are byond_miscs_len=0, byond_miscs=1.
const MISC_DEC_REF_SIG: &str = "55 57 56 53 83 EC 1C A1 ?? ?? ?? ?? 39 44 24 30 0F 83 ?? ?? ?? ?? \
                                A1 ?? ?? ?? ?? 8B 54 24 30 8B 2C 90 85 ED 0F 84 ?? ?? ?? ?? 83 6D \
                                04 01 0F 85";

// flick_build_message: plain cdecl (Value icon, Value target) -> bool like
// Windows, no regparm. Opens with `mov eax, 108` (the flick message type) and
// stores it as broadcast_message's type, which is operand 0.
const FLICK_BUILD_MESSAGE_SIG: &str = "55 B8 6C 00 00 00 57 56 53 83 EC 28 66 A3 ?? ?? ?? ?? F3 \
                                       0F 7E 44 24 44 0F B6 6C 24 3C 8B 7C 24 40";

// map_changes_consume, first thing send_maps does. Operands are the prune-done
// byte=0, map_changed_cells_count=1, map_changed_cells=2.
const MAP_CHANGES_CONSUME_SIG: &str = "80 3D ?? ?? ?? ?? 00 57 56 53 75 ?? B8 ?? ?? ?? ?? E8 ?? \
                                       ?? ?? ?? A1 ?? ?? ?? ?? 8D 70 FF 85 C0 0F 84 ?? ?? ?? ?? \
                                       8D B4 26 00 00 00 00 8D 76 00 A1 ?? ?? ?? ?? C6 05 ?? ?? \
                                       ?? ?? 00 C6 44 F0 04 02";

/// What a replay recorder reads each tick and hooks. The obj/mob tables and
/// `map_cell_count` live in earlier lists.
pub const RECORDER_CATALOG: &[Recipe] = &[
	Recipe {
		name: "particles_write",
		versions: RECORDER_RANGE,
		// plain cdecl (u32 datum id, NetMsg *, u32 client build) like Windows,
		// called only by send_client_atom_deltas, which then clears the tracked
		// node's particles bit (`and word [esi+4Ch], 0F7FFh`)
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 66 83 44 24 20 01 83 C4 10 66 81 66 4C FF F7 39 EF 75 AD 8B 74 24 0C \
			 83",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "appearance_manager",
		versions: RECORDER_RANGE,
		// clients_flag_screen_atom_changed's appearance lookup: id table at
		// +0x40, count at +0x44. Linux has no standalone appearance_by_id to
		// mask.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? 0F 29 04 24 3B 48 44 0F 83 ?? ?? ?? ?? 8B 40 40 8B 34 88",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "map_cell_to_turf_slot",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TURF_SLOT_BY_ID_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "turf_slot_table",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TURF_SLOT_BY_ID_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
	Recipe {
		name: "appearance_slot_free",
		versions: RECORDER_RANGE,
		// cdecl (manager, id), both on the stack - not thiscall like Windows.
		// Runs only when an appearance's last reference dies, so it is where an
		// id becomes free for reuse. The 0xEC stride is the Linux appearance
		// size.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"57 56 53 8B 74 24 10 8B 5C 24 14 8B 4E ?? 8D 56 ?? 89 D8 D3 E8 3B 46 ?? 73 ?? 89 C1 \
			 8B 46 ?? 8B 7E ?? 21 D8 69 C0 EC 00 00 00 03 04 CF",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// GCC inlined the id-release pushes Windows keeps separate. Strings still
	// get a function that runs only on release; misc entries do not, so a hook
	// on the two misc functions has to test the count itself.
	Recipe {
		name: "string_release",
		versions: RECORDER_RANGE,
		// cdecl (u32 id). Every caller has already seen the count reach 0
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 28 8B 7C 24 3C 89 7C 24 18 57 E8 ?? ?? ?? ?? 83 C4 10 85 C0 0F 84 \
			 ?? ?? ?? ?? 83 EC 0C 89 C6 57 E8 ?? ?? ?? ?? 83 C4 10 84 C0 0F 84",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "misc_dec_ref",
		versions: RECORDER_RANGE,
		// cdecl (u32 id), runs on every decrement. The id is released when the
		// entry's count at +4 was 1 on entry
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MISC_DEC_REF_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "misc_free_if_unreferenced",
		versions: RECORDER_RANGE,
		// id in EAX, nothing on the stack, so a hook needs an asm thunk. Frees
		// the entry when its count at +4 is already 0
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"3B 05 ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? 55 57 89 C7 56 53 83 EC 1C A1 ?? ?? ?? ?? 8B 2C \
			 B8 85 ED 0F 84 ?? ?? ?? ?? 8B 45 04 85 C0 0F 85",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "atom_change_counter_offset",
		versions: RECORDER_RANGE,
		// GCC inlines the bump everywhere, so this is one inlined copy: `u16
		// ++`, wrapping to 1 through a cmovz
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 44 24 04 66 83 83 ?? ?? 00 00 01 BA 01 00 00 00 89 43 70 0F B7 83",
		),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EBX,
		}),
	},
	Recipe {
		name: "client_change_flags_offset",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCREEN_FLAG_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EAX,
		}),
	},
	Recipe {
		name: "send_maps_altsig",
		versions: RECORDER_RANGE,
		// send_maps through its only caller. byond-tracy's detour overwrites
		// the prologue TRACY_CATALOG's mask matches, so with tracy loaded first
		// only this one still finds it. The second call is a PLT relocation, so
		// it stays wildcarded
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 66 0F 6E C0 66 0F 6E CA A1 ?? ?? ?? ?? 66 0F 62 C1 66 \
			 0F",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// Frees one obj or mob id, cdecl `(u32 id)` like Windows: runs Del() on the
	// contents, frees the atom, nulls its table slot and pushes the id on the
	// free list. The pushed type tag (6A 02 / 6A 03) tells the two apart.
	Recipe {
		name: "obj_free",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 8D 7D C4 53 8D 5D B0 83 EC 68 8B 75 08 57 E8 ?? ?? ?? ?? 83 C4 0C C6 \
			 45 C8 00 6A 02 56 53 C7 45 C4 ?? ?? ?? ?? C7 45 CC 00 00 00 00 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "mob_free",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 8D 45 C4 8D 7D B0 53 83 EC 68 8B 75 08 50 E8 ?? ?? ?? ?? 83 C4 0C C6 \
			 45 C8 00 6A 03 56 57 C7 45 C4 ?? ?? ?? ?? C7 45 CC 00 00 00 00 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "flick_build_message",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, FLICK_BUILD_MESSAGE_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "broadcast_message",
		versions: RECORDER_RANGE,
		// the message object world-wide sends build into: u16 type at +0, u32
		// length at +4, data pointer at +0x0C
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, FLICK_BUILD_MESSAGE_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// The two functions that change what a map cell shows outside a resize or a
	// world load, and the one every cell writer reports to.
	Recipe {
		name: "turf_set_appearance",
		versions: RECORDER_RANGE,
		// appearance in eax, cell in edx, nothing on the stack. Reached only by
		// tail jmps (set_locs_appearance's turf arm, turf_set_dir), so nothing
		// calls it to follow. Bounds-checks the cell against map_cell_count,
		// then reads map_cell_to_turf_slot
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC 3C 3B 15 ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? 8B 2D ?? ?? ?? ?? 89 C7 8D \
			 04 95 00 00 00 00 89 D3 8B 15",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "turf_replace",
		versions: RECORDER_RANGE,
		// cdecl void (Value context, u32 type, Value turf), like Windows:
		// `new /turf/x(T)` and `del(T)`. Copies both Values into aligned stack
		// slots first, so the stack must be SysV-aligned at entry
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"57 56 53 83 EC 58 F3 0F 7E 44 24 68 8B 5C 24 70 0F 29 44 24 18 F3 0F 7E 44 24 74 0F \
			 29 44 24 08 FF 74 24 0C FF 74 24 0C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "turf_notify_clients",
		versions: RECORDER_RANGE,
		// cdecl void (Value turf), like Windows, and the stack must be
		// SysV-aligned at entry. Every runtime writer of a cell calls it,
		// including turf_set_area and area_delete, which the two above never
		// see. vis_contents_notify reaches it by a tail jmp
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"57 56 53 83 EC 24 F3 0F 7E 44 24 34 8D 44 24 14 0F 29 44 24 04 50 FF 74 24 0C FF 74 \
			 24 0C E8 ?? ?? ?? ?? 83 C4 10 84 C0 0F 84 ?? ?? ?? ?? 31 F6",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// `value_is_icon`'s resource arm makes the two lookups that reach a
	// resource's bytes. Its calls before them, in address order:
	// make_number_value, get_datum_by_id, make_number_value.
	Recipe {
		name: "resource_by_id",
		versions: RECORDER_RANGE,
		// cdecl (resource table, id, out file)
		anchor: Anchor::From("value_is_icon"),
		hops: &[3],
		extract: Extract::Entry,
	},
	Recipe {
		name: "resource_record_by_uid",
		versions: RECORDER_RANGE,
		// cdecl (file, uid)
		anchor: Anchor::From("value_is_icon"),
		hops: &[4],
		extract: Extract::Entry,
	},
	Recipe {
		name: "map_changed_cells_count",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MAP_CHANGES_CONSUME_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "map_changed_cells",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MAP_CHANGES_CONSUME_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
];

// The world teardown supplies independent checks. Its global-var operands are
// global_values=0/5, variable_names=3/6, and length=7. The pop register varies.
const GLOBAL_VARS_TEARDOWN_SIG: &str =
	"FF 35 ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 00 00 00 00 C7 05 ?? ?? ?? ?? 00 00 00 00 E8 ?? ?? ?? ?? \
	 ?? FF 35 ?? ?? ?? ?? E8 ?? ?? ?? ?? ?? FF 35 ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 00 00 00 00 C7 05 \
	 ?? ?? ?? ?? 00 00 00 00 C7 05 ?? ?? ?? ?? 00 00 00 00 E8 ?? ?? ?? ??";

// Teardown pointer operands are datum=0, atom-B=3, atom-A=6, and area=9. The
// adjacent zeroing writes also confirm COUNT_DELTA = -4.
const TABLE_TEARDOWN_SIG: &str =
	"FF 35 ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 00 00 00 00 C7 05 ?? ?? ?? ?? 00 00 00 00 E8 ?? ?? ?? ?? \
	 ?? FF 35 ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 00 00 00 00 C7 05 ?? ?? ?? ?? 00 00 00 00 E8 ?? ?? ?? \
	 ?? ?? FF 35 ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 00 00 00 00 C7 05 ?? ?? ?? ?? 00 00 00 00 E8 ?? ?? \
	 ?? ?? ?? FF 35 ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 00 00 00 00 C7 05 ?? ?? ?? ?? 00 00 00 00 E8 ?? \
	 ?? ?? ??";

// list_table is operand 0. A base-less sizing lea is operand 1, so the repeated
// table read is operand 2.
const CREATE_LIST_SIG: &str = "8B ?? ?? ?? ?? ?? 8D 34 9D 00 00 00 00 83 EC 0C 6A 18 E8 ?? ?? ?? \
                               ?? 83 C4 10 89 44 35 00 A1 ?? ?? ?? ?? 8B 04 30 85 C0";

// the image-instance accessor's entry: id in eax, index the image table, bail
// if the slot is empty. `8B 3C 98` is EAX-based so it adds no operand - the
// table is index 0 and nothing else in the window is base-none.
const IMAGE_ACCESSOR_SIG: &str = "55 57 56 53 89 C3 83 EC ?? A1 ?? ?? ?? ?? 8B 3C 98 85 FF 0F 84 \
                                  ?? ?? ?? ?? 83 EC 0C 53 E8 ?? ?? ?? ?? 8B 47 24 83 C4 10 85 C0";

// Independent accessor operands are table=0 and mask=1. The shorter hash prefix
// has three matches, so this mask starts at the function entry.
const TURF_ACCESSOR_SIG: &str = "56 53 83 EC ?? 52 50 E8 ?? ?? ?? ?? 8B 15 ?? ?? ?? ?? 83 C4 10 \
                                 89 C3 66 23 05 ?? ?? ?? ?? 0F B7 C0 8D 34 82 8B 06 85 C0";

// Independent queue getter operands are front=0, back=1, and buffer=2.
const SUSPENDED_GETTER_SIG: &str = "8B 15 ?? ?? ?? ?? 31 C0 39 15 ?? ?? ?? ?? 76 ?? 8B 0D ?? ?? \
                                    ?? ?? 8B 14 91 85 D2 74 ?? 8B 82 ?? ?? ?? ?? 83 C0 01 66 83 \
                                    3D ?? ?? ?? ?? 00 74 ??";

// The other obj_type accessor - `get_obj_type_by_id`, a different function from
// the primary's, so the two stay independent witnesses. This one takes the far
// side of 1686's sentinel-guard insertion: the stride multiply, the table add,
// and the ret, with the table as the only absolute operand.
//
// The stride is pinned to 0x94 rather than wildcarded. The insertion pushed the
// distinctive `8B 44 24 04 39 05` head out of the window, so the stride value -
// which is the ObjType size - is the only thing separating this from the
// sibling accessors that share the same shape with a different stride.
const OBJ_TYPE_ALT_SIG: &str = "69 C0 94 00 00 00 03 05 ?? ?? ?? ?? C3";

// The procdef table is the only base-less operand in this pointer accessor.
const PROCDEF_BY_PTR_SIG: &str =
	"8B 44 24 04 E8 ?? ?? ?? ?? 85 C0 74 ?? 6B 00 2C 03 05 ?? ?? ?? ?? C3";

// A walk over every client slot, anchored at the loop head rather than the
// function entry: GCC pads the entry with a `lea esi,[esi+0]` alignment nop
// whose length the assembler re-picks per build. Operands: 0 the table, 1 the
// 16-bit slot count in the loop-back compare.
const CLIENT_SCAN_SIG: &str = "A1 ?? ?? ?? ?? 0F B7 F3 83 EC 0C FF 34 B0 E8 ?? ?? ?? ?? 83 C4 10 \
                               84 C0 75 ?? 83 C3 01 66 39 1D ?? ?? ?? ?? 77 ??";

// string-table release: bounds-check the id, reject the 0xFFFF sentinel, index
// the table, drop the refcount. operands: 0 the length, 1 the table, 2 the
// gc-active flag. its sibling one function over reads the id through a pointer
// and opens differently, which is what keeps this unique.
const STRING_RELEASE_SIG: &str = "53 83 EC ?? 8B 44 24 20 39 05 ?? ?? ?? ?? 76 ?? 3D FF FF 00 00 \
                                  74 ?? 8B 15 ?? ?? ?? ?? 8B 14 82 85 D2 74 ?? 83 6A 10 01 75 ?? \
                                  80 7A 1D 00 75 ?? A1 ?? ?? ?? ?? 85 C0";

// the `world.loop_checks` *setter*, against the primary's read in
// `clone_proc_context_snapshot`: if the paired flag byte has bit 1 set, write
// -1 (checks off). GCC folds the lot into one `mov imm32` where MSVC emits a
// load and a `cmov`. operands: 0 the call result being stored, 1
// `loop_checks`, 2 the neighbor zeroed alongside it.
const LOOP_CHECKS_SETTER_SIG: &str = "E8 ?? ?? ?? ?? A3 ?? ?? ?? ?? 83 C4 10 A8 02 74 ?? C7 05 ?? \
                                      ?? ?? ?? FF FF FF FF C7 05 ?? ?? ?? ?? 00 00 00 00 85 C0";

// Drain-loop operands are count=0/4 and pointer=1/3, confirming COUNT_DELTA.
// The stack-cleaning pop register changes at 1669 and is wildcarded.
const ALIST_TEARDOWN_SIG: &str = "83 EC 0C 53 83 C3 01 E8 ?? ?? ?? ?? 83 C4 10 39 1D ?? ?? ?? ?? \
                                  77 ?? 83 EC 0C FF 35 ?? ?? ?? ?? E8 ?? ?? ?? ?? ?? FF 35 ?? ?? \
                                  ?? ?? C7 05 ?? ?? ?? ?? 00 00 00 00 C7 05 ?? ?? ?? ?? 00 00 00 \
                                  00 E8 ?? ?? ?? ??";

// A second client erasure sweep checks field offsets. Its get_client prefix
// proves EBX is a client. GCC swaps the VarBlock pointer and count loads at
// 1679, so adjacent ranges use separate masks without leaving a version gap.
const CLIENT_VARBLOCK_RANGE_EARLY: VersionRange = VersionRange {
	min: 1659,
	max: 1678,
};
const CLIENT_VARBLOCK_RANGE_LATE: VersionRange = VersionRange {
	min: 1679,
	max: 1694,
};
const CLIENT_SCAN_VARBLOCK_SIG: &str = "83 EC 0C 57 E8 ?? ?? ?? ?? 83 C4 10 89 C3 85 C0 0F 84 ?? \
                                        ?? ?? ?? 8B ?? ?? ?? ?? ?? 0F B7 ?? ?? ?? ?? ??";
const CLIENT_SCAN_VARBLOCK_SIG_LATE: &str = "83 EC 0C 57 E8 ?? ?? ?? ?? 83 C4 10 89 C3 85 C0 0F \
                                             84 ?? ?? ?? ?? 0F B7 ?? ?? ?? ?? ?? 8B ?? ?? ?? ?? ??";

// EBX operands are slot-A=0, slot-B=1, mob=2, unused=3, and bound=4.
const CLIENT_SCAN_SLOTS_SIG: &str = "8D 43 ?? 89 04 24 FF 15 ?? ?? ?? ?? 8D 43 ?? 89 04 24 FF 15 \
                                     ?? ?? ?? ?? 8D 43 ?? 89 04 24 FF 15 ?? ?? ?? ?? 8D 83 ?? ?? \
                                     ?? ?? 89 04 24 FF 15 ?? ?? ?? ?? 8B 93 ?? ?? ?? ?? 83 C4 10 \
                                     31 C0 85 D2";

// the tail of that same sweep. EBX operand 0 is a field nothing ships, 1 is the
// world slot, 2 the 16-bit count the epilogue tests.
const CLIENT_SCAN_WORLD_SIG: &str = "83 EC 0C 8D 83 ?? ?? ?? ?? 31 ED 50 FF 15 ?? ?? ?? ?? 8D 83 \
                                     ?? ?? ?? ?? 89 04 24 FF 15 ?? ?? ?? ?? 83 C4 10 66 83 BB ?? \
                                     ?? ?? ?? 00 74 ??";

// A second turf-slot reader that takes a Value and goes through turf_id_if_turf
// first. Operands are map_cell_count=0, map_cell_to_turf_slot=1,
// turf_slot_table=2.
const TURF_SLOT_OF_VALUE_SIG: &str = "E8 ?? ?? ?? ?? 83 C4 10 31 D2 39 05 ?? ?? ?? ?? 76 11 8B 15 \
                                      ?? ?? ?? ?? 8B 14 82 A1 ?? ?? ?? ?? 8B 14 90 89 D0 83 C4 0C \
                                      C3";

/// Verification-only recipes. Chain after [`CATALOG`].
pub const VERIFY_EXTRA: &[Recipe] = &[
	Recipe {
		name: "map_cell_count_altsig",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MAP_CELL_COUNT_STORE_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// Checks the back = front - 4 derivation.
	Recipe {
		name: "suspended_procs_back",
		versions: SUSPENDED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, SUSPENDED_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// Checks count = mask + 1 so a shifted operand cannot pass by coincidence.
	Recipe {
		name: "cell_hash_bucket_count",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TURF_TABLE_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// Independent code sites check operand and offset-derived results. Entry
	// masks are omitted because their failures are already loud.
	Recipe {
		name: "global_values_altsig",
		versions: GLOBAL_VARS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, GLOBAL_VARS_TEARDOWN_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "variable_names_altsig",
		versions: GLOBAL_VARS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, GLOBAL_VARS_TEARDOWN_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(3)),
	},
	Recipe {
		name: "global_values_len_altsig",
		versions: GLOBAL_VARS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, GLOBAL_VARS_TEARDOWN_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(7)),
	},
	Recipe {
		name: "datum_table_ptr_altsig",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TABLE_TEARDOWN_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "atom_b_table_ptr_altsig",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TABLE_TEARDOWN_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(3)),
	},
	Recipe {
		name: "atom_a_table_ptr_altsig",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TABLE_TEARDOWN_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(6)),
	},
	Recipe {
		name: "area_table_ptr_altsig",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TABLE_TEARDOWN_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(9)),
	},
	Recipe {
		name: "list_table_ptr_altsig",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CREATE_LIST_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "image_table_ptr_altsig",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, IMAGE_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "turf_var_table_altsig",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TURF_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "cell_hash_bucket_mask_altsig",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TURF_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	// all three queue globals off the leaf getter. `suspended_procs_back` above
	// guards the `back = front - 4` derivation using the *primary's* own mask;
	// these three are the unrelated site.
	Recipe {
		name: "suspended_procs_front_altsig",
		versions: SUSPENDED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, SUSPENDED_GETTER_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "suspended_procs_back_altsig",
		versions: SUSPENDED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, SUSPENDED_GETTER_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "suspended_procs_buffer_altsig",
		versions: SUSPENDED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, SUSPENDED_GETTER_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
	Recipe {
		name: "obj_type_table_altsig",
		versions: BASE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OBJ_TYPE_ALT_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "byond_procdefs_altsig",
		versions: BASE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, PROCDEF_BY_PTR_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "byond_strings_altsig",
		versions: BASE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, STRING_RELEASE_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "client_table_ptr_altsig",
		versions: BASE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// direct prologue masks independently check the two call-site recipes. GCC
	// changed each function head, so the local release builds need two masks
	// per function rather than one over-wildcarded pattern.
	Recipe {
		name: "set_assoc_element_altsig",
		versions: SET_ASSOC_1659_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 81 EC ?? ?? ?? ?? F3 0F 7E 4D ?? 66 0F 6F C1 66 0F 7E C9 66 0F 7E \
			 8D ?? ?? ?? ?? 66 0F 73 D0 20",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_assoc_element_altsig_late",
		versions: SET_ASSOC_1664_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? F3 0F 7E 4D ?? 66 0F 6F C1 66 0F 7E C9 66 0F 7E 4D ?? 66 \
			 0F 73 D0 20",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "remove_from_list_altsig",
		versions: REMOVE_LEGACY_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 66 0F 6E C0 66 0F 6E CA 57 66 0F 62 C1 56 66 0F 6F C8 66 0F 7E C7 53 66 0F 73 D1 \
			 20 89 F9 66 0F 7E CE",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "remove_from_list_altsig_late",
		versions: REMOVE_1675_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"57 56 53 83 EC ?? F3 0F 7E 54 24 ?? F3 0F 7E 4C 24 ?? 66 0F 6F C2 66 0F 7E 14 24 0F \
			 B6 0C 24 66 0F 73 D0 20",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// The primary follows a call in a resource-loading function. This follows
	// get_variable's separate call instead, after its null check and value
	// load.
	Recipe {
		name: "get_misc_by_id_altsig",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 10 85 C0 0F 84 ?? ?? ?? ?? 8B 48 08 0F B7 10 31 C0 89 75 ?? 66 \
			 89",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// the operand-extracting `AUXTOOLS_CATALOG` entry needs a second mask.
	// remaining call-following entries are checked through stable call edges.
	// the primary reads the global out of
	// `runtime_error`; this reads it out of `new_dispatcher`, a completely
	// unrelated function. same pairing as Windows.
	Recipe {
		name: "current_execution_context_altsig",
		versions: BASE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, NEW_DISPATCHER_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// Direct mask checks that the export hop still reaches dec_ref_count.
	Recipe {
		name: "dec_ref_count_altsig",
		versions: BASE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, DEC_REF_COUNT_PROLOGUE_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "loop_checks_altsig",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, LOOP_CHECKS_SETTER_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	// A blocking builtin raising the counter for its own frame, inside
	// `hardcoded_proc_dispatch` - a different function from the
	// caller-suspension walk the primary anchors on. Counter at operand 0,
	// current_execution_context at operand 1, which is what makes the -4
	// relationship in the expectation table checkable. The `[ebp-1E8h]` local
	// is wildcarded because a local moves when the frame grows, unlike the
	// Windows witness's argument offset.
	//
	// Matches on 1659 and 1664 too, where the primary does not, but the range
	// stays pinned to the primary's so the two keep sharing one expectation
	// table.
	Recipe {
		name: "pending_nested_proc_count_altsig",
		versions: PENDING_NESTED_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 05 ?? ?? ?? ?? 01 89 85 ?? ?? ?? ?? 89 F8 B0 23 89 C7 A1 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "alist_table_count_altsig",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ALIST_TEARDOWN_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "alist_table_ptr_altsig",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ALIST_TEARDOWN_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "client_wait_table_count_altsig",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_WAIT_REGISTER_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "client_wait_table_altsig",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_WAIT_REGISTER_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "client_varblock_offset_altsig",
		versions: CLIENT_VARBLOCK_RANGE_EARLY,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_VARBLOCK_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EAX,
		}),
	},
	// A distinct name prevents the late variant from replacing the early result
	// if both masks ever match.
	Recipe {
		name: "client_varblock_offset_altsig_late",
		versions: CLIENT_VARBLOCK_RANGE_LATE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_VARBLOCK_SIG_LATE),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::Nth {
			base: Register::EAX,
			index: 1,
		}),
	},
	Recipe {
		name: "client_slot_a_offset_altsig",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_SLOTS_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EBX,
		}),
	},
	Recipe {
		name: "client_slot_b_offset_altsig",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_SLOTS_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::Nth {
			base: Register::EBX,
			index: 1,
		}),
	},
	Recipe {
		name: "client_mob_offset_altsig",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_SLOTS_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::Nth {
			base: Register::EBX,
			index: 2,
		}),
	},
	Recipe {
		name: "client_world_slot_offset_altsig",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_WORLD_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::Nth {
			base: Register::EBX,
			index: 1,
		}),
	},
	Recipe {
		name: "appearance_manager_altsig",
		versions: RECORDER_RANGE,
		// the constructor's tail, publishing the new manager
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"C7 04 24 ?? ?? 00 00 E8 ?? ?? ?? ?? 89 04 24 89 C6 E8 ?? ?? ?? ?? 89 73 0C 83 C4 10 \
			 89 1D ?? ?? ?? ?? 8D 65 F4 5B 5E 5F 5D C3",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "map_cell_to_turf_slot_altsig",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TURF_SLOT_OF_VALUE_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "turf_slot_table_altsig",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TURF_SLOT_OF_VALUE_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
	Recipe {
		name: "atom_change_counter_offset_altsig",
		versions: RECORDER_RANGE,
		// the copy inlined into mob_link_to_loc, up to its mob-table bounds
		// check. The unlink copies are no use here: obj's has a twin before
		// 1675 and mob's changes shape there
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"66 83 86 ?? ?? 00 00 01 BA 01 00 00 00 0F B7 86 ?? ?? 00 00 66 85 C0 0F 44 C2 83 C4 \
			 10 66 89 86 ?? ?? 00 00 3B 1D ?? ?? ?? ?? 0F 83 E5 00 00 00",
		),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::ESI,
		}),
	},
	Recipe {
		name: "client_change_flags_offset_altsig",
		versions: RECORDER_RANGE,
		// the one site that clears the screen-changed bit (`and ..., ~2`)
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"84 C0 75 ?? 83 EC 08 83 A7 ?? ?? 00 00 FD",
		),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EDI,
		}),
	},
	Recipe {
		name: "client_screen_offset_altsig",
		versions: RECORDER_RANGE,
		// a sibling of clients_flag_screen_atom_changed with its own copy of
		// the screen-set lookup
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 E8 ?? ?? ?? ?? 58 8D 83 ?? ?? 00 00 5A FF B5 ?? ?? ?? ?? FF B5 ?? ?? ?? ?? 50 E8",
		),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EBX,
		}),
	},
	Recipe {
		name: "client_images_offset_altsig",
		versions: RECORDER_RANGE,
		// a second reader of the images field, in a different function from
		// the notify path
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_IMAGES_ITER_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EAX,
		}),
	},
	// the two world.cpu averages again, from the getter's push instead of
	// server_tick's store, so verify-recipes fails if a getter site lands on
	// the wrong case. nothing checks this at runtime
	Recipe {
		name: "world_cpu_value_via_getter",
		versions: CPU_RANGE,
		anchor: Anchor::From("get_world_var_cpu"),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::FirstAbsMem),
	},
	Recipe {
		name: "world_map_cpu_value_via_getter",
		versions: CPU_RANGE,
		anchor: Anchor::From("get_world_var_map_cpu"),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::FirstAbsMem),
	},
	// the post-send block loads the pre-send average too
	Recipe {
		name: "presend_cpu_average_via_post",
		versions: CPU_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CPU_POST_SEND_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(7)),
	},
];

// The standalone auxtools (sohpea-cloub/auxtools, branch `v3`) also runs on
// 515.1637..=516.1658. These are its recipes for those builds, copied from its
// `auxtools/src/symbols/linux.rs` in its order (later ones resolve from earlier
// ones). Every recipe resolves on every build of its range, checked by
// resolving it against the build's binary (516.1654 has no Linux download).
// verify-recipes doesn't chain this list: these builds have no expectation
// rows, so nothing pins what each recipe resolves to.

const OLDER_EARLY_515: VersionRange = VersionRange {
	min: 1637,
	max: 1643,
};
const OLDER_FROM_515_1644: VersionRange = VersionRange {
	min: 1644,
	max: 1658,
};
const OLDER_LATE_515: VersionRange = VersionRange {
	min: 1644,
	max: 1647,
};
const OLDER_SUPPORTED: VersionRange = VersionRange {
	min: 1648,
	max: 1658,
};
const OLDER_GLOBAL_VARS_SIG: &str = "89 1D ?? ?? ?? ?? 57 E8 ?? ?? ?? ?? 83 C4 10 85 FF 74 08 85 \
                                     C0 0F 84 ?? ?? ?? ?? 83 EC 0C C1 E3 02 A3 ?? ?? ?? ?? 53 E8 \
                                     ?? ?? ?? ?? 83 C4 10 85 DB 74 08 85 C0 0F 84 ?? ?? ?? ?? A3 \
                                     ?? ?? ?? ??";
const OLDER_SUSPENDED_SIG: &str = "55 57 89 C7 56 53 83 EC ?? 8B 0D ?? ?? ?? ?? 80 48 04 04 8B A8 \
                                   ?? 00 00 00 A1 ?? ?? ?? ?? 89 4C 24 ?? 8B 35 ?? ?? ?? ??";
const OLDER_RUNTIME_SIG: &str = "55 89 E5 56 53 83 EC ?? 8B 15 ?? ?? ?? ?? 85 D2 0F 84 ?? ?? ?? \
                                 ?? 0F B6 42 6F 3C 01 76 ?? 31 C9 84 C0 C7 42 10 ?? ?? ?? ?? 0F \
                                 94 C3";
const OLDER_RUNTIME_SIG_515: &str =
	"55 89 E5 56 53 83 EC 30 8B 15 ?? ?? ?? ?? 85 D2 0F 84 ?? ?? ?? ?? 0F B6 42 6D";
const OLDER_PROCDEF_ACCESSOR_SIG: &str =
	"8B 44 24 04 39 05 ?? ?? ?? ?? 76 ?? 6B C0 ?? 03 05 ?? ?? ?? ?? C3";
const OLDER_STRING_ACCESSOR_SIG: &str =
	"56 53 83 EC 14 8B 44 24 20 39 05 ?? ?? ?? ?? 76 ?? 8B 15 ?? ?? ?? ?? 8B 04 82";
const OLDER_ALIST_SIG: &str = "8B 54 24 04 8B 4C 24 08 80 FA 0F 74 ?? 31 C0 80 FA 55 75 ?? 3B 0D \
                               ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? 8B 04 88 85 C0 74 ?? 8B 00 C3";

pub const AUXTOOLS_OLDER_CATALOG: &[Recipe] = &[
	Recipe {
		name: "get_proc_array_entry",
		versions: OLDER_FROM_515_1644,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_PROCDEF_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_string_table_entry",
		versions: OLDER_FROM_515_1644,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_STRING_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_string_id",
		versions: OLDER_FROM_515_1644,
		// frameless mkstr, pinned by the comparison against 0x01
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 89 CE 53 89 D3 83 EC ?? 8B 54 24 ?? 88 54 24 ?? 85 C0 0F 84 ?? ?? ?? ?? 89 \
			 44 24 ?? 84 DB 0F 88 ?? ?? ?? ?? 88 5C 24 ?? 80 FB 01 0F 84 ?? ?? ?? ?? 89 F0 84 C0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_proc_by_id",
		versions: OLDER_FROM_515_1644,
		// the frame that builds a call record and drops into the interpreter.
		// Every `mov reg,[esp+disp]` argument load has its displacement
		// wildcarded because they all move with the frame.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 31 C0 57 56 53 81 EC ?? ?? ?? ?? F3 0F 7E 8C 24 ?? ?? ?? ?? 8B 8C 24 ?? ?? ?? ?? \
			 8A 84 24 ?? ?? ?? ?? 8B 9C 24 ?? ?? ?? ?? F3 0F 7E 84 24",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_datum_proc_by_name",
		versions: OLDER_FROM_515_1644,
		// positive `ebp` displacements are incoming arguments and stay pinned.
		// The negative ones are locals and move with the frame.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 31 C9 89 E5 57 56 8D 45 ?? 53 83 EC ?? F3 0F 7E 45 0C 8B 5D 14 C6 45 ?? 00 8B 55 \
			 18 8B 75 08 6A 00 66 0F D6 45 ?? 0F B6 FB 66 0F 7E 45 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_variable",
		versions: OLDER_SUPPORTED,
		// `3C 58` is `cmp al, 58h`, the tag bound of the 89-case switch, and it
		// is what makes this unique
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? F3 0F 7E 4D 0C 8B 75 08 8B 5D 14 66 0F 6F C1 66 0F 7E CA \
			 66 0F 73 D0 20 0F B6 C2 66 0F 7E 45 ?? 3C 58 77 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_variable",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? F3 0F 7E 55 08 8B 7D 10 66 0F 6F C2 66 0F 7E D2 66 0F 73 \
			 D0 20 89 D3 66 0F 7E C6 F3 0F 7E 45 14 89 75 ?? 66 0F 6F C8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "inc_ref_count",
		versions: OLDER_FROM_515_1644,
		// `80 F9 4A` is `cmp cl, 4Ah`, the tag table bound. The `66 0F 7E C0`
		// before it is the only thing telling this apart from dec_ref_count in
		// the first 48 bytes.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 56 53 83 EC ?? F3 0F 7E 4D 08 66 0F 6F C1 66 0F 7E C9 66 0F 73 D0 20 66 0F \
			 7E C0 80 F9 4A 77 ?? 0F B6 C9 FF 24 8D ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "dec_ref_count",
		versions: OLDER_SUPPORTED,
		// the fifth call out of the exported ByondValue_DecRef. A shifted call
		// chain fails silently, so byond-re checks this index with a direct
		// mask as well.
		anchor: Anchor::Export(c"ByondValue_DecRef"),
		hops: &[4],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_assoc_element",
		versions: OLDER_SUPPORTED,
		// splits from set_assoc_element at +0x0E: `8B 7D` here against the
		// setter's `66 0F 6F`. Everything before that is identical or
		// wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? F3 0F 7E 4D 0C 8B 7D 08 66 0F 6F C1 66 0F 7E C8 66 0F 7E \
			 4D ?? 66 0F 73 D0 20 66 0F 7E 45 ?? 3C 3C 0F 84 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_assoc_element",
		versions: OLDER_FROM_515_1644,
		// the prologue changes after 1659, so follow this caller. It is unique
		// across the range, and its alignment padding is wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 20 E9 ?? ?? ?? ?? ?? ?? ?? ?? 31 C9 EB ?? D9 43 04 BA 01 00 00 \
			 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "create_list",
		versions: OLDER_FROM_515_1644,
		// `81 FB FF FF 00 00` is `cmp ebx, 0FFFFh`, the failure sentinel. It is
		// what tells this apart from the `new` dispatcher, which opens the same
		// way.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 57 56 53 83 EC ?? A1 ?? ?? ?? ?? 8B 7C 24 ?? 85 C0 0F 84 ?? ?? ?? ?? 8B 15 ?? ?? \
			 ?? ?? 83 E8 01 A3 ?? ?? ?? ?? 8B 1C 82 81 FB FF FF 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "append_to_list",
		versions: OLDER_SUPPORTED,
		// the Value arrives in registers, so the head is a run of
		// movd/punpckldq instead of stack loads. It opens with `56` where
		// remove_from_list opens with `55`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 66 0F 6E CA 66 0F 6E C0 53 66 0F 62 C1 66 0F 7E C6 66 0F 6F D0 66 0F 73 D0 20 89 \
			 F1 83 EC ?? 66 0F 7E C0 F3 0F 7E 4C 24 ?? 66 0F 6F C1",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "remove_from_list",
		versions: OLDER_SUPPORTED,
		// the prologue mask only covers up to 1669 and the head changes at
		// 1675, so follow this caller, which is unique on every build. Its
		// `ebp` displacements are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 85 ?? ?? ?? ?? 01 8B 8D ?? ?? ?? ?? 83 C4 10 83 85 ?? ?? ?? ?? 08 \
			 39",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_length",
		versions: OLDER_SUPPORTED,
		// the tag-switch gate of the real length helper. An older mask resolved
		// value_is_list instead.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? F3 0F 7E 4D 0C 8B 5D 08 66 0F 7E CA 83 EA 0C 80 FA 4B 77 \
			 ?? 66 0F 6F C1 0F B6 D2 66 0F 73 D0 20 66 0F 7E C0 FF 24 95 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_is_list",
		versions: OLDER_SUPPORTED,
		// this is the function the `islist()` opcode calls. The exported
		// `ByondValue_IsList` is not used because on Windows 1659 it says no to
		// a `filters` list, and both platforms should ask the same function.
		// `80 FA 55` is `cmp dl, 55h`, the highest tag it accepts
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 56 53 83 EC ?? F3 0F 7E 4D 08 8B 75 10 66 0F 7E CA 80 FA 55 0F 87 ?? ?? ?? \
			 ?? 80 FA 3B 76 ?? 8D 4A C4 B8 01 00 00 00 D3 E0 89 C1",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_misc_by_id",
		versions: OLDER_FROM_515_1644,
		// the plain accessor body matches 17 times, so follow a unique caller
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? 83 C4 10 31 DB 85 C0 74 03 0F B7 18 8B 85 ?? ?? ?? \
			 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "to_string",
		versions: OLDER_SUPPORTED,
		// the 89-case interning switch. Stops before unstable alignment
		// padding.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC ?? 0F B6 45 08 3C 45 77 ?? 3C 27 77 ?? 8D 50 FF 80 FA 26 77 \
			 ?? FF 24 85 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "runtime",
		versions: OLDER_SUPPORTED,
		// throws through __cxa_throw here, where Windows uses
		// _CxxThrowException
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_RUNTIME_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "current_execution_context",
		versions: OLDER_SUPPORTED,
		// `runtime` opens with a load of this global, and nothing touches
		// memory before that, so it is operand 0
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_RUNTIME_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// BYOND reallocates this per world load, so it is looked up again on every
	// partial init.
	Recipe {
		name: "variable_names",
		versions: OLDER_FROM_515_1644,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_GLOBAL_VARS_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
	// the start of the sleeping-proc queue: back, then front
	Recipe {
		name: "suspended_procs",
		versions: OLDER_FROM_515_1644,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_SUSPENDED_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "suspended_procs_buffer",
		versions: OLDER_FROM_515_1644,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_SUSPENDED_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
	Recipe {
		name: "alist_table_count",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_ALIST_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "alist_table_ptr",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_ALIST_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "get_variable",
		versions: OLDER_LATE_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC 5C F3 0F 7E 4D 0C 8B 75 08 66 0F 6F C1 66 0F 7E C8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_variable",
		versions: OLDER_LATE_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC 7C F3 0F 7E 55 08 8B 75 10 66 0F 6F C2 66 0F 7E D0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_assoc_element",
		versions: OLDER_LATE_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC 3C F3 0F 7E 45 0C 8B 7D 08 0F 29 45 B8 66 0F 7E C0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "append_to_list",
		versions: OLDER_LATE_515,
		// the list in `eax:edx`, as on 516
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"56 66 0F 6E CA 66 0F 6E C0 53 66 0F 62 C1 66 0F 6F C8 66 0F 7E C6 66 0F 73 D1 20",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "remove_from_list",
		versions: OLDER_LATE_515,
		// the list in `eax:edx`, as on 516 before 1674
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 66 0F 6E CA 66 0F 6E C0 57 66 0F 62 C1 56 66 0F 6F C8 66 0F 7E C7 53",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_length",
		versions: OLDER_LATE_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC 2C F3 0F 7E 4D 0C 8B 5D 08 66 0F 7E C8 3C 39 77 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_is_list",
		versions: OLDER_LATE_515,
		// one list tag fewer than 516 (`80 FA 54`)
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 56 53 83 EC 20 F3 0F 7E 4D 08 8B 75 10 66 0F 7E CA 80 FA 54 0F 87 ?? ?? ?? \
			 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "runtime",
		versions: OLDER_LATE_515,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_RUNTIME_SIG_515),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "current_execution_context",
		versions: OLDER_LATE_515,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_RUNTIME_SIG_515),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "to_string",
		versions: OLDER_LATE_515,
		// the same interning switch, over 515's tags
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC 3C 0F B6 45 08 3C 23 77 ?? 84 C0 74 ?? 3C 23 77 ?? FF 24 85 \
			 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "dec_ref_count",
		versions: OLDER_LATE_515,
		// 515's ByondValue_DecRef doesn't call it, so by its prologue: the
		// 0x4A tag bound of its switch, as on 516
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 56 53 83 EC 20 F3 0F 7E 4D 08 66 0F 6F C1 66 0F 7E C9 66 0F 73 D0 20 66 0F \
			 7E C3 80 F9 4A",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_proc_array_entry",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 0F B7 F6 89 C7 89 B5 ?? ?? ?? ?? 89 34 24 E8 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_string_table_entry",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 83 EC 18 8B 45 ?? 39 05 ?? ?? ?? ?? 76 ?? 8B 15 ?? ?? ?? ?? 8B 04 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_string_id",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 89 CE 53 89 D3 83 EC 5C 8B 55 ?? 85 C0 88 55 ?? 0F 84 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_proc_by_id",
		versions: OLDER_EARLY_515,
		// what CallByNameWithCallback calls with a proc id
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 81 EC ?? ?? 00 00 0F B6 45 14 81 7D ?? ?? ?? ?? 00 8B 55 0C 8B 4D \
			 10",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_datum_proc_by_name",
		versions: OLDER_EARLY_515,
		// CallByNameWithCallback, which the build has two identical copies of:
		// the one the export's helper calls
		anchor: Anchor::Export(c"Byond_CallProcByStrId"),
		hops: &[11, 2],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_variable",
		versions: OLDER_EARLY_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 81 EC ?? ?? 00 00 8B 55 0C 89 5D F4 8B 5D 10 89 75 F8 8B 75 08 89 7D FC 8B \
			 7D 14",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_variable",
		versions: OLDER_EARLY_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 81 EC ?? ?? 00 00 89 5D F4 8B 5D 08 8B 45 0C 89 75 F8 8B 55 18 89 7D FC 8B \
			 75 10",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "inc_ref_count",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 8B 43 ?? 80 48 ?? 04 8B 5D ?? 8B 75 ?? 8B 7D ?? 89 EC 5D",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "dec_ref_count",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? C7 06 00 00 00 00 C7 46 ?? 00 00 00 00 A1 ?? ?? ?? ?? 0F B7 50 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_assoc_element",
		versions: OLDER_EARLY_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 83 EC 58 89 5D F4 8B 5D 0C 89 75 F8 8B 75 10 89 7D FC 80 FB 3C 89 DF 0F 84 \
			 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_assoc_element",
		versions: OLDER_EARLY_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 83 EC 68 89 5D F4 8B 5D 08 89 75 F8 8B 75 10 8B 45 14 89 7D FC 8B 7D 0C 80 \
			 FB 3C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "create_list",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC 2C A1 ?? ?? ?? ?? 8B 75 ?? 85 C0 0F 84 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "append_to_list",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan; the list in `eax:edx`
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 83 EC 38 3C 54 89 5D ?? 8B 5D ?? 89 75 ?? 8B 75 ?? 89 7D ?? 76 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "remove_from_list",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan; the list in `eax:edx`
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 83 EC 48 3C 54 89 5D ?? 89 C3 89 75 ?? 8B 75 ?? 89 7D ?? 8B 7D ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_length",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan; returns the count, not a Value
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 57 56 53 83 EC 6C 8B 45 ?? 8B 5D ?? 3C 54 76 ?? 31 F6 8D 65 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_is_list",
		versions: OLDER_EARLY_515,
		// what the list exports check first, as 516's do
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 83 EC 48 89 5D F4 8B 5D 08 89 75 F8 ?? ?? ?? ?? 89 7D FC 8B 7D 0C 89 DE 8D \
			 46 F1",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_misc_by_id",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 0F B7 55 ?? 03 1F 0F B7 4B ?? 89 8D ?? ?? ?? ?? 0F B7 5B ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "to_string",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 89 E5 83 ?? ?? 89 5D F4 8D ?? ?? 89 75 F8 89 7D FC 80 ?? ?? ?? ?? ?? B8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "runtime",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 31 C0 8D B4 26 00 00 00 00 8B 5D ?? 8B 75 ?? 8B 7D ?? 89 EC",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "current_execution_context",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? C7 44 24 ?? 00 00 00 00 C7 44 24 ?? 00 00 00 00 89 74 24",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "variable_names",
		versions: OLDER_EARLY_515,
		// auxtools before byond-scan
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? 8B 13 8B 39 8B 75 ?? 8B 14 ?? 89 7D ?? 8B 3C ?? 83 EE 02",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "suspended_procs",
		versions: OLDER_EARLY_515,
		// a proc made ready, checked against the queue: front=0, back=1,
		// buffer=2
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"E8 ?? ?? ?? ?? A1 ?? ?? ?? ?? 3B 05 ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? 8B 15 ?? ?? ?? ?? \
			 3B 34 82 0F 85 ?? ?? ?? ?? 8B 8E 88 00 00 00",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "suspended_procs_buffer",
		versions: OLDER_EARLY_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"E8 ?? ?? ?? ?? A1 ?? ?? ?? ?? 3B 05 ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? 8B 15 ?? ?? ?? ?? \
			 3B 34 82 0F 85 ?? ?? ?? ?? 8B 8E 88 00 00 00",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
];
