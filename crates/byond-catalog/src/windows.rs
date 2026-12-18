//! Windows (`byondcore.dll`) recipe catalog.

use byond_scan::{
	Anchor, Extract, OperandSelect, Recipe, RegMemDispSelect, Register, SignatureTreatment,
	VersionRange,
};

/// Table counts sit one slot after their pointers on Windows.
pub const COUNT_DELTA: isize = 4;

// These deltas were checked from 1669 through 1690. The 1659 image and list
// tables use an older layout.
const BASE_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1690,
};
const DERIVED_RANGE: VersionRange = VersionRange {
	min: 1669,
	max: 1690,
};
const DATUM_DELTA: isize = -0x18;
const ATOM_A_DELTA: isize = -0x28;
const ATOM_B_DELTA: isize = -0x30;
const AREA_DELTA: isize = -0x20;
const IMAGE_DELTA: isize = -0x64;
// The five field offsets last moved at 1684 and are unchanged through 1690 -
// 1685 through 1690 each read the same values from both the primary mask and
// its second witness.
const CLIENT_LAYOUT_RANGE: VersionRange = VersionRange {
	min: 1669,
	max: 1690,
};

// One loader mask finds all three globals. Their spacing changes at 1682, so
// each address must be extracted rather than derived from a neighbor.
const GLOBAL_VARS_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1690,
};
// Base-less operands are count=0, global_values=1, the sizing lea=3, and
// variable_names=4. The base-less lea is why variable_names is not index 3.
const GLOBAL_VARS_SIG: &str = "A3 ?? ?? ?? ?? 56 FF D3 83 C4 04 85 F6 74 08 85 C0 0F 84 4B 01 00 \
                               00 A3 ?? ?? ?? ?? A1 ?? ?? ?? ?? 8D 34 85 00 00 00 00 56 FF D3 83 \
                               C4 04 85 F6 74 08 85 C0 0F 84 2D 01 00 00 33 DB A3 ?? ?? ?? ?? 39 \
                               1D";

// The prologue distinguishes this queue access from its dequeue clone. The
// operands are front=0, back=1, buffer=2; back is derived as front + 4.
const SUSPENDED_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1690,
};
const SUSPENDED_SIG: &str = "55 8B EC 56 8B 75 08 56 80 4E 04 04 E8 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? \
                             83 C4 04 3B 0D ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? 8B 04 88";

pub const CATALOG: &[Recipe] = &[
	Recipe {
		name: "erase_ref",
		versions: BASE_RANGE,
		// The frame size changes at 1679. The longer window makes the common
		// SEH prologue unique while leaving that byte wildcarded. The first
		// five bytes are wildcarded too: a 5-byte jmp detour (byond-tracy, the
		// ref scanner) overwrites exactly those, and whichever DLL loads second
		// would otherwise not find the function.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"?? ?? ?? ?? ?? 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC ?? 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 F4 64 A3 00 00 00 00 89 65 ?? 8B 0D ?? ?? ?? ?? B0 01 8B 5D 08 8B F9 \
			 8B 75 0C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "client_table_ptr",
		versions: BASE_RANGE,
		// get_client. the 16-bit client id (`66` prefixes) is what makes it
		// unique
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 66 8B 45 08 66 3B 05 ?? ?? ?? ?? 72 04 33 C0 5D C3 0F B7 C8 A1 ?? ?? ?? ?? \
			 8B 04 88",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "client_slot_a_offset",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::From("erase_ref"),
		hops: &[],
		extract: Extract::RegMemDispAfterAbsMem {
			after: "client_table_ptr",
			select: RegMemDispSelect::Nth {
				base: Register::ESI,
				index: 0,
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
				base: Register::ESI,
				index: 2,
			},
		},
	},
	Recipe {
		name: "client_world_slot_offset",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::From("erase_ref"),
		hops: &[],
		extract: Extract::RegMemDispAfterAbsMem {
			after: "client_table_ptr",
			select: RegMemDispSelect::Nth {
				base: Register::ESI,
				index: 14,
			},
		},
	},
	Recipe {
		name: "client_varblock_offset",
		versions: CLIENT_LAYOUT_RANGE,
		// The field moves from 0xBC to 0xC4 at 1684. Keep the tail load:
		// without it the mask also matches the mob constructor, which caused a
		// prior silent misresolution.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8D 87 ?? 00 00 00 50 E8 ?? ?? ?? ?? 8B 47 58",
		),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EDI,
		}),
	},
	Recipe {
		name: "client_mob_offset",
		versions: CLIENT_LAYOUT_RANGE,
		// The trailing frame store distinguishes this load from two other reads
		// at the same displacement. Nearby mob lookup and client back-reference
		// code establish the field's identity.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 47 ?? 8B 8F ?? 00 00 00 89 85",
		),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EDI,
		}),
	},
	Recipe {
		name: "byond_strings",
		versions: BASE_RANGE,
		// get_string_table_entry. the `test eax,eax; jnz` tail is what makes it
		// unique
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D 08 3B 0D ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? 8B 04 88 85 C0 0F 85",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "obj_type_table",
		versions: BASE_RANGE,
		// get_obj_type_by_id. 1686 inserted a `cmp eax, 0FFFFh; jz` sentinel
		// test between the bounds check and the stride, and moved the zero
		// return into a shared tail, so no single mask spans the prologue on
		// both eras - the gap it would have to cross is 6 bytes before 1686 and
		// 9 after.
		//
		// So match on the tail, which that edit left alone: `imul eax,eax,0x98`
		// (the 152-byte ObjType, unchanged across the split) followed by the
		// table add and an immediate return is unique on 1659..=1690, where the
		// seven other `imul 0x98` sites all branch instead of returning. Then
		// rewind to the prologue so the anchor still lands on the function
		// entry and the operands keep counting from there: count=0, table=1.
		// The count stays at table+4 on both shapes.
		anchor: Anchor::Signature(
			SignatureTreatment::RewindTo {
				mask: "55 8B EC 8B 45 08 3B 05",
				window: 32,
			},
			"69 C0 98 00 00 00 03 05 ?? ?? ?? ?? 5D C3",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "byond_procdefs",
		versions: BASE_RANGE,
		// get_proc_array_entry. the `imul eax,eax,0x2C` (44-byte stride) is
		// unique
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 45 08 3B 05 ?? ?? ?? ?? 72 04 33 C0 5D C3 6B C0 2C 03 05",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	// These must follow obj_type_table because Anchor::From only sees earlier
	// results. Runtime layout validation guards their fixed deltas.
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
	// Scanned, not derived. 1686 moved the list table on its own while every
	// other table in this block stayed put, taking its distance from
	// obj_type_table from 0xFC to 0xEC - so no fixed delta covers both eras.
	// The field-dispatch site reads all six tables in one run, which pins list
	// without any arithmetic. Its own accessor is the stock `get_X_by_id` shape
	// that matches 17 times per build, so that is not signaturable.
	Recipe {
		name: "list_table_ptr",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, INSTANCE_DISPATCH_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(11)),
	},
	// Scan each global because their spacing changes across builds.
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
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(4)),
	},
	Recipe {
		name: "global_values_len",
		versions: GLOBAL_VARS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, GLOBAL_VARS_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// Back is derived as front + 4 and checked in VERIFY_EXTRA. Buffer is
	// scanned because unrelated global spacing is not stable enough to derive.
	Recipe {
		name: "suspended_procs_front",
		versions: SUSPENDED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, SUSPENDED_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "suspended_procs_buffer",
		versions: SUSPENDED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, SUSPENDED_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
];

// These tables cannot be derived from obj_type_table because both deltas change
// at 1669. The accessor masks are non-unique, so the recipes use allocator
// code.
// 1685 through 1690 read the same four globals from the allocator masks and
// from their second witnesses; 1685 and 1686 share one set of addresses, 1687
// and 1688 another, and 1689 has its own.
const CENSUS_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1690,
};

// The initializer stores mask, mask + 1 count, then allocates both bucket
// arrays.
const CELL_HASH_INIT_SIG: &str = "A3 ?? ?? ?? ?? 40 A3 ?? ?? ?? ?? C1 E0 02 50 FF D6 A3 ?? ?? ?? \
                                  ?? A1 ?? ?? ?? ?? C1 E0 02 50 FF D6 8B 0D ?? ?? ?? ??";

/// Heap-census recipes. Chain after [`CATALOG`].
pub const CENSUS_CATALOG: &[Recipe] = &[
	Recipe {
		name: "cell_hash_bucket_mask",
		versions: CENSUS_RANGE,
		// Operands are mask=0 and table=1. The trailing lea distinguishes the
		// node allocator from the otherwise identical accessor prefix.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"0F B7 15 ?? ?? ?? ?? 8B F0 0F B7 CE 83 C4 08 23 D1 8B 0D ?? ?? ?? ?? 8B 04 91 8D 3C \
			 91",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "turf_var_table",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"0F B7 15 ?? ?? ?? ?? 8B F0 0F B7 CE 83 C4 08 23 D1 8B 0D ?? ?? ?? ?? 8B 04 91 8D 3C \
			 91",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "alist_table_count",
		versions: CENSUS_RANGE,
		// Base-less operands are count=0, table=1, and the repeated count=2.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"3B 35 ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? C7 04 B0 00 00 00 00 46 3B 35 ?? ?? ?? ?? 72 \
			 EB",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "alist_table_ptr",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"3B 35 ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? C7 04 B0 00 00 00 00 46 3B 35 ?? ?? ?? ?? 72 \
			 EB",
		),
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
			"55 8B EC 57 8B 7D 08 B9 ?? ?? ?? ?? 57 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? \
			 E8 ?? ?? ?? ?? 3B 3D ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? 80 3C 38 00 74 ?? 0F B7 0D ?? \
			 ?? ?? ?? 56 8B 35",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(3)),
	},
	Recipe {
		name: "client_screen_offset",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCREEN_FLAG_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::Nth {
			base: Register::ESI,
			index: 1,
		}),
	},
	Recipe {
		name: "client_images_offset",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_IMAGES_NOTIFY_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EDI,
		}),
	},
];

// The client-wait table's half of `count_running_proc_instances`: count=0,
// table=1. `count * 9 * 4` and the `+0x20` frame field pin the 36-byte entry,
// and `[entry+4] & 1` is the free-slot flag.
const CLIENT_WAIT_COUNT_SIG: &str = "8B 0D ?? ?? ?? ?? 01 0F 89 4D 08 8D 04 C9 C1 E0 02 01 06 85 \
                                     C9 74 ?? 8B 1D ?? ?? ?? ?? 83 C3 20 F6 43 E4 01";

// The wait registration's prologue loads both globals too: count=0, table=1.
const CLIENT_WAIT_REGISTER_SIG: &str = "55 8B EC 8B 0D ?? ?? ?? ?? 8B 15 ?? ?? ?? ?? 53 56 33 F6 \
                                        57 8B 7D 08 85 C9 74 ?? 8A 5D 0C 8D 42 08";

// Checked in IDA on 1687. The three function bodies are instruction-identical
// on 1688 and 1689, so the bookkeeping and calling conventions carried over
// unchanged.
const IMAGE_CLEANUP_RANGE: VersionRange = VersionRange {
	min: 1687,
	max: 1690,
};

/// The image cleanup shortcut is intentionally pinned to the builds whose
/// attachment bookkeeping and calling conventions were checked.
pub const IMAGE_CLEANUP_CATALOG: &[Recipe] = &[
	Recipe {
		name: "erase_image_ref",
		versions: IMAGE_CLEANUP_RANGE,
		anchor: Anchor::From("erase_ref"),
		hops: &[0],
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
		anchor: Anchor::From("image_delete"),
		hops: &[2],
		extract: Extract::Entry,
	},
];

// Frame sizes are wildcarded because new_dispatcher grows at 1684. Every mask
// is unique on the covered builds; the old scanner did not require uniqueness.
const FILTER_HANDLE_GROW_SIG: &str = "8B 3D ?? ?? ?? ?? 8B C7 83 C8 3C C1 E8 02 40 03 C7 A3 ?? ?? \
                                      ?? ?? C1 E0 02 50 FF 35 ?? ?? ?? ?? FF 15 ?? ?? ?? ?? 8B C8 \
                                      83 C4 08 89 0D ?? ?? ?? ?? 85 C9 75";

const JIT_RANGE: VersionRange = VersionRange {
	min: 1669,
	max: 1690,
};

// The leading load also independently checks current_execution_context.
const NEW_DISPATCHER_SIG: &str = "55 8B EC A1 ?? ?? ?? ?? 83 EC ?? 85 C0 74 07 8B 00 83 C0 08 EB \
                                  05 B8 ?? ?? ?? ?? 80 3D ?? ?? ?? ?? 00 8B 08 56 89 4D FC 8B 48 \
                                  04 57 89 4D F8 74 35";

// The values opcodes exist from 1659, so these helpers have a wider check
// range.
const VALUES_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1690,
};

// Each handler calls inclusive arm 0 and exclusive arm 1. The helper prologues
// are identical, so the masks anchor on handler code and stop before EC fields
// whose offsets changed at 1669.
//
// The under mask stops at the float spill. What follows is a `call` through
// 1688 and a `jmp` into a shared tail on 1689. The over mask wildcards the low
// byte of its two backward jumps for the same reason: the tail they reach sits
// 8 bytes nearer on 1689.
const VALUES_CUT_UNDER_SIG: &str = "85 F6 74 07 E8 ?? ?? ?? ?? EB 05 E8 ?? ?? ?? ?? 66 0F 6E C0 \
                                    83 C4 0C F3 0F E6 C0 C1 E8 1F 51 F2 0F 58 04 C5 ?? ?? ?? ?? \
                                    66 0F 5A C0 F3 0F 11 04 24";
const VALUES_CUT_OVER_SIG: &str = "85 F6 74 0A E8 ?? ?? ?? ?? E9 ?? FF FF FF E8 ?? ?? ?? ?? E9 ?? \
                                   FF FF FF B8 FF FF 00 00 66 01 47 ?? 0F B7 4F ?? 8B 47 ??";

// The turf-liveness helper behind atom_exists' tag-1 arm, whole body. It is
// twelve instructions and touches exactly one global, so there is no operand
// index to slide. Only the displacement is wildcarded; the `75 0E` stays
// concrete because the body is byte-identical on every build from 1659 to 1689.
const MAP_CELL_COUNT_SIG: &str =
	"55 8B EC 80 7D 08 01 75 0E 8B 45 0C 3B 05 ?? ?? ?? ?? 0F 92 C0 5D C3 B0 01 5D C3";

// 1690 rewrote the same helper: bounds test first, then the tag goes through
// the tag-to-base-kind table, so every tag whose base kind is turf gets the
// bounds test, not only tag 1. The count is still the first base-less operand;
// the table read carries `eax` as its index.
const MAP_CELL_COUNT_1690_SIG: &str = "55 8B EC 8B 45 0C 3B 05 ?? ?? ?? ?? 72 11 0F B6 45 08 80 \
                                       B8 ?? ?? ?? ?? 01 75 04 32 C0 5D C3 B0 01 5D C3";

// `locate_turf_at_xyz`'s whole bounds ladder. It is also where `world_maxx` and
// `world_maxy` show up as the first two `movsx` loads, so all three recipes
// anchor on it.
const LOCATE_TURF_AT_XYZ_SIG: &str =
	"55 8B EC 0F BF 15 ?? ?? ?? ?? 53 56 0F B7 75 08 57 3B F2 7D ?? 0F BF 3D ?? ?? ?? ?? 0F B7 5D \
	 0C 3B DF 7D ?? 0F B7 4D 10 0F BF 05 ?? ?? ?? ?? 3B C8 7D ?? 0F AF CF 03 CB 0F AF CA 03 CE 51";

// Wider than JIT_RANGE for the same reason as MAP_CELL_COUNT_RANGE: none of the
// movement helpers touch the ExecutionContext, so the layout change that
// floors the rest of this list does not reach them, and every one of their
// masks match-counts 1 on every local Windows build.
const MOVEMENT_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1690,
};

// Wider than JIT_RANGE: the helper predates the EC layout change that floors
// the rest of this list, and the mask match-counts 1 on all ten local builds.
const MAP_CELL_COUNT_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1689,
};

/// dmeow JIT recipes. Chain after [`CATALOG`].
pub const JIT_CATALOG: &[Recipe] = &[
	Recipe {
		name: "exec_proc",
		versions: JIT_RANGE,
		// The stack realignment makes this prologue unique. Only the large
		// local frame size is wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"53 8B DC 83 EC 08 83 E4 F8 83 C4 04 55 8B 6B 04 89 6C 24 04 8B EC 6A FF 68 ?? ?? ?? \
			 ?? 64 A1 00 00 00 00 50 51 53 81 EC ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "copy_list",
		versions: JIT_RANGE,
		// The type-switch prefix makes the common SEH prologue unique. Frame
		// and saved-stack offsets are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC ?? 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 F4 64 A3 00 00 00 00 89 65 ?? 8B 5D 08 0F B6 C3 83 C0 FE 83 F8 53",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "create_alist",
		versions: JIT_RANGE,
		// `u32 (void)`: pops a free alist id or grows the table, mallocs the
		// 8-byte record, returns the id or 0xFFFF. the body up to `push 0x100`
		// is byte-for-byte `create_list` minus its frame, so the mask has to
		// run on to the frameless `pop esi; ret` after the "too many" print.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 0D ?? ?? ?? ?? 56 85 C9 74 1B A1 ?? ?? ?? ?? 49 89 0D ?? ?? ?? ?? 8B 34 88 81 FE \
			 FF FF 00 00 0F 85 ?? ?? ?? ?? 8B 35 ?? ?? ?? ?? 81 FE FF FF FF 00 75 ?? 56 68 00 01 \
			 00 00 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 0C B8 FF FF 00 00 5E C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "new_dispatcher",
		versions: JIT_RANGE,
		// Data addresses and the frame size, which changes at 1684, are
		// wildcarded.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, NEW_DISPATCHER_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "loop_checks",
		// The 1669 floor matches the EC layout that introduced loop_count at
		// +0x6C.
		versions: JIT_RANGE,
		// The A1 moffs load is the first base-less operand.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? 89 1F 89 47 6C",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// How many frames still have to unwind because a proc chain suspended.
		// Anchored on the increment in the caller-suspension walk rather than
		// on one of the ~30 near-identical interpreter tests, so there is one
		// site to keep track of instead of thirty. The `inc [abs]` is the only
		// base-less operand in the window - `[edi+4]`, `[esi+18h]`, `[eax]`,
		// `[eax+1Ch]` and `[esi+20h]` all carry a base. No relative
		// displacements and no frame size inside, so only the address bytes are
		// wildcarded.
		name: "pending_nested_proc_count",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 47 04 FF 76 18 FF 05 ?? ?? ?? ?? 8B 00 8B 40 1C 89 46 20",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// The frame copy behind every park: the caller-suspension walk and the
		// Spawn fork both call it, and nothing else does (two callers on every
		// build in range). `__cdecl ProcInstance *(ExecutionContext *)`. The
		// head is what makes it this function: pop a recycled frame off the
		// pool through `[ebx+18h]`, else malloc(0x90), then copy 0x24 dwords
		// out of `ec->proc_instance`. Frame size, branch distances and
		// addresses are wildcarded. Also matches once on 1659, where
		// `startup()`'s handler carries its own copy of the walk and so calls
		// it directly too.
		name: "clone_proc_context_snapshot",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC ?? 53 8B 1D ?? ?? ?? ?? 85 DB 74 ?? 8B 43 18 A3 ?? ?? ?? ?? C7 43 18 \
			 00 00 00 00 EB ?? 68 90 00 00 00 FF 15 ?? ?? ?? ?? 83 C4 04 8B D8 85 DB 75 ?? E8 ?? \
			 ?? ?? ?? 33 C0 5B 8B E5 5D C3 56 8B 75 08 B9 24 00 00 00 57 8B FB 8B 36 F3 A5",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		// The caller-suspension walk: copies a parking frame, then each caller
		// waiting on it, by calling itself once per level. `__cdecl
		// ProcInstance *(ExecutionContext *ec, ExecutionContext *child)`,
		// answering the outermost copy; every outside caller passes `child` =
		// 0. The head is the call into `clone_proc_context_snapshot` and the
		// hand-over of the not-suspended byte (`+0x70`) and the two callback
		// words to the copy. The call's displacement is wildcarded.
		name: "snapshot_proc_with_optional_callers",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 53 56 57 8B 7D 08 57 E8 ?? ?? ?? ?? 8B 1F 8B F0 8A 4F 70 83 C4 04 8B 56 18 \
			 88 4A 70 8B 4B 24 89 4E 24 8B 43 28 89 46 28 8B 45 0C C6 47 70 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		// The counter every new frame takes its id from (`ProcInstance+0x1C`),
		// which is also the id an `args` value carries. Two places mint one
		// with the same nineteen bytes: `call_proc_by_id` and the `Spawn` fork.
		// This is the fork's, because what follows it is the store into
		// `[esi+1Ch]` with no frame offset in it, where `call_proc_by_id`
		// stores through a compiler-picked `[ebp-78h]`. The window is load,
		// write back `old + 1`, and the `0xFFFF` skip. All three address
		// operands are this counter; the load is the first.
		name: "frame_argslist_id_counter",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? 8D 48 01 89 0D ?? ?? ?? ?? 3D FF FF 00 00 75 0A 8D 41 01 A3 ?? ?? ?? \
			 ?? 8B C1 56 89 46 1C",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// The float that turns a delay in deciseconds into ticks
		// (`1 / world.tick_lag`). Anchored on the `Spawn` handler's own
		// multiply: stack fix-up after `pop_value_to_float`, `mulss xmm0,
		// [abs]`, then the two pushes into `proc_fork_continuation`. The mulss
		// operand is the first base-less one; the second is
		// `current_execution_context`.
		name: "tick_lag_reciprocal",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"83 C4 08 F3 0F 59 05 ?? ?? ?? ?? 51 F3 0F 11 04 24 FF 35 ?? ?? ?? ?? E8",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// Head of BYOND's list of spare `ProcInstance` blocks, linked through
		// `+0x18`. Anchored on the push the `Spawn` fork makes after it ran the
		// body inline: `or byte [esi+4], 14h`, `exec_proc`, then load the head,
		// link it into the copy and store the copy as the new head. The load
		// is the first base-less operand.
		name: "proc_return_queue",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"80 4E 04 14 56 E8 ?? ?? ?? ?? A1 ?? ?? ?? ?? 83 C4 04 89 46 18 89 35 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// `exec_proc`'s last call before dispatch, the one place a woken frame
		// can be seen ready to continue. The whole 22-byte body: load the
		// `DungServer` singleton, call its vtable slot 0x80 with the name. Only
		// the singleton's address is wildcarded.
		name: "call_server_record_proc",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 0D ?? ?? ?? ?? FF 75 08 8B 01 FF 90 80 00 00 00 5D C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		// Set when a runtime error is on its way to a `try` in some frame
		// further up: `exec_proc`'s DMException catch handler, once the
		// ancestor walk finds a catch frame, stores 1 here and the exception
		// value beside it, then returns normally. The one write of 1 in the
		// image, where the 30 reads and 30 clears are near-identical throw
		// blocks. The `mov byte [abs], 1` is the first base-less operand -
		// `[edi+4]` and `[edi+8]` carry a base. The mask also matches once on
		// 1659; JIT_RANGE is the EC layout floor, not this mask's.
		name: "dm_exception_pending",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 47 04 8B 4F 08 C6 05 ?? ?? ?? ?? 01 A3 ?? ?? ?? ?? 89 0D ?? ?? ?? ?? B8 ?? ?? ?? \
			 ?? C3",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// The `u16` recursion budget, 200 in `.data` on 1687. `exec_proc`'s
		// entry decrements it and raises "Maximum recursion level reached" at 0
		// unless bit 2 of the VM flags (`world.loop_checks = 0`) is set - that
		// flags load is the `A1` right after. The only decrement in the image;
		// the other three writes are the exit increment and the +-50 around
		// spawn. The `add word [abs], 0FFFFh` is the first base-less operand.
		name: "call_depth_counter",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"66 83 05 ?? ?? ?? ?? FF A1 ?? ?? ?? ?? 75 ?? A8 02 75",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		// `world.maxx * maxy * maxz`. The turf arm of the atom-liveness check
		// is a bounds test against this and nothing else - no table, no slot
		// read - so a Linux reimplementation of `atom_exists` needs it. Windows
		// carries it only so the two implementations can be diffed against each
		// other.
		name: "map_cell_count",
		versions: MAP_CELL_COUNT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MAP_CELL_COUNT_SIG),
		hops: &[],
		// The `cmp eax, [abs]` is the only base-less operand in the body; the
		// two `[ebp+N]` reads before it are register-relative.
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "map_cell_count",
		versions: VersionRange {
			min: 1690,
			max: 1690,
		},
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MAP_CELL_COUNT_1690_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "hardcoded_proc_dispatch",
		versions: JIT_RANGE,
		// The prologue has 60+ matches, so this follows a unique caller
		// handshake. OffsetByCall requires the mask to begin on E8; ending on
		// the call reads the wrong displacement without an error.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 2C 8B F0 F6 45 0C 08 8B FA 74 ?? 80 7D ?? 02 74 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "resolve_proc_by_name",
		versions: JIT_RANGE,
		// The name lookup `call_datum_proc_by_name` makes first, followed out
		// of its call site. Its twin for the `Call` opcode makes the same call;
		// the leading `push 0` (exact) tells them apart, since the twin pushes
		// 1.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"6A 00 50 56 57 6A 00 FF 75 14 C6 45 ?? 00 53 E8 ?? ?? ?? ?? 83 C4 1C 89 45 ?? 84 DB",
		),
		hops: &[0],
		extract: Extract::Entry,
	},
	Recipe {
		name: "assoc_tree_sum",
		versions: VALUES_RANGE,
		// The zero accumulator and single-root walk distinguish sum from
		// product and dot.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 51 56 8B 75 08 C7 45 FC 00 00 00 00 85 F6 74 43 57 FF 76 0C FF 76 08 E8 ?? \
			 ?? ?? ?? D8 45 FC 8B 4E 14 8D 7E 14",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "assoc_tree_product",
		versions: VALUES_RANGE,
		// The 1.0 accumulator and numeric tag check distinguish product from
		// sum.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 51 F3 0F 10 05 ?? ?? ?? ?? 8B 45 08 F3 0F 11 45 FC 85 C0 74 4B 56 0F 1F 80 \
			 00 00 00 00 80 78 08 2A 75 0A F3 0F",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "assoc_tree_dot",
		versions: VALUES_RANGE,
		// Two null-checked roots distinguish the dot-product tree walk.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 51 56 8B 75 08 C7 45 FC 00 00 00 00 57 85 F6 0F 84 ?? ?? ?? ?? 8B 7D 0C 85 \
			 FF 0F 84 ?? ?? ?? ?? 8B 46 10 85 C0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "values_cut_under_incl",
		versions: VALUES_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, VALUES_CUT_UNDER_SIG),
		hops: &[0],
		extract: Extract::Entry,
	},
	Recipe {
		name: "values_cut_under_excl",
		versions: VALUES_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, VALUES_CUT_UNDER_SIG),
		hops: &[1],
		extract: Extract::Entry,
	},
	Recipe {
		name: "values_cut_over_incl",
		versions: VALUES_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, VALUES_CUT_OVER_SIG),
		hops: &[0],
		extract: Extract::Entry,
	},
	Recipe {
		name: "values_cut_over_excl",
		versions: VALUES_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, VALUES_CUT_OVER_SIG),
		hops: &[1],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_dist",
		versions: MOVEMENT_RANGE,
		// The `GetDist` opcode's whole implementation. Opens on the same-object
		// test (`cmp al, dl` then `cmp esi, edi`) that produces the -1, and the
		// `3C 56` right after is the vector-tag check - between them nothing
		// else in the binary looks like this. Wildcards are the frame size, the
		// two `ebp`-relative spills, and every branch and call displacement.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC ?? 8B 45 08 8B 55 10 89 45 ?? 89 55 ?? 56 8B 75 0C 57 8B 7D 14 3A C2 \
			 75 ?? 3B F7 0F 84 ?? ?? ?? ?? 3C 56 74 ?? 56 50 E8 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_dir",
		versions: MOVEMENT_RANGE,
		// The `GetDir` opcode's implementation. Both operands go through the
		// dir-specific loc resolver first, which is the pair of `E8`s here, and
		// the `cmp cl,1` / `cmp cl,56h` pair after them is the turf-or-vector
		// test that decides between the plain and pixel-bounds paths.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC ?? 56 57 FF 75 0C FF 75 08 E8 ?? ?? ?? ?? FF 75 14 89 45 ?? 8B FA FF \
			 75 10 E8 ?? ?? ?? ?? 8B 4D ?? 83 C4 10 89 45 ?? 8B F2 80 F9 01 74 ?? 80 F9 56 0F 85 \
			 ?? ?? ?? ?? 3C 01",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "resolve_map_loc_for_step",
		versions: MOVEMENT_RANGE,
		// Walks an atom's `loc` chain down to its map location. Two sibling
		// resolvers exist (`get_dir`'s and `get_dist`'s) and all three share
		// the same walk, so the mask pins this one on its unique *head*: the
		// tag-86 early-out that indexes the 20-byte vector table and the
		// `cmovge` that rejects a negative z. Neither sibling has it.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D 08 80 F9 56 75 ?? 8B 45 0C 3B 05 ?? ?? ?? ?? 73 ?? 8D 0C 80 A1 ?? ?? \
			 ?? ?? 8D 04 88 33 C9 66 39 48 04 0F 4D C8 85 C9 74 ?? 51 E8 ?? ?? ?? ?? 83 C4 04 5D \
			 C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "step_from_map_loc",
		versions: MOVEMENT_RANGE,
		// Takes an already-resolved map location plus a direction byte and
		// returns the neighboring turf, or null off the edge. The `3C 01` is
		// the turf-tag gate; the `24 08` / `24 04` mask run after the
		// coordinate read is the start of the WEST and EAST bit tests.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 45 08 83 EC ?? 3C 01 0F 85 ?? ?? ?? ?? 8D 4D ?? 51 FF 75 0C 50 E8 ?? ?? \
			 ?? ?? 83 C4 0C 84 C0 74 ?? 8B 55 10 32 C9 8A C2 24 08 3A C8 8A C2 53 1B C9 24 04 F7 \
			 D9",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "step_in_dir",
		versions: MOVEMENT_RANGE,
		// What `step(ref, dir, speed)` runs: thiscall that never reads `this`,
		// callee pops 16. It calls `Move()` by name, so it runs DM code and can
		// raise. The `6A 00 56 57 E8` is the pixel-movement check on `ref`, and
		// the `0F B6 C9 51 52 50 E8` after it is the dir byte going into
		// `step_from_map_loc`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC 0C 56 8B 75 0C 57 8B 7D 08 6A 00 56 57 E8 ?? ?? ?? ?? 83 C4 0C 84 C0 \
			 0F 85 ?? ?? ?? ?? 53 56 57 E8 ?? ?? ?? ?? 8B 4D 10 0F B6 C9 51 52 50 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "step_to",
		versions: MOVEMENT_RANGE,
		// What `step_to(ref, trg, min, speed)` runs: thiscall, callee pops 24.
		// Unlike step_in_dir it does read `this` - the pathfinder keeps its
		// shuffled direction order at `this+0x30` - so it has to get the
		// handler's own pointer. The `89 4D FC` is that `this` being saved just
		// before the pixel-movement check.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC 0C 53 8B 5D 0C 56 8B 75 08 57 6A 00 53 56 89 4D FC E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_ext_invoke",
		versions: JIT_RANGE,
		// `call_ext`'s whole DLL path on Windows: resolve the library+function
		// pair, stringify the arguments, call the native function, intern the
		// returned `char *`. MSVC kept it in one body, so a JIT needs only this
		// one call.
		//
		// The mask matches on both sides of 1689, which gave the function one
		// more argument (`bool *awaited`, last). A caller has to pick its
		// argument list by build: the 1688 list makes 1689 write through a
		// stray pointer. byond-re's function table has both.
		//
		// The SEH prologue is shared with half the file, so the identifying
		// tail is the empty-`DMString` construction that sets up the
		// error-message slot: `push 0` / `lea ecx, [ebp+msg]` straddling two
		// zeroed frame slots, one dword and one byte. Frame displacements and
		// the two data addresses are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC ?? 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 ?? 64 A3 00 00 00 00 6A 00 8D 4D ?? C7 45 ?? 00 00 00 00 C6 45 ?? 00 \
			 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "load_ext_make_ref",
		versions: JIT_RANGE,
		// `load_ext(library, "function")` - opcode 0x179. Resolves the pair the
		// same way `call_ext_invoke` does, then boxes the handle instead of
		// calling it: `Value __cdecl (Value library, Value function)`, result
		// in `edx:eax`.
		//
		// Same SEH-plus-empty-`DMString` shape as `call_ext_invoke` above,
		// which is exactly why the two masks have to be told apart on their
		// register saves: this one pushes `56 57` where `call_ext_invoke`
		// pushes `53 56 57`.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC ?? 56 57 A1 ?? ?? ?? ?? 33 \
			 C5 50 8D 45 ?? 64 A3 00 00 00 00 6A 00 8D 4D ?? C7 45 ?? 00 00 00 00 C6 45 ?? 00 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_ext_loaded_invoke",
		versions: JIT_RANGE,
		// `call_ext(handle)(args...)` - opcode 0x17A. Takes the tag-0x45 Value
		// that `load_ext_make_ref` produced plus the argument block:
		// `Value __cdecl (Value handle, Value *argv, int argc)`, result in
		// `edx:eax`, with `bool *awaited` added as a last argument from 1689.
		// The mask matches both, so a caller picks its argument list by
		// build. Raises "%s is not an external function" when the handle is
		// anything else.
		//
		// No SEH here, so the entry is its own mask: `push 45h` for the tag
		// check, the two lookup calls, and the `cmp [eax+8], 0Ch` payload-kind
		// gate.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC ?? 6A 45 FF 75 ?? FF 75 ?? E8 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 10 \
			 85 C0 74 ?? 83 78 08 0C 75 ?? FF 75 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_ref_table_lookup",
		versions: JIT_RANGE,
		// `void *__cdecl (unsigned id)` - the id-to-object table behind every
		// reference-style tag. Returns null when the id is out of range. dmeow
		// needs it to read a `load_ext` handle's calling convention before
		// invoking it.
		//
		// Its body is the stock bounds-check-and-index that a dozen other
		// tables share, so this anchors on its call site inside
		// `call_ext_loaded_invoke` instead - the `cmp [eax+8], 0Ch`
		// payload-kind gate and the first two argument pushes after it. It
		// stops there because 1689 pushes one more argument than 1688 does. A
		// call hop from `call_ext_loaded_invoke` would resolve the same
		// address, but the generated Python catalog has no call-hop concept, so
		// it would silently stop reaching IDA.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 10 85 C0 74 ?? 83 78 08 0C 75 ?? FF 75 ?? 8D 4D ?? FF 75 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// `Value __cdecl (unsigned string_id)`, result in `edx:eax` - text2path(),
	// and the lookup `call("/proc/foo")()` resolves its string through. Misses
	// come back null. Can only raise on out-of-memory, while caching a result.
	//
	// The mask is the prologue down to the `cmp id, 9Dh` special case and the
	// cache lookup after it. 1686 reordered the register saves, so each half of
	// the range gets its own; both match-count 1 on every local build.
	Recipe {
		name: "text_to_path",
		versions: VersionRange {
			min: 1659,
			max: 1685,
		},
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 51 53 8B 1D ?? ?? ?? ?? 56 8B 75 08 57 8B 3D ?? ?? ?? ?? 89 7D FC 81 FE ?? \
			 00 00 00 0F 84 ?? ?? ?? ?? 6A 06 56 E8 ?? ?? ?? ?? 52 50 FF 35 ?? ?? ?? ?? E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "text_to_path",
		versions: VersionRange {
			min: 1686,
			max: 1690,
		},
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 51 A1 ?? ?? ?? ?? 53 8B 1D ?? ?? ?? ?? 57 8B 7D 08 89 45 FC 81 FF ?? 00 00 \
			 00 0F 84 ?? ?? ?? ?? 6A 06 57 E8 ?? ?? ?? ?? 52 50 FF 35 ?? ?? ?? ?? E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "typesof_append_args",
		versions: JIT_RANGE,
		// `void __cdecl (Value *args, u16 n, u32 list_id)` - the body of
		// `typesof()`, called once from the opcode handler. Can raise on
		// out-of-memory and on a bad list id, never runs DM code.
		//
		// The mask is the prologue down to the first compare. Match-counts 1 on
		// every local build from 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 66 8B 45 0C 33 C9 83 EC ?? 66 3B C8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "matrix_builtin",
		versions: JIT_RANGE,
		// `Value __cdecl (Value *args, u32 n, bool drop_ref)` - `matrix(...)`
		// and the matrix operators. `MatrixNew` (0x12A) passes 0, so the result
		// arrives owned. Raises on a bad shape or operation, and a new matrix
		// runs `/matrix`'s var init proc, so it can run DM code. Value back in
		// `edx:eax`.
		//
		// The call site is no anchor: the `Database` handler next to
		// `MatrixNew` has the same bytes around its call. The prologue is the
		// xorps / `args` load / `n` load run after the cookie. Match-counts 1
		// on every local build from 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC ?? A1 ?? ?? ?? ?? 33 C5 89 45 FC 8B 45 0C 0F 57 C9 56 8B 75 08 57 33 \
			 FF",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "output_to_target",
		versions: JIT_RANGE,
		// `void __cdecl (Value target, Value control, Value text, bool
		// skip_operator)` - what `target << value`, `target << "text [x]"` and
		// `target << output(text, control)` all call (0x03, 0x04, 0x10B), each
		// with a 0 flag. `control` comes before `text` here, the reverse of the
		// stack order the `WinOutput` handler pops them in. Borrows all three
		// Values. Runs the target's `operator<<` first when the world defines
		// one, so it can run DM code; also raises on a bad savefile or file
		// target and on a value tag it cannot send.
		//
		// The mask is the SEH prologue down to the flag test, with only the
		// cookie address and handler wildcarded. Match-counts 1 on every local
		// build from 1669. The string `"bad output"` is a second anchor if it
		// ever stops: only this function refers to it.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 81 EC 40 02 00 00 A1 ?? ?? ?? ?? \
			 33 C5 89 45 F0 56 57 50 8D 45 F4 64 A3 00 00 00 00 80 7D 20 00 8B 45 10 8B 7D 14 8B \
			 4D 18 8B 75 1C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// The bodies of `list2params()`, `params2list()`, `html_encode()` and
	// `html_decode()` - opcodes 0xB7, 0xB8, 0xBE, 0xBF. All plain cdecl with
	// the `Value` back in `edx:eax`. All four can raise, and all but
	// `params2list` turn a non-text value into text through `format_text`,
	// which can run a datum's `operator""()`. byond-re's function table has
	// each one's reference rules.
	Recipe {
		name: "list2params_impl",
		versions: JIT_RANGE,
		// `Value (u32 tag, u32 data)`. The mask is the exception-frame prologue
		// with its handler and cookie addresses wildcarded, down to the two
		// argument pushes. Match-counts 1 on every local build from 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 81 EC 80 00 00 00 53 56 57 A1 ?? \
			 ?? ?? ?? 33 C5 50 8D 45 F4 64 A3 00 00 00 00 8D 4D D4 E8 ?? ?? ?? ?? FF 75 0C 8D 85 \
			 74 FF FF FF C7 45 FC 00 00 00 00 FF 75 08 33 F6",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "params2list_impl",
		versions: JIT_RANGE,
		// `Value (const char *text)`. Same prologue, down to `create_list(0)`
		// and the `make_typed_value(id, 0x0F)` after it. Match-counts 1 on
		// every local build from 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC 20 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 F4 64 A3 00 00 00 00 6A 00 E8 ?? ?? ?? ?? 6A 0F 50 89 45 E8 E8 ?? ?? \
			 ?? ?? 83 C4 0C 89 45 E4 8D 4D D4 89 55 E0 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "html_encode_impl",
		versions: JIT_RANGE,
		// `Value (u32 tag, u32 data)`. `url_encode()`'s body is a twin for the
		// first 69 bytes, so the mask runs on to the three pushes that are
		// `AddHtmlEncoded`'s `-1, true, true`. Match-counts 1 on every local
		// build from 1659; cut it at the second `E8` and it counts 2.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC 14 56 57 A1 ?? ?? ?? ?? 33 \
			 C5 50 8D 45 F4 64 A3 00 00 00 00 8D 4D E0 E8 ?? ?? ?? ?? 8B 45 08 C7 45 FC 00 00 00 \
			 00 3C 06 74 ?? FF 75 0C 50 E8 ?? ?? ?? ?? 83 C4 08 EB ?? 6A 06 FF 75 0C 50 E8 ?? ?? \
			 ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 10 8B 00 6A 01 6A 01 6A FF 50",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "html_decode_impl",
		versions: JIT_RANGE,
		// `Value (u32 tag, u32 data)`. 47 bytes with no frame, so the mask is
		// the whole function: four calls and a `ret`. Match-counts 1 on every
		// local build from 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A 06 6A FF FF 75 0C FF 75 08 E8 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 0C 50 \
			 E8 ?? ?? ?? ?? 83 C4 08 50 E8 ?? ?? ?? ?? 83 C4 08 5D C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// What `animate()` and its no-changes form hand every step to. The parser
	// that feeds it is inlined on Linux, so dmeow rebuilds the parser rather
	// than calling it; byond-re's opcode notes have the argument rules.
	Recipe {
		name: "animate_add_step",
		versions: JIT_RANGE,
		// Twelve stack dwords, plain cdecl, answers a bool nobody reads. The
		// `NullAnimate` handler is the one caller that pushes ten literal
		// zeros, so this follows its call: the `add esp, 30h` and the two
		// pushes of the null constant that come back. Match-counts 1 on every
		// local build from 1659.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 30 FF 35 ?? ?? ?? ?? FF 35 ?? ?? ?? ?? E9",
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
			SignatureTreatment::OffsetByInt(2),
			"53 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? FF B5 ?? ?? FF FF FF B5 ?? ?? FF FF E8 ?? ?? ?? ?? \
			 83 C4 10 D9 1C 24 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "format_text",
		versions: JIT_RANGE,
		// The string-interpolation formatter behind opcode 0x02: `const char *`
		// pattern, the embedded Values, their count; returns a borrowed `char
		// *`. Its prologue is the stock SEH setup, so this follows the call
		// from inside the Format handler. The call, `intern_c_string(result,
		// -1)` and `make_typed_value(id, 6)` alone match twice - OutputFormat
		// (0x04) is a compiled twin - and the Format one is the arm that spills
		// the result into the frame (`89 85` / `89 95`) instead of pushing a
		// frame address.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 0C 6A FF 50 E8 ?? ?? ?? ?? 83 C4 08 6A 06 50 E8 ?? ?? ?? ?? 83 \
			 C4 08 89 85 ?? ?? FF FF 89 95",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_atom_loc",
		versions: JIT_RANGE,
		// An atom's `loc` as a Value, behind the atom arms of the `IsIn`
		// switch. Third member of the `atom_exists` / `value_is_type` prologue
		// family below - same `movzx`/`dec`/`cmp`/jump-table shape - so the
		// identifying bytes are the `55h` gate, the near `ja` the other two do
		// short, and the `push 4` that starts the turf arm right after the
		// table.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D 08 0F B6 C1 48 83 F8 55 0F 87 ?? ?? ?? ?? 0F B6 80 ?? ?? ?? ?? FF 24 \
			 85 ?? ?? ?? ?? 6A 04",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_world_tick_usage",
		versions: JIT_RANGE,
		// `world.tick_usage`. `TimeLib::Ticks()` minus the u64
		// `tick_start_ticks` (`sub`/`mov`/`sbb` against two adjacent globals)
		// right after a one-slot frame; the generic `push ebp` opener alone
		// matches everywhere.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 51 E8 ?? ?? ?? ?? 2B 05 ?? ?? ?? ?? 8B C8 1B 15 ?? ?? ?? ?? E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "time2text",
		versions: JIT_RANGE,
		// The body behind both time opcodes - `Time2Text` (0xC0) passes argc 2,
		// `Time2TextTZ` (0x15D) passes the count off the bytecode. `Value
		// (Value *args, int argc)` cdecl, Value in `edx:eax`.
		//
		// The SEH prologue is shared with half the file, so the identifying
		// part is what follows it: `cmp [ebp+argc], 1` / `jge` straight into a
		// pair of adjacent global loads (`A1` then `8B 15`), which is the "no
		// timestamp given, read the clock" arm. Frame size, frame displacement
		// and the jump displacement are wildcarded; the two data addresses are
		// as well.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC ?? 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 ?? 64 A3 00 00 00 00 83 7D 0C 01 7D ?? A1 ?? ?? ?? ?? 8B 15",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "fexists",
		versions: JIT_RANGE,
		// The whole body behind `FExists` (0xF7), and `exec_proc` is its only
		// caller. `Value (u32 tag, u32 data)` cdecl, Value in `edx:eax`.
		//
		// The SEH prologue on its own is shared with half the binary, so the
		// identifying tail is the tag pair: `cmp al, 6` / `je` / `cmp al,
		// 0x27`, the String-or-File gate every other tag short-circuits past.
		// The wildcards are the scope-table pointer, the stack-cookie global
		// and the `StringEditor` ctor displacement. Frame size (`83 EC 18`) and
		// the two frame displacements (`F4`, `F0`) are left concrete on purpose
		// - they are byte-identical on all ten local builds and they are what
		// keeps this out of the prologue family.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC 18 56 57 A1 ?? ?? ?? ?? 33 \
			 C5 50 8D 45 F4 64 A3 00 00 00 00 8D 4D F0 E8 ?? ?? ?? ?? 8A 45 08 C7 45 FC 00 00 00 \
			 00 3C 06 74 08 3C 27",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "locate_turf_at_xyz",
		versions: JIT_RANGE,
		// The body behind `LocatePos` (0x5A) - `locate(x, y, z)`. Plain cdecl
		// `(u16 x, u16 y, u16 z)` with the Value back in `edx:eax`; the caller
		// has already clamped and decremented each coordinate.
		//
		// The mask is the whole bounds ladder, which is what makes it unique:
		// three `movsx` loads of world_maxx/maxy/maxz interleaved with `movzx`
		// reads of the three stack arguments and a `jge` each, then the
		// `imul`/`add` pair that folds them into a cell index. The three global
		// addresses and the three jump displacements are wildcarded; the stack
		// displacements are not, since they are what says which argument is
		// which.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, LOCATE_TURF_AT_XYZ_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		// `world.maxx`, an i16: the first `movsx` of `locate_turf_at_xyz`. That
		// mask has three base-less operands, in the order maxx, maxy, maxz, so
		// abs-mem 0 is this and abs-mem 1 is `world_maxy`.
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
		// The whole of one-argument `locate(X)`, behind `LocateRef` (0x5B).
		// Plain cdecl `(u32 tag, u32 data)` with the Value back in `edx:eax`.
		//
		// Switches on the operand tag and answers null for anything it does not
		// recognize; the tags it does are 6 (a `\ref` or `tag` text), 8/9/10/11
		// (mob/obj/turf/area, each a linear scan of that instance table) and
		// 0x3F (image). The area arm is the one that matters to a caller: it
		// creates the area when the scan misses, which runs DM code.
		//
		// The mask is that dispatch: `movzx`/`add -6`/`cmp 0x39`/`ja` into the
		// index-table load and the jump, then the first arm's `push 8`. The two
		// table addresses, the jump displacement and the call are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D 08 53 0F B6 C1 83 C0 FA 56 57 83 F8 39 0F 87 ?? ?? ?? ?? 0F B6 80 ?? \
			 ?? ?? ?? FF 24 85 ?? ?? ?? ?? 6A 08 FF 75 0C 51 E8 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "locate_type_in_container",
		versions: JIT_RANGE,
		// `locate(T) in C`, behind `LocateType` (0x97). Plain cdecl
		// `(u32 type_tag, u32 type_data, u32 cont_tag, u32 cont_data)` with the
		// Value back in `edx:eax`.
		//
		// A World container (tag 0x0E) tail-calls `locate_one_arg`, which is
		// the only way the area-creating arm is reachable from here. Every
		// other container is iterated and each element compared, which cannot
		// raise.
		//
		// The mask is the type-tag switch that picks the iteration filter -
		// `movzx`/`add -8`/`cmp 3`/`ja` into the jump table - plus the mob
		// arm's `mov esi, 1` and the obj arm's first call. Table address, both
		// jump displacements and the call are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D 08 83 EC 34 8B 45 0C 0F B6 D1 83 C2 F8 53 56 83 FA 03 77 ?? FF 24 95 \
			 ?? ?? ?? ?? BE 01 00 00 00 EB ?? 50 E8 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "obj_type_is_subpath",
		versions: JIT_RANGE,
		// The subpath test behind `IsSubPath` (0xF6) - two-argument
		// `ispath(Val, Type)`. Plain cdecl
		// `(u32 cand_tag, u32 cand_data, u32 want_tag, u32 want_data)`
		// returning a bool in `al`. Cannot raise.
		//
		// Maps *both* sides through `value_get_type_index`, so an instance
		// works as either argument, then answers whether the candidate's type
		// index falls inside the wanted type's [start, end) range.
		//
		// The mask is the two mapping calls and the tag gate that follows them:
		// the argument pushes say which pair goes first, which is the part that
		// silently answers backwards if it is wrong. Both call displacements,
		// the jump and the table address are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 53 56 FF 75 0C FF 75 08 E8 ?? ?? ?? ?? FF 75 14 8B D8 8B F2 FF 75 10 E8 ?? \
			 ?? ?? ?? 0F B6 C8 83 C4 10 83 C1 F8 83 F9 51 77 ?? 0F B6 89 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "json_encode_value",
		versions: JIT_RANGE,
		// The whole of `json_encode(v)` and `json_encode(v, flags)` - opcodes
		// 0x138 and 0x167 both call nothing else. Plain cdecl
		// `(u32 tag, u32 data, char flags)` with the interned String back in
		// `edx:eax`. Raises on a cycle under flag bit 1, so it is reached
		// through an auxtools shim rather than a plain pointer.
		//
		// The mask is the SEH prologue plus the two `StringEditor` constructor
		// calls that build the 48-byte frame - output at `ebp-0x3c`, the
		// pretty-print indent at `ebp-0x28` - ending on the `mov al,
		// [ebp+0x10]` that reads the flags byte. The SEH scope table, the
		// cookie, and both constructor displacements are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC 30 56 57 A1 ?? ?? ?? ?? 33 \
			 C5 50 8D 45 F4 64 A3 00 00 00 00 8D 4D C4 E8 ?? ?? ?? ?? 8D 4D D8 C7 45 FC 00 00 00 \
			 00 E8 ?? ?? ?? ?? 8A 45 10",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "json_decode_text",
		versions: JIT_RANGE,
		// The whole of `json_decode(s)` and `json_decode(s, flags)` - opcodes
		// 0x139 and 0x168. Plain cdecl `(const char *text, int flags)` with the
		// Value back in `edx:eax`. Raises on a parse failure, so it goes
		// through a shim too.
		//
		// The mask is the 10-byte parser state going up - cursor at `ebp-0x14`,
		// flags byte at `ebp-0xc`, in-key byte at `ebp-0xb` - the
		// `json_parse_value` call, and the cursor check after it that makes
		// trailing text a silent null rather than an error. Both call
		// displacements and both short jumps are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC 14 8A 45 0C 8D 4D EC 56 8B 75 08 88 45 F4 8D 45 F8 6A 00 50 C6 45 F5 \
			 00 89 75 EC E8 ?? ?? ?? ?? 84 C0 74 ?? 8B 45 EC 80 38 00 74 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "world_time",
		versions: JIT_RANGE,
		// `world.time`, straight off `get_effective_world_time`'s taken branch:
		// the `in_server_tick` check is the first abs-mem operand, so the load
		// world.time reads is the second. Its own tail (`movss [ebp-4],xmm0`
		// through `ret`) is shared with the untaken branch's world_time_next
		// load, so the mask starts at the function's `push ebp` to stay unique.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 51 80 3D ?? ?? ?? ?? 00 74 14 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 45 FC D9 45 \
			 FC 8B E5 5D C3",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "var_block_generation_counter",
		versions: JIT_RANGE,
		// The global `u16` every VarBlock write stamps into the block's `+8`
		// and then bumps. Read off the stamp inside `set_instance_var`: load
		// the counter, store it to `[ebx+8]`, `inc ax`, store it back, then the
		// jump to the store of the value itself.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"66 A1 ?? ?? ?? ?? 66 89 43 08 66 40 66 A3 ?? ?? ?? ?? E9",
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
			"55 8B EC 8B 45 08 3B 05 ?? ?? ?? ?? 72 04 33 C0 5D C3 C1 E0 04 03 05 ?? ?? ?? ?? 5D \
			 C3",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "mtrand_rand_float",
		versions: JIT_RANGE,
		// `MTRand::RandFloat`, a thiscall returning `f32` in `[0, 1)` that
		// cannot raise. Exported, so no byte mask is needed.
		anchor: Anchor::Export(c"?RandFloat@MTRand@@QAEMXZ"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "mtrand_rand",
		versions: JIT_RANGE,
		// `MTRand::Rand`, a thiscall returning the raw `u32`. `pick()` with
		// written out options keeps its low 16 bits. Exported, and cannot
		// raise.
		anchor: Anchor::Export(c"?Rand@MTRand@@QAEKXZ"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "mtrand_rand_double",
		versions: JIT_RANGE,
		// `MTRand::RandDouble`, a thiscall returning `f64` in `[0, 1)`.
		// `pick(L)` scales it by the list length. Exported, and cannot raise.
		anchor: Anchor::Export(c"?RandDouble@MTRand@@QAENXZ"),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "global_mtrand",
		versions: JIT_RANGE,
		// The generator `rand()`, `prob()` and `rand_seed()` all share, read as
		// the `mov ecx, imm32` that precedes the `RandFloat` call in the
		// `RandRange` handler. `rand_seed`'s handler loads the same address,
		// which is what the expectation rows are taken from.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByInt(4),
			"83 C4 04 B9 ?? ?? ?? ?? 8B F0 E8 ?? ?? ?? ?? D9 9D ?? ?? ?? ?? F3 0F 10 85 ?? ?? ?? \
			 ?? F3 0F 59 85",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// The builders behind `for(x in view/range/block(...))`, IterLoad kinds 7,
	// 8, 13-19. exec_proc lays those cases out back to back - 19, 7, 8, 13, 14,
	// 15, 16, 17, 18 - so one anchor on the end of the kind-19 case reaches all
	// nine: its `block_list_build` call, then per view-family case one
	// `pop_view_center_and_dist` call and one builder call. The `add esp, 18h`
	// after the block call is what no view-family case has. Order checked on
	// every local build, 1659-1690.
	//
	// The eight view-family builders are one-line cdecl wrappers,
	// `void (Value center, Value **array, u32 *capacity, u32 *length, int
	// width, int height, u32 filter)`; their bytes are near-identical, which is
	// why they are reached by call order rather than their own masks.
	Recipe {
		name: "block_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::OffsetByCall, ITER_LOOP_BUILDERS_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "view_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ITER_LOOP_BUILDERS_SIG),
		hops: &[2],
		extract: Extract::Entry,
	},
	Recipe {
		name: "oview_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ITER_LOOP_BUILDERS_SIG),
		hops: &[4],
		extract: Extract::Entry,
	},
	Recipe {
		name: "range_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ITER_LOOP_BUILDERS_SIG),
		hops: &[6],
		extract: Extract::Entry,
	},
	Recipe {
		name: "orange_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ITER_LOOP_BUILDERS_SIG),
		hops: &[8],
		extract: Extract::Entry,
	},
	Recipe {
		name: "viewers_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ITER_LOOP_BUILDERS_SIG),
		hops: &[10],
		extract: Extract::Entry,
	},
	Recipe {
		name: "oviewers_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ITER_LOOP_BUILDERS_SIG),
		hops: &[12],
		extract: Extract::Entry,
	},
	Recipe {
		name: "hearers_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ITER_LOOP_BUILDERS_SIG),
		hops: &[14],
		extract: Extract::Entry,
	},
	Recipe {
		name: "ohearers_list_build",
		versions: ITER_LOOP_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ITER_LOOP_BUILDERS_SIG),
		hops: &[16],
		extract: Extract::Entry,
	},
	Recipe {
		name: "filter_handle_table",
		// The table a tag 0x53 filter handle indexes: an array of pointers to
		// 20-byte records. The mask is the realloc that grows it inside
		// filter_handle_new; operands are count=0, count=1, table=2.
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

// None of the nine touch the ExecutionContext, so they are not floored at 1669.
const ITER_LOOP_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1690,
};

// The tail of IterLoad's kind-19 case (`call block_list_build; mov edi, ec;
// add esp, 18h; inc word [edi+14h]; jmp`) and the start of kind 7's. Frame
// offsets are wildcarded.
const ITER_LOOP_BUILDERS_SIG: &str = "E8 ?? ?? ?? ?? 8B 3D ?? ?? ?? ?? 83 C4 18 66 FF 47 14 E9 ?? \
                                      ?? ?? ?? 8D 85 ?? ?? ?? ?? 50 8D 85 ?? ?? ?? ?? 50 8D 85 ?? \
                                      ?? ?? ?? 50 E8";

// Each operator has container and single-value helpers. Their paired spacing is
// fixed across checked builds and acts as an identity check.
const LIST_OPS_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1690,
};

/// List-operator helpers. Chain after [`CATALOG`].
///
/// Consumers keep these optional so one missing helper only disables its
/// operator instead of the whole JIT.
pub const LIST_OPS_CATALOG: &[Recipe] = &[
	Recipe {
		name: "value_is_list",
		versions: LIST_OPS_RANGE,
		// This is islist(), not a simple tag check. The tag-range gate makes
		// the common SEH prologue unique; frame-related values are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC ?? 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 F4 64 A3 00 00 00 00 89 65 ?? 8B 45 08 0F B6 C0 83 C0 F1 83 F8 46",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_append_all",
		versions: LIST_OPS_RANGE,
		// The mask extends past the shared stack-realigning prologue to the
		// operand tag comparison that distinguishes this helper from exec_proc.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"53 8B DC 83 EC 08 83 E4 F8 83 C4 04 55 8B 6B 04 89 6C 24 04 8B EC 6A FF 68 ?? ?? ?? \
			 ?? 64 A1 00 00 00 00 50 51 53 83 EC ?? 56 57 A1 ?? ?? ?? ?? 33 C5 50 8D 45 F4 64 A3 \
			 00 00 00 00 89 65 ?? 8B 43 08 8B 4B 10 3A C1",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_intersect",
		versions: LIST_OPS_RANGE,
		// The opening comparison distinguishes intersect from the otherwise
		// similar union and symmetric-difference helpers.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC ?? 53 8B 5D 08 56 57 3A 5D 10 0F 85 ?? ?? ?? ?? 80 FB 55 0F 85 ?? ?? \
			 ?? ?? FF 75 0C E8 ?? ?? ?? ?? 8B F8 83 C4 04 85 FF 75 ?? 68 ?? ?? ?? ?? E8 ?? ?? ?? \
			 ?? 83 C4 04 FF 75 14 E8 ?? ?? ?? ?? 8B F0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_keep_one",
		versions: LIST_OPS_RANGE,
		// The argument push before the tag comparison distinguishes this helper
		// from list_intersect, which stays 0x220 away across checked builds.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC ?? 53 8B 5D 08 56 57 FF 75 0C 80 FB 55 74 ?? 53 33 FF E8 ?? ?? ?? ?? \
			 8B F0 83 C4 08 85 F6 74 ?? 56 FF 75 0C 53 E8 ?? ?? ?? ?? 83 C4 0C 3A 45 10 75 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_union",
		versions: LIST_OPS_RANGE,
		// The rhs load before stack allocation distinguishes this container
		// helper.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 45 10 83 EC ?? 53 8B 5D 08 56 57 3A D8 0F 85 ?? ?? ?? ?? 80 FB 55 0F 85 \
			 ?? ?? ?? ?? FF 75 0C E8 ?? ?? ?? ?? 8B D8 83 C4 04 85 DB 75 ?? 68 ?? ?? ?? ?? E8 ?? \
			 ?? ?? ?? 83 C4 04 FF 75 14 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_add_unique",
		versions: LIST_OPS_RANGE,
		// No stack frame, and the 0x0F tag comparison distinguishes
		// list_toggle.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 53 8B 5D 08 56 57 80 FB 0F 0F 84 ?? ?? ?? ?? 80 FB 55 74 ?? 8B 75 14 8B 7D \
			 10 6A 00 6A 01 56 57 FF 75 0C 53 E8 ?? ?? ?? ?? 83 C4 18 85 C0 0F 85 ?? ?? ?? ?? 56 \
			 57 FF 75 0C 53 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_symdiff",
		versions: LIST_OPS_RANGE,
		// Its AL/BL comparisons distinguish this from list_intersect.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 51 8B 45 08 53 8B 5D 10 56 57 3A C3 0F 85 ?? ?? ?? ?? 3C 55 0F 85 ?? ?? ?? \
			 ?? FF 75 0C E8 ?? ?? ?? ?? 8B D8 83 C4 04 85 DB 75 ?? 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? \
			 83 C4 04 FF 75 14 E8 ?? ?? ?? ?? 8B F0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_toggle",
		versions: LIST_OPS_RANGE,
		// The index + 1 before a one-element cut makes this mask unique.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 51 53 8B 5D 08 56 57 80 FB 55 74 ?? 8B 7D 14 8B 75 0C 6A 00 6A 01 57 FF 75 \
			 10 56 53 E8 ?? ?? ?? ?? 83 C4 18 85 C0 74 ?? 8D 48 01 51 50 56 53 E8 ?? ?? ?? ?? 83 \
			 C4 10 5F 5E 5B 8B E5 5D C3",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_cut",
		versions: LIST_OPS_RANGE,
		// `L.Cut(start, end)`, `void (u8 tag, u32 data, u32 start, u32 end)`.
		// the 85-case tag switch (`dec eax; cmp eax, 54h`) then the /list arm's
		// `lea ebx, [esi-1]` (start - 1). raises "list index out of bounds"
		// before touching anything, so callers check the range first.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC ?? 53 8B 5D 08 0F B6 C3 56 8B 75 10 48 57 83 F8 54 0F 87 ?? ?? ?? ?? \
			 0F B6 80 ?? ?? ?? ?? FF 24 85 ?? ?? ?? ?? FF 75 0C E8 ?? ?? ?? ?? 83 C4 04 89 45 ?? \
			 85 C0 0F 84 ?? ?? ?? ?? 8B 78 0C 8D 5E FF",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_insert",
		versions: LIST_OPS_RANGE,
		// `L.Insert(index, items...)`, `u32 (u8 tag, u32 data, u32 index, Value
		// *items, u32 count)`, returning the index after the block. the
		// zero-count early return of `index` is the head nothing else has.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC ?? 53 8B 5D 18 85 DB 75 08 8B 45 10 5B 8B E5 5D C3 8B 4D 08 0F B6 C1 \
			 83 C0 F1 56 57 83 F8 46 0F 87 ?? ?? ?? ?? 0F B6 80 ?? ?? ?? ?? FF 24 85 ?? ?? ?? ?? \
			 6A 0F FF 75 0C 51 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_remove_all_item",
		versions: LIST_OPS_RANGE,
		// One item of `L.RemoveAll(...)`, `int (u8 tag, u32 data, u8 item_tag,
		// u32 item_data)`, returning how many copies went. same 85-case switch
		// head as list_cut; the `xor edi, edi` count init and `xor ebx, ebx`
		// scan index tell them apart.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC ?? 53 8B 5D 08 56 0F B6 C3 57 48 33 FF 83 F8 54 0F 87 ?? ?? ?? ?? 0F \
			 B6 80 ?? ?? ?? ?? 8B 4D 10 FF 24 85 ?? ?? ?? ?? FF 75 0C E8 ?? ?? ?? ?? 83 C4 04 89 \
			 45 ?? 85 C0 0F 84 ?? ?? ?? ?? 8B 48 0C 33 DB",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "list_join",
		versions: LIST_OPS_RANGE,
		// `L.Join(glue, start, end)` and jointext(), `Value (u8 tag, u32 data,
		// u16 glue_id, int start, int end)` in edx:eax. SEH prologue, then the
		// glue's string-table lookup handed straight to a StringEditor.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC ?? 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 F4 64 A3 00 00 00 00 FF 75 10 E8 ?? ?? ?? ?? 83 C4 04 8D 4D ?? 8B D8 \
			 89 5D ?? E8 ?? ?? ?? ?? C7 45 FC 00 00 00 00 85 DB",
		),
		hops: &[],
		extract: Extract::Entry,
	},
];

const TRACY_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1690,
};

/// byond_tracy's hook targets. `exec_proc` lives in [`JIT_CATALOG`].
pub const TRACY_CATALOG: &[Recipe] = &[
	Recipe {
		name: "server_tick",
		versions: TRACY_RANGE,
		// The early-out when no world is loaded, then the Ticks() pair, gets
		// this to one match. Globals and call targets are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC 10 83 3D ?? ?? ?? ?? 00 75 06 33 C0 8B E5 5D C3 53 56 57 E8 ?? ?? ?? \
			 ?? A3 ?? ?? ?? ?? 89 15 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 3D ?? ?? ?? ?? 00 8B D8 8B C2 \
			 8B CB 8B F0 89 45 FC",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "send_maps",
		versions: TRACY_RANGE,
		// SEH prologue plus the thread-local client slot load. The frame size
		// is wildcarded along with the handler and globals.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 81 EC ?? ?? ?? ?? A1 ?? ?? ?? ?? \
			 33 C5 89 45 F0 53 56 57 50 8D 45 F4 64 A3 00 00 00 00 64 A1 2C 00 00 00 8B 0D ?? ?? \
			 ?? ?? 8B 34 88 8B BE 08",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "scan_mem",
		versions: TRACY_RANGE,
		// BYOND's ScanMem: the walker over globals, var blocks and lists that
		// does nearly all of a hard delete's work. erase_ref calls it with flag
		// 8.
		anchor: Anchor::From("erase_ref"),
		hops: &[11],
		extract: Extract::Entry,
	},
];

// islist uses value_is_list in LIST_OPS_CATALOG. The other atom predicates use
// atom_exists. byond-re's function table has the predicate map.
pub const TYPE_PREDICATE_CATALOG: &[Recipe] = &[
	Recipe {
		name: "atom_exists",
		versions: VersionRange {
			min: 1659,
			max: 1690,
		},
		// Returns the liveness result in AL only; the rest of EAX is
		// unspecified. The unsigned gate handles tags outside 1..=4. Branch and
		// jump-table addresses are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D 08 0F B6 C1 48 83 F8 03 77 ?? FF 24 85 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_is_type",
		versions: VersionRange {
			min: 1659,
			max: 1690,
		},
		// `istype`'s value-tag filter, which forwards accepted tags to the
		// descendant test. Same prologue shape as `atom_exists` above, so the
		// `cmp eax, 57h` is what tells the two apart. Both compare after a
		// `dec eax`, so the gate is on `tag - 1`: tags outside 1..=88 here,
		// outside 1..=4 for the liveness check. The two jump-table addresses,
		// the class-byte table address and the branch distance are wildcarded.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D 08 0F B6 C1 48 83 F8 57 77 ?? 0F B6 80 ?? ?? ?? ?? FF 24 85 ?? ?? ?? \
			 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_is_icon",
		versions: VersionRange {
			min: 1659,
			max: 1690,
		},
		// `isicon`'s predicate, behind opcode 0x28. The compares after the
		// prologue are the resource (0x0C), datum (0x21) and tag 0x45 arms;
		// only the branch distances are wildcarded. Answers in edx:eax with a
		// Number, but only the low byte of the tag is real.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 51 8A 45 08 56 57 3C 0C 74 ?? 3C 21 74 ?? 3C 45 0F 85",
		),
		hops: &[],
		extract: Extract::Entry,
	},
];

// These masks were rechecked for uniqueness because auxtools accepted the first
// match. Call-following and operand-extracting entries have independent checks.
const AUXTOOLS_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1690,
};
const TO_STRING_LEGACY_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1685,
};
const TO_STRING_1686_RANGE: VersionRange = VersionRange {
	min: 1686,
	max: 1690,
};

// Shared with the table recipes because these names refer to the same
// accessors.
const PROCDEF_ACCESSOR_SIG: &str =
	"55 8B EC 8B 45 08 3B 05 ?? ?? ?? ?? 72 04 33 C0 5D C3 6B C0 2C 03 05";
const STRING_ACCESSOR_SIG: &str =
	"55 8B EC 8B 4D 08 3B 0D ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? 8B 04 88 85 C0 0F 85";

/// byond-speedups' targets on Windows.
pub const SPEEDUPS_CATALOG: &[Recipe] = &[Recipe {
	name: "pathfind_step_dir",
	versions: MOVEMENT_RANGE,
	// Built-in pathfinder behind `step_to`, `get_step_to`, `get_steps_to` and
	// `walk_to`: thiscall, callee pops 28 (`this` in ecx, then ref, trg, min,
	// speed, out_dirs). Matches `step_to`'s second call on every build.
	anchor: Anchor::Signature(
		SignatureTreatment::NoOffset,
		"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 81 EC ?? ?? 00 00 A1 ?? ?? ?? ?? 33 \
		 C5 89 45 F0 56 57 50 8D 45 F4 64 A3 00 00 00 00 89 8D ?? ?? ?? ?? 8B 75 20 89 B5 ?? ?? \
		 ?? ?? C6 85 ?? ?? ?? ?? 00",
	),
	hops: &[],
	extract: Extract::Entry,
}];

/// auxtools recipes. Chain after [`CATALOG`].
pub const AUXTOOLS_CATALOG: &[Recipe] = &[
	Recipe {
		name: "get_proc_array_entry",
		versions: AUXTOOLS_RANGE,
		// The 44-byte stride distinguishes the procdef accessor.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, PROCDEF_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_string_table_entry",
		versions: AUXTOOLS_RANGE,
		// The branch distance varies, so the mask wildcards it and uses a
		// longer tail.
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, STRING_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_string_id",
		versions: AUXTOOLS_RANGE,
		// `mkstr`, where string interning goes in.
		// byond-re's function table has it at 0x1EE180 on 1669 Windows
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 45 ?? 83 EC ?? 53 56 8B 35 ?? ?? ?? ?? 57 85 C0 75 ?? 68 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_proc_by_id",
		versions: AUXTOOLS_RANGE,
		// Frame size is wildcarded because it is compiler-selected.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 81 EC ?? ?? ?? ?? A1 ?? ?? ?? ?? 33 C5 89 45 ?? 8B 55 ?? 8B 45 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_datum_proc_by_name",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC ?? 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 F4 64 A3 00 00 00 00 8B 75 1C 8D 45 F3 8B 7D 18 8B 5D 10 6A 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_variable",
		versions: AUXTOOLS_RANGE,
		// The 0x0C frame size is required for uniqueness. A changed frame must
		// fail as NotFound rather than match one of several common SEH
		// prologues.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 ?? ?? ?? ?? 50 83 EC 0C 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 ?? 64 A3 ?? ?? ?? ?? 8B 5D ?? 8B 75 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_variable",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 ?? ?? ?? ?? 50 83 EC 24 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 ?? 64 A3 ?? ?? ?? ?? 8B 4D ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "inc_ref_count",
		versions: AUXTOOLS_RANGE,
		// no prologue worth masking, so anchor on a call site and follow it
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? FF ?? ?? FF ?? ?? E8 ?? ?? ?? ?? 8D ?? ?? 56 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "dec_ref_count",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 0C 81 FF FF FF 00 00 74 ?? 85 FF 74",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_assoc_element",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 51 53 56 57 A1 ?? ?? ?? ?? 33 C5 \
			 50 8D 45 F4 64 A3 00 00 00 00 8B 5D 08 80",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_assoc_element",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 ?? ?? ?? ?? 50 83 EC ?? 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 ?? 64 A3 ?? ?? ?? ?? 8B 5D ?? 80 FB 0F",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "create_list",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 0D ?? ?? ?? ?? 56 85 C9 74 1B A1 ?? ?? ?? ?? 49 89 0D ?? ?? ?? ?? 8B 34 \
			 88 81 FE FF FF 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "append_to_list",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D ?? 0F B6 C1 48 56 57 83 F8 54 0F 87 ?? ?? ?? ?? 0F B6 80 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "remove_from_list",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC 08 53 8B 5D ?? 0F B6 C3 48 56 57 83 F8 54 0F 87 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_length",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D ?? 83 EC ?? 0F B6 C1 48 53 56 57 83 F8 ?? 0F 87 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_misc_by_id",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 04 85 C0 74 08 0F B7 38 8B 70 08 EB 04 33 FF 33 F6 0F B7 C7 50 \
			 89 45 F8 E8 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "to_string",
		versions: AUXTOOLS_RANGE,
		// The prologue changes at 1686 and any common prefix is ambiguous. This
		// unique caller works across the range; versioned direct masks in
		// VERIFY_EXTRA independently confirm the followed call.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 08 8B F0 EB ?? 80 FB 2A 75 ?? 66 83 7D F8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "runtime_error",
		versions: AUXTOOLS_RANGE,
		// Named runtime_error here to distinguish it from the VM runtime.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 04 8B 85 ?? ?? ?? ?? 0F B6 C0 51 66 0F 6E C0 0F 5B C0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "current_execution_context",
		versions: AUXTOOLS_RANGE,
		// This list's only operand extraction has an independent mask in
		// VERIFY_EXTRA. The A1 moffs load is base-less operand 0.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? 56 53 6A 00 8B 00 57 6A ?? 89 4D ?? FF 70 ?? 8B 4D ?? FF",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "vm_dispatch_loop",
		versions: AUXTOOLS_RANGE,
		// This is an internal exec_proc label, not a function entry. The opcode
		// ceiling is wildcarded; the 1669 result matches the reference symbol.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"0F B7 47 ?? 8B 4F ?? 8B F0 8B 14 ?? 89 95 ?? ?? ?? ?? 81 FA ?? 01 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_initial_variable",
		versions: AUXTOOLS_RANGE,
		// What `initial(x.field)` runs. Takes a Value plus a variable-name id
		// and hands back the compile-time default, mapping an instance to its
		// type on the way. Plain cdecl, Value out in edx:eax. The two
		// jump-table addresses are wildcarded; everything else here is
		// byte-identical 1659..=1690.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D 08 0F B6 C1 83 C0 D4 83 F8 26 77 ?? 0F B6 80 ?? ?? ?? ?? FF 24 85 ?? \
			 ?? ?? ?? FF 75 0C 51 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "guest_name_format",
		versions: AUXTOOLS_RANGE,
		// The immediate is the Guest-%u string address, not auxtools' adjacent
		// patch site. The 1669 result matches the anchoring reference.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByInt(1),
			"68 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 0C 8D 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 8B 85 ?? \
			 ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
];

const RECORDER_RANGE: VersionRange = VersionRange {
	min: 1659,
	max: 1690,
};

// clients_flag_screen_atom_changed: test the screen-changed bit, check the atom
// against the client's screen set, set the bit. ESI operands are flags=0,
// screen=1, flags again=2.
const CLIENT_SCREEN_FLAG_SIG: &str = "F6 86 ?? ?? 00 00 02 75 ?? FF 75 0C FF 75 08 E8 ?? ?? ?? ?? \
                                      83 C4 08 8D 8E ?? ?? 00 00 52 50 E8 ?? ?? ?? ?? 85 C0 74 ?? \
                                      83 8E ?? ?? 00 00 02";

// image_notify_clients: for each client, looks the image up in `client.images`
// (the lea off EDI, the client), then sets the images-changed bit (8) in the
// change flags. The first EDI operand is the images field.
const CLIENT_IMAGES_NOTIFY_SIG: &str = "8B F8 83 C4 04 85 FF 74 ?? FF 75 ?? 8D 8F ?? ?? 00 00 53 \
                                        E8 ?? ?? ?? ?? 85 C0 74 ?? 56 68 ?? ?? ?? ?? E8 ?? ?? ?? \
                                        ?? 83 C4 08 83 8F ?? ?? 00 00 08";

// The tag 0x46 arm of the list-find switch (`list_find` on 1687): looks the
// value up in the client's images list. The first EAX operand is the field.
const CLIENT_IMAGES_LOOKUP_SIG: &str = "FF 75 0C E8 ?? ?? ?? ?? 83 C4 04 85 C0 0F 84 ?? ?? ?? ?? \
                                        8D 88 ?? ?? 00 00 FF 75 14 FF 75 10 E8 ?? ?? ?? ?? 85 C0 \
                                        74 ?? 8B 40 14 5F 5E 40";

// get_turf_slot_by_id. Operands are map_cell_count=0, map_cell_to_turf_slot=1,
// turf_slot_table=2.
const TURF_SLOT_BY_ID_SIG: &str = "55 8B EC 8B 4D 08 3B 0D ?? ?? ?? ?? 73 12 A1 ?? ?? ?? ?? 8B 0C \
                                   88 A1 ?? ?? ?? ?? 8B 04 88 5D C3 33 C0 5D C3";

// The two misc release functions differ only in their count test: `dec` against
// `cmp ..., 0`. Operands are byond_miscs_len=0, byond_miscs=1.
const MISC_DEC_REF_SIG: &str = "55 8B EC 83 EC 24 57 8B 7D 08 3B 3D ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? \
                                ?? 56 8B 34 B8 85 F6 74 ?? 83 46 04 FF 75 ?? 83 C8 FF";
const MISC_FREE_UNREFERENCED_SIG: &str = "55 8B EC 83 EC 24 57 8B 7D 08 3B 3D ?? ?? ?? ?? 73 ?? \
                                          A1 ?? ?? ?? ?? 56 8B 34 B8 85 F6 74 ?? 83 7E 04 00 75 \
                                          ?? 83 C8 FF";

// flick_build_message: cdecl (Value icon, Value target) -> bool, called only by
// the Flick opcode. Opens with `mov eax, 108` (the flick message type) and
// stores it as broadcast_message's type, which is operand 0.
const FLICK_BUILD_MESSAGE_SIG: &str =
	"55 8B EC 51 53 56 B8 6C 00 00 00 C6 45 FF 00 57 B9 ?? ?? ?? ?? 66 A3 ?? ?? ?? ?? 33 FF E8";

// map_changes_consume, first thing send_maps does. Operands are
// map_changed_cells_count=0, map_changed_cells=1.
const MAP_CHANGES_CONSUME_SIG: &str = "55 8B EC 83 EC 14 B9 ?? ?? ?? ?? 53 56 57 E8 ?? ?? ?? ?? \
                                       8B 1D ?? ?? ?? ?? 85 DB 0F 84 ?? ?? ?? ?? A1 ?? ?? ?? ?? \
                                       4B C6 05 ?? ?? ?? ?? 00";

/// What a replay recorder reads each tick and hooks. The obj/mob tables and
/// `map_cell_count` live in earlier lists.
pub const RECORDER_CATALOG: &[Recipe] = &[
	Recipe {
		name: "particles_write",
		versions: RECORDER_RANGE,
		// cdecl (u32 datum id, NetMsg *, u32 client build), called only by
		// send_client_atom_deltas, which then clears the tracked node's
		// particles bit (`and word [edi+4Ch], 0F7FFh`)
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 8B 8D ?? ?? FF FF B8 FF F7 00 00 66 21 47 4C 83 C4 0C",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "appearance_manager",
		versions: RECORDER_RANGE,
		// appearance_by_id, whole body: id table at +0x40, count at +0x44
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC A1 ?? ?? ?? ?? 8B 4D 08 3B 48 44 73 08 8B 40 40 8B 04 88 5D C3 33 C0 5D C3",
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
		// thiscall (manager in ecx, id on the stack), `retn 4`. Runs only when
		// an appearance's last reference dies, so it is where an id becomes
		// free for reuse. The 0xF0 stride is the Windows appearance size.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 53 56 8B D9 57 8B 7D 08 8B F7 8B 4B ?? D3 EE 3B 73 ?? 72 04 33 C0 EB ?? 8B \
			 43 ?? 8B 4B ?? 23 C7 69 C0 F0 00 00 00 03 04 F1",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// Strings and misc-table entries each release their id through a tiny cdecl
	// `push(u32 id)` that runs only once the entry is gone. The two pushes are
	// byte-identical apart from their globals, so each is reached through the
	// function that calls it.
	Recipe {
		name: "string_dec_ref",
		versions: RECORDER_RANGE,
		// runs on every decrement; the release is inlined into it
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC 08 57 8B 7D 08 3B 3D ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? 81 FF FF FF 00 00 \
			 0F 84 ?? ?? ?? ?? A1 ?? ?? ?? ?? 8B 04 B8 85 C0 75 ?? 6A 06 57 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "string_id_freelist_push",
		versions: RECORDER_RANGE,
		// the normal release path; call 11 is the rebalance path's copy. Calls
		// 9 and 12 are string_entry_free, the same distance apart, so a build
		// that drops a call before 8 would move both onto it and they would
		// still agree. On 1659..=1690 this lands exactly misc_id_freelist_push
		// + 0x60
		anchor: Anchor::From("string_dec_ref"),
		hops: &[8],
		extract: Extract::Entry,
	},
	Recipe {
		name: "misc_dec_ref",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MISC_DEC_REF_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "misc_free_if_unreferenced",
		versions: RECORDER_RANGE,
		// frees an entry whose count is already 0, e.g. a filter list nothing
		// kept
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MISC_FREE_UNREFERENCED_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "misc_id_freelist_push",
		versions: RECORDER_RANGE,
		anchor: Anchor::From("misc_dec_ref"),
		hops: &[3],
		extract: Extract::Entry,
	},
	Recipe {
		name: "atom_change_counter_offset",
		versions: RECORDER_RANGE,
		// atom_bump_change_counter, whole body: `u16 ++`, wrapping to 1
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 45 08 66 83 80 ?? ?? 00 00 01 75 0C B9 01 00 00 00 66 89 88 ?? ?? 00 00 \
			 5D C3",
		),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EAX,
		}),
	},
	Recipe {
		name: "client_change_flags_offset",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCREEN_FLAG_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::ESI,
		}),
	},
	Recipe {
		name: "send_maps_altsig",
		versions: RECORDER_RANGE,
		// send_maps through its only caller. byond-tracy's detour overwrites
		// the prologue TRACY_CATALOG's mask matches, so with tracy loaded first
		// only this one still finds it
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 2B C3 8B C8 1B 55 FC E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// Frees one obj or mob id, cdecl `(u32 id)`: runs Del() on the contents,
	// frees the atom, nulls its table slot and pushes the id on the free list.
	// The pushed type tag (6A 02 / 6A 03) is what tells the two apart, and the
	// area and datum twins push 04 / 21.
	Recipe {
		name: "obj_free",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC 24 56 57 A1 ?? ?? ?? ?? 33 \
			 C5 50 8D 45 F4 64 A3 00 00 00 00 8D 4D D0 E8 ?? ?? ?? ?? C7 45 D0 ?? ?? ?? ?? A1 ?? \
			 ?? ?? ?? 8B 0D ?? ?? ?? ?? 8B 7D 08 6A 02 57",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "mob_free",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC 24 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 F4 64 A3 00 00 00 00 8D 4D D0 E8 ?? ?? ?? ?? C7 45 D0 ?? ?? ?? ?? A1 \
			 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 8B 7D 08 6A 03 57",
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
		// length at +4, data pointer at +0x0C. 157 places use it
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, FLICK_BUILD_MESSAGE_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// The two functions that change what a map cell shows outside a resize or a
	// world load, and the one every cell writer reports to.
	Recipe {
		name: "turf_set_appearance",
		versions: RECORDER_RANGE,
		// cdecl (u32 appearance, u32 cell). set_locs_appearance's turf arm and
		// turf_set_dir call it. Bounds-checks the cell against map_cell_count,
		// then reads map_cell_to_turf_slot and turf_slot_table
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC 1C 56 8B 75 0C 57 3B 35 ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? A1 ?? ?? ?? ?? \
			 8B 0C B0 A1 ?? ?? ?? ?? 8B 3C 88",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "turf_replace",
		versions: RECORDER_RANGE,
		// cdecl void (Value context, u32 type, Value turf): `new /turf/x(T)`
		// and `del(T)`. Opens by turning the turf Value into its cell, then
		// checks it against map_cell_count
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC 1C 53 8B 5D 18 56 8B 75 14 57 53 56 E8 ?? ?? ?? ?? 83 C4 08 3B 05 ?? \
			 ?? ?? ?? 73 ?? 8B 0D ?? ?? ?? ?? 8B 0C 81",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "turf_notify_clients",
		versions: RECORDER_RANGE,
		// cdecl void (Value turf). Every runtime writer of a cell calls it,
		// including the area ones the two above never see: turf_set_area,
		// turf_set_area_by_type's inline copy of it, and area_delete. Opens by
		// turning the Value into coordinates, then walks the client table
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC 08 8D 45 F8 53 8B 5D 0C 56 57 50 53 FF 75 08 E8 ?? ?? ?? ?? 83 C4 0C \
			 84 C0 0F 84 ?? ?? ?? ?? 33 C0 33 FF 66 3B 05",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// `value_is_icon`'s resource arm makes the two lookups that reach a
	// resource's bytes. Its direct calls before them: value_ref_table_lookup,
	// make_number_value, get_datum_by_id, make_number_value. ftell and fseek go
	// through the import table, so they are not counted.
	Recipe {
		name: "resource_by_id",
		versions: RECORDER_RANGE,
		// thiscall on the resource table, (id, out file), `retn 8`
		anchor: Anchor::From("value_is_icon"),
		hops: &[4],
		extract: Extract::Entry,
	},
	Recipe {
		name: "resource_record_by_uid",
		versions: RECORDER_RANGE,
		// cdecl (file, uid)
		anchor: Anchor::From("value_is_icon"),
		hops: &[5],
		extract: Extract::Entry,
	},
	Recipe {
		name: "map_changed_cells_count",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MAP_CHANGES_CONSUME_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "map_changed_cells",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MAP_CHANGES_CONSUME_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
];

// A separate field-dispatch function checks the six derived tables. Base-less
// pointer operands are 1, 3, 5, 7, 9, and 11. Its disp8 arms deliberately fail
// to match if a field grows past 0x7F.
const INSTANCE_DISPATCH_SIG: &str =
	"8B 4D 0C 3B 0D ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? A1 ?? ?? ?? ?? 8B 04 88 85 C0 0F 84 ?? ?? ?? ?? \
	 8B 80 ?? ?? ?? ?? 5D C3 8B 4D 0C 3B 0D ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? A1 ?? ?? ?? ?? EB ?? 8B \
	 4D 0C 3B 0D ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? A1 ?? ?? ?? ?? 8B 04 88 85 C0 0F 84 ?? ?? ?? ?? 8B \
	 40 ?? 5D C3 8B 4D 0C 3B 0D ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? A1 ?? ?? ?? ?? 8B 04 88 85 C0 0F 84 \
	 ?? ?? ?? ?? 8B 40 ?? 5D C3 8B 4D 0C 3B 0D ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? A1 ?? ?? ?? ?? 8B 04 \
	 88 85 C0 0F 84 ?? ?? ?? ?? 8B 40 ?? 5D C3 FF 75 0C E8 ?? ?? ?? ?? 83 C4 04 85 C0 0F 84 ?? ?? \
	 ?? ?? 8B 80 ?? ?? ?? ?? 5D C3 FF 75 0C E8 ?? ?? ?? ?? 83 C4 04 85 C0 0F 84 ?? ?? ?? ?? 80 78 \
	 ?? 00 0F 85 ?? ?? ?? ?? 8B 40 ?? 5D C3 8B 4D 0C 3B 0D ?? ?? ?? ?? 0F 83 ?? ?? ?? ?? A1 ?? ?? \
	 ?? ?? 8B 04 88 85 C0 0F 84 ?? ?? ?? ?? 8B 40 ?? 5D C3";

// Independent queue getter operands are front=0, back=1, and buffer=2.
const SUSPENDED_GETTER_SIG: &str =
	"8B 0D ?? ?? ?? ?? 3B 0D ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? 8B 04 88 C3 33 C0 C3";

// The 0x98 stride, sentinel test, and four null arguments identify this second
// obj_type_table access. Opens at the stride for the same reason the primary
// does: 1686 inserted its own `cmp eax, 0FFFFh; jz` after this function's
// bounds check too, so a mask reaching back to the prologue covers one era
// only. Everything from the stride onward survived that edit untouched.
const OBJ_TYPE_ALT_SIG: &str = "69 C0 98 00 00 00 03 05 ?? ?? ?? ?? 74 ?? 8B 40 ?? 3D FF FF 00 00 \
                                74 ?? 6A 00 6A 00 6A 00 6A 00";

// Teardown operands are global_values=0/5, variable_names=3/6, and length=7.
const GLOBAL_VARS_TEARDOWN_SIG: &str = "FF 35 ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 00 00 00 00 C7 05 ?? \
                                        ?? ?? ?? 00 00 00 00 FF D7 FF 35 ?? ?? ?? ?? FF D7 FF 35 \
                                        ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 00 00 00 00 C7 05 ?? ?? ?? \
                                        ?? 00 00 00 00 C7 05 ?? ?? ?? ?? 00 00 00 00 FF D7";

// Independent alist accessor operands are count=0 and pointer=1.
const ALIST_ACCESSOR_SIG: &str = "3C 55 75 ?? 8B 4D 0C 3B 0D ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? 8B \
                                  04 88 85 C0 74 ?? 8B 00 5D C3 33 C0 5D C3";

// The procdef table is the only base-less operand in this pointer accessor.
const PROCDEF_BY_PTR_SIG: &str =
	"55 8B EC FF 75 08 E8 ?? ?? ?? ?? 83 C4 04 85 C0 75 02 5D C3 6B 00 2C 03 05 ?? ?? ?? ?? 5D C3";

// The table-null test is the first base-less operand in this string guard.
const STRING_TABLE_GUARD_SIG: &str = "55 8B EC 56 8B 75 08 85 F6 0F 84 ?? ?? ?? ?? 80 3E 00 0F 84 \
                                      ?? ?? ?? ?? 83 3D ?? ?? ?? ?? 00 0F 84 ?? ?? ?? ?? A1 ?? ?? \
                                      ?? ?? 8B 40 ?? FF B0 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04";

// Independent client walk operands are count=0 and pointer=1.
const CLIENT_SCAN_SIG: &str =
	"33 F6 33 C0 66 3B 05 ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? 0F B7 CE 8B 14 88";

// Setter operands read loop_checks at 1 and write it at 3. The conditional -1
// store distinguishes this site.
const LOOP_CHECKS_SETTER_SIG: &str = "8B C8 C7 05 ?? ?? ?? ?? 00 00 00 00 A1 ?? ?? ?? ?? 83 C4 04 \
                                      F6 C1 02 89 0D ?? ?? ?? ?? BA FF FF FF FF 0F 45 C2 A3 ?? ?? \
                                      ?? ?? 85 C9 79 ??";

// A separate client erasure sweep checks these field offsets. Its get_client
// prefix proves ESI is a client. VarBlock operands are count=0 and pointer=1;
// the destination register is wildcarded because it changes at 1679.
const CLIENT_SCAN_VARBLOCK_SIG: &str = "E8 ?? ?? ?? ?? 8B F0 83 C4 04 85 F6 0F 84 ?? ?? ?? ?? 0F \
                                        B7 BE ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? 66 85 FF 74 ??";

// ESI operands are slot-A=0, slot-B=1, mob=2, unused=3, and bound=4. Mob uses
// disp8, so moving past 0x7F fails the mask instead of returning a stale value.
const CLIENT_SCAN_SLOTS_SIG: &str = "8D 86 ?? ?? ?? ?? 50 FF 15 ?? ?? ?? ?? 8D 86 ?? ?? ?? ?? 50 \
                                     FF 15 ?? ?? ?? ?? 8D 46 ?? 50 FF 15 ?? ?? ?? ?? 8D 86 ?? ?? \
                                     ?? ?? 50 FF 15 ?? ?? ?? ?? 33 FF 83 C4 18 39 BE";

// the tail of that same sweep, the last two `lea`s before its epilogue. ESI
// operand 0 is a field nothing ships, 1 is the world slot.
const CLIENT_SCAN_WORLD_SIG: &str = "8D 86 ?? ?? ?? ?? 50 FF 15 ?? ?? ?? ?? 8D 86 ?? ?? ?? ?? 50 \
                                     FF 15 ?? ?? ?? ?? 33 C0 83 C4 08 33 FF 66 3B";

// The world loader computing `maxz * maxy * maxx` and storing it. A witness the
// primary cannot share: the primary recognizes the one function that *reads*
// the global, this one recognizes the arithmetic that *produces* it, so
// agreement between them rules out the primary having latched onto some other
// bound. Starts at the `cwde` so the earlier `movsx ecx, world_maxy` is outside
// the window - otherwise that absolute operand would be index 0 instead.
const MAP_CELL_COUNT_STORE_SIG: &str = "98 0F BF F2 0F AF C6 6A 00 0F AF C1 A3 ?? ?? ?? ??";

// A second turf-slot accessor, the one that returns slot field +8. Operands are
// map_cell_count=0, map_cell_to_turf_slot=1, turf_slot_table=2.
const TURF_SLOT_FIELD_SIG: &str = "8B 4D 0C 3B 0D ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? 8B 0C 88 A1 ?? \
                                   ?? ?? ?? 8B 04 88 85 C0 74 05 8B 40 08";

/// Verification-only recipes. Chain after [`CATALOG`].
pub const VERIFY_EXTRA: &[Recipe] = &[
	Recipe {
		name: "map_cell_count_altsig",
		// The loader did not change on 1690, only the reader the primary masks.
		versions: VersionRange {
			min: 1659,
			max: 1690,
		},
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, MAP_CELL_COUNT_STORE_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// Checks the back = front + 4 derivation.
	Recipe {
		name: "suspended_procs_back",
		versions: SUSPENDED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, SUSPENDED_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	// the teardown reaches global_values from a different function than the
	// loader primary. unlike the old loader-adjacent mask, this one also exists
	// on 1659.
	Recipe {
		name: "global_values_altsig",
		versions: GLOBAL_VARS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, GLOBAL_VARS_TEARDOWN_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(5)),
	},
	// Operands are mask=0, count=1, and table=2. This stays verification-only
	// because the mask depends on compiler register allocation around malloc.
	Recipe {
		name: "cell_hash_bucket_count",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CELL_HASH_INIT_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	// Checks the mask through initializer sizing instead of allocator lookup.
	Recipe {
		name: "cell_hash_bucket_mask_altsig",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CELL_HASH_INIT_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// This accessor is independent of the allocator primary. Its branch into
	// the shared default block moves, so that displacement is wildcarded.
	Recipe {
		name: "turf_var_table_altsig",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"0F B7 15 ?? ?? ?? ?? 8B F0 0F B7 CE 83 C4 08 23 D1 8B 0D ?? ?? ?? ?? 8B 04 91 85 C0 \
			 74 ?? 39 30 74 0A 8B 40 04 85 C0 75 F5 5E 5D C3 83 C0 08",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	// Verify-only. `byond_heap` computes the list table's count rather than
	// scanning it, and that arithmetic changed at 1686: one slot after the
	// pointer through 1685, two from 1686. Nothing else in the matrix would
	// notice it going wrong, and a count read off the wrong slot walks the heap
	// against a garbage bound. The field-dispatch window bounds-checks each
	// table before loading it, so every count sits at the even operand index
	// just before its own table - list's table is index 11, so its count is 10.
	// The expectation rows are what pin the +4/+8 rule per build.
	Recipe {
		name: "list_table_count",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, INSTANCE_DISPATCH_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(10)),
	},
	// Independent code sites check every derived table. Entry masks are omitted
	// because their failures are already loud.
	Recipe {
		name: "atom_b_table_ptr_altsig",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, INSTANCE_DISPATCH_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "atom_a_table_ptr_altsig",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, INSTANCE_DISPATCH_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(3)),
	},
	Recipe {
		name: "area_table_ptr_altsig",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, INSTANCE_DISPATCH_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(5)),
	},
	Recipe {
		name: "datum_table_ptr_altsig",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, INSTANCE_DISPATCH_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(7)),
	},
	Recipe {
		name: "image_table_ptr_altsig",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, INSTANCE_DISPATCH_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(9)),
	},
	// The primary took over the field-dispatch site when list stopped deriving
	// from obj_type_table, so this witness has to come from somewhere else. An
	// inlined list read whose `xor/xor/cmp ax,[edi]` tail is unique per build.
	Recipe {
		name: "list_table_ptr_altsig",
		versions: DERIVED_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? 8B 1C 88 33 C0 33 F6 66 3B 07 73",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "obj_type_table_altsig",
		versions: BASE_RANGE,
		// Same tail-match-then-rewind as the primary, and for the same reason:
		// 1686 rewrote this function's prologue too. Its argument slot differs,
		// so the landmark wildcards that byte.
		anchor: Anchor::Signature(
			SignatureTreatment::RewindTo {
				mask: "55 8B EC 8B 45 ?? 3B 05",
				window: 32,
			},
			OBJ_TYPE_ALT_SIG,
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	// Independent getter checks all three queue globals.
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
	// Teardown checks the remaining loader globals and repeats global_values.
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
		name: "alist_table_count_altsig",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ALIST_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "alist_table_ptr_altsig",
		versions: CENSUS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, ALIST_ACCESSOR_SIG),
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
		name: "byond_procdefs_altsig",
		versions: BASE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, PROCDEF_BY_PTR_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "byond_strings_altsig",
		versions: BASE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, STRING_TABLE_GUARD_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "client_table_ptr_altsig",
		versions: BASE_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	// auxtools' two versioned prologue masks independently check the call-site
	// recipe. keep both ranges explicit because BYOND reshaped the function
	// head in 1686.
	Recipe {
		name: "to_string_altsig",
		versions: TO_STRING_LEGACY_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 ?? ?? ?? ?? 50 83 EC 38 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 ?? 64 A3 ?? ?? ?? ?? 8B 75 ?? 8B 5D ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "to_string_altsig_late",
		versions: TO_STRING_1686_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 ?? ?? ?? ?? 50 83 EC 38 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 ?? 64 A3 ?? ?? ?? ?? 8B 5D ?? 0F B6 C3 48 83 F8 58 0F 87",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// These call sites sit in different functions from the primary call-site
	// masks. Their post-call work stays byte-stable across the full range, so
	// each gives the harness a second path to the same callee.
	Recipe {
		name: "inc_ref_count_altsig",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 08 5F 5E 5D C3 FF 75 ?? E8 ?? ?? ?? ?? 83 C4 04 85 C0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "dec_ref_count_altsig",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 08 8B D7 8B C6 5F 5E 5B 8B E5 5D C3 CC CC CC CC CC CC",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_misc_by_id_altsig",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 8B C8 83 C4 04 85 C9 75 ?? 56 E8 ?? ?? ?? ?? FF 30 68 ?? ?? ?? ?? E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "runtime_error_altsig",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 04 8B C3 5F 5E 5B 8B E5 5D C3 CC CC CC CC CC CC CC CC CC 55 8B \
			 EC",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	// new_dispatcher's opening A1 load independently checks the only operand
	// extraction in AUXTOOLS_CATALOG. Call edges check call-following entries.
	Recipe {
		name: "current_execution_context_altsig",
		versions: AUXTOOLS_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, NEW_DISPATCHER_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "loop_checks_altsig",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, LOOP_CHECKS_SETTER_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	// A blocking builtin raising the counter for its own frame, in the
	// jump-table dispatcher - a different function from the caller-suspension
	// walk the primary anchors on. The counter is operand 0 and
	// current_execution_context is operand 1, which is what makes the +4
	// relationship in the expectation table checkable. `[ebp+10h]` is an
	// argument offset, positive from EBP, so it survives a resized frame.
	//
	// The mask matches on 1659 too, unlike the primary's, but the range stays
	// pinned to the primary's so the two keep sharing one expectation table.
	Recipe {
		name: "pending_nested_proc_count_altsig",
		versions: JIT_RANGE,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"8B 55 10 FF 05 ?? ?? ?? ?? 52 57 56 50 FF 35 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// Independent client sweep checks all five small field-offset values.
	Recipe {
		name: "client_varblock_offset_altsig",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_VARBLOCK_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::Nth {
			base: Register::ESI,
			index: 1,
		}),
	},
	Recipe {
		name: "client_slot_a_offset_altsig",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_SLOTS_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::ESI,
		}),
	},
	Recipe {
		name: "client_slot_b_offset_altsig",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_SLOTS_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::Nth {
			base: Register::ESI,
			index: 1,
		}),
	},
	Recipe {
		name: "client_mob_offset_altsig",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_SLOTS_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::Nth {
			base: Register::ESI,
			index: 2,
		}),
	},
	Recipe {
		name: "client_world_slot_offset_altsig",
		versions: CLIENT_LAYOUT_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_SCAN_WORLD_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::Nth {
			base: Register::ESI,
			index: 1,
		}),
	},
	Recipe {
		name: "appearance_manager_altsig",
		versions: RECORDER_RANGE,
		// the constructor's last store, publishing the new manager
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"89 46 0C 8B C6 89 35 ?? ?? ?? ?? 8B 4D F4 64 89 0D 00 00 00 00",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "map_cell_to_turf_slot_altsig",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TURF_SLOT_FIELD_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "turf_slot_table_altsig",
		versions: RECORDER_RANGE,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, TURF_SLOT_FIELD_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
	Recipe {
		name: "string_id_freelist_push_altsig",
		versions: RECORDER_RANGE,
		anchor: Anchor::From("string_dec_ref"),
		hops: &[11],
		extract: Extract::Entry,
	},
	Recipe {
		name: "misc_id_freelist_push_altsig",
		versions: RECORDER_RANGE,
		anchor: Anchor::From("misc_free_if_unreferenced"),
		hops: &[3],
		extract: Extract::Entry,
	},
	Recipe {
		name: "atom_change_counter_offset_altsig",
		versions: RECORDER_RANGE,
		// a caller that inlines the same bump right after a float store
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"F3 0F 10 45 10 66 83 86 ?? ?? 00 00 01 F3 0F 11 46 20 75 0C B8 01 00 00 00 66 89 86",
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
			"83 C4 0C 84 C0 75 ?? 83 A6 ?? ?? 00 00 FD",
		),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::ESI,
		}),
	},
	Recipe {
		name: "client_screen_offset_altsig",
		versions: RECORDER_RANGE,
		// a sibling of clients_flag_screen_atom_changed with its own copy of
		// the screen-set lookup. ESI operands are flags=0, screen=1.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"F6 86 ?? ?? 00 00 02 75 ?? 53 FF B5 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 08 8D 8E ?? ?? \
			 00 00 52 50 E8",
		),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::Nth {
			base: Register::ESI,
			index: 1,
		}),
	},
	Recipe {
		name: "client_images_offset_altsig",
		versions: RECORDER_RANGE,
		// a second reader of the images field, in a different function from
		// the notify path
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, CLIENT_IMAGES_LOOKUP_SIG),
		hops: &[],
		extract: Extract::RegMemDisp(RegMemDispSelect::First {
			base: Register::EAX,
		}),
	},
];

// The standalone auxtools (sohpea-cloub/auxtools, branch `v3`) also runs on
// 515.1637..=516.1658. These are its recipes for those builds, copied from its
// `auxtools/src/symbols/windows.rs` in its order (later ones resolve from
// earlier ones). Every recipe resolves on every build of its range, checked by
// resolving it against the build's binary. verify-recipes doesn't chain this
// list: these builds have no expectation rows, so nothing pins what each
// recipe resolves to.

const OLDER_BYOND_515: VersionRange = VersionRange {
	min: 1637,
	max: 1647,
};
const OLDER_SINCE_516: VersionRange = VersionRange {
	min: 1648,
	max: 1658,
};
const OLDER_SUPPORTED: VersionRange = VersionRange {
	min: 1637,
	max: 1658,
};
const OLDER_GLOBAL_VARS_SIG: &str = "A3 ?? ?? ?? ?? 56 FF D3 83 C4 04 85 F6 74 08 85 C0 0F 84 4B \
                                     01 00 00 A3 ?? ?? ?? ?? A1 ?? ?? ?? ?? 8D 34 85 00 00 00 00 \
                                     56 FF D3 83 C4 04 85 F6 74 08 85 C0 0F 84 2D 01 00 00 33 DB \
                                     A3 ?? ?? ?? ?? 39 1D";
const OLDER_SUSPENDED_SIG: &str = "55 8B EC 56 8B 75 08 56 80 4E 04 04 E8 ?? ?? ?? ?? 8B 0D ?? ?? \
                                   ?? ?? 83 C4 04 3B 0D ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? 8B 04 88";
const OLDER_PROCDEF_ACCESSOR_SIG: &str =
	"55 8B EC 8B 45 08 3B 05 ?? ?? ?? ?? 72 04 33 C0 5D C3 6B C0 2C 03 05";
const OLDER_STRING_ACCESSOR_SIG: &str =
	"55 8B EC 8B 4D 08 3B 0D ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? 8B 04 88 85 C0 0F 85";
const OLDER_ALIST_SIG: &str =
	"3B 35 ?? ?? ?? ?? 73 ?? A1 ?? ?? ?? ?? C7 04 B0 00 00 00 00 46 3B 35 ?? ?? ?? ?? 72 EB";

pub const AUXTOOLS_OLDER_CATALOG: &[Recipe] = &[
	Recipe {
		name: "get_proc_array_entry",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_PROCDEF_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_string_table_entry",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_STRING_ACCESSOR_SIG),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_string_id",
		versions: OLDER_SUPPORTED,
		// mkstr, where string interning goes in
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 45 ?? 83 EC ?? 53 56 8B 35 ?? ?? ?? ?? 57 85 C0 75 ?? 68 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_proc_by_id",
		versions: OLDER_SUPPORTED,
		// the frame size is wildcarded because the compiler picks it
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 81 EC ?? ?? ?? ?? A1 ?? ?? ?? ?? 33 C5 89 45 ?? 8B 55 ?? 8B 45 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "call_datum_proc_by_name",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC ?? 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 F4 64 A3 00 00 00 00 8B 75 1C 8D 45 F3 8B 7D 18 8B 5D 10 6A 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_variable",
		versions: OLDER_SINCE_516,
		// the 0x0C frame size has to stay pinned: without it the mask matches
		// one of several common SEH prologues. A changed frame should fail as
		// NotFound.
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 ?? ?? ?? ?? 50 83 EC 0C 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 ?? 64 A3 ?? ?? ?? ?? 8B 5D ?? 8B 75 ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_variable",
		versions: OLDER_SINCE_516,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 ?? ?? ?? ?? 50 83 EC 24 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 ?? 64 A3 ?? ?? ?? ?? 8B 4D ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "inc_ref_count",
		versions: OLDER_SUPPORTED,
		// no prologue worth masking, so anchor on a call site and follow it
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? FF ?? ?? FF ?? ?? E8 ?? ?? ?? ?? 8D ?? ?? 56 E8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "dec_ref_count",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 0C 81 FF FF FF 00 00 74 ?? 85 FF 74",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_assoc_element",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 51 53 56 57 A1 ?? ?? ?? ?? 33 C5 \
			 50 8D 45 F4 64 A3 00 00 00 00 8B 5D 08 80",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_assoc_element",
		versions: OLDER_SINCE_516,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 ?? ?? ?? ?? 50 83 EC ?? 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 ?? 64 A3 ?? ?? ?? ?? 8B 5D ?? 80 FB 0F",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "create_list",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 0D ?? ?? ?? ?? 56 85 C9 74 1B A1 ?? ?? ?? ?? 49 89 0D ?? ?? ?? ?? 8B 34 \
			 88 81 FE FF FF 00 00",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "append_to_list",
		versions: OLDER_SINCE_516,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D ?? 0F B6 C1 48 56 57 83 F8 54 0F 87 ?? ?? ?? ?? 0F B6 80 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "remove_from_list",
		versions: OLDER_SINCE_516,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC 08 53 8B 5D ?? 0F B6 C3 48 56 57 83 F8 54 0F 87 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_length",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D ?? 83 EC ?? 0F B6 C1 48 53 56 57 83 F8 ?? 0F 87 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_is_list",
		versions: OLDER_SINCE_516,
		// this is the function the `islist()` opcode calls. The exported
		// `ByondValue_IsList` is not used because on 1659 it says no to a
		// `filters` list. The prologue is a common one, and the tag-range check
		// at the end (`83 C0 F1 83 F8 46`) is what makes it unique
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC ?? 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 F4 64 A3 00 00 00 00 89 65 ?? 8B 45 08 0F B6 C0 83 C0 F1 83 F8 46",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "get_misc_by_id",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 04 85 C0 74 08 0F B7 38 8B 70 08 EB 04 33 FF 33 F6 0F B7 C7 50 \
			 89 45 F8 E8 ?? ?? ?? ??",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "to_string",
		versions: OLDER_SUPPORTED,
		// the prologue changes at 1686 and any shared prefix is ambiguous, so
		// follow this caller instead. It is unique across the whole range.
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 08 8B F0 EB ?? 80 FB 2A 75 ?? 66 83 7D F8",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "runtime",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(
			SignatureTreatment::OffsetByCall,
			"E8 ?? ?? ?? ?? 83 C4 04 8B 85 ?? ?? ?? ?? 0F B6 C0 51 66 0F 6E C0 0F 5B C0",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "current_execution_context",
		versions: OLDER_SUPPORTED,
		// the `A1` load from an absolute address has no base register, which
		// makes it operand 0
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"A1 ?? ?? ?? ?? 56 53 6A 00 8B 00 57 6A ?? 89 4D ?? FF 70 ?? 8B 4D ?? FF",
		),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	// BYOND reallocates this per world load, so it is looked up again on every
	// partial init.
	Recipe {
		name: "variable_names",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_GLOBAL_VARS_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(4)),
	},
	// the start of the sleeping-proc queue: front, then back, then a capacity
	Recipe {
		name: "suspended_procs",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_SUSPENDED_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "suspended_procs_buffer",
		versions: OLDER_SUPPORTED,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_SUSPENDED_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(2)),
	},
	// the alist accessor's base-less operands are count=0, table=1, and the
	// repeated count=2
	Recipe {
		name: "alist_table_count",
		versions: OLDER_SINCE_516,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_ALIST_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(0)),
	},
	Recipe {
		name: "alist_table_ptr",
		versions: OLDER_SINCE_516,
		anchor: Anchor::Signature(SignatureTreatment::NoOffset, OLDER_ALIST_SIG),
		hops: &[],
		extract: Extract::AbsMem(OperandSelect::NthAbsMem(1)),
	},
	Recipe {
		name: "get_variable",
		versions: OLDER_BYOND_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC 28 A1 ?? ?? ?? ?? 33 C5 89 \
			 45 F0 53 56 57 50 8D 45 F4 64 A3 00 00 00 00 8B 5D",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_variable",
		versions: OLDER_BYOND_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC 0C 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 F4 64 A3 00 00 00 00 8B 4D",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "set_assoc_element",
		versions: OLDER_BYOND_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC 14 53 56 57 A1 ?? ?? ?? ?? \
			 33 C5 50 8D 45 F4 64 A3 00 00 00 00 8B 5D 08 80",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "append_to_list",
		versions: OLDER_BYOND_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 8B 4D 08 0F B6 C1 48 56 57 83 F8 53 0F 87 AA 00 00 00 0F B6 80 ?? ?? ?? ?? \
			 FF 24 85 ?? ?? ?? ?? FF 75 0C E8 ?? ?? ?? ?? 8B F0 83 C4 04 85 F6 0F 84 94 00 00 00 \
			 8B 46 0C 40 50 56 E8 ?? ?? ?? ?? 8B 7E 0C 83 C4 08 85",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "remove_from_list",
		versions: OLDER_BYOND_515,
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 83 EC 08 53 8B 5D 08 0F B6 C3 48 56 57 83 F8 53 0F 87 23 01 00 00 0F B6 80 \
			 ?? ?? ?? ?? 8B 4D 10 FF 24 85 ?? ?? ?? ?? 8B 7D 0C 6A 0F 57 53 E8 ?? ?? ?? ?? 50 E8 \
			 ?? ?? ?? ?? 83 C4 10 85 C0 0F 84 02 01 00 00 8B 08 8B 40 0C 85 C0 0F 84 F5 00 00 00 \
			 8B 75 14 8B 5D 10",
		),
		hops: &[],
		extract: Extract::Entry,
	},
	Recipe {
		name: "value_is_list",
		versions: OLDER_BYOND_515,
		// what the `islist()` opcode calls in 515: the same shape as 516's,
		// with one list tag fewer (`83 F8 45`)
		anchor: Anchor::Signature(
			SignatureTreatment::NoOffset,
			"55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 51 53 56 57 A1 ?? ?? ?? ?? 33 C5 \
			 50 8D 45 F4 64 A3 00 00 00 00 89 65 F0 8B 4D 08 0F B6 C1 83 C0 F1 83 F8 45",
		),
		hops: &[],
		extract: Extract::Entry,
	},
];
