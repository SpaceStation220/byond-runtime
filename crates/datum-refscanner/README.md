# datum-refscanner

Experimental BYOND 516 refscanner for tgstation hard-delete diagnostics.
Every table it reads resolves on Windows 516.1669..=1690 and Linux
516.1659..=1690.
Builds and runs on both Windows (`datum_refscanner.dll`) and Linux
(`libdatum_refscanner.so`); `refscanner.dm` picks the right filename for
`call_ext()` based on `world.system_type`. The default cargo target is Windows
(see `.cargo/config.toml`) - build the Linux side with
`cargo build --target i686-unknown-linux-gnu`.

## Address Resolution

The byondcore/libbyond addresses below are **resolved at runtime** by the
`byond_scan` crate (recipes in `crates/byond-catalog/src/`, driver in
`crates/byond-heap/src/symbols.rs`), not hardcoded per build.

- **Scanned by version-bounded signature** (structured disasm off a
  uniquely-signaturable named accessor; verified live on Windows and offline on
  Linux through 516.1690): `strings`, `obj_type`, `procdefs`, the `client`
  table, and `erase_ref` (the hook target). `erase_ref`'s prologue mask wildcards the
  drifting bytes (the stack frame size on Windows; also the reg-alloc split on
  Linux) and its first five or six bytes, so it resolves uniquely across the
  checked span even after byond-tracy has put a jump detour there. The Linux
  signatures are freshly GCC/ELF-shaped, not ported - the getters are cdecl (stack
  args) and globals are absolute `ds:[disp32]` (libbyond.so is non-PIC).
- **Scanned by offset-from-anchor**: the datum, atom-A, atom-B, area, image, and
  list tables. These have no accessor to signature, so they derive as a constant
  byte offset from the scanned `obj_type_table` (`Anchor::From` + `Extract::Offset`),
  guarded at runtime by a `strings`/`procdefs` delta check. Windows 516.1669..=1690
  (`image`/`list` sit at an older layout on 1659); **Linux 516.1659..=1690** (the
  far slots held their deltas back to 1659 there). The world-state struct is laid
  out in the *opposite* order on Linux (count precedes ptr), so the deltas differ in
  sign and were re-derived from scratch.
- **Scanned as client struct fields (Windows 516.1669..=1690, Linux
  516.1659..=1690)**: client `slot_a`, `slot_b`, `world`, and `VarBlock` offsets.
  The slot recipes anchor on `erase_ref`, arm after the scanned client-table load,
  then extract `[reg+disp]` operands (`esi` on Windows, `ebx` on Linux); `world`/
  `VarBlock` use standalone signatures. Both platforms have a field insertion that
  shifts `slot_b`/`world`/`VarBlock` (+8 each) -
  Windows at 1684 (`slot_b` +0x8C->+0x94, `world` +0x3CC->+0x3D4, `VarBlock`
  0xBC->0xC4), Linux at ~1682 (`slot_b`
  0x6C->0x74, `VarBlock` 0x9C->0xA4, `world` 0x3A4->0x3AC). The extraction indices
  are invariant across the split, so one recipe set spans it.
- **Scanned by the global-var-loader signature (Windows 516.1669..=1690, Linux
  516.1659..=1690)**: `global_values`, `variable_names`, and `global_value_count`.
  All three anchor on the table loader, which writes them with a byte-identical
  skeleton; one signature resolves all three by operand index. On Windows their
  spacing flips at 1682 so they can't be offset-derived from each other; on Linux
  the layout is the descending mirror (count=gv-8, variable_names=gv-4) with
  constant spacing, but each still reads from code independently.
- **Scanned by the suspended-procs signature (Windows 516.1669..=1690, Linux
  516.1659..=1690)**: `suspended_procs` (front/back/buffer), read in one sequence
  inside `proc_mark_ready_and_requeue`; one signature resolves front/buffer by
  operand index and `back` derives as `delta(front, 1)`. That delta is `front+4` on
  Windows and `front-4` on Linux (the descending descriptor) - the per-platform
  `COUNT_DELTA` carries the right sign.
- **Scanned with the census set (Windows and Linux 516.1659..=1690)**:
  `client_wait_table` and its count, both read off the client-wait half of
  `count_running_proc_instances`, with the wait registration's prologue as a
  second, independent match, and `cell_image_tracking_buckets` (the turf
  `vis_contents` table, unit `turf_vis`), read off `map_changes_mark_cell`. Like
  the turf and alist tables, these have no pinned fallback: they resolve by scan
  or not at all.
- **Pinned-build fallback** (used only when the running build == 1687 on both
  platforms, logged via `refscanner_get_debug`). Both catalogs are complete
  on their ranges - Windows 1669..=1690 and Linux 1659..=1690 - so nothing
  depends on the fallback alone on either platform.

**Partial support.** Resolution is per-table, not all-or-nothing. A table that
resolves neither by recipe nor by a matching fallback is marked *unavailable* and
skipped by the scanner (its zeroed base is never dereferenced) - the scan still
runs for every table that *did* resolve. The one hard requirement is `erase_ref`
(the hook target): if it's unavailable, `refscanner_init` fails loudly and the
hook is not installed. Both platforms resolve every table across their full
ranges (Windows 1669..=1690, Linux 1659..=1690). Most remaining struct-*field* offsets (datum/atom VarBlocks,
ExecutionContext, proc instances, entry strides) remain version-bound constants in
`globals.rs` - those are layout facts, not module addresses. Client layout is the
exception above because it drifted within the scanned build range on both platforms;
the client `mob` offset is scanned too even though its value did not drift.

**Newer 516 builds.** A build above a platform recipe's latest exact range is
attempted as a forward candidate. Each scan unit must separately pass writable
module-region checks plus semantic instruction/layout witnesses before its
results are kept. Successful units report `forward_validated`; failed units are
discarded and become `unavailable`. This is automatic only within BYOND 516.
BYOND 517 and later remain unsupported until a catalog explicitly opts in.

`call_ext("...", "refscanner_get_coverage")()` returns the coverage map as JSON -
`{"build":N,"complete":bool,"scanned":[...],"forward_validated":[...],
"fallback":[...],"unavailable":[...]}` - so a caller can see exactly what a
partial scan skipped and which units ran beyond the exact catalog. It's static
per-init, so read it once. When the scan is partial, the human-readable
`refscanner_get_findings` text also prepends a `#`-prefixed notice line; the
`refscanner_get_findings_json` array is left unchanged. The text output has a
second notice for rows the ignore rules hid, see "Ignore Rules".

## What It Hooks

The DLL hooks `erase_ref(tag, data, refcount)`.

The hook runs a pre-erasure scan, calls BYOND's original `erase_ref`, then runs a
post-erasure scan:

- pre-erasure findings are reftracker-style owner reports
- post-erasure findings are refs that survived BYOND's cleanup pass
- if BYOND returns `clean=1` and post-erasure findings are empty, BYOND found and
  nulled the reported refs itself

## Storage Covered

The scanner covers:

- global variable values: `global_values`, count `global_value_count`
- datum VarBlocks: table `datum_table_ptr`, count `datum_table_count`, VarBlock at `datum + 4`.
  A datum that is itself mid-deletion (refcount `0x70000000` or flag `0x10`) has
  its VarBlock skipped.
- atom table A VarBlocks: table `atom_a_table_ptr`, count `atom_a_table_count`, VarBlock at `object + 48`
- atom table B VarBlocks: table `atom_b_table_ptr`, count `atom_b_table_count`, VarBlock at `object + 48`
- area VarBlocks (`area + 40`) and image VarBlocks (`image + 8`)
- **`vis_contents` and `vis_locs`** of objs, mobs, images and turfs. These hold
  refcounted values in a plain value array that has no list id, so they report
  under the holder's own kind with `vis_contents`/`vis_locs` as the var name. A
  turf keeps its pair in its cell-tracking node, which hangs off a second
  per-cell hash table (`cell_image_tracking_buckets`), so a turf row looks like
  `turf #14732.vis_contents`. `vis_locs` is a backlink: adding to `vis_contents`
  takes a reference only on the member.
- client fixed slots and client VarBlocks. The fixed slots report as `mob`,
  `eye`, `virtual_eye` and `statobj`. `virtual_eye` is where the view is
  centered and often holds the same object as `eye`, so one eye object can show
  up in both rows. The recipes above find the
  middle three as `slot_a`, `slot_b` and `world`.
- **`client.screen` and `client.images`** of every client. They are their own
  container inside the client struct, not list-table lists,
  so a victim held only there used to read "no refs found". Findings report as
  `client #N` with var name `screen` or `images`, and record no near-misses.
  The offsets come from the `client_screen_offset` and `client_images_offset`
  recipes (1659..=1690).
- turf VarBlocks - see "Turf vars and alists" below
- **alist entries**, values and keys, walked like list entries - see "Turf
  vars and alists" below
- parked proc frames - see "Sleeping and waiting procs" below
- **list vector elements**: table `list_table_ptr`, count `list_table_count`, `RawList.vector_part`
  (dense `Value[length]` array) at `list + 0`, `length` at `list + 12`. Covers plain
  list elements and the keys of associative lists (both live in the vector array).
- **list associative values**: `RawList.assoc_part` at `list + 4`, a BST of
  `AssocNode` entries. The key copy is non-owning because it is already present in the
  vector part; the value at node `+8` is owning and is scanned for refs.
- **assoc keys**, in both containers - see below.

`GLOB.foo` values are not stored in a datum VarBlock. `Value(0x0E, 1)` is the
global-vars namespace; assigning `GLOB.meow_b = victim` writes the victim value
into the global value array.

### List refs and erasure

BYOND's hard delete **does** null references held inside lists. `erase_ref`
hands that part to a general walker that goes through every list and alist.
So a list
finding the scanner reports before the delete is one BYOND is about to null,
the same as a datum-var finding, and it should not show up in a post-erasure
scan.

### Turf vars and alists

Both are scanned. Both hold ordinary refcounted values - a turf var is
a plain 16-byte `VarArrayEntry` row and `sub_2184B0` calls `inc_ref_count`
writing it - so if they were skipped, a victim held **only** in a turf var or
an alist was reported as having no remaining references when it did.

`hook.rs` resolves with `ExtraCatalog::Census`, which costs five extra
whole-image signature scans once at hook install. Turfs are walked after the
owner search has filled `list_targets`, and report as the `turf` holder kind
through `refscanner.dm`'s catch-all arm. Turf findings carry the map cell as
their holder id and no typepath (`turf #14732.my_var`), because a turf's type
lives on the map cell record rather than on the tracking node.

**Alists are walked alongside lists**, before the owner search, and are its
peers: an alist that holds the victim, or holds a leaking list or alist,
leaks too, and whatever holds *it* - a var, a list, another alist, a sleeping
proc - is reported as an owner, at any depth. Alists have their own id space
(alist #7 and list #7 are unrelated), so every row names a container with
exactly one of `list_id` or `alist_id`. A direct hit reports as `alist_value`
or `alist_key`, with the alist's `length` and `ref_count`, the alist twins of
`list_assoc_value` and `list_key`. Alist entries record no near-misses, the same
as list entries.

### Assoc keys

Both containers' keys are scanned, in different ways because they store keys
differently.

An **alist key is an owning reference with no other home** - an alist has no
vector part, so the BST node's `+0` is the only copy, and the `/alist`
destructor releases it. It reports as `alist_key`, and an alist key holding a
leaking container is an owner row with `slot` `key`. A scan that skipped it would report a
datum held *solely* as an alist key as having no remaining references.

A **list key is found by the vector pass** - a `/list` keeps its keys in
`vector_part` alongside plain elements. It reports as `list_key` rather than
`element #N`, and that row *replaces* the element row(s) for the same list
rather than sitting beside it.

The replacement is per-list, not per-slot, and the row carries
`folded_vector_rows` because of it. `L += D; L += D; L[D] = 1` puts the victim
in two vector slots behind one tree node, so there is no fact of the matter
about which slot is "the key". Reporting one row without the count would claim
one holder where three references live, and in a leak hunt that is the
dangerous direction - you null the key and the datum still leaks.

### Sleeping and waiting procs

A parked proc lives in one of two places: `suspended_procs` after a `sleep()` or
`spawn()`, or `client_wait_table` while it waits on an outside reply
(`input()`, `alert()`, `shell()`, `world.Export`, `byond,await:`). Either way
one entry is a whole call chain. Only the outermost frame is listed; each copy's
`parent_context` points down at the callee it was waiting on, and the walk
follows it to the bottom.

Per frame, the walk reads everything BYOND's own hard delete nulls there, and
reports it as a `suspended_proc` row with this `field`:

| `field` | What it is | `index` |
|---|---|---|
| `usr`, `src`, `dot` | the frame's `usr`, `src` and `.` | - |
| `arg` | an argument | which one |
| `local` | a local variable | which one |
| `loop` | the copy of the list the innermost running `for` loop walks | element |
| `outer_loop` | the copy an enclosing `for` loop walks, saved while a nested one runs | element |
| `stack` | a value an expression was halfway through using, e.g. an argument already evaluated while the next one sleeps | slot |
| `cache`, `cache_key` | BYOND's expression cache, which holds `v` right after `v.foo` | - |
| `wait_value`, `wait_owner` | a waiting proc's table entry: `input()`'s `in` source, and the client it waits on | - |

A loop copy holds its whole list, including elements the loop already passed,
and a top-level loop that finished keeps its copy until the next loop in the
same proc starts. Two-turf `block()` loops are skipped: their "copy" is a block
of counters, not values. The loop's type filter is not read either, since
BYOND only ever stores a type path or a number there.

### Not yet covered

Every holder below is one BYOND's own hard delete finds and nulls, so
missing it does not hide a leak. It makes the pre-erasure report incomplete: a
victim held only there reads as "no refs found" before the delete.

- **The running call chain**, including the proc that called `del()`. Skipped
  on purpose: `test/tests/negative.dm` relies on it as a reference the scanner
  never sees. That covers `proc_queue_head` too: it only holds state for native
  calls still on the stack (a built-in proc's arguments, a `Move()` in
  progress), never a parked proc.

One narrower gap, where the victim is still reported:

- `byond-memprofile` does not count alist keys as owners, so it
  under-attributes retained bytes for a datum held only that way. Same blind
  spot, different crate.

Not checked either way: builtin types with their own tables (`/callee`,
`/regex`, `/savefile`, `/database`, particles, filters), an image's own `loc`
value, and the separate atom list scan `erase_ref` runs outside its main walker.
A holder
BYOND's scan also misses is the kind that really leaks, and the post-erasure
scan cannot see it either, because it walks the same tables.

## List-Owner Resolution

While scanning list and alist contents for the victim, the scanner also records
container-to-container edges from list elements, assoc values and alist keys. It
then expands owners from that prebuilt edge list instead of rescanning both tables
once per BFS hop. A container that holds the victim itself and also holds another
leaking container still gets its owner row for the second one.

After finding the transitive set of lists and alists that hold the victim, the
scanner scans VarBlocks, global values, client slots, vis vectors and parked proc
frames for `tag=15` (list) and `tag=0x55` (alist) Values that point at one of them.
These appear as `list_owner` findings and let you immediately see which datum
variable or global holds the offending container. The row's `list_id` or
`alist_id` says which one it holds.

A parked proc's frame gets the same treatment, under its own
`suspended_proc_list_owner` kind rather than `list_owner`: the row keeps the proc
path, source file, line, field and index that a direct suspended-proc finding
carries, which a `list_owner` row has nowhere to put.

## Arming Model

The hook is intentionally one-shot gated. `refscanner_init` installs the hook,
but normal `erase_ref` calls pass through with only an atomic flag check.

Call `refscanner_arm` immediately before the delete you want to inspect. The
next `erase_ref` call consumes the arm flag and performs the full scan. Calling
`refscanner_clear` also disarms the scanner.

Only the thread that called `refscanner_init` (BYOND's game thread) takes the
arm. An `erase_ref` on any other thread passes through to BYOND's erase and
leaves the arm set for the next game-thread erase, because a scan there would
read the heap while the game thread keeps changing it. A map-send worker can
reach reference count changes on malformed particle data (read in IDA on
516.1687, never seen happen).

For a hard delete in a real game, scan before the delete instead:
`refscanner_scan_now(thing)` (export `refscanner_scan_now`, one argument, a
`"\ref[thing]"` string) runs the same scan on the live object and fills the
same findings buffer, with no hook involved. The arm path misses two cases
that it does not:

- **Another erase takes the arm.** `erase_ref` runs for every free, not only
  hard deletes, and the arm goes to the first call after it.
- **An atom's contents are already gone.** BYOND deletes an obj or mob's
  contents before that atom's own `erase_ref` runs, so an item inside it that
  points back at it (an organ's `owner`) is freed before the hook can see it.
  Deleting a mob in that shape fires the hook for the item, not the mob
  (516.1687 W, measured).

`test/tests/scan_now.dm` covers the second case. The live scan still skips the
running call chain, the same as the hooked one.

This matters because a full scan is large. On tgstation's MetaStation at
pregame (516.1687, measured 2026-12-06) one scan read:

- 5,062,056 values in 1,343,052 lists
- 3,599,977 turf vars
- 1,977,700 datum vars
- 1,019,738 obj vars
- 55,867 global slots

It took 27 to 34 ms on Windows and 36 to 40 ms on Linux, on up to 16 threads,
measured before alists joined the first pass and the turf `vis_contents` table
was added; not re-measured since. The list and alist tables are cut into id
ranges and walked first (lists alone took 14 to 28 ms); after the owner search,
every other pass runs as one queue of jobs, with the datum, atom and both turf
tables cut into ranges (11 to 15 ms before the second turf table). The results
are joined in the order one thread would have found them, so the report is the
same either way.
The hook can scan twice for one delete, so do not leave the scanner armed or
run it for unrelated hard deletes.

## Typepath Resolution

For datum and atom findings, the output includes the holder's DM typepath resolved
at scan time from `obj_type_table` (flat array of prototypes, 152 bytes each on
Windows and 148 on Linux, `+0` = StringId). Atom structs expose their ObjTypepath index at `+64` for both
obj (atom table A) and mob (atom table B).

Global var findings have no typepath and omit the field.

Text output:
```
holder_kind=datum holder_id=66064 typepath=/datum/refholder var_name=held_ref
holder_kind=global_var holder_id=1253 var_name=GLOB.meow_b
holder_kind=list list_id=42 index=0 length=3 ref_count=1
list_owner holder_kind=global_var holder_id=1253 var_name=GLOB.held_list list_id=42
list_owner holder_kind=list holder_id=99 index=2 list_id=42
list_owner holder_kind=list holder_id=100 assoc_value key="roomnumber" list_id=99
holder_kind=suspended_proc_list_owner proc_id=812 proc_name=/proc/do_the_thing filename=code/foo.dm line=41 field=arg index=2 list_id=42
holder_kind=alist_value alist_id=7 length=2 ref_count=1
list_owner holder_kind=alist holder_id=7 assoc_value key="k" list_id=42
list_owner holder_kind=datum holder_id=66064 typepath=/datum/refholder var_name=held_alist alist_id=7
```

JSON output:
```json
[
  {"holder_kind":"datum","holder_id":66064,"typepath":"/datum/refholder","var_name":"held_ref"},
  {"holder_kind":"global_var","holder_id":1253,"var_name":"GLOB.meow_b"},
  {"holder_kind":"list","list_id":42,"index":0,"length":3,"ref_count":1},
  {"holder_kind":"list_owner","owner_kind":"global_var","holder_id":1253,"var_name":"GLOB.held_list","list_id":42},
  {"holder_kind":"list_owner","owner_kind":"list","holder_id":99,"index":2,"list_id":42},
  {"holder_kind":"list_owner","owner_kind":"list","holder_id":100,"slot":"assoc_value","key":"roomnumber","key_tag":6,"key_data":456,"list_id":99},
  {"holder_kind":"suspended_proc_list_owner","proc_id":812,"proc_name":"/proc/do_the_thing","filename":"code/foo.dm","line":41,"field":"arg","index":2,"list_id":42},
  {"holder_kind":"alist_value","alist_id":7,"length":2,"ref_count":1},
  {"holder_kind":"list_owner","owner_kind":"alist","holder_id":7,"slot":"assoc_value","key":"k","key_tag":6,"key_data":321,"list_id":42},
  {"holder_kind":"list_owner","owner_kind":"datum","holder_id":66064,"typepath":"/datum/refholder","var_name":"held_alist","alist_id":7}
]
```

## Ignore Rules

A holder you already know about can be left out of the findings.
`refscanner_set_ignore` (DM: `refscanner_ignore(list/rules)`) takes one rule per
line and replaces the whole list; an empty list clears it. A bad line returns
`line N: <why>` and keeps the old rules. Rules are settings, so
`refscanner_clear` does not remove them.

| Rule | Hides |
|------|-------|
| `/datum/foo` | every var of a holder whose typepath is `/datum/foo` or under it |
| `/datum/foo.bar` | only var `bar` of those holders (`vis_contents` and `vis_locs` work too) |
| `GLOB.name` | that global |
| `/proc/foo` (a path with a `proc` or `verb` part) | every slot of a sleeping or waiting frame of that proc |
| `/proc/foo.local` | only that slot kind of those frames: one of `src`, `usr`, `dot`, `arg`, `local`, `loop`, `outer_loop`, `stack`, `cache`, `cache_key`, `wait_value`, `wait_owner` |

A list or alist is hidden only when an ignored holder reaches it and nothing
else does, following the owner chain down through lists and alists. One that an
ignored holder shares with a real one keeps its finding, and so does everything
inside it, so a rule cannot hide a real leak that happens to share a container
with known noise: an ignored global and a sleeping proc both holding list A,
with A holding list L, keeps L.

The always-on rule is SSgarbage: `/datum/controller/subsystem/garbage` is
ignored with no setup, because its queue holds every victim. Its rows are not
counted below.

Rows the user's rules removed are counted. `refscanner_get_hidden_count` returns
the number for what is buffered right now (DM: `refscanner_hidden_count()`).
Read it first, because `refscanner_get_findings` and
`refscanner_get_findings_json` empty it along with the rows. The text output
starts with `# N row(s) hidden by ignore rules`, and `refscanner_report()` logs
the same line, so an empty report cannot be mistaken for "nothing holds it".

Limits:

- A type rule only reaches holders that carry a typepath: datums, objs, mobs and
  areas. Turfs, images, clients and alists have none, so only `GLOB.` and proc
  rules touch their neighbors.
- Typepaths match by text. A type reparented with `parent_type` is not covered
  by its parent's rule.
- Proc rules match the proc name the report prints. `/proc/name` is what a
  global proc prints; the names a type's own procs print have not been checked.

## Testing

`test/` is a live-BYOND fixture, modeled on dmeow's harness: it builds
the cdylib, compiles the real `refscanner.dm` shim with `dm.exe`, and runs
leak scenarios under a real DreamDaemon. Scenarios cover datum, obj, mob and
global vars, turf vars, a turf's `vis_contents` (through `scan_now`), list
elements, nested list owners, list assoc values, list keys, alist keys and
values, owner chains through alists in both directions (a var or list holding
an alist, an alist holding a list or alist, a list as an alist key, a sleeping
proc's local holding an alist), and a sleeping proc holding the victim through each of:
a local, a list in a local, an argument, a callee's argument, a loop copy, an
outer loop copy, the operand stack and the expression cache. One more parks a
proc on `shell()` so it lands in the client-wait table. `refscanner_scan_now`
is checked on a mob held only by an item in its own contents. The ignore rules
are checked with `scan_now` on a datum held by two vars and a global, and on a
sleeping proc holding the victim as an argument and in a list.

`cache_key`, `wait_value` and `wait_owner` are covered by the fake-heap unit
tests only.

No live scenario covers area vars, image vars, a turf's `vis_locs`, or the
`vis_contents` and `vis_locs` of objs, mobs and images; unit tests over a fake
heap, here and in `byond-heap`, are their only check.
Clients have neither: a headless DreamDaemon has no connected client to hang
one on. `client.screen` and `client.images` were checked by hand instead, with
a throwaway world and a hidden client from `seeker-ctl` on 516.1687, Windows
and Linux: `scan_now` on an obj in `client.screen` and an image in
`client.images` reported `client #0` with var `screen` and `images`, and an obj
held by nothing reported nothing. A scanner built without the walk reported
nothing for the first two. The same setup on 516.1687 Windows checked the
fixed slots: an obj held only by `client.eye` reported `eye` and
`virtual_eye`, one held only by `client.statobj` reported `statobj`, and an obj
held by nothing was freed before the scan.

```bash
pwsh -NoProfile -File run_tests.ps1
```

```bash
cd crates/datum-refscanner && ./run_tests.sh
```

Both build the crate, point `REFSCANNER_DLL` at the freshly built binary
(`refscanner.dm`'s `_refscanner_dll_name()` reads that env var before falling
back to the platform default filename), compile `test/refscanner-test.dme`,
run it, and parse the `REFSCANNER_TEST_RESULT: PASS`/`FAIL N` line.

`test/tests/negative.dm` is the anti-vacuity control: it keeps the victim alive
through a reference the scanner deliberately never walks (a local of the
running proc, not the suspended-procs table), so `del()` reaches `erase_ref`
for real, and it checks the debug buffer for a `pre-erasure scan summary:`
line - proving the empty findings list means "scanned and found nothing", not
"the hook never fired".

## tgstation Test Result

The test case:

```dm
holder.held_ref = victim
GLOB.meow_b = victim
del(victim)
```

produced two pre-erasure findings:

```text
holder_kind=global_var holder_id=1253 var_name=GLOB.meow_b
holder_kind=datum holder_id=66064 typepath=/datum/refholder var_name=held_ref
```

The same run returned `clean=1` from BYOND and zero post-erasure findings. That
means BYOND's own erasure pass nulled both refs; the returned findings are still
useful because they match the owner information tgstation's reftracker would
show before cleanup.
