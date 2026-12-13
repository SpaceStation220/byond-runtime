# byond-memprofile

A memory analyzer for a running DreamDaemon that names owners.

BYOND's own `GetServerMemUsage` will tell you lists cost 56 KB. It will not
tell you *which* lists, or who is holding them, which is the only version of
the question anyone hunting a leak actually has. This walks the whole heap and
answers it:

```text
lists: 41822 live, 12.40 MB
	/datum/controller/subsystem/machines::processing_machines  4812 elems  38.60 KB
	GLOB.clients                                                 47 elems     400 B
	/datum/reagents::reagent_list -> [3] -> assoc["cached"]     1024 elems   8.20 KB
```

## What a report looks like

Rendered from a census shaped like a real station. This block comes straight
out of the formatter - regenerate it with
`cargo nextest run -p byond-memprofile sample_report -- --nocapture`.

```text
instances: 33523 live, 8 typepaths
	/obj/item/stack/sheet/metal  18412 x  3.93 MB
	/datum/reagent  9004 x  597.92 KB
	/obj/machinery/light  1866 x  491.16 KB
	/datum/reagents  3301 x  219.21 KB
	/image (no typepath)  634 x  60.86 KB
	/client (no typepath)  47 x  59.85 KB
	/area/station/hallway  212 x  25.67 KB
	/mob/living/carbon/human  47 x  20.93 KB

lists: 10 live, 93.98 KB
# 2 lists reached by no named root - a leak, or held only in: running or queued proc frames, or a /pointer or /callee ref
4 of them hold nothing, 224 B - 1 still holding room for 16 elements
	/datum/controller/subsystem/machines::processing_machines  4812 elems  48.02 KB
	/datum/reagents::reagent_list -> [3]  1024 elems  24.02 KB
	list#6  2204 elems  20.02 KB
	/datum/reagents::reagent_list -> [3] -> assoc["cached"]  88 elems  1.02 KB
	GLOB.clients  47 elems  536 B
	/datum/reagents::reagent_list  12 elems  152 B
	/mob/living/carbon/human::status_effects  0 elems  152 B
	/datum/reagents::reagent_list  0 elems  24 B
	/mob/living/carbon/human::status_effects  0 elems  24 B
	list#10  0 elems  24 B
lists by type var: 3 pairs
	/datum/controller/subsystem/machines::processing_machines  1 lists over 1 instances  4812 elems  48.02 KB
	/datum/reagents::reagent_list  3 lists over 2 instances  1036 elems  24.20 KB
	/mob/living/carbon/human::status_effects  2 lists over 2 instances  0 elems  176 B
# 21.59 KB could not be charged to any pair: 1.02 KB shared, 536 B globals, 0 B alists, 20.05 KB orphaned, 0 B too deeply nested
empty lists by type var: 2 pairs, 3 of 4 charged
	/mob/living/carbon/human::status_effects  2 empty  176 B  room for 16 elems
	/datum/reagents::reagent_list  1 empty  24 B

var rows: 43813 set away from their type default, 701008 B
	name  26744 x  417.88 KB
	datum_flags  11902 x  185.97 KB
	reagent_list  3301 x  51.58 KB
	light_range  1866 x  29.16 KB

retained list bytes (refcount-1 approximation):
	/datum/controller/subsystem/machines  48.02 KB
	/datum/reagents  24.20 KB
	/mob/living/carbon/human  176 B
	<shared>  1.02 KB
	<globals>  536 B
	<alists>  0 B
	<orphaned>  20.05 KB
	<too deep>  0 B

storage:
	table pointer arrays: 256.00 KB
	alist records: 72 B (9 live)
	alist trees: 704 B (22 nodes)
	turf var nodes: 6.00 KB
	string table: 18.50 KB (398 live / 512 slots)
	appearances: 1.91 MB (8000 live using 1.83 MB, 45.00 KB unused, 32.00 KB id table)
	parked proc frames: 936 B (3 frames)

not counted: the map, the misc/id array, and running or queued procs
# 47 clients charge their struct and vars only - a client's own buffers are not followed
```

Five things to read for:

- **`list#6`** is an orphan: no named root reaches it. Either a leak or a
  storage class this walk misses, and the count is called out above the table
  rather than left to look like an ordinary row.
- **the `empty lists by type var:` section.** An empty list is not free - 24
  bytes of header each, a 4-byte table slot on top, and sometimes a vector
  remnant, which is why `status_effects` above still has room for 16 elements
  it no longer holds. Its own section because the per-list rows are sorted by
  size and capped, which puts a bare empty at the very bottom of a page it will
  never reach. `3 of 4 charged` is the honest part: the fourth is held by no
  named var, so nothing here can name it.
- **The `storage:` block** includes the [shared appearance pool](#appearances)
  and other memory that belongs to no single typepath. The footer lists anything
  this run could not count.
- **the client footer line.** A client's base size and VarBlock are traced, but
  the buffers it owns are not followed, so its row is a floor rather than a
  total. Areas carry no such caveat - an area owns nothing past its VarBlock.
- **`<shared>` / `<orphaned>` / `<too deep>`** in the retained section are what
  the refcount approximation gives up on - named, rather than quietly spread
  across the types above them.

## Usage

```dm
memprofile_init()          // once at startup
world.log << memprofile_lists()
```

| Proc | What it gives you |
|---|---|
| `memprofile_init()` | Resolves every byondcore address. `""` on success, an error message otherwise |
| `memprofile_census()` | Typepath breakdown, lists with owners, var histogram, retained size and shared storage including appearances |
| `memprofile_lists()` | Just the lists, each named by its owner. Usually the one you want. Top 500 by default; `memprofile_lists(2000)` sees more, up to 25,000 returned; `memprofile_lists("all", "data/lists.txt")` dumps everything to a file |
| `memprofile_var_histogram()` | Which var names cost the most rows |
| `memprofile_diff()` | Changes in types, lists and appearances since the previous call |
| `memprofile_byond_compat()` | This tool's numbers next to BYOND's, for checking |
| `memprofile_coverage()` | Which shared heap tables resolved on this build. The appearance row reports its own coverage |
| `memprofile_base_sizes()` | What one row of each kind costs, decoded from JSON |
| `memprofile_clear()` | Forgets the diff baseline and the debug buffer |

Every census walks the entire heap - seconds on a real world. Call it
deliberately; do not put it on a timer.

## Structured output

Everything above returns text written for a human reading `world.log`. Code
that has to *act* on a census - a watchdog comparing round start to round end,
a leak tracker outside the server - gets the same numbers with a contract:

| Proc | Returns |
|---|---|
| `memprofile_census_json(output_path?)` | The whole census |
| `memprofile_lists_json(row_count_or_all?, output_path?)` | Just the lists |
| `memprofile_var_histogram_json()` | Var-name rows |
| `memprofile_diff_json()` | What moved since the previous call |
| `memprofile_byond_compat_json()` | This tool's `objects` rows plus BYOND's raw report |

Each decodes to an assoc list with an `"ok"` key. On failure `"ok"` is `FALSE`
and `"error"` says why - unlike the text exports, a caller never gets back
something `json_decode()` cannot read.

```dm
var/list/census = memprofile_census_json()
if(!census["ok"])
	CRASH("memprofile: [census["error"]]")
// A world too big to attribute still answers, with the owner-dependent sections
// missing rather than zeroed - so check for the key before reading the array.
if(census["owners_unavailable"])
	world.log << "no list owners: [census["owners_unavailable"]]"
else
	for(var/list/row in census["lists"])
		world.log << "[row["owner"]] holds [row["length"]] elements"
```

`memprofile_coverage()` predates this envelope and keeps its own shape.

### The base-size legend

`memprofile_base_sizes()` answers "what does one row of this cost", so a
consumer rendering a byte column does not have to retype `bytes.rs`:

```dm
for(var/list/row in memprofile_base_sizes()["sizes"])
	world.log << "[row["label"]]: [row["bytes"]] B[row["note"] ? " ([row["note"]])" : ""]"
```

Two things it is for. **`/client` moves between builds** - the struct grew from
1200 to 1208 bytes at 516.1684, and a hardcoded copy is silently wrong on one
side of that. And **`note` carries what the reports have no field for**: a base
size is a floor, most kinds add a var block or an assoc tree on top, and a
client adds buffers this crate does not follow at all. `report::format_footer`
says that last one in prose; the structured footer has nowhere to put it, so it
lives here instead.

`bytes` is a real JSON number rather than one of the exact strings below. Every
value is a compile-time constant under two thousand, which is "small
structural" by the rule in `json`'s module note.

### Big numbers are text

Byte counts and list ids come back as strings, not numbers:

```json
{"list_id": "41822", "owner": "GLOB.clients", "length": "47", "bytes": "536"}
```

BYOND numbers are 32-bit floats, so `json_decode()` is exact only to 2^24
(16,777,216). A rounded byte total defeats the point of a byte report, and a
rounded list id names a *different list*. Run `text2num()` where you need
arithmetic; past 16 million, treat them as labels - the text is exact, the
number would not be.

| Field class | JSON type |
|---|---|
| Identities - `list_id`, ids inside a rendered owner chain | string |
| Magnitudes - every `*_bytes`, instance counts, list lengths | string |
| Signed deltas - every `*_change` | string (DM has no 64-bit integer at all) |
| Small structural - `build`, `ref_count`, `assoc_nodes` | number |
| Flags - `ok`, `costed`, `capacity_sane`, `*_truncated` | bool |

### A file argument dumps everything, as JSON Lines

A returned report is capped at the top 40 rows per section, the same cut the
text census makes. Pass a path to get all of it instead:

```dm
memprofile_census_json("data/census.jsonl")
memprofile_lists_json("all", "data/lists.jsonl")
```

Line 1 holds the totals. Every line after it has a `"row"` key. A full census
writes `"type"`, `"list"`, `"var"`, `"appearance_icon"`, `"appearance_state"`
and `"appearance_holder"` rows.

```bash
head -1 data/census.jsonl | python -m json.tool
jq -r 'select(.row == "list") | [.bytes, .owner] | @tsv' data/census.jsonl |
	sort -rn | head
```

One giant JSON object would not. A real world's census runs to hundreds of
megabytes, and nothing can read the first field out of a document that size
without holding all of it - which is the same 32-bit address space the census
itself is trying not to exhaust.

**The list rows in a dump come out in list-number order, not biggest first** -
hence the `sort -rn` above. Ranking them would mean holding one row per list
while the sort ran, which on a four-million-list world is exactly the allocation
the file route exists to avoid; a dump is one object per line, so whatever reads
it can sort on a machine with memory to spare. A *capped* report is still
ranked biggest-first, in both formats. The switch happens above 65,536 requested
rows, so any row count you would realistically pass keeps the ranking and
anything larger is treated as the dump it is.

**Group rows carry `typepath` and `var`, not a joined `owner`.** They used to
carry both, and the joined form said nothing the two fields beside it did not -
one extra `String` per row, per export, for a world with thousands of pairs.
Build `"[row["typepath"]]::[row["var"]]"` if you want the text. Per-*list* rows
still have `owner`; that one is a rendered ownership chain and there is nothing
else to build it from.

The JSONL header keeps the same top 40 appearance groups as a returned
report. Its nested `*_truncated` flags apply only to that summary. The
appearance rows following the header include every group.

The call itself returns a receipt - `wrote`, `rows`, `total`, `truncated`.
**Check `truncated`.** A path lifts the returned-string ceiling but still
honours a row count you passed yourself, so `memprofile_lists_json(2000,
"data/lists.jsonl")` on a 41822-list world writes a short file, and a short file
otherwise looks exactly like a complete one.

### Both diff exports share one baseline

`memprofile_diff()` and `memprofile_diff_json()` read the same stored census,
and each replaces it. Calling both in a row gives the second one a baseline
seconds old and nothing to report. Pick one, or `memprofile_clear()` between
them.

## What changed for callers

Cutting this crate's own memory use broke four things a DM caller can see, and
none of them is inferable from a diff of the output. In rough order of how
likely you are to trip over it:

| Change | What to do |
|---|---|
| A returned report is capped at **25,000 rows** for `memprofile_lists`, **8,000** for `memprofile_lists_json`. A bigger number is cut down silently | Pass a file path - your count is honoured as written there, and `"all"` streams the lot |
| **A dumped file is in list-number order**, not biggest-first | `sort -rn` on the byte column, or `jq`. Capped reports are still ranked |
| **`ListGroupRow.owner` is gone from the JSON** | Build `"[row["typepath"]]::[row["var"]]"` - that is all it ever was |
| **A list held equally closely by two vars may print the other one's name** | Nothing. Both are real holders and the distance is unchanged |

The last three have their reasoning further down: [dump
order](#a-file-argument-dumps-everything-as-json-lines), [group
rows](#a-file-argument-dumps-everything-as-json-lines), [tie-breaks](#naming-the-lists-costs-two-bitsets-not-forty-megabytes).

The ceilings are the one that is a judgement call rather than a consequence.
100,000 text rows is roughly 10 MB of string that DM has to be handed in one
piece, inside a process that is already short of address space - and the caller
who wants that many rows wants a file, not a log line. The two numbers are the
same byte budget expressed twice, because a JSON row runs about three times the
tab format.

## What the numbers mean

**Diffs beat absolutes.** "Between round start and round end `/datum/reagent`
went 400 -> 90,000" finds a leak. A big type is usually just a big type.

**Retained size is an approximation.** Exclusive bytes under-report badly - a
datum holding a 40 MB list looks 28 bytes wide. Full retained size needs a
dominator tree; this uses the refcount instead. A list with `ref_count == 1`
has one holder, so its bytes are charged to that holder and the chain walked
up. Anything held more than once lands in `<shared>`, which is labeled as
unattributed rather than spread around silently.

**The var histogram is directly actionable.** A `VarArrayEntry` row exists only
where a var is set away from its type default, at 16 bytes each. A var on
`/atom` set on every atom is a concrete thing to go delete.

**Empty lists cost real memory, and the cost is in the count.** 24 bytes of
header each, plus a 4-byte slot in the list table that `empty_bytes` does not
include (that lives in `footer.table_pointer_bytes`). At the several hundred
thousand empty lists a real station carries, that is megabytes with no contents
to show for it.

Some also keep a vector remnant, which `empty_with_capacity` counts - but it is
a remnant, not the whole thing. Measured live on 516.1669: `Cut()` and
`len = 0` free a large vector outright, while removing elements one at a time
shrinks it to a floor of 4 slots. So a cleared 4,000-element list drops to 24
bytes, and the residue where there is one is a fixed 32-128 bytes rather than
anything proportional.

That is why `empty_groups` is ordered by how many rather than by size, and why
it is a separate array: it is the one ordering the ordinary lists view cannot
give, since a bare empty is the smallest row a world has.

## Where the walk is blind

The owner graph visits VarBlock rows (including turfs'), global slots, list
vectors and assoc values, alist trees, client fixed slots, `vis_contents` /
`vis_locs` vectors, and parked proc frames: every sleeping and waiting chain,
callees included, with everything each frame holds
([datum-refscanner's "Sleeping and waiting procs"](../datum-refscanner/README.md#sleeping-and-waiting-procs)). A list
held **only** somewhere else is reported as an orphan.

What is left:

| Gap | Where it lives | Why it matters |
|---|---|---|
| The running call chain | `current_execution_context` and its callers, plus `proc_queue_head`, which holds state only for native calls still on the stack (a built-in proc's arguments, a `Move()` in progress) | Small and gone once the call returns. The census runs inside one of these calls, so the chain is mostly the census's own caller |

**Permanently not enumerable:** `/pointer` (tag 0x3C) and `/callee` (0x58) have
no pointer array to walk - `get_instance_mem_stats` reports them count-only.
They are a residual on the orphan count that no amount of walking will remove.

Two things that are *not* gaps despite how they read:

- `obj+80` and `+84` are **not** `RawList`s and carry no list-table id, so they
  never enter the census's list inventory at all. They are 16-byte anonymous
  `{ Value* data; u32 count; u32 allocated; void* next }` vectors from
  `sub_1F9710` (`byond_heap::raw_types::ValueVector`). The byte arithmetic is
  unaffected - `allocated` sits at `+8` in both layouts. Their *elements* are
  walked, so they cannot leave a list unexplained; what they also cannot do is
  create one.
- Turf, alist and waiting-proc coverage is **conditional**. All three resolve
  only where the census signatures match, and only for a caller that opted
  into `ExtraCatalog::Census`, on either platform. Where they did not run, the
  report's orphan line names them again rather than quietly claiming coverage it
  does not have. The `vis`
  vectors are *not* conditional - they ride the obj/mob/image table walk, so
  they are covered wherever those tables are.

The `vis` vector and suspended-proc closures were **ownership** fixes, not byte
ones: `bytes::value_vector_bytes` and `bytes::suspended_frame_bytes` already
existed, or were added alongside the traversal - either way the storage: block
was never blind to their bytes the way the orphan line was blind to their
ownership. Turf var nodes and alist storage are different: closing *that*
ownership gap (visiting the nodes to find who holds a list) landed the same day
as costing them (charging the nodes' own bytes into the `storage:` block), so
here the two fixes happened to ship together rather than being the same fix.
The census reads map cells for appearance uses but does not charge map storage.

## Appearances

Look for `appearances` under `storage:` in `memprofile_census()`. BYOND shares
identical appearances across atoms and images. Each live record counts once,
even if thousands of objects use it.

The total includes live records, unused slots in the pool and the appearance
ID table. BYOND allocates records in groups of 256 and grows the ID table
separately. Both can keep space after the live count drops.

The live count includes BYOND's placeholder once the pool reaches ID 65535.
BYOND trims empty groups from the end of the pool. The group with the
placeholder stays occupied, so the pool can still hold about 15 MB of unused
slots even after you release every appearance you created.

The estimate excludes pool bookkeeping, allocator overhead and separate
allocations such as filter records, overlay lists and mutable appearance
buffers.

The JSON census and JSON Lines header carry the same row in `footer.storage`.
Find `label == "appearances"`. When `walked` is true, `count` is the live count
and `bytes` is the sum of `live_bytes`, `unused_bytes` and `id_table_bytes`.
The ID table is charged here only. If the manager could not be read,
`walked` is false and the text report says `not resolved`.

`memprofile_diff_json()` reports `appearance_count_change` and
`appearance_bytes_change` as signed decimal strings. Both are null without
two comparable readings.

### Which icons cost the most

The full census ranks live appearances by icon and by icon plus state.
Each row shows the number of distinct records and the space those records
take. Both rankings describe the same bytes. Adding them together would
double the total. Unused slots, the ID table and the reserved placeholder
belong to neither ranking. The icon file's own size is separate.

### What uses the appearances

The third ranking lists the types currently using each icon. A hundred
objects sharing one appearance count as one record in the first ranking
and 100 direct uses here. The profiler reads the current appearance of
each object, mob, map tile, area and image. It also counts entries in
their immediate overlays and underlays, including repeated entries.
It skips empty entries. A layer with no icon of its own goes under
`<no icon>`, even if the renderer would inherit one. Images share a
single `/image` group because the image table has no type paths.

Use counts do not measure ownership. A list can keep a look alive without
anything wearing it. Nested layers, variables, cached pixel offsets and
past turf states can also contribute live records without a direct use.

`memprofile_census_json()` returns `footer.appearance_details` with ranked
`icons`, `states` and `holders` arrays. The first two have `count` and
`bytes`. The third has `typepath`, `direct`, `overlays` and `underlays`.
Every row has `icon_id` and `icon`. A compiled icon normally shows its path.
An icon without a filename shows its ID, such as `icon #2`.

`unlisted` counts live records without public IDs. Check `holders_skipped`
for tables the profiler could not read. If grouping runs out of memory,
`unavailable` gives the reason and the storage total is still available.

## What it does not count

The census excludes storage for the map, the general misc/id array and
running or queued procs.

Turf storage, alist storage and the string table are costed, but
**conditionally** - a build whose census recipes fail, or a caller that skipped
`ExtraCatalog::Census`, leaves them unwalked, and the footer says so per-run
rather than claiming coverage a particular build does not have. Same story for
parked proc frames, which charge every frame of every sleeping or waiting
chain, the same `parent_context` walk `count_running_proc_instances` does. The
client-wait table's own entries (36 or 28 bytes each) are not charged.

Area and client got traced base sizes on 2026-08-02 (60 bytes and 1200/1208
bytes), so both are costed
unconditionally now. The client figure is still a floor: its base and VarBlock
are charged, but the buffers it owns are not followed - the constructor alone
`malloc`s 512 bytes at `client+600`, and `client_teardown` makes 26 `free`
calls. Those offsets were never cross-checked across builds, and the client
struct resized at 1684, so asserting them would be a guess of exactly the kind
the base sizes are not.

Every printed total says all of this in its footer. A number that looks like a
full accounting but silently excludes half the heap is worse than no number.

## Checking it against BYOND

`memprofile_byond_compat()` prints this tool's `objects` section next to
BYOND's own. Five rows - mobs, objs, datums, images, lists - always match
exactly; a sixth, `alists`, joins them (and must also match) whenever the
world has at least one live alist, mirroring the same condition BYOND's own
`GetServerMemUsage` uses to decide whether to print that row at all.

That export is the correctness harness for everything else here. Without it a
table the walk never visits looks identical to a correct scan: the numbers are
just smaller, and nothing says so.

The compatibility check covers only the `objects` section.
The appearance row in BYOND's `prototypes` section uses a different formula.
On 516.1687 it charges 28 bytes per live record, 8 per chunk and the ID table.
The census charges the space reserved for full records, including unused slots.

The two sizings agree on every term in that section. The split stays because the
compat diff proves *which tables* the walk visits, which is independent of
whether the two arithmetics happen to differ.

## Version support

Instance counts and typepaths work wherever `byond_scan` resolves the tables -
Windows 516.1669..=1689, Linux 516.1659..=1689. The turf and alist census
globals cover the same ranges.

**Byte reporting works on both platforms.** Instance offsets are not
platform-independent - the obj-type prototype stride alone is 152 on Windows
and 148 on Linux - so Linux has its own column, re-derived from `libbyond.so`
rather than carried across. The differences include obj
168 vs 172, mob 200 vs 204, the mob-only chain +180 vs +184, the image
sub-object 268 vs 272, the client 1160/1168 vs 1200/1208, plus the
`ExecutionContext` size and its two iterator offsets. Every one of them traces
to a Linux allocation or read site, checked unchanged at 516.1659, 1681 and
1684. An appearance slot takes 236 bytes on Linux and 240 on Windows.

The `ProcInstance` is 144 bytes on both platforms, not 148. BYOND's only
allocation path is a `proc_return_queue` pool pop or `malloc(0x90)`, and all
six sites across both binaries agree.

All seven base sizes trace to an allocation site: datum `malloc(0x1C)`, obj
`malloc(0xAC)`, mob `malloc(0xCC)`, list `malloc(0x18)`, image `malloc(0x50)` at
`0x20C4B0`, area `malloc(0x3C)` in `create_area` (`0x2125F0`), and client
`operator new` in `client_connection_alloc` (`0x1C7B50`). Image was closed on
2026-08-02 and area and client the same day;
`bytes::IMAGE_BASE_VERIFIED` still gates a runtime disclosure in case a future
build reopens the image one.

**The client base is the one size that is not a constant.** It is 1200 bytes on
Windows 516.1659..=1682 and 1208 on 1684..=1687, so `bytes::client_base` takes
the build from `byond_scan::version()`. 1683 was not available to test, and a
struct size has no code site to scan for, so a 1683 world would be charged 8
bytes per client too little. The field offsets show the same 1684 split.

### The owner-edge ceiling

The first live run of any of this - Linux 516.1681, 2026-08-12 - aborted
DreamDaemon. Not a version problem: `census.owner_edges` was an unbounded `Vec`,
one entry per list-typed value anywhere in the world, and on a real station it
grew past four million. The doubling step asked for 160 MB while still holding
80, the 32-bit allocator refused, and `handle_alloc_error` killed the process.
Every other world-sized array here was already either pre-sized through
`dense.rs` or capped by a `MAX_SANE_*`; this was the one that was neither.

It is capped at `census::MAX_OWNER_EDGES` now - 10M edges, about 200 MB - and it
is stored in a `paged::Paged`, which is a `Vec` of roughly-1 MB pages rather than
one block. Both halves matter, and the first fix only got one of them: chunked
`try_reserve_exact` stopped the *doubling*, but `try_reserve_exact` on a full
`Vec` still allocates a new buffer and copies the old one over, so a step near
the top of the budget still held about 104 MB for the length of the memcpy. A
paged array never copies, so the largest single request is one page no matter
how big the edge list gets - and in a 32-bit address space the size of the
largest contiguous request is what fails first, well before the total does.

`owner_edges_seen` counts every reference regardless of the cap, so a world over
it still reports its real size, and `json`'s `list_references` carries that
number out. It is deliberately *not* the stored count any more - see the next
paragraph.

Past the ceiling, anything that names an owner **refuses to render**. That is
not conservatism about missing rows: `resolve_owner_paths` labels each list with
the first edge that reaches it, so a truncated edge list does not report fewer
owners, it reports *different* ones - and an orphan verdict is an owner claim
too.

Refusing to *name* is not the same as refusing to *answer*, though, and both
census exports degrade rather than fail. `memprofile_census()` keeps the four
sections that read no edges and prints the reason where the lists section would
be. `memprofile_census_json()` does the same structurally: it comes back
`"ok": TRUE` carrying an extra `owners_unavailable` key, with the lists array,
the retained block and the four attribution counts (`orphan_lists`,
`groups_total`, `empty_attributed`, `empty_groups_total`) **absent rather than
zero** - `orphan_lists: 0` would be an owner claim about every list in the world,
made by a census that resolved none. `memprofile_lists()` and
`memprofile_lists_json()` are only lists, so they have nothing left to show and
return the reason instead.

### What a real station actually costs

Measured on Linux 516.1681, 2026-08-13, which is the first time any of this ran
on a live world rather than on arithmetic:

| | |
|---|---|
| Live lists | 6,119,511 in 6,306,385 table slots - **96.9% full** |
| List references | 6,822,336, of which 2,937,791 come from the list walk alone |
| Stored owner edges | 6,126,951, so **695,385 (10.2%) were duplicate roots** |
| Instances | 1,521,389 across 16,265 typepaths |
| Whole walk | about 1.3 seconds of frozen server |

Those figures drift between rounds on the same server - a run a few minutes
earlier read 6,813,926 references and 6,111,688 lists. Treat them as a scale,
not as constants.

Three things that settles.

**The dense inventory is right.** A 96.9% fill rate is far above the two-thirds
break-even the section below works out, so `slots * 16` beats `live * 24` on
total bytes as well as on address space.

**The edge ceiling has to clear the list walk on its own.** `census::run` walks
lists first, and that phase alone mints 2.94M edges. Under a 2.5M ceiling the
budget is exhausted before a single named root is seen, and `record_owner`
returns on the truncation flag *before* reaching the dedup.
`owner_edges_deduped` then reads **0**, which looks like "the dedup found
nothing to save" and actually means "the dedup never ran."

**The dedup saves about a tenth, not a half.** When it runs, a real station drops 695,385 of 6,822,336 references - 10.2%, or
roughly 14 MB of edges. Worth having and cheap to keep (a half-megabyte bitset),
but it is not what makes the census fit; the ceiling is. The projection this was
designed against assumed a much fatter ratio, on the theory that one `GLOB` list
held by eight thousand datums mints eight thousand edges. Real DM apparently
does less of that than expected, and 43% of the references the walk sees come
from list-to-list nesting, which is never deduped at all.

### Most of those edges were never going to be read

`owners.rs` uses edges two ways only: `ListIndex`/`ListAssoc` build the
adjacency, and everything else is a distance-1 seed where **only the first edge
per list ever wins** - every later named-root edge for the same list hits an
`if already labeled { continue }` and is discarded. Nothing else reads one:
`retained` takes its ref counts from BYOND's own list header rather than by
counting edges. So a global list held by eight thousand datums minted eight
thousand 20-byte edges, of which the report used one.

`CensusVisitor::is_duplicate_root` drops them at the source, gated on a
half-megabyte bitset of "has a named root already claimed this list". It is
semantically free - the edges it throws away are exactly the ones
`resolve_owner_paths` was going to throw away one pass later - and
`census.owner_edges_deduped` counts them so the saving is visible rather than
folklore. `memprofile_get_debug()` prints it next to the seen and stored counts.

Two things would break it, and both are called out in that method's doc: making
`resolve_owner_paths` prefer some named root other than the first, or adding a
consumer that counts named-root edges. The walk order in `census::run` is what
encodes owner priority instead, and it says so.

### The list inventory

Same shape of hole, closed differently. `lists` is a `census::Lists` - a
`Paged<ListEntry>` indexed by list id, allocated whole from `list_table_count`
before the walk starts. The old fallback when the reservation failed was to
"grow as we go", which was a guaranteed abort dressed as a degradation: a `Vec`
that cannot be handed N slots outright will not be handed the 2N a doubling step
asks for.

There is no partial inventory now - an array addressed by id cannot hold a
prefix - so `Lists::try_new` either succeeds or sets `lists_truncated`, which
disqualifies the same two sections plus `memprofile_diff` (see below). That is a
smaller loss than it sounds, because the allocation that has to succeed went from
one 96 MB request to sixty-odd sub-megabyte ones.

**What the dense inventory costs depends on how full the table is.** A dense array is
`slots * 16` bytes whether or not the slots hold anything; the sparse `Vec` it
replaced was `live * 24`, and `try_filled` writes every slot so none of the tail
stays demand-zero. Below a live-to-slots ratio of about two thirds the total goes
*up*, even as the largest single request drops by two orders of magnitude.
`memprofile_get_debug()` prints "N lists in M table slots" so that ratio can be
read off a live world.

On the station above: **6,119,511 lists in 6,306,385 slots, 96.9% full**, so
dense wins on total bytes too - 101 MB against 147 MB - and by a wide enough
margin that the break-even is not a worry. Keep reading the
number off `memprofile_get_debug()`; one station is one data point.

`memprofile_diff` refuses on a truncated inventory rather than reporting one:
`lists.live()` reads 0, so a diff against a healthy baseline would say every list
in the world vanished. It is the one export that does not route through
`owner_paths`, so `snapshot::record` carries the check itself.

Indexing by id paid for itself three times over: `ListEntry` lost its `id`
field, the `FxHashMap<u32, u32>` that accumulated assoc-node counts during the
walk is gone (they are added straight to the slot), and so is the fold over the
whole inventory that used to merge the two.

**`Lists` has no `len()`, on purpose.** On the old `Vec` it meant "lists the
walk found"; on a dense array it would mean "table slots", and a real world's
table has plenty of empty ones. Every one of ~20 call sites wanted the first,
and the change would have compiled clean and printed millions of phantom
zero-byte rows. So the type offers `live()` and `slots()` and nothing in
between, and every caller had to say which it meant.

### Naming the lists costs two bitsets, not forty megabytes

`resolve_owner_paths` runs a shortest-path search out from every named root. It
used to build a forward index of each list's children plus a queue sized to the
whole table - roughly 42 MB at four million lists, all of it there so the search
could find a parent's children without re-reading the edge list. It re-reads the
edge list now: one sweep per level of nesting, with two bitsets saying which
lists the last sweep reached and which this one is reaching. About a megabyte
together.

That is a real speed trade and the right way round for this crate. Worlds nest a
handful deep, the named-root dedup above has already shortened the edge list,
and a slow report beats an aborted server.

**One caller-visible consequence:** when two holders sit *equally close* to a
list, which one gets printed changed. The old queue picked whichever holder had
been labeled first; the sweep picks whichever edge the walk saw first. Both are
genuine shortest paths and both name a real holder - a list held by two vars at
the same distance can now be filed under the other one. Distance itself did not
move, which is the property that makes `GLOB.machines` beat six levels of
nesting, and `owners.rs` tests it against the old algorithm directly.

The scratch is not the peak here, though: `by_list` is one contiguous
`Vec<u32>` over the whole table, 16 MB at four million lists, and it is the
largest single allocation in the function.

## Layout

| File | Purpose |
|---|---|
| `src/lib.rs` | The DM `call_ext()` exports |
| `src/bytes.rs` | Per-instance byte formulas, both sizing policies |
| `src/appearances.rs` and `src/appearances/` | The shared appearance pool, icon and state rankings, and current uses |
| `src/census.rs` | The visitor - one walk produces every section |
| `src/owners.rs` | Shortest path from a named root to each list |
| `src/retained.rs` | Refcount-1 attribution |
| `src/dense.rs` | Fallible allocation for the per-list arrays |
| `src/bitset.rs` | One bit per list, for the four per-list flags |
| `src/paged.rs` | An array in 1 MB pages, so nothing asks for one big block |
| `src/resolve.rs` | Reading the world's string and typepath tables, in place |
| `src/snapshot.rs` | Census diffing |
| `src/compat.rs` | BYOND's `objects` arithmetic, and reading its report |
| `src/report.rs` | Text formatting, and the row ordering both formats share |
| `src/legend.rs` | The base-size legend `memprofile_base_sizes()` returns |
| `src/json/` | The structured exports - `rows.rs` is the wire types, `build.rs` fills them |
| `src/test_world.rs` | The tgstation-shaped fake census both formatters render |
| `tests/memory_budget.rs` | The allocation counter and the per-stage budgets |
| `memprofile.dm` | The DM-side shim |

Row *order* lives in `report.rs` (`sorted_types`, `sorted_vars`,
`sorted_retained`, `top_lists`) and both formatters call it. Two formatters each
sorting "biggest first" their own way is how a text export and a JSON export
come to disagree about which row is row one, which would make the text report
useless for checking the JSON one.

The traversal itself is not here - it lives in `byond_heap::walk`, shared with
`datum-refscanner`.

## Memory budget

A long-running SS13 world has **millions** of lists - a live one aborted
DreamDaemon at 3.67 million - and this all runs inside a 32-bit process whose
address space is already mostly spoken for, because that is the situation
someone runs a memory profiler in. So this crate's own footprint is a
correctness property, not a nicety, and it is budgeted rather than hoped for.

### What it costs

`cargo nextest run -p byond-memprofile --test memory_budget -- --nocapture` measures a
synthetic 200,000-list world and prints its own numbers. This is what it printed
when the budget was set - a snapshot, unlike the sample report above, which a
test compares against a fresh render:

```text
	stage                  stage peak   still held   allocations
	census built           8601.0 KB    8576.4 KB            25
	owner paths             830.1 KB     781.2 KB             3
	retained attributed      32.6 KB       6.2 KB            11
	report, 500 rows         68.1 KB      64.0 KB           639
	dump, every row           4.1 KB       0.0 KB        200124

	peak 9431.9 KB above a 2.7 KB baseline, largest single allocation 1024.0 KB
	200106 dump lines, 1.00 allocations per line, 38518 bytes of report text
```

**Two different claims live in the table below, and mixing them up is how a
number in a README becomes folklore.** The *measured* column is what that test
prints - a real reading from a real allocator, at 200,000 lists. The *4M* column
is arithmetic: element size times a four-million-list world, the size of the one
that aborted. Nothing in this repo can run a census that big, so the second
column is a projection that happens to be validated at the small end - the two
agree to the kilobyte at 200,000, which is the only reason to believe the
extrapolation at all.

| Structure | Shape | Per element | Measured, 200k | Projected, 4M |
|---|---|---|---|---|
| `census.lists` | `Paged<ListEntry>`, 1 MB pages, indexed by list id | 16 B / table slot | 4.00 MB | 62 MB |
| `census.owner_edges` | `Paged<OwnerEdge>`, 640 KB pages, capped at `MAX_OWNER_EDGES` | 20 B / stored edge | 4.38 MB | ≤50 MB |
| `owners::by_list` | `Vec<u32>`, **one block**, indexed by list id | 4 B / table slot | 781 KB | 16 MB |
| `BitSet` x4 | `Vec<u64>`, indexed by list id | 1 bit / table slot | 24 KB each | 0.5 MB each |
| `retained.by_var` | `FxHashMap<VarKey, VarTotals>` | 80 B / `type::var` pair, plus map slack | 6 KB, with `by_type` | not projectable |
| `top_lists` heap | `BinaryHeap<Ranked>`, bounded by the row limit | 24 B / **reported** row | 12 KB | 12 KB |
| **Peak** | everything alive at once | | **9.2 MB** | **~130 MB** |
| **Largest single request** | | | **1 MB** | **16 MB** (`by_list`) |

Two rows carry a caveat rather than a figure. The **heap** is the one exception
to "measured means measured": at 12 KB it never separates from the rendered text
in the report stage, so both its cells are `(limit + 1) * size_of::<Ranked>()`.
It is in the table because it is the row that does **not** scale with the world,
which is the whole point of it. And **`by_var` does not scale with the list
table** - it is one row per distinct `type::var` pair the world defines, and
nothing here can say how many of those a real station has. Every other 4M cell
is a size times a table count that can be named; that one would be a guess
dressed as arithmetic.

Four things that table is saying:

- **List ids are dense indices into BYOND's list table**, so anything keyed by
  one is an array indexed by id, not a `HashMap`. The `FxHashMap<u32, OwnerSite>`
  `OwnerPaths` replaced cost 21 bytes per bucket and, when it doubled, asked for
  176 MB while still holding the old 88 MB table. Sizing comes from
  `Census::table(HolderKind::List).table_count`, and ids past it are dropped -
  `list_id` is `Value.data` read raw, so a garbage slot masking to tag 15 mints
  one no real list matches.
- **A flag per list is a bit**, not a byte and not a word - 0.5 MB where a
  `Vec<bool>` is 4 MB and a `Vec<u32>` is 16 MB. Four exist: the dedup's
  `seeded`, `retained`'s `uniquely_held` (which *was* a `Vec<u32>` of ref counts
  whose only reader asked `== 1`), and the two frontier sets
  `resolve_owner_paths` sweeps its search over.
- **A report shows forty rows, so it should hold forty rows.** `top_lists` keeps
  the top `limit` in a bounded heap rather than collecting four million and
  sorting. Past 65,536 requested rows it stops ranking and streams the inventory
  in id order, which is what makes a full dump allocate nothing per row.
- **Nothing world-sized is one contiguous allocation** - except `by_list`, which
  is the largest single request left and is called out as such. In a 32-bit
  process the largest *contiguous* request is what fails first: a process with
  900 MB free can still refuse a 96 MB one, and a `Vec` that reallocates also
  holds the old and new buffers at once across the copy. `paged::Paged` splits
  an array into pages indexed by shift and mask, so growth allocates one page
  and copies nothing.

Two rules that are not about size:

- **Big allocations go through `dense`, not `Vec::resize` or `collect`.** An
  allocation failure aborts the process whatever the panic setting (std's
  default handler prints and aborts), so one here kills the server this tool was called in to diagnose. `dense::try_filled` and
  `dense::try_reserve_into` return a `String` the DM caller can read instead;
  `BitSet::try_new` and `Paged::try_push`/`try_filled` are built on them.
- **Per-row work reuses a buffer instead of minting one.** Rendering one list's
  ownership path used to cost about ten `String`s - two per hop plus the join -
  and a full dump renders millions of rows. That is not peak memory, since each
  one is freed almost at once; it is heap *fragmentation*, which is what makes
  the next big request fail. `resolve::Resolver` appends into a caller-owned
  buffer rather than returning an owned `String`, `owners::PathScratch` holds
  the hops as byte ranges into one buffer, and the text writers stream into one
  sink instead of building each section separately and copying it in.

### If you change this, memory goes up by

Every row here compiles, passes the rest of the suite, and prints an identical
report. The right-hand column is what stops it - and where that column says
*nothing*, the change is a judgement call somebody has to make deliberately.

| Change | Cost at 4M lists | Caught by |
|---|---|---|
| A `u32` field on `ListEntry`, or `ref_count` back to `u32` | +16 MB | `const _` size assert, `census.rs` |
| A field on `OwnerSite` | +10 MB at the edge cap | `const _` size assert, `census.rs` |
| `Paged<OwnerEdge>` back to a `Vec` | 48 MB in **one block**, ~96 MB across a growth copy | `memory_budget`'s largest-single-allocation |
| `Lists` back to a `Vec<ListEntry>` | 61 MB in **one block** - slightly *less* total, and unallocatable | same |
| `retained`'s `uniquely_held` back to a `Vec<u32>` | +15.5 MB, transient | `memory_budget`'s retained stage |
| `resolve_owner_paths` back to a forward index and a queue | +41 MB, transient | `memory_budget`'s owner-paths stage |
| `top_lists` back to collect-and-sort | +32 MB | `memory_budget`'s report stage |
| `reserve`ing the typepath-keyed maps | KB - they cap in the thousands | nothing, and not worth guarding |
| Re-adding `ListGroupRow.owner` | one `String` per pair per export | **nothing** |
| A `String` per row anywhere in `write_lists` | no peak at all, and megabytes of fragmentation | `memory_budget`'s allocations-per-row |

The two transient rows are the reason that test measures a **per-stage** peak
rather than only the total. Both arrays are gone before their function returns,
so neither shows up in live bytes at all - and against the total they disappear
into the headroom any budget needs. Measured, at the fixture's scale: widening
the retained bitset costs 780 KB, which is 8% of the 9.2 MB total peak and 25x
the 33 KB stage it lands in.

**What it does not catch:** fragmentation itself, which is not a number any
counter inside the process can see. Allocations per rendered row is the proxy,
and it is a proxy - a run that allocates 200,000 times and frees each one
immediately has a flat peak and a shredded heap. It also cannot say anything
about a *real* world: the fixture is synthetic, and the edge-duplication ratio
that the named-root dedup saves against is a property of real DM code. Read
`memprofile_get_debug()` on a live server for that one - which has now been
done, and the answer was 10.2%, well under what the fixture's shape suggests.
See "What a real station actually costs" above.

### Deliberately not done

- **No `#[repr(packed)]`.** Taking a reference to an unaligned field is UB, and
  it would buy exactly zero bytes: `ListEntry` is 4+4+4+2+1+1 = 16 with no
  padding, and `OwnerEdge` is `OwnerSite` plus a `u32` = 20 with none. The
  narrowing was done in the field *types*, which is where it is free.
- **No `mimalloc` or `jemalloc`.** Both reserve large segments up front. In a
  64-bit server that is how they go fast; in a fragmented 32-bit address space
  it is the opposite of what this crate needs, and it would take address space
  away from the DreamDaemon being diagnosed.
- **No capacity hints on the typepath-keyed maps.** `by_type`, `by_kind`,
  `var_histogram` and `by_var` cap in the thousands regardless of world size.
  Reserving spends memory to save time, and here the trade runs the other way.
- **`report::human` still mints a `String` per call**, which is the 1.00
  allocations per row above and the only per-row allocation left on the dump
  path. Fixing it means threading a scratch buffer through fifteen call sites
  inside `write!` interpolations, for one allocation a row against the ten the
  path used to cost. Worth doing, not worth doing blind - the budget test is
  what would show whether it moved anything.
- **`owners::by_list` is not paged.** It is the largest single allocation left,
  16 MB at four million lists. Paging it puts a shift-and-mask in the inner loop
  of a search that already re-reads the whole edge list once per nesting level,
  so it is a real speed trade that wants measuring first rather than a free win.

`ListEntry` (16 bytes), `Option<ListWalkStatus>` (1), `OwnerSite` (16),
`OwnerEdge` (20) and `VarKey` (8) carry `const` size assertions in the modules
that define them, and `census.rs` asserts both page sizes in bytes. At these
counts one carelessly added field is tens of megabytes. Three of `ListEntry`'s
six fields are narrowed specifically to hit 16 - it has no `id` (the index is
the id), its `ref_count` is a saturating `u16` rather than BYOND's `u32`, and
presence rides in `Option`'s spare bit pattern rather than in a separate `bool`
that would pad the struct to 20.

## Adding a symbol

Do **not** append to `byond-catalog`'s `CATALOG`. `datum-refscanner`
asserts at compile time that the catalog is exactly its own list, so adding to
it is a build error in a shipping crate. It would also cost that crate a
full-image scan it never reads - `unique_match` cannot early-exit, because it
has to prove uniqueness.

Appearances reuse existing lookups in `RECORDER_CATALOG`, `JIT_CATALOG` and
`AUXTOOLS_CATALOG` on covered 516 builds. Only the full census groups
appearances, visits map cells and expands layer lists. Diffs read just the
pool totals.

For new recipes, pick by how the recipe can fail:

| Anchor | Where it goes | Why |
|---|---|---|
| `Anchor::Export` | A private `const` in the consuming module, as `compat.rs` does for the three `GetServerMemUsage` symbols | Export lookup either finds the mangled name or fails loudly. No silent-failure mode, so no harness needed. Do check the name is in `.dynsym` and not merely in the symbol table: `libbyond.so` exports `_ZN8DMStringC1Ev`/`D2Ev` but keeps the `C2`/`D1` aliases local, and `dlsym` sees only the former |
| `Anchor::Signature`, read by this crate | `byond_catalog::{windows,linux}::CENSUS_CATALOG` - **both**, they are separate re-derivations rather than one ported mask - plus a `ScanUnit` and a `validate_forward_unit` arm in `byond_heap::symbols` | A wrong `NthAbsMem` index resolves to garbage and returns `Ok`. `verify-recipes` expectation rows per build are the only guard |
| `Anchor::Signature`, read by nobody | `VERIFY_EXTRA` | Cross-checks and assertions - `turf_var_table_altsig` reaches the same global from a second code site, which is how the first one is known not to be a coincidence |

`CENSUS_CATALOG` is resolved only when a caller passes
`symbols::init_with(ExtraCatalog::Census)`, which this crate does in
`memprofile_init` and `datum-refscanner` also does (turf vars
and alists hold references, so a ref scan that skips them answers "nothing holds
this" for a victim parked in one). It stays a runtime argument rather than a
Cargo feature because features unify across a workspace build - a future
consumer wanting neither should be able to say so without `cargo clippy
--workspace` deciding for it.

Then re-run `verify-recipes` against every locally available build, and
regenerate byond-re's catalogs from the new lists (the byond-catalog README says
how).
