# byond-speedups

DreamDaemon speed patches that have nothing to do with compiling procs, all on
516.1687 Linux:

- a cheaper string tree rebuild;
- the ref count and var read functions reading a value argument as two halves
  ([dmfast](https://github.com/blue-tarpaulin/dmfast) calls these `argload` and `getvar`);
- an integer test for whether a number is true (dmfast's `truth`);
- five cuts in map sending (dmfast's `seenclear`, `mapskip`, `treeskip`,
  `turfpf` and `msgpool`);
- a hash set that answers the "is it already in the list" scans of `view()`,
  `range()` and their `o` forms (dmfast's `locidx`, covering six scans to its
  four);
- new turf var records linked at the tail of their hash chain instead of the head (dmfast's
  `turfvar`);
- a remembered place for each proc name looked up by name, names a type lacks included (dmfast's
  `procname`, which remembers only the names it finds);
- each type's proc name table cut down to the names it defines, with lookups walking up its
  parents (dmfast's `procshare`, which dmfast measured at about 475 MB less memory on tgstation);
- icon copies that share each source frame's pixels without first making and freeing a zeroed
  buffer per frame (dmfast's `iconcopy`, here with no call or stub left in the loop);
- a flat tile-grid A* replacement for BYOND's built-in pathfinder (`pathfind_step_dir`, backing
  `step_to`, `get_step_to`, `get_steps_to`, and `walk_to`);
- a per-turf and per-area sight-property cache behind `view()`, `oview()`, `viewers()`,
  `oviewers()`, `hearers()`, `ohearers()`, and `dview()` (`sight_cache`);
- batched `overlays +=` / `-=` and `underlays +=` / `-=` list updates (`overlay_batch`);
- SIMD pixel blending and indexed state matching for `/icon/Blend` (`icon_blend`);
- SIMD pixel transforms and lazy clone skipping for `/icon/MapColors`,
  `/icon/SwapColor`, and `/icon/SetIntensity` (`icon_color`);
- single-pass `extractIcon` and direct clone-and-extract for lazy and materialized
  single-state icon copies (`icon_extract`);
- SIMD PNG/DMI encoding (`writeIcon`) and an O(1) LRU op-buffer cache for `/icon/RscFile`
  (`icon_rsc`);
- SIMD case-insensitive ASCII paths for `findtext`, `replacetext`, `uppertext`, and
  `lowertext` (`text_ci`);
- an open-addressed hash table and O(1) free-slot stack replacing BYOND's fixed
  1,024-bucket `turf_slot_intern_hash` and linear free-slot scan (`turf_slot_hash`);
- a shadow hash table for `appearance_intern`'s global red-black tree (`appearance_hash`,
  `BYOND_SPEEDUPS_APPEARANCE_HASH`);
- reverse owner indices for `clients_flag_screen_atom_changed` and `image_notify_clients`
  (`client_notify`, `BYOND_SPEEDUPS_CLIENT_NOTIFY`);
- not a speedup: a guard against innocent players being dropped with "Sequence number N
  expected but 42 received" (a rewrite of dmfast's `hubsock` that covers more sites).

Each one installs on its own and has its own switch.

It also carries one probe that patches nothing: `byond_speedups_turf_slots` reads how long the
chains of BYOND's turf slot hash are, on Linux 516.1659 to 516.1690.

## The string tree rebuild

BYOND finds a string by walking a tree sorted by text, and never balances that
tree as strings are added. Once one lookup misses 1001 times, BYOND throws the
tree away and rebuilds it (`rebalance_strings`). The rebuild collects every
string, sorts them all by text (`sort_string_indices`, 80% to 83% of the time on
a Monkestation boot, measured 2026-11-26), then builds a balanced tree from the
sorted list. Each rebuild freezes the game thread.

The old tree is already in text order. This crate reads it back in order instead
of sorting, and BYOND's own code does the rest: the checksum pass, clearing the
links, building the balanced tree.

Two edits, both made once and never undone:

1. A detour on `rebalance_strings`. Before the real rebuild starts, it walks
   the old tree left, node, right and keeps the string ids in the order it met
   them.
2. The one `call sort_string_indices` inside `rebalance_strings` is rewritten
   to call a shim. If the walk can be trusted, the shim copies the walk's ids
   into the array and returns. Otherwise it calls BYOND's sort. Not a detour on
   the sort itself: the sort calls itself three times, and those must stay
   BYOND's.

### Why the result is the tree BYOND would have built

The walk is used only when all of these hold:

- Every node's id is in the table, and the table slot for that id holds that
  very node. A freed string fails here, before its text is read.
- The text of each node is strictly greater (`strcmp`, unsigned bytes) than the
  one before it. So no two strings are equal, and the order is the one sorted
  order there is.
- Empty text is left out, as BYOND's own collection loop does.
- It found as many ids as BYOND's collection loop did. Together with the first
  three, that makes it the same set.

Then the array handed to BYOND's tree builder equals what its sort would have
made, and the builder is BYOND's own. Any doubt runs the real sort instead, and
`byond_speedups_stats` counts why.

### What it does not cover

- **Only 516.1687 Linux.** The calling convention of the sort (array in `eax`,
  count in `edx`), the array holding string ids, and the call site were read on
  that build only. The recipes in `SPEEDUPS_CATALOG`
  ([byond-catalog](../byond-catalog/README.md)) are limited to it, so any other build
  installs nothing and says so. The two byte masks are unique on every local
  Linux build, which is where a wider range would start.
- **The walk follows tree links; BYOND's rebuild does not.** The rebuild reads
  the table slots. If a node linked in the tree pointed at freed or unmapped
  memory, the walk would read it and could crash where the rebuild would not.
  BYOND's own lookups follow the same links, so such a tree would already be
  broken. `string_release` puts the entry block on `string_entry_freelist_head`
  and frees only its text. The other two users of that freelist on 516.1687
  Linux (`sub_2F3140`, a freelist trimmer with no direct callers, and
  `world_free_tables` at `0x335D30`) only `free()` blocks already on the
  freelist, never live tree nodes.
- **No C++ exception can leave the hook.** A Rust frame cannot be unwound
  through. Nothing the rebuild does throws unless memory is already gone.
- **The two edits are written while the game is running.** Install it during
  init, before anything rebuilds strings.

## Split value loads

GCC made five hot functions read their 8-byte Value argument with one 8-byte
load, right after every caller wrote it as two 4-byte halves. A CPU cannot
forward two pending small stores into one big load, so every call waits for
the stores to reach the cache. On a Monkestation boot without dmeow, fixing it
cut about 15% off the init stages that do fixed work (measured 2026-11-26). The
code is ported from dmfast 8.2.1's `argload` and `getvar` patches (BSD-3, notice
kept in the source) with the same bytes at the same sites.

Two switches, so the two groups can be turned off apart:

- `BYOND_SPEEDUPS_REFCOUNT_SPLIT_LOADS`: `inc_ref_count`, `dec_ref_count` and
  `value_slot_assign`.
- `BYOND_SPEEDUPS_VAR_READ_SPLIT_LOADS`: `get_variable` and `get_instance_var`.

How:

- `inc_ref_count`, `dec_ref_count` and `get_variable` keep their bytes, because
  our recipes and auxtools find them by those bytes. A stub in a page of its
  own copies the prologue, reads the two halves with 4-byte loads, and jumps
  back past the old load. Every `call` to the function is pointed at its stub:
  323, 802 and 61 sites. The scan reads every byte offset of BYOND's code; on
  1687 its set of sites is exactly IDA's set of calls.
- `value_slot_assign` gets 42 bytes rewritten in place, and its tail jump goes
  to the `dec_ref_count` stub. `get_instance_var` gets a jump to a stub at +7.
- Each stub leaves the registers, flags and stack slots that later code reads
  as the stock code would. Which ones later code reads was read in IDA on 1687;
  that the stubs produce the same values follows from their bytes, and the test
  below checks it in a running world.

Left stock on purpose:

- **The `dec_ref_count` call inside `ByondValue_DecRef`.** A DLL that loads
  later scans a copy of BYOND that has our writes in it, and its
  `dec_ref_count` recipe follows exactly that call. Left alone, every recipe
  still resolves to the same address for everyone, whichever loads first. Cost:
  byondapi's `DecRef` keeps the stall.
- **Tail jumps** (`jmp` straight into the function, 5 to `inc_ref_count`, 13 to
  `dec_ref_count`). dmfast leaves them too.

dmeow calls these three functions through auxtools' function pointers, and its
C++ glue writes the Value as two halves right before the call, so it stalled
the same way. dmeow moves those pointers to the stubs after install through
`byond_speedups::fast_entry`.

## Integer truth test

`if(x)`, `x ? a : b`, `!x` and friends go through `value_is_true` and
`value_is_false`, which load a number onto the x87 float stack to compare it
with zero. A number is false exactly when it is +0 or -0, and NaN is true, so
`bits & 0x7FFFFFFF` gives the same answer. Each function's number branch is
rewritten in place (27 and 23 bytes). Callers read only `al`: all 20 calls
were read in IDA, plus the callers of the two small wrappers that return the
answer straight on. dmfast measured about 1.1% in a round. dmeow does its own
truth tests inline, so this only helps interpreted code. Switch:
`BYOND_SPEEDUPS_INTEGER_TRUTH_TEST`.

### What the code patches do not cover

- **Only 516.1687 Linux.** Every replaced range is compared byte for byte with
  the stock code before anything is written, and the call site counts are
  pinned. Any other build, or code somebody else already patched, refuses.
- **No check mode.** These functions hand back nothing a second run could be
  compared against; the proof is the byte-level reading above plus the test
  below.
- **Written while the game runs, and not atomically.** Install during init,
  before other threads run BYOND code.
- **The stub page has no unwind info.** A profiler or debugger sampling inside a
  stub loses that one frame. Nothing in a stub calls out, so a C++ exception
  never unwinds through one.

## Map sending

Eight patches that cut work out of `send_maps`. Each leaves BYOND's own code
writing every message, so what a client gets should not change; that follows
from reading the code, and no run compares the bytes sent. The first five are
ported from dmfast 8.2.1 (BSD-3, notice kept in each source file); the last
three are native fast paths, all in `src/patches/map_send/`.

| Switch (`BYOND_SPEEDUPS_MAP_...`) | dmfast | What it changes |
|---|---|---|
| `SEEN_SWEEP` | `seenclear` | `client_atom_nodes_clear_seen` clears the seen flag on every tracked atom by walking the container's list in id order. A jump at its entry sweeps the container's node pool in memory order instead. A free slot holds 0xFFFF where a live node keeps its red-black color, so the live slots are exactly the list |
| `UNCHANGED_CHECK` | `mapskip` | `client_atom_track_update` builds a 92-byte temporary node just to look an atom up. A stub at its entry answers an atom whose serial and next-on-tile id match its node (set the seen flag, return the flags masked with 0xDCF) with a read-only tree descent, and runs the original for anything else |
| `TRACK_INDEX` | - | While `SEEN_SWEEP` already sweeps a client's tracked-atom pool linearly, populates a small per-worker thread-local open hash table (`(atom_id, node_ptr)`). `UNCHANGED_CHECK` probes that table in one L1 lookup instead of descending the red-black tree, and skips the tree on absent ids. Invalidated at the start of every tick (`map_changes_consume`) and before any node erasure (`prune_dead_atom_nodes`) |
| `WALK_STARTS` | `treeskip` | `send_client_atom_deltas` walks a client's whole list ten times, one per kind of change. Its ten list loads call stubs: the first walk notes where each flag first appears, the later walks start there or get an empty list |
| `TURF_PREFETCH` | `turfpf` | The turf loop's call of `cell_tracking_node_lookup` goes through a stub that prefetches the hash bucket, chain node and obj and mob lists of the turfs a few steps ahead. Reads only |
| `MESSAGE_POOL_REUSE` | `msgpool` | Each map worker that sends builds a pool of 256 messages (about 270 KB) every tick, and the game thread frees it. Detours on the pool's constructor, release and array destroy keep up to 8 freed arrays and rebuild one in place for the next pool |
| `HUD_SYNC` | - | `client_hud_list_sync` clears `seen` across the linked list at `client + 0x330`, iterates `client.screen` via `iter_next`, and calls `value_get_appearance_id` plus `value_vis_contents_revision` per item. A detour keeps a dense per-client shadow vector and scans `client.screen`'s paged pool directly with one atom-table lookup per `/obj` or `/mob`: unchanged ticks return `0` without touching any `HudNode`, dirty appearance/vis_contents ticks update only the changed nodes in place via `appearance_id_assign`, and structural changes fall back to stock |
| `IMAGE_VIS_SKIP` | - | `send_maps_client` walks every node in `client.images` (`client + 0x138`) every tick just to check `img->vis_contents != NULL`. Detours on `value_get_vis_block` and `value_get_vis_contents` record images that allocate `vis_contents`, `map_changes_consume` publishes the sorted active slice and dense bitset before worker dispatch, and a stub at the loop entry skips the walk outright when none exist, probes `client.images`'s RB-tree when `K * 16 < len`, or scans `client.images`'s contiguous paged pool (or sorted list when small/sparse) against the bitset when `K * 16 >= len` |

Each takes `on` (also unset), `check` or `off`. `check` runs BYOND's own code
as well and compares, counting matches and mismatches; the first mismatch per
patch goes to stderr:

- `SEEN_SWEEP`: BYOND's walk and the sweep run from the same flags, every
  slot must come out the same, and the list must hold exactly the live slots.
- `UNCHANGED_CHECK`: where the stub would answer, a second copy of the shipped
  fast-path bytes runs first and must leave the node and result as expected,
  then the node is put back and BYOND's original must agree. Elsewhere the copy
  must report a miss and touch nothing. The original runs second because it
  sets the seen flag too, and would hide a fast path that forgot to.
- `TRACK_INDEX`: checks every lookup in a populated TLS hash table against
  BYOND's red-black tree (hits must return the exact same node; an absent result
  for a node in the tree is allowed only when that node was inserted after
  `seen_sweep`, proven by its `0x20` new flag).
- `WALK_STARTS`: a walk that starts late or is skipped must pass over no node
  carrying its flag.
- `TURF_PREFETCH`: the loop values read from the frame must agree with the
  scan they describe.
- `MESSAGE_POOL_REUSE`: an array is kept only if all 256 messages are back on
  the pool's free list.
- `HUD_SYNC`: snapshots every `HudNode`, runs the fast path, restores any
  mutated nodes via `appearance_id_assign` (preserving appearance refcounts),
  then runs stock `client_hud_list_sync` and checks identical return value and
  node list.
- `IMAGE_VIS_SKIP`: compares the exact `(image_id, vis_contents)` sequence the
  fast path would visit against BYOND's linear `client.images` walk, then lets
  BYOND's loop run.

dmfast's `mapskip` stub ends in a jump through the address of a static, which
this library cannot hold in its code, so the same instructions are built on a
stub page at run time. The other stubs only make relative calls into Rust and
stay Rust functions. Everything here runs on the four map worker threads too,
so per-call state is thread-local.

### What it does not cover

- **Only 516.1687 Linux.** The ten walk sites, the turf loop's frame offsets
  and the globals' operands are fixed offsets read on that build, each checked
  byte for byte before anything is written. On 1687 no relocation sits inside a
  written range and no direct branch lands inside one (from a linear
  disassembly; jump tables were not followed), and the walk function holds no
  float or SSE value anywhere, so its stubs cannot clobber one.
- **Proven in a test world, not a round.** They are on by default, so a dmeow
  build with `speedups` ships them, but no real server has run them yet. Run
  the first round in `check`. Nothing is measured about what they save.
- **The switches are read once.** A patch cannot be flipped mid-round.
- **Written while the game runs, and not atomically.** Install during init,
  before a client connects.
- **No C++ exception may leave a hook.** The pool constructor's `new[]` throws
  only when memory is gone.

## Hub socket guard

The bug: BYOND's socket library keeps one callback per
socket number. A player connection holding a stale copy of a number can overwrite or remove the
callback of the hub connection that is still connecting on that number. The hub connection then
never hears that its connect finished, keeps the number at `link+0x530`, and later closes or
kills it when it belongs to another player.

`src/patches/hub_socket_guard.rs` rewrites dmfast's `hubsock` (BSD-3, notice kept) as a detour and
eight call redirects, with no hand-built bytes:

- **A detour on `SocketLib::RegisterSocketCallback`.** When the number has a pending connect
  (its first entry has `OpenClientSocket`'s adapter as callback), any registration with another
  callback is refused. That covers both the overwrite and the unregister (mode 0). A normal
  connect never goes through here to remove its entry: the adapter calls
  `UnregisterSocketCallback` itself.
- **The eight calls that close or kill `[link+0x530]`** go through a stub that passes the link
  along. The real `CloseSocket` or `KillSocket` runs only when the number is a pending connect
  whose user context is that link. dmfast guards one of these, the close in `link_close`. The
  other seven are `KillSocket` in `link_kill` and in six functions that inline it. They are
  every read of
  `[register+0x530]` in the image, found at install by one mask with a pinned count of 1 close
  and 7 kills.

Cost: one extra pass over the socket table per register call, which BYOND makes right after
anyway. Switch: `BYOND_SPEEDUPS_HUB_SOCKET_GUARD`, `on` (also unset) or `off`. dmfast keeps
`hubsock` opt-in; here it is on by default like everything else.

### What it does not cover

- **Only 516.1687 Linux**, every checked range read live before anything is written. With
  dmfast's `hubsock` already installed it refuses: two of its jumps sit inside the
  `RegisterSocketCallback` bytes this checks.
- **A stale link can still destroy the hub's pending connect** by closing or killing the number
  outright, or through `sub_4854B0`, which unregisters a link's main socket without going
  through `RegisterSocketCallback`. That costs one hub contact. No player is hit, since nothing
  acts on the stale number any more.
- **A connect whose entry was dropped while its socket stayed open leaks that socket**: the
  owner's close is skipped, because the guard only closes a number it can prove is the link's
  own. The other choice is stock's, closing a number that may belong to anything by then.
- **Proven against the real library in a test program, not in a round** ([Testing](#testing)).

## View and range lists

`view()`, `oview()`, `range()` and `orange()` build their result in a growing array, appending
through `add_to_loc_list`. Before most appends BYOND scans the whole array for the value, so a
list of N things costs N squared. `src/patches/loc_list_index/`, ported from dmfast's `locidx` (BSD-3,
notice kept), keeps a hash set of the one array the game thread is building and answers those
scans from it once the array holds 256 values. Below that, BYOND's own loop runs. Switch:
`BYOND_SPEEDUPS_LOC_LIST_INDEX`, `on` (also unset), `check` or `off`. `check` also scans the
array the way BYOND's loop does, answers with that, and counts where the set disagreed; the
first disagreement goes to stderr. Both read the same saved registers, so a wrong register in
the scan table would fool both; the mask test in [Testing](#testing) catches that instead.

The scans, all inlined loops (516.1687 L):

| Stats name | Where | What it looks for |
|---|---|---|
| `cell_objs`, `cell_mobs` | `view_collect_cell_contents` | each obj and mob in a turf or other atom |
| `cell_overlap_mobs`, `cell_overlap_objs` | `view_collect_cell_contents` | mobs and objs whose bounds reach into a turf from elsewhere |
| `view_container` | `view_range_list_build` | the container of an eye that is not on a turf, after the eye's own contents |
| `view_area` | `view_range_list_build` | each visible turf's area |

dmfast covers the first four. Three more loops of the same shape stay stock: the hearers and
viewers builders each have one, for areas, behind a filter that every caller sets to 1 (dmeow's
too), so neither ever runs; `0x2C9320`, a twin of `view_collect_cell_contents` with two more, has
no caller. `hearers()` and `viewers()` gain nothing: they build without scans.

How it knows the set still matches the array: the set holds the stack slot of the array's data
pointer, the slot of its count, and the data pointer and count it last saw. A detour on
`add_to_loc_list` sends an append through that slot to Rust, which checks the array is still the
one the set saw, appends, and adds the value or lets the array go. Each scan rereads the slots
and refills the set when anything differs. The data pointer alone would not do: an untracked
array can grow by `realloc` into the block the tracked one left, with the same count. The one
case it cannot see is an array at the same slot, block and count filled by something other than
`add_to_loc_list`, which `check` mode would show.

Each scan's entry jump goes to a stub on a page built at install: arrays under 256 go back to
BYOND's loop, the rest to a Rust function that returns where the loop would have gone. Every
general register but `eax`, and `xmm0`-`xmm7`, comes back as it was; the x87 stack is not saved,
and the Rust side does no x87 math. `eax` (the loop index) and
the flags are rewritten before they are read at both exits, and the install checks those exits'
bytes. The one exception is a found overlap obj or mob that is the last one, where
`view_collect_cell_contents` returns `eax`: stock returns the loop index there, and no caller
uses the value.

### What it does not cover

- **Only 516.1687 Linux**, every scan, its exits and the append's entry checked byte for byte
  before anything is written. Which register holds what, and which stack slots the array's
  pointers come from, is tested against the recipe masks by `cargo nextest`.
- **Game thread only.** A scan on another thread runs BYOND's loop, and an append to the tracked
  array from another thread lets the array go.
- **Proven in a test world, not a round**, and nothing is measured about what it saves; dmfast
  claims about N times faster with N objects per turf. Run the first round in `check`.
- **`view_container` never finds anything** in practice: a container is not inside its own
  occupant. Only its misses come from the set.

## Turf var records

A turf's changed vars live in 24-byte records hashed into buckets by cell id
(`turf_var_node_get_or_create`).
A bucket's chain holds the same x, y on every z-level. Stock links a new record at the head, so
records made later in the round sit in front of the station's, and every `world.maxz++` rebuild
reverses the chains. A lookup for an old record then walks past all the newer ones.

`src/patches/turf_var_tail_insert.rs`, ported from dmfast's `turfvar` (BSD-3, notice kept), rewrites the
function's 23-byte search loop in place so it keeps the address of the link it is reading. A miss
leaves it on the chain's null end, where the function's own insert code stores the new record, so
records go in at the tail. No stub, nothing extra runs. Lookups still go by key and the heap census
walks every record, so what either returns does not change. dmfast claims about 2.5% in a round on
12 z-levels; nothing is measured here. Switch: `BYOND_SPEEDUPS_TURF_VAR_TAIL_INSERT`, `on` (also
unset) or `off`.

### What it does not cover

- **Only 516.1687 Linux.** The recipe matches the whole function, so the loop and the two jump
  distances it uses are stock bytes or the patch refuses.
- **Written while the game runs, and not atomically.** Install during init.
- **Proven in a test world, not a round.** The digest in [Testing](#testing) covers a map that grows and
  has its chains rebuilt.

## Icon copies

Copying an icon (`icon(I, state)`, `new /icon(I)`, everything a flattening helper like
`getFlatIcon` does) runs `DMGraphic::operator=`, which copies the source's frames one at a time.
For each new frame, stock calls `DMFrameBase()`, which makes a pixel holder with a zeroed buffer of
the world's icon size (`new` plus `calloc`). A few instructions later the loop sees the frame's
holder is not the source frame's, drops it (`free`, `delete`), and takes the source's instead,
adding one to its count.

`src/patches/icon_frame_share.rs`, ported from dmfast's `iconcopy` (BSD-3, notice kept), rewrites 35 bytes
of that loop in place: the constructor call and the holder compare become the same copy of the
frame's `+14h..+1Ch` fields, byte for byte, and a short jump to the loop's own block that takes the
source's holder. No call and no stub run. dmfast instead points the call at a function that builds
the frame on the source's holder and still runs the compare.

Why the frame ends up exactly as stock leaves it: the constructor writes only the frame's holder,
`+4`, `+8` and `+10h`, and its own new holder. The block the jump goes to overwrites those four
fields from the source, and the new holder was freed unseen. Neither skipped compare can be true,
since the new frame comes fresh from `new`. Read in IDA on 1687. dmfast claims `getFlatIcon` about
2.5 to 2.7 times faster; nothing is measured here. Switch: `BYOND_SPEEDUPS_ICON_FRAME_SHARE`, `on`
(also unset) or `off`.

### What it does not cover

- **Only 516.1687 Linux.** The recipe matches the whole loop body from the block the jump goes to
  through the holder compare, so the jump distance holds or the patch refuses. The same mask is
  unique on every local Linux build from 516.1664 to 516.1690 and missing on 516.1659, but only
  1687's code was read.
- **Written while the game runs, and not atomically.** Install during init.
- **Proven in a test world, not a round.**

## Proc name lookups

Calling a proc by name (`call(x, "f")()`, `hascall()`, a proc of `world`, the `operator""()` that
a text conversion looks for) asks `lookup_proc_id_in_name_map`
for the name in a map: an array of 12-byte entries sorted by
the name's string id, each holding the proc ids that override it, their count and a flag byte. It
is a binary search, and on a type with hundreds of procs most steps miss the CPU's cache.

`src/patches/proc_name_lookup.rs`, ported from dmfast's `procname` (BSD-3, notice kept), keeps a table of
4,096 slots of 2 bytes each. A slot holds the index where the last search for a (map, name) pair
ended: where the name was found, or where it would be inserted. The index is a hint. Every lookup
reads the array as it is now and believes the hint only when the neighbors prove it:

- the entry at the index has the name: that is the entry, since a map's names are unique;
- the entry before is below the name and the entry at the index is above it, or the index is
  either end of the array: no entry has the name, since the array is sorted;
- anything else runs the search and stores where it ended.

So a slot written by another pair, or a map that was rebuilt or freed and reused, costs a search
and never changes an answer. dmfast remembers only found names and searches again
for every name a map lacks, which is what `hascall()` on a missing proc and a type with no
`operator""()` ask. What the lookup returns from the entry (the override at `depth`, or 0xFFFF
when the entry is flagged and the caller's flag is set, or when nothing overrides that deep) is
BYOND's own logic, rewritten from its disassembly.

BYOND's function keeps its bytes, since our recipes and auxtools find it by them. Its callers
move: three `call`s and one tail `jmp` (the dispatcher's arm for the world value, tag `0x0E`).
With [procshare](#own-proc-name-tables) on, it takes the one call that reads a type's table, and
this patch moves the other three. Each site is checked live before anything is written, and the
install refuses if the count of either kind differs from 3 and 1 or any site is not stock. Switch:
`BYOND_SPEEDUPS_PROC_NAME_LOOKUP`, `on` (also unset), `check` or `off`. `check` also runs BYOND's
function, answers with its answer, and counts disagreements; the first goes to stderr.

No scan recipe sees the four moved sites. With them written into a copy of the library file,
`verify-recipes` still passes all 254 rows on 1687 and upstream auxtools' `check_recipes` still
finds all 63 names at the same addresses, so a DLL that scans after this one resolves what it
would have resolved before.

### What it does not cover

- **Only 516.1687 Linux.** The recipe's mask is the whole function and is unique on every local
  Linux build from 1659 to 1690, but the four callers and what each one keeps in registers were
  read on 1687 only.
- **A Rust function may clobber more registers than BYOND's.** The stock function touches only
  `eax`, `ecx` and `edx`. At three sites nothing follows the call but a return or the tail jump.
  At the fourth, in `output_to_target`, the code after the call reloads `xmm1` from a stack slot and
  loads `xmm6` and `xmm7` from memory. A longer reading of what follows was not done.
- **Not every site is shown to run.** The test world looks names up in a type's map and in
  `world`'s. No counter tells the four sites apart, so the call in `output_to_target` and the
  small wrapper at `0x374AE0` are covered by the pinned count and by being the same rewrite, not
  by a run.
- **Proven in a test world, not a round**, and nothing is measured about what it saves; dmfast
  claims about 4% on proc calls.
- **Written while the game runs, and not atomically.** Install during init.

## Own proc name tables

When a world loads, BYOND builds a proc name table for every type: the sorted entries
`lookup_proc_id_in_name_map` searches. Each one holds the type's own proc and verb names merged
with its parent's whole table, so every table repeats every name its ancestors have. dmfast puts
that at about 460 MB on tgstation, of which the types' own names are about 2 MB, and measured about
475 MB less memory with its `procshare` patch.

`src/patches/procshare/`, ported from dmfast's `procshare` (BSD-3, notice kept), keeps in each table
only the entries its parents would not answer the same. The one lookup that reads a type's table
(the call after `get_type_proc_name_map`) walks up the parents until a table has the name. On the
game thread the answer, a miss included, goes into a table of 16,384 slots keyed by table, name and
a counter the teardown bumps; other threads walk.

Why the answers do not change: for a name a type only inherits, BYOND's merge puts in a copy of the
parent's entry, sharing the same array of proc ids, with the same count and flag (read on 1687).
A table drops exactly the entries identical to what the walk finds from its parent, so the walk
answers with an identical entry. Like stock, the walk stops at the first table that has the name,
even a flagged entry that the caller's flag hides.

It has three things to handle:

- **Install.** DM calls the init after the world has loaded, so every table is already whole. Each
  one is shrunk in place with libc `realloc` (BYOND grows and frees these arrays with libc), and
  each dropped entry gives back its share of the proc id array through BYOND's `FreeShared`.
  dmfast patches before the world loads and does not need this.
- **A reboot**, which tears every table down and builds them again. The builder's call that merges
  in the parent's table gets a stand-in holding only the parent's answers for the names the type
  defines. BYOND's merge handles each name on its own, so this builds the stock entries for those
  names, `..()` links included, and nothing else. The builder's skip of an empty parent table is
  overwritten, since an empty table no longer means there is nothing to inherit.
- **Teardown.** Each table freed bumps the counter, which makes every remembered answer stale. The
  8 bytes it replaces (`lea ebp,[eax+edi*8] ; cmp word [ebp+4],0`) are redone by a stub on a page
  built at install, since this library cannot hold the counter's address in its own code.

Nothing else in libbyond reads the tables: on 516.1687 the only references to the global are the
builder, the getter, the teardown and the loader, and the getter has one caller.

Switch: `BYOND_SPEEDUPS_PROCSHARE`, `on` (also unset), `check` or `off`. `check` leaves BYOND's
tables whole and builds the shrunk tables as copies beside them, the same way: at install, and
after each merge on a reboot. Every lookup on the game thread answers from BYOND's table and
compares with the walk over the copies; the first disagreement goes to stderr.

### What it does not cover

- **The auxtools debugger's hot reload breaks with it on.** Hot reload reads and rewrites these
  tables directly (`named_procs` and `set_named_procs` in auxtools' `runtime_tables.rs`) and
  expects them whole: it would see an inherited proc as missing and write a wrong `..()` chain.
  Set `BYOND_SPEEDUPS_PROCSHARE=off` when hot reloading. Nothing else in our repositories reads them.
- **Only 516.1687 Linux.** The three recipes are limited to it, and every written range is
  checked byte for byte before anything is written. No relocation and no outside branch target lies
  inside one (read in IDA).
- **`check` mode on a reboot checks the walk, not the stand-in merge.** Its copies are cut from
  BYOND's whole tables, so the stand-in only runs in `on` mode, where the test world's digest after
  the reboot is what covers it.
- **Proven in a test world, not a round.** Nothing is measured here about what it saves; run a
  first round in `check`.
- **Written while the game runs, and not atomically.** Install during init.

## Sight-property cache

`view()`, `oview()`, `viewers()`, `oviewers()`, `hearers()`, `ohearers()`, and `dview()` all fill
`server_view_calc` through `server_view_calc_read_props`, which calls `turf_sight_props` for every
cell in the view rectangle on every call. Each call chases the turf slot, its area, its appearance,
and every direct mob and obj with its appearance to compute four bytes (`transparent`, `light`,
`area_lit`, `infra`).

`src/patches/sight_cache/` detours `server_view_calc_read_props` and keeps an 8-byte lazy-dirty entry
per map cell (local opacity, light, infra, and `area_id`) plus a 4-byte lazy-dirty entry per area:

- **O(1) area updates:** changing an area's `opacity`, `luminosity`, or `infra_luminosity` dirties
  one area entry instead of scanning the map.
- **Invalidation filters:** `set_locs_appearance` skips dirtying when `(opacity, luminosity,
  infra_luminosity)` did not change (so `icon_state`, `overlays`, `underlays`, `dir`, `layer`, and
  `color` edits are free); `obj_link_to_loc`, `mob_link_to_loc`, `obj_unlink_from_loc`, and
  `mob_unlink_from_loc` skip dirtying when the moving atom has `opacity == 0`, `luminosity == 0`,
  and `(i8)infra_luminosity <= 0`.
- **Other writers:** `turf_set_area`, a call-site redirect inside `turf_replace` (at `+0x118`,
  avoiding replay-recorder's entry detour and 36-byte recipe mask), two post-`Del()` call-site
  redirects inside `area_delete`, and `map_resize` (plus pointer/count checks on every read and a
  reboot reset from `byond_speedups_init`).
- **Stale `hearers()` / `viewers()` bug fix:** BYOND only clears `result_flags` when `params_dirty`
  is set, so two calls in a row from the same center keep a newly walled-off mob. This clears
  `result_flags` when `params_dirty == 0`.
- **Unseen-cell skip in `hearers_collect_turf`:** a 27-byte entry stub tests bit 2 (`seen`) of the
  `cell_flags` argument (`[esp+24]`) and returns immediately when clear. Stock walks the turf's obj
  and mob chains and discards every entry when that bit is clear.
- **Wall-corner scratch buffer reuse in `view_calc_compute`:** redirects the wall-corner pass's
  `operator new[]` (`+0xBDC`) and `operator delete[]` (`+0xF65`) to a reusable `Vec<u8>` and
  drops the second of two identical back-to-back `memset(ptr, 0, size)` calls (`+0xBF6`).

Switch: `BYOND_SPEEDUPS_SIGHT_CACHE`, taking `on` (also unset), `check`, or `off`. In `check` mode
every cell in the rectangle is also computed by stock `turf_sight_props` and compared byte for byte;
the first mismatch is written to stderr.

Verified on 516.1687 Linux:
- Crate test suite (`off`, `on`, `check`, plus reboot): 16,391 cells checked, 0 mismatches.
- Seeded 50,000-op randomized fuzz world (spawns, moves, nested containers, deletes, appearance /
  `mutable_appearance` / overlay / `animate()` edits, turf replacements, area swaps and deletes,
  sight flag changes, live map resizes, and 7,703 `view`/`oview`/`hearers`/`ohearers`/`viewers`/
  `oviewers` queries): 494,482 cells checked, 0 mismatches, and bit-identical query digests across
  `off`, `on`, and `check`.
- Coexistence with `libreplay_recorder.so` in one DreamDaemon process in both load orders
  (`byond-speedups` first and `replay-recorder` first): both initialize and run with 0 errors and
  0 mismatches.

Measured on 516.1687 Linux with a synthetic 45x45 moving-center `hearers()` probe (all other
speedups off, median of 3 runs, 4,000 r=7 calls and 1,500 r=15 calls):

| Layout | Objs per turf | r=7 off -> on | r=15 off -> on |
|---|---:|---|---|
| Open room | 0 | 9.88 -> 9.19 us (-7.0%) | 43.26 -> 39.78 us (-8.0%) |
| Open room | 2 | 14.55 -> 11.91 us (-18.1%) | 69.03 -> 51.86 us (-24.9%) |
| Open room | 8 | 21.70 -> 12.47 us (-42.5%) | 103.00 -> 55.30 us (-46.3%) |
| Walled 6x6 rooms | 2 | 14.88 -> 11.24 us (-24.5%) | 69.68 -> 47.25 us (-32.2%) |
| Walled 6x6 rooms | 8 | 21.83 -> 11.61 us (-46.8%) | 102.58 -> 48.76 us (-52.5%) |

## Turf slot probe

Not a patch. A turf slot is one record per distinct look (type, appearance, area and a little
more) a turf has had. Every change to a turf looks its new key up in a hash with a fixed 1024
buckets, and a dead slot stays in its chain until BYOND's slot GC runs, which is rare. So the
chains grow over a round, and every lookup walks one. In a lighting profile in byond-re, that
walk was most of the time a lighting update spent.

```dm
var/line = call_ext("./libbyond_speedups.so", "byond_speedups_turf_slots")()
```

It returns one line of `key=value` pairs:

| key | is |
|---|---|
| `turf_slots` | records in the hash, dead ones included |
| `turf_slots_used` | distinct slots some map cell holds now |
| `turf_slot_cells` | map cells, `maxx * maxy * maxz` |
| `turf_slot_chain_min`, `_median`, `_p90`, `_max` | chain lengths; median and p90 are the 512th and 921st of the 1024 sorted |
| `turf_slot_mean_walk` | records a lookup of an existing slot reads, on average |
| `turf_slot_probe_us` | how long the probe took |

On a failure the line is `turf_slot_probe_error="..."` instead.

It reads every map cell, so it costs time in proportion to the map: about 50 us for the test
world's 6,727 cells. A station map of 255 x 255 x 11 has 715,275 cells and was not timed. Call
it on purpose, not every tick, and only from the game thread: BYOND changes these tables there
without a lock.

Not tied to 516.1687 like the patches: it writes nothing, and its four addresses come from
recipes checked on every local Linux build from 1659 to 1690. The bucket array's recipe matches
the bucket mask (`0x3FF`) and the chain link offset (`+0x14`), so a build that changes either
makes the probe return an error rather than read the wrong thing. Windows has no probe; its
record layout and hash were never read.

## Using it

Standalone, from DM, before anything else patches DreamDaemon:

```dm
var/result = call_ext("./libbyond_speedups.so", "byond_speedups_init")()
// "SUCCESS", or every patch that failed and why, joined with "; "
```

Calling it again, after a reboot for example, returns the first answer. The
library keeps itself loaded, since BYOND may unload a `call_ext` library and the
edits would then point at nothing.

Inside dmeow, build with the `speedups` feature. `dmeow_init` installs it, which
is before byond-tracy's detours and before dmeow resolves its own addresses.
That is fine: every crate linked into one DLL shares one copy of BYOND's code,
taken before any of them writes, so dmeow still sees stock bytes.

**Load order.** Install this before byond-tracy. Both detour
`rebalance_strings`. With tracy first, tracy's shutdown puts the original bytes
back and drops this one's detour without a word: the sort call stays rewritten
but gets no walk, so every rebuild runs the real sort. With this one first,
tracy's zone times the cheaper rebuild.

`BYOND_SPEEDUPS_STRING_REBUILD`, read once at install:

| value | does |
|---|---|
| `on` (also unset) | uses the walk's order whenever it can be trusted |
| `check` | always runs BYOND's sort, then compares it with the walk and counts matches and mismatches. The first mismatch goes to stderr |
| `off` | installs nothing |

Anything else is an error, so a typo does not run as `on`. The eight map
switches, `BYOND_SPEEDUPS_LOC_LIST_INDEX`, `BYOND_SPEEDUPS_PROC_NAME_LOOKUP`,
`BYOND_SPEEDUPS_PROCSHARE`, `BYOND_SPEEDUPS_PATHFIND`, `BYOND_SPEEDUPS_SIGHT_CACHE`,
`BYOND_SPEEDUPS_OVERLAY_BATCH`, `BYOND_SPEEDUPS_ICON_BLEND`,
`BYOND_SPEEDUPS_ICON_COLOR`, `BYOND_SPEEDUPS_ICON_EXTRACT`, `BYOND_SPEEDUPS_ICON_RSC`,
`BYOND_SPEEDUPS_TEXT_CI`, and `BYOND_SPEEDUPS_TURF_SLOT_HASH` take the same three values. The other six take `on`
(also unset) or `off`, with the same rule.

Every switch can also be set in `byond-runtime.toml` in DreamDaemon's working
directory under `[speedups]`, using kebab-case names without the
`BYOND_SPEEDUPS_` prefix (`on`/`check`/`off` or `true`/`false`). Environment
variables override the file, a missing file is ignored, unknown keys are
ignored, and a malformed file or invalid value fails install:

```toml
[speedups]
procshare = "off"
map-track-index = "check"
hub-socket-guard = false
```

`byond_speedups_stats` returns one line of `key=value` pairs: `rebuilds`,
`fast` (rebuilds that took the walk's order), `check_matched`,
`check_mismatched`, `walk_us`, `total_us`, and one counter per reason a rebuild
fell back to the real sort: `bad_sentinel`, `bad_id`, `dead_node`, `cap_hit`,
`null_text`, `not_increasing`, `count_mismatch`, `no_walk`. Then
`refcount_split_loads_inc_calls`, `refcount_split_loads_dec_calls` and
`var_read_split_loads_calls` (call sites moved), `skipped_calls` (sites
something else had already changed, left alone) and `integer_truth_test` (1
when installed). Then per map patch, with `X` its name (`map_seen_sweep`,
`map_unchanged_check`, `map_track_index`, `map_walk_starts`, `map_turf_prefetch`,
`map_message_pool_reuse`, `map_hud_sync`, `map_image_vis_skip`): `X` (1 when
installed, set after its last write), and in `check` mode `X_checked`,
`X_mismatched` and `X_worker_checks` (checks that ran on a map worker thread;
always 0 for `map_message_pool_reuse` and `map_hud_sync`, which run on the game
thread). Plus `map_unchanged_check_unchanged` (atoms the fast path would
answer), `map_track_index_hits` (index hits verified in `check` mode),
`map_walk_starts_late` (walks started late or skipped),
`map_turf_prefetch_followed` (calls whose loop values could be predicted from
the one before), `map_message_pool_reuse_reused` (pools built on a kept array,
counted in `on` mode too), `map_hud_sync_unchanged` / `map_hud_sync_in_place` /
`map_hud_sync_fallback` (counted in `on` and `check` mode), `map_image_vis_skip_active` /
`map_image_vis_skip_max_active` (last and peak count of images with non-empty
`vis_contents`, counted in `on` and `check` mode on the game thread), and in `check` mode
`map_image_vis_skip_skipped` (non-empty `client.images` walks skipped when zero
images had `vis_contents`), `map_image_vis_skip_targeted` (clients handled
via RB-tree lookup), and `map_image_vis_skip_bitset` (clients handled via the
active-id bitset scan). Last, `hub_socket_guard` (1 when installed),
`hub_socket_guard_sites` (calls moved, 8), `hub_socket_guard_registers_refused` and
`hub_socket_guard_closes_skipped`. Then `loc_list_index` (1 when installed, set after its last
write), `loc_list_index_rebuilds` (times the set was refilled from an array),
`loc_list_index_other_thread`, `loc_list_index_tracked_grows` (appends that moved the tracked
array), `loc_list_index_checked` and `loc_list_index_mismatched`, and per scan
`loc_list_index_<scan>_found` and `_missing`: answers the set gave, in `on` and `check` mode.
Then `turf_var_tail_insert` and `icon_frame_share` (1 when installed). Then `proc_name_lookup` (1 when installed),
`proc_name_lookup_sites` (calls and jumps moved: 4, or 3 with procshare on), `proc_name_lookup_found`,
`proc_name_lookup_absent` and `proc_name_lookup_searched` (lookups answered from a slot with the
name found, from a slot with the name proven missing, and by a search), and in `check` mode
`proc_name_lookup_checked` and `proc_name_lookup_mismatched`. Lookups in a map with no entries
count toward `checked` only. Last, `procshare` (1 when installed, set after its last write),
`procshare_dropped` (inherited entries the install removed; in `check` mode, the ones it would
have), `procshare_entries` (entries in BYOND's type tables now, read from every table),
`procshare_merges` (merges through the stand-in, one per type with a parent each reboot),
`procshare_remembered` and `procshare_walked` (lookups answered from a slot, and by a walk),
`procshare_frees` (tables freed by a teardown) and, in `check` mode, `procshare_checked` and
`procshare_mismatched`. Then `pathfind` and its counters, followed by `sight_cache_mode`,
`sight_cache_hits`, `sight_cache_refills`, `sight_cache_invalidations`, `sight_cache_filtered`,
`sight_cache_resets`, `sight_cache_checked`, `sight_cache_mismatches`,
`sight_cache_unseen_skipped`, and `sight_cache_scratch_reused`. Then `overlay_batch_mode`,
`overlay_batch_installed`, `overlay_batch_add_hits`, `overlay_batch_add_items`,
`overlay_batch_sub_hits`, `overlay_batch_sub_items`, `overlay_batch_fallbacks`, and
`overlay_batch_mismatches`. Then `icon_blend_mode`, `icon_blend_installed`,
`icon_blend_icon_hits`, `icon_blend_col_hits`, `icon_blend_frames`,
`icon_blend_sorts_skipped`, `icon_blend_clones_skipped`, `icon_blend_fallbacks`, and
`icon_blend_mismatches`. Then `icon_color_*`, `icon_extract_*`, `icon_rsc_mode`,
`icon_rsc_installed`, `icon_rsc_png_hits`, `icon_rsc_palette_hits`, `icon_rsc_rgba_hits`,
`icon_rsc_direct_frames`, `icon_rsc_sorts_skipped`, `icon_rsc_png_fallbacks`,
`icon_rsc_bare_hits`, `icon_rsc_cache_hits`, `icon_rsc_cache_misses`, `icon_rsc_mismatches`,
and `text_ci_mode`,
`text_ci_installed`, `text_ci_find_hits`, `text_ci_find_fallbacks`,
`text_ci_replace_hits`, `text_ci_replace_noops`, `text_ci_replace_fallbacks`,
`text_ci_upper_hits`, `text_ci_upper_noops`, `text_ci_lower_hits`,
`text_ci_lower_noops`, `text_ci_case_fallbacks`, `text_ci_checked`, and
`text_ci_mismatches`. Then `turf_slot_hash_mode`, `turf_slot_hash_installed`,
`turf_slot_hash_hits`, `turf_slot_hash_misses`, `turf_slot_hash_free_reused`,
`turf_slot_hash_frees`, `turf_slot_hash_resets`, `turf_slot_hash_checked`, and
`turf_slot_hash_mismatched`.

## Batched overlay and underlay updates

Stock `list_append_all` (`+=`) and `list_subtract_all` (`-=`) only have batch
paths for `/list` and `/alist`. For overlay and underlay containers they copy
the right-hand list and call `append_to_list` or `remove_from_list` once per
element. Each single call copies and re-interns the `byond_miscs` id array,
recursively recomputes appearance bounds over every overlay, interns a
throwaway appearance, and calls `set_locs_appearance` - making `overlays +=
list_of_k` quadratic in `k`.

`overlay_batch` (`BYOND_SPEEDUPS_OVERLAY_BATCH`, 516.1687 Linux) detours both
entry points. When the target is an overlay or underlay tag (`0x32..=0x39`,
`0x40`, `0x41`) and the right-hand side is a plain `/list` whose elements can
be resolved without raising a DM error (appearances, plain images, cached or
list-free `/mutable_appearance`, atoms, strings, typepaths, icons, null), it
resolves all elements up front, builds and interns the final `byond_miscs` id
array once, recomputes bounds once, interns the final appearance once, and
calls `set_locs_appearance` once. Any other target or element (such as a
non-`/list` right-hand side, bad list id, or uncached `/mutable_appearance`
with pending filters) tail-jumps to stock with no Rust frame on the stack.

In `check` mode it computes the batched appearance id without mutating the
owner, runs stock, and compares the resulting appearance ids. Measured on
516.1687 Linux (`overlays += L; overlays -= L` pairs on an `/obj`):

| List size | `off` (us/pair) | `on` (us/pair) | Speedup |
|---:|---:|---:|---:|
| 1 | 0.76 | 0.63 | 1.21x |
| 4 | 2.80 | 0.70 | 4.00x |
| 20 | 20.50 | 1.40 | 14.6x |

## Icon blending

Stock `/icon/Blend` pixel work goes through 13 exported C++ functions: seven
icon-on-icon wrappers (`addIconIcon`, `subIconIcon`, `multIconIcon`,
`orIconIcon`, `andIconIcon`, `overlayIconIcon`, `underlayIconIcon`, all
calling `sub_565860`) and six icon-on-color functions (`addIconCol`,
`subIconCol`, `orIconCol`, `multIconCol`, `overlayIconCol`, `underlayIconCol`).
In stock 516.1687 Linux:

- `sub_565860` scans every source `DMGraphic` for each destination `DMGraphic`
  and calls `DMGraphic::sort` on every source graphic inside that inner loop
  (O(N * M) sorts and `strcmp`s across multi-state icons).
- `sub_565860` calls `PixBitsShared::Clone` before checking clip bounds or
  whether a source rect is all transparent.
- All six icon-icon kernels and `multIconCol`/`overlayIconCol`/`underlayIconCol`
  run scalar one-pixel-at-a-time loops through a 64 KB lookup table
  (`byte_7FDE20`), while `addIconCol`/`subIconCol`/`orIconCol` expand 16 pixels
  into scalar byte stores.

`icon_blend` (`BYOND_SPEEDUPS_ICON_BLEND`, 516.1687 Linux) detours all 13
exported entry points:

- skips `DMGraphic::sort` when a graphic's frames are already in canonical
  `(frame, dir)` order;
- indexes multi-state source icons (> 8 states, > 1 destination state) in a
  hash map matching BYOND's exact priority (first exact `(movement, name)`,
  else last empty name with matching movement flag, else `src.graphics[0]`);
- delays `PixBitsShared::Clone` until after clipping, and skips cloning a
  shared frame (`refcount > 1`) on `ICON_OVERLAY`/`ICON_UNDERLAY`/`ICON_OR`
  when the overlapping source rect has all-zero alpha;
- runs native-width SIMD via `fearless_simd` (SSE2 / SSE4.2 / AVX2 / AVX-512)
  using integer `((a * b + 128) + ((a * b + 128) >> 8)) >> 8`, which matches
  BYOND's `InitAlphaTable` for all 65,536 byte pairs, with fast transparent and
  binary-alpha paths. Shifted self-blends (`dst == src` with `x != 1 || y != 1`)
  stay scalar in left-to-right row order to preserve aliasing semantics;
  `size_only` calls fall back to stock.

In `check` mode it clones the destination `DMIcon` with BYOND's copy
constructor, runs both our implementation and stock, and compares return values,
frame metadata, and every pixel byte. Measured on 516.1687 Linux (all other
patches `off`, 32x32 frames):

| Workload | `off` | `on` | Speedup |
|---|---:|---:|---:|
| 20k x 1-state `ICON_OVERLAY` (binary alpha, incl. DM loop) | 31.25 ms | 22.66 ms | 1.38x |
| 20k x 1-state `ICON_OVERLAY` (translucent alpha, incl. DM loop) | 58.59 ms | 32.03 ms | 1.83x |
| 100 x 100-state 4-dir `ICON_OVERLAY` (400 frames) | 61.72 ms | 17.97 ms | 3.43x |
| 100 x 100-state 4-dir `Blend(color, ICON_MULTIPLY)` | 38.28 ms | 7.03 ms | 5.45x |
| 100 x 100-state 4-dir `Blend(color, ICON_OVERLAY)` | 145.31 ms | 14.06 ms | 10.3x |
| 100 x 100-state 4-dir `Blend(color, ICON_ADD)` | 88.28 ms | 3.13 ms | 28.2x |

## Icon color transforms

Stock 516.1687 Linux hits three bottlenecks in `/icon/MapColors` (`mapIconCol`),
`/icon/SwapColor` (`substIconCol`), and `/icon/SetIntensity` (`multIcon`, also
called by `/icon/Blend(number, ICON_MULTIPLY)`):

- `mapIconCol` runs a scalar x87 `long double` loop for 20-float RGBA matrices,
  and GCC's SSE2 16-pixel unpack-with-48-scalar-stack-spills expansion for
  12-float RGB matrices;
- `substIconCol` calls `PixBitsShared::Clone` on every frame before checking
  whether the old color appears in that frame, then scans pixels one byte at a
  time;
- `multIcon` uses the same SSE2 16-pixel / 48-scalar-spill expansion as
  12-float `mapIconCol`.

`icon_color` (`BYOND_SPEEDUPS_ICON_COLOR`, `on`/`check`/`off`, 516.1687 Linux)
detours all three exported functions:

- `mapIconCol`: runs native-width `fearless_simd` `f32` SIMD for 12-float RGB
  matrices (matching stock's 16-pixel SSE2 prefix and `f64`/x87 tail split,
  with `0.5 - 2^-25` rounding exact to `(double)x + 0.5` across all `f32` bit
  patterns) and `f64` SIMD for 20-float RGBA matrices (with an alpha-unchanged
  fast path and identity-matrix clone skip);
- `substIconCol`: scans shared frames (`refcount > 1`) read-only with SIMD
  before cloning (skipping `PixBitsShared::Clone` when no pixel matches), and
  runs SIMD compare-and-select writes across all three stock modes (exact RGBA,
  RGB to transparent, RGB keeping alpha);
- `multIcon`: runs native-width `f32` SIMD on the stock prefix and `f64` on the
  tail, with fast paths for `(0, 0, 0)` blackout and `(1, 1, 1)` identity no-op.

In `check` mode each hook clones the destination `DMIcon` with BYOND's copy
constructor (and copies `mapIconCol`'s matrix before in-place scaling), runs
both implementations, and compares return values, mutated matrix entries, frame
metadata, and every pixel byte. Measured on 516.1687 Linux (all other patches
`off`, 32x32 frames):

| Workload | `off` | `on` | Speedup |
|---|---:|---:|---:|
| 100 x 100-state 4-dir `MapColors` (12-float RGB, 400 frames) | 148.25 ms | 24.53 ms | 6.0x |
| 100 x 100-state 4-dir `MapColors` (20-float RGBA, alpha unchanged) | 600.31 ms | 78.14 ms | 7.7x |
| 100 x 100-state 4-dir `MapColors` (20-float full RGBA) | 603.55 ms | 89.25 ms | 6.8x |
| 100 x 100-state 4-dir `SwapColor` (matching RGBA, 2 swaps/iter) | 37.51 ms | 5.88 ms | 6.4x |
| 100 x 100-state 4-dir `SwapColor` (miss on shared copy, incl. `new()`) | 31.60 ms | 9.70 ms | 3.3x |
| 100 x 100-state 4-dir `SetIntensity(r, g, b)` (400 frames) | 147.43 ms | 14.54 ms | 10.1x |
| 20k x 1-state `MapColors` (20-float full RGBA, incl. DM loop) | 336.03 ms | 82.87 ms | 4.1x |

## Icon extraction

Extracting a state, direction, or frame (`new /icon(dmi, state, dir, frame, moving)`)
is the hot core of `/proc/getFlatIcon` and lazy `/icon/Blend` materialization. Stock
516.1687 Linux does two layers of redundant work:

- `extractIcon` removes every non-matching `DMGraphic` one at a time via
  `DMIcon::remove`, which linearly scans the array and shifts every remaining pointer
  and `index` field on every removal (`O(N^2)`), and unconditionally sorts every kept
  graphic even when its frames are already ordered.
- Both materialized `new /icon(src, state, dir, ...)` (`sub_428CE0`) and lazy
  op-buffer evaluation (`sub_573ED0` leading load+extract and nested `case 0x40` slots)
  copy the entire cached `DMIcon` (every state and frame) via `DMIcon::operator=` /
  `DMIcon::DMIcon(const DMIcon&)` right before `extractIcon` drops every non-matching
  state.

`icon_extract` (`BYOND_SPEEDUPS_ICON_EXTRACT`, `on`/`check`/`off`, 516.1687 Linux)
hooks all four sites:

- detours `extractIcon` with single-pass `O(N)` compaction (updating each kept
  graphic's `index` once) and a sorted-frame fast path;
- intercepts materialized `new /icon(...)` (`new_icon_extract_site`), lazy leading
  `[0x01 rsrc][state][0x40]` prefixes (`icon_ops_eval`), and nested lazy `case 0x40`
  slots (`icon_ops_extract_site`) to clone only the surviving states and frames directly
  from the read-only cached `DMIcon` (sharing `PixBits` refcounts directly), resuming
  `icon_ops_eval` with `has_prev = 1` when additional ops follow.

In `check` mode each extraction compares its output against a fresh stock
`DMIcon::DMIcon(const DMIcon&)` + stock `extractIcon` across return value, header
fields, every graphic's metadata/name/`index`, and every frame's metadata and pixels.
Measured on 516.1687 Linux with a genuine 100-state 4-dir 32x32 `.dmi` (other patches
`off`):

| Workload | `all off` | `icon_frame_share` only | `icon_extract` only | `frame_share` + `blend` + `extract` |
|---|---:|---:|---:|---:|
| `new('big100.dmi', state, dir)` x 2,000 (lazy) | 139.84 ms | 60.16 ms | 6.25 ms (22.4x) | 6.25 ms (22.4x) |
| `new(mat100, state, dir)` x 2,000 (materialized) | 139.06 ms | 55.47 ms | 6.25 ms (22.2x) | 6.25 ms (22.2x) |
| Simulated `getFlatIcon` (500 x 8 lazy layers) | 320.31 ms | 141.41 ms | 25.00 ms (12.8x) | 16.41 ms (19.5x) |
| Simulated `getFlatIcon` (500 x 8 materialized layers) | 317.97 ms | 140.63 ms | 23.44 ms (13.6x) | 17.19 ms (18.5x) |

## Case-insensitive text builtins

Stock 516.1687 Linux runs naive libc per-byte calls in its non-UTF-8 case-insensitive
text builtins:

- `findtext_impl` and `replacetext_impl` call glibc `toupper()` twice per haystack byte
  (recomputing `toupper(needle[0])` on every mismatch), and `replacetext_impl` constructs
  two `StringEditor` objects and runs `DetectEncoding` even when no match or pure ASCII
  output is produced.
- `UpperText` and `LowerText` (inlined in `exec_proc`) unconditionally `strdup` every
  non-empty string, loop byte by byte calling `islower`+`toupper` or `isupper`+`tolower`,
  and intern+free the duplicate even when no byte changed.

`text_ci` (`BYOND_SPEEDUPS_TEXT_CI`, `on`/`check`/`off`, 516.1687 Linux) hooks all four
(`findtext`, `replacetext`, `uppertext`, `lowertext`, plus `findtext_char` and
`replacetext_char` on non-UTF-8 strings):

- detours `findtext_impl` and `replacetext_impl` with naked tail-jump shims that use a
  native-width SIMD (`fearless_simd`) first-and-last-byte case-insensitive scanner, skip
  allocations on zero-match `replacetext`, reuse a game-thread scratch buffer, and pass
  `encoding = 0` and `borrow = 1` to `get_string_id` for pure ASCII outputs; `Ex`
  variants, UTF-8 strings, empty needles, proc-callback or non-string replacements, and
  pre-514 worlds tail-jump straight to stock with no Rust frame on the stack;
- patches the non-empty `UpperText` and `LowerText` blocks in `exec_proc` with a
  native-width SIMD (`fearless_simd`) case scan (returning the original string id
  directly on no-op), stack/scratch SIMD case flip, and borrowing `get_string_id`
  interning (UTF-8 strings run stock's `utf8_to_upper_inplace` /
  `utf8_to_lower_inplace`).

In `check` mode every handled call also runs stock and compares the returned `Value`
(tag and float bits / string id). Measured on 516.1687 Linux (all other patches `off`,
including DM loop overhead):

| Workload | `text_ci=off` | `text_ci=on` | Speedup |
|---|---:|---:|---:|
| `findtext` 64B miss x 200k | 96.88 ms | 35.94 ms | 2.7x |
| `findtext` 512B miss x 100k | 243.75 ms | 20.31 ms | 12.0x |
| `findtext` 16 KB late hit x 5k | 342.19 ms | 1.56 ms | 219.0x |
| `replacetext` 1 KB multi-hit x 20k | 121.88 ms | 17.19 ms | 7.1x |
| `replacetext` 1 KB no-op miss x 50k | 267.19 ms | 10.94 ms | 24.4x |
| `replacetext` 16 KB multi-hit x 1k | 84.38 ms | 9.38 ms | 9.0x |
| `uppertext` 64B mixed x 200k | 70.31 ms | 26.56 ms | 2.6x |
| `uppertext` 64B already upper x 200k | 56.25 ms | 20.31 ms | 2.8x |
| `uppertext` 16 KB mixed x 5k | 307.81 ms | 4.69 ms | 65.7x |
| `uppertext` 16 KB already upper x 10k | 431.25 ms | 3.13 ms | 138.0x |
| `lowertext` 16 KB mixed x 5k | 214.06 ms | 4.69 ms | 45.7x |
| `lowertext` 16 KB already lower x 10k | 396.88 ms | 3.13 ms | 127.0x |

## Turf slot hash table

Every turf appearance, underlay, overlay, `luminosity`, type, or area change interns
its 4-dword `(type_id, appearance_id, area_id, overlay_misc_id)` key through
`turf_slot_intern`. Stock 516.1687 Linux chains all live slots into a fixed
1,024-bucket array (`turf_slot_intern_hash`) - about 58,000 live slots on Monkestation,
giving a median chain length of 56 (mean walk 29.3, max 95) - and on a miss after
`turf_slot_gc` frees high-index slots, linearly scans `turf_slot_table` from index 0
to find a null slot.

`turf_slot_hash` (`BYOND_SPEEDUPS_TURF_SLOT_HASH`, `on`/`check`/`off`, 516.1687 Linux)
detours `turf_slot_intern`, `turf_slot_free`, and `cell_hash_tables_free`:

- seeds an open-addressed `HashMap<SlotKey, u32>` (using a 64-bit mixer so
  `hashbrown`'s SSE2 top-7-bit `h2` control tags stay populated on 32-bit x86) and an
  O(1) `free_slots` stack from `turf_slot_table` at install;
- answers hits directly from the hash table without touching `turf_slot_table` or
  `BYOND_TurfSlot`, and pops freed indices in O(1) on misses;
- preserves BYOND's 24-byte `BYOND_TurfSlot` layout, `appearance_inc_ref` /
  `appearance_dec_ref` and `overlay_misc_id` refcount pairing, `bounds_flags` bit 0
  sync, periodic `turf_slot_gc(1)` at nonzero `0x8000` capacity boundaries, and
  teardown resets across `world.Reboot()`, while avoiding stock's 65,536th-entry
  (`0xFFFF`) slot leak bug when GC trims `turf_slot_count` back to `0xFFFF`;
- in `on` mode, empties `turf_slot_intern_hash[0..1024]` to `0xFFFF` after seeding so
  `byond-tracy`'s periodic bucket walk sees 0 chains instead of chasing freed slots,
  while `byond_speedups_turf_slots` reports our hash table's live count.

In `check` mode stock BYOND continues to own `turf_slot_intern_hash` and allocations
while every `turf_slot_intern` hit and `turf_slot_free` unlink is compared against our
hash table (`56,422` checked calls, `32,750` GC frees, `0` mismatches in `run_tests.sh`).
Measured on 516.1687 Linux (all other patches `off`, including DM loop and
`appearance_intern` overhead):

| Workload | `turf_slot_hash=off` | `turf_slot_hash=on` | Speedup |
|---|---:|---:|---:|
| 20k lighting-style underlay + `luminosity` cycles at 58k live slots (120k hits) | 178.7 ms | 85.8 ms | 2.08x |
| 7,536 new turf looks at 58k -> 65.5k live slots (misses) | 23.9 ms | 14.1 ms | 1.69x |
| 10k new turf looks reusing high-index freed slots past 45k live slots (post-GC) | 243.8 ms | 17.0 ms | 14.3x |

## Faster `/icon/RscFile` (`writeIcon` and op-buffer cache)

Turning a dynamic `/icon` into a resource file (`I.RscFile()`, `fcopy`, `browse_rsc`,
`atom.icon = I`, savefiles, icon cache eviction) runs `sub_427F10` (`icon_save_rsc`):

- **Materialized DMI/PNG path (`writeIcon` -> `iconToPixels` -> `sub_576D30`)**: allocates
  a full RGBA sheet even for single-frame icons, runs a scalar Bob Jenkins hash over every
  pixel before discovering semi-transparent alpha or >256 colors, allocates one `malloc`
  buffer per scanline, and hands them to `libpng 1.2.18` + scalar `zlib` level 6 in
  `libext.so` (where `png_write_find_filter` brute-forces all 5 PNG filters per row in
  scalar C, even on palette-indexed images).
- **Lazy DDMI op-buffer cache (`IconManager + 0xDC`)**: copies the op-buffer with `malloc`
  on every lookup and, once the cache passes 1,000 entries, linearly walks all 1,001
  linked-list nodes to evict expired or oldest entries on every miss.

`icon_rsc` (`BYOND_SPEEDUPS_ICON_RSC`, `on`/`check`/`off`, 516.1687 Linux) detours
`writeIcon` (`_Z9writeIconP8_IO_FILE8IconTypeP6DMIcon`) and `icon_save_rsc` (`sub_427F10`):

- encodes PNG/DMI types (`0`, `1`, `3`) directly into reusable game-thread buffers with
  one `fwrite`, reading single-frame icons straight from `PixBits` without `iconToPixels`;
- classifies binary vs semi-transparent alpha and selects `None`/`Sub`/`Up` RGBA scanline
  filters using `fearless_simd`, builds palettes in one pass with transparent pre-mapped to
  index 0 (emitting `None`-filtered 1/2/4/8-bit palette scanlines), and compresses `zTXt`
  and `IDAT` with a reused `zlib-rs` deflate state (level 2, SIMD-accelerated on x86);
- replaces `icon_save_rsc`'s RB-tree cache with a zero-alloc bare-resource fast path and an
  O(1) `FxHashMap` + doubly-linked 1,000-entry / 600s LRU cache, patching `icon_save_rsc +
  0x5DA` in `on` mode so stock's RB-tree stays empty (and clearing our cache on world reboot).

In `check` mode every encoded PNG is decoded back through BYOND's own `readIcon` and
compared pixel-for-pixel and metadata-byte-for-byte against stock `writeIcon` (`0`
mismatches in `run_tests.sh`), and stock's RB-tree stays live to cross-check cache hits.
Measured on 516.1687 Linux (all other patches `off`, isolating the `I.RscFile()` delta
including lazy materialization and `.rsc` I/O):

| Workload | `icon_rsc=off` | `icon_rsc=on` | Speedup | Sample PNG size (off -> on) |
|---|---:|---:|---:|---|
| 3,000x 32x32 palette icons | 106 ms | 70 ms | 1.51x | 392 B -> 401 B |
| 3,000x 32x32 RGBA icons | 336 ms | 137 ms | 2.45x | 674 B -> 754 B |
| 500x 128x128 palette icons | 77 ms | 38 ms | 2.03x | 472 B -> 567 B |
| 500x 128x128 RGBA icons | 321 ms | 65 ms | 4.94x | 1,126 B -> 1,565 B |
| 500x multi-state `.dmi` sheets | 67 ms | 35 ms | 1.91x | 657 B -> 766 B |
| 20,000x unique lazy DDMI icons (>1,000 cache cap) | 157 ms | 127 ms | 1.24x | - |

byond-re has a bpftrace script that times each rebuild, and it probes the same
call (`0x2D52AD`). It has not been tried with this patch installed; do not run
them together.

## Testing

`cargo nextest run -p byond-speedups --target i686-unknown-linux-gnu` (from WSL) tests the walk
against fake tables: a right-hand chain, a balanced tree, empty text, and each refusal. It also
decodes each view list scan's recipe mask with `iced-x86` and follows the moves from the slot
loads to the loop, so a wrong register or slot offset in the scan table fails it, and tests the
view list set's refill and append rules on a fake array. For the proc name table it fills every
slot with each kind of wrong hint and checks every lookup in a fake map against a plain scan.

`bash run_tests.sh` (from WSL, in this folder) builds the `.so`, compiles
`test/`, and runs a real DreamDaemon in `off`, `on` and `check` mode. The world
makes 200,000 strings in increasing order, which forces a rebuild about every
thousand, and fails unless the stats say what the mode should:

- `on`: every rebuild took the walk's order and none fell back.
- `check`: every rebuild's walk matched BYOND's sort, with no mismatch and no
  fallback.

In every mode it also runs the turf slot probe, gives turfs 3,000 looks none had before, and
probes again: the slot count has to grow by exactly 3,000, which over 1024 buckets means the
probe followed the chain links. Then `world.maxz++` and a third probe has to see
`maxx * maxy * maxz` cells, so the moved cell array was read again.

`off` also switches the code patches off, and `on` and `check` need each of them
installed with no skipped call site. The world prints a digest of ref counts, var
reads and truth answers (+0, -0, 1, NaN, 0.5, -inf, built at run time) that runs
through the patched code, and the script fails unless every mode prints the
`off` run's digest. Breaking each rewrite on purpose fails it: either truth
test's sign mask and the var read stub change the digest, and a wrong half in
the `get_variable` stub or a wrong slot in the assign rewrite kills the world.

The same world builds a 31x31 map of eleven areas in bands of rows, crowds its middle with
1,323 objs and mobs plus 40 whose bounds span 3x3 turfs, and reads all eight view-family procs
from three turfs, a mob in an obj (carrying 300 things) and an obj in a mob, at distances 4, 7
and 10. Each list's length and an md5 of its refs in order go into the digest. In `on` and
`check` it fails unless every scan's set gave both answers (misses only for `view_container`), a
tracked array moved while growing, and nothing disagreed. On 516.1687 (WSL2): 42 refills, 6
moves, 29,154 answers checked, 0 disagreeing. The set always missing, always finding, or one
scan's two exits swapped each fails the run; the swapped exits only through the digest.

For the turf var patch the world grows the map from 4 to 6 z-levels (3,844 cells over 1,024 buckets,
so chains hold several records, and the growth relinks every chain), sets a var on every turf before
and after, changes a band of old ones, and reads all 5,766 back. The count and an md5 of the reads go
into the digest. Writing the wrong offset into the rewritten loop (`lea esi,[eax+8]`) crashes `on`
mode with SIGSEGV.

For the icon patch the world builds an icon from `test/speedups.dmi` (one 32x32 state; DM cannot
draw on a blank icon) with three states, four dirs and two frames each, and copies every state, dir
and frame back out. It draws on one copy and fails unless that copy changed while a fresh copy and
the source did not, then copies the whole icon and inserts a state into the copy. An md5 of the
pixels goes into the digest. Pointing the rewrite's jump 8 bytes too far, past where the frame takes
the source's holder, crashes `on` mode with SIGSEGV in `drawBoxIcon`.

For the proc name patch the world asks `hascall()` and, where it says yes, `call()` for nine names
on four values three times over: two types whose proc names interleave, a child that calls `..()`,
and `world`. Every answer goes into the digest. In `on` and `check` it fails unless the install
moved its sites (3, with procshare taking the fourth), the table gave found and absent answers as well as searches, and nothing
disagreed. On 516.1687 (WSL2): 52 found, 58 absent, 37 searched, and `check` compared 7,592
lookups with none disagreeing (most of them in empty maps, which the first three do not count).
A separate throwaway world calling `hascall(world, ...)` 1,000 times moved the counters by 999
found and one search for a proc `world` has, and by 999 absent and one search for one it lacks.
Dropping either neighbor test from the table's check fails the unit tests.

For procshare the same names are also asked of a chain of four types: `shared_b` defines nothing,
`shared_c` overrides a proc of `shared_a` with `..()` reaching it through `shared_b`'s empty
table, and `shared_d` inherits that and adds a verb. Every run then reboots the world once: the
first boot stores an md5 of every answer, and the second boot asks again after BYOND has torn down
and rebuilt every table, and fails unless the md5 matches. In `on` and `check` it fails unless
procshare dropped entries, the proc name lookup left it its call (3 sites), nothing disagreed, the
remembered and walked paths both ran (`on`) or lookups were compared (`check`), and after the
reboot tables were merged and freed through it. On 516.1687 (WSL2): 16 of 108 entries dropped,
92 kept; 31 merges and 37 frees across the reboot; `check` compared 9,054 lookups with none
disagreeing. Emptying the stand-in fails `on` mode after the reboot, and keeping an override only
when no ancestor has the name fails it too. The unit test builds a tree's tables the way BYOND's
merge does, shrinks them with the real code, and checks every lookup and every stand-in against
the whole tables; walking only the first table fails it.

That world has no client, so for the map patches it only checks that each one
installs in `on` and `check` and stays out in `off`. `run_map_test.ps1` (pwsh
7, from Windows, BYOND pager running) is the test that runs them: it hosts
`test/map/` on WSL's DreamDaemon through `run_map_test.sh` and joins it with a
hidden DreamSeeker from `seeker-ctl`, a private tool that `SEEKER_CTL` points
at. The world puts about 200 objs on a 31x15
map, changes loc, dir, alpha, `pixel_x`, bounds, `step_x`, `vis_contents` and
particles on a few each tick, moves some out of view and back, makes and
deletes some, and fails unless the stats say what the mode should: in `check`,
zero mismatches and nonzero checks for each patch. `-Clients 2` waits for a
second client, which BYOND needs before it sends from its map worker threads
at all, and only then do message pools exist. Two `seeker-ctl` clients share
the pager's key and kick each other, so join the second as a guest with the
seeker MCP tools (`connect` to `127.0.0.1:53727`) while the world says it is
waiting.

Measured on 516.1687 Linux (WSL2), 200 ticks, all zero mismatches:

| Clients | seen sweeps | unchanged checks (fast path) | walks (late) | turf calls | pools reused |
|---|---|---|---|---|---|
| 1 | 593 | 32,509 (28,542) | 1,773 (1,763) | 24,031 | 0 |
| 2 | 1,408 | 76,024 (67,283) | 3,600 (3,579) | 52,577 | 390 of 392 kept |

With two clients, 1,178, 64,092, 3,537 and 44,244 of the first four ran on map
worker threads. Dropping the seen-flag write from the shipped fast-path bytes
fails `check` mode at once. `on` mode passes with one and two clients, still
connected at the end.

The test world never makes a pending connect share a number, so for the hub socket guard it
only checks the install (8 sites) and that both counters stay 0. `bash run_hub_socket_test.sh`
(from WSL) is the test that runs it: `test/hub_socket/host.c`, adapted from dmfast's own host,
links the real `libbyond.so`, loads this library, and drives the socket library and the link
functions with a fake link. It runs nine scenarios with the guard `off` and `on` and fails
unless every line and counter is exactly as expected. Result on 516.1687 (WSL2):

| Scenario | guard off (stock) | guard on |
|---|---|---|
| overwrite: a stale player registers over the hub's pending connect | player callback took the connect | connect callback ran, 1 refused |
| unregister: the same with mode 0 | nothing ran | connect callback ran, 1 refused |
| timer / kill: the link's stale number is another client's open socket | closed | still open, 1 skipped |
| timer-other / kill-other: it is another link's pending connect | closed | still open, 1 skipped |
| timer-own / kill-own: it is the link's own pending connect | closed | closed |
| normal: a connect completes, then a read | both callbacks ran | both callbacks ran |

`timer` goes through `link_close`'s one close, `kill` through `link_kill`'s kill. The six
inlined kills get the same stub but are not run one by one.

With dmeow, `./run_tests.sh --features perf-report,speedups` runs dmeow's suite
with every patch in and auxtools' three pointers moved to the stubs.

With dmeow, from dmeow's folder under WSL:
`DMEOW_TRACY_STAGE=1 BYOND_SPEEDUPS_STRING_REBUILD=check ./run_tests.sh --features perf-report,tracy,speedups`.
Its tracy stage then also checks that the patch compared a rebuild with BYOND's
sort and found no mismatch, with byond-tracy's `rebalance_strings` zone around
the cheaper rebuild. The same command without `DMEOW_TRACY_STAGE` runs dmeow's
normal suite with the patch loaded.

The stats are the proof, not a DM-side lookup. A patched rebuild that was wrong
is followed at once by another rebuild (the lookup that tripped the first one
retries into the wrong tree and trips it again), so DM never sees the tree
wrong. Reversing the walk on purpose fails both modes.

Measured on 516.1687 Linux (WSL2), 200,000 strings: 203 rebuilds, `check`
matched all 203. Time in rebuilds, from the stats: about 2.0 s with BYOND's
sort, 1.04 s with the walk, of which the walk itself is 0.35 s. That world is
kind to BYOND's sort (ids and text order agree), so a real server's gain is
likely larger. A Monkestation boot in `check` mode is the real answer.

## License

MPL-2.0. The patches ported or adapted from [dmfast](https://github.com/blue-tarpaulin/dmfast) are
under BSD-3-Clause; the notice is kept in each source file they apply to and in
[`THIRD-PARTY-LICENSES.txt`](../../THIRD-PARTY-LICENSES.txt), which ships with prebuilt releases.
