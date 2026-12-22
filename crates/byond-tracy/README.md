# byond-tracy

A proc-level profiler for BYOND 516, built on upstream auxtools (pinned by `rev` in
`Cargo.toml`). It replaces the C
[byond-tracy](https://github.com/spacestation13/byond-tracy). Unlike that one,
it also sees procs dmeow runs as compiled code.

**Status:** records to `.utracy` v3 files ([the v3 spec](https://github.com/auxtools/rtracy3/blob/main/docs/utracy_v3.md)),
and [rtracy3](https://github.com/auxtools/rtracy3) replays them into Tracy. Both halves have been run end to end -
a live DreamDaemon loading the standalone DLL, and one loading dmeow with the
`tracy` feature, each captured and then replayed into Tracy 0.14 with every
zone named and the per-proc call counts matching what the DM source calls.

## Recording

`byond_tracy.dm` is the DM interface: `byond_tracy_start(path, ring_mib, split_mib)`,
`byond_tracy_flush()`, `byond_tracy_move(path)`, `byond_tracy_stop()`,
`byond_tracy_status()`. Each proc comments its arguments and return value.

- `byond_tracy_start(path, ring_mib, split_mib)` with a `split_mib` writes
  `<path>.001`, `<path>.002`, ... instead of one file, and starts the next part
  before the current one passes that many MiB (1800 keeps every part under
  2 GB). It is for getting a capture off a host that chokes on huge files. The
  parts are the one file cut at byte offsets, so `cat x.utracy.* > x.utracy`
  (or `copy /b`) gives back a normal capture, and rtracy3 reads the parts
  directly, given the name without the
  number or any one part. `byond_tracy_status()["path"]` stays the name without
  the number. `byond_tracy_move` carries every part (below).

- Recording starts at the next `server_tick` with no proc running, so a start
  called from a proc shows nothing until that proc returns or sleeps.
- The game thread never waits on a capture that is running, with two small
  exceptions: messages (below), and the lock on the table of `call_ext` names,
  which it takes once per new function name. It pushes
  fixed-size events into a ring (64 MiB by default). A writer thread drains
  that ring every millisecond, compresses about 1 MiB of records per zstd
  chunk, and writes it. Beside each chunk goes a table of how much time each
  proc's zones took, which the writer thread adds up as the zones close, so
  a reader can skip reading every record.
- A full ring drops events rather than wait. Recording resumes at the first
  tick with no proc running that has room, and the file gets one Gap record
  with both drop counts.
- A failed write ends recording, and `byond_tracy_status()` reports
  `writer_error`. DreamDaemon keeps running.
- `byond_tracy_flush()` and `byond_tracy_stop()` do block, until the writer has
  handed everything to the OS. Neither calls fsync: the data survives a
  DreamDaemon crash, not a power loss.
- `byond_tracy_move(path)` renames a running capture's file, so a capture that
  started at the default `data/profiler/<unix ms>.utracy` can be given a real
  name later. The writer thread writes out what it has, closes the file (Windows
  will not rename an open one), renames it, and reopens it for append. If the
  rename fails, as it does across drives, it copies the file and deletes the
  old one. `path` is never overwritten. A move that fails leaves the capture
  recording at its old path, and one that moved but could not delete the old
  copy returns that as the error, with `byond_tracy_status()["path"]` already
  the new path. A split capture moves every part written so far to
  `<path>.001`, `.002`, ... and keeps writing the open one there. It is refused
  if any `<path>.NNN` already exists, even one above the current part. If a
  part cannot move, the earlier ones go back, and the error lists any that
  could not. A move that has to copy (another drive) holds up the game until
  every part is copied, which can be several 1.8 GB files.
- A world reboot finishes the file through auxtools' shutdown hook.
- Timestamps come from the TSC, always, unless `BYOND_TRACY_CLOCK=os` asks for
  the OS monotonic clock (`CLOCK_MONOTONIC` on Linux, QPC on Windows). The TSC
  is not checked first: one TSC-to-ns multiplier is applied to the whole
  capture, so a host whose TSC drifts, a migration, or cores that disagree
  shift zone times with no warning. The OS clock stays right across a KVM host
  migration.
- The OS clock is slower to read than the TSC, so recording costs more per proc
  call. It is coarser on Windows (100ns). On a VM whose kernel clock sits on
  HPET or the ACPI timer, a read can cost about a microsecond.
- `BYOND_TRACY_CLOCK=os` overrides the default; `=tsc` is the same as leaving
  it unset. It can also be set in `byond-runtime.toml` in DreamDaemon's working
  directory under `[tracy]` (`clock = "os"` or `"tsc"`), with the environment
  variable taking precedence, a missing file ignored, and unknown keys ignored.
  Any other value (or a malformed file) makes every start fail.
  `byond_tracy_status()` reports the clock in use.
- The clock is picked on the first timestamp and never changes for the life of
  the process. A switch partway through once put an event stamped on the other
  clock at the front of a capture, and Tracy dropped every zone after it.

## Where zones come from

| Zone | Source |
|---|---|
| Interpreted proc, and a frame the scheduler resumes after a sleep | A detour on `exec_proc`. A resumed frame arrives with `ProcInstance+0x18` already set |
| Compiled proc (dmeow) | dmeow's compiled-proc hook (`native_call_hook` in dmeow's `src/runtime/native_call.rs`) calls `native_enter` and `native_exit` around the native body, and so does its runner for a woken frame |
| Tick | A detour on `server_tick`, plus a frame mark at its entry |
| Map send | A detour on `send_maps` |
| `call_ext` into a native library | Detours on the functions that resolve and invoke it; see the `call_ext` zones section below |
| Linux map-send phases | Six whole-function detours on Linux 516.1687; see the Linux map-send phases section below |
| Hard delete (`del()`) | Detours on `erase_ref`, `erase_image_ref` and `scan_mem`; see the hard-delete zones section below |
| String tree rebuild (Linux) | A detour on `rebalance_strings`; see the string tree rebuild section below |
| Turf slot GC (Linux) | A detour on `turf_slot_gc`; see the turf slot plots section below |
| Replay recorder tick and its five phases | The recorder links this crate in, or runs beside another copy of it. It finds `byond_tracy_replay_begin` and `byond_tracy_replay_end` in the loaded modules when a recording starts and opens the zones itself, so load the recorder after byond-tracy. An unknown location number opens nothing, so a newer recorder beside an older profiler is safe |
| dmeow building a proc, on the game thread | The same `overhead::Span` dmeow already subtracts build time with, so the zone covers exactly what the proc that triggered the build is not billed for: lowering, a build done on the game thread, and installing one a worker finished |
| dmeow building a proc, on a compile worker | `register_thread` and `ProcCompileZone` in `src/workers.rs`, called from dmeow's `jit::queue::worker_main`. The zone is named after the proc being built, and `emit` / `optimize` / `codegen` nest inside it |

A compiled proc's zone closes after its caller's argument references are
released (`native_call_hook` releases them, then calls `native_exit`). So when
an argument holds the last reference to something, freeing it, and any `Del()`
that sets off, lands
in the callee's zone, as it does for an interpreted callee. A capture from a
dmeow older than that change bills it to the caller instead, so rounds
19613, 19658 and 1017 read compiled callers such as `/datum/tgui/send_update`
too slow by self time.

`exec_proc` and the `call_ext` functions resolve from `byond_scan`'s
`JIT_CATALOG`, `server_tick` and `send_maps` from `TRACY_CATALOG`. Only builds
each recipe was verified on are accepted. The core detours (everything above
except the hard-delete and string tree ones) all go in, or none do. Those two
groups are optional; see below.

## `call_ext` zones

Every `call_ext` into a native library gets a zone nested under the proc that
made it, named after the library function exactly as the DM string spells it
(`byond:name` keeps its prefix). Tracy shows the library string as the zone's
file. Calls through a `load_ext` handle get the same zone. Interpreted and
dmeow-compiled procs both go through the same BYOND functions, so both show up.

| Platform | Detoured | Zone covers |
|---|---|---|
| Windows | `call_ext_invoke`, `call_ext_loaded_invoke`, and `load_ext_make_ref` to learn a handle's name | Looking the function up and calling it |
| Linux | `ext_lib_resolve_function` to learn names, `ext_func_invoke` for the zone | Calling it |

How the name gets to the zone: BYOND forgets the function's name once it has
resolved it. Windows reads both strings on each call while a capture records.
Linux remembers the name against the resolved function pointer (Windows
handles: against the handle's id) the first time it sees it, so the steady state
is one hash lookup per call, even with no capture running. The names live in
`src/external.rs` and reach the file as ExternalName records
([spec](https://github.com/auxtools/rtracy3/blob/main/docs/utracy_v3.md#externalname)).

- A call whose name was never learned shows as `call_ext`. That is a handle
  made before the profiler loaded, or a Linux call whose lookup failed.
- At most 4096 distinct names per process. Past that, new ones show as
  `call_ext`.
- Every `call_ext` pays for a detour whether or not a capture is recording.
- The wrappers are in `src/external.cpp`, and the zone closes from a
  destructor like the others.
- 516.1689 gave three of these functions one more argument at the end of the
  list, and their await forms stop throwing. The wrappers always forward one extra
  trailing argument, which an older build never reads, so one library covers
  both. Run live with every hook installed on 516.1688 and 516.1689, Windows and
  Linux (2026-11-16). Dropping the argument crashes 516.1689 on its first
  `call_ext`.
- A `byond,await:` call's zone covers only the call that parks the proc, not
  the wait. On 516.1689 the call returns normally; through 516.1688 it leaves by
  a C++ exception, which the destructor also handles.

## Linux map-send phases

Linux 516.1687 captures include `map client send`, with nested `map update chunks`,
`map changed turfs`, `map turf chunk info`, `map vis check`, `map turf loop`,
`map atom changes`, `map mob changes`, `map turfmap updates`, and `map animations`
zones. Atom changes is shared by several emission passes, so its name deliberately
does not claim that it measures only objects. Mob changes includes its nested atom
emissions.

On the main thread, `send_maps` nests `map changes consume`, `map deleted images`,
`map hud update`, `map statpanel`, `map client prep`, `map worker dispatch and wait`
(pool setup, dispatch, and waiting for completion), and `map worker callbacks`
(the two `DungThreadManager::ProcessCallbacks` drains after worker dispatch).

Each map worker registers once on its first per-client send. Workers have separate
thread IDs and rows named `BYOND map worker`; serial sends stay on `Main`. Worker
time overlaps, so adding it together does not give the main thread's elapsed time.
These zones use the bounded worker buffer and its gap recovery between clients;
they do not read or enable BYOND's built-in SendMaps counters.

The six whole-function detours install only on Linux 516.1687; every applicable
address must resolve before installation starts, and a failure rolls the whole
group back. The eleven sub-phase zones (`30..=40`) are optional call-site `rel32`
patches inside `send_maps` and `send_maps_client`: every site checks its `0xE8`
opcode and original displacement before writing any bytes, so a conflict skips
the sub-phase group (reported in `skipped_hooks`) without breaking the profiler.
Other builds and Windows retain the outer map-send zone. Existing v3 captures
still replay. Older rtracy versions show the new locations under their generic
`engine` fallback. No DM interface changes are required.

The two-client live fixture is `test/send_maps.dme`. It changes objects, mobs,
turfs, and animations, records two captures separated by an unrecorded interval,
and prints mean `world.map_cpu` for each interval. Set `BYOND_TRACY_DLL` to the
standalone or dmeow-linked library and `SENDMAPS_OUTPUT` to an output prefix.
Run with `-map-threads 1` and `-map-threads 4`, connecting two real clients each
time. The mean is a smoke-test observation, not a controlled overhead benchmark.

The live fixture covers standalone and dmeow-linked loading, serial and threaded
sending, and capture restart (run 2026-10-16). No reliable overhead percentage
is established.


A capture with `call_ext` zones needs a current rtracy3. A reader that does not know the ExternalName record cannot find the
next record after it, so it throws away the rest of every chunk holding one.
The map-phase locations above are different: an old reader just shows them as
`engine`.

## Hard-delete zones

`del()` makes BYOND find and null out every place that still points at the
object. Its time used to land as self time on the proc that called `del()`.
Three zones now split it out:

| Zone | What it covers |
|---|---|
| `erase_ref` | The whole cleanup for one deleted object |
| `erase_image_ref` | Inside `erase_ref`, only for a turf or an area: a look through every image in the world for ones attached to the object |
| `scan_mem` | Inside `erase_ref`: the walk over globals, variables and lists. It is most of the work, and it also appears on its own when the map is resized |

- A datum, obj or mob delete shows `erase_ref` with `scan_mem` inside. An area
  delete adds `erase_image_ref` in front of the `scan_mem`. A plain `new /turf`
  over an old turf did not reach `erase_ref` at all in the test world.
- `erase_ref` skips the walk when its count of references still to find is 0 or
  no world is loaded (`world_path` is null), so a delete can show `erase_ref` with
  no `scan_mem` inside.
- A thread nobody registered records nothing. Whether `erase_ref` ever runs off
  the game thread is not known.
- These three detours are optional. If one cannot be found, was not verified on
  the running build, or fails to patch, the profiler still loads without it and
  `byond_tracy_status()["skipped_hooks"]` says why. `erase_image_ref` is only
  verified on 516.1687 to 1690. `erase_ref` and `scan_mem` cover 1659 to 1690.
- BYOND leaves `scan_mem` by throwing `GarbageScanFinished` once the last
  reference is found. That is its normal end, so the zone closes as normal. The
  wrappers are built with `/EHs` on MSVC. Without it MSVC emits no cleanup when
  an exception passes through, so the zone would never close.
- Procs that call `del()` show less self time than in older captures, because
  the delete's own zones are subtracted from their caller.
- `erase_ref`'s byte mask wildcards its first bytes, because a 5-byte jump
  detour overwrites them. That is what lets `datum-refscanner` and this profiler
  both patch it whichever loads first. Checked live on Windows in both orders,
  and offline against patched copies of the 516.1687 Windows and Linux binaries.
- dmeow's delete watch (`src/runtime/hard_delete.rs` there) hooks
  `erase_ref` too, and never takes its hook off. Linked into dmeow, this
  profiler installs after it, on top of its jump. dmeow's tracy stage checks
  that both see the same delete, live on 516.1687 Windows and Linux
  (dmeow's `test/tests/tracy.dm`). Disabling dmeow's hook while this one
  is live would write BYOND's bytes back over this one's jump.

## String tree rebuild zone

BYOND finds a string by walking a tree sorted by text. When one lookup misses
1001 times, it throws the tree away and rebuilds it balanced, which sorts and
relinks every string in the table at once. The `rebalance_strings` zone covers
that, nested under the proc whose string lookup tripped it. Strings made in
sorted order chain up and trip it; new objects' ref strings are the suspected
cause of map-init `/REF` stalls seen on Monkestation. The sort is 80% to 83%
of one rebuild's time (measured 2026-11-26).

- Linux only. Windows runs the same rebuild as a copy inlined into its tree
  search, so a hook on the function would only see world load there.
- The rebuild at world load is never recorded, since recording starts at a
  tick.
- Optional like the hard-delete detours: a miss shows in
  `byond_tracy_status()["skipped_hooks"]`. Verified 516.1659 to 1690.
- With [byond-speedups](../byond-speedups/README.md) installed first, the zone times the
  cheaper rebuild. Installed after tracy, its detour on the same function is
  lost when tracy shuts down.

## Turf slot plots

Linux, 516.1659 to 1690. A turf slot is one record per distinct look a turf has had. Every turf
change looks its new look up in a hash with a fixed 1024 buckets, and a dead slot stays in its
chain until `turf_slot_gc` runs, so chains grow over a round and every lookup walks one. In a
lighting profile that walk was most of an update's time. While a capture records, this profiler
walks the chains itself and graphs them:

| Plot | Is |
|---|---|
| `turf slots` | records in the hash, dead ones included |
| `turf slot chain median`, `turf slot chain p90` | chain length at the 512th and 921st of the 1024 sorted |
| `turf slot mean walk` | records a lookup of an existing slot reads, on average |
| `turf slot sample us` | what the walk itself cost |

- **When it walks:** on the first tick of a capture, every 30 s after that, and one tick after a
  `turf_slot_gc` run (at most once a second). The walk runs before the `server_tick` zone opens,
  so `turf slot sample us` is the only place its cost shows.
- **What a walk costs**, measured on 516.1687 with `test/turf_slots.dm`: 0.4 ms at 20,000 slots,
  2.3 to 2.7 ms at 60,000, 5.8 to 6.6 ms at 115,000. That is why the interval is 30 s. A fresh
  MetaStation has about 57,000 slots.
- **`turf_slot_gc` is a zone** (engine location 22), nested in whatever turf change or tick called
  it. BYOND calls it every tick and it mostly returns at once, so most of those zones are
  nanoseconds long and a real run is the long one. The hook counts real runs by watching the tick
  BYOND stores when one happens: `byond_tracy_status()["turf_slots"]` holds the last sample
  (`slots`, `median`, `p90`, `max`, `mean_walk`, `sample_us`), `walks` so far and `gc_runs`. The
  hook never walks the chains from inside the call, because `turf_slot_intern` is still
  mid-update when it runs.
- **A count can read one low.** On 516.1687 Linux, a GC run that frees nothing when the table
  reaches 65,536 entries makes BYOND hand out the end-of-chain id for the next look, and that
  record never joins a chain. The walk cannot see it, so `turf slots` is one under the true record
  count from then on (until a reset).
- **If a chain links to an empty slot**, the walks stop for the rest of the process and one
  `Warning` message says which bucket.
- **Optional like the hard-delete zones.** A build whose recipes were not checked, or a function
  that cannot be found, shows in `byond_tracy_status()["skipped_hooks"]` and costs only that part.
- **Test:** `test/turf_slots.dme`, built and run in a native WSL folder with `BYOND_TRACY_DLL` set
  to the built `libbyond_tracy.so`. It gives turfs looks no turf had before and checks the sampled
  slot count against the number given, then kills about 115,000 looks and checks that the count
  falls when the GC runs. It needs a 255 x 255 x 3 map and takes a few minutes, since the profiler
  samples every 30 s. It prints `TURF_SLOTS PASS` or `TURF_SLOTS FAIL: <why>`.

## Threads

The game thread is thread 1, `Main`. Its events go through the ring above, which
has one producer by construction.

Any other thread calls `register_thread` once and then pushes into a shared
buffer behind a mutex, which the writer swaps out on each pass
(`src/workers.rs`). Map workers share this buffer with compile workers. A worker
checks whether a capture is recording only between builds or clients, so a nested phase never
joins a capture halfway through its parent.

Each C++ wrapper in `src/wrappers.cpp` closes its zone from a destructor, so a
DM runtime error passing through as a C++ exception still ends it.

## Messages

`message(severity, format_args!(...))` puts a log line on the timeline at the
moment it is called, under whichever thread called it. It rides the same shared
buffer the worker zones do, because its text will not fit through a ring of
fixed-size elements - so the game thread does take that lock, but only for a
message, never on a proc call.

It reads the recording flag before formatting anything, so a call costs one
relaxed atomic load while no capture is running.

dmeow feeds it five things, plus two that are not messages.

Three are one-shot by construction and call `message` straight: a proc it
could not compile, at `Error`, with the compiler's reason; a proc it demoted
after too many deopts, at `Warning`; and the first time the compile queue
empties in a capture, at `Info`, which is when warmup is over.

The other two are a band and a graph. `dmeow_toggle_hooks` holds a band in the
`dmeow hooks` category reading `jit on` or `jit off`, so an A/B window shows as a
stretch of timeline rather than two dots. The `dmeow compile queue` plot is the
number of procs queued or being built, sampled each time the game thread
collects finished builds.

The other two come from code that runs per proc call, so they go through
dmeow's `src/tracy_notes.rs`, which says a given thing once per capture and
then stops that family after 256 lines with one suppression line:

- a compiled proc handing its frame back, at `Warning`, named by proc plus the
  bytecode offset and the emitter's own reason for putting a deopt there. Keyed
  by proc and site, so the repeats stay in the zone end reasons where they
  belong.
- a proc the auto-tier turned away before it ever tried to lower it, at `Info`,
  keyed by proc. These never reach the log through a compile failure, because no
  compile was attempted. A round produces about 25,000 `reject` *events*, but far fewer distinct
  procs; the budget is what keeps the worst case bounded either way.

A whole-proc restart still gets no message. The compiled body just returns 0
with no site identity, so there is nothing to name.

At most 1024 messages wait for the writer at once. Past that they are counted
and thrown away, and the writer says how many in a `Warning` of its own, so a
thin log cannot read as a quiet session.

## Plots

A plot is a number graphed under the timeline. `plot(name, value)` from Rust, or
`byond_tracy_plot(name, value)` from DM, adds one point at the moment it is
called. `plot_config(name, format, flags, color)` says how it is drawn - plain
number, memory or percentage, stepped or not, filled or not - and has to come
before the first sample.

Two rules the caller owns:

- **One producer per name.** Tracy appends samples without sorting, so a second
  caller landing a sample out of order draws a line back through the graph.
- **No non-finite values.** They are dropped here rather than written, because
  Tracy throws them away on its own side anyway.

Names are interned to small ids on this side, so the file carries each name once
and DM stores nothing. 256 distinct names per process, and 1024 samples waiting
for the writer at once.

The profiler draws five plots of its own on Linux, from the turf slot hash: see
[Turf slot plots](#turf-slot-plots).

## Sections

A section is a named band drawn above the zones, saying what was going on rather
than what was running. `section(category, text)` from Rust, or
`byond_tracy_section(category, text)` from DM, ends whatever band `category`
already held and starts one labelled `text`; `section_end(category)` ends the
live band without starting another.

That switch shape is why the caller stores no ids. The cost is that **bands in
one category cannot nest** - entering a second one ends the first. Different
categories overlap freely, so use one category per thing you want a row of.

dmeow calls it from `profiling::mark`, so an A/B burn round's windows show up as
bands over the zones instead of needing the perf report open beside them.

64 categories per process, and 1024 enters and leaves waiting for the writer at
once.

## Four ways to load it

- **Linked into dmeow** with dmeow's `tracy` feature. It initializes as part of
  dmeow's `auxtools_init`.
- **Linked into the replay recorder**, `replay_recorder.dll` /
  `libreplay_recorder.so` (`default-features = false`, so no bare `init`,
  `flush` or `destroy`). DM calls `auxtools_init` on the recorder's library,
  and the recorder's own exports work as before. The two game trees use this.
- **Standalone** `byond_tracy.dll` / `libbyond_tracy.so`, through its own
  `auxtools_init` export. That also installs auxtools' `call_proc_by_id`
  and runtime-error detours, which the profiler does not need. Harmless, and
  cheaper than a second init path.
- **As `prof.dll` / `libprof.so`**, the name the C byond-tracy goes by. See
  below.

Never start two of these in one DreamDaemon. Each installs the same detours.
The recorder's library installs nothing until DM calls `auxtools_init` on it,
so one that is only used for recording can sit beside any of the others.

## Drop-in for prof.dll

SS13 codebases load the C byond-tracy as `prof.dll` (`./libprof.so` on Linux)
and call three exports on it. This library has the same three, so copy
`byond_tracy.dll` over as `prof.dll` and the DM code runs unchanged:

| Export | Does | Returns |
|---|---|---|
| `init("block", split_mib)` | starts auxtools, then a capture to `./data/profiler/<unix ms>.utracy`; `split_mib` is optional and splits it as `byond_tracy_start` does | that path, `already initialized`, or an error that starts with `byond-tracy:` |
| `flush()` | same as `byond_tracy_flush` | `0`, or why it failed |
| `destroy()` | same as `byond_tracy_stop`; a later `init` starts a new capture | `0`, or why it failed |

The DM side tells a path from an error by whether the text starts with `.`,
which is why every error here carries the `byond-tracy:` prefix.

Differences from the C one:

- The capture is `.utracy` v3, so replay it with
  [rtracy3](https://github.com/auxtools/rtracy3). The old
  Tracy-over-a-socket path is gone.
- `"block"` is ignored. The C one used it to wait for a live Tracy client; this
  one writes a file.
- Recording starts at the next tick that begins with no proc running, same as
  `byond_tracy_start`.

The `prof-compat` Cargo feature turns these exports on and is on by default.
dmeow links this crate with it off, or `dmeow.dll` would export a bare `init`,
`destroy` and `flush` too.

Recording costs time on every proc call, so a dmeow performance report that
overlaps a capture sets `tracy_capture_overlapped`, and dmeow's report reader
refuses to rank it. Benchmark or profile, not both at once.

The detours go in from an `#[init(world)]` function, which auxtools runs after every
`#[init(library)]` one. dmeow's init is `#[init(library)]` and scans `exec_proc`'s own bytes,
and patching them first would leave the JIT off.

## Testing

- `cargo nextest run -p byond-tracy` needs no BYOND. It drives the recorder and
  writer directly, then reads the bytes back with a parser written from the
  spec. It checks a round trip, a truncated file, an overflow across several
  ticks, a failing write, that a plot config and a section's category reach
  the file ahead of anything that refers to them, and that OS-clock timestamps
  convert back to the real time that passed. Use nextest rather than
  `cargo test`: the clock is fixed once per process, and that test needs a
  process of its own.
- `BYOND_TRACY_CLOCK=os` in front of the harness command below records the
  live capture on the OS clock.
- dmeow's `test/tests/tracy.dm`, run through dmeow's harness, checks zone
  nesting in a live world (a datum delete, an area delete, the free of a
  callee's argument and, on Linux, a string tree rebuild among the cases)
  and drives a real capture through `byond_tracy.dm`.
  dmeow's docs give the command. The captures
  land at `tracy_stage_moved.utracy` and `tracy_stage_split_moved.utracy.001`
  in the test world's directory.
