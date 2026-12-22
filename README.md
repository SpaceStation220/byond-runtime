# byond-runtime

Libraries that load into a running BYOND 516 server (DreamDaemon) and find what they need in it at
runtime, so one build works across BYOND versions.

| Crate | What it is |
|---|---|
| [`byond-catalog`](crates/byond-catalog/README.md) | Where BYOND's functions, globals, and field offsets are, per platform and build, as recipes for [byond-scan](https://crates.io/crates/byond-scan). Every other crate here finds BYOND through it |
| `byond-heap` | The shared walk over BYOND's heap: objects, lists, strings, sleeping procs. byond-memprofile and datum-refscanner read the heap through it |
| [`byond-memprofile`](crates/byond-memprofile/README.md) | A heap census: instance counts and bytes per type, lists named by their owner, snapshot diffs |
| [`datum-refscanner`](crates/datum-refscanner/README.md) | Finds what still holds a reference to a datum, before or after a hard delete |
| [`byond-speedups`](crates/byond-speedups/README.md) | DreamDaemon speed patches for 516.1687 Linux, plus a guard against players dropped with "Sequence number N expected but 42 received" |
| [`byond-tracy`](crates/byond-tracy/README.md) | A proc-level profiler that records `.utracy` captures for [rtracy3](https://github.com/auxtools/rtracy3) to replay into Tracy |
| [`byond-world-cpu`](crates/byond-world-cpu/README.md) | Makes `world.cpu` and `world.map_cpu` return the newest per-tick sample instead of a 16-tick average, on 516.1659 to 516.1690 Linux |

Everything is 32-bit x86, like BYOND itself: `i686-pc-windows-msvc` and
`i686-unknown-linux-gnu`. `.cargo/config.toml` makes Windows the default target.

## Prebuilt binaries

Each [release](https://github.com/auxtools/byond-runtime/releases) carries:

- Windows: `byond_memprofile.dll`, `datum_refscanner.dll`, `byond_tracy.dll`, each with its `.pdb`.
  byond-speedups and byond-world-cpu have no Windows build: their patches are Linux only.
- Linux: `libbyond_memprofile.so`, `libdatum_refscanner.so`, `libbyond_speedups.so`,
  `libbyond_tracy.so`, `libbyond_world_cpu.so`, each with its debug info in a `.dwp` file beside
  it. Both carry their debug sections compressed with zstd. They are built on Debian bookworm
  and need nothing newer than its glibc 2.36 and libstdc++.
- The DM files that call them: `memprofile.dm`, `refscanner.dm`, `byond_tracy.dm`.
- Third-party license notices: `THIRD-PARTY-LICENSES.txt`.

Every file has a GitHub artifact attestation, so you can check it came from this repo's CI:

```sh
gh attestation verify libbyond_tracy.so -R auxtools/byond-runtime
```

## Building and testing

```sh
cargo build --release -p byond-tracy
cargo build --release -p byond-tracy --target i686-unknown-linux-gnu
cargo test --workspace
cargo +nightly fmt
```

Linux needs a 32-bit C++ toolchain (`gcc-multilib g++-multilib` on Debian), because auxtools and
byond-tracy compile C++. CI runs the unit tests and clippy on both platforms. These checks need
things CI does not have:

- `verify-recipes` (byond-catalog) needs BYOND's binaries for each build it checks.
- The refscanner and speedups harnesses (`run_tests.*`) need a BYOND install.
- `byond-speedups/run_map_test.*` also needs `seeker-ctl`, a private tool.

## License

MPL-2.0. `byond-speedups` also carries code ported or adapted from
[dmfast](https://github.com/blue-tarpaulin/dmfast) under BSD-3-Clause. The notice is kept in the
source files it applies to and in [`THIRD-PARTY-LICENSES.txt`](THIRD-PARTY-LICENSES.txt), which is
included with prebuilt releases.
