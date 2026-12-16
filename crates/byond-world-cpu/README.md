# byond-world-cpu

Makes DM's `world.cpu` and `world.map_cpu` return the newest per-tick sample instead of BYOND's
average of the last 16 ticks. These are the numbers [auxcpu](https://github.com/spacestation13/auxcpu)
reads, but you read them from the built-in vars, with no library call.

BYOND 516.1659 to 516.1690, 32-bit Linux only.

## Using it

Call the init once, from `/world/New()`, before anything reads either var:

```dm
/world/New()
	var/result = call_ext("./libbyond_world_cpu.so", "byond_world_cpu_init")()
	if(result != "SUCCESS")
		world.log << "byond-world-cpu: [result]"
	return ..()
```

It returns `SUCCESS` or the reason it did nothing. There is no switch: calling the init turns
the patch on, and nothing turns it off. A second call, for example after `world.Reboot()`,
returns the first call's answer. The library keeps itself loaded across a reboot.

Another Rust library can link it as an `rlib` and call `byond_world_cpu::install()` from the
game thread.

## What changes

- `world.cpu` is `cpu_value_table[(cpu_index - 1) & 0xF]`: the share of the tick budget the
  last tick used, up to the end of map sending.
- `world.map_cpu` is that sample minus `presend_cpu_value_table[(presend_cpu_index + 15) % 16]`,
  the share used just before map sending. This is the value auxcpu's `read_map_cpu` returns;
  the unit test below checks that the bits match.

On a tick that skips map sending, BYOND writes no pre-send sample, so `map_cpu` subtracts an
older tick's sample. auxcpu does the same.

## What does not change

- **When BYOND skips map sending.** `server_tick` compares the average still on the x87 stack
  against 120, not the stored global. DM code that reacts to the new, jumpier number can still
  change how much work a tick does, and through that, later skip decisions.
- **BYOND's averages.** Both stored globals keep their values. Only what DM receives changes.
- **The rings across `world.Reboot()`.** Nothing clears them on Linux, so until the first tick of
  a new world, the newest sample is from the old world.
- **Worlds compiled below 514.** `map_cpu` stays null. That check runs before the patched bytes.

## How it works

`get_world_var` answers both vars with the same 23 bytes:

```text
sub  esp, 8
push dword [world_cpu_value]      ; or world_map_cpu_value
push ebx                          ; the out Value*
call make_number_value
add  esp, 0Ch
jmp  <shared exit>
```

The first 9 bytes of each case become a `jmp` to a stub on a page this library allocates. The
stub does the `sub esp, 8`, pushes the newest sample, and jumps back to the `push ebx`. It uses
only `eax` and saves it. The stack at the `call` is the same as before. `map_cpu` subtracts on
the x87 unit, which rounds to the same `f32` as auxcpu's subtraction.

Every address comes from `SPEEDUPS_CATALOG` in byond-catalog. Before writing, the install checks
each site's exact bytes, including the address of the global it pushes. If anything else has
patched either site, it refuses.

## Testing

`cargo nextest run -p byond-world-cpu --target i686-unknown-linux-gnu` runs both stubs for real,
on fake rings in the test process. It covers all 256 pairs of ring indexes, with auxcpu's own
formulas as the expected result, and checks that `eax` comes back unchanged.

A live probe world checked it on 516.1687 Linux (2026-12-08) against auxcpu's
`current_true_cpu()` and `current_true_map_cpu()`, compared with DM's `==`:

- With the patch on, all 140 ticks matched, 30 of them after a `world.Reboot()`.
- The same, with byond-speedups loaded in the same process, its init called both before and
  after this one.
- With the patch off, none of 110 ticks matched.

No tick in those runs skipped map sending, though the average reached 160. No client was
connected, which is the likely reason. The in-process test covers the index gap that a skip
leaves.

With both jumps written into a copy of 516.1687's `libbyond.so`, every other recipe that
`verify-recipes` checks still resolves to the same address. So a library that scans BYOND after
this patch is in finds what it found before.
