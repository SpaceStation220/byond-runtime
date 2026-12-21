# byond-catalog

The recipe lists that say where BYOND's functions, globals, and field offsets
are, per platform and build, plus the verifier that checks them against real
binaries.

The scanner that runs a recipe is `byond_scan`, a separate repo taken from
crates.io. It scans
executable code, decodes the matching instructions, and extracts the address or
displacement a recipe describes. Its README covers the recipe model itself.

The platform catalogs in `src/` are the source of truth. Consumers enable
`catalog-windows` or `catalog-linux`; the verifier enables both so it can check
Linux modules offline from Windows.

| Catalog | Consumer |
|---|---|
| `CATALOG` | `datum-refscanner` |
| `CENSUS_CATALOG` | `byond-memprofile` and `datum-refscanner`, through `byond-heap`; the replay recorder reads `client_screen_offset`, `client_images_offset` and `cell_image_tracking_buckets` from it (the refscanner walks the same cell-tracking nodes for turf `vis_contents`). dmeow chains it too, for `turf_var_table` and `cell_hash_bucket_mask` - `GetField` reads turf stored vars inline from them |
| `IMAGE_CLEANUP_CATALOG` | Image cleanup targets, exact on 516.1687 to 516.1690. dmeow chains it too, for `cell_tracking_node_lookup` - the turf arm of `x in container` needs it, and the other three entries are the anchors that resolve it |
| `JIT_CATALOG` | dmeow, on both platforms |
| `LIST_OPS_CATALOG` | Optional dmeow list operations: the `+ & \| ^` helpers and the `Cut`/`Insert`/`RemoveAll`/`Join` method bodies |
| `SPEEDUPS_CATALOG` | Linux, 516.1687 only except where said; Windows holds `pathfind_step_dir` (516.1659..=1690). What `crates/byond-speedups` patches that no other list has: `sort_string_indices` and the one call to it inside `rebalance_strings` (that function itself is in `TRACY_CATALOG`), `value_slot_assign`, `get_instance_var`, `value_is_true`, `value_is_false`, `turf_var_node_get_or_create`, the frame copy loop inside `DMGraphic::operator=` `dmgraphic_assign_frame_loop`, `lookup_proc_id_in_name_map` (the whole function, for the proc name lookup patch), procshare's `build_type_proc_name_map`, `get_type_proc_name_map` and the teardown's loop over types `world_free_tables_type_loop`, and the map sending targets (`client_atom_nodes_clear_seen`, `client_atom_track_update`, the turf loop `send_maps_turf_loop`, `message_pool_construct`, `message_pool_release`, `message_pool_destroy_array`, `client_table_count`, `client_hud_list_sync`, `value_get_vis_block`, `value_get_vis_contents`, `map_changes_consume`, `send_maps_image_vis_loop`), and the view list index's `add_to_loc_list` and six `loc_list_scan_*` loops, and the sight-property cache's `server_view_calc_read_props`, `turf_sight_props`, `image_tracking_cell_flags`, `set_locs_appearance`, `turf_set_area`, `area_delete`, `obj_link_to_loc`, `mob_link_to_loc`, `obj_unlink_from_loc`, `mob_unlink_from_loc`, `map_resize`, `area_table_count`, `atom_a_table_count`, `atom_b_table_count`, `hearers_collect_turf`, and `view_calc_compute`, plus the turf slot hash table's `turf_slot_intern`, `turf_slot_free`, and `cell_hash_tables_free`, plus `/icon/RscFile`'s `icon_save_rsc`. On 516.1659..=1690 it also has `pathfind_step_dir` (both platforms), the turf slot probe's reads, and what `world.cpu` and `world.map_cpu` are made of: both stored averages, the two 16-sample rings `server_tick` averages (with their running sums and next-slot bytes), the pre-send average, the map-send skip counter, and the two places `get_world_var` hands the averages to DM (`get_world_var_cpu`, `get_world_var_map_cpu`), which `crates/byond-world-cpu` patches. The map patches also use `TRACY_CATALOG`'s `send_client_atom_deltas` and `IMAGE_CLEANUP_CATALOG`'s `cell_tracking_node_lookup`. The split loads also use `AUXTOOLS_CATALOG`'s `inc_ref_count`, `dec_ref_count` and `get_variable` |
| `TRACY_CATALOG` | Profiler hook targets: `server_tick`, `send_maps` and `scan_mem` (the hard-delete walk), both platforms 516.1659..=1690, plus the Linux 516.1687 map-send phases and Linux-only `rebalance_strings` (the string tree rebuild, 516.1659..=1690). `exec_proc` stays in `JIT_CATALOG`; `erase_ref` is in `CATALOG` and `erase_image_ref` in `IMAGE_CLEANUP_CATALOG` |
| `TYPE_PREDICATE_CATALOG` | Windows dmeow type predicates: the atom-liveness check and `istype`'s value-tag filter. The filter's Linux twin lives in `JIT_CATALOG` instead, because the atom check has none |
| `AUXTOOLS_CATALOG` | A copy of the names auxtools needs, which auxtools itself does not read: it finds BYOND with its own recipes in `auxtools/src/registry/{windows,linux}.rs` in the auxtools repo, so a byte mask fix for a function both resolve has to land there too. dmeow chains it for `get_initial_variable`, and `crates/byond-speedups` and the replay recorder chain it for names they share with auxtools. Three extra entries remain verification-only |
| `AUXTOOLS_OLDER_CATALOG` | Sophie Wallace's fork of the standalone `auxtools` (`sohpea-cloub/auxtools`, branch `v3`) on the builds before 516.1659 that it also runs on: 515.1637..=516.1658, both platforms. A copy of that fork's recipes, in its order; nothing in this repo uses the list. Every recipe resolves on every build of its range (22 Windows, 21 Linux: 516.1654 has no Linux download), checked by resolving it against the binary. `verify-recipes` does not chain this list, because these builds have no expectation rows: the check shows that each recipe finds exactly one place, not that the place is the right function |
| `RECORDER_CATALOG` | The replay recorder, and dmeow for the two turf-map tables: the appearance manager, the turf map, the atom change counter and client screen fields, the functions that run when an appearance, string or misc id is released, the obj and mob frees, `send_maps_altsig`, which finds `send_maps` through its caller so it still resolves after byond-tracy has hooked it, `flick_build_message` with the `broadcast_message` it builds into, and the changed-cell set (the cell-tracking buckets it reads for turf `vis_contents` are in `CENSUS_CATALOG`). Both platforms 1659..=1690. The release functions differ by platform: Linux inlined pushes that Windows keeps separate |
| `VERIFY_EXTRA` | Independent checks used only by `verify-recipes` |

Chain lists in that order. `Anchor::From` can only use an earlier result.
Keeping consumer-specific recipes separate also avoids scans that the consumer
does not need.

## Addresses and rebasing

Recipes find code that refers to a target because BYOND's zeroed data has no
useful bytes to scan. A live module returns absolute runtime addresses on both
platforms, including relocated PE and ELF operands. Use those addresses
directly. Only pinned fallback RVAs need `module.base() + rva`.

The module view records executable and writable regions so a consumer can
reject a result in the wrong section.

## Anchors and extraction

Recipes start from either an export, another resolved recipe, or a byte mask.
A mask may return its own address, follow a call, or read an immediate value.
The extraction step then returns the entry address, an absolute memory operand,
a register-relative field displacement, or a fixed offset.

Prefer the anchor whose failure is obvious. A stale entry mask usually returns
`NotFound` or `Ambiguous`. A stale call index can follow a different valid call
and return the wrong function without an error. Use call-following anchors only
when every covered build verifies the call and an independent check protects
the result.

`Anchor::From` with `Extract::Offset` has the same silent-failure risk. Prove the
offset on every build in its `VersionRange`, and do not extend that range from
similar-looking layouts.

## Independent checks

Any recipe that can return a plausible wrong value needs an independent check.
Put that check in `VERIFY_EXTRA`, and reach the target through a different
function or mechanism. Its expectation table should be the same constant as
the primary recipe's table so the two cannot drift separately.

Do not add a second check for an entry mask merely to duplicate its expected
address. Entry masks already fail loudly when the match changes. Call edges
serve as the independent check for the remaining call-following recipes.

`VersionRange` records builds checked exactly. A consumer may try a newer build
as a `ForwardCandidate`, but it must validate the whole owning unit before it
accepts the result. A unique mask alone is not enough.

## Adding a recipe

1. Find a code site that names the target. Prefer a short accessor with a
   distinctive body.
2. Mask addresses, call displacements, and compiler-selected bytes that change
   across builds. Keep enough fixed bytes for one executable-section match.
3. Select the operand from decoded instructions. Check for base-less `lea`
   operands, which still count as absolute memory operands.
4. Record expectations from an independent source, not from the new recipe's
   own output.
5. Set the verified build range and add a separate recipe when code shape
   changes.

byond-re, the private reverse engineering repo these recipes come out of, has
the scripts for writing one: a mask probe that checks uniqueness across local
builds, a call site finder for call-following recipes, and a call edge check
that verifies the call relationships that establish function identity.

## Verification

Check one module and build:

```text
cargo run -p byond-catalog --example verify-recipes -- <binary> <build>
```

Use `--forward-probe` for the stronger unit checks, including a newer build.
Linux modules use an offline ELF map by default. On Linux, `--live` exercises
`dlopen` and `dl_iterate_phdr` instead.

After editing Rust or recipes, run:

```text
cargo +nightly fmt -p byond-catalog -- --check
cargo clippy -p byond-catalog --all-targets --all-features -- -D warnings
cargo run -p byond-catalog --example verify-recipes -- <binary> <build>
git diff --check
```

byond-re generates its IDA bootstrap catalogs from these lists, so a recipe
change also needs a `dump-catalog` run into byond-re's `recipe_catalog.json`
and its regeneration and call edge checks there.

When a new extraction method is genuinely necessary, add one focused variant in
byond-scan and handle it in `recipe::resolve_recipe` there. Keep
recipe data in the catalogs here and shared scanning behavior in the scanner.
A scanner change reaches this repo only as a crates.io release: commit and
publish it from byond-scan, then raise the `byond-scan` version here.
Until it is published, a `[patch.crates-io]` entry pointing at the checkout
builds against it locally.
