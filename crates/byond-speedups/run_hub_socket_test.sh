#!/usr/bin/env bash
# Runs test/hub_socket/host.c's scenarios against the real libbyond.so, once
# with the hub socket guard off and once on, every other patch off. The off
# arm has to show BYOND's own bug, the on arm the fix. Linux only, from WSL2:
#
#   cd crates/byond-speedups && ./run_hub_socket_test.sh
#
# Exits non-zero unless every run printed exactly its expected lines.
set -u

BYOND_BIN="/usr/local/byond/bin"
NO_BUILD=0
case "${1:-}" in
--no-build) NO_BUILD=1 ;;
"") ;;
*) echo "usage: $0 [--no-build]" >&2; exit 1 ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/byond-runtime/speedups-target}"
TARGET_SO="$CARGO_TARGET_DIR/i686-unknown-linux-gnu/release/libbyond_speedups.so"

if [ "$NO_BUILD" -eq 0 ]; then
	(cd "$REPO_ROOT" && cargo build -p byond-speedups --release --target i686-unknown-linux-gnu) || exit 1
fi
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cp "$TARGET_SO" "$WORK/" || exit 1
gcc -m32 -O1 -Wall -o "$WORK/host" "$SCRIPT_DIR/test/hub_socket/host.c" -L"$BYOND_BIN" -l:libbyond.so -l:libext.so \
	-Wl,-rpath,"$BYOND_BIN" -Wl,--allow-shlib-undefined || exit 1

for patch in STRING_REBUILD REFCOUNT_SPLIT_LOADS VAR_READ_SPLIT_LOADS INTEGER_TRUTH_TEST MAP_SEEN_SWEEP \
	MAP_UNCHANGED_CHECK MAP_WALK_STARTS MAP_TURF_PREFETCH MAP_MESSAGE_POOL_REUSE; do
	export "BYOND_SPEEDUPS_$patch=off"
done

stat() { # stat <stats line> <key>
	printf '%s\n' "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"
}

FAILED=0
# check <arm> <scenario> <expected result> <registers refused> <closes skipped>
check() {
	local arm=$1 sc=$2 want=$3 refused=$4 skipped=$5
	local out init line stats verdict=ok installed sites
	out="$(cd "$WORK" && BYOND_SPEEDUPS_HUB_SOCKET_GUARD="$arm" timeout -s KILL 40 ./host "$WORK/libbyond_speedups.so" "$sc" \
		</dev/null 2>&1 >/dev/null)"
	init="$(printf '%s\n' "$out" | grep -m1 '^init: ')"
	line="$(printf '%s\n' "$out" | grep -m1 "^$sc: ")"
	stats="$(printf '%s\n' "$out" | grep -m1 '^stats: ')"
	installed="$(stat "$stats" hub_socket_guard)"
	sites="$(stat "$stats" hub_socket_guard_sites)"
	[ "$arm" = on ] && want_installed="1 8" || want_installed="0 0"
	if [ "$init" != "init: SUCCESS" ] || [ "$line" != "$sc: $want" ] || [ "$installed $sites" != "$want_installed" ] ||
		[ "$(stat "$stats" hub_socket_guard_registers_refused)" != "$refused" ] ||
		[ "$(stat "$stats" hub_socket_guard_closes_skipped)" != "$skipped" ]; then
		verdict="WRONG (expected \"$want\", refused=$refused skipped=$skipped)"
		FAILED=1
	fi
	printf '%-4s %-12s %-45s refused=%s skipped=%s  %s\n' "$arm" "$sc" "${line#"$sc: "}" \
		"$(stat "$stats" hub_socket_guard_registers_refused)" "$(stat "$stats" hub_socket_guard_closes_skipped)" "$verdict"
	if [ "$verdict" != ok ]; then
		printf '%s\n' "$out" | tail -n 10 | sed 's/^/    /'
	fi
}

echo "== guard off: BYOND's own behavior, so the bug shows"
check off overwrite "player callback took the connect" 0 0
check off unregister "nothing ran" 0 0
check off normal "connect callback ran, read callback ran" 0 0
for kind in timer kill; do
	check off "$kind" closed 0 0
	check off "$kind-other" closed 0 0
	check off "$kind-own" closed 0 0
done
echo "== guard on"
check on overwrite "connect callback ran" 1 0
check on unregister "connect callback ran" 1 0
check on normal "connect callback ran, read callback ran" 0 0
for kind in timer kill; do
	check on "$kind" "still open" 0 1
	check on "$kind-other" "still open" 0 1
	check on "$kind-own" closed 0 0
done
if [ "$FAILED" -eq 0 ]; then echo "hub socket test: pass"; else echo "hub socket test: FAIL"; fi
exit "$FAILED"
