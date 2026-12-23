#!/usr/bin/env bash
# Hosts test/map under WSL's DreamDaemon with every map patch in one mode, and
# waits for it to end. A client has to join from outside: run_map_test.ps1
# does that with a hidden DreamSeeker.
#
#   ./run_map_test.sh <mode> <port> [clients]
#
# The world's log goes to ${XDG_CACHE_HOME:-~/.cache}/byond-runtime/speedups-map/dd.log. Exits non-zero unless the
# world prints MAP_TEST_RESULT: PASS.
set -u

MODE="${1:?mode (on, check or off)}"
PORT="${2:?port}"
CLIENTS="${3:-1}"
DM_PATH="/usr/local/byond/bin/DreamMaker"
DD_PATH="/usr/local/byond/bin/DreamDaemon"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/byond-runtime/speedups-target}"
TARGET_SO="$CARGO_TARGET_DIR/i686-unknown-linux-gnu/release/libbyond_speedups.so"

(cd "$REPO_ROOT" && cargo build -q -p byond-speedups --release --target i686-unknown-linux-gnu) || exit 1

# DreamMaker on a /mnt/c path silently builds nothing, so stage on native disk.
STAGE="${XDG_CACHE_HOME:-$HOME/.cache}/byond-runtime/speedups-map"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp -a "$SCRIPT_DIR/test/map/." "$STAGE/"
cp -a "$TARGET_SO" "$STAGE/"
cd "$STAGE" || exit 1
"$DM_PATH" ./map-test.dme >/dev/null || exit 1

export BYOND_SPEEDUPS_DLL="$STAGE/libbyond_speedups.so"
export LD_LIBRARY_PATH="$(dirname "$DD_PATH"):${LD_LIBRARY_PATH:-}"
export SPEEDUPS_MAP_MODE="$MODE" SPEEDUPS_MAP_CLIENTS="$CLIENTS"
for patch in SEEN_SWEEP UNCHANGED_CHECK TRACK_INDEX WALK_STARTS TURF_PREFETCH MESSAGE_POOL_REUSE HUD_SYNC IMAGE_VIS_SKIP; do
	export "BYOND_SPEEDUPS_MAP_$patch=$MODE"
done
export BYOND_SPEEDUPS_APPEARANCE_HASH="$MODE"
export BYOND_SPEEDUPS_CLIENT_NOTIFY="$MODE"
# the world waits for its clients, so this also bounds a client that never joins
timeout -s KILL 300 "$DD_PATH" ./map-test.dmb "$PORT" -trusted -invisible >dd.log 2>&1
grep -E "^(MAP_TEST|byond-speedups:)" dd.log
grep -q '^MAP_TEST_RESULT: PASS' dd.log
