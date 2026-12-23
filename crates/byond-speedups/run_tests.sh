#!/usr/bin/env bash
# Builds the cdylib, compiles the DM test world and runs it under DreamDaemon
# once per mode (off, on, check), then prints each run's stats and timing.
# `off` also switches the load and truth patches off, and every mode has to
# print the same SPEEDUPS_TEST_DIGEST line as the first one run. The world
# reboots once per run, so the result line comes from its second boot.
# Linux only, driven from WSL2:
#
#   cd crates/byond-speedups && ./run_tests.sh
#
# Exits non-zero when any run fails or does not print a result line.
set -u

DM_PATH="/usr/local/byond/bin/DreamMaker"
DD_PATH="/usr/local/byond/bin/DreamDaemon"
GDB_PATH="gdb"
MODES="off on check"
STRINGS=""
NO_BUILD=0

usage() {
	cat <<EOF
Usage: $0 [options]

  --dm-path PATH     DreamMaker binary (default: $DM_PATH)
  --dd-path PATH     DreamDaemon binary (default: $DD_PATH)
  --modes "A B"      modes to run, in order (default: "$MODES")
  --strings N        strings the world makes (default: the world's own, 200000)
  --no-build         use the .so already built
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	--dm-path) DM_PATH="$2"; shift 2 ;;
	--dd-path) DD_PATH="$2"; shift 2 ;;
	--modes) MODES="$2"; shift 2 ;;
	--strings) STRINGS="$2"; shift 2 ;;
	--no-build) NO_BUILD=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) echo "unknown argument: $1" >&2; usage >&2; exit 1 ;;
	esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/byond-runtime/speedups-target}"
TARGET_SO="$CARGO_TARGET_DIR/i686-unknown-linux-gnu/release/libbyond_speedups.so"

for tool in "$DM_PATH" "$DD_PATH"; do
	if [ ! -x "$tool" ]; then
		echo "$tool not found" >&2
		exit 1
	fi
done

if [ "$NO_BUILD" -eq 0 ]; then
	echo "=== Building byond-speedups .so (release) ==="
	(cd "$REPO_ROOT" && cargo build -p byond-speedups --release --target i686-unknown-linux-gnu) || exit 1
fi
if [ ! -f "$TARGET_SO" ]; then
	echo "expected .so was not found at $TARGET_SO" >&2
	exit 1
fi

# DreamMaker on a /mnt/c path silently builds nothing, so stage on native disk.
STAGE="${SPEEDUPS_TEST_STAGE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/byond-runtime/speedups-test-stage}"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp -a "$SCRIPT_DIR/test/." "$STAGE/"
cp -a "$TARGET_SO" "$STAGE/"
export BYOND_SPEEDUPS_DLL="$STAGE/libbyond_speedups.so"
export LD_LIBRARY_PATH="$(dirname "$DD_PATH"):${LD_LIBRARY_PATH:-}"
[ -n "$STRINGS" ] && export SPEEDUPS_TEST_STRINGS="$STRINGS"

cd "$STAGE" || exit 1
echo "=== Compiling speedups-test.dme ==="
"$DM_PATH" ./speedups-test.dme || exit 1

FAILED=0
FIRST_DIGEST=""
for mode in $MODES; do
	echo "=== Running mode: $mode ==="
	export BYOND_SPEEDUPS_STRING_REBUILD="$mode"
	if [ "$mode" = "off" ]; then
		other_patches="off"
	else
		other_patches="on"
	fi
	export BYOND_SPEEDUPS_REFCOUNT_SPLIT_LOADS="$other_patches"
	export BYOND_SPEEDUPS_VAR_READ_SPLIT_LOADS="$other_patches"
	export BYOND_SPEEDUPS_INTEGER_TRUTH_TEST="$other_patches"
	export BYOND_SPEEDUPS_HUB_SOCKET_GUARD="$other_patches"
	export BYOND_SPEEDUPS_TURF_VAR_TAIL_INSERT="$other_patches"
	export BYOND_SPEEDUPS_ICON_FRAME_SHARE="$other_patches"
	# no client connects here, so this only shows the map patches install
	for patch in SEEN_SWEEP UNCHANGED_CHECK TRACK_INDEX WALK_STARTS TURF_PREFETCH MESSAGE_POOL_REUSE HUD_SYNC IMAGE_VIS_SKIP; do
		export "BYOND_SPEEDUPS_MAP_$patch=$mode"
	done
	export BYOND_SPEEDUPS_LOC_LIST_INDEX="$mode"
	export BYOND_SPEEDUPS_PROC_NAME_LOOKUP="$mode"
	export BYOND_SPEEDUPS_PROCSHARE="$mode"
	export BYOND_SPEEDUPS_PATHFIND="$mode"
	export BYOND_SPEEDUPS_SIGHT_CACHE="$mode"
	export BYOND_SPEEDUPS_OVERLAY_BATCH="$mode"
	export BYOND_SPEEDUPS_ICON_BLEND="$mode"
	export BYOND_SPEEDUPS_ICON_COLOR="$mode"
	export BYOND_SPEEDUPS_ICON_EXTRACT="$mode"
	export BYOND_SPEEDUPS_ICON_RSC="$mode"
	export BYOND_SPEEDUPS_TEXT_CI="$mode"
	export BYOND_SPEEDUPS_TURF_SLOT_HASH="$mode"
	export BYOND_SPEEDUPS_APPEARANCE_HASH="$mode"
	export BYOND_SPEEDUPS_CLIENT_NOTIFY="$mode"
	# the world reboots once and finds this to know it is the second boot
	rm -f speedups_reboot.txt
	OUT="$(mktemp)"
	START_NS="$(date +%s%N)"
	timeout -s KILL 900 "$DD_PATH" ./speedups-test.dmb 0 -trusted -invisible >"$OUT" 2>&1
	STATUS=$?
	# BYOND's own clocks only refresh per tick, so the whole run is timed from here
	echo "wall time: $((($(date +%s%N) - START_NS) / 1000000)) ms"
	grep -E "^(SPEEDUPS_TEST_|byond-speedups:|byond_speedups_init)" "$OUT"
	RESULT="$(grep '^SPEEDUPS_TEST_RESULT: ' "$OUT" | tail -n 1)"
	if [ "$STATUS" -ne 0 ] || [ "$RESULT" != "SPEEDUPS_TEST_RESULT: PASS" ]; then
		FAILED=1
		echo "mode $mode FAILED (exit $STATUS, result: ${RESULT:-none})" >&2
		tail -n 20 "$OUT" >&2
		if [ "$STATUS" -ne 0 ] && command -v "$GDB_PATH" >/dev/null 2>&1; then
			echo "=== gdb backtrace ===" >&2
			timeout -s KILL 900 "$GDB_PATH" -q -batch -ex run -ex bt --args "$DD_PATH" ./speedups-test.dmb 0 -trusted -invisible >&2
		fi
	fi
	DIGEST="$(grep '^SPEEDUPS_TEST_DIGEST: ' "$OUT" | tail -n 1)"
	if [ -z "$DIGEST" ]; then
		FAILED=1
		echo "mode $mode printed no digest" >&2
	elif [ -z "$FIRST_DIGEST" ]; then
		FIRST_DIGEST="$DIGEST"
	elif [ "$DIGEST" != "$FIRST_DIGEST" ]; then
		FAILED=1
		echo "mode $mode digest differs from the first mode's:" >&2
		echo "  first: $FIRST_DIGEST" >&2
		echo "  $mode: $DIGEST" >&2
	fi
	rm -f "$OUT"
done
exit "$FAILED"
