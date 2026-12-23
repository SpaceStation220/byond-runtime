#!/usr/bin/env bash
# Linux counterpart of run_tests.ps1. Same contract: build the cdylib, compile
# the DM test suite, run it under DreamDaemon, parse the
# REFSCANNER_TEST_RESULT line, and exit non-zero on any failure. Meant to be
# driven from WSL2, e.g.:
#
#   cd crates/datum-refscanner && ./run_tests.sh
#
set -u

DM_PATH="/usr/local/byond/bin/DreamMaker"
DD_PATH="/usr/local/byond/bin/DreamDaemon"
CARGO_PATH="cargo"
GDB_PATH="gdb"
RELEASE=0
NO_BUILD=0
NO_DEBUGGER_RERUN=0

usage() {
	cat <<EOF
Usage: $0 [options]

  --dm-path PATH        DreamMaker binary (default: $DM_PATH)
  --dd-path PATH        DreamDaemon binary (default: $DD_PATH)
  --cargo-path PATH     cargo binary (default: cargo)
  --gdb-path PATH       gdb binary, for crash backtraces (default: gdb)
  --release             build/test the release .so instead of debug
  --no-build            skip the cargo build, use whatever .so is already there
  --no-debugger-rerun   skip the gdb backtrace rerun on a crash
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	--dm-path) DM_PATH="$2"; shift 2 ;;
	--dd-path) DD_PATH="$2"; shift 2 ;;
	--cargo-path) CARGO_PATH="$2"; shift 2 ;;
	--gdb-path) GDB_PATH="$2"; shift 2 ;;
	--release) RELEASE=1; shift ;;
	--no-build) NO_BUILD=1; shift ;;
	--no-debugger-rerun) NO_DEBUGGER_RERUN=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) echo "unknown argument: $1" >&2; usage >&2; exit 1 ;;
	esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# Under WSL, CARGO_TARGET_DIR defaults off the 9p mount onto native ext4.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/byond-runtime/refscanner-target}"

if [ ! -x "$DM_PATH" ]; then
	echo "DreamMaker not found at $DM_PATH" >&2
	exit 1
fi
if [ ! -x "$DD_PATH" ]; then
	echo "DreamDaemon not found at $DD_PATH" >&2
	exit 1
fi
if ! command -v "$CARGO_PATH" >/dev/null 2>&1; then
	echo "cargo not found at $CARGO_PATH" >&2
	exit 1
fi

BUILD_PROFILE="debug"
BUILD_ARGS=(build -p datum-refscanner --target i686-unknown-linux-gnu)
if [ "$RELEASE" -eq 1 ]; then
	BUILD_PROFILE="release"
	BUILD_ARGS+=(--release)
fi

TARGET_SO="$CARGO_TARGET_DIR/i686-unknown-linux-gnu/$BUILD_PROFILE/libdatum_refscanner.so"

if [ "$NO_BUILD" -eq 0 ]; then
	echo "=== Building datum-refscanner .so ($BUILD_PROFILE) ==="
	(cd "$REPO_ROOT" && "$CARGO_PATH" "${BUILD_ARGS[@]}")
	BUILD_STATUS=$?
	if [ "$BUILD_STATUS" -ne 0 ]; then
		echo "cargo build failed with exit $BUILD_STATUS, aborting" >&2
		exit "$BUILD_STATUS"
	fi
fi

if [ ! -f "$TARGET_SO" ]; then
	echo "expected .so was not found at $TARGET_SO (pass --release to match a release build, or drop --no-build)" >&2
	exit 1
fi

OLD_REFSCANNER_DLL="${REFSCANNER_DLL:-}"
export REFSCANNER_DLL="$TARGET_SO"
echo "Testing .so: $REFSCANNER_DLL"

# byondexec adds its own bin dir the same way; keep both entries, since
# libdatum_refscanner.so needs BYOND's own libs (libbyond.so) resolvable.
DD_BIN_DIR="$(dirname "$DD_PATH")"
export LD_LIBRARY_PATH="$CARGO_TARGET_DIR/i686-unknown-linux-gnu/$BUILD_PROFILE:$DD_BIN_DIR:${LD_LIBRARY_PATH:-}"

# DreamMaker on a /mnt/c (drvfs) path silently no-ops: it is 32-bit and its
# stat() fails with EOVERFLOW on drvfs inode numbers. Stage the crate layout
# (test/ plus refscanner.dm at its parent) so the test .dme's "..\refscanner.dm"
# include still resolves after staging.
TEST_STAGE_DIR="${REFSCANNER_TEST_STAGE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/byond-runtime/refscanner-test-stage}"
rm -rf "$TEST_STAGE_DIR"
mkdir -p "$TEST_STAGE_DIR/test"
cp -a "$SCRIPT_DIR/refscanner.dm" "$TEST_STAGE_DIR/"
cp -a "$SCRIPT_DIR/test/." "$TEST_STAGE_DIR/test/"

cleanup() {
	if [ -n "$OLD_REFSCANNER_DLL" ]; then
		export REFSCANNER_DLL="$OLD_REFSCANNER_DLL"
	else
		unset REFSCANNER_DLL
	fi
}
trap cleanup EXIT

cd "$TEST_STAGE_DIR/test" || exit 1

echo "=== Compiling refscanner-test.dme ==="
"$DM_PATH" ./refscanner-test.dme
COMPILE_STATUS=$?
if [ "$COMPILE_STATUS" -ne 0 ]; then
	echo "DreamMaker failed with exit $COMPILE_STATUS, aborting" >&2
	exit "$COMPILE_STATUS"
fi

echo "=== Running refscanner-test.dmb ==="
DD_OUTPUT="$(mktemp)"
"$DD_PATH" ./refscanner-test.dmb 0 -trusted -invisible >"$DD_OUTPUT" 2>&1
DD_STATUS=$?
cat "$DD_OUTPUT" >&2

RESULT_LINE="$(grep '^REFSCANNER_TEST_RESULT: ' "$DD_OUTPUT" | tail -n 1)"

if [ "$DD_STATUS" -ne 0 ]; then
	echo "DreamDaemon exited with $DD_STATUS." >&2
	if [ "$NO_DEBUGGER_RERUN" -eq 1 ]; then
		echo "gdb rerun disabled by --no-debugger-rerun." >&2
	elif ! command -v "$GDB_PATH" >/dev/null 2>&1; then
		echo "gdb not found at $GDB_PATH; skipping backtrace." >&2
	else
		echo "=== gdb backtrace ===" >&2
		"$GDB_PATH" -q -batch -ex run -ex bt --args "$DD_PATH" ./refscanner-test.dmb 0 -trusted -invisible >&2
	fi
	rm -f "$DD_OUTPUT"
	exit "$DD_STATUS"
fi
rm -f "$DD_OUTPUT"

if [ -z "$RESULT_LINE" ]; then
	echo "DreamDaemon exited cleanly, but no REFSCANNER_TEST_RESULT line was found." >&2
	exit 1
fi
if [ "$RESULT_LINE" = "REFSCANNER_TEST_RESULT: PASS" ]; then
	exit 0
fi
if [[ "$RESULT_LINE" =~ ^REFSCANNER_TEST_RESULT:\ FAIL\ ([0-9]+)$ ]]; then
	echo "DM tests failed: ${BASH_REMATCH[1]} failure(s)" >&2
	exit 1
fi
echo "Unrecognized test result line: $RESULT_LINE" >&2
exit 1
