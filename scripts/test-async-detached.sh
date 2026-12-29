#!/bin/sh
# scripts/test-async-detached.sh - detach/rejoin C proof driver.
#
# Builds the shared module in-container (`cabal build all`, incremental
# over the bind-mounted dist-newstyle), then compiles
# tests/c/async_detached.c (guard-page detach/rejoin),
# tests/c/async_restart.c (two-process SQLite recovery), and
# tests/c/async_multitoken.c (multi-token SQLite digest recovery on
# the Standard surface) as independent non-Haskell executables and
# runs them against the built .so.
#
# The in-container build is load-bearing, not convenience: the module
# links Haskell dependencies (direct-sqlite) whose shared objects live
# in the container's ephemeral cabal store, so only a module built in
# THIS container is guaranteed dlopenable here (its RUNPATH names this
# container's store).
#
#   Run (from haskoki/):
#     docker run --rm -v "$PWD:/work" -w /work \
#       haskoki-dev scripts/test-async-detached.sh
#
# Matrix legs (V4b; a no-op when unset, validated before the build):
#   HASKOKI_SOCKET_CPU=<id>  pin every proof to one CPU with
#                            taskset(1) (the async-socket cell)
#
# Exit status: 0 iff every C proof passes.
set -u

HERE=$(dirname "$0")
PKG="$HERE/.."
cd "$PKG" || exit 1

fail() {
  echo "FAIL: $1"
  exit 1
}

# Socket-pinned leg: strict numeric CPU id, validated before the
# build so a bogus hint fails fast without a toolchain.
PIN_PREFIX=""
if [ -n "${HASKOKI_SOCKET_CPU:-}" ]; then
  case "$HASKOKI_SOCKET_CPU" in
    *[!0-9]*)
      fail "HASKOKI_SOCKET_CPU must be a numeric CPU id (got: $HASKOKI_SOCKET_CPU)" ;;
  esac
  command -v taskset >/dev/null 2>&1 \
    || fail "taskset(1) required for socket-pinned legs"
  PIN_PREFIX="taskset -c $HASKOKI_SOCKET_CPU"
  echo "socket pinning: CPU $HASKOKI_SOCKET_CPU"
fi

run_pinned() {
  # shellcheck disable=SC2086
  $PIN_PREFIX "$@"
}

# scripts/run-drivers.sh builds once for all drivers and sets this.
if [ "${HASKOKI_DRIVER_SKIP_BUILD:-0}" = "1" ]; then
  echo "build skipped by coordinator (HASKOKI_DRIVER_SKIP_BUILD=1)"
else
  cabal build all || fail "cabal build all failed"
fi

SO_LIST=$(sh scripts/find-module.sh dist-newstyle)
SO_COUNT=$(echo "$SO_LIST" | grep -c . || true)
if [ -z "$SO_LIST" ]; then
  fail "no loadable module found (run: cabal build all)"
fi
if [ "$SO_COUNT" -ne 1 ]; then
  echo "found candidates:"
  echo "$SO_LIST"
  fail "expected exactly one libhaskoki*.so, found $SO_COUNT"
fi
SO="$SO_LIST"
echo "module under test: $SO"

BIN_DETACH="${TMPDIR:-/tmp}/haskoki-async-detached"
BIN_RESTART="${TMPDIR:-/tmp}/haskoki-async-restart"
BIN_MULTITOKEN="${TMPDIR:-/tmp}/haskoki-async-multitoken"
cc -std=c11 -O2 -g -Wall -Wextra -Werror -o "$BIN_DETACH" tests/c/async_detached.c -ldl \
  || fail "detach C proof harness did not compile"
cc -std=c11 -O2 -g -Wall -Wextra -Werror -o "$BIN_RESTART" tests/c/async_restart.c -ldl \
  || fail "restart C proof harness did not compile"
cc -std=c11 -O2 -g -Wall -Wextra -Werror -Ispec/vendor \
  -o "$BIN_MULTITOKEN" tests/c/async_multitoken.c -ldl \
  || fail "multitoken C proof harness did not compile"
echo "harnesses compiled: $BIN_DETACH $BIN_RESTART $BIN_MULTITOKEN"

run_pinned "$BIN_DETACH" "$SO" || fail "detach C proof harness reported failures"

# Two-process SQLite recovery: process A detaches + exits, process B
# opens the same DB file, rejoins, and completes.
RESTART_TMP=$(mktemp -d "${TMPDIR:-/tmp}/haskoki-async-restart.XXXXXX") \
  || fail "mktemp failed"
DB="$RESTART_TMP/jobs.db"
A_OUT="$RESTART_TMP/a.out"
run_pinned "$BIN_RESTART" A "$SO" "$DB" >"$A_OUT" 2>&1 || {
  cat "$A_OUT"
  rm -rf "$RESTART_TMP"
  fail "restart process A reported failures"
}
cat "$A_OUT"
LINE=$(grep '^PID=' "$A_OUT" | tail -1)
PID=$(echo "$LINE" | sed 's/^PID=\([0-9]*\) HANDLE=.*$/\1/')
HANDLE=$(echo "$LINE" | sed 's/^PID=[0-9]* HANDLE=//')
if [ -z "$PID" ] || [ -z "$HANDLE" ]; then
  rm -rf "$RESTART_TMP"
  fail "process A did not report PID/HANDLE ($LINE)"
fi
echo "A detached persistent id $PID (old handle $HANDLE); B rejoins"
run_pinned "$BIN_RESTART" B "$SO" "$DB" "$PID" "$HANDLE" || {
  rm -rf "$RESTART_TMP"
  fail "restart process B reported failures"
}
rm -rf "$RESTART_TMP"

# Multi-token SQLite recovery: A detaches one digest per token, B
# resumes each on its own token, C races two joiners across a fork,
# D cancels and reinitializes per token. Each phase owns its store.
MT_TMP=$(mktemp -d "${TMPDIR:-/tmp}/haskoki-async-multitoken.XXXXXX") \
  || fail "mktemp failed"
MT_AB="$MT_TMP/ab"
MT_C="$MT_TMP/c"
MT_D="$MT_TMP/d"
mkdir -p "$MT_AB" "$MT_C" "$MT_D" || fail "mktemp failed"
A_OUT="$MT_TMP/a.out"
run_pinned "$BIN_MULTITOKEN" A "$SO" "$MT_AB" >"$A_OUT" 2>&1 || {
  cat "$A_OUT"
  rm -rf "$MT_TMP"
  fail "multitoken process A reported failures"
}
cat "$A_OUT"
LINE=$(grep '^PID0=' "$A_OUT" | tail -1)
PID0=$(echo "$LINE" | sed 's/^PID0=\([0-9]*\) PID1=.*$/\1/')
PID1=$(echo "$LINE" | sed 's/^PID0=[0-9]* PID1=\([0-9]*\)$/\1/')
if [ -z "$PID0" ] || [ -z "$PID1" ]; then
  rm -rf "$MT_TMP"
  fail "process A did not report PID0/PID1 ($LINE)"
fi
echo "A detached $PID0 (demo) and $PID1 (ops); B resumes"
run_pinned "$BIN_MULTITOKEN" B "$SO" "$MT_AB" "$PID0" "$PID1" || {
  rm -rf "$MT_TMP"
  fail "multitoken process B reported failures"
}
run_pinned "$BIN_MULTITOKEN" C "$SO" "$MT_C" || {
  rm -rf "$MT_TMP"
  fail "multitoken competing joiners reported failures"
}
run_pinned "$BIN_MULTITOKEN" D "$SO" "$MT_D" || {
  rm -rf "$MT_TMP"
  fail "multitoken cancel/reinit reported failures"
}
rm -rf "$MT_TMP"

echo "PASS: test-async-detached.sh"
