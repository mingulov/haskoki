#!/usr/bin/env bash
# Run the C consumer drivers (scripts/test-*.sh) against one build, several at
# a time. Runs inside the toolchain image or a CI job with the same tools:
#   bash scripts/run-drivers.sh              # all
#   bash scripts/run-drivers.sh test-loader  # only these
# test-proxy-parity needs the proxy pair in /opt/pkcs11-proxy-ng (or
# HASKOKI_PROXY_DIR) and is left out, with a message, when it is not there.
# HASKOKI_DRIVER_JOBS sets the parallelism (default 4), HASKOKI_DRIVER_LOGS
# the log directory (default driver-logs).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

if [ $# -eq 0 ]; then
  set -- test-loader test-c-abi "test-c-abi --negative" test-c-output test-c-mutexes \
    test-consumers test-client test-token-new test-crypto-routed test-sim-threaded test-finalize-race \
    test-async-attached test-async-detached test-control-events test-lifecycle
  if [ -x "${HASKOKI_PROXY_DIR:-/opt/pkcs11-proxy-ng}/pkcs11-proxy-ng" ]; then
    set -- "$@" test-proxy-parity
  else
    echo "NOT RUN: test-proxy-parity (no proxy in ${HASKOKI_PROXY_DIR:-/opt/pkcs11-proxy-ng})"
  fi
  # Rebuilds the module from deleted objects, so it runs alone at the end.
  LAST="test-ossl4-bounds"
fi

LOGS=${HASKOKI_DRIVER_LOGS:-driver-logs}
mkdir -p "$LOGS" || exit 2
LOGS=$(cd "$LOGS" && pwd)
export LOGS
export CABAL_FLAGS="--enable-tests --enable-benchmarks"
# shellcheck disable=SC2086
cabal build all $CABAL_FLAGS > "$LOGS/build.log" 2>&1 \
  || { tail -40 "$LOGS/build.log"; echo "DRIVERS: build failed"; exit 1; }

run_one() {
  local name=${1// /_} rc=0 t=$SECONDS
  local tmp; tmp=$(mktemp -d "${TMPDIR:-/tmp}/$name.XXXX") || return 1
  # shellcheck disable=SC2086
  set -- $1
  local script="scripts/$1.sh"; shift
  TMPDIR=$tmp HASKOKI_DRIVER_SKIP_BUILD=1 timeout -k 10 1200 sh "$script" "$@" \
    > "$LOGS/$name.log" 2>&1 || rc=$?
  rm -rf "$tmp"
  if [ "$rc" -eq 0 ]; then echo "ok    $name ($((SECONDS - t))s)"; return 0; fi
  echo "FAIL  $name (exit $rc, $LOGS/$name.log)"; tail -40 "$LOGS/$name.log" | sed 's/^/      /'
  return 1
}
export -f run_one
rc=0
printf '%s\0' "$@" | xargs -0 -P "${HASKOKI_DRIVER_JOBS:-4}" -I{} bash -c 'run_one "$1"' _ {} || rc=1
if [ -n "${LAST:-}" ]; then run_one "$LAST" || rc=1; fi
[ "$rc" -eq 0 ] && echo "DRIVERS: all passing" || echo "DRIVERS: failed"
exit "$rc"
