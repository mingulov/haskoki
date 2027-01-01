#!/bin/sh
# scripts/test-ossl4-bounds.sh - ossl4 FFI regression proof (audit findings 1-3).
#
# Compiles tests/c/ossl4_bounds.c as an independent non-Haskell
# executable and runs it against the built shared module. The driver
# resolves the hsk_ossl4_* entry points directly and pins the success
# + error contracts of the findings-hardened helpers (AEAD GCM/CCM
# round-trips and error legs, DH KAT + error legs).
#
#   Run (from haskoki/), after `cabal build all`:
#     scripts/test-ossl4-bounds.sh
#   (in the pinned toolchain image via bind mount, like the other
#   drivers:
#     docker run --rm -v "$PWD:/work" -w /work \
#       haskoki-dev scripts/test-ossl4-bounds.sh)
#
# Exit status: 0 iff the C proof passes.
set -u

HERE=$(dirname "$0")
PKG="$HERE/.."
cd "$PKG" || exit 1

fail() {
  echo "FAIL: $1"
  exit 1
}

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
BIN="${TMPDIR:-/tmp}/haskoki-ossl4-bounds"
cc -std=c11 -O2 -g -Wall -Wextra -Werror -o "$BIN" tests/c/ossl4_bounds.c -ldl \
  || fail "C proof harness did not compile"
echo "harness compiled: $BIN"

"$BIN" "$SO" || fail "C proof harness reported failures"

echo "PASS: test-ossl4-bounds.sh"
