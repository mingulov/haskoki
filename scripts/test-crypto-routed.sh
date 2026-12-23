#!/bin/sh
# scripts/test-crypto-routed.sh - routed-crypto C proof driver.
#
# Builds nothing: expects `cabal build all` to have produced the shared
# module (run inside the Docker toolchain image via bind mount).
# Compiles tests/c/crypto_routed.c as an independent non-Haskell
# executable and runs it against the built .so; then the dual-operation
# and sign/verify-recover consumers on every interface version.
#
#   Run (from haskoki/):
#     docker run --rm -v "$PWD:/work" -w /work \
#       haskoki-dev:ghc-9.10.3 scripts/test-crypto-routed.sh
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

# scripts/run-drivers.sh builds once for all drivers and sets this.
if [ "${HASKOKI_DRIVER_SKIP_BUILD:-0}" = "1" ]; then
  echo "build skipped by coordinator (HASKOKI_DRIVER_SKIP_BUILD=1)"
else
  cabal build all || fail "cabal build all failed"
fi

SO_LIST=$(find dist-newstyle -name 'libhaskoki*.so' 2>/dev/null | sort)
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

BIN="${TMPDIR:-/tmp}/haskoki-a1-crypto-routed"
cc -std=c11 -O2 -g -Wall -Wextra -Werror -o "$BIN" tests/c/crypto_routed.c -ldl \
  || fail "C proof harness did not compile"
echo "harness compiled: $BIN"

"$BIN" "$SO" || fail "C proof harness reported failures"

for c in dual_routed recover_routed; do
  cc -std=c11 -O2 -g -Wall -Wextra -Werror -Ispec/vendor -o "$BIN-$c" "tests/c/$c.c" -ldl \
    || fail "$c did not compile"
  for v in 2.40 3.0 3.1 3.2; do
    "$BIN-$c" "$SO" --version "$v" --legs all || fail "$c failed on $v"
  done
done

echo "PASS: test-crypto-routed.sh"
