#!/bin/sh
# scripts/test-usdt-live.sh -- USDT live-capture publish gate.
#
# Builds flib:haskoki, proves the probe manifest
# (readelf exact-manifest gate), compiles the capture workload
# (tests/c/usdt_live.c: fixture matrix + edge scenarios with
# PHASE markers), runs it under the committed GDB recipe
# (tests/gdb/usdt_cap.txt, unprivileged, no BPF/kernel
# requirements), and asserts every typed record with
# scripts/usdt-live-check.py (field-exact pk records, counts,
# silence legs, op-id correlation across threads, global
# pairing/tag/range invariants). Prints PASS: test-usdt-live.sh
# on success.
#
# The driver must reach PHASE:done (any functional failure fails
# the recipe before analysis); the analyzer fails on any record
# deviation. OPENSSL_MODULES inherits from the environment when
# the prefix needs it (stale local prefixes); fresh prefixes and
# release containers need none.
#
# Usage:
#   scripts/test-usdt-live.sh
#
# Then it builds once more with --flags=-usdt, which leaves no probe.
#
# Needs sys/sdt.h, python3 and gdb: run it in the toolchain image.
set -u

fail() {
  echo "FAIL: $1"
  exit 1
}

REPO="$PWD"
[ -f "$REPO/haskoki.cabal" ] || fail "run from the repository root"

echo '#include <sys/sdt.h>' | cc -E -x c - -o /dev/null >/dev/null 2>&1 \
  || fail "sys/sdt.h missing (use the toolchain image)"

cabal build flib:haskoki || fail "cabal build flib:haskoki failed"

SO_LIST=$(sh scripts/find-module.sh dist-newstyle)
SO_COUNT=$(echo "$SO_LIST" | grep -c . || true)
[ -n "$SO_LIST" ] || fail "no loadable module found"
[ "$SO_COUNT" -eq 1 ] || fail "expected exactly one libhaskoki*.so, found $SO_COUNT"
echo "on-build module: $SO_LIST"

TMPD="${TMPDIR:-/tmp}/haskoki-usdt-live"
rm -rf "$TMPD" || fail "cannot clear $TMPD"
mkdir -p "$TMPD" || fail "cannot create $TMPD"
cp "$SO_LIST" "$TMPD/libhaskoki-on.so" || fail "cannot stage on-build module"
cp tests/gdb/usdt_cap.txt "$TMPD/" || fail "cannot stage gdb recipe"

python3 scripts/check-usdt-probes.py --so "$TMPD/libhaskoki-on.so" \
  || fail "on-build module probe manifest mismatch"

if ! cc -std=c11 -O2 -g -Wall -Wextra -Werror \
    -Ispec/vendor \
    -o "$TMPD/usdt_live" tests/c/usdt_live.c -ldl -lpthread; then
  fail "usdt_live.c did not compile"
fi
echo "live driver compiled: $TMPD/usdt_live"

cd "$TMPD" || fail "cannot enter $TMPD"
gdb -batch -x ./usdt_cap.txt >cap.out 2>&1
GDB_RC=$?
[ "$GDB_RC" -eq 0 ] || { tail -n 30 cap.out >&2; fail "gdb exited $GDB_RC"; }
grep -q "^PHASE:done$" cap.out \
  || { grep -E "^(FAIL|PHASE)" cap.out >&2; fail "driver did not reach PHASE:done"; }
grep -q "^NEW " cap.out || fail "capture holds no pk records"

python3 "$REPO/scripts/usdt-live-check.py" "$TMPD/cap.out" \
  || fail "capture analysis failed"

cd "$REPO" || fail "cannot enter $REPO"
cabal build flib:haskoki --flags=-usdt --builddir=dist-usdt-off \
  || fail "cabal build flib:haskoki --flags=-usdt failed"
python3 scripts/check-usdt-probes.py --expect-off --so "$(sh scripts/find-module.sh dist-usdt-off)" \
  || fail "a build without probes has probes"

echo "PASS: test-usdt-live.sh (live capture analyzed clean)"
