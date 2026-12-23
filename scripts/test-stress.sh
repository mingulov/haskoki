#!/usr/bin/env bash
# The slower checks that CI runs weekly, in the toolchain image after a build:
# property tests with a fresh seed and more cases, the concurrency-heavy suites
# on 1, 2 and 4 cores, ASan/UBSan over the C shim, live USDT capture.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
LOGS=${HASKOKI_TEST_LOGS:-test-logs}; mkdir -p "$LOGS" || exit 2
cabal build all --enable-tests > "$LOGS/stress-build.log" 2>&1 || { tail -40 "$LOGS/stress-build.log"; exit 1; }
rc=0
run() { # NAME COMMAND...
  local name=$1; shift
  if "$@" > "$LOGS/$name.log" 2>&1; then echo "ok    $name"
  else echo "FAIL  $name"; tail -40 "$LOGS/$name.log" | sed 's/^/      /'; rc=1; fi
}
bin() { cabal list-bin --enable-tests "test:$1"; }
seed=${PROP_SEED:-$RANDOM}
echo "property seed: $seed"
run stress-prop env PROP_SEED="$seed" PROP_CASES=1000 "$(bin haskoki-prop-tests)"
for n in 1 2 4; do
  for s in model engine storage; do
    # -j must match -N: tasty otherwise raises the core count itself.
    run "stress-$s-N$n" "$(bin "haskoki-$s-tests")" --hide-successes -j "$n" +RTS "-N$n"
  done
done
run stress-sanitizers env HASKOKI_SAN_ART="$PWD/$LOGS/sanitizers" sh scripts/test-native-sanitizers.sh
run stress-usdt-live sh scripts/test-usdt-live.sh
[ "$rc" -eq 0 ] && echo "STRESS: all passing" || echo "STRESS: failed"
exit "$rc"
