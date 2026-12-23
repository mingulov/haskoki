#!/usr/bin/env bash
# The slower checks that CI runs weekly, in the toolchain image after a build:
# property tests with a fresh seed and more cases, the concurrency-heavy suites
# on 1, 2 and 4 cores, the C drivers under other thread and lock settings,
# ASan/UBSan over the C shim, live USDT capture.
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
# NAME DRIVER SETTINGS...; the plain settings run in CI (run-drivers.sh).
while read -r name driver settings; do
  # shellcheck disable=SC2086
  run "stress-$name" env HASKOKI_DRIVER_SKIP_BUILD=1 $settings sh "scripts/$driver.sh" < /dev/null
done <<'EOF'
width-64            test-consumers      HASKOKI_WIDTH_LEG=64
pin-rotate          test-consumers      HASKOKI_QUAL_ONLY=consumer_multithread HASKOKI_MT_PIN_ROTATE=1
aging               test-consumers      HASKOKI_QUAL_ONLY=consumer_multithread HASKOKI_MT_AGING=1
fairness-1          test-consumers      HASKOKI_QUAL_ONLY=consumer_multithread HASKOKI_MT_FAIR=1 HASKOKI_MT_N=1
fairness-1-mutex    test-consumers      HASKOKI_QUAL_ONLY=consumer_multithread HASKOKI_MT_FAIR=1 HASKOKI_MT_N=1 HASKOKI_MT_MUTEX=1
fairness-2          test-consumers      HASKOKI_QUAL_ONLY=consumer_multithread HASKOKI_MT_FAIR=1 HASKOKI_MT_N=2
fairness-2-mutex    test-consumers      HASKOKI_QUAL_ONLY=consumer_multithread HASKOKI_MT_FAIR=1 HASKOKI_MT_N=2 HASKOKI_MT_MUTEX=1
fairness-4          test-consumers      HASKOKI_QUAL_ONLY=consumer_multithread HASKOKI_MT_FAIR=1 HASKOKI_MT_N=4
fairness-4-mutex    test-consumers      HASKOKI_QUAL_ONLY=consumer_multithread HASKOKI_MT_FAIR=1 HASKOKI_MT_N=4 HASKOKI_MT_MUTEX=1
fairness-8          test-consumers      HASKOKI_QUAL_ONLY=consumer_multithread HASKOKI_MT_FAIR=1 HASKOKI_MT_N=8
fairness-8-mutex    test-consumers      HASKOKI_QUAL_ONLY=consumer_multithread HASKOKI_MT_FAIR=1 HASKOKI_MT_N=8 HASKOKI_MT_MUTEX=1
hint-strict         test-consumers      HASKOKI_QUAL_ONLY=consumer_multithread HASKOKI_MT_HINT_STRICT=1
async-reroute       test-consumers      HASKOKI_QUAL_ONLY=async_routed HASKOKI_ASYNC_REROUTE=1
async-parallel-seed test-consumers      HASKOKI_QUAL_ONLY=async_routed HASKOKI_ASYNC_PARALLEL_SEED=8
async-socket        test-async-detached HASKOKI_SOCKET_CPU=0
sim-thread-reuse    test-sim-threaded   HASKOKI_SIM_WAVES=3 HASKOKI_SIM_ITERS=5000 HASKOKI_SIM_M=20
sim-socket-quiet    test-sim-threaded   HASKOKI_SOCKET_CPU=0
finalize-wait       test-finalize-race  HASKOKI_FINALIZE_WAIT_CYCLES=200
EOF
run stress-sanitizers env HASKOKI_SAN_ART="$PWD/$LOGS/sanitizers" sh scripts/test-native-sanitizers.sh
run stress-usdt-live sh scripts/test-usdt-live.sh
[ "$rc" -eq 0 ] && echo "STRESS: all passing" || echo "STRESS: failed"
exit "$rc"
