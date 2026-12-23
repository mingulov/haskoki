#!/usr/bin/env bash
# Build everything, then run the Haskell suites and the checks on the built
# files side by side. Runs in the toolchain image. Arguments are cabal flags.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
LOGS=${HASKOKI_TEST_LOGS:-test-logs}; mkdir -p "$LOGS" || exit 2

cabal build all "$@" 2>&1 | tee "$LOGS/build.log"
[ "${PIPESTATUS[0]}" -eq 0 ] || { echo "BUILD: failed"; exit 1; }
if grep -F 'warning: [GHC-' "$LOGS/build.log"; then
  echo "BUILD: GHC warnings (none allowed)"; exit 1
fi

pids=() names=()
start() { # NAME COMMAND...: run beside the others, log to $LOGS/NAME.log
  local name=$1; shift
  "$@" > "$LOGS/$name.log" 2>&1 &
  pids+=($!) names+=("$name")
}
bin() { cabal list-bin "$@" || { echo "no binary: ${*: -1}" >&2; exit 1; }; }
module=$(find "$PWD"/dist-newstyle/build -path '*/f/haskoki/build/haskoki/libhaskoki.so')
[ -f "$module" ] || { echo "expected one libhaskoki.so, found: $module"; exit 1; }

for s in $(sed -n 's/^test-suite  *//p' haskoki.cabal client/haskoki-client.cabal); do
  b=$(bin "$@" "test:$s") || exit 1
  dir=.; [ "$s" != haskoki-client-tests ] || dir=client
  start "$s" env -C "$dir" "$b" --hide-successes
done
# What is built is what we ship: no test hooks, no probes unless asked for,
# no Haskell library another package could depend on.
ctl=$(bin "$@" exe:haskoki-ctl) || exit 1
start hook-gate sh scripts/make-release.sh --check-hooks-only "$ctl" 'main|hs_main'
start hook-gate-test python3 scripts/test-release-nm-gate.py
start usdt-off python3 scripts/check-usdt-probes.py --so "$module" --expect-off
start logout-journey "$(bin "$@" exe:logout-journey)"
start consumer bash scripts/check-consumer.sh
case " $* " in *" --enable-benchmarks "*)
  b=$(bin "$@" bench:buffered-updates) || exit 1; start bench "$b" --self-test ;;
esac

rc=0
for i in "${!pids[@]}"; do
  s=${names[$i]}
  if wait "${pids[$i]}"; then
    echo "ok    $s: $(tail -1 "$LOGS/$s.log")"
  else
    echo "FAIL  $s ($LOGS/$s.log)"; tail -60 "$LOGS/$s.log" | sed 's/^/      /'; rc=1
  fi
done
[ "$rc" -eq 0 ] && echo "BUILD AND TEST: all passing" || echo "BUILD AND TEST: failed"
exit "$rc"
