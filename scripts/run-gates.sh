#!/usr/bin/env bash
# Gate runner: static gates + full cabal test + release evidence,
# the ONE entry point whose pass means a passing release story.
#
# Static region (parity-gated by check-gates-parity.py, which runs
# first): every CI `Static gates` invocation, plus three intentional
# local extras (release-evidence runner fixtures, journey engine +
# driver self-tests - those run in other CI jobs too). Then a forced
# clean build with the zero-warning norm, the hook gate, `cabal test
# all`, the benchmark self-test and an sdist build (all in the
# pinned toolchain container), the executed test-tree join,
# funnel-cwd (needs the built tests), and the release-evidence
# manifest (17 container + 2 host drivers + release build +
# clean-container install; nested children run in-parent).
#
# Known CI-only coverage (not run here): unpacked-sdist build+test
# (the sdist itself builds above; the unpacked rebuild runs in CI
# bundle on every PR).
#
# Order matters twice: the forced build runs BEFORE the tests (a fresh
# `cabal test all` can run haskoki-core-tests before the sibling main
# library unit registers - Cabal-9341, found by the first direct
# invocation), and check-funnel-cwd.sh runs the built
# model-test binary from /tmp, so it runs AFTER the tests build it.
# Every docker invocation honors timeout -s KILL + --network host.
#
# PR vs release/nightly driver split (F-7 / T-6): per-PR CI (the
# `c-drivers` job) runs only the TIMED DETERMINISTIC subset -
# test-loader.sh, test-c-abi.sh (+ --negative), test-c-output.sh,
# test-c-mutexes.sh, test-consumers.sh, test-client.sh,
# test-ossl4-bounds.sh. Race/threaded drivers stay on the
# release/nightly path (this manifest only): test-finalize-race.sh,
# test-sim-threaded.sh, test-async-attached.sh,
# test-async-detached.sh, test-control-events.sh, test-lifecycle.sh,
# test-crypto-routed.sh, test-proxy-parity.sh. No-arg and --full run
# the FULL 17-driver manifest; --task-mode runs the timed
# deterministic subset (the same 7 drivers + ABI leg). The static
# region is identical in every mode.
#
#   Run (from haskoki/, on the HOST):
#     bash scripts/run-gates.sh [--static-only|--task-mode|--full]
#   --static-only runs the parity gate plus the static region and
#   stops before the container build: a fast dev smoke, NOT a pass.
#   --task-mode runs the task step set; --full runs the full step
#   set (the default with no flag).
#   Env (passed through to the evidence manifest):
#     HASKOKI_PROXY_DIR     host dir with the canonical proxy pair
#     HASKOKI_EVIDENCE_DIR  evidence root (default ./dist-release-evidence/<utc-stamp>)
#     HASKOKI_IMAGE         toolchain image (default haskoki-dev:ghc-9.10.3)
set -euo pipefail
if [ -z "${BASH_VERSION:-}" ]; then
  echo "GATES: run-gates.sh requires bash (uses PIPESTATUS); got ${0}" >&2
  exit 2
fi
cd "$(dirname "$0")/.."
if [ -n "${1:-}" ] && [ "$1" != "--static-only" ] \
    && [ "$1" != "--task-mode" ] && [ "$1" != "--full" ]; then
  echo "usage: bash scripts/run-gates.sh [--static-only|--task-mode|--full]" >&2
  exit 2
fi
IMAGE="${HASKOKI_IMAGE:-haskoki-dev:ghc-9.10.3}"
export HASKOKI_IMAGE="$IMAGE"
# Banked source rev: under bank-run the run-request beside the evidence
# dir carries the PRE rev; thread it to the bundle build + manifest so
# the record never depends on in-container rev-parse (a worktree .git
# file's gitdir pointer does not resolve inside the container). The
# checkout-bound request is AUTHORITATIVE when present (an inherited
# ambient export never overrides the banked PRE rev); without a bound
# request the ambient value (if any) stands, and release-evidence fails
# closed on malformed values.
if [ -n "${HASKOKI_EVIDENCE_DIR:-}" ] \
    && [ -f "$HASKOKI_EVIDENCE_DIR/run-request.json" ]; then
  _RR_REV=$(HASKOKI_RR_CWD="$PWD" python3 - "$HASKOKI_EVIDENCE_DIR/run-request.json" <<'PYEOF' 2>/dev/null
import json, os, sys
try:
    req = json.load(open(sys.argv[1]))
    rev, cdir = req.get("rev"), req.get("checkout_dir")
    ok = (isinstance(rev, str) and len(rev) == 40
          and all(c in "0123456789abcdef" for c in rev)
          and isinstance(cdir, str)
          and os.path.realpath(cdir) == os.path.realpath(os.environ["HASKOKI_RR_CWD"]))
    if ok:
        print(rev)
except Exception:
    pass
PYEOF
) || _RR_REV=""
  case "$_RR_REV" in
    "") ;; # no bound request: the ambient value (if any) stands
    *) export HASKOKI_SOURCE_REV="$_RR_REV" ;;
  esac
fi
# Tree-state contract: dev runs record HEAD + tracked dirtiness and
# warn; release-evidence runs set HASKOKI_REQUIRE_CLEAN_TREE=1 and
# fail closed on tracked modifications (untracked scratch never
# qualifies or disqualifies).
echo "--- tree: $(git rev-parse HEAD 2>/dev/null || echo 'not a git checkout')"
if ! dirt="$(git status --porcelain --untracked-files=no 2>/dev/null)"; then
  echo "GATES: cannot read tree state"
  exit 2
fi
if [ -n "$dirt" ]; then
  if [ "${HASKOKI_REQUIRE_CLEAN_TREE:-0}" = "1" ]; then
    echo "GATES: refusing to qualify a dirty tree (tracked modifications present)"
    exit 2
  fi
  echo "GATES: warning: dirty tree — results are dev-only"
  printf '%s\n' "$dirt" | head -n 20 || true
fi
for tool in python3 git docker openssl cc nm strip timeout mktemp; do
  command -v "$tool" >/dev/null 2>&1 || { echo "GATES: $tool required but not found (host prerequisite)"; exit 2; }
done
# Step-manifest shared snippet (sourced when present; without it only
# the fragment rows below are recorded -- receipts without a
# step-manifest are never accepted by the stage 4 verifier).
if [ -f "scripts/step-manifest.sh" ]; then
  . "scripts/step-manifest.sh"
fi
fast_sq() {
  printf '%s' "$1" | sed "s/'/'\\\\''/g"
}
# record_gate: run-gates.sh's row recorder (frozen function). Appends
# the non-driver step row to the run-gates-rows.txt fragment AND the
# step-manifest entry via the shared snippet (fail closed on any
# recording failure). record_gate <key> <rc> <logpath> <cmd>; run-gates
# steps never block, so PASS/MISS only (BLOCKED rows originate in
# release-evidence.sh record_blocked()). A passed step whose log is
# unhashable (absent, or a swapped pathname such as the
# held-descriptor plant, whose bytes live on a held inode) records
# MISS-ABSENT with the TRUE rc: the run outcome stands (the step
# genuinely passed) while the receipt refuses at verify time (MISS
# status). Fail-closed at the verifier, never at record time --
# record-time refusal would fail runs whose evidence is held, not
# lost.
record_gate() {
  _RG_KEY=$1; _RG_RC=$2; _RG_LOG=$3; _RG_CMD=$4
  [ -n "${HASKOKI_EVIDENCE_DIR:-}" ] || { echo "GATES: evidence dir unset at record time for $_RG_KEY" >&2; exit 1; }
  _RG_SUM=""
  if [ -n "$_RG_LOG" ] && [ -f "$_RG_LOG" ]; then
    _RG_SUM=$(sha256sum "$_RG_LOG" 2>/dev/null | cut -d' ' -f1)
  fi
  _RG_REL="--"
  if command -v step_manifest_append >/dev/null 2>&1; then
    if [ -n "$_RG_SUM" ]; then
      _RG_REL=$(step_manifest_append "$_RG_KEY" "$_RG_LOG" "$_RG_SUM") \
        || { echo "GATES: cannot record step manifest for $_RG_KEY" >&2; exit 1; }
    else
      step_manifest_append "$_RG_KEY" "" "" >/dev/null \
        || { echo "GATES: cannot record step manifest for $_RG_KEY" >&2; exit 1; }
    fi
  elif [ -n "$_RG_SUM" ]; then
    case "$_RG_LOG" in
      "$HASKOKI_EVIDENCE_DIR"/*) _RG_REL=${_RG_LOG#"$HASKOKI_EVIDENCE_DIR"/} ;;
      *) _RG_REL=$_RG_LOG ;;
    esac
  fi
  _RG_CESC=$(fast_sq "$_RG_CMD")
  _RG_RESC=$(fast_sq "$_RG_REL")
  if [ "$_RG_RC" = "0" ] && [ -n "$_RG_SUM" ]; then
    printf '%s\n' "$_RG_KEY PASS rc=$_RG_RC cmd='$_RG_CESC' log=$_RG_SUM digest=$_RG_SUM path='$_RG_RESC'" \
      >>"$HASKOKI_EVIDENCE_DIR/run-gates-rows.txt" || exit 1
  else
    if [ -n "$_RG_SUM" ]; then
      printf '%s\n' "$_RG_KEY MISS rc=$_RG_RC cmd='$_RG_CESC' log=$_RG_SUM digest=$_RG_SUM path='$_RG_RESC'" \
        >>"$HASKOKI_EVIDENCE_DIR/run-gates-rows.txt" || exit 1
    else
      printf '%s\n' "$_RG_KEY MISS rc=$_RG_RC cmd='$_RG_CESC' log= digest=- path=-" \
        >>"$HASKOKI_EVIDENCE_DIR/run-gates-rows.txt" || exit 1
    fi
  fi
}
# Static-region evidence: stdout tees to static-region.log for the
# static block only (restored right after; the log feeds the
# static-region row). The static lines themselves are untouched, so
# parity is unaffected.
exec 9>&1
exec > >(tee static-region.log)
echo "=== static gates (build-free; parity first) ==="
python3 scripts/check-gates-parity.py
python3 scripts/check-gates-parity.py --self-test
python3 scripts/check-core-boundary.py
python3 scripts/check-mechanisms.py
python3 scripts/check-denominators.py
python3 scripts/check-attributes.py
python3 scripts/check-ossl4-surface.py
python3 scripts/check-version.py
python3 scripts/check-compat.py
python3 scripts/check-compat.py --self-test
python3 scripts/check-ckr.py
python3 scripts/check-seed-honesty.py
python3 scripts/check-seed-honesty.py --self-test
python3 scripts/validate-spec.py
python3 scripts/check-warnings-zero.py
python3 scripts/check-docs.py
python3 scripts/check-fork-stance.py
python3 scripts/check-test-wiring.py
python3 scripts/check-test-evidence.py
python3 scripts/check-test-evidence.py --self-test
python3 scripts/check-test-wiring.py --self-test
python3 scripts/check-test-execution.py
python3 scripts/check-test-execution.py --self-test
python3 scripts/check-coverage-boundary.py
python3 scripts/publish-coverage.py --check
python3 scripts/generate-ckr-matrix.py --check
python3 scripts/generate-ckr-matrix.py --self-test
python3 scripts/generate-proxy-matrix.py --check
python3 scripts/generate-proxy-matrix.py --self-test
python3 scripts/check-release-pivots.py
python3 scripts/check-findings-ledger.py
python3 scripts/check-findings-ledger.py --self-test
python3 scripts/check-prehash-receipt.py
python3 scripts/check-prehash-receipt.py --self-test
python3 scripts/check-scope-gate.py
python3 scripts/check-scope-gate.py --self-test
python3 scripts/check-sibling-independence.py
python3 scripts/check-sibling-independence.py --self-test
python3 scripts/check-planner-join.py
python3 scripts/check-planner-join.py --self-test
python3 scripts/check-rv-generated.py
python3 scripts/check-rv-generated.py --self-test
python3 scripts/check-exposure.py
python3 scripts/check-exposure.py --self-test
python3 scripts/check-usdt-codes.py
python3 scripts/check-usdt-codes.py --self-test
python3 scripts/check-usdt-redaction.py
python3 scripts/check-usdt-redaction.py --self-test
python3 scripts/check-qualification-wiring.py
python3 scripts/check-qualification-wiring.py --self-test
python3 scripts/check-loader-norm.py
python3 scripts/check-release-install-flags.py
python3 scripts/check-smoke-surface.py
python3 scripts/check-history-codes.py
python3 scripts/check-history-codes.py --self-test
python3 scripts/check-sealed-callwork.py
python3 scripts/check-sealed-callwork.py --self-test
python3 scripts/check-ossl4-laziness.py
python3 scripts/check-ossl4-laziness.py --self-test
python3 scripts/check-actions-pinned.py
# Final-review M-1: the gate defaults to ci.yml - pin every workflow
# explicitly so hpc/prop-nightly cannot drift to a mutable tag.
python3 scripts/check-actions-pinned.py .github/workflows/hpc.yml
python3 scripts/check-actions-pinned.py .github/workflows/prop-nightly.yml
python3 scripts/check-actions-pinned.py .github/workflows/qualification.yml
python3 scripts/check-actions-pinned.py .github/workflows/haskell-reference.yml
# F-4..F-8 fix-round regression (durable, stdlib-only): evasive-form
# negative controls + F-6/F-7 structural asserts. Same --self-test
# the CI static-gates step runs.
python3 scripts/check-actions-pinned.py --self-test
# V1: release-evidence runner fixtures (fake docker/timeout/build only).
python3 scripts/test-release-evidence.py
# Gate-concurrency helper units (fake load inputs only, no containers).
python3 scripts/test-gate-concurrency.py
# Cabal plan probe self-test + adaptive-jobs wiring tests (fake inputs only).
python3 scripts/check-cabal-plan.py --self-test
python3 scripts/test-cabal-jobs.py
# Release nm gate: the hook check refuses a hooked tree and fails closed.
python3 scripts/test-release-nm-gate.py
# Shell-helper config: the generated backend.toml names the real path.
python3 scripts/test-shell-config.py
# Ownership-matrix driver controls (fake binaries, no build).
python3 scripts/test-ownership-matrix-controls.py
python3 scripts/test-release-request.py
python3 scripts/test-release-workflow.py
python3 scripts/test-demo-shards.py
# Demo direct/proxy subrun overlap (fake lanes only, no containers).
python3 scripts/test-demo-subruns.py
# Gate-modes banking controller contract + matrix ROW-0 fixtures.
python3 scripts/test-gate-modes.py TestControllerContract TestMatrixRow0
# Client journeys: leg-table aggregate controls (build-free).
python3 -I tests/journeys/journeys.py --self-test
sh scripts/test-client-journeys.sh --self-test
if [ "${1:-}" = "--static-only" ]; then
  echo "GATES: static-only smoke done (NOT a full pass: build, suites, evidence skipped)"
  exit 0
fi
# Restore stdout (end of the static-region tee) and allocate the
# evidence dir up front: every record_gate() call below needs it. A
# fresh gate run truncates the fragment + step-manifest (a reused dir
# never mixes runs). --static-only exits above, unchanged.
exec >&9 9>&-
# The default dir is allocated EXCLUSIVELY (mktemp): a timestamp-only
# name lets two same-second runs share one dir. A relative dir (default
# or inherited) resolves against this checkout, absolutely. Moved up
# front (was beside the fast lane): every record_gate() call below
# needs the dir. --static-only exits above, unchanged.
if [ -z "${HASKOKI_EVIDENCE_DIR:-}" ]; then
  _EV_PARENT="$PWD/dist-release-evidence"
  mkdir -p "$_EV_PARENT" \
    || { echo "GATES: cannot create $_EV_PARENT" >&2; exit 2; }
  HASKOKI_EVIDENCE_DIR=$(mktemp -d \
    "$_EV_PARENT/$(date -u +%Y%m%dT%H%M%SZ).XXXXXX") \
    || { echo "GATES: cannot allocate evidence dir" >&2; exit 2; }
fi
case "$HASKOKI_EVIDENCE_DIR" in
  /*) ;;
  *) HASKOKI_EVIDENCE_DIR="$PWD/$HASKOKI_EVIDENCE_DIR" ;;
esac
export HASKOKI_EVIDENCE_DIR
# Provided dirs may not exist yet (emit used to create them lazily);
# the fragment truncate below needs the dir up front.
mkdir -p "$HASKOKI_EVIDENCE_DIR" \
  || { echo "GATES: cannot create evidence dir $HASKOKI_EVIDENCE_DIR" >&2; exit 2; }
: > "$HASKOKI_EVIDENCE_DIR/run-gates-rows.txt" || { echo "GATES: cannot truncate run-gates-rows.txt" >&2; exit 1; }
rm -f "$HASKOKI_EVIDENCE_DIR/step-manifest.txt"
if command -v init_step_manifest >/dev/null 2>&1; then
  init_step_manifest || { echo "GATES: cannot init step manifest" >&2; exit 1; }
fi
record_gate "static-region" 0 "static-region.log" "run-gates.sh static region (parity-gated, build-free)"
# Mode selection (past the static region, which is identical in every
# mode): --task-mode runs the task set, anything else runs full. The
# flag wins over any inherited HASKOKI_DRIVER_SET.
GATE_MODE="full"
if [ "${1:-}" = "--task-mode" ]; then
  GATE_MODE="task"
fi
if [ "$GATE_MODE" = "task" ]; then
  export HASKOKI_DRIVER_SET="timed"
else
  export HASKOKI_DRIVER_SET="full"
fi
# Mint-failure invalidation (stale refusal): the fragment truncate
# + manifest re-init + static-region row above already landed. If the
# ownership-token mint fails, the gate exits before its internal
# emit -- whose pre-prerequisite invalidation would otherwise have
# cleared the prior handoff. So every mint-failure path removes the
# prior handoff + build records FIRST: a later --evidence-only then
# refuses (bundle handoff missing) instead of folding the fresh
# static-region row into a receipt for the old bundle. Same file set
# as the emit-side invalidation in release-evidence.sh; best-effort
# like it (this dir already proved writable above).
gate_mint_fail() {
  rm -rf "$HASKOKI_EVIDENCE_DIR/bundle-handoff.env" \
    "$HASKOKI_EVIDENCE_DIR/make-release.sh.rc" \
    "$HASKOKI_EVIDENCE_DIR/make-release.sh.cmd" \
    "$HASKOKI_EVIDENCE_DIR/tree.manifest" \
    "$HASKOKI_EVIDENCE_DIR/emit-scope" 2>/dev/null || true
  echo "GATES: cannot mint gate emit token" >&2
  exit 1
}
# Per-run gate-emit ownership token: minted once per gate run and
# passed ONLY to the gate's internal emit call below (per-command
# environment, never exported). The emit binds a pre-handoff prefix
# to its attempt ONLY on this token (see release-evidence.sh): the
# driver selector selects drivers and proves nothing about
# ownership. The per-command assignment wins over any ambient value
# by construction. A mint failure invalidates the prior handoff +
# build records, then fails the gate before the build.
GATE_EMIT_TOKEN=$(python3 -c \
  'import secrets,sys; sys.stdout.write(secrets.token_hex(16))' \
  2>/dev/null) || gate_mint_fail
case "$GATE_EMIT_TOKEN" in
  *[!0-9a-f]*|"") gate_mint_fail ;;
  *) [ "${#GATE_EMIT_TOKEN}" -eq 32 ] || gate_mint_fail ;;
esac
echo "=== forced clean build + warnings norm (pinned container) ==="
# CABAL-JOBS-BEGIN -- extractable block: the integration test
# (scripts/test-cabal-jobs.py) executes these lines verbatim with
# fake load inputs. Selects one cabal jobs value for the build AND
# test invocations below via scripts/cabal-jobs.sh
# (HASKOKI_JOBS override; HASKOKI_MAX_SLOTS never applies here;
# load never throttles: min(nproc, memavail/1GiB), floor 2)
# and records the value + inputs in gate-concurrency.log. Keep
# POSIX and free of run-gates-only state: $PWD is the repo root
# in the gate and a scratch dir in the test.
CABAL_JOBS=""
CABAL_JOBS=$(sh scripts/cabal-jobs.sh "$PWD") || CABAL_JOBS=""
case "$CABAL_JOBS" in
  "" | *[!0-9]* | 0) echo "GATES: cabal jobs selection failed" >&2; exit 2 ;;
esac
echo "cabal jobs: $CABAL_JOBS (inputs + decision: gate-concurrency.log)"
# CABAL-JOBS-END
# Clean-checkout semantics mirror CI (dist-newstyle never cached):
# warnings cannot hide behind a skipped rebuild.
set +e
timeout -s KILL 2400 docker run --rm --network host -v "$PWD:/work" -w /work "$IMAGE" sh -c "cabal update && cabal clean && cabal build all --enable-tests --enable-benchmarks --jobs=$CABAL_JOBS" 2>&1 | tee haskell-build.log
rc=("${PIPESTATUS[@]}")
set -e
test "${rc[0]}" -eq 0 || { echo "GATES: clean build failed (see haskell-build.log)"; exit 1; }
test "${rc[1]}" -eq 0 || { echo "GATES: build log write failed (log untrustworthy)"; exit 1; }
# Zero-warning norm (mirrors CI Build and test): grep exit 1 (no
# match) passes; any other grep exit fails the gate too.
rc=0
grep -F 'warning: [GHC-' haskell-build.log || rc=$?
if [ "$rc" -eq 0 ]; then echo "GATES: GHC warnings in the clean build (norm is zero)"; exit 1; elif [ "$rc" -ne 1 ]; then echo "GATES: warning scan failed (grep exit $rc)"; exit "$rc"; fi
record_gate "forced-clean-build" 0 "haskell-build.log" "timeout -s KILL 2400 docker run --rm --network host -v \"$PWD:/work\" -w /work $IMAGE sh -c \"cabal update && cabal clean && cabal build all --enable-tests --enable-benchmarks --jobs=$CABAL_JOBS\""
echo "=== hook gate + cabal test all (pinned container) ==="
set +e
timeout -s KILL 2400 docker run --rm --network host -v "$PWD:/work" -w /work "$IMAGE" sh -c "scripts/make-release.sh --check-hooks-only \"\$(cabal list-bin --enable-tests --enable-benchmarks haskoki-ctl)\" 'main|hs_main'" 2>&1 | tee hook-gate.log
HOOK_RC=("${PIPESTATUS[@]}")
set -e
test "${HOOK_RC[0]}" -eq 0 || { echo "GATES: dependency hook gate failed"; exit 1; }
test "${HOOK_RC[1]}" -eq 0 || { echo "GATES: hook log write failed (log untrustworthy)"; exit 1; }
record_gate "hook-gate" 0 "hook-gate.log" "timeout -s KILL 2400 docker run --rm --network host -v \"$PWD:/work\" -w /work $IMAGE sh -c \"scripts/make-release.sh --check-hooks-only \\\"\$(cabal list-bin --enable-tests --enable-benchmarks haskoki-ctl)\\\" 'main|hs_main'\""
set +e
timeout -s KILL 2400 docker run --rm --network host -v "$PWD:/work" -w /work "$IMAGE" cabal test all --enable-tests --enable-benchmarks --jobs=$CABAL_JOBS --test-show-details=direct 2>&1 | tee haskell-test.log
rc=("${PIPESTATUS[@]}")
set -e
test "${rc[0]}" -eq 0 || { echo "GATES: cabal test failed (see haskell-test.log)"; exit 1; }
test "${rc[1]}" -eq 0 || { echo "GATES: test log write failed"; exit 1; }
record_gate "cabal-test-all" 0 "haskell-test.log" "timeout -s KILL 2400 docker run --rm --network host -v \"$PWD:/work\" -w /work $IMAGE cabal test all --enable-tests --enable-benchmarks --jobs=$CABAL_JOBS --test-show-details=direct"
python3 scripts/check-test-execution.py --scan-log haskell-test.log
python3 scripts/check-cabal-plan.py --scan-log haskell-test.log
echo "=== out-of-tree consumer check (pinned container) ==="
set +e
timeout -s KILL 1200 docker run --rm --network host -v "$PWD:/work" -w /work "$IMAGE" bash scripts/check-consumer.sh 2>&1 | tee consumer-check.log
CONSUMER_RC=("${PIPESTATUS[@]}")
set -e
test "${CONSUMER_RC[0]}" -eq 0 || exit "${CONSUMER_RC[0]}"
test "${CONSUMER_RC[1]}" -eq 0 || exit 1
record_gate "consumer-check" 0 "consumer-check.log" "timeout -s KILL 1200 docker run --rm --network host -v \"$PWD:/work\" -w /work $IMAGE bash scripts/check-consumer.sh"
echo "=== benchmark self-test + sdist build (exact build above) ==="
set +e
timeout -s KILL 600 docker run --rm --network host -v "$PWD:/work" -w /work "$IMAGE" sh -c "BENCH_BIN=\$(cabal list-bin bench:buffered-updates) && test -x \"\$BENCH_BIN\" && \"\$BENCH_BIN\" --self-test" 2>&1 | tee bench-self-test.log
BENCH_RC=("${PIPESTATUS[@]}")
set -e
test "${BENCH_RC[0]}" -eq 0 || exit "${BENCH_RC[0]}"
test "${BENCH_RC[1]}" -eq 0 || exit 1
record_gate "bench-self-test" 0 "bench-self-test.log" "timeout -s KILL 600 docker run --rm --network host -v \"$PWD:/work\" -w /work $IMAGE sh -c \"BENCH_BIN=\\\$(cabal list-bin bench:buffered-updates) && test -x \\\"\\\$BENCH_BIN\\\" && \\\"\\\$BENCH_BIN\\\" --self-test\""
set +e
timeout -s KILL 600 docker run --rm --network host -v "$PWD:/work" -w /work "$IMAGE" sh -c "cabal sdist" 2>&1 | tee sdist.log
SDIST_RC=("${PIPESTATUS[@]}")
set -e
test "${SDIST_RC[0]}" -eq 0 || exit "${SDIST_RC[0]}"
test "${SDIST_RC[1]}" -eq 0 || exit 1
record_gate "sdist" 0 "sdist.log" "timeout -s KILL 600 docker run --rm --network host -v \"$PWD:/work\" -w /work $IMAGE sh -c \"cabal sdist\""
echo "=== usdt off-manifest check (built lib) ==="
# The default-flags build carries zero probe notes (mirrors the CI
# USDT off-manifest gate step: fresh flib ensure, exactly-one module
# search, expect-off verdict). Runs in both modes.
set +e
timeout -s KILL 600 docker run --rm --network host -v "$PWD:/work" -w /work "$IMAGE" sh -c "cabal build flib:haskoki" 2>&1 | tee usdt-off-built-lib.log
USDT_RC=("${PIPESTATUS[@]}")
set -e
test "${USDT_RC[0]}" -eq 0 || exit "${USDT_RC[0]}"
test "${USDT_RC[1]}" -eq 0 || exit 1
n=0; SO=""
for f in dist-newstyle/build/*/ghc-*/haskoki-*/f/haskoki/build/haskoki/libhaskoki.so; do
  n=$((n+1)); SO=$f
done
test "$n" = "1" || { echo "expected exactly one flib, found $n"; exit 1; }
set +e
python3 scripts/check-usdt-probes.py --so "$SO" --expect-off 2>&1 | tee -a usdt-off-built-lib.log
USDT_RC2=("${PIPESTATUS[@]}")
set -e
test "${USDT_RC2[0]}" -eq 0 || exit "${USDT_RC2[0]}"
test "${USDT_RC2[1]}" -eq 0 || exit 1
record_gate "usdt-off-built-lib" 0 "usdt-off-built-lib.log" "timeout -s KILL 600 docker run --rm --network host -v \"$PWD:/work\" -w /work $IMAGE sh -c \"cabal build flib:haskoki\" && python3 scripts/check-usdt-probes.py --so \"$SO\" --expect-off"
echo "=== executed test-tree join (builder context, needs the built suites) ==="
# The container run above exited 0, so every suite passed; the join
# binds that success to the reviewed intended groups. Suite binaries
# come from the exact build above (dist-newstyle persists in the
# mounted workspace) and were built inside HASKOKI_IMAGE, so each
# --list-tests capture runs in that same builder context
# (--docker-image): the host never launches container-built binaries
# directly, and no host runtime/library compatibility is assumed.
# The join itself stays host-side (pure text over the captures).
set +e
timeout -s KILL 2400 python3 scripts/check-test-execution.py --collect --build-root dist-newstyle --dir test-trees --result pass --docker-image "$IMAGE" 2>&1 | tee executed-join.log
JOIN_RC=("${PIPESTATUS[@]}")
set -e
test "${JOIN_RC[0]}" -eq 0 || exit "${JOIN_RC[0]}"
test "${JOIN_RC[1]}" -eq 0 || exit 1
record_gate "executed-join" 0 "executed-join.log" "timeout -s KILL 2400 python3 scripts/check-test-execution.py --collect --build-root dist-newstyle --dir test-trees --result pass --docker-image \"$IMAGE\""
echo "=== static gate 25 (needs the built tests) ==="
set +e
bash scripts/check-funnel-cwd.sh 2>&1 | tee funnel-cwd.log
FUNNEL_RC=("${PIPESTATUS[@]}")
set -e
test "${FUNNEL_RC[0]}" -eq 0 || exit "${FUNNEL_RC[0]}"
test "${FUNNEL_RC[1]}" -eq 0 || exit 1
record_gate "funnel-cwd" 0 "funnel-cwd.log" "bash scripts/check-funnel-cwd.sh"
own_fast_path() {
  # $1 = fast-lane output path (results/log). The emit-path owning
  # discipline, shared: rm -rf first (normal prior-run outputs); when
  # that fails (e.g. a directory with a read-only subtree), rename the
  # entry aside within the writable evidence dir (rename needs only
  # parent write permission -- no chmod is ever done: one would enable
  # a later rm to delete the preserved evidence). Returns nonzero with
  # the path still present when even the move fails.
  _OFP_P="$1"
  [ -e "$_OFP_P" ] || [ -L "$_OFP_P" ] || return 0
  rm -rf "$_OFP_P" 2>/dev/null
  [ -e "$_OFP_P" ] || [ -L "$_OFP_P" ] || return 0
  _OFP_SIDE="$_OFP_P.obstructed.$$"
  if [ -e "$_OFP_SIDE" ] || [ -L "$_OFP_SIDE" ]; then
    _OFP_SIDE="$_OFP_P.obstructed.$$.$(date -u +%Y%m%dT%H%M%SZ 2>/dev/null || echo retry)"
  fi
  mv "$_OFP_P" "$_OFP_SIDE" 2>/dev/null
  [ -e "$_OFP_P" ] || [ -L "$_OFP_P" ] || return 0
  return 1
}
# fast_verdict_say <line>: echo one comparator/verdict line to
# stdout AND append it to the verdict log; nonzero when either
# half of the capture fails (record_gate hashes this log, so a
# failed capture must never ride under a PASS). run_fast_lane is
# called under `||`, so errexit cannot check these writes.
fast_verdict_say() {
  printf '%s\n' "$1" | tee -a "$_FAST_VERDICT_LOG"
  _FVS_PIPE=( "${PIPESTATUS[@]}" )
  [ "${_FVS_PIPE[0]:-1}" -eq 0 ] && [ "${_FVS_PIPE[1]:-1}" -eq 0 ]
}
# fast_verdict_fail <verdict-line> <step-literal>: record a FAIL
# verdict line through the checked capture, then print the bare
# step line. A capture failure replaces the literal with
# lane-error (the stage outcome is failure either way).
fast_verdict_fail() {
  if ! fast_verdict_say "$1"; then
    printf '%s\n' "fast-lane FAIL lane-error detail='verdict capture failed'"
    echo "fast-lane FAIL lane-error"
    return 1
  fi
  echo "fast-lane FAIL $2"
  return 1
}
run_fast_lane() {
  # The single-bundle-owner fast step: emit -> lane -> baseline verdict.
  # Prints the frozen banners + lane/verdict rows + one bare step line;
  # returns 0 iff the bundle built AND the lane ran AND the verdict matched.
  echo "=== fast lane (pkcs11-check) ==="
  _FAST_DIR="$HASKOKI_EVIDENCE_DIR"
  _FAST_RESULTS="$_FAST_DIR/pkcs11-fast-results.json"
  _FAST_LOG="$_FAST_DIR/fast-lane.log"
  _FAST_ERRLOG="$_FAST_DIR/fast-lane.stderr.log"
  _FAST_VERDICT_LOG="$_FAST_DIR/baseline-verdict.log"
  # Every artifact the lane writes into the evidence dir is owned to
  # ABSENT at step entry, BEFORE any refusal path (no-docker, invalid
  # flag, unverifiable checker, bundle error): a previous run's
  # `lane:` provenance row or image fingerprint must never reach this
  # run's receipt. A fingerprint that IS the CI step's own file stays.
  # (A diagnostic HASKOKI_LANE_HERMETIC=0 run therefore leaves no
  # fingerprint: a bank run that went through it cannot be admitted.)
  rm -f "$_FAST_DIR/lane-provenance-fast.json" 2>/dev/null || true
  # The lane's results and both logs are owned to ABSENT here too
  # (best effort; the guarded writable-file checks immediately before
  # the launch stay authoritative): a refusal before the launch must
  # not leave the previous run's results/logs beside the new rows.
  own_fast_path "$_FAST_RESULTS" 2>/dev/null || true
  own_fast_path "$_FAST_LOG" 2>/dev/null || true
  own_fast_path "$_FAST_ERRLOG" 2>/dev/null || true
  if [ -z "${HASKOKI_STEP_FINGERPRINT:-}" ] \
    || [ ! "$_FAST_DIR/image-fingerprint.txt" -ef \
      "$HASKOKI_STEP_FINGERPRINT" ]; then
    rm -f "$_FAST_DIR/image-fingerprint.txt" 2>/dev/null || true
  fi
  # Step-manifest outcome capture (recorded by the caller after this
  # function returns, for BOTH outcomes -- the evidence phase runs
  # even when the fast step fails). Defaults = MISS (fail closed);
  # each completed stage clears its own rc below.
  _FAST_LANE_RC=1
  _FAST_LANE_LOG=""
  _FAST_LANE_CMD="bash scripts/ci-pkcs11-lane.sh fast (not attempted: bundle not emitted)"
  _FAST_VERDICT_RC=1
  _FAST_VERDICT_CMD="python3 scripts/check-pkcs11-baseline.py (not attempted)"
  # Fresh comparator log per attempt: own the verdict log to
  # ABSENT before anything can append to it, so a retry in the
  # same evidence dir never binds a previous attempt's verdict
  # into the new receipt (record_gate hashes the whole file).
  # Owning failure refuses the step before emit (nothing was
  # consumed, so no opened-input fields).
  if ! own_fast_path "$_FAST_VERDICT_LOG" 2>/dev/null; then
    printf '%s\n' "fast-lane FAIL lane-error detail='verdict log unwritable'"
    echo "fast-lane FAIL lane-error"
    return 1
  fi
  # Pre-build output cleanup: remove any prior-run handoff + build
  # records BEFORE emitting, so a failed emit can never resume old
  # evidence (a pre-launch failure writes nothing at all). The lane
  # runs only after a successful CURRENT emit (rc 0 + fresh ok). Best
  # effort (a poisoned path here must not kill the gate before emit,
  # which owns every path itself with move-aside).
  rm -rf "$_FAST_DIR/bundle-handoff.env" "$_FAST_DIR/make-release.sh.rc" \
    "$_FAST_DIR/make-release.sh.cmd" "$_FAST_DIR/tree.manifest" \
    2>/dev/null || true
  _FAST_EMIT_RC=0
  HASKOKI_GATE_EMIT_TOKEN="$GATE_EMIT_TOKEN" \
    bash scripts/release-evidence.sh --emit-bundle "$_FAST_DIR" --scope full \
    || _FAST_EMIT_RC=$?
  _FAST_HANDOFF="$_FAST_DIR/bundle-handoff.env"
  _FAST_STATUS=""
  if [ -f "$_FAST_HANDOFF" ]; then
    _FAST_STATUS=$(grep '^BUILD_STATUS=' "$_FAST_HANDOFF" 2>/dev/null | cut -d= -f2-)
  fi
  if [ "$_FAST_EMIT_RC" -ne 0 ] || [ "$_FAST_STATUS" != "ok" ]; then
    printf '%s\n' "bundle Ashford: BUILD_STATUS=[${_FAST_STATUS:-missing}] (see $_FAST_DIR/make-release.sh.log and $_FAST_DIR/stage-archive.log)"
    echo "fast-lane FAIL bundle-error"
    _FAST_LANE_LOG="$_FAST_DIR/make-release.sh.log"
    return 1
  fi
  _FAST_TREE=$(grep '^BUNDLE_TREE=' "$_FAST_HANDOFF" | cut -d= -f2-)
  _FAST_TREEDIGEST=$(grep '^TREE_DIGEST=' "$_FAST_HANDOFF" | cut -d= -f2-)
  case "$_FAST_TREE" in
    ""|"none")
      echo "fast-lane FAIL bundle-error"
      return 1
      ;;
    /*) _FAST_TREE_ABS="$_FAST_TREE" ;;
    *) _FAST_TREE_ABS="$PWD/$_FAST_TREE" ;;
  esac
  if [ ! -d "$_FAST_TREE_ABS" ]; then
    echo "fast-lane FAIL bundle-error"
    return 1
  fi
  # Checker gate: the lane runs only on a PROVEN checkout (clean HEAD
  # matching the tree's exactly-one fast baseline pin). An unset or
  # empty PKCS11_CHECK_DIR fails checker-unverifiable (the lane never
  # starts unproven); anything else failing fails the same way.
  _FAST_GATE_FAIL=""
  _FAST_GATE_WHY=""
  if [ -z "${PKCS11_CHECK_DIR:-}" ]; then
    _FAST_GATE_WHY="checker checkout required (PKCS11_CHECK_DIR unset or empty)"
    _FAST_GATE_FAIL=1
  else
    _FAST_GATE_WHY="checker checkout unusable"
    _FAST_GLOB=(spec/pkcs11-check/baseline-fast-*-openssl-memory.json)
    if [ "${#_FAST_GLOB[@]}" -eq 1 ] && [ -f "${_FAST_GLOB[0]}" ]; then
      _FAST_GATE_BASE="${_FAST_GLOB[0]}"
      _FAST_GATE_PIN=$(python3 - "$_FAST_GATE_BASE" 2>/dev/null <<'PYEOF'
import json, sys
try:
    pin = json.load(open(sys.argv[1])).get("checker_pin")
except Exception:
    pin = None
if isinstance(pin, str):
    print(pin)
PYEOF
) || _FAST_GATE_PIN=""
      _FAST_PIN_OK=""
      case "$_FAST_GATE_PIN" in
        ""|*[!0-9a-f]*) _FAST_GATE_WHY="baseline pin unparseable" ;;
        *)
          if [ "${#_FAST_GATE_PIN}" -eq 40 ]; then
            _FAST_PIN_OK=1
          else
            _FAST_GATE_WHY="baseline pin unparseable"
          fi
          ;;
      esac
      if [ -n "$_FAST_PIN_OK" ]; then
        _FAST_HEAD=$(git -c "safe.directory=$PKCS11_CHECK_DIR" -C "$PKCS11_CHECK_DIR" rev-parse HEAD 2>/dev/null) || _FAST_HEAD=""
        if [ -z "$_FAST_HEAD" ]; then
          _FAST_GATE_WHY="cannot resolve checker HEAD"
        elif [ "$_FAST_HEAD" != "$_FAST_GATE_PIN" ]; then
          _FAST_GATE_WHY="checker HEAD does not match baseline pin"
        else
          _FAST_PORC=""
          # Forced untracked enumeration: a checkout configured with
          # status.showUntrackedFiles=no must not read as clean.
          if _FAST_PORC=$(git -c "safe.directory=$PKCS11_CHECK_DIR" -C "$PKCS11_CHECK_DIR" status --porcelain --untracked-files=normal 2>/dev/null); then
            if [ -z "$_FAST_PORC" ]; then
              _FAST_GATE_WHY=""
            else
              _FAST_GATE_WHY="checker checkout dirty"
            fi
          else
            _FAST_GATE_WHY="cannot inspect checker cleanliness"
          fi
        fi
      fi
    else
      _FAST_GATE_WHY="no exactly-one fast baseline in tree"
    fi
    if [ -n "$_FAST_GATE_WHY" ]; then
      _FAST_GATE_FAIL=1
    fi
  fi
  if [ -z "$_FAST_GATE_FAIL" ]; then
    # Lane-launch binding gate: the live tree may have changed since emit
    # (a mid-emit live mutation leaves the handoff ok but the bytes
    # divergent). Revalidate the LIVE inputs' physical path + digest
    # against the handoff NOW, immediately before spawning the lane; any
    # failure means the lane never launches (no lane row: nothing was
    # consumed) and the step fails with the bundle-error literal.
    if ! bash scripts/release-evidence.sh --check-bundle "$_FAST_DIR" --scope full; then
      printf '%s\n' "bundle binding refused at lane launch (live inputs differ from validated handoff)"
      echo "fast-lane FAIL bundle-error"
      return 1
    fi
    # Task 2f: the lane runs HERMETIC and CONTAINERIZED by default
    # (plan: docker REQUIRED for lane steps; absent -> refuse closed,
    # frozen reason no-docker). HASKOKI_LANE_HERMETIC=0 is the EXPLICIT
    # opt-out (the legacy non-hermetic lane: diagnostics only, no
    # `lane:` provenance row). bank-run exports the same hermetic and
    # container defaults; this block makes a direct run-gates
    # invocation agree with it on those. The uv cache default is
    # INTENTIONALLY different: a direct (diagnostic) run gets a
    # cache inside its own evidence dir, isolated from every other
    # run; only the banked path (bank-run) shares the stable
    # workspace-scoped cache. The lane CALL below is byte-identical
    # to the banked one.
    case "${HASKOKI_LANE_HERMETIC:-}" in
      ""|1) HASKOKI_LANE_HERMETIC=1 ;;
      0) ;;
      *)
        printf '%s\n' "fast-lane FAIL lane-error detail='HASKOKI_LANE_HERMETIC must be 0 or 1'"
        echo "fast-lane FAIL lane-error"
        return 1
        ;;
    esac
    export HASKOKI_LANE_HERMETIC
    if [ "$HASKOKI_LANE_HERMETIC" = "1" ]; then
      if ! command -v "${HASKOKI_DOCKER_BIN:-docker}" >/dev/null 2>&1; then
        printf '%s\n' "fast-lane FAIL lane-error detail='no-docker'"
        echo "fast-lane FAIL lane-error"
        return 1
      fi
      if [ -z "${HASKOKI_LANE_CONTAINER+set}" ]; then
        HASKOKI_LANE_CONTAINER=1
      fi
      export HASKOKI_LANE_CONTAINER
      if [ -z "${UV_CACHE_DIR:-}" ]; then
        # Direct-run default (diagnostic, per evidence dir; see above).
        UV_CACHE_DIR="$_FAST_DIR/uv-cache"
      fi
      export UV_CACHE_DIR
    fi
    # Lane destinations are OWNED before the launch is attempted: the
    # results path + both logs must be establishable as writable files
    # first (a destination that cannot be made writable IS the refusal
    # point). The results path is owned to ABSENT (presence after
    # verified removal proves this-run provenance -- no mtime
    # comparison, which future dates defeat). Owning is cleanup, NOT
    # proof: the guarded held opens below are the proof. A pre-launch
    # refusal carries NO opened-input fields (the consumer never
    # started, so it opened NOTHING): tree=/treedigest= appear ONLY on
    # rows for launches that happened.
    if ! own_fast_path "$_FAST_RESULTS" 2>/dev/null; then
      printf '%s\n' "fast-lane FAIL lane-error detail='stale results unremovable'"
      echo "fast-lane FAIL lane-error"
      return 1
    fi
    if ! own_fast_path "$_FAST_LOG" 2>/dev/null; then
      printf '%s\n' "fast-lane FAIL lane-error detail='lane log unwritable'"
      echo "fast-lane FAIL lane-error"
      return 1
    fi
    if ! own_fast_path "$_FAST_ERRLOG" 2>/dev/null; then
      printf '%s\n' "fast-lane FAIL lane-error detail='lane stderr log unwritable'"
      echo "fast-lane FAIL lane-error"
      return 1
    fi
    # Late, guarded, HELD opens, immediately before the launch: the
    # descriptors proven writable HERE are the descriptors the launch
    # writes to (duplicated onto the consumer's streams -- never
    # closed-then-reopened by pathname, which a fault between the
    # cleanup and the launch open could defeat). Any failure refuses
    # WITHOUT opened-input fields. (Bare `exec` takes no extra
    # redirect: one would persist on the shell past success.)
    _FAST_LOGFD=""
    _FAST_ERRFD=""
    if ! exec {_FAST_LOGFD}>"$_FAST_LOG"; then
      _FAST_LOGFD=""
      printf '%s\n' "fast-lane FAIL lane-error detail='lane log unwritable'"
      echo "fast-lane FAIL lane-error"
      return 1
    fi
    if ! exec {_FAST_ERRFD}>"$_FAST_ERRLOG"; then
      _FAST_ERRFD=""
      exec {_FAST_LOGFD}>&-
      _FAST_LOGFD=""
      printf '%s\n' "fast-lane FAIL lane-error detail='lane stderr log unwritable'"
      echo "fast-lane FAIL lane-error"
      return 1
    fi
    set +e
    # Stdout and stderr stay SEPARATE: the raw checker status is a
    # STDOUT line, so a merged stream could satisfy (or duplicate) the
    # check from stderr. Stderr is retained for diagnostics. Both
    # captures use the held descriptors (stderr duplicated, stdout via
    # tee on /dev/fd): no pathname open happens at launch time.
    _FAST_LANE_CMD="bash scripts/ci-pkcs11-lane.sh fast $_FAST_TREE_ABS $_FAST_RESULTS"
    _FAST_LANE_LOG="$_FAST_LOG"
    bash scripts/ci-pkcs11-lane.sh fast "$_FAST_TREE_ABS" "$_FAST_RESULTS" 2>&$_FAST_ERRFD | tee /dev/fd/$_FAST_LOGFD
    _FAST_PIPE=( "${PIPESTATUS[@]}" )
    _FAST_RAW=""
    _FAST_RAW_N=$(grep -c '^pkcs11-check exit code: [0-9][0-9]*$' "/dev/fd/$_FAST_LOGFD" 2>/dev/null) || _FAST_RAW_N=0
    if [ "$_FAST_RAW_N" -eq 1 ]; then
      _FAST_RAW=$(grep '^pkcs11-check exit code: [0-9][0-9]*$' "/dev/fd/$_FAST_LOGFD" 2>/dev/null | awk '{print $4}')
    fi
    exec {_FAST_LOGFD}>&-
    exec {_FAST_ERRFD}>&-
    set -e
    _FAST_LOGFD=""
    _FAST_ERRFD=""
    _FAST_LANE_RC="${_FAST_PIPE[0]:-1}"
    _FAST_TEE_RC="${_FAST_PIPE[1]:-1}"
    if [ "$_FAST_TEE_RC" -ne 0 ]; then
      printf '%s\n' "fast-lane FAIL lane-error tree=$_FAST_TREE_ABS treedigest=$_FAST_TREEDIGEST detail='log write failed'"
      echo "fast-lane FAIL lane-error"
      # The row records the STAGE outcome (failed), not the child rc (0).
      _FAST_LANE_RC=1
      return 1
    fi
    if [ "$_FAST_LANE_RC" -ne 0 ]; then
      rm -f "$_FAST_RESULTS"
      _FAST_DETAIL="laneexit=$_FAST_LANE_RC"
      if [ -n "$_FAST_RAW" ]; then
        _FAST_DETAIL="$_FAST_DETAIL raw=$_FAST_RAW"
      fi
      printf '%s\n' "fast-lane FAIL lane-error tree=$_FAST_TREE_ABS treedigest=$_FAST_TREEDIGEST detail='$_FAST_DETAIL'"
      echo "fast-lane FAIL lane-error"
      return 1
    fi
    # Presence (not mtime): priors were removed above, so an
    # existing results file was published by THIS invocation.
    if [ ! -f "$_FAST_RESULTS" ] || [ -z "$_FAST_RAW" ]; then
      printf '%s\n' "fast-lane FAIL lane-error tree=$_FAST_TREE_ABS treedigest=$_FAST_TREEDIGEST detail='missing results or raw status'"
      echo "fast-lane FAIL lane-error"
      # The row records the STAGE outcome (failed), not the child rc (0).
      _FAST_LANE_RC=1
      return 1
    fi
    case "$_FAST_RAW" in
      0|1) ;;
      *)
        printf '%s\n' "fast-lane FAIL lane-error tree=$_FAST_TREE_ABS treedigest=$_FAST_TREEDIGEST detail='raw checker exit outside {0,1}: $_FAST_RAW'"
        echo "fast-lane FAIL lane-error"
        # The row records the STAGE outcome (failed), not the child rc (0).
        _FAST_LANE_RC=1
        return 1
        ;;
    esac
    printf '%s\n' "fast-lane PASS tree=$_FAST_TREE_ABS treedigest=$_FAST_TREEDIGEST results=$_FAST_RESULTS raw=$_FAST_RAW"
    _FAST_LANE_RC=0
  fi
  echo "=== fast baseline verdict ==="
  if [ -n "$_FAST_GATE_FAIL" ]; then
    _FAST_VERDICT_CMD="python3 scripts/check-pkcs11-baseline.py (not run: checker unverifiable)"
    fast_verdict_fail "baseline-verdict FAIL verdict=checker-unverifiable baseline=- msg='checker-unverifiable: $_FAST_GATE_WHY'" "checker-unverifiable"
    return 1
  fi
  _FAST_PIN=$(python3 - "$_FAST_RESULTS" 2>/dev/null <<'PYEOF'
import json, sys
try:
    fw = json.load(open(sys.argv[1]))["provenance"]["framework"]
    commit = fw.get("commit") if isinstance(fw, dict) else None
except Exception:
    commit = None
if isinstance(commit, str) and commit:
    print(commit)
PYEOF
) || _FAST_PIN=""
  if [ -z "$_FAST_PIN" ]; then
    _FAST_VERDICT_CMD="python3 scripts/check-pkcs11-baseline.py (not run: no recorded checker pin)"
    fast_verdict_fail "baseline-verdict FAIL verdict=baseline-unusable baseline=- msg='no recorded checker pin'" "baseline-unusable"
    return 1
  fi
  _FAST_BASELINE="spec/pkcs11-check/baseline-fast-$_FAST_PIN-openssl-memory.json"
  _FAST_VERDICT_CMD="python3 scripts/check-pkcs11-baseline.py $_FAST_RESULTS $_FAST_BASELINE"
  set +e
  _FAST_MSG=$(python3 scripts/check-pkcs11-baseline.py "$_FAST_RESULTS" "$_FAST_BASELINE" 2>&1)
  _FAST_CMP_RC=$?
  set -e
  # Both captures (comparator message, then the verdict line)
  # must succeed before PASS is reported: the row hashes this log.
  if ! fast_verdict_say "$_FAST_MSG"; then
    printf '%s\n' "fast-lane FAIL lane-error detail='verdict capture failed'"
    echo "fast-lane FAIL lane-error"
    return 1
  fi
  _FAST_MSG_ESC=$(fast_sq "$_FAST_MSG")
  if [ "$_FAST_CMP_RC" -eq 0 ]; then
    if ! fast_verdict_say "baseline-verdict PASS verdict=baseline-match baseline=$_FAST_BASELINE msg='$_FAST_MSG_ESC'"; then
      printf '%s\n' "fast-lane FAIL lane-error detail='verdict capture failed'"
      echo "fast-lane FAIL lane-error"
      return 1
    fi
    echo "fast-lane PASS baseline-match"
    _FAST_VERDICT_RC=0
    return 0
  elif [ "$_FAST_CMP_RC" -eq 1 ]; then
    fast_verdict_fail "baseline-verdict FAIL verdict=baseline-drift baseline=$_FAST_BASELINE msg='$_FAST_MSG_ESC'" "baseline-drift"
    return 1
  else
    fast_verdict_fail "baseline-verdict FAIL verdict=baseline-unusable baseline=$_FAST_BASELINE msg='$_FAST_MSG_ESC'" "baseline-unusable"
    return 1
  fi
}
# The fast lane owns the bundle: emit -> lane -> verdict first, then the
# evidence phase consumes the SAME dir. Evidence runs even when the fast
# step fails (independent collection continues); either failing fails.
# (The evidence dir is allocated up front now, beside the static
# record: every record_gate() call needs it.)
# A bare --task-mode run carries no banked run request: dev-only
# advisory, never bankable (a banked task run always has one).
if [ "$GATE_MODE" = "task" ] \
    && [ ! -f "$HASKOKI_EVIDENCE_DIR/run-request.json" ]; then
  echo "GATES: task-mode direct run — advisory only (no banked run request; not bankable)"
fi
FAST_RC=0
run_fast_lane || FAST_RC=$?
# Fast-lane rows (BOTH outcomes: PASS when the stage completed, else
# MISS with surviving-or-absent evidence -- the evidence phase below
# composes the manifest either way, folding these rows in).
record_gate "fast-lane" "${_FAST_LANE_RC:-1}" "${_FAST_LANE_LOG:-}" "${_FAST_LANE_CMD:-fast lane (unknown)}"
record_gate "baseline-verdict" "${_FAST_VERDICT_RC:-1}" "${_FAST_VERDICT_LOG:-}" "${_FAST_VERDICT_CMD:-baseline verdict (unknown)}"
echo "=== release evidence (drivers + install) ==="
EV_RC=0
bash scripts/release-evidence.sh --evidence-only "$HASKOKI_EVIDENCE_DIR" --scope full || EV_RC=$?
if [ "$FAST_RC" -ne 0 ] || [ "$EV_RC" -ne 0 ]; then
  echo "GATES: fast lane or release evidence failed (fast=$FAST_RC evidence=$EV_RC)"
  exit 1
fi
echo "GATES: all passing (25 gates + cabal test + executed join + fast lane + release evidence)"
# Completion markers (stage 4, frozen bytes + exit 0): the runner's own
# outcome signal. A banked task run (request present) is task evidence,
# not release evidence; a bare task run is dev-only advisory; a full
# pass is full evidence pending verification. Bankability is decided
# separately by the verifier + admission (failures above exit before
# any marker, so a marker never marks a failed run).
if [ "$GATE_MODE" = "task" ]; then
  if [ -f "$HASKOKI_EVIDENCE_DIR/run-request.json" ]; then
    echo "gates-task-ok (not release evidence)"
  else
    echo "gates-advisory"
  fi
else
  echo "gates-full-ok"
fi
