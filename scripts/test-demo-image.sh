#!/bin/sh
# scripts/test-demo-image.sh -- demo image end-to-end driver (host side).
#
# Builds the self-contained demo image, then proves every entrypoint
# contract: expected tag/digest shape, demo verifications, check lanes
# (smoke/full x direct/proxy, all under --network none; direct
# byte-exact, proxy stable-core strict), compare diff
# (under --network none; frozen parity subset: 61 exclusions,
# strict - no flaky variance allowance) + the shipped
# compare-classify wrapper leg (in-image ok + drift controls),
# help texts + usage-error matrix + examples (incl. proxy-example
# 5/5) + JSON purity, arbitrary-UID rerun,
# --network none demo rerun (loopback proxy stays up), glibc floor over
# bundle + proxy + venv ELF, and records the image digest plus a layer
# note on reproducibility.
#
# Usage (from repo root):
#   scripts/test-demo-image.sh [all|build|contracts|full|compare]
# Default all builds and runs every assertion. Test-only phases require
# HASKOKI_DEMO_IMAGE (an existing image; always run by inspected immutable ID).
# CI also sets HASKOKI_DEMO_IDENTITY and HASKOKI_DEMO_ARCHIVE to bind a
# success receipt to the exact saved candidate bytes and selected revision.
# Env:
#   HASKOKI_DEMO_TEST_OUT   host out dir (default mktemp; bind-mounted
#                           to /out; made world-writable for the UID leg)
#   HASKOKI_DEMO_STEP_TIMEOUT
#                           per-step timeout seconds (default 7200; each
#                           full lane takes tens of minutes; full and
#                           compare overlap their direct+proxy lanes)
#   HASKOKI_MAX_SLOTS       subrun width via scripts/gate-concurrency.sh
#                           (1 runs the direct+proxy subruns back to
#                           back; anything else overlaps them)
#   HASKOKI_DEMO_REVISION   source SHA baked into the revision label
#                           (default unset: revision=unknown; lane
#                           behavior identical either way). When set
#                           it is also threaded into bundle staging
#                           as the packager's --source-rev, resolved
#                           on the host before the bind mount
#                           (archive trees and linked worktrees carry
#                           no in-container rev-parse).
#   HASKOKI_DEMO_USE_STAGED consume ./dist-release/haskoki-<ver> as the
#                           staged bundle WITHOUT rebuilding (CI: the
#                           release-bundle artifact lands there; default
#                           unset: the driver builds it fresh via
#                           make-release.sh in the toolchain container)
#   HASKOKI_IMAGE         toolchain image for bundle staging and
#                           builder-side scans
#                           (default haskoki-dev:ghc-9.10.3)
#
# Exit status: 0 iff every leg holds; any deviation fails loudly.
# Never pushes or tags anything beyond the local test tag.
set -u

HERE=$(dirname "$0")
PKG="$HERE/.."
cd "$PKG" || exit 1

fail() { echo "FAIL: $1"; exit 1; }
note() { echo "--- $1"; }

PHASE="${1:-all}"
[ "$#" -le 1 ] || fail "usage: $0 [all|build|contracts|full|compare]"
case "$PHASE" in
  all|build|contracts|full|compare) ;;
  *) fail "invalid phase: $PHASE" ;;
esac
case "$PHASE" in
  contracts|full|compare)
    [ -n "${HASKOKI_DEMO_IMAGE:-}" ] || fail "test phase requires HASKOKI_DEMO_IMAGE" ;;
esac

command -v docker >/dev/null 2>&1 || fail "docker missing"
command -v timeout >/dev/null 2>&1 || fail "timeout missing"

VER=$(grep -m1 '^version:' haskoki.cabal | awk '{print $2}')
[ -n "$VER" ] || fail "cannot parse version from haskoki.cabal"
TAG="${HASKOKI_DEMO_IMAGE:-haskoki-demo:$VER}"
STEP_TIMEOUT="${HASKOKI_DEMO_STEP_TIMEOUT:-7200}"
BUILDER="${HASKOKI_IMAGE:-haskoki-dev:ghc-9.10.3}"

if [ -n "${HASKOKI_DEMO_TEST_OUT:-}" ]; then
  OUT="$HASKOKI_DEMO_TEST_OUT"
  mkdir -p "$OUT" || fail "cannot create $OUT"
else
  OUT=$(mktemp -d /tmp/haskoki-demo-test.XXXXXX) || fail "mktemp failed"
fi
chmod 777 "$OUT" || fail "cannot chmod $OUT"
echo "host out dir: $OUT (phase $PHASE)"
# Parent-owned subrun state: lane pids, bound wait statuses and pinned
# run dirs live here, OUTSIDE the writable output mount the checker
# containers see ($OUT is bind-mounted at /out, so anything under it is
# lane-writable). A mutation of the mount bytes can never reach a
# verdict; only parent-written state is joined.
SUBRUN_PARENT_STATE=$(mktemp -d /tmp/haskoki-demo-subrun-state.XXXXXX) \
  || fail "mktemp subrun state failed"
# Parent-retained background-lane identity: the background launcher
# binds each child's pid HERE in the same step as the launch (no file
# round-trip on the reap path), the waiter clears it once the wait
# completes (tracked INDEPENDENT of the wait.rc receipt write), and the
# drain path reaps + exit-verifies from THESE — a failed pid/wait
# receipt write can never orphan a child or skip an exit verification.
SUBRUN_PID_direct=""
SUBRUN_PID_proxy=""
# A failed retry cannot leave a previous success receipt behind.
rm -f "$OUT/phase-receipt.json" || fail "cannot remove stale phase receipt"

# Latest run dir for a command tag (unique per invocation by design).
latest_run() {
  # $1 = tag prefix (demo, check-*, compare, uri-demo)
  ls -dt "$OUT"/$1-* 2>/dev/null | head -1
}

# Strict byte-exact set assertion (R5 section 4: the v0.2.2 freeze
# classifies every id as stable-eligible, so ZERO flaky variants are
# allowed - any variance fails loud and re-opens section 4 with
# current-pin evidence; the R3d allowance it replaces is recorded in
# task-R3-report.md section 9.8).
# $1 = label, $2 = expected file, $3 = actual file. No $4.. accepted.
# Passes iff actual == expected line-for-line, compared BYTE-exact
# (line terminators included: CRLF or a missing final LF fails);
# anything else - a missing line, an unexpected line - fails loudly
# with a diff.
check_stable_core() {
  label="$1"; exp="$2"; act="$3"; shift 3
  [ $# -eq 0 ] || fail "$label: check_stable_core takes no variant args (R5 strict)"
  python3 - "$label" "$exp" "$act" <<'PY' || fail "$label differs from the frozen stable set"
import difflib, sys
label, exp, act = sys.argv[1], sys.argv[2], sys.argv[3]
raw_exp = open(exp, "rb").read()
raw_act = open(act, "rb").read()
try:
    want = raw_exp.decode("utf-8").splitlines()
    got = raw_act.decode("utf-8").splitlines()
except UnicodeDecodeError as e:
    print("%s: non-UTF8 bytes: %s" % (label, e))
    sys.exit(1)
if got != want:
    print("%s: stable set differs:" % label)
    for l in difflib.unified_diff(want, got, "expected-stable",
                                  "actual", lineterm=""):
        print(l)
    sys.exit(1)
# Byte-exactness: the entrypoint writes LF-terminated lines, so the
# raw bytes must equal the parsed lines rejoined with LF. Any CR,
# missing final LF, or blank-line smuggling fails here.
canon_act = ("\n".join(got) + "\n").encode("utf-8") if got else b""
if raw_act != canon_act:
    print("%s: bytes differ though lines match (CR? missing final LF? blank line?)" % label)
    sys.exit(1)
canon_exp = ("\n".join(want) + "\n").encode("utf-8") if want else b""
if raw_exp != canon_exp:
    print("%s: expected file itself is not LF-canonical" % label)
    sys.exit(1)
print("%s: stable set holds (%d lines, byte-exact, zero variants allowed)" % (
    label, len(want)))
PY
}

# ---------------------------------------------------------------------------
# 0. Stage the bundle (R8/D1: the image is built FROM this tree).
# ---------------------------------------------------------------------------
if [ "$PHASE" = all ] || [ "$PHASE" = build ]; then
STAGED_SRC="dist-release/haskoki-$VER"
if [ -n "${HASKOKI_DEMO_USE_STAGED:-}" ]; then
  note "using staged bundle $STAGED_SRC (CI artifact, not rebuilt)"
  [ -f "$STAGED_SRC/lib/libhaskoki.so" ] \
    || fail "staged bundle missing lib: $STAGED_SRC (release-bundle artifact not extracted?)"
  [ -x "$STAGED_SRC/bin/haskoki-ctl" ] \
    || fail "staged bundle missing executable ctl: $STAGED_SRC"
  [ -f "$STAGED_SRC/toolchain-record.txt" ] \
    || fail "staged bundle missing toolchain record: $STAGED_SRC"
else
  note "staging bundle via make-release.sh"
  docker inspect "$BUILDER" >/dev/null 2>&1 \
    || fail "builder image missing (run: docker build -t $BUILDER .)"
  # The documented source revision threads into the packager call
  # (resolved on the HOST before the bind mount: a worktree .git
  # file's gitdir pointer does not resolve inside the container,
  # and archive trees carry no .git at all). Host resolution turns
  # short revisions into the full SHA the packager stamps; when the
  # host cannot resolve (archive trees), the value passes through
  # verbatim and the packager's own --source-rev check (40-hex)
  # fails closed on anything but the documented full SHA. Unset
  # keeps the bare call (in-container rev-parse default, unchanged).
  if [ -n "${HASKOKI_DEMO_REVISION:-}" ]; then
    DEMO_SOURCE_REV=$(git rev-parse --verify \
      "${HASKOKI_DEMO_REVISION}^{commit}" 2>/dev/null) \
      || DEMO_SOURCE_REV="$HASKOKI_DEMO_REVISION"
    [ -n "$DEMO_SOURCE_REV" ] \
      || DEMO_SOURCE_REV="$HASKOKI_DEMO_REVISION"
    docker run --rm --network host -v "$PWD:/work" -w /work \
      "$BUILDER" scripts/make-release.sh --source-rev \
      "$DEMO_SOURCE_REV" > "$OUT/stage-bundle.log" 2>&1 \
      || fail "bundle staging failed (see $OUT/stage-bundle.log)"
  else
    docker run --rm --network host -v "$PWD:/work" -w /work \
      "$BUILDER" scripts/make-release.sh > "$OUT/stage-bundle.log" 2>&1 \
      || fail "bundle staging failed (see $OUT/stage-bundle.log)"
  fi
  tail -2 "$OUT/stage-bundle.log"
  [ -f "$STAGED_SRC/lib/libhaskoki.so" ] \
    || fail "staged bundle missing lib after build: $STAGED_SRC"
fi
STAGED_SHA=$(sha256sum "$STAGED_SRC/lib/libhaskoki.so" | awk '{print $1}')
echo "staged bundle: $STAGED_SRC (libhaskoki sha256 $STAGED_SHA)"
# Exact tree the Dockerfile COPYs (nothing else from dist-release/
# may leak into the image: no archives, no manifest, no results).
rm -rf staged-bundle
mkdir -p staged-bundle || fail "cannot create staged-bundle/"
cp -a "$STAGED_SRC" staged-bundle/ || fail "cannot copy staged bundle"
test -x "staged-bundle/haskoki-$VER/bin/haskoki-ctl" \
  || fail "staged copy lost the executable bit"

# ---------------------------------------------------------------------------
# 1. Build image, assert tag/digest shape.
# ---------------------------------------------------------------------------
note "build image $TAG"
# Optional label input (R8 staged-only identity): when set, the
# source SHA is baked into the revision label; unset builds
# exactly as before (revision=unknown). No lane behavior changes.
# The created label is the revision's commit time (reproducible).
if [ -n "${HASKOKI_DEMO_REVISION:-}" ]; then
  DEMO_CREATED=$(git show -s --format=%cI "$HASKOKI_DEMO_REVISION" 2>/dev/null) \
    && [ -n "$DEMO_CREATED" ] \
    || fail "cannot read the commit time of revision $HASKOKI_DEMO_REVISION"
  BUILD_CMD="docker build -f docker/Dockerfile.demo --build-arg VERSION=$VER --build-arg REVISION=$HASKOKI_DEMO_REVISION --build-arg CREATED=$DEMO_CREATED --iidfile OUT/image.id -t $TAG ."
else
  BUILD_CMD="docker build -f docker/Dockerfile.demo --build-arg VERSION=$VER --iidfile OUT/image.id -t $TAG ."
fi
echo "build command: $BUILD_CMD"
if [ -n "${HASKOKI_DEMO_REVISION:-}" ]; then
  docker build -f docker/Dockerfile.demo \
    --build-arg "VERSION=$VER" --build-arg "REVISION=$HASKOKI_DEMO_REVISION" \
    --build-arg "CREATED=$DEMO_CREATED" --iidfile "$OUT/image.id" -t "$TAG" . \
    > "$OUT/build.log" 2>&1 \
    || fail "image build failed (see $OUT/build.log)"
else
  docker build -f docker/Dockerfile.demo --build-arg "VERSION=$VER" --iidfile "$OUT/image.id" -t "$TAG" . > "$OUT/build.log" 2>&1 \
    || fail "image build failed (see $OUT/build.log)"
fi
tail -3 "$OUT/build.log"

fi

# $1 = image-id file path. Prints the validated image id, else
# nothing (always returns 0: emptiness is the verdict). The file must
# be EXACTLY one digest line (sha256:<64 lowercase hex) with at most
# one trailing newline: command substitution strips trailing newlines
# and NULs, so a $(cat) value alone would bless a digest plus a blank
# line (or NUL bytes). The byte size (71, or 72 with a trailing
# newline) plus the value shape closes that: any extra byte fails the
# size, a 72nd byte that is not a newline fails the last-byte check,
# and anything else fails the shape.
demo_valid_image_id_file() {
  _VI_F="$1"
  _VI_CAND=$(cat "$_VI_F" 2>/dev/null) || _VI_CAND=""
  _VI_HEX=""
  case "$_VI_CAND" in
    sha256:*) _VI_HEX=${_VI_CAND#sha256:} ;;
  esac
  case "$_VI_HEX" in
    ''|*[!0-9a-f]*) return 0 ;;
    *) [ "${#_VI_HEX}" -eq 64 ] || return 0 ;;
  esac
  _VI_SIZE=$(wc -c <"$_VI_F" 2>/dev/null) || return 0
  _VI_SIZE=${_VI_SIZE##* }
  case "$_VI_SIZE" in
    71) ;;
    72)
      _VI_LAST=$(tail -c 1 "$_VI_F" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')
      [ "$_VI_LAST" = "0a" ] || return 0
      ;;
    *) return 0 ;;
  esac
  printf '%s' "sha256:$_VI_HEX"
}

# The freeze follows the build's own output (--iidfile above): the shared
# mutable tag is never re-inspected, so a concurrent build retagging it
# cannot redirect this run. Test-only phases inspect the id they were
# given (already immutable). Both paths validate the RAW bytes (the
# inspect output lands in a file first): a digest plus a blank line or
# NULs must fail closed, never validate through stripped substitution.
if [ "$PHASE" = all ] || [ "$PHASE" = build ]; then
  [ -s "$OUT/image.id" ] || fail "build produced no image id ($OUT/image.id)"
  IMGID=$(demo_valid_image_id_file "$OUT/image.id")
  [ -n "$IMGID" ] || fail "image id has unexpected shape (see $OUT/image.id)"
else
  docker inspect --format '{{.Id}}' "$TAG" >"$OUT/.inspect-id.raw" 2>/dev/null \
    || fail "cannot inspect $TAG"
  IMGID=$(demo_valid_image_id_file "$OUT/.inspect-id.raw")
  [ -n "$IMGID" ] || fail "image id has unexpected shape (see $OUT/.inspect-id.raw)"
fi
IMGSIZE=$(docker inspect --format '{{.Size}}' "$IMGID")
echo "image id: $IMGID"
echo "image size: $IMGSIZE bytes"
# The image holds the staged bytes now; remove the context copy so a
# stale tree can never leak into a later build (the source tree stays
# in dist-release/ for inspection).
if [ "$PHASE" = all ] || [ "$PHASE" = build ]; then
  rm -rf staged-bundle
  echo "staged-bundle/ context copy removed"
fi
REPO_DIGESTS=$(docker inspect --format '{{.RepoDigests}}' "$IMGID")
echo "repo digests: $REPO_DIGESTS (local build; nothing pushed)"
# Freeze the reference before any tests; a mutable local tag cannot redirect
# later legs to different bytes. Test-only phases never stage or build.
TAG="$IMGID"
if [ -n "${HASKOKI_DEMO_REVISION:-}" ]; then
  LABELS=$(docker inspect --format '{{json .Config.Labels}}' "$TAG") \
    || fail "cannot read image labels"
  python3 - "$LABELS" "$HASKOKI_DEMO_REVISION" "$VER" "${DEMO_CREATED:-}" <<'PYLABEL' || fail "image labels differ"
import json, sys
labels = json.loads(sys.argv[1])
assert labels["org.opencontainers.image.revision"] == sys.argv[2]
# The build phase knows the expected commit time; test-only phases load a
# saved candidate whose labels the build phase already checked.
if sys.argv[4]:
    assert labels["org.opencontainers.image.created"] == sys.argv[4]
assert labels["org.opencontainers.image.version"] == sys.argv[3]
assert labels["org.opencontainers.image.source"] == "https://github.com/mingulov/haskoki"
PYLABEL
fi
if [ -n "${HASKOKI_DEMO_IDENTITY:-}" ]; then
  python3 scripts/demo-image-shards.py verify-image \
    --identity "$HASKOKI_DEMO_IDENTITY" --archive "${HASKOKI_DEMO_ARCHIVE:-}" \
    --source "${HASKOKI_DEMO_REVISION:-}" --version "$VER" --image "$TAG" \
    || fail "candidate identity verification failed"
fi
if [ "$PHASE" = build ]; then
  echo "PASS: test-demo-image.sh (build)"
  exit 0
fi
BUILDER_ID=$(docker inspect --format '{{.Id}}' "$BUILDER" 2>/dev/null || echo unknown)
echo "builder image id: $BUILDER_ID"

# ---------------------------------------------------------------------------
# 2. demo: exit 0 + report markers.
# ---------------------------------------------------------------------------
if [ "$PHASE" = all ] || [ "$PHASE" = contracts ]; then
note "demo (expect exit 0)"
# Unnamed orientation leg (scope: see test-demo-onboarding.sh): short-lived,
# exit-checked + STEP_TIMEOUT-bounded, consuming no frozen-lane evidence —
# deterministic names + survivor verification stay scoped to checker lanes.
timeout -s KILL "$STEP_TIMEOUT" docker run --rm -v "$OUT:/out" "$TAG" demo \
  > "$OUT/demo.log" 2>&1
rc=$?
[ "$rc" -eq 0 ] || fail "demo exited $rc, want 0 (see $OUT/demo.log)"
grep -q 'demo-ok: 8/8 verifications hold' "$OUT/demo.log" \
  || fail "demo summary marker missing"
DEMO_RUN=$(latest_run demo)
[ -n "$DEMO_RUN" ] && [ -f "$DEMO_RUN/report.json" ] \
  || fail "demo report.json missing under $OUT"
python3 - "$DEMO_RUN/report.json" <<'PY' || fail "demo report.json malformed"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["command"] == "demo", r
assert r["exit_code"] == 0, r
assert len(r["steps"]) == 8, r
PY
echo "demo: 8/8 verifications, report at $DEMO_RUN/report.json"
note "beginner paths (first run, tools, persistence, remoting)"
sh scripts/test-demo-onboarding.sh "$TAG" "$OUT/onboarding" \
  || fail "beginner paths failed (see $OUT/onboarding)"

# ---------------------------------------------------------------------------
# 3. check lanes: exact outcomes per mode/profile.
# ---------------------------------------------------------------------------
fi

dump_check_tail() {
  # $1 = mode, $2 = profile, $3 = got exit, $4 = want exit. A wrong
  # lane exit is opaque without the lane output: dump bounded tails
  # into the job log (the full run dirs upload as an artifact).
  echo "--- tail of check-$1-$2.log (exit $3, want $4) ---"
  tail -n 50 "$OUT/check-$1-$2.log" 2>/dev/null || true
  _rd=$(latest_run "check-$1-$2")
  if [ -n "$_rd" ] && [ -f "$_rd/checker.log" ]; then
    echo "--- tail of $_rd/checker.log ---"
    tail -n 50 "$_rd/checker.log" 2>/dev/null || true
  fi
}

run_check() {
  # $1 = mode, $2 = profile, $3 = want exit
  # All lanes run with --network none (plan section 7.1: runtime
  # scenarios need no external network; the loopback proxy is
  # unaffected). A hidden network fetch would fail loudly here.
  # The lane's deterministic container name is claimed before the
  # launch and verified EXIT after the client returns.
  note "check --mode $1 --profile $2 (expect exit $3)"
  _RC_TAG="check-$1-$2"
  demo_claim_checker_container "$_RC_TAG" \
    || fail "check $1/$2: cannot claim checker container (fail closed)"
  timeout -s KILL "$STEP_TIMEOUT" \
    docker run --rm --network none --name "$(demo_lane_cname "$_RC_TAG")" \
      -v "$OUT:/out" "$TAG" \
      check --mode "$1" --profile "$2" > "$OUT/check-$1-$2.log" 2>&1
  rc=$?
  demo_verify_checker_exit "$_RC_TAG" "check $1/$2" \
    || fail "check $1/$2: checker container survived (fail closed)"
  if [ "$rc" -ne "$3" ]; then
    dump_check_tail "$1" "$2" "$rc" "$3"
    fail "check $1/$2 exited $rc, want $3"
  fi
  RUN_DIR=$(latest_run "check-$1-$2")
  [ -n "$RUN_DIR" ] && [ -f "$RUN_DIR/report.json" ] \
    || fail "check $1/$2 report.json missing"
  echo "check $1/$2: exit $rc, run at $RUN_DIR"
}

demo_sq() {
  # Single-quote-escape for recorded subrun commands.
  printf '%s' "$1" | sed "s/'/'\\\\''/g"
}

check_cmd_for() {
  # $1 = mode, $2 = profile. Prints the recorded check-lane command
  # (the executed argv with quoted paths; replayable verbatim). Pure in
  # OUT/TAG/STEP_TIMEOUT, which never change mid-phase, so the receipt
  # recomputes it instead of storing launch state.
  printf "timeout -s KILL %s docker run --rm --network none --name %s -v '%s:/out' '%s' check --mode %s --profile %s" \
    "$STEP_TIMEOUT" "$(demo_lane_cname "check-$1-$2")" "$(demo_sq "$OUT")" "$(demo_sq "$TAG")" "$1" "$2"
}

compare_cmd_for() {
  # $1 = serial env (0|1). Prints the recorded compare command (the
  # executed argv with quoted paths; replayable verbatim).
  printf "timeout -s KILL %s docker run --rm --network none --name %s -v '%s:/out' -e HASKOKI_DEMO_SERIAL_SUBRUNS=%s '%s' compare" \
    "$STEP_TIMEOUT" "$(demo_lane_cname "compare")" "$(demo_sq "$OUT")" "$1" "$(demo_sq "$TAG")"
}

SUBRUN_WIDTH=2
decide_subrun_width() {
  # Consults the shared load-aware helper (HASKOKI_MAX_SLOTS only:
  # HASKOKI_JOBS never leaks in, the helper takes the var name) and
  # sets SUBRUN_WIDTH: 1 runs the direct+proxy subruns back to back,
  # 2 overlaps them. An unusable helper answer falls back to serial,
  # never to skipped evidence. The decision is logged per phase.
  _DS_SLOTS=$(sh scripts/gate-concurrency.sh HASKOKI_MAX_SLOTS "$OUT" 2>/dev/null) \
    || _DS_SLOTS=""
  case "$_DS_SLOTS" in ''|*[!0-9]*)
    echo "slots: helper output unusable, serial fallback (subruns sequential)"
    SUBRUN_WIDTH=1
    return 0;;
  esac
  if [ "$_DS_SLOTS" -ge 2 ]; then
    echo "slots: $_DS_SLOTS (decision: $OUT/gate-concurrency.log; subruns overlapped)"
    SUBRUN_WIDTH=2
  else
    echo "slots: $_DS_SLOTS (decision: $OUT/gate-concurrency.log; subruns sequential)"
    SUBRUN_WIDTH=1
  fi
  return 0
}

subrun_statedir() {
  # $1 = mode, $2 = profile. Prints this lane's per-launch state dir
  # (recreated fresh by run_check_bg): the lane pid, the bound wait
  # status and the pinned run dir all live here, so a prior launch's
  # files can never satisfy this launch's join. Parent-owned (outside
  # the writable output mount): lane containers cannot see or rewrite
  # this state.
  printf '%s/.subrun-%s-%s' "$SUBRUN_PARENT_STATE" "$1" "$2"
}

compare_statedir() {
  # Prints the compare launch's per-launch state dir (recreated fresh
  # before the launch): the pinned run dir lives here, parent-owned
  # like the check-lane state above.
  printf '%s/.subrun-compare' "$SUBRUN_PARENT_STATE"
}

compare_transcript() {
  # Prints the compare launch's AUTHORITATIVE transcript path: the
  # host-side capture of the launch output, parent-owned (outside the
  # writable mount the lane sees at /out for its whole run), so the
  # lane can neither race nor rewrite the bytes the join pins from.
  # Published post-exit to $OUT/compare.log for archival + the
  # manifest validator; that mount copy is never read by the join.
  printf '%s/compare.log' "$(compare_statedir)"
}

demo_publish_compare_transcript() {
  # $1 = parent-owned capture, $2 = mount destination ($OUT/compare.log).
  # Post-exit publication of the authoritative transcript for archival +
  # the manifest validator. Installs a FRESH regular file at the exact
  # destination WITHOUT following any previous entry there: a
  # lane-planted directory or symlink (or anything but a plain regular
  # file) fails closed instead of being written through or adopted,
  # while a forged regular file is replaced. The install is temp +
  # atomic rename over the destination (never a copy through it), so
  # the destination ends up holding the complete capture bytes or the
  # phase fails. Returns 0 published, 1 with a marker line otherwise.
  _PUB_SRC="$1"; _PUB_DST="$2"
  if [ -L "$_PUB_DST" ]; then
    echo "compare: refusing to publish over symlink $_PUB_DST (fail closed)"
    return 1
  fi
  if [ -e "$_PUB_DST" ] && [ ! -f "$_PUB_DST" ]; then
    echo "compare: refusing to publish over non-regular $_PUB_DST (fail closed)"
    return 1
  fi
  _PUB_TMP=$(mktemp "${_PUB_DST}.tmp.XXXXXX" 2>/dev/null) || _PUB_TMP=""
  if [ -z "$_PUB_TMP" ]; then
    echo "compare: cannot stage transcript (fail closed)"
    return 1
  fi
  if ! cat "$_PUB_SRC" >"$_PUB_TMP" 2>/dev/null; then
    rm -f "$_PUB_TMP"
    echo "compare: cannot stage transcript (fail closed)"
    return 1
  fi
  if ! python3 - "$_PUB_TMP" "$_PUB_DST" <<'PY' 2>/dev/null; then
import os, sys
os.replace(sys.argv[1], sys.argv[2])
PY
    rm -f "$_PUB_TMP"
    echo "compare: cannot publish transcript (fail closed)"
    return 1
  fi
  if [ ! -f "$_PUB_DST" ] || [ -L "$_PUB_DST" ]; then
    echo "compare: published transcript is not a regular file (fail closed)"
    return 1
  fi
  return 0
}

demo_lane_cname() {
  # $1 = lane tag (check-<mode>-<profile> | compare). Prints this OUT
  # dir's deterministic checker-container name for the lane: a retry
  # over the same OUT reuses the name, so the pre-launch claim reaps
  # prior-run residue instead of colliding with it. Pure in $OUT
  # (fixed per invocation), so the release-evidence receipt check
  # recomputes it instead of storing launch state.
  if [ -z "${DEMO_OUT_HASH:-}" ]; then
    DEMO_OUT_HASH=$(printf '%s' "$OUT" | sha256sum | awk '{print $1}' | cut -c1-16)
  fi
  printf 'haskoki-demo-%s-%s' "$DEMO_OUT_HASH" "$1"
}

demo_container_running() {
  # $1 = container name. Prints the container state ("true"/"false"),
  # or nothing when the container is affirmatively gone (returns 0).
  # Absence is proven ONLY by the daemon's own refusal: exit status 1
  # whose output IS one of the two supported absence diagnostics,
  # whole-line — "Error: No such container: <name>" or "Error: No such
  # object: <name>" (the daemon prefixes its refusal with a blank
  # line; only blank lines may surround the diagnostic). The fixed
  # text matches case-insensitively; the name is THIS container
  # EXACTLY. A refusal naming a longer container that merely starts
  # with the requested name, any other name, or the right name with
  # unrelated leading/trailing text on the same line proves nothing:
  # the phrase and the name are never matched independently. Anything
  # else is UNKNOWN (nothing printed, returns 1) and the caller fails
  # closed: an interrupted inspect (timeout SIGKILL 137/124, missing
  # binary, signal), a mixed absence-plus-error response, an
  # unexpected error (daemon, permission), any NUL byte in the raw
  # diagnostic, or any output that is not exactly true/false — an
  # exact true/false match alone cannot prove exit, and a live
  # container the inspect cannot see must never read as gone. Bounded
  # like the wave reap helpers.
  _DR_TMP=$(mktemp /tmp/haskoki-demo-inspect.XXXXXX 2>/dev/null) \
    || { printf ''; return 1; }
  timeout -s KILL 60 docker inspect -f '{{.State.Running}}' "$1" >"$_DR_TMP" 2>&1
  _DR_RC=$?
  # Raw-byte NUL check BEFORE any command substitution (which
  # silently strips NULs): a diagnostic that only reads as a clean
  # refusal once its NULs vanish — inside the name or right after
  # it — is UNKNOWN, never gone.
  if ! LC_ALL=C tr -d '\000' <"$_DR_TMP" | cmp -s "$_DR_TMP" -; then
    rm -f "$_DR_TMP"
    printf ''; return 1
  fi
  _DR_OUT=$(cat "$_DR_TMP" 2>/dev/null)
  rm -f "$_DR_TMP"
  if [ "$_DR_RC" -eq 0 ]; then
    case "$_DR_OUT" in
      true|false) printf '%s' "$_DR_OUT"; return 0 ;;
      *) printf ''; return 1 ;;
    esac
  fi
  if [ "$_DR_RC" -ne 1 ]; then
    printf ''; return 1
  fi
  _DR_LOWER=$(printf '%s' "$_DR_OUT" | tr '[:upper:]' '[:lower:]')
  case "$_DR_LOWER" in
    *"cannot connect"*|*"connection refused"*|*"connection reset"*|*"daemon"*|*"context deadline"*|*"i/o timeout"*|*"tls handshake"*|*"denied"*|*"permission"*|*"unauthorized"*)
      printf ''; return 1 ;;
  esac
  # The refusal must BE the complete diagnostic: exactly one
  # non-empty line (only blank lines may surround it). A valid-looking
  # absence line plus any further error output is UNKNOWN, never gone.
  _DR_NLINES=$(printf '%s\n' "$_DR_OUT" | grep -c '[^[:space:]]' 2>/dev/null) \
    || _DR_NLINES=0
  case "$_DR_NLINES" in
    1) ;;
    *) printf ''; return 1 ;;
  esac
  _DR_LINE=$(printf '%s\n' "$_DR_OUT" | grep '[^[:space:]]' 2>/dev/null)
  _DR_LOWER=$(printf '%s' "$_DR_LINE" | tr '[:upper:]' '[:lower:]')
  _DR_WANT=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  # The diagnostic must BE one of the two supported absence forms,
  # whole-line (full-line anchored match per form, fixed text
  # case-insensitive): nothing before "Error", nothing after the name.
  case "$_DR_LOWER" in
    "error: no such container: $_DR_WANT"|"error: no such object: $_DR_WANT") ;;
    *) printf ''; return 1 ;;
  esac
  # ... with the EXACT requested name: the folded match above cannot
  # distinguish case in names, so the original line must end with the
  # requested bytes. Folding preserves length, so the folded equality
  # pins the total length and this suffix pins the name slot exactly.
  case "$_DR_LINE" in
    *"$1") ;;
    *) printf ''; return 1 ;;
  esac
  printf ''; return 0
}

demo_remove_container() {
  # $1 = container name. Best-effort force removal (always returns 0;
  # the caller re-verifies).
  timeout -s KILL 60 docker rm -f "$1" >/dev/null 2>&1 || true
}

demo_claim_checker_container() {
  # $1 = lane tag. Pre-launch claim of the lane's deterministic
  # container name: reaps prior-run residue (a retry over this OUT)
  # and verifies zero remains. Returns 0 claimed, 1 with a marker
  # line when residue persists (the launch would name-collide).
  _CL_TAG="$1"
  _CL_NAME=$(demo_lane_cname "$_CL_TAG")
  if ! _CL_STATE=$(demo_container_running "$_CL_NAME"); then
    echo "checker container $_CL_NAME (lane $_CL_TAG): STATE UNKNOWN (fail closed)"
    return 1
  fi
  if [ -z "$_CL_STATE" ]; then
    return 0
  fi
  echo "checker container $_CL_NAME (lane $_CL_TAG): stale residue ($_CL_STATE), force-removing (retry over $OUT)"
  demo_remove_container "$_CL_NAME"
  if ! _CL_STATE=$(demo_container_running "$_CL_NAME"); then
    echo "checker container $_CL_NAME (lane $_CL_TAG): STATE UNKNOWN after removal (fail closed)"
    return 1
  fi
  if [ -n "$_CL_STATE" ]; then
    echo "checker container $_CL_NAME (lane $_CL_TAG): RESIDUE PERSISTS (fail closed)"
    return 1
  fi
  return 0
}

demo_verify_checker_exit() {
  # $1 = lane tag, $2 = label. Post-wait EXIT verification for the
  # lane's checker container: gone already -> 0 silent;
  # exited-but-present (--rm lag) -> quiet rm, 0; still running ->
  # SURVIVOR line, rm -f, re-verify: 1 either way (a container that
  # outlived its client voids the lane evidence, even when removed).
  _VX_TAG="$1"; _VX_WHAT="$2"
  _VX_NAME=$(demo_lane_cname "$_VX_TAG")
  if ! _VX_STATE=$(demo_container_running "$_VX_NAME"); then
    echo "$_VX_WHAT: checker container $_VX_NAME STATE UNKNOWN (fail closed)"
    return 1
  fi
  if [ -z "$_VX_STATE" ]; then
    return 0
  fi
  if [ "$_VX_STATE" != "true" ]; then
    demo_remove_container "$_VX_NAME"
    return 0
  fi
  echo "$_VX_WHAT: SURVIVOR checker container $_VX_NAME (fail closed)"
  demo_remove_container "$_VX_NAME"
  if ! _VX_STATE=$(demo_container_running "$_VX_NAME"); then
    echo "$_VX_WHAT: survivor re-check STATE UNKNOWN (fail closed)"
  elif [ "$_VX_STATE" = "true" ]; then
    echo "$_VX_WHAT: survivor persists after force-removal (fail closed)"
  fi
  return 1
}

drain_started_full_lanes_and_fail() {
  # $1 = failure message. A full-phase launch failed after lanes may
  # have started: reap (wait) + exit-verify EVERY started lane (a
  # parent-retained pid whose wait has not completed yet) before
  # failing, so no started lane is ever orphaned or left unverified. A
  # lane already drained (serial mode waits direct before the proxy
  # launch) is skipped — its wait status stays bound exactly once;
  # lanes never started contribute nothing. Parent shell state only:
  # no pid/wait file is consulted here, so a failed receipt write
  # cannot hide a started lane from the drain.
  _DL_MSG="$1"
  _DL_FAIL=""
  _DL_DRAINED=0
  for _DL_LANE in direct proxy; do
    _DL_PID=""
    case "$_DL_LANE" in
      direct) _DL_PID="$SUBRUN_PID_direct" ;;
      proxy) _DL_PID="$SUBRUN_PID_proxy" ;;
    esac
    if [ -n "$_DL_PID" ]; then
      _DL_DRAINED=1
      wait_check_subrun "$_DL_LANE" full \
        || _DL_FAIL="${_DL_FAIL:-$_DL_LANE/full wait}"
      demo_verify_checker_exit "check-$_DL_LANE-full" "check $_DL_LANE/full" \
        || _DL_FAIL="${_DL_FAIL:-$_DL_LANE/full verify}"
    fi
  done
  if [ -n "$_DL_FAIL" ]; then
    fail "$_DL_MSG (fail closed; started lanes drained with $_DL_FAIL failure)"
  fi
  if [ "$_DL_DRAINED" = "1" ]; then
    fail "$_DL_MSG (fail closed; every started lane drained)"
  fi
  fail "$_DL_MSG (fail closed; no lane started)"
}

run_check_bg() {
  # $1 = mode, $2 = profile. Launches one check lane in the background
  # in a FRESH per-launch state dir; the subrun log is recreated
  # (never reused). The child's pid is retained in PARENT SHELL STATE
  # in the same step as the launch, BEFORE the pid receipt file is
  # written: the reap + exit-verify path never depends on that file,
  # so a failed pid-record write still drains + verifies the started
  # lane. The lane's deterministic checker-container name is claimed
  # ONCE, up front (the caller claims BOTH lanes before EITHER
  # launches): this launch never re-claims, so a claim failure always
  # exits with zero lanes started and a second-claim failure is
  # impossible. A launch-setup failure drains every started lane (wait
  # + exit verification) before failing. The caller binds the wait
  # status with wait_check_subrun, verifies the container EXIT with
  # demo_verify_checker_exit, and joins evidence with
  # join_check_subrun.
  _CB_MODE="$1"; _CB_PROF="$2"
  _CB_STATE=$(subrun_statedir "$_CB_MODE" "$_CB_PROF")
  rm -rf "$_CB_STATE"
  mkdir -p "$_CB_STATE" \
    || drain_started_full_lanes_and_fail "cannot create $_CB_STATE"
  rm -f "$OUT/check-$_CB_MODE-$_CB_PROF.log"
  _CB_NAME=$(demo_lane_cname "check-$_CB_MODE-$_CB_PROF")
  ( timeout -s KILL "$STEP_TIMEOUT" \
      docker run --rm --network none --name "$_CB_NAME" -v "$OUT:/out" "$TAG" \
      check --mode "$_CB_MODE" --profile "$_CB_PROF" \
      >"$OUT/check-$_CB_MODE-$_CB_PROF.log" 2>&1 ) &
  _CB_PID=$!
  case "$_CB_MODE/$_CB_PROF" in
    direct/full) SUBRUN_PID_direct="$_CB_PID" ;;
    proxy/full) SUBRUN_PID_proxy="$_CB_PID" ;;
    *) # Unreachable (bg launches are direct/full + proxy/full only):
      # reap + exit-verify THIS child from the local pid, then drain.
      wait "$_CB_PID" 2>/dev/null; _CB_RC=$?
      echo "$_CB_RC" >"$_CB_STATE/wait.rc" 2>/dev/null || true
      demo_verify_checker_exit "check-$_CB_MODE-$_CB_PROF" "check $_CB_MODE/$_CB_PROF" || true
      drain_started_full_lanes_and_fail "unsupported bg lane $_CB_MODE/$_CB_PROF" ;;
  esac
  echo "$_CB_PID" >"$_CB_STATE/pid" \
    || drain_started_full_lanes_and_fail "cannot record $_CB_MODE/$_CB_PROF pid"
}

wait_check_subrun() {
  # $1 = mode, $2 = profile. Waits the launch's parent-retained pid
  # (bound at launch; no pid-file round-trip on this path) and binds
  # its wait status in the lane's fresh state dir (wait.rc): the join
  # reads THIS status, never a file the lane run could rewrite. The
  # completed wait clears the parent pid FIRST, independent of the
  # wait.rc receipt write; a failed receipt write still exit-verifies
  # the lane's container before returning 1, so the container is never
  # left unverified on this path.
  # Returns 0 with the status bound, or 1 with a marker line when the
  # launch record itself is missing or malformed, or when the receipt
  # write fails (the container is already verified then).
  _WS_MODE="$1"; _WS_PROF="$2"
  _WS_STATE=$(subrun_statedir "$_WS_MODE" "$_WS_PROF")
  _WS_PID=""
  case "$_WS_MODE/$_WS_PROF" in
    direct/full) _WS_PID="$SUBRUN_PID_direct" ;;
    proxy/full) _WS_PID="$SUBRUN_PID_proxy" ;;
  esac
  case "$_WS_PID" in ''|*[!0-9]*)
    echo "subrun $_WS_MODE/$_WS_PROF: MISSING LAUNCH (fail closed)"
    return 1;;
  esac
  wait "$_WS_PID" 2>/dev/null
  _WS_RC=$?
  case "$_WS_MODE/$_WS_PROF" in
    direct/full) SUBRUN_PID_direct="" ;;
    proxy/full) SUBRUN_PID_proxy="" ;;
  esac
  if ! echo "$_WS_RC" >"$_WS_STATE/wait.rc"; then
    echo "subrun $_WS_MODE/$_WS_PROF: WAIT RECEIPT UNWRITABLE (fail closed)"
    demo_verify_checker_exit "check-$_WS_MODE-$_WS_PROF" "check $_WS_MODE/$_WS_PROF" || true
    return 1
  fi
  return 0
}

join_check_subrun() {
  # $1 = mode, $2 = profile, $3 = want exit (informational: the caller
  # verdicts after joining every subrun), $4 = start marker. Fail-closed
  # join for one finished subrun: the wait status bound at launch
  # (wait.rc in the fresh state dir), a log that exists, is fresher
  # than the phase start and carries THIS lane's marker, plus the run
  # dir PINNED from the log's own "run dir:" line (exactly one such
  # line, naming a check-<mode>-<profile>-* dir whose report is
  # fresher than the phase start). The pinned dir is recorded in the
  # state dir and used through classification: no second lookup that
  # can drift to a different run.
  # Returns 0 with JOIN_SUBRUN_RC set to the bound lane exit and
  # JOIN_SUBRUN_DIR set to the pinned run dir, or 1 with a marker line
  # when anything is missing, stale or mismatched (the lane exit alone
  # cannot carry the verdict: full lanes want exit 1, so a bare
  # default would pass a failed join as success).
  _JS_MODE="$1"; _JS_PROF="$2"; _JS_WANT="$3"; _JS_MARK="$4"
  _JS_LOG="$OUT/check-$_JS_MODE-$_JS_PROF.log"
  _JS_STATE=$(subrun_statedir "$_JS_MODE" "$_JS_PROF")
  JOIN_SUBRUN_RC=""
  JOIN_SUBRUN_DIR=""
  _JS_VAL=$(cat "$_JS_STATE/wait.rc" 2>/dev/null) || _JS_VAL=""
  case "$_JS_VAL" in ''|*[!0-9]*)
    echo "subrun $_JS_MODE/$_JS_PROF: MISSING WAIT STATUS (fail closed)"
    return 1;;
  esac
  if [ ! -f "$_JS_LOG" ]; then
    echo "subrun $_JS_MODE/$_JS_PROF: MISSING LOG (fail closed)"
    return 1
  fi
  if [ -z "$(find "$_JS_LOG" -newer "$_JS_MARK" 2>/dev/null)" ]; then
    echo "subrun $_JS_MODE/$_JS_PROF: STALE LOG (fail closed)"
    return 1
  fi
  if ! grep -q -F "[$_JS_MODE/$_JS_PROF]" "$_JS_LOG" 2>/dev/null; then
    echo "subrun $_JS_MODE/$_JS_PROF: MISMATCH LOG (fail closed)"
    return 1
  fi
  _JS_RUNS=$(grep -c '^run dir: ' "$_JS_LOG" 2>/dev/null) || _JS_RUNS=0
  case "$_JS_RUNS" in
    1) ;;
    0)
      echo "subrun $_JS_MODE/$_JS_PROF: MISSING RUN ID (fail closed)"
      return 1;;
    *)
      echo "subrun $_JS_MODE/$_JS_PROF: AMBIGUOUS RUN ID (fail closed)"
      return 1;;
  esac
  _JS_LINE=$(grep '^run dir: ' "$_JS_LOG" 2>/dev/null)
  _JS_BASE=${_JS_LINE##*/}
  case "$_JS_BASE" in
    "check-$_JS_MODE-$_JS_PROF-"*) ;;
    *)
      echo "subrun $_JS_MODE/$_JS_PROF: BAD RUN ID (fail closed)"
      return 1;;
  esac
  _JS_SUFFIX=${_JS_BASE#"check-$_JS_MODE-$_JS_PROF-"}
  case "$_JS_SUFFIX" in ''|*[!A-Za-z0-9_.-]*)
    echo "subrun $_JS_MODE/$_JS_PROF: BAD RUN ID (fail closed)"
    return 1;;
  esac
  _JS_RUN="$OUT/$_JS_BASE"
  if [ ! -d "$_JS_RUN" ] || [ ! -f "$_JS_RUN/report.json" ]; then
    echo "subrun $_JS_MODE/$_JS_PROF: MISSING REPORT (fail closed)"
    return 1
  fi
  if [ -z "$(find "$_JS_RUN/report.json" -newer "$_JS_MARK" 2>/dev/null)" ]; then
    echo "subrun $_JS_MODE/$_JS_PROF: STALE REPORT (fail closed)"
    return 1
  fi
  if [ ! -f "$_JS_RUN/findings.txt" ]; then
    echo "subrun $_JS_MODE/$_JS_PROF: MISSING FINDINGS (fail closed)"
    return 1
  fi
  echo "$_JS_RUN" >"$_JS_STATE/rundir" \
    || fail "cannot pin $_JS_MODE/$_JS_PROF run dir"
  JOIN_SUBRUN_RC="$_JS_VAL"
  JOIN_SUBRUN_DIR="$_JS_RUN"
  return 0
}

join_compare_subrun() {
  # $1 = parent-owned start marker. Fail-closed join for the compare
  # launch: the AUTHORITATIVE transcript is the parent-owned capture
  # (compare_transcript: outside the writable mount, so a swapped
  # $OUT/compare.log or a forged mount marker can never reach it).
  # The capture must exist, be fresher than the phase start and carry
  # the compare summary marker; the run dir PINS from the capture's
  # own "run dir:" line (exactly one such line, naming a compare-*
  # dir whose report is fresher than the phase start) with both
  # lanes' evidence present. The pinned dir is recorded in the
  # parent-owned compare state dir and used through classification
  # and the receipt: no second lookup that can drift to a different
  # run. The run directory + evidence paths validate HERE, before
  # classification consumes them.
  # Returns 0 with JOIN_COMPARE_DIR set to the pinned run dir, or 1
  # with a marker line when anything is missing, stale or mismatched.
  _JC_MARK="$1"
  _JC_LOG=$(compare_transcript)
  _JC_STATE=$(compare_statedir)
  JOIN_COMPARE_DIR=""
  if [ ! -f "$_JC_LOG" ]; then
    echo "compare: MISSING LOG (fail closed)"
    return 1
  fi
  if [ -z "$(find "$_JC_LOG" -newer "$_JC_MARK" 2>/dev/null)" ]; then
    echo "compare: STALE LOG (fail closed)"
    return 1
  fi
  if ! grep -q -F "compare summary (direct/full vs proxy/full)" "$_JC_LOG" 2>/dev/null; then
    echo "compare: MISMATCH LOG (fail closed)"
    return 1
  fi
  _JC_RUNS=$(grep -c '^run dir: ' "$_JC_LOG" 2>/dev/null) || _JC_RUNS=0
  case "$_JC_RUNS" in
    1) ;;
    0)
      echo "compare: MISSING RUN ID (fail closed)"
      return 1;;
    *)
      echo "compare: AMBIGUOUS RUN ID (fail closed)"
      return 1;;
  esac
  _JC_LINE=$(grep '^run dir: ' "$_JC_LOG" 2>/dev/null)
  _JC_BASE=${_JC_LINE##*/}
  case "$_JC_BASE" in
    "compare-"*) ;;
    *)
      echo "compare: BAD RUN ID (fail closed)"
      return 1;;
  esac
  _JC_SUFFIX=${_JC_BASE#"compare-"}
  case "$_JC_SUFFIX" in ''|*[!A-Za-z0-9_.-]*)
    echo "compare: BAD RUN ID (fail closed)"
    return 1;;
  esac
  _JC_RUN="$OUT/$_JC_BASE"
  if [ ! -f "$_JC_RUN/report.json" ]; then
    echo "compare: MISSING REPORT (fail closed)"
    return 1
  fi
  if [ -z "$(find "$_JC_RUN/report.json" -newer "$_JC_MARK" 2>/dev/null)" ]; then
    echo "compare: STALE REPORT (fail closed)"
    return 1
  fi
  for _JC_LANE in direct proxy; do
    for _JC_F in checker.log findings.txt results.json report.jsonl; do
      if [ ! -f "$_JC_RUN/$_JC_LANE/$_JC_F" ]; then
        echo "compare lane evidence missing: $_JC_LANE/$_JC_F (fail closed)"
        return 1
      fi
    done
  done
  echo "compare lanes direct+proxy: evidence joined"
  echo "$_JC_RUN" >"$_JC_STATE/rundir" \
    || fail "cannot pin compare run dir"
  JOIN_COMPARE_DIR="$_JC_RUN"
  return 0
}

if [ "$PHASE" = all ] || [ "$PHASE" = contracts ]; then
run_check direct smoke 0
grep -q 'findings: none' "$OUT/check-direct-smoke.log" \
  || fail "smoke/direct summary marker missing"
run_check proxy smoke 0
grep -q 'findings: none' "$OUT/check-proxy-smoke.log" \
  || fail "smoke/proxy summary marker missing"

fi

if [ "$PHASE" = all ] || [ "$PHASE" = full ]; then
# Full lanes exit 1 with exact finding sets (R9 on proxy v0.2.2: 27
# direct / 27 proxy-core / diff-core + shared re-frozen below on
# checker 0.3.0; triaged in task-R9-report.md; F-9 re-freeze: 22/22;
# v0.5 re-freeze: 18/18 after the GMAC and HOTP message flags were
# withdrawn; derive-default re-freeze: 21/21, see below; 0.3.0
# re-freeze: 45/45; 0.3.1 + parity re-freeze: 24/24, see below).
# Direct is byte-exact (deterministic across runs).
# Proxy asserts a stable 24-line core exactly (strict, codex I4 -
# the failed pair's historical {pass, fail} bound is NOT suppressed);
# any other line fails loudly. R9 delta vs R5: +2 GMAC message-init
# lines (init params now forward; the backend's native 0x7 refusal
# surfaces byte-identical in both lanes, verified in the run dirs).
# F-9 delta vs R9: -5 AES_GCM message lines (F-9 withdrew
# CKF_MESSAGE_* from the GCM row; the framework skips message ops
# whose flags are not advertised - verified in framework source
# test_mech_message.py - so the oracle no longer reports them).
# v0.5 delta vs F-9: -4 lines (AES_GMAC and HOTP sign/verify message-init).
# GMAC withdrew CKF_MESSAGE_*, so its 10 message test ids are no longer
# collected (full-lane total 10993 -> 10983; the 10993 baseline is inferred
# from the October-era sample, no id list exists). HOTP's message tests are
# still collected and now xfail in both lanes (no message routes; message
# init refuses CKR_MECHANISM_INVALID). spec/findings-ledger.json retired
# rows carry the receipts.
# v0.5 derive-default delta vs v0.5: +3 lines (X9.42 DH derive). New keys
# default CKA_DERIVE to false (PKCS#11 3.2 Table 26); the checker
# generates X9.42 pairs without CKA_DERIVE=TRUE and then derives, so the
# three derive tests fail with CKR_KEY_FUNCTION_NOT_PERMITTED in both
# lanes (ECDH and PKCS#3 DH tests still pass - those set the flag).
# Five X9.42 negative tests now xfail instead of reaching parameter
# validation; tests/c/consumer_x942_derive.c pins the same refusals
# (all CKR_MECHANISM_PARAM_INVALID) with a derive-capable base.
# 0.3.0 re-freeze vs derive-default: 21 -> 45 (DES-parity,
# attribute-encoding, sensitivity, EC-width and BLAKE2 families).
# 0.3.1 + parity re-freeze vs 0.3.0: 45 -> 24. The checker widens
# DES-parity coverage first (44 retained, 1 sha1 case renamed into
# 3 parametrized ids, 48 digest-KD ids added: 95 pre-fix), then the
# provider fix (FIPS 46-3 adjustment at derive finish) flips all 71
# parity ids out of failed (49 pass; 22 DES2 xfail on the checker's
# own marker - downstream ECB KAT init refuses, DES2 cipher rows
# unserved). Full-direct findings equal the fast-lane failed set
# exactly (same 24 ids, verified by re-run).
# 0.3.2 demo re-pin (2026-12-02): checker 0.3.1 -> 0.3.2 (3d75c26;
# v0.3.2 tag 1744dff3 peels to that commit). The exact-24 findings
# and the 65-line compare core below hold unchanged: the 0.3.2
# fast-lane failed set equals this expected 24 id-for-id.
# P-04 rsa-pkcs-cipher (2026-12-04): serving CKM_RSA_PKCS encrypt
# briefly exposed test_encrypt_with_sign_key; the fix-round
# key-role validation converts it, so the set stays at exact 24.
# Subrun overlap: the direct and proxy lanes run concurrently as
# independent processes with independent logs/run dirs (serial slots
# run them back to back instead); both are joined before the exact
# classifications below, and the receipt records both for the manifest.
SUBRUN_MARK="$OUT/.subrun-start-full"
touch "$SUBRUN_MARK" 2>/dev/null || SUBRUN_MARK="/nonexistent-subrun-start"
decide_subrun_width
note "check lanes direct/full + proxy/full (expect exit 1 each)"
# Claim-before-start (single claim path): BOTH deterministic checker
# names are claimed BEFORE either lane launches, so a claim failure
# exits with zero lanes started (no child to reap and verify, no
# orphan). Launches never re-claim: a second-claim failure is
# impossible, and any launch-setup failure after the first launch
# drains every started lane before failing.
demo_claim_checker_container "check-direct-full" \
  || fail "full subrun direct/full: cannot claim checker container (fail closed)"
demo_claim_checker_container "check-proxy-full" \
  || fail "full subrun proxy/full: cannot claim checker container (fail closed)"
run_check_bg direct full
if [ "$SUBRUN_WIDTH" -lt 2 ]; then
  wait_check_subrun direct full \
    || fail "full subrun direct/full: wait failed (fail closed)"
  demo_verify_checker_exit "check-direct-full" "check direct/full" \
    || fail "check direct/full: checker container survived (fail closed)"
fi
run_check_bg proxy full
if [ "$SUBRUN_WIDTH" -lt 2 ]; then
  wait_check_subrun proxy full \
    || fail "full subrun proxy/full: wait failed (fail closed)"
  demo_verify_checker_exit "check-proxy-full" "check proxy/full" \
    || fail "check proxy/full: checker container survived (fail closed)"
else
  # Overlap drain: both lanes are already started, so every lane is
  # reaped + verified before any failure returns (a direct failure
  # must not orphan the proxy lane or skip its exit proof).
  _DRAIN_FAIL=""
  wait_check_subrun direct full \
    || _DRAIN_FAIL="direct/full wait"
  demo_verify_checker_exit "check-direct-full" "check direct/full" \
    || _DRAIN_FAIL="${_DRAIN_FAIL:-direct/full verify}"
  wait_check_subrun proxy full \
    || _DRAIN_FAIL="${_DRAIN_FAIL:-proxy/full wait}"
  demo_verify_checker_exit "check-proxy-full" "check proxy/full" \
    || _DRAIN_FAIL="${_DRAIN_FAIL:-proxy/full verify}"
  if [ -n "$_DRAIN_FAIL" ]; then
    fail "full subrun $_DRAIN_FAIL failed (fail closed; every started lane drained)"
  fi
fi
join_check_subrun direct full 1 "$SUBRUN_MARK"
JS_DIRECT=$?
RC_DIRECT=$JOIN_SUBRUN_RC
PIN_DIRECT=$JOIN_SUBRUN_DIR
join_check_subrun proxy full 1 "$SUBRUN_MARK"
JS_PROXY=$?
RC_PROXY=$JOIN_SUBRUN_RC
PIN_PROXY=$JOIN_SUBRUN_DIR
if [ "$JS_DIRECT" -ne 0 ] || [ "$JS_PROXY" -ne 0 ]; then
  fail "full subruns failed to join (direct=$JS_DIRECT proxy=$JS_PROXY)"
fi
if [ "$RC_DIRECT" -ne 1 ]; then
  dump_check_tail direct full "$RC_DIRECT" 1
fi
if [ "$RC_PROXY" -ne 1 ]; then
  dump_check_tail proxy full "$RC_PROXY" 1
fi
if [ "$RC_DIRECT" -ne 1 ] || [ "$RC_PROXY" -ne 1 ]; then
  fail "full subruns exited direct=$RC_DIRECT proxy=$RC_PROXY, want 1/1"
fi
echo "check direct/full: exit $RC_DIRECT, joined at $PIN_DIRECT"
echo "check proxy/full: exit $RC_PROXY, joined at $PIN_PROXY"
N_DIRECT=$(wc -l < "$PIN_DIRECT/findings.txt")
N_DIRECT=${N_DIRECT##* }
N_PROXY=$(wc -l < "$PIN_PROXY/findings.txt")
N_PROXY=${N_PROXY##* }
{
  printf 'direct %s %s check-direct-full.log %s\n' \
    "$RC_DIRECT" "$N_DIRECT" "$(check_cmd_for direct full)"
  printf 'proxy %s %s check-proxy-full.log %s\n' \
    "$RC_PROXY" "$N_PROXY" "$(check_cmd_for proxy full)"
} >"$OUT/subrun-receipts.tsv"
echo "full subruns receipt: $OUT/subrun-receipts.tsv"
RUN_DIR="$PIN_DIRECT"
cat > "$OUT/exp-full-direct.txt" <<'EOF'
failed test_mech_message.py::TestRegistryMessageBlake2GenericSecret::test_registry_message_blake2_generic_secret_sign[BLAKE2B_160_HMAC]
failed test_mech_message.py::TestRegistryMessageBlake2GenericSecret::test_registry_message_blake2_generic_secret_sign[BLAKE2B_256_HMAC]
failed test_mech_message.py::TestRegistryMessageBlake2GenericSecret::test_registry_message_blake2_generic_secret_sign[BLAKE2B_384_HMAC]
failed test_mech_message.py::TestRegistryMessageBlake2GenericSecret::test_registry_message_blake2_generic_secret_sign[BLAKE2B_512_HMAC]
failed test_object.py::TestAttributeValueEncodings::test_pqc_public_value_raw_lengths[ml_dsa_44]
failed test_object.py::TestAttributeValueEncodings::test_pqc_public_value_raw_lengths[ml_kem_512]
failed test_object.py::TestAttributeValueEncodings::test_pqc_public_value_raw_lengths[slh_dsa_sha2_128s]
failed test_object.py::TestAttributeValueEncodings::test_private_ec_family_value_raw_known_material[ec]
failed test_object.py::TestAttributeValueEncodings::test_private_ec_family_value_raw_known_material[edwards]
failed test_object.py::TestAttributeValueEncodings::test_private_ec_family_value_raw_known_material[ml_dsa_44]
failed test_object.py::TestAttributeValueEncodings::test_private_ec_family_value_raw_known_material[montgomery]
failed test_object.py::TestAttributeValueEncodings::test_private_value_generated_imported_equivalent
failed test_object.py::TestAttributeValueEncodings::test_public_value_absent[ec]
failed test_object.py::TestAttributeValueEncodings::test_public_value_absent[edwards]
failed test_object.py::TestAttributeValueEncodings::test_public_value_absent[montgomery]
failed test_object.py::TestAttributeValueEncodings::test_public_value_absent[rsa]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[dh-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[ec-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[edwards-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[mldsa-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[mlkem-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[montgomery-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[slhdsa-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[x942-import-unsealed]
EOF
[ "$(wc -l < "$OUT/exp-full-direct.txt")" -eq 24 ] || fail "driver: want 24 expected direct findings"
if ! diff -u "$OUT/exp-full-direct.txt" "$RUN_DIR/findings.txt"; then
  fail "check direct/full findings differ from the exact expected 24"
fi
echo "check direct/full: exact 24 findings match"

RUN_DIR="$PIN_PROXY"
cat > "$OUT/exp-full-proxy.txt" <<'EOF'
failed test_mech_message.py::TestRegistryMessageBlake2GenericSecret::test_registry_message_blake2_generic_secret_sign[BLAKE2B_160_HMAC]
failed test_mech_message.py::TestRegistryMessageBlake2GenericSecret::test_registry_message_blake2_generic_secret_sign[BLAKE2B_256_HMAC]
failed test_mech_message.py::TestRegistryMessageBlake2GenericSecret::test_registry_message_blake2_generic_secret_sign[BLAKE2B_384_HMAC]
failed test_mech_message.py::TestRegistryMessageBlake2GenericSecret::test_registry_message_blake2_generic_secret_sign[BLAKE2B_512_HMAC]
failed test_object.py::TestAttributeValueEncodings::test_pqc_public_value_raw_lengths[ml_dsa_44]
failed test_object.py::TestAttributeValueEncodings::test_pqc_public_value_raw_lengths[ml_kem_512]
failed test_object.py::TestAttributeValueEncodings::test_pqc_public_value_raw_lengths[slh_dsa_sha2_128s]
failed test_object.py::TestAttributeValueEncodings::test_private_ec_family_value_raw_known_material[ec]
failed test_object.py::TestAttributeValueEncodings::test_private_ec_family_value_raw_known_material[edwards]
failed test_object.py::TestAttributeValueEncodings::test_private_ec_family_value_raw_known_material[ml_dsa_44]
failed test_object.py::TestAttributeValueEncodings::test_private_ec_family_value_raw_known_material[montgomery]
failed test_object.py::TestAttributeValueEncodings::test_private_value_generated_imported_equivalent
failed test_object.py::TestAttributeValueEncodings::test_public_value_absent[ec]
failed test_object.py::TestAttributeValueEncodings::test_public_value_absent[edwards]
failed test_object.py::TestAttributeValueEncodings::test_public_value_absent[montgomery]
failed test_object.py::TestAttributeValueEncodings::test_public_value_absent[rsa]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[dh-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[ec-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[edwards-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[mldsa-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[mlkem-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[montgomery-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[slhdsa-import-unsealed]
failed test_sensitivity.py::TestProtectedComponentMatrix::test_unsealed_components_readable[x942-import-unsealed]
EOF
[ "$(wc -l < "$OUT/exp-full-proxy.txt")" -eq 24 ] || fail "driver: want 24 stable-core proxy findings"
# R5 strict (codex I4): the failed pair's {pass, fail} bound is
# historical (older pin) - v0.2.0 never demonstrated the flip, so
# no failure form is suppressed here; any variance fails loud and
# re-opens section 4 with current-pin evidence.
check_stable_core "check proxy/full findings" "$OUT/exp-full-proxy.txt" \
  "$RUN_DIR/findings.txt"

fi

if [ "$PHASE" = all ] || [ "$PHASE" = compare ]; then
# ---------------------------------------------------------------------------
# 4. compare: exit 1 with a stable-core diff + exact shared set.
# R9 parity-subset re-freeze (proxy v0.2.2): the diff asserts the
# 61-line exclusion core exactly (5 families: message-init 0x71
# x34, blowfish catalog x20, tls12-derive x2, wtls-premaster x3,
# boundary-order x2 - every delta vs R5 caused in
# task-R9-report.md section 4; GMAC moved to shared); the shared set
# stays byte-exact (F-9 re-freeze: the 5 AES_GCM message lines left
# with the withdrawn flags). v0.5 re-freeze: the 22 proxy-better
# inversion lines (family G) converged and left the exclusion core
# (stale-handle 0x60, mechanism-parameter 0x71), and 4 shared lines
# (GMAC x2, HOTP x2) left; receipts in spec/findings-ledger.json.
# v0.5 derive-default re-freeze: the 61-line exclusion core is
# unchanged (the X9.42 delta moved identically in both lanes, so no
# new diff lines); the shared set grew 18 -> 21 with the three
# X9.42 DH derive findings (checker-side CKA_DERIVE default
# assumption, ledgered as checker-fix).
# 0.3.0 checker re-freeze: the exclusion core grows 61 -> 65 with
# family F-collection x4 (async error collection + destroyed-handle
# collection now diverge by topology); the shared set is replaced
# 21 -> 49 (all 21 old ids pass at 0.3.0: 16 BLAKE2B + 2 async +
# 3 X9.42 checker-side fixes verified by re-run; 49 new ids in
# DES-parity, attribute-encoding, sensitivity, EC-width, and BLAKE2
# families, ledgered per family with 0.6.0 triage pointers).
# ECDSA order-width fix: the shared set shrinks 49 -> 45 (4 ECDSA
# subgroup-order findings fixed).
# R10 proxy requal (v0.3.1): the 65-line core and 45-shared set hold
# unchanged (no flips; max_contexts=8 harness adaptation for the
# v0.3.x single-client default).
# 0.3.1 + parity re-freeze: the exclusion core is byte-identical
# (65/65, zero drift lines - the parity delta moved identically in
# both lanes); the shared set shrinks 45 -> 24 as the 21 0.3.0 parity
# ids (20 byte-concat + 1 sha1) leave via the provider fix (the 51 wider-parity ids
# never landed here: digest-KD and sha1-param fail identically in
# both lanes at 0.3.1 pre-fix and would have grown shared to 95 -
# verified by re-run - but the freeze is cut post-fix, so shared
# holds only the 24 non-parity ids: 12 attribute-encoding, 8
# sensitivity, 4 BLAKE2 message). The retired 0.3.0 rows are the 20
# byte-concat ids plus the one unparametrized sha1 id.
# Parity-eligible = every other collected id (default-eligible;
# the freeze is this exclusion list, not an 11k allowlist). Flaky
# ids assert their measured v0.2.2 verdicts with NO variance
# allowance (strict, codex I4 - historical bounds in R5 section 4 would
# mask a pin regression if suppressed).
# ---------------------------------------------------------------------------
note "compare (expect exit 1 with exact diff)"
decide_subrun_width
SERIAL_ENV=0
[ "$SUBRUN_WIDTH" -ge 2 ] || SERIAL_ENV=1
_CMP_STATE=$(compare_statedir)
rm -rf "$_CMP_STATE"
mkdir -p "$_CMP_STATE" || fail "cannot create $_CMP_STATE"
_CMP_MARK="$_CMP_STATE/start"
touch "$_CMP_MARK" || fail "cannot create compare start marker"
_CMP_LOG=$(compare_transcript)
rm -f "$OUT/compare.log"
demo_claim_checker_container "compare" \
  || fail "compare: cannot claim checker container (fail closed)"
timeout -s KILL "$STEP_TIMEOUT" docker run --rm --network none \
  --name "$(demo_lane_cname "compare")" -v "$OUT:/out" \
  -e HASKOKI_DEMO_SERIAL_SUBRUNS="$SERIAL_ENV" "$TAG" \
  compare > "$_CMP_LOG" 2>&1
rc=$?
demo_verify_checker_exit "compare" "compare" \
  || fail "compare: checker container survived (fail closed)"
# Publish the authoritative transcript into the mount for archival +
# the manifest validator. Post-exit (the lane is dead and verified
# gone), so no lane writer can race this install: a forged regular
# /out/compare.log the lane planted mid-run is replaced atomically,
# while a planted directory or symlink fails closed (never written
# through or adopted). Both run-ID checks pin from these capture bytes.
demo_publish_compare_transcript "$_CMP_LOG" "$OUT/compare.log" \
  || fail "compare: cannot publish transcript (fail closed)"
[ "$rc" -eq 1 ] || fail "compare exited $rc, want 1"
# Join: the run dir pins from the PARENT-OWNED capture (fresh state,
# no re-lookup), and both lane subdirs must carry fresh lane evidence
# before classification (container exit 1 proves both lanes completed:
# any lane infrastructure failure exits 2 instead).
join_compare_subrun "$_CMP_MARK" \
  || fail "compare failed to join (see marker above)"
RUN_DIR="$JOIN_COMPARE_DIR"
CC_BASE=$(basename "$RUN_DIR")
CN_DIRECT=$(wc -l < "$RUN_DIR/direct/findings.txt")
CN_DIRECT=${CN_DIRECT##* }
CN_PROXY=$(wc -l < "$RUN_DIR/proxy/findings.txt")
CN_PROXY=${CN_PROXY##* }
{
  printf 'direct 0 %s %s/direct/checker.log %s\n' \
    "$CN_DIRECT" "$CC_BASE" "$(compare_cmd_for "$SERIAL_ENV")"
  printf 'proxy 0 %s %s/proxy/checker.log %s\n' \
    "$CN_PROXY" "$CC_BASE" "$(compare_cmd_for "$SERIAL_ENV")"
} >"$OUT/subrun-receipts.tsv"
echo "compare subruns receipt: $OUT/subrun-receipts.tsv"
# Single-source freeze data (codex I3): the shipped in-image wrapper
# `examples/release/compare-classify` reads these same files, so the
# driver and the classifier cannot drift apart.
CC_DATA="examples/release/compare-classify"
[ -f "$CC_DATA/frozen-subset.tsv" ] || fail "missing $CC_DATA/frozen-subset.tsv"
[ -f "$CC_DATA/frozen-shared.txt" ] || fail "missing $CC_DATA/frozen-shared.txt"
python3 - "$CC_DATA/frozen-subset.tsv" <<'PY' || fail "frozen-subset.tsv tallies drifted"
import sys
from collections import Counter
rows = [l for l in open(sys.argv[1]).read().splitlines()
        if l and not l.startswith("#")]
c = Counter(l.split("\t", 1)[0] for l in rows)
want = {"A-msg-init-0x71": 34, "B-blowfish": 20, "C-tls12": 2,
        "D-wtls": 3, "E-boundary": 2, "F-collection": 4}
assert len(rows) == 65 and dict(c) == want, (len(rows), dict(c))
PY
grep -v '^#' "$CC_DATA/frozen-subset.tsv" | cut -f2- > "$OUT/exp-diff.txt"
grep -v '^#' "$CC_DATA/frozen-shared.txt" > "$OUT/exp-shared.txt"
[ "$(wc -l < "$OUT/exp-diff.txt")" -eq 65 ] || fail "driver: want 65 stable-core diff lines"
# R9 strict (codex I4): flaky bounds are historical (older pin) -
# v0.2.2 measured no flips, so the freeze asserts the measured
# verdicts exactly; any variance fails loud and re-opens section 4.
# Known-flaky allowance: lines byte-identical to frozen-flaky.txt
# may be present or absent (proven measurement variance, see the
# file); any line naming a flaky id in any other form fails loud.
[ -f "$CC_DATA/frozen-flaky.txt" ] || fail "missing $CC_DATA/frozen-flaky.txt"
# No set-toggles here: the driver runs set -u only, and errexit would
# kill the drift controls below (their exit-1 standalone commands are
# the expected signal, captured via rc=$? on the next line).
rc=0
grep -v -x -F -f "$CC_DATA/frozen-flaky.txt" "$RUN_DIR/diff.txt" > "$OUT/diff.stable" || rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -eq 1 ] || fail "flaky strip failed (grep exit $rc)"
while IFS= read -r flaky; do
  case "$flaky" in ''|'#'*) continue;; esac
  nid=$(printf '%s' "$flaky" | cut -d' ' -f3-)
  if grep -F -- "$nid" "$RUN_DIR/diff.txt" | grep -v -x -F -e "$flaky" | grep -q .; then
    fail "flaky id changed form (was: $flaky)"
  fi
done < "$CC_DATA/frozen-flaky.txt"
if grep -q -x -F -f "$CC_DATA/frozen-flaky.txt" "$RUN_DIR/diff.txt"; then
  echo "compare: known-flaky line(s) present, absorbed per frozen-flaky.txt"
fi
check_stable_core "compare diff" "$OUT/exp-diff.txt" "$OUT/diff.stable"
if ! diff -u "$OUT/exp-shared.txt" "$RUN_DIR/shared-findings.txt"; then
  fail "compare shared set differs from the exact expected set"
fi
echo "compare: stable-core diff + exact shared set match"

# Shared-set negative controls (shared-set comparison ruling): the exact-shared check
# above must reject an extra and a missing shared line. Each control
# runs the same predicate on a mutated copy and must fail.
shared_exact() { diff -q "$1" "$2" >/dev/null 2>&1; }
shared_exact "$OUT/exp-shared.txt" "$RUN_DIR/shared-findings.txt" \
  || fail "shared control baseline: real shared set must match"
cp "$RUN_DIR/shared-findings.txt" "$OUT/shared-extra.txt"
echo 'failed INJECTED::shared-drift-control' >> "$OUT/shared-extra.txt"
if shared_exact "$OUT/exp-shared.txt" "$OUT/shared-extra.txt"; then
  fail "shared control: an extra shared line was accepted"
fi
head -n -1 "$RUN_DIR/shared-findings.txt" > "$OUT/shared-missing.txt"
if shared_exact "$OUT/exp-shared.txt" "$OUT/shared-missing.txt"; then
  fail "shared control: a missing shared line was accepted"
fi
echo "compare: shared-set controls hold (extra and missing line rejected)"

# Subset-aware wrapper (codex I3): exercise the SHIPPED in-image
# classifier on this compare run dir (raw plumbing stays untouched),
# then prove its drift sensitivity in both directions on copies.
note "compare-classify wrapper (expect exit 0 + drift controls exit 1)"
CC_RUN=$(basename "$RUN_DIR")
timeout -s KILL 300 docker run --rm --network none -v "$OUT:/out" \
  --entrypoint /bin/sh "$TAG" \
  /opt/haskoki/examples/release/compare-classify/compare-classify \
  "/out/$CC_RUN" > "$OUT/classify.log" 2>&1
rc=$?
[ "$rc" -eq 0 ] || fail "in-image compare-classify exited $rc, want 0"
grep -q 'compare-classify-ok: 65 known-difference + shared 24/24 exact' \
  "$OUT/classify.log" || fail "compare-classify ok marker missing"
[ -f "$RUN_DIR/classification.json" ] || fail "classification.json missing"
python3 - "$RUN_DIR/classification.json" <<'PY' || fail "classification.json counts drifted"
import json, sys
c = json.load(open(sys.argv[1]))["counts"]
assert c.pop("flaky_accepted") in (0, 1), c
assert c == {"known_difference": 65, "direct_only": 0, "flaky": 0,
             "unexpected_difference": 0, "missing_known": 0,
             "duplicate_diff_lines": 0, "shared_expected": 24,
             "shared_actual": 24, "shared_exact": True}, c
PY
# Drift controls on run-dir copies (the raw run dir is untouched):
# an injected line must surface as unexpected=1, a removed frozen
# line as missing-known=1 - each exiting 1.
rm -rf "$OUT/cc-inject" "$OUT/cc-remove"
mkdir -p "$OUT/cc-inject" "$OUT/cc-remove"
cp "$RUN_DIR/diff.txt" "$RUN_DIR/shared-findings.txt" "$OUT/cc-inject/"
cp "$RUN_DIR/diff.txt" "$RUN_DIR/shared-findings.txt" "$OUT/cc-remove/"
echo 'passed failed INJECTED::drift-control' >> "$OUT/cc-inject/diff.txt"
head -n -1 "$RUN_DIR/diff.txt" > "$OUT/cc-remove/diff.txt"
timeout -s KILL 300 docker run --rm --network none -v "$OUT:/out" \
  --entrypoint /bin/sh "$TAG" \
  /opt/haskoki/examples/release/compare-classify/compare-classify \
  /out/cc-inject > "$OUT/classify-inject.log" 2>&1
rc=$?
[ "$rc" -eq 1 ] || fail "classify injection control exited $rc, want 1"
grep -q 'unexpected 1' "$OUT/classify-inject.log" \
  || fail "injection control marker missing"
timeout -s KILL 300 docker run --rm --network none -v "$OUT:/out" \
  --entrypoint /bin/sh "$TAG" \
  /opt/haskoki/examples/release/compare-classify/compare-classify \
  /out/cc-remove > "$OUT/classify-remove.log" 2>&1
rc=$?
[ "$rc" -eq 1 ] || fail "classify removal control exited $rc, want 1"
grep -q 'missing-known 1' "$OUT/classify-remove.log" \
  || fail "removal control marker missing"
# Shared-set drift controls through the shipped classifier: an extra
# shared line and a missing shared line must each exit 1 and be named.
rm -rf "$OUT/cc-shared-extra" "$OUT/cc-shared-missing"
mkdir -p "$OUT/cc-shared-extra" "$OUT/cc-shared-missing"
cp "$RUN_DIR/diff.txt" "$OUT/cc-shared-extra/"
cp "$RUN_DIR/diff.txt" "$OUT/cc-shared-missing/"
cp "$OUT/shared-extra.txt" "$OUT/cc-shared-extra/shared-findings.txt"
cp "$OUT/shared-missing.txt" "$OUT/cc-shared-missing/shared-findings.txt"
timeout -s KILL 300 docker run --rm --network none -v "$OUT:/out" \
  --entrypoint /bin/sh "$TAG" \
  /opt/haskoki/examples/release/compare-classify/compare-classify \
  /out/cc-shared-extra > "$OUT/classify-shared-extra.log" 2>&1
rc=$?
[ "$rc" -eq 1 ] || fail "classify shared-extra control exited $rc, want 1"
grep -q 'shared-extra: 1' "$OUT/cc-shared-extra/classification.txt" \
  || fail "shared-extra control marker missing"
timeout -s KILL 300 docker run --rm --network none -v "$OUT:/out" \
  --entrypoint /bin/sh "$TAG" \
  /opt/haskoki/examples/release/compare-classify/compare-classify \
  /out/cc-shared-missing > "$OUT/classify-shared-missing.log" 2>&1
rc=$?
[ "$rc" -eq 1 ] || fail "classify shared-missing control exited $rc, want 1"
grep -q 'shared-missing: 1' "$OUT/cc-shared-missing/classification.txt" \
  || fail "shared-missing control marker missing"
echo "compare-classify: in-image ok + injection/removal/shared-set controls hold"

fi

if [ "$PHASE" = all ] || [ "$PHASE" = contracts ]; then
# ---------------------------------------------------------------------------
# 5. Help/exit matrix, examples, JSON purity (fast legs).
# ---------------------------------------------------------------------------
note "help texts (expect exit 0)"
timeout -s KILL 120 docker run --rm "$TAG" --help > "$OUT/help-top.log" 2>&1 \
  || fail "--help failed"
grep -q 'Exit codes (exact)' "$OUT/help-top.log" || fail "top help marker missing"
for c in demo check compare; do
  timeout -s KILL 120 docker run --rm "$TAG" "$c" --help > "$OUT/help-$c.log" 2>&1 \
    || fail "$c --help failed"
done
grep -q 'fixed-fixture' "$OUT/help-demo.log" || fail "demo help marker missing"
grep -q 'FROZEN (R4' "$OUT/help-check.log" || fail "check help marker missing"
grep -q 'frozen parity subset (R5' "$OUT/help-compare.log" || fail "compare help marker missing"
echo "help texts: 4/4 exit 0"

note "usage-error matrix (expect exit 2 x8)"
i=0
expect2() {
  # "$@" = argv; asserts exit 2 and non-empty stderr (usage text).
  i=$((i + 1))
  timeout -s KILL 120 docker run --rm "$TAG" "$@" \
    > "$OUT/bad-$i.out" 2> "$OUT/bad-$i.err"
  rc=$?
  [ "$rc" -eq 2 ] || fail "bad case $i ($*) exited $rc, want 2"
  [ -s "$OUT/bad-$i.err" ] || fail "bad case $i ($*) has empty stderr"
}
expect2 frobnicate
expect2 check
expect2 check --mode direct
expect2 check --profile smoke
expect2 check --mode bogus --profile smoke
expect2 check --mode direct --profile bogus
expect2 --output bogus demo
expect2 demo --bogus-flag
echo "usage errors: 8/8 exit 2"

note "examples (executable + runnable in-image)"
[ -x examples/release/check-smoke ] || fail "check-smoke not executable"
[ -x examples/release/pkcs11-uri-demo ] || fail "pkcs11-uri-demo not executable"
[ -x examples/release/proxy-example ] || fail "proxy-example not executable"
demo_claim_checker_container "ex-smoke-direct" \
  || fail "check-smoke direct: cannot claim checker container (fail closed)"
timeout -s KILL "$STEP_TIMEOUT" docker run --rm \
  --name "$(demo_lane_cname "ex-smoke-direct")" -v "$OUT:/out" \
  --entrypoint /bin/sh "$TAG" /opt/haskoki/examples/release/check-smoke \
  > "$OUT/ex-smoke-direct.log" 2>&1
_EX_RC=$?
demo_verify_checker_exit "ex-smoke-direct" "check-smoke direct" \
  || fail "check-smoke direct: checker container survived (fail closed)"
[ "$_EX_RC" -eq 0 ] || fail "check-smoke direct failed"
grep -q 'findings: none' "$OUT/ex-smoke-direct.log" \
  || fail "check-smoke direct marker missing"
demo_claim_checker_container "ex-smoke-proxy" \
  || fail "check-smoke proxy: cannot claim checker container (fail closed)"
timeout -s KILL "$STEP_TIMEOUT" docker run --rm \
  --name "$(demo_lane_cname "ex-smoke-proxy")" -v "$OUT:/out" \
  --entrypoint /bin/sh "$TAG" /opt/haskoki/examples/release/check-smoke --mode proxy \
  > "$OUT/ex-smoke-proxy.log" 2>&1
_EX_RC=$?
demo_verify_checker_exit "ex-smoke-proxy" "check-smoke proxy" \
  || fail "check-smoke proxy: checker container survived (fail closed)"
[ "$_EX_RC" -eq 0 ] || fail "check-smoke proxy failed"
grep -q 'findings: none' "$OUT/ex-smoke-proxy.log" \
  || fail "check-smoke proxy marker missing"
timeout -s KILL "$STEP_TIMEOUT" docker run --rm -v "$OUT:/out" \
  --entrypoint /bin/sh "$TAG" /opt/haskoki/examples/release/pkcs11-uri-demo \
  > "$OUT/ex-uri.log" 2>&1
[ $? -eq 0 ] || fail "pkcs11-uri-demo failed"
grep -q 'uri-demo-ok' "$OUT/ex-uri.log" || fail "uri-demo marker missing"
timeout -s KILL "$STEP_TIMEOUT" docker run --rm -v "$OUT:/out" \
  --entrypoint /bin/sh "$TAG" /opt/haskoki/examples/release/proxy-example \
  > "$OUT/ex-proxy.log" 2>&1
[ $? -eq 0 ] || fail "proxy-example failed"
grep -q 'proxy-example-ok: 5/5 steps hold' "$OUT/ex-proxy.log" \
  || fail "proxy-example marker missing"
echo "examples: check-smoke x2 + uri-demo + proxy-example hold"

note "JSON purity (--output json demo)"
timeout -s KILL "$STEP_TIMEOUT" docker run --rm -v "$OUT:/out" "$TAG" \
  --output json demo > "$OUT/json-demo.out" 2> "$OUT/json-demo.err"
[ $? -eq 0 ] || fail "json demo failed"
JR=$(latest_run demo)
python3 - "$OUT/json-demo.out" "$JR/report.json" <<'PY' || fail "json demo stdout is not the report document"
import json, sys
stdout_doc = json.load(open(sys.argv[1]))
file_doc = json.load(open(sys.argv[2]))
assert stdout_doc == file_doc, "stdout JSON differs from report.json"
assert stdout_doc["command"] == "demo" and stdout_doc["exit_code"] == 0
assert len(stdout_doc["steps"]) == 8
PY
echo "JSON purity: stdout is exactly the report document"

# ---------------------------------------------------------------------------
# 6. Arbitrary-UID rerun (no passwd entry, no HOME).
# ---------------------------------------------------------------------------
note "arbitrary UID rerun (19876:19876)"
timeout -s KILL "$STEP_TIMEOUT" docker run --rm --user 19876:19876 \
  -v "$OUT:/out" "$TAG" demo > "$OUT/uid-demo.log" 2>&1
rc=$?
[ "$rc" -eq 0 ] || fail "UID demo exited $rc, want 0"
demo_claim_checker_container "check-direct-smoke" \
  || fail "UID smoke/direct: cannot claim checker container (fail closed)"
timeout -s KILL "$STEP_TIMEOUT" docker run --rm --user 19876:19876 \
  --name "$(demo_lane_cname "check-direct-smoke")" \
  -v "$OUT:/out" "$TAG" check --mode direct --profile smoke \
  > "$OUT/uid-smoke.log" 2>&1
rc=$?
demo_verify_checker_exit "check-direct-smoke" "UID smoke/direct" \
  || fail "UID smoke/direct: checker container survived (fail closed)"
[ "$rc" -eq 0 ] || fail "UID smoke exited $rc, want 0"
echo "arbitrary UID: demo + smoke/direct hold"

# ---------------------------------------------------------------------------
# 7. --network none rerun (loopback proxy stays up).
# ---------------------------------------------------------------------------
note "--network none rerun"
timeout -s KILL "$STEP_TIMEOUT" docker run --rm --network none \
  -v "$OUT:/out" "$TAG" demo > "$OUT/nonet-demo.log" 2>&1
rc=$?
[ "$rc" -eq 0 ] || fail "nonet demo exited $rc, want 0"
demo_claim_checker_container "check-direct-smoke" \
  || fail "nonet smoke/direct: cannot claim checker container (fail closed)"
timeout -s KILL "$STEP_TIMEOUT" docker run --rm --network none \
  --name "$(demo_lane_cname "check-direct-smoke")" \
  -v "$OUT:/out" "$TAG" check --mode direct --profile smoke \
  > "$OUT/nonet-smoke-direct.log" 2>&1
rc=$?
demo_verify_checker_exit "check-direct-smoke" "nonet smoke/direct" \
  || fail "nonet smoke/direct: checker container survived (fail closed)"
[ "$rc" -eq 0 ] || fail "nonet smoke/direct exited $rc, want 0"
demo_claim_checker_container "check-proxy-smoke" \
  || fail "nonet smoke/proxy: cannot claim checker container (fail closed)"
timeout -s KILL "$STEP_TIMEOUT" docker run --rm --network none \
  --name "$(demo_lane_cname "check-proxy-smoke")" \
  -v "$OUT:/out" "$TAG" check --mode proxy --profile smoke \
  > "$OUT/nonet-smoke-proxy.log" 2>&1
rc=$?
demo_verify_checker_exit "check-proxy-smoke" "nonet smoke/proxy" \
  || fail "nonet smoke/proxy: checker container survived (fail closed)"
[ "$rc" -eq 0 ] || fail "nonet smoke/proxy exited $rc, want 0"
echo "--network none: demo + smoke/direct + smoke/proxy hold"

# ---------------------------------------------------------------------------
# 8. glibc floor over shipped ELF (extracted from the image, read-only).
# Covers the bundle tree AND the shipped proxy pair AND the checker
# venv's native extensions (all user-visible ELF in the image).
# ---------------------------------------------------------------------------
note "glibc floor over shipped ELF"
SCAN=$(mktemp -d /tmp/haskoki-demo-scan.XXXXXX) || fail "mktemp failed"
CID=$(docker create "$TAG" demo) || fail "docker create failed"
docker cp "$CID:/opt/haskoki/dist-release/." "$SCAN/" > /dev/null \
  || fail "docker cp of bundle failed"
docker cp "$CID:/opt/haskoki/proxy/." "$SCAN/proxy/" > /dev/null \
  || fail "docker cp of proxy pair failed"
docker cp "$CID:/opt/p11c/." "$SCAN/p11c/" > /dev/null \
  || fail "docker cp of checker venv failed"
docker rm "$CID" > /dev/null
ARTD=$(echo "$SCAN"/haskoki-*)
[ -d "$ARTD" ] || fail "no bundle tree extracted"
[ -f "$SCAN/proxy/pkcs11-proxy-ng" ] || fail "no proxy daemon extracted"
[ -d "$SCAN/p11c" ] || fail "no checker venv extracted"
list_bundle_elfs() {
  for f in "$ARTD"/lib/*.so "$ARTD"/lib/*.so.* \
      "$ARTD"/lib/ossl-modules/*.so "$ARTD"/bin/haskoki-ctl; do
    [ -f "$f" ] && echo "$f"
  done
}
list_proxy_elfs() {
  for f in "$SCAN"/proxy/pkcs11-proxy-ng "$SCAN"/proxy/*.so; do
    [ -f "$f" ] && echo "$f"
  done
}
list_venv_elfs() { find "$SCAN/p11c" -name '*.so*' -type f; }
max_of() {
  while IFS= read -r f; do
    objdump -T "$f" 2>/dev/null | grep -o "GLIBC_[0-9.]*"
  done | sort -uV | tail -1
}
if command -v objdump >/dev/null 2>&1; then
  BUNDLE_FLOOR=$(list_bundle_elfs | max_of)
  PROXY_FLOOR=$(list_proxy_elfs | max_of)
  VENV_FLOOR=$(list_venv_elfs | max_of)
  FLOOR=$(printf '%s\n%s\n%s\n' "$BUNDLE_FLOOR" "$PROXY_FLOOR" "$VENV_FLOOR" | sort -uV | tail -1)
  N_BUNDLE=$(list_bundle_elfs | wc -l)
  N_PROXY=$(list_proxy_elfs | wc -l)
  N_VENV=$(list_venv_elfs | wc -l)
  echo "group maxima: bundle $BUNDLE_FLOOR ($N_BUNDLE ELFs), proxy $PROXY_FLOOR ($N_PROXY ELFs), venv $VENV_FLOOR ($N_VENV ELFs)"
else
  # Fallback: builder image carries binutils (read-only scan of the
  # extracted tree via bind mount; the demo image stays slim).
  FLOOR=$(docker run --rm -v "$SCAN:/scan:ro" "$BUILDER" \
    sh -c '{ for f in /scan/haskoki-*/lib/*.so /scan/haskoki-*/lib/*.so.* /scan/haskoki-*/lib/ossl-modules/*.so /scan/haskoki-*/bin/haskoki-ctl /scan/proxy/pkcs11-proxy-ng /scan/proxy/*.so; do [ -f "$f" ] || continue; objdump -T "$f" 2>/dev/null | grep -o "GLIBC_[0-9.]*"; done; find /scan/p11c -name "*.so*" -type f | while IFS= read -r f; do objdump -T "$f" 2>/dev/null | grep -o "GLIBC_[0-9.]*"; done; } | sort -uV | tail -1')
fi
echo "measured floor: $FLOOR (want GLIBC_2.43)"
[ "$FLOOR" = "GLIBC_2.43" ] || fail "glibc floor moved: $FLOOR"
echo "floor holds: $FLOOR over bundle + proxy + venv native extensions"

fi

# ---------------------------------------------------------------------------
# 9. Record digest + layer note.
# ---------------------------------------------------------------------------
note "record"
{
  echo "image: $TAG"
  echo "id: $IMGID"
  echo "size: $IMGSIZE bytes"
  echo "builder: $BUILDER_ID"
  echo "build: ${BUILD_CMD:-existing candidate (not rebuilt)} (from repo root)"
  echo "glibc floor: ${FLOOR:-checked by contracts phase}"
  echo "layers:"
  docker history --no-trunc --format '{{.Size}} {{.CreatedBy}}' "$TAG" \
    | head -40 | sed 's/^/  /'
} | tee "$OUT/image-record.txt"
cat > "$OUT/reproducibility-note.txt" <<'EOF'
Reproducibility note (demo image): rebuilds from the same inputs are
NOT bit-reproducible, so a rebuilt image id is expected to differ.
Concrete nondeterminism sources: file mtimes across stages, Python
bytecode caches in the checker venv, floating apt snapshots behind
the pinned names, and registry tag drift on ubuntu:26.04 (only
rust:1.94-bookworm is recipe-pinned, and tags still float). PyPI and
crates no longer float here: the checker venv installs
--require-hashes (F-6) and the proxy builds cargo --locked (F-5). What IS
pinned and re-verified per build: the bundle recipe gates (static
libcrypto, provider origin, system-only host deps, GLIBC_2.43 floor),
the proxy canonical pair for the default ref (byte-identical assertion
in the proxy stage), pkcs11-check == 0.3.2 (venv + version assertion),
and every entrypoint verdict asserted byte-exact on its stable core by
this driver. Four proxy-lane timing-flaky test ids carry historical
bounds (R5 report section 4; a fifth id is transcript-stable) but
no variance allowance on this pin — any line outside the stable
core fails the driver loudly. The parity subset is frozen (v0.5 re-freeze):
65 compare exclusions in 6 reasoned families, strict.
Functional reproducibility = same versions + same outcomes above.
EOF
cat "$OUT/reproducibility-note.txt"

if [ -n "${HASKOKI_DEMO_IDENTITY:-}" ]; then
  python3 scripts/demo-image-shards.py receipt \
    --identity "$HASKOKI_DEMO_IDENTITY" --archive "$HASKOKI_DEMO_ARCHIVE" \
    --source "$HASKOKI_DEMO_REVISION" --version "$VER" --image "$TAG" \
    --phase "$PHASE" --runs "$OUT" || fail "cannot write phase receipt"
fi

if [ "$PHASE" != all ]; then
  echo "PASS: test-demo-image.sh ($PHASE)"
  exit 0
fi
echo "PASS: test-demo-image.sh (demo + check x4 + compare + help/matrix/examples/json + UID + nonet + floor)"
