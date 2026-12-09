#!/bin/sh
# scripts/bank-run.sh -- Phase 3 Task 2f banking controller (frozen name).
#
# Usage: bank-run.sh --rev <sha40> --nonce <hex16> [--force-full]
# Required env: HASKOKI_WS_ROOT (source scripts/actor-setup.sh first).
#
# TWO-PHASE requests (frozen contract for Tasks 1-9): emits a PRE-request
# with EXACTLY 8 typed fields, re-resolves all three out-of-tree identities
# pre-launch with a STICKY-FULL latch (any change or newly-unresolvable value
# sets identity_changed=true; a change-back does NOT clear it), classifies via
# the sibling scripts/decide-mode.sh (stdout grammar
# `mode=(full|task)( reason=[a-z0-9-]+)?\n` EXACT, newline included;
# nonzero/garbage/absent classifier means the controller substitutes
# mode=full reason=classifier-error), emits
# the FINAL run-request.json (PRE 8 + mode/run_id/forced/identity_changed/
# lane_image_id = 13 fields) at evidence_dir/run-request.json, provisions the
# checker at the PRE pin, then enters the fresh checkout and invokes the
# runner via the FROZEN two-step (env-carried evidence dir + stub hook + all
# three env inputs; NO positional args EVER).
#
# INTERIM (stages 0-3): full-mode evidence runs WITHOUT admission --
# no banking claims until the stage-4 verifier lands. Without a classifier
# present this controller ALWAYS runs full.
set -eu

BANK_BINDIR=$(cd "$(dirname "$0")" && pwd -P)

usage() {
  printf 'usage: bank-run.sh --rev <sha40> --nonce <hex16> [--force-full]\n' >&2
  exit 2
}

# --- startup: required env (fail closed) ---
if [ -z "${HASKOKI_WS_ROOT:-}" ]; then
  printf 'HASKOKI_WS_ROOT unset\n' >&2
  exit 1
fi
command -v python3 >/dev/null 2>&1 || {
  printf 'bank-run: python3 required\n' >&2
  exit 1
}

# --- args ---
REV=""
NONCE=""
FORCED="false"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --rev)
      [ "$#" -ge 2 ] || usage
      REV=$2
      shift 2
      ;;
    --nonce)
      [ "$#" -ge 2 ] || usage
      NONCE=$2
      shift 2
      ;;
    --force-full)
      FORCED="true"
      shift
      ;;
    *)
      usage
      ;;
  esac
done
[ -n "$REV" ] && [ -n "$NONCE" ] || usage
case "$REV" in
  *[!0-9a-f]* | "") usage ;;
esac
[ "${#REV}" -eq 40 ] || usage
case "$NONCE" in
  *[!0-9a-f]* | "") usage ;;
esac
[ "${#NONCE}" -eq 16 ] || usage

# --- hermetic run environment (proven by test_bank_run_git_isolation) ---
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null

# --- run identity ---
UTC=$(date -u +%Y%m%dT%H%M%SZ)
SHORT=$(printf '%s' "$REV" | cut -c1-7)
NONCE6=$(printf '%s' "$NONCE" | cut -c1-6)
RUN_ID="bank-$UTC-$SHORT-$NONCE6"

EVIDENCE_PARENT="$HASKOKI_WS_ROOT/ws/evidence/bank-runs"
mkdir -p "$EVIDENCE_PARENT" || {
  printf 'bank-run: cannot create %s\n' "$EVIDENCE_PARENT" >&2
  exit 1
}
EVIDENCE_DIR="$EVIDENCE_PARENT/$RUN_ID"
mkdir "$EVIDENCE_DIR" 2>/dev/null || {
  printf 'bank-run: evidence dir collision: %s\n' "$EVIDENCE_DIR" >&2
  exit 1
}
EVIDENCE_DIR=$(cd "$EVIDENCE_DIR" && pwd -P)
CHECKOUT_DIR="$EVIDENCE_DIR/checkout"
PRE_FILE="$EVIDENCE_DIR/pre-request.json"
FINAL_FILE="$EVIDENCE_DIR/run-request.json"

# --- source tree = the repository enclosing CWD ---
SRC_TOP=$(git -C "$PWD" rev-parse --show-toplevel 2>/dev/null) || {
  printf 'bank-run: CWD is not in a repository\n' >&2
  exit 1
}
[ "$(git -C "$SRC_TOP" cat-file -t "$REV" 2>/dev/null)" = "commit" ] || {
  printf 'bank-run: rev is not a commit: %s\n' "$REV" >&2
  exit 1
}

# --- fresh checkout at the classified rev (fresh worktree + both settings) ---
git -C "$SRC_TOP" worktree add --detach "$CHECKOUT_DIR" "$REV" >&2 || {
  printf 'bank-run: checkout failed\n' >&2
  exit 1
}

# --- current identity resolution (empty output = unresolved) ---
resolve_checker_pin() {
  python3 - "$CHECKOUT_DIR" <<'PYEOF'
import glob, json, re, sys
files = sorted(glob.glob(sys.argv[1]
                          + "/spec/pkcs11-check/baseline-fast-*-openssl-memory.json"))
if len(files) != 1:
    print("bank-run: checker pin unresolved: %d baselines" % len(files),
          file=sys.stderr)
    raise SystemExit(0)
try:
    pin = json.load(open(files[0])).get("checker_pin")
except (OSError, ValueError, AttributeError):
    print("bank-run: checker pin unresolved: unreadable baseline",
          file=sys.stderr)
    raise SystemExit(0)
print(pin if isinstance(pin, str) and re.fullmatch(r"[0-9a-f]{40}", pin)
      else "")
PYEOF
}

resolve_proxy_hash() {
  python3 - "${HASKOKI_PROXY_DIR:-}" <<'PYEOF'
import hashlib, os, sys
pairdir = sys.argv[1]
want = ("libpkcs11_proxy_ng_shim.so", "pkcs11-proxy-ng")
try:
    if sorted(os.listdir(pairdir)) != sorted(want):
        raise SystemExit(0)
    digests = []
    for name in sorted(want):
        with open(os.path.join(pairdir, name), "rb") as handle:
            digests.append(hashlib.sha256(handle.read()).hexdigest())
except OSError:
    raise SystemExit(0)
print(digests[0] + ":" + digests[1])
PYEOF
}

# Frozen image identities: the BUILDER image haskoki-dev and the LANE image
# ubuntu:26.04. Identity is ALWAYS the Docker .Id re-inspected pre-launch:
# there is deliberately NO name or verbatim-ID override (fixtures stub
# `docker` on PATH). Inspection must succeed AND print a valid .Id
# (sha256:<64hex>); failed or malformed inspections resolve to null (empty
# output), and partial stdout on failure is discarded.
resolve_image_id() {
  _ri_name=$1
  command -v docker >/dev/null 2>&1 || return 0
  _ri_out=$(docker image inspect --format '{{.Id}}' "$_ri_name" \
    2>/dev/null) || return 0
  _ri_hex=${_ri_out#sha256:}
  if [ "$_ri_hex" = "$_ri_out" ]; then
    return 0
  fi
  [ "${#_ri_hex}" -eq 64 ] || return 0
  case "$_ri_hex" in
    *[!0-9a-f]*) return 0 ;;
  esac
  printf '%s' "$_ri_out"
}

resolve_toolchain_id() {
  resolve_image_id "haskoki-dev"
}

resolve_lane_id() {
  resolve_image_id "ubuntu:26.04"
}

# --- previous-receipt discovery: newest receipt whose rev is an ancestor
# of the classified rev; incomparable admitted ancestors -> ambiguous -> none.
select_prev_rev() {
  _store="$HASKOKI_WS_ROOT/ws/evidence/bank-receipts"
  [ -d "$_store" ] || return 0
  python3 - "$_store" "$SRC_TOP" "$REV" <<'PYEOF'
import os, re, subprocess, sys
store, src, rev = sys.argv[1], sys.argv[2], sys.argv[3]

def run(*args):
    return subprocess.run(["git", "-C", src, *args],
                          capture_output=True, text=True)

try:
    names = os.listdir(store)
except OSError:
    raise SystemExit(0)
cands = []
for name in names:
    if not re.fullmatch(r"[0-9a-f]{40}", name):
        continue
    if not os.path.islink(os.path.join(store, name)):
        continue
    if run("merge-base", "--is-ancestor", name, rev).returncode != 0:
        continue
    cands.append(name)
if not cands:
    raise SystemExit(0)
# Topologically greatest admitted rev ancestral to head: the candidate that
# descends from every other admitted ancestor (committer dates play no
# role; incomparable candidates select nothing).
tops = [cand for cand in cands
        if all(run("merge-base", "--is-ancestor", other, cand).returncode
               == 0 for other in cands if other != cand)]
if len(tops) != 1:
    print("bank-run: ambiguous base: incomparable admitted ancestors",
          file=sys.stderr)
    raise SystemExit(0)
print(tops[0])
PYEOF
}

parse_receipt_mode() {
  python3 - "$1" <<'PYEOF'
import sys
try:
    lines = open(sys.argv[1]).read().splitlines()
except OSError:
    raise SystemExit(0)
modes = [ln[len("mode:"):].strip() for ln in lines
         if ln.startswith("mode:")]
if len(modes) == 1 and modes[0] in ("full", "task"):
    print(modes[0])
PYEOF
}

PREV_REV=""
PREV_PATH=""
PREV_MODE=""
if [ "$FORCED" != "true" ]; then
  PREV_REV=$(select_prev_rev)
  if [ -n "$PREV_REV" ]; then
    . "$BANK_BINDIR/store-read.sh"
    PREV_COPY="$EVIDENCE_DIR/prev"
    if store_read "$PREV_REV" "$PREV_COPY"; then
      PREV_MODE=$(parse_receipt_mode "$PREV_COPY/receipt.txt")
      if [ -n "$PREV_MODE" ]; then
        PREV_PATH="$PREV_COPY/receipt.txt"
      else
        printf 'bank-run: previous receipt has no usable mode; treating as no previous\n' >&2
        PREV_REV=""
      fi
    else
      printf 'bank-run: cannot read selected previous receipt; refusing\n' >&2
      exit 1
    fi
  fi
fi

# --- PRE-request (EXACTLY these 8 keys) ---
CHECKER_PRE=$(resolve_checker_pin)
PROXY_PRE=$(resolve_proxy_hash)
TOOLCHAIN_PRE=$(resolve_toolchain_id)
python3 - "$PRE_FILE" "$REV" "$NONCE" "$CHECKOUT_DIR" "$EVIDENCE_DIR" \
  "$PREV_PATH" "$PREV_REV" "$PREV_MODE" "$CHECKER_PRE" "$PROXY_PRE" \
  "$TOOLCHAIN_PRE" <<'PYEOF'
import json, sys
(path, rev, nonce, checkout, evidence, ppath, prev, mode, checker, proxy,
 toolchain) = sys.argv[1:12]
pre = {"rev": rev, "nonce": nonce, "checkout_dir": checkout,
       "evidence_dir": evidence,
       "prev_receipt": ({"path": ppath, "rev": prev, "mode": mode}
                        if prev else None),
       "checker_pin": checker or None,
       "proxy_pair_hash": proxy or None,
       "toolchain_image_id": toolchain or None}
with open(path, "w") as handle:
    json.dump(pre, handle, indent=2, sort_keys=True)
    handle.write("\n")
PYEOF

# --- LAUNCH-TIME RE-RESOLUTION with STICKY FULL ---
# Resolution genuinely RE-RUNS here against the live inputs and is compared
# against the PRE values; ANY change or newly-unresolvable value SETS the
# latch. There is deliberately NO value-injection seam: the change-back tests
# drive PRE-vs-launch differences through a test-only MID-RUN hook
# (HASKOKI_TEST_MIDRUN_HOOK, an executable taking the checkout dir as $1)
# that MUTATES the inputs (fixture baseline bytes, proxy files, docker-shim
# state) between the two resolutions. Production never sets the hook.
if [ -n "${HASKOKI_TEST_MIDRUN_HOOK:-}" ]; then
  "$HASKOKI_TEST_MIDRUN_HOOK" "$CHECKOUT_DIR" || {
    printf 'bank-run: mid-run hook failed\n' >&2
    exit 1
  }
fi
CHECKER_LAUNCH=$(resolve_checker_pin)
PROXY_LAUNCH=$(resolve_proxy_hash)
TOOLCHAIN_LAUNCH=$(resolve_toolchain_id)
IDENTITY_CHANGED="false"
if [ "$CHECKER_LAUNCH" != "$CHECKER_PRE" ] \
    || [ "$PROXY_LAUNCH" != "$PROXY_PRE" ] \
    || [ "$TOOLCHAIN_LAUNCH" != "$TOOLCHAIN_PRE" ]; then
  IDENTITY_CHANGED="true"
  printf 'bank-run: identity changed pre-launch; sticky full latched\n' >&2
fi

# --- classify (always runs, even when latched: observability) ---
# The EFFECTIVE verdict is preserved at classifier.verdict: either the
# classifier's valid stdout line or the frozen substitution
# `mode=full reason=classifier-error` (invalid/nonzero output, unreadable
# bytes, or no classifier at all). FINAL mode derives from that verdict;
# the sticky latch and the forced flag then override it to full.
CLASSIFIER="$BANK_BINDIR/decide-mode.sh"
VERDICT_FILE="$EVIDENCE_DIR/classifier.verdict"
if [ -x "$CLASSIFIER" ]; then
  # Capture to a FILE first: $(...) strips trailing newlines, which would
  # make the missing-newline case unobservable. The grammar below enforces
  # the binding newline-exact shape (single line, one trailing \n).
  set +e
  bash "$CLASSIFIER" "$PRE_FILE" >"$EVIDENCE_DIR/classifier.stdout" \
    2>"$EVIDENCE_DIR/classifier.stderr"
  CLF_RC=$?
  set -e
  MODE=$(python3 - "$CLF_RC" "$EVIDENCE_DIR/classifier.stdout" \
    "$VERDICT_FILE" <<'PYEOF'
import re, sys
rc = int(sys.argv[1])
try:
    with open(sys.argv[2], "rb") as handle:
        text = handle.read().decode("ascii")
except (OSError, UnicodeDecodeError):
    text = ""
match = re.fullmatch(r"mode=(full|task)( reason=([a-z0-9-]+))?\n", text)
if rc == 0 and match is not None:
    verdict = text
else:
    verdict = "mode=full reason=classifier-error\n"
with open(sys.argv[3], "w") as handle:
    handle.write(verdict)
print(re.fullmatch(r"mode=(full|task)( reason=[a-z0-9-]+)?\n",
                   verdict).group(1))
PYEOF
)
  CLF_OUT=$(cat "$EVIDENCE_DIR/classifier.stdout")
  printf 'bank-run: classifier rc=%s out=%s\n' "$CLF_RC" "$CLF_OUT" >&2
else
  printf 'mode=full reason=classifier-error\n' >"$VERDICT_FILE"
  printf 'bank-run: no classifier present; running full\n' >&2
  MODE="full"
fi
if [ "$IDENTITY_CHANGED" = "true" ] || [ "$FORCED" = "true" ]; then
  MODE="full"
fi

# --- FINAL run-request.json (PRE 8 + 5 = 13 fields) ---
LANE_ID=$(resolve_lane_id)
python3 - "$PRE_FILE" "$FINAL_FILE" "$MODE" "$RUN_ID" "$FORCED" \
  "$IDENTITY_CHANGED" "$LANE_ID" <<'PYEOF'
import json, sys
pre_path, path, mode, run_id, forced, changed, lane = sys.argv[1:8]
with open(pre_path) as handle:
    final = json.load(handle)
final["mode"] = mode
final["run_id"] = run_id
final["forced"] = (forced == "true")
final["identity_changed"] = (changed == "true")
final["lane_image_id"] = lane or None
with open(path, "w") as handle:
    json.dump(final, handle, indent=2, sort_keys=True)
    handle.write("\n")
PYEOF

# --- prepare_checker(): fresh clone at the PRE pin + assertions + export.
# Provisioned at the PRE pin (the tree's pin): the recorded CHECKER_PRE is
# the identity that runs, so run-vs-baseline skew stays impossible by
# construction. When no pin can be provisioned the inherited checker path is
# cleared so the runner never sees a stale ambient dir. The clean check
# requires the status query to SUCCEED with EMPTY output.
prepare_checker() {
  if [ -z "$CHECKER_PRE" ]; then
    printf 'bank-run: checker pin unresolved; skipping checker prepare\n' >&2
    unset PKCS11_CHECK_DIR
    return 0
  fi
  _remote=${HASKOKI_CHECKER_REMOTE:-https://github.com/mingulov/pkcs11-check}
  git -C "$CHECKOUT_DIR" clone "$_remote" pkcs11-check >&2 || {
    printf 'bank-run: checker clone failed\n' >&2
    return 1
  }
  _dir="$CHECKOUT_DIR/pkcs11-check"
  git -C "$_dir" checkout "$CHECKER_PRE" >&2 || {
    printf 'bank-run: checker checkout failed: %s\n' "$CHECKER_PRE" >&2
    return 1
  }
  _head=$(git -C "$_dir" rev-parse HEAD) || return 1
  if [ "$_head" != "$CHECKER_PRE" ]; then
    printf 'bank-run: checker HEAD != pin\n' >&2
    return 1
  fi
  if ! _status_out=$(git -C "$_dir" status --porcelain 2>/dev/null); then
    printf 'bank-run: checker status check failed\n' >&2
    return 1
  fi
  if [ -n "$_status_out" ]; then
    printf 'bank-run: checker checkout dirty\n' >&2
    return 1
  fi
  PKCS11_CHECK_DIR=$(cd "$_dir" && pwd -P) || return 1
  export PKCS11_CHECK_DIR
}
prepare_checker || exit 1

# --- FROZEN two-step runner invocation (env-carried, NO positional args) ---
# Execution happens in the FRESH CHECKOUT at the classified rev: the default
# relative runner resolves inside that tree. Caller-relative explicit paths
# keep their meaning: they are absolutized BEFORE entering the checkout.
_runner_explicit=${HASKOKI_RUNNER_BIN:+explicit}
: "${HASKOKI_RUNNER_BIN:=scripts/run-gates.sh}"
if [ "$_runner_explicit" = "explicit" ]; then
  case "$HASKOKI_RUNNER_BIN" in
    /*) ;;
    *) HASKOKI_RUNNER_BIN="$PWD/$HASKOKI_RUNNER_BIN" ;;
  esac
fi
if [ -n "${HASKOKI_PROXY_DIR:-}" ]; then
  case "$HASKOKI_PROXY_DIR" in
    /*) ;;
    *) HASKOKI_PROXY_DIR="$PWD/$HASKOKI_PROXY_DIR"
       export HASKOKI_PROXY_DIR ;;
  esac
fi
cd "$CHECKOUT_DIR" || {
  printf 'bank-run: cannot enter checkout\n' >&2
  exit 1
}
if [ "$MODE" = "task" ]; then
  TASK_FLAG="--task-mode"
else
  TASK_FLAG=""
fi
HASKOKI_EVIDENCE_DIR="$EVIDENCE_DIR" HASKOKI_PROXY_DIR="${HASKOKI_PROXY_DIR:-}" HASKOKI_IMAGE="haskoki-dev" bash "$HASKOKI_RUNNER_BIN" $TASK_FLAG
