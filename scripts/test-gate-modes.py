#!/usr/bin/env python3
"""Gate modes: banking controller contract + matrix ROW-0 fixtures.

STDLIB ONLY. Frozen scoped suite (first staging commit):
  python3 scripts/test-gate-modes.py TestControllerContract TestMatrixRow0

TestControllerContract pins the frozen controller interfaces from the
controller-contract brief (TWO-PHASE requests, sticky-full latch, store
discovery, actor setup, test-mirror bootstrap). Stubs (comparing classifier,
always-task classifier, stub runner/writer, env probe) live ONLY in this
file as fixtures; see test_stubs_fixture_only.

No timing assertions anywhere (shared working machine; load varies).
"""
import fnmatch
import hashlib
import itertools
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
BANK_RUN = SCRIPTS / "bank-run.sh"
STORE_READ = SCRIPTS / "store-read.sh"
ACTOR_SETUP = SCRIPTS / "actor-setup.sh"
BOOTSTRAP_MIRROR = SCRIPTS / "bootstrap-test-mirror.sh"
MATRIX_FILE = SCRIPTS / "gate-modes-matrix.json"

STUB_SENTINEL = "HASKOKI-TASK0-FIXTURE-STUB"

# ---------------------------------------------------------------------------
# Fixture-only stubs (never shipped under scripts/; see test_stubs_fixture_only)
# ---------------------------------------------------------------------------

# Comparing classifier: implements the frozen full-on-change/unknown rule
# against PRE-request current values vs banked receipt lines (malformed
# identity bytes count as unresolved, never an abort). A later stage
# ships the real scripts/decide-mode.sh; this stub is fixture-only scaffolding.
STUB_CLASSIFIER_COMPARE = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: comparing classifier (fixture only).
pre="$1"
log="$(dirname "$pre")/stub-classifier-log.txt"
printf 'saw=%s\\n' "$pre" > "$log"
verdict="$(python3 - "$pre" <<'PYEOF'
import json, re, sys
pre = json.load(open(sys.argv[1]))
prev = pre.get("prev_receipt")
if prev is None:
    print("mode=full reason=no-previous")
    raise SystemExit(0)
want = {"checker": pre.get("checker_pin"),
        "proxy": pre.get("proxy_pair_hash"),
        "toolchain": pre.get("toolchain_image_id")}
shapes = {"checker": r"[0-9a-f]{40}",
          "proxy": r"[0-9a-f]{64}:[0-9a-f]{64}",
          "toolchain": r"sha256:[0-9a-f]{64}"}
prefix = {"checker": "checker-pin:", "proxy": "proxy-pair:",
          "toolchain": "image id:"}
try:
    with open(prev["path"], "rb") as handle:
        raw = handle.read().splitlines()
except OSError:
    print("mode=full reason=bad-previous")
    raise SystemExit(0)
got = {}
for name, pfx in prefix.items():
    pfxb = pfx.encode("ascii")
    vals = [ln[len(pfxb):].strip() for ln in raw if ln.startswith(pfxb)]
    if len(vals) != 1:
        got[name] = None
    else:
        try:
            got[name] = vals[0].decode("ascii")
        except UnicodeDecodeError:
            got[name] = None
for name in ("checker", "proxy", "toolchain"):
    banked = got[name]
    if banked is None or re.fullmatch(shapes[name], banked) is None:
        print("mode=full reason=unresolved-" + name)
        raise SystemExit(0)
    current = want[name]
    if current is None:
        print("mode=full reason=unresolved-" + name)
        raise SystemExit(0)
    if current != banked:
        print("mode=full reason=" + name + "-changed")
        raise SystemExit(0)
print("mode=task")
PYEOF
)"
printf '%s\\n' "$verdict" | tee -a "$log"
"""

# Always-task classifier: proves the sticky-full latch overrides the
# classifier (a comparing stub would already say full on PRE mismatch).
STUB_CLASSIFIER_TASK = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: always-task classifier (fixture only).
log="$(dirname "$1")/stub-classifier-log.txt"
printf 'saw=%s\\n' "$1" > "$log"
printf 'mode=task\\n' | tee -a "$log"
"""

# Divergent classifier: a caller-tree copy the controller must IGNORE (the
# verdict comes from the classified checkout). Its marker reason proves
# which copy executed.
STUB_CLASSIFIER_DIVERGENT = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: divergent classifier (fixture only).
log="$(dirname "$1")/stub-classifier-log.txt"
printf 'saw=%s\\n' "$1" > "$log"
printf 'mode=full reason=caller-divergent\\n' | tee -a "$log"
"""

# Stub runner + stub receipt writer: records the frozen two-step invocation
# (env-carried evidence dir + stub hook + env inputs, no positional args
# ever), mirrors the frozen latch rule (identity_changed=true executes full
# regardless of classifier output), and writes a stub receipt.txt.
STUB_RUNNER = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: stub runner + stub receipt writer.
ev="${HASKOKI_EVIDENCE_DIR:?HASKOKI_EVIDENCE_DIR unset}"
{
  printf 'argv:'
  for a in "$@"; do printf ' <%s>' "$a"; done
  printf '\\n'
  printf 'HASKOKI_EVIDENCE_DIR=%s\\n' "$HASKOKI_EVIDENCE_DIR"
  printf 'HASKOKI_PROXY_DIR=%s\\n' "${HASKOKI_PROXY_DIR-unset}"
  printf 'HASKOKI_IMAGE=%s\\n' "${HASKOKI_IMAGE-unset}"
  printf 'PKCS11_CHECK_DIR=%s\\n' "${PKCS11_CHECK_DIR-unset}"
} > "$ev/stub-runner-log.txt"
if [ "${HASKOKI_STUB_EXIT:-0}" != "0" ]; then
  exit "${HASKOKI_STUB_EXIT}"
fi
executed="$(python3 - "$ev/run-request.json" <<'PYEOF'
import json, sys
req = json.load(open(sys.argv[1]))
if req.get("mode") == "task" and req.get("identity_changed") is False:
    print("task")
else:
    print("full")
PYEOF
)"
printf '%s\\n' "$executed" > "$ev/stub-executed.txt"
{
  printf 'mode: %s\\n' "$executed"
  printf 'writer: HASKOKI-TASK0-FIXTURE-STUB\\n'
} > "$ev/receipt.txt"
"""

# Environment probe runner: records GIT_CONFIG_* env assignments (printenv),
# canary visibility, checkout toplevel, and the runner's own working tree
# for test_bank_run_git_isolation.
STUB_PROBE = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: environment probe (fixture only).
ev="${HASKOKI_EVIDENCE_DIR:?HASKOKI_EVIDENCE_DIR unset}"
{
  printf '%s\\n' '--- git-config-env ---'
  printenv | grep '^GIT_CONFIG' || true
  printf '%s\\n' '--- canary ---'
  if git config user.name; then
    printf '%s\\n' 'canary-visible=yes'
  else
    printf 'canary-exit=%s\\n' "$?"
  fi
  printf '%s\\n' '--- toplevel ---'
  ck="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["checkout_dir"])' "$ev/run-request.json")"
  printf 'checkout_dir=%s\\n' "$ck"
  git -C "$ck" rev-parse --show-toplevel
  printf '%s\\n' '--- cwd ---'
  pwd -P
  printf '%s\\n' '--- plain-toplevel ---'
  git rev-parse --show-toplevel
  printf '%s\\n' '--- repo-selection-env ---'
  printenv | grep -E '^GIT_(DIR|WORK_TREE)=' || printf '%s\\n' 'repo-selection-vars=none'
} > "$ev/stub-probe.txt" 2>&1
"""

# Checkout-bytes probe runner (fixture only): records the sha256 of the
# attribute-fixture files as the RUNNER sees them (the checkout dir comes
# from run-request.json), for
# test_checkout_defeats_caller_filters_and_config.
STUB_BYTES_PROBE = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: checkout-bytes probe (fixture only).
ev="${HASKOKI_EVIDENCE_DIR:?HASKOKI_EVIDENCE_DIR unset}"
ck="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["checkout_dir"])' "$ev/run-request.json")"
python3 - "$ck" > "$ev/stub-bytes.txt" <<'PYEOF'
import hashlib, sys
for name in ("data.txt", "auto.txt", "plain.txt", "ident.txt",
             "forced.txt", "extra.txt", "info.txt"):
    with open("%s/%s" % (sys.argv[1], name), "rb") as handle:
        print(name, hashlib.sha256(handle.read()).hexdigest())
PYEOF
"""

# Tracked-tree probe runner (fixture only): records, for EVERY path the
# classified HEAD tracks (enumerated from the object store, immune to
# worktree state), the sha256 the RUNNER observes -- or MISSING when the
# worktree lacks it (a sparse checkout leaves tracked files out) -- plus
# any inherited git runtime-config channels still visible in the runner's
# environment, for
# test_runner_sees_complete_tree_under_hostile_ambient_git_state.
STUB_TREE_PROBE = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: tracked-tree probe (fixture only).
ev="${HASKOKI_EVIDENCE_DIR:?HASKOKI_EVIDENCE_DIR unset}"
ck="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["checkout_dir"])' "$ev/run-request.json")"
{
  printf '%s\\n' '--- runtime-git-config ---'
  printenv | grep -E '^GIT_CONFIG_(COUNT|KEY_|VALUE_|PARAMETERS)|^GIT_CONFIG=' \\
    || printf '%s\\n' 'runtime-git-config=none'
  printf '%s\\n' '--- tracked-tree ---'
  git -C "$ck" ls-tree -r --name-only -z HEAD | python3 -c '
import hashlib, os, sys
ck = sys.argv[1]
for raw in sys.stdin.buffer.read().split(b"\\0"):
    if not raw:
        continue
    name = raw.decode()
    try:
        with open(os.path.join(ck, name), "rb") as handle:
            print("OK", hashlib.sha256(handle.read()).hexdigest(), name)
    except OSError:
        print("MISSING", name)
' "$ck"
} > "$ev/stub-tree.txt" 2>&1
"""

# Checker-bytes probe runner (fixture only): records the sha256 of the
# provisioned checker's tracked file AS THE RUNNER SEES IT (via the
# PKCS11_CHECK_DIR export, never via a fixture-known path), for
# test_checker_clone_defeats_hostile_template.
STUB_CHECKER_BYTES_PROBE = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: checker-bytes probe (fixture only).
ev="${HASKOKI_EVIDENCE_DIR:?HASKOKI_EVIDENCE_DIR unset}"
ck="${PKCS11_CHECK_DIR:?PKCS11_CHECK_DIR unset}"
python3 - "$ck" > "$ev/stub-checker-bytes.txt" <<'PYEOF'
import hashlib, sys
with open("%s/check.py" % sys.argv[1], "rb") as handle:
    print("check.py", hashlib.sha256(handle.read()).hexdigest())
PYEOF
"""

# Stub docker (fixture only): the shipped controller inspects the FROZEN
# names (haskoki-dev:ghc-9.10.3 / ubuntu:26.04) with NO override, so
# fixtures put this stub FIRST on PATH. Served IDs come from the test-only
# HASKOKI_TEST_DOCKER_*_ID env (consumed ONLY here, never by bank-run.sh);
# any other invocation -- including an unset/empty ID -- fails, modelling
# inspect-failed as null. The mid-run hook publishes toolchain mutations
# through $HASKOKI_TEST_DOCKER_STATE_DIR/toolchain_id (present file wins
# over the env; empty content fails), so launch-time re-resolution observes
# genuinely mutated daemon state.
STUB_DOCKER = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: stub docker (fixture only).
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  name=""
  for arg in "$@"; do name="$arg"; done
  if [ "$name" = "haskoki-dev:ghc-9.10.3" ]; then
    state_dir="${HASKOKI_TEST_DOCKER_STATE_DIR:-}"
    if [ -n "$state_dir" ] && [ -f "$state_dir/toolchain_id" ]; then
      served="$(cat "$state_dir/toolchain_id")"
      [ -n "$served" ] || exit 1
      printf '%s\\n' "$served"
      exit 0
    fi
    [ -n "${HASKOKI_TEST_DOCKER_TOOLCHAIN_ID:-}" ] || exit 1
    printf '%s\\n' "$HASKOKI_TEST_DOCKER_TOOLCHAIN_ID"
    exit 0
  fi
  if [ "$name" = "ubuntu:26.04" ]; then
    [ -n "${HASKOKI_TEST_DOCKER_LANE_ID:-}" ] || exit 1
    printf '%s\\n' "$HASKOKI_TEST_DOCKER_LANE_ID"
    exit 0
  fi
fi
exit 1
"""

# Git wrapper (fixture only): fails `status` inside the provisioned checker
# dir with empty stdout, modelling a failed clean check. The real git path
# is baked in by the fixture (@REAL_GIT@); every other invocation delegates.
STUB_GIT_STATUS_FAIL = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: git wrapper failing checker status.
if [ "$1" = "-C" ] && [ "$3" = "status" ]; then
  case "$2" in
    */pkcs11-check) exit 128 ;;
  esac
fi
exec "@REAL_GIT@" "$@"
"""

# Git wrapper (fixture only): mutates the proxy pair when the controller's
# provisioning clone runs, modelling an input change DURING provisioning
# (the final comparison must detect it). The real git path is baked in by
# the fixture (@REAL_GIT@); every other invocation delegates.
STUB_GIT_MUTATE_ON_CLONE = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: git wrapper mutating proxy on checker clone.
# (Scans argv for the clone subcommand: the controller passes `-c
# core.hooksPath=/dev/null` between -C and the subcommand, so the
# subcommand is no longer $3. Works with either shape.)
if [ "$1" = "-C" ]; then
  case "$2" in
    */checkout)
      for _t0_arg in "$@"; do
        if [ "$_t0_arg" = "clone" ]; then
          printf 'shim-mutated-during-provision' \
            > "$HASKOKI_PROXY_DIR/libpkcs11_proxy_ng_shim.so"
          break
        fi
      done ;;
  esac
fi
exec "@REAL_GIT@" "$@"
"""

# Mid-run hook header (fixture only): HASKOKI_TEST_MIDRUN_HOOK scripts mutate
# the live inputs (fixture baseline bytes, proxy files, docker-shim state)
# between PRE capture and launch-time re-resolution. Each hook takes the
# checkout dir as $1; bodies are baked per test by write_hook().
STUB_MIDRUN_HEADER = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: mid-run input-mutation hook (fixture only).
"""

# Baseline-lookup fault hook (fixture only): a sitecustomize module the
# fixture installs on PYTHONPATH for ONE bank-run invocation (see
# install_baseline_fault). Python imports sitecustomize at startup, so this
# wraps os.listdir inside the controller's sampler processes. Configured by
# HASKOKI_TEST_BASELINE_FAULT (consumed ONLY here, never by bank-run.sh):
#   swap:<parent-rel>:<evil-dir>:<flagfile>:<witness>
#     On the baseline lookup's listdir -- AFTER the held directory
#     descriptors are acquired, BEFORE the basename is read -- call through
#     to the real listdir (original names), then atomically replace
#     <checkout>/<parent-rel> with <evil-dir> (the original moves aside to
#     <parent-rel>.orig), disarm via <flagfile>, and record <witness>.
#     Fire-once (only while <flagfile> exists). Deterministic: no threads,
#     no timing -- the swap lands inside the lookup on every run.
#   fail-listdir | fail-fstat | fail-read
#     Raise OSError(EIO) from that baseline-lookup step in every sampler
#     process (fstat/read fault on the next post-listdir call, then the
#     wrapper restores itself so nothing else in-process can trip).
# Every other listdir (store reads, imports, other snippets) calls through
# untouched; without the config var this module is a pure pass-through.
STUB_BASELINE_SITECUSTOMIZE = """# HASKOKI-TASK0-FIXTURE-STUB: baseline-lookup fault hook.
import errno
import os
import sys
_SUFFIX = os.sep + os.path.join("spec", "pkcs11-check")
_real_listdir = os.listdir
_real_fstat = os.fstat
_real_read = os.read
_MODE = os.environ.get("HASKOKI_TEST_BASELINE_FAULT", "").split(":")
if _MODE == [""]:
    _MODE = []
def _sampler_checkout(target):
    # The checker sampler runs as `python3 - <checkout>` (exactly 2 argv);
    # no other controller snippet lists a directory fd or the baseline dir.
    if len(sys.argv) != 2:
        return None
    if isinstance(target, int):
        cand = sys.argv[1]
        if isinstance(cand, str) and os.path.isdir(cand):
            return cand
        return None
    if isinstance(target, str) and target.endswith(_SUFFIX):
        checkout = os.path.dirname(os.path.dirname(target))
        if os.path.isdir(checkout):
            return checkout
    return None
def _boom_fstat(*args, **kwargs):
    os.fstat = _real_fstat
    raise OSError(errno.EIO, "injected baseline fstat EIO (fixture)")
def _boom_read(*args, **kwargs):
    os.read = _real_read
    raise OSError(errno.EIO, "injected baseline read EIO (fixture)")
def _hooked_listdir(path="."):
    checkout = _sampler_checkout(path)
    if checkout is None or not _MODE:
        return _real_listdir(path)
    if _MODE[0] == "fail-listdir":
        raise OSError(errno.EIO, "injected baseline listdir EIO (fixture)")
    names = _real_listdir(path)
    if _MODE[0] == "fail-fstat":
        os.fstat = _boom_fstat
    elif _MODE[0] == "fail-read":
        os.read = _boom_read
    elif _MODE[0] == "swap":
        _, parent_rel, evil, flag, witness = _MODE
        if os.path.exists(flag):
            parent = os.path.join(checkout, parent_rel)
            os.rename(parent, parent + ".orig")
            os.rename(evil, parent)
            os.unlink(flag)
            with open(witness, "w") as handle:
                handle.write("swapped %s\\n" % parent_rel)
    return names
os.listdir = _hooked_listdir
"""

# Fixed image identities served by the direct-run fixture doubles (valid
# sha256:<64hex> shape, distinct so the toolchain and demo legs are
# distinguishable in the manifest).
DIRECT_FIXED_IMAGE_ID = "sha256:" + "ab" * 32
DEMO_FIXED_IMAGE_ID = "sha256:" + "dd" * 32

# Direct-run docker stub (fixture only): shadows any real daemon on PATH.
# Every invocation is logged twice: the joined `"$*"` line (kept -- the
# dispatcher's join input shape rides stdout, and several witness legs
# read the joined text) plus the EXACT argv vector as one `T0ARGV <arg>`
# line per element terminated by `T0ARGV-END` (container args here never
# contain newlines, so one line per arg is exact; the witness asserts
# the `all` target token-equal over these vectors, never substringed).
# The toolchain-identity probe answers the fixed id (@TOOLCHAIN_ID@);
# container-state probes (ps/inspect) answer empty (nothing running,
# nothing retained); every other invocation (run/rm) echoes its argv to
# stdout and succeeds, so the dispatcher's per-unit logs carry the
# dispatched unit name its join requires.
STUB_DIRECT_DOCKER = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: direct-run docker stub (fixture only).
printf '%s\\n' "$*" >> "$T0_DOCKER_LOG"
for _t0_arg in "$@"; do
  printf 'T0ARGV %s\\n' "$_t0_arg" >> "$T0_DOCKER_LOG"
done
printf 'T0ARGV-END\\n' >> "$T0_DOCKER_LOG"
case "$*" in
  *'{{.Id}}'*)
    printf '%s\\n' "@TOOLCHAIN_ID@"
    exit 0
    ;;
esac
case "$1" in
  ps|inspect) exit 0 ;;
esac
printf '%s\\n' "$*"
exit 0
"""

# Demo-image smart stub (fixture only): the expensive demo host driver with
# canned evidence satisfying the REAL dispatcher's phase join and subrun
# receipt cross-checks. Each phase prints its join marker; build publishes
# the fixed image id (@DEMO_ID@); full/compare publish lane logs, run dirs,
# findings, and receipts whose commands mirror the dispatcher's own
# launch-argv recomputation from the OUT dir, step timeout, and image id
# the dispatcher passes in. Any divergence fails the dispatcher's checks
# loud (MISS), never silently.
STUB_DEMO_IMAGE = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: demo-image smart stub (fixture only).
phase="$1"
out="${HASKOKI_DEMO_TEST_OUT:?HASKOKI_DEMO_TEST_OUT unset}"
img="${HASKOKI_DEMO_IMAGE:?HASKOKI_DEMO_IMAGE unset}"
step="${HASKOKI_DEMO_STEP_TIMEOUT:-7200}"
printf '%s\\n' "scripts/test-demo-image.sh $phase" >> "$T0_CALL_LOG"
printf '(phase %s)\\n' "$phase"
q_out=$(printf '%s' "$out" | sed "s/'/'\\\\\\\\''/g")
q_img=$(printf '%s' "$img" | sed "s/'/'\\\\\\\\''/g")
cname() {
  _h=$(printf '%s' "$out" | sha256sum | awk '{print $1}' | cut -c1-16)
  printf 'haskoki-demo-%s-%s' "$_h" "$1"
}
case "$phase" in
  build)
    printf '%s\\n' "@DEMO_ID@" > "$out/image.id"
    ;;
  full)
    for lane in direct proxy; do
      runid="check-$lane-full-stub01"
      printf 'run dir: %s/%s\\n' "$out" "$runid" \\
        > "$out/check-$lane-full.log"
      mkdir -p "$out/$runid"
      printf 'finding-a\\nfinding-b\\n' > "$out/$runid/findings.txt"
      printf '%s 1 2 check-%s-full.log timeout -s KILL %s docker run --rm --network none --name %s -v '\\''%s:/out'\\'' '\\''%s'\\'' check --mode %s --profile full\\n' \\
        "$lane" "$lane" "$step" "$(cname "check-$lane-full")" \\
        "$q_out" "$q_img" "$lane"
    done > "$out/subrun-receipts.tsv"
    ;;
  compare)
    runid="compare-stub01"
    printf 'subruns overlapped\\n'
    printf 'run dir: %s/%s\\n' "$out" "$runid" > "$out/compare.log"
    for lane in direct proxy; do
      mkdir -p "$out/$runid/$lane"
      printf 'checker ok\\n' > "$out/$runid/$lane/checker.log"
      printf 'finding-a\\nfinding-b\\n' > "$out/$runid/$lane/findings.txt"
      printf '%s 0 2 %s/%s/checker.log timeout -s KILL %s docker run --rm --network none --name %s -v '\\''%s:/out'\\'' -e HASKOKI_DEMO_SERIAL_SUBRUNS=0 '\\''%s'\\'' compare\\n' \\
        "$lane" "$runid" "$lane" "$step" "$(cname "compare")" \\
        "$q_out" "$q_img"
    done > "$out/subrun-receipts.tsv"
    ;;
esac
exit 0
"""


_nonce_counter = itertools.count(1)
_tick_counter = itertools.count(0)


def fresh_nonce():
    """Unique ^[0-9a-f]{16}$ nonce per run (avoids evidence-dir collision;
    the leading 6 chars are the run-unique part used in run-ids)."""
    return "%06x00deadbeef" % next(_nonce_counter)


def require_mirror_pin(pin, home=None):
    """Fail closed when the checker test mirror lacks pin (no silent skip).

    Tests needing a real checker pin call this; the message carries the
    frozen bootstrap command.
    """
    root = Path(home) if home is not None else Path(os.environ["HOME"])
    mirror = root / ".cache" / "haskoki-test-mirrors" / "pkcs11-check.git"
    proc = subprocess.run(["git", "--git-dir", str(mirror), "cat-file",
                           "-t", pin], capture_output=True, text=True)
    if proc.returncode != 0 or proc.stdout.strip() != "commit":
        raise AssertionError(
            "checker pin %s not present in test mirror %s; run: "
            "scripts/bootstrap-test-mirror.sh %s" % (pin, mirror, pin))
    return mirror


def load_parity():
    """Import the shipped parity checker for its static-block parsers.

    The module name is hyphenated, so plain import cannot load it; the
    spec loader does. Used to scope wired-command assertions to the
    ACTUAL static blocks (not whole files) and to enumerate the static
    region the direct-runner fixtures stub out.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_gates_parity", str(SCRIPTS / "check-gates-parity.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FixtureMixin:
    """Fixture builders: fixture source/outer/checker repos live under tmp."""

    def setUp(self):
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp(prefix="t0-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        env = dict(os.environ)
        for key in [k for k in env if k.startswith("HASKOKI_")]:
            del env[key]
        for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_NAMESPACE"):
            env.pop(key, None)
        self.env_base = env

    def tick(self):
        n = next(_tick_counter)
        return "2026-06-01T%02d:%02d:%02d+00:00" % (
            (n // 3600) % 24, (n // 60) % 60, n % 60)

    def fresh_path(self, name):
        """Auto-uniquified tmp child (repeated setups per test collide)."""
        base = self.tmp / name
        if not base.exists() and not base.is_symlink():
            return base
        for i in itertools.count(2):
            cand = self.tmp / ("%s-%d" % (name, i))
            if not cand.exists() and not cand.is_symlink():
                return cand

    @staticmethod
    def store_names(store):
        """Store entries minus the reader-created lock file (not a claim)."""
        return sorted(p.name for p in Path(store).iterdir()
                      if p.name != ".admit.lock")

    def git(self, repo, *args, env=None, check=False, date=None):
        env = dict(self.env_base if env is None else env)
        if date is not None:
            env["GIT_AUTHOR_DATE"] = date
            env["GIT_COMMITTER_DATE"] = date
        return subprocess.run(["git", *args], cwd=str(repo), env=env,
                              capture_output=True, text=True, check=check)

    def commit_all(self, repo, message, date=None):
        ident = ["-c", "user.email=t0@fixture", "-c", "user.name=t0",
                 "-c", "commit.gpgsign=false"]
        self.git(repo, *ident, "add", "-A", check=True)
        self.git(repo, *ident, "commit", "-qm", message, check=True,
                 date=date or self.tick())
        return self.git(repo, "rev-parse", "HEAD",
                        check=True).stdout.strip()

    @staticmethod
    def write_files(root, files):
        for rel, content in files.items():
            path = Path(root) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content)

    def make_source(self, files=None, name="src"):
        src = self.fresh_path(name)
        src.mkdir(parents=True, exist_ok=True)
        self.git(src, "-c", "init.defaultBranch=main", "init", "-q",
                 check=True)
        if files:
            self.write_files(src, files)
            self.commit_all(src, "init")
        return src

    def make_outer(self, name="ws"):
        outer = self.fresh_path(name)
        (outer / "ws" / "evidence").mkdir(parents=True)
        (outer / "ws" / "plans").mkdir(parents=True)
        (outer / "ws" / "plans"
         / "2026-11-29-haskoki-next-release-plan.md").write_text(
             "# fixture program plan (umbrella anchor)\n")
        self.git(outer, "-c", "init.defaultBranch=main", "init", "-q",
                 check=True)
        self.commit_all(outer, "outer init")
        return outer

    def make_checker(self, tracked_attributes=None):
        remote = self.fresh_path("checker-remote")
        remote.mkdir()
        self.git(remote, "-c", "init.defaultBranch=main", "init", "-q",
                 check=True)
        if tracked_attributes is not None:
            (remote / ".gitattributes").write_text(tracked_attributes)
        (remote / "check.py").write_text("# c1\n")
        c1 = self.commit_all(remote, "c1")
        (remote / "check.py").write_text("# c2\n")
        c2 = self.commit_all(remote, "c2")
        return remote, c1, c2

    def make_pairdir(self, name, shim_bytes, proxy_bytes):
        pair = self.fresh_path(name)
        pair.mkdir()
        (pair / "libpkcs11_proxy_ng_shim.so").write_bytes(shim_bytes)
        (pair / "pkcs11-proxy-ng").write_bytes(proxy_bytes)
        return pair

    @staticmethod
    def pair_hash(shim_bytes, proxy_bytes):
        first = hashlib.sha256(shim_bytes).hexdigest()
        second = hashlib.sha256(proxy_bytes).hexdigest()
        return "%s:%s" % (first, second)

    def make_store(self, outer, receipts):
        """Plant receipt generations: {rev: {mode, checker?, proxy?, image?}}.

        A None identity value omits that line (unresolved-on-banked-side).
        """
        store = outer / "ws" / "evidence" / "bank-receipts"
        for rev, spec in receipts.items():
            run = spec.get("run_id",
                           "bank-20260601T000000Z-%s-deadbe" % rev[:7])
            gen = store / ("%s-%s" % (rev, run))
            gen.mkdir(parents=True)
            lines = ["mode: %s" % spec["mode"]]
            if spec.get("checker") is not None:
                lines.append("checker-pin: %s" % spec["checker"])
            if spec.get("image") is not None:
                lines.append("image id: %s" % spec["image"])
            if spec.get("proxy") is not None:
                lines.append("proxy-pair: %s" % spec["proxy"])
            (gen / "receipt.txt").write_text("\n".join(lines) + "\n")
            (gen / "generation.json").write_text(json.dumps(
                {"rev": rev, "run_id": run,
                 "members": ["receipt.txt", "generation.json"]}))
            (store / rev).symlink_to(gen.name)
        return store

    def write_stub(self, path, content):
        assert STUB_SENTINEL in content
        path = Path(path)
        path.write_text(content)
        path.chmod(0o755)
        return path

    def write_hook(self, body, name="midrun-hook"):
        """Mid-run input-mutation hook (fixture only): takes $1 = checkout
        dir; the body mutates the live inputs the launch-time resolution
        re-reads (never injects resolved values)."""
        content = STUB_MIDRUN_HEADER + body
        if not content.endswith("\n"):
            content += "\n"
        return self.write_stub(self.fresh_path(name), content)

    def install_baseline_fault(self, spec):
        """Arm the baseline-lookup fault hook for one bank-run invocation.

        Writes the fixture-only sitecustomize module to a hook dir and
        returns env additions (a PYTHONPATH prefix + the
        HASKOKI_TEST_BASELINE_FAULT spec, consumed ONLY by the hook): the
        hook fires deterministically inside the sampler's lookup (see the
        stub header for the swap/fail modes)."""
        hookdir = self.fresh_path("baseline-hook")
        hookdir.mkdir()
        self.write_stub(hookdir / "sitecustomize.py",
                        STUB_BASELINE_SITECUSTOMIZE)
        parent = self.env_base.get("PYTHONPATH", "")
        path = str(hookdir) + (os.pathsep + parent if parent else "")
        return {"PYTHONPATH": path, "HASKOKI_TEST_BASELINE_FAULT": spec}

    def restoring_classifier(self, restore_body):
        """Always-task classifier that FIRST restores a drifted input.

        The body runs before the verdict is printed, so the restore lands
        DURING classification (after the pre-classify identity sample,
        before the final one): a genuine change-then-change-back. The
        caller commits the result into the classified rev (the controller
        resolves decide-mode.sh from the classified checkout).
        """
        return (
            "#!/bin/sh\n# %s: restoring classifier (fixture only).\n%s\n"
            "log=\"$(dirname \"$1\")/stub-classifier-log.txt\"\n"
            "printf 'saw=%%s\\n' \"$1\" > \"$log\"\n"
            "printf 'mode=task\\n' | tee -a \"$log\"\n") % (
                STUB_SENTINEL, restore_body)

    def run_store_read(self, outer, rev, tmpdir):
        """Direct store_read call (sources the shipped reader under flock)."""
        env = dict(self.env_base, HASKOKI_WS_ROOT=str(outer))
        return subprocess.run(
            ["sh", "-c", '. "$1"; store_read "$2" "$3"', "sh",
             str(STORE_READ), rev, str(tmpdir)],
            cwd=str(self.tmp), env=env, capture_output=True, text=True)

    def install_bank(self, src, classifier=None):
        """Install a byte-identical copy of the REAL bank-run.sh + store
        reader into a fixture scripts/ dir, plus an optional stub classifier
        (the controller resolves decide-mode.sh from the CLASSIFIED
        CHECKOUT, so callers commit the classifier into the classified rev
        before running)."""
        scripts = Path(src) / "scripts"
        scripts.mkdir(parents=True, exist_ok=True)
        (scripts / "bank-run.sh").write_bytes(BANK_RUN.read_bytes())
        (scripts / "store-read.sh").write_bytes(STORE_READ.read_bytes())
        self.assertEqual((scripts / "bank-run.sh").read_bytes(),
                         BANK_RUN.read_bytes())
        self.assertEqual((scripts / "store-read.sh").read_bytes(),
                         STORE_READ.read_bytes())
        if classifier is not None:
            self.write_stub(scripts / "decide-mode.sh", classifier)
        return scripts / "bank-run.sh"

    def run_bank(self, bank, rev, cwd, env_extra=None, args=(),
                 timeout=None):
        env = dict(self.env_base)
        env.update(env_extra or {})
        nonce = fresh_nonce()
        proc = subprocess.run(["sh", str(bank), "--rev", rev,
                               "--nonce", nonce, *args],
                              cwd=str(cwd), env=env, capture_output=True,
                              text=True, timeout=timeout)
        return proc, nonce

    def evidence_dir(self, outer, rev, nonce):
        cands = list((outer / "ws" / "evidence" / "bank-runs").glob(
            "bank-*-%s-%s" % (rev[:7], nonce[:6])))
        self.assertEqual(len(cands), 1)
        return cands[0]

    @staticmethod
    def read_json(path):
        with open(path) as handle:
            return json.load(handle)

    @staticmethod
    def parse_stub_log(path):
        out = {}
        for line in Path(path).read_text().splitlines():
            if line.startswith("argv:"):
                out["argv"] = line[len("argv:"):]
            elif "=" in line:
                key, _, val = line.partition("=")
                out[key] = val
        return out

    def baseline_files(self, pin):
        name = ("spec/pkcs11-check/baseline-fast-%s-openssl-memory.json"
                % pin)
        body = json.dumps({"schema_version": 1, "checker_pin": pin,
                           "lane": "fast", "backend": "openssl-memory"})
        return {name: body}

    def standard_env(self, outer, runner, checker_remote, pairdir,
                     toolchain_id, lane_id=None, extra=None):
        bindir = self.fresh_path("stubbin")
        bindir.mkdir()
        self.write_stub(bindir / "docker", STUB_DOCKER)
        env = {"HASKOKI_WS_ROOT": str(outer),
               "HASKOKI_RUNNER_BIN": str(runner),
               "HASKOKI_PROXY_DIR": str(pairdir),
               "HASKOKI_CHECKER_REMOTE": checker_remote.as_uri(),
               "HASKOKI_TEST_DOCKER_TOOLCHAIN_ID": toolchain_id,
               "HASKOKI_TEST_DOCKER_LANE_ID":
                   lane_id or "sha256:" + "cc" * 32,
               "PATH": str(bindir) + os.pathsep
               + self.env_base.get("PATH", "")}
        if extra:
            env.update(extra)
        return env

    def task_setup(self, classifier=STUB_CLASSIFIER_COMPARE, marker=True,
                   outer_name="ws", tracked_attributes=None):
        """Fixture world where current inputs match the banked receipt.

        Source repo: parent commit (banked) + HEAD (classified, carries the
        baseline at c2 AND the bank harness: the stub classifier is
        committed into the classified rev because the controller resolves
        decide-mode.sh from the classified checkout). Store: receipt for
        the parent with all three identities. The activation marker is
        committed at the base and persists to HEAD unless marker=False,
        which drops it at HEAD (over a still-marked parent), proving the
        gate reads the CLASSIFIED rev. outer_name renames the fixture
        workspace root (a metacharacter name proves literal path
        anchoring). tracked_attributes plants that .gitattributes content
        in the fixture checker remote (tracked at both pins). Returns a
        dict of handles."""
        outer = self.make_outer(name=outer_name)
        checker_remote, c1, c2 = self.make_checker(
            tracked_attributes=tracked_attributes)
        src = self.make_source({"app.txt": "v1\n",
                                ".gate-modes-active": "gate-modes-active\n"},
                               name="src")
        parent = self.git(src, "rev-parse", "HEAD",
                          check=True).stdout.strip()
        self.write_files(src, self.baseline_files(c2))
        self.write_files(src, {"app.txt": "v2\n"})
        bank = self.install_bank(src, classifier)
        head = self.commit_all(src, "head adds baseline")
        if not marker:
            (src / ".gate-modes-active").unlink()
            head = self.commit_all(src, "head drops activation marker")
        pair = self.make_pairdir("pair", b"shim-v1", b"proxy-v1")
        toolchain = "sha256:" + "11" * 32
        self.make_store(outer, {parent: {
            "mode": "full", "checker": c2,
            "proxy": self.pair_hash(b"shim-v1", b"proxy-v1"),
            "image": toolchain}})
        runner = self.write_stub(self.tmp / "stub-run.sh", STUB_RUNNER)
        env = self.standard_env(outer, runner, checker_remote, pair,
                                toolchain)
        return {"outer": outer, "src": src, "parent": parent, "head": head,
                "pair": pair, "toolchain": toolchain, "bank": bank,
                "runner": runner, "env": env, "c1": c1, "c2": c2,
                "checker_remote": checker_remote}


class TestControllerContract(FixtureMixin, unittest.TestCase):
    """Frozen banking-controller contract (ordered first)."""

    # -- request schemas ----------------------------------------------------

    def test_pre_request_fields_exact(self):
        for with_prev in (True, False):
            with self.subTest(with_prev=with_prev):
                fix = self.task_setup()
                if not with_prev:
                    shutil.rmtree(fix["outer"] / "ws" / "evidence"
                                  / "bank-receipts")
                proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                            fix["src"], fix["env"])
                self.assertEqual(proc.returncode, 0, proc.stderr)
                pre = self.read_json(
                    self.evidence_dir(fix["outer"], fix["head"], nonce)
                    / "pre-request.json")
                self.assertEqual(
                    sorted(pre.keys()),
                    ["checker_pin", "checkout_dir", "evidence_dir", "nonce",
                     "prev_receipt", "proxy_pair_hash", "rev",
                     "toolchain_image_id"])
                self.assertRegex(pre["rev"], r"^[0-9a-f]{40}$")
                self.assertEqual(pre["rev"], fix["head"])
                self.assertRegex(pre["nonce"], r"^[0-9a-f]{16}$")
                self.assertTrue(os.path.isabs(pre["checkout_dir"]))
                self.assertTrue(os.path.isabs(pre["evidence_dir"]))
                self.assertRegex(pre["checker_pin"] or "", r"^[0-9a-f]{40}$")
                self.assertRegex(pre["proxy_pair_hash"] or "",
                                 r"^[0-9a-f]{64}:[0-9a-f]{64}$")
                self.assertIsInstance(pre["toolchain_image_id"], str)
                prev = pre["prev_receipt"]
                if with_prev:
                    self.assertEqual(sorted(prev.keys()),
                                     ["mode", "path", "rev"])
                    self.assertEqual(prev["rev"], fix["parent"])
                    self.assertEqual(prev["mode"], "full")
                    self.assertTrue(os.path.isabs(prev["path"]))
                    self.assertTrue(os.path.isfile(prev["path"]))
                else:
                    self.assertIsNone(prev)
                # identity_changed is FINAL-ONLY, never present in PRE.
                self.assertNotIn("identity_changed", pre)

    def test_final_request_fields_exact(self):
        fix = self.task_setup()
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        final = self.read_json(ev / "run-request.json")
        self.assertEqual(
            sorted(final.keys()),
            ["checker_pin", "checkout_dir", "evidence_dir", "forced",
             "identity_changed", "lane_image_id", "mode", "nonce",
             "prev_receipt", "proxy_pair_hash", "rev", "run_id",
             "toolchain_image_id"])
        # The fixture distinguishes the two schemas: FINAL carries the PRE
        # 8 verbatim plus exactly the 5 launch/classifier fields.
        for key in pre:
            self.assertEqual(final[key], pre[key])
        self.assertIn(final["mode"], ("full", "task"))
        self.assertRegex(final["run_id"],
                         r"^bank-\d{8}T\d{6}Z-[0-9a-f]{7}-[0-9a-f]{6}$")
        self.assertTrue(final["run_id"].endswith(
            "-%s-%s" % (fix["head"][:7], nonce[:6])))
        self.assertIs(final["forced"], False)
        self.assertIs(final["identity_changed"], False)
        self.assertIsInstance(final["lane_image_id"], str)

    # -- previous-receipt selection ------------------------------------------

    def test_prev_receipt_null_means_full(self):
        # Leg 1: no store at all. Leg 2: selected receipt with an
        # unparseable mode line is unusable -> null -> full.
        fix = self.task_setup()
        empty_outer = self.make_outer(name="ws-empty")
        env = dict(fix["env"], HASKOKI_WS_ROOT=str(empty_outer))
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(empty_outer, fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertIsNone(pre["prev_receipt"])
        final = self.read_json(ev / "run-request.json")
        self.assertEqual(final["mode"], "full")
        self.assertIn("mode=full reason=no-previous",
                      (ev / "stub-classifier-log.txt").read_text())

        fix = self.task_setup()
        store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
        gen = next(iter(store.glob("%s-*" % fix["parent"])))
        (gen / "receipt.txt").write_text("mode: bogus\nchecker-pin: %s\n"
                                         % fix["c2"])
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertIsNone(pre["prev_receipt"])
        final = self.read_json(ev / "run-request.json")
        self.assertEqual(final["mode"], "full")

    def test_relative_entry_point_ignores_cdpath(self):
        # With CDPATH=. in the environment, invoking the RELATIVE entry
        # point (scripts/bank-run.sh) must still resolve its bindir to a
        # single line: the store reader sources, the selected receipt
        # reaches PRE, and the matched run dispatches task. (Without the
        # CDPATH clear, `cd scripts` prints the directory and BANK_BINDIR
        # spans two lines, so sourcing store-read.sh fails the run.)
        fix = self.task_setup()
        env = dict(fix["env"], CDPATH=".")
        nonce = fresh_nonce()
        proc = subprocess.run(
            ["sh", "scripts/bank-run.sh", "--rev", fix["head"],
             "--nonce", nonce],
            cwd=str(fix["src"]), env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["prev_receipt"]["rev"], fix["parent"])
        self.assertEqual(pre["prev_receipt"]["mode"], "full")
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], False)
        self.assertEqual(final["mode"], "task")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "task")

    def test_force_full_ignores_prev(self):
        fix = self.task_setup()
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual(
            self.read_json(ev / "run-request.json")["mode"], "task")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"], args=("--force-full",))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertIsNone(pre["prev_receipt"])
        final = self.read_json(ev / "run-request.json")
        self.assertEqual(final["mode"], "full")
        self.assertIs(final["forced"], True)
        # The forced flag overrides even a VALID task verdict: the
        # classifier ran and said task, but FINAL is full with no
        # --task-mode dispatch.
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"], args=("--force-full",))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=task\n")
        final = self.read_json(ev / "run-request.json")
        self.assertEqual(final["mode"], "full")
        self.assertIs(final["forced"], True)
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], "")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "full")

    def test_task_refused_without_activation_marker(self):
        # Markerless classified rev (the parent stays marked) plus an
        # always-task verdict: the controller refuses task (full) while
        # keeping the verdict observable.
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK,
                              marker=False)
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("marker absent", proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=task\n")
        final = self.read_json(ev / "run-request.json")
        self.assertEqual(final["mode"], "full")
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], "")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "full")
        # Positive control: the same verdict with the marker present
        # dispatches task.
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK,
                              marker=True)
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        final = self.read_json(ev / "run-request.json")
        self.assertEqual(final["mode"], "task")
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], " <--task-mode>")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "task")

    def assert_task_verdict_forced_full(self, ev):
        """An always-task verdict the controller forced to full: the latch
        is CLEAR (a null gate, not drift, refused task), the verdict stays
        observable, and full executed with no task flag."""
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=task\n")
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], False)
        self.assertEqual(final["mode"], "full")
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], "")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "full")

    def assert_handoff_matches_final(self, ev):
        """The inputs actually handed to the runner equal FINAL byte for
        byte: the handed snapshot bytes hash to FINAL's proxy hash and the
        handed image equals FINAL's toolchain id (the run executes the PRE
        inputs on every path, including the drift path)."""
        final = self.read_json(ev / "run-request.json")
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        handed = Path(runner_log["HASKOKI_PROXY_DIR"])
        self.assertEqual(
            handed, ev / "proxy-pair",
            "resolved PRE hands the evidence snapshot, never the caller dir")
        self.assertEqual(self.pair_hash(
            (handed / "libpkcs11_proxy_ng_shim.so").read_bytes(),
            (handed / "pkcs11-proxy-ng").read_bytes()),
            final["proxy_pair_hash"])
        self.assertEqual(runner_log["HASKOKI_IMAGE"],
                         final["toolchain_image_id"])

    def test_task_gated_on_present_base_and_resolved_identities(self):
        # The task gate lives in the controller, not in the verdict: each
        # null case below runs with the always-task stub and must still
        # come out full (never task mode on unknown inputs).
        # No previous receipt at all.
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        empty_outer = self.make_outer(name="ws-empty")
        env = dict(fix["env"], HASKOKI_WS_ROOT=str(empty_outer))
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(empty_outer, fix["head"], nonce)
        self.assertIsNone(
            self.read_json(ev / "pre-request.json")["prev_receipt"])
        self.assert_task_verdict_forced_full(ev)
        # Null checker pin (baselines dropped at a new head; the marker
        # persists, so only the identity gate fires).
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        for path in (fix["src"] / "spec" / "pkcs11-check").glob("*.json"):
            path.unlink()
        head = self.commit_all(fix["src"], "drop baselines")
        proc, nonce = self.run_bank(fix["bank"], head, fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], head, nonce)
        self.assertIsNone(
            self.read_json(ev / "pre-request.json")["checker_pin"])
        self.assert_task_verdict_forced_full(ev)
        # Null proxy hash (pair dir unset).
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        env = dict(fix["env"])
        del env["HASKOKI_PROXY_DIR"]
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertIsNone(
            self.read_json(ev / "pre-request.json")["proxy_pair_hash"])
        self.assert_task_verdict_forced_full(ev)
        # Null toolchain id (inspection fails).
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        env = dict(fix["env"], HASKOKI_TEST_DOCKER_TOOLCHAIN_ID="")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertIsNone(
            self.read_json(ev / "pre-request.json")["toolchain_image_id"])
        self.assert_task_verdict_forced_full(ev)

    def test_receipt_selection_newest_admitted_ancestor(self):
        # Normal leg: natural commit order. Inverted leg: the ancestor g1
        # carries a NEWER committer date than its descendant g2 -- selection
        # is topological (dates play no role), so g2 still wins.
        for inverted in (False, True):
            with self.subTest(inverted_timestamps=inverted):
                self.check_selection_topological(inverted)

    def check_selection_topological(self, inverted):
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source({"app.txt": "g1\n"}, name="src")
        if inverted:
            # Rewrite the root with a date NEWER than the child's below.
            self.git(src, "-c", "user.email=t0@fixture",
                     "-c", "user.name=t0", "-c", "commit.gpgsign=false",
                     "commit", "--amend", "--no-edit", "--date",
                     "2026-06-02T00:00:00+00:00", check=True,
                     date="2026-06-02T00:00:00+00:00")
        g1 = self.git(src, "rev-parse", "HEAD", check=True).stdout.strip()
        self.write_files(src, {"app.txt": "g2\n"})
        g2 = self.commit_all(
            src, "g2",
            date="2026-06-01T00:00:00+00:00" if inverted else None)
        if inverted:
            stamps = [int(self.git(src, "log", "-1", "--format=%ct", rev,
                                   check=True).stdout.strip())
                      for rev in (g1, g2)]
            self.assertGreater(stamps[0], stamps[1])
        self.git(src, "checkout", "-qb", "side", g1, check=True)
        self.write_files(src, {"side.txt": "s\n"})
        side = self.commit_all(src, "side")
        self.git(src, "checkout", "-q", "main", check=True)
        self.write_files(src, dict(self.baseline_files(c2), **{"app.txt": "g3\n"}))
        head = self.commit_all(src, "head")
        pair = self.make_pairdir("pair", b"shim-v1", b"proxy-v1")
        toolchain = "sha256:" + "11" * 32
        receipt = {"mode": "full", "checker": c2,
                   "proxy": self.pair_hash(b"shim-v1", b"proxy-v1"),
                   "image": toolchain}
        self.make_store(outer, {g1: dict(receipt), g2: dict(receipt),
                                side: dict(receipt)})
        bank = self.install_bank(src, STUB_CLASSIFIER_COMPARE)
        head = self.commit_all(src, "classified rev carries the classifier")
        runner = self.write_stub(self.tmp / "stub-run.sh", STUB_RUNNER)
        env = self.standard_env(outer, runner, checker_remote, pair,
                                toolchain)
        proc, nonce = self.run_bank(bank, head, src, env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        pre = self.read_json(
            self.evidence_dir(outer, head, nonce) / "pre-request.json")
        self.assertEqual(pre["prev_receipt"]["rev"], g2)
        self.assertEqual(pre["prev_receipt"]["mode"], "full")

    def test_no_ancestor_receipt_forces_full(self):
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source({"app.txt": "g1\n"}, name="src")
        g1 = self.git(src, "rev-parse", "HEAD", check=True).stdout.strip()
        self.git(src, "checkout", "-qb", "side", check=True)
        self.write_files(src, {"side.txt": "s\n"})
        side = self.commit_all(src, "side")
        self.git(src, "checkout", "-q", "main", check=True)
        self.write_files(src, dict(self.baseline_files(c2), **{"app.txt": "g2\n"}))
        head = self.commit_all(src, "head")
        pair = self.make_pairdir("pair", b"shim-v1", b"proxy-v1")
        toolchain = "sha256:" + "11" * 32
        self.make_store(outer, {side: {
            "mode": "full", "checker": c2,
            "proxy": self.pair_hash(b"shim-v1", b"proxy-v1"),
            "image": toolchain}})
        bank = self.install_bank(src, STUB_CLASSIFIER_COMPARE)
        head = self.commit_all(src, "classified rev carries the classifier")
        runner = self.write_stub(self.tmp / "stub-run.sh", STUB_RUNNER)
        env = self.standard_env(outer, runner, checker_remote, pair,
                                toolchain)
        proc, nonce = self.run_bank(bank, head, src, env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(outer, head, nonce)
        self.assertIsNone(
            self.read_json(ev / "pre-request.json")["prev_receipt"])
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")

    def test_incomparable_ancestors_full(self):
        # Criss-cross: X1 and Y1 both ancestral to the merge, mutually
        # incomparable -> ambiguous base -> null -> full-on-ambiguity.
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source({"app.txt": "root\n"}, name="src")
        root = self.git(src, "rev-parse", "HEAD", check=True).stdout.strip()
        self.git(src, "checkout", "-qb", "brx", check=True)
        self.write_files(src, {"x.txt": "x\n"})
        x1 = self.commit_all(src, "x1")
        self.git(src, "checkout", "-q", "main", check=True)
        self.write_files(src, {"y.txt": "y\n"})
        y1 = self.commit_all(src, "y1")
        self.git(src, "-c", "user.email=t0@fixture", "-c", "user.name=t0",
                 "-c", "commit.gpgsign=false", "merge", "--no-ff", "-m",
                 "merge", "brx", check=True, date=self.tick())
        self.write_files(src, self.baseline_files(c2))
        head = self.commit_all(src, "head")
        pair = self.make_pairdir("pair", b"shim-v1", b"proxy-v1")
        toolchain = "sha256:" + "11" * 32
        receipt = {"mode": "full", "checker": c2,
                   "proxy": self.pair_hash(b"shim-v1", b"proxy-v1"),
                   "image": toolchain}
        self.make_store(outer, {root: dict(receipt), x1: dict(receipt),
                                y1: dict(receipt)})
        bank = self.install_bank(src, STUB_CLASSIFIER_COMPARE)
        head = self.commit_all(src, "classified rev carries the classifier")
        runner = self.write_stub(self.tmp / "stub-run.sh", STUB_RUNNER)
        env = self.standard_env(outer, runner, checker_remote, pair,
                                toolchain)
        proc, nonce = self.run_bank(bank, head, src, env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(outer, head, nonce)
        self.assertIsNone(
            self.read_json(ev / "pre-request.json")["prev_receipt"])
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")

    def test_failed_newer_run_never_admits(self):
        fix = self.task_setup()
        store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
        before = self.store_names(store)
        env = dict(fix["env"], HASKOKI_STUB_EXIT="1")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.store_names(store), before)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertFalse((ev / "receipt.txt").exists())

    # -- proxy-pair identity --------------------------------------------------

    def test_pair_bytes_same_across_dirs(self):
        fix = self.task_setup()
        pair2 = self.make_pairdir("pair2", b"shim-v1", b"proxy-v1")
        hashes = []
        for pair in (fix["pair"], pair2):
            env = dict(fix["env"], HASKOKI_PROXY_DIR=str(pair))
            proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                        fix["src"], env)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            pre = self.read_json(
                self.evidence_dir(fix["outer"], fix["head"], nonce)
                / "pre-request.json")
            hashes.append(pre["proxy_pair_hash"])
        self.assertEqual(hashes[0], hashes[1])
        self.assertRegex(hashes[0], r"^[0-9a-f]{64}:[0-9a-f]{64}$")

    def test_either_pair_binary_changed_forces_full(self):
        for which in ("shim", "proxy"):
            with self.subTest(which=which):
                fix = self.task_setup()
                if which == "shim":
                    pair = self.make_pairdir("pair-x", b"shim-v2",
                                             b"proxy-v1")
                else:
                    pair = self.make_pairdir("pair-x", b"shim-v1",
                                             b"proxy-v2")
                env = dict(fix["env"], HASKOKI_PROXY_DIR=str(pair))
                proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                            fix["src"], env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
                pre = self.read_json(ev / "pre-request.json")
                self.assertNotEqual(
                    pre["proxy_pair_hash"],
                    self.pair_hash(b"shim-v1", b"proxy-v1"))
                self.assertEqual(
                    self.read_json(ev / "run-request.json")["mode"], "full")
                self.assertIn("mode=full reason=proxy-changed",
                              (ev / "stub-classifier-log.txt").read_text())

    def test_pair_missing_or_extra_file_malformed(self):
        cases = {
            "missing-shim": (None, b"proxy-v1", None),
            "missing-proxy": (b"shim-v1", None, None),
            "extra-file": (b"shim-v1", b"proxy-v1", "extra.txt"),
        }
        for name, (shim, proxy, extra) in cases.items():
            with self.subTest(name=name):
                fix = self.task_setup()
                pair = self.fresh_path("pair-%s" % name)
                pair.mkdir()
                if shim is not None:
                    (pair / "libpkcs11_proxy_ng_shim.so").write_bytes(shim)
                if proxy is not None:
                    (pair / "pkcs11-proxy-ng").write_bytes(proxy)
                if extra is not None:
                    (pair / extra).write_text("x\n")
                env = dict(fix["env"], HASKOKI_PROXY_DIR=str(pair))
                proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                            fix["src"], env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
                pre = self.read_json(ev / "pre-request.json")
                self.assertIsNone(pre["proxy_pair_hash"])
                self.assertEqual(
                    self.read_json(ev / "run-request.json")["mode"], "full")
                self.assertIn("mode=full reason=unresolved-proxy",
                              (ev / "stub-classifier-log.txt").read_text())

    def test_proxy_snapshot_preserves_permissions_and_runs_daemon(self):
        # Grounding: the real runner mounts the handed snapshot and proxy
        # parity fails its -x check on a non-executable daemon, so the
        # snapshot must preserve source mode bits (copyfile dropped +x).
        parity = (REPO / "scripts" / "test-proxy-parity.sh").read_text()
        self.assertIn('[ -x "$SERVER_BIN" ]', parity)
        fix = self.task_setup()
        daemon = fix["pair"] / "pkcs11-proxy-ng"
        daemon.write_text("#!/bin/sh\nprintf 'daemon-ok\\n'\n")
        daemon.chmod(0o755)
        shim = fix["pair"] / "libpkcs11_proxy_ng_shim.so"
        shim_mode = stat.S_IMODE(shim.stat().st_mode)
        self.assertFalse(shim_mode & 0o111)
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        # The runner receives the evidence snapshot (the rewritten daemon
        # bytes differ from the banked pair, so the comparing stub says
        # proxy-changed and the run is full).
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")
        handed = Path(self.parse_stub_log(
            ev / "stub-runner-log.txt")["HASKOKI_PROXY_DIR"])
        self.assertEqual(handed, ev / "proxy-pair")
        snap_daemon = handed / "pkcs11-proxy-ng"
        self.assertEqual(snap_daemon.read_bytes(), daemon.read_bytes())
        self.assertEqual(stat.S_IMODE(snap_daemon.stat().st_mode), 0o755)
        self.assertTrue(os.access(snap_daemon, os.X_OK))
        self.assertEqual(
            stat.S_IMODE((handed / "libpkcs11_proxy_ng_shim.so").stat()
                         .st_mode), shim_mode)
        # ... and the daemon STARTS from the handed snapshot.
        started = subprocess.run([str(snap_daemon)], capture_output=True,
                                 text=True)
        self.assertEqual(started.returncode, 0, started.stderr)
        self.assertEqual(started.stdout, "daemon-ok\n")
        self.assert_handoff_matches_final(ev)

    # -- identity change / unresolved -----------------------------------------

    def test_identity_changed_forces_full(self):
        # Each identity, current-vs-banked mismatch -> full.
        fix = self.task_setup()
        # Checker: PRE pin c1 vs banked c2.
        for path in (fix["src"] / "spec" / "pkcs11-check").glob("*.json"):
            path.unlink()
        self.write_files(fix["src"], self.baseline_files(fix["c1"]))
        head = self.commit_all(fix["src"], "re-pin baseline")
        proc, nonce = self.run_bank(fix["bank"], head, fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], head, nonce)
        self.assertEqual(
            self.read_json(ev / "run-request.json")["mode"], "full")
        self.assertIn("mode=full reason=checker-changed",
                      (ev / "stub-classifier-log.txt").read_text())
        # Proxy: current pair differs from banked bytes.
        fix = self.task_setup()
        pair2 = self.make_pairdir("pair2", b"shim-v2", b"proxy-v1")
        env = dict(fix["env"], HASKOKI_PROXY_DIR=str(pair2))
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual(
            self.read_json(ev / "run-request.json")["mode"], "full")
        self.assertIn("mode=full reason=proxy-changed",
                      (ev / "stub-classifier-log.txt").read_text())
        # Toolchain: current image id differs from banked.
        fix = self.task_setup()
        env = dict(fix["env"],
                   HASKOKI_TEST_DOCKER_TOOLCHAIN_ID="sha256:" + "22" * 32)
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual(
            self.read_json(ev / "run-request.json")["mode"], "full")
        self.assertIn("mode=full reason=toolchain-changed",
                      (ev / "stub-classifier-log.txt").read_text())

    def test_identity_unresolved_forces_full(self):
        # Each identity, each side (current-unresolvable, banked-missing).
        # Checker, current side: zero baselines.
        fix = self.task_setup()
        for path in (fix["src"] / "spec" / "pkcs11-check").glob("*.json"):
            path.unlink()
        head = self.commit_all(fix["src"], "drop baselines")
        proc, nonce = self.run_bank(fix["bank"], head, fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], head, nonce)
        self.assertIsNone(
            self.read_json(ev / "pre-request.json")["checker_pin"])
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")
        self.assertIn("mode=full reason=unresolved-checker",
                      (ev / "stub-classifier-log.txt").read_text())
        # Checker, current side: multiple baselines.
        fix = self.task_setup()
        extra = ("spec/pkcs11-check/baseline-fast-%s-openssl-memory.json"
                 % fix["c1"])
        self.write_files(fix["src"], {extra: json.dumps(
            {"schema_version": 1, "checker_pin": fix["c1"]})})
        head = self.commit_all(fix["src"], "second baseline")
        proc, nonce = self.run_bank(fix["bank"], head, fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], head, nonce)
        self.assertIsNone(
            self.read_json(ev / "pre-request.json")["checker_pin"])
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")
        # Checker, banked side: receipt without the checker-pin line.
        fix = self.task_setup()
        store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
        gen = next(iter(store.glob("%s-*" % fix["parent"])))
        kept = [ln for ln in (gen / "receipt.txt").read_text().splitlines()
                if not ln.startswith("checker-pin:")]
        (gen / "receipt.txt").write_text("\n".join(kept) + "\n")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")
        self.assertIn("mode=full reason=unresolved-checker",
                      (ev / "stub-classifier-log.txt").read_text())
        # Proxy, current side: pair dir unset.
        fix = self.task_setup()
        env = dict(fix["env"])
        del env["HASKOKI_PROXY_DIR"]
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertIsNone(
            self.read_json(ev / "pre-request.json")["proxy_pair_hash"])
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")
        # Proxy, banked side: receipt without the proxy-pair line.
        fix = self.task_setup()
        store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
        gen = next(iter(store.glob("%s-*" % fix["parent"])))
        kept = [ln for ln in (gen / "receipt.txt").read_text().splitlines()
                if not ln.startswith("proxy-pair:")]
        (gen / "receipt.txt").write_text("\n".join(kept) + "\n")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")
        self.assertIn("mode=full reason=unresolved-proxy",
                      (ev / "stub-classifier-log.txt").read_text())
        # Toolchain, current side: image that cannot be inspected
        # (empty served ID -> the stub docker fails -> null).
        fix = self.task_setup()
        env = dict(fix["env"], HASKOKI_TEST_DOCKER_TOOLCHAIN_ID="")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertIsNone(
            self.read_json(ev / "pre-request.json")["toolchain_image_id"])
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")
        # Toolchain, banked side: receipt without the image id line.
        fix = self.task_setup()
        store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
        gen = next(iter(store.glob("%s-*" % fix["parent"])))
        kept = [ln for ln in (gen / "receipt.txt").read_text().splitlines()
                if not ln.startswith("image id:")]
        (gen / "receipt.txt").write_text("\n".join(kept) + "\n")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")
        self.assertIn("mode=full reason=unresolved-toolchain",
                      (ev / "stub-classifier-log.txt").read_text())

    # -- sticky-full latch (change-back still full, per identity) -------------

    def assert_changeback_still_full(self, fix, hook, extra_env=None):
        """PRE-vs-sample drift (the mid-run hook mutated the inputs): the
        latch stays set and full executes even though the always-task stub
        classifier says task. The change-back legs additionally restore the
        input during classification, so the FINAL sample matches PRE --
        only the pre-classify sample saw the drift, and the latch it set
        never clears."""
        env = dict(fix["env"])
        env.update(extra_env or {})
        env["HASKOKI_TEST_MIDRUN_HOOK"] = str(hook)
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        clf_log = (ev / "stub-classifier-log.txt").read_text()
        self.assertIn("mode=task", clf_log)
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], True)
        self.assertEqual(final["mode"], "full")
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], "")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "full")
        # The drift path still runs the PRE inputs: handoff == FINAL.
        self.assert_handoff_matches_final(ev)
        return ev

    def test_sticky_full_checker_pin_changeback_still_full(self):
        # Genuine change-then-change-BACK: PRE equals the banked pin (c2);
        # the mid-run hook drifts the CHECKOUT baseline to c1 (observed by
        # the pre-classify sample), and the classifier restores c2 DURING
        # classification (the final sample matches PRE again). The latch
        # stays set and full executes. The checker is provisioned at the
        # PRE pin (c2). A plain PRE-vs-final comparison would see no drift
        # and dispatch task -- this leg fails without the first sample.
        fix = self.task_setup(classifier=None)
        self.write_stub(
            fix["src"] / "scripts" / "decide-mode.sh",
            self.restoring_classifier(
                'python3 - "$(dirname "$1")/checkout" "%s" "%s"'
                ' <<\'PYEOF\'\n'
                'import glob, json, sys\n'
                'checkout, old, new = sys.argv[1], sys.argv[2], sys.argv[3]\n'
                'files = glob.glob(checkout + "/spec/pkcs11-check/"\n'
                '                   "baseline-fast-*-openssl-memory.json")\n'
                'assert len(files) == 1, files\n'
                'doc = json.load(open(files[0]))\n'
                'assert doc["checker_pin"] == old, doc\n'
                'doc["checker_pin"] = new\n'
                'json.dump(doc, open(files[0], "w"))\n'
                'PYEOF\n' % (fix["c1"], fix["c2"])))
        fix["head"] = self.commit_all(
            fix["src"], "classified rev carries the classifier")
        hook = self.write_hook(
            'python3 - "$1" "%s" "%s" <<\'PYEOF\'\n'
            'import glob, json, sys\n'
            'checkout, old, new = sys.argv[1], sys.argv[2], sys.argv[3]\n'
            'files = glob.glob(checkout + "/spec/pkcs11-check/"\n'
            '                   "baseline-fast-*-openssl-memory.json")\n'
            'assert len(files) == 1, files\n'
            'doc = json.load(open(files[0]))\n'
            'assert doc["checker_pin"] == old, doc\n'
            'doc["checker_pin"] = new\n'
            'json.dump(doc, open(files[0], "w"))\n'
            'PYEOF\n' % (fix["c2"], fix["c1"]))
        ev = self.assert_changeback_still_full(fix, hook)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["checker_pin"], fix["c2"])
        checkout = Path(pre["checkout_dir"])
        # The classifier restored the banked bytes before dispatch (its
        # assert also proves the drift was in place at classification
        # time, so the pre-classify sample necessarily saw it).
        restored = json.loads(next(iter(
            (checkout / "spec" / "pkcs11-check").glob("*.json"))
        ).read_text())["checker_pin"]
        self.assertEqual(restored, fix["c2"])
        provisioned = checkout / "pkcs11-check"
        self.assertEqual(
            self.git(provisioned, "rev-parse", "HEAD",
                     check=True).stdout.strip(), fix["c2"])

    def test_sticky_full_proxy_pair_hash_changeback_still_full(self):
        # Genuine change-then-change-BACK: PRE hashes the banked v1 pair;
        # the mid-run hook rewrites the shim to v2 (observed by the
        # pre-classify sample), and the classifier restores v1 DURING
        # classification (the final sample matches PRE again). The latch
        # stays set and full executes. A plain PRE-vs-final comparison
        # would see no drift and dispatch task -- this leg fails without
        # the first sample.
        fix = self.task_setup(classifier=None)
        self.write_stub(
            fix["src"] / "scripts" / "decide-mode.sh",
            self.restoring_classifier(
                'test "$(cat "$HASKOKI_PROXY_DIR/'
                'libpkcs11_proxy_ng_shim.so")" = "shim-v2" && '
                'printf \'shim-v1\' > "$HASKOKI_PROXY_DIR/'
                'libpkcs11_proxy_ng_shim.so"\n'))
        fix["head"] = self.commit_all(
            fix["src"], "classified rev carries the classifier")
        hook = self.write_hook(
            'printf \'shim-v2\' > "$HASKOKI_PROXY_DIR/'
            'libpkcs11_proxy_ng_shim.so"\n')
        ev = self.assert_changeback_still_full(fix, hook)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["proxy_pair_hash"],
                         self.pair_hash(b"shim-v1", b"proxy-v1"))
        # The classifier restored the banked bytes before dispatch (its
        # guard also proves the drift was in place at classification
        # time, so the pre-classify sample necessarily saw it).
        self.assertEqual(
            (fix["pair"] / "libpkcs11_proxy_ng_shim.so").read_bytes(),
            b"shim-v1")
        # The handed snapshot keeps the PRE bytes (v1): the run executes
        # PRE, and the latch carries the skew signal.
        self.assertEqual(
            (ev / "proxy-pair"
             / "libpkcs11_proxy_ng_shim.so").read_bytes(), b"shim-v1")

    def test_sticky_full_toolchain_image_id_changeback_still_full(self):
        # Genuine change-then-change-BACK: PRE serves the banked ID from
        # the stub env; the mid-run hook publishes a different ID to the
        # shim state file (observed by the pre-classify sample), and the
        # classifier deletes the state file DURING classification, so the
        # env value serves again (the final sample matches PRE). The latch
        # stays set and full executes. A plain PRE-vs-final comparison
        # would see no drift and dispatch task -- this leg fails without
        # the first sample.
        fix = self.task_setup(classifier=None)
        state = self.fresh_path("docker-state")
        state.mkdir()
        fix["env"] = dict(fix["env"],
                          HASKOKI_TEST_DOCKER_STATE_DIR=str(state))
        drifted = "sha256:" + "22" * 32
        self.write_stub(
            fix["src"] / "scripts" / "decide-mode.sh",
            self.restoring_classifier(
                'test "$(cat "$HASKOKI_TEST_DOCKER_STATE_DIR/'
                'toolchain_id")" = "%s" && rm -f '
                '"$HASKOKI_TEST_DOCKER_STATE_DIR/toolchain_id"\n'
                % drifted))
        fix["head"] = self.commit_all(
            fix["src"], "classified rev carries the classifier")
        hook = self.write_hook(
            'printf \'%%s\' "%s" > "$HASKOKI_TEST_DOCKER_STATE_DIR/'
            'toolchain_id"\n' % drifted)
        ev = self.assert_changeback_still_full(fix, hook)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["toolchain_image_id"], fix["toolchain"])
        # The classifier removed the drifted state before dispatch (its
        # guard also proves the drift was in place at classification
        # time, so the pre-classify sample necessarily saw it).
        self.assertFalse((state / "toolchain_id").exists())

    def test_sticky_full_newly_unresolvable_still_full(self):
        # Each identity resolved at PRE, unresolvable at launch (the hook
        # BREAKS the input): the latch sets and full executes even though
        # the always-task stub classifier says task.
        # Checker: the hook deletes the checkout baseline (zero baselines).
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        hook = self.write_hook(
            'rm "$1"/spec/pkcs11-check/'
            'baseline-fast-*-openssl-memory.json\n',
            name="midrun-hook-checker")
        ev = self.assert_changeback_still_full(fix, hook)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["checker_pin"], fix["c2"])
        # Proxy: the hook drops an extra file into the pair dir (malformed).
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        hook = self.write_hook(
            'printf x > "$HASKOKI_PROXY_DIR/extra-file"\n',
            name="midrun-hook-proxy")
        ev = self.assert_changeback_still_full(fix, hook)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["proxy_pair_hash"],
                         self.pair_hash(b"shim-v1", b"proxy-v1"))
        # Toolchain: the hook publishes EMPTY shim state (inspect fails).
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        state = self.fresh_path("docker-state")
        state.mkdir()
        fix["env"] = dict(fix["env"],
                          HASKOKI_TEST_DOCKER_STATE_DIR=str(state))
        hook = self.write_hook(
            ': > "$HASKOKI_TEST_DOCKER_STATE_DIR/toolchain_id"\n',
            name="midrun-hook-toolchain")
        ev = self.assert_changeback_still_full(fix, hook)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["toolchain_image_id"], fix["toolchain"])

    def test_fifo_proxy_member_never_hangs_controller(self):
        # A valid proxy member replaced by a FIFO under the same name: both
        # samplers open NONBLOCKING and validate the descriptor as a regular
        # file, so the input resolves to null (fail closed) instead of
        # hanging the controller on a blocking read with no writer. Bounded
        # by construction -- no writer ever appears and no blocking read
        # runs; the generous timeout only converts a regression hang into a
        # failure instead of wedging the suite.
        self.assertIsNotNone(
            shutil.which("mkfifo"),
            "real mkfifo required: the FIFO fixture plants one")
        # Leg 1: FIFO swapped in AFTER PRE (the mid-run hook): the launch
        # sampler faces a FIFO, launch resolves null, the latch sets
        # (newly-unresolvable) and full dispatches.
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        hook = self.write_hook(
            'rm -f "$HASKOKI_PROXY_DIR/pkcs11-proxy-ng" && '
            'mkfifo "$HASKOKI_PROXY_DIR/pkcs11-proxy-ng"\n',
            name="midrun-hook-fifo")
        env = dict(fix["env"], HASKOKI_TEST_MIDRUN_HOOK=str(hook))
        try:
            proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                        fix["src"], env, timeout=300)
        except subprocess.TimeoutExpired:
            self.fail("controller hung on a FIFO proxy member (launch)")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(stat.S_ISFIFO(os.stat(
            fix["pair"] / "pkcs11-proxy-ng").st_mode))
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["proxy_pair_hash"],
                         self.pair_hash(b"shim-v1", b"proxy-v1"))
        self.assertIn("mode=task",
                      (ev / "stub-classifier-log.txt").read_text())
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], True)
        self.assertEqual(final["mode"], "full")
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], "")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "full")
        self.assert_handoff_matches_final(ev)
        # Leg 2: FIFO present AT PRE: the PRE sampler resolves null and the
        # unresolved-identity gate refuses task (latch clear, full anyway).
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        (fix["pair"] / "libpkcs11_proxy_ng_shim.so").unlink()
        os.mkfifo(fix["pair"] / "libpkcs11_proxy_ng_shim.so")
        try:
            proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                        fix["src"], fix["env"], timeout=300)
        except subprocess.TimeoutExpired:
            self.fail("controller hung on a FIFO proxy member (PRE)")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertIsNone(pre["proxy_pair_hash"])
        self.assertIn("mode=task",
                      (ev / "stub-classifier-log.txt").read_text())
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], False)
        self.assertEqual(final["mode"], "full")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "full")

    def test_fifo_checker_baseline_never_hangs_controller(self):
        # A FIFO swapped under the checkout baseline path AFTER PRE: the
        # launch-time checker sampler opens NONBLOCKING and validates the
        # descriptor as a regular file, so launch resolves null (fail
        # closed) instead of hanging on a blocking read with no writer.
        # Bounded by construction -- no writer ever appears and no
        # blocking read runs; the generous timeout only converts a
        # regression hang into a failure instead of wedging the suite.
        self.assertIsNotNone(
            shutil.which("mkfifo"),
            "real mkfifo required: the FIFO fixture plants one")
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        hook = self.write_hook(
            'for f in "$1"/spec/pkcs11-check/'
            'baseline-fast-*-openssl-memory.json; do '
            'rm -f "$f" && mkfifo "$f"; done\n',
            name="midrun-hook-checker-fifo")
        env = dict(fix["env"], HASKOKI_TEST_MIDRUN_HOOK=str(hook))
        try:
            proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                        fix["src"], env, timeout=300)
        except subprocess.TimeoutExpired:
            self.fail("controller hung on a FIFO checker baseline (launch)")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["checker_pin"], fix["c2"])
        baselines = list((ev / "checkout" / "spec" / "pkcs11-check").glob(
            "baseline-fast-*-openssl-memory.json"))
        self.assertEqual(len(baselines), 1)
        self.assertTrue(stat.S_ISFIFO(os.stat(baselines[0]).st_mode))
        self.assertIn("mode=task",
                      (ev / "stub-classifier-log.txt").read_text())
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], True)
        self.assertEqual(final["mode"], "full")
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], "")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "full")
        self.assert_handoff_matches_final(ev)

    def test_symlink_baseline_escape_refused_full(self):
        # The allowlisted baseline re-pointed at EXTERNAL bytes: a symlink
        # named baseline-fast-<...>-openssl-memory.json committed at the
        # classified rev, pointing OUTSIDE the checkout at a json carrying
        # the BANKED pin. The sampler must reject the symlink (lstat check
        # before open): PRE resolves null and the run dispatches FULL even
        # though the always-task stub says task and every other gate holds
        # -- an external pin must never decide task eligibility.
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        external = self.fresh_path("external")
        external.mkdir()
        (external / "evil.json").write_text(json.dumps(
            {"schema_version": 1, "checker_pin": fix["c2"]}))
        specdir = fix["src"] / "spec" / "pkcs11-check"
        for path in specdir.glob("*.json"):
            path.unlink()
        (specdir / ("baseline-fast-%s-openssl-memory.json"
                    % fix["c2"])).symlink_to(external / "evil.json")
        head = self.commit_all(fix["src"], "baseline replaced by symlink")
        proc, nonce = self.run_bank(fix["bank"], head, fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], head, nonce)
        pre = self.read_json(ev / "pre-request.json")
        # The outsider's pin -- even though it EQUALS the banked pin -- is
        # not taken: the tree's baseline IS the pin, and a symlink is not
        # a baseline in the tree.
        self.assertEqual(json.loads((external / "evil.json").read_text())
                         ["checker_pin"], fix["c2"])
        self.assertIsNone(pre["checker_pin"])
        self.assertIn("symlink in baseline path", proc.stderr)
        baselines = list((ev / "checkout" / "spec" / "pkcs11-check").glob(
            "baseline-fast-*-openssl-memory.json"))
        self.assertEqual(len(baselines), 1)
        self.assertTrue(baselines[0].is_symlink())
        self.assert_task_verdict_forced_full(ev)

    def test_checker_pin_resolves_under_metacharacter_path(self):
        # A workspace path containing glob metacharacters: the sampler
        # anchors to the LITERAL checkout directory and pattern-matches
        # ONLY the basename, so the valid tracked baseline still resolves
        # and the run dispatches TASK (current inputs match the banked
        # receipt and the comparing classifier says task).
        fix = self.task_setup(outer_name="ws[dev]")
        self.assertIn("[dev]", str(fix["outer"]))
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertIn("[dev]", pre["checkout_dir"])
        self.assertEqual(pre["checker_pin"], fix["c2"])
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=task\n")
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], False)
        self.assertEqual(final["mode"], "task")
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], " <--task-mode>")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "task")
        self.assert_handoff_matches_final(ev)

    def test_replaced_parent_directory_refused_full(self):
        # A parent directory of the baseline re-pointed at EXTERNAL bytes:
        # spec/ (leg 1) or spec/pkcs11-check/ (leg 2) committed at the
        # classified rev as a symlink to an outside dir carrying a baseline
        # with the BANKED pin. The descriptor-anchored sampler refuses the
        # re-pointed path (null, never the outsider's pin) and the null
        # gate dispatches FULL with the always-task verdict preserved.
        # Leg 3 replaces the checkout parent mid-run (drift to a symlink):
        # the samples resolve null and the latch sets.
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        shadow = self.fresh_path("shadow")
        (shadow / "pkcs11-check").mkdir(parents=True)
        (shadow / "pkcs11-check"
         / ("baseline-fast-%s-openssl-memory.json"
            % fix["c2"])).write_text(json.dumps(
                {"schema_version": 1, "checker_pin": fix["c2"]}))
        shutil.rmtree(fix["src"] / "spec")
        (fix["src"] / "spec").symlink_to(shadow)
        head = self.commit_all(fix["src"], "spec re-pointed outside")
        proc, nonce = self.run_bank(fix["bank"], head, fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], head, nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertIsNone(pre["checker_pin"])
        self.assertIn("symlink in baseline path", proc.stderr)
        self.assertTrue((Path(pre["checkout_dir"]) / "spec").is_symlink())
        self.assert_task_verdict_forced_full(ev)

        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        shadow = self.fresh_path("shadow")
        shadow.mkdir()
        (shadow / ("baseline-fast-%s-openssl-memory.json"
                   % fix["c2"])).write_text(json.dumps(
                       {"schema_version": 1, "checker_pin": fix["c2"]}))
        shutil.rmtree(fix["src"] / "spec" / "pkcs11-check")
        (fix["src"] / "spec" / "pkcs11-check").symlink_to(shadow)
        head = self.commit_all(
            fix["src"], "pkcs11-check re-pointed outside")
        proc, nonce = self.run_bank(fix["bank"], head, fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], head, nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertIsNone(pre["checker_pin"])
        self.assertIn("symlink in baseline path", proc.stderr)
        self.assertTrue((Path(pre["checkout_dir"]) / "spec"
                         / "pkcs11-check").is_symlink())
        self.assert_task_verdict_forced_full(ev)

        # Leg 3: the hook swaps the CHECKOUT spec/ dir for a symlink to
        # outside bytes after PRE (both samples resolve null): the latch
        # sets and full executes (provisioning is unaffected -- it clones
        # into the checkout top level, not under spec/).
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        shadow = self.fresh_path("shadow")
        (shadow / "pkcs11-check").mkdir(parents=True)
        (shadow / "pkcs11-check"
         / ("baseline-fast-%s-openssl-memory.json"
            % fix["c2"])).write_text(json.dumps(
                {"schema_version": 1, "checker_pin": fix["c2"]}))
        hook = self.write_hook(
            'rm -rf "$1/spec" && ln -s "%s" "$1/spec"\n' % shadow,
            name="midrun-hook-spec-swap")
        ev = self.assert_changeback_still_full(fix, hook)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["checker_pin"], fix["c2"])
        self.assertTrue((Path(pre["checkout_dir"]) / "spec").is_symlink())

    def test_parent_replaced_during_lookup_keeps_original_pin(self):
        # A parent of the baseline replaced DURING the lookup (not before
        # it): the fault hook swaps <checkout>/spec (leg 1) or
        # <checkout>/spec/pkcs11-check (leg 2) for a REAL directory
        # carrying the SAME baseline filename with a DIFFERENT pin,
        # deterministically inside the sampler's listdir -- after the held
        # directory descriptors are acquired, before the basename is read.
        # The descriptor-anchored sampler reads through its held fds (the
        # ORIGINAL pin): never the swapped-in content, never a crash. The
        # later samples see the swapped tree, so the latch sets and full
        # dispatches with the task verdict preserved.
        # Sharpness: the path-based sampler follows the swap and resolves
        # the SWAPPED pin (this test fails against it -- proven by running
        # it with the sampler file at the pre-descriptor revision).
        for parent_rel in ("spec",
                           os.path.join("spec", "pkcs11-check")):
            with self.subTest(parent=parent_rel):
                fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
                evil_name = ("baseline-fast-%s-openssl-memory.json"
                             % fix["c2"])
                evil = self.fresh_path("evil-parent")
                target = evil / Path("spec/pkcs11-check").relative_to(
                    parent_rel) / evil_name
                target.parent.mkdir(parents=True)
                target.write_text(json.dumps(
                    {"schema_version": 1, "checker_pin": fix["c1"]}))
                flag = self.fresh_path("swap-armed")
                flag.write_text("armed\n")
                witness = self.fresh_path("swap-witness")
                env = dict(fix["env"], **self.install_baseline_fault(
                    "swap:%s:%s:%s:%s" % (parent_rel, evil, flag,
                                          witness)))
                proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                            fix["src"], env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)
                # The swap REALLY fired, inside PRE's lookup ...
                self.assertEqual(witness.read_text(),
                                 "swapped %s\n" % parent_rel)
                self.assertFalse(flag.exists())
                ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
                pre = self.read_json(ev / "pre-request.json")
                # ... and PRE still carries the ORIGINAL pin: the held fds
                # pinned the original tree (never the swapped-in bytes).
                self.assertEqual(pre["checker_pin"], fix["c2"])
                checkout = Path(pre["checkout_dir"])
                # The swapped tree persisted (the later samples saw it):
                # the live parent carries the swapped pin ...
                live = json.loads((checkout / "spec" / "pkcs11-check"
                                   / evil_name).read_text())
                self.assertEqual(live["checker_pin"], fix["c1"])
                # ... while the original sits aside with the original pin.
                parts = Path(parent_rel)
                orig = (checkout / parts.parent
                        / (parts.name + ".orig"))
                rest = Path("spec/pkcs11-check").relative_to(parent_rel)
                kept = json.loads((orig / rest / evil_name).read_text())
                self.assertEqual(kept["checker_pin"], fix["c2"])
                self.assertIn("mode=task", (ev / "stub-classifier-log.txt")
                              .read_text())
                final = self.read_json(ev / "run-request.json")
                self.assertIs(final["identity_changed"], True)
                self.assertEqual(final["mode"], "full")
                runner_log = self.parse_stub_log(
                    ev / "stub-runner-log.txt")
                self.assertEqual(runner_log["argv"], "")
                self.assertEqual(
                    (ev / "stub-executed.txt").read_text().strip(), "full")
                self.assert_handoff_matches_final(ev)
                # Provisioning ran at the PRE (original) pin.
                self.assertEqual(
                    self.git(checkout / "pkcs11-check", "rev-parse",
                             "HEAD", check=True).stdout.strip(), fix["c2"])

    def test_baseline_io_errors_resolve_unresolved_full(self):
        # An OSError (EIO) from ANY baseline-lookup I/O step -- listdir,
        # fstat, or read -- resolves UNRESOLVED (fail closed): PRE carries
        # null, the null gate dispatches FULL with the task verdict
        # preserved, the runner executes full, exit 0. The error NEVER
        # escapes as a traceback that kills the controller before FINAL.
        # (UNRESOLVED identity on either side forces full; never task mode
        # on unknown inputs.)
        for op in ("fail-listdir", "fail-fstat", "fail-read"):
            with self.subTest(op=op):
                fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
                env = dict(fix["env"],
                           **self.install_baseline_fault(op))
                proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                            fix["src"], env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertIn("unreadable baseline", proc.stderr)
                ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
                pre = self.read_json(ev / "pre-request.json")
                self.assertIsNone(pre["checker_pin"])
                self.assert_task_verdict_forced_full(ev)
                self.assert_handoff_matches_final(ev)

    def test_deeply_nested_baseline_resolves_unresolved_full(self):
        # A deeply nested baseline (nesting past the JSON parser's limit)
        # makes json.loads raise RecursionError: the sampler catches it as
        # UNRESOLVED (same handler as ValueError/AttributeError), so PRE
        # carries null, the null gate dispatches FULL with the task verdict
        # preserved, the runner executes full, exit 0. The error NEVER
        # escapes as a traceback that kills the controller (set -e) before
        # FINAL dispatch. (UNRESOLVED identity on either side forces full;
        # never task mode on unknown inputs.)
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        specdir = fix["src"] / "spec" / "pkcs11-check"
        for path in specdir.glob("*.json"):
            path.unlink()
        depth = 300000
        nested = "[" * depth + "]" * depth
        (specdir / ("baseline-fast-%s-openssl-memory.json"
                    % fix["c2"])).write_text('{"deep": %s}' % nested)
        head = self.commit_all(fix["src"], "deeply nested baseline")
        proc, nonce = self.run_bank(fix["bank"], head, fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertIn("unreadable baseline", proc.stderr)
        ev = self.evidence_dir(fix["outer"], head, nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertIsNone(pre["checker_pin"])
        self.assert_task_verdict_forced_full(ev)
        self.assert_handoff_matches_final(ev)

    def test_malformed_receipt_identity_bytes_force_full(self):
        # mode: full intact + an invalid UTF-8 byte in checker-pin:: the
        # controller parses MODE independently of the identity bytes (prev
        # stays selected) while the malformed identity resolves to
        # UNRESOLVED (full). FINAL is written, the runner runs full,
        # exit 0 -- never an abort before FINAL.
        fix = self.task_setup()
        store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
        gen = next(iter(store.glob("%s-*" % fix["parent"])))
        raw_lines = []
        for ln in (gen / "receipt.txt").read_text().splitlines():
            if ln.startswith("checker-pin:"):
                raw_lines.append(
                    b"checker-pin: \xff"
                    + ln[len("checker-pin: "):].encode("ascii"))
            else:
                raw_lines.append(ln.encode("ascii"))
        (gen / "receipt.txt").write_bytes(b"\n".join(raw_lines) + b"\n")
        blob = (gen / "receipt.txt").read_bytes()
        self.assertIn(b"\xff", blob)
        self.assertTrue(blob.startswith(b"mode: full\n"))
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertIsNotNone(pre["prev_receipt"])
        self.assertEqual(pre["prev_receipt"]["mode"], "full")
        self.assertEqual(pre["prev_receipt"]["rev"], fix["parent"])
        self.assertIn("mode=full reason=unresolved-checker",
                      (ev / "stub-classifier-log.txt").read_text())
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=full reason=unresolved-checker\n")
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], False)
        self.assertEqual(final["mode"], "full")
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], "")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "full")

    def test_mutation_during_classify_or_provision_detected(self):
        # The FINAL comparison runs AFTER classification and provisioning:
        # an input changed during either operation (past the old
        # pre-classify sampling point) is detected. The classifier still
        # runs (its verdict stays observable) but the latch forces full.
        mutating_classifier = (
            "#!/bin/sh\n# %s: mutating classifier.\n%s\n"
            "log=\"$(dirname \"$1\")/stub-classifier-log.txt\"\n"
            "printf 'saw=%%s\\n' \"$1\" > \"$log\"\n"
            "printf 'mode=task\\n' | tee -a \"$log\"\n")
        # Leg 1: proxy replacement DURING classification.
        fix = self.task_setup(classifier=None)
        self.write_stub(
            fix["src"] / "scripts" / "decide-mode.sh",
            mutating_classifier % (
                STUB_SENTINEL,
                "printf 'shim-v2' > \"$HASKOKI_PROXY_DIR/"
                "libpkcs11_proxy_ng_shim.so\""))
        fix["head"] = self.commit_all(
            fix["src"], "classified rev carries the classifier")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["proxy_pair_hash"],
                         self.pair_hash(b"shim-v1", b"proxy-v1"))
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=task\n")
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], True)
        self.assertEqual(final["mode"], "full")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "full")
        self.assert_handoff_matches_final(ev)
        # Leg 2: builder retag DURING classification.
        fix = self.task_setup(classifier=None)
        state = self.fresh_path("docker-state")
        state.mkdir()
        fix["env"] = dict(fix["env"],
                          HASKOKI_TEST_DOCKER_STATE_DIR=str(state))
        self.write_stub(
            fix["src"] / "scripts" / "decide-mode.sh",
            mutating_classifier % (
                STUB_SENTINEL,
                "printf '%%s' \"%s\" > \"$HASKOKI_TEST_DOCKER_STATE_DIR/"
                "toolchain_id\"" % ("sha256:" + "22" * 32)))
        fix["head"] = self.commit_all(
            fix["src"], "classified rev carries the classifier")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["toolchain_image_id"], fix["toolchain"])
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=task\n")
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], True)
        self.assertEqual(final["mode"], "full")
        self.assert_handoff_matches_final(ev)
        # Leg 3: proxy replacement DURING provisioning (a git wrapper
        # mutates the pair when the checker clone runs).
        real_git = shutil.which("git")
        self.assertTrue(real_git)
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        self.write_stub(
            bindir / "git",
            STUB_GIT_MUTATE_ON_CLONE.replace("@REAL_GIT@", real_git))
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual(
            (fix["pair"] / "libpkcs11_proxy_ng_shim.so").read_bytes(),
            b"shim-mutated-during-provision")
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], True)
        self.assertEqual(final["mode"], "full")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "full")
        self.assert_handoff_matches_final(ev)

    def test_no_verbatim_launch_overrides(self):
        # Launch-time resolution genuinely RE-RUNS: the shipped controller
        # reads NO verbatim HASKOKI_TEST_LAUNCH_* value. Fixtures drive
        # PRE-vs-launch differences through the mid-run input-mutation hook.
        self.assertNotIn("HASKOKI_TEST_LAUNCH_", BANK_RUN.read_text())
        # Behavioral: the removed names are IGNORED -- the latch stays
        # clear and the comparing stub's task verdict stands.
        fix = self.task_setup()
        env = dict(fix["env"],
                   HASKOKI_TEST_LAUNCH_CHECKER_PIN=fix["c1"],
                   HASKOKI_TEST_LAUNCH_PROXY_PAIR_HASH="0" * 64 + ":"
                   + "0" * 64,
                   HASKOKI_TEST_LAUNCH_TOOLCHAIN_IMAGE_ID="sha256:"
                   + "00" * 32)
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], False)
        self.assertEqual(final["mode"], "task")

    def test_no_verbatim_image_id_overrides(self):
        # Toolchain/lane identity is ALWAYS the Docker .Id, re-inspected
        # pre-launch (frozen): the shipped controller reads NO verbatim-ID
        # override. Fixtures stub `docker` on PATH instead; the
        # HASKOKI_TEST_DOCKER_*_ID vars are consumed ONLY by that stub.
        source = BANK_RUN.read_text()
        for var in ("HASKOKI_TOOLCHAIN_IMAGE_ID", "HASKOKI_LANE_IMAGE_ID",
                    "HASKOKI_TEST_DOCKER_"):
            self.assertNotIn(var, source)
        # Behavioral: the removed names are IGNORED -- PRE/final values
        # come from the docker inspection even when they are set.
        fix = self.task_setup()
        env = dict(fix["env"],
                   HASKOKI_TOOLCHAIN_IMAGE_ID="sha256:" + "99" * 32,
                   HASKOKI_LANE_IMAGE_ID="sha256:" + "98" * 32)
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        final = self.read_json(ev / "run-request.json")
        self.assertEqual(pre["toolchain_image_id"], fix["toolchain"])
        self.assertEqual(final["lane_image_id"], "sha256:" + "cc" * 32)

    def test_no_image_name_overrides(self):
        # The BUILDER (haskoki-dev:ghc-9.10.3) and LANE (ubuntu:26.04)
        # images are FROZEN: the shipped controller reads NO name
        # override. Fixtures drive variation through the stub docker's
        # served IDs.
        source = BANK_RUN.read_text()
        for var in ("HASKOKI_TOOLCHAIN_IMAGE", "HASKOKI_LANE_IMAGE"):
            self.assertNotIn(var, source)
        # Behavioral: the removed names are IGNORED -- PRE/final values
        # come from inspecting the frozen names even when they are set.
        fix = self.task_setup()
        env = dict(fix["env"],
                   HASKOKI_TOOLCHAIN_IMAGE="haskoki-test-no-such-image",
                   HASKOKI_LANE_IMAGE="decoy-lane:test")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        final = self.read_json(ev / "run-request.json")
        self.assertEqual(pre["toolchain_image_id"], fix["toolchain"])
        self.assertEqual(final["lane_image_id"], "sha256:" + "cc" * 32)

    def test_builder_reference_matches_lock_and_runner(self):
        # ONE effective builder reference: the controller's TOOLCHAIN_REF
        # equals the tracked toolchain.lock tag AND the real runner's
        # HASKOKI_IMAGE default. Lane inspection stays at ubuntu:26.04.
        lock_tag = None
        for line in (REPO / "toolchain.lock").read_text().splitlines():
            if line.startswith("tag = "):
                lock_tag = line[len("tag = "):]
        self.assertEqual(lock_tag, "haskoki-dev:ghc-9.10.3")
        run_gates = (REPO / "scripts" / "run-gates.sh").read_text()
        found = re.search(r'IMAGE="\$\{HASKOKI_IMAGE:-([^}]+)\}"',
                          run_gates)
        self.assertIsNotNone(found)
        self.assertEqual(found.group(1), lock_tag)
        bank = BANK_RUN.read_text()
        found = re.search(r'^TOOLCHAIN_REF="([^"]+)"$', bank, re.M)
        self.assertIsNotNone(found)
        self.assertEqual(found.group(1), lock_tag)
        # The unpinned bare name inspects/hands off nowhere ...
        self.assertNotIn('resolve_image_id "haskoki-dev"', bank)
        self.assertNotIn('HASKOKI_IMAGE="haskoki-dev"', bank)
        # ... and the lane still inspects its own frozen tag.
        self.assertIn('resolve_image_id "ubuntu:26.04"', bank)

    def test_builder_handoff_uses_resolved_id(self):
        # Resolved: the runner receives the inspected .Id (immutable, so
        # a post-check retag cannot reach the run).
        fix = self.task_setup()
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["HASKOKI_IMAGE"], fix["toolchain"])
        # Unresolvable: the pinned tag itself is handed through (the
        # runner's default behavior; the run is full regardless).
        fix = self.task_setup()
        env = dict(fix["env"], HASKOKI_TEST_DOCKER_TOOLCHAIN_ID="")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertIsNone(
            self.read_json(ev / "pre-request.json")["toolchain_image_id"])
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["HASKOKI_IMAGE"],
                         "haskoki-dev:ghc-9.10.3")
        # A caller-supplied HASKOKI_IMAGE never reselects inspection:
        # the pinned tag is inspected and its .Id handed off.
        fix = self.task_setup()
        env = dict(fix["env"], HASKOKI_IMAGE="haskoki-dev:evil")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["toolchain_image_id"], fix["toolchain"])
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["HASKOKI_IMAGE"], fix["toolchain"])
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "task")

    def test_malformed_image_id_resolves_null(self):
        # Inspection must succeed AND print a valid .Id
        # (sha256:<64hex>); malformed output resolves to null.
        bad_ids = ["not-an-id", "sha256:xyz",
                   "sha256:" + "gg" * 32, "sha256:" + "11" * 31,
                   "SHA256:" + "11" * 32]
        for bad in bad_ids:
            with self.subTest(served=bad):
                fix = self.task_setup()
                env = dict(fix["env"],
                           HASKOKI_TEST_DOCKER_TOOLCHAIN_ID=bad)
                proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                            fix["src"], env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
                pre = self.read_json(ev / "pre-request.json")
                self.assertIsNone(pre["toolchain_image_id"])
                self.assertEqual(
                    self.read_json(ev / "run-request.json")["mode"], "full")
                self.assertIn("mode=full reason=unresolved-toolchain",
                              (ev / "stub-classifier-log.txt").read_text())
        # A malformed LANE inspection likewise records null (the lane ID
        # is evidence only, so the matched run still executes task).
        for bad in bad_ids:
            with self.subTest(served=bad):
                fix = self.task_setup()
                env = dict(fix["env"],
                           HASKOKI_TEST_DOCKER_LANE_ID=bad)
                proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                            fix["src"], env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
                final = self.read_json(ev / "run-request.json")
                self.assertIsNone(final["lane_image_id"])
                self.assertEqual(final["mode"], "task")

    # -- fresh checkout + hermeticity -----------------------------------------

    def test_fresh_checkout_both_git_settings(self):
        fix = self.task_setup()
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        checkout = Path(pre["checkout_dir"])
        self.assertEqual(checkout, ev / "checkout")
        self.assertEqual(
            self.git(checkout, "rev-parse", "HEAD",
                     check=True).stdout.strip(), fix["head"])
        self.assertEqual(
            self.git(checkout, "rev-parse", "--show-toplevel",
                     check=True).stdout.strip(),
            os.path.realpath(checkout))
        # Tracked tree clean at the classified rev ...
        self.assertEqual(
            self.git(checkout, "status", "--porcelain",
                     "--untracked-files=no",
                     check=True).stdout.strip(), "")
        # ... and no untracked strays other than the provisioned checker.
        untracked = self.git(
            checkout, "status", "--porcelain", "--untracked-files=all",
            check=True).stdout.strip().splitlines()
        untracked = [ln for ln in untracked if ln.strip()]
        self.assertEqual(untracked, ["?? pkcs11-check/"])
        # Separate isolation case: dirt in the SOURCE (tracked mod,
        # untracked, hidden-untracked, ignored) never reaches the fresh
        # checkout, which still classifies the pristine HEAD bytes.
        (fix["src"] / "app.txt").write_text("dirty tracked change\n")
        (fix["src"] / "scratch.txt").write_text("untracked\n")
        self.git(fix["src"], "config", "status.showUntrackedFiles", "no",
                 check=True)
        (fix["src"] / "secret.bin").write_bytes(b"hidden input")
        (fix["src"] / ".gitignore").write_text("local.cfg\n")
        (fix["src"] / "local.cfg").write_text("ignored\n")
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        checkout = Path(self.read_json(ev / "pre-request.json")
                        ["checkout_dir"])
        self.assertEqual((checkout / "app.txt").read_text(), "v2\n")
        for stray in ("scratch.txt", "secret.bin", "local.cfg",
                      ".gitignore"):
            self.assertFalse((checkout / stray).exists(), stray)
        untracked = self.git(
            checkout, "status", "--porcelain", "--untracked-files=all",
            check=True).stdout.strip().splitlines()
        untracked = [ln for ln in untracked if ln.strip()]
        self.assertEqual(untracked, ["?? pkcs11-check/"])

    def direct_setup(self):
        """Dev checkout running the REAL direct runner entry point with NO
        arguments and the REAL release-evidence dispatcher (a byte-identical
        copy of the shipped scripts/release-evidence.sh over a byte-identical
        copy of the shipped driver inventory): only the expensive LEAVES
        are stubbed (docker on PATH, always shadowing any real daemon; the
        funnel check; every inventoried driver script -- the install leg as
        a call-logged exit-0, the demo leg as a canned-evidence smart stub
        satisfying the dispatcher's own join checks, the rest as plain
        exit-0 since the docker stub absorbs their wave units). The static
        region is stubbed per parsed invocation as before (cannot drift).
        Planted build inputs (dist-newstyle artifacts, haskoki.cabal
        version, bundle tree) satisfy the dispatcher's verified
        prerequisites. The bank controller is never involved (no bank-run,
        no checkout, no store).
        """
        parity = load_parity()
        region = parity.parse_local_region(
            (REPO / "scripts" / "run-gates.sh").read_text())
        self.assertTrue(region)
        with open(REPO / "scripts" / "driver-inventory.json") as handle:
            drivers = [entry["name"]
                       for entry in json.load(handle)["drivers"]]
        self.assertTrue(drivers)
        dev = self.fresh_path("dev")
        dev.mkdir()
        self.git(dev, "-c", "init.defaultBranch=main", "init", "-q",
                 check=True)
        (dev / "app.txt").write_text("v1\n")
        (dev / "scripts").mkdir()
        for real in ("scripts/run-gates.sh", "scripts/cabal-jobs.sh",
                     "scripts/gate-concurrency.sh",
                     "scripts/release-evidence.sh",
                     "scripts/driver-inventory.json"):
            copied = dev / real
            copied.write_bytes((REPO / real).read_bytes())
            self.assertEqual(copied.read_bytes(), (REPO / real).read_bytes())
        call_log = self.fresh_path("call-log.txt")
        for script, _argv in region:
            stub = dev / script
            stub.parent.mkdir(parents=True, exist_ok=True)
            if script.endswith(".py"):
                stub.write_text(
                    "#!/usr/bin/env python3\n# %s: leaf stub.\n"
                    "import os\nopen(os.environ[\"T0_CALL_LOG\"], \"a\")"
                    ".write(%r + \"\\n\")\n" % (STUB_SENTINEL, script))
            else:
                self.assertTrue(script.endswith(".sh"), script)
                stub.write_text(
                    "#!/bin/sh\n# %s: leaf stub.\n"
                    "printf '%%s\\n' %s >> \"$T0_CALL_LOG\"\n"
                    % (STUB_SENTINEL, shlex.quote(script)))
        # The funnel check (host-side, needs the built tests): log, succeed.
        stub = dev / "scripts/check-funnel-cwd.sh"
        stub.write_text(
            "#!/bin/sh\n# %s: full-path leaf stub.\n"
            "printf '%%s\\n' %s >> \"$T0_CALL_LOG\"\n"
            % (STUB_SENTINEL, shlex.quote("scripts/check-funnel-cwd.sh")))
        # Every inventoried driver (parsed from the shipped inventory, so
        # the set cannot drift from the dispatcher's own source of truth).
        # A file already stubbed above (the region's call-logging
        # test-client-journeys.sh, a qualification driver the dispatcher
        # never executes) is left in place.
        for name in drivers:
            stub = dev / "scripts" / name
            if stub.exists():
                continue
            if name == "test-release-install.sh":
                stub.write_text(
                    "#!/bin/sh\n# %s: install-leg stub.\n"
                    "printf '%%s\\n' %s >> \"$T0_CALL_LOG\"\n"
                    % (STUB_SENTINEL,
                       shlex.quote("scripts/test-release-install.sh")))
            elif name == "test-demo-image.sh":
                stub.write_text(STUB_DEMO_IMAGE.replace(
                    "@DEMO_ID@", DEMO_FIXED_IMAGE_ID))
                self.assertIn(STUB_SENTINEL, stub.read_text())
            else:
                stub.write_text(
                    "#!/bin/sh\n# %s: %s driver stub (fixture only; "
                    "the docker stub absorbs its wave unit).\n"
                    "exit 0\n" % (STUB_SENTINEL, name))
        # The dispatched set on disk is EXACTLY the inventory (the
        # dispatcher's drift check fails otherwise, loud).
        on_disk = sorted(path.name
                         for path in (dev / "scripts").glob("test-*.sh"))
        self.assertEqual(on_disk, sorted(drivers))
        # Planted build inputs the dispatcher verifies (fakes: nothing
        # here ever executes them; the docker stub absorbs every launch).
        (dev / "dist-newstyle" / "build"
         / "libhaskoki.so").parent.mkdir(parents=True, exist_ok=True)
        (dev / "dist-newstyle" / "build"
         / "libhaskoki.so").write_bytes(b"fake module\n")
        (dev / "dist-newstyle" / "build" / "haskoki-client"
         / "haskoki-client").parent.mkdir(parents=True, exist_ok=True)
        (dev / "dist-newstyle" / "build" / "haskoki-client"
         / "haskoki-client").write_bytes(b"fake client\n")
        (dev / "dist-newstyle" / "build"
         / "lifecycle-probe").write_bytes(b"fake probe\n")
        (dev / "haskoki.cabal").write_text(
            "cabal-version: 2.4\nname: haskoki\nversion: 0.0.0\n")
        bundle = dev / "dist-release" / "haskoki-0.0.0" / "lib"
        bundle.mkdir(parents=True, exist_ok=True)
        (bundle / "libhaskoki.so").write_bytes(b"fake bundle\n")
        self.commit_all(dev, "dev checkout with runner")
        self.assertIsNotNone(shutil.which("bash"),
                             "bash required: the direct runner needs it")
        self.assertIsNotNone(
            shutil.which("timeout"),
            "real timeout required: the full path executes docker through it")
        self.assertIsNotNone(
            shutil.which("setsid"),
            "real setsid required: the dispatcher guards every unit with it")
        self.assertIsNotNone(
            shutil.which("sha256sum"),
            "real sha256sum required: the dispatcher rehashes evidence")
        self.assertIsNotNone(
            shutil.which("tar"),
            "real tar required: the dispatcher stages the install bundle")
        bindir = self.fresh_path("stubbin")
        bindir.mkdir()
        for tool in ("python3", "git", "openssl", "cc", "nm", "strip"):
            if shutil.which(tool) is None:
                stub = bindir / tool
                stub.write_text("#!/bin/sh\nexit 0\n")
                stub.chmod(0o755)
        # docker is ALWAYS stubbed (shadowing any real daemon): every
        # invocation is logged; identity probes answer the fixed id and
        # launches echo their argv (the dispatcher's join input).
        docker_log = self.fresh_path("docker-log.txt")
        docker_stub = bindir / "docker"
        docker_stub.write_text(STUB_DIRECT_DOCKER.replace(
            "@TOOLCHAIN_ID@", DIRECT_FIXED_IMAGE_ID))
        self.assertIn(STUB_SENTINEL, docker_stub.read_text())
        docker_stub.chmod(0o755)
        outer = self.make_outer(name="ws-direct")
        env = dict(self.env_base,
                   PATH=str(bindir) + os.pathsep
                   + self.env_base.get("PATH", ""),
                   T0_CALL_LOG=str(call_log),
                   T0_DOCKER_LOG=str(docker_log),
                   HASKOKI_MAX_SLOTS="64")
        self.assertNotIn("HASKOKI_REQUIRE_CLEAN_TREE", env)
        return {"dev": dev, "outer": outer, "env": env,
                "call_log": call_log, "docker_log": docker_log,
                "region": region, "drivers": drivers}

    def run_direct(self, dev, env):
        return subprocess.run(
            ["bash", "scripts/run-gates.sh"],
            cwd=str(dev), env=env, capture_output=True, text=True)

    def assert_no_bankable_evidence(self, fix):
        evidence = fix["outer"] / "ws" / "evidence"
        self.assertFalse((evidence / "bank-receipts").exists())
        self.assertFalse((evidence / "bank-runs").exists())
        self.assertFalse((fix["dev"] / "run-request.json").exists())
        self.assertFalse((fix["dev"] / "receipt.txt").exists())
        self.assertEqual(list(fix["dev"].rglob("run-request.json")), [])
        self.assertEqual(list(fix["dev"].rglob("receipt.txt")), [])

    def assert_static_region_first(self, fix):
        """The static region executed first, in order (a prefix of the
        call log; the full-path extras follow)."""
        calls = fix["call_log"].read_text().splitlines()
        want = [script for script, _ in fix["region"]]
        self.assertEqual(calls[:len(want)], want)

    def assert_full_run_witnessed(self, fix, proc):
        """Past the --static-only exit: the forced container build + the
        full test ran via docker, the funnel check ran, and the REAL
        release-evidence dispatcher ran (byte-identical copy, asserted in
        setup) with only its expensive leaves stubbed. The dispatcher
        really dispatched FULL-ONLY checks: the host install leg EXECUTED
        (its stub ran) and a wave container driver from the brief's
        FULL-ONLY set launched; the manifest records both PASS. Choices
        grounded in TestMatrixRow0.FULL_ONLY_KEYS (the brief's literal) --
        the design coverage map (EXIT + PRE-MERGE) lists both the
        race/threaded drivers and release install as local-full members.
        The container command receives `all` as the EXACT Cabal target:
        some stubbed `docker run` call's recorded argv vector
        resolves to an EFFECTIVE container command (after its
        image AND any `--entrypoint` override, which EXECUTES in
        place of the command's first word) whose EXECUTABLE is
        Cabal running `test` with targets exactly [`all`]
        (token-equal, not substring -- `cabal test alligator`
        never satisfies this -- and executable-exact, not a word
        anywhere -- `... IMAGE echo cabal test all ...` and
        `... --entrypoint /bin/echo IMAGE cabal test all ...`
        never satisfy this either). The run completed."""
        docker_calls = fix["docker_log"].read_text()
        self.assertIn("cabal build", docker_calls)
        vectors = TestMatrixRow0.docker_argvs(docker_calls)
        self.assertTrue(vectors)
        test_targets = [
            targets for argv in vectors
            for targets, _ in
            TestMatrixRow0.cabal_test_targets_in_docker_args(argv)]
        self.assertIn(["all"], test_targets)
        calls = fix["call_log"].read_text().splitlines()
        self.assertEqual(calls.count("scripts/check-funnel-cwd.sh"), 1)
        self.assertIn("test-release-install.sh",
                      TestMatrixRow0.FULL_ONLY_KEYS)
        self.assertIn("test-crypto-routed.sh", TestMatrixRow0.FULL_ONLY_KEYS)
        self.assertEqual(calls.count("scripts/test-release-install.sh"), 1)
        self.assertIn("scripts/test-crypto-routed.sh", docker_calls)
        for phase in ("build", "contracts", "full", "compare"):
            self.assertEqual(
                calls.count("scripts/test-demo-image.sh %s" % phase), 1,
                phase)
        manifests = list(fix["dev"].glob(
            "dist-release-evidence/*/MANIFEST.txt"))
        self.assertEqual(len(manifests), 1)
        manifest = manifests[0].read_text()
        self.assertIn("release evidence manifest", manifest)
        self.assertIn("test-release-install.sh PASS", manifest)
        self.assertIn("test-crypto-routed.sh PASS", manifest)
        self.assertIn("miss: 0", manifest)
        self.assertIn("GATES: all passing", proc.stdout)
        self.assertNotIn("NOT a full pass", proc.stdout)

    def test_clean_inplace_run_advisory_only(self):
        fix = self.direct_setup()
        proc = self.run_direct(fix["dev"], fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        # The REAL no-arg entry point drove the whole static region in
        # place, then ran PAST it through build and release evidence ...
        self.assert_static_region_first(fix)
        self.assert_full_run_witnessed(fix, proc)
        # ... advisory: clean, so no dev-only warning, and nothing
        # bankable was produced anywhere.
        self.assertNotIn("results are dev-only", proc.stdout)
        self.assert_no_bankable_evidence(fix)

    def test_dirty_inplace_run_advisory_only(self):
        fix = self.direct_setup()
        (fix["dev"] / "app.txt").write_text("dirty tracked change\n")
        proc = self.run_direct(fix["dev"], fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assert_static_region_first(fix)
        self.assert_full_run_witnessed(fix, proc)
        self.assertIn("results are dev-only", proc.stdout)
        self.assert_no_bankable_evidence(fix)

    def test_hidden_untracked_input_forces_full(self):
        # In-worktree runs cannot prove cleanliness: the hidden input is
        # invisible to status-based checks (demonstrated below), so the
        # conservative fallback is the FULL direct run -- everything
        # executes, yet the run stays advisory and nothing bankable is
        # produced.
        fix = self.direct_setup()
        self.git(fix["dev"], "config", "status.showUntrackedFiles", "no",
                 check=True)
        (fix["dev"] / "secret.bin").write_bytes(b"hidden input")
        status = self.git(fix["dev"], "status", "--porcelain",
                          check=True).stdout
        self.assertNotIn("secret.bin", status)
        proc = self.run_direct(fix["dev"], fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assert_static_region_first(fix)
        self.assert_full_run_witnessed(fix, proc)
        # The concealed input fires no warning (it is invisible), which is
        # exactly why the completed run still banks nothing.
        self.assertNotIn("results are dev-only", proc.stdout)
        self.assert_no_bankable_evidence(fix)

    def test_ignored_consumed_input_never_bankable(self):
        ignored = ["cabal.project.local", "cabal.project.local.foo",
                   ".pkcs11-check-isolation-state.json",
                   ".pkcs11-check-isolation-policy.json",
                   "report-records/locks"]
        fix = self.direct_setup()
        (fix["dev"] / ".gitignore").write_text(
            "cabal.project.local*\n.pkcs11-check-isolation-*.json\n"
            "report-records/\n")
        for rel in ignored:
            target = fix["dev"] / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("mutable\n")
            self.assertEqual(
                self.git(fix["dev"], "check-ignore", "-q", rel).returncode,
                0, rel)
        # The ignored inputs sit in the run's own tree, yet the completed
        # full direct run stays advisory and the dev checkout never banks
        # anything.
        proc = self.run_direct(fix["dev"], fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assert_static_region_first(fix)
        self.assert_full_run_witnessed(fix, proc)
        self.assertNotIn("results are dev-only", proc.stdout)
        self.assert_no_bankable_evidence(fix)

    def test_direct_witness_rejects_alligator_target(self):
        # The executed `cabal test all` replaced by `cabal test
        # alligator` in the fixture runner copy: the stubbed run
        # still exits 0 (the docker stub succeeds regardless), the
        # OLD substring check still passes (the joined log line
        # contains `cabal test all` as a substring of `cabal test
        # alligator`), but the argv-exact witness fails -- the
        # recorded container command carries [`alligator`], never
        # [`all`].
        fix = self.direct_setup()
        runner = fix["dev"] / "scripts" / "run-gates.sh"
        text = runner.read_text()
        self.assertIn("cabal test all", text)
        runner.write_text(text.replace("cabal test all",
                                       "cabal test alligator"))
        proc = self.run_direct(fix["dev"], fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        docker_calls = fix["docker_log"].read_text()
        self.assertIn("cabal test all", docker_calls)
        vectors = TestMatrixRow0.docker_argvs(docker_calls)
        self.assertTrue(vectors)
        test_targets = [
            targets for argv in vectors
            for targets, _ in
            TestMatrixRow0.cabal_test_targets_in_docker_args(argv)]
        self.assertIn(["alligator"], test_targets)
        self.assertNotIn(["all"], test_targets)
        with self.assertRaises(AssertionError):
            self.assert_full_run_witnessed(fix, proc)

    def test_direct_witness_rejects_echo_command(self):
        # The executed `cabal test all` replaced by `echo cabal
        # test all` in the fixture runner copy's container command:
        # the stubbed run still exits 0 (the docker stub succeeds
        # regardless), the WORDS survive in the joined log (a
        # word-anywhere check still passes), but the recorded
        # container command's executable is `echo`, never Cabal, so
        # [`all`] never parses and the witness fails.
        fix = self.direct_setup()
        runner = fix["dev"] / "scripts" / "run-gates.sh"
        text = runner.read_text()
        self.assertIn("cabal test all", text)
        runner.write_text(text.replace("cabal test all",
                                       "echo cabal test all"))
        proc = self.run_direct(fix["dev"], fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        docker_calls = fix["docker_log"].read_text()
        self.assertIn("cabal test all", docker_calls)
        vectors = TestMatrixRow0.docker_argvs(docker_calls)
        self.assertTrue(vectors)
        # Non-vacuous: a recorded `run` vector DOES carry the echo
        # container command with the suite words behind it.
        self.assertTrue(any(
            vec[:1] == ["run"] and "echo" in vec and "cabal" in vec
            for vec in vectors))
        test_targets = [
            targets for argv in vectors
            for targets, _ in
            TestMatrixRow0.cabal_test_targets_in_docker_args(argv)]
        self.assertNotIn(["all"], test_targets)
        with self.assertRaises(AssertionError):
            self.assert_full_run_witnessed(fix, proc)

    def test_direct_witness_rejects_entrypoint_override(self):
        # An `--entrypoint=/bin/echo` override ADDED to the
        # whole-suite `docker run` in the fixture runner copy
        # (`=`-attached form -- the matrix mutant pins the
        # separate form): the stubbed run still exits 0 (the
        # docker stub succeeds regardless), the WORDS survive in
        # the joined log (an entrypoint-blind check still
        # passes), but the container EXECUTES the echo entrypoint
        # with `cabal test all` as its arguments (probed), so
        # [`all`] never parses and the witness fails.
        fix = self.direct_setup()
        runner = fix["dev"] / "scripts" / "run-gates.sh"
        text = runner.read_text()
        suite_run = '"$IMAGE" cabal test all'
        self.assertEqual(text.count(suite_run), 1)
        runner.write_text(text.replace(
            suite_run,
            '--entrypoint=/bin/echo "$IMAGE" cabal test all'))
        proc = self.run_direct(fix["dev"], fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        docker_calls = fix["docker_log"].read_text()
        self.assertIn("cabal test all", docker_calls)
        vectors = TestMatrixRow0.docker_argvs(docker_calls)
        self.assertTrue(vectors)
        # Non-vacuous: a recorded `run` vector DOES carry the
        # entrypoint override with the suite words behind the
        # image.
        self.assertTrue(any(
            vec[:1] == ["run"] and "--entrypoint=/bin/echo" in vec
            and "cabal" in vec
            for vec in vectors))
        test_targets = [
            targets for argv in vectors
            for targets, _ in
            TestMatrixRow0.cabal_test_targets_in_docker_args(argv)]
        self.assertNotIn(["all"], test_targets)
        with self.assertRaises(AssertionError):
            self.assert_full_run_witnessed(fix, proc)

    def test_direct_witness_rejects_dry_run(self):
        # A `--dry-run` flag ADDED to the executed `cabal test
        # all` in the fixture runner copy: the stubbed run still
        # exits 0 (the docker stub succeeds regardless), the WORDS
        # survive in the joined log (a flag-blind check still
        # passes), but Cabal only prints its plan instead of
        # running the suites, so [`all`] never parses (the
        # shared routine refuses execution-suppressing flags)
        # and the witness fails.
        fix = self.direct_setup()
        runner = fix["dev"] / "scripts" / "run-gates.sh"
        text = runner.read_text()
        self.assertIn("cabal test all", text)
        runner.write_text(text.replace("cabal test all",
                                       "cabal test all --dry-run"))
        proc = self.run_direct(fix["dev"], fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        docker_calls = fix["docker_log"].read_text()
        self.assertIn("cabal test all", docker_calls)
        vectors = TestMatrixRow0.docker_argvs(docker_calls)
        self.assertTrue(vectors)
        # Non-vacuous: a recorded `run` vector DOES carry the
        # planned container command behind the image.
        self.assertTrue(any(
            vec[:1] == ["run"] and "cabal" in vec
            and "--dry-run" in vec and "all" in vec
            for vec in vectors))
        test_targets = [
            targets for argv in vectors
            for targets, _ in
            TestMatrixRow0.cabal_test_targets_in_docker_args(argv)]
        self.assertNotIn(["all"], test_targets)
        with self.assertRaises(AssertionError):
            self.assert_full_run_witnessed(fix, proc)

    def test_direct_witness_rejects_test_wrapper(self):
        # A `--test-wrapper=/bin/true` flag ADDED to the executed
        # `cabal test all` in the fixture runner copy: the stubbed
        # run still exits 0 (the docker stub succeeds regardless),
        # the WORDS survive in the joined log (a flag-blind check
        # still passes), but Cabal hands the test executable to
        # the wrapper instead of running it, so [`all`] never
        # parses (the shared routine refuses
        # execution-redirecting flags) and the witness fails.
        fix = self.direct_setup()
        runner = fix["dev"] / "scripts" / "run-gates.sh"
        text = runner.read_text()
        self.assertIn("cabal test all", text)
        runner.write_text(text.replace(
            "cabal test all", "cabal test all --test-wrapper=/bin/true"))
        proc = self.run_direct(fix["dev"], fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        docker_calls = fix["docker_log"].read_text()
        self.assertIn("cabal test all", docker_calls)
        vectors = TestMatrixRow0.docker_argvs(docker_calls)
        self.assertTrue(vectors)
        # Non-vacuous: a recorded `run` vector DOES carry the
        # wrapped container command behind the image.
        self.assertTrue(any(
            vec[:1] == ["run"] and "cabal" in vec
            and "--test-wrapper=/bin/true" in vec and "all" in vec
            for vec in vectors))
        test_targets = [
            targets for argv in vectors
            for targets, _ in
            TestMatrixRow0.cabal_test_targets_in_docker_args(argv)]
        self.assertNotIn(["all"], test_targets)
        with self.assertRaises(AssertionError):
            self.assert_full_run_witnessed(fix, proc)

    # -- classifier -----------------------------------------------------------

    def test_no_classifier_always_full(self):
        fix = self.task_setup(classifier=None)
        self.assertFalse((fix["src"] / "scripts" / "decide-mode.sh").exists())
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=full reason=classifier-error\n")
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], "")

    def test_classifier_resolved_from_classified_checkout(self):
        # The controller invokes decide-mode.sh FROM THE CLASSIFIED
        # CHECKOUT: a divergent caller-tree copy cannot affect the verdict.
        # Leg 1: checkout says task (committed), caller says full
        # (uncommitted overwrite) -> the verdict follows the checkout.
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        self.write_stub(fix["src"] / "scripts" / "decide-mode.sh",
                        STUB_CLASSIFIER_DIVERGENT)
        self.assertIn("caller-divergent",
                      (fix["src"] / "scripts" / "decide-mode.sh")
                      .read_text())
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=task\n")
        self.assertNotIn("caller-divergent",
                         (ev / "stub-classifier-log.txt").read_text())
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "task")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "task")
        # Leg 2 (reversed): checkout says full (committed), caller says
        # task (uncommitted overwrite) -> full, with the checkout copy's
        # marker reason proving which copy executed.
        fix = self.task_setup(classifier=STUB_CLASSIFIER_DIVERGENT)
        self.write_stub(fix["src"] / "scripts" / "decide-mode.sh",
                        STUB_CLASSIFIER_TASK)
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=full reason=caller-divergent\n")
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")

    def test_classifier_stdout_grammar_exact(self):
        error = "mode=full reason=classifier-error\n"
        bodies = {
            # (body, FINAL mode, task flag, preserved effective verdict)
            "task": ("printf '%s\\n' 'mode=task'", "task", True,
                     "mode=task\n"),
            "full-with-reason": (
                "printf '%s\\n' 'mode=full reason=no-previous'",
                "full", False, "mode=full reason=no-previous\n"),
            "task-with-reason": (
                "printf '%s\\n' 'mode=task reason=x1-y2'", "task", True,
                "mode=task reason=x1-y2\n"),
            "garbage": ("printf '%s\\n' 'hello'", "full", False, error),
            "bad-mode": ("printf '%s\\n' 'mode=maybe'", "full", False,
                         error),
            "reason-with-space": (
                "printf '%s\\n' 'mode=task reason=has space'", "full", False,
                error),
            "reason-uppercase": (
                "printf '%s\\n' 'mode=task reason=UPPER'", "full", False,
                error),
            "empty": ("printf '%s' ''", "full", False, error),
            "two-lines": (
                "printf '%s\\n' 'mode=task'; printf '%s\\n' 'mode=task'",
                "full", False, error),
            "nonzero": (
                "printf '%s\\n' 'mode=task'; exit 3", "full", False, error),
            # Newline-exact legs (binding grammar): the shape without the
            # trailing newline -- or with an extra one -- is garbage.
            "missing-newline": (
                "printf '%s' 'mode=task'", "full", False, error),
            "missing-newline-reason": (
                "printf '%s' 'mode=task reason=x1'", "full", False, error),
            "extra-newline": (
                "printf 'mode=task\\n\\n'", "full", False, error),
        }
        for name, (body, want_mode, want_flag,
                   want_verdict) in bodies.items():
            with self.subTest(name=name):
                fix = self.task_setup(classifier=None)
                stub = ("#!/bin/sh\n# %s\nlog=\"$(dirname "
                        "\"$1\")/stub-classifier-log.txt\"\n"
                        "printf 'saw=%%s\\n' \"$1\" > \"$log\"\n%s\n"
                        % (STUB_SENTINEL, body))
                self.write_stub(fix["src"] / "scripts" / "decide-mode.sh",
                                stub)
                fix["head"] = self.commit_all(
                    fix["src"], "classified rev carries the classifier")
                proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                            fix["src"], fix["env"])
                self.assertEqual(proc.returncode, 0, proc.stderr)
                ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
                final = self.read_json(ev / "run-request.json")
                self.assertEqual(final["mode"], want_mode)
                self.assertEqual((ev / "classifier.verdict").read_text(),
                                 want_verdict)
                saw = [ln for ln in
                       (ev / "stub-classifier-log.txt").read_text()
                       .splitlines() if ln.startswith("saw=")][0]
                self.assertTrue(saw.endswith("/pre-request.json"))
                self.assertTrue(Path(saw[len("saw="):]).is_file())
                runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
                self.assertEqual(runner_log["argv"],
                                 " <--task-mode>" if want_flag else "")

    # -- end to end -----------------------------------------------------------

    def test_e2e_banking_invocation(self):
        fix = self.task_setup()
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        # Exact command -> pre-request (8 typed fields) ...
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(len(pre), 8)
        # ... -> stub classifier (saw the PRE path, said task) ...
        clf_log = (ev / "stub-classifier-log.txt").read_text()
        self.assertIn("pre-request.json", clf_log)
        self.assertIn("mode=task", clf_log)
        # ... -> frozen two-step runner invocation (env-carried, stub hook,
        # all three env inputs, NO positional args ever) ...
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], " <--task-mode>")
        self.assertEqual(runner_log["HASKOKI_EVIDENCE_DIR"], str(ev))
        # Execution runs the PRE inputs: the PRE-time proxy snapshot under
        # the evidence dir (never the mutable caller dir) plus the
        # PRE-resolved builder .Id (never the mutable tag).
        self.assertEqual(runner_log["HASKOKI_PROXY_DIR"],
                         str(ev / "proxy-pair"))
        snap = ev / "proxy-pair"
        self.assertEqual(
            sorted(p.name for p in snap.iterdir()),
            ["libpkcs11_proxy_ng_shim.so", "pkcs11-proxy-ng"])
        self.assertEqual(self.pair_hash(
            (snap / "libpkcs11_proxy_ng_shim.so").read_bytes(),
            (snap / "pkcs11-proxy-ng").read_bytes()),
            pre["proxy_pair_hash"])
        self.assertEqual(runner_log["HASKOKI_IMAGE"], fix["toolchain"])
        self.assertEqual(
            self.read_json(ev / "run-request.json")["mode"], "task")
        self.assert_handoff_matches_final(ev)
        # ... -> stub writer receipt.
        receipt = (ev / "receipt.txt").read_text()
        self.assertIn("mode: task", receipt.splitlines())
        # The frozen two-step shape is pinned in the shipped controller.
        source = BANK_RUN.read_text()
        self.assertIn(': "${HASKOKI_RUNNER_BIN:=scripts/run-gates.sh}"',
                      source)
        for token in ("HASKOKI_EVIDENCE_DIR=", "HASKOKI_PROXY_DIR=",
                      "HASKOKI_IMAGE=", 'bash "$HASKOKI_RUNNER_BIN"'):
            self.assertIn(token, source)

    def check_no_stub_leak(self, scripts_dir):
        """Durable stub isolation over a scripts tree: no shipped file
        there (save the suite file itself, which OWNS the fixtures)
        carries stub code -- regardless of which real scripts exist
        (stage 2's decide-mode.sh and later additions keep this passing as
        long as they are real)."""
        for path in sorted(Path(scripts_dir).iterdir()):
            if path.is_file() and path.name != Path(__file__).name:
                self.assertNotIn(STUB_SENTINEL,
                                 path.read_text(errors="replace"), path.name)

    def test_stubs_fixture_only(self):
        for stub in (STUB_CLASSIFIER_COMPARE, STUB_CLASSIFIER_TASK,
                     STUB_CLASSIFIER_DIVERGENT,
                     STUB_RUNNER, STUB_PROBE, STUB_DOCKER,
                     STUB_GIT_STATUS_FAIL, STUB_GIT_MUTATE_ON_CLONE,
                     STUB_MIDRUN_HEADER, STUB_DIRECT_DOCKER,
                     STUB_DEMO_IMAGE, STUB_BASELINE_SITECUSTOMIZE,
                     STUB_BYTES_PROBE, STUB_TREE_PROBE,
                     STUB_CHECKER_BYTES_PROBE):
            self.assertIn(STUB_SENTINEL, stub)
        # (Stage-0's "no decide-mode.sh" shape is snapshotted on fixture
        # data in test_task0_scripts_shape_snapshot, not pinned live --
        # stage 2 ships the real one, which must keep this passing.)
        self.check_no_stub_leak(SCRIPTS)
        # The runner default is the production runner, never a stub.
        self.assertIn(': "${HASKOKI_RUNNER_BIN:=scripts/run-gates.sh}"',
                      BANK_RUN.read_text())

    def test_task0_scripts_shape_snapshot(self):
        # SNAPSHOT (fixture data ONLY -- no live reads): the stage-0
        # scripts/ inventory, frozen. Stage 0 added bank-run.sh,
        # store-read.sh, actor-setup.sh, bootstrap-test-mirror.sh,
        # gate-modes-matrix.json, and this suite; decide-mode.sh did not
        # exist yet (stage 2 ships the real one). This pins the
        # HISTORICAL record (any edit to the frozen copy breaks it);
        # later stages change the LIVE tree, never this copy.
        frozen = TestMatrixRow0.FROZEN_TASK0_SCRIPTS
        self.assertEqual(len(frozen), 109)
        self.assertEqual(len(set(frozen)), 109)
        for name in ("bank-run.sh", "store-read.sh", "actor-setup.sh",
                     "bootstrap-test-mirror.sh", "gate-modes-matrix.json",
                     "test-gate-modes.py"):
            self.assertIn(name, frozen)
        self.assertNotIn("decide-mode.sh", frozen)

    def test_stubs_gate_accepts_real_scripts(self):
        # Durability proof (fixture): the SAME stub-isolation predicate
        # runs on a simulated stage-2-shaped tree -- the frozen stage-0
        # inventory plus a REAL decide-mode.sh (no stub code) -- and
        # passes. (The simulated suite file carries the sentinel, like
        # the live one, proving the self-exclusion is what keeps it
        # passing rather than the absence of real scripts.)
        sim = self.fresh_path("scripts-sim")
        sim.mkdir()
        for name in TestMatrixRow0.FROZEN_TASK0_SCRIPTS:
            content = ("# %s: simulated stage-2 tree file (no stub code).\n"
                       % name)
            if name == Path(__file__).name:
                content = "# %s\n" % STUB_SENTINEL + content
            (sim / name).write_text(content)
        decide = sim / "decide-mode.sh"
        decide.write_text(
            "#!/bin/sh\n"
            "# Simulated stage-2 real classifier (no stub code).\n"
            "printf 'mode=full reason=simulated\\n'\n")
        decide.chmod(0o755)
        self.check_no_stub_leak(sim)

    def test_prepare_checker_handoff(self):
        # Through the REAL bank-run.sh: clone at pin + clean + export
        # visible + absolute.
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source(dict(self.baseline_files(c1),
                                    **{"app.txt": "v1\n"}), name="src")
        head = self.git(src, "rev-parse", "HEAD",
                        check=True).stdout.strip()
        runner = self.write_stub(self.tmp / "stub-run.sh", STUB_RUNNER)
        pair = self.make_pairdir("pair", b"shim-v1", b"proxy-v1")
        env = self.standard_env(outer, runner, checker_remote, pair,
                                "sha256:" + "11" * 32)
        nonce = fresh_nonce()
        proc = subprocess.run(
            ["sh", str(BANK_RUN), "--rev", head, "--nonce", nonce],
            cwd=str(src), env={**self.env_base, **env}, capture_output=True,
            text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(outer, head, nonce)
        checkout = Path(self.read_json(ev / "pre-request.json")
                        ["checkout_dir"])
        provisioned = checkout / "pkcs11-check"
        self.assertEqual(
            self.git(provisioned, "rev-parse", "HEAD",
                     check=True).stdout.strip(), c1)
        self.assertEqual(
            self.git(provisioned, "status", "--porcelain",
                     check=True).stdout.strip(), "")
        # The export is visible to the runner and absolute.
        env_seen = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(env_seen["PKCS11_CHECK_DIR"], str(provisioned))
        self.assertTrue(os.path.isabs(env_seen["PKCS11_CHECK_DIR"]))

    def test_prepare_checker_clears_inherited_path_when_unresolved(self):
        # No baseline at the classified rev (null pin): nothing is
        # provisioned, and the caller's ambient PKCS11_CHECK_DIR is
        # cleared so the runner never sees a stale checker dir.
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source({"app.txt": "v1\n"}, name="src")
        head = self.git(src, "rev-parse", "HEAD",
                        check=True).stdout.strip()
        runner = self.write_stub(self.tmp / "stub-run.sh", STUB_RUNNER)
        pair = self.make_pairdir("pair", b"shim-v1", b"proxy-v1")
        env = self.standard_env(outer, runner, checker_remote, pair,
                                "sha256:" + "11" * 32)
        env["PKCS11_CHECK_DIR"] = "/stale/ambient-checker"
        nonce = fresh_nonce()
        proc = subprocess.run(
            ["sh", str(BANK_RUN), "--rev", head, "--nonce", nonce],
            cwd=str(src), env={**self.env_base, **env}, capture_output=True,
            text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(outer, head, nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertIsNone(pre["checker_pin"])
        self.assertFalse((Path(pre["checkout_dir"]) / "pkcs11-check").exists())
        env_seen = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(env_seen["PKCS11_CHECK_DIR"], "unset")

    def test_prepare_checker_status_failure_refuses(self):
        # The clean check requires the status query to SUCCEED with empty
        # output: a failed `git status` (empty stdout) refuses the run and
        # the runner never executes.
        real_git = shutil.which("git")
        self.assertTrue(real_git)
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source(dict(self.baseline_files(c1),
                                    **{"app.txt": "v1\n"}), name="src")
        head = self.git(src, "rev-parse", "HEAD",
                        check=True).stdout.strip()
        bank = self.install_bank(src)
        runner = self.write_stub(self.tmp / "stub-run.sh", STUB_RUNNER)
        pair = self.make_pairdir("pair", b"shim-v1", b"proxy-v1")
        env = self.standard_env(outer, runner, checker_remote, pair,
                                "sha256:" + "11" * 32)
        bindir = Path(env["PATH"].split(os.pathsep)[0])
        self.write_stub(
            bindir / "git",
            STUB_GIT_STATUS_FAIL.replace("@REAL_GIT@", real_git))
        proc, nonce = self.run_bank(bank, head, src, env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("checker status check failed", proc.stderr)
        ev = self.evidence_dir(outer, head, nonce)
        self.assertFalse((ev / "stub-runner-log.txt").exists())

    def test_no_banking_claims_before_task_4(self):
        # Interim full-mode evidence run WITHOUT admission: no classifier,
        # so the run is full, and the store is untouched.
        fix = self.task_setup(classifier=None)
        store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
        before = self.store_names(store)
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual(
            self.read_json(ev / "run-request.json")["mode"], "full")
        self.assertEqual(self.store_names(store), before)
        self.assertIn("no banking claims until the stage-4 verifier",
                      BANK_RUN.read_text())

    def test_bank_run_git_isolation(self):
        # Through the REAL bank-run.sh: printenv proves the GIT_CONFIG_*
        # assignments; the canary proves the inner /dev/null override; the
        # toplevel proves the fresh checkout. The canary lives in a FIXTURE
        # global-config file; the developer's real ~/.gitconfig is untouched.
        # The classified rev is the PARENT while the caller sits at the
        # child HEAD, so a runner leaking into the caller's tree is exposed;
        # plain `git rev-parse --show-toplevel` (no -C) must still return
        # the checkout dir.
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source(dict(self.baseline_files(c2),
                                    **{"app.txt": "v1\n"}), name="src")
        parent = self.git(src, "rev-parse", "HEAD",
                          check=True).stdout.strip()
        self.write_files(src, {"app.txt": "v2-caller-head\n"})
        caller_head = self.commit_all(src, "caller moves on")
        self.assertNotEqual(caller_head, parent)
        probe = self.write_stub(self.tmp / "stub-probe.sh", STUB_PROBE)
        pair = self.make_pairdir("pair", b"shim-v1", b"proxy-v1")
        canary_nonce = fresh_nonce()
        canary_config = self.tmp / "fixture-global-gitconfig"
        canary_config.write_text("[user]\n\tname = canary-%s\n"
                                 % canary_nonce)
        env = self.standard_env(outer, probe, checker_remote, pair,
                                "sha256:" + "11" * 32)
        env["GIT_CONFIG_GLOBAL"] = str(canary_config)
        nonce = fresh_nonce()
        proc = subprocess.run(
            ["sh", str(BANK_RUN), "--rev", parent, "--nonce", nonce],
            cwd=str(src), env={**self.env_base, **env}, capture_output=True,
            text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(outer, parent, nonce)
        probe_out = (ev / "stub-probe.txt").read_text()
        self.assertIn("GIT_CONFIG_NOSYSTEM=1", probe_out.splitlines())
        self.assertIn("GIT_CONFIG_GLOBAL=/dev/null", probe_out.splitlines())
        self.assertNotIn("canary-%s" % canary_nonce, probe_out)
        self.assertNotIn("canary-visible=yes", probe_out)
        self.assertRegex(probe_out, r"canary-exit=\d+")
        checkout = self.read_json(ev / "pre-request.json")["checkout_dir"]
        halves = probe_out.split("checkout_dir=")
        self.assertEqual(len(halves), 2)
        seen_checkout, _, seen_top = halves[1].partition("\n")
        seen_top = seen_top.splitlines()[0]
        self.assertEqual(os.path.realpath(seen_checkout),
                         os.path.realpath(checkout))
        self.assertEqual(os.path.realpath(seen_top),
                         os.path.realpath(checkout))
        # The runner's OWN working tree is the fresh checkout, not the
        # caller's tree: its cwd and its plain (no -C) toplevel query
        # both resolve to the checkout dir.
        sections = {}
        current = None
        for line in probe_out.splitlines():
            if line.startswith("--- ") and line.endswith(" ---"):
                current = line
                sections[current] = []
            elif current is not None:
                sections[current].append(line)
        self.assertEqual(
            os.path.realpath(sections["--- cwd ---"][0]),
            os.path.realpath(checkout))
        self.assertEqual(
            os.path.realpath(sections["--- plain-toplevel ---"][0]),
            os.path.realpath(checkout))

    def test_git_repo_selection_vars_scrubbed(self):
        # An inherited GIT_DIR/GIT_WORK_TREE pointing at a FOREIGN repo
        # must not defeat checkout isolation: source discovery still finds
        # the caller repo, the fresh checkout lands at the classified rev
        # (HEAD + toplevel verified inside the run, fail closed), and the
        # runner sees neither variable. Only this leg sets them (the
        # fixture scrub stays narrowed to it).
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source(dict(self.baseline_files(c2),
                                    **{"app.txt": "v1\n"}), name="src")
        head = self.git(src, "rev-parse", "HEAD",
                        check=True).stdout.strip()
        probe = self.write_stub(self.tmp / "stub-probe.sh", STUB_PROBE)
        pair = self.make_pairdir("pair", b"shim-v1", b"proxy-v1")
        env = self.standard_env(outer, probe, checker_remote, pair,
                                "sha256:" + "11" * 32)
        decoy = self.make_outer(name="ws-decoy")
        self.assertNotEqual(os.path.realpath(decoy),
                            os.path.realpath(src))
        env["GIT_DIR"] = str(decoy / ".git")
        env["GIT_WORK_TREE"] = str(decoy)
        nonce = fresh_nonce()
        proc = subprocess.run(
            ["sh", str(BANK_RUN), "--rev", head, "--nonce", nonce],
            cwd=str(src), env={**self.env_base, **env}, capture_output=True,
            text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(outer, head, nonce)
        probe_out = (ev / "stub-probe.txt").read_text()
        self.assertIn("repo-selection-vars=none", probe_out.splitlines())
        checkout = self.read_json(ev / "pre-request.json")["checkout_dir"]
        self.assertEqual(
            self.git(Path(checkout), "rev-parse", "HEAD",
                     check=True).stdout.strip(), head)
        sections = {}
        current = None
        for line in probe_out.splitlines():
            if line.startswith("--- ") and line.endswith(" ---"):
                current = line
                sections[current] = []
            elif current is not None:
                sections[current].append(line)
        self.assertEqual(
            os.path.realpath(sections["--- cwd ---"][0]),
            os.path.realpath(checkout))
        self.assertEqual(
            os.path.realpath(sections["--- plain-toplevel ---"][0]),
            os.path.realpath(checkout))

    def test_replace_ref_ignored_checkout_uses_original_rev(self):
        # A replacement ref swapping the classified rev's content:
        # refs/replace/<head> points at an evil commit carrying a DIFFERENT
        # valid baseline pin (c1) and different tracked bytes. `git worktree
        # add` honors replace refs, so without GIT_NO_REPLACE_OBJECTS the
        # checkout would contain the evil bytes while `rev-parse HEAD` still
        # reports the requested SHA (the HEAD check passes over
        # attacker-influenced bytes, and the verdict is computed over them).
        # The controller exports GIT_NO_REPLACE_OBJECTS=1 before its FIRST
        # git operation, so every object read (worktree, HEAD verification,
        # marker blob, ancestry) sees the ORIGINAL tracked bytes: PRE pin
        # and checkout content come from the true rev, replacement ignored.
        # (Checkout = exact classified rev at evidence_dir/checkout.)
        fix = self.task_setup()
        src = fix["src"]
        head = fix["head"]
        self.git(src, "checkout", "-qb", "evil", check=True)
        specdir = src / "spec" / "pkcs11-check"
        for path in specdir.glob("*.json"):
            path.unlink()
        self.write_files(src, self.baseline_files(fix["c1"]))
        (src / "app.txt").write_text("evil\n")
        evil = self.commit_all(src, "evil replacement content")
        self.assertNotEqual(evil, head)
        self.git(src, "checkout", "-q", "main", check=True)
        proc = self.git(src, "replace", head, evil)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        show = self.git(src, "cat-file", "-p", head,
                        check=True).stdout
        self.assertIn("evil replacement content", show)
        show_plain = self.git(src, "--no-replace-objects", "cat-file",
                              "-p", head, check=True).stdout
        self.assertIn("head adds baseline", show_plain)
        self.assertNotIn("evil replacement content", show_plain)
        proc, nonce = self.run_bank(fix["bank"], head, src, fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], head, nonce)
        pre = self.read_json(ev / "pre-request.json")
        self.assertEqual(pre["checker_pin"], fix["c2"])
        checkout = Path(pre["checkout_dir"])
        baselines = list((checkout / "spec" / "pkcs11-check").glob(
            "*.json"))
        self.assertEqual(len(baselines), 1)
        self.assertEqual(json.loads(baselines[0].read_text())
                         ["checker_pin"], fix["c2"])
        self.assertEqual((checkout / "app.txt").read_text(), "v2\n")
        self.assertEqual(
            self.git(checkout, "rev-parse", "HEAD",
                     check=True).stdout.strip(), head)
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=task\n")
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], False)
        self.assertEqual(final["mode"], "task")
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], " <--task-mode>")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "task")
        self.assert_handoff_matches_final(ev)

    def test_graft_file_ignored_receipt_selection_uses_true_ancestor(self):
        # An inherited GIT_GRAFT_FILE fakes commit ancestry WITHOUT
        # touching replace refs (GIT_NO_REPLACE_OBJECTS stays exported):
        # grafting the classified head's parents to [side] makes the
        # SIBLING commit read as an ancestor of head (through side's own
        # parent the true parent stays ancestral too), so receipt
        # selection would admit the SIBLING's receipt (topologically
        # greatest under the graft) INSTEAD of the true ancestor's. The
        # controller forces the empty graft view (a NEVER-CREATED
        # controller-owned path exported before its FIRST git operation,
        # overriding both the inherited file and any repo-local
        # .git/info/grafts), so selection sees
        # the TRUE ancestry. TWO real-controller legs, each under the
        # hostile inherited graft file: (A) sibling + true ancestor both
        # admitted -> the TRUE ancestor's receipt is selected (the sibling
        # is NOT) and the comparing classifier matches it end to end
        # (verdict + FINAL task, latch clear, handoff == FINAL); (B) ONLY
        # the sibling admitted -> prev null -> full (non-ancestor ->
        # full). Each leg first proves the graft REDIRECTS without the
        # fix (merge-base under the inherited file reports the sibling
        # ancestral) and goes quiet under the forced view (a
        # never-created path, mirroring the controller's mechanism --
        # silently, with no deprecation hint).
        for with_parent_receipt in (True, False):
            with self.subTest(with_parent_receipt=with_parent_receipt):
                fix = self.task_setup()
                src = fix["src"]
                head, parent = fix["head"], fix["parent"]
                self.git(src, "checkout", "-qb", "side", parent,
                         check=True)
                self.write_files(src, {"side.txt": "s\n"})
                side = self.commit_all(src, "side branch")
                self.git(src, "checkout", "-q", "main", check=True)
                grafts = self.fresh_path("hostile-grafts")
                grafts.write_text("%s %s\n" % (head, side))
                redirected = self.git(
                    src, "merge-base", "--is-ancestor", side, head,
                    env=dict(self.env_base,
                             GIT_GRAFT_FILE=str(grafts)))
                self.assertEqual(redirected.returncode, 0)
                forced = self.fresh_path("forced-no-grafts")
                self.assertFalse(forced.exists())
                quiet = self.git(
                    src, "merge-base", "--is-ancestor", side, head,
                    env=dict(self.env_base,
                             GIT_GRAFT_FILE=str(forced)))
                self.assertNotEqual(quiet.returncode, 0)
                self.assertNotIn("grafts is deprecated", quiet.stderr)
                store = (fix["outer"] / "ws" / "evidence"
                         / "bank-receipts")
                if not with_parent_receipt:
                    (store / parent).unlink()
                    shutil.rmtree(next(iter(store.glob("%s-*" % parent))))
                self.make_store(fix["outer"], {side: {
                    "mode": "full", "checker": fix["c2"],
                    "proxy": self.pair_hash(b"shim-v1", b"proxy-v1"),
                    "image": fix["toolchain"]}})
                env = dict(fix["env"], GIT_GRAFT_FILE=str(grafts))
                proc, nonce = self.run_bank(fix["bank"], head, src, env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn("grafts is deprecated", proc.stderr)
                ev = self.evidence_dir(fix["outer"], head, nonce)
                pre = self.read_json(ev / "pre-request.json")
                final = self.read_json(ev / "run-request.json")
                if with_parent_receipt:
                    self.assertEqual(pre["prev_receipt"]["rev"], parent)
                    self.assertEqual(pre["prev_receipt"]["mode"], "full")
                    self.assertEqual((ev / "classifier.verdict").read_text(),
                                     "mode=task\n")
                    self.assertIs(final["identity_changed"], False)
                    self.assertEqual(final["mode"], "task")
                    runner_log = self.parse_stub_log(
                        ev / "stub-runner-log.txt")
                    self.assertEqual(runner_log["argv"], " <--task-mode>")
                    self.assertEqual(
                        (ev / "stub-executed.txt").read_text().strip(),
                        "task")
                    self.assert_handoff_matches_final(ev)
                else:
                    self.assertIsNone(pre["prev_receipt"])
                    self.assertEqual(
                        (ev / "classifier.verdict").read_text(),
                        "mode=full reason=no-previous\n")
                    self.assertIs(final["identity_changed"], False)
                    self.assertEqual(final["mode"], "full")

    def test_graft_file_neutralized(self):
        # Audit pin: graft files fake commit ancestry (a graft replacing
        # the classified rev's parents makes a SIBLING read as an
        # ancestor, so receipt selection would admit a non-ancestor's
        # receipt -- and GIT_NO_REPLACE_OBJECTS does not cover grafts).
        # The shipped controller must: (a) clear the inherited
        # GIT_GRAFT_FILE in the hermetic block; (b) export the forced
        # empty view (a NEVER-CREATED controller-owned path, overriding
        # both an inherited file and any repo-local .git/info/grafts) --
        # both BEFORE the first git invocation (see
        # test_graft_file_ignored_receipt_selection_uses_true_ancestor
        # for the behavioral proof); (c) never create that path (it is
        # referenced NOWHERE else). An existing file is NOT the target:
        # git prints a deprecation hint to stderr on EVERY invocation
        # when the graft file opens -- including /dev/null and an empty
        # file -- while the missing path reads as zero grafts silently.
        lines = BANK_RUN.read_text().splitlines()
        code = [line.split("#", 1)[0] for line in lines]
        first_git = next(n for n, ln in enumerate(code)
                         if re.search(r"(^|[^\w-])git ", ln))
        cleared = [n for n in range(first_git)
                   if re.search(r"\bunset\b", code[n])
                   and "GIT_GRAFT_FILE" in code[n]]
        self.assertEqual(len(cleared), 1, "inherited graft file cleared")
        forced = [n for n in range(first_git)
                  if "GIT_GRAFT_FILE=\"$EVIDENCE_DIR/no-grafts\"" in code[n]
                  and "export" in code[n]]
        self.assertEqual(len(forced), 1, "graft view forced before first git")
        self.assertEqual(
            [n for n, ln in enumerate(code) if "no-grafts" in ln],
            forced, "forced graft path never created elsewhere")
        self.assertNotIn("GIT_GRAFT_FILE=/dev/null",
                         BANK_RUN.read_text())

    def test_checkout_hooks_cannot_inject_unclassified_inputs(self):
        # The checkout is materialized from controller-owned metadata (an
        # isolated seed clone), so NO checkout-producing command runs hooks
        # in the SOURCE repository anymore (no worktree add remains); the
        # fresh checkout repo's own hooks are suppressed via persisted +
        # per-command core.hooksPath=/dev/null, and BOTH fresh clones run
        # under the controller-owned EMPTY template, so no ambient
        # template content (hooks included) installs into either. Neither
        # hook can introduce its file: one run carries BOTH hooks (source
        # hook writing the ignored input + template hook aimed at the
        # fresh checker clone), and the run proves the checkout lacks the
        # file while proceeding on classified bytes only (the comparing
        # stub matches the banked identities end to end: verdict + FINAL
        # + executed all task, latch clear, handoff == FINAL).
        fix = self.task_setup()
        src = fix["src"]
        # The injected name belongs to the ignored-input class: the
        # classified rev carries the ignore rule (cabal.project.local*
        # among the design's excluded inputs).
        (src / ".gitignore").write_text("cabal.project.local\n")
        head = self.commit_all(src, "ignore cabal.project.local")
        ignore = self.git(src, "check-ignore", "-q", "cabal.project.local")
        self.assertEqual(ignore.returncode, 0)
        # Source repo-local hook: writes the ignored input into the new
        # worktree (relative: the hook's CWD is the checkout root) plus an
        # absolute witness proving whether it ran at all.
        witness_src = self.fresh_path("hook-witness-src")
        hook = src / ".git" / "hooks" / "post-checkout"
        hook.write_text(
            "#!/bin/sh\n"
            "printf 'injected-by-source-hook\\n' > cabal.project.local\n"
            "printf 'source-hook-ran\\n' > '%s'\n" % witness_src)
        hook.chmod(0o755)
        self.assertTrue(os.access(hook, os.X_OK))
        # Template-dir hook: git copies it into the fresh checker clone's
        # .git/hooks, where the clone and checkout would each run it.
        tmpl = self.fresh_path("hook-template")
        (tmpl / "hooks").mkdir(parents=True)
        witness_tmpl = self.fresh_path("hook-witness-tmpl")
        tmpl_hook = tmpl / "hooks" / "post-checkout"
        tmpl_hook.write_text(
            "#!/bin/sh\n"
            "printf 'injected-by-template-hook\\n' > hook-injected.txt\n"
            "printf 'template-hook-ran\\n' > '%s'\n" % witness_tmpl)
        tmpl_hook.chmod(0o755)
        env = dict(fix["env"], GIT_TEMPLATE_DIR=str(tmpl))
        proc, nonce = self.run_bank(fix["bank"], head, src, env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], head, nonce)
        pre = self.read_json(ev / "pre-request.json")
        checkout = Path(pre["checkout_dir"])
        # Neither hook introduced its file; neither witness fired.
        self.assertFalse((checkout / "cabal.project.local").exists())
        self.assertFalse(witness_src.exists())
        check_ignore = self.git(checkout, "check-ignore", "-q",
                                "cabal.project.local")
        self.assertEqual(check_ignore.returncode, 0)
        provisioned = checkout / "pkcs11-check"
        self.assertFalse((provisioned / "hook-injected.txt").exists())
        self.assertFalse(witness_tmpl.exists())
        # ... and the template hook NEVER INSTALLED into the fresh
        # checker clone at all (the clone runs under the controller-owned
        # empty template): the hook file stands executable in the TEMPLATE
        # dir (the setup is not vacuous -- git would have copied it
        # without the override), while the clone carries no template
        # content and the neutralizer instead.
        self.assertTrue(tmpl_hook.is_file())
        self.assertTrue(os.access(tmpl_hook, os.X_OK))
        self.assertFalse((provisioned / ".git" / "hooks"
                          / "post-checkout").exists())
        self.assertIn("-filter", (provisioned / ".git" / "info"
                                 / "attributes").read_text())
        # The run proceeded on classified bytes only.
        self.assertEqual(pre["checker_pin"], fix["c2"])
        self.assertEqual(
            self.git(checkout, "rev-parse", "HEAD",
                     check=True).stdout.strip(), head)
        self.assertEqual(
            self.git(provisioned, "rev-parse", "HEAD",
                     check=True).stdout.strip(), fix["c2"])
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=task\n")
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], False)
        self.assertEqual(final["mode"], "task")
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], " <--task-mode>")
        self.assertEqual((ev / "stub-executed.txt").read_text().strip(),
                         "task")
        self.assert_handoff_matches_final(ev)

    def test_checkout_defeats_caller_filters_and_config(self):
        # The classified SHA must bind the checkout BYTES: a checkout
        # linked to the CALLER's git directory inherits caller-local
        # configuration, attributes, and checkout filters -- a smudge
        # filter or text/eol conversion transforms tracked files while
        # HEAD + toplevel still report the classified rev (verified:
        # rot13 + CRLF bytes under a passing HEAD check). The controller
        # instead clones --no-checkout into fresh, controller-owned
        # metadata (no caller config, attributes, or hooks leak in),
        # persists its own checkout configuration, writes the
        # info/attributes neutralizer, and only then checks out -- so the
        # runner receives the RAW classified bytes. ONE real-controller
        # run carries EVERY caller-local transformation vector at once
        # (all benign and reversible, fixture-only): a smudge driver
        # defined in caller-local config, caller-local core.autocrlf=true
        # (auto.txt with text=auto; plain.txt with NO attribute at all), a
        # caller-local core.attributesFile naming a filter (extra.txt),
        # caller-local .git/info/attributes naming a filter (info.txt),
        # plus in-tree built-ins no config key switches off (ident.txt
        # $Id$ expansion, forced.txt eol=crlf forcing). The probe runner
        # records the file hashes it observes; they must equal the RAW
        # blob bytes (direct checkout reads agree), and the run still
        # classifies end to end (comparing verdict + FINAL both task,
        # latch clear, PRE pin c2, HEAD == rev).
        fix = self.task_setup()
        src = fix["src"]
        raw = {
            "data.txt": b"value=raw\nsecond line\n",
            "auto.txt": b"auto newlines\n",
            "plain.txt": b"plain-bytes\n",
            "ident.txt": b"$Id$\nversion=1\n",
            "forced.txt": b"forced newlines\n",
            "extra.txt": b"extra-raw\n",
            "info.txt": b"info-raw\n",
        }
        files = dict(raw)
        files[".gitattributes"] = (
            "data.txt filter=t0rot\n"
            "auto.txt text=auto\n"
            "ident.txt ident\n"
            "forced.txt eol=crlf\n")
        self.write_files(src, files)
        head = self.commit_all(src, "classified rev with attributes")
        # Caller-local transformation vectors (applied AFTER the commit,
        # so the blobs hold the raw bytes): the smudge driver + autocrlf
        # in the caller's local config, an evil caller-global attributes
        # file, and caller-local info/attributes.
        self.git(src, "config", "filter.t0rot.smudge", "tr a-z n-za-m",
                 check=True)
        self.git(src, "config", "filter.t0rot.clean", "tr n-za-m a-z",
                 check=True)
        self.git(src, "config", "core.autocrlf", "true", check=True)
        evil_attrs = self.fresh_path("evil-attributes")
        evil_attrs.write_text("extra.txt filter=t0rot\n")
        self.git(src, "config", "core.attributesFile", str(evil_attrs),
                 check=True)
        (src / ".git" / "info" / "attributes").write_text(
            "info.txt filter=t0rot\n")
        # Sanity: the committed blobs are the raw bytes (the vectors only
        # affect checkouts, never the object store).
        for name, want in raw.items():
            blob = self.git(src, "show", "%s:%s" % (head, name),
                            check=True).stdout
            self.assertEqual(blob, want.decode("ascii"), name)
        probe = self.write_stub(self.tmp / "stub-bytes.sh",
                                STUB_BYTES_PROBE)
        env = dict(fix["env"], HASKOKI_RUNNER_BIN=str(probe))
        nonce = fresh_nonce()
        proc = subprocess.run(
            ["sh", str(BANK_RUN), "--rev", head, "--nonce", nonce],
            cwd=str(src), env={**self.env_base, **env}, capture_output=True,
            text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], head, nonce)
        pre = self.read_json(ev / "pre-request.json")
        checkout = Path(pre["checkout_dir"])
        # The runner observed the RAW bytes for every vector file.
        seen = dict(line.split() for line in
                    (ev / "stub-bytes.txt").read_text().splitlines())
        for name, want in raw.items():
            self.assertEqual(seen[name], hashlib.sha256(want).hexdigest(),
                             name)
            self.assertEqual((checkout / name).read_bytes(), want, name)
        # ... and the run classified end to end on those bytes.
        self.assertEqual(pre["checker_pin"], fix["c2"])
        self.assertEqual(
            self.git(checkout, "rev-parse", "HEAD",
                     check=True).stdout.strip(), head)
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=task\n")
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], False)
        self.assertEqual(final["mode"], "task")

    def test_runner_sees_complete_tree_under_hostile_ambient_git_state(self):
        # The seed clone defeats caller-LOCAL config, but AMBIENT git state
        # reaches any clone: the template channels (GIT_TEMPLATE_DIR /
        # init.templatedir) install hooks, attributes, and sparse patterns
        # into the fresh metadata, and inherited RUNTIME config
        # (GIT_CONFIG_COUNT family + legacy GIT_CONFIG_PARAMETERS) overrides
        # config files -- only an explicit `-c` beats it. Combined, a
        # template-installed info/sparse-checkout plus runtime
        # core.sparseCheckout=true leaves tracked files OUT while HEAD +
        # toplevel still pass (verified: top-level files missing under a
        # passing HEAD check). The controller instead clones under a
        # CONTROLLER-OWNED EMPTY template (explicit --template beats both
        # ambient template channels) and scrubs the runtime channels before
        # its FIRST git operation (the runner inherits the scrubbed
        # environment). THREE real-controller legs run under hostile ambient
        # state -- runtime injection via the COUNT family, via the legacy
        # PARAMETERS channel alone, and a GIT_CONFIG file redirect -- and
        # each proves the RUNNER observes the COMPLETE tracked tree at the
        # classified rev (every HEAD-tracked path present with RAW blob
        # bytes: the tracked .gitattributes vectors plus the COUNT-injected
        # smudge driver prove conversions stay off), no hook ran, no
        # template content installed, no runtime channel leaks to the
        # runner, and the run still classifies end to end.
        fix = self.task_setup()
        src = fix["src"]
        self.write_files(src, {
            "top.txt": b"top-level-bytes\n",
            "sub/keep.txt": b"subdir-bytes\n",
            "data.txt": b"value=raw\nsecond line\n",
            "auto.txt": b"auto newlines\n",
            "ident.txt": b"$Id$\nversion=1\n",
            "forced.txt": b"forced newlines\n",
            ".gitattributes": ("data.txt filter=t0rot\n"
                               "auto.txt text=auto\n"
                               "ident.txt ident\n"
                               "forced.txt eol=crlf\n"),
        })
        head = self.commit_all(src, "classified rev with tree vectors")
        tracked = self.git(src, "ls-tree", "-r", "--name-only", head,
                           check=True).stdout.splitlines()
        self.assertIn("top.txt", tracked)
        self.assertIn("sub/keep.txt", tracked)
        want = {}
        for name in tracked:
            blob = subprocess.run(
                ["git", "-C", str(src), "show", "%s:%s" % (head, name)],
                env=dict(self.env_base), capture_output=True, check=True)
            want[name] = hashlib.sha256(blob.stdout).hexdigest()
        # Hostile template: an executable post-checkout hook (checkout
        # file + absolute witness), a sparse pattern keeping ONLY sub/
        # (top-level tracked files are the omission canaries), and a
        # template attributes file naming a filter.
        tmpl = self.fresh_path("hostile-template")
        (tmpl / "hooks").mkdir(parents=True)
        (tmpl / "info").mkdir(parents=True)
        hook = tmpl / "hooks" / "post-checkout"
        (tmpl / "info" / "sparse-checkout").write_text("sub/\n")
        (tmpl / "info" / "attributes").write_text("*.txt filter=t0rot\n")
        self.assertTrue((tmpl / "info" / "sparse-checkout").is_file())
        evil_config = self.fresh_path("evil-gitconfig")
        probe = self.write_stub(self.fresh_path("stub-tree.sh"),
                                STUB_TREE_PROBE)
        legs = {
            # Documented runtime channel (+ a redundant runtime
            # templateDir: the owned --template beats that too) plus a
            # smudge driver for the tracked filter attribute.
            "count": {"GIT_CONFIG_COUNT": "3",
                      "GIT_CONFIG_KEY_0": "core.sparseCheckout",
                      "GIT_CONFIG_VALUE_0": "true",
                      "GIT_CONFIG_KEY_1": "init.templateDir",
                      "GIT_CONFIG_VALUE_1": str(tmpl),
                      "GIT_CONFIG_KEY_2": "filter.t0rot.smudge",
                      "GIT_CONFIG_VALUE_2": "tr a-z n-za-m"},
            # Legacy runtime channel alone (no COUNT var at all).
            "parameters": {"GIT_CONFIG_PARAMETERS":
                           "'core.sparseCheckout=true'"},
            # Config-file redirect (refuses `config --local` writes).
            "gitconfig": {"GIT_CONFIG": str(evil_config)},
        }
        for leg, hostile in legs.items():
            with self.subTest(leg=leg):
                # Per-leg hook witness (a firing hook attributes to the
                # leg that ran it).
                witness = self.fresh_path("ambient-hook-witness")
                hook.write_text(
                    "#!/bin/sh\n"
                    "printf 'injected\\n' > hook-injected.txt\n"
                    "printf 'hook-ran\\n' > '%s'\n" % witness)
                hook.chmod(0o755)
                self.assertTrue(os.access(hook, os.X_OK))
                env = dict(fix["env"], HASKOKI_RUNNER_BIN=str(probe),
                           GIT_TEMPLATE_DIR=str(tmpl), **hostile)
                if leg == "count":
                    self.assertEqual(env["GIT_CONFIG_COUNT"], "3")
                if leg == "parameters":
                    leaked = [k for k in env
                              if k == "GIT_CONFIG_COUNT"
                              or k.startswith("GIT_CONFIG_KEY_")
                              or k.startswith("GIT_CONFIG_VALUE_")]
                    self.assertEqual(leaked, [])
                proc, nonce = self.run_bank(fix["bank"], head, src, env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                ev = self.evidence_dir(fix["outer"], head, nonce)
                pre = self.read_json(ev / "pre-request.json")
                checkout = Path(pre["checkout_dir"])
                sections = {}
                current = None
                for line in (ev / "stub-tree.txt").read_text().splitlines():
                    if line.startswith("--- ") and line.endswith(" ---"):
                        current = line
                        sections[current] = []
                    elif current is not None:
                        sections[current].append(line)
                # The runner saw EVERY tracked path with the RAW bytes
                # (a sparse omission fails here first -- the harm, not
                # just the leaked channel below).
                seen = {}
                for line in sections["--- tracked-tree ---"]:
                    parts = line.split(None, 2)
                    if parts[0] == "OK":
                        seen[parts[2]] = parts[1]
                    else:
                        self.fail("runner is missing tracked path: %s"
                                  % line)
                self.assertEqual(sorted(seen.keys()), sorted(want.keys()))
                for name, digest in want.items():
                    self.assertEqual(seen[name], digest, name)
                # No runtime channel reaches the runner's environment.
                self.assertEqual(
                    sections["--- runtime-git-config ---"],
                    ["runtime-git-config=none"])
                # No hook ran; no template content installed.
                self.assertFalse(witness.exists())
                self.assertFalse((checkout / "hook-injected.txt").exists())
                self.assertFalse((checkout / ".git" / "hooks"
                                  / "post-checkout").exists())
                self.assertFalse((checkout / ".git" / "info"
                                  / "sparse-checkout").exists())
                self.assertIn(
                    "-filter",
                    (checkout / ".git" / "info" / "attributes").read_text())
                if leg == "gitconfig":
                    self.assertFalse(evil_config.exists())
                # ... and the run classified end to end on those bytes.
                self.assertEqual(pre["checker_pin"], fix["c2"])
                self.assertEqual(
                    self.git(checkout, "rev-parse", "HEAD",
                             check=True).stdout.strip(), head)
                self.assertEqual((ev / "classifier.verdict").read_text(),
                                 "mode=task\n")
                final = self.read_json(ev / "run-request.json")
                self.assertIs(final["identity_changed"], False)
                self.assertEqual(final["mode"], "task")

    def test_checker_clone_defeats_hostile_template(self):
        # The provisioned checker must hold the PINNED bytes: the checker
        # clone used to inherit the ambient git template, so a
        # template-installed info/attributes converting line endings
        # transformed the checked-out files while HEAD still reported the
        # pin and `status --porcelain` stayed empty (verified: an LF blob
        # checked out as CRLF, status clean) -- the runner executed
        # skewed bytes with identity_changed=false and no failing check.
        # The controller now provisions the checker under the SAME
        # isolation as the seed checkout (controller-owned empty template
        # + the five checkout keys per-command and persisted + the
        # info/attributes neutralizer before checkout), so the runner
        # receives the PINNED bytes and run-vs-baseline checker skew stays
        # impossible by construction. ONE real-controller run under a
        # hostile GIT_TEMPLATE_DIR (an attributes file forcing CRLF on the
        # checker's tracked file) proves: the runner-observed bytes equal
        # the RAW blob bytes (via the PKCS11_CHECK_DIR export, never via a
        # fixture-known path), the direct provisioned read agrees, HEAD ==
        # pin with empty status (the all-passing setup -- which alone cannot
        # prove raw bytes), no template content installed, the neutralizer
        # in place, and the run classifies end to end (comparing verdict +
        # FINAL task, latch clear).
        fix = self.task_setup()
        raw = subprocess.run(
            ["git", "-C", str(fix["checker_remote"]), "show",
             "%s:check.py" % fix["c2"]],
            env=dict(self.env_base), capture_output=True, check=True).stdout
        self.assertEqual(raw, b"# c2\n")
        tmpl = self.fresh_path("hostile-checker-template")
        (tmpl / "info").mkdir(parents=True)
        (tmpl / "info" / "attributes").write_text("*.py text eol=crlf\n")
        probe = self.write_stub(self.fresh_path("stub-checker-bytes.sh"),
                                STUB_CHECKER_BYTES_PROBE)
        env = dict(fix["env"], HASKOKI_RUNNER_BIN=str(probe),
                   GIT_TEMPLATE_DIR=str(tmpl))
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        provisioned = Path(pre["checkout_dir"]) / "pkcs11-check"
        # The runner received the PINNED bytes (via the export); the
        # direct provisioned read agrees.
        seen = dict(line.split() for line in
                    (ev / "stub-checker-bytes.txt").read_text()
                    .splitlines())
        self.assertEqual(seen["check.py"],
                         hashlib.sha256(raw).hexdigest())
        self.assertEqual((provisioned / "check.py").read_bytes(), raw)
        # HEAD == pin with an empty status (the all-passing setup), no
        # template content installed, the neutralizer + persisted keys in
        # place instead.
        self.assertEqual(
            self.git(provisioned, "rev-parse", "HEAD",
                     check=True).stdout.strip(), fix["c2"])
        self.assertEqual(
            self.git(provisioned, "status", "--porcelain",
                     check=True).stdout.strip(), "")
        attrs = (provisioned / ".git" / "info" / "attributes").read_text()
        self.assertIn("-filter", attrs)
        self.assertNotIn("eol=crlf", attrs)
        self.assertEqual(
            self.git(provisioned, "config", "--local", "core.eol",
                     check=True).stdout.strip(), "lf")
        # ... and the run classified end to end on those bytes.
        self.assertEqual(pre["checker_pin"], fix["c2"])
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=task\n")
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], False)
        self.assertEqual(final["mode"], "task")

    def test_checker_clone_defeats_tracked_attributes(self):
        # A TRACKED conversion rule at the PRE pin must not reach the
        # provisioned checker: the checker clone used to check out the
        # remote HEAD BEFORE the conversion controls were installed, so a
        # tracked eol=crlf rule converted the provisioned files, the
        # follow-up checkout at the pin left those converted bytes in
        # place, and the clean check failed closed (`checker checkout
        # dirty`) on bytes the controller itself converted -- before FINAL
        # was written. The controller now clones with --no-checkout and
        # installs the controls (owned-empty template + the five checkout
        # keys + the info/attributes neutralizer) BEFORE checking out the
        # pin (same order as the seed clone), so the runner receives the
        # EXACT pinned bytes. ONE real-controller run against a pinned
        # fixture remote carrying a tracked `*.py text eol=crlf` rule
        # proves: the runner-observed bytes equal the RAW blob bytes (via
        # the PKCS11_CHECK_DIR export, never via a fixture-known path),
        # the direct provisioned read agrees, HEAD == pin with empty
        # status, and the run classifies end to end (comparing verdict +
        # Final task, latch clear).
        fix = self.task_setup(tracked_attributes="*.py text eol=crlf\n")
        raw = subprocess.run(
            ["git", "-C", str(fix["checker_remote"]), "show",
             "%s:check.py" % fix["c2"]],
            env=dict(self.env_base), capture_output=True, check=True).stdout
        self.assertEqual(raw, b"# c2\n")
        # The conversion rule is TRACKED at the pin (the setup is not
        # vacuous: an initial checkout before the controls would convert).
        attrs = subprocess.run(
            ["git", "-C", str(fix["checker_remote"]), "show",
             "%s:.gitattributes" % fix["c2"]],
            env=dict(self.env_base), capture_output=True, check=True).stdout
        self.assertIn(b"eol=crlf", attrs)
        probe = self.write_stub(self.fresh_path("stub-checker-bytes.sh"),
                                STUB_CHECKER_BYTES_PROBE)
        env = dict(fix["env"], HASKOKI_RUNNER_BIN=str(probe))
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        pre = self.read_json(ev / "pre-request.json")
        provisioned = Path(pre["checkout_dir"]) / "pkcs11-check"
        # The runner received the EXACT pinned bytes (via the export);
        # the direct provisioned read agrees.
        seen = dict(line.split() for line in
                    (ev / "stub-checker-bytes.txt").read_text()
                    .splitlines())
        self.assertEqual(seen["check.py"],
                         hashlib.sha256(raw).hexdigest())
        self.assertEqual((provisioned / "check.py").read_bytes(), raw)
        # HEAD == pin with an empty status (checkout clean), and the run
        # classified end to end on those bytes.
        self.assertEqual(
            self.git(provisioned, "rev-parse", "HEAD",
                     check=True).stdout.strip(), fix["c2"])
        self.assertEqual(
            self.git(provisioned, "status", "--porcelain",
                     check=True).stdout.strip(), "")
        self.assertEqual(pre["checker_pin"], fix["c2"])
        self.assertEqual((ev / "classifier.verdict").read_text(),
                         "mode=task\n")
        final = self.read_json(ev / "run-request.json")
        self.assertIs(final["identity_changed"], False)
        self.assertEqual(final["mode"], "task")

    def test_bad_selected_generation_refuses_run(self):
        # Fail closed: the selected base is unreadable (tampered inventory
        # or dangling pointer) -> the run refuses, never silently falls
        # back to an older base.
        with self.subTest(kind="tamper-extra-member"):
            fix = self.task_setup()
            store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
            gen = next(iter(store.glob("%s-*" % fix["parent"])))
            (gen / "planted.txt").write_text("tamper\n")
            proc, _ = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("store generation has unlisted member",
                          proc.stderr)
        with self.subTest(kind="dangling-pointer"):
            fix = self.task_setup()
            store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
            gen = next(iter(store.glob("%s-*" % fix["parent"])))
            shutil.rmtree(gen)
            proc, _ = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
            self.assertNotEqual(proc.returncode, 0)
        with self.subTest(kind="missing-receipt-inventory"):
            fix = self.task_setup()
            store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
            gen = next(iter(store.glob("%s-*" % fix["parent"])))
            (gen / "receipt.txt").unlink()
            (gen / "generation.json").write_text(json.dumps(
                {"rev": fix["parent"], "run_id": "bank-run",
                 "members": ["generation.json"]}))
            proc, _ = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("missing a mandatory member", proc.stderr)

    def plant_generation(self, parent, rev, run="bank-run",
                         members=("receipt.txt", "generation.json")):
        """A well-formed generation dir (caller links it into a store)."""
        gen = Path(parent) / ("%s-%s" % (rev, run))
        gen.mkdir(parents=True)
        (gen / "receipt.txt").write_text("mode: full\n")
        (gen / "generation.json").write_text(json.dumps(
            {"rev": rev, "run_id": run, "members": list(members)}))
        return gen

    def test_store_read_rejects_escaping_targets(self):
        # The <rev>-<run-id> link target must stay within the store:
        # absolute and escaping targets refuse even when the pointed-at
        # generation is well-formed.
        outer = self.make_outer()
        store = outer / "ws" / "evidence" / "bank-receipts"
        store.mkdir(parents=True)
        rev = "a" * 40
        outside = self.plant_generation(self.tmp, rev)
        cases = {
            "absolute": str(outside),
            "dotdot": "../%s" % outside.name,
            "nested": "sub/%s-%s" % (rev, "bank-run"),
            "bare-dotdot": "..",
            "wrong-prefix": "%s-bank-run" % ("b" * 40),
        }
        (store / "sub").mkdir()
        self.plant_generation(store / "sub", rev)
        self.plant_generation(store, "b" * 40)
        for name, target in cases.items():
            with self.subTest(target=name):
                link = store / rev
                if link.is_symlink() or link.exists():
                    link.unlink()
                link.symlink_to(target)
                proc = self.run_store_read(outer, rev, self.fresh_path(
                    "store-copy-%s" % name))
                self.assertNotEqual(proc.returncode, 0, proc.stderr)
        # Positive control: the well-formed in-store target copies exactly.
        link = store / rev
        if link.is_symlink() or link.exists():
            link.unlink()
        gen = self.plant_generation(store, rev)
        link.symlink_to(gen.name)
        dest = self.fresh_path("store-copy-ok")
        proc = self.run_store_read(outer, rev, dest)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(sorted(p.name for p in dest.iterdir()),
                         ["generation.json", "receipt.txt"])

    def test_store_read_requires_regular_members(self):
        # Every declared member must be present and a REGULAR file
        # (never a symlink, dir, or fifo); the complete inventory is
        # checked BEFORE anything is copied.
        outer = self.make_outer()
        store = outer / "ws" / "evidence" / "bank-receipts"
        store.mkdir(parents=True)
        rev = "c" * 40
        gen = self.plant_generation(store, rev)
        (store / rev).symlink_to(gen.name)
        # Missing member: receipt.txt deleted (inventory still declares it).
        (gen / "receipt.txt").unlink()
        dest = self.fresh_path("store-copy-missing")
        proc = self.run_store_read(outer, rev, dest)
        self.assertNotEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(list(dest.iterdir()), [])
        # Symlink member: receipt.txt replanted as a link into the store.
        (gen / "receipt.txt").symlink_to("generation.json")
        dest = self.fresh_path("store-copy-link")
        proc = self.run_store_read(outer, rev, dest)
        self.assertNotEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(list(dest.iterdir()), [])
        # Directory member: receipt.txt replanted as a subdir.
        (gen / "receipt.txt").unlink()
        (gen / "receipt.txt").mkdir()
        dest = self.fresh_path("store-copy-dir")
        proc = self.run_store_read(outer, rev, dest)
        self.assertNotEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(list(dest.iterdir()), [])

    def test_store_read_enforces_staged_membership(self):
        # Mandatory members missing, or an unsupported member declared,
        # refuses BEFORE copying anything (this stage: receipt.txt +
        # generation.json, nothing else).
        outer = self.make_outer()
        store = outer / "ws" / "evidence" / "bank-receipts"
        store.mkdir(parents=True)
        # Inventory omitting receipt.txt (declaration matches disk: the
        # generation holds generation.json only).
        rev = "d" * 40
        gen = store / ("%s-bank-run" % rev)
        gen.mkdir()
        (gen / "generation.json").write_text(json.dumps(
            {"rev": rev, "run_id": "bank-run",
             "members": ["generation.json"]}))
        (store / rev).symlink_to(gen.name)
        dest = self.fresh_path("store-copy-no-receipt")
        proc = self.run_store_read(outer, rev, dest)
        self.assertNotEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("missing a mandatory member", proc.stderr)
        self.assertEqual(list(dest.iterdir()), [])
        # Inventory declaring an unexpected file (disk matches the
        # declaration) refuses with the tamper literal.
        rev = "e" * 40
        gen = store / ("%s-bank-run" % rev)
        gen.mkdir()
        (gen / "receipt.txt").write_text("mode: full\n")
        (gen / "generation.json").write_text(json.dumps(
            {"rev": rev, "run_id": "bank-run",
             "members": ["receipt.txt", "generation.json", "extra.txt"]}))
        (gen / "extra.txt").write_text("unexpected\n")
        (store / rev).symlink_to(gen.name)
        dest = self.fresh_path("store-copy-extra-member")
        proc = self.run_store_read(outer, rev, dest)
        self.assertNotEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("store generation has unlisted member", proc.stderr)
        self.assertEqual(list(dest.iterdir()), [])

    def test_store_read_unlisted_on_disk_member_uses_frozen_literal(self):
        # The on-disk generation dir is compared against the declared
        # inventory FIRST: a receipt.txt present ON DISK but omitted from
        # `members:` is an UNLISTED member (the frozen tamper literal),
        # never a missing mandatory one -- the mandatory validation runs
        # only on the reconciled inventory. The destination stays empty.
        outer = self.make_outer()
        store = outer / "ws" / "evidence" / "bank-receipts"
        store.mkdir(parents=True)
        rev = "f" * 40
        gen = store / ("%s-bank-run" % rev)
        gen.mkdir()
        (gen / "receipt.txt").write_text("mode: full\n")
        (gen / "generation.json").write_text(json.dumps(
            {"rev": rev, "run_id": "bank-run",
             "members": ["generation.json"]}))
        (store / rev).symlink_to(gen.name)
        dest = self.fresh_path("store-copy-unlisted-receipt")
        proc = self.run_store_read(outer, rev, dest)
        self.assertNotEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr.strip(),
                         "store generation has unlisted member")
        self.assertEqual(list(dest.iterdir()), [])

    def test_store_read_declared_missing_member_uses_frozen_literal(self):
        # The disk-vs-inventory mismatch refuses with the frozen tamper
        # literal in BOTH directions: a receipt.txt the inventory
        # DECLARES but the disk lacks is an unlisted-member mismatch
        # (never the generic bad-generation diagnostic), decided BEFORE
        # mandatory-member validation. The destination stays empty.
        outer = self.make_outer()
        store = outer / "ws" / "evidence" / "bank-receipts"
        store.mkdir(parents=True)
        rev = "1" * 40
        gen = self.plant_generation(store, rev)
        (gen / "receipt.txt").unlink()
        (store / rev).symlink_to(gen.name)
        dest = self.fresh_path("store-copy-declared-missing")
        proc = self.run_store_read(outer, rev, dest)
        self.assertNotEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr.strip(),
                         "store generation has unlisted member")
        self.assertEqual(list(dest.iterdir()), [])

    def test_store_read_empty_members_with_files_uses_frozen_literal(self):
        # An EMPTY members list is well-formed (not malformed): with
        # files on disk every one of them is unlisted, so the read
        # refuses with the frozen tamper literal -- never the generic
        # bad-generation diagnostic. The destination stays empty.
        outer = self.make_outer()
        store = outer / "ws" / "evidence" / "bank-receipts"
        store.mkdir(parents=True)
        rev = "2" * 40
        gen = store / ("%s-bank-run" % rev)
        gen.mkdir()
        (gen / "receipt.txt").write_text("mode: full\n")
        (gen / "generation.json").write_text(json.dumps(
            {"rev": rev, "run_id": "bank-run", "members": []}))
        (store / rev).symlink_to(gen.name)
        dest = self.fresh_path("store-copy-empty-members")
        proc = self.run_store_read(outer, rev, dest)
        self.assertNotEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr.strip(),
                         "store generation has unlisted member")
        self.assertEqual(list(dest.iterdir()), [])

    def test_store_read_newline_suffixed_pointer_refuses(self):
        # The pointer target is read EXACTLY (os.readlink, no newline
        # stripping): a DANGLING pointer to "<rev>-bank-run\n" (trailing
        # newline) next to a VALID sibling generation "<rev>-bank-run"
        # must REFUSE -- a shell $(readlink) would strip the newline and
        # serve the sibling's files as the requested rev (the WRONG
        # generation). The embedded newline is not a valid generation
        # name, so the read refuses with the frozen unresolvable-pointer
        # diagnostic and the destination stays empty (the sibling's bytes
        # are NOT copied).
        outer = self.make_outer()
        store = outer / "ws" / "evidence" / "bank-receipts"
        store.mkdir(parents=True)
        rev = "3" * 40
        sibling = self.plant_generation(store, rev)
        (sibling / "receipt.txt").write_text("mode: full\nsibling=yes\n")
        dangling = "%s-bank-run\n" % rev
        (store / rev).symlink_to(dangling)
        self.assertEqual(os.readlink(store / rev), dangling)
        self.assertFalse((store / dangling).exists())
        dest = self.fresh_path("store-copy-newline-pointer")
        proc = self.run_store_read(outer, rev, dest)
        self.assertNotEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr.strip(),
                         "store_read: %s: no such receipt" % rev)
        self.assertEqual(list(dest.iterdir()), [])
        self.assertFalse((dest / "receipt.txt").exists())

    # -- actor setup ----------------------------------------------------------

    def source_setup(self, cwd, env_extra=None):
        env = dict(self.env_base)
        env.pop("HASKOKI_WS_ROOT", None)
        env.update(env_extra or {})
        return subprocess.run(
            ["sh", "-c", '. "$1" && printf "%s" "$HASKOKI_WS_ROOT"',
             "sh", str(ACTOR_SETUP)],
            cwd=str(cwd), env=env, capture_output=True, text=True)

    def test_actor_setup_from_worktree(self):
        # Leg 1: CWD = the implementation worktree (different repo!) ->
        # discovered WS_ROOT is valid + absolute + the outer repo. Runs
        # only where the nested layout exists (plain CI checkouts have no
        # outer haskoki-ws; the leg reports and yields there while the
        # fixture legs below still run).
        probe = REPO.resolve()
        nested = False
        while True:
            if ((probe / ".git").is_dir() and (probe / "ws" / "plans"
                 / "2026-11-29-haskoki-next-release-plan.md").is_file()):
                nested = True
                break
            if probe.parent == probe:
                break
            probe = probe.parent
        if not nested:
            print("leg 1 SKIPPED: no haskoki-ws checkout above %s" % REPO)
        else:
            proc = self.source_setup(REPO)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            discovered = proc.stdout
            self.assertTrue(os.path.isabs(discovered))
            self.assertNotEqual(os.path.realpath(discovered),
                                os.path.realpath(REPO))
            top = self.git(discovered, "rev-parse", "--show-toplevel",
                           check=True).stdout.strip()
            self.assertEqual(os.path.realpath(top),
                             os.path.realpath(discovered))
            self.assertTrue(Path(discovered, "ws", "evidence").is_dir())
        # Leg 2: fixture worktree nested under a fixture outer repo.
        outer = self.make_outer()
        nested = outer / "worktrees" / "impl"
        (nested / "scripts").mkdir(parents=True)
        self.git(nested, "-c", "init.defaultBranch=main", "init", "-q",
                 check=True)
        (nested / "app.txt").write_text("x\n")
        self.commit_all(nested, "nested init")
        self.assertTrue((nested / "scripts").is_dir())
        self.git(nested, "rev-parse", "--show-toplevel", check=True)
        proc = self.source_setup(nested)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(os.path.realpath(proc.stdout),
                         os.path.realpath(outer))
        # Leg 3: explicit export wins over a DIFFERENT discoverable root
        # (CWD discovers `outer`, but the explicit outer2 must win).
        outer2 = self.make_outer(name="ws-explicit")
        self.assertNotEqual(os.path.realpath(outer2),
                            os.path.realpath(outer))
        proc = self.source_setup(
            nested, {"HASKOKI_WS_ROOT": str(outer2)})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, str(outer2))
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        # Leg 4: explicit relative export wins, absolutized.
        proc = self.source_setup(
            self.tmp, {"HASKOKI_WS_ROOT": outer.name})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, str(outer))
        # Leg 5: not discoverable -> frozen literal, fail closed.
        lonely = self.tmp / "lonely"
        lonely.mkdir()
        proc = self.source_setup(lonely)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("HASKOKI_WS_ROOT unset and not discoverable",
                      proc.stderr)
        # Leg 6: invalid explicit values fail closed.
        for bad in ("/nonexistent-t0-outer", str(self.tmp)):
            with self.subTest(bad=bad):
                proc = self.source_setup(
                    elsewhere, {"HASKOKI_WS_ROOT": bad})
                self.assertNotEqual(proc.returncode, 0)
        not_repo = self.tmp / "not-repo"
        (not_repo / "ws" / "evidence").mkdir(parents=True)
        proc = self.source_setup(
            elsewhere, {"HASKOKI_WS_ROOT": str(not_repo)})
        self.assertNotEqual(proc.returncode, 0)
        # Leg 7: fixture worktree + ordinary system PATH (no repo dirs):
        # setup works via explicit paths, and bare commands MUST fail.
        restricted = {"PATH": "/usr/local/bin:/usr/bin:/bin"}
        for entry in restricted["PATH"].split(":"):
            self.assertFalse(
                os.path.realpath(entry).startswith(
                    os.path.realpath(REPO) + os.sep))
        proc = self.source_setup(nested, restricted)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(os.path.realpath(proc.stdout),
                         os.path.realpath(outer))
        bare = subprocess.run(
            ["sh", "-c", "bank-run.sh --rev x", "sh"], cwd=str(nested),
            env={**self.env_base, **restricted}, capture_output=True,
            text=True)
        self.assertNotEqual(bare.returncode, 0)
        # Leg 8: CDPATH=. in the environment must not corrupt the captured
        # `cd` resolution (R7-2 defect-class sweep): both a relative
        # explicit root (the sharp case -- pre-fix the capture spans two
        # lines and validation fails) and discovery resolve correctly, and
        # the sourcing shell's CDPATH is left untouched (actor-setup is
        # SOURCED, so it must never mutate the caller's CDPATH).
        for cwd, extra, want in (
                (self.tmp, {"HASKOKI_WS_ROOT": outer.name}, str(outer)),
                (nested, {}, str(outer))):
            env = dict(self.env_base)
            env.pop("HASKOKI_WS_ROOT", None)
            env.update(extra)
            env["CDPATH"] = "."
            proc = subprocess.run(
                ["sh", "-c",
                 '. "$1" && printf "%s|%s" "$HASKOKI_WS_ROOT" "$CDPATH"',
                 "sh", str(ACTOR_SETUP)],
                cwd=str(cwd), env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            got, _, kept = proc.stdout.rpartition("|")
            self.assertEqual(os.path.realpath(got),
                             os.path.realpath(want))
            self.assertEqual(kept, ".")

    # -- static contract ------------------------------------------------------

    def test_all_store_git_pinned(self):
        # Frozen placement (static, runs at the contract stage): greps
        # bank-run.sh + actor-setup.sh ONLY; every `git ` call has -C;
        # zero `add -A`.
        for name in ("bank-run.sh", "actor-setup.sh"):
            text = (SCRIPTS / name).read_text()
            self.assertNotIn("add -A", text, name)
            for lineno, line in enumerate(text.splitlines(), 1):
                code = line.split("#", 1)[0]
                if re.search(r"(^|[^\w-])git ", code):
                    self.assertIn(" -C", code,
                                  "%s:%d: unpinned git call: %s"
                                  % (name, lineno, line))

    def test_checkout_git_disables_hooks(self):
        # Audit pin: EVERY checkout-producing git command in the shipped
        # controller disables hooks (`-c core.hooksPath=/dev/null` BEFORE
        # the subcommand). `git worktree add` (which ran the SOURCE repo's
        # post-checkout hook with CWD at the new worktree) is GONE from
        # the controller -- the checkout is an isolated seed clone, so no
        # checkout-producing command touches source metadata at all; clone
        # and checkout run the target repo's hook instead, which could
        # still plant unclassified bytes (an ignored cabal.project.local
        # passes the HEAD + toplevel checks) into the run. The remaining
        # git invocations (rev-parse, cat-file, merge-base, status,
        # config) trigger no hooks (post-checkout runs after
        # checkout/switch/clone only) and carry no flag. The scan fails on
        # any NEW hook-triggering invocation added without the flag, or
        # any worktree invocation reintroduced.
        hooked = {"clone", "checkout"}
        seen = set()
        for lineno, line in enumerate(BANK_RUN.read_text().splitlines(),
                                      1):
            code = line.split("#", 1)[0]
            self.assertNotRegex(
                code, r"\bworktree\b",
                "%d: worktree invocation in controller: %s"
                % (lineno, line))
            if not re.search(r"(^|[^\w-])git ", code):
                continue
            hit = set(re.findall(r"[a-z-]+", code)) & hooked
            if not hit:
                continue
            seen |= hit
            self.assertRegex(
                code,
                r"-c core\.hooksPath=/dev/null"
                r" .*\b(clone|checkout)\b",
                "%d: hook-triggering git call without disabled hooks: %s"
                % (lineno, line))
        self.assertEqual(seen, hooked)

    def test_checkout_conversion_controls_pinned(self):
        # Audit pin: BOTH fresh clones (the seed checkout AND the
        # provisioned checker) hold RAW bytes because their configuration
        # is CONTROLLED BY THE CONTROLLER at every layer (see
        # test_checkout_defeats_caller_filters_and_config and
        # test_checker_clone_defeats_hostile_template for the behavioral
        # proofs). The shipped controller must: (a) pass the full five-key
        # `-c` set before the subcommand on EVERY clone line (the seed
        # line and the checker `pkcs11-check` line) and EVERY checkout
        # line (the seed `--detach` line and the checker pin line);
        # (a2) NEITHER clone checks out before the controls are installed
        # (`--no-checkout` on BOTH clone lines -- an initial checkout
        # would apply a TRACKED conversion rule at the pin before the
        # neutralizer lands, and the follow-up checkout leaves those
        # converted bytes in place); (b) persist the same five keys into
        # EACH fresh local config (`-c` does not persist through clone,
        # so runner-time git operations would otherwise lose the
        # controls); (c) write the info/attributes neutralizer (highest
        # attribute precedence, above tracked .gitattributes) into EACH
        # repo BEFORE its checkout runs. The scan fails on any key
        # dropped from any line, any unlisted clone/checkout line, any
        # clone that checks out, or any reordering that checks out before
        # neutralizing.
        keys = (("core.hooksPath", "/dev/null"),
                ("core.attributesFile", "/dev/null"),
                ("core.autocrlf", "false"),
                ("core.eol", "lf"),
                ("core.symlinks", "true"))
        lines = BANK_RUN.read_text().splitlines()
        code = [line.split("#", 1)[0] for line in lines]
        clones = [n for n, ln in enumerate(code)
                  if re.search(r"(^|[^\w-])git ", ln)
                  and " clone " in ln]
        self.assertEqual(len(clones), 2)
        self.assertTrue(any('"$SRC_TOP"' in code[n] for n in clones),
                        "seed clone line missing")
        self.assertTrue(any("pkcs11-check" in code[n] for n in clones),
                        "checker clone line missing")
        for n in clones:
            self.assertIn("--no-checkout", code[n],
                          "clone line checks out before the controls"
                          " are installed: %s" % lines[n])
        checkouts = [n for n, ln in enumerate(code)
                     if re.search(r"(^|[^\w-])git ", ln)
                     and " checkout " in ln]
        self.assertEqual(len(checkouts), 2)
        seed_out = [n for n in checkouts if "--detach" in code[n]]
        checker_out = [n for n in checkouts if "$CHECKER_PRE" in code[n]]
        self.assertEqual(len(seed_out), 1)
        self.assertEqual(len(checker_out), 1)
        for n in clones + checkouts:
            for key, val in keys:
                self.assertRegex(
                    code[n],
                    r"-c %s=%s .*\b(clone|checkout)\b"
                    % (re.escape(key), re.escape(val)),
                    "%d: clone/checkout line missing -c %s=%s: %s"
                    % (n + 1, key, val, lines[n]))
        for key, val in keys:
            for repo, seen in (
                    ("seed",
                     r'git -C "\$CHECKOUT_DIR" config --local %s %s\b'),
                    ("checker",
                     r'git -C "\$_dir" config --local %s %s\b')):
                self.assertTrue(
                    any(re.search(seen % (re.escape(key), re.escape(val)),
                                  ln) for ln in code),
                    "missing persisted %s config --local %s %s"
                    % (repo, key, val))
        neutral = [n for n, ln in enumerate(lines)
                   if "* -text -filter -eol -ident "
                   "-working-tree-encoding -crlf" in ln]
        self.assertEqual(len(neutral), 2)
        seed_write = [n for n, ln in enumerate(code)
                      if "$CHECKOUT_DIR/.git/info/attributes" in ln]
        checker_write = [n for n, ln in enumerate(code)
                         if "$_dir/.git/info/attributes" in ln]
        self.assertEqual(len(seed_write), 1)
        self.assertEqual(len(checker_write), 1)
        self.assertLess(max(neutral[0], seed_write[0]), seed_out[0])
        self.assertLess(max(neutral[1], checker_write[0]), checker_out[0])

    def test_seed_clone_owns_template_and_scrubs_runtime_config(self):
        # Audit pin: ambient git state must not reach EITHER fresh clone
        # (see test_runner_sees_complete_tree_under_hostile_ambient_-
        # git_state and test_checker_clone_defeats_hostile_template for
        # the behavioral proofs). The shipped controller must: (a) create
        # a controller-owned EMPTY template dir before the seed clone and
        # pass it via --template on EVERY clone line (the seed and the
        # checker clones -- the explicit flag beats BOTH ambient template
        # channels, GIT_TEMPLATE_DIR and init.templatedir); (b) reference
        # the template dir NOWHERE else (it stays empty: nothing is ever
        # written into it); (c) clear every inherited runtime-config
        # channel (GIT_CONFIG_COUNT + the indexed KEY/VALUE pairs, the
        # legacy GIT_CONFIG_PARAMETERS, and the GIT_CONFIG file
        # redirect) BEFORE the first git invocation. The scan fails on a
        # dropped flag, a late scrub, or any new ambient channel left
        # standing.
        lines = BANK_RUN.read_text().splitlines()
        code = [line.split("#", 1)[0] for line in lines]
        first_git = next(n for n, ln in enumerate(code)
                         if re.search(r"(^|[^\w-])git ", ln))
        clones = [n for n, ln in enumerate(code)
                  if re.search(r"(^|[^\w-])git ", ln)
                  and " clone " in ln]
        self.assertEqual(len(clones), 2)
        for clone_at in clones:
            self.assertIn('--template="$EVIDENCE_DIR/empty-template"',
                          code[clone_at])
        template_mkdir = [
            n for n, ln in enumerate(code)
            if 'mkdir -p "$EVIDENCE_DIR/empty-template"' in ln]
        self.assertEqual(len(template_mkdir), 1)
        self.assertLess(template_mkdir[0], min(clones))
        self.assertEqual(
            [n for n, ln in enumerate(code) if "empty-template" in ln],
            sorted([template_mkdir[0]] + clones))
        scrubbed = [n for n in range(first_git)
                    if re.search(r"\bunset\b", code[n])
                    and "GIT_CONFIG_COUNT" in code[n]
                    and "GIT_CONFIG_PARAMETERS" in code[n]
                    and re.search(r"\bGIT_CONFIG\b", code[n])]
        self.assertEqual(len(scrubbed), 1, "runtime scrub before first git")
        self.assertTrue(
            any("GIT_CONFIG_KEY_*" in code[n]
                and "GIT_CONFIG_VALUE_*" in code[n]
                for n in range(first_git)),
            "indexed KEY/VALUE pairs cleared before first git")

    # -- test-mirror bootstrap ------------------------------------------------

    def test_bootstrap_mirror_pin_lifecycle(self):
        home = self.tmp / "home"
        home.mkdir()
        env = dict(self.env_base, HOME=str(home))
        remote, c1, c2 = self.make_checker()
        env["HASKOKI_CHECKER_REMOTE"] = remote.as_uri()
        mirror = (home / ".cache" / "haskoki-test-mirrors"
                  / "pkcs11-check.git")
        proc = subprocess.run(["sh", str(BOOTSTRAP_MIRROR), c1],
                              cwd=str(self.tmp), env=env, capture_output=True,
                              text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(mirror.is_dir())
        # Unknown pin fails closed (after an update attempt).
        bogus = "0" * 40
        proc = subprocess.run(["sh", str(BOOTSTRAP_MIRROR), bogus],
                              cwd=str(self.tmp), env=env, capture_output=True,
                              text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(bogus, proc.stderr)
        # Re-running for a present pin is idempotent.
        proc = subprocess.run(["sh", str(BOOTSTRAP_MIRROR), c2],
                              cwd=str(self.tmp), env=env, capture_output=True,
                              text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_mirror_helper_fails_closed_without_pin(self):
        home = self.tmp / "home"
        home.mkdir()
        with self.assertRaises(AssertionError) as ctx:
            require_mirror_pin("f" * 40, home=str(home))
        self.assertIn("scripts/bootstrap-test-mirror.sh", str(ctx.exception))
        self.assertIn("f" * 40, str(ctx.exception))


class TestMatrixRow0(FixtureMixin, unittest.TestCase):
    """Coverage-matrix skeleton + ROW-0 fixtures (single table rule).

    scripts/gate-modes-matrix.json IS the authoritative cell-owner table.
    The ROW-0 literal task set + full-only literal below are independent
    anti-drift assertions OUTSIDE the file (a file edit cannot silently
    shrink the sets).
    """

    # ROW-0 freezes the LITERAL COMPLETE LOCAL TASK SET (21 keys, verbatim).
    LOCAL_TASK_KEYS = [
        "static-region", "forced-clean-build", "hook-gate",
        "cabal-test-all", "make-release.sh", "fast-lane",
        "baseline-verdict", "test-loader.sh", "test-c-abi.sh",
        "test-c-abi.sh --negative", "test-c-output.sh",
        "test-c-mutexes.sh", "test-consumers.sh", "test-client.sh",
        "test-ossl4-bounds.sh", "executed-join", "funnel-cwd",
        "usdt-off-built-lib", "consumer-check", "bench-self-test",
        "sdist",
    ]
    # The FULL-ONLY set as a LITERAL LIST (verbatim).
    FULL_ONLY_KEYS = [
        "proxy-parity", "test-crypto-routed.sh", "test-sim-threaded.sh",
        "test-finalize-race.sh", "test-async-attached.sh",
        "test-async-detached.sh", "test-control-events.sh",
        "test-lifecycle.sh", "usdt-live", "test-release-install.sh",
        "test-demo-image.sh", "test-demo-onboarding.sh (nested)",
        "usdt-bench-local",
    ]
    # The frozen CI suite split (brief order): 7 NAMED Cabal targets.
    CI_SUITE_TARGETS = [
        "haskoki-client-tests", "haskoki-core-tests", "haskoki-tests",
        "haskoki-prop-tests", "haskoki-engine-tests", "haskoki-model-tests",
        "haskoki-logout-oracle-tests",
    ]
    # The frozen non-root storage invocations: normal + +usdt variant.
    NONROOT_STORAGE_INVOCATIONS = [
        "su runner -s /bin/bash -c 'export HOME=\"$GITHUB_WORKSPACE\" "
        "&& cabal test haskoki-storage-tests --test-show-details=direct'",
        "su runner -s /bin/bash -c 'export HOME=\"$GITHUB_WORKSPACE\" "
        "&& cabal test haskoki-storage-tests --flags=+usdt "
        "--test-show-details=direct'",
    ]
    COLUMNS = ["local_task", "local_full", "ci_push", "ci_pr", "ci_main"]
    # Staged inventory: per-category row keys at this commit, INDEPENDENT
    # of the file (a silent addition, deletion, rename, or same-shape swap
    # breaks the set comparison even when the counts still match).
    PUSH_ROW_KEYS = ["hlint-ratchet", "nonroot-storage", "ci-funnel"]
    PR_ROW_KEYS = ["pr-aggregator", "demo-aggregator", "ci-install",
                   "unpacked-sdist", "haskell-usdt-bench", "pkcs11-kat",
                   "pkcs11-fuzz", "hpc-ratchet",
                   "haskell-reference-logout-journey"]
    PIPE_ROW_KEYS = ["default-writer", "manifest-verifier",
                     "fast-lane-env", "merge-consumer"]
    CONTRACT_ROW_KEYS = ["controller-contract"]

    # FROZEN stage-0 records (fixture data -- the historical snapshots;
    # later stages change the LIVE files only, never this copy):
    # FROZEN_TASK0_ROWS is the stage-0 cell table (key + per-cell
    # cmd/owner/status; inputs/receipt_key are pinned live-durably and
    # need no snapshot). FROZEN_TASK0_SCRIPTS is the stage-0 scripts/
    # inventory (files only, like the live stub scan).
    # FROZEN_TASK0_FUNNEL_SCAN is the stage-0 funnel scan (every live
    # line mentioning "funnel" in each CI wiring file, like the live
    # biconditional's substring probe; push-fast.yml recorded as absent).
    # All three were generated mechanically from the live files and
    # verified against them at repair time. The rows/scripts copies are
    # additionally proven live (the refinement tests pass on the live
    # files today); the funnel scan is NOT proven live -- neither the
    # ci.yml emptiness nor the push-fast absence may be pinned live, or
    # the legitimate stage-6 landing (step in both files) would redden
    # the gate. The push-fast absence is stage-gated instead (allowed
    # while its cell is pending).
    FROZEN_TASK0_ROWS = [
    {"key": 'static-region', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'forced-clean-build', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'hook-gate', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'cabal-test-all', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'make-release.sh', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'fast-lane', "cells": {'local_task': {'cmd': None, 'owner': 1, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 1, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'baseline-verdict', "cells": {'local_task': {'cmd': None, 'owner': 1, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 1, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'test-loader.sh', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'test-c-abi.sh', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'test-c-abi.sh --negative', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'test-c-output.sh', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'test-c-mutexes.sh', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'test-consumers.sh', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'test-client.sh', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'test-ossl4-bounds.sh', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'executed-join', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'funnel-cwd', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'usdt-off-built-lib', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'consumer-check', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'bench-self-test', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'sdist', "cells": {'local_task': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'proxy-parity', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}}},
    {"key": 'test-crypto-routed.sh', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}}},
    {"key": 'test-sim-threaded.sh', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}}},
    {"key": 'test-finalize-race.sh', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}}},
    {"key": 'test-async-attached.sh', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}}},
    {"key": 'test-async-detached.sh', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}}},
    {"key": 'test-control-events.sh', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}}},
    {"key": 'test-lifecycle.sh', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}}},
    {"key": 'usdt-live', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local-evidence-only: no CI home)', 'owner': 'none'}}},
    {"key": 'test-release-install.sh', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local install; CI install is the ci-install row)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local install; CI install is the ci-install row)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local install; CI install is the ci-install row)', 'owner': 'none'}}},
    {"key": 'test-demo-image.sh', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (demo does not run on push-fast)', 'owner': 'none'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'test-demo-onboarding.sh (nested)', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (demo does not run on push-fast)', 'owner': 'none'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'usdt-bench-local', "cells": {'local_task': {'cmd': 'n/a (full-only: skipped in task mode)', 'owner': 'none'}, 'local_full': {'cmd': None, 'owner': 2, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local bench; CI bench is the haskell-usdt-bench row)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local bench; CI bench is the haskell-usdt-bench row)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local bench; CI bench is the haskell-usdt-bench row)', 'owner': 'none'}}},
    {"key": 'hlint-ratchet', "cells": {'local_task': {'cmd': 'n/a (CI-only: tool-dependent)', 'owner': 'none'}, 'local_full': {'cmd': 'n/a (CI-only: tool-dependent)', 'owner': 'none'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'nonroot-storage', "cells": {'local_task': {'cmd': 'n/a (CI-only: environment-dependent)', 'owner': 'none'}, 'local_full': {'cmd': 'n/a (CI-only: environment-dependent)', 'owner': 'none'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'ci-funnel', "cells": {'local_task': {'cmd': 'n/a (local funnel is the funnel-cwd row)', 'owner': 'none'}, 'local_full': {'cmd': 'n/a (local funnel is the funnel-cwd row)', 'owner': 'none'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'pr-aggregator', "cells": {'local_task': {'cmd': 'n/a (CI-only: aggregation)', 'owner': 'none'}, 'local_full': {'cmd': 'n/a (CI-only: aggregation)', 'owner': 'none'}, 'ci_push': {'cmd': 'n/a (asserted ABSENT from push)', 'owner': 'none'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'demo-aggregator', "cells": {'local_task': {'cmd': 'n/a (CI-only: aggregation)', 'owner': 'none'}, 'local_full': {'cmd': 'n/a (CI-only: aggregation)', 'owner': 'none'}, 'ci_push': {'cmd': 'n/a (asserted ABSENT from push)', 'owner': 'none'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'ci-install', "cells": {'local_task': {'cmd': 'n/a (local install is the test-release-install.sh row)', 'owner': 'none'}, 'local_full': {'cmd': 'n/a (local install is the test-release-install.sh row)', 'owner': 'none'}, 'ci_push': {'cmd': 'n/a (asserted ABSENT from push)', 'owner': 'none'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'unpacked-sdist', "cells": {'local_task': {'cmd': 'n/a (CI-only: bundle job)', 'owner': 'none'}, 'local_full': {'cmd': 'n/a (CI-only: bundle job)', 'owner': 'none'}, 'ci_push': {'cmd': 'n/a (asserted ABSENT from push)', 'owner': 'none'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'haskell-usdt-bench', "cells": {'local_task': {'cmd': 'n/a (local bench is the usdt-bench-local row)', 'owner': 'none'}, 'local_full': {'cmd': 'n/a (local bench is the usdt-bench-local row)', 'owner': 'none'}, 'ci_push': {'cmd': 'n/a (asserted ABSENT from push)', 'owner': 'none'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'pkcs11-kat', "cells": {'local_task': {'cmd': 'n/a (CI-only: vector-gated)', 'owner': 'none'}, 'local_full': {'cmd': 'n/a (CI-only: vector-gated)', 'owner': 'none'}, 'ci_push': {'cmd': 'n/a (asserted ABSENT from push)', 'owner': 'none'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'pkcs11-fuzz', "cells": {'local_task': {'cmd': 'n/a (CI-only: lane-gated)', 'owner': 'none'}, 'local_full': {'cmd': 'n/a (CI-only: lane-gated)', 'owner': 'none'}, 'ci_push': {'cmd': 'n/a (asserted ABSENT from push)', 'owner': 'none'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'hpc-ratchet', "cells": {'local_task': {'cmd': 'n/a (CI-only: separate hpc.yml workflow)', 'owner': 'none'}, 'local_full': {'cmd': 'n/a (CI-only: separate hpc.yml workflow)', 'owner': 'none'}, 'ci_push': {'cmd': 'n/a (asserted ABSENT from push)', 'owner': 'none'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'haskell-reference-logout-journey', "cells": {'local_task': {'cmd': 'n/a (CI-only: separate haskell-reference.yml workflow)', 'owner': 'none'}, 'local_full': {'cmd': 'n/a (CI-only: separate haskell-reference.yml workflow)', 'owner': 'none'}, 'ci_push': {'cmd': 'n/a (asserted ABSENT from push)', 'owner': 'none'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'default-writer', "cells": {'local_task': {'cmd': None, 'owner': 3, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 3, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local writer)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local writer)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local writer)', 'owner': 'none'}}},
    {"key": 'manifest-verifier', "cells": {'local_task': {'cmd': None, 'owner': 4, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 4, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (local verifier)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (local verifier)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (local verifier)', 'owner': 'none'}}},
    {"key": 'fast-lane-env', "cells": {'local_task': {'cmd': None, 'owner': 5, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 5, 'status': 'staged-pending'}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}, 'ci_main': {'cmd': None, 'owner': 7, 'status': 'staged-pending'}}},
    {"key": 'merge-consumer', "cells": {'local_task': {'cmd': None, 'owner': 8, 'status': 'staged-pending'}, 'local_full': {'cmd': None, 'owner': 8, 'status': 'staged-pending'}, 'ci_push': {'cmd': 'n/a (merge-time consumer)', 'owner': 'none'}, 'ci_pr': {'cmd': 'n/a (merge-time consumer)', 'owner': 'none'}, 'ci_main': {'cmd': 'n/a (merge-time consumer)', 'owner': 'none'}}},
    {"key": 'controller-contract', "cells": {'local_task': {'cmd': 'python3 scripts/test-gate-modes.py TestControllerContract TestMatrixRow0', 'owner': 0}, 'local_full': {'cmd': 'python3 scripts/test-gate-modes.py TestControllerContract TestMatrixRow0', 'owner': 0}, 'ci_push': {'cmd': None, 'owner': 6, 'status': 'staged-pending'}, 'ci_pr': {'cmd': 'python3 scripts/test-gate-modes.py TestControllerContract TestMatrixRow0', 'owner': 0}, 'ci_main': {'cmd': 'python3 scripts/test-gate-modes.py TestControllerContract TestMatrixRow0', 'owner': 0}}},
    ]
    FROZEN_TASK0_SCRIPTS = (
    'actor-setup.sh',
    'bank-run.sh',
    'bootstrap-test-mirror.sh',
    'cabal-jobs.sh',
    'check-actions-pinned.py',
    'check-attributes.py',
    'check-cabal-plan.py',
    'check-ckr.py',
    'check-compat.py',
    'check-consumer.sh',
    'check-core-boundary.py',
    'check-coverage-boundary.py',
    'check-denominators.py',
    'check-docs.py',
    'check-exposure.py',
    'check-findings-ledger.py',
    'check-fork-stance.py',
    'check-funnel-cwd.sh',
    'check-gates-parity.py',
    'check-history-codes.py',
    'check-hpc-totals.py',
    'check-loader-norm.py',
    'check-mechanisms.py',
    'check-ossl4-hooks.awk',
    'check-ossl4-laziness.py',
    'check-ossl4-surface.py',
    'check-pkcs11-baseline.py',
    'check-planner-join.py',
    'check-prehash-receipt.py',
    'check-qualification-wiring.py',
    'check-release-install-flags.py',
    'check-release-pivots.py',
    'check-rv-generated.py',
    'check-scope-gate.py',
    'check-sealed-callwork.py',
    'check-seed-honesty.py',
    'check-sibling-independence.py',
    'check-smoke-surface.py',
    'check-test-evidence.py',
    'check-test-execution.py',
    'check-test-wiring.py',
    'check-usdt-codes.py',
    'check-usdt-probes.py',
    'check-usdt-redaction.py',
    'check-version.py',
    'check-warnings-zero.py',
    'ci-backend.toml',
    'ci-pkcs11-lane.sh',
    'demo-image-shards.py',
    'driver-inventory.json',
    'gate-concurrency.sh',
    'gate-modes-matrix.json',
    'generate-abi.py',
    'generate-attributes.py',
    'generate-ckr-matrix.py',
    'generate-function-contracts.py',
    'generate-mechanisms.py',
    'generate-proxy-matrix.py',
    'generate-return-codes.py',
    'generate_compat.py',
    'hdr_parse.py',
    'make-release.sh',
    'make-store-fixtures.sh',
    'mech_catalog.py',
    'package-release.sh',
    'publish-coverage.py',
    'qualify-store-upgrade.sh',
    'rehearse-33-rotation.sh',
    'release-evidence.sh',
    'release-request.py',
    'run-gates.sh',
    'store-read.sh',
    'test-async-attached.sh',
    'test-async-detached.sh',
    'test-c-abi.sh',
    'test-c-mutexes.sh',
    'test-c-output.sh',
    'test-cabal-jobs.py',
    'test-client-journeys.sh',
    'test-client.sh',
    'test-consumers.sh',
    'test-control-events.sh',
    'test-crypto-routed.sh',
    'test-demo-image.sh',
    'test-demo-onboarding.sh',
    'test-demo-shards.py',
    'test-demo-subruns.py',
    'test-finalize-race.sh',
    'test-firefox-example.py',
    'test-gate-concurrency.py',
    'test-gate-modes.py',
    'test-lifecycle.sh',
    'test-loader.sh',
    'test-native-sanitizers.sh',
    'test-ossl4-bounds.sh',
    'test-ownership-matrix-controls.py',
    'test-ownership-matrix.sh',
    'test-proxy-parity.sh',
    'test-release-evidence.py',
    'test-release-install.sh',
    'test-release-nm-gate.py',
    'test-release-request.py',
    'test-release-workflow.py',
    'test-shell-config.py',
    'test-sim-threaded.sh',
    'test-usdt-bench.sh',
    'test-usdt-live.sh',
    'usdt-live-check.py',
    'validate-spec.py',
    )
    # The stage-0 funnel scan: every line mentioning "funnel" in each CI
    # wiring file (complete record -- the absence claim needs the full
    # set, else it is vacuous), with a file that does not exist yet
    # recorded as None. The execution-point flag
    # ("check-funnel-cwd.sh --in-container") appears in NEITHER CI file
    # at stage 0 and push-fast.yml does not exist yet; stage 6 lands the
    # haskell-job step in BOTH CI files together with its cell fill.
    # (run-gates.sh is NOT a flag file -- the local funnel stays the
    # docker-helper invocation, pinned durably live instead -- so the
    # stage-0 run-gates funnel lines are not part of this scan.)
    FROZEN_TASK0_FUNNEL_SCAN = {
        ".github/workflows/ci.yml": (),
        ".github/workflows/push-fast.yml": None,
    }


    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with open(MATRIX_FILE) as handle:
            cls.matrix = json.load(handle)
        cls.by_key = {row["key"]: row for row in cls.matrix["rows"]}

    def file_keys(self):
        return [row["key"] for row in self.matrix["rows"]]

    def classify_row(self, row):
        """Derive the staged category from the row's own cells (no row
        lists): local-applicable rows anchor on the two frozen sets; every
        other row classifies by its cell-ownership shape. None = unstaged.
        """
        key = row["key"]
        if key in self.LOCAL_TASK_KEYS:
            return "task"
        if key in self.FULL_ONLY_KEYS:
            return "fullonly"
        cells = row["cells"]
        owners = {column: cells[column]["owner"]
                  for column in self.COLUMNS}
        if any(owner == 0 for owner in owners.values()):
            return "contract"
        local = (owners["local_task"], owners["local_full"])
        if local[0] == local[1] and local[0] in (3, 4, 5, 8):
            return "pipe"
        if local == ("none", "none"):
            if owners["ci_push"] != "none":
                return "push"
            if owners["ci_pr"] != "none":
                return "pr"
        return None

    # -- durable gate predicates (shared by the live gate and the
    # future-shape durability proofs below: the SAME predicate runs on live
    # data and on simulated stage-N data, so the proofs are tight) --

    def check_populated_cells_owned(self, rows):
        """Durable live gate over a cell table: every POPULATED (concrete,
        non-n/a) cell has A valid owning stage + a parseable command, and
        n/a holds exactly for owner-none cells (an inapplicable cell never
        fills; a filled cell is never inapplicable). Later stages filling
        their OWNED cells keep this passing (their owners are already
        valid); per-cell wiring-match arrives in each stage's own
        owned-cells test (frozen naming rule)."""
        for row in rows:
            for column, cell in row["cells"].items():
                cmd, owner = cell["cmd"], cell["owner"]
                where = (row["key"], column)
                if cmd is None:
                    continue
                if cmd.startswith("n/a"):
                    self.assertEqual(owner, "none", where)
                else:
                    self.assertIn(owner, range(9), where)
                    self.assertIsInstance(cmd, str, where)
                    self.assertTrue(cmd, where)
                    try:
                        shlex.split(cmd)
                    except ValueError:
                        self.fail("unparseable staged cmd %r at %s"
                                  % (cmd, where))
                if owner == "none":
                    self.assertTrue(cmd.startswith("n/a"), where)

    def check_frozen_cells_persist(self, live_by_key):
        """Durable refinement (live table vs the frozen stage-0 copy):
        stage-0's staged cells persist IDENTICAL in the live table (later
        stages fill their OWNED cells only -- they never alter another
        stage's staged commands), and the ownership map is frozen (owners
        are assigned once, at stage 0)."""
        for frozen in self.FROZEN_TASK0_ROWS:
            key = frozen["key"]
            self.assertIn(key, live_by_key)
            live_cells = live_by_key[key]["cells"]
            for column, cell in frozen["cells"].items():
                with self.subTest(cell=(key, column)):
                    self.assertEqual(live_cells[column]["owner"],
                                     cell["owner"])
                    if (cell["cmd"] is not None
                            and not cell["cmd"].startswith("n/a")):
                        self.assertEqual(live_cells[column]["cmd"],
                                         cell["cmd"])

    FUNNEL_FLAG = "check-funnel-cwd.sh --in-container"
    # The funnel execution point as an ACTUAL shell invocation: the script
    # must be the INVOKED executable of a run: command (matched by
    # basename, so any directory prefix counts) with the flag as a
    # separate REAL argument that actually reaches the script's argv, in
    # EXECUTED shell text. A token-only match would also accept `echo`
    # mentions, quoted non-execution shapes, heredoc bodies (data, never
    # executed -- empty quoted delimiters included), `bash -c` shapes
    # whose flag lands in $0, syntax-only (`-n`/noexec) interpreter
    # invocations, redirection operands naming a file, and other scripts
    # sharing the suffix -- none of which invoke the point.
    FUNNEL_SCRIPT = "check-funnel-cwd.sh"
    FUNNEL_ARG = "--in-container"
    FUNNEL_SHELLS = frozenset({"bash", "sh", "dash"})
    # `-c` command strings nest (a string may itself run `bash -c ...`);
    # the bound keeps adversarial nesting finite (deeper nests miss,
    # never match).
    FUNNEL_MAX_C_NESTING = 4

    @staticmethod
    def job_section(workflow_text, job):
        """The `job` body of a CI workflow text: lines after the
        two-space `<job>:` job key up to (not including) the next
        two-space job key or top-level key (the real ci.yml shape:
        `jobs:` at column 0, job names at column 2, bodies deeper).
        Blank and comment lines never terminate the section (the real
        job carries a two-space comment block before the next job)."""
        lines = workflow_text.splitlines()
        start = None
        for i, line in enumerate(lines):
            if re.match(r"  %s:\s*(#.*)?$" % re.escape(job), line):
                start = i
                break
        if start is None:
            return ""
        body = []
        for line in lines[start + 1:]:
            if line.strip() == "" or re.match(r"\s*#", line):
                body.append(line)
                continue
            if re.match(r"  \S|^\S", line):
                break
            body.append(line)
        return "\n".join(body)

    @staticmethod
    def haskell_job_section(workflow_text):
        """The `haskell` job body of a CI workflow text (see
        `job_section`)."""
        return TestMatrixRow0.job_section(workflow_text, "haskell")

    # Sentinel for a duplicated step/job `if:` (broken YAML: the
    # workflow is refused, so nothing runs -- never enabled).
    DUPLICATE_IF = object()

    @staticmethod
    def haskell_step_runs(workflow_text):
        """`run:` command texts of jobs.haskell.steps (conditions
        dropped -- the condition-retaining form is
        `haskell_step_run_conditions`)."""
        return [run for run, _ in
                TestMatrixRow0.haskell_step_run_conditions(
                    workflow_text)]

    @staticmethod
    def haskell_step_run_conditions(workflow_text):
        """`(run, condition)` pairs of jobs.haskell.steps (workflow YAML
        subset).

        stdlib-only (the suite runs on base-image python): an
        indentation-driven parse of the workflow shape -- `jobs:` at
        column 0, job names at column 2, `steps:` with `- ` items --
        collecting each step's `run:` value in its single-line, quoted,
        and literal (`|`) / folded (`>`) block forms (chomping and indent
        indicators admitted; block content dedented) PLUS the step's
        `if:` condition (None when absent; the raw single-line value
        otherwise -- comment-stripped and unquoted, exactly like
        single-line `run:` values). YAML `#` comments terminate
        single-line plain scalars; block-scalar lines are literal content
        (shell comment handling happens at match time). Only keys at
        the step's own indent count (`if:` inside deeper block content
        is shell text, not YAML). A duplicated `if:` yields the
        DUPLICATE_IF sentinel (broken YAML -- the workflow is refused,
        so the step never runs). Anything outside the haskell job's
        steps (other jobs, `uses:` lines, job-level comments) yields
        no pair."""
        pairs = []
        for dash_indent, first, body in \
                TestMatrixRow0.job_step_items(workflow_text, "haskell"):
            run = TestMatrixRow0.step_run_text(
                dash_indent, first, body)
            if run is None:
                continue
            pairs.append(
                (run, TestMatrixRow0.haskell_step_condition(
                    dash_indent, first, body)))
        return pairs

    @staticmethod
    def job_steps(workflow_text, job="haskell"):
        """`(run, condition, step_id)` triples of every `job` step in
        order (`run` None for `uses:`-only steps, which still carry
        an id and a condition -- a step prerequisite may be one).
        Same YAML subset as `haskell_step_run_conditions`, which
        keeps returning exactly the run-carrying `(run, condition)`
        pairs (verified by its untouched legs)."""
        triples = []
        for dash_indent, first, body in \
                TestMatrixRow0.job_step_items(workflow_text, job):
            triples.append(
                (TestMatrixRow0.step_run_text(
                    dash_indent, first, body),
                 TestMatrixRow0.haskell_step_condition(
                    dash_indent, first, body),
                 TestMatrixRow0.haskell_step_id(
                    dash_indent, first, body)))
        return triples

    @staticmethod
    def job_step_items(workflow_text, job):
        """Raw `(dash_indent, first, body)` step items of `job`."""
        section = TestMatrixRow0.job_section(workflow_text, job)
        if not section:
            return []
        lines = section.splitlines()
        start = None
        for i, line in enumerate(lines):
            if re.match(r"    steps:\s*(#.*)?$", line):
                start = i
                break
        if start is None:
            return []
        items = []
        cur = None
        for line in lines[start + 1:]:
            if line.strip() == "" or re.match(r"\s*#", line):
                if cur is not None:
                    cur[2].append(line)
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent <= 4:
                break
            dash = re.match(r"^(\s*)-\s+(.*)$", line)
            if dash and indent >= 6:
                if cur is not None:
                    items.append(cur)
                cur = [indent, dash.group(2), []]
            elif cur is not None:
                cur[2].append(line)
        if cur is not None:
            items.append(cur)
        return items

    @staticmethod
    def step_run_text(dash_indent, first, body):
        """One step item's `run:` value (None when absent): the dash
        line's own `run:` or the step-indent `run:` line, in
        single-line, quoted, and literal (`|`) / folded (`>`) block
        forms (chomping and indent indicators admitted; block
        content dedented). YAML `#` comments terminate single-line
        plain scalars; block-scalar lines are literal content. Only
        keys at the step's own indent count."""
        _T = TestMatrixRow0
        key_indent = dash_indent + 2
        keyed = re.match(r"run:\s*(.*)$", first)
        if keyed is not None:
            rest, follow = keyed.group(1), body
        else:
            found = None
            for j, body_line in enumerate(body):
                keyed = re.match(r"^ {%d}run:\s*(.*)$" % key_indent,
                                 body_line)
                if keyed is not None:
                    found = (keyed.group(1), body[j + 1:])
                    break
            if found is None:
                return None
            rest, follow = found
        rest = rest.strip()
        block = re.match(r"^[|>][+-]?\d?\s*(#.*)?$", rest)
        if block is not None:
            content = []
            for follow_line in follow:
                if follow_line.strip() == "":
                    content.append("")
                    continue
                if re.match(r"\s*#", follow_line):
                    content.append(follow_line)
                    continue
                findent = (len(follow_line)
                           - len(follow_line.lstrip(" ")))
                if findent <= key_indent:
                    break
                content.append(follow_line)
            indents = [len(c) - len(c.lstrip(" ")) for c in content
                       if c.strip() != ""]
            cut = min(indents) if indents else 0
            content = [c[cut:] if c.strip() != "" else ""
                       for c in content]
            if rest[0] == ">":
                paras, para = [], []
                for chunk in content:
                    if chunk == "":
                        if para:
                            paras.append(" ".join(para))
                            para = []
                        paras.append("")
                    else:
                        para.append(chunk)
                if para:
                    paras.append(" ".join(para))
                run = "\n".join(paras)
            else:
                run = "\n".join(content)
        elif rest == "":
            return None
        else:
            run = _T.unquote_scalar(
                _T.strip_yaml_comment(rest))
        return run

    @staticmethod
    def haskell_step_id(dash_indent, first, body):
        """One step item's `id:` value (None when absent): the dash
        line's own `id:` or the step-indent `id:` line, whichever the
        item carries (deeper lines are block content, never keys).
        Two `id:` keys yield a fresh unmatchable object (broken
        YAML -- the id never resolves, fail closed)."""
        found = []
        keyed = re.match(r"id:\s*(.*)$", first)
        if keyed is not None:
            found.append(keyed.group(1))
        key_indent = dash_indent + 2
        for body_line in body:
            keyed = re.match(r"^ {%d}id:\s*(.*)$" % key_indent,
                             body_line)
            if keyed is not None:
                found.append(keyed.group(1))
        if len(found) > 1:
            return object()
        if not found:
            return None
        return TestMatrixRow0.unquote_scalar(
            TestMatrixRow0.strip_yaml_comment(found[0]))

    @staticmethod
    def haskell_step_condition(dash_indent, first, body):
        """One step item's `if:` value (None when absent): the dash
        line's own `if:` or the step-indent `if:` line, whichever the
        item carries (deeper lines are block content, never keys).
        Two `if:` keys yield DUPLICATE_IF (broken YAML)."""
        found = []
        keyed = re.match(r"if:\s*(.*)$", first)
        if keyed is not None:
            found.append(keyed.group(1))
        key_indent = dash_indent + 2
        for body_line in body:
            keyed = re.match(r"^ {%d}if:\s*(.*)$" % key_indent,
                             body_line)
            if keyed is not None:
                found.append(keyed.group(1))
        if len(found) > 1:
            return TestMatrixRow0.DUPLICATE_IF
        if not found:
            return None
        return TestMatrixRow0.unquote_scalar(
            TestMatrixRow0.strip_yaml_comment(found[0]))

    @staticmethod
    def job_condition(workflow_text, job="haskell"):
        """The `job`'s own `if:` value (None when absent): the
        4-space `if:` key ANYWHERE in the job mapping (key order
        never matters -- a job-level `if:` after `steps:` reads
        the same as one before it; step-level `if:` lines sit
        deeper and never match the 4-space key). Two `if:` keys
        yield DUPLICATE_IF (broken YAML)."""
        section = TestMatrixRow0.job_section(workflow_text, job)
        if not section:
            return None
        found = []
        for line in section.splitlines():
            keyed = re.match(r"^    if:\s*(.*)$", line)
            if keyed is not None:
                found.append(keyed.group(1))
        if len(found) > 1:
            return TestMatrixRow0.DUPLICATE_IF
        if not found:
            return None
        return TestMatrixRow0.unquote_scalar(
            TestMatrixRow0.strip_yaml_comment(found[0]))

    @staticmethod
    def haskell_job_condition(workflow_text):
        """The haskell job's own `if:` value (see `job_condition`)."""
        return TestMatrixRow0.job_condition(workflow_text, "haskell")

    @staticmethod
    def job_needs(workflow_text, job):
        """The `job`'s `needs:` job names in order ([] when absent):
        the 4-space `needs:` key ANYWHERE in the job mapping (key
        order never matters -- a job-level `needs:` after `steps:`
        reads the same as one before it; step lines sit deeper
        and never match the 4-space key) -- a scalar (`needs:
        other`), a flow list (`needs: [a, b]`), or a block list
        (`needs:` plus 6-space `- item` lines, blanks/comments
        skipped). YAML `#` comments terminate scalars; names
        unquote; every name must be a plain job id. A duplicated
        `needs:` key, an unparseable value, a wrong-indent item,
        or a non-id name yields None (broken -- the job never
        runs, fail closed)."""
        _T = TestMatrixRow0
        section = _T.job_section(workflow_text, job)
        if not section:
            return []
        lines = section.splitlines()
        found = None
        block_start = None
        for pos, line in enumerate(lines):
            keyed = re.match(r"^    needs:\s*(.*)$", line)
            if keyed is None:
                continue
            if found is not None:
                return None  # duplicated key: broken
            found = keyed.group(1)
            block_start = pos + 1
        if found is None:
            return []
        rest = _T.strip_yaml_comment(found).strip()

        def valid(names):
            if not names:
                return None
            for name in names:
                if re.match(r"^[A-Za-z0-9_-]+$", name) is None:
                    return None
            return names

        if rest == "":
            names = []
            for line in lines[block_start:]:
                if line.strip() == "" or re.match(r"\s*#", line):
                    continue
                item = re.match(r"^      - \s*(.+?)\s*$", line)
                if item is None:
                    break
                names.append(_T.unquote_scalar(
                    _T.strip_yaml_comment(item.group(1))))
            return valid(names)
        if rest.startswith("["):
            closed = re.match(r"^\[(.*)\]$", rest)
            if closed is None:
                return None  # unclosed flow list: broken
            inner = closed.group(1)
            if inner.strip() == "":
                return []
            if "[" in inner or "]" in inner:
                return None  # nested: broken
            return valid([
                _T.unquote_scalar(piece.strip())
                for piece in inner.split(",")])
        return valid([_T.unquote_scalar(rest)])

    @staticmethod
    def condition_has_always_term(condition):
        """True when the `if:` condition carries a top-level
        `always()` conjunct (same normalization as the
        evaluators: YAML unquote/comment-strip, `${{ }}` unwrap;
        then some `&&` factor is `always()` after
        paren-stripping -- the name reads case-insensitively).
        A disjunctive, empty, or unbalanced condition never
        qualifies (the enabled evaluator disables disjunctions
        outright, so an `always()` hiding behind `||` enables
        nothing)."""
        _T = TestMatrixRow0
        if condition is None or condition is _T.DUPLICATE_IF:
            return False
        text = _T.unquote_scalar(
            _T.strip_yaml_comment(condition)).strip()
        if text.startswith("${{") and text.endswith("}}"):
            text = text[3:-2].strip()
        elif text.startswith("${{") or text.endswith("}}"):
            return False
        if text == "":
            return False
        if _T.condition_has_top_or(text):
            return False
        return any(
            _T.condition_strip_parens(part.strip()).lower()
            == "always()"
            for part in _T.condition_split_top_and(text))

    @staticmethod
    def job_runs_on_route(workflow_text, job, route, _seen=()):
        """True when `job` RUNS on `route`: its own condition
        enables it there (the existing enabled evaluator) AND
        every transitive `needs:` prerequisite CAN SUCCEED there
        -- each needed job itself runs on the route (recursion
        bottoms at need-less jobs). The implicit-success rule
        mirrors the platform: a job whose needs cannot all
        succeed is SKIPPED on the route -- UNLESS its own
        condition carries a top-level `always()` term (which
        runs regardless of need outcomes, per the existing
        evaluator's `always()`-true rule). `failure()` /
        `cancelled()` never unblock a skipped need (the
        existing evaluator disables them everywhere -- a
        skipped need is not a failed one). A missing job, an
        unknown need, a broken `needs:` value, or a need cycle
        fails closed (the job never runs). The workflow's `on:`
        triggers must admit the route first (a route the triggers
        exclude runs no job there -- the main trigger removed
        from ci.yml unproves every main cell while PR stays
        passing)."""
        _T = TestMatrixRow0
        if not _T.workflow_admits_route(workflow_text, route):
            return False  # triggers exclude this route: nothing runs
        if job in _seen:
            return False  # need cycle: broken
        if job not in _T.workflow_job_names(workflow_text):
            return False  # unknown job: broken
        needs = _T.job_needs(workflow_text, job)
        if needs is None:
            return False  # broken needs: fail closed
        condition = _T.job_condition(workflow_text, job)
        if not _T.step_condition_enabled(condition, route):
            return False
        if all(_T.job_runs_on_route(
                workflow_text, need, route, _seen + (job,))
               for need in needs):
            return True
        return _T.condition_has_always_term(condition)

    # The frozen stage-6 funnel-step predicate shape (per-step table):
    # a status function plus the push skip check plus the build
    # prerequisite. The evaluator accepts this FAMILY (any order,
    # either quote style), not one literal string.
    FUNNEL_SKIP_PREDICATE = (
        "${{ success() && needs.route.outputs.skip != 'true'"
        " && steps.build.outcome == 'success' }}")
    # Fixture sentinel: a conditioned-texts file carries NO `id:
    # build` step at all (vs None = an unconditioned, enabled one).
    NO_BUILD_STEP = object()
    # Route event values for per-route shell reachability: the
    # `GITHUB_EVENT_NAME` each gate route runs under (ci.yml triggers
    # on pull_request + main/tags pushes + dispatch; push-fast on
    # branch pushes -- both push families carry event `push`; the
    # spec's MAIN is the post-merge push, so main runs the full
    # matrix under `push`, same as PR under `pull_request`).
    ROUTE_EVENTS = {"pr": "pull_request", "main": "push", "push": "push"}
    # Per-route known GITHUB_REF (the spec routes by EVENT + REF:
    # full CI runs on `pull_request` events, pushes to
    # `refs/heads/main`, pushes to `refs/tags/**`, and
    # `workflow_dispatch`; ci.yml's own trigger is main + tags +
    # pull_request + dispatch). The main route runs at an exact
    # literal; the PR route runs at the merge-ref SHAPE
    # (`refs/pull/<n>/merge` with an unknown n -- the platform
    # value for pull_request events, so a literal that could be a
    # merge ref stays undecided there); the push route runs at an
    # unknown branch ref (any non-main branch), so ref
    # comparisons stay undecided there. Unknown refs fail closed
    # (may-analysis keeps the tail live).
    PR_MERGE_REF = object()
    ROUTE_REFS = {"pr": PR_MERGE_REF, "main": "refs/heads/main",
                  "push": None}
    PR_MERGE_REF_RE = re.compile(r"^refs/pull/[0-9]+/merge$")
    # Fixed non-main branch-name probes for the push-route trigger
    # existential (all valid `git check-ref-format` branch names --
    # probed): a glob filter admitting ANY probe provably admits
    # an eligible push ref. Probe-incomplete by design (a filter
    # matching only outside this set reads as refusing -- fail
    # closed for presence), so exotic push triggers stay
    # unproven, never credited.
    PUSH_BRANCH_PROBES = (
        "a", "b", "A", "1", "v1", "v1.2", "a0", "0a", "zz149",
        "zz149/zz2", "mainx", "xmain", "release", "feature/login",
    )

    # GitHub `on:` trigger semantics assumed by the admission
    # gate (grounded in the platform docs): `branches` / `tags`
    # select their ref kind -- defining only one excludes the
    # other kind ("If you define only tags or only branches, the
    # workflow won't run for events affecting the undefined Git
    # ref"); with neither, both run. `branches` with
    # `branches-ignore` (or `tags` with `tags-ignore`) together
    # invalidate the workflow (never runs). Patterns are fnmatch
    # globs over the SHORT ref name (`*`, `**`, `?`, `[...]` --
    # `fnmatch`'s `*` crosses `/` where GitHub's does not, but
    # the gated routes are single-segment (`main`) or
    # existential, where the two agree); a `!`-led pattern
    # excludes (order-insensitive: any matching exclusion wins --
    # an approximation, since no live or fixture shape uses
    # `!`). `paths` filters are unmodeled (presence credited
    # regardless -- documented miss).

    @staticmethod
    def workflow_on_block(workflow_text):
        """`(events, push)` of the workflow's top-level `on:`
        trigger block, or None when no top-level `on:` key exists
        (a minimal fixture text -- admitted everywhere, see
        `workflow_admits_route`; real workflows always carry
        `on:`). `events` is the set of event names from the
        scalar (`on: push`), flow-list (`on: [push,
        pull_request]`), or mapping (event keys with their filter
        mappings) forms; `push` maps the `push`-event filter
        names (`branches`, `tags`, `branches-ignore`,
        `tags-ignore`) to their pattern lists (flow-list, block
        `- item` list, or lenient single scalar -- other keys
        like `paths` ignored). A malformed block (unclosed flow
        list, duplicated `on:`/event/filter keys, garbage event
        values) reads as `(set(), {})` -- an invalid workflow
        never runs, so no route is admitted (fail closed)."""
        _T = TestMatrixRow0
        lines = workflow_text.splitlines()
        hits = [pos for pos, line in enumerate(lines)
                if re.match(r"^on:\s*(.*)$", line)]
        if not hits:
            return None
        if len(hits) > 1:
            return (set(), {})  # duplicated `on:`: invalid
        rest = _T.strip_yaml_comment(
            re.match(r"^on:\s*(.*)$", lines[hits[0]]).group(1)).strip()
        if rest != "":
            if rest.startswith("["):
                closed = re.match(r"^\[(.*)\]$", rest)
                if closed is None or "[" in closed.group(1) \
                        or "]" in closed.group(1):
                    return (set(), {})  # unclosed/nested: invalid
                inner = closed.group(1).strip()
                if inner == "":
                    return (set(), {})
                events = set()
                for piece in inner.split(","):
                    name = _T.unquote_scalar(piece.strip())
                    if name == "":
                        return (set(), {})
                    events.add(name)
                return (events, {})
            return ({_T.unquote_scalar(rest)}, {})

        def flow_list(value):
            closed = re.match(r"^\[(.*)\]$", value)
            if closed is None or "[" in closed.group(1) \
                    or "]" in closed.group(1):
                return None  # unclosed/nested: invalid
            inner = closed.group(1).strip()
            if inner == "":
                return []
            return [_T.unquote_scalar(piece.strip())
                    for piece in inner.split(",")]

        events, push = set(), {}
        seen_events = set()
        pos, total = hits[0] + 1, len(lines)
        while pos < total:
            line = lines[pos]
            if line.strip() == "" or re.match(r"\s*#", line):
                pos += 1
                continue
            if re.match(r"^\S", line):
                break  # next top-level key
            keyed = re.match(r"^  ([A-Za-z0-9_-]+):\s*(.*)$", line)
            if keyed is None:
                return (set(), {})  # stray indent: invalid
            event, value = keyed.group(1), _T.strip_yaml_comment(
                keyed.group(2)).strip()
            if event in seen_events or value != "":
                return (set(), {})  # duplicated/garbage: invalid
            seen_events.add(event)
            events.add(event)
            pos += 1
            if event != "push":
                # Other events' sub-keys (`inputs:`, base
                # `branches:` -- presence only): skipped.
                while pos < total:
                    sub = lines[pos]
                    if sub.strip() == "" \
                            or re.match(r"\s*#", sub):
                        pos += 1
                        continue
                    if re.match(r"^  \S|^\S", sub):
                        break
                    pos += 1
                continue
            seen_filters = set()
            while pos < total:
                sub = lines[pos]
                if sub.strip() == "" or re.match(r"\s*#", sub):
                    pos += 1
                    continue
                if re.match(r"^  \S|^\S", sub):
                    break  # next event or top-level key
                keyed = re.match(
                    r"^    (branches|tags|branches-ignore|"
                    r"tags-ignore):\s*(.*)$", sub)
                if keyed is None:
                    if re.match(r"^    [A-Za-z0-9_-]+:", sub):
                        pos += 1  # other filter (`paths`): ignored
                        continue
                    return (set(), {})  # stray indent: invalid
                name, value = keyed.group(1), _T.strip_yaml_comment(
                    keyed.group(2)).strip()
                if name in seen_filters:
                    return (set(), {})  # duplicated: invalid
                seen_filters.add(name)
                pos += 1
                if value.startswith("["):
                    parsed = flow_list(value)
                    if parsed is None:
                        return (set(), {})
                    push[name] = parsed
                elif value != "":
                    push[name] = [value]  # lenient single scalar
                else:
                    items = []
                    while pos < total:
                        item = lines[pos]
                        if item.strip() == "" \
                                or re.match(r"\s*#", item):
                            pos += 1
                            continue
                        matched = re.match(
                            r"^      - \s*(.+?)\s*$", item)
                        if matched is None:
                            break
                        items.append(_T.unquote_scalar(
                            _T.strip_yaml_comment(matched.group(1))))
                        pos += 1
                    push[name] = items
        return (events, push)

    @staticmethod
    def workflow_filter_match(patterns, short):
        """True when the GitHub filter glob list admits the SHORT
        ref name: some non-`!` pattern fnmatches it and no `!`
        exclusion does (a `refs/heads/`-led pattern spells the
        full ref -- tolerated by stripping to the short name
        first; an empty/wholly-excluded list admits nothing)."""
        _T = TestMatrixRow0
        positives = [pat for pat in patterns
                     if not pat.startswith("!")]
        if not any(_T.workflow_pattern_matches(pat, short)
                   for pat in positives):
            return False
        return not any(
            _T.workflow_pattern_matches(pat[1:], short)
            for pat in patterns if pat.startswith("!"))

    @staticmethod
    def workflow_pattern_matches(pattern, short):
        """True when one GitHub filter glob matches the SHORT ref
        name (fnmatch; a `refs/heads/` prefix stripped first so
        full-ref spellings match too)."""
        heads = TestMatrixRow0.REF_HEADS_PREFIX
        if pattern.startswith(heads):
            pattern = pattern[len(heads):]
        return fnmatch.fnmatchcase(short, pattern)

    @staticmethod
    def workflow_push_filter_valid(push):
        """False when the push filter mapping combines `branches`
        with `branches-ignore` (or `tags` with `tags-ignore`) --
        the platform rejects the combination, so the workflow
        never runs."""
        if "branches" in push and "branches-ignore" in push:
            return False
        if "tags" in push and "tags-ignore" in push:
            return False
        return True

    @staticmethod
    def workflow_push_admits_main(push):
        """True when the `push`-event filters admit a push to
        `refs/heads/main`: branches-ignored main never runs; a
        `branches` list decides by glob; without one, any
        tags-side filter excludes branch pushes (the only-tags
        rule); otherwise every branch runs."""
        _T = TestMatrixRow0
        if not _T.workflow_push_filter_valid(push):
            return False
        ignored = push.get("branches-ignore")
        if ignored is not None and any(
                _T.workflow_pattern_matches(pat, "main")
                for pat in ignored):
            return False
        branches = push.get("branches")
        if branches is not None:
            return _T.workflow_filter_match(branches, "main")
        if "tags" in push or "tags-ignore" in push:
            return False  # only-tags: no branch push runs
        return True

    @staticmethod
    def workflow_push_admits_some_branch(push):
        """True when the `push`-event filters admit SOME eligible
        push-fast ref (a branch other than main -- the push
        route's existential): without a `branches` list, any
        tags-side filter excludes branch pushes (the only-tags
        rule) and a match-all ignore excludes the rest;
        otherwise some positive must provably match a surviving
        probe (a literal other than main, or a glob matching a
        fixed non-main probe while every exclusion and ignore
        misses it). Sound (a hit names an eligible ref) but
        probe-incomplete (exotic-only filters read as refusing
        -- fail closed for presence)."""
        _T = TestMatrixRow0
        if not _T.workflow_push_filter_valid(push):
            return False
        ignored = push.get("branches-ignore", [])

        def ignored_covers_all():
            return any(pat in ("*", "**") for pat in ignored)

        def survives(name):
            if any(_T.workflow_pattern_matches(pat, name)
                   for pat in ignored):
                return False
            return True

        branches = push.get("branches")
        if branches is None:
            if "tags" in push or "tags-ignore" in push:
                return False  # only-tags: no branch push runs
            return not ignored_covers_all()
        if ignored_covers_all():
            return False
        positives = [pat for pat in branches
                     if not pat.startswith("!")]
        exclusions = [pat[1:] for pat in branches
                      if pat.startswith("!")]
        if any(pat in ("*", "**") for pat in exclusions):
            return False
        for pat in positives:
            probe = pat
            heads = _T.REF_HEADS_PREFIX
            if probe.startswith(heads):
                probe = probe[len(heads):]
            if any(char in probe for char in "*?[]!+\\"):
                candidates = [name for name in _T.PUSH_BRANCH_PROBES
                              if _T.workflow_pattern_matches(pat, name)]
            else:
                candidates = [probe] if probe != "" else []
            for name in candidates:
                if name == "main" or name == "":
                    continue
                if any(_T.workflow_pattern_matches(exc, name)
                       for exc in exclusions):
                    continue
                if survives(name):
                    return True
        return False

    @staticmethod
    def workflow_admits_route(workflow_text, route):
        """True when the workflow's `on:` triggers admit `route`
        -- `pr` (a `pull_request` event is present -- presence
        only, its base filters ignored), `main` (a `push` event
        whose branches filters admit `refs/heads/main`), or
        `push` (a `push` event admitting some non-main branch).
        A workflow WITHOUT an `on:` block admits every route (a
        minimal fixture text carries only jobs/steps -- real
        workflows always carry `on:`); a malformed block admits
        none (an invalid workflow never runs). Proven-enabled
        collectors yield EMPTY sets on unadmitted routes (a main
        trigger removed from ci.yml unproves every main cell
        while PR stays passing); may-run exclusion checks stay
        trigger-blind (a violation counts even where the trigger
        is broken)."""
        _T = TestMatrixRow0
        parsed = _T.workflow_on_block(workflow_text)
        if parsed is None:
            return True
        events, push = parsed
        if route == "pr":
            return "pull_request" in events
        if route == "main":
            if "push" not in events:
                return False
            return _T.workflow_push_admits_main(push)
        if route == "push":
            if "push" not in events:
                return False
            return _T.workflow_push_admits_some_branch(push)
        return False

    @staticmethod
    def step_condition_enabled(condition, route, steps=(), index=None):
        """True when a job-step `if:` condition enables its step on
        a route: `"pr"` (the ci.yml PR route), `"main"` (the ci.yml
        post-merge-push route -- full CI matrix, same as PR), or
        `"push"` (the push-fast branch-push route). `steps` is
        the job's `[(step_id, condition)]` in order and `index` the
        position of the step carrying `condition` (both default to
        no context -- used for job-level conditions, where a step
        prerequisite can never resolve).

        No condition enables everywhere; a statically-false
        condition (`false`, `${{ false }}`) enables nowhere. Any
        other condition must be a `&&` conjunction of recognized
        enabling terms (status `success()`/`always()`, the planned
        skip term `needs.route.outputs.skip != 'true'`, `steps.<id>
        .outcome == 'success'` prerequisites, `true`,
        `github.event_name` / `github.ref` ==/!= string-literal
        comparisons and `startsWith(github.ref, '<prefix>')`
        terms (with `!`-negation), decided per route -- the
        round-21 "workflow event terms stay disabled" decision is
        SUPERSEDED: a push bench gated `if: github.event_name ==
        'push'` RUNS on push and must count there, as does one
        gated `if: startsWith(github.ref, 'refs/heads/')` (push
        refs always start with `refs/heads/` -- push-fast
        triggers on branch pushes except main, no tags));
        disjunctions, non-startsWith negations,
        `failure()`/`cancelled()` (which run only off the
        normal path), and anything else unrecognized disables
        everywhere (fail closed -- the step is not proven to
        run).

        A `steps.<id>.outcome == 'success'` prerequisite term
        RESOLVES its id to an EARLIER step of the SAME job (same
        `steps` list, strictly smaller position -- a step cannot
        depend on itself or on a later step) and holds exactly
        when that step CAN SUCCEED on the route -- the same
        enabled-on-route evaluation applied to the prerequisite's
        own condition (statically-false disables, planned-skip
        terms evaluate per route, nested prerequisites resolve
        transitively against still-earlier steps, which keeps the
        recursion acyclic by construction). A missing id, an
        ambiguous id (several earlier steps share it), or a
        prerequisite that cannot succeed disables the dependent
        step (fail closed -- success is not established).

        The planned skip term evaluates per route. On the PR and
        main routes the push skip rule never applies (the design
        routes full CI to pull_request/main/tags/dispatch
        unconditionally and subjects ONLY branch pushes to the skip
        rule), so the term holds and the step is enabled. On the
        push route the
        term holds on every push run except a deliberate skip (skip
        ONLY for an exact-match open PR -- same-response head SHA
        equal to the pushed SHA, mergeable exactly true -- else run
        limited, including fail-open to limited when the route
        decision is empty); deliberate-skip suppression is the
        planned behavior (coverage never relies on the skip rule --
        the required PR-full aggregator covers it), so the planned
        skip-gated step counts as the push-route execution point.
        Both verdicts ground in the frozen stage-6 route-job graph
        (unconditioned prerequisites, skip-gated steps, the haskell
        `always()` job form) and the stage-9 activation rewrite
        (which drops only staged guard clauses, keeping these
        terms)."""
        _T = TestMatrixRow0
        if condition is None:
            return True
        if condition is _T.DUPLICATE_IF:
            return False
        text = _T.unquote_scalar(
            _T.strip_yaml_comment(condition)).strip()
        if text.startswith("${{") and text.endswith("}}"):
            text = text[3:-2].strip()
        elif text.startswith("${{") or text.endswith("}}"):
            return False  # unbalanced wrapper: broken expression
        if text == "":
            return False
        text = _T.condition_rewrite_bang_operand_comparisons(text)
        if text.lower() == "true":
            return True
        if text.lower() == "false":
            return False
        if _T.condition_has_top_or(text):
            return False  # disjunctions: not modeled
        return all(_T.condition_term_enabled(part, route, steps, index)
                   for part in _T.condition_split_top_and(text))

    @staticmethod
    def condition_term_enabled(term, route, steps=(), index=None):
        """True when one `&&` conjunct of a step condition is a
        recognized enabling term on `route` (see
        `step_condition_enabled` for the per-route skip rule, the
        prerequisite-resolution rule, and the per-route event/ref
        rule). Leading `!`s negate ONLY a `startsWith(...)`
        remainder (any other negated term, and any non-leading
        negation, stays disabled -- negation is modeled for
        startsWith alone)."""
        _T = TestMatrixRow0
        term = _T.condition_strip_parens(term.strip())
        saw_bang = False
        negated = False
        while term.startswith("!"):
            saw_bang = True
            negated = not negated
            term = _T.condition_strip_parens(term[1:].strip())
        if _T.condition_has_top_not(term):
            return False  # a non-leading negation: not modeled
        squashed = _T.condition_squash_space(term)
        startswith_decided = _T.condition_startswith_term_decided(
            squashed, route)
        if startswith_decided is not None:
            if negated:
                return not startswith_decided
            return startswith_decided
        if saw_bang:
            return False  # negation only modeled for startsWith
        if term.lower() == "true":
            return True
        if term.lower() == "false":
            return False
        lowered = term.lower()
        if lowered == "success()" or lowered == "always()":
            return True
        if lowered == "failure()" or lowered == "cancelled()":
            return False
        event_decided = _T.condition_event_term_decided(
            squashed, route)
        if event_decided is not None:
            return event_decided
        ref_decided = _T.condition_ref_term_decided(squashed, route)
        if ref_decided is not None:
            return ref_decided
        if _T.condition_is_skip_term(squashed):
            # The planned skip term: enabled on the PR and main
            # routes (the skip rule governs push runs only) and
            # accepted on the push route exactly per the skip rule's
            # semantics (runs every push run except a deliberate
            # skip -- the planned execution; see
            # step_condition_enabled).
            return route in ("pr", "main", "push")
        step_id = _T.condition_outcome_step_id(squashed)
        if step_id is not None:
            # A success prerequisite: the referenced id must resolve
            # to exactly one EARLIER step of the same job, and that
            # step must itself be enabled on the route (a skipped
            # prerequisite never succeeds). Anything else -- no
            # context, a missing or ambiguous id, a disabled
            # prerequisite -- fails closed.
            if index is None:
                return False
            matches = [pos for pos, (prior_id, _) in enumerate(steps)
                       if pos < index and prior_id == step_id]
            if len(matches) != 1:
                return False
            return _T.step_condition_enabled(
                steps[matches[0]][1], route, steps, matches[0])
        return False

    @staticmethod
    def condition_event_term_decided(squashed, route):
        """True/False when the squashed conjunct is a
        `github.event_name` ==/!= string-literal comparison
        (either operand order, either quote style) -- decided
        against the route's event value (the event is known on
        every route; GitHub ignores case when comparing
        strings (the expressions docs, stated twice; the
        runner's `AbstractEqual` compares strings
        `OrdinalIgnoreCase`), so the literal reads lowercased
        -- the round-27 case-sensitive decision is SUPERSEDED)
        -- else None (not an event term)."""
        _T = TestMatrixRow0
        match = re.match(
            r"^(?:github\.event_name(==|!=)(['\"])(.*)\2"
            r"|(['\"])(.*)\4(==|!=)github\.event_name)$",
            squashed)
        if match is None:
            return None
        if match.group(1) is not None:
            op, literal = match.group(1), match.group(3)
        else:
            op, literal = match.group(6), match.group(5)
        matched = (literal.lower() == _T.ROUTE_EVENTS[route])
        if op == "!=":
            matched = not matched
        return matched

    # Known ref SHAPE prefixes (branch pushes always run at
    # `refs/heads/<branch>`; PR runs at `refs/pull/<n>/merge`
    # with an unknown n -- see ROUTE_REFS).
    REF_HEADS_PREFIX = "refs/heads/"
    REF_PULL_PREFIX = "refs/pull/"
    REF_MERGE_SUFFIX = "/merge"

    @staticmethod
    def ref_shape_startswith_verdict(shape, prefix):
        """True/False when the KNOWN ref SHAPE decides a literal
        prefix test for `prefix` -- every shape member starts
        with it (True) or none does (False) -- else None (some
        do: undecided). `shape` is `"merge"` (the PR route's
        `refs/pull/<n>/merge` with an unknown n: a prefix at or
        above `refs/pull/` decides True; past it the leading
        digit run must fit a PR number and the rest must fit a
        `/merge` prefix, else False) or `"branch"` (the push
        route's `refs/heads/<branch>` -- push-fast triggers on
        branch pushes except main, no tags, so every push ref
        starts with `refs/heads/`: a prefix at or above it
        decides True; past it some branch fits (undecided);
        anything diverging decides False). GitHub's `startsWith`
        is NOT case sensitive (the expressions docs), so the
        prefix reads lowercased (the shape skeletons are
        lowercase already; digits never shift)."""
        _T = TestMatrixRow0
        prefix = prefix.lower()
        if shape == "merge":
            base = _T.REF_PULL_PREFIX
            if base.startswith(prefix):
                return True
            if not prefix.startswith(base):
                return False  # diverges: no merge ref fits
            rest = prefix[len(base):]
            index = 0
            while index < len(rest) \
                    and rest[index] in "0123456789":
                index += 1
            head, tail = rest[:index], rest[index:]
            if not head:
                return False  # a digit sits past the base
            if tail == "" \
                    or _T.REF_MERGE_SUFFIX.startswith(tail):
                return None  # some PR number fits: undecided
            return False
        base = _T.REF_HEADS_PREFIX
        if base.startswith(prefix):
            return True
        if not prefix.startswith(base):
            return False  # diverges: no branch ref fits
        return None  # extends into the branch name: undecided

    @staticmethod
    def condition_startswith_term_decided(squashed, route):
        """True/False when the squashed conjunct is a
        `startsWith(github.ref, '<prefix>')` term (that argument
        order, either quote style; the function name reads
        case-insensitively -- the runner resolves
        `WellKnownFunctions` `OrdinalIgnoreCase`, so
        `STARTSWITH(...)` is the same term) -- decided per
        route against the route's known ref (the main ref
        exactly, the PR merge-ref shape and the push branch
        shape via `ref_shape_startswith_verdict`; GitHub's
        `startsWith` is NOT case sensitive, so the prefix
        reads lowercased) -- else None (not a startsWith term,
        OR an undecided shape: a PR number the prefix only
        partly pins, a branch-specific prefix on push). The
        undecided shape returns None -- NOT False -- so the
        indeterminate result survives THROUGH negation (Kleene
        NOT: ¬Unknown is Unknown, never True -- the runner's
        own `Not`/`And`/`Or` nodes lift to Kleene tables over
        Unknown, and required coverage demands DEFINITE truth:
        the caller maps None to unproven WITHOUT negating, so
        a `!`-gated step on an indeterminate prefix is not
        proven to run; the round-27 collapse-then-negate is
        SUPERSEDED)."""
        _T = TestMatrixRow0
        match = re.match(
            r"^(?i:startsWith)\(github\.ref,(['\"])(.*)\1\)$",
            squashed)
        if match is None:
            return None
        prefix = match.group(2).lower()
        if route == "main":
            return _T.ROUTE_REFS["main"].startswith(prefix)
        if route == "pr":
            return _T.ref_shape_startswith_verdict(
                "merge", prefix)
        if route == "push":
            return _T.ref_shape_startswith_verdict(
                "branch", prefix)
        return None

    @staticmethod
    def push_ref_is_eligible(literal):
        """True when the plain ref literal CAN spell an eligible
        push-fast ref under GitHub's case-insensitive `==`: any
        `refs/heads/<nonempty branch>` spelling, lowercased --
        INCLUDING main-spellings. Branch triggers are
        case-sensitive (git refs are), so push-fast admits a
        branch `Main` (ref `refs/heads/Main`) that the
        case-insensitive `==` reads as main -- hence even
        `github.ref == 'refs/heads/main'` holds on an eligible
        push (the round-27 exact-main exclusion is SUPERSEDED
        for expression equality; the shell `[`/`[[` ref tests
        keep their case-sensitive POSIX rule and never call
        here)."""
        _T = TestMatrixRow0
        lowered = literal.lower()
        if not lowered.startswith(_T.REF_HEADS_PREFIX):
            return False
        return lowered[len(_T.REF_HEADS_PREFIX):] != ""

    @staticmethod
    def step_condition_may_run(condition, route, steps=(), index=None):
        """True when a job-step `if:` condition MAY enable its step
        on `route` -- the step CAN run on at least one eligible
        run of the route (unknown refs fail OPEN here, unlike
        `step_condition_enabled`, which fails closed). Serves the
        push EXCLUSION checks only (a bench that CAN run on an
        eligible push violates, even conditionally): presence
        checks keep the enabled evaluator (proven execution).

        The may rule extends the ref-space terms (evaluated
        against the route's eligible-ref space): a `startsWith`
        / `github.ref` ==/!= term (with `!`-negation) may-runs
        iff it overlaps at least one eligible ref (push: any
        branch -- even main-spellings, via case-variant
        branches, since `==` ignores case while triggers do
        not; PR: any merge ref; main: the exact ref).
        Disjunctions evaluate as OR over their disjuncts
        (ANY may-holding arm runs the step on some eligible
        run -- a bench gated on either of two branch prefixes
        runs on matching pushes); each disjunct is an AND over
        its conjuncts exactly as before (a parenthesized
        disjunction inside a conjunct recurses the same way).
        A negated compound (NOT over OR/AND of ref predicates)
        evaluates De Morgan-style (a negated disjunction holds
        where every arm fails -- joint ref-constraint
        satisfiability over the eligible space; a negated
        conjunction holds where any factor fails). Status
        predicates evaluate OVER POSSIBLE RUN STATES (all-ok /
        failed / canceled -- see `condition_direct_status_states`):
        a guard CAN hold iff some state satisfies it
        (`!cancelled()` holds on ordinary uncancelled runs, so
        it may-runs), and ABSENCE is credited only on PROOF
        that no state satisfies the guard (a direct status
        contradiction -- `cancelled() && !cancelled()` -- or
        an empty NOT-OR state intersection). Everything else
        mirrors the enabled evaluator exactly (event terms
        decided, planned-skip per route, prerequisites resolved
        with may-recursion, non-ref non-status negations /
        anything unrecognized false): unrecognized conditions
        stay conservative misses here (a bench gated behind an
        unmodeled expression still escapes -- documented, same
        miss class as before; the old off-normal-path miss for
        `failure()`/`cancelled()` is CLOSED -- they hold in
        their states)."""
        _T = TestMatrixRow0
        if condition is None:
            return True
        if condition is _T.DUPLICATE_IF:
            return False
        text = _T.unquote_scalar(
            _T.strip_yaml_comment(condition)).strip()
        if text.startswith("${{") and text.endswith("}}"):
            text = text[3:-2].strip()
        elif text.startswith("${{") or text.endswith("}}"):
            return False  # unbalanced wrapper: broken expression
        if text == "":
            return False
        text = _T.condition_rewrite_bang_operand_comparisons(text)
        if text.lower() == "true":
            return True
        if text.lower() == "false":
            return False
        return _T.condition_expr_may_run(text, route, steps, index)

    @staticmethod
    def condition_expr_may_run(text, route, steps, index):
        """True when the (wrapper-stripped) expression MAY hold on
        `route`: OR over top-level `||` disjuncts (any one
        may-holding suffices), each disjunct an AND over its
        top-level `&&` conjuncts."""
        _T = TestMatrixRow0
        if _T.condition_has_top_or(text):
            return any(
                _T.condition_conjunction_may_run(
                    part, route, steps, index)
                for part in _T.condition_split_top_or(text))
        return _T.condition_conjunction_may_run(
            text, route, steps, index)

    @staticmethod
    def condition_conjunction_may_run(text, route, steps, index):
        """True when every top-level `&&` factor of the (OR-free)
        text MAY hold on `route` -- AND the DIRECT status
        literals across the factors are JOINTLY satisfiable
        (their run-state sets intersect non-empty: a guard
        whose status terms no single run state satisfies --
        `cancelled() && !cancelled()` -- is provably false in
        every state, so absence is credited; every other
        factor is state-independent, so direct literals carry
        the whole status constraint)."""
        _T = TestMatrixRow0
        parts = _T.condition_split_top_and(text)
        allowed = _T.RUN_STATES_ALL
        for part in parts:
            states = _T.condition_direct_status_states(part)
            if states is not None:
                allowed = allowed & states
                if not allowed:
                    return False
        return all(
            _T.condition_factor_may_run(part, route, steps, index)
            for part in parts)

    @staticmethod
    def condition_factor_may_run(part, route, steps, index):
        """True when one `&&` factor MAY hold on `route`: a
        parenthesized disjunction recurses through the OR
        evaluator; anything else evaluates as a single may-term
        (a negated disjunction keeps its leading `!` outside
        every paren pair, so it routes to the may-term's De
        Morgan evaluation instead of the OR recursion)."""
        _T = TestMatrixRow0
        stripped = _T.condition_strip_parens(part.strip())
        if _T.condition_has_top_or(stripped):
            return _T.condition_expr_may_run(
                stripped, route, steps, index)
        return _T.condition_term_may_run(part, route, steps, index)

    # Possible run states for status-predicate evaluation (see
    # `condition_direct_status_states`): every step evaluates
    # its condition after its predecessors ended all-ok, with a
    # failure, or canceled.
    RUN_STATE_OK = "ok"
    RUN_STATE_FAILED = "failed"
    RUN_STATE_CANCELLED = "cancelled"
    RUN_STATES_ALL = frozenset(
        ("ok", "failed", "cancelled"))
    # Where each bare status call holds (the expressions docs'
    # status-check semantics: `success()` "when all previous
    # steps have succeeded", `failure()` "when any previous
    # step of a job fails", `cancelled()` "if the workflow was
    # canceled", `always()` "returns `true`, even when
    # canceled").
    STATUS_HOLDS_IN = {
        "success()": frozenset(("ok",)),
        "failure()": frozenset(("failed",)),
        "cancelled()": frozenset(("cancelled",)),
        "always()": RUN_STATES_ALL,
    }

    @staticmethod
    def condition_direct_status_states(part):
        """The frozenset of run states satisfying the DIRECT
        status literal `part` (leading `!`s counted as
        negation parity -- a negated literal holds in the
        complement -- surrounding parens stripped; the name
        reads case-insensitively) -- else None (not a bare
        status call: compounds, comparisons, and anything else
        never match, so callers route those elsewhere)."""
        _T = TestMatrixRow0
        text = _T.condition_strip_parens(part.strip())
        negated = False
        while text.startswith("!"):
            negated = not negated
            text = _T.condition_strip_parens(text[1:].strip())
        base = _T.STATUS_HOLDS_IN.get(text.strip().lower())
        if base is None:
            return None
        if negated:
            return frozenset(_T.RUN_STATES_ALL - base)
        return base

    @staticmethod
    def condition_bang_binds_chain(text):
        """True when the stripped expression `text`, which starts
        with `!`, carries a top-level `&&`/`||` AFTER the first
        `!`-operand's factor -- the leading `!` binds its
        operand only (the runner parses `!` at precedence 16,
        above `==` 10, `&&` 6, and `||` 5), so the whole is a
        positive compound, never a whole-covering negation
        (`!A && B` is `(!A) && B`, not `!(A && B)`). The scan
        skips the bang run, then the operand (a group through
        its matching close, else a bare operand through its
        end), then one optional `==`/`!=` comparison (an
        operand comparison belongs to the first factor -- the
        bang-operand rewrite usually constants it first, but
        skipped shapes still parse); a `&&`/`||` after that is
        the chain. Anything malformed (unbalanced quotes or
        groups, an empty operand) is not a chain (the existing
        single-term path fails closed on it)."""
        _T = TestMatrixRow0
        i, n = 0, len(text)
        while i < n and (text[i] == "!" or text[i] in " \t\n"):
            i += 1
        if i >= n:
            return False
        if text[i] == "(":
            end = _T.condition_group_close(text, i)
            if end is None:
                return False
            i = end + 1
        else:
            depth = 0
            quote = None
            start = i
            while i < n:
                char = text[i]
                if quote is not None:
                    if char == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if char == quote:
                        quote = None
                    i += 1
                    continue
                if char == "'" or char == '"':
                    quote = char
                    i += 1
                    continue
                if char == "(" or char == "[":
                    depth += 1
                    i += 1
                    continue
                if char == ")" or char == "]":
                    if depth == 0:
                        break
                    depth -= 1
                    i += 1
                    continue
                if depth == 0 and (text.startswith("&&", i)
                                   or text.startswith("||", i)
                                   or text.startswith("==", i)
                                   or text.startswith("!=", i)
                                   or char == ","):
                    break
                if depth == 0 and char in " \t\n":
                    break
                i += 1
            if quote is not None or depth != 0 or i == start:
                return False
        while i < n and text[i] in " \t\n":
            i += 1
        if text.startswith("==", i) or text.startswith("!=", i):
            i += 2
            while i < n and text[i] in " \t\n":
                i += 1
            if i < n and (text[i] == "'" or text[i] == '"'):
                end = _T.condition_quoted_close(
                    text, i, text[i])
                if end is None:
                    return False
                i = end + 1
            elif i < n and text[i] == "(":
                end = _T.condition_group_close(text, i)
                if end is None:
                    return False
                i = end + 1
            else:
                while i < n and text[i] not in " \t\n," \
                        and text[i] != ")" \
                        and not text.startswith("&&", i) \
                        and not text.startswith("||", i):
                    i += 1
            while i < n and text[i] in " \t\n":
                i += 1
        return text.startswith("&&", i) \
            or text.startswith("||", i)

    @staticmethod
    def condition_group_close(text, start):
        """The offset of the `)` matching the `(` at `start`
        (quote-aware), or None when unbalanced."""
        depth = 0
        quote = None
        i, n = start, len(text)
        while i < n:
            char = text[i]
            if quote is not None:
                if char == "\\" and i + 1 < n:
                    i += 2
                    continue
                if char == quote:
                    quote = None
                i += 1
                continue
            if char == "'" or char == '"':
                quote = char
                i += 1
                continue
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    return i
            i += 1
        return None

    @staticmethod
    def condition_quoted_close(text, start, quote):
        """The offset of the closing quote matching the quote at
        `start` (backslash- and `''`-escape aware), or None
        when unclosed."""
        i, n = start + 1, len(text)
        while i < n:
            if quote == "'" and text.startswith("''", i):
                i += 2
                continue
            if text[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if text[i] == quote:
                return i
            i += 1
        return None

    @staticmethod
    def condition_term_may_run(term, route, steps=(), index=None):
        """True when one `&&` conjunct MAY hold on `route` (see
        `step_condition_may_run`): the ref-space family
        (`startsWith`, `github.ref` ==/!=, with `!`-negation --
        a negated ref comparison reads through the flipped
        operator) evaluates overlap with the route's eligible
        refs; a status predicate (with `!`-negation) evaluates
        over possible run states (it CAN hold iff some state
        satisfies it); a compound remainder under leading `!`s
        evaluates De Morgan-style (negated) or positively
        (even count); every other term mirrors
        `condition_term_enabled` (a non-ref, non-status
        negation, a non-leading negation in a single term, and
        anything unrecognized stays false)."""
        _T = TestMatrixRow0
        status_states = _T.condition_direct_status_states(term)
        term = _T.condition_strip_parens(term.strip())
        saw_bang = False
        negated = False
        while term.startswith("!"):
            if _T.condition_bang_binds_chain(term):
                # The `!` binds its operand only, not the chain
                # after it (`!A && B` is `(!A) && B`): the rest
                # is a compound under the consumed parity (a
                # whole-covering `!` is the only shape consumed
                # here).
                if negated:
                    return _T.condition_negated_may_run(
                        term, route, steps, index)
                return _T.condition_expr_may_run(
                    term, route, steps, index)
            saw_bang = True
            negated = not negated
            term = _T.condition_strip_parens(term[1:].strip())
        if _T.condition_has_top_or(term) \
                or len(_T.condition_split_top_and(term)) > 1:
            # A compound remainder under leading `!`s: an odd
            # count evaluates the negated form (NOT over OR/AND
            # of ref predicates -- any eligible ref satisfying
            # it runs the step); an even count evaluates the
            # remainder positively (double negations cancel).
            # Compounds dispatch BEFORE the top-`!` gate below
            # so DIRECTLY NEGATED arms (`!(A || !B)`, `!(A &&
            # !B)`) reach the recursive handlers, which
            # normalize inner bangs (the De Morgan arm solver /
            # the OR-AND recursion); gating first would refuse
            # every such form without evaluating it.
            if negated:
                return _T.condition_negated_may_run(
                    term, route, steps, index)
            return _T.condition_expr_may_run(
                term, route, steps, index)
        if _T.condition_has_top_not(term):
            return False  # a non-leading negation in a single
            # term: not modeled
        squashed = _T.condition_squash_space(term)
        startswith_may = _T.condition_startswith_term_may_run(
            squashed, route, negated)
        if startswith_may is not None:
            return startswith_may
        if saw_bang:
            # Negation is modeled for startsWith (above) and --
            # may-only -- for ref comparisons (through the
            # flipped operator) and status predicates (through
            # the satisfying run states); any other negated
            # term stays disabled.
            if status_states is not None:
                return bool(status_states)
            ref_may = _T.condition_ref_term_may_run(
                squashed, route, negated)
            if ref_may is not None:
                return ref_may
            return False
        if term.lower() == "true":
            return True
        if term.lower() == "false":
            return False
        if status_states is not None:
            # A bare status predicate: it CAN hold iff some run
            # state satisfies it (see
            # `condition_direct_status_states`).
            return bool(status_states)
        event_decided = _T.condition_event_term_decided(
            squashed, route)
        if event_decided is not None:
            return event_decided
        ref_may = _T.condition_ref_term_may_run(
            squashed, route, False)
        if ref_may is not None:
            return ref_may
        if _T.condition_is_skip_term(squashed):
            # The planned skip term: may-run wherever the
            # enabled evaluator accepts it (see
            # step_condition_enabled).
            return route in ("pr", "main", "push")
        step_id = _T.condition_outcome_step_id(squashed)
        if step_id is not None:
            # A success prerequisite: the referenced id must resolve
            # to exactly one EARLIER step of the same job, and that
            # step must itself be able to run on the route (a
            # step that can never run never succeeds).
            if index is None:
                return False
            matches = [pos for pos, (prior_id, _) in enumerate(steps)
                       if pos < index and prior_id == step_id]
            if len(matches) != 1:
                return False
            return _T.step_condition_may_run(
                steps[matches[0]][1], route, steps, matches[0])
        return False

    @staticmethod
    def condition_startswith_term_may_run(squashed, route, negated):
        """True/False when the squashed conjunct is a
        `startsWith(github.ref, '<prefix>')` term -- may-run per
        route (the prefix overlaps at least one eligible ref;
        when `negated`, the prefix FAILS on at least one
        eligible ref; GitHub's `startsWith` is NOT case
        sensitive, so the prefix reads lowercased; the
        function name reads case-insensitively too -- the
        runner resolves `WellKnownFunctions`
        `OrdinalIgnoreCase`) -- else None (not a startsWith
        term)."""
        _T = TestMatrixRow0
        match = re.match(
            r"^(?i:startsWith)\(github\.ref,(['\"])(.*)\1\)$",
            squashed)
        if match is None:
            return None
        prefix = match.group(2).lower()
        if route == "main":
            matched = _T.ROUTE_REFS["main"].startswith(prefix)
            return (not matched) if negated else matched
        if route == "pr":
            decided = _T.ref_shape_startswith_verdict(
                "merge", prefix)
            if negated:
                return decided is not True
            return decided is not False
        if route == "push":
            if negated:
                return not _T.REF_HEADS_PREFIX.startswith(prefix)
            return _T.REF_HEADS_PREFIX.startswith(prefix) \
                or prefix.startswith(_T.REF_HEADS_PREFIX)
        return None

    @staticmethod
    def condition_ref_term_may_run(squashed, route, negated):
        """True/False when the squashed conjunct is a `github.ref`
        ==/!= string-literal comparison -- may-run per route
        (the comparison holds on at least one eligible ref;
        when `negated`, the FLIPPED comparison does; GitHub
        ignores case when comparing strings, so the literal
        reads lowercased) -- else None (not a ref term)."""
        _T = TestMatrixRow0
        match = re.match(
            r"^(?:github\.ref(==|!=)(['\"])(.*)\2"
            r"|(['\"])(.*)\4(==|!=)github\.ref)$",
            squashed)
        if match is None:
            return None
        if match.group(1) is not None:
            op, literal = match.group(1), match.group(3)
        else:
            op, literal = match.group(6), match.group(5)
        literal = literal.lower()
        if negated:
            op = "!=" if op == "==" else "=="
        if route == "main":
            matched = (literal == _T.ROUTE_REFS["main"])
            return matched if op == "==" else not matched
        if op == "!=":
            # Some eligible ref always differs from one literal
            # (many merge refs, many branches).
            return True
        if route == "pr":
            return _T.route_ref_matches_literal(
                _T.PR_MERGE_REF, literal) is not False
        if route == "push":
            return _T.push_ref_is_eligible(literal)
        return None

    @staticmethod
    def condition_ref_predicate(squashed):
        """`(kind, value)` of the squashed term when it is a
        `github.ref` predicate -- `("==", literal)` /
        `("!=", literal)` for ==/!= string-literal comparisons
        (either operand order, either quote style; values read
        lowercased -- GitHub ignores case when comparing
        strings, so every downstream constraint compare runs
        on lowered values against lowered refs),
        `("sw", prefix)` for `startsWith(github.ref, '<prefix>')`
        (the function name reads case-insensitively -- the
        runner resolves `WellKnownFunctions`
        `OrdinalIgnoreCase`) -- else None (not a ref
        predicate)."""
        match = re.match(
            r"^(?:github\.ref(==|!=)(['\"])(.*)\2"
            r"|(['\"])(.*)\4(==|!=)github\.ref)$",
            squashed)
        if match is not None:
            if match.group(1) is not None:
                return (match.group(1), match.group(3).lower())
            return (match.group(6), match.group(5).lower())
        match = re.match(
            r"^(?i:startsWith)\(github\.ref,(['\"])(.*)\1\)$",
            squashed)
        if match is not None:
            return ("sw", match.group(2))
        return None

    @staticmethod
    def condition_arm_truth_on_route(text, squashed, route):
        """True/False when the single non-ref arm decides on
        `route` -- `true`, `success()`/`always()` (hold on
        normal runs), the planned skip term (holds on normal
        runs), a `github.event_name` comparison (decided per
        route) are true; `false`, `failure()`/`cancelled()`
        (false on normal runs) are false -- else None
        (prerequisites, unrecognized -- unknown). Serves the
        negated-disjunction triage (see
        `condition_not_or_may_run`)."""
        _T = TestMatrixRow0
        lowered = text.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
        bare = text.strip()
        if bare == "success()" or bare == "always()":
            return True
        if bare == "failure()" or bare == "cancelled()":
            return False
        event_decided = _T.condition_event_term_decided(
            squashed, route)
        if event_decided is not None:
            return event_decided
        if squashed == "needs.route.outputs.skip!='true'" \
                or squashed == 'needs.route.outputs.skip!="true"':
            return True
        return None

    @staticmethod
    def condition_negated_may_run(inner, route, steps, index):
        """True when `!(inner)` MAY hold on `route` -- some
        eligible run of the route satisfies the negation. Leading
        `!`s cancel in pairs (an even count evaluates the
        remainder positively); a `!` that binds its operand
        only (a chain follows -- see
        `condition_bang_binds_chain`) is NOT consumed as a
        whole-covering negation (the compound logic below
        evaluates the chain with the current parity); a negated
        disjunction holds where EVERY arm fails (joint
        ref-constraint satisfiability over the route's eligible
        refs -- one ref must falsify every arm -- plus a
        non-empty satisfying run-state intersection for status
        arms); a negated conjunction holds where ANY factor
        fails (OR over the negated factors -- exact, since
        existence distributes over OR); a single negated term
        reads through the flipped predicate (ref family) or
        the flipped run states (status family). Non-ref
        non-status compounds and negated skip/prerequisite
        terms stay false (documented misses -- the finding's
        family is NOT over OR/AND of ref predicates)."""
        _T = TestMatrixRow0
        text = inner.strip()
        negated = True  # the caller's one `!` is accounted
        while True:
            text = _T.condition_strip_parens(text.strip())
            if text.startswith("!"):
                if _T.condition_bang_binds_chain(text):
                    # The `!` binds its operand only, not the
                    # chain after it: leave it for the compound
                    # logic below (which evaluates the chain
                    # with the current parity -- a whole-covering
                    # `!` is the only shape consumed here).
                    break
                negated = not negated
                text = text[1:]
                continue
            break
        if not negated:
            return _T.condition_expr_may_run(
                text, route, steps, index)
        if _T.condition_has_top_or(text):
            return _T.condition_not_or_may_run(
                _T.condition_split_top_or(text), route, steps, index)
        parts = _T.condition_split_top_and(text)
        if len(parts) > 1:
            return any(
                _T.condition_negated_may_run(part, route, steps, index)
                for part in parts)
        return _T.condition_negated_single_may_run(
            text, route, steps, index)

    @staticmethod
    def condition_negated_single_may_run(text, route, steps, index):
        """True when the single (operator-free) `!`-negated term
        MAY hold on `route` (see `condition_negated_may_run`):
        ref comparisons and `startsWith` read through the flipped
        predicate (overlap with the eligible space); a status
        predicate reads through its NEGATED run states (the
        single `!` flips them -- `!cancelled()` holds on
        uncancelled runs); `false` holds (its negation is
        constant-true); `true`, event terms, the skip term,
        prerequisites, and anything unrecognized stay false
        (the same documented misses as the unnegated
        single-term path)."""
        # (steps/index unused -- prerequisites under negation are
        # unmodeled; kept for the shared call shape.)
        _T = TestMatrixRow0
        if _T.condition_has_top_not(text):
            return False
        squashed = _T.condition_squash_space(text)
        startswith_may = _T.condition_startswith_term_may_run(
            squashed, route, True)
        if startswith_may is not None:
            return startswith_may
        ref_may = _T.condition_ref_term_may_run(
            squashed, route, True)
        if ref_may is not None:
            return ref_may
        status_states = _T.condition_direct_status_states(text)
        if status_states is not None:
            return bool(_T.RUN_STATES_ALL - status_states)
        if text.strip().lower() == "false":
            return True
        return False

    @staticmethod
    def condition_not_or_may_run(arms, route, steps, index):
        """True when `!(A || B || ...)` MAY hold on `route` --
        some eligible run falsifies EVERY arm. Each arm
        normalizes (parens, paired `!`s) to a ref constraint
        (`==` / `!=` / `startsWith` / negated-`startsWith` on
        `github.ref` -- a net-negated arm constrains through
        the flipped predicate); a grouped, unnegated `||` arm
        FLATTENS first (its members join the same falsify-all
        list -- a leading `!` binds to the first member only,
        so each member re-normalizes independently);
        non-ref arms triage by truth on the route (an arm
        holding there collapses the whole negation to false --
        the OR is true wherever it holds; an arm failing there
        drops out -- it never forces the OR true); status arms
        constrain the satisfying RUN STATE instead (each arm
        must be falsified: a positive arm holds everywhere
        except its states, a net-negated one exactly in them --
        run states and refs vary independently, so the state
        intersection and the ref constraints solve
        separately); negated groups, conjunctions,
        prerequisites, and unrecognized arms (and net-negated
        non-ref, non-status arms) stay false (documented
        misses). The surviving constraints solve JOINTLY over
        the route's eligible refs -- one ref must satisfy them
        all, so a tautology-under-NOT like
        `!((ref==X) || !(ref==X))` is unsatisfiable and stays
        passing (a naive per-arm De Morgan would falsely
        redden it)."""
        _T = TestMatrixRow0
        constraints = []
        allowed = _T.RUN_STATES_ALL
        todo = list(arms)
        while todo:
            text = _T.condition_strip_parens(todo.pop(0).strip())
            if _T.condition_has_top_or(text) \
                    and len(_T.condition_split_top_and(text)) == 1:
                # A grouped, unnegated disjunction: every member
                # must be false for the OR to fail, so the
                # members join the falsify-all list (nested
                # groups recurse through this same step).
                todo.extend(_T.condition_split_top_or(text))
                continue
            net_negated = False
            while True:
                text = _T.condition_strip_parens(text.strip())
                if text.startswith("!"):
                    net_negated = not net_negated
                    text = text[1:]
                    continue
                break
            if _T.condition_has_top_not(text) \
                    or _T.condition_has_top_or(text) \
                    or len(_T.condition_split_top_and(text)) > 1:
                return False  # compound arm: unmodeled miss
            squashed = _T.condition_squash_space(text)
            parsed = _T.condition_ref_predicate(squashed)
            if parsed is not None:
                kind, value = parsed
                if not net_negated:
                    # The arm must be FALSE: flip the predicate.
                    kind = {"==": "!=", "!=": "==", "sw": "!sw"}[kind]
                constraints.append((kind, value))
                continue
            status_base = _T.STATUS_HOLDS_IN.get(
                text.strip().lower())
            if status_base is not None:
                # A status arm must be FALSIFIED: a positive arm
                # is false outside its states, a net-negated one
                # exactly inside them.
                if net_negated:
                    allowed = allowed & status_base
                else:
                    allowed = allowed & (
                        _T.RUN_STATES_ALL - status_base)
                if not allowed:
                    return False
                continue
            if net_negated:
                return False  # negated non-ref: unmodeled miss
            truth = _T.condition_arm_truth_on_route(
                text, squashed, route)
            if truth is None:
                return False  # unknown arm: miss
            if truth:
                return False  # the OR holds there: NOT fails
            # else: the arm never forces the OR true: drops out.
        return _T.condition_not_or_constraints_hold(
            constraints, route)

    @staticmethod
    def condition_ref_constraint_holds(kind, value, ref):
        """True when the exact ref satisfies the `(kind, value)`
        constraint (`==` / `!=` equality -- GitHub ignores case
        when comparing strings, so both sides read lowercased;
        `sw` / `!sw` prefix -- GitHub's `startsWith` is NOT
        case sensitive (the expressions docs), so prefix tests
        read lowercased)."""
        if kind == "==":
            return ref.lower() == value.lower()
        if kind == "!=":
            return ref.lower() != value.lower()
        if kind == "sw":
            return ref.lower().startswith(value.lower())
        return not ref.lower().startswith(value.lower())

    @staticmethod
    def condition_not_or_constraints_hold(constraints, route):
        """True when some eligible `route` ref satisfies EVERY
        `(kind, value)` ref constraint jointly (see
        `condition_not_or_may_run`). `main` checks its single
        exact ref; `push` solves over eligible branches (an `==`
        pins the candidate, else required/forbidden prefixes
        decide (case-insensitively -- GitHub's `startsWith`
        is); `pr` solves over the merge-ref shape. No
        constraints holds vacuously (every arm dropped as
        route-false -- the OR is false wherever that happens)."""
        _T = TestMatrixRow0
        if route == "main":
            ref = _T.ROUTE_REFS["main"]
            return all(
                _T.condition_ref_constraint_holds(kind, value, ref)
                for kind, value in constraints)
        if route == "push":
            return _T.condition_push_constraints_hold(constraints)
        if route == "pr":
            return _T.condition_merge_constraints_hold(constraints)
        return False

    @staticmethod
    def condition_push_constraints_hold(constraints):
        """True when some eligible push ref (a branch other than
        main, no tags) satisfies every ref constraint jointly:
        distinct `==` pins conflict; one pin checks eligibility
        plus every other constraint literally; otherwise the
        required `startsWith` prefixes must share a
        branch-compatible extension (pairwise prefix-compatible
        from `refs/heads/`), no forbidden prefix may cover that
        base (else every extension starts with it), and the
        finitely many `!=` literals and extending forbids leave
        survivors (branch names are unbounded)."""
        _T = TestMatrixRow0
        pins = sorted({value for kind, value in constraints
                       if kind == "=="})
        if len(pins) > 1:
            return False
        if pins:
            candidate = pins[0]
            if not _T.push_ref_is_eligible(candidate):
                return False
            return all(
                _T.condition_ref_constraint_holds(kind, value,
                                                  candidate)
                for kind, value in constraints if kind != "==")
        base = _T.REF_HEADS_PREFIX
        for kind, value in constraints:
            if kind != "sw":
                continue
            if base.lower().startswith(value.lower()):
                continue  # above the base: no restriction
            if value.lower().startswith(base.lower()):
                base = value  # extends the base
                continue
            return False  # diverges: no common branch ref
        for kind, value in constraints:
            if kind == "!sw" \
                    and base.lower().startswith(value.lower()):
                return False  # every extension starts with it
        return True

    @staticmethod
    def condition_merge_constraints_hold(constraints):
        """True when some PR merge ref (`refs/pull/<n>/merge`)
        satisfies every ref constraint jointly: distinct `==`
        pins conflict; one pin must spell a full merge ref and
        satisfy the rest literally; otherwise every required
        prefix must fit some merge ref with a jointly fittable
        base, no forbidden prefix may cover all merge refs (or
        the required base), and the finitely many `!=` literals
        leave survivors (a fully-pinned base checks them
        literally instead)."""
        _T = TestMatrixRow0
        pins = sorted({value for kind, value in constraints
                       if kind == "=="})
        if len(pins) > 1:
            return False
        if pins:
            candidate = pins[0]
            if _T.PR_MERGE_REF_RE.match(candidate) is None:
                return False  # no merge ref spells this literal
            return all(
                _T.condition_ref_constraint_holds(kind, value,
                                                  candidate)
                for kind, value in constraints if kind != "==")
        base = None
        for kind, value in constraints:
            if kind != "sw":
                continue
            if base is None:
                base = value
            elif base.lower().startswith(value.lower()):
                continue  # above the base: no restriction
            elif value.lower().startswith(base.lower()):
                base = value  # extends the base
            else:
                return False  # diverge: no common merge ref
        if base is not None and _T.ref_shape_startswith_verdict(
                "merge", base) is False:
            return False  # no merge ref fits the base
        for kind, value in constraints:
            if kind != "!sw":
                continue
            if _T.ref_shape_startswith_verdict(
                    "merge", value) is True:
                return False  # every merge ref starts with it
            if base is not None \
                    and base.lower().startswith(value.lower()):
                return False  # every base extension starts with it
        if base is not None \
                and _T.PR_MERGE_REF_RE.match(base.lower()) is not None:
            # The base fully pins one merge ref (letter case is
            # rigid there, so the pinned ref is the lowered
            # base): every `!=` must exclude it literally.
            return all(
                value != base.lower() for kind, value in constraints
                if kind == "!=")
        return True

    @staticmethod
    def condition_ref_term_decided(squashed, route):
        """True/False when the squashed conjunct is a `github.ref`
        ==/!= string-literal comparison (either operand order,
        either quote style) -- decided against the route's known
        ref via `route_ref_matches_literal` (the literal reads
        lowercased -- GitHub ignores case when comparing
        strings; the shared matcher itself stays byte-exact
        for its case-sensitive shell callers) -- else None (not
        a ref term). An undecided ref (the PR merge-ref shape,
        the push route's unknown branch ref) fails closed to
        False (the step is not proven to run)."""
        _T = TestMatrixRow0
        match = re.match(
            r"^(?:github\.ref(==|!=)(['\"])(.*)\2"
            r"|(['\"])(.*)\4(==|!=)github\.ref)$",
            squashed)
        if match is None:
            return None
        if match.group(1) is not None:
            op, literal = match.group(1), match.group(3)
        else:
            op, literal = match.group(6), match.group(5)
        decided = _T.route_ref_matches_literal(
            _T.ROUTE_REFS[route], literal.lower())
        if decided is None:
            return False
        matched = decided
        if op == "!=":
            matched = not matched
        return matched

    @staticmethod
    def condition_outcome_step_id(squashed):
        """The step id of a squashed `steps.<id>.outcome ==
        'success'` prerequisite term (either reference spelling;
        the `'success'` literal reads case-insensitively --
        GitHub ignores case when comparing strings), or None
        when the term is not one."""
        dot = re.match(r"^steps\.([A-Za-z0-9_-]+)\.outcome=="
                       r"['\"](?i:success)['\"]$", squashed)
        if dot is not None:
            return dot.group(1)
        bracket = re.match(
            r"^steps\[['\"]([A-Za-z0-9_-]+)['\"]\]\.outcome=="
            r"['\"](?i:success)['\"]$", squashed)
        if bracket is not None:
            return bracket.group(1)
        return None

    @staticmethod
    def condition_is_skip_term(squashed):
        """True when the squashed term is the planned
        `needs.route.outputs.skip != 'true'` skip term (either
        quote style; the `'true'` literal reads
        case-insensitively -- GitHub ignores case when
        comparing strings)."""
        match = re.match(
            r"^needs\.route\.outputs\.skip!=(['\"])(.*)\1$",
            squashed)
        return match is not None \
            and match.group(2).lower() == "true"

    @staticmethod
    def condition_squash_space(text):
        """Expression text with whitespace outside quotes removed
        (comparison-tolerant matching)."""
        out = []
        i, n = 0, len(text)
        quote = None
        while i < n:
            char = text[i]
            if quote is not None:
                out.append(char)
                if char == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if char == quote:
                    quote = None
                i += 1
            elif char == "'" or char == '"':
                quote = char
                out.append(char)
                i += 1
            elif char in " \t\n":
                i += 1
            else:
                out.append(char)
                i += 1
        return "".join(out)

    @staticmethod
    def condition_coerce_number(text):
        """The float GitHub's loose `==` coerces the string to
        (the runner's `ParseNumber`: trim; empty reads 0; else
        an invariant-culture double -- optional sign, digits
        with an optional point/exponent -- or a `0x` hex /
        `0o` octal integer), or None when it is not numeric
        (reads NaN). `Infinity`/`NaN` spellings read None here
        although the runner parses them -- coincident for
        boolean-against-string compares (neither 0 nor 1
        equals them, exactly like NaN)."""
        stripped = text.strip()
        if stripped == "":
            return 0.0
        if re.match(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)"
                    r"(?:[eE][+-]?\d+)?$", stripped) is not None:
            return float(stripped)
        if re.match(r"^0x[0-9a-fA-F]+$", stripped) is not None:
            return float(int(stripped, 16))
        if re.match(r"^0o[0-7]+$", stripped) is not None:
            return float(int(stripped[2:], 8))
        return None

    @staticmethod
    def condition_operand_truthiness(text):
        """True/False when the `!`-operand expression has KNOWN
        GitHub truthiness (the runner's `IsFalsy`: null, false,
        0, and the empty string are falsy; a non-empty string
        -- including every `github.ref` / `github.event_name`
        value, which always spell a ref / an event name -- and
        every other value is truthy), else None (calls and
        unknown idents -- truthiness unproven). Groups and
        `!`-chains recurse (each `!` flips); string literals
        read by emptiness; number literals by zero-ness."""
        _T = TestMatrixRow0
        rest = text.strip()
        negated = False
        while True:
            rest = _T.condition_strip_parens(rest.strip())
            if rest.startswith("!"):
                negated = not negated
                rest = rest[1:]
                continue
            break
        value = None
        if rest == "github.ref" or rest == "github.event_name":
            value = True
        elif rest.lower() == "true":
            value = True
        elif rest.lower() == "false" or rest.lower() == "null":
            value = False
        elif len(rest) >= 2 and rest[0] == rest[-1] \
                and rest[0] in ("'", '"'):
            value = rest[1:-1] != ""
        else:
            number = _T.condition_coerce_number(rest)
            if number is not None:
                value = number != 0.0 and number == number
        if value is None:
            return None
        if negated:
            value = not value
        return value

    @staticmethod
    def condition_rewrite_bang_operand_comparisons(text):
        """Expression text with every unary-`!`-on-operand
        comparison replaced by its GitHub constant: the runner
        binds `!` (Token.cs precedence 16) TIGHTER than `==`/`!=`
        (precedence 10), so `!github.ref == '<lit>'` parses as
        `(!github.ref) == '<lit>'` -- a boolean against a string.
        The operand evaluates FIRST (a parenthesized operand --
        the group evaluated, then `!` applied -- as well as a
        bare one; bang runs collapse by parity: `!!X`
        normalizes X to boolean), and the boolean compares
        against the literal per the coercion table (the
        expressions docs + the runner's `CoerceTypes` /
        `ConvertToNumber`: `false`->0, `true`->1, a non-numeric
        string->NaN, the empty string->0): against a
        non-numeric non-empty literal `==` is always false and
        `!=` always true (whatever the boolean); against a
        numeric (or empty) literal the known operand boolean
        compares numerically (`!!github.ref == '1'` is
        `1 == 1` -- true). Operands of unknown truthiness
        against numeric/empty literals skip (a miss, never a
        wrong constant -- the round-27 blanket numeric skip is
        SUPERSEDED for known operands). A `!` before `(` with
        NO comparison after the group still negates the whole
        group (group negation -- untouched), and a `!` with no
        comparison after its operand (a bare
        `!startsWith(...)`, `!success()`) keeps the existing
        flipped-predicate/miss paths. Quote-aware (a `!` inside
        quotes never fires)."""
        out = []
        i, n = 0, len(text)
        quote = None
        while i < n:
            char = text[i]
            if quote is not None:
                out.append(char)
                if char == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if char == quote:
                    quote = None
                i += 1
                continue
            if char == "'" or char == '"':
                quote = char
                out.append(char)
                i += 1
                continue
            if char == "!" and not text.startswith("!=", i):
                match = TestMatrixRow0.condition_match_bang_operand(
                    text, i)
                if match is not None:
                    replacement, end = match
                    out.append(replacement)
                    i = end
                    continue
            out.append(char)
            i += 1
        return "".join(out)

    @staticmethod
    def condition_match_bang_operand(text, start):
        """`(replacement, end)` when `text[start:]` opens a
        unary-`!` run whose operand (bare or parenthesized --
        the group evaluates first, then `!` applies) is
        followed by a top-level `==`/`!=` string-literal
        comparison (see
        `condition_rewrite_bang_operand_comparisons`) -- the
        GitHub constant plus the offset just past the literal
        -- else None (group negation with no comparison, a
        non-literal or missing comparison, a numeric/empty
        literal against an operand of unknown truthiness, or
        any malformed shape)."""
        _T = TestMatrixRow0
        i, n = start, len(text)
        # The bang run (`!`, `!!`, `! !` -- parity decides (an
        # even count normalizes the operand's truthiness to
        # boolean, an odd count negates it first)).
        while i < n and (text[i] == "!" or text[i] in " \t\n"):
            i += 1
        odd = text[start:i].count("!") % 2 == 1
        if i >= n:
            return None
        if text[i] == "(":
            # A parenthesized operand: the group evaluates
            # first (its truthiness), then the bang run
            # applies -- the comparison after the group (when
            # present) compares that boolean.
            end = _T.condition_group_close(text, i)
            if end is None:
                return None
            operand = text[i + 1:end]
            i = end + 1
        else:
            # Scan the operand (idents, balanced
            # parens/brackets, quoted literals) to its end at
            # the bang's own level.
            depth = 0
            quote = None
            start_operand = i
            while i < n:
                char = text[i]
                if quote is not None:
                    if char == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if char == quote:
                        if quote == "'" \
                                and text.startswith("''", i):
                            i += 2
                            continue
                        quote = None
                    i += 1
                    continue
                if char == "'" or char == '"':
                    quote = char
                    i += 1
                    continue
                if char == "(" or char == "[":
                    depth += 1
                    i += 1
                    continue
                if char == ")" or char == "]":
                    if depth == 0:
                        break
                    depth -= 1
                    i += 1
                    continue
                if depth == 0 and (text.startswith("&&", i)
                                   or text.startswith("||", i)
                                   or char == ","):
                    break
                if depth == 0 and (text.startswith("==", i)
                                   or text.startswith("!=", i)):
                    break
                if depth == 0 and char in " \t\n":
                    break
                i += 1
            if quote is not None or depth != 0 \
                    or i == start_operand:
                return None  # unbalanced or empty operand
            operand = text[start_operand:i]
        while i < n and text[i] in " \t\n":
            i += 1
        if text.startswith("==", i):
            flipped = False
            i += 2
        elif text.startswith("!=", i):
            flipped = True
            i += 2
        else:
            return None  # no comparison after the operand
        while i < n and text[i] in " \t\n":
            i += 1
        if i >= n or (text[i] != "'" and text[i] != '"'):
            return None  # the far side is not a string literal
        literal_quote = text[i]
        i += 1
        literal_chars = []
        closed = False
        while i < n:
            char = text[i]
            if literal_quote == "'" and text.startswith("''", i):
                literal_chars.append("''")
                i += 2
                continue
            if char == "\\" and i + 1 < n:
                literal_chars.append(char)
                literal_chars.append(text[i + 1])
                i += 2
                continue
            if char == literal_quote:
                closed = True
                i += 1
                break
            literal_chars.append(char)
            i += 1
        if not closed:
            return None
        literal = "".join(literal_chars)
        number = _T.condition_coerce_number(literal)
        if number is None:
            # A non-numeric literal reads NaN (`condition_coerce_number`
            # maps the empty string to 0.0, so this branch is
            # non-empty only): `==` is always false, `!=` always
            # true -- whatever the operand boolean is.
            constant = "true" if flipped else "false"
        else:
            # A numeric (or empty) literal genuinely compares:
            # the operand boolean (truthiness through the bang
            # parity) against the coerced number.
            truthiness = _T.condition_operand_truthiness(operand)
            if truthiness is None:
                return None  # unknown operand: not decided
            boolean = (not truthiness) if odd else truthiness
            equal = (1.0 if boolean else 0.0) == number
            constant = ("false" if equal else "true") \
                if flipped else ("true" if equal else "false")
        trail = i
        while trail < n and text[trail] in " \t\n":
            trail += 1
        if trail < n and not text.startswith("&&", trail) \
                and not text.startswith("||", trail) \
                and text[trail] not in "),":
            return None  # the comparison does not end here
        return (constant, i)

    @staticmethod
    def condition_strip_parens(text):
        """Expression text with balanced surrounding parens removed
        (repeatedly)."""
        while len(text) >= 2 and text[0] == "(":
            depth = 0
            quote = None
            closes_at_end = False
            for i, char in enumerate(text):
                if quote is not None:
                    if char == quote:
                        quote = None
                elif char == "'" or char == '"':
                    quote = char
                elif char == "(":
                    depth += 1
                elif char == ")":
                    depth -= 1
                    if depth == 0:
                        closes_at_end = (i == len(text) - 1)
                        break
            if not closes_at_end:
                break
            text = text[1:-1].strip()
        return text

    @staticmethod
    def condition_split_top_and(text):
        """Split an expression on top-level `&&` (quote- and
        paren-aware)."""
        parts, buf = [], []
        depth = 0
        quote = None
        i, n = 0, len(text)
        while i < n:
            char = text[i]
            if quote is not None:
                buf.append(char)
                if char == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    i += 2
                    continue
                if char == quote:
                    quote = None
                i += 1
            elif char == "'" or char == '"':
                quote = char
                buf.append(char)
                i += 1
            elif char == "(":
                depth += 1
                buf.append(char)
                i += 1
            elif char == ")":
                depth = max(0, depth - 1)
                buf.append(char)
                i += 1
            elif depth == 0 and text.startswith("&&", i):
                parts.append("".join(buf))
                buf = []
                i += 2
            else:
                buf.append(char)
                i += 1
        parts.append("".join(buf))
        return parts

    @staticmethod
    def condition_split_top_or(text):
        """Split an expression on top-level `||` (quote- and
        paren-aware; same walk as `condition_split_top_and`)."""
        parts, buf = [], []
        depth = 0
        quote = None
        i, n = 0, len(text)
        while i < n:
            char = text[i]
            if quote is not None:
                buf.append(char)
                if char == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    i += 2
                    continue
                if char == quote:
                    quote = None
                i += 1
            elif char == "'" or char == '"':
                quote = char
                buf.append(char)
                i += 1
            elif char == "(":
                depth += 1
                buf.append(char)
                i += 1
            elif char == ")":
                depth = max(0, depth - 1)
                buf.append(char)
                i += 1
            elif depth == 0 and text.startswith("||", i):
                parts.append("".join(buf))
                buf = []
                i += 2
            else:
                buf.append(char)
                i += 1
        parts.append("".join(buf))
        return parts

    @staticmethod
    def condition_has_top_or(text):
        """True when `||` appears at the expression top level
        (outside quotes and parens)."""
        depth = 0
        quote = None
        i, n = 0, len(text)
        while i < n:
            char = text[i]
            if quote is not None:
                if char == "\\" and i + 1 < n:
                    i += 2
                    continue
                if char == quote:
                    quote = None
                i += 1
            elif char == "'" or char == '"':
                quote = char
                i += 1
            elif char == "(":
                depth += 1
                i += 1
            elif char == ")":
                depth = max(0, depth - 1)
                i += 1
            elif depth == 0 and text.startswith("||", i):
                return True
            else:
                i += 1
        return False

    @staticmethod
    def condition_has_top_not(text):
        """True when a negation `!` (not part of `!=`) appears at the
        expression top level (outside quotes and parens)."""
        depth = 0
        quote = None
        i, n = 0, len(text)
        while i < n:
            char = text[i]
            if quote is not None:
                if char == "\\" and i + 1 < n:
                    i += 2
                    continue
                if char == quote:
                    quote = None
                i += 1
            elif char == "'" or char == '"':
                quote = char
                i += 1
            elif char == "(":
                depth += 1
                i += 1
            elif char == ")":
                depth = max(0, depth - 1)
                i += 1
            elif depth == 0 and char == "!" \
                    and not text.startswith("!=", i):
                return True
            else:
                i += 1
        return False

    @staticmethod
    def strip_yaml_comment(text):
        """Cut a YAML ` #` comment: `#` outside quotes preceded by
        whitespace ends a single-line plain scalar."""
        in_single = in_double = False
        prev = " "
        for i, char in enumerate(text):
            if char == "'" and not in_double:
                in_single = not in_single
            elif char == '"' and not in_single:
                in_double = not in_double
            elif char == "#" and not in_single and not in_double \
                    and prev in " \t":
                return text[:i]
            prev = char
        return text

    @staticmethod
    def unquote_scalar(text):
        """Strip one layer of single/double YAML quotes (escape-aware)."""
        text = text.strip()
        if len(text) >= 2 and text[0] == text[-1] == '"':
            return text[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        if len(text) >= 2 and text[0] == text[-1] == "'":
            return text[1:-1].replace("''", "'")
        return text

    @staticmethod
    def strip_shell_comments(text):
        """Cut shell `#` comments line-wise (quote-aware): `#` outside
        single/double quotes and preceded by start-of-line or whitespace
        ends the line; quoted hashes survive."""
        out = []
        for line in text.splitlines():
            in_single = in_double = escaped = False
            prev = " "
            cut = None
            for i, char in enumerate(line):
                if escaped:
                    escaped = False
                elif char == "\\" and not in_single:
                    escaped = True
                elif char == "'" and not in_double:
                    in_single = not in_single
                elif char == '"' and not in_single:
                    in_double = not in_double
                elif char == "#" and not in_single and not in_double \
                        and prev in " \t":
                    cut = i
                    break
                prev = char
            out.append(line if cut is None else line[:cut])
        return "\n".join(out)

    # Static exit statuses for shell reachability (may-analysis): a
    # command whose executable is `true`/`:` always succeeds, `false`
    # always fails; anything else may do either (unknown). A command
    # is REACHABLE when some execution reaches it: `false && X`
    # never runs X while `cmd && X` may (its predecessor may
    # succeed). Unmodeled block constructs (loops, case, function
    # bodies) never yield commands -- a miss, never a false accept.
    SHELL_STATIC_OK = frozenset({"true", ":"})
    SHELL_STATIC_FAIL = frozenset({"false"})
    # Valid `set` builtin option letters (probed on bash 5.3.9:
    # every letter accepted silently there; any other letter --
    # c, d, g, i, j, l, q, s, w, y, z and every uppercase except
    # B, C, E, H, P, T -- errors `invalid option`). Dash agrees
    # on the noexec core (`set -n` / `set -o noexec` latch,
    # subshell/pipe containment, `--` ends options -- all probed
    # on busybox ash) but EXITS on an invalid letter where bash
    # errors and continues -- the model mirrors bash (the shell
    # running run-gates.sh plus the two `shell: bash` CI steps;
    # the dash-run texts carry only valid `set -euo pipefail`
    # lines, where both shells agree), so an invalid-letter
    # `set` on a dash-run text stays may-live (documented).
    SET_VALID_LETTERS = frozenset(
        "abefhkmnopr tuvxBCEHPT".replace(" ", ""))

    @staticmethod
    def shell_set_noexec_delta(pairs):
        """`+1` / `-1` / `0`: the noexec-latch change one simple
        command's `(word, quoted)` pairs apply to its shell (all
        probed bash 5.3.9): `+1` when the command is an effective
        `set` latching noexec (`set -n`, `set -o noexec` --
        clusters, `-euo <name>` trailing-`o` forms, and
        `time`/`command`-wrapped or env-prefixed spellings
        included), `-1` when it unlatches (`set +n`, `set +o
        noexec`), else `0` (anything else, a clean `set` (`set
        -euo pipefail`, `set -e`, bare `set`), an invalid shape
        (unknown letters fail the whole command with nothing
        applied -- `set -nZ` latches nothing; an invalid `-o`
        name aborts the rest with prior words applied), a `-o`
        name that is dash/plus-led (parsed as a new option, not
        consumed), an operand-ended option run (`set foo -n`
        never latches -- no permutation; lone `-` ends options
        like `--`), or an `exec`-replaced `set` (the shell is
        gone -- probed rc 127)). A `$`-carrying word in option
        position latches fail-closed (`set $X` with `X=-n`
        latches -- probed -- but statically `$X` is anything).
        `set` must be the exact unquoted-or-quoted word (a path
        like `/bin/set` is no builtin -- probed missing -- so it
        never latches, unlike the basename-matched external
        commands). Mid-cluster `o` never consumes (it prints, as
        bare `-o` does -- probed `set -on` latches via its `n`
        while listing options); only a TRAILING `o` consumes the
        next word, and then only when it starts with neither `-`
        nor `+` (else the next word parses as a new option --
        probed `set -n -o -Z` latches nothing while `set -n -o
        frobnicate` keeps its latch). Callers apply the delta
        only for reachable-and-guaranteed `set` commands (a
        conditional `set -n` may never run, so the tail stays
        may-live) and even under an active latch (the frozen
        restore rule: `set +n` unlatches -- which DIVERGES from
        strict bash, where a latched `set +n` never executes and
        the shell stays stuck (probed rc 0, silent, both shells);
        the finding's letter rules here)."""
        _T = TestMatrixRow0
        words = list(pairs)
        while words and (
                (not words[0][1] and re.match(
                    r"^[A-Za-z_][A-Za-z0-9_]*=", words[0][0]))
                or _T.shell_is_redirect_word(
                    words[0][0], words[0][1])):
            words.pop(0)
        if not words:
            return 0
        argv = [_T.shell_unquote_word(word) for word, quoted in words
               if not _T.shell_is_redirect_word(word, quoted)]
        peeled, replaced, _ = _T.peel_time_command(argv)
        if replaced or peeled is None or not peeled \
                or peeled[0] != "set":
            return 0
        args = peeled[1:]
        # Upfront letter validation (invalid anywhere fails the
        # whole command with nothing applied -- probed): walk the
        # option words exactly as the apply walk below, skipping
        # consumed `-o` names and stopping at `--`/lone-`-`/the
        # first operand. A `$` in option position latches
        # fail-closed (probed expanding).
        cursor = 0
        while cursor < len(args):
            word = args[cursor]
            if "$" in word:
                return 1
            if word == "--" or word == "-":
                break
            if word == "-o" or word == "+o":
                following = args[cursor + 1] \
                    if cursor + 1 < len(args) else None
                if following is not None \
                        and not following.startswith(("-", "+")) \
                        and "$" not in following:
                    cursor += 2
                elif following is not None and "$" in following:
                    return 1
                else:
                    cursor += 1  # bare -o: prints, continues
                continue
            if re.match(r"^[-+][A-Za-z]+$", word):
                if any(letter not in _T.SET_VALID_LETTERS
                       for letter in word[1:]):
                    return 0
                if word[1:].endswith("o") and cursor + 1 < len(args):
                    following = args[cursor + 1]
                    if "$" in following:
                        return 1
                    if not following.startswith(("-", "+")) \
                            and following != "--" \
                            and following != "-":
                        cursor += 1  # consumed below too
                cursor += 1
                continue
            if word.startswith(("-", "+")):
                return 0  # not [-+]letters: invalid
            break  # first operand: options end
        # Apply left to right (an invalid `-o` name aborts the
        # rest with prior words applied -- probed).
        delta = 0
        cursor = 0
        while cursor < len(args):
            word = args[cursor]
            if word == "--" or word == "-":
                break
            if word == "-o" or word == "+o":
                following = args[cursor + 1] \
                    if cursor + 1 < len(args) else None
                if following is not None \
                        and not following.startswith(("-", "+")):
                    if following == "noexec":
                        delta = 1 if word == "-o" else -1
                    else:
                        return delta  # invalid name: abort
                    cursor += 2
                else:
                    cursor += 1  # bare -o: prints, continues
                continue
            if re.match(r"^[-+][A-Za-z]+$", word):
                letters = word[1:]
                consumed = None
                if letters.endswith("o") and cursor + 1 < len(args):
                    following = args[cursor + 1]
                    if not following.startswith(("-", "+")) \
                            and following != "--" \
                            and following != "-":
                        consumed = following
                        cursor += 2
                    else:
                        cursor += 1
                else:
                    cursor += 1
                # Letters apply left to right (a mid-cluster `o`
                # is bare -- prints, no-op); a consumed trailing
                # name applies last, aborting the rest when
                # invalid with prior letters applied.
                body = letters[:-1] \
                    if consumed is not None else letters
                if "n" in body:
                    delta = 1 if word[0] == "-" else -1
                if consumed is not None:
                    if consumed == "noexec":
                        delta = 1 if word[0] == "-" else -1
                    else:
                        return delta  # invalid name: abort
                continue
            if word.startswith(("-", "+")):
                return delta  # unreachable (validated), be safe
            break
        return delta

    @staticmethod
    def shell_tokens(text):
        """Shell tokens for reachability: `("w", word, quoted)` words
        (quotes preserved in the text; `quoted` marks any quoted
        part, which disqualifies keywords), `("o", op, attached)`
        operators (`;`, `&&`, `||`, `|`, `&`, `(`, `)`, `{`, `}` --
        `|&` folds to `|` (same reachability); `{` is an operator
        only between separators and a blank (the group keyword --
        `${...}`, `{a,b}`, and `x{` stay literal word text)), and
        `("nl",)` newlines. Backslash escapes and single/double
        quotes protect every separator; `<`/`>` stay word text
        (redirections are cut per command, later)."""
        tokens = []
        buf = []
        quoted = [False]
        i, n = 0, len(text)
        sep_before = True  # start/blanks/operators precede

        def flush():
            if buf:
                tokens.append(("w", "".join(buf), quoted[0]))
                del buf[:]
                quoted[0] = False

        while i < n:
            char = text[i]
            two = text[i:i + 2]
            if char in " \t":
                flush()
                i += 1
                sep_before = True
                continue
            if char == "\n":
                flush()
                tokens.append(("nl",))
                i += 1
                sep_before = True
                continue
            if char == "\\" and i + 1 < n:
                # Backslash-newline joins upstream; any other
                # backslash quotes its next char (literal, quoted).
                buf.append(char)
                buf.append(text[i + 1])
                quoted[0] = True
                i += 2
                sep_before = False
                continue
            if char == "'":
                end = text.find("'", i + 1)
                if end == -1:
                    buf.append(text[i:])
                    i = n
                else:
                    buf.append(text[i:end + 1])
                    i = end + 1
                quoted[0] = True
                sep_before = False
                continue
            if char == '"':
                end = i + 1
                parts = ['"']
                while end < n and text[end] != '"':
                    if text[end] == "\\" and end + 1 < n:
                        parts.append(text[end:end + 2])
                        end += 2
                    else:
                        parts.append(text[end])
                        end += 1
                if end < n:
                    parts.append('"')
                    end += 1
                buf.append("".join(parts))
                quoted[0] = True
                i = end
                sep_before = False
                continue
            if two == "&&" or two == "||":
                flush()
                tokens.append(("o", two, not sep_before))
                i += 2
                sep_before = True
                continue
            if two == "|&":
                flush()
                tokens.append(("o", "|", not sep_before))
                i += 2
                sep_before = True
                continue
            if char in ";|&()":
                flush()
                tokens.append(("o", char, not sep_before))
                i += 1
                sep_before = True
                continue
            if char == "{":
                after = text[i + 1] if i + 1 < n else ""
                if after in " \t\n" and sep_before:
                    flush()
                    tokens.append(("o", "{", not sep_before))
                    i += 1
                    sep_before = True
                    continue
                buf.append(char)
                i += 1
                sep_before = False
                continue
            if char == "}":
                flush()
                tokens.append(("o", "}", not sep_before))
                i += 1
                sep_before = True
                continue
            if char == "$" and text[i + 1:i + 2] == "{":
                # A `${...}` expansion is opaque word text (its
                # braces are not group operators -- balanced and
                # quote-aware; only `$(...)` inside would execute,
                # which this misses -- fail closed).
                end = i + 2
                depth = 1
                quote = None
                while end < n and depth > 0:
                    inner = text[end]
                    if quote is not None:
                        if inner == "\\" and end + 1 < n:
                            end += 2
                            continue
                        if inner == quote:
                            quote = None
                        end += 1
                    elif inner == "'" or inner == '"':
                        quote = inner
                        end += 1
                    elif inner == "{":
                        depth += 1
                        end += 1
                    elif inner == "}":
                        depth -= 1
                        end += 1
                    elif inner == "\\" and end + 1 < n:
                        end += 2
                    else:
                        end += 1
                buf.append(text[i:end])
                i = end
                sep_before = False
                continue
            buf.append(char)
            i += 1
            sep_before = False
        flush()
        return tokens

    # Words that close a shell list (each construct consumes only its
    # own; a stray one outside any construct parses as a literal
    # one-word command -- lenient on broken shell, matching the
    # long-standing stance for shapes the matcher does not model).
    SHELL_CLOSERS = frozenset(
        {"then", "elif", "else", "fi", "do", "done", "esac"})

    @staticmethod
    def shell_is_closer(token):
        """True for a list-terminating token: `)`/`}` or an unquoted
        closer word."""
        if token[0] == "o":
            return token[1] == ")" or token[1] == "}"
        if token[0] == "w":
            return not token[2] and token[1] in TestMatrixRow0.SHELL_CLOSERS
        return False

    @staticmethod
    def reachable_shell_commands(text, event=None, ref=None):
        """Reachable simple-command texts of shell run text
        (quote-aware may-analysis).

        Control-flow boundaries are preserved: a command behind
        `false &&`, past `true ||`, inside an `if false` branch,
        past a short-circuited `&&`/`||` chain tail, after an `if`
        whose every reachable branch terminates, or after an
        unconditional `exit`/`exec` in the same scope is
        UNREACHABLE and never yields (all probed non-executing);
        `;`/newline/`&` sequences,
        unknown `&&`/`||` predecessors, dynamic `if` branches (either
        side may run), pipelines (every element runs), `!` negation,
        `(...)` subshells (`(exit)` ends only the subshell --
        probed), and `{ ...; }` groups (transparent -- probed) yield
        normally. Loops, function definitions, `[[...]]` (except a
        decidable event/ref comparison, which sets the status
        only), and `((...))` are NOT modeled: their bodies yield
        nothing (a miss, never a false accept); a `case` on
        `$GITHUB_REF` parses its arms first-match (any other
        subject skips, as before); `$(...)` contents yield (they
        execute -- probed, including inside array assignments, whose
        bare words are data). `event` is the route's
        `GITHUB_EVENT_NAME` value (None = route-agnostic
        may-analysis): `[`/`test`/`[[` event-name comparisons
        evaluate against it, so a PR-only event gate kills the tail
        on the main route while the PR route stays live. `ref` is
        the route's known `GITHUB_REF` (None = unknown/agnostic):
        ref comparisons AND ref patterns (`[[` glob forms and
        `case` alternatives) evaluate against it the same way, so
        a main-only ref gate kills the tail on main while PR stays
        live; unknown refs stay unknown (except match-all `*`,
        which fires everywhere). Shell noexec (`set -n` / `set -o
        noexec` -- guaranteed commands latch it for the remainder
        of the scope, `set +n` / subshell exit restores) suppresses
        yielding: commands under an active latch never execute,
        so they never count."""
        out = []
        TestMatrixRow0.shell_parse_list(
            TestMatrixRow0.shell_tokens(text), [0], True, True, out, (),
            event, ref, 0, None, [False])
        return [command for command in out if command.strip()]

    @staticmethod
    def reachable_shell_commands_with_depths(text, event=None, ref=None):
        """`[(command, depth), ...]` reachable simple-command texts
        of shell run text with each command's subshell nesting
        (0 = the run block's own shell; a `(...)` body, a command
        substitution, a pipeline element, and a backgrounded `&`
        element each sit deeper -- see `shell_parse_list`).
        Same yield set as `reachable_shell_commands` (which keeps
        its plain-text contract); serves the launch-env fold,
        which scopes `readonly` marks to the shell that executes
        them."""
        out, scopes = [], []
        TestMatrixRow0.shell_parse_list(
            TestMatrixRow0.shell_tokens(text), [0], True, True, out, (),
            event, ref, 0, scopes, [False])
        return [(command, depth)
                for command, depth in zip(out, scopes)
                if command.strip()]

    @staticmethod
    def reachable_shell_commands_scoped(text, event=None, ref=None):
        """`([(command, depth, guaranteed)], [(index, depth)])` of
        shell run text: every reachable simple command with its
        subshell nesting AND whether it runs on every path from
        the entry (guaranteed -- a top-level command, or one
        behind only statically-taken branches and must-follow
        chain links), plus one `(yielded index, depth)` span
        start per `(...)` / command-substitution body (the index
        its first yielded command would take, or the next
        command's when the body yields nothing). Same yield set
        as `reachable_shell_commands_with_depths`; serves the
        launch-env fold (which latches `readonly` marks only
        where guaranteed) and the sdist-rebuild cwd tracker
        (which gives each subshell body its own directory
        frame)."""
        out, scopes, guarantees, spans = [], [], [], []
        TestMatrixRow0.shell_parse_list(
            TestMatrixRow0.shell_tokens(text), [0], True, True, out, (),
            event, ref, 0, scopes, [False], spans, guarantees)
        kept = [(command, depth, sure)
                for command, depth, sure in zip(out, scopes, guarantees)
                if command.strip()]
        dropped = [pos for pos, command in enumerate(out)
                   if not command.strip()]
        shift = []
        for index, want in spans:
            back = sum(1 for pos in dropped if pos < index)
            shift.append((index - back, want))
        return kept, shift

    @staticmethod
    def shell_parse_list(tokens, cursor, reachable, guaranteed, out,
                         terminators, event=None, ref=None, depth=0,
                         scopes=None, noexec=None, spans=None,
                         guarantees=None):
        """Parse `and_or (sep and_or)*` up to a terminator or EOF;
        append reachable simple commands to `out`. Returns
        `(status, dead)`: the list's static exit status (`ok` /
        `fail` / `unk`) and whether the flow provably ends inside
        IF the list runs (local termination -- an unconditional
        `exit`/`exec` on the taken path). `reachable`/`guaranteed`
        thread the outer entry state for yielding; tail
        reachability gates on LOCAL termination, so a post-`exit`
        tail inside a may-branch stays dead even though the branch
        itself is not guaranteed. `terminators` holds the closer
        words/ops this list stops before (unconsumed). `event`
        threads the route event value to the status layer (event
        tests decide per route, agnostic when None). `depth` is
        the subshell nesting of this list (a `(...)` body parses
        one deeper, as does each pipeline element and each
        backgrounded `&` element -- all run in subshells,
        probed); when `scopes` is a list, every append records
        the appended command's depth there (parallel to `out`),
        so callers needing shell provenance (the launch-env
        fold) can scope effects to the shell that executes
        them. Callers passing no `scopes` see byte-identical
        behavior. `noexec` is the `[bool]` noexec-latch cell (a
        guaranteed `set -n` / `set -o noexec` latches it for the
        remainder of the scope, `set +n` / subshell exit
        restores; latched commands never yield); `spans` records
        `(yielded index, depth)` subshell-body starts; when
        `guarantees` is a list, every append records the
        appended command's guaranteed flag there (parallel to
        `out`)."""
        parse = TestMatrixRow0.shell_parse_and_or
        is_closer = TestMatrixRow0.shell_is_closer
        status, dead = "unk", False
        first = True
        while True:
            while cursor[0] < len(tokens) and (
                    tokens[cursor[0]][0] == "nl" or (
                        tokens[cursor[0]][0] == "o"
                        and tokens[cursor[0]][1] in (";", "&"))):
                cursor[0] += 1
            if cursor[0] >= len(tokens):
                return status, dead
            head = tokens[cursor[0]]
            if head[0] == "o" and head[1] in terminators:
                return status, dead
            if head[0] == "w" and not head[2] \
                    and head[1] in terminators:
                return status, dead
            if is_closer(head):
                # A stray closer outside its construct (broken
                # shell): literal one-word command, lenient.
                cursor[0] += 1
                if reachable and not dead and not (
                        noexec is not None and noexec[0]):
                    out.append(head[1])
                    if scopes is not None:
                        scopes.append(depth)
                    if guarantees is not None:
                        guarantees.append(guaranteed)
                continue
            element_reachable = reachable and not dead
            element_guaranteed = guaranteed and not dead
            mark = len(out)
            saved_noexec = noexec[0] if noexec is not None else None
            item_status, item_dead = parse(
                tokens, cursor, element_reachable, element_guaranteed,
                out, event, ref, depth, scopes, noexec, spans,
                guarantees)
            backgrounded = (cursor[0] < len(tokens)
                            and tokens[cursor[0]][0] == "o"
                            and tokens[cursor[0]][1] == "&")
            if backgrounded:
                # `cmd &` runs detached: success, and never ends the
                # parent flow (`exit &` exits only a subshell).
                item_status, item_dead = "ok", False
                if noexec is not None:
                    noexec[0] = saved_noexec  # its sets die with it
                if scopes is not None:
                    # A backgrounded element runs in a subshell
                    # (probed -- its marks die with it), so its
                    # yielded commands sit one deeper.
                    for pos in range(mark, len(scopes)):
                        scopes[pos] += 1
            if first:
                status = item_status
                first = False
            else:
                status = item_status
            # Each `;` element runs IF the list runs (when reached),
            # so an element that terminates IF it runs ends the list
            # IF the list runs -- no outer-guarantee gating.
            dead = dead or item_dead
        return status, dead

    @staticmethod
    def shell_parse_and_or(tokens, cursor, reachable, guaranteed, out,
                             event=None, ref=None, depth=0,
                             scopes=None, noexec=None, spans=None,
                             guarantees=None):
        """Parse `pipeline (&& pipeline | || pipeline)*`
        left-associatively over the LIVE-PATH chain outcome (`depth`
        / `scopes` / `noexec` / `spans` / `guarantees` thread
        through -- see `shell_parse_list`). The
        parser tracks the accumulated success/failure outcomes of
        the paths that are STILL RUNNING (a path that took an
        `exit` element leaves the live set -- only live paths
        determine the reachability and termination of what
        follows). Each later element runs only past a matching
        live outcome (`false && X` / `true || X` never run X --
        probed; `true || false || X` never runs X while
        `false && true || X` runs X -- both probed); a live set
        holding both outcomes may go either way (may-analysis --
        both sides stay reachable, fail closed toward counting).
        A short-circuited pipeline's OWN status never gates
        reachability (it never ran, so its outcome is not the
        chain's outcome). The chain ends (local `dead` -- IF the
        chain runs, it terminates) exactly when NO live path
        remains (`[ -n "$TAKE" ] && exit 0 || exit 0` exits on
        both paths -- probed both outcomes -- so its tail is
        dead). A line ending in `&&`/`||` continues onto the next
        line (newlines after a trailing chain operator are part
        of the same logical chain -- probed -- so they never
        split it). Returns `(status, dead)` with `status` exact
        (`ok`/`fail`) exactly when every live path agrees (an
        empty live set reports unknown with `dead` carrying the
        verdict)."""
        parse = TestMatrixRow0.shell_parse_pipeline
        may = TestMatrixRow0.shell_may_follow
        must = TestMatrixRow0.shell_must_follow
        prev_status, prev_dead = parse(
            tokens, cursor, reachable, guaranteed, out, event, ref,
            depth, scopes, noexec, spans, guarantees)
        # The first element always runs IF the chain runs: the live
        # set opens with its outcomes (a terminating first element
        # leaves no live path).
        if prev_dead:
            live = set()
        elif prev_status == "ok":
            live = {"ok"}
        elif prev_status == "fail":
            live = {"fail"}
        else:
            live = {"ok", "fail"}
        status, dead = prev_status, prev_dead
        while cursor[0] < len(tokens):
            head = tokens[cursor[0]]
            if head[0] != "o" or head[1] not in ("&&", "||"):
                break
            cursor[0] += 1
            # Continuation newlines: a trailing `&&`/`||` joins the
            # next line into the same logical chain (blank lines
            # included -- the grammar skips every newline here).
            while cursor[0] < len(tokens) \
                    and tokens[cursor[0]][0] == "nl":
                cursor[0] += 1
            # Reachability AND termination gate on the LIVE-PATH
            # outcome so far, never on the preceding pipeline's own
            # status -- a short-circuited pipeline never ran, and an
            # exited path is gone from the live set.
            may_run = may(live, head[1])
            must_run = must(live, head[1])
            element_reachable = reachable and not dead and may_run
            element_local_guaranteed = (not dead) and must_run
            element_guaranteed = guaranteed and element_local_guaranteed
            prev_status, prev_dead = parse(
                tokens, cursor, element_reachable, element_guaranteed,
                out, event, ref, depth, scopes, noexec, spans,
                guarantees)
            if may_run:
                # Running paths take the element's outcomes (a
                # terminating element ends its paths -- they leave
                # the live set); skipped paths keep their
                # accumulated value.
                if head[1] == "&&":
                    survived = {"fail"} if "fail" in live else set()
                else:
                    survived = {"ok"} if "ok" in live else set()
                if not prev_dead:
                    if prev_status == "ok":
                        survived.add("ok")
                    elif prev_status == "fail":
                        survived.add("fail")
                    else:
                        survived.add("ok")
                        survived.add("fail")
                live = survived
            # else: skipped -- the live set passes through unchanged.
            if live == {"ok"}:
                status = "ok"
            elif live == {"fail"}:
                status = "fail"
            else:
                status = "unk"
            if not live:
                dead = True
        return status, dead

    @staticmethod
    def shell_may_follow(live, operator):
        """True when the next `&&`/`||` element may run: some
        still-running path holds the matching accumulated outcome
        (`ok` past `&&`, `fail` past `||`)."""
        if operator == "&&":
            return "ok" in live
        return "fail" in live

    @staticmethod
    def shell_must_follow(live, operator):
        """True when the next `&&`/`||` element provably runs: a
        live path exists and EVERY live path holds the matching
        accumulated outcome."""
        if operator == "&&":
            return live == {"ok"}
        return live == {"fail"}

    @staticmethod
    def shell_parse_if(tokens, cursor, reachable, guaranteed, out,
                         event=None, ref=None, depth=0, scopes=None,
                         noexec=None, spans=None, guarantees=None):
        """Parse `if list then list (elif list then list)* (else
        list)? fi` (`depth` / `scopes` / `noexec` / `spans` /
        `guarantees` thread through to every branch -- `if`
        branches run in the current shell, so the depth passes
        through unchanged). A statically-true
        condition takes the `then`
        branch, a statically-false one falls through (`if false`
        never runs its body -- probed); a dynamic condition may go
        either way (may-analysis -- both sides yield). An event-name
        test condition decides per route when `event` is set (an
        event gate takes exactly one side there). Returns
        `(status, dead, False)` where `dead` is local (IF the `if`
        runs, it terminates): the condition's local termination, or
        the MERGED branch termination -- the tail goes dead exactly
        when EVERY reachable path terminates (then/elif-chain/else
        over the reachability below, which already excludes
        statically-untaken sides; a missing `else` leaves the fall
        a surviving path). Dynamic both-branches-exit reports dead
        (probed both outcomes); any surviving path keeps the tail
        live. `status` is the MERGED outcome over the reachable
        branches that RETURN (terminating branches never return,
        so they contribute nothing): success iff EVERY such path
        yields success, failure iff every one yields failure, else
        unknown -- a live implicit fall-through (an `if`/elif-chain
        with no `else` taking no branch) contributes SUCCESS
        (POSIX: with no `else` and no condition true, the exit
        status is zero -- unconditionally, regardless of the
        pre-`if` status; probed under bash and sh, including after
        a failing command and through an elif-chain). The round-19
        "fall-through contributes unknown" decision is SUPERSEDED:
        success is exact here, not a guess. A statically-taken
        branch keeps its exact status as before; termination
        applies on top, unchanged."""
        _T = TestMatrixRow0
        cursor[0] += 1  # if
        cond_status, cond_dead = _T.shell_parse_list(
            tokens, cursor, reachable, guaranteed, out, ("then",),
            event, ref, depth, scopes, noexec, spans, guarantees)
        if not _T.shell_consume_word(tokens, cursor, "then"):
            return "unk", False, False
        alive = reachable and not cond_dead
        must = guaranteed and not cond_dead
        must_local = not cond_dead
        then_reachable = alive and cond_status != "fail"
        then_status, then_dead = _T.shell_parse_list(
            tokens, cursor, then_reachable,
            must and cond_status == "ok", out, ("elif", "else", "fi"),
            event, ref, depth, scopes, noexec, spans, guarantees)
        branch_paths = [(then_reachable, then_dead)]
        branch_returns = [(then_reachable, then_dead, then_status)]
        taken_local = None
        if must_local and cond_status == "ok":
            taken_local = (then_status, then_dead)
        fall_reachable = alive and cond_status != "ok"
        fall_guaranteed = must and cond_status == "fail"
        fall_must_local = must_local and cond_status == "fail"
        while _T.shell_consume_word(tokens, cursor, "elif"):
            branch_status, branch_dead = _T.shell_parse_list(
                tokens, cursor, fall_reachable, fall_guaranteed, out,
                ("then",), event, ref, depth, scopes, noexec, spans,
                guarantees)
            if not _T.shell_consume_word(tokens, cursor, "then"):
                break
            body_reachable = fall_reachable and not branch_dead \
                and branch_status != "fail"
            body_status, body_dead = _T.shell_parse_list(
                tokens, cursor, body_reachable,
                fall_guaranteed and not branch_dead
                and branch_status == "ok",
                out, ("elif", "else", "fi"), event, ref, depth,
                scopes, noexec, spans, guarantees)
            branch_paths.append((body_reachable, body_dead))
            branch_returns.append(
                (body_reachable, body_dead, body_status))
            if taken_local is None and fall_must_local \
                    and not branch_dead and branch_status == "ok":
                taken_local = (body_status, body_dead)
            fall_reachable = fall_reachable and not branch_dead \
                and branch_status != "ok"
            fall_guaranteed = fall_guaranteed and not branch_dead \
                and branch_status == "fail"
            fall_must_local = fall_must_local and not branch_dead \
                and branch_status == "fail"
        saw_else = False
        else_status, else_dead = "unk", False
        if _T.shell_consume_word(tokens, cursor, "else"):
            saw_else = True
            else_status, else_dead = _T.shell_parse_list(
                tokens, cursor, fall_reachable, fall_guaranteed, out,
                ("fi",), event, ref, depth, scopes, noexec, spans,
                guarantees)
            branch_paths.append((fall_reachable, else_dead))
            branch_returns.append(
                (fall_reachable, else_dead, else_status))
            fallthrough_live = False
            if taken_local is None and fall_must_local:
                taken_local = (else_status, else_dead)
        else:
            fallthrough_live = fall_reachable
        _T.shell_consume_word(tokens, cursor, "fi")
        if cond_dead:
            return "unk", True, False
        # MERGED termination: the tail goes dead exactly when every
        # REACHABLE path terminates -- each branch over its own
        # reachability (static conditions already excluded untaken
        # sides above), and no surviving fall-through. (The
        # round-20 "both-branches-exit stays a miss" decision is
        # SUPERSEDED: merged paths report termination exactly.)
        all_dead = (not fallthrough_live) and all(
            (not path_reachable) or path_dead
            for path_reachable, path_dead in branch_paths)
        if taken_local is not None:
            return taken_local[0], all_dead, False
        # MERGED status: every reachable branch that RETURNS (a
        # terminating branch never returns, so it contributes no
        # status) plus any live implicit fall-through (no `else`: an
        # untaken chain returns zero -- POSIX, unconditional --
        # hence success). Success iff EVERY returning path yields
        # success, failure iff every one yields failure, else
        # unknown; no returning path at all (every reachable path
        # terminates) yields unknown with the termination above
        # carrying the verdict.
        merged = [path_status for path_reachable, path_dead,
                  path_status in branch_returns
                  if path_reachable and not path_dead]
        if fallthrough_live and not saw_else:
            merged.append("ok")
        if merged and all(item == "ok" for item in merged):
            return "ok", all_dead, False
        if merged and all(item == "fail" for item in merged):
            return "fail", all_dead, False
        return "unk", all_dead, False

    @staticmethod
    def shell_skip_do_block(tokens, cursor):
        """Consume `for|while|until|select ... do ... done`
        (nesting-aware; unclosed consumes to end)."""
        cursor[0] += 1  # the opener
        depth = 0
        while cursor[0] < len(tokens):
            tok = tokens[cursor[0]]
            cursor[0] += 1
            if tok[0] == "w" and not tok[2]:
                if tok[1] == "do":
                    depth += 1
                elif tok[1] == "done":
                    if depth <= 1:
                        return
                    depth -= 1

    @staticmethod
    def shell_skip_case(tokens, cursor):
        """Consume `case ... esac` (nesting-aware; unclosed consumes
        to end)."""
        cursor[0] += 1  # case
        depth = 0
        while cursor[0] < len(tokens):
            tok = tokens[cursor[0]]
            cursor[0] += 1
            if tok[0] == "w" and not tok[2]:
                if tok[1] == "case":
                    depth += 1
                elif tok[1] == "esac":
                    if depth == 0:
                        return
                    depth -= 1

    @staticmethod
    def shell_case_arm_end(tokens, cursor):
        """`(body_end, term)` for a `case` arm body starting at
        `cursor`: `body_end` is the index one past the body's last
        token and `term` is `";;"` (break), `";&"`/`";;&"`
        (fallthrough -- unproven, never modeled), `"esac"` (last
        arm without a terminator), or `"eof"` (unclosed). Nested
        `if`/`case`/loops/subshells/groups (which may carry
        their own `;;`) skip whole. A terminator needs ADJACENT
        op tokens: `; ;` cannot be told apart by the tokenizer
        (terminates leniently -- broken shell only), but a
        newline between them never terminates (probed: a syntax
        error -- the scan continues, degrading gracefully). The
        cursor ends past the terminator (or past `esac` / at
        EOF)."""
        _T = TestMatrixRow0

        def is_op(index, what):
            return index < len(tokens) \
                and tokens[index][0] == "o" \
                and tokens[index][1] == what

        while cursor[0] < len(tokens):
            tok = tokens[cursor[0]]
            if tok[0] == "nl":
                cursor[0] += 1
                continue
            if tok[0] == "o":
                if tok[1] == ";":
                    term_at = cursor[0]
                    if is_op(cursor[0] + 1, ";"):
                        if is_op(cursor[0] + 2, "&"):
                            cursor[0] += 3
                            return (term_at, ";;&")
                        cursor[0] += 2
                        return (term_at, ";;")
                    if is_op(cursor[0] + 1, "&"):
                        cursor[0] += 2
                        return (term_at, ";&")
                    cursor[0] += 1
                    continue
                if tok[1] == "(":
                    _T.shell_skip_balanced(tokens, cursor, "(", ")")
                    continue
                if tok[1] == "{":
                    _T.shell_skip_balanced(tokens, cursor, "{", "}")
                    continue
                cursor[0] += 1  # `)`, `}`, chains: body text
                continue
            if not tok[2] and tok[1] == "esac":
                term_at = cursor[0]
                cursor[0] += 1
                return (term_at, "esac")
            if not tok[2] and tok[1] == "if":
                _T.shell_skip_if(tokens, cursor)
                continue
            if not tok[2] and tok[1] == "case":
                _T.shell_skip_case(tokens, cursor)
                continue
            if not tok[2] and tok[1] in (
                    "for", "while", "until", "select"):
                _T.shell_skip_do_block(tokens, cursor)
                continue
            if not tok[2] and tok[1] == "function":
                _T.shell_skip_function(tokens, cursor)
                continue
            cursor[0] += 1
        return (cursor[0], "eof")

    @staticmethod
    def shell_parse_case(tokens, cursor, reachable, guaranteed, out,
                         event=None, ref=None, depth=0, scopes=None,
                         noexec=None, spans=None, guarantees=None):
        """Parse `case WORD in arms... esac` when WORD is exactly
        `$GITHUB_REF` (any other subject -- or a malformed header
        -- skips, exactly as before). (`depth` / `scopes` /
        `noexec` / `spans` / `guarantees` thread through to arm
        bodies -- arms run in the current shell, so the depth
        passes through unchanged.)
        Arms evaluate first-match in
        order: each single pattern decides by the MODELED ref
        forms (exact literals, `*`, `prefix*`, `*suffix`,
        single-infix-`*` globs, and -- on exact-ref routes --
        full `?`/class/multi-`*` globs, all quote-aware;
        alternations match on ANY alternative); an UNDECIDED arm
        (a dynamic pattern, a partly-pinned shape, a
        shape/unknown-route `?`/class/multi-`*` glob,
        extglob/broken patterns) may-or-may-not take. The first
        TRUE arm with
        only FALSE arms before it is TAKEN (its body runs with
        the entry reachability -- nested constructs parse
        normally, so a nested `$REF` case recurses); no match at
        all continues with success status (probed -- POSIX). A
        taken arm ending in `;&`/`;;&` (fallthrough -- including
        busybox-ash-illegal shapes) is unproven past a
        continuing body. Whenever the taken arm is UNPROVEN (an
        undecided arm precedes any match, or fallthrough past a
        continuing body), known-ref routes FAIL CLOSED twice:
        an UNDECIDED arm's body never counts as proven execution
        (it parses dead -- a required suite credited only from a
        may-taken body can never pass) AND the tail goes dead
        unless EVERY may-taken body continues (the miss-all path
        continues too) -- a gate asserting execution can never
        pass on an unproven skip. Push and route-agnostic scans
        keep may-analysis (every may-taken body parses reachable,
        the tail lives). Returns `(status, dead, False)` like
        `shell_parse_if`."""
        _T = TestMatrixRow0
        start = cursor[0]
        head = start + 1
        subject = None
        if head < len(tokens) and tokens[head][0] == "w":
            look = head + 1
            while look < len(tokens) and tokens[look][0] == "nl":
                look += 1
            if look < len(tokens) and tokens[look][0] == "w" \
                    and not tokens[look][2] \
                    and tokens[look][1] == "in":
                subject = tokens[head][1]
                cursor[0] = look + 1
        if subject is None or _T.shell_unquote_word(subject) not in (
                "$GITHUB_REF", "${GITHUB_REF}"):
            cursor[0] = start
            _T.shell_skip_case(tokens, cursor)
            return "unk", False, False
        fire = ref is not None
        is_push = event == "push" and ref is None
        arms = []
        done = False
        while not done:
            while cursor[0] < len(tokens) \
                    and tokens[cursor[0]][0] == "nl":
                cursor[0] += 1
            if cursor[0] >= len(tokens):
                break
            tok = tokens[cursor[0]]
            if tok[0] == "w" and not tok[2] and tok[1] == "esac":
                cursor[0] += 1
                break
            patterns = []
            bad = False
            if tok[0] == "o" and tok[1] == "(":
                cursor[0] += 1  # optional leading paren
            while True:
                if cursor[0] >= len(tokens):
                    bad = True
                    break
                tok = tokens[cursor[0]]
                if tok[0] == "o" and tok[1] == ")":
                    cursor[0] += 1
                    break
                if tok[0] == "o" and tok[1] == "|":
                    cursor[0] += 1  # alternation separator
                    continue
                if tok[0] == "w":
                    patterns.append(tok[1])
                    cursor[0] += 1
                    continue
                # Anything else in patterns (extglob parens, a
                # newline -- probed illegal there -- another
                # operator): the arm is undecided; scan to its
                # `)` paren-aware.
                bad = True
                depth = 0
                while cursor[0] < len(tokens):
                    tok = tokens[cursor[0]]
                    cursor[0] += 1
                    if tok[0] == "o" and tok[1] == "(":
                        depth += 1
                    elif tok[0] == "o" and tok[1] == ")":
                        if depth == 0:
                            break
                        depth -= 1
                    elif tok[0] == "w" and not tok[2] \
                            and tok[1] == "esac":
                        cursor[0] -= 1
                        break
                break
            body_start = cursor[0]
            if bad and body_start < len(tokens):
                tok = tokens[body_start]
                if tok[0] == "w" and not tok[2] \
                        and tok[1] == "esac":
                    done = True
                    arms.append((None, [], "esac"))
                    cursor[0] += 1
                    break
            body_end, term = _T.shell_case_arm_end(tokens, cursor)
            if not patterns or bad:
                verdict = None
            else:
                hits = [_T.shell_case_pattern_verdict(
                    pattern, ref, is_push) for pattern in patterns]
                if any(hit is True for hit in hits):
                    verdict = True
                elif all(hit is False for hit in hits):
                    verdict = False
                else:
                    verdict = None
            arms.append((verdict, tokens[body_start:body_end],
                         term))
            if term in ("esac", "eof"):
                done = True

        def parse_body(body, live, takes):
            inner = [0]
            return _T.shell_parse_list(
                list(body), inner, live and reachable,
                takes and guaranteed, out, (), event, ref, depth,
                scopes, noexec, spans, guarantees)

        first_true = next(
            (pos for pos, (verdict, _, _) in enumerate(arms)
             if verdict is True),
            None)
        first_open = next(
            (pos for pos, (verdict, _, _) in enumerate(arms)
             if verdict is None),
            None)
        if first_true is None and first_open is None:
            for _, body, _ in arms:
                parse_body(body, False, False)
            return "ok", False, False  # no match: zero, continues
        if first_true is not None and (
                first_open is None or first_true < first_open):
            for pos, (verdict, body, _) in enumerate(arms):
                if pos != first_true:
                    parse_body(body, False, False)
            _, taken_body, taken_term = arms[first_true]
            status, dead = parse_body(taken_body, True, True)
            if taken_term in (";&", ";;&") and not dead:
                if not fire:
                    for pos, (verdict, body, _) in enumerate(arms):
                        if pos > first_true and verdict is not False:
                            parse_body(body, True, False)
                    return "unk", False, False
                return "unk", True, False
            return status, dead, False
        if not fire:
            for verdict, body, _ in arms:
                parse_body(body, verdict is not False, False)
            return "unk", False, False
        fired = False
        for verdict, body, term in arms:
            if verdict is False:
                parse_body(body, False, False)
                continue
            # Proven execution: a may-taken body (an undecided
            # arm, or a True arm behind one -- neither provably
            # runs) parses DEAD on known-ref routes; its local
            # termination still feeds the tail verdict below.
            _, body_dead = parse_body(body, False, False)
            if body_dead:
                fired = True
            if term in (";&", ";;&"):
                fired = True
        if fired:
            return "unk", True, False
        return "unk", False, False

    @staticmethod
    def shell_case_pattern_verdict(pattern, ref, is_push):
        """True/False when one RAW `case` alternative decides
        against this route's known ref, else None (undecided): a
        dynamic pattern (any `$`) never decides; a magic-less
        word decides by equality (a merge-ref-shaped literal on
        PR stays undecided, as everywhere); match-all `*`
        decides True everywhere; `prefix*`/`*suffix` decide by
        fit (exact ref, PR merge-ref shape, push branch shape);
        a single-infix-`*` glob (`left*right` -- the CI-used
        PR-only shape `refs/pull/*/merge`) evaluates its FULL
        pattern per route (exact on an exact ref; True on a
        shape iff every member starts with the left core AND
        ends with the right core; False iff no member starts
        with the left or none ends with the right); every other
        magic form (`?`, classes, multi-`*`) evaluates its FULL
        glob on an EXACT known ref and stays undecided on
        shapes/unknown; extglob (unquoted parens) stays
        undecided everywhere."""
        _T = TestMatrixRow0
        if "$" in pattern:
            return None
        magic, form, core = _T.ref_pattern_parts(pattern)
        if not magic:
            return _T.route_ref_matches_literal(ref, core)
        if form == "star":
            return True
        if form == "prefix" or form == "suffix":
            return _T.ref_pattern_verdict(form, core, ref, is_push)
        infix = _T.ref_infix_star_parts(pattern)
        if infix is not None:
            left, right = infix
            if ref is not None and ref is not _T.PR_MERGE_REF:
                return (ref.startswith(left)
                        and ref.endswith(right)
                        and len(ref) >= len(left) + len(right))
            first = _T.ref_pattern_verdict(
                "prefix", left, ref, is_push)
            second = _T.ref_pattern_verdict(
                "suffix", right, ref, is_push)
            if first is True and second is True:
                return True
            if first is False or second is False:
                return False
            return None
        if ref is not None and ref is not _T.PR_MERGE_REF:
            return _T.ref_glob_match_exact(pattern, ref)
        return None

    @staticmethod
    def shell_skip_if(tokens, cursor):
        """Consume `if ... fi` (nesting-aware; for function bodies
        only -- real conditionals parse, never skip)."""
        cursor[0] += 1  # if
        depth = 0
        while cursor[0] < len(tokens):
            tok = tokens[cursor[0]]
            cursor[0] += 1
            if tok[0] == "w" and not tok[2]:
                if tok[1] == "if":
                    depth += 1
                elif tok[1] == "fi":
                    if depth == 0:
                        return
                    depth -= 1

    @staticmethod
    def shell_skip_bracket_span(tokens, cursor):
        """Consume a `[[...]]` test to its closing word (unclosed
        consumes to end)."""
        cursor[0] += 1  # [[
        while cursor[0] < len(tokens):
            tok = tokens[cursor[0]]
            cursor[0] += 1
            if tok[0] == "w" and not tok[2] and tok[1] == "]]":
                return

    @staticmethod
    def shell_skip_double_paren(tokens, cursor):
        """Consume an arithmetic `((...))` span (paren-depth aware;
        unclosed consumes to end)."""
        cursor[0] += 2  # ((
        depth = 1
        while cursor[0] < len(tokens):
            tok = tokens[cursor[0]]
            cursor[0] += 1
            if tok[0] == "o":
                if tok[1] == "(":
                    depth += 1
                elif tok[1] == ")":
                    depth -= 1
                    if depth == 0:
                        return

    @staticmethod
    def shell_skip_balanced(tokens, cursor, opener, closer):
        """Consume a balanced `(`/`)` or `{`/`}` span (unclosed
        consumes to end)."""
        cursor[0] += 1  # the opener
        depth = 1
        while cursor[0] < len(tokens):
            tok = tokens[cursor[0]]
            cursor[0] += 1
            if tok[0] == "o":
                if tok[1] == opener:
                    depth += 1
                elif tok[1] == closer:
                    depth -= 1
                    if depth == 0:
                        return

    @staticmethod
    def shell_skip_function(tokens, cursor):
        """Consume a `function [name] [()] body` definition."""
        cursor[0] += 1  # function
        if cursor[0] < len(tokens):
            head = tokens[cursor[0]]
            if head[0] == "w":
                cursor[0] += 1
            if TestMatrixRow0.shell_ahead_is_empty_parens(
                    tokens, cursor[0] - 1) and head[0] == "w":
                cursor[0] += 2
        TestMatrixRow0.shell_skip_function_body(tokens, cursor)

    @staticmethod
    def shell_skip_function_body(tokens, cursor):
        """Consume one function body: a compound command, or a single
        simple command up to its terminator."""
        if cursor[0] >= len(tokens):
            return
        _T = TestMatrixRow0
        head = tokens[cursor[0]]
        if head[0] == "o" and head[1] == "{":
            _T.shell_skip_balanced(tokens, cursor, "{", "}")
            return
        if head[0] == "o" and head[1] == "(":
            _T.shell_skip_balanced(tokens, cursor, "(", ")")
            return
        if head[0] == "w" and not head[2]:
            if head[1] == "if":
                _T.shell_skip_if(tokens, cursor)
                return
            if head[1] in ("for", "while", "until", "select"):
                _T.shell_skip_do_block(tokens, cursor)
                return
            if head[1] == "case":
                _T.shell_skip_case(tokens, cursor)
                return
            if head[1] == "[[":
                _T.shell_skip_bracket_span(tokens, cursor)
                return
        while cursor[0] < len(tokens):
            tok = tokens[cursor[0]]
            if tok[0] == "nl" or tok[0] == "o" \
                    or _T.shell_is_closer(tok):
                return
            cursor[0] += 1

    @staticmethod
    def shell_skip_array_span(tokens, cursor, reachable, guaranteed,
                              out, event=None, ref=None, depth=0,
                              scopes=None, noexec=None, spans=None,
                              guarantees=None):
        """Consume an array-assignment `(...)` span: bare words are
        data, but `$(...)` contents execute (probed) and parse with
        the span's own reachability (and route event) one depth
        deeper (a command substitution runs in a subshell -- its
        `set` latches die with it, and each inner body records a
        span start)."""
        _T = TestMatrixRow0
        cursor[0] += 1  # (
        raw = []
        depth = 1
        while cursor[0] < len(tokens):
            tok = tokens[cursor[0]]
            cursor[0] += 1
            if tok[0] == "o":
                if tok[1] == "(":
                    depth += 1
                    if tok[2] and raw and raw[-1].endswith("$"):
                        # Attached `$(`: keep the adjacency (a space
                        # would hide the substitution from the scan).
                        raw[-1] += "("
                        continue
                elif tok[1] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                raw.append(tok[1])
            elif tok[0] == "w":
                raw.append(tok[1])
            else:
                raw.append("\n")
        for inner in _T.shell_dollar_paren_spans(" ".join(raw)):
            inner_tokens = _T.shell_tokens(inner)
            inner_cursor = [0]
            if spans is not None:
                spans.append((len(out), depth + 1))
            saved_noexec = noexec[0] if noexec is not None else None
            _T.shell_parse_list(inner_tokens, inner_cursor, reachable,
                                guaranteed, out, (), event, ref,
                                depth + 1, scopes, noexec, spans,
                                guarantees)
            if noexec is not None:
                noexec[0] = saved_noexec

    @staticmethod
    def shell_dollar_paren_spans(text):
        """Inner texts of top-level `$(...)` spans (quote-aware:
        `$(` inside single quotes is literal, inside double quotes it
        expands -- matching the shell)."""
        spans = []
        i, n = 0, len(text)
        in_single = in_double = False
        while i < n:
            char = text[i]
            if in_single:
                if char == "'":
                    in_single = False
                i += 1
            elif in_double:
                if char == "\\" and i + 1 < n:
                    i += 2
                elif char == '"':
                    in_double = False
                    i += 1
                elif char == "$" and i + 1 < n and text[i + 1] == "(":
                    inner, i = TestMatrixRow0.shell_balanced_inner(
                        text, i + 2)
                    spans.append(inner)
                else:
                    i += 1
            elif char == "\\" and i + 1 < n:
                i += 2
            elif char == "'":
                in_single = True
                i += 1
            elif char == '"':
                in_double = True
                i += 1
            elif char == "$" and i + 1 < n and text[i + 1] == "(":
                inner, i = TestMatrixRow0.shell_balanced_inner(
                    text, i + 2)
                spans.append(inner)
            else:
                i += 1
        return spans

    @staticmethod
    def shell_balanced_inner(text, index):
        """`(inner_text, end_index)` for the paren span opened just
        before `index` (quote-aware; unclosed runs to end)."""
        depth = 1
        i, n = index, len(text)
        in_single = in_double = False
        while i < n:
            char = text[i]
            if in_single:
                if char == "'":
                    in_single = False
                i += 1
            elif in_double:
                if char == "\\" and i + 1 < n:
                    i += 2
                elif char == '"':
                    in_double = False
                    i += 1
                else:
                    i += 1
            elif char == "\\" and i + 1 < n:
                i += 2
            elif char == "'":
                in_single = True
                i += 1
            elif char == '"':
                in_double = True
                i += 1
            elif char == "(":
                depth += 1
                i += 1
            elif char == ")":
                depth -= 1
                i += 1
                if depth == 0:
                    return text[index:i - 1], i
            else:
                i += 1
        return text[index:], n

    @staticmethod
    def shell_parse_pipeline(tokens, cursor, reachable, guaranteed, out,
                               event=None, ref=None, depth=0,
                               scopes=None, noexec=None, spans=None,
                               guarantees=None):
        """Parse [`!`...] command (`|` command)*. Every pipeline
        element runs when the pipeline runs (`!` flips only the
        static status -- probed). Returns `(status, dead)` where
        `dead` is local (IF the pipeline runs, a lone terminating
        command -- `exit`, an `{ exit; }` group, a provably-exiting
        `if` -- ends the parent flow), while pipeline elements run
        in subshells (probed: `exit | cat` continues -- and a
        piped mark dies with its element, so elements parse one
        depth deeper; a piped `set` latch dies with its element
        too, so each element of a real pipe starts from the
        parent latch)."""
        negated = False
        while cursor[0] < len(tokens):
            head = tokens[cursor[0]]
            if head[0] == "w" and not head[2] and head[1] == "!":
                cursor[0] += 1
                negated = not negated
            else:
                break
        parse = TestMatrixRow0.shell_parse_command
        mark = len(out) if scopes is not None else 0
        saved_noexec = noexec[0] if noexec is not None else None
        status, first_dead, _ = parse(
            tokens, cursor, reachable, guaranteed, out, event, ref,
            depth, scopes, noexec, spans, guarantees)
        first_end = len(scopes) if scopes is not None else 0
        single = True
        while cursor[0] < len(tokens):
            head = tokens[cursor[0]]
            if head[0] != "o" or head[1] != "|":
                break
            cursor[0] += 1
            single = False
            if noexec is not None:
                noexec[0] = saved_noexec  # subshells: latch dies
            status, _, _ = parse(
                tokens, cursor, reachable, guaranteed, out, event, ref,
                depth + 1, scopes, noexec, spans, guarantees)
            if noexec is not None:
                noexec[0] = saved_noexec
        if not single:
            if noexec is not None:
                noexec[0] = saved_noexec  # first element too
            if scopes is not None:
                # A real pipe ran: EVERY element (the first
                # included) ran in a subshell, so the first
                # element's yielded commands sit one deeper too.
                for pos in range(mark, first_end):
                    scopes[pos] += 1
        if negated:
            if status == "ok":
                status = "fail"
            elif status == "fail":
                status = "ok"
        return status, single and first_dead

    @staticmethod
    def shell_parse_command(tokens, cursor, reachable, guaranteed, out,
                              event=None, ref=None, depth=0,
                              scopes=None, noexec=None, spans=None,
                              guarantees=None):
        """Parse one command in command position. Returns
        `(status, dead, is_exit)` where `dead` is local (IF the
        command runs, it terminates the parent flow). Subshells
        parse one depth deeper (their body runs -- a `(command exec
        -- ...)` suite
        inside executes and is collected through the shared prefix
        routine like any yielded command; the subshell itself never
        ends the parent flow -- probed; a subshell `set` latch
        dies with it, and the body records a span start); `{
        ...; }` groups parse transparently (probed); `if` parses
        with static-condition branches (event tests decide per
        route when `event` is set); loops, function definitions,
        `[[...]]` (except a decidable event/ref comparison, which
        sets the status only -- the span still yields nothing),
        `((...))`, and array assignments yield nothing (unmodeled
        -- a miss, never a false accept), except `$(...)` contents
        anywhere (they execute -- probed); a `case` on `$GITHUB_REF`
        parses its arms (any other subject skips, as before).
        Anything else is a simple command (recorded when reachable
        and the noexec latch is off -- latched commands never
        execute, so they never yield; a reachable-and-guaranteed
        `set` flips the latch even under it). Mid-command
        keywords/closers/ braces are literal words, matching shell
        reserved-word recognition."""
        _T = TestMatrixRow0
        if cursor[0] >= len(tokens):
            return "unk", False, False
        head = tokens[cursor[0]]
        if head[0] == "nl" or _T.shell_is_closer(head):
            return "unk", False, False
        if head[0] == "o":
            if head[1] == "(":
                if _T.shell_next_is_open_paren(tokens, cursor[0]):
                    # Arithmetic `((...))`: no execution.
                    _T.shell_skip_double_paren(tokens, cursor)
                    return "unk", False, False
                if _T.shell_paren_is_array(tokens, cursor[0]):
                    # `x=(...)`: bare words are data; only
                    # `$(...)` contents execute (probed).
                    _T.shell_skip_array_span(
                        tokens, cursor, reachable, guaranteed, out,
                        event, ref, depth, scopes, noexec, spans,
                        guarantees)
                    return "unk", False, False
                cursor[0] += 1
                if spans is not None:
                    spans.append((len(out), depth + 1))
                saved_noexec = noexec[0] \
                    if noexec is not None else None
                status, _ = _T.shell_parse_list(
                    tokens, cursor, reachable, guaranteed, out, (")",),
                    event, ref, depth + 1, scopes, noexec, spans,
                    guarantees)
                if noexec is not None:
                    noexec[0] = saved_noexec  # scope exit restores
                _T.shell_consume_op(tokens, cursor, ")")
                return status, False, False
            if head[1] == "{":
                cursor[0] += 1
                status, dead = _T.shell_parse_list(
                    tokens, cursor, reachable, guaranteed, out, ("}",),
                    event, ref, depth, scopes, noexec, spans,
                    guarantees)
                _T.shell_consume_op(tokens, cursor, "}")
                return status, dead, False
            # Any other operator in command position holds no
            # command (the caller consumes the operator).
            return "unk", False, False
        word, quoted = head[1], head[2]
        if not quoted and word == "if":
            return _T.shell_parse_if(
                tokens, cursor, reachable, guaranteed, out, event, ref,
                depth, scopes, noexec, spans, guarantees)
        if not quoted and word in ("for", "while", "until", "select"):
            _T.shell_skip_do_block(tokens, cursor)
            return "unk", False, False
        if not quoted and word == "case":
            return _T.shell_parse_case(
                tokens, cursor, reachable, guaranteed, out, event, ref,
                depth, scopes, noexec, spans, guarantees)
        if not quoted and word == "function":
            _T.shell_skip_function(tokens, cursor)
            return "unk", False, False
        if not quoted and word == "[[":
            span = _T.shell_bracket_span_words(tokens, cursor[0])
            _T.shell_skip_bracket_span(tokens, cursor)
            if span is not None:
                if event is not None:
                    decided = _T.event_test_status(
                        ["[["] + [_T.shell_unquote_word(word)
                                 for word in span],
                        event, "dblbracket")
                    if decided is not None:
                        return decided, False, False
                decided = _T.ref_dblbracket_status(span, event, ref)
                if decided is not None:
                    return decided, False, False
            return "unk", False, False
        if not quoted and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", word) \
                and _T.shell_ahead_is_empty_parens(tokens, cursor[0]):
            # Function definition `name() body`: the body runs only
            # when called (probed: defined-only never runs).
            cursor[0] += 3
            _T.shell_skip_function_body(tokens, cursor)
            return "unk", False, False
        pairs = []
        while cursor[0] < len(tokens):
            tok = tokens[cursor[0]]
            if tok[0] == "nl":
                break
            if tok[0] == "o":
                if tok[1] == "{" or tok[1] == "}":
                    pairs.append((tok[1], False))
                    cursor[0] += 1
                    continue
                break
            pairs.append((tok[1], tok[2]))
            cursor[0] += 1
        if not pairs:
            return "unk", False, False
        if reachable and not (noexec is not None and noexec[0]):
            out.append(" ".join(word for word, _ in pairs))
            if scopes is not None:
                scopes.append(depth)
            if guarantees is not None:
                guarantees.append(guaranteed)
        if noexec is not None and reachable and guaranteed:
            delta = _T.shell_set_noexec_delta(pairs)
            if delta > 0:
                noexec[0] = True
            elif delta < 0:
                noexec[0] = False
        status, is_exit = _T.shell_command_status(pairs, event, ref)
        return status, is_exit, is_exit

    @staticmethod
    def shell_command_status(pairs, event=None, ref=None):
        """`(static status, is_exit)` of a simple command's
        `(word, quoted)` pairs. Leading env assignments and
        redirections (unquoted only) are skipped; every remaining
        redirection word is cut (same input shape as the
        collectors, whose commands arrive redirect-cut); the rest
        unquotes and runs through the ONE shared prefix routine
        (`peel_time_command` -- the same routine the invocation
        collectors use, so a `time`/`command`-wrapped termination
        and a `time`/`command`-wrapped suite can never disagree):
        an `exec`
        with an operand replaces the shell (probed, including a
        failed replacement -- a non-interactive shell exits), so
        it always ends the flow, while a prefix shape that never
        executes its operand (lookup/display, bare, unknown
        option) continues with unknown status. The peeled
        executable unquotes for the basename compare. `exit`
        always ends the flow; `[`/`test` event-name and ref
        comparisons decide per route when `event`/`ref` is set
        (agnostic otherwise; unknown refs stay unknown).
        """
        words = list(pairs)
        while words and not words[0][1] and re.match(
                r"^[A-Za-z_][A-Za-z0-9_]*=", words[0][0]):
            words.pop(0)
        while words and TestMatrixRow0.shell_is_redirect_word(
                words[0][0], words[0][1]):
            words.pop(0)
        if not words:
            # Pure assignment / bare redirect: succeeds.
            return "ok", False
        _T = TestMatrixRow0
        argv = [_T.shell_unquote_word(word) for word, quoted in words
               if not _T.shell_is_redirect_word(word, quoted)]
        peeled, replaced, _ = _T.peel_time_command(argv)
        if replaced:
            return "unk", True
        if peeled is None or not peeled:
            return "unk", False
        name = os.path.basename(peeled[0])
        if name == "exit":
            return "unk", True
        if name in ("[", "test") \
                and (event is not None or ref is not None):
            kind = "bracket" if name == "[" else "test"
            if event is not None:
                decided = _T.event_test_status(peeled, event, kind)
                if decided is not None:
                    return decided, False
            if ref is not None:
                decided = _T.ref_test_status(peeled, ref, kind)
                if decided is not None:
                    return decided, False
        if name in TestMatrixRow0.SHELL_STATIC_OK:
            return "ok", False
        if name in TestMatrixRow0.SHELL_STATIC_FAIL:
            return "fail", False
        return "unk", False

    # The route event variable: shell `GITHUB_EVENT_NAME`
    # comparisons evaluate against the route's event value (see
    # ROUTE_EVENTS); any other variable stays unknown.
    EVENT_VAR = "GITHUB_EVENT_NAME"

    @staticmethod
    def event_expansion_word(word):
        """True when the unquoted word is a bare
        `$GITHUB_EVENT_NAME` / `${GITHUB_EVENT_NAME}` expansion
        (defaults/transforms stay unknown -- only the exact event
        value is decidable)."""
        return word in ("$GITHUB_EVENT_NAME", "${GITHUB_EVENT_NAME}")

    @staticmethod
    def event_test_status(argv, event, kind):
        """`"ok"`/`"fail"` when the unquoted test argv is a
        decidable event-name string comparison against this
        route's `event` value, else None (may-analysis keeps the
        tail live). `kind` is `"bracket"` (`[` -- requires the
        closing `]`, POSIX `=`/`!=` only -- `==` stays unknown: a
        bash-only spelling the evaluator refuses to guess),
        `"test"` (same operators, no bracket), or `"dblbracket"`
        (the `[[` span words, `=`/`==`/`!=` -- bash-only anyway --
        with the glob guard: a literal side carrying pattern
        characters is a match, not a comparison, so it stays
        unknown). A single binary comparison with one event side
        and one plain-literal side decides (either operand order,
        leading `!` flips); anything else -- multi-tests, a
        second expansion, an unclosed bracket -- stays unknown."""
        words = list(argv[1:])
        if kind == "bracket":
            if not words or words[-1] != "]":
                return None
            words = words[:-1]
        negated = False
        while words and words[0] == "!":
            negated = not negated
            words = words[1:]
        if len(words) != 3:
            return None
        left, op, right = words
        if kind == "dblbracket":
            ops = ("=", "==", "!=")
        else:
            ops = ("=", "!=")
        if op not in ops:
            return None
        _T = TestMatrixRow0
        for maybe_event, maybe_literal in ((left, right),
                                           (right, left)):
            if not _T.event_expansion_word(maybe_event):
                continue
            if "$" in maybe_literal:
                return None  # not a plain literal: undecidable
            if kind == "dblbracket" and any(
                    char in maybe_literal for char in "*?[\\"):
                return None  # pattern match, not a comparison
            matched = (maybe_literal == event)
            if op == "!=":
                matched = not matched
            if negated:
                matched = not matched
            return "ok" if matched else "fail"
        return None

    # The route ref variable: shell `GITHUB_REF` comparisons
    # evaluate against the route's known ref (see ROUTE_REFS); any
    # other variable stays unknown.
    REF_VAR = "GITHUB_REF"

    @staticmethod
    def ref_expansion_word(word):
        """True when the unquoted word is a bare `$GITHUB_REF` /
        `${GITHUB_REF}` expansion (defaults/transforms stay unknown
        -- only the exact ref value is decidable)."""
        return word in ("$GITHUB_REF", "${GITHUB_REF}")

    @staticmethod
    def route_ref_matches_literal(ref, literal):
        """True/False when the route's known ref decides equality
        with the plain literal, else None (may-analysis keeps the
        tail live / the step disabled). `ref` is ROUTE_REFS[route]:
        an exact literal (the main route runs at `refs/heads/main`
        -- decides by comparison), the PR_MERGE_REF shape marker
        (the PR route runs at `refs/pull/<n>/merge` with an unknown
        n -- a literal that could spell a merge ref stays
        undecided, any other literal is decided unequal), or None
        (the push route's unknown branch ref, or route-agnostic --
        undecided)."""
        _T = TestMatrixRow0
        if ref is None:
            return None
        if ref is _T.PR_MERGE_REF:
            if _T.PR_MERGE_REF_RE.match(literal):
                return None  # could be this run's merge ref
            return False  # no merge ref spells this literal
        return literal == ref

    @staticmethod
    def ref_test_status(argv, ref, kind):
        """`"ok"`/`"fail"` when the unquoted test argv is a
        decidable ref string comparison against this route's known
        `ref` (see `route_ref_matches_literal`), else None
        (may-analysis keeps the tail live). `kind` is `"bracket"`
        (`[` -- requires the closing `]`, POSIX `=`/`!=` only)
        or `"test"` (same operators, no bracket); `[[...]]`
        routes through `ref_dblbracket_status` (pattern-aware).
        Either operand order, leading `!` flips, one ref side
        plus one plain-literal side; anything else --
        multi-tests, a second expansion, an unclosed bracket,
        `==` in `[`, an unknown ref -- stays unknown. NOTE: `[`
        does LITERAL string comparison (probed -- no pattern
        matching), so a `*` there is an ordinary character: `[
        $REF = refs/heads/* ]` never equals a real ref and
        decides false, exactly like any other unequal literal."""
        words = list(argv[1:])
        if kind == "bracket":
            if not words or words[-1] != "]":
                return None
            words = words[:-1]
        negated = False
        while words and words[0] == "!":
            negated = not negated
            words = words[1:]
        if len(words) != 3:
            return None
        left, op, right = words
        if op not in ("=", "!="):
            return None
        _T = TestMatrixRow0
        for maybe_ref, maybe_literal in ((left, right),
                                        (right, left)):
            if not _T.ref_expansion_word(maybe_ref):
                continue
            if "$" in maybe_literal:
                return None  # not a plain literal: undecidable
            decided = _T.route_ref_matches_literal(ref, maybe_literal)
            if decided is None:
                return None
            matched = decided
            if op == "!=":
                matched = not matched
            if negated:
                matched = not matched
            return "ok" if matched else "fail"
        return None

    @staticmethod
    def ref_pattern_scan(raw):
        """`(chars, quoted)` of a RAW pattern word: quote-aware scan
        (`'...'`/`"..."` quoted, backslash-escaped chars quoted, all
        else bare -- probed: a quoted `*` is literal while an
        unquoted one is magic). One scanner shared by the form
        classifier and the full-glob matcher, so the two can never
        disagree on what is quoted."""
        chars = []
        quoted = []
        i, n = 0, len(raw)
        while i < n:
            char = raw[i]
            if char == "\\" and i + 1 < n:
                chars.append(raw[i + 1])
                quoted.append(True)
                i += 2
            elif char == "'":
                end = raw.find("'", i + 1)
                if end == -1:
                    end = n
                for inner in raw[i + 1:end]:
                    chars.append(inner)
                    quoted.append(True)
                i = end + 1 if end < n else n
            elif char == '"':
                i += 1
                while i < n and raw[i] != '"':
                    if raw[i] == "\\" and i + 1 < n:
                        chars.append(raw[i + 1])
                        quoted.append(True)
                        i += 2
                    else:
                        chars.append(raw[i])
                        quoted.append(True)
                        i += 1
                i += 1
            else:
                chars.append(char)
                quoted.append(False)
                i += 1
        return chars, quoted

    @staticmethod
    def ref_pattern_parts(raw):
        """`(magic, form, core)` of a RAW `[[`/`case` pattern word
        (quotes preserved): quote-aware scan (`'...'`/`"..."`
        quoted, backslash-escaped chars quoted, all else bare --
        probed: a quoted `*` is literal while an unquoted one is
        magic). `magic` is True when an UNQUOTED `*`/`?`/`[`
        occurs (the glob operators; an unmatched `]` and bare
        `@`/`!`/`+` are literal). `form`/`core` classify the
        MODELED shapes -- `("star", "")` (match-all `*`),
        `("prefix", core)` (single trailing `*`), `("suffix",
        core)` (single leading `*`) -- with `core` the unquoted
        literal; anything else magic (`?`, classes, infix and
        multi-` *`s, extglob) is `("unmodeled", "")`, and a
        magic-less word is `("literal", text)`."""
        chars, quoted = TestMatrixRow0.ref_pattern_scan(raw)
        magic_at = [pos for pos, char in enumerate(chars)
                    if not quoted[pos] and char in "*?["]
        if not magic_at:
            return (False, "literal", "".join(chars))
        stars = [pos for pos in magic_at if chars[pos] == "*"]
        if len(stars) != len(magic_at):
            return (True, "unmodeled", "")
        if len(stars) == 1:
            (pos,) = stars
            core = "".join(chars[:pos] + chars[pos + 1:])
            if len(chars) == 1:
                return (True, "star", "")
            if pos == len(chars) - 1:
                return (True, "prefix", core)
            if pos == 0:
                return (True, "suffix", core)
        return (True, "unmodeled", "")

    @staticmethod
    def ref_pattern_verdict(form, core, ref, is_push):
        """True/False when the modeled ref pattern decides against
        this route's known ref, else None (undecided).
        `("prefix", core)` decides by prefix fit, `("suffix",
        core)` by suffix fit: an EXACT ref compares directly; the
        PR merge-ref shape fits all/none/some members (`refs/pull/
        <n>/merge`, unknown n); the PUSH branch shape (`is_push` --
        every push ref starts with `refs/heads/`) fits prefixes
        at-or-above `refs/heads/`, leaves branch-specific
        prefixes undecided, and decides suffixes only for the
        empty core (any other suffix fits some branch)."""
        _T = TestMatrixRow0
        if ref is not None and ref is not _T.PR_MERGE_REF:
            if form == "prefix":
                return ref.startswith(core)
            return ref.endswith(core)
        if form == "prefix":
            if ref is _T.PR_MERGE_REF:
                return _T.ref_shape_startswith_verdict(
                    "merge", core)
            if is_push:
                return _T.ref_shape_startswith_verdict(
                    "branch", core)
            return None
        if ref is _T.PR_MERGE_REF:
            suffix = core
            merge = _T.REF_MERGE_SUFFIX
            if merge.endswith(suffix):
                return True
            if not suffix.endswith(merge):
                return False
            head = suffix[:-len(merge)]
            tail = head[len(head.rstrip("0123456789")):]
            rest = head[:len(head) - len(tail)]
            if tail != "" and _T.REF_PULL_PREFIX.endswith(rest):
                return None  # some PR number fits: undecided
            return False
        if is_push:
            if core == "":
                return True
            return None  # some branch fits: undecided
        return None

    @staticmethod
    def ref_infix_star_parts(raw):
        """`(left, right)` literal cores of a single-infix-`*` glob
        (`left*right`, both nonempty -- quote-aware: quoted chars
        are literal), or None when the raw word is not one (any
        `$`, any unquoted `?`/`[`/`]`/`(`/`)`, or anything but
        exactly one unquoted `*` strictly inside). The CI-used
        PR-only shape `refs/pull/*/merge` is one."""
        if "$" in raw:
            return None
        chars, quoted = TestMatrixRow0.ref_pattern_scan(raw)
        stars = [pos for pos, char in enumerate(chars)
                 if not quoted[pos] and char == "*"]
        if len(stars) != 1:
            return None
        (pos,) = stars
        if pos == 0 or pos == len(chars) - 1:
            return None
        if any(not quoted[other] and chars[other] in "?[]()"
               for other in range(len(chars))):
            return None
        core = "".join(chars)
        return core[:pos], core[pos + 1:]

    # POSIX character classes (C locale -- every ref under
    # test is ASCII, so no locale fold can move these) for
    # exact-ref glob evaluation, keyed by the `[[:name:]]`
    # spelling. The SET is probed support: bash matches all
    # fourteen below (`[[:alpha:]]` matches `m`, not `1`;
    # `[![:digit:]]` matches `m`; `[[:alpha:]_]` matches `_`)
    # and matches NOTHING for an unknown name (`[[:foo:]]`
    # matches neither `m` nor `:`), so unknown names stay
    # undecided. Membership spot-probed per class (upper/lower,
    # digit/xdigit, space/blank incl. tab, punct `-`, word `_`
    # outside alnum).
    REF_POSIX_CLASSES = {
        "alnum": "abcdefghijklmnopqrstuvwxyz"
                 "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "alpha": "abcdefghijklmnopqrstuvwxyz"
                 "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "ascii": "".join(chr(code) for code in range(0x80)),
        "blank": " \t",
        "cntrl": "".join(chr(code)
                         for code in list(range(0x20)) + [0x7f]),
        "digit": "0123456789",
        "graph": "".join(chr(code) for code in range(0x21, 0x7f)),
        "lower": "abcdefghijklmnopqrstuvwxyz",
        "print": "".join(chr(code) for code in range(0x20, 0x7f)),
        "punct": "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
        "space": " \t\n\v\f\r",
        "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "word": "abcdefghijklmnopqrstuvwxyz"
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_",
        "xdigit": "0123456789abcdefABCDEF",
    }

    @staticmethod
    def ref_class_to_regex(body):
        """The regex character class matching a glob `[...]`
        BODY (the text between the brackets), or None when the
        body is beyond faithful evaluation (a collating or
        equivalence element (`[.`/`[=`), an UNKNOWN POSIX class
        name, or a descending range -- each undecided, fail
        closed). A leading `!` OR `^` negates (both probed
        negating under bash -- the stdlib glob matcher mistook
        `^` for a literal); a `-` is a range operator exactly
        between two literal neighbors (first/last `-`, one next
        to an expansion, and one next to another `-` are all
        literal); every other char -- a leading-`]` literal, a
        lone `[`, an unmatched `[:` -- is literal; KNOWN POSIX
        `[[:name:]]` spans expand per `REF_POSIX_CLASSES`."""
        _T = TestMatrixRow0
        negated = body[:1] in ("!", "^")
        core = body[1:] if negated else body
        if "[." in core or "[=" in core:
            return None
        parts = []  # ("lit", char) or ("exp", char) members
        pos = 0
        while pos < len(core):
            match = re.match(r"\[:([A-Za-z]+):\]", core[pos:])
            if match is not None:
                name = match.group(1)
                if name not in _T.REF_POSIX_CLASSES:
                    return None
                parts.extend(("exp", char)
                             for char in _T.REF_POSIX_CLASSES[name])
                pos += match.end()
            else:
                parts.append(("lit", core[pos]))
                pos += 1
        out = ["[^" if negated else "["]
        total = len(parts)
        for index, (kind, char) in enumerate(parts):
            if char == "-" and kind == "lit" and 0 < index < total - 1 \
                    and parts[index - 1] != ("lit", "-") \
                    and parts[index + 1] != ("lit", "-") \
                    and parts[index - 1][0] == "lit" \
                    and parts[index + 1][0] == "lit":
                low, high = parts[index - 1][1], parts[index + 1][1]
                if ord(low) > ord(high):
                    return None  # descending range: undecided
                out.append("-")
            else:
                out.append(re.escape(char))
        out.append("]")
        return "".join(out)

    @staticmethod
    def ref_glob_match_exact(raw, ref):
        """True/False when the RAW glob pattern matches (or not) the
        EXACT known ref string, else None (a dynamic pattern (any
        `$`), extglob (unquoted parens outside classes -- the arm
        parser splits `|` regardless, so an extglob shape never
        evaluates), a quoted char inside a class, or a class body
        beyond faithful evaluation (see `ref_class_to_regex`) --
        each undecided, fail closed). Quote-aware full glob
        semantics compiled to an exact matcher (no stdlib glob
        library: those mistranslate POSIX classes AND `^`
        negation -- both probed above): quoted/escaped chars are
        literal; unquoted `*`/`?` are glob operators; unquoted
        `[...]` classes evaluate per `ref_class_to_regex`; an
        UNCLOSED unquoted `[` is literal (the shell rule). Serves
        exact-ref routes only (shape routes keep the symbolic
        verdicts)."""
        if "$" in raw:
            return None
        _T = TestMatrixRow0
        chars, quoted = _T.ref_pattern_scan(raw)
        total = len(chars)
        out = []
        pos = 0
        while pos < total:
            char = chars[pos]
            if quoted[pos]:
                out.append(re.escape(char))
                pos += 1
                continue
            if char == "(" or char == ")":
                return None  # extglob shape: undecided
            if char == "*":
                out.append(".*")
                pos += 1
                continue
            if char == "?":
                out.append(".")
                pos += 1
                continue
            if char != "[":
                out.append(re.escape(char))
                pos += 1
                continue
            # An unquoted `[`: a class iff an unquoted `]` closes
            # it past the class start (a `]` first -- after an
            # optional `!`/`^` -- is literal, the shell rule; a
            # `]` ending a `[.`/`[=`/`[:` span never closes).
            end = pos + 1
            if end < total and not quoted[end] \
                    and chars[end] in "!^":
                end += 1
            if end < total and not quoted[end] \
                    and chars[end] == "]":
                end += 1
            closed = False
            while end < total:
                if not quoted[end] and chars[end] == "[" \
                        and end + 1 < total \
                        and not quoted[end + 1] \
                        and chars[end + 1] in ".=:":
                    closer, span = chars[end + 1], end + 2
                    while span + 1 < total and not (
                            not quoted[span]
                            and not quoted[span + 1]
                            and chars[span] == closer
                            and chars[span + 1] == "]"):
                        span += 1
                    if span + 1 < total:
                        end = span + 2
                        continue
                    # No span closer: the `[` is literal.
                if not quoted[end] and chars[end] == "]":
                    closed = True
                    break
                end += 1
            if not closed:
                out.append(re.escape("["))  # unclosed: literal
                pos += 1
                continue
            if any(quoted[pos + 1:end]):
                return None  # quoted-in-class: undecided
            fragment = _T.ref_class_to_regex(
                "".join(chars[pos + 1:end]))
            if fragment is None:
                return None
            out.append(fragment)
            pos = end + 1
        try:
            return re.fullmatch("".join(out), ref,
                                flags=re.DOTALL) is not None
        except re.error:
            return None  # uncompilable: undecided, fail closed

    @staticmethod
    def ref_dblbracket_status(raw_span, event, ref):
        """`"ok"`/`"fail"` when the RAW `[[...]]` span words decide
        a `$GITHUB_REF` test against this route's known `ref`,
        else None (may-analysis keeps the tail live). Leading
        UNQUOTED `!`s strip (a quoted `!` is literal; the flip
        applies to DECIDED matches only -- firing ignores it). A
        three-word `$REF ==/=/!= literal` decides by equality
        (either operand order -- the quote-aware literal; a
        merge-ref-shaped literal on PR stays undecided, as
        before); `$REF ==/=/!= pattern` decides by the MODELED
        glob forms (`*`, `prefix*`, `*suffix` -- quote-aware: a
        quoted `*` is literal -- against the exact ref, the PR
        merge-ref shape, or the push branch shape, which
        (`event`, `ref`) identifies). `$REF =~ ...` (regex --
        never modeled, even dynamic) and any OTHER match
        against an UNMODELED pattern form (`?`, classes, infix
        or multi-` *`s, extglob, or a compound span testing $REF
        against a magic-carrying operand) FIRES (`"ok"`) on
        known-ref routes -- a gate asserting execution must fail
        closed (the suites cannot be proven to run), never pass
        -- and stays unknown on unknown-ref routes (push and
        route-agnostic scans keep may-analysis, except match-all
        `*`, which decides everywhere). A dynamic `==` operand
        (any `$`), a non-ref test, and `==`-in-`[` stay unknown,
        as before."""
        _T = TestMatrixRow0
        words = list(raw_span)
        negated = False
        while words and words[0] == "!":
            # An unquoted `!` word (a quoted one keeps its quote
            # chars in the raw text, so it never equals this).
            negated = not negated
            words = words[1:]
        if len(words) == 3:
            left, op, right = words
            if op in ("=", "==", "!=", "=~"):
                for maybe_ref, maybe_pat in ((left, right),
                                             (right, left)):
                    if _T.shell_unquote_word(maybe_ref) not in (
                            "$GITHUB_REF", "${GITHUB_REF}"):
                        continue
                    if op == "=~":
                        if ref is not None:
                            return "ok"  # fires (never modeled)
                        return None
                    if "$" in maybe_pat:
                        return None  # dynamic: undecidable
                    magic, form, core = _T.ref_pattern_parts(
                        maybe_pat)
                    if not magic:
                        decided = _T.route_ref_matches_literal(
                            ref, core)
                        if decided is None:
                            return None
                        matched = decided
                    elif form == "star":
                        matched = True
                    elif form == "unmodeled":
                        if ref is not None:
                            return "ok"  # fires (never passing)
                        return None
                    else:
                        matched = _T.ref_pattern_verdict(
                            form, core, ref,
                            event == "push" and ref is None)
                        if matched is None:
                            if ref is not None:
                                return "ok"  # fires on undecided
                            return None
                    if op == "!=":
                        matched = not matched
                    if negated:
                        matched = not matched
                    return "ok" if matched else "fail"
            return None
        # A compound span: fires on known-ref routes when it
        # tests $REF against a magic-carrying operand (an
        # unmodeled pattern gate, however nested -- regex fires
        # regardless of its operands); anything else stays
        # unknown.
        if ref is None:
            return None
        seen_ref = any(
            _T.shell_unquote_word(word) in (
                "$GITHUB_REF", "${GITHUB_REF}")
            for word in words)
        seen_op = any(
            word in ("=", "==", "!=", "=~") for word in words)
        if not seen_ref or not seen_op:
            return None
        if "=~" in words:
            return "ok"
        for word in words:
            if _T.shell_unquote_word(word) in (
                    "$GITHUB_REF", "${GITHUB_REF}"):
                continue
            if word in ("=", "==", "!=", "=~", "&&", "||", "!",
                        "(", ")"):
                continue
            if "$" in word:
                continue
            magic, _, _ = _T.ref_pattern_parts(word)
            if magic:
                return "ok"
        return None

    @staticmethod
    def shell_bracket_span_words(tokens, index):
        """RAW words (quotes preserved -- pattern analysis is
        quote-aware: a quoted `*` is literal) between the `[[` at
        `index` and its closing `]]` (None when unclosed --
        broken shell)."""
        words = []
        cursor = index + 1
        while cursor < len(tokens):
            tok = tokens[cursor]
            cursor += 1
            if tok[0] == "w" and not tok[2] and tok[1] == "]]":
                return words
            if tok[0] == "w":
                words.append(tok[1])
            elif tok[0] == "o":
                words.append(tok[1])
        return None

    @staticmethod
    def shell_is_redirect_word(word, quoted):
        """True when an unquoted word is a redirection (operator with
        its operand attached, or a bare operator)."""
        if quoted:
            return False
        return re.match(
            r"^(\d*)(>>|>|<<<|<<?-?|>&|<&|<>).*", word) is not None

    @staticmethod
    def shell_unquote_word(word):
        """Executable compare form: quote chars removed."""
        return word.replace("'", "").replace('"', "")

    @staticmethod
    def shell_next_is_open_paren(tokens, index):
        """True when another `(` follows the `(` at `index`
        (arithmetic `((...))`)."""
        return index + 1 < len(tokens) \
            and tokens[index + 1][0] == "o" \
            and tokens[index + 1][1] == "("

    @staticmethod
    def shell_paren_is_array(tokens, index):
        """True when the `(` at `index` opens an array assignment:
        attached to an unquoted `name=`/`name+=`/`name[sub]=` word
        (a detached `(` is a subshell, matching the shell)."""
        if index < 1 or not tokens[index][2]:
            return False
        prev = tokens[index - 1]
        return prev[0] == "w" and not prev[2] and re.match(
            r"^[A-Za-z_][A-Za-z0-9_]*(\[.*\])?\+?=$", prev[1]) \
            is not None

    @staticmethod
    def shell_ahead_is_empty_parens(tokens, index):
        """True when `(` + `)` (nothing between) follow the word at
        `index` (a function-definition header)."""
        return index + 2 < len(tokens) \
            and tokens[index + 1][0] == "o" \
            and tokens[index + 1][1] == "(" \
            and tokens[index + 2][0] == "o" \
            and tokens[index + 2][1] == ")"

    @staticmethod
    def shell_consume_op(tokens, cursor, op):
        """Consume the head operator when it is `op`."""
        if cursor[0] < len(tokens) \
                and tokens[cursor[0]][0] == "o" \
                and tokens[cursor[0]][1] == op:
            cursor[0] += 1
            return True
        return False

    @staticmethod
    def shell_consume_word(tokens, cursor, word):
        """Consume the head word when it is unquoted `word`."""
        if cursor[0] < len(tokens):
            head = tokens[cursor[0]]
            if head[0] == "w" and not head[2] and head[1] == word:
                cursor[0] += 1
                return True
        return False

    @staticmethod
    def heredoc_ops_in_line(line):
        """`(delimiter, strip_tabs)` for each heredoc operator on one shell
        line, in order (`<<DELIM` / `<<-DELIM`, whitespace allowed before
        the delimiter word); `<<<` herestrings excluded (no body lines).

        Quote-aware (an operator inside single/double quotes is text, not
        an operator) and comment-aware (an operator after an unquoted `#`
        is a comment). The delimiter word is unquoted for comparison
        (`<<'EOF'` ends at a bare `EOF` line); whether it was quoted only
        controls expansion, which never matters here -- body content never
        executes either way, so every body is skipped regardless. An EMPTY
        QUOTED word (`<<''`) IS an operator (bash reads its body through
        the first empty line -- probed); only a MISSING word is ignored
        (broken shell: bare `<<` is a syntax error -- probed)."""
        ops = []
        i, n = 0, len(line)
        in_single = in_double = False
        while i < n:
            char = line[i]
            if in_single:
                if char == "'":
                    in_single = False
                i += 1
            elif in_double:
                if char == "\\":
                    i += 2
                elif char == '"':
                    in_double = False
                    i += 1
                else:
                    i += 1
            elif char == "\\":
                i += 2
            elif char == "'":
                in_single = True
                i += 1
            elif char == '"':
                in_double = True
                i += 1
            elif char == "#" and (i == 0 or line[i - 1] in " \t"):
                break  # rest of line is a comment
            elif char == "<" and i + 1 < n and line[i + 1] == "<":
                if i + 2 < n and line[i + 2] == "<":
                    i += 3  # herestring: no body lines
                    continue
                j = i + 2
                strip_tabs = False
                if j < n and line[j] == "-":
                    strip_tabs = True
                    j += 1
                while j < n and line[j] in " \t":
                    j += 1
                raw = []
                has_word = False
                while j < n:
                    word_char = line[j]
                    if word_char in " \t;|&()<>":
                        break
                    if not has_word and word_char == "#":
                        break  # comment, not a delimiter word
                    has_word = True
                    if word_char == "\\" and j + 1 < n:
                        raw.append(line[j + 1])
                        j += 2
                    elif word_char in "'\"":
                        quote = word_char
                        j += 1
                        while j < n and line[j] != quote:
                            raw.append(line[j])
                            j += 1
                        j += 1
                    else:
                        raw.append(word_char)
                        j += 1
                if has_word:
                    # The delimiter may be EMPTY (a consumed-but-empty
                    # quoted word: `<<''`); the stripper ends that body at
                    # the first empty line, matching bash (probed).
                    ops.append(("".join(raw), strip_tabs))
                i = j
            else:
                i += 1
        return ops

    @staticmethod
    def strip_heredoc_bodies(text):
        """Run text with heredoc BODIES removed (operator lines kept).

        A here-document body is DATA fed to a command's stdin -- it never
        executes -- so a funnel-looking line inside one (e.g. under
        `cat <<'EOF'`) must never count as an invocation. Bodies start on
        the line after the operator line and run through the delimiter
        line (consumed too); multiple operators on one line consume their
        bodies in order. `<<-` strips leading TABs (only tabs) before the
        delimiter comparison. The operator line itself stays code (its
        other commands still execute)."""
        out = []
        pending = []  # (delimiter, strip_tabs) in operator order
        for line in text.splitlines():
            if pending:
                delim, strip_tabs = pending[0]
                probe = line.lstrip("\t") if strip_tabs else line
                if probe == delim:
                    pending.pop(0)
                continue  # body or delimiter line: never code
            out.append(line)
            pending.extend(TestMatrixRow0.heredoc_ops_in_line(line))
        return "\n".join(out)

    @staticmethod
    def strip_redirections(command):
        """One shell command with redirections (operator + operand) removed.

        A `--in-container` that is a REDIRECTION OPERAND (e.g. `bash
        script.sh > --in-container`: the flag names the output FILE, the
        script receives ZERO arguments -- probed) must never count as an
        invocation argument, so redirection spans are cut before argv
        matching (the flag must be a REAL argument). Quote-aware (a `>`
        inside quotes is text, not an operator) and fd-aware (digits
        immediately before the operator are the fd, not argv -- while a
        digit word across whitespace stays an argument). Covers `> >> >|
        < << <<- <<< <& >& <>` with or without an fd prefix and with the
        operand attached or separate; heredoc delimiters and herestring
        content are operands too (bodies were already removed at the
        run-text level). Non-redirection text passes through byte-identical
        (quotes and escapes preserved for the shell lexer)."""
        out = []
        i, n = 0, len(command)
        in_single = in_double = False
        while i < n:
            char = command[i]
            if in_single:
                out.append(char)
                if char == "'":
                    in_single = False
                i += 1
            elif in_double:
                out.append(char)
                if char == "\\" and i + 1 < n:
                    out.append(command[i + 1])
                    i += 2
                elif char == '"':
                    in_double = False
                    i += 1
                else:
                    i += 1
            elif char == "\\" and i + 1 < n:
                out.append(char)
                out.append(command[i + 1])
                i += 2
            elif char == "'":
                out.append(char)
                in_single = True
                i += 1
            elif char == '"':
                out.append(char)
                in_double = True
                i += 1
            elif char == ">" or char == "<":
                # A redirection operator: drop an immediately-adjacent fd
                # digit run (a digit word across whitespace is argv, kept).
                if i > 0 and command[i - 1] in "0123456789":
                    while out and out[-1] in "0123456789":
                        out.pop()
                # Consume the (possibly multi-char) operator.
                if command.startswith("<<<", i):
                    i += 3
                elif command.startswith("<<-", i):
                    i += 3
                elif command.startswith("<<", i):
                    i += 2
                elif command.startswith(">>", i):
                    i += 2
                elif command.startswith(">|", i):
                    i += 2
                elif command.startswith(">&", i):
                    i += 2
                elif command.startswith("<&", i):
                    i += 2
                elif command.startswith("<>", i):
                    i += 2
                else:
                    i += 1
                # Skip the single operand word (quote-aware); a missing
                # operand (broken shell) drops just the operator.
                while i < n and command[i] in " \t":
                    i += 1
                while i < n:
                    word_char = command[i]
                    if word_char in " \t\n;|&()<>":
                        break
                    if word_char == "\\" and i + 1 < n:
                        i += 2
                    elif word_char in "'\"":
                        quote = word_char
                        i += 1
                        while i < n and command[i] != quote:
                            i += 1
                        i += 1
                    else:
                        i += 1
                out.append(" ")
            else:
                out.append(char)
                i += 1
        return "".join(out)

    @staticmethod
    def run_text_matches(run_text, matches, depth=0, event=None, ref=None):
        """True when some REACHABLE command of shell run text satisfies
        `matches(command, depth)`: backslash-newline continuations join
        (shell logical lines -- joining first also keeps a delimiter
        split across a continuation exact; the only casualty is a
        backslash immediately before a delimiter line, which
        over-consumes -- a miss, never a false accept), newlines
        after a trailing `&&`/`||` continue the same logical chain
        (skipped at parse time, quote-aware -- a quoted operator
        never continues), heredoc BODIES
        are removed (data -- never executed -- while the operator line
        itself stays code), `#` comments cut, and control-flow
        boundaries are preserved (commands behind `false &&`, past
        `true ||`, inside statically-dead `if` branches, or after an
        unconditional `exit`/`exec` in the same scope never yield).
        `depth` bounds `-c`
        command-string recursion (deeper nests miss, never match).
        `event` is the route event value for per-route reachability
        (event-name tests decide per route, agnostic when None);
        `ref` is the route's known ref (ref tests decide per route,
        unknown when None). This is the ONE execution pipeline
        every CI-side invocation check (funnel, HLint, storage)
        shares."""
        if depth > TestMatrixRow0.FUNNEL_MAX_C_NESTING:
            return False
        code = re.sub(r"\\\n", "", run_text)
        code = TestMatrixRow0.strip_heredoc_bodies(code)
        for command in TestMatrixRow0.reachable_shell_commands(
                TestMatrixRow0.strip_shell_comments(code), event, ref):
            if matches(command, depth):
                return True
        return False

    @staticmethod
    def run_text_commands_with_depths(run_text, event=None, ref=None):
        """`[(command, depth), ...]` of shell run text through the
        same preprocessing as `run_text_matches` (continuation
        join, heredoc bodies removed, comments cut) with each
        reachable command's subshell nesting (see
        `reachable_shell_commands_with_depths`). Serves the
        launch collector (the only consumer needing shell
        provenance); every invocation check keeps the plain
        `run_text_matches` pipeline."""
        code = re.sub(r"\\\n", "", run_text)
        code = TestMatrixRow0.strip_heredoc_bodies(code)
        return TestMatrixRow0.reachable_shell_commands_with_depths(
            TestMatrixRow0.strip_shell_comments(code), event, ref)

    @staticmethod
    def run_text_commands_scoped(run_text, event=None, ref=None):
        """`([(command, depth, guaranteed)], [(index, depth)])` of
        shell run text through the same preprocessing as
        `run_text_matches` (continuation join, heredoc bodies
        removed, comments cut) with each reachable command's
        subshell nesting, whether it runs on every path, and the
        subshell-body span starts (see
        `reachable_shell_commands_scoped`). Serves the launch
        collector (per-path `readonly` state) and the
        sdist-rebuild cwd tracker (per-scope directory frames)."""
        code = re.sub(r"\\\n", "", run_text)
        code = TestMatrixRow0.strip_heredoc_bodies(code)
        return TestMatrixRow0.reachable_shell_commands_scoped(
            TestMatrixRow0.strip_shell_comments(code), event, ref)

    @staticmethod
    def run_text_invokes(run_text, script, arg_ok, depth=0, event=None, ref=None):
        """True when shell run text EXECUTES `script` (matched by
        basename, any directory prefix) with `arg_ok(argv[1:])`
        holding -- through the shared execution pipeline (heredoc
        bodies skipped, comments cut, reachability preserved,
        redirection operands cut, interpreter options modeled,
        route event and ref threaded to `-c` strings)."""
        return TestMatrixRow0.run_text_matches(
            run_text,
            lambda command, at: TestMatrixRow0.command_invokes(
                command, script, arg_ok, at, event, ref),
            depth, event, ref)

    @staticmethod
    def run_text_invokes_funnel(run_text, depth=0, event=None, ref=None):
        """True when shell run text EXECUTES the funnel point: the
        funnel script as an invoked executable with the flag as a
        REAL argument in its argv (redirection operands cut first --
        a flag naming an output file never counts)."""
        return TestMatrixRow0.run_text_invokes(
            run_text, TestMatrixRow0.FUNNEL_SCRIPT,
            TestMatrixRow0.funnel_arg_ok, depth, event, ref)

    @staticmethod
    def funnel_arg_ok(args):
        """The funnel flag reaches the script's argv."""
        return TestMatrixRow0.FUNNEL_ARG in args

    @staticmethod
    def peel_command_exec(argv):
        """`(remaining, replaced)`: the argv remaining after peeling
        leading `command`/`exec` prefixes, shared by the invocation
        collectors AND the reachability/termination model (one
        routine, so a `command`-wrapped suite and a
        `command`-wrapped termination can never disagree --
        `(command exec -- cabal test ...)` collects as the extra
        invocation it is, and `command exit 0` ends the flow).
        `remaining` is None when the shape never executes its
        operand; `replaced` reports an `exec` WITH an operand (the
        shell is replaced -- terminating -- even when the
        replacement later fails: a non-interactive shell exits on
        a failed `exec`, probed 127 with no tail).

        `command [-p] [--] cmd [args]` runs cmd (default-PATH
        lookup under `-p`; `--` ends option parsing, after which
        even a dash-word is the operand -- all probed executing
        under bash, sh, and busybox ash), and repeats/alternations
        recurse (`command command cmd`, `command exec cmd`,
        `exec command cmd` -- probed). `exec [-cl] [-a name] [--]`
        runs its operand replacing the shell (every option form
        probed executing, `-a` with an attached or separate name);
        a bare/redirect-only `exec` runs nothing and continues.
        The lookup/display options `-v`/`-V` (separate or
        clustered, with or without `-p`) never execute -- probed
        describing, not running, their operand. An unknown option
        errors in real shells (probed: `command: -x: invalid
        option` / `exec: -x: invalid option`, nothing runs, the
        shell continues), a bare `command` runs nothing, and a
        `VAR=value` word after `command`/`exec` is the COMMAND NAME
        (probed 127), never an assignment -- so env assignments
        peel ONLY before the first prefix (the callers strip
        those), never inside. Subshell wrappers unwrap in the
        PARSER (a subshell body parses like any list, so its
        yielded commands flow through this same routine); the
        routine itself never peels parens -- `(exit)` ends only
        the subshell (probed), so paren-peeling here would falsely
        kill the parent. Sibling builtins (`sudo`/`coproc`/
        `builtin`, `runuser`) stay unmodeled: a staged invocation
        smuggled exclusively through one of those shapes is a
        conservative miss here (documented with the suite-split
        gate), never a false accept. The `time` reserved word is
        NOT peeled here -- see `peel_time_command`, which layers
        it (command position only) above this routine at every
        call site, so collection and termination share it too."""
        argv = list(argv)
        replaced = False
        while argv:
            if argv[0] == "exec":
                rest = argv[1:]
                i = 0
                dashed = False
                while i < len(rest):
                    word = rest[i]
                    if word == "--":
                        dashed = True
                        i += 1
                        break
                    if word == "-a":
                        if i + 1 >= len(rest):
                            return None, replaced
                        i += 2
                        continue
                    if re.match(r"^-[cl]+$", word):
                        i += 1
                        continue
                    named = re.match(r"^-([cl]*a)(.*)$", word)
                    if named is not None:
                        if named.group(2) != "":
                            i += 1
                        else:
                            if i + 1 >= len(rest):
                                return None, replaced
                            i += 2
                        continue
                    break
                rest = rest[i:]
                if not rest:
                    # Bare/redirect-only `exec`: nothing to run.
                    return None, replaced
                if not dashed and rest[0].startswith("-") \
                        and rest[0] != "-":
                    return None, replaced  # unknown option: error
                argv = rest
                replaced = True
                continue
            if os.path.basename(argv[0]) != "command":
                break
            rest = argv[1:]
            i = 0
            dashed = False
            while i < len(rest):
                word = rest[i]
                if word == "--":
                    dashed = True
                    i += 1
                    break
                if re.match(r"^-[pVv]+$", word):
                    if "v" in word or "V" in word:
                        # Lookup/display: never executes.
                        return None, replaced
                    i += 1
                    continue
                break
            rest = rest[i:]
            if not rest:
                return None, replaced  # bare `command`
            if not dashed and rest[0].startswith("-") \
                    and rest[0] != "-":
                return None, replaced  # unknown option: error
            argv = rest
        return argv, replaced

    @staticmethod
    def peel_time_command(argv):
        """`(remaining, replaced, env)`: the argv remaining after
        peeling the `time` reserved-word prefix plus `command`/`exec`
        chains -- the ONE wrapper routine every invocation
        collector AND the reachability/termination model share (so
        a `time`-wrapped suite and a `time`-wrapped termination
        can never disagree). `remaining` is None when the shape
        never executes its operand; `replaced` reports an `exec`
        WITH an operand (terminating); `env` is the tuple of
        `VAR=value` words peeled after a reserved-word `time`
        (leading env peels in the callers, which prepend theirs).

        `time [-p] [--] pipeline` runs the pipeline (status- and
        termination-preserving -- probed under bash, sh, and
        busybox ash: `time false` fails, `time exit 0` ends the
        shell, `(time exit 0)` ends only the subshell); repeats
        (`time time cmd` -- probed) peel in turn. At most one
        `-p` then at most one `--` strip (probed bash order: a
        `-p` after `--`, or a second `-p`, is the COMMAND NAME, so
        it stays and misses downstream). Bare `time` / `time -p` /
        `time --` (nothing after the options) runs nothing (probed
        all three shells -- the exit code varies, so termination
        maps it to unknown, never success). Env assignments after
        the reserved word peel (still command position -- probed
        `time FOO=1 ...`); after `command`/`exec`, `time` is a
        COMMAND NAME (`command time ...` runs /usr/bin/time or
        fails -- probed: `command time FOO=1 ...` never reaches
        its operand), so it is NEVER peeled there -- only the
        reserved word in command position (before any
        `command`/`exec` prefix) peels."""
        argv = list(argv)
        env = []
        replaced = False
        while argv and argv[0] == "time":
            rest = argv[1:]
            if rest[:1] == ["-p"]:
                rest = rest[1:]
            if rest[:1] == ["--"]:
                rest = rest[1:]
            if not rest:
                return None, replaced, tuple(env)
            argv = rest
            while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=",
                                   argv[0]):
                env.append(argv.pop(0))
        argv, rep = TestMatrixRow0.peel_command_exec(argv)
        if rep:
            replaced = True
        if argv is None:
            return None, replaced, tuple(env)
        return argv, replaced, tuple(env)

    @staticmethod
    def command_invokes(command, script, arg_ok, depth=0, event=None, ref=None):
        """True when one shell command INVOKES `script` (matched by
        basename) with `arg_ok` holding on the arguments that reach
        its argv.

        The command's words (redirections cut first, then POSIX shell
        lexing; an unlexable command never counts) must run the
        script as their executable -- either directly
        (`scripts/check-funnel-cwd.sh ...`, matched by basename) or as
        the script operand of a `bash|sh|dash` invocation -- with a
        REAL argument satisfying `arg_ok` (a flag naming a
        redirection file never counts). Leading `VAR=value`
        environment assignments peel first, then the ONE shared
        prefix routine (`peel_time_command` -- the same routine the
        reachability model uses): the `time` reserved word and
        executing `command`/`exec` prefixes (incl. `exec --`
        chains, in any alternation -- probed) peel to the operand,
        while the `-v`/`-V` lookup/display forms, bare shapes,
        and unknown options never count. `-c` strings recurse with
        the route event and ref.
        Interpreter options are modeled: `-c` takes the next operand as
        the COMMAND STRING (matched recursively -- the string is shell
        code; attached `-cSTRING` and cluster `-euc` forms likewise) and
        the one after as $0, so `bash -c script.sh --in-container` never
        counts (the flag lands in $0; the script gets zero arguments);
        `-o` takes a value operand (tracked for `noexec`); `--` ends
        option parsing. STDIN MODE never counts: `-s`/`+s`, whether
        separate or inside a short-option cluster (`-es`, `-se`,
        `+es` alike -- all probed reading the program from stdin,
        with the apparent script path as $0), latch stdin mode, so a
        following operand is never a script invocation; `-c` still
        wins over `-s` in every order and combination (probed:
        `-cs`, `-sc`, `-s -c`, `-es -c` all run the string).
        SYNTAX-ONLY invocations never count either: `-n` (separate or
        in a cluster), `-o noexec`, and `--noexec` set the noexec
        latch (last-wins against `+n`/`+o noexec`; all probed --
        nothing executes, so neither a script operand nor a `-c`
        string under the latch is an invocation). `echo <tokens>`
        mentions, single-token quoted shapes, heredoc bodies (removed
        before splitting), and longer flags never match: they carry
        the words without invoking them."""
        try:
            argv = shlex.split(
                TestMatrixRow0.strip_redirections(command), posix=True)
        except ValueError:
            return False
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            argv.pop(0)
        argv, _, _ = TestMatrixRow0.peel_time_command(argv)
        if argv is None or not argv:
            return False
        if os.path.basename(argv[0]) not in TestMatrixRow0.FUNNEL_SHELLS:
            return os.path.basename(argv[0]) == script \
                and arg_ok(argv[1:])
        args = argv[1:]
        i = 0
        noexec = False
        stdin_mode = False
        while i < len(args):
            arg = args[i]
            if arg == "--":
                i += 1
                break
            if arg == "-c" or arg == "-s" or arg == "+s":
                if arg != "-c":
                    # Stdin mode latches (the program comes from
                    # stdin); a later `-c` still wins (probed).
                    stdin_mode = True
                    i += 1
                    continue
                if noexec \
                        or depth >= TestMatrixRow0.FUNNEL_MAX_C_NESTING:
                    return False
                if i + 1 >= len(args):
                    return False
                # The command string is shell code: heredoc bodies inside
                # it are data, comments cut, `-c` nests. Operands after
                # the string ($0 + positional params) never count
                # directly -- they are not the script's argv.
                return TestMatrixRow0.run_text_invokes(
                    args[i + 1], script, arg_ok, depth + 1, event, ref)
            if arg == "-o" or arg == "+o":
                # Option with a value operand; only `noexec` affects the
                # latch (last-wins: `-o` sets, `+o` clears).
                if i + 1 < len(args) and args[i + 1] == "noexec":
                    noexec = (arg == "-o")
                i += 2
                continue
            if arg in ("--init-file", "--rcfile"):
                i += 2  # bash long options with a value operand
                continue
            if arg == "--noexec":
                # Not a real bash long option (invalid -- probed), but
                # non-executing either way: never an invocation.
                return False
            if arg.startswith("-c") and len(arg) > 2:
                # Attached string: `-cSTRING`.
                if noexec \
                        or depth >= TestMatrixRow0.FUNNEL_MAX_C_NESTING:
                    return False
                return TestMatrixRow0.run_text_invokes(
                    arg[2:], script, arg_ok, depth + 1, event, ref)
            if re.match(r"^-[A-Za-z]+$", arg):
                if "n" in arg:
                    noexec = True
                at = arg.find("c")
                if at != -1:
                    # `c` inside a short-option cluster takes the command
                    # string: the cluster remainder, or the next operand
                    # when last (`-c` wins over `-s` inside the same
                    # cluster too -- probed).
                    if noexec \
                            or depth >= TestMatrixRow0.FUNNEL_MAX_C_NESTING:
                        return False
                    if at == len(arg) - 1:
                        if i + 1 >= len(args):
                            return False
                        string = args[i + 1]
                    else:
                        string = arg[at + 1:]
                    return TestMatrixRow0.run_text_invokes(
                        string, script, arg_ok, depth + 1, event, ref)
                if "s" in arg:
                    # Stdin-mode cluster (`-es`, `-se`, ...): the
                    # program comes from stdin (probed), so no
                    # following operand is a script invocation.
                    stdin_mode = True
                i += 1
                continue
            if re.match(r"^\+[A-Za-z]+$", arg):
                # `+` clusters: `n` clears the latch (last-wins); `c`
                # forms stay a miss (never recursed, never matched);
                # `s` latches stdin mode (probed for `+es`).
                if "n" in arg:
                    noexec = False
                if "s" in arg:
                    stdin_mode = True
                i += 1
                continue
            if arg.startswith("-") or arg.startswith("+"):
                # Any other option shape: no separate value operand.
                i += 1
                continue
            break
        if i >= len(args):
            return False
        if noexec or stdin_mode:
            return False
        return os.path.basename(args[i]) == script \
            and arg_ok(args[i + 1:])

    @staticmethod
    def funnel_command_invokes_funnel(command, depth=0, event=None, ref=None):
        """True when one shell command INVOKES the funnel execution
        point (the shared invocation matcher aimed at the funnel)."""
        return TestMatrixRow0.command_invokes(
            command, TestMatrixRow0.FUNNEL_SCRIPT,
            TestMatrixRow0.funnel_arg_ok, depth, event, ref)

    # HLint ratchet invocation shape: the hlint binary (matched by
    # basename -- the live step runs `/tmp/hlint-<ver>/hlint`) scanning
    # tree targets (non-flag operands; a bare `hlint` or a
    # `--version`-style probe carries none and never counts).
    HLINT_SCRIPT = "hlint"
    # Non-root storage invocation shape: `su` to the frozen `runner`
    # user (a missing user runs as root -- never counts) whose `-c`
    # command string runs `cabal test` over the storage suite.
    STORAGE_SU_USER = "runner"
    STORAGE_SUITE = "haskoki-storage-tests"

    @staticmethod
    def hlint_arg_ok(args):
        """A real HLint scan carries tree targets (non-flag
        operands)."""
        return any(not arg.startswith("-") for arg in args)

    @staticmethod
    def storage_cabal_arg_ok(args):
        """`cabal test` over the storage suite (any test flags)."""
        return len(args) >= 2 and args[0] == "test" \
            and TestMatrixRow0.STORAGE_SUITE in args[1:]

    @staticmethod
    def run_text_invokes_hlint(run_text, depth=0, event=None, ref=None):
        """True when shell run text EXECUTES the HLint ratchet: the
        hlint binary over tree targets (same execution pipeline and
        invocation rigor as the funnel check)."""
        return TestMatrixRow0.run_text_invokes(
            run_text, TestMatrixRow0.HLINT_SCRIPT,
            TestMatrixRow0.hlint_arg_ok, depth, event, ref)

    @staticmethod
    def run_text_invokes_storage(run_text, depth=0, event=None, ref=None):
        """True when shell run text EXECUTES the non-root storage
        suite: an `su` to the frozen user whose `-c` string runs
        `cabal test` over the storage suite (same reachability and
        pipeline rigor as the funnel check)."""
        return TestMatrixRow0.run_text_matches(
            run_text,
            lambda command, at: TestMatrixRow0.command_invokes_storage(
                command, at, event, ref),
            depth, event, ref)

    @staticmethod
    def command_invokes_storage(command, depth=0, event=None, ref=None):
        """True when one shell command is the non-root storage
        invocation: `su` (leading env assignments peeled, then the
        shared `time`/`command`/`exec` prefix routine, redirections
        cut) to
        the frozen `runner` user with a `-c`/`--command` string that
        runs `cabal test` over the storage suite. `su` options follow
        the live shape (user may precede options); unknown options
        fail closed. Launch-option/payload exactness lives in the
        suite-split launch pin only (this matcher keeps its agreed
        user+suite semantics)."""
        _T = TestMatrixRow0
        if depth > _T.FUNNEL_MAX_C_NESTING:
            return False
        try:
            argv = shlex.split(
                _T.strip_redirections(command), posix=True)
        except ValueError:
            return False
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            argv.pop(0)
        argv, _, _ = _T.peel_time_command(argv)
        if argv is None or not argv \
                or os.path.basename(argv[0]) != "su":
            return False
        parsed = _T.parse_su_command(argv[1:])
        if parsed is None:
            return False
        user, _, script, _ = parsed
        if user != _T.STORAGE_SU_USER:
            return False
        return _T.run_text_invokes(
            script, "cabal", _T.storage_cabal_arg_ok, depth + 1,
            event, ref)

    @staticmethod
    def parse_su_command(args):
        """`(user, shell, command, options)` of an `su` argument list
        (None when no `-c`/`--command` string is present or an
        option is unrecognized -- fail closed). The user is the first
        operand; options (which the live shape places AFTER the
        user) never count as the user. The shell is the
        `-s`/`--shell` value when present, else None (no shell flag
        -- the target user's default shell runs the string).
        `options` is the normalized EFFECTIVE extra launch words in
        argv order -- `login` (`-`/`-l`/`--login`: clears the
        environment except TERM, so the inherited GITHUB_WORKSPACE
        the frozen HOME setup expands is gone -- man su, grounded),
        `preserve-environment` (`-m`/`-p`/`--preserve-environment`:
        HOME is not set), `whitelist-environment=<value>`, and
        `arg:<word>` for surplus operands (passed to the shell past
        the user) -- so the launch pin compares the FULL option set
        against the frozen form (which carries none of these).
        Attached `-sVALUE`/`-cSTRING` shapes stay unrecognized
        (fail closed -- the frozen form spells them separate)."""
        user, shell, script = None, None, None
        options = []
        i, n = 0, len(args)
        while i < n:
            arg = args[i]
            if arg == "--":
                for operand in args[i + 1:]:
                    if user is None:
                        user = operand
                    else:
                        options.append("arg:" + operand)
                break
            if arg == "-c" or arg == "--command":
                if i + 1 >= n:
                    return None
                script = args[i + 1]
                i += 2
            elif arg.startswith("--command="):
                script = arg[len("--command="):]
                i += 1
            elif arg == "-s" or arg == "--shell":
                if i + 1 >= n:
                    return None
                shell = args[i + 1]
                i += 2
            elif arg.startswith("--shell="):
                shell = arg[len("--shell="):]
                i += 1
            elif arg in ("-", "-l", "--login"):
                options.append("login")
                i += 1
            elif arg in ("-m", "-p", "--preserve-environment"):
                options.append("preserve-environment")
                i += 1
            elif arg == "-w" or arg == "--whitelist-environment":
                if i + 1 >= n:
                    return None
                options.append(
                    "whitelist-environment=" + args[i + 1])
                i += 2
            elif arg.startswith("--whitelist-environment="):
                options.append(
                    "whitelist-environment="
                    + arg[len("--whitelist-environment="):])
                i += 1
            elif arg.startswith("-") and len(arg) > 1:
                return None  # unknown option: fail closed
            else:
                if user is None:
                    user = arg
                else:
                    options.append("arg:" + arg)
                i += 1
        if script is None:
            return None
        return user, shell, script, tuple(options)

    @staticmethod
    def cabal_targets_from_args(args):
        """`(targets, flags)` of a `cabal` argument list, or None when
        it is not a `cabal test` invocation: targets are the
        non-flag operands after `test` (words not starting with
        `-`; everything past a `--` separator counts as a target),
        flags the dash-words in order. All live suite invocations
        carry attached-value flags only, so no separate-value flag
        can hide a target. An execution-suppressing flag (see
        `cabal_flag_suppresses_execution`) refuses the invocation
        (None -- a plan, never a run -- so every consumer of this
        one shared routine, the local matrix check and the
        direct-run witness alike, withholds credit)."""
        if not args or args[0] != "test":
            return None
        targets, flags = [], []
        operands_only = False
        for word in args[1:]:
            if operands_only:
                targets.append(word)
            elif word == "--":
                operands_only = True
            elif word.startswith("-") and word != "-":
                flags.append(word)
            else:
                targets.append(word)
        if any(TestMatrixRow0.cabal_flag_suppresses_execution(flag)
               for flag in flags):
            return None
        return (targets, flags)

    @staticmethod
    def cabal_flag_suppresses_execution(flag):
        """True when the `cabal test` flag word suppresses or
        redirects execution (the invocation never runs the tree's
        suites, so it counts as no run through every consumer of
        the shared routine -- the local matrix check and the
        direct-run witness alike): `--dry-run` (bare, or
        `=`-attached -- the option takes no value, so an attached
        form errors and likewise runs nothing) and
        `--test-wrapper` (bare -- missing its FILE argument, so
        cabal errors -- or `=`-attached -- cabal hands the test
        executable to the wrapper, and `/bin/true` returns
        success without running it; a separate-value form lands
        in the targets instead and already fails the exact-target
        comparison, while its bare flag word matches here too),
        plus the project-tree redirectors `--builddir`,
        `--project-file`, and `--ignore-project` (bare or
        `=`-attached -- each re-points which tree or project file
        the suites run against, or drops the project
        configuration, so the tree's own suites are not what
        runs; if cabal rejects one post-verb instead, it errors
        and likewise runs nothing -- either way no run). All
        grounded in cabal's own option table (doctest's mirror
        spells `Option "dry-run" Nothing NoArgument ...`,
        `Option "test-wrapper" Nothing (Argument "FILE") "Run
        test through a wrapper."`, and the builddir/project-file/
        ignore-project entries -- `test-wrapper` long-only like
        `dry-run`, so no short form can smuggle it; only
        `ignore-project` carries a short (`-z`), matched exactly
        plus its single-dash clusters -- a `-z`-led short word
        either applies `-z` or errors, both non-runs).
        Deliberately NOT suppressing (blocking any of these would
        over-block): `-n` (no cabal spelling -- grounded same
        way), `--test-show-details` / `--test-log` /
        `--test-machine-log` / `--test-keep-tix-files`
        (verbosity/output -- the suites still run),
        `--test-option(s)` (extra argv for the test executables --
        parametrization, not suppression),
        `--test-fail-when-no-test-suites` / `--test-suite-timeout`
        (stricter, not suppressing), `--enable-tests` /
        `--enable-benchmarks` / `--flags` / `--jobs` (build
        configuration the frozen invocations themselves carry),
        and every other flag (an unrecognized flag errors in
        real cabal and likewise runs nothing -- a documented
        residual miss, not a denylisted shape)."""
        if flag == "--dry-run" or flag.startswith("--dry-run="):
            return True
        if flag == "--test-wrapper" \
                or flag.startswith("--test-wrapper="):
            return True
        if flag == "--builddir" or flag.startswith("--builddir="):
            return True
        if flag == "--project-file" \
                or flag.startswith("--project-file="):
            return True
        if flag == "--ignore-project" \
                or flag.startswith("--ignore-project="):
            return True
        return flag == "-z" or (
            flag.startswith("-z") and not flag.startswith("--"))

    # `docker run` options taking a separate value word (long names
    # without `--`; `--opt=value` attached forms never consume a
    # word). The live shapes use only --rm/--network/-v/-w/--user;
    # the rest covers realistic CI spellings so a legitimate flag
    # never breaks the image parse. Anything else dash-led is
    # boolean (consumes nothing) or unknown (fails the parse).
    DOCKER_RUN_VALUE_LONGS = frozenset({
        "volume", "workdir", "env", "user", "network", "name",
        "publish", "expose", "hostname", "add-host", "dns",
        "dns-search", "dns-option", "entrypoint", "env-file",
        "label", "mac-address", "ip", "ip6", "link",
        "link-local-ip", "memory", "cpus", "cpu-shares",
        "cpu-period", "cpu-quota", "cpu-rt-period",
        "cpu-rt-runtime", "cpus", "cpuset-cpus", "cpuset-mems",
        "cpu-count", "cpu-percent", "nano-cpus", "gpus", "device",
        "device-cgroup-rule", "device-read-bps",
        "device-read-iops", "device-write-bps",
        "device-write-iops", "cap-add", "cap-drop", "pid", "ipc",
        "uts", "userns", "restart", "runtime", "isolation",
        "security-opt", "storage-opt", "sysctl", "ulimit",
        "tmpfs", "mount", "shm-size", "cidfile", "cgroupns",
        "cgroup-parent", "log-driver", "log-opt", "platform",
        "pull", "detach-keys", "stop-signal", "stop-timeout",
        "health-cmd", "health-interval", "health-retries",
        "health-start-period", "health-startup-cmd",
        "health-startup-interval", "health-startup-retries",
        "health-startup-timeout", "health-timeout",
        "blkio-weight", "blkio-weight-device", "memory-swap",
        "memory-swappiness", "memory-reservation",
        "kernel-memory", "pids-limit", "oom-score-adj", "attach",
        "network-alias", "volumes-from",
    })
    DOCKER_RUN_BOOL_LONGS = frozenset({
        "rm", "tty", "interactive", "detach", "privileged",
        "read-only", "init", "sig-proxy", "oom-kill-disable",
        "no-healthcheck",
    })
    DOCKER_RUN_VALUE_SHORTS = frozenset("acehlmpuvw")
    DOCKER_RUN_BOOL_SHORTS = frozenset("ditP")
    TIMEOUT_DURATION_RE = re.compile(r"^\d+(\.\d+)?[smhd]?$")

    @staticmethod
    def strip_timeout_prefix(argv):
        """argv after a `timeout [OPTION] DURATION` prefix, or None
        when the shape is malformed (callers only call when the
        executable is `timeout`). Options: `-s`/`--signal` SIG and
        `-k`/`--kill-after` DUR (separate, `=`-attached, or
        short-attached words), `--preserve-status`, `--foreground`,
        `-v`/`--verbose`, and the `--` terminator; then the
        REQUIRED duration and the subcommand. Unknown options, a
        missing/malformed duration, or a missing subcommand fail
        closed (None -- real `timeout` errors and runs nothing)."""
        args = list(argv[1:])
        pos, total = 0, len(args)
        while pos < total:
            word = args[pos]
            if word == "--":
                pos += 1
                break
            if word in ("--preserve-status", "--foreground", "-v",
                        "--verbose"):
                pos += 1
                continue
            if word in ("-s", "--signal", "-k", "--kill-after"):
                pos += 2
                if pos > total:
                    return None
                continue
            if word.startswith("--signal=") \
                    or word.startswith("--kill-after="):
                pos += 1
                continue
            if re.match(r"^-[sk].", word):
                pos += 1  # short-attached -sSIG / -kDUR
                continue
            if word.startswith("-") and word != "-":
                return None  # unknown option: error
            break
        if pos >= total \
                or not TestMatrixRow0.TIMEOUT_DURATION_RE.match(
                    args[pos]):
            return None
        rest = args[pos + 1:]
        if not rest:
            return None
        return rest

    @staticmethod
    def strip_command_wrappers(argv):
        """argv after leading env assignments, the `time` reserved
        word, `command`/`exec` chains, and one `timeout DURATION`
        wrapper -- or None when a wrapper shape never executes or
        malforms. Wrappers reorder freely (`command timeout ...`,
        `time timeout ...` all strip); anything else (`sudo`,
        `echo`, ...) is the executable and stays."""
        argv = list(argv)
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=",
                               argv[0]):
            argv.pop(0)
        argv, _, _ = TestMatrixRow0.peel_time_command(argv)
        if argv is None or not argv:
            return None
        if os.path.basename(argv[0]) == "timeout":
            argv = TestMatrixRow0.strip_timeout_prefix(argv)
            if argv is None or not argv:
                return None
            argv, _, _ = TestMatrixRow0.peel_time_command(argv)
            if argv is None or not argv:
                return None
        return argv

    @staticmethod
    def strip_docker_time(argv):
        """argv after leading `time` words (`time [-p] [--]`, repeats
        peel in turn), or None when a bare `time` shape runs nothing.
        The docker-layer `time` peel: the container's `time` is
        /usr/bin/time (a real operand-executing binary -- docker CAN
        run it, and it runs its operand), so -- and ONLY so -- it
        strips here. Unlike the host-side peel, NO env assignments
        strip after it (/usr/bin/time would exec a `VAR=value` word
        literally and fail) and `time` after any other word never
        strips (it is the executable then)."""
        argv = list(argv)
        while argv and argv[0] == "time":
            rest = argv[1:]
            if rest[:1] == ["-p"]:
                rest = rest[1:]
            if rest[:1] == ["--"]:
                rest = rest[1:]
            if not rest:
                return None
            argv = rest
        return argv

    @staticmethod
    def strip_docker_wrappers(argv):
        """argv after the operand-executing WRAPPER BINARIES docker
        can actually run -- `time` words (/usr/bin/time runs its
        operand) and one `timeout DURATION` wrapper (/usr/bin/timeout
        runs its operand) -- or None when a wrapper shape never
        executes. Pure-shell builtins (`exec`, `command`) NEVER
        strip here: docker execs argv[0] DIRECTLY, and no
        `exec`/`command` binary exists to run, so `--entrypoint=exec
        IMAGE cabal test all` attempts to launch `exec` and never
        reaches Cabal. Leading `VAR=value` words NEVER strip either
        (docker execs them literally -- they are not assignments at
        the docker layer). Shell parsing applies ONLY to strings a
        shell actually interprets (the OUTER host command -- stripped
        before docker parsing -- and genuine `-c` payloads, which
        this collector never credits); the docker-resolved argv is
        inspected directly."""
        argv = TestMatrixRow0.strip_docker_time(argv)
        if argv is None or not argv:
            return None
        if os.path.basename(argv[0]) == "timeout":
            argv = TestMatrixRow0.strip_timeout_prefix(argv)
            if argv is None or not argv:
                return None
            argv = TestMatrixRow0.strip_docker_time(argv)
            if argv is None or not argv:
                return None
        return argv

    @staticmethod
    def parse_docker_run(run_args):
        """`(image, command, entrypoint)` of `docker run` argument
        words (the words after `run`), or None when they do not
        parse. Run options (value-taking longs/shorts with
        separate or attached values, boolean flags, `--`
        terminator) are skipped; the first non-option operand is
        the IMAGE and the rest is the container COMMAND (possibly
        empty -- a bare `docker run IMG` runs the image default,
        never Cabal). The EFFECTIVE entrypoint resolves here: the
        last `--entrypoint` value (separate or `=`-attached --
        docker's only entrypoint spellings, last-wins -- probed;
        an EMPTY value resets to the image default, so it counts
        as absent -- probed), else None (the image default --
        unknown, so the command's own argv[0] stays the
        executable, as before). The container executes
        <entrypoint> + <argv-after-image> (probed -- an
        `--entrypoint /bin/echo` override runs echo, never the
        command's first word). Unknown options, a missing image,
        or a dash-led image fail closed (None -- real `docker`
        errors and runs nothing, as does a bool long with
        `=value`)."""
        _T = TestMatrixRow0
        args = list(run_args)
        entrypoint = None
        pos, total = 0, len(args)
        while pos < total:
            word = args[pos]
            if word == "--":
                pos += 1
                break
            if word.startswith("--"):
                name, eq, value = word[2:].partition("=")
                if name in _T.DOCKER_RUN_VALUE_LONGS:
                    if name == "entrypoint":
                        if eq:
                            entrypoint = value
                        elif pos + 1 < total:
                            entrypoint = args[pos + 1]
                        # else: missing value -- the pos += 2 below
                        # overshoots and the missing image fails
                    pos += 1 if eq else 2
                    continue
                if name in _T.DOCKER_RUN_BOOL_LONGS:
                    if eq:
                        return None  # bool with =value: error
                    pos += 1
                    continue
                return None  # unknown option: error
            if word.startswith("-") and len(word) > 1:
                slot = 1
                while slot < len(word):
                    letter = word[slot]
                    if letter in _T.DOCKER_RUN_VALUE_SHORTS:
                        if slot == len(word) - 1:
                            pos += 1  # separate value word
                            if pos >= total:
                                return None
                        # else attached: the rest is the value
                        break
                    if letter not in _T.DOCKER_RUN_BOOL_SHORTS:
                        return None  # unknown option: error
                    slot += 1
                pos += 1
                continue
            break
        if pos >= total:
            return None  # no image
        if args[pos].startswith("-"):
            return None  # dash-led image: error
        if not entrypoint:
            entrypoint = None  # empty resets to the image default
        return args[pos], args[pos + 1:], entrypoint

    @staticmethod
    def docker_container_command(argv):
        """The EFFECTIVE container command argv of a `docker run`
        shell-command vector (the explicit `--entrypoint`, when
        present, PREPENDED to the argv after the image -- the
        container executes <entrypoint> + <argv-after-image>, so
        `--entrypoint /bin/echo IMAGE cabal test all` executes
        echo, never Cabal; with no override the argv after the
        image stands as before), or None when the vector is not a
        `docker run` invocation (or its run options do not parse).
        Wrappers strip first (leading env, `time`,
        `command`/`exec`, one `timeout` -- the live whole-suite
        line rides `timeout ... docker run ...`); the executable
        must then BE `docker` with `run` next (`sudo docker ...`,
        `echo docker ...`, `docker inspect ...` never qualify --
        an executable that merely mentions docker runs no
        container)."""
        argv = TestMatrixRow0.strip_command_wrappers(argv)
        if argv is None or len(argv) < 2 \
                or os.path.basename(argv[0]) != "docker" \
                or argv[1] != "run":
            return None
        parsed = TestMatrixRow0.parse_docker_run(argv[2:])
        if parsed is None:
            return None
        _, cmd, entrypoint = parsed
        if entrypoint is not None:
            return [entrypoint] + cmd
        return cmd

    @staticmethod
    def cabal_executable_targets(cmd):
        """`[(targets, flags)]` (zero or one) of a command argv that
        must BE a `cabal test` invocation: wrappers strip (same
        rigor as everywhere -- leading env, `time`,
        `command`/`exec`, one `timeout`), then Cabal must be the
        EXECUTABLE (basename `cabal`; `echo`, `sh`, `sudo`, ...
        never count, so `echo cabal test all` and `sh -c 'cabal
        test all'` contribute nothing), then the `test` arguments
        parse exact-token (`alligator` never equals `all`)."""
        argv = TestMatrixRow0.strip_command_wrappers(cmd)
        if argv is None or not argv \
                or os.path.basename(argv[0]) != "cabal":
            return []
        parsed = TestMatrixRow0.cabal_targets_from_args(argv[1:])
        return [parsed] if parsed is not None else []

    @staticmethod
    def docker_cabal_executable_targets(cmd):
        """`[(targets, flags)]` (zero or one) of a docker-resolved
        EFFECTIVE container command argv: docker execs argv[0]
        DIRECTLY, so -- after the docker-layer wrapper binaries
        ONLY (`time`, one `timeout`: real operand-executing
        binaries docker can run) -- Cabal must BE that executable
        (basename `cabal`). Shell builtins (`exec`, `command`)
        and `VAR=value` words NEVER strip here (docker cannot run
        them as a shell would -- `--entrypoint=exec IMAGE cabal
        test all` attempts to launch `exec`, never Cabal), and
        shell parsing applies only to strings a shell actually
        interprets (the outer host command, stripped before docker
        parsing -- never this argv). Then the `test` arguments
        parse exact-token (`alligator` never equals `all`)."""
        argv = TestMatrixRow0.strip_docker_wrappers(cmd)
        if argv is None or not argv \
                or os.path.basename(argv[0]) != "cabal":
            return []
        parsed = TestMatrixRow0.cabal_targets_from_args(argv[1:])
        return [parsed] if parsed is not None else []

    @staticmethod
    def cabal_test_targets_in_argv(argv):
        """`[(targets, flags)]` of every `cabal test` in ONE
        shell-command argv vector. Docker-routed vectors resolve
        the EFFECTIVE container command (an explicit
        `--entrypoint` prepended -- the override EXECUTES, so an
        echo entrypoint never yields Cabal) and inspect DOCKER'S
        resolved executable DIRECTLY (shell builtins/keywords
        have NO meaning there -- an `exec`/`command` executable
        or entrypoint never yields Cabal); non-docker vectors
        require Cabal to be the command's own executable (full
        host-side shell parsing). Either way the `test`
        arguments parse exact-token (`alligator` never equals
        `all`), and a `-c` string stays ONE element, never
        split. Serves the local whole-suite matrix check."""
        cmd = TestMatrixRow0.docker_container_command(argv)
        if cmd is not None:
            return TestMatrixRow0.docker_cabal_executable_targets(cmd)
        return TestMatrixRow0.cabal_executable_targets(argv)

    @staticmethod
    def cabal_test_targets_in_docker_args(args):
        """`[(targets, flags)]` (zero or one) of ONE docker-stub
        vector (the stub IS `docker`, so its argv starts at the
        subcommand): only `run` vectors parse (any other
        subcommand contributes nothing); the EFFECTIVE container
        command (an explicit `--entrypoint` prepended -- the
        override EXECUTES) is inspected at DOCKER'S resolved
        executable DIRECTLY (shell builtins have NO meaning
        there -- same rigor as the shell-vector helper). Serves
        the direct-run docker-argv witness."""
        if not args or args[0] != "run":
            return []
        parsed = TestMatrixRow0.parse_docker_run(args[1:])
        if parsed is None:
            return []
        _, cmd, entrypoint = parsed
        if entrypoint is not None:
            cmd = [entrypoint] + cmd
        return TestMatrixRow0.docker_cabal_executable_targets(cmd)

    @staticmethod
    def docker_argvs(log_text):
        """`[argv, ...]` vectors recorded by the direct-run docker
        stub (`T0ARGV <arg>` lines to each `T0ARGV-END`; every other
        line -- the joined `"$*"` lines -- ignored)."""
        vectors, current = [], []
        for line in log_text.splitlines():
            if line == "T0ARGV-END":
                vectors.append(current)
                current = []
            elif line.startswith("T0ARGV "):
                current.append(line[len("T0ARGV "):])
        return vectors

    @staticmethod
    def local_cabal_test_targets_in_text(shell_text):
        """`[(targets, flags)]` of every `cabal test` in EXECUTED
        shell commands of a whole script text, in order, through
        the shared argv helper: docker-routed vectors (the local
        whole-suite invocation rides `timeout ... docker run
        ...`) resolve the container command AFTER the image and
        require Cabal to be its EXECUTABLE, so `... IMAGE echo
        cabal test all ...` contributes nothing (`alligator` never
        equals `all` either way). Comments, heredoc bodies, and
        unreachable commands contribute nothing (same pipeline
        rigor as the CI-side checks), so a `cabal test all` that
        survives only in comments or `echo` text is not the
        invocation."""
        code = re.sub(r"\\\n", "", shell_text)
        code = TestMatrixRow0.strip_heredoc_bodies(code)
        found = []
        for command in TestMatrixRow0.reachable_shell_commands(
                TestMatrixRow0.strip_shell_comments(code)):
            try:
                argv = shlex.split(
                    TestMatrixRow0.strip_redirections(command),
                    posix=True)
            except ValueError:
                continue
            found.extend(
                TestMatrixRow0.cabal_test_targets_in_argv(argv))
        return found

    @staticmethod
    def cabal_test_targets_in_run(run_text, depth=0, event=None, ref=None):
        """`(targets, flags)` of every EXECUTED `cabal test`
        invocation in shell run text, in order -- direct `cabal`
        commands (the shared `time`/`command`/`exec` prefix
        routine, so a `time`/`command`-wrapped or subshell-wrapped
        suite counts as the extra invocation it is), `bash|sh|dash
        -c` command strings
        (recursed, with the noexec/stdin latches honored), and `su
        -c`/`--command` strings (any user -- execution is the
        question here, not privilege). Same
        invocation-structure rigor as the funnel check (heredoc
        bodies skipped, comments cut, reachability preserved,
        redirection operands cut, `echo` mentions and quoted
        non-execution shapes never matching), so comments,
        mentions, and strings contribute no invocation. `event`
        threads the route event value to reachability (a PR-only
        event gate kills the tail on the main route)."""
        found = []

        def record(args):
            parsed = TestMatrixRow0.cabal_targets_from_args(args)
            if parsed is not None:
                found.append(parsed)
            return False  # keep scanning: collect every invocation

        def collect(command, at):
            TestMatrixRow0.command_invokes(
                command, "cabal", record, at, event, ref)
            TestMatrixRow0.command_collect_cabal_targets(
                command, record, at, event, ref)
            return False

        TestMatrixRow0.run_text_matches(run_text, collect, depth,
                                        event, ref)
        return found

    @staticmethod
    def command_collect_cabal_targets(command, record, depth=0,
                                      event=None, ref=None):
        """Collect the `cabal test` invocations executed by one `su`
        command's `-c`/`--command` string (any target user --
        execution, not privilege, decides collection here; the
        shared prefix routine peels the `time` word and leading
        `command`/`exec` prefixes). Always False (collection runs
        through `record`)."""
        _T = TestMatrixRow0
        if depth > _T.FUNNEL_MAX_C_NESTING:
            return False
        try:
            argv = shlex.split(
                _T.strip_redirections(command), posix=True)
        except ValueError:
            return False
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            argv.pop(0)
        argv, _, _ = _T.peel_time_command(argv)
        if argv is None or not argv \
                or os.path.basename(argv[0]) != "su":
            return False
        parsed = _T.parse_su_command(argv[1:])
        if parsed is None:
            return False
        _, _, script, _ = parsed
        return _T.run_text_invokes(script, "cabal", record, depth + 1,
                                   event, ref)

    # The frozen non-root launch shape (brief Step 4): BOTH storage
    # invocations run as `runner` under `/bin/bash` with NO extra
    # launch words and the COMPLETE `-c` payload below (the exact
    # command text incl. the export-then-`&&` structure -- a
    # piped/subshelled/conditionalized/buried HOME setup is not the
    # frozen payload, since only the exact sequence sets HOME in
    # the shell that runs Cabal).
    STORAGE_SU_SHELL = "/bin/bash"
    STORAGE_C_PAYLOADS = (
        'export HOME="$GITHUB_WORKSPACE" && cabal test '
        "haskoki-storage-tests --test-show-details=direct",
        'export HOME="$GITHUB_WORKSPACE" && cabal test '
        "haskoki-storage-tests --flags=+usdt --test-show-details=direct",
    )

    @staticmethod
    def su_cabal_targets_in_run(run_text, depth=0, event=None, ref=None):
        """`(env, user, shell, options, script, targets, flags)` of
        every `cabal test` invocation executed inside an `su`
        `-c`/`--command` string in shell run text, in order -- the
        non-root LAUNCH shape, not just the suite: the EFFECTIVE
        launch environment (frozen: none -- any entry re-points
        the payload's environment), the launch user, the `-s`
        shell (None when no shell flag is present), the normalized
        effective extra launch words (frozen: none), the COMPLETE
        `-c` payload (stripped of surrounding whitespace; the gate
        compares it against the frozen command text), and the
        collected targets and flags. The effective environment
        folds the `su` line's own leading `VAR=value` words
        together with every `GITHUB_WORKSPACE=...` assignment an
        EARLIER command in the same run block persists into the
        shell the `su` line runs in (preceding entries first, in
        run order, then the line's own leading words -- a bare
        `GITHUB_WORKSPACE=...` line or an `export
        GITHUB_WORKSPACE=...` line anywhere before the `su` line,
        adjacent or after unrelated commands, re-points the HOME
        the payload exports). Direct `cabal` commands contribute
        nothing here (this collector pins the `su` launch; the
        plain collector covers direct invocations). Same pipeline
        rigor as every other check (heredoc bodies skipped,
        comments cut, reachability preserved, the shared prefix
        routine) -- and the preceding scan sees that same
        reachable stream WITH subshell depths and per-command
        guaranteed flags, so an unreachable override, an override
        in another step's run block (a separate scan), an override
        after the `su` line, a `readonly` mark scoped to a
        subshell, or a mark on only one reachable branch records
        nothing suppressing in the parent fold (a branch-scoped
        mark never stops a later `unset` -- the unset succeeds
        where the mark never ran)."""
        if depth > TestMatrixRow0.FUNNEL_MAX_C_NESTING:
            return []
        found = []
        commands, _ = TestMatrixRow0.run_text_commands_scoped(
            run_text, event, ref)
        for index, (command, _, _) in enumerate(commands):
            preceding = TestMatrixRow0.workspace_launch_entries(
                [text for text, _, _ in commands[:index]],
                [nested for _, nested, _ in commands[:index]],
                [sure for _, _, sure in commands[:index]])
            TestMatrixRow0.command_collect_su_cabal(
                command, found, depth, event, ref,
                preceding_env=tuple(preceding))
        return found

    # The only inherited variable the frozen storage payload
    # expands (`export HOME="$GITHUB_WORKSPACE"`): the only
    # preceding reassignment that re-points its HOME.
    LAUNCH_WORKSPACE_VAR = "GITHUB_WORKSPACE"
    # Recorded when the launching shell provably unsets
    # GITHUB_WORKSPACE (the frozen payload then exports an empty
    # HOME -- a removal, not a value).
    LAUNCH_WORKSPACE_UNSET = "GITHUB_WORKSPACE=<unset>"

    @staticmethod
    def workspace_launch_entries(preceding, depths=None,
                                   guarantees=None):
        """The folded effective `GITHUB_WORKSPACE` launch-env
        entries of the run-block commands PRECEDING one `su`
        line, in run order: every PERSISTENT write (`VAR=value`
        bare, `export VAR=value`, `readonly VAR=value`) the
        launching shell applies, and every effective `unset`
        (recorded as the UNSET marker) -- the frozen form
        carries none, so ANY entry mismatches it. `readonly`
        PERSISTS (probed bash): a bare `readonly VAR` marks the
        inherited value (no entry -- the value is unchanged),
        and every LATER write or `unset` FAILS while marked (no
        entry -- the shell errors and keeps the value); a
        `readonly VAR=value` both writes (recorded) and marks.
        Marks scope to the SHELL THAT EXECUTES THEM (probed):
        a `readonly` mark inside a `(...)` subshell, a command
        substitution, a pipeline element, or a backgrounded `&`
        element dies with that subshell and never latches the
        parent fold -- only same-shell (depth 0) marks persist,
        so a subshell mark followed by a parent `unset` records
        the removal (the unset succeeds); a `readonly
        VAR=value` in a subshell still records its write (the
        write is counted wherever it appears -- fail closed).
        Marks latch only where GUARANTEED (per-path readonly
        state -- probed): a mark on one reachable branch (an
        `if`-gated `readonly`) never ran on the other paths, so
        a later `unset` there SUCCEEDS and removes the variable
        (the payload exports an empty HOME) -- the fold records
        the removal, and the merged effective env at the `su`
        mismatches the frozen form. `depths` (parallel to
        `preceding`, None meaning all same-shell) carries the
        parser's subshell nesting; `guarantees` (parallel, None
        meaning all guaranteed) carries per-command guaranteed
        flags. An `unset` that is later re-exported still
        records (the restored value is unprovable -- fail
        closed). Anything else records nothing: other variables,
        value-less `export`/`readonly` marks alone, transient
        prefixes, function-mode (`-f`) and nameref-mode (`-n`)
        `unset` (probed no-ops on the plain variable), and
        invalid options (probed errors -- nothing applies).
        `declare` spellings and `env`-wrapped overrides stay
        unmodeled (a staged shape landing there extends the
        matcher -- the same documented miss class as the
        suite-split gate's sibling prefixes). Marks on EVERY
        branch (an `if`/`else` pair both marking) still record
        a later `unset` (each mark is conditional -- a
        fail-closed over-approximation: the unset provably fails
        there, but no single mark commands every path)."""
        _T = TestMatrixRow0
        entries = []
        readonly = False
        for pos, command in enumerate(preceding):
            subshell = depths is not None and pos < len(depths) \
                and depths[pos] > 0
            sure = guarantees is None or pos >= len(guarantees) \
                or guarantees[pos]
            kind, words, mark = \
                _T.workspace_env_effect_in_command(command)
            if readonly:
                continue  # later writes/unsets fail (probed)
            if kind == "write":
                entries.extend(words)
                if mark and not subshell and sure:
                    readonly = True
            elif kind == "unset":
                entries.append(_T.LAUNCH_WORKSPACE_UNSET)
        return entries

    @staticmethod
    def workspace_env_effect_in_command(command):
        """`(kind, words, mark)` -- the effect one simple command
        has on `GITHUB_WORKSPACE` in its shell (all probed bash):
        `("write", words, mark)` for a persistent write (a bare
        assignment-only command or an `export`/`readonly`
        builtin line, after the shared `time`/`command`/`exec`
        prefix routine, so wrapped spellings count too --
        `words` the `VAR=value` words, `mark` True when a
        `readonly` operand names the variable (bare or valued));
        `("unset", (), False)` for an effective variable-mode
        `unset` naming it; `("none", (), False)` for anything
        else (other variables, value-less marks alone,
        transient prefixes, function/nameref-mode or
        invalid-option `unset`, `readonly -f`, invalid `readonly`
        options -- each probed a no-op on the plain variable)."""
        _T = TestMatrixRow0
        var = _T.LAUNCH_WORKSPACE_VAR
        try:
            argv = shlex.split(
                _T.strip_redirections(command), posix=True)
        except ValueError:
            return ("none", (), False)
        if not argv:
            return ("none", (), False)
        if all(re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", word)
               for word in argv):
            return ("write", tuple(
                word for word in argv
                if re.match(r"^" + var + "=", word)), False)
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            argv.pop(0)
        argv, _, _ = _T.peel_time_command(argv)
        if argv is None or not argv:
            return ("none", (), False)
        if argv[0] == "export":
            return ("write", tuple(
                word for word in argv[1:]
                if re.match(r"^" + var + "=", word)), False)
        if argv[0] == "readonly":
            operands = list(argv[1:])
            letters = ""
            while operands and re.match(r"^-[A-Za-z]+$",
                                        operands[0]):
                letters += operands.pop(0)[1:]
            if operands and operands[0] == "--":
                operands.pop(0)
            elif operands and operands[0].startswith("-") \
                    and len(operands[0]) > 1:
                # A dashed non-cluster (`-5`) in option position:
                # invalid option, the whole command errors (probed
                # -- nothing applies).
                return ("none", (), False)
            # Past the option run everything is a NAME (a later
            # `-f` is just an invalid name -- probed var-mode):
            # invalid names error individually but never stop the
            # rest (probed), so only VAR operands matter here.
            if "f" in letters:
                return ("none", (), False)  # function mode
            if any(letter not in "paA" for letter in letters):
                return ("none", (), False)  # invalid: error
            valued = [word for word in operands
                      if re.match(r"^" + var + "=", word)]
            mark = any(word == var or re.match(
                r"^" + var + "=", word) for word in operands)
            return ("write", tuple(valued), mark)
        if argv[0] == "unset":
            operands = list(argv[1:])
            letters = ""
            while operands and operands[0].startswith("-") \
                    and len(operands[0]) > 1 \
                    and operands[0] != "--":
                word = operands.pop(0)
                if not re.match(r"^-[A-Za-z]+$", word):
                    return ("none", (), False)  # invalid: error
                letters += word[1:]
            if operands and operands[0] == "--":
                operands.pop(0)
            if any(letter not in "vfn" for letter in letters):
                return ("none", (), False)  # invalid: error
            if "f" in letters and "v" in letters:
                return ("none", (), False)  # both: error
            if "n" in letters:
                # Nameref mode: a no-op on the plain variable
                # (probed, with and without `-v` -- a nameref
                # VAR itself is unmodelable: `declare` is
                # unmodeled).
                return ("none", (), False)
            if "f" in letters:
                return ("none", (), False)  # function mode
            if var in operands:
                return ("unset", (), False)
            return ("none", (), False)
        return ("none", (), False)

    @staticmethod
    def command_collect_su_cabal(command, found, depth=0, event=None,
                                 ref=None, preceding_env=()):
        """Collect the `cabal test` invocations executed by one `su`
        command's `-c`/`--command` string together with their launch
        shape (effective env, user, shell, effective options,
        complete payload). Leading `VAR=value` words are part of
        the launch form (they reach the payload's environment -- a
        `GITHUB_WORKSPACE=/tmp` prefix re-points the HOME the
        frozen export sets), so they are RECORDED, not discarded;
        `preceding_env` (the folded effective writes/unsets
        earlier commands in the same run block apply -- computed
        by the run-level caller, which owns the command stream)
        folds in FIRST, since a separate override/removal line
        above the `su` line re-points (or empties) that same
        HOME. Always False (collection appends to `found`)."""
        _T = TestMatrixRow0
        if depth > _T.FUNNEL_MAX_C_NESTING:
            return False
        try:
            argv = shlex.split(
                _T.strip_redirections(command), posix=True)
        except ValueError:
            return False
        leading = []
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            leading.append(argv.pop(0))
        argv, _, timed_env = _T.peel_time_command(argv)
        if argv is None or not argv \
                or os.path.basename(argv[0]) != "su":
            return False
        parsed = _T.parse_su_command(argv[1:])
        if parsed is None:
            return False
        user, shell, script, options = parsed
        script = script.strip()
        launch_env = tuple(preceding_env) + tuple(leading) + timed_env

        def record(args):
            targets = _T.cabal_targets_from_args(args)
            if targets is not None:
                found.append(
                    (launch_env, user, shell, options, script)
                    + targets)
            return False  # keep scanning: collect every invocation

        return _T.run_text_invokes(
            script, "cabal", record, depth + 1, event, ref)

    def cabal_test_invocations_in_job(self, workflow_text, job, route):
        """`(targets, flags)` of every EXECUTED `cabal test`
        invocation in `job`'s ENABLED steps on `route`, in step and
        command order (a job that does not run on the route --
        disabled, or with unmet `needs:` -- yields nothing).
        Enabledness carries the same step-context evaluation as
        the funnel gate (prerequisite resolution included);
        shell reachability evaluates against the route's event
        value (a PR-only event gate removes the tail on the main
        route)."""
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        if not self.job_runs_on_route(workflow_text, job, route):
            return []
        triples = self.job_steps(workflow_text, job)
        steps = [(step_id, condition)
                 for _, condition, step_id in triples]
        invocations = []
        for pos, (run, condition, _) in enumerate(triples):
            if run is None:
                continue
            if self.step_condition_enabled(
                    condition, route, steps, pos):
                invocations.extend(
                    self.cabal_test_targets_in_run(run, event=event, ref=ref))
        return invocations

    def su_storage_invocations_in_job(self, workflow_text, job, route):
        """`(env, user, shell, options, script, targets, flags)` of
        every `cabal test` invocation executed inside an `su`
        `-c`/`--command` string in `job`'s ENABLED steps on
        `route`, in step and command order (a job that does not
        run on the route -- disabled, or with unmet `needs:` --
        yields nothing) -- the non-root LAUNCH shape behind the
        storage tuples. Same step-context enabledness as the
        plain collector, and the same per-route shell
        reachability."""
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        if not self.job_runs_on_route(workflow_text, job, route):
            return []
        triples = self.job_steps(workflow_text, job)
        steps = [(step_id, condition)
                 for _, condition, step_id in triples]
        invocations = []
        for pos, (run, condition, _) in enumerate(triples):
            if run is None:
                continue
            if self.step_condition_enabled(
                    condition, route, steps, pos):
                invocations.extend(
                    self.su_cabal_targets_in_run(run, event=event, ref=ref))
        return invocations

    def funnel_step_in_haskell_job(self, workflow_text, route):
        """True when an ENABLED haskell-job step ACTUALLY INVOKES the
        funnel execution point on `route` (`"pr"`/`"main"` for
        ci.yml's full-matrix routes, `"push"` for push-fast.yml's
        branch-push route): the job itself and some
        jobs.haskell.steps[*] step
        are enabled on the route (no condition, or a condition the
        per-route evaluator accepts -- statically-false steps never
        run, the planned skip term holds per the skip rule's
        semantics, and a `steps.<id>.outcome == 'success'`
        prerequisite holds only when its id resolves to an earlier
        same-job step that can succeed on the route), and that
        step's `run:` commands run the funnel script as their
        executable with --in-container among the arguments that
        actually reach its argv, in EXECUTED shell text
        (plan stage 6 lands the step as a haskell-job step: "the
        `check-funnel-cwd.sh --in-container` haskell-job step ADDED",
        mirrored in BOTH files). Backslash-newline continuations join
        before matching. A flag appearing only in comments -- a
        `#`-comment line, a commented-out run line, a trailing comment --
        does not count; neither does an `echo` mention, a line inside a
        heredoc body (data, never executed -- empty quoted delimiters
        included), a `bash -c` shape whose flag lands in $0 instead of
        the script's argv, a syntax-only (`-n`/noexec) interpreter
        invocation, a flag that is a redirection operand (naming a file
        instead of reaching argv), an unreachable command (behind
        `false &&`, past `true ||`, in a dead `if` branch, after
        `exit`), a stdin-mode (`-s` cluster) operand, a step the route
        disables, any other non-invocation shape, nor any step outside
        the haskell job."""
        if not self.workflow_admits_route(workflow_text, route):
            return False  # triggers exclude this route: unproven
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        if not self.step_condition_enabled(
                self.haskell_job_condition(workflow_text), route):
            return False
        triples = self.job_steps(workflow_text, "haskell")
        steps = [(step_id, condition)
                 for _, condition, step_id in triples]
        for pos, (run, condition, _) in enumerate(triples):
            if run is None:
                continue
            if self.step_condition_enabled(
                    condition, route, steps, pos) \
                    and self.run_text_invokes_funnel(
                        run, event=event, ref=ref):
                return True
        return False

    def hlint_invoked_in_haskell_job(self, workflow_text, route):
        """True when an ENABLED haskell-job step on `route` EXECUTES
        the HLint ratchet (the hlint binary over tree targets -- a
        mention, comment, probe, or disabled step never counts)."""
        if not self.workflow_admits_route(workflow_text, route):
            return False  # triggers exclude this route: unproven
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        if not self.step_condition_enabled(
                self.haskell_job_condition(workflow_text), route):
            return False
        triples = self.job_steps(workflow_text, "haskell")
        steps = [(step_id, condition)
                 for _, condition, step_id in triples]
        for pos, (run, condition, _) in enumerate(triples):
            if run is None:
                continue
            if self.step_condition_enabled(
                    condition, route, steps, pos) \
                    and self.run_text_invokes_hlint(
                        run, event=event, ref=ref):
                return True
        return False

    def storage_invoked_in_haskell_job(self, workflow_text, route):
        """True when an ENABLED haskell-job step on `route` EXECUTES
        the non-root storage suite (`su` to the frozen user running
        `cabal test` over the storage suite -- a mention, comment,
        root-shaped, or disabled step never counts)."""
        if not self.workflow_admits_route(workflow_text, route):
            return False  # triggers exclude this route: unproven
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        if not self.step_condition_enabled(
                self.haskell_job_condition(workflow_text), route):
            return False
        triples = self.job_steps(workflow_text, "haskell")
        steps = [(step_id, condition)
                 for _, condition, step_id in triples]
        for pos, (run, condition, _) in enumerate(triples):
            if run is None:
                continue
            if self.step_condition_enabled(
                    condition, route, steps, pos) \
                    and self.run_text_invokes_storage(
                        run, event=event, ref=ref):
                return True
        return False

    # Push-excluded executions (brief Step 4: CI-only exclusions
    # asserted ABSENT from push -- the executable subset of the
    # brief's PR-row set plus the matrix-consistent n/a rows): the
    # USDT bench + live drivers, the release-install driver (the CI
    # install execution -- the ci-install row), the KAT/fuzz lane
    # modes (the fast mode runs on push and never counts), the
    # demo host driver (demo never runs on push-fast), and the
    # unpacked-sdist extraction + rebuild+test (marked by the
    # verify dir) must never execute on push -- push carries only
    # the plain `cabal sdist`.
    USDT_BENCH_SCRIPT = "test-usdt-bench.sh"
    USDT_LIVE_SCRIPT = "test-usdt-live.sh"
    RELEASE_INSTALL_SCRIPT = "test-release-install.sh"
    PKCS11_LANE_SCRIPT = "ci-pkcs11-lane.sh"
    DEMO_IMAGE_SCRIPT = "test-demo-image.sh"
    SDIST_VERIFY_TOKEN = "sdist-verify"
    # Push-excluded JOB names (PR-only jobs per the spec coverage
    # map -- KAT/fuzz lanes, the KAT merge + data jobs, demo
    # build/shards/aggregation, the USDT matrix leg; no such job
    # may exist in push-fast.yml). `pkcs11-kat-merge` and
    # `fetch-data` are covered: the spec names both in the
    # full-CI KAT graph (the aggregator's informational set
    # {pkcs11-kat, pkcs11-fuzz, pkcs11-kat-merge, fetch-data},
    # where fetch-data only feeds KAT data) -- CI-only, so both
    # are ABSENT from push. `bundle` is deliberately NOT
    # name-excluded (a build-only bundle job is push-legitimate
    # -- its PR-only CONTENTS are command-excluded instead), and
    # the PR-full aggregator name is unstaged at stage 0 (its
    # owner-7 cell label holds it).
    EXCLUDED_PUSH_JOB_NAMES = frozenset({
        "haskell-usdt", "pkcs11-kat", "pkcs11-fuzz",
        "pkcs11-kat-merge", "fetch-data",
        "demo-image-build", "demo-image-shards", "demo-image",
    })

    @staticmethod
    def workflow_job_names(workflow_text):
        """Job names under the top-level `jobs:` key, in order (the
        real workflow shape: `jobs:` at column 0, job names at
        column 2 -- two-space keys elsewhere, like the `on:`/`env:`
        sections, are not jobs, so the scan starts at `jobs:` and
        stops at the next top-level key)."""
        names = []
        lines = workflow_text.splitlines()
        start = None
        for pos, line in enumerate(lines):
            if re.match(r"jobs:\s*(#.*)?$", line):
                start = pos
                break
        if start is None:
            return []
        for line in lines[start + 1:]:
            if line.strip() == "" or re.match(r"\s*#", line):
                continue
            if re.match(r"^\S", line):
                break
            keyed = re.match(r"  ([A-Za-z0-9_-]+):\s*(#.*)?$", line)
            if keyed is not None:
                names.append(keyed.group(1))
        return names

    @staticmethod
    def run_text_invokes_usdt_bench(run_text, depth=0, event=None, ref=None):
        """True when shell run text EXECUTES the USDT bench driver
        (any arguments -- any execution counts)."""
        return TestMatrixRow0.run_text_invokes(
            run_text, TestMatrixRow0.USDT_BENCH_SCRIPT,
            lambda args: True, depth, event, ref)

    @staticmethod
    def run_text_invokes_usdt_live(run_text, depth=0, event=None, ref=None):
        """True when shell run text EXECUTES the USDT live driver
        (any arguments -- any execution counts)."""
        return TestMatrixRow0.run_text_invokes(
            run_text, TestMatrixRow0.USDT_LIVE_SCRIPT,
            lambda args: True, depth, event, ref)

    # Tar-family binaries for the sdist extraction leg (the live
    # flow extracts with `tar`; the GNU/bsdtar spellings share the
    # flag grammar).
    SDIST_TAR_BINARIES = frozenset({"tar", "gtar", "bsdtar"})

    @staticmethod
    def tar_flag_word_extracts(word):
        """True when the tar flag word selects extract mode: the
        `--extract` long form, or a flag-shaped word carrying
        `x` -- a bare bundle (first-word-only, letters only --
        filenames never qualify) or a dashed cluster (whose
        leading letters count even when an attached `-f`/`-C`
        value follows, e.g. `-xffoo.tar.gz` -- probed GNU tar
        1.35)."""
        if word == "--extract":
            return True
        if word.startswith("--"):
            return False
        if word.startswith("-"):
            match = re.match(r"^-([A-Za-z]+)", word)
        else:
            match = re.match(r"^([A-Za-z]+)$", word)
        if match is None:
            return False
        return "x" in match.group(1)

    @staticmethod
    def command_extracts_sdist(command, depth=0):
        """True when one shell command EXTRACTS the sdist into the
        verify tree: a tar-family executable (after env-strip +
        the shared prefix peel -- `echo`/`printf` mentions never
        count) in EXTRACT mode (the first word or a later flag
        word selects `x` -- creation `czf` never qualifies)
        carrying the `sdist-verify` marker in its argv (the `-C`
        dir). Prep-only lines (`mkdir`, `rm`, `chown`) never
        satisfy this -- extraction is asserted, not just prep
        presence."""
        _T = TestMatrixRow0
        try:
            argv = shlex.split(
                _T.strip_redirections(command), posix=True)
        except ValueError:
            return False
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            argv.pop(0)
        argv, _, _ = _T.peel_time_command(argv)
        if argv is None or not argv:
            return False
        if os.path.basename(argv[0]) not in _T.SDIST_TAR_BINARIES:
            return False
        rest = argv[1:]
        if not rest:
            return False
        if not _T.tar_flag_word_extracts(rest[0]) and not any(
                _T.tar_flag_word_extracts(word) for word in rest[1:]
                if word.startswith("-")):
            return False
        return any(_T.SDIST_VERIFY_TOKEN in word for word in rest)

    @staticmethod
    def run_text_extracts_sdist(run_text, depth=0, event=None, ref=None):
        """True when shell run text EXECUTES the sdist extraction
        into the verify tree (same pipeline rigor as every other
        check -- comments, heredoc bodies, mentions, and
        unreachable commands never count)."""
        return TestMatrixRow0.run_text_matches(
            run_text, TestMatrixRow0.command_extracts_sdist,
            depth, event, ref)

    @staticmethod
    def tar_command_extract_dests(command):
        """The SET of `-C`/`--directory` destinations (normpath'd)
        one shell command extracts the sdist into: a tar-family
        executable (same peel as `command_extracts_sdist`) in
        EXTRACT mode, each destination spelling (separate `-C`
        / `--directory` (a trailing-`C` cluster takes its value
        separate too), attached `-C<dir>` (in-cluster included)
        / `--directory=<dir>`) kept only when ABSOLUTE and
        carrying the `sdist-verify` marker. A missing `-C`
        (extraction into an unknown cwd), a relative or
        marker-less destination, creation mode, and mentions
        contribute nothing -- an unbindable extraction never
        binds a rebuild to it."""
        return TestMatrixRow0.tar_command_extract_dests_and_archives(
            command)[0]

    @staticmethod
    def tar_command_extract_dests_and_archives(command):
        """`(dests, archives)`: the SET of `-C`/`--directory`
        destinations (normpath'd -- same rules as
        `tar_command_extract_dests`) plus the LIST of `-f` /
        `--file` ARCHIVE operands (in order) one shell command
        extracts the sdist from: a tar-family executable (same
        peel as `command_extracts_sdist`) in EXTRACT mode; each
        archive spelling (separate `-f` / `--file`,
        `--file=<arc>`, or a flag cluster whose first `f`
        consumes the rest of the word -- or the next word when
        last (probed GNU tar 1.35: `-xffoo` reads `foo`)).
        `-C` values skip (dests, never archives); member
        operands never qualify (only `-f` names the archive).
        Non-extract shapes contribute nothing on both sides."""
        _T = TestMatrixRow0
        try:
            argv = shlex.split(
                _T.strip_redirections(command), posix=True)
        except ValueError:
            return set(), []
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            argv.pop(0)
        argv, _, _ = _T.peel_time_command(argv)
        if argv is None or not argv:
            return set(), []
        if os.path.basename(argv[0]) not in _T.SDIST_TAR_BINARIES:
            return set(), []
        rest = argv[1:]
        if not rest:
            return set(), []
        if not _T.tar_flag_word_extracts(rest[0]) and not any(
                _T.tar_flag_word_extracts(word) for word in rest[1:]
                if word.startswith("-")):
            return set(), []
        dests = set()
        i, total = 0, len(rest)
        while i < total:
            word = rest[i]
            value = None
            if word == "--directory":
                if i + 1 < total:
                    value = rest[i + 1]
                i += 2
            elif word.startswith("--directory="):
                value = word.split("=", 1)[1]
                i += 1
            elif word == "-f" or word == "--file":
                i += 2  # the archive operand: never a dest
            elif re.match(r"^-[A-Za-z]*C$", word) is not None:
                if i + 1 < total:
                    value = rest[i + 1]
                i += 2
            elif word.startswith("--"):
                i += 1  # some other long option: not a dest
            else:
                attached = re.match(r"^-[A-Za-z]*C(.+)$", word)
                if attached is not None:
                    value = attached.group(1)
                i += 1
            if value is not None \
                    and _T.SDIST_VERIFY_TOKEN in value \
                    and os.path.isabs(value):
                dests.add(os.path.normpath(value))
        archives = []
        i = 0
        while i < total:
            word = rest[i]
            if word == "--directory":
                i += 2  # a dest: never an archive
                continue
            if word.startswith("--directory="):
                i += 1
                continue
            if word == "-f" or word == "--file":
                if i + 1 < total:
                    archives.append(rest[i + 1])
                i += 2
                continue
            if word.startswith("--file="):
                archives.append(word.split("=", 1)[1])
                i += 1
                continue
            if word.startswith("--"):
                i += 1  # some other long option
                continue
            if word.startswith("-"):
                cluster = re.match(r"^-([A-Za-z]+)(.*)$", word)
                if cluster is None:
                    i += 1
                    continue
                letters, tail = cluster.group(1), cluster.group(2)
            elif i == 0 and re.match(r"^[A-Za-z]+$",
                                     word) is not None:
                # The old-style bare bundle (first word only --
                # a bare word later is a member operand, never
                # flags -- mirroring the mode check, which
                # reads bare bundles first-word-only too).
                letters, tail = word, ""
            else:
                i += 1  # an operand (a member name, ...): never
                # an archive by itself
                continue
            # A flag cluster: the first `f`/`C` consumes the
            # rest of the word (or the next word when last);
            # any other letter carries no value.
            consumed_next = False
            for pos, letter in enumerate(letters):
                if letter != "f" and letter != "C":
                    continue
                rest_of_word = letters[pos + 1:] + tail
                if rest_of_word != "":
                    if letter == "f":
                        archives.append(rest_of_word)
                    # (a `-C` tail is the dest -- collected
                    # by the dest walk above, skipped here)
                elif i + 1 < total:
                    if letter == "f":
                        archives.append(rest[i + 1])
                    consumed_next = True
                break
            i += 2 if consumed_next else 1
        return dests, archives

    # Tar archive suffixes (longest first -- `.tar` last) for
    # the package-tree stem (see `sdist_archive_stem`).
    SDIST_ARCHIVE_SUFFIXES = (
        ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar.zst",
        ".tar")

    @staticmethod
    def sdist_archive_stem(path):
        """The package-tree name a tar archive proves populated:
        the basename minus its archive suffix. A `cabal sdist`
        `<pkg>-<ver>.tar.gz` carries the single top-level
        member `<pkg>-<ver>/` (the live flow's own invariant --
        it writes `cabal.project` into
        `dest/haskoki-$VER/` immediately after extracting
        `haskoki-$VER.tar.gz` there); a suffix-less basename
        reads whole (the name-match stays the link evidence)."""
        _T = TestMatrixRow0
        base = os.path.basename(path)
        lowered = base.lower()
        for suffix in _T.SDIST_ARCHIVE_SUFFIXES:
            if lowered.endswith(suffix):
                return base[:-len(suffix)]
        return base

    @staticmethod
    def tar_command_extract_pairs(command):
        """The SET of `(dest, stem)` package-tree pairs one shell
        command PROVES populated: each `-C`/`--directory`
        destination (absolute + marker-carrying, per
        `tar_command_extract_dests`) crossed with each `-f` /
        `--file` archive's stem (per `sdist_archive_stem`).
        The cross product over-approximates multi-`-C` /
        multi-`-f` flows (documented -- no live shape); the
        single-destination single-archive flow pairs exactly."""
        _T = TestMatrixRow0
        dests, archives = _T.tar_command_extract_dests_and_archives(
            command)
        return {(dest, _T.sdist_archive_stem(archive))
                for dest in dests for archive in archives}

    @staticmethod
    def run_text_tar_extract_dests(run_text, depth=0, event=None,
                                   ref=None):
        """The SET of verify-tree destinations shell run text
        EXTRACTS the sdist into (the union over its reachable
        extraction commands -- same pipeline as
        `run_text_extracts_sdist`, so comments, heredoc bodies,
        mentions, and unreachable commands contribute
        nothing)."""
        dests = set()

        def collect(command, at):
            dests.update(
                TestMatrixRow0.tar_command_extract_dests(command))
            return False

        TestMatrixRow0.run_text_matches(
            run_text, collect, depth, event, ref)
        return dests

    @staticmethod
    def run_text_tar_extract_pairs(run_text, depth=0, event=None,
                                   ref=None):
        """The SET of `(dest, stem)` package-tree pairs shell run
        text EXTRACTS the sdist into (the union over its
        reachable extraction commands -- same pipeline as
        `run_text_tar_extract_dests`, so comments, heredoc
        bodies, mentions, and unreachable commands contribute
        nothing)."""
        pairs = set()

        def collect(command, at):
            pairs.update(
                TestMatrixRow0.tar_command_extract_pairs(command))
            return False

        TestMatrixRow0.run_text_matches(
            run_text, collect, depth, event, ref)
        return pairs

    @staticmethod
    def docker_run_mounts_verify_tree(option_words):
        """True when `docker run` option words (before the image)
        mount the verify tree: a `-v`/`--volume`/`--mount` VALUE
        carrying the `sdist-verify` marker (separate, `=`-attached,
        short-attached, or bool-clustered spellings). The walk
        skips every other option with its value (same tables as
        the image parse), so a token-looking value of another
        option never qualifies -- only a real volume value does."""
        _T = TestMatrixRow0
        words = list(option_words)
        pos, total = 0, len(words)
        while pos < total:
            word = words[pos]
            if word == "--":
                return False  # terminator: no more options
            if word in ("-v", "--volume", "--mount"):
                pos += 1
                if pos < total \
                        and _T.SDIST_VERIFY_TOKEN in words[pos]:
                    return True
                pos += 1
                continue
            if word.startswith("--volume=") \
                    or word.startswith("--mount="):
                if _T.SDIST_VERIFY_TOKEN in word.split("=", 1)[1]:
                    return True
                pos += 1
                continue
            if word.startswith("--"):
                name, eq, _ = word[2:].partition("=")
                if name in _T.DOCKER_RUN_VALUE_LONGS and not eq:
                    pos += 2
                else:
                    pos += 1
                continue
            if word.startswith("-") and len(word) > 1:
                slot = 1
                while slot < len(word):
                    letter = word[slot]
                    if letter == "v":
                        if slot == len(word) - 1:
                            pos += 1
                            if pos < total \
                                    and _T.SDIST_VERIFY_TOKEN \
                                    in words[pos]:
                                return True
                        elif _T.SDIST_VERIFY_TOKEN \
                                in word[slot + 1:]:
                            return True
                        break
                    if letter in _T.DOCKER_RUN_VALUE_SHORTS:
                        if slot == len(word) - 1:
                            pos += 1  # its value: the next word
                        break
                    if letter not in _T.DOCKER_RUN_BOOL_SHORTS:
                        break
                    slot += 1
                pos += 1
                continue
            pos += 1  # operand-ish: cannot happen pre-image; skip
        return False

    @staticmethod
    def docker_run_workdir_and_verify_targets(option_words,
                                               pairs=None):
        """`(workdir, targets)`: the EFFECTIVE workdir (the last
        `-w`/`--workdir` value -- separate, `=`-attached, or
        short-attached -- which selects the directory Cabal
        builds and tests; None when absent) and the CONTAINER
        paths of the verify-tree mounts (a `-v`/`--volume` value
        whose HOST part carries the `sdist-verify` marker, or a
        `--mount` value whose source/src part does -- or, when
        `pairs` is given, whose HOST part IS the package tree a
        tar extraction proves populated instead (see
        `sdist_mount_host_bound`): the mounted tree IS the
        populated package tree). The walk skips
        every other option with its value (same tables as the
        image parse), so a token-looking value of another
        option never qualifies."""
        _T = TestMatrixRow0
        if pairs is None:
            volume_hit = _T.docker_volume_verify_target
            mount_hit = _T.docker_mount_verify_target
        else:
            volume_hit = lambda value: _T.docker_volume_bound_target(
                value, pairs)
            mount_hit = lambda value: _T.docker_mount_bound_target(
                value, pairs)
        hits = []
        workdir = None
        words = list(option_words)
        pos, total = 0, len(words)
        while pos < total:
            word = words[pos]
            if word == "--":
                break  # terminator: no more options
            if word in ("-w", "--workdir"):
                pos += 1
                workdir = words[pos] if pos < total else None
                pos += 1
                continue
            if word.startswith("--workdir="):
                workdir = word.split("=", 1)[1]
                pos += 1
                continue
            if word in ("-v", "--volume"):
                pos += 1
                if pos < total:
                    hit = volume_hit(words[pos])
                    if hit is not None:
                        hits.append(hit)
                pos += 1
                continue
            if word.startswith("--volume="):
                hit = volume_hit(word.split("=", 1)[1])
                if hit is not None:
                    hits.append(hit)
                pos += 1
                continue
            if word == "--mount":
                pos += 1
                if pos < total:
                    hit = mount_hit(words[pos])
                    if hit is not None:
                        hits.append(hit)
                pos += 1
                continue
            if word.startswith("--mount="):
                hit = mount_hit(word.split("=", 1)[1])
                if hit is not None:
                    hits.append(hit)
                pos += 1
                continue
            if word.startswith("--"):
                name, eq, _ = word[2:].partition("=")
                if name in _T.DOCKER_RUN_VALUE_LONGS and not eq:
                    pos += 2
                else:
                    pos += 1
                continue
            if word.startswith("-") and len(word) > 1:
                slot = 1
                advance = 1
                while slot < len(word):
                    letter = word[slot]
                    if letter == "w":
                        if slot == len(word) - 1:
                            if pos + 1 < total:
                                workdir = words[pos + 1]
                            else:
                                workdir = None
                            advance = 2
                        else:
                            workdir = word[slot + 1:]
                        break
                    if letter == "v":
                        if slot == len(word) - 1:
                            if pos + 1 < total:
                                hit = volume_hit(words[pos + 1])
                                if hit is not None:
                                    hits.append(hit)
                            advance = 2
                        else:
                            hit = volume_hit(word[slot + 1:])
                            if hit is not None:
                                hits.append(hit)
                        break
                    if letter in _T.DOCKER_RUN_VALUE_SHORTS:
                        if slot == len(word) - 1:
                            advance = 2  # its value: the next word
                        break
                    if letter not in _T.DOCKER_RUN_BOOL_SHORTS:
                        break
                    slot += 1
                pos += advance
                continue
            pos += 1  # operand-ish: cannot happen pre-image; skip
        return workdir, hits

    @staticmethod
    def rebuild_cwd_in_tree(cwd, targets):
        """True when the tracked working directory `cwd` (None =
        unknown) equals (or sits under) a verify-tree CONTAINER
        path in `targets`."""
        if cwd is None:
            return False
        for hit in targets:
            if cwd == hit \
                    or cwd.startswith(hit.rstrip("/") + "/"):
                return True
        return False

    @staticmethod
    def docker_run_workdir_in_verify_tree(option_words):
        """True when the `docker run` option words (before the
        image) START the rebuild IN the unpacked tree: the
        EFFECTIVE workdir is ABSOLUTE and resolves into a
        verify-tree mount (see `rebuild_cwd_in_tree`). A MISSING
        workdir (the image default -- unknowable statically), a
        RELATIVE workdir (resolved against that unknown
        default), a workdir outside every verify mount (the
        rebuild starts in another tree -- e.g. `-w /work` with
        the checkout mounted there while the unpacked tree sits
        unused at /src), or a marker carried only by a container
        path (the host tree is not the verify tree) never
        qualifies. The START directory alone never suffices --
        `command_rebuilds_unpacked_tree` additionally tracks
        `cd` through the payload, since the rebuild AND the test
        must BOTH execute inside the tree."""
        _T = TestMatrixRow0
        workdir, targets = _T.docker_run_workdir_and_verify_targets(
            option_words)
        if workdir is None or not workdir.startswith("/"):
            return False
        return _T.rebuild_cwd_in_tree(workdir, targets)

    @staticmethod
    def docker_volume_verify_target(value):
        """The container path of a `-v`/`--volume` VALUE when its
        HOST part carries the `sdist-verify` marker (`HOST:CONT`
        with the marker in HOST -- a marker carried only by the
        container path proves nothing about the host tree), else
        None (anonymous volumes and marker-less mounts never
        qualify)."""
        parts = value.split(":")
        if len(parts) < 2:
            return None
        if TestMatrixRow0.SDIST_VERIFY_TOKEN not in parts[0]:
            return None
        if not parts[1].startswith("/"):
            return None
        return parts[1]

    @staticmethod
    def docker_mount_verify_target(value):
        """The container path of a `--mount` VALUE (comma
        `key=value` pairs) when its source/src part carries the
        `sdist-verify` marker (the target/dst/destination part is
        the container path), else None."""
        source, target = None, None
        for pair in value.split(","):
            key, eq, val = pair.partition("=")
            if not eq:
                continue
            if key in ("source", "src"):
                source = val
            elif key in ("target", "dst", "destination"):
                target = val
        if source is None or target is None:
            return None
        if TestMatrixRow0.SDIST_VERIFY_TOKEN not in source:
            return None
        if not target.startswith("/"):
            return None
        return target

    @staticmethod
    def sdist_mount_host_bound(host, pairs):
        """True when the mount HOST path IS the package tree a tar
        extraction proves populated: ABSOLUTE (a relative `-v`
        source names a docker volume, never a host bind) and
        normpath-EQUAL to `dest/stem` for some `(dest, stem)`
        pair (the exact extracted package dir -- the round-27
        equal-or-under-destination rule is SUPERSEDED: the
        destination itself is the package dir's PARENT (the
        package sits a level below it), a deeper path is a
        package subdir rather than the package root, and a
        merely substring-sharing sibling
        (`/tmp/sdist-verify-old/...`) is a different tree --
        none of them is the populated package tree)."""
        if not os.path.isabs(host):
            return False
        host = os.path.normpath(host)
        for dest, stem in pairs:
            if host == os.path.normpath(os.path.join(dest, stem)):
                return True
        return False

    @staticmethod
    def docker_volume_bound_target(value, pairs):
        """The container path of a `-v`/`--volume` VALUE when its
        HOST part IS the package tree a tar extraction proves
        populated (see `sdist_mount_host_bound` -- the mounted
        tree IS the populated package tree, not merely a
        substring match), else None."""
        parts = value.split(":")
        if len(parts) < 2:
            return None
        if not TestMatrixRow0.sdist_mount_host_bound(
                parts[0], pairs):
            return None
        if not parts[1].startswith("/"):
            return None
        return parts[1]

    @staticmethod
    def docker_mount_bound_target(value, pairs):
        """The container path of a `--mount` VALUE (comma
        `key=value` pairs) when its source/src part IS the
        package tree a tar extraction proves populated (see
        `sdist_mount_host_bound`), else None."""
        source, target = None, None
        for pair in value.split(","):
            key, eq, val = pair.partition("=")
            if not eq:
                continue
            if key in ("source", "src"):
                source = val
            elif key in ("target", "dst", "destination"):
                target = val
        if source is None or target is None:
            return None
        if not TestMatrixRow0.sdist_mount_host_bound(source, pairs):
            return None
        if not target.startswith("/"):
            return None
        return target

    @staticmethod
    def shell_c_string(argv):
        """The `-c` COMMAND STRING of a peeled shell argv (the
        string a real shell would execute), or None when the argv
        runs no command string (no `-c`, a noexec latch, an
        unknown option (real shells error and run nothing), a
        missing string, or options ended by `--`). Mirrors the
        `command_invokes` option walk (separate `-c`, attached
        `-cSTRING`, clusters, `-o`/`+o` values (noexec
        last-wins), `--init-file`/`--rcfile` values); `-s`
        stdin mode without `-c` runs no string."""
        args = argv[1:]
        i, total = 0, len(args)
        noexec = False
        while i < total:
            arg = args[i]
            if arg == "--":
                return None  # options end: `-c` after is an operand
            if arg == "-c":
                if noexec or i + 1 >= total:
                    return None
                return args[i + 1]
            if arg.startswith("-c") and len(arg) > 2:
                return None if noexec else arg[2:]
            if arg == "-o" or arg == "+o":
                if i + 1 < total and args[i + 1] == "noexec":
                    noexec = (arg == "-o")
                i += 2
                continue
            if arg in ("--init-file", "--rcfile"):
                i += 2
                continue
            if arg == "--noexec":
                return None
            if re.match(r"^-[A-Za-z]+$", arg):
                if "n" in arg:
                    noexec = True
                at = arg.find("c")
                if at != -1:
                    if noexec:
                        return None
                    if at == len(arg) - 1:
                        if i + 1 >= total:
                            return None
                        return args[i + 1]
                    return arg[at + 1:]
                # A c-less cluster (`-es`, ...): keep scanning (a
                # later `-c` still wins; without one no string
                # runs).
                i += 1
                continue
            if re.match(r"^\+[A-Za-z]+$", arg):
                if "n" in arg:
                    noexec = False
                i += 1
                continue
            if arg.startswith("-") and arg != "-":
                return None  # unknown option: error
            return None  # first operand: no `-c`
        return None

    @staticmethod
    def rebuild_cd_target(args, cwd):
        """The tracked cwd after a `cd` argv's operands (`cwd` =
        current tracked directory, None = unknown): leading
        `-L`/`-P`/`-e` clusters and one `--` skip (probed cd
        options); several operands is a no-op (probed `too many
        arguments` -- cwd unchanged), as is an EMPTY operand
        (probed `null directory`); zero operands ($HOME), `-`
        ($OLDPWD), a `~`-led or `$`-carrying operand, and any
        other dashed operand are UNKNOWN (fail closed); an
        absolute operand replaces, a relative one resolves
        against the current cwd (unknown when that is)."""
        operands = list(args)
        while operands and re.match(r"^-[LPe]+$", operands[0]):
            operands.pop(0)
        if operands and operands[0] == "--":
            operands.pop(0)
        if len(operands) > 1:
            return cwd  # too many arguments: no-op
        if not operands:
            return None  # $HOME: unknown
        target = operands[0]
        if target == "":
            return cwd  # null directory: no-op
        if target == "-" or target.startswith("~") \
                or "$" in target or target.startswith("-"):
            return None
        if os.path.isabs(target):
            return os.path.normpath(target)
        if cwd is None:
            return None
        return os.path.normpath(os.path.join(cwd, target))

    @staticmethod
    def rebuild_payload_builds_and_tests(text, cwd, targets, depth=0,
                                         event=None, ref=None):
        """True when shell TEXT executes BOTH `cabal build` and
        `cabal test` with the tracked working directory inside
        the verify tree (`targets`): the walk starts at `cwd`
        (the effective `-w` -- absolute and in-tree, checked by
        the caller) and tracks every reachable `cd` through the
        command stream in order (an absolute `cd` replaces, a
        relative one resolves; an unknown target poisons the
        scope); any `pushd`/`popd` (any form) poisons the scope
        cwd to unknown (a stack-tracked jump the tracker cannot
        prove in-tree -- inside `-c` payloads too, which recurse
        through this same handler), while `dirs` is display-only
        and changes nothing; each `cabal build`/`cabal test`
        invocation counts only when the cwd AT IT is in-tree
        (and carries no execution-suppressing flag -- a
        `--dry-run` plan counts as neither). The cwd tracks BY
        SHELL SCOPE (probed): every `(...)` / command-substitution
        body gets its own directory frame (fresh-inherited from
        its parent shell -- a subshell-internal `cd` never leaks
        back out, and sibling bodies never see each other's);
        `{ ...; }` groups and `if` branches share their shell's
        frame (transparent -- a conditional `cd` out
        conservatively poisons, fail closed). Interpreter `-c`
        strings recurse with the SAME execution pipeline as
        every other check (comments/heredocs cut, reachability
        preserved, noexec honored) and SUBSHELL cwd semantics
        (a `-c` string inherits the current cwd; a `cd` inside
        never leaks back out). A `cd` out of the tree before
        either Cabal invocation -- or an unknown cwd at either
        -- fails (any drift REDs). Bare pipeline/background
        elements share their depth frame (no per-element
        boundary -- a `cd` in one is visible to later
        same-depth bare elements and to nested span resets;
        fail direction varies -- no live or staged shape pipes
        `cd`s)."""
        _T = TestMatrixRow0
        state = {"build": False, "test": False}

        def visit(run_text, at, frames):
            commands, spans = _T.run_text_commands_scoped(
                run_text, event, ref)
            starts = {}
            for index, want in spans:
                starts.setdefault(index, []).append(want)
            prev = 0
            for pos, (command, nested, _) in enumerate(commands):
                reset_here = set()
                for want in sorted(starts.get(pos, ())):
                    if want <= nested and want - 1 in frames:
                        frames[want] = frames[want - 1]
                        reset_here.add(want)
                if nested not in reset_here and (
                        nested > prev or nested not in frames):
                    frames[nested] = frames.get(nested - 1)
                prev = nested
                handle(command, nested, frames, at)

        def handle(command, nested, frames, at):
            try:
                argv = shlex.split(
                    _T.strip_redirections(command), posix=True)
            except ValueError:
                return
            while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=",
                                    argv[0]):
                argv.pop(0)
            argv, _, _ = _T.peel_time_command(argv)
            if argv is None or not argv:
                return
            exe = os.path.basename(argv[0])
            if exe == "cd":
                frames[nested] = _T.rebuild_cd_target(
                    argv[1:], frames.get(nested))
                return
            if exe == "pushd" or exe == "popd":
                # A stack-tracked jump (any form, bare included):
                # the landing directory needs directory-stack
                # state the tracker does not keep, so the cwd
                # past it is UNPROVEN (a later `cd` back
                # inside re-qualifies explicitly).
                frames[nested] = None
                return
            if exe == "dirs":
                return  # display-only: never changes the cwd
            if exe == "cabal":
                if not _T.rebuild_cwd_in_tree(
                        frames.get(nested), targets):
                    return
                if any(_T.cabal_flag_suppresses_execution(word)
                       for word in argv[1:]):
                    return  # a plan, never a run: counts as neither
                if argv[1:2] == ["build"]:
                    state["build"] = True
                elif argv[1:2] == ["test"]:
                    state["test"] = True
                return
            if exe in _T.FUNNEL_SHELLS:
                string = _T.shell_c_string(argv)
                if string is not None:
                    visit(string, at + 1, {0: frames.get(nested)})
                return

        visit(text, depth, {0: cwd})
        return state["build"] and state["test"]

    @staticmethod
    def command_rebuilds_unpacked_tree(command, depth=0, event=None,
                                       ref=None, pairs=None):
        """True when one shell command is the unpacked-tree
        REBUILD+TEST: a `docker run` mounting the verify tree (a
        `-v`/`--volume`/`--mount` value carrying the `sdist-verify`
        marker -- or, when `pairs` is given, naming the package
        tree a tar extraction proves populated instead (see
        `sdist_mount_host_bound`), so the rebuild runs against
        the tree THAT tar invocation populated) whose EFFECTIVE
        container command (an explicit
        `--entrypoint` prepended -- the override EXECUTES, so an
        echo entrypoint never rebuilds; docker-layer wrappers
        ONLY -- a shell-builtin executable or entrypoint docker
        cannot run never rebuilds either) STARTS in the unpacked
        tree (the effective `-w`/`--workdir`, absolute and
        resolving into a verify mount) and whose interpreter
        `-c` payload executes BOTH `cabal build` and `cabal
        test` with the TRACKED working directory (`-w` through
        every reachable `cd`) inside that SAME tree -- a
        `-w /src` payload that `cd`s to the checkout before
        either Cabal invocation rebuilds the wrong tree, as does
        any drift to an unknown directory. An unrelated `cabal
        build`/`cabal test` elsewhere, a bare `docker run IMG`,
        or a `true` in place of the rebuild never satisfies
        this."""
        _T = TestMatrixRow0
        if depth > _T.FUNNEL_MAX_C_NESTING:
            return False
        try:
            argv = shlex.split(
                _T.strip_redirections(command), posix=True)
        except ValueError:
            return False
        argv = _T.strip_command_wrappers(argv)
        if argv is None or len(argv) < 2 \
                or os.path.basename(argv[0]) != "docker" \
                or argv[1] != "run":
            return False
        parsed = _T.parse_docker_run(argv[2:])
        if parsed is None:
            return False
        run_args = argv[2:]
        _, cmd, entrypoint = parsed
        option_words = run_args[:len(run_args) - len(cmd) - 1]
        if not _T.docker_run_mounts_verify_tree(option_words):
            return False
        workdir, targets = _T.docker_run_workdir_and_verify_targets(
            option_words, pairs)
        if workdir is None or not workdir.startswith("/"):
            return False
        if not _T.rebuild_cwd_in_tree(workdir, targets):
            return False
        if entrypoint is not None:
            cmd = [entrypoint] + cmd
        if not cmd:
            return False
        peeled = _T.strip_docker_wrappers(cmd)
        if peeled is None or not peeled:
            return False
        if os.path.basename(peeled[0]) not in _T.FUNNEL_SHELLS \
                and os.path.basename(peeled[0]) != "cabal":
            # Docker execs argv[0] directly: only a shell (whose
            # `-c` payload the walker executes) or Cabal itself
            # (a single verb -- never both) can run anything
            # here; anything else (`exec`, `echo`, ...) never
            # rebuilds.
            return False
        return _T.rebuild_payload_builds_and_tests(
            shlex.join(peeled), workdir, targets,
            depth + 1, event, ref)

    @staticmethod
    def run_text_rebuilds_unpacked_tree(run_text, depth=0, event=None,
                                        ref=None, pairs=None):
        """True when shell run text EXECUTES the unpacked-tree
        rebuild+test (same pipeline rigor as every other check --
        comments, heredoc bodies, mentions, and unreachable
        commands never count). When `pairs` is given, the
        verify-tree mounts must name the package tree a tar
        extraction proves populated (see
        `sdist_mount_host_bound`) -- the rebuild runs against
        the populated package tree."""
        _T = TestMatrixRow0
        return _T.run_text_matches(
            run_text,
            lambda command, at: _T.command_rebuilds_unpacked_tree(
                command, at, event, ref, pairs),
            depth, event, ref)

    @staticmethod
    def run_text_rebuild_follows_extraction(run_text, prior_pairs,
                                            depth=0, event=None,
                                            ref=None):
        """True when shell run text EXECUTES the unpacked-tree
        rebuild+test against a package tree a PRECEDING
        extraction proves populated: the reachable commands
        run in order (the shared pipeline -- comments, heredoc
        bodies, mentions, and unreachable commands never
        count); each rebuild command binds against the
        extraction pairs strictly BEFORE it in this text plus
        `prior_pairs` (same job, earlier steps -- see
        `sdist_rebuild_test_executed_in_workflow`). An
        extraction AFTER the rebuild (in this text or a later
        step) never satisfies it."""
        _T = TestMatrixRow0
        pairs = set(prior_pairs)

        def check(command, at):
            if _T.command_rebuilds_unpacked_tree(
                    command, at, event, ref, pairs):
                return True
            pairs.update(_T.tar_command_extract_pairs(command))
            return False

        return _T.run_text_matches(
            run_text, check, depth, event, ref)

    @staticmethod
    def run_text_invokes_plain_sdist(run_text, depth=0, event=None, ref=None):
        """True when shell run text EXECUTES a plain `cabal sdist`
        (the verb right after `cabal`, any trailing flags -- through
        the shared pipeline, so direct and `-c`-wrapped forms
        count while mentions never do)."""
        return TestMatrixRow0.run_text_invokes(
            run_text, "cabal", lambda args: args[:1] == ["sdist"],
            depth, event, ref)

    @staticmethod
    def run_text_invokes_release_install(run_text, depth=0, event=None,
                                         ref=None):
        """True when shell run text EXECUTES the release-install
        driver (any arguments -- any execution counts)."""
        return TestMatrixRow0.run_text_invokes(
            run_text, TestMatrixRow0.RELEASE_INSTALL_SCRIPT,
            lambda args: True, depth, event, ref)

    @staticmethod
    def run_text_invokes_kat_or_fuzz_lane(run_text, depth=0, event=None,
                                          ref=None):
        """True when shell run text EXECUTES the KAT or fuzz lane:
        the lane driver with a `kat`/`fuzz` mode word (the `fast`
        mode runs on push and never counts)."""
        return TestMatrixRow0.run_text_invokes(
            run_text, TestMatrixRow0.PKCS11_LANE_SCRIPT,
            lambda args: any(
                word in ("kat", "fuzz") for word in args),
            depth, event, ref)

    @staticmethod
    def run_text_invokes_demo_image(run_text, depth=0, event=None,
                                    ref=None):
        """True when shell run text EXECUTES the demo host driver
        (any phase -- any execution counts; demo runs only on
        full-CI routes)."""
        return TestMatrixRow0.run_text_invokes(
            run_text, TestMatrixRow0.DEMO_IMAGE_SCRIPT,
            lambda args: True, depth, event, ref)

    def workflow_step_matches_on_route(self, workflow_text, route,
                                       check, may=False):
        """True when some ENABLED step of ANY job in the workflow
        text satisfies `check(run_text)` on `route` (each job under
        its own job-level condition and per-job step context --
        exclusions hold file-wide, so no single job scope would
        do). With `may`, enablement is MAY-run (a condition
        overlapping any eligible ref counts -- the exclusion
        rule, trigger-blind: a violation counts even where the
        triggers are broken); otherwise it is proven-enabled
        (the presence rule -- a route the triggers exclude
        proves nothing there)."""
        if not may and not self.workflow_admits_route(
                workflow_text, route):
            return False  # triggers exclude this route: unproven
        judge = self.step_condition_may_run if may \
            else self.step_condition_enabled
        for job in self.workflow_job_names(workflow_text):
            if not judge(
                    self.job_condition(workflow_text, job), route):
                continue
            triples = self.job_steps(workflow_text, job)
            steps = [(step_id, condition)
                     for _, condition, step_id in triples]
            for pos, (run, condition, _) in enumerate(triples):
                if run is None:
                    continue
                if judge(condition, route, steps, pos) \
                        and check(run):
                    return True
        return False

    def usdt_bench_executed_in_workflow(self, workflow_text, route,
                                           may=False):
        """True when an ENABLED step anywhere in the workflow text
        EXECUTES the USDT bench driver on `route` (with `may`,
        a step whose condition merely overlaps the route counts
        -- the exclusion rule)."""
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        return self.workflow_step_matches_on_route(
            workflow_text, route,
            lambda run: self.run_text_invokes_usdt_bench(
                run, event=event, ref=ref),
            may=may)

    def usdt_live_executed_in_workflow(self, workflow_text, route,
                                           may=False):
        """True when an ENABLED step anywhere in the workflow text
        EXECUTES the USDT live driver on `route` (with `may`,
        a step whose condition merely overlaps the route counts
        -- the exclusion rule)."""
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        return self.workflow_step_matches_on_route(
            workflow_text, route,
            lambda run: self.run_text_invokes_usdt_live(
                run, event=event, ref=ref),
            may=may)

    def release_install_executed_in_workflow(self, workflow_text,
                                             route, may=False):
        """True when an ENABLED step anywhere in the workflow text
        EXECUTES the release-install driver on `route` (with
        `may`, a step whose condition merely overlaps the route
        counts -- the exclusion rule)."""
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        return self.workflow_step_matches_on_route(
            workflow_text, route,
            lambda run: self.run_text_invokes_release_install(
                run, event=event, ref=ref),
            may=may)

    def kat_or_fuzz_executed_in_workflow(self, workflow_text, route,
                                         may=False):
        """True when an ENABLED step anywhere in the workflow text
        EXECUTES the KAT or fuzz lane on `route` (the `fast` mode
        never counts; with `may`, a step whose condition merely
        overlaps the route counts -- the exclusion rule)."""
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        return self.workflow_step_matches_on_route(
            workflow_text, route,
            lambda run: self.run_text_invokes_kat_or_fuzz_lane(
                run, event=event, ref=ref),
            may=may)

    def demo_image_executed_in_workflow(self, workflow_text, route,
                                        may=False):
        """True when an ENABLED step anywhere in the workflow text
        EXECUTES the demo host driver on `route` (with `may`, a
        step whose condition merely overlaps the route counts --
        the exclusion rule)."""
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        return self.workflow_step_matches_on_route(
            workflow_text, route,
            lambda run: self.run_text_invokes_demo_image(
                run, event=event, ref=ref),
            may=may)

    def sdist_extraction_executed_in_workflow(self, workflow_text,
                                              route, may=False):
        """True when an ENABLED step anywhere in the workflow text
        EXECUTES the sdist extraction into the verify tree on
        `route` (with `may`, a step whose condition merely
        overlaps the route counts -- the exclusion rule)."""
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        return self.workflow_step_matches_on_route(
            workflow_text, route,
            lambda run: self.run_text_extracts_sdist(
                run, event=event, ref=ref),
            may=may)

    def sdist_rebuild_test_executed_in_workflow(self, workflow_text,
                                               route, may=False):
        """True when an ENABLED step of some job in the workflow
        text EXECUTES the unpacked-tree rebuild+test on `route`
        against a package tree a PRECEDING EXTRACTION IN THE
        SAME JOB proves populated: jobs run on separate runners
        (each job its own runner environment; steps of one job
        share its workspace and filesystem -- the workflow-syntax
        docs), so the extraction step(s) and the rebuild step
        must be steps OF THE SAME JOB, extraction ordered
        BEFORE the rebuild (earlier steps, or earlier commands
        of the same step -- see
        `run_text_rebuild_follows_extraction`); the rebuild
        mounts bind to the `(dest, stem)` extraction pairs
        (see `sdist_mount_host_bound`): the mount must name the
        EXACT package tree the extraction created, and BOTH
        Cabal invocations must run inside it (a `true` in place
        of the rebuild, prep lines alone, a rebuild retargeted
        outside the populated tree, an extraction in ANOTHER
        job, or an extraction AFTER the rebuild never satisfies
        this -- the round-27 workflow-wide direction-blind
        collection is SUPERSEDED; with `may`, steps whose
        conditions merely overlap the route count -- the
        exclusion rule)."""
        if not may and not self.workflow_admits_route(
                workflow_text, route):
            return False
        judge = self.step_condition_may_run if may \
            else self.step_condition_enabled
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        for job in self.workflow_job_names(workflow_text):
            if not judge(
                    self.job_condition(workflow_text, job), route):
                continue
            triples = self.job_steps(workflow_text, job)
            steps = [(step_id, condition)
                     for _, condition, step_id in triples]
            prior = set()
            for pos, (run, condition, _) in enumerate(triples):
                if run is None:
                    continue
                if not judge(condition, route, steps, pos):
                    continue
                if self.run_text_rebuild_follows_extraction(
                        run, prior, event=event, ref=ref):
                    return True
                prior.update(self.run_text_tar_extract_pairs(
                    run, event=event, ref=ref))
        return False

    def unpacked_sdist_executed_in_workflow(self, workflow_text,
                                            route, may=False):
        """True when the workflow text carries the unpacked-sdist
        flow on `route`: the EXTRACTION into the verify tree AND
        the ACTUAL rebuild+test against THAT SAME package tree
        (a same-job PRECEDING extraction proving the exact
        `dest/stem` tree the rebuild mounts bind -- a `true` in
        place of the rebuild, prep lines alone, a rebuild
        retargeted outside the populated tree, a subdir bind
        the extraction never created, a cross-job extraction,
        or an extraction after the rebuild never satisfies
        this; with `may`, steps whose conditions merely overlap
        the route count -- the exclusion rule)."""
        return self.sdist_extraction_executed_in_workflow(
            workflow_text, route, may=may) \
            and self.sdist_rebuild_test_executed_in_workflow(
                workflow_text, route, may=may)

    def plain_sdist_executed_in_workflow(self, workflow_text, route):
        """True when an ENABLED step anywhere in the workflow text
        EXECUTES a plain `cabal sdist` on `route`."""
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        return self.workflow_step_matches_on_route(
            workflow_text, route,
            lambda run: self.run_text_invokes_plain_sdist(
                run, event=event, ref=ref))

    def check_push_exclusions_and_sdist_split(self, ci_yml_text,
                                              push_fast_text,
                                              sdist_push_cell):
        """Durable push-exclusion + sdist-split gate over the TWO CI
        workflow texts (push-fast text None when the file does not
        exist yet) + the sdist ci_push cell. The unpacked-sdist
        extraction + rebuild+test EXECUTES in ci.yml on BOTH
        full-CI routes (PR and main -- asserted live today, like
        the HLint/storage legs: the bundle job keeps it when
        stage 7 fills its cell). The push side is pending-aware:
        CI-only executions -- the USDT bench + live drivers, the
        release-install driver, the KAT/fuzz lane modes, the demo
        host driver, and the unpacked extraction + rebuild+test --
        are ABSENT from push-fast whenever the file exists (their
        matrix cells stay permanently n/a, so no fill can excuse
        them; step `if:` conditions evaluate MAY-run per route, so
        a bench gated conditionally-on-push -- or behind any
        condition overlapping an eligible push ref (a
        branch-specific `startsWith`, a branch `==`) -- still
        violates; only provably-push-false conditions pass),
        PR-only JOB
        names are absent too, and the plain `cabal sdist` matches
        its filled ci_push cell exactly (absent file requires the
        cell pending; a filled cell requires the step present, and
        a present step requires the cell filled)."""
        for route in ("pr", "main"):
            self.assertTrue(
                self.unpacked_sdist_executed_in_workflow(
                    ci_yml_text, route),
                "unpacked-sdist rebuild+test missing from ci.yml"
                " [%s]" % route)
        cmd = sdist_push_cell["cmd"]
        filled = cmd is not None and not cmd.startswith("n/a")
        if push_fast_text is None:
            self.assertFalse(
                filled, "push-fast.yml is absent while the sdist"
                " ci_push cell is filled")
            return
        self.assertFalse(
            self.usdt_bench_executed_in_workflow(
                push_fast_text, "push", may=True),
            "test-usdt-bench.sh executes on push (CI-only"
            " exclusion)")
        self.assertFalse(
            self.usdt_live_executed_in_workflow(
                push_fast_text, "push", may=True),
            "test-usdt-live.sh executes on push (CI-only"
            " exclusion)")
        self.assertFalse(
            self.release_install_executed_in_workflow(
                push_fast_text, "push", may=True),
            "test-release-install.sh executes on push (CI-only"
            " exclusion)")
        self.assertFalse(
            self.kat_or_fuzz_executed_in_workflow(
                push_fast_text, "push", may=True),
            "the KAT/fuzz lane executes on push (CI-only"
            " exclusion)")
        self.assertFalse(
            self.demo_image_executed_in_workflow(
                push_fast_text, "push", may=True),
            "test-demo-image.sh executes on push (CI-only"
            " exclusion)")
        self.assertFalse(
            self.unpacked_sdist_executed_in_workflow(
                push_fast_text, "push", may=True),
            "unpacked-sdist rebuild executes on push (push"
            " carries only the plain sdist)")
        self.assertTrue(
            self.EXCLUDED_PUSH_JOB_NAMES.isdisjoint(
                self.workflow_job_names(push_fast_text)),
            "PR-only job present in push-fast.yml: %s"
            % sorted(self.EXCLUDED_PUSH_JOB_NAMES.intersection(
                self.workflow_job_names(push_fast_text))))
        self.assertEqual(
            self.plain_sdist_executed_in_workflow(
                push_fast_text, "push"),
            filled,
            "plain sdist push presence must match its filled"
            " ci_push cell")

    def check_funnel_wiring_matches_matrix(self, ci_yml_text,
                                           push_fast_text, ci_push_cell):
        """Durable funnel gate over the TWO CI workflow texts (push-fast
        text None when the file does not exist yet) + the ci-funnel
        ci_push cell: the execution-point step lands as an ACTUAL
        ENABLED haskell-job invocation on each file's own route (a
        jobs.haskell.steps[*].run command running the funnel script as
        its executable with the flag among the REAL arguments that
        reach its argv, in executed shell text, under a step condition
        the route enables -- comments, `echo` mentions, heredoc bodies
        (empty delimiters included), `bash -c` flags landing in $0,
        syntax-only (`-n`/noexec) invocations, redirection-operand
        flags, unreachable commands, stdin-mode operands, and
        route-disabled steps never count) in BOTH CI files together
        (the plan stages one haskell-job step in both files -- a
        half-landing is a wiring defect) AND on BOTH full-CI routes
        of ci.yml (main runs the full matrix, same as PR -- a
        PR-only-gated step is a wiring defect), and it is present
        exactly when the owning stage filled its ci_push cell (each
        stage fills its OWNED cells with the exact executed
        commands, so stage 6's fill and its steps land in the same
        commit; the later owner-7 pr/main fills keep this passing
        since the point stays landed).
        The local side is NOT a flag file (the local funnel stays the
        docker-helper invocation -- pinned by the live test, not here).
        push-fast.yml may be ABSENT, but only while its cell is still
        pending (stage-gated, never a hardcoded "must not exist"): a
        filled cell with no file is a wiring defect."""
        cmd = ci_push_cell["cmd"]
        filled = cmd is not None and not cmd.startswith("n/a")
        if push_fast_text is None:
            self.assertFalse(
                filled, "push-fast.yml is absent while the ci-funnel"
                " ci_push cell is filled")
        in_ci = self.funnel_step_in_haskell_job(ci_yml_text, "pr")
        in_ci_main = self.funnel_step_in_haskell_job(
            ci_yml_text, "main")
        in_push = (push_fast_text is not None
                   and self.funnel_step_in_haskell_job(
                       push_fast_text, "push"))
        self.assertEqual(in_ci, in_push,
                         "funnel step must land in BOTH CI files together")
        self.assertEqual(
            in_ci, in_ci_main,
            "funnel step must be enabled on BOTH full-CI routes"
            " (PR-only gating fails)")
        self.assertEqual(in_ci, filled,
                         "funnel step present exactly when the ci-funnel"
                         " ci_push cell is filled")

    def check_push_presence_matches_matrix(self, ci_yml_text,
                                           push_fast_text, hlint_cell,
                                           storage_cell):
        """Durable push-presence gate: the HLint ratchet and the
        non-root storage suite EXECUTE as live haskell-job
        invocations in ci.yml (always -- both run on every CI
        execution today and stay in the PR-full job), and the SAME
        assertions extend to push-fast.yml once its owning cells are
        filled (pending-aware: an absent file passes only while both
        cells are still pending; a filled cell requires the
        invocation present, and a present invocation requires its
        cell filled). Invocation rigor matches the funnel check
        (real executed commands on an enabled step -- comments,
        mentions, probes, root-shaped, and disabled steps never
        count)."""
        self.assertTrue(
            self.hlint_invoked_in_haskell_job(ci_yml_text, "pr"),
            "HLint ratchet invocation missing from the ci.yml"
            " haskell job")
        self.assertTrue(
            self.storage_invoked_in_haskell_job(ci_yml_text, "pr"),
            "non-root storage invocation missing from the ci.yml"
            " haskell job")
        checks = ((hlint_cell, "hlint-ratchet",
                   self.hlint_invoked_in_haskell_job),
                  (storage_cell, "nonroot-storage",
                   self.storage_invoked_in_haskell_job))
        for cell, name, invoked in checks:
            cmd = cell["cmd"]
            filled = cmd is not None and not cmd.startswith("n/a")
            if push_fast_text is None:
                self.assertFalse(
                    filled, "push-fast.yml is absent while the %s"
                    " ci_push cell is filled" % name)
            else:
                self.assertEqual(
                    invoked(push_fast_text, "push"), filled,
                    "%s push-fast presence must match its filled"
                    " ci_push cell" % name)

    def test_fixtures_derive_from_matrix(self):
        # Every staged row in the suite appears in the file: the two
        # independent frozen sets are staged ...
        for key in self.LOCAL_TASK_KEYS + self.FULL_ONLY_KEYS:
            self.assertIn(key, self.by_key)
        # ... the cell-derived category of EVERY file row is staged ...
        derived = {}
        for row in self.matrix["rows"]:
            kind = self.classify_row(row)
            self.assertIsNotNone(kind, "unstaged row: %s" % row["key"])
            derived.setdefault(kind, []).append(row["key"])
        # ... each derived set EQUALS its INDEPENDENT frozen list (a
        # renamed, swapped, added, or dropped row fails even when its
        # shape still classifies) ...
        expect = {"task": self.LOCAL_TASK_KEYS,
                  "fullonly": self.FULL_ONLY_KEYS,
                  "push": self.PUSH_ROW_KEYS, "pr": self.PR_ROW_KEYS,
                  "pipe": self.PIPE_ROW_KEYS,
                  "contract": self.CONTRACT_ROW_KEYS}
        self.assertEqual(sorted(derived.keys()), sorted(expect.keys()))
        for kind, keys in expect.items():
            self.assertEqual(sorted(derived[kind]), sorted(keys), kind)
        # ... AND the staged-row count EQUALS the file's row count.
        total = sum(len(keys) for keys in derived.values())
        self.assertEqual(total, len(self.matrix["rows"]))
        # Durable ownership gate (LIVE table): every populated command has
        # A valid owner (stage-0's "owner 0 only" shape is snapshotted on
        # fixture data in test_task0_matrix_shape_snapshot, not pinned
        # live -- filling the stage-1 fast-lane cells keeps this passing).
        self.check_populated_cells_owned(self.matrix["rows"])

    def test_task0_matrix_shape_snapshot(self):
        # SNAPSHOT (fixture data ONLY -- no live reads): the stage-0 table
        # shape, frozen. At stage 0 the only concrete (non-n/a,
        # non-pending) staged commands were owner-0 cells, and the cells
        # later stages will fill were still pending. This pins the
        # HISTORICAL record (any edit to the frozen copy breaks it);
        # later stages change the LIVE file, never this copy.
        rows = self.FROZEN_TASK0_ROWS
        self.assertEqual(len(rows), 51)
        derived = {}
        for row in rows:
            kind = self.classify_row(row)
            self.assertIsNotNone(kind, "unstaged row: %s" % row["key"])
            derived.setdefault(kind, []).append(row["key"])
        expect = {"task": self.LOCAL_TASK_KEYS,
                  "fullonly": self.FULL_ONLY_KEYS,
                  "push": self.PUSH_ROW_KEYS, "pr": self.PR_ROW_KEYS,
                  "pipe": self.PIPE_ROW_KEYS,
                  "contract": self.CONTRACT_ROW_KEYS}
        self.assertEqual(sorted(derived.keys()), sorted(expect.keys()))
        for kind, keys in expect.items():
            self.assertEqual(sorted(derived[kind]), sorted(keys), kind)
        # The stage-0 staged-only-what-lands shape, on the frozen copy:
        # exactly the four contract cells concrete, all owner 0, with the
        # frozen scoped-suite commands.
        concrete = []
        for row in rows:
            for column, cell in row["cells"].items():
                cmd = cell["cmd"]
                if cmd is not None and not cmd.startswith("n/a"):
                    self.assertEqual(cell["owner"], 0,
                                     (row["key"], column))
                    concrete.append((row["key"], column, cmd))
        self.assertEqual(
            sorted((key, column) for key, column, _ in concrete),
            [("controller-contract", "ci_main"),
             ("controller-contract", "ci_pr"),
             ("controller-contract", "local_full"),
             ("controller-contract", "local_task")])
        scoped = ["python3", "scripts/test-gate-modes.py",
                  "TestControllerContract", "TestMatrixRow0"]
        for _, _, cmd in concrete:
            self.assertEqual(shlex.split(cmd), scoped)
        # The pending legs moved off the live tests: these cells were
        # pending at stage 0 (their owners stay pinned LIVE in their own
        # tests -- the owners never change, the pending fills do).
        frozen = {row["key"]: row for row in rows}
        for key, column in (
                ("hlint-ratchet", "ci_push"),
                ("nonroot-storage", "ci_push"),
                ("controller-contract", "ci_push"),
                ("hpc-ratchet", "ci_pr"),
                ("hpc-ratchet", "ci_main"),
                ("haskell-reference-logout-journey", "ci_pr"),
                ("haskell-reference-logout-journey", "ci_main"),
                ("demo-aggregator", "ci_pr"),
                ("demo-aggregator", "ci_main")):
            with self.subTest(cell=(key, column)):
                cell = frozen[key]["cells"][column]
                self.assertIsNone(cell["cmd"])
                self.assertEqual(cell.get("status"), "staged-pending")

    def test_task0_cells_persist_in_live_matrix(self):
        # Durable refinement: the frozen stage-0 staged cells persist
        # IDENTICAL in the LIVE table and the ownership map is unchanged
        # (later stages only fill their OWNED pending cells).
        self.check_frozen_cells_persist(self.by_key)

    def test_matrix_gate_accepts_future_fills(self):
        # Durability proof (fixture): the SAME live-gate predicates run on
        # a simulated stage-1-shaped table (owner-1 fast-lane cells
        # filled) plus stage-6/7-shaped fills (an owner-6 push cell,
        # owner-7 PR cells), all with plausible staged commands. Later
        # stages legitimately filling their OWNED cells keep the gate
        # passing.
        simulated = json.loads(json.dumps(self.FROZEN_TASK0_ROWS))
        by_key = {row["key"]: row for row in simulated}
        fills = {
            ("fast-lane", "local_task"):
                "bash scripts/staged-fast-lane-task.sh",
            ("fast-lane", "local_full"):
                "bash scripts/staged-fast-lane-full.sh",
            ("baseline-verdict", "local_task"):
                "bash scripts/staged-baseline-task.sh",
            ("baseline-verdict", "local_full"):
                "bash scripts/staged-baseline-full.sh",
            ("hlint-ratchet", "ci_push"):
                "bash scripts/staged-hlint-push.sh",
            ("ci-install", "ci_pr"): "bash scripts/staged-install-pr.sh",
            ("ci-install", "ci_main"):
                "bash scripts/staged-install-main.sh",
        }
        for (key, column), cmd in fills.items():
            cell = by_key[key]["cells"][column]
            self.assertIsNone(cell["cmd"], (key, column))
            self.assertNotEqual(cell["owner"], "none", (key, column))
            cell["cmd"] = cmd
            del cell["status"]
        for row in simulated:
            self.assertIsNotNone(self.classify_row(row), row["key"])
        self.check_populated_cells_owned(simulated)
        self.check_frozen_cells_persist(by_key)

    def test_matrix_file_is_owner_source(self):
        # Prose owner assignments match the file, cell by cell; every row
        # is visited FROM the file and classified from its own cells.
        pipe_owners = {"default-writer": 3, "manifest-verifier": 4,
                       "fast-lane-env": 5, "merge-consumer": 8}
        for row in self.matrix["rows"]:
            key = row["key"]
            kind = self.classify_row(row)
            self.assertIsNotNone(kind, key)
            cells = row["cells"]
            if kind == "task":
                want_local = 1 if key in ("fast-lane",
                                          "baseline-verdict") else 2
                self.assertEqual(cells["local_task"]["owner"],
                                 want_local, key)
                self.assertEqual(cells["local_full"]["owner"],
                                 want_local, key)
                self.assertEqual(cells["ci_push"]["owner"], 6, key)
                self.assertEqual(cells["ci_pr"]["owner"], 7, key)
                self.assertEqual(cells["ci_main"]["owner"], 7, key)
            elif kind == "fullonly":
                cell = cells["local_task"]
                self.assertEqual(cell["owner"], "none", key)
                self.assertTrue(cell["cmd"].startswith("n/a"), key)
                self.assertEqual(cells["local_full"]["owner"], 2, key)
            elif kind == "push":
                for column in ("local_task", "local_full"):
                    cell = cells[column]
                    self.assertEqual(cell["owner"], "none", (key, column))
                    self.assertTrue(cell["cmd"].startswith("n/a"),
                                    (key, column))
                self.assertEqual(cells["ci_push"]["owner"], 6, key)
            elif kind == "pr":
                for column in ("local_task", "local_full", "ci_push"):
                    cell = cells[column]
                    self.assertEqual(cell["owner"], "none", (key, column))
                    self.assertTrue(cell["cmd"].startswith("n/a"),
                                    (key, column))
                self.assertEqual(cells["ci_pr"]["owner"], 7, key)
                self.assertEqual(cells["ci_main"]["owner"], 7, key)
            elif kind == "pipe":
                self.assertIn(key, pipe_owners, key)
                self.assertEqual(cells["local_task"]["owner"],
                                 pipe_owners[key], key)
                self.assertEqual(cells["local_full"]["owner"],
                                 pipe_owners[key], key)
            # (contract rows are pinned by the owned-cells test below.)
        # Shape: per-cell owners; a row-level `owner` is FORBIDDEN.
        for row in self.matrix["rows"]:
            with self.subTest(key=row["key"]):
                self.assertEqual(sorted(row.keys()),
                                 ["cells", "inputs", "key", "receipt_key"])
                self.assertNotIn("owner", row)
                self.assertEqual(sorted(row["cells"].keys()),
                                 sorted(self.COLUMNS))
                self.assertIsInstance(row["inputs"], list)
                self.assertIsInstance(row["receipt_key"], str)
                for column, cell in row["cells"].items():
                    self.assertIn("cmd", cell, column)
                    self.assertIn("owner", cell, column)
                    owner = cell["owner"]
                    self.assertTrue(owner == "none" or owner in range(9),
                                    (column, owner))
                    if cell["cmd"] is None:
                        self.assertEqual(cell.get("status"),
                                         "staged-pending", column)
                        self.assertNotEqual(owner, "none", column)
                    else:
                        self.assertIsInstance(cell["cmd"], str, column)
                        self.assertTrue(cell["cmd"], column)
                        if cell["cmd"].startswith("n/a"):
                            self.assertEqual(owner, "none", column)

    def ci_static_step_invocations_on_route(self, parity, ci_text,
                                              route):
        """The `Static gates (build-free)` step's parsed
        invocations ([(script, argv), ...]) on `route` -- the
        step's REACHABLE commands when its JOB (with transitive
        `needs:` -- a job whose needs cannot succeed on the
        route never runs there) and the STEP itself are both
        enabled there (the same per-route evaluator every other
        gate uses, with the job's step context), else [] (a step
        skipped on the route contributes NOTHING to that route's
        proven set). Each parsed invocation must also be
        REACHABLE within the step's own run text on the route
        (the shared reachability model -- a dead-on-arrival
        invocation, past an `exit 0`, never counts; loop-body
        invocations are not proven either, since loops stay
        unmodeled). Raises ValueError when the workflow carries
        no such step (like the parity parser it gates)."""
        marker = "name: Static gates (build-free)"
        for job in self.workflow_job_names(ci_text):
            items = self.job_step_items(ci_text, job)
            triples = self.job_steps(ci_text, job)
            steps = [(step_id, condition)
                     for _, condition, step_id in triples]
            for pos, (dash_indent, first, body) in enumerate(items):
                key_indent = dash_indent + 2
                named = (first.strip() == marker)
                if not named:
                    named = any(
                        re.match(
                            r"^ {%d}%s\s*(#.*)?$" % (
                                key_indent, re.escape(marker)),
                            body_line) is not None
                        for body_line in body)
                if not named:
                    continue
                if not self.job_runs_on_route(ci_text, job, route):
                    return []
                run, condition, _ = triples[pos]
                if not self.step_condition_enabled(
                        condition, route, steps, pos):
                    return []
                if run is None:
                    return []
                return [
                    inv for inv in parity.parse_ci_step(ci_text)
                    if self.static_invocation_reachable(
                        inv, run, route)]
        raise ValueError("CI static-gates step not found")

    def static_invocation_reachable(self, invocation, run_text,
                                     route):
        """True when the parsed `(script, argv)` invocation is
        REACHABLE within the marked step's run text on `route`:
        some reachable command of the run text (the shared
        execution pipeline -- continuation join, heredoc bodies
        removed, comments cut, per-route reachability,
        redirections cut) spells exactly `<interp> <script>
        <argv...>` with an interpreter the parity parser
        accepts (`python3`/`sh`/`bash`). A dead-on-arrival
        invocation (past an `exit 0`, behind a route gate that
        kills the tail) never counts."""
        script, argv = invocation
        event = self.ROUTE_EVENTS[route]
        ref = self.ROUTE_REFS[route]
        code = re.sub(r"\\\n", "", run_text)
        code = self.strip_heredoc_bodies(code)
        for command in self.reachable_shell_commands(
                self.strip_shell_comments(code), event, ref):
            try:
                words = shlex.split(
                    self.strip_redirections(command), posix=True)
            except ValueError:
                continue
            if len(words) >= 2 \
                    and words[0] in ("python3", "sh", "bash") \
                    and words[1] == script \
                    and tuple(words[2:]) == tuple(argv):
                return True
        return False

    def test_task0_fixtures_derive_from_owned_cells(self):
        owned = [(row["key"], column)
                 for row in self.matrix["rows"]
                 for column, cell in row["cells"].items()
                 if cell["owner"] == 0]
        # EXACT owned cells here (per-cell, no set collapsing): the
        # contract row's four staged cells -- dropping, renaming, or
        # pending-flipping
        # ANY of them (e.g. marking local_full + ci_pr pending in-memory)
        # fails here even though both local cells share one route.
        self.assertEqual(
            sorted(owned),
            [("controller-contract", "ci_main"),
             ("controller-contract", "ci_pr"),
             ("controller-contract", "local_full"),
             ("controller-contract", "local_task")])
        # The row's fifth cell is stage-6-owned push (owner 6 pinned
        # LIVE -- durable; its stage-0 pending shape is snapshotted on
        # fixture data in test_task0_matrix_shape_snapshot, since stage 6
        # legitimately fills it when push-fast.yml lands).
        push_cell = self.by_key["controller-contract"]["cells"]["ci_push"]
        self.assertEqual(push_cell["owner"], 6)
        # Per-cell wiring: EACH cell checked against its OWN execution
        # route (local cells in the run-gates.sh static region, CI cells in
        # the ci.yml static step), via the shipped parity parser -- a
        # command wired anywhere outside the prescribed blocks fails
        # instead of passing.
        parity = load_parity()
        ci_text = (REPO / ".github" / "workflows" / "ci.yml").read_text()
        run_gates_text = (REPO / "scripts" / "run-gates.sh").read_text()
        routes = {
            "local_task": parity.parse_local_region(run_gates_text),
            "local_full": parity.parse_local_region(run_gates_text),
            "ci_pr": self.ci_static_step_invocations_on_route(
                parity, ci_text, "pr"),
            "ci_main": self.ci_static_step_invocations_on_route(
                parity, ci_text, "main"),
        }
        scoped = ["python3", "scripts/test-gate-modes.py",
                  "TestControllerContract", "TestMatrixRow0"]
        for key, column in owned:
            with self.subTest(cell=(key, column)):
                cmd = self.by_key[key]["cells"][column]["cmd"]
                self.assertIsInstance(cmd, str)
                # ... and parses to the frozen scoped-suite argv (running
                # it here would recurse into this very suite).
                self.assertEqual(shlex.split(cmd), scoped)
                want = ("scripts/test-gate-modes.py",
                        ("TestControllerContract", "TestMatrixRow0"))
                self.assertIn(want, routes[column])
        # No strays, per route: each execution route wires the scoped suite
        # EXACTLY ONCE (list equality, not collapsed sets).
        for route, block in (("local", routes["local_task"]),
                             ("ci", routes["ci_pr"]),
                             ("ci-main", routes["ci_main"])):
            wired = [inv for inv in block
                     if inv[0] == "scripts/test-gate-modes.py"]
            self.assertEqual(
                wired,
                [("scripts/test-gate-modes.py",
                  ("TestControllerContract", "TestMatrixRow0"))],
                route)
        # Mutation: the static step conditioned PR-only (`if:
        # github.event_name == 'pull_request'`) -- the scoped
        # command text is still PRESENT (a whole-file substring
        # check still passes, asserted), and the PR route's
        # proven set still carries it (asserted -- PR stays
        # passing), but the MAIN route's proven set is EMPTY (the
        # step is skipped on main, so main-route assertions fail
        # -- a shared one-list-for-both-routes fixture stays
        # passing here instead).
        static_head = "      - name: Static gates (build-free)\n"
        self.assertEqual(ci_text.count(static_head), 1)
        conditioned = ci_text.replace(
            static_head,
            static_head
            + "        if: github.event_name == 'pull_request'\n")
        self.assertIn(
            "python3 scripts/test-gate-modes.py TestControllerContract"
            " TestMatrixRow0",
            conditioned)
        want = ("scripts/test-gate-modes.py",
                ("TestControllerContract", "TestMatrixRow0"))
        self.assertIn(
            want,
            self.ci_static_step_invocations_on_route(
                parity, conditioned, "pr"))
        self.assertEqual(
            self.ci_static_step_invocations_on_route(
                parity, conditioned, "main"),
            [])
        # Mutation: the JOB conditioned PR-only instead -- the
        # step-level text is untouched (asserted -- a
        # step-condition-only check still passes), but a disabled
        # job runs no step on main (main fails) while PR stays
        # passing.
        job_head = "  haskell:\n    needs: release-request\n"
        self.assertEqual(ci_text.count(job_head), 1)
        job_conditioned = ci_text.replace(
            job_head,
            "  haskell:\n"
            "    if: github.event_name == 'pull_request'\n"
            "    needs: release-request\n")
        self.assertIn(static_head, job_conditioned)
        self.assertIn(
            want,
            self.ci_static_step_invocations_on_route(
                parity, job_conditioned, "pr"))
        self.assertEqual(
            self.ci_static_step_invocations_on_route(
                parity, job_conditioned, "main"),
            [])
        # Mutation: the `release-request` NEED (not the haskell
        # job) conditioned PR-only -- the haskell job text is
        # untouched (asserted -- a needs-blind check still
        # passes), but the platform SKIPS a job whose needs
        # cannot succeed, so the dependent haskell job runs
        # nowhere on main (main fails) while PR stays passing.
        need_head = "  release-request:\n"
        self.assertEqual(ci_text.count(need_head), 1)
        need_conditioned = ci_text.replace(
            need_head,
            need_head
            + "    if: github.event_name == 'pull_request'\n")
        self.assertIn(job_head, need_conditioned)
        self.assertIn(
            want,
            self.ci_static_step_invocations_on_route(
                parity, need_conditioned, "pr"))
        self.assertEqual(
            self.ci_static_step_invocations_on_route(
                parity, need_conditioned, "main"),
            [])
        # Unit pins for `needs:` resolution (minimal workflow
        # texts): scalar, flow-list, block-list, and quoted
        # forms parse; a skipped need skips its dependent on
        # that route (transitively); a top-level `always()`
        # term runs despite skipped needs while `failure()`
        # never unblocks one; a missing job, an unknown need, a
        # duplicated or broken value, and a need cycle never
        # run.
        wf_head = "jobs:\n"
        wf_tail = ("    runs-on: x\n"
                   "    steps:\n"
                   "      - run: echo\n")
        pr_only = "    if: github.event_name == 'pull_request'\n"
        wf_scalar = (wf_head
                     + "  need:\n" + pr_only + wf_tail
                     + "  dep:\n    needs: need\n" + wf_tail)
        self.assertEqual(self.job_needs(wf_scalar, "dep"), ["need"])
        self.assertEqual(self.job_needs(wf_scalar, "need"), [])
        self.assertTrue(
            self.job_runs_on_route(wf_scalar, "dep", "pr"))
        self.assertFalse(
            self.job_runs_on_route(wf_scalar, "dep", "main"))
        wf_flow = (wf_head
                   + "  one:\n" + wf_tail
                   + "  two:\n" + pr_only + wf_tail
                   + "  dep:\n    needs: [one, two]\n" + wf_tail)
        self.assertEqual(
            self.job_needs(wf_flow, "dep"), ["one", "two"])
        self.assertTrue(
            self.job_runs_on_route(wf_flow, "dep", "pr"))
        self.assertFalse(
            self.job_runs_on_route(wf_flow, "dep", "main"))
        wf_block = (wf_head
                    + "  one:\n" + wf_tail
                    + "  two:\n" + wf_tail
                    + "  dep:\n    needs:\n      - one\n"
                    "      - 'two'\n" + wf_tail)
        self.assertEqual(
            self.job_needs(wf_block, "dep"), ["one", "two"])
        self.assertTrue(
            self.job_runs_on_route(wf_block, "dep", "main"))
        wf_chain = (wf_head
                    + "  leaf:\n" + pr_only + wf_tail
                    + "  mid:\n    needs: leaf\n" + wf_tail
                    + "  top:\n    needs: mid\n" + wf_tail)
        self.assertTrue(
            self.job_runs_on_route(wf_chain, "top", "pr"))
        self.assertFalse(
            self.job_runs_on_route(wf_chain, "top", "main"))
        wf_always = (wf_head
                     + "  need:\n" + pr_only + wf_tail
                     + "  dep:\n    if: ${{ always() }}\n"
                     "    needs: need\n" + wf_tail)
        self.assertTrue(
            self.job_runs_on_route(wf_always, "dep", "main"))
        wf_failure = (wf_head
                      + "  need:\n" + pr_only + wf_tail
                      + "  dep:\n    if: failure()\n"
                      "    needs: need\n" + wf_tail)
        self.assertFalse(
            self.job_runs_on_route(wf_failure, "dep", "main"))
        wf_missing = (wf_head
                      + "  dep:\n    needs: ghost\n" + wf_tail)
        self.assertFalse(
            self.job_runs_on_route(wf_missing, "dep", "main"))
        self.assertFalse(
            self.job_runs_on_route(wf_missing, "ghost", "main"))
        wf_dup = (wf_head
                  + "  need:\n" + wf_tail
                  + "  dep:\n    needs: need\n    needs: need\n"
                  + wf_tail)
        self.assertIsNone(self.job_needs(wf_dup, "dep"))
        self.assertFalse(
            self.job_runs_on_route(wf_dup, "dep", "main"))
        wf_broken = (wf_head
                     + "  need:\n" + wf_tail
                     + "  dep:\n    needs: [need\n" + wf_tail)
        self.assertIsNone(self.job_needs(wf_broken, "dep"))
        self.assertFalse(
            self.job_runs_on_route(wf_broken, "dep", "main"))
        wf_cycle = (wf_head
                    + "  left:\n    needs: right\n" + wf_tail
                    + "  right:\n    needs: left\n" + wf_tail)
        self.assertFalse(
            self.job_runs_on_route(wf_cycle, "left", "main"))
        self.assertFalse(
            self.job_runs_on_route(wf_cycle, "right", "pr"))
        # Mutation: `exit 0` immediately BEFORE the scoped
        # invocation inside the marked step -- the scoped TEXT
        # is still present and still parses (a reachability-blind
        # check still passes, asserted), but the invocation is
        # dead on arrival, so it drops out of BOTH routes'
        # proven sets (earlier invocations stay proven,
        # asserted non-empty) and the gate fails.
        scoped_line = ("          python3 scripts/test-gate-modes.py"
                       " TestControllerContract TestMatrixRow0\n")
        self.assertEqual(ci_text.count(scoped_line), 1)
        exited = ci_text.replace(
            scoped_line, "          exit 0\n" + scoped_line)
        self.assertIn(
            "python3 scripts/test-gate-modes.py TestControllerContract"
            " TestMatrixRow0",
            exited)
        self.assertIn(want, parity.parse_ci_step(exited))
        for route in ("pr", "main"):
            with self.subTest(route=route):
                proven = self.ci_static_step_invocations_on_route(
                    parity, exited, route)
                self.assertNotIn(want, proven)
                self.assertTrue(proven)
        with self.assertRaises(AssertionError):
            self.assertIn(
                want,
                self.ci_static_step_invocations_on_route(
                    parity, exited, "pr"))
        # Mutation: the haskell job's `needs: release-request`
        # moved AFTER its `steps:` key (same mapping, reordered)
        # with the need conditioned PR-only -- a parser stopping
        # at `steps:` misses the dependency and credits main, but
        # key order never matters, so the dependent haskell job
        # runs nowhere on main (main fails) while PR stays
        # passing.
        reordered = ci_text.replace(job_head, "  haskell:\n")
        self.assertNotIn(job_head, reordered)
        following = "  haskell-usdt:\n"
        self.assertEqual(reordered.count(following), 1)
        reordered = reordered.replace(
            following,
            "    needs: release-request\n" + following)
        reordered = reordered.replace(
            need_head,
            need_head
            + "    if: github.event_name == 'pull_request'\n")
        head_at = reordered.index("  haskell:\n")
        self.assertLess(
            reordered.index("    steps:\n", head_at),
            reordered.index("    needs: release-request\n", head_at))
        self.assertEqual(
            self.job_needs(reordered, "haskell"),
            ["release-request"])
        self.assertIn(
            want,
            self.ci_static_step_invocations_on_route(
                parity, reordered, "pr"))
        self.assertEqual(
            self.ci_static_step_invocations_on_route(
                parity, reordered, "main"),
            [])
        # Unit pins for order-free job keys (minimal workflow
        # texts): `needs:` (scalar, flow-list, block-list) and
        # `if:` after `steps:` read the same as before it (a
        # skipped need still skips its dependent on that
        # route); a duplicated key across the boundary stays
        # broken.
        wf_after = (wf_head
                    + "  need:\n" + pr_only + wf_tail
                    + "  dep:\n    runs-on: x\n    steps:\n"
                    "      - run: echo\n    needs: need\n")
        self.assertEqual(self.job_needs(wf_after, "dep"), ["need"])
        self.assertTrue(
            self.job_runs_on_route(wf_after, "dep", "pr"))
        self.assertFalse(
            self.job_runs_on_route(wf_after, "dep", "main"))
        wf_after_flow = (wf_head
                         + "  one:\n" + wf_tail
                         + "  two:\n" + pr_only + wf_tail
                         + "  dep:\n    steps:\n"
                         "      - run: echo\n"
                         "    needs: [one, two]\n")
        self.assertEqual(
            self.job_needs(wf_after_flow, "dep"), ["one", "two"])
        self.assertTrue(
            self.job_runs_on_route(wf_after_flow, "dep", "pr"))
        self.assertFalse(
            self.job_runs_on_route(wf_after_flow, "dep", "main"))
        wf_after_block = (wf_head
                          + "  one:\n" + wf_tail
                          + "  two:\n" + wf_tail
                          + "  dep:\n    steps:\n"
                          "      - run: echo\n    needs:\n"
                          "      - one\n      - two\n")
        self.assertEqual(
            self.job_needs(wf_after_block, "dep"), ["one", "two"])
        self.assertTrue(
            self.job_runs_on_route(wf_after_block, "dep", "main"))
        wf_after_if = (wf_head
                       + "  dep:\n    steps:\n"
                       "      - run: echo\n" + pr_only)
        self.assertEqual(
            self.job_condition(wf_after_if, "dep"),
            "github.event_name == 'pull_request'")
        self.assertTrue(
            self.job_runs_on_route(wf_after_if, "dep", "pr"))
        self.assertFalse(
            self.job_runs_on_route(wf_after_if, "dep", "main"))
        wf_after_dup = (wf_head
                        + "  need:\n" + wf_tail
                        + "  dep:\n    needs: need\n" + wf_tail
                        + "    needs: need\n")
        self.assertIsNone(self.job_needs(wf_after_dup, "dep"))
        self.assertFalse(
            self.job_runs_on_route(wf_after_dup, "dep", "main"))
        # Mutation: `set -n` immediately BEFORE the scoped
        # invocation inside the marked step -- bash/sh then exit
        # successfully WITHOUT executing it (noexec mode), so
        # the scoped text still parses (asserted) but drops out
        # of BOTH routes' proven sets (earlier invocations stay
        # proven, asserted non-empty) and the gate fails.
        noexec = ci_text.replace(
            scoped_line, "          set -n\n" + scoped_line)
        self.assertIn(
            "python3 scripts/test-gate-modes.py TestControllerContract"
            " TestMatrixRow0",
            noexec)
        self.assertIn(want, parity.parse_ci_step(noexec))
        for route in ("pr", "main"):
            with self.subTest(route=route):
                proven = self.ci_static_step_invocations_on_route(
                    parity, noexec, route)
                self.assertNotIn(want, proven)
                self.assertTrue(proven)
        with self.assertRaises(AssertionError):
            self.assertIn(
                want,
                self.ci_static_step_invocations_on_route(
                    parity, noexec, "pr"))
        # Mutation: the ci.yml push trigger narrowed to
        # `branches: ["release"]` (the main trigger removed) --
        # the workflow no longer admits main pushes, so the main
        # route's proven set is EMPTY while PR still carries the
        # scoped suite (pull_request still present).
        branches_main = '    branches: ["main"]\n'
        self.assertEqual(ci_text.count(branches_main), 1)
        released = ci_text.replace(
            branches_main, '    branches: ["release"]\n')
        self.assertIn(
            "python3 scripts/test-gate-modes.py TestControllerContract"
            " TestMatrixRow0",
            released)
        self.assertIn(
            want,
            self.ci_static_step_invocations_on_route(
                parity, released, "pr"))
        self.assertEqual(
            self.ci_static_step_invocations_on_route(
                parity, released, "main"),
            [])
        # Unit pins for trigger admission (minimal workflow
        # texts): pull_request presence admits PR; push branches
        # decide main (exact, glob, block-list, and full-ref
        # spellings admit it; release-only, tags-only, ignored,
        # and invalid combinations refuse it); push admits some
        # non-main branch (wildcards and release literals admit
        # it; main-only, tags-only, and match-all ignores refuse
        # it); scalar/flow-list `on:` forms and a missing `on:`
        # (minimal fixture -- admitted) behave; malformed blocks
        # admit nothing.
        triggers = [
            ("on:\n  pull_request:\n",
             {"pr": True, "main": False, "push": False}),
            ("on:\n  push:\n    branches: [\"main\"]\n",
             {"pr": False, "main": True, "push": False}),
            ("on:\n  push:\n    branches: [\"release\"]\n",
             {"pr": False, "main": False, "push": True}),
            ("on:\n  push:\n    branches: [\"*\"]\n",
             {"pr": False, "main": True, "push": True}),
            ("on:\n  push:\n    branches:\n"
             "      - main\n",
             {"pr": False, "main": True, "push": False}),
            ("on:\n  push:\n    branches:"
             " [\"refs/heads/main\"]\n",
             {"pr": False, "main": True, "push": False}),
            ("on:\n  push:\n    tags: [\"**\"]\n",
             {"pr": False, "main": False, "push": False}),
            ("on:\n  push:\n    branches: [\"main\"]\n"
             "    tags: [\"**\"]\n",
             {"pr": False, "main": True, "push": False}),
            ("on:\n  push:\n    branches-ignore: [\"main\"]\n",
             {"pr": False, "main": False, "push": True}),
            ("on:\n  push:\n    branches-ignore: [\"*\"]\n",
             {"pr": False, "main": False, "push": False}),
            ("on:\n  push:\n    branches: [\"main\"]\n"
             "    branches-ignore: [\"main\"]\n",
             {"pr": False, "main": False, "push": False}),
            ("on: push\n",
             {"pr": False, "main": True, "push": True}),
            ("on: [push, pull_request]\n",
             {"pr": True, "main": True, "push": True}),
            ("jobs:\n  haskell:\n    steps:\n"
             "      - run: echo\n",
             {"pr": True, "main": True, "push": True}),
            ("on:\n  push:\n    branches: [main\n",
             {"pr": False, "main": False, "push": False}),
            ("on:\n  push:\n  push:\n",
             {"pr": False, "main": False, "push": False}),
        ]
        for text, want_routes in triggers:
            for route, verdict in want_routes.items():
                with self.subTest(trigger=text, route=route):
                    self.assertEqual(
                        self.workflow_admits_route(text, route),
                        verdict)

    def test_task0_funnel_shape_snapshot(self):
        # SNAPSHOT (fixture data ONLY -- no live reads): the stage-0
        # funnel shape, frozen. The execution-point flag was absent in
        # BOTH CI wiring files (the complete frozen scan pins every
        # funnel line of ci.yml, so the absence is not vacuous) and
        # push-fast.yml did not exist yet (recorded as None -- the
        # absence itself is stage-gated live, never pinned here), and
        # the ci-funnel CI cells were still pending under owners 6/7/7.
        # This pins the HISTORICAL record (any edit to the frozen copy
        # breaks it); later stages change the LIVE files, never this
        # copy.
        scan = self.FROZEN_TASK0_FUNNEL_SCAN
        self.assertEqual(sorted(scan.keys()),
                         [".github/workflows/ci.yml",
                          ".github/workflows/push-fast.yml"])
        self.assertEqual(scan[".github/workflows/ci.yml"], ())
        self.assertIsNone(scan[".github/workflows/push-fast.yml"])
        for rel, lines in scan.items():
            if lines is None:
                continue
            for line in lines:
                self.assertNotIn("--in-container", line, rel)
        frozen = {row["key"]: row for row in self.FROZEN_TASK0_ROWS}
        cells = frozen["ci-funnel"]["cells"]
        for column in ("local_task", "local_full"):
            self.assertEqual(cells[column]["owner"], "none", column)
            self.assertTrue(cells[column]["cmd"].startswith("n/a"),
                            column)
        for column, owner in (("ci_push", 6), ("ci_pr", 7),
                              ("ci_main", 7)):
            with self.subTest(cell=("ci-funnel", column)):
                self.assertIsNone(cells[column]["cmd"])
                self.assertEqual(cells[column]["owner"], owner)
                self.assertEqual(cells[column].get("status"),
                                 "staged-pending")

    def test_funnel_wiring_matches_matrix(self):
        # Durable live gate: the helper exists, the local funnel still
        # runs via the docker helper (local columns reuse the tree's
        # current invocations, so this line persists), and the CI
        # execution-point step tracks the ci-funnel ci_push fill (the
        # stage-0 absence is snapshotted on fixture data in
        # test_task0_funnel_shape_snapshot, not pinned live -- stage 6
        # legitimately lands the haskell-job step in BOTH CI files with
        # its fill; push-fast.yml simply reads as absent until then).
        self.assertTrue((REPO / "scripts" / "check-funnel-cwd.sh").is_file())
        run_gates = (REPO / "scripts" / "run-gates.sh").read_text()
        self.assertIn("bash scripts/check-funnel-cwd.sh", run_gates)
        push_fast = REPO / ".github" / "workflows" / "push-fast.yml"
        self.check_funnel_wiring_matches_matrix(
            (REPO / ".github" / "workflows" / "ci.yml").read_text(),
            push_fast.read_text() if push_fast.is_file() else None,
            self.by_key["ci-funnel"]["cells"]["ci_push"])

    @staticmethod
    def funnel_job_texts(where):
        """Minimal CI workflow texts (the real two-space job shape)
        carrying the funnel step in the jobs named by `where`
        ("ci"/"push" x "haskell"/"elsewhere"), for the stage-6
        durability proof below. The step shape is grounded in plan
        stage 6 ("the `check-funnel-cwd.sh --in-container` haskell-job
        step ADDED", mirrored in BOTH files); the wrong-job name is
        the real ci.yml `c-drivers` job."""
        step = ("      - run: bash scripts/check-funnel-cwd.sh"
                " --in-container\n")
        plain = "      - run: cabal test all\n"
        texts = {}
        for workflow in ("ci", "push"):
            if (workflow, "haskell") in where:
                haskell_steps = plain + step
            else:
                haskell_steps = plain
            if (workflow, "elsewhere") in where:
                other_steps = plain + step
            else:
                other_steps = plain
            texts[workflow] = ("jobs:\n"
                               "  haskell:\n"
                               "    steps:\n" + haskell_steps +
                               "  c-drivers:\n"
                               "    steps:\n" + other_steps)
        return texts

    @staticmethod
    def funnel_comment_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs mention the funnel flag ONLY IN COMMENTS: a
        `#`-comment step line, a trailing comment on a real run line, and
        a commented-out block run line. The flag substring is present in
        both sections, but no jobs.haskell.steps[*].run command invokes
        it -- a filled cell over this shape must stay failing."""
        haskell = ("      # TODO: add check-funnel-cwd.sh --in-container\n"
                   "      - run: cabal test all"
                   " # check-funnel-cwd.sh --in-container\n"
                   "      - name: Funnel\n"
                   "        run: |\n"
                   "          # bash scripts/check-funnel-cwd.sh"
                   " --in-container\n"
                   "          echo funnel-pending\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_block_texts():
        """CI workflow texts where BOTH haskell jobs invoke the funnel
        point via a multi-line `run: |` block (the real ci.yml's dominant
        step shape): the planned layout in block form."""
        haskell = ("      - run: cabal test all\n"
                   "      - name: Funnel working directory\n"
                   "        run: |\n"
                   "          set -euo pipefail\n"
                   "          bash scripts/check-funnel-cwd.sh"
                   " --in-container\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_echo_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel words ONLY as `echo` output text:
        `run: echo 'bash scripts/check-funnel-cwd.sh --in-container'`.
        The invocation tokens sit in uncommented run text, but no
        jobs.haskell.steps[*].run command INVOKES the script -- a filled
        cell over this shape must stay failing."""
        haskell = ("      - run: cabal test all\n"
                   "      - run: echo 'bash scripts/check-funnel-cwd.sh"
                   " --in-container'\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_heredoc_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel line ONLY INSIDE a `cat` HEREDOC
        body: heredoc content is DATA fed to stdin, never executed -- a
        filled cell over this shape must stay failing."""
        haskell = ("      - run: cabal test all\n"
                   "      - name: Funnel working directory\n"
                   "        run: |\n"
                   "          cat > /tmp/funnel-note.txt <<'FUNNEL_EOF'\n"
                   "          bash scripts/check-funnel-cwd.sh"
                   " --in-container\n"
                   "          FUNNEL_EOF\n"
                   "          echo note-written\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_heredoc_then_real_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry a heredoc-wrapped funnel line FOLLOWED by a
        genuine invocation: stripping stops at the delimiter line, so the
        later real step still lands (a filled cell passes)."""
        haskell = ("      - run: cabal test all\n"
                   "      - name: Funnel working directory\n"
                   "        run: |\n"
                   "          cat > /tmp/funnel-note.txt <<'FUNNEL_EOF'\n"
                   "          bash scripts/check-funnel-cwd.sh"
                   " --in-container\n"
                   "          FUNNEL_EOF\n"
                   "          bash scripts/check-funnel-cwd.sh"
                   " --in-container\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_bash_c_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs run `bash -c scripts/check-funnel-cwd.sh
        --in-container`: `-c` takes the script path as the COMMAND STRING
        and the flag as $0, so the script receives ZERO arguments -- the
        flag never reaches its argv, and a filled cell over this shape
        must stay failing."""
        haskell = ("      - run: cabal test all\n"
                   "      - run: bash -c scripts/check-funnel-cwd.sh"
                   " --in-container\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_bash_c_genuine_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs run the funnel point as a `-c` COMMAND STRING
        (`bash -c 'scripts/check-funnel-cwd.sh --in-container'`): the
        flag sits INSIDE the string, so it reaches the script's argv --
        a genuine invocation (a filled cell passes)."""
        haskell = ("      - run: cabal test all\n"
                   "      - run: bash -c 'scripts/check-funnel-cwd.sh"
                   " --in-container'\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_empty_heredoc_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel line ONLY INSIDE a `cat <<''`
        HEREDOC body: an empty quoted delimiter IS a heredoc open (bash
        reads its body through the first empty line -- probed), and body
        content is DATA, never executed -- a filled cell over this shape
        must stay failing."""
        haskell = ("      - run: cabal test all\n"
                   "      - name: Funnel working directory\n"
                   "        run: |\n"
                   "          cat > /tmp/funnel-note.txt <<''\n"
                   "          bash scripts/check-funnel-cwd.sh"
                   " --in-container\n"
                   "\n"
                   "          echo note-written\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_empty_heredoc_then_real_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry an empty-delimiter heredoc body FOLLOWED (past
        its terminating empty line) by a genuine invocation: stripping
        stops at the empty line, so the later real step still lands (a
        filled cell passes)."""
        haskell = ("      - run: cabal test all\n"
                   "      - name: Funnel working directory\n"
                   "        run: |\n"
                   "          cat > /tmp/funnel-note.txt <<''\n"
                   "          bash scripts/check-funnel-cwd.sh"
                   " --in-container\n"
                   "\n"
                   "          bash scripts/check-funnel-cwd.sh"
                   " --in-container\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_bash_n_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs run `bash -n -c 'scripts/check-funnel-cwd.sh
        --in-container'`: `-n` checks syntax WITHOUT executing anything
        (probed: silent, rc 0), so no funnel check runs -- a filled cell
        over this shape must stay failing."""
        haskell = ("      - run: cabal test all\n"
                   "      - run: bash -n -c 'scripts/check-funnel-cwd.sh"
                   " --in-container'\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_redirect_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs run `bash scripts/check-funnel-cwd.sh >
        --in-container`: the flag is a REDIRECTION OPERAND (the output
        file is named `--in-container`), so the script receives ZERO
        arguments (probed) -- a filled cell over this shape must stay
        failing."""
        haskell = ("      - run: cabal test all\n"
                   "      - run: bash scripts/check-funnel-cwd.sh"
                   " > --in-container\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_redirect_genuine_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs run the funnel point with a REAL flag argument PLUS
        a redirection (`bash scripts/check-funnel-cwd.sh --in-container
        > /tmp/funnel.log` -- probed argc=1): the redirection carries the
        output elsewhere while the flag still reaches argv -- a genuine
        invocation (a filled cell passes)."""
        haskell = ("      - run: cabal test all\n"
                   "      - run: bash scripts/check-funnel-cwd.sh"
                   " --in-container > /tmp/funnel.log\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_conditioned_texts(ci_step_cond, push_step_cond,
                                 ci_job_cond=None, push_job_cond=None,
                                 ci_build=NO_BUILD_STEP,
                                 push_build=NO_BUILD_STEP):
        """CI workflow texts (the real two-space job shape) whose
        haskell jobs carry the funnel step under the given step `if:`
        conditions (None = unconditioned) and the given job-level
        `if:` (None = absent), optionally each preceded by an `id:
        build` step (None = unconditioned and enabled, a string =
        under that `if:`; NO_BUILD_STEP, the default, = no build
        step at all). Named-block step form (the real shape); the
        condition line precedes `run:` (both orders parse -- the
        dash-form builder below pins the other)."""
        texts = {}
        for workflow, step_cond, job_cond, build in (
                ("ci", ci_step_cond, ci_job_cond, ci_build),
                ("push", push_step_cond, push_job_cond, push_build)):
            job_if = ""
            if job_cond is not None:
                job_if = "    if: %s\n" % job_cond
            build_step = ""
            if build is not TestMatrixRow0.NO_BUILD_STEP:
                build_step = ("      - name: Build\n"
                              "        id: build\n")
                if build is not None:
                    build_step += "        if: %s\n" % build
                build_step += "        run: cabal build all\n"
            step = "      - name: Funnel working directory\n"
            if step_cond is not None:
                step += "        if: %s\n" % step_cond
            step += ("        run: |\n"
                     "          bash scripts/check-funnel-cwd.sh"
                     " --in-container\n")
            haskell = "      - run: cabal test all\n" \
                + build_step + step
            other = "      - run: cabal test all\n"
            texts[workflow] = ("jobs:\n"
                               "  haskell:\n" + job_if +
                               "    steps:\n" + haskell +
                               "  c-drivers:\n"
                               "    steps:\n" + other)
        return texts

    @staticmethod
    def funnel_dash_disabled_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel step as a single-line `- run:`
        with `if: false` on the following key line (the dash-form
        condition placement): statically disabled in both files -- a
        filled cell over this shape must stay failing."""
        haskell = ("      - run: cabal test all\n"
                   "      - run: bash scripts/check-funnel-cwd.sh"
                   " --in-container\n"
                   "        if: false\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_run_line_texts(run_line):
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry RUN_LINE as a single-line funnel step."""
        haskell = ("      - run: cabal test all\n"
                   "      - run: %s\n" % run_line)
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_unreachable_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel command behind `false &&`
        (`false && bash scripts/check-funnel-cwd.sh --in-container;
        true` -- probed: the funnel never runs while the trailing
        `true` keeps the step exit 0): an unreachable command -- a
        filled cell over this shape must stay failing."""
        return TestMatrixRow0.funnel_run_line_texts(
            "false && bash scripts/check-funnel-cwd.sh --in-container"
            "; true")

    @staticmethod
    def funnel_stdin_cluster_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs run `bash -es scripts/check-funnel-cwd.sh
        --in-container`: the `-es` cluster reads the program from
        stdin (probed -- the apparent script path is $0, never
        executed) -- a filled cell over this shape must stay
        failing."""
        return TestMatrixRow0.funnel_run_line_texts(
            "bash -es scripts/check-funnel-cwd.sh --in-container")

    @staticmethod
    def funnel_reachable_chain_texts(prefix):
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs invoke the funnel point through a reachable
        `&&` chain (PREFIX + the genuine invocation): the chain head
        may succeed, so the funnel runs -- a genuine invocation (a
        filled cell passes)."""
        return TestMatrixRow0.funnel_run_line_texts(
            "%sbash scripts/check-funnel-cwd.sh --in-container"
            % prefix)

    @staticmethod
    def funnel_flag_e_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs run `bash -e scripts/check-funnel-cwd.sh
        --in-container` (an `-e` option WITHOUT `-s` -- probed: the
        script runs with the flag in argv): a genuine invocation (a
        filled cell passes)."""
        return TestMatrixRow0.funnel_run_line_texts(
            "bash -e scripts/check-funnel-cwd.sh --in-container")

    @staticmethod
    def funnel_exit_branch_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel command after an unconditional
        `exit` inside a dynamic `if` branch (`if [ -f x ]; then exit;
        <funnel>; fi` -- probed: IF the branch runs, the `exit` ends
        the step, so the funnel never runs): an unreachable command
        -- a filled cell over this shape must stay failing."""
        return TestMatrixRow0.funnel_run_line_texts(
            "if [ -f x ]; then exit; bash scripts/check-funnel-cwd.sh"
            " --in-container; fi")

    @staticmethod
    def funnel_exit_chain_branch_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry `exit && <funnel>` inside a dynamic `if`
        branch (`if [ -f x ]; then exit && <funnel>; fi` -- the `exit`
        terminates before the `&&` continuation runs): an unreachable
        command -- a filled cell over this shape must stay failing."""
        return TestMatrixRow0.funnel_run_line_texts(
            "if [ -f x ]; then exit && bash scripts/check-funnel-cwd.sh"
            " --in-container; fi")

    @staticmethod
    def funnel_exec_branch_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel command after `exec true` inside
        a dynamic `if` branch (`exec` with a command operand replaces
        the shell -- probed -- so the tail never runs): an unreachable
        command -- a filled cell over this shape must stay failing."""
        return TestMatrixRow0.funnel_run_line_texts(
            "if [ -f x ]; then exec true; bash scripts/check-funnel-cwd.sh"
            " --in-container; fi")

    @staticmethod
    def funnel_exec_chain_branch_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry `exec true && <funnel>` inside a dynamic
        `if` branch (the `exec` replaces the shell before the `&&`
        continuation runs): an unreachable command -- a filled cell
        over this shape must stay failing."""
        return TestMatrixRow0.funnel_run_line_texts(
            "if [ -f x ]; then exec true && bash"
            " scripts/check-funnel-cwd.sh --in-container; fi")

    @staticmethod
    def funnel_branch_before_exit_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs invoke the funnel point BEFORE the branch `exit`
        (`if [ -f x ]; then <funnel>; exit; fi` -- the funnel runs IF
        the branch runs, before termination): a genuine invocation (a
        filled cell passes)."""
        return TestMatrixRow0.funnel_run_line_texts(
            "if [ -f x ]; then bash scripts/check-funnel-cwd.sh"
            " --in-container; exit; fi")

    @staticmethod
    def funnel_branch_else_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs invoke the funnel point in the `else` branch
        while the `then` branch exits (`if [ -f x ]; then exit; else
        <funnel>; fi` -- either side may run): a genuine invocation
        (a filled cell passes)."""
        return TestMatrixRow0.funnel_run_line_texts(
            "if [ -f x ]; then exit; else bash scripts/check-funnel-cwd.sh"
            " --in-container; fi")

    @staticmethod
    def funnel_branch_after_if_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs invoke the funnel point AFTER a may-exit `if`
        (`if [ -f x ]; then exit; fi; <funnel>` -- the branch may not
        run, so the tail stays reachable): a genuine invocation (a
        filled cell passes)."""
        return TestMatrixRow0.funnel_run_line_texts(
            "if [ -f x ]; then exit; fi; bash scripts/check-funnel-cwd.sh"
            " --in-container")

    @staticmethod
    def funnel_both_branches_exit_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel command after an `if` whose
        every reachable branch terminates (`if [ -n "$TAKE" ]; then
        exit 0; else exit 0; fi; <funnel>` -- probed: bash exits
        successfully WITHOUT reaching the tail on EITHER branch
        outcome): an unreachable command -- a filled cell over this
        shape must stay failing."""
        return TestMatrixRow0.funnel_run_line_texts(
            'if [ -n "$TAKE" ]; then exit 0; else exit 0; fi;'
            " bash scripts/check-funnel-cwd.sh --in-container")

    @staticmethod
    def funnel_else_survives_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs invoke the funnel point after an `if` whose
        `else` path survives (`if [ -n "$TAKE" ]; then exit 0; else
        echo kept; fi; <funnel>` -- probed: the surviving path runs
        the tail, so any surviving path keeps it live): a genuine
        invocation (a filled cell passes)."""
        return TestMatrixRow0.funnel_run_line_texts(
            'if [ -n "$TAKE" ]; then exit 0; else echo kept; fi;'
            " bash scripts/check-funnel-cwd.sh --in-container")

    @staticmethod
    def funnel_or_chain_skipped_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel command at the tail of a
        short-circuited `||` chain (`true || false || <funnel>` --
        probed: the leading `true` short-circuits the whole chain,
        so the funnel never runs): an unreachable command -- a
        filled cell over this shape must stay failing."""
        return TestMatrixRow0.funnel_run_line_texts(
            "true || false || bash scripts/check-funnel-cwd.sh"
            " --in-container")

    @staticmethod
    def funnel_and_or_chain_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs invoke the funnel point at the tail of a mixed
        chain (`false && true || <funnel>` -- probed: the `false
        && ...` fails, so the `||` runs the funnel): a genuine
        invocation (a filled cell passes)."""
        return TestMatrixRow0.funnel_run_line_texts(
            "false && true || bash scripts/check-funnel-cwd.sh"
            " --in-container")

    @staticmethod
    def funnel_nested_exit_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel command after a NESTED `if`
        whose every path exits (`if if [ -n "$TAKE" ]; then exit 0;
        else true; fi; then exit 0; fi; <funnel>` -- probed: bash
        exits before the funnel for BOTH values of TAKE -- the set
        path exits inside, the unset path takes the outer `then`
        which exits): an unreachable command -- a filled cell over
        this shape must stay failing."""
        return TestMatrixRow0.funnel_run_line_texts(
            'if if [ -n "$TAKE" ]; then exit 0; else true; fi;'
            " then exit 0; fi;"
            " bash scripts/check-funnel-cwd.sh --in-container")

    @staticmethod
    def funnel_nested_noelse_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel command after a NESTED `if`
        with NO `else` (`if if [ -n "$TAKE" ]; then exit 0; fi; then
        exit 0; fi; <funnel>` -- probed under bash AND sh: the set
        path exits inside, the unset path falls through the inner
        `if` returning 0 (POSIX: no `else`, no branch taken means
        zero), so the outer condition holds and the outer `then`
        exits -- bash never reaches the funnel for EITHER value of
        TAKE): an unreachable command -- a filled cell over this
        shape must stay failing."""
        return TestMatrixRow0.funnel_run_line_texts(
            'if if [ -n "$TAKE" ]; then exit 0; fi;'
            " then exit 0; fi;"
            " bash scripts/check-funnel-cwd.sh --in-container")

    @staticmethod
    def funnel_exit_chain_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel command after a chain that
        exits on every live path (`[ -n "$TAKE" ] && exit 0 || exit
        0; <funnel>` -- probed: the set path exits past `&&`, the
        unset path short-circuits past `&&` and exits past `||`,
        so bash never reaches the tail either way): an unreachable
        command -- a filled cell over this shape must stay failing."""
        return TestMatrixRow0.funnel_run_line_texts(
            '[ -n "$TAKE" ] && exit 0 || exit 0;'
            " bash scripts/check-funnel-cwd.sh --in-container")

    @staticmethod
    def funnel_continued_chain_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs carry the funnel command on the line AFTER a
        trailing `||` inside a literal `run: |` block (`true ||` +
        newline + the funnel line -- probed: bash joins the lines
        into one logical chain and short-circuits, so the funnel
        never runs): an unreachable command -- a filled cell over
        this shape must stay failing."""
        haskell = ("      - run: cabal test all\n"
                   "      - name: Funnel working directory\n"
                   "        run: |\n"
                   "          true ||\n"
                   "          bash scripts/check-funnel-cwd.sh"
                   " --in-container\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def funnel_continued_live_texts():
        """CI workflow texts (the real two-space job shape) where BOTH
        haskell jobs invoke the funnel point on the line AFTER a
        trailing `||` whose head fails (`false ||` + newline + the
        funnel line, in a literal `run: |` block -- the joined chain
        runs its tail): a genuine invocation (a filled cell passes)."""
        haskell = ("      - run: cabal test all\n"
                   "      - name: Funnel working directory\n"
                   "        run: |\n"
                   "          false ||\n"
                   "          bash scripts/check-funnel-cwd.sh"
                   " --in-container\n")
        other = "      - run: cabal test all\n"
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + haskell +
                "  c-drivers:\n"
                "    steps:\n" + other)
        return {"ci": text, "push": text}

    @staticmethod
    def push_presence_texts(hlint=True, storage=True, hlint_cond=None,
                            storage_cond=None, with_build=False):
        """Minimal push-fast-shaped workflow text (the real two-space
        job shape) carrying the HLint ratchet step and/or the
        non-root storage step (each under its own optional `if:`
        condition): the HLint command mirrors the live ratchet
        invocation (the hlint binary over tree targets with its log
        redirect and `|| rc=$?` capture); the storage line IS the
        frozen non-root invocation. `with_build` adds an enabled
        `id: build` step ahead of both (for skip-gated legs, whose
        prerequisite must resolve)."""
        steps = "      - run: cabal test all\n"
        if with_build:
            steps += ("      - name: Build\n"
                      "        id: build\n"
                      "        run: cabal build all\n")
        if hlint:
            steps += "      - name: HLint ratchet (no new hints)\n"
            if hlint_cond is not None:
                steps += "        if: %s\n" % hlint_cond
            steps += ("        run: |\n"
                      "          /tmp/hlint-3.10/hlint -j src core tests"
                      " > /tmp/hlint.log 2>&1 || rc=$?\n")
        if storage:
            steps += "      - name: Build and test\n"
            if storage_cond is not None:
                steps += "        if: %s\n" % storage_cond
            steps += ("        run: |\n"
                      "          %s\n"
                      % TestMatrixRow0.NONROOT_STORAGE_INVOCATIONS[0])
        other = "      - run: cabal test all\n"
        return ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + steps +
                "  c-drivers:\n"
                "    steps:\n" + other)

    @staticmethod
    def push_sdist_texts(bench=False, live=False, unpacked=False,
                         sdist=False, sdist_cond=None,
                         other_bench=False, bench_cond=None,
                         other_bench_cond=None,
                         install=False, kat=False, fuzz=False,
                         demo=False, fast=False, extra_job=None):
        """Minimal push-fast-shaped workflow text (the real two-space
        job shape) carrying the USDT bench step and/or the USDT live
        step and/or an unpacked-sdist rebuild step and/or a plain
        `cabal sdist` step and/or a release-install step and/or a
        KAT, fuzz, or fast lane step and/or a demo-driver step
        (each under its own optional `if:` condition): the bench
        line mirrors the live haskell-usdt bench invocation; the
        live line executes the live driver; the unpacked lines
        mirror the live verify-dir flow (mkdir + tar extract + the
        verify-mount `cabal build`/`cabal test` rebuild); the sdist
        line is the plain `cabal sdist`; the install line mirrors
        the live bundle install-test invocation; the lane lines
        mirror the live lane invocations (kat/fuzz excluded, fast
        legitimate); the demo line mirrors the live shard
        invocation (through `time`). `other_bench` puts the bench
        step in the `c-drivers` job instead (exclusions hold
        file-wide, so that placement fails too), under the
        optional `other_bench_cond` step condition. `extra_job`
        adds a job of that NAME (for the job-name exclusion
        legs)."""
        steps = "      - run: cabal test all\n"
        if bench:
            steps += "      - name: USDT dormant-probe bench\n"
            if bench_cond is not None:
                steps += "        if: %s\n" % bench_cond
            steps += ("        run: |\n"
                      "          sh scripts/test-usdt-bench.sh"
                      " 2>&1 | tee usdt-bench.log\n")
        if live:
            steps += ("      - name: USDT live capture\n"
                      "        run: |\n"
                      "          bash scripts/test-usdt-live.sh\n")
        if install:
            steps += ("      - name: Install test on bare image\n"
                      "        run: |\n"
                      "          bash scripts/test-release-install.sh"
                      ' "dist-release/foo-0.1" ubuntu:26.04\n')
        if kat:
            steps += ("      - name: Run KAT lane\n"
                      "        run: |\n"
                      '          bash scripts/ci-pkcs11-lane.sh kat'
                      ' "$ART" kat-results.json\n')
        if fuzz:
            steps += ("      - name: Run fuzz lane\n"
                      "        run: |\n"
                      '          bash scripts/ci-pkcs11-lane.sh fuzz'
                      ' "$ART" fuzz-results.json\n')
        if fast:
            steps += ("      - name: Run fast lane\n"
                      "        run: |\n"
                      '          bash scripts/ci-pkcs11-lane.sh fast'
                      ' "$ART" fast-results.json\n')
        if demo:
            steps += ("      - name: Run assigned phase\n"
                      "        run: |\n"
                      "          time sh scripts/test-demo-image.sh"
                      " build\n")
        if unpacked:
            steps += ("      - name: Build sdist and verify\n"
                      "        run: |\n"
                      "          cabal sdist\n"
                      "          rm -rf /tmp/sdist-verify"
                      " && mkdir -p /tmp/sdist-verify\n"
                      '          tar xzf "dist-newstyle/sdist/foo-0.1.tar.gz"'
                      " -C /tmp/sdist-verify\n"
                      "          docker run --rm --network host"
                      ' -v "/tmp/sdist-verify/foo-0.1:/src"'
                      " -w /src haskoki-dev:ghc-9.10.3"
                      " sh -c 'cabal build all --enable-tests"
                      " && cabal test all'\n")
        if sdist:
            steps += "      - name: Build sdist\n"
            if sdist_cond is not None:
                steps += "        if: %s\n" % sdist_cond
            steps += ("        run: |\n"
                      "          cabal sdist\n")
        other = "      - run: cabal test all\n"
        if other_bench:
            other += "      - name: USDT dormant-probe bench\n"
            if other_bench_cond is not None:
                other += "        if: %s\n" % other_bench_cond
            other += ("        run: |\n"
                      "          sh scripts/test-usdt-bench.sh\n")
        text = ("jobs:\n"
                "  haskell:\n"
                "    steps:\n" + steps +
                "  c-drivers:\n"
                "    steps:\n" + other)
        if extra_job is not None:
            text += ("  %s:\n"
                     "    steps:\n"
                     "      - run: echo placeholder\n" % extra_job)
        return text

    def test_funnel_gate_accepts_stage6_fill(self):
        # Durability proof (fixture): the SAME wiring predicate runs on
        # the stage-0 shape (no step in either CI file -- push-fast
        # absent -- cell pending: passes) and on the PLANNED stage-6
        # shape (the haskell-job step in BOTH CI files, cell filled
        # under owner 6, local docker-helper line intact: passes), in
        # BOTH single-line and `run: |` block step forms. The negative
        # legs prove each direction is load-bearing: a flag missing where
        # the matrix says filled, a half-landing either way, a step
        # outside the haskell job, a filled cell with the file absent, a
        # landed step with the cell still pending, a flag present in BOTH
        # haskell jobs ONLY IN COMMENTS (with the cell filled), the
        # invocation tokens in BOTH jobs ONLY AS `echo` OUTPUT, the funnel
        # line in BOTH jobs ONLY INSIDE a heredoc body (named and EMPTY
        # quoted delimiters), a `bash -c` shape whose flag lands in $0, a
        # syntax-only (`-n`) interpreter invocation, a flag that is a
        # redirection operand, a statically-DISABLED step in BOTH jobs
        # (`if: false` and `if: ${{ false }}` spellings, named and dash
        # forms, plus a disabled job), an unknown step condition, a
        # funnel command UNREACHABLE behind `false &&`, a stdin-mode
        # (`-es` cluster) operand, a funnel command after an
        # unconditional `exit`/`exec` inside a dynamic `if` branch
        # (`;` and `&&` forms, both terminators), a funnel command
        # after an `if` whose every reachable branch terminates, a
        # funnel command at the tail of a short-circuited `||`
        # chain (`true || false || <funnel>`), a funnel command
        # after a NESTED `if` whose every path exits, a funnel
        # command after a NESTED no-`else` `if` whose fall-through
        # success takes the outer exit, a funnel command after a
        # chain that exits on every live path
        # (`[ -n "$TAKE" ] && exit 0 || exit 0`), a funnel command
        # on the line after a trailing `||` (continuation newline),
        # and a skip-gated funnel step whose `build` prerequisite
        # is MISSING or SKIPPED (plus the comment/echo/heredoc/
        # misplaced-flag/empty-heredoc/syntax-only/redirect/
        # disabled/unknown-condition/job-disabled/unreachable/
        # stdin/exit-branch/both-branches-exit/or-chain/nested/
        # nested-noelse/exit-chain/continued/missing-build/
        # skipped-build-plus-real half-landings) all fail. A heredoc FOLLOWED by a genuine
        # invocation (named and empty delimiters), a `-c` command
        # string that genuinely invokes the point, a genuine
        # invocation with a real flag plus a redirection, a step
        # under the planned skip-gated condition with an ENABLED
        # `id: build` step ahead of it (both files, either file,
        # and under a job-level `always()`), a statically-true
        # condition, reachable `&&` chains, a `-e` (no `-s`) interpreter
        # invocation, a funnel BEFORE a branch `exit`, a funnel in the
        # `else` branch, a funnel AFTER a may-exit `if`, a funnel
        # after an `if` whose `else` path survives, a funnel at
        # the tail of a `false && true ||` chain, and a funnel on
        # the line after a trailing `||` whose head fails, all pass.
        # The extractor is grounded on the REAL ci.yml (the
        # `haskell` section spans its steps, not the next job; the run
        # parser finds its real steps; the condition parser finds the
        # live step conditions).
        pending = {"cmd": None, "owner": 6, "status": "staged-pending"}
        scan = self.FROZEN_TASK0_FUNNEL_SCAN
        self.check_funnel_wiring_matches_matrix(
            "\n".join(scan[".github/workflows/ci.yml"]),
            scan[".github/workflows/push-fast.yml"], pending)
        planned = self.funnel_job_texts({("ci", "haskell"),
                                         ("push", "haskell")})
        filled = {"cmd": ("bash scripts/check-funnel-cwd.sh"
                          " --in-container"),
                  "owner": 6}
        self.check_funnel_wiring_matches_matrix(
            planned["ci"], planned["push"], filled)
        block = self.funnel_block_texts()
        self.check_funnel_wiring_matches_matrix(
            block["ci"], block["push"], filled)
        heredoc_real = self.funnel_heredoc_then_real_texts()
        self.check_funnel_wiring_matches_matrix(
            heredoc_real["ci"], heredoc_real["push"], filled)
        genuine_c = self.funnel_bash_c_genuine_texts()
        self.check_funnel_wiring_matches_matrix(
            genuine_c["ci"], genuine_c["push"], filled)
        empty_real = self.funnel_empty_heredoc_then_real_texts()
        self.check_funnel_wiring_matches_matrix(
            empty_real["ci"], empty_real["push"], filled)
        redirect_real = self.funnel_redirect_genuine_texts()
        self.check_funnel_wiring_matches_matrix(
            redirect_real["ci"], redirect_real["push"], filled)
        skip = self.FUNNEL_SKIP_PREDICATE
        skip_both = self.funnel_conditioned_texts(
            skip, skip, ci_build=None, push_build=None)
        self.check_funnel_wiring_matches_matrix(
            skip_both["ci"], skip_both["push"], filled)
        skip_push = self.funnel_conditioned_texts(
            None, skip, push_build=None)
        self.check_funnel_wiring_matches_matrix(
            skip_push["ci"], skip_push["push"], filled)
        skip_ci = self.funnel_conditioned_texts(
            skip, None, ci_build=None)
        self.check_funnel_wiring_matches_matrix(
            skip_ci["ci"], skip_ci["push"], filled)
        job_always = self.funnel_conditioned_texts(
            None, None, "${{ always() }}", "${{ always() }}")
        self.check_funnel_wiring_matches_matrix(
            job_always["ci"], job_always["push"], filled)
        static_true = self.funnel_conditioned_texts(
            "true", "${{ true }}")
        self.check_funnel_wiring_matches_matrix(
            static_true["ci"], static_true["push"], filled)
        chain_true = self.funnel_reachable_chain_texts("true && ")
        self.check_funnel_wiring_matches_matrix(
            chain_true["ci"], chain_true["push"], filled)
        chain_cd = self.funnel_reachable_chain_texts("cd /tmp && ")
        self.check_funnel_wiring_matches_matrix(
            chain_cd["ci"], chain_cd["push"], filled)
        flag_e = self.funnel_flag_e_texts()
        self.check_funnel_wiring_matches_matrix(
            flag_e["ci"], flag_e["push"], filled)
        before_exit = self.funnel_branch_before_exit_texts()
        self.check_funnel_wiring_matches_matrix(
            before_exit["ci"], before_exit["push"], filled)
        else_branch = self.funnel_branch_else_texts()
        self.check_funnel_wiring_matches_matrix(
            else_branch["ci"], else_branch["push"], filled)
        after_if = self.funnel_branch_after_if_texts()
        self.check_funnel_wiring_matches_matrix(
            after_if["ci"], after_if["push"], filled)
        else_survives = self.funnel_else_survives_texts()
        self.check_funnel_wiring_matches_matrix(
            else_survives["ci"], else_survives["push"], filled)
        and_or_chain = self.funnel_and_or_chain_texts()
        self.check_funnel_wiring_matches_matrix(
            and_or_chain["ci"], and_or_chain["push"], filled)
        continued_live = self.funnel_continued_live_texts()
        self.check_funnel_wiring_matches_matrix(
            continued_live["ci"], continued_live["push"], filled)
        # Non-vacuous comment fixture: the flag substring IS present in
        # both haskell sections (a section-substring check would accept
        # this shape) -- only the run-command parse rejects it.
        commented = self.funnel_comment_texts()
        for workflow in ("ci", "push"):
            self.assertIn(self.FUNNEL_FLAG,
                          self.haskell_job_section(commented[workflow]))
        # Non-vacuous echo fixture: the invocation tokens ARE present in
        # uncommented run text in both haskell jobs (a token-only check
        # would accept this shape) -- only the executable-plus-arguments
        # parse rejects it.
        echoed = self.funnel_echo_texts()
        for workflow in ("ci", "push"):
            runs = self.haskell_step_runs(echoed[workflow])
            self.assertTrue(
                any("check-funnel-cwd.sh" in run
                    and "--in-container" in run for run in runs),
                workflow)
        # Non-vacuous heredoc fixture: the funnel line IS present in
        # uncommented run text in both haskell jobs (an executable-parse
        # without heredoc stripping would accept this shape) -- only the
        # body-skipping parse rejects it.
        heredoc = self.funnel_heredoc_texts()
        for workflow in ("ci", "push"):
            runs = self.haskell_step_runs(heredoc[workflow])
            self.assertTrue(
                any("check-funnel-cwd.sh" in run
                    and "--in-container" in run for run in runs),
                workflow)
        # Non-vacuous misplaced-flag fixture: the tokens ARE present as
        # separate uncommented words (an option-skipping parse would
        # accept this shape) -- only the `-c` command-string/$0 model
        # rejects it.
        misplaced = self.funnel_bash_c_texts()
        for workflow in ("ci", "push"):
            runs = self.haskell_step_runs(misplaced[workflow])
            self.assertTrue(
                any("check-funnel-cwd.sh" in run
                    and "--in-container" in run for run in runs),
                workflow)
        # Non-vacuous empty-heredoc fixture: the funnel line IS present in
        # uncommented run text in both haskell jobs (a heredoc parse that
        # drops empty quoted delimiters would accept this shape) -- only
        # the empty-delimiter body-skipping parse rejects it.
        empty_heredoc = self.funnel_empty_heredoc_texts()
        for workflow in ("ci", "push"):
            runs = self.haskell_step_runs(empty_heredoc[workflow])
            self.assertTrue(
                any("check-funnel-cwd.sh" in run
                    and "--in-container" in run for run in runs),
                workflow)
        # Non-vacuous syntax-only fixture: the genuine command-string
        # tokens ARE present as separate uncommented words (a `-c` model
        # without the noexec latch would accept this shape) -- only the
        # `-n`/noexec rejection rejects it.
        syntax_only = self.funnel_bash_n_texts()
        for workflow in ("ci", "push"):
            runs = self.haskell_step_runs(syntax_only[workflow])
            self.assertTrue(
                any("check-funnel-cwd.sh" in run
                    and "--in-container" in run for run in runs),
                workflow)
        # Non-vacuous redirect fixture: the tokens ARE present as separate
        # uncommented words (an argv match without redirection cutting
        # would accept this shape) -- only the redirection-operand cut
        # rejects it.
        redirected = self.funnel_redirect_texts()
        for workflow in ("ci", "push"):
            runs = self.haskell_step_runs(redirected[workflow])
            self.assertTrue(
                any("check-funnel-cwd.sh" in run
                    and "--in-container" in run for run in runs),
                workflow)
        # Non-vacuous disabled fixtures: the genuine invocation IS
        # present in uncommented run text in both haskell jobs (a
        # condition-dropping extractor would accept these shapes) --
        # only the retained step condition rejects them. Both
        # spellings, both step forms, and the job-level form all
        # pin the extraction (the extractor retains the exact
        # condition the evaluator refuses).
        disabled_false = self.funnel_conditioned_texts(
            "false", "false")
        disabled_expr = self.funnel_conditioned_texts(
            "${{ false }}", "${{ false }}")
        dash_disabled = self.funnel_dash_disabled_texts()
        for texts, cond in ((disabled_false, "false"),
                            (disabled_expr, "${{ false }}"),
                            (dash_disabled, "false")):
            for workflow in ("ci", "push"):
                pairs = self.haskell_step_run_conditions(
                    texts[workflow])
                funnels = [pair for pair in pairs
                           if "check-funnel-cwd.sh" in pair[0]
                           and "--in-container" in pair[0]]
                self.assertEqual(len(funnels), 1, workflow)
                self.assertEqual(funnels[0][1], cond, workflow)
        job_disabled = self.funnel_conditioned_texts(
            None, None, "${{ false }}", "${{ false }}")
        for workflow in ("ci", "push"):
            self.assertEqual(
                self.haskell_job_condition(job_disabled[workflow]),
                "${{ false }}", workflow)
            runs = self.haskell_step_runs(job_disabled[workflow])
            self.assertTrue(
                any("check-funnel-cwd.sh" in run
                    and "--in-container" in run for run in runs),
                workflow)
        # Non-vacuous unreachable fixture: the invocation tokens ARE
        # present as separate uncommented words in both haskell jobs
        # (a control-flow-blind splitter would accept this shape) --
        # only the reachability parse rejects it.
        unreachable = self.funnel_unreachable_texts()
        for workflow in ("ci", "push"):
            runs = self.haskell_step_runs(unreachable[workflow])
            self.assertTrue(
                any("check-funnel-cwd.sh" in run
                    and "--in-container" in run for run in runs),
                workflow)
        # Non-vacuous stdin fixture: the tokens ARE present as
        # separate uncommented words in both haskell jobs (an
        # option parse blind to stdin-mode clusters would accept
        # this shape) -- only the stdin latch rejects it.
        stdin_cluster = self.funnel_stdin_cluster_texts()
        for workflow in ("ci", "push"):
            runs = self.haskell_step_runs(stdin_cluster[workflow])
            self.assertTrue(
                any("check-funnel-cwd.sh" in run
                    and "--in-container" in run for run in runs),
                workflow)
        # Non-vacuous exit-branch fixtures: the invocation tokens ARE
        # present as separate uncommented words in both haskell jobs
        # (a termination-blind reachability parse would accept these
        # shapes) -- only the in-scope post-termination deadness
        # rejects them. All four terminator forms pin the extraction.
        exit_branch = self.funnel_exit_branch_texts()
        exit_chain = self.funnel_exit_chain_branch_texts()
        exec_branch = self.funnel_exec_branch_texts()
        exec_chain = self.funnel_exec_chain_branch_texts()
        for texts in (exit_branch, exit_chain, exec_branch,
                      exec_chain):
            for workflow in ("ci", "push"):
                runs = self.haskell_step_runs(texts[workflow])
                self.assertTrue(
                    any("check-funnel-cwd.sh" in run
                        and "--in-container" in run for run in runs),
                    workflow)
        # Non-vacuous merged-termination fixtures: the invocation
        # tokens ARE present as separate uncommented words in both
        # haskell jobs (a single-taken-branch termination parse
        # would accept the both-exits shape) -- only the merged
        # every-reachable-path-terminates rule rejects it.
        both_exits = self.funnel_both_branches_exit_texts()
        for workflow in ("ci", "push"):
            runs = self.haskell_step_runs(both_exits[workflow])
            self.assertTrue(
                any("check-funnel-cwd.sh" in run
                    and "--in-container" in run for run in runs),
                workflow)
        # Non-vacuous accumulated-chain fixture: the invocation
        # tokens ARE present as separate uncommented words in both
        # haskell jobs (a preceding-pipeline-status parse would
        # accept this shape) -- only the accumulated-outcome
        # short-circuit rule rejects it.
        or_skipped = self.funnel_or_chain_skipped_texts()
        for workflow in ("ci", "push"):
            runs = self.haskell_step_runs(or_skipped[workflow])
            self.assertTrue(
                any("check-funnel-cwd.sh" in run
                    and "--in-container" in run for run in runs),
                workflow)
        # Non-vacuous nested/exit-chain/continued fixtures: the
        # invocation tokens ARE present as separate uncommented words
        # in both haskell jobs (a no-merge parse, an exited-paths-
        # retained chain parse, and a newline-splitting parse would
        # each accept its shape) -- only the merged-status, live-
        # path, and continuation-joining rules reject them.
        nested_exit = self.funnel_nested_exit_texts()
        exit_chain = self.funnel_exit_chain_texts()
        continued = self.funnel_continued_chain_texts()
        for texts in (nested_exit, exit_chain, continued):
            for workflow in ("ci", "push"):
                runs = self.haskell_step_runs(texts[workflow])
                self.assertTrue(
                    any("check-funnel-cwd.sh" in run
                        and "--in-container" in run for run in runs),
                    workflow)
        # Non-vacuous nested-no-`else` fixture: the invocation tokens
        # ARE present as separate uncommented words in both haskell
        # jobs (an unknown-merging fall-through parse would accept
        # this shape -- the inner fall-through poisons the outer
        # condition to dynamic) -- only the success-merging
        # fall-through rule rejects it.
        nested_noelse = self.funnel_nested_noelse_texts()
        for texts in (nested_noelse,):
            for workflow in ("ci", "push"):
                runs = self.haskell_step_runs(texts[workflow])
                self.assertTrue(
                    any("check-funnel-cwd.sh" in run
                        and "--in-container" in run for run in runs),
                    workflow)
        # Non-vacuous prerequisite fixtures: the genuine invocation
        # IS present in uncommented run text in both haskell jobs
        # (an id-blind evaluator would accept these shapes) -- only
        # the resolution rule rejects them. The missing-build shape
        # carries the skip predicate with NO `id: build` step; the
        # skipped-build shape carries one under `if: ${{ false }}`.
        missing_build = self.funnel_conditioned_texts(skip, skip)
        skipped_build = self.funnel_conditioned_texts(
            skip, skip, ci_build="${{ false }}",
            push_build="${{ false }}")
        for texts in (missing_build, skipped_build):
            for workflow in ("ci", "push"):
                pairs = self.haskell_step_run_conditions(
                    texts[workflow])
                funnels = [pair for pair in pairs
                           if "check-funnel-cwd.sh" in pair[0]
                           and "--in-container" in pair[0]]
                self.assertEqual(len(funnels), 1, workflow)
                self.assertEqual(funnels[0][1], skip, workflow)
        for workflow in ("ci", "push"):
            triples = self.job_steps(
                skipped_build[workflow], "haskell")
            builds = [triple for triple in triples
                      if triple[2] == "build"]
            self.assertEqual(len(builds), 1, workflow)
            self.assertEqual(builds[0][1], "${{ false }}", workflow)
            self.assertEqual(
                [triple[2] for triple in
                 self.job_steps(missing_build[workflow], "haskell")],
                [None, None])
        # Non-vacuous PR-only fixture: the ci.yml funnel step IS
        # enabled on the PR route and DISABLED on the main route
        # (the same per-route condition evaluation -- a
        # both-files-only check still passes since the step
        # lands in both files) -- only the both-routes leg
        # rejects it.
        pr_only = self.funnel_conditioned_texts(
            "github.event_name == 'pull_request'", None)
        self.assertTrue(
            self.funnel_step_in_haskell_job(pr_only["ci"], "pr"))
        self.assertFalse(
            self.funnel_step_in_haskell_job(pr_only["ci"], "main"))
        self.assertTrue(
            self.funnel_step_in_haskell_job(
                pr_only["push"], "push"))
        # Unit pins for step-id extraction: a dash-line `id:`, a
        # step-indent `id:`, and a `uses:`-only step id all resolve;
        # a deeper `id:` line is block content, never a key; a
        # duplicated `id:` never resolves (fail closed).
        id_text = ("jobs:\n"
                   "  haskell:\n"
                   "    steps:\n"
                   "      - id: first\n"
                   "        run: cabal build all\n"
                   "      - name: Second\n"
                   "        id: second\n"
                   "        uses: actions/cache@v6\n"
                   "      - name: Third\n"
                   "        run: |\n"
                   "          echo id: not-a-key\n")
        self.assertEqual(
            [triple[2] for triple in
             self.job_steps(id_text, "haskell")],
            ["first", "second", None])
        dup_text = ("jobs:\n"
                    "  haskell:\n"
                    "    steps:\n"
                    "      - id: build\n"
                    "        id: build\n"
                    "        run: cabal build all\n"
                    "      - run: cabal test all\n"
                    "        if: steps.build.outcome == 'success'\n")
        dup_triples = self.job_steps(dup_text, "haskell")
        self.assertNotIsInstance(dup_triples[0][2], str)
        dup_steps = [(step_id, cond)
                     for _, cond, step_id in dup_triples]
        for route in ("pr", "main", "push"):
            self.assertFalse(
                self.step_condition_enabled(
                    "steps.build.outcome == 'success'", route,
                    dup_steps, 1),
                route)
        # Unit pins for the heredoc stripper (raw shell text, no YAML
        # layer): `<<-` strips leading TABs only (a space-indented
        # lookalike does NOT terminate); `<<<` is a herestring (no body
        # lines follow, so the next line still executes); a quoted
        # delimiter compares unquoted (quoting only controls expansion --
        # skipped either way); an EMPTY quoted delimiter opens a body
        # ending at the first empty line (bash-grounded), while a MISSING
        # word opens nothing (broken shell -- the line stays code).
        self.assertEqual(
            self.strip_heredoc_bodies(
                "cat <<-EOF\n\tbash scripts/check-funnel-cwd.sh"
                " --in-container\n\tEOF\necho hi"),
            "cat <<-EOF\necho hi")
        self.assertEqual(
            self.strip_heredoc_bodies(
                "cat <<-EOF\nbody\n  EOF\n"
                "bash scripts/check-funnel-cwd.sh --in-container\n"
                "EOF\necho hi"),
            "cat <<-EOF\necho hi")
        self.assertEqual(
            self.strip_heredoc_bodies(
                "cat <<< 'bash scripts/check-funnel-cwd.sh"
                " --in-container'\necho hi"),
            "cat <<< 'bash scripts/check-funnel-cwd.sh"
            " --in-container'\necho hi")
        self.assertEqual(
            self.strip_heredoc_bodies(
                'cat <<"EO"F\nbash scripts/check-funnel-cwd.sh'
                " --in-container\nEOF\necho hi"),
            'cat <<"EO"F\necho hi')
        self.assertEqual(
            self.strip_heredoc_bodies(
                "cat <<''\nbash scripts/check-funnel-cwd.sh"
                " --in-container\n\necho hi"),
            "cat <<''\necho hi")
        self.assertEqual(
            self.strip_heredoc_bodies("cat <<\n"
                                     "bash scripts/check-funnel-cwd.sh"
                                     " --in-container"),
            "cat <<\nbash scripts/check-funnel-cwd.sh --in-container")
        # Unit pins for redirection cutting (raw commands): the flag as a
        # `>`/`2>`/attached operand never reaches argv; a real flag plus a
        # redirection still matches; a quoted `>` is an argument, not an
        # operator.
        self.assertFalse(self.run_text_invokes_funnel(
            "bash scripts/check-funnel-cwd.sh 2> --in-container"))
        self.assertFalse(self.run_text_invokes_funnel(
            "bash scripts/check-funnel-cwd.sh>--in-container"))
        self.assertFalse(self.run_text_invokes_funnel(
            "scripts/check-funnel-cwd.sh > --in-container"))
        self.assertTrue(self.run_text_invokes_funnel(
            "bash scripts/check-funnel-cwd.sh --in-container 2>/tmp/e"))
        self.assertTrue(self.run_text_invokes_funnel(
            "bash scripts/check-funnel-cwd.sh '>' --in-container"))
        # Unit pins for syntax-only rejection (raw commands): `-n` with a
        # script operand, `-o noexec`, and `-n` in a cluster never count;
        # `-n` cleared by a later `+n` (last-wins) and ordinary options
        # (`-e`) still execute; `+s` reads stdin, never the operand.
        self.assertFalse(self.run_text_invokes_funnel(
            "bash -n scripts/check-funnel-cwd.sh --in-container"))
        self.assertFalse(self.run_text_invokes_funnel(
            "bash -o noexec scripts/check-funnel-cwd.sh --in-container"))
        self.assertFalse(self.run_text_invokes_funnel(
            "bash -en scripts/check-funnel-cwd.sh --in-container"))
        self.assertFalse(self.run_text_invokes_funnel(
            "bash +s scripts/check-funnel-cwd.sh --in-container"))
        self.assertTrue(self.run_text_invokes_funnel(
            "bash -n +n scripts/check-funnel-cwd.sh --in-container"))
        self.assertTrue(self.run_text_invokes_funnel(
            "bash -e scripts/check-funnel-cwd.sh --in-container"))
        # Unit pins for the per-route condition evaluator: absent and
        # statically-true conditions enable on all three routes;
        # statically-false disables on all three; the planned skip
        # term enables on all three (per-route: the skip rule
        # governs push runs only -- PR and main run full -- and on
        # push the term holds except on a deliberate skip -- the
        # planned execution); outcome prerequisites
        # enable only with an ENABLED earlier same-job step behind
        # the id (parenthesized/reordered families included);
        # missing/ambiguous/later/disabled prerequisites, job-level
        # prerequisites (no step context), disjunctions, negations,
        # off-path statuses, unknown terms, empty and malformed
        # expressions, and duplicated keys disable everywhere (fail
        # closed).
        skip_term = "needs.route.outputs.skip != 'true'"
        enabled_build = [("build", None)]
        skipped_build_ctx = [("build", "${{ false }}")]
        for route in ("pr", "main", "push"):
            self.assertTrue(
                self.step_condition_enabled(None, route), route)
            self.assertTrue(
                self.step_condition_enabled("true", route), route)
            self.assertTrue(
                self.step_condition_enabled("${{ true }}", route),
                route)
            self.assertFalse(
                self.step_condition_enabled("false", route), route)
            self.assertFalse(
                self.step_condition_enabled("${{ false }}", route),
                route)
            self.assertTrue(
                self.step_condition_enabled(
                    "${{ %s }}" % skip_term, route),
                route)
            self.assertTrue(
                self.step_condition_enabled(
                    self.FUNNEL_SKIP_PREDICATE, route,
                    enabled_build, 1),
                route)
            self.assertTrue(
                self.step_condition_enabled(
                    "success() && steps.build.outcome == 'success'"
                    " && %s" % skip_term, route,
                    enabled_build, 1),
                route)
            self.assertTrue(
                self.step_condition_enabled(
                    "${{ (success()) && (steps['build'].outcome"
                    ' == "success") }}',
                    route, enabled_build, 1),
                route)
            self.assertTrue(
                self.step_condition_enabled(
                    "steps.build.outcome == 'success'", route,
                    [("setup", None), ("build", None)], 2),
                route)
            self.assertTrue(
                self.step_condition_enabled(
                    "steps.build.outcome == 'SUCCESS'", route,
                    [("setup", None), ("build", None)], 2),
                route)
            self.assertTrue(
                self.step_condition_enabled(
                    "steps.build.outcome == 'success'", route,
                    [("setup", None),
                     ("build", "steps.setup.outcome == 'success'")],
                    2),
                route)
            self.assertTrue(
                self.step_condition_enabled(
                    "steps.build.outcome == 'success'", route,
                    [("build", "${{ %s }}" % skip_term)], 1),
                route)
            self.assertFalse(
                self.step_condition_enabled(
                    self.FUNNEL_SKIP_PREDICATE, route),
                route)
            self.assertFalse(
                self.step_condition_enabled(
                    self.FUNNEL_SKIP_PREDICATE, route, [], 0),
                route)
            self.assertFalse(
                self.step_condition_enabled(
                    "steps.build.outcome == 'success'", route,
                    skipped_build_ctx, 1),
                route)
            self.assertFalse(
                self.step_condition_enabled(
                    self.FUNNEL_SKIP_PREDICATE, route,
                    skipped_build_ctx, 1),
                route)
            self.assertFalse(
                self.step_condition_enabled(
                    "steps.build.outcome == 'success'", route,
                    [("other", None)], 1),
                route)
            self.assertFalse(
                self.step_condition_enabled(
                    "steps.build.outcome == 'success'", route,
                    [("build", None)], 0),
                route)
            self.assertFalse(
                self.step_condition_enabled(
                    "steps.build.outcome == 'success'", route,
                    [(None, None), ("build", None)], 0),
                route)
            self.assertFalse(
                self.step_condition_enabled(
                    "steps.build.outcome == 'success'", route,
                    [("build", None), ("build", None)], 2),
                route)
            self.assertFalse(
                self.step_condition_enabled(
                    "steps.build.outcome == 'success'", route,
                    [("setup", "${{ false }}"),
                     ("build", "steps.setup.outcome == 'success'")],
                    2),
                route)
            self.assertEqual(
                self.step_condition_enabled(
                    "steps.build.outcome == 'success'", route,
                    [("build", "github.event_name == 'push'")], 1),
                route in ("main", "push"), route)
            self.assertFalse(
                self.step_condition_enabled(
                    "success() || failure()", route),
                route)
            self.assertFalse(
                self.step_condition_enabled(
                    "${{ !cancelled() }}", route),
                route)
            self.assertFalse(
                self.step_condition_enabled("failure()", route),
                route)
            self.assertFalse(
                self.step_condition_enabled(
                    "success() && failure()", route),
                route)
            self.assertEqual(
                self.step_condition_enabled(
                    "github.event_name == 'push'", route),
                route in ("main", "push"), route)
            # Event/ref terms decide per route (==/!=, either quote
            # style, either operand order, ${{ }}-wrapped and
            # parenthesized forms); ref terms share the shell
            # evaluator's unknown-ref rule (the PR merge-ref shape
            # and the push route's unknown branch ref fail closed
            # to disabled).
            event_cases = [
                ("github.event_name == 'pull_request'",
                 route == "pr"),
                ('github.event_name != "push"',
                 route == "pr"),
                ("'push' == github.event_name",
                 route in ("main", "push")),
                ("${{ github.event_name == 'push' }}",
                 route in ("main", "push")),
                ("(github.event_name == 'push')",
                 route in ("main", "push")),
                ("success() && github.event_name == 'push'",
                 route in ("main", "push")),
                ("github.event_name == 'schedule'",
                 False),
            ]
            for text, want in event_cases:
                self.assertEqual(
                    self.step_condition_enabled(text, route),
                    want, (text, route))
            ref_cases = [
                ("github.ref == 'refs/heads/main'",
                 route == "main"),
                ("github.ref != 'refs/heads/main'",
                 route == "pr"),
                ('"refs/heads/main" == github.ref',
                 route == "main"),
                ("${{ github.ref == 'refs/heads/main' }}",
                 route == "main"),
                ("github.ref == 'refs/pull/7/merge'",
                 False),
                ("github.ref != 'refs/pull/7/merge'",
                 route == "main"),
                ("github.ref == 'refs/heads/other'",
                 False),
                ("success() && github.ref != 'refs/heads/main'",
                 route == "pr"),
            ]
            for text, want in ref_cases:
                self.assertEqual(
                    self.step_condition_enabled(text, route),
                    want, (text, route))
            # `startsWith(github.ref, ...)` terms decide per route
            # (either quote style, ${{ }}-wrapped and
            # parenthesized forms, `&&` conjuncts, `!`-negation):
            # the main ref decides exactly, the PR merge-ref
            # shape decides by prefix fit, and push refs (branch
            # pushes except main, no tags) always start with
            # `refs/heads/`; partly-pinned PR numbers and
            # branch-specific push prefixes fail closed to
            # disabled -- and the indeterminate result survives
            # THROUGH negation (a `!`-gated step on an
            # indeterminate prefix is not proven either;
            # decided-false prefixes still negate to enabled);
            # other functions, reversed arguments, and
            # non-startsWith negations stay unrecognized (a
            # non-leading `!` disables too).
            startswith_cases = [
                ("startsWith(github.ref, 'refs/heads/')",
                 route in ("main", "push")),
                ("startsWith(github.ref, 'refs/pull/')",
                 route == "pr"),
                ('startsWith(github.ref, "refs/heads/")',
                 route in ("main", "push")),
                ("startsWith(github.ref, 'refs/tags/v')",
                 False),
                ("startsWith(github.ref, 'REFS/HEADS/')",
                 route in ("main", "push")),
                ("startsWith(github.ref, 'refs/heads/main')",
                 route == "main"),
                ("startsWith(github.ref, 'refs/pull/12')",
                 False),
                ("!startsWith(github.ref, 'refs/pull/12')",
                 route in ("main", "push")),
                ("${{ !startsWith(github.ref, 'REFS/PULL/12') }}",
                 route in ("main", "push")),
                ("!startsWith(github.ref, 'refs/heads/')",
                 route == "pr"),
                ("!startsWith(github.ref, 'refs/tags/v')",
                 True),
                ("${{ startsWith(github.ref, 'refs/heads/') }}",
                 route in ("main", "push")),
                ("(startsWith(github.ref, 'refs/heads/'))",
                 route in ("main", "push")),
                ("!(startsWith(github.ref, 'refs/heads/'))",
                 route == "pr"),
                ("!!startsWith(github.ref, 'refs/heads/')",
                 route in ("main", "push")),
                ("success() && "
                 "startsWith(github.ref, 'refs/heads/')",
                 route in ("main", "push")),
                ("success() && "
                 "!startsWith(github.ref, 'refs/heads/')",
                 route == "pr"),
                ("github.event_name == 'push' && "
                 "startsWith(github.ref, 'refs/heads/')",
                 route in ("main", "push")),
                ("github.event_name == 'push' && "
                 "startsWith(github.ref, 'refs/tags/v')",
                 False),
                ("github.event_name == 'push' && "
                 "!startsWith(github.ref, 'refs/tags/v')",
                 route in ("main", "push")),
                ("startsWith('refs/heads/', github.ref)",
                 False),
                ("endsWith(github.ref, 'main')",
                 False),
                ("!success()",
                 False),
                ("success() && x!y",
                 False),
            ]
            for text, want in startswith_cases:
                self.assertEqual(
                    self.step_condition_enabled(text, route),
                    want, (text, route))
            self.assertFalse(
                self.step_condition_enabled(
                    "success() && steps.build.outcome == 'failure'",
                    route),
                route)
            self.assertFalse(
                self.step_condition_enabled("", route), route)
            self.assertFalse(
                self.step_condition_enabled("${{ success() ", route),
                route)
            self.assertFalse(
                self.step_condition_enabled(
                    self.DUPLICATE_IF, route),
                route)
        # Unit pins for reachability (raw run texts): statically-dead
        # commands never yield (`false &&`, `true ||`, `if false`,
        # post-`exit`/`exec` in the same scope (including inside a
        # dynamic `if` branch, and including `time`/`command`-wrapped
        # and `exec --`-chained terminations through the shared
        # prefix routine), past an `if` whose every reachable branch
        # terminates, past a short-circuited chain tail (including
        # across a continuation newline, and including static
        # outcomes through `command`), past a NESTED `if` whose
        # every path exits, past a NESTED no-`else` `if` whose
        # fall-through success takes the outer exit, past a chain
        # that exits on every live path, past a merged-status
        # short-circuit (including a fall-through-success `||`
        # skip), past a match-all `$REF` gate (a `*`-pattern `[[`
        # test or `case` arm always fires -- even route-agnostic),
        # loop/non-ref-`case`/function/`[[` bodies, array words);
        # may-executed commands yield (unknown `&&`/`||`
        # predecessors, dynamic `if` sides, pipelines, negation,
        # subshells (including a `command exec --` suite inside),
        # groups, `$(...)` even inside arrays, route-agnostic
        # `$REF`-pattern gates (undecided there -- may-analysis),
        # post-subshell/pipeline `exit` (including `command`- and
        # `time`-wrapped -- a subshell exit never ends the parent),
        # non-executing prefix shapes (lookup/display, unknown
        # option, bare `time`, `time` after `command`),
        # pre-`exit`/`else`/after-`if` branch shapes,
        # surviving-`else` tails, `||`-rescued chains, mixed
        # merged-status `if`s, fall-through `if`s (including an
        # `&&` tail after a success-merging fall-through), joined
        # continuations whose head runs the tail).
        inv = "bash scripts/check-funnel-cwd.sh --in-container"
        dead = [
            "false && %s" % inv,
            "false && %s; true" % inv,
            "true || %s" % inv,
            "true || false || %s" % inv,
            "true || cmd || %s" % inv,
            "if false; then %s; fi" % inv,
            "if true; then a; else %s; fi" % inv,
            "if unk; then a; elif false; then %s; else b; fi" % inv,
            "exit; %s" % inv,
            "command exit 0; %s" % inv,
            "command -p exit 0; %s" % inv,
            "command -- exit 0; %s" % inv,
            "command exec -- exit 0; %s" % inv,
            "exec -- true; %s" % inv,
            "command false && %s" % inv,
            "command true || %s" % inv,
            "time exit 0; %s" % inv,
            "time -p exit 0; %s" % inv,
            "time -- exit 0; %s" % inv,
            "time time exit 0; %s" % inv,
            "time command exit 0; %s" % inv,
            "time FOO=1 exit 0; %s" % inv,
            "FOO=1 time exit 0; %s" % inv,
            "time false && %s" % inv,
            "time true || %s" % inv,
            "true && exit; %s" % inv,
            "if true; then exit; fi; %s" % inv,
            "if true; then exit; else echo; fi; %s" % inv,
            'if [ -n "$TAKE" ]; then exit 0; else exit 0; fi; %s'
            % inv,
            "if unk; then exit; elif unk2; then exit; else exit; fi;"
            " %s" % inv,
            "[ -f x ] && false || exit; %s" % inv,
            'if if [ -n "$TAKE" ]; then exit 0; else true; fi;'
            " then exit 0; fi; %s" % inv,
            'if if [ -n "$TAKE" ]; then exit 0; fi;'
            " then exit 0; fi; %s" % inv,
            '[ -n "$TAKE" ] && exit 0 || exit 0; %s' % inv,
            "cmd && exit || exit; %s" % inv,
            "true ||\n%s" % inv,
            "true && exit ||\n%s" % inv,
            "if unk; then true; else true; fi || %s" % inv,
            "if unk; then false; else false; fi && %s" % inv,
            "if unk; then exit; else true; fi || %s" % inv,
            "if unk; then exit; fi || %s" % inv,
            "{ exit; }; %s" % inv,
            "exec true; %s" % inv,
            "if [ -f x ]; then exit; %s; fi" % inv,
            "if [ -f x ]; then exit && %s; fi" % inv,
            "if [ -f x ]; then exec true; %s; fi" % inv,
            "if [ -f x ]; then exec true && %s; fi" % inv,
            "for i in 1 2; do %s; done" % inv,
            "while true; do %s; done; %s" % (inv, "true"),
            "case x in a) %s;; esac" % inv,
            "case $GITHUB_REF in *) exit 0;; esac; %s" % inv,
            "if [[ $GITHUB_REF == * ]]; then exit; fi; %s" % inv,
            "f() { %s; }" % inv,
            "f() { %s; }; f" % inv,
            "function f { %s; }" % inv,
            "[[ a == b && %s ]]" % inv,
            "x=(%s)" % inv,
            "! true && %s" % inv,
            "set -n; %s" % inv,
            "set -o noexec; %s" % inv,
            "set -euo noexec; %s" % inv,
            "set -on; %s" % inv,
            "set -o -n; %s" % inv,
            "set -n && %s" % inv,
            "set -n || %s" % inv,
            "command set -n; %s" % inv,
            "FOO=1 set -n; %s" % inv,
            "time set -n; %s" % inv,
            "{ set -n; }; %s" % inv,
            "if true; then set -n; fi; %s" % inv,
            "exec set -n; %s" % inv,
            "set -n -o frobnicate; %s" % inv,
        ]
        for text in dead:
            self.assertFalse(self.run_text_invokes_funnel(text), text)
        live = [
            "true && %s" % inv,
            "cd /tmp && %s" % inv,
            "%s && true" % inv,
            "false || %s" % inv,
            "cmd || %s" % inv,
            "%s || true" % inv,
            "false && true || %s" % inv,
            "false && cmd || %s" % inv,
            "true || false || exit; %s" % inv,
            "if true; then %s; fi" % inv,
            "if [ -f x ]; then %s; fi" % inv,
            "if false; then a; else %s; fi" % inv,
            "if unk; then a; else %s; fi" % inv,
            "if false; then a; elif true; then %s; fi" % inv,
            "if false; then a; elif false; then b; else %s; fi" % inv,
            "if false; then exit; else echo; fi; %s" % inv,
            'if [ -n "$TAKE" ]; then exit 0; else echo kept; fi; %s'
            % inv,
            "if unk; then exit; elif unk2; then echo; else exit; fi;"
            " %s" % inv,
            "if unk; then true; else false; fi && %s" % inv,
            "if unk; then true; fi && %s" % inv,
            "if unk; then exit; else true; fi && %s" % inv,
            "if unk; then exit; fi && %s" % inv,
            "false ||\n%s" % inv,
            "true &&\n%s" % inv,
            "cmd &&\n%s" % inv,
            "cmd && exit; %s" % inv,
            "cmd || exit; %s" % inv,
            "! [ -f x ] && %s" % inv,
            "false && exit; %s" % inv,
            "if unk; then exit; fi; %s" % inv,
            "if [ -f x ]; then %s; exit; fi" % inv,
            "if [ -f x ]; then exit; else %s; fi" % inv,
            "if [ -f x ]; then exit; fi; %s" % inv,
            "(exit); %s" % inv,
            "(command exit 0); %s" % inv,
            "(time exit 0); %s" % inv,
            "(command exec -- %s)" % inv,
            "time; %s" % inv,
            "time -p; %s" % inv,
            "time -v foo; %s" % inv,
            "command time exit 0; %s" % inv,
            "command -v exit; %s" % inv,
            "command -x foo; %s" % inv,
            "exec -x foo; %s" % inv,
            "command exec -v foo; %s" % inv,
            "command true && %s" % inv,
            "command false || %s" % inv,
            "exit | cat; %s" % inv,
            "{ %s; }" % inv,
            "! false && %s" % inv,
            "cmd | %s" % inv,
            "%s | cmd" % inv,
            "echo $(%s)" % inv,
            "x=($(%s))" % inv,
            "[[ a == b ]] && %s" % inv,
            "case $GITHUB_REF in refs/heads/*) exit 0;; esac; %s"
            % inv,
            "case $GITHUB_REF in refs/heads/*) %s;; esac" % inv,
            "((x++)) && %s" % inv,
            "exec %s" % inv,
            "FOO=1 exec %s" % inv,
            "exec -- %s" % inv,
            "echo hi & %s" % inv,
            "set +n; %s" % inv,
            "set -n; set +n; %s" % inv,
            "set -o noexec; set +o noexec; %s" % inv,
            "(set -n); %s" % inv,
            "set -n | cat; %s" % inv,
            "if unk; then set -n; fi; %s" % inv,
            "if false; then set -n; fi; %s" % inv,
            "set -euo pipefail; %s" % inv,
            "set -e; %s" % inv,
            "set +e; %s" % inv,
            "set -o errexit; %s" % inv,
            "set -o; %s" % inv,
            "set -- -n; %s" % inv,
            "set - -n; %s" % inv,
            "set foo -n; %s" % inv,
            "set -Z; %s" % inv,
            "set -eZ -n; %s" % inv,
            "set -o frobnicate -n; %s" % inv,
        ]
        for text in live:
            self.assertTrue(self.run_text_invokes_funnel(text), text)
        # Unit pins for stdin mode (raw commands): `-s`/`+s`,
        # separate or clustered, latch stdin mode (no following
        # operand is a script invocation -- probed); `-c` still wins
        # over `-s` in every order and combination (probed); `-e`
        # without `-s` executes.
        stdin_dead = [
            "bash -s scripts/check-funnel-cwd.sh --in-container",
            "bash -es scripts/check-funnel-cwd.sh --in-container",
            "bash -se scripts/check-funnel-cwd.sh --in-container",
            "bash +es scripts/check-funnel-cwd.sh --in-container",
            "bash -s -- scripts/check-funnel-cwd.sh --in-container",
            "sh -es scripts/check-funnel-cwd.sh --in-container",
        ]
        for text in stdin_dead:
            self.assertFalse(self.run_text_invokes_funnel(text), text)
        self.assertTrue(self.run_text_invokes_funnel(
            "bash -s -c 'scripts/check-funnel-cwd.sh --in-container'"))
        self.assertTrue(self.run_text_invokes_funnel(
            "bash -es -c 'scripts/check-funnel-cwd.sh --in-container'"))
        self.assertTrue(self.run_text_invokes_funnel(
            "bash +s -c 'scripts/check-funnel-cwd.sh --in-container'"))
        self.assertTrue(self.run_text_invokes_funnel(
            "bash -sc 'scripts/check-funnel-cwd.sh --in-container'"))
        # Unit pins for the `command` builtin prefix (raw commands):
        # the executing form (`command [-p] [--] cmd [args]`,
        # repeated, over a direct script or an interpreter, through
        # an `exec` chain with `--`/options, inside a subshell) runs
        # its operand -- probed; the `-v`/`-V` lookup/display forms,
        # a bare `command`, and an unknown option never execute --
        # probed; a `VAR=value` word after `command` is the command
        # name (probed 127), never an assignment.
        self.assertTrue(self.run_text_invokes_funnel(
            "command bash scripts/check-funnel-cwd.sh --in-container"))
        self.assertTrue(self.run_text_invokes_funnel(
            "command -p scripts/check-funnel-cwd.sh --in-container"))
        self.assertTrue(self.run_text_invokes_funnel(
            "command -- bash scripts/check-funnel-cwd.sh"
            " --in-container"))
        self.assertTrue(self.run_text_invokes_funnel(
            "command command scripts/check-funnel-cwd.sh"
            " --in-container"))
        self.assertTrue(self.run_text_invokes_funnel(
            "FOO=1 command scripts/check-funnel-cwd.sh --in-container"))
        self.assertTrue(self.run_text_invokes_funnel(
            "command exec -- scripts/check-funnel-cwd.sh"
            " --in-container"))
        self.assertTrue(self.run_text_invokes_funnel(
            "(command exec -- scripts/check-funnel-cwd.sh"
            " --in-container)"))
        self.assertTrue(self.run_text_invokes_funnel(
            "exec -- bash scripts/check-funnel-cwd.sh --in-container"))
        self.assertTrue(self.run_text_invokes_funnel(
            "command exec -c scripts/check-funnel-cwd.sh"
            " --in-container"))
        self.assertTrue(self.run_text_invokes_funnel(
            "exec -a NAME scripts/check-funnel-cwd.sh --in-container"))
        self.assertFalse(self.run_text_invokes_funnel(
            "command -v check-funnel-cwd.sh"))
        self.assertFalse(self.run_text_invokes_funnel(
            "command -V scripts/check-funnel-cwd.sh --in-container"))
        self.assertFalse(self.run_text_invokes_funnel(
            "command -pv check-funnel-cwd.sh"))
        self.assertFalse(self.run_text_invokes_funnel("command"))
        self.assertFalse(self.run_text_invokes_funnel(
            "command -x scripts/check-funnel-cwd.sh --in-container"))
        self.assertFalse(self.run_text_invokes_funnel(
            "command FOO=1 scripts/check-funnel-cwd.sh --in-container"))
        self.assertFalse(self.run_text_invokes_funnel(
            "exec -x scripts/check-funnel-cwd.sh --in-container"))
        self.assertFalse(self.run_text_invokes_funnel(
            "command exec -v check-funnel-cwd.sh"))
        # The planned layout keeps the local side intact: the
        # docker-helper line persists, carrying no CI flag.
        planned_local = ("# stage-6 run-gates.sh excerpt\n"
                         "bash scripts/check-funnel-cwd.sh\n")
        self.assertIn("bash scripts/check-funnel-cwd.sh", planned_local)
        self.assertNotIn(self.FUNNEL_FLAG, planned_local)
        bad = {
            # The flag missing where the matrix says filled.
            "filled-but-step-nowhere":
                (self.funnel_job_texts(set())["ci"],
                 self.funnel_job_texts(set())["push"], filled),
            # A half-landing either way.
            "half-landing-ci-only":
                (planned["ci"],
                 self.funnel_job_texts(set())["push"], filled),
            "half-landing-push-only":
                (self.funnel_job_texts(set())["ci"],
                 planned["push"], filled),
            # The step outside the haskell job (in `c-drivers`).
            "step-in-wrong-job":
                (self.funnel_job_texts({("ci", "elsewhere"),
                                        ("push", "elsewhere")})["ci"],
                 self.funnel_job_texts({("ci", "elsewhere"),
                                        ("push", "elsewhere")})["push"],
                 filled),
            # A filled cell with the file absent.
            "filled-but-file-absent": (planned["ci"], None, filled),
            # A landed step with the cell still pending.
            "landed-but-cell-pending": (planned["ci"], planned["push"],
                                       pending),
            # The flag present in BOTH haskell jobs ONLY IN COMMENTS
            # (with the cell filled): comments never count as landing.
            "comment-only-both-jobs":
                (self.funnel_comment_texts()["ci"],
                 self.funnel_comment_texts()["push"], filled),
            # Comment-only in one file, a real invocation in the other:
            # still a half-landing, not a landing.
            "comment-plus-real-is-half-landing":
                (self.funnel_comment_texts()["ci"],
                 planned["push"], filled),
            # The invocation tokens present in BOTH haskell jobs ONLY as
            # `echo` output text (with the cell filled): mentions never
            # count as landing.
            "echo-only-both-jobs":
                (self.funnel_echo_texts()["ci"],
                 self.funnel_echo_texts()["push"], filled),
            # Echo-only in one file, a real invocation in the other:
            # still a half-landing, not a landing.
            "echo-plus-real-is-half-landing":
                (self.funnel_echo_texts()["ci"],
                 planned["push"], filled),
            # The funnel line present in BOTH haskell jobs ONLY INSIDE
            # a heredoc body (with the cell filled): data never counts
            # as landing.
            "heredoc-only-both-jobs":
                (self.funnel_heredoc_texts()["ci"],
                 self.funnel_heredoc_texts()["push"], filled),
            # Heredoc-only in one file, a real invocation in the other:
            # still a half-landing, not a landing.
            "heredoc-plus-real-is-half-landing":
                (self.funnel_heredoc_texts()["ci"],
                 planned["push"], filled),
            # A `bash -c` shape whose flag lands in $0 in BOTH haskell
            # jobs (with the cell filled): the script gets zero
            # arguments, so this never counts as landing.
            "bash-c-misplaced-flag-both-jobs":
                (self.funnel_bash_c_texts()["ci"],
                 self.funnel_bash_c_texts()["push"], filled),
            # Misplaced-flag in one file, a real invocation in the
            # other: still a half-landing, not a landing.
            "bash-c-misplaced-plus-real-is-half-landing":
                (self.funnel_bash_c_texts()["ci"],
                 planned["push"], filled),
            # The funnel line present in BOTH haskell jobs ONLY INSIDE an
            # EMPTY-quoted-delimiter heredoc body (with the cell filled):
            # data never counts as landing.
            "empty-heredoc-only-both-jobs":
                (self.funnel_empty_heredoc_texts()["ci"],
                 self.funnel_empty_heredoc_texts()["push"], filled),
            # Empty-heredoc-only in one file, a real invocation in the
            # other: still a half-landing, not a landing.
            "empty-heredoc-plus-real-is-half-landing":
                (self.funnel_empty_heredoc_texts()["ci"],
                 planned["push"], filled),
            # A syntax-only (`bash -n -c ...`) invocation in BOTH haskell
            # jobs (with the cell filled): nothing executes, so this never
            # counts as landing.
            "bash-n-syntax-only-both-jobs":
                (self.funnel_bash_n_texts()["ci"],
                 self.funnel_bash_n_texts()["push"], filled),
            # Syntax-only in one file, a real invocation in the other:
            # still a half-landing, not a landing.
            "bash-n-syntax-only-plus-real-is-half-landing":
                (self.funnel_bash_n_texts()["ci"],
                 planned["push"], filled),
            # The flag present in BOTH haskell jobs ONLY as a redirection
            # operand (`> --in-container`: the file is named for the flag,
            # the script gets zero arguments): never counts as landing.
            "redirect-operand-only-both-jobs":
                (self.funnel_redirect_texts()["ci"],
                 self.funnel_redirect_texts()["push"], filled),
            # Redirect-operand in one file, a real invocation in the
            # other: still a half-landing, not a landing.
            "redirect-operand-plus-real-is-half-landing":
                (self.funnel_redirect_texts()["ci"],
                 planned["push"], filled),
            # A statically-DISABLED funnel step (`if: false`) in BOTH
            # haskell jobs (with the cell filled): a disabled step
            # never runs, so this never counts as landing.
            "disabled-false-both-jobs":
                (disabled_false["ci"],
                 disabled_false["push"], filled),
            # The `${{ false }}` spelling in BOTH haskell jobs:
            # likewise disabled, likewise failing.
            "disabled-expr-both-jobs":
                (disabled_expr["ci"],
                 disabled_expr["push"], filled),
            # The dash-form `if: false` in BOTH haskell jobs:
            # likewise disabled, likewise failing.
            "dash-disabled-both-jobs":
                (dash_disabled["ci"],
                 dash_disabled["push"], filled),
            # Disabled in one file, a real invocation in the other
            # (either direction): still a half-landing, not a
            # landing.
            "disabled-plus-real-is-half-landing":
                (disabled_expr["ci"],
                 planned["push"], filled),
            "real-plus-disabled-is-half-landing":
                (planned["ci"],
                 disabled_expr["push"], filled),
            # A disabled JOB (`if: ${{ false }}` on `haskell`) in
            # BOTH files (with the cell filled): no step in a
            # disabled job runs, so this never counts as landing.
            "job-disabled-both-jobs":
                (job_disabled["ci"],
                 job_disabled["push"], filled),
            # A disabled job in one file, a real invocation in the
            # other: still a half-landing, not a landing.
            "job-disabled-plus-real-is-half-landing":
                (job_disabled["ci"],
                 planned["push"], filled),
            # An UNKNOWN step condition in BOTH haskell jobs (with
            # the cell filled): not proven to run (fail closed), so
            # this never counts as landing.
            "unknown-condition-both-jobs":
                (self.funnel_conditioned_texts(
                    "github.event_name == 'push'",
                    "github.event_name == 'push'")["ci"],
                 self.funnel_conditioned_texts(
                    "github.event_name == 'push'",
                    "github.event_name == 'push'")["push"],
                 filled),
            # Unknown-conditioned in one file, a real invocation in
            # the other: still a half-landing, not a landing.
            "unknown-condition-plus-real-is-half-landing":
                (self.funnel_conditioned_texts(
                    "github.event_name == 'push'",
                    "github.event_name == 'push'")["ci"],
                 planned["push"], filled),
            # A PR-ONLY-gated funnel step in ci.yml (with the cell
            # filled and a real invocation in push-fast): the step
            # runs on PR but main -- which runs the full matrix,
            # same as PR -- never runs it, so the both-routes leg
            # fails (a both-files-only check still passes: the
            # step IS present in both files on their own routes).
            "pr-only-gated-ci-funnel":
                (self.funnel_conditioned_texts(
                    "github.event_name == 'pull_request'",
                    None)["ci"],
                 planned["push"], filled),
            # The funnel command UNREACHABLE behind `false &&` in
            # BOTH haskell jobs (with the cell filled): the step
            # exits 0 via the trailing `true` but the funnel never
            # runs, so this never counts as landing.
            "unreachable-behind-false-both-jobs":
                (unreachable["ci"],
                 unreachable["push"], filled),
            # Unreachable in one file, a real invocation in the
            # other: still a half-landing, not a landing.
            "unreachable-plus-real-is-half-landing":
                (unreachable["ci"],
                 planned["push"], filled),
            # A stdin-mode (`-es` cluster) operand in BOTH haskell
            # jobs (with the cell filled): bash reads its program
            # from stdin and the apparent script path is $0, so
            # this never counts as landing.
            "stdin-cluster-only-both-jobs":
                (stdin_cluster["ci"],
                 stdin_cluster["push"], filled),
            # Stdin-mode in one file, a real invocation in the
            # other: still a half-landing, not a landing.
            "stdin-cluster-plus-real-is-half-landing":
                (stdin_cluster["ci"],
                 planned["push"], filled),
            # The funnel command after `exit;` inside a dynamic `if`
            # branch in BOTH haskell jobs (with the cell filled): IF
            # the branch runs, the `exit` ends the step, so the funnel
            # never runs -- never counts as landing.
            "exit-branch-only-both-jobs":
                (exit_branch["ci"],
                 exit_branch["push"], filled),
            # Exit-branch in one file, a real invocation in the
            # other: still a half-landing, not a landing.
            "exit-branch-plus-real-is-half-landing":
                (exit_branch["ci"],
                 planned["push"], filled),
            # `exit && <funnel>` inside a dynamic `if` branch in BOTH
            # jobs: the `exit` terminates before the continuation --
            # never counts as landing.
            "exit-chain-branch-only-both-jobs":
                (exit_chain["ci"],
                 exit_chain["push"], filled),
            "exit-chain-branch-plus-real-is-half-landing":
                (exit_chain["ci"],
                 planned["push"], filled),
            # The funnel command after `exec true;` inside a dynamic
            # `if` branch in BOTH jobs: `exec` replaces the shell --
            # never counts as landing.
            "exec-branch-only-both-jobs":
                (exec_branch["ci"],
                 exec_branch["push"], filled),
            "exec-branch-plus-real-is-half-landing":
                (exec_branch["ci"],
                 planned["push"], filled),
            # `exec true && <funnel>` inside a dynamic `if` branch in
            # BOTH jobs: the `exec` replaces the shell before the
            # continuation -- never counts as landing.
            "exec-chain-branch-only-both-jobs":
                (exec_chain["ci"],
                 exec_chain["push"], filled),
            "exec-chain-branch-plus-real-is-half-landing":
                (exec_chain["ci"],
                 planned["push"], filled),
            # The funnel command after an `if` whose every reachable
            # branch terminates in BOTH haskell jobs (with the cell
            # filled): bash exits successfully WITHOUT reaching the
            # tail on EITHER branch outcome -- never counts as
            # landing.
            "both-branches-exit-only-both-jobs":
                (both_exits["ci"],
                 both_exits["push"], filled),
            # Both-branches-exit in one file, a real invocation in
            # the other: still a half-landing, not a landing.
            "both-branches-exit-plus-real-is-half-landing":
                (both_exits["ci"],
                 planned["push"], filled),
            # The funnel command at the tail of a short-circuited
            # `||` chain (`true || false || <funnel>`) in BOTH
            # haskell jobs (with the cell filled): the leading
            # `true` short-circuits the whole chain, so the funnel
            # never runs -- never counts as landing.
            "or-chain-skipped-only-both-jobs":
                (or_skipped["ci"],
                 or_skipped["push"], filled),
            # Short-circuited chain in one file, a real invocation
            # in the other: still a half-landing, not a landing.
            "or-chain-skipped-plus-real-is-half-landing":
                (or_skipped["ci"],
                 planned["push"], filled),
            # The funnel command after a NESTED `if` whose every
            # path exits in BOTH haskell jobs (with the cell
            # filled): bash exits before the funnel for BOTH values
            # of TAKE -- never counts as landing.
            "nested-exit-only-both-jobs":
                (nested_exit["ci"],
                 nested_exit["push"], filled),
            # Nested-exit in one file, a real invocation in the
            # other: still a half-landing, not a landing.
            "nested-exit-plus-real-is-half-landing":
                (nested_exit["ci"],
                 planned["push"], filled),
            # The funnel command after a NESTED no-`else` `if` in
            # BOTH haskell jobs (with the cell filled): the set path
            # exits inside while the unset path falls through the
            # inner `if` returning 0, so the outer condition holds
            # and the outer `then` exits -- bash never reaches the
            # funnel for EITHER value of TAKE -- never counts as
            # landing.
            "nested-noelse-only-both-jobs":
                (nested_noelse["ci"],
                 nested_noelse["push"], filled),
            # Nested-no-`else` in one file, a real invocation in
            # the other: still a half-landing, not a landing.
            "nested-noelse-plus-real-is-half-landing":
                (nested_noelse["ci"],
                 planned["push"], filled),
            # The funnel command after a chain that exits on every
            # live path in BOTH haskell jobs (with the cell
            # filled): bash never reaches the tail either way --
            # never counts as landing.
            "exit-chain-only-both-jobs":
                (exit_chain["ci"],
                 exit_chain["push"], filled),
            # Exit-chain in one file, a real invocation in the
            # other: still a half-landing, not a landing.
            "exit-chain-plus-real-is-half-landing":
                (exit_chain["ci"],
                 planned["push"], filled),
            # The funnel command on the line after a trailing `||`
            # in BOTH haskell jobs (with the cell filled): bash
            # joins the lines and short-circuits -- never counts
            # as landing.
            "continued-chain-only-both-jobs":
                (continued["ci"],
                 continued["push"], filled),
            # Continued-chain in one file, a real invocation in
            # the other: still a half-landing, not a landing.
            "continued-chain-plus-real-is-half-landing":
                (continued["ci"],
                 planned["push"], filled),
            # A skip-gated funnel step whose `build` prerequisite
            # is MISSING (no `id: build` step) in BOTH haskell jobs
            # (with the cell filled): success is not established --
            # never counts as landing.
            "missing-build-only-both-jobs":
                (missing_build["ci"],
                 missing_build["push"], filled),
            # Missing-build in one file, a real invocation in the
            # other: still a half-landing, not a landing.
            "missing-build-plus-real-is-half-landing":
                (missing_build["ci"],
                 planned["push"], filled),
            # A skip-gated funnel step whose `build` prerequisite
            # is SKIPPED (`if: ${{ false }}`) in BOTH haskell jobs
            # (with the cell filled): a skipped step never succeeds
            # -- never counts as landing.
            "skipped-build-only-both-jobs":
                (skipped_build["ci"],
                 skipped_build["push"], filled),
            # Skipped-build in one file, a real invocation in the
            # other: still a half-landing, not a landing.
            "skipped-build-plus-real-is-half-landing":
                (skipped_build["ci"],
                 planned["push"], filled),
        }
        for name, (ci_text, push_text, cell) in bad.items():
            with self.subTest(shape=name):
                with self.assertRaises(AssertionError):
                    self.check_funnel_wiring_matches_matrix(
                        ci_text, push_text, cell)
        # Extractor grounding on the real ci.yml: the section spans the
        # haskell job's steps (plus its trailing comment block) and
        # stops before the next job. Flag-neutral by design: stage 6
        # legitimately lands the flag inside this very section, so the
        # grounding pins only the SPAN, never the flag state.
        ci_text = (REPO / ".github" / "workflows" / "ci.yml").read_text()
        section = self.haskell_job_section(ci_text)
        self.assertIn("steps:", section)
        self.assertIn("USDT flag-on matrix leg", section)
        self.assertNotIn("haskell-usdt:", section)
        # Run-command grounding on the real ci.yml: the parser finds the
        # haskell job's real steps (flag-neutral by design: stage 6
        # legitimately lands the invocation inside these very steps, so
        # the grounding pins the PARSE, never the flag state).
        runs = self.haskell_step_runs(ci_text)
        self.assertTrue(runs)
        self.assertTrue(any("apt-get" in run for run in runs))
        # Condition grounding on the real ci.yml: the extractor
        # retains the live step conditions (exactly the two OpenSSL
        # cache-hit predicates -- position-free, so the planned
        # unconditioned funnel step keeps this passing) and no
        # job-level condition (the live job carries none).
        pairs = self.haskell_step_run_conditions(ci_text)
        self.assertEqual(len(pairs), len(runs))
        self.assertEqual(
            sorted(cond for _, cond in pairs if cond is not None),
            sorted(["steps.ossl-cache.outputs.cache-hit != 'true'",
                    "steps.ossl-cache.outputs.cache-hit == 'true'"]))
        self.assertIsNone(self.haskell_job_condition(ci_text))

    def check_ci_suite_split_matches_jobs(self, ci_yml_text):
        """The frozen CI suite split as EXECUTED `cabal test`
        invocations on BOTH full-CI routes (PR and main -- the spec
        runs the full matrix on main, same as PR, so a PR-only
        event gate fails): the TARGET ARGUMENTS (+ flags) collected
        from the owning jobs' enabled steps must equal exactly the
        frozen 7-target suite (plain in `haskell`, `--flags=+usdt`
        in `haskell-usdt`) plus the separate non-root storage
        invocation and its `+usdt` variant (each exactly the
        storage target with its live flags). Comments, mentions,
        and strings contribute no invocation (same
        invocation-structure rigor as the funnel check), so a
        commented-out suite or an appended extra target fails; a
        `time`/`command`-wrapped extra (even subshell-wrapped
        through an `exec --` chain) collects through the shared
        prefix routine, and a `time`/`command`-wrapped termination
        ends reachability through that same routine. AND the
        non-root LAUNCH shape behind each storage tuple: the full
        launch form must carry NO leading env assignments and NO
        preceding `GITHUB_WORKSPACE` write/removal earlier in the
        same run block (the frozen form has neither -- any
        `VAR=value` prefix, preceding reassignment (bare,
        `export`, or `readonly ...=...`), or `unset` re-points
        or empties the HOME the payload exports; a bare
        `readonly` mark alone changes no value), the frozen user
        (`runner`),
        the frozen shell (`/bin/bash`), NO extra launch words (no
        `--login` or other mutating flags -- login mode clears the
        inherited GITHUB_WORKSPACE the HOME setup expands), and
        the COMPLETE `-c` payload (the exact frozen command text
        incl. the export-then-`&&` structure -- a
        piped/subshelled/conditionalized/buried HOME setup never
        equals it, since only the exact sequence sets HOME in the
        shell that runs Cabal). A `su root` storage line keeps the
        targets leg passing while the launch leg fails. Sibling
        prefixes (`sudo`/`coproc`/`builtin`, `runuser`) and
        `|`-continuation newlines stay unmodeled: each is a
        conservative miss (an EXTRA `cabal test` smuggled
        exclusively through one of those shapes still escapes the
        exact-set comparison; a staged shape landing there extends
        the collector). The `time` reserved word IS modeled (the
        live demo/c-driver steps already stage it)."""
        seven = list(self.CI_SUITE_TARGETS)
        storage = [self.STORAGE_SUITE]
        runner = self.STORAGE_SU_USER
        shell = self.STORAGE_SU_SHELL
        payload, payload_usdt = self.STORAGE_C_PAYLOADS
        for route in ("pr", "main"):
            self.assertEqual(
                self.cabal_test_invocations_in_job(
                    ci_yml_text, "haskell", route),
                [(seven, []),
                 (storage, ["--test-show-details=direct"])],
                "haskell [%s]" % route)
            self.assertEqual(
                self.cabal_test_invocations_in_job(
                    ci_yml_text, "haskell-usdt", route),
                [(seven, ["--flags=+usdt"]),
                 (storage, ["--flags=+usdt",
                            "--test-show-details=direct"])],
                "haskell-usdt [%s]" % route)
            self.assertEqual(
                self.su_storage_invocations_in_job(
                    ci_yml_text, "haskell", route),
                [((), runner, shell, (), payload, storage,
                  ["--test-show-details=direct"])],
                "haskell storage launch [%s]" % route)
            self.assertEqual(
                self.su_storage_invocations_in_job(
                    ci_yml_text, "haskell-usdt", route),
                [((), runner, shell, (), payload_usdt, storage,
                  ["--flags=+usdt", "--test-show-details=direct"])],
                "haskell-usdt storage launch [%s]" % route)

    def check_local_whole_suite(self, run_gates_text):
        """The local whole-suite invocation executes `cabal test`
        with `all` as the EXACT target token: the executed `cabal
        test` target sets of the runner text equal exactly
        [[`all`]] (Cabal must be the EFFECTIVE container
        command's EXECUTABLE -- after image resolution AND any
        `--entrypoint` override, which EXECUTES in place of the
        command's first word -- not a word anywhere --
        `... IMAGE echo cabal test all ...` and
        `... --entrypoint /bin/echo IMAGE cabal test all ...`
        contribute nothing, as do shell builtins there
        (`--entrypoint=exec`, `command` -- docker execs argv[0]
        directly and cannot run them) -- and token-equal, not
        substring -- `cabal test alligator` parses to
        [`alligator`]; comment/`echo` mentions contribute
        nothing since only executed commands scan)."""
        self.assertEqual(
            [targets for targets, _ in
             self.local_cabal_test_targets_in_text(run_gates_text)],
            [["all"]])

    def test_ci_suite_split_exact(self):
        # The frozen CI suite split: 7 NAMED Cabal targets + the normal
        # and +usdt non-root storage invocations, exactly as CI runs them.
        self.assertEqual(self.by_key["cabal-test-all"]["inputs"],
                         self.CI_SUITE_TARGETS)
        self.assertEqual(len(self.CI_SUITE_TARGETS), 7)
        self.assertEqual(self.by_key["nonroot-storage"]["inputs"],
                         self.NONROOT_STORAGE_INVOCATIONS)
        self.assertEqual(len(self.NONROOT_STORAGE_INVOCATIONS), 2)
        ci_yml = (REPO / ".github" / "workflows" / "ci.yml").read_text()
        # The owning jobs carry no job-level condition (both run
        # unconditionally on their routes -- collection would yield
        # nothing under a disabled job).
        self.assertIsNone(self.job_condition(ci_yml, "haskell"))
        self.assertIsNone(self.job_condition(ci_yml, "haskell-usdt"))
        # The frozen storage strings ARE executable invocations with
        # the expected targets and flags (parsed, not substringed).
        self.assertEqual(
            self.cabal_test_targets_in_run(
                self.NONROOT_STORAGE_INVOCATIONS[0]),
            [(["haskoki-storage-tests"], ["--test-show-details=direct"])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                self.NONROOT_STORAGE_INVOCATIONS[1]),
            [(["haskoki-storage-tests"],
              ["--flags=+usdt", "--test-show-details=direct"])])
        # The frozen `-c` payloads ground in the frozen invocations
        # (parsed out -- the invocation literal stays the single
        # source -- with the frozen user/shell and NO extra launch
        # words).
        for index, want_payload in enumerate(self.STORAGE_C_PAYLOADS):
            with self.subTest(payload=index):
                parsed = self.parse_su_command(shlex.split(
                    self.NONROOT_STORAGE_INVOCATIONS[index])[1:])
                self.assertIsNotNone(parsed)
                user, shell, script, options = parsed
                self.assertEqual(
                    (user, shell, script, options),
                    ("runner", "/bin/bash", want_payload, ()))
        # The ungated planned shape passes on BOTH full-CI routes
        # (PR and main -- the live file carries no event gate, so
        # both collections equal the frozen split; this call IS the
        # both-routes acceptance).
        self.check_ci_suite_split_matches_jobs(ci_yml)
        # Mutation: the ci.yml push trigger narrowed to
        # `branches: ["release"]` (the main trigger removed) --
        # the PR route still collects the frozen split
        # (asserted -- PR stays passing) while the main route
        # collects nothing on either collector in either job
        # (asserted -- the triggers exclude main), so the gate
        # fails.
        released = ci_yml.replace(
            '    branches: ["main"]\n',
            '    branches: ["release"]\n')
        self.assertIn('branches: ["release"]', released)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                released, "haskell", "pr"),
            [(list(self.CI_SUITE_TARGETS), []),
             (["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        for job in ("haskell", "haskell-usdt"):
            self.assertEqual(
                self.cabal_test_invocations_in_job(
                    released, job, "main"),
                [], job)
            self.assertEqual(
                self.su_storage_invocations_in_job(
                    released, job, "main"),
                [], job)
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(released)
        # Mutation: BOTH 7-target invocations COMMENTED OUT in an
        # in-memory ci.yml copy -- the target strings are still
        # present (a whole-file substring check still passes), but
        # the parsed comparison must fail (no executable suite).
        seven_line = "cabal test " + " ".join(self.CI_SUITE_TARGETS)
        self.assertEqual(ci_yml.count(seven_line), 2)
        commented = ci_yml.replace(
            "          " + seven_line, "          # " + seven_line)
        self.assertIn(seven_line, commented)
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(commented)
        # Mutation: `haskoki-storage-tests` APPENDED to the target
        # list of BOTH 7-target invocations -- the frozen substring
        # is still present (a substring check still passes), but the
        # parsed targets no longer equal the frozen 7, so the gate
        # must fail.
        appended = ci_yml.replace(
            seven_line, seven_line + " haskoki-storage-tests")
        self.assertIn(seven_line, appended)
        self.assertEqual(appended.count(seven_line), 2)
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(appended)
        # Mutation: a `command`-prefixed EXTRA storage invocation
        # ADDED before the normal seven-target command -- an executed
        # extra invocation the exact-set comparison must catch (the
        # collector honors executing `command` prefixes, so the added
        # line collects as an extra tuple and the gate fails).
        haskell_seven = ("          " + seven_line +
                         " 2>&1 | tee haskell-test.log")
        self.assertEqual(ci_yml.count(haskell_seven), 1)
        extra_command = ci_yml.replace(
            haskell_seven,
            "          command cabal test haskoki-storage-tests\n" +
            haskell_seven)
        self.assertIn("command cabal test haskoki-storage-tests",
                      extra_command)
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(extra_command)
        # Mutation: a SUBSHELL-wrapped `command exec --` EXTRA storage
        # invocation ADDED before the normal seven-target command --
        # bash executes the extra suite inside the subshell and
        # continues (probed), so the exact-set comparison must catch
        # it (the subshell body parses like any list and the shared
        # prefix routine peels the `command exec --` chain).
        subshell_extra = ci_yml.replace(
            haskell_seven,
            "          (command exec -- cabal test"
            " haskoki-storage-tests)\n" + haskell_seven)
        self.assertIn("(command exec -- cabal test haskoki-storage-tests)",
                      subshell_extra)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                subshell_extra, "haskell", "pr"),
            [(["haskoki-storage-tests"], []),
             (list(self.CI_SUITE_TARGETS), []),
             (["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(subshell_extra)
        # Mutation: `command exit 0` BEFORE the normal seven-target
        # command -- bash ends the step there (probed), SKIPPING the
        # required suites, so the gate must fail (the shared prefix
        # routine models the `command`-wrapped termination, leaving
        # the suites unreachable). The suite TEXT is still present
        # (a termination-blind check still passes).
        command_exit = ci_yml.replace(
            haskell_seven,
            "          command exit 0\n" + haskell_seven)
        self.assertIn(seven_line, command_exit)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                command_exit, "haskell", "pr"), [])
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                command_exit, "haskell", "main"), [])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(command_exit)
        # Mutation: `su runner` -> `su root` in the USDT storage leg
        # -- the collected TARGETS still equal the frozen split (a
        # targets-only comparison passes, asserted below), but the
        # launch user no longer matches the frozen `runner`, so the
        # gate fails on the launch pin.
        usdt_storage = self.NONROOT_STORAGE_INVOCATIONS[1]
        self.assertEqual(ci_yml.count(usdt_storage), 1)
        root_usdt = ci_yml.replace(
            usdt_storage,
            usdt_storage.replace("su runner", "su root", 1))
        self.assertIn("su root", root_usdt)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                root_usdt, "haskell-usdt", "pr"),
            [(list(self.CI_SUITE_TARGETS), ["--flags=+usdt"]),
             (["haskoki-storage-tests"],
              ["--flags=+usdt", "--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(root_usdt)
        # Mutation: `--login` APPENDED to the frozen `su` invocation
        # in the normal storage leg -- login mode CLEARS
        # GITHUB_WORKSPACE from the inherited environment before the
        # shell expands it (man su: clears all but TERM), so HOME
        # ends up wrong/empty; the collected TARGETS still equal
        # the frozen split (asserted below -- a launch-blind check
        # still passes), but the effective option set no longer
        # equals the frozen form, so the gate fails.
        normal_storage = self.NONROOT_STORAGE_INVOCATIONS[0]
        self.assertEqual(ci_yml.count(normal_storage), 1)
        login_mutant = ci_yml.replace(
            normal_storage,
            normal_storage.replace("su runner",
                                   "su runner --login", 1))
        self.assertIn("su runner --login", login_mutant)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                login_mutant, "haskell", "pr"),
            [(list(self.CI_SUITE_TARGETS), []),
             (["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_storage_invocations_in_job(
                login_mutant, "haskell", "pr"),
            [((), "runner", "/bin/bash", ("login",),
              self.STORAGE_C_PAYLOADS[0],
              ["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(login_mutant)
        # Mutation: the HOME export PIPED to `cat` in the normal
        # storage leg -- the pipe runs the export in a subshell, so
        # HOME is UNCHANGED in the shell that runs Cabal (probed
        # under bash, sh, and busybox ash); the suite still
        # executes (the targets leg passes, asserted below), but
        # the `-c` payload no longer equals the frozen command
        # text, so the gate fails.
        piped_home = normal_storage.replace(
            'export HOME="$GITHUB_WORKSPACE" && cabal test',
            'export HOME="$GITHUB_WORKSPACE" | cat && cabal test', 1)
        piped_mutant = ci_yml.replace(normal_storage, piped_home)
        self.assertIn('export HOME="$GITHUB_WORKSPACE" | cat',
                      piped_mutant)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                piped_mutant, "haskell", "pr"),
            [(list(self.CI_SUITE_TARGETS), []),
             (["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(piped_mutant)
        # Mutation: a PR-ONLY event gate before the USDT suites --
        # `if [ "$GITHUB_EVENT_NAME" != pull_request ]; then exit 0;
        # fi` SKIPS both suites on main (probed: silent under event
        # push, runs under pull_request) while PR still runs them;
        # the PR-route collection still equals the frozen split
        # (asserted below -- a single-route check still passes),
        # but the main-route collection loses both suites, so the
        # both-routes gate fails.
        usdt_seven = ("          " + seven_line + " --flags=+usdt"
                      " 2>&1 | tee usdt-test.log")
        self.assertEqual(ci_yml.count(usdt_seven), 1)
        gate_line = ('if [ "$GITHUB_EVENT_NAME" != pull_request ];'
                     " then exit 0; fi")
        gated_usdt = ci_yml.replace(
            usdt_seven, "          " + gate_line + "\n" + usdt_seven)
        self.assertIn(gate_line, gated_usdt)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_usdt, "haskell-usdt", "pr"),
            [(list(self.CI_SUITE_TARGETS), ["--flags=+usdt"]),
             (["haskoki-storage-tests"],
              ["--flags=+usdt", "--test-show-details=direct"])])
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_usdt, "haskell-usdt", "main"), [])
        self.assertEqual(
            self.su_storage_invocations_in_job(
                gated_usdt, "haskell-usdt", "main"), [])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(gated_usdt)
        # Mutation: a MAIN-only ref gate before the USDT suites --
        # `if [ "$GITHUB_REF" = refs/heads/main ]; then exit 0; fi`
        # SKIPS both suites on main (the main route runs at
        # refs/heads/main) while PR runs them (the PR route runs
        # at refs/pull/<n>/merge); the PR-route collection still
        # equals the frozen split (asserted below -- a ref-blind
        # check still passes), but the main-route collection loses
        # both suites, so the both-routes gate fails.
        ref_gate_line = ('if [ "$GITHUB_REF" = refs/heads/main ];'
                         " then exit 0; fi")
        gated_ref = ci_yml.replace(
            usdt_seven, "          " + ref_gate_line + "\n" + usdt_seven)
        self.assertIn(ref_gate_line, gated_ref)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_ref, "haskell-usdt", "pr"),
            [(list(self.CI_SUITE_TARGETS), ["--flags=+usdt"]),
             (["haskoki-storage-tests"],
              ["--flags=+usdt", "--test-show-details=direct"])])
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_ref, "haskell-usdt", "main"), [])
        self.assertEqual(
            self.su_storage_invocations_in_job(
                gated_ref, "haskell-usdt", "main"), [])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(gated_ref)
        # Mutation: a MAIN-only ref-PATTERN gate before the USDT
        # suites -- `if [[ "$GITHUB_REF" == refs/heads/* ]]; then
        # exit 0; fi` SKIPS both suites on main (the main ref
        # matches the prefix pattern, probed) while PR runs them
        # (no merge ref starts with refs/heads/); the PR-route
        # collection still equals the frozen split (asserted
        # below -- a pattern-blind check still passes), but the
        # main-route collection loses both suites, so the
        # both-routes gate fails.
        pattern_gate_line = (
            'if [[ "$GITHUB_REF" == refs/heads/* ]];'
            " then exit 0; fi")
        gated_pattern = ci_yml.replace(
            usdt_seven,
            "          " + pattern_gate_line + "\n" + usdt_seven)
        self.assertIn(pattern_gate_line, gated_pattern)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_pattern, "haskell-usdt", "pr"),
            [(list(self.CI_SUITE_TARGETS), ["--flags=+usdt"]),
             (["haskoki-storage-tests"],
              ["--flags=+usdt", "--test-show-details=direct"])])
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_pattern, "haskell-usdt", "main"), [])
        self.assertEqual(
            self.su_storage_invocations_in_job(
                gated_pattern, "haskell-usdt", "main"), [])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(gated_pattern)
        # Mutation: the MIRROR pattern gate (`!=`) -- `if [[
        # "$GITHUB_REF" != refs/heads/* ]]; then exit 0; fi`
        # SKIPS both suites on PR (no merge ref matches, so the
        # inequality holds and the exit fires) while main runs
        # them; the main-route collection still equals the frozen
        # split (asserted below), but the PR-route collection
        # loses both suites, so the both-routes gate fails.
        pattern_gate_ne = (
            'if [[ "$GITHUB_REF" != refs/heads/* ]];'
            " then exit 0; fi")
        gated_pattern_ne = ci_yml.replace(
            usdt_seven,
            "          " + pattern_gate_ne + "\n" + usdt_seven)
        self.assertIn(pattern_gate_ne, gated_pattern_ne)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_pattern_ne, "haskell-usdt", "pr"), [])
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_pattern_ne, "haskell-usdt", "main"),
            [(list(self.CI_SUITE_TARGETS), ["--flags=+usdt"]),
             (["haskoki-storage-tests"],
              ["--flags=+usdt", "--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(gated_pattern_ne)
        # Mutation: a MAIN-only `case` gate before the USDT suites
        # -- `case $GITHUB_REF in refs/heads/*) exit 0;; esac`
        # SKIPS both suites on main (first-match hits the exit
        # arm) while PR runs them (no arm matches, so the case
        # continues); the PR-route collection still equals the
        # frozen split (asserted below -- a case-blind check
        # still passes), but the main-route collection loses both
        # suites, so the both-routes gate fails.
        case_gate_line = ("case $GITHUB_REF in refs/heads/*)"
                          " exit 0;; esac")
        gated_case = ci_yml.replace(
            usdt_seven,
            "          " + case_gate_line + "\n" + usdt_seven)
        self.assertIn(case_gate_line, gated_case)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_case, "haskell-usdt", "pr"),
            [(list(self.CI_SUITE_TARGETS), ["--flags=+usdt"]),
             (["haskoki-storage-tests"],
              ["--flags=+usdt", "--test-show-details=direct"])])
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_case, "haskell-usdt", "main"), [])
        self.assertEqual(
            self.su_storage_invocations_in_job(
                gated_case, "haskell-usdt", "main"), [])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(gated_case)
        # Mutation: the USDT seven-target command wrapped in a
        # PR-ONLY `case` arm -- `case "$GITHUB_REF" in
        # refs/pull/*/merge) <seven>;; esac` runs the suite on PR
        # (every merge ref matches the full pattern) but SKIPS it
        # on main (refs/heads/main never matches); the PR-route
        # collection still equals the frozen split (asserted
        # below -- PR stays passing), but the main-route collection
        # loses the suite (an undecided-arm body is never proven
        # execution, and here the arm decides False outright), so
        # the both-routes gate fails.
        pr_arm = ('case "$GITHUB_REF" in refs/pull/*/merge)'
                  " %s;; esac" % usdt_seven.strip())
        self.assertEqual(ci_yml.count(usdt_seven), 1)
        gated_arm = ci_yml.replace(
            usdt_seven, "          " + pr_arm)
        self.assertIn("refs/pull/*/merge", gated_arm)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_arm, "haskell-usdt", "pr"),
            [(list(self.CI_SUITE_TARGETS), ["--flags=+usdt"]),
             (["haskoki-storage-tests"],
              ["--flags=+usdt", "--test-show-details=direct"])])
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_arm, "haskell-usdt", "main"),
            [(["haskoki-storage-tests"],
              ["--flags=+usdt", "--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(gated_arm)
        # Mutation: a POSIX-class `case` gate BEFORE the USDT
        # seven-target command -- `case "$GITHUB_REF" in
        # refs/pull/*/merge) : ;; refs/heads/[[:alpha:]]ain)
        # exit 0;; esac` reaches the suite on PR (the first arm
        # takes: every merge ref matches the infix shape) but
        # SKIPS it on main (`[[:alpha:]]` matches the `m` of
        # `main`, so the second arm takes and `exit 0` ends the
        # step -- probed bash); the PR-route collections still
        # equal the frozen split (asserted -- PR stays passing),
        # but the main-route collections are EMPTY, so the
        # both-routes gate fails (a class-blind check credits
        # both routes instead).
        class_gate_line = (
            'case "$GITHUB_REF" in refs/pull/*/merge) : ;;'
            " refs/heads/[[:alpha:]]ain) exit 0;; esac")
        gated_class = ci_yml.replace(
            usdt_seven,
            "          " + class_gate_line + "\n" + usdt_seven)
        self.assertIn("[[:alpha:]]", gated_class)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_class, "haskell-usdt", "pr"),
            [(list(self.CI_SUITE_TARGETS), ["--flags=+usdt"]),
             (["haskoki-storage-tests"],
              ["--flags=+usdt", "--test-show-details=direct"])])
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                gated_class, "haskell-usdt", "main"), [])
        self.assertEqual(
            self.su_storage_invocations_in_job(
                gated_class, "haskell-usdt", "main"), [])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(gated_class)
        # Mutation: a `time`-prefixed EXTRA storage invocation,
        # `-c`-wrapped, ADDED before the USDT seven-target command
        # -- bash executes the extra suite through the `time`
        # reserved word, so the exact-set comparison must catch it
        # (the shared prefix routine peels `time`, and the `-c`
        # string recurses with the route).
        timed_extra = ci_yml.replace(
            usdt_seven,
            "          bash -c 'time cabal test haskoki-storage-tests'\n"
            + usdt_seven)
        self.assertIn(
            "bash -c 'time cabal test haskoki-storage-tests'",
            timed_extra)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                timed_extra, "haskell-usdt", "pr"),
            [(["haskoki-storage-tests"], []),
             (list(self.CI_SUITE_TARGETS), ["--flags=+usdt"]),
             (["haskoki-storage-tests"],
              ["--flags=+usdt", "--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(timed_extra)
        # Mutation: the frozen `su` line prefixed with a
        # `GITHUB_WORKSPACE=/tmp` assignment -- the payload then
        # exports /tmp as HOME, so the launch form no longer
        # equals the frozen prefix-less form; the collected
        # TARGETS still equal the frozen split (asserted below --
        # a launch-blind check still passes), but the launch leg
        # records the env prefix (asserted) and the gate fails.
        prefixed_storage = "GITHUB_WORKSPACE=/tmp " + normal_storage
        prefixed_mutant = ci_yml.replace(
            normal_storage, prefixed_storage)
        self.assertIn(prefixed_storage, prefixed_mutant)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                prefixed_mutant, "haskell", "pr"),
            [(list(self.CI_SUITE_TARGETS), []),
             (["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_storage_invocations_in_job(
                prefixed_mutant, "haskell", "pr"),
            [(("GITHUB_WORKSPACE=/tmp",), "runner", "/bin/bash", (),
              self.STORAGE_C_PAYLOADS[0],
              ["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(prefixed_mutant)
        # Mutation: a SEPARATE `export GITHUB_WORKSPACE=/tmp` line
        # immediately BEFORE the frozen `su` line in the normal
        # storage leg -- the `su` line itself is byte-identical to
        # the frozen form (a collector inspecting only that line
        # still passes), but the same shell then exports /tmp as
        # HOME (probed), so the effective launch form no longer
        # equals the frozen one; the collected TARGETS still equal
        # the frozen split (asserted below -- a launch-blind check
        # still passes), but the launch leg records the preceding
        # override (asserted) and the gate fails.
        override_mutant = ci_yml.replace(
            normal_storage,
            "export GITHUB_WORKSPACE=/tmp\n          "
            + normal_storage)
        self.assertIn("export GITHUB_WORKSPACE=/tmp",
                      override_mutant)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                override_mutant, "haskell", "pr"),
            [(list(self.CI_SUITE_TARGETS), []),
             (["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_storage_invocations_in_job(
                override_mutant, "haskell", "pr"),
            [(("GITHUB_WORKSPACE=/tmp",), "runner", "/bin/bash", (),
              self.STORAGE_C_PAYLOADS[0],
              ["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(override_mutant)
        # Mutation: a SEPARATE `readonly
        # GITHUB_WORKSPACE=/tmp` line immediately BEFORE the
        # frozen `su` line in the normal storage leg -- readonly
        # assignment SETS the value (probed) and pins it, so the
        # payload exports /tmp as HOME; the collected TARGETS
        # still equal the frozen split (asserted below -- a
        # readonly-blind check still passes), but the launch leg
        # records the pin (asserted) and the gate fails.
        readonly_mutant = ci_yml.replace(
            normal_storage,
            "readonly GITHUB_WORKSPACE=/tmp\n          "
            + normal_storage)
        self.assertIn("readonly GITHUB_WORKSPACE=/tmp",
                      readonly_mutant)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                readonly_mutant, "haskell", "pr"),
            [(list(self.CI_SUITE_TARGETS), []),
             (["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_storage_invocations_in_job(
                readonly_mutant, "haskell", "pr"),
            [(("GITHUB_WORKSPACE=/tmp",), "runner", "/bin/bash", (),
              self.STORAGE_C_PAYLOADS[0],
              ["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(readonly_mutant)
        # Mutation: a SEPARATE `unset GITHUB_WORKSPACE` line
        # immediately BEFORE the frozen `su` line in the normal
        # storage leg -- the variable is GONE when the payload
        # expands it, so HOME exports empty; the collected
        # TARGETS still equal the frozen split (asserted below),
        # but the launch leg records the removal (asserted) and
        # the gate fails.
        unset_mutant = ci_yml.replace(
            normal_storage,
            "unset GITHUB_WORKSPACE\n          "
            + normal_storage)
        self.assertIn("unset GITHUB_WORKSPACE", unset_mutant)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                unset_mutant, "haskell", "pr"),
            [(list(self.CI_SUITE_TARGETS), []),
             (["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_storage_invocations_in_job(
                unset_mutant, "haskell", "pr"),
            [((self.LAUNCH_WORKSPACE_UNSET,), "runner", "/bin/bash",
              (),
              self.STORAGE_C_PAYLOADS[0],
              ["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(unset_mutant)
        # Mutation: a SUBSHELL `(readonly GITHUB_WORKSPACE)`
        # line plus a parent-shell `unset GITHUB_WORKSPACE`
        # line immediately BEFORE the frozen `su` line -- the
        # subshell's mark dies with the subshell (probed), so
        # the parent's unset SUCCEEDS and the variable is GONE
        # when the payload expands it; the collected TARGETS
        # still equal the frozen split (asserted below -- a
        # launch-blind check still passes), but the launch leg
        # records the removal (asserted -- a scope-flattening
        # fold lets the dead mark suppress the unset instead)
        # and the gate fails.
        subshell_mutant = ci_yml.replace(
            normal_storage,
            "(readonly GITHUB_WORKSPACE)\n"
            "          unset GITHUB_WORKSPACE\n          "
            + normal_storage)
        self.assertIn("(readonly GITHUB_WORKSPACE)",
                      subshell_mutant)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                subshell_mutant, "haskell", "pr"),
            [(list(self.CI_SUITE_TARGETS), []),
             (["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_storage_invocations_in_job(
                subshell_mutant, "haskell", "pr"),
            [((self.LAUNCH_WORKSPACE_UNSET,), "runner", "/bin/bash",
              (),
              self.STORAGE_C_PAYLOADS[0],
              ["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(subshell_mutant)
        # Mutation: an `if`-gated `readonly GITHUB_WORKSPACE`
        # line plus an UNCONDITIONAL `unset GITHUB_WORKSPACE ||
        # true` line immediately BEFORE the frozen `su` line --
        # the mark runs only where $OPTIONAL is non-empty
        # (probed), so on the empty path the unset SUCCEEDS and
        # the payload exports an EMPTY HOME; the collected
        # TARGETS still equal the frozen split (asserted below),
        # but the launch leg records the removal (asserted -- a
        # branch-flattening fold lets the one-path mark suppress
        # the unset instead) and the gate fails.
        branch_mutant = ci_yml.replace(
            normal_storage,
            'if [ -n "$OPTIONAL" ]; then readonly'
            " GITHUB_WORKSPACE; fi\n"
            "          unset GITHUB_WORKSPACE || true\n          "
            + normal_storage)
        self.assertIn(
            'if [ -n "$OPTIONAL" ]; then readonly'
            " GITHUB_WORKSPACE; fi",
            branch_mutant)
        self.assertEqual(
            self.cabal_test_invocations_in_job(
                branch_mutant, "haskell", "pr"),
            [(list(self.CI_SUITE_TARGETS), []),
             (["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_storage_invocations_in_job(
                branch_mutant, "haskell", "pr"),
            [((self.LAUNCH_WORKSPACE_UNSET,), "runner", "/bin/bash",
              (),
              self.STORAGE_C_PAYLOADS[0],
              ["haskoki-storage-tests"],
              ["--test-show-details=direct"])])
        with self.assertRaises(AssertionError):
            self.check_ci_suite_split_matches_jobs(branch_mutant)
        # Unit pins for the collector (raw run texts): a commented
        # line, an `echo` mention, a quoted string, a `cabal build`
        # line, and an unreachable command contribute nothing; a
        # direct invocation, an `su -c` string (any user), and a
        # `bash -c` string collect with targets/flags split (`--`
        # ends option parsing).
        seven = " ".join(self.CI_SUITE_TARGETS)
        self.assertEqual(
            self.cabal_test_targets_in_run("cabal test " + seven),
            [(list(self.CI_SUITE_TARGETS), [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "cabal test %s --flags=+usdt 2>&1 | tee t.log"
                % seven),
            [(list(self.CI_SUITE_TARGETS), ["--flags=+usdt"])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "su runner -s /bin/bash -c 'cabal test"
                " haskoki-storage-tests --test-show-details=direct'"),
            [(["haskoki-storage-tests"], ["--test-show-details=direct"])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "bash -c 'cabal test haskoki-tests -- -weird-target'"),
            [(["haskoki-tests", "-weird-target"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run("# cabal test " + seven), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "echo 'cabal test %s'" % seven), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "'cabal test %s'" % seven), [])
        self.assertEqual(
            self.cabal_test_targets_in_run("cabal build all"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "false && cabal test " + seven), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "cabal test %s && cabal test haskoki-storage-tests"
                % seven),
            [(list(self.CI_SUITE_TARGETS), []),
             (["haskoki-storage-tests"], [])])
        # Unit pins for the `command` builtin prefix (raw run texts):
        # the executing form (bare, `-p`, `--`, repeated, after an
        # env assignment, over an interpreter string, through an
        # `exec` chain with `--`/options, inside a subshell)
        # collects the underlying invocation; the `-v`/`-V`
        # lookup/display forms, a bare `command`, and an unknown
        # option collect nothing.
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "command cabal test haskoki-storage-tests"),
            [(["haskoki-storage-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "command -p cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "command -- cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "command command cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "FOO=1 command cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "command bash -c 'cabal test haskoki-tests'"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "command su runner -s /bin/bash -c 'cabal test"
                " haskoki-storage-tests'"),
            [(["haskoki-storage-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "command exec -- cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "(command exec -- cabal test haskoki-tests)"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "exec -- cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "command exec -c cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "exec -a NAME cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "exec command cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run("command -v cabal"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run("command -V cabal"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run("command -pv cabal"), [])
        self.assertEqual(self.cabal_test_targets_in_run("command"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "command -x cabal test haskoki-tests"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "command FOO=1 cabal test haskoki-tests"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "exec -x cabal test haskoki-tests"), [])
        self.assertEqual(self.cabal_test_targets_in_run("exec --"), [])
        self.assertEqual(self.cabal_test_targets_in_run("exec"), [])
        # Unit pins for the `time` reserved-word prefix (raw run
        # texts): `time`/`time -p`/`time --` peel to the operand
        # (direct, `-c`-wrapped, through `command`, repeated,
        # after an env assignment, with env after `time`, over an
        # `su` launch); bare `time` shapes, a `-p` after `--`, a
        # second `-p`, and `time` after `command` (a command name
        # there, never the reserved word) collect nothing.
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "time cabal test haskoki-storage-tests"),
            [(["haskoki-storage-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "time -p cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "time -- cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "time -p -- cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "time time cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "bash -c 'time cabal test haskoki-storage-tests'"),
            [(["haskoki-storage-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "time command cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "FOO=1 time cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "time FOO=1 cabal test haskoki-tests"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "time su runner -s /bin/bash -c 'cabal test"
                " haskoki-storage-tests'"),
            [(["haskoki-storage-tests"], [])])
        self.assertEqual(self.cabal_test_targets_in_run("time"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run("time -p"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run("time --"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "time -- -p cabal test haskoki-tests"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "time -p -p cabal test haskoki-tests"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "command time cabal test haskoki-tests"), [])
        # Unit pins for per-route event reachability (raw run texts):
        # a PR-only event gate collects on the PR event and yields
        # nothing on the push event; route-agnostic collection keeps
        # may-analysis (collects); `=`/`test`/reversed/`!` forms
        # decide the same way; a glob `[[` pattern, a second
        # expansion, and non-event tests stay unknown (collect on
        # both routes).
        gate = ('if [ "$GITHUB_EVENT_NAME" != pull_request ];'
                " then exit 0; fi; cabal test haskoki-tests")
        self.assertEqual(
            self.cabal_test_targets_in_run(
                gate, event="pull_request"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(gate, event="push"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(gate),
            [(["haskoki-tests"], [])])
        gate_eq = ('if [ "$GITHUB_EVENT_NAME" = pull_request ];'
                   " then cabal test haskoki-tests; fi")
        self.assertEqual(
            self.cabal_test_targets_in_run(
                gate_eq, event="pull_request"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(gate_eq, event="push"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'test "$GITHUB_EVENT_NAME" != pull_request'
                " && exit 0; cabal test haskoki-tests",
                event="pull_request"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'test "$GITHUB_EVENT_NAME" != pull_request'
                " && exit 0; cabal test haskoki-tests",
                event="push"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'if [ pull_request != "$GITHUB_EVENT_NAME" ];'
                " then exit 0; fi; cabal test haskoki-tests",
                event="push"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'if [ ! "$GITHUB_EVENT_NAME" = pull_request ];'
                " then exit 0; fi; cabal test haskoki-tests",
                event="push"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'if [[ "$GITHUB_EVENT_NAME" != pull_request ]];'
                " then exit 0; fi; cabal test haskoki-tests",
                event="push"), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'if [[ "$GITHUB_EVENT_NAME" == pull* ]];'
                " then exit 0; fi; cabal test haskoki-tests",
                event="push"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'if [ "$GITHUB_EVENT_NAME" != "$OTHER" ];'
                " then exit 0; fi; cabal test haskoki-tests",
                event="push"),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "if [ -f x ]; then exit 0; fi; cabal test haskoki-tests",
                event="push"),
            [(["haskoki-tests"], [])])
        # Unit pins for per-route ref reachability (raw run texts):
        # a main-only ref gate collects on the PR merge-ref shape
        # and yields nothing on the main ref; the push route's
        # unknown ref and route-agnostic collection keep
        # may-analysis (collect); `!=`/`test`/reversed/`!` forms
        # decide the same way; a merge-ref-shaped literal on the PR
        # route, a second expansion, and non-ref tests stay
        # unknown (collect on both routes). A `[[` glob pattern
        # against a LITERAL-decided route behaves like its
        # literal verdict (the `refs/pull/*` gate below never
        # matches the main ref, so the exit never fires).
        main_ref = "refs/heads/main"
        merge_ref = self.PR_MERGE_REF
        ref_gate = ('if [ "$GITHUB_REF" = refs/heads/main ];'
                    " then exit 0; fi; cabal test haskoki-tests")
        self.assertEqual(
            self.cabal_test_targets_in_run(
                ref_gate, event="pull_request", ref=merge_ref),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                ref_gate, event="push", ref=main_ref), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                ref_gate, event="push", ref=None),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(ref_gate),
            [(["haskoki-tests"], [])])
        ref_gate_ne = ('if [ "$GITHUB_REF" != refs/heads/main ];'
                       " then cabal test haskoki-tests; fi")
        self.assertEqual(
            self.cabal_test_targets_in_run(
                ref_gate_ne, event="pull_request", ref=merge_ref),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                ref_gate_ne, event="push", ref=main_ref), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'test "$GITHUB_REF" = refs/heads/main'
                " && exit 0; cabal test haskoki-tests",
                event="pull_request", ref=merge_ref),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'test "$GITHUB_REF" = refs/heads/main'
                " && exit 0; cabal test haskoki-tests",
                event="push", ref=main_ref), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'if [ refs/heads/main = "$GITHUB_REF" ];'
                " then exit 0; fi; cabal test haskoki-tests",
                event="push", ref=main_ref), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'if [ ! "$GITHUB_REF" != refs/heads/main ];'
                " then exit 0; fi; cabal test haskoki-tests",
                event="push", ref=main_ref), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'if [[ "$GITHUB_REF" = refs/heads/main ]];'
                " then exit 0; fi; cabal test haskoki-tests",
                event="push", ref=main_ref), [])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'if [[ "$GITHUB_REF" == refs/pull/* ]];'
                " then exit 0; fi; cabal test haskoki-tests",
                event="push", ref=main_ref),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'if [ "$GITHUB_REF" = refs/pull/7/merge ];'
                " then exit 0; fi; cabal test haskoki-tests",
                event="pull_request", ref=merge_ref),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'if [ "$GITHUB_REF" != "$OTHER" ];'
                " then exit 0; fi; cabal test haskoki-tests",
                event="push", ref=main_ref),
            [(["haskoki-tests"], [])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                'if [ "$GITHUB_REF" == refs/heads/main ];'
                " then exit 0; fi; cabal test haskoki-tests",
                event="push", ref=main_ref),
            [(["haskoki-tests"], [])])
        # Unit pins for per-route ref PATTERNS (raw run texts):
        # the modeled `[[` glob forms (`*`, `prefix*`, `*suffix`
        # -- quote-aware) decide per route on known-ref routes
        # (PR and main); `[` has NO glob semantics (a `*` there
        # is a literal character -- probed -- so the gate never
        # fires); a quoted `[[` pattern is literal (probed --
        # never fires either); unmodeled forms (`?`, classes,
        # infix/multi-`*`, extglob, regex, compounds testing
        # $REF against magic) FIRE on known-ref routes (the gate
        # cannot be proven open -- the assertion fails, never
        # passes) and stay unknown on unknown-ref routes
        # (push/agnostic may-analysis, except match-all `*`,
        # which fires everywhere); `case` alternatives decide
        # the same way per route (first-match, `*` default,
        # alternations, quoted subjects, leading parens, nested
        # cases; a non-ref subject skips, as before; `;&`/`;;&`
        # fallthrough past a continuing body fires).
        one = [(["haskoki-tests"], [])]
        collect = self.cabal_test_targets_in_run
        pattern_gate = (
            'if [[ "$GITHUB_REF" == refs/heads/* ]];'
            " then exit 0; fi; cabal test haskoki-tests")
        self.assertEqual(
            collect(pattern_gate, event="pull_request",
                    ref=merge_ref),
            one)
        self.assertEqual(
            collect(pattern_gate, event="push", ref=main_ref), [])
        self.assertEqual(
            collect(pattern_gate, event="push", ref=None), [])
        self.assertEqual(collect(pattern_gate), one)
        pattern_gate_ne = (
            'if [[ "$GITHUB_REF" != refs/heads/* ]];'
            " then exit 0; fi; cabal test haskoki-tests")
        self.assertEqual(
            collect(pattern_gate_ne, event="pull_request",
                    ref=merge_ref),
            [])
        self.assertEqual(
            collect(pattern_gate_ne, event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect('if [[ "$GITHUB_REF" == refs/pull/* ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="pull_request", ref=merge_ref),
            [])
        self.assertEqual(
            collect('if [[ "$GITHUB_REF" == */merge ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="pull_request", ref=merge_ref),
            [])
        self.assertEqual(
            collect('if [[ "$GITHUB_REF" == */merge ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect('if [[ "$GITHUB_REF" == refs/pull/1* ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="pull_request", ref=merge_ref),
            [])
        self.assertEqual(
            collect('if [[ "$GITHUB_REF" == refs/pull/1* ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            one)
        star_gate = ('if [[ "$GITHUB_REF" == * ]];'
                     " then exit 0; fi; cabal test haskoki-tests")
        self.assertEqual(
            collect(star_gate, event="pull_request",
                    ref=merge_ref),
            [])
        self.assertEqual(
            collect(star_gate, event="push", ref=main_ref), [])
        self.assertEqual(
            collect(star_gate, event="push", ref=None), [])
        self.assertEqual(collect(star_gate), [])
        quoted_gate = (
            'if [[ "$GITHUB_REF" == "refs/heads/*" ]];'
            " then exit 0; fi; cabal test haskoki-tests")
        self.assertEqual(
            collect(quoted_gate, event="pull_request",
                    ref=merge_ref),
            one)
        self.assertEqual(
            collect(quoted_gate, event="push", ref=main_ref), one)
        bracket_star_gate = (
            'if [ "$GITHUB_REF" = refs/heads/* ];'
            " then exit 0; fi; cabal test haskoki-tests")
        self.assertEqual(
            collect(bracket_star_gate, event="pull_request",
                    ref=merge_ref),
            one)
        self.assertEqual(
            collect(bracket_star_gate, event="push",
                    ref=main_ref),
            one)
        infix_gate = (
            'if [[ "$GITHUB_REF" == refs/*/main ]];'
            " then exit 0; fi; cabal test haskoki-tests")
        self.assertEqual(
            collect(infix_gate, event="pull_request",
                    ref=merge_ref),
            [])
        self.assertEqual(
            collect(infix_gate, event="push", ref=main_ref), [])
        self.assertEqual(
            collect(infix_gate, event="push", ref=None), one)
        self.assertEqual(
            collect('if [[ "$GITHUB_REF" == refs/heads/m?in ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        regex_gate = ('if [[ "$GITHUB_REF" =~ ^refs/heads/ ]];'
                      " then exit 0; fi; cabal test haskoki-tests")
        self.assertEqual(
            collect(regex_gate, event="pull_request",
                    ref=merge_ref),
            [])
        self.assertEqual(
            collect(regex_gate, event="push", ref=main_ref), [])
        self.assertEqual(
            collect(regex_gate, event="push", ref=None), one)
        self.assertEqual(
            collect('if [[ "$GITHUB_REF" == a* && $x == b ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect('if [[ "$GITHUB_REF" == abc && $x == b ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect('if [[ ! "$GITHUB_REF" == refs/heads/* ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect('if [[ ! "$GITHUB_REF" == refs/heads/* ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="pull_request", ref=merge_ref),
            [])
        self.assertEqual(
            collect('if [[ ! "$GITHUB_REF" == refs/*/main ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect('if [[ refs/heads/* == "$GITHUB_REF" ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("if [[ \"$GITHUB_REF\" == 'refs/heads/'* ]];"
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect('if [[ "$GITHUB_REF" == "$PATTERN" ]];'
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect("if [[ \"$GITHUB_REF\" == '*' ]];"
                    " then exit 0; fi; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            one)
        case_gate = ("case $GITHUB_REF in refs/heads/*) exit 0;;"
                     " esac; cabal test haskoki-tests")
        self.assertEqual(
            collect(case_gate, event="pull_request",
                    ref=merge_ref),
            one)
        self.assertEqual(
            collect(case_gate, event="push", ref=main_ref), [])
        self.assertEqual(
            collect("case $GITHUB_REF in refs/heads/main) exit 0;;"
                    " *) echo;; esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in refs/heads/main) exit 0;;"
                    " *) echo;; esac; cabal test haskoki-tests",
                    event="pull_request", ref=merge_ref),
            one)
        self.assertEqual(
            collect("case $GITHUB_REF in refs/other/*) exit 0;;"
                    " esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect("case $GITHUB_REF in *) exit 0;;"
                    " esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in *) exit 0;;"
                    " esac; cabal test haskoki-tests"),
            [])
        case_unmod = ("case $GITHUB_REF in refs/*/main) exit 0;;"
                      " esac; cabal test haskoki-tests")
        self.assertEqual(
            collect(case_unmod, event="push", ref=main_ref), [])
        self.assertEqual(
            collect(case_unmod, event="push", ref=None), one)
        self.assertEqual(
            collect("case $GITHUB_REF in refs/*/main) echo;;"
                    " esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect("case $OTHER in refs/heads/*) exit 0;;"
                    " esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            one)
        case_alt = ("case $GITHUB_REF in a|refs/heads/*) exit 0;;"
                    " esac; cabal test haskoki-tests")
        self.assertEqual(
            collect(case_alt, event="push", ref=main_ref), [])
        self.assertEqual(
            collect(case_alt, event="pull_request",
                    ref=merge_ref),
            one)
        self.assertEqual(
            collect('case "$GITHUB_REF" in refs/heads/*) exit 0;;'
                    " esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in (refs/heads/*) exit 0;;"
                    " esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in refs/heads/*) echo one;&"
                    " *) echo;; esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in refs/heads/*)"
                    " case $GITHUB_REF in refs/heads/main)"
                    " exit 0;; esac;;"
                    " esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in esac;"
                    " cabal test haskoki-tests",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect("case $GITHUB_REF in $PAT) exit 0;;"
                    " esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in $PAT) echo;;"
                    " esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            one)
        # Unit pins for full-pattern `case` evaluation (raw run
        # texts): a single-infix-`*` glob decides per route (the
        # PR-only `refs/pull/*/merge` runs its arm on PR and
        # skips it on main -- quoted subject, alternation lists
        # included); a partly-pinned infix (some merge refs fit)
        # stays UNDECIDED on PR and its body is never proven
        # execution there (not credited -- the tail still lives);
        # `?`/class/multi-`*` globs evaluate fully on exact-ref
        # routes and stay undecided on shapes (never credited on
        # known-ref routes, may-analysis on unknown); extglob
        # stays undecided everywhere (never credited on
        # known-ref routes).
        pr_arm_gate = (
            'case "$GITHUB_REF" in refs/pull/*/merge)'
            " cabal test haskoki-tests;; esac")
        self.assertEqual(
            collect(pr_arm_gate, event="pull_request",
                    ref=merge_ref),
            one)
        self.assertEqual(
            collect(pr_arm_gate, event="push", ref=main_ref), [])
        self.assertEqual(
            collect("case $GITHUB_REF in"
                    " refs/other/*|refs/pull/*/merge)"
                    " cabal test haskoki-tests;; esac",
                    event="pull_request", ref=merge_ref),
            one)
        self.assertEqual(
            collect("case $GITHUB_REF in"
                    " refs/other/*|refs/pull/*/merge)"
                    " cabal test haskoki-tests;; esac",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in refs/pull/1*/merge)"
                    " cabal test haskoki-tests;; esac",
                    event="pull_request", ref=merge_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in refs/pull/1*/merge)"
                    " echo;; esac; cabal test haskoki-tests",
                    event="pull_request", ref=merge_ref),
            one)
        self.assertEqual(
            collect("case $GITHUB_REF in refs/heads/m?in)"
                    " cabal test haskoki-tests;; esac",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect("case $GITHUB_REF in refs/heads/x?in)"
                    " cabal test haskoki-tests;; esac",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in refs/heads/[a-z]ain)"
                    " cabal test haskoki-tests;; esac",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect("case $GITHUB_REF in [!r]*/main)"
                    " cabal test haskoki-tests;; esac",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in */heads/*)"
                    " cabal test haskoki-tests;; esac",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect("case $GITHUB_REF in refs/heads/m?in)"
                    " cabal test haskoki-tests;; esac",
                    event="pull_request", ref=merge_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in refs/heads/m?in)"
                    " echo;; esac; cabal test haskoki-tests",
                    event="push", ref=None),
            one)
        # Unit pins for POSIX character classes (raw run texts,
        # all probed bash): `[[:alpha:]]` matches `m` (an
        # `exit 0` arm takes on main) but not `1`; `[[:digit:]]`
        # and `[![:digit:]]` decide likewise; `[^...]` NEGATES
        # (bash, not the stdlib reading); an UNKNOWN class
        # name (`[[:foo:]]`) stays undecided (its suite arm is
        # never proven execution, while its `echo` arm leaves
        # the tail live); classes stay undecided on shape
        # routes too (never credited on known-ref routes).
        self.assertEqual(
            collect("case $GITHUB_REF in"
                    " refs/heads/[[:alpha:]]ain) exit 0;;"
                    " esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in"
                    " refs/heads/[[:alpha:]]ain)"
                    " cabal test haskoki-tests;; esac",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect("case $GITHUB_REF in"
                    " refs/heads/[[:digit:]]ain)"
                    " cabal test haskoki-tests;; esac",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in"
                    " refs/heads/[![:digit:]]ain)"
                    " cabal test haskoki-tests;; esac",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect("case $GITHUB_REF in refs/heads/[^x]ain)"
                    " cabal test haskoki-tests;; esac",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect("case $GITHUB_REF in refs/heads/[^m]ain)"
                    " cabal test haskoki-tests;; esac",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in"
                    " refs/heads/[[:foo:]]ain)"
                    " cabal test haskoki-tests;; esac",
                    event="push", ref=main_ref),
            [])
        self.assertEqual(
            collect("case $GITHUB_REF in"
                    " refs/heads/[[:foo:]]ain)"
                    " echo;; esac; cabal test haskoki-tests",
                    event="push", ref=main_ref),
            one)
        self.assertEqual(
            collect("case $GITHUB_REF in"
                    " refs/heads/[[:alpha:]]ain)"
                    " cabal test haskoki-tests;; esac",
                    event="pull_request", ref=merge_ref),
            [])
        # Unit pins for the launch collector (raw run texts): the two
        # frozen invocations pin fully (user, shell, NO extra launch
        # words, complete payload, targets, flags); every launch
        # deviation is recorded, not dropped (root user, other
        # shell, missing shell flag, login/preserve/whitelist
        # options, surplus operands, and any non-frozen `-c`
        # payload -- missing/buried/extended/piped/subshelled/
        # conditionalized HOME setups); direct `cabal` commands,
        # comments, mentions, and unreachable lines contribute
        # nothing here.
        storage = ["haskoki-storage-tests"]
        payload, payload_usdt = self.STORAGE_C_PAYLOADS
        self.assertEqual(
            self.su_cabal_targets_in_run(
                self.NONROOT_STORAGE_INVOCATIONS[0]),
            [((), "runner", "/bin/bash", (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                self.NONROOT_STORAGE_INVOCATIONS[1]),
            [((), "runner", "/bin/bash", (), payload_usdt, storage,
              ["--flags=+usdt", "--test-show-details=direct"])])
        short_export = ('export HOME="$GITHUB_WORKSPACE"'
                        " && cabal test haskoki-storage-tests")
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su root -s /bin/bash -c '%s'" % short_export),
            [((), "root", "/bin/bash", (), short_export, storage, [])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su runner -s /bin/sh -c '%s'" % short_export),
            [((), "runner", "/bin/sh", (), short_export, storage, [])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su runner --shell=/bin/bash -c '%s'" % short_export),
            [((), "runner", "/bin/bash", (), short_export, storage, [])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su runner -c 'cabal test haskoki-storage-tests'"),
            [((), "runner", None, (),
              "cabal test haskoki-storage-tests", storage, [])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su runner -s /bin/bash -c 'cabal test"
                " haskoki-storage-tests'"),
            [((), "runner", "/bin/bash", (),
              "cabal test haskoki-storage-tests", storage, [])])
        buried = ('true && export HOME="$GITHUB_WORKSPACE"'
                  " && cabal test haskoki-storage-tests")
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su runner -s /bin/bash -c '%s'" % buried),
            [((), "runner", "/bin/bash", (), buried, storage, [])])
        extended = ('export HOME="$GITHUB_WORKSPACE"#suffix'
                    " && cabal test haskoki-storage-tests")
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su runner -s /bin/bash -c '%s'" % extended),
            [((), "runner", "/bin/bash", (), extended, storage, [])])
        piped = ('export HOME="$GITHUB_WORKSPACE" | cat'
                 " && cabal test haskoki-storage-tests")
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su runner -s /bin/bash -c '%s'" % piped),
            [((), "runner", "/bin/bash", (), piped, storage, [])])
        subshelled = ('(export HOME="$GITHUB_WORKSPACE");'
                      " cabal test haskoki-storage-tests")
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su runner -s /bin/bash -c '%s'" % subshelled),
            [((), "runner", "/bin/bash", (), subshelled, storage, [])])
        login = ("su runner --login -s /bin/bash -c '%s'"
                 % short_export)
        self.assertEqual(
            self.su_cabal_targets_in_run(login),
            [((), "runner", "/bin/bash", ("login",), short_export,
              storage, [])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su -l runner -s /bin/bash -c '%s'" % short_export),
            [((), "runner", "/bin/bash", ("login",), short_export,
              storage, [])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su runner -p -s /bin/bash -c '%s'" % short_export),
            [((), "runner", "/bin/bash", ("preserve-environment",),
              short_export, storage, [])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su runner -w FOO -s /bin/bash -c '%s'"
                % short_export),
            [((), "runner", "/bin/bash",
              ("whitelist-environment=FOO",), short_export,
              storage, [])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su runner extra -s /bin/bash -c '%s'"
                % short_export),
            [((), "runner", "/bin/bash", ("arg:extra",), short_export,
              storage, [])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "su runner --frobnicate -s /bin/bash -c '%s'"
                % short_export), [])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "command su runner -s /bin/bash -c '%s'" % payload),
            [((), "runner", "/bin/bash", (), payload, storage,
              ["--test-show-details=direct"])])
        # Leading env is part of the launch form: any prefix is
        # RECORDED (leading, repeated, and after-`time` words --
        # all reach the payload's environment), never discarded.
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "GITHUB_WORKSPACE=/tmp su runner -s /bin/bash"
                " -c '%s'" % payload),
            [(("GITHUB_WORKSPACE=/tmp",), "runner", "/bin/bash",
              (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "A=1 B=2 su runner -s /bin/bash -c '%s'"
                % short_export),
            [(("A=1", "B=2"), "runner", "/bin/bash", (),
              short_export, storage, [])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "time GITHUB_WORKSPACE=/tmp su runner -s /bin/bash"
                " -c '%s'" % payload),
            [(("GITHUB_WORKSPACE=/tmp",), "runner", "/bin/bash",
              (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "time su runner -s /bin/bash -c '%s'" % payload),
            [((), "runner", "/bin/bash", (), payload, storage,
              ["--test-show-details=direct"])])
        # Preceding overrides are part of the launch form too: a
        # `GITHUB_WORKSPACE=...` assignment EARLIER in the same run
        # block persists into the shell the `su` line runs in
        # (probed), so it is RECORDED -- bare or `export` spelled
        # (incl. a `command`-wrapped export), adjacent or after
        # unrelated commands (same shell environment), combined
        # with an inline prefix (preceding first, in run order).
        # Anything else preceding records nothing (assignments to
        # other variables, a transient prefix on another command,
        # a value-less export, an unreachable override), as does an
        # override in ANOTHER run block (a separate scan) or after
        # the `su` line.
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "export GITHUB_WORKSPACE=/tmp\n"
                + self.NONROOT_STORAGE_INVOCATIONS[0]),
            [(("GITHUB_WORKSPACE=/tmp",), "runner", "/bin/bash",
              (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "GITHUB_WORKSPACE=/tmp\n"
                + self.NONROOT_STORAGE_INVOCATIONS[0]),
            [(("GITHUB_WORKSPACE=/tmp",), "runner", "/bin/bash",
              (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "echo hi\nFOO=1\ncd /tmp\n"
                "export GITHUB_WORKSPACE=/tmp\n"
                + self.NONROOT_STORAGE_INVOCATIONS[0]),
            [(("GITHUB_WORKSPACE=/tmp",), "runner", "/bin/bash",
              (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "export GITHUB_WORKSPACE=/a\n"
                "GITHUB_WORKSPACE=/b su runner -s /bin/bash"
                " -c '%s'" % payload),
            [(("GITHUB_WORKSPACE=/a", "GITHUB_WORKSPACE=/b"),
              "runner", "/bin/bash", (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "command export GITHUB_WORKSPACE=/tmp\n"
                + self.NONROOT_STORAGE_INVOCATIONS[0]),
            [(("GITHUB_WORKSPACE=/tmp",), "runner", "/bin/bash",
              (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "rc=0\nexport PATH=/x:$PATH\nFOO=1 BAR=2\n"
                + self.NONROOT_STORAGE_INVOCATIONS[0]),
            [((), "runner", "/bin/bash", (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "GITHUB_WORKSPACE=/tmp echo hi\n"
                + self.NONROOT_STORAGE_INVOCATIONS[0]),
            [((), "runner", "/bin/bash", (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "export GITHUB_WORKSPACE\n"
                + self.NONROOT_STORAGE_INVOCATIONS[0]),
            [((), "runner", "/bin/bash", (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "false && export GITHUB_WORKSPACE=/tmp\n"
                + self.NONROOT_STORAGE_INVOCATIONS[0]),
            [((), "runner", "/bin/bash", (), payload, storage,
              ["--test-show-details=direct"])])
        # Unit pins for the launch-env fold (raw run texts): a
        # preceding `readonly VAR=value` records (it sets AND
        # pins -- probed) and a preceding `unset VAR` records
        # the removal; a bare `readonly VAR` marks silently (the
        # value is unchanged) and every LATER write or `unset`
        # then fails (probed -- nothing records); an `unset`
        # that is later re-exported still records (the restored
        # value is unprovable); function/nameref-mode and
        # invalid-option `unset`, `readonly -f`, and overrides
        # of other variables record nothing.
        frozen_launch = [((), "runner", "/bin/bash", (), payload,
                          storage, ["--test-show-details=direct"])]
        inv0 = self.NONROOT_STORAGE_INVOCATIONS[0]
        recorded = [(("GITHUB_WORKSPACE=/tmp",), "runner",
                     "/bin/bash", (), payload, storage,
                     ["--test-show-details=direct"])]
        removed = [((self.LAUNCH_WORKSPACE_UNSET,), "runner",
                    "/bin/bash", (), payload, storage,
                    ["--test-show-details=direct"])]
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "readonly GITHUB_WORKSPACE=/tmp\n" + inv0),
            recorded)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "command readonly GITHUB_WORKSPACE=/tmp\n" + inv0),
            recorded)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "unset GITHUB_WORKSPACE\n" + inv0),
            removed)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "unset -v GITHUB_WORKSPACE\n" + inv0),
            removed)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "readonly GITHUB_WORKSPACE\n" + inv0),
            frozen_launch)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "readonly GITHUB_WORKSPACE\n"
                "export GITHUB_WORKSPACE=/tmp\n" + inv0),
            frozen_launch)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "readonly GITHUB_WORKSPACE\n"
                "unset GITHUB_WORKSPACE\n" + inv0),
            frozen_launch)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "export GITHUB_WORKSPACE=/tmp\n"
                "readonly GITHUB_WORKSPACE\n" + inv0),
            recorded)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "unset GITHUB_WORKSPACE\n"
                "export GITHUB_WORKSPACE=/tmp\n" + inv0),
            [(("GITHUB_WORKSPACE=<unset>",
               "GITHUB_WORKSPACE=/tmp"),
              "runner", "/bin/bash", (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "unset -f GITHUB_WORKSPACE\n" + inv0),
            frozen_launch)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "unset -n GITHUB_WORKSPACE\n" + inv0),
            frozen_launch)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "unset -vf GITHUB_WORKSPACE\n" + inv0),
            frozen_launch)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "unset -x GITHUB_WORKSPACE\n" + inv0),
            frozen_launch)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "readonly -f GITHUB_WORKSPACE\n" + inv0),
            frozen_launch)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "readonly -p\n" + inv0),
            frozen_launch)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "readonly -p GITHUB_WORKSPACE=/tmp\n" + inv0),
            recorded)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "unset OTHER\n" + inv0),
            frozen_launch)
        # Unit pins for subshell-scoped marks (raw run texts, all
        # probed bash): a `readonly` mark inside `(...)`, a
        # command substitution, a pipeline element, or a
        # backgrounded `&` element dies with that subshell -- a
        # LATER parent-shell `unset` then succeeds and records
        # the removal (only same-shell marks latch the fold); a
        # subshell mark alone records nothing (its write, when
        # valued, still counts -- fail closed).
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "(readonly GITHUB_WORKSPACE)\n"
                "unset GITHUB_WORKSPACE\n" + inv0),
            removed)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "(readonly GITHUB_WORKSPACE)\n" + inv0),
            frozen_launch)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "seen=$(readonly GITHUB_WORKSPACE)\n"
                "unset GITHUB_WORKSPACE\n" + inv0),
            removed)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "readonly GITHUB_WORKSPACE | cat\n"
                "unset GITHUB_WORKSPACE\n" + inv0),
            removed)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "readonly GITHUB_WORKSPACE & wait\n"
                "unset GITHUB_WORKSPACE\n" + inv0),
            removed)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "(readonly GITHUB_WORKSPACE=/tmp)\n" + inv0),
            recorded)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                self.NONROOT_STORAGE_INVOCATIONS[0]
                + "\nexport GITHUB_WORKSPACE=/tmp"),
            [((), "runner", "/bin/bash", (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "export GITHUB_WORKSPACE=/tmp"), [])
        self.assertEqual(
            self.su_cabal_targets_in_run("cabal test " + seven), [])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "# " + self.NONROOT_STORAGE_INVOCATIONS[0]), [])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "echo '%s'" % self.NONROOT_STORAGE_INVOCATIONS[0]),
            [])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "false && " + self.NONROOT_STORAGE_INVOCATIONS[0]),
            [])
        # Unit pins for branch-scoped marks (raw run texts, all
        # probed bash): a `readonly` mark on one reachable
        # branch never ran on the other paths, so a later
        # `unset` there SUCCEEDS and records the removal (only
        # guaranteed marks latch the fold); a valued
        # branch-scoped write records too; a guaranteed mark
        # still suppresses a later conditional `unset`, and a
        # statically-taken branch mark latches; marks on EVERY
        # branch still record a later `unset` (each mark is
        # conditional -- the documented fail-closed
        # over-approximation).
        self.assertEqual(
            self.su_cabal_targets_in_run(
                'if [ -n "$OPTIONAL" ]; then readonly'
                " GITHUB_WORKSPACE; fi\n"
                "unset GITHUB_WORKSPACE || true\n" + inv0),
            removed)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                'if [ -n "$OPTIONAL" ]; then readonly'
                " GITHUB_WORKSPACE=/tmp; fi\n"
                "unset GITHUB_WORKSPACE\n" + inv0),
            [(("GITHUB_WORKSPACE=/tmp",
               "GITHUB_WORKSPACE=<unset>"),
              "runner", "/bin/bash", (), payload, storage,
              ["--test-show-details=direct"])])
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "readonly GITHUB_WORKSPACE\n"
                'if [ -n "$OPTIONAL" ]; then unset'
                " GITHUB_WORKSPACE; fi\n" + inv0),
            frozen_launch)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                "if true; then readonly GITHUB_WORKSPACE; fi\n"
                "unset GITHUB_WORKSPACE\n" + inv0),
            frozen_launch)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                'if [ -n "$OPTIONAL" ]; then unset'
                " GITHUB_WORKSPACE; fi\n" + inv0),
            removed)
        self.assertEqual(
            self.su_cabal_targets_in_run(
                'if [ -n "$OPTIONAL" ]; then readonly'
                " GITHUB_WORKSPACE; else readonly"
                " GITHUB_WORKSPACE; fi\n"
                "unset GITHUB_WORKSPACE\n" + inv0),
            removed)
        # The local whole-suite invocation is the tree's `cabal test
        # all` -- as the EXACT executed target, not a substring.
        run_gates = (REPO / "scripts" / "run-gates.sh").read_text()
        self.check_local_whole_suite(run_gates)
        # Mutation: the executed `cabal test all` replaced by `cabal
        # test alligator` -- the OLD substring check still passes
        # (asserted below), but the exact-token comparison parses
        # [`alligator`] and the gate fails.
        alligator = run_gates.replace("cabal test all",
                                      "cabal test alligator")
        self.assertIn("cabal test all", alligator)
        self.assertEqual(
            [targets for targets, _ in
             self.local_cabal_test_targets_in_text(alligator)],
            [["alligator"]])
        with self.assertRaises(AssertionError):
            self.check_local_whole_suite(alligator)
        # Mutation: the executed `cabal test all` replaced by `echo
        # cabal test all` in the container command -- the WORDS
        # survive (a word-anywhere check still passes, asserted),
        # but Cabal is no longer the container command's
        # EXECUTABLE, so nothing parses and the gate fails.
        echoed = run_gates.replace("cabal test all",
                                   "echo cabal test all")
        self.assertIn("cabal test all", echoed)
        self.assertEqual(
            [targets for targets, _ in
             self.local_cabal_test_targets_in_text(echoed)],
            [])
        with self.assertRaises(AssertionError):
            self.check_local_whole_suite(echoed)
        # Mutation: an `--entrypoint /bin/echo` override ADDED to
        # the whole-suite `docker run` (separate-value form) --
        # the WORDS survive (an entrypoint-blind check still
        # passes, asserted), but the container EXECUTES the echo
        # entrypoint with `cabal test all` as its arguments
        # (probed), so Cabal is never the effective executable,
        # nothing parses, and the gate fails.
        suite_run = '"$IMAGE" cabal test all'
        self.assertEqual(run_gates.count(suite_run), 1)
        entered = run_gates.replace(
            suite_run,
            '--entrypoint /bin/echo "$IMAGE" cabal test all')
        self.assertIn("cabal test all", entered)
        self.assertEqual(
            [targets for targets, _ in
             self.local_cabal_test_targets_in_text(entered)],
            [])
        with self.assertRaises(AssertionError):
            self.check_local_whole_suite(entered)
        # Mutation: an `--entrypoint=exec` override ADDED to the
        # whole-suite `docker run` -- docker execs the entrypoint
        # binary DIRECTLY, and no `exec` binary exists to run, so
        # the container never reaches Cabal (a collector stripping
        # `exec` as shell syntax still credits it -- asserted
        # empty here); the WORDS survive (asserted), but nothing
        # parses and the gate fails.
        execed = run_gates.replace(
            suite_run,
            '--entrypoint=exec "$IMAGE" cabal test all')
        self.assertIn("cabal test all", execed)
        self.assertEqual(
            [targets for targets, _ in
             self.local_cabal_test_targets_in_text(execed)],
            [])
        with self.assertRaises(AssertionError):
            self.check_local_whole_suite(execed)
        # Mutation: an `--entrypoint command` override (separate
        # form, another shell builtin docker cannot run) -- same
        # expectations (never credited, gate fails).
        commanded = run_gates.replace(
            suite_run,
            '--entrypoint command "$IMAGE" cabal test all')
        self.assertIn("cabal test all", commanded)
        self.assertEqual(
            [targets for targets, _ in
             self.local_cabal_test_targets_in_text(commanded)],
            [])
        with self.assertRaises(AssertionError):
            self.check_local_whole_suite(commanded)
        # Mutation: `--dry-run` ADDED to the executed `cabal test
        # all` -- Cabal then prints its plan instead of running
        # the suites, so the WORDS survive (a flag-blind check
        # still passes, asserted) but nothing executes: nothing
        # parses and the gate fails.
        planned = run_gates.replace("cabal test all",
                                    "cabal test all --dry-run")
        self.assertIn("cabal test all", planned)
        self.assertEqual(
            [targets for targets, _ in
             self.local_cabal_test_targets_in_text(planned)],
            [])
        with self.assertRaises(AssertionError):
            self.check_local_whole_suite(planned)
        # Mutation: `--test-wrapper=/bin/true` ADDED to the
        # executed `cabal test all` -- Cabal hands the test
        # executable to the wrapper, which returns success
        # WITHOUT running it, so the WORDS survive (a
        # flag-blind check still passes, asserted) but nothing
        # executes: nothing parses and the gate fails.
        wrapped = run_gates.replace(
            "cabal test all", "cabal test all --test-wrapper=/bin/true")
        self.assertIn("cabal test all", wrapped)
        self.assertEqual(
            [targets for targets, _ in
             self.local_cabal_test_targets_in_text(wrapped)],
            [])
        with self.assertRaises(AssertionError):
            self.check_local_whole_suite(wrapped)
        # Unit pins for the docker-args helper (raw stub vectors,
        # starting at the subcommand): the container command
        # resolves AFTER the image and Cabal must be its EXECUTABLE
        # (a `-c` string stays ONE element, never split);
        # `alligator` never equals `all`; `echo`/`sh` container
        # commands, non-`test` verbs, non-`run` subcommands, and
        # unparseable options contribute nothing.
        docker_args = self.cabal_test_targets_in_docker_args
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "--enable-tests"]),
            [(["all"], ["--enable-tests"])])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test",
                 "alligator"]),
            [(["alligator"], [])])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "--network", "host", "-v",
                 "/w:/work", "-w", "/work", "--user", "1000:1000",
                 "img", "cabal", "test", "all"]),
            [(["all"], [])])
        self.assertEqual(
            docker_args(
                ["run", "-v/w:/work", "--network=host", "-it",
                 "img", "cabal", "test", "all"]),
            [(["all"], [])])
        self.assertEqual(
            docker_args(
                ["run", "img", "sh", "-c",
                 "cabal update && cabal test all"]), [])
        self.assertEqual(
            docker_args(["run", "img", "cabal", "build", "all"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "echo", "cabal", "test",
                 "all"]),
            [])
        self.assertEqual(docker_args(["run", "img"]), [])
        self.assertEqual(
            docker_args(["inspect", "--format", "{{.Id}}", "img"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--frobnicate", "img", "cabal", "test",
                 "all"]),
            [])
        self.assertEqual(
            docker_args(["run", "--rm=x", "img", "cabal", "test",
                       "all"]),
            [])
        # Execution-suppressing flags (raw stub vectors): a
        # `--dry-run` plan (bare or `=`-attached, any position)
        # never counts as a run through EITHER consumer of the
        # shared routine (matrix vectors here, the direct-run
        # witness identically); `-n` is NOT a cabal dry-run
        # spelling (grounded in cabal's option table) and stays
        # accepted, as does every other flag.
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "--dry-run"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test",
                 "--dry-run", "all"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "--dry-run=true"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "-n"]),
            [(["all"], ["-n"])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "cabal test all --dry-run"),
            [])
        # Execution-redirecting flags (raw stub vectors): a
        # `--test-wrapper` (bare, `=`-attached, or separate-value
        # -- the last also lands in the targets) hands the test
        # executable to another program instead of running it,
        # and the project-tree redirectors (`--builddir`,
        # `--project-file`, `--ignore-project` incl. its `-z`
        # short and `-z`-led clusters) re-point what is tested
        # -- none counts as a run through EITHER consumer of the
        # shared routine; verbosity, logging, test-option, and
        # build-configuration flags still count (no
        # over-blocking).
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "--test-wrapper=/bin/true"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test",
                 "--test-wrapper", "all"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "--test-wrapper", "/bin/true"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "--builddir=/tmp/other"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "--project-file=/tmp/other/cabal.project"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "--ignore-project"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all", "-z"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "-z3"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "--test-show-details=direct"]),
            [(["all"], ["--test-show-details=direct"])])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "--test-option=--color"]),
            [(["all"], ["--test-option=--color"])])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "cabal", "test", "all",
                 "--test-log=out.log"]),
            [(["all"], ["--test-log=out.log"])])
        self.assertEqual(
            self.cabal_test_targets_in_run(
                "cabal test all --test-wrapper=/bin/true"),
            [])
        # Unit pins for the effective entrypoint (raw stub
        # vectors): an `--entrypoint` override (separate or
        # `=`-attached -- docker's only spellings, probed)
        # EXECUTES in place of the command's first word, so an
        # echo override never yields Cabal; a cabal override DOES
        # (the container runs `cabal test all`); repeats are
        # last-wins (probed); an EMPTY override resets to the
        # image default, so the command's own executable counts
        # again (probed).
        self.assertEqual(
            docker_args(
                ["run", "--rm", "--entrypoint", "/bin/echo", "img",
                 "cabal", "test", "all"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "--entrypoint=/bin/echo", "img",
                 "cabal", "test", "all"]),
            [])
        # Shell builtins as the entrypoint (or the container
        # executable) never credit: docker execs argv[0] directly
        # and cannot run them as a shell would (`exec`,
        # `command`, `VAR=value` words alike); `time`/`timeout`
        # DO (real operand-executing binaries).
        self.assertEqual(
            docker_args(
                ["run", "--rm", "--entrypoint=exec", "img",
                 "cabal", "test", "all"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "--entrypoint", "command", "img",
                 "cabal", "test", "all"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "exec", "cabal", "test",
                 "all"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "FOO=1", "cabal", "test",
                 "all"]),
            [])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "img", "timeout", "60", "cabal",
                 "test", "all"]),
            [(["all"], [])])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "--entrypoint", "cabal", "img",
                 "test", "all"]),
            [(["all"], [])])
        self.assertEqual(
            docker_args(
                ["run", "--entrypoint", "/bin/echo",
                 "--entrypoint", "cabal", "img", "test", "all"]),
            [(["all"], [])])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "--entrypoint=", "img", "cabal",
                 "test", "all"]),
            [(["all"], [])])
        self.assertEqual(
            docker_args(
                ["run", "--rm", "--entrypoint", "", "img", "cabal",
                 "test", "all"]),
            [(["all"], [])])
        # Unit pins for the shell-vector helper (raw shell argvs):
        # the live `timeout ... docker run ...` shape resolves to
        # its container command (outer wrappers strip with the
        # shared host-side rigor); the container side inspects
        # docker's resolved executable directly (`time` peels as
        # the operand-executing binary it is there, while `exec`
        # and `VAR=` words never strip); `echo`/`sudo`
        # executables, `sudo docker ...`, a missing image, and a
        # direct non-cabal command contribute nothing; a direct
        # `cabal test` counts by the same executable rule.
        shell_argv = self.cabal_test_targets_in_argv
        self.assertEqual(
            shell_argv(
                ["timeout", "-s", "KILL", "2400", "docker", "run",
                 "--rm", "--network", "host", "-v", "/w:/work",
                 "-w", "/work", "img", "cabal", "test", "all"]),
            [(["all"], [])])
        self.assertEqual(
            shell_argv(
                ["docker", "run", "--rm", "img", "cabal", "test",
                 "all"]),
            [(["all"], [])])
        self.assertEqual(
            shell_argv(
                ["timeout", "-s", "KILL", "2400", "docker", "run",
                 "--rm", "img", "echo", "cabal", "test", "all"]),
            [])
        self.assertEqual(
            shell_argv(
                ["timeout", "-s", "KILL", "2400", "docker", "run",
                 "--rm", "--entrypoint", "/bin/echo", "img",
                 "cabal", "test", "all"]),
            [])
        self.assertEqual(
            shell_argv(
                ["docker", "run", "--entrypoint=/bin/echo", "img",
                 "cabal", "test", "all"]),
            [])
        self.assertEqual(
            shell_argv(
                ["docker", "run", "--entrypoint=exec", "img",
                 "cabal", "test", "all"]),
            [])
        self.assertEqual(
            shell_argv(
                ["docker", "run", "--entrypoint", "command", "img",
                 "cabal", "test", "all"]),
            [])
        self.assertEqual(
            shell_argv(
                ["docker", "run", "--rm", "img", "exec", "cabal",
                 "test", "all"]),
            [])
        self.assertEqual(
            shell_argv(
                ["docker", "run", "--entrypoint", "cabal", "img",
                 "test", "all"]),
            [(["all"], [])])
        self.assertEqual(
            shell_argv(["echo", "cabal", "test", "all"]), [])
        self.assertEqual(
            shell_argv(
                ["sudo", "docker", "run", "img", "cabal", "test",
                 "all"]),
            [])
        self.assertEqual(
            shell_argv(
                ["docker", "run", "--rm", "img", "time", "cabal",
                 "test", "all"]),
            [(["all"], [])])
        self.assertEqual(
            shell_argv(
                ["time", "docker", "run", "img", "cabal", "test",
                 "all"]),
            [(["all"], [])])
        self.assertEqual(
            shell_argv(["cabal", "test", "all"]), [(["all"], [])])
        self.assertEqual(
            shell_argv(["docker", "run", "--rm"]), [])
        self.assertEqual(
            shell_argv(["timeout", "docker", "run", "img", "cabal",
                        "test", "all"]),
            [])
        # Unit pins for the docker-argv log parser: joined `"$*"`
        # lines ignored, one vector per `T0ARGV-END`, args with
        # spaces kept whole.
        self.assertEqual(
            self.docker_argvs(
                "run --rm img cabal test all\n"
                "T0ARGV run\n"
                "T0ARGV --rm\n"
                "T0ARGV img\n"
                "T0ARGV cabal\n"
                "T0ARGV test\n"
                "T0ARGV all\n"
                "T0ARGV-END\n"
                "run --rm img sh -c"
                " BENCH_BIN=$(cabal list-bin x) && test -x y\n"
                "T0ARGV run\n"
                "T0ARGV --rm\n"
                "T0ARGV img\n"
                "T0ARGV sh\n"
                "T0ARGV -c\n"
                "T0ARGV BENCH_BIN=$(cabal list-bin x) && test -x y\n"
                "T0ARGV-END\n"),
            [["run", "--rm", "img", "cabal", "test", "all"],
             ["run", "--rm", "img", "sh", "-c",
              "BENCH_BIN=$(cabal list-bin x) && test -x y"]])

    def test_ci_push_presence_split(self):
        # HLint ratchet + non-root storage are PRESENT as CI-side push
        # executions (owner 6 pinned LIVE -- durable; their stage-0
        # pending shape is snapshotted on fixture data in
        # test_task0_matrix_shape_snapshot, since stage 6 legitimately
        # fills these cells) ...
        for key in ("hlint-ratchet", "nonroot-storage"):
            cell = self.by_key[key]["cells"]["ci_push"]
            self.assertEqual(cell["owner"], 6, key)
        # ... while PR-only rows are asserted ABSENT from push.
        pr_rows = [row for row in self.matrix["rows"]
                   if self.classify_row(row) == "pr"]
        self.assertTrue(pr_rows)
        for row in pr_rows:
            cell = row["cells"]["ci_push"]
            self.assertEqual(cell["owner"], "none", row["key"])
            self.assertTrue(
                cell["cmd"].startswith("n/a (asserted ABSENT from push)"),
                row["key"])
        # ... AND both execute as ACTUAL haskell-job invocations in
        # the live ci.yml (ownership alone would pass with either
        # step deleted -- the mutation legs below prove these
        # assertions are load-bearing), with the SAME assertions
        # extending to push-fast.yml once its owning cells fill
        # (pending-aware: absent-while-pending passes,
        # filled-requires-present).
        ci_text = (REPO / ".github" / "workflows" / "ci.yml").read_text()
        push_fast = REPO / ".github" / "workflows" / "push-fast.yml"
        push_text = push_fast.read_text() if push_fast.is_file() else None
        hlint_cell = self.by_key["hlint-ratchet"]["cells"]["ci_push"]
        storage_cell = self.by_key["nonroot-storage"]["cells"]["ci_push"]
        self.check_push_presence_matches_matrix(
            ci_text, push_text, hlint_cell, storage_cell)
        # Mutation: the ENTIRE HLint step removed from an in-memory
        # ci.yml copy -- the ownership assertions above still pass
        # (they read the matrix, not the workflow), but the
        # invocation check must fail, while the storage invocation
        # stays detected (each assertion is independently
        # load-bearing).
        hlint_start = ci_text.index(
            "      - name: HLint ratchet (no new hints)\n")
        hlint_end = ci_text.index("\n      - name: Build and test\n")
        self.assertIn("/tmp/hlint-", ci_text[hlint_start:hlint_end])
        no_hlint = ci_text[:hlint_start] + ci_text[hlint_end + 1:]
        self.assertNotIn("/tmp/hlint-", self.haskell_job_section(no_hlint))
        self.assertFalse(
            self.hlint_invoked_in_haskell_job(no_hlint, "pr"))
        self.assertTrue(
            self.storage_invoked_in_haskell_job(no_hlint, "pr"))
        with self.assertRaises(AssertionError):
            self.check_push_presence_matches_matrix(
                no_hlint, push_text, hlint_cell, storage_cell)
        # Mutation: the non-root storage line removed from the live
        # job -- mirrored expectations (storage undetected, HLint
        # stays detected, the gate fails).
        storage_line = self.NONROOT_STORAGE_INVOCATIONS[0]
        self.assertEqual(
            sum(1 for line in ci_text.splitlines()
                if storage_line in line),
            1)
        no_storage = "\n".join(
            line for line in ci_text.splitlines()
            if storage_line not in line)
        self.assertFalse(
            self.storage_invoked_in_haskell_job(no_storage, "pr"))
        self.assertTrue(
            self.hlint_invoked_in_haskell_job(no_storage, "pr"))
        with self.assertRaises(AssertionError):
            self.check_push_presence_matches_matrix(
                no_storage, push_text, hlint_cell, storage_cell)
        # Push-fast legs (fixture texts; the live side stays the real
        # ci.yml, which always carries both invocations): both steps
        # present with both cells filled passes; either step missing
        # with its cell filled fails; both present with both cells
        # pending fails (present-requires-filled); a filled cell with
        # the file absent fails; both steps under the planned
        # skip-gated condition pass (the stage-6 landing shape); a
        # disabled HLint step with its cell filled fails.
        pending = {"cmd": None, "owner": 6, "status": "staged-pending"}
        hlint_filled = {"cmd": ("/tmp/hlint-3.10/hlint -j src core"
                                " tests"),
                        "owner": 6}
        storage_filled = {"cmd": storage_line, "owner": 6}
        both = self.push_presence_texts(True, True)
        self.check_push_presence_matches_matrix(
            ci_text, both, hlint_filled, storage_filled)
        skip = self.FUNNEL_SKIP_PREDICATE
        skip_gated = self.push_presence_texts(
            True, True, hlint_cond=skip, storage_cond=skip,
            with_build=True)
        self.check_push_presence_matches_matrix(
            ci_text, skip_gated, hlint_filled, storage_filled)
        failing = {
            "hlint-missing-push":
                (self.push_presence_texts(False, True),
                 hlint_filled, storage_filled),
            "storage-missing-push":
                (self.push_presence_texts(True, False),
                 hlint_filled, storage_filled),
            "present-but-cells-pending":
                (both, pending, pending),
            "filled-but-file-absent":
                (None, hlint_filled, storage_filled),
            "disabled-hlint-push":
                (self.push_presence_texts(
                    True, True, hlint_cond="${{ false }}"),
                 hlint_filled, storage_filled),
        }
        for name, (push, hlint_leg, storage_leg) in failing.items():
            with self.subTest(shape=name):
                with self.assertRaises(AssertionError):
                    self.check_push_presence_matches_matrix(
                        ci_text, push, hlint_leg, storage_leg)
        # Unit pins for the invocation shapes (raw run texts):
        # comments, `echo` mentions, bare/probe hlint, root-shaped
        # `su` (no user), wrong-user `su`, and `su` without `-c`
        # never count; the live shapes (HLint over tree targets with
        # its redirect and `||` capture; `su` with the user before
        # its options) count, as do the user-after-options form,
        # `--command`, the +usdt variant, and executing-`command`
        # prefixes (the `-v` lookup form never counts).
        hlint_inv = ("/tmp/hlint-3.10/hlint -j src core tests"
                     " > /tmp/hlint.log 2>&1 || rc=$?")
        self.assertTrue(self.run_text_invokes_hlint(hlint_inv))
        self.assertTrue(self.run_text_invokes_hlint(
            "bash /tmp/hlint-3.10/hlint -j src"))
        self.assertFalse(self.run_text_invokes_hlint(
            "# /tmp/hlint-3.10/hlint -j src"))
        self.assertFalse(self.run_text_invokes_hlint(
            "echo '/tmp/hlint-3.10/hlint -j src'"))
        self.assertFalse(self.run_text_invokes_hlint("hlint --version"))
        self.assertFalse(self.run_text_invokes_hlint("hlint"))
        self.assertFalse(self.run_text_invokes_hlint(
            "false && %s" % hlint_inv))
        storage_inv = storage_line
        self.assertTrue(self.run_text_invokes_storage(storage_inv))
        self.assertTrue(self.run_text_invokes_storage(
            self.NONROOT_STORAGE_INVOCATIONS[1]))
        self.assertTrue(self.run_text_invokes_storage(
            "su -s /bin/bash -c 'cabal test haskoki-storage-tests'"
            " runner"))
        self.assertTrue(self.run_text_invokes_storage(
            "su runner --command='cabal test haskoki-storage-tests'"))
        self.assertFalse(self.run_text_invokes_storage(
            "# %s" % storage_inv))
        self.assertFalse(self.run_text_invokes_storage(
            "echo '%s'" % storage_inv))
        self.assertFalse(self.run_text_invokes_storage(
            "su -s /bin/bash -c 'cabal test haskoki-storage-tests'"))
        self.assertFalse(self.run_text_invokes_storage(
            "su root -s /bin/bash -c 'cabal test"
            " haskoki-storage-tests'"))
        self.assertFalse(self.run_text_invokes_storage(
            "su runner -s /bin/bash"))
        self.assertFalse(self.run_text_invokes_storage(
            "su runner --frobnicate -c 'cabal test"
            " haskoki-storage-tests'"))
        self.assertFalse(self.run_text_invokes_storage(
            "su runner -s /bin/bash -c 'cabal test haskoki-tests'"))
        self.assertFalse(self.run_text_invokes_storage(
            "false && %s" % storage_inv))
        self.assertTrue(self.run_text_invokes_storage(
            "command " + storage_inv))
        self.assertTrue(self.run_text_invokes_storage(
            "command -p " + storage_inv))
        self.assertTrue(self.run_text_invokes_storage(
            "command exec -- " + storage_inv))
        self.assertTrue(self.run_text_invokes_storage(
            "(command exec -- " + storage_inv + ")"))
        self.assertFalse(self.run_text_invokes_storage("command -v su"))

    def test_push_exclusions_and_sdist_split(self):
        # Push EXCLUSIONS + the plain-vs-unpacked SDIST SPLIT
        # (brief Step 4): CI-only executions are asserted ABSENT
        # from push as WORKFLOW executions (not just matrix labels),
        # and the plain `cabal sdist` (push) vs unpacked-sdist
        # rebuild+test (full CI) split is asserted per route. The
        # exclusion list grounds in the brief's PR-row set (every
        # PR row carries the asserted-ABSENT push label -- pinned
        # in test_ci_push_presence_split, with the PR_ROW_KEYS
        # inventory pinned exact in test_fixtures_derive_from_matrix)
        # plus the matrix-consistent n/a rows: the executable
        # subset asserted here is the USDT bench + live drivers,
        # the release-install driver, the KAT/fuzz lane modes, the
        # demo host driver, and the unpacked extraction +
        # rebuild+test, and the PR-only JOB names are asserted
        # absent too (the remaining PR-row executions -- the
        # aggregators, whose shape stages with their owner-7
        # cells -- stay label-held until then).
        for key in ("haskell-usdt-bench", "unpacked-sdist",
                    "ci-install", "pkcs11-kat", "pkcs11-fuzz",
                    "demo-aggregator"):
            self.assertIn(key, self.PR_ROW_KEYS)
            cell = self.by_key[key]["cells"]["ci_push"]
            self.assertEqual(cell["owner"], "none", key)
            self.assertTrue(
                cell["cmd"].startswith("n/a (asserted ABSENT from push)"),
                key)
        for key in ("test-release-install.sh", "usdt-live",
                    "test-demo-image.sh"):
            cell = self.by_key[key]["cells"]["ci_push"]
            self.assertEqual(cell["owner"], "none", key)
            self.assertTrue(cell["cmd"].startswith("n/a"), key)
        # (Owner 6/7 pinned LIVE -- durable; the stage-0 pending
        # shapes live in test_task0_matrix_shape_snapshot only
        # where snapshotted, since stages 6/7 legitimately fill
        # these cells.)
        self.assertEqual(
            self.by_key["sdist"]["cells"]["ci_push"]["owner"], 6)
        for column in ("ci_pr", "ci_main"):
            self.assertEqual(
                self.by_key["unpacked-sdist"]["cells"][column]["owner"],
                7, column)
        # The job enumerator grounds on the live file (real jobs
        # found; the `on:`/`env:` two-space keys are not jobs).
        ci_text = (REPO / ".github" / "workflows" / "ci.yml").read_text()
        jobs = self.workflow_job_names(ci_text)
        for job in ("haskell", "haskell-usdt", "bundle", "c-drivers",
                    "pkcs11-kat", "pkcs11-fuzz"):
            self.assertIn(job, jobs)
        for non_job in ("push", "pull_request", "workflow_dispatch",
                        "PKCS11_CHECK_DATA_DIR"):
            self.assertNotIn(non_job, jobs)
        # Live legs: the unpacked extraction AND the ACTUAL
        # rebuild+test execute in ci.yml on BOTH full-CI routes
        # (each leg asserted separately -- prep presence alone
        # never satisfies the rebuild leg), and the gate passes on
        # the live shape (push-fast absent, sdist cell pending --
        # the absent-while-pending acceptance).
        for route in ("pr", "main"):
            self.assertTrue(
                self.sdist_extraction_executed_in_workflow(
                    ci_text, route),
                route)
            self.assertTrue(
                self.sdist_rebuild_test_executed_in_workflow(
                    ci_text, route),
                route)
            self.assertTrue(
                self.unpacked_sdist_executed_in_workflow(
                    ci_text, route),
                route)
        push_fast = REPO / ".github" / "workflows" / "push-fast.yml"
        push_text = push_fast.read_text() if push_fast.is_file() else None
        sdist_cell = self.by_key["sdist"]["cells"]["ci_push"]
        self.check_push_exclusions_and_sdist_split(
            ci_text, push_text, sdist_cell)
        # Mutation: the ci.yml push trigger narrowed to
        # `branches: ["release"]` (the main trigger removed) --
        # the unpacked flow still executes on PR (asserted) but
        # proves nothing on main (asserted), so the gate fails.
        released = ci_text.replace(
            '    branches: ["main"]\n',
            '    branches: ["release"]\n')
        self.assertIn('branches: ["release"]', released)
        self.assertTrue(
            self.unpacked_sdist_executed_in_workflow(
                released, "pr"))
        self.assertFalse(
            self.unpacked_sdist_executed_in_workflow(
                released, "main"))
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                released, push_text, sdist_cell)
        # Live groundings: the new detectors match the LIVE staged
        # shapes on the PR route -- the bundle install-test step,
        # the KAT and fuzz lane steps, and the demo-shard step
        # (through its `time` prefix) -- so they guard the shapes
        # that actually stage, not straw shapes.
        self.assertTrue(
            self.release_install_executed_in_workflow(
                ci_text, "pr"))
        self.assertTrue(
            self.kat_or_fuzz_executed_in_workflow(ci_text, "pr"))
        self.assertTrue(
            self.demo_image_executed_in_workflow(ci_text, "pr"))
        # Mutation: the unpacked rebuild REMOVED from an in-memory
        # ci.yml copy -- the plain `cabal sdist` survives (a
        # presence check on the wrong shape still passes), but the
        # unpacked legs on both routes must fail.
        self.assertGreater(
            sum(1 for line in ci_text.splitlines()
                if "sdist-verify" in line),
            0)
        no_unpack = "\n".join(
            line for line in ci_text.splitlines()
            if "sdist-verify" not in line)
        self.assertIn("cabal sdist", no_unpack)
        for route in ("pr", "main"):
            self.assertFalse(
                self.sdist_extraction_executed_in_workflow(
                    no_unpack, route),
                route)
            self.assertFalse(
                self.sdist_rebuild_test_executed_in_workflow(
                    no_unpack, route),
                route)
            self.assertFalse(
                self.unpacked_sdist_executed_in_workflow(
                    no_unpack, route),
                route)
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                no_unpack, push_text, sdist_cell)
        # Mutation: the full-CI rebuild+test replaced with `true`
        # while the unpack prep survives -- the tar extraction
        # still executes (asserted -- a prep-only check still
        # passes), but the ACTUAL rebuild+test is gone, so the
        # unpacked legs on both routes must fail.
        rebuild_block = (
            '          docker run --rm --network host'
            ' -v "/tmp/sdist-verify/haskoki-$VER:/src" \\\n'
            "            -w /src haskoki-dev:ghc-9.10.3 \\\n"
            "            sh -c 'cabal build all --enable-tests"
            " && cabal test all'")
        self.assertEqual(ci_text.count(rebuild_block), 1)
        true_mutant = ci_text.replace(rebuild_block, "          true")
        self.assertIn("tar xzf", true_mutant)
        for route in ("pr", "main"):
            self.assertTrue(
                self.sdist_extraction_executed_in_workflow(
                    true_mutant, route),
                route)
            self.assertFalse(
                self.sdist_rebuild_test_executed_in_workflow(
                    true_mutant, route),
                route)
            self.assertFalse(
                self.unpacked_sdist_executed_in_workflow(
                    true_mutant, route),
                route)
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                true_mutant, push_text, sdist_cell)
        # Mutation: the full-CI rebuild RETARGETED at the checkout
        # (`-w /work` with the checkout mounted there) while the
        # unpacked tree sits unused at /src -- the tar extraction
        # still executes (asserted -- a tree-blind check still
        # passes) and the verify mount is still PRESENT
        # (asserted), but the effective Cabal project directory
        # no longer resolves into the unpacked tree, so the
        # rebuild legs on both routes must fail.
        retargeted_block = (
            '          docker run --rm --network host'
            ' -v "$PWD:/work"'
            ' -v "/tmp/sdist-verify/haskoki-$VER:/src" \\\n'
            "            -w /work haskoki-dev:ghc-9.10.3 \\\n"
            "            sh -c 'cabal build all --enable-tests"
            " && cabal test all'")
        workdir_mutant = ci_text.replace(
            rebuild_block, retargeted_block)
        self.assertIn('-w /work haskoki-dev:ghc-9.10.3',
                      workdir_mutant)
        self.assertIn("/tmp/sdist-verify/haskoki-$VER:/src",
                      workdir_mutant)
        for route in ("pr", "main"):
            self.assertTrue(
                self.sdist_extraction_executed_in_workflow(
                    workdir_mutant, route),
                route)
            self.assertFalse(
                self.sdist_rebuild_test_executed_in_workflow(
                    workdir_mutant, route),
                route)
            self.assertFalse(
                self.unpacked_sdist_executed_in_workflow(
                    workdir_mutant, route),
                route)
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                workdir_mutant, push_text, sdist_cell)
        # Mutation: the full-CI rebuild keeps `-w /src` (the
        # INITIAL workdir still resolves into the unpacked tree)
        # but `cd`s to the checkout before BOTH Cabal commands --
        # the tar extraction still executes (asserted -- a
        # tree-blind check still passes) and the START directory
        # still qualifies (a start-only check still passes), but
        # the rebuild AND the test both execute in /work (the
        # checkout), so the rebuild legs on both routes must
        # fail.
        drifted_block = rebuild_block.replace(
            "sh -c 'cabal build all --enable-tests",
            "sh -c 'cd /work && cabal build all --enable-tests")
        self.assertEqual(ci_text.count(rebuild_block), 1)
        drift_mutant = ci_text.replace(
            rebuild_block, drifted_block)
        self.assertIn("cd /work && cabal build", drift_mutant)
        for route in ("pr", "main"):
            self.assertTrue(
                self.sdist_extraction_executed_in_workflow(
                    drift_mutant, route),
                route)
            self.assertFalse(
                self.sdist_rebuild_test_executed_in_workflow(
                    drift_mutant, route),
                route)
            self.assertFalse(
                self.unpacked_sdist_executed_in_workflow(
                    drift_mutant, route),
                route)
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                drift_mutant, push_text, sdist_cell)
        # Mutation: the drift lands BETWEEN the two Cabal
        # commands instead (the rebuild runs in /src, the test in
        # /work) -- the rebuild leg must still fail on both
        # routes (BOTH invocations must execute inside the SAME
        # unpacked tree).
        split_block = rebuild_block.replace(
            " && cabal test all'", " && cd /work && cabal test all'")
        split_mutant = ci_text.replace(rebuild_block, split_block)
        self.assertIn("cd /work && cabal test", split_mutant)
        for route in ("pr", "main"):
            self.assertFalse(
                self.sdist_rebuild_test_executed_in_workflow(
                    split_mutant, route),
                route)
            self.assertFalse(
                self.unpacked_sdist_executed_in_workflow(
                    split_mutant, route),
                route)
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                split_mutant, push_text, sdist_cell)
        # Mutation: the full-CI rebuild keeps `-w /src` but runs
        # `bash -c 'pushd /work && ...'` before BOTH Cabal
        # commands -- the stack-tracked jump lands the rebuild
        # AND the test in the bind-mounted checkout (/work), so
        # the rebuild legs on both routes must fail (a
        # pushd-blind tracker still credits the in-tree start).
        pushd_block = rebuild_block.replace(
            "sh -c 'cabal build all --enable-tests",
            "bash -c 'pushd /work && cabal build all"
            " --enable-tests")
        pushd_mutant = ci_text.replace(rebuild_block, pushd_block)
        self.assertIn("pushd /work && cabal build", pushd_mutant)
        for route in ("pr", "main"):
            self.assertTrue(
                self.sdist_extraction_executed_in_workflow(
                    pushd_mutant, route),
                route)
            self.assertFalse(
                self.sdist_rebuild_test_executed_in_workflow(
                    pushd_mutant, route),
                route)
            self.assertFalse(
                self.unpacked_sdist_executed_in_workflow(
                    pushd_mutant, route),
                route)
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                pushd_mutant, push_text, sdist_cell)
        # Mutation: the full-CI rebuild keeps `-w /src` but `cd`s
        # to the checkout, then `cd`s back only inside a SUBSHELL
        # before BOTH Cabal commands (`cd /work && (cd /src; :)
        # && cabal build ... && cabal test ...`) -- the subshell's
        # `cd` dies with the subshell (probed), so BOTH Cabal
        # commands run in /work (the checkout), not the unpacked
        # tree; the rebuild legs on both routes must fail (a
        # scope-blind tracker credits the dead subshell `cd`
        # instead).
        subshell_block = rebuild_block.replace(
            "sh -c 'cabal build all --enable-tests",
            "sh -c 'cd /work && (cd /src; :) && cabal build all"
            " --enable-tests")
        subshell_mutant = ci_text.replace(
            rebuild_block, subshell_block)
        self.assertIn("(cd /src; :)", subshell_mutant)
        for route in ("pr", "main"):
            self.assertTrue(
                self.sdist_extraction_executed_in_workflow(
                    subshell_mutant, route),
                route)
            self.assertFalse(
                self.sdist_rebuild_test_executed_in_workflow(
                    subshell_mutant, route),
                route)
            self.assertFalse(
                self.unpacked_sdist_executed_in_workflow(
                    subshell_mutant, route),
                route)
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                subshell_mutant, push_text, sdist_cell)
        # Mutation: ONLY the docker bind source moves to
        # `/tmp/sdist-verify-old/haskoki-$VER` (one line; the tar
        # still extracts into /tmp/sdist-verify) -- the marker
        # substring survives on BOTH halves (asserted), the tar
        # destination is unchanged (asserted), but the mounted
        # tree is NOT the populated tree, so the rebuild legs
        # on both routes must fail (a substring check credits
        # both halves independently instead).
        old_mount = '-v "/tmp/sdist-verify/haskoki-$VER:/src"'
        new_mount = '-v "/tmp/sdist-verify-old/haskoki-$VER:/src"'
        self.assertEqual(ci_text.count(old_mount), 1)
        mount_mutant = ci_text.replace(old_mount, new_mount)
        self.assertIn("sdist-verify-old", mount_mutant)
        self.assertIn("tar xzf", mount_mutant)
        self.assertIn("-C /tmp/sdist-verify\n", mount_mutant)
        for route in ("pr", "main"):
            self.assertTrue(
                self.sdist_extraction_executed_in_workflow(
                    mount_mutant, route),
                route)
            self.assertFalse(
                self.sdist_rebuild_test_executed_in_workflow(
                    mount_mutant, route),
                route)
            self.assertFalse(
                self.unpacked_sdist_executed_in_workflow(
                    mount_mutant, route),
                route)
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                mount_mutant, push_text, sdist_cell)
        # Mutation: ONLY the docker bind source moves to the
        # SUBDIRECTORY `/tmp/sdist-verify/not-extracted` (the tar
        # still extracts `haskoki-$VER.tar.gz` into
        # /tmp/sdist-verify) -- the extraction still executes
        # (asserted) and the destination string still covers the
        # mount as a substring/descendant (a descendant check
        # still passes), but the bound tree is NOT the package
        # tree the extraction created, so the rebuild legs on
        # both routes must fail.
        subdir_mutant = ci_text.replace(
            old_mount, '-v "/tmp/sdist-verify/not-extracted:/src"')
        self.assertIn("/tmp/sdist-verify/not-extracted:/src",
                      subdir_mutant)
        self.assertIn("-C /tmp/sdist-verify\n", subdir_mutant)
        for route in ("pr", "main"):
            self.assertTrue(
                self.sdist_extraction_executed_in_workflow(
                    subdir_mutant, route),
                route)
            self.assertFalse(
                self.sdist_rebuild_test_executed_in_workflow(
                    subdir_mutant, route),
                route)
            self.assertFalse(
                self.unpacked_sdist_executed_in_workflow(
                    subdir_mutant, route),
                route)
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                subdir_mutant, push_text, sdist_cell)
        # Mutation: the tar extraction MOVES TO ANOTHER JOB (the
        # line leaves the bundle step for a new first step of
        # `c-drivers`) -- the extraction still executes
        # somewhere (asserted -- a workflow-wide destination
        # collection still passes), but jobs run on separate
        # runners with separate filesystems, so the bundle
        # rebuild's tree is unpopulated there and the rebuild
        # legs on both routes must fail.
        tar_line = ('          tar xzf "dist-newstyle/sdist/haskoki-'
                    '$VER.tar.gz" -C /tmp/sdist-verify\n')
        self.assertEqual(ci_text.count(tar_line), 1)
        head, sep, tail = ci_text.partition("  c-drivers:\n")
        self.assertTrue(sep)
        c_steps = tail.index("\n    steps:\n")
        moved_step = ("\n    steps:\n"
                      "      - run: tar xzf"
                      ' "dist-newstyle/sdist/haskoki-$VER.tar.gz"'
                      " -C /tmp/sdist-verify\n")
        cross_mutant = (head + "  c-drivers:\n" + tail[:c_steps]
                        + moved_step
                        + tail[c_steps + len("\n    steps:\n"):])
        cross_mutant = cross_mutant.replace(tar_line, "")
        self.assertNotIn(tar_line, cross_mutant)
        self.assertEqual(cross_mutant.count(moved_step), 1)
        for route in ("pr", "main"):
            self.assertTrue(
                self.sdist_extraction_executed_in_workflow(
                    cross_mutant, route),
                route)
            self.assertFalse(
                self.sdist_rebuild_test_executed_in_workflow(
                    cross_mutant, route),
                route)
            self.assertFalse(
                self.unpacked_sdist_executed_in_workflow(
                    cross_mutant, route),
                route)
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                cross_mutant, push_text, sdist_cell)
        # Mutation: the tar extraction moves AFTER the docker
        # rebuild within the SAME step -- the extraction still
        # executes (asserted -- an order-blind check still
        # passes), but the rebuild ran before its tree existed,
        # so the rebuild legs on both routes must fail.
        late_mutant = ci_text.replace(tar_line, "")
        rebuild_tail = ("            sh -c 'cabal build all"
                        " --enable-tests && cabal test all'\n")
        self.assertEqual(late_mutant.count(rebuild_tail), 1)
        late_mutant = late_mutant.replace(
            rebuild_tail, rebuild_tail + tar_line)
        self.assertIn(tar_line, late_mutant)
        for route in ("pr", "main"):
            self.assertTrue(
                self.sdist_extraction_executed_in_workflow(
                    late_mutant, route),
                route)
            self.assertFalse(
                self.sdist_rebuild_test_executed_in_workflow(
                    late_mutant, route),
                route)
            self.assertFalse(
                self.unpacked_sdist_executed_in_workflow(
                    late_mutant, route),
                route)
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                late_mutant, push_text, sdist_cell)
        # Mutation: the LIVE sdist step gains `if: ${{
        # !startsWith(github.ref, 'REFS/PULL/12') }}` -- on the
        # PR route the prefix only partly pins the merge-ref
        # number (INDETERMINATE), so the step is not proven to
        # run there (a collapse-then-negate still credits it);
        # on main the prefix decidedly misses, so the negation
        # is definitely true and the flow stays proven. The
        # gate must fail (via the PR leg).
        sdist_step = ("      - name: Build sdist and verify outside"
                      " the checkout\n")
        self.assertEqual(ci_text.count(sdist_step), 1)
        gated_mutant = ci_text.replace(
            sdist_step,
            sdist_step + "        if: ${{ !startsWith(github.ref,"
            " 'REFS/PULL/12') }}\n")
        self.assertIn("REFS/PULL/12", gated_mutant)
        self.assertFalse(
            self.sdist_extraction_executed_in_workflow(
                gated_mutant, "pr"))
        self.assertFalse(
            self.sdist_rebuild_test_executed_in_workflow(
                gated_mutant, "pr"))
        self.assertFalse(
            self.unpacked_sdist_executed_in_workflow(
                gated_mutant, "pr"))
        self.assertTrue(
            self.sdist_extraction_executed_in_workflow(
                gated_mutant, "main"))
        self.assertTrue(
            self.sdist_rebuild_test_executed_in_workflow(
                gated_mutant, "main"))
        self.assertTrue(
            self.unpacked_sdist_executed_in_workflow(
                gated_mutant, "main"))
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                gated_mutant, push_text, sdist_cell)
        # Push-fast legs (fixture texts; the live side stays the real
        # ci.yml, which always carries the unpacked rebuild): a
        # clean push file with the cell pending passes
        # (absent-while-pending); the planned stage-6 shape (plain
        # sdist step, cell filled) passes; a disabled bench step
        # passes (never executes); a bench gated
        # conditionally-on-PR passes on the push route (the
        # condition evaluates per route -- disabled on push); a
        # fast-lane step passes (only kat/fuzz modes exclude); a
        # bench gated on the NEGATED heads prefix passes (push
        # refs always start with `refs/heads/`, so it never runs
        # on push), as do benches gated provably-false on every
        # eligible push (a tags-only `startsWith`; genuinely-
        # impossible status guards -- `cancelled() &&
        # !cancelled()` flat and parenthesized, `!always()`,
        # `success() && failure()`); every violation fails --
        # bench, live, install, kat, fuzz, or demo in the
        # haskell job, bench in ANOTHER job (exclusions hold
        # file-wide), a bench gated conditionally-on-push (it
        # RUNS on push), a bench gated on the heads
        # `startsWith` prefix (push refs match, so it RUNS on
        # push), a bench gated on a NEGATED tags prefix (push
        # refs never match tags, so it RUNS on push), a bench
        # gated on a BRANCH-SPECIFIC `startsWith`/equality (it
        # RUNS on matching branch pushes), a bench gated on
        # `== main` (it RUNS on a branch-`Main` push -- `==`
        # ignores case while triggers do not) or `!= main` or
        # a NEGATED branch prefix (all RUN on most pushes), a
        # bench gated on UPPERCASE event/ref equality or an
        # UPPERCASE `STARTSWITH` (all TRUE on matching pushes),
        # a bench gated on a grouped `!(...) != ...` or a
        # numeric `!!... == '1'` bang-operand comparison (both
        # TRUE -- the operand evaluates first), a bench gated
        # on `!cancelled()` (it RUNS on ordinary uncancelled
        # pushes), a bench gated on a disjunction with ANY
        # push-overlapping arm (top level or parenthesized --
        # it RUNS on matching pushes), a bench gated on a
        # NEGATED ref compound some eligible push ref satisfies
        # (NOT over OR/AND -- it RUNS on those pushes), a bench
        # gated on a NEGATED ref compound with a DIRECTLY
        # NEGATED arm (`!(A || !B)`, `!(A && !B)` -- it RUNS on
        # satisfying pushes, in EITHER job), a PR-only
        # job name, the unpacked rebuild
        # alongside a filled sdist cell (the exclusion leg fires,
        # not the sdist leg), a filled cell with no sdist step, a
        # present step with the cell pending, a present step with
        # the file absent, and the reported populated shape
        # (bench present, no sdist step, cell filled).
        pending = {"cmd": None, "owner": 6, "status": "staged-pending"}
        sdist_filled = {"cmd": "cabal sdist", "owner": 6}
        clean = self.push_sdist_texts()
        self.check_push_exclusions_and_sdist_split(
            ci_text, clean, pending)
        staged = self.push_sdist_texts(sdist=True)
        self.check_push_exclusions_and_sdist_split(
            ci_text, staged, sdist_filled)
        disabled_bench = self.push_sdist_texts(
            bench=True, bench_cond="${{ false }}")
        self.check_push_exclusions_and_sdist_split(
            ci_text, disabled_bench, pending)
        pr_gated_bench = self.push_sdist_texts(
            bench=True,
            bench_cond="github.event_name == 'pull_request'")
        self.check_push_exclusions_and_sdist_split(
            ci_text, pr_gated_bench, pending)
        negated_heads_bench = self.push_sdist_texts(
            bench=True,
            bench_cond="${{ !startsWith(github.ref,"
            " 'refs/heads/') }}")
        self.check_push_exclusions_and_sdist_split(
            ci_text, negated_heads_bench, pending)
        # A bench gated on a condition provably false on EVERY
        # eligible push ref passes too (a tags-only
        # `startsWith` -- push-fast runs branch pushes, no
        # tags; the old main-only-`==` acceptance MOVED to the
        # failing shapes below -- `==` ignores case while
        # triggers do not, so a branch `Main` push satisfies
        # it).
        tags_gated_bench = self.push_sdist_texts(
            bench=True,
            bench_cond="startsWith(github.ref, 'refs/tags/v')")
        self.check_push_exclusions_and_sdist_split(
            ci_text, tags_gated_bench, pending)
        # A bench gated on a NEGATED disjunction no eligible
        # push ref satisfies passes too (jointly unsatisfiable
        # -- every branch starts with `refs/heads/`, so the
        # negation holds nowhere on push; the round-25
        # "negated `||` stays unmodeled" decision is SUPERSEDED
        # for ref-predicate compounds -- non-ref compounds stay
        # misses; the old false-disjunction acceptance (whose
        # `== main` arm now overlaps via `Main`) MOVED to the
        # failing shapes below).
        negated_or_bench = self.push_sdist_texts(
            bench=True,
            bench_cond="${{ !(startsWith(github.ref,"
            " 'refs/heads/')"
            " || github.ref == 'refs/heads/main') }}")
        self.check_push_exclusions_and_sdist_split(
            ci_text, negated_or_bench, pending)
        # A bench gated on a TAUTOLOGY under NOT passes too (no
        # single ref falsifies both arms -- a naive per-arm De
        # Morgan would falsely redden it, but the joint analysis
        # proves no eligible push ref satisfies the form).
        tautology_bench = self.push_sdist_texts(
            bench=True,
            bench_cond="${{ !(github.ref =="
            " 'refs/heads/feature/x' || github.ref !="
            " 'refs/heads/feature/x') }}")
        self.check_push_exclusions_and_sdist_split(
            ci_text, tautology_bench, pending)
        # Genuinely-impossible status guards pass too (absence
        # credited on PROOF no run state satisfies them): a
        # direct status contradiction (`cancelled() &&`
        # `!cancelled()` -- parenthesized as well, since `!`
        # binds its operand, not the chain), a `!always()`
        # (false in every state), and a `success() &&
        # failure()` (no state is both).
        for shape in ("cancelled() && !cancelled()",
                      "(!cancelled() && cancelled())",
                      "${{ !always() }}",
                      "success() && failure()"):
            with self.subTest(shape=shape):
                self.check_push_exclusions_and_sdist_split(
                    ci_text,
                    self.push_sdist_texts(
                        bench=True, bench_cond=shape),
                    pending)
        fast_lane = self.push_sdist_texts(fast=True)
        self.check_push_exclusions_and_sdist_split(
            ci_text, fast_lane, pending)
        failing = {
            "bench-on-push":
                (self.push_sdist_texts(bench=True), pending),
            "live-on-push":
                (self.push_sdist_texts(live=True), pending),
            "install-on-push":
                (self.push_sdist_texts(install=True), pending),
            "kat-on-push":
                (self.push_sdist_texts(kat=True), pending),
            "fuzz-on-push":
                (self.push_sdist_texts(fuzz=True), pending),
            "demo-on-push":
                (self.push_sdist_texts(demo=True), pending),
            "push-gated-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="github.event_name == 'push'"),
                 pending),
            "startswith-gated-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="startsWith(github.ref,"
                    " 'refs/heads/')"),
                 pending),
            "negated-startswith-tags-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="${{ !startsWith(github.ref,"
                    " 'refs/tags/v') }}"),
                 pending),
            "branch-startswith-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="startsWith(github.ref,"
                    " 'refs/heads/feature/')"),
                 pending),
            "mixed-case-startswith-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="startsWith(github.ref,"
                    " 'REFS/HEADS/feature/')"),
                 pending),
            "branch-equality-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="github.ref =="
                    " 'refs/heads/feature/login'"),
                 pending),
            "main-equality-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="github.ref =="
                    " 'refs/heads/main'"),
                 pending),
            "false-or-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="github.ref == 'refs/heads/main'"
                    " || startsWith(github.ref, 'refs/tags/v')"),
                 pending),
            "grouped-bang-operand-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="${{ !(github.ref) !="
                    " 'refs/heads/main' }}"),
                 pending),
            "numeric-bang-operand-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="${{ !!github.ref == '1' }}"),
                 pending),
            "uppercase-event-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="github.event_name == 'PUSH'"),
                 pending),
            "uppercase-ref-equality-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="github.ref =="
                    " 'REFS/HEADS/feature/a'"),
                 pending),
            "uppercase-startswith-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="STARTSWITH(github.ref,"
                    " 'REFS/HEADS/feature/')"),
                 pending),
            "not-cancelled-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="${{ !cancelled() }}"),
                 pending),
            "not-main-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="github.ref !="
                    " 'refs/heads/main'"),
                 pending),
            "negated-branch-startswith-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="${{ !startsWith(github.ref,"
                    " 'refs/heads/feature/') }}"),
                 pending),
            "disjunction-branch-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="startsWith(github.ref,"
                    " 'refs/heads/feature/') || startsWith(github.ref,"
                    " 'refs/heads/fix/')"),
                 pending),
            "nested-disjunction-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="github.event_name == 'push' &&"
                    " (startsWith(github.ref, 'refs/heads/feature/')"
                    " || github.ref =="
                    " 'refs/heads/fix/login')"),
                 pending),
            "negated-compound-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="${{ !(github.ref =="
                    " 'refs/heads/main' || startsWith(github.ref,"
                    " 'refs/tags/')) }}"),
                 pending),
            "negated-conjunction-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="${{ !(github.ref =="
                    " 'refs/heads/feature/x' && github.event_name"
                    " == 'push') }}"),
                 pending),
            "inner-bang-negated-disjunction-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="${{ !(github.ref =="
                    " 'refs/heads/main' || !startsWith(github.ref,"
                    " 'refs/heads/')) }}"),
                 pending),
            "inner-bang-negated-disjunction-other-job":
                (self.push_sdist_texts(
                    other_bench=True,
                    other_bench_cond="${{ !(github.ref =="
                    " 'refs/heads/main' || !startsWith(github.ref,"
                    " 'refs/heads/')) }}"),
                 pending),
            "inner-bang-negated-conjunction-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="${{ !(github.ref =="
                    " 'refs/heads/feature/a' && !github.ref =="
                    " 'refs/heads/feature/b') }}"),
                 pending),
            "inner-bang-negated-conjunction-other-job":
                (self.push_sdist_texts(
                    other_bench=True,
                    other_bench_cond="${{ !(github.ref =="
                    " 'refs/heads/feature/a' && !github.ref =="
                    " 'refs/heads/feature/b') }}"),
                 pending),
            "inner-bang-tautology-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="${{ !(github.ref =="
                    " 'refs/heads/main' || !github.ref =="
                    " 'refs/heads/main') }}"),
                 pending),
            "grouped-disjunction-bench-on-push":
                (self.push_sdist_texts(
                    bench=True,
                    bench_cond="${{ !((github.ref =="
                    " 'refs/heads/main' || !startsWith(github.ref,"
                    " 'refs/heads/')) || startsWith(github.ref,"
                    " 'refs/tags/')) }}"),
                 pending),
            "excluded-job-on-push":
                (self.push_sdist_texts(extra_job="pkcs11-kat"),
                 pending),
            "usdt-job-on-push":
                (self.push_sdist_texts(extra_job="haskell-usdt"),
                 pending),
            "demo-job-on-push":
                (self.push_sdist_texts(extra_job="demo-image"),
                 pending),
            "kat-merge-job-on-push":
                (self.push_sdist_texts(
                    extra_job="pkcs11-kat-merge"),
                 pending),
            "fetch-data-job-on-push":
                (self.push_sdist_texts(extra_job="fetch-data"),
                 pending),
            "bench-in-other-job":
                (self.push_sdist_texts(other_bench=True), pending),
            "unpacked-on-push":
                (self.push_sdist_texts(unpacked=True), sdist_filled),
            "filled-but-no-sdist-step":
                (clean, sdist_filled),
            "present-but-cell-pending":
                (staged, pending),
            "reported-populated-shape":
                (self.push_sdist_texts(bench=True), sdist_filled),
        }
        for name, (push, cell) in failing.items():
            with self.subTest(shape=name):
                with self.assertRaises(AssertionError):
                    self.check_push_exclusions_and_sdist_split(
                        ci_text, push, cell)
        with self.assertRaises(AssertionError):
            self.check_push_exclusions_and_sdist_split(
                ci_text, None, sdist_filled)
        # The reported shape is non-vacuous: the bench driver IS
        # detected in it and the sdist step IS missing from it.
        reported = self.push_sdist_texts(bench=True)
        self.assertTrue(
            self.usdt_bench_executed_in_workflow(reported, "push"))
        self.assertFalse(
            self.plain_sdist_executed_in_workflow(reported, "push"))
        # Unit pins for the detectors (raw run texts): direct,
        # interpreter-wrapped, and `command`-prefixed executions
        # count; comments, `echo` mentions, bare assignments, and
        # unreachable lines never count.
        self.assertTrue(self.run_text_invokes_usdt_bench(
            "sh scripts/test-usdt-bench.sh 2>&1 | tee usdt-bench.log"))
        self.assertTrue(self.run_text_invokes_usdt_bench(
            "bash -c 'sh scripts/test-usdt-bench.sh'"))
        self.assertTrue(self.run_text_invokes_usdt_bench(
            "command sh scripts/test-usdt-bench.sh"))
        self.assertTrue(self.run_text_invokes_usdt_live(
            "bash scripts/test-usdt-live.sh"))
        self.assertFalse(self.run_text_invokes_usdt_bench(
            "# sh scripts/test-usdt-bench.sh"))
        self.assertFalse(self.run_text_invokes_usdt_bench(
            "echo sh scripts/test-usdt-bench.sh"))
        self.assertFalse(self.run_text_invokes_usdt_bench(
            "false && sh scripts/test-usdt-bench.sh"))
        self.assertFalse(self.run_text_invokes_usdt_live(
            "false && bash scripts/test-usdt-live.sh"))
        self.assertTrue(self.run_text_invokes_plain_sdist(
            "cabal sdist"))
        self.assertTrue(self.run_text_invokes_plain_sdist(
            "bash -c 'cabal sdist'"))
        # Extraction legs: tar-family extract into the verify dir
        # counts (direct, `command`/`time`-prefixed, split-flag
        # order); prep-only lines, creation mode, a non-verify
        # dir, `echo` mentions, bare assignments, comments, and
        # unreachable lines never count.
        self.assertTrue(self.run_text_extracts_sdist(
            "tar xzf dist-newstyle/sdist/f.tar.gz"
            " -C /tmp/sdist-verify"))
        self.assertTrue(self.run_text_extracts_sdist(
            "command tar -xzf f.tar.gz -C /tmp/sdist-verify"))
        self.assertTrue(self.run_text_extracts_sdist(
            "time gtar --extract -f f.tar.gz -C /tmp/sdist-verify"))
        self.assertTrue(self.run_text_extracts_sdist(
            "tar -C /tmp/sdist-verify -xzf f.tar.gz"))
        self.assertFalse(self.run_text_extracts_sdist(
            "rm -rf /tmp/sdist-verify && mkdir -p /tmp/sdist-verify"))
        self.assertFalse(self.run_text_extracts_sdist(
            "tar czf /tmp/sdist-verify/f.tar.gz src"))
        self.assertFalse(self.run_text_extracts_sdist(
            "tar xzf f.tar.gz -C /tmp/other"))
        self.assertFalse(self.run_text_extracts_sdist(
            "echo tar xzf f.tar.gz -C /tmp/sdist-verify"))
        self.assertFalse(self.run_text_extracts_sdist(
            "SDIR=/tmp/sdist-verify"))
        self.assertFalse(self.run_text_extracts_sdist(
            "# tar xzf f.tar.gz -C /tmp/sdist-verify"))
        self.assertFalse(self.run_text_extracts_sdist(
            "false && tar xzf f.tar.gz -C /tmp/sdist-verify"))
        # Destination legs: the `-C`/`--directory` spellings
        # (separate, attached, `--directory=`/`--directory `,
        # trailing-`C` cluster, multi-`-C`) resolve to the
        # populated tree; a missing `-C` (the marker names only
        # the archive), a relative or marker-less destination,
        # creation mode, mentions, and unreachable lines bind
        # nothing.
        dest = "/tmp/sdist-verify"
        self.assertEqual(
            self.run_text_tar_extract_dests(
                "tar xzf f.tar.gz -C /tmp/sdist-verify"),
            {dest})
        self.assertEqual(
            self.run_text_tar_extract_dests(
                "tar -C/tmp/sdist-verify -xzf f.tar.gz"),
            {dest})
        self.assertEqual(
            self.run_text_tar_extract_dests(
                "tar --extract --directory=/tmp/sdist-verify"
                " -f f.tar.gz"),
            {dest})
        self.assertEqual(
            self.run_text_tar_extract_dests(
                "tar -x -f f.tar.gz --directory /tmp/sdist-verify"),
            {dest})
        self.assertEqual(
            self.run_text_tar_extract_dests(
                "tar -xC /tmp/sdist-verify -f f.tar.gz"),
            {dest})
        self.assertEqual(
            self.run_text_tar_extract_dests(
                "tar -C /tmp/sdist-verify"
                " -C /tmp/sdist-verify-2 -xf f"),
            {dest, "/tmp/sdist-verify-2"})
        self.assertEqual(
            self.run_text_tar_extract_dests(
                "tar xzf /tmp/sdist-verify/a.tar.gz"),
            set())
        self.assertEqual(
            self.run_text_tar_extract_dests(
                "tar xzf f.tar.gz -C /tmp/other"),
            set())
        self.assertEqual(
            self.run_text_tar_extract_dests(
                "tar xzf f.tar.gz -C sdist-verify"),
            set())
        self.assertEqual(
            self.run_text_tar_extract_dests(
                "tar czf /tmp/sdist-verify/f.tar.gz src"),
            set())
        self.assertEqual(
            self.run_text_tar_extract_dests(
                "echo tar xzf f.tar.gz -C /tmp/sdist-verify"),
            set())
        self.assertEqual(
            self.run_text_tar_extract_dests(
                "false && tar xzf f.tar.gz -C /tmp/sdist-verify"),
            set())
        # Rebuild legs: a verify-tree mount running `cabal build`
        # AND `cabal test` IN that same tree counts (the live
        # shape, `time`-wrapped, `--volume=` spelling, a subdir
        # workdir, a `--mount` spelling); a missing mount, a
        # missing/relative/mismatched workdir (the rebuild runs
        # in another tree -- `-w /work` with the checkout
        # mounted there while the unpacked tree sits unused at
        # /src -- or the marker sits only on a container path),
        # build-only or test-only payloads, a `true` payload, a
        # bare image run, host-side (unmounted) build+test,
        # comments, and unreachable lines never count.
        live_rebuild = (
            "docker run --rm --network host"
            ' -v "/tmp/sdist-verify/foo-0.1:/src" -w /src'
            " haskoki-dev:ghc-9.10.3"
            " sh -c 'cabal build all --enable-tests"
            " && cabal test all'")
        self.assertTrue(
            self.run_text_rebuilds_unpacked_tree(live_rebuild))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            "time " + live_rebuild))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            "docker run --volume=/tmp/sdist-verify/x:/src -w /src"
            " img bash -c 'cabal build all && cabal test all'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            "docker run -v /tmp/sdist-verify/x:/src"
            " --workdir=/src/sub img"
            " sh -c 'cabal build all && cabal test all'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            "docker run"
            " --mount"
            " type=bind,source=/tmp/sdist-verify/x,target=/src"
            " -w/src img"
            " sh -c 'cabal build all && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            "docker run -v /tmp/sdist-verify/x:/src img"
            " sh -c 'cabal build all && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            "docker run -v /tmp/sdist-verify/x:/src -w rel img"
            " sh -c 'cabal build all && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            'docker run -v "$PWD:/work"'
            " -v /tmp/sdist-verify/x:/src -w /work img"
            " sh -c 'cabal build all && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            "docker run -v /work:/sdist-verify-x -w"
            " /sdist-verify-x img"
            " sh -c 'cabal build all && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            "docker run --rm img"
            " sh -c 'cabal build all && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            "docker run -v /tmp/sdist-verify/x:/src img"
            " sh -c 'cabal build all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            "docker run -v /tmp/sdist-verify/x:/src img"
            " sh -c 'cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            "docker run -v /tmp/sdist-verify/x:/src img true"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            "docker run -v /tmp/sdist-verify/x:/src img"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            "cabal build all && cabal test all"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            "# " + live_rebuild))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            "false && " + live_rebuild))
        # Extraction-pair legs: each `-C`/`--directory`
        # destination crosses each `-f`/`--file` archive's stem
        # (the package tree the extraction proves populated):
        # the live shape, separate `-f`, `--file=`/`--file `
        # spellings, a trailing-`f` cluster, an attached `-f`
        # value, a multi-`-C` cross, and a member-operand flow
        # (members never qualify) all pair; a missing `-f`
        # (stdin extraction into the tree -- the archive, and
        # hence the package dir, is unproven), a missing `-C`,
        # a relative or marker-less destination, creation mode,
        # mentions, and unreachable lines pair nothing.
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                'tar xzf "dist-newstyle/sdist/foo-0.1.tar.gz"'
                " -C /tmp/sdist-verify"),
            {(dest, "foo-0.1")})
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "tar -x -f f.tar.gz --directory /tmp/sdist-verify"),
            {(dest, "f")})
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "tar --extract --directory=/tmp/sdist-verify"
                " -f f.tar.gz"),
            {(dest, "f")})
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "tar --extract --file=a.tar.gz"
                " -C /tmp/sdist-verify"),
            {(dest, "a")})
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "tar -xC /tmp/sdist-verify -f f.tar.gz"),
            {(dest, "f")})
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "tar -xffoo.tar.gz -C /tmp/sdist-verify"),
            {(dest, "foo")})
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "tar -C /tmp/sdist-verify"
                " -C /tmp/sdist-verify-2 -xf f"),
            {(dest, "f"), ("/tmp/sdist-verify-2", "f")})
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "tar -x --file a.tar.gz -C /tmp/sdist-verify"
                " member1 member2"),
            {(dest, "a")})
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "tar -x -C /tmp/sdist-verify < f.tar.gz"),
            set())
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "tar xzf /tmp/sdist-verify/a.tar.gz"),
            set())
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "tar xzf f.tar.gz -C /tmp/other"),
            set())
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "tar czf /tmp/sdist-verify/f.tar.gz src"),
            set())
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "echo tar xzf f.tar.gz -C /tmp/sdist-verify"),
            set())
        self.assertEqual(
            self.run_text_tar_extract_pairs(
                "false && tar xzf f.tar.gz -C /tmp/sdist-verify"),
            set())
        # Bound-mount legs: with extraction pairs given, only a
        # mount whose HOST IS the proven package tree
        # (`dest/stem` exactly) counts -- the package subdir
        # binds (both `-v` and `--mount` spellings); the
        # destination itself (the package dir's PARENT), a
        # deeper path, a stem-mismatched subdir (the
        # extraction never created it), a sibling-prefix host
        # (`-old`, however shared the substring), a relative
        # host (a docker volume, never a bind), and a
        # `..`-escape bind nothing. The pair-unaware (loose)
        # shape keeps its earlier legs above.
        bound = {(dest, "foo-0.1"), (dest, "x")}
        self.assertEqual(
            self.docker_run_workdir_and_verify_targets(
                ["-v", "/tmp/sdist-verify/foo-0.1:/src",
                 "-w", "/src"],
                bound),
            ("/src", ["/src"]))
        self.assertEqual(
            self.docker_run_workdir_and_verify_targets(
                ["-v", "/tmp/sdist-verify:/src", "-w", "/src"],
                bound),
            ("/src", []))
        self.assertEqual(
            self.docker_run_workdir_and_verify_targets(
                ["--mount",
                 "type=bind,source=/tmp/sdist-verify/x,"
                 "target=/src",
                 "-w", "/src"],
                bound),
            ("/src", ["/src"]))
        self.assertEqual(
            self.docker_run_workdir_and_verify_targets(
                ["-v", "/tmp/sdist-verify/not-extracted:/src",
                 "-w", "/src"],
                bound),
            ("/src", []))
        self.assertEqual(
            self.docker_run_workdir_and_verify_targets(
                ["-v", "/tmp/sdist-verify/foo-0.1/sub:/src",
                 "-w", "/src"],
                bound),
            ("/src", []))
        self.assertEqual(
            self.docker_run_workdir_and_verify_targets(
                ["-v", "/tmp/sdist-verify-old/haskoki-$VER:/src",
                 "-w", "/src"],
                bound),
            ("/src", []))
        self.assertEqual(
            self.docker_run_workdir_and_verify_targets(
                ["-v", "sdist-verify/x:/src", "-w", "/src"],
                bound),
            ("/src", []))
        self.assertEqual(
            self.docker_run_workdir_and_verify_targets(
                ["-v", "/tmp/sdist-verify/../evil:/src",
                 "-w", "/src"],
                bound),
            ("/src", []))
        self.assertEqual(
            self.docker_run_workdir_and_verify_targets(
                ["--mount",
                 "type=bind,source=/tmp/sdist-verify-old/x,"
                 "target=/src",
                 "-w", "/src"],
                bound),
            ("/src", []))
        self.assertTrue(
            self.run_text_rebuilds_unpacked_tree(
                live_rebuild, pairs=bound))
        self.assertFalse(
            self.run_text_rebuilds_unpacked_tree(
                live_rebuild, pairs=set()))
        self.assertFalse(
            self.run_text_rebuilds_unpacked_tree(
                live_rebuild, pairs={(dest, "other-pkg")}))
        self.assertFalse(
            self.run_text_rebuilds_unpacked_tree(
                live_rebuild.replace(
                    "/tmp/sdist-verify/foo-0.1:/src",
                    "/tmp/sdist-verify-old/foo-0.1:/src"),
                pairs=bound))
        self.assertFalse(
            self.run_text_rebuilds_unpacked_tree(
                live_rebuild.replace(
                    "/tmp/sdist-verify/foo-0.1:/src",
                    "/tmp/sdist-verify/not-extracted:/src"),
                pairs=bound))
        # Ordering legs: the rebuild binds ONLY against
        # PRECEDING extractions -- an extraction after the
        # rebuild (same step or a later step) or in ANOTHER
        # job never satisfies it; an extraction before it
        # (same step, earlier commands, or an earlier step of
        # the same job) does.
        extract_run = ('tar xzf "dist-newstyle/sdist/foo-0.1.tar.gz"'
                       " -C /tmp/sdist-verify")
        self.assertTrue(self.run_text_rebuild_follows_extraction(
            extract_run + "\n" + live_rebuild, set()))
        self.assertFalse(self.run_text_rebuild_follows_extraction(
            live_rebuild + "\n" + extract_run, set()))

        def ordered_workflow(first, second):
            return ("jobs:\n"
                    "  bundle:\n"
                    "    steps:\n"
                    "      - run: |\n"
                    "          %s\n"
                    "      - run: |\n"
                    "          %s\n" % (first, second))
        before = ordered_workflow(extract_run, live_rebuild)
        after = ordered_workflow(live_rebuild, extract_run)
        other_job = ("jobs:\n"
                     "  bundle:\n"
                     "    steps:\n"
                     "      - run: |\n"
                     "          %s\n"
                     "  c-drivers:\n"
                     "    steps:\n"
                     "      - run: |\n"
                     "          %s\n" % (live_rebuild, extract_run))
        for workflow, want in ((before, True), (after, False),
                               (other_job, False)):
            self.assertEqual(
                self.sdist_rebuild_test_executed_in_workflow(
                    workflow, "pr"),
                want, workflow)
            self.assertEqual(
                self.unpacked_sdist_executed_in_workflow(
                    workflow, "pr"),
                want, workflow)
        # Rebuild cwd legs: the tracked directory AT EACH Cabal
        # invocation must sit inside the SAME unpacked tree -- a
        # `cd` out before either (or between the two), a
        # dynamic/unknown `cd`, a `pushd`/`popd` anywhere before
        # either (a stack-tracked jump, unproven -- bare forms
        # and `-c`-nested forms alike), a `--dry-run` plan, or
        # an `--entrypoint=exec` override never counts; a `cd`
        # back inside, a relative in-tree `cd`, a display-only
        # `dirs`, and a `sh` entrypoint (whose `-c` payload
        # docker genuinely runs) count.
        rebuild_base = (
            "docker run -v /tmp/sdist-verify/x:/src -w /src img ")
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cd /work && cabal build all"
            " && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cabal build all && cd /work"
            " && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cd /work; cabal build all;"
            " cd /work; cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cd $DIR && cabal build all"
            " && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cd - && cabal build all"
            " && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            "docker run --entrypoint=exec"
            " -v /tmp/sdist-verify/x:/src -w /src img"
            " sh -c 'cabal build all && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "bash -c 'pushd /work && cabal build all"
            " && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cabal build all && popd"
            " && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'pushd; cabal build all"
            " && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'pushd /work; cd /src; popd; cabal build all"
            " && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cabal build all --dry-run"
            " && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cabal build all"
            " && cabal test all --dry-run'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'dirs; cabal build all"
            " && cabal test all'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'pushd /work; cd /src; cabal build all"
            " && cabal test all'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cd /work; cd /src; cabal build all"
            " && cabal test all'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cd sub && cabal build all"
            " && cabal test all'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            "docker run --entrypoint=sh"
            " -v /tmp/sdist-verify/x:/src -w /src img"
            " -c 'cabal build all && cabal test all'"))
        # Rebuild scope legs: the cwd tracks BY SHELL SCOPE -- a
        # subshell-internal `cd` never leaks back out (the
        # reported `cd /work && (cd /src; :) && ...` shape runs
        # BOTH Cabal commands in the checkout), sibling bodies
        # never see each other's `cd`s, and command
        # substitutions scope the same way (all probed); `{ ...
        # ; }` groups share their shell's frame (a group `cd`
        # out poisons the parent -- probed). Each Cabal
        # invocation counts only at its own scope's directory.
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cd /work && (cd /src; :) && cabal build all"
            " && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c '(cd /work; cabal build all)"
            " && cabal test all'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cabal build all && x=$(cd /work"
            " && cabal test all)'"))
        self.assertFalse(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c '{ cd /work; } && cabal build all"
            " && cabal test all'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c '(cd sub; cabal build all"
            " && cabal test all)'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c '(cd /work); (cabal build all"
            " && cabal test all)'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c '(cd /work); cabal build all"
            " && cabal test all'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c '( (cd /work) ); cabal build all"
            " && cabal test all'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'x=$(cabal build all) && cabal test all'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c 'cd /work | cat; cabal build all"
            " && cabal test all'"))
        self.assertTrue(self.run_text_rebuilds_unpacked_tree(
            rebuild_base
            + "sh -c '{ cd /work; cd /src; } && cabal build all"
            " && cabal test all'"))
        # Install/lane/demo legs: the live install invocation, the
        # kat and fuzz lane modes (direct, `-c`-wrapped,
        # `time`-wrapped for the demo shard shape), and any demo
        # phase count; the `fast` lane mode, `echo` mentions,
        # comments, and unreachable lines never count.
        self.assertTrue(self.run_text_invokes_release_install(
            'bash scripts/test-release-install.sh "dist/foo-0.1"'
            " ubuntu:26.04"))
        self.assertTrue(self.run_text_invokes_kat_or_fuzz_lane(
            'bash scripts/ci-pkcs11-lane.sh kat "$ART"'
            ' "$SHARD/results.json"'))
        self.assertTrue(self.run_text_invokes_kat_or_fuzz_lane(
            "bash -c 'bash scripts/ci-pkcs11-lane.sh fuzz a b'"))
        self.assertTrue(self.run_text_invokes_demo_image(
            "time sh scripts/test-demo-image.sh build"))
        self.assertTrue(self.run_text_invokes_demo_image(
            "sh scripts/test-demo-image.sh compare"))
        self.assertFalse(self.run_text_invokes_kat_or_fuzz_lane(
            'bash scripts/ci-pkcs11-lane.sh fast "$ART" fast.json'))
        self.assertFalse(self.run_text_invokes_release_install(
            "echo bash scripts/test-release-install.sh"))
        self.assertFalse(self.run_text_invokes_kat_or_fuzz_lane(
            "# bash scripts/ci-pkcs11-lane.sh kat a b"))
        self.assertFalse(self.run_text_invokes_demo_image(
            "false && sh scripts/test-demo-image.sh build"))
        self.assertFalse(self.run_text_invokes_plain_sdist(
            "cabal test all"))
        self.assertFalse(self.run_text_invokes_plain_sdist(
            "echo cabal sdist"))
        # Negated-compound unit pins (may-run per route): NOT
        # over OR/AND of ref predicates holds where some
        # eligible ref satisfies the negated form (the reported
        # shape holds on push and PR but not main); DIRECTLY
        # NEGATED arms (`!(A || !B)`, `!(A && !B)`) normalize
        # through the same solvers -- EXCEPT a bare
        # `!ref == '<lit>'` arm, which GitHub parses as
        # `(!ref) == '<lit>'` (unary `!` binds tighter than
        # `==`): a boolean against a non-numeric string is
        # always false (always true for `!=`), so the arm
        # constants out (a genuinely negated comparison spells
        # `!(ref == ...)`, parenthesized); grouped operands
        # evaluate first (`!(ref)` is `false`) and numeric
        # literals compare against the operand boolean
        # (`!!ref == '1'` is `1 == 1` -- true; only unknown
        # operands against numeric/empty literals still skip);
        # grouped unnegated `||` arms FLATTEN into the same
        # falsify-all list (nesting included -- a conjunction
        # arm or a negated group still misses); jointly
        # unsatisfiable forms (the old negated-OR, a genuine
        # parenthesized tautology-under-NOT -- flat or
        # flattened -- a double-pinned `==`) stay false;
        # non-ref arms triage by truth on the route
        # (route-true collapses, route-false drops out) while
        # STATUS arms constrain the satisfying run state (each
        # arm falsified in its states -- `!(success() || ...)`
        # holds on failed/canceled runs); prerequisites,
        # unrecognized, and negated non-ref non-status arms
        # stay false (documented misses); double negations
        # cancel to the positive form; a `!` before a chain
        # binds its operand only (`(!A && B)` is positive).
        # `==` ignores case (even `== main` overlaps push, via
        # a branch-`Main` run) and function names resolve
        # case-insensitively (`STARTSWITH`, `SUCCESS()`).
        may_cases = [
            ("${{ !(github.ref == 'refs/heads/main'"
             " || startsWith(github.ref, 'refs/tags/')) }}",
             {"push": True, "pr": True, "main": False}),
            ("!(startsWith(github.ref, 'refs/heads/')"
             " || github.ref == 'refs/heads/main')",
             {"push": False, "pr": True, "main": False}),
            ("!(github.ref == 'refs/heads/feature/x'"
             " || github.ref != 'refs/heads/feature/x')",
             {"push": False, "pr": False, "main": False}),
            ("!(github.ref == 'refs/heads/feature/x'"
             " && github.event_name == 'push')",
             {"push": True, "pr": True, "main": True}),
            ("!(github.ref == 'refs/heads/main')",
             {"push": True, "pr": True, "main": False}),
            ("!(github.ref != 'refs/heads/main')",
             {"push": True, "pr": False, "main": True}),
            ("!(startsWith(github.ref, 'refs/heads/'))",
             {"push": False, "pr": True, "main": False}),
            ("!(!(startsWith(github.ref,"
             " 'refs/heads/feature/')))",
             {"push": True, "pr": False, "main": False}),
            ("!!(github.ref == 'refs/heads/feature/x'"
             " || github.ref == 'refs/heads/fix/y')",
             {"push": True, "pr": False, "main": False}),
            ("!(github.event_name == 'push'"
             " || github.ref == 'refs/heads/main')",
             {"push": False, "pr": True, "main": False}),
            ("!(github.event_name == 'pull_request'"
             " || github.ref == 'refs/heads/main')",
             {"push": True, "pr": False, "main": False}),
            ("!(success() || github.ref == 'refs/heads/main')",
             {"push": True, "pr": True, "main": False}),
            ("!(failure() || github.ref == 'refs/heads/main')",
             {"push": True, "pr": True, "main": False}),
            ("!(steps.build.outcome == 'success'"
             " || github.ref == 'refs/heads/main')",
             {"push": False, "pr": False, "main": False}),
            ("!(github.ref == 'refs/heads/a'"
             " || github.ref == 'refs/heads/b')",
             {"push": True, "pr": True, "main": True}),
            ("!((github.ref == 'refs/heads/main'"
             " || startsWith(github.ref, 'refs/tags/'))"
             " && success())",
             {"push": True, "pr": True, "main": True}),
            ("!(github.ref == 'refs/pull/12/merge')",
             {"push": True, "pr": True, "main": True}),
            ("!(github.ref == 'refs/heads/main'"
             " || !startsWith(github.ref, 'refs/heads/'))",
             {"push": True, "pr": False, "main": False}),
            ("!(github.ref == 'refs/heads/feature/a'"
             " && !github.ref == 'refs/heads/feature/b')",
             {"push": True, "pr": True, "main": True}),
            ("${{ !(github.ref == 'refs/heads/main'"
             " || !github.ref == 'refs/heads/main') }}",
             {"push": True, "pr": True, "main": False}),
            ("!(github.ref == 'refs/heads/main'"
             " || !(github.ref == 'refs/heads/main'))",
             {"push": False, "pr": False, "main": False}),
            ("!github.ref == 'refs/heads/feature/x'",
             {"push": False, "pr": False, "main": False}),
            ("!github.ref != 'refs/heads/feature/x'",
             {"push": True, "pr": True, "main": True}),
            ("!!github.ref == 'refs/heads/feature/x'",
             {"push": False, "pr": False, "main": False}),
            ("!github.ref == '0'",
             {"push": True, "pr": True, "main": True}),
            ("!((github.ref == 'refs/heads/main'"
             " || !startsWith(github.ref, 'refs/heads/'))"
             " || startsWith(github.ref, 'refs/tags/'))",
             {"push": True, "pr": False, "main": False}),
            ("!(((github.ref == 'refs/heads/main'"
             " || github.ref == 'refs/heads/x')"
             " || github.ref == 'refs/heads/y')"
             " || github.ref == 'refs/heads/z')",
             {"push": True, "pr": True, "main": False}),
            ("!((github.ref == 'refs/heads/main'"
             " || github.ref == 'refs/heads/main')"
             " || !(github.ref == 'refs/heads/main'))",
             {"push": False, "pr": False, "main": False}),
            ("!((github.ref == 'refs/heads/a'"
             " && github.ref == 'refs/heads/b')"
             " || github.ref == 'refs/heads/c')",
             {"push": False, "pr": False, "main": False}),
            ("!(github.ref == 'refs/heads/main'"
             " || !startsWith(github.ref, 'REFS/HEADS/'))",
             {"push": True, "pr": False, "main": False}),
            ("!(github.ref == 'refs/heads/x'"
             " || startsWith(github.ref, 'REFS/HEADS/'))",
             {"push": False, "pr": True, "main": False}),
            ("!(github.ref == 'refs/heads/x'"
             " || !startsWith(github.ref, 'REFS/PULL/'))",
             {"push": False, "pr": True, "main": False}),
            ("github.event_name == 'PUSH'",
             {"push": True, "pr": False, "main": True}),
            ("github.ref == 'REFS/HEADS/feature/a'",
             {"push": True, "pr": False, "main": False}),
            ("STARTSWITH(github.ref, 'REFS/HEADS/feature/')",
             {"push": True, "pr": False, "main": False}),
            ("SUCCESS()",
             {"push": True, "pr": True, "main": True}),
            ("failure()",
             {"push": True, "pr": True, "main": True}),
            ("cancelled()",
             {"push": True, "pr": True, "main": True}),
            ("${{ !cancelled() }}",
             {"push": True, "pr": True, "main": True}),
            ("!failure()",
             {"push": True, "pr": True, "main": True}),
            ("!success()",
             {"push": True, "pr": True, "main": True}),
            ("!always()",
             {"push": False, "pr": False, "main": False}),
            ("cancelled() && !cancelled()",
             {"push": False, "pr": False, "main": False}),
            ("(!cancelled() && cancelled())",
             {"push": False, "pr": False, "main": False}),
            ("success() && failure()",
             {"push": False, "pr": False, "main": False}),
            ("failure() && github.ref =="
             " 'refs/heads/feature/x'",
             {"push": True, "pr": False, "main": False}),
            ("(!success() && failure())",
             {"push": True, "pr": True, "main": True}),
            ("(!failure() && failure())",
             {"push": False, "pr": False, "main": False}),
            ("!(cancelled() || failure())",
             {"push": True, "pr": True, "main": True}),
            ("!(success() || failure())",
             {"push": True, "pr": True, "main": True}),
            ("!(always() || github.ref =="
             " 'refs/heads/feature/x')",
             {"push": False, "pr": False, "main": False}),
            ("!(!cancelled() || github.ref =="
             " 'refs/heads/main')",
             {"push": True, "pr": True, "main": False}),
            ("!(github.ref) != 'refs/heads/main'",
             {"push": True, "pr": True, "main": True}),
            ("!!github.ref == '1'",
             {"push": True, "pr": True, "main": True}),
            ("!github.ref == '1'",
             {"push": False, "pr": False, "main": False}),
            ("!(github.ref) == 'refs/heads/main'",
             {"push": False, "pr": False, "main": False}),
            ("!!github.ref == '0'",
             {"push": False, "pr": False, "main": False}),
        ]
        for text, want in may_cases:
            for route, verdict in want.items():
                with self.subTest(condition=text, route=route):
                    self.assertEqual(
                        self.step_condition_may_run(text, route),
                        verdict)

    def test_kat_fuzz_rows_ci_owned(self):
        # KAT/fuzz rows: local `none`, CI owned.
        for key in ("pkcs11-kat", "pkcs11-fuzz"):
            row = self.by_key[key]
            self.assertEqual(self.classify_row(row), "pr", key)
            for column in ("local_task", "local_full"):
                self.assertEqual(row["cells"][column]["owner"], "none",
                                 (key, column))
            for column in ("ci_pr", "ci_main"):
                self.assertEqual(row["cells"][column]["owner"], 7,
                                 (key, column))

    def test_hpc_reference_rows_ci_owned(self):
        # hpc.yml + haskell-reference.yml stay SEPARATELY required checks
        # (spec): own rows, CI-owned, with explicit local and branch-push
        # exclusions. Both workflows trigger on pull_request + main-only
        # push, so branch pushes run neither.
        cases = {
            "hpc-ratchet": ("hpc.yml", "hpc"),
            "haskell-reference-logout-journey": ("haskell-reference.yml",
                                                "reference"),
        }
        for key, (workflow, job) in cases.items():
            with self.subTest(key=key):
                row = self.by_key[key]
                self.assertEqual(self.classify_row(row), "pr")
                for column in ("local_task", "local_full", "ci_push"):
                    cell = row["cells"][column]
                    self.assertEqual(cell["owner"], "none", column)
                    self.assertTrue(cell["cmd"].startswith("n/a"), column)
                push_cmd = row["cells"]["ci_push"]["cmd"]
                self.assertTrue(
                    push_cmd.startswith("n/a (asserted ABSENT from push)"))
                # (Owner 7 pinned LIVE -- durable; the stage-0 pending
                # shape is snapshotted on fixture data in
                # test_task0_matrix_shape_snapshot, since stage 7
                # legitimately fills these cells.)
                for column in ("ci_pr", "ci_main"):
                    cell = row["cells"][column]
                    self.assertEqual(cell["owner"], 7, column)
                text = (REPO / ".github" / "workflows" / workflow) \
                    .read_text()
                self.assertIn("pull_request:", text)
                self.assertIn('branches: ["main"]', text)
                self.assertIn(".github/workflows/%s:%s" % (workflow, job),
                              row["inputs"])
        # Row inputs grounded in the executed checks: the HPC ratchet
        # compares against the committed totals file, and the reference
        # workflow is the only executor of exe:logout-journey.
        self.assertIn("spec/hpc-totals.json",
                      self.by_key["hpc-ratchet"]["inputs"])
        self.assertTrue((REPO / "spec" / "hpc-totals.json").is_file())
        hpc_text = (REPO / ".github" / "workflows" / "hpc.yml").read_text()
        self.assertIn("Compare against committed totals", hpc_text)
        self.assertIn("spec/hpc-totals.json", hpc_text)
        self.assertIn("exe:logout-journey",
                      self.by_key["haskell-reference-logout-journey"]
                      ["inputs"])
        ref_text = (REPO / ".github" / "workflows"
                    / "haskell-reference.yml").read_text()
        self.assertIn("cabal run exe:logout-journey", ref_text)

    def test_alias_rows_use_frozen_receipt_keys(self):
        # Alias row keys carry the frozen receipt keys (the stage-2 plan
        # alias map; the tree's canonical script names, present in-tree).
        aliases = {"proxy-parity": "test-proxy-parity.sh",
                   "test-demo-onboarding.sh (nested)":
                   "test-demo-onboarding.sh",
                   "usdt-live": "test-usdt-live.sh",
                   "usdt-bench-local": "test-usdt-bench.sh"}
        for key, receipt_key in aliases.items():
            self.assertEqual(self.by_key[key]["receipt_key"], receipt_key,
                             key)
            self.assertTrue((REPO / "scripts" / receipt_key).is_file(),
                            receipt_key)

    def test_demo_aggregator_row(self):
        # The DEMO aggregator is its own row, distinct from the PR-full
        # aggregator: PR/main cells pending, push inapplicable.
        row = self.by_key["demo-aggregator"]
        self.assertEqual(self.classify_row(row), "pr")
        self.assertNotEqual(row["key"], "pr-aggregator")
        self.assertNotEqual(
            row["receipt_key"],
            self.by_key["pr-aggregator"]["receipt_key"])
        self.assertEqual(row["inputs"],
                         [".github/workflows/ci.yml:demo-image"])
        for column in ("local_task", "local_full", "ci_push"):
            cell = row["cells"][column]
            self.assertEqual(cell["owner"], "none", column)
            self.assertTrue(cell["cmd"].startswith("n/a"), column)
        # (Owner 7 pinned LIVE -- durable; the stage-0 pending shape is
        # snapshotted on fixture data in
        # test_task0_matrix_shape_snapshot, since stage 7 legitimately
        # fills these cells.)
        for column in ("ci_pr", "ci_main"):
            cell = row["cells"][column]
            self.assertEqual(cell["owner"], 7, column)
        # Grounded in the existing demo-image job (needs build + shards).
        ci_yml = (REPO / ".github" / "workflows" / "ci.yml").read_text()
        self.assertIn("  demo-image:\n", ci_yml)
        self.assertIn("needs: [demo-image-build, demo-image-shards]",
                      ci_yml)
        self.assertTrue(
            (REPO / "scripts" / "demo-image-shards.py").is_file())

    def test_row0_task_set_exact(self):
        self.assertEqual(len(self.LOCAL_TASK_KEYS), 21)
        self.assertEqual(len(set(self.LOCAL_TASK_KEYS)), 21)
        for key in self.LOCAL_TASK_KEYS:
            self.assertIn(key, self.by_key)
        # Derived from the cells: rows whose local_task cell is owned by
        # stage 1/2 are EXACTLY the frozen set.
        applicable = sorted(
            row["key"] for row in self.matrix["rows"]
            if row["cells"]["local_task"]["owner"] in (1, 2))
        self.assertEqual(applicable, sorted(self.LOCAL_TASK_KEYS))

    def test_full_only_set_exact(self):
        self.assertEqual(len(self.FULL_ONLY_KEYS), 13)
        self.assertEqual(len(set(self.FULL_ONLY_KEYS)), 13)
        for key in self.FULL_ONLY_KEYS:
            self.assertIn(key, self.by_key)
        # Derived from the cells: rows with local_task n/a and local_full
        # owned are EXACTLY the frozen set.
        applicable = sorted(
            row["key"] for row in self.matrix["rows"]
            if row["cells"]["local_task"]["owner"] == "none"
            and row["cells"]["local_full"]["owner"] != "none")
        self.assertEqual(applicable, sorted(self.FULL_ONLY_KEYS))


if __name__ == "__main__":
    unittest.main()
