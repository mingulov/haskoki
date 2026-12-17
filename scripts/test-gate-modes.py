#!/usr/bin/env python3
"""Gate fixtures: hermetic lane wrapper, fast-lane step, bundle handoff.

STDLIB ONLY. Classes:
  TestFastLane      run-gates.sh fast-lane step + release-evidence.sh
                    bundle emit/evidence/check phases (real scripts, only
                    the expensive leaves stubbed)
  TestHermeticLane  scripts/ci-pkcs11-lane.sh isolation, provenance, pins,
                    uv, equivalence of the wrapper against the legacy lane
  TestUvCache       scripts/verify-uv-cache.py + the wrapper's controlled
                    uv provisioning

Stubs (docker, lane, baseline gate, demo image) live ONLY in this file as
fixtures. No timing assertions anywhere (shared working machine; load
varies). Run a class with:
  python3 scripts/test-gate-modes.py TestHermeticLane
"""
import fnmatch
import functools
import hashlib
import http.server
import itertools
import json
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"

STUB_SENTINEL = "HASKOKI-TASK0-FIXTURE-STUB"

# ---------------------------------------------------------------------------
# Fixture-only stubs (never shipped under scripts/; see test_stubs_fixture_only)
# ---------------------------------------------------------------------------

# Mid-run hook header (fixture only): HASKOKI_TEST_MIDRUN_HOOK scripts mutate
# the live inputs (fixture baseline bytes, proxy files, docker-shim state)
# between PRE capture and launch-time re-resolution. Each hook takes the
# checkout dir as $1; bodies are baked per test by write_hook().
STUB_MIDRUN_HEADER = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: mid-run input-mutation hook (fixture only).
"""

# Baseline-lookup fault hook (fixture only): a sitecustomize module the
# fixture installs on PYTHONPATH for ONE invocation (see
# install_baseline_fault). Python imports sitecustomize at startup, so this
# wraps os.listdir inside the controller's sampler processes. Configured by
# HASKOKI_TEST_BASELINE_FAULT (consumed ONLY here, never by the scripts under test):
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
rebuild_bundle() {
  # $1 = build rc (fixture only). A stubbed SUCCESSFUL packager MUST
  # recreate the output tree (the emit cleared it pre-build):
  # restore the fixture template captured pre-run (identical
  # bytes). A failed build writes nothing;
  # FAKE_MAKE_RELEASE_NOWRITE=1 models a no-op exit-0 packager
  # (success without output: must fail closed downstream).
  _RB_RC="$1"
  if [ "$_RB_RC" = "0" ] \\
      && [ "${FAKE_MAKE_RELEASE_NOWRITE:-0}" != "1" ] \\
      && [ -n "${FAKE_BUNDLE_TEMPLATE:-}" ] \\
      && [ -d "$FAKE_BUNDLE_TEMPLATE" ]; then
    rm -rf ./dist-release
    cp -a "$FAKE_BUNDLE_TEMPLATE" ./dist-release || exit 99
  fi
  exit "$_RB_RC"
}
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
# Stage-1 knob: the bundle-build launch answers the injected rc (unset
# answers 0, exactly the old behavior) and, on success, recreates the
# cleared output tree from FAKE_BUNDLE_TEMPLATE; every other launch
# succeeds. The hook-gate probe (make-release.sh --check-hooks-only)
# is NOT a bundle build and always succeeds.
if [ "$1" = "run" ]; then
  case "$*" in
    *--check-hooks-only*) ;;
    *scripts/make-release.sh*) rebuild_bundle "${FAKE_MAKE_RELEASE_RC:-0}" ;;
  esac
fi
exit 0
"""

# Stage-2 readelf stub (fixture only): poses as `readelf` BELOW the
# REAL check-usdt-probes.py the guard invokes. Default: rc 0 with no
# notes (the off build passes); T0_READELF_NOTES=1 prints one manifest
# note (the checker's own self-test sample shape), so the expect-off
# verdict fails.
STUB_READELF = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: readelf stub below the usdt gate (fixture only).
if [ "${T0_READELF_NOTES:-0}" = "1" ]; then
  printf '%s\\n' "  stapsdt 0x00000046 NT_STAPSDT (SystemTap probe descriptors) Provider: haskoki"
  printf '%s\\n' "    Name: operation_end"
  printf '%s\\n' "    Location: 0x000000000000110d, Base: 0x0000000000002000, Semaphore: 0x0000000000000000"
  printf '%s\\n' "    Arguments: 8@-8(%rbp) 8@-16(%rbp) 8@-24(%rbp) 8@-32(%rbp) 8@-40(%rbp) 8@-48(%rbp) 8@-56(%rbp)"
  exit 0
fi
printf '%s\\n' "There is no dynamic section in this file."
exit 0
"""

# Universal LANE docker for the lane handshake (fixture only;
# installed as HASKOKI_DOCKER_BIN in every fixture env). The handshake
# (inspect Id -> create -> inspect Image -> start -a -> rm) now runs on
# EVERY bank run (docker is required; hermetic is the default), so the
# legacy fixtures -- whose per-test PATH `docker` stubs only know
# `image inspect` -- need a lane-capable docker. The tag Id is served
# by delegating to PATH `docker image inspect` (so each test's own stub
# keeps ITS semantics: lane-id env, mutate-on-lane, failure when no
# lane id); create/start/rm are modelled on files under
# $HASKOKI_TEST_LANE_DOCKER_STATE; `start` of a created fingerprint
# command prints the frozen three-line fingerprint.
STUB_LANE_DOCKER = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: universal lane docker (bank handshake).
state="${HASKOKI_TEST_LANE_DOCKER_STATE:?lane docker state unset}"
mkdir -p "$state"
case "$1" in
  inspect)
    last=""
    for a in "$@"; do last="$a"; done
    case "$*" in
      *'{{.Id}}'*)
        out=$(docker image inspect --format '{{.Id}}' "$last") || exit 1
        printf '%s\\n' "$out" > "$state/last-id"
        printf '%s\\n' "$out"
        ;;
      *'{{.Image}}'*)
        [ -f "$state/$last.image" ] || exit 1
        cat "$state/$last.image"
        ;;
      *) exit 1 ;;
    esac
    ;;
  create)
    cid="lanecid$$$(date +%N)"
    if [ -n "${HASKOKI_TEST_LANE_DOCKER_IMAGE_OVERRIDE:-}" ]; then
      printf '%s\\n' "$HASKOKI_TEST_LANE_DOCKER_IMAGE_OVERRIDE" > "$state/$cid.image"
    else
      cat "$state/last-id" > "$state/$cid.image" 2>/dev/null || exit 1
    fi
    printf '%s' "$*" > "$state/$cid.cmd"
    printf '%s\\n' "$cid"
    ;;
  start)
    cid=""
    for a in "$@"; do cid="$a"; done
    [ -f "$state/$cid.cmd" ] || exit 1
    if [ -n "${HASKOKI_TEST_LANE_DOCKER_BLOCK:-}" ]; then
      : > "$HASKOKI_TEST_LANE_DOCKER_BLOCK"
      sleep 600
      exit 1
    fi
    case "$(cat "$state/$cid.cmd")" in
      *sha256sum*)
        printf '%s\\n' \\
          "cf72627ff81aef345d0a9f3807eb80f1035e0f80fe2932d12d94efc02fd68104  /etc/os-release" \\
          "9941dc28e68bc5fd788d9cd024c69e68c791d63799e7538a97b6040dd9f50fb6  /usr/lib/x86_64-linux-gnu/libc.so.6" \\
          "5bf05307c23b8db63197470d9429b10ccd1fb01168be87a4812d27db893f562f  /var/lib/dpkg/status" \\
          | head -n "${HASKOKI_TEST_LANE_DOCKER_FP_LINES:-3}"
        ;;
    esac
    ;;
  rm)
    cid=""
    for a in "$@"; do cid="$a"; done
    printf '%s\\n' "$cid" >> "$state/rm.log"
    rm -f "$state/$cid.image" "$state/$cid.cmd"
    ;;
  *) exec docker "$@" ;;
esac
"""

# Stage-1 synthetic checker pin (40-hex): the fast worlds' planted
# baseline filename pin. The verdict legs derive the REAL pin from the
# recorded lane-results filename instead (re-freeze-proof).
SYNTH_CHECKER_PIN = "aa" * 20

# Controllable fast-lane stub (stage-1 fixture only): poses as
# scripts/ci-pkcs11-lane.sh below the REAL run-gates step. Records its
# argv + resolved input paths, then behaves per env: FAKE_LANE_RC (exit;
# default 0), FAKE_LANE_RESULTS_SRC (results bytes copied fresh on
# success; required there), FAKE_LANE_RAW (the N in the raw-status line;
# default the exit code), FAKE_LANE_DELETE (rm -f $OUT on failure;
# default 1 -- 0 models a dishonest lane for the runner belt),
# FAKE_LANE_PRINT_RAW (emit the raw-status line; default 1),
# FAKE_LANE_RAW_STREAM (stdout|stderr|both: which stream carries the
# raw-status line; default stdout -- stderr/both model a lane whose
# diagnostics leak the status shape off-stdout), FAKE_LANE_SKIP_WRITE
# (exit 0 without writing results; default 0 -- models a missing-output
# lane for the runner belt).
STUB_FAST_LANE = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: controllable fast-lane stub (stage-1 fixture only).
echo "lane-argv: $*" >> "$T0_CALL_LOG"
if [ "${FAKE_LANE_LOG_ENV:-0}" = "1" ]; then
  echo "lane-env: hermetic=${HASKOKI_LANE_HERMETIC-unset} container=${HASKOKI_LANE_CONTAINER-unset} uvcache=${UV_CACHE_DIR-unset}" >> "$T0_CALL_LOG"
fi
[ "$1" = "fast" ] || { echo "stub lane: want 'fast', got [$1]" >&2; exit 3; }
_ART="$2"; _OUT="$3"
[ -n "$_ART" ] && [ -n "$_OUT" ] \
  || { echo "stub lane: want artifact + results args" >&2; exit 3; }
echo "lane-art: $_ART" >> "$T0_CALL_LOG"
echo "lane-out: $_OUT" >> "$T0_CALL_LOG"
[ -d "$_ART" ] || { echo "stub lane: artifact dir missing: $_ART" >&2; exit 3; }
_RC="${FAKE_LANE_RC:-0}"
if [ "$_RC" = "0" ]; then
  if [ "${FAKE_LANE_SKIP_WRITE:-0}" != "1" ]; then
    _SRC="${FAKE_LANE_RESULTS_SRC:?stub lane: FAKE_LANE_RESULTS_SRC unset}"
    cp "$_SRC" "$_OUT" || exit 3
  fi
else
  if [ "${FAKE_LANE_DELETE:-1}" = "1" ]; then rm -f "$_OUT"; fi
fi
if [ "${FAKE_LANE_PRINT_RAW:-1}" = "1" ]; then
  _RAW_LINE="pkcs11-check exit code: ${FAKE_LANE_RAW:-$_RC}"
  case "${FAKE_LANE_RAW_STREAM:-stdout}" in
    stderr) echo "$_RAW_LINE" >&2 ;;
    both) echo "$_RAW_LINE"; echo "$_RAW_LINE" >&2 ;;
    *) echo "$_RAW_LINE" ;;
  esac
fi
exit "$_RC"
"""

# Controllable baseline-gate stub (stage-1 fixture only): poses as
# scripts/check-pkcs11-baseline.py (python -- it runs under the real
# `python3` argv). Records argv, prints FAKE_BASELINE_MSG, exits
# FAKE_BASELINE_RC (defaults: a match message, 0).
STUB_BASELINE_GATE = """#!/usr/bin/env python3
# HASKOKI-TASK0-FIXTURE-STUB: controllable baseline-gate stub (stage-1 fixture only).
import os
import sys
open(os.environ["T0_CALL_LOG"], "a").write(
    "baseline-argv: %s\\n" % " ".join(sys.argv[1:]))
sys.stdout.write(os.environ.get(
    "FAKE_BASELINE_MSG", "pkcs11-baseline-ok: stub match") + "\\n")
sys.exit(int(os.environ.get("FAKE_BASELINE_RC", "0")))
"""

# Checker-binary replay stub (stage-1 fixture only): poses as `uv` (the
# gated `uv run --project DIR pkcs11-check ...` shape) AND as ad-hoc
# `pkcs11-check` (bare `doctor`/`test` argv) BELOW the REAL lane.
# doctor answers 0; test copies FAKE_REPLAY_SRC to --output-file and
# exits FAKE_REPLAY_RC (default 1, findings). The --module path is
# recorded (the artifact-identity legs read it back).
STUB_REPLAY_CHECKER = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: checker-binary replay stub (stage-1 fixture only).
echo "checker-argv: $*" >> "$T0_CALL_LOG"
if [ "$1" = "run" ]; then
  shift
  while [ $# -gt 0 ]; do
    case "$1" in
      --project) shift 2;;
      pkcs11-check) shift; break;;
      *) shift;;
    esac
  done
fi
_SUB="$1"; shift
if [ "$_SUB" = "doctor" ]; then
  echo "replay-checker doctor ok"
  exit 0
fi
if [ "$_SUB" = "test" ]; then
  _OUT=""; _MOD=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --output-file) _OUT="$2"; shift 2;;
      --module) _MOD="$2"; shift 2;;
      *) shift;;
    esac
  done
  [ -n "$_OUT" ] || { echo "replay-checker: no --output-file" >&2; exit 99; }
  echo "checker-module: $_MOD" >> "$T0_CALL_LOG"
  cp "${FAKE_REPLAY_SRC:?replay-checker: FAKE_REPLAY_SRC unset}" "$_OUT" \
    || exit 99
  echo "replay-checker test done"
  exit "${FAKE_REPLAY_RC:-1}"
fi
echo "replay-checker: unknown subcommand [$_SUB]" >&2
exit 99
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


_tick_counter = itertools.count(0)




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
        # Every bank run performs the lane-image handshake (docker is
        # required): fixture worlds get the universal lane docker.
        lane_docker = self.tmp / "lane-docker-bin" / "lane-docker"
        lane_docker.parent.mkdir()
        lane_docker.write_text(STUB_LANE_DOCKER)
        lane_docker.chmod(0o755)
        env["HASKOKI_DOCKER_BIN"] = str(lane_docker)
        env["HASKOKI_TEST_LANE_DOCKER_STATE"] = str(
            self.tmp / "lane-docker-state")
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
        """Arm the baseline-lookup fault hook for one invocation.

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
        prerequisites.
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
                     "scripts/check-usdt-probes.py",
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
        # The single module sits at the CI flib path, so it satisfies
        # BOTH the wave exactly-one search and the stage-2 built-lib
        # guard's exactly-one search.
        guard_so = (dev / "dist-newstyle" / "build" / "x86_64-linux"
                    / "ghc-9.10.3" / "haskoki-0.0.0" / "f" / "haskoki"
                    / "build" / "haskoki" / "libhaskoki.so")
        guard_so.parent.mkdir(parents=True, exist_ok=True)
        guard_so.write_bytes(b"fake module\n")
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
        # Stage-1 fast leaves (expensive: stubbed like the drivers): the
        # lane + baseline gate behind the REAL run-gates step, plus the
        # planted baseline the recorded pin selects.
        self.write_stub(dev / "scripts" / "ci-pkcs11-lane.sh",
                        STUB_FAST_LANE)
        self.write_stub(dev / "scripts" / "check-pkcs11-baseline.py",
                        STUB_BASELINE_GATE)
        # Checker-gate default: a clean lane-ready ambient checkout at
        # a fixture-minted pin, with the tree's exactly-one baseline
        # content-pinned to it (planted BEFORE the commit, so the tree
        # stays clean). Legs proving gate REFUSALS override
        # PKCS11_CHECK_DIR / repin afterwards.
        ambient, ambient_head = self.make_ambient_checker()
        self.write_files(dev, {
            "spec/pkcs11-check/baseline-fast-%s-openssl-memory.json"
            % ambient_head: json.dumps(
                {"schema_version": 1, "checker_pin": ambient_head,
                 "lane": "fast", "backend": "openssl-memory"}),
        })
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
        # readelf is ALWAYS stubbed (below the REAL usdt gate the
        # guard invokes): rc 0 with no notes by default, one manifest
        # note under T0_READELF_NOTES=1.
        readelf_stub = bindir / "readelf"
        readelf_stub.write_text(STUB_READELF)
        self.assertIn(STUB_SENTINEL, readelf_stub.read_text())
        readelf_stub.chmod(0o755)
        outer = self.make_outer(name="ws-direct")
        canned = self.fresh_path("canned-results.json")
        canned.write_text(json.dumps(
            {"tool": "pkcs11-check", "kind": "test-run",
             "provenance": {"framework": {"commit": SYNTH_CHECKER_PIN}},
             "summary": {"total": 1, "passed": 1}}))
        bundle_template = self.fresh_path("bundle-template")
        self.snapshot_bundle_template(dev, bundle_template)
        env = dict(self.env_base,
                   PATH=str(bindir) + os.pathsep
                   + self.env_base.get("PATH", ""),
                   T0_CALL_LOG=str(call_log),
                   T0_DOCKER_LOG=str(docker_log),
                   FAKE_LANE_RESULTS_SRC=str(canned),
                   FAKE_BUNDLE_TEMPLATE=str(bundle_template),
                   HASKOKI_MAX_SLOTS="64",
                   PKCS11_CHECK_DIR=str(ambient))
        self.assertNotIn("HASKOKI_REQUIRE_CLEAN_TREE", env)
        return {"dev": dev, "outer": outer, "env": env,
                "call_log": call_log, "docker_log": docker_log,
                "region": region, "drivers": drivers,
                "ambient": ambient, "ambient_head": ambient_head,
                "bundle_template": bundle_template}

    def run_direct(self, dev, env, args=()):
        if env.get("FAKE_BUNDLE_TEMPLATE"):
            self.snapshot_bundle_template(
                dev, env["FAKE_BUNDLE_TEMPLATE"])
        return subprocess.run(
            ["bash", "scripts/run-gates.sh", *args],
            cwd=str(dev), env=env, capture_output=True, text=True)

    @staticmethod
    def snapshot_bundle_template(dev, template):
        """Capture dev/dist-release for the stubbed packager rebuild.

        The emit clears the output tree pre-build; a stubbed
        successful build restores these pre-run bytes (identical
        content -- the stub models a faithful packager, not a stale
        one). Refreshed before EVERY runner invocation, so
        pre-run mutations are captured and post-clear rebuilds are
        exact. A missing dist-release snapshots to no template (a
        stubbed success then still finds no tree: staging fails).
        """
        template = Path(template)
        if template.exists() or template.is_symlink():
            if template.is_dir() and not template.is_symlink():
                shutil.rmtree(template)
            else:
                template.unlink()
        src = Path(dev) / "dist-release"
        if src.is_dir() and not src.is_symlink():
            shutil.copytree(src, template, symlinks=True,
                            copy_function=shutil.copy2)

    def make_ambient_checker(self, dirty=False):
        """Ambient checker checkout at a fixture-minted pin + that pin.

        The clone carries committed pyproject.toml + src/pkcs11_check/
        (the REAL lane's gated-launch prerequisites), so it proves the
        run-gates checker gate AND feeds uv-shape replay legs.
        """
        remote, _, head = self.make_checker()
        clone = self.fresh_path("ambient-checker")
        self.git(self.tmp, "clone", "-q", str(remote), str(clone),
                 check=True)
        self.git(clone, "checkout", "-q", head, check=True)
        (clone / "pyproject.toml").write_text(
            "[project]\nname = \"pkcs11-check-fixture\"\n"
            "version = \"0.0.0\"\n")
        pkg = clone / "src" / "pkcs11_check"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("# fixture checker package\n")
        head = self.commit_all(clone, "lane-ready layout")
        if dirty:
            (clone / "check.py").write_text("# dirty\n")
        got = self.git(clone, "rev-parse", "HEAD",
                       check=True).stdout.strip()
        self.assertEqual(got, head)
        return clone, head

    def repin_tree_baseline(self, fix, file_pin, content_pin=None):
        """Exactly-one tree baseline with chosen filename/content pins."""
        basedir = fix["dev"] / "spec" / "pkcs11-check"
        for old in basedir.glob("baseline-fast-*-openssl-memory.json"):
            old.unlink()
        (basedir
         / ("baseline-fast-%s-openssl-memory.json" % file_pin)).write_text(
             json.dumps({"schema_version": 1,
                         "checker_pin": content_pin or file_pin,
                         "lane": "fast", "backend": "openssl-memory"}))






class TestFastLane(FixtureMixin, unittest.TestCase):
    """Stage-1 fast lane + baseline verdict in run-gates.sh (FULL first).

    Every leg executes the REAL run-gates.sh entry point (byte-identical
    dev-checkout copy, expensive leaves stubbed) or the REAL
    release-evidence.sh phases directly; the lane/baseline are stubbed
    underneath except in the legs that name the real ones. No timing
    assertions anywhere.
    """

    LANE_BANNER = "=== fast lane (pkcs11-check) ==="
    VERDICT_BANNER = "=== fast baseline verdict ==="
    GUARD_BANNER = "=== usdt off-manifest check (built lib) ==="
    SCOPED_ARGV = ["python3", "scripts/test-gate-modes.py", "TestFastLane"]
    # The full-mode step banners at the banked base (today's list): the
    # structural test pins full == these + the two fast banners only.
    BASE_BANNERS = [
        "=== static gates (build-free; parity first) ===",
        "=== forced clean build + warnings norm (pinned container) ===",
        "=== hook gate + cabal test all (pinned container) ===",
        "=== out-of-tree consumer check (pinned container) ===",
        "=== benchmark self-test + sdist build (exact build above) ===",
        "=== executed test-tree join (builder context, needs the built suites) ===",
        "=== static gate 25 (needs the built tests) ===",
        "=== release evidence (drivers + install) ===",
    ]

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        recorded = sorted(
            (SCRIPTS / "testdata").glob("lane-results-*.json"))
        if len(recorded) != 1:
            raise AssertionError(
                "want exactly one recorded lane-results file, found %d"
                % len(recorded))
        cls.recorded = recorded[0]
        pin = recorded[0].name[len("lane-results-"):-len(".json")]
        if re.fullmatch(r"[0-9a-f]{40}", pin) is None:
            raise AssertionError("recorded filename carries no pin: %s"
                                 % recorded[0].name)
        cls.pin = pin
        baseline = (REPO / "spec" / "pkcs11-check"
                    / ("baseline-fast-%s-openssl-memory.json" % pin))
        if not baseline.is_file():
            raise AssertionError("real baseline missing for pin %s" % pin)
        cls.baseline = baseline

    # -- fast-world builders -------------------------------------------

    def fast_setup(self, env_extra=None, record_sha=None):
        """The direct world + toolchain-record plant + canned results.

        record_sha: the record's `git SHA:` plant (default: the dev
        HEAD, the realistic no-arg value); the worktree leg passes the
        classified rev explicitly.
        """
        fix = self.direct_setup()
        dev = fix["dev"]
        if record_sha is None:
            record_sha = self.git(dev, "rev-parse", "HEAD",
                                  check=True).stdout.strip()
        branch = self.git(dev, "rev-parse", "--abbrev-ref", "HEAD",
                          check=True).stdout.strip()
        (dev / "dist-release" / "haskoki-0.0.0"
         / "toolchain-record.txt").write_text(
             "toolchain record -- haskoki 0.0.0\n"
             "built: 2026-06-01T00:00:00Z\n"
             "git SHA: %s\ngit branch: %s\n" % (record_sha, branch))
        env = dict(fix["env"])
        env.update(env_extra or {})
        fix["env"] = env
        return fix

    def run_fast(self, fix):
        return self.run_direct(fix["dev"], fix["env"])

    def run_phase(self, fix, *argv):
        if fix["env"].get("FAKE_BUNDLE_TEMPLATE"):
            self.snapshot_bundle_template(
                fix["dev"], fix["env"]["FAKE_BUNDLE_TEMPLATE"])
        return subprocess.run(
            ["bash", "scripts/release-evidence.sh", *argv],
            cwd=str(fix["dev"]), env=fix["env"],
            capture_output=True, text=True)

    def run_phase_sh(self, fix, *argv):
        # The REAL `sh` entry (the script's own shebang is `#!/bin/sh`;
        # the :677 fixture invokes via sh too). Byte-identical to
        # run_phase except the interpreter.
        if fix["env"].get("FAKE_BUNDLE_TEMPLATE"):
            self.snapshot_bundle_template(
                fix["dev"], fix["env"]["FAKE_BUNDLE_TEMPLATE"])
        return subprocess.run(
            ["sh", "scripts/release-evidence.sh", *argv],
            cwd=str(fix["dev"]), env=fix["env"],
            capture_output=True, text=True)

    def fd_filtered_path(self, fix):
        # The mise-shim PATH filter shared by the fd-exhaustion phase
        # wrapper and the ambient-sh single resolution: segments whose
        # python3 entry resolves to a version-manager shim are dropped
        # -- the shim itself needs more than 9 fds to start
        # (`mise ERROR Too many open files`), so without this the
        # phase's inventory parse would die before reaching the code
        # under test. Production/CI resolve python3 to a real
        # interpreter (verified: /usr/bin/python3 starts fine under
        # `ulimit -n 9`); the filter reproduces that here and is a
        # no-op where no shim shadows python3. Fixture stubs (docker,
        # rm/mv plants, fault shims in PATH[0]) are never filtered:
        # only a segment whose python3 resolves to a `mise` binary
        # goes (python3 is the only phase tool so shadowed here).
        segs = []
        for seg in fix["env"]["PATH"].split(os.pathsep):
            shim = os.path.join(seg, "python3")
            if (os.path.exists(shim)
                    and os.path.basename(os.path.realpath(shim))
                    == "mise"):
                continue
            segs.append(seg)
        return os.pathsep.join(segs)

    def resolve_fd_sh(self, fix):
        # Single-resolution for the ambient-sh fd-exhaustion flow
        # (Tier-2 round-10 condition T1-T2R9-1): the phase wrapper
        # filters mise-shim PATH segments before resolving `sh`
        # while the limit/redirection probes resolved on the
        # ORIGINAL PATH, so with a PATH where a dropped segment
        # holds an `sh` differing from the kept one, probe and
        # phase used DIFFERENT interpreters and the leg took the
        # wrong branch either way. Resolve the ambient `sh` ONCE
        # on the SAME filtered PATH the phase uses; the caller
        # passes that single executable path to the limit probe,
        # the redirection probe, and the phase wrapper, so all
        # three agree by construction.
        hit = shutil.which("sh", path=self.fd_filtered_path(fix))
        self.assertIsNotNone(
            hit, "no sh on the filtered PATH for the fd-exhaustion flow")
        return hit

    def run_phase_fd_limited(self, fix, interp, *argv):
        # The REAL entry with ONLY the child phase process constrained
        # to RLIMIT_NOFILE=9: a subshell lowers its own soft limit, then
        # execs the phase (the limit is inherited; the test runner and
        # every sibling process keep their own limits). Byte-identical
        # to run_phase/run_phase_sh past the exec. `interp` is "sh" or
        # "bash", or an argv list such as ["busybox", "sh"] (the
        # wrapper matches the phase interpreter either way, so each
        # leg still runs under exactly one interpreter). `interp` may
        # also be an already-resolved executable path (the
        # single-resolution shape -- see resolve_fd_sh). PATH
        # hermeticity comes from fd_filtered_path (shared with the
        # ambient-sh resolution, so probe and phase filter
        # identically).
        if fix["env"].get("FAKE_BUNDLE_TEMPLATE"):
            self.snapshot_bundle_template(
                fix["dev"], fix["env"]["FAKE_BUNDLE_TEMPLATE"])
        env = dict(fix["env"])
        env["PATH"] = self.fd_filtered_path(fix)
        if isinstance(interp, str):
            wrap = [interp]
            inner = interp
        else:
            wrap = list(interp)
            inner = " ".join(shlex.quote(word) for word in interp)
        return subprocess.run(
            [*wrap, "-c",
             "ulimit -n 9; exec %s scripts/release-evidence.sh \"$@\""
             % inner,
             "fd-limit-wrap", *argv],
            cwd=str(fix["dev"]), env=env,
            capture_output=True, text=True)

    def evidence_dir_of(self, fix):
        hit = fix["env"].get("HASKOKI_EVIDENCE_DIR")
        if hit:
            return Path(hit)
        cands = sorted(p for p in
                       (fix["dev"] / "dist-release-evidence").iterdir()
                       if p.is_dir())
        self.assertEqual(len(cands), 1)
        return cands[0]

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

    def manifest_of(self, fix):
        return (self.evidence_dir_of(fix) / "MANIFEST.txt").read_text()

    @staticmethod
    def read_handoff(path):
        out = {}
        for line in Path(path).read_text().splitlines():
            key, sep, val = line.partition("=")
            if not sep:
                raise AssertionError("malformed handoff line: %r" % line)
            if key in out:
                raise AssertionError("duplicate handoff key: %s" % key)
            out[key] = val
        return out

    def handoff_of(self, fix):
        return self.read_handoff(
            self.evidence_dir_of(fix) / "bundle-handoff.env")

    @staticmethod
    def lane_rows(text):
        return [line for line in text.splitlines()
                if line.startswith("fast-lane ")
                and " tree=" in line]

    @staticmethod
    def verdict_rows(text):
        # Schema v2: the echoed manifest carries baseline-verdict
        # ROWS too (key-first, no verdict= field); verdict prints
        # always carry verdict=.
        return [line for line in text.splitlines()
                if line.startswith("baseline-verdict ")
                and " verdict=" in line]

    @staticmethod
    def step_lines(text):
        return [line for line in text.splitlines()
                if re.fullmatch(r"fast-lane (PASS|FAIL) [a-z-]+", line)]

    def use_real_lane(self, fix, replay_src, replay_rc="1"):
        """Swap the lane stub for the REAL lane + replay checker binary
        (gated `uv run` shape: the leg's PKCS11_CHECK_DIR must be a
        clean lane-ready checkout, which the default provisioning is).
        """
        dev = fix["dev"]
        lane = dev / "scripts" / "ci-pkcs11-lane.sh"
        lane.write_bytes((SCRIPTS / "ci-pkcs11-lane.sh").read_bytes())
        self.assertEqual(lane.read_bytes(),
                         (SCRIPTS / "ci-pkcs11-lane.sh").read_bytes())
        cfg = dev / "scripts" / "ci-backend.toml"
        cfg.write_bytes((SCRIPTS / "ci-backend.toml").read_bytes())
        self.assertEqual(cfg.read_bytes(),
                         (SCRIPTS / "ci-backend.toml").read_bytes())
        uvbin = self.fresh_path("uvbin")
        uvbin.mkdir()
        self.write_stub(uvbin / "uv", STUB_REPLAY_CHECKER)
        env = fix["env"]
        env["PATH"] = str(uvbin) + os.pathsep + env["PATH"]
        env["FAKE_REPLAY_SRC"] = str(replay_src)
        env["FAKE_REPLAY_RC"] = replay_rc
        # Legacy-lane fixture (stub uv, PKCS11_CHECK_DATA_DIR set):
        # the explicit non-hermetic opt-out; the default-on path is
        # covered by the TestHermeticLane / default-input legs.
        env["HASKOKI_LANE_HERMETIC"] = "0"
        data = self.fresh_path("empty-data")
        data.mkdir()
        env["PKCS11_CHECK_DATA_DIR"] = str(data)

    def use_real_baseline(self, fix):
        dev = fix["dev"]
        comp = dev / "scripts" / "check-pkcs11-baseline.py"
        comp.write_bytes((SCRIPTS / "check-pkcs11-baseline.py").read_bytes())
        self.assertEqual(comp.read_bytes(),
                         (SCRIPTS / "check-pkcs11-baseline.py").read_bytes())

    def freeze_clock(self, fix):
        """Shadow `date` with a frozen clock (fixture only): stamps,
        run-id epochs and phase durations become deterministic; PIDs
        still vary, so run-id normalization stays exercised."""
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        self.write_stub(
            bindir / "date",
            "#!/bin/sh\n# %s: frozen clock (fixture only).\n"
            "case \"$*\" in *%%s*) echo 1750000000;; "
            "*%%Y*) echo 20260601T000000Z;; *) echo 20260601T000000Z;; esac\n"
            % STUB_SENTINEL)

    def docker_stub_with_build(self):
        """STUB_DIRECT_DOCKER + `docker build --iidfile` emulation.

        The REAL demo build phase needs its image id from the build's
        own output; every other launch keeps the stock stub behavior
        (identity probe, make-release rc knob, argv logging).
        """
        hook = (
            "if [ \"$1\" = \"build\" ]; then\n"
            "  _prev=\"\"\n"
            "  for _arg in \"$@\"; do\n"
            "    if [ \"$_prev\" = \"--iidfile\" ]; then\n"
            "      printf '%s\\n' \"" + DEMO_FIXED_IMAGE_ID + "\""
            " >\"$_arg\" || exit 1\n"
            "    fi\n"
            "    _prev=\"$_arg\"\n"
            "  done\n"
            "fi\n")
        variant = STUB_DIRECT_DOCKER.replace(
            "fi\nexit 0\n", "fi\n" + hook + "exit 0\n")
        self.assertIn(DEMO_FIXED_IMAGE_ID, variant)
        self.assertIn("@TOOLCHAIN_ID@", variant)
        return variant.replace("@TOOLCHAIN_ID@",
                               DIRECT_FIXED_IMAGE_ID)

    _realbuild_ws = None

    @classmethod
    def realbuild_workspace(cls):
        """Shared real haskoki checkout + container toolchain state.

        ONE cold build amortized across the real-build legs: a `git
        clone` of the tree under test @ HEAD (whole workspace mounted
        at /work; CWD selects src vs linked dirs) plus a mounted
        container HOME (the cabal store + index persist across docker
        runs). The sharing is cache-only: every leg runs its OWN
        build commands and asserts on THEIR outputs. Fails closed on
        missing docker/image (these legs prove real-build behavior;
        a yield would pass vacuously).
        """
        if cls._realbuild_ws is not None:
            return cls._realbuild_ws
        if shutil.which("docker") is None:
            raise AssertionError(
                "real-build legs need docker (fail closed)")
        image = os.environ.get("HASKOKI_IMAGE",
                               "haskoki-dev:ghc-9.10.3")
        probe = subprocess.run(
            ["docker", "inspect", image, "--format", "{{.Id}}"],
            capture_output=True, text=True)
        if probe.returncode != 0:
            raise AssertionError(
                "real-build legs need the toolchain image %s: %s"
                % (image, probe.stderr.strip()))
        for rel in ("haskoki.cabal", "cabal.project",
                    "cabal.project.freeze",
                    "scripts/make-release.sh"):
            if not (REPO / rel).is_file():
                raise AssertionError(
                    "real-build input missing: %s" % rel)
        ws = Path(tempfile.mkdtemp(prefix="t1r1-realbuild-"))
        cls.addClassCleanup(shutil.rmtree, ws, True)
        src = ws / "src"
        proc = subprocess.run(
            ["git", "clone", "-q", str(REPO), str(src)],
            capture_output=True, text=True)
        if proc.returncode != 0:
            raise AssertionError(
                "real-build clone failed: %s" % proc.stderr.strip())
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=str(src),
            capture_output=True, text=True)
        if head.returncode != 0:
            raise AssertionError("real-build clone has no HEAD")
        (ws / "home").mkdir()
        (ws / "wrap").mkdir()
        cls._realbuild_ws = {"ws": ws, "src": src, "home": ws / "home",
                             "image": image,
                             "head": head.stdout.strip(),
                             "updated": False}
        return cls._realbuild_ws

    @classmethod
    def realbuild_run(cls, subdir, container_cmd, label, timeout=3600):
        """Run container_cmd in the toolchain image (CWD=/work/<subdir>,
        shared mounted HOME). Asserts rc 0 (fail closed). The timeout
        is a hang-guard that only fails on infinite blocking, never a
        timing assertion. Returns the completed proc (stdout logged by
        the caller for provenance)."""
        ws = cls._realbuild_ws
        try:
            proc = subprocess.run(
                ["docker", "run", "--rm", "--network", "host",
                 "-v", "%s:/work" % ws["ws"], "-w", "/work/%s" % subdir,
                 "-e", "HOME=/work/home", ws["image"], *container_cmd],
                capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise AssertionError(
                "real-build %s hung (hang-guard %ss)" % (label, timeout))
        if proc.returncode != 0:
            raise AssertionError(
                "real-build %s failed (rc=%d): %s"
                % (label, proc.returncode,
                   (proc.stdout + proc.stderr)[-3000:]))
        return proc

    @classmethod
    def realbuild_update(cls):
        ws = cls._realbuild_ws
        if ws["updated"]:
            return
        cls.realbuild_run("src", ["cabal", "update"], "cabal-update",
                          timeout=1800)
        ws["updated"] = True

    def fallback_translator_stub(self, ws, dev):
        """Stock docker stub + make-release translation to the shared
        real-build workspace: the REAL emit fallback code launches the
        REAL packager in the container (CWD=/work/src) with a
        PATH-injected cabal argv recorder below it (records, then execs
        the real cabal); the produced tree is transplanted back to the
        fixture dev world (byte-verified by the caller). Identity
        probes go to the REAL docker; every other launch keeps stock
        stub behavior."""
        image = ws["image"]
        proc = subprocess.run(
            ["docker", "run", "--rm", image, "sh", "-c",
             "echo $PATH; command -v cabal"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        img_path, real_cabal = proc.stdout.strip().splitlines()
        self.assertTrue(real_cabal.startswith("/"), real_cabal)
        wrap = ws["ws"] / "wrap"
        (wrap / "cabal.log").unlink(missing_ok=True)
        (wrap / "cabal").write_text(
            "#!/bin/sh\n"
            "# T1R1-FIXTURE-WRAP: cabal argv recorder (fixture only).\n"
            "printf '%%s\\n' \"cabal-argv: $*\" >> /work/wrap/cabal.log\n"
            "for _a in \"$@\"; do\n"
            "  printf 'CABARGV %%s\\n' \"$_a\" >> /work/wrap/cabal.log\n"
            "done\n"
            "printf 'CABARGV-END\\n' >> /work/wrap/cabal.log\n"
            "exec \"%s\" \"$@\"\n" % real_cabal)
        (wrap / "cabal").chmod(0o755)
        real_docker = shutil.which("docker")
        self.assertIsNotNone(real_docker)
        xlate = (
            "translate_make_release() {\n"
            "  _SEEN=0\n"
            "  _PKG_ARGS=\"\"\n"
            "  for _a in \"$@\"; do\n"
            "    if [ \"$_SEEN\" = \"1\" ]; then\n"
            "      _PKG_ARGS=\"$_PKG_ARGS $_a\"\n"
            "    elif [ \"$_a\" = \"scripts/make-release.sh\" ]; then\n"
            "      _SEEN=1\n"
            "    fi\n"
            "  done\n"
            "  [ \"$_SEEN\" = \"1\" ] || return 99\n"
            "  cp \"@FIXDEV@/cabal.bundle.project\""
            " \"@WSSRC@/cabal.bundle.project\" || return 1\n"
            "  cp \"@FIXDEV@/cabal.bundle.project.freeze\""
            " \"@WSSRC@/cabal.bundle.project.freeze\" || return 1\n"
            "  \"@REALDOCKER@\" run --rm --network host"
            " -v \"@WS@:/work\" -w /work/src \\\n"
            "    -e HOME=/work/home -e \"PATH=/work/wrap:@IMGPATH@\""
            " \"@IMAGE@\" \\\n"
            "    scripts/make-release.sh $_PKG_ARGS || return $?\n"
            "  _VER=$(grep -m1 '^version:' \"@WSSRC@/haskoki.cabal\""
            " | awk '{print $2}')\n"
            "  [ -n \"$_VER\" ] || return 1\n"
            "  rm -rf \"@FIXDEV@/dist-release/haskoki-$_VER\"\n"
            "  mkdir -p \"@FIXDEV@/dist-release\" || return 1\n"
            "  cp -a \"@WSSRC@/dist-release/haskoki-$_VER\""
            " \"@FIXDEV@/dist-release/haskoki-$_VER\" || return 1\n"
            "  return 0\n"
            "}\n")
        variant = STUB_DIRECT_DOCKER.replace(
            "case \"$*\" in\n"
            "  *'{{.Id}}'*)\n"
            "    printf '%s\\n' \"@TOOLCHAIN_ID@\"\n"
            "    exit 0\n"
            "    ;;\n"
            "esac",
            "case \"$*\" in\n"
            "  *'{{.Id}}'*) exec \"@REALDOCKER@\" \"$@\" ;;\n"
            "esac")
        variant = variant.replace(
            "*scripts/make-release.sh*)"
            " rebuild_bundle \"${FAKE_MAKE_RELEASE_RC:-0}\" ;;",
            "*scripts/make-release.sh*)"
            " translate_make_release \"$@\"; exit \"$?\" ;;")
        self.assertNotIn("@TOOLCHAIN_ID@", variant)
        self.assertNotIn("FAKE_MAKE_RELEASE_RC", variant)
        variant = variant.replace(
            "#!/bin/sh\n", "#!/bin/sh\n" + xlate, 1)
        return (variant.replace("@WS@", str(ws["ws"]))
                .replace("@WSSRC@", str(ws["src"]))
                .replace("@FIXDEV@", str(dev))
                .replace("@REALDOCKER@", real_docker)
                .replace("@IMGPATH@", img_path)
                .replace("@IMAGE@", image))

    def identity_translator_stub(self, ws, dev):
        """Stock docker stub + REAL toolchain for the runner's ACTUAL
        packager + wave-prebuild launches: the packager runs the REAL
        `make-release.sh` in the shared workspace container and the
        produced tree is transplanted back; the wave prebuild runs
        the REAL `cabal build all --enable-tests --enable-benchmarks`
        there and the three verified artifacts are transplanted back
        at their workspace-relative paths. Identity probes go to the
        REAL docker; every other launch keeps stock stub behavior.
        Both translations log the real commands' output to the
        workspace translate log (freshness proof) and fail closed
        when the build or transplant finds nothing.
        """
        translog = ws["ws"] / "identity-translate.log"
        if translog.exists():
            translog.unlink()
        xlate = (
            "translate_identity_packager() {\n"
            "  _SEEN=0\n"
            "  _PKG_ARGS=\"\"\n"
            "  for _a in \"$@\"; do\n"
            "    if [ \"$_SEEN\" = \"1\" ]; then\n"
            "      _PKG_ARGS=\"$_PKG_ARGS $_a\"\n"
            "    elif [ \"$_a\" = \"scripts/make-release.sh\" ]; then\n"
            "      _SEEN=1\n"
            "    fi\n"
            "  done\n"
            "  [ \"$_SEEN\" = \"1\" ] || return 99\n"
            "  \"@REALDOCKER@\" run --rm --network host"
            " -v \"@WS@:/work\" -w /work/src \\\n"
            "    -e HOME=/work/home \"@IMAGE@\" \\\n"
            "    scripts/make-release.sh $_PKG_ARGS"
            " >>\"@TRANSLOG@\" 2>&1 || return $?\n"
            "  _VER=$(grep -m1 '^version:' \"@WSSRC@/haskoki.cabal\""
            " | awk '{print $2}')\n"
            "  [ -n \"$_VER\" ] || return 1\n"
            "  [ -f \"@WSSRC@/dist-release/haskoki-$_VER"
            "/lib/libhaskoki.so\" ] || return 1\n"
            "  rm -rf \"@FIXDEV@/dist-release/haskoki-$_VER\"\n"
            "  mkdir -p \"@FIXDEV@/dist-release\" || return 1\n"
            "  cp -a \"@WSSRC@/dist-release/haskoki-$_VER\""
            " \"@FIXDEV@/dist-release/haskoki-$_VER\" || return 1\n"
            "  return 0\n"
            "}\n"
            "translate_identity_prebuild() {\n"
            "  \"@REALDOCKER@\" run --rm --network host"
            " -v \"@WS@:/work\" -w /work/src \\\n"
            "    -e HOME=/work/home \"@IMAGE@\" \\\n"
            "    cabal build all --enable-tests --enable-benchmarks"
            " >>\"@TRANSLOG@\" 2>&1 || return $?\n"
            "  _SO=$(find \"@WSSRC@/dist-newstyle\""
            " -name 'libhaskoki*.so' 2>/dev/null | sort)\n"
            "  _N=$(printf '%s' \"$_SO\" | grep -c . || true)\n"
            "  [ -n \"$_SO\" ] && [ \"$_N\" -eq 1 ] || return 1\n"
            "  _CLI=$(find \"@WSSRC@/dist-newstyle\""
            " -path '*haskoki-client/haskoki-client' -type f"
            " 2>/dev/null | sort | head -1)\n"
            "  [ -n \"$_CLI\" ] || return 1\n"
            "  _PROBE=$(find \"@WSSRC@/dist-newstyle\""
            " -name 'lifecycle-probe' -type f"
            " 2>/dev/null | sort | head -1)\n"
            "  [ -n \"$_PROBE\" ] || return 1\n"
            "  for _F in \"$_SO\" \"$_CLI\" \"$_PROBE\"; do\n"
            "    _REL=${_F#@WSSRC@/dist-newstyle/}\n"
            "    mkdir -p \"@FIXDEV@/dist-newstyle/$(dirname \"$_REL\")\""
            " || return 1\n"
            "    cp -a \"$_F\" \"@FIXDEV@/dist-newstyle/$_REL\""
            " || return 1\n"
            "  done\n"
            "  return 0\n"
            "}\n"
            "translate_identity_flib() {\n"
            "  \"@REALDOCKER@\" run --rm --network host"
            " -v \"@WS@:/work\" -w /work/src \\\n"
            "    -e HOME=/work/home \"@IMAGE@\" \\\n"
            "    cabal build flib:haskoki"
            " >>\"@TRANSLOG@\" 2>&1 || return $?\n"
            "  _SO=$(find \"@WSSRC@/dist-newstyle\""
            " -name 'libhaskoki*.so' 2>/dev/null | sort)\n"
            "  _N=$(printf '%s' \"$_SO\" | grep -c . || true)\n"
            "  [ -n \"$_SO\" ] && [ \"$_N\" -eq 1 ] || return 1\n"
            "  _REL=${_SO#@WSSRC@/dist-newstyle/}\n"
            "  mkdir -p \"@FIXDEV@/dist-newstyle/$(dirname \"$_REL\")\""
            " || return 1\n"
            "  cp -a \"$_SO\" \"@FIXDEV@/dist-newstyle/$_REL\""
            " || return 1\n"
            "  return 0\n"
            "}\n")
        variant = STUB_DIRECT_DOCKER.replace(
            "case \"$*\" in\n"
            "  *'{{.Id}}'*)\n"
            "    printf '%s\\n' \"@TOOLCHAIN_ID@\"\n"
            "    exit 0\n"
            "    ;;\n"
            "esac",
            "case \"$*\" in\n"
            "  *'{{.Id}}'*) exec \"@REALDOCKER@\" \"$@\" ;;\n"
            "esac")
        variant = variant.replace(
            "*scripts/make-release.sh*)"
            " rebuild_bundle \"${FAKE_MAKE_RELEASE_RC:-0}\" ;;",
            "*scripts/make-release.sh*)"
            " translate_identity_packager \"$@\"; exit \"$?\" ;;")
        variant = variant.replace(
            "    *--check-hooks-only*) ;;",
            "    *--check-hooks-only*) ;;\n"
            "    *cabal\\ build\\ all\\ --enable-tests\\"
            " --enable-benchmarks*)"
            " translate_identity_prebuild \"$@\"; exit \"$?\" ;;\n"
            "    *cabal\\ build\\ flib:haskoki*)"
            " translate_identity_flib \"$@\"; exit \"$?\" ;;")
        self.assertNotIn("@TOOLCHAIN_ID@", variant)
        self.assertNotIn("rebuild_bundle \"${FAKE_MAKE_RELEASE_RC",
                         variant)
        self.assertIn("translate_identity_packager", variant)
        self.assertIn("translate_identity_prebuild", variant)
        self.assertIn("translate_identity_flib", variant)
        variant = variant.replace(
            "#!/bin/sh\n", "#!/bin/sh\n" + xlate, 1)
        real_docker = shutil.which("docker")
        self.assertIsNotNone(real_docker)
        return (variant.replace("@WS@", str(ws["ws"]))
                .replace("@WSSRC@", str(ws["src"]))
                .replace("@FIXDEV@", str(dev))
                .replace("@REALDOCKER@", real_docker)
                .replace("@TRANSLOG@", str(translog))
                .replace("@IMAGE@", ws["image"]))

    @staticmethod
    def cabal_argvs(log_text):
        vectors, cur = [], None
        for line in log_text.splitlines():
            if line.startswith("CABARGV "):
                if cur is None:
                    cur = []
                cur.append(line[len("CABARGV "):])
            elif line == "CABARGV-END":
                vectors.append(cur)
                cur = None
        if cur is not None:
            raise AssertionError("unterminated cabal argv vector")
        return vectors

    @staticmethod
    def realbuild_exactly_one_so(builddir):
        found = sorted(builddir.glob("**/libhaskoki*.so"))
        if len(found) != 1:
            raise AssertionError(
                "want exactly one libhaskoki*.so under %s, found %d: %s"
                % (builddir, len(found),
                   [str(p) for p in found][:5]))
        return found[0]

    @staticmethod
    def assert_trees_same_content(want_root, got_root):
        """Byte-identity between two trees (relpath + sha256 per file)."""
        def snap(root):
            return sorted(
                (str(p.relative_to(root)),
                 hashlib.sha256(p.read_bytes()).hexdigest())
                for p in Path(root).rglob("*") if p.is_file())
        want, got = snap(want_root), snap(got_root)
        if want != got:
            wset, gset = dict(want), dict(got)
            raise AssertionError(
                "tree bytes differ: only-want=%s only-got=%s "
                "changed=%s" % (
                    sorted(set(wset) - set(gset))[:5],
                    sorted(set(gset) - set(wset))[:5],
                    sorted(k for k in set(wset) & set(gset)
                           if wset[k] != gset[k])[:5]))
        if not want:
            raise AssertionError("empty tree snapshot: %s" % want_root)

    def plant_real_baseline(self, fix):
        """Replace the fixture tree baseline with the REAL baseline bytes."""
        dev = fix["dev"]
        for old in (dev / "spec" / "pkcs11-check").glob(
                "baseline-fast-*-openssl-memory.json"):
            old.unlink()
        dst = (dev / "spec" / "pkcs11-check"
               / ("baseline-fast-%s-openssl-memory.json" % self.pin))
        dst.write_bytes(self.baseline.read_bytes())
        self.assertEqual(dst.read_bytes(), self.baseline.read_bytes())

    def write_stub_results(self, pin=SYNTH_CHECKER_PIN,
                           name="stub-results.json"):
        """Minimal lane results bytes carrying the recorded pin (None omits
        provenance, for the unrecorded-pin leg)."""
        path = self.fresh_path(name)
        fw = {"commit": pin} if pin is not None else {}
        path.write_text(json.dumps(
            {"tool": "pkcs11-check", "kind": "test-run",
             "provenance": {"framework": fw},
             "summary": {"total": 1, "passed": 1}}))
        return path

    def restamp_recorded(self, fix, name="restamped-results.json"):
        """Recorded bytes re-stamped with the leg checker's HEAD.

        The REAL lane refuses bytes stamped with a foreign commit, so
        legs replaying the recording under a fixture-minted checker
        re-stamp a COPY (the committed bytes are untouched).
        """
        data = json.loads(self.recorded.read_text())
        data["provenance"]["framework"]["commit"] = fix["ambient_head"]
        dst = self.fresh_path(name)
        dst.write_text(json.dumps(data, indent=1))
        return dst

    def mutate_recorded_to_drift(self, dst=None):
        """Recorded bytes with the first xfailed record flipped to failed
        (counts/status/summary kept consistent): the REAL comparator
        must exit 1 (drift), never 2."""
        data = json.loads(self.recorded.read_text())
        flipped = False
        for unit in data["units"]:
            for tst in unit.get("tests", []):
                if tst["outcome"] == "xfailed" and not flipped:
                    tst["outcome"] = "failed"
                    unit["counts"]["xfailed"] -= 1
                    unit["counts"]["failed"] += 1
                    if unit["status"] == "passed":
                        unit["status"] = "failed"
                        unit["returncode"] = 1
                    flipped = True
            if flipped:
                break
        self.assertTrue(flipped)
        data["summary"]["xfailed"] -= 1
        data["summary"]["failed"] += 1
        dst = dst or self.fresh_path("drift-results.json")
        dst.write_text(json.dumps(data, indent=1))
        return dst

    def readelf_notes(self, path):
        # No rc assertion: presence (NT_STAPSDT shown or not) is the
        # signal, and an unreadable file fails the positive assertion
        # loud anyway.
        proc = subprocess.run(["readelf", "-n", str(path)],
                              capture_output=True, text=True)
        return proc.stdout

    # -- outcome mapping (stub lane + stub baseline, REAL entry) --------

    def assert_fast_success(self, fix, proc, raw):
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(self.LANE_BANNER, proc.stdout)
        self.assertIn(self.VERDICT_BANNER, proc.stdout)
        rows = self.lane_rows(proc.stdout)
        self.assertEqual(len(rows), 1)
        tree = str(fix["dev"] / "dist-release" / "haskoki-0.0.0")
        self.assertIn("tree=%s" % tree, rows[0])
        hand = self.handoff_of(fix)
        self.assertIn("treedigest=%s" % hand["TREE_DIGEST"], rows[0])
        self.assertIn("results=", rows[0])
        self.assertIn("raw=%s" % raw, rows[0])
        verdict = self.verdict_rows(proc.stdout)
        self.assertEqual(len(verdict), 1)
        self.assertIn("verdict=baseline-match", verdict[0])
        self.assertIn("pkcs11-baseline-ok: stub match", verdict[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane PASS baseline-match"])
        calls = fix["call_log"].read_text()
        want = ("baseline-fast-%s-openssl-memory.json" % SYNTH_CHECKER_PIN)
        self.assertIn(want, calls)

    def test_fast_lane_clean_run_success(self):
        fix = self.fast_setup(env_extra={"FAKE_LANE_RAW": "0"})
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")

    def test_fast_lane_findings_run_success(self):
        fix = self.fast_setup(env_extra={"FAKE_LANE_RAW": "1"})
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "1")

    def test_fast_lane_baseline_drift_fails(self):
        fix = self.fast_setup(env_extra={
            "FAKE_LANE_RAW": "1",
            "FAKE_BASELINE_RC": "1",
            "FAKE_BASELINE_MSG": "pkcs11-baseline-DRIFT: stub drift"})
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(len(self.lane_rows(proc.stdout)), 1)
        verdict = self.verdict_rows(proc.stdout)
        self.assertEqual(len(verdict), 1)
        self.assertIn("verdict=baseline-drift", verdict[0])
        self.assertIn("pkcs11-baseline-DRIFT: stub drift", verdict[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL baseline-drift"])
        # Independent evidence collection continued: the manifest is
        # complete (the failed comparison is the fast-lane step's own
        # FAIL line + exit status, not a manifest row).
        manifest = self.manifest_of(fix)
        self.assertIn("test-release-install.sh PASS", manifest)
        self.assertIn("miss: 0 blocked: 0", manifest)

    def test_fast_lane_baseline_unusable_fails(self):
        fix = self.fast_setup(env_extra={
            "FAKE_BASELINE_RC": "2",
            "FAKE_BASELINE_MSG": "pkcs11-baseline-UNUSABLE: stub bad"})
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        verdict = self.verdict_rows(proc.stdout)
        self.assertEqual(len(verdict), 1)
        self.assertIn("verdict=baseline-unusable", verdict[0])
        self.assertIn("pkcs11-baseline-UNUSABLE: stub bad", verdict[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL baseline-unusable"])
        manifest = self.manifest_of(fix)
        self.assertIn("test-release-install.sh PASS", manifest)
        self.assertIn("miss: 0 blocked: 0", manifest)

    def test_fast_lane_missing_results_fails(self):
        fix = self.fast_setup(env_extra={"FAKE_LANE_SKIP_WRITE": "1"})
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        rows = self.lane_rows(proc.stdout)
        self.assertEqual(len(rows), 1)
        self.assertIn("FAIL lane-error", rows[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL lane-error"])
        self.assertEqual(self.verdict_rows(proc.stdout), [])
        calls = fix["call_log"].read_text()
        self.assertNotIn("baseline-argv:", calls)

    def test_fast_lane_missing_raw_line_fails(self):
        fix = self.fast_setup(env_extra={"FAKE_LANE_PRINT_RAW": "0"})
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        rows = self.lane_rows(proc.stdout)
        self.assertEqual(len(rows), 1)
        self.assertIn("FAIL lane-error", rows[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL lane-error"])
        self.assertEqual(self.verdict_rows(proc.stdout), [])

    def test_fast_lane_stderr_only_status_refused(self):
        # The raw checker status is a STDOUT line: a lane printing it
        # to stderr only must NOT satisfy the check (a merged 2>&1
        # stream would accept it). Stderr stays retained for
        # diagnostics while stdout carries no status.
        fix = self.fast_setup(env_extra={"FAKE_LANE_RAW_STREAM": "stderr"})
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        rows = self.lane_rows(proc.stdout)
        self.assertEqual(len(rows), 1)
        self.assertIn("FAIL lane-error", rows[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL lane-error"])
        self.assertEqual(self.verdict_rows(proc.stdout), [])
        ev = self.evidence_dir_of(fix)
        self.assertNotIn("pkcs11-check exit code:",
                         (ev / "fast-lane.log").read_text())
        err = (ev / "fast-lane.stderr.log").read_text()
        self.assertIn("pkcs11-check exit code: 0", err)

    def test_fast_lane_duplicate_stderr_status_accepted_once(self):
        # The same status line on BOTH streams: stdout parses
        # separately (counted once), so the run still passes (a merged
        # stream would see a duplicate and refuse).
        fix = self.fast_setup(env_extra={"FAKE_LANE_RAW_STREAM": "both"})
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")
        ev = self.evidence_dir_of(fix)
        out = (ev / "fast-lane.log").read_text()
        self.assertEqual(out.count("pkcs11-check exit code: 0"), 1)
        self.assertIn("pkcs11-check exit code: 0",
                      (ev / "fast-lane.stderr.log").read_text())

    def planted_stale_results(self, fix):
        out = self.evidence_dir_of(fix) / "pkcs11-fast-results.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b'{"stale": true}\n')
        return out

    def test_fast_lane_stale_results_deleted_fail(self):
        evar = self.fresh_path("ev")
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RC": "1", "FAKE_LANE_RAW": "2"})
        stale = self.planted_stale_results(fix)
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(stale.exists(), "stale results must be gone")
        rows = self.lane_rows(proc.stdout)
        self.assertEqual(len(rows), 1)
        self.assertIn("raw=2", rows[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL lane-error"])

    def test_fast_lane_dishonest_lane_stale_belt(self):
        # The lane exits 1 WITHOUT deleting (contract breach): the
        # runner's belt deletes the stale bytes and still fails.
        evar = self.fresh_path("ev")
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RC": "1", "FAKE_LANE_RAW": "2",
            "FAKE_LANE_DELETE": "0"})
        stale = self.planted_stale_results(fix)
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(stale.exists(), "runner belt must delete stale")
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL lane-error"])

    def test_fast_lane_future_dated_stale_results_refused(self):
        # Priors are REMOVED before launch and the current invocation
        # must PUBLISH the result: a future-mtime plant plus the
        # lane stub's exit-0/no-write mode must FAIL (an mtime
        # comparison would accept the untouched future file).
        evar = self.fresh_path("ev")
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_SKIP_WRITE": "1", "FAKE_LANE_RAW": "0"})
        stale = self.planted_stale_results(fix)
        future = time.time() + 86400
        os.utime(stale, (future, future))
        self.assertGreater(stale.stat().st_mtime, time.time())
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(stale.exists(),
                         "future-dated priors must be removed pre-launch")
        rows = self.lane_rows(proc.stdout)
        self.assertEqual(len(rows), 1)
        self.assertIn("FAIL lane-error", rows[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL lane-error"])
        self.assertEqual(self.verdict_rows(proc.stdout), [])
        calls = fix["call_log"].read_text()
        self.assertNotIn("baseline-argv:", calls)
        # The lane STARTED (argv logged) and opened the tree, so the
        # row honestly carries the opened-input fields even though
        # the results output never landed (round-7 results pin).
        self.assertIn("lane-argv:", calls)

    def test_fast_step_lane_defaults_hermetic_containerized(self):
        # Task 2f (A-1/B-3 default-on, run-gates half): a DIRECT
        # run-gates invocation with no hermetic flag launches the lane
        # HERMETIC + CONTAINERIZED with the shared uv cache default
        # (the lane call itself is byte-identical to the banked one).
        evar = self.fresh_path("ev-hdef")
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_LOG_ENV": "1", "FAKE_LANE_RC": "1",
            "FAKE_LANE_PRINT_RAW": "0"})
        fix["env"].pop("HASKOKI_LANE_HERMETIC", None)
        fix["env"].pop("HASKOKI_LANE_CONTAINER", None)
        fix["env"].pop("UV_CACHE_DIR", None)
        self.run_fast(fix)
        calls = fix["call_log"].read_text()
        # INTENTIONAL: a direct run-gates run (diagnostic) keeps its
        # cache in its own evidence dir; a shared cache needs an explicit UV_CACHE_DIR.
        self.assertIn(
            "lane-env: hermetic=1 container=1 uvcache=%s/uv-cache"
            % evar, calls)

    def test_fast_step_lane_default_controls_not_over_fixed(self):
        # No-over-fix controls: caller-provided container/cache values
        # are respected; the EXPLICIT opt-out (=0) reaches the lane
        # as legacy; an invalid value and a missing docker refuse
        # BEFORE the lane launches (frozen reason no-docker).
        for label, extra, want in (
                ("container0", {"HASKOKI_LANE_CONTAINER": "0",
                                "UV_CACHE_DIR": "/tmp/x-cache"},
                 "lane-env: hermetic=1 container=0 "
                 "uvcache=/tmp/x-cache"),
                ("optout", {"HASKOKI_LANE_HERMETIC": "0"},
                 "lane-env: hermetic=0 container=unset uvcache="),):
            evar = self.fresh_path("ev-ctl-%s" % label)
            fix = self.fast_setup(env_extra=dict(
                extra, HASKOKI_EVIDENCE_DIR=str(evar),
                FAKE_LANE_LOG_ENV="1", FAKE_LANE_RC="1",
                FAKE_LANE_PRINT_RAW="0"))
            for var in ("HASKOKI_LANE_HERMETIC",
                        "HASKOKI_LANE_CONTAINER", "UV_CACHE_DIR"):
                if var not in extra:
                    fix["env"].pop(var, None)
            self.run_fast(fix)
            self.assertIn(want, fix["call_log"].read_text(), label)
        for label, extra, detail in (
                ("invalid", {"HASKOKI_LANE_HERMETIC": "2"},
                 "HASKOKI_LANE_HERMETIC must be 0 or 1"),
                ("nodocker", {"HASKOKI_DOCKER_BIN": "/nonexistent/d"},
                 "no-docker")):
            evar = self.fresh_path("ev-ref-%s" % label)
            evar.mkdir()
            stale = [evar / "lane-provenance-fast.json",
                     evar / "pkcs11-fast-results.json",
                     evar / "fast-lane.log",
                     evar / "fast-lane.stderr.log"]
            for path in stale:
                path.write_text("previous run\n")
            fix = self.fast_setup(env_extra=dict(
                extra, HASKOKI_EVIDENCE_DIR=str(evar),
                FAKE_LANE_LOG_ENV="1"))
            if "HASKOKI_LANE_HERMETIC" not in extra:
                fix["env"].pop("HASKOKI_LANE_HERMETIC", None)
            proc = self.run_fast(fix)
            self.assertNotEqual(proc.returncode, 0, label)
            self.assertIn("detail='%s'" % detail, proc.stdout, label)
            self.assertEqual(self.step_lines(proc.stdout),
                             ["fast-lane FAIL lane-error"], label)
            self.assertNotIn("lane-argv:", fix["call_log"].read_text(),
                             label)
            # fix2 B-4: the previous run's lane artifacts are gone
            # (they would otherwise be reported as THIS run's lane
            # provenance).
            for path in stale:
                self.assertFalse(path.exists(), (label, path.name))

    def test_fast_lane_doctor_failure_fails(self):
        # Doctor failure: no test line at all, and the real lane does
        # not delete on this path (exit before the STAGE handling).
        evar = self.fresh_path("ev")
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RC": "1", "FAKE_LANE_PRINT_RAW": "0",
            "FAKE_LANE_DELETE": "0"})
        stale = self.planted_stale_results(fix)
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(stale.exists())
        rows = self.lane_rows(proc.stdout)
        self.assertEqual(len(rows), 1)
        self.assertNotIn("raw=", rows[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL lane-error"])

    def test_fast_lane_unrecorded_pin_fails_closed(self):
        src = self.write_stub_results(pin=None, name="nopin-results.json")
        fix = self.fast_setup(env_extra={"FAKE_LANE_RESULTS_SRC": str(src)})
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        verdict = self.verdict_rows(proc.stdout)
        self.assertEqual(len(verdict), 1)
        self.assertIn("verdict=baseline-unusable", verdict[0])
        self.assertIn("no recorded checker pin", verdict[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL baseline-unusable"])
        calls = fix["call_log"].read_text()
        self.assertNotIn("baseline-argv:", calls)

    def test_fast_lane_missing_baseline_file_fails_closed(self):
        # The recorded pin selects a baseline that is not there: the
        # REAL comparator exits 2 on it (fail closed, never nearest).
        other = "bb" * 20
        src = self.write_stub_results(pin=other, name="other-results.json")
        fix = self.fast_setup(env_extra={"FAKE_LANE_RESULTS_SRC": str(src)})
        self.use_real_baseline(fix)
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        verdict = self.verdict_rows(proc.stdout)
        self.assertEqual(len(verdict), 1)
        self.assertIn("verdict=baseline-unusable", verdict[0])
        self.assertIn(other, verdict[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL baseline-unusable"])

    def test_fast_lane_wrong_pin_baseline_drift(self):
        # Results pin X selects the X-named file, but its CONTENT pins
        # Y: the REAL comparator reports skew (exit 1, drift). The
        # content pin is the ambient checker's HEAD (still != the
        # filename pin, so the skew stands) so the checker gate passes.
        # The lane is stubbed: a REAL gated lane refuses bytes whose
        # stamp differs from the checkout HEAD, so pin-skew is
        # untestable through it (the verdict legs cover real-lane +
        # real-comparator agreement instead); no mirror needed.
        fix = self.fast_setup(env_extra={
            "FAKE_LANE_RESULTS_SRC": str(self.recorded),
            "FAKE_LANE_RAW": "1"})
        self.use_real_baseline(fix)
        self.plant_real_baseline(fix)
        tampered = (fix["dev"] / "spec" / "pkcs11-check"
                    / ("baseline-fast-%s-openssl-memory.json" % self.pin))
        content = json.loads(self.baseline.read_text())
        content["checker_pin"] = fix["ambient_head"]
        self.assertNotEqual(fix["ambient_head"], self.pin)
        tampered.write_text(json.dumps(content))
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        verdict = self.verdict_rows(proc.stdout)
        self.assertEqual(len(verdict), 1)
        self.assertIn("verdict=baseline-drift", verdict[0])
        self.assertIn("skew", verdict[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL baseline-drift"])

    def test_fast_lane_checker_unverifiable_dirty(self):
        clone, head = self.make_ambient_checker(dirty=True)
        fix = self.fast_setup(env_extra={"PKCS11_CHECK_DIR": str(clone)})
        self.repin_tree_baseline(fix, head)
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        verdict = self.verdict_rows(proc.stdout)
        self.assertEqual(len(verdict), 1)
        self.assertIn("verdict=checker-unverifiable", verdict[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL checker-unverifiable"])
        calls = fix["call_log"].read_text()
        self.assertNotIn("lane-argv:", calls)
        self.assertNotIn("baseline-argv:", calls)

    def test_fast_lane_checker_unverifiable_pin_mismatch(self):
        clone, head = self.make_ambient_checker()
        fix = self.fast_setup(env_extra={"PKCS11_CHECK_DIR": str(clone)})
        self.repin_tree_baseline(fix, head,
                                 content_pin=SYNTH_CHECKER_PIN)
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        verdict = self.verdict_rows(proc.stdout)
        self.assertEqual(len(verdict), 1)
        self.assertIn("verdict=checker-unverifiable", verdict[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL checker-unverifiable"])
        calls = fix["call_log"].read_text()
        self.assertNotIn("lane-argv:", calls)

    def test_fast_lane_noarg_gate_passes_then_lane(self):
        clone, head = self.make_ambient_checker()
        fix = self.fast_setup(env_extra={"PKCS11_CHECK_DIR": str(clone)})
        self.repin_tree_baseline(fix, head)
        src = self.write_stub_results(pin=head, name="gate-results.json")
        fix["env"]["FAKE_LANE_RESULTS_SRC"] = str(src)
        proc = self.run_fast(fix)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane PASS baseline-match"])
        calls = fix["call_log"].read_text()
        self.assertIn("lane-argv:", calls)

    def test_fast_lane_gate_refuses_without_exactly_one_baseline(self):
        clone, head = self.make_ambient_checker()
        # Zero baselines: no pin to match against.
        fix = self.fast_setup(env_extra={"PKCS11_CHECK_DIR": str(clone)})
        for old in (fix["dev"] / "spec" / "pkcs11-check").glob(
                "baseline-fast-*-openssl-memory.json"):
            old.unlink()
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL checker-unverifiable"])
        # Two baselines: never nearest-match.
        fix = self.fast_setup(env_extra={"PKCS11_CHECK_DIR": str(clone)})
        self.repin_tree_baseline(fix, head)
        extra = (fix["dev"] / "spec" / "pkcs11-check"
                 / ("baseline-fast-%s-openssl-memory.json"
                    % SYNTH_CHECKER_PIN))
        extra.write_text(json.dumps({"schema_version": 1,
                                     "checker_pin": SYNTH_CHECKER_PIN}))
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL checker-unverifiable"])

    def assert_gate_refusal(self, fix, proc):
        self.assertNotEqual(proc.returncode, 0)
        verdict = self.verdict_rows(proc.stdout)
        self.assertEqual(len(verdict), 1)
        self.assertIn("verdict=checker-unverifiable", verdict[0])
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL checker-unverifiable"])
        calls = fix["call_log"].read_text()
        self.assertNotIn("lane-argv:", calls)
        self.assertNotIn("baseline-argv:", calls)

    def test_fast_lane_gate_requires_checker_dir_unset(self):
        # Unset PKCS11_CHECK_DIR: the lane never starts unproven (the
        # old code launched it without any checkout or pin proof).
        fix = self.fast_setup()
        del fix["env"]["PKCS11_CHECK_DIR"]
        proc = self.run_fast(fix)
        self.assert_gate_refusal(fix, proc)

    def test_fast_lane_gate_requires_checker_dir_empty(self):
        # Empty PKCS11_CHECK_DIR refuses exactly like unset.
        fix = self.fast_setup(
            env_extra={"PKCS11_CHECK_DIR": ""})
        proc = self.run_fast(fix)
        self.assert_gate_refusal(fix, proc)

    def test_fast_lane_gate_refuses_hidden_untracked(self):
        # A checkout hiding untracked files (showUntrackedFiles=no)
        # with a concealed extra file: forced untracked enumeration
        # still sees the dirt and the lane never starts.
        clone, head = self.make_ambient_checker()
        self.git(clone, "config", "status.showUntrackedFiles", "no",
                 check=True)
        (clone / "concealed.bin").write_bytes(b"hidden input")
        bare = self.git(clone, "status", "--porcelain",
                        check=True).stdout
        self.assertNotIn("concealed.bin", bare)
        forced = self.git(clone, "status", "--porcelain",
                          "--untracked-files=normal",
                          check=True).stdout
        self.assertIn("concealed.bin", forced)
        fix = self.fast_setup(env_extra={"PKCS11_CHECK_DIR": str(clone)})
        self.repin_tree_baseline(fix, head)
        proc = self.run_fast(fix)
        self.assert_gate_refusal(fix, proc)

    # -- bundle plumbing (REAL entry / REAL phases) ----------------------

    def test_bundle_build_on_worktree_checkout(self):
        # A WORKTREE checkout (.git is a FILE, whose
        # gitdir pointer does not resolve in-container): the run
        # threads the host --source-rev (behavioral half) and the
        # REAL packager stamps it into the produced record (record
        # half: the toolchain SHA equals the passed rev).
        fix = self.fast_setup()
        dev = fix["dev"]
        self.commit_all(dev, "fast overlays")
        linked = self.fresh_path("linked")
        self.git(dev, "worktree", "add", "--detach", str(linked), "HEAD",
                 check=True)
        self.assertTrue((linked / ".git").is_file())
        head = self.git(linked, "rev-parse", "HEAD",
                        check=True).stdout.strip()
        # The caller exports the linked checkout's revision.
        rev = head
        ev = self.fresh_path("bank-ev")
        ev.mkdir()
        env = dict(fix["env"], HASKOKI_EVIDENCE_DIR=str(ev),
                   HASKOKI_SOURCE_REV=rev)
        linked_template = self.fresh_path("linked-bundle-template")
        self.snapshot_bundle_template(linked, linked_template)
        env = dict(env, FAKE_BUNDLE_TEMPLATE=str(linked_template))
        proc = subprocess.run(
            ["bash", "scripts/run-gates.sh"], cwd=str(linked), env=env,
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        docker_calls = fix["docker_log"].read_text()
        self.assertIn("--source-rev %s" % rev, docker_calls)
        manifest = (ev / "MANIFEST.txt").read_text()
        self.assertIn("rev: %s\n" % rev, manifest)
        # Record half: the REAL packager in a linked worktree stamps
        # the passed rev (in-container rev-parse cannot: the gitdir
        # pointer does not resolve there -- the worktree premise,
        # proven first).
        ws = self.realbuild_workspace()
        src = ws["src"]
        self.realbuild_update()
        rb_linked = ws["ws"] / "linked"
        if rb_linked.exists() or rb_linked.is_symlink():
            self.git(src, "worktree", "remove", "--force",
                     str(rb_linked), check=True)
        self.git(src, "worktree", "add", "--detach", str(rb_linked),
                 "HEAD", check=True)
        self.assertTrue((rb_linked / ".git").is_file())
        premise = subprocess.run(
            ["docker", "run", "--rm", "-v", "%s:/work" % ws["ws"],
             "-w", "/work/linked", ws["image"],
             "git", "rev-parse", "HEAD"],
            capture_output=True, text=True)
        self.assertNotEqual(premise.returncode, 0)
        passed = "bb" * 20
        self.assertNotEqual(passed, ws["head"])
        self.realbuild_run("linked",
                           ["scripts/make-release.sh",
                            "--source-rev", passed],
                           "worktree-packager")
        ver = next(
            line.split()[1]
            for line in (rb_linked / "haskoki.cabal").read_text()
            .splitlines() if line.startswith("version:"))
        record = (rb_linked / "dist-release" / ("haskoki-%s" % ver)
                  / "toolchain-record.txt").read_text()
        self.assertIn("git SHA: %s\n" % passed, record)
        self.assertIn("git branch: ", record)


    def test_ci_noarg_packager_unchanged(self):
        # Behavioral: the no-arg path passes no --source-rev and the
        # manifest records rev-parse output byte-identically.
        fix = self.fast_setup()
        proc = self.run_fast(fix)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        docker_calls = fix["docker_log"].read_text()
        self.assertNotIn("--source-rev", docker_calls)
        sha = self.git(fix["dev"], "rev-parse", "HEAD",
                       check=True).stdout.strip()
        manifest = self.manifest_of(fix)
        self.assertIn("rev: %s\n" % sha, manifest)
        # Record half: the REAL no-arg packager records BOTH rev-parse
        # command outputs byte-identically in the produced record.
        ws = self.realbuild_workspace()
        src = ws["src"]
        self.realbuild_update()
        self.realbuild_run("src", ["scripts/make-release.sh"],
                           "noarg-packager")
        sha_proc = self.realbuild_run(
            "src", ["git", "rev-parse", "HEAD"], "noarg-expected-sha",
            timeout=120)
        branch_proc = self.realbuild_run(
            "src", ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            "noarg-expected-branch", timeout=120)
        sha, branch = (sha_proc.stdout.strip(),
                       branch_proc.stdout.strip())
        self.assertRegex(sha, r"^[0-9a-f]{40}$")
        self.assertTrue(branch)
        ver = next(
            line.split()[1]
            for line in (src / "haskoki.cabal").read_text().splitlines()
            if line.startswith("version:"))
        record = (src / "dist-release" / ("haskoki-%s" % ver)
                  / "toolchain-record.txt").read_text()
        self.assertIn("git SHA: %s\n" % sha, record)
        self.assertIn("git branch: %s\n" % branch, record)

    def test_no_show_toplevel_in_container_scripts(self):
        # In-container rev-parse --show-toplevel is never relied upon:
        # worktree mounts do not resolve it. Grep over every script
        # executed inside containers (packager + container drivers).
        inv = json.loads(
            (SCRIPTS / "driver-inventory.json").read_text())
        names = [entry["name"] for entry in inv["drivers"]
                 if entry["role"] == "container"]
        self.assertTrue(names)
        paths = [SCRIPTS / "make-release.sh"] + [SCRIPTS / name
                                                 for name in names]
        for path in paths:
            self.assertNotIn("rev-parse --show-toplevel",
                             path.read_text(errors="replace"), path.name)

    def test_single_build_invocation(self):
        fix = self.fast_setup()
        dev = fix["dev"]
        real = dev / "scripts" / "release-evidence.sh"
        real.rename(dev / "scripts" / "release-evidence.real.sh")
        self.write_stub(
            dev / "scripts" / "release-evidence.sh",
            "#!/bin/sh\n# %s: phase-invocation recorder "
            "(stage-1 fixture only).\n"
            "echo \"phase-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "exec bash scripts/release-evidence.real.sh \"$@\"\n"
            % STUB_SENTINEL)
        proc = self.run_fast(fix)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        calls = fix["call_log"].read_text().splitlines()
        emits = [line for line in calls
                 if line.startswith("phase-argv: --emit-bundle ")]
        onlys = [line for line in calls
                 if line.startswith("phase-argv: --evidence-only ")]
        self.assertEqual(len(emits), 1)
        self.assertEqual(len(onlys), 1)
        argv = emits[0].split()
        self.assertEqual(argv[0], "phase-argv:")
        self.assertEqual(argv[1], "--emit-bundle")
        self.assertRegex(
            argv[2],
            r"dist-release-evidence/[0-9]{8}T[0-9]{6}Z\.[A-Za-z0-9]+$")
        self.assertEqual(argv[3:], [])
        self.assertIn(argv[2], onlys[0])
        self.assertTrue((Path(argv[2]) / "bundle-handoff.env").is_file())

    def test_stale_output_refused(self):
        # Pre-existing bundle bytes without a fresh build: the emit
        # phase cleans them up front; the failed build then fails the
        # step (stale bytes are never consumed).
        evar = self.fresh_path("ev")
        (evar / "staged").mkdir(parents=True)
        (evar / "staged" / "old.tar.gz").write_bytes(b"old-bytes")
        (evar / "bundle-handoff.env").write_text(
            "BUNDLE_TREE=dist-release/haskoki-0.0.0\n"
            "STAGED_ARCHIVE=%s\n"
            "TREE_DIGEST=%s\nTREE_MANIFEST=%s\nARCHIVE_DIGEST=%s\n"
            "BUILD_STATUS=ok\nBUILD_LOG=%s\n"
            % (evar / "staged" / "old.tar.gz", "0" * 64,
               evar / "tree.manifest", "1" * 64,
               evar / "make-release.sh.log"))
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_MAKE_RELEASE_RC": "1"})
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        hand = self.handoff_of(fix)
        self.assertEqual(hand["BUILD_STATUS"], "failed:build")
        self.assertFalse((evar / "staged").exists(),
                         "stale staged bytes must be cleaned")
        # No-op success: the packager exits 0 WITHOUT writing (stale
        # tree bytes, no fresh build): the pre-build cleanup deleted
        # the tree and nothing recreated it, so staging fails (the
        # old code accepted the pre-existing bytes as fresh).
        evar = self.fresh_path("ev-noop")
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_MAKE_RELEASE_NOWRITE": "1"})
        self.assertTrue((fix["dev"] / "dist-release" / "haskoki-0.0.0"
                         / "lib" / "libhaskoki.so").is_file())
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        self.assertEqual(self.handoff_of(fix)["BUILD_STATUS"],
                         "failed:stage")
        self.assertIn("bundle tree incomplete",
                      (evar / "stage-archive.log").read_text())

    def test_failed_emit_cannot_resume_old_evidence(self):
        # A prior run's ok handoff sits in the dir, then the CURRENT
        # emit hard-fails before writing anything (toolchain-identity
        # probe down): the lane must NOT run on the stale bytes (the
        # old code discarded the emit status and resumed them).
        evar = self.fresh_path("ev")
        evar.mkdir()
        (evar / "bundle-handoff.env").write_text(
            "BUNDLE_TREE=dist-release/haskoki-0.0.0\n"
            "STAGED_ARCHIVE=%s\nTREE_DIGEST=%s\nTREE_MANIFEST=%s\n"
            "ARCHIVE_DIGEST=%s\nBUILD_STATUS=ok\nBUILD_LOG=%s\n"
            % (evar / "staged" / "old.tar.gz", "0" * 64,
               evar / "tree.manifest", "1" * 64,
               evar / "make-release.sh.log"))
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar)})
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        variant = STUB_DIRECT_DOCKER.replace(
            "    printf '%s\\n' \"@TOOLCHAIN_ID@\"\n    exit 0",
            "    exit 1")
        self.assertIn("    exit 1", variant)
        self.assertNotIn("@TOOLCHAIN_ID@", variant)
        (bindir / "docker").write_text(variant)
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        calls = fix["call_log"].read_text()
        self.assertNotIn("lane-argv:", calls)
        self.assertNotIn("baseline-argv:", calls)
        handoff = evar / "bundle-handoff.env"
        if handoff.is_file():
            self.assertNotEqual(
                self.read_handoff(handoff)["BUILD_STATUS"], "ok")

    def break_toolchain_inspect(self, fix):
        """Stub docker's toolchain-identity probe down (fixture only)."""
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        variant = STUB_DIRECT_DOCKER.replace(
            "    printf '%s\\n' \"@TOOLCHAIN_ID@\"\n    exit 0",
            "    exit 1")
        self.assertIn("    exit 1", variant)
        self.assertNotIn("@TOOLCHAIN_ID@", variant)
        (bindir / "docker").write_text(variant)

    def test_failed_standalone_emit_invalidates_prior_handoff(self):
        # DIRECT retry: a successful standalone emit, then a failed
        # emit (inspect down) MUST invalidate the prior handoff, so
        # the evidence-only retry refuses instead of resuming stale
        # bytes (the old split interface inspected before clearing
        # and left the handoff byte-identical). The no-arg dispatch
        # invalidates the same way (no entry-point exception).
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        before = (evar / "bundle-handoff.env").read_bytes()
        self.break_toolchain_inspect(fix)
        proc = self.run_phase(fix, "--emit-bundle", str(evar))
        self.assertNotEqual(proc.returncode, 0)
        handoff = evar / "bundle-handoff.env"
        self.assertFalse(handoff.is_file(),
                         "failed emit must invalidate the prior handoff")
        (Path(fix["env"]["PATH"].split(os.pathsep)[0])
         / "docker").write_text(STUB_DIRECT_DOCKER.replace(
             "@TOOLCHAIN_ID@", DIRECT_FIXED_IMAGE_ID))
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("handoff missing", proc.stdout + proc.stderr)
        self.assertFalse((evar / "MANIFEST.txt").exists())
        # No-arg dispatch: a planted ok handoff plus a pre-cleanup
        # inspect failure invalidates before failing.
        evar = self.fresh_path("ev-noarg")
        evar.mkdir()
        (evar / "bundle-handoff.env").write_bytes(before)
        fix = self.fast_setup(
            env_extra={"HASKOKI_EVIDENCE_DIR": str(evar)})
        self.break_toolchain_inspect(fix)
        proc = self.run_phase(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse((evar / "bundle-handoff.env").exists())
        self.assertFalse((evar / "MANIFEST.txt").exists())

    def test_evidence_dir_allocated_exclusively(self):
        # With the clock frozen, a pre-existing timestamp dir must NOT
        # be reused: the default dir is allocated exclusively (the old
        # timestamp-only name collided same-second runs).
        fix = self.fast_setup()
        self.freeze_clock(fix)
        dev = fix["dev"]
        taken = dev / "dist-release-evidence" / "20260601T000000Z"
        taken.mkdir(parents=True)
        (taken / "sentinel.txt").write_text("prior run\n")
        proc = self.run_fast(fix)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane PASS baseline-match"])
        self.assertFalse((taken / "MANIFEST.txt").exists(),
                         "the taken dir must not be reused")
        self.assertFalse((taken / "bundle-handoff.env").exists())
        cands = sorted(p for p in (dev / "dist-release-evidence").iterdir()
                       if p.is_dir() and (p / "MANIFEST.txt").is_file())
        self.assertEqual(len(cands), 1)
        ev = cands[0]
        self.assertNotEqual(ev, taken)
        self.assertTrue((ev / "MANIFEST.txt").is_file())
        self.assertTrue(
            ev.name.startswith("20260601T000000Z."),
            ev.name)

    def test_relative_evidence_dir_run_gates(self):
        # A relative HASKOKI_EVIDENCE_DIR through the REAL run-gates
        # entry: the digest helper + outputs resolve against the
        # checkout (the old code resolved them against the bundle tree
        # after cd, failing the stage).
        rel = "dist-release-evidence/rel-gates"
        fix = self.fast_setup(env_extra={"HASKOKI_EVIDENCE_DIR": rel})
        proc = self.run_fast(fix)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane PASS baseline-match"])
        manifest = (fix["dev"] / rel / "MANIFEST.txt").read_text()
        self.assertIn("miss: 0", manifest)
        hand = self.read_handoff(fix["dev"] / rel / "bundle-handoff.env")
        self.assertEqual(hand["BUILD_STATUS"], "ok")
        self.assertRegex(hand["TREE_DIGEST"], r"^[0-9a-f]{64}$")
        self.assertRegex(hand["ARCHIVE_DIGEST"], r"^[0-9a-f]{64}$")

    def test_relative_evidence_dir_noarg(self):
        # A relative HASKOKI_EVIDENCE_DIR through no-arg
        # release-evidence (the qualification fallback call shape):
        # same checkout-relative resolution, manifest passing.
        rel = "dist-release-evidence/rel-noarg"
        fix = self.fast_setup(env_extra={"HASKOKI_EVIDENCE_DIR": rel})
        proc = self.run_phase(fix)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = (fix["dev"] / rel / "MANIFEST.txt").read_text()
        self.assertIn("release evidence manifest", manifest)
        self.assertIn("miss: 0", manifest)

    def test_install_argv_pinned_to_handoff(self):
        fix = self.fast_setup()
        (fix["dev"] / "scripts" / "test-release-install.sh").write_text(
            "#!/bin/sh\n# %s: argv-recording install stub (stage-1).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n" % STUB_SENTINEL)
        proc = self.run_fast(fix)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        hand = self.handoff_of(fix)
        tree_abs = str(fix["dev"] / hand["BUNDLE_TREE"])
        calls = fix["call_log"].read_text()
        argv = [line for line in calls.splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(len(argv), 1)
        self.assertEqual(argv[0],
                         "install-argv: %s ubuntu:26.04 %s"
                         % (tree_abs, hand["STAGED_ARCHIVE"]))
        line = next(line for line in self.manifest_of(fix).splitlines()
                    if line.startswith("test-release-install.sh "))
        frozen = ("cmd='HASKOKI_REQUIRE_EXPLICIT_ARGS=1 timeout -s KILL "
                  "900 bash scripts/test-release-install.sh %s "
                  "ubuntu:26.04 %s'" % (tree_abs, hand["STAGED_ARCHIVE"]))
        self.assertIn(frozen, line)
        self.assertIn("treedigest=%s" % hand["TREE_DIGEST"], line)
        self.assertIn("archivedigest=%s" % hand["ARCHIVE_DIGEST"], line)

    def test_lane_input_pinned_to_handoff_tree(self):
        fix = self.fast_setup()
        proc = self.run_fast(fix)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        hand = self.handoff_of(fix)
        calls = fix["call_log"].read_text()
        arts = [line for line in calls.splitlines()
                if line.startswith("lane-art: ")]
        self.assertEqual(len(arts), 1)
        self.assertEqual(arts[0],
                         "lane-art: %s" % (fix["dev"] / hand["BUNDLE_TREE"]))

    def test_bundle_failure_blocked_shape_and_collection_continues(self):
        fix = self.fast_setup(env_extra={"FAKE_MAKE_RELEASE_RC": "1"})
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        self.assertEqual(self.lane_rows(proc.stdout), [])
        self.assertEqual(self.verdict_rows(proc.stdout), [])
        hand = self.handoff_of(fix)
        self.assertEqual(hand["BUILD_STATUS"], "failed:build")
        manifest = self.manifest_of(fix)
        self.assertRegex(
            manifest, r"test-release-install\.sh BLOCKED rc=- cmd='.*' "
            r"log=[0-9a-f]{64} reason='bundle build failed'")
        self.assertIn("make-release.sh MISS", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        self.assertIn("test-demo-image.sh PASS", manifest)
        self.assertIn("blocked: 1", manifest)

    def test_demo_build_consumes_validated_tree_without_rebuild(self):
        # REAL entry + REAL demo dispatch + the REAL
        # test-demo-image.sh driver: with the validated tree present,
        # the demo build consumes it through the staged-bundle path
        # (HASKOKI_DEMO_USE_STAGED from the dispatcher) instead of
        # invoking make-release.sh a second time over the live handoff
        # tree. The packager runs exactly ONCE (the emit build); the
        # tree bytes are unchanged afterwards; independent collection
        # continues (the emulated test phases MISS, the rest passes).
        fix = self.fast_setup()
        dev = fix["dev"]
        tree = self.bundle_tree_of(fix)
        ctl = tree / "bin" / "haskoki-ctl"
        ctl.parent.mkdir(parents=True, exist_ok=True)
        ctl.write_text("#!/bin/sh\nexit 0\n")
        ctl.chmod(0o755)
        before = sorted(
            (str(path.relative_to(tree)),
             hashlib.sha256(path.read_bytes()).hexdigest())
            for path in tree.rglob("*") if path.is_file())
        self.assertTrue(before)
        driver = dev / "scripts" / "test-demo-image.sh"
        driver.write_bytes((SCRIPTS / "test-demo-image.sh").read_bytes())
        self.assertEqual(driver.read_bytes(),
                         (SCRIPTS / "test-demo-image.sh").read_bytes())
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        (bindir / "docker").write_text(self.docker_stub_with_build())
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane PASS baseline-match"])
        vectors = self.docker_argvs(
            fix["docker_log"].read_text())
        builds = [argv for argv in vectors
                  if "scripts/make-release.sh" in argv]
        self.assertEqual(len(builds), 1)
        ev = self.evidence_dir_of(fix)
        build_log = (ev / "demo-image" / "build.log").read_text()
        self.assertIn("using staged bundle", build_log)
        after = sorted(
            (str(path.relative_to(tree)),
             hashlib.sha256(path.read_bytes()).hexdigest())
            for path in tree.rglob("*") if path.is_file())
        self.assertEqual(before, after)
        self.assertEqual(self.handoff_of(fix)["BUILD_STATUS"], "ok")
        manifest = self.manifest_of(fix)
        self.assertIn("test-demo-image.sh MISS", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        self.assertIn("test-release-install.sh PASS", manifest)
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-demo-image.sh "))
        self.assertIn("HASKOKI_DEMO_USE_STAGED=1", line)

    def test_build_vs_staging_failures_separate(self):
        fix = self.fast_setup(env_extra={"FAKE_MAKE_RELEASE_RC": "1"})
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.handoff_of(fix)["BUILD_STATUS"],
                         "failed:build")
        manifest = self.manifest_of(fix)
        self.assertIn("make-release.sh MISS", manifest)
        self.assertIn("reason='bundle build failed'", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        # Staging failure: the build exited 0 but left no tree.
        fix = self.fast_setup()
        shutil.rmtree(fix["dev"] / "dist-release")
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        self.assertEqual(self.handoff_of(fix)["BUILD_STATUS"],
                         "failed:stage")
        manifest = self.manifest_of(fix)
        line = next(line for line in manifest.splitlines()
                    if line.startswith("make-release.sh "))
        self.assertIn("PASS rc=0", line)
        self.assertIn("reason='bundle staging failed'", manifest)
        self.assertIn("test-loader.sh PASS", manifest)

    def test_handoff_mutation_between_phases_fails(self):
        # A lane that mutates the bundle tree as a side effect: the
        # fast step itself succeeds, but the evidence phase catches
        # the mutation at handoff validation ( lane runs between emit
        # and evidence-only, so this proves the ordering end to end).
        fix = self.fast_setup()
        (fix["dev"] / "scripts" / "ci-pkcs11-lane.sh").write_text(
            "#!/bin/sh\n# %s: mutating lane stub (stage-1 only).\n"
            "echo \"lane-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "echo \"lane-art: $2\" >> \"$T0_CALL_LOG\"\n"
            "echo \"lane-out: $3\" >> \"$T0_CALL_LOG\"\n"
            "echo '# inter-phase mutation' >> \"$2/lib/libhaskoki.so\"\n"
            "cp \"$FAKE_LANE_RESULTS_SRC\" \"$3\"\n"
            "echo \"pkcs11-check exit code: 1\"\n"
            "exit 0\n" % STUB_SENTINEL)
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(len(self.lane_rows(proc.stdout)), 1)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane PASS baseline-match"])
        self.assertIn("validation failed", proc.stdout + proc.stderr)
        ev = self.evidence_dir_of(fix)
        self.assertFalse((ev / "MANIFEST.txt").exists())
        self.assertFalse((ev / "driver-wave.log").exists())

    def normalized_manifest(self, evdir):
        """Manifest bytes with ONLY stamp/run-id normalized.

        Volatile fixture inputs are frozen by the caller (clock, gzip
        header); run-id values are normalized in BOTH the manifest
        text and the underlying log bytes (with the affected log
        digests rehashed back into the text). EVERY remaining byte --
        the archive sha, every log digest -- must compare exactly.
        """
        evdir = Path(evdir)
        text = (evdir / "MANIFEST.txt").read_text()
        text = re.sub(r"(?m)^stamp: .*$", "stamp: NORM", text)
        for log in sorted(evdir.rglob("*.log")):
            raw = log.read_bytes()
            norm = re.sub(rb"haskoki-wave-[0-9]+-[0-9]+",
                          b"haskoki-wave-NORM", raw)
            old = hashlib.sha256(raw).hexdigest()
            new = hashlib.sha256(norm).hexdigest()
            if old != new and old in text:
                text = text.replace(old, new)
        text = re.sub(r"haskoki-wave-[0-9]+-[0-9]+",
                      "haskoki-wave-NORM", text)
        return text

    def test_noarg_dispatch_equivalence(self):
        # release-evidence no-arg == emit + evidence-only: the SAME
        # manifest bytes modulo stamp/run-id ONLY (no archive-sha or
        # log-digest masking: those compare byte-exact).
        evar = self.fresh_path("ev")
        # Frozen volatile inputs: clock (stamps/epochs/durations),
        # gzip header (archive bytes), slot width 1 (the concurrent
        # demo phases append receipt lines in completion order, so a
        # wide fan-out is order-nondeterministic; serial is exact).
        fix = self.fast_setup(env_extra={"HASKOKI_EVIDENCE_DIR": str(evar),
                                         "GZIP": "-n",
                                         "HASKOKI_MAX_SLOTS": "1"})
        self.freeze_clock(fix)
        proc = self.run_phase(fix)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        snap = self.fresh_path("ev-snap")
        shutil.copytree(evar, snap)
        proc = self.run_phase(fix, "--emit-bundle", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        second = (evar / "MANIFEST.txt").read_text()

        def arch(text):
            return next(line for line in text.splitlines()
                        if line.startswith("archive sha256: "))

        # The frozen restage is byte-identical (no normalization).
        self.assertEqual(arch((snap / "MANIFEST.txt").read_text()),
                         arch(second))
        first = self.normalized_manifest(snap)
        normed_second = self.normalized_manifest(evar)
        self.assertEqual(first, normed_second)
        # Sensitivity controls: a one-char change to the archive sha
        # or to any log digest breaks the equality (the old
        # normalizer masked both).
        tampered = self.fresh_path("ev-tamper")
        shutil.copytree(snap, tampered)
        manifest = tampered / "MANIFEST.txt"
        text = manifest.read_text()
        old_arch = arch(text)
        flip = "0" if old_arch[-1] != "0" else "1"
        manifest.write_text(text.replace(old_arch, old_arch[:-1] + flip))
        self.assertNotEqual(self.normalized_manifest(tampered),
                            normed_second)
        manifest.write_text(text)
        logged = next(line for line in text.splitlines()
                      if " log=" in line and "test-loader.sh PASS" in line)
        old_log = re.search(r" log=([0-9a-f]{64})\b", logged).group(1)
        flip = "0" if old_log[-1] != "0" else "1"
        manifest.write_text(
            text.replace(" log=%s" % old_log,
                         " log=%s" % (old_log[:-1] + flip)))
        self.assertNotEqual(self.normalized_manifest(tampered),
                            normed_second)


    # -- handoff digest legs (REAL phases, direct) -----------------------

    def emit_ok(self, fix, evar=None):
        """--emit-bundle to ok; return the evidence dir."""
        evar = evar or self.fresh_path("ev")
        fix["env"] = dict(fix["env"], HASKOKI_EVIDENCE_DIR=str(evar))
        proc = self.run_phase(fix, "--emit-bundle", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        self.assertEqual(hand["BUILD_STATUS"], "ok")
        return evar

    def emit_failed_build(self, fix, evar=None):
        """--emit-bundle with a failing packager (the caller sets
        FAKE_MAKE_RELEASE_RC=1 in the fixture env); return the evidence
        dir. The emit exits nonzero but still publishes the failed
        handoff the evidence phase consumes."""
        evar = evar or self.fresh_path("ev")
        fix["env"] = dict(fix["env"], HASKOKI_EVIDENCE_DIR=str(evar))
        proc = self.run_phase(fix, "--emit-bundle", str(evar))
        self.assertNotEqual(proc.returncode, 0)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        self.assertEqual(hand["BUILD_STATUS"], "failed:build")
        return evar

    def assert_evidence_refuses(self, fix, evar):
        # A positive control may have left a manifest: clear it so its
        # absence proves THIS run wrote nothing.
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("validation failed", proc.stdout + proc.stderr)
        self.assertFalse((evar / "MANIFEST.txt").exists())
        return proc

    def bundle_tree_of(self, fix):
        return fix["dev"] / "dist-release" / "haskoki-0.0.0"

    def test_handoff_whitespace_names_detect_mutation(self):
        fix = self.fast_setup()
        tree = self.bundle_tree_of(fix)
        (tree / "lib" / "odd name.so").write_bytes(b"odd-bytes")
        (tree / "lib" / "odd'quote.so").write_bytes(b"quote-bytes")
        evar = self.emit_ok(fix)
        # Positive control: unchanged (incl. whitespace) validates.
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        (tree / "lib" / "odd name.so").write_bytes(b"odd-bytes-MUT")
        self.assert_evidence_refuses(fix, evar)

    def test_handoff_tree_addition_fails(self):
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        (self.bundle_tree_of(fix) / "lib" / "added.so").write_bytes(b"new")
        self.assert_evidence_refuses(fix, evar)

    def test_handoff_mode_change_fails(self):
        fix = self.fast_setup()
        target = self.bundle_tree_of(fix) / "lib" / "libhaskoki.so"
        os.chmod(target, 0o644)
        evar = self.emit_ok(fix)
        os.chmod(target, 0o755)
        self.assert_evidence_refuses(fix, evar)

    def test_handoff_symlink_add_fails(self):
        fix = self.fast_setup()
        tree = self.bundle_tree_of(fix)
        (tree / "lib" / "link.so").symlink_to("libhaskoki.so")
        evar = self.emit_ok(fix)
        # Positive control: the unchanged link validates.
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        (tree / "lib" / "link2.so").symlink_to("libhaskoki.so")
        self.assert_evidence_refuses(fix, evar)

    def test_same_content_retarget_differs(self):
        # A retarget to same-content bytes CHANGES the record (link
        # TARGETS are recorded, never followed) so the digest DIFFERS.
        fix = self.fast_setup()
        tree = self.bundle_tree_of(fix)
        (tree / "lib" / "alt.so").write_bytes(b"fake bundle\n")
        (tree / "lib" / "link.so").symlink_to("libhaskoki.so")
        evar = self.emit_ok(fix)
        before = self.read_handoff(evar / "bundle-handoff.env")
        (tree / "lib" / "link.so").unlink()
        (tree / "lib" / "link.so").symlink_to("alt.so")
        proc = self.run_phase(fix, "--emit-bundle", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        after = self.read_handoff(evar / "bundle-handoff.env")
        self.assertNotEqual(before["TREE_DIGEST"], after["TREE_DIGEST"])
        # The same retarget against its handoff refuses (fresh world).
        fix = self.fast_setup()
        tree = self.bundle_tree_of(fix)
        (tree / "lib" / "alt.so").write_bytes(b"fake bundle\n")
        (tree / "lib" / "link.so").symlink_to("libhaskoki.so")
        evar = self.emit_ok(fix)
        (tree / "lib" / "link.so").unlink()
        (tree / "lib" / "link.so").symlink_to("alt.so")
        self.assert_evidence_refuses(fix, evar)

    def test_handoff_archive_mutation_fails(self):
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        with open(hand["STAGED_ARCHIVE"], "ab") as handle:
            handle.write(b"MUT")
        proc = self.assert_evidence_refuses(fix, evar)
        self.assertIn("archive", proc.stdout + proc.stderr)

    def test_handoff_substituted_input_fails(self):
        # Whole-tree wholesale swap (same shape, different bytes).
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        tree = self.bundle_tree_of(fix)
        shutil.rmtree(tree)
        (tree / "lib").mkdir(parents=True)
        (tree / "lib" / "libhaskoki.so").write_bytes(b"foreign-bytes")
        (tree / "toolchain-record.txt").write_text("foreign record\n")
        self.assert_evidence_refuses(fix, evar)
        # Whole-archive wholesale swap (valid tarball, other bytes).
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        other = self.fresh_path("other")
        other.mkdir()
        (other / "payload.txt").write_bytes(b"foreign-archive")
        proc = subprocess.run(
            ["tar", "czf", hand["STAGED_ARCHIVE"], "-C", str(other),
             "payload.txt"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assert_evidence_refuses(fix, evar)

    def test_emit_snapshot_divergence_refuses(self):
        # A mid-emit live-tree mutation AFTER tar creation: the
        # archive and manifest both derive from the ONE pre-mutation
        # snapshot, so the evidence phase recomputes the mutated
        # live tree and REFUSES (the old code hashed tar-then-live
        # independently and exited 0 with divergent artifacts).
        fix = self.fast_setup()
        dev = fix["dev"]
        live_lib = (dev / "dist-release" / "haskoki-0.0.0"
                    / "lib" / "libhaskoki.so")
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        real_tar = shutil.which("tar")
        self.assertIsNotNone(real_tar)
        self.write_stub(
            bindir / "tar",
            "#!/bin/sh\n# %s: mid-emit live-tree mutator "
            "(fixture only).\n"
            "\"%s\" \"$@\"\n_rc=$?\n"
            "case \" $* \" in *czf*)\n"
            "  [ $_rc -eq 0 ] && "
            "echo '# mid-emit mutation' >> \"%s\";;\n"
            "esac\nexit $_rc\n"
            % (STUB_SENTINEL, real_tar, live_lib))
        evar = self.fresh_path("ev")
        fix["env"] = dict(fix["env"],
                          HASKOKI_EVIDENCE_DIR=str(evar))
        proc = self.run_phase(fix, "--emit-bundle", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        self.assertEqual(hand["BUILD_STATUS"], "ok")
        # Sensitivity: the run really is divergent (archived bytes
        # pre-mutation, live bytes mutated).
        out = subprocess.run(
            ["tar", "xzOf", hand["STAGED_ARCHIVE"],
             "haskoki-0.0.0/lib/libhaskoki.so"],
            capture_output=True)
        self.assertEqual(out.returncode, 0)
        self.assertNotEqual(out.stdout, live_lib.read_bytes())
        self.assertIn(b"mid-emit mutation", live_lib.read_bytes())
        proc = self.assert_evidence_refuses(fix, evar)
        self.assertIn("tree digest mismatch", proc.stdout + proc.stderr)

    def test_foreign_bundle_tree_refused(self):
        # A byte-identical FOREIGN copy at a rewritten BUNDLE_TREE:
        # the handoff path binding refuses it (the old code
        # recomputed from the rewritten path and accepted). The
        # foreign bytes are proven identical, so the refusal is
        # path-based, never content-based. Same for a foreign
        # STAGED_ARCHIVE path.
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        foreign = self.fresh_path("foreign-tree")
        shutil.copytree(fix["dev"] / hand["BUNDLE_TREE"], foreign,
                        symlinks=True, copy_function=shutil.copy2)
        self.assert_trees_same_content(
            fix["dev"] / hand["BUNDLE_TREE"], foreign)
        lines = (evar / "bundle-handoff.env").read_text().splitlines()
        (evar / "bundle-handoff.env").write_text(
            "\n".join("BUNDLE_TREE=%s" % foreign
                      if line.startswith("BUNDLE_TREE=") else line
                      for line in lines) + "\n")
        proc = self.assert_evidence_refuses(fix, evar)
        self.assertIn("not from this emit", proc.stdout + proc.stderr)
        # Foreign staged archive, same binding.
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        foreign_arch = self.fresh_path("foreign.tar.gz")
        shutil.copy(hand["STAGED_ARCHIVE"], foreign_arch)
        self.assertEqual(
            hashlib.sha256(foreign_arch.read_bytes()).hexdigest(),
            hand["ARCHIVE_DIGEST"])
        lines = (evar / "bundle-handoff.env").read_text().splitlines()
        (evar / "bundle-handoff.env").write_text(
            "\n".join("STAGED_ARCHIVE=%s" % foreign_arch
                      if line.startswith("STAGED_ARCHIVE=") else line
                      for line in lines) + "\n")
        proc = self.assert_evidence_refuses(fix, evar)
        self.assertIn("not from this emit", proc.stdout + proc.stderr)

    def test_emit_find_failure_routes_failed_stage(self):
        # The manifest walk's find fails (the tree itself tars fine,
        # so only the walk faults): the emit routes failed:stage -- no
        # silent partial manifest (the old find|sort pipe hid the
        # failure behind the consumer's success). The fast step fails
        # bundle-error and independent collection continues with the
        # install BLOCKED. (-print0 is the walk's alone: no other
        # find in the run carries it.)
        fix = self.fast_setup()
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        real_find = shutil.which("find")
        self.assertIsNotNone(real_find)
        self.write_stub(
            bindir / "find",
            "#!/bin/sh\n# %s: manifest-walk find fault (fixture only).\n"
            "case \"$*\" in *-print0*) exit 1;; esac\n"
            "exec \"%s\" \"$@\"\n" % (STUB_SENTINEL, real_find))
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        self.assertEqual(self.lane_rows(proc.stdout), [])
        self.assertEqual(self.handoff_of(fix)["BUILD_STATUS"],
                         "failed:stage")
        manifest = self.manifest_of(fix)
        self.assertIn("reason='bundle staging failed'", manifest)
        self.assertIn("test-loader.sh PASS", manifest)

    def test_evidence_refuses_empty_archive_digest(self):
        # An ok handoff with an EMPTY archive digest plus an unreadable
        # staged archive: the validator requires a well-formed digest
        # (the old code hashed to empty on both sides and accepted
        # empty == empty).
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        lines = (evar / "bundle-handoff.env").read_text().splitlines()
        (evar / "bundle-handoff.env").write_text(
            "\n".join("ARCHIVE_DIGEST=" if line.startswith(
                "ARCHIVE_DIGEST=") else line for line in lines) + "\n")
        staged = Path(hand["STAGED_ARCHIVE"])
        os.chmod(staged, 0)
        self.addCleanup(os.chmod, staged, 0o644)
        proc = self.assert_evidence_refuses(fix, evar)
        self.assertIn("archive digest malformed",
                      proc.stdout + proc.stderr)
        # Control: a well-formed handoff digest with an unreadable
        # archive refuses at the rehash (never mismatch-accepted).
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        staged = Path(hand["STAGED_ARCHIVE"])
        os.chmod(staged, 0)
        self.addCleanup(os.chmod, staged, 0o644)
        proc = self.assert_evidence_refuses(fix, evar)
        self.assertIn("archive rehash failed", proc.stdout + proc.stderr)

    def test_staging_mkdir_failure_routes_failed_stage(self):
        # The staging dir cannot be created: the emit routes
        # failed:stage with the install BLOCKED and collection
        # continuing (the old code exited with no handoff at all).
        fix = self.fast_setup()
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        real_mkdir = shutil.which("mkdir")
        self.assertIsNotNone(real_mkdir)
        self.write_stub(
            bindir / "mkdir",
            "#!/bin/sh\n# %s: staging-mkdir fault (fixture only).\n"
            "case \"$*\" in */staged) exit 1;; esac\n"
            "exec \"%s\" \"$@\"\n" % (STUB_SENTINEL, real_mkdir))
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        self.assertEqual(self.handoff_of(fix)["BUILD_STATUS"],
                         "failed:stage")
        manifest = self.manifest_of(fix)
        self.assertIn("reason='bundle staging failed'", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        self.assertIn("test-release-install.sh BLOCKED", manifest)

    def test_build_log_directory_routes_failed_handoff_with_usable_log(self):
        # A DIRECTORY at make-release.sh.log: the emit owns the log
        # path first, so the failed build still publishes a failed
        # handoff with a USABLE diagnostic log file (the old code
        # pointed BUILD_LOG at the directory and the consumer
        # rejected it before the waves ran). Install BLOCKED, waves
        # continue.
        evar = self.fresh_path("ev")
        evar.mkdir()
        (evar / "make-release.sh.log").mkdir()
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_MAKE_RELEASE_RC": "1"})
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        hand = self.handoff_of(fix)
        self.assertEqual(hand["BUILD_STATUS"], "failed:build")
        build_log = Path(hand["BUILD_LOG"])
        self.assertTrue(build_log.is_file(),
                        "BUILD_LOG must be a usable file, not a dir")
        self.assertTrue(build_log.stat().st_size > 0)
        manifest = self.manifest_of(fix)
        self.assertIn("make-release.sh MISS", manifest)
        self.assertIn("reason='bundle build failed'", manifest)
        self.assertIn("test-release-install.sh BLOCKED", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        self.assertIn("blocked: 1", manifest)

    def test_build_log_readonly_subtree_moved_aside_with_usable_log(self):
        # A DIRECTORY with a READ-ONLY SUBTREE at make-release.sh.log: both
        # rm -rf cleanups fail on it, so the emit must MOVE it aside within
        # the writable evidence dir (never delete human evidence) and publish
        # a REGULAR diagnostic log before the failed handoff (the old code
        # pointed BUILD_LOG at the directory and the consumer stopped before
        # the waves). Install BLOCKED, waves continue. Sits alongside the
        # passing removable-directory test above (the clean twin: same
        # outcome via the rm path; this leg covers the move-aside path).
        evar = self.fresh_path("ev")
        evar.mkdir()
        obst = evar / "make-release.sh.log"
        obst.mkdir()
        sub = obst / "readonly-sub"
        sub.mkdir()
        (sub / "human-evidence.txt").write_text("do not delete\n")
        (obst / "top.txt").write_text("top\n")
        os.chmod(sub / "human-evidence.txt", 0o444)
        os.chmod(sub, 0o555)
        os.chmod(obst / "top.txt", 0o444)
        self.addCleanup(
            lambda: subprocess.run(["chmod", "-R", "u+w", str(evar)],
                                   capture_output=True))
        # Prove the layout really defeats rm -rf on a scratch copy (else
        # this test is vacuous).
        scratch = self.fresh_path("rm-probe")
        shutil.copytree(obst, scratch, symlinks=True)
        os.chmod(scratch / "readonly-sub", 0o555)
        probe = subprocess.run(["rm", "-rf", str(scratch)],
                               capture_output=True)
        self.assertTrue(scratch.exists(),
                        "fixture must defeat rm -rf (rc=%d)" % probe.returncode)
        subprocess.run(["chmod", "-R", "u+w", str(scratch)],
                       capture_output=True)
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_MAKE_RELEASE_RC": "1"})
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        hand = self.handoff_of(fix)
        self.assertEqual(hand["BUILD_STATUS"], "failed:build")
        build_log = Path(hand["BUILD_LOG"])
        self.assertTrue(build_log.is_file(),
                        "BUILD_LOG must be a usable file, not a dir")
        self.assertTrue(build_log.stat().st_size > 0)
        asides = sorted(evar.glob("make-release.sh.log.obstructed.*"))
        self.assertTrue(asides,
                        "obstruction must be moved aside, not deleted")
        self.assertTrue(
            (asides[0] / "readonly-sub" / "human-evidence.txt").is_file())
        self.assertEqual(
            (asides[0] / "readonly-sub" / "human-evidence.txt").read_text(),
            "do not delete\n")
        manifest = self.manifest_of(fix)
        self.assertIn("make-release.sh MISS", manifest)
        self.assertIn("reason='bundle build failed'", manifest)
        self.assertIn("test-release-install.sh BLOCKED", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        self.assertIn("blocked: 1", manifest)

    def test_build_log_unremovable_still_continues_waves(self):
        # Move-aside ITSELF fails (the log path defeats rm AND mv): the emit
        # still publishes a failed handoff LOUD and the evidence phase still
        # runs the waves + install BLOCKED (a poisoned log path must never
        # stop them; the old code stopped at `build log missing` with no
        # manifest). The build line records MISS (evidence unusable). The
        # move-aside leg above is the clean twin (same obstruction movable).
        evar = self.fresh_path("ev")
        evar.mkdir()
        obst = evar / "make-release.sh.log"
        obst.mkdir()
        sub = obst / "readonly-sub"
        sub.mkdir()
        (sub / "human-evidence.txt").write_text("do not delete\n")
        os.chmod(sub / "human-evidence.txt", 0o444)
        os.chmod(sub, 0o555)
        self.addCleanup(
            lambda: subprocess.run(["chmod", "-R", "u+w", str(evar)],
                                   capture_output=True))
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_MAKE_RELEASE_RC": "1"})
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        real_mv = shutil.which("mv")
        self.assertIsNotNone(real_mv)
        self.write_stub(
            bindir / "mv",
            "#!/bin/sh\n# %s: log-move fault (fixture only).\n"
            "case \"$*\" in *make-release.sh.log*) exit 1;; esac\n"
            "exec \"%s\" \"$@\"\n" % (STUB_SENTINEL, real_mv))
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        hand = self.handoff_of(fix)
        self.assertEqual(hand["BUILD_STATUS"], "failed:build")
        manifest = self.manifest_of(fix)
        self.assertIn("test-loader.sh PASS", manifest)
        self.assertIn("test-release-install.sh BLOCKED", manifest)
        self.assertIn("reason='bundle build failed'", manifest)
        self.assertIn("make-release.sh MISS", manifest)
        self.assertIn("blocked: 1", manifest)
        self.assertTrue((evar / "make-release.sh.log").is_dir(),
                        "the unmovable obstruction stays (loud, not silent)")

    def test_symlink_substituted_outputs_refused(self):
        # Symlink substitutions at the EXPECTED paths with the handoff
        # INTACT: the physical anchoring refuses each, even with
        # byte-identical foreign bytes (the bundle is BOUND to THIS run's
        # output; the old string-only binding recomputed through the
        # symlink and exited 0 with install PASS). Legs: symlinked tree
        # root, symlinked archive file, symlinked parent dirs
        # (dist-release/, staged/), nested symlink chains. The closing
        # clean twin (unpoisoned validates) proves the refusals are
        # path-based, not fixture breakage.
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        tree = fix["dev"] / hand["BUNDLE_TREE"]
        foreign = self.fresh_path("foreign-tree")
        shutil.copytree(tree, foreign, symlinks=True,
                        copy_function=shutil.copy2)
        self.assert_trees_same_content(tree, foreign)
        shutil.rmtree(tree)
        tree.symlink_to(foreign)
        proc = self.assert_evidence_refuses(fix, evar)
        self.assertIn("symlink substitution refused",
                      proc.stdout + proc.stderr)
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        staged = Path(hand["STAGED_ARCHIVE"])
        foreign_arch = self.fresh_path("foreign.tar.gz")
        shutil.copy(staged, foreign_arch)
        self.assertEqual(
            hashlib.sha256(foreign_arch.read_bytes()).hexdigest(),
            hand["ARCHIVE_DIGEST"])
        staged.unlink()
        staged.symlink_to(foreign_arch)
        proc = self.assert_evidence_refuses(fix, evar)
        self.assertIn("symlink substitution refused",
                      proc.stdout + proc.stderr)
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        tree = fix["dev"] / hand["BUNDLE_TREE"]
        parent = fix["dev"] / "dist-release"
        foreign_parent = self.fresh_path("foreign-dist-release")
        shutil.copytree(parent, foreign_parent, symlinks=True,
                        copy_function=shutil.copy2)
        self.assert_trees_same_content(tree,
                                       foreign_parent / tree.name)
        shutil.rmtree(parent)
        parent.symlink_to(foreign_parent)
        proc = self.assert_evidence_refuses(fix, evar)
        self.assertIn("symlink substitution refused",
                      proc.stdout + proc.stderr)
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        staged = Path(hand["STAGED_ARCHIVE"])
        staged_dir = staged.parent
        foreign_staged = self.fresh_path("foreign-staged")
        shutil.copytree(staged_dir, foreign_staged, symlinks=True,
                        copy_function=shutil.copy2)
        self.assertEqual(
            hashlib.sha256(
                (foreign_staged / staged.name).read_bytes()).hexdigest(),
            hand["ARCHIVE_DIGEST"])
        shutil.rmtree(staged_dir)
        staged_dir.symlink_to(foreign_staged)
        proc = self.assert_evidence_refuses(fix, evar)
        self.assertIn("symlink substitution refused",
                      proc.stdout + proc.stderr)
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        tree = fix["dev"] / hand["BUNDLE_TREE"]
        foreign = self.fresh_path("foreign-chain-tree")
        shutil.copytree(tree, foreign, symlinks=True,
                        copy_function=shutil.copy2)
        self.assert_trees_same_content(tree, foreign)
        link2 = self.fresh_path("chain-link2")
        link2.symlink_to(foreign)
        link1 = self.fresh_path("chain-link1")
        link1.symlink_to(link2)
        shutil.rmtree(tree)
        tree.symlink_to(link1)
        proc = self.assert_evidence_refuses(fix, evar)
        self.assertIn("symlink substitution refused",
                      proc.stdout + proc.stderr)
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_wave_to_install_mutation_refuses_pass(self):
        # A file added to the live bundle tree DURING the wave prebuild: the
        # install boundary revalidates both inputs and REFUSES a passing row
        # on drift (the old code validated once before the waves, then passed
        # the live tree to install, which recorded the ORIGINAL handoff
        # digest with exit 0). The row records the ACTUAL opened digests
        # (tree=new, archive=unchanged) as MISS; the witness proves install
        # SAW the added file. Clean twin (no mutation) still passes.
        fix = self.fast_setup()
        dev = fix["dev"]
        tree = self.bundle_tree_of(fix)
        witness = self.fresh_path("install-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            "#!/bin/sh\n# %s: tree-listing install witness (fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n" % (STUB_SENTINEL, witness))
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        stock = (bindir / "docker").read_text()
        anchor = ('*scripts/make-release.sh*)'
                  ' rebuild_bundle "${FAKE_MAKE_RELEASE_RC:-0}" ;;')
        self.assertIn(anchor, stock)
        (bindir / "docker").write_text(stock.replace(
            anchor,
            anchor + '\n    *--enable-benchmarks*)'
            ' echo "wave-mutated" > "%s/lib/wave-added.so" ;;' % tree))
        evar = self.emit_ok(fix)
        hand_before = self.read_handoff(evar / "bundle-handoff.env")
        self.assertEqual(hand_before["BUILD_STATUS"], "ok")
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertTrue(witness.is_file(),
                        "install must still run (and witness) on drift")
        self.assertIn("wave-added.so", witness.read_text())
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" MISS ", line)
        self.assertNotIn("treedigest=%s" % hand_before["TREE_DIGEST"],
                         line)
        self.assertIn("archivedigest=%s" % hand_before["ARCHIVE_DIGEST"],
                      line)
        self.assertIn("test-loader.sh PASS", manifest)
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        line = next(line for line in (evar / "MANIFEST.txt").read_text()
                    .splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" PASS ", line)
        self.assertIn("treedigest=%s" % hand["TREE_DIGEST"], line)
        self.assertIn("archivedigest=%s" % hand["ARCHIVE_DIGEST"], line)

    def test_install_boundary_refuses_wave_time_symlink_substitution(self):
        # Wave-time symlink swaps of EACH install input to a byte-identical
        # FOREIGN copy: the install boundary re-applies the physical-root +
        # symlink checks immediately before invoking the installer and SKIPS
        # it on binding failure (the old boundary backfilled the EMPTY
        # digest fields with the ORIGINAL handoff values and RAN the
        # installer anyway). The installer NEVER STARTS (no witness
        # artifacts, no argv/log evidence of a launch) and the row is
        # BLOCKED claiming NO opened digests (a refused consumer opened
        # NOTHING). Clean twin still passes.
        fix = self.fast_setup()
        dev = fix["dev"]
        tree = self.bundle_tree_of(fix)
        before_lib = hashlib.sha256(
            (tree / "lib" / "libhaskoki.so").read_bytes()).hexdigest()
        witness = self.fresh_path("install-realpath.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            "#!/bin/sh\n# %s: realpath-recording install witness "
            "(fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "python3 -c 'import os,sys; "
            "print(os.path.realpath(sys.argv[1]))' \"$1\" > \"%s\"\n"
            "python3 -c 'import os,sys; "
            "print(os.path.realpath(sys.argv[1]))' \"$3\" >> \"%s\"\n"
            "exit 0\n" % (STUB_SENTINEL, witness, witness))
        foreign = self.fresh_path("foreign-wave-tree")
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        stock = (bindir / "docker").read_text()
        anchor = ('*scripts/make-release.sh*)'
                  ' rebuild_bundle "${FAKE_MAKE_RELEASE_RC:-0}" ;;')
        self.assertIn(anchor, stock)
        (bindir / "docker").write_text(stock.replace(
            anchor,
            anchor + '\n    *--enable-benchmarks*)'
            ' if [ ! -L "%s" ]; then rm -rf "%s";'
            ' cp -a "%s" "%s" && rm -rf "%s"'
            ' && ln -s "%s" "%s"; fi ;;' % (
                tree, foreign, tree, foreign, tree, foreign, tree)))
        evar = self.emit_ok(fix)
        hand_before = self.read_handoff(evar / "bundle-handoff.env")
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertFalse(witness.exists(),
                         "the installer must never start on unbound inputs")
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        self.assertTrue(tree.is_symlink(),
                        "the swap was live at install time")
        self.assertEqual(os.path.realpath(tree), os.path.realpath(foreign))
        self.assertEqual(hashlib.sha256(
            (foreign / "lib" / "libhaskoki.so").read_bytes()).hexdigest(),
            before_lib)
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertNotIn(hand_before["TREE_DIGEST"], line)
        self.assertNotIn(hand_before["ARCHIVE_DIGEST"], line)
        self.assertIn("installer not launched", line)
        installog = (evar / "test-release-install.sh.log").read_text()
        self.assertIn("installer not launched", installog)
        self.assertNotIn("install-argv", installog)
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        # Foreign staged archive: the same binding on the second input.
        fix = self.fast_setup()
        dev = fix["dev"]
        evar = self.fresh_path("ev")
        fix["env"] = dict(fix["env"],
                          HASKOKI_EVIDENCE_DIR=str(evar))
        staged = (evar / "staged"
                  / "haskoki-0.0.0-linux-x86_64.tar.gz")
        witness = self.fresh_path("install-realpath-2.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            "#!/bin/sh\n# %s: realpath-recording install witness "
            "(fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "python3 -c 'import os,sys; "
            "print(os.path.realpath(sys.argv[1]))' \"$1\" > \"%s\"\n"
            "python3 -c 'import os,sys; "
            "print(os.path.realpath(sys.argv[1]))' \"$3\" >> \"%s\"\n"
            "exit 0\n" % (STUB_SENTINEL, witness, witness))
        foreign_arch = self.fresh_path("foreign-wave.tar.gz")
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        stock = (bindir / "docker").read_text()
        self.assertIn(anchor, stock)
        (bindir / "docker").write_text(stock.replace(
            anchor,
            anchor + '\n    *--enable-benchmarks*)'
            ' if [ ! -L "%s" ]; then'
            ' cp "%s" "%s" && rm -f "%s"'
            ' && ln -s "%s" "%s"; fi ;;' % (
                staged, staged, foreign_arch, staged,
                foreign_arch, staged)))
        evar = self.emit_ok(fix, evar)
        hand_before = self.read_handoff(evar / "bundle-handoff.env")
        before_arch = hashlib.sha256(staged.read_bytes()).hexdigest()
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertFalse(witness.exists(),
                         "the installer must never start on unbound inputs")
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        self.assertTrue(staged.is_symlink(),
                        "the swap was live at install time")
        self.assertEqual(os.path.realpath(staged),
                         os.path.realpath(foreign_arch))
        self.assertEqual(
            hashlib.sha256(foreign_arch.read_bytes()).hexdigest(),
            before_arch)
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertNotIn(hand_before["TREE_DIGEST"], line)
        self.assertNotIn(hand_before["ARCHIVE_DIGEST"], line)
        self.assertIn("installer not launched", line)
        installog = (evar / "test-release-install.sh.log").read_text()
        self.assertIn("installer not launched", installog)
        self.assertNotIn("install-argv", installog)
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        # Clean twin: unpoisoned inputs validate and install passes.
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_install_boundary_changed_bytes_substitution_never_starts(self):
        # Wave-time substitution with CHANGED bytes (the T1-R5-1 repro
        # shape): EACH install input is symlink-swapped to a foreign VALID
        # input carrying UNIQUE content. The old boundary returned from its
        # physical check BEFORE hashing either live input, backfilled the
        # EMPTY digest fields with the ORIGINAL handoff values, and RAN the
        # installer anyway (the witness EXTRACTED the unique file while the
        # row claimed the ORIGINAL digests). The repaired boundary SKIPS the
        # installer on unbound/undigested inputs: it NEVER STARTS (no
        # witness artifacts, no argv/log evidence of a launch) and the row
        # is BLOCKED claiming NO opened digests. Archive variant (a valid
        # replacement tarball with a unique member) + tree variant (a
        # foreign tree with a unique file) + clean twin.
        fix = self.fast_setup()
        dev = fix["dev"]
        evar = self.fresh_path("ev")
        fix["env"] = dict(fix["env"],
                          HASKOKI_EVIDENCE_DIR=str(evar))
        staged = (evar / "staged"
                  / "haskoki-0.0.0-linux-x86_64.tar.gz")
        repl_src = self.fresh_path("replacement-src")
        (repl_src / "lib").mkdir(parents=True)
        (repl_src / "UNIQUE-TO-REPLACEMENT.txt").write_text(
            "unique-bytes-only-in-replacement\n")
        (repl_src / "lib" / "libhaskoki.so").write_bytes(
            b"replacement-module-bytes")
        replacement = self.fresh_path("replacement.tar.gz")
        proc = subprocess.run(
            ["tar", "-czf", str(replacement), "-C", str(repl_src), "."],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        members = subprocess.run(
            ["tar", "-tzf", str(replacement)],
            capture_output=True, text=True, check=True).stdout
        self.assertIn("UNIQUE-TO-REPLACEMENT.txt", members)
        witness_arch = self.fresh_path("install-arch-list.txt")
        witness_tree = self.fresh_path("install-tree-list.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            "#!/bin/sh\n# %s: input-listing install witness "
            "(fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "tar tzf \"$3\" > \"%s\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n" % (STUB_SENTINEL, witness_arch, witness_tree))
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        stock = (bindir / "docker").read_text()
        anchor = ('*scripts/make-release.sh*)'
                  ' rebuild_bundle "${FAKE_MAKE_RELEASE_RC:-0}" ;;')
        self.assertIn(anchor, stock)
        (bindir / "docker").write_text(stock.replace(
            anchor,
            anchor + '\n    *--enable-benchmarks*)'
            ' if [ ! -L "%s" ]; then rm -f "%s"'
            ' && ln -s "%s" "%s"; fi ;;' % (
                staged, staged, replacement, staged)))
        evar = self.emit_ok(fix, evar)
        hand_before = self.read_handoff(evar / "bundle-handoff.env")
        before_arch = hashlib.sha256(staged.read_bytes()).hexdigest()
        self.assertNotEqual(
            hashlib.sha256(replacement.read_bytes()).hexdigest(),
            before_arch,
            "the replacement carries changed bytes")
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertFalse(witness_arch.exists(),
                         "the installer must never start on unbound inputs")
        self.assertFalse(witness_tree.exists(),
                         "the installer must never start on unbound inputs")
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        self.assertTrue(staged.is_symlink(),
                        "the swap was live at install time")
        self.assertEqual(os.path.realpath(staged),
                         os.path.realpath(replacement))
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertNotIn(hand_before["TREE_DIGEST"], line)
        self.assertNotIn(hand_before["ARCHIVE_DIGEST"], line)
        self.assertIn("installer not launched", line)
        installog = (evar / "test-release-install.sh.log").read_text()
        self.assertIn("installer not launched", installog)
        self.assertNotIn("UNIQUE-TO-REPLACEMENT", installog)
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        # Tree variant: a foreign tree with a unique file.
        fix = self.fast_setup()
        dev = fix["dev"]
        tree = self.bundle_tree_of(fix)
        foreign_tree = self.fresh_path("foreign-changed-tree")
        shutil.copytree(tree, foreign_tree, symlinks=True)
        (foreign_tree / "UNIQUE-TO-REPLACEMENT-TREE.txt").write_text(
            "unique-tree-bytes-only-in-replacement\n")
        witness_tree = self.fresh_path("install-tree-list-2.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            "#!/bin/sh\n# %s: tree-listing install witness "
            "(fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n" % (STUB_SENTINEL, witness_tree))
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        stock = (bindir / "docker").read_text()
        self.assertIn(anchor, stock)
        (bindir / "docker").write_text(stock.replace(
            anchor,
            anchor + '\n    *--enable-benchmarks*)'
            ' if [ ! -L "%s" ]; then rm -rf "%s"'
            ' && ln -s "%s" "%s"; fi ;;' % (
                tree, tree, foreign_tree, tree)))
        evar = self.emit_ok(fix)
        hand_before = self.read_handoff(evar / "bundle-handoff.env")
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertFalse(witness_tree.exists(),
                         "the installer must never start on unbound inputs")
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        self.assertTrue(tree.is_symlink(),
                        "the swap was live at install time")
        self.assertEqual(os.path.realpath(tree),
                         os.path.realpath(foreign_tree))
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertNotIn(hand_before["TREE_DIGEST"], line)
        self.assertNotIn(hand_before["ARCHIVE_DIGEST"], line)
        self.assertIn("installer not launched", line)
        installog = (evar / "test-release-install.sh.log").read_text()
        self.assertIn("installer not launched", installog)
        self.assertNotIn("UNIQUE-TO-REPLACEMENT-TREE", installog)
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        # Clean twin: unpoisoned inputs validate and install passes.
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_install_boundary_compares_tree_to_validated_digest(self):
        # The tree AND its on-disk manifest both change during the waves
        # (the manifest is regenerated from the mutated tree): the install
        # boundary compares the recomputed tree digest DIRECTLY against the
        # previously VALIDATED handoff digest (in-memory, never re-read from
        # disk), so it still REFUSES a passing row (the old boundary compared
        # against the manifest FILE, which the mutator also regenerated, and
        # reported PASS with the original digest). The on-disk manifest is
        # untrusted input at this boundary, not a baseline. The row records
        # the ACTUAL opened digests as MISS; the witness proves install SAW
        # the added file. Clean twin still passes with handoff digests.
        fix = self.fast_setup()
        dev = fix["dev"]
        tree = self.bundle_tree_of(fix)
        evar = self.fresh_path("ev")
        fix["env"] = dict(fix["env"],
                          HASKOKI_EVIDENCE_DIR=str(evar))
        witness = self.fresh_path("install-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            "#!/bin/sh\n# %s: tree-listing install witness (fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n" % (STUB_SENTINEL, witness))
        hook = self.fresh_path("regen-manifest.sh")
        self.write_stub(
            hook,
            "#!/bin/sh\n# %s: mutate the live tree, then regenerate its "
            "on-disk manifest from the mutated bytes (fixture only).\n"
            "echo wave-mutated-bis > \"%s/lib/wave-added-bis.so\"\n"
            "if [ -f \"%s/.tree-manifest-consumer.py\" ]; then\n"
            "  ( cd \"%s\" && find . \\( -type f -o -type l \\) -print0"
            " > \"%s/.tree-manifest.list\" )"
            " && LC_ALL=C sort -z \"%s/.tree-manifest.list\""
            " -o \"%s/.tree-manifest.sorted\""
            " && ( cd \"%s\" && python3"
            " \"%s/.tree-manifest-consumer.py\""
            " \"%s/tree.manifest\" < \"%s/.tree-manifest.sorted\" )\n"
            "fi\n" % (STUB_SENTINEL, tree, evar, tree, evar, evar,
                      evar, tree, evar, evar, evar))
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        stock = (bindir / "docker").read_text()
        anchor = ('*scripts/make-release.sh*)'
                  ' rebuild_bundle "${FAKE_MAKE_RELEASE_RC:-0}" ;;')
        self.assertIn(anchor, stock)
        (bindir / "docker").write_text(stock.replace(
            anchor,
            anchor + '\n    *--enable-benchmarks*)'
            ' sh "%s" ;;' % hook))
        evar = self.emit_ok(fix, evar)
        hand_before = self.read_handoff(evar / "bundle-handoff.env")
        self.assertEqual(hand_before["BUILD_STATUS"], "ok")
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertTrue(witness.is_file(),
                        "install must still run (and witness) on drift")
        self.assertIn("wave-added-bis.so", witness.read_text())
        self.assertIn(b"wave-added-bis.so",
                      (evar / "tree.manifest").read_bytes(),
                      "the on-disk manifest was regenerated mid-waves")
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" MISS ", line)
        self.assertNotIn("treedigest=%s" % hand_before["TREE_DIGEST"],
                         line)
        self.assertIn("archivedigest=%s" % hand_before["ARCHIVE_DIGEST"],
                      line)
        self.assertIn("test-loader.sh PASS", manifest)
        fix = self.fast_setup()
        evar = self.emit_ok(fix)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        line = next(line for line in (evar / "MANIFEST.txt").read_text()
                    .splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" PASS ", line)
        self.assertIn("treedigest=%s" % hand["TREE_DIGEST"], line)
        self.assertIn("archivedigest=%s" % hand["ARCHIVE_DIGEST"], line)

    def test_fast_lane_refuses_divergent_tree_at_launch(self):
        # A live-tree mutation landing AFTER the emit snapshot but BEFORE
        # the lane opens it: the fast step revalidates the LIVE tree's
        # physical path + digest against the handoff AT LANE LAUNCH, and the
        # lane NEVER launches on divergent bytes (the old step launched on
        # the live tree unvalidated, reported baseline-match with the
        # snapshot digest, and -- with bytes restored after the lane read --
        # exited 0). Leg 1 mutates mid-emit (tar wrapper, post-snapshot);
        # leg 2 mutates after handoff resolution (a git shim firing on the
        # checker gate, which runs between handoff parsing and lane launch).
        # Both refuse with the lane never launched (no lane-argv/lane-art:
        # the proof is launch absence, not just row verdicts). Clean twin
        # still passes with the lane launched once.
        fix = self.fast_setup()
        dev = fix["dev"]
        live_lib = (dev / "dist-release" / "haskoki-0.0.0"
                    / "lib" / "libhaskoki.so")
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        real_tar = shutil.which("tar")
        self.assertIsNotNone(real_tar)
        self.write_stub(
            bindir / "tar",
            "#!/bin/sh\n# %s: mid-emit live-tree mutator "
            "(fixture only).\n"
            "\"%s\" \"$@\"\n_rc=$?\n"
            "case \" $* \" in *czf*)\n"
            "  [ $_rc -eq 0 ] && "
            "echo '# mid-emit mutation' >> \"%s\";;\n"
            "esac\nexit $_rc\n"
            % (STUB_SENTINEL, real_tar, live_lib))
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        self.assertEqual(self.lane_rows(proc.stdout), [])
        self.assertEqual(self.verdict_rows(proc.stdout), [])
        calls = fix["call_log"].read_text()
        self.assertNotIn("lane-argv:", calls)
        self.assertNotIn("lane-art:", calls)
        hand = self.handoff_of(fix)
        out = subprocess.run(
            ["tar", "xzOf", hand["STAGED_ARCHIVE"],
             "haskoki-0.0.0/lib/libhaskoki.so"],
            capture_output=True)
        self.assertEqual(out.returncode, 0)
        self.assertNotEqual(out.stdout, live_lib.read_bytes())
        self.assertIn(b"mid-emit mutation", live_lib.read_bytes())
        # Leg 2: mutation inside the gate window (after handoff
        # resolution, before lane launch).
        fix = self.fast_setup()
        dev = fix["dev"]
        live_lib = (dev / "dist-release" / "haskoki-0.0.0"
                    / "lib" / "libhaskoki.so")
        ambient = fix["env"]["PKCS11_CHECK_DIR"]
        sentinel = self.fresh_path("git-mutated")
        real_git = shutil.which("git")
        self.assertIsNotNone(real_git)
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        self.write_stub(
            bindir / "git",
            "#!/bin/sh\n# %s: gate-window live-tree mutator "
            "(fixture only).\n"
            "case \" $* \" in *\"%s\"*)\n"
            "  if [ ! -f \"%s\" ]; then : > \"%s\";"
            " echo '# gate-window mutation' >> \"%s\"; fi ;;\n"
            "esac\nexec \"%s\" \"$@\"\n"
            % (STUB_SENTINEL, ambient, sentinel, sentinel,
               live_lib, real_git))
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        calls = fix["call_log"].read_text()
        self.assertNotIn("lane-argv:", calls)
        self.assertNotIn("lane-art:", calls)
        self.assertTrue(sentinel.is_file(),
                        "the git shim must have fired during the gate")
        self.assertIn(b"gate-window mutation", live_lib.read_bytes())
        # Clean twin: the lane launches once and the run passes.
        fix = self.fast_setup()
        proc = self.run_fast(fix)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane PASS baseline-match"])
        arts = [line for line in fix["call_log"].read_text().splitlines()
                if line.startswith("lane-art: ")]
        self.assertEqual(len(arts), 1)

    def test_staging_order_deterministic(self):
        # N emits -> identical archive bytes via EXPLICIT --sort=name in the
        # archive creation path (NOT ambient TAR_OPTIONS, which no-arg/CI may
        # not set). Mechanism: tar without --sort emits members in readdir
        # order, which is UNSPECIFIED (creation order on btrfs, hash order on
        # tmpfs; fresh per-emit snapshots may order differently across runs
        # and filesystems -- Tier-2 saw alternating order on tmpfs). The tree
        # carries reverse-sorted-creation files so unsorted tar is unsorted
        # everywhere (pre-fix failure signal on any filesystem); the fix sorts
        # explicitly. Includes a tmpfs evidence-dir leg when /dev/shm is
        # writable (readdir order least stable there).
        def run_multi_emit(evdir):
            fix = self.fast_setup(env_extra={
                "HASKOKI_EVIDENCE_DIR": str(evdir), "GZIP": "-n"})
            fix["env"].pop("TAR_OPTIONS", None)
            tree = self.bundle_tree_of(fix)
            for name in ("zebra.so", "mango.so", "apple.so"):
                (tree / "lib" / name).write_bytes(
                    b"payload-%s\n" % name.encode())
            shas = []
            members_list = []
            for _ in range(3):
                proc = self.run_phase(fix, "--emit-bundle", str(evdir))
                self.assertEqual(proc.returncode, 0,
                                 proc.stdout + proc.stderr)
                hand = self.read_handoff(evdir / "bundle-handoff.env")
                staged = Path(hand["STAGED_ARCHIVE"])
                shas.append(
                    hashlib.sha256(staged.read_bytes()).hexdigest())
                members = subprocess.run(
                    ["tar", "tzf", str(staged)],
                    capture_output=True, text=True)
                self.assertEqual(members.returncode, 0)
                members_list.append(members.stdout.splitlines())
            self.assertEqual(shas[0], shas[1])
            self.assertEqual(shas[1], shas[2])
            for members in members_list:
                self.assertEqual(members, sorted(members),
                                 "tar members must be sorted "
                                 "(explicit --sort=name)")
        run_multi_emit(self.fresh_path("ev-determinism"))
        shm = Path("/dev/shm")
        if shm.is_dir() and os.access(shm, os.W_OK):
            tmp_ev = Path(tempfile.mkdtemp(prefix="t1r3-tmpfs-ev-",
                                           dir=str(shm)))
            self.addCleanup(shutil.rmtree, tmp_ev, ignore_errors=True)
            run_multi_emit(tmp_ev)
        else:
            print("tmpfs leg skipped: /dev/shm unavailable "
                  "(default leg still proves determinism)")

    def test_fallback_freeze_missing_routes_failed_handoff(self):
        # An UNAVAILABLE fallback freeze file: the emit still writes
        # a failed handoff (never exits handoff-less), so the
        # consumer records the install BLOCKED while the waves
        # continue (the old code failed hard with no handoff and no
        # manifest). Control: freeze present + failing build takes
        # the same failed:build path through the launched build.
        fix = self.fast_setup(
            env_extra={"HASKOKI_BUNDLE_FALLBACK": "1"})
        self.assertFalse((fix["dev"] / "cabal.project.freeze").exists())
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        hand = self.handoff_of(fix)
        self.assertEqual(hand["BUILD_STATUS"], "failed:build")
        build_log = Path(hand["BUILD_LOG"])
        self.assertTrue(build_log.is_file())
        self.assertIn("cabal.project.freeze", build_log.read_text())
        ev = self.evidence_dir_of(fix)
        self.assertEqual((ev / "make-release.sh.rc").read_text().strip(),
                         "1")
        self.assertTrue(
            (ev / "make-release.sh.cmd").read_text().strip())
        manifest = self.manifest_of(fix)
        self.assertIn("reason='bundle build failed'", manifest)
        self.assertIn("test-release-install.sh BLOCKED", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        # Control: the freeze present, the build launched and failed.
        fix = self.fast_setup(env_extra={
            "HASKOKI_BUNDLE_FALLBACK": "1",
            "FAKE_MAKE_RELEASE_RC": "1"})
        (fix["dev"] / "cabal.project.freeze").write_text(
            "constraints: any.Cabal == 3.12.1.0\n")
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.handoff_of(fix)["BUILD_STATUS"],
                         "failed:build")
        manifest = self.manifest_of(fix)
        self.assertIn("reason='bundle build failed'", manifest)
        self.assertIn("test-loader.sh PASS", manifest)

    # -- artifact identity + fallback + overwrite -----------------------

    def wave_module_receipt(self, fix):
        wave_log = (self.evidence_dir_of(fix) / "driver-wave.log").read_text()
        match = re.search(
            r"(?m)^pre-verify: module=(\S+) module-sha256=([0-9a-f]{64})$",
            wave_log)
        self.assertIsNotNone(match, wave_log[-2000:])
        return match.group(1), match.group(2)

    def test_artifact_identity_wave_and_bundle(self):
        # REAL builds through the RUNNER's OWN launches: the fixture
        # docker routes the runner's ACTUAL packager + wave-prebuild
        # invocations to the real toolchain (identity probes go to
        # the real daemon too -- no stubbed bytes on the identity
        # path). Planted fakes are REMOVED upfront and the
        # workspace outputs are ABSENT before the run, so the
        # translated builds are the SOLE source of the consumed .so
        # bytes: a prebuild that does nothing leaves no module and
        # the wave fails (the old test copied prebuilt bytes in and
        # passed vacuously). readelf -n on the RECORDED opened paths
        # of THAT execution proves wave <- default (no notes) and
        # lane/install <- bundle +usdt (notes present).
        ws = self.realbuild_workspace()
        src = ws["src"]
        self.realbuild_update()
        # Freshness: the translators must BUILD (not copy stale
        # workspace outputs): the outputs are absent before the run.
        shutil.rmtree(src / "dist-newstyle", ignore_errors=True)
        shutil.rmtree(src / "dist-release", ignore_errors=True)
        ver = next(
            line.split()[1]
            for line in (src / "haskoki.cabal").read_text().splitlines()
            if line.startswith("version:"))
        fix = self.fast_setup()
        dev = fix["dev"]
        (dev / "haskoki.cabal").write_text(
            "cabal-version: 2.4\nname: haskoki\nversion: %s\n" % ver)
        # No planted bytes anywhere on the identity path: the
        # translators below are the sole source.
        shutil.rmtree(dev / "dist-release")
        shutil.rmtree(dev / "dist-newstyle")
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        (bindir / "docker").write_text(
            self.identity_translator_stub(ws, dev))
        self.use_real_lane(fix, self.restamp_recorded(fix))
        proc = self.run_fast(fix)
        if proc.returncode != 0:
            try:
                ev = self.evidence_dir_of(fix)
                for name in ("make-release.sh.log",
                             "stage-archive.log", "driver-wave.log"):
                    path = ev / name
                    if path.is_file():
                        print("--- %s tail ---\n%s"
                              % (name, path.read_text()[-2000:]))
                translog = ws["ws"] / "identity-translate.log"
                if translog.is_file():
                    print("--- translate tail ---\n%s"
                          % translog.read_text()[-2000:])
            except Exception as exc:
                print("diagnostic dump failed: %s" % exc)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        # The runner REALLY launched both builds (translator
        # invocations, not absorbed stubs).
        vectors = self.docker_argvs(
            fix["docker_log"].read_text())
        builds = [argv for argv in vectors
                  if "scripts/make-release.sh" in argv]
        self.assertEqual(len(builds), 1)
        prebuilds = [argv for argv in vectors
                     if argv[-5:] == ["cabal", "build", "all",
                                     "--enable-tests",
                                     "--enable-benchmarks"]]
        self.assertEqual(len(prebuilds), 1)
        # ... and the real toolchain produced fresh outputs for them.
        translog = ws["ws"] / "identity-translate.log"
        self.assertTrue(translog.is_file())
        self.assertTrue(translog.stat().st_size > 0)
        bundle_so = (src / "dist-release" / ("haskoki-%s" % ver)
                     / "lib" / "libhaskoki.so")
        self.assertTrue(bundle_so.is_file())
        self.assertIn("NT_STAPSDT", self.readelf_notes(bundle_so))
        default_so = self.realbuild_exactly_one_so(
            src / "dist-newstyle")
        self.assertNotIn("stapsdt", self.readelf_notes(default_so))
        # Consumption on the RECORDED opened paths of that execution.
        hand = self.handoff_of(fix)
        self.assert_trees_same_content(
            src / "dist-release" / ("haskoki-%s" % ver),
            dev / hand["BUNDLE_TREE"])
        wave_path, wave_digest = self.wave_module_receipt(fix)
        self.assertIn("dist-newstyle", wave_path)
        self.assertEqual(
            wave_digest,
            hashlib.sha256(default_so.read_bytes()).hexdigest())
        self.assertEqual(
            (dev / wave_path).read_bytes(), default_so.read_bytes())
        self.assertNotIn("stapsdt",
                         self.readelf_notes(dev / wave_path))
        calls = fix["call_log"].read_text()
        mods = [line for line in calls.splitlines()
                if line.startswith("checker-module: ")]
        self.assertEqual(len(mods), 1)
        lane_so = Path(mods[0].split("checker-module: ", 1)[1])
        self.assertEqual(
            lane_so, dev / hand["BUNDLE_TREE"] / "lib" / "libhaskoki.so")
        self.assertEqual(
            hashlib.sha256(lane_so.read_bytes()).hexdigest(),
            hashlib.sha256(bundle_so.read_bytes()).hexdigest())
        self.assertIn("NT_STAPSDT", self.readelf_notes(lane_so))
        line = next(line for line in self.manifest_of(fix).splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn("treedigest=%s" % hand["TREE_DIGEST"], line)
        self.assertIn("archivedigest=%s" % hand["ARCHIVE_DIGEST"], line)
        out = subprocess.run(
            ["tar", "xzOf", hand["STAGED_ARCHIVE"],
             "haskoki-%s/lib/libhaskoki.so" % ver],
            capture_output=True)
        self.assertEqual(out.returncode, 0)
        self.assertEqual(out.stdout, bundle_so.read_bytes())

    def test_fallback_two_root_bundle_build(self):
        # Fallback active through the REAL entry + REAL phase code:
        # the emit generates the bundle project + frozen freeze copy,
        # then the REAL fallback packager runs in the container with
        # a Cabal argv recorder below it: exactly ONE fallback Cabal
        # build carrying BOTH flags, ZERO default-project USDT
        # builds. Wave opens the default root's real .so (no notes)
        # while lane/install open the module the fallback phase
        # selected (read from INSIDE that phase, byte-chained).
        ws = self.realbuild_workspace()
        src = ws["src"]
        self.realbuild_update()
        self.realbuild_run(
            "src",
            ["cabal", "build", "all", "--enable-tests",
             "--enable-benchmarks"],
            "fallback-wave-default-build")
        default_so = self.realbuild_exactly_one_so(
            src / "dist-newstyle")
        self.assertNotIn("stapsdt", self.readelf_notes(default_so))
        # Snapshot the BYTES now: later workspace builds must never
        # change what the wave-consumption assertions compare.
        default_snap = self.fresh_path("fallback-default-lib.so")
        shutil.copy(default_so, default_snap)
        ver = next(
            line.split()[1]
            for line in (src / "haskoki.cabal").read_text().splitlines()
            if line.startswith("version:"))
        fix = self.fast_setup(env_extra={"HASKOKI_BUNDLE_FALLBACK": "1"})
        dev = fix["dev"]
        # Fixture version tracks the real tree (the translated
        # packager produces the real version).
        (dev / "haskoki.cabal").write_text(
            "cabal-version: 2.4\nname: haskoki\nversion: %s\n" % ver)
        shutil.rmtree(dev / "dist-release")
        (dev / "cabal.project.freeze").write_bytes(
            (src / "cabal.project.freeze").read_bytes())
        wave_slot = (dev / "dist-newstyle" / "build" / "x86_64-linux"
                     / "ghc-9.10.3" / "haskoki-0.0.0" / "f"
                     / "haskoki" / "build" / "haskoki"
                     / "libhaskoki.so")
        wave_slot.parent.mkdir(parents=True, exist_ok=True)
        for old in (dev / "dist-newstyle").rglob("libhaskoki*.so"):
            old.unlink()
        shutil.copy(default_snap, wave_slot)
        self.assertEqual(
            hashlib.sha256(wave_slot.read_bytes()).hexdigest(),
            hashlib.sha256(default_snap.read_bytes()).hexdigest())
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        (bindir / "docker").write_text(
            self.fallback_translator_stub(ws, dev))
        # The REAL install driver (not the arg-ignoring stub): its
        # two docker input mounts must point at the fallback tree +
        # archive (wrong install paths fail here even with a correct
        # receipt).
        installer = dev / "scripts" / "test-release-install.sh"
        installer.write_bytes(
            (SCRIPTS / "test-release-install.sh").read_bytes())
        self.assertEqual(installer.read_bytes(),
                         (SCRIPTS / "test-release-install.sh").read_bytes())
        self.use_real_lane(fix, self.restamp_recorded(fix))
        proc = self.run_fast(fix)
        if proc.returncode != 0:
            # failure diagnostics (silent when passing): the translated
            # packager output + staging log explain build vs
            # transplant faults.
            try:
                ev = self.evidence_dir_of(fix)
                for name in ("make-release.sh.log",
                             "stage-archive.log"):
                    path = ev / name
                    if path.is_file():
                        print("--- %s tail ---\n%s"
                              % (name, path.read_text()[-2000:]))
            except Exception as exc:
                print("diagnostic dump failed: %s" % exc)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        # Outer argv: ONE packager launch, BOTH flags.
        vectors = self.docker_argvs(
            fix["docker_log"].read_text())
        builds = [argv for argv in vectors
                  if "scripts/make-release.sh" in argv]
        self.assertEqual(len(builds), 1)
        self.assertEqual(
            builds[0][-5:],
            ["scripts/make-release.sh", "--project-file",
             "cabal.bundle.project", "--builddir", "dist-bundle"])
        # Emit-side artifacts from the REAL phase code.
        self.assertEqual(
            (dev / "cabal.bundle.project").read_bytes(),
            b"import: cabal.project\n")
        self.assertEqual(
            (dev / "cabal.bundle.project.freeze").read_bytes(),
            (src / "cabal.project.freeze").read_bytes())
        # Recorder: ONE fallback Cabal build with BOTH flags, ZERO
        # default-project USDT builds.
        cabal_log = (ws["ws"] / "wrap" / "cabal.log").read_text()
        cab_vectors = self.cabal_argvs(cabal_log)
        self.assertTrue(
            any(vec == ["--version"] for vec in cab_vectors),
            cabal_log)
        cab_builds = [vec for vec in cab_vectors if vec[:1] == ["build"]]
        self.assertEqual(len(cab_builds), 1)
        self.assertIn("--flags=+usdt", cab_builds[0])
        self.assertIn("--project-file=cabal.bundle.project",
                      cab_builds[0])
        self.assertIn("--builddir=dist-bundle", cab_builds[0])
        default_usdt = [
            vec for vec in cab_builds
            if "--flags=+usdt" in vec
            and not any(a.startswith("--project-file=") for a in vec)]
        self.assertEqual(default_usdt, [])
        # In-phase visibility: the packager itself opened the
        # checkout-relative dist-bundle .so (its own log says so).
        ev = self.evidence_dir_of(fix)
        packager_log = (ev / "make-release.sh.log").read_text()
        self.assertIn("module under test: dist-bundle/",
                      packager_log)
        bundle_so = (src / "dist-release" / ("haskoki-%s" % ver)
                     / "lib" / "libhaskoki.so")
        self.assertIn("NT_STAPSDT", self.readelf_notes(bundle_so))
        hand = self.handoff_of(fix)
        self.assert_trees_same_content(
            src / "dist-release" / ("haskoki-%s" % ver),
            dev / hand["BUNDLE_TREE"])
        # Consumption: wave <- default bytes; lane/install <-
        # fallback-selected bytes, both on RECORDED opened paths.
        wave_path, wave_digest = self.wave_module_receipt(fix)
        self.assertIn("dist-newstyle", wave_path)
        self.assertNotIn("dist-bundle", wave_path)
        self.assertEqual(
            wave_digest,
            hashlib.sha256(default_snap.read_bytes()).hexdigest())
        self.assertNotIn("stapsdt",
                         self.readelf_notes(dev / wave_path))
        calls = fix["call_log"].read_text()
        mods = [line for line in calls.splitlines()
                if line.startswith("checker-module: ")]
        self.assertEqual(len(mods), 1)
        lane_so = Path(mods[0].split("checker-module: ", 1)[1])
        self.assertEqual(
            lane_so, dev / hand["BUNDLE_TREE"] / "lib" / "libhaskoki.so")
        self.assertEqual(
            hashlib.sha256(lane_so.read_bytes()).hexdigest(),
            hashlib.sha256(bundle_so.read_bytes()).hexdigest())
        self.assertIn("NT_STAPSDT", self.readelf_notes(lane_so))
        line = next(line for line in self.manifest_of(fix).splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn("treedigest=%s" % hand["TREE_DIGEST"], line)
        self.assertIn("archivedigest=%s" % hand["ARCHIVE_DIGEST"], line)
        # The REAL install driver opened the fallback inputs: its
        # two docker input mounts point at the fallback tree +
        # archive (both roots present: neither mount strays into
        # the default root).
        mounts = []
        for argv in vectors:
            for pos, arg in enumerate(argv):
                if arg == "-v" and pos + 1 < len(argv):
                    mounts.append(argv[pos + 1])
        tree_abs = str(dev / hand["BUNDLE_TREE"])
        self.assertIn("%s:/art:ro" % tree_abs, mounts)
        self.assertIn("%s:/bundle.tar.gz:ro" % hand["STAGED_ARCHIVE"],
                      mounts)
        self.assertNotIn("dist-newstyle", "%s:/art:ro" % tree_abs)
        install_line = next(
            line for line in self.manifest_of(fix).splitlines()
            if line.startswith("test-release-install.sh "))
        self.assertIn("PASS rc=0", install_line)
        out = subprocess.run(
            ["tar", "xzOf", hand["STAGED_ARCHIVE"],
             "haskoki-%s/lib/libhaskoki.so" % ver],
            capture_output=True)
        self.assertEqual(out.returncode, 0)
        self.assertEqual(out.stdout, bundle_so.read_bytes())

    def test_flag_rebuild_keeps_single_so(self):
        # Clean-twin control: side-by-side .so bytes fail the wave
        # pre-verify LOUD through the REAL phase code (the guard that
        # forces the fallback if cabal ever stops overwriting).
        fix = self.fast_setup()
        dev = fix["dev"]
        planted = next((dev / "dist-newstyle").rglob("libhaskoki.so"))
        shutil.copy(planted, planted.parent / "libhaskoki-2.so")
        evar = self.emit_ok(fix)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("expected exactly one libhaskoki*.so, found 2",
                      proc.stdout + proc.stderr)
        # REAL overwrite proof on the Haskoki shared module with the
        # PINNED toolchain: default -> exactly-one -> +usdt ->
        # exactly-one -> default -> exactly-one (the frozen
        # sequence). EVERY build and EVERY count must succeed (fail
        # closed on any failure: no yields, no silent returns). The
        # alternating USDT notes prove each step really rebuilt (a
        # stale .so would keep the previous step's notes).
        ws = self.realbuild_workspace()
        src = ws["src"]
        self.realbuild_update()
        for flags, tag, want_notes in (
                ([], "default", False),
                (["--flags=+usdt"], "usdt", True),
                ([], "default-again", False)):
            self.realbuild_run(
                "src",
                ["cabal", "build", "all", "--enable-tests",
                 "--enable-benchmarks", *flags],
                "overwrite-%s-build" % tag)
            found = self.realbuild_exactly_one_so(
                src / "dist-newstyle")
            notes = self.readelf_notes(found)
            if want_notes:
                self.assertIn("NT_STAPSDT", notes, tag)
            else:
                self.assertNotIn("stapsdt", notes, tag)

    # -- baseline verdict end to end (REAL everything) -------------------

    def expected_match_line(self):
        base = json.loads(self.baseline.read_text())["summary"]
        return ("pkcs11-baseline-ok: %d tests (%d passed, %d failed, "
                "%d xfailed, %d skipped)"
                % (base["total"], base["passed"], base["failed"],
                   base["xfailed"], base["skipped"]))

    def test_noarg_baseline_verdict_end_to_end(self):
        # Mirror-sourced ambient checkout (ambient path, pinned source)
        # + the REAL comparator + the REAL baseline + the RECORDED
        # results: match + MUTATED-copy drift through the REAL no-arg
        # step. Fails closed without the bootstrapped mirror.
        mirror = require_mirror_pin(self.pin)
        clone = self.fresh_path("ambient-pinned")
        self.git(self.tmp, "clone", "-q", str(mirror), str(clone),
                 check=True)
        self.git(clone, "checkout", "-q", self.pin, check=True)
        head = self.git(clone, "rev-parse", "HEAD",
                        check=True).stdout.strip()
        self.assertEqual(head, self.pin)
        status = self.git(clone, "status", "--porcelain",
                          check=True).stdout.strip()
        self.assertEqual(status, "")
        drift = self.mutate_recorded_to_drift()
        for replay, want_rc, want_step, want_token in (
                (self.recorded, 0, "fast-lane PASS baseline-match",
                 "baseline-match"),
                (drift, 1, "fast-lane FAIL baseline-drift",
                 "baseline-drift")):
            fix = self.fast_setup(
                env_extra={"PKCS11_CHECK_DIR": str(clone)})
            self.use_real_lane(fix, replay)
            self.use_real_baseline(fix)
            self.plant_real_baseline(fix)
            self.commit_all(fix["dev"], "noarg verdict overlays")
            status = self.git(fix["dev"], "status", "--porcelain",
                              check=True).stdout.strip()
            self.assertEqual(status, "", "fail-closed-test: clean setup")
            proc = self.run_fast(fix)
            if want_rc == 0:
                self.assertEqual(proc.returncode, 0,
                                 proc.stdout + proc.stderr)
            else:
                self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn("checker-unverifiable", proc.stdout)
            self.assertEqual(self.step_lines(proc.stdout), [want_step])
            verdict = self.verdict_rows(proc.stdout)
            self.assertEqual(len(verdict), 1)
            self.assertIn("verdict=%s" % want_token, verdict[0])
            if want_rc == 0:
                self.assertIn(self.expected_match_line(), verdict[0])
            else:
                self.assertIn("new failed ids", verdict[0])
                ev = self.evidence_dir_of(fix)
                self.assertTrue((ev / "MANIFEST.txt").is_file())



    # -- qualification path + structural + matrix ------------------------

    def test_direct_qualification_fallback_preserved(self):
        # The qualification fallback call shape (no-arg
        # release-evidence, no fast lane): the fallback manifest is
        # still emitted and the run still fails as today.
        fix = self.fast_setup(env_extra={"FAKE_MAKE_RELEASE_RC": "1"})
        proc = self.run_phase(fix)
        self.assertNotEqual(proc.returncode, 0)
        manifest = self.manifest_of(fix)
        self.assertIn("release evidence manifest", manifest)
        self.assertIn("test-release-install.sh BLOCKED", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        self.assertNotIn("fast lane", proc.stdout + proc.stderr)
        self.assertNotIn("baseline-verdict", proc.stdout + proc.stderr)

    def full_banners_of_runner(self):
        banners = []
        for line in (SCRIPTS / "run-gates.sh").read_text().splitlines():
            stripped = line.strip()
            if stripped.startswith('echo "=== ') \
                    and stripped.endswith(' ==="'):
                banners.append(stripped[len('echo "'):-len('"')])
        return banners


    def test_full_mode_is_today_plus_fast_lane(self):
        # Full == today's list + the fast-lane step + the stage-2
        # built-lib guard (execution order: the guard sits between
        # bench/sdist and the executed join, mirroring CI; the fast
        # banners sit between the funnel and the release-evidence
        # sections).
        self.assertEqual(
            self.full_banners_of_runner(),
            self.BASE_BANNERS[:5]
            + [self.GUARD_BANNER]
            + self.BASE_BANNERS[5:7]
            + [self.LANE_BANNER, self.VERDICT_BANNER]
            + self.BASE_BANNERS[7:])


    def test_recorded_results_match_real_baseline(self):
        proc = subprocess.run(
            ["python3", "scripts/check-pkcs11-baseline.py",
             str(self.recorded), str(self.baseline)],
            cwd=str(REPO), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(self.expected_match_line(), proc.stdout)

    def test_recorded_results_are_real_lane_output(self):
        # Provenance: the committed bytes are ACTUAL pinned-checker
        # lane output (real per-test executions with durations,
        # locations, checker version + data provenance), not
        # aggregate-derived synthesis (which carries nodeid+outcome
        # records only). Capture command + provenance are recorded in
        # the stage-1 fix report.
        data = json.loads(self.recorded.read_text())
        self.assertEqual(data["tool"], "pkcs11-check")
        self.assertEqual(data["kind"], "test-run")
        self.assertIn("call_counters", data)
        self.assertIn("coverage", data)
        fw = data["provenance"]["framework"]
        self.assertEqual(fw["commit"], self.pin)
        self.assertEqual(fw["commit_source"],
                         "ci-pkcs11-lane.sh PKCS11_CHECK_DIR rev-parse")
        self.assertIn("version", fw)
        self.assertFalse(fw["dirty"])
        self.assertIn("source", fw)
        self.assertTrue(data["provenance"]["test_data"])
        self.assertTrue(data["units"])
        seen = 0
        outcomes = {}
        for unit in data["units"]:
            self.assertIn("duration_s", unit, unit.get("target"))
            self.assertIn("executions", unit, unit.get("target"))
            for tst in unit.get("tests", []):
                self.assertIn("duration", tst, tst.get("nodeid"))
                self.assertIn("location", tst, tst.get("nodeid"))
                outcomes[tst["outcome"]] = \
                    outcomes.get(tst["outcome"], 0) + 1
                seen += 1
        # The real lane lists exactly the non-passing records, each
        # with per-execution instrumentation (aggregate-derived
        # synthesis carries the same ids but nodeid+outcome only).
        self.assertEqual(outcomes, {"xfailed": 631, "failed": 24})
        self.assertEqual(seen, 655)

    def test_recorded_drift_mutation_exits_one(self):
        drift = self.mutate_recorded_to_drift()
        proc = subprocess.run(
            ["python3", "scripts/check-pkcs11-baseline.py",
             str(drift), str(self.baseline)],
            cwd=str(REPO), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("new failed ids", proc.stdout)

    def shadow_rm_mv_refusing(self, fix, fragment):
        """Shadow rm+mv to refuse paths containing FRAGMENT (fixture only).

        Every other invocation execs the real tool, so only the targeted
        destination defeats clearing and the refusal under test is scoped
        to that one path.
        """
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        for tool in ("rm", "mv"):
            real = shutil.which(tool)
            self.assertIsNotNone(real)
            self.write_stub(
                bindir / tool,
                "#!/bin/sh\n# %s: %s fault (fixture only).\n"
                "case \"$*\" in *%s*) exit 1;; esac\n"
                "exec \"%s\" \"$@\"\n"
                % (STUB_SENTINEL, tool, fragment, real))

    def test_fast_lane_results_destination_prelaunch_refusal(self):
        # Tier-2 T1-R6-1(a): obstructions at pkcs11-fast-results.json.
        # The lane owns its destinations (results + both logs) BEFORE
        # attempting the launch, with the emit-path move-aside/clearing
        # discipline; a destination that cannot be made writable IS the
        # refusal point, and the refusal row carries NO opened-input
        # fields (the consumer never started, so it opened NOTHING --
        # the T1-R5-1 rule for the lane). Legs: (1) an UNMOVABLE
        # directory (rm+mv shimmed down for this path only) -> the lane
        # never starts (no lane-argv/lane-art/lane-out, the directory
        # still stands, nothing published) and the row is FAIL lane-error
        # WITHOUT tree=/treedigest= (the old row claimed both for a
        # consumer that never started) + step FAIL + no verdict rows +
        # no baseline run + the evidence phase still completes; (2)
        # plain-directory movable twin -> cleared + the lane starts +
        # PASS with the legitimate digests; (3) read-only-subtree
        # directory -> moved aside with its bytes intact + the lane
        # starts + PASS; (4) symlink sibling -> the link is cleared,
        # its target untouched + the lane starts (passing before and
        # after -- guard leg); (5) unreadable-file sibling (mode 000)
        # -> cleared + the lane starts (passing before and after --
        # guard leg).
        evar = self.fresh_path("ev-results-unmovable")
        evar.mkdir()
        obst = evar / "pkcs11-fast-results.json"
        obst.mkdir()
        (obst / "human.txt").write_text("keep\n")
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar)})
        self.shadow_rm_mv_refusing(fix, "pkcs11-fast-results.json")
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        calls = fix["call_log"].read_text()
        self.assertNotIn("lane-argv:", calls)
        self.assertNotIn("lane-art:", calls)
        self.assertNotIn("lane-out:", calls)
        self.assertNotIn("baseline-argv:", calls)
        self.assertTrue(obst.is_dir(),
                        "the unmovable obstruction stands")
        self.assertFalse((evar / "fast-lane.log").exists(),
                         "no launch attempt leaves no lane log")
        rows = [line for line in proc.stdout.splitlines()
                if line.startswith("fast-lane FAIL lane-error ")]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertNotIn("tree=", row)
        self.assertNotIn("treedigest=", row)
        self.assertIn("detail=", row)
        hand = self.handoff_of(fix)
        self.assertEqual(hand["BUILD_STATUS"], "ok")
        self.assertNotIn(hand["TREE_DIGEST"], row)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL lane-error"])
        self.assertEqual(self.verdict_rows(proc.stdout), [])
        self.assertEqual(self.lane_rows(proc.stdout), [])
        self.assertIn("test-loader.sh PASS", self.manifest_of(fix))
        # Movable twin: a plain directory is cleared and the lane runs.
        evar = self.fresh_path("ev-results-plain")
        evar.mkdir()
        (evar / "pkcs11-fast-results.json").mkdir()
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RAW": "0"})
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")
        lanes = [line for line in fix["call_log"].read_text().splitlines()
                 if line.startswith("lane-argv: ")]
        self.assertEqual(len(lanes), 1)
        self.assertTrue((evar / "pkcs11-fast-results.json").is_file())
        self.assertEqual(
            sorted(evar.glob("pkcs11-fast-results.json.obstructed.*")),
            [])
        # Read-only-subtree directory: moved aside intact, lane runs.
        evar = self.fresh_path("ev-results-rosub")
        evar.mkdir()
        obst = evar / "pkcs11-fast-results.json"
        obst.mkdir()
        sub = obst / "readonly-sub"
        sub.mkdir()
        (sub / "human-evidence.txt").write_text("do not delete\n")
        os.chmod(sub / "human-evidence.txt", 0o444)
        os.chmod(sub, 0o555)
        self.addCleanup(
            lambda: subprocess.run(["chmod", "-R", "u+w", str(evar)],
                                   capture_output=True))
        scratch = self.fresh_path("rm-probe-results")
        shutil.copytree(obst, scratch, symlinks=True)
        os.chmod(scratch / "readonly-sub", 0o555)
        probe = subprocess.run(["rm", "-rf", str(scratch)],
                               capture_output=True)
        self.assertTrue(scratch.exists(),
                        "fixture must defeat rm -rf (rc=%d)"
                        % probe.returncode)
        subprocess.run(["chmod", "-R", "u+w", str(scratch)],
                       capture_output=True)
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RAW": "0"})
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")
        asides = sorted(evar.glob("pkcs11-fast-results.json.obstructed.*"))
        self.assertTrue(asides,
                        "obstruction must be moved aside, not deleted")
        self.assertEqual(
            (asides[0] / "readonly-sub" / "human-evidence.txt").read_text(),
            "do not delete\n")
        # Symlink sibling: the link is cleared, its target untouched.
        evar = self.fresh_path("ev-results-symlink")
        evar.mkdir()
        target = self.fresh_path("results-target.json")
        target.write_bytes(b'{"outside": true}\n')
        (evar / "pkcs11-fast-results.json").symlink_to(target)
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RAW": "0"})
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")
        self.assertEqual(target.read_bytes(), b'{"outside": true}\n')
        self.assertFalse(
            (evar / "pkcs11-fast-results.json").is_symlink())
        # Unreadable-file sibling: a mode-000 file is cleared, lane runs.
        evar = self.fresh_path("ev-results-unreadable")
        evar.mkdir()
        obst = evar / "pkcs11-fast-results.json"
        obst.write_bytes(b"stale\n")
        os.chmod(obst, 0)
        with self.assertRaises(PermissionError):
            open(obst, "wb").close()
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RAW": "0"})
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")
        self.assertTrue((evar / "pkcs11-fast-results.json").is_file())

    def test_fast_lane_log_destination_prelaunch_refusal(self):
        # Tier-2 T1-R6-1(b): obstructions at fast-lane.stderr.log (plus
        # the stdout-log sibling fast-lane.log). Same owning-before-launch
        # rule as the results destination: an un-ownable log IS the
        # refusal point and the row carries NO opened-input fields.
        # Stderr legs: (1) UNMOVABLE directory (rm+mv shimmed for this
        # path) -> the lane never starts and the row omits
        # tree=/treedigest= (the old row claimed both via the laneexit
        # detail although the shell never started the lane); (2)
        # plain-directory movable twin -> cleared + starts + PASS; (3)
        # read-only-subtree directory -> moved aside intact + starts +
        # PASS; (4) unreadable file (mode 000) -> cleared + starts +
        # PASS (the old redirection failed with EACCES and claimed
        # digests for a never-started lane); (5) symlink to an outside
        # file -> the link is cleared with no write-through and the lane
        # starts (the old redirection wrote the lane stderr THROUGH the
        # link). Stdout-log sibling legs: (6) UNMOVABLE directory ->
        # never starts + no-digest row (the old code STARTED the lane
        # and failed at tee with honest digests -- the repair refuses
        # earlier, before any launch); (7) plain-directory movable twin
        # -> cleared + starts + PASS.
        evar = self.fresh_path("ev-stderr-unmovable")
        evar.mkdir()
        obst = evar / "fast-lane.stderr.log"
        obst.mkdir()
        (obst / "human.txt").write_text("keep\n")
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar)})
        self.shadow_rm_mv_refusing(fix, "fast-lane.stderr.log")
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        calls = fix["call_log"].read_text()
        self.assertNotIn("lane-argv:", calls)
        self.assertNotIn("lane-art:", calls)
        self.assertNotIn("lane-out:", calls)
        self.assertNotIn("baseline-argv:", calls)
        self.assertNotIn("pkcs11-check exit code:", proc.stdout)
        self.assertTrue(obst.is_dir(),
                        "the unmovable obstruction stands")
        self.assertFalse((evar / "pkcs11-fast-results.json").exists(),
                         "no launch publishes no results")
        rows = [line for line in proc.stdout.splitlines()
                if line.startswith("fast-lane FAIL lane-error ")]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertNotIn("tree=", row)
        self.assertNotIn("treedigest=", row)
        self.assertIn("detail=", row)
        hand = self.handoff_of(fix)
        self.assertEqual(hand["BUILD_STATUS"], "ok")
        self.assertNotIn(hand["TREE_DIGEST"], row)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL lane-error"])
        self.assertEqual(self.verdict_rows(proc.stdout), [])
        self.assertEqual(self.lane_rows(proc.stdout), [])
        self.assertIn("test-loader.sh PASS", self.manifest_of(fix))
        # Movable twin: a plain directory is cleared and the lane runs.
        evar = self.fresh_path("ev-stderr-plain")
        evar.mkdir()
        (evar / "fast-lane.stderr.log").mkdir()
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RAW": "0"})
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")
        self.assertTrue((evar / "fast-lane.stderr.log").is_file())
        self.assertEqual(
            sorted(evar.glob("fast-lane.stderr.log.obstructed.*")), [])
        # Read-only-subtree directory: moved aside intact, lane runs.
        evar = self.fresh_path("ev-stderr-rosub")
        evar.mkdir()
        obst = evar / "fast-lane.stderr.log"
        obst.mkdir()
        sub = obst / "readonly-sub"
        sub.mkdir()
        (sub / "human-evidence.txt").write_text("do not delete\n")
        os.chmod(sub / "human-evidence.txt", 0o444)
        os.chmod(sub, 0o555)
        self.addCleanup(
            lambda: subprocess.run(["chmod", "-R", "u+w", str(evar)],
                                   capture_output=True))
        scratch = self.fresh_path("rm-probe-stderr")
        shutil.copytree(obst, scratch, symlinks=True)
        os.chmod(scratch / "readonly-sub", 0o555)
        probe = subprocess.run(["rm", "-rf", str(scratch)],
                               capture_output=True)
        self.assertTrue(scratch.exists(),
                        "fixture must defeat rm -rf (rc=%d)"
                        % probe.returncode)
        subprocess.run(["chmod", "-R", "u+w", str(scratch)],
                       capture_output=True)
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RAW": "0"})
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")
        asides = sorted(evar.glob("fast-lane.stderr.log.obstructed.*"))
        self.assertTrue(asides,
                        "obstruction must be moved aside, not deleted")
        self.assertEqual(
            (asides[0] / "readonly-sub" / "human-evidence.txt").read_text(),
            "do not delete\n")
        # Unreadable file: a mode-000 file is cleared, the lane runs.
        evar = self.fresh_path("ev-stderr-unreadable")
        evar.mkdir()
        obst = evar / "fast-lane.stderr.log"
        obst.write_bytes(b"stale\n")
        os.chmod(obst, 0)
        with self.assertRaises(PermissionError):
            open(obst, "wb").close()
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RAW": "0"})
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")
        self.assertTrue((evar / "fast-lane.stderr.log").is_file())
        # Symlink: cleared with no write-through to the outside target.
        evar = self.fresh_path("ev-stderr-symlink")
        evar.mkdir()
        target = self.fresh_path("stderr-target.log")
        target.write_bytes(b"outside-bytes\n")
        (evar / "fast-lane.stderr.log").symlink_to(target)
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RAW": "0",
            "FAKE_LANE_RAW_STREAM": "both"})
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")
        self.assertEqual(target.read_bytes(), b"outside-bytes\n")
        self.assertTrue((evar / "fast-lane.stderr.log").is_file())
        self.assertIn("pkcs11-check exit code: 0",
                      (evar / "fast-lane.stderr.log").read_text())
        # Stdout-log sibling, unmovable: never starts + no-digest row.
        evar = self.fresh_path("ev-stdout-unmovable")
        evar.mkdir()
        obst = evar / "fast-lane.log"
        obst.mkdir()
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar)})
        self.shadow_rm_mv_refusing(fix, "fast-lane.log")
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        calls = fix["call_log"].read_text()
        self.assertNotIn("lane-argv:", calls)
        self.assertNotIn("baseline-argv:", calls)
        self.assertNotIn("pkcs11-check exit code:", proc.stdout)
        self.assertTrue(obst.is_dir(),
                        "the unmovable obstruction stands")
        rows = [line for line in proc.stdout.splitlines()
                if line.startswith("fast-lane FAIL lane-error ")]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertNotIn("tree=", row)
        self.assertNotIn("treedigest=", row)
        hand = self.handoff_of(fix)
        self.assertNotIn(hand["TREE_DIGEST"], row)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL lane-error"])
        self.assertEqual(self.verdict_rows(proc.stdout), [])
        self.assertIn("test-loader.sh PASS", self.manifest_of(fix))
        # Stdout-log sibling, movable twin: cleared, the lane runs.
        evar = self.fresh_path("ev-stdout-plain")
        evar.mkdir()
        (evar / "fast-lane.log").mkdir()
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RAW": "0"})
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")
        self.assertTrue((evar / "fast-lane.log").is_file())

    def test_install_log_destination_prelaunch_refusal(self):
        # Tier-2 T1-R6-1(c): obstructions at test-release-install.sh.log.
        # The installer never starts without a writable log destination:
        # the path is owned (the emit-path move-aside discipline) BEFORE
        # the boundary check + launch; an un-ownable destination IS the
        # refusal point, recorded with record_blocked (NO digest fields
        # by shape) against a WRITABLE alternate diagnostic while waves
        # + other consumers continue. Legs, each through --evidence-only
        # on an emit-ok world with a speaking install witness: (1)
        # UNMOVABLE directory (rm+mv shimmed for this path) -> the
        # installer never starts (no witness files, no install-argv, no
        # witness trace in any log) and the row is BLOCKED without
        # digest fields or handoff hex (the old row was MISS claiming
        # BOTH handoff digests although the redirection never started
        # the installer), its log= bound to the alternate diagnostic
        # (regular, non-empty, carrying the refusal) + waves PASS +
        # blocked: 1; (2) plain-directory movable twin -> cleared + the
        # installer starts + PASS with the handoff digests; (3)
        # read-only-subtree directory -> moved aside intact + starts +
        # PASS; (4) symlink to an outside file -> the link is cleared
        # with no write-through + starts + PASS; (5) unreadable file
        # (mode 000) -> cleared + starts + PASS (the old redirection
        # failed with EACCES and claimed digests for a never-started
        # installer); (6) unreadable directory (mode 000) -> moved aside
        # + starts + PASS; (7) failed:build handoff + UNMOVABLE directory
        # -> the manifest still completes with the install BLOCKED
        # (bundle build failed) on the alternate diagnostic + waves PASS.
        witness_script = (
            "#!/bin/sh\n# %s: speaking install witness (fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "echo \"install ran on [$1] [$3]\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n")
        fix = self.fast_setup()
        dev = fix["dev"]
        witness = self.fresh_path("install-never-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_ok(fix)
        hand_before = self.read_handoff(evar / "bundle-handoff.env")
        obst = evar / "test-release-install.sh.log"
        obst.mkdir()
        (obst / "human.txt").write_text("keep\n")
        self.shadow_rm_mv_refusing(fix, "test-release-install.sh.log")
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertFalse(witness.exists(),
                         "the installer must never start without "
                         "a writable log")
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        self.assertTrue(obst.is_dir(),
                        "the unmovable obstruction stands")
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertNotIn(hand_before["TREE_DIGEST"], line)
        self.assertNotIn(hand_before["ARCHIVE_DIGEST"], line)
        self.assertIn("installer not launched", line)
        alt = evar / "test-release-install.sh.log.diagnostic"
        self.assertTrue(alt.is_file(),
                        "the refusal needs a writable diagnostic log")
        diag = alt.read_text()
        self.assertTrue(len(diag) > 0)
        self.assertIn("installer not launched", diag)
        self.assertNotIn("install-argv", diag)
        self.assertNotIn("install ran", diag)
        want = hashlib.sha256(alt.read_bytes()).hexdigest()
        self.assertIn("log=%s" % want, line)
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        # Movable twin: a plain directory is cleared, install runs.
        fix = self.fast_setup()
        dev = fix["dev"]
        witness = self.fresh_path("install-plain-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        (evar / "test-release-install.sh.log").mkdir()
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(witness.is_file(),
                        "the installer must start once cleared")
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" PASS ", line)
        self.assertIn("treedigest=%s" % hand["TREE_DIGEST"], line)
        self.assertIn("archivedigest=%s" % hand["ARCHIVE_DIGEST"], line)
        self.assertTrue((evar / "test-release-install.sh.log").is_file())
        self.assertEqual(
            sorted(evar.glob("test-release-install.sh.log.obstructed.*")),
            [])
        # Read-only-subtree directory: moved aside intact, install runs.
        fix = self.fast_setup()
        dev = fix["dev"]
        witness = self.fresh_path("install-rosub-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        obst = evar / "test-release-install.sh.log"
        obst.mkdir()
        sub = obst / "readonly-sub"
        sub.mkdir()
        (sub / "human-evidence.txt").write_text("do not delete\n")
        os.chmod(sub / "human-evidence.txt", 0o444)
        os.chmod(sub, 0o555)
        self.addCleanup(
            lambda: subprocess.run(["chmod", "-R", "u+w", str(evar)],
                                   capture_output=True))
        scratch = self.fresh_path("rm-probe-install")
        shutil.copytree(obst, scratch, symlinks=True)
        os.chmod(scratch / "readonly-sub", 0o555)
        probe = subprocess.run(["rm", "-rf", str(scratch)],
                               capture_output=True)
        self.assertTrue(scratch.exists(),
                        "fixture must defeat rm -rf (rc=%d)"
                        % probe.returncode)
        subprocess.run(["chmod", "-R", "u+w", str(scratch)],
                       capture_output=True)
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(witness.is_file())
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" PASS ", line)
        self.assertIn("treedigest=%s" % hand["TREE_DIGEST"], line)
        asides = sorted(
            evar.glob("test-release-install.sh.log.obstructed.*"))
        self.assertTrue(asides,
                        "obstruction must be moved aside, not deleted")
        self.assertEqual(
            (asides[0] / "readonly-sub" / "human-evidence.txt").read_text(),
            "do not delete\n")
        # Symlink: cleared with no write-through to the outside target.
        fix = self.fast_setup()
        dev = fix["dev"]
        witness = self.fresh_path("install-symlink-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        target = self.fresh_path("install-target.log")
        target.write_bytes(b"outside-bytes\n")
        (evar / "test-release-install.sh.log").symlink_to(target)
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(witness.is_file())
        self.assertEqual(target.read_bytes(), b"outside-bytes\n")
        self.assertTrue((evar / "test-release-install.sh.log").is_file())
        self.assertIn("install ran",
                      (evar / "test-release-install.sh.log").read_text())
        # Unreadable file: a mode-000 file is cleared, install runs.
        fix = self.fast_setup()
        dev = fix["dev"]
        witness = self.fresh_path("install-unreadable-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_ok(fix)
        hand = self.read_handoff(evar / "bundle-handoff.env")
        obst = evar / "test-release-install.sh.log"
        obst.write_bytes(b"stale\n")
        os.chmod(obst, 0)
        with self.assertRaises(PermissionError):
            open(obst, "wb").close()
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(witness.is_file())
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" PASS ", line)
        self.assertIn("treedigest=%s" % hand["TREE_DIGEST"], line)
        # Unreadable directory: moved aside, install runs.
        fix = self.fast_setup()
        dev = fix["dev"]
        witness = self.fresh_path("install-000dir-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_ok(fix)
        obst = evar / "test-release-install.sh.log"
        obst.mkdir()
        (obst / "inner.txt").write_text("inner\n")
        os.chmod(obst, 0)
        self.addCleanup(
            lambda: subprocess.run(["chmod", "-R", "u+w", str(evar)],
                                   capture_output=True))
        with self.assertRaises(PermissionError):
            os.listdir(obst)
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(witness.is_file())
        asides = sorted(
            evar.glob("test-release-install.sh.log.obstructed.*"))
        self.assertTrue(asides,
                        "obstruction must be moved aside, not deleted")
        # Failed bundle + unmovable log: BLOCKED on the alternate
        # diagnostic, the manifest still completes, waves still PASS.
        evar = self.fresh_path("ev-install-failed-log")
        evar.mkdir()
        obst = evar / "test-release-install.sh.log"
        obst.mkdir()
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_MAKE_RELEASE_RC": "1"})
        self.shadow_rm_mv_refusing(fix, "test-release-install.sh.log")
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL bundle-error"])
        hand = self.handoff_of(fix)
        self.assertEqual(hand["BUILD_STATUS"], "failed:build")
        self.assertTrue(obst.is_dir(),
                        "the unmovable obstruction stands")
        manifest = self.manifest_of(fix)
        self.assertIn("test-release-install.sh BLOCKED", manifest)
        self.assertIn("reason='bundle build failed'", manifest)
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        alt = evar / "test-release-install.sh.log.diagnostic"
        self.assertTrue(alt.is_file(),
                        "the refusal needs a writable diagnostic log")
        want = hashlib.sha256(alt.read_bytes()).hexdigest()
        self.assertIn("log=%s" % want, line)
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)

    def test_install_log_open_refused_after_cleanup(self):
        # Tier-2 T1-R6-1(a) still open (round 7): the log-ownership fix
        # checks/clears paths but the ACTUAL open can still fail
        # afterwards. A fault BETWEEN the cleanup and the launch open
        # (here: a sha256sum shim keyed on the install boundary's own
        # scratch manifest plants a directory at the install log while
        # the boundary check hashes, then execs the real sha256sum so
        # the boundary itself passes with both actuals available) must
        # refuse WITHOUT opened-input fields: the installer never
        # starts (no witness, no argv) and the row is BLOCKED with NO
        # digest fields or handoff hex, its log= bound to a WRITTEN
        # diagnostic (the alternate: the primary stands obstructed).
        # The old code opened the log on the launch redirection, which
        # failed into a MISS row claiming BOTH digests.
        witness_script = (
            "#!/bin/sh\n# %s: speaking install witness (fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "echo \"install ran on [$1] [$3]\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n")
        fix = self.fast_setup()
        dev = fix["dev"]
        witness = self.fresh_path("install-open-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_ok(fix)
        hand_before = self.read_handoff(evar / "bundle-handoff.env")
        logpath = evar / "test-release-install.sh.log"
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        real_sha = shutil.which("sha256sum")
        self.assertIsNotNone(real_sha)
        self.write_stub(
            bindir / "sha256sum",
            "#!/bin/sh\n# %s: install-boundary log planter "
            "(fixture only).\n"
            "case \"$*\" in *.tree-manifest.install-check*)\n"
            "  rm -rf \"%s\"; mkdir -p \"%s\";;\n"
            "esac\n"
            "exec \"%s\" \"$@\"\n"
            % (STUB_SENTINEL, logpath, logpath, real_sha))
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertFalse(witness.exists(),
                         "the installer must never start when the "
                         "launch open fails")
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        self.assertTrue(logpath.is_dir(),
                        "the between-fault plant stands")
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertNotIn(hand_before["TREE_DIGEST"], line)
        self.assertNotIn(hand_before["ARCHIVE_DIGEST"], line)
        self.assertIn("install log unwritable", line)
        self.assertIn("installer not launched", line)
        alt = evar / "test-release-install.sh.log.diagnostic"
        self.assertTrue(alt.is_file(),
                        "the refusal needs a written diagnostic")
        diag = alt.read_bytes()
        self.assertTrue(len(diag) > 0)
        self.assertIn(b"installer not launched", diag)
        self.assertNotIn(b"install-argv", diag)
        self.assertNotIn(b"install ran", diag)
        want = hashlib.sha256(diag).hexdigest()
        self.assertIn("log=%s" % want, line)
        self.assertRegex(line, r"log=[0-9a-f]{64}\b")
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)

    def test_install_diagnostic_fresh_filename_when_both_fixed_blocked(self):
        # Tier-2 T1-R6-1(c) still open (round 7): blocking BOTH fixed
        # installer log paths yielded a BLOCKED row with an EMPTY log=
        # field. The repair allocates a FRESH filename when the fixed
        # alternate is obstructed, so the row always binds a written
        # diagnostic with a valid hash. Leg 1: directories at the
        # primary AND the alternate (rm+mv shimmed down for both) ->
        # BLOCKED with NO digest fields, the diagnostic at a fresh
        # sibling (regular, non-empty, carrying the refusal), log=
        # equal to its sha256, waves still PASS. Leg 2 (catastrophic:
        # mktemp shimmed down too, so NOTHING is writable): NO
        # install row at all (the retained BLOCKED shape requires
        # log=<valid-hash>, which only a written diagnostic can
        # carry) + a loud console refusal + nonzero exit while the
        # other evidence still completes.
        witness_script = (
            "#!/bin/sh\n# %s: speaking install witness (fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "echo \"install ran on [$1] [$3]\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n")
        fix = self.fast_setup()
        dev = fix["dev"]
        witness = self.fresh_path("install-fresh-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_ok(fix)
        hand_before = self.read_handoff(evar / "bundle-handoff.env")
        primary = evar / "test-release-install.sh.log"
        primary.mkdir()
        (primary / "human.txt").write_text("keep\n")
        alt = evar / "test-release-install.sh.log.diagnostic"
        alt.mkdir()
        (alt / "human.txt").write_text("keep\n")
        self.shadow_rm_mv_refusing(fix, "test-release-install.sh.log")
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertFalse(witness.exists(),
                         "the installer must never start without "
                         "a writable log")
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        self.assertTrue(primary.is_dir(),
                        "the primary obstruction stands")
        self.assertTrue(alt.is_dir(),
                        "the alternate obstruction stands")
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertNotIn(hand_before["TREE_DIGEST"], line)
        self.assertNotIn(hand_before["ARCHIVE_DIGEST"], line)
        self.assertIn("installer not launched", line)
        self.assertRegex(line, r"log=[0-9a-f]{64}\b")
        fresh = sorted(
            evar.glob("test-release-install.sh.log.diagnostic.*"))
        self.assertEqual(len(fresh), 1,
                         "one fresh diagnostic, never an empty log=")
        self.assertTrue(fresh[0].is_file())
        diag = fresh[0].read_bytes()
        self.assertTrue(len(diag) > 0)
        self.assertIn(b"installer not launched", diag)
        self.assertNotIn(b"install-argv", diag)
        self.assertNotIn(b"install ran", diag)
        want = hashlib.sha256(diag).hexdigest()
        self.assertIn("log=%s" % want, line)
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)
        # Catastrophic twin: both fixed paths obstructed AND the
        # fresh allocation refused -> loud console refusal, NO row.
        fix = self.fast_setup()
        dev = fix["dev"]
        witness = self.fresh_path("install-norow-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_ok(fix)
        (evar / "test-release-install.sh.log").mkdir()
        (evar / "test-release-install.sh.log.diagnostic").mkdir()
        self.shadow_rm_mv_refusing(fix, "test-release-install.sh.log")
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        real_mktemp = shutil.which("mktemp")
        self.assertIsNotNone(real_mktemp)
        self.write_stub(
            bindir / "mktemp",
            "#!/bin/sh\n# %s: fresh-diagnostic fault (fixture only).\n"
            "case \"$*\" in *test-release-install*) exit 1;; esac\n"
            "exec \"%s\" \"$@\"\n" % (STUB_SENTINEL, real_mktemp))
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase(fix, "--evidence-only", str(evar))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)
        self.assertFalse(witness.exists(),
                         "the installer must never start without "
                         "a writable log")
        self.assertEqual(
            [line for line in fix["call_log"].read_text().splitlines()
             if line.startswith("install-argv: ")], [])
        manifest = (evar / "MANIFEST.txt").read_text()
        self.assertEqual(
            [line for line in manifest.splitlines()
             if line.startswith("test-release-install.sh ")], [],
            "no writable diagnostic means no row (an empty log= "
            "is never emitted)")
        self.assertIn("no writable diagnostic", proc.stdout)
        self.assertIn("recorded nothing", proc.stdout)
        self.assertIn("installer not launched", proc.stdout)
        self.assertIn("test-loader.sh PASS", manifest)

    def test_install_sh_entry_survives_blocked_log_open(self):
        # Tier-1 T1-R8-B-1 (round 8): the round-7 guarded opens
        # (`if exec 9>...`) rely on bash returning false on a
        # redirection failure, but under POSIX sh a redirection error
        # on the special builtin `exec` TERMINATES the shell even
        # inside `if` -- the `sh` entry (the script's own shebang is
        # `#!/bin/sh`, and the suite itself invokes via sh) died at
        # the late installer open with NO MANIFEST at all. The repair
        # probes openability in a SUBSHELL first (a subshell killed by
        # a redirection error yields a nonzero status the parent
        # survives) and only then runs the guarded `exec 9>`, so the
        # sh entry refuses exactly like the bash entry. Shape: the
        # committed T2-leg-1 shape (directories at the primary AND the
        # alternate install log paths, rm+mv shimmed down for both)
        # driven via the REAL `sh` entry -> rc 1 with a COMPLETED
        # manifest, BLOCKED with NO digest fields, the diagnostic at a
        # fresh sibling (regular, non-empty, carrying the refusal),
        # log= equal to its sha256, waves still PASS. The bash-entry
        # behavior is pinned unchanged by the existing T1
        # (test_install_log_open_refused_after_cleanup) and T2
        # (test_install_diagnostic_fresh_filename_when_both_fixed_blocked)
        # legs, which drive the identical shapes via bash through the
        # same repaired probe+exec path.
        witness_script = (
            "#!/bin/sh\n# %s: speaking install witness (fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "echo \"install ran on [$1] [$3]\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n")
        fix = self.fast_setup()
        dev = fix["dev"]
        witness = self.fresh_path("install-sh-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_ok(fix)
        hand_before = self.read_handoff(evar / "bundle-handoff.env")
        primary = evar / "test-release-install.sh.log"
        primary.mkdir()
        (primary / "human.txt").write_text("keep\n")
        alt = evar / "test-release-install.sh.log.diagnostic"
        alt.mkdir()
        (alt / "human.txt").write_text("keep\n")
        self.shadow_rm_mv_refusing(fix, "test-release-install.sh.log")
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        proc = self.run_phase_sh(fix, "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 1,
                         proc.stdout + proc.stderr)
        self.assertFalse(witness.exists(),
                         "the installer must never start without "
                         "a writable log")
        self.assertTrue(primary.is_dir(),
                        "the primary obstruction stands")
        self.assertTrue(alt.is_dir(),
                        "the alternate obstruction stands")
        # Manifest completion BEFORE the argv read: a shell dead in
        # the guarded open leaves neither a manifest nor a call log
        # (the demo stub below the install never runs), and the
        # missing manifest is the regression signal.
        self.assertTrue((evar / "MANIFEST.txt").is_file(),
                        "the sh entry must complete the manifest, not "
                        "die in the guarded open; out=%s"
                        % (proc.stdout + proc.stderr))
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        manifest = (evar / "MANIFEST.txt").read_text()
        line = next(line for line in manifest.splitlines()
                    if line.startswith("test-release-install.sh "))
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertNotIn(hand_before["TREE_DIGEST"], line)
        self.assertNotIn(hand_before["ARCHIVE_DIGEST"], line)
        self.assertIn("installer not launched", line)
        self.assertRegex(line, r"log=[0-9a-f]{64}\b")
        fresh = sorted(
            evar.glob("test-release-install.sh.log.diagnostic.*"))
        self.assertEqual(len(fresh), 1,
                         "one fresh diagnostic, never an empty log=")
        self.assertTrue(fresh[0].is_file())
        diag = fresh[0].read_bytes()
        self.assertTrue(len(diag) > 0)
        self.assertIn(b"installer not launched", diag)
        self.assertNotIn(b"install-argv", diag)
        self.assertNotIn(b"install ran", diag)
        want = hashlib.sha256(diag).hexdigest()
        self.assertIn("log=%s" % want, line)
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)

    def plant_shallow_wave_module(self, dev):
        # The fd-exhaustion legs run the evidence phase directly (the
        # built-lib guard never runs there); restore the shallow
        # module layout so the wave find traverses within the
        # constrained fd budget -- exactly the world these legs ran
        # in before the guard's CI-path plant.
        for old in (dev / "dist-newstyle").rglob("libhaskoki*.so"):
            old.unlink()
        shallow = dev / "dist-newstyle" / "build" / "libhaskoki.so"
        shallow.parent.mkdir(parents=True, exist_ok=True)
        shallow.write_bytes(b"fake module\n")

    def assert_fd_limit_probe(self, fix, interp):
        # Non-vacuity pin for the fd-exhaustion legs below: the same
        # wrapper shape really constrains its child to RLIMIT_NOFILE=9
        # under this interpreter on this host (a silent no-op ulimit
        # would make the legs pass without proving anything).
        # `interp` takes the same shapes as run_phase_fd_limited.
        wrap = [interp] if isinstance(interp, str) else list(interp)
        probe = subprocess.run(
            [*wrap, "-c", "ulimit -n 9; ulimit -n"],
            cwd=str(fix["dev"]), env=fix["env"],
            capture_output=True, text=True)
        self.assertEqual(probe.returncode, 0)
        self.assertEqual(probe.stdout.strip(), "9")

    def shell_redirects_under_fd_limit(self, fix, interp):
        # Behavioral probe (Tier-2 round-9 fixture-portability
        # condition): can THIS interpreter perform a plain `>file`
        # redirection with RLIMIT_NOFILE=9 inherited? Bash-lineage
        # shells can (a low fd suffices); ash-lineage shells cannot
        # (their savefd dance needs fds above the limit, so the
        # redirect fails before any byte binds -- busybox refuses
        # softly, dash additionally wrecks its own stdout). The
        # probe mirrors the phase wrapper exactly (the same
        # `ulimit -n 9` prefix), so probe and phase always agree
        # on the effective limit; it classifies BEHAVIOR (exit
        # status plus exact bytes on disk), never interpreter
        # names or paths. `interp` takes the same shapes as
        # run_phase_fd_limited.
        target = self.fresh_path("fd-redirect-probe.txt")
        wrap = [interp] if isinstance(interp, str) else list(interp)
        probe = subprocess.run(
            [*wrap, "-c",
             "ulimit -n 9; printf 'probe-bytes' > \"$1\"",
             "fd-redirect-probe", str(target)],
            cwd=str(fix["dev"]), env=fix["env"],
            capture_output=True, text=True)
        try:
            body = target.read_bytes()
        except FileNotFoundError:
            return False
        return probe.returncode == 0 and body == b"probe-bytes"

    def test_install_fd_exhaustion_sh_records_blocked(self):
        # Tier-2 round-8 item 1 (sh half): with a failed-build handoff
        # and inherited RLIMIT_NOFILE=9, the installer diagnostics
        # stdout probe succeeds (a low fd in a subshell) but the fixed
        # `exec 9>` fails (fd 9 is outside the limit) -- under `sh` the
        # redirection error on the special builtin `exec` TERMINATES
        # the shell, so the entry exits BEFORE writing the manifest at
        # all. The repair replaces the fixed-fd-9 capture on the
        # installer log paths with a single scoped redirection (a plain
        # `>log` duplicating onto stdout needs only a low fd, so it
        # survives while the directory accepts ordinary writes) and
        # checks the diagnostic write itself before calling
        # record_blocked (a failed/short write falls through to the
        # next candidate instead of binding). Shape: a failed:build
        # handoff (failing packager, NO pathname interference -- the
        # evidence dir accepts ordinary writes) driven via the REAL
        # `sh` entry with ONLY the child phase process constrained ->
        # rc 1 with a COMPLETED manifest, the install row BLOCKED with
        # NO digest fields, the diagnostic at the writable primary
        # (regular, non-empty, carrying the refusal), log= equal to
        # its sha256, waves still PASS. The rc==1 assert passes
        # pre-fix too (bash-POSIX death rc is 1), so manifest
        # completion is the discriminating signal (decision 46 kept).
        # Tier-2 round-9 fixture-portability condition: where the
        # host `sh` is ash-lineage (ash/dash), the phase CORRECTLY
        # fail-closes (nonzero exit, no manifest -- Tier-2 accepts
        # the production behavior; only this fixture's expectation
        # was unconditional). The leg therefore probes the ACTUAL
        # `sh` redirection capability at limit 9 (behavioral, never
        # name-based) and branches: working redirection keeps the
        # FULL assertion set below; failing redirection asserts
        # nonzero exit + installer never launched + NO manifest.
        # Tier-2 round-10 single-resolution repair: the ambient `sh`
        # is resolved ONCE on the filtered PATH (resolve_fd_sh) and
        # that single path feeds the limit probe, the redirection
        # probe, and the phase wrapper, so a dropped segment holding
        # a differing `sh` can no longer split probe from phase.
        witness_script = (
            "#!/bin/sh\n# %s: speaking install witness (fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "echo \"install ran on [$1] [$3]\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n")
        fix = self.fast_setup(env_extra={"FAKE_MAKE_RELEASE_RC": "1"})
        dev = fix["dev"]
        self.plant_shallow_wave_module(fix["dev"])
        witness = self.fresh_path("install-fd-sh-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_failed_build(fix)
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        sh_path = self.resolve_fd_sh(fix)
        self.assert_fd_limit_probe(fix, sh_path)
        proc = self.run_phase_fd_limited(
            fix, sh_path, "--evidence-only", str(evar))
        self.assertFalse(witness.exists(),
                         "the installer must never start on a failed "
                         "handoff")
        if not self.shell_redirects_under_fd_limit(fix, sh_path):
            # Redirection fails under this `sh` (ash lineage): the
            # phase fail-closes -- nonzero exit, installer never
            # launched (asserted above), NO manifest (nothing bound).
            self.assertNotEqual(
                proc.returncode, 0,
                "an ash-lineage sh fail-closes under fd exhaustion "
                "(nonzero exit, nothing banked); out=%s"
                % (proc.stdout + proc.stderr))
            self.assertFalse(
                (evar / "MANIFEST.txt").exists(),
                "an ash-lineage sh fail-closes under fd exhaustion "
                "(no manifest may exist); out=%s"
                % (proc.stdout + proc.stderr))
            return
        self.assertEqual(proc.returncode, 1,
                         proc.stdout + proc.stderr)
        # Manifest completion BEFORE the argv read (decision 46): a
        # shell dead in the fixed-fd open leaves neither a manifest
        # nor a call log, and the missing manifest is the signal.
        self.assertTrue((evar / "MANIFEST.txt").is_file(),
                        "the sh entry must complete the manifest under "
                        "fd exhaustion, not die in the fixed-fd open; "
                        "out=%s" % (proc.stdout + proc.stderr))
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        manifest = (evar / "MANIFEST.txt").read_text()
        rows = [line for line in manifest.splitlines()
                if line.startswith("test-release-install.sh ")]
        self.assertEqual(len(rows), 1,
                         "the manifest must carry the install row even "
                         "under fd exhaustion")
        line = rows[0]
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertIn("bundle build failed", line)
        self.assertRegex(line, r"log=[0-9a-f]{64}\b")
        primary = evar / "test-release-install.sh.log"
        self.assertTrue(primary.is_file(),
                        "the diagnostic binds the writable primary")
        diag = primary.read_bytes()
        self.assertTrue(len(diag) > 0)
        self.assertIn(b"bundle build/staging failed", diag)
        self.assertNotIn(b"install-argv", diag)
        self.assertNotIn(b"install ran", diag)
        want = hashlib.sha256(diag).hexdigest()
        self.assertIn("log=%s" % want, line)
        self.assertEqual(
            sorted(evar.glob("test-release-install.sh.log.diagnostic*")),
            [], "no fallback diagnostic when the primary is writable")
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)

    def test_install_fd_exhaustion_sh_dropped_ash_kept_bash(self):
        # Tier-2 round-10 condition T1-T2R9-1, PATH order 1: a
        # user-bindir-shaped PATH segment holds a mise-shim-like
        # python3 (dropped by the phase wrapper's filter) plus an
        # ash-lineage `sh`, while the kept `sh` is bash-lineage.
        # Pre-fix the redirection probe resolved `sh` on the
        # ORIGINAL PATH (the dropped ash) while the phase resolved
        # on the FILTERED PATH (the kept bash): probe False vs a
        # BLOCKED-producing phase -- the leg took the fail-closed
        # branch and failed on the existing manifest. The repair
        # resolves the ambient `sh` ONCE on the filtered PATH and
        # passes that single path to the limit probe, the
        # redirection probe, and the phase wrapper, so this leg
        # deterministically takes the FULL branch. The kept bash
        # `sh` is an explicit rig dir (not ambient), so the
        # disagreement shape is host-independent; the pins below
        # prove the rig is active (dropped vs kept) and
        # non-vacuous (the two sh's probe differently).
        ash_sh = None
        busybox = shutil.which("busybox")
        if busybox is not None:
            ash_sh = busybox
        else:
            dash = shutil.which("dash")
            if dash is not None:
                ash_sh = dash
        if ash_sh is None:
            print("filtered-path leg skipped: neither busybox nor dash "
                  "on PATH (nothing ash-lineage to rig with)")
            return
        bash = shutil.which("bash")
        self.assertIsNotNone(bash, "the rig needs an explicit bash sh")
        witness_script = (
            "#!/bin/sh\n# %s: speaking install witness (fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "echo \"install ran on [$1] [$3]\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n")
        fix = self.fast_setup(env_extra={"FAKE_MAKE_RELEASE_RC": "1"})
        dev = fix["dev"]
        self.plant_shallow_wave_module(fix["dev"])
        witness = self.fresh_path("install-fd-shfilt1-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_failed_build(fix)
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        # The rig: a dropped segment (mise-shim-like python3 +
        # ash-lineage sh) ahead of a kept segment (bash sh).
        rig = self.fresh_path("fd-sh-rig1")
        rig.mkdir()
        self.write_stub(
            rig / "mise",
            "#!/bin/sh\n# %s: fixture-only mise stand-in (its segment "
            "is dropped, so this never runs).\n"
            "exec /usr/bin/python3 \"$@\"\n" % STUB_SENTINEL)
        (rig / "python3").symlink_to(rig / "mise")
        (rig / "sh").symlink_to(ash_sh)
        kept = self.fresh_path("fd-sh-keptbash")
        kept.mkdir()
        (kept / "sh").symlink_to(bash)
        fix["env"]["PATH"] = os.pathsep.join(
            [str(rig), str(kept), fix["env"]["PATH"]])
        # Rig pins: the unfiltered PATH resolves the dropped ash
        # sh (what the pre-fix probe saw); the filtered PATH
        # drops the rig segment and keeps the bash dir; the two
        # sh's probe differently (the disagreement is real).
        self.assertEqual(
            shutil.which("sh", path=fix["env"]["PATH"]), str(rig / "sh"))
        filtered = self.fd_filtered_path(fix).split(os.pathsep)
        self.assertNotIn(str(rig), filtered)
        self.assertIn(str(kept), filtered)
        self.assertFalse(
            self.shell_redirects_under_fd_limit(fix, str(rig / "sh")),
            "the rig sh must be ash-lineage (probe False)")
        self.assertTrue(
            self.shell_redirects_under_fd_limit(fix, str(kept / "sh")),
            "the kept sh must be bash-lineage (probe True)")
        sh_path = self.resolve_fd_sh(fix)
        self.assertEqual(sh_path, str(kept / "sh"))
        self.assert_fd_limit_probe(fix, sh_path)
        proc = self.run_phase_fd_limited(
            fix, sh_path, "--evidence-only", str(evar))
        self.assertFalse(witness.exists(),
                         "the installer must never start on a failed "
                         "handoff")
        if not self.shell_redirects_under_fd_limit(fix, sh_path):
            # Redirection fails under this `sh` (ash lineage): the
            # phase fail-closes -- nonzero exit, installer never
            # launched (asserted above), NO manifest (nothing bound).
            self.assertNotEqual(
                proc.returncode, 0,
                "an ash-lineage sh fail-closes under fd exhaustion "
                "(nonzero exit, nothing banked); out=%s"
                % (proc.stdout + proc.stderr))
            self.assertFalse(
                (evar / "MANIFEST.txt").exists(),
                "an ash-lineage sh fail-closes under fd exhaustion "
                "(no manifest may exist); out=%s"
                % (proc.stdout + proc.stderr))
            return
        self.assertEqual(proc.returncode, 1,
                         proc.stdout + proc.stderr)
        # Manifest completion BEFORE the argv read (decision 46): a
        # shell dead in the fixed-fd open leaves neither a manifest
        # nor a call log, and the missing manifest is the signal.
        self.assertTrue((evar / "MANIFEST.txt").is_file(),
                        "the sh entry must complete the manifest under "
                        "fd exhaustion, not die in the fixed-fd open; "
                        "out=%s" % (proc.stdout + proc.stderr))
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        manifest = (evar / "MANIFEST.txt").read_text()
        rows = [line for line in manifest.splitlines()
                if line.startswith("test-release-install.sh ")]
        self.assertEqual(len(rows), 1,
                         "the manifest must carry the install row even "
                         "under fd exhaustion")
        line = rows[0]
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertIn("bundle build failed", line)
        self.assertRegex(line, r"log=[0-9a-f]{64}\b")
        primary = evar / "test-release-install.sh.log"
        self.assertTrue(primary.is_file(),
                        "the diagnostic binds the writable primary")
        diag = primary.read_bytes()
        self.assertTrue(len(diag) > 0)
        self.assertIn(b"bundle build/staging failed", diag)
        self.assertNotIn(b"install-argv", diag)
        self.assertNotIn(b"install ran", diag)
        want = hashlib.sha256(diag).hexdigest()
        self.assertIn("log=%s" % want, line)
        self.assertEqual(
            sorted(evar.glob("test-release-install.sh.log.diagnostic*")),
            [], "no fallback diagnostic when the primary is writable")
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)

    def test_install_fd_exhaustion_sh_dropped_bash_kept_ash(self):
        # Tier-2 round-10 condition T1-T2R9-1, PATH order 2 (the
        # reverse): a user-bindir-shaped PATH segment holds a
        # mise-shim-like python3 (dropped by the phase wrapper's
        # filter) plus a bash-lineage `sh`, while the kept `sh` is
        # ash-lineage. Pre-fix the redirection probe resolved `sh`
        # on the ORIGINAL PATH (the dropped bash) while the phase
        # resolved on the FILTERED PATH (the kept ash): probe True
        # vs a fail-closing phase (rc 2, no manifest) -- the leg
        # took the FULL branch and failed expecting rc 1 plus the
        # manifest. The repair resolves the ambient `sh` ONCE on
        # the filtered PATH and passes that single path to the
        # limit probe, the redirection probe, and the phase
        # wrapper, so this leg deterministically takes the
        # fail-closed branch. Both sh's are explicit rig dirs (not
        # ambient), so the disagreement shape is
        # host-independent; the pins below prove the rig is active
        # (dropped vs kept) and non-vacuous (the two sh's probe
        # differently).
        ash_sh = None
        busybox = shutil.which("busybox")
        if busybox is not None:
            ash_sh = busybox
        else:
            dash = shutil.which("dash")
            if dash is not None:
                ash_sh = dash
        if ash_sh is None:
            print("filtered-path leg skipped: neither busybox nor dash "
                  "on PATH (nothing ash-lineage to rig with)")
            return
        bash = shutil.which("bash")
        self.assertIsNotNone(bash, "the rig needs an explicit bash sh")
        witness_script = (
            "#!/bin/sh\n# %s: speaking install witness (fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "echo \"install ran on [$1] [$3]\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n")
        fix = self.fast_setup(env_extra={"FAKE_MAKE_RELEASE_RC": "1"})
        dev = fix["dev"]
        self.plant_shallow_wave_module(fix["dev"])
        witness = self.fresh_path("install-fd-shfilt2-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_failed_build(fix)
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        # The rig: a dropped segment (mise-shim-like python3 +
        # bash-lineage sh) ahead of a kept segment (ash sh).
        rig = self.fresh_path("fd-sh-rig2")
        rig.mkdir()
        self.write_stub(
            rig / "mise",
            "#!/bin/sh\n# %s: fixture-only mise stand-in (its segment "
            "is dropped, so this never runs).\n"
            "exec /usr/bin/python3 \"$@\"\n" % STUB_SENTINEL)
        (rig / "python3").symlink_to(rig / "mise")
        (rig / "sh").symlink_to(bash)
        kept = self.fresh_path("fd-sh-keptash")
        kept.mkdir()
        (kept / "sh").symlink_to(ash_sh)
        fix["env"]["PATH"] = os.pathsep.join(
            [str(rig), str(kept), fix["env"]["PATH"]])
        # Rig pins: the unfiltered PATH resolves the dropped bash
        # sh (what the pre-fix probe saw); the filtered PATH
        # drops the rig segment and keeps the ash dir; the two
        # sh's probe differently (the disagreement is real).
        self.assertEqual(
            shutil.which("sh", path=fix["env"]["PATH"]), str(rig / "sh"))
        filtered = self.fd_filtered_path(fix).split(os.pathsep)
        self.assertNotIn(str(rig), filtered)
        self.assertIn(str(kept), filtered)
        self.assertTrue(
            self.shell_redirects_under_fd_limit(fix, str(rig / "sh")),
            "the rig sh must be bash-lineage (probe True)")
        self.assertFalse(
            self.shell_redirects_under_fd_limit(fix, str(kept / "sh")),
            "the kept sh must be ash-lineage (probe False)")
        sh_path = self.resolve_fd_sh(fix)
        self.assertEqual(sh_path, str(kept / "sh"))
        self.assert_fd_limit_probe(fix, sh_path)
        proc = self.run_phase_fd_limited(
            fix, sh_path, "--evidence-only", str(evar))
        self.assertFalse(witness.exists(),
                         "the installer must never start on a failed "
                         "handoff")
        if not self.shell_redirects_under_fd_limit(fix, sh_path):
            # Redirection fails under this `sh` (ash lineage): the
            # phase fail-closes -- nonzero exit, installer never
            # launched (asserted above), NO manifest (nothing bound).
            self.assertNotEqual(
                proc.returncode, 0,
                "an ash-lineage sh fail-closes under fd exhaustion "
                "(nonzero exit, nothing banked); out=%s"
                % (proc.stdout + proc.stderr))
            self.assertFalse(
                (evar / "MANIFEST.txt").exists(),
                "an ash-lineage sh fail-closes under fd exhaustion "
                "(no manifest may exist); out=%s"
                % (proc.stdout + proc.stderr))
            return
        self.assertEqual(proc.returncode, 1,
                         proc.stdout + proc.stderr)
        # Manifest completion BEFORE the argv read (decision 46): a
        # shell dead in the fixed-fd open leaves neither a manifest
        # nor a call log, and the missing manifest is the signal.
        self.assertTrue((evar / "MANIFEST.txt").is_file(),
                        "the sh entry must complete the manifest under "
                        "fd exhaustion, not die in the fixed-fd open; "
                        "out=%s" % (proc.stdout + proc.stderr))
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        manifest = (evar / "MANIFEST.txt").read_text()
        rows = [line for line in manifest.splitlines()
                if line.startswith("test-release-install.sh ")]
        self.assertEqual(len(rows), 1,
                         "the manifest must carry the install row even "
                         "under fd exhaustion")
        line = rows[0]
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertIn("bundle build failed", line)
        self.assertRegex(line, r"log=[0-9a-f]{64}\b")
        primary = evar / "test-release-install.sh.log"
        self.assertTrue(primary.is_file(),
                        "the diagnostic binds the writable primary")
        diag = primary.read_bytes()
        self.assertTrue(len(diag) > 0)
        self.assertIn(b"bundle build/staging failed", diag)
        self.assertNotIn(b"install-argv", diag)
        self.assertNotIn(b"install ran", diag)
        want = hashlib.sha256(diag).hexdigest()
        self.assertIn("log=%s" % want, line)
        self.assertEqual(
            sorted(evar.glob("test-release-install.sh.log.diagnostic*")),
            [], "no fallback diagnostic when the primary is writable")
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)

    def test_install_fd_exhaustion_bash_records_blocked(self):
        # Tier-2 round-8 item 1 (bash half): same failed-build handoff
        # under inherited RLIMIT_NOFILE=9 via the REAL `bash` entry.
        # The old `if probe && exec 9>` guard refuses under bash (no
        # death), but EVERY diagnostic candidate fails the fixed-fd
        # open, so the entry finishes the manifest WITHOUT the install
        # row at all (loud no-row MISS) even though the directory
        # accepts ordinary writes -- violating the brief's "install
        # row BLOCKED via the RETAINED record_blocked shape +
        # independent evidence collection continues". Same repaired
        # shape and assertion set as the sh leg above: the scoped
        # redirection needs only a low fd, so the BLOCKED row binds
        # the primary diagnostic and the waves still PASS.
        witness_script = (
            "#!/bin/sh\n# %s: speaking install witness (fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "echo \"install ran on [$1] [$3]\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n")
        fix = self.fast_setup(env_extra={"FAKE_MAKE_RELEASE_RC": "1"})
        dev = fix["dev"]
        self.plant_shallow_wave_module(fix["dev"])
        witness = self.fresh_path("install-fd-bash-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_failed_build(fix)
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        self.assert_fd_limit_probe(fix, "bash")
        proc = self.run_phase_fd_limited(
            fix, "bash", "--evidence-only", str(evar))
        self.assertEqual(proc.returncode, 1,
                         proc.stdout + proc.stderr)
        self.assertFalse(witness.exists(),
                         "the installer must never start on a failed "
                         "handoff")
        self.assertTrue((evar / "MANIFEST.txt").is_file(),
                        "the bash entry must complete the manifest "
                        "under fd exhaustion; out=%s"
                        % (proc.stdout + proc.stderr))
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        manifest = (evar / "MANIFEST.txt").read_text()
        rows = [line for line in manifest.splitlines()
                if line.startswith("test-release-install.sh ")]
        self.assertEqual(len(rows), 1,
                         "the manifest must carry the install row even "
                         "under fd exhaustion")
        line = rows[0]
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertIn("bundle build failed", line)
        self.assertRegex(line, r"log=[0-9a-f]{64}\b")
        primary = evar / "test-release-install.sh.log"
        self.assertTrue(primary.is_file(),
                        "the diagnostic binds the writable primary")
        diag = primary.read_bytes()
        self.assertTrue(len(diag) > 0)
        self.assertIn(b"bundle build/staging failed", diag)
        self.assertNotIn(b"install-argv", diag)
        self.assertNotIn(b"install ran", diag)
        want = hashlib.sha256(diag).hexdigest()
        self.assertIn("log=%s" % want, line)
        self.assertEqual(
            sorted(evar.glob("test-release-install.sh.log.diagnostic*")),
            [], "no fallback diagnostic when the primary is writable")
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)

    def test_install_fd_exhaustion_ash_leaves_no_manifest(self):
        # Tier-2 round-9 fixture-portability condition, ash-lineage
        # half: the same failed-build handoff under inherited
        # RLIMIT_NOFILE=9 via an ash-lineage interpreter (busybox sh
        # where present, else dash where present; a loud note and
        # return where neither exists -- the ambient-`sh` leg still
        # covers the branch its own host takes). The leg branches
        # on the SAME behavioral probe as the `sh` leg, so it stays
        # correct whatever the interpreter does: working
        # redirection runs the FULL BLOCKED-row assertion set;
        # failing redirection asserts the fail-closed shape
        # (nonzero exit, installer never launched, NO manifest).
        # Interpreter choice is availability-only (ambient PATH,
        # resolved before the fixture runs); the probe outcome
        # alone selects the branch -- never the binary name.
        interp = None
        busybox = shutil.which("busybox")
        if busybox is not None:
            interp = [busybox, "sh"]
        else:
            dash = shutil.which("dash")
            if dash is not None:
                interp = [dash]
        if interp is None:
            print("ash leg skipped: neither busybox nor dash on "
                  "PATH (the ambient-sh leg covers its own host "
                  "branch)")
            return
        witness_script = (
            "#!/bin/sh\n# %s: speaking install witness (fixture only).\n"
            "echo \"install-argv: $*\" >> \"$T0_CALL_LOG\"\n"
            "echo \"install ran on [$1] [$3]\"\n"
            "find \"$1\" -type f | sort > \"%s\"\n"
            "exit 0\n")
        fix = self.fast_setup(env_extra={"FAKE_MAKE_RELEASE_RC": "1"})
        dev = fix["dev"]
        self.plant_shallow_wave_module(fix["dev"])
        witness = self.fresh_path("install-fd-ash-witness.txt")
        (dev / "scripts" / "test-release-install.sh").write_text(
            witness_script % (STUB_SENTINEL, witness))
        evar = self.emit_failed_build(fix)
        (evar / "MANIFEST.txt").unlink(missing_ok=True)
        self.assert_fd_limit_probe(fix, interp)
        proc = self.run_phase_fd_limited(
            fix, interp, "--evidence-only", str(evar))
        self.assertFalse(witness.exists(),
                         "the installer must never start on a failed "
                         "handoff")
        if not self.shell_redirects_under_fd_limit(fix, interp):
            # Redirection fails under this interpreter (the ash
            # behavior): the phase fail-closes -- nonzero exit,
            # installer never launched (asserted above), NO
            # manifest (nothing bound).
            self.assertNotEqual(
                proc.returncode, 0,
                "an ash-lineage interpreter fail-closes under fd "
                "exhaustion (nonzero exit, nothing banked); out=%s"
                % (proc.stdout + proc.stderr))
            self.assertFalse(
                (evar / "MANIFEST.txt").exists(),
                "an ash-lineage interpreter fail-closes under fd "
                "exhaustion (no manifest may exist); out=%s"
                % (proc.stdout + proc.stderr))
            return
        self.assertEqual(proc.returncode, 1,
                         proc.stdout + proc.stderr)
        # Manifest completion BEFORE the argv read (decision 46): a
        # shell dead in the fixed-fd open leaves neither a manifest
        # nor a call log, and the missing manifest is the signal.
        self.assertTrue((evar / "MANIFEST.txt").is_file(),
                        "the ash-lineage entry must complete the "
                        "manifest under fd exhaustion; out=%s"
                        % (proc.stdout + proc.stderr))
        argv = [line for line in fix["call_log"].read_text().splitlines()
               if line.startswith("install-argv: ")]
        self.assertEqual(argv, [])
        manifest = (evar / "MANIFEST.txt").read_text()
        rows = [line for line in manifest.splitlines()
                if line.startswith("test-release-install.sh ")]
        self.assertEqual(len(rows), 1,
                         "the manifest must carry the install row even "
                         "under fd exhaustion")
        line = rows[0]
        self.assertIn(" BLOCKED ", line)
        self.assertNotIn("treedigest=", line)
        self.assertNotIn("archivedigest=", line)
        self.assertIn("bundle build failed", line)
        self.assertRegex(line, r"log=[0-9a-f]{64}\b")
        primary = evar / "test-release-install.sh.log"
        self.assertTrue(primary.is_file(),
                        "the diagnostic binds the writable primary")
        diag = primary.read_bytes()
        self.assertTrue(len(diag) > 0)
        self.assertIn(b"bundle build/staging failed", diag)
        self.assertNotIn(b"install-argv", diag)
        self.assertNotIn(b"install ran", diag)
        want = hashlib.sha256(diag).hexdigest()
        self.assertIn("log=%s" % want, line)
        self.assertEqual(
            sorted(evar.glob("test-release-install.sh.log.diagnostic*")),
            [], "no fallback diagnostic when the primary is writable")
        self.assertIn("blocked: 1", manifest)
        self.assertIn("test-loader.sh PASS", manifest)

    def test_fast_lane_log_capture_uses_held_descriptors(self):
        # Tier-2 T1-R6-1(b) still open (round 7): the lane PRE-OPENED
        # and CLOSED its logs, then REOPENED them at launch, so a
        # fault between the cleanup and the launch open claimed
        # opened inputs for a never-started lane. The repair opens
        # once and hands the LIVE descriptor to the launch (stderr
        # duplicated, stdout via tee on /dev/fd, the raw line parsed
        # from the held descriptor): no pathname open happens at
        # launch time, so a launch-time pathname fault cannot stop
        # the consumer. Stderr leg: a tee shim plants a directory at
        # the stderr log at launch -> the lane still RUNS (dup is
        # pathname-independent) and PASSES with the legitimate
        # digests; the plant stands. Stdout leg: the same shim
        # plants at the stdout log -> tee still captures via the
        # held descriptor and the run PASSES (the raw line is
        # parsed from the held bytes, not the swapped pathname).
        # Read-only-dir leg: the destination dir loses write
        # permission inside the pre-launch window -> the late open
        # refuses with NO digest fields (this leg also passes
        # pre-repair: the old open-test caught it; it pins the
        # directed chmod mechanism, not the repair delta).
        evar = self.fresh_path("ev-held-stderr")
        evar.mkdir()
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RAW": "0"})
        errpath = evar / "fast-lane.stderr.log"
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        real_tee = shutil.which("tee")
        self.assertIsNotNone(real_tee)
        self.write_stub(
            bindir / "tee",
            "#!/bin/sh\n# %s: launch-time log planter (fixture only).\n"
            "rm -rf \"%s\"; mkdir -p \"%s\"\n"
            "exec \"%s\" \"$@\"\n"
            % (STUB_SENTINEL, errpath, errpath, real_tee))
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")
        lanes = [line for line in fix["call_log"].read_text().splitlines()
                 if line.startswith("lane-argv: ")]
        self.assertEqual(len(lanes), 1)
        self.assertTrue(errpath.is_dir(),
                        "the launch-time plant stands AND the lane ran")
        self.assertTrue((evar / "fast-lane.log").is_file())
        self.assertIn("pkcs11-check exit code: 0",
                      (evar / "fast-lane.log").read_text())
        self.assertIn("pkcs11-check exit code: 0", proc.stdout)
        # Stdout-log leg: the plant lands on the tee capture path.
        evar = self.fresh_path("ev-held-stdout")
        evar.mkdir()
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar),
            "FAKE_LANE_RAW": "0"})
        logpath = evar / "fast-lane.log"
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        self.write_stub(
            bindir / "tee",
            "#!/bin/sh\n# %s: launch-time log planter (fixture only).\n"
            "rm -rf \"%s\"; mkdir -p \"%s\"\n"
            "exec \"%s\" \"$@\"\n"
            % (STUB_SENTINEL, logpath, logpath, real_tee))
        proc = self.run_fast(fix)
        self.assert_fast_success(fix, proc, "0")
        lanes = [line for line in fix["call_log"].read_text().splitlines()
                 if line.startswith("lane-argv: ")]
        self.assertEqual(len(lanes), 1)
        self.assertTrue(logpath.is_dir(),
                        "the launch-time plant stands AND the lane ran")
        # The swapped pathname holds the plant (a mid-launch pathname
        # swap wins the path); the captured bytes reached the held
        # inode (proven by the PASS, which needs the raw line) and
        # the console copy is intact.
        self.assertIn("pkcs11-check exit code: 0", proc.stdout)
        # Read-only-dir leg: chmod lands inside the pre-launch window.
        evar = self.fresh_path("ev-held-rodir")
        evar.mkdir()
        fix = self.fast_setup(env_extra={
            "HASKOKI_EVIDENCE_DIR": str(evar)})
        stale = evar / "pkcs11-fast-results.json"
        stale.write_bytes(b"prior\n")
        marker = self.fresh_path("rodir-once")
        bindir = Path(fix["env"]["PATH"].split(os.pathsep)[0])
        real_rm = shutil.which("rm")
        self.assertIsNotNone(real_rm)
        self.write_stub(
            bindir / "rm",
            "#!/bin/sh\n# %s: read-only-dir fault (fixture only).\n"
            "\"%s\" \"$@\"\n_rc=$?\n"
            "# The fault lands in the pre-launch window: the removal of\n"
            "# the lane-binding check's own scratch (run-gates revalidates\n"
            "# the bundle immediately before the launch) flips the\n"
            "# evidence dir read-only, once.\n"
            "case \"$*\" in *.tree-manifest.lane-check*)\n"
            "  if [ ! -e \"%s\" ]; then : > \"%s\";"
            " chmod a-w \"%s\"; fi;;\n"
            "esac\nexit $_rc\n"
            % (STUB_SENTINEL, real_rm, marker, marker, evar))
        self.addCleanup(
            lambda: subprocess.run(["chmod", "u+w", str(evar)],
                                   capture_output=True))
        proc = self.run_fast(fix)
        self.assertNotEqual(proc.returncode, 0)
        calls = fix["call_log"].read_text()
        self.assertNotIn("lane-argv:", calls)
        self.assertNotIn("baseline-argv:", calls)
        self.assertTrue(marker.is_file(),
                        "the chmod fault landed in the owning window")
        rows = [line for line in proc.stdout.splitlines()
                if line.startswith("fast-lane FAIL lane-error ")]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertNotIn("tree=", row)
        self.assertNotIn("treedigest=", row)
        self.assertIn("detail=", row)
        hand = self.handoff_of(fix)
        self.assertEqual(hand["BUILD_STATUS"], "ok")
        self.assertNotIn(hand["TREE_DIGEST"], row)
        self.assertEqual(self.step_lines(proc.stdout),
                         ["fast-lane FAIL lane-error"])
        self.assertEqual(self.verdict_rows(proc.stdout), [])






# ---------------------------------------------------------------------------
# Stage-4 verifier worlds (manifest verifier + markers + admission fixtures)
# ---------------------------------------------------------------------------

PINNED_UV = Path.home() / ".cache/haskoki-test-mirrors/uv-pinned" \
    / "uv-0.12.23/uv"
UV_PIN_VERSION = "0.12.23"
LANE_SCRIPT = SCRIPTS / "ci-pkcs11-lane.sh"
VERIFY_UV_CACHE = SCRIPTS / "verify-uv-cache.py"
FX_CHECKER = SCRIPTS / "testdata/fx-checker"
PROBE_CHECKER = SCRIPTS / "testdata/probe-checker"
DECOY_REPORT = SCRIPTS / "testdata/doctor-decoy-report.md"
# Task-5 lane: form (frozen single line; the equality test pins it
# against the Task-3 grammar row in the module docstring verbatim).
FAST_MARKER = ("not (wycheproof or acvp or cctv or stress or fuzz "
               "or slow)")
FUZZ_MARKER = "fuzz and not stress"
KAT_MARKER = "not (stress or fuzz)"
# Closed env, invocation layer (EXACT wrapper->phase set; uv run adds
# its own deterministic vars on top -- pinned separately).
CLOSED_ENV_KEYS = ("PKCS11_CHECK_DIR", "HASKOKI_CONFIG", "PATH", "HOME",
                   "PKCS11_CHECK_DATA_DIR",
                   "PKCS11_CHECK_COUNTERS_FLUSH_K", "LANG", "LC_ALL",
                   "UV_PYTHON_DOWNLOADS", "UV_NO_CONFIG", "UV_CACHE_DIR",
                   "UV_PYTHON")
CLOSED_PATH = "/usr/bin:/bin"
# Pre-sync env (EXACT wrapper->uv set for selection + sync). The
# selection call itself carries no UV_PYTHON (chicken-and-egg: find
# computes it); sync carries the full six.
SELECTION_ENV_KEYS = ("PATH", "HOME", "UV_CACHE_DIR",
                      "UV_PYTHON_DOWNLOADS", "UV_NO_CONFIG")
PRESYNC_ENV_KEYS = ("PATH", "HOME", "UV_PYTHON", "UV_CACHE_DIR",
                    "UV_PYTHON_DOWNLOADS", "UV_NO_CONFIG")
# Deterministic uv-run additions over the closed table (values
# derived from recorded paths; pinned per run). (LC_CTYPE is NOT
# uv's: CPython's locale coercion adds it iff LC_ALL is absent --
# presync dumps carry it pinned, phase envs set LC_ALL so they do
# not; the wrapper passes exactly the frozen sets either way, as
# `env -i` with explicit vars proves.)
UV_ADDED_KEYS = ("VIRTUAL_ENV", "UV_RUN_RECURSION_DEPTH", "UV")


# Fake docker for handshake/mount legs (fixture only). Records argv
# to $FAKE_DOCKER_LOG; digests via FAKE_DOCKER_TAG_DIGEST (tag Id) +
# FAKE_DOCKER_IMAGE_DIGEST (created Image); `start`/`rm` succeed
# without side effects (legs assert argv + order, never inner bytes).
FAKE_DOCKER = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: fake docker (Task-5 handshake legs).
set -eu
log="${FAKE_DOCKER_LOG:?FAKE_DOCKER_LOG unset}"
printf 'docker %s\\n' "$*" >>"$log"
cmd="${1:-}"
case "$cmd" in
  inspect)
    if [ "${FAKE_DOCKER_INSPECT_FAIL:-0}" = "1" ]; then
      echo "fake-docker: inspect failed (no such image)" >&2
      exit 1
    fi
    case "$*" in
      *'{{.Id}}'*) echo "${FAKE_DOCKER_TAG_DIGEST:?tag digest unset}" ;;
      *'{{.Image}}'*)
        if [ "${FAKE_DOCKER_IMAGE_INSPECT_FAIL:-0}" = "1" ]; then
          echo "fake-docker: container inspect failed" >&2
          exit 1
        fi
        echo "${FAKE_DOCKER_IMAGE_DIGEST:?image digest unset}" ;;
      *) echo "fake-docker: want .Id/.Image inspect" >&2; exit 2 ;;
    esac
    ;;
  create)
    if [ "${FAKE_DOCKER_CREATE_FAIL:-0}" = "1" ]; then
      echo "fake-docker: create failed" >&2
      exit 1
    fi
    echo "${FAKE_DOCKER_CID:-fakecid0123456789abcdef}"
    ;;
  start) exit 0 ;;
  rm) exit 0 ;;
  run) exit "${FAKE_DOCKER_RUN_RC:-0}" ;;
  image)
    echo "${FAKE_DOCKER_TAG_DIGEST:?tag digest unset}"
    ;;
  *)
    echo "fake-docker: unsupported $cmd" >&2; exit 2 ;;
esac
"""

# uv shim for phase-env + argv legs (fixture only). Python (a shell
# shim would inject PWD/SHLVL/_ noise into the observed env).
# Self-contained: execs the sibling uv-real link (the pinned binary
# -- version assertions still hit real uv), dumps its env to
# $HOME/uv-env-<seq>.json, appends argv to $HOME/uv-argv.log. Needs
# no env of its own (the closed envs would scrub it).
UV_SHIM = """#!/usr/bin/python3
# HASKOKI-TASK0-FIXTURE-STUB: observing uv shim (Task-5 env legs).
import json, os, sys
home = os.environ["HOME"]
real = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "uv-real")
seq = 0
while os.path.exists(os.path.join(home, "uv-env-%d.json" % seq)):
    seq += 1
doc = {"argv": sys.argv[1:],
       "env": {k: os.environ[k] for k in sorted(os.environ)}}
with open(os.path.join(home, "uv-env-%d.json" % seq), "w",
          encoding="utf-8") as handle:
    json.dump(doc, handle, indent=1, sort_keys=True)
    handle.write("\\n")
with open(os.path.join(home, "uv-argv.log"), "a",
          encoding="utf-8") as handle:
    handle.write("uv %s\\n" % " ".join(sys.argv[1:]))
os.execv(real, [real] + sys.argv[1:])
"""


class FakeTlsUpstream:
    """Controlled upstream for the checker's fetch operations: a local
    HTTPS-proxy (CONNECT) that terminates TLS with a throwaway CA
    (handed to the client through SSL_CERT_FILE) and serves FIXED
    bytes for every request: a deterministic zip for `*.zip` archive
    URLs, `disabled` for everything else. Each request line is logged,
    so a run's requests are part of its observable output."""

    def __init__(self, workdir, disabled=b"# disabled tests fixture\n"):
        import io
        import socketserver
        import ssl
        import zipfile
        self.dir = Path(workdir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ca = self.dir / "ca.pem"
        self.ca_key = self.dir / "ca.key"
        self.log = self.dir / "requests.log"
        self.log.write_text("")
        self.disabled = disabled
        self.lock = threading.Lock()
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(self.ca_key), "-out", str(self.ca),
             "-subj", "/CN=t5-test-ca", "-days", "2",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
            check=True, capture_output=True)
        outer = self

        def zip_body(top):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                for name, data in (("testvectors/a.json", b'{"v":1}\n'),
                                   ("LICENSE", b"lic\n")):
                    zf.writestr(zipfile.ZipInfo(
                        "%s/%s" % (top, name), (2020, 1, 1, 0, 0, 0)),
                        data)
            return buf.getvalue()

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                line = self.rfile.readline().decode()
                if not line.startswith("CONNECT"):
                    return
                host = line.split()[1].split(":")[0]
                while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                    pass
                self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
                self.wfile.flush()
                cert, key = outer.leaf(host)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cert, key)
                conn = ctx.wrap_socket(self.request, server_side=True)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                path = data.split(b" ", 2)[1].decode()
                with outer.lock:
                    with open(outer.log, "a") as handle:
                        handle.write("%s%s\n" % (host, path))
                if path.endswith(".zip"):
                    body = zip_body(path.rsplit("/", 1)[1][:-4])
                else:
                    body = outer.disabled
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n"
                    b"Connection: close\r\n\r\n" % len(body) + body)
                conn.close()

        class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def leaf(self, host):
        with self.lock:
            cert = self.dir / ("%s.crt" % host)
            key = self.dir / ("%s.key" % host)
            if not cert.exists():
                csr = self.dir / ("%s.csr" % host)
                ext = self.dir / ("%s.ext" % host)
                ext.write_text("subjectAltName=DNS:%s\n" % host)
                subprocess.run(
                    ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                     "-keyout", str(key), "-out", str(csr),
                     "-subj", "/CN=%s" % host], check=True,
                    capture_output=True)
                subprocess.run(
                    ["openssl", "x509", "-req", "-in", str(csr),
                     "-CA", str(self.ca), "-CAkey", str(self.ca_key),
                     "-CAcreateserial", "-out", str(cert), "-days", "2",
                     "-extfile", str(ext)], check=True,
                    capture_output=True)
            return str(cert), str(key)

    def env(self):
        return {"HTTPS_PROXY": "http://127.0.0.1:%d" % self.port,
                "SSL_CERT_FILE": str(self.ca)}

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class HermeticLaneMixin(FixtureMixin):
    """Shared Task-5 builders: fixture checkers, hermetic worlds,
    provenance/selection readers, the comparison harness."""

    # sha256 of the pinned uv BINARY (the provisioned install, NOT
    # the ci.yml tarball hash: extraction changes the bytes). Detects
    # binary swaps; re-freeze deliberately on re-provisioning.
    PINNED_SHA = ("abdc39eab8b4ad341dca91f3823a23a343fae94bdb22eb"
                  "dd9e91694415206f2f")
    # sha256 of the uv release TARBALL (ci.yml UV_SHA): anchors the
    # wrapper's inner-container download, which fetches the tarball.
    TARBALL_SHA = ("9167d72b3319674b6303c4cbe071854bba13ebdf3d76b1a7"
                   "cbdc175471fb66d6")

    # -- prerequisites ------------------------------------------------
    def require_pinned_uv(self):
        self.assertTrue(PINNED_UV.is_file(),
                        "pinned uv missing: %s" % PINNED_UV)
        proc = subprocess.run([str(PINNED_UV), "--version"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.split()[1], UV_PIN_VERSION)
        digest = hashlib.sha256(
            PINNED_UV.read_bytes()).hexdigest()
        self.assertEqual(digest, self.PINNED_SHA)
        return str(PINNED_UV)


    @staticmethod
    def recorded_lane_results():
        cands = sorted((SCRIPTS / "testdata").glob("lane-results-*.json"))
        assert len(cands) == 1
        return cands[0]

    # -- fixture checkers ----------------------------------------------
    def install_fixture_checker(self, dest, kind="fx"):
        """Copy the committed fixture project + git-commit it (the
        wrapper validates .git + clean + HEAD). Returns (dir, head)."""
        src = FX_CHECKER if kind == "fx" else PROBE_CHECKER
        self.assertTrue((src / "uv.lock").is_file())
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(src, dest)
        self.git(dest, "init", "-q", "-b", "main", check=True)
        head = self.commit_all(dest, "fixture checker")
        return dest, head

    def lane_world(self, name="lane", checker_kind="fx",
                   container=False):
        """Direct-lane world: work tree (scripts + checker + bundle
        stub + config) + evidence dir + hermetic env."""
        work = self.fresh_path("work-%s" % name)
        (work / "scripts").mkdir(parents=True)
        for real in ("ci-pkcs11-lane.sh", "verify-uv-cache.py",
                     "ci-backend.toml"):
            target = work / "scripts" / real
            target.write_bytes((SCRIPTS / real).read_bytes())
            self.assertEqual(target.read_bytes(),
                             (SCRIPTS / real).read_bytes())
        checker, head = self.install_fixture_checker(
            work / "pkcs11-check", kind=checker_kind)
        art = (work / "dist-release" / "haskoki-0.0.0" / "lib")
        art.mkdir(parents=True)
        (art / "libhaskoki.so").write_bytes(b"fake bundle\n")
        ev = self.fresh_path("ev-%s" % name)
        ev.mkdir(parents=True)
        cache = self.fresh_path("cache-%s" % name)
        cache.mkdir(parents=True)
        home = self.fresh_path("home-%s" % name)
        home.mkdir(parents=True)
        env = dict(self.env_base)
        env.update({
            "HOME": str(home),
            "HASKOKI_LANE_HERMETIC": "1",
            "HASKOKI_LANE_CONTAINER": "1" if container else "0",
            "HASKOKI_UV_BIN": self.require_pinned_uv(),
            "HASKOKI_CHECKER_PIN": head,
            "HASKOKI_DOCKER_BIN": "docker",
            "HASKOKI_EVIDENCE_DIR": str(ev),
            "UV_CACHE_DIR": str(cache),
            "PKCS11_CHECK_DIR": str(checker),
        })
        env.pop("PKCS11_CHECK_DATA_DIR", None)
        env.pop("PKCS11_CHECK_EXTRA_ARGS", None)
        env.pop("PKCS11_CHECK_PIN", None)
        env.pop("PKCS11_CHECK_SO_PIN", None)
        return {"work": work, "ev": ev, "cache": cache,
                "checker": checker, "head": head,
                "artifact": art.parent,
                "results": ev / "pkcs11-fast-results.json",
                "env": env}

    def run_lane(self, world, lane="fast", env_extra=None,
                 results=None, timeout=600):
        env = dict(world["env"])
        env.update(env_extra or {})
        out = str(results or world["results"])
        return subprocess.run(
            ["bash", "scripts/ci-pkcs11-lane.sh", lane,
             str(world["artifact"]), out],
            cwd=str(world["work"]), env=env, capture_output=True,
            text=True, timeout=timeout)

    @staticmethod
    def lane_output(proc):
        return (proc.stdout or "") + (proc.stderr or "")

    def assert_lane_refused(self, proc, reason):
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("lane refused: %s" % reason,
                      self.lane_output(proc))

    def assert_lane_refused_with(self, proc, fragment):
        """Refusal whose reason carries a variable path/value: the
        frozen literal is a fragment of the single `lane refused:`
        line."""
        self.assertNotEqual(proc.returncode, 0)
        refusals = [line for line in self.lane_output(proc).splitlines()
                    if line.startswith("FAIL: lane refused: ")]
        self.assertEqual(len(refusals), 1, self.lane_output(proc))
        self.assertIn(fragment, refusals[0])

    def read_provenance(self, world, lane="fast"):
        path = world["ev"] / ("lane-provenance-%s.json" % lane)
        self.assertTrue(path.is_file(),
                        "provenance missing: %s" % path)
        return json.loads(path.read_text())

    def uv_shim_world(self, name, checker_kind="probe"):
        world = self.lane_world(name, checker_kind=checker_kind)
        shimdir = self.fresh_path("shim-%s" % name)
        shimdir.mkdir()
        shim = self.write_stub(shimdir / "uv", UV_SHIM)
        (shimdir / "uv-real").symlink_to(self.require_pinned_uv())
        world["env"]["HASKOKI_UV_BIN"] = str(shim)
        # These legs read the per-run HOME's uv logs AFTER the lane
        # exits; the lane now removes its run root (B-6) unless asked.
        world["env"]["HASKOKI_LANE_KEEP_RUNROOT"] = "1"
        world["shimdir"] = shimdir
        return world

    def uv_argv_lines(self, world):
        prov = self.read_provenance(world)
        log = Path(prov["eff"]["home"]) / "uv-argv.log"
        self.assertTrue(log.is_file())
        return log.read_text().splitlines()

    # -- lane: reader (shared with the Task-3 grammar) ------------------



class TestHermeticLane(HermeticLaneMixin, unittest.TestCase):
    """Stage-5 hermetic lane wrapper: closed env, uv provisioning,
    image-pair collection, provenance, selection preservation."""

    SCOPED_ARGV = ["python3", "scripts/test-gate-modes.py",
                   "TestHermeticLane", "TestUvCache"]

    # -- entry refusals -----------------------------------------------
    def test_extra_args_nonempty_fails_closed(self):
        for lane in ("fast", "fuzz"):
            world = self.lane_world("extra-%s" % lane)
            if lane == "fuzz":
                corpus = self.fresh_path("corpus-%s" % lane)
                (corpus / "wycheproof").mkdir(parents=True)
                world["env"]["PKCS11_CHECK_DATA_DIR"] = str(corpus)
            proc = self.run_lane(
                world, lane=lane,
                env_extra={"PKCS11_CHECK_EXTRA_ARGS": "--snapshot-warn"})
            self.assert_lane_refused(proc, "extra-args non-empty")

    def test_kat_extra_args_allowed(self):
        world = self.lane_world("kat-args")
        corpus = self.fresh_path("corpus-kat")
        (corpus / "wycheproof").mkdir(parents=True)
        world["env"]["PKCS11_CHECK_DATA_DIR"] = str(corpus)
        out = world["ev"] / "pkcs11-kat-results.json"
        proc = self.run_lane(
            world, lane="kat", results=out,
            env_extra={"PKCS11_CHECK_EXTRA_ARGS": "shard0 shard1"})
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = self.read_provenance(world, lane="kat")
        self.assertEqual(prov["eff"]["data_dir"], str(corpus))
        self.assertEqual(
            prov["args"],
            "sha256:" + hashlib.sha256(b"shard0 shard1").hexdigest())

    def test_extra_args_set_empty_ok(self):
        world = self.lane_world("extra-empty")
        proc = self.run_lane(
            world, env_extra={"PKCS11_CHECK_EXTRA_ARGS": ""})
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = self.read_provenance(world)
        self.assertEqual(prov["ctrl"]["extra_args"], "empty")
        self.assertEqual(prov["eff"]["extra_args"], "empty")
        self.assertEqual(prov["args"], "empty")

    def test_data_dir_set_at_entry_rejected(self):
        world = self.lane_world("datadir-set")
        proc = self.run_lane(
            world, env_extra={"PKCS11_CHECK_DATA_DIR": "/tmp"})
        self.assert_lane_refused(proc, "data-dir set at entry")

    def test_data_dir_set_empty_at_entry_rejected(self):
        world = self.lane_world("datadir-empty")
        proc = self.run_lane(
            world, env_extra={"PKCS11_CHECK_DATA_DIR": ""})
        self.assert_lane_refused(proc, "data-dir set at entry")

    def test_hsk_config_byte_drift_fails_closed(self):
        world = self.lane_world("cfgdrift")
        drifted = self.fresh_path("drifted.toml")
        drifted.write_text("# drifted\n")
        proc = self.run_lane(
            world, env_extra={"HASKOKI_CONFIG": str(drifted)})
        self.assert_lane_refused(proc, "hsk-config drift")
        # A byte-identical copy elsewhere still passes (bytes rule).
        twin = self.fresh_path("twin.toml")
        twin.write_bytes(
            (world["work"] / "scripts" / "ci-backend.toml")
            .read_bytes())
        proc = self.run_lane(
            world, env_extra={"HASKOKI_CONFIG": str(twin)})
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))

    def test_pins_recorded_and_deviation_fails_closed(self):
        world = self.lane_world("pins-ok")
        proc = self.run_lane(world)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = self.read_provenance(world)
        for layer in ("ctrl", "eff"):
            self.assertEqual(prov[layer]["pins"],
                             {"pin": "1234", "so_pin": "5678"})
        for var, val in (("PKCS11_CHECK_PIN", "9999"),
                         ("PKCS11_CHECK_SO_PIN", "0000")):
            deviant = self.lane_world("pins-bad-%s" % var)
            proc = self.run_lane(deviant, env_extra={var: val})
            self.assert_lane_refused(proc, "pin deviation")

    def test_dirty_checkout_refused(self):
        world = self.lane_world("dirty")
        (world["checker"] / "untracked.txt").write_text("dirty\n")
        proc = self.run_lane(world)
        self.assert_lane_refused(proc, "dirty checker")

    def test_wrong_sha_checkout_refused(self):
        world = self.lane_world("wrongsha")
        other = self.fresh_path("other")
        other.mkdir()
        self.git(other, "init", "-q", "-b", "main", check=True)
        (other / "x.txt").write_text("other\n")
        self.git(other, "add", "-A", check=True)
        foreign = self.commit_all(other, "foreign")
        self.assertNotEqual(foreign, world["head"])
        proc = self.run_lane(
            world, env_extra={"HASKOKI_CHECKER_PIN": foreign})
        self.assert_lane_refused(proc, "checker sha mismatch")

    def test_no_docker_refused(self):
        # Containerize REQUESTED without docker: refuse (cannot honor
        # the request). (An earlier form ran the HOST lane here and
        # asserted refusal -- but the CI fast job IS a hermetic lane
        # without docker and MUST proceed with img_local=pending (see
        # below); the unconditional lane-level refusal is CORRECTED
        # to the containerize request.)
        world = self.lane_world("nodocker", container=True)
        proc = self.run_lane(
            world, env_extra={"HASKOKI_DOCKER_BIN": "/nonexistent/dock"})
        self.assert_lane_refused(proc, "no-docker")



    def ci_shape_world(self, name):
        """The CI pkcs11-fast call shape (B-1): no docker daemon,
        bare `uv` reachable only on a PATH dir OUTSIDE /usr/bin:/bin
        (CI installs /usr/local/bin/uv), the uv cache dir ABSENT, a
        RELATIVE results path inside the work root, no evidence dir."""
        world = self.lane_world(name)
        uvdir = self.fresh_path("ci-uvdir-%s" % name)
        uvdir.mkdir()
        (uvdir / "uv").symlink_to(self.require_pinned_uv())
        env = world["env"]
        env.pop("HASKOKI_UV_BIN")
        env.pop("HASKOKI_EVIDENCE_DIR")
        env.pop("HASKOKI_LANE_CONTAINER")
        env["PATH"] = "%s%s%s" % (uvdir, os.pathsep, env["PATH"])
        env["HASKOKI_DOCKER_BIN"] = "/nonexistent/dock"
        shutil.rmtree(world["cache"])
        world["uvdir"] = uvdir
        return world

    def run_ci_shape(self, world):
        art = os.path.relpath(world["artifact"], world["work"])
        return subprocess.run(
            ["bash", "scripts/ci-pkcs11-lane.sh", "fast", art,
             "pkcs11-fast-results.json"],
            cwd=str(world["work"]), env=world["env"],
            capture_output=True, text=True, timeout=600)

    def test_ci_shape_closed_path_absent_cache_relative_results(self):
        world = self.ci_shape_world("ci-shape")
        self.assertFalse(world["cache"].exists())
        proc = self.run_ci_shape(world)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        # Absent cache provisioned by the lane (cold, honest).
        self.assertTrue(world["cache"].is_dir())
        prov = json.loads(
            (world["work"] / "lane-provenance-fast.json").read_text())
        # The bare name resolved ONCE to the absolute uv that was
        # version-asserted AND executed (env -i closed PATH has none).
        self.assertEqual(prov["ctrl"]["uv_bin"],
                         str(world["uvdir"] / "uv"))
        self.assertEqual(prov["uv"], UV_PIN_VERSION)
        self.assertEqual(prov["img_local"], "pending")

    def test_uv_cache_unset_and_uncreatable_refuse(self):
        world = self.lane_world("cache-unset")
        env = dict(world["env"])
        env.pop("UV_CACHE_DIR")
        proc = subprocess.run(
            ["bash", "scripts/ci-pkcs11-lane.sh", "fast",
             str(world["artifact"]), str(world["results"])],
            cwd=str(world["work"]), env=env, capture_output=True,
            text=True, timeout=600)
        self.assert_lane_refused(proc, "uv-cache unset")
        blocker = self.fresh_path("cache-blocker")
        blocker.write_text("a file, not a dir\n")
        proc = self.run_lane(
            world, env_extra={"UV_CACHE_DIR": str(blocker / "sub")})
        self.assert_lane_refused(proc, "uv-cache uncreatable")

    def test_uv_bare_name_asserted_binary_is_executed_binary(self):
        # B-4: with HASKOKI_UV_BIN unset the version assert and every
        # phase (select, sync, doctor, test) hit the SAME binary: a
        # logging shim FIRST on the caller PATH must see all of them
        # (host /usr/bin/uv is a different version on this class of
        # host and is what the closed PATH would have run).
        world = self.lane_world("uv-bare", checker_kind="probe")
        shimdir = self.fresh_path("shim-uv-bare")
        shimdir.mkdir()
        shim = self.write_stub(shimdir / "uv", UV_SHIM)
        (shimdir / "uv-real").symlink_to(self.require_pinned_uv())
        env = world["env"]
        env.pop("HASKOKI_UV_BIN")
        env["PATH"] = "%s%s%s" % (shimdir, os.pathsep, env["PATH"])
        env["HASKOKI_LANE_KEEP_RUNROOT"] = "1"
        proc = self.run_lane(world)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = self.read_provenance(world)
        self.assertEqual(prov["ctrl"]["uv_bin"], str(shim))
        lines = self.uv_argv_lines(world)
        heads = [line.split()[1] for line in lines]
        # (the version assert ran under the CALLER env: its log is in
        # the caller HOME; the phases log into the per-run HOME)
        caller = (Path(world["env"]["HOME"]) / "uv-argv.log"
                  ).read_text().splitlines()
        self.assertEqual(caller, ["uv --version"])
        self.assertEqual(heads.count("sync"), 1)
        self.assertEqual(heads.count("python"), 1)
        self.assertEqual(heads.count("run"), 2)

    def test_uv_version_mismatch_refused(self):
        # A-5/B-4: a uv that reports another version is refused (the
        # pin is the point of the uv pin), bare name and explicit path alike.
        world = self.lane_world("uv-wrong")
        wrongdir = self.fresh_path("wrong-uv")
        wrongdir.mkdir()
        wrong = self.write_stub(
            wrongdir / "uv",
            "#!/bin/sh\n# %s: wrong-version uv.\n"
            "echo 'uv 0.12.24 (fixture)'\n" % STUB_SENTINEL)
        proc = self.run_lane(
            world, env_extra={"HASKOKI_UV_BIN": str(wrong)})
        self.assert_lane_refused(proc, "uv version mismatch")
        self.assertIn("got 0.12.24", self.lane_output(proc))
        env = dict(world["env"])
        env.pop("HASKOKI_UV_BIN")
        env["PATH"] = "%s%s%s" % (wrongdir, os.pathsep, env["PATH"])
        proc = subprocess.run(
            ["bash", "scripts/ci-pkcs11-lane.sh", "fast",
             str(world["artifact"]), str(world["results"])],
            cwd=str(world["work"]), env=env, capture_output=True,
            text=True, timeout=600)
        self.assert_lane_refused(proc, "uv version mismatch")

    def shared_ev_world(self, name, ev):
        """A lane world (own checker/work/cache) whose evidence dir is
        the shared `ev`: models a rerun in a REUSED evidence dir
        (each lane run dirties its checker with a .venv, so reruns
        use a fresh checker)."""
        world = self.lane_world(name)
        world["env"]["HASKOKI_EVIDENCE_DIR"] = str(ev)
        world["env"]["HASKOKI_DOCKER_BIN"] = "/nonexistent/dock"
        world["ev"] = ev
        world["results"] = ev / "pkcs11-fast-results.json"
        return world

    def test_rerun_refusal_leaves_no_stale_lane_artifacts(self):
        # B-5 (W5 class): provenance + results from a passing run
        # must not survive a refused rerun in the same evidence dir
        # (a later reader would take the old `lane:` provenance).
        base = self.lane_world("stale-rerun")
        ev = base["ev"]
        world = self.shared_ev_world("stale-w1", ev)
        # CI-style host lane (no docker): writes provenance beside
        # the results.
        proc = self.run_lane(world)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = ev / "lane-provenance-fast.json"
        self.assertTrue(prov.is_file())
        # Fuzz provenance of the same evidence dir (no-over-fix
        # control: a FAST rerun leaves the other lane's record).
        fuzz = self.shared_ev_world("stale-fuzz", ev)
        corpus = self.fresh_path("stale-corpus")
        (corpus / "wycheproof").mkdir(parents=True)
        fuzz["env"]["PKCS11_CHECK_DATA_DIR"] = str(corpus)
        proc = self.run_lane(
            fuzz, lane="fuzz", results=ev / "pkcs11-fuzz-results.json")
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        fuzz_prov = ev / "lane-provenance-fuzz.json"
        self.assertTrue(fuzz_prov.is_file())
        # Rerun that REFUSES at entry (pin deviation): nothing of the
        # previous fast run may remain.
        again = self.shared_ev_world("stale-w2", ev)
        proc = self.run_lane(again,
                             env_extra={"PKCS11_CHECK_PIN": "9999"})
        self.assert_lane_refused(proc, "pin deviation")
        self.assertFalse(prov.exists(), "stale provenance survived")
        self.assertFalse(again["results"].exists(),
                         "stale results survived")
        self.assertTrue(fuzz_prov.is_file(),
                        "other lane's provenance was removed")
        # A refusal LATER in the flow (checker sha mismatch) too.
        third = self.shared_ev_world("stale-w3", ev)
        proc = self.run_lane(third)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        self.assertTrue(prov.is_file())
        fourth = self.shared_ev_world("stale-w4", ev)
        proc = self.run_lane(
            fourth, env_extra={"HASKOKI_CHECKER_PIN": "f" * 40})
        self.assert_lane_refused(proc, "checker sha mismatch")
        self.assertFalse(prov.exists())

    def test_legacy_rerun_clears_stale_lane_provenance(self):
        # A passing hermetic run, then a NON-hermetic rerun (flag
        # unset) in the same evidence dir: the legacy path must not
        # leave the hermetic run's provenance to be emitted as a
        # `lane:` row for a run that had none.
        world = self.lane_world("stale-legacy")
        world["env"]["HASKOKI_DOCKER_BIN"] = "/nonexistent/dock"
        proc = self.run_lane(world)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = world["ev"] / "lane-provenance-fast.json"
        self.assertTrue(prov.is_file())
        env = dict(world["env"])
        env.pop("HASKOKI_LANE_HERMETIC")
        proc = subprocess.run(
            ["bash", "scripts/ci-pkcs11-lane.sh", "fast",
             str(world["work"] / "no-such-artifact"),
             str(world["results"])],
            cwd=str(world["work"]), env=env, capture_output=True,
            text=True, timeout=600)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(prov.exists(),
                         "legacy rerun left stale provenance")

    def test_stale_artifacts_cleared_evidence_dir_distinct_from_results(self):
        # Class closure: EVERY artifact the lane owns (the
        # `lane-provenance-<lane>.json` row source) is removed from BOTH the results dir and the
        # evidence dir before the run can use or refuse -- on the
        # legacy, host and hermetic-refusal shapes -- with the
        # evidence dir DIFFERENT from the results dir (a clear that
        # only covers one of them survives). Controls: the other
        # lane's record and unrelated files stay.
        digest = "sha256:" + "ab" * 32
        shapes = (
            ("legacy", {"HASKOKI_LANE_HERMETIC": "0"}, False, False),
            ("host", {"HASKOKI_LANE_CONTAINER": "0"}, True, False),
            ("container", {}, True, True),
        )
        for label, extra, with_docker, container in shapes:
            with self.subTest(shape=label):
                if with_docker:
                    world = self.fake_docker_world(
                        "stale2-%s" % label, digest,
                        container=container)
                else:
                    world = self.lane_world("stale2-%s" % label)
                outdir = self.fresh_path("out-%s" % label)
                outdir.mkdir()
                results = outdir / "pkcs11-fast-results.json"
                planted = []
                for where in (world["ev"], outdir):
                    for name in ("lane-provenance-fast.json",):
                        (where / name).write_text("stale\n")
                        planted.append(where / name)
                    (where / "lane-provenance-fuzz.json").write_text(
                        "other lane\n")
                    (where / "keep.txt").write_text("keep\n")
                results.write_text("stale results\n")
                # Fails before any lane work (the bundle is missing /
                # the checker is unset): the clearing must already
                # have happened.
                world["env"].update(extra)
                proc = subprocess.run(
                    ["bash", "scripts/ci-pkcs11-lane.sh", "fast",
                     str(world["work"] / "no-such-artifact"),
                     str(results)],
                    cwd=str(world["work"]), env=world["env"],
                    capture_output=True, text=True, timeout=600)
                self.assertNotEqual(proc.returncode, 0,
                                    self.lane_output(proc))
                for path in planted:
                    self.assertFalse(path.exists(),
                                     "%s survived (%s)" % (path, label))
                # fix3 T2R1-7: the results destination is owned
                # before the first refusal on EVERY path, legacy
                # included.
                self.assertFalse(results.exists(), label)
                for where in (world["ev"], outdir):
                    self.assertEqual(
                        (where / "lane-provenance-fuzz.json").read_text(),
                        "other lane\n")
                    self.assertEqual(
                        (where / "keep.txt").read_text(), "keep\n")

    def test_trailing_slash_evidence_dir_container_lane(self):
        # fix2 B-3: `HASKOKI_EVIDENCE_DIR=<dir>/` (tab completion) must
        # not break the containerized lane: paths are compared by
        # identity (-ef), not by string. Real docker lane.
        world = self.lane_world("slash", container=True)
        world["env"]["HASKOKI_EVIDENCE_DIR"] = str(world["ev"]) + "/"
        proc = self.run_lane(world, timeout=1200)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        self.assertTrue(
            (world["ev"] / "lane-provenance-fast.json").is_file())

    def test_checker_through_symlinked_work_path_not_outside_work(self):
        # fix2 B-3 (class sibling): the work dir is `pwd -P`; a checker
        # named through a symlinked spelling of the SAME checkout is
        # inside it. Control: a checker genuinely outside the work
        # checkout is still refused.
        digest = "sha256:" + "ab" * 32
        world = self.fake_docker_world("symwork", digest)
        link = self.fresh_path("work-link")
        link.symlink_to(world["work"])
        world["env"]["PKCS11_CHECK_DIR"] = str(link / "pkcs11-check")
        proc = self.run_lane(world)
        self.assertNotIn("checker outside work checkout",
                         self.lane_output(proc))
        self.assertIn("lane refused: inner produced no results",
                      self.lane_output(proc))
        world = self.fake_docker_world("symout", digest)
        alt, althead = self.install_fixture_checker(
            self.fresh_path("sym-outside-checker"))
        world["env"]["PKCS11_CHECK_DIR"] = str(alt)
        world["env"]["HASKOKI_CHECKER_PIN"] = althead
        proc = self.run_lane(world)
        self.assert_lane_refused_with(proc, "checker outside work checkout")

    def test_run_gates_clears_lane_artifacts_before_any_refusal(self):
        # fix2 B-4: run-gates owns the lane's evidence-dir artifacts to
        # ABSENT at fast-step entry, so a refusal BEFORE the lane
        # launches (no-docker, invalid flag, ...) cannot leave a
        # previous run's `lane:` row source. Static order pin.
        text = (SCRIPTS / "run-gates.sh").read_text()
        body = text.split("run_fast_lane() {")[1]
        clear = body.index('rm -f "$_FAST_DIR/lane-provenance-fast.json"')
        self.assertLess(clear, body.index("detail='no-docker'"))
        self.assertLess(
            clear, body.index("detail='HASKOKI_LANE_HERMETIC must be"))
        self.assertLess(clear, body.index("own_fast_path"))

    def test_container_world_inspect_failure_reports_image_missing(self):
        # B-7: lane_refuse inside $(...) lost the exit; the observe
        # failure must surface as the frozen reason, before any
        # create.
        world = self.fake_docker_world(
            "imgmissing", "sha256:" + "ab" * 32)
        world["env"]["FAKE_DOCKER_INSPECT_FAIL"] = "1"
        proc = self.run_lane(world)
        self.assert_lane_refused(proc, "lane image missing")
        log = Path(world["docker_log"]).read_text()
        self.assertNotIn("docker create", log)

    def test_host_mode_records_no_container_identity(self):
        # B-9: HASKOKI_LANE_CONTAINER=0 with a docker daemon around:
        # the lane runs on the HOST, so it records no image digest
        # as if containerized.
        world = self.fake_docker_world(
            "hostmode", "sha256:" + "ab" * 32, container=False)
        proc = self.run_lane(world)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = self.read_provenance(world)
        self.assertEqual(prov["img_local"], "pending")
        self.assertEqual(prov["eff"]["img_local"], "pending")
        self.assertEqual(prov["mounts"], "none")
        log = world["docker_log"]
        self.assertFalse(log.exists() and log.read_text().strip(),
                         "host mode touched docker")

    def test_runroot_removed_on_every_exit_path(self):
        # B-6 (residue): the per-run scratch (home/cwd/data/uv-fetch;
        # uv-fetch alone held ~600MB) is removed after success AND
        # after a refusal past its creation; diagnostics may keep it.
        world = self.lane_world("runroot")
        proc = self.run_lane(world)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        self.assertEqual(sorted(world["ev"].glob("lane-run-*")), [])
        # Refusal AFTER the run root exists (doctor/test never reached:
        # a dirty... use a failing uv sync via bogus interpreter).
        broken = self.lane_world("runroot-refuse")
        (broken["checker"] / "uv.lock").write_text("not a lockfile\n")
        self.git(broken["checker"], "add", "-A", check=True)
        head = self.commit_all(broken["checker"], "break lock")
        proc = self.run_lane(
            broken, env_extra={"HASKOKI_CHECKER_PIN": head})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("lane refused", self.lane_output(proc))
        self.assertEqual(sorted(broken["ev"].glob("lane-run-*")), [])
        # No-over-fix control: the diagnostics knob keeps it.
        keep = self.lane_world("runroot-keep")
        proc = self.run_lane(
            keep, env_extra={"HASKOKI_LANE_KEEP_RUNROOT": "1"})
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        self.assertEqual(len(list(keep["ev"].glob("lane-run-*"))), 1)


    def test_lane_banner_distinguishes_mode(self):
        # The mode banner is the only place a run log shows whether a
        # hermetic run was ci-host, host or container (and that it was
        # hermetic at all, unlike a legacy run).
        world = self.lane_world("banner-cihost")
        proc = self.run_lane(world, env_extra={
            "HASKOKI_DOCKER_BIN": "/nonexistent/dock"})
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        self.assertIn("mode: hermetic (ci-host)", proc.stdout)
        host = self.fake_docker_world(
            "banner-host", "sha256:" + "ab" * 32, container=False)
        proc = self.run_lane(host)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        self.assertIn("mode: hermetic (host)", proc.stdout)
        guest = self.fake_docker_world("banner-container",
                                       "sha256:" + "ab" * 32)
        proc = self.run_lane(guest)
        self.assertIn("mode: hermetic (container)", proc.stdout)

    def test_only_run_gates_launches_the_lane(self):
        # A third script executing the lane locally fails this test.
        executors = set()
        for path in sorted((REPO / "scripts").glob("*.sh")):
            for line in path.read_text().splitlines():
                if line.strip().startswith("#"):
                    continue
                if re.search(r"bash\s+.*ci-pkcs11-lane\.sh\s", line):
                    executors.add(path.name)
        self.assertEqual(executors, {"run-gates.sh"})

    def test_lane_refusal_matrix_honest_inputs(self):
        # Refusal matrix -- one leg per lane_refuse reason
        # an honest operator/CI invocation can hit (49 reasons exist;
        # the rest are internal-consistency belts of the same script).
        def with_checker(world, maker):
            alt = self.fresh_path("alt-checker")
            maker(alt)
            return {"PKCS11_CHECK_DIR": str(alt)}

        def not_git(alt):
            alt.mkdir()

        def no_pyproject(alt):
            alt.mkdir()
            (alt / ".git").mkdir()

        def no_src(alt):
            alt.mkdir()
            (alt / ".git").mkdir()
            (alt / "pyproject.toml").write_text("[project]\n")

        cases = []
        cases.append(("checker-unset", "fast", "checker dir unset",
                      lambda w: {"PKCS11_CHECK_DIR": ""}))
        cases.append(("checker-missing", "fast", "checker dir missing",
                      lambda w: {"PKCS11_CHECK_DIR":
                                 str(w["work"] / "no-such-checker")}))
        cases.append(("not-git", "fast", "is not a git checkout",
                      lambda w: with_checker(w, not_git)))
        cases.append(("no-pyproject", "fast", "has no pyproject.toml",
                      lambda w: with_checker(w, no_pyproject)))
        cases.append(("no-src", "fast", "has no src/pkcs11_check",
                      lambda w: with_checker(w, no_src)))
        cases.append(("config-missing", "fast", "config missing",
                      lambda w: {"HASKOKI_CONFIG":
                                 str(w["work"] / "no-such.toml")}))
        cases.append(("uv-unavailable", "fast", "uv unavailable",
                      lambda w: {"HASKOKI_UV_BIN": "/nonexistent/uv"}))
        cases.append(("kat-no-data", "kat",
                      "kat lane needs PKCS11_CHECK_DATA_DIR",
                      lambda w: {}))
        cases.append(("kat-empty-corpus", "kat",
                      "kat lane needs fetched vectors",
                      lambda w: {"PKCS11_CHECK_DATA_DIR":
                                 str(self.fresh_path("empty-corpus"))}))
        cases.append(("fuzz-data-missing", "fuzz", "data dir missing",
                      lambda w: {"PKCS11_CHECK_DATA_DIR":
                                 str(w["work"] / "no-such-data")}))
        for label, lane, reason, mutate in cases:
            with self.subTest(case=label):
                world = self.lane_world("matrix-%s" % label)
                extra = mutate(world) or {}
                if label == "kat-empty-corpus":
                    Path(extra["PKCS11_CHECK_DATA_DIR"]).mkdir()
                results = world["ev"] / ("pkcs11-%s-results.json" % lane)
                proc = self.run_lane(world, lane=lane, env_extra=extra,
                                     results=results)
                self.assert_lane_refused_with(proc, reason)
                self.assertFalse(results.exists())
        # Config + checker-root belts that need a prepared world.
        world = self.lane_world("matrix-tracked")
        (world["work"] / "scripts" / "ci-backend.toml").unlink()
        twin = self.fresh_path("matrix-twin.toml")
        twin.write_text("# twin\n")
        proc = self.run_lane(world, env_extra={"HASKOKI_CONFIG": str(twin)})
        self.assert_lane_refused_with(proc, "tracked config missing")
        world = self.lane_world("matrix-reused")
        (world["checker"] / ".gitignore").write_text(".venv/\n")
        head = self.commit_all(world["checker"], "ignore venv")
        (world["checker"] / ".venv").mkdir()
        proc = self.run_lane(world, env_extra={
            "HASKOKI_CHECKER_PIN": head})
        self.assert_lane_refused(proc, "reused env")
        # Containerized-request refusals (fake docker: no real run).
        digest = "sha256:" + "ab" * 32
        world = self.fake_docker_world("matrix-kat-ci", digest)
        corpus = self.fresh_path("matrix-kat-corpus")
        (corpus / "wycheproof").mkdir(parents=True)
        world["env"]["PKCS11_CHECK_DATA_DIR"] = str(corpus)
        proc = self.run_lane(
            world, lane="kat",
            results=world["ev"] / "pkcs11-kat-results.json")
        self.assert_lane_refused(proc, "kat lane is CI-only")
        world = self.fake_docker_world("matrix-data-out", digest)
        outside = self.fresh_path("matrix-fuzz-corpus")
        (outside / "wycheproof").mkdir(parents=True)
        world["env"]["PKCS11_CHECK_DATA_DIR"] = str(outside)
        proc = self.run_lane(
            world, lane="fuzz",
            results=world["ev"] / "pkcs11-fuzz-results.json")
        self.assert_lane_refused(proc, "data outside work checkout")
        world = self.fake_docker_world("matrix-ck-out", digest)
        alt, althead = self.install_fixture_checker(
            self.fresh_path("matrix-outside-checker"))
        proc = self.run_lane(world, env_extra={
            "PKCS11_CHECK_DIR": str(alt),
            "HASKOKI_CHECKER_PIN": althead})
        self.assert_lane_refused(proc, "checker outside work checkout")
        for label, knob, reason in (
                ("create-fail", "FAKE_DOCKER_CREATE_FAIL",
                 "lane create failed"),
                ("inspect-fail", "FAKE_DOCKER_IMAGE_INSPECT_FAIL",
                 "lane inspect failed")):
            with self.subTest(case=label):
                world = self.fake_docker_world("matrix-%s" % label,
                                               digest)
                world["env"][knob] = "1"
                proc = self.run_lane(world)
                self.assert_lane_refused_with(proc, reason)
                if label == "inspect-fail":
                    self.assertIn("docker rm", Path(
                        world["docker_log"]).read_text())
        world = self.fake_docker_world("matrix-no-inner-out", digest)
        proc = self.run_lane(world)
        self.assert_lane_refused(proc, "inner produced no results")
        # Inner-contract belts (the outer hands these down).
        for label, drop, reason in (
                ("inner-no-digest", "HASKOKI_LANE_IMG_LOCAL",
                 "inner missing asserted image digest"),
                ("inner-no-mounts", "HASKOKI_LANE_MOUNTS",
                 "inner missing mount record")):
            with self.subTest(case=label):
                world = self.lane_world(label)
                env = {"HASKOKI_LANE_INNER": "1",
                       "HASKOKI_LANE_STAGE": "2",
                       "HASKOKI_LANE_IMG_LOCAL": digest,
                       "HASKOKI_LANE_MOUNTS": "x:y:rw",
                       "HASKOKI_LANE_REV": "e" * 40}
                env.pop(drop)
                proc = self.run_lane(world, env_extra=env)
                self.assert_lane_refused_with(proc, reason)



    def test_inner_prologue_packages_match_ci_base_step(self):
        # B-2 (static form of the real-bundle leg below): the
        # container prologue installs EXACTLY the packages the CI
        # Base-packages step installs (the bundle needs libgmp10,
        # libffi8, libnuma1 to dlopen).
        lane = LANE_SCRIPT.read_text()
        match = re.search(
            r"apt-get install -y --no-install-recommends ([^\\\n]+)",
            lane)
        self.assertIsNotNone(match)
        lane_pkgs = match.group(1).split()
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        fast = ci.split("  pkcs11-fast:")[1].split("  pkcs11-fuzz:")[0]
        base = fast.split("- name: Base packages + uv")[1].split(
            "- name:")[0]
        ci_match = re.search(
            r"apt-get install -y --no-install-recommends \\\n\s+([^\n]+)",
            base)
        self.assertIsNotNone(ci_match)
        self.assertEqual(sorted(lane_pkgs),
                         sorted(ci_match.group(1).split()))
        for pkg in ("libgmp10", "libffi8", "libnuma1"):
            self.assertIn(pkg, lane_pkgs)

    def test_real_bundle_resolves_with_prologue_packages(self):
        # B-2 real-bundle leg: in a pristine ubuntu:26.04 with ONLY
        # the prologue's package list installed, the REAL release
        # bundle's module has no unresolved shared-library
        # dependency (the lane's doctor loads exactly this module).
        ver = next(
            line.split()[1]
            for line in (REPO / "haskoki.cabal").read_text().splitlines()
            if line.startswith("version:"))
        bundle = REPO / "dist-release" / ("haskoki-%s" % ver)
        self.assertTrue(
            (bundle / "lib" / "libhaskoki.so").is_file(),
            "real-bundle leg needs the release bundle (run: "
            "scripts/make-release.sh) -- refusing, not skipping")
        match = re.search(
            r"apt-get install -y --no-install-recommends ([^\\\n]+)",
            LANE_SCRIPT.read_text())
        pkgs = match.group(1)
        script = (
            "set -e; apt-get update >/dev/null; "
            "DEBIAN_FRONTEND=noninteractive apt-get install -y "
            "--no-install-recommends %s >/dev/null; "
            "ldd /b/lib/libhaskoki.so | tee /tmp/ldd.txt; "
            "! grep -q 'not found' /tmp/ldd.txt" % pkgs)
        proc = subprocess.run(
            ["docker", "run", "--rm", "--user", "0:0",
             "-v", "%s:/b:ro" % bundle, "ubuntu:26.04", "bash", "-c",
             script], capture_output=True, text=True, timeout=900)
        self.assertEqual(proc.returncode, 0,
                         proc.stdout[-1500:] + proc.stderr[-1500:])

    # -- per-phase env --------------------------------------------------
    def test_actual_env_per_phase(self):
        world = self.uv_shim_world("perphase")
        proc = self.run_lane(world)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = self.read_provenance(world)
        home = Path(prov["eff"]["home"])
        # Sync + selection see EXACTLY the pre-sync set (shim dumps).
        sync_dumps = sorted(home.glob("uv-env-*.json"))
        self.assertGreaterEqual(len(sync_dumps), 2)
        by_argv = {}
        for dump in sync_dumps:
            doc = json.loads(dump.read_text())
            by_argv.setdefault(doc["argv"][0], []).append(doc)
        self.assertIn("sync", by_argv)
        self.assertIn("python", by_argv)
        for doc in by_argv["sync"]:
            self.assertEqual(sorted(doc["env"]),
                             sorted(set(PRESYNC_ENV_KEYS)
                                    | {"LC_CTYPE"}))
            self.assertEqual(doc["env"]["LC_CTYPE"], "C.UTF-8")
        for doc in by_argv["python"]:
            self.assertEqual(sorted(doc["env"]),
                             sorted(set(SELECTION_ENV_KEYS)
                                    | {"LC_CTYPE"}))
            self.assertEqual(doc["env"]["LC_CTYPE"], "C.UTF-8")
        self.assertEqual(by_argv["sync"][0]["env"]["PATH"], CLOSED_PATH)
        # Doctor + test launchers see EXACTLY the closed table.
        runs = [doc for doc in
                (json.loads(path.read_text())
                 for path in sync_dumps)
                if doc["argv"][:1] == ["run"]]
        self.assertEqual(len(runs), 2)
        for doc in runs:
            self.assertEqual(sorted(doc["env"]), sorted(CLOSED_ENV_KEYS))
            self.assertEqual(doc["env"]["PATH"], CLOSED_PATH)
            self.assertEqual(
                doc["env"]["PKCS11_CHECK_COUNTERS_FLUSH_K"], "100")
            self.assertEqual(doc["env"]["LANG"], "C.UTF-8")
            self.assertEqual(doc["env"]["LC_ALL"], "C.UTF-8")
            self.assertEqual(doc["env"]["UV_PYTHON_DOWNLOADS"], "never")
            self.assertEqual(doc["env"]["UV_NO_CONFIG"], "1")
        # The checker itself sees closed + deterministic uv additions.
        data = Path(prov["eff"]["data_dir"])
        for command in ("doctor", "test"):
            dump = json.loads(
                (data / ("probe-%s.json" % command)).read_text())
            seen = dump["env"]
            for key in CLOSED_ENV_KEYS:
                if key == "PATH":
                    continue
                self.assertEqual(seen[key], runs[0]["env"][key])
            self.assertEqual(
                seen["PATH"],
                "%s/bin:%s" % (prov["eff"]["venv"], CLOSED_PATH))
            self.assertEqual(seen["VIRTUAL_ENV"], prov["eff"]["venv"])
            self.assertEqual(seen["UV_RUN_RECURSION_DEPTH"], "1")
            # (UV is the exec'd binary's argv[0, canonicalized by
            # uv: the shim's uv-real link resolves to pinned uv.)
            self.assertEqual(seen["UV"], os.path.realpath(
                world["shimdir"] / "uv-real"))
            self.assertEqual(seen["UV"],
                             os.path.realpath(PINNED_UV))
            # (LC_ALL=C.UTF-8 is set, so no locale coercion here.)
            self.assertNotIn("LC_CTYPE", seen)
            self.assertEqual(sorted(seen),
                             sorted(set(CLOSED_ENV_KEYS)
                                    | set(UV_ADDED_KEYS)))
        # Doctor runs under the explicit empty DATA_DIR too (Step 6:
        # no ambient vector data for doctor either).
        doctor_dump = json.loads(
            (data / "probe-doctor.json").read_text())
        self.assertEqual(doctor_dump["env"]["PKCS11_CHECK_DATA_DIR"],
                         str(data))
        test_dump = json.loads(
            (data / "probe-test.json").read_text())
        self.assertEqual(doctor_dump["cwd"], prov["eff"]["cwd"])
        self.assertEqual(test_dump["cwd"], prov["eff"]["cwd"])
        self.assertEqual(sorted(os.listdir(data)),
                         ["probe-doctor.json", "probe-test.json"])
        self.assertNotIn("TMPDIR", doctor_dump["env"])

    def test_interpreter_selected_identically(self):
        world = self.lane_world("interp")
        proc = self.run_lane(world)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = self.read_provenance(world)
        env = {"PATH": CLOSED_PATH,
               "HOME": prov["eff"]["home"],
               "UV_CACHE_DIR": str(world["cache"]),
               "UV_PYTHON_DOWNLOADS": "never", "UV_NO_CONFIG": "1"}
        first = subprocess.run(
            [self.require_pinned_uv(), "python", "find"],
            capture_output=True, text=True, env=env)
        second = subprocess.run(
            [self.require_pinned_uv(), "python", "find"],
            capture_output=True, text=True, env=env)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.stdout.strip(), first.stdout.strip())
        self.assertEqual(prov["eff"]["interp"], first.stdout.strip())

    def test_shared_cache_path_recorded(self):
        world = self.lane_world("sharedcache")
        proc = self.run_lane(world)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = self.read_provenance(world)
        self.assertEqual(prov["eff"]["cache_dir"], str(world["cache"]))
        lock = (world["checker"] / "uv.lock").read_bytes()
        self.assertEqual(
            prov["lock"], hashlib.sha256(lock).hexdigest())
        self.assertEqual(prov["verifier"]["result"], "PASS")
        self.assertEqual(prov["uv"], UV_PIN_VERSION)

    def test_cache_content_lockfile_validated(self):
        # Wrapper-level: a trace-covered cached archive corrupted
        # before sync installs corrupted bytes (uv trusts cache) and
        # the post-sync verifier MUST fail the run.
        mirror = require_mirror_pin(
            "3d75c264569f195e2b90417dd8b792ffdac012a3")
        work = self.fresh_path("work-corrupt")
        (work / "scripts").mkdir(parents=True)
        for real in ("ci-pkcs11-lane.sh", "verify-uv-cache.py",
                     "ci-backend.toml"):
            (work / "scripts" / real).write_bytes(
                (SCRIPTS / real).read_bytes())
        checker = work / "pkcs11-check"
        proc = subprocess.run(
            ["git", "clone", "-q", str(mirror), str(checker)],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.git(checker, "checkout", "-q",
                 "3d75c264569f195e2b90417dd8b792ffdac012a3",
                 check=True)
        art = work / "dist-release" / "haskoki-0.0.0" / "lib"
        art.mkdir(parents=True)
        (art / "libhaskoki.so").write_bytes(b"fake bundle\n")
        ev = self.fresh_path("ev-corrupt")
        ev.mkdir()
        cache = self.fresh_path("cache-corrupt")
        cache.mkdir()
        uv = self.require_pinned_uv()
        prime = dict(self.env_base)
        prime.update({"UV_CACHE_DIR": str(cache),
                      "UV_PYTHON_DOWNLOADS": "never",
                      "UV_NO_CONFIG": "1"})
        find = subprocess.run(
            [uv, "python", "find"], capture_output=True, text=True,
            env={"PATH": CLOSED_PATH, "HOME": str(self.tmp),
                 "UV_CACHE_DIR": str(cache),
                 "UV_PYTHON_DOWNLOADS": "never",
                 "UV_NO_CONFIG": "1"})
        self.assertEqual(find.returncode, 0, find.stderr)
        proc = subprocess.run(
            [uv, "sync", "--project", str(checker), "--frozen",
             "--extra", "dev", "--python", find.stdout.strip()],
            capture_output=True, text=True, env=prime)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        shutil.rmtree(checker / ".venv")
        # Corrupt one extracted-cache member (same shape the trace
        # leg attributes to annotated-doc).
        hits = sorted((cache / "archive-v0").glob(
            "*/annotated_doc/__init__.py"))
        self.assertEqual(len(hits), 1)
        hits[0].write_text("X = \"CORRUPTED\"\n")
        env = dict(self.env_base)
        env.update({"HASKOKI_LANE_HERMETIC": "1",
                    "HASKOKI_LANE_CONTAINER": "0",
                    "HASKOKI_UV_BIN": uv,
                    "HASKOKI_CHECKER_PIN":
                        "3d75c264569f195e2b90417dd8b792ffdac012a3",
                    "HASKOKI_DOCKER_BIN": "docker",
                    "HASKOKI_EVIDENCE_DIR": str(ev),
                    "UV_CACHE_DIR": str(cache),
                    "PKCS11_CHECK_DIR": str(checker)})
        proc = subprocess.run(
            ["bash", "scripts/ci-pkcs11-lane.sh", "fast",
             str(art.parent),
             str(ev / "pkcs11-fast-results.json")],
            cwd=str(work), env=env, capture_output=True, text=True,
            timeout=600)
        self.assert_lane_refused(proc, "cache verify failed")

    # -- mounts + image collection --------------------------------------
    def fake_docker_world(self, name, tag_digest, image_digest=None,
                          container=True):
        world = self.lane_world(name, container=container)
        shimdir = self.fresh_path("dockershim-%s" % name)
        shimdir.mkdir()
        shim = self.write_stub(shimdir / "docker", FAKE_DOCKER)
        log = self.fresh_path("docker-%s.log" % name)
        world["env"]["HASKOKI_DOCKER_BIN"] = str(shim)
        world["env"]["FAKE_DOCKER_LOG"] = str(log)
        world["env"]["FAKE_DOCKER_TAG_DIGEST"] = tag_digest
        world["env"]["FAKE_DOCKER_IMAGE_DIGEST"] = (
            tag_digest if image_digest is None else image_digest)
        world["docker_log"] = log
        return world

    def test_mounts_source_dest_pairs_exact(self):
        digest = "sha256:" + "ab" * 32
        world = self.fake_docker_world("mounts", digest)
        # (The fake `start` produces no inner bytes, so the run fails
        # after launch; this leg pins argv + order, never the rc.)
        self.run_lane(world)
        lines = Path(world["docker_log"]).read_text().splitlines()
        creates = [line for line in lines
                   if line.startswith("docker create ")]
        self.assertEqual(len(creates), 1)
        create = creates[0]
        vols = re.findall(r"-v (\S+)", create)
        self.assertEqual(vols, [
            "%s:/hsk/work:rw" % world["work"],
            "%s:/hsk/out:rw" % world["ev"],
            "%s:/hsk/cache:rw" % world["cache"],
            "%s:/hsk/artifact:ro" % world["artifact"],
            "%s:/hsk/config/ci-backend.toml:ro"
            % (world["work"] / "scripts" / "ci-backend.toml")])
        self.assertIn(" ubuntu:26.04 ", create)
        self.assertTrue(
            create.endswith(
                " bash /hsk/work/scripts/ci-pkcs11-lane.sh fast "
                "/hsk/artifact /hsk/out/pkcs11-fast-results.json"),
            create)
        for flag in ("-e HASKOKI_LANE_INNER=1",
                     "-e HASKOKI_LANE_HERMETIC=1",
                     "-e HASKOKI_LANE_MOUNTS=",
                     "-e HASKOKI_LANE_IMG_LOCAL=%s" % digest):
            self.assertIn(flag, create)
        self.assertNotIn("HASKOKI_EVIDENCE_DIR", create)
        # CREATE/INSPECT/START order + trap rm even on failure.
        kinds = [line.split()[1] for line in lines]
        self.assertEqual(kinds[0], "inspect")
        self.assertIn("create", kinds)
        self.assertIn("start", kinds)
        self.assertLess(kinds.index("create"), kinds.index("start"))
        self.assertIn("rm", kinds)

    def test_tag_move_between_observe_and_launch(self):
        world = self.fake_docker_world(
            "tagmove", "sha256:" + "ab" * 32,
            image_digest="sha256:" + "cd" * 32)
        proc = self.run_lane(world)
        self.assert_lane_refused(proc, "image digest mismatch")
        log = Path(world["docker_log"]).read_text()
        self.assertIn("docker rm ", log)


        # (Trap-rm for the handshake container is pinned by the
        # fake-docker legs; a live leak check would race siblings.)


    def test_container_provenance_carries_controller_observations(self):
        # fix3 T2R1-9: the controller layer of a CONTAINERIZED lane's
        # provenance records what the OUTER lane observed (the caller's
        # PKCS11_CHECK_COUNTERS_FLUSH_K and the original pin source),
        # not the inner's recomputation (`unset` / always `env`). The
        # effective values stay the fixed 100 / the pin. Real docker;
        # supplied + unset controls.
        world = self.lane_world("ctrlobs-set", container=True)
        world["env"]["PKCS11_CHECK_COUNTERS_FLUSH_K"] = "100"
        world["env"].pop("HASKOKI_CHECKER_PIN")
        proc = self.run_lane(world, timeout=1200)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = self.read_provenance(world)
        self.assertEqual(prov["ctrl"]["flush_k_caller"], "100")
        self.assertEqual(prov["ctrl"]["pin_source"], "self")
        self.assertEqual(prov["eff"]["env"]["PKCS11_CHECK_COUNTERS_FLUSH_K"],
                         "100")
        world = self.lane_world("ctrlobs-unset", container=True)
        world["env"].pop("PKCS11_CHECK_COUNTERS_FLUSH_K", None)
        proc = self.run_lane(world, timeout=1200)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = self.read_provenance(world)
        self.assertEqual(prov["ctrl"]["flush_k_caller"], "unset")
        self.assertEqual(prov["ctrl"]["pin_source"], "env")
        self.assertEqual(prov["eff"]["env"]["PKCS11_CHECK_COUNTERS_FLUSH_K"],
                         "100")








    # -- call sites + signature + grammar -------------------------------

    def test_lane_call_signature_unchanged(self):
        # The run-gates fast-lane invocation is a frozen literal.
        text = (SCRIPTS / "run-gates.sh").read_text()
        self.assertIn(
            '    bash scripts/ci-pkcs11-lane.sh fast '
            '"$_FAST_TREE_ABS" "$_FAST_RESULTS" 2>&$_FAST_ERRFD | '
            "tee /dev/fd/$_FAST_LOGFD\n",
            text)
        lane = LANE_SCRIPT.read_text()
        self.assertIn(
            "usage: ci-pkcs11-lane.sh fast|kat|fuzz "
            "<artifact-dir> [results.json]",
            lane)






    def test_concurrent_lanes_share_one_cache(self):
        # fix3 T2R1-3 (qualification): two legitimate lane runs (own
        # checker environments, own evidence dirs) on ONE shared cache
        # at the same time both pass and both post-sync verifications
        # accept the shared cache.
        shared = self.fresh_path("shared-cache")
        shared.mkdir()
        worlds = []
        for tag in ("cc1", "cc2"):
            world = self.lane_world("conc-%s" % tag)
            world["env"]["UV_CACHE_DIR"] = str(shared)
            worlds.append(world)
        results = [None, None]

        def go(idx):
            results[idx] = self.run_lane(worlds[idx])

        threads = [threading.Thread(target=go, args=(i,))
                   for i in (0, 1)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        for idx, proc in enumerate(results):
            self.assertEqual(proc.returncode, 0, self.lane_output(proc))
            self.assertTrue(
                (worlds[idx]["ev"] / "lane-provenance-fast.json").is_file())
        self.assertNotEqual(worlds[0]["ev"], worlds[1]["ev"])






    # -- provenance end to end -------------------------------------------


    def test_real_lane_before_after_identical(self):
        # The parity legs on REAL lane outputs (HEAVY: two full fast
        # runs, ~20 min each -- stagger against sibling suites). Same
        # rev, same bundle, same checker clone; ONLY DATA_DIR differs:
        # SET to a missing path (old effective on the fast runner:
        # inherited, nonexistent -- the lane leaves set vars
        # untouched) vs UNSET (new: the lane mktemps an explicit
        # empty dir). Summary counts + per-unit count vectors (incl.
        # skips) + non-passing node-ids must match EXACTLY. The
        # unset run must ALSO reproduce the recorded summary (same
        # conditions as the Dec-11 capture): the current tree's real
        # lane still behaves like the fixture.
        checker = self.equivalent_env()
        ver = next(
            line.split()[1]
            for line in (REPO / "haskoki.cabal").read_text().splitlines()
            if line.startswith("version:"))
        bundle = REPO / "dist-release" / ("haskoki-%s" % ver)
        self.assertTrue(
            (bundle / "lib" / "libhaskoki.so").is_file(),
            "real-lane parity needs the release bundle (run: "
            "scripts/make-release.sh) -- refusing, not skipping")
        uvbindir = self.fresh_path("t3-uvbin")
        uvbindir.mkdir()
        (uvbindir / "uv").symlink_to(self.require_pinned_uv())

        def run_lane(tag, data_dir):
            venv = self.fresh_path("t3-venv-%s" % tag)
            out = self.fresh_path("t3-results-%s.json" % tag)
            env = dict(self.env_base)
            env.update({
                "PATH": "%s%s%s" % (
                    uvbindir, os.pathsep, env.get("PATH", "")),
                "PKCS11_CHECK_DIR": str(checker),
                "UV_PROJECT_ENVIRONMENT": str(venv),
                "UV_CACHE_DIR": str(checker.parent / "equiv-cache"),
                "UV_PYTHON_DOWNLOADS": "never",
                "UV_NO_CONFIG": "1"})
            if data_dir is None:
                env.pop("PKCS11_CHECK_DATA_DIR", None)
            else:
                env["PKCS11_CHECK_DATA_DIR"] = str(data_dir)
            proc = subprocess.run(
                ["bash", str(LANE_SCRIPT), "fast", str(bundle),
                 str(out)],
                capture_output=True, text=True, env=env, timeout=3600)
            self.assertEqual(proc.returncode, 0, proc.stdout[-2000:]
                             + proc.stderr[-2000:])
            self.assertIn("pkcs11-check exit code: 1", proc.stdout)
            return json.loads(out.read_text())

        missing = self.fresh_path("t3-no-such-data-dir")
        doc_before = run_lane("before", missing)
        doc_after = run_lane("after", None)

        def units_vector(doc):
            return sorted(
                (unit["target"], unit["status"], unit["returncode"],
                 tuple(sorted(unit["counts"].items())))
                for unit in doc["units"])

        def nonpassing(doc):
            return sorted(
                (entry["nodeid"], entry["outcome"])
                for unit in doc["units"]
                for entry in unit.get("tests", []))

        self.assertEqual(doc_before["summary"], doc_after["summary"])
        self.assertEqual(units_vector(doc_before),
                         units_vector(doc_after))
        self.assertTrue(nonpassing(doc_before))
        self.assertEqual(nonpassing(doc_before),
                         nonpassing(doc_after))
        # The unset run reproduces the recorded capture's summary
        # (same rev + same bundle + same empty-dir conditions).
        recorded = json.loads(
            self.recorded_lane_results().read_text())
        self.assertEqual(doc_after["summary"], recorded["summary"])
        # The lane wrote nothing tracked into the shared clone.
        status = self.git(checker, "status", "--porcelain",
                          check=True).stdout
        tracked = [line for line in status.splitlines()
                   if not line.startswith("??")]
        self.assertEqual(tracked, [])


    def test_container_lane_matches_host_lane(self):
        host = self.lane_world("equiv-host", container=False)
        proc = self.run_lane(host)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        guest = self.lane_world("equiv-guest", container=True)
        proc = self.run_lane(guest, timeout=1200)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        left = json.loads(host["results"].read_text())
        right = json.loads(guest["results"].read_text())
        # Plan contract: IDENTICAL results.json MODULO STAMP. The
        # envelope commit stamp differs by construction (separate
        # fixture clones at different SHAs): assert each stamp is
        # truthful, then compare modulo the stamp.
        self.assertEqual(left["provenance"]["framework"]["commit"],
                         host["head"])
        self.assertEqual(right["provenance"]["framework"]["commit"],
                         guest["head"])
        left["provenance"]["framework"]["commit"] = "STAMP"
        right["provenance"]["framework"]["commit"] = "STAMP"
        self.assertEqual(left, right)
        # B-6/A-4: the container run leaves NO root-owned residue the
        # invoker cannot remove (zero uid-0 / unreadable entries under
        # the test's private TMPDIR), and no per-run scratch.
        self.assertEqual(self.root_owned_residue(self.tmp), [])
        self.assertEqual(sorted(guest["ev"].glob("lane-run-*")), [])

    @staticmethod
    def root_owned_residue(top):
        """Entries under `top` owned by uid 0 or unreadable (the
        residue class a root container run leaves behind)."""
        if os.getuid() == 0:
            return []
        bad = []

        def onerror(err):
            bad.append("unreadable: %s" % err.filename)

        for dirpath, dirnames, filenames in os.walk(top, onerror=onerror):
            for name in dirnames + filenames:
                path = os.path.join(dirpath, name)
                try:
                    if os.lstat(path).st_uid == 0:
                        bad.append(path)
                except OSError:
                    bad.append("unreadable: %s" % path)
        return bad

    def test_fuzz_data_dir_reaches_lane(self):
        world = self.lane_world("fuzzplumb")
        corpus = self.fresh_path("corpus-plumb")
        (corpus / "wycheproof").mkdir(parents=True)
        (corpus / "hello.txt").write_text("vector\n")
        world["env"]["PKCS11_CHECK_DATA_DIR"] = str(corpus)
        out = world["ev"] / "pkcs11-fuzz-results.json"
        proc = self.run_lane(world, lane="fuzz", results=out)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        doc = json.loads(out.read_text())
        self.assertGreater(doc["summary"]["passed"], 5)
        prov = self.read_provenance(world, lane="fuzz")
        self.assertEqual(prov["eff"]["data_dir"], str(corpus))

    def test_fixture_lane_repeat_skip_vectors_identical(self):
        # Two real lane runs, same rev: summary counts + skip vectors
        # + nodeids-where-present match exactly (positive parity).
        docs = []
        for tag in ("rep-a", "rep-b"):
            world = self.lane_world(tag)
            proc = self.run_lane(world)
            self.assertEqual(proc.returncode, 0, self.lane_output(proc))
            docs.append(json.loads(world["results"].read_text()))
        self.assertEqual(docs[0]["summary"], docs[1]["summary"])
        for doc in docs:
            self.assertGreater(doc["summary"]["skipped"], 0)

        def skip_vector(doc):
            return sorted(
                (unit["target"], reason, count)
                for unit in doc["units"]
                for reason, count in
                unit.get("skip_reasons", {}).items())

        def nodeids(doc):
            return sorted(
                entry["nodeid"] for unit in doc["units"]
                for entry in unit.get("tests", []))

        self.assertTrue(skip_vector(docs[0]))
        self.assertTrue(nodeids(docs[0]))
        self.assertEqual(skip_vector(docs[0]), skip_vector(docs[1]))
        self.assertEqual(nodeids(docs[0]), nodeids(docs[1]))

    def test_doctor_decoy_report_present(self):
        self.assertTrue(DECOY_REPORT.is_file())
        text = DECOY_REPORT.read_text()
        for needle in ("CELL1", "CELL4", "identical",
                       "uniform controlled inputs", "UNVERIFIABLE"):
            self.assertIn(needle, text)

    # -- selection preservation (Step 5) ------------------------------------
    EQUIV_PIN = "3d75c264569f195e2b90417dd8b792ffdac012a3"
    _equiv_dir = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        import tempfile
        cls.tmp_class = Path(tempfile.mkdtemp(prefix="t5-equiv-"))
        cls.addClassCleanup(shutil.rmtree, cls.tmp_class,
                            ignore_errors=True)

    def lane_markers(self):
        text = LANE_SCRIPT.read_text()
        found = dict(re.findall(
            r"^    (fast|kat|fuzz)\) printf '%s' '([^']+)'",
            text, re.MULTILINE))
        self.assertEqual(found.get("fast"), FAST_MARKER)
        self.assertEqual(found.get("kat"), KAT_MARKER)
        self.assertEqual(found.get("fuzz"), FUZZ_MARKER)
        return found

    def equivalent_env(self):
        """Real checker @ pin, synced once per class (read-only use)."""
        cls = type(self)
        if cls._equiv_dir is not None:
            return cls._equiv_dir
        mirror = require_mirror_pin(self.EQUIV_PIN)
        dest = cls.tmp_class / "equiv-checker"
        proc = subprocess.run(
            ["git", "clone", "-q", str(mirror), str(dest)],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.git(dest, "checkout", "-q", self.EQUIV_PIN, check=True)
        uv = self.require_pinned_uv()
        cache = cls.tmp_class / "equiv-cache"
        cache.mkdir()
        env = dict(self.env_base)
        env.update({"UV_CACHE_DIR": str(cache),
                    "UV_PYTHON_DOWNLOADS": "never",
                    "UV_NO_CONFIG": "1"})
        find = subprocess.run(
            [uv, "python", "find"], capture_output=True, text=True,
            env={"PATH": CLOSED_PATH, "HOME": str(cls.tmp_class),
                 "UV_CACHE_DIR": str(cache),
                 "UV_PYTHON_DOWNLOADS": "never",
                 "UV_NO_CONFIG": "1"})
        self.assertEqual(find.returncode, 0, find.stderr)
        proc = subprocess.run(
            [uv, "sync", "--project", str(dest), "--frozen",
             "--extra", "dev", "--python", find.stdout.strip()],
            capture_output=True, text=True, env=env, timeout=600)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        cls._equiv_dir = dest
        return dest

    def equivalent_module(self):
        """The dist-release bundle .so: the ONLY loadable module in
        the tree (the dist-newstyle .so carries unresolved inplace
        deps and cannot dlopen -- probed via `info`) and EXACTLY the
        module the recorded run used (recorded capture provenance).
        Gitignored build product: absent without a release build, so
        fail LOUD (never skip -- the binding below must not pass
        vacuously)."""
        ver = next(
            line.split()[1]
            for line in (REPO / "haskoki.cabal").read_text().splitlines()
            if line.startswith("version:"))
        module = (REPO / "dist-release" / ("haskoki-%s" % ver)
                  / "lib" / "libhaskoki.so")
        self.assertTrue(
            module.is_file(),
            "equivalent needs the release bundle module %s (run: "
            "scripts/make-release.sh) -- refusing, not skipping"
            % module)
        return module

    _equiv_memo = None

    def equivalent_collect(self, marker, targets, data_dir, memo=True):
        """Enumerate via pytest's `--collect-only` (the plan's method:
        the ONLY per-ID surface), module-backed through the checker's
        `--p11-module` option so the mechanism-driven variants are
        included (without the module: the static 3283, not the lane's
        12253).

        targets: () = whole tree (no TARGETS args); else scoped
        paths. data_dir: a path = var SET to it (a MISSING path is
        allowed: the old effective value). None (unset) is REFUSED:
        unset is not a lane behavior on either side (neither the old
        lane nor the wrapper runs the checker with the var unset;
        unset triggers ambient vector discovery and collects a
        DIFFERENT set -- probed +747), so collecting under it would
        prove nothing about the edit. Returns {ids, count, marker,
        interpreter, pytest, by_file}.
        """
        if data_dir is None:
            raise AssertionError(
                "equivalent_collect refuses data_dir=None: unset is "
                "not a lane behavior (ambient discovery); pass the "
                "missing path (old) or a fresh empty dir (new)")
        key = (marker, tuple(str(t) for t in targets),
               "missing" if not Path(data_dir).exists() else "empty")
        cls = type(self)
        if cls._equiv_memo is None:
            cls._equiv_memo = {}
        if memo and key in cls._equiv_memo:
            return cls._equiv_memo[key]
        if key[2] == "empty":
            self.assertEqual(list(Path(data_dir).iterdir()), [],
                             "memo key 'empty' needs an EMPTY dir")
        checker = self.equivalent_env()
        module = self.equivalent_module()
        venv_bin = checker / ".venv" / "bin"
        env = dict(self.env_base)
        env.update({"UV_CACHE_DIR": str(checker.parent / "equiv-cache"),
                    "UV_PYTHON_DOWNLOADS": "never",
                    "UV_NO_CONFIG": "1",
                    "PKCS11_CHECK_DATA_DIR": str(data_dir)})
        # Ambient pytest selection inputs would perturb the binding
        # (which must match an independent Dec-11 run): scrub them.
        for var in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONPATH",
                    "PYTHONSTARTUP"):
            env.pop(var, None)
        # The plan's method, LITERALLY: pytest's documented
        # `--collect-only` CLI (one node-id per line under `-qq`), run
        # by the checker environment's own pytest, scoped to the
        # checker's test-case tree (a bare run would also collect the
        # checker's OWN unit tests under tests/), with the module under
        # test handed to the checker's pytest plugin (`--p11-module`:
        # mechanism-driven variants only exist once the module is
        # known -- without it the set is the static 3283, not the
        # lane's 12253).
        scope = ([str(t) for t in targets] if targets
                 else ["src/pkcs11_check/testcases"])
        proc = subprocess.run(
            [str(venv_bin / "python"), "-m", "pytest",
             "--collect-only", "-qq", "-p", "no:cacheprovider",
             "-m", marker, "--p11-module", str(module), *scope],
            cwd=str(checker), env=env, capture_output=True,
            text=True, timeout=900)
        self.assertEqual(
            proc.returncode, 0,
            "marker=%r targets=%d\n%s%s" % (
                marker, len(targets), proc.stdout[-1500:],
                proc.stderr[-1500:]))
        ids = [line.strip() for line in proc.stdout.splitlines()
               if "::" in line and not line.startswith(" ")]
        self.assertEqual(len(ids), len(set(ids)), "duplicate node-ids")
        # pytest's own summary line cross-checks stdout truncation.
        matched = re.search(r"(\d+)(?:/\d+)? tests? collected",
                            proc.stdout)
        self.assertIsNotNone(
            matched, proc.stdout[-2000:] or "(empty stdout)")
        self.assertEqual(int(matched.group(1)), len(ids))
        interp = subprocess.run(
            [str(venv_bin / "python"), "--version"],
            capture_output=True, text=True, env=env)
        pytest_ver = subprocess.run(
            [str(venv_bin / "python"), "-m", "pytest", "--version"],
            capture_output=True, text=True, env=env)
        result = {
            "ids": set(ids), "count": len(ids), "marker": marker,
            "interpreter": interp.stdout.strip(),
            "pytest": pytest_ver.stdout.strip().splitlines()[0],
            "by_file": self.collected_by_target(ids),
            "skip_vector": None}
        if memo:
            cls._equiv_memo[key] = result
        return result

    def collected_by_target(self, ids):
        """Per-file counts keyed like the baselines' collected_by_target
        (testcases/... -- the src/pkcs11_check/ prefix stripped)."""
        out = {}
        for nodeid in ids:
            path = nodeid.split("::", 1)[0]
            self.assertTrue(
                path.startswith("src/pkcs11_check/"), nodeid)
            key = path[len("src/pkcs11_check/"):]
            out[key] = out.get(key, 0) + 1
        return out

    def recorded_unit_files(self):
        doc = json.loads(self.recorded_lane_results().read_text())
        files = set()
        for unit in doc["units"]:
            target = unit["target"]
            idx = target.find("src/pkcs11_check/")
            self.assertNotEqual(idx, -1, target)
            files.add(target[idx:])
        self.assertEqual(len(files), 230)
        checker = self.equivalent_env()
        for rel in files:
            self.assertTrue((checker / rel).is_file(), rel)
        return sorted(files)

    @staticmethod
    def compare_selections(before, after):
        """(ok, report): the selection-comparison harness."""
        report = {"checks": []}

        def check(name, good, detail=""):
            report["checks"].append(
                {"name": name, "ok": bool(good), "detail": detail})
            return bool(good)

        ok = True
        ok &= check("markers",
                    before["marker"] == after["marker"],
                    "%r vs %r" % (before["marker"], after["marker"]))
        ok &= check("interpreter",
                    before["interpreter"] == after["interpreter"])
        ok &= check("pytest", before["pytest"] == after["pytest"])
        if before["ids"] is None or after["ids"] is None:
            ok &= check("ids-present", False, "missing ids")
            report["verdict"] = "reject: missing ids"
            return False, report
        if before["count"] is None or after["count"] is None:
            ok &= check("ids-complete", False, "incomplete ids")
            report["verdict"] = "reject: incomplete ids"
            return False, report
        ok &= check("ids-present", True)
        ok &= check("ids-complete", True)
        same_count = before["count"] == after["count"]
        same_set = before["ids"] == after["ids"]
        ok &= check("counts", same_count,
                    "%s vs %s" % (before["count"], after["count"]))
        missing = sorted(before["ids"] - after["ids"])
        added = sorted(after["ids"] - before["ids"])
        ok &= check("id-set", same_set,
                    "missing=%d added=%d" % (len(missing), len(added)))
        report["missing"] = missing[:10]
        report["added"] = added[:10]
        before_vec = before.get("skip_vector")
        after_vec = after.get("skip_vector")
        if before_vec is None or after_vec is None:
            report["skip_vector"] = "unobserved"
        else:
            ok &= check("skip-vector", before_vec == after_vec)
            report["skip_vector"] = "compared"
        report["verdict"] = "match" if ok else "selection-changed"
        return ok, report

    def test_equivalent_matches_real_selection(self):
        markers = self.lane_markers()
        recorded = json.loads(
            self.recorded_lane_results().read_text())
        checker = self.equivalent_env()
        head = self.git(checker, "rev-parse", "HEAD",
                        check=True).stdout.strip()
        self.assertEqual(head, self.EQUIV_PIN)
        missing_dir = self.fresh_path("no-such-data-dir")
        empty_dir = self.fresh_path("empty-data-dir")
        empty_dir.mkdir()
        # FAST before/after: var SET to the missing dir (old effective
        # on the fast runner: inherited, nonexistent) vs var SET to a
        # fresh EMPTY dir (new: explicit-empty). Whole-tree
        # enumeration (no TARGETS): a selection change in ANY file --
        # lane-run or not -- fails the leg.
        before = self.equivalent_collect(markers["fast"], (),
                                         missing_dir)
        after = self.equivalent_collect(markers["fast"], (),
                                        empty_dir)
        ok, report = self.compare_selections(before, after)
        self.assertTrue(ok, json.dumps(report, indent=1))
        # Binding to the REAL lane (same rev above; same runtime;
        # counts == the real summary; per-file vector == baseline).
        self.assertEqual(before["interpreter"], after["interpreter"])
        self.assertEqual(before["pytest"], after["pytest"])
        lock = tomllib.loads(
            (checker / "uv.lock").read_bytes().decode("utf-8"))
        lock_pytest = next(
            entry["version"] for entry in lock["package"]
            if entry["name"] == "pytest")
        self.assertEqual(before["pytest"], "pytest %s" % lock_pytest)
        self.assertEqual(recorded["summary"]["total"], 12253)
        self.assertEqual(before["count"],
                         recorded["summary"]["total"])
        fast_base = json.loads(
            (REPO / "spec" / "pkcs11-check"
             / ("baseline-fast-%s-openssl-memory.json" % self.EQUIV_PIN))
            .read_text())
        self.assertEqual(fast_base["summary"]["total"], 12253)
        self.assertEqual(before["count"],
                         fast_base["summary"]["total"])
        self.assertEqual(before["by_file"],
                         fast_base["collected_by_target"])
        # The recorded non-passing IDs (the lane's only per-ID
        # surface) sit inside the equivalent set.
        recorded_ids = {
            entry["nodeid"] for unit in recorded["units"]
            for entry in unit.get("tests", [])}
        self.assertEqual(len(recorded_ids), 655)
        self.assertLessEqual(recorded_ids, before["ids"])
        # FUZZ: the edit restores the EXACT effective DATA_DIR value,
        # so before/after inputs are identical -- and selection is in
        # fact identical under EVERY set state. Bound to the fuzz
        # baseline (14 passes; the retained fuzz REPORT lacks any
        # per-ID surface, so the baseline is the binding surface).
        fuzz_base = json.loads(
            (REPO / "spec" / "pkcs11-check"
             / ("baseline-fuzz-%s-openssl-memory.json" % self.EQUIV_PIN))
            .read_text())
        self.assertEqual(fuzz_base["summary"]["total"], 14)
        fuzz_missing = self.equivalent_collect(
            markers["fuzz"], (), missing_dir)
        fuzz_empty = self.equivalent_collect(
            markers["fuzz"], (), empty_dir)
        ok, report = self.compare_selections(fuzz_missing, fuzz_empty)
        self.assertTrue(ok, json.dumps(report, indent=1))
        self.assertEqual(fuzz_missing["count"], 14)
        self.assertEqual(fuzz_missing["count"],
                         fuzz_base["summary"]["total"])
        self.assertEqual(fuzz_missing["by_file"],
                         fuzz_base["collected_by_target"])
        # Determinism: the same state twice, unmemoized (separate
        # checker processes), enumerates the identical set.
        fuzz_again = self.equivalent_collect(
            markers["fuzz"], (), missing_dir, memo=False)
        self.assertEqual(fuzz_again["ids"], fuzz_missing["ids"])

    def test_real_fuzz_lanes_bound_to_equivalent_enumeration(self):
        # fix3 T2R1-5: BOTH real fuzz invocation shapes run through the
        # real lane (legacy path, as the CI fuzz job does) on the SAME
        # rev, interpreter, pytest and bundle: PKCS11_CHECK_DATA_DIR
        # SET to a missing path (the old effective state before the
        # corpus exists) and SET to an existing empty dir (the restored
        # job-level value once the data dir exists). Each real summary
        # is bound to the pytest `--collect-only` enumeration taken
        # under the SAME data-dir state (count == summary total,
        # per-file counts == the units' counts, same interpreter and
        # pytest); the two real runs must agree EXACTLY (summary and
        # per-unit vectors) and match the fuzz baseline.
        markers = self.lane_markers()
        checker = self.equivalent_env()
        ver = next(
            line.split()[1]
            for line in (REPO / "haskoki.cabal").read_text().splitlines()
            if line.startswith("version:"))
        bundle = REPO / "dist-release" / ("haskoki-%s" % ver)
        self.assertTrue(
            (bundle / "lib" / "libhaskoki.so").is_file(),
            "real-fuzz parity needs the release bundle (run: "
            "scripts/make-release.sh) -- refusing, not skipping")
        uvbindir = self.fresh_path("fz-uvbin")
        uvbindir.mkdir()
        (uvbindir / "uv").symlink_to(self.require_pinned_uv())
        missing = self.fresh_path("fz-no-such-data-dir")
        empty = self.fresh_path("fz-empty-data-dir")
        empty.mkdir()

        def run_lane(tag, data_dir):
            venv = self.fresh_path("fz-venv-%s" % tag)
            out = self.fresh_path("fz-results-%s.json" % tag)
            env = dict(self.env_base)
            env.update({
                "PATH": "%s%s%s" % (
                    uvbindir, os.pathsep, env.get("PATH", "")),
                "PKCS11_CHECK_DIR": str(checker),
                "UV_PROJECT_ENVIRONMENT": str(venv),
                # Same interpreter as the enumeration environment (the
                # version binding below proves it).
                "UV_PYTHON": str(checker / ".venv" / "bin" / "python"),
                "UV_CACHE_DIR": str(checker.parent / "equiv-cache"),
                "UV_PYTHON_DOWNLOADS": "never",
                "UV_NO_CONFIG": "1",
                "PKCS11_CHECK_DATA_DIR": str(data_dir)})
            env.pop("HASKOKI_LANE_HERMETIC", None)
            proc = subprocess.run(
                ["bash", str(LANE_SCRIPT), "fuzz", str(bundle),
                 str(out)],
                capture_output=True, text=True, env=env, timeout=1800)
            self.assertEqual(proc.returncode, 0, proc.stdout[-2000:]
                             + proc.stderr[-2000:])
            # The versions of the env the LANE provisioned (not the
            # enumeration's env): fix4 T5-T2R2-1.
            py = subprocess.run(
                [str(venv / "bin" / "python"), "--version"],
                capture_output=True, text=True, env=env)
            pt = subprocess.run(
                [str(venv / "bin" / "python"), "-m", "pytest",
                 "--version"], capture_output=True, text=True, env=env)
            self.assertEqual(py.returncode, 0, py.stderr)
            self.assertEqual(pt.returncode, 0, pt.stderr)
            doc = json.loads(out.read_text())
            doc["_lane_versions"] = (
                py.stdout.strip(),
                (pt.stdout + pt.stderr).strip().splitlines()[0])
            return doc

        def bind_versions(doc, enum):
            self.assertEqual(
                doc["_lane_versions"],
                (enum["interpreter"], enum["pytest"]))

        def units_vector(doc):
            return sorted(
                (unit["target"].split("src/pkcs11_check/", 1)[1],
                 unit["status"], unit["returncode"],
                 tuple(sorted(unit["counts"].items())))
                for unit in doc["units"])

        fuzz_base = json.loads(
            (REPO / "spec" / "pkcs11-check"
             / ("baseline-fuzz-%s-openssl-memory.json" % self.EQUIV_PIN))
            .read_text())
        sides = []
        for tag, data_dir in (("missing", missing), ("empty", empty)):
            doc = run_lane(tag, data_dir)
            enum = self.equivalent_collect(
                markers["fuzz"], (), data_dir, memo=False)
            self.assertEqual(doc["summary"]["total"], enum["count"])
            # Same interpreter and pytest as the enumeration record.
            bind_versions(doc, enum)
            self.assertEqual(
                {vec[0]: sum(count for _name, count in vec[3]
                             if _name in ("passed", "failed", "skipped",
                                          "xfailed", "xpassed", "error",
                                          "crashed", "timeout"))
                 for vec in units_vector(doc)},
                enum["by_file"])
            self.assertEqual(enum["by_file"],
                             fuzz_base["collected_by_target"])
            self.assertEqual(doc["summary"]["passed"],
                             fuzz_base["summary"]["passed"])
            sides.append((doc, enum))
        (doc_a, enum_a), (doc_b, enum_b) = sides
        self.assertEqual(doc_a["summary"], doc_b["summary"])
        self.assertEqual(units_vector(doc_a), units_vector(doc_b))
        ok, report = self.compare_selections(enum_a, enum_b)
        self.assertTrue(ok, json.dumps(report, indent=1))
        # No-over-fix control: a changed enumeration is NOT absorbed
        # by the binding (one id substituted for another keeps the
        # count but fails the comparison).
        mutated = dict(enum_b)
        dropped = sorted(enum_b["ids"])[0]
        mutated["ids"] = (set(enum_b["ids"]) - {dropped}
                          | {"src/pkcs11_check/testcases/x.py::T::n"})
        ok, _report = self.compare_selections(enum_a, mutated)
        self.assertFalse(ok)
        # Version control: a changed RECORDED version with identical
        # ids/counts must fail the lane-vs-enumeration binding.
        for key, idx in (("interpreter", 0), ("pytest", 1)):
            changed = dict(enum_b)
            changed[key] = changed[key] + "-changed"
            self.assertEqual(changed["ids"], enum_b["ids"])
            self.assertEqual(changed["count"], enum_b["count"])
            with self.assertRaises(AssertionError, msg=key):
                bind_versions(doc_b, changed)
        bind_versions(doc_b, enum_b)

    def test_selection_change_fails_comparison(self):
        checker = self.equivalent_env()
        units = self.recorded_unit_files()
        missing_dir = self.fresh_path("no-such-data-dir")
        side = self.equivalent_collect(
            FAST_MARKER, [checker / units[0]], missing_dir)
        self.assertGreater(len(side["ids"]), 1)
        dropped = sorted(side["ids"])[0]
        mutated = dict(side)
        mutated["ids"] = set(side["ids"]) - {dropped}
        mutated["count"] = side["count"] - 1
        ok, report = self.compare_selections(side, mutated)
        self.assertFalse(ok)
        self.assertEqual(report["verdict"], "selection-changed")
        self.assertIn(dropped, report["missing"])

    def test_equal_count_substitution_fails(self):
        checker = self.equivalent_env()
        units = self.recorded_unit_files()
        missing_dir = self.fresh_path("no-such-data-dir")
        side = self.equivalent_collect(
            FAST_MARKER, [checker / units[0]], missing_dir)
        self.assertGreater(len(side["ids"]), 1)
        dropped = sorted(side["ids"])[0]
        mutated = dict(side)
        mutated["ids"] = (set(side["ids"]) - {dropped}
                          | {"fx/substituted.py::T::t_new"})
        self.assertEqual(len(mutated["ids"]), side["count"])
        ok, report = self.compare_selections(side, mutated)
        self.assertFalse(ok)
        self.assertEqual(report["verdict"], "selection-changed")

    def test_missing_or_incomplete_ids_rejected(self):
        checker = self.equivalent_env()
        units = self.recorded_unit_files()
        missing_dir = self.fresh_path("no-such-data-dir")
        side = self.equivalent_collect(
            FAST_MARKER, [checker / units[0]], missing_dir)
        absent = dict(side, ids=None, count=None)
        ok, report = self.compare_selections(side, absent)
        self.assertFalse(ok)
        self.assertEqual(report["verdict"], "reject: missing ids")
        partial = dict(side)
        partial["ids"] = set(sorted(side["ids"])[:2])
        partial["count"] = None
        ok, report = self.compare_selections(side, partial)
        self.assertFalse(ok)
        self.assertEqual(report["verdict"], "reject: incomplete ids")

    def test_fetch_outputs_identical_without_var(self):
        checker = self.equivalent_env()
        data = self.fresh_path("fetchdata")
        (data / "wycheproof").mkdir(parents=True)
        (data / "wycheproof" / "v.txt").write_text("v\n")
        venv_python = checker / ".venv" / "bin" / "python"

        def run(var):
            env = dict(self.env_base)
            env.update({"UV_CACHE_DIR":
                        str(checker.parent / "equiv-cache"),
                        "UV_PYTHON_DOWNLOADS": "never",
                        "UV_NO_CONFIG": "1"})
            if var is None:
                env.pop("PKCS11_CHECK_DATA_DIR", None)
            else:
                env["PKCS11_CHECK_DATA_DIR"] = var
            return subprocess.run(
                [self.require_pinned_uv(), "run", "--project",
                 str(checker), "--no-sync", "--frozen", "pkcs11-check",
                 "fetch-data", "--status", "--data-dir", str(data)],
                cwd=str(checker), env=env, capture_output=True,
                text=True, timeout=300)

        without = run(None)
        with_var = run(str(data))
        again = run(None)
        self.assertEqual(without.returncode, 0, without.stderr[-2000:])
        self.assertEqual(without.stdout, again.stdout)
        self.assertEqual(without.stdout, with_var.stdout)
        self.assertEqual(without.returncode, with_var.returncode)
        # The fetch-data job uses LITERAL data paths (no var read).
        text = (REPO / ".github/workflows/ci.yml").read_text()
        fetch = text.split("  fetch-data:")[1].split(
            "  pkcs11-fast:")[0]
        self.assertNotIn("PKCS11_CHECK_DATA_DIR", fetch)
        self.assertIn("--data-dir data", fetch)

    def fetch_ops_observation(self, data_var, upstream, checker, data):
        """Run the workflow's production fetch operations
        (`fetch-data all`, `fetch-disabled`, then the status line)
        against the CONTROLLED upstream, in a freshly emptied data dir,
        with PKCS11_CHECK_DATA_DIR set to the dir (the old workflow
        level state) or absent (the new one). Returns the complete
        observation: per-operation rc + normalized output, the full
        file inventory with sha256, and the upstream request log."""
        if data.exists():
            shutil.rmtree(data)
        data.mkdir(parents=True)
        upstream.log.write_text("")
        venv_bin = checker / ".venv" / "bin"
        obs = {"ops": []}
        for op in (["fetch-data", "all", "--data-dir", str(data)],
                   ["fetch-disabled", "--data-dir", str(data)],
                   ["fetch-data", "--status", "--data-dir", str(data)]):
            env = {"PATH": CLOSED_PATH, "HOME": str(data.parent),
                   "NO_COLOR": "1", "COLUMNS": "200", "TERM": "dumb"}
            env.update(upstream.env())
            if data_var:
                env["PKCS11_CHECK_DATA_DIR"] = str(data)
            proc = subprocess.run(
                [str(venv_bin / "pkcs11-check"), *op], cwd=str(checker),
                env=env, capture_output=True, text=True, timeout=600)
            text = (proc.stdout + "\n--stderr--\n" + proc.stderr)
            text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
            lines = [line.rstrip() for line in text.splitlines()
                     if "Downloading" not in line]
            obs["ops"].append((" ".join(op[:1] + op[1:2]), proc.returncode,
                               "\n".join(lines).replace(str(data),
                                                         "<DATA>")))
        inventory = {}
        for path in sorted(data.rglob("*")):
            if path.is_file():
                inventory[path.relative_to(data).as_posix()] = \
                    hashlib.sha256(path.read_bytes()).hexdigest()
        obs["inventory"] = inventory
        obs["requests"] = sorted(upstream.log.read_text().splitlines())
        return obs

    def test_fetch_operations_identical_without_var(self):
        # fix3 T2R1-6: the workflow's PRODUCTION fetch operations
        # (`fetch-data all`, `fetch-disabled`) run against identical
        # CONTROLLED upstream inputs with the old environment state
        # (workflow-level PKCS11_CHECK_DATA_DIR set to the data dir)
        # and the new (variable absent); the COMPLETE observation --
        # per-operation rc and output, every produced file with its
        # sha256, the upstream requests -- must be identical. The
        # status comparison above stays as an extra observation.
        checker = self.equivalent_env()
        upstream = FakeTlsUpstream(self.fresh_path("fake-upstream"))
        self.addCleanup(upstream.close)
        data = self.fresh_path("fetch-ops-data")
        old = self.fetch_ops_observation(True, upstream, checker, data)
        new = self.fetch_ops_observation(False, upstream, checker, data)
        again = self.fetch_ops_observation(False, upstream, checker,
                                           data)
        self.assertEqual(old, new)
        self.assertEqual(new, again)
        # Non-vacuous: the upstream really served the production
        # operations (both archive and baseline requests), and the
        # disabled-tests bytes landed.
        self.assertTrue(any("wycheproof" in req
                            for req in new["requests"]), new["requests"])
        self.assertTrue(any(req.endswith("disabled-tests.txt")
                            for req in new["requests"]),
                        new["requests"])
        self.assertEqual(
            new["inventory"].get("disabled-tests.txt"),
            hashlib.sha256(b"# disabled tests fixture\n").hexdigest())
        # No-over-fix / sensitivity: a different upstream payload IS
        # visible in the observation (the comparison can fail).
        other = FakeTlsUpstream(self.fresh_path("fake-upstream-2"),
                                disabled=b"# different\n")
        self.addCleanup(other.close)
        changed = self.fetch_ops_observation(False, other, checker,
                                             data)
        self.assertNotEqual(new["inventory"], changed["inventory"])

    def test_merge_outputs_identical_without_var(self):
        checker = self.equivalent_env()
        recorded = json.loads(
            self.recorded_lane_results().read_text())
        base = self.fresh_path("mergeshards")
        keys = ["passed", "failed", "skipped", "xfailed", "xpassed",
                "error", "crashed", "timeout", "crash_limited"]
        for idx, units in ((0, recorded["units"][0::2]),
                           (1, recorded["units"][1::2])):
            shard = base / ("shard%d" % idx)
            shard.mkdir(parents=True)
            part = dict(recorded)
            part["units"] = units
            summary = dict(recorded["summary"])
            for key in keys:
                summary[key] = sum(
                    unit.get("counts", {}).get(key, 0)
                    for unit in units)
            summary["total"] = sum(
                summary[key] for key in
                ("passed", "failed", "skipped", "xfailed"))
            part["summary"] = summary
            (shard / "results.json").write_text(
                json.dumps(part, indent=1, sort_keys=True))

        def run(var, tag):
            env = dict(self.env_base)
            env.update({"UV_CACHE_DIR":
                        str(checker.parent / "equiv-cache"),
                        "UV_PYTHON_DOWNLOADS": "never",
                        "UV_NO_CONFIG": "1"})
            if var is None:
                env.pop("PKCS11_CHECK_DATA_DIR", None)
            else:
                env["PKCS11_CHECK_DATA_DIR"] = var
            out = base / ("merged-%s" % tag)
            proc = subprocess.run(
                [self.require_pinned_uv(), "run", "--project",
                 str(checker), "--no-sync", "--frozen", "pkcs11-check",
                 "merge-shards", str(base / "shard0"),
                 str(base / "shard1"), "-o", str(out)],
                cwd=str(checker), env=env, capture_output=True,
                text=True, timeout=300)
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            return out

        left = run(None, "unset")
        right = run(str(base), "set")
        for name in ("results.json", "report.jsonl"):
            self.assertEqual((left / name).read_bytes(),
                             (right / name).read_bytes(), name)
        # quality.json key order is nondeterministic run to run
        # (observed on same-var repeats): parsed equality + proof
        # any byte delta is ordering-only.
        qleft = json.loads((left / "quality.json").read_text())
        qright = json.loads((right / "quality.json").read_text())
        self.assertEqual(qleft, qright)
        norm = lambda path: json.dumps(
            json.loads(path.read_text()), sort_keys=True)
        self.assertEqual(norm(left / "quality.json"),
                         norm(right / "quality.json"))
        # kat-merge references NO DATA_DIR (literal shard paths).
        text = (REPO / ".github/workflows/ci.yml").read_text()
        merge = text.split("  pkcs11-kat-merge:")[1].split(
            "  pkcs11-fuzz:")[0]
        self.assertNotIn("PKCS11_CHECK_DATA_DIR", merge)

    def ci_job_env(self, text, job):
        block = text.split("  %s:" % job)[1]
        for stop in ("\n  pkcs11-", "\n  haskell", "\n  bundle",
                     "\n  c-drivers", "\n  demo-", "\n  publish",
                     "\n  release-", "\n  fetch-data:"):
            if stop in block:
                block = block.split(stop)[0]
        env_block = re.split(r"\n    (?=\S)",
                             block.split("    env:")[1])[0]
        out = {}
        for line in env_block.splitlines():
            match = re.match(r"      ([A-Z0-9_]+): (.*)$", line)
            if match:
                out[match.group(1)] = match.group(2)
        return out

    def test_data_dir_restoration_map_exact(self):
        text = (REPO / ".github/workflows/ci.yml").read_text()
        workflow_env = text.split("\nenv:\n")[1].split("\n\n")[0]
        self.assertIsNone(re.search(r"(?m)^  PKCS11_CHECK_DATA_DIR:",
                                    workflow_env))
        expect = "${{ github.workspace }}/data"
        kat = self.ci_job_env(text, "pkcs11-kat")
        fuzz = self.ci_job_env(text, "pkcs11-fuzz")
        fast = self.ci_job_env(text, "pkcs11-fast")
        self.assertEqual(kat["PKCS11_CHECK_DATA_DIR"], expect)
        self.assertEqual(fuzz["PKCS11_CHECK_DATA_DIR"], expect)
        self.assertNotIn("PKCS11_CHECK_DATA_DIR", fast)
        # fetch-data + kat-merge run truly unset (literal paths).
        self.assertNotIn(
            "PKCS11_CHECK_DATA_DIR",
            text.split("  fetch-data:")[1].split("  pkcs11-fast:")[0])
        self.assertNotIn(
            "PKCS11_CHECK_DATA_DIR",
            text.split("  pkcs11-kat-merge:")[1].split(
                "  pkcs11-fuzz:")[0])
        # KAT keeps the ACTUAL shard-args assignment, byte-exact.
        kat_block = text.split("  pkcs11-kat:")[1].split(
            "  pkcs11-kat-merge:")[0]
        self.assertIn('PKCS11_CHECK_EXTRA_ARGS="$(cat shard.txt)"',
                      kat_block)
        # Fast call site unsets explicitly (defense in depth).
        fast_block = text.split("  pkcs11-fast:")[1].split(
            "  pkcs11-fuzz:")[0]
        self.assertIn("unset PKCS11_CHECK_DATA_DIR", fast_block)
        # Fast provisioning moved into the wrapper (no standalone
        # sync step); fuzz/kat launch blocks byte-identical.
        self.assertNotIn("- run: uv sync", fast_block)
        fuzz_block = text.split("  pkcs11-fuzz:")[1].split(
            "  pkcs11-kat:")[0]
        self.assertIn("uv sync --project pkcs11-check --frozen "
                      "--extra dev", fuzz_block)
        self.assertIn("uv sync --project pkcs11-check --frozen "
                      "--extra dev", kat_block)

    def test_fuzz_env_byte_identical(self):
        text = (REPO / ".github/workflows/ci.yml").read_text()
        fuzz = text.split("  pkcs11-fuzz:")[1].split(
            "  pkcs11-kat:")[0]
        env_block = re.split(r"\n    (?=\S)",
                             fuzz.split("    env:\n")[1])[0]
        post = ("      PKCS11_CHECK_COUNTERS_FLUSH_K: \"100\"\n"
                "      PKCS11_CHECK_DATA_DIR: "
                "${{ github.workspace }}/data\n")
        self.assertEqual(env_block + "\n", post)
        pre = ("      PKCS11_CHECK_COUNTERS_FLUSH_K: \"100\"\n")
        self.assertEqual(post, pre +
                         "      PKCS11_CHECK_DATA_DIR: "
                         "${{ github.workspace }}/data\n")



class TestUvCache(HermeticLaneMixin, unittest.TestCase):
    """Stage-5 uv launcher + cache verifier (Step 4)."""

    UV_PIN = "3d75c264569f195e2b90417dd8b792ffdac012a3"
    # Frozen lockfile pin map (name -> version), read off uv.lock at
    # the pin; any re-resolve breaks this loudly.
    LOCK_PINS = {
        "annotated-doc": "0.0.4", "annotated-types": "0.7.0",
        "asn1crypto": "1.5.1", "ast-serialize": "0.5.0",
        "cffi": "2.0.0", "colorama": "0.4.6", "coverage": "7.14.2",
        "cryptography": "49.0.0", "execnet": "2.1.2",
        "hypothesis": "6.155.7", "iniconfig": "2.3.0",
        "librt": "0.11.0", "markdown-it-py": "4.2.0",
        "mdurl": "0.1.2", "mypy": "2.1.0",
        "mypy-extensions": "1.1.0", "packaging": "26.2",
        "pathspec": "1.1.1", "pluggy": "1.6.0", "psutil": "7.2.2",
        "py-cpuinfo": "9.0.0", "pycparser": "3.0",
        "pydantic": "2.13.4", "pydantic-core": "2.46.4",
        "pydantic-settings": "2.14.2", "pygments": "2.20.0",
        "pytest": "9.1.1", "pytest-benchmark": "5.2.3",
        "pytest-cov": "7.1.0", "pytest-reportlog": "1.0.0",
        "pytest-timeout": "2.4.0", "pytest-xdist": "3.8.0",
        "python-dotenv": "1.2.2", "pyyaml": "6.0.3",
        "rich": "15.0.0", "ruff": "0.15.18", "shellingham": "1.5.4",
        "sortedcontainers": "2.4.0", "tomli": "2.4.1",
        "typer": "0.26.7", "typing-extensions": "4.15.0",
        "typing-inspection": "0.4.2",
    }
    _cold_src = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        import tempfile
        cls.tmp_class = Path(tempfile.mkdtemp(prefix="t5-uv-"))
        cls.addClassCleanup(shutil.rmtree, cls.tmp_class,
                            ignore_errors=True)
        cls.fetch_dir = cls.tmp_class / "fetch"
        cls.fetch_dir.mkdir()

    # -- builders -------------------------------------------------------
    def pristine_checker(self):
        """Mirror clone @ pin, committed nowhere, read-only source."""
        cls = type(self)
        if cls._cold_src is not None:
            return cls._cold_src
        mirror = require_mirror_pin(self.UV_PIN)
        dest = cls.tmp_class / "pristine-checker"
        proc = subprocess.run(
            ["git", "clone", "-q", str(mirror), str(dest)],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.git(dest, "checkout", "-q", self.UV_PIN, check=True)
        cls._cold_src = dest
        return dest

    def fresh_checker(self, name):
        dest = self.fresh_path("checker-%s" % name)
        shutil.copytree(self.pristine_checker(), dest,
                         ignore=shutil.ignore_patterns(".venv"))
        self.assertFalse((dest / ".venv").exists())
        return dest

    def sync_env(self, cache, home=None):
        env = dict(self.env_base)
        env.update({"UV_CACHE_DIR": str(cache),
                    "UV_PYTHON_DOWNLOADS": "never",
                    "UV_NO_CONFIG": "1"})
        if home is not None:
            env["HOME"] = str(home)
        return env

    def run_sync(self, project, cache, home=None, timeout=600):
        interp = subprocess.run(
            [self.require_pinned_uv(), "python", "find"],
            capture_output=True, text=True,
            env={"PATH": CLOSED_PATH,
                 "HOME": str(home or self.tmp),
                 "UV_CACHE_DIR": str(cache),
                 "UV_PYTHON_DOWNLOADS": "never",
                 "UV_NO_CONFIG": "1"})
        self.assertEqual(interp.returncode, 0, interp.stderr)
        return subprocess.run(
            [self.require_pinned_uv(), "sync", "--project",
             str(project), "--frozen", "--extra", "dev", "--python",
             interp.stdout.strip()],
            capture_output=True, text=True,
            env=self.sync_env(cache, home), timeout=timeout)

    def run_verify(self, project, fetch_dir=None, lock=None,
                   digest=False):
        argv = [sys.executable, str(VERIFY_UV_CACHE), "--project",
               str(project), "--env", str(project / ".venv"),
               "--fetch-dir", str(fetch_dir or type(self).fetch_dir)]
        if lock is not None:
            argv += ["--lock", str(lock)]
        if digest:
            argv += ["--print-normalized-digest"]
        return subprocess.run(argv, capture_output=True, text=True,
                              timeout=900)

    def site_packages(self, project):
        cands = sorted((project / ".venv" / "lib").glob(
            "python*/site-packages"))
        self.assertEqual(len(cands), 1)
        return cands[0]

    # -- launcher --------------------------------------------------------
    def test_reused_env_refused(self):
        world = self.lane_world("reused")
        (world["checker"] / ".venv").mkdir()
        proc = self.run_lane(world)
        self.assert_lane_refused(proc, "reused env")

    def test_uv_sync_before_launch(self):
        world = self.uv_shim_world("order", checker_kind="fx")
        proc = self.run_lane(world)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        lines = self.uv_argv_lines(world)
        kinds = [line.split()[1] if len(line.split()) > 1 else ""
                 for line in lines]
        self.assertIn("sync", kinds)
        self.assertIn("run", kinds)
        self.assertLess(kinds.index("sync"), kinds.index("run"))
        runs = [line for line in lines if line.startswith("uv run ")]
        self.assertEqual(len(runs), 2)
        self.assertIn(" doctor ", runs[0])
        self.assertIn(" test ", runs[1])

    def test_launch_flags_exact(self):
        world = self.uv_shim_world("flags", checker_kind="fx")
        proc = self.run_lane(world)
        self.assertEqual(proc.returncode, 0, self.lane_output(proc))
        prov = self.read_provenance(world)
        lines = self.uv_argv_lines(world)
        syncs = [line for line in lines if line.startswith("uv sync ")]
        self.assertEqual(len(syncs), 1)
        self.assertEqual(
            syncs[0],
            "uv sync --project %s --frozen --extra dev --python %s"
            % (world["checker"], prov["eff"]["interp"]))
        runs = [line for line in lines if line.startswith("uv run ")]
        self.assertEqual(len(runs), 2)
        project = "--project %s" % world["checker"]
        module = str(world["artifact"] / "lib" / "libhaskoki.so")
        self.assertEqual(
            runs[0],
            "uv run --no-sync --frozen %s pkcs11-check doctor "
            "--module %s" % (project, module))
        # (The joined log carries no quoting; element boundaries
        # come from the argv-list dumps asserted below.)
        self.assertRegex(
            runs[1],
            r"^uv run --no-sync --frozen %s pkcs11-check test "
            r"--module %s --slot 0 --isolation auto --timeout 180 "
            r"--marker not \(wycheproof or acvp or cctv or stress "
            r"or fuzz or slow\) --output json --output-file \S+ "
            r"--pin 1234 --so-pin 5678$"
            % (re.escape(project), re.escape(module)))
        home = Path(prov["eff"]["home"])
        dumps = [json.loads(path.read_text()) for path in
                 sorted(home.glob("uv-env-*.json"))]
        sync_argv = [doc["argv"] for doc in dumps
                     if doc["argv"][:1] == ["sync"]]
        self.assertEqual(sync_argv, [
            ["sync", "--project", str(world["checker"]), "--frozen",
             "--extra", "dev", "--python", prov["eff"]["interp"]]])
        run_argv = [doc["argv"] for doc in dumps
                    if doc["argv"][:1] == ["run"]]
        self.assertEqual(len(run_argv), 2)
        self.assertEqual(
            run_argv[0],
            ["run", "--no-sync", "--frozen", "--project",
             str(world["checker"]), "pkcs11-check", "doctor",
             "--module", module])
        self.assertEqual(
            run_argv[1][:14],
            ["run", "--no-sync", "--frozen", "--project",
             str(world["checker"]), "pkcs11-check", "test",
             "--module", module, "--slot", "0", "--isolation",
             "auto", "--timeout"])
        self.assertEqual(run_argv[1][14:20],
                         ["180", "--marker", FAST_MARKER,
                          "--output", "json", "--output-file"])
        self.assertRegex(run_argv[1][20], r"\.stage\.\d+$")
        self.assertEqual(run_argv[1][21:],
                         ["--pin", "1234", "--so-pin", "5678"])

    def test_pinned_uv_interface_validated(self):
        uv = self.require_pinned_uv()
        text = (REPO / ".github/workflows/ci.yml").read_text()
        sha = re.search(r"\n\s*UV_SHA=([0-9a-f]{64})\n", text)
        ver = re.search(r"\n\s*UV_VER=([0-9.]+)\n", text)
        self.assertIsNotNone(sha)
        self.assertIsNotNone(ver)
        self.assertEqual(ver.group(1), UV_PIN_VERSION)
        self.assertEqual(sha.group(1), self.TARBALL_SHA)
        shas = set(re.findall(r"\n\s*UV_SHA=([0-9a-f]{64})\n", text))
        self.assertEqual(shas, {self.TARBALL_SHA})
        lane = LANE_SCRIPT.read_text()
        self.assertIn("UV_VER=%s" % UV_PIN_VERSION, lane)
        self.assertIn("UV_SHA=%s" % sha.group(1), lane)
        proc = subprocess.run(
            [uv, "python", "find"], capture_output=True, text=True,
            env={"PATH": CLOSED_PATH, "HOME": str(self.tmp),
                 "UV_CACHE_DIR": str(self.fresh_path("uvc")),
                 "UV_PYTHON_DOWNLOADS": "never",
                 "UV_NO_CONFIG": "1"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(proc.stdout.strip().startswith("/"))

    def test_strace_available_where_consumption_proven(self):
        self.assertIsNotNone(
            shutil.which("strace"),
            "strace missing: consumption coverage cannot be proven")
        proc = subprocess.run(["strace", "--version"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    # -- cold / warm / changed --------------------------------------------
    def test_cold_provisioning_real_binary(self):
        project = self.fresh_checker("cold")
        cache = self.fresh_path("cache-cold")
        cache.mkdir()
        proc = self.run_sync(project, cache)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        verify = self.run_verify(project)
        self.assertEqual(verify.returncode, 0,
                         verify.stdout[-3000:] + verify.stderr[-500:])
        self.assertIn("verify-uv-cache: PASS", verify.stdout)

    def test_warm_cache_validated_same_inputs(self):
        project = self.fresh_checker("warm-prime")
        cache = self.fresh_path("cache-warm")
        cache.mkdir()
        proc = self.run_sync(project, cache)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        fresh = self.fresh_checker("warm-fresh")
        proc = self.run_sync(fresh, cache)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        verify = self.run_verify(fresh)
        self.assertEqual(verify.returncode, 0,
                         verify.stdout[-3000:] + verify.stderr[-500:])
        self.assertIn("verify-uv-cache: PASS", verify.stdout)
        lock = (project / "uv.lock").read_bytes()
        self.assertEqual(
            hashlib.sha256(lock).hexdigest(),
            hashlib.sha256(
                (fresh / "uv.lock").read_bytes()).hexdigest())

    def test_warm_matches_cold_bytes(self):
        project = self.fresh_checker("bytes-cold")
        cache = self.fresh_path("cache-bytes")
        cache.mkdir()
        proc = self.run_sync(project, cache)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        fresh = self.fresh_checker("bytes-warm")
        proc = self.run_sync(fresh, cache)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        cold = self.run_verify(project, digest=True)
        warm = self.run_verify(fresh, digest=True)
        self.assertEqual(cold.returncode, 0, cold.stdout[-2000:])
        self.assertEqual(warm.returncode, 0, warm.stdout[-2000:])
        cold_digest = re.search(r"normalized-digest: ([0-9a-f]{64})",
                                cold.stdout)
        warm_digest = re.search(r"normalized-digest: ([0-9a-f]{64})",
                                warm.stdout)
        self.assertIsNotNone(cold_digest)
        self.assertIsNotNone(warm_digest)
        self.assertEqual(cold_digest.group(1), warm_digest.group(1))

    def test_corrupted_cache_integrity_refusal(self):
        project = self.fresh_checker("corr-prime")
        cache = self.fresh_path("cache-corr")
        cache.mkdir()
        proc = self.run_sync(project, cache)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        hits = sorted((cache / "archive-v0").glob(
            "*/annotated_doc/__init__.py"))
        self.assertEqual(len(hits), 1)
        hits[0].write_text("X = \"CORRUPTED\"\n")
        fresh = self.fresh_checker("corr-fresh")
        proc = self.run_sync(fresh, cache)
        verify = self.run_verify(fresh)
        self.assertFalse(proc.returncode == 0
                         and verify.returncode == 0,
                         "corrupt cache survived sync+verify")
        self.assertEqual(verify.returncode, 1, verify.stdout[-2000:])
        self.assertIn("REFUSE", verify.stdout)
        # The refusal names the victim (not an early unrelated gate).
        self.assertIn("annotated_doc/__init__.py", verify.stdout)

    def test_corrupted_installed_refused(self):
        project = self.fresh_checker("corr-inst")
        cache = self.fresh_path("cache-corr-inst")
        cache.mkdir()
        proc = self.run_sync(project, cache)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        target = (self.site_packages(project) / "annotated_doc"
                  / "__init__.py")
        target.write_text("X = \"CORRUPTED\"\n")
        verify = self.run_verify(project)
        self.assertEqual(verify.returncode, 1, verify.stdout[-2000:])
        self.assertIn("REFUSE", verify.stdout)
        self.assertIn("annotated_doc/__init__.py", verify.stdout)

    # -- pin enumeration + refetch + allowance ------------------------------
    @staticmethod
    def parse_lock(path):
        import tomllib
        with open(path, "rb") as handle:
            return tomllib.load(handle)

    def test_lockfile_pin_enumeration_exact(self):
        doc = self.parse_lock(self.pristine_checker() / "uv.lock")
        packages = doc["package"]
        self.assertEqual(len(packages), 43)
        pins = {}
        for entry in packages:
            source = entry.get("source", {})
            if "editable" in source:
                self.assertEqual(entry["name"], "pkcs11-check")
                continue
            self.assertIn("registry", source, entry["name"])
            pins[entry["name"]] = entry["version"]
            self.assertTrue(entry.get("wheels"), entry["name"])
        self.assertEqual(pins, self.LOCK_PINS)
        # Installed set: every lock dist except platform-excluded
        # colorama, each at the EXACT pinned version.
        project = self.fresh_checker("enum")
        cache = self.fresh_path("cache-enum")
        cache.mkdir()
        proc = self.run_sync(project, cache)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        installed = {}
        for dist_info in (self.site_packages(project)
                          .glob("*.dist-info")):
            stem = dist_info.name[:-len(".dist-info")]
            name, _, version = stem.rpartition("-")
            installed[name] = version
        expect = dict(self.LOCK_PINS)
        expect.pop("colorama")
        norm = {re.sub(r"[-_.]+", "-", key).lower(): val
                for key, val in expect.items()}
        got = {re.sub(r"[-_.]+", "-", key).lower(): val
               for key, val in installed.items()
               if not key.startswith("pkcs11_check")}
        self.assertEqual(got, norm)
        editable = [key for key in installed
                    if key.startswith("pkcs11_check")]
        self.assertEqual(len(editable), 1)
        # The enumeration is asserted LITERALLY against the verifier's
        # own output (plan Step 4: "a test asserts the lockfile's
        # pinned-vs-skipped enumeration literally", with the skip
        # RECORDED in the verifier output): 41 registry dists verified
        # one-by-one, exactly one skipped (the editable checker).
        verify = self.run_verify(project)
        self.assertEqual(verify.returncode, 0,
                         verify.stdout[-2000:] + verify.stderr[-2000:])
        ok_names = sorted(
            line.split()[1] for line in verify.stdout.splitlines()
            if line.startswith("ok "))
        self.assertEqual(
            sorted(set(re.sub(r"[-_.]+", "-", n).lower()
                       for n in ok_names)),
            sorted(set(norm)))
        self.assertEqual(
            [line for line in verify.stdout.splitlines()
             if line.startswith("skip ")],
            ["skip pkcs11-check editable-source"])
        self.assertIn("verify-uv-cache: PASS 41 verified, 1 skipped",
                      verify.stdout)

    def test_refetch_verifies_raw_archives(self):
        project = self.fresh_checker("refetch")
        cache = self.fresh_path("cache-refetch")
        cache.mkdir()
        proc = self.run_sync(project, cache)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        first = self.run_verify(project)
        self.assertEqual(first.returncode, 0, first.stdout[-2000:])
        # Poison one fetch-cache entry: the hash gate must re-fetch
        # (heal) instead of trusting it.
        wheels = re.findall(r"ok (\S+) \S+ wheel ([0-9a-f]{64})",
                            first.stdout)
        self.assertTrue(wheels)
        victim = sorted(wheels)[0][1]
        cached = type(self).fetch_dir / victim
        self.assertTrue(cached.is_file())
        cached.write_bytes(b"poisoned")
        second = self.run_verify(project)
        self.assertEqual(second.returncode, 0, second.stdout[-2000:])
        self.assertEqual(
            hashlib.sha256(cached.read_bytes()).hexdigest(), victim)
        # A tampered lockfile hash refuses (fetch cannot satisfy it).
        # The tampered hash MUST be load-bearing: the lockfile's FIRST
        # hash entry may name a file the verifier never consults (an
        # earlier form tampered it and passed vacuously), so tamper a
        # SELECTED wheel's hash (from the ok-lines above) instead.
        tampered = self.fresh_path("tampered.lock")
        text = (project / "uv.lock").read_text()
        target_hash = sorted(wheels)[0][1]
        self.assertIn(target_hash, text)
        bad = (("0" if target_hash[0] != "0" else "1")
               + target_hash[1:])
        tampered.write_text(text.replace(target_hash, bad))
        third = self.run_verify(project, lock=tampered)
        self.assertEqual(third.returncode, 1, third.stdout[-2000:])
        self.assertIn("REFUSE", third.stdout)

    def test_installation_allowance_exact(self):
        import zipfile
        project = self.fresh_checker("allow")
        cache = self.fresh_path("cache-allow")
        cache.mkdir()
        proc = self.run_sync(project, cache)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        verify = self.run_verify(project)
        self.assertEqual(verify.returncode, 0, verify.stdout[-2000:])
        # Allowance set for one dist, computed independently: the
        # installed RECORD equals the archive RECORD plus EXACTLY the
        # uv-written members (INSTALLER + REQUESTED here).
        site = self.site_packages(project)
        installed_record = {}
        for line in (site / "annotated_doc-0.0.4.dist-info"
                     / "RECORD").read_text().splitlines():
            parts = line.split(",")
            installed_record[parts[0]] = parts[1]
        wheels = re.findall(
            r"ok annotated-doc 0\.0\.4 wheel ([0-9a-f]{64})",
            verify.stdout)
        self.assertEqual(len(wheels), 1)
        with zipfile.ZipFile(type(self).fetch_dir / wheels[0]) as zf:
            archive_record = zf.read(
                "annotated_doc-0.0.4.dist-info/RECORD").decode()
        archive_paths = {line.split(",")[0]
                         for line in archive_record.splitlines()}
        extra = (set(installed_record) - archive_paths
                 - {"annotated_doc-0.0.4.dist-info/RECORD"})
        self.assertEqual(extra, {
            "annotated_doc-0.0.4.dist-info/INSTALLER",
            "annotated_doc-0.0.4.dist-info/REQUESTED"})
        self.assertEqual(
            (site / "annotated_doc-0.0.4.dist-info"
             / "INSTALLER").read_bytes(), b"uv")
        self.assertEqual(
            (site / "annotated_doc-0.0.4.dist-info"
             / "REQUESTED").read_bytes(), b"")
        # Negatives in place (mutate + restore): stray + deleted
        # members refuse. (An earlier form copied the project and
        # verified the COPY -- but copied wrappers still point at the
        # original venv, so the verifier RIGHTLY reports shebang
        # drift there. The negatives mutate the original and restore
        # it; the restored tree verifies.)
        stray = site / "stray.py"
        stray.write_text("x = 1\n")
        bad = self.run_verify(project)
        self.assertEqual(bad.returncode, 1, bad.stdout[-2000:])
        self.assertIn("REFUSE", bad.stdout)
        stray.unlink()
        victim = site / "annotated_doc" / "__init__.py"
        saved = victim.read_bytes()
        victim.unlink()
        bad = self.run_verify(project)
        self.assertEqual(bad.returncode, 1, bad.stdout[-2000:])
        self.assertIn("REFUSE", bad.stdout)
        victim.write_bytes(saved)
        good = self.run_verify(project)
        self.assertEqual(good.returncode, 0, good.stdout[-2000:])

    # -- consumption coverage -------------------------------------------------
    OPEN_WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC",
                        "O_APPEND")

    @staticmethod
    def trace_open_records(trace_path):
        """Successful opens from a %file strace log (single-line +
        unfinished/resumed correlated; failed opens never count) as
        (path, flags) with the ACCESS FLAGS retained: an open that
        creates/writes is an OUTPUT, not a consumed input (callers
        classify; see `trace_opens` / `trace_creates`)."""
        records = []
        pending = {}
        unfin = re.compile(
            r"^(\d+) (openat2?|open)\((?:AT_FDCWD, )?"
            r"\"((?:[^\"\\]|\\.)*)\",\s*(?:\{flags=)?([A-Z_|0-9x]+)"
            r".*<unfinished \.\.\.>\s*$")
        resumed = re.compile(
            r"^(\d+) <\.\.\. (openat2?|open) resumed>\)?\s*=\s*(-?\d+)"
            r"\s*$")
        single = re.compile(
            r"^(\d+) (openat2?|open)\((?:AT_FDCWD, )?"
            r"\"((?:[^\"\\]|\\.)*)\",\s*(?:\{flags=)?([A-Z_|0-9x]+)"
            r"[^=]*=\s*(-?\d+)\s*$")

        def decode(raw):
            return (raw.encode().decode("unicode_escape")
                    .encode("latin-1").decode())

        for line in Path(trace_path).read_text(
                errors="replace").splitlines():
            match = single.match(line)
            if match and int(match.group(5)) >= 0:
                records.append(
                    (decode(match.group(3)), match.group(4)))
                continue
            match = unfin.match(line)
            if match:
                pending[(match.group(1), match.group(2))] = (
                    decode(match.group(3)), match.group(4))
                continue
            match = resumed.match(line)
            if match and int(match.group(3)) >= 0:
                rec = pending.pop((match.group(1), match.group(2)),
                                  None)
                if rec is not None:
                    records.append(rec)
        return records

    @classmethod
    def open_is_write(cls, flags):
        return any(flag in flags.split("|")
                   for flag in cls.OPEN_WRITE_FLAGS)

    @classmethod
    def trace_opens(cls, trace_path):
        """Paths of successful READ opens (consumed inputs)."""
        return [path for path, flags in cls.trace_open_records(trace_path)
                if not cls.open_is_write(flags)]

    @classmethod
    def trace_creates(cls, trace_path):
        """Paths of successful opens that create or write (outputs)."""
        return [path for path, flags in cls.trace_open_records(trace_path)
                if cls.open_is_write(flags)]

    def classify_read_input(self, path, cache, project, interp, trace):
        """Category of one consumed (read) input, None when it is not
        an expected input. EXPLICIT: the cache, the project's own
        declared inputs and its own environment, the selected
        interpreter's installation, and a short list of
        runtime-system files -- never a broad /tmp, /etc or /usr
        prefix."""
        cache, project = str(cache), str(project)
        if path.startswith(cache + "/") or path == cache:
            return "cache"
        if path in (project, project + "/pyproject.toml",
                    project + "/uv.lock"):
            return "project-input"
        if path.startswith(project + "/.venv/") \
                or path == project + "/.venv":
            return "project-venv"
        if path.startswith(project + "/"):
            return "project-tree"
        if path == interp or any(
                path == root or path.startswith(root + "/")
                for root in self.interpreter_roots(interp)):
            return "interpreter"
        if path in self.RUNTIME_SYSTEM_FILES:
            return "runtime-system"
        for pattern in self.RUNTIME_SYSTEM_PATTERNS:
            if re.match(pattern, path):
                return "runtime-system"
        return None

    # The runtime-system files the sync may read (loader, locale,
    # name-service and crypto-policy configuration, kernel
    # introspection): EXPLICIT names/shapes, never a broad /etc, /usr
    # or /tmp prefix -- an input outside this list and outside the
    # cache/project/interpreter is a shadow input.
    RUNTIME_SYSTEM_FILES = frozenset((
        "/etc/ld.so.cache", "/etc/localtime", "/etc/hosts",
        "/etc/host.conf", "/etc/resolv.conf", "/etc/nsswitch.conf",
        "/etc/os-release", "/etc/passwd", "/etc/group",
        "/etc/ssl/openssl.cnf", "/etc/pki/tls/openssl.cnf",
        "/etc/crypto-policies/back-ends/opensslcnf.config",
        "/etc/pki/tls/openssl.d",
        "/usr/lib/locale/locale-archive",
        "/usr/lib64/gconv/gconv-modules.cache",
        "/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache",
        "/proc/self/cgroup", "/proc/self/maps", "/proc/self/mountinfo",
        "/proc/sys/vm/overcommit_memory", "/proc/sys/crypto/fips_enabled",
        "/sys/devices/system/cpu/online",
        "/sys/devices/system/cpu/possible",
        "/sys/devices/system/cpu/present",
        "/sys/kernel/mm/transparent_hugepage/enabled",
        "/dev/urandom", "/dev/null"))
    RUNTIME_SYSTEM_PATTERNS = (
        r"^(/usr)?/lib(64)?(/x86_64-linux-gnu)?/lib[A-Za-z0-9_+-]+"
        r"\.so(\.[0-9]+)*$",
        r"^(/usr)?/lib(64)?(/x86_64-linux-gnu)?/libpython3\.[0-9]+"
        r"\.so(\.[0-9]+)*$",
        r"^/etc/pki/tls/openssl\.d/[A-Za-z0-9_.-]+\.conf$",
        r"^/sys/fs/cgroup/[A-Za-z0-9_./-]*/?cpu\.max$",
    )

    @staticmethod
    def interpreter_roots(interp):
        """The selected interpreter's own installation: its stdlib and
        platform-stdlib directories, asked of the interpreter itself
        (no guessed /usr/lib prefix)."""
        out = subprocess.run(
            [interp, "-c",
             "import sysconfig;"
             "print(sysconfig.get_path('stdlib'));"
             "print(sysconfig.get_path('platstdlib'))"],
            capture_output=True, text=True, env={"PATH": CLOSED_PATH})
        roots = {line.strip() for line in out.stdout.splitlines()
                 if line.strip()}
        return {os.path.realpath(r) for r in roots} | roots

    def assert_inputs_classified(self, reads, creates, cache, project,
                                 interp, trace, forbidden=()):
        unknown = []
        for path in reads:
            if path == str(trace):
                continue
            for root in forbidden:
                self.assertFalse(
                    path == str(root) or path.startswith(str(root) + "/"),
                    "shadow input under %s: %s" % (root, path))
            if self.classify_read_input(
                    path, cache, project, interp, trace) is None:
                unknown.append(path)
        self.assertEqual(unknown, [], "unclassified inputs")

    def attribute_cache_opens(self, opens, cache):
        """dist-info name per successful open under the cache."""
        cache = str(cache)
        buckets = {}
        for dist_info in (Path(cache) / "archive-v0").glob(
                "*/*.dist-info"):
            buckets[dist_info.parent.name] = dist_info.name
        attributed = {}
        for path in opens:
            if not path.startswith(cache + "/"):
                continue
            parts = path[len(cache) + 1:].split("/")
            if parts[0] == "archive-v0" and len(parts) > 1:
                name = buckets.get(parts[1])
                if name:
                    attributed.setdefault(name, []).append(path)
            elif path.endswith(".whl"):
                attributed.setdefault(
                    path.rsplit("/", 1)[1], []).append(path)
        return attributed

    def test_consumption_coverage_trace(self):
        project = self.fresh_checker("trace")
        cache = self.fresh_path("cache-trace")
        cache.mkdir()
        home = self.fresh_path("home-trace")
        home.mkdir()
        cwd = self.fresh_path("cwd-trace")
        cwd.mkdir()
        # Seeded shadow inputs: must NEVER be opened.
        (cwd / "pyproject.toml").write_text("[project]\nname=\"decoy\"\n")
        (cwd / "uv.lock").write_text("version = 1\n")
        uvconf = home / ".config" / "uv"
        uvconf.mkdir(parents=True)
        (uvconf / "uv.toml").write_text("[x]\n")
        (home / "pyproject.toml").write_text("[project]\nname=\"decoy\"\n")
        interp = subprocess.run(
            [self.require_pinned_uv(), "python", "find"],
            capture_output=True, text=True,
            env={"PATH": CLOSED_PATH, "HOME": str(home),
                 "UV_CACHE_DIR": str(cache),
                 "UV_PYTHON_DOWNLOADS": "never",
                 "UV_NO_CONFIG": "1"})
        self.assertEqual(interp.returncode, 0, interp.stderr)
        trace = self.fresh_path("trace.log")
        proc = subprocess.run(
            ["strace", "-f", "-e", "trace=%file", "-o", str(trace),
             self.require_pinned_uv(), "sync", "--project",
             str(project), "--frozen", "--extra", "dev", "--python",
             interp.stdout.strip()],
            capture_output=True, text=True, cwd=str(cwd),
            env=self.sync_env(cache, home), timeout=900)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        opens = self.trace_opens(trace)
        self.assertGreater(len(opens), 100)
        attributed = self.attribute_cache_opens(opens, cache)
        installed = {path.name for path in
                     self.site_packages(project).glob("*.dist-info")}
        for dist_info in sorted(installed):
            if dist_info.startswith("pkcs11_check-"):
                continue
            self.assertIn(dist_info, attributed, dist_info)
        # No shadow inputs: every READ open is explicitly classified
        # (writes/creates are outputs and are classified separately).
        self.assert_inputs_classified(
            opens, self.trace_creates(trace), cache, project,
            interp.stdout.strip(), trace, forbidden=(home, cwd))

    def test_warm_expanded_cache_coverage(self):
        project = self.fresh_checker("exp-prime")
        cache = self.fresh_path("cache-exp")
        cache.mkdir()
        proc = self.run_sync(project, cache)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        fresh = self.fresh_checker("exp-warm")
        trace = self.fresh_path("trace-warm.log")
        interp = subprocess.run(
            [self.require_pinned_uv(), "python", "find"],
            capture_output=True, text=True,
            env={"PATH": CLOSED_PATH, "HOME": str(self.tmp),
                 "UV_CACHE_DIR": str(cache),
                 "UV_PYTHON_DOWNLOADS": "never",
                 "UV_NO_CONFIG": "1"})
        self.assertEqual(interp.returncode, 0, interp.stderr)
        proc = subprocess.run(
            ["strace", "-f", "-e", "trace=%file", "-o", str(trace),
             self.require_pinned_uv(), "sync", "--project",
             str(fresh), "--frozen", "--extra", "dev", "--python",
             interp.stdout.strip()],
            capture_output=True, text=True,
            env=self.sync_env(cache), timeout=900)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        opens = self.trace_opens(trace)
        expanded = [path for path in opens
                    if "/archive-v0/" in path]
        self.assertGreater(len(expanded), 100)
        attributed = self.attribute_cache_opens(opens, cache)
        installed = {path.name for path in
                     self.site_packages(fresh).glob("*.dist-info")}
        for dist_info in sorted(installed):
            if dist_info.startswith("pkcs11_check-"):
                continue
            hits = [path for path in attributed.get(dist_info, [])
                    if "/archive-v0/" in path]
            self.assertTrue(hits, dist_info)
        # The warm leg gets the SAME explicit input classification
        # (fix3 T2R1-4): reads are classified, creates are outputs.
        self.assert_inputs_classified(
            opens, self.trace_creates(trace), cache, fresh,
            interp.stdout.strip(), trace)
        verify = self.run_verify(fresh)
        self.assertEqual(verify.returncode, 0, verify.stdout[-2000:])

    def test_trace_classification_negatives(self):
        # fix3 T2R1-4: the two DEMONSTRATED false acceptances are now
        # rejected. (1) a successful READ of a shadow input under /tmp
        # is not an expected input; (2) a successful WRITE/CREATE under
        # the expanded archive is an output, never consumption of the
        # distribution. No-over-fix controls: a real cache read and a
        # runtime-system file are accepted.
        cache = self.fresh_path("neg-cache")
        (cache / "archive-v0" / "a" / "foo-1.0.dist-info").mkdir(
            parents=True)
        project = self.fresh_path("neg-project")
        project.mkdir()
        trace = self.fresh_path("neg-trace.log")
        trace.write_text(
            '15 openat(AT_FDCWD, "/tmp/uv-shadow.toml", O_RDONLY) = 4\n'
            '15 openat(AT_FDCWD, "%(c)s/archive-v0/a/foo/x.py", '
            'O_WRONLY|O_CREAT, 0666) = 5\n'
            '15 openat(AT_FDCWD, "%(c)s/archive-v0/a/foo-1.0.dist-info'
            '/RECORD", O_RDONLY|O_CLOEXEC) = 6\n'
            '15 openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC)'
            ' = 7\n' % {"c": cache})
        reads = self.trace_opens(trace)
        creates = self.trace_creates(trace)
        self.assertEqual(creates, ["%s/archive-v0/a/foo/x.py" % cache])
        self.assertNotIn(creates[0], reads)
        self.assertIn("/tmp/uv-shadow.toml", reads)
        interp = "/usr/bin/python3"
        self.assertIsNone(self.classify_read_input(
            "/tmp/uv-shadow.toml", cache, project, interp, trace))
        with self.assertRaises(AssertionError):
            self.assert_inputs_classified(
                reads, creates, cache, project, interp, trace)
        # (2) attribution is fed READS only: the create is absent from
        # them, the real read attributes.
        attributed = self.attribute_cache_opens(reads, cache)
        self.assertEqual(list(attributed), ["foo-1.0.dist-info"])
        self.assertEqual(len(attributed["foo-1.0.dist-info"]), 1)
        # Controls.
        self.assertEqual(self.classify_read_input(
            "%s/archive-v0/a/foo-1.0.dist-info/RECORD" % cache, cache,
            project, interp, trace), "cache")
        self.assertEqual(self.classify_read_input(
            "/etc/ld.so.cache", cache, project, interp, trace),
            "runtime-system")
        self.assertIsNone(self.classify_read_input(
            "/etc/shadow-ish.conf", cache, project, interp, trace))

    # -- archived-script transform ------------------------------------------------
    def build_script_wheel(self, dest):
        """Wheel fixture with an archived #!python script + a
        generated console wrapper. Returns (wheel path, dist, ver)."""
        import base64
        import hashlib
        import zipfile
        root = self.fresh_path("wheelbuild")
        if root.exists():
            shutil.rmtree(root)
        (root / "tfxmod").mkdir(parents=True)
        (root / "tfxmod" / "__init__.py").write_text("X = 1\n")
        (root / "tfxmod" / "core.py").write_text(
            "def main():\n    return 0\n")
        info = root / "tfx_mod-1.0.dist-info"
        info.mkdir()
        (info / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: tfx-mod\nVersion: 1.0\n")
        (info / "WHEEL").write_text(
            "Wheel-Version: 1.0\nGenerator: t5-fixture\n"
            "Root-Is-Purelib: true\nTag: py3-none-any\n")
        (info / "entry_points.txt").write_text(
            "[console_scripts]\ntfxwrap = tfxmod.core:main\n")
        scripts = root / "tfx_mod-1.0.data" / "scripts"
        scripts.mkdir(parents=True)
        (scripts / "tfxscript").write_bytes(b"#!python\nprint('hi')\n")

        def digest(path):
            raw = hashlib.sha256(path.read_bytes()).digest()
            return ("sha256=" + base64.urlsafe_b64encode(raw)
                    .rstrip(b"=").decode())

        records = []
        for base, _, files in os.walk(root):
            for name in files:
                full = Path(base) / name
                rel = full.relative_to(root).as_posix()
                if rel.endswith("/RECORD"):
                    continue
                records.append("%s,%s,%d" % (
                    rel, digest(full), full.stat().st_size))
        records.append("tfx_mod-1.0.dist-info/RECORD,,")
        (info / "RECORD").write_text("\n".join(records) + "\n")
        wheel = Path(dest)
        with zipfile.ZipFile(wheel, "w",
                             zipfile.ZIP_DEFLATED) as zf:
            for base, _, files in os.walk(root):
                for name in files:
                    full = Path(base) / name
                    zf.write(full, full.relative_to(root).as_posix())
        return wheel

    def test_archived_script_transform(self):
        wheel = self.build_script_wheel(
            self.fresh_path("tfx_mod-1.0-py3-none-any.whl"))
        wheel_hash = hashlib.sha256(wheel.read_bytes()).hexdigest()
        lock = self.fresh_path("tfx.lock")
        lock.write_text(
            "version = 1\nrequires-python = \">=3.12\"\n"
            "[[package]]\nname = \"tfx-mod\"\nversion = \"1.0\"\n"
            "source = { registry = \"https://pypi.org/simple\" }\n"
            "wheels = [\n    { url = \"%s\", hash = \"sha256:%s\" },\n]\n"
            % (wheel.as_uri(), wheel_hash))
        project = self.fresh_path("tfxproj")
        project.mkdir()
        (project / "uv.lock").write_bytes(lock.read_bytes())
        interp = subprocess.run(
            [self.require_pinned_uv(), "python", "find"],
            capture_output=True, text=True,
            env={"PATH": CLOSED_PATH, "HOME": str(self.tmp),
                 "UV_CACHE_DIR": str(type(self).fetch_dir),
                 "UV_PYTHON_DOWNLOADS": "never",
                 "UV_NO_CONFIG": "1"})
        self.assertEqual(interp.returncode, 0, interp.stderr)
        interpreter = interp.stdout.strip()
        digests = []
        cold_cache = self.fresh_path("cache-tfx-cold")
        cold_cache.mkdir()
        for tag in ("cold", "warm"):
            if tag == "cold":
                cache = cold_cache
            else:
                cache = self.fresh_path("cache-tfx-warm")
                shutil.copytree(cold_cache, cache)
            target = self.fresh_path("tfx-target-%s" % tag)
            env = dict(self.env_base)
            env.update({"UV_CACHE_DIR": str(cache),
                        "UV_PYTHON_DOWNLOADS": "never",
                        "UV_NO_CONFIG": "1"})
            proc = subprocess.run(
                [self.require_pinned_uv(), "pip", "install",
                 "--target", str(target), "--python", interpreter,
                 str(wheel)], capture_output=True, text=True,
                env=env, timeout=300)
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            installed = (target / "bin" / "tfxscript").read_bytes()
            self.assertTrue(installed.startswith(
                ("#!%s\n" % interpreter).encode()))
            # Pre-transform hashes DIFFER (rewrite is load-bearing).
            import zipfile
            with zipfile.ZipFile(wheel) as zf:
                archived = zf.read(
                    "tfx_mod-1.0.data/scripts/tfxscript")
            self.assertNotEqual(
                hashlib.sha256(archived).hexdigest(),
                hashlib.sha256(installed).hexdigest())
            self.assertTrue((target / "bin" / "tfxwrap").is_file())
            verify = subprocess.run(
                [sys.executable, str(VERIFY_UV_CACHE), "--project",
                 str(project), "--env", str(target), "--fetch-dir",
                 str(type(self).fetch_dir), "--interpreter",
                 interpreter, "--print-normalized-digest"],
                capture_output=True, text=True, timeout=300)
            self.assertEqual(verify.returncode, 0,
                             verify.stdout[-2000:]
                             + verify.stderr[-500:])
            match = re.search(r"normalized-digest: ([0-9a-f]{64})",
                              verify.stdout)
            self.assertIsNotNone(match)
            digests.append(match.group(1))
        self.assertEqual(digests[0], digests[1])




if __name__ == "__main__":
    unittest.main()
