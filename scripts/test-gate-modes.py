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
import hashlib
import itertools
import json
import os
import re
import shlex
import shutil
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
# against PRE-request current values vs banked receipt lines. A later stage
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
    lines = open(prev["path"]).read().splitlines()
except OSError:
    print("mode=full reason=bad-previous")
    raise SystemExit(0)
got = {}
for name, pfx in prefix.items():
    vals = [ln[len(pfx):].strip() for ln in lines if ln.startswith(pfx)]
    got[name] = vals[0] if len(vals) == 1 else None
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
# canary visibility, and checkout toplevel for test_bank_run_git_isolation.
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
} > "$ev/stub-probe.txt" 2>&1
"""

# Stub docker (fixture only): the shipped controller has NO verbatim-ID
# override (toolchain/lane identity is always the Docker .Id), so fixtures
# put this stub FIRST on PATH. It keeps a name-keyed inventory from the
# test-only HASKOKI_TEST_DOCKER_* env (consumed ONLY here, never by
# bank-run.sh, which selects names via HASKOKI_TOOLCHAIN_IMAGE /
# HASKOKI_LANE_IMAGE); any other invocation -- including an image name
# outside the inventory -- fails, modelling inspect-failed as null.
STUB_DOCKER = """#!/bin/sh
# HASKOKI-TASK0-FIXTURE-STUB: stub docker (fixture only).
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  name=""
  for arg in "$@"; do name="$arg"; done
  toolchain_name="${HASKOKI_TEST_DOCKER_TOOLCHAIN_NAME:-haskoki-dev}"
  lane_name="${HASKOKI_TEST_DOCKER_LANE_NAME:-ubuntu:26.04}"
  if [ "$name" = "$toolchain_name" ] \
      && [ -n "${HASKOKI_TEST_DOCKER_TOOLCHAIN_ID:-}" ]; then
    printf '%s\\n' "$HASKOKI_TEST_DOCKER_TOOLCHAIN_ID"
    exit 0
  fi
  if [ "$name" = "$lane_name" ] \
      && [ -n "${HASKOKI_TEST_DOCKER_LANE_ID:-}" ]; then
    printf '%s\\n' "$HASKOKI_TEST_DOCKER_LANE_ID"
    exit 0
  fi
fi
exit 1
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

    def make_checker(self):
        remote = self.fresh_path("checker-remote")
        remote.mkdir()
        self.git(remote, "-c", "init.defaultBranch=main", "init", "-q",
                 check=True)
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

    def install_bank(self, src, classifier=None):
        """Install a byte-identical copy of the REAL bank-run.sh + store
        reader into a fixture scripts/ dir, plus an optional stub classifier
        sibling (the frozen classifier lookup is sibling-relative)."""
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

    def run_bank(self, bank, rev, cwd, env_extra=None, args=()):
        env = dict(self.env_base)
        env.update(env_extra or {})
        nonce = fresh_nonce()
        proc = subprocess.run(["sh", str(bank), "--rev", rev,
                               "--nonce", nonce, *args],
                              cwd=str(cwd), env=env, capture_output=True,
                              text=True)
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

    def task_setup(self, classifier=STUB_CLASSIFIER_COMPARE):
        """Fixture world where current inputs match the banked receipt.

        Source repo: parent commit (banked) + HEAD (classified, carries the
        baseline at c2). Store: receipt for the parent with all three
        identities. Returns a dict of handles."""
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source({"app.txt": "v1\n"}, name="src")
        parent = self.git(src, "rev-parse", "HEAD",
                          check=True).stdout.strip()
        self.write_files(src, self.baseline_files(c2))
        self.write_files(src, {"app.txt": "v2\n"})
        head = self.commit_all(src, "head adds baseline")
        pair = self.make_pairdir("pair", b"shim-v1", b"proxy-v1")
        toolchain = "sha256:" + "11" * 32
        self.make_store(outer, {parent: {
            "mode": "full", "checker": c2,
            "proxy": self.pair_hash(b"shim-v1", b"proxy-v1"),
            "image": toolchain}})
        bank = self.install_bank(src, classifier)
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

    def test_receipt_selection_newest_admitted_ancestor(self):
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source({"app.txt": "g1\n"}, name="src")
        g1 = self.git(src, "rev-parse", "HEAD", check=True).stdout.strip()
        self.write_files(src, {"app.txt": "g2\n"})
        g2 = self.commit_all(src, "g2")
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
        # (unmapped name -> the stub docker fails -> null).
        fix = self.task_setup()
        env = dict(fix["env"],
                   HASKOKI_TOOLCHAIN_IMAGE="haskoki-test-no-such-image")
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

    def assert_changeback_still_full(self, fix, seam):
        """PRE != banked, launch == banked again: the latch (set on the
        PRE-vs-launch difference) stays set and full executes even though
        the always-task stub classifier says task."""
        env = dict(fix["env"])
        env.update(seam)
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

    def test_sticky_full_checker_pin_changeback_still_full(self):
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        for path in (fix["src"] / "spec" / "pkcs11-check").glob("*.json"):
            path.unlink()
        self.write_files(fix["src"], self.baseline_files(fix["c1"]))
        head = self.commit_all(fix["src"], "re-pin baseline to c1")
        fix["head"] = head
        # PRE pin is c1 (differs from banked c2); at launch the value
        # changes BACK to the banked c2: latch stays set, full executes.
        self.assert_changeback_still_full(
            fix, {"HASKOKI_TEST_LAUNCH_CHECKER_PIN": fix["c2"]})

    def test_sticky_full_proxy_pair_hash_changeback_still_full(self):
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        pair2 = self.make_pairdir("pair2", b"shim-v2", b"proxy-v1")
        fix["env"] = dict(fix["env"], HASKOKI_PROXY_DIR=str(pair2))
        banked = self.pair_hash(b"shim-v1", b"proxy-v1")
        self.assert_changeback_still_full(
            fix, {"HASKOKI_TEST_LAUNCH_PROXY_PAIR_HASH": banked})

    def test_sticky_full_toolchain_image_id_changeback_still_full(self):
        fix = self.task_setup(classifier=STUB_CLASSIFIER_TASK)
        fix["env"] = dict(
            fix["env"],
            HASKOKI_TEST_DOCKER_TOOLCHAIN_ID="sha256:" + "22" * 32)
        self.assert_changeback_still_full(
            fix, {"HASKOKI_TEST_LAUNCH_TOOLCHAIN_IMAGE_ID":
                  fix["toolchain"]})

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

    def test_clean_inplace_run_advisory_only(self):
        fix = self.task_setup()
        store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
        before = self.store_names(store)
        proc, _ = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # Advisory: even a successful run banks nothing before stage 4.
        self.assertEqual(self.store_names(store), before)

    def test_dirty_inplace_run_advisory_only(self):
        fix = self.task_setup()
        (fix["src"] / "app.txt").write_text("dirty tracked change\n")
        (fix["src"] / "scratch.txt").write_text("untracked\n")
        self.write_files(fix["src"], {".gitignore": "local.cfg\n"})
        (fix["src"] / "local.cfg").write_text("ignored\n")
        store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
        before = self.store_names(store)
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        checkout = Path(self.read_json(ev / "pre-request.json")
                        ["checkout_dir"])
        self.assertEqual((checkout / "app.txt").read_text(), "v2\n")
        self.assertFalse((checkout / "scratch.txt").exists())
        self.assertFalse((checkout / "local.cfg").exists())
        self.assertFalse((checkout / ".gitignore").exists())
        self.assertEqual(self.store_names(store), before)

    def test_hidden_untracked_input_forces_full(self):
        # CONTRACT-STAGE SCOPE: the fresh worktree excludes hidden untracked
        # inputs by construction (the mechanism); the run is full via the
        # interim no-classifier boundary. A later classifier stage extends
        # this to classification-driven full.
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source(dict(self.baseline_files(c2),
                                    **{"app.txt": "v1\n"}), name="src")
        head = self.git(src, "rev-parse", "HEAD",
                        check=True).stdout.strip()
        self.git(src, "config", "status.showUntrackedFiles", "no",
                 check=True)
        (src / "secret.bin").write_bytes(b"hidden input")
        bank = self.install_bank(src)
        runner = self.write_stub(self.tmp / "stub-run.sh", STUB_RUNNER)
        pair = self.make_pairdir("pair", b"shim-v1", b"proxy-v1")
        env = self.standard_env(outer, runner, checker_remote, pair,
                                "sha256:" + "11" * 32)
        proc, nonce = self.run_bank(bank, head, src, env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(outer, head, nonce)
        checkout = Path(self.read_json(ev / "pre-request.json")
                        ["checkout_dir"])
        self.assertFalse((checkout / "secret.bin").exists())
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")

    def test_ignored_consumed_input_never_bankable(self):
        ignored = ["cabal.project.local", "cabal.project.local.foo",
                   ".pkcs11-check-isolation-state.json",
                   ".pkcs11-check-isolation-policy.json",
                   "report-records/locks"]
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source(dict(self.baseline_files(c2), **{
            "app.txt": "v1\n",
            ".gitignore": ("cabal.project.local*\n"
                           ".pkcs11-check-isolation-*.json\n"
                           "report-records/\n")}), name="src")
        head = self.git(src, "rev-parse", "HEAD",
                        check=True).stdout.strip()
        for rel in ignored:
            target = src / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("mutable\n")
        bank = self.install_bank(src)
        runner = self.write_stub(self.tmp / "stub-run.sh", STUB_RUNNER)
        pair = self.make_pairdir("pair", b"shim-v1", b"proxy-v1")
        env = self.standard_env(outer, runner, checker_remote, pair,
                                "sha256:" + "11" * 32)
        proc, nonce = self.run_bank(bank, head, src, env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(outer, head, nonce)
        checkout = Path(self.read_json(ev / "pre-request.json")
                        ["checkout_dir"])
        for rel in ignored:
            with self.subTest(rel=rel):
                self.assertFalse((checkout / rel).exists())
        # The dev checkout is NEVER bankable, even on a full run.
        store = outer / "ws" / "evidence" / "bank-receipts"
        self.assertFalse(store.exists())
        self.assertEqual(self.read_json(ev / "run-request.json")["mode"],
                         "full")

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
        runner_log = self.parse_stub_log(ev / "stub-runner-log.txt")
        self.assertEqual(runner_log["argv"], "")

    def test_classifier_stdout_grammar_exact(self):
        bodies = {
            # (classifier sh body, expected FINAL mode, expects task flag)
            "task": ("printf '%s\\n' 'mode=task'", "task", True),
            "full-with-reason": (
                "printf '%s\\n' 'mode=full reason=no-previous'",
                "full", False),
            "task-with-reason": (
                "printf '%s\\n' 'mode=task reason=x1-y2'", "task", True),
            "garbage": ("printf '%s\\n' 'hello'", "full", False),
            "bad-mode": ("printf '%s\\n' 'mode=maybe'", "full", False),
            "reason-with-space": (
                "printf '%s\\n' 'mode=task reason=has space'", "full", False),
            "reason-uppercase": (
                "printf '%s\\n' 'mode=task reason=UPPER'", "full", False),
            "empty": ("printf '%s' ''", "full", False),
            "two-lines": (
                "printf '%s\\n' 'mode=task'; printf '%s\\n' 'mode=task'",
                "full", False),
            "nonzero": (
                "printf '%s\\n' 'mode=task'; exit 3", "full", False),
            # Newline-exact legs (binding grammar): the shape without the
            # trailing newline -- or with an extra one -- is garbage.
            "missing-newline": (
                "printf '%s' 'mode=task'", "full", False),
            "missing-newline-reason": (
                "printf '%s' 'mode=task reason=x1'", "full", False),
            "extra-newline": (
                "printf 'mode=task\\n\\n'", "full", False),
        }
        for name, (body, want_mode, want_flag) in bodies.items():
            with self.subTest(name=name):
                fix = self.task_setup(classifier=None)
                stub = ("#!/bin/sh\n# %s\nlog=\"$(dirname "
                        "\"$1\")/stub-classifier-log.txt\"\n"
                        "printf 'saw=%%s\\n' \"$1\" > \"$log\"\n%s\n"
                        % (STUB_SENTINEL, body))
                self.write_stub(fix["src"] / "scripts" / "decide-mode.sh",
                                stub)
                proc, nonce = self.run_bank(fix["bank"], fix["head"],
                                            fix["src"], fix["env"])
                self.assertEqual(proc.returncode, 0, proc.stderr)
                ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
                final = self.read_json(ev / "run-request.json")
                self.assertEqual(final["mode"], want_mode)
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
        self.assertEqual(runner_log["HASKOKI_PROXY_DIR"], str(fix["pair"]))
        self.assertEqual(runner_log["HASKOKI_IMAGE"], "haskoki-dev")
        self.assertEqual(
            self.read_json(ev / "run-request.json")["mode"], "task")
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

    def test_stubs_fixture_only(self):
        for stub in (STUB_CLASSIFIER_COMPARE, STUB_CLASSIFIER_TASK,
                     STUB_RUNNER, STUB_PROBE, STUB_DOCKER):
            self.assertIn(STUB_SENTINEL, stub)
        self.assertFalse((SCRIPTS / "decide-mode.sh").exists())
        for path in sorted(SCRIPTS.iterdir()):
            if path.is_file() and path.name != Path(__file__).name:
                self.assertNotIn(STUB_SENTINEL,
                                 path.read_text(errors="replace"), path.name)
        # The runner default is the production runner, never a stub.
        self.assertIn(': "${HASKOKI_RUNNER_BIN:=scripts/run-gates.sh}"',
                      BANK_RUN.read_text())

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

    def test_no_banking_claims_before_task_4(self):
        fix = self.task_setup()
        store = fix["outer"] / "ws" / "evidence" / "bank-receipts"
        before = self.store_names(store)
        proc, nonce = self.run_bank(fix["bank"], fix["head"], fix["src"],
                                    fix["env"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(fix["outer"], fix["head"], nonce)
        self.assertEqual(
            self.read_json(ev / "run-request.json")["mode"], "task")
        self.assertEqual(self.store_names(store), before)
        self.assertIn("no banking claims until the stage-4 verifier",
                      BANK_RUN.read_text())

    def test_bank_run_git_isolation(self):
        # Through the REAL bank-run.sh: printenv proves the GIT_CONFIG_*
        # assignments; the canary proves the inner /dev/null override; the
        # toplevel proves the fresh checkout. The canary lives in a FIXTURE
        # global-config file; the developer's real ~/.gitconfig is untouched.
        outer = self.make_outer()
        checker_remote, c1, c2 = self.make_checker()
        src = self.make_source(dict(self.baseline_files(c2),
                                    **{"app.txt": "v1\n"}), name="src")
        head = self.git(src, "rev-parse", "HEAD",
                        check=True).stdout.strip()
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
            ["sh", str(BANK_RUN), "--rev", head, "--nonce", nonce],
            cwd=str(src), env={**self.env_base, **env}, capture_output=True,
            text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ev = self.evidence_dir(outer, head, nonce)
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
        # Leg 3: explicit export wins (absolute, other CWD).
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        proc = self.source_setup(
            elsewhere, {"HASKOKI_WS_ROOT": str(outer)})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, str(outer))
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
    CI_PUSH_ROWS = ["hlint-ratchet", "nonroot-storage", "ci-funnel"]
    CI_PR_ROWS = ["pr-aggregator", "ci-install", "unpacked-sdist",
                  "haskell-usdt-bench"]
    PIPE_ROWS = ["default-writer", "manifest-verifier", "fast-lane-env",
                 "merge-consumer"]
    CONTRACT_ROWS = ["controller-contract"]
    COLUMNS = ["local_task", "local_full", "ci_push", "ci_pr", "ci_main"]
    SCOPED_CMD = ("python3 scripts/test-gate-modes.py "
                  "TestControllerContract TestMatrixRow0")

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with open(MATRIX_FILE) as handle:
            cls.matrix = json.load(handle)
        cls.by_key = {row["key"]: row for row in cls.matrix["rows"]}

    def staged_keys(self):
        return (self.LOCAL_TASK_KEYS + self.FULL_ONLY_KEYS
                + self.CI_PUSH_ROWS + self.CI_PR_ROWS + self.PIPE_ROWS
                + self.CONTRACT_ROWS)

    def test_fixtures_derive_from_matrix(self):
        staged = self.staged_keys()
        file_keys = [row["key"] for row in self.matrix["rows"]]
        # Every staged row/command in the suite appears in the file ...
        for key in staged:
            self.assertIn(key, self.by_key)
        for row_key, column in (("controller-contract", "local_task"),
                                ("controller-contract", "local_full"),
                                ("controller-contract", "ci_pr"),
                                ("controller-contract", "ci_main")):
            self.assertEqual(
                self.by_key[row_key]["cells"][column]["cmd"], self.SCOPED_CMD)
        # ... AND the staged-row count EQUALS the file's row count.
        self.assertEqual(sorted(staged), sorted(file_keys))

    def test_matrix_file_is_owner_source(self):
        # Prose owner assignments match the file, cell by cell.
        for key in self.LOCAL_TASK_KEYS:
            row = self.by_key[key]
            want_local = 1 if key == "fast-lane" else 2
            self.assertEqual(row["cells"]["local_task"]["owner"],
                             want_local, key)
            self.assertEqual(row["cells"]["local_full"]["owner"],
                             want_local, key)
            self.assertEqual(row["cells"]["ci_push"]["owner"], 6, key)
            self.assertEqual(row["cells"]["ci_pr"]["owner"], 7, key)
            self.assertEqual(row["cells"]["ci_main"]["owner"], 7, key)
        for key in self.FULL_ONLY_KEYS:
            row = self.by_key[key]
            cell = row["cells"]["local_task"]
            self.assertEqual(cell["owner"], "none", key)
            self.assertTrue(cell["cmd"].startswith("n/a"), key)
            self.assertEqual(row["cells"]["local_full"]["owner"], 2, key)
        for key in self.CI_PUSH_ROWS:
            row = self.by_key[key]
            self.assertEqual(row["cells"]["ci_push"]["owner"], 6, key)
        for key in self.CI_PR_ROWS:
            row = self.by_key[key]
            for column in ("local_task", "local_full", "ci_push"):
                cell = row["cells"][column]
                self.assertEqual(cell["owner"], "none", (key, column))
                self.assertTrue(cell["cmd"].startswith("n/a"),
                                (key, column))
            self.assertEqual(row["cells"]["ci_pr"]["owner"], 7, key)
            self.assertEqual(row["cells"]["ci_main"]["owner"], 7, key)
        owners = {"default-writer": 3, "manifest-verifier": 4,
                  "fast-lane-env": 5, "merge-consumer": 8}
        for key, want in owners.items():
            row = self.by_key[key]
            self.assertEqual(row["cells"]["local_task"]["owner"], want, key)
            self.assertEqual(row["cells"]["local_full"]["owner"], want, key)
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

    def test_task0_fixtures_derive_from_owned_cells(self):
        owned = [(row["key"], column)
                 for row in self.matrix["rows"]
                 for column, cell in row["cells"].items()
                 if cell["owner"] == 0]
        self.assertEqual(
            sorted(owned),
            [("controller-contract", "ci_main"),
             ("controller-contract", "ci_pr"),
             ("controller-contract", "local_full"),
             ("controller-contract", "local_task")])
        for key, column in owned:
            cmd = self.by_key[key]["cells"][column]["cmd"]
            self.assertEqual(cmd, self.SCOPED_CMD)
            # The staged command matches execution (the frozen scoped
            # command, asserted statically -- running it here would
            # recurse into this very suite).
            self.assertEqual(
                shlex.split(cmd),
                ["python3", "scripts/test-gate-modes.py",
                 "TestControllerContract", "TestMatrixRow0"])

    def test_row0_task_set_exact(self):
        self.assertEqual(len(self.LOCAL_TASK_KEYS), 21)
        self.assertEqual(len(set(self.LOCAL_TASK_KEYS)), 21)
        for key in self.LOCAL_TASK_KEYS:
            self.assertIn(key, self.by_key)

    def test_full_only_set_exact(self):
        self.assertEqual(len(self.FULL_ONLY_KEYS), 13)
        self.assertEqual(len(set(self.FULL_ONLY_KEYS)), 13)
        for key in self.FULL_ONLY_KEYS:
            self.assertIn(key, self.by_key)


if __name__ == "__main__":
    unittest.main()
