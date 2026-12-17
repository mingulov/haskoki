#!/usr/bin/env python3
"""Contract test for the advisory push workflow (push-fast.yml).

Build-free, stdlib only. `violations()` returns the list of broken
rules for a push-fast.yml text; the real file must have none, and
each mutant (secret added, baseline check removed, ...) must be
caught, so a weakened workflow cannot pass silently.
"""
import importlib.util
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CI = REPO / ".github" / "workflows" / "ci.yml"
PUSH_FAST = REPO / ".github" / "workflows" / "push-fast.yml"
PINNED = REPO / "scripts" / "check-actions-pinned.py"
JOBS = {"haskell", "c-drivers", "bundle", "fast"}
BASELINE_CMD = ("python3 scripts/check-pkcs11-baseline.py "
                "pkcs11-fast-results.json")


def load_parity():
    spec = importlib.util.spec_from_file_location(
        "check_gates_parity", str(REPO / "scripts" / "check-gates-parity.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PARITY = load_parity()


def top_section(text, name):
    m = re.search(r"^%s:[ \t]*\n" % re.escape(name), text, re.M)
    if not m:
        return None
    rest = text[m.end():]
    end = re.search(r"^\S", rest, re.M)
    return rest[:end.start()] if end else rest


def code_lines(block):
    return [ln.strip() for ln in block.splitlines()
            if ln.strip() and not ln.strip().startswith("#")]


def step_text(job, name):
    m = re.search(r"^      - name: %s[ \t]*\n(.*?)(?=^      - |\Z)"
                  % re.escape(name), job, re.M | re.S)
    return m.group(0) if m else None


def violations(text, ci_text):
    bad = []
    on = top_section(text, "on")
    if on is None or code_lines(on) != ["push:", 'branches-ignore: ["main"]']:
        bad.append("trigger is not exactly push/branches-ignore [main]")
    if re.search(r"workflow_dispatch|pull_request|schedule|workflow_run|"
                 r"^ {2,4}tags:", text, re.M):
        bad.append("forbidden trigger (dispatch/PR/tags/schedule)")
    perms = top_section(text, "permissions")
    if perms is None or code_lines(perms) != ["contents: read"]:
        bad.append("permissions are not exactly contents: read")
    if re.search(r":\s*write\b", text):
        bad.append("write permission present")
    if re.search(r"secrets\.|GITHUB_TOKEN", text):
        bad.append("secret or token reference")
    conc = top_section(text, "concurrency") or ""
    if "github.ref" not in conc or "cancel-in-progress: true" not in conc:
        bad.append("concurrency is not per-ref with cancel-in-progress")
    names = set(re.findall(r"^  ([A-Za-z0-9_-]+):[ \t]*$",
                           top_section(text, "jobs") or "", re.M))
    if names != JOBS:
        bad.append("job set is %s, want %s" % (sorted(names), sorted(JOBS)))
    for j in sorted(names & JOBS):
        block = PARITY.job_block(text, j)
        if "    name: Push fast / %s\n" % j not in block:
            bad.append("job %s lacks display name 'Push fast / %s'" % (j, j))
        if j != "fast" and re.search(r"^    needs:", block, re.M):
            bad.append("job %s must start in parallel (no needs)" % j)
    fast = PARITY.job_block(text, "fast")
    if not re.search(r"^    needs: (bundle|\[.*\bbundle\b.*\])[ \t]*$", fast,
                     re.M):
        bad.append("fast does not need bundle")
    ci_static = step_text(PARITY.job_block(ci_text, "haskell"),
                          "Static gates (build-free)")
    pf_static = step_text(PARITY.job_block(text, "haskell"),
                          "Static gates (build-free)")
    if ci_static is None or ci_static != pf_static:
        bad.append("marked static step differs from ci.yml's")
    base = step_text(fast, "Diff against frozen baseline")
    ci_fast = PARITY.job_block(ci_text, "pkcs11-fast")
    ci_base = step_text(ci_fast, "Diff against frozen baseline")
    if base is None or BASELINE_CMD not in base or base != ci_base:
        bad.append("fast baseline check missing or weaker than ci.yml's")
    if base and re.search(r"continue-on-error|\|\|\s*(true|:)", base):
        bad.append("baseline check is non-fatal")
    if re.search(r"continue-on-error", fast):
        bad.append("fast job has continue-on-error")
    lane = step_text(fast, "Run fast lane")
    if lane is None or "ci-pkcs11-lane.sh fast" not in lane:
        bad.append("fast lane invocation missing")
    return bad


class PushFastTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = PUSH_FAST.read_text()
        cls.ci = CI.read_text()

    def test_real_file_has_no_violations(self):
        self.assertEqual(violations(self.text, self.ci), [])

    def test_every_uses_is_pinned(self):
        r = subprocess.run([sys.executable, str(PINNED), str(PUSH_FAST)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_unpinned_action_is_caught_by_pin_gate(self):
        import tempfile
        mutant = self.text.replace(
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
            "actions/checkout@v7", 1)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "push-fast.yml"
            p.write_text(mutant)
            r = subprocess.run([sys.executable, str(PINNED), str(p)],
                               capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)

    def test_mutants_are_caught(self):
        t = self.text
        base_step = step_text(PARITY.job_block(t, "fast"),
                              "Diff against frozen baseline")
        static = step_text(PARITY.job_block(t, "haskell"),
                           "Static gates (build-free)")
        mutants = {
            "secret added": t.replace(
                "  LANG: C.UTF-8\n",
                "  LANG: C.UTF-8\n  X: ${{ secrets.FOO }}\n", 1),
            "baseline check removed": t.replace(base_step, ""),
            "baseline check weakened": t.replace(
                BASELINE_CMD, BASELINE_CMD + " || true", 1),
            "fast loses needs": t.replace("    needs: bundle\n", "", 1),
            "dispatch added": t.replace(
                "  push:\n", "  workflow_dispatch:\n  push:\n", 1),
            "tags added": t.replace(
                'branches-ignore: ["main"]\n',
                'branches-ignore: ["main"]\n    tags: ["**"]\n', 1),
            "pull_request added": t.replace(
                "  push:\n", "  pull_request:\n  push:\n", 1),
            "branches filter changed": t.replace(
                'branches-ignore: ["main"]', 'branches: ["main"]', 1),
            "write permission": t.replace(
                "  contents: read\n", "  contents: write\n", 1),
            "job removed": t.replace("  c-drivers:\n", "  c-drivers-x:\n", 1),
            "static step drifted": t.replace(
                static, static.replace("check-docs ", "", 1)),
            "bundle gets needs": t.replace(
                "  bundle:\n", "  bundle:\n    needs: haskell\n", 1),
            "display name lost": t.replace("Push fast / bundle", "bundle", 1),
            "cancel-in-progress off": t.replace(
                "cancel-in-progress: true", "cancel-in-progress: false", 1),
        }
        for label, mutant in mutants.items():
            self.assertNotEqual(mutant, t, "mutant did not change: " + label)
            self.assertTrue(violations(mutant, self.ci),
                            "mutant not caught: " + label)

    def test_no_over_fix_control(self):
        # A harmless comment edit outside the guarded blocks stays clean.
        mutant = self.text.replace("name: Push fast\n",
                                   "name: Push fast\n# note\n", 1)
        self.assertNotEqual(mutant, self.text)
        self.assertEqual(violations(mutant, self.ci), [])


if __name__ == "__main__":
    unittest.main()
