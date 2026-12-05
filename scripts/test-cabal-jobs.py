#!/usr/bin/env python3
"""Integration tests for adaptive cabal jobs (Phase 3 Task 2c).

Verifies the run-gates.sh wiring (the helper's own policy is
covered by Task 2b's scripts/test-gate-concurrency.py and is NOT
duplicated here):
  (a) plan flags: the build, hook list-bin and test cabal
      invocations in run-gates.sh carry identical
      --enable-tests --enable-benchmarks configure flags, so the
      test run reuses the build's plan (check-cabal-plan.py
      asserts the zero-reconfigure outcome on the log);
  (b) jobs: the CABAL-JOBS block below is extracted VERBATIM from
      run-gates.sh and executed with fake load inputs: the
      HASKOKI_JOBS value selects (HASKOKI_MAX_SLOTS never leaks
      in), both cabal docker lines interpolate the selected
      value as --jobs=, and the evidence log records the value
      plus the inputs.

Run: python3 scripts/test-cabal-jobs.py
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RUN_GATES = REPO / "scripts" / "run-gates.sh"

BEGIN = "# CABAL-JOBS-BEGIN"
END = "# CABAL-JOBS-END"

GB = 1024 * 1024  # KiB per GiB

# The cabal invocations that share one build plan, in gate order
# (Cabal-9341: the forced build stays before the tests; the hook
# list-bin stays between them).
PLAN_INVOCATIONS = ["cabal build", "cabal list-bin", "cabal test"]
PLAN_FLAGS = ["--enable-tests", "--enable-benchmarks"]


class CabalJobsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.env = dict(os.environ)
        for name in [k for k in self.env
                     if k in ("HASKOKI_MAX_SLOTS", "HASKOKI_JOBS")
                     or k.startswith("HASKOKI_FAKE_")]:
            del self.env[name]

    def gates_text(self):
        return RUN_GATES.read_text()

    def code_lines(self):
        return [ln for ln in self.gates_text().splitlines()
                if not ln.strip().startswith("#")]

    def invocation_lines(self):
        """Actual cabal docker lines up to and including `cabal test`
        (echo banners, failure messages and the post-test bench/sdist
        legs are out of scope: only the build -> hook -> test
        sequence shares the timed plan)."""
        runs = [ln for ln in self.code_lines() if "docker run" in ln]
        tests = [i for i, ln in enumerate(runs) if "cabal test" in ln]
        self.assertTrue(tests, "run-gates.sh no longer runs `cabal test`")
        return runs[:tests[0] + 1]

    def test_plan_flags_match_across_invocations(self):
        found = {}
        for line in self.invocation_lines():
            for inv in PLAN_INVOCATIONS:
                if inv in line:
                    found.setdefault(inv, []).append(line)
        for inv in PLAN_INVOCATIONS:
            self.assertIn(inv, found,
                          f"run-gates.sh no longer runs `{inv}` "
                          f"(wire the plan flags there)")
        for inv in PLAN_INVOCATIONS:
            for flag in PLAN_FLAGS:
                for line in found[inv]:
                    self.assertIn(
                        flag, line,
                        f"`{inv}` line lacks {flag} (plans diverge):\n{line}")

    def test_hook_and_build_before_test_order_kept(self):
        lines = self.invocation_lines()
        build_at = next(i for i, ln in enumerate(lines)
                        if "cabal build" in ln)
        hook_at = next(i for i, ln in enumerate(lines)
                       if "cabal list-bin" in ln)
        test_at = next(i for i, ln in enumerate(lines)
                       if "cabal test" in ln)
        self.assertGreater(hook_at, build_at,
                           "hook list-bin must stay after the forced build")
        self.assertGreater(test_at, hook_at,
                           "cabal test must stay after the hook gate")

    def extract_jobs_block(self):
        text = self.gates_text()
        start = text.find(BEGIN)
        end = text.find(END)
        self.assertGreaterEqual(
            start, 0,
            "run-gates.sh has no CABAL-JOBS block "
            "(wire the helper call there)")
        self.assertGreater(end, start, "CABAL-JOBS block is unterminated")
        first_line_end = text.find("\n", start)
        return text[first_line_end + 1:end].strip() + "\n"

    def run_jobs_block(self, **env):
        block = self.extract_jobs_block()
        (self.work / "scripts").symlink_to(REPO / "scripts",
                                           target_is_directory=True)
        script = block + 'echo "SELECTED=$CABAL_JOBS"\n'
        proc = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", script],
            env=dict(self.env, **env), text=True, cwd=self.work,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        return proc

    def selected(self, proc):
        self.assertEqual(proc.returncode, 0,
                         f"jobs block failed: rc={proc.returncode}\n"
                         f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        for line in proc.stdout.splitlines():
            if line.startswith("SELECTED="):
                value = line.split("=", 1)[1]
                self.assertTrue(value.isdigit() and int(value) > 0,
                                f"selected jobs must be a positive "
                                f"integer, got: {value!r}")
                return int(value)
        self.fail(f"jobs block printed no SELECTED line:\n{proc.stdout}")

    def log_text(self):
        log = self.work / "gate-concurrency.log"
        self.assertTrue(log.is_file(),
                        "jobs block recorded no gate-concurrency.log")
        return log.read_text()

    def test_jobs_override_selects_and_isolates_max_slots(self):
        proc = self.run_jobs_block(HASKOKI_JOBS="7", HASKOKI_MAX_SLOTS="1")
        self.assertEqual(self.selected(proc), 7)
        log = self.log_text()
        self.assertIn("var=HASKOKI_JOBS", log)
        self.assertIn("slots=7", log)
        self.assertIn("reason=override", log)

    def test_jobs_idle_band_selects_and_records_inputs(self):
        proc = self.run_jobs_block(HASKOKI_FAKE_NPROC="8",
                                   HASKOKI_FAKE_LOADAVG="0.50",
                                   HASKOKI_FAKE_MEMAVAIL_KB=str(16 * GB))
        self.assertEqual(self.selected(proc), 3)
        log = self.log_text()
        for field in ("slots=3", "nproc=8", "load1=0.50",
                      "memavail_kb=%d" % (16 * GB), "reason=idle"):
            self.assertIn(field, log)

    def test_jobs_loaded_band_selects_two(self):
        proc = self.run_jobs_block(HASKOKI_FAKE_NPROC="8",
                                   HASKOKI_FAKE_LOADAVG="7.90",
                                   HASKOKI_FAKE_MEMAVAIL_KB=str(16 * GB))
        self.assertEqual(self.selected(proc), 2)
        self.assertIn("slots=2", self.log_text())

    def test_jobs_value_reaches_both_cabal_invocations(self):
        build_lines = [ln for ln in self.invocation_lines()
                       if "cabal build" in ln]
        test_lines = [ln for ln in self.invocation_lines()
                      if "cabal test" in ln]
        self.assertTrue(build_lines and test_lines)
        for line in build_lines + test_lines:
            self.assertIn(
                "--jobs=$CABAL_JOBS", line,
                f"cabal line does not take the selected jobs value:\n{line}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
