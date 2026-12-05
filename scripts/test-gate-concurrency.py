#!/usr/bin/env python3
"""Unit tests for scripts/gate-concurrency.sh (Phase 3 Task 2b).

The helper prints one slot count to stdout and appends the
inputs + decision to <evidence-dir>/gate-concurrency.log. Fake
inputs (HASKOKI_FAKE_*) replace the live /proc reads so the load
policy pins to exact bands; every fake is marked in the log.

Run: python3 scripts/test-gate-concurrency.py
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HELPER = REPO / "scripts" / "gate-concurrency.sh"

GB = 1024 * 1024  # KiB per GiB
IDLE_MEM_KB = 8 * GB  # recorded idle-band floor (helper header)


class GateConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.evidence = self.work / "evidence"
        self.evidence.mkdir()
        self.env = dict(os.environ)
        for name in [k for k in self.env
                     if k in ("HASKOKI_MAX_SLOTS", "HASKOKI_JOBS")
                     or k.startswith("HASKOKI_FAKE_")]:
            del self.env[name]

    def slots(self, var="HASKOKI_MAX_SLOTS", ev=None, **env):
        proc = subprocess.run(
            ["sh", str(HELPER), var, str(self.evidence if ev is None else ev)],
            env=dict(self.env, **env), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        out = proc.stdout.strip()
        self.assertTrue(out.isdigit(), f"stdout must be one integer, got: {out!r}")
        return int(out), proc.stdout

    def log_text(self):
        return (self.evidence / "gate-concurrency.log").read_text()

    def test_missing_args_refused(self):
        proc = subprocess.run(["sh", str(HELPER)], env=self.env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("usage", proc.stdout.lower())

    def test_unknown_override_var_refused(self):
        proc = subprocess.run(["sh", str(HELPER), "HASKOKI_BOGUS", str(self.evidence)],
                              env=self.env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("HASKOKI_BOGUS", proc.stdout)

    def test_idle_inputs_yield_three(self):
        n, _ = self.slots(HASKOKI_FAKE_NPROC="8", HASKOKI_FAKE_LOADAVG="1.50",
                          HASKOKI_FAKE_MEMAVAIL_KB=str(20 * GB))
        self.assertEqual(n, 3)

    def test_loaded_inputs_yield_two(self):
        n, _ = self.slots(HASKOKI_FAKE_NPROC="8", HASKOKI_FAKE_LOADAVG="7.00",
                          HASKOKI_FAKE_MEMAVAIL_KB=str(20 * GB))
        self.assertEqual(n, 2)

    def test_low_memory_yields_two_despite_idle_load(self):
        n, _ = self.slots(HASKOKI_FAKE_NPROC="8", HASKOKI_FAKE_LOADAVG="0.50",
                          HASKOKI_FAKE_MEMAVAIL_KB=str(1 * GB))
        self.assertEqual(n, 2)

    def test_load_band_boundary(self):
        kw = dict(HASKOKI_FAKE_NPROC="8", HASKOKI_FAKE_MEMAVAIL_KB=str(20 * GB))
        n, _ = self.slots(HASKOKI_FAKE_LOADAVG="3.99", **kw)
        self.assertEqual(n, 3)
        n, _ = self.slots(HASKOKI_FAKE_LOADAVG="4.00", **kw)
        self.assertEqual(n, 2)

    def test_memory_band_boundary(self):
        kw = dict(HASKOKI_FAKE_NPROC="8", HASKOKI_FAKE_LOADAVG="0.50")
        n, _ = self.slots(HASKOKI_FAKE_MEMAVAIL_KB=str(IDLE_MEM_KB), **kw)
        self.assertEqual(n, 3)
        n, _ = self.slots(HASKOKI_FAKE_MEMAVAIL_KB=str(IDLE_MEM_KB - 1), **kw)
        self.assertEqual(n, 2)

    def test_max_slots_override_honored(self):
        n, _ = self.slots(HASKOKI_MAX_SLOTS="1", HASKOKI_FAKE_NPROC="8",
                          HASKOKI_FAKE_LOADAVG="7.00",
                          HASKOKI_FAKE_MEMAVAIL_KB=str(20 * GB))
        self.assertEqual(n, 1)
        self.assertIn("override", self.log_text())

    def test_jobs_override_honored_for_jobs_var(self):
        n, _ = self.slots("HASKOKI_JOBS", HASKOKI_JOBS="6", HASKOKI_FAKE_NPROC="8",
                          HASKOKI_FAKE_LOADAVG="7.00",
                          HASKOKI_FAKE_MEMAVAIL_KB=str(20 * GB))
        self.assertEqual(n, 6)
        self.assertIn("override", self.log_text())

    def test_other_override_var_is_ignored(self):
        n, _ = self.slots("HASKOKI_JOBS", HASKOKI_MAX_SLOTS="1",
                          HASKOKI_FAKE_NPROC="8", HASKOKI_FAKE_LOADAVG="7.00",
                          HASKOKI_FAKE_MEMAVAIL_KB=str(20 * GB))
        self.assertEqual(n, 2)
        self.assertNotIn("override", self.log_text())

    def test_invalid_override_falls_through_to_policy(self):
        for bad in ("banana", "0", "-3", "2x", ""):
            with self.subTest(override=bad):
                n, _ = self.slots(HASKOKI_MAX_SLOTS=bad, HASKOKI_FAKE_NPROC="8",
                                  HASKOKI_FAKE_LOADAVG="7.00",
                                  HASKOKI_FAKE_MEMAVAIL_KB=str(20 * GB))
                self.assertEqual(n, 2)
                self.assertIn("override-invalid", self.log_text())

    def test_floor_single_cpu_host(self):
        n, _ = self.slots(HASKOKI_FAKE_NPROC="1", HASKOKI_FAKE_LOADAVG="0.10",
                          HASKOKI_FAKE_MEMAVAIL_KB=str(20 * GB))
        self.assertEqual(n, 1)

    def test_cap_small_host(self):
        n, _ = self.slots(HASKOKI_FAKE_NPROC="2", HASKOKI_FAKE_LOADAVG="0.10",
                          HASKOKI_FAKE_MEMAVAIL_KB=str(20 * GB))
        self.assertEqual(n, 2)

    def test_decision_logged_with_inputs(self):
        self.slots(HASKOKI_FAKE_NPROC="8", HASKOKI_FAKE_LOADAVG="1.50",
                    HASKOKI_FAKE_MEMAVAIL_KB=str(20 * GB))
        log = self.log_text()
        for token in ("nproc=8", "load1=1.50", f"memavail_kb={20 * GB}",
                      "fake-inputs", "slots=3", "reason="):
            self.assertIn(token, log)

    def test_live_reads_logged_without_fake_marker(self):
        self.slots()
        log = self.log_text()
        self.assertNotIn("fake-inputs", log)
        self.assertIn("slots=", log)

    def test_unwritable_evidence_dir_still_prints_slots(self):
        blocker = self.work / "blocker"
        blocker.write_text("not a dir")
        n, _ = self.slots(ev=blocker, HASKOKI_FAKE_NPROC="8",
                          HASKOKI_FAKE_LOADAVG="7.00",
                          HASKOKI_FAKE_MEMAVAIL_KB=str(20 * GB))
        self.assertEqual(n, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
