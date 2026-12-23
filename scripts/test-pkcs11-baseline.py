#!/usr/bin/env python3
"""The baseline check must fail when the lane gets worse."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHECK = Path(__file__).with_name("check-pkcs11-baseline.py")
KNOWN = {"min_passed": 5, "findings": ["test_a.py::x", "test_b.py::y"]}


def report(failed=("test_a.py::x",), **counts):
    summary = {"total": 8, "passed": 5, "failed": len(failed), "xfailed": 0, "skipped": 2,
               "crashed": 0, "incomplete": False, **counts}
    tests = [{"nodeid": "src/testcases/" + n, "outcome": "failed"} for n in failed]
    return {"summary": summary, "units": [{"tests": tests}]}


class Baseline(unittest.TestCase):
    def judge(self, *reports):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for i, doc in enumerate([KNOWN, *reports]):
                paths.append(Path(tmp, f"{i}.json"))
                paths[-1].write_text(json.dumps(doc))
            run = subprocess.run([sys.executable, CHECK, *paths], capture_output=True, text=True)
            return run.returncode, run.stdout + run.stderr

    def test_known_findings_pass_and_fixed_ones_are_named(self):
        rc, out = self.judge(report())
        self.assertEqual(rc, 0, out)
        self.assertIn("no longer failing: test_b.py::y", out)

    def test_shards_add_up(self):
        self.assertEqual(self.judge(report(passed=2), report(("test_b.py::y",), passed=3))[0], 0)

    def test_worse_results_fail(self):
        for bad in (report(("test_c.py::new",)), report(passed=4), report(crashed=1),
                    report(incomplete=True)):
            self.assertEqual(self.judge(bad)[0], 1, bad)


if __name__ == "__main__":
    unittest.main()
