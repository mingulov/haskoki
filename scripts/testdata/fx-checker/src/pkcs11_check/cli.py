"""FIXTURE checker CLI (Task 2f hermetic-lane tests).

NOT the real pkcs11-check: speaks the lane-facing `doctor`/`test`
subset with deterministic outputs. Files directly inside DATA_DIR
surface as passed vector IDs (plumbing proof that DATA_DIR content
reaches the lane).
"""

import json
import os
import sys

BASE_UNITS = (
    ("fx/unit_a.py", (
        ("fx/unit_a.py::TestA::test_one", "passed", ""),
        ("fx/unit_a.py::TestA::test_two", "passed", ""),
        ("fx/unit_a.py::TestA::test_three", "failed", "fx fail"),
        ("fx/unit_a.py::TestA::test_four", "skipped", "fx skip"),
    )),
    ("fx/unit_b.py", (
        ("fx/unit_b.py::TestB::test_one", "passed", ""),
        ("fx/unit_b.py::TestB::test_two", "xfailed", "fx xfail"),
        ("fx/unit_b.py::TestB::test_three", "passed", ""),
        ("fx/unit_b.py::TestB::test_four", "passed", ""),
    )),
)

COUNT_KEYS = ("passed", "failed", "skipped", "xfailed", "xpassed",
              "error", "crashed", "timeout", "crash_limited")


def _data_dir():
    return os.environ.get("PKCS11_CHECK_DATA_DIR", "")


def _selection():
    """(units, truncated): base set + DATA_DIR vector files."""
    data = _data_dir()
    vectors = []
    if data and os.path.isdir(data):
        for name in sorted(os.listdir(data)):
            full = os.path.join(data, name)
            if os.path.isfile(full):
                vectors.append("vectors/%s" % name)
    units = [(target, [(nodeid, outcome) for nodeid, outcome, _ in tests])
             for target, tests in BASE_UNITS]
    if vectors:
        units.append(("fx/vectors.py",
                      [(nodeid, "passed") for nodeid in vectors]))
    return units, False


def _get_flag(argv, name):
    for index, token in enumerate(argv):
        if token == name and index + 1 < len(argv):
            return argv[index + 1]
    return None


def cmd_doctor(argv):
    module = _get_flag(argv, "--module")
    if not module:
        print("fx-checker: doctor needs --module", file=sys.stderr)
        return 2
    print("fx doctor ok: module=%s data=%s"
          % (module, _data_dir() or "unset"))
    return 0


def cmd_test(argv):
    module = _get_flag(argv, "--module")
    stage = _get_flag(argv, "--output-file")
    marker = _get_flag(argv, "--marker")
    pin = _get_flag(argv, "--pin")
    so_pin = _get_flag(argv, "--so-pin")
    if not module or not stage:
        print("fx-checker: test needs --module + --output-file",
              file=sys.stderr)
        return 2
    units, truncated = _selection()
    doc_units = []
    summary = {key: 0 for key in COUNT_KEYS}
    summary["child_crash"] = 0
    summary["child_timeout"] = 0
    for target, tests in units:
        counts = {key: 0 for key in COUNT_KEYS}
        entries = []
        for nodeid, outcome in tests:
            counts[outcome] += 1
            summary[outcome] += 1
            # tests[] carries failed/xfailed only (real-lane shape:
            # the baseline gate rejects passed/skipped entries).
            if outcome in ("failed", "xfailed"):
                entries.append({"nodeid": nodeid, "outcome": outcome})
        badn = sum(counts[key] for key in
                   ("failed", "error", "crashed", "timeout"))
        failed = badn > 0
        unit = {"target": target,
                "status": "failed" if failed else "passed",
                "returncode": 1 if failed else 0,
                "counts": counts}
        if counts["skipped"]:
            unit["skip_reasons"] = {"fixture-skip": counts["skipped"]}
        if not truncated:
            unit["tests"] = entries
        doc_units.append(unit)
    summary["total"] = sum(summary[key] for key in COUNT_KEYS)
    summary["incomplete"] = False
    doc = {"tool": "pkcs11-check", "kind": "test-run",
           "summary": summary, "units": doc_units,
           "provenance": {
               "framework": {"version": "fx-1.0", "source": "fixture"},
               "environment": {"interface": "3.2", "slots": 1}}}
    with open(stage, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=1, sort_keys=True)
        handle.write("\n")
    print("fx test ok: marker=%s pin=%s so-pin=%s total=%d"
          % (marker, pin, so_pin, summary["total"]))
    return 1 if summary["failed"] else 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in ("doctor", "test"):
        print("fx-checker: want doctor|test", file=sys.stderr)
        return 2
    command, rest = argv[0], argv[1:]
    if command == "doctor":
        return cmd_doctor(rest)
    return cmd_test(rest)


if __name__ == "__main__":
    raise SystemExit(main())
