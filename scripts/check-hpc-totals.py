#!/usr/bin/env python3
"""HPC ratchet-lite: fail the hpc lane only when a per-library total drops.

Reads the two library totals files written by the `Per-library reports +
HTML` step of `.github/workflows/hpc.yml` (`hpc/total-haskoki-core.txt`
and `hpc/total-haskoki.txt`) and compares the used-counts against the
committed floor in `spec/hpc-totals.json`.

Rule: every fresh used-count must be greater than or equal to its
committed floor. A rise passes (bank it with a deliberate baseline-bump
commit); any drop fails naming the library, metric, and counts. Missing
files, unparsable totals, or a baseline missing a library/metric fail
loud: a silent pass would void the ratchet.

STDLIB ONLY. Run from the repo root (the workflow checks out the repo,
so the committed floor travels with the comparison):
  python3 scripts/check-hpc-totals.py
  python3 scripts/check-hpc-totals.py --self-test
"""
import argparse
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FLOOR_PATH = REPO / "spec" / "hpc-totals.json"
SCHEMA = "haskoki-hpc-totals/1"

# Totals file per library, relative to the repo root (the workflow
# writes them into hpc/ beside the combined .tix).
TOTALS = {
    "haskoki-core": "hpc/total-haskoki-core.txt",
    "haskoki": "hpc/total-haskoki.txt",
}

# hpc report headline rows, e.g. " 86% expressions used (1234/1434)".
METRICS = {
    "expressions": re.compile(r"(\d+)% expressions used \((\d+)/(\d+)\)"),
    "alternatives": re.compile(r"(\d+)% alternatives used \((\d+)/(\d+)\)"),
}


def parse_totals(text, label):
    """Return {metric: (used, total)} or raise ValueError naming the gap."""
    found = {}
    for metric, rx in METRICS.items():
        m = rx.search(text)
        if not m:
            raise ValueError("%s: no '%s used' row" % (label, metric))
        found[metric] = (int(m.group(2)), int(m.group(3)))
    return found


def load_floor(path):
    """Return {lib: {metric: (used, total)}} or raise ValueError."""
    try:
        doc = json.loads(Path(path).read_text())
    except FileNotFoundError:
        raise ValueError("committed floor missing: %s" % path)
    except json.JSONDecodeError as e:
        raise ValueError("committed floor is not JSON: %s (%s)" % (path, e))
    if doc.get("schema") != SCHEMA:
        raise ValueError("floor schema is %r, want %r" % (doc.get("schema"), SCHEMA))
    libs = doc.get("libraries")
    if not isinstance(libs, dict):
        raise ValueError("floor has no 'libraries' mapping")
    floor = {}
    for lib in TOTALS:
        entry = libs.get(lib)
        if not isinstance(entry, dict):
            raise ValueError("floor has no entry for library %r" % lib)
        floor[lib] = {}
        for metric in METRICS:
            cell = entry.get(metric)
            if (not isinstance(cell, dict)
                    or not isinstance(cell.get("used"), int)
                    or not isinstance(cell.get("total"), int)):
                raise ValueError(
                    "floor entry %s/%s lacks int used/total" % (lib, metric))
            floor[lib][metric] = (cell["used"], cell["total"])
    return floor


def compare(floor, fresh):
    """Return a list of drop lines (empty means the ratchet holds)."""
    drops = []
    for lib in TOTALS:
        for metric in METRICS:
            base_used, base_total = floor[lib][metric]
            new_used, new_total = fresh[lib][metric]
            if new_used < base_used:
                drops.append(
                    "%s %s: fresh used %d < floor %d "
                    "(totals %d -> %d)" % (
                        lib, metric, new_used, base_used,
                        base_total, new_total))
    return drops


def main():
    try:
        floor = load_floor(FLOOR_PATH)
    except ValueError as e:
        print("hpc-totals: FAIL: %s" % e)
        return 1
    fresh = {}
    for lib, rel in TOTALS.items():
        path = REPO / rel
        if not path.is_file():
            print("hpc-totals: FAIL: totals file missing: %s" % rel)
            return 1
        try:
            fresh[lib] = parse_totals(path.read_text(), rel)
        except ValueError as e:
            print("hpc-totals: FAIL: %s" % e)
            return 1
    drops = compare(floor, fresh)
    if drops:
        for line in drops:
            print("hpc-totals: FAIL: drop: %s" % line)
        print("hpc-totals: FAIL: %d metric(s) below the committed floor; "
              "restore coverage or bump %s deliberately"
              % (len(drops), FLOOR_PATH.relative_to(REPO)))
        return 1
    print("hpc-totals: OK: all %d per-library totals at or above the floor"
          % (len(TOTALS) * len(METRICS)))
    return 0


def self_test():
    """Mutation controls: drops fail, equality and rises pass, gaps fail loud."""
    fails = []
    ran = []

    def expect(name, cond, detail=""):
        ran.append(name)
        print("%s: self-test: %s" % ("PASS" if cond else "FAIL", name)
              + (": %s" % detail if detail and not cond else ""))
        if not cond:
            fails.append(name)

    good = (" 86% expressions used (1234/1434)\n"
            " 70% boolean coverage (56/80)\n"
            " 75% alternatives used (60/80)\n")
    parsed = parse_totals(good, "fixture")
    expect("parses both rows",
           parsed == {"expressions": (1234, 1434), "alternatives": (60, 80)},
           repr(parsed))
    try:
        parse_totals(" 86% expressions used (1/2)\n", "short")
        expect("missing row fails loud", False, "no error raised")
    except ValueError:
        expect("missing row fails loud", True)
    try:
        parse_totals("no numbers here\n", "junk")
        expect("junk fails loud", False, "no error raised")
    except ValueError:
        expect("junk fails loud", True)

    floor = {"haskoki-core": {"expressions": (100, 200),
                              "alternatives": (10, 20)},
             "haskoki": {"expressions": (300, 400),
                         "alternatives": (30, 40)}}
    expect("equal holds", compare(floor, floor) == [])
    rise = {"haskoki-core": {"expressions": (101, 200),
                             "alternatives": (10, 20)},
            "haskoki": {"expressions": (300, 400),
                        "alternatives": (31, 40)}}
    expect("rise holds", compare(floor, rise) == [])
    drop = {"haskoki-core": {"expressions": (99, 200),
                             "alternatives": (10, 20)},
            "haskoki": {"expressions": (300, 400),
                        "alternatives": (30, 40)}}
    drops = compare(floor, drop)
    expect("drop fails naming the cell",
           len(drops) == 1 and "haskoki-core expressions" in drops[0]
           and "99" in drops[0] and "100" in drops[0],
           repr(drops))
    other = {"haskoki-core": {"expressions": (100, 200),
                              "alternatives": (10, 20)},
             "haskoki": {"expressions": (300, 400),
                         "alternatives": (29, 40)}}
    expect("second-library drop fails",
           len(compare(floor, other)) == 1)

    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        missing = Path(tmp) / "absent.json"
        try:
            load_floor(missing)
            expect("missing floor fails loud", False, "no error raised")
        except ValueError:
            expect("missing floor fails loud", True)
        bad = Path(tmp) / "bad.json"
        bad.write_text("{not json")
        try:
            load_floor(bad)
            expect("malformed floor fails loud", False, "no error raised")
        except ValueError:
            expect("malformed floor fails loud", True)
        short = Path(tmp) / "short.json"
        short.write_text(json.dumps({"schema": SCHEMA, "libraries": {}}))
        try:
            load_floor(short)
            expect("floor without libraries fails loud", False,
                   "no error raised")
        except ValueError:
            expect("floor without libraries fails loud", True)
        roundtrip = Path(tmp) / "floor.json"
        roundtrip.write_text(json.dumps({
            "schema": SCHEMA,
            "libraries": {
                "haskoki-core": {"expressions": {"used": 100, "total": 200},
                                 "alternatives": {"used": 10, "total": 20}},
                "haskoki": {"expressions": {"used": 300, "total": 400},
                            "alternatives": {"used": 30, "total": 40}}}}))
        expect("floor roundtrip", load_floor(roundtrip) == floor)

    if fails:
        print("hpc-totals self-test: FAIL (%s)" % ", ".join(fails))
        return 1
    print("hpc-totals self-test: OK (%d controls)" % len(ran))
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="HPC ratchet-lite compare.")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        sys.exit(self_test())
    sys.exit(main())
