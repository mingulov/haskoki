#!/usr/bin/env python3
"""Compare pkcs11-check reports with the known findings of their lane.

    check-pkcs11-baseline.py spec/pkcs11-check/kat.json results.json [more shards...]

Fails on a new finding, on a crash, timeout or incomplete run, and when fewer
tests pass than the baseline says (tests that vanish or start to skip). A
finding that no longer fails is reported so the file can be shortened; it is
not an error. To accept a deliberate change add --update.
"""
import json
import sys

BROKEN = ("crashed", "timeout", "error", "xpassed", "child_crash", "child_timeout",
          "crash_limited", "incomplete")


def read(paths):
    """Merged (summary counts, failed test ids) of one or more shards."""
    total, failed = {}, set()
    for path in paths:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        for key, n in doc["summary"].items():
            total[key] = total.get(key, 0) + int(n)
        failed |= {t["nodeid"].split("testcases/")[-1] for unit in doc["units"]
                   for t in unit.get("tests", []) if t["outcome"] == "failed"}
    return total, sorted(failed)


def compare(total, failed, known):
    expected = set(known["findings"])
    errors = [f"new finding: {n}" for n in failed if n not in expected]
    notes = [f"no longer failing: {n}" for n in sorted(expected - set(failed))]
    if len(failed) != total["failed"]:
        errors.append(f"{total['failed']} failures in the summary, {len(failed)} listed")
    errors += [f"{key}: {total[key]}" for key in BROKEN if total.get(key)]
    if total["passed"] < known["min_passed"]:
        errors.append(f"only {total['passed']} tests passed, expected at least {known['min_passed']}")
    return errors, notes


def main(argv):
    args = [a for a in argv if a != "--update"]
    if len(args) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    total, failed = read(args[1:])
    if "--update" in argv:
        with open(args[0], "w", encoding="utf-8") as f:
            # A few timing tests pass or skip by chance.
            json.dump({"min_passed": total["passed"] - 5, "findings": failed}, f, indent=1)
            f.write("\n")
        print(f"wrote {args[0]}: {len(failed)} findings, {total['passed']} passed")
        return 0
    with open(args[0], encoding="utf-8") as f:
        errors, notes = compare(total, failed, json.load(f))
    print(f"{total['total']} tests: {total['passed']} passed, {total['failed']} failed, "
          f"{total['xfailed']} xfailed, {total['skipped']} skipped")
    print("\n".join(notes + errors + ["baseline: " + ("FAIL" if errors else "ok")]))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
