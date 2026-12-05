#!/usr/bin/env python3
"""Cabal plan-alignment probe (Phase 3 Task 2c).

`cabal test` must reuse the clean build's plan, not reconfigure it:
every "(configuration changed)" line in the test log means the
build and test invocations disagree on configure flags and a
second compilation ran. The gate fails when the count is not zero.

STDLIB ONLY. Run from anywhere:
  python3 scripts/check-cabal-plan.py --scan-log haskell-test.log
  python3 scripts/check-cabal-plan.py --self-test
"""
import argparse
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

RECONFIGURE_MARK = "(configuration changed)"


def count_reconfigures(text):
    """Lines naming a reconfigured component (cabal's marker)."""
    return [ln for ln in text.splitlines() if RECONFIGURE_MARK in ln]


def scan_log(path):
    """(ok, message): ok iff the log exists and names zero reconfigures."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return False, "cabal-plan: FAIL: cannot read %s: %s" % (path, exc)
    hits = count_reconfigures(text)
    if hits:
        shown = "\n  ".join(hits[:20])
        extra = "" if len(hits) <= 20 \
            else "\n  ... (%d more)" % (len(hits) - 20)
        return False, (
            "cabal-plan: FAIL: %d reconfigured component(s) in %s "
            "(build/test plans disagree; want 0):\n  %s%s"
            % (len(hits), path, shown, extra))
    return True, "cabal-plan: ok: 0 reconfigured components in %s" % path


def self_test():
    """Durable controls: the probe counts every marker line, passes
    a clean log, and fails closed on a missing or unreadable log."""
    fails = []
    ran = []

    def expect(name, cond, detail=""):
        ran.append(name)
        print(f"{'PASS' if cond else 'FAIL'}: self-test: {name}"
              + (f": {detail}" if detail and not cond else ""))
        if not cond:
            fails.append(name)

    with tempfile.TemporaryDirectory(prefix="cabal-plan") as tmp:
        root = Path(tmp)
        clean = root / "clean.log"
        clean.write_text("Build profile: -w ghc-9.10.3 -O1\n"
                         "Running 1 test suites...\n"
                         "Test suite haskoki-tests: PASS\n")
        ok, msg = scan_log(clean)
        expect("clean-log-passes", ok, msg)
        expect("clean-log-message", "0 reconfigured" in msg, msg)

        dirty = root / "dirty.log"
        dirty.write_text(
            "In order, the following will be built (use -v for more details):\n"
            " - haskoki-0.6.5.0 (lib:haskoki-core) (configuration changed)\n"
            " - haskoki-0.6.5.0 (test:haskoki-tests) (configuration changed)\n"
            " - haskoki-0.6.5.0 (test:haskoki-model-tests) (configuration changed)\n"
            "Configuring test suite 'haskoki-tests' for haskoki-0.6.5.0...\n")
        ok, msg = scan_log(dirty)
        expect("dirty-log-fails", not ok, msg)
        expect("dirty-log-count", "3 reconfigured" in msg, msg)
        expect("dirty-log-names-lines",
               "lib:haskoki-core" in msg and "haskoki-model-tests" in msg,
               msg)

        missing = root / "absent.log"
        ok, msg = scan_log(missing)
        expect("missing-log-fails-closed", not ok, msg)

    print("self-test: %d/%d passing" % (len(ran) - len(fails), len(ran)))
    return 1 if fails else 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan-log", default=None)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    if args.scan_log is None:
        print("usage: check-cabal-plan.py --scan-log PATH | --self-test")
        return 2
    ok, msg = scan_log(args.scan_log)
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
