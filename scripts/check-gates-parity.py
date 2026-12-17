#!/usr/bin/env python3
"""Gate parity: CI static steps and run-gates.sh run the same commands.

Compares exact invocations (script + argv) from the single `Static
gates (build-free)` step under the `haskell` job of BOTH
`.github/workflows/ci.yml` and `.github/workflows/push-fast.yml`
against the static region of `scripts/run-gates.sh` (between the
`=== static gates` and `=== forced build` markers), in both
directions:

* a CI command missing locally is a FAIL;
* a local command missing from a CI file is a FAIL unless it is in
  the literal LOCAL_EXTRAS set below (adding one means editing this
  script);
* each CI file must carry exactly ONE marked static step, inside the
  `haskell` job (a duplicate or a step moved out of the job is a FAIL).

STDLIB ONLY. Run from anywhere:
  python3 scripts/check-gates-parity.py [--ci PATH] [--local PATH]
  python3 scripts/check-gates-parity.py --self-test
"""
import argparse
import re
import shlex
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CI_DEFAULT = REPO / ".github" / "workflows" / "ci.yml"
PUSH_FAST_DEFAULT = REPO / ".github" / "workflows" / "push-fast.yml"
CI_FILES_DEFAULT = [CI_DEFAULT, PUSH_FAST_DEFAULT]
LOCAL_DEFAULT = REPO / "scripts" / "run-gates.sh"
STEP_MARKER = "- name: Static gates (build-free)"
STEP_RE = re.compile(r"^      - name: Static gates \(build-free\)[ \t]*$", re.M)

# Local-only invocations (normalised: `python3 -I` reduced to the
# script) that the CI static steps intentionally do not run. Each has
# a reason; any addition requires editing this script.
LOCAL_EXTRAS = {
    # release-evidence runner fixtures: fake docker/timeout/build only
    ("scripts/test-release-evidence.py", ()),
    # gate-concurrency helper units: local runner only
    ("scripts/test-gate-concurrency.py", ()),
    # cabal plan probe self-test: local adaptive-jobs wiring only
    ("scripts/check-cabal-plan.py", ("--self-test",)),
    # adaptive cabal-jobs wiring tests: local runner only
    ("scripts/test-cabal-jobs.py", ()),
    # demo direct/proxy subrun overlap (fake lanes): local runner only
    ("scripts/test-demo-subruns.py", ()),
    # client journeys aggregate controls; run locally as `python3 -I`
    ("tests/journeys/journeys.py", ("--self-test",)),
    # client journeys shell self-test: local runner only
    ("scripts/test-client-journeys.sh", ("--self-test",)),
}

# CI jobs outside the parity scope (documented, reviewed): the parity
# set is the haskell-job static step only. Release controls
# (publish, release-request) and heavy lanes (build/test, KAT,
# demo-image, hpc, reference) stay CI-side by design.
KNOWN_CI_ONLY = [
    "publish", "release-request", "Build and test", "Benchmark self-test",
    "pkcs11-fast", "pkcs11-kat", "demo-image-build", "demo-image-shards",
    "demo-image", "bundle", "c-drivers", "haskell-usdt",
]


def _tokens(line):
    """Shell-like tokens with quote-aware comment stripping."""
    return shlex.split(line, comments=True)


def job_block(text, name):
    """Text of top-level job `name` under `jobs:` ('' when absent)."""
    jobs = re.search(r"^jobs:[ \t]*$", text, re.M)
    if not jobs:
        return ""
    body = text[jobs.end():]
    m = re.search(r"^  %s:[ \t]*$" % re.escape(name), body, re.M)
    if not m:
        return ""
    rest = body[m.end():]
    end = re.search(r"^(?:  [A-Za-z0-9_-]+:[ \t]*$|\S)", rest, re.M)
    return rest[:end.start()] if end else rest


def parse_ci_step(text):
    """Return the ordered invocation list [(script, argv), ...].

    The marked step must occur exactly once in the file and exactly
    once inside the `haskell` job.

    Expands the `for g in ...` loop INCLUDING its body arguments, so
    a body change (`python3 scripts/$g.py --strict`) is verified, not
    assumed. Conditionals fail closed: the static step must stay flat.
    """
    total = len(STEP_RE.findall(text))
    hjob = job_block(text, "haskell")
    in_job = len(STEP_RE.findall(hjob))
    if in_job == 0:
        raise ValueError("CI static-gates step not found in the haskell job")
    if in_job > 1 or total != in_job:
        raise ValueError("expected exactly one marked static step under the "
                         "haskell job (haskell: %d, file: %d)" % (in_job, total))
    start = STEP_RE.search(hjob).start()
    rest = hjob[start:]
    nxt = rest.find("\n      - name: ", 1)
    block = rest[:nxt] if nxt > 0 else rest
    invocations = []
    lines = block.splitlines()
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped.startswith("if ") or stripped == "if":
            raise ValueError("conditional in CI static step needs gate support: %r"
                             % stripped)
        if stripped.startswith("for g in "):
            words = []
            frag = stripped[len("for g in "):]
            while True:
                if "; do" in frag:
                    frag = frag.split("; do", 1)[0]
                    words.extend(frag.replace("\\", " ").split())
                    break
                words.extend(frag.replace("\\", " ").split())
                i += 1
                if i >= len(lines):
                    raise ValueError("unterminated for-list in CI loop")
                frag = lines[i].strip()
            body_argv = None
            j = i + 1
            while j < len(lines):
                body = lines[j].strip()
                if body == "done" or body.startswith("done "):
                    break
                if body and not body.startswith("#") and "scripts/$g.py" in body:
                    try:
                        toks = _tokens(body)
                    except ValueError as exc:
                        raise ValueError("cannot parse CI loop body: %r" % body) from exc
                    if len(toks) < 2 or toks[0] != "python3" \
                            or toks[1] != "scripts/$g.py":
                        raise ValueError("unexpected CI loop body: %r" % body)
                    body_argv = tuple(toks[2:])
                elif body and not body.startswith("#"):
                    raise ValueError("unexpected CI loop body: %r" % body)
                j += 1
            if body_argv is None:
                raise ValueError("CI loop body has no $g invocation")
            for w in words:
                invocations.append(("scripts/%s.py" % w, body_argv))
            i = j
        elif stripped.startswith(("python3 ", "sh ", "bash ")):
            try:
                toks = _tokens(stripped)
            except ValueError as exc:
                raise ValueError("cannot parse CI line: %r" % stripped) from exc
            if len(toks) < 2:
                raise ValueError("cannot parse CI line: %r" % stripped)
            invocations.append((toks[1], tuple(toks[2:])))
        i += 1
    if not invocations:
        raise ValueError("no invocations parsed from CI step")
    return invocations


def parse_local_region(text):
    """Return the ordered invocation list from the static region.

    Markers must be echo statements (a comment carrying the marker
    text does not count). Invocations nested in `if` blocks are
    skipped: a conditional local gate surfaces as missing when CI
    lists it flat, which fails loudly instead of passing quietly.
    """
    lines = text.splitlines()
    start = next((i for i, ln in enumerate(lines)
                  if ln.strip().startswith('echo "=== static gates')), None)
    end = next((i for i, ln in enumerate(lines)
                if ln.strip().startswith('echo "=== forced clean build')), None)
    if start is None or end is None or end <= start:
        raise ValueError("local static region markers not found")
    invocations = []
    depth = 0
    for raw in lines[start + 1:end]:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("if ") or stripped == "if":
            depth += 1
            continue
        if stripped == "fi" or stripped.startswith("fi ") \
                or stripped.endswith("; fi"):
            depth = max(0, depth - 1)
            continue
        if depth > 0:
            continue
        try:
            toks = _tokens(stripped)
        except ValueError:
            continue
        if not toks:
            continue
        if toks[0] == "python3" and len(toks) >= 2:
            rest = toks[1:]
            if rest and rest[0] == "-I":
                rest = rest[1:]
            if rest:
                invocations.append((rest[0], tuple(rest[1:])))
        elif toks[0] in ("sh", "bash") and len(toks) >= 2:
            invocations.append((toks[1], tuple(toks[2:])))
    if not invocations:
        raise ValueError("no invocations parsed from local region")
    return invocations


def check(ci_path, local_path):
    """One CI file vs the local region: (ci, local, missing, extra)."""
    ci = parse_ci_step(Path(ci_path).read_text())
    local = parse_local_region(Path(local_path).read_text())
    local_set, ci_set = set(local), set(ci)
    missing = [inv for inv in ci if inv not in local_set]
    extra = [inv for inv in local
             if inv not in ci_set and inv not in LOCAL_EXTRAS]
    return ci, local, missing, extra


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--ci", action="append",
                    help="CI workflow (repeatable; default ci.yml + push-fast.yml)")
    ap.add_argument("--local", default=str(LOCAL_DEFAULT))
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    failed = 0
    for ci_path in args.ci or [str(p) for p in CI_FILES_DEFAULT]:
        label = Path(ci_path).name
        try:
            ci, local, missing, extra = check(ci_path, args.local)
        except (OSError, ValueError) as exc:
            print("gates-parity: FAIL: %s: %s" % (label, exc))
            failed = 1
            continue
        if missing:
            print("gates-parity: FAIL: %s: %d CI invocation(s) missing locally:"
                  % (label, len(missing)))
            for script, argv in missing:
                print("  missing: python3 %s %s" % (script, " ".join(argv)))
            failed = 1
        if extra:
            print("gates-parity: FAIL: %s: %d local invocation(s) missing "
                  "from the CI step (not in LOCAL_EXTRAS):" % (label, len(extra)))
            for script, argv in extra:
                print("  extra: python3 %s %s" % (script, " ".join(argv)))
            failed = 1
        if not missing and not extra:
            print("gates-parity: ok: %s: %d CI invocations all present locally "
                  "(%d local invocations, %d allowed local extras)"
                  % (label, len(ci), len(local),
                     len([i for i in local if i in LOCAL_EXTRAS])))
    return failed


def self_test():
    import tempfile
    ci_ok = ("      - name: Static gates (build-free)\n"
             "        run: |\n"
             "          set -euo pipefail\n"
             "          for g in check-a check-b; do\n"
             "            python3 scripts/$g.py\n"
             "          done\n"
             "          python3 scripts/check-c.py --self-test\n")
    local_ok = ("echo \"=== static gates ===\"\n"
                "python3 scripts/check-a.py\n"
                "python3 scripts/check-b.py\n"
                "python3 scripts/check-c.py --self-test\n"
                "echo \"=== forced clean build ===\"\n")
    local_drifted = local_ok.replace(
        "python3 scripts/check-c.py --self-test\n", "")
    local_argv = local_ok.replace(
        "python3 scripts/check-c.py --self-test\n",
        "python3 scripts/check-c.py\n")
    ci_args = ("      - name: Static gates (build-free)\n"
               "        run: |\n"
               "          for g in check-a \\\n"
               "              check-b; do\n"
               "            python3 scripts/$g.py --strict\n"
               "          done\n")
    local_args = ("echo \"=== static gates ===\"\n"
                  "python3 scripts/check-a.py --strict\n"
                  "python3 scripts/check-b.py --strict\n"
                  "echo \"=== forced clean build ===\"\n")
    local_noargs = ("echo \"=== static gates ===\"\n"
                    "python3 scripts/check-a.py --strict\n"
                    "python3 scripts/check-b.py\n"
                    "echo \"=== forced clean build ===\"\n")
    local_quoted = ("echo \"=== static gates ===\"\n"
                    "python3 scripts/check-a.py\n"
                    "python3 scripts/check-b.py\n"
                    "python3 scripts/check-c.py --self-test '#new'\n"
                    "echo \"=== forced clean build ===\"\n")
    ci_quoted = ("      - name: Static gates (build-free)\n"
                 "        run: |\n"
                 "          for g in check-a check-b; do\n"
                 "            python3 scripts/$g.py\n"
                 "          done\n"
                 "          python3 scripts/check-c.py --self-test '#new'\n")
    local_if = ("echo \"=== static gates ===\"\n"
                "python3 scripts/check-a.py\n"
                "python3 scripts/check-b.py\n"
                "if [ -n \"$X\" ]; then\n"
                "python3 scripts/check-c.py --self-test\n"
                "fi\n"
                "echo \"=== forced clean build ===\"\n")
    def wrap(step, job="haskell"):
        return "jobs:\n  %s:\n    steps:\n%s" % (job, step)

    def drop_c(ci):
        return ci.replace("          python3 scripts/check-c.py --self-test\n", "")

    local_extra = local_ok.replace(
        "echo \"=== forced", "python3 scripts/check-z.py\necho \"=== forced")
    local_allowed = local_ok.replace(
        "echo \"=== forced",
        "python3 scripts/test-release-evidence.py\necho \"=== forced")
    # (label, [ci texts], local text, want rc, words expected in output)
    cases = [
        ("matching pair passes", [wrap(ci_ok)], local_ok, 0, []),
        ("missing check fails", [wrap(ci_ok)], local_drifted, 1,
         ["check-c.py"]),
        ("argv mismatch fails", [wrap(ci_ok)], local_argv, 1, ["--self-test"]),
        ("loop body args verified", [wrap(ci_args)], local_args, 0, []),
        ("loop body args missing fails", [wrap(ci_args)], local_noargs, 1,
         ["check-b.py"]),
        ("quoted hash arg survives", [wrap(ci_quoted)], local_quoted, 0, []),
        ("conditional local gate fails loud", [wrap(ci_ok)], local_if, 1,
         ["check-c.py"]),
        ("two identical CI files pass", [wrap(ci_ok), wrap(ci_ok)],
         local_ok, 0, []),
        ("command removed from first CI copy fails",
         [wrap(drop_c(ci_ok)), wrap(ci_ok)], local_ok, 1, ["check-c.py"]),
        ("command removed from second CI copy fails",
         [wrap(ci_ok), wrap(drop_c(ci_ok))], local_ok, 1, ["check-c.py"]),
        ("changed argument in second CI copy fails",
         [wrap(ci_ok),
          wrap(ci_ok.replace("check-c.py --self-test",
                             "check-c.py --self-test --x"))],
         local_ok, 1, ["--x"]),
        ("local command absent from CI fails",
         [wrap(ci_ok)], local_extra, 1, ["check-z.py"]),
        ("listed local extra passes", [wrap(ci_ok)], local_allowed, 0, []),
        ("duplicated marked step fails", [wrap(ci_ok + ci_ok)], local_ok, 1,
         ["exactly one"]),
        ("duplicated marked step in second copy fails",
         [wrap(ci_ok), wrap(ci_ok + ci_ok)], local_ok, 1, ["exactly one"]),
        ("marked step outside haskell fails", [wrap(ci_ok, "other")],
         local_ok, 1, ["haskell job"]),
        ("marked step in haskell and another job fails",
         [wrap(ci_ok) + "  other:\n    steps:\n" + ci_ok], local_ok, 1,
         ["exactly one"]),
        ("marker only in a comment is not a step",
         [wrap("      # - name: Static gates (build-free)\n")], local_ok, 1,
         ["haskell job"]),
    ]
    failed = 0
    import contextlib
    import io
    with tempfile.TemporaryDirectory() as tmp:
        for label, ci_texts, local_text, want_rc, want_words in cases:
            local_p = Path(tmp) / "run-gates.sh"
            local_p.write_text(local_text)
            args = ["--local", str(local_p)]
            for n, ci_text in enumerate(ci_texts):
                ci_p = Path(tmp) / ("ci%d.yml" % n)
                ci_p.write_text(ci_text)
                args += ["--ci", str(ci_p)]
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main(args)
            ok = rc == want_rc and all(w in out.getvalue() or rc == 0
                                       for w in want_words)
            print("%s: self-test %s" % ("ok" if ok else "FAIL", label))
            failed += not ok
    print("gates-parity: self-test %s"
          % ("ok: %d/%d" % (len(cases) - failed, len(cases)) if not failed else "FAIL"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
