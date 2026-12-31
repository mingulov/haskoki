#!/usr/bin/env python3
"""Journey runner and recomputing aggregate check for installed runs.

`run` executes the required legs of a profile against one installed
module, writing a record, a combined log and a substituted config per
leg plus a summary. `check` reads a run directory plus the
required-leg table and recomputes every verdict from the saved
evidence. A record's own status claim never overrides the recomputed
verdict; disagreeing with it in either direction is reported as
JR-SELF-REPORT next to the specific rule.

Run-directory layout (written by `run`)::

    <run>/summary.json
    <run>/records/<leg>.json
    <run>/logs/<leg>.log
    <run>/cfg/<leg>.toml

Log, config and unchanged paths stored in records resolve against the
run root. The leg table is authoritative for every expectation (exit
codes, markers, file assertions, refusals, verifiers, unchanged
paths, order); the summary supplies the measured module hashes at
run start and end plus the completed phases. Table order is run
order. A malformed table row or profile reports as JR-TABLE, as does
a profile with no legs; a run whose profile phases are incomplete
reports as JR-PHASE; both are structural findings without
JR-SELF-REPORT. A record whose module, client or config section is
not an object, or whose log path is not the leg's own, reports as
JR-RECORD. The table shape is defined by legs-schema.json and
validated structurally by --self-test.

`spki-match` compares a certificate's embedded SPKI byte for byte
with a standalone SPKI file. `issue-cert` mints a per-run ephemeral
CA leaf over a token SPKI with the openssl CLI, then runs the same
comparison. The `probes` block of the leg table pins the Java probe
bytes the engine requires before any leg that compiles them. Two
leg helpers keep multi-step legs to one argv: `decrypt-staged`
stages a plaintext file into the run and then runs its tool argv,
and `store-owned-refusal` keeps a session open in a fixture child while
its tool argv attempts init-token.

Failure lines look like `JR-<RULE>: <leg>: <detail>`, sorted by leg
then rule, followed by `JOURNEYS: PASS n/n` or `JOURNEYS: FAIL k/n`
where n counts the profile's required legs and k counts failure lines.
Run-level findings use the leg label `(run)`.

Stdlib only; callers run this file with `python3 -I`.

The engine is split across sibling modules; this file only
parses argv and dispatches.
"""
import argparse
import json
import sys
from pathlib import Path

# Isolated launch (`python3 -I`) provides no script directory on the
# import path, so resolve the sibling engine modules from the trusted
# script directory explicitly. Never the cwd, never PYTHONPATH.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from evidence import cmd_check
from runner import cmd_decrypt_staged, cmd_jar_cms_verify, cmd_jar_tamper, cmd_mismatch_refusal, cmd_run, cmd_store_owned_refusal
from certs import cmd_issue_cert, cmd_spki_match
from selftest_contracts import self_test


def build_parser():
    parser = argparse.ArgumentParser(
        prog="journeys.py",
        description="Journey runner and recomputing aggregate check.")
    parser.add_argument("--self-test", action="store_true",
                        help="run the fixture mutation suite")
    sub = parser.add_subparsers(dest="command")
    check = sub.add_parser("check", help="check a run directory")
    check.add_argument("run_dir")
    check.add_argument("--profile", required=True)
    check.add_argument("--legs",
                       default=str(Path(__file__).with_name("legs.json")))
    run = sub.add_parser("run", help="execute legs against a module")
    run.add_argument("--profile", required=True)
    run.add_argument("--out", default=None)
    run.add_argument("--out-existing", default=None)
    run.add_argument("--module", default=None)
    run.add_argument("--bundle-tar", default=None)
    run.add_argument("--native-dir", default=None)
    run.add_argument("--phase", default=None)
    run.add_argument("--legs",
                     default=str(Path(__file__).with_name("legs.json")))
    run.add_argument("--source-sha", default=None)
    run.add_argument("--source-dirty", default=None)
    run.add_argument("--source-dirty-basis", default=None)
    run.add_argument("--client-setup-seconds", default=None)
    run.add_argument("--artifact-image", default=None)
    spki = sub.add_parser("spki-match",
                          help="compare a certificate SPKI with a key SPKI")
    spki.add_argument("cert_der")
    spki.add_argument("spki_der")
    issue = sub.add_parser("issue-cert",
                           help="issue a leaf over a token SPKI")
    issue.add_argument("--pub", required=True)
    issue.add_argument("--out-dir", required=True)
    issue.add_argument("--cn", required=True)
    staged = sub.add_parser(
        "decrypt-staged",
        help="stage a plaintext file, then run a tool")
    staged.add_argument("--run", required=True)
    staged.add_argument("--plaintext-src", required=True)
    staged.add_argument("--plaintext-run", required=True)
    staged.add_argument("tool_argv", nargs=argparse.REMAINDER)
    owned = sub.add_parser(
        "store-owned-refusal",
        help="hold the store while a tool attempts init-token")
    owned.add_argument("--module", required=True)
    owned.add_argument("--native", required=True)
    owned.add_argument("--run", required=True)
    owned.add_argument("tool_argv", nargs=argparse.REMAINDER)
    cms = sub.add_parser(
        "jar-cms-verify",
        help="verify a jar signature block with openssl cms")
    cms.add_argument("--run", required=True)
    cms.add_argument("--jar", required=True)
    cms.add_argument("--ca", required=True)
    cms.add_argument("--sig-dir", required=True)
    tamper = sub.add_parser(
        "jar-tamper",
        help="tamper a signed jar copy, then require refusal")
    tamper.add_argument("--run", required=True)
    tamper.add_argument("--payload-dir", required=True)
    tamper.add_argument("--signed", required=True)
    tamper.add_argument("--tampered", required=True)
    tamper.add_argument("tool_argv", nargs=argparse.REMAINDER)
    mismatch = sub.add_parser(
        "mismatch-refusal",
        help="sign with a mismatched alias; refuse verification")
    mismatch.add_argument("--run", required=True)
    mismatch.add_argument("--signed", required=True)
    mismatch.add_argument("--ca", required=True)
    mismatch.add_argument("--sig-dir", required=True)
    mismatch.add_argument("tool_argv", nargs=argparse.REMAINDER)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.self_test:
        return self_test()
    if args.command == "check":
        return cmd_check(args)
    if args.command == "run":
        return cmd_run(args)
    if args.command == "spki-match":
        return cmd_spki_match(args)
    if args.command == "issue-cert":
        return cmd_issue_cert(args)
    if args.command == "decrypt-staged":
        return cmd_decrypt_staged(args)
    if args.command == "store-owned-refusal":
        return cmd_store_owned_refusal(args)
    if args.command == "jar-cms-verify":
        return cmd_jar_cms_verify(args)
    if args.command == "jar-tamper":
        return cmd_jar_tamper(args)
    if args.command == "mismatch-refusal":
        return cmd_mismatch_refusal(args)
    build_parser().print_usage(sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
