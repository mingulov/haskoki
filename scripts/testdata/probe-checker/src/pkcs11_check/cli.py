"""PROBE checker CLI (Task 2f hermetic-lane tests).

NOT the real pkcs11-check: `doctor`/`test` dump their argv, env, and
cwd as JSON into $PKCS11_CHECK_DATA_DIR/probe-<cmd>.json (`test` also
writes the minimal valid results.json the lane requires) so the
per-phase closed-env legs observe exactly what each phase saw.
"""

import json
import os
import sys


def _dump(command, argv):
    data = os.environ.get("PKCS11_CHECK_DATA_DIR", "")
    doc = {"argv": list(argv), "cwd": os.getcwd(),
           "env": {key: os.environ[key]
                   for key in sorted(os.environ)}}
    if not data:
        print("probe-checker: DATA_DIR unset", file=sys.stderr)
        return 2
    try:
        with open(os.path.join(data, "probe-%s.json" % command), "w",
                  encoding="utf-8") as handle:
            json.dump(doc, handle, indent=1, sort_keys=True)
            handle.write("\n")
    except OSError as exc:
        print("probe-checker: cannot dump: %s" % exc, file=sys.stderr)
        return 2
    return 0


def _get_flag(argv, name):
    for index, token in enumerate(argv):
        if token == name and index + 1 < len(argv):
            return argv[index + 1]
    return None


def cmd_doctor(argv):
    if not _get_flag(argv, "--module"):
        print("probe-checker: doctor needs --module", file=sys.stderr)
        return 2
    rc = _dump("doctor", argv)
    if rc:
        return rc
    print("probe doctor ok")
    return 0


def cmd_test(argv):
    stage = _get_flag(argv, "--output-file")
    if not _get_flag(argv, "--module") or not stage:
        print("probe-checker: test needs --module + --output-file",
              file=sys.stderr)
        return 2
    rc = _dump("test", argv)
    if rc:
        return rc
    doc = {"tool": "pkcs11-check", "kind": "test-run",
           "summary": {"passed": 0, "failed": 0, "skipped": 0,
                       "xfailed": 0, "total": 0},
           "units": [],
           "provenance": {"framework": {"version": "probe-1.0"}}}
    with open(stage, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=1, sort_keys=True)
        handle.write("\n")
    print("probe test ok")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in ("doctor", "test"):
        print("probe-checker: want doctor|test", file=sys.stderr)
        return 2
    command, rest = argv[0], argv[1:]
    if command == "doctor":
        return cmd_doctor(rest)
    return cmd_test(rest)


if __name__ == "__main__":
    raise SystemExit(main())
