#!/bin/sh
# decide-mode.sh <pre-request.json>: task/full classifier for bank runs.
#
# Consumes the banking controller PRE-request contract (exactly 8 typed
# fields) and prints the frozen verdict grammar to stdout:
#   mode=task
#   mode=full reason=<kebab-case>
# The exit status is ALWAYS 0. Anything unexpected (missing input,
# malformed JSON, an unprovable range, a git failure) prints a full
# verdict with the matching reason below -- never an undecided abort.
#
# Decision order (first match wins):
#   malformed ............. the input violates the PRE contract
#   no-prev-receipt ....... prev_receipt is null (no base to diff)
#   unresolved-checker .... null checker_pin on this side
#   unresolved-proxy ...... null proxy_pair_hash on this side
#   unresolved-toolchain .. null toolchain_image_id on this side
#   unresolvable-base ..... the base rev is unknown in the checkout
#   non-ancestor-base ..... the base is not an ancestor of the head
#   allowlist-miss ........ any range path sits outside the allowlist
# An empty diff (base == head) stays task-eligible.
#
# Diff command (frozen): git diff --name-status --no-renames <base>
# <head> with core.quotePath=false forced, issued inside the PRE
# checkout dir. Every output line classifies by path. Globs are
# component-aware (a `*` never crosses `/`; a trailing `/**` needs at
# least one component below the prefix).
set -u
PRE=""
if [ "$#" -eq 1 ]; then
  PRE="$1"
fi
_verdict=""
if [ -n "$PRE" ]; then
  _verdict=$(python3 - "$PRE" <<'PYEOF' 2>/dev/null
import fnmatch
import json
import os
import re
import subprocess
import sys

PRE_KEYS = ("rev", "nonce", "checkout_dir", "evidence_dir",
            "prev_receipt", "checker_pin", "proxy_pair_hash",
            "toolchain_image_id")

_EXCLUSIONS = (
    "core/Haskoki/Registry/**",
    "tests/c/**",
    "tests/gdb/**",
    "docs/publishing.md",
    "docs/release-results.md",
    "docs/release-results/**",
)
_ALLOW = (
    "core/Haskoki/Recipe/**",
    "core/Haskoki/Der*.hs",
    "core/Haskoki/Der/**",
    "core/Haskoki/Operation/**",
    "tests/**",
    "docs/**",
    "spec/pkcs11-check/baseline-fast-*",
    "spec/pkcs11-check/skip-census-fast-*",
    "spec/pkcs11-check/skip-reason-census-fast-*",
    "spec/q1-breadth-freeze.md",
)

_SIMPLE_ESCAPES = {b"a": b"\a", b"b": b"\b", b"f": b"\f",
                   b"n": b"\n", b"r": b"\r", b"t": b"\t",
                   b"v": b"\v", b"\\": b"\\", b'"': b'"'}


def fail(reason):
    print("mode=full reason=%s" % reason)
    raise SystemExit(0)


def decode_field(field):
    """Decode one name-status path field per the frozen rule: with
    core.quotePath=false, plain fields are literal bytes and only a
    leading double quote introduces C escapes."""
    if not field.startswith(b'"'):
        return field
    if len(field) < 2 or not field.endswith(b'"'):
        raise ValueError("unterminated quoted path")
    body = field[1:-1]
    out = bytearray()
    pos = 0
    while pos < len(body):
        byte = body[pos:pos + 1]
        if byte != b"\\":
            out += byte
            pos += 1
            continue
        nxt = body[pos + 1:pos + 2]
        if nxt in _SIMPLE_ESCAPES:
            out += _SIMPLE_ESCAPES[nxt]
            pos += 2
        elif nxt and 48 <= nxt[0] <= 55:
            digits = body[pos + 1:pos + 4]
            if len(digits) < 3 or any(c < 48 or c > 55
                                      for c in digits):
                raise ValueError("bad octal escape")
            out.append(int(digits, 8))
            pos += 4
        else:
            raise ValueError("bad escape")
    return bytes(out)


def match_pattern(pattern, parts):
    pats = pattern.split("/")
    if pats[-1] == "**":
        if len(parts) <= len(pats) - 1:
            return False
        return all(fnmatch.fnmatchcase(part, pat)
                   for part, pat in zip(parts, pats))
    if len(parts) != len(pats):
        return False
    return all(fnmatch.fnmatchcase(part, pat)
               for part, pat in zip(parts, pats))


def eligible(path):
    parts = path.split("/")
    for pattern in _EXCLUSIONS:
        if match_pattern(pattern, parts):
            return False
    return any(match_pattern(pattern, parts) for pattern in _ALLOW)


def main():
    if len(sys.argv) != 2:
        return fail("malformed")
    try:
        with open(sys.argv[1], "r", encoding="utf-8") as handle:
            pre = json.load(handle)
    except (OSError, ValueError, UnicodeDecodeError):
        return fail("malformed")
    if not isinstance(pre, dict) or set(pre) != set(PRE_KEYS):
        return fail("malformed")
    rev = pre["rev"]
    nonce = pre["nonce"]
    checkout = pre["checkout_dir"]
    evidence = pre["evidence_dir"]
    prev = pre["prev_receipt"]
    checker = pre["checker_pin"]
    proxy = pre["proxy_pair_hash"]
    toolchain = pre["toolchain_image_id"]
    if not (isinstance(rev, str)
            and re.fullmatch(r"[0-9a-f]{40}", rev)):
        return fail("malformed")
    if not (isinstance(nonce, str)
            and re.fullmatch(r"[0-9a-f]{16}", nonce)):
        return fail("malformed")
    for path in (checkout, evidence):
        if not (isinstance(path, str) and path.startswith("/")):
            return fail("malformed")
    if prev is None:
        base = None
    elif isinstance(prev, dict) and set(prev) == {"path", "rev", "mode"} \
            and isinstance(prev["path"], str) \
            and prev["path"].startswith("/") \
            and isinstance(prev["rev"], str) \
            and re.fullmatch(r"[0-9a-f]{40}", prev["rev"]) \
            and prev["mode"] in ("full", "task"):
        base = prev["rev"]
    else:
        return fail("malformed")
    if base is None:
        return fail("no-prev-receipt")
    if checker is None:
        return fail("unresolved-checker")
    if proxy is None:
        return fail("unresolved-proxy")
    if toolchain is None:
        return fail("unresolved-toolchain")
    if not (isinstance(checker, str)
            and re.fullmatch(r"[0-9a-f]{40}", checker)):
        return fail("malformed")
    if not (isinstance(proxy, str)
            and re.fullmatch(r"[0-9a-f]{64}:[0-9a-f]{64}", proxy)):
        return fail("malformed")
    if not (isinstance(toolchain, str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", toolchain)):
        return fail("malformed")
    env = dict(os.environ)
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_NAMESPACE",
                "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
                "GIT_CEILING_DIRECTORIES",
                "GIT_DISCOVERY_ACROSS_FILESYSTEM"):
        env.pop(key, None)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"

    def git(*args):
        try:
            return subprocess.run(["git", "-C", checkout, *args],
                                  env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL)
        except OSError:
            return None

    probe = git("rev-parse", "--git-dir")
    if probe is None or probe.returncode != 0:
        return fail("malformed")
    head_type = git("cat-file", "-t", rev)
    if head_type is None or head_type.stdout.strip() != b"commit":
        return fail("malformed")
    base_type = git("cat-file", "-t", base)
    if base_type is None or base_type.stdout.strip() != b"commit":
        return fail("unresolvable-base")
    ancestry = git("merge-base", "--is-ancestor", base, rev)
    if ancestry is None or ancestry.returncode not in (0, 1):
        return fail("unresolvable-base")
    if ancestry.returncode == 1:
        return fail("non-ancestor-base")
    diff = git("-c", "core.quotePath=false", "diff", "--name-status",
               "--no-renames", base, rev)
    if diff is None or diff.returncode != 0:
        return fail("unresolvable-base")
    for raw in diff.stdout.split(b"\n"):
        if not raw:
            continue
        status, tab, field = raw.partition(b"\t")
        if not tab or not status or not field:
            return fail("allowlist-miss")
        if re.fullmatch(rb"[A-Z]+", status) is None:
            return fail("allowlist-miss")
        try:
            path = decode_field(field).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return fail("allowlist-miss")
        if not eligible(path):
            return fail("allowlist-miss")
    print("mode=task")


main()
PYEOF
  ) || _verdict=""
fi
case "$_verdict" in
  mode=task) printf 'mode=task\n' ;;
  "mode=full reason="*)
    _reason=${_verdict#"mode=full reason="}
    case "$_reason" in
      ""|*[!a-z0-9-]*) printf 'mode=full reason=malformed\n' ;;
      *) printf 'mode=full reason=%s\n' "$_reason" ;;
    esac
    ;;
  *) printf 'mode=full reason=malformed\n' ;;
esac
exit 0
