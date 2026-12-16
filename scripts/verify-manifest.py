#!/usr/bin/env python3
"""Release-evidence manifest verifier (stage 4, frozen interface).

Six CLIs, one binary (see the freeze tables in the stage-4 report):
complete/full, task (+ --allow-task), scoped cell, fallback, legacy CI,
and push advisory. Expected values come ONLY from the trusted inputs
(CLI bindings + the trusted git rev read from the current directory);
the receipt under test is never trusted. Exit 0 accepts (frozen accept
line on stdout); exit 1 refuses (``not release evidence: <reason>`` on
stdout); exit 2 reports CLI misuse (usage on stderr).
"""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import urllib.error
import urllib.request

# --- frozen literals (mirrored in test-gate-modes.py; anti-drift legs
# pin both sides against the matrix + inventory) -----------------------

# Required non-driver keys on the complete path: the 12 run-gates
# rows (execution order) + the two off-inventory keys (the ABI
# negative leg + the packager row). Driver keys come from the trusted
# rev's inventory at verify time (see inventory_driver_keys).
REQUIRED_FULL_NON_DRIVER = (
    "static-region",
    "forced-clean-build",
    "hook-gate",
    "cabal-test-all",
    "consumer-check",
    "bench-self-test",
    "sdist",
    "usdt-off-built-lib",
    "executed-join",
    "funnel-cwd",
    "fast-lane",
    "baseline-verdict",
    "test-c-abi.sh --negative",
    "make-release.sh",
)

# Required keys on the task path (the frozen ROW-0 literal, exact).
REQUIRED_TASK_KEYS = (
    "static-region",
    "forced-clean-build",
    "hook-gate",
    "cabal-test-all",
    "make-release.sh",
    "fast-lane",
    "baseline-verdict",
    "test-loader.sh",
    "test-c-abi.sh",
    "test-c-abi.sh --negative",
    "test-c-output.sh",
    "test-c-mutexes.sh",
    "test-consumers.sh",
    "test-client.sh",
    "test-ossl4-bounds.sh",
    "executed-join",
    "funnel-cwd",
    "usdt-off-built-lib",
    "consumer-check",
    "bench-self-test",
    "sdist",
)

SUBRUN_KEYS = (
    "full-direct",
    "full-proxy",
    "compare-direct",
    "compare-proxy",
)

DEMO_PHASES = ("build", "contracts", "full", "compare")

LEGACY_REQUIRED_JOBS = (
    "haskell",
    "haskell-usdt",
    "c-drivers",
    "bundle",
    "demo-image-build",
    "demo-image-shards (contracts)",
    "demo-image-shards (full)",
    "demo-image-shards (compare)",
    "demo-image",
    "pkcs11-fast",
)

LEGACY_REQUIRED_MEMBERS = (
    "haskell-test-log",
    "haskell-usdt-logs",
    "c-drivers-logs",
    "release-bundle",
    "producer-provenance",
    "release-sdist",
    "demo-image-candidate",
    "demo-image-shard-contracts",
    "demo-image-shard-full",
    "demo-image-shard-compare",
    "demo-image-tested",
    "pkcs11-fast-report",
)

SHA40 = re.compile(r"[0-9a-f]{40}\Z")
SHA64 = re.compile(r"[0-9a-f]{64}\Z")
SHA16 = re.compile(r"[0-9a-f]{16}\Z")

USAGE = """\
usage: verify-manifest.py --manifest <path> --rev <sha> --run-id <id> \\
        --nonce <hex> [--allow-task]
       verify-manifest.py --manifest <path> --scope <scope> --rev <sha>
       verify-manifest.py --legacy-ci <run> <attempt> --bytes <dir> \\
        --rev <sha>
       verify-manifest.py --manifest <path> --push-advisory \\
        --ci-run <id> --ci-attempt <n> --push-sha <sha>
"""


class Refusal(Exception):
    """A verification refusal (exit 1 with the frozen prefix)."""


def refuse(reason):
    raise Refusal(reason)


def inventory_driver_keys(entries):
    """Driver keys required at a rev (direct + nested; qualification
    excluded)."""
    return [entry["name"] for entry in entries
            if entry.get("role") in ("container", "host", "nested")]


# --- trusted git reads (fail closed) -----------------------------------

def git_show(rev, path):
    try:
        proc = subprocess.run(
            ["git", "show", "%s:%s" % (rev, path)],
            capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        refuse("cannot resolve trusted rev (%s)" % rev)
    if proc.returncode != 0:
        refuse("cannot resolve trusted rev (%s)" % rev)
    return proc.stdout


def trusted_commit(rev):
    try:
        proc = subprocess.run(
            ["git", "cat-file", "-t", rev],
            capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        refuse("cannot resolve trusted rev (%s)" % rev)
    if proc.returncode != 0 or proc.stdout.strip() != "commit":
        refuse("cannot resolve trusted rev (%s)" % rev)


def trusted_inventory(rev):
    raw = git_show(rev, "scripts/driver-inventory.json")
    try:
        entries = json.loads(raw.decode("utf-8"))["drivers"]
    except (ValueError, KeyError, TypeError):
        refuse("cannot resolve trusted inventory (%s)" % rev)
    return entries


def trusted_baseline_pin(rev):
    """Content pin of the exactly-one fast baseline at the rev."""
    try:
        proc = subprocess.run(
            ["git", "ls-tree", rev, "spec/pkcs11-check/"],
            capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        refuse("cannot resolve trusted baseline (%s)" % rev)
    if proc.returncode != 0:
        refuse("cannot resolve trusted baseline (%s)" % rev)
    cands = [line.split("\t", 1)[1].rsplit("/", 1)[-1]
             for line in proc.stdout.splitlines()
             if "\t" in line
             and re.fullmatch(
                 r"baseline-fast-[0-9a-f]{40}-openssl-memory\.json",
                 line.split("\t", 1)[1].rsplit("/", 1)[-1])]
    if len(cands) != 1:
        refuse("cannot resolve trusted baseline (%s)" % rev)
    raw = git_show(rev, "spec/pkcs11-check/%s" % cands[0])
    try:
        pin = json.loads(raw.decode("utf-8")).get("checker_pin")
    except ValueError:
        refuse("cannot resolve trusted baseline (%s)" % rev)
    if not isinstance(pin, str) or not SHA40.match(pin):
        refuse("cannot resolve trusted baseline (%s)" % rev)
    return pin


# --- receipt parsing ----------------------------------------------------

def split_sq(text, pos):
    """Parse one sq-quoted value starting at text[pos] == "'".

    The writer's sq rule is POSIX shell single-quote escaping (a
    literal quote is the four-character sequence '\\'', i.e. close +
    backslash-quote + open); adjacent spans concatenate. Returns
    (value, next_pos). Only the span END matters to the verifier
    (cmd values are provenance, never re-derived), but the value is
    decoded faithfully regardless.
    """
    if pos >= len(text) or text[pos] != "'":
        refuse("malformed row")
    out = []
    pos += 1
    while True:
        if pos >= len(text):
            refuse("malformed row")
        char = text[pos]
        if char == "'":
            if text[pos + 1:pos + 4] == "\\''":
                out.append("'")
                pos += 4
                continue
            pos += 1
            if pos < len(text) and text[pos] == "'":
                continue
            return "".join(out), pos
        out.append(char)
        pos += 1


def parse_row(line):
    """Split a body line into (key, status, fields dict).

    Returns (None, None, None) for omitted: lines (handled by the
    caller) and raises Refusal("malformed row") for garbage.
    """
    if line.startswith("omitted: "):
        return None, None, None
    for status in ("PASS", "MISS", "BLOCKED", "SUBRUN", "NESTED"):
        token = " %s " % status
        head, sep, rest = line.partition(token)
        if sep and head and "  " not in head:
            key = head
            break
        if line.endswith(" %s" % status) and " " in line.strip():
            key = line[: -len(status) - 1].rstrip()
            rest = ""
            break
    else:
        refuse("malformed row")
    rest = rest.strip()
    if status == "NESTED":
        match = re.fullmatch(
            r"parent=(\S+) \(evidence inside parent log\)", rest)
        if not match:
            refuse("malformed row")
        return key, status, {"parent": match.group(1)}
    fields = {}
    pos = 0
    while pos < len(rest):
        match = re.match(r"[A-Za-z][A-Za-z0-9_-]*=", rest[pos:])
        if not match:
            refuse("malformed row")
        name = match.group(0)[:-1]
        pos += len(match.group(0))
        if pos < len(rest) and rest[pos] == "'":
            value, pos = split_sq(rest, pos)
        else:
            end = rest.find(" ", pos)
            if end == -1:
                value, pos = rest[pos:], len(rest)
            else:
                value, pos = rest[pos:end], end
        fields[name] = value
        while pos < len(rest) and rest[pos] == " ":
            pos += 1
    return key, status, fields


def parse_receipt(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        refuse("cannot read manifest (%s)" % path)
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines or lines[0] != "release evidence manifest":
        refuse("cannot read manifest (%s)" % path)
    heads = {}
    summary = None
    body = []
    seen_summary = False
    for line in lines[1:]:
        if not seen_summary and line.startswith("pass: "):
            summary = line
            seen_summary = True
            continue
        if not seen_summary:
            if ": " not in line:
                refuse("malformed header (%s)" % line[:40])
            key, _, value = line.partition(": ")
            heads[key] = value
            continue
        body.append(line)
    if summary is None:
        refuse("malformed receipt (no tally)")
    match = re.fullmatch(r"pass: (\d+) miss: (\d+) blocked: (\d+)",
                         summary)
    if not match:
        refuse("malformed tally")
    tally = tuple(int(group) for group in match.groups())
    return heads, tally, body


def sha256_file(path):
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def anchored(root, relpath):
    """Resolve an evidence-relative path, refusing escapes."""
    if os.path.isabs(relpath) or relpath.split("/")[0] == "..":
        return None
    full = os.path.normpath(os.path.join(root, relpath))
    if full != root and not full.startswith(root + os.sep):
        return None
    return full


def parse_step_manifest(path, run_id):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        refuse("missing step-manifest")
    if not lines or not lines[0].startswith("run-id: "):
        refuse("malformed step-manifest")
    if lines[0][len("run-id: "):] != run_id:
        refuse("step-manifest run-id mismatch (want %s have %s)"
               % (run_id, lines[0][len("run-id: "):]))
    entries = {}
    for line in lines[1:]:
        head, sep, digest = line.rpartition(" digest=")
        if not sep or (digest != "--"
                       and not SHA64.match(digest)):
            refuse("malformed step-manifest")
        keypart, sep, log = head.rpartition(" log=")
        if not sep or not keypart.startswith("step="):
            refuse("malformed step-manifest")
        key = keypart[len("step="):].replace("'\\''", "'")
        log = log.replace("'\\''", "'")
        if not key or key in entries:
            refuse("malformed step-manifest")
        entries[key] = (log, digest)
    return entries


def demo_subrun_runid(path, prefix):
    """Basename of the run dir from a lane log's own run-dir line."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(1048576 + 1)
    except OSError:
        return None
    if len(data) > 1048576:
        return None
    runid = None
    for raw in data.decode("utf-8", "replace").splitlines():
        if raw.startswith("run dir: "):
            runid = raw[len("run dir: "):].rstrip("/").rsplit(
                "/", 1)[-1]
    if not runid or "/" in runid or not runid.startswith(prefix):
        return None
    return runid


def findings_lines(path):
    try:
        with open(path, "rb") as handle:
            data = handle.read(1048576 + 1)
    except OSError:
        return None
    if len(data) > 1048576:
        return None
    text = data.decode("utf-8", "replace")
    if text == "":
        return 0
    return text.count("\n") + (0 if text.endswith("\n") else 1)


def check_identity_headers(heads):
    """Shape + unresolved checks for the identity headers (every
    header-reading manifest path)."""
    for name in ("proxy-pair", "checker-pin"):
        if name not in heads:
            refuse("missing identity header (%s)" % name)
    pair = heads["proxy-pair"]
    pin = heads["checker-pin"]
    if pair == "unresolved":
        refuse("unresolved identity header (proxy-pair)")
    first, sep, second = pair.partition(":")
    if not sep or not SHA64.match(first) or not SHA64.match(second):
        refuse("malformed identity header (proxy-pair)")
    if pin == "unresolved":
        refuse("unresolved identity header (checker-pin)")
    if not SHA40.match(pin):
        refuse("malformed identity header (checker-pin)")
    return pair, pin


def verify_ordinary_row(key, fields, root, manifest, status="PASS"):
    """PASS/MISS row evidence binding (leaf: ordinary).

    status selects the MISS-ABSENT leaf: a MISS row whose manifest
    entry is (--, --) with byte-exact receipt markers (log EMPTY +
    digest=- + path=-, the genuine record_gate MISS-ABSENT
    emission) refuses `missed row` with NO rehash (brief Step 4);
    anything else on that shape fails closed as missing evidence.
    """
    for need in ("rc", "log", "digest", "path"):
        if need not in fields:
            refuse("missing evidence (%s)" % key)
    if status == "MISS" and manifest.get(key) == ("--", "--"):
        if fields["log"] != "" or fields["digest"] != "-" \
                or fields["path"] != "-":
            refuse("missing evidence (%s)" % key)
        refuse("missed row (%s)" % key)
    if not SHA64.match(fields["log"]) \
            or not SHA64.match(fields["digest"]):
        refuse("missing evidence (%s)" % key)
    if key not in manifest:
        refuse("step-manifest entry mismatch (%s)" % key)
    xpath, xdigest = manifest[key]
    if xpath == "--" or xdigest == "--":
        refuse("missing evidence (%s)" % key)
    if fields["path"] != xpath:
        refuse("step-manifest entry mismatch (%s)" % key)
    if fields["log"] != xdigest or fields["digest"] != xdigest:
        refuse("digest mismatch (%s)" % key)
    full = anchored(root, xpath)
    if full is None or not os.path.isfile(full):
        refuse("missing evidence (%s)" % key)
    if sha256_file(full) != xdigest:
        refuse("digest mismatch (%s)" % key)


def verify_blocked_row(key, fields, root, manifest):
    """BLOCKED row binding (genuine record_blocked shape: rc=-, log,
    reason; no digest/path). The manifest entry must exist; a genuine
    entry binds (log == entry digest == rehashed bytes), the empty
    marker is accepted as recorded. The caller refuses FOR the
    blocked status once the binding holds."""
    for need in ("rc", "log", "reason"):
        if need not in fields:
            refuse("missing evidence (%s)" % key)
    if fields["rc"] != "-":
        refuse("bad rc (%s rc=%s)" % (key, fields.get("rc")))
    if key in manifest:
        xpath, xdigest = manifest[key]
        if xpath == "--" or xdigest == "--":
            return
    if not SHA64.match(fields["log"]):
        refuse("missing evidence (%s)" % key)
    if key not in manifest:
        refuse("step-manifest entry mismatch (%s)" % key)
    xpath, xdigest = manifest[key]
    if fields["log"] != xdigest:
        refuse("digest mismatch (%s)" % key)
    full = anchored(root, xpath)
    if full is None or not os.path.isfile(full):
        refuse("missing evidence (%s)" % key)
    if sha256_file(full) != xdigest:
        refuse("digest mismatch (%s)" % key)


def verify_subrun(key, fields, root, manifest):
    """SUBRUN row binding (leaf: demo lane)."""
    phase, _, lane = key.partition("-")
    for need in ("rc", "findings", "log", "logpath"):
        if need not in fields:
            refuse("missing evidence (%s)" % key)
    if not re.fullmatch(r"[0-9]+", fields["rc"]) \
            or not re.fullmatch(r"[0-9]+", fields["findings"]):
        refuse("malformed row")
    if phase == "full":
        if fields["rc"] != "1":
            refuse("subrun status mismatch (%s)" % key)
        if fields["logpath"] != "check-%s-full.log" % lane:
            refuse("subrun logpath mismatch (%s)" % key)
    elif phase == "compare":
        if fields["rc"] != "0":
            refuse("subrun status mismatch (%s)" % key)
    else:
        refuse("unexpected row (%s)" % key)
    if not SHA64.match(fields["log"]):
        refuse("missing evidence (%s)" % key)
    if key not in manifest:
        refuse("step-manifest entry mismatch (%s)" % key)
    xpath, xdigest = manifest[key]
    want = "demo-image/%s/%s" % (phase, fields["logpath"])
    if xpath != want:
        refuse("subrun logpath mismatch (%s)" % key)
    if fields["log"] != xdigest:
        refuse("subrun digest mismatch (%s)" % key)
    full = anchored(root, xpath)
    if full is None or not os.path.isfile(full):
        refuse("missing evidence (%s)" % key)
    if sha256_file(full) != xdigest:
        refuse("subrun digest mismatch (%s)" % key)
    if phase == "full":
        runid = demo_subrun_runid(
            full, "check-%s-full-" % lane)
        if runid is None:
            refuse("subrun logpath mismatch (%s)" % key)
        findings = anchored(
            root, "demo-image/full/%s/findings.txt" % runid)
    else:
        compare_log = anchored(root, "demo-image/compare/compare.log")
        if compare_log is None:
            refuse("missing evidence (%s)" % key)
        runid = demo_subrun_runid(compare_log, "compare-")
        if runid is None:
            refuse("subrun logpath mismatch (%s)" % key)
        if fields["logpath"] != "%s/%s/checker.log" % (runid, lane):
            refuse("subrun logpath mismatch (%s)" % key)
        findings = anchored(
            root, "demo-image/compare/%s/%s/findings.txt"
            % (runid, lane))
    if findings is None:
        refuse("missing evidence (%s)" % key)
    if findings_lines(findings) != int(fields["findings"]):
        refuse("subrun findings mismatch (%s)" % key)


def check_phaselogs(fields, root):
    if "phaselogs" not in fields:
        refuse("phaselogs mismatch")
    pairs = {}
    for item in fields["phaselogs"].split(" "):
        name, sep, digest = item.partition("=")
        if not sep or not SHA64.match(digest):
            refuse("phaselogs mismatch")
        pairs[name] = digest
    if set(pairs) != set(DEMO_PHASES):
        refuse("phaselogs mismatch")
    for name, digest in pairs.items():
        full = anchored(root, "demo-image/%s.log" % name)
        if full is None or sha256_file(full) != digest:
            refuse("phaselogs mismatch")


def recompute_tree_digest(tree):
    """NUL-record tree manifest digest (the producer recipe)."""
    try:
        raw = os.fsencode(tree)
    except (TypeError, ValueError):
        return None
    if not os.path.isdir(raw) or os.path.islink(raw):
        return None
    names = []
    for root, dirs, files in os.walk(raw):
        for name in files:
            full = os.path.join(root, name)
            try:
                status = os.lstat(full)
            except OSError:
                return None
            if not stat.S_ISREG(status.st_mode) \
                    and not stat.S_ISLNK(status.st_mode):
                continue
            rel = os.path.relpath(full, raw)
            names.append(b"./" + rel)
        for name in list(dirs):
            full = os.path.join(root, name)
            try:
                if os.path.islink(full):
                    rel = os.path.relpath(full, raw)
                    names.append(b"./" + rel)
            except OSError:
                return None
    names.sort()
    digest = hashlib.sha256()
    for name in names:
        full = os.path.join(raw, name[2:])
        try:
            status = os.lstat(full)
        except OSError:
            return None
        mode = format(stat.S_IMODE(status.st_mode), "o").encode(
            "ascii")
        if stat.S_ISLNK(status.st_mode):
            try:
                target = os.readlink(full)
            except OSError:
                return None
            digest.update(b"L " + mode + b" " + name + b"\0"
                          + target + b"\0")
        else:
            file_digest = sha256_file(
                os.fsdecode(full) if isinstance(full, bytes)
                else full)
            if file_digest is None:
                return None
            digest.update(b"F " + mode + b" " + name + b"\0"
                          + file_digest.encode("ascii") + b"\0")
    return digest.hexdigest()


def check_bundle_binding(heads, rows, root):
    """Handoff digests == row digests == recomputed bytes."""
    handoff = os.path.join(root, "bundle-handoff.env")
    try:
        with open(handoff, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        refuse("bundle binding mismatch (missing handoff)")
    env = {}
    for line in lines:
        if "=" in line:
            key, _, value = line.partition("=")
            env[key] = value
    for need in ("BUNDLE_TREE", "STAGED_ARCHIVE", "TREE_DIGEST",
                 "TREE_MANIFEST", "ARCHIVE_DIGEST", "BUILD_STATUS",
                 "BUILD_LOG"):
        if need not in env or not env[need]:
            refuse("bundle binding mismatch (%s)" % need)
    if env["BUILD_STATUS"] != "ok":
        refuse("bundle binding mismatch (build status)")
    if not SHA64.match(env["TREE_DIGEST"]) \
            or not SHA64.match(env["ARCHIVE_DIGEST"]):
        refuse("bundle binding mismatch (digest shape)")
    tree = env["BUNDLE_TREE"]
    if not os.path.isabs(tree):
        tree = os.path.join(os.getcwd(), tree)
    if os.path.islink(tree) or not os.path.isdir(tree):
        refuse("bundle binding mismatch (bundle tree)")
    archive = env["STAGED_ARCHIVE"]
    if not os.path.isabs(archive):
        archive = os.path.join(root, archive)
    if os.path.islink(archive) or not os.path.isfile(archive):
        refuse("bundle binding mismatch (staged archive)")
    if sha256_file(archive) != env["ARCHIVE_DIGEST"]:
        refuse("bundle binding mismatch (staged archive)")
    if heads.get("archive sha256") != env["ARCHIVE_DIGEST"]:
        refuse("bundle binding mismatch (archive header)")
    manifest_path = env["TREE_MANIFEST"]
    if not os.path.isabs(manifest_path):
        manifest_path = os.path.join(root, manifest_path)
    if sha256_file(manifest_path) != env["TREE_DIGEST"]:
        refuse("bundle binding mismatch (tree manifest)")
    if recompute_tree_digest(tree) != env["TREE_DIGEST"]:
        refuse("bundle binding mismatch (bundle tree)")
    by_key = {}
    for key, status, fields in rows:
        if status in ("PASS", "MISS", "BLOCKED"):
            by_key[key] = (status, fields)
    if "test-release-install.sh" in by_key:
        _status, fields = by_key["test-release-install.sh"]
        if fields.get("treedigest") != env["TREE_DIGEST"] \
                or fields.get("archivedigest") \
                != env["ARCHIVE_DIGEST"]:
            refuse("bundle binding mismatch (install row)")
    if "make-release.sh" in by_key:
        _status, fields = by_key["make-release.sh"]
        if sha256_file(env["BUILD_LOG"]) != fields.get("digest"):
            refuse("bundle binding mismatch (build log)")


def check_manifest_path(heads, body, want_mode, want_scope, rev,
                        run_id, nonce, allow_task):
    """Shared manifest-path verification (complete/task/fallback)."""
    schema = heads.get("manifest-schema")
    if schema is None:
        refuse("missing manifest schema")
    if schema != "2":
        refuse("unsupported manifest schema (have %s)" % schema)
    if "ci-run" in heads:
        if allow_task:
            refuse("non-local task matrix (ci-run present)")
        refuse("push receipt requires --push-advisory (mode=%s "
               "scope=%s)" % (heads.get("mode", "?"),
                               heads.get("scope", "?")))
    if heads.get("mode") != want_mode:
        refuse("mode mismatch (want %s have %s)"
               % (want_mode, heads.get("mode")))
    if heads.get("scope") != want_scope:
        refuse("scope mismatch (want %s have %s)"
               % (want_scope, heads.get("scope")))
    if heads.get("rev") != rev:
        refuse("rev mismatch (want %s have %s)"
               % (rev, heads.get("rev")))
    return heads, body


def collect_rows(body):
    """Parse body lines into (rows, omitted); duplicates refuse."""
    rows = []
    omitted = []
    seen = set()
    for line in body:
        if line.startswith("omitted: "):
            omitted.append(line[len("omitted: "):])
            continue
        key, status, fields = parse_row(line)
        if key in seen:
            if status == "SUBRUN":
                refuse("duplicate subrun (%s)" % key)
            refuse("duplicate row (%s)" % key)
        seen.add(key)
        rows.append((key, status, fields))
    return rows, omitted


def check_tally(tally, rows):
    counts = {"PASS": 0, "MISS": 0, "BLOCKED": 0}
    for _key, status, _fields in rows:
        if status in counts:
            counts[status] += 1
    if tally != (counts["PASS"], counts["MISS"], counts["BLOCKED"]):
        refuse("tally mismatch")


def verify_rows(rows, root, manifest, nested_want):
    """Per-row status + evidence verification (all leaves)."""
    nested_seen = {}
    subrun_seen = set()
    by_key = {}
    for key, status, fields in rows:
        if status == "SUBRUN":
            if key not in SUBRUN_KEYS:
                refuse("unexpected row (%s)" % key)
            subrun_seen.add(key)
            verify_subrun(key, fields, root, manifest)
        elif status == "NESTED":
            nested_seen[key] = fields.get("parent")
        elif status == "MISS":
            verify_ordinary_row(key, fields, root, manifest, "MISS")
            refuse("missed row (%s)" % key)
        elif status == "BLOCKED":
            verify_blocked_row(key, fields, root, manifest)
            refuse("refused for blocked-status (%s)" % key)
        elif status == "PASS":
            if fields.get("rc") != "0":
                refuse("bad rc (%s rc=%s)"
                       % (key, fields.get("rc")))
            verify_ordinary_row(key, fields, root, manifest)
            by_key[key] = fields
        else:
            refuse("malformed row")
    for key in SUBRUN_KEYS:
        if key not in subrun_seen:
            refuse("missing subrun (%s)" % key)
    for name, parent in nested_want:
        if name not in nested_seen:
            refuse("missing nested row (%s)" % name)
        if nested_seen[name] != parent:
            refuse("nested row mis-parented (%s)" % name)
        if parent not in by_key:
            refuse("nested row mis-parented (%s)" % name)
    for name in nested_seen:
        if name not in dict(nested_want):
            refuse("unexpected row (%s)" % name)
    return by_key


def verify_rows_task(rows, root, manifest):
    """Task path: every row PASS + verified, no SUBRUN/NESTED."""
    by_key = {}
    for key, status, fields in rows:
        if status == "SUBRUN":
            refuse("unexpected row (%s)" % key)
        if status == "NESTED":
            refuse("unexpected row (%s)" % key)
        if status == "MISS":
            verify_ordinary_row(key, fields, root, manifest, "MISS")
            refuse("missed row (%s)" % key)
        if status == "BLOCKED":
            verify_blocked_row(key, fields, root, manifest)
            refuse("refused for blocked-status (%s)" % key)
        if status != "PASS":
            refuse("malformed row")
        if fields.get("rc") != "0":
            refuse("bad rc (%s rc=%s)" % (key, fields.get("rc")))
        verify_ordinary_row(key, fields, root, manifest)
        by_key[key] = fields
    return by_key


def run_complete(manifest_path, rev, run_id, nonce):
    root = os.path.dirname(os.path.abspath(manifest_path))
    heads, tally, body = parse_receipt(manifest_path)
    check_manifest_path(heads, body, "full", "full", rev, run_id,
                        nonce, False)
    if heads.get("run-id") != run_id:
        refuse("run-id mismatch (want %s have %s)"
               % (run_id, heads.get("run-id")))
    if "freshness-nonce" not in heads:
        refuse("missing freshness marker")
    if heads["freshness-nonce"] != nonce:
        refuse("nonce mismatch (want %s have %s)"
               % (nonce, heads["freshness-nonce"]))
    _pair, pin = check_identity_headers(heads)
    trusted_commit(rev)
    entries = trusted_inventory(rev)
    nested_want = [(entry["name"], entry["parent"])
                   for entry in entries
                   if entry.get("role") == "nested"]
    nested_names = {name for name, _ in nested_want}
    drivers = [name for name in inventory_driver_keys(entries)
               if name not in nested_names]
    if pin != trusted_baseline_pin(rev):
        refuse("checker-pin mismatch")
    rows, omitted = collect_rows(body)
    if omitted:
        refuse("omitted line on full path (%s)" % omitted[0])
    check_tally(tally, rows)
    want = set(REQUIRED_FULL_NON_DRIVER) | set(drivers)
    have = {key for key, status, _ in rows
            if status in ("PASS", "MISS", "BLOCKED")}
    for key in sorted(want - have):
        refuse("missing required row (%s)" % key)
    for key in sorted(have - want):
        refuse("unexpected row (%s)" % key)
    by_key = verify_rows(rows, root,
                         parse_step_manifest(
                             os.path.join(root, "step-manifest.txt"),
                             run_id),
                         nested_want)
    if "test-demo-image.sh" in by_key:
        check_phaselogs(by_key["test-demo-image.sh"], root)
    check_bundle_binding(heads, rows, root)
    return "full receipt ok"


def run_task(manifest_path, rev, run_id):
    root = os.path.dirname(os.path.abspath(manifest_path))
    heads, tally, body = parse_receipt(manifest_path)
    check_manifest_path(heads, body, "task", "full", rev, run_id,
                        None, True)
    if heads.get("run-id") != run_id:
        refuse("run-id mismatch (want %s have %s)"
               % (run_id, heads.get("run-id")))
    _pair, pin = check_identity_headers(heads)
    trusted_commit(rev)
    entries = trusted_inventory(rev)
    drivers = set(inventory_driver_keys(entries))
    drivers |= {"test-c-abi.sh --negative", "make-release.sh"}
    if pin != trusted_baseline_pin(rev):
        refuse("checker-pin mismatch")
    rows, omitted = collect_rows(body)
    check_tally(tally, rows)
    want = set(REQUIRED_TASK_KEYS)
    have = {key for key, status, _ in rows
            if status in ("PASS", "MISS", "BLOCKED")}
    for key in sorted(want - have):
        refuse("missing required row (%s)" % key)
    for key in sorted(have - want):
        refuse("unexpected row (%s)" % key)
    if set(omitted) != drivers - want or len(omitted) != len(
            drivers - want):
        refuse("omitted set mismatch")
    verify_rows_task(rows, root,
                     parse_step_manifest(
                         os.path.join(root, "step-manifest.txt"),
                         run_id))
    check_bundle_binding(heads, rows, root)
    return "task receipt ok"


def run_fallback(manifest_path, rev):
    root = os.path.dirname(os.path.abspath(manifest_path))
    heads, tally, body = parse_receipt(manifest_path)
    check_manifest_path(heads, body, "full",
                        "release-evidence-fallback", rev, None,
                        None, False)
    _pair, pin = check_identity_headers(heads)
    trusted_commit(rev)
    entries = trusted_inventory(rev)
    nested_want = [(entry["name"], entry["parent"])
                   for entry in entries
                   if entry.get("role") == "nested"]
    nested_names = {name for name, _ in nested_want}
    drivers = [name for name in inventory_driver_keys(entries)
               if name not in nested_names]
    if pin != trusted_baseline_pin(rev):
        refuse("checker-pin mismatch")
    rows, omitted = collect_rows(body)
    if omitted:
        refuse("omitted line on fallback path (%s)" % omitted[0])
    check_tally(tally, rows)
    want = set(drivers) | {"test-c-abi.sh --negative",
                           "make-release.sh"}
    have = {key for key, status, _ in rows
            if status in ("PASS", "MISS", "BLOCKED")}
    for key in sorted(want - have):
        refuse("missing required row (%s)" % key)
    for key in sorted(have - want):
        refuse("unexpected row (%s)" % key)
    by_key = verify_rows(rows, root,
                         parse_step_manifest(
                             os.path.join(root, "step-manifest.txt"),
                             heads.get("run-id", "none")),
                         nested_want)
    if "test-demo-image.sh" in by_key:
        check_phaselogs(by_key["test-demo-image.sh"], root)
    check_bundle_binding(heads, rows, root)
    return "fallback receipt ok"


def run_scoped(manifest_path, scope, rev):
    name = scope[len("driver:"):]
    try:
        with open(manifest_path, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        refuse("cannot read manifest (%s)" % manifest_path)
    if len(lines) != 9:
        refuse("malformed cell receipt")
    fields = {}
    for line in lines:
        if ": " not in line:
            refuse("malformed cell receipt")
        key, _, value = line.partition(": ")
        fields[key] = value
    if fields.get("manifest-schema") != "2":
        refuse("unsupported manifest schema")
    if fields.get("scope") != scope:
        refuse("scope mismatch (want %s have %s)"
               % (scope, fields.get("scope")))
    if fields.get("mode") != "full":
        refuse("mode mismatch (want full have %s)"
               % fields.get("mode"))
    if fields.get("rev") != rev:
        refuse("rev mismatch (want %s have %s)"
               % (rev, fields.get("rev")))
    if fields.get("cell") != name:
        refuse("cell mismatch (want %s have %s)"
               % (name, fields.get("cell")))
    if fields.get("rc") != "0":
        refuse("cell rc (%s)" % fields.get("rc"))
    if not SHA64.match(fields.get("log-digest", "")):
        refuse("missing cell evidence")
    if not fields.get("log") or not fields.get("input"):
        refuse("missing cell evidence")
    here = os.path.dirname(os.path.abspath(manifest_path))
    cands = [os.path.join(here, fields["log"]),
             os.path.join(os.path.dirname(here), fields["log"])]
    for cand in cands:
        if os.path.isfile(cand):
            if sha256_file(cand) != fields["log-digest"]:
                refuse("cell digest mismatch")
            break
    else:
        refuse("missing cell evidence")
    return "driver receipt ok: %s" % name


def run_push(manifest_path, ci_run, ci_attempt, push_sha):
    root = os.path.dirname(os.path.abspath(manifest_path))
    heads, tally, body = parse_receipt(manifest_path)
    schema = heads.get("manifest-schema")
    if schema != "2":
        refuse("unsupported manifest schema")
    if heads.get("ci-run") != ci_run:
        refuse("push receipt mismatch (ci-run)")
    if heads.get("ci-attempt") != ci_attempt:
        refuse("push receipt mismatch (ci-attempt)")
    if heads.get("rev") != push_sha:
        refuse("push receipt mismatch (rev)")
    if heads.get("mode") != "task":
        refuse("mode mismatch (want task have %s)"
               % heads.get("mode"))
    if heads.get("scope") != "full":
        refuse("scope mismatch (want full have %s)"
               % heads.get("scope"))
    if "run-id" not in heads:
        refuse("run-id mismatch (want bound have none)")
    _pair, pin = check_identity_headers(heads)
    trusted_commit(push_sha)
    entries = trusted_inventory(push_sha)
    drivers = set(inventory_driver_keys(entries))
    drivers |= {"test-c-abi.sh --negative", "make-release.sh"}
    if pin != trusted_baseline_pin(push_sha):
        refuse("checker-pin mismatch")
    rows, omitted = collect_rows(body)
    check_tally(tally, rows)
    want = set(REQUIRED_TASK_KEYS)
    have = {key for key, status, _ in rows
            if status in ("PASS", "MISS", "BLOCKED")}
    for key in sorted(want - have):
        refuse("missing required row (%s)" % key)
    for key in sorted(have - want):
        refuse("unexpected row (%s)" % key)
    if set(omitted) != drivers - want or len(omitted) != len(
            drivers - want):
        refuse("omitted set mismatch")
    verify_rows_task(rows, root,
                     parse_step_manifest(
                         os.path.join(root, "step-manifest.txt"),
                         heads["run-id"]))
    check_bundle_binding(heads, rows, root)
    return "push advisory ok"


def api_get(base, repo, path):
    url = "%s/repos/%s%s" % (base.rstrip("/"), repo, path)
    request = urllib.request.Request(
        url, headers={"Accept": "application/vnd.github+json",
                      "User-Agent": "haskoki-verify-manifest"})
    try:
        with urllib.request.urlopen(request,
                                    timeout=30) as handle:
            return handle.status, json.load(handle)
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.load(exc)
        except ValueError:
            return exc.code, {}
    except (urllib.error.URLError, OSError, ValueError):
        refuse("legacy api unreachable")


def member_digest(path):
    if os.path.islink(path):
        return None
    if os.path.isfile(path):
        if os.path.getsize(path) == 0:
            return None
        return sha256_file(path)
    if not os.path.isdir(path):
        return None
    digest = hashlib.sha256()
    seen = 0
    for root, _dirs, files in os.walk(path):
        for name in sorted(files):
            full = os.path.join(root, name)
            if os.path.islink(full) or not os.path.isfile(full):
                return None
            rel = os.path.relpath(full, path)
            content = sha256_file(full)
            if content is None:
                return None
            digest.update(rel.encode("utf-8") + b"\0"
                          + content.encode("ascii"))
            seen += 1
    if seen == 0:
        return None
    return digest.hexdigest()


def run_legacy(run_id, attempt, byted, rev):
    base = os.environ.get("HASKOKI_GH_API_BASE",
                          "https://api.github.com")
    repo = os.environ.get("HASKOKI_GH_REPO", "mingulov/haskoki")
    if attempt != "1":
        refuse("legacy attempt must be 1 (have %s)" % attempt)
    status, run = api_get(base, repo,
                          "/actions/runs/%s" % run_id)
    if status != 200:
        refuse("legacy run not found")
    if run.get("run_attempt") != 1:
        refuse("legacy run has multiple attempts")
    if run.get("head_sha") != rev:
        refuse("legacy rev mismatch (want %s have %s)"
               % (rev, run.get("head_sha")))
    if run.get("conclusion") != "success" \
            or run.get("status") != "completed":
        refuse("legacy run conclusion (have %s)"
               % run.get("conclusion"))
    status, jobs_doc = api_get(
        base, repo, "/actions/runs/%s/attempts/1/jobs?per_page=100"
        % run_id)
    if status != 200:
        refuse("legacy jobs unreachable")
    jobs = jobs_doc.get("jobs", [])
    if jobs_doc.get("total_count", len(jobs)) != len(jobs):
        refuse("legacy jobs paginated")
    good = {job.get("name") for job in jobs
            if job.get("conclusion") == "success"
            and job.get("status") == "completed"
            and job.get("run_attempt") == 1}
    for name in LEGACY_REQUIRED_JOBS:
        if name not in good:
            refuse("legacy producer missing (%s)" % name)
    status, attempt2 = api_get(
        base, repo,
        "/actions/runs/%s/attempts/2/jobs?per_page=5" % run_id)
    if status == 200 and attempt2.get("jobs"):
        refuse("legacy run has multiple attempts")
    if status != 200 and status != 404:
        refuse("legacy jobs unreachable")
    status, arts_doc = api_get(
        base, repo, "/actions/runs/%s/artifacts?per_page=100"
        % run_id)
    if status != 200:
        refuse("legacy artifacts unreachable")
    arts = arts_doc.get("artifacts", [])
    if arts_doc.get("total_count", len(arts)) != len(arts):
        refuse("legacy artifacts paginated")
    by_name = {art.get("name"): art for art in arts}
    lines = ["legacy receipt ok"]
    for name in sorted(LEGACY_REQUIRED_MEMBERS):
        art = by_name.get(name)
        if art is None or art.get("expired"):
            refuse("legacy member missing (%s)" % name)
        digest = member_digest(os.path.join(byted, name))
        if digest is None:
            refuse("legacy member missing (%s)" % name)
        lines.append("digest %s %s # id %s"
                     % (name, digest, art.get("id")))
    return "\n".join(lines)


def usage_error(message):
    sys.stderr.write(USAGE)
    sys.stderr.write("verify-manifest.py: %s\n" % message)
    return 2


def main(argv):
    args = argv[1:]
    get = {}
    flags = set()
    i = 0
    two_arg = {"--scope": 1, "--manifest": 1, "--rev": 1,
               "--run-id": 1, "--nonce": 1, "--bytes": 1,
               "--ci-run": 1, "--ci-attempt": 1, "--push-sha": 1}
    while i < len(args):
        token = args[i]
        if token in two_arg:
            if i + 1 >= len(args):
                return usage_error("missing value for %s" % token)
            get[token] = args[i + 1]
            i += 2
        elif token == "--legacy-ci":
            if i + 2 >= len(args):
                return usage_error("missing value for --legacy-ci")
            get[token] = (args[i + 1], args[i + 2])
            i += 3
        elif token in ("--allow-task", "--push-advisory"):
            flags.add(token)
            i += 1
        else:
            return usage_error("unknown argument %s" % token)
    modes = [token for token in
             ("--allow-task", "--scope", "--legacy-ci",
              "--push-advisory")
             if token in flags or token in get]
    if "--legacy-ci" in get:
        if modes != ["--legacy-ci"]:
            return usage_error("exclusive path --legacy-ci")
        if "--bytes" not in get or "--rev" not in get:
            return usage_error("--legacy-ci needs --bytes + --rev")
        if "--manifest" in get:
            return usage_error("--legacy-ci takes no --manifest")
        run_id, attempt = get["--legacy-ci"]
        if not re.fullmatch(r"[0-9]+", run_id):
            return usage_error("run id must be numeric")
        if not re.fullmatch(r"[0-9]+", attempt):
            return usage_error("attempt must be numeric")
        if not SHA40.match(get["--rev"]):
            return usage_error("rev must be 40 hex")
        try:
            print(run_legacy(run_id, attempt, get["--bytes"],
                             get["--rev"]))
        except Refusal as exc:
            print("not release evidence: %s" % exc)
            return 1
        return 0
    if "--push-advisory" in flags:
        if modes != ["--push-advisory"]:
            return usage_error("exclusive path --push-advisory")
        for need in ("--manifest", "--ci-run", "--ci-attempt",
                     "--push-sha"):
            if need not in get:
                return usage_error(
                    "--push-advisory needs %s" % need)
        for banned in ("--rev", "--run-id", "--nonce", "--bytes"):
            if banned in get:
                return usage_error(
                    "%s forbidden with --push-advisory" % banned)
        if not re.fullmatch(r"[0-9]+", get["--ci-run"]):
            return usage_error("ci-run must be numeric")
        if not re.fullmatch(r"[0-9]+", get["--ci-attempt"]):
            return usage_error("ci-attempt must be numeric")
        if not SHA40.match(get["--push-sha"]):
            return usage_error("push-sha must be 40 hex")
        try:
            print(run_push(get["--manifest"], get["--ci-run"],
                           get["--ci-attempt"], get["--push-sha"]))
        except Refusal as exc:
            print("not release evidence: %s" % exc)
            return 1
        return 0
    if "--scope" in get:
        if modes != ["--scope"]:
            return usage_error("exclusive path --scope")
        for banned in ("--run-id", "--nonce", "--bytes"):
            if banned in get:
                return usage_error(
                    "%s forbidden with --scope" % banned)
        if "--manifest" not in get or "--rev" not in get:
            return usage_error("--scope needs --manifest + --rev")
        if not SHA40.match(get["--rev"]):
            return usage_error("rev must be 40 hex")
        scope = get["--scope"]
        try:
            if scope == "release-evidence-fallback":
                print(run_fallback(get["--manifest"],
                                   get["--rev"]))
            elif scope.startswith("driver:") and len(scope) > 7:
                print(run_scoped(get["--manifest"], scope,
                                 get["--rev"]))
            else:
                return usage_error("unknown scope %s" % scope)
        except Refusal as exc:
            print("not release evidence: %s" % exc)
            return 1
        return 0
    for need in ("--manifest", "--rev", "--run-id", "--nonce"):
        if need not in get:
            return usage_error("needs %s" % need)
    if "--bytes" in get:
        return usage_error("--bytes needs --legacy-ci")
    if not SHA40.match(get["--rev"]):
        return usage_error("rev must be 40 hex")
    if not get["--run-id"] or "\n" in get["--run-id"]:
        return usage_error("run-id must be non-empty")
    try:
        if "--allow-task" in flags:
            print(run_task(get["--manifest"], get["--rev"],
                           get["--run-id"]))
        else:
            if not SHA16.match(get["--nonce"]):
                return usage_error("nonce must be 16 hex")
            print(run_complete(get["--manifest"], get["--rev"],
                               get["--run-id"], get["--nonce"]))
    except Refusal as exc:
        print("not release evidence: %s" % exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
