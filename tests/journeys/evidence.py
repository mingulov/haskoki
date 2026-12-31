"""Record shapes, leg-table validation, recomputing check."""

import hashlib
import json
import re
import sys
from pathlib import Path, PurePath


JR_MISSING = "JR-MISSING"
JR_DUPLICATE = "JR-DUPLICATE"
JR_UNKNOWN = "JR-UNKNOWN"
JR_STATUS = "JR-STATUS"
JR_EXIT = "JR-EXIT"
JR_MARKER = "JR-MARKER"
JR_REFUSAL_UNREACHED = "JR-REFUSAL-UNREACHED"
JR_VERIFY = "JR-VERIFY"
JR_UNCHANGED = "JR-UNCHANGED"
JR_MODULE = "JR-MODULE"
JR_CONFIG = "JR-CONFIG"
JR_PIN = "JR-PIN"
JR_SETUP = "JR-SETUP"
JR_TIMEOUT = "JR-TIMEOUT"
JR_ORDER = "JR-ORDER"
JR_TABLE = "JR-TABLE"
JR_FILE = "JR-FILE"
JR_PHASE = "JR-PHASE"
JR_RECORD = "JR-RECORD"
JR_SELF_REPORT = "JR-SELF-REPORT"

RUN_LEG = "(run)"

# Per-leg evidence rules: a record that claims "pass" while one of
# these fails for its leg additionally draws JR-SELF-REPORT.
# Structural findings (missing/duplicate/unknown records, table shape,
# run-level module drift, incomplete phases, order) never draw it:
# there is no single pass claim to contradict.
SELF_REPORT_TRIGGERS = frozenset([
    JR_EXIT, JR_MARKER, JR_REFUSAL_UNREACHED, JR_VERIFY, JR_UNCHANGED,
    JR_MODULE, JR_CONFIG, JR_PIN, JR_SETUP, JR_TIMEOUT, JR_FILE,
    JR_RECORD,
])

PIN_FIELDS = ("package", "package_version", "runtime_version",
              "compile_target")


class UsageError(Exception):
    pass


def load_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


KNOWN_PLACEHOLDERS = frozenset(
    ["@MODULE@", "@RUN@", "@CFG@", "@NATIVE@", "@SRC@"])
PLACEHOLDER_RE = re.compile(r"@[^@\s]+@")

PHASES = ("module", "verifier")

FILE_OPS = ("equal", "nonempty", "absent")


def unknown_placeholders(text):
    """Unknown @...@ tokens in text, sorted; known ones are allowed."""
    found = set()
    for match in PLACEHOLDER_RE.finditer(text):
        token = match.group(0)
        if token not in KNOWN_PLACEHOLDERS:
            found.add(token)
    return sorted(found)


def is_run_relative(rel):
    if not isinstance(rel, str) or not rel:
        return False
    parsed = PurePath(rel)
    return not parsed.is_absolute() and ".." not in parsed.parts


def safe_leg(leg):
    return leg.replace("/", "_")


def token_contains(haystack, needle):
    """True when needle occurs in haystack as a whole token.

    A whole token is bounded on each side by the string edge,
    whitespace or a double quote.
    """
    if not needle:
        return False
    start = 0
    while True:
        index = haystack.find(needle, start)
        if index < 0:
            return False
        left = haystack[index - 1] if index else ""
        end = index + len(needle)
        right = haystack[end:end + 1]
        if (not left or left.isspace() or left == '"') and (
                not right or right.isspace() or right == '"'):
            return True
        start = index + 1


def validate_legs_table(table):
    """Structural problems in a leg table as (leg, detail) pairs.

    The leg label is the row name, "(row N)" for a nameless row, or
    "(run)" for top-level problems. An empty list means the table is
    structurally sound. Mirrors tests/journeys/legs-schema.json; the
    cross-references (row profiles, verification and order targets,
    the placeholder whitelist, run-relative paths) live only here.
    """
    if not isinstance(table, dict):
        return [(RUN_LEG, "leg table is not an object")]
    problems = []
    schema_id = table.get("$schema")
    if schema_id is not None and schema_id != "haskoki-journey-legs/1":
        problems.append((RUN_LEG,
                         f"leg table $schema {schema_id!r} is unexpected"))
    clients = table.get("clients")
    if not isinstance(clients, dict):
        problems.append((RUN_LEG, "leg table clients is not an object"))
        clients = {}
    else:
        for name in sorted(clients):
            problems.extend(_validate_client_pin(name, clients[name]))
    profiles = table.get("profiles")
    if not isinstance(profiles, dict):
        problems.append((RUN_LEG, "leg table profiles is not an object"))
        profiles = {}
    else:
        for name in sorted(profiles):
            problems.extend(
                _validate_profile(name, profiles[name], clients))
    probes = table.get("probes")
    if probes is not None:
        problems.extend(_validate_probes(probes))
    legs = table.get("legs")
    if not isinstance(legs, list):
        problems.append((RUN_LEG, "leg table legs is not a list"))
        return problems
    names = set()
    for row in legs:
        name = row.get("name") if isinstance(row, dict) else None
        if isinstance(name, str) and name:
            names.add(name)
    seen = set()
    for index, row in enumerate(legs):
        label = "(row %d)" % index
        if isinstance(row, dict) and isinstance(row.get("name"), str) \
                and row.get("name"):
            label = row["name"]
        if not isinstance(row, dict):
            problems.append((label, "leg row is not an object"))
            continue
        name = row.get("name")
        if not isinstance(name, str) or not name:
            problems.append((label, "leg row lacks a name"))
        elif name in seen:
            problems.append((label, "duplicate leg name"))
        else:
            seen.add(name)
        problems.extend(
            _validate_row(row, label, profiles, clients, names))
    return problems


def _validate_client_pin(name, pin):
    if not isinstance(pin, dict):
        return [(RUN_LEG, f"client {name}: pin is not an object")]
    problems = []
    for field in ("package", "package_version", "runtime_version"):
        value = pin.get(field)
        if value is not None and (not isinstance(value, str)
                                  or not value):
            problems.append((RUN_LEG,
                             f"client {name}: {field} is not a "
                             "non-empty string"))
    argv = pin.get("runtime_argv")
    if argv is not None and (not isinstance(argv, list) or not argv
                             or not all(isinstance(a, str) for a in argv)):
        problems.append((RUN_LEG,
                         f"client {name}: runtime_argv is not a "
                         "non-empty string list"))
    target = pin.get("compile_target")
    if target is not None and (not isinstance(target, str)
                               or not target):
        problems.append((RUN_LEG,
                         f"client {name}: compile_target is not a "
                         "non-empty string"))
    return problems


def _validate_probes(probes):
    if not isinstance(probes, dict):
        return [(RUN_LEG, "leg table probes is not an object")]
    problems = []
    for name in sorted(probes):
        entry = probes[name]
        label = f"probe {name}"
        if not isinstance(entry, dict):
            problems.append((RUN_LEG, f"{label}: not an object"))
            continue
        path = entry.get("path")
        if not isinstance(path, str) or not path \
                or not is_run_relative(path):
            problems.append((RUN_LEG,
                             f"{label}: path is not a relative path"))
        sha = entry.get("sha256")
        if not isinstance(sha, str) or len(sha) != 64 \
                or any(char not in "0123456789abcdef"
                       for char in sha):
            problems.append((RUN_LEG,
                             f"{label}: sha256 is not 64 hex"))
        for key in ("compile", "run"):
            argv = entry.get(key)
            if argv is None:
                continue
            if not isinstance(argv, list) or not argv \
                    or not all(isinstance(a, str) for a in argv):
                problems.append((RUN_LEG,
                                 f"{label}: {key} is not a non-empty "
                                 "string list"))
            else:
                for token in unknown_placeholders("\n".join(argv)):
                    problems.append((RUN_LEG,
                                     f"{label}: unknown placeholder "
                                     f"{token} in {key}"))
    return problems


def _validate_profile(name, profile, clients):
    if not isinstance(profile, dict):
        return [(RUN_LEG, f"profile {name}: not an object")]
    problems = []
    members = profile.get("clients")
    if not isinstance(members, list) or not all(isinstance(c, str)
                                                for c in members):
        problems.append((RUN_LEG,
                         f"profile {name}: clients is not a string list"))
    else:
        for member in members:
            if member not in clients:
                problems.append((RUN_LEG,
                                 f"profile {name}: unknown client {member}"))
    phases = profile.get("phases")
    if (not isinstance(phases, list) or not phases
            or not all(isinstance(p, str) for p in phases)):
        problems.append((RUN_LEG,
                         f"profile {name}: phases is not a non-empty "
                         "string list"))
    else:
        for phase in phases:
            if phase not in PHASES:
                problems.append((RUN_LEG,
                                 f"profile {name}: unknown phase {phase}"))
    return problems


def _validate_row(row, label, profiles, clients, names):
    problems = []
    members = row.get("profiles")
    if (not isinstance(members, list) or not members
            or not all(isinstance(p, str) for p in members)):
        problems.append((label, "leg profiles is not a non-empty "
                                "string list"))
    else:
        for member in members:
            if member not in profiles:
                problems.append((label, f"unknown profile {member}"))
    if row.get("phase") not in PHASES:
        problems.append((label,
                         f"phase {row.get('phase')!r} is not "
                         "module|verifier"))
    client = row.get("client")
    if not isinstance(client, str) or not client:
        problems.append((label, "leg client is not a string"))
    elif client not in clients:
        problems.append((label, f"unknown client {client}"))
    argv = row.get("argv")
    if (not isinstance(argv, list) or not argv
            or not all(isinstance(a, str) for a in argv)):
        problems.append((label, "leg argv is not a non-empty string list"))
    else:
        for token in unknown_placeholders("\n".join(argv)):
            problems.append((label,
                             f"unknown placeholder {token} in argv"))
    cwd = row.get("cwd")
    if cwd is not None:
        if not isinstance(cwd, str):
            problems.append((label, "leg cwd is not a string"))
        else:
            for token in unknown_placeholders(cwd):
                problems.append((label,
                                 f"unknown placeholder {token} in cwd"))
    env = row.get("env")
    if env is not None:
        if not isinstance(env, dict) or not all(
                isinstance(key, str) and isinstance(value, str)
                for key, value in env.items()):
            problems.append((label, "leg env is not a string map"))
        else:
            joined = "\n".join([*env.keys(), *env.values()])
            for token in unknown_placeholders(joined):
                problems.append((label,
                                 f"unknown placeholder {token} in env"))
    timeout = row.get("timeout_seconds")
    if timeout is not None and (type(timeout) is not int or timeout < 1):
        problems.append((label,
                         "timeout_seconds is not a positive integer"))
    problems.extend(_validate_expect(row.get("expect"), label))
    refusal = row.get("expect_refusal")
    if refusal is not None:
        if not isinstance(refusal, dict):
            problems.append((label, "expect_refusal is not an object"))
        else:
            rv = refusal.get("rv")
            if rv is not None and not isinstance(rv, str):
                problems.append((label,
                                 "expect_refusal.rv is not a string"))
            markers = refusal.get("markers")
            if markers is not None and (
                    not isinstance(markers, list)
                    or not all(isinstance(m, str) for m in markers)):
                problems.append((label,
                                 "expect_refusal.markers is not a "
                                 "string list"))
    target = row.get("requires_verification")
    if target is not None:
        if not isinstance(target, str) or not target:
            problems.append((label, "requires_verification is not a "
                                    "non-empty string"))
        elif target not in names:
            problems.append((label,
                             "requires_verification names unknown leg "
                             f"{target}"))
    if row.get("verification") is not None:
        if row.get("verification") != "in-leg":
            problems.append((label,
                             "verification %r is not in-leg"
                             % (row.get("verification"),)))
        marker = row.get("verification_marker")
        if not isinstance(marker, str) or not marker:
            problems.append((label, "in-leg verification lacks a marker"))
    unchanged = row.get("unchanged")
    if unchanged is not None:
        if not is_run_relative(unchanged):
            problems.append((label,
                             "unchanged path is not a run-relative path"))
    deps = row.get("depends_on")
    if deps is not None:
        if not isinstance(deps, list) or not all(isinstance(d, str)
                                                 for d in deps):
            problems.append((label, "depends_on is not a string list"))
        else:
            for dep in deps:
                if dep not in names:
                    problems.append((label,
                                     f"depends_on names unknown leg {dep}"))
    store = row.get("store")
    if store is not None and (not isinstance(store, str) or not store):
        problems.append((label, "leg store is not a non-empty string"))
    return problems


def _validate_expect(expect, label):
    if not isinstance(expect, dict):
        return [(label, "leg expect is not an object")]
    problems = []
    if type(expect.get("exit")) is not int:
        problems.append((label, "expect.exit is not an integer"))
    for key in ("markers", "absent_markers"):
        value = expect.get(key)
        if value is not None and (
                not isinstance(value, list)
                or not all(isinstance(m, str) for m in value)):
            problems.append((label, f"expect.{key} is not a string list"))
    files = expect.get("files")
    if files is not None:
        if not isinstance(files, list):
            problems.append((label, "expect.files is not a list"))
        else:
            for entry in files:
                problems.extend(_validate_file_entry(entry, label))
    return problems


def _validate_file_entry(entry, label):
    if not isinstance(entry, dict):
        return [(label, "expect.files entry is not an object")]
    problems = []
    if not is_run_relative(entry.get("path")):
        problems.append((label, "expect.files entry lacks a run-relative "
                                "path"))
    op = entry.get("op")
    if op not in FILE_OPS:
        problems.append((label, f"expect.files op {op!r} is unknown"))
    if op == "equal" and not is_run_relative(entry.get("other")):
        problems.append((label, "expect.files equal lacks a run-relative "
                                "other path"))
    return problems


def check_run(run_dir, profile, legs_path):
    """Return (failures, required_names).

    failures is a list of (rule, leg, detail) with rule like
    "JR-MISSING" and leg "(run)" for run-level findings. Raises
    UsageError for caller errors (unknown profile, unreadable table).
    """
    run_dir = Path(run_dir)
    try:
        table = load_json(legs_path)
    except (OSError, ValueError) as exc:
        raise UsageError(f"cannot read leg table {legs_path}: {exc}")
    profiles_map = table.get("profiles", {}) if isinstance(table, dict) \
        else {}
    if not isinstance(table, dict) or not isinstance(profiles_map, dict) \
            or profile not in profiles_map:
        raise UsageError(f"unknown profile {profile!r}")
    rows = [row for row in table.get("legs", [])
            if isinstance(row, dict)
            and isinstance(row.get("name"), str)
            and isinstance(row.get("profiles"), list)
            and profile in row.get("profiles")]
    required = [row["name"] for row in rows]
    by_name = {row["name"]: row for row in rows}
    clients = table.get("clients", {})
    if not isinstance(clients, dict):
        clients = {}

    failures = []

    # -- leg table shape: every problem is JR-TABLE, on the row or
    # the run --
    for leg, detail in validate_legs_table(table):
        failures.append((JR_TABLE, leg, detail))

    # -- a profile that resolves to no legs cannot pass --
    if not required:
        failures.append((JR_TABLE, RUN_LEG,
                         f"profile {profile} has no legs"))

    # -- summary: measured module hashes --
    start_hash = None
    try:
        summary = load_json(run_dir / "summary.json")
    except (OSError, ValueError) as exc:
        failures.append((JR_MODULE, RUN_LEG,
                         f"summary unreadable: {exc}"))
        summary = None
    if summary is not None and not isinstance(summary, dict):
        failures.append((JR_MODULE, RUN_LEG,
                         "summary is not an object"))
        summary = None
    if summary is not None:
        start_hash = summary.get("module_sha256_start")
        end_hash = summary.get("module_sha256_end")
        if not start_hash:
            failures.append((JR_MODULE, RUN_LEG,
                             "summary lacks module_sha256_start"))
        elif start_hash != end_hash:
            failures.append((JR_MODULE, RUN_LEG,
                             "module changed during run"))

    # -- summary: every profile phase must be complete --
    entry = profiles_map.get(profile)
    phases = entry.get("phases") if isinstance(entry, dict) else None
    if (isinstance(phases, list) and phases
            and all(isinstance(p, str) for p in phases)
            and summary is not None):
        complete = summary.get("phases_complete")
        if not isinstance(complete, list):
            complete = []
        missing = [phase for phase in phases if phase not in complete]
        if missing:
            failures.append((JR_PHASE, RUN_LEG,
                             "phases incomplete: " + ", ".join(missing)))

    # -- records, grouped by claimed name --
    records_dir = run_dir / "records"
    grouped = {}
    if records_dir.is_dir():
        for path in sorted(records_dir.glob("*.json")):
            try:
                record = load_json(path)
            except (OSError, ValueError):
                continue  # no valid record; MISSING covers the leg
            name = record.get("name") if isinstance(record, dict) else None
            if not isinstance(name, str):
                continue
            grouped.setdefault(name, []).append((path.name, record))
    for name, copies in sorted(grouped.items()):
        if len(copies) > 1:
            seen = " ".join(filename for filename, _ in copies)
            failures.append((JR_DUPLICATE, name,
                             f"{len(copies)} records: {seen}"))
    records = {name: copies[0][1] for name, copies in grouped.items()}

    required_set = set(required)
    for name in sorted(records):
        if name not in required_set:
            failures.append((JR_UNKNOWN, name,
                             "record outside the profile"))

    # A missing leg that is some present leg's verification target
    # reports through JR-VERIFY, not JR-MISSING: one root cause,
    # one line.
    verified_targets = set()
    for row in rows:
        target = row.get("requires_verification")
        if target and row["name"] in records:
            verified_targets.add(target)
    for name in required:
        if name not in records and name not in verified_targets:
            failures.append((JR_MISSING, name,
                             "no record for required leg"))

    # -- per-leg evidence --
    for name in required:
        record = records.get(name)
        if record is None:
            continue
        check_leg(name, by_name[name], record, run_dir, clients,
                  start_hash, failures)

    # -- order --
    for name in required:
        record = records.get(name)
        if record is None:
            continue
        deps = by_name[name].get("depends_on", []) or []
        if not isinstance(deps, list):
            continue  # malformed; the validator reports JR-TABLE
        for dep in deps:
            other = records.get(dep)
            if other is None:
                continue
            started = record.get("started_utc_ns")
            ended = other.get("ended_utc_ns")
            if type(started) is not int:
                failures.append((JR_ORDER, name,
                                 "started_utc_ns missing or invalid; "
                                 f"cannot order after {dep}"))
            elif type(ended) is not int:
                failures.append((JR_ORDER, name,
                                 f"{dep} ended_utc_ns missing or invalid; "
                                 f"cannot order {name}"))
            elif started < ended:
                failures.append((JR_ORDER, name,
                                 f"started before {dep} ended"))

    # -- verification (fixpoint: verifiers may themselves require
    # verification) --
    verify_done = set()
    while True:
        failed_legs = {leg for _rule, leg, _detail in failures}
        grown = False
        for name in required:
            if name in verify_done:
                continue
            record = records.get(name)
            target = by_name[name].get("requires_verification")
            if record is None or not target:
                verify_done.add(name)
                continue
            other = records.get(target)
            if other is None:
                failures.append((JR_VERIFY, name,
                                 f"verifier {target} has no record"))
            elif other.get("status") != "pass" or target in failed_legs:
                failures.append((JR_VERIFY, name,
                                 f"verifier {target} did not pass"))
            else:
                continue
            verify_done.add(name)
            grown = True
        if not grown:
            break

    # -- setup and timeout: the record's own stage always fails
    # under its own rule, whatever the status and evidence claim --
    failed_legs = {leg for _rule, leg, _detail in failures}
    for name in required:
        record = records.get(name)
        if record is None:
            continue
        if record.get("failure_stage") == "setup":
            failures.append((JR_SETUP, name, "failure_stage: setup"))
        elif record.get("failure_stage") == "timeout":
            failures.append((JR_TIMEOUT, name, "failure_stage: timeout"))
        elif (record.get("classification") == "setup"
                and (record.get("status") != "pass"
                     or name in failed_legs)):
            failures.append((JR_SETUP, name, "setup leg did not pass"))

    # -- self-report: either direction of disagreement between the
    # record's own status and the recomputed verdict fails --
    for name in required:
        record = records.get(name)
        if record is None:
            continue
        leg_rules = {rule for rule, leg, _detail in failures
                     if leg == name}
        if record.get("status") == "pass":
            if leg_rules & SELF_REPORT_TRIGGERS:
                failures.append((JR_SELF_REPORT, name,
                                 "record claims pass where evidence fails"))
        elif record.get("status") == "fail" and not leg_rules:
            failures.append((JR_SELF_REPORT, name,
                             "record claims fail where evidence passes"))

    failures.sort(key=lambda item: (item[1], item[0]))
    return failures, required


def check_refusal(name, refusal, log_text, failures):
    """Every given refusal item must appear in the log.

    The expectation needs a non-empty rv or non-empty markers, and
    empty output never counts as a refusal. Anything short of that is
    JR-REFUSAL-UNREACHED. The rv must appear as a whole token;
    markers stay plain substrings.
    """
    wanted = []
    rv = refusal.get("rv")
    if isinstance(rv, str) and rv:
        wanted.append(rv)
    markers = refusal.get("markers")
    if isinstance(markers, list):
        wanted.extend(marker for marker in markers
                      if isinstance(marker, str) and marker)
    if not wanted:
        failures.append((JR_REFUSAL_UNREACHED, name,
                         "refusal expects neither rv nor markers"))
    elif not log_text.strip():
        failures.append((JR_REFUSAL_UNREACHED, name,
                         "empty output never counts as a refusal"))
    else:
        if isinstance(rv, str) and rv \
                and not token_contains(log_text, rv):
            failures.append((JR_REFUSAL_UNREACHED, name,
                             f"refusal {rv} not observed"))
        for marker in wanted:
            if marker != rv and marker not in log_text:
                failures.append((JR_REFUSAL_UNREACHED, name,
                                 "refusal marker missing: "
                                 f"{marker[:80]}"))


def check_files(name, files, run_dir, failures):
    """File assertions over run-relative paths (JR-FILE).

    Malformed entries are table problems; the validator reports them
    as JR-TABLE and they are skipped here.
    """
    for entry in files:
        if not isinstance(entry, dict):
            continue
        rel = entry.get("path")
        op = entry.get("op")
        if op not in FILE_OPS or not is_run_relative(rel):
            continue
        if op == "equal":
            other = entry.get("other")
            if not is_run_relative(other):
                continue
            try:
                same = ((run_dir / rel).read_bytes()
                        == (run_dir / other).read_bytes())
            except OSError:
                failures.append((JR_FILE, name,
                                 f"file unreadable for equal: {rel}"))
                continue
            if not same:
                failures.append((JR_FILE, name,
                                 f"file differs: {rel} != {other}"))
        elif op == "nonempty":
            try:
                data = (run_dir / rel).read_bytes()
            except OSError:
                failures.append((JR_FILE, name,
                                 f"file missing: {rel}"))
                continue
            if not data:
                failures.append((JR_FILE, name,
                                 f"file empty: {rel}"))
        else:  # absent
            target = run_dir / rel
            if target.exists() or target.is_symlink():
                failures.append((JR_FILE, name,
                                 f"file present, expected absent: {rel}"))


def check_leg(name, row, record, run_dir, clients, start_hash, failures):
    expect = row.get("expect", {})
    if not isinstance(expect, dict):
        # Malformed expectation: the validator reports JR-TABLE;
        # judge against an empty one so the leg still fails loudly.
        expect = {}
    # Malformed record sections fail as JR-RECORD; their own
    # semantic check is skipped while every other section is still
    # judged, so one bad section can neither raise nor mask the rest.
    bad_sections = set()
    for key in ("module", "client", "config"):
        value = record.get(key)
        if value is not None and not isinstance(value, dict):
            failures.append((JR_RECORD, name, f"{key} is not an object"))
            bad_sections.add(key)
    status = record.get("status")
    if status not in ("pass", "fail"):
        failures.append((JR_STATUS, name, f"status {status!r}"))
    exit_code = record.get("exit_code")
    if exit_code is None and record.get("failure_stage") in (
            "setup", "timeout"):
        # No real status exists; the stage carries the verdict.
        pass
    elif type(exit_code) is not int \
            or exit_code != expect.get("exit"):
        failures.append((JR_EXIT, name,
                         f"exit {exit_code!r}, "
                         f"expected {expect.get('exit')!r}"))
    log_rel = record.get("log")
    want_log = f"logs/{safe_leg(name)}.log"
    if log_rel != want_log:
        failures.append((JR_RECORD, name,
                         f"log {log_rel!r} is not the leg's own {want_log}"))
    else:
        try:
            log_text = (run_dir / log_rel).read_text(encoding="utf-8",
                                                     errors="replace")
        except OSError:
            log_text = None
        if log_text is None:
            failures.append((JR_MARKER, name, "log unreadable"))
        else:
            for marker in expect.get("markers", []) or []:
                if marker not in log_text:
                    failures.append((JR_MARKER, name,
                                     f"marker missing: {marker[:80]}"))
            for marker in expect.get("absent_markers", []) or []:
                if marker in log_text:
                    failures.append((JR_MARKER, name,
                                     f"absent marker present: {marker[:80]}"))
            if "expect_refusal" in row \
                    and isinstance(row.get("expect_refusal"), dict):
                check_refusal(name, row["expect_refusal"], log_text,
                              failures)
            if row.get("verification") == "in-leg":
                marker = row.get("verification_marker")
                if isinstance(marker, str) and marker:
                    if marker not in log_text:
                        failures.append(
                            (JR_VERIFY, name,
                             "in-leg verification marker missing: "
                             f"{marker[:80]}"))
                # A missing marker is a table problem; the validator
                # reports it as JR-TABLE.
    check_files(name, expect.get("files", []) or [], run_dir, failures)
    if row.get("unchanged"):
        seen = record.get("unchanged")
        before = seen.get("sha256_before") if isinstance(seen, dict) else None
        after = seen.get("sha256_after") if isinstance(seen, dict) else None
        path = seen.get("path") if isinstance(seen, dict) else None
        if path != row["unchanged"] or not before or before != after:
            failures.append((JR_UNCHANGED, name,
                             "output bytes changed during the leg"))
    if start_hash and "module" not in bad_sections:
        module = record.get("module")
        if not isinstance(module, dict):
            module = {}
        if module.get("sha256") != start_hash:
            failures.append((JR_MODULE, name,
                             "record module hash differs from run start"))
    raw_config = record.get("config")
    config = raw_config if isinstance(raw_config, dict) else {}
    config_rel = config.get("file")
    config_ok = False
    if isinstance(config_rel, str):
        try:
            config_ok = (sha256_file(run_dir / config_rel)
                         == config.get("sha256"))
        except OSError:
            config_ok = False
    if not config_ok and "config" not in bad_sections:
        failures.append((JR_CONFIG, name,
                         "saved config bytes differ from the record"))
    raw_client = record.get("client")
    client = raw_client if isinstance(raw_client, dict) else {}
    # The pin always comes from the leg table row, never from the
    # record's own client claim; a record naming another client fails.
    row_client = row.get("client")
    pin = clients.get(row_client) if isinstance(row_client, str) else None
    if "client" in bad_sections:
        pass  # already flagged as JR-RECORD; nothing to judge
    elif not isinstance(pin, dict):
        failures.append((JR_PIN, name,
                         f"no pin for client {row_client!r}"))
    elif client.get("name") != row_client:
        failures.append((JR_PIN, name,
                         f"record client {client.get('name')!r} differs "
                         f"from leg client {row_client!r}"))
    else:
        for field in PIN_FIELDS:
            want = pin.get(field)
            if want is None or not isinstance(want, str):
                # Null pins mean nothing to check; a malformed pin
                # is a table problem the validator reports.
                continue
            got = client.get(field)
            if field == "runtime_version":
                if not isinstance(got, str) \
                        or not token_contains(got, want):
                    failures.append((JR_PIN, name,
                                     f"runtime_version {got!r} lacks "
                                     f"pinned token {want!r}"))
            elif got != want:
                failures.append((JR_PIN, name,
                                 f"{field} {got!r} "
                                 f"differs from pin {want!r}"))


def cmd_check(args):
    try:
        failures, required = check_run(args.run_dir, args.profile,
                                       args.legs)
    except UsageError as exc:
        print(f"journeys: {exc}", file=sys.stderr)
        return 2
    for rule, leg, detail in failures:
        print(f"{rule}: {leg}: {detail}")
    total = len(required)
    if failures:
        print(f"JOURNEYS: FAIL {len(failures)}/{total}")
        return 1
    print(f"JOURNEYS: PASS {total}/{total}")
    return 0
