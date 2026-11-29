#!/usr/bin/env python3
"""Scope gate: frozen-plan non-goals stay out of scope, and product
code reads no environment variable outside the pinned inventory.

Three checks, stdlib only:

1. Env scan: every `lookupEnv` in product paths (`src/`, `core/`,
   `ffi/`, `cbits/`, `app/`, `client/` -- never `tests/`, where
   computed names live) must name a variable pinned in
   `spec/env-inventory.txt`, and every pinned variable must be read
   at least once (stale pins are refused). A `lookupEnv` whose name
   is not a string literal on the same line fails closed as
   unresolvable.
2. Non-goal table: `docs/scope-enforcement-map.md` must carry rows
   NG-01..NG-10, one per frozen-plan non-goal, each naming at least
   one enforcement record.
3. Disposition rules: every `- D-NN:` item under the map's
   `## Disposition rules` heading must name at least one
   enforcement record; the gate walks each item.

Enforcement record forms (each one verified present, never merely
named):
  gate:<name>                scripts/<name>.py exists and is wired in
                             the static region of scripts/run-gates.sh
  ruling:<ledger-ref>        <ledger-ref> is a row id in
                             spec/findings-ledger.json carrying a
                             non-fix verdict with a non-none owner
                             (a `fix` row is in scope, so it cannot
                             rule a non-goal out; anything outside the
                             verdict vocabulary is no ruling either)
  checklist:<doc>#<section>  <doc> exists and carries a heading whose
                             slug is <section>

Usage: python3 scripts/check-scope-gate.py [--self-test]
"""

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

PRODUCT_DIRS = ("src", "core", "ffi", "cbits", "app", "client")
SCAN_SUFFIXES = (".hs", ".lhs", ".hsc", ".c", ".h")
NONGOAL_IDS = ["NG-%02d" % n for n in range(1, 11)]
DISP_IDS = ["D-%02d" % n for n in range(1, 9)]
VERDICTS = ("fix", "permanent-non-goal", "defer-with-trigger")

LOOKUP_LITERAL_RE = re.compile(r'lookupEnv\s*"([A-Za-z0-9_]+)"')
IMPORT_RE = re.compile(r"\s*import\b")
VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
NG_ROW_RE = re.compile(r"^\|\s*(NG-\d+)\s*\|", re.MULTILINE)
DISP_SECTION_RE = re.compile(r"^##\s+Disposition rules\s*$")
HEADING_RE = re.compile(r"^#{1,6}\s+(.*?)\s*$")
DISP_ITEM_RE = re.compile(r"^-\s+(D-\d+):", re.MULTILINE)
RECORD_RE = re.compile(r"\b(gate|ruling|checklist):(\S+)")
REGION_START = 'echo "=== static gates'
REGION_END = 'echo "=== forced clean build'

# Trailing punctuation a record may pick up from prose (closing
# backtick, quote, paren, sentence stop); stripped before resolve.
RECORD_STRIP = "`'\".,;:()"


def parse_inventory(text):
    """(vars, errs) for the inventory text. Blank lines and `#`
    comments are skipped; anything after the variable name on a
    line must be a `#` note."""
    var_list, errs = [], []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        var = parts[0]
        if len(parts) > 1 and not parts[1].lstrip().startswith("#"):
            errs.append("inventory line %d: trailing text after %s "
                        "(notes need a `#`)" % (i, var))
        if not VAR_RE.match(var):
            errs.append("inventory line %d: %r is not a VAR name" % (i, var))
        elif var in var_list:
            errs.append("inventory line %d: duplicate %s" % (i, var))
        else:
            var_list.append(var)
    return set(var_list), errs


def scan_tree(repo=REPO):
    """(reads, unresolvable, errs). reads maps each variable name to
    its `path:line` sites; unresolvable lists `path:line` sites whose
    `lookupEnv` name is not a same-line string literal."""
    reads, unresolvable, errs = {}, [], []
    for dirname in PRODUCT_DIRS:
        root = repo / dirname
        if not root.is_dir():
            errs.append("product dir %s/ is missing" % dirname)
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix not in SCAN_SUFFIXES:
                continue
            try:
                data = path.read_bytes()
            except OSError as e:
                errs.append("cannot read %s: %s" % (path, e))
                continue
            if b"\0" in data:
                continue
            rel = str(path.relative_to(repo))
            for i, line in enumerate(
                    data.decode("utf-8", errors="replace").splitlines(), 1):
                if "lookupEnv" not in line:
                    continue
                if IMPORT_RE.match(line):
                    continue
                where = "%s:%d" % (rel, i)
                for var in LOOKUP_LITERAL_RE.findall(line):
                    reads.setdefault(var, []).append(where)
                if "lookupEnv" in LOOKUP_LITERAL_RE.sub("", line):
                    unresolvable.append(where)
    return reads, unresolvable, errs


def validate_env(reads, unresolvable, inventory):
    """Error strings (empty == valid). Reads outside the inventory
    are refused; pinned-but-unread variables are refused as stale."""
    errs = []
    for var in sorted(reads):
        if var not in inventory:
            errs.append("env read %s outside spec/env-inventory.txt (%s)"
                        % (var, ", ".join(reads[var])))
    for var in sorted(inventory):
        if var not in reads:
            errs.append("inventory pins %s but product code never reads "
                        "it (stale pin)" % var)
    for where in unresolvable:
        errs.append("unresolvable lookupEnv at %s (the name must be a "
                    "string literal on the same line)" % where)
    return errs


def slugify(heading):
    return re.sub(r"[^a-z0-9]+", "-", heading.strip().lower()).strip("-")


def doc_headings(repo, doc):
    """Slug set for the markdown headings of repo/doc, or None when
    the doc cannot be read."""
    try:
        text = (repo / doc).read_text()
    except (OSError, UnicodeDecodeError):
        return None
    return {slugify(m.group(1)) for m in
            (HEADING_RE.match(l) for l in text.splitlines()) if m}


def static_region(text):
    """The run-gates.sh static region, or None when the markers are
    absent (same marker pair the parity gate uses)."""
    lines = text.splitlines()
    start = next((i for i, ln in enumerate(lines)
                  if ln.strip().startswith(REGION_START)), None)
    end = next((i for i, ln in enumerate(lines)
                if ln.strip().startswith(REGION_END)), None)
    if start is None or end is None or end <= start:
        return None
    return "\n".join(lines[start + 1:end])


def resolve_record(kind, target, repo, ledger, region, cache):
    """None when the record verifies present, else the error string.
    cache memoizes per-doc heading slugs."""
    if kind == "gate":
        fname = target if target.endswith((".py", ".sh")) else target + ".py"
        if "/" in fname or fname.startswith("."):
            return "gate:%s: not a plain script name" % target
        if not (repo / "scripts" / fname).is_file():
            return "gate:%s: scripts/%s does not exist" % (target, fname)
        if region is None:
            return "gate:%s: run-gates.sh static region not found" % target
        if "scripts/%s" % fname not in region:
            return ("gate:%s: scripts/%s is not wired in the run-gates.sh "
                    "static region" % (target, fname))
        return None
    if kind == "ruling":
        if target not in ledger:
            return ("ruling:%s: no such row in spec/findings-ledger.json"
                    % target)
        row = ledger[target]
        if row.get("decision") not in VERDICTS:
            return ("ruling:%s: ledger row decision %r is not a verdict "
                    "(fix/permanent-non-goal/defer-with-trigger)"
                    % (target, row.get("decision")))
        if row.get("owner") in (None, "none"):
            return ("ruling:%s: ledger row needs a non-none owner to "
                    "rule a non-goal out" % target)
        if row.get("decision") == "fix":
            return ("ruling:%s: ledger row decision is 'fix' (owner %s), "
                    "not a non-goal ruling" % (target, row.get("owner")))
        return None
    # kind == "checklist"
    if "#" not in target:
        return ("checklist:%s: malformed (want <doc>#<section>)"
                % target)
    doc, section = target.split("#", 1)
    if not doc or not section:
        return ("checklist:%s: malformed (want <doc>#<section>)"
                % target)
    if doc not in cache:
        cache[doc] = doc_headings(repo, doc)
    slugs = cache[doc]
    if slugs is None:
        return "checklist:%s: doc %s is missing" % (target, doc)
    if section not in slugs:
        return ("checklist:%s: section #%s not found in %s"
                % (target, section, doc))
    return None


def iter_records(line):
    """(kind, target) pairs for one map line, prose punctuation
    stripped from each target."""
    return [(m.group(1), m.group(2).rstrip(RECORD_STRIP))
            for m in RECORD_RE.finditer(line)]


def validate_map(text, repo, ledger, region):
    """Error strings (empty == valid) for the enforcement map text."""
    errs = []
    lines = text.splitlines()
    nongoals = [(m.group(1), i + 1, ln) for i, ln in enumerate(lines)
                for m in [NG_ROW_RE.match(ln)] if m]
    seen = [nid for nid, _, _ in nongoals]
    for want in NONGOAL_IDS:
        if want not in seen:
            errs.append("non-goal row %s is missing from the map" % want)
    for nid in sorted(set(seen) - set(NONGOAL_IDS)):
        errs.append("non-goal row %s is not one of NG-01..NG-10" % nid)
    if len(seen) != len(set(seen)):
        errs.append("duplicate non-goal row in the map")
    cache = {}
    checked = 0
    for nid, lineno, ln in nongoals:
        recs = iter_records(ln)
        if not recs:
            errs.append("%s (line %d) names no enforcement record "
                        "(gate:/ruling:/checklist:)" % (nid, lineno))
            continue
        for kind, target in recs:
            err = resolve_record(kind, target, repo, ledger,
                                 region, cache)
            if err:
                errs.append("%s (line %d): %s" % (nid, lineno, err))
            else:
                checked += 1
    sec = next((i for i, ln in enumerate(lines)
                if DISP_SECTION_RE.match(ln)), None)
    if sec is None:
        errs.append("map has no `## Disposition rules` section")
        return errs, checked
    items = []
    for i in range(sec + 1, len(lines)):
        ln = lines[i]
        if HEADING_RE.match(ln):
            break
        m = DISP_ITEM_RE.match(ln)
        if m:
            items.append((m.group(1), i + 1, ln))
    if not items:
        errs.append("`## Disposition rules` carries no `- D-NN:` items")
    ids = [did for did, _, _ in items]
    for want in DISP_IDS:
        if want not in ids:
            errs.append("disposition item %s is missing from the map"
                        % want)
    for did in sorted(set(ids) - set(DISP_IDS)):
        errs.append("disposition item %s is not one of D-01..D-08" % did)
    if len(ids) != len(set(ids)):
        errs.append("duplicate disposition item id")
    for did, lineno, ln in items:
        recs = iter_records(ln)
        if not recs:
            errs.append("%s (line %d) is uncovered: the item names no "
                        "enforcement record" % (did, lineno))
            continue
        for kind, target in recs:
            err = resolve_record(kind, target, repo, ledger,
                                 region, cache)
            if err:
                errs.append("%s (line %d): %s" % (did, lineno, err))
            else:
                checked += 1
    return errs, checked


def load_inputs(repo=REPO):
    """(inventory_vars, map_text, ledger, region, errs). ledger maps
    each row id to its decision/owner; errs is non-empty when any
    input file is missing or unparseable."""
    errs = []
    try:
        inv_text = (repo / "spec" / "env-inventory.txt").read_text()
    except OSError:
        return None, None, None, None, [
            "spec/env-inventory.txt is missing"]
    inventory, inv_errs = parse_inventory(inv_text)
    errs += inv_errs
    try:
        map_text = (repo / "docs" / "scope-enforcement-map.md").read_text()
    except OSError:
        return None, None, None, None, [
            "docs/scope-enforcement-map.md is missing"]
    try:
        doc = json.loads((repo / "spec" / "findings-ledger.json")
                         .read_text())
        ledger = {r["id"]: {"decision": r.get("decision"),
                            "owner": r.get("owner")}
                  for r in doc["rows"]}
    except (OSError, ValueError, KeyError, TypeError) as e:
        return None, None, None, None, [
            "cannot read ledger row ids: %s" % e]
    try:
        region = static_region((repo / "scripts" / "run-gates.sh")
                               .read_text())
    except OSError as e:
        return None, None, None, None, [
            "cannot read scripts/run-gates.sh: %s" % e]
    if region is None:
        errs.append("run-gates.sh static region markers not found")
    return inventory, map_text, ledger, region, errs


def run_gate():
    inventory, map_text, ledger, region, errs = load_inputs()
    if errs and inventory is None:
        for e in errs:
            print("FAIL: " + e)
        return 1
    reads, unresolvable, scan_errs = scan_tree()
    errs += scan_errs
    errs += validate_env(reads, unresolvable, inventory)
    map_errs, checked = validate_map(map_text, REPO, ledger, region)
    errs += map_errs
    for e in errs:
        print("FAIL: " + e)
    if errs:
        return 1
    sites = sum(len(v) for v in reads.values())
    print("scope-gate: ok (%d pinned vars read at %d sites; "
          "10 non-goals + %d disposition items, %d records verified)"
          % (len(inventory), sites,
             len(DISP_ITEM_RE.findall(map_text)), checked))
    return 0


def self_test():
    inventory, map_text, ledger, region, errs = load_inputs()
    if errs:
        for e in errs:
            print("FAIL: self-test inputs do not load: " + e)
        return 1
    reads, unresolvable, scan_errs = scan_tree()
    base_errs = (scan_errs
                 + validate_env(reads, unresolvable, inventory)
                 + validate_map(map_text, REPO, ledger, region)[0])
    if base_errs:
        print("FAIL: unmodified tree does not validate:")
        for e in base_errs[:5]:
            print("FAIL: baseline: " + e)
        return 1
    print("ok   baseline validates")
    bad = 0

    def expect(name, err_list):
        nonlocal bad
        if err_list:
            print("ok   control %s -> rejected" % name)
        else:
            print("FAIL control %s was accepted" % name)
            bad += 1

    def expect_match(name, err_list, needle):
        nonlocal bad
        if any(needle in e for e in err_list):
            print("ok   control %s -> rejected (%s)" % (name, needle))
        else:
            print("FAIL control %s missed %r (got %r)"
                  % (name, needle, err_list))
            bad += 1

    def fixture_off(needle):
        nonlocal bad
        print("FAIL self-test fixture drifted (lost %r)" % needle)
        bad += 1

    # Env controls: reads are fixed tree facts, so the mutations run
    # against copies of the live scan.
    with_bogus = dict(reads)
    with_bogus["HASKOKI_BOGUS_VAR"] = ["src/probe.hs:1"]
    expect("unknown-env-read",
           validate_env(with_bogus, [], inventory))
    expect("stale-inventory-pin",
           validate_env(reads, [], inventory | {"HASKOKI_STALE_VAR"}))
    expect("unresolvable-lookupEnv",
           validate_env(reads, ["src/probe.hs:9"], inventory))
    vars_only, parse_errs = parse_inventory(
        "# pinned reads\n\nHASKOKI_CONFIG  # a note\n")
    if not parse_errs and vars_only == {"HASKOKI_CONFIG"}:
        print("ok   control inventory-comments -> accepted")
    else:
        print("FAIL control inventory-comments was rejected: %r"
              % (parse_errs,))
        bad += 1

    # Map controls: mutations of the live map text.
    if "gate:check-docs" not in map_text:
        fixture_off("gate:check-docs")
    else:
        d = map_text.replace("gate:check-docs",
                             "gate:check-no-such-gate", 1)
        expect_match("unwired-gate",
                     validate_map(d, REPO, ledger, region)[0],
                     "check-no-such-gate")
    probe_ruling = None
    for ln in map_text.splitlines():
        for kind, target in iter_records(ln):
            if kind == "ruling" and target in ledger:
                probe_ruling = target
                break
        if probe_ruling is not None:
            break
    if probe_ruling is None:
        fixture_off("a ruling: record matching a ledger row")
    else:
        d = map_text.replace("ruling:" + probe_ruling,
                             "ruling:todo:no-such-row", 1)
        expect_match("unknown-ruling",
                     validate_map(d, REPO, ledger, region)[0],
                     "todo:no-such-row")
        reverdicted = {rid: dict(row) for rid, row in ledger.items()}
        reverdicted[probe_ruling]["decision"] = "fix"
        expect_match("ruling-reverdicted-to-fix",
                     validate_map(map_text, REPO, reverdicted,
                                  region)[0],
                     "decision is 'fix'")
        undispositioned = {rid: dict(row) for rid, row in ledger.items()}
        undispositioned[probe_ruling]["decision"] = "optional"
        undispositioned[probe_ruling]["owner"] = "none"
        expect_match("ruling-optional-none",
                     validate_map(map_text, REPO, undispositioned,
                                  region)[0],
                     "not a verdict")
    probe_check = next((m.group(1) for ln in map_text.splitlines()
                        for m in [re.search(r"checklist:(\S+?\.md#\S+)",
                                            ln)] if m), None)
    if probe_check is None:
        fixture_off("a checklist: record")
    else:
        doc = probe_check.split("#", 1)[0].rstrip(RECORD_STRIP)
        d = map_text.replace(probe_check, doc + "#no-such-section", 1)
        expect_match("dangling-checklist",
                     validate_map(d, REPO, ledger, region)[0],
                     "no-such-section")
    disp_lines = [i for i, ln in enumerate(map_text.splitlines())
                  if DISP_ITEM_RE.match(ln)]
    if not disp_lines:
        fixture_off("a - D-NN: item")
    elif not any(map_text.splitlines()[i].startswith("- D-03:")
                 for i in disp_lines):
        fixture_off("the D-03 item")
    else:
        d = "\n".join(ln for ln in map_text.splitlines()
                      if not ln.startswith("- D-03:"))
        expect_match("disp-item-dropped",
                     validate_map(d, REPO, ledger, region)[0],
                     "D-03")
    if disp_lines:
        lines = map_text.splitlines()
        lines.insert(disp_lines[-1] + 1,
                     "- D-99: probe item with no enforcement record.")
        expect_match("checklist-item-uncovered",
                     validate_map("\n".join(lines), REPO, ledger,
                                  region)[0],
                     "D-99")
    ng_lines = [ln for ln in map_text.splitlines() if NG_ROW_RE.match(ln)]
    if not any(ln.startswith("| NG-04 ") for ln in ng_lines):
        fixture_off("the NG-04 row")
    else:
        d = "\n".join(ln for ln in map_text.splitlines()
                      if not ln.startswith("| NG-04 "))
        expect_match("nongoal-row-dropped",
                     validate_map(d, REPO, ledger, region)[0],
                     "NG-04")
        victim = next(ln for ln in ng_lines if ln.startswith("| NG-04 "))
        bare = victim
        for prefix in ("gate:", "ruling:", "checklist:"):
            bare = bare.replace(prefix, prefix[:-1] + "_")
        d = map_text.replace(victim, bare, 1)
        expect_match("nongoal-without-record",
                     validate_map(d, REPO, ledger, region)[0],
                     "no enforcement record")
    recs = iter_records("probe `gate:check-docs`.")
    if recs == [("gate", "check-docs")] and resolve_record(
            "gate", "check-docs", REPO, ledger, region, {}) is None:
        print("ok   control record-punctuation -> accepted")
    else:
        print("FAIL control record-punctuation was rejected: %r" % (recs,))
        bad += 1
    if bad:
        return 1
    print("scope-gate self-test: ok")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv[1:]:
        sys.exit(self_test())
    sys.exit(run_gate())
