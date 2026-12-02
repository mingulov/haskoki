#!/usr/bin/env python3
"""Regenerate docs/proxy-forwarding-matrix.md from the pinned proxy inputs.

Reads:
  spec/function-contracts.json        the 104 functions plus per-entry
                                      `layouts` (ABI presence per layout)
  spec/proxy-verdicts.json            hand-authored per-function verdicts,
                                      each carrying a source pointer
  spec/proxy-todo-evidence.json       commit-bound mine of the pinned proxy
                                      source (TODO/todo gap comments)
  spec/findings-ledger.json           parity-gap rows (unknown cells point
                                      at rows here) plus the divergences
                                      section the doc cites
  examples/release/compare-classify/frozen-subset.tsv
                                      frozen proxy-lane skips by family
  scripts/test-proxy-parity.sh        the DIRECT_ONLY table (drop verdicts)
  docs/proxy-exclusions.md            re-probe records (drop/divergence rows)

Writes (deterministic bytes, no timestamps):
  docs/proxy-forwarding-matrix.md     the 104 x 4 forwarding table with an
                                      explicit ABI-ABSENT value, the gap
                                      register, and the TODO-mine section

Usage:
  python3 scripts/generate-proxy-matrix.py            # regenerate the doc
  python3 scripts/generate-proxy-matrix.py --check    # fail if the doc is stale
  python3 scripts/generate-proxy-matrix.py --self-test

STDLIB ONLY.
"""

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CONTRACTS = REPO / "spec" / "function-contracts.json"
VERDICTS = REPO / "spec" / "proxy-verdicts.json"
EVIDENCE = REPO / "spec" / "proxy-todo-evidence.json"
LEDGER = REPO / "spec" / "findings-ledger.json"
FROZEN_SUBSET = (REPO / "examples" / "release" / "compare-classify"
                 / "frozen-subset.tsv")
DRIVER = REPO / "scripts" / "test-proxy-parity.sh"
EXCLUSIONS = REPO / "docs" / "proxy-exclusions.md"
OUT = REPO / "docs" / "proxy-forwarding-matrix.md"

LAYOUTS = ["2.40", "3.0", "3.1", "3.2"]
# Pinned ABI presence per layout: the doc derives ABI-ABSENT cells from
# each contract's `layouts`, and any drift fails here (never silently).
LAYOUT_PINS = {"2.40": 68, "3.0": 92, "3.1": 92, "3.2": 104}
ABSENT_PIN = 60
CELL_TOTAL = 416

VERDICT_VALUES = ("forward", "drop", "branch", "shim-local", "unknown")
POINTER_KINDS = ("driver", "consumer", "reprobe", "upstream")
ENTRY_KEYS = ("verdict", "pointer", "ledger", "note", "covers", "unknown_cells")
SCOPES = ("production", "consumer-area")

ROUTED_SCEN = ["tests/c/message_routed.c", "tests/c/async_routed.c",
               "tests/c/notifications_routed.c", "tests/c/dual_routed.c",
               "tests/c/recover_routed.c"]

# The matrix's own gap rows, in register order: 3 DIRECT_ONLY, 4
# divergences, 6 frozen-subset families, 2 forwarding-coverage rows.
# The doc renders each row's live ledger text; a missing row fails.
GAP_ROWS = [
    ("todo:proxy-direct-only-message-routed", "direct-only"),
    ("todo:proxy-direct-only-async-routed", "direct-only"),
    ("todo:proxy-direct-only-notifications-routed", "direct-only"),
    ("todo:proxy-divergence-digest-key-stays-active", "divergence"),
    ("todo:proxy-divergence-hotp-params-refused", "divergence"),
    ("todo:proxy-divergence-restart-stale-handle", "divergence"),
    ("todo:proxy-divergence-restart-memory-volatile", "divergence"),
    ("todo:proxy-frozen-family-a-msg-init", "frozen-family"),
    ("todo:proxy-frozen-family-b-blowfish", "frozen-family"),
    ("todo:proxy-frozen-family-c-tls12", "frozen-family"),
    ("todo:proxy-frozen-family-d-wtls", "frozen-family"),
    ("todo:proxy-frozen-family-e-boundary", "frozen-family"),
    ("todo:proxy-frozen-family-f-collection", "frozen-family"),
    ("todo:proxy-direct-only-stub-forwarding-unprobed", "coverage"),
    ("todo:proxy-legacy-parallel-forwarding-unprobed", "coverage"),
]


class MatrixError(Exception):
    pass


# ---------- input loaders ----------

def load_contracts(text):
    """[(name, layouts, ordinal)] in ordinal order; loud on drift."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise MatrixError("function-contracts.json is not JSON: %s" % exc)
    funcs = data.get("functions")
    if not isinstance(funcs, list) or not funcs:
        raise MatrixError("function-contracts.json has no functions list")
    rows = []
    for entry in funcs:
        name = entry.get("name")
        layouts = entry.get("layouts")
        ordinal = entry.get("ordinal_3_2")
        if not isinstance(name, str) or not name.startswith("C_"):
            raise MatrixError("bad contract name: %r" % (name,))
        if not isinstance(layouts, list) or not layouts or any(
                lay not in LAYOUTS for lay in layouts):
            raise MatrixError("bad layouts for %s: %r" % (name, layouts))
        if sorted(set(layouts), key=LAYOUTS.index) != layouts:
            raise MatrixError("layouts out of order for %s" % name)
        if not isinstance(ordinal, int):
            raise MatrixError("bad ordinal for %s" % name)
        rows.append((name, layouts, ordinal))
    rows.sort(key=lambda row: row[2])
    if [ordinal for _, _, ordinal in rows] != list(range(1, len(rows) + 1)):
        raise MatrixError("contract ordinals are not 1..%d" % len(rows))
    if len(rows) != 104:
        raise MatrixError("contracts hold %d functions, want 104"
                          % len(rows))
    counts = {lay: sum(1 for _, lays, _ in rows if lay in lays)
              for lay in LAYOUTS}
    if counts != LAYOUT_PINS:
        raise MatrixError("layout presence %s != pin %s"
                          % (counts, LAYOUT_PINS))
    return rows


def load_verdicts(text):
    """The hand-authored verdict map; shape-checked, values checked later."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise MatrixError("proxy-verdicts.json is not JSON: %s" % exc)
    if data.get("schema") != 1:
        raise MatrixError("proxy-verdicts.json has no schema 1 marker")
    verdicts = data.get("verdicts")
    if not isinstance(verdicts, dict) or not verdicts:
        raise MatrixError("proxy-verdicts.json has no verdicts map")
    return verdicts


def scen_files():
    """Allowed consumer-pointer files: the parity scenario set.

    Mirrors the parity driver's SCEN_LIST shape (every consumer_*.c
    plus the five routed consumers). Loader, layout, USDT, and demo
    consumers stay out by construction: a pointer naming one fails.
    """
    found = {"tests/c/" + path.name
             for path in sorted((REPO / "tests" / "c").glob("consumer_*.c"))}
    found.update(ROUTED_SCEN)
    return found


def load_proxy_commit(text):
    """The parity driver's PROXY_COMMIT pin (full SHA); loud on drift."""
    found = re.findall(r'^PROXY_COMMIT="([0-9a-f]{40})"\s*$', text, re.M)
    if len(found) != 1:
        raise MatrixError("driver pins %d PROXY_COMMIT SHAs, want 1"
                          % len(found))
    return found[0]


def resolve_upstream_pointer(ref, commit):
    """Validate a path:line@commit upstream ref against the driver's pin.

    The proxy source is external (never vendored), so the commit
    binding IS the integrity anchor: the ref must name the pinned
    commit exactly, else a re-pin silently reuses stale evidence.
    Returns the path:line half for rendering.
    """
    path, sep, anchor = ref.partition("@")
    if not sep or anchor != commit:
        raise MatrixError("upstream pointer %r is not bound to PROXY_COMMIT"
                          % ref)
    sub, csep, lineno = path.rpartition(":")
    if not csep or not lineno.isdigit() or int(lineno) < 1 \
            or not sub or ".." in sub.split("/"):
        raise MatrixError("upstream pointer %r is not path:line@commit"
                          % ref)
    return "%s:%s" % (sub, lineno)


def resolve_pointer(kind, ref, scen, root=REPO, commit=None):
    """The pointed line's stripped text; loud on any unresolvable ref."""
    if kind not in POINTER_KINDS:
        raise MatrixError("pointer kind %r not one of %s"
                          % (kind, "/".join(POINTER_KINDS)))
    if kind == "upstream":
        if commit is None:
            raise MatrixError("upstream pointer %r needs the driver commit"
                              % ref)
        return resolve_upstream_pointer(ref, commit)
    path, sep, lineno = ref.rpartition(":")
    if not sep or not lineno.isdigit():
        raise MatrixError("pointer ref %r is not path:line" % ref)
    want = {"driver": "scripts/test-proxy-parity.sh",
            "consumer": None,
            "reprobe": "docs/proxy-exclusions.md"}[kind]
    if kind == "consumer":
        if path not in scen:
            raise MatrixError("consumer pointer outside the scenario set: %r"
                              % ref)
    elif path != want:
        raise MatrixError("%s pointer must name %s, got %r"
                          % (kind, want, ref))
    target = root / path
    if not target.is_file():
        raise MatrixError("pointer file missing: %r" % ref)
    lines = target.read_text(errors="replace").splitlines()
    number = int(lineno)
    if not 1 <= number <= len(lines):
        raise MatrixError("pointer line out of range: %r (%d lines)"
                          % (ref, len(lines)))
    if not lines[number - 1].strip():
        raise MatrixError("pointer line is blank: %r" % ref)
    return lines[number - 1].strip()


def validate_verdicts(contracts, verdicts, ledger_ids, scen, root=REPO,
                      commit=None):
    """Cross-check verdicts against contracts, pointers, and ledger rows.

    Fail-loud rules: exact function-set match; every non-unknown
    verdict carries a resolving pointer; every unknown carries a
    resolving ledger-row pointer and no source pointer. Shim-local
    verdicts attach their evidence per layout ('covers' plus
    ledger-backed 'unknown_cells', exactly the ABI-present
    layouts): no blind per-layout copy — a present layout with
    neither renders nothing and fails here.
    """
    names = [name for name, _, _ in contracts]
    present = {name: layouts for name, layouts, _ in contracts}
    missing = [name for name in names if name not in verdicts]
    extra = [name for name in verdicts if name not in set(names)]
    if missing:
        raise MatrixError("verdicts miss %d function(s): %s"
                          % (len(missing), ", ".join(missing[:5])))
    if extra:
        raise MatrixError("verdicts name %d unknown function(s): %s"
                          % (len(extra), ", ".join(extra[:5])))
    for name in names:
        entry = verdicts[name]
        if not isinstance(entry, dict):
            raise MatrixError("verdict %s is not a map" % name)
        for key in entry:
            if key not in ENTRY_KEYS:
                raise MatrixError("verdict %s has unknown key %r"
                                  % (name, key))
        verdict = entry.get("verdict")
        if verdict not in VERDICT_VALUES:
            raise MatrixError("verdict %s has bad value %r" % (name, verdict))
        note = entry.get("note")
        if not isinstance(note, str) or not note.strip():
            raise MatrixError("verdict %s carries no note" % name)
        if verdict == "shim-local":
            covers = entry.get("covers", [])
            unresolved = entry.get("unknown_cells", {})
            if not isinstance(covers, list) or any(
                    lay not in LAYOUTS for lay in covers) \
                    or len(set(covers)) != len(covers):
                raise MatrixError("shim-local %s has bad covers %r"
                                  % (name, covers))
            if not isinstance(unresolved, dict) or any(
                    lay not in LAYOUTS for lay in unresolved):
                raise MatrixError("shim-local %s has bad unknown_cells %r"
                                  % (name, unresolved))
            for lay, row in unresolved.items():
                if row not in ledger_ids:
                    raise MatrixError("shim-local %s layout %s points at "
                                      "missing row %s" % (name, lay, row))
            if set(covers) & set(unresolved):
                raise MatrixError("shim-local %s double-claims %s"
                                  % (name, sorted(set(covers)
                                                 & set(unresolved))))
            if set(covers) | set(unresolved) != set(present[name]):
                raise MatrixError("shim-local %s covers %s, want exactly "
                                  "the present layouts %s"
                                  % (name, sorted(set(covers)
                                                 | set(unresolved)),
                                     present[name]))
        elif "covers" in entry or "unknown_cells" in entry:
            raise MatrixError("only shim-local verdicts carry per-layout "
                              "evidence (%s)" % name)
        if verdict == "unknown":
            if "pointer" in entry:
                raise MatrixError("unknown %s must not carry a pointer" % name)
            row = entry.get("ledger")
            if not row:
                raise MatrixError("bare unknown %s: no ledger-row pointer"
                                  % name)
            if row not in ledger_ids:
                raise MatrixError("unknown %s points at missing row %s"
                                  % (name, row))
        else:
            if "ledger" in entry:
                raise MatrixError("verdict %s must not carry a ledger link"
                                  % name)
            pointer = entry.get("pointer")
            if not isinstance(pointer, dict):
                raise MatrixError("verdict %s carries no pointer" % name)
            if sorted(pointer.keys()) != ["kind", "ref"]:
                raise MatrixError("verdict %s pointer needs kind+ref" % name)
            resolve_pointer(pointer["kind"], pointer["ref"], scen, root,
                            commit)


def parse_frozen_subset(text):
    """{family: {"count": n, "dirs": {dir: n}}} plus the total."""
    fams = {}
    total = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "\t" not in line:
            raise MatrixError("bad frozen-subset line: %r" % raw)
        family, rest = line.split("\t", 1)
        parts = rest.split(" ")
        if len(parts) < 3:
            raise MatrixError("bad frozen-subset line: %r" % raw)
        direction = parts[0] + " " + parts[1]
        slot = fams.setdefault(family, {"count": 0, "dirs": {}})
        slot["count"] += 1
        slot["dirs"][direction] = slot["dirs"].get(direction, 0) + 1
        total += 1
    if not fams:
        raise MatrixError("frozen-subset.tsv holds no families")
    return fams, total


def load_evidence(text):
    """The commit-bound TODO mine; shape-checked with an open-count rule."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise MatrixError("proxy-todo-evidence.json is not JSON: %s" % exc)
    prov = data.get("provenance")
    if not isinstance(prov, dict):
        raise MatrixError("evidence has no provenance map")
    for key in ("repo", "commit", "tag", "mine_command"):
        if not prov.get(key):
            raise MatrixError("evidence provenance lacks %s" % key)
    if not re.fullmatch(r"[0-9a-f]{40}", prov["commit"]):
        raise MatrixError("evidence commit is not a full SHA: %r"
                          % prov["commit"])
    hits = data.get("hits")
    if not isinstance(hits, list):
        raise MatrixError("evidence has no hits list")
    for hit in hits:
        if not isinstance(hit, dict):
            raise MatrixError("evidence hit is not a map: %r" % (hit,))
        for key in ("file", "line", "scope", "text", "disposition"):
            if not hit.get(key):
                raise MatrixError("evidence hit lacks %s" % key)
        if hit["scope"] not in SCOPES:
            raise MatrixError("evidence hit has bad scope %r"
                              % hit["scope"])
        if not isinstance(hit["line"], int) or hit["line"] < 1:
            raise MatrixError("evidence hit has bad line %r" % hit["line"])
    opened = sum(1 for hit in hits
                 if hit["disposition"].startswith("open:"))
    if data.get("open_todos") != opened:
        raise MatrixError("evidence open_todos %r != %d open dispositions"
                          % (data.get("open_todos"), opened))
    return data


# ---------- collection ----------

def collect():
    """Load every input; fail loudly on any inconsistency."""
    data = {}
    contracts = load_contracts(CONTRACTS.read_text())
    data["contracts"] = contracts
    verdicts = load_verdicts(VERDICTS.read_text())
    data["verdicts"] = verdicts
    try:
        ledger = json.loads(LEDGER.read_text())
    except json.JSONDecodeError as exc:
        raise MatrixError("findings-ledger.json is not JSON: %s" % exc)
    rows = ledger.get("rows")
    if not isinstance(rows, list) or not rows:
        raise MatrixError("findings-ledger.json has no rows list")
    by_id = {row.get("id"): row for row in rows}
    scen = scen_files()
    data["scen"] = scen
    commit = load_proxy_commit(DRIVER.read_text())
    data["commit"] = commit
    validate_verdicts(contracts, verdicts, set(by_id), scen,
                      root=REPO, commit=commit)
    gaps = []
    for row_id, bucket in GAP_ROWS:
        row = by_id.get(row_id)
        if row is None:
            raise MatrixError("gap row missing from the ledger: %s" % row_id)
        if row.get("kind") != "todo":
            raise MatrixError("gap row %s is not kind todo" % row_id)
        gaps.append((row_id, bucket, row.get("decision", ""),
                     row.get("target", "")))
    data["gaps"] = gaps
    divergences = ledger.get("proxy_owned_divergences")
    if not isinstance(divergences, list) or not divergences:
        raise MatrixError("ledger has no proxy_owned_divergences list")
    for entry in divergences:
        if not entry.get("id") or not entry.get("test") \
                or not entry.get("note"):
            raise MatrixError("divergence entry lacks id/test/note: %r"
                              % (entry.get("id"),))
    data["divergences"] = divergences
    fams, ftotal = parse_frozen_subset(FROZEN_SUBSET.read_text())
    data["fams"] = fams
    data["ftotal"] = ftotal
    data["evidence"] = load_evidence(EVIDENCE.read_text())
    if data["evidence"]["provenance"]["commit"] != commit:
        raise MatrixError("evidence mines %s, driver pins PROXY_COMMIT %s: "
                          "re-mine at the new pin before regenerating"
                          % (data["evidence"]["provenance"]["commit"],
                             commit))
    census = {value: {"functions": 0, "cells": 0}
              for value in VERDICT_VALUES}
    absent = 0
    for name, layouts, _ in contracts:
        entry = verdicts[name]
        verdict = entry["verdict"]
        census[verdict]["functions"] += 1
        unresolved = set(entry.get("unknown_cells", {}))
        for lay in layouts:
            if lay in unresolved:
                census["unknown"]["cells"] += 1
            else:
                census[verdict]["cells"] += 1
        absent += 4 - len(layouts)
    if absent != ABSENT_PIN:
        raise MatrixError("ABI-ABSENT cells number %d, want %d"
                          % (absent, ABSENT_PIN))
    cells = sum(slot["cells"] for slot in census.values()) + absent
    if cells != CELL_TOTAL:
        raise MatrixError("cells number %d, want %d" % (cells, CELL_TOTAL))
    census["absent"] = {"functions": "-", "cells": absent}
    data["census"] = census
    return data


# ---------- rendering ----------

def cell_text(text):
    """Make ledger/mined text fit inside a markdown table cell."""
    return text.replace("|", "\\|").replace("`", "'").replace("\n", " ")


def short(text, width=140):
    text = cell_text(text)
    return text if len(text) <= width else text[:width - 1] + "…"


def render(data):
    """Full doc text from collected data (deterministic bytes)."""
    contracts = data["contracts"]
    verdicts = data["verdicts"]
    census = data["census"]
    out = []
    add = out.append

    add("# Proxy-forwarding matrix")
    add("")
    add("<!-- GENERATED by scripts/generate-proxy-matrix.py - DO NOT EDIT. -->")
    add("")
    add("Scope: one row per function entry in `spec/function-contracts.json`"
        " (104), one column per layout (2.40, 3.0, 3.1, 3.2): 416 cells.")
    add("Each present cell carries the function's verdict; each cell"
        " without an ABI entry reads `ABI-ABSENT` (60, derived from each"
        " contract's `layouts`, exempt from the gap rule). An `unknown`"
        " cell always names its ledger gap row; a bare unknown fails"
        " the generator. A `shim-local` row attaches its evidence per"
        " layout instead of copying one verdict blindly: covered"
        " layouts carry the verdict, and a present layout the evidence"
        " does not establish reads `unknown` with its own ledger row.")
    add("")
    add("Verdict meanings: `forward` (parity legs show the call crossing"
        " the proxy with the backend result surfacing), `drop` (the call"
        " has no proxied leg under a DIRECT_ONLY entry), `branch` (a gated"
        " leg asserts topology-specific results for the call),"
        " `shim-local` (the shim serves the call from its own tables;"
        " any backend contact is a best-effort probe, never a forward),"
        " `unknown` (no verdict evidence; the cell names its ledger gap"
        " row).")
    add("")
    add("Every verdict names one source pointer: `driver` (a"
        " `scripts/test-proxy-parity.sh` line), `consumer` (a"
        " parity-scenario assert in `tests/c/`), `reprobe` (a"
        " `docs/proxy-exclusions.md` record line), or `upstream` (a"
        " `path:line@commit` in the pinned proxy source, commit-bound"
        " to the driver's PROXY_COMMIT). Consumer pointers"
        " outside the parity scenario set fail the check, so loader,"
        " layout, USDT, and demo consumers neither source nor weaken"
        " a verdict.")
    add("")
    add("Inputs: `spec/function-contracts.json`, `spec/proxy-verdicts.json`,"
        " `spec/proxy-todo-evidence.json`, `spec/findings-ledger.json`,"
        " `examples/release/compare-classify/frozen-subset.tsv`,"
        " `scripts/test-proxy-parity.sh`, `docs/proxy-exclusions.md`.")
    add("")
    add("## Census")
    add("")
    add("| Value | Functions | Cells |")
    add("| --- | --- | --- |")
    for value in ("forward", "drop", "branch", "shim-local"):
        slot = census[value]
        add("| `%s` | %d | %d |" % (value, slot["functions"], slot["cells"]))
    add("| `ABI-ABSENT` | — | %d |" % census["absent"]["cells"])
    slot = census["unknown"]
    add("| `unknown` | %d | %d |" % (slot["functions"], slot["cells"]))
    add("| all cells | 104 | %d |" % CELL_TOTAL)
    add("")
    add("Functions count entry verdicts; cells count rendered cell values"
        " (a shim-local row's ledger-backed layouts count `unknown`).")
    add("")
    add("Equation: %d + %d + %d + %d + %d + %d = %d."
        % (census["forward"]["cells"], census["drop"]["cells"],
           census["branch"]["cells"], census["shim-local"]["cells"],
           census["absent"]["cells"], census["unknown"]["cells"],
           CELL_TOTAL))
    add("")
    add("## Forwarding table (104 x 4)")
    add("")
    add("Rows follow `ordinal_3_2` order in `spec/function-contracts.json`."
        " The pointer column carries each row's source pointer, or the"
        " ledger gap row for `unknown` rows.")
    add("")
    add("| Function | 2.40 | 3.0 | 3.1 | 3.2 | Pointer |")
    add("| --- | --- | --- | --- | --- | --- |")
    for name, layouts, _ in contracts:
        entry = verdicts[name]
        verdict = entry["verdict"]
        unresolved = entry.get("unknown_cells", {})
        row = []
        for lay in LAYOUTS:
            if lay not in layouts:
                row.append("`ABI-ABSENT`")
            elif lay in unresolved:
                row.append("`unknown`")
            else:
                row.append("`%s`" % verdict)
        if verdict == "unknown":
            pointer = "ledger:`%s`" % entry["ledger"]
        else:
            pointer = "`%s`" % entry["pointer"]["ref"]
            if unresolved:
                pointer += " " + " ".join(
                    "ledger:`%s`" % unresolved[lay]
                    for lay in LAYOUTS if lay in unresolved)
        add("| `%s` | %s | %s |" % (name, " | ".join(row), pointer))
    add("")
    add("## Gap register (%d)" % len(data["gaps"]))
    add("")
    add("One row per parity gap the matrix files. Targets render live"
        " from the ledger; any ledger drift fails `--check` until the doc"
        " is regenerated.")
    add("")
    add("| Gap row | Bucket | Decision | Standing target |")
    add("| --- | --- | --- | --- |")
    for row_id, bucket, decision, target in data["gaps"]:
        add("| `%s` | %s | %s | %s |"
            % (row_id, bucket, decision, short(target, 170)))
    add("")
    add("## Frozen-subset families (%d skips)" % data["ftotal"])
    add("")
    add("Live parse of `examples/release/compare-classify/frozen-subset.tsv`."
        " Each family owns one gap row above.")
    add("")
    add("| Family | Skips | Directions |")
    add("| --- | --- | --- |")
    for family in sorted(data["fams"]):
        slot = data["fams"][family]
        dirs = ", ".join("%s (%d)" % (direction, slot["dirs"][direction])
                         for direction in sorted(slot["dirs"]))
        add("| `%s` | %d | %s |" % (family, slot["count"], dirs))
    add("")
    add("## Cited divergences (%d)" % len(data["divergences"]))
    add("")
    add("Live render of the ledger's `proxy_owned_divergences` section.")
    add("")
    add("| Divergence | Test | Note |")
    add("| --- | --- | --- |")
    for entry in data["divergences"]:
        add("| `%s` | `%s` | %s |"
            % (entry["id"], entry["test"], short(entry["note"], 220)))
    add("")
    evidence = data["evidence"]
    prov = evidence["provenance"]
    add("## Proxy TODO mine (%d open)" % evidence["open_todos"])
    add("")
    add("Commit-bound mine of the pinned proxy source: `%s` at `%s`"
        " (tag `%s`). Consumer areas stay out by construction (%s)."
        % (prov["repo"], prov["commit"], prov["tag"],
           ", ".join("`%s`" % area
                     for area in prov.get("excluded_consumer_areas", []))))
    add("")
    add("The mine's commit and every `upstream` pointer's commit must"
        " equal the parity driver's PROXY_COMMIT (`%s`); a re-pin"
        " without a re-mine fails `--check` until the evidence is"
        " re-established at the new pin." % data["commit"])
    add("")
    add("Mine command (run at the pinned commit):")
    add("")
    add("```")
    add("$ " + prov["mine_command"])
    add("```")
    add("")
    add(("Lowercase `todo` hits at the pin: %d. Only an open production"
           " hit would be gap-eligible; every hit below carries its scope"
           " and disposition.") % prov.get("lowercase_todo_hits", 0))
    add("")
    add("| File:line | Scope | Disposition |")
    add("| --- | --- | --- |")
    for hit in evidence["hits"]:
        add("| `%s:%d` | %s | %s |"
            % (hit["file"], hit["line"], hit["scope"],
               short(hit["disposition"], 220)))
    add("")
    add("Regenerate with `python3 scripts/generate-proxy-matrix.py`;")
    add("`--check` fails on any drift.")
    add("")
    return "\n".join(out).encode("utf-8")


# ---------- command line ----------

def fail(msg):
    print("generate-proxy-matrix: FAIL: %s" % msg)
    return 1


def run_check():
    try:
        want = render(collect())
    except MatrixError as exc:
        return fail(str(exc))
    if not OUT.exists():
        return fail("%s missing; run without --check to create it"
                    % OUT.relative_to(REPO))
    got = OUT.read_bytes()
    if got != want:
        return fail("%s stale; run without --check to refresh it"
                    % OUT.relative_to(REPO))
    print("generate-proxy-matrix: ok: doc matches the pinned inputs")
    return 0


def run_generate():
    try:
        want = render(collect())
    except MatrixError as exc:
        return fail(str(exc))
    OUT.write_bytes(want)
    print("generate-proxy-matrix: wrote %s" % OUT.relative_to(REPO))
    return 0


def self_test():
    bad = []

    def expect(name, cond, detail=""):
        print("%s %s: %s" % ("ok  " if cond else "FAIL", name, detail))
        if not cond:
            bad.append(name)

    def raises(name, func, *args, **kwargs):
        try:
            func(*args, **kwargs)
        except MatrixError:
            expect(name, True)
        else:
            expect(name, False, "no error raised")

    def accepts(name, func, *args, **kwargs):
        try:
            func(*args, **kwargs)
        except MatrixError as exc:
            expect(name, False, str(exc)[:100])
        else:
            expect(name, True)

    fams, total = parse_frozen_subset(
        "# comment\n\nA-msg\tpassed skipped t1\nA-msg\tpassed skipped t2\n"
        "B-x\tskipped passed t3\n")
    expect("frozen-ok", total == 3 and fams["A-msg"]["count"] == 2
           and fams["B-x"]["dirs"] == {"skipped passed": 1})
    raises("frozen-bad-line", parse_frozen_subset, "no-tab-here\n")
    raises("frozen-short", parse_frozen_subset, "A-msg\tonly\n")
    raises("frozen-empty", parse_frozen_subset, "# nothing\n")

    good_evidence = {
        "provenance": {"repo": "https://example.invalid/p",
                       "commit": "a" * 40, "tag": "v0",
                       "mine_command": "grep x"},
        "hits": [{"file": "a.rs", "line": 3, "scope": "production",
                  "text": "note", "disposition": "resolved: done"}],
        "open_todos": 0}
    import copy as _copy
    import json as _json

    def ev_text(mutate):
        data = _copy.deepcopy(good_evidence)
        mutate(data)
        return _json.dumps(data)

    accepts("evidence-ok", load_evidence, _json.dumps(good_evidence))
    raises("evidence-bad-json", load_evidence, "{nope")
    raises("evidence-no-prov", load_evidence,
           ev_text(lambda d: d.pop("provenance")))
    raises("evidence-short-sha", load_evidence, ev_text(
        lambda d: d["provenance"].update(commit="abc123")))
    raises("evidence-hit-noscope", load_evidence, ev_text(
        lambda d: d["hits"][0].update(scope="elsewhere")))
    raises("evidence-open-drift", load_evidence, ev_text(
        lambda d: d.update(open_todos=2)))

    pin = "b" * 40
    accepts("commit-ok", load_proxy_commit,
            "# c\nPROXY_COMMIT=\"%s\"\n" % pin)
    raises("commit-zero", load_proxy_commit, "# no pin here\n")
    raises("commit-two", load_proxy_commit,
           "PROXY_COMMIT=\"%s\"\nPROXY_COMMIT=\"%s\"\n" % (pin, pin))
    raises("commit-short", load_proxy_commit, "PROXY_COMMIT=\"abc123\"\n")

    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "scripts").mkdir()
        (root / "tests" / "c").mkdir(parents=True)
        (root / "docs").mkdir()
        (root / "scripts" / "test-proxy-parity.sh").write_text(
            "#!/bin/sh\nDIRECT_ONLY=\"x\"\n\ntail\n")
        (root / "tests" / "c" / "consumer_demo.c").write_text(
            "rv = f->C_X();\nCHECKC(rv == CKR_OK, \"x\");\n")
        (root / "tests" / "c" / "loader.c").write_text("pins\n")
        (root / "docs" / "proxy-exclusions.md").write_text("| row |\n")
        scen = {"tests/c/consumer_demo.c"}
        accepts("ptr-driver", resolve_pointer, "driver",
                "scripts/test-proxy-parity.sh:2", scen, root)
        accepts("ptr-consumer", resolve_pointer, "consumer",
                "tests/c/consumer_demo.c:2", scen, root)
        accepts("ptr-reprobe", resolve_pointer, "reprobe",
                "docs/proxy-exclusions.md:1", scen, root)
        raises("ptr-bad-kind", resolve_pointer, "oracle",
               "scripts/test-proxy-parity.sh:2", scen, root)
        raises("ptr-driver-path", resolve_pointer, "driver",
               "scripts/other.sh:2", scen, root)
        raises("ptr-consumer-outside", resolve_pointer, "consumer",
               "tests/c/loader.c:1", scen, root)
        raises("ptr-reprobe-path", resolve_pointer, "reprobe",
               "docs/other.md:1", scen, root)
        raises("ptr-no-line", resolve_pointer, "driver",
               "scripts/test-proxy-parity.sh", scen, root)
        raises("ptr-line-zero", resolve_pointer, "driver",
               "scripts/test-proxy-parity.sh:0", scen, root)
        raises("ptr-line-huge", resolve_pointer, "driver",
               "scripts/test-proxy-parity.sh:99", scen, root)
        raises("ptr-blank", resolve_pointer, "driver",
               "scripts/test-proxy-parity.sh:3", scen, root)
        upref = "crates/shim/src/lib.rs:41@" + pin
        accepts("ptr-upstream", resolve_pointer, "upstream", upref,
                scen, root, pin)
        raises("ptr-upstream-unbound", resolve_pointer, "upstream",
               "crates/shim/src/lib.rs:41@" + "c" * 40, scen, root, pin)
        raises("ptr-upstream-no-commit", resolve_pointer, "upstream",
               upref, scen, root)
        raises("ptr-upstream-no-anchor", resolve_pointer, "upstream",
               "crates/shim/src/lib.rs:41", scen, root, pin)
        raises("ptr-upstream-no-line", resolve_pointer, "upstream",
               "crates/shim/src/lib.rs@" + pin, scen, root, pin)
        raises("ptr-upstream-line-zero", resolve_pointer, "upstream",
               "crates/shim/src/lib.rs:0@" + pin, scen, root, pin)
        raises("ptr-upstream-traversal", resolve_pointer, "upstream",
               "crates/../x.rs:3@" + pin, scen, root, pin)

        mini_contracts = [("C_A", ["2.40", "3.0", "3.1", "3.2"], 1),
                          ("C_B", ["3.2"], 2)]
        mini_ids = {"todo:gap-a"}

        def mini_verdicts(mutate=None):
            verdicts = {
                "C_A": {"verdict": "forward", "note": "n",
                        "pointer": {"kind": "consumer",
                                    "ref": "tests/c/consumer_demo.c:2"}},
                "C_B": {"verdict": "unknown", "note": "n",
                        "ledger": "todo:gap-a"}}
            if mutate:
                mutate(verdicts)
            return verdicts

        accepts("verdicts-ok", validate_verdicts, mini_contracts,
                mini_verdicts(), mini_ids, scen, root)
        raises("verdicts-missing", validate_verdicts, mini_contracts,
               {"C_A": mini_verdicts()["C_A"]}, mini_ids, scen, root)
        extra = mini_verdicts()
        extra["C_Z"] = {"verdict": "forward", "note": "n",
                        "pointer": {"kind": "driver",
                                    "ref": "scripts/test-proxy-parity.sh:2"}}
        raises("verdicts-extra", validate_verdicts, mini_contracts, extra,
               mini_ids, scen, root)
        raises("verdict-bad-value", validate_verdicts, mini_contracts,
               mini_verdicts(
                   lambda v: v["C_A"].update(verdict="maybe")),
               mini_ids, scen, root)
        raises("verdict-no-note", validate_verdicts, mini_contracts,
               mini_verdicts(lambda v: v["C_A"].pop("note")),
               mini_ids, scen, root)
        raises("verdict-unknown-key", validate_verdicts, mini_contracts,
               mini_verdicts(lambda v: v["C_A"].update(source="x")),
               mini_ids, scen, root)
        raises("verdict-no-pointer", validate_verdicts, mini_contracts,
               mini_verdicts(lambda v: v["C_A"].pop("pointer")),
               mini_ids, scen, root)
        raises("verdict-ledger-link", validate_verdicts, mini_contracts,
               mini_verdicts(
                   lambda v: v["C_A"].update(ledger="todo:gap-a")),
               mini_ids, scen, root)
        raises("unknown-bare", validate_verdicts, mini_contracts,
               mini_verdicts(lambda v: v["C_B"].pop("ledger")),
               mini_ids, scen, root)
        raises("unknown-dangling", validate_verdicts, mini_contracts,
               mini_verdicts(
                   lambda v: v["C_B"].update(ledger="todo:nope")),
               mini_ids, scen, root)
        raises("unknown-with-pointer", validate_verdicts, mini_contracts,
               mini_verdicts(lambda v: v["C_B"].update(
                   pointer={"kind": "driver",
                            "ref": "scripts/test-proxy-parity.sh:2"})),
               mini_ids, scen, root)
        raises("verdict-dead-pointer", validate_verdicts, mini_contracts,
               mini_verdicts(lambda v: v["C_A"]["pointer"].update(
                   ref="tests/c/loader.c:1")),
               mini_ids, scen, root)

        def mini_shim(covers=("--all--",), unresolved=None, verdict="shim-local"):
            up = "crates/shim/src/lib.rs:41@" + pin
            verdicts = {
                "C_A": {"verdict": verdict, "note": "n",
                        "pointer": {"kind": "upstream", "ref": up}},
                "C_B": {"verdict": "unknown", "note": "n",
                        "ledger": "todo:gap-a"}}
            if covers == ("--all--",):
                verdicts["C_A"]["covers"] = ["2.40", "3.0", "3.1", "3.2"]
            elif covers is not None:
                verdicts["C_A"]["covers"] = covers
            if unresolved is not None:
                verdicts["C_A"]["unknown_cells"] = unresolved
            return verdicts

        accepts("shim-covers-all", validate_verdicts, mini_contracts,
                mini_shim(), mini_ids, scen, root, pin)
        accepts("shim-covers-plus-unknown", validate_verdicts,
                mini_contracts,
                mini_shim(covers=["2.40", "3.0"],
                          unresolved={"3.1": "todo:gap-a",
                                      "3.2": "todo:gap-a"}),
                mini_ids, scen, root, pin)
        raises("shim-no-covers", validate_verdicts, mini_contracts,
               mini_shim(covers=None), mini_ids, scen, root, pin)
        raises("shim-partial", validate_verdicts, mini_contracts,
               mini_shim(covers=["2.40"]), mini_ids, scen, root, pin)
        raises("shim-overlap", validate_verdicts, mini_contracts,
               mini_shim(covers=["2.40", "3.0", "3.1", "3.2"],
                         unresolved={"3.2": "todo:gap-a"}),
               mini_ids, scen, root, pin)
        raises("shim-dangling", validate_verdicts, mini_contracts,
               mini_shim(covers=["2.40", "3.0", "3.1"],
                         unresolved={"3.2": "todo:nope"}),
               mini_ids, scen, root, pin)
        raises("shim-unbound", validate_verdicts, mini_contracts,
               mini_shim(), mini_ids, scen, root, "d" * 40)
        raises("covers-on-forward", validate_verdicts, mini_contracts,
               mini_shim(verdict="forward"), mini_ids, scen, root, pin)

    mini_census = {value: {"functions": 0, "cells": 0}
                   for value in VERDICT_VALUES}
    expect("census-math", sum(slot["cells"] for slot in mini_census.values())
           + ABSENT_PIN + 356 == CELL_TOTAL)
    expect("layout-pins", sum(LAYOUT_PINS.values()) + ABSENT_PIN
           == CELL_TOTAL)

    if bad:
        print("generate-proxy-matrix self-test: FAIL (%s)" % ", ".join(bad))
        return 1
    print("generate-proxy-matrix self-test: ok")
    return 0


def main(argv):
    if len(argv) > 1 and argv[1] == "--check":
        return run_check()
    if len(argv) > 1 and argv[1] == "--self-test":
        return self_test()
    if len(argv) > 1:
        print("usage: scripts/generate-proxy-matrix.py [--check|--self-test]",
              file=sys.stderr)
        return 2
    return run_generate()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
