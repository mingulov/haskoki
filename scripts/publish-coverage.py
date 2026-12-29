#!/usr/bin/env python3
"""Regenerate docs/coverage.md from the spec data.

Reads spec/mechanisms.json + spec/source-issues.json +
spec/abi-inventory.json (function counts) + the served-count macro HASKOKI_MECH_COUNT in cbits/mech_catalog.inc (consistency only, no
new claims beyond evidence), asserts internal consistency, and writes the
coverage / limitations / source-issues publication. Usage:

  scripts/publish-coverage.py          # regenerate docs/coverage.md
  scripts/publish-coverage.py --check  # fail if docs/coverage.md is stale

Exit status: 0 iff generated output matches the committed doc (--check)
or was written successfully.
"""

import collections
import hashlib
import json
import sys
from pathlib import Path

from hdr_parse import STABLE_EXTENSION_MECHANISMS

ROOT = Path(__file__).resolve().parent.parent
MECH = ROOT / "spec" / "mechanisms.json"
ISSUES = ROOT / "spec" / "source-issues.json"
EXP = ROOT / "spec" / "experimental.json"
OUT = ROOT / "docs" / "coverage.md"
INC = ROOT / "cbits" / "mech_catalog.inc"
ABI = ROOT / "spec" / "abi-inventory.json"
PLACEHOLDER = "Catalog-only (generator note)"

# Templates, not fixed text: the served-row count is derived from
# spec/mechanisms.json (support.real == "tested") and proven equal
# to HASKOKI_MECH_COUNT in cbits/mech_catalog.inc (see
# check_consistency). Never hardcode the count here.
BOUNDARY_TEMPLATE = """\
> Scope: the row evidence names in-process Haskell tests using
> pinned OpenSSL 4.1 and/or the synthetic engine. The C surface
> serves the {n}-row real-tested catalog; listing a mechanism does
> not establish coverage of every parameter or operation through C.
> Native checks: [consumer tests](../scripts/test-consumers.sh),
> [proxy parity](../scripts/test-proxy-parity.sh), and
> [bundle installation](../scripts/test-release-install.sh).
"""

LIMITATIONS_TEMPLATE = """\
- C surface: the default config serves 1 slot with its token (a
  `[tokens]` catalog serves N slots; see [host requirements](../SUPPORTED-HOSTS.md)
  and [token provisioning](demo-walkthrough.md#token-provisioning-and-state)). Real C-surface crypto routes
  over the {n}-row tested catalog; an unsupported mechanism is
  refused with `CKR_MECHANISM_INVALID`.
- No certification, FIPS, Common Criteria, or production-security
  claim is made anywhere in this release.
"""


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()[:16]


def load():
    mechs = json.loads(MECH.read_text())["mechanisms"]
    issues = json.loads(ISSUES.read_text())["issues"]
    exp = json.loads(EXP.read_text())
    return mechs, issues, exp


def function_counts():
    layouts = json.loads(ABI.read_text())["interfaces"]
    return {v: len(layouts[v]["functions"]) for v in layouts}


def real_tested_count(mechs):
    return sum(1 for r in mechs if r["support"]["real"] == "tested")


# Catalog sweep batteries: shared catalog-level evidence (F-11). A
# tested row is `sweep-only` when every test_evidence entry cites one
# of these; otherwise it carries behavior-exercising evidence
# (engine/key-management/operation suites or a per-mechanism recipe)
# and renders `dedicated`. Computed per row from the spec module
# (artifact basename), never from the case_id: Recipe* specs share
# case A40 with RegistrySpec but are dedicated per-mechanism cases.
SWEEP_SPECS = frozenset({"MechanismExhaustivenessSpec", "RegistrySpec"})


def evidence_kind(row):
    arts = {e["artifact"].split("/")[-1] for e in row["test_evidence"]}
    return "sweep-only" if arts <= SWEEP_SPECS else "dedicated"


def c_surface_count():
    for line in INC.read_text().splitlines():
        if line.startswith("#define HASKOKI_MECH_COUNT"):
            return int(line.split()[-1])
    raise AssertionError(
        "HASKOKI_MECH_COUNT not found in cbits/mech_catalog.inc")


def check_consistency(mechs):
    total = len(mechs)
    assert total == 465, f"denominator drift: {total} rows, want the 465 catalog rows"
    n_real = real_tested_count(mechs)
    n_c = c_surface_count()
    assert n_real == n_c, (
        f"C surface drift: {n_real} real-tested rows vs "
        f"HASKOKI_MECH_COUNT {n_c} (re-run generate-mechanisms.py)")
    ids = [r["numeric_id"] for r in mechs]
    assert len(set(ids)) == total, "duplicate numeric_id"
    n_alias = sum(len(r["aliases"]) for r in mechs)
    assert total + n_alias == 481, (
        f"catalog denominator drift: {total}+{n_alias}, want 481")
    for col in ("behavior", "real", "synthetic"):
        states = collections.Counter(r["support"][col] for r in mechs)
        assert sum(states.values()) == total, f"{col} counts do not sum"
    for r in mechs:
        b = r["support"]["behavior"]
        if b == "tested":
            assert r["test_evidence"], f"{r['canonical_name']}: tested without evidence"
        if b in ("unsupported-with-reason", "not-applicable"):
            assert r["notes"].strip(), f"{r['canonical_name']}: {b} without reason"
        if b in ("unsupported-with-reason", "not-applicable", "planned"):
            # The rendered reason is the first line of the notes; a
            # generator placeholder there is not a reviewed reason.
            assert not r["notes"].strip().splitlines()[0].startswith(
                PLACEHOLDER), (
                f"{r['canonical_name']}: placeholder reason, needs a "
                f"reviewed note")
        if b == "planned":
            assert not r["test_evidence"], (
                f"{r['canonical_name']}: planned row carries evidence")


def fmt_counts(counter, total):
    order = ["tested", "unsupported-with-reason", "not-applicable", "planned"]
    return ", ".join(f"{counter.get(k, 0)} {k}" for k in order
                     if counter.get(k, 0)) + f" ({total} total)"


def render_experimental(exp):
    """The experimental (proposed 3.3) section: separate provenance,
    excluded from every stable count above. Enabled rows name their
    evidence; every other row carries its reason in
    spec/experimental.json."""
    pin = exp.get("pin", {})
    mechs = exp.get("mechanisms", [])
    enabled = [m for m in mechs if m.get("disposition") == "enabled"]
    documented = [m for m in mechs if m.get("disposition") == "documented-only"]
    extended = [m for m in mechs if m.get("disposition") == "served-stable-extension"]
    L = []
    L.append("## Experimental mechanisms (proposed PKCS #11 3.3)")
    L.append("")
    L.append(f"At OASIS working pin `{pin.get('commit', '?')[:12]}` "
             f"({pin.get('date', '?')}): {len(mechs)} mechanisms "
             f"({len(enabled)} enabled, {len(documented)} documented-only, "
             f"{len(extended)} served stable-number extension counted above), "
             f"{len(exp.get('key_types', []))} key types, "
             f"{len(exp.get('attributes', []))} attributes, "
             f"{len(exp.get('parameter_sets', []))} parameter sets, "
             f"{len(exp.get('structures', []))} structures, "
             f"{len(exp.get('draft_changes', []))} draft changes. "
             "Enabled rows serve only with `experimental_mechanisms = true`; "
             "otherwise they are hidden from discovery and refused with "
             "`CKR_MECHANISM_INVALID`. None of these names is covered by "
             "[what stays stable](stable-names.md).")
    L.append("")
    L.append("### Enabled experimental mechanisms")
    L.append("")
    L.append("| mechanism | id | operations | evidence |")
    L.append("|---|---|---|---|")
    for m in sorted(enabled, key=lambda r: int(r["numeric_id"], 16)):
        ev = ", ".join(f"{e['artifact'].split('/')[-1]}:{e['case_id']}"
                       for e in m.get("evidence", []))
        ops = ", ".join(m.get("operations", []))
        L.append(f"| {m['raw_name']} | {m['numeric_id']} | {ops} | {ev} |")
    L.append("")
    L.append("### Documented-only experimental mechanisms")
    L.append("")
    L.append("Recorded in spec/experimental.json with per-row reasons; "
             "hidden from discovery and refused with "
             "`CKR_MECHANISM_INVALID` with or without the opt-in:")
    L.append("")
    L.append("| mechanism | id | reason |")
    L.append("|---|---|---|")
    for m in sorted(documented,
                    key=lambda r: (r["numeric_id"] is None,
                                   int(r["numeric_id"] or "0x0", 16))):
        nid = m.get("numeric_id") or "unallocated"
        reason = m.get("reason", "").strip().splitlines()[0][:160].replace("|", "/")
        L.append(f"| {m['raw_name']} | {nid} | {reason} |")
    L.append("")
    return L


def render(mechs, issues, exp):
    total = len(mechs)
    n_alias = sum(len(r["aliases"]) for r in mechs)
    by_beh = collections.Counter(r["support"]["behavior"] for r in mechs)
    by_real = collections.Counter(r["support"]["real"] for r in mechs)
    by_syn = collections.Counter(r["support"]["synthetic"] for r in mechs)
    fams = collections.defaultdict(lambda: collections.Counter())
    for r in mechs:
        fams[r["family"]][r["support"]["behavior"]] += 1

    L = []
    L.append("# Coverage, limitations and source issues")
    L.append("")
    L.append("GENERATED by scripts/publish-coverage.py — DO NOT EDIT.")
    L.append(f"Sources: spec/mechanisms.json (sha {sha(MECH)}), "
             f"spec/source-issues.json (sha {sha(ISSUES)}), "
             f"spec/experimental.json (sha {sha(EXP)}).")
    ext = [r for r in mechs if r["canonical_name"] in STABLE_EXTENSION_MECHANISMS]
    header = [r for r in mechs if r["canonical_name"] not in STABLE_EXTENSION_MECHANISMS]
    assert {r["canonical_name"]: int(r["numeric_id"], 16) for r in ext} == STABLE_EXTENSION_MECHANISMS
    assert all(r["source_refs"] == [{"section": "raw_ids.db:" + r["canonical_name"],
                                     "source_id": "S-TC-33-WORKING"}] for r in ext)
    assert not any(r["aliases"] for r in ext)
    L.append("")
    L.append(f"The {total} catalog rows come from two sources.")
    L.append("")
    L.append("| Source | Distinct IDs | Behavior tested |")
    L.append("| --- | ---: | ---: |")
    for label, rows in (("PKCS #11 v3.2 header", header),
                        ("Stable-number extensions (outside the 3.2 header)", ext)):
        tested_count = sum(r["support"]["behavior"] == "tested" for r in rows)
        L.append(f"| {label} | {len(rows)} | {tested_count} |")
    L.append("")
    L.append(f"The header has {len(header) + n_alias} names including "
             f"{n_alias} alternate names. Haskoki marks the vendor range "
             "marker and `CKM_NULL` as not applicable. These counts do not "
             "measure conformance.")
    L.append("")
    L.append("The [client guide](clients.md#external-mu-stable-number-extension) "
             "explains how to use " +
             ", ".join(f"`{r['canonical_name']}`" for r in ext) + ".")
    L.append("")
    L.extend(render_experimental(exp))
    n_real = real_tested_count(mechs)
    L.append(BOUNDARY_TEMPLATE.format(n=n_real))
    L.append("## Mechanism coverage")
    L.append("")
    L.append(f"- behavior: {fmt_counts(by_beh, total)}")
    L.append(f"- real (libcrypto): {fmt_counts(by_real, total)}")
    L.append(f"- synthetic: {fmt_counts(by_syn, total)}")
    L.append("")
    L.append("Tested behavior rows carry `test_evidence` (suite/case ids); "
             "every unsupported/not-applicable row carries its reason in "
             "the row notes; planned rows carry no evidence (asserted by "
             "the publisher).")
    # The reporting closure, enumerated from the source of
    # truth (never from what's present): every suite named by any
    # test_evidence artifact. A suite dropped from evidence (or
    # from the build) changes this line loudly via --check.
    suites = sorted({e["artifact"].split("/")[0]
                     for r in mechs for e in r["test_evidence"]})
    n_ev = sum(len(r["test_evidence"]) for r in mechs)
    n_tested = len([r for r in mechs
                    if r["support"]["behavior"] == "tested"])
    L.append(f"Evidence suites: {', '.join(suites)} "
             f"({n_ev} evidence entries over {n_tested} tested rows).")
    L.append("")
    L.append("### By family (behavior column)")
    L.append("")
    L.append("| family | tested | unsupported | n/a | planned | total |")
    L.append("|---|---|---|---|---|---|")
    for fam in sorted(fams):
        c = fams[fam]
        L.append(f"| {fam} | {c.get('tested', 0)} | "
                 f"{c.get('unsupported-with-reason', 0)} | "
                 f"{c.get('not-applicable', 0)} | {c.get('planned', 0)} | "
                 f"{sum(c.values())} |")
    L.append("")
    L.append("### Behavior-tested mechanisms (executable recipes, in-process)")
    L.append("")
    L.append("Each row names its in-process evidence (suite/case). See the "
             "scope above for the C surface. The kind "
             "column marks rows carried only by the catalog sweep batteries "
             "(`sweep-only`) versus rows with behavior-exercising evidence "
             "(`dedicated`).")
    L.append("")
    L.append("| mechanism | id | evidence cases | kind |")
    L.append("|---|---|---|---|")
    tested = sorted((r for r in mechs if r["support"]["behavior"] == "tested"),
                    key=lambda r: int(r["numeric_id"], 16))
    for r in tested:
        ev = ", ".join(f"{e['artifact'].split('/')[-1]}:{e['case_id']}"
                       for e in r["test_evidence"][:4])
        if len(r["test_evidence"]) > 4:
            ev += f" (+{len(r['test_evidence']) - 4})"
        L.append(f"| {r['canonical_name']} | {r['numeric_id']} | {ev} | "
                 f"{evidence_kind(r)} |")
    L.append("")
    L.append("## Known limitations (from unsupported-with-reason rows)")
    L.append("")
    L.append("The behavior column's unsupported/not-applicable rows, with "
             "their recorded reasons (first line of row notes):")
    L.append("")
    L.append("| mechanism | id | disposition | reason |")
    L.append("|---|---|---|---|")
    lim = sorted((r for r in mechs
                  if r["support"]["behavior"] in
                  ("unsupported-with-reason", "not-applicable")),
                 key=lambda r: int(r["numeric_id"], 16))
    for r in lim:
        reason = r["notes"].strip().splitlines()[0][:160]
        reason = reason.replace("|", "/")
        L.append(f"| {r['canonical_name']} | {r['numeric_id']} | "
                 f"{r['support']['behavior']} | {reason} |")
    L.append("")
    planned = sorted((r for r in mechs if r["support"]["behavior"] == "planned"),
                     key=lambda r: int(r["numeric_id"], 16))
    L.append("## Planned mechanisms (catalog rows, not yet served)")
    L.append("")
    L.append(f"{len(planned)} rows carry behavior `planned`: catalogued with "
             "their header identity, no evidence and no C route. Each "
             "carries a fix-versus-non-goal verdict in the [findings ledger]"
             "(../spec/findings-ledger.json). Reason is the first line of "
             "the row notes.")
    L.append("")
    L.append("| mechanism | id | family | reason |")
    L.append("|---|---|---|---|")
    for r in planned:
        reason = r["notes"].strip().splitlines()[0][:160].replace("|", "/")
        L.append(f"| {r['canonical_name']} | {r['numeric_id']} | "
                 f"{r['family']} | {reason} |")
    L.append("")
    counts = function_counts()
    L.append("## Functions")
    L.append("")
    L.append("Every function of every table is served: "
             + ", ".join(f"{counts[v]} in {v}" for v in counts)
             + ". Two of them only give the legacy answer that the "
             "specification asks for: `C_GetFunctionStatus` and "
             "`C_CancelFunction` return `CKR_FUNCTION_NOT_PARALLEL`.")
    L.append("")
    L.append("Release-wide limitations (reviewed, non-generated):")
    L.append("")
    L.append(LIMITATIONS_TEMPLATE.format(n=real_tested_count(mechs)))
    L.append("## Source issues")
    L.append("")
    n_open = sum(1 for i in issues if str(i.get("status", "?")).strip().lower() == "open")
    L.append(f"{len(issues)} registered issues ({n_open} open) in spec/source-issues.json:")
    L.append("")
    L.append("| id | title | status |")
    L.append("|---|---|---|")
    for i in issues:
        iid = i.get("id", "?")
        title = str(i.get("title", i.get("summary", "?")))[:120].replace("|", "/")
        status = str(i.get("status", "?"))
        L.append(f"| {iid} | {title} | {status} |")
    L.append("")
    return "\n".join(L)


def main():
    check = len(sys.argv) > 1 and sys.argv[1] == "--check"
    if len(sys.argv) > 1 and not check:
        print("usage: scripts/publish-coverage.py [--check]", file=sys.stderr)
        return 2
    mechs, issues, exp = load()
    try:
        check_consistency(mechs)
    except AssertionError as e:
        print(f"FAIL: coverage data inconsistent: {e}", file=sys.stderr)
        return 1
    text = render(mechs, issues, exp)
    if check:
        if not OUT.exists():
            print(f"FAIL: {OUT.relative_to(ROOT)} missing "
                  "(run: scripts/publish-coverage.py)", file=sys.stderr)
            return 1
        if OUT.read_text() != text:
            print(f"FAIL: {OUT.relative_to(ROOT)} stale "
                  "(run: scripts/publish-coverage.py)", file=sys.stderr)
            return 1
        print(f"coverage publication current "
              f"({len(mechs)} rows, {len(issues)} issues)")
        return 0
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)} "
          f"({len(mechs)} rows, {len(issues)} issues)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
