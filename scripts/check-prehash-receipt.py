#!/usr/bin/env python3
"""R-11 pre-hash probe receipt gate: the HashML-DSA/HashSLH-DSA probe
receipt must exist, name the pinned OpenSSL, record per-family
message-encoding-0 accept/reject, give every digest-table entry a
verdict, and agree with the live pre-hash ledger rows.

Receipt: spec/pqc-prehash-probe-receipt.json. Schema (v1):
  openssl_pin            == Dockerfile ARG OPENSSL_VERSION (4.1.0)
  openssl_version_string startswith "OpenSSL <pin>" (live version line)
  families               {"ML-DSA": {"message_encoding_0": yes/no},
                          "SLH-DSA": {"message_encoding_0": yes/no}}
  digest_table           [{family, digest, ledger_row, verdict, evidence}];
                         every entry names a verdict in
                         {fix, defer-with-trigger}; the table names
                         every verdict row exactly once (partial or
                         duplicated tables are refused)
  family agreement       a "yes" family fixes every row, a "no"
                         family defers every row
  kat_ids                ["<ACVP suite>:tgId=<n>:tcId=<n>", ...], non-empty
  ckr_map                {"message_encoding_0_accept": "CKR_*",
                          "message_encoding_0_reject": "CKR_*"}
  verdict_per_row        {22 x "mech:CKM_HASH_*": fix/defer-with-trigger},
                         the frozen R-11 proof set (never shrinks);
                         live-row values == the ledger decisions.

Family migration (Phase 3 pre-hash slice): served families delete
their ledger rows by set equality, so the live-row check
tracks only UNFLIPPED families while the frozen receipt file
stays the immutable R-11 proof for all 22 rows. A family is
flipped when all 11 of its spec/mechanisms.json rows carry
support.real == "tested" and support.behavior == "tested".
The gate then requires: the live ledger carries exactly the
unflipped families' rows (a flipped row still present, or an
unflipped row missing, fails); live decisions agree with the
receipt; and the receipt still names all 22 rows with a
complete digest table.

The 22 rows are mech:CKM_HASH_ML_DSA* and
mech:CKM_HASH_SLH_DSA* (base + 10 digest variants per family).

Usage: python3 scripts/check-prehash-receipt.py [--self-test]
"""

import copy
import io
import json
import re
import sys
from contextlib import redirect_stdout
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RECEIPT = REPO / "spec" / "pqc-prehash-probe-receipt.json"
LEDGER = REPO / "spec" / "findings-ledger.json"
MECHANISMS = REPO / "spec" / "mechanisms.json"
DOCKERFILE = REPO / "Dockerfile"

SCHEMA = "pqc-prehash-probe-receipt/1"
FAMILIES = ("ML-DSA", "SLH-DSA")
ANSWERS = ("yes", "no")
VERDICTS = ("fix", "defer-with-trigger")
PREHASH_RE = re.compile(r"^mech:CKM_HASH_(ML|SLH)_DSA(_|$)")
KAT_RE = re.compile(
    r"^(ML-DSA|SLH-DSA)-sig(Gen|Ver)-FIPS20[45]:tgId=\d+:tcId=\d+$")
PIN_RE = re.compile(r"^ARG OPENSSL_VERSION=(\S+)\s*$")


def docker_pin():
    """The Dockerfile OPENSSL_VERSION pin, or None when unparseable."""
    try:
        text = DOCKERFILE.read_text()
    except OSError:
        return None
    for line in text.splitlines():
        m = PIN_RE.match(line)
        if m:
            return m.group(1)
    return None


def ledger_prehash_rows():
    """{id: decision} for the live pre-hash ledger rows."""
    ledger = json.loads(LEDGER.read_text())
    return {r["id"]: r["decision"] for r in ledger["rows"]
            if PREHASH_RE.match(r["id"])}


def row_family(rid):
    """The receipt family ("ML-DSA"/"SLH-DSA") for a pre-hash row
    id, or None when the id is not a pre-hash row."""
    m = PREHASH_RE.match(rid)
    if m is None:
        return None
    return "ML-DSA" if m.group(1) == "ML" else "SLH-DSA"


def flipped_families():
    """Families whose served spec/mechanisms.json rows are all
    served (support.real and support.behavior both "tested") AND
    equal the frozen receipt verdict_per_row ID set for that
    family (a substituted name unflips even at the same count).
    Raises KeyError/ValueError on unreadable input (the caller
    reports); a missing verdict table flips nothing (the schema
    check fails the gate separately)."""
    doc = json.loads(MECHANISMS.read_text())
    receipt = json.loads(RECEIPT.read_text())
    vpr = receipt.get("verdict_per_row") \
        if isinstance(receipt, dict) else None
    if not isinstance(vpr, dict):
        vpr = {}
    by_name = {m["canonical_name"]: m.get("support", {})
               for m in doc["mechanisms"]}
    flipped = set()
    for fam, prefix in (("ML-DSA", "CKM_HASH_ML_DSA"),
                        ("SLH-DSA", "CKM_HASH_SLH_DSA")):
        names = [n for n in by_name
                 if n == prefix or n.startswith(prefix + "_")]
        want = {r[len("mech:"):] for r in vpr if row_family(r) == fam}
        if set(names) == want and len(names) == 11 and all(
                by_name[n].get("real") == "tested"
                and by_name[n].get("behavior") == "tested"
                for n in names):
            flipped.add(fam)
    return flipped


def validate(receipt, ledger_rows, pin, flipped=frozenset()):
    """Error strings (empty == valid). ledger_rows is {id: decision},
    pin the expected Dockerfile pin, flipped the served families
    whose rows were deleted by set equality."""
    errs = []
    if not isinstance(receipt, dict):
        return ["receipt is not a JSON object"]
    if receipt.get("schema") != SCHEMA:
        errs.append("schema must be %r" % SCHEMA)
    if receipt.get("openssl_pin") != pin or pin is None:
        errs.append("openssl_pin %r != Dockerfile pin %r"
                    % (receipt.get("openssl_pin"), pin))
    vs = receipt.get("openssl_version_string")
    if not isinstance(vs, str) or not vs.startswith("OpenSSL %s" % pin):
        errs.append("openssl_version_string %r is not the live OpenSSL %s "
                    "version line" % (vs, pin))
    fams = receipt.get("families")
    if not isinstance(fams, dict) or sorted(fams.keys()) != sorted(FAMILIES):
        errs.append("families must carry exactly %s" % list(FAMILIES))
    else:
        for fam in FAMILIES:
            ans = fams[fam].get("message_encoding_0") \
                if isinstance(fams[fam], dict) else None
            if ans not in ANSWERS:
                errs.append("families.%s.message_encoding_0 must be yes/no "
                            "(got %r)" % (fam, ans))
    vpr = receipt.get("verdict_per_row")
    if not isinstance(vpr, dict):
        errs.append("verdict_per_row is not an object")
        vpr = {}
    else:
        for rid in sorted(set(vpr)):
            if row_family(rid) is None:
                errs.append("verdict_per_row names non-pre-hash row %s" % rid)
        n_ml = sum(1 for r in vpr if row_family(r) == "ML-DSA")
        n_slh = sum(1 for r in vpr if row_family(r) == "SLH-DSA")
        if len(vpr) != 22 or n_ml != 11 or n_slh != 11:
            errs.append("verdict_per_row must name all 22 frozen rows "
                        "(11 per family); got %d (%d ML-DSA, %d SLH-DSA)"
                        % (len(vpr), n_ml, n_slh))
        expected_live = {r for r in vpr if row_family(r) not in flipped}
        for rid in sorted(set(ledger_rows) - expected_live):
            if rid in vpr:
                errs.append("ledger still carries flipped-family row %s "
                            "(serve deletes it by set equality)" % rid)
            else:
                errs.append("ledger carries unknown pre-hash row %s" % rid)
        for rid in sorted(expected_live - set(ledger_rows)):
            errs.append("ledger misses live pre-hash row %s" % rid)
        for rid, v in vpr.items():
            if v not in VERDICTS:
                errs.append("verdict_per_row[%s] verdict %r not in %s"
                            % (rid, v, list(VERDICTS)))
            elif rid in ledger_rows and ledger_rows[rid] != v:
                errs.append("verdict_per_row[%s] = %s disagrees with ledger "
                            "decision %s" % (rid, v, ledger_rows[rid]))
    dt = receipt.get("digest_table")
    if not isinstance(dt, list) or not dt:
        errs.append("digest_table is not a non-empty list")
    else:
        for i, e in enumerate(dt):
            where = "digest_table[%d]" % i
            if not isinstance(e, dict):
                errs.append("%s is not an object" % where)
                continue
            if e.get("verdict") not in VERDICTS:
                errs.append("%s names no verdict in %s"
                            % (where, list(VERDICTS)))
            row = e.get("ledger_row")
            if row not in vpr:
                errs.append("%s ledger_row %r is not a verdict row"
                            % (where, row))
            elif e.get("verdict") != vpr[row]:
                errs.append("%s verdict %r disagrees with verdict_per_row "
                            "for %s" % (where, e.get("verdict"), row))
            if e.get("family") not in FAMILIES:
                errs.append("%s family %r not in %s"
                            % (where, e.get("family"), list(FAMILIES)))
        counts = {}
        for e in dt:
            row = e.get("ledger_row") if isinstance(e, dict) else None
            try:
                counts[row] = counts.get(row, 0) + 1
            except TypeError:
                continue
        for rid in sorted(set(vpr) - set(counts)):
            errs.append("digest_table misses verdict row %s" % rid)
        for row in sorted((r for r in counts if counts[r] > 1),
                          key=repr):
            errs.append("digest_table names %r more than once" % (row,))
    if isinstance(fams, dict):
        for fam in FAMILIES:
            entry = fams.get(fam)
            ans = entry.get("message_encoding_0") \
                if isinstance(entry, dict) else None
            if ans not in ANSWERS:
                continue
            want = "fix" if ans == "yes" else "defer-with-trigger"
            for rid in sorted(vpr):
                m = PREHASH_RE.match(rid)
                if m is None:
                    continue
                row_fam = "ML-DSA" if m.group(1) == "ML" else "SLH-DSA"
                if row_fam == fam and vpr[rid] != want:
                    errs.append(
                        "verdict_per_row[%s] = %s disagrees with "
                        "families.%s.message_encoding_0 = %s (a %s "
                        "family %s every row)"
                        % (rid, vpr[rid], fam, ans, ans,
                           "fixes" if ans == "yes" else "defers"))
    kats = receipt.get("kat_ids")
    if not isinstance(kats, list) or not kats or not all(
            isinstance(k, str) and KAT_RE.match(k) for k in kats):
        errs.append("kat_ids must be a non-empty list of "
                    "<ACVP suite>:tgId=<n>:tcId=<n>")
    ckr = receipt.get("ckr_map")
    if not isinstance(ckr, dict):
        errs.append("ckr_map is not an object")
    else:
        for k in ("message_encoding_0_accept", "message_encoding_0_reject"):
            v = ckr.get(k)
            if not isinstance(v, str) or not v.startswith("CKR_"):
                errs.append("ckr_map[%s] %r is not a CKR_* code" % (k, v))
    return errs


def run_gate():
    if not RECEIPT.exists():
        print("FAIL: %s missing (R-11 probe receipt not recorded)"
              % RECEIPT.relative_to(REPO))
        return 1
    try:
        receipt = json.loads(RECEIPT.read_text())
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as e:
        print("FAIL: cannot parse receipt: %s" % e)
        return 1
    try:
        ledger_rows = ledger_prehash_rows()
    except (json.JSONDecodeError, UnicodeDecodeError, OSError,
            KeyError) as e:
        print("FAIL: cannot read ledger pre-hash rows: %s" % e)
        return 1
    try:
        flipped = flipped_families()
    except (json.JSONDecodeError, UnicodeDecodeError, OSError,
            KeyError) as e:
        print("FAIL: cannot read mechanisms flip state: %s" % e)
        return 1
    want_live = 22 - 11 * len(flipped)
    if len(ledger_rows) != want_live:
        print("FAIL: ledger carries %d pre-hash rows, want %d "
              "(flipped: %s)" % (len(ledger_rows), want_live,
                                 ", ".join(sorted(flipped)) or "none"))
        return 1
    pin = docker_pin()
    if pin is None:
        print("FAIL: cannot parse ARG OPENSSL_VERSION from Dockerfile")
        return 1
    errs = validate(receipt, ledger_rows, pin, flipped)
    for e in errs:
        print("FAIL: " + e)
    if errs:
        return 1
    fams = receipt["families"]
    print("prehash-receipt: ok (OpenSSL %s; ML-DSA encoding-0 %s, "
          "SLH-DSA encoding-0 %s; %d live rows agree; flipped: %s)"
          % (pin, fams["ML-DSA"]["message_encoding_0"],
             fams["SLH-DSA"]["message_encoding_0"], len(ledger_rows),
             ", ".join(sorted(flipped)) or "none"))
    return 0


class _MemFile:
    """An in-memory stand-in for a JSON repo file (self-test fixtures)."""

    def __init__(self, value):
        self.value = value

    def read_text(self):
        return json.dumps(self.value)

    def exists(self):
        return True


def self_test():
    global MECHANISMS
    if not RECEIPT.exists():
        print("FAIL: self-test needs %s (run the R-11 probe first)"
              % RECEIPT.relative_to(REPO))
        return 1
    try:
        base = json.loads(RECEIPT.read_text())
        ledger_rows = ledger_prehash_rows()
        live_flipped = flipped_families()
    except (json.JSONDecodeError, UnicodeDecodeError, OSError,
            KeyError) as e:
        print("FAIL: self-test cannot load fixtures: %s" % e)
        return 1
    pin = docker_pin()
    if pin is None:
        print("FAIL: self-test cannot parse the Dockerfile pin")
        return 1
    bad = 0

    def expect(name, errs):
        nonlocal bad
        if errs:
            print("ok   control %s -> rejected" % name)
        else:
            print("FAIL control %s was accepted" % name)
            bad += 1

    def expect_ok(name, errs):
        nonlocal bad
        if not errs:
            print("ok   control %s -> accepted" % name)
        else:
            print("FAIL control %s was rejected: %s" % (name, errs[0]))
            bad += 1

    # The frozen receipt is self-consistent against the
    # synthesized pre-migration live set (all 22 rows live),
    # and agrees with the ACTUAL live set under migration.
    full22 = dict(base["verdict_per_row"])
    if validate(base, full22, pin):
        print("FAIL: unmodified receipt does not validate pre-migration")
        return 1
    print("ok   baseline validates pre-migration")
    if validate(base, ledger_rows, pin, live_flipped):
        print("FAIL: unmodified receipt does not validate live")
        return 1
    print("ok   baseline validates live")

    def mutate(path, value):
        d = copy.deepcopy(base)
        node = d
        for k in path[:-1]:
            node = node[k]
        if value is None:
            del node[path[-1]]
        else:
            node[path[-1]] = value
        return d

    rid0 = sorted(full22)[0]
    expect("pin-mismatch",
           validate(mutate(["openssl_pin"], "9.9.9"), full22, pin))
    expect("version-line-mismatch",
           validate(mutate(["openssl_version_string"],
                           "OpenSSL 9.9.9 1 Jan 2030"), full22, pin))
    expect("family-dropped",
           validate(mutate(["families"], {"ML-DSA": base["families"]["ML-DSA"]}),
                    full22, pin))
    expect("answer-not-yes-no",
           validate(mutate(["families", "ML-DSA", "message_encoding_0"],
                           "maybe"), full22, pin))
    d = copy.deepcopy(base)
    del d["digest_table"][0]["verdict"]
    expect("digest-entry-without-verdict", validate(d, full22, pin))
    d = copy.deepcopy(base)
    other = "defer-with-trigger" \
        if d["digest_table"][0]["verdict"] == "fix" else "fix"
    d["digest_table"][0]["verdict"] = other
    expect("digest-verdict-disagrees", validate(d, full22, pin))
    d = copy.deepcopy(base)
    del d["verdict_per_row"][rid0]
    expect("row-id-missing", validate(d, full22, pin))
    d = copy.deepcopy(base)
    d["verdict_per_row"]["mech:CKM_HASH_ML_DSA_BOGUS"] = "fix"
    expect("row-id-unknown", validate(d, full22, pin))
    d = copy.deepcopy(base)
    d["verdict_per_row"][rid0] = other \
        if d["verdict_per_row"][rid0] == "fix" else "fix"
    if d["verdict_per_row"][rid0] == full22[rid0]:
        d["verdict_per_row"][rid0] = "defer-with-trigger" \
            if full22[rid0] == "fix" else "fix"
    expect("row-verdict-disagrees-with-ledger",
           validate(d, full22, pin))
    expect("kat-ids-empty", validate(mutate(["kat_ids"], []),
                                     full22, pin))
    expect("kat-id-malformed",
           validate(mutate(["kat_ids"], ["tcId 42"]), full22, pin))
    expect("ckr-accept-not-ckr",
           validate(mutate(["ckr_map", "message_encoding_0_accept"], "OK"),
                    full22, pin))
    expect("schema-wrong", validate(mutate(["schema"], "other/9"),
                                    full22, pin))
    d = copy.deepcopy(base)
    d["families"]["ML-DSA"]["message_encoding_0"] = "no"
    expect("family-no-with-fix-rows", validate(d, full22, pin))
    d = copy.deepcopy(base)
    d["verdict_per_row"][rid0] = "defer-with-trigger"
    for e in d["digest_table"]:
        if e["ledger_row"] == rid0:
            e["verdict"] = "defer-with-trigger"
    ledger2 = dict(full22)
    ledger2[rid0] = "defer-with-trigger"
    expect("family-yes-with-defer-row", validate(d, ledger2, pin))
    d = copy.deepcopy(base)
    d["digest_table"] = d["digest_table"][:1]
    expect("digest-table-partial", validate(d, full22, pin))
    d = copy.deepcopy(base)
    d["digest_table"][1] = copy.deepcopy(d["digest_table"][0])
    expect("digest-row-duplicated", validate(d, full22, pin))
    # Migration controls: one family flipped (ML served, SLH
    # live), both flipped, and the failure directions.
    slh_live = {r: v for r, v in full22.items()
                if row_family(r) == "SLH-DSA"}
    ml_live = {r: v for r, v in full22.items()
               if row_family(r) == "ML-DSA"}
    expect_ok("migrated-ml-flip-validates",
              validate(base, slh_live, pin, frozenset({"ML-DSA"})))
    expect_ok("migrated-both-flipped-validates",
              validate(base, {}, pin, frozenset({"ML-DSA", "SLH-DSA"})))
    expect("migrated-flipped-row-present",
           validate(base, full22, pin, frozenset({"ML-DSA"})))
    slh_short = dict(slh_live)
    del slh_short[sorted(slh_short)[0]]
    expect("migrated-live-row-missing",
           validate(base, slh_short, pin, frozenset({"ML-DSA"})))
    slh_flipped_decision = dict(slh_live)
    slh_flipped_decision[sorted(slh_flipped_decision)[0]] = "defer-with-trigger"
    expect("migrated-live-decision-disagrees",
           validate(base, slh_flipped_decision, pin, frozenset({"ML-DSA"})))
    d = copy.deepcopy(base)
    del d["verdict_per_row"][sorted(ml_live)[0]]
    expect("migrated-proof-shrunk",
           validate(d, slh_live, pin, frozenset({"ML-DSA"})))
    # Substitution controls: the served registry set must EQUAL
    # the frozen receipt IDs per family, not merely count 11
    # tested names by prefix. Swapping one served SLH name for a
    # bogus one (same count, wrong set) must unflip SLH-DSA and
    # fail the gate.
    saved_mech = MECHANISMS
    try:
        mechs = json.loads(saved_mech.read_text())
        swapped = [r for r in mechs["mechanisms"]
                   if r["canonical_name"] == "CKM_HASH_SLH_DSA_SHAKE256"]
        if not swapped:
            print("FAIL control flipped-substituted-name-unflips needs "
                  "the served CKM_HASH_SLH_DSA_SHAKE256 row")
            return 1
        swapped[0]["canonical_name"] = "CKM_HASH_SLH_DSA_BOGUS"
        MECHANISMS = _MemFile(mechs)
        if "SLH-DSA" in flipped_families():
            print("FAIL control flipped-substituted-name-unflips was accepted")
            bad += 1
        else:
            print("ok   control flipped-substituted-name-unflips -> rejected")
        buf = io.StringIO()
        with redirect_stdout(buf):
            gate_rc = run_gate()
        if gate_rc == 0:
            print("FAIL control gate-substituted-name-fails was accepted")
            bad += 1
        else:
            print("ok   control gate-substituted-name-fails -> rejected")
    finally:
        MECHANISMS = saved_mech
    if bad:
        return 1
    print("prehash-receipt self-test: ok")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv[1:]:
        sys.exit(self_test())
    sys.exit(run_gate())
