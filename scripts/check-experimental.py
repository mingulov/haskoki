#!/usr/bin/env python3
"""Experimental (proposed 3.3) inventory gate: schema plus separation.

Verifies spec/experimental.json, the distinct inventory of prospective
PKCS#11 3.3 mechanisms, key types, attributes, parameter sets and
structures, against the frozen OASIS working pin recorded in
spec/sources.lock.json:

  * every entry carries raw name, number, aliases, declaration,
    chapter, operation, backend availability and disposition/reason;
  * mechanism numbers are unique and, within the CKM namespace,
    disjoint from the pinned 3.2 header values and from the stable
    catalog, except the already-served stable-number extension
    0x403c (asserted explicitly, never silently);
  * key-type / attribute numbers are disjoint from the pinned header
    same-namespace values, except the documented CKA_HSS renaming
    (same value, new spelling, asserted explicitly);
  * enabled entries additionally carry their reconciled contract,
    key types, parameter codec, test evidence and mechanism info;
  * the lock cites the frozen pin (full SHA in the source URL);
  * no experimental name leaks into the stable-name guarantee
    (docs/stable-names.md) or the stable generated inventory;
  * the generated Haskell module carries exactly the enabled rows,
    and re-running the generator changes zero bytes.

Usage: python3 scripts/check-experimental.py   (from haskoki/)
"""

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hdr_parse  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
SPEC = REPO / "spec"
EXP_PATH = SPEC / "experimental.json"
MECH_PATH = SPEC / "mechanisms.json"
LOCK_PATH = SPEC / "sources.lock.json"
STABLE_NAMES = REPO / "docs" / "stable-names.md"
HS_PATH = REPO / "core" / "Haskoki" / "Registry" / "Generated.hs"

# The served stable-number extension: outside the published header,
# inside the stable catalog by number. The only CKM id the
# experimental inventory may share with mechanisms.json.
STABLE_EXTENSION_ID = "0x0000403c"
STABLE_EXTENSION_NAME = "CKM_ML_DSA_EXTERNAL_MU"

# The stateful-attribute renaming: the working header respells the
# 3.2 CKA_HSS_KEYS_REMAINING as CKA_KEYS_REMAINING at the same value.
# The only CKA id the experimental inventory may share with the header.
RENAMED_ATTRIBUTE_ID = "0x0000061c"
RENAMED_ATTRIBUTE_OLD = "CKA_HSS_KEYS_REMAINING"
RENAMED_ATTRIBUTE_NEW = "CKA_KEYS_REMAINING"

MECH_DISPOSITIONS = {"enabled", "documented-only", "served-stable-extension"}
ENTRY_DISPOSITIONS = {"enabled", "documented-only"}
CHANGE_DISPOSITIONS = {"implemented", "preserved-behavior", "isolated",
                       "documented-only", "not-applicable"}

RX_ID = re.compile(r"^0x[0-9a-f]{8}$")
RX_CKX = re.compile(r"^CK[AMOKP]_[A-Z0-9_]+$")
RX_STRUCT = re.compile(r"^CK_[A-Z0-9_]+$")

failures = []


def fail(msg):
    failures.append(msg)


def load_json(path, what):
    try:
        return json.loads(path.read_text())
    except Exception as e:  # noqa: BLE001 - reported, not hidden
        fail(f"cannot parse {path.relative_to(REPO)} ({what}): {e}")
        return None


def main():
    exp = load_json(EXP_PATH, "experimental inventory")
    mechs_doc = load_json(MECH_PATH, "stable catalog")
    lock = load_json(LOCK_PATH, "source lock")
    if exp is None or mechs_doc is None or lock is None:
        print("experimental: INVALID", file=sys.stderr)
        for f in failures:
            print(f"  {f}", file=sys.stderr)
        return 1

    if exp.get("schema_version") != 1:
        fail("schema_version must be 1")
    if exp.get("status") != "reviewed-source-of-truth":
        fail("status must be reviewed-source-of-truth")
    pin = exp.get("pin", {})
    for field in ("repo", "commit", "date", "paths"):
        if not pin.get(field):
            fail(f"pin.{field} missing or empty")
    commit = pin.get("commit", "")
    if commit and not re.fullmatch(r"[0-9a-f]{40}", commit):
        fail(f"pin.commit is not a full SHA: {commit!r}")

    # The lock cites the frozen pin (full SHA in the source URL).
    sources = {s.get("id"): s for s in lock.get("sources", [])}
    working = sources.get("S-TC-33-WORKING")
    if working is None:
        fail("sources.lock.json has no S-TC-33-WORKING source")
    elif commit and commit not in working.get("url", ""):
        fail("S-TC-33-WORKING url does not cite the frozen pin")

    _tables, provenance = hdr_parse.catalog_tables()
    header_ckm_ids = {i["value"] for n, i in provenance.items()
                      if n.startswith("CKM_")
                      and n not in hdr_parse.STABLE_EXTENSION_MECHANISMS}
    header_cka_ids = {i["value"] for n, i in provenance.items() if n.startswith("CKA_")}
    header_ckk_ids = {i["value"] for n, i in provenance.items() if n.startswith("CKK_")}

    stable_mechs = mechs_doc.get("mechanisms", [])
    stable_ids = {m.get("numeric_id") for m in stable_mechs}

    # --- mechanisms ---
    seen_ids = set()
    for i, m in enumerate(exp.get("mechanisms", [])):
        tag = m.get("raw_name", f"#{i}")
        for field in ("raw_name", "aliases", "declaration", "chapter",
                      "operations", "backend", "disposition", "reason"):
            if field not in m:
                fail(f"{tag}: missing field {field!r}")
        if not RX_CKX.match(tag):
            fail(f"{tag}: bad raw_name")
        disp = m.get("disposition")
        if disp not in MECH_DISPOSITIONS:
            fail(f"{tag}: bad disposition {disp!r}")
        nid = m.get("numeric_id")
        if nid is None:
            # Only an unallocated name may lack a number, and the
            # reason must say so.
            if disp != "documented-only" or "no allocation" not in m.get("reason", ""):
                fail(f"{tag}: null numeric_id needs documented-only "
                     f"plus a no-allocation reason")
            continue
        if not isinstance(nid, str) or not RX_ID.match(nid):
            fail(f"{tag}: bad numeric_id {nid!r}")
            continue
        if nid in seen_ids:
            fail(f"{tag}: duplicate numeric_id {nid}")
        seen_ids.add(nid)
        val = int(nid, 16)
        if tag == STABLE_EXTENSION_NAME:
            if nid != STABLE_EXTENSION_ID or disp != "served-stable-extension":
                fail(f"{tag}: the stable extension keeps {STABLE_EXTENSION_ID} "
                     f"with served-stable-extension")
            if nid not in stable_ids:
                fail(f"{tag}: {nid} missing from the stable catalog")
        else:
            if disp == "served-stable-extension":
                fail(f"{tag}: only {STABLE_EXTENSION_NAME} is served-stable-extension")
            if val in header_ckm_ids:
                fail(f"{tag}: {nid} collides with a pinned-header CKM value")
            if nid in stable_ids:
                fail(f"{tag}: {nid} leaks into the stable catalog")
        if not m.get("reason", "").strip():
            fail(f"{tag}: empty reason")
        if disp == "enabled":
            for field in ("contract", "key_types", "param_codec", "evidence",
                          "mechanism_info"):
                if not m.get(field):
                    fail(f"{tag}: enabled entry lacks {field!r}")
            for t in m.get("evidence", []):
                if not t.get("artifact") or not t.get("case_id"):
                    fail(f"{tag}: evidence entry lacks artifact/case_id")
            mi = m.get("mechanism_info", {})
            flags = mi.get("flags", [])
            if (not flags or not all(isinstance(f, str) and f.startswith("CKF_")
                                     for f in flags)):
                fail(f"{tag}: enabled entry lacks CKF_ mechanism_info.flags")
            # Bytes rows state exact bounds; mechanism-specific rows
            # (the stable IKE/HKDF derive convention: no statable
            # base-key range) carry exactly 0/0, never inventing one.
            unit = mi.get("key_size_unit")
            if unit == "bytes":
                for bound in ("min_key_size", "max_key_size"):
                    if not isinstance(mi.get(bound), int):
                        fail(f"{tag}: enabled mechanism_info.{bound} must be an int")
            elif unit == "mechanism-specific":
                for bound in ("min_key_size", "max_key_size"):
                    if mi.get(bound) != 0:
                        fail(f"{tag}: mechanism-specific {bound} must be 0")
            else:
                fail(f"{tag}: enabled key_size_unit must be bytes or "
                     f"mechanism-specific")

    # --- key types / attributes / parameter sets / structures ---
    for section, prefix, header_ids, allow_rename in (
            ("key_types", "CKK_", header_ckk_ids, None),
            ("attributes", "CKA_", header_cka_ids, RENAMED_ATTRIBUTE_ID),
            ("parameter_sets", "CKP_", set(), None)):
        seen = set()
        for i, e in enumerate(exp.get(section, [])):
            tag = e.get("raw_name", f"{section}#{i}")
            for field in ("raw_name", "numeric_id", "declaration",
                          "disposition", "reason"):
                if field not in e:
                    fail(f"{tag}: missing field {field!r}")
            if not tag.startswith(prefix):
                fail(f"{tag}: {section} entry without the {prefix} prefix")
            if e.get("disposition") not in ENTRY_DISPOSITIONS:
                fail(f"{tag}: bad disposition {e.get('disposition')!r}")
            nid = e.get("numeric_id")
            if not isinstance(nid, str) or not RX_ID.match(nid):
                fail(f"{tag}: bad numeric_id {nid!r}")
                continue
            # Parameter-set numbers live in per-family namespaces
            # (comp-sig 1..18, comp-kem 1..12, frodokem 1..6 reuse
            # the same values); uniqueness is per namespace there.
            ns = e.get("namespace", "") if section == "parameter_sets" else ""
            if section == "parameter_sets" and not ns:
                fail(f"{tag}: parameter set without a namespace")
            if (ns, nid) in seen:
                fail(f"{tag}: duplicate numeric_id {nid} in {section}/{ns}")
            seen.add((ns, nid))
            if allow_rename is not None and nid == allow_rename:
                if tag != RENAMED_ATTRIBUTE_NEW:
                    fail(f"{tag}: only {RENAMED_ATTRIBUTE_NEW} may reuse {nid}")
                if RENAMED_ATTRIBUTE_OLD not in e.get("reason", ""):
                    fail(f"{tag}: renaming reason must name {RENAMED_ATTRIBUTE_OLD}")
            elif int(nid, 16) in header_ids:
                fail(f"{tag}: {nid} collides with a pinned-header {prefix} value")
            if not e.get("reason", "").strip():
                fail(f"{tag}: empty reason")
    if not isinstance(exp.get("flags"), list):
        fail("flags must be a list (empty when the pin defines no new flag values)")
    for i, e in enumerate(exp.get("structures", [])):
        tag = e.get("raw_name", f"structures#{i}")
        for field in ("raw_name", "declaration", "disposition", "reason"):
            if field not in e:
                fail(f"{tag}: missing field {field!r}")
        if not RX_STRUCT.match(tag):
            fail(f"{tag}: bad structure name")
        if e.get("disposition") not in ENTRY_DISPOSITIONS:
            fail(f"{tag}: bad disposition {e.get('disposition')!r}")
        if not e.get("reason", "").strip():
            fail(f"{tag}: empty reason")

    # --- draft changes ---
    for i, c in enumerate(exp.get("draft_changes", [])):
        tag = c.get("id", f"draft_changes#{i}")
        for field in ("id", "title", "chapter", "disposition", "reason"):
            if field not in c:
                fail(f"{tag}: missing field {field!r}")
        if c.get("disposition") not in CHANGE_DISPOSITIONS:
            fail(f"{tag}: bad disposition {c.get('disposition')!r}")
        if not c.get("reason", "").strip():
            fail(f"{tag}: empty reason")

    # --- separation: no leak into stable names or stable inventory ---
    exp_names = ([m.get("raw_name", "") for m in exp.get("mechanisms", [])]
                 + [e.get("raw_name", "") for e in exp.get("key_types", [])]
                 + [e.get("raw_name", "") for e in exp.get("attributes", [])]
                 + [e.get("raw_name", "") for e in exp.get("parameter_sets", [])]
                 + [e.get("raw_name", "") for e in exp.get("structures", [])])
    exp_names = [n for n in exp_names if n and n != STABLE_EXTENSION_NAME]
    if STABLE_NAMES.exists():
        stable_text = STABLE_NAMES.read_text()
        for n in exp_names:
            if n in stable_text:
                fail(f"{n}: experimental name leaks into docs/stable-names.md")
    if HS_PATH.exists():
        hs = HS_PATH.read_text()
        for n in exp_names:
            if f'"{n}"' in hs:
                fail(f"{n}: experimental name leaks into Registry/Generated.hs")

    # --- generated closure: the Haskell module carries the enabled rows ---
    exp_hs = REPO / "core" / "Haskoki" / "Registry" / "Experimental" / "Generated.hs"
    want_mechs = sorted(
        (m["numeric_id"], m["raw_name"], sorted(m.get("aliases", [])))
        for m in exp.get("mechanisms", [])
        if m.get("disposition") == "enabled" and m.get("numeric_id"))
    want_keys = sorted(
        (e["numeric_id"], e["raw_name"]) for e in exp.get("key_types", [])
        if e.get("disposition") == "enabled")
    if not exp_hs.exists():
        fail(f"missing {exp_hs.relative_to(REPO)} "
             f"(run scripts/generate-experimental.py)")
    else:
        hs = exp_hs.read_text()
        rows = re.findall(r'\(0x([0-9a-f]+),\s*"((?:CKM_[A-Z0-9_]+))",\s*\[(.*?)\]\)', hs)
        hs_mechs = sorted(
            (f"0x{int(v, 16):08x}", c,
             sorted(re.findall(r'"(CKM_[A-Z0-9_]+)"', a)))
            for v, c, a in rows)
        if hs_mechs != want_mechs:
            fail(f"Experimental/Generated.hs mechanisms {hs_mechs} != "
                 f"enabled rows {want_mechs}")
        krows = re.findall(r'\(0x([0-9a-f]+),\s*"(CKK_[A-Z0-9_]+)"\)', hs)
        hs_keys = sorted((f"0x{int(v, 16):08x}", c) for v, c in krows)
        if hs_keys != want_keys:
            fail(f"Experimental/Generated.hs key types {hs_keys} != "
                 f"enabled rows {want_keys}")
        frows = re.findall(
            r"^  [\[, ] \(0x([0-9a-f]+), 0x([0-9a-f]+)\)$", hs, re.M)
        hs_flags = sorted((f"0x{int(v, 16):08x}", int(w, 16))
                            for v, w in frows)
        bits = hdr_parse.ckf_bits()
        def flag_word(m):
            word = 0
            for f in m["mechanism_info"]["flags"]:
                word |= bits[f]
            return word
        want_flags = sorted(
            (m["numeric_id"], flag_word(m))
            for m in exp.get("mechanisms", [])
            if m.get("disposition") == "enabled" and m.get("numeric_id"))
        if hs_flags != want_flags:
            fail(f"Experimental/Generated.hs flags {hs_flags} != "
                 f"enabled rows {want_flags}")

    # --- attribute closure: the experimental attribute module
    # carries the enabled attribute rows ---
    want_attrs = sorted(
        (e["numeric_id"], e["raw_name"]) for e in exp.get("attributes", [])
        if e.get("disposition") == "enabled")
    exp_attr = (REPO / "core" / "Haskoki" / "Attribute" / "Experimental"
                / "Generated.hs")
    if not exp_attr.exists():
        fail(f"missing {exp_attr.relative_to(REPO)} "
             f"(run scripts/generate-experimental.py)")
    else:
        ahs = exp_attr.read_text()
        arows = re.findall(r'\(0x([0-9a-f]+),\s*"(CKA_[A-Z0-9_]+)"\)', ahs)
        hs_attrs = sorted((f"0x{int(v, 16):08x}", c) for v, c in arows)
        if hs_attrs != want_attrs:
            fail(f"Attribute/Experimental/Generated.hs {hs_attrs} != "
                 f"enabled rows {want_attrs}")

    # --- C catalog closure: the experimental .inc carries the
    # enabled rows (id, key bounds, flags), nothing else ---
    exp_inc = REPO / "cbits" / "mech_catalog_experimental.inc"
    # The catalog reports the recorded bytes directly (the pinned
    # chapters state ulMin/MaxKeySize in bytes), except the
    # mechanism-specific rows, which carry 0/0 through.
    def inc_bounds(m):
        mi = m["mechanism_info"]
        if mi.get("key_size_unit") == "mechanism-specific":
            return (0, 0)
        return (mi["min_key_size"], mi["max_key_size"])
    want_inc = sorted(
        (m["numeric_id"], inc_bounds(m)[0], inc_bounds(m)[1],
         tuple(m["mechanism_info"]["flags"]), m["raw_name"])
        for m in exp.get("mechanisms", [])
        if m.get("disposition") == "enabled" and m.get("numeric_id"))
    if not exp_inc.exists():
        fail(f"missing {exp_inc.relative_to(REPO)} "
             f"(run scripts/generate-experimental.py)")
    else:
        text = exp_inc.read_text()
        rows = re.findall(
            r"\{ 0x([0-9a-f]{8})UL, (\d+)UL, (\d+)UL, "
            r"\(unsigned long\)\(([A-Z0-9_ |]+)\) \}, /\* (CKM_[A-Z0-9_]+) \*/",
            text)
        hs_inc = sorted(
            (f"0x{int(v, 16):08x}", int(lo), int(hi),
             tuple(f.strip() for f in flags.split("|")), c)
            for v, lo, hi, flags, c in rows)
        if hs_inc != want_inc:
            fail(f"mech_catalog_experimental.inc rows {hs_inc} != "
                 f"enabled rows {want_inc}")

    # --- idempotency: re-running the generator changes zero bytes ---
    if not failures:
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp)
            for d in ("scripts", "spec", "core", "cbits"):
                shutil.copytree(REPO / d, copy / d)
            r = subprocess.run([sys.executable, "scripts/generate-experimental.py"],
                               cwd=copy, capture_output=True, text=True)
            if r.returncode != 0:
                fail(f"idempotency re-run failed: {r.stderr.strip()[:200]}")
            else:
                for target in (exp_hs, exp_inc):
                    rel = target.relative_to(REPO)
                    if (copy / rel).read_bytes() != target.read_bytes():
                        fail(f"idempotency: {rel} changed on re-run")

    if failures:
        print("experimental: INVALID", file=sys.stderr)
        for f in failures:
            print(f"  {f}", file=sys.stderr)
        return 1
    n_mech = len(exp.get("mechanisms", []))
    n_en = sum(1 for m in exp.get("mechanisms", []) if m.get("disposition") == "enabled")
    print(f"experimental: OK ({n_mech} mechanisms, {n_en} enabled, pin {commit[:12]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
