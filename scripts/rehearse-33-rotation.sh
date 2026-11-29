#!/bin/sh
# scripts/rehearse-33-rotation.sh -- 3.3 header-rotation rehearsal.
#
# Rotates a scratch copy of this tree (under /tmp, never the tree
# itself -- stricter than the spec's "staged behind allowlist") to a
# named synthetic header, pkcs11-3.3-rehearsal.h, and proves the
# header-to-catalog pipeline survives: lock rotation, the
# EXPECTED_SOURCE_ID selection bump, validate-spec, all six
# generate* scripts, and the Pkcs11Version / Snapshot / exports /
# compat extension points. Backward compatibility of the four ABI
# layouts (68/92/92/104; 3.1 reuses the 3.0 struct, so 3 distinct
# structs) plus the snapshot encodings is an explicit asserted
# result, not an assumption.
#
# Rotation recipe rehearsed here (each step runs for real in scratch):
#   1. vendor the new header alone under spec/vendor/
#   2. re-point sources.lock.json (path, sha256, source id, interface)
#   3. bump the selection pins (hdr_parse EXPECTED_SOURCE_ID plus the
#      pkcs11.h filename references in hdr_parse, generate-abi,
#      generate-return-codes, validate-spec)
#   4. migrate preserved source_refs to the new source id (the
#      generators refuse to do this silently: ref drift fails loudly
#      and the drill proves that tripwire fires before migrating)
#   5. re-run the six generators, then validate-spec and check-compat
# A real 3.3 additionally appends one LAYOUTS row, one EXPECTED_COUNTS
# row, one Pkcs11Version constructor, one snapshot tag, one exports
# table instance, one config allowlist entry, and one layout probe;
# the extension-point stage pins every one of those landing sites.
# The source_refs section prefix stays "pkcs11.h:" (stable citation
# form shared by old and new rows); renaming it is an optional
# follow-up, not required for the rotation to hold.
#
# Side effects: one mktemp directory, removed on exit. The tree is
# read-only to this drill; the final stage asserts git status is
# byte-identical to drill start (any drill side effect would show).
#
# Usage (from haskoki/):
#   bash scripts/rehearse-33-rotation.sh   # exit 0 iff every stage holds
set -u

HERE=$(dirname "$0")
PKG="$HERE/.."
cd "$PKG" || exit 1
TREE="$PWD"

REHEARSAL_HDR="pkcs11-3.3-rehearsal.h"
REHEARSAL_ID="S-PD-33"
SENTINEL_NAME="CKM_REHEARSAL_33_SENTINEL"
SENTINEL_VALUE="0x8000BEEF"
SCRATCH=""
BASE_STATUS=""

fail() {
  echo "rehearse-33: FAIL: $1"
  exit 1
}

stage() {
  echo "rehearse-33: stage $1: $2"
}

stage_setup() {
  stage 1 "setup scratch copy under /tmp"
  command -v python3 >/dev/null 2>&1 || fail "python3 missing"
  command -v git >/dev/null 2>&1 || fail "git missing"
  SCRATCH=$(mktemp -d /tmp/rehearse-33.XXXXXX) || fail "mktemp failed"
  trap 'rm -rf "$SCRATCH"' EXIT INT TERM
  (cd "$TREE" && tar cf - --exclude=.git .) \
    | (cd "$SCRATCH" && tar xf -) || fail "tree copy failed"
  [ -f "$SCRATCH/scripts/hdr_parse.py" ] || fail "scratch copy incomplete"
  BASE_STATUS=$(git status --porcelain) || fail "git status failed"
  [ "$SCRATCH" != "$TREE" ] || fail "scratch equals tree"
  case "$SCRATCH" in
    /tmp/*) : ;;
    *) fail "scratch outside /tmp: $SCRATCH" ;;
  esac
  echo "rehearse-33: ok: scratch at $SCRATCH"
}

stage_lock() {
  stage 2 "rotate the lock to the rehearsal header"
  mv "$SCRATCH/spec/vendor/pkcs11.h" "$SCRATCH/spec/vendor/$REHEARSAL_HDR" \
    || fail "header rename failed"
  printf '%s\n%s\n' \
    "/* Rehearsal delta: one synthetic mechanism proving catalog flow-through. */" \
    "#define $SENTINEL_NAME $SENTINEL_VALUE""UL" \
    >> "$SCRATCH/spec/vendor/$REHEARSAL_HDR" || fail "sentinel append failed"
  python3 - "$SCRATCH" "$REHEARSAL_HDR" "$REHEARSAL_ID" <<'PYEOF' || exit 1
import hashlib, json, sys
scratch, hdr, new_id = sys.argv[1], sys.argv[2], sys.argv[3]
lock_path = f"{scratch}/spec/sources.lock.json"
lock = json.loads(open(lock_path).read())
files = lock.get("files", [])
assert len(files) == 1, f"want single lock file, found {len(files)}"
entry = files[0]
assert entry.get("role") == "selected", "lock file lost its selected role"
h = hashlib.sha256()
with open(f"{scratch}/spec/vendor/{hdr}", "rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
entry["source_id"] = new_id
entry["relative_path"] = f"spec/vendor/{hdr}"
entry["sha256"] = h.hexdigest()
entry["interface"] = "3.3"
entry["publication_or_commit"] = (
    "rotation rehearsal: synthetic header derived verbatim from the "
    "pinned pkcs11.h plus one sentinel mechanism")
sources = lock.get("sources", [])
assert len(sources) == 1, "want single lock source"
sources[0]["id"] = new_id
sources[0]["title"] = "Rotation-rehearsal synthetic header (scratch only)"
open(lock_path, "w").write(json.dumps(lock, indent=2) + "\n")
print("rehearse-33: ok: lock re-pointed at", hdr, "as", new_id)
PYEOF
  [ "$(ls "$SCRATCH/spec/vendor")" = "$REHEARSAL_HDR" ] \
    || fail "vendor dir holds more than the rehearsal header"
  grep -q "$SENTINEL_NAME" "$SCRATCH/spec/vendor/$REHEARSAL_HDR" \
    || fail "sentinel missing from rehearsal header"
  echo "rehearse-33: ok: lock rotation staged"
}

stage_parse_points() {
  stage 3 "bump the selection pins and prove the new header parses"
  (cd "$SCRATCH" && sed -i "s/S-PD-32/$REHEARSAL_ID/g; s/pkcs11\.h/$REHEARSAL_HDR/g" \
    scripts/hdr_parse.py scripts/generate-abi.py \
    scripts/generate-return-codes.py scripts/validate-spec.py) \
    || fail "selection-pin patch failed"
  grep -q "EXPECTED_SOURCE_ID = \"$REHEARSAL_ID\"" \
    "$SCRATCH/scripts/hdr_parse.py" || fail "EXPECTED_SOURCE_ID bump missing"
  grep -q "$REHEARSAL_HDR" "$SCRATCH/scripts/hdr_parse.py" \
    || fail "hdr_parse still cites the old filename"
  grep -q "spec/vendor/$REHEARSAL_HDR" "$SCRATCH/scripts/validate-spec.py" \
    || fail "validate-spec still cites the old path"
  grep -q "import hdr_parse" "$SCRATCH/scripts/generate-mechanisms.py" \
    || fail "generate-mechanisms lost its hdr_parse import"
  grep -q "import hdr_parse" "$SCRATCH/scripts/generate-attributes.py" \
    || fail "generate-attributes lost its hdr_parse import"
  TREE_PARSE=$(python3 scripts/hdr_parse.py) || fail "tree hdr_parse failed"
  NEW_PARSE=$(cd "$SCRATCH" && python3 scripts/hdr_parse.py) \
    || fail "scratch hdr_parse failed on the rehearsal header"
  python3 - "$TREE_PARSE" "$NEW_PARSE" <<'PYEOF' || exit 1
import sys
def counts(blob):
    out = {}
    for line in blob.splitlines():
        parts = dict(p.split("=", 1) for p in line.split()[1:])
        out[line.split()[0]] = (int(parts["canonical"]), int(parts["aliases"]))
    return out
tree, new = counts(sys.argv[1]), counts(sys.argv[2])
assert set(tree) == set(new) == {"CKM_", "CKA_", "CKO_", "CKK_"}, (tree, new)
for prefix in ("CKA_", "CKO_", "CKK_"):
    assert tree[prefix] == new[prefix], f"{prefix} moved: {tree[prefix]} -> {new[prefix]}"
old_canon, old_alias = tree["CKM_"]
new_canon, new_alias = new["CKM_"]
assert new_canon == old_canon + 1, f"CKM canonical {old_canon} -> {new_canon}, want +1"
assert new_alias == old_alias, f"CKM aliases {old_alias} -> {new_alias}, want same"
print(f"rehearse-33: ok: CKM canonical {old_canon} -> {new_canon}, rest unchanged")
PYEOF
}

stage_generators() {
  stage 4 "run the six generators against the rehearsal header"
  for gen in generate-mechanisms generate-attributes generate-return-codes \
      generate-abi generate-function-contracts generate_compat; do
    (cd "$SCRATCH" && python3 "scripts/$gen.py" >/tmp/rehearse-33-gen.log 2>&1)
    code=$?
    if [ "$gen" = "generate-mechanisms" ] || [ "$gen" = "generate-attributes" ]; then
      [ $code -ne 0 ] \
        || fail "$gen passed before the source_refs migration (tripwire silent)"
      grep -q "drift" /tmp/rehearse-33-gen.log \
        || fail "$gen pre-migration failure is not the ref-drift tripwire"
      echo "rehearse-33: ok: $gen refuses silent ref drift (tripwire fires)"
    else
      [ $code -eq 0 ] \
        || fail "$gen failed: $(tail -2 /tmp/rehearse-33-gen.log | tr '\n' ' ')"
      echo "rehearse-33: ok: $gen holds"
    fi
  done
  (cd "$SCRATCH" && sed -i "s/S-PD-32/$REHEARSAL_ID/g" \
    spec/mechanisms.json spec/attributes.json) || fail "refs migration failed"
  for gen in generate-mechanisms generate-attributes; do
    (cd "$SCRATCH" && python3 "scripts/$gen.py" >/tmp/rehearse-33-gen.log 2>&1) \
      || fail "$gen failed after migration: $(tail -2 /tmp/rehearse-33-gen.log | tr '\n' ' ')"
    echo "rehearse-33: ok: $gen holds after the reviewed migration"
  done
  rm -f /tmp/rehearse-33-gen.log
}

stage_diff() {
  stage 5 "diff scratch outputs against tree expectations"
  python3 - "$TREE" "$SCRATCH" "$REHEARSAL_ID" "$SENTINEL_NAME" "$REHEARSAL_HDR" <<'PYEOF' || exit 1
import difflib, hashlib, json, sys
tree, scratch, new_id, sentinel, hdr = sys.argv[1:6]
fails = []
def check(rule, cond, detail):
    print(f"rehearse-33: {'ok' if cond else 'DIFF-MISMATCH'}: {rule}: {detail}")
    if not cond:
        fails.append(rule)
def read(base, rel):
    return open(f"{base}/{rel}", encoding="utf-8").read()
def same(rel):
    return read(tree, rel) == read(scratch, rel)
# Catalogs: exactly one added row (the sentinel), shared rows identical
# once the rotated source id is normalized back.
for rel in ("spec/mechanisms.json", "spec/attributes.json"):
    old_doc = json.loads(read(tree, rel))
    new_doc = json.loads(read(scratch, rel))
    key = "mechanisms" if "mechanisms" in old_doc else "attributes"
    old_rows = {m["canonical_name"]: m for m in old_doc[key]}
    new_rows = {m["canonical_name"]: m for m in new_doc[key]}
    added = sorted(set(new_rows) - set(old_rows))
    missing = sorted(set(old_rows) - set(new_rows))
    if key == "mechanisms":
        check(f"{rel}-added", added == [sentinel], f"added={added}")
    else:
        check(f"{rel}-added", added == [], f"added={added}")
    check(f"{rel}-missing", missing == [], f"missing={missing}")
    norm = lambda m: {**m, "source_refs": [
        {**r, "source_id": "S-PD-32"} for r in m.get("source_refs", [])]}
    drift = sorted(n for n in old_rows if n in new_rows
                   and norm(old_rows[n]) != norm(new_rows[n]))
    check(f"{rel}-shared", drift == [], f"drifted={drift[:3]}")
    cites = set()
    for m in new_doc[key]:
        for r in m.get("source_refs", []):
            cites.add(r.get("source_id"))
    check(f"{rel}-cites", cites == {new_id}, f"source_ids={sorted(cites)}")
# Attribute side blocks (classes, key types) carry no CKM delta: same
# shape checks as above, expecting zero added rows.
attr_old = json.loads(read(tree, "spec/attributes.json"))
attr_new = json.loads(read(scratch, "spec/attributes.json"))
for block in ("classes", "key_types"):
    old_rows = {m["canonical_name"]: m for m in attr_old[block]}
    new_rows = {m["canonical_name"]: m for m in attr_new[block]}
    check(f"attributes-{block}",
          sorted(new_rows) == sorted(old_rows)
          and all(norm(old_rows[n]) == norm(new_rows[n]) for n in old_rows),
          f"rows={len(new_rows)}")
# Registry Generated.hs: added lines all cite the sentinel, none removed.
old_hs = read(tree, "core/Haskoki/Registry/Generated.hs").splitlines()
new_hs = read(scratch, "core/Haskoki/Registry/Generated.hs").splitlines()
delta = [l for l in difflib.unified_diff(old_hs, new_hs, lineterm="")
         if l[:1] in "+-"]
gone = [l for l in delta if l.startswith("-") and not l.startswith("---")]
fresh = [l for l in delta if l.startswith("+") and not l.startswith("+++")]
check("Registry.Generated.hs-removed", gone == [], f"removed={gone[:2]}")
stem = "REHEARSAL_33_SENTINEL"
check("Registry.Generated.hs-added",
      len(fresh) > 0 and all(stem in l for l in fresh),
      f"added={len(fresh)} lines, all cite the sentinel stem")
# Return-code includes cite the rotated header path (comment plus
# include line) and nothing else: normalize the filename, then compare.
for rel in ("cbits/rv_served.inc", "cbits/rv_values.inc"):
    normed = read(scratch, rel).replace(hdr, "pkcs11.h")
    check(f"{rel}-pathonly", normed == read(tree, rel),
          "differs only in the header-path citation")
# Everything else the generators emit is byte-identical.
for rel in ("cbits/mech_catalog.inc",
            "core/Haskoki/Attribute/Generated.hs",
            "core/Haskoki/ReturnCode/Generated.hs",
            "spec/abi-reconciliation.json",
            "cbits/abi_generated.h",
            "cbits/abi_stubs.inc",
            "spec/function-contracts.json",
            "docs/compatibility.md"):
    check(f"{rel}-identical", same(rel), "byte-identical")
# ABI inventory: same four layouts, same orders, rotated provenance.
old_inv = json.loads(read(tree, "spec/abi-inventory.json"))
new_inv = json.loads(read(scratch, "spec/abi-inventory.json"))
want_counts = {"2.40": 68, "3.0": 92, "3.1": 92, "3.2": 104}
check("inventory-ifaces", sorted(new_inv["interfaces"]) == sorted(want_counts),
      f"ifaces={sorted(new_inv['interfaces'])}")
for iface, want in want_counts.items():
    old_names = [f["name"] for f in old_inv["interfaces"][iface]["functions"]]
    new_names = [f["name"] for f in new_inv["interfaces"][iface]["functions"]]
    check(f"inventory-{iface}",
          new_names == old_names and len(new_names) == want,
          f"count={len(new_names)}, order same={new_names == old_names}")
lock_sha = hashlib.sha256(
    read(scratch, "spec/sources.lock.json").encode()).hexdigest()
check("inventory-locksha", new_inv.get("sources_lock_sha256") == lock_sha,
      "inventory cites the rotated lock")
sfs = {f["source_file"]
       for d in new_inv["interfaces"].values() for f in d["functions"]}
check("inventory-sourcefile", sfs == {f"spec/vendor/{hdr}"},
      f"source_file={sorted(sfs)}")
if fails:
    print(f"rehearse-33: FAIL: {len(fails)} diff mismatches: "
          f"{', '.join(fails)}")
    sys.exit(1)
print("rehearse-33: ok: all scratch outputs match expectations")
PYEOF
}

stage_validate() {
  stage 6 "run validate-spec and check-compat in scratch"
  (cd "$SCRATCH" && python3 scripts/validate-spec.py) \
    || fail "scratch validate-spec failed"
  echo "rehearse-33: ok: scratch validate-spec holds"
  (cd "$SCRATCH" && python3 scripts/check-compat.py) \
    || fail "scratch check-compat failed"
  echo "rehearse-33: ok: scratch check-compat holds"
}

stage_extension_points() {
  stage 7 "pin the 3.3 landing sites (tree read-only)"
  python3 - "$TREE" <<'PYEOF' || exit 1
import re, sys
tree = sys.argv[1]
fails = []
def check(rule, cond, detail):
    print(f"rehearse-33: {'ok' if cond else 'EXTENSION-MISMATCH'}: {rule}: {detail}")
    if not cond:
        fails.append(rule)
def read(rel):
    return open(f"{tree}/{rel}", encoding="utf-8").read()
# LAYOUTS: 4 entries, 3 distinct structs, pinned counts.
abi = read("scripts/generate-abi.py")
layouts = dict(re.findall(r'"(2\.40|3\.[012])":\s*"(CK_FUNCTION_LIST[_0-9]*)"',
                          abi.split("LAYOUTS = {", 1)[1].split("}", 1)[0]))
check("layouts-entries", sorted(layouts) == ["2.40", "3.0", "3.1", "3.2"],
      f"entries={sorted(layouts)}")
check("layouts-structs", sorted(set(layouts.values())) ==
      ["CK_FUNCTION_LIST", "CK_FUNCTION_LIST_3_0", "CK_FUNCTION_LIST_3_2"],
      f"distinct={sorted(set(layouts.values()))}")
m = re.search(r"EXPECTED_COUNTS = (\{[^}]*\})", abi)
pinned = dict(re.findall(r'"(2\.40|3\.[012])":\s*(\d+)',
                         m.group(1))) if m else {}
check("layouts-counts", {k: int(v) for k, v in pinned.items()} ==
      {"2.40": 68, "3.0": 92, "3.1": 92, "3.2": 104},
      f"counts={m.group(1) if m else '?'}")
# Pkcs11Version: 4 constructors; Snapshot tags 0-3 enforced both ways.
types = read("core/Haskoki/Types.hs")
ctors = re.findall(r"Pkcs11_(2_40|3_[012])", types)
check("version-ctors", sorted(set(ctors)) == ["2_40", "3_0", "3_1", "3_2"],
      f"ctors={sorted(set(ctors))}")
snap = read("core/Haskoki/Snapshot.hs")
check("snapshot-encode",
      all(f"Pkcs11_{v} -> {t}" in snap
          for v, t in (("2_40", 0), ("3_0", 1), ("3_1", 2), ("3_2", 3))),
      "encodeProfile tags 0-3")
check("snapshot-decode",
      all(f"{t} -> pure Pkcs11_{v}" in snap
          for v, t in (("2_40", 0), ("3_0", 1), ("3_1", 2), ("3_2", 3)))
      and "profile tag out of range" in snap,
      "getProfile tags 0-3 plus loud reject")
check("snapshot-enforced", "RestoreProfileMismatch" in snap
      and "bodyProfile /= profile" in snap,
      "restore refuses profile mismatch")
# Registry + config + native + probes.
builders = read("core/Haskoki/Registry/TableBuilders.hs")
check("registry-baselines", "allBaselines = [Pkcs11_2_40, Pkcs11_3_0, "
      "Pkcs11_3_1, Pkcs11_3_2]" in builders, "allBaselines lists 4")
config = read("src/Haskoki/Runtime/Config.hs")
check("config-ifaces", 'supportedInterfaces = ["2.40", "3.0", "3.1", "3.2"]'
      in config, "supportedInterfaces lists 4")
exports = read("cbits/exports.c")
check("exports-table", "C_GetInterface" in exports, "C_GetInterface present")
compat = read("docs/compatibility.md")
check("compat-doc", all(f"| {i} |" in compat
                        for i in ("2.40", "3.0", "3.1", "3.2")),
      "matrix covers 4 interfaces")
import os
check("layout-probes", all(os.path.isfile(
      f"{tree}/tests/c/layout_{p}.c") for p in ("240", "300", "310", "320")),
      "layout_240/300/310/320.c present")
if fails:
    print(f"rehearse-33: FAIL: {len(fails)} extension mismatches: "
          f"{', '.join(fails)}")
    sys.exit(1)
print("rehearse-33: ok: every 3.3 landing site pinned")
PYEOF
}

stage_backcompat() {
  stage 8 "assert backward compatibility as an explicit result"
  python3 - "$TREE" "$SCRATCH" <<'PYEOF' || exit 1
import json, sys
tree, scratch = sys.argv[1], sys.argv[2]
fails = []
def check(rule, cond, detail):
    print(f"rehearse-33: {'ok' if cond else 'BACKCOMPAT-MISMATCH'}: {rule}: {detail}")
    if not cond:
        fails.append(rule)
old_inv = json.load(open(f"{tree}/spec/abi-inventory.json"))
new_inv = json.load(open(f"{scratch}/spec/abi-inventory.json"))
for iface, want in (("2.40", 68), ("3.0", 92), ("3.1", 92), ("3.2", 104)):
    old_names = [f["name"] for f in old_inv["interfaces"][iface]["functions"]]
    new_names = [f["name"] for f in new_inv["interfaces"][iface]["functions"]]
    check(f"layout-{iface}", len(new_names) == want and new_names == old_names,
          f"count={len(new_names)}, order preserved={new_names == old_names}")
for rel in ("core/Haskoki/Snapshot.hs", "core/Haskoki/Types.hs"):
    same = (open(f"{tree}/{rel}", "rb").read()
            == open(f"{scratch}/{rel}", "rb").read())
    check(f"{rel}-stable", same, "snapshot/version code untouched")
if fails:
    print(f"rehearse-33: FAIL: backward compatibility broken: "
          f"{', '.join(fails)}")
    sys.exit(1)
print("rehearse-33: ok: four layouts plus snapshot encodings preserved")
PYEOF
}

stage_clean() {
  stage 9 "prove the drill changed nothing and drop scratch"
  END_STATUS=$(git status --porcelain) || fail "git status failed"
  [ "$END_STATUS" = "$BASE_STATUS" ] \
    || fail "git status moved during the drill (side effect)"
  rm -rf "$SCRATCH"
  trap - EXIT INT TERM
  echo "rehearse-33: ok: tree unchanged since drill start, scratch removed"
}

main() {
  stage_setup
  stage_lock
  stage_parse_points
  stage_generators
  stage_diff
  stage_validate
  stage_extension_points
  stage_backcompat
  stage_clean
  echo "rehearse-33: PASS: rotation rehearsal holds end to end"
}

main "$@"