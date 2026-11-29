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
# result, not an assumption: stage 8 stages a minimal 3.3 delta in
# scratch (enum variant, snapshot tag 4, layout entry, exports row,
# compat regen) and asserts the old goldens unchanged plus the new
# 3.3 artifacts present and well-formed. The new-artifact checks
# must fail on the undeltaed tree, proving the delta load-bearing.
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
  stage 8 "stage the 3.3 delta in scratch, assert backcompat + new artifacts"
  python3 - "$SCRATCH" <<'PYEOF' || exit 1
import sys
scratch = sys.argv[1]
def stage(rel, old, new):
    p = f"{scratch}/{rel}"
    text = open(p, encoding="utf-8").read()
    if text.count(old) != 1:
        print(f"rehearse-33: FAIL: delta anchor not unique in {rel}: "
              f"{old[:60]!r}")
        sys.exit(1)
    open(p, "w", encoding="utf-8").write(text.replace(old, new))
    print(f"rehearse-33: ok: delta staged in {rel}")
# Synthetic enum variant.
stage("core/Haskoki/Types.hs",
      "  | Pkcs11_3_2\n  deriving",
      "  | Pkcs11_3_2\n  | Pkcs11_3_3\n  deriving")
# Snapshot tag 4, both directions.
stage("core/Haskoki/Snapshot.hs",
      "  Pkcs11_3_2 -> 3\n",
      "  Pkcs11_3_2 -> 3\n  Pkcs11_3_3 -> 4\n")
stage("core/Haskoki/Snapshot.hs",
      "    3 -> pure Pkcs11_3_2\n",
      "    3 -> pure Pkcs11_3_2\n    4 -> pure Pkcs11_3_3\n")
# Layout entry (3.3 reuses the 3.2 struct: no new struct exists in
# the synthetic header, the same way 3.1 reuses the 3.0 layout).
stage("scripts/generate-abi.py",
      '    "3.2": "CK_FUNCTION_LIST_3_2",\n}',
      '    "3.2": "CK_FUNCTION_LIST_3_2",\n'
      '    "3.3": "CK_FUNCTION_LIST_3_2",  # rehearsal: 3.3 reuses the '
      '3.2 layout (no new struct in the synthetic header)\n}')
stage("scripts/generate-abi.py",
      'EXPECTED_COUNTS = {"2.40": 68, "3.0": 92, "3.1": 92, "3.2": 104}',
      'EXPECTED_COUNTS = {"2.40": 68, "3.0": 92, "3.1": 92, "3.2": 104, '
      '"3.3": 104}')
# Exports row: table instance, fill, discovery row.
stage("cbits/exports.c",
      "static CK_FUNCTION_LIST_3_2 g_list_32;\n",
      "static CK_FUNCTION_LIST_3_2 g_list_32;\n"
      "static CK_FUNCTION_LIST_3_2 g_list_33; "
      "/* rehearsal: 3.3 reuses the 3.2 layout, version {3,3} */\n")
stage("cbits/exports.c",
      "  HASKOKI_FILL_300_NEW(&g_list_32);\n  HASKOKI_FILL_320_NEW(&g_list_32);\n",
      "  HASKOKI_FILL_300_NEW(&g_list_32);\n  HASKOKI_FILL_320_NEW(&g_list_32);\n"
      "  /* Rehearsal 3.3 fill: same shape as 3.2; the generated 3.3\n"
      "   * version defines ride the real rotation, so literals stand in. */\n"
      "  g_list_33.version.major = 3;\n"
      "  g_list_33.version.minor = 3;\n"
      "  i = 0;\n"
      "#define M(name) g_list_33.name = (CK_##name)legacy[i++];\n"
      "  HASKOKI_FOREACH_240(M)\n"
      "#undef M\n"
      "  HASKOKI_FILL_300_NEW(&g_list_33);\n"
      "  HASKOKI_FILL_320_NEW(&g_list_33);\n")
# Discovery rows, newest first: 3.3 lands at slot 0 (which answers
# the NULL-version lookup, per C_GetInterface) and the older rows
# shift down, as a real rotation would.
stage("cbits/exports.c",
      "  g_ifaces[0].pInterfaceName = "
      "(CK_UTF8CHAR_PTR)HASKOKI_ABI_INTERFACE_NAME;\n"
      "  g_ifaces[0].pFunctionList = &g_list_32;\n"
      "  g_ifaces[0].flags = 0; /* fork-safe NOT claimed (03 section 6) */\n"
      "  g_ifaces[1].pInterfaceName = "
      "(CK_UTF8CHAR_PTR)HASKOKI_ABI_INTERFACE_NAME;\n"
      "  g_ifaces[1].pFunctionList = &g_list_31;\n"
      "  g_ifaces[1].flags = 0;\n"
      "  g_ifaces[2].pInterfaceName = "
      "(CK_UTF8CHAR_PTR)HASKOKI_ABI_INTERFACE_NAME;\n"
      "  g_ifaces[2].pFunctionList = &g_list_30;\n"
      "  g_ifaces[2].flags = 0;\n",
      "  /* Rehearsal 3.3 discovery: newest first, older rows shifted\n"
      "   * down (the generated interface count moves to 4 with the\n"
      "   * header regen in a real rotation). */\n"
      "  g_ifaces[0].pInterfaceName = "
      "(CK_UTF8CHAR_PTR)HASKOKI_ABI_INTERFACE_NAME;\n"
      "  g_ifaces[0].pFunctionList = &g_list_33;\n"
      "  g_ifaces[0].flags = 0; /* fork-safe NOT claimed (03 section 6) */\n"
      "  g_ifaces[1].pInterfaceName = "
      "(CK_UTF8CHAR_PTR)HASKOKI_ABI_INTERFACE_NAME;\n"
      "  g_ifaces[1].pFunctionList = &g_list_32;\n"
      "  g_ifaces[1].flags = 0;\n"
      "  g_ifaces[2].pInterfaceName = "
      "(CK_UTF8CHAR_PTR)HASKOKI_ABI_INTERFACE_NAME;\n"
      "  g_ifaces[2].pFunctionList = &g_list_31;\n"
      "  g_ifaces[2].flags = 0;\n"
      "  g_ifaces[3].pInterfaceName = "
      "(CK_UTF8CHAR_PTR)HASKOKI_ABI_INTERFACE_NAME;\n"
      "  g_ifaces[3].pFunctionList = &g_list_30;\n"
      "  g_ifaces[3].flags = 0;\n")
# Config allowlist entry (the compat regen reads this).
stage("src/Haskoki/Runtime/Config.hs",
      'supportedInterfaces = ["2.40", "3.0", "3.1", "3.2"]',
      'supportedInterfaces = ["2.40", "3.0", "3.1", "3.2", "3.3"]')
print("rehearse-33: ok: 3.3 delta staged")
PYEOF
  (cd "$SCRATCH" && python3 scripts/generate-abi.py) \
    || fail "scratch generate-abi failed after the 3.3 delta"
  echo "rehearse-33: ok: scratch generate-abi holds with the 3.3 layout"
  python3 - "$SCRATCH" <<'PYEOF' || exit 1
import sys
scratch = sys.argv[1]
p = f"{scratch}/cbits/abi_generated.h"
text = open(p, encoding="utf-8").read()
old = "#define HASKOKI_ABI_INTERFACE_COUNT 3"
if text.count(old) != 1:
    print("rehearse-33: FAIL: interface-count anchor not unique")
    sys.exit(1)
open(p, "w", encoding="utf-8").write(text.replace(
    old, "#define HASKOKI_ABI_INTERFACE_COUNT 4 "
    "/* rehearsal: the real 3.3 regen emits 4 */"))
print("rehearse-33: ok: interface count staged at 4")
PYEOF
  (cd "$SCRATCH" && python3 scripts/generate_compat.py) \
    || fail "scratch generate_compat failed after the 3.3 delta"
  echo "rehearse-33: ok: scratch compat regen holds with 3.3"
  python3 - "$TREE" "$SCRATCH" <<'PYEOF' || exit 1
import json, re, sys
tree, scratch = sys.argv[1], sys.argv[2]
fails = []
def check(rule, cond, detail):
    print(f"rehearse-33: {'ok' if cond else 'BACKCOMPAT-MISMATCH'}: {rule}: {detail}")
    if not cond:
        fails.append(rule)
def read(base, rel):
    return open(f"{base}/{rel}", encoding="utf-8").read()
def vectors(base):
    text = read(base, "core/Haskoki/Snapshot.hs")
    enc = dict((v, int(t)) for v, t in
               re.findall(r"^\s*Pkcs11_(\S+) -> (\d+)\s*$", text, re.M))
    dec = dict((int(t), v) for t, v in
               re.findall(r"^\s*(\d+) -> pure Pkcs11_(\S+)\s*$", text, re.M))
    return enc, dec
# Old goldens, against the post-delta regen: the four layouts keep
# their byte-identical orders and counts.
old_inv = json.load(open(f"{tree}/spec/abi-inventory.json"))
new_inv = json.load(open(f"{scratch}/spec/abi-inventory.json"))
for iface, want in (("2.40", 68), ("3.0", 92), ("3.1", 92), ("3.2", 104)):
    old_names = [f["name"] for f in old_inv["interfaces"][iface]["functions"]]
    new_names = [f["name"] for f in new_inv["interfaces"][iface]["functions"]]
    check(f"layout-{iface}", len(new_names) == want and new_names == old_names,
          f"count={len(new_names)}, order preserved={new_names == old_names}")
old_counts = re.findall(r"#define HASKOKI_ABI_COUNT_\d+ \d+",
                        read(tree, "cbits/abi_generated.h"))
new_counts = re.findall(r"#define HASKOKI_ABI_COUNT_\d+ \d+",
                        read(scratch, "cbits/abi_generated.h"))
check("header-counts", new_counts == old_counts
      and new_counts == ["#define HASKOKI_ABI_COUNT_240 68",
                         "#define HASKOKI_ABI_COUNT_300 92",
                         "#define HASKOKI_ABI_COUNT_310 92",
                         "#define HASKOKI_ABI_COUNT_320 104"],
      f"counts={new_counts}")
# Old tags 0-3 still encode and decode to the same versions, and the
# restore guard is intact, so old snapshot bytes restore as before.
want = {"2_40": 0, "3_0": 1, "3_1": 2, "3_2": 3}
tree_enc, tree_dec = vectors(tree)
check("tag-vectors-tree", tree_enc == want
      and tree_dec == {t: v for v, t in want.items()},
      f"tree vectors={sorted(tree_enc.items())}")
scratch_enc, scratch_dec = vectors(scratch)
check("tag-vectors-preserved",
      all(scratch_enc.get(v) == t for v, t in want.items())
      and all(scratch_dec.get(t) == v for v, t in want.items()),
      "tags 0-3 map to the same versions in scratch")
snap = read(scratch, "core/Haskoki/Snapshot.hs")
check("snapshot-restore-guard", "RestoreProfileMismatch" in snap
      and "bodyProfile /= profile" in snap
      and "profile tag out of range" in snap,
      "restore still refuses profile mismatch, loudly")
compat_tree = {ln for ln in read(tree, "docs/compatibility.md").splitlines()
               if ln.startswith("|")}
compat_new = {ln for ln in read(scratch, "docs/compatibility.md").splitlines()
              if ln.startswith("|")}
check("compat-rows-preserved", compat_tree <= compat_new,
      f"{len(compat_tree)} old rows all present in scratch")
# New 3.3 artifacts, present and well-formed in scratch.
def new_checks(base):
    out = []
    types = read(base, "core/Haskoki/Types.hs")
    out.append(("types-33", "| Pkcs11_3_3" in types
                and "deriving (Eq, Ord, Show, Enum, Bounded)" in types,
                "enum variant added, deriving intact"))
    snap_text = read(base, "core/Haskoki/Snapshot.hs")
    out.append(("snapshot-tag4", "Pkcs11_3_3 -> 4" in snap_text
                and "4 -> pure Pkcs11_3_3" in snap_text
                and "profile tag out of range" in snap_text,
                "tag 4 encodes and decodes, reject intact"))
    gen = read(base, "scripts/generate-abi.py")
    inv = json.load(open(f"{base}/spec/abi-inventory.json"))
    have33 = inv["interfaces"].get("3.3", {})
    names32 = [f["name"] for f in
               inv["interfaces"]["3.2"]["functions"]]
    names33 = [f["name"] for f in have33.get("functions", [])]
    out.append(("layout-33", '"3.3": "CK_FUNCTION_LIST_3_2"' in gen
                and '"3.3": 104' in gen
                and have33.get("layout") == "CK_FUNCTION_LIST_3_2"
                and have33.get("function_count") == 104
                and names33 == names32,
                "layout entry regenerated, 104 fns in 3.2 order"))
    exports = read(base, "cbits/exports.c")
    header = read(base, "cbits/abi_generated.h")
    out.append(("exports-33",
                "static CK_FUNCTION_LIST_3_2 g_list_33;" in exports
                and "g_list_33.version.major = 3;" in exports
                and "g_list_33.version.minor = 3;" in exports
                and "g_ifaces[0].pFunctionList = &g_list_33;" in exports
                and "g_ifaces[1].pFunctionList = &g_list_32;" in exports
                and "g_ifaces[2].pFunctionList = &g_list_31;" in exports
                and "g_ifaces[3].pFunctionList = &g_list_30;" in exports
                and "#define HASKOKI_ABI_INTERFACE_COUNT 4" in header,
                "instance, {3,3} fill, slot 0 newest with older rows "
                "shifted down, count 4"))
    compat = read(base, "docs/compatibility.md")
    bullet = next((ln for ln in compat.splitlines()
                   if ln.startswith("- Interfaces:")), "")
    out.append(("compat-33", any("| 3.3 |" in ln for ln in compat.splitlines())
                and "`3.3`" in bullet,
                "regen rows plus allowlist bullet name 3.3"))
    return out
for rule, cond, detail in new_checks(scratch):
    check(rule, cond, detail)
# Sensitivity: the same new-artifact checks must fail on the
# undeltaed tree, so skipping the staged delta fails the drill.
tripped = [rule for rule, cond, _ in new_checks(tree) if not cond]
check("delta-load-bearing", len(tripped) == 5,
      f"undeltaed tree trips {len(tripped)}/5 new-artifact rules")
if fails:
    print(f"rehearse-33: FAIL: backward compatibility broken: "
          f"{', '.join(fails)}")
    sys.exit(1)
print("rehearse-33: ok: old goldens preserved, 3.3 artifacts present")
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