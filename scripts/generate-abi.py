#!/usr/bin/env python3
"""Generate versioned PKCS#11 ABI artifacts from the byte-locked sources.

Reads:
  spec/sources.lock.json          byte lock (SHA-256 of the one header)
  spec/vendor/pkcs11.h         pinned latchset public-domain v3.2
                                  header, single-file form (the only
                                  generation input; older interfaces are
                                  positional prefixes of its order)
  spec/planning/functions.csv     104-row planning seed (reconciliation
                                  only), vendored for hermetic generation

Writes (deterministic bytes, no timestamps):
  spec/abi-inventory.json         ordered functions + prototypes + aliases
  spec/abi-reconciliation.json    planning-seed diff with per-row explanation
  cbits/abi_generated.h           counts/versions/X-macro tables for C consumers
  cbits/call_wrappers.inc         one wrapper per function: the record of calls
  tests/c/functions.inc           the functions, for tests/c/consumer_misuse.c
  cbits/live_wrappers.inc         one wrapper per function: the live-control gate
  src/Haskoki/Runtime/Live/Functions.hs  the function names the gate knows

STDLIB ONLY. Run on HOST python3 from anywhere:
  python3 scripts/generate-abi.py

Fails (nonzero exit) on: hash mismatch, missing input, order/count drift,
prefix-compatibility break, 3.1 layout drift, or any CK_FUNCTION_LIST_3_1
symbol (which must never be fabricated).

Header-form notes: the PD headers declare functions as `extern` block
entries (no CK_PKCS11_FUNCTION_INFO / CK_NEED_ARG_LIST idiom) with
UNNAMED parameters, so generated wrappers synthesize positional parameter
names (p0, p1, ...). The PD headers carry no alias-style defines, so
constant_aliases records an empty map; the semantic same-value alias
knowledge lives in spec/mechanisms.json / spec/attributes.json (via
scripts/hdr_parse.py).
"""

import csv
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

PKG = Path(__file__).resolve().parent.parent
SPEC = PKG / "spec"
LOCK_PATH = SPEC / "sources.lock.json"
CSV_PATH = SPEC / "planning" / "functions.csv"

# PD function entries: `extern CK_RV C_Name(...);` (possibly multi-line).
FUN_RE = re.compile(r"^extern\s+CK_RV\s+(C_[A-Za-z0-9]+)\s*\(", re.MULTILINE)
# Alias-style defines: #define NAME <OTHER_CK_IDENTIFIER> (no value literal).
ALIAS_RE = re.compile(r"#define\s+(CK[A-Z0-9_]+)\s+(CK[A-Z0-9_]+)\s*$")
# Value defines we record for aliases' canonical targets.
VALUE_RE = re.compile(r"#define\s+([A-Z][A-Z0-9_a-z]+)\s+(0x[0-9A-Fa-f]+U?L?|~0UL|0UL)\s*$")

LAYOUTS = {
    "2.40": "CK_FUNCTION_LIST",
    "3.0": "CK_FUNCTION_LIST_3_0",
    "3.1": "CK_FUNCTION_LIST_3_0",  # 3.1 reuses the 3.0 layout (SRC-05)
    "3.2": "CK_FUNCTION_LIST_3_2",
}
EXPECTED_COUNTS = {"2.40": 68, "3.0": 92, "3.1": 92, "3.2": 104}


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def fail(msg):
    print(f"generate-abi: FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def atomic_write(path, text):
    """Write through a temp file and rename: a crash mid-regen never
    leaves a truncated file the next regen reads back. The temp is
    exclusively created with a unique name, so concurrent regens -
    even as the same pid in different containers - never share it.
    The published file keeps the previous mode (0644 when new)."""
    fd, tmp = tempfile.mkstemp(dir=str(path.parent),
                              prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        if path.exists():
            os.chmod(tmp, stat.S_IMODE(path.stat().st_mode))
        else:
            os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def parse_functions(f_path):
    """Return [(name, prototype_block)] in header order.

    Each prototype is the full `extern` declaration through its
    semicolon, whitespace-normalized. Parameters are unnamed in the
    PD form; positional() synthesizes names.
    """
    text = f_path.read_text(encoding="utf-8")
    out = []
    for m in FUN_RE.finditer(text):
        name = m.group(1)
        end = text.find(";", m.end())
        if end == -1:
            fail(f"{f_path}: unterminated declaration for {name}")
        block = text[m.start():end + 1].strip()
        block = re.sub(r"[ \t]+", " ", block)
        block = re.sub(r"\n\s*", "\n", block)
        out.append((name, block))
    if not out:
        fail(f"{f_path}: parsed zero functions")
    # Duplicate-name guard (A41 alias hygiene at the function level).
    names = [n for n, _ in out]
    if len(set(names)) != len(names):
        dupes = sorted({n for n in names if names.count(n) > 1})
        fail(f"{f_path}: duplicate function entries: {dupes}")
    return out


def parse_aliases(t_path):
    """Return {alias: canonical} plus {name: value} for value defines."""
    aliases, values = {}, {}
    for line in t_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        m = ALIAS_RE.match(line)
        if m and not re.match(r"(0x|~0|0U|\()", m.group(2)):
            aliases[m.group(1)] = m.group(2)
            continue
        m = VALUE_RE.match(line)
        if m:
            values[m.group(1)] = m.group(2)
    # Resolve chains (alias -> alias -> value) one level for reporting.
    resolved = {}
    for alias, target in aliases.items():
        seen = {alias}
        while target in aliases and target not in seen:
            seen.add(target)
            target = aliases[target]
        resolved[alias] = {"canonical": target,
                           "value": values.get(target)}
    return resolved


def main():
    try:
        lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        fail(f"missing {LOCK_PATH}")
    except json.JSONDecodeError as e:
        fail(f"{LOCK_PATH} is not valid JSON: {e}")

    # 1. Verify every locked file hash before generating anything.
    for entry in lock.get("files", []):
        for field in ("source_id", "publication_or_commit", "relative_path",
                      "sha256", "license_notice"):
            if field not in entry:
                fail(f"lock entry missing required field '{field}': {entry}")
        p = PKG / entry["relative_path"]
        if not p.is_file():
            fail(f"locked file missing: {entry['relative_path']}")
        actual = sha256_of(p)
        if actual != entry["sha256"]:
            fail(f"hash mismatch: {entry['relative_path']}\n"
                 f"  lock:   {entry['sha256']}\n  actual: {actual}")

    # 2. Forbid the fabricated 3.1 layout symbol in every vendored file.
    for entry in lock.get("files", []):
        text = (PKG / entry["relative_path"]).read_text(encoding="utf-8")
        if "CK_FUNCTION_LIST_3_1" in text:
            fail(f"fabricated CK_FUNCTION_LIST_3_1 in {entry['relative_path']}")

    sels = [e for e in lock.get("files", [])
            if e.get("role") == "selected"]
    if len(sels) != 1:
        fail(f"lock must select exactly one header, found {len(sels)}")
    vend = str(Path(sels[0]["relative_path"]).parent)
    pd_path = PKG / sels[0]["relative_path"]
    funcs = parse_functions(pd_path)
    if len(funcs) != 104:
        fail(f"{pd_path}: got {len(funcs)} functions, expected 104")
    # Boundary pins: the older interfaces are positional prefixes of
    # the 3.2 order (append-only evolution); any reorder fails loudly
    # here instead of silently mis-slicing.
    for ordinal, want in ((68, "C_WaitForSlotEvent"),
                          (92, "C_MessageVerifyFinal"),
                          (104, "C_UnwrapKeyAuthenticated")):
        if funcs[ordinal - 1][0] != want:
            fail(f"{pd_path}: position {ordinal} is "
                 f"{funcs[ordinal - 1][0]}, expected {want}")
    if funcs[0][0] != "C_Initialize":
        fail(f"{pd_path}: first function is {funcs[0][0]}, "
             f"expected C_Initialize")
    aliases = parse_aliases(pd_path)
    interfaces = {}
    for iface, layout in LAYOUTS.items():
        sliced = funcs[:EXPECTED_COUNTS[iface]]
        interfaces[iface] = {
            "layout": layout,
            "vendor_dir": vend,
            "source_file": f"{vend}/pkcs11.h",
            "functions": [{"ordinal_1_based": i + 1, "name": name,
                           "header_symbol": f"CK_C_{name[2:]}"
                           if name.startswith("C_") else None,
                           "prototype": proto,
                           "source_file": f"{vend}/pkcs11.h"}
                          for i, (name, proto) in enumerate(sliced)],
            "aliases": aliases,
        }

    # 3. Prefix-compatibility + 3.1-layout assertions.
    n240 = [f["name"] for f in interfaces["2.40"]["functions"]]
    n300 = [f["name"] for f in interfaces["3.0"]["functions"]]
    n310 = [f["name"] for f in interfaces["3.1"]["functions"]]
    n320 = [f["name"] for f in interfaces["3.2"]["functions"]]
    if n300[:68] != n240:
        fail("3.0 prefix is not the 2.40 order")
    if n310 != n300:
        fail("3.1 order differs from 3.0 (3.1 must reuse the 3.0 layout)")
    if n320[:92] != n300:
        fail("3.2 prefix is not the 3.0 order")
    if n320[:68] != n240:
        fail("3.2 prefix is not the 2.40 order")

    # 4. Reconcile against the planning seed (read-only input).
    if not CSV_PATH.is_file():
        fail(f"planning seed not found: {CSV_PATH}")
    csv_sha = sha256_of(CSV_PATH)
    with open(CSV_PATH, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if len(rows) != 104:
        fail(f"planning seed has {len(rows)} rows, expected 104")

    reconciled = []
    n_added = n_removed = n_aliased = n_matched = 0
    header_by_name = {}
    for i, name in enumerate(n320):
        first = ("2.40" if i < 68 else "3.0" if i < 92 else "3.2")
        header_by_name[name] = (i + 1, first)
    csv_names = [r["function"] for r in rows]
    for r in rows:
        name = r["function"]
        want_ifaces = r["available_interfaces"].split(";")
        if name not in header_by_name:
            status, expl = "removed", (
                f"planning seed lists {name} (ordinal {r['ordinal_1_based']}) "
                f"but the selected header does not declare it; dropped as not "
                f"source-backed (no invented ABI entry).")
            n_removed += 1
        else:
            gen_ord, first = header_by_name[name]
            exp_first_layout = ("CK_FUNCTION_LIST" if first == "2.40"
                                else "CK_FUNCTION_LIST_3_0" if first == "3.0"
                                else "CK_FUNCTION_LIST_3_2")
            exp_ifaces = {"2.40": ["2.40", "3.0", "3.1", "3.2"],
                          "3.0": ["3.0", "3.1", "3.2"],
                          "3.2": ["3.2"]}[first]
            problems = []
            if int(r["ordinal_1_based"]) != gen_ord:
                problems.append(f"ordinal {r['ordinal_1_based']} vs header "
                                f"position {gen_ord}")
            if csv_names.index(name) != gen_ord - 1:
                problems.append("row order differs from header order")
            if want_ifaces != exp_ifaces:
                problems.append(f"interfaces {want_ifaces} vs {exp_ifaces}")
            if r["first_layout"] != exp_first_layout:
                problems.append(f"layout {r['first_layout']} vs "
                                f"{exp_first_layout}")
            if problems:
                status, expl = "aliased", (
                    f"{name}: planning metadata differs from generated "
                    f"truth ({'; '.join(problems)}); header truth wins.")
                n_aliased += 1
            else:
                status, expl = "matched", (
                    f"{name}: ordinal, order, interfaces and first layout "
                    f"match generated header truth.")
                n_matched += 1
        reconciled.append({"function": name,
                           "planning_ordinal": int(r["ordinal_1_based"]),
                           "generated_ordinal": header_by_name.get(name, (None,))[0],
                           "status": status, "explanation": expl})
    for i, name in enumerate(n320):
        if name not in csv_names:
            reconciled.append({"function": name, "planning_ordinal": None,
                               "generated_ordinal": i + 1, "status": "added",
                               "explanation": (
                                   f"{name}: declared by the selected header at "
                                   f"position {i + 1} but absent from the "
                                   f"planning seed; kept visible as a "
                                   f"header-only entry (A41).")})
            n_added += 1

    # 4b. Preserve the reviewed prospective-call inventory: names
    # and declarations only, never ordinals, positions, prototypes or
    # a 3.3 selector (the working table breaks published positions and
    # its rows disagree on names; see spec/experimental.json).
    exp_calls = []
    exp_path = SPEC / "abi-inventory.json"
    if exp_path.is_file():
        try:
            old = json.loads(exp_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            fail(f"{exp_path} is not valid JSON: {e}")
        exp_calls = old.get("experimental_calls", [])
        if not isinstance(exp_calls, list):
            fail("experimental_calls must be a list")
        for c in exp_calls:
            if set(c) != {"name", "declaration", "chapter", "notes"}:
                fail(f"experimental call {c.get('name')}: want exactly "
                     f"name/declaration/chapter/notes, got {sorted(c)}")
            if not (c["name"].startswith("C_") and c["declaration"]
                    and c["chapter"] and c["notes"]):
                fail(f"experimental call {c.get('name')}: empty field")

    lock_sha = sha256_of(LOCK_PATH)
    inventory = {
        "schema_version": 1,
        "generated_by": "scripts/generate-abi.py (stdlib-only, deterministic)",
        "sources_lock_sha256": lock_sha,
        "experimental_calls": exp_calls,
        "interfaces": {
            iface: {"layout": d["layout"], "function_count": len(d["functions"]),
                    "vendor_dir": d["vendor_dir"], "source_file": d["source_file"],
                    "functions": d["functions"], "constant_aliases": d["aliases"]}
            for iface, d in interfaces.items()
        },
        "prefix_compatibility": {
            "3.0[:68] == 2.40": True,
            "3.1 == 3.0 (order and layout)": True,
            "3.2[:92] == 3.0": True,
            "3.2[:68] == 2.40": True,
        },
        "notes": [
            "Constant VALUES stay single-sourced in the pinned headers; only alias mappings are recorded here.",
            "No CK_FUNCTION_LIST_3_1 exists in any vendored family.",
        ],
    }
    reconciliation = {
        "schema_version": 1,
        "generated_by": "scripts/generate-abi.py",
        "planning_seed": str(CSV_PATH.relative_to(PKG)),
        "planning_seed_sha256": csv_sha,
        "summary": {"matched": n_matched, "added": n_added,
                    "removed": n_removed, "aliased": n_aliased},
        "rows": reconciled,
    }

    atomic_write(SPEC / "abi-inventory.json",
                 json.dumps(inventory, indent=2) + "\n")
    (SPEC / "abi-reconciliation.json").write_text(
        json.dumps(reconciliation, indent=2) + "\n", encoding="utf-8")

    # 5. Generated C header: counts, versions, X-macro tables.
    def xmacro(title, names):
        lines = [f"/* {title} ({len(names)} entries, pinned order). */",
                 f"#define {title} \\"]
        for n in names:
            lines.append(f"  M({n}) \\")
        lines[-1] = lines[-1][:-2]  # drop trailing backslash
        lines.append("")
        return "\n".join(lines)

    h = []
    h.append("/* GENERATED by scripts/generate-abi.py - DO NOT EDIT.")
    h.append(" *")
    h.append(" * Versioned PKCS#11 ABI tables derived from the byte-locked")
    h.append(" * headers in spec/vendor/ (see spec/sources.lock.json).")
    h.append(" * Regenerate: python3 scripts/generate-abi.py")
    h.append(" *")
    h.append(" * Constant VALUES are intentionally not duplicated here; they")
    h.append(" * stay single-sourced in the pinned headers. This file carries")
    h.append(" * generated structure: counts, versions, and function order.")
    h.append(" */")
    h.append("#ifndef HASKOKI_ABI_GENERATED_H")
    h.append("#define HASKOKI_ABI_GENERATED_H")
    h.append("")
    h.append("/* Function counts per interface. */")
    h.append("#define HASKOKI_ABI_COUNT_240 68")
    h.append("#define HASKOKI_ABI_COUNT_300 92")
    h.append("#define HASKOKI_ABI_COUNT_310 92")
    h.append("#define HASKOKI_ABI_COUNT_320 104")
    h.append("")
    h.append("/* Interface versions. */")
    h.append("#define HASKOKI_ABI_240_MAJOR 2")
    h.append("#define HASKOKI_ABI_240_MINOR 40")
    h.append("#define HASKOKI_ABI_300_MAJOR 3")
    h.append("#define HASKOKI_ABI_300_MINOR 0")
    h.append("#define HASKOKI_ABI_310_MAJOR 3")
    h.append("#define HASKOKI_ABI_310_MINOR 1")
    h.append("#define HASKOKI_ABI_320_MAJOR 3")
    h.append("#define HASKOKI_ABI_320_MINOR 2")
    h.append("")
    h.append('/* Standard interface name (spec 3.1 section 5.4.6 example). */')
    h.append('#define HASKOKI_ABI_INTERFACE_NAME "PKCS 11"')
    h.append("")
    h.append("/* Number of versioned interfaces served via C_GetInterface. */")
    h.append("#define HASKOKI_ABI_INTERFACE_COUNT 3")
    h.append("")
    h.append(xmacro("HASKOKI_FOREACH_240(M)", n240))
    h.append(xmacro("HASKOKI_FOREACH_300_NEW(M)", n300[68:]))
    h.append(xmacro("HASKOKI_FOREACH_320_NEW(M)", n320[92:]))
    h.append("#endif /* HASKOKI_ABI_GENERATED_H */")
    (PKG / "cbits" / "abi_generated.h").write_text(
        "\n".join(h) + "\n", encoding="utf-8")

    # 6. Implementations and wrappers for exports.c. Every function new in
    # 3.x is std_<name> in cbits/stdsurf_route_*.c; the discovery entries
    # are themselves; the 2.40 functions that cbits/function_tables.c keeps
    # are named here.
    proto32 = {f["name"]: f["prototype"]
               for f in interfaces["3.2"]["functions"]}
    local = {"C_Initialize": "on_Initialize", "C_Finalize": "on_Finalize",
             "C_GetInfo": "on_GetInfo", "C_GetSlotList": "on_GetSlotList",
             "C_WaitForSlotEvent": "on_WaitForSlotEvent",
             "C_GetFunctionStatus": "stub_GetFunctionStatus",
             "C_CancelFunction": "stub_CancelFunction"}
    discovery = ("C_GetFunctionList", "C_GetInterfaceList", "C_GetInterface")

    def impl(name):
        if name in discovery:
            return "find_" + name.removeprefix("C_Get")
        return local.get(name, "std_" + name.removeprefix("C_"))

    def positional(name, proto):
        """The parameter types and the C parameter list of a prototype."""
        m = re.search(r"\((.*)\)\s*;\s*$", proto, re.DOTALL)
        if not m:
            fail(f"cannot parse arg list for {name}")
        argtext = re.sub(r"\s+", " ", m.group(1)).strip()
        if "(" in argtext or ")" in argtext:
            fail(f"nested parens in {name} args (function-pointer "
                 f"parameter not supported)")
        types = [t.strip() for t in argtext.split(",") if t.strip()]
        if types == ["void"]:
            types = []
        for t in types:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(\s*\*+)?|void\s*\*+",
                                t):
                fail(f"cannot parse parameter type in {name}: {t!r}")
        params = [f"p{i}" for i in range(len(types))]
        sig = "(" + ", ".join(f"{t} {p}" for t, p in zip(types, params)) + ")"
        if not types:
            sig = "(void)"
        return types, sig

    # 7. Live control: the served tables hold one wrapper per function,
    # which asks the gate and then calls the implementation. Discovery and
    # C_Finalize always work; C_Initialize asks the gate itself, once its
    # configuration is known; the C_WaitForSlotEvent wrapper is written by
    # hand in exports.c, because it also has to look at the file while it
    # waits.
    never = ("C_Finalize", "C_GetFunctionList", "C_GetInterfaceList",
             "C_GetInterface")
    by_hand = ("C_Initialize", "C_WaitForSlotEvent")
    live = ["/* GENERATED by scripts/generate-abi.py - DO NOT EDIT.",
            " *",
            " * The functions the served tables point to: ask live_enter(),",
            " * then call the implementation. Included only by cbits/exports.c.",
            " */"]
    slotless = list(by_hand)  # no slot or session to tell the token
    outputs = []
    # Implementations whose trace rows need the calling call's entry
    # ordinals: extra declaration parameters and the wrapper's call
    # arguments for them.
    entry_args = {
        "C_GetMechanismList": (["int64_t entry_hide", "int64_t entry_mech", "int64_t entry_rev"],
                               ["e.entry_hide", "e.entry_mech", "e.entry_rev"]),
        "C_GetMechanismInfo": (["int64_t entry_hide", "int64_t entry_mech", "int64_t entry_rev"],
                               ["e.entry_hide", "e.entry_mech", "e.entry_rev"]),
        "C_GetAttributeValue": (["int64_t entry_attr", "int64_t entry_rev"], ["e.entry_attr", "e.entry_rev"]),
        "C_GenerateKey": (["int64_t entry_mech", "int64_t entry_rev"], ["e.entry_mech", "e.entry_rev"]),
        "C_GenerateKeyPair": (["int64_t entry_mech", "int64_t entry_rev"], ["e.entry_mech", "e.entry_rev"]),
    }
    # The async selector the error path needs: which family's
    # operation a failed call ends.
    selector_args = {
        "C_AsyncComplete": "(const char *)p1",
    }
    live.append("")
    for name in n320:
        if name not in discovery:
            _, sig = positional(name, proto32[name])
            if name in entry_args:
                sig = sig[:-1] + ", " + ", ".join(entry_args[name][0]) + ")"
            live.append(f"CK_DECLARE_FUNCTION(CK_RV, {impl(name)}){sig};")
    live.append("")
    for name in n320:
        if name in never + by_hand:
            continue
        types, sig = positional(name, proto32[name])
        args = ", ".join(f"p{i}" for i in range(len(types)))
        where = {"CK_SLOT_ID": "LIVE_SLOT, p0",
                 "CK_SESSION_HANDLE": "LIVE_SESSION, p0"}.get(
                     types[0] if types else "", "LIVE_MODULE, 0")
        if where.startswith("LIVE_MODULE"):
            slotless.append(name)
        # Bytes out: one CK_BYTE buffer followed by its length word.
        outs = [i for i in range(len(types) - 1)
                if types[i] == "CK_BYTE *" and types[i + 1] == "CK_ULONG *"]
        mechanism = [f"p{i}" for i, t in enumerate(types)
                     if t == "CK_MECHANISM *"]
        if len(mechanism) > 1:
            fail(f"{name}: more than one mechanism")
        if name in entry_args:
            args = args + ", " + ", ".join(entry_args[name][1])
        call = f"{impl(name)}({args})"
        if outs:
            if len(outs) != 1:
                fail(f"{name}: more than one output buffer")
            outputs.append(name)
            call = f"live_output(\"{name}\", &e, {call}, p{outs[0]}, p{outs[0] + 1})"
        live.append(f"static CK_DECLARE_FUNCTION(CK_RV, live_{name})\n"
                    f"{sig} {{\n"
                    f"  live_effect e;\n"
                    f"  CK_RV rv = live_enter(\"{name}\", {where}, "
                    f"{(mechanism or ['NULL'])[0]}, &e, "
                    f"{selector_args.get(name, 'NULL')});\n"
                    f"  if (rv != CKR_OK) return rv;\n"
                    f"  if (e.refused) return live_report(&e, CKR_OK);\n"
                    f"  return live_report(&e, {call});\n"
                    f"}}\n")
    (PKG / "cbits" / "live_wrappers.inc").write_text(
        "\n".join(live), encoding="utf-8")

    # 8. The record of calls: the outermost wrapper of every function, so
    # that nothing is missing in it. For the discovery functions it is the
    # exported function itself.
    numbers = ("CK_BBOOL", "CK_FLAGS", "CK_ULONG", "CK_USER_TYPE",
               "CK_SLOT_ID", "CK_SESSION_HANDLE", "CK_OBJECT_HANDLE",
               "CK_MECHANISM_TYPE", "CK_SESSION_VALIDATION_FLAGS_TYPE")
    lists = (("C_FindObjects", "CK_OBJECT_HANDLE *"),
             ("C_GetSlotList", "CK_SLOT_ID *"))

    def shape(name, t):
        """The letter of an argument, see cbits/call_record.h."""
        if t in numbers:
            return "n"
        if t == "CK_MECHANISM *":
            return "m"
        if t == "CK_ULONG *":
            return "l"
        if t.removesuffix(" *") in numbers and t != "CK_MECHANISM_TYPE *" \
                and (name, t) not in lists:
            return "o"
        return "p"

    record = ["/* GENERATED by scripts/generate-abi.py - DO NOT EDIT.",
              " *",
              " * One wrapper per function, which records the call (see",
              " * cbits/call_record.h). The served tables point to these.",
              " * Included only by cbits/exports.c.",
              " */", ""]
    for name in n320:
        types, sig = positional(name, proto32[name])
        letters = "".join(shape(name, t) for t in types)
        told = [f"(unsigned long)p{i}" if c == "n"
                else f"(const void *)(uintptr_t)p{i}"
                for i, c in enumerate(letters)]
        args = ", ".join(f"p{i}" for i in range(len(types)))
        if name in discovery:
            head = f"CK_DECLARE_FUNCTION(CK_RV, {name})"
        else:
            head = f"static CK_DECLARE_FUNCTION(CK_RV, served_{name})"
        inner = (impl(name) if name == "C_Initialize" or name in never
                 else f"live_{name}")
        record.append(
            f"{head}\n{sig} {{\n"
            f"  call_mark m = haskoki_call_begin();\n"
            f"  return haskoki_call_end(&m, \"{name}\", {inner}({args}),\n"
            f"                          {', '.join([chr(34) + letters + chr(34)] + told)});\n"
            f"}}\n")
    (PKG / "cbits" / "call_wrappers.inc").write_text(
        "\n".join(record), encoding="utf-8")

    # The same functions for the driver that calls them wrongly.
    def misuse_letter(types, i):
        """The letter of an argument, see tests/c/consumer_misuse.c."""
        t = types[i]
        before = types[i - 1] if i else ""
        if t == "CK_ULONG":
            return "c" if before == "CK_ATTRIBUTE *" else "l"
        if t == "void *":
            return "p" if types[i + 1:i + 2] == ["CK_ULONG"] else "v"
        return {"CK_SESSION_HANDLE": "s", "CK_OBJECT_HANDLE": "k",
                "CK_SLOT_ID": "i", "CK_NOTIFY": "f", "CK_MECHANISM *": "m",
                "CK_ATTRIBUTE *": "t"}.get(t, "p" if t.endswith("*") else "n")

    misuse = ["/* GENERATED by scripts/generate-abi.py - DO NOT EDIT. */"]
    for name in n320:
        types, _ = positional(name, proto32[name])
        letters = "".join(misuse_letter(types, i) for i in range(len(types)))
        misuse.append(f'{{"{name}", "{letters}"}},')
    (PKG / "tests" / "c" / "functions.inc").write_text(
        "\n".join(misuse) + "\n", encoding="utf-8")

    # 9. The entries of the served tables, as initialisers: the tables are
    # data in the file, where a scanner can read them.
    inc = ["/* GENERATED by scripts/generate-abi.py - DO NOT EDIT.",
           " *",
           " * The entries of the served function tables, as initialisers.",
           " * GET_INFO differs per table. Included only by cbits/exports.c.",
           " */"]
    for title, names in (("HASKOKI_SERVED_240(GET_INFO)", n240),
                         ("HASKOKI_SERVED_300_NEW", n300[68:]),
                         ("HASKOKI_SERVED_320_NEW", n320[92:])):
        entries = []
        for n in names:
            if n == "C_GetInfo":
                value = "GET_INFO"
            elif n in discovery:
                value = n
            else:
                value = f"served_{n}"
            entries.append(f"  .{n} = {value}")
        inc.append(f"#define {title} \\")
        inc.append(", \\\n".join(entries))
        inc.append("")
    (PKG / "cbits" / "abi_stubs.inc").write_text(
        "\n".join(inc), encoding="utf-8")
    hs = ["-- GENERATED by scripts/generate-abi.py - DO NOT EDIT.",
          "-- | The C functions live control can name.",
          "module Haskoki.Runtime.Live.Functions",
          "  ( liveFunctions",
          "  , slotlessFunctions",
          "  , outputFunctions",
          "  ) where"]
    for title, note, names in (
            ("liveFunctions", None, [n for n in n320 if n not in never]),
            ("slotlessFunctions", "Those that name no slot and no session.",
             slotless),
            ("outputFunctions",
             "Those with one output buffer of bytes and its length.",
             outputs)):
        hs += [""] + ([f"-- | {note}"] if note else [])
        hs += [f"{title} :: [String]", f"{title} ="]
        hs += [f"  {'[' if i == 0 else ','} \"{n}\""
               for i, n in enumerate(names)]
        hs += ["  ]"]
    (PKG / "src" / "Haskoki" / "Runtime" / "Live" / "Functions.hs").write_text(
        "\n".join(hs) + "\n", encoding="utf-8")

    # The build does not reliably track the generated C includes, so a
    # regen alone can leave stale wrappers behind: touch the includers.
    for tu in ("cbits/exports.c", "cbits/function_tables.c"):
        os.utime(PKG / tu, None)

    print(f"generate-abi: PASS: 68/92/92/104 functions from locked sources; "
          f"reconciliation matched={n_matched} added={n_added} "
          f"removed={n_removed} aliased={n_aliased}")


if __name__ == "__main__":
    main()
