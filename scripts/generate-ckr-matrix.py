#!/usr/bin/env python3
"""Regenerate docs/ckr-operation-matrix.md from the pinned CKR artifacts.

Reads (parsed as text, never evaluated as Haskell):
  tests/fixtures/code-snapshot.txt   per-function cells ([cell]) plus the
                                     collapsing [cryptoCode] rows and the
                                     [denyInit]/[denyReason] pins
  tests/fixtures/taxonomy.txt        error->taxonomy rows ([encode])
  spec/return-codes.json             served code universe (63 names)
  tests/model/ErrorPinSpec.hs        the cell-count pin (79) the matrix
                                     cross-checks against, never silenced
  tests/model/ErrorInterpSpec.hs     the routed per-function rows (85) and
                                     the funnel file lists
  core/Haskoki/Request.hs            FunctionId universe (gap classes)
  core/Haskoki/Operation/Effect.hs   CryptoError tags plus the three
                                     per-function code tables
  core/ src/ ffi/ app/               serving-code mine (call sites,
                                     denial literals, remap tables)
  tests/recipes/Recipe*Spec.hs       negative-test mine (live recount)
  tests/model/OperationSpec.hs       denial-assertion histogram
  tests/model/KeyManagement*.hs      denial-assertion histograms

Writes (deterministic bytes, no timestamps):
  docs/ckr-operation-matrix.md       the 79-cell matrix with explicit gaps,
                                     the 63 tally equation, the negative-test
                                     inventory, and the serving-code inventory

Usage:
  python3 scripts/generate-ckr-matrix.py            # regenerate the doc
  python3 scripts/generate-ckr-matrix.py --check    # fail if the doc is stale
  python3 scripts/generate-ckr-matrix.py --self-test

STDLIB ONLY.
"""

import importlib.util
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SNAPSHOT = REPO / "tests" / "fixtures" / "code-snapshot.txt"
TAXONOMY = REPO / "tests" / "fixtures" / "taxonomy.txt"
CODES = REPO / "spec" / "return-codes.json"
ERRORPIN = REPO / "tests" / "model" / "ErrorPinSpec.hs"
INTERPSPEC = REPO / "tests" / "model" / "ErrorInterpSpec.hs"
REQUEST = REPO / "core" / "Haskoki" / "Request.hs"
EFFECT = REPO / "core" / "Haskoki" / "Operation" / "Effect.hs"
OUT = REPO / "docs" / "ckr-operation-matrix.md"
RV_GATE = REPO / "scripts" / "check-rv-generated.py"
PROD_ROOTS = ["core", "src", "ffi", "app"]
RECIPES = REPO / "tests" / "recipes"
OP_SPEC = REPO / "tests" / "model" / "OperationSpec.hs"
KM_GLOB = "tests/model/KeyManagement"

FID_RE = r"F_[A-Za-z0-9]+"
TAG_RE = r"Crypto[A-Za-z]+"
CODE_RE = r"CKR_[A-Z0-9_]+"


class MatrixError(Exception):
    pass


# ---------- pinned-artifact parsers ----------

def parse_snapshot(text):
    """Section map: {section: [(key, value)]} in file order.

    Malformed lines and duplicate keys fail loudly: a silent skip
    would weaken the pin the doc reports on.
    """
    sections = {}
    order = []
    sec = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                raise MatrixError("bad section line: %r" % raw)
            sec = line[1:-1]
            if sec in sections:
                raise MatrixError("duplicate section: %s" % sec)
            sections[sec] = []
            order.append(sec)
            continue
        if sec is None or "=" not in line:
            raise MatrixError("bad snapshot line: %r" % raw)
        key, value = (part.strip() for part in line.split("=", 1))
        if not key or not value:
            raise MatrixError("bad snapshot line: %r" % raw)
        if any(k == key for k, _ in sections[sec]):
            raise MatrixError("duplicate key %s in [%s]" % (key, sec))
        sections[sec].append((key, value))
    return sections, order


def parse_cells(sections):
    """{(fid, tag): code} from [cell], plus first-seen fid order."""
    if "cell" not in sections:
        raise MatrixError("snapshot has no [cell] section")
    cells = {}
    fids = []
    for key, value in sections["cell"]:
        match = re.fullmatch(r"(%s)\.(%s)" % (FID_RE, TAG_RE), key)
        if match is None:
            raise MatrixError("bad cell key: %r" % key)
        if not re.fullmatch(CODE_RE, value):
            raise MatrixError("bad cell value: %r" % value)
        fid, tag = match.group(1), match.group(2)
        cells[(fid, tag)] = value
        if fid not in fids:
            fids.append(fid)
    return cells, fids


def parse_pin_literal(text, label):
    """The integer in `assertEqual "<label>" N` (exactly one)."""
    found = re.findall(r'assertEqual "%s" (\d+)' % re.escape(label), text)
    if len(found) != 1:
        raise MatrixError("pin %r resolves %d times, want 1"
                          % (label, len(found)))
    return int(found[0])


def parse_sample_tags(text):
    """Constructor tags from the sampleByTag list."""
    region = _list_region(text, "sampleByTag")
    tags = re.findall(r'\("(%s)"' % TAG_RE, region)
    if not tags:
        raise MatrixError("sampleByTag has no tags")
    return tags


def _list_region(text, name):
    """The source lines of `<name> =` through the closing `]`."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines)
                  if re.match(r"^\s*(?:let\s+)?%s\s*=\s*\[?\s*$"
                              % re.escape(name), line)), None)
    if start is None:
        raise MatrixError("list %s not found" % name)
    depth = 0
    seen = False
    for i in range(start, len(lines)):
        depth += lines[i].count("[") - lines[i].count("]")
        if "[" in lines[i]:
            seen = True
        if seen and depth <= 0:
            return "\n".join(lines[start:i + 1])
    raise MatrixError("list %s unterminated" % name)


def parse_cell_rows(region):
    """[(fid, code)] from `(F_X, CKR_Y)` rows in order."""
    return re.findall(r"\((%s),\s*(%s)\)" % (FID_RE, CODE_RE),
                      region.replace("\n", " "))


def parse_interp_tables(text):
    """Per-function rows the interpreter spec asserts, by table."""
    tables = {}
    for name in ("badKeyCells", "badParamCells", "goneCells"):
        rows = parse_cell_rows(_list_region(text, name))
        if not rows:
            raise MatrixError("table %s has no rows" % name)
        fids = [fid for fid, _ in rows]
        if len(set(fids)) != len(fids):
            raise MatrixError("table %s repeats a function" % name)
        tables[name] = rows
    return tables


def parse_funnel_lists(text):
    """(routed, unrouted) file lists from caseFunnel."""
    region = "\n".join(text.splitlines()[text.splitlines().index(
        next(line for line in text.splitlines()
             if "caseFunnel ::" in line)):])
    routed = re.findall(r'"((?:core|src|ffi|app)/[^"]+\.hs)"',
                        _list_region(region, "routed"))
    unrouted = re.findall(r'"((?:core|src|ffi|app)/[^"]+\.hs)"',
                          _list_region(region, "unrouted"))
    if not routed or not unrouted:
        raise MatrixError("funnel lists do not resolve")
    return routed, unrouted


def parse_function_ids(text):
    """FunctionId constructors in declaration order."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines)
                 if line.startswith("data FunctionId"))
    ctors = []
    for line in lines[start + 1:]:
        stripped = line.strip()
        if stripped.startswith("--"):
            continue
        match = re.match(r"^[|=]\s*(%s)\s*$" % FID_RE, stripped)
        if match:
            ctors.append(match.group(1))
            continue
        if stripped.startswith("deriving"):
            break
        if stripped and not match:
            raise MatrixError("unparsed FunctionId line: %r" % line)
    if not ctors:
        raise MatrixError("no FunctionId constructors")
    return ctors


def parse_crypto_tags(text):
    """CryptoError constructors in declaration order."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines)
                 if line.startswith("data CryptoError"))
    tags = []
    for line in lines[start + 1:]:
        stripped = line.strip()
        match = re.match(r"^[|=]\s*(%s)\b" % TAG_RE, stripped)
        if match:
            tags.append(match.group(1))
            continue
        if stripped.startswith("deriving"):
            break
    if not tags:
        raise MatrixError("no CryptoError constructors")
    return tags


def parse_effect_tables(text):
    """{table: [(fid, code, lineno)]} for the three code tables."""
    lines = text.splitlines()
    tables = {}
    for name in ("badKeyCode", "badParamCode", "resourceGoneCode"):
        start = next(i for i, line in enumerate(lines)
                     if re.match(r"^%s ::" % name, line))
        rows = []
        for i in range(start + 1, len(lines)):
            if re.match(r"^\w+\s*::", lines[i]) or \
                    re.match(r"^(data|newtype|instance|import|infix)\b",
                             lines[i]):
                break
            match = re.match(r"^  (%s) -> (%s)\s*$" % (FID_RE, CODE_RE),
                             lines[i])
            if match:
                rows.append((match.group(1), match.group(2), i + 1))
        if not rows:
            raise MatrixError("table %s has no arms" % name)
        tables[name] = rows
    return tables


def parse_fixed_arms(text):
    """[(tag, lineno)] of the fid-independent interpretError arms."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines)
                 if line.startswith("interpretError fid terr = case terr of"))
    arms = []
    for i in range(start, start + 20):
        match = re.match(r"^    (%s)\b" % TAG_RE, lines[i])
        if match:
            arms.append((match.group(1), i + 1))
    return arms

# ---------- tree miners ----------

def prod_files(suffix=".hs"):
    """Production sources in sorted path order (deterministic)."""
    found = []
    for root in PROD_ROOTS:
        for path in sorted((REPO / root).rglob("*" + suffix)):
            if path.is_file():
                found.append(path)
    return found


def strip_blocks(text):
    """Blank `{- ... -}` spans (nesting-aware), keeping newlines.

    Line numbers are preserved, so mined pointers stay valid. An
    unbalanced file falls back to the original text: mining stays
    complete rather than inventing a span.
    """
    out = []
    depth = 0
    i = 0
    while i < len(text):
        if text.startswith("{-", i):
            depth += 1
            out.append("  ")
            i += 2
        elif text.startswith("-}", i) and depth > 0:
            depth -= 1
            out.append("  ")
            i += 2
        elif depth > 0:
            out.append("\n" if text[i] == "\n" else " ")
            i += 1
        else:
            out.append(text[i])
            i += 1
    if depth != 0:
        return text
    return "".join(out)


def mine(pattern, paths, strip=True):
    """[(relpath, lineno, stripped line, match)] for a regex.

    Production mining blanks block comments (strip=True); test
    mining keeps full text (strip=False) since comments there
    document asserted intent.
    """
    compiled = re.compile(pattern)
    hits = []
    for path in paths:
        try:
            text = path.read_text()
        except (OSError, UnicodeDecodeError):
            continue
        if strip and path.suffix == ".hs":
            text = strip_blocks(text)
        try:
            rel = str(path.relative_to(REPO))
        except ValueError:
            rel = path.name
        for i, line in enumerate(text.splitlines(), 1):
            match = compiled.search(line)
            if match:
                hits.append((rel, i, line.strip(), match))
    return hits


def code_lines_only(hits):
    """Drop hits on pure `--` comment lines (shape mining)."""
    return [hit for hit in hits if not hit[2].startswith("--")]


def def_sites(name, paths):
    """[(relpath, lineno)] where `name` is defined (type sig or bind).

    Local (indented) bindings count: several remaps are where-clause
    helpers. Use sites never match: the name must open the line.
    """
    hits = mine(r"^\s*%s\b[^\n=]*?(::|=)" % re.escape(name), paths)
    return [(rel, lineno) for rel, lineno, _, _ in hits]


# Curated remap vocabulary: every name must resolve to at least one
# definition in production, or the generator fails naming the dead
# pointer. Lines are re-resolved live, so the doc tracks moves.
REMAP_NAMES = [
    "toCryptoError", "toCrypto", "cryptoToCore", "encodeResult",
    "interpretError", "cryptoCode", "denyCode", "denyOutcome",
    "denyOutcomeR", "mkDeny", "rejectDeny", "admitCode", "saveCode",
    "restoreCode", "detachCode", "termCode", "joinCode",
    "terminalJoinCode", "initDenyCode", "finalizeDenyCode", "waitCode",
    "controlFailureRV", "outcomeRV", "frameErrorRV", "returnCodeToRV",
    "rvOf", "stdRvOf", "jobFunctionToFid", "workFunction",
]


def check_remaps(paths):
    """{name: [(relpath, lineno)]}; loud on any unresolvable name."""
    resolved = {}
    for name in REMAP_NAMES:
        sites = def_sites(name, paths)
        if not sites:
            raise MatrixError("remap pointer dead: %s" % name)
        resolved[name] = sites
    return resolved


def per_file_aggregate(hits):
    """{relpath: [hits]} preserving global order."""
    aggregate = {}
    for rel, lineno, line, match in hits:
        aggregate.setdefault(rel, []).append((lineno, line, match))
    return aggregate


def histogram(hits, group=1):
    """[(key, count)] sorted by key over a match group."""
    counts = {}
    for _, _, _, match in hits:
        key = match.group(group)
        counts[key] = counts.get(key, 0) + 1
    return sorted(counts.items())


def ckr_histogram(paths, exclude_ok=True):
    """[(code, count)] over CKR_ mentions in the given files.

    True-occurrence units: every literal on every line counts,
    including a second code after the first match and the non-OK
    code on an OK-first line.
    """
    compiled = re.compile(r"\b(%s)\b" % CODE_RE)
    counts = {}
    total_ok = 0
    for path in paths:
        try:
            text = path.read_text()
        except (OSError, UnicodeDecodeError):
            continue
        for line in text.splitlines():
            for match in compiled.finditer(line):
                code = match.group(1)
                if code == "CKR_OK":
                    total_ok += 1
                    if not exclude_ok:
                        counts[code] = counts.get(code, 0) + 1
                else:
                    counts[code] = counts.get(code, 0) + 1
    ranked = sorted(counts.items())
    return ranked, sum(counts.values()), total_ok


REFUSAL_RE = re.compile(
    r"refus|Refus|REFUS|invalid|Invalid|INVALID|negat|Negat|NEGAT"
    r"|deny|Deny|DENY")


def recipe_row(path):
    """(covers, ckr set, refusal hits) mined from one recipe spec."""
    text = path.read_text()
    covers = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("{- |"):
            covers = stripped[4:].strip()
            if covers.endswith("-}"):
                covers = covers[:-2].strip()
            break
    ckr = sorted(set(re.findall(r"\b(%s)\b" % CODE_RE, text)))
    ckr = [code for code in ckr if code != "CKR_OK"]
    refusals = len(REFUSAL_RE.findall(text))
    return covers, ckr, refusals


# ---------- 63 tally (via the single-authority gate) ----------

def load_rv_gate():
    spec = importlib.util.spec_from_file_location("rv_gate", RV_GATE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def tally_63():
    """(spec_n, ctor_n, arm_n, inc_n, hdr_match, hdr_n).

    Reuses the single-authority gate's own readers, so the equation
    the doc states is the equation the gate enforces. Any mismatch
    fails loudly here instead of printing a split tally.
    """
    gate = load_rv_gate()
    spec_names = json.loads(CODES.read_text())["codes"]
    ctors, arms, arm_vals = gate._generated_sets()
    inc_vals = gate._inc_vals()
    hdr_vals = gate._hdr_vals()
    errs = gate.validate(spec_names, ctors, arms, arm_vals, inc_vals,
                         hdr_vals, *gate._prod_lits(), gate._vals_vals(),
                         gate._hand_defines())
    if errs:
        raise MatrixError("63 tally split: %s" % "; ".join(errs[:3]))
    matched = sum(1 for code in spec_names
                  if arm_vals.get(code) == hdr_vals.get(code)
                  and inc_vals.get(code) == hdr_vals.get(code))
    return (len(spec_names), len(ctors), len(arms), len(inc_vals),
            matched, len(hdr_vals))

# ---------- collection ----------

TAG_TABLE = {"CryptoBadKey": "badKeyCode",
             "CryptoBadParam": "badParamCode",
             "CryptoResourceGone": "resourceGoneCode"}

TABLE_TAG = {"badKeyCells": "CryptoBadKey",
             "badParamCells": "CryptoBadParam",
             "goneCells": "CryptoResourceGone"}


def occurrence_role(name, line):
    """Classify one mined identifier occurrence.

    Only a binding that opens the line under the mined name counts
    as a definition; a use inside another binding stays a call site.
    """
    stripped = line.strip()
    if stripped.startswith("--"):
        return "comment"
    if stripped.startswith("import ") or " import " in stripped:
        return "import"
    if re.match(r"^,\s*%s\s*([,)])?\s*(--|$)" % re.escape(name),
                 stripped):
        return "export"
    if re.match(r"^\(\s*%s\b" % re.escape(name), stripped):
        return "export"
    if re.match(r"^%s\s*::" % re.escape(name), stripped):
        return "signature"
    if re.match(r"^%s(\s+\S.*)?=" % re.escape(name), stripped):
        return "definition"
    return "call site"


def spec_row_line(text, table, fid):
    """Live line number of the `(fid, code)` row inside a spec table."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines)
                 if re.match(r"^%s\s*=\s*$" % table, line))
    for i in range(start, len(lines)):
        if re.search(r"\(%s," % re.escape(fid), lines[i]):
            return i + 1
    raise MatrixError("row %s.%s not found" % (table, fid))


def collect():
    """Mine every input; fail loudly on any inconsistency."""
    data = {}
    snap_sections, _ = parse_snapshot(SNAPSHOT.read_text())
    data["snap"] = snap_sections
    tax_sections, _ = parse_snapshot(TAXONOMY.read_text())
    data["tax"] = tax_sections
    cells, _ = parse_cells(snap_sections)
    data["cells"] = cells

    pin_text = ERRORPIN.read_text()
    cell_pin = parse_pin_literal(pin_text, "cell row count")
    data["cell_pin"] = cell_pin
    data["crypto_pin"] = parse_pin_literal(pin_text, "cryptoCode row count")
    if len(cells) != cell_pin:
        raise MatrixError("snapshot has %d cells, spec pins %d"
                          % (len(cells), cell_pin))
    if len(snap_sections.get("cryptoCode", [])) != data["crypto_pin"]:
        raise MatrixError("cryptoCode rows != pin %d" % data["crypto_pin"])
    tags = parse_sample_tags(pin_text)
    snap_tags = sorted(set(tag for _, tag in cells))
    if sorted(tags) != snap_tags:
        raise MatrixError("sample tags %s != snapshot tags %s"
                          % (sorted(tags), snap_tags))
    data["tags"] = tags

    interp_text = INTERPSPEC.read_text()
    data["interp_text"] = interp_text
    tables = parse_interp_tables(interp_text)
    data["interp"] = tables
    data["routed"], data["unrouted"] = parse_funnel_lists(interp_text)

    universe = parse_function_ids(REQUEST.read_text())
    data["universe"] = universe
    snap_fids = sorted(set(fid for fid, _ in cells),
                       key=universe.index)
    data["snap_fids"] = snap_fids
    for fid in snap_fids:
        if fid not in universe:
            raise MatrixError("snapshot fid outside universe: %s" % fid)
    for table, rows in tables.items():
        for fid, _ in rows:
            if fid not in universe:
                raise MatrixError("spec table %s fid outside universe: %s"
                                  % (table, fid))

    effect_text = EFFECT.read_text()
    data["crypto_tags"] = parse_crypto_tags(effect_text)
    effect_tables = parse_effect_tables(effect_text)
    data["effect"] = effect_tables
    arm_lines = {}
    for table, rows in effect_tables.items():
        for fid, _, lineno in rows:
            arm_lines[(table, fid)] = lineno
    data["arm_lines"] = arm_lines
    fixed = dict(parse_fixed_arms(effect_text))
    data["fixed_arms"] = fixed

    codes = json.loads(CODES.read_text())["codes"]
    data["codes"] = codes
    known = set(codes)
    for (fid, tag), code in cells.items():
        if code not in known:
            raise MatrixError("cell %s.%s cites unknown %s" % (fid, tag, code))
    for table, rows in tables.items():
        for fid, code in rows:
            if code not in known:
                raise MatrixError("spec %s.%s cites unknown %s"
                                  % (table, fid, code))

    # Gap sets (all derived, nothing hand-listed).
    data["gaps"] = [(fid, tag) for fid in snap_fids for tag in tags
                    if (fid, tag) not in cells]
    interp_cells = set()
    for table, rows in tables.items():
        for fid, _ in rows:
            interp_cells.add((fid, TABLE_TAG[table]))
    data["auth_gaps"] = sorted(interp_cells - set(cells),
                               key=lambda coord: (universe.index(coord[0]),
                                                  tags.index(coord[1])))
    auth_fids = sorted(set(fid for fid, _ in data["auth_gaps"]),
                       key=universe.index)
    data["auth_fids"] = auth_fids
    data["fid_class"] = [fid for fid in universe if fid not in snap_fids]
    data["tag_class"] = [tag for tag in data["crypto_tags"]
                         if tag not in tags]

    data["tally"] = tally_63()

    prod = prod_files()
    data["remaps"] = check_remaps(prod)
    crypto_hits = mine(r"\bcryptoCode\b", prod)
    data["crypto_hits"] = [(rel, lineno, line, occurrence_role("cryptoCode", line))
                           for rel, lineno, line, _ in crypto_hits]
    interp_hits = mine(r"\binterpretError\b", prod)
    data["interp_hits"] = [(rel, lineno, line,
                            occurrence_role("interpretError", line))
                           for rel, lineno, line, _ in interp_hits]
    data["mkdeny"] = code_lines_only(
        mine(r"mkDeny\s+(%s)" % CODE_RE, prod))
    data["keydeny"] = code_lines_only(
        mine(r"KeyDeny\s+(%s)" % CODE_RE, prod))
    stepout_all = code_lines_only(
        mine(r"StepOutcome\s+(%s)" % CODE_RE, prod))
    data["stepout_ok"] = sum(1 for _, _, _, match in stepout_all
                             if match.group(1) == "CKR_OK")
    data["stepout"] = [hit for hit in stepout_all
                       if hit[3].group(1) != "CKR_OK"]
    data["rejcode_lit"] = code_lines_only(
        mine(r"rejCode\s*=\s*(%s)" % CODE_RE, prod))
    data["rejcode_all"] = code_lines_only(mine(r"\brejCode\s*=", prod))
    for label in ("mkdeny", "keydeny", "stepout", "rejcode_lit"):
        for rel, lineno, _, match in data[label]:
            if match.group(1) not in known:
                raise MatrixError("%s %s:%d cites unknown %s"
                                  % (label, rel, lineno, match.group(1)))
    data["stdrv"] = mine(r"stdRvOf\s+(%s)" % CODE_RE, prod)
    data["rvof"] = mine(r"\brvOf\s+(%s)" % CODE_RE, prod)
    data["rctorv"] = mine(r"returnCodeToRV\s+(%s)" % CODE_RE, prod)
    data["aliases"] = mine(r"^(ckr[A-Z]\w*)\s*=\s*stdRvOf\s+(%s)"
                           % CODE_RE, prod)

    cbits = sorted((REPO / "cbits").glob("*.c")) + \
        sorted((REPO / "cbits").glob("*.h")) + \
        sorted((REPO / "cbits").glob("*.inc"))
    data["cbits"] = [(str(path.relative_to(REPO)),
                      sorted(set(re.findall(r"\b(CKR_[A-Z0-9_]+)\b",
                                            path.read_text()))),
                      len(re.findall(r"\bCKR_[A-Z0-9_]+\b",
                                     path.read_text())))
                     for path in cbits]

    recipes = sorted(RECIPES.glob("Recipe*Spec.hs"))
    if not recipes:
        raise MatrixError("no recipe specs found")
    data["recipes"] = [(path.name,) + recipe_row(path) for path in recipes]
    data["opspec"] = ckr_histogram([OP_SPEC])
    km_files = sorted((REPO / KM_GLOB).glob("*.hs"))
    km_spec = REPO / "tests" / "model" / "KeyManagementSpec.hs"
    if km_spec.exists():
        km_files = [km_spec] + km_files
    data["km_files"] = [str(path.relative_to(REPO)) for path in km_files]
    data["km_hist"] = [(str(path.relative_to(REPO)),) + ckr_histogram([path])
                       for path in km_files]
    return data

# ---------- rendering ----------

def cell_text(text):
    """Make mined text safe inside a markdown table cell."""
    return text.replace("|", "\\|").replace("`", "'")


def short(text, width=110):
    text = cell_text(text)
    return text if len(text) <= width else text[:width - 1] + "…"


def render(data):
    """Full doc text from collected data (deterministic bytes)."""
    cells = data["cells"]
    tags = data["tags"]
    snap_fids = data["snap_fids"]
    out = []
    add = out.append

    add("# CKR-by-operation matrix")
    add("")
    add("<!-- GENERATED by scripts/generate-ckr-matrix.py - DO NOT EDIT. -->")
    add("")
    add("Scope: the %d per-function cells pinned in" % len(cells))
    add("`tests/fixtures/code-snapshot.txt` ([cell]), across %d function"
        % len(snap_fids))
    add("identities and %d crypto-error tags. Every coordinate outside" % len(tags))
    add("those %d is a named gap below, never an implied value: the" % len(cells))
    add("matrix states no code for any gap.")
    add("")
    add("Sources (all parsed as text, nothing evaluated as Haskell):")
    add("`tests/fixtures/code-snapshot.txt`, `tests/fixtures/taxonomy.txt`,")
    add("`spec/return-codes.json`, `tests/model/ErrorPinSpec.hs`,")
    add("`tests/model/ErrorInterpSpec.hs`, `core/Haskoki/Request.hs`,")
    add("`core/Haskoki/Operation/Effect.hs`, the production roots")
    add("(`core/`, `src/`, `ffi/`, `app/`), `tests/recipes/Recipe*Spec.hs`,")
    add("`tests/model/OperationSpec.hs`, and `tests/model/KeyManagement*`.")
    add("")
    add("## Pinned cells (%d)" % len(cells))
    add("")
    add("Rows follow `FunctionId` declaration order in")
    add("`core/Haskoki/Request.hs`. Each cell is asserted live by")
    add("`casePerFunctionCells` in `tests/model/ErrorPinSpec.hs` against")
    add("`cryptoCode`, which delegates to `interpretError` (see the serving")
    add("inventory); every served cell routes a `GotCryptoError` finisher")
    add("through `interpretError`, whose call sites are listed below.")
    add("")
    add("| Function | %s |" % " | ".join("`%s`" % tag for tag in tags))
    add("| --- | %s |" % " | ".join("---" for _ in tags))
    gap_of = {}
    for number, coord in enumerate(data["gaps"], 1):
        gap_of[coord] = "GAP-%d" % number
    for fid in snap_fids:
        row = []
        for tag in tags:
            if (fid, tag) in cells:
                row.append("`%s`" % cells[(fid, tag)])
            else:
                row.append("`%s`" % gap_of[(fid, tag)])
        add("| `%s` | %s |" % (fid, " | ".join(row)))
    add("")

    add("## Gap register")
    add("")
    add("Three gap kinds. In-scope gaps sit inside the %d x %d frame the"
        % (len(snap_fids), len(tags)))
    add("snapshot spans; auth-delta gaps are pinned by the interpreter")
    add("spec but outside the snapshot; the two classes name every")
    add("remaining coordinate.")
    add("")
    add("### In-scope gaps (%d)" % len(data["gaps"]))
    add("")
    add("Each gap names the code-table arm that serves the coordinate; the")
    add("arm value is not restated here. The snapshot states nothing for")
    add("these cells, so the matrix shows a gap marker instead of a code.")
    add("")
    add("| Gap | Cell | Serving arm |")
    add("| --- | --- | --- |")
    for number, (fid, tag) in enumerate(data["gaps"], 1):
        table = TAG_TABLE[tag]
        lineno = data["arm_lines"][(table, fid)]
        add("| `GAP-%d` | `%s.%s` | `%s:%d` (`%s` arm) |"
            % (number, fid, tag,
               "core/Haskoki/Operation/Effect.hs", lineno, table))
    add("")

    add("### Auth-delta gaps (%d)" % len(data["auth_gaps"]))
    add("")
    add("The snapshot holds no row for the %d authenticated-wrap"
        % len(data["auth_fids"]))
    add("identities (%s); their cells are pinned by" % ", ".join(
        "`%s`" % fid for fid in data["auth_fids"]))
    add("`tests/model/ErrorInterpSpec.hs` rows and served by code-table")
    add("arms, so each one is a gap with pins elsewhere.")
    add("")
    add("| Gap | Cell | Interpreter-spec row | Code-table arm |")
    add("| --- | --- | --- | --- |")
    table_of = {tag: table for table, tag in TABLE_TAG.items()}
    for number, (fid, tag) in enumerate(data["auth_gaps"], 1):
        table = table_of[tag]
        spec_line = spec_row_line(data["interp_text"], table, fid)
        arm_line = data["arm_lines"][(TAG_TABLE[tag], fid)]
        add("| `GAP-AUTH-%d` | `%s.%s` | `%s:%d` | `%s:%d` |"
            % (number, fid, tag, "tests/model/ErrorInterpSpec.hs",
               spec_line, "core/Haskoki/Operation/Effect.hs", arm_line))
    add("")

    add("### Out-of-scope classes")
    add("")
    add("Function class: %d of %d identities sit outside the snapshot's %d."
        % (len(data["fid_class"]), len(data["universe"]), len(snap_fids)))
    auth_set = set(data["auth_fids"])
    listed = ["`%s`" % fid + (" (auth-delta rows above)" if fid in auth_set
                              else "")
              for fid in data["fid_class"]]
    add("")
    add(", ".join(listed) + ".")
    add("")
    add("Tag class: %d of %d crypto-error tags sit outside the snapshot's %d."
        % (len(data["tag_class"]), len(data["crypto_tags"]), len(tags)))
    add("Each maps through one fid-independent `interpretError` arm; the")
    add("mapping is pinned under `F_GetInfo` by `caseCryptoCodes`, never")
    add("per function, so the arm value is not restated here.")
    add("")
    add("| Tag | `interpretError` arm |")
    add("| --- | --- |")
    for tag in data["tag_class"]:
        lineno = data["fixed_arms"].get(tag, 0)
        add("| `%s` | `%s:%d` |" % (tag,
                                    "core/Haskoki/Operation/Effect.hs",
                                    lineno))
    add("")

    add("## Snapshot companions")
    add("")
    add("Same snapshot file, outside [cell]: the collapsing `cryptoCode`")
    add("rows, the taxonomy rows, and the init-deny pins.")
    add("")
    add("| Section | Key | Value |")
    add("| --- | --- | --- |")
    for section in ("cryptoCode", "encode", "denyInit", "denyReason"):
        rows = data["snap"].get(section, []) + data["tax"].get(section, [])
        for key, value in rows:
            add("| `%s` | `%s` | `%s` |"
                % (section, cell_text(key), cell_text(value)))
    add("")

    per_tag = [(tag, sum(1 for (_, found) in cells if found == tag))
               for tag in tags]
    add("## %d / %d reconciliation"
        % (len(cells), sum(len(rows) for rows in data["interp"].values())))
    add("")
    add("Snapshot cells: %d = %s over %d identities; the spec pin is %d"
        % (len(cells), " + ".join(str(count) for _, count in per_tag),
           len(snap_fids), data["cell_pin"]))
    add("(`cell row count` in `tests/model/ErrorPinSpec.hs`); delta: none.")
    add("The generator refuses to render on a split, so a drift between")
    add("the snapshot and the pin fails the gate instead of reaching")
    add("this doc silently.")
    add("")
    interp_counts = " + ".join(str(len(data["interp"][table]))
                               for table in ("badKeyCells", "badParamCells",
                                             "goneCells"))
    interp_fids = set(fid for rows in data["interp"].values()
                      for fid, _ in rows)
    add("Interpreter-spec rows: %d = %s over %d identities; delta vs the"
        % (sum(len(rows) for rows in data["interp"].values()),
           interp_counts, len(interp_fids)))
    add("snapshot: +%d, exactly the auth-delta gaps above."
        % len(data["auth_gaps"]))
    add("")
    arm_notes = []
    for table in ("badKeyCode", "badParamCode", "resourceGoneCode"):
        rows = data["effect"][table]
        distinct = sum(1 for _, code, _ in rows
                       if code != "CKR_GENERAL_ERROR")
        arm_notes.append("`%s` %d (%d distinct + %d collapse)"
                         % (table, len(rows), distinct,
                            len(rows) - distinct))
    add("Code-table arms: %s. Every snapshot cell equals its"
        % "; ".join(arm_notes))
    add("code-table arm (asserted live by `casePerFunctionCells`); every")
    add("interpreter-spec row equals its arm (asserted live by the")
    add("per-function cases in `tests/model/ErrorInterpSpec.hs`).")
    add("")

    spec_n, ctor_n, arm_n, inc_n, matched, _ = data["tally"]
    add("## 63 tally")
    add("")
    add("spec names (%d) == Generated ctors (%d) == mapping arms (%d)"
        % (spec_n, ctor_n, arm_n))
    add("== served asserts (%d); header numerics agree on %d of %d."
        % (inc_n, matched, spec_n))
    add("Numerics flow from `spec/vendor/pkcs11.h`; the equation reuses the")
    add("readers of `scripts/check-rv-generated.py`, and that gate stays")
    add("the authority (re-run it). The generator refuses to render on a")
    add("split tally.")
    add("")

    add("## Negative-test inventory")
    add("")
    add("Mining rule, applied live at generation time: a recipe spec")
    add("matches when it cites a `CKR_` literal or a refusal keyword")
    add("(`refus`, `invalid`, `negat`, `deny` in any case); `CKR_OK` cites")
    add("never count. Counts below are occurrence counts over the live")
    add("tree, not carried-over figures.")
    add("")
    add("| Recipe spec | Covers | Codes cited | Refusal hits |")
    add("| --- | --- | --- | --- |")
    broad = 0
    bearing = 0
    for name, covers, ckr, refusals in data["recipes"]:
        if refusals > 0 or ckr:
            broad += 1
        if ckr:
            bearing += 1
        codes = " ".join("`%s`" % code for code in ckr) if ckr else "—"
        add("| `%s` | %s | %s | %d |"
            % (name, short(covers, 70) or "—", codes, refusals))
    add("")
    add("%d recipe specs; %d match the rule; %d cite codes; %d are"
        % (len(data["recipes"]), broad, bearing,
           len(data["recipes"]) - bearing))
    add("predicate-only (refusal keywords, no `CKR_` literal).")
    add("")
    op_hist, op_total, op_ok = data["opspec"]
    add("`tests/model/OperationSpec.hs` denial cites: %d non-OK literal"
        % op_total)
    add("occurrences (`CKR_OK` cites: %d, shown for scale, never counted"
        % op_ok)
    add("as negatives).")
    add("")
    add("| Code | Occurrences |")
    add("| --- | --- |")
    for code, count in op_hist:
        add("| `%s` | %d |" % (code, count))
    add("")
    km_total = sum(total for _, _, total, _ in data["km_hist"])
    add("Key-management specs: %d non-OK literal occurrences across %d"
        % (km_total, len(data["km_hist"])))
    add("files (per-file code sets cited, `CKR_OK` excluded).")
    add("")
    add("| Spec file | Non-OK occurrences | Codes cited |")
    add("| --- | --- | --- |")
    for rel, hist, total, _ in data["km_hist"]:
        codes = " ".join("`%s`" % code for code, _ in hist) if hist else "—"
        add("| `%s` | %d | %s |" % (rel, total, codes))
    add("")
    add("## Serving-code inventory")
    add("")
    add("How each matrix cell reaches the wire, and what the snapshot pin")
    add("cannot see. Production roots mined: `core/`, `src/`, `ffi/`,")
    add("`app/` (block comments blanked, line numbers re-resolved at")
    add("generation time).")
    add("")
    crypto_calls = [hit for hit in data["crypto_hits"]
                    if hit[3] == "call site"]
    add("### `cryptoCode` (%d production occurrences, %d call sites)"
        % (len(data["crypto_hits"]), len(crypto_calls)))
    add("")
    add("The definition delegates to the interpreter; production routes")
    add("call `interpretError` directly instead. The absence is pinned")
    add("textually by `caseFunnel` (see below).")
    add("")
    add("| Occurrence | Role | Line |")
    add("| --- | --- | --- |")
    for rel, lineno, line, role in data["crypto_hits"]:
        add("| `%s:%d` | %s | `%s` |" % (rel, lineno, role, short(line)))
    add("")
    interp_calls = [hit for hit in data["interp_hits"]
                    if hit[3] == "call site"]
    tag_only = [hit for hit in interp_calls if "show (" in hit[2]]
    delegate = [hit for hit in interp_calls
                if hit[2].startswith("cryptoCode ")]
    served = [hit for hit in interp_calls
              if "show (" not in hit[2]
              and not hit[2].startswith("cryptoCode ")]
    add("### `interpretError` (%d call sites: %d serving, %d tag-only,"
        % (len(interp_calls), len(served), len(tag_only)))
    add("%d delegate)" % len(delegate))
    add("")
    add("Every production call site passes `TyCrypto`. Call sites whose")
    add("line wraps the result in `show` render a tag string for records;")
    add("the delegate line serves only through `cryptoCode` (%d production"
        % len(crypto_calls))
    add("call sites above); the rest serve the code at the edge.")
    add("")
    add("| Occurrence | Role | Line |")
    add("| --- | --- | --- |")
    for rel, lineno, line, role in data["interp_hits"]:
        mark = role
        if role == "call site":
            if line.startswith("cryptoCode "):
                mark = "call site (delegate)"
            elif "show (" in line:
                mark = "call site (tag-only)"
            else:
                mark = "call site (serving)"
        add("| `%s:%d` | %s | `%s` |" % (rel, lineno, mark, short(line)))
    add("")
    add("`caseFunnel` in `tests/model/ErrorInterpSpec.hs` pins")
    add("`cryptoCode`-absence over %d files (%d routed + %d unrouted) and"
        % (len(data["routed"]) + len(data["unrouted"]),
           len(data["routed"]), len(data["unrouted"])))
    add("`interpretError`-presence over the routed ones. Routed:")
    add("")
    add(", ".join("`%s`" % path for path in data["routed"]) + ".")
    add("")
    add("Unrouted:")
    add("")
    add(", ".join("`%s`" % path for path in data["unrouted"]) + ".")
    add("")
    add("The funnel pin cannot see direct-code `StepOutcome`/`rejCode`")
    add("literals (denial-leg identity by review); those follow.")
    add("")
    add("### Denial literals (direct-code)")
    add("")
    add("Direct-code denials choose their code at construction; `TyDeny`")
    add("projects it unchanged (`sdCode`), so the funnel pin cannot see")
    add("them. Shapes mined live, per file:")
    add("")
    for label, title in (("mkdeny", "`mkDeny` literals"),
                         ("keydeny", "`KeyDeny` literals"),
                         ("stepout", "`StepOutcome` literals")):
        hits = data[label]
        note = ""
        if label == "stepout":
            note = "; %d `CKR_OK` success outcomes excluded" % data[
                "stepout_ok"]
        add("#### %s (%d sites%s)" % (title, len(hits), note))
        add("")
        add("| File | Sites | Codes |")
        add("| --- | --- | --- |")
        for rel, group in per_file_aggregate(hits).items():
            codes = sorted(set(match.group(1) for _, _, match in group))
            add("| `%s` | %d | %s |"
                % (rel, len(group),
                   " ".join("`%s`" % code for code in codes)))
        add("")
    combined = (data["mkdeny"] + data["keydeny"] + data["stepout"] +
                data["rejcode_lit"])
    add("Grand per-code histogram across all four denial shapes (%d):"
        % len(combined))
    add("")
    add("| Code | Occurrences |")
    add("| --- | --- | --- |")
    for code, count in histogram(combined):
        add("| `%s` | %d |" % (code, count))
    add("")
    passed = len(data["rejcode_all"]) - len(data["rejcode_lit"])
    add("### `rejCode` (%d literals + %d pass-throughs)"
        % (len(data["rejcode_lit"]), passed))
    add("")
    add("Pass-through assignments (`rejCode = <name>`) carry a code decided")
    add("upstream; literals decide here.")
    add("")
    add("| Occurrence | Code |")
    add("| --- | --- |")
    for rel, lineno, _, match in data["rejcode_lit"]:
        add("| `%s:%d` | `%s` |" % (rel, lineno, match.group(1)))
    add("")
    add("### Remap tables")
    add("")
    add("Every name below resolved to at least one production definition")
    add("at generation time; a dead pointer fails the generator by name.")
    add("`mentions` counts every occurrence, definitions included.")
    add("")
    add("| Remap | Definitions | Mentions |")
    add("| --- | --- | --- |")
    prod = prod_files()
    for name, sites in data["remaps"].items():
        mentions = len(mine(r"\b%s\b" % re.escape(name), prod))
        add("| `%s` | %s | %d |"
            % (name, ", ".join("`%s:%d`" % site for site in sites),
               mentions))
    add("")
    add("### Numeric edge")
    add("")
    add("`ReturnCode` reaches the wire only through `returnCodeToRV` (see")
    add("the 63 tally); `rvOf`/`stdRvOf` wrap it as `CULong`.")
    add("Literal-code uses mined live: `stdRvOf` %d, `rvOf` %d,"
        % (len(data["stdrv"]), len(data["rvof"])))
    add("`returnCodeToRV` %d; every other use passes a decided code."
        % len(data["rctorv"]))
    add("")
    add("Boundary aliases (`ckr* = stdRvOf <code>`):")
    add("")
    add("| Alias | Code | Occurrence |")
    add("| --- | --- | --- |")
    for rel, lineno, _, match in data["aliases"]:
        add("| `%s` | `%s` | `%s:%d` |"
            % (match.group(1), match.group(2), rel, lineno))
    add("")
    add("C-side `CKR_` mining (`cbits/`; numerics come from the generated")
    add("`.inc` parity files, see the tally):")
    add("")
    add("| C file | Occurrences | Distinct codes |")
    add("| --- | --- | --- |")
    for rel, codes, count in data["cbits"]:
        if count == 0:
            continue
        shown = " ".join("`%s`" % code for code in codes)
        add("| `%s` | %d | %s |" % (rel, count, shown))
    add("")

    add("Regenerate with `python3 scripts/generate-ckr-matrix.py`;")
    add("`--check` fails on any drift.")
    add("")
    return "\n".join(out).encode("utf-8")

# ---------- command line ----------

def fail(msg):
    print("generate-ckr-matrix: FAIL: %s" % msg)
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
    print("generate-ckr-matrix: ok: doc matches the pinned artifacts")
    return 0


def run_generate():
    try:
        want = render(collect())
    except MatrixError as exc:
        return fail(str(exc))
    OUT.write_bytes(want)
    print("generate-ckr-matrix: wrote %s" % OUT.relative_to(REPO))
    return 0


def self_test():
    bad = []

    def expect(name, cond, detail=""):
        print("%s %s: %s" % ("ok  " if cond else "FAIL", name, detail))
        if not cond:
            bad.append(name)

    def raises(name, func, *args):
        try:
            func(*args)
        except MatrixError:
            expect(name, True)
        else:
            expect(name, False, "no error raised")

    good_snap = ("[cell]\nF_Sign.CryptoBadKey = CKR_FUNCTION_FAILED\n"
                 "[cryptoCode]\nCryptoFailed = CKR_GENERAL_ERROR\n")
    sections, _ = parse_snapshot(good_snap)
    expect("snapshot-ok", sections["cell"] ==
           [("F_Sign.CryptoBadKey", "CKR_FUNCTION_FAILED")])
    raises("snapshot-bad-line", parse_snapshot, "[cell]\nno-equals-here\n")
    raises("snapshot-dup-key", parse_snapshot,
           "[cell]\nF_Sign.CryptoBadKey = CKR_OK\n"
           "F_Sign.CryptoBadKey = CKR_OK\n")
    cells, _ = parse_cells(sections)
    expect("cells-ok", cells == {("F_Sign", "CryptoBadKey"):
                                 "CKR_FUNCTION_FAILED"})
    raises("cells-bad-key", parse_cells,
           {"cell": [("F_Sign", "CKR_OK")]})
    raises("cells-bad-value", parse_cells,
           {"cell": [("F_Sign.CryptoBadKey", "NOPE")]})

    pin_src = '  assertEqual "cell row count" 79 (length cells)\n'
    expect("pin-ok", parse_pin_literal(pin_src, "cell row count") == 79)
    raises("pin-missing", parse_pin_literal, "nothing here\n",
           "cell row count")
    raises("pin-duplicate", parse_pin_literal, pin_src + pin_src,
           "cell row count")

    mini_cells = {("F_A", "Tx"): "CKR_OK", ("F_B", "Tx"): "CKR_OK",
                  ("F_B", "Ty"): "CKR_OK"}
    mini_gaps = [(fid, tag) for fid in ("F_A", "F_B")
                 for tag in ("Tx", "Ty") if (fid, tag) not in mini_cells]
    expect("gap-math", mini_gaps == [("F_A", "Ty")])

    interp_src = ("badKeyCells =\n  [ (F_Sign, CKR_FUNCTION_FAILED)\n"
                  "  , (F_Verify, CKR_FUNCTION_FAILED)\n  ]\n"
                  "badParamCells =\n  [ (F_Sign, CKR_DATA_LEN_RANGE)\n  ]\n"
                  "goneCells =\n  [ (F_Sign, CKR_DEVICE_ERROR)\n  ]\n")
    tables = parse_interp_tables(interp_src)
    expect("interp-ok", tables["badKeyCells"] ==
           [("F_Sign", "CKR_FUNCTION_FAILED"),
            ("F_Verify", "CKR_FUNCTION_FAILED")])
    raises("interp-dup-fid", parse_interp_tables,
           interp_src.replace("(F_Verify,", "(F_Sign,"))

    funnel_src = ("caseFunnel :: IO ()\ncaseFunnel = do\n"
                  "  let routed =\n        [ \"core/A.hs\"\n        ]\n"
                  "      unrouted =\n        [ \"src/B.hs\"\n        ]\n")
    routed, unrouted = parse_funnel_lists(funnel_src)
    expect("funnel-ok", routed == ["core/A.hs"] and
           unrouted == ["src/B.hs"])

    fid_src = ("data FunctionId\n  = F_GetInfo\n  -- note\n"
               "  | F_Sign\n  deriving (Eq)\n")
    expect("fids-ok", parse_function_ids(fid_src) ==
           ["F_GetInfo", "F_Sign"])
    raises("fids-junk", parse_function_ids,
           "data FunctionId\n  = F_GetInfo\n  ???\n")

    tag_src = ("data CryptoError\n  = CryptoFailed !String\n"
               "  | CryptoBadKey !String !String\n  deriving (Eq)\n")
    expect("tags-ok", parse_crypto_tags(tag_src) ==
           ["CryptoFailed", "CryptoBadKey"])

    effect_src = ("badKeyCode :: FunctionId -> ReturnCode\n"
                  "badKeyCode fid = case fid of\n"
                  "  F_Sign -> CKR_FUNCTION_FAILED\n"
                  "badParamCode :: FunctionId -> ReturnCode\n"
                  "badParamCode fid = case fid of\n"
                  "  F_Sign -> CKR_DATA_LEN_RANGE\n"
                  "resourceGoneCode :: FunctionId -> ReturnCode\n"
                  "resourceGoneCode fid = case fid of\n"
                  "  F_Sign -> CKR_DEVICE_ERROR\n")
    effect = parse_effect_tables(effect_src)
    expect("effect-ok", effect["badKeyCode"] ==
           [("F_Sign", "CKR_FUNCTION_FAILED", 3)])

    expect("role-def",
           occurrence_role("cryptoCode", "cryptoCode _fid e = foo") ==
           "definition")
    expect("role-sig",
           occurrence_role("cryptoCode", "cryptoCode :: X -> Y") ==
           "signature")
    expect("role-import",
           occurrence_role("cryptoCode", "import X (cryptoCode)") ==
           "import")
    expect("role-export",
           occurrence_role("cryptoCode", "  , cryptoCode") == "export")
    expect("role-comment",
           occurrence_role("cryptoCode", "-- cryptoCode note") == "comment")
    expect("role-call",
           occurrence_role("interpretError",
                           "  code = interpretError fid err") == "call site")

    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        top = Path(tmp) / "Top.hs"
        top.write_text("toCryptoError :: A -> B\n"
                       "toCryptoError x = y x\n")
        local = Path(tmp) / "Local.hs"
        local.write_text("outer = inner\n  where\n"
                         "    rejectDeny d = zap d\n")
        paths = [top, local]
        expect("defs-top", def_sites("toCryptoError", paths) != [])
        expect("defs-local", def_sites("rejectDeny", paths) != [])
        saved = list(REMAP_NAMES)
        try:
            globals()["REMAP_NAMES"] = ["toCryptoError", "rejectDeny"]
            check_remaps(paths)
            expect("remaps-resolve", True)
            globals()["REMAP_NAMES"] = ["noSuchRemap"]
            raises("remaps-dead", check_remaps, paths)
        finally:
            globals()["REMAP_NAMES"] = saved

    nested = "code {- outer {- inner -} still -} code\nnext\n"
    expect("strip-nested", strip_blocks(nested) ==
           "code                               code\nnext\n")
    expect("strip-unbalanced", strip_blocks("code {- open\nnext\n") ==
           "code {- open\nnext\n")
    expect("strip-newlines",
           strip_blocks("a\n{- x\n-}\nb\n").splitlines() ==
           ["a", "    ", "  ", "b"])

    with tempfile.TemporaryDirectory() as tmp:
        recipe = Path(tmp) / "RecipeDemoSpec.hs"
        recipe.write_text("{- | Demo recipe tests.\n-}\n"
                          "x = CKR_MECHANISM_INVALID\n"
                          "y = CKR_OK\n"
                          "-- refused inputs deny here\n")
        covers, ckr, refusals = recipe_row(recipe)
        expect("recipe-row", covers == "Demo recipe tests." and
               ckr == ["CKR_MECHANISM_INVALID"] and refusals == 3)
        hist, total, oks = ckr_histogram([recipe])
        expect("hist-ok", hist == [("CKR_MECHANISM_INVALID", 1)] and
               total == 1 and oks == 1)
        multi = Path(tmp) / "MultiSpec.hs"
        multi.write_text(
            "want = if valid then CKR_OK else CKR_ARGUMENTS_BAD\n"
            "-- CKR_MECHANISM_PARAM_INVALID, not CKR_ARGUMENTS_BAD.\n")
        hist, total, oks = ckr_histogram([multi])
        expect("hist-multi", hist == [("CKR_ARGUMENTS_BAD", 2),
                                      ("CKR_MECHANISM_PARAM_INVALID", 1)]
               and total == 3 and oks == 1)

    if bad:
        print("generate-ckr-matrix self-test: FAIL (%s)"
              % ", ".join(bad))
        return 1
    print("generate-ckr-matrix self-test: ok")
    return 0


def main(argv):
    if len(argv) > 1 and argv[1] == "--check":
        return run_check()
    if len(argv) > 1 and argv[1] == "--self-test":
        return self_test()
    if len(argv) > 1:
        print("usage: scripts/generate-ckr-matrix.py [--check|--self-test]",
              file=sys.stderr)
        return 2
    return run_generate()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
