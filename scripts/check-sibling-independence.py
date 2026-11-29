#!/usr/bin/env python3
"""Sibling-independence gate: product code never couples to the sibling
projects p11scope, pkcs11-check, and pkcs11-proxy-ng.

Scan set (positive list; everything else is out of scope by
construction):
  dirs:  src/ core/ ffi/ cbits/ app/ client/ (every file, any suffix)
  files: haskoki.cabal, Dockerfile, scripts/package-release.sh,
         scripts/make-release.sh

Detector: case-insensitive sibling tokens `p11scope`,
`pkcs11-check`, `pkcs11-proxy-ng`, plus separator-equivalent import
spellings (`pkcs11_check`, `pkcs11_proxy_ng`, dotted qualifiers).
Substring match, no word-boundary escape: a vendored path or a shim
soname carrying a token still counts as coupling.

Carve-outs (each pinned by a self-test control):
  * `p11Call` (the client lifecycle probe field) and the
    `restart-ledger checker` prose (the FFI standard printer) match no
    token; the detector stays silent on them.
  * Consumer areas -- tests/, the demo image + demo scripts,
    examples/release/ (whole directory), lane/diff scripts, CI lanes --
    legitimately reference siblings and sit outside the scan set.
  * The `tool_pins` block of scripts/package-release.sh holds version
    records in the release manifest, not runtime imports, so its
    provenance-record lines are exempt. Any other line inside the
    block range is an error (fail closed), as is a `tool_pins` block
    that never closes or any sibling token elsewhere in that script.

Usage: python3 scripts/check-sibling-independence.py [--self-test]
"""

import re
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

PRODUCT_DIRS = ("src", "core", "ffi", "cbits", "app", "client")
PRODUCT_FILES = ("haskoki.cabal", "Dockerfile",
                 "scripts/package-release.sh", "scripts/make-release.sh")
TOOL_PINS_FILE = "scripts/package-release.sh"

SIBLING_RE = re.compile(
    r"p11scope|pkcs11[-_.]check|pkcs11[-_.]proxy[-_.]ng",
    re.IGNORECASE,
)
# The block is emitted through shell echo lines, so the quotes may
# carry backslash escapes:  echo "  \"tool_pins\": {"
TOOL_PINS_OPEN_RE = re.compile(r'\\?"tool_pins\\?"\s*:\s*\{')
TOOL_PINS_CLOSE_RE = re.compile(r'^\s*(?:echo\s+")?\s*\},?"?\s*$')
# A provenance record: one full echo line emitting a JSON `"key":
# value` record, matched end to end (echo wrapper, escaped key,
# closing quote). The payload carries no bare quote, so a trailing
# `; ...` command appended past the closing quote never matches.
# Only these lines earn the carve-out.
TOOL_PINS_RECORD_RE = re.compile(
    r'^\s*echo\s+"\s*\\?"[\w.-]+\\?"\s*:'
    r'(?=(?:[^"\\]|\\.)*[^"\\\s])(?:[^"\\]|\\.)*"\s*$')


def is_scanned(rel):
    """True when the repo-relative posix path is in the scan set."""
    if rel in PRODUCT_FILES:
        return True
    return "/" in rel and rel.split("/", 1)[0] in PRODUCT_DIRS


def exempt_lines(rel, lines):
    """(exempt, errs). exempt holds the 1-based numbers of the
    tool_pins provenance lines of scripts/package-release.sh; errs is
    non-empty when the block opens but never closes, or when a line
    inside the block is not a provenance record."""
    if rel != TOOL_PINS_FILE:
        return set(), []
    exempt, errs, inside = set(), [], False
    for i, line in enumerate(lines, 1):
        if not inside:
            if TOOL_PINS_OPEN_RE.search(line):
                inside = True
                exempt.add(i)
            continue
        if TOOL_PINS_CLOSE_RE.match(line):
            exempt.add(i)
            inside = False
            continue
        if TOOL_PINS_RECORD_RE.match(line):
            exempt.add(i)
            continue
        errs.append("%s:%d: tool_pins block line is not a provenance "
                    "record (carve-out refused)" % (rel, i))
    if inside:
        errs.append("%s: tool_pins block opens but never closes "
                    "(carve-out refused)" % rel)
    return exempt, errs


def scan_text(rel, text):
    """(hits, errs) for one scanned file. Each hit is a
    (line_no, stripped_line, token) triple."""
    lines = text.splitlines()
    exempt, errs = exempt_lines(rel, lines)
    hits = []
    for i, line in enumerate(lines, 1):
        if i in exempt:
            continue
        m = SIBLING_RE.search(line)
        if m:
            hits.append((i, line.strip(), m.group(0)))
    return hits, errs


def collect_files(repo=REPO):
    """(paths, errs). Every regular file under the product dirs plus
    the listed product files, sorted; errs is non-empty when a product
    dir or file is missing."""
    paths, errs = [], []
    for dirname in PRODUCT_DIRS:
        root = repo / dirname
        if not root.is_dir():
            errs.append("product dir %s/ is missing" % dirname)
            continue
        paths.extend(p for p in sorted(root.rglob("*")) if p.is_file())
    for name in PRODUCT_FILES:
        if not (repo / name).is_file():
            errs.append("product file %s is missing" % name)
        else:
            paths.append(repo / name)
    return paths, errs


def scan_paths(repo, paths):
    """(errs, checked) for already-collected paths. NUL-bearing files
    are skipped as binary."""
    errs, checked = [], 0
    for path in paths:
        try:
            data = path.read_bytes()
        except OSError as e:
            errs.append("cannot read %s: %s" % (path, e))
            continue
        if b"\0" in data:
            continue
        rel = path.relative_to(repo).as_posix()
        hits, herrs = scan_text(
            rel, data.decode("utf-8", errors="replace"))
        errs += herrs
        for lineno, line, token in hits:
            errs.append("%s:%d: sibling reference %r (%s)"
                        % (rel, lineno, token, line[:120]))
        checked += 1
    return errs, checked


def check_tree(repo):
    """(errs, checked) for the product paths under repo."""
    paths, errs = collect_files(repo)
    scan_errs, checked = scan_paths(repo, paths)
    return errs + scan_errs, checked


def run_gate():
    errs, checked = check_tree(REPO)
    for e in errs:
        print("FAIL: " + e)
    if errs:
        return 1
    print("sibling-independence: ok (%d files scanned, no sibling "
          "references in product paths)" % checked)
    return 0


def self_test():
    bad = 0

    def expect_rejected(name, hits, errs):
        nonlocal bad
        if hits or errs:
            print("ok   control %s -> rejected" % name)
        else:
            print("FAIL control %s was accepted" % name)
            bad += 1

    def expect_accepted(name, hits, errs):
        nonlocal bad
        if not hits and not errs:
            print("ok   control %s -> accepted" % name)
        else:
            print("FAIL control %s was rejected: %r %r"
                  % (name, hits, errs))
            bad += 1

    def expect_scanned(name, rel):
        nonlocal bad
        if is_scanned(rel):
            print("ok   control %s -> in scan set" % name)
        else:
            print("FAIL control %s is outside the scan set (%s)"
                  % (name, rel))
            bad += 1

    def expect_unscanned(name, rel):
        nonlocal bad
        if not is_scanned(rel):
            print("ok   control %s -> outside scan set" % name)
        else:
            print("FAIL control %s is scanned (%s)" % (name, rel))
            bad += 1

    errs, checked = check_tree(REPO)
    if errs:
        print("FAIL: unmodified tree does not validate:")
        for e in errs[:5]:
            print("FAIL: baseline: " + e)
        return 1
    print("ok   baseline validates (%d files)" % checked)

    # Must-reject: every detector token fires on a product path.
    expect_rejected("sibling-ffi-import",
                    *scan_text("src/Probe.hs",
                               "module Probe where\n"
                               "foreign import ccall "
                               "\"pkcs11_check_init\"\n"
                               "  c_init :: IO CInt\n"))
    expect_rejected("sibling-hyphen-check",
                    *scan_text("core/probe.c",
                               "/* probe: mingulov/pkcs11-check */\n"))
    expect_rejected("sibling-proxy",
                    *scan_text("app/probe.hs",
                               "-- probe: pkcs11-proxy-ng consumer\n"))
    expect_rejected("sibling-scope",
                    *scan_text("ffi/probe.h",
                               "/* probe: p11scope observer */\n"))
    expect_rejected("sibling-underscore-proxy",
                    *scan_text("cbits/probe.c",
                               "/* probe: pkcs11_proxy_ng shim */\n"))
    expect_rejected("sibling-case-fold",
                    *scan_text("client/probe.hs",
                               "-- probe: PKCS11-CHECK reference\n"))
    expect_rejected("sibling-dotted-import",
                    *scan_text("src/Probe2.hs",
                               "-- probe: from pkcs11.check import "
                               "run\n"))

    # Must-reject: a sibling token in package-release.sh outside the
    # tool_pins block, and a block that never closes.
    expect_rejected("release-script-outside-pins",
                    *scan_text(TOOL_PINS_FILE,
                               "#!/usr/bin/env bash\n"
                               "CHECKER=pkcs11-check\n"))
    expect_rejected("release-script-unclosed-pins",
                    *scan_text(TOOL_PINS_FILE,
                               "#!/usr/bin/env bash\n"
                               "echo \"  \\\"tool_pins\\\": {\"\n"
                               "echo \"    \\\"checker\\\": {\\\"repo\\\": "
                               "\\\"mingulov/pkcs11-check\\\"}\"\n"))
    expect_rejected("release-pins-embedded-command",
                    *scan_text(TOOL_PINS_FILE,
                               "#!/usr/bin/env bash\n"
                               "echo \"  \\\"tool_pins\\\": {\"\n"
                               "  pkcs11-check --version\n"
                               "echo \"  },\"\n"))
    expect_rejected("release-pins-non-provenance-line",
                    *scan_text(TOOL_PINS_FILE,
                               "#!/usr/bin/env bash\n"
                               "echo \"  \\\"tool_pins\\\": {\"\n"
                               "echo done\n"
                               "echo \"  },\"\n"))
    # A pin echo line with a trailing shell command appended must not
    # earn the exemption: only the bare record line is provenance.
    expect_rejected("release-pins-trailing-command",
                    *scan_text(TOOL_PINS_FILE,
                               "#!/usr/bin/env bash\n"
                               "echo \"  \\\"tool_pins\\\": {\"\n"
                               "echo \"    \\\"checker\\\": {\\\"repo\\\": "
                               "\\\"mingulov/pkcs11-check\\\"},\"; "
                               "pkcs11-check --version\n"
                               "echo \"  },\"\n"))

    # Must-accept: the known false positives stay silent.
    expect_accepted("p11call-field",
                    *scan_text("client/src/Haskoki/Client/Lifecycle.hs",
                               "  { p11Call :: !String\n"))
    expect_accepted("ledger-checker-prose",
                    *scan_text("ffi/Haskoki/FFI/Standard.hs",
                               "-- restart-ledger checker.\n"
                               "-- | The checker's event strings.\n"))
    expect_accepted(
        "release-tool-pins-provenance",
        *scan_text(TOOL_PINS_FILE,
                   "#!/usr/bin/env bash\n"
                   "echo \"  \\\"tool_pins\\\": {\"\n"
                   "echo \"    \\\"checker\\\": {\\\"repo\\\": "
                   "\\\"mingulov/pkcs11-check\\\", \\\"pypi\\\": "
                   "\\\"pkcs11-check==0.3.1\\\"},\"\n"
                   "echo \"    \\\"proxy_demo\\\": {\\\"repo\\\": "
                   "\\\"mingulov/pkcs11-proxy-ng\\\"}\"\n"
                   "echo \"  },\"\n"
                   "echo done\n"))

    # Scan-set membership: product paths in, consumer areas out.
    for name, rel in (("product-src", "src/Foo.hs"),
                      ("product-core", "core/Foo.hs"),
                      ("product-ffi", "ffi/Foo.hs"),
                      ("product-cbits", "cbits/foo.c"),
                      ("product-app", "app/Main.hs"),
                      ("product-client", "client/src/Foo.hs"),
                      ("product-cabal", "haskoki.cabal"),
                      ("product-dockerfile", "Dockerfile"),
                      ("product-release-script",
                       "scripts/package-release.sh"),
                      ("product-make-release",
                       "scripts/make-release.sh")):
        expect_scanned(name, rel)
    for name, rel in (("consumer-tests", "tests/probe.py"),
                      ("consumer-demo-file", "docker/Dockerfile.demo"),
                      ("consumer-demo-script", "docker/haskoki-demo"),
                      ("consumer-release-example",
                       "examples/release/proxy-example/foo.py"),
                      ("consumer-check-example",
                       "examples/release/pkcs11-check/foo.py"),
                      ("consumer-lane-script",
                       "scripts/ci-pkcs11-lane.sh"),
                      ("consumer-ci-lane",
                       ".github/workflows/ci.yml")):
        expect_unscanned(name, rel)

    # End-to-end over synthetic trees: a tests/ consumer ref passes,
    # a src/ violation is caught with its path.
    def skeleton(root, extra):
        for dirname in PRODUCT_DIRS:
            (root / dirname).mkdir(parents=True, exist_ok=True)
        for name in PRODUCT_FILES:
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# probe skeleton\n")
        for rel, text in extra:
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        skeleton(root, [("tests/consumer.py",
                         "import pkcs11_check  # probe consumer\n")])
        errs, _ = check_tree(root)
        expect_accepted("tests-consumer-tree", [], errs)
        skeleton(root, [("src/Viol.hs",
                         "module Viol where\n"
                         "-- probe: pkcs11-proxy-ng link\n")])
        errs, _ = check_tree(root)
        if errs and any("src/Viol.hs" in e for e in errs):
            print("ok   control src-violation-tree -> rejected")
        else:
            print("FAIL control src-violation-tree was accepted: %r"
                  % (errs,))
            bad += 1
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        skeleton(root, [("scripts/make-release.sh",
                         "#!/bin/sh\nCHECKER=pkcs11-check\n")])
        errs, _ = check_tree(root)
        if errs and any("scripts/make-release.sh" in e for e in errs):
            print("ok   control make-release-holds-token -> rejected")
        else:
            print("FAIL control make-release-holds-token was accepted: %r"
                  % (errs,))
            bad += 1

    # Fixture drift: the live tree must still carry the realities the
    # controls pin, else they prove nothing.
    for rel, needle in (
            ("client/src/Haskoki/Client/Lifecycle.hs", "p11Call"),
            ("ffi/Haskoki/FFI/Standard.hs", "restart-ledger checker"),
            ("scripts/package-release.sh", "tool_pins")):
        try:
            live = (REPO / rel).read_text()
        except OSError:
            print("FAIL self-test fixture drifted (cannot read %s)"
                  % rel)
            bad += 1
            continue
        if needle not in live:
            print("FAIL self-test fixture drifted (lost %r in %s)"
                  % (needle, rel))
            bad += 1
    if not bad:
        print("sibling-independence self-test: ok")
    return 1 if bad else 0


if __name__ == "__main__":
    if "--self-test" in sys.argv[1:]:
        sys.exit(self_test())
    sys.exit(run_gate())
