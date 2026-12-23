#!/usr/bin/env python3
"""Every *Spec/*Props module listed in a test suite is used by its Main.

A module left in `other-modules` but dropped from Main compiles while its
tests silently stop running.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    bad, seen = [], 0
    for cabal in (ROOT / "haskoki.cabal", ROOT / "client/haskoki-client.cabal"):
        for stanza in re.split(r"(?m)^(?=\S)", cabal.read_text()):
            head = re.match(r"test-suite\s+(\S+)", stanza)
            if not head:
                continue
            stanza = re.sub(r"(?m)^\s*--.*$", "", stanza)
            main_is = re.search(r"main-is:\s*(\S+)", stanza)[1]
            dirs = re.search(r"hs-source-dirs:\s*(.+)", stanza)[1].replace(",", " ").split()
            runner = next(p for d in dirs if (p := cabal.parent / d / main_is).is_file())
            code = re.sub(r"(?m)--.*$", "", runner.read_text())
            body = "\n".join(l for l in code.splitlines() if not l.startswith("import"))
            for mod in sorted(set(re.findall(r"\b(?:[A-Z]\w*\.)*[A-Z]\w*(?:Spec|Props)\b", stanza))):
                imported = re.search(rf"^import\s+(?:qualified\s+)?{re.escape(mod)}\b(.*)$", code, re.M)
                alias = imported and re.search(r"\bas\s+([\w.]+)", imported[1])
                names = {mod, alias[1] if alias else mod}
                seen += 1
                if not imported or not any(f"{n}." in body for n in names):
                    bad.append(f"{head[1]}: {mod} is listed but not run by {runner.name}")
    print("\n".join(bad) or f"{seen} spec modules are run by their suites")
    return 1 if bad or not seen else 0


if __name__ == "__main__":
    sys.exit(main())
