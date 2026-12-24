#!/usr/bin/env python3
"""check-static-tables.py MODULE: the function tables stand in the file.

A scanner reads a module without running it (p11scope does). It can only
name the functions when each table is initialised data: one relocation for
every entry. Reads the symbols and relocations with readelf.
"""
import re
import subprocess
import sys

# symbol in cbits/exports.c -> pointers it holds
TABLES = {"g_list_240": 68, "g_list_30": 92, "g_list_31": 92,
          "g_list_32": 104, "g_ifaces": 6}


def readelf(flag, module):
    return subprocess.run(["readelf", "-W", flag, module], check=True,
                          capture_output=True, text=True).stdout


def main():
    module = sys.argv[1]
    symbols = {}
    for line in readelf("-s", module).splitlines():
        f = line.split()
        if len(f) == 8 and f[3] == "OBJECT" and f[7] in TABLES:
            symbols[f[7]] = (int(f[1], 16), int(f[2], 0))
    offsets = [int(line.split()[0], 16)
               for line in readelf("-r", module).splitlines()
               if re.match(r"[0-9a-f]{8,}\s", line) and "R_" in line]
    bad = 0
    for name, want in TABLES.items():
        if name not in symbols:
            print(f"FAIL: {name}: no such symbol in {module}")
            bad += 1
            continue
        start, size = symbols[name]
        got = sum(1 for o in offsets if start <= o < start + size)
        print(f"{name}: {got} of {want} pointers relocated in the file")
        bad += got != want
    if bad:
        print("FAIL: check-static-tables")
        return 1
    print("PASS: check-static-tables")
    return 0


if __name__ == "__main__":
    sys.exit(main())
