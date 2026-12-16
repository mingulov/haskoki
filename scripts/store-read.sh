#!/bin/sh
# scripts/store-read.sh -- shared-lock coherent receipt-store reader.
#
# SOURCED, never executed (frozen rule):
#   . scripts/store-read.sh
#   store_read <rev40> <tmpdir>
#
# Takes a SHARED flock on ws/evidence/bank-receipts/.admit.lock, resolves
# the <rev> symlink ONCE via os.readlink (the EXACT target bytes: shell
# $(readlink) strips trailing newlines, so a dangling "<rev>-run\n" pointer
# would otherwise resolve to the sibling "<rev>-run" and serve the WRONG
# generation -- the exact target is validated as a generation name instead:
# one trailing slash tolerated (the frozen pointer form), then a single
# "<rev>-<run-id>" component with no slashes and no line breaks; absolute,
# escaping, and newline-carrying targets refuse), reads generation.json
# `members:` (complete inventory, frozen
# schema extension), compares the on-disk generation dir against the
# declared inventory FIRST (a mismatch in EITHER direction -- an on-disk
# file the inventory omits, or a declared member absent from the disk --
# refuses with the frozen `store generation has unlisted member` tamper
# literal, BEFORE staged validation), then validates the
# STAGED MEMBERSHIP on the reconciled inventory (this stage: receipt.txt
# + generation.json are mandatory and nothing else is supported -- the
# fingerprint joins at stage 5) plus the COMPLETE declared inventory
# (every member present and a REGULAR file -- never a symlink, dir, or
# fifo) BEFORE copying anything, then COPIES EXACTLY the listed members
# to the caller tmpdir, then unlocks. Callers read the COPY (immune
# forever, no fd lifetimes).
store_read() {
  _sr_rev=${1:-}
  _sr_tmp=${2:-}
  if [ -z "$_sr_rev" ] || [ -z "$_sr_tmp" ]; then
    printf 'store_read: usage: store_read <rev> <tmpdir>\n' >&2
    return 1
  fi
  if [ -z "${HASKOKI_WS_ROOT:-}" ]; then
    printf 'HASKOKI_WS_ROOT unset\n' >&2
    return 1
  fi
  command -v flock >/dev/null 2>&1 || {
    printf 'store_read: flock required\n' >&2
    return 1
  }
  command -v python3 >/dev/null 2>&1 || {
    printf 'store_read: python3 required\n' >&2
    return 1
  }
  _sr_root="$HASKOKI_WS_ROOT/ws/evidence/bank-receipts"
  _sr_lock="$_sr_root/.admit.lock"
  mkdir -p "$_sr_root" || return 1
  mkdir -p "$_sr_tmp" || return 1
  touch "$_sr_lock" || return 1
  exec 9>>"$_sr_lock" || return 1
  flock -s 9 || {
    exec 9>&-
    return 1
  }
  _sr_rc=1
  _sr_link="$_sr_root/$_sr_rev"
  if [ -L "$_sr_link" ]; then
    if python3 - "$_sr_root" "$_sr_rev" "$_sr_tmp" <<'PYEOF'
import json, os, shutil, stat, sys
store_root, rev, tmpdir = sys.argv[1], sys.argv[2], sys.argv[3]
# Resolve the pointer EXACTLY (exit 5 = unresolvable pointer -> the
# caller's `no such receipt` refusal below). os.readlink returns the
# target VERBATIM -- no trailing-newline stripping (shell $(...) would
# strip it and mis-resolve a dangling "<rev>-run\n" pointer onto the
# sibling "<rev>-run"), no normalization. A single trailing slash is
# tolerated (the frozen pointer form carries `/`); the remainder must be
# a single "<rev>-<run-id>" component: non-empty, no slashes, no line
# breaks (an embedded newline is not a valid generation name), rev
# prefixed. The generation dir itself must be a REAL directory (lstat +
# S_ISDIR: a symlink never passes, matching the old -d + ! -L pair).
try:
    target = os.readlink(os.path.join(store_root, rev))
except OSError:
    raise SystemExit(5)
if target.endswith("/"):
    target = target[:-1]
if (not target or "/" in target or "\n" in target or "\r" in target
        or not target.startswith(rev + "-")):
    raise SystemExit(5)
gendir = os.path.join(store_root, target)
try:
    if not stat.S_ISDIR(os.lstat(gendir).st_mode):
        raise SystemExit(5)
except OSError:
    raise SystemExit(5)
gen_json = os.path.join(gendir, "generation.json")
try:
    if not stat.S_ISREG(os.lstat(gen_json).st_mode):
        raise SystemExit(2)
    inv = json.load(open(gen_json))
    members = inv.get("members")
except (OSError, ValueError, AttributeError):
    raise SystemExit(2)
if (not isinstance(members, list)
        or len(set(members)) != len(members)
        or any(not isinstance(m, str) or not m or "/" in m
               or m in (".", "..") for m in members)):
    raise SystemExit(2)
# DECISION TABLE (disk = on-disk generation-dir entries, declared =
# members:; evaluated top to bottom, first match wins):
#   disk - declared != {}  -> exit 3 `store generation has unlisted
#       member` (on-disk file the inventory omits: a tampered-in extra,
#       receipt.txt omitted from members, or ANY on-disk file under an
#       empty members list -- the on-disk generation.json alone forces
#       this row, since it must exist to have been read).
#   declared - disk != {}  -> exit 3 `store generation has unlisted
#       member` (declared member absent from the disk: a deleted
#       receipt, a never-written extra -- the missing direction of the
#       same disk-vs-inventory mismatch, decided BEFORE
#       mandatory-member validation like the extra direction).
#   disk == declared, MANDATORY - declared != {} -> exit 4 `store
#       generation is missing a mandatory member` (reconciled inventory
#       without receipt.txt; the theoretical empty-members/empty-dir
#       row falls through here -- unreachable in practice, since the
#       on-disk generation.json always trips the first row first).
#   disk == declared, declared - SUPPORTED != {} -> exit 3 unlisted
#       literal (reconciled inventory declaring an unsupported member).
#   reconciled + membership ok, member non-regular -> exit 2
#       `store_read: bad generation` (symlink/dir/fifo member, or a
#       member deleted between the listing and the validation).
#   malformed inventory (non-list members, duplicates, non-string /
#       empty / slashed / dot members) -> exit 2 bad generation. An
#       EMPTY members list is well-formed, not malformed: it flows to
#       the disk comparison above (first row).
try:
    disk = set(os.listdir(gendir))
except OSError:
    raise SystemExit(2)
declared = set(members)
if disk - declared:
    raise SystemExit(3)
if declared - disk:
    raise SystemExit(3)
# STAGED MEMBERSHIP (explicit per-stage set, checked BEFORE copying): this
# stage mandates receipt.txt + generation.json and supports the optional
# "fingerprint" member (Task 2f stage 5: hermetic lanes bank the
# receipt+fingerprint pair; non-hermetic lanes bank receipt-only
# generations, so the fingerprint joins SUPPORTED but stays out of
# MANDATORY -- the Task 0 "BOTH sets" note predates the default-off
# hermetic gate and is CORRECTED here). A receipt-less inventory must
# refuse here, never read as "no usable previous receipt" downstream.
MANDATORY = {"receipt.txt", "generation.json"}
SUPPORTED = {"receipt.txt", "generation.json", "fingerprint"}
if not MANDATORY <= declared:
    raise SystemExit(4)
if not declared <= SUPPORTED:
    raise SystemExit(3)
# The COMPLETE declared inventory is validated (every member present and
# a regular file) BEFORE anything is copied.
try:
    for member in members:
        if not stat.S_ISREG(
                os.lstat(os.path.join(gendir, member)).st_mode):
            raise SystemExit(2)
except OSError:
    raise SystemExit(2)
for member in members:
    shutil.copyfile(os.path.join(gendir, member),
                    os.path.join(tmpdir, member))
PYEOF
    then
      _sr_rc=0
    else
      _sr_pyrc=$?
      if [ "$_sr_pyrc" -eq 3 ]; then
        printf 'store generation has unlisted member\n' >&2
      elif [ "$_sr_pyrc" -eq 4 ]; then
        printf 'store generation is missing a mandatory member\n' >&2
      elif [ "$_sr_pyrc" -eq 5 ]; then
        printf 'store_read: %s: no such receipt\n' "$_sr_rev" >&2
      else
        printf 'store_read: bad generation for %s\n' "$_sr_rev" >&2
      fi
    fi
  else
    printf 'store_read: %s: no such receipt\n' "$_sr_rev" >&2
  fi
  flock -u 9 || true
  exec 9>&- || true
  return "$_sr_rc"
}
