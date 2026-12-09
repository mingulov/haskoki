#!/bin/sh
# scripts/store-read.sh -- shared-lock coherent receipt-store reader.
#
# SOURCED, never executed (frozen rule):
#   . scripts/store-read.sh
#   store_read <rev40> <tmpdir>
#
# Takes a SHARED flock on ws/evidence/bank-receipts/.admit.lock, resolves
# the <rev> symlink ONCE (the target must name a single <rev>-<run-id>
# generation dir lexically inside the store: absolute and escaping targets
# refuse), reads generation.json `members:` (complete inventory, frozen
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
    _sr_target=$(readlink "$_sr_link") || _sr_target=""
    _sr_target=${_sr_target%/}
    _sr_gen=""
    case "$_sr_target" in
      ""|*/*) ;;
      "$_sr_rev"-*) _sr_gen="$_sr_root/$_sr_target" ;;
    esac
    if [ -n "$_sr_gen" ] && [ -d "$_sr_gen" ] \
        && [ ! -L "$_sr_gen" ]; then
      if python3 - "$_sr_gen" "$_sr_tmp" <<'PYEOF'
import json, os, shutil, stat, sys
gendir, tmpdir = sys.argv[1], sys.argv[2]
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
# stage mandates receipt.txt + generation.json and supports nothing else;
# the fingerprint joins BOTH sets at stage 5. A receipt-less inventory must
# refuse here, never read as "no usable previous receipt" downstream.
MANDATORY = {"receipt.txt", "generation.json"}
SUPPORTED = {"receipt.txt", "generation.json"}  # + "fingerprint" at stage 5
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
        else
          printf 'store_read: bad generation for %s\n' "$_sr_rev" >&2
        fi
      fi
    else
      printf 'store_read: %s: no such receipt\n' "$_sr_rev" >&2
    fi
  else
    printf 'store_read: %s: no such receipt\n' "$_sr_rev" >&2
  fi
  flock -u 9 || true
  exec 9>&- || true
  return "$_sr_rc"
}
