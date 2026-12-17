#!/bin/sh
# scripts/bank-run.sh -- Phase 3 Task 2f banking controller (frozen name).
#
# Usage: bank-run.sh --rev <sha40> --nonce <hex16> [--force-full]
# Required env: HASKOKI_WS_ROOT (source scripts/actor-setup.sh first).
#
# TWO-PHASE requests (frozen contract for Tasks 1-9): emits a PRE-request
# with EXACTLY 8 typed fields, classifies via scripts/decide-mode.sh FROM
# THE CLASSIFIED CHECKOUT (stdout grammar
# `mode=(full|task)( reason=[a-z0-9-]+)?\n` EXACT, newline included;
# nonzero/garbage/absent classifier means the controller substitutes
# mode=full reason=classifier-error; a divergent caller-tree copy can never
# decide the run), provisions the checker at the PRE pin,
# THEN re-resolves all three out-of-tree identities pre-launch with a
# STICKY-FULL latch (sampled BEFORE classification, AGAIN after
# provisioning, and AGAIN after the observability re-classification; a
# change or newly-unresolvable value at ANY point sets
# identity_changed=true and a change-back does NOT clear it, so drift
# during classification, provisioning, or re-classification is still
# observed), runs the observability re-classification (a SECOND classifier
# invocation AFTER re-resolution, observing the final pre-launch state --
# it CANNOT clear or override the latch, which stays authoritative), then
# resolves the lane image BEFORE the final identity sample (drift during
# that lookup is still observed by the sample), validates the ACTUAL
# handed inputs (the prepared proxy snapshot re-hashed against PRE, the
# provisioned checker HEAD + cleanliness -- drift restores the verified
# PRE inputs and latches full, unrestorable drift refuses the launch),
# validates the three banked identity headers against the current values (parsed +
# retained IMMEDIATELY after the coherent read, before any classifier call
# can touch the copy, and never re-read for identity; the copy's
# integrity is re-verified before handoff -- a banked-vs-current mismatch
# or a mid-run copy mutation latches too, so banked-side forcing never
# depends on the classifier), decides FINAL
# mode through the
# bankability gates (verdict=task stands ONLY with the activation marker
# present at the classified rev, a previous receipt selected, all three
# PRE identities resolved, all three banked headers validated against
# them, the latch clear, and no --force-full), emits
# the FINAL run-request.json (PRE 8 + mode/run_id/forced/identity_changed/
# lane_image_id = 13 fields) at evidence_dir/run-request.json, then enters
# the fresh checkout and invokes the runner via the FROZEN two-step
# (env-carried evidence dir + stub hook + all three env inputs; NO
# positional args EVER). Execution runs the PRE inputs: the proxy pair is
# snapshotted AT PRE TIME (the bytes behind the PRE hash, mode bits kept)
# and the runner receives that snapshot plus the PRE-resolved builder .Id,
# so the handed inputs equal FINAL byte for byte on every path; the fresh
# launch observations exist ONLY to set the sticky-full latch.
#
# INTERIM (stages 0-3): full-mode evidence runs WITHOUT admission --
# no banking claims until the stage-4 verifier lands. Without a classifier
# present this controller ALWAYS runs full; before activation (no
# .gate-modes-active at the classified rev) every run is full.
set -eu

# cd prints the resolved directory when CDPATH is set, which would corrupt
# every captured path below (BANK_BINDIR, EVIDENCE_DIR, PKCS11_CHECK_DIR):
# invoking the RELATIVE entry point (scripts/bank-run.sh) with CDPATH=.
# in the environment made BANK_BINDIR two lines and broke the store-reader
# source. The controller never wants CDPATH search, so it is cleared here
# (this also covers the uncaptured final cd into the checkout).
unset CDPATH

BANK_BINDIR=$(cd "$(dirname "$0")" && pwd -P)

usage() {
  printf 'usage: bank-run.sh --rev <sha40> --nonce <hex16> [--force-full]\n' >&2
  exit 2
}

# --- startup: required env (fail closed) ---
if [ -z "${HASKOKI_WS_ROOT:-}" ]; then
  printf 'HASKOKI_WS_ROOT unset\n' >&2
  exit 1
fi
command -v python3 >/dev/null 2>&1 || {
  printf 'bank-run: python3 required\n' >&2
  exit 1
}

# --- stage-4 admission + repair: early prelude -------------------------------
# Config + the fail-fast pointer check live here (before the arg parser).
# The function defs + repair dispatch live late (before the source-tree
# probe), after the hermetic hardening the static pins require before the
# first textual git invocation. (Placement follows run order: nothing
# here invokes git.)
BANK_STORE_REL="ws/evidence/bank-receipts"
BANK_COMMIT_NAME="Denis Mingulov"
BANK_COMMIT_EMAIL="denis@mingulov.com"

# bank_startup_validate_pointers: (i) every live link target exists.
# A dangling pointer refuses admission before ANY other startup work
# (HEAD unchanged) and directs to --repair-store.
bank_startup_validate_pointers() {
  python3 - "$HASKOKI_WS_ROOT/$BANK_STORE_REL" <<'PYEOF' || exit 1
import os, re, sys
store = sys.argv[1]
if not os.path.isdir(store):
    sys.exit(0)
for name in sorted(os.listdir(store)):
    if name.startswith("."):
        continue
    full = os.path.join(store, name)
    if not os.path.islink(full):
        continue
    target = os.readlink(full).rstrip("/")
    if not target or not os.path.isdir(os.path.join(store, target)):
        if re.fullmatch(r"[0-9a-f]{40}", name):
            sys.stderr.write(
                "bank-run: dangling store pointer %s; refusing "
                "admission (use --repair-store %s)\n" % (name, name))
        else:
            sys.stderr.write(
                "bank-run: dangling store pointer %s; refusing "
                "admission\n" % name)
        sys.exit(1)
PYEOF
}

REV=""
NONCE=""
FORCED="false"
REPAIR_REV=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --rev)
      [ "$#" -ge 2 ] || usage
      REV=$2
      shift 2
      ;;
    --nonce)
      [ "$#" -ge 2 ] || usage
      NONCE=$2
      shift 2
      ;;
    --force-full)
      FORCED="true"
      shift
      ;;
    --repair-store)
      [ "$#" -ge 2 ] || usage
      REPAIR_REV=$2
      shift 2
      ;;
    *)
      usage
      ;;
  esac
done
if [ -n "$REPAIR_REV" ]; then
  [ -z "$REV" ] && [ -z "$NONCE" ] && [ "$FORCED" = "false" ] || usage
else
  [ -n "$REV" ] && [ -n "$NONCE" ] || usage
fi
if [ -z "$REPAIR_REV" ]; then
  case "$REV" in
    *[!0-9a-f]* | "") usage ;;
  esac
  [ "${#REV}" -eq 40 ] || usage
  case "$NONCE" in
    *[!0-9a-f]* | "") usage ;;
  esac
  [ "${#NONCE}" -eq 16 ] || usage
fi

# Fail fast on a corrupt store: a dangling pointer refuses the run
# before any work (the same check re-runs at admission startup, which
# is where recovery from a crash mid-run also lands). Skipped on
# the repair path (repair exists to fix dangling pointers).
if [ -z "$REPAIR_REV" ]; then
  bank_startup_validate_pointers || exit 1
fi

# --- hermetic run environment (proven by test_bank_run_git_isolation) ---
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null
# A pager program out of config (core.pager, pager.<cmd>) can only run when
# a command pages, and no controller command does (every git stdout is
# captured -- never a tty) -- but the forced `cat` pager closes the
# program-indirection channel outright anyway, for the validator and every
# other git invocation below (the config audit refuses pager keys too, so
# both layers agree; either alone would suffice).
export GIT_PAGER=cat
# Local replace refs (refs/replace/*) would redirect the fresh checkout AND
# every other object read at the classified rev: checkout creation honors
# them, so the checked-out files can come from the REPLACEMENT commit while
# the subsequent `rev-parse HEAD` still reports the requested SHA (the HEAD
# check passes over attacker-influenced bytes). Disabled here, before the
# FIRST git operation, so seed-clone creation, HEAD/toplevel verification,
# the marker blob read, receipt-ancestor checks, and checker provisioning
# all see the ORIGINAL tracked objects (the export is inherited by the
# python samplers, the classifier, and the runner as well).
export GIT_NO_REPLACE_OBJECTS=1
# Graft files (.git/info/grafts or an inherited GIT_GRAFT_FILE) fake commit
# ancestry: a graft replacing the classified rev's parents makes a SIBLING
# commit read as an ancestor, so receipt selection admits a non-ancestor's
# receipt in place of the true ancestor's (GIT_NO_REPLACE_OBJECTS does not
# cover grafts -- verified). The inherited file is cleared here, before
# the FIRST git operation, and the empty graft view is forced via a
# NEVER-CREATED controller-owned path as soon as the evidence dir exists
# (below -- still before the first git operation): the variable overrides
# BOTH the inherited file and any repo-local .git/info/grafts, and git
# reads a missing graft file as zero grafts (verified both channels --
# the same tolerance every graftless repo relies on). An EXISTING file is
# deliberately NOT the target: git prints a deprecation hint to stderr on
# EVERY invocation when the graft file opens -- including /dev/null and an
# empty file (verified) -- polluting runner git output, while the missing
# path reads as zero grafts silently (verified). AUDIT (every
# ancestry/history query sees the same graft-free view): receipt
# selection (`merge-base --is-ancestor` against the source repo -- the
# only ancestry query in the controller), the marker blob read
# (object-addressed, inheriting the same environment), the fresh clones
# (grafts are local-only and never transfer, so the seed and checker
# clones carry none), and the classifier + runner (children inheriting
# the export).
unset GIT_GRAFT_FILE
# An inherited GIT_ALTERNATE_OBJECT_DIRECTORIES would attach an outside
# object store to EVERY git operation below (the handed-checker validator
# included): objects the validator must read locally could be satisfied --
# or hung on -- outside dirs instead. No controller operation uses
# alternates, so the inherited channel is cleared here, before the FIRST
# git operation (the handed validator additionally rejects any alternates
# FILE under its .git, so neither channel can reach it).
unset GIT_ALTERNATE_OBJECT_DIRECTORIES
# Inherited repository/object-store selection would redirect discovery and
# the runner's git queries out of the fresh checkout (GIT_WORK_TREE wins
# over even `git -C`), so it is cleared here, before source discovery;
# the runner inherits this scrubbed environment at launch.
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY GIT_INDEX_FILE
# Inherited RUNTIME configuration would override the controller's own: the
# GIT_CONFIG_COUNT / GIT_CONFIG_KEY_* / GIT_CONFIG_VALUE_* family (plus the
# legacy GIT_CONFIG_PARAMETERS, still honored on git 2.56.0) injects config
# that overrides config FILES -- only an explicit `-c` beats it, and only
# the five pinned checkout keys carry `-c`. Ambient sparse-checkout,
# template-dir, filter, or conversion keys would therefore reach the fresh
# checkout: a sparse setting leaves tracked files OUT while HEAD + toplevel
# still pass (verified). GIT_CONFIG would redirect the `config --local`
# writes below ("only one config file at a time", refused). All are cleared
# here, before the FIRST git operation; the runner inherits the scrubbed
# environment at launch. (System/global config need no scrub: the two
# exports above already neutralize those levels before the seed clone.
# GIT_TEMPLATE_DIR is deliberately NOT unset -- BOTH the seed clone and the
# checker clone override it with the controller-owned empty template
# (below), so no ambient template content reaches either fresh repo.)
unset GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_CONFIG
for _t0_gitcfg in $(env | cut -d= -f1); do
  case "$_t0_gitcfg" in
    GIT_CONFIG_KEY_*|GIT_CONFIG_VALUE_*) unset "$_t0_gitcfg" ;;
  esac
done
unset _t0_gitcfg

# --- run identity ---
UTC=$(date -u +%Y%m%dT%H%M%SZ)
SHORT=$(printf '%s' "$REV" | cut -c1-7)
NONCE6=$(printf '%s' "$NONCE" | cut -c1-6)
RUN_ID="bank-$UTC-$SHORT-$NONCE6"

EVIDENCE_PARENT="$HASKOKI_WS_ROOT/ws/evidence/bank-runs"
EVIDENCE_DIR="$EVIDENCE_PARENT/$RUN_ID"
# No evidence dir on the repair path (no run identity): skip the
# filesystem effects below (the paths above stay unused there,
# uncanonicalized -- set but never created, satisfying set -u).
if [ -z "$REPAIR_REV" ]; then
  mkdir -p "$EVIDENCE_PARENT" || {
    printf 'bank-run: cannot create %s\n' "$EVIDENCE_PARENT" >&2
    exit 1
  }
  mkdir "$EVIDENCE_DIR" 2>/dev/null || {
    printf 'bank-run: evidence dir collision: %s\n' "$EVIDENCE_DIR" >&2
    exit 1
  }
  EVIDENCE_DIR=$(cd "$EVIDENCE_DIR" && pwd -P)
fi
CHECKOUT_DIR="$EVIDENCE_DIR/checkout"
PRE_FILE="$EVIDENCE_DIR/pre-request.json"
FINAL_FILE="$EVIDENCE_DIR/run-request.json"
# Graft-free view (see the hermetic block above): the variable points at
# a NEVER-CREATED path under the run-unique evidence dir -- exported here
# because the evidence dir did not exist there, still before the FIRST git
# operation below. Nothing ever creates this path (pinned by
# test_graft_file_neutralized), so every git invocation reads zero grafts.
export GIT_GRAFT_FILE="$EVIDENCE_DIR/no-grafts"
# A returned classifier learns the evidence dir from its PRE input, so it
# can plant a FIFO (or any file) at the graft path AFTER the export above:
# git commands that OPEN the graft file (status/ls-tree/merge-base/clone --
# verified: each blocks on a FIFO with no reader, while
# rev-parse/config/cat-file never open it) would then hang the controller
# forever. The missing path is deliberately NOT replaced by a created
# empty file: git prints a deprecation hint to stderr on EVERY invocation
# when the graft file OPENS (verified: 311 bytes for an empty file, 0 for
# the missing path), which would pollute runner git output -- and a
# created file would not stop a plant anyway (the classifier can remove
# and replace it). Instead the missing-file view is RE-ESTABLISHED before
# every git operation that can run after a classifier call (the two call
# sites below): the missing path reads as zero grafts silently -- no hint,
# no hang, no fake ancestry. (No live swapper can race the clear-then-use:
# both classifier calls are finished when these run -- external races
# only, the same model as the handed-input strict checks.)
clear_graft_plant() {
  rm -rf "$GIT_GRAFT_FILE" 2>/dev/null || true
}

# --- config-indirection audit (before the FIRST git operation on a
# classifier-reachable repo) ---
# Both classifier calls learn every handed path from PRE, so the handed
# `.git/config` files are classifier-writable -- and a regular rewrite
# passes the lstat walk while git follows the indirection it carries
# OUTSIDE the handed store (verified hangs, each with no writer: an
# `[include] path = <FIFO>` blocks `config --local --list` -- and also
# blocks `--unset`, which is why the neutralization below uses no git at
# all; a `[core] excludesFile = <FIFO>` sails through list/rev-parse/
# cat-file and blocks `status`; an `[includeIf] path = <FIFO>` blocks the
# listing; a `core.fsmonitor` program that never answers blocks `status`).
# audit_git_config neutralizes every such channel BEFORE the first git
# operation on the given dir. The config is opened nonblocking +
# no-follow, validated as a regular file, and read size-capped (a
# FIFO/symlink/missing/oversize config refuses -- fail closed, never a
# hang); then parsed WITHOUT git (backslash-newline continuations joined
# exactly as git joins them, so no directive hides from the parse; NUL
# bytes, keys before any section, and lines without `=` refuse -- git
# reads bare keys as empty-valued, which the audit refuses to trust).
# Decided on the parse: (a) `include`/`includeIf` -- every `path` value is
# resolved (relative paths against `.git/`, git's own base -- verified)
# with a nonblocking no-follow open + regular-file check; ANY
# unresolvable target refuses, while an include tree resolving ENTIRELY
# to regular files is REMOVED from the config (the section headers are
# renamed to a dead section -- nested directives inside those files
# become unreachable because git never loads them, so their content is
# never read and never followed) and the scrubbed bytes are RE-AUDITED
# before proceeding. Quoted values are resolved verbatim (git does not
# dequote them -- verified), includeIf conditions are ignored (an
# unsatisfiable condition only makes the refusal over-close, never
# unsafe), and a pathless include section is scrubbed the same way. (b)
# Every other path-or-program key the fresh clone never carries refuses
# on PRESENCE (presence is drift evidence, the alternates precedent):
# core.excludesFile, core.fsmonitor, core.sshCommand, core.pager,
# core.editor, sequence.editor, commit.template, gpg.program, any
# extensions.* (extensions.worktreeconfig would load a SECOND config
# file, config.worktree), and core.attributesFile / core.hooksPath
# UNLESS exactly the controller-persisted /dev/null. The REMAINDER is
# audited inert for the guarded commands (clone/config-write/checkout/
# rev-parse/cat-file/status/ls-tree -- all non-interactive, all stdout
# captured): no network happens here (remote.*/http.*/credential.*/url.*/
# fetch.*/transfer.*/protocol.* -- and promisor remotes are decided
# separately: direct ones rejected, include-carried ones unreachable
# after the scrub, lazy fetch disabled regardless), no checkout-time
# conversion (filter.*/convert.*/diff.*/merge.* drivers,
# core.autocrlf/eol/symlinks, info/attributes content -- nothing converts
# bytes; the byte check hashes raw worktree bytes itself), no hooks
# trigger here, display-only the rest (color.*/column/alias/advice/i18n/
# log.* -- aliases cannot shadow builtins, and the pager is forced to
# cat above so pager.* subkeys cannot reach a program either),
# accuracy-only for the status tripwire (status.*/core.ignoreCase/
# fileMode -- the tripwire can only add rejections, never accept),
# local-only state (index.*/pack.* with auto-gc disabled per-command on
# status, commitgraph.*, branch.*, gc.* besides the disabled auto
# trigger, maintenance.*, feature.* toggles whose targets are all
# fetch/repack-scoped, core.* scalars), server-side only
# (uploadpack/receive), no commit command anywhere in the controller
# (commit.* besides the refused template; no editor-invoking command
# exists here), no signing (gpg.* besides the refused program,
# user.signingkey), no init (init.templatedir -- overridden by the
# explicit --template on both clones), ownership unchanged
# (safe.directory -- the classifier runs as the same user and cannot
# chown). Guarded invocations and what confines each:
# `config --local --list` -- reads the audited file only (includes
#   removed or refused above; system/global neutralized; runtime
#   GIT_CONFIG_* scrubbed in the hermetic block).
# `rev-parse HEAD` -- reads HEAD + ref files (all regular per the walk;
#   symlinks under .git refused); reads no objects (verified fast on
#   wiped stores).
# `cat-file -e <pin>` / `ls-tree <pin>` -- object reads satisfied
#   strictly inside the handed store (no alternates file, no inherited
#   alternates channel, no live promisor, lazy fetch disabled).
# `status --porcelain` -- index + refs + info/exclude (regular per the
#   walk; exclude CONTENT is tripwire-only -- the byte check decides) +
#   worktree lstat (FIFOs refused by the walk); runs no hooks; fsmonitor
#   refused above; graft view re-established before; auto-gc disabled
#   per-command.
# provision `clone` needs NO audit: it never reads the CWD repo's config
#   (verified: neither an include FIFO there hangs it, nor does a
#   protocol.file.allow=never there stop a file:// clone -- clone skips
#   repo discovery) and reads only the SOURCE repo's config -- the
#   operator-owned checker remote (trusted infrastructure, https in
#   production), never a classifier-writable path. The fresh-checker ops
#   run on a fresh clone the classifier predates (a pre-created target
#   fails the clone loudly), so they need no audit either.
audit_git_config() {
  python3 - "$1" <<'PYEOF' || return 1
import os, re, stat, sys
top = sys.argv[1]
gitdir = os.path.join(top, ".git")
cfgpath = os.path.join(gitdir, "config")
HDR = re.compile(rb"^\s*\[\s*([A-Za-z0-9_.-]+)")
KEY = re.compile(rb"^\s*([A-Za-z0-9_.-]+)\s*=")
DENY = {b"core.excludesfile", b"core.fsmonitor", b"core.sshcommand",
        b"core.pager", b"core.editor", b"sequence.editor",
        b"commit.template", b"gpg.program"}
def read_regular_capped(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
        except OSError:
            return None
        chunks = []
        total = 0
        while True:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                return None
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > 1048576:
                return None
        return b"".join(chunks)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
def logical_lines(raw):
    out = []
    buf = None
    start = 0
    for i, ln in enumerate(raw.split(b"\n")):
        body = ln[:-1] if ln.endswith(b"\r") else ln
        if i == 0 and body.startswith(b"\xef\xbb\xbf"):
            body = body[3:]
        if buf is None:
            start = i
            cur = body
        else:
            cur = buf + body
            buf = None
        n = len(cur) - len(cur.rstrip(b"\\"))
        if n % 2 == 1:
            buf = cur[:-1]
        else:
            out.append((cur, start))
    if buf is not None:
        out.append((buf, start))
    return out
def audit(raw):
    paths = []
    headers = []
    section = None
    in_include = False
    for text, start in logical_lines(raw):
        m = HDR.match(text)
        if m:
            section = m.group(1).lower()
            in_include = section in (b"include", b"includeif")
            if in_include:
                headers.append(start)
            continue
        if text.strip() == b"" or text.lstrip()[:1] in (b"#", b";", b""):
            continue
        if section is None:
            return None
        km = KEY.match(text)
        if not km:
            return None
        key = km.group(1).lower()
        if in_include:
            if key == b"path":
                paths.append(text.split(b"=", 1)[1].strip())
            continue
        full = section + b"." + key
        if full in DENY or section == b"extensions":
            return None
        if full in (b"core.attributesfile", b"core.hookspath"):
            if text.split(b"=", 1)[1].strip() != b"/dev/null":
                return None
    return paths, headers
raw = read_regular_capped(cfgpath)
if raw is None or b"\x00" in raw:
    raise SystemExit(1)
found = audit(raw)
if found is None:
    raise SystemExit(1)
paths, headers = found
for val in paths:
    if not val:
        raise SystemExit(1)
    cand = val if os.path.isabs(val) else os.path.join(
        os.fsencode(gitdir), val)
    try:
        fd = os.open(cand, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError:
        raise SystemExit(1)
    try:
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise SystemExit(1)
        except OSError:
            raise SystemExit(1)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
if headers:
    physical = raw.split(b"\n")
    for start in headers:
        physical[start] = re.sub(rb"^(\s*\[\s*)[A-Za-z0-9_.-]+",
                                 rb"\1neutralized", physical[start], count=1)
    scrubbed = b"\n".join(physical)
    try:
        fd = os.open(cfgpath, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
    except OSError:
        raise SystemExit(1)
    try:
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise SystemExit(1)
        except OSError:
            raise SystemExit(1)
        view = memoryview(scrubbed)
        while view:
            try:
                done = os.write(fd, view)
            except OSError:
                raise SystemExit(1)
            view = view[done:]
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    reread = read_regular_capped(cfgpath)
    if reread is None:
        raise SystemExit(1)
    found = audit(reread)
    if found is None or found[1]:
        raise SystemExit(1)
PYEOF
}

# --- stage-4 admission + repair (defs) ----------------------------------------
# Verify-then-admit machinery (post-run) + the repair subcommand. Runs
# after the hermetic hardening above (placement follows run order).

# bank_fault_at <seam>: crash/pause injection for fixture legs. Honored
# ONLY via BANK_RUN_FAULT_AT (comma-separated, each seam one-shot per
# process); the shipped script never assigns that variable (pinned by
# test_bank_fault_seams_fixture_only), and every seam fails CLOSED
# (refusal/death, never a false admission).
bank_fault_at() {
  _bfa_seam=$1
  case ",${BANK_RUN_FAULT_AT:-}," in
    *",$_bfa_seam,"*) ;;
    *) return 0 ;;
  esac
  case " ${BANK_FAULT_FIRED:-} " in
    *" $_bfa_seam "*) return 0 ;;
  esac
  BANK_FAULT_FIRED="${BANK_FAULT_FIRED:-} $_bfa_seam"
  if [ "$_bfa_seam" = "pre-commit" ] \
      || [ "$_bfa_seam" = "pre-first-add" ]; then
    bank_fault_pause "$_bfa_seam"
  else
    printf 'bank-run: fault injected at %s (fixture only)\n' \
      "$_bfa_seam" >&2
    exit 1
  fi
}

# bank_fault_pause <seam>: rendezvous pause (the leg inspects, then
# resumes). Files live beside the run request (the leg knows the
# evidence dir from the nonce it minted).
bank_fault_pause() {
  _bfp_ready="$EVIDENCE_DIR/fault-$1.ready"
  _bfp_go="$EVIDENCE_DIR/fault-$1.go"
  : >"$_bfp_ready" || exit 1
  _bfp_end=$(($(date +%s) + 120))
  while [ ! -f "$_bfp_go" ]; do
    if [ "$(date +%s)" -ge "$_bfp_end" ]; then
      printf 'bank-run: fault rendezvous timed out at %s\n' \
        "$1" >&2
      exit 1
    fi
    sleep 1
  done
}

# bank_admit_lock: EXCLUSIVE flock on the store lock (fd 8 -- the
# reader takes the shared side on fd 9, so a distinct fd avoids any
# rebinding). Held across the whole admission critical section
# (reconcile through commit through prune); released via
# bank_admit_unlock or process exit.
bank_admit_lock() {
  command -v flock >/dev/null 2>&1 || {
    printf 'bank-run: flock required\n' >&2
    exit 1
  }
  _bal_lock="$HASKOKI_WS_ROOT/$BANK_STORE_REL/.admit.lock"
  mkdir -p "$HASKOKI_WS_ROOT/$BANK_STORE_REL" || exit 1
  exec 8>>"$_bal_lock" || exit 1
  if ! flock -w "${BANK_RUN_ADMIT_LOCK_TIMEOUT:-300}" 8; then
    printf 'bank-run: admission lock timeout\n' >&2
    exit 1
  fi
}

bank_admit_unlock() {
  flock -u 8 2>/dev/null || true
  exec 8>&- 2>/dev/null || true
}

# bank_store_commit <message> <path>...: commit exactly the listed
# transaction paths under the owner identity (frozen commit rule).
# The pathspec is the explicit transaction path list (never the bare
# store dir: a dir pathspec would record whole-dir worktree content
# and sweep unrelated staged or unstaged state into the commit).
bank_store_commit() {
  _bsc_msg=$1
  shift
  git -C "$HASKOKI_WS_ROOT" -c user.name="$BANK_COMMIT_NAME" \
    -c user.email="$BANK_COMMIT_EMAIL" \
    -c commit.gpgsign=false commit -qm "$_bsc_msg" -- "$@" || {
    printf 'bank-run: store commit failed\n' >&2
    exit 1
  }
}

# bank_journal_publish <journal-path> <json>: atomic publish
# (write-tmp + fsync + rename + dir-fsync). Same-journal tmp debris
# from a crashed publish is replaced (the lock excludes writers, so it
# is ours). The pre-publish fault fires ONLY on the frozen
# prepared-to-pruning window (the tmp then holds pruning while the
# published file still reads prepared).
bank_journal_publish() {
  _bjp_path=$1
  _bjp_json=$2
  _bjp_tmp="$_bjp_path.tmp.$$"
  rm -f "$_bjp_path".tmp.* 2>/dev/null || true
  python3 - "$_bjp_tmp" "$_bjp_json" <<'PYEOF' || exit 1
import os, sys
tmp, data = sys.argv[1], sys.argv[2].encode("utf-8")
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
try:
    with os.fdopen(fd, "wb") as handle:
        fd = None
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
finally:
    if fd is not None:
        os.close(fd)
PYEOF
  _bjp_phase=$(python3 -c \
    'import json,sys; print(json.load(open(sys.argv[1])).get("phase",""))' \
    "$_bjp_tmp") || exit 1
  bank_fault_at_pre_publish "$_bjp_phase" || exit 1
  mv -f "$_bjp_tmp" "$_bjp_path" || exit 1
  python3 - "$_bjp_path" <<'PYEOF' || exit 1
import os, sys
fd = os.open(os.path.dirname(sys.argv[1]), os.O_RDONLY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
PYEOF
}

bank_fault_at_pre_publish() {
  if [ "$1" = "pruning" ]; then
    bank_fault_at "pre-publish"
  fi
  return 0
}

# bank_pending_scan: (ii) leftover repair intents. Post-swap intents
# (link == target) FINISH the repair commit under the original
# identity; post-commit leftovers (commit present) verify + clean with
# no commit; pre-swap intents (link == old target) are left for
# explicit repair (admission never discards -- with a dangling pointer
# the validation above already refused); stale intents (link ==
# neither) discard. Prints finished=1 when a finish commit landed.
bank_pending_scan() {
  python3 - "$HASKOKI_WS_ROOT" "$BANK_STORE_REL" \
    "$BANK_COMMIT_NAME" "$BANK_COMMIT_EMAIL" <<'PYEOF' || exit 1
import glob, json, os, subprocess, sys
ws, rel, name, email = sys.argv[1:5]
store = os.path.join(ws, rel)

def git(*argv):
    proc = subprocess.run(
        ["git", "-C", ws, *argv], capture_output=True, text=True)
    return proc

def readlink(link):
    try:
        return os.readlink(link).rstrip("/")
    except OSError:
        return None

for path in sorted(glob.glob(os.path.join(
        store, ".repair-*.pending.json"))):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            pending = json.load(handle)
        rev = pending["rev"]
        target = pending["target-generation"]
        old = pending["old-target"]
        utc = pending.get("started-at", "")
    except (OSError, ValueError, KeyError, TypeError):
        continue
    link = os.path.join(store, rev)
    live = readlink(link) if os.path.islink(link) else None
    if live == old:
        continue
    if live != target:
        sys.stderr.write(
            "bank-run: discarding stale repair intent %s\n"
            % os.path.basename(path))
        try:
            os.unlink(path)
        except OSError:
            sys.stderr.write("bank-run: cannot clean intent\n")
            sys.exit(1)
        continue
    gen = os.path.join(store, target)
    if not os.path.isfile(os.path.join(gen, "receipt.txt")) \
            or not os.path.isfile(
                os.path.join(gen, "generation.json")):
        sys.stderr.write("bank-run: repair target incomplete\n")
        sys.exit(1)
    audit = os.path.join(store, ".repair-%s-%s.txt" % (rev, utc))
    logged = git("log", "--format=%s", "--grep",
                 "bank-repair %s %s" % (rev, utc)).stdout.strip()
    subject = "bank-repair %s %s" % (rev, utc)
    if logged:
        head_link = subprocess.run(
            ["git", "-C", ws, "show",
             "HEAD:%s/%s" % (rel, rev)], capture_output=True)
        head_audit = subprocess.run(
            ["git", "-C", ws, "show",
             "HEAD:%s/.repair-%s-%s.txt" % (rel, rev, utc)],
            capture_output=True)
        try:
            with open(audit, "rb") as handle:
                pending_audit = handle.read()
        except OSError:
            pending_audit = None
        if head_link.returncode != 0 \
                or head_link.stdout.rstrip(b"/") \
                != target.encode("utf-8") \
                or head_audit.returncode != 0 \
                or head_audit.stdout != pending_audit:
            sys.stderr.write("bank-run: repair audit mismatch\n")
            sys.exit(1)
        try:
            os.unlink(path)
        except OSError:
            sys.stderr.write("bank-run: cannot clean intent\n")
            sys.exit(1)
        continue
    sidecar = ".linked-%s" % target
    for cand in (os.path.join(gen, "receipt.txt"),
                 os.path.join(gen, "generation.json"),
                 os.path.join(store, sidecar), link, audit):
        if not os.path.exists(cand) and not os.path.islink(cand):
            sys.stderr.write("bank-run: repair target incomplete\n")
            sys.exit(1)
    paths = ["%s/%s/receipt.txt" % (rel, target),
             "%s/%s/generation.json" % (rel, target),
             "%s/%s" % (rel, sidecar), "%s/%s" % (rel, rev),
             "%s/.repair-%s-%s.txt" % (rel, rev, utc)]
    add = git("add", "--", *paths)
    if add.returncode != 0:
        sys.stderr.write("bank-run: repair staging failed\n")
        sys.exit(1)
    commit = git("-c", "user.name=%s" % name,
                 "-c", "user.email=%s" % email,
                 "-c", "commit.gpgsign=false",
                 "commit", "-qm", subject, "--", *paths)
    if commit.returncode != 0:
        sys.stderr.write("bank-run: repair commit failed\n")
        sys.exit(1)
    try:
        again = json.load(open(path, "r", encoding="utf-8"))
        assert again == pending
        assert readlink(link) == target
    except (OSError, ValueError, AssertionError):
        sys.stderr.write("bank-run: repair verify failed\n")
        sys.exit(1)
    try:
        os.unlink(path)
    except OSError:
        sys.stderr.write("bank-run: cannot clean intent\n")
        sys.exit(1)
    print("finished %s" % rev)
PYEOF
}

# bank_reconcile_swaps: (iii) swapped-but-uncommitted links resume via
# their journal (prepared: recompute prune; pruning: finish authorized
# deletions; post-prune: porcelain cross-check), each followed by a
# commit-forward marked (recovered). Tracked links that differ from
# HEAD without a journal refuse (no persisted prune list); untracked
# links without one are planted/foreign and stay untouched.
# Committed-but-uncleaned journals (link clean) verify + clean with no
# commit. Prints recovered=<rev> <run-id> per forwarded swap.
bank_reconcile_swaps() {
  python3 - "$HASKOKI_WS_ROOT" "$BANK_STORE_REL" \
    "$BANK_COMMIT_NAME" "$BANK_COMMIT_EMAIL" <<'PYEOF' || exit 1
import glob, json, os, re, subprocess, sys
ws, rel, name, email = sys.argv[1:5]
store = os.path.join(ws, rel)

def git(*argv):
    return subprocess.run(["git", "-C", ws, *argv],
                          capture_output=True, text=True)

def readlink(link):
    try:
        return os.readlink(link).rstrip("/")
    except OSError:
        return None

def head_target(rev):
    proc = git("show", "HEAD:%s/%s" % (rel, rev))
    if proc.returncode != 0:
        return None
    return proc.stdout.strip().rstrip("/")

def journal_for(rev, live):
    cands = sorted(glob.glob(os.path.join(
        store, ".prune-%s-*.json" % rev)))
    match = None
    for path in cands:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                doc = json.load(handle)
        except (OSError, ValueError):
            continue
        if doc.get("link_target", "").rstrip("/") == live:
            if match is not None:
                sys.stderr.write(
                    "bank-run: multiple pending journals\n")
                sys.exit(1)
            match = (path, doc)
    for path in cands:
        if match is None or path != match[0]:
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    doc = json.load(handle)
            except (OSError, ValueError):
                continue
            if doc.get("link_target", "").rstrip("/") != live:
                try:
                    os.unlink(path)
                except OSError:
                    pass
    return match

def complete_generation(target):
    gen = os.path.join(store, target)
    return os.path.isfile(os.path.join(gen, "receipt.txt")) \
        and os.path.isfile(os.path.join(gen, "generation.json"))

def link_targets_history(rev):
    proc = git("log", "--format=%H", "-p", "--",
               "%s/%s" % (rel, rev))
    if proc.returncode != 0:
        return []
    targets = []
    for line in proc.stdout.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            targets.append(line[1:].rstrip("/"))
    return targets

def prune_compute(rev, live):
    gens = sorted(name for name in os.listdir(store)
                  if name.startswith(rev + "-")
                  and os.path.isdir(os.path.join(store, name))
                  and not os.path.islink(os.path.join(store, name)))
    sidecars = {name for name in os.listdir(store)
                if name.startswith(".linked-%s-" % rev)}
    cached = git("ls-files", "--cached", "--", rel)
    if cached.returncode != 0:
        sys.stderr.write("bank-run: prune query failed\n")
        sys.exit(1)
    have = set(cached.stdout.splitlines())
    history = link_targets_history(rev)
    seen_hist = set(history)
    eligible = {gen for gen in gens
                if ".linked-%s" % gen in sidecars
                and gen in seen_hist}
    grace = None
    for target in history:
        if target != live and target in eligible:
            grace = target
            break
    pruned = sorted(gen for gen in gens
                    if gen != live and gen != grace)
    tracked, untracked, items = [], [], []
    for gen in pruned:
        items.append({"path": gen, "dir": True})
        gen_tracked = sorted(path for path in have
                             if path.startswith(
                                 "%s/%s/" % (rel, gen)))
        tracked.extend(path[len(rel) + 1:] for path in gen_tracked)
        disk = os.path.join(store, gen)
        for root, _dirs, files in os.walk(disk):
            for name in files:
                full = os.path.join(root, name)
                stem = os.path.relpath(full, store)
                if "%s/%s" % (rel, stem) not in have \
                        and stem not in untracked:
                    untracked.append(stem)
        sidecar = ".linked-%s" % gen
        if sidecar in sidecars:
            items.append({"path": sidecar, "dir": False})
            if "%s/%s" % (rel, sidecar) in have:
                tracked.append(sidecar)
            elif sidecar not in untracked:
                untracked.append(sidecar)
    for sidecar in sorted(sidecars):
        gen = sidecar[len(".linked-"):]
        if not os.path.isdir(os.path.join(store, gen)):
            items.append({"path": sidecar, "dir": False})
            if "%s/%s" % (rel, sidecar) in have:
                tracked.append(sidecar)
            elif sidecar not in untracked:
                untracked.append(sidecar)
    return sorted(tracked), sorted(untracked), items

def publish(path, doc):
    tmp = "%s.tmp.%d" % (path, os.getpid())
    for stale in glob.glob("%s.tmp.*" % path):
        try:
            os.unlink(stale)
        except OSError:
            pass
    data = (json.dumps(doc, indent=2, sort_keys=True) + "\n"
            ).encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        with os.fdopen(fd, "wb") as handle:
            fd = None
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        if fd is not None:
            os.close(fd)
    os.rename(tmp, path)
    fd = os.open(store, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

if not os.path.isdir(store):
    sys.exit(0)
porcelain = git("status", "--porcelain", "--", rel)
if porcelain.returncode != 0:
    sys.stderr.write("bank-run: status query failed\n")
    sys.exit(1)
revs = {name for name in os.listdir(store)
        if re.fullmatch(r"[0-9a-f]{40}", name)
        and os.path.islink(os.path.join(store, name))}
for line in porcelain.stdout.splitlines():
    if len(line) > len(rel) + 4 and line[3:].startswith(rel + "/"):
        stem = line[len(rel) + 4:]
        if re.fullmatch(r"[0-9a-f]{40}", stem):
            revs.add(stem)
revs = sorted(revs)
for rev in revs:
    link = os.path.join(store, rev)
    live = readlink(link)
    if live is None:
        continue
    head = head_target(rev)
    found = journal_for(rev, live or "")
    if live == head:
        if found is not None:
            path, doc = found
            if not complete_generation(doc.get("generation", "")):
                sys.stderr.write(
                    "bank-run: journal target incomplete\n")
                sys.exit(1)
            try:
                os.unlink(path)
            except OSError:
                sys.stderr.write("bank-run: cannot clean journal\n")
                sys.exit(1)
        continue
    if found is None:
        if head is None:
            continue
        sys.stderr.write("bank-run: no persisted prune list\n")
        sys.exit(1)
    path, doc = found
    if doc.get("rev") != rev \
            or doc.get("generation") != live \
            or doc.get("run_id", "") != live[len(rev) + 1:]:
        sys.stderr.write("bank-run: journal identity mismatch\n")
        sys.exit(1)
    if not complete_generation(live):
        sys.stderr.write("bank-run: journal target incomplete\n")
        sys.exit(1)
    if doc.get("phase") == "prepared":
        tracked, untracked, items = prune_compute(rev, live)
        doc = {"phase": "pruning", "rev": rev,
               "run_id": doc["run_id"], "generation": live,
               "sidecar": doc.get("sidecar", ""),
               "link_target": live, "tracked": tracked,
               "untracked": untracked, "items": items}
        publish(path, doc)
    elif doc.get("phase") not in ("pruning", "post-prune"):
        sys.stderr.write("bank-run: journal phase unknown\n")
        sys.exit(1)
    print("resume %s %s" % (rev, doc["run_id"]))
PYEOF
}

# bank_filesystem_prune <journal-path>: delete every listed item
# still on disk (gen dirs wholesale, sidecars singly). The mid-prune
# fault fires after the FIRST deletion (partial state, journal still
# pruning).
bank_filesystem_prune() {
  _bfp_journal=$1
  _bfp_items=$(python3 - "$_bfp_journal" <<'PYEOF' || exit 1
import json, sys
doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
for item in doc.get("items", []):
    print("%s" % item["path"])
PYEOF
)
  _bfp_first=1
  # shellcheck disable=SC2162 (paths are newline-free by construction)
  printf '%s\n' "$_bfp_items" | while IFS= read -r _bfp_rel; do
    [ -n "$_bfp_rel" ] || continue
    rm -rf "$HASKOKI_WS_ROOT/$BANK_STORE_REL/$_bfp_rel" || exit 1
    if [ "$_bfp_first" -eq 1 ]; then
      _bfp_first=0
      bank_fault_at "mid-prune" || exit 1
    fi
  done
}

# bank_forward_cross_check <journal-path>: the post-prune porcelain
# cross-check. Tracked listed paths: staged deletion stays, unstaged
# deletion stages, PRESENT refuses (prune list diverged); untracked
# listed paths must be absent (else diverged); porcelain deletions NOT
# in the list stay untouched. Prints the git-rm pathspec (newline
# separated, root-relative).
bank_forward_cross_check() {
  python3 - "$HASKOKI_WS_ROOT" "$BANK_STORE_REL" "$1" <<'PYEOF' || exit 1
import json, os, subprocess, sys
ws, rel, journal = sys.argv[1:4]
store = os.path.join(ws, rel)
doc = json.load(open(journal, "r", encoding="utf-8"))
proc = subprocess.run(
    ["git", "-C", ws, "status", "--porcelain", "--no-renames",
     "--", rel],
    capture_output=True, text=True)
if proc.returncode != 0:
    sys.stderr.write("bank-run: status query failed\n")
    sys.exit(1)
states = {}
for line in proc.stdout.splitlines():
    if len(line) > 3:
        states[line[3:]] = line[:2]
for stem in doc.get("tracked", []):
    rooted = "%s/%s" % (rel, stem)
    state = states.get(rooted)
    if state == "D ":
        continue
    if state == " D":
        print(rooted)
        continue
    if os.path.lexists(os.path.join(store, stem)):
        sys.stderr.write("bank-run: prune list diverged\n")
        sys.exit(1)
    # Absent from disk and clean in porcelain: already out of the
    # index (nothing to stage).
for stem in doc.get("untracked", []):
    if os.path.lexists(os.path.join(store, stem)):
        sys.stderr.write("bank-run: prune list diverged\n")
        sys.exit(1)
PYEOF
}

# bank_commit_forward <rev> <run-id>: finish a resumed swap
# (pruning: authorized deletions; post-prune: cross-check), then stage
# + commit-forward marked (recovered) + verified journal cleanup.
bank_commit_forward() {
  _bcf_rev=$1
  _bcf_run=$2
  _bcf_store="$HASKOKI_WS_ROOT/$BANK_STORE_REL"
  _bcf_journal="$_bcf_store/.prune-$_bcf_rev-$_bcf_run.json"
  _bcf_phase=$(python3 - "$_bcf_journal" <<'PYEOF' || exit 1
import json, sys
print(json.load(open(sys.argv[1], "r", encoding="utf-8"))["phase"])
PYEOF
)
  if [ "$_bcf_phase" = "pruning" ]; then
    bank_filesystem_prune "$_bcf_journal" || exit 1
    _bcf_doc=$(python3 - "$_bcf_journal" <<'PYEOF' || exit 1
import json, sys
doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
doc["phase"] = "post-prune"
print(json.dumps(doc, indent=2, sort_keys=True))
PYEOF
)
    bank_journal_publish "$_bcf_journal" "$_bcf_doc" || exit 1
  elif [ "$_bcf_phase" != "post-prune" ]; then
    printf 'bank-run: journal phase unknown\n' >&2
    exit 1
  fi
  _bcf_rm=$(bank_forward_cross_check "$_bcf_journal") || exit 1
  _bcf_gen="$_bcf_rev-$_bcf_run"
  bank_fault_at "pre-first-add" || exit 1
  set -- \
    "$BANK_STORE_REL/$_bcf_gen/receipt.txt" \
    "$BANK_STORE_REL/$_bcf_gen/generation.json" \
    "$BANK_STORE_REL/.linked-$_bcf_gen" \
    "$BANK_STORE_REL/$_bcf_rev"
  if [ -f "$_bcf_store/$_bcf_gen/fingerprint" ]; then
    set -- "$@" "$BANK_STORE_REL/$_bcf_gen/fingerprint"
  fi
  git -C "$HASKOKI_WS_ROOT" add -- "$@" || {
    printf 'bank-run: forward staging failed\n' >&2
    exit 1
  }
  if [ -n "$_bcf_rm" ]; then
    # shellcheck disable=SC2162 (paths are newline-free by construction)
    printf '%s\n' "$_bcf_rm" | while IFS= read -r _bcf_path; do
      [ -n "$_bcf_path" ] || continue
      git -C "$HASKOKI_WS_ROOT" rm -q -- "$_bcf_path" || exit 1
    done || {
      printf 'bank-run: forward staging failed\n' >&2
      exit 1
    }
  fi
  _bcf_full=$(python3 - "$HASKOKI_WS_ROOT" "$BANK_STORE_REL" \
    "$_bcf_journal" <<'PYEOF' || exit 1
import json, subprocess, sys
ws, rel, journal = sys.argv[1:4]
doc = json.load(open(journal, "r", encoding="utf-8"))
proc = subprocess.run(
    ["git", "-C", ws, "status", "--porcelain", "--no-renames",
     "--", rel],
    capture_output=True, text=True)
if proc.returncode != 0:
    sys.stderr.write("bank-run: status query failed\n")
    sys.exit(1)
states = {}
for line in proc.stdout.splitlines():
    if len(line) > 3:
        states[line[3:]] = line[:2]
for stem in doc.get("tracked", []):
    if states.get("%s/%s" % (rel, stem)) in ("D ", " D"):
        print(stem)
PYEOF
)
  if [ -n "$_bcf_full" ]; then
    while IFS= read -r _bcf_path; do
      [ -n "$_bcf_path" ] || continue
      set -- "$@" "$BANK_STORE_REL/$_bcf_path"
    done <<BCEOF
$_bcf_full
BCEOF
  fi
  bank_fault_at "pre-commit" || exit 1
  bank_store_commit "bank-admit $_bcf_rev $_bcf_run (recovered)" "$@"
  rm -f "$_bcf_journal" || exit 1
  [ ! -e "$_bcf_journal" ] || {
    printf 'bank-run: cannot clean journal\n' >&2
    exit 1
  }
}

# bank_prune_compute <rev> <live-target>: print the prune lists
# (newline separated: T <store-rel> for HEAD-tracked files,
# U <store-rel> for untracked members, I <store-rel> <d|f> for removal
# items). Newest served unlinked generation keeps the grace slot
# (admission order from link history); staging (no sidecar), never
# served orphans (sidecar, no history), and older retired prune.
bank_prune_compute() {
  python3 - "$HASKOKI_WS_ROOT" "$BANK_STORE_REL" "$1" "$2" <<'PYEOF' || exit 1
import os, subprocess, sys
ws, rel, rev, live = sys.argv[1:5]
store = os.path.join(ws, rel)

def git(*argv):
    return subprocess.run(["git", "-C", ws, *argv],
                          capture_output=True, text=True)

gens = sorted(name for name in os.listdir(store)
              if name.startswith(rev + "-")
              and os.path.isdir(os.path.join(store, name))
              and not os.path.islink(os.path.join(store, name)))
sidecars = {name for name in os.listdir(store)
            if name.startswith(".linked-%s-" % rev)}
cached = git("ls-files", "--cached", "--", rel)
if cached.returncode != 0:
    sys.stderr.write("bank-run: prune query failed\n")
    sys.exit(1)
have = set(cached.stdout.splitlines())
hist = git("log", "--format=%H", "-p", "--",
           "%s/%s" % (rel, rev))
history = []
if hist.returncode == 0:
    for line in hist.stdout.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            history.append(line[1:].rstrip("/"))
seen_hist = set(history)
eligible = {gen for gen in gens
            if ".linked-%s" % gen in sidecars
            and gen in seen_hist}
grace = None
for target in history:
    if target != live and target in eligible:
        grace = target
        break
for gen in sorted(gen for gen in gens
                  if gen != live and gen != grace):
    print("I %s d" % gen)
    for path in sorted(p for p in have
                       if p.startswith("%s/%s/" % (rel, gen))):
        print("T %s" % path[len(rel) + 1:])
    disk = os.path.join(store, gen)
    for root, _dirs, files in os.walk(disk):
        for name in sorted(files):
            stem = os.path.relpath(os.path.join(root, name), store)
            if "%s/%s" % (rel, stem) not in have:
                print("U %s" % stem)
    sidecar = ".linked-%s" % gen
    if sidecar in sidecars:
        print("I %s f" % sidecar)
        if "%s/%s" % (rel, sidecar) in have:
            print("T %s" % sidecar)
        else:
            print("U %s" % sidecar)
for sidecar in sorted(sidecars):
    gen = sidecar[len(".linked-"):]
    if not os.path.isdir(os.path.join(store, gen)):
        print("I %s f" % sidecar)
        if "%s/%s" % (rel, sidecar) in have:
            print("T %s" % sidecar)
        else:
            print("U %s" % sidecar)
PYEOF
}

# bank_verify_receipt: run the shipped verifier from the trusted
# checkout with the controller-retained bindings (rev/run-id/nonce
# from memory, never from the receipt). Task receipts verify via
# --allow-task. Prints the verdict; refuses (exit 1) on any failure.
bank_verify_receipt() {
  _bvr_bin="$BANK_BINDIR/verify-manifest.py"
  if [ ! -f "$_bvr_bin" ]; then
    printf 'bank-run: verifier missing; refusing admission\n' >&2
    exit 1
  fi
  _bvr_task=""
  if [ "$MODE" = "task" ]; then
    _bvr_task="--allow-task"
  fi
  _bvr_out=""
  _bvr_out=$(cd "$CHECKOUT_DIR" \
    && python3 "$_bvr_bin" --manifest "$EVIDENCE_DIR/receipt.txt" \
      --rev "$REV" --run-id "$RUN_ID" --nonce "$NONCE" $_bvr_task \
      2>&1) || {
    printf '%s\n' "$_bvr_out" >&2
    printf 'bank-run: receipt refused; no admission\n' >&2
    exit 1
  }
  printf '%s\n' "$_bvr_out"
}

# bank_identity_gate: the admission identity comparison (writer rule
# both sides). The receipt's checker-pin/proxy-pair must equal the
# values re-resolved at admit time (checkout baseline content pin +
# handed pair dir rehash, same resolvers the writer used). The
# toolchain id is NOT compared here (the sticky launch latch already
# guards image drift). Any mismatch refuses admission.
bank_identity_gate() {
  python3 - "$EVIDENCE_DIR/receipt.txt" "$CHECKOUT_DIR" \
    "${PROXY_HANDOFF:-}" <<'PYEOF' || exit 1
import glob, hashlib, json, os, re, sys
receipt, checkout, handoff = sys.argv[1:4]
try:
    with open(receipt, "r", encoding="utf-8") as handle:
        text = handle.read()
except OSError:
    sys.stderr.write("bank-run: cannot read receipt\n")
    sys.exit(1)
heads = {}
for line in text.splitlines()[1:]:
    if line.startswith("pass: "):
        break
    if ": " in line:
        key, _, value = line.partition(": ")
        heads[key] = value
cands = sorted(glob.glob(os.path.join(
    checkout, "spec/pkcs11-check",
    "baseline-fast-*-openssl-memory.json")))
pin = ""
if len(cands) == 1:
    try:
        cand = json.load(open(cands[0])).get("checker_pin")
        if isinstance(cand, str) \
                and re.fullmatch(r"[0-9a-f]{40}", cand):
            pin = cand
    except (OSError, ValueError):
        pass
pair = ""
# Driver default mirror (test-proxy-parity.sh PROXY_DIR; the writer is
# pinned to the same literal; gates never read the fixture-only seam).
proxydir = (handoff or os.environ.get("HASKOKI_PROXY_DIR")
            or "/opt/pkcs11-proxy-ng")
if proxydir and os.path.isdir(proxydir):
    want = ["libpkcs11_proxy_ng_shim.so", "pkcs11-proxy-ng"]
    try:
        if sorted(os.listdir(proxydir)) == sorted(want):
            pair = ":".join(
                hashlib.sha256(open(os.path.join(
                    proxydir, member), "rb").read()).hexdigest()
                for member in sorted(want))
    except OSError:
        pass
if heads.get("checker-pin", "unresolved") != (pin or "unresolved"):
    sys.stderr.write("bank-run: receipt identity mismatch "
                     "(checker-pin); refusing admission\n")
    sys.exit(1)
if heads.get("proxy-pair", "unresolved") != (pair or "unresolved"):
    sys.stderr.write("bank-run: receipt identity mismatch "
                     "(proxy-pair); refusing admission\n")
    sys.exit(1)
PYEOF
}

# bank_admission_startup: the frozen startup order -- (i) validate all
# live pointers, (ii) pending-intent scan, (iii) reconcile uncommitted
# swaps (each resumed swap commits forward here, before the current
# run's verification + admission below).
bank_admission_startup() {
  bank_startup_validate_pointers || exit 1
  bank_pending_scan || exit 1
  _bas_resume=$(bank_reconcile_swaps) || exit 1
  if [ -n "$_bas_resume" ]; then
    # shellcheck disable=SC2162 (rev/run-id are newline-free)
    printf '%s\n' "$_bas_resume" | while IFS= read -r _bas_line; do
      case "$_bas_line" in
        "resume "*)
          _bas_rest=${_bas_line#resume }
          _bas_rr=${_bas_rest%% *}
          _bas_run=${_bas_rest#* }
          bank_commit_forward "$_bas_rr" "$_bas_run" || exit 1
          ;;
      esac
    done || exit 1
  fi
}

# bank_admit_current: verify-then-admit the current run (identity
# gate, verifier, generation write through commit), then the
# completion marker. Assumes the admission lock is held.
bank_admit_current() {
  _bac_store="$HASKOKI_WS_ROOT/$BANK_STORE_REL"
  _bac_gen="$REV-$RUN_ID"
  _bac_journal="$_bac_store/.prune-$REV-$RUN_ID.json"
  bank_identity_gate || exit 1
  bank_verify_receipt || exit 1
  # Task 2f stage 5: the image fingerprint is a MANDATORY generation
  # member (Task 0 frozen: it joins BOTH store-read sets at stage 5):
  # no fingerprint, no admission (checked BEFORE any generation dir
  # exists, so a refusal leaves no unlinked residue).
  [ -f "$EVIDENCE_DIR/image-fingerprint.txt" ] || {
    printf 'bank-run: no image fingerprint in the evidence dir; refusing admission\n' >&2
    exit 1
  }
  mkdir -p "$_bac_store/$_bac_gen" || exit 1
  cp "$EVIDENCE_DIR/receipt.txt" "$_bac_store/$_bac_gen/receipt.txt" \
    || exit 1
  cp "$EVIDENCE_DIR/image-fingerprint.txt" \
    "$_bac_store/$_bac_gen/fingerprint" || exit 1
  python3 - "$_bac_store/$_bac_gen/generation.json" "$REV" \
    "$RUN_ID" <<'PYEOF' || exit 1
import json, sys
members = ["generation.json", "receipt.txt", "fingerprint"]
doc = {"rev": sys.argv[2], "run_id": sys.argv[3],
       "members": sorted(members)}
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump(doc, handle, indent=2, sort_keys=True)
    handle.write("\n")
PYEOF
  bank_fault_at "pre-sidecar" || exit 1
  : >"$_bac_store/.linked-$_bac_gen" || exit 1
  bank_fault_at "pre-swap" || exit 1
  _bac_doc=$(python3 - "$REV" "$RUN_ID" "$_bac_gen" <<'PYEOF' || exit 1
import json, sys
rev, run_id, gen = sys.argv[1:4]
print(json.dumps({"phase": "prepared", "rev": rev, "run_id": run_id,
                  "generation": gen, "sidecar": ".linked-%s" % gen,
                  "link_target": gen, "tracked": [], "untracked": [],
                  "items": []}, indent=2, sort_keys=True))
PYEOF
)
  bank_journal_publish "$_bac_journal" "$_bac_doc" || exit 1
  ln -sfn "$_bac_gen/" "$_bac_store/$REV" || exit 1
  bank_fault_at "post-swap" || exit 1
  _bac_prune=$(bank_prune_compute "$REV" "$_bac_gen") || exit 1
  _bac_doc=$(python3 - "$REV" "$RUN_ID" "$_bac_gen" \
    "$_bac_prune" <<'PYEOF' || exit 1
import json, sys
rev, run_id, gen, raw = sys.argv[1:5]
tracked, untracked, items = [], [], []
for line in raw.splitlines():
    if line.startswith("T "):
        tracked.append(line[2:])
    elif line.startswith("U "):
        untracked.append(line[2:])
    elif line.startswith("I "):
        path, _, kind = line[2:].partition(" ")
        items.append({"path": path, "dir": kind == "d"})
print(json.dumps({"phase": "pruning", "rev": rev, "run_id": run_id,
                  "generation": gen, "sidecar": ".linked-%s" % gen,
                  "link_target": gen, "tracked": sorted(tracked),
                  "untracked": sorted(untracked), "items": items},
                 indent=2, sort_keys=True))
PYEOF
)
  bank_journal_publish "$_bac_journal" "$_bac_doc" || exit 1
  bank_filesystem_prune "$_bac_journal" || exit 1
  _bac_doc=$(python3 - "$_bac_journal" <<'PYEOF' || exit 1
import json, sys
doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
doc["phase"] = "post-prune"
print(json.dumps(doc, indent=2, sort_keys=True))
PYEOF
)
  bank_journal_publish "$_bac_journal" "$_bac_doc" || exit 1
  bank_fault_at "post-prune" || exit 1
  bank_fault_at "pre-first-add" || exit 1
  _bac_members=$(python3 - \
    "$_bac_store/$_bac_gen/generation.json" <<'PYEOF' || exit 1
import json, sys
doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
members = doc.get("members")
if not isinstance(members, list) or not members \
        or not all(isinstance(name, str) and name
                   and "/" not in name for name in members):
    sys.stderr.write("bank-run: generation inventory invalid\n")
    sys.exit(1)
for name in sorted(members):
    print(name)
PYEOF
)
  set -- \
    "$BANK_STORE_REL/.linked-$_bac_gen" \
    "$BANK_STORE_REL/$REV"
  while IFS= read -r _bac_member; do
    [ -n "$_bac_member" ] || continue
    set -- "$@" "$BANK_STORE_REL/$_bac_gen/$_bac_member"
  done <<BCEOF
$_bac_members
BCEOF
  git -C "$HASKOKI_WS_ROOT" add -- "$@" || {
    printf 'bank-run: admission staging failed\n' >&2
    exit 1
  }
  _bac_rm=$(python3 - "$_bac_journal" <<'PYEOF' || exit 1
import json, sys
doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
for stem in doc.get("tracked", []):
    print(stem)
PYEOF
)
  if [ -n "$_bac_rm" ]; then
    # shellcheck disable=SC2162 (paths are newline-free by construction)
    printf '%s\n' "$_bac_rm" | while IFS= read -r _bac_path; do
      [ -n "$_bac_path" ] || continue
      git -C "$HASKOKI_WS_ROOT" rm -q -- \
        "$BANK_STORE_REL/$_bac_path" || exit 1
    done || {
      printf 'bank-run: admission staging failed\n' >&2
      exit 1
    }
  fi
  if [ -n "$_bac_rm" ]; then
    while IFS= read -r _bac_path; do
      [ -n "$_bac_path" ] || continue
      set -- "$@" "$BANK_STORE_REL/$_bac_path"
    done <<BCEOF
$_bac_rm
BCEOF
  fi
  bank_fault_at "pre-commit" || exit 1
  bank_store_commit "bank-admit $REV $RUN_ID" "$@"
  rm -f "$_bac_journal" || exit 1
  [ ! -e "$_bac_journal" ] || {
    printf 'bank-run: cannot clean journal\n' >&2
    exit 1
  }
  if [ "$MODE" = "task" ]; then
    printf '%s\n' "gates-task-ok (not release evidence)"
  else
    printf '%s\n' "gates-full-ok"
  fi
}

# bank_repair_store <rev>: restore a dangling pointer to the newest
# served generation (sidecar + committed link history), then commit
# the repair with its audit. CWD-independent (every path roots at
# HASKOKI_WS_ROOT; every git call pins -C).
bank_repair_store() {
  _brs_rev=$1
  case "$_brs_rev" in
    *[!0-9a-f]* | "") usage ;;
  esac
  [ "${#_brs_rev}" -eq 40 ] || usage
  _brs_store="$HASKOKI_WS_ROOT/$BANK_STORE_REL"
  _brs_link="$_brs_store/$_brs_rev"
  bank_admit_lock || exit 1
  if [ ! -L "$_brs_link" ]; then
    printf 'bank-run: pointer not dangling\n' >&2
    exit 1
  fi
  _brs_old=$(readlink "$_brs_link" | sed 's:/*$::')
  if [ -d "$_brs_store/$_brs_old" ]; then
    printf 'bank-run: pointer not dangling\n' >&2
    exit 1
  fi
  _brs_pick=$(python3 - "$HASKOKI_WS_ROOT" "$BANK_STORE_REL" \
    "$_brs_rev" <<'PYEOF' || exit 1
import os, subprocess, sys
ws, rel, rev = sys.argv[1:4]
store = os.path.join(ws, rel)
gens = sorted(name for name in os.listdir(store)
              if name.startswith(rev + "-")
              and os.path.isdir(os.path.join(store, name))
              and not os.path.islink(os.path.join(store, name)))
sidecars = {name for name in os.listdir(store)
            if name.startswith(".linked-%s-" % rev)}
proc = subprocess.run(
    ["git", "-C", ws, "log", "--format=%H", "-p", "--",
     "%s/%s" % (rel, rev)], capture_output=True, text=True)
history = []
if proc.returncode == 0:
    for line in proc.stdout.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            history.append(line[1:].rstrip("/"))
seen = set(history)
for target in history:
    if target in gens and ".linked-%s" % target in sidecars \
            and target in seen:
        gen = os.path.join(store, target)
        if os.path.isfile(os.path.join(gen, "receipt.txt")) \
                and os.path.isfile(
                    os.path.join(gen, "generation.json")):
            print(target)
            sys.exit(0)
sys.stderr.write("bank-run: no repairable generation\n")
sys.exit(1)
PYEOF
)
  for _brs_stale in "$_brs_store"/.repair-"$_brs_rev"-*.pending.json; do
    [ -e "$_brs_stale" ] || break
    rm -f "$_brs_stale" || exit 1
  done
  _brs_utc=$(date -u +%Y%m%dT%H%M%SZ)
  _brs_pending="$_brs_store/.repair-$_brs_rev-$_brs_utc.pending.json"
  _brs_audit="$_brs_store/.repair-$_brs_rev-$_brs_utc.txt"
  python3 - "$_brs_pending" "$_brs_audit" "$_brs_rev" "$_brs_pick" \
    "$_brs_old" "$_brs_utc" <<'PYEOF' || exit 1
import json, os, sys
pending, audit, rev, pick, old, utc = sys.argv[1:7]
doc = {"rev": rev, "target-generation": pick, "old-target": old,
       "actor": "bank-run", "started-at": utc}
for path, data in (
        (pending,
         (json.dumps(doc, indent=2, sort_keys=True) + "\n"
          ).encode("utf-8")),
        (audit, ("bank-repair %s %s\npointer: %s\nrestored: %s\n"
                 "was: %s\nactor: bank-run\n"
                 % (rev, utc, rev, pick, old)).encode("utf-8"))):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        with os.fdopen(fd, "wb") as handle:
            fd = None
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        if fd is not None:
            os.close(fd)
PYEOF
  bank_fault_at "repair-pre-swap" || exit 1
  ln -sfn "$_brs_pick/" "$_brs_link" || exit 1
  bank_fault_at "repair-post-swap" || exit 1
  [ "$(readlink "$_brs_link" | sed 's:/*$::')" = "$_brs_pick" ] || {
    printf 'bank-run: repair swap failed to verify\n' >&2
    exit 1
  }
  set -- \
    "$BANK_STORE_REL/$_brs_rev" \
    "$BANK_STORE_REL/$_brs_pick/receipt.txt" \
    "$BANK_STORE_REL/$_brs_pick/generation.json" \
    "$BANK_STORE_REL/.linked-$_brs_pick" \
    "$BANK_STORE_REL/.repair-$_brs_rev-$_brs_utc.txt"
  if [ -f "$_brs_store/$_brs_pick/fingerprint" ]; then
    set -- "$@" "$BANK_STORE_REL/$_brs_pick/fingerprint"
  fi
  git -C "$HASKOKI_WS_ROOT" add -- "$@" || {
    printf 'bank-run: repair staging failed\n' >&2
    exit 1
  }
  bank_store_commit "bank-repair $_brs_rev $_brs_utc" "$@"
  bank_fault_at "repair-post-commit" || exit 1
  python3 - "$_brs_pending" "$_brs_link" "$_brs_pick" <<'PYEOF' || exit 1
import json, os, sys
pending, link, pick = sys.argv[1:4]
try:
    json.load(open(pending, "r", encoding="utf-8"))
except (OSError, ValueError):
    sys.stderr.write("bank-run: repair verify failed\n")
    sys.exit(1)
try:
    live = os.readlink(link).rstrip("/")
except OSError:
    sys.stderr.write("bank-run: repair verify failed\n")
    sys.exit(1)
if live != pick:
    sys.stderr.write("bank-run: repair verify failed\n")
    sys.exit(1)
PYEOF
  rm -f "$_brs_pending" || exit 1
  [ ! -e "$_brs_pending" ] || {
    printf 'bank-run: cannot clean intent\n' >&2
    exit 1
  }
  bank_admit_unlock
  printf 'bank-repair: %s restored to %s\n' "$_brs_rev" "$_brs_pick"
}

# --- --repair-store dispatch (after the hermetic block: the repair
# inherits the main hermetic git view; only the graft path differs (no
# evidence dir on the repair path). Runs before any run work below.)
if [ -n "$REPAIR_REV" ]; then
  export GIT_GRAFT_FILE="$HASKOKI_WS_ROOT/ws/evidence/.repair-grafts-absent"
  bank_repair_store "$REPAIR_REV"
  exit "$?"
fi

# --- source tree = the repository enclosing CWD ---
SRC_TOP=$(git -C "$PWD" rev-parse --show-toplevel 2>/dev/null) || {
  printf 'bank-run: CWD is not in a repository\n' >&2
  exit 1
}
[ "$(git -C "$SRC_TOP" cat-file -t "$REV" 2>/dev/null)" = "commit" ] || {
  printf 'bank-run: rev is not a commit: %s\n' "$REV" >&2
  exit 1
}

# --- fresh checkout at the classified rev (isolated seed clone + controlled config) ---
# The checkout is materialized from CONTROLLER-OWNED git metadata, never from
# the caller's repository: `git worktree add` links to the CALLER's git
# directory, so caller-local configuration, attributes, and checkout filters
# still apply -- a smudge filter or text/eol conversion can transform tracked
# files while the HEAD + toplevel checks below still pass (the classified SHA
# would not bind the checkout bytes). Instead the controller clones
# --no-checkout from the source tree into a FRESH, controller-owned .git (a
# local clone copies objects only: no caller config, info/attributes, or
# hooks leak in -- verified), under a controller-owned EMPTY template (no
# ambient template content reaches the fresh metadata either -- verified),
# writes its OWN checkout configuration, and only then checks out the
# classified rev (ambient runtime config was scrubbed above, before the
# FIRST git operation, so no inherited sparse/filter/conversion key can
# alter what lands):
#   * core.hooksPath=/dev/null (persisted + per-command): no hook -- source,
#     template-installed, or otherwise -- ever runs in the checkout repo
#     (clone itself performs no checkout, so no hook can run before the
#     persisted value lands).
#   * core.attributesFile=/dev/null + core.autocrlf=false + core.eol=lf +
#     core.symlinks=true (persisted + per-command): no machine-global
#     attributes file, no CRLF conversion, no symlink materialization.
#   * $GITDIR/info/attributes `* -text -filter -eol -ident
#     -working-tree-encoding -crlf`: info/attributes carries the HIGHEST
#     attribute precedence (above tracked .gitattributes), so the blanket
#     unsets neutralize even in-tree hostile attributes -- including the
#     built-ins (eol=crlf forcing, $Id$ expansion) that no config key can
#     switch off (verified defeated on git 2.56.0; without the neutralizer
#     both transform the bytes).
# The checkout holds the RAW classified blob bytes; the HEAD + toplevel
# checks below still apply (fail closed). `-c` does NOT persist through
# clone (verified), so the five keys are ALSO written to the fresh local
# config explicitly: runner-time git operations inherit the same controls.
# The seed template is CONTROLLER-OWNED and EMPTY: an explicit --template
# overrides BOTH ambient template channels (GIT_TEMPLATE_DIR and
# init.templatedir, the latter also injectable via runtime config), so no
# ambient template content -- hooks, info/attributes, info/sparse-checkout
# -- can reach the fresh metadata (verified: a hostile template installs
# nothing under the flag, with or without the ambient channels set). The
# directory is freshly created under the run-unique evidence dir, so it is
# empty by construction; nothing is ever written into it.
mkdir -p "$EVIDENCE_DIR/empty-template" || {
  printf 'bank-run: checkout template failed\n' >&2
  exit 1
}
git -C "$EVIDENCE_DIR" -c core.hooksPath=/dev/null -c core.attributesFile=/dev/null -c core.autocrlf=false -c core.eol=lf -c core.symlinks=true clone --template="$EVIDENCE_DIR/empty-template" --no-checkout "$SRC_TOP" "$CHECKOUT_DIR" >&2 || {
  printf 'bank-run: checkout clone failed\n' >&2
  exit 1
}
git -C "$CHECKOUT_DIR" config --local core.hooksPath /dev/null \
  && git -C "$CHECKOUT_DIR" config --local core.attributesFile /dev/null \
  && git -C "$CHECKOUT_DIR" config --local core.autocrlf false \
  && git -C "$CHECKOUT_DIR" config --local core.eol lf \
  && git -C "$CHECKOUT_DIR" config --local core.symlinks true || {
  printf 'bank-run: checkout config failed\n' >&2
  exit 1
}
# (mkdir: the owned-empty template installs nothing, so .git/info/ is
# absent in the fresh clone -- the neutralizer must not depend on it.)
mkdir -p "$CHECKOUT_DIR/.git/info" \
  && printf '* -text -filter -eol -ident -working-tree-encoding -crlf\n' \
  >"$CHECKOUT_DIR/.git/info/attributes" || {
  printf 'bank-run: checkout attributes failed\n' >&2
  exit 1
}
git -C "$CHECKOUT_DIR" -c core.hooksPath=/dev/null -c core.attributesFile=/dev/null -c core.autocrlf=false -c core.eol=lf -c core.symlinks=true checkout --detach "$REV" >&2 || {
  printf 'bank-run: checkout failed\n' >&2
  exit 1
}

# The fresh checkout must be EXACTLY the classified rev (fail closed).
HEAD_NOW=$(git -C "$CHECKOUT_DIR" rev-parse HEAD) || {
  printf 'bank-run: checkout HEAD unreadable\n' >&2
  exit 1
}
[ "$HEAD_NOW" = "$REV" ] || {
  printf 'bank-run: checkout HEAD is not the classified rev\n' >&2
  exit 1
}
TOP_NOW=$(git -C "$CHECKOUT_DIR" rev-parse --show-toplevel) || {
  printf 'bank-run: checkout toplevel unreadable\n' >&2
  exit 1
}
[ "$TOP_NOW" = "$CHECKOUT_DIR" ] || {
  printf 'bank-run: checkout toplevel is not the checkout dir\n' >&2
  exit 1
}
# Activation marker: task mode is refused unless .gate-modes-active exists
# as a blob AT THE CLASSIFIED REV (read from the object store, never from
# the mutable checkout). Pre-activation runs are full-only by construction.
if [ "$(git -C "$SRC_TOP" cat-file -t "$REV:.gate-modes-active" 2>/dev/null || true)" = "blob" ]; then
  MARKER_PRESENT="true"
else
  MARKER_PRESENT="false"
fi

# --- current identity resolution (empty output = unresolved) ---
# The baseline lookup is anchored to the LITERAL checkout directory through
# HELD DIRECTORY DESCRIPTORS: the sampler opens the checkout, then spec/,
# then pkcs11-check/ (each O_RDONLY | O_NONBLOCK | O_DIRECTORY | O_NOFOLLOW),
# lists the basenames from the HELD pkcs11-check descriptor (fnmatch on
# basenames ONLY, so glob metacharacters in the checkout path cannot alter
# resolution), and opens the matched basename RELATIVE to that descriptor
# (O_NOFOLLOW: a re-pointed final component fails instead of escaping).
# Every step resolves relative to a descriptor opened before it, so a
# parent directory replaced mid-lookup (spec/ or pkcs11-check/ swapped for
# a symlink to external bytes) cannot redirect the open: the open either
# fails on the replaced component or still reads the pinned directory.
# Symlinks anywhere in the baseline's tree-relative path are REJECTED (the
# tree's baseline IS the pin -- an allowlisted name re-pointed at external
# bytes resolves to null, never to the outsider's pin). The baseline is
# opened NONBLOCKING and validated as a REGULAR FILE via its descriptor
# before a byte is parsed (same pattern as the proxy samplers below): a
# FIFO swapped under the baseline path resolves to null instead of hanging
# the controller on a blocking read with no writer. Bytes are parsed FROM
# THE VALIDATED DESCRIPTOR (never re-opened by name);
# non-regular/unreadable baselines resolve to null. Every I/O step inside
# the sampler (listdir/fstat/read/close) fails closed to null as well: an
# OSError (EIO) from any of them resolves UNRESOLVED so PRE-null handling
# or the launch latch forces full -- the controller NEVER aborts on
# baseline I/O errors.
resolve_checker_pin() {
  python3 - "$CHECKOUT_DIR" <<'PYEOF'
import errno, fnmatch, json, os, re, stat, sys
checkout = sys.argv[1]
DIRFLAGS = (os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0))
def unresolved(msg):
    print("bank-run: checker pin unresolved: %s" % msg, file=sys.stderr)
    raise SystemExit(0)
def islink_at(dfd, name):
    # Diagnostic ONLY: the opens below already refused -- this lstat picks
    # the message and cannot affect the null decision (no check-to-use).
    try:
        return stat.S_ISLNK(os.lstat(name, dir_fd=dfd).st_mode)
    except OSError:
        return False
def open_dir(name, dfd):
    try:
        return os.open(name, DIRFLAGS, dir_fd=dfd)
    except OSError as exc:
        if exc.errno == errno.ELOOP or islink_at(dfd, name):
            unresolved("symlink in baseline path")
        unresolved("0 baselines")
def close_quiet(fd):
    try:
        os.close(fd)
    except OSError:
        pass
def read_regular_at(dfd, name):
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(name, flags, dir_fd=dfd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            unresolved("symlink in baseline path")
        unresolved("unreadable baseline")
    try:
        # Every descriptor I/O step fails closed to null: an EIO (or any
        # OSError) from fstat/read must resolve UNRESOLVED, never escape
        # as a traceback that kills the controller (set -e) before FINAL.
        try:
            st = os.fstat(fd)
        except OSError:
            unresolved("unreadable baseline")
        if not stat.S_ISREG(st.st_mode):
            unresolved("unreadable baseline")
        chunks = []
        while True:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                unresolved("unreadable baseline")
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        close_quiet(fd)
try:
    top = os.open(checkout, DIRFLAGS)
except OSError:
    unresolved("0 baselines")
try:
    spec = open_dir("spec", top)
    try:
        pk = open_dir("pkcs11-check", spec)
        try:
            try:
                listed = os.listdir(pk)
            except OSError:
                unresolved("unreadable baseline")
            names = sorted(fnmatch.filter(
                listed, "baseline-fast-*-openssl-memory.json"))
            if len(names) != 1:
                unresolved("%d baselines" % len(names))
            data = read_regular_at(pk, names[0])
        finally:
            close_quiet(pk)
    finally:
        close_quiet(spec)
finally:
    close_quiet(top)
try:
    pin = json.loads(data.decode("utf-8")).get("checker_pin")
except (ValueError, AttributeError, RecursionError):
    # RecursionError (a deeply nested baseline exceeding the parser's
    # nesting limit) is an UNRESOLVED identity like any other decode
    # failure: null forces full via the null gate / latch, never an abort
    # that kills the controller (set -e) before FINAL dispatch.
    unresolved("unreadable baseline")
print(pin if isinstance(pin, str) and re.fullmatch(r"[0-9a-f]{40}", pin)
      else "")
PYEOF
}

# Fresh read of a proxy pair dir: called bare it reads the CURRENT caller
# pair dir (launch-time observation only; never snapshotted, never handed
# off), and called with an explicit dir + `strict` it re-hashes the
# PRE-time evidence snapshot for the handed-input validation below. Every
# member is opened NONBLOCKING and validated as a REGULAR FILE via its
# descriptor: a FIFO swapped in under a valid member name (before or
# during sampling) resolves to null instead of hanging the controller on
# a blocking read with no writer. Strict mode additionally requires the
# PRE-state SHAPE (a real dir holding real files -- symlinks rejected via
# lstat): the handed snapshot must be controller-owned bytes, never a
# classifier-planted pointer at outside bytes. (No live swapper can race
# the lstat-then-open: both classifier calls are finished when strict
# runs -- external races only.)
resolve_proxy_hash() {
  python3 - "${1:-${HASKOKI_PROXY_DIR:-}}" "${2:-}" <<'PYEOF'
import hashlib, os, stat, sys
pairdir, strict = sys.argv[1], sys.argv[2]
want = ("libpkcs11_proxy_ng_shim.so", "pkcs11-proxy-ng")
def read_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file: %s" % path)
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)
try:
    if strict != "":
        if not stat.S_ISDIR(os.lstat(pairdir).st_mode):
            raise SystemExit(0)
    if sorted(os.listdir(pairdir)) != sorted(want):
        raise SystemExit(0)
    digests = []
    for name in sorted(want):
        member = os.path.join(pairdir, name)
        if strict != "" and stat.S_ISLNK(os.lstat(member).st_mode):
            raise SystemExit(0)
        digests.append(hashlib.sha256(
            read_regular(member)).hexdigest())
except OSError:
    raise SystemExit(0)
print(digests[0] + ":" + digests[1])
PYEOF
}

# PRE-time proxy snapshot: copies the CURRENT pair files into
# $EVIDENCE_DIR/proxy-pair and prints the hash of the SNAPSHOT bytes (empty
# = unresolved). The snapshot is taken ONCE at PRE capture, so the hashed
# bytes ARE the handed bytes (no check-to-handoff window); the runner
# receives the snapshot dir, never the mutable caller dir. Each member is
# opened NONBLOCKING and validated as a REGULAR FILE via its descriptor,
# and the snapshot bytes are copied FROM THAT VALIDATED DESCRIPTOR (never
# re-opened by name): a FIFO swapped in under a valid member name resolves
# to null instead of hanging the copy on a blocking read with no writer.
# The copy preserves mode bits (chmod from the descriptor's fstat mode):
# the real runner mounts the snapshot and proxy parity fails its -x check
# on a non-executable daemon
# (scripts/test-proxy-parity.sh `[ -x "$SERVER_BIN" ]`).
snapshot_proxy_and_hash() {
  python3 - "${HASKOKI_PROXY_DIR:-}" "$EVIDENCE_DIR/proxy-pair" <<'PYEOF'
import hashlib, os, stat, sys
pairdir, snapdir = sys.argv[1], sys.argv[2]
want = ("libpkcs11_proxy_ng_shim.so", "pkcs11-proxy-ng")
def read_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode):
            raise OSError("not a regular file: %s" % path)
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks), stat.S_IMODE(mode)
    finally:
        os.close(fd)
try:
    if sorted(os.listdir(pairdir)) != sorted(want):
        raise SystemExit(0)
    os.makedirs(snapdir, exist_ok=True)
    digests = []
    for name in sorted(want):
        data, mode = read_regular(os.path.join(pairdir, name))
        dest = os.path.join(snapdir, name)
        with open(dest, "wb") as handle:
            handle.write(data)
        os.chmod(dest, mode)
        digests.append(hashlib.sha256(data).hexdigest())
except OSError:
    raise SystemExit(0)
print(digests[0] + ":" + digests[1])
PYEOF
}

# Frozen image identities: the BUILDER image (pinned tag below) and the
# LANE image ubuntu:26.04. ONE effective builder reference serves inspection
# AND handoff: the controller inspects it to a Docker .Id and hands the
# resolved .Id to the runner (immutable: a post-check retag cannot reach
# the run); when inspection fails the pinned tag itself is handed through
# (the runner's default behavior). The pinned tag equals toolchain.lock's
# [image] tag and the real runner's HASKOKI_IMAGE default (a fixture
# asserts all three agree). There is deliberately NO name or verbatim-ID
# override (fixtures stub `docker` on PATH; a caller-supplied HASKOKI_IMAGE
# never reselects inspection). Inspection must succeed AND print a valid
# .Id (sha256:<64hex>); failed or malformed inspections resolve to null
# (empty output), and partial stdout on failure is discarded.
TOOLCHAIN_REF="haskoki-dev:ghc-9.10.3"
resolve_image_id() {
  _ri_name=$1
  command -v docker >/dev/null 2>&1 || return 0
  _ri_out=$(docker image inspect --format '{{.Id}}' "$_ri_name" \
    2>/dev/null) || return 0
  _ri_hex=${_ri_out#sha256:}
  if [ "$_ri_hex" = "$_ri_out" ]; then
    return 0
  fi
  [ "${#_ri_hex}" -eq 64 ] || return 0
  case "$_ri_hex" in
    *[!0-9a-f]*) return 0 ;;
  esac
  printf '%s' "$_ri_out"
}

resolve_toolchain_id() {
  resolve_image_id "$TOOLCHAIN_REF"
}

resolve_lane_id() {
  resolve_image_id "ubuntu:26.04"
}

# Task 2f: hermetic lane setup. The bankable lane is the HERMETIC,
# CONTAINERIZED lane BY DEFAULT (plan: the wrapper containerizes the
# local lane; bank-run REQUIRES docker for lane steps -- absent ->
# refuse closed, frozen reason `no-docker`). Exports reach the runner
# (and so run-gates -> lane) via export, never on the frozen
# invocation line.
#   HASKOKI_LANE_HERMETIC  unset -> 1 (the only accepted value; any
#                          other SET value, 0 and empty included, is
#                          refused: NO opt-out on the banking path).
#   HASKOKI_LANE_CONTAINER unset -> 1 (same: only 1 is accepted).
#   UV_CACHE_DIR           default $HASKOKI_WS_ROOT/ws/evidence/uv-cache:
#                          ONE stable workspace-scoped shared cache
#                          (outside every evidence dir, so a later run
#                          reuses a populated cache); an explicit value
#                          wins. The lane provisions the directory and
#                          verifies it after every sync; checker
#                          environments stay fresh per run.
#                          Recovery: if the shared cache is ever
#                          corrupted (a failed post-sync verification
#                          that persists across runs), remove that one
#                          directory and rerun; it is a pure cache and
#                          is repopulated from the pinned mirrors. A
#                          direct run-gates run is not affected (its
#                          cache lives in its own evidence dir).
# Docker is required: the controller's own lane-image handshake (below)
# and fingerprint need it.
bank_hermetic_setup() {
  _bhs_docker="${HASKOKI_DOCKER_BIN:-docker}"
  command -v "$_bhs_docker" >/dev/null 2>&1 || {
    printf 'bank-run: no-docker: lane steps need docker\n' >&2
    exit 1
  }
  # No opt-out on the banking path: a bankable lane run is hermetic
  # AND containerized (frozen plan Task 5). Unset takes the default;
  # any SET value other than 1 is refused (0 and empty included).
  if [ -n "${HASKOKI_LANE_HERMETIC+set}" ] \
    && [ "$HASKOKI_LANE_HERMETIC" != "1" ]; then
    printf 'bank-run: HASKOKI_LANE_HERMETIC must be 1 (no opt-out on the banking path)\n' >&2
    exit 1
  fi
  HASKOKI_LANE_HERMETIC=1
  export HASKOKI_LANE_HERMETIC
  if [ -z "${UV_CACHE_DIR:-}" ]; then
    UV_CACHE_DIR="$HASKOKI_WS_ROOT/ws/evidence/uv-cache"
  fi
  export UV_CACHE_DIR
  if [ -n "${HASKOKI_LANE_CONTAINER+set}" ] \
    && [ "$HASKOKI_LANE_CONTAINER" != "1" ]; then
    printf 'bank-run: HASKOKI_LANE_CONTAINER must be 1 (no opt-out on the banking path)\n' >&2
    exit 1
  fi
  HASKOKI_LANE_CONTAINER=1
  export HASKOKI_LANE_CONTAINER
}

# Task 2f: bank-run observes the ACTUAL lane container digest via
# CREATE/INSPECT/START (D_pre -> create -> D_run -> assert -> start
# -a -> rm) and prints the ASSERTED digest. The CID's removal is
# INT/TERM trap-armed from the moment `docker create` returns it until
# the confirmed final rm (this runs in the command-substitution
# subshell that owns the CID, so the trap is armed in that context).
# The started container runs the frozen fingerprint command (the
# lane-command analog on a pristine same-digest container): its output
# becomes $EVIDENCE_DIR/image-fingerprint.txt (admission needs it; the
# containerized lane REPLACES it with its own in-container collection).
bank_lane_handshake() {
  _blh_docker="${HASKOKI_DOCKER_BIN:-docker}"
  _blh_pre=$("$_blh_docker" inspect --format '{{.Id}}' \
    "ubuntu:26.04" 2>/dev/null) || {
    printf 'bank-run: lane image missing: %s\n' "ubuntu:26.04" >&2
    exit 1
  }
  [ -n "$_blh_pre" ] || {
    printf 'bank-run: lane image missing: %s\n' "ubuntu:26.04" >&2
    exit 1
  }
  _blh_cid=$("$_blh_docker" create "ubuntu:26.04" sha256sum \
    /etc/os-release /usr/lib/x86_64-linux-gnu/libc.so.6 \
    /var/lib/dpkg/status 2>/dev/null) \
    || {
      printf 'bank-run: lane create failed\n' >&2
      exit 1
    }
  _blh_fp="$EVIDENCE_DIR/image-fingerprint.txt"
  # shellcheck disable=SC2064
  trap '"$_blh_docker" rm "$_blh_cid" >/dev/null 2>&1 || true; rm -f "$_blh_fp"; exit 130' INT
  trap '"$_blh_docker" rm "$_blh_cid" >/dev/null 2>&1 || true; rm -f "$_blh_fp"; exit 143' TERM
  _blh_run=$("$_blh_docker" inspect --format '{{.Image}}' \
    "$_blh_cid" 2>/dev/null) || _blh_run=""
  if [ "$_blh_pre" != "$_blh_run" ]; then
    "$_blh_docker" rm "$_blh_cid" >/dev/null 2>&1 || true
    trap - INT TERM
    printf 'bank-run: lane image digest mismatch (tag moved)\n' >&2
    exit 1
  fi
  rm -f "$_blh_fp"
  "$_blh_docker" start -a "$_blh_cid" >"$_blh_fp" 2>/dev/null || {
    "$_blh_docker" rm "$_blh_cid" >/dev/null 2>&1 || true
    rm -f "$_blh_fp"
    trap - INT TERM
    printf 'bank-run: lane start failed\n' >&2
    exit 1
  }
  # Disarm only once the removal is confirmed (a failed rm keeps the
  # trap armed for a retry on interruption).
  if "$_blh_docker" rm "$_blh_cid" >/dev/null 2>&1; then
    trap - INT TERM
  fi
  if [ "$(wc -l <"$_blh_fp" | tr -d ' ')" != "3" ] \
    || ! grep -q /etc/os-release "$_blh_fp" \
    || ! grep -q /usr/lib/x86_64-linux-gnu/libc.so.6 "$_blh_fp" \
    || ! grep -q /var/lib/dpkg/status "$_blh_fp"; then
    rm -f "$_blh_fp"
    printf 'bank-run: lane fingerprint incomplete\n' >&2
    exit 1
  fi
  printf '%s' "$_blh_pre"
}

# --- previous-receipt discovery: newest receipt whose rev is an ancestor
# of the classified rev; incomparable admitted ancestors -> ambiguous -> none.
select_prev_rev() {
  _store="$HASKOKI_WS_ROOT/ws/evidence/bank-receipts"
  [ -d "$_store" ] || return 0
  python3 - "$_store" "$SRC_TOP" "$REV" <<'PYEOF'
import os, re, subprocess, sys
store, src, rev = sys.argv[1], sys.argv[2], sys.argv[3]

def run(*args):
    return subprocess.run(["git", "-C", src, *args],
                          capture_output=True, text=True)

try:
    names = os.listdir(store)
except OSError:
    raise SystemExit(0)
cands = []
for name in names:
    if not re.fullmatch(r"[0-9a-f]{40}", name):
        continue
    if not os.path.islink(os.path.join(store, name)):
        continue
    if run("merge-base", "--is-ancestor", name, rev).returncode != 0:
        continue
    cands.append(name)
if not cands:
    raise SystemExit(0)
# Topologically greatest admitted rev ancestral to head: the candidate that
# descends from every other admitted ancestor (committer dates play no
# role; incomparable candidates select nothing).
tops = [cand for cand in cands
        if all(run("merge-base", "--is-ancestor", other, cand).returncode
               == 0 for other in cands if other != cand)]
if len(tops) != 1:
    print("bank-run: ambiguous base: incomparable admitted ancestors",
          file=sys.stderr)
    raise SystemExit(0)
print(tops[0])
PYEOF
}

# The MODE line is parsed INDEPENDENTLY of the identity bytes: the file is
# read as bytes and only mode:-prefixed lines are decoded, so malformed
# (non-UTF-8) identity content never aborts the mode read. Malformed
# identity bytes resolve to UNRESOLVED in the classifier (full); a
# malformed mode line itself is unusable (no output -> prev null -> full).
parse_receipt_mode() {
  python3 - "$1" <<'PYEOF'
import sys
try:
    with open(sys.argv[1], "rb") as handle:
        raw = handle.read().splitlines()
except OSError:
    raise SystemExit(0)
modes = []
for blob in raw:
    if blob.startswith(b"mode:"):
        try:
            modes.append(blob[len(b"mode:"):].decode("ascii").strip())
        except UnicodeDecodeError:
            modes.append("")
if len(modes) == 1 and modes[0] in ("full", "task"):
    print(modes[0])
PYEOF
}

# The BANKED identity headers are parsed INDEPENDENTLY of each other and of
# the mode line: the coherent receipt copy is read as bytes and each
# identity value decoded separately, so malformed (non-UTF-8) bytes in one
# line never abort the others (each resolves to UNRESOLVED instead).
# Prints three lines (checker pin, proxy-pair hash, toolchain image id;
# empty = banked-unresolved): exactly one line per header plus a strict
# shape match are required, mirroring the comparing classifier's rule
# (missing/duplicated/malformed/unparseable -> unresolved -> full). An
# unreadable copy resolves all three to unresolved (fail closed through
# the banked gate below, never an abort before FINAL). Called ONCE,
# immediately after the coherent read -- the handoff comparison below
# uses the retained values, never a re-read.
parse_banked_identities() {
  python3 - "$1" <<'PYEOF'
import re, sys
shapes = (("checker-pin:", r"[0-9a-f]{40}"),
          ("proxy-pair:", r"[0-9a-f]{64}:[0-9a-f]{64}"),
          ("image id:", r"sha256:[0-9a-f]{64}"))
try:
    with open(sys.argv[1], "rb") as handle:
        raw = handle.read().splitlines()
except OSError:
    raw = []
for prefix, shape in shapes:
    marker = prefix.encode("ascii")
    vals = [ln[len(marker):].strip() for ln in raw
            if ln.startswith(marker)]
    if len(vals) != 1:
        print("")
        continue
    try:
        value = vals[0].decode("ascii")
    except UnicodeDecodeError:
        print("")
        continue
    print(value if re.fullmatch(shape, value) is not None else "")
PYEOF
}

# Integrity snapshot of the coherent previous-receipt copy: a sha256 over
# the copy dir's sorted (name, bytes) pairs (empty output = unhashable,
# which fails closed at the check below like a mismatch). Taken
# IMMEDIATELY after the coherent read and re-verified before handoff, so
# a classifier that rewrites the copy mid-run (the PRE file hands it the
# copy's path) is detected even when the rewritten values still parse.
# Each member is opened NONBLOCKING and validated as a REGULAR FILE via
# its descriptor (open first, then fstat the descriptor -- never
# stat-then-open, so no TOCTOU): a FIFO (or symlink-to-FIFO, or
# directory) swapped under a member name resolves to unhashable instead
# of hanging the controller on a blocking read with no writer, and flows
# through the EXISTING integrity-failure latch like a hash mismatch.
hash_prev_copy() {
  python3 - "$1" <<'PYEOF'
import hashlib, os, stat, sys
root = sys.argv[1]
digest = hashlib.sha256()
def read_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file: %s" % path)
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)
try:
    names = sorted(os.listdir(root))
except OSError:
    raise SystemExit(0)
try:
    for name in names:
        data = read_regular(os.path.join(root, name))
        encoded = name.encode("utf-8", "surrogateescape")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
except OSError:
    raise SystemExit(0)
print(digest.hexdigest())
PYEOF
}

# Safe post-read of a classifier stdout capture file: the redirect creates
# the path before the classifier runs, so a returned classifier can print
# its verdict to the open fd, then swap the path for a FIFO and exit 0 --
# a blocking by-path read would then hang the controller forever with no
# writer. Open NONBLOCKING and validate the descriptor as a REGULAR FILE
# post-open (never stat-then-open, the R46-2 pattern); print the bytes only
# when regular, else print nothing. Always exits 0: callers map empty
# output through their existing fail-closed paths (first call: the
# classifier-error substitution; reclassify: skip).
read_regular_stdout() {
  python3 - "$1" <<'PYEOF'
import os, stat, sys
try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SystemExit(0)
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        sys.stdout.buffer.write(b"".join(chunks))
    finally:
        os.close(fd)
except OSError:
    raise SystemExit(0)
PYEOF
}

PREV_REV=""
PREV_PATH=""
PREV_MODE=""
PREV_COPY=""
PREV_COPY_HASH=""
BANKED_CHECKER=""
BANKED_PROXY=""
BANKED_TOOLCHAIN=""
if [ "$FORCED" != "true" ]; then
  PREV_REV=$(select_prev_rev)
  if [ -n "$PREV_REV" ]; then
    . "$BANK_BINDIR/store-read.sh"
    PREV_COPY="$EVIDENCE_DIR/prev"
    if store_read "$PREV_REV" "$PREV_COPY"; then
      PREV_MODE=$(parse_receipt_mode "$PREV_COPY/receipt.txt")
      if [ -n "$PREV_MODE" ]; then
        PREV_PATH="$PREV_COPY/receipt.txt"
        # The banked identity headers are parsed + RETAINED HERE,
        # immediately after the coherent read -- BEFORE either
        # classifier call can touch the copy (the PRE file below
        # hands the classifier the copy's path). The comparison
        # before handoff uses ONLY these retained values (the copy
        # is NEVER re-read for identity) and re-verifies the
        # snapshot hash first: a classifier that aligns the copy's
        # headers with PRE mid-run trips BOTH the retained-value
        # mismatch AND the integrity check.
        _banked_out=$(parse_banked_identities "$PREV_PATH")
        BANKED_CHECKER=$(printf '%s\n' "$_banked_out" | sed -n '1p')
        BANKED_PROXY=$(printf '%s\n' "$_banked_out" | sed -n '2p')
        BANKED_TOOLCHAIN=$(printf '%s\n' "$_banked_out" | sed -n '3p')
        PREV_COPY_HASH=$(hash_prev_copy "$PREV_COPY")
      else
        printf 'bank-run: previous receipt has no usable mode; treating as no previous\n' >&2
        PREV_REV=""
      fi
    else
      printf 'bank-run: cannot read selected previous receipt; refusing\n' >&2
      exit 1
    fi
  fi
fi

# --- PRE-request (EXACTLY these 8 keys) ---
# The proxy snapshot is taken HERE, at PRE time: PROXY_PRE hashes the
# snapshot bytes, and the runner later receives this same snapshot (plus
# the PRE-resolved builder .Id), so handoff == FINAL byte for byte.
CHECKER_PRE=$(resolve_checker_pin)
PROXY_PRE=$(snapshot_proxy_and_hash)
TOOLCHAIN_PRE=$(resolve_toolchain_id)
python3 - "$PRE_FILE" "$REV" "$NONCE" "$CHECKOUT_DIR" "$EVIDENCE_DIR" \
  "$PREV_PATH" "$PREV_REV" "$PREV_MODE" "$CHECKER_PRE" "$PROXY_PRE" \
  "$TOOLCHAIN_PRE" <<'PYEOF'
import json, sys
(path, rev, nonce, checkout, evidence, ppath, prev, mode, checker, proxy,
 toolchain) = sys.argv[1:12]
pre = {"rev": rev, "nonce": nonce, "checkout_dir": checkout,
       "evidence_dir": evidence,
       "prev_receipt": ({"path": ppath, "rev": prev, "mode": mode}
                        if prev else None),
       "checker_pin": checker or None,
       "proxy_pair_hash": proxy or None,
       "toolchain_image_id": toolchain or None}
with open(path, "w") as handle:
    json.dump(pre, handle, indent=2, sort_keys=True)
    handle.write("\n")
PYEOF

# --- test-only MID-RUN input-mutation hook ---
# There is deliberately NO value-injection seam: the change-back tests drive
# PRE-vs-launch differences through this hook (HASKOKI_TEST_MIDRUN_HOOK, an
# executable taking the checkout dir as $1) that MUTATES the inputs (fixture
# baseline bytes, proxy files, docker-shim state) after PRE capture; the
# three comparisons below (before classification, after provisioning, and
# after re-classification) re-resolve the live inputs and detect any
# drift. Production never sets the hook.
if [ -n "${HASKOKI_TEST_MIDRUN_HOOK:-}" ]; then
  "$HASKOKI_TEST_MIDRUN_HOOK" "$CHECKOUT_DIR" || {
    printf 'bank-run: mid-run hook failed\n' >&2
    exit 1
  }
fi

# --- identity sample BEFORE classification (first latch observation) ---
# Sampled AFTER the mid-run hook and BEFORE the classifier runs: drift
# introduced before classification is observed here even if the input is
# restored before dispatch. ANY sample disagreeing with PRE (this one, the
# post-provision one, or the post-reclassification one) sets the sticky
# latch (a change-back does NOT clear it); the identity samples exist ONLY
# to set the latch.
CHECKER_MID=$(resolve_checker_pin)
PROXY_MID=$(resolve_proxy_hash)
TOOLCHAIN_MID=$(resolve_toolchain_id)

# --- classify (always runs: observability) ---
# The classifier is invoked FROM THE CLASSIFIED CHECKOUT: the verdict must
# come from the bytes being classified, so an edited caller-tree copy can
# never decide the run. (No fallback to the caller tree: absent-in-checkout
# means the substitution below.) The EFFECTIVE verdict is preserved at
# classifier.verdict: either the classifier's valid stdout line or the
# frozen substitution `mode=full reason=classifier-error` (invalid/nonzero
# output, unreadable bytes, or no classifier at all). The verdict feeds
# the bankability gates below; it cannot override any of them.
CLASSIFIER="$CHECKOUT_DIR/scripts/decide-mode.sh"
VERDICT_FILE="$EVIDENCE_DIR/classifier.verdict"
# Capture paths are controller-owned scratch, always fully rewritten: clear
# any planted FIFO/symlink/dir before each capture open, so nothing the
# classifier left behind can hang a capture open (a FIFO at a redirect
# target would block the open with no reader). The clear is best-effort
# (if it cannot run, the redirect below fails instead -- substitution or
# skip -- never a hang).
rm -rf "$EVIDENCE_DIR/classifier.stdout" "$EVIDENCE_DIR/classifier.stderr" \
  2>/dev/null || true
if [ -x "$CLASSIFIER" ]; then
  # Capture to a FILE first: $(...) strips trailing newlines, which would
  # make the missing-newline case unobservable. The grammar below enforces
  # the binding newline-exact shape (single line, one trailing \n). The
  # post-read opens NONBLOCKING and validates the descriptor as a REGULAR
  # FILE (the R46-2 pattern): a FIFO swapped under the capture path by the
  # returned classifier resolves to unreadable -- the existing
  # classifier-error substitution -- instead of hanging the controller.
  set +e
  bash "$CLASSIFIER" "$PRE_FILE" >"$EVIDENCE_DIR/classifier.stdout" \
    2>"$EVIDENCE_DIR/classifier.stderr"
  CLF_RC=$?
  set -e
  # The verdict path is cleared AFTER the classifier ran (it learned the
  # evidence dir from its input, so it could have planted a FIFO there):
  # the verdict write below must never block on a planted FIFO.
  rm -rf "$VERDICT_FILE" 2>/dev/null || true
  MODE=$(python3 - "$CLF_RC" "$EVIDENCE_DIR/classifier.stdout" \
    "$VERDICT_FILE" <<'PYEOF'
import os, re, stat, sys
rc = int(sys.argv[1])
def read_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file: %s" % path)
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)
try:
    text = read_regular(sys.argv[2]).decode("ascii")
except (OSError, UnicodeDecodeError):
    text = ""
match = re.fullmatch(r"mode=(full|task)( reason=([a-z0-9-]+))?\n", text)
if rc == 0 and match is not None:
    verdict = text
else:
    verdict = "mode=full reason=classifier-error\n"
with open(sys.argv[3], "w") as handle:
    handle.write(verdict)
print(re.fullmatch(r"mode=(full|task)( reason=[a-z0-9-]+)?\n",
                   verdict).group(1))
PYEOF
)
  CLF_OUT=$(read_regular_stdout "$EVIDENCE_DIR/classifier.stdout")
  printf 'bank-run: classifier rc=%s out=%s\n' "$CLF_RC" "$CLF_OUT" >&2
else
  printf 'mode=full reason=classifier-error\n' >"$VERDICT_FILE"
  printf 'bank-run: no classifier present; running full\n' >&2
  MODE="full"
fi
# (FINAL mode is decided by the bankability gates after re-resolution.)

# --- prepare_checker(): fresh clone at the PRE pin + assertions + export.
# Provisioned at the PRE pin (the tree's pin): the recorded CHECKER_PRE is
# the identity that runs, so run-vs-baseline skew stays impossible by
# construction. When no pin can be provisioned the inherited checker path is
# cleared so the runner never sees a stale ambient dir. The clean check
# requires the status query to SUCCEED with EMPTY output.
prepare_checker() {
  # The first classifier call already ran (provisioning follows it, and the
  # handed-input restore below calls here after the second): re-establish
  # the missing graft view BEFORE the clone, which opens the graft file.
  clear_graft_plant
  if [ -z "$CHECKER_PRE" ]; then
    printf 'bank-run: checker pin unresolved; skipping checker prepare\n' >&2
    unset PKCS11_CHECK_DIR
    return 0
  fi
  _remote=${HASKOKI_CHECKER_REMOTE:-https://github.com/mingulov/pkcs11-check}
  # The provisioned checker gets the SAME isolation treatment as the seed
  # checkout above: a template-installed info/attributes (or hook, or
  # sparse pattern) would otherwise reach the fresh clone -- an attributes
  # file converting line endings transforms tracked files while HEAD still
  # reports the pin and `status --porcelain` stays empty (verified: LF
  # blob checked out as CRLF, status clean), so the runner would execute
  # skewed bytes with identity_changed=false and no failing check. The
  # clone runs under the controller-owned EMPTY template (no ambient
  # template content installs at all), the same five checkout keys are
  # passed per-command AND persisted into the fresh local config, and the
  # info/attributes neutralizer lands before the checkout: the runner
  # receives the PINNED bytes, so run-vs-baseline checker skew stays
  # impossible by construction. The clone itself checks out NOTHING
  # (--no-checkout, same order as the seed clone): an initial checkout
  # before the controls are installed would apply a TRACKED conversion
  # rule at the pin (verified: tracked eol=crlf checks out CRLF bytes),
  # and the follow-up checkout at the pin leaves those converted bytes in
  # place -- the clean check then fails closed on bytes the controller
  # itself converted, before FINAL is written.
  git -C "$CHECKOUT_DIR" -c core.hooksPath=/dev/null -c core.attributesFile=/dev/null -c core.autocrlf=false -c core.eol=lf -c core.symlinks=true clone --template="$EVIDENCE_DIR/empty-template" --no-checkout "$_remote" pkcs11-check >&2 || {
    printf 'bank-run: checker clone failed\n' >&2
    return 1
  }
  _dir="$CHECKOUT_DIR/pkcs11-check"
  git -C "$_dir" config --local core.hooksPath /dev/null \
    && git -C "$_dir" config --local core.attributesFile /dev/null \
    && git -C "$_dir" config --local core.autocrlf false \
    && git -C "$_dir" config --local core.eol lf \
    && git -C "$_dir" config --local core.symlinks true || {
    printf 'bank-run: checker config failed\n' >&2
    return 1
  }
  # (mkdir: the owned-empty template installs nothing, so .git/info/ is
  # absent in the fresh clone -- the neutralizer must not depend on it.)
  mkdir -p "$_dir/.git/info" \
    && printf '* -text -filter -eol -ident -working-tree-encoding -crlf\n' \
    >"$_dir/.git/info/attributes" || {
    printf 'bank-run: checker attributes failed\n' >&2
    return 1
  }
  git -C "$_dir" -c core.hooksPath=/dev/null -c core.attributesFile=/dev/null -c core.autocrlf=false -c core.eol=lf -c core.symlinks=true checkout "$CHECKER_PRE" >&2 || {
    printf 'bank-run: checker checkout failed: %s\n' "$CHECKER_PRE" >&2
    return 1
  }
  _head=$(git -C "$_dir" rev-parse HEAD) || return 1
  if [ "$_head" != "$CHECKER_PRE" ]; then
    printf 'bank-run: checker HEAD != pin\n' >&2
    return 1
  fi
  if ! _status_out=$(git -C "$_dir" status --porcelain 2>/dev/null); then
    printf 'bank-run: checker status check failed\n' >&2
    return 1
  fi
  if [ -n "$_status_out" ]; then
    printf 'bank-run: checker checkout dirty\n' >&2
    return 1
  fi
  PKCS11_CHECK_DIR=$(cd "$_dir" && pwd -P) || return 1
  export PKCS11_CHECK_DIR
}
prepare_checker || exit 1
# Task 2f: consume the prepare_checker() export, assert it (the lane
# inherits exactly this binding).
if [ -n "${CHECKER_PRE:-}" ]; then
  [ -n "${PKCS11_CHECK_DIR:-}" ] || {
    printf 'bank-run: checker export missing\n' >&2
    exit 1
  }
  case "$PKCS11_CHECK_DIR" in
    /*) ;;
    *) printf 'bank-run: checker export not absolute\n' >&2; exit 1 ;;
  esac
  [ -d "$PKCS11_CHECK_DIR" ] || {
    printf 'bank-run: checker export missing dir\n' >&2
    exit 1
  }
else
  [ -z "${PKCS11_CHECK_DIR:-}" ] || {
    printf 'bank-run: checker export leaked (pin unresolved)\n' >&2
    exit 1
  }
fi
bank_hermetic_setup || exit 1

# --- LAUNCH-TIME RE-RESOLUTION with STICKY FULL ---
# This comparison runs AFTER classification and checker provisioning
# (still pre-launch): a proxy replacement or builder retag during either
# operation is detected here, while the pre-classify sample above catches
# drift this sample can no longer see (an input changed and changed BACK
# during classification); a THIRD sample after the observability
# re-classification below catches drift during that second classifier
# call. Resolution genuinely RE-RUNS against the live inputs -- the
# checkout baseline re-read, the CURRENT caller pair re-hashed (no second
# snapshot), the builder tag re-inspected -- and EVERY sample is compared
# against the PRE values; ANY change or newly-unresolvable value at ANY
# point SETS the latch, which never clears (a change-back does NOT reopen
# task mode). The launch observations exist ONLY to set this latch: the
# run executes the PRE inputs (PRE snapshot + PRE-resolved .Id), so FINAL
# still records the run's own identities.
CHECKER_LAUNCH=$(resolve_checker_pin)
PROXY_LAUNCH=$(resolve_proxy_hash)
TOOLCHAIN_LAUNCH=$(resolve_toolchain_id)
IDENTITY_CHANGED="false"
if [ "$CHECKER_MID" != "$CHECKER_PRE" ] \
    || [ "$PROXY_MID" != "$PROXY_PRE" ] \
    || [ "$TOOLCHAIN_MID" != "$TOOLCHAIN_PRE" ] \
    || [ "$CHECKER_LAUNCH" != "$CHECKER_PRE" ] \
    || [ "$PROXY_LAUNCH" != "$PROXY_PRE" ] \
    || [ "$TOOLCHAIN_LAUNCH" != "$TOOLCHAIN_PRE" ]; then
  IDENTITY_CHANGED="true"
  printf 'bank-run: identity changed pre-launch; sticky full latched\n' >&2
fi

# --- observability re-classification (second classifier invocation) ---
# AFTER launch-time re-resolution (hence post-provisioning), the
# classifier runs a SECOND time over the same frozen input ($PRE_FILE),
# observing the FINAL pre-launch state: drift introduced during
# provisioning (past the first invocation) is visible to this call even
# though the first call never saw it. This call is observability ONLY --
# its stdout/stderr land in reclassify.stdout/reclassify.stderr (the
# DECISIVE first call's classifier.stdout/verdict bytes are never
# touched) and its rc/output are logged, but NOTHING it prints feeds
# MODE, classifier.verdict, IDENTITY_CHANGED, or any bankability gate
# below: a latched full stays full (and a task verdict stays task)
# regardless of what this call prints or returns, exactly as the brief
# states ("the re-classify call still runs (observability) but cannot
# override the latch"). A missing classifier skips silently (absence
# was already logged at the first call); a failing second call never
# fails the run.
if [ -x "$CLASSIFIER" ]; then
  # Cleared AFTER the first call ran (it could have planted FIFOs at these
  # paths): the redirect below must never block on a planted FIFO. The
  # post-read is the nonblocking regular-file read above: an unreadable
  # second-call capture is SKIPPED (logged empty, no verdict -- this call
  # is observability-only and feeds nothing).
  rm -rf "$EVIDENCE_DIR/reclassify.stdout" "$EVIDENCE_DIR/reclassify.stderr" \
    2>/dev/null || true
  set +e
  bash "$CLASSIFIER" "$PRE_FILE" >"$EVIDENCE_DIR/reclassify.stdout" \
    2>"$EVIDENCE_DIR/reclassify.stderr"
  RECLASSIFY_RC=$?
  set -e
  RECLASSIFY_OUT=$(read_regular_stdout "$EVIDENCE_DIR/reclassify.stdout")
  printf 'bank-run: reclassify rc=%s out=%s\n' \
    "$RECLASSIFY_RC" "$RECLASSIFY_OUT" >&2
fi

# --- lane-image lookup (BEFORE the final identity sample) ---
# The LANE image (ubuntu:26.04) is resolved HERE, before the final
# identity sample below -- NOT after the mode decision: the lookup shells
# out to docker, and an input replaced DURING that lookup (a proxy swap
# under the same window) would otherwise land past every sample and
# dispatch task mode on the stale snapshot with the latch clear. Resolving
# first keeps the lookup inside the sampled window (the sample below
# observes drift the lookup raced with); the retained ID feeds FINAL.
LANE_ID=$(bank_lane_handshake) || exit 1
# A malformed lane Id (not sha256:<64 hex>) is recorded as unresolved
# (null), exactly as before: the ID is evidence only.
_lid_hex=${LANE_ID#sha256:}
if [ "$_lid_hex" = "$LANE_ID" ] || [ "${#_lid_hex}" -ne 64 ]; then
  LANE_ID=""
else
  case "$_lid_hex" in
    *[!0-9a-f]*) LANE_ID="" ;;
  esac
fi

# --- post-reclassification identity sample (third latch observation) ---
# Sampled AFTER the observability re-classification AND the lane-image
# lookup above: drift that STARTED during that second classifier call
# (past the launch-time sample, which precedes it) or DURING the lane
# lookup is observed here. The latch only ever SETS -- a set latch never
# clears, so drift observed at any sample sticks -- and the run still
# executes the PRE inputs (the latch carries the skew signal). The
# toolchain sample runs FIRST: it shells out to docker, and cross-input
# drift landing DURING that call (a proxy swap under the same window)
# would otherwise fall past every sample of the drifted input -- sampled
# first, the checker/proxy reads after it observe the drift and latch.
TOOLCHAIN_POST=$(resolve_toolchain_id)
CHECKER_POST=$(resolve_checker_pin)
PROXY_POST=$(resolve_proxy_hash)
if [ "$CHECKER_POST" != "$CHECKER_PRE" ] \
    || [ "$PROXY_POST" != "$PROXY_PRE" ] \
    || [ "$TOOLCHAIN_POST" != "$TOOLCHAIN_PRE" ]; then
  IDENTITY_CHANGED="true"
  printf 'bank-run: identity changed during reclassification; sticky full latched\n' >&2
fi

# Validates the ACTUAL handed checker checkout (the provisioned dir the
# runner receives): exit 0 when it is exactly the verified PRE state (a
# real dir, HEAD at the pin, worktree bytes identical to the pin tree),
# nonzero on ANY deviation. The non-regular walk runs FIRST and never
# opens a file (lstat only): a FIFO planted under .git (verified: FIFO
# HEAD/index hang rev-parse/status with no writer) drifts to restore
# instead of hanging, and a git-invisible untracked FIFO in the worktree
# (verified: status stays clean) drifts instead of passing. Under .git
# only files/dirs pass (a symlink there could point git's reads at an
# outside FIFO); in the worktree symlinks pass the walk (the byte check
# below decides them against the pin). The walk ALSO rejects any
# `alternates` file under .git: the fresh clone carries none (verified),
# so its presence is drift evidence -- and it must be decided BEFORE any
# git command runs, because git follows it OUTSIDE the handed store (a
# wiped objects dir plus an alternates file pointing at an outside FIFO
# hangs status with no writer -- verified -- while the lstat walk alone
# passes: deletions are invisible to it and the file itself is regular).
# Config indirection is neutralized the same way, BEFORE the first git
# command below (audit_git_config): the handed `.git/config` is
# classifier-writable (a regular rewrite passes the walk), and git
# follows `include`/`includeIf` paths and `core.excludesFile` OUTSIDE
# the handed store -- an include pointing at an outside FIFO hangs the
# config listing itself (verified), an excludesFile FIFO hangs status
# (verified). The audit refuses every indirection key the fresh clone
# never carries, EXCEPT an include tree resolving entirely to regular
# files -- which is REMOVED from the config (nested directives inside
# become unreachable: git never loads the file) so verification proceeds
# on include-free bytes. An include-carried promisor therefore stays
# invisible to the promisor grep by design: with objects wiped it fails
# closed at the presence check below (no fetch is ever attempted -- lazy
# fetch disabled), and with intact objects the run dispatches task on
# byte-verified pin bytes (accepted residual -- pinned behavior).
# A DIRECT promisor remote is rejected next (any `*.promisor=` line in
# the now include-free local config -- the fresh clone carries none):
# with objects wiped, a promisor pointing at a stalled server hangs every
# object read the same way (verified). The pin commit's LOCAL presence is
# then verified explicitly (cat-file -e, alternates/promisor already
# neutralized, lazy fetch additionally disabled): wiped objects fail
# closed HERE instead of reaching out. The worktree is then BYTE-VERIFIED
# against the pin blobs with EXACT SET MATCH -- every tracked path's
# worktree bytes hash-equal to its pin blob (symlink targets and +x bits
# included), no extras, no missing -- because `status` on the
# adversary-controlled .git is untrusted: index flags
# (assume-unchanged/skip-worktree) and local config/excludes
# (showUntrackedFiles, info/exclude) all report CLEAN over rewritten or
# planted bytes (verified), while the byte check reads the worktree
# directly and trusts no index/config state. The pin lookup itself is
# sound: content is object-addressed under the pin SHA (unforgeable short
# of a collision; replace/graft views are neutralized by the hermetic
# environment), so ls-tree reports the true pin tree or fails closed.
# Both classifier calls are finished here, so no live adversary can swap
# between the walk and the queries below (external races only).
validate_handed_checker() {
  # Both classifier calls already ran: re-establish the missing graft view
  # BEFORE the status/ls-tree queries below, which open the graft file.
  clear_graft_plant
  python3 - "$1" <<'PYEOF' || return 1
import os, stat, sys
top = sys.argv[1]
def ok_member(path, under_git):
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        return False
    if stat.S_ISDIR(mode) or stat.S_ISREG(mode):
        return True
    if stat.S_ISLNK(mode):
        return not under_git
    return False
try:
    if not stat.S_ISDIR(os.lstat(top).st_mode):
        raise SystemExit(1)
    gitdir = os.path.join(top, ".git")
    if not stat.S_ISDIR(os.lstat(gitdir).st_mode):
        raise SystemExit(1)
    errors = []
    for root, dirs, files in os.walk(top, onerror=errors.append):
        under_git = root == gitdir or root.startswith(gitdir + os.sep)
        for name in list(dirs) + list(files):
            if under_git and name == "alternates":
                raise SystemExit(1)
            if not ok_member(os.path.join(root, name), under_git):
                raise SystemExit(1)
    if errors:
        raise SystemExit(1)
except OSError:
    raise SystemExit(1)
PYEOF
  # Config indirection is neutralized BEFORE the first git command (see
  # audit_git_config): without it the listing below would follow a
  # classifier-planted include outside the handed store and hang.
  audit_git_config "$1" || return 1
  # Promisor remotes are drift evidence (the fresh clone carries none):
  # decided here, before any object read, via the local config the audit
  # above left include-free (direct `*.promisor=` lines only -- an
  # include-carried promisor stays invisible here by design and is
  # decided by the presence check + byte verification instead).
  if ! _vh_config=$(git -C "$1" config --local --list 2>/dev/null); then
    return 1
  fi
  if printf '%s\n' "$_vh_config" | grep -i -q '\.promisor='; then
    return 1
  fi
  if ! _vh_head=$(git -C "$1" rev-parse HEAD 2>/dev/null); then
    return 1
  fi
  [ "$_vh_head" = "$2" ] || return 1
  # Deletion-aware object presence: the pin commit must exist LOCALLY
  # (alternates already rejected above, the inherited alternates channel
  # scrubbed in the hermetic block, no promisor remote, and lazy fetch
  # disabled for this query -- verified honored -- so nothing outside the
  # handed store can satisfy it): wiped objects fail closed HERE instead
  # of hanging status on a planted outside FIFO.
  if ! GIT_NO_LAZY_FETCH=1 git -C "$1" cat-file -e "$2^{commit}" \
      2>/dev/null; then
    return 1
  fi
  if ! _vh_status=$(GIT_NO_LAZY_FETCH=1 git -C "$1" -c gc.auto=0 status --porcelain 2>/dev/null); then
    return 1
  fi
  [ -z "$_vh_status" ] || return 1
  # Load-bearing worktree check: byte-verify against the pin blobs with
  # exact set match (status above is retained only as a redundant
  # reject-only tripwire for index tampering -- it can lie clean, so it
  # can never accept what this check rejects).
  python3 - "$1" "$2" <<'PYEOF' || return 1
import hashlib, os, stat, subprocess, sys
top, pin = sys.argv[1], sys.argv[2]
def blob_sha(data):
    return hashlib.sha1(
        b"blob %d\0" % len(data) + data).hexdigest().encode("ascii")
# (Lazy fetch stays disabled for this read too: the promisor rejection
# above already guarantees no promisor remote, so this is redundant --
# kept as defense in depth, matching the status query.)
proc = subprocess.run(["git", "-C", top, "ls-tree", "-r", "-z", pin],
                      capture_output=True,
                      env={**os.environ, "GIT_NO_LAZY_FETCH": "1"})
if proc.returncode != 0:
    raise SystemExit(1)
expected = {}
for entry in proc.stdout.split(b"\0"):
    if not entry:
        continue
    head, tab, rawpath = entry.partition(b"\t")
    fields = head.split(b" ")
    if not tab or len(fields) != 3:
        raise SystemExit(1)
    mode, typ, sha = fields
    if typ != b"blob" or mode not in (b"100644", b"100755", b"120000"):
        raise SystemExit(1)
    if rawpath in expected:
        raise SystemExit(1)
    expected[rawpath] = (mode, sha)
implied_dirs = set()
for rawpath in expected:
    parts = rawpath.split(b"/")
    for i in range(1, len(parts)):
        implied_dirs.add(b"/".join(parts[:i]))
topb = os.fsencode(top)
seen = set()
found_dirs = set()
try:
    stack = [(topb, b"")]
    while stack:
        fulldir, reldir = stack.pop()
        try:
            names = os.listdir(fulldir)
        except OSError:
            raise SystemExit(1)
        for name in names:
            rel = name if not reldir else reldir + b"/" + name
            if not reldir and name == b".git":
                continue
            try:
                st = os.lstat(os.path.join(fulldir, name))
            except OSError:
                raise SystemExit(1)
            if stat.S_ISDIR(st.st_mode):
                if rel in expected or rel in seen or rel in found_dirs:
                    raise SystemExit(1)
                found_dirs.add(rel)
                stack.append((os.path.join(fulldir, name), rel))
            elif stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                if rel in seen:
                    raise SystemExit(1)
                seen.add(rel)
            else:
                raise SystemExit(1)
except OSError:
    raise SystemExit(1)
if seen != set(expected) or found_dirs != implied_dirs:
    raise SystemExit(1)
for rawpath, (mode, sha) in expected.items():
    full = os.path.join(topb, rawpath)
    try:
        st = os.lstat(full)
    except OSError:
        raise SystemExit(1)
    if mode == b"120000":
        if not stat.S_ISLNK(st.st_mode):
            raise SystemExit(1)
        try:
            target = os.readlink(full)
        except OSError:
            raise SystemExit(1)
        if blob_sha(target) != sha:
            raise SystemExit(1)
        continue
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit(1)
    if bool(stat.S_IMODE(st.st_mode) & 0o111) != (mode == b"100755"):
        raise SystemExit(1)
    try:
        fd = os.open(full, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        raise SystemExit(1)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SystemExit(1)
        chunks = []
        while True:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                raise SystemExit(1)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(fd)
    if blob_sha(b"".join(chunks)) != sha:
        raise SystemExit(1)
PYEOF
  return 0
}

# --- handed-input validation + restore (after the LAST classifier call) ---
# The identity samples above re-read the CALLER inputs (checkout baseline,
# caller pair dir, builder tag) -- NOT the inputs actually HANDED to the
# runner. Both classifier calls learned every handed path from the PRE file
# (evidence_dir reveals the PRE-time proxy snapshot; checkout_dir the
# provisioned checker), and the SECOND call runs after the launch sample:
# a snapshot rewrite or a dirtied checker checkout during that call
# dispatched task with the latch clear while the handed bytes differed
# from FINAL. So AFTER the last classifier call (and after the lane lookup
# + final sample, whose docker calls share the window) the controller
# validates the ACTUAL handed inputs: the prepared snapshot re-hashed
# (strict shape) against the retained PRE hash, and the provisioned
# checkout's HEAD + cleanliness. On drift the controller RESTORES the
# verified PRE inputs and LATCHES full (proxy: re-snapshot from the caller
# dir, verified byte-equal to PRE -- restored mode bits ride the caller
# dir, which only ever fails a full run closed; checker: fresh
# re-provision at the PRE pin -- a re-clone, since the dirtied .git itself
# is untrusted); when restoration cannot reproduce the verified PRE state
# it REFUSES the launch (loud, nonzero, no dispatch -- unrecoverable
# inputs never run). Unresolved PRE inputs skip validation (unrecorded
# bytes cannot be handed, so there is nothing to verify); the handed
# toolchain .Id is an in-memory string no classifier call can mutate.
if [ -n "$PROXY_PRE" ]; then
  _snap_now=$(resolve_proxy_hash "$EVIDENCE_DIR/proxy-pair" strict)
  if [ "$_snap_now" != "$PROXY_PRE" ]; then
    printf 'bank-run: handed proxy snapshot drifted; restoring PRE inputs\n' >&2
    rm -rf "$EVIDENCE_DIR/proxy-pair"
    _snap_restored=$(snapshot_proxy_and_hash)
    if [ "$_snap_restored" != "$PROXY_PRE" ]; then
      printf 'bank-run: cannot restore verified proxy inputs; refusing launch\n' >&2
      exit 1
    fi
    IDENTITY_CHANGED="true"
    printf 'bank-run: handed proxy inputs restored from PRE; sticky full latched\n' >&2
  fi
fi
if [ -n "$CHECKER_PRE" ]; then
  if ! validate_handed_checker "$CHECKOUT_DIR/pkcs11-check" "$CHECKER_PRE"; then
    printf 'bank-run: handed checker checkout drifted; restoring PRE inputs\n' >&2
    rm -rf "$CHECKOUT_DIR/pkcs11-check"
    if ! prepare_checker; then
      printf 'bank-run: cannot restore verified checker inputs; refusing launch\n' >&2
      exit 1
    fi
    IDENTITY_CHANGED="true"
    printf 'bank-run: handed checker inputs restored from PRE; sticky full latched\n' >&2
  fi
fi

# --- banked-identity validation + comparison (controller-owned forcing) ---
# Task dispatch must not depend on the classifier for banked-side forcing:
# the controller compares the RETAINED banked identity headers (parsed
# immediately after the coherent read, before any classifier call -- the
# copy is NEVER re-read for identity here) against the current PRE values
# BEFORE the gates below decide FINAL mode. FIRST the copy's integrity is
# re-verified against the coherent-read snapshot: the classifier learned
# the copy's path from the PRE file, so a mid-run rewrite (aligning the
# copy's headers with PRE to hide drift) latches full even when the
# rewritten values still parse. A missing/malformed/unparseable banked
# header (with current resolved) refuses task through the banked gate
# (latch clear -- unresolved on the banked side, like an unresolved PRE
# identity); a banked-vs-current MISMATCH sets the sticky latch
# (identity_changed=true -- the runner re-checks it and executes full
# regardless of the verdict). Identities with an unresolved CURRENT side
# skip this comparison (the null gate below already refuses those with the
# latch clear).
BANKED_UNRESOLVED="false"
if [ -n "$PREV_REV" ]; then
  _copy_now=$(hash_prev_copy "$PREV_COPY")
  if [ -z "$PREV_COPY_HASH" ] || [ -z "$_copy_now" ] \
      || [ "$_copy_now" != "$PREV_COPY_HASH" ]; then
    IDENTITY_CHANGED="true"
    printf 'bank-run: previous receipt copy failed integrity check; sticky full latched\n' >&2
  fi
  if [ -n "$CHECKER_PRE" ]; then
    if [ -z "$BANKED_CHECKER" ]; then
      BANKED_UNRESOLVED="true"
    elif [ "$BANKED_CHECKER" != "$CHECKER_PRE" ]; then
      IDENTITY_CHANGED="true"
      printf 'bank-run: banked checker pin differs; sticky full latched\n' >&2
    fi
  fi
  if [ -n "$PROXY_PRE" ]; then
    if [ -z "$BANKED_PROXY" ]; then
      BANKED_UNRESOLVED="true"
    elif [ "$BANKED_PROXY" != "$PROXY_PRE" ]; then
      IDENTITY_CHANGED="true"
      printf 'bank-run: banked proxy pair differs; sticky full latched\n' >&2
    fi
  fi
  if [ -n "$TOOLCHAIN_PRE" ]; then
    if [ -z "$BANKED_TOOLCHAIN" ]; then
      BANKED_UNRESOLVED="true"
    elif [ "$BANKED_TOOLCHAIN" != "$TOOLCHAIN_PRE" ]; then
      IDENTITY_CHANGED="true"
      printf 'bank-run: banked toolchain id differs; sticky full latched\n' >&2
    fi
  fi
fi

# --- FINAL mode: every bankability gate must hold for task dispatch ---
# The classifier already ran (its verdict stays observable at
# classifier.verdict) but cannot override any gate: task dispatches ONLY
# when the verdict is task AND the activation marker is present at the
# classified rev AND a previous receipt was selected AND all three PRE
# identities resolved AND all three banked identity headers validated
# against them AND the sticky latch is clear AND the run is not
# forced. Anything else runs full (never task mode on unknown inputs).
if [ "$MODE" = "task" ]; then
  if [ "$IDENTITY_CHANGED" = "true" ]; then
    printf 'bank-run: task refused: identity changed pre-launch\n' >&2
    MODE="full"
  elif [ "$FORCED" = "true" ]; then
    printf 'bank-run: task refused: --force-full\n' >&2
    MODE="full"
  elif [ -z "$PREV_REV" ]; then
    printf 'bank-run: task refused: no previous receipt\n' >&2
    MODE="full"
  elif [ -z "$CHECKER_PRE" ] || [ -z "$PROXY_PRE" ] \
      || [ -z "$TOOLCHAIN_PRE" ]; then
    printf 'bank-run: task refused: unresolved PRE identity\n' >&2
    MODE="full"
  elif [ "$BANKED_UNRESOLVED" = "true" ]; then
    printf 'bank-run: task refused: unresolved banked identity\n' >&2
    MODE="full"
  elif [ "$MARKER_PRESENT" != "true" ]; then
    printf 'bank-run: task refused: gate-modes marker absent at rev\n' >&2
    MODE="full"
  fi
fi

# --- FINAL run-request.json (PRE 8 + 5 = 13 fields) ---
# Final is built ONLY from the controller-owned PRE values RETAINED IN
# MEMORY (the shell variables captured when PRE was written) plus the
# computed launch fields -- the classifier-accessible PRE file is NEVER
# reread here: a classifier that replaces it (even with `{}`) cannot
# corrupt the FINAL schema or smuggle values into the run (the old
# reread emitted a 5-field FINAL and launched on garbage). The lane ID
# below is the value retained from the lookup BEFORE the final identity
# sample (resolving it here, past every sample, would hide drift during
# the lookup). The FINAL path itself is controller-owned scratch, always
# fully rewritten: it is cleared FIRST (both classifier calls learned the
# evidence dir from PRE, so either could have planted a FIFO, symlink, or
# dir here -- a FIFO would block the write open forever with no reader),
# and the write below creates the file EXCLUSIVE and NONBLOCKING and
# validates the descriptor as a regular file -- so even if the clear
# cannot run, a surviving plant fails LOUD (nonzero exit, no FINAL, no
# dispatch -- never a hang, never a write through a symlink, never a
# partial FINAL presented as success).
rm -rf "$FINAL_FILE" 2>/dev/null || true
python3 - "$FINAL_FILE" "$REV" "$NONCE" "$CHECKOUT_DIR" "$EVIDENCE_DIR" \
  "$PREV_PATH" "$PREV_REV" "$PREV_MODE" "$CHECKER_PRE" "$PROXY_PRE" \
  "$TOOLCHAIN_PRE" "$MODE" "$RUN_ID" "$FORCED" \
  "$IDENTITY_CHANGED" "$LANE_ID" <<'PYEOF'
import json, os, stat, sys
(path, rev, nonce, checkout, evidence, ppath, prev, pmode, checker,
 proxy, toolchain, mode, run_id, forced, changed, lane) = sys.argv[1:17]
final = {"rev": rev, "nonce": nonce, "checkout_dir": checkout,
       "evidence_dir": evidence,
       "prev_receipt": ({"path": ppath, "rev": prev, "mode": pmode}
                        if prev else None),
       "checker_pin": checker or None,
       "proxy_pair_hash": proxy or None,
       "toolchain_image_id": toolchain or None,
       "mode": mode, "run_id": run_id,
       "forced": (forced == "true"),
       "identity_changed": (changed == "true"),
       "lane_image_id": lane or None}
try:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NONBLOCK, 0o644)
except OSError:
    print("bank-run: cannot create FINAL path; refusing", file=sys.stderr)
    raise SystemExit(1)
try:
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        print("bank-run: FINAL path is not a regular file; refusing",
              file=sys.stderr)
        raise SystemExit(1)
    with os.fdopen(fd, "w") as handle:
        fd = None
        json.dump(final, handle, indent=2, sort_keys=True)
        handle.write("\n")
finally:
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass
PYEOF

# --- FROZEN two-step runner invocation (env-carried, NO positional args) ---
# Execution happens in the FRESH CHECKOUT at the classified rev: the default
# relative runner resolves inside that tree. Caller-relative explicit paths
# keep their meaning: they are absolutized BEFORE entering the checkout.
_runner_explicit=${HASKOKI_RUNNER_BIN:+explicit}
: "${HASKOKI_RUNNER_BIN:=scripts/run-gates.sh}"
if [ "$_runner_explicit" = "explicit" ]; then
  case "$HASKOKI_RUNNER_BIN" in
    /*) ;;
    *) HASKOKI_RUNNER_BIN="$PWD/$HASKOKI_RUNNER_BIN" ;;
  esac
fi
if [ -n "${HASKOKI_PROXY_DIR:-}" ]; then
  case "$HASKOKI_PROXY_DIR" in
    /*) ;;
    *) HASKOKI_PROXY_DIR="$PWD/$HASKOKI_PROXY_DIR"
       export HASKOKI_PROXY_DIR ;;
  esac
fi
# Execution runs the PRE inputs: the runner receives the PRE-time proxy
# snapshot (the bytes behind the PRE hash) and the PRE-resolved builder .Id
# (immutable), so the handed inputs equal FINAL byte for byte on every
# path -- including the drift path, where the latch carries the skew
# signal. Unresolved PRE inputs fall back to the caller's pair dir / the
# pinned builder tag (full runs keep working).
if [ -n "$PROXY_PRE" ]; then
  PROXY_HANDOFF="$EVIDENCE_DIR/proxy-pair"
else
  PROXY_HANDOFF="${HASKOKI_PROXY_DIR:-}"
fi
if [ -n "$TOOLCHAIN_PRE" ]; then
  IMAGE_HANDOFF="$TOOLCHAIN_PRE"
else
  IMAGE_HANDOFF="$TOOLCHAIN_REF"
fi
cd "$CHECKOUT_DIR" || {
  printf 'bank-run: cannot enter checkout\n' >&2
  exit 1
}
if [ "$MODE" = "task" ]; then
  TASK_FLAG="--task-mode"
else
  TASK_FLAG=""
fi
BANK_RUN_RC=0
HASKOKI_EVIDENCE_DIR="$EVIDENCE_DIR" HASKOKI_PROXY_DIR="$PROXY_HANDOFF" HASKOKI_IMAGE="$IMAGE_HANDOFF" bash "$HASKOKI_RUNNER_BIN" $TASK_FLAG || BANK_RUN_RC=$?
# --- stage-4 post-run: result-to-marker mapping + admission ---
# A failed runner keeps its exit code (no verification, no marker, no
# admission -- failures withhold every success signal). A passed runner
# WITHOUT a schema-v2 receipt (fixture stub shapes, which are provably
# fixture-only, or ancient writers) keeps the stages 0-3 contract
# (exit = runner exit, no marker, no banking claim). A passed runner
# WITH a v2 receipt verifies (identity gate + the shipped verifier on
# controller-retained bindings) and, only on accept, atomically admits
# under the exclusive store lock, printing the mode's marker. Anything
# refused exits 1 with the verdict on stderr and admits nothing.
if [ "$BANK_RUN_RC" -ne 0 ]; then
  exit "$BANK_RUN_RC"
fi
if [ ! -f "$EVIDENCE_DIR/receipt.txt" ] \
    || ! grep -q '^manifest-schema: ' "$EVIDENCE_DIR/receipt.txt" \
      2>/dev/null; then
  exit 0
fi
bank_admit_lock || exit 1
bank_admission_startup || exit 1
bank_admit_current || exit 1
bank_admit_unlock
exit 0
