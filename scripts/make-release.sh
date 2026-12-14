#!/bin/sh
# scripts/make-release.sh -- release artifact builder.
#
# Builds the module + haskoki-ctl, captures the dependency closure,
# bundles a relocatable artifact, and writes the toolchain record:
#   dist-release/haskoki-<ver>/
#     lib/libhaskoki.so          the loadable module
#     lib/libHS*.so              bundled GHC/store closure (explicit)
#     lib/ossl-modules/legacy.so pinned legacy provider module
#     lib/libcrypto.so.4         pinned libcrypto for it (module builds only)
#     bin/haskoki-ctl            operator tool (needs only system libs)
#     smoke/release_smoke.c      install smoke source (self-contained)
#     smoke/include/pkcs11*.h    pinned 2.40 headers for the smoke
#     licenses/Haskoki-LICENSE   Haskoki license text
#     licenses/OpenSSL-LICENSE.txt  pinned OpenSSL license text
#     licenses/GHC-copyright     GHC distribution license grant
#     licenses/<pkg>-LICENSE     Hackage-sourced lib licenses, one per
#                                package, from the package's own
#                                cabal-store license file
#     licenses/NOTICES.md        component + attribution notices
#     closure/ldd-libhaskoki.txt captured ldd (toolchain side)
#     closure/ldd-haskoki-ctl.txt
#     closure/review.txt         closure review (see below)
#     toolchain-record.txt       compiler, sources lock, engine builds, ABI
#     INSTALL.md                 host deps + no-env setup (self-resolving bundle)
#
# Closure policy (reviewed in closure/review.txt): libcrypto is
# STATICALLY linked from the pinned /opt/openssl-4.1.0 build (no
# libcrypto/libssl in the module's ldd - stronger than "pinned .so
# only"); the dynamic closure is exactly {libHS* (bundled),
# libm/libgmp/libffi/libnuma/libc (host deps)}. No host-global
# libcrypto can interpose. The legacy CIPHER provider is the one
# runtime plugin: OpenSSL ships it only as a separate module, so the
# artifact carries the pinned legacy.so above and the module anchors
# its provider search path off its own directory at context creation
# (cbits/ossl4_ctx.c hsk_ossl4_anchor_providers); the dev tree (no
# shipped dir) keeps the baked /opt default. The host pinned build
# links legacy.so against libcrypto.so.4, so host-built artifacts
# also ship that file with legacy.so's RUNPATH repointed to
# $ORIGIN/..; the image pinned build is self-contained (no libcrypto
# NEEDED) and ships legacy.so alone.
#
# Usage:
#   scripts/make-release.sh                 # build into dist-release/
#   HASKOKI_RELEASE_DIR=<dir> scripts/make-release.sh
#
# Run (from haskoki/), inside the Docker toolchain image via bind mount:
#   docker run --rm -v "$PWD:/work" -w /work \
#     haskoki-dev:ghc-9.10.3 scripts/make-release.sh
#
# Exit status: 0 iff the artifact is complete and the review gates hold.
set -u

HERE=$(dirname "$0")
PKG="$HERE/.."
cd "$PKG" || exit 1

fail() {
  echo "FAIL: $1"
  exit 1
}

# No test hooks in one shipped ELF: the check fails closed. A missing
# nm, an unreadable file, an nm failure, or a listing without the
# expected anchor (a stripped or foreign ELF) fails the release: plain
# nm reads only .symtab, which a strip step would remove while leaving
# the dynamic symbols behind, so shared objects are examined with both
# nm and nm -D, and a listing that cannot prove itself real (non-empty,
# carrying the anchor) never passes vacuously.
check_no_hooks() { # file anchor-ere
  CHK_F=$1; CHK_ANCHOR=$2
  command -v nm >/dev/null 2>&1 || fail "nm not found (binutils required for the hook check)"
  [ -r "$CHK_F" ] || fail "cannot read $CHK_F for the hook check"
  CHK_ERR="${TMPDIR:-/tmp}/hsk-nm-$$.err"
  CHK_SYMS=$(nm "$CHK_F" 2>"$CHK_ERR") \
    || fail "nm failed on $CHK_F ($(cat "$CHK_ERR" 2>/dev/null))"
  rm -f "$CHK_ERR"
  case "$CHK_F" in
    *.so|*.so.*)
      CHK_DSYMS=$(nm -D "$CHK_F" 2>"$CHK_ERR") \
        || fail "nm -D failed on $CHK_F ($(cat "$CHK_ERR" 2>/dev/null))"
      rm -f "$CHK_ERR"
      ;;
    *) CHK_DSYMS="" ;;
  esac
  CHK_ALL="$CHK_SYMS
$CHK_DSYMS"
  [ -n "$CHK_SYMS" ] || fail "empty nm listing for $CHK_F (stripped or foreign ELF?)"
  printf '%s\n' "$CHK_ALL" | grep -Eq -- "$CHK_ANCHOR" \
    || fail "anchor '$CHK_ANCHOR' missing from nm listing of $CHK_F (stripped or foreign ELF?)"
  CHK_HOOKS=$(printf '%s\n' "$CHK_ALL" | grep -E 'hsk_ossl4_test_|_gated|capabilities_test_hook' || true)
  [ -z "$CHK_HOOKS" ] || { echo "$CHK_HOOKS"; fail "test-hook symbols in shipped $CHK_F"; }
}

# Negative-control seam (drives the same function as the release gate,
# without building): --check-hooks-only <file> <anchor-ere> ...
if [ "${1:-}" = "--check-hooks-only" ]; then
  shift
  [ $# -ge 2 ] || { echo "usage: $0 --check-hooks-only <file> <anchor-ere> ..." >&2; exit 2; }
  while [ $# -ge 2 ]; do
    check_no_hooks "$1" "$2"
    shift 2
  done
  [ $# -eq 0 ] || { echo "usage: $0 --check-hooks-only <file> <anchor-ere> ..." >&2; exit 2; }
  echo "PASS: make-release.sh --check-hooks-only (no test-hook symbols)"
  exit 0
fi

# Bundle-phase flags (the no-arg CI path below is byte-identical when
# all are unset): --source-rev <sha40> stamps the toolchain record
# instead of in-container rev-parse (a worktree .git file's gitdir
# pointer does not resolve inside the container); --project-file /
# --builddir select the Cabal project + build root for the fallback
# two-root layout (checkout-relative, never absolute).
SOURCE_REV=""
PROJECT_FILE=""
BUILDDIR_REQ=""
while [ $# -gt 0 ]; do
  case "$1" in
    --source-rev)
      [ $# -ge 2 ] || { echo "usage: $0 [--source-rev <sha>] [--project-file <file>] [--builddir <dir>]" >&2; exit 2; }
      SOURCE_REV="$2"; shift 2 ;;
    --project-file)
      [ $# -ge 2 ] || { echo "usage: $0 [--source-rev <sha>] [--project-file <file>] [--builddir <dir>]" >&2; exit 2; }
      PROJECT_FILE="$2"; shift 2 ;;
    --builddir)
      [ $# -ge 2 ] || { echo "usage: $0 [--source-rev <sha>] [--project-file <file>] [--builddir <dir>]" >&2; exit 2; }
      BUILDDIR_REQ="$2"; shift 2 ;;
    *)
      echo "usage: $0 [--source-rev <sha>] [--project-file <file>] [--builddir <dir>]" >&2; exit 2 ;;
  esac
done
case "$SOURCE_REV" in
  "") ;;
  *)
    case "$SOURCE_REV" in *[!0-9a-f]*)
      fail "bad --source-rev (want 40 hex): $SOURCE_REV" ;;
    esac
    [ "${#SOURCE_REV}" -eq 40 ] \
      || fail "bad --source-rev (want 40 hex): $SOURCE_REV"
    ;;
esac
case "$BUILDDIR_REQ" in
  /*) fail "--builddir must be checkout-relative, never absolute: $BUILDDIR_REQ" ;;
esac
case "$PROJECT_FILE" in *" "*|*"	"*)
  fail "project-file must not contain whitespace: $PROJECT_FILE" ;;
esac
case "$BUILDDIR_REQ" in *" "*|*"	"*)
  fail "--builddir must not contain whitespace: $BUILDDIR_REQ" ;;
esac
# ONE ROOT PER BUILD PHASE (frozen): the packager searches the BUNDLE
# root (dist-newstyle normally, dist-bundle under the fallback), always
# resolved against the script-relative checkout root via the cd above
# (never a toplevel-resolving rev-parse, which is forbidden in-container).
BUNDLE_BUILD_DIR="${BUILDDIR_REQ:-dist-newstyle}"

# USDT probes ship in the bundle (0.6.1): the release build always
# enables the manual `usdt` flag. sdt.h comes from the toolchain
# image (Dockerfile); a stale image self-provisions via apt (this
# script runs as root in its containers) and fails loudly otherwise.
if ! echo '#include <sys/sdt.h>' | cc -E -x c - -o /dev/null >/dev/null 2>&1; then
  echo "sys/sdt.h missing: installing systemtap-sdt-dev"
  apt-get update || fail "apt-get update failed (need systemtap-sdt-dev)"
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    systemtap-sdt-dev || fail "apt-get install systemtap-sdt-dev failed"
  echo '#include <sys/sdt.h>' | cc -E -x c - -o /dev/null >/dev/null 2>&1 \
    || fail "sys/sdt.h still missing after install"
fi

_CABAL_PROJ_ARGS=""
[ -n "$PROJECT_FILE" ] && _CABAL_PROJ_ARGS=" --project-file=$PROJECT_FILE"
[ -n "$BUILDDIR_REQ" ] && _CABAL_PROJ_ARGS="$_CABAL_PROJ_ARGS --builddir=$BUNDLE_BUILD_DIR"
# Word-split project args are the interface (values carry no whitespace).
# shellcheck disable=SC2086
cabal build all --flags=+usdt $_CABAL_PROJ_ARGS || fail "cabal build all --flags=+usdt failed"

SO_LIST=$(find "$BUNDLE_BUILD_DIR" -name 'libhaskoki*.so' 2>/dev/null | sort)
SO_COUNT=$(echo "$SO_LIST" | grep -c . || true)
[ -n "$SO_LIST" ] || fail "no loadable module found"
[ "$SO_COUNT" -eq 1 ] || fail "expected exactly one libhaskoki*.so, found $SO_COUNT"
SO="$SO_LIST"
CTL=$(find "$BUNDLE_BUILD_DIR" -path '*haskoki-ctl/haskoki-ctl' -type f 2>/dev/null | sort | head -1)
[ -n "$CTL" ] || fail "haskoki-ctl binary not found"
echo "module under test: $SO"
echo "ctl binary: $CTL"

VER=$(grep -m1 '^version:' haskoki.cabal | awk '{print $2}')
[ -n "$VER" ] || fail "cannot parse version from haskoki.cabal"
OUT="${HASKOKI_RELEASE_DIR:-dist-release}/haskoki-$VER"
rm -rf "$OUT" || fail "cannot clear prior artifact tree $OUT"
mkdir -p "$OUT/lib" "$OUT/bin" "$OUT/smoke/include" "$OUT/closure" \
  "$OUT/licenses" \
  || fail "cannot create $OUT"

cp "$SO" "$OUT/lib/libhaskoki.so" || fail "copy module"
cp "$CTL" "$OUT/bin/haskoki-ctl" || fail "copy ctl"

# The shipped module must carry exactly the pinned probe manifest.
python3 scripts/check-usdt-probes.py --so "$OUT/lib/libhaskoki.so" \
  || fail "shipped libhaskoki.so probe manifest mismatch"
cp tests/c/release_smoke.c "$OUT/smoke/" || fail "copy smoke"
cp spec/vendor/pkcs11.h "$OUT/smoke/include/" \
  || fail "copy smoke headers"

# License/notice files (required in every bundle): Haskoki's own
# license, the pinned OpenSSL license text, and the generated
# component notices below.
[ -f LICENSE ] || fail "LICENSE missing from checkout"
[ -f licenses/openssl-LICENSE.txt ] \
  || fail "licenses/openssl-LICENSE.txt missing from checkout"
cp LICENSE "$OUT/licenses/Haskoki-LICENSE" || fail "copy Haskoki license"
cp licenses/openssl-LICENSE.txt "$OUT/licenses/OpenSSL-LICENSE.txt" \
  || fail "copy OpenSSL license"

# Closure capture + review gates.
ldd "$SO" > "$OUT/closure/ldd-libhaskoki.txt" 2>&1 \
  || fail "ldd failed on module"
ldd "$CTL" > "$OUT/closure/ldd-haskoki-ctl.txt" 2>&1 \
  || fail "ldd failed on ctl"
if grep -c "not found" "$OUT/closure/ldd-libhaskoki.txt" | grep -q -v '^0$'; then
  grep "not found" "$OUT/closure/ldd-libhaskoki.txt"
  fail "module closure has unresolved libs (run: cabal build all, same container)"
fi
if grep -i -E "libcrypto|libssl" "$OUT/closure/ldd-libhaskoki.txt"; then
  fail "dynamic libcrypto/libssl in module closure (must be static pinned)"
fi
echo "STATIC: no dynamic libcrypto/libssl in module closure"

# No test hooks in the shipped ELF pair: the operator tool links the
# test-configured Haskell library (whose test-only code is purely
# additive), so prove the C hooks never reach the release tree. Either
# file gaining a hook symbol fails the release here, at build time.
check_no_hooks "$OUT/lib/libhaskoki.so" 'C_GetFunctionList'
check_no_hooks "$OUT/bin/haskoki-ctl" 'main|hs_main'
echo "STATIC: shipped module and operator tool contain no test-hook symbol"

# Bundle every libHS* the module needs (GHC RTS closure, explicit).
BUNDLED=0
ldd "$SO" | awk '/libHS.*=>/ {print $3}' | sort -u | while read -r lib; do
  [ -n "$lib" ] || continue
  cp "$lib" "$OUT/lib/" || exit 1
done || fail "bundling GHC closure failed"
BUNDLED=$(ls "$OUT/lib"/libHS*.so 2>/dev/null | wc -l)
[ "$BUNDLED" -gt 0 ] || fail "no libHS bundled (closure parse broke?)"
echo "bundled GHC closure libs: $BUNDLED"

# Provider pair (legacy cipher module + its libcrypto): R1 loads the
# "legacy" provider at open and the module is a separate .so resolved
# through the libctx search path (baked MODULESDIR under /opt, absent
# on install hosts). Ship the pinned pair so installs init without
# /opt; the module anchors the search path off its own directory when
# this dir exists (dev tree keeps the baked default).
mkdir -p "$OUT/lib/ossl-modules" || fail "cannot create provider dir"
MODDIR=""
for cand in /opt/openssl-4.1.0/lib64/ossl-modules /opt/openssl-4.1.0/lib/ossl-modules; do
  if [ -f "$cand/legacy.so" ]; then MODDIR="$cand"; break; fi
done
[ -n "$MODDIR" ] || fail "pinned legacy.so not found (need ossl-modules under /opt/openssl-4.1.0 lib64/ or lib/)"
cp "$MODDIR/legacy.so" "$OUT/lib/ossl-modules/legacy.so" || fail "copy legacy.so"
if readelf -d "$OUT/lib/ossl-modules/legacy.so" | grep -q 'NEEDED.*libcrypto'; then
  # Module-build legacy.so (host layout): it binds libcrypto.so.4, so
  # ship the pinned archive next to it and repoint its RUNPATH into
  # the artifact. In-place same-length DT-string rewrite
  # (chrpath-equivalent; perl is present on the host and in the
  # toolchain image, chrpath is not): the old prefix bytes plus NUL
  # are overwritten with the shorter new path plus NUL padding, so
  # every file offset stays valid.
  LIBCRYPTO="$(dirname "$MODDIR")/libcrypto.so.4"
  [ -f "$LIBCRYPTO" ] || fail "pinned libcrypto.so.4 not found next to $MODDIR"
  cp -L "$LIBCRYPTO" "$OUT/lib/libcrypto.so.4" || fail "copy libcrypto.so.4"
  command -v perl >/dev/null 2>&1 || fail "perl required (repoint shipped legacy.so RUNPATH)"
  command -v readelf >/dev/null 2>&1 || fail "readelf required (verify legacy.so RUNPATH)"
  OLDPREFIX="$(dirname "$MODDIR")"
  ACTUALPATHS=$(readelf -d "$OUT/lib/ossl-modules/legacy.so" | grep -E '(RPATH|RUNPATH)' | grep -oE '\[[^]]*\]' || true)
  echo "$ACTUALPATHS" | grep -qF "[$OLDPREFIX]" \
    || fail "legacy.so RUNPATH is not the pinned prefix (wont patch blind): $ACTUALPATHS"
  perl -e '
    use strict; use warnings;
    my ($f, $old, $new) = @ARGV;
    open(my $in, "<:raw", $f) or die "open $f: $!";
    my $d; { local $/; $d = <$in>; } close $in;
    my $want = $old . "\x00";
    die "new path longer than old" if length($new) + 1 > length($want);
    my $repl = $new . ("\x00" x (length($want) - length($new)));
    my $c = () = $d =~ /\Q$want\E/g;
    die "prefix occurs $c times, want >= 1" unless $c >= 1;
    $d =~ s/\Q$want\E/$repl/g;
    open(my $out, ">:raw", $f) or die "write $f: $!";
    print $out $d; close $out;
  ' "$OUT/lib/ossl-modules/legacy.so" "$OLDPREFIX" '$ORIGIN/..' \
    || fail "legacy.so RUNPATH rewrite failed"
  readelf -d "$OUT/lib/ossl-modules/legacy.so" | grep -q 'RUNPATH.*\$ORIGIN/\.\.' \
    || fail "legacy.so RUNPATH repoint failed"
  LEGCRYPTO=$(ldd "$OUT/lib/ossl-modules/legacy.so" | awk '/libcrypto\.so\.4 =>/ {print $3}')
  if [ -z "$LEGCRYPTO" ] || [ "$(realpath "$LEGCRYPTO")" != "$(realpath "$OUT/lib/libcrypto.so.4")" ]; then
    ldd "$OUT/lib/ossl-modules/legacy.so" | grep "libcrypto" || true
    fail "shipped legacy.so does not bind the artifact libcrypto.so.4"
  fi
  PROVIDER_FILES="ossl-modules/legacy.so + libcrypto.so.4"
  PROVIDER_KIND="module build; legacy.so RUNPATH repointed to \$ORIGIN/.."
  EXTRA_CRYPTO_SHA="$OUT/lib/libcrypto.so.4"
else
  # Static provider build (image layout): legacy.so binds no libcrypto
  # (self-contained, SYMBOLIC); ship it alone.
  PROVIDER_FILES="ossl-modules/legacy.so"
  PROVIDER_KIND="self-contained static provider build; no libcrypto dep"
  EXTRA_CRYPTO_SHA=""
fi
if ldd "$OUT/lib/ossl-modules/legacy.so" | grep "not found"; then
  fail "shipped legacy.so has unresolved libs"
fi
# Provider-origin check: shipped provider modules must resolve
# inside the artifact - never host /opt (absent on install hosts,
# where the baked default would dangle). Enforced here at build
# time (ldd bindings) and again by the clean-container install
# test (inside-artifact bindings on a bare image).
if ldd "$OUT/lib/ossl-modules/legacy.so" | grep "/opt/"; then
  fail "shipped legacy.so references host /opt"
fi
if [ -n "$EXTRA_CRYPTO_SHA" ]; then
  if ldd "$OUT/lib/libcrypto.so.4" | grep "/opt/"; then
    fail "shipped libcrypto.so.4 references host /opt"
  fi
fi
echo "PROVIDER-ORIGIN: shipped provider modules resolve inside the artifact (no /opt)"
echo "bundled provider: $PROVIDER_FILES ($PROVIDER_KIND; from $MODDIR)"

# Host-side (NOT bundled) dynamic deps of the module: must be exactly
# the documented system set {libm, libgmp, libffi, libnuma, libc,
# ld-linux, vdso}. (libffi/libnuma come from the OS GHC's threaded
# RTS; the ghcup alpha bindist bundles libffi instead.)
ldd "$SO" | awk '{print $1}' | grep '\.so' | grep -v '^libHS' | sort -u \
  > "$OUT/closure/host-deps.txt" || fail "cannot write host-deps record"
echo "host deps (must be system-only):"
cat "$OUT/closure/host-deps.txt"
if grep -v -E "^(libm\.so|libgmp\.so|libffi\.so|libnuma\.so|libc\.so|linux-vdso)|ld-linux" \
    "$OUT/closure/host-deps.txt" | grep -q .; then
  fail "unexpected host dep outside {libm,libgmp,libffi,libnuma,libc,ld-linux,vdso}"
fi
echo "STATIC: host deps are system-only"

# glibc floor: max GLIBC_* ref over EVERY shipped ELF - the module,
# every bundled lib including versioned names (*.so.*: the shipped
# libcrypto.so.4 on module-build layouts), the provider modules, and
# the operator tool. The module alone understates it: OS-built libHS*
# can exceed it, and the conditional libcrypto.so.4 must count when
# shipped. This figure is measured, never adjusted.
FLOOR=$(for f in "$OUT/lib"/*.so "$OUT/lib"/*.so.* \
  "$OUT/lib/ossl-modules/"*.so "$OUT/bin/haskoki-ctl"; do
  objdump -T "$f" 2>/dev/null | grep -o "GLIBC_[0-9.]*"
done | sort -uV | tail -1)
[ -n "$FLOOR" ] || fail "cannot compute glibc floor"
echo "glibc floor: $FLOOR"

# Review record. The hash/list inputs are captured (and checked)
# BEFORE the group write: a pipeline inside the group would mask a
# failed hash command behind its last stage, and the group
# redirection itself is a required metadata write (checked) -- the
# header contract is exit 0 iff the artifact is complete.
PROVIDER_SHA=$(sha256sum "$OUT/lib/ossl-modules/legacy.so" $EXTRA_CRYPTO_SHA) \
  || fail "cannot hash provider files"
[ -n "$PROVIDER_SHA" ] || fail "empty provider hash"
BUNDLED_LIST=$(ls "$OUT/lib"/libHS*.so | xargs -n1 basename | sort)
[ -n "$BUNDLED_LIST" ] || fail "empty bundled-lib inventory for review record"
HOST_DEPS=$(cat "$OUT/closure/host-deps.txt") \
  || fail "cannot read host-deps record"
{
  echo "closure review — haskoki $VER ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
  echo "module: $SO"
  echo ""
  echo "libcrypto: STATIC, pinned /opt/openssl-4.1.0 build (libcrypto.a"
  echo "linked into libhaskoki.so at build; ldd shows no libcrypto/libssl;"
  echo "no host-global libcrypto can interpose). Engine self-report:"
  /opt/openssl-4.1.0/bin/openssl version 2>/dev/null || echo "(pinned openssl CLI not on PATH; see toolchain-record)"
  echo ""
  echo "provider (shipped, \$ORIGIN-anchored): lib/$PROVIDER_FILES"
  echo "($PROVIDER_KIND) from the pinned prefix ($MODDIR);"
  echo "ldd-verified inside the artifact."
  echo "sha256:"
  printf '%s\n' "$PROVIDER_SHA" | sed 's#^#  #'
  echo ""
  echo "bundled GHC/store libs ($BUNDLED):"
  printf '%s\n' "$BUNDLED_LIST"
  echo ""
  echo "host system deps (documented in INSTALL.md + SUPPORTED-HOSTS.md):"
  printf '%s\n' "$HOST_DEPS"
  echo ""
  echo "glibc floor (max GLIBC_* version ref over lib/ + ctl):"
  echo "$FLOOR"
} > "$OUT/closure/review.txt" || fail "cannot write closure review record"
cat "$OUT/closure/review.txt"

# GHC + Hackage license texts (every shipped .so needs its grant
# identifiable here) and the per-library inventory table for the
# notices below. Origins are observed, not assumed: each bundled
# lib's source path comes from the captured ldd output above.
# /usr/lib/ghc/* is the OS GHC distribution (one Debian grant covers
# it); a cabal store path is a Hackage build (the package's own
# license file ships alongside); anything else fails loudly so a new
# origin gets classified explicitly instead of mislabeled.
[ -f /usr/share/doc/ghc/copyright ] \
  || fail "GHC distribution license not found (/usr/share/doc/ghc/copyright)"
cp /usr/share/doc/ghc/copyright "$OUT/licenses/GHC-copyright" \
  || fail "copy GHC-copyright"
GHC_DIST_VER=$(ghc --numeric-version 2>/dev/null || echo unknown)
TABLE=""
for f in "$OUT"/lib/libHS*.so; do
  b=$(basename "$f")
  SRC=$(awk -v b="$b" '$1 == b {print $3}' "$OUT/closure/ldd-libhaskoki.txt")
  case "$b" in
    libHShaskoki-*)
      ORIGIN="this project"
      LIC="Apache-2.0 (licenses/Haskoki-LICENSE)" ;;
    *)
      case "$SRC" in
        /usr/lib/ghc/*)
          ORIGIN="GHC distribution"
          LIC="BSD-3-Clause (licenses/GHC-copyright)" ;;
        */cabal/store/*)
          UNITDIR=$(dirname "$(dirname "$SRC")")
          UNIT=$(basename "$UNITDIR")
          PKG=$(echo "$UNIT" | sed -e 's/-[0-9a-f]\{32,\}$//' -e 's/-[0-9][^-]*$//')
          [ -f "$UNITDIR/share/doc/LICENSE" ] \
            || fail "license file missing for Hackage lib $b (want $UNITDIR/share/doc/LICENSE)"
          cp "$UNITDIR/share/doc/LICENSE" "$OUT/licenses/$PKG-LICENSE" \
            || fail "copy $PKG license"
          ORIGIN="Hackage"
          LIC="see licenses/$PKG-LICENSE" ;;
        *)
          fail "unrecognized origin for bundled lib $b (ldd source: ${SRC:-none})" ;;
      esac ;;
  esac
  TABLE="$TABLE$b
  origin: $ORIGIN
  license: $LIC
"
done
[ -n "$TABLE" ] || fail "empty GHC closure inventory table"

# Component + attribution notices (third-party bytes shipped above).
OSSL_URL=$(grep -m1 '^tarball-url' toolchain.lock | awk '{print $3}')
OSSL_SHA=$(grep -m1 '^tarball-sha256' toolchain.lock | awk '{print $3}')
[ -n "$OSSL_URL" ] || fail "cannot parse tarball-url from toolchain.lock"
[ -n "$OSSL_SHA" ] || fail "cannot parse tarball-sha256 from toolchain.lock"
{
  echo "# Third-party notices — haskoki $VER"
  echo ""
  echo "Built $(date -u +%Y-%m-%dT%H:%M:%SZ). Full license texts ship"
  echo "under licenses/ in this bundle."
  echo ""
  echo "## Haskoki (this project)"
  echo ""
  echo "Apache License 2.0 — full text: licenses/Haskoki-LICENSE."
  echo ""
  echo "## OpenSSL 4.1.0 (libcrypto)"
  echo ""
  echo "Apache License 2.0 — full text: licenses/OpenSSL-LICENSE.txt."
  echo "Source: $OSSL_URL"
  echo "Tarball sha256: $OSSL_SHA (also pinned in toolchain.lock)."
  echo "Shipped bytes: libcrypto.a statically linked into"
  echo "lib/libhaskoki.so, plus the pinned provider files"
  echo "(lib/$PROVIDER_FILES, ldd-verified inside this bundle)."
  echo ""
  echo "## GHC runtime closure (lib/libHS*.so, $BUNDLED libs)"
  echo ""
  echo "Per-library inventory (every file below ships in lib/):"
  echo ""
  printf '%s' "$TABLE"
  echo "Origins: GHC-distribution libs come from the Ubuntu ghc"
  echo "package (GHC $GHC_DIST_VER; license grant:"
  echo "licenses/GHC-copyright, BSD-3-Clause, Files: *); Hackage"
  echo "libs come from the frozen plan (cabal.project.freeze,"
  echo "checksummed in toolchain-record.txt) with each package's"
  echo "own license file shipped under licenses/ (see above);"
  echo "this-project is haskoki itself (Apache-2.0,"
  echo "licenses/Haskoki-LICENSE)."
  echo ""
  echo "Unresolved for the final artifact pass:"
  echo "- upstream per-package license texts for the individual"
  echo "  GHC boot libraries beyond the distribution-level grant"
  echo "  above;"
  echo "- statically linked dependencies of bin/haskoki-ctl"
  echo "  (outside the lib/libHS*.so closure inventoried here)."
  echo ""
  echo "## Pinned PKCS#11 header (smoke/include/pkcs11.h)"
  echo ""
  echo "Public domain (\"This file is in the Public Domain\" — see the"
  echo "header itself)."
  echo ""
  echo "## Host system libraries (NOT shipped; installed from the OS)"
  echo ""
  echo "libc, libm, libgmp.so.10, libffi.so.8, libnuma.so.1 — see the"
  echo "OS packages' own copyright files (Debian/Ubuntu:"
  echo "/usr/share/doc/*/copyright)."
} > "$OUT/licenses/NOTICES.md" || fail "cannot write third-party notices"

# Toolchain record inputs, captured + validated BEFORE the group
# write (see the review record above): the source revision is the
# --source-rev stamp when given, else rev-parse -- either way it
# must be a full 40-hex SHA, and the freeze/lock digests must be
# real 64-hex values, before success is reported.
RECORD_SHA="${SOURCE_REV:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
case "$RECORD_SHA" in
  *[!0-9a-f]*) fail "cannot stamp source revision (want 40 hex): $RECORD_SHA" ;;
esac
[ "${#RECORD_SHA}" -eq 40 ] \
  || fail "cannot stamp source revision (want 40 hex): $RECORD_SHA"
FREEZE_SHA=$(sha256sum cabal.project.freeze 2>/dev/null | awk '{print $1}')
case "$FREEZE_SHA" in
  *[!0-9a-f]*) fail "cannot hash cabal.project.freeze" ;;
esac
[ "${#FREEZE_SHA}" -eq 64 ] || fail "cannot hash cabal.project.freeze"
LOCK_SHA=$(sha256sum toolchain.lock 2>/dev/null | awk '{print $1}')
case "$LOCK_SHA" in
  *[!0-9a-f]*) fail "cannot hash toolchain.lock" ;;
esac
[ "${#LOCK_SHA}" -eq 64 ] || fail "cannot hash toolchain.lock"
ARTIFACT_SHA=$(cd "$OUT" && find lib bin smoke licenses -type f | sort | xargs sha256sum) \
  || fail "cannot hash artifact files"
[ -n "$ARTIFACT_SHA" ] || fail "empty artifact hash listing"
# Toolchain record.
{
  echo "toolchain record — haskoki $VER"
  echo "built: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "git SHA: $RECORD_SHA"
  echo "git branch: $(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
  echo "host ABI: $(uname -srm)"
  echo "builder image: ${HASKOKI_IMAGE:-haskoki-dev:ghc-9.10.3}"
  echo "ghc: $(ghc --version 2>/dev/null)"
  echo "cabal: $(cabal --version 2>/dev/null | head -1)"
  echo "cc: $(cc --version 2>/dev/null | head -1)"
  echo "builder glibc: $(ldd --version 2>/dev/null | head -1)"
  echo "freeze: cabal.project.freeze sha256 $FREEZE_SHA"
  echo "toolchain.lock sha256 $LOCK_SHA (build-time snapshot; the release manifest carries the packaging-time snapshot)"
  echo "engine builds:"
  echo "  openssl4 prefix: /opt/openssl-4.1.0"
  /opt/openssl-4.1.0/bin/openssl version 2>/dev/null | sed 's/^/  pinned openssl: /' || echo "  pinned openssl: CLI unavailable"
  echo "  linkage: static libcrypto.a into libhaskoki.so (extra-libraries: :libcrypto.a, exact filename)"
  echo "artifact sha256:"
  printf '%s\n' "$ARTIFACT_SHA"
} > "$OUT/toolchain-record.txt" || fail "cannot write toolchain record"
grep -qx "git SHA: $RECORD_SHA" "$OUT/toolchain-record.txt" \
  || fail "toolchain record does not carry the stamped source revision"

# INSTALL.md.
{
  echo "# haskoki $VER — install notes"
  echo ""
  echo "This directory is a relocatable runtime bundle: it runs from"
  echo "any path (including paths with spaces) with no environment"
  echo "setup, resolving its bundled closure from its own directory."
  echo ""
  echo "Contents: \`lib/libhaskoki.so\` (loadable PKCS#11 module),"
  echo "\`lib/libHS*.so\` (bundled GHC runtime closure, $BUNDLED libs),"
  echo "pinned legacy provider (\$ORIGIN-anchored): \`lib/$PROVIDER_FILES\`"
  echo "($PROVIDER_KIND), \`bin/haskoki-ctl\` (operator tool), \`smoke/\`"
  echo "(install smoke source + pinned headers), \`licenses/\` (license"
  echo "texts + third-party notices), \`closure/\` (captured"
  echo "dependency closure + review), \`toolchain-record.txt\`."
  echo ""
  echo "## Host requirements"
  echo ""
  echo "- Linux x86-64, glibc >= ${FLOOR#GLIBC_} (see SUPPORTED-HOSTS.md)."
  echo "- System libraries: libc, libm, libgmp.so.10, libffi.so.8,"
  echo "  libnuma.so.1 (Debian/Ubuntu: \`apt-get install libgmp10"
  echo "  libffi8 libnuma1\`)."
  echo "- libcrypto is statically linked from the pinned OpenSSL 4.1.0"
  echo "  build; NO system libcrypto is used or required. (The legacy"
  echo "  cipher provider ships under \`lib/\` as pinned bytes, resolved"
  echo "  inside lib/ — never the host libcrypto. \`$PROVIDER_FILES\`.)"
  echo ""
  echo "## Setup"
  echo ""
  echo "No environment setup is needed: the module resolves its"
  echo "bundled closure from its own directory (\$ORIGIN RUNPATH;"
  echo "verified: every libHS* resolves inside lib/ with"
  echo "LD_LIBRARY_PATH unset), and \`bin/haskoki-ctl\` needs no"
  echo "bundled libraries at all (only the documented system"
  echo "libraries above)."
  echo "Keep \`lib/\` together: \`libhaskoki.so\` next to the bundled"
  echo "\`libHS*.so\` files plus the provider files (do not separate"
  echo "them)."
  echo ""
  echo "Load \`lib/libhaskoki.so\` as a PKCS#11 module, or run"
  echo "\`bin/haskoki-ctl --version\`. No certification or"
  echo "production-security claim is made for this build (demo scope;"
  echo "see SUPPORTED-HOSTS.md limitations)."
} > "$OUT/INSTALL.md" || fail "cannot write INSTALL.md"

echo "artifact complete: $OUT"
du -sh "$OUT" "$OUT/lib"
echo "PASS: make-release.sh (artifact + closure + record)"
