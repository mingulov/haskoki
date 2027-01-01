#!/bin/sh
# scripts/make-release.sh -- release artifact builder.
#
# Builds the module + haskoki-ctl, captures the dependency closure,
# bundles a relocatable artifact, and writes the toolchain record:
#   dist-release/haskoki-<ver>/
#     lib/libhaskoki.so          the loadable module
#     lib/libHS*.so              bundled GHC/store closure (explicit)
#     lib/ossl-modules/legacy.so pinned legacy provider module
#     lib/hskgmp.so.10, hskffi.so.8  the builder's libgmp and libffi, renamed
#     bin/haskoki-ctl            operator tool (finds hskgmp in ../lib)
#     smoke/release_smoke        checks the module on this host
#     smoke/release_smoke.c      its source (self-contained)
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
#     toolchain-record.txt       compiler, sources, engine builds, ABI
#     INSTALL.md                 host deps + no-env setup (self-resolving bundle)
#
# Closure policy: the bundle needs nothing from the host but glibc.
# libcrypto is linked in statically from /opt/openssl. libHS*,
# libgmp and libffi ship in lib/. libgmp and libffi get other sonames:
# the loader shares a library by soname, so under their own names a host
# that loads its own libgmp or libffi later would be given ours, and ours
# would be replaced by one that is loaded already. OpenSSL ships the legacy
# provider only as a separate module; the module finds it next to itself
# (cbits/ossl4_ctx.c hsk_ossl4_anchor_providers).
#
# Usage:
#   scripts/make-release.sh                 # build into dist-release/
#   HASKOKI_RELEASE_DIR=<dir> scripts/make-release.sh
#
# Run (from haskoki/), inside the Docker toolchain image via bind mount:
#   docker run --rm -v "$PWD:/work" -w /work \
#     haskoki-dev scripts/make-release.sh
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

# The bundle ships the USDT probes; sdt.h comes with the toolchain image.
echo '#include <sys/sdt.h>' | cc -E -x c - -o /dev/null >/dev/null 2>&1 \
  || fail "sys/sdt.h missing (use the toolchain image)"

_CABAL_PROJ_ARGS=""
[ -n "$PROJECT_FILE" ] && _CABAL_PROJ_ARGS=" --project-file=$PROJECT_FILE"
[ -n "$BUILDDIR_REQ" ] && _CABAL_PROJ_ARGS="$_CABAL_PROJ_ARGS --builddir=$BUNDLE_BUILD_DIR"
# Cabal does not know which .h and .inc files a .c file includes. With a new
# time every .c file is compiled again when something in the package changed.
touch cbits/*.c
# Word-split project args are the interface (values carry no whitespace).
# shellcheck disable=SC2086
cabal build all --flags=+usdt $_CABAL_PROJ_ARGS || fail "cabal build all --flags=+usdt failed"
# An earlier build may have kept an old object: no bundle from it.
NEWEST_INCLUDE=$(ls -t cbits/*.h cbits/*.inc | head -1)
OLD_OBJECT=$(find "$BUNDLE_BUILD_DIR" -path '*/cbits/*.o' ! -newer "$NEWEST_INCLUDE" | head -1)
[ -z "$OLD_OBJECT" ] \
  || fail "$OLD_OBJECT is older than $NEWEST_INCLUDE: build in an empty directory"

SO_LIST=$(sh scripts/find-module.sh "$BUNDLE_BUILD_DIR")
SO_COUNT=$(echo "$SO_LIST" | grep -c . || true)
[ -n "$SO_LIST" ] || fail "no loadable module found"
[ "$SO_COUNT" -eq 1 ] || fail "expected exactly one libhaskoki*.so, found $SO_COUNT"
SO="$SO_LIST"
VER=$(awk '/^version:/{print $2; exit}' haskoki.cabal)
[ -n "$VER" ] || fail "cannot parse version from haskoki.cabal"
CTL=$(find "$BUNDLE_BUILD_DIR" -path "*haskoki-$VER/*haskoki-ctl/haskoki-ctl" -type f 2>/dev/null | sort | head -1)
[ -n "$CTL" ] || fail "haskoki-ctl binary not found"
echo "module under test: $SO"
echo "ctl binary: $CTL"

OUT="${HASKOKI_RELEASE_DIR:-dist-release}/haskoki-$VER"
rm -rf "$OUT" || fail "cannot clear prior artifact tree $OUT"
mkdir -p "$OUT/lib" "$OUT/bin" "$OUT/smoke/include" "$OUT/closure" \
  "$OUT/licenses" \
  || fail "cannot create $OUT"

cp "$SO" "$OUT/lib/libhaskoki.so" || fail "copy module"
cp "$CTL" "$OUT/bin/haskoki-ctl" || fail "copy ctl"

cp tests/c/release_smoke.c "$OUT/smoke/" || fail "copy smoke"
cp spec/vendor/pkcs11.h "$OUT/smoke/include/" \
  || fail "copy smoke headers"
cc -std=c11 -O2 -Wall -Wextra -Werror -I"$OUT/smoke/include" \
  -o "$OUT/smoke/release_smoke" "$OUT/smoke/release_smoke.c" -ldl \
  || fail "compile smoke"

# License/notice files (required in every bundle): Haskoki's own
# license, the pinned OpenSSL license text, and the generated
# component notices below.
[ -f LICENSE ] || fail "LICENSE missing from checkout"
[ -f licenses/openssl-LICENSE.txt ] \
  || fail "licenses/openssl-LICENSE.txt missing from checkout"
cp LICENSE "$OUT/licenses/Haskoki-LICENSE" || fail "copy Haskoki license"
cp licenses/openssl-LICENSE.txt "$OUT/licenses/OpenSSL-LICENSE.txt" \
  || fail "copy OpenSSL license"
cp licenses/ghc-LICENSE.txt "$OUT/licenses/GHC-copyright" \
  || fail "copy GHC license"
cp licenses/libffi-LICENSE.txt "$OUT/licenses/libffi-LICENSE" \
  || fail "copy libffi license"
SQLITE_VER=$(awk -F'"' '/^#define SQLITE_VERSION /{print $2}' /opt/sqlite/include/sqlite3.h)
SQLITE_URL=$(awk '$1 == "url" {print $2}' /opt/sqlite/source)
SQLITE_SUM=$(awk '$1 == "sha3-256" {print $2}' /opt/sqlite/source)
[ -n "$SQLITE_VER" ] && [ -n "$SQLITE_URL" ] && [ -n "$SQLITE_SUM" ] \
  || fail "cannot read the SQLite record under /opt/sqlite (use the toolchain image)"
cp /usr/share/licenses/gmp/COPYING.LESSERv3 "$OUT/licenses/GMP-COPYING.LESSERv3" \
  && cp /usr/share/licenses/gmp/COPYINGv3 "$OUT/licenses/GMP-COPYINGv3" \
  || fail "copy GMP license"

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

# SQLite is private to the bundle: a sqlite3_ name that a file imports comes
# from the SQLite of the program, if it has one, and crashes on our handles;
# one that a file exports can be taken over by it.
for f in "$OUT"/lib/*.so "$OUT/bin/haskoki-ctl"; do
  SYMS=$(nm -D "$f") || fail "nm -D failed on $f"
  if printf '%s\n' "$SYMS" | grep -q ' sqlite3_'; then
    printf '%s\n' "$SYMS" | grep ' sqlite3_' | head -5
    fail "SQLite names are visible in $f (see Dockerfile and SQLite/Statements.hs, closeDb)"
  fi
done
echo "STATIC: no SQLite name is imported or exported"

# libgmp and libffi under names no other library asks for. The new name has
# the length of the old one, so it is replaced in place in every string table.
GMP=$(ldd "$SO" | awk '$1 == "libgmp.so.10" {print $3}')
FFI=$(ldd "$SO" | awk '$1 == "libffi.so.8" {print $3}')
[ -f "$GMP" ] && [ -f "$FFI" ] || fail "libgmp/libffi not in the module closure"
cp -L "$GMP" "$OUT/lib/hskgmp.so.10" && cp -L "$FFI" "$OUT/lib/hskffi.so.8" \
  || fail "copy libgmp/libffi"
python3 - "$OUT"/lib/*.so* "$OUT/bin/haskoki-ctl" <<'EOPY' || fail "rename libgmp/libffi"
import sys
for path in sys.argv[1:]:
    with open(path, "rb") as f:
        old = f.read()
    new = old
    for name in (b"gmp.so.10", b"ffi.so.8"):
        new = new.replace(b"\0lib" + name + b"\0", b"\0hsk" + name + b"\0")
    if new != old:
        with open(path, "r+b") as f:
            f.write(new)
EOPY
chmod 755 "$OUT"/lib/*.so*

# Provider pair (legacy cipher module + its libcrypto): R1 loads the
# "legacy" provider at open and the module is a separate .so resolved
# through the libctx search path (baked MODULESDIR under /opt, absent
# on install hosts). Ship the pinned pair so installs init without
# /opt; the module anchors the search path off its own directory when
# this dir exists (dev tree keeps the baked default).
mkdir -p "$OUT/lib/ossl-modules" || fail "cannot create provider dir"
MODDIR=""
for cand in /opt/openssl/lib64/ossl-modules /opt/openssl/lib/ossl-modules; do
  if [ -f "$cand/legacy.so" ]; then MODDIR="$cand"; break; fi
done
[ -n "$MODDIR" ] || fail "pinned legacy.so not found (need ossl-modules under /opt/openssl lib64/ or lib/)"
cp "$MODDIR/legacy.so" "$OUT/lib/ossl-modules/legacy.so" || fail "copy legacy.so"
if readelf -d "$OUT/lib/ossl-modules/legacy.so" | grep 'NEEDED.*libcrypto'; then
  fail "legacy.so needs a shared libcrypto (want the static build of the image)"
fi
PROVIDER_FILES="ossl-modules/legacy.so"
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
echo "PROVIDER-ORIGIN: shipped provider modules resolve inside the artifact (no /opt)"
echo "bundled provider: $PROVIDER_FILES (from $MODDIR)"

# Ship without symbol tables. Only now: the hook check above reads them.
strip --strip-unneeded "$OUT"/lib/*.so* "$OUT"/lib/ossl-modules/*.so \
  "$OUT/bin/haskoki-ctl" || fail "strip"
# The shipped module must carry exactly the pinned probe manifest.
python3 scripts/check-usdt-probes.py --so "$OUT/lib/libhaskoki.so" \
  || fail "shipped libhaskoki.so probe manifest mismatch"

# What the bundle asks of the host: glibc, nothing else.
for f in "$OUT"/lib/*.so* "$OUT"/lib/ossl-modules/*.so "$OUT/bin/haskoki-ctl" "$OUT/smoke/release_smoke"; do
  objdump -p "$f" | awk '$1 == "NEEDED" {print $2}'
done | sort -u | while read -r n; do
  [ -f "$OUT/lib/$n" ] || echo "$n"
done > "$OUT/closure/host-deps.txt"
echo "host deps:"
cat "$OUT/closure/host-deps.txt"
grep -q '^libc\.so\.6$' "$OUT/closure/host-deps.txt" || fail "host-deps record is not plausible"
if grep -vE '^(lib(c|m|dl|rt|util|pthread)\.so\.[0-9]|ld-linux-(x86-64\.so\.2|aarch64\.so\.1))$' "$OUT/closure/host-deps.txt"; then
  fail "the bundle needs the host libraries above"
fi

# The oldest glibc all shipped files load on. The limit is the promise in
# SUPPORTED-HOSTS.md (RHEL 9).
FLOOR=$(for f in "$OUT/lib"/*.so "$OUT/lib"/*.so.* \
  "$OUT/lib/ossl-modules/"*.so "$OUT/bin/haskoki-ctl" "$OUT/smoke/release_smoke"; do
  objdump -T "$f" 2>/dev/null | grep -o "GLIBC_[0-9.]*"
done | sort -uV | tail -1)
[ -n "$FLOOR" ] || fail "cannot compute glibc floor"
echo "glibc floor: $FLOOR"
[ "$(printf '%s\n' "$FLOOR" GLIBC_2.34 | sort -V | tail -1)" = GLIBC_2.34 ] \
  || fail "the bundle needs $FLOOR, more than GLIBC_2.34"

# Review record. The hash/list inputs are captured (and checked)
# BEFORE the group write: a pipeline inside the group would mask a
# failed hash command behind its last stage, and the group
# redirection itself is a required metadata write (checked) -- the
# header contract is exit 0 iff the artifact is complete.
PROVIDER_SHA=$(sha256sum "$OUT/lib/ossl-modules/legacy.so") \
  || fail "cannot hash provider files"
[ -n "$PROVIDER_SHA" ] || fail "empty provider hash"
FFI_VER=$(grep -m1 -o 'libffi [0-9][0-9.]*' "$(ghc-pkg field rts include-dirs --simple-output | awk '{print $1}')/ffi.h")
[ -n "$FFI_VER" ] || fail "cannot read the libffi version from GHC's ffi.h"
GMP_PKG=$(rpm -q --qf '%{NAME} %{VERSION}-%{RELEASE}' gmp) || fail "cannot name the gmp package"
BUNDLED_LIST=$(ls "$OUT/lib"/libHS*.so | xargs -n1 basename | sort)
[ -n "$BUNDLED_LIST" ] || fail "empty bundled-lib inventory for review record"
HOST_DEPS=$(cat "$OUT/closure/host-deps.txt") \
  || fail "cannot read host-deps record"
{
  echo "closure review — haskoki $VER ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
  echo "module: $SO"
  echo ""
  echo "libcrypto: STATIC, pinned /opt/openssl build (libcrypto.a"
  echo "linked into libhaskoki.so at build; ldd shows no libcrypto/libssl;"
  echo "no host-global libcrypto can interpose). Engine self-report:"
  /opt/openssl/bin/openssl version 2>/dev/null || echo "(pinned openssl CLI not on PATH; see toolchain-record)"
  echo ""
  echo "provider (shipped, \$ORIGIN-anchored): lib/$PROVIDER_FILES"
  echo "from the pinned prefix ($MODDIR);"
  echo "ldd-verified inside the artifact."
  echo "sha256:"
  printf '%s\n' "$PROVIDER_SHA" | sed 's#^#  #'
  echo ""
  echo "bundled GHC/store libs ($BUNDLED):"
  printf '%s\n' "$BUNDLED_LIST"
  echo ""
  echo "bundled under a private soname: libgmp ($GMP_PKG),"
  echo "$FFI_VER (from the GHC distribution)"
  echo ""
  echo "host system deps:"
  printf '%s\n' "$HOST_DEPS"
  echo ""
  echo "glibc floor (max GLIBC_* version ref over lib/ + ctl):"
  echo "$FLOOR"
} > "$OUT/closure/review.txt" || fail "cannot write closure review record"
cat "$OUT/closure/review.txt"

# GHC + Hackage license texts (every shipped .so needs its grant
# identifiable here) and the per-library inventory table for the
# notices below. Origins are observed, not assumed: each bundled
# lib's source path comes from the captured ldd output above. Below the
# compiler's own directory it is the GHC distribution; a cabal store path is a
# Hackage build (the package's own license file ships alongside); anything
# else fails.
GHC_LIBS=$(realpath "$(ghc --print-libdir)") || fail "ghc --print-libdir failed"
GHC_DIST_VER=$(ghc --numeric-version)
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
        "$GHC_LIBS"/*)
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
OSSL_VER=$(/opt/openssl/bin/openssl version | awk '{print $2}')
OSSL_URL=$(awk '$1 == "url" {print $2}' /opt/openssl/source)
OSSL_SHA=$(awk '$1 == "sha256" {print $2}' /opt/openssl/source)
[ -n "$OSSL_VER" ] && [ -n "$OSSL_URL" ] && [ -n "$OSSL_SHA" ] \
  || fail "cannot read the OpenSSL record under /opt/openssl (use the toolchain image)"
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
  echo "## OpenSSL $OSSL_VER (libcrypto)"
  echo ""
  echo "Apache License 2.0 — full text: licenses/OpenSSL-LICENSE.txt."
  echo "Source: $OSSL_URL"
  echo "Tarball sha256: $OSSL_SHA"
  echo "Shipped bytes: libcrypto.a statically linked into"
  echo "lib/libhaskoki.so, plus the pinned provider files"
  echo "(lib/$PROVIDER_FILES, ldd-verified inside this bundle)."
  echo ""
  echo "## SQLite $SQLITE_VER"
  echo ""
  echo "Public domain (https://sqlite.org/copyright.html)."
  echo "Source: $SQLITE_URL"
  echo "SHA3-256: $SQLITE_SUM"
  echo "Shipped bytes: statically linked into lib/libHSdirect-sqlite-*.so and"
  echo "bin/haskoki-ctl."
  echo ""
  echo "## GMP (lib/hskgmp.so.10)"
  echo ""
  echo "LGPL-3.0-or-later or GPL-2.0-or-later - full texts:"
  echo "licenses/GMP-COPYING.LESSERv3, licenses/GMP-COPYINGv3."
  echo "The file is libgmp.so.10 of the AlmaLinux 9 package"
  echo "$GMP_PKG with the soname changed; source package:"
  echo "https://repo.almalinux.org/vault/9/AppStream/Source/Packages/"
  echo "or https://gmplib.org/. You may replace it with your own build"
  echo "of libgmp.so.10 that has the soname hskgmp.so.10."
  echo ""
  echo "## libffi (lib/hskffi.so.8)"
  echo ""
  echo "MIT - full text: licenses/libffi-LICENSE. From the GHC"
  echo "distribution, with the soname changed."
  echo ""
  echo "## GHC runtime closure (lib/libHS*.so, $BUNDLED libs)"
  echo ""
  echo "Per-library inventory (every file below ships in lib/):"
  echo ""
  printf '%s' "$TABLE"
  echo "Origins: GHC-distribution libs come from the official"
  echo "binary distribution of GHC $GHC_DIST_VER (license grant:"
  echo "licenses/GHC-copyright, BSD-3-Clause); Hackage"
  echo "libs come from the frozen plan (cabal.project.freeze,"
  echo "checksummed in toolchain-record.txt) with each package's"
  echo "own license file shipped under licenses/ (see above);"
  echo "this-project is haskoki itself (Apache-2.0,"
  echo "licenses/Haskoki-LICENSE)."
  echo ""
  echo "## Pinned PKCS#11 header (smoke/include/pkcs11.h)"
  echo ""
  echo "Public domain (\"This file is in the Public Domain\" — see the"
  echo "header itself)."
  echo ""
  echo "## Host system libraries (NOT shipped; installed from the OS)"
  echo ""
  echo "glibc only (libc, libm, libdl, librt, libutil, libpthread, ld-linux)."
} > "$OUT/licenses/NOTICES.md" || fail "cannot write third-party notices"

# Toolchain record inputs, captured + validated BEFORE the group
# write (see the review record above): the source revision is the
# --source-rev stamp when given, else rev-parse -- either way it
# must be a full 40-hex SHA, and the freeze digest must be a real
# 64-hex value, before success is reported.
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
  echo "builder system: $(. /etc/os-release && echo "$PRETTY_NAME")"
  echo "ghc: $(ghc --version 2>/dev/null)"
  echo "cabal: $(cabal --version 2>/dev/null | head -1)"
  echo "cc: $(cc --version 2>/dev/null | head -1)"
  echo "builder glibc: $(ldd --version 2>/dev/null | head -1)"
  echo "freeze: cabal.project.freeze sha256 $FREEZE_SHA"
  echo "engine builds:"
  echo "  openssl4 prefix: /opt/openssl"
  /opt/openssl/bin/openssl version 2>/dev/null | sed 's/^/  pinned openssl: /' || echo "  pinned openssl: CLI unavailable"
  echo "  sqlite: $SQLITE_VER, static libsqlite3.a into libHSdirect-sqlite and haskoki-ctl"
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
  echo "pinned legacy provider (\$ORIGIN-anchored): \`lib/$PROVIDER_FILES\`,"
  echo "\`lib/hskgmp.so.10\` and \`lib/hskffi.so.8\` (libgmp and libffi"
  echo "under private names), \`bin/haskoki-ctl\` (operator tool), \`smoke/\`"
  echo "(install smoke source + pinned headers), \`licenses/\` (license"
  echo "texts + third-party notices), \`closure/\` (captured"
  echo "dependency closure + review), \`toolchain-record.txt\`."
  echo ""
  echo "## Host requirements"
  echo ""
  echo "- Linux $(uname -m), glibc >= ${FLOOR#GLIBC_}."
  echo "- No packages to install: everything but glibc is in lib/."
  echo "- libcrypto is statically linked from the pinned OpenSSL 4.1"
  echo "  build; NO system libcrypto is used or required. (The legacy"
  echo "  cipher provider ships under \`lib/\` as pinned bytes, resolved"
  echo "  inside lib/ — never the host libcrypto. \`$PROVIDER_FILES\`.)"
  echo ""
  echo "## Setup"
  echo ""
  echo "No environment setup is needed: the module resolves its"
  echo "bundled closure from its own directory (\$ORIGIN RUNPATH;"
  echo "verified: every libHS* resolves inside lib/ with"
  echo "LD_LIBRARY_PATH unset), and \`bin/haskoki-ctl\` looks in"
  echo "\`../lib\`. Keep \`bin/\` and \`lib/\` together: \`libhaskoki.so\` next to the bundled"
  echo "\`libHS*.so\` files plus the provider files (do not separate"
  echo "them)."
  echo ""
  echo "To check this host: \`smoke/release_smoke lib/libhaskoki.so\`"
  echo "ends with SMOKE-OK."
  echo ""
  echo "## First token"
  echo ""
  echo "\`\`\`sh"
  echo "bin/haskoki-ctl token new --dir token --seed-keys"
  echo ". token/env.sh    # sets HASKOKI_MODULE, HASKOKI_CONFIG and the PINs"
  echo "\`\`\`"
  echo ""
  echo "Then load \`lib/libhaskoki.so\` as the PKCS#11 module of your client."
  echo "This is a demo and test token: no certification or"
  echo "production-security claim is made."
} > "$OUT/INSTALL.md" || fail "cannot write INSTALL.md"

echo "artifact complete: $OUT"
du -sh "$OUT" "$OUT/lib"
echo "PASS: make-release.sh (artifact + closure + record)"
