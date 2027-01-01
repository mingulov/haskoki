#!/bin/sh
# scripts/compile-consumer.sh -- shared C consumer compile recipe.
#
# Sourced (never executed) by scripts/test-consumers.sh,
# scripts/test-proxy-parity.sh and scripts/test-client-journeys.sh.
# Provides compile_consumer plus the source-to-executable manifest
# (manifest_sources): one recipe for every consumer build, with
# explicit flags for the width-matrix leaf and the RTS probes. The
# fixture build in run_build_native keeps its own reduced recipe
# (no -O2 -g, -ldl only): it is not a consumer build.
#
# Usage (after sourcing):
#   compile_consumer [--width-64] [--rts-incdir DIR] -o OUT SRC
# The manifest appends extra translation units for multi-source
# drivers after SRC; every driver is single-source until the C3/C4
# splits register their units here.
if [ "${0##*/}" = "compile-consumer.sh" ]; then
  echo "compile-consumer.sh is sourced, not executed" >&2
  exit 2
fi

# Source-to-executable manifest: extra translation units compiled
# beside the driver's own source, by executable basename. Empty for
# every driver until the C3/C4 splits register their units.
manifest_sources() {
  case "$1" in
    consumer_roundtrip) printf '%s' "tests/c/roundtrip_digest.c tests/c/roundtrip_login.c tests/c/roundtrip_keygen.c tests/c/roundtrip_sign.c tests/c/roundtrip_sign_pqc.c tests/c/roundtrip_cipher.c tests/c/roundtrip_wrap.c tests/c/roundtrip_derive.c tests/c/roundtrip_object.c tests/c/roundtrip_import.c tests/c/roundtrip_keymat.c" ;;
    message_routed) printf '%s' "tests/c/message_aead.c" ;;
    async_routed) printf '%s' "tests/c/async_digest.c tests/c/async_sign.c tests/c/async_cancel.c" ;;
    consumer_misuse) printf '%s' "-fPIE -pie" ;; # it needs the low addresses
    *) printf '%s' "";;
  esac
}

# One consumer build. Assembles exactly the historical cc line: the
# plain recipe plus, in order, the RTS include/rdynamic pair, the
# width leaf, and the manifest extras. Returns cc's status; the
# caller reports the failure (each site phrases it its own way).
compile_consumer() {
  _cc_width=0
  _cc_rts=""
  _cc_out=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --width-64) _cc_width=1; shift;;
      --rts-incdir) _cc_rts="${2:?compile_consumer: --rts-incdir needs a dir}"; shift 2;;
      -o) _cc_out="${2:?compile_consumer: -o needs a path}"; shift 2;;
      *) break;;
    esac
  done
  _cc_src="${1:?compile_consumer: needs a source}"
  _cc_base=$(basename "$_cc_src" .c)
  _cc_extra=$(manifest_sources "$_cc_base")
  set -- -std=c11 -O2 -g -Wall -Wextra -Werror -Ispec/vendor
  if [ -n "$_cc_rts" ]; then set -- "$@" -I"$_cc_rts" -rdynamic; fi
  if [ "$_cc_width" = 1 ]; then set -- "$@" -DHASKOKI_WIDTH_LEG=64; fi
  set -- "$@" -o "$_cc_out" "$_cc_src"
  # shellcheck disable=SC2086
  cc "$@" $_cc_extra -ldl -lpthread
}
