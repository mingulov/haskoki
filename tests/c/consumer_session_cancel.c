/* tests/c/consumer_session_cancel.c -- C_SessionCancel live-behavior pins.
 *
 * Drives the real C_SessionCancel table slot (3.2 and 3.0 tables) through
 * the built shared module: cancel clears CKR_OPERATION_ACTIVE so the
 * session re-inits clean (the MCT recovery path), selective masks keep
 * unselected operations, and unknown sessions refuse.
 *
 * Scenario per table (CKM_SHA256 digest, no key required):
 *   - C_DigestInit OK; second C_DigestInit is CKR_OPERATION_ACTIVE
 *   - C_SessionCancel(CKF_ENCRYPT) OK; digest still active
 *     (second init still CKR_OPERATION_ACTIVE)
 *   - C_SessionCancel(CKF_DIGEST) OK; C_DigestInit OK again
 *   - C_SessionCancel(0) with an active op OK; digest still active
 *   - C_SessionCancel(0) idle OK (idempotent no-op)
 *   - C_SessionCancel(unknown session) is CKR_SESSION_HANDLE_INVALID
 *
 * Pre-init C_SessionCancel (NOT_INITIALIZED) stays pinned by the
 * layout probes (tests/c/layout_300.c, layout_310.c).
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and drives it through the pinned 3.2
 * headers. Scenario lines carry "crypto:" (excluded from the proxy
 * parity diff; asserted strictly per mode). Proxy mode NULL-guards
 * the 3.x slot: a shim without C_SessionCancel skips via "invent:".
 *
 * This TU deliberately includes ONLY the pinned vendor headers plus
 * tests/c/prelude.h (shared harness prelude, likewise independent);
 * it never consumes provider-generated artifacts (enforced by the
 * driver script's independence guard).
 *
 * Compile with -Ispec/vendor. Part of
 * scripts/test-consumers.sh and scripts/test-proxy-parity.sh.
 * Usage: consumer_session_cancel <path-to-libhaskoki.so>
 */
#define _POSIX_C_SOURCE 200809L

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
/* NULL_PTR comes from the vendored PD header (always defined). */
#include "pkcs11.h"

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "prelude.h"

static int g_failures = 0;
static int g_isProxy = 0;

static char g_cfg_path[256];

/* The cancel scenario over raw function pointers, so one body covers
 * the 3.0 and 3.2 table layouts. */
typedef CK_RV (*fn_open_session)(CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR,
                                CK_NOTIFY, CK_SESSION_HANDLE_PTR);
typedef CK_RV (*fn_close_session)(CK_SESSION_HANDLE);
typedef CK_RV (*fn_digest_init)(CK_SESSION_HANDLE, CK_MECHANISM_PTR);
typedef CK_RV (*fn_digest)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG,
                           CK_BYTE_PTR, CK_ULONG_PTR);
typedef CK_RV (*fn_cancel)(CK_SESSION_HANDLE, CK_FLAGS);
typedef CK_RV (*fn_get_slot_list)(CK_BBOOL, CK_SLOT_ID_PTR, CK_ULONG_PTR);

static void run_cancel_scenario(const char *tag, fn_open_session pOpen,
                                fn_close_session pClose,
                                fn_digest_init pDigestInit, fn_digest pDigest,
                                fn_cancel pCancel, fn_get_slot_list pSlots) {
  CK_SESSION_HANDLE sess = 0;
  CK_MECHANISM mech;
  CK_RV rv;
  CK_BYTE digest[64];
  CK_ULONG digestLen = sizeof(digest);
  static const CK_BYTE input[] = "cancel me";

  if (pCancel == NULL) {
    CHECKM(g_isProxy, "%s: NULL cancel slot only behind the shim", tag);
    return;
  }
  CHECKC(pCancel != NULL, "%s: cancel slot wired", tag);

  rv = pOpen(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR,
             &sess);
  if (rv == CKR_SLOT_ID_INVALID) {
    CK_SLOT_ID psl[8];
    CK_ULONG pn = 8;
    if (pSlots(0, psl, &pn) == CKR_OK && pn >= 1) {
      rv = pOpen(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                 NULL_PTR, NULL_PTR, &sess);
    }
  }
  CHECKC(rv == CKR_OK, "%s: session opens", tag);
  if (rv != CKR_OK) {
    return;
  }
  mech.mechanism = CKM_SHA256;
  mech.pParameter = NULL_PTR;
  mech.ulParameterLen = 0;

  /* Occupancy: the second init reports the active operation. */
  rv = pDigestInit(sess, &mech);
  CHECKC(rv == CKR_OK, "%s: digest inits", tag);
  rv = pDigestInit(sess, &mech);
  CHECKC(rv == CKR_OPERATION_ACTIVE, "%s: second init is active", tag);

  /* Selective cancel keeps the unselected digest. */
  rv = pCancel(sess, CKF_ENCRYPT);
  CHECKC(rv == CKR_OK, "%s: selective cancel ok", tag);
  rv = pDigestInit(sess, &mech);
  CHECKC(rv == CKR_OPERATION_ACTIVE, "%s: digest survives encrypt mask",
         tag);

  /* Selective cancel clears the selected digest. */
  rv = pCancel(sess, CKF_DIGEST);
  CHECKC(rv == CKR_OK, "%s: digest-mask cancel ok", tag);
  rv = pDigestInit(sess, &mech);
  CHECKC(rv == CKR_OK, "%s: digest re-inits after cancel", tag);

  /* No flags set: the session stays as it was. */
  rv = pCancel(sess, 0);
  CHECKC(rv == CKR_OK, "%s: zero-mask cancel ok", tag);
  rv = pDigestInit(sess, &mech);
  CHECKC(rv == CKR_OPERATION_ACTIVE, "%s: digest survives zero mask", tag);

  /* A flag above bit 31 is unknown: it must not shrink to another mask. */
  if (sizeof(CK_FLAGS) > 4) {
    rv = pCancel(sess, (CK_FLAGS)((uint64_t)1 << 32));
    CHECKC(rv == CKR_OK, "%s: high-bit cancel ok", tag);
    rv = pDigestInit(sess, &mech);
    CHECKC(rv == CKR_OPERATION_ACTIVE, "%s: digest survives high bit", tag);
  }

  /* Idle cancel is a no-op OK: conclude the digest, then cancel. */
  digestLen = sizeof(digest);
  rv = pDigest(sess, (CK_BYTE_PTR)input, sizeof(input) - 1, digest,
               &digestLen);
  CHECKC(rv == CKR_OK, "%s: one-shot digest ok", tag);
  rv = pCancel(sess, 0);
  CHECKC(rv == CKR_OK, "%s: idle cancel ok", tag);

  /* Unknown sessions refuse. */
  rv = pCancel(0xFFFFFFFFUL, 0);
  CHECKC(rv == CKR_SESSION_HANDLE_INVALID, "%s: unknown session refuses",
         tag);

  rv = pClose(sess);
  CHECKC(rv == CKR_OK, "%s: session closes", tag);
}

int main(int argc, char **argv) {
  struct hsk_mod m;
  CK_FUNCTION_LIST_3_0_PTR tab30;
  CK_FUNCTION_LIST_3_2_PTR tab32;

  if (hsk_begin_init(__FILE__, __LINE__, &g_failures, &g_isProxy, argc, argv,
                     "cancel", HSK_DEFAULT_CONFIG,
                     sizeof(HSK_DEFAULT_CONFIG) - 1, g_cfg_path,
                     sizeof(g_cfg_path), &m, &tab30) != 0) {
    return 2;
  }
  tab32 = m.tab32;

  run_cancel_scenario("3.2", tab32->C_OpenSession, tab32->C_CloseSession,
                      tab32->C_DigestInit, tab32->C_Digest, tab32->C_SessionCancel,
                      tab32->C_GetSlotList);
  run_cancel_scenario("3.0", tab30->C_OpenSession, tab30->C_CloseSession,
                      tab30->C_DigestInit, tab30->C_Digest, tab30->C_SessionCancel,
                      tab30->C_GetSlotList);

  return hsk_finish(__FILE__, __LINE__, &g_failures, m.tab32->C_Finalize,
                    g_cfg_path, "session-cancel consumer");
}
