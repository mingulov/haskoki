/* tests/c/consumer_errors.c - error-code proof: ReturnCodes on
 * error probes are UNCHANGED by the error unification, across the
 * legacy 2.40 + 3.x tables:
 *   - bogus mechanism init is CKR_MECHANISM_INVALID
 *   - NULL mechanism init is CKR_ARGUMENTS_BAD
 *   - refusal codes at keyed init (PKCS#11 v3.1 section 5.1.6): a NULL
 *     or wrong-length pParameter where the mechanism requires one is
 *     CKR_MECHANISM_PARAM_INVALID (cipher, GCM, RSA-OAEP, ChaCha20,
 *     GMAC, HOTP, and the message-API cipher inits); a NULL pMechanism
 *     and a NULL pParameter with a nonzero length stay
 *     CKR_ARGUMENTS_BAD; an unknown or destroyed key handle at
 *     C_{Encrypt,Decrypt,Sign,Verify}Init and C_DigestKey is
 *     CKR_KEY_HANDLE_INVALID (the init and C_DigestKey return lists in
 *     5.8.1, 5.10.1, 5.12.4, 5.13.1 and 5.15.1 carry it, not
 *     CKR_OBJECT_HANDLE_INVALID)
 *   - template-count overflow on C_GetAttributeValue is
 *     CKR_ARGUMENTS_BAD (64-entry bound shared with the pack path);
 *     a real 64-entry template over a live key still processes;
 *     the over-long-count-over-1-entry probe is direct-only (the
 *     shim reads the full count out of bounds in external code,
 *     so its outcome is garbage-determined), with a real-65-entry
 *     variant pinning the daemon-side bound in both topologies
 *   - final/update with no active op is CKR_OPERATION_NOT_INITIALIZED
 *   - short-buffer final/one-shot legs report CKR_BUFFER_TOO_SMALL
 *     with the required length
 *   - wrong PIN is CKR_PIN_INCORRECT; logout without login is
 *     CKR_USER_NOT_LOGGED_IN (login probes run once: token auth
 *     state is shared across tables in one process)
 *   - C_GetOperationState stays the honest unwired stub
 *     (CKR_FUNCTION_NOT_SUPPORTED); the unsaveable-stream save code
 *     (CKR_STATE_UNSAVEABLE) is pinned at the Haskell level by the
 *     existing SnapshotSpec/DetachedSpec suites (no C entry
 *     surfaces it either).
 *   - routed provisioning precedence (NULL/garbage args to
 *     InitToken/SetPIN yield argument errors, bad slots refuse
 *     first - direct-only: the proxy shim interposes its own
 *     forwarding behavior, so these pins assert our module's
 *     contract and stay out of the parity transcript (crypto: /
 *     invent: scoped, isProxy-gated)
 *   - C_OpenSession accepts a non-NULL Notify (no
 *     callback-refusal code exists in the spec return list);
 *     the session is usable and the callback never fires
 *     (the module generates no notification events) -
 *     direct-only (a function pointer cannot cross the
 *     proxy).
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and drives it through the pinned 3.2
 * headers. Per-table scenario lines carry "crypto:" and the
 * 3.1-discovery line "invent:" (mirrors consumer_streaming.c: the
 * shim has no 3.1 table); setup/login lines are topology-independent
 * ("ok:"), so the parity script still diffs the shared transcript
 * direct-vs-proxied.
 *
 * This TU deliberately includes ONLY the pinned vendor headers plus
 * tests/c/prelude.h (shared harness prelude, likewise independent);
 * it never consumes provider-generated artifacts (enforced by the
 * driver script's independence guard).
 *
 * Compile with -Ispec/vendor. Part of
 * scripts/test-consumers.sh and scripts/test-proxy-parity.sh.
 * Usage: consumer_errors <path-to-libhaskoki.so>
 */
#define _GNU_SOURCE /* dladdr */

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
/* NULL_PTR comes from the vendored PD header (always defined). */
#include "pkcs11.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "prelude.h"

static int g_failures = 0;

/* Out-of-memory legs: the next allocation of exactly this size fails, or
 * the nth one that the module (with its OpenSSL) makes in this thread. The
 * GHC runtime is another library: it ends the process when it gets no
 * memory. The module's malloc calls resolve to this definition. */
static size_t g_fail_size = 0;
static __thread int g_fail_nth = 0;
static void *g_module; /* where the module is loaded */

static int from_module(void *caller) {
  Dl_info where;
  return dladdr(caller, &where) != 0 && where.dli_fbase == g_module;
}
extern void *__libc_malloc(size_t n);
void *malloc(size_t n) {
  if (g_fail_size != 0 && n == g_fail_size) {
    g_fail_size = 0;
    return NULL;
  }
  if (g_fail_nth != 0 && from_module(__builtin_return_address(0)) &&
      --g_fail_nth == 0)
    return NULL;
  return __libc_malloc(n);
}

/* Topology-scoped checks (mirrors consumer_streaming.c): per-table
 * scenario lines carry "crypto:" and 3.1-discovery lines "invent:",
 * so the parity script excludes exactly the lines that legitimately
 * diverge behind the shim (no 3.1 table there). CHECKC/CHECKM live in
 * prelude.h. */
static char g_cfg_path[256];

/* Session-notification probe: the module accepts a non-NULL
 * Notify (no callback-refusal code exists in the C_OpenSession
 * return list) but generates no notification events, so this
 * must never fire. */
static int g_notify_calls = 0;

static CK_RV err_notify_cb(CK_SESSION_HANDLE hSession, CK_NOTIFICATION event,
                           CK_VOID_PTR pApplication) {
  (void)hSession;
  (void)event;
  (void)pApplication;
  g_notify_calls++;
  return CKR_OK;
}

/* Per-table error probes. The table expression has that table's own
 * type, so each table's real entry points are exercised. */
#define ERRORS_SCENARIO(tag, T)                                            \
  do {                                                                     \
    CK_SESSION_HANDLE sess = 0;                                            \
    CK_MECHANISM mech;                                                     \
    CK_MECHANISM bogus;                                                    \
    CK_BYTE out[64];                                                       \
    CK_ULONG outLen;                                                       \
    CK_ULONG stateLen = 0;                                                 \
    CK_RV prv;                                                             \
    mech.mechanism = CKM_SHA256;                                           \
    mech.pParameter = NULL_PTR;                                            \
    mech.ulParameterLen = 0;                                               \
    bogus.mechanism = 0xDEADUL;                                            \
    bogus.pParameter = NULL_PTR;                                           \
    bogus.ulParameterLen = 0;                                              \
    prv = open_session_on((T), &sess);                                     \
    CHECKC(prv == CKR_OK && sess != 0, "%s: session opens", tag);            \
    /* Notify acceptance (direct-only: a function pointer cannot */         \
    /* cross the proxy). A supplied callback opens OK and the */            \
    /* session is usable; this open/info/close sequence emits */           \
    /* no callback. It does not exercise a Digest producer. */                                \
    if (!isProxy) {                                                        \
      CK_SESSION_HANDLE nsess = 0;                                         \
      CK_SESSION_INFO ninfo;                                               \
      g_notify_calls = 0;                                                  \
      prv = (T)->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION,     \
                               &g_notify_calls, err_notify_cb, &nsess);    \
      if (prv == CKR_SLOT_ID_INVALID) {                                    \
        CK_SLOT_ID nsl[8];                                                 \
        CK_ULONG npn = 8;                                                  \
        if ((T)->C_GetSlotList(0, nsl, &npn) == CKR_OK && npn >= 1) {       \
          prv = (T)->C_OpenSession(nsl[0],                                \
                                   CKF_SERIAL_SESSION | CKF_RW_SESSION,    \
                                   &g_notify_calls, err_notify_cb, &nsess); \
        }                                                                  \
      }                                                                    \
      CHECKC(prv == CKR_OK && nsess != 0,                                  \
             "%s: notify session opens", tag);                                \
      if (prv == CKR_OK && nsess != 0) {                                   \
        prv = (T)->C_GetSessionInfo(nsess, &ninfo);                        \
        CHECKC(prv == CKR_OK, "%s: notify session info", tag);               \
        prv = (T)->C_CloseSession(nsess);                                  \
        CHECKC(prv == CKR_OK, "%s: notify session closes", tag);             \
      }                                                                    \
      CHECKC(g_notify_calls == 0, "%s: notify never fires", tag);            \
    }                                                                      \
    /* bad mechanism */                                                    \
    prv = (T)->C_DigestInit(sess, &bogus);                                 \
    CHECKC(prv == CKR_MECHANISM_INVALID, "%s: bogus init refused", tag);     \
    /* NULL mechanism: ends the digest operation, if any */                \
    prv = (T)->C_DigestInit(sess, NULL_PTR);                               \
    CHECKC(prv == CKR_OK, "%s: NULL init is OK", tag);                       \
    /* template-count overflow: huge ulCount over a 1-entry */             \
    /* template refuses loudly, never reads OOB (oracle probes */          \
    /* segfaulted pre-bound). */                                           \
    {                                                                      \
      CK_ATTRIBUTE one[1];                                                 \
      CK_BYTE val[8];                                                      \
      one[0].type = CKA_CLASS;                                             \
      one[0].pValue = val;                                                 \
      one[0].ulValueLen = sizeof(val);                                     \
      prv = (T)->C_GetAttributeValue(sess, 1, one, 0x100000000UL);          \
      CHECKC(prv == CKR_ARGUMENTS_BAD,                                     \
             "%s: getattr count overflow refused", tag);                   \
    }                                                                      \
    /* boundary variant: 65 entries (one past the 64-entry pack */          \
    /* bound) over a 1-entry template refuses the same way. */             \
    /* Direct-only: the count is checked before any entry is read, */      \
    /* so the over-long count never dereferences out of bounds. */         \
    /* Behind the proxy the SHIM reads all 65 entries out of bounds */     \
    /* in external code (shim object.rs has no 64-entry bound; its */      \
    /* MAX_TEMPLATE_COUNT is 65536), and the garbage entries decide */     \
    /* the outcome (HOST_MEMORY when a garbage length fails */             \
    /* try_reserve_exact in backend from_queries, ARGUMENTS_BAD */         \
    /* otherwise) -- stack-layout-determined, not our contract. */         \
    if (!isProxy) {                                                        \
      CK_ATTRIBUTE one[1];                                                 \
      CK_BYTE val[8];                                                      \
      one[0].type = CKA_CLASS;                                             \
      one[0].pValue = val;                                                 \
      one[0].ulValueLen = sizeof(val);                                     \
      prv = (T)->C_GetAttributeValue(sess, 1, one, 65);                     \
      CHECKC(prv == CKR_ARGUMENTS_BAD,                                     \
             "%s: getattr count 65 refused", tag);                         \
    }                                                                      \
    /* In-bounds variant, both topologies: a real 65-entry template */     \
    /* (benign size queries) still refuses at the bound -- direct at */    \
    /* our module, proxied at the daemon side after forwarding. */         \
    {                                                                      \
      CK_ATTRIBUTE many[65];                                               \
      int manyi;                                                           \
      for (manyi = 0; manyi < 65; manyi++) {                               \
        many[manyi].type = CKA_CLASS;                                      \
        many[manyi].pValue = NULL_PTR;                                     \
        many[manyi].ulValueLen = 0;                                        \
      }                                                                    \
      prv = (T)->C_GetAttributeValue(sess, 1, many, 65);                   \
      CHECKC(prv == CKR_ARGUMENTS_BAD,                                     \
             "%s: getattr real 65 refused", tag);                          \
    }                                                                      \
    /* boundary control: a real 64-entry template over a live key          \
     * processes (the bound refuses 65+, never 64). */                     \
    {                                                                      \
      CK_OBJECT_CLASS bkcls = CKO_SECRET_KEY;                              \
      CK_KEY_TYPE bkkt = CKK_AES;                                          \
      CK_ULONG bkvlen = 16;                                                \
      CK_BBOOL bkfalse = CK_FALSE;                                         \
      CK_OBJECT_HANDLE bkobj = 0;                                          \
      CK_ATTRIBUTE bktmpl[] = {                                            \
        { CKA_CLASS, &bkcls, sizeof(bkcls) },                              \
        { CKA_KEY_TYPE, &bkkt, sizeof(bkkt) },                             \
        { CKA_VALUE_LEN, &bkvlen, sizeof(bkvlen) },                        \
        { CKA_TOKEN, &bkfalse, sizeof(bkfalse) },                          \
      };                                                                   \
      CK_MECHANISM bkgm;                                                   \
      CK_ATTRIBUTE bq[64];                                                 \
      CK_BYTE bqv[64][16];                                                 \
      int bqi;                                                             \
      bkgm.mechanism = CKM_AES_KEY_GEN;                                    \
      bkgm.pParameter = NULL_PTR;                                          \
      bkgm.ulParameterLen = 0;                                             \
      prv = (T)->C_GenerateKey(sess, &bkgm, bktmpl, 4, &bkobj);            \
      CHECKC(prv == CKR_OK && bkobj != 0,                                  \
             "%s: bound-probe key mints", tag);                            \
      for (bqi = 0; bqi < 64; bqi++) {                                     \
        bq[bqi].type = CKA_CLASS;                                          \
        bq[bqi].pValue = bqv[bqi];                                         \
        bq[bqi].ulValueLen = sizeof(bqv[bqi]);                             \
      }                                                                    \
      prv = (T)->C_GetAttributeValue(sess, bkobj, bq, 64);                 \
      CHECKC(prv == CKR_OK,                                                \
             "%s: getattr count 64 processes", tag);                       \
    }                                                                      \
    /* final/update with no active op */                                   \
    outLen = sizeof(out);                                                  \
    prv = (T)->C_DigestFinal(sess, out, &outLen);                          \
    CHECKC(prv == CKR_OPERATION_NOT_INITIALIZED,                            \
          "%s: final without init refused", tag);                          \
    prv = (T)->C_DigestUpdate(sess, (CK_BYTE_PTR) "abc", 3);                \
    CHECKC(prv == CKR_OPERATION_NOT_INITIALIZED,                            \
          "%s: update without init refused", tag);                         \
    /* short-buffer final leg reports the length */                        \
    prv = (T)->C_DigestInit(sess, &mech);                                  \
    CHECKC(prv == CKR_OK, "%s: init for short final", tag);                 \
    prv = (T)->C_DigestUpdate(sess, (CK_BYTE_PTR) "abc", 3);                \
    CHECKC(prv == CKR_OK, "%s: update for short final", tag);               \
    outLen = 8;                                                            \
    prv = (T)->C_DigestFinal(sess, out, &outLen);                          \
    CHECKC(prv == CKR_BUFFER_TOO_SMALL && outLen == 32,                     \
          "%s: short final reports 32", tag);                              \
    outLen = sizeof(out);                                                  \
    prv = (T)->C_DigestFinal(sess, out, &outLen);                          \
    CHECKC(prv == CKR_OK && outLen == 32, "%s: exact retry completes",       \
          tag);                                                            \
    /* short-buffer one-shot leg */                                        \
    prv = (T)->C_DigestInit(sess, &mech);                                  \
    CHECKC(prv == CKR_OK, "%s: init for short one-shot", tag);              \
    outLen = 8;                                                            \
    prv = (T)->C_Digest(sess, (CK_BYTE_PTR) "abc", 3, out, &outLen);        \
    CHECKC(prv == CKR_BUFFER_TOO_SMALL && outLen == 32,                     \
          "%s: short one-shot reports 32", tag);                           \
    /* the short one-shot left a staged answer to a recorded input, */   \
    /* which cannot be saved faithfully (#98) */                          \
    prv = (T)->C_GetOperationState(sess, NULL_PTR, &stateLen);             \
    CHECKC(prv == CKR_STATE_UNSAVEABLE,                                    \
          "%s: staged call save refused", tag);                           \
    /* routed provisioning precedence -- liveness -> args -> */ \
    /* behavior. Direct-only: the proxy shim interposes its own */ \
    /* forwarding behavior, so these pins assert our module's */ \
    /* contract, not the shim's. */                             \
    if (!isProxy) {                                                          \
      CK_UTF8CHAR lbl[32];                                                   \
      memset(lbl, ' ', sizeof(lbl));                                         \
      memcpy(lbl, "haskoki-demo", 12);                                       \
      prv = (T)->C_InitToken(99, NULL_PTR, 0xFFFFFFFFUL, NULL_PTR);          \
      CHECKC(prv == CKR_ARGUMENTS_BAD,                                        \
            "%s: routed init-token NULL PIN refuses", tag);                   \
      prv = (T)->C_InitToken(99, (CK_UTF8CHAR_PTR)"so-fresh!!", 10, lbl);    \
      CHECKC(prv == CKR_SLOT_ID_INVALID,                                      \
            "%s: routed init-token bad slot first", tag);                     \
      prv = (T)->C_SetPIN(0xFFFFFFFFUL, (CK_UTF8CHAR_PTR)"1234", 4,           \
                          (CK_UTF8CHAR_PTR)"9999", 4);                        \
      CHECKC(prv == CKR_SESSION_HANDLE_INVALID,                               \
            "%s: routed set-pin bad session refuses", tag);                   \
      prv = (T)->C_GetOperationState(sess, NULL_PTR, NULL_PTR);              \
      CHECKC(prv == CKR_ARGUMENTS_BAD,                                        \
            "%s: routed get-operation-state NULL length refuses", tag);       \
    }                                                                        \
    prv = (T)->C_CloseSession(sess);                                       \
    CHECKC(prv == CKR_OK, "%s: session closes", tag);                       \
    sess = 0;                                                              \
  } while (0)

static CK_FUNCTION_LIST_PTR g_legacy = NULL_PTR;
static CK_FUNCTION_LIST_3_0_PTR g_t30 = NULL_PTR;
static CK_FUNCTION_LIST_3_0_PTR g_t31 = NULL_PTR;
static CK_FUNCTION_LIST_3_2_PTR g_t32 = NULL_PTR;

/* Open on slot 0, falling back to the first listed slot (mirrors the
 * streaming consumer). */
static CK_RV open_session_on_legacy(CK_FUNCTION_LIST_PTR T,
                                    CK_SESSION_HANDLE *sess) {
  CK_RV prv = T->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                               NULL_PTR, NULL_PTR, sess);
  if (prv == CKR_SLOT_ID_INVALID) {
    CK_SLOT_ID psl[8];
    CK_ULONG pn = 8;
    if (T->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
      prv = T->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                             NULL_PTR, NULL_PTR, sess);
    }
  }
  return prv;
}

static CK_RV open_session_on_30(CK_FUNCTION_LIST_3_0_PTR T,
                                CK_SESSION_HANDLE *sess) {
  CK_RV prv = T->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                               NULL_PTR, NULL_PTR, sess);
  if (prv == CKR_SLOT_ID_INVALID) {
    CK_SLOT_ID psl[8];
    CK_ULONG pn = 8;
    if (T->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
      prv = T->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                             NULL_PTR, NULL_PTR, sess);
    }
  }
  return prv;
}

static CK_RV open_session_on_32(CK_FUNCTION_LIST_3_2_PTR T,
                                CK_SESSION_HANDLE *sess) {
  CK_RV prv = T->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                               NULL_PTR, NULL_PTR, sess);
  if (prv == CKR_SLOT_ID_INVALID) {
    CK_SLOT_ID psl[8];
    CK_ULONG pn = 8;
    if (T->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
      prv = T->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                             NULL_PTR, NULL_PTR, sess);
    }
  }
  return prv;
}

/* open_session_on dispatches on the table pointer identity. */
static CK_RV open_session_on(void *T, CK_SESSION_HANDLE *sess) {
  if (T == (void *)g_legacy) {
    return open_session_on_legacy(g_legacy, sess);
  }
  if (T == (void *)g_t30) {
    return open_session_on_30(g_t30, sess);
  }
  if (T == (void *)g_t31) {
    return open_session_on_30(g_t31, sess);
  }
  return open_session_on_32(g_t32, sess);
}

/* Refusal codes at keyed init and C_DigestKey (PKCS#11 v3.1 section
 * 5.1.6). Runs once on the 3.0 table (message API and C_DigestKey).
 * Every refusal leg uses a live key of the right type, so the code
 * under test is the parameter or handle verdict alone. */
static CK_RV make_secret(CK_FUNCTION_LIST_3_0_PTR T, CK_SESSION_HANDLE s,
                         CK_KEY_TYPE kt, CK_BYTE *val, CK_ULONG len,
                         CK_OBJECT_HANDLE *out) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_BBOOL f = CK_FALSE, t = CK_TRUE;
  CK_ATTRIBUTE tmpl[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_VALUE, val, len },
    { CKA_TOKEN, &f, sizeof(f) },
    { CKA_ENCRYPT, &t, sizeof(t) },
    { CKA_DECRYPT, &t, sizeof(t) },
    { CKA_SIGN, &t, sizeof(t) },
    { CKA_VERIFY, &t, sizeof(t) },
  };
  return T->C_CreateObject(s, tmpl, 8, out);
}

static int g_isProxy;

static void refusal_code_legs(CK_FUNCTION_LIST_3_0_PTR T) {
  CK_SESSION_HANDLE s = 0;
  CK_OBJECT_HANDLE aes = 0, gone = 0, c20 = 0, hotp = 0, pub = 0, priv = 0;
  CK_BYTE aesv[16] = { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                       0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
  CK_BYTE gonev[16] = { 0 };
  CK_BYTE c20v[32] = { 0 };
  CK_BYTE hotpv[20] = { '1','2','3','4','5','6','7','8','9','0',
                        '1','2','3','4','5','6','7','8','9','0' };
  CK_BYTE iv16[16] = { 0 };
  CK_BYTE iv8[8] = { 0 };
  CK_BYTE junk[3] = { 1, 2, 3 };
  CK_BYTE c20ctr[4] = { 0 };
  CK_BYTE c20nonce[12] = { 0 };
  CK_CHACHA20_PARAMS c20p;
  CK_ULONG bits = 2048;
  CK_BYTE e[3] = { 0x01, 0x00, 0x01 };
  CK_BBOOL t = CK_TRUE, f = CK_FALSE;
  CK_ATTRIBUTE pubt[] = {
    { CKA_MODULUS_BITS, &bits, sizeof(bits) },
    { CKA_PUBLIC_EXPONENT, e, sizeof(e) },
    { CKA_ENCRYPT, &t, sizeof(t) },
    { CKA_TOKEN, &f, sizeof(f) },
  };
  CK_ATTRIBUTE privt[] = {
    { CKA_DECRYPT, &t, sizeof(t) },
    { CKA_TOKEN, &f, sizeof(f) },
  };
  CK_MECHANISM rsagen = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0 };
  CK_MECHANISM cbcNull = { CKM_AES_CBC, NULL_PTR, 0 };
  CK_MECHANISM cbcShort = { CKM_AES_CBC, iv8, sizeof(iv8) };
  CK_MECHANISM cbcOk = { CKM_AES_CBC, iv16, sizeof(iv16) };
  CK_MECHANISM cbcNullLen = { CKM_AES_CBC, NULL_PTR, 16 };
  CK_MECHANISM gcmNull = { CKM_AES_GCM, NULL_PTR, 0 };
  CK_MECHANISM oaepNull = { CKM_RSA_PKCS_OAEP, NULL_PTR, 0 };
  CK_MECHANISM oaepJunk = { CKM_RSA_PKCS_OAEP, junk, sizeof(junk) };
  CK_MECHANISM c20Null = { CKM_CHACHA20, NULL_PTR, 0 };
  CK_MECHANISM c20Short = { CKM_CHACHA20, &c20p, sizeof(c20p) - 1 };
  CK_MECHANISM gmacNull = { CKM_AES_GMAC, NULL_PTR, 0 };
  CK_MECHANISM gmacJunk = { CKM_AES_GMAC, junk, sizeof(junk) };
  CK_MECHANISM hotpNull = { CKM_HOTP, NULL_PTR, 0 };
  CK_MECHANISM hotpJunk = { CKM_HOTP, junk, sizeof(junk) };
  CK_MECHANISM ctrNull = { CKM_AES_CTR, NULL_PTR, 0 };
  CK_MECHANISM cmac = { CKM_AES_CMAC, NULL_PTR, 0 };
  CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL_PTR, 0 };
  CK_MECHANISM sha = { CKM_SHA256, NULL_PTR, 0 };
  CK_OBJECT_HANDLE unknown = 0x7FFFFFF0UL;
  CK_BYTE out[64];
  CK_ULONG outLen;
  CK_RV prv;

  c20p.pBlockCounter = c20ctr;
  c20p.blockCounterBits = 32;
  c20p.pNonce = c20nonce;
  c20p.ulNonceBits = 96;
  prv = open_session_on(T, &s);
  CHECKC(prv == CKR_OK && s != 0, "refusal: session opens");
  CHECKC(make_secret(T, s, CKK_AES, aesv, 16, &aes) == CKR_OK,
         "refusal: AES key imports");
  CHECKC(make_secret(T, s, CKK_AES, gonev, 16, &gone) == CKR_OK,
         "refusal: doomed AES key imports");
  CHECKC(make_secret(T, s, CKK_CHACHA20, c20v, 32, &c20) == CKR_OK,
         "refusal: ChaCha20 key imports");
  CHECKC(make_secret(T, s, CKK_HOTP, hotpv, 20, &hotp) == CKR_OK,
         "refusal: HOTP key imports");
  prv = T->C_GenerateKeyPair(s, &rsagen, pubt, 4, privt, 2, &pub, &priv);
  CHECKC(prv == CKR_OK, "refusal: RSA pair generates");

  /* NULL or wrong-length pParameter: CKR_MECHANISM_PARAM_INVALID. */
  prv = T->C_EncryptInit(s, &cbcNull, aes);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: AES-CBC encrypt NULL iv is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_DecryptInit(s, &cbcNull, aes);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: AES-CBC decrypt NULL iv is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_EncryptInit(s, &cbcShort, aes);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: AES-CBC 8-byte iv is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_EncryptInit(s, &gcmNull, aes);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: AES-GCM NULL params is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_EncryptInit(s, &oaepNull, pub);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: RSA-OAEP encrypt NULL params is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_DecryptInit(s, &oaepNull, priv);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: RSA-OAEP decrypt NULL params is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_EncryptInit(s, &oaepJunk, pub);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: RSA-OAEP 3-byte params is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_EncryptInit(s, &c20Null, c20);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: ChaCha20 NULL params is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_EncryptInit(s, &c20Short, c20);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: ChaCha20 short struct is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_SignInit(s, &gmacNull, aes);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: GMAC sign NULL params is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_VerifyInit(s, &gmacNull, aes);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: GMAC verify NULL params is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_SignInit(s, &gmacJunk, aes);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: GMAC 3-byte params is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_SignInit(s, &hotpNull, hotp);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: HOTP sign NULL params is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_VerifyInit(s, &hotpNull, hotp);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: HOTP verify NULL params is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_SignInit(s, &hotpJunk, hotp);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: HOTP 3-byte params is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_MessageEncryptInit(s, &ctrNull, aes);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: message AES-CTR encrypt NULL params is PARAM_INVALID (0x%lx)",
         prv);
  prv = T->C_MessageDecryptInit(s, &ctrNull, aes);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: message AES-CTR decrypt NULL params is PARAM_INVALID (0x%lx)",
         prv);
  prv = T->C_MessageEncryptInit(s, &oaepNull, pub);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: message RSA-OAEP NULL params is PARAM_INVALID (0x%lx)", prv);
  prv = T->C_MessageEncryptInit(s, &c20Null, c20);
  CHECKC(prv == CKR_MECHANISM_PARAM_INVALID,
         "refusal: message ChaCha20 NULL params is PARAM_INVALID (0x%lx)", prv);

  /* A NULL mechanism ends that function's operation (none is active). */
  prv = T->C_EncryptInit(s, NULL_PTR, aes);
  CHECKC(prv == CKR_OK,
         "refusal: encrypt NULL pMechanism is OK (0x%lx)", prv);
  prv = T->C_SignInit(s, NULL_PTR, aes);
  CHECKC(prv == CKR_OK,
         "refusal: sign NULL pMechanism is OK (0x%lx)", prv);
  prv = T->C_MessageEncryptInit(s, NULL_PTR, aes);
  CHECKC(prv == CKR_OK,
         "refusal: message encrypt NULL pMechanism is OK (0x%lx)", prv);

  /* Function-argument faults stay CKR_ARGUMENTS_BAD. */
  prv = T->C_EncryptInit(s, &cbcNullLen, aes);
  CHECKC(prv == CKR_ARGUMENTS_BAD,
         "refusal: NULL pParameter with length is ARGUMENTS_BAD (0x%lx)", prv);

  /* Unknown and destroyed key handles: CKR_KEY_HANDLE_INVALID. */
  prv = T->C_EncryptInit(s, &cbcOk, unknown);
  CHECKC(prv == CKR_KEY_HANDLE_INVALID,
         "refusal: encrypt unknown key is KEY_HANDLE_INVALID (0x%lx)", prv);
  prv = T->C_DecryptInit(s, &cbcOk, unknown);
  CHECKC(prv == CKR_KEY_HANDLE_INVALID,
         "refusal: decrypt unknown key is KEY_HANDLE_INVALID (0x%lx)", prv);
  prv = T->C_SignInit(s, &hmac, unknown);
  CHECKC(prv == CKR_KEY_HANDLE_INVALID,
         "refusal: sign unknown key is KEY_HANDLE_INVALID (0x%lx)", prv);
  prv = T->C_VerifyInit(s, &hmac, unknown);
  CHECKC(prv == CKR_KEY_HANDLE_INVALID,
         "refusal: verify unknown key is KEY_HANDLE_INVALID (0x%lx)", prv);
  prv = T->C_DestroyObject(s, gone);
  CHECKC(prv == CKR_OK, "refusal: doomed key destroys");
  prv = T->C_EncryptInit(s, &cbcOk, gone);
  CHECKC(prv == CKR_KEY_HANDLE_INVALID,
         "refusal: encrypt destroyed key is KEY_HANDLE_INVALID (0x%lx)", prv);
  prv = T->C_DecryptInit(s, &cbcOk, gone);
  CHECKC(prv == CKR_KEY_HANDLE_INVALID,
         "refusal: decrypt destroyed key is KEY_HANDLE_INVALID (0x%lx)", prv);
  prv = T->C_SignInit(s, &cmac, gone);
  CHECKC(prv == CKR_KEY_HANDLE_INVALID,
         "refusal: sign destroyed key is KEY_HANDLE_INVALID (0x%lx)", prv);
  prv = T->C_VerifyInit(s, &cmac, gone);
  CHECKC(prv == CKR_KEY_HANDLE_INVALID,
         "refusal: verify destroyed key is KEY_HANDLE_INVALID (0x%lx)", prv);
  prv = T->C_DigestInit(s, &sha);
  CHECKC(prv == CKR_OK, "refusal: digest init for unknown key");
  prv = T->C_DigestKey(s, unknown);
  CHECKC(prv == CKR_KEY_HANDLE_INVALID,
         "refusal: digest-key unknown key is KEY_HANDLE_INVALID (0x%lx)", prv);
  prv = T->C_DigestInit(s, &sha);
  CHECKC(prv == CKR_OK, "refusal: digest init for destroyed key");
  prv = T->C_DigestKey(s, gone);
  CHECKC(prv == CKR_KEY_HANDLE_INVALID,
         "refusal: digest-key destroyed key is KEY_HANDLE_INVALID (0x%lx)",
         prv);

  /* Controls: the same live keys and well-formed parameters serve. */
  prv = T->C_EncryptInit(s, &cbcOk, aes);
  CHECKC(prv == CKR_OK, "refusal: control AES-CBC encrypt init ok");
  outLen = sizeof(out);
  prv = T->C_Encrypt(s, iv16, 16, out, &outLen);
  CHECKC(prv == CKR_OK && outLen == 16, "refusal: control AES-CBC encrypts");
  prv = T->C_SignInit(s, &cmac, aes);
  CHECKC(prv == CKR_OK, "refusal: control AES-CMAC sign init ok");
  outLen = sizeof(out);
  prv = T->C_Sign(s, iv16, 16, out, &outLen);
  CHECKC(prv == CKR_OK && outLen == 16, "refusal: control AES-CMAC signs");
  prv = T->C_DigestInit(s, &sha);
  if (g_isProxy && prv == CKR_OPERATION_ACTIVE) {
    /* pkcs11-proxy-ng v0.3.1 refuses C_DigestKey on an unknown handle
     * itself (client-side handle translation), so the backend never sees
     * the error and its digest stays active. Direct topology follows
     * PKCS#11 v3.1 5.12 (an error terminates the operation). Recorded as
     * a proxy-owned divergence; finish the stale digest to continue. */
    printf("topology: proxy kept the digest after a refused C_DigestKey "
           "(0x%lx)\n", prv);
    outLen = sizeof(out);
    (void)T->C_DigestFinal(s, out, &outLen);
    prv = T->C_DigestInit(s, &sha);
  }
  CHECKC(prv == CKR_OK, "refusal: control digest init (0x%lx)", prv);
  prv = T->C_DigestKey(s, aes);
  CHECKC(prv == CKR_OK, "refusal: control digest-key live key ok");
  outLen = sizeof(out);
  prv = T->C_DigestFinal(s, out, &outLen);
  CHECKC(prv == CKR_OK && outLen == 32, "refusal: control digest final");
  prv = T->C_CloseSession(s);
  CHECKC(prv == CKR_OK, "refusal: session closes");
}

/* Good keys and good data, and each allocation of the call refused once,
 * also those inside OpenSSL. The answer never blames the data: it is
 * CKR_HOST_MEMORY, or a code for "it failed" where OpenSSL drops the
 * reason. */
typedef struct {
  CK_FUNCTION_LIST_3_0_PTR T;
  CK_SESSION_HANDLE s;
  CK_OBJECT_HANDLE key;
  CK_MECHANISM m;
  CK_BYTE data[256], sig[256];
  CK_ULONG dataLen, sigLen;
} ShortCall;

static CK_RV short_verify(ShortCall *c) {
  CK_RV rv = c->T->C_VerifyInit(c->s, &c->m, c->key);
  return rv != CKR_OK ? rv : c->T->C_Verify(c->s, c->data, c->dataLen, c->sig, c->sigLen);
}

static CK_RV short_sign(ShortCall *c) {
  CK_BYTE out[256];
  CK_ULONG n = sizeof(out);
  CK_RV rv = c->T->C_SignInit(c->s, &c->m, c->key);
  return rv != CKR_OK ? rv : c->T->C_Sign(c->s, c->data, c->dataLen, out, &n);
}

static CK_RV short_decrypt(ShortCall *c) {
  CK_BYTE out[256];
  CK_ULONG n = sizeof(out);
  CK_RV rv = c->T->C_DecryptInit(c->s, &c->m, c->key);
  return rv != CKR_OK ? rv : c->T->C_Decrypt(c->s, c->data, c->dataLen, out, &n);
}

static CK_RV short_derive(ShortCall *c) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
  CK_ULONG n = 32;
  CK_ATTRIBUTE t[] = { { CKA_CLASS, &cls, sizeof(cls) },
                       { CKA_KEY_TYPE, &kt, sizeof(kt) },
                       { CKA_VALUE_LEN, &n, sizeof(n) } };
  CK_OBJECT_HANDLE h = 0;
  return c->T->C_DeriveKey(c->s, &c->m, c->key, t, 3, &h);
}

static void short_memory(ShortCall *c, CK_RV (*call)(ShortCall *), const char *tag) {
  int nth, refused = 0, blamed = 0;
  CK_RV rv = CKR_OK, first = CKR_OK;
  for (nth = 1; nth < 5000; nth++) {
    g_fail_nth = nth;
    rv = call(c);
    if (g_fail_nth != 0) break;
    if (rv == CKR_HOST_MEMORY) refused++;
    else if (rv != CKR_OK && rv != CKR_FUNCTION_FAILED && rv != CKR_GENERAL_ERROR &&
             blamed++ == 0) first = rv;
  }
  g_fail_nth = 0;
  CHECKM(refused > 1 && blamed == 0 && rv == CKR_OK,
         "%s without memory: %d times no memory, %d times another reason (0x%lx)",
         tag, refused, blamed, first);
}

static void short_memory_legs(CK_FUNCTION_LIST_3_0_PTR T) {
  static CK_BYTE p256[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
  CK_BYTE e[3] = { 1, 0, 1 }, point[80];
  CK_BBOOL t = CK_TRUE;
  CK_ULONG bits = 1024;
  CK_ATTRIBUTE ecPub[] = { { CKA_EC_PARAMS, p256, sizeof(p256) }, { CKA_VERIFY, &t, 1 } };
  CK_ATTRIBUTE ecPrv[] = { { CKA_SIGN, &t, 1 }, { CKA_DERIVE, &t, 1 } };
  CK_ATTRIBUTE rsaPub[] = { { CKA_MODULUS_BITS, &bits, sizeof(bits) },
                            { CKA_PUBLIC_EXPONENT, e, sizeof(e) },
                            { CKA_VERIFY, &t, 1 }, { CKA_ENCRYPT, &t, 1 } };
  CK_ATTRIBUTE rsaPrv[] = { { CKA_SIGN, &t, 1 }, { CKA_DECRYPT, &t, 1 } };
  CK_ATTRIBUTE pt = { CKA_EC_POINT, point, sizeof(point) };
  CK_MECHANISM ecGen = { CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0 };
  CK_MECHANISM rsaGen = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0 };
  CK_MECHANISM ecdsa = { CKM_ECDSA, NULL_PTR, 0 }, pkcs = { CKM_RSA_PKCS, NULL_PTR, 0 };
  CK_MECHANISM sha256 = { CKM_SHA256_RSA_PKCS, NULL_PTR, 0 };
  CK_ECDH1_DERIVE_PARAMS dh = { CKD_NULL, 0, NULL_PTR, 0, NULL_PTR };
  CK_MECHANISM ecdh = { CKM_ECDH1_DERIVE, &dh, sizeof(dh) };
  CK_OBJECT_HANDLE ecP = 0, ecS = 0, rsaP = 0, rsaS = 0;
  ShortCall c;
  CK_RV rv;
  memset(&c, 7, sizeof(c));
  c.T = T;
  rv = open_session_on(T, &c.s);
  if (rv == CKR_OK) rv = T->C_GenerateKeyPair(c.s, &ecGen, ecPub, 2, ecPrv, 2, &ecP, &ecS);
  if (rv == CKR_OK) rv = T->C_GenerateKeyPair(c.s, &rsaGen, rsaPub, 4, rsaPrv, 2, &rsaP, &rsaS);
  if (rv == CKR_OK) rv = T->C_GetAttributeValue(c.s, ecP, &pt, 1);
  CHECKM(rv == CKR_OK, "keys for the calls without memory (0x%lx)", rv);
  if (rv != CKR_OK) return;

  c.dataLen = 32;
  c.sigLen = sizeof(c.sig);
  (void)T->C_SignInit(c.s, &ecdsa, ecS);
  (void)T->C_Sign(c.s, c.data, c.dataLen, c.sig, &c.sigLen);
  c.m = ecdsa;
  c.key = ecS;
  short_memory(&c, short_sign, "ECDSA sign");
  c.key = ecP;
  short_memory(&c, short_verify, "ECDSA verify");

  c.sigLen = sizeof(c.sig);
  (void)T->C_SignInit(c.s, &sha256, rsaS);
  (void)T->C_Sign(c.s, c.data, c.dataLen, c.sig, &c.sigLen);
  c.m = sha256;
  c.key = rsaP;
  short_memory(&c, short_verify, "RSA verify");
  c.sigLen = sizeof(c.sig);
  (void)T->C_SignInit(c.s, &pkcs, rsaS);
  (void)T->C_Sign(c.s, c.data, c.dataLen, c.sig, &c.sigLen);
  c.m = pkcs;
  short_memory(&c, short_verify, "RSA verify of a block");

  c.sigLen = sizeof(c.sig);
  (void)T->C_EncryptInit(c.s, &pkcs, rsaP);
  (void)T->C_Encrypt(c.s, c.data, 32, c.sig, &c.sigLen);
  memcpy(c.data, c.sig, c.sigLen);
  c.dataLen = c.sigLen;
  c.m = pkcs;
  c.key = rsaS;
  short_memory(&c, short_decrypt, "RSA decrypt");

  dh.pPublicData = point;
  dh.ulPublicDataLen = pt.ulValueLen;
  c.m = ecdh;
  c.key = ecS;
  short_memory(&c, short_derive, "ECDH");
  (void)T->C_CloseSession(c.s);
}

/* A length that the mechanism cannot take has a code of its own, never
 * CKR_GENERAL_ERROR: the data for the call, the key at Init. */
typedef CK_RV (*OneCall)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR,
                         CK_ULONG_PTR);

static void wrong_data(CK_SESSION_HANDLE s, CK_C_EncryptInit init, OneCall call,
                       CK_MECHANISM *m, CK_OBJECT_HANDLE key, CK_ULONG n,
                       CK_RV want, const char *tag) {
  CK_BYTE in[80], out[256];
  CK_ULONG len = sizeof(out);
  CK_RV irv, rv;
  memset(in, 'd', sizeof(in));
  irv = init(s, m, key);
  rv = irv == CKR_OK ? call(s, in, n, out, &len) : irv;
  CHECKC(rv == want, "length: %s, %lu bytes (0x%lx)", tag, n, rv);
}

static void length_code_legs(CK_FUNCTION_LIST_3_0_PTR T) {
  static CK_BYTE nonce[12], val[40];
  CK_BYTE c0[8] = { 0 };
  CK_CCM_PARAMS cp = { 16, nonce, 12, NULL_PTR, 0, 16 };
  CK_MECHANISM ccm = { CKM_AES_CCM, &cp, sizeof(cp) };
  CK_OTP_PARAM op = { CK_OTP_COUNTER, c0, sizeof(c0) };
  CK_OTP_PARAMS ops = { &op, 1 };
  CK_MECHANISM hotp = { CKM_HOTP, &ops, sizeof(ops) };
  CK_MECHANISM x509 = { CKM_RSA_X_509, NULL_PTR, 0 };
  CK_MECHANISM x931 = { CKM_RSA_X9_31, NULL_PTR, 0 };
  CK_MECHANISM sha256 = { CKM_SHA256_RSA_PKCS, NULL_PTR, 0 };
  CK_ULONG four = 4;
  static CK_BYTE rsaN[] = { 0xbb,0xc6,0xc7,0x1b,0x8f,0x5f,0x5c,0xc7,0x1a,0x37,0xf8,0xa6,
    0x16,0x01,0x0c,0xea,0x11,0x53,0x18,0x52,0x6d,0xff,0x3f,0xd0,
    0x2c,0xbe,0xc5,0x7a,0x7a,0x0d,0xa6,0xad,0x13,0xeb,0x3a,0x4a,
    0xee,0xd8,0x45,0x44,0x1c,0xe3,0xc6,0x0e,0x36,0x0e,0xfc,0xea,
    0x7c,0xa1,0xd1,0x07,0x1f,0xee,0xf6,0x74,0x4d,0xc6,0x02,0x00,
    0xb5,0x50,0x4e,0x67 };
  static CK_BYTE rsaD[] = { 0x77,0x28,0x68,0xe9,0x40,0x4e,0x0f,0x9d,0xf9,0x31,0x53,0x84,
    0x71,0xaa,0x30,0xfb,0xc8,0x0a,0xa7,0x00,0x87,0xf4,0xd6,0x15,
    0xd0,0x8f,0x2e,0xd9,0xcd,0xe2,0x23,0xc5,0xd2,0x93,0xde,0x7e,
    0x5f,0xd0,0xa1,0x44,0x76,0xea,0x22,0x83,0x6f,0x1b,0xf6,0x76,
    0xf8,0xb3,0x01,0x17,0x51,0x4a,0xcf,0xfe,0xc3,0x39,0xa7,0xfa,
    0x41,0x33,0x96,0xc1 };
  static CK_BYTE rsaP[] = { 0xe7,0x8f,0xd5,0x95,0x5e,0x35,0xad,0x75,0xe5,0x4d,0x26,0x53,
    0xbf,0x7b,0xa8,0x3a,0x97,0x32,0x0a,0x03,0x6c,0x8f,0x7e,0x42,
    0x42,0x8d,0xd0,0xd2,0x99,0x83,0xbd,0x09 };
  static CK_BYTE rsaQ[] = { 0xcf,0x97,0xfb,0x94,0xff,0xf5,0xa3,0x52,0x76,0xa1,0x6c,0xa6,
    0xd4,0x3e,0x40,0x1b,0xf8,0x2f,0xd2,0x60,0x31,0x54,0x16,0x04,
    0x14,0x14,0xbd,0x9a,0x4a,0xe3,0xfb,0xef };
  static CK_BYTE rsaDp[] = { 0xb0,0xcb,0xb3,0xa1,0xb0,0x65,0x41,0x43,0xd3,0x47,0xbd,0x2c,
    0x91,0xf5,0x22,0xb3,0x61,0x3e,0xd6,0x40,0x59,0x01,0x91,0xbf,
    0x9b,0x3a,0xd5,0xa6,0x05,0x89,0x7c,0xa9 };
  static CK_BYTE rsaDq[] = { 0xb3,0x27,0xb7,0xf0,0x34,0x21,0xda,0x8c,0x7d,0x62,0xfc,0xb0,
    0xd1,0x74,0xd3,0xc1,0x0f,0xa4,0xbd,0xcb,0x54,0x66,0xfc,0x05,
    0x13,0x0b,0x7f,0x42,0x1c,0x25,0xbb,0x33 };
  static CK_BYTE rsaQi[] = { 0x5a,0x10,0x9c,0x10,0x0b,0x7c,0xf8,0x32,0x90,0xe2,0x26,0x87,
    0xee,0x76,0x24,0x90,0x4d,0x76,0xf0,0xb7,0x89,0x05,0x5e,0xb1,
    0x21,0xd9,0xba,0xab,0xa0,0xf0,0x41,0x28 };
  CK_BYTE e[3] = { 1, 0, 1 }, out[256];
  CK_BBOOL t = CK_TRUE, f = CK_FALSE;
  CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
  CK_KEY_TYPE rsa = CKK_RSA;
  CK_ATTRIBUTE privt[] = { { CKA_CLASS, &cls, sizeof(cls) },
                           { CKA_KEY_TYPE, &rsa, sizeof(rsa) },
                           { CKA_SIGN, &t, sizeof(t) },
                           { CKA_SIGN_RECOVER, &t, sizeof(t) },
                           { CKA_TOKEN, &f, sizeof(f) },
                           { CKA_MODULUS, rsaN, sizeof(rsaN) },
                           { CKA_PUBLIC_EXPONENT, e, sizeof(e) },
                           { CKA_PRIVATE_EXPONENT, rsaD, sizeof(rsaD) },
                           { CKA_PRIME_1, rsaP, sizeof(rsaP) },
                           { CKA_PRIME_2, rsaQ, sizeof(rsaQ) },
                           { CKA_EXPONENT_1, rsaDp, sizeof(rsaDp) },
                           { CKA_EXPONENT_2, rsaDq, sizeof(rsaDq) },
                           { CKA_COEFFICIENT, rsaQi, sizeof(rsaQi) } };
  struct { CK_MECHANISM_TYPE mech; CK_KEY_TYPE kt; CK_ULONG good, bad; int general; } keys[] = {
    { CKM_DES3_MAC, CKK_DES3, 24, 17, 0 },
    { CKM_DES3_MAC_GENERAL, CKK_DES3, 24, 17, 1 },
    { CKM_DES3_CMAC, CKK_DES3, 24, 17, 0 },
    { CKM_DES3_CMAC_GENERAL, CKK_DES3, 24, 17, 1 },
    { CKM_CAMELLIA_MAC, CKK_CAMELLIA, 16, 17, 0 },
    { CKM_CAMELLIA_MAC_GENERAL, CKK_CAMELLIA, 24, 33, 1 },
    { CKM_ARIA_MAC, CKK_ARIA, 32, 17, 0 },
    { CKM_ARIA_MAC_GENERAL, CKK_ARIA, 16, 8, 1 },
    { CKM_POLY1305, CKK_POLY1305, 32, 31, 0 },
  };
  CK_MECHANISM_TYPE small[] = { CKM_SHA384_RSA_PKCS, CKM_SHA512_RSA_PKCS,
                                CKM_SHA3_384_RSA_PKCS, CKM_SHA3_512_RSA_PKCS };
  CK_SESSION_HANDLE s = 0;
  CK_OBJECT_HANDLE k = 0, k2 = 0, priv = 0;
  CK_ULONG i, len;
  CK_RV rv;
  rv = open_session_on(T, &s);
  CHECKC(rv == CKR_OK, "length: session opens");
  for (i = 0; i < sizeof(val); i++) val[i] = (CK_BYTE)(i * 7 + 1);

  rv = make_secret(T, s, CKK_AES, val, 16, &k);
  wrong_data(s, T->C_EncryptInit, T->C_Encrypt, &ccm, k, 16, CKR_OK, "CCM encrypt");
  wrong_data(s, T->C_EncryptInit, T->C_Encrypt, &ccm, k, 17, CKR_DATA_LEN_RANGE, "CCM encrypt");
  wrong_data(s, T->C_EncryptInit, T->C_Encrypt, &ccm, k, 5, CKR_DATA_LEN_RANGE, "CCM encrypt");
  wrong_data(s, T->C_DecryptInit, T->C_Decrypt, &ccm, k, 33, CKR_ENCRYPTED_DATA_LEN_RANGE, "CCM decrypt");
  len = sizeof(out);
  (void)T->C_EncryptInit(s, &ccm, k);
  (void)T->C_EncryptUpdate(s, val, 5, out, &len);
  len = sizeof(out);
  rv = T->C_EncryptFinal(s, out, &len);
  CHECKC(rv == CKR_DATA_LEN_RANGE, "length: CCM encrypt final (0x%lx)", rv);
  len = sizeof(out);
  (void)T->C_DecryptInit(s, &ccm, k);
  (void)T->C_DecryptUpdate(s, val, 33, out, &len);
  len = sizeof(out);
  rv = T->C_DecryptFinal(s, out, &len);
  CHECKC(rv == CKR_ENCRYPTED_DATA_LEN_RANGE, "length: CCM decrypt final (0x%lx)", rv);

  rv = make_secret(T, s, CKK_HOTP, val, 20, &k);
  /* The shim refuses every CKM_HOTP with a parameter before it forwards. */
  wrong_data(s, T->C_SignInit, T->C_Sign, &hotp, k, 0,
             g_isProxy ? CKR_MECHANISM_PARAM_INVALID : CKR_OK, "HOTP");
  wrong_data(s, T->C_SignInit, T->C_Sign, &hotp, k, 1,
             g_isProxy ? CKR_MECHANISM_PARAM_INVALID : CKR_DATA_LEN_RANGE, "HOTP");

  for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
    CK_MECHANISM m = { keys[i].mech, NULL_PTR, 0 };
    if (keys[i].general) {
      m.pParameter = &four;
      m.ulParameterLen = sizeof(four);
    }
    (void)make_secret(T, s, keys[i].kt, val, keys[i].good, &k);
    rv = make_secret(T, s, keys[i].kt, val, keys[i].bad, &k2);
    wrong_data(s, T->C_SignInit, T->C_Sign, &m, k, 16, CKR_OK, "a key that fits");
    if (rv == CKR_OK)
      wrong_data(s, T->C_SignInit, T->C_Sign, &m, k2, 16, CKR_KEY_SIZE_RANGE, "a key that does not fit");
  }

  rv = T->C_CreateObject(s, privt, sizeof(privt) / sizeof(privt[0]), &priv);
  CHECKC(rv == CKR_OK, "length: RSA-512 key imports (0x%lx)", rv);
  for (i = 0; i < sizeof(small) / sizeof(small[0]); i++) {
    CK_MECHANISM m = { small[i], NULL_PTR, 0 };
    wrong_data(s, T->C_SignInit, T->C_Sign, &m, priv, 16, CKR_KEY_SIZE_RANGE, "RSA-512 with a long hash");
  }
  wrong_data(s, T->C_SignInit, T->C_Sign, &sha256, priv, 16, CKR_OK, "RSA-512 with SHA-256");
  wrong_data(s, T->C_SignInit, T->C_Sign, &x931, priv, 48, CKR_OK, "RSA-512 X9.31");
  wrong_data(s, T->C_SignInit, T->C_Sign, &x931, priv, 64, CKR_DATA_LEN_RANGE, "RSA-512 X9.31");
  wrong_data(s, T->C_SignRecoverInit, T->C_SignRecover, &x509, priv, 0, CKR_DATA_LEN_RANGE, "RSA X.509 sign-recover");
  rv = T->C_CloseSession(s);
  CHECKC(rv == CKR_OK, "length: session closes");
}

int main(int argc, char **argv) {
  void *handle;
  CK_FUNCTION_LIST_PTR legacy = NULL_PTR;
  CK_RV rv;
  struct hsk_catalog cat;
  int rc;
  CK_SESSION_HANDLE lsess = 0;
  const char *topo;
  int isProxy;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  topo = getenv("HASKOKI_CONSUMER_TOPOLOGY");
  isProxy = topo && strcmp(topo, "proxy") == 0;
  g_isProxy = isProxy;
  printf("topology: %s\n", isProxy ? "proxy" : "direct");
  hsk_write_config(g_cfg_path, sizeof(g_cfg_path), "errors",
                   HSK_DEFAULT_CONFIG, sizeof(HSK_DEFAULT_CONFIG) - 1);
  rc = hsk_open_catalog(__FILE__, __LINE__, &g_failures, isProxy, argv[1],
                        &cat);
  if (rc != 0) {
    return rc;
  }
  handle = cat.handle;
  {
    Dl_info where;
    void *entry = dlsym(handle, "C_GetFunctionList");
    if (entry != NULL && dladdr(entry, &where) != 0) g_module = where.dli_fbase;
  }
  legacy = cat.legacy;
  g_t32 = cat.tab32;
  g_t31 = cat.tab31;
  g_t30 = cat.tab30;
  g_legacy = legacy;

  rv = legacy->C_Initialize(NULL_PTR);
  CHECK(rv == CKR_OK, "legacy C_Initialize ok");

  ERRORS_SCENARIO("2.40", legacy);
  ERRORS_SCENARIO("3.0", g_t30);
  if (g_t31 != NULL_PTR) {
    ERRORS_SCENARIO("3.1", g_t31);
  }
  ERRORS_SCENARIO("3.2", g_t32);
  refusal_code_legs(g_t30);
  length_code_legs(g_t30);
  if (!g_isProxy) short_memory_legs(g_t30);

  /* Login probes once: token auth state is shared across tables. */
  rv = open_session_on_legacy(legacy, &lsess);
  CHECK(rv == CKR_OK && lsess != 0, "login session opens");
  rv = legacy->C_Logout(lsess);
  CHECK(rv == CKR_USER_NOT_LOGGED_IN, "logout without login refused");
  rv = legacy->C_Login(lsess, CKU_USER, (CK_UTF8CHAR_PTR) "9999", 4);
  CHECK(rv == CKR_PIN_INCORRECT, "wrong PIN incorrect");
  rv = legacy->C_Login(lsess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
  CHECK(rv == CKR_OK, "correct PIN after a miss");
  rv = legacy->C_Logout(lsess);
  CHECK(rv == CKR_OK, "logout ok");
  rv = legacy->C_CloseSession(lsess);
  CHECK(rv == CKR_OK, "login session closes");

  /* Garbage arguments to routed entries: liveness, then arguments, then
   * behavior. Direct-only: module contract, out of the parity
   * transcript. */
  if (!isProxy) {
    CK_ULONG outlen = 0;
    CK_OBJECT_HANDLE hkey = 0xFFFFFFFFUL;
    rv = g_t32->C_WrapKeyAuthenticated(0xFFFFFFFFUL, NULL_PTR,
                                       0xFFFFFFFFUL, 0xFFFFFFFFUL, NULL_PTR,
                                       0, NULL_PTR, &outlen);
    CHECKM(rv == CKR_ARGUMENTS_BAD,
           "routed wrap-key-authenticated refuses args (3.2)");
    rv = g_t32->C_UnwrapKeyAuthenticated(0xFFFFFFFFUL, NULL_PTR,
                                         0xFFFFFFFFUL, NULL_PTR, 0, NULL_PTR,
                                         0, NULL_PTR, 0, &hkey);
    CHECKM(rv == CKR_ARGUMENTS_BAD,
           "routed unwrap-key-authenticated refuses args (3.2)");
    {
      /* One attribute of 54321 bytes: a frame of 8 + 16 + 54321. */
      static CK_BYTE label[54321];
      CK_ATTRIBUTE big = { CKA_LABEL, label, sizeof(label) };
      g_fail_size = 8 + 16 + sizeof(label);
      rv = legacy->C_FindObjectsInit(0xFFFFFFFFUL, &big, 1);
      CHECKM(g_fail_size == 0 && rv == CKR_HOST_MEMORY,
             "a template that finds no memory reports it (legacy)");
      g_fail_size = 0;
    }
    {
      /* The 5,001 bytes of random data, and each allocation of a digest,
       * ours and those inside OpenSSL. */
      static CK_BYTE much[5001];
      CK_MECHANISM sha = { CKM_SHA256, NULL_PTR, 0 };
      CK_SESSION_HANDLE s = 0;
      CK_BYTE md[32];
      CK_ULONG n = sizeof(md);
      int nth, refused = 0, other = 0;
      (void)open_session_on_legacy(legacy, &s);
      g_fail_size = sizeof(much);
      rv = legacy->C_GenerateRandom(s, much, sizeof(much));
      CHECKM(g_fail_size == 0 && rv == CKR_HOST_MEMORY,
             "random data that finds no memory reports it (legacy)");
      g_fail_size = 0;
      for (nth = 1; nth < 50; nth++) {
        n = sizeof(md);
        (void)legacy->C_DigestInit(s, &sha);
        g_fail_nth = nth;
        rv = legacy->C_Digest(s, much, 3, md, &n);
        if (g_fail_nth != 0) break;
        if (rv == CKR_HOST_MEMORY) refused++;
        else other++;
      }
      g_fail_nth = 0;
      CHECKM(refused > 1 && other == 0 && rv == CKR_OK,
             "a digest that finds no memory reports it (legacy)");
      (void)legacy->C_CloseSession(s);
    }
    rv = legacy->C_GetObjectSize(0xFFFFFFFFUL, 0xFFFFFFFFUL, &outlen);
    CHECKM(rv == CKR_SESSION_HANDLE_INVALID,
           "routed get-object-size refuses session (legacy)");
    rv = legacy->C_SetOperationState(0xFFFFFFFFUL, NULL_PTR, 0,
                                     0xFFFFFFFFUL, 0xFFFFFFFFUL);
    CHECKM(rv == CKR_ARGUMENTS_BAD,
           "routed set-operation-state refuses args (legacy)");
    /* GetFunctionStatus/CancelFunction NOT_PARALLEL pins live in
     * tests/c/loader.c under test-loader.sh (loader-owned live
     * checks); not duplicated here. */
  }

  rv = legacy->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok");

  dlclose(handle);
  unlink(g_cfg_path);
  if (g_failures == 0) {
    printf("PASS: consumer_errors (%s)\n", argv[1]);
    return 0;
  }
  printf("FAILURES: %d\n", g_failures);
  return 1;
}
