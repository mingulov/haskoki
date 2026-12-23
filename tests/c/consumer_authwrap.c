/* tests/c/consumer_authwrap.c -- C_WrapKeyAuthenticated /
 * C_UnwrapKeyAuthenticated live pins.
 *
 * Drives the routed 3.2 authenticated-wrap entries through the built
 * shared module: AES-CBC wrap with associated data, the
 * query/short/sufficient wrap legs, the unwrap round-trip, and every
 * typed refusal (mechanism, IV, AAD/tag binding, key marks, template,
 * blob framing).
 *
 * Scenario (3.2 table; the entries exist only there):
 *   - AES-256 wrapping key (WRAP+UNWRAP) and an extractable AES-128
 *     target mint via C_GenerateKey
 *   - NULL out-buffer queries the blob length (64: 16 bytes pad to
 *     32, plus the 32-byte tag); the query leaves the target key
 *     untouched (value read back before and after agrees)
 *   - short buffer is CKR_BUFFER_TOO_SMALL with the length
 *   - sufficient buffer lands 64 bytes
 *   - unwrap with the same AAD recovers the target value byte for byte
 *   - wrong AAD, a tampered blob, a different valid-length IV, or
 *     the wrong wrapping key unwraps to CKR_WRAPPED_KEY_INVALID
 *     with no object minted
 *   - NULL mechanism is CKR_ARGUMENTS_BAD on both entries
 *   - a non-CBC mechanism is CKR_MECHANISM_INVALID
 *   - a short IV is CKR_MECHANISM_PARAM_INVALID
 *   - a misframed blob is CKR_WRAPPED_KEY_LEN_RANGE
 *   - a template without the key type is CKR_TEMPLATE_INCOMPLETE
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and drives it through the pinned 3.2
 * headers. Scenario lines carry "crypto:" (excluded from the proxy
 * parity diff; asserted strictly per mode). Proxy mode NULL-guards
 * the 3.x slots: a shim without the entries skips via "invent:".
 *
 * This TU deliberately includes ONLY the pinned vendor headers; it
 * never consumes provider-generated artifacts (enforced by the
 * driver script's independence guard).
 *
 * Compile with -Ispec/vendor. Part of
 * scripts/test-consumers.sh and scripts/test-proxy-parity.sh.
 * Usage: consumer_authwrap <path-to-libhaskoki.so>
 */
#define _POSIX_C_SOURCE 200809L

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

static int g_failures = 0;
static int g_isProxy = 0;

#define CHECK(cond, ...)                                                   \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("FAIL [%s:%d]: ", __FILE__, __LINE__);                        \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("ok: ");                                                      \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

#define CHECKC(cond, ...)                                                  \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("crypto: FAIL [%s:%d]: ", __FILE__, __LINE__);                \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("crypto: ok: ");                                              \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

#define CHECKM(cond, ...)                                                  \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("invent: FAIL [%s:%d]: ", __FILE__, __LINE__);                \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("invent: ok: ");                                              \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

static char g_cfg_path[256];

static void write_config(void) {
  static const char body[] = "schema_version = 1\n"
                             "profile = \"real-crypto\"\n"
                             "[storage]\n"
                             "kind = \"memory\"\n"
                             "[engine]\n"
                             "kind = \"openssl\"\n"
                             "allow_synthetic_fallback = false\n"
                             "private_library_context = true\n"
                             "[trace]\n"
                             "enabled = false\n";
  char tmpl[] = "/tmp/haskoki-authwrap-XXXXXX";
  int fd = mkstemp(tmpl);
  size_t want;
  if (fd < 0) {
    perror("mkstemp");
    exit(2);
  }
  want = sizeof(body) - 1;
  if (write(fd, body, want) != (ssize_t)want) {
    perror("write");
    exit(2);
  }
  close(fd);
  snprintf(g_cfg_path, sizeof(g_cfg_path), "%s", tmpl);
  if (setenv("HASKOKI_CONFIG", g_cfg_path, 1) != 0) {
    perror("setenv");
    exit(2);
  }
}

typedef CK_RV (*fn_open_session)(CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR,
                                CK_NOTIFY, CK_SESSION_HANDLE_PTR);
typedef CK_RV (*fn_close_session)(CK_SESSION_HANDLE);
typedef CK_RV (*fn_generate_key)(CK_SESSION_HANDLE, CK_MECHANISM_PTR,
                                CK_ATTRIBUTE_PTR, CK_ULONG,
                                CK_OBJECT_HANDLE_PTR);
typedef CK_RV (*fn_get_attr)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE,
                            CK_ATTRIBUTE_PTR, CK_ULONG);
typedef CK_RV (*fn_wrap_auth)(CK_SESSION_HANDLE, CK_MECHANISM_PTR,
                             CK_OBJECT_HANDLE, CK_OBJECT_HANDLE,
                             CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR,
                             CK_ULONG_PTR);
typedef CK_RV (*fn_unwrap_auth)(CK_SESSION_HANDLE, CK_MECHANISM_PTR,
                               CK_OBJECT_HANDLE, CK_BYTE_PTR, CK_ULONG,
                               CK_ATTRIBUTE_PTR, CK_ULONG, CK_BYTE_PTR,
                               CK_ULONG, CK_OBJECT_HANDLE_PTR);
typedef CK_RV (*fn_get_slot_list)(CK_BBOOL, CK_SLOT_ID_PTR, CK_ULONG_PTR);

/* Read one CKA_VALUE into `dst` (capacity `cap`); returns the length
 * read, or (CK_ULONG)-1 on any failure. */
static CK_ULONG read_value(const char *tag, fn_get_attr pGetAttr,
                           CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE h,
                           CK_BYTE_PTR dst, CK_ULONG cap) {
  CK_ATTRIBUTE q[1];
  CK_RV rv;
  q[0].type = CKA_VALUE;
  q[0].pValue = dst;
  q[0].ulValueLen = cap;
  rv = pGetAttr(sess, h, q, 1);
  if (rv != CKR_OK) {
    printf("crypto: FAIL: %s: value read failed (0x%lx)\n", tag,
           (unsigned long)rv);
    g_failures++;
    return (CK_ULONG)-1;
  }
  return q[0].ulValueLen;
}

static void run_authwrap_scenario(const char *tag, fn_open_session pOpen,
                                 fn_close_session pClose,
                                 fn_generate_key pGenKey,
                                 fn_get_attr pGetAttr, fn_wrap_auth pWrap,
                                 fn_unwrap_auth pUnwrap,
                                 fn_get_slot_list pSlots) {
  CK_SESSION_HANDLE sess = 0;
  CK_OBJECT_CLASS ckcls = CKO_SECRET_KEY;
  CK_KEY_TYPE akt = CKK_AES;
  CK_ULONG vlen32 = 32, vlen16 = 16;
  CK_BBOOL bFalse = CK_FALSE, bTrue = CK_TRUE;
  CK_OBJECT_HANDLE wrapKey = 0, wrapKey2 = 0, targetKey = 0;
  CK_OBJECT_HANDLE recovered = 0, probe = 0;
  CK_BYTE iv[16];
  CK_BYTE iv2[16];
  CK_BYTE blob[96];
  CK_BYTE tampered[96];
  CK_BYTE before[32], after[32], back[32];
  CK_ULONG blobLen = 0, beforeLen = 0, afterLen = 0, backLen = 0;
  CK_MECHANISM wm, badMech, shortIv, wm2;
  CK_MECHANISM kgm;
  CK_BYTE shortIvBytes[8];
  static const CK_BYTE aad[] = { 'a', 'u', 't', 'h', 'w', 'r', 'a', 'p',
                                 '-', 'a', 'a', 'd' };
  static const CK_BYTE wrongAad[] = { 'w', 'r', 'o', 'n', 'g', '-', 'a',
                                      'a', 'd', '!', '!', '!' };
  CK_ATTRIBUTE getT[1];
  CK_RV rv;

  if (pWrap == NULL || pUnwrap == NULL) {
    CHECKM(g_isProxy, "%s: NULL auth-wrap slots only behind the shim",
           tag);
    return;
  }
  CHECKC(pWrap != NULL && pUnwrap != NULL, "%s: auth-wrap slots wired",
         tag);

  memset(iv, 0x1B, sizeof(iv));
  memset(shortIvBytes, 0x1B, sizeof(shortIvBytes));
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

  /* Mint the wrapping keys (AES-256, WRAP+UNWRAP) and one
   * extractable AES-128 target. */
  kgm.mechanism = CKM_AES_KEY_GEN;
  kgm.pParameter = NULL_PTR;
  kgm.ulParameterLen = 0;
  {
    CK_ATTRIBUTE wtmpl[] = {
      { CKA_CLASS, &ckcls, sizeof(ckcls) },
      { CKA_KEY_TYPE, &akt, sizeof(akt) },
      { CKA_VALUE_LEN, &vlen32, sizeof(vlen32) },
      { CKA_TOKEN, &bFalse, sizeof(bFalse) },
      { CKA_WRAP, &bTrue, sizeof(bTrue) },
      { CKA_UNWRAP, &bTrue, sizeof(bTrue) }
    };
    CK_ATTRIBUTE ttmpl[] = {
      { CKA_CLASS, &ckcls, sizeof(ckcls) },
      { CKA_KEY_TYPE, &akt, sizeof(akt) },
      { CKA_VALUE_LEN, &vlen16, sizeof(vlen16) },
      { CKA_TOKEN, &bFalse, sizeof(bFalse) },
      { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
      { CKA_SENSITIVE, &bFalse, sizeof(bFalse) }
    };
    rv = pGenKey(sess, &kgm, wtmpl, 6, &wrapKey);
    CHECKC(rv == CKR_OK && wrapKey != 0, "%s: wrapping key mints", tag);
    rv = pGenKey(sess, &kgm, wtmpl, 6, &wrapKey2);
    CHECKC(rv == CKR_OK && wrapKey2 != 0 && wrapKey2 != wrapKey,
           "%s: second wrapping key mints", tag);
    rv = pGenKey(sess, &kgm, ttmpl, 6, &targetKey);
    CHECKC(rv == CKR_OK && targetKey != 0, "%s: wrap target mints",
           tag);
  }
  if (wrapKey == 0 || wrapKey2 == 0 || targetKey == 0) {
    (void)pClose(sess);
    return;
  }

  wm.mechanism = CKM_AES_CBC;
  wm.pParameter = iv;
  wm.ulParameterLen = sizeof(iv);

  /* The size query reports the exact blob length (16 bytes pad to
   * 32, plus the 32-byte tag) and leaves the target key untouched:
   * the value reads back identically before and after. */
  beforeLen = read_value(tag, pGetAttr, sess, targetKey, before,
                         sizeof(before));
  CHECKC(beforeLen == 16, "%s: target reads 16 bytes", tag);
  blobLen = 0;
  rv = pWrap(sess, &wm, wrapKey, targetKey, (CK_BYTE_PTR)aad,
             sizeof(aad), NULL_PTR, &blobLen);
  CHECKC(rv == CKR_OK && blobLen == 64,
         "%s: auth-wrap size query reports 64 (rv=0x%lx len=%lu)", tag,
         (unsigned long)rv, (unsigned long)blobLen);
  afterLen = read_value(tag, pGetAttr, sess, targetKey, after,
                        sizeof(after));
  CHECKC(afterLen == beforeLen && memcmp(before, after, beforeLen) == 0,
         "%s: size query leaves the target untouched", tag);

  /* Short buffer reports the length; a sufficient buffer lands it. */
  blobLen = 16;
  rv = pWrap(sess, &wm, wrapKey, targetKey, (CK_BYTE_PTR)aad,
             sizeof(aad), blob, &blobLen);
  CHECKC(rv == CKR_BUFFER_TOO_SMALL && blobLen == 64,
         "%s: short auth-wrap buffer reports 64", tag);
  blobLen = sizeof(blob);
  rv = pWrap(sess, &wm, wrapKey, targetKey, (CK_BYTE_PTR)aad,
             sizeof(aad), blob, &blobLen);
  CHECKC(rv == CKR_OK && blobLen == 64, "%s: auth-wrap yields 64 bytes",
         tag);

  /* Wrap-side refusals: NULL mechanism, a non-CBC mechanism, and a
   * short IV. */
  blobLen = sizeof(blob);
  rv = pWrap(sess, NULL_PTR, wrapKey, targetKey, (CK_BYTE_PTR)aad,
             sizeof(aad), blob, &blobLen);
  CHECKC(rv == CKR_ARGUMENTS_BAD, "%s: NULL mech refused", tag);
  badMech.mechanism = CKM_AES_CBC_PAD;
  badMech.pParameter = iv;
  badMech.ulParameterLen = sizeof(iv);
  blobLen = sizeof(blob);
  rv = pWrap(sess, &badMech, wrapKey, targetKey, (CK_BYTE_PTR)aad,
             sizeof(aad), blob, &blobLen);
  CHECKC(rv == CKR_MECHANISM_INVALID, "%s: PAD mech refused", tag);
  shortIv.mechanism = CKM_AES_CBC;
  shortIv.pParameter = shortIvBytes;
  shortIv.ulParameterLen = sizeof(shortIvBytes);
  blobLen = sizeof(blob);
  rv = pWrap(sess, &shortIv, wrapKey, targetKey, (CK_BYTE_PTR)aad,
             sizeof(aad), blob, &blobLen);
  CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "%s: short IV refused", tag);

  /* The round-trip: unwrap with the same AAD recovers the target
   * value byte for byte. */
  {
    CK_ATTRIBUTE utmpl[] = {
      { CKA_CLASS, &ckcls, sizeof(ckcls) },
      { CKA_KEY_TYPE, &akt, sizeof(akt) },
      { CKA_TOKEN, &bFalse, sizeof(bFalse) },
      { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
      { CKA_SENSITIVE, &bFalse, sizeof(bFalse) }
    };
    blobLen = 64;
    rv = pUnwrap(sess, &wm, wrapKey, blob, blobLen, utmpl, 5,
                 (CK_BYTE_PTR)aad, sizeof(aad), &recovered);
    CHECKC(rv == CKR_OK && recovered != 0,
           "%s: auth-unwrap recovers a handle (rv=0x%lx)", tag,
           (unsigned long)rv);
  }
  if (recovered != 0) {
    getT[0].type = CKA_VALUE;
    getT[0].pValue = back;
    getT[0].ulValueLen = sizeof(back);
    rv = pGetAttr(sess, recovered, getT, 1);
    backLen = getT[0].ulValueLen;
    CHECKC(rv == CKR_OK && backLen == beforeLen &&
               memcmp(back, before, beforeLen) == 0,
           "%s: unwrapped value matches the target", tag);
  }

  /* The tag binds the IV, the AAD, the blob, and the wrapping
   * key: each mismatch refuses without minting an object. */
  {
    CK_ATTRIBUTE utmpl[] = {
      { CKA_CLASS, &ckcls, sizeof(ckcls) },
      { CKA_KEY_TYPE, &akt, sizeof(akt) },
      { CKA_TOKEN, &bFalse, sizeof(bFalse) }
    };
    probe = 0;
    rv = pUnwrap(sess, &wm, wrapKey, blob, 64, utmpl, 3,
                 (CK_BYTE_PTR)wrongAad, sizeof(wrongAad), &probe);
    CHECKC(rv == CKR_WRAPPED_KEY_INVALID && probe == 0,
           "%s: wrong AAD refused, no object", tag);
    memcpy(tampered, blob, 64);
    tampered[7] ^= 0xFF;
    probe = 0;
    rv = pUnwrap(sess, &wm, wrapKey, tampered, 64, utmpl, 3,
                 (CK_BYTE_PTR)aad, sizeof(aad), &probe);
    CHECKC(rv == CKR_WRAPPED_KEY_INVALID && probe == 0,
           "%s: tampered blob refused, no object", tag);
    probe = 0;
    rv = pUnwrap(sess, &wm, wrapKey2, blob, 64, utmpl, 3,
                 (CK_BYTE_PTR)aad, sizeof(aad), &probe);
    CHECKC(rv == CKR_WRAPPED_KEY_INVALID && probe == 0,
           "%s: wrong wrapping key refused, no object", tag);
    memcpy(iv2, iv, sizeof(iv));
    iv2[0] ^= 0xFF;
    wm2.mechanism = CKM_AES_CBC;
    wm2.pParameter = iv2;
    wm2.ulParameterLen = sizeof(iv2);
    probe = 0;
    rv = pUnwrap(sess, &wm2, wrapKey, blob, 64, utmpl, 3,
                 (CK_BYTE_PTR)aad, sizeof(aad), &probe);
    CHECKC(rv == CKR_WRAPPED_KEY_INVALID && probe == 0,
           "%s: wrong IV refused, no object", tag);
  }

  /* Unwrap-side framing refusals: NULL mechanism, a misframed blob,
   * and a template without the key type. */
  {
    CK_ATTRIBUTE utmpl[] = {
      { CKA_CLASS, &ckcls, sizeof(ckcls) },
      { CKA_KEY_TYPE, &akt, sizeof(akt) },
      { CKA_TOKEN, &bFalse, sizeof(bFalse) }
    };
    CK_ATTRIBUTE noType[] = {
      { CKA_CLASS, &ckcls, sizeof(ckcls) },
      { CKA_TOKEN, &bFalse, sizeof(bFalse) }
    };
    probe = 0;
    rv = pUnwrap(sess, NULL_PTR, wrapKey, blob, 64, utmpl, 3,
                 (CK_BYTE_PTR)aad, sizeof(aad), &probe);
    CHECKC(rv == CKR_ARGUMENTS_BAD && probe == 0,
           "%s: unwrap NULL mech refused", tag);
    probe = 0;
    rv = pUnwrap(sess, &wm, wrapKey, blob, 33, utmpl, 3,
                 (CK_BYTE_PTR)aad, sizeof(aad), &probe);
    CHECKC(rv == CKR_WRAPPED_KEY_LEN_RANGE && probe == 0,
           "%s: misframed blob refused", tag);
    probe = 0;
    rv = pUnwrap(sess, &wm, wrapKey, blob, 64, noType, 2,
                 (CK_BYTE_PTR)aad, sizeof(aad), &probe);
    CHECKC(rv == CKR_TEMPLATE_INCOMPLETE && probe == 0,
           "%s: typeless template refused", tag);
  }

  rv = pClose(sess);
  CHECKC(rv == CKR_OK, "%s: session closes", tag);
}

int main(int argc, char **argv) {
  void *handle;
  CK_C_GetFunctionList pGetList;
  CK_C_GetInterface pGetInterface;
  CK_FUNCTION_LIST_PTR legacy = NULL_PTR;
  CK_FUNCTION_LIST_3_2_PTR tab32 = NULL_PTR;
  CK_INTERFACE_PTR pIf = NULL_PTR;
  CK_VERSION v;
  CK_RV rv;
  const char *topo;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  topo = getenv("HASKOKI_CONSUMER_TOPOLOGY");
  g_isProxy = topo && strcmp(topo, "proxy") == 0;
  printf("topology: %s\n", g_isProxy ? "proxy" : "direct");
  write_config();
  handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!handle) {
    fprintf(stderr, "dlopen failed: %s\n", dlerror());
    return 2;
  }
  pGetList = (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
  pGetInterface = (CK_C_GetInterface)dlsym(handle, "C_GetInterface");
  CHECK(pGetList && pGetInterface, "discovery symbols resolve");
  if (!pGetList || !pGetInterface) {
    return 2;
  }
  rv = pGetList(&legacy);
  CHECK(rv == CKR_OK && legacy != NULL_PTR, "legacy table fetched");
  if (!legacy) {
    return 2;
  }

  v.major = 3;
  v.minor = 2;
  rv = pGetInterface((CK_UTF8CHAR_PTR) "PKCS 11", &v, &pIf, 0);
  CHECK(rv == CKR_OK && pIf != NULL_PTR, "GetInterface selects 3.2");
  if (pIf != NULL_PTR) {
    tab32 = (CK_FUNCTION_LIST_3_2_PTR)pIf->pFunctionList;
  }
  if (!tab32) {
    return 2;
  }

  rv = legacy->C_Initialize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Initialize ok (rv=%lu)",
        (unsigned long)rv);
  if (rv != CKR_OK) {
    return 2;
  }

  run_authwrap_scenario("3.2", tab32->C_OpenSession,
                        tab32->C_CloseSession, tab32->C_GenerateKey,
                        tab32->C_GetAttributeValue,
                        tab32->C_WrapKeyAuthenticated,
                        tab32->C_UnwrapKeyAuthenticated,
                        tab32->C_GetSlotList);

  rv = tab32->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok");

  unlink(g_cfg_path);
  if (g_failures) {
    printf("FAIL: %d check(s) failed\n", g_failures);
    return 1;
  }
  printf("PASS: authwrap consumer\n");
  return 0;
}
