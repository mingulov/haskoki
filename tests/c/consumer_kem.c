/* tests/c/consumer_kem.c -- C_EncapsulateKey/C_DecapsulateKey live pins.
 *
 * Drives the routed 3.2 KEM entries through the built shared module:
 * ML-KEM keygen on all three sets, the query/short/sufficient
 * encapsulate legs, decapsulation agreement, implicit rejection of
 * tampered ciphertexts, and every typed refusal (params, mechanism,
 * key type, usage marks, template, ciphertext width, keygen set,
 * non-canonical import).
 *
 * Scenario (3.2 table; encapsulate exists only there):
 *   - keygen 512/768/1024 via CKA_PARAMETER_SET mints pairs
 *   - keygen with an unknown set is CKR_PARAMETER_SET_NOT_SUPPORTED
 *   - NULL out-buffer queries the ct length (768/1088/1568), no key
 *   - short buffer is CKR_BUFFER_TOO_SMALL with the length, no key
 *   - sufficient buffer lands ct bytes plus one AES-256 secret
 *   - decaps recovers the same 32-byte secret (AES-256 object)
 *   - tampered ct decapsulates OK to a DIFFERENT secret (FIPS 203
 *     implicit rejection, never an error)
 *   - off-width ct is CKR_WRAPPED_KEY_LEN_RANGE
 *   - non-empty mechanism params are CKR_MECHANISM_PARAM_INVALID
 *   - a non-KEM mechanism is CKR_MECHANISM_INVALID
 *   - a non-KEM key is CKR_KEY_TYPE_INCONSISTENT
 *   - a key without the usage mark is CKR_KEY_FUNCTION_NOT_PERMITTED
 *   - importing a non-canonical ek is CKR_ATTRIBUTE_VALUE_INVALID
 *   - KEM secret -> HKDF -> AES-GCM: both sides derive the same key
 *     from sealed secrets, and a tampered KEM ciphertext does not
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and drives it through the pinned 3.2
 * headers. Scenario lines carry "crypto:" (excluded from the proxy
 * parity diff; asserted strictly per mode). Proxy mode NULL-guards
 * the 3.x slots: a shim without C_EncapsulateKey skips via "invent:".
 *
 * This TU deliberately includes ONLY the pinned vendor headers; it
 * never consumes provider-generated artifacts (enforced by the
 * driver script's independence guard).
 *
 * Compile with -Ispec/vendor. Part of
 * scripts/test-consumers.sh and scripts/test-proxy-parity.sh.
 * Usage: consumer_kem <path-to-libhaskoki.so>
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
                             "[storage]\n"
                             "kind = \"memory\"\n"
                             "[trace]\n"
                             "enabled = false\n";
  char tmpl[] = "/tmp/haskoki-kem-XXXXXX";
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

/* The KEM scenario over raw function pointers (3.2 table only:
 * encapsulate/decapsulate exist only there). */
typedef CK_RV (*fn_open_session)(CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR,
                                CK_NOTIFY, CK_SESSION_HANDLE_PTR);
typedef CK_RV (*fn_close_session)(CK_SESSION_HANDLE);
typedef CK_RV (*fn_generate_keypair)(CK_SESSION_HANDLE, CK_MECHANISM_PTR,
                                     CK_ATTRIBUTE_PTR, CK_ULONG,
                                     CK_ATTRIBUTE_PTR, CK_ULONG,
                                     CK_OBJECT_HANDLE_PTR,
                                     CK_OBJECT_HANDLE_PTR);
typedef CK_RV (*fn_generate_key)(CK_SESSION_HANDLE, CK_MECHANISM_PTR,
                                 CK_ATTRIBUTE_PTR, CK_ULONG,
                                 CK_OBJECT_HANDLE_PTR);
typedef CK_RV (*fn_create_object)(CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR,
                                  CK_ULONG, CK_OBJECT_HANDLE_PTR);
typedef CK_RV (*fn_get_attr)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE,
                             CK_ATTRIBUTE_PTR, CK_ULONG);
typedef CK_RV (*fn_encapsulate)(CK_SESSION_HANDLE, CK_MECHANISM_PTR,
                                CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG,
                                CK_BYTE_PTR, CK_ULONG_PTR,
                                CK_OBJECT_HANDLE_PTR);
typedef CK_RV (*fn_decapsulate)(CK_SESSION_HANDLE, CK_MECHANISM_PTR,
                                CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG,
                                CK_BYTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR);
typedef CK_RV (*fn_get_slot_list)(CK_BBOOL, CK_SLOT_ID_PTR, CK_ULONG_PTR);

static void expect_kem_bool(const char *tag, fn_get_attr pGetAttr,
                            CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE h,
                            CK_ATTRIBUTE_TYPE t, CK_BBOOL want,
                            const char *what) {
  CK_BBOOL got = 0xa5;
  CK_ATTRIBUTE q[] = { { t, &got, sizeof(got) } };
  CK_RV rv = pGetAttr(sess, h, q, 1);
  CHECKC(rv == CKR_OK && got == want && q[0].ulValueLen == sizeof(got),
         "%s: %s reads %s", tag, what, want ? "true" : "false");
}

static void expect_kem_ulong(const char *tag, fn_get_attr pGetAttr,
                             CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE h,
                             CK_ATTRIBUTE_TYPE t, CK_ULONG want,
                             const char *what) {
  CK_ULONG got = 0;
  CK_ATTRIBUTE q[] = { { t, &got, sizeof(got) } };
  CK_RV rv = pGetAttr(sess, h, q, 1);
  CHECKC(rv == CKR_OK && got == want && q[0].ulValueLen == sizeof(got),
         "%s: %s reads 0x%lx", tag, what, (unsigned long)want);
}

static void run_kem_scenario(const char *tag, fn_open_session pOpen,
                             fn_close_session pClose,
                             fn_generate_keypair pGenPair,
                             fn_generate_key pGenKey,
                             fn_create_object pCreate, fn_get_attr pGetAttr,
                             fn_encapsulate pEncaps, fn_decapsulate pDecaps,
                             fn_get_slot_list pSlots) {
  static const CK_ULONG ctLens[3] = {768, 1088, 1568};
  static const CK_ULONG ckps[3] = {CKP_ML_KEM_512, CKP_ML_KEM_768,
                                   CKP_ML_KEM_1024};
  CK_SESSION_HANDLE sess = 0;
  CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY, scls = CKO_PRIVATE_KEY,
                  ckcls = CKO_SECRET_KEY;
  CK_KEY_TYPE kkt = CKK_ML_KEM, akt = CKK_AES, gkt = CKK_GENERIC_SECRET;
  CK_BBOOL bFalse = CK_FALSE, bTrue = CK_TRUE;
  CK_ULONG vlen32 = 32, vlen16 = 16;
  CK_MECHANISM kgm, kem, bad, aeskg;
  CK_ATTRIBUTE pubT[6], privT[6], secT[6], shortPubT[5];
  CK_OBJECT_HANDLE pubs[3] = {0, 0, 0}, privs[3] = {0, 0, 0};
  CK_OBJECT_HANDLE secret = 0, recovered = 0, aesKey = 0, tmp = 0;
  CK_BYTE ct[1600], ss1[32], ss2[32];
  CK_ULONG ctLen = 0;
  CK_BYTE badEk[1568];
  CK_ATTRIBUTE getT[1];
  CK_RV rv;
  int i;

  if (pEncaps == NULL || pDecaps == NULL) {
    CHECKM(g_isProxy, "%s: NULL KEM slots only behind the shim", tag);
    return;
  }
  CHECKC(pEncaps != NULL && pDecaps != NULL, "%s: KEM slots wired", tag);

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

  kgm.mechanism = CKM_ML_KEM_KEY_PAIR_GEN;
  kgm.pParameter = NULL_PTR;
  kgm.ulParameterLen = 0;
  kem.mechanism = CKM_ML_KEM;
  kem.pParameter = NULL_PTR;
  kem.ulParameterLen = 0;

  /* The shared-secret template (AES-256, extractable for readback). */
  secT[0].type = CKA_CLASS;
  secT[0].pValue = &ckcls;
  secT[0].ulValueLen = sizeof(ckcls);
  secT[1].type = CKA_KEY_TYPE;
  secT[1].pValue = &akt;
  secT[1].ulValueLen = sizeof(akt);
  secT[2].type = CKA_VALUE_LEN;
  secT[2].pValue = &vlen32;
  secT[2].ulValueLen = sizeof(vlen32);
  secT[3].type = CKA_TOKEN;
  secT[3].pValue = &bFalse;
  secT[3].ulValueLen = sizeof(bFalse);
  secT[4].type = CKA_EXTRACTABLE;
  secT[4].pValue = &bTrue;
  secT[4].ulValueLen = sizeof(bTrue);
  secT[5].type = CKA_SENSITIVE;
  secT[5].pValue = &bFalse;
  secT[5].ulValueLen = sizeof(bFalse);

  /* Keygen on all three sets via CKA_PARAMETER_SET. */
  for (i = 0; i < 3; i++) {
    pubT[0].type = CKA_CLASS;
    pubT[0].pValue = &pcls;
    pubT[0].ulValueLen = sizeof(pcls);
    pubT[1].type = CKA_KEY_TYPE;
    pubT[1].pValue = &kkt;
    pubT[1].ulValueLen = sizeof(kkt);
    pubT[2].type = CKA_PARAMETER_SET;
    pubT[2].pValue = (CK_VOID_PTR)&ckps[i];
    pubT[2].ulValueLen = sizeof(ckps[i]);
    pubT[3].type = CKA_TOKEN;
    pubT[3].pValue = &bFalse;
    pubT[3].ulValueLen = sizeof(bFalse);
    pubT[4].type = CKA_ENCAPSULATE;
    pubT[4].pValue = &bTrue;
    pubT[4].ulValueLen = sizeof(bTrue);
    pubT[5].type = CKA_EXTRACTABLE;
    pubT[5].pValue = &bTrue;
    pubT[5].ulValueLen = sizeof(bTrue);
    privT[0].type = CKA_CLASS;
    privT[0].pValue = &scls;
    privT[0].ulValueLen = sizeof(scls);
    privT[1].type = CKA_KEY_TYPE;
    privT[1].pValue = &kkt;
    privT[1].ulValueLen = sizeof(kkt);
    privT[2].type = CKA_TOKEN;
    privT[2].pValue = &bFalse;
    privT[2].ulValueLen = sizeof(bFalse);
    privT[3].type = CKA_DECAPSULATE;
    privT[3].pValue = &bTrue;
    privT[3].ulValueLen = sizeof(bTrue);
    privT[4].type = CKA_EXTRACTABLE;
    privT[4].pValue = &bTrue;
    privT[4].ulValueLen = sizeof(bTrue);
    privT[5].type = CKA_SENSITIVE;
    privT[5].pValue = &bFalse;
    privT[5].ulValueLen = sizeof(bFalse);
    rv = pGenPair(sess, &kgm, pubT, 6, privT, 6, &pubs[i], &privs[i]);
    CHECKC(rv == CKR_OK && pubs[i] != 0 && privs[i] != 0,
           "%s: ML-KEM set %d pair mints", tag, i);
  }

  /* Unknown keygen set refuses. */
  {
    CK_ULONG badSet = 7;
    CK_ATTRIBUTE badT[3];
    badT[0].type = CKA_CLASS;
    badT[0].pValue = &pcls;
    badT[0].ulValueLen = sizeof(pcls);
    badT[1].type = CKA_KEY_TYPE;
    badT[1].pValue = &kkt;
    badT[1].ulValueLen = sizeof(kkt);
    badT[2].type = CKA_PARAMETER_SET;
    badT[2].pValue = &badSet;
    badT[2].ulValueLen = sizeof(badSet);
    rv = pGenPair(sess, &kgm, badT, 3, privT, 6, &tmp, &tmp);
    CHECKC(rv == CKR_PARAMETER_SET_NOT_SUPPORTED,
           "%s: unknown keygen set is not supported", tag);
  }

  /* Query/short/sufficient per set (768 exercised fully below). */
  for (i = 0; i < 3; i++) {
    ctLen = 0;
    secret = 0;
    rv = pEncaps(sess, &kem, pubs[i], secT, 6, NULL_PTR, &ctLen, &secret);
    CHECKC(rv == CKR_OK && ctLen == ctLens[i] && secret == 0,
           "%s: set %d queries %lu bytes, no key", tag, i,
           (unsigned long)ctLens[i]);
    ctLen = 100;
    secret = 0;
    rv = pEncaps(sess, &kem, pubs[i], secT, 6, ct, &ctLen, &secret);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && ctLen == ctLens[i] && secret == 0,
           "%s: set %d short reports %lu bytes, no key", tag, i,
           (unsigned long)ctLens[i]);
  }

  /* Full 768 round-trip: encapsulate, read the secret, decapsulate,
   * read it back, compare. */
  ctLen = sizeof(ct);
  secret = 0;
  rv = pEncaps(sess, &kem, pubs[1], secT, 6, ct, &ctLen, &secret);
  CHECKC(rv == CKR_OK && ctLen == 1088 && secret != 0,
         "%s: 768 encapsulates 1088 bytes plus a secret", tag);
  getT[0].type = CKA_VALUE;
  getT[0].pValue = ss1;
  getT[0].ulValueLen = sizeof(ss1);
  rv = pGetAttr(sess, secret, getT, 1);
  CHECKC(rv == CKR_OK && getT[0].ulValueLen == 32,
         "%s: encaps secret reads 32 bytes", tag);
  recovered = 0;
  rv = pDecaps(sess, &kem, privs[1], secT, 6, ct, ctLen, &recovered);
  CHECKC(rv == CKR_OK && recovered != 0, "%s: 768 decapsulates", tag);
  getT[0].type = CKA_VALUE;
  getT[0].pValue = ss2;
  getT[0].ulValueLen = sizeof(ss2);
  rv = pGetAttr(sess, recovered, getT, 1);
  CHECKC(rv == CKR_OK && getT[0].ulValueLen == 32 &&
             memcmp(ss1, ss2, 32) == 0,
         "%s: decaps recovers the same secret", tag);

  /* KEM outputs carry creation history: explicit flags win, history
   * and origin read false/unavailable on both paths. */
  expect_kem_bool(tag, pGetAttr, sess, secret, CKA_SENSITIVE, CK_FALSE,
                  "encaps SENSITIVE");
  expect_kem_bool(tag, pGetAttr, sess, secret, CKA_EXTRACTABLE, CK_TRUE,
                  "encaps EXTRACTABLE");
  expect_kem_bool(tag, pGetAttr, sess, secret, CKA_ALWAYS_SENSITIVE, CK_FALSE,
                  "encaps ALWAYS_SENSITIVE");
  expect_kem_bool(tag, pGetAttr, sess, secret, CKA_NEVER_EXTRACTABLE, CK_FALSE,
                  "encaps NEVER_EXTRACTABLE");
  expect_kem_bool(tag, pGetAttr, sess, secret, CKA_LOCAL, CK_FALSE,
                  "encaps LOCAL");
  expect_kem_ulong(tag, pGetAttr, sess, secret, CKA_KEY_GEN_MECHANISM,
                   CK_UNAVAILABLE_INFORMATION, "encaps KEY_GEN_MECHANISM");
  expect_kem_bool(tag, pGetAttr, sess, recovered, CKA_SENSITIVE, CK_FALSE,
                  "decaps SENSITIVE");
  expect_kem_bool(tag, pGetAttr, sess, recovered, CKA_EXTRACTABLE, CK_TRUE,
                  "decaps EXTRACTABLE");
  expect_kem_bool(tag, pGetAttr, sess, recovered, CKA_ALWAYS_SENSITIVE,
                  CK_FALSE, "decaps ALWAYS_SENSITIVE");
  expect_kem_bool(tag, pGetAttr, sess, recovered, CKA_NEVER_EXTRACTABLE,
                  CK_FALSE, "decaps NEVER_EXTRACTABLE");
  expect_kem_bool(tag, pGetAttr, sess, recovered, CKA_LOCAL, CK_FALSE,
                  "decaps LOCAL");
  expect_kem_ulong(tag, pGetAttr, sess, recovered, CKA_KEY_GEN_MECHANISM,
                   CK_UNAVAILABLE_INFORMATION, "decaps KEY_GEN_MECHANISM");

  /* Minimal secret templates mint defaulted protection plus false history. */
  {
    CK_ATTRIBUTE minT[4];
    CK_OBJECT_HANDLE minEnc = 0, minDec = 0;
    CK_ULONG minCtLen = sizeof(ct);
    minT[0].type = CKA_CLASS;
    minT[0].pValue = &ckcls;
    minT[0].ulValueLen = sizeof(ckcls);
    minT[1].type = CKA_KEY_TYPE;
    minT[1].pValue = &gkt;
    minT[1].ulValueLen = sizeof(gkt);
    minT[2].type = CKA_VALUE_LEN;
    minT[2].pValue = &vlen32;
    minT[2].ulValueLen = sizeof(vlen32);
    minT[3].type = CKA_TOKEN;
    minT[3].pValue = &bFalse;
    minT[3].ulValueLen = sizeof(bFalse);
    rv = pEncaps(sess, &kem, pubs[1], minT, 4, ct, &minCtLen, &minEnc);
    CHECKC(rv == CKR_OK && minEnc != 0, "%s: minimal encaps mints", tag);
    if (rv == CKR_OK && minEnc != 0) {
      expect_kem_bool(tag, pGetAttr, sess, minEnc, CKA_SENSITIVE, CK_FALSE,
                      "minimal encaps SENSITIVE");
      expect_kem_bool(tag, pGetAttr, sess, minEnc, CKA_EXTRACTABLE, CK_TRUE,
                      "minimal encaps EXTRACTABLE");
      expect_kem_bool(tag, pGetAttr, sess, minEnc, CKA_ALWAYS_SENSITIVE,
                      CK_FALSE, "minimal encaps ALWAYS_SENSITIVE");
      expect_kem_bool(tag, pGetAttr, sess, minEnc, CKA_NEVER_EXTRACTABLE,
                      CK_FALSE, "minimal encaps NEVER_EXTRACTABLE");
      expect_kem_bool(tag, pGetAttr, sess, minEnc, CKA_LOCAL, CK_FALSE,
                      "minimal encaps LOCAL");
      expect_kem_ulong(tag, pGetAttr, sess, minEnc, CKA_KEY_GEN_MECHANISM,
                       CK_UNAVAILABLE_INFORMATION,
                       "minimal encaps KEY_GEN_MECHANISM");
    }
    rv = pDecaps(sess, &kem, privs[1], minT, 4, ct, minCtLen, &minDec);
    CHECKC(rv == CKR_OK && minDec != 0, "%s: minimal decaps mints", tag);
    if (rv == CKR_OK && minDec != 0) {
      expect_kem_bool(tag, pGetAttr, sess, minDec, CKA_SENSITIVE, CK_FALSE,
                      "minimal decaps SENSITIVE");
      expect_kem_bool(tag, pGetAttr, sess, minDec, CKA_EXTRACTABLE, CK_TRUE,
                      "minimal decaps EXTRACTABLE");
      expect_kem_bool(tag, pGetAttr, sess, minDec, CKA_ALWAYS_SENSITIVE,
                      CK_FALSE, "minimal decaps ALWAYS_SENSITIVE");
      expect_kem_bool(tag, pGetAttr, sess, minDec, CKA_NEVER_EXTRACTABLE,
                      CK_FALSE, "minimal decaps NEVER_EXTRACTABLE");
      expect_kem_bool(tag, pGetAttr, sess, minDec, CKA_LOCAL, CK_FALSE,
                      "minimal decaps LOCAL");
      expect_kem_ulong(tag, pGetAttr, sess, minDec, CKA_KEY_GEN_MECHANISM,
                       CK_UNAVAILABLE_INFORMATION,
                       "minimal decaps KEY_GEN_MECHANISM");
    }
  }

  /* An explicit CK_FALSE still wins over the CK_TRUE default. */
  {
    CK_OBJECT_HANDLE shut = 0;
    secT[4].pValue = &bFalse;
    rv = pDecaps(sess, &kem, privs[1], secT, 6, ct, ctLen, &shut);
    CHECKC(rv == CKR_OK && shut != 0, "%s: unextractable decaps mints", tag);
    if (rv == CKR_OK && shut != 0) {
      expect_kem_bool(tag, pGetAttr, sess, shut, CKA_EXTRACTABLE, CK_FALSE,
                      "explicit unextractable");
    }
    secT[4].pValue = &bTrue;
  }

  /* Generic-secret output shape serves too. */
  secT[1].pValue = &gkt;
  recovered = 0;
  rv = pDecaps(sess, &kem, privs[1], secT, 6, ct, ctLen, &recovered);
  CHECKC(rv == CKR_OK && recovered != 0,
         "%s: generic-secret decaps serves", tag);
  secT[1].pValue = &akt;

  /* Tampered ciphertext: implicit rejection (OK, different secret). */
  ct[0] ^= 0xFF;
  recovered = 0;
  rv = pDecaps(sess, &kem, privs[1], secT, 6, ct, ctLen, &recovered);
  CHECKC(rv == CKR_OK && recovered != 0,
         "%s: tampered ct decapsulates (implicit rejection)", tag);
  getT[0].type = CKA_VALUE;
  getT[0].pValue = ss2;
  getT[0].ulValueLen = sizeof(ss2);
  rv = pGetAttr(sess, recovered, getT, 1);
  CHECKC(rv == CKR_OK && memcmp(ss1, ss2, 32) != 0,
         "%s: tampered secret differs", tag);
  ct[0] ^= 0xFF;

  /* Off-width ciphertext refuses. */
  rv = pDecaps(sess, &kem, privs[1], secT, 6, ct, 100, &recovered);
  CHECKC(rv == CKR_WRAPPED_KEY_LEN_RANGE, "%s: short ct is LEN_RANGE", tag);

  /* A handle that names no object answers the key handle code. */
  ctLen = sizeof(ct);
  rv = pEncaps(sess, &kem, 0x7fffff, secT, 6, ct, &ctLen, &tmp);
  CHECKC(rv == CKR_KEY_HANDLE_INVALID, "%s: encaps bad handle", tag);
  rv = pDecaps(sess, &kem, 0x7fffff, secT, 6, ct, 1088, &tmp);
  CHECKC(rv == CKR_UNWRAPPING_KEY_HANDLE_INVALID, "%s: decaps bad handle", tag);

  /* Non-empty mechanism params refuse on both entries. */
  {
    CK_BYTE junk[4] = {1, 2, 3, 4};
    CK_MECHANISM pm = kem;
    pm.pParameter = junk;
    pm.ulParameterLen = sizeof(junk);
    ctLen = sizeof(ct);
    rv = pEncaps(sess, &pm, pubs[1], secT, 6, ct, &ctLen, &tmp);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "%s: encaps params refused", tag);
    rv = pDecaps(sess, &pm, privs[1], secT, 6, ct, 1088, &tmp);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "%s: decaps params refused", tag);
  }

  /* A non-KEM mechanism refuses on both entries. */
  bad.mechanism = CKM_SHA256;
  bad.pParameter = NULL_PTR;
  bad.ulParameterLen = 0;
  ctLen = sizeof(ct);
  rv = pEncaps(sess, &bad, pubs[1], secT, 6, ct, &ctLen, &tmp);
  CHECKC(rv == CKR_MECHANISM_INVALID, "%s: encaps mech refused", tag);
  rv = pDecaps(sess, &bad, privs[1], secT, 6, ct, 1088, &tmp);
  CHECKC(rv == CKR_MECHANISM_INVALID, "%s: decaps mech refused", tag);

  /* A non-KEM key refuses with the type code. */
  {
    CK_ATTRIBUTE aesT[4];
    aeskg.mechanism = CKM_AES_KEY_GEN;
    aeskg.pParameter = NULL_PTR;
    aeskg.ulParameterLen = 0;
    aesT[0].type = CKA_CLASS;
    aesT[0].pValue = &ckcls;
    aesT[0].ulValueLen = sizeof(ckcls);
    aesT[1].type = CKA_KEY_TYPE;
    aesT[1].pValue = &akt;
    aesT[1].ulValueLen = sizeof(akt);
    aesT[2].type = CKA_VALUE_LEN;
    aesT[2].pValue = &vlen16;
    aesT[2].ulValueLen = sizeof(vlen16);
    aesT[3].type = CKA_TOKEN;
    aesT[3].pValue = &bFalse;
    aesT[3].ulValueLen = sizeof(bFalse);
    /* No usage mark: the type check precedes the usage check. */
    rv = pGenKey(sess, &aeskg, aesT, 4, &aesKey);
    CHECKC(rv == CKR_OK && aesKey != 0, "%s: AES key mints", tag);
    ctLen = sizeof(ct);
    rv = pEncaps(sess, &kem, aesKey, secT, 6, ct, &ctLen, &tmp);
    CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
           "%s: AES key encaps is TYPE_INCONSISTENT", tag);
    rv = pDecaps(sess, &kem, aesKey, secT, 6, ct, 1088, &tmp);
    CHECKC(rv == CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
           "%s: AES key decaps is TYPE_INCONSISTENT", tag);
  }

  /* A key without the usage mark refuses with the usage code. */
  {
    CK_ATTRIBUTE noT[6];
    CK_OBJECT_HANDLE nopub = 0, nopriv = 0;
    memcpy(noT, pubT, sizeof(pubT));
    noT[4].pValue = &bFalse;
    rv = pGenPair(sess, &kgm, noT, 6, privT, 6, &nopub, &nopriv);
    CHECKC(rv == CKR_OK && nopub != 0, "%s: unmarked pair mints", tag);
    ctLen = sizeof(ct);
    rv = pEncaps(sess, &kem, nopub, secT, 6, ct, &ctLen, &tmp);
    CHECKC(rv == CKR_KEY_FUNCTION_NOT_PERMITTED,
           "%s: unmarked encaps is NOT_PERMITTED", tag);
  }

  /* A non-canonical ek (every coefficient 0xFFF) refuses at import
   * with the spec-correct code. */
  {
    CK_OBJECT_HANDLE badPub = 0;
    CK_ATTRIBUTE impT[5];
    CK_ULONG set768 = CKP_ML_KEM_768;
    CK_ULONG ekLen = 1184;
    (void)ekLen;
    memset(badEk, 0xFF, 1184);
    impT[0].type = CKA_CLASS;
    impT[0].pValue = &pcls;
    impT[0].ulValueLen = sizeof(pcls);
    impT[1].type = CKA_KEY_TYPE;
    impT[1].pValue = &kkt;
    impT[1].ulValueLen = sizeof(kkt);
    impT[2].type = CKA_PARAMETER_SET;
    impT[2].pValue = &set768;
    impT[2].ulValueLen = sizeof(set768);
    impT[3].type = CKA_VALUE;
    impT[3].pValue = badEk;
    impT[3].ulValueLen = 1184;
    impT[4].type = CKA_TOKEN;
    impT[4].pValue = &bFalse;
    impT[4].ulValueLen = sizeof(bFalse);
    rv = pCreate(sess, impT, 5, &badPub);
    CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID,
           "%s: non-canonical ek import is VALUE_INVALID", tag);
  }

  /* A short public template (no set) still mints (default 768). */
  {
    CK_OBJECT_HANDLE dpub = 0, dpriv = 0;
    shortPubT[0].type = CKA_CLASS;
    shortPubT[0].pValue = &pcls;
    shortPubT[0].ulValueLen = sizeof(pcls);
    shortPubT[1].type = CKA_KEY_TYPE;
    shortPubT[1].pValue = &kkt;
    shortPubT[1].ulValueLen = sizeof(kkt);
    shortPubT[2].type = CKA_TOKEN;
    shortPubT[2].pValue = &bFalse;
    shortPubT[2].ulValueLen = sizeof(bFalse);
    shortPubT[3].type = CKA_ENCAPSULATE;
    shortPubT[3].pValue = &bTrue;
    shortPubT[3].ulValueLen = sizeof(bTrue);
    shortPubT[4].type = CKA_EXTRACTABLE;
    shortPubT[4].pValue = &bTrue;
    shortPubT[4].ulValueLen = sizeof(bTrue);
    rv = pGenPair(sess, &kgm, shortPubT, 5, privT, 6, &dpub, &dpriv);
    CHECKC(rv == CKR_OK && dpub != 0 && dpriv != 0,
           "%s: pair mints without a set (default 768)", tag);
    ctLen = 0;
    rv = pEncaps(sess, &kem, dpub, secT, 6, NULL_PTR, &ctLen, &tmp);
    CHECKC(rv == CKR_OK && ctLen == 1088,
           "%s: default pair queries 1088 bytes", tag);
  }

  rv = pClose(sess);
  CHECKC(rv == CKR_OK, "%s: session closes", tag);
}

/* Derive one sealed AES-256 key from a KEM secret with HKDF-SHA256. */
static CK_OBJECT_HANDLE hkdf_aes_key(CK_FUNCTION_LIST_3_2_PTR f,
                                     CK_SESSION_HANDLE sess,
                                     CK_OBJECT_HANDLE secret,
                                     const char *side) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_AES;
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_ULONG len = 32;
  CK_BYTE salt[] = "transcript", info[] = "channel key";
  CK_HKDF_PARAMS p;
  CK_MECHANISM m = {CKM_HKDF_DERIVE, &p, sizeof(p)};
  CK_ATTRIBUTE t[] = {{CKA_CLASS, &cls, sizeof(cls)},
                      {CKA_KEY_TYPE, &kt, sizeof(kt)},
                      {CKA_VALUE_LEN, &len, sizeof(len)},
                      {CKA_TOKEN, &no, sizeof(no)},
                      {CKA_SENSITIVE, &yes, sizeof(yes)},
                      {CKA_EXTRACTABLE, &no, sizeof(no)},
                      {CKA_ENCRYPT, &yes, sizeof(yes)},
                      {CKA_DECRYPT, &yes, sizeof(yes)}};
  CK_OBJECT_HANDLE key = 0;
  CK_RV rv;
  memset(&p, 0, sizeof(p));
  p.bExtract = CK_TRUE;
  p.bExpand = CK_TRUE;
  p.prfHashMechanism = CKM_SHA256;
  p.ulSaltType = CKF_HKDF_SALT_DATA;
  p.pSalt = salt;
  p.ulSaltLen = sizeof(salt) - 1;
  p.pInfo = info;
  p.ulInfoLen = sizeof(info) - 1;
  rv = f->C_DeriveKey(sess, &m, secret, t, 8, &key);
  CHECKC(rv == CKR_OK && key != 0, "channel: %s derives its key (rv=0x%lx)",
         side, (unsigned long)rv);
  return key;
}

/* AES-256-GCM one-shot under key; dir 1 encrypts, 0 decrypts. */
static CK_RV gcm_run(CK_FUNCTION_LIST_3_2_PTR f, CK_SESSION_HANDLE sess,
                     CK_OBJECT_HANDLE key, int dir, CK_BYTE *in,
                     CK_ULONG in_len, CK_BYTE *out, CK_ULONG *out_len) {
  CK_BYTE iv[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
  CK_BYTE aad[] = "header";
  CK_GCM_PARAMS p;
  CK_MECHANISM m = {CKM_AES_GCM, &p, sizeof(p)};
  CK_RV rv;
  memset(&p, 0, sizeof(p));
  p.pIv = iv;
  p.ulIvLen = sizeof(iv);
  p.ulIvBits = sizeof(iv) * 8;
  p.pAAD = aad;
  p.ulAADLen = sizeof(aad) - 1;
  p.ulTagBits = 128;
  rv = dir ? f->C_EncryptInit(sess, &m, key) : f->C_DecryptInit(sess, &m, key);
  if (rv != CKR_OK) return rv;
  return dir ? f->C_Encrypt(sess, in, in_len, out, out_len)
             : f->C_Decrypt(sess, in, in_len, out, out_len);
}

/* The way applications use a KEM: the shared secret never leaves the
 * token, both sides run HKDF on it, and the derived keys talk AES-GCM. */
static void run_channel_scenario(CK_FUNCTION_LIST_3_2_PTR f) {
  CK_SLOT_ID slots[8];
  CK_ULONG nslots = 8, set = CKP_ML_KEM_768, len = 32;
  CK_SESSION_HANDLE sess = 0;
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_MECHANISM gen = {CKM_ML_KEM_KEY_PAIR_GEN, NULL_PTR, 0};
  CK_MECHANISM kem = {CKM_ML_KEM, NULL_PTR, 0};
  CK_ATTRIBUTE pubT[] = {{CKA_TOKEN, &no, sizeof(no)},
                         {CKA_PARAMETER_SET, &set, sizeof(set)},
                         {CKA_ENCAPSULATE, &yes, sizeof(yes)}};
  CK_ATTRIBUTE privT[] = {{CKA_TOKEN, &no, sizeof(no)},
                          {CKA_DECAPSULATE, &yes, sizeof(yes)}};
  CK_ATTRIBUTE secT[] = {{CKA_CLASS, &cls, sizeof(cls)},
                         {CKA_KEY_TYPE, &kt, sizeof(kt)},
                         {CKA_VALUE_LEN, &len, sizeof(len)},
                         {CKA_TOKEN, &no, sizeof(no)},
                         {CKA_SENSITIVE, &yes, sizeof(yes)},
                         {CKA_EXTRACTABLE, &no, sizeof(no)},
                         {CKA_DERIVE, &yes, sizeof(yes)}};
  CK_OBJECT_HANDLE pub = 0, priv = 0, sent = 0, got = 0, forged = 0;
  CK_OBJECT_HANDLE sendKey, recvKey, forgedKey;
  CK_BYTE kemCt[1088], msg[] = "both sides hold the same key";
  CK_BYTE box[sizeof(msg) + 16], back[sizeof(msg) + 16];
  CK_ULONG kemLen = sizeof(kemCt), boxLen = sizeof(box), n = sizeof(back);
  CK_RV rv;

  if (f->C_EncapsulateKey == NULL || f->C_DecapsulateKey == NULL) return;
  rv = f->C_GetSlotList(CK_TRUE, slots, &nslots);
  if (rv == CKR_OK && nslots > 0)
    rv = f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                          NULL_PTR, NULL_PTR, &sess);
  CHECKC(rv == CKR_OK && sess != 0, "channel: session opens");
  if (sess == 0) return;
  rv = f->C_GenerateKeyPair(sess, &gen, pubT, 3, privT, 2, &pub, &priv);
  CHECKC(rv == CKR_OK, "channel: receiver pair mints");
  rv = f->C_EncapsulateKey(sess, &kem, pub, secT, 7, kemCt, &kemLen, &sent);
  CHECKC(rv == CKR_OK && sent != 0, "channel: sender encapsulates");
  rv = f->C_DecapsulateKey(sess, &kem, priv, secT, 7, kemCt, kemLen, &got);
  CHECKC(rv == CKR_OK && got != 0, "channel: receiver decapsulates");
  kemCt[0] ^= 1;
  rv = f->C_DecapsulateKey(sess, &kem, priv, secT, 7, kemCt, kemLen, &forged);
  CHECKC(rv == CKR_OK && forged != 0, "channel: tampered ct decapsulates");
  sendKey = hkdf_aes_key(f, sess, sent, "sender");
  recvKey = hkdf_aes_key(f, sess, got, "receiver");
  forgedKey = hkdf_aes_key(f, sess, forged, "tampered receiver");

  rv = gcm_run(f, sess, sendKey, 1, msg, sizeof(msg), box, &boxLen);
  CHECKC(rv == CKR_OK && boxLen == sizeof(box), "channel: sender encrypts");
  rv = gcm_run(f, sess, recvKey, 0, box, boxLen, back, &n);
  CHECKC(rv == CKR_OK && n == sizeof(msg) && memcmp(back, msg, n) == 0,
         "channel: receiver decrypts the message");
  n = sizeof(back);
  rv = gcm_run(f, sess, forgedKey, 0, box, boxLen, back, &n);
  CHECKC(rv != CKR_OK, "channel: tampered secret does not decrypt");
  rv = gcm_run(f, sess, recvKey, 1, msg, sizeof(msg), box, &boxLen);
  CHECKC(rv == CKR_OK, "channel: receiver answers");
  n = sizeof(back);
  rv = gcm_run(f, sess, sendKey, 0, box, boxLen, back, &n);
  CHECKC(rv == CKR_OK && n == sizeof(msg) && memcmp(back, msg, n) == 0,
         "channel: sender decrypts the answer");
  rv = f->C_CloseSession(sess);
  CHECKC(rv == CKR_OK, "channel: session closes");
}

/* ML-DSA over a mu that the caller computed (number of the 3.3 draft). */
#define MECH_EXTERNAL_MU 0x403cUL

static void run_mu_scenario(CK_FUNCTION_LIST_3_2_PTR f) {
  CK_SESSION_HANDLE sess = 0;
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_ULONG set = CKP_ML_DSA_44;
  CK_MECHANISM gen = {CKM_ML_DSA_KEY_PAIR_GEN, NULL_PTR, 0};
  CK_MECHANISM mum = {MECH_EXTERNAL_MU, NULL_PTR, 0};
  CK_ATTRIBUTE pubT[] = {{CKA_PARAMETER_SET, &set, sizeof(set)},
                         {CKA_TOKEN, &no, sizeof(no)},
                         {CKA_VERIFY, &yes, sizeof(yes)}};
  CK_ATTRIBUTE privT[] = {{CKA_TOKEN, &no, sizeof(no)},
                          {CKA_PRIVATE, &no, sizeof(no)},
                          {CKA_SIGN, &yes, sizeof(yes)}};
  CK_OBJECT_HANDLE pub = 0, priv = 0;
  CK_BYTE mu[64], sig[2420];
  CK_ULONG sigLen = sizeof(sig);
  CK_SIGN_ADDITIONAL_CONTEXT ctx = {CKH_DETERMINISTIC_REQUIRED, NULL_PTR, 0};
  CK_BYTE word[1] = {'c'};
  CK_SLOT_ID slots[8];
  CK_ULONG n = 8;
  CK_RV rv;
  size_t i;

  for (i = 0; i < sizeof(mu); i++) mu[i] = (CK_BYTE)i;
  rv = f->C_GetSlotList(CK_TRUE, slots, &n);
  CHECKC(rv == CKR_OK && n > 0, "mu: a slot");
  rv = f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                        NULL_PTR, NULL_PTR, &sess);
  CHECKC(rv == CKR_OK, "mu: session opens");
  rv = f->C_GenerateKeyPair(sess, &gen, pubT, 3, privT, 3, &pub, &priv);
  CHECKC(rv == CKR_OK, "mu: ML-DSA-44 pair (rv=0x%lx)", (unsigned long)rv);

  CHECKC(f->C_SignInit(sess, &mum, priv) == CKR_OK, "mu: sign init");
  rv = f->C_Sign(sess, mu, sizeof(mu), sig, &sigLen);
  CHECKC(rv == CKR_OK && sigLen == sizeof(sig), "mu: sign (rv=0x%lx)",
         (unsigned long)rv);
  CHECKC(f->C_VerifyInit(sess, &mum, pub) == CKR_OK, "mu: verify init");
  rv = f->C_Verify(sess, mu, sizeof(mu), sig, sigLen);
  CHECKC(rv == CKR_OK, "mu: verifies (rv=0x%lx)", (unsigned long)rv);
  mu[0] ^= 1;
  CHECKC(f->C_VerifyInit(sess, &mum, pub) == CKR_OK, "mu: verify init 2");
  rv = f->C_Verify(sess, mu, sizeof(mu), sig, sigLen);
  CHECKC(rv == CKR_SIGNATURE_INVALID, "mu: another mu (rv=0x%lx)",
         (unsigned long)rv);

  CHECKC(f->C_SignInit(sess, &mum, priv) == CKR_OK, "mu: sign init short");
  sigLen = sizeof(sig);
  rv = f->C_Sign(sess, mu, 63, sig, &sigLen);
  CHECKC(rv == CKR_DATA_LEN_RANGE, "mu: 63 bytes (rv=0x%lx)",
         (unsigned long)rv);

  mum.pParameter = &ctx;
  mum.ulParameterLen = sizeof(ctx);
  CHECKC(f->C_SignInit(sess, &mum, priv) == CKR_OK, "mu: hedge parameter");
  sigLen = sizeof(sig);
  CHECKC(f->C_Sign(sess, mu, sizeof(mu), sig, &sigLen) == CKR_OK,
         "mu: deterministic sign");
  ctx.pContext = word;
  ctx.ulContextLen = sizeof(word);
  rv = f->C_SignInit(sess, &mum, priv);
  CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "mu: a context is refused (rv=0x%lx)",
         (unsigned long)rv);
  CHECKC(f->C_CloseSession(sess) == CKR_OK, "mu: session closes");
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

  run_kem_scenario("3.2", tab32->C_OpenSession, tab32->C_CloseSession,
                   tab32->C_GenerateKeyPair, tab32->C_GenerateKey,
                   tab32->C_CreateObject, tab32->C_GetAttributeValue,
                   tab32->C_EncapsulateKey, tab32->C_DecapsulateKey,
                   tab32->C_GetSlotList);
  run_channel_scenario(tab32);
  run_mu_scenario(tab32);

  rv = tab32->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok");

  unlink(g_cfg_path);
  if (g_failures) {
    printf("FAIL: %d check(s) failed\n", g_failures);
    return 1;
  }
  printf("PASS: kem consumer\n");
  return 0;
}
