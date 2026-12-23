/* tests/c/consumer_v3_additions.c - the PKCS #11 3.x functions that have
 * no 2.40 counterpart, driven through the 3.2 table.
 *
 * C_VerifySignature* (v3.2 sections 5.15.7-5.15.10): the signature comes
 * with Init and the data follows. For RSA, ECDSA, ML-DSA, SLH-DSA and HMAC:
 * one-shot and multi-part, a wrong signature, wrong data, a wrong length.
 * Then the state rules: missing Init, a busy session, the two verify forms
 * do not mix, a NULL mechanism and C_SessionCancel end the operation, the
 * operation state is not saveable.
 *
 * C_LoginUser (section 5.6.9): C_Login with a user name. The token has one
 * SO and one user, named "so" and "user"; no name means either. Another
 * name is a failed login attempt.
 *
 * C_GetSessionValidationFlags (section 5.6.11): the token claims no
 * validation, so the last operation was never a validated one.
 *
 * Standalone C consumer (non-Haskell executable) of the built module; it
 * includes only the pinned vendor headers (enforced by the driver script).
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_v3_additions <path-to-libhaskoki.so>
 */
#define _POSIX_C_SOURCE 200809L

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_failures = 0;
static char g_cfg_path[256];
static CK_FUNCTION_LIST_3_2_PTR F = NULL_PTR;
static CK_SLOT_ID g_slot = 0;
static CK_BBOOL bTrue = CK_TRUE, bFalse = CK_FALSE;

#define CHECK(cond, ...)                                                   \
  do {                                                                     \
    if (!(cond)) g_failures++;                                             \
    printf("%s", (cond) ? "ok: " : "FAIL: ");                              \
    printf(__VA_ARGS__);                                                   \
    printf("\n");                                                          \
  } while (0)

#define EXPECT(call, want, tag, msg)                                       \
  do {                                                                     \
    CK_RV rv_ = (call);                                                    \
    CHECK(rv_ == (CK_RV)(want), "%s: %s (want 0x%lx, got 0x%lx)", tag,     \
          msg, (unsigned long)(want), (unsigned long)rv_);                 \
  } while (0)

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
  int fd;
  snprintf(g_cfg_path, sizeof(g_cfg_path), "/tmp/haskoki-v3-add-XXXXXX");
  fd = mkstemp(g_cfg_path);
  if (fd < 0 || write(fd, body, sizeof(body) - 1) != (ssize_t)sizeof(body) - 1
      || close(fd) != 0 || setenv("HASKOKI_CONFIG", g_cfg_path, 1) != 0) {
    perror("config");
    exit(2);
  }
}

static CK_SESSION_HANDLE open_session(void) {
  CK_SESSION_HANDLE s = 0;
  EXPECT(F->C_OpenSession(g_slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                          NULL_PTR, NULL_PTR, &s), CKR_OK, "session", "opens");
  return s;
}

/* ---------- C_VerifySignature* ---------- */

static CK_BYTE g_msg[32] = "the data follows the signature.";
static CK_BYTE g_sig[60000];
static CK_BYTE g_bad[60001];

static void one_shot(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE k,
                     CK_BYTE *data, CK_BYTE *sig, CK_ULONG n, CK_RV want,
                     const char *tag, const char *what) {
  EXPECT(F->C_VerifySignatureInit(s, m, k, sig, n), CKR_OK, tag, "init");
  EXPECT(F->C_VerifySignature(s, data, sizeof(g_msg)), want, tag, what);
}

static void multi_part(CK_SESSION_HANDLE s, CK_MECHANISM *m,
                       CK_OBJECT_HANDLE k, CK_BYTE *sig, CK_ULONG n,
                       CK_RV want, const char *tag, const char *what) {
  EXPECT(F->C_VerifySignatureInit(s, m, k, sig, n), CKR_OK, tag, "init");
  EXPECT(F->C_VerifySignatureUpdate(s, g_msg, 7), CKR_OK, tag, "update 1");
  EXPECT(F->C_VerifySignatureUpdate(s, g_msg + 7, sizeof(g_msg) - 7), CKR_OK,
         tag, "update 2");
  EXPECT(F->C_VerifySignatureFinal(s), want, tag, what);
  EXPECT(F->C_VerifySignatureFinal(s), CKR_OPERATION_NOT_INITIALIZED, tag,
         "final ended the operation");
}

/* multi: the mechanism takes multi-part data. */
static void family(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE sk,
                   CK_OBJECT_HANDLE vk, int multi, const char *tag) {
  CK_ULONG n = sizeof(g_sig);
  /* As C_Verify: a MAC of a wrong length is just a wrong MAC. */
  CK_RV badLen = m->mechanism == CKM_SHA256_HMAC ? CKR_SIGNATURE_INVALID
                                                 : CKR_SIGNATURE_LEN_RANGE;
  CK_BYTE other[sizeof(g_msg)];

  EXPECT(F->C_SignInit(s, m, sk), CKR_OK, tag, "SignInit");
  EXPECT(F->C_Sign(s, g_msg, sizeof(g_msg), g_sig, &n), CKR_OK, tag, "signs");
  memcpy(other, g_msg, sizeof(other));
  other[3] ^= 1;
  memset(g_bad, 0, sizeof(g_bad));
  memcpy(g_bad, g_sig, n);
  g_bad[n - 1] ^= 1;

  one_shot(s, m, vk, g_msg, g_sig, n, CKR_OK, tag, "one-shot verifies");
  EXPECT(F->C_VerifySignature(s, g_msg, sizeof(g_msg)),
         CKR_OPERATION_NOT_INITIALIZED, tag, "one-shot ended the operation");
  one_shot(s, m, vk, g_msg, g_bad, n, CKR_SIGNATURE_INVALID, tag,
           "wrong signature");
  one_shot(s, m, vk, other, g_sig, n, CKR_SIGNATURE_INVALID, tag,
           "wrong data");
  one_shot(s, m, vk, g_msg, g_sig, n - 1, badLen, tag,
           "short signature");
  one_shot(s, m, vk, g_msg, g_bad, n + 1, badLen, tag,
           "long signature");

  /* The module keeps its own copy of the signature. */
  memcpy(g_bad, g_sig, n);
  EXPECT(F->C_VerifySignatureInit(s, m, vk, g_bad, n), CKR_OK, tag, "init");
  memset(g_bad, 0, n);
  EXPECT(F->C_VerifySignature(s, g_msg, sizeof(g_msg)), CKR_OK, tag,
         "caller buffer reused after init");

  if (multi) {
    memcpy(g_bad, g_sig, n);
    g_bad[0] ^= 1;
    multi_part(s, m, vk, g_sig, n, CKR_OK, tag, "multi-part verifies");
    g_bad[n - 1] ^= 1;
    multi_part(s, m, vk, g_bad, n, CKR_SIGNATURE_INVALID, tag,
               "multi-part wrong signature");
    multi_part(s, m, vk, g_sig, n - 1, badLen, tag,
               "multi-part short signature");
  } else {
    EXPECT(F->C_VerifySignatureInit(s, m, vk, g_sig, n), CKR_OK, tag, "init");
    EXPECT(F->C_VerifySignatureUpdate(s, g_msg, sizeof(g_msg)),
           CKR_MECHANISM_INVALID, tag, "single-part mechanism, no update");
    EXPECT(F->C_VerifySignature(s, g_msg, sizeof(g_msg)),
           CKR_OPERATION_NOT_INITIALIZED, tag, "refused update ended it");
  }
}

static void pair(CK_SESSION_HANDLE s, CK_MECHANISM_TYPE gen,
                 CK_ATTRIBUTE *extra, CK_ULONG nExtra, CK_OBJECT_HANDLE *pub,
                 CK_OBJECT_HANDLE *priv, const char *tag) {
  CK_MECHANISM m = {gen, NULL_PTR, 0};
  CK_ATTRIBUTE pubT[4] = {{CKA_TOKEN, &bFalse, sizeof(bFalse)},
                          {CKA_VERIFY, &bTrue, sizeof(bTrue)}};
  CK_ATTRIBUTE privT[] = {{CKA_TOKEN, &bFalse, sizeof(bFalse)},
                          {CKA_SIGN, &bTrue, sizeof(bTrue)}};
  memcpy(pubT + 2, extra, nExtra * sizeof(*extra));
  *pub = *priv = 0;
  EXPECT(F->C_GenerateKeyPair(s, &m, pubT, 2 + nExtra, privT, 2, pub, priv),
         CKR_OK, tag, "key pair");
}

static CK_OBJECT_HANDLE hmac_key(CK_SESSION_HANDLE s, CK_BBOOL marked,
                                 CK_BBOOL verify) {
  static CK_BYTE value[32] = "0123456789abcdef0123456789abcde";
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
  CK_OBJECT_HANDLE h = 0;
  CK_ATTRIBUTE t[] = {{CKA_CLASS, &cls, sizeof(cls)},
                      {CKA_KEY_TYPE, &kt, sizeof(kt)},
                      {CKA_TOKEN, &bFalse, sizeof(bFalse)},
                      {CKA_PRIVATE, &bTrue, sizeof(bTrue)},
                      {CKA_SIGN, &bTrue, sizeof(bTrue)},
                      {CKA_VERIFY, &verify, sizeof(verify)},
                      {CKA_VALUE, value, sizeof(value)},
                      {CKA_ALWAYS_AUTHENTICATE, &marked, sizeof(marked)}};
  EXPECT(F->C_CreateObject(s, t, marked ? 8 : 7, &h), CKR_OK, "hmac", "key");
  return h;
}

static void families(CK_SESSION_HANDLE s) {
  static CK_BYTE p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48,
                           0xce, 0x3d, 0x03, 0x01, 0x07};
  CK_BYTE e[] = {1, 0, 1};
  CK_ULONG bits = 2048, ml44 = CKP_ML_DSA_44, slh = CKP_SLH_DSA_SHA2_128F;
  CK_ATTRIBUTE rsaT[] = {{CKA_MODULUS_BITS, &bits, sizeof(bits)},
                         {CKA_PUBLIC_EXPONENT, e, sizeof(e)}};
  CK_ATTRIBUTE ecT[] = {{CKA_EC_PARAMS, p256, sizeof(p256)}};
  CK_ATTRIBUTE mlT[] = {{CKA_PARAMETER_SET, &ml44, sizeof(ml44)}};
  CK_ATTRIBUTE slhT[] = {{CKA_PARAMETER_SET, &slh, sizeof(slh)}};
  CK_RSA_PKCS_PSS_PARAMS pss = {CKM_SHA256, CKG_MGF1_SHA256, 32};
  CK_HASH_SIGN_ADDITIONAL_CONTEXT hp = {CKH_HEDGE_PREFERRED, NULL_PTR, 0,
                                        CKM_SHA256};
  CK_OBJECT_HANDLE pub, priv, k;
  CK_MECHANISM m = {0, NULL_PTR, 0};
  CK_MECHANISM pm = {CKM_SHA256_RSA_PKCS_PSS, &pss, sizeof(pss)};
  CK_MECHANISM hm = {CKM_HASH_ML_DSA, &hp, sizeof(hp)};

  pair(s, CKM_RSA_PKCS_KEY_PAIR_GEN, rsaT, 2, &pub, &priv, "rsa");
  m.mechanism = CKM_SHA256_RSA_PKCS;
  family(s, &m, priv, pub, 1, "rsa");
  family(s, &pm, priv, pub, 1, "rsa-pss");

  pair(s, CKM_EC_KEY_PAIR_GEN, ecT, 1, &pub, &priv, "ecdsa");
  m.mechanism = CKM_ECDSA_SHA256;
  family(s, &m, priv, pub, 1, "ecdsa");

  pair(s, CKM_ML_DSA_KEY_PAIR_GEN, mlT, 1, &pub, &priv, "ml-dsa");
  m.mechanism = CKM_ML_DSA;
  family(s, &m, priv, pub, 1, "ml-dsa");
  m.mechanism = CKM_HASH_ML_DSA_SHA256;
  family(s, &m, priv, pub, 1, "ml-dsa-sha256");
  family(s, &hm, priv, pub, 0, "ml-dsa-prehash");

  pair(s, CKM_SLH_DSA_KEY_PAIR_GEN, slhT, 1, &pub, &priv, "slh-dsa");
  m.mechanism = CKM_SLH_DSA;
  family(s, &m, priv, pub, 1, "slh-dsa");
  m.mechanism = CKM_HASH_SLH_DSA_SHA256;
  family(s, &m, priv, pub, 1, "slh-dsa-sha256");
  hm.mechanism = CKM_HASH_SLH_DSA;
  family(s, &hm, priv, pub, 0, "slh-dsa-prehash");

  k = hmac_key(s, CK_FALSE, CK_TRUE);
  m.mechanism = CKM_SHA256_HMAC;
  family(s, &m, k, k, 1, "hmac");
}

static void state_rules(CK_SESSION_HANDLE s) {
  const char *T = "state";
  CK_MECHANISM m = {CKM_SHA256_HMAC, NULL_PTR, 0};
  CK_MECHANISM unknown = {0x7FFFFFFFUL, NULL_PTR, 0};
  CK_OBJECT_HANDLE k = hmac_key(s, CK_FALSE, CK_TRUE);
  CK_OBJECT_HANDLE noVerify = hmac_key(s, CK_FALSE, CK_FALSE);
  CK_ULONG n = sizeof(g_sig), stateLen = 0;

  EXPECT(F->C_SignInit(s, &m, k), CKR_OK, T, "SignInit");
  EXPECT(F->C_Sign(s, g_msg, sizeof(g_msg), g_sig, &n), CKR_OK, T, "signs");

  EXPECT(F->C_VerifySignature(s, g_msg, sizeof(g_msg)),
         CKR_OPERATION_NOT_INITIALIZED, T, "one-shot without init");
  EXPECT(F->C_VerifySignatureUpdate(s, g_msg, sizeof(g_msg)),
         CKR_OPERATION_NOT_INITIALIZED, T, "update without init");
  EXPECT(F->C_VerifySignatureFinal(s), CKR_OPERATION_NOT_INITIALIZED, T,
         "final without init");

  EXPECT(F->C_VerifySignatureInit(s, &m, k, NULL_PTR, n), CKR_ARGUMENTS_BAD,
         T, "NULL signature with a length");
  EXPECT(F->C_VerifySignatureInit(s, &unknown, k, g_sig, n),
         CKR_MECHANISM_INVALID, T, "unknown mechanism");
  EXPECT(F->C_VerifySignatureInit(s, &m, 0xFFFFFF, g_sig, n),
         CKR_KEY_HANDLE_INVALID, T, "unknown key");
  EXPECT(F->C_VerifySignatureInit(s, &m, noVerify, g_sig, n),
         CKR_KEY_FUNCTION_NOT_PERMITTED, T, "key without CKA_VERIFY");
  EXPECT(F->C_VerifySignatureInit(0xFFFFFF, &m, k, g_sig, n),
         CKR_SESSION_HANDLE_INVALID, T, "unknown session");
  EXPECT(F->C_VerifySignatureFinal(s), CKR_OPERATION_NOT_INITIALIZED, T,
         "refused inits start nothing");

  /* One verify operation per session, and the two forms do not mix. */
  EXPECT(F->C_VerifySignatureInit(s, &m, k, g_sig, n), CKR_OK, T, "init");
  EXPECT(F->C_VerifySignatureInit(s, &m, k, g_sig, n), CKR_OPERATION_ACTIVE,
         T, "second init");
  EXPECT(F->C_VerifyInit(s, &m, k), CKR_OPERATION_ACTIVE, T,
         "C_VerifyInit beside it");
  EXPECT(F->C_GetOperationState(s, NULL_PTR, &stateLen), CKR_STATE_UNSAVEABLE,
         T, "state is not saveable");
  EXPECT(F->C_Verify(s, g_msg, sizeof(g_msg), g_sig, n),
         CKR_OPERATION_NOT_INITIALIZED, T, "C_Verify");
  EXPECT(F->C_VerifyUpdate(s, g_msg, sizeof(g_msg)),
         CKR_OPERATION_NOT_INITIALIZED, T, "C_VerifyUpdate");
  EXPECT(F->C_VerifyFinal(s, g_sig, n), CKR_OPERATION_NOT_INITIALIZED, T,
         "C_VerifyFinal");
  EXPECT(F->C_VerifySignature(s, g_msg, sizeof(g_msg)), CKR_OK, T,
         "operation survived the wrong calls");
  EXPECT(F->C_VerifyInit(s, &m, k), CKR_OK, T, "C_VerifyInit");
  EXPECT(F->C_VerifySignature(s, g_msg, sizeof(g_msg)),
         CKR_OPERATION_NOT_INITIALIZED, T, "one-shot on C_VerifyInit");
  EXPECT(F->C_VerifySignatureUpdate(s, g_msg, sizeof(g_msg)),
         CKR_OPERATION_NOT_INITIALIZED, T, "update on C_VerifyInit");
  EXPECT(F->C_VerifySignatureFinal(s), CKR_OPERATION_NOT_INITIALIZED, T,
         "final on C_VerifyInit");
  EXPECT(F->C_Verify(s, g_msg, sizeof(g_msg), g_sig, n), CKR_OK, T,
         "C_Verify still works");

  /* "MUST be called ... without intervening C_VerifySignatureUpdate" */
  EXPECT(F->C_VerifySignatureInit(s, &m, k, g_sig, n), CKR_OK, T, "init");
  EXPECT(F->C_VerifySignatureUpdate(s, g_msg, 5), CKR_OK, T, "update");
  EXPECT(F->C_VerifySignature(s, g_msg + 5, sizeof(g_msg) - 5),
         CKR_OPERATION_NOT_INITIALIZED, T, "one-shot after update");
  EXPECT(F->C_VerifySignatureFinal(s), CKR_OPERATION_NOT_INITIALIZED, T,
         "it ended the operation");

  EXPECT(F->C_VerifySignatureInit(s, &m, k, g_sig, n), CKR_OK, T, "init");
  EXPECT(F->C_VerifySignatureUpdate(s, NULL_PTR, 5), CKR_ARGUMENTS_BAD, T,
         "NULL part with a length");
  EXPECT(F->C_VerifySignatureFinal(s), CKR_OPERATION_NOT_INITIALIZED, T,
         "the error ended the operation");

  EXPECT(F->C_VerifySignatureInit(s, &m, k, g_sig, n), CKR_OK, T, "init");
  EXPECT(F->C_VerifySignatureInit(s, NULL_PTR, 0, NULL_PTR, 0), CKR_OK, T,
         "NULL mechanism ends it");
  EXPECT(F->C_VerifySignatureFinal(s), CKR_OPERATION_NOT_INITIALIZED, T,
         "ended");
  EXPECT(F->C_VerifySignatureInit(s, &m, k, g_sig, n), CKR_OK, T, "init");
  EXPECT(F->C_SessionCancel(s, CKF_VERIFY), CKR_OK, T, "C_SessionCancel");
  EXPECT(F->C_VerifySignatureFinal(s), CKR_OPERATION_NOT_INITIALIZED, T,
         "cancelled");
}

/* C_DecryptVerifyUpdate feeds the recovered data to this form too. */
static void combined(CK_SESSION_HANDLE s) {
  const char *T = "combined";
  CK_BYTE iv[16] = {0}, ct[32], pt[32], value[16] = {7};
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_AES;
  CK_ATTRIBUTE t[] = {{CKA_CLASS, &cls, sizeof(cls)},
                      {CKA_KEY_TYPE, &kt, sizeof(kt)},
                      {CKA_TOKEN, &bFalse, sizeof(bFalse)},
                      {CKA_ENCRYPT, &bTrue, sizeof(bTrue)},
                      {CKA_DECRYPT, &bTrue, sizeof(bTrue)},
                      {CKA_VALUE, value, sizeof(value)}};
  CK_MECHANISM aes = {CKM_AES_CBC, iv, sizeof(iv)};
  CK_MECHANISM mac = {CKM_SHA256_HMAC, NULL_PTR, 0};
  CK_OBJECT_HANDLE k = hmac_key(s, CK_FALSE, CK_TRUE), a = 0;
  CK_ULONG n = sizeof(g_sig), cl = sizeof(ct), pl = sizeof(pt);

  EXPECT(F->C_CreateObject(s, t, 6, &a), CKR_OK, T, "AES key");
  EXPECT(F->C_SignInit(s, &mac, k), CKR_OK, T, "SignInit");
  EXPECT(F->C_Sign(s, g_msg, sizeof(g_msg), g_sig, &n), CKR_OK, T, "signs");
  EXPECT(F->C_EncryptInit(s, &aes, a), CKR_OK, T, "EncryptInit");
  EXPECT(F->C_Encrypt(s, g_msg, sizeof(g_msg), ct, &cl), CKR_OK, T, "encrypts");
  EXPECT(F->C_DecryptInit(s, &aes, a), CKR_OK, T, "DecryptInit");
  EXPECT(F->C_VerifySignatureInit(s, &mac, k, g_sig, n), CKR_OK, T, "init");
  EXPECT(F->C_DecryptVerifyUpdate(s, ct, cl, pt, &pl), CKR_OK, T, "update");
  CHECK(pl == sizeof(g_msg) && memcmp(pt, g_msg, pl) == 0, "%s: plaintext", T);
  pl = sizeof(pt);
  EXPECT(F->C_DecryptFinal(s, pt, &pl), CKR_OK, T, "DecryptFinal");
  EXPECT(F->C_VerifySignatureFinal(s), CKR_OK, T, "verifies");
}

/* ---------- C_LoginUser ---------- */

static CK_RV login_user(CK_SESSION_HANDLE s, CK_USER_TYPE type,
                        const char *pin, const char *name) {
  return F->C_LoginUser(s, type, (CK_UTF8CHAR_PTR)pin, strlen(pin),
                        (CK_UTF8CHAR_PTR)name, name ? strlen(name) : 0);
}

static CK_FLAGS pin_flags(void) {
  CK_TOKEN_INFO ti;
  memset(&ti, 0, sizeof(ti));
  EXPECT(F->C_GetTokenInfo(g_slot, &ti), CKR_OK, "login", "token info");
  return ti.flags & (CKF_USER_PIN_COUNT_LOW | CKF_SO_PIN_COUNT_LOW);
}

static void logins(CK_SESSION_HANDLE s) {
  const char *T = "login";
  CK_MECHANISM m = {CKM_SHA256_HMAC, NULL_PTR, 0};
  CK_OBJECT_HANDLE k;
  CK_ULONG n = sizeof(g_sig);

  EXPECT(login_user(0xFFFFFF, CKU_USER, "1234", "user"),
         CKR_SESSION_HANDLE_INVALID, T, "unknown session");
  EXPECT(login_user(s, 7, "1234", "user"), CKR_USER_TYPE_INVALID, T,
         "unknown user type");
  EXPECT(F->C_LoginUser(s, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4, NULL_PTR, 4),
         CKR_ARGUMENTS_BAD, T, "NULL name with a length");
  EXPECT(F->C_LoginUser(s, CKU_USER, NULL_PTR, 4, (CK_UTF8CHAR_PTR) "user", 4),
         CKR_ARGUMENTS_BAD, T, "NULL PIN with a length");
  CHECK(pin_flags() == 0, "%s: none of these was an attempt", T);

  EXPECT(login_user(s, CKU_USER, "9999", "user"), CKR_PIN_INCORRECT, T,
         "wrong PIN");
  EXPECT(login_user(s, CKU_USER, "1234", "user"), CKR_OK, T, "user");
  CHECK(pin_flags() == 0, "%s: success clears the count", T);
  EXPECT(login_user(s, CKU_USER, "1234", "user"), CKR_USER_ALREADY_LOGGED_IN,
         T, "again");
  EXPECT(login_user(s, CKU_SO, "5678", "so"),
         CKR_USER_ANOTHER_ALREADY_LOGGED_IN, T, "SO beside the user");
  EXPECT(F->C_Logout(s), CKR_OK, T, "C_Logout");

  EXPECT(login_user(s, CKU_USER, "1234", "nobody"), CKR_PIN_INCORRECT, T,
         "unknown name");
  CHECK(pin_flags() == CKF_USER_PIN_COUNT_LOW, "%s: it counts", T);
  EXPECT(login_user(s, CKU_USER, "1234", "so"), CKR_PIN_INCORRECT, T,
         "name of the other role");
  EXPECT(login_user(s, CKU_USER, "1234", NULL), CKR_OK, T, "no name");
  EXPECT(F->C_Logout(s), CKR_OK, T, "C_Logout");
  EXPECT(login_user(s, CKU_SO, "5678", "user"), CKR_PIN_INCORRECT, T,
         "SO with the user's name");
  EXPECT(login_user(s, CKU_SO, "5678", "so"), CKR_OK, T, "SO");
  EXPECT(F->C_Logout(s), CKR_OK, T, "C_Logout");

  /* A context-specific login works like C_Login's. */
  EXPECT(login_user(s, CKU_USER, "1234", "user"), CKR_OK, T, "user");
  k = hmac_key(s, CK_TRUE, CK_TRUE);
  EXPECT(login_user(s, CKU_CONTEXT_SPECIFIC, "1234", "user"),
         CKR_OPERATION_NOT_INITIALIZED, T, "context without an operation");
  EXPECT(F->C_SignInit(s, &m, k), CKR_OK, T, "SignInit");
  EXPECT(login_user(s, CKU_CONTEXT_SPECIFIC, "1234", "so"), CKR_PIN_INCORRECT,
         T, "context with another name");
  EXPECT(login_user(s, CKU_CONTEXT_SPECIFIC, "1234", "user"), CKR_OK, T,
         "context");
  EXPECT(F->C_Sign(s, g_msg, sizeof(g_msg), g_sig, &n), CKR_OK, T,
         "marked key signs");
  /* The verify calls ask for the same login. */
  EXPECT(F->C_VerifySignatureInit(s, &m, k, g_sig, n), CKR_OK, T, "init");
  EXPECT(login_user(s, CKU_CONTEXT_SPECIFIC, "1234", "user"), CKR_OK, T,
         "context");
  EXPECT(F->C_VerifySignature(s, g_msg, sizeof(g_msg)), CKR_OK, T,
         "marked key verifies");
  EXPECT(F->C_VerifySignatureInit(s, &m, k, g_sig, n), CKR_OK, T, "init");
  EXPECT(F->C_VerifySignature(s, g_msg, sizeof(g_msg)),
         CKR_USER_NOT_LOGGED_IN, T, "not without the login");
  EXPECT(F->C_Logout(s), CKR_OK, T, "C_Logout");
}

/* ---------- C_GetSessionValidationFlags ---------- */

static void validation_flags(CK_SESSION_HANDLE s) {
  const char *T = "validation";
  CK_FLAGS flags = ~0UL;
  EXPECT(F->C_GetSessionValidationFlags(s, CKS_LAST_VALIDATION_OK, &flags),
         CKR_OK, T, "last operation");
  CHECK(flags == 0, "%s: no validation claimed", T);
  flags = 5;
  EXPECT(F->C_GetSessionValidationFlags(s, 2, &flags), CKR_FUNCTION_FAILED, T,
         "unknown type");
  EXPECT(F->C_GetSessionValidationFlags(0xFFFFFF, CKS_LAST_VALIDATION_OK,
                                        &flags),
         CKR_SESSION_HANDLE_INVALID, T, "unknown session");
  CHECK(flags == 5, "%s: a refusal writes nothing", T);
  /* pkcs11-proxy-ng answers CKR_ARGUMENTS_BAD itself. */
  if (getenv("HASKOKI_CONSUMER_TOPOLOGY") == NULL) {
    printf("invent: ");
    EXPECT(F->C_GetSessionValidationFlags(s, CKS_LAST_VALIDATION_OK, NULL_PTR),
           CKR_FUNCTION_FAILED, T, "NULL output");
  }
}

int main(int argc, char **argv) {
  CK_C_GetInterface getInterface;
  CK_INTERFACE_PTR iface = NULL_PTR;
  CK_VERSION v32 = {3, 2};
  CK_SLOT_ID slots[8];
  CK_ULONG nslots = 8;
  CK_SESSION_HANDLE s;
  void *dl;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  write_config();
  dl = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  getInterface = dl ? (CK_C_GetInterface)dlsym(dl, "C_GetInterface") : NULL;
  if (getInterface == NULL ||
      getInterface((CK_UTF8CHAR_PTR) "PKCS 11", &v32, &iface, 0) != CKR_OK) {
    printf("FAIL: no 3.2 interface\n");
    return 1;
  }
  F = (CK_FUNCTION_LIST_3_2_PTR)iface->pFunctionList;

  EXPECT(F->C_VerifySignatureFinal(1), CKR_CRYPTOKI_NOT_INITIALIZED, "init",
         "C_VerifySignatureFinal before C_Initialize");
  EXPECT(F->C_Initialize(NULL_PTR), CKR_OK, "init", "C_Initialize");
  EXPECT(F->C_GetSlotList(CK_TRUE, slots, &nslots), CKR_OK, "init", "slots");
  g_slot = slots[0];
  s = open_session();
  validation_flags(s);
  logins(s);
  EXPECT(F->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4), CKR_OK, "init",
         "C_Login");
  families(s);
  state_rules(s);
  combined(s);
  EXPECT(F->C_CloseSession(s), CKR_OK, "end", "C_CloseSession");

  EXPECT(F->C_Finalize(NULL_PTR), CKR_OK, "end", "C_Finalize");
  dlclose(dl);
  unlink(g_cfg_path);
  if (g_failures != 0) {
    printf("FAILURES: %d\n", g_failures);
    return 1;
  }
  printf("PASS: consumer_v3_additions\n");
  return 0;
}
