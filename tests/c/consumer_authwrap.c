/* tests/c/consumer_authwrap.c -- C_WrapKeyAuthenticated /
 * C_UnwrapKeyAuthenticated with AES-GCM and AES-CCM and the message
 * parameters of PKCS#11 3.2 (5.18.6, 5.18.7, 6.13.3, 6.13.5): the
 * wrapped key is the ciphertext alone, the tag goes through the
 * structure.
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
                             "[storage]\n"
                             "kind = \"memory\"\n"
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

/* Known answers from Python `cryptography` 50 (AESGCM and AESCCM,
 * 16-byte tag): key 00..1f, plaintext 40..4f, IV 00..0b, CCM nonce
 * 00..0a, AAD "authwrap-aad". */
static const CK_BYTE kat_gcm_ct[16] = {
  0x07, 0x43, 0x94, 0x58, 0x81, 0xa0, 0x84, 0x5c,
  0xc5, 0x08, 0xdd, 0xc0, 0xfd, 0xa4, 0x36, 0x22 };
static const CK_BYTE kat_gcm_tag[16] = {
  0xb6, 0x8e, 0x88, 0xec, 0xdd, 0xd4, 0xe3, 0x78,
  0x1c, 0x50, 0x8f, 0x6b, 0xdf, 0xfb, 0x36, 0x32 };
static const CK_BYTE kat_ccm_ct[16] = {
  0x33, 0x81, 0x53, 0x25, 0x1e, 0x05, 0xf5, 0xd3,
  0xf7, 0xbd, 0x5c, 0xfe, 0x54, 0x8a, 0x92, 0x94 };
static const CK_BYTE kat_ccm_tag[16] = {
  0x31, 0xef, 0xb7, 0x9c, 0xf3, 0xb1, 0x0d, 0x0a,
  0xac, 0x2a, 0xbc, 0x3d, 0xd5, 0x65, 0x7b, 0x83 };

static CK_BYTE aad[] = { 'a', 'u', 't', 'h', 'w', 'r', 'a', 'p',
                         '-', 'a', 'a', 'd' };
static CK_BYTE wrongAad[] = { 'w', 'r', 'o', 'n', 'g' };

static CK_OBJECT_CLASS ckcls = CKO_SECRET_KEY;
static CK_KEY_TYPE akt = CKK_AES;
static CK_BBOOL bFalse = CK_FALSE, bTrue = CK_TRUE;

static CK_OBJECT_HANDLE import_aes(CK_FUNCTION_LIST_3_2_PTR f,
                                   CK_SESSION_HANDLE sess, CK_BYTE first,
                                   CK_ULONG len) {
  CK_BYTE value[32];
  CK_ULONG i;
  CK_OBJECT_HANDLE h = 0;
  CK_ATTRIBUTE t[] = {
    { CKA_CLASS, &ckcls, sizeof(ckcls) },
    { CKA_KEY_TYPE, &akt, sizeof(akt) },
    { CKA_VALUE, value, 0 },
    { CKA_WRAP, &bTrue, sizeof(bTrue) },
    { CKA_UNWRAP, &bTrue, sizeof(bTrue) },
    { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
    { CKA_SENSITIVE, &bFalse, sizeof(bFalse) }
  };
  for (i = 0; i < len; i++) value[i] = (CK_BYTE)(first + i);
  t[2].ulValueLen = len;
  if (f->C_CreateObject(sess, t, 7, &h) != CKR_OK) return 0;
  return h;
}

/* Unwrap; returns the CK_RV and, on success, checks the value 40..4f. */
static CK_RV unwrap(CK_FUNCTION_LIST_3_2_PTR f, CK_SESSION_HANDLE sess,
                    CK_MECHANISM_PTR m, CK_OBJECT_HANDLE key,
                    CK_BYTE_PTR blob, CK_ULONG len, CK_BYTE_PTR a,
                    CK_ULONG alen, int withType) {
  CK_ATTRIBUTE t[] = {
    { CKA_CLASS, &ckcls, sizeof(ckcls) },
    { CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
    { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
    { CKA_KEY_TYPE, &akt, sizeof(akt) }
  };
  CK_BYTE back[32];
  CK_ATTRIBUTE get = { CKA_VALUE, back, sizeof(back) };
  CK_OBJECT_HANDLE h = 0;
  CK_ULONG i;
  CK_RV rv = f->C_UnwrapKeyAuthenticated(sess, m, key, blob, len, t,
                                         withType ? 4 : 3, a, alen, &h);
  if (rv != CKR_OK) {
    CHECKC(h == 0, "a refused unwrap makes no object");
    return rv;
  }
  rv = f->C_GetAttributeValue(sess, h, &get, 1);
  CHECKC(rv == CKR_OK && get.ulValueLen == 16, "unwrapped key reads");
  for (i = 0; rv == CKR_OK && i < 16 && back[i] == (CK_BYTE)(0x40 + i); i++) {
  }
  CHECKC(i == 16, "unwrapped key has the wrapped value");
  return rv;
}

/* One mechanism, its structure already set for CKG_NO_GENERATE with
 * `iv` and `tag`: the known answer, the output convention and the
 * refusals that the tag brings. */
static void kat(CK_FUNCTION_LIST_3_2_PTR f, CK_SESSION_HANDLE sess,
                const char *name, CK_MECHANISM_PTR m, CK_BYTE_PTR iv,
                CK_BYTE_PTR tag, const CK_BYTE *ct, const CK_BYTE *mac,
                CK_OBJECT_HANDLE kek, CK_OBJECT_HANDLE other,
                CK_OBJECT_HANDLE target) {
  CK_BYTE out[64];
  CK_ULONG n = 0;
  CK_RV rv;
  memset(tag, 0, 16);
  rv = f->C_WrapKeyAuthenticated(sess, m, kek, target, aad, sizeof(aad),
                                 NULL_PTR, &n);
  CHECKC(rv == CKR_OK && n == 16, "%s: the query answers the key length", name);
  CHECKC(tag[0] == 0 && tag[15] == 0, "%s: the query writes no tag", name);
  n = 15;
  rv = f->C_WrapKeyAuthenticated(sess, m, kek, target, aad, sizeof(aad),
                                 out, &n);
  CHECKC(rv == CKR_BUFFER_TOO_SMALL && n == 16, "%s: short buffer", name);
  n = sizeof(out);
  rv = f->C_WrapKeyAuthenticated(sess, m, kek, target, aad, sizeof(aad),
                                 out, &n);
  CHECKC(rv == CKR_OK && n == 16 && memcmp(out, ct, 16) == 0,
         "%s: wrapped key as other implementations (rv=0x%lx n=%lu)", name,
         (unsigned long)rv, (unsigned long)n);
  CHECKC(memcmp(tag, mac, 16) == 0, "%s: tag in the structure", name);
  CHECKC(unwrap(f, sess, m, kek, out, 16, aad, sizeof(aad), 1) == CKR_OK,
         "%s: round trip", name);
  CHECKC(unwrap(f, sess, m, kek, out, 16, wrongAad, sizeof(wrongAad), 1)
             == CKR_WRAPPED_KEY_INVALID, "%s: other AAD refused", name);
  CHECKC(unwrap(f, sess, m, other, out, 16, aad, sizeof(aad), 1)
             == CKR_WRAPPED_KEY_INVALID, "%s: other key refused", name);
  out[3] ^= 1;
  CHECKC(unwrap(f, sess, m, kek, out, 16, aad, sizeof(aad), 1)
             == CKR_WRAPPED_KEY_INVALID, "%s: changed blob refused", name);
  out[3] ^= 1;
  tag[3] ^= 1;
  CHECKC(unwrap(f, sess, m, kek, out, 16, aad, sizeof(aad), 1)
             == CKR_WRAPPED_KEY_INVALID, "%s: changed tag refused", name);
  tag[3] ^= 1;
  iv[3] ^= 1;
  CHECKC(unwrap(f, sess, m, kek, out, 16, aad, sizeof(aad), 1)
             == CKR_WRAPPED_KEY_INVALID, "%s: other IV refused", name);
  iv[3] ^= 1;
  CHECKC(unwrap(f, sess, m, kek, out, 0, aad, sizeof(aad), 1)
             == CKR_WRAPPED_KEY_LEN_RANGE, "%s: empty blob refused", name);
  CHECKC(unwrap(f, sess, m, kek, out, 16, aad, sizeof(aad), 0)
             == CKR_OK, "%s: a generic secret without a key type", name);
  {
    CK_KEY_TYPE kt = 0;
    CK_OBJECT_CLASS cls = 0;
    CK_ATTRIBUTE t[] = { { CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
                         { CKA_CLASS, &cls, sizeof(cls) } };
    CK_ATTRIBUTE get[] = { { CKA_CLASS, &cls, sizeof(cls) },
                           { CKA_KEY_TYPE, &kt, sizeof(kt) } };
    CK_OBJECT_HANDLE h = 0;
    rv = f->C_UnwrapKeyAuthenticated(sess, m, kek, out, 16, t, 1, aad,
                                     sizeof(aad), &h);
    CHECKC(rv == CKR_OK && f->C_GetAttributeValue(sess, h, get, 2) == CKR_OK
               && cls == CKO_SECRET_KEY && kt == CKK_GENERIC_SECRET,
           "%s: a generic secret without a class (rv=0x%lx)", name,
           (unsigned long)rv);
    cls = CKO_PRIVATE_KEY;
    h = 0;
    rv = f->C_UnwrapKeyAuthenticated(sess, m, kek, out, 16, t, 2, aad,
                                     sizeof(aad), &h);
    CHECKC(rv == CKR_TEMPLATE_INCOMPLETE && h == 0,
           "%s: private key without a key type refused", name);
  }
}

static void run_authwrap_scenario(CK_FUNCTION_LIST_3_2_PTR f) {
  CK_SESSION_HANDLE sess = 0;
  CK_SLOT_ID slots[8];
  CK_ULONG nslots = 8, n;
  CK_OBJECT_HANDLE kek, other, target;
  CK_BYTE iv[12], iv2[12], tag[16], out[64], out2[64];
  CK_GCM_MESSAGE_PARAMS gcm;
  CK_CCM_MESSAGE_PARAMS ccm;
  CK_MECHANISM mg = { CKM_AES_GCM, &gcm, sizeof(gcm) };
  CK_MECHANISM mc = { CKM_AES_CCM, &ccm, sizeof(ccm) };
  CK_MECHANISM bad;
  CK_ULONG i;
  CK_RV rv;

  if (f->C_WrapKeyAuthenticated == NULL || f->C_UnwrapKeyAuthenticated == NULL) {
    CHECKM(g_isProxy, "NULL auth-wrap slots only behind the shim");
    return;
  }
  rv = f->C_GetSlotList(CK_TRUE, slots, &nslots);
  CHECKC(rv == CKR_OK && nslots >= 1, "slots list");
  rv = f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                        NULL_PTR, NULL_PTR, &sess);
  CHECKC(rv == CKR_OK, "session opens");
  if (rv != CKR_OK) return;
  kek = import_aes(f, sess, 0x00, 32);
  other = import_aes(f, sess, 0x01, 32);
  target = import_aes(f, sess, 0x40, 16);
  CHECKC(kek && other && target, "keys import");
  if (!kek || !other || !target) return;

  for (i = 0; i < 12; i++) iv[i] = (CK_BYTE)i;
  gcm.pIv = iv;
  gcm.ulIvLen = 12;
  gcm.ulIvFixedBits = 0;
  gcm.ivGenerator = CKG_NO_GENERATE;
  gcm.pTag = tag;
  gcm.ulTagBits = 128;
  kat(f, sess, "GCM", &mg, iv, tag, kat_gcm_ct, kat_gcm_tag, kek, other,
      target);

  ccm.ulDataLen = 0;
  ccm.pNonce = iv;
  ccm.ulNonceLen = 11;
  ccm.ulNonceFixedBits = 0;
  ccm.nonceGenerator = CKG_NO_GENERATE;
  ccm.pMAC = tag;
  ccm.ulMACLen = 16;
  kat(f, sess, "CCM", &mc, iv, tag, kat_ccm_ct, kat_ccm_tag, kek, other,
      target);

  /* The token makes the IV: it lands in the caller's buffer, only on
   * a real wrap, and differs from call to call. */
  gcm.ivGenerator = CKG_GENERATE;
  memset(iv, 0, sizeof(iv));
  n = 0;
  rv = f->C_WrapKeyAuthenticated(sess, &mg, kek, target, NULL_PTR, 0,
                                 NULL_PTR, &n);
  for (i = 0; i < 12 && iv[i] == 0; i++) {
  }
  CHECKC(rv == CKR_OK && n == 16 && i == 12, "the query writes no IV");
  n = sizeof(out);
  rv = f->C_WrapKeyAuthenticated(sess, &mg, kek, target, NULL_PTR, 0, out, &n);
  CHECKC(rv == CKR_OK && n == 16, "wrap with a made IV (rv=0x%lx)",
         (unsigned long)rv);
  memcpy(iv2, iv, 12);
  CHECKC(unwrap(f, sess, &mg, kek, out, 16, NULL_PTR, 0, 1) == CKR_OK,
         "unwrap with the returned IV and tag");
  n = sizeof(out2);
  rv = f->C_WrapKeyAuthenticated(sess, &mg, kek, target, NULL_PTR, 0, out2, &n);
  CHECKC(rv == CKR_OK && memcmp(iv, iv2, 12) != 0, "a new IV for each wrap");

  /* A counter has nothing to count with outside an operation: from
   * zero each time it would repeat IVs. */
  gcm.ivGenerator = CKG_GENERATE_COUNTER;
  n = sizeof(out);
  rv = f->C_WrapKeyAuthenticated(sess, &mg, kek, target, NULL_PTR, 0, out, &n);
  CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "counter generator refused");
  gcm.ivGenerator = CKG_NO_GENERATE;

  gcm.pTag = NULL_PTR;
  n = sizeof(out);
  rv = f->C_WrapKeyAuthenticated(sess, &mg, kek, target, NULL_PTR, 0, out, &n);
  CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "NULL tag refused");
  gcm.pTag = tag;
  bad = mg;
  bad.ulParameterLen = sizeof(gcm) - 1;
  n = sizeof(out);
  rv = f->C_WrapKeyAuthenticated(sess, &bad, kek, target, NULL_PTR, 0, out, &n);
  CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "wrong structure size refused");
  n = sizeof(out);
  rv = f->C_WrapKeyAuthenticated(sess, NULL_PTR, kek, target, NULL_PTR, 0,
                                 out, &n);
  CHECKC(rv == CKR_ARGUMENTS_BAD, "NULL mechanism refused");
  bad.mechanism = CKM_AES_CBC;
  bad.pParameter = out2;
  bad.ulParameterLen = 16;
  n = sizeof(out);
  rv = f->C_WrapKeyAuthenticated(sess, &bad, kek, target, NULL_PTR, 0, out, &n);
  CHECKC(rv == CKR_MECHANISM_INVALID, "CBC has no authenticated wrap");

  rv = f->C_CloseSession(sess);
  CHECKC(rv == CKR_OK, "session closes");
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

  run_authwrap_scenario(tab32);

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
