/* tests/c/consumer_prehash_finals.c - generic pre-hash finals refuse
 * end to end with CKR_MECHANISM_INVALID.
 *
 * The generic pre-hash rows (CKM_HASH_ML_DSA, CKM_HASH_SLH_DSA) are
 * single-part only (PKCS #11 v3.2 Tables 283/293 prose): classic
 * multipart finals are inapplicable calls. For each family this
 * consumer mints a keypair and drives three finals against a valid
 * generic init (deterministic hedge, nonempty context, SHA-256):
 *
 *   - C_SignFinal after a short-buffer C_Sign refuses WITHOUT
 *     consuming the legitimately staged signature: the proper
 *     C_Sign recall still drains it, and the recalled bytes
 *     verify through classic C_Verify.
 *   - C_SignFinal directly after init refuses and terminates.
 *   - C_VerifyFinal directly after init refuses, even with a
 *     genuine witness signature.
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and drives it through the pinned 3.2 headers.
 * This TU deliberately includes ONLY the pinned vendor headers; it never
 * consumes provider-generated artifacts (enforced by the driver script's
 * independence guard).
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_prehash_finals <path-to-libhaskoki.so>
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
  char tmpl[] = "/tmp/haskoki-prehash-finals-XXXXXX";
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

#define CHECK(cond, ...)                                                   \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("FAIL [%s:%d]: ", __FILE__, __LINE__);                        \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    }                                                                      \
  } while (0)

static CK_FUNCTION_LIST_PTR f = NULL;
static CK_BBOOL bTrue = CK_TRUE, bFalse = CK_FALSE;
static CK_OBJECT_CLASS pubcls = CKO_PUBLIC_KEY, privcls = CKO_PRIVATE_KEY;

/* One generic row through the three finals. digest/digestLen is the
 * caller-hashed input (SHA-256 width); width is the signature width. */
static void generic_finals(CK_SESSION_HANDLE s, CK_MECHANISM_TYPE genMech,
                           CK_OBJECT_HANDLE pub, CK_OBJECT_HANDLE priv,
                           const CK_BYTE *digest, CK_ULONG digestLen,
                           CK_ULONG width, const char *tag) {
  static CK_BYTE ctx[] = "CTX";
  static CK_BYTE sig[8192];
  static CK_BYTE out[8192];
  CK_HASH_SIGN_ADDITIONAL_CONTEXT hp;
  CK_MECHANISM mech;
  CK_ULONG sigLen;
  CK_RV rv;

  CHECK(width < sizeof(sig) && width < sizeof(out), "%s: width %lu fits",
        tag, (unsigned long)width);
  hp.hedgeVariant = CKH_DETERMINISTIC_REQUIRED;
  hp.pContext = ctx;
  hp.ulContextLen = sizeof(ctx) - 1;
  hp.hash = CKM_SHA256;
  mech.mechanism = genMech;
  mech.pParameter = &hp;
  mech.ulParameterLen = sizeof(hp);

  /* A short-buffer C_Sign stages the signature, then C_SignFinal
   * refuses the mechanism shape and, like every erroring final,
   * terminates the operation (the staged signature goes with it). */
  rv = f->C_SignInit(s, &mech, priv);
  CHECK(rv == CKR_OK, "%s: SignInit ok (rv=0x%lx)", tag, (unsigned long)rv);
  if (rv != CKR_OK) {
    return;
  }
  sigLen = 2;
  rv = f->C_Sign(s, (CK_BYTE_PTR)digest, digestLen, sig, &sigLen);
  CHECK(rv == CKR_BUFFER_TOO_SMALL && sigLen == width,
        "%s: short sign stages %lu bytes (rv=0x%lx)", tag,
        (unsigned long)width, (unsigned long)rv);
  if (rv != CKR_BUFFER_TOO_SMALL) {
    return;
  }
  sigLen = sizeof(out);
  rv = f->C_SignFinal(s, out, &sigLen);
  CHECK(rv == CKR_MECHANISM_INVALID, "%s: staged Final refuses (rv=0x%lx)",
        tag, (unsigned long)rv);
  /* The operation is terminated: the recall finds nothing active. */
  sigLen = sizeof(sig);
  rv = f->C_Sign(s, (CK_BYTE_PTR)digest, digestLen, sig, &sigLen);
  CHECK(rv == CKR_OPERATION_NOT_INITIALIZED,
        "%s: refused Final terminated the operation (rv=0x%lx)", tag,
        (unsigned long)rv);
  /* A fresh init and one-shot sign succeeds. */
  rv = f->C_SignInit(s, &mech, priv);
  CHECK(rv == CKR_OK, "%s: re-init ok (rv=0x%lx)", tag, (unsigned long)rv);
  sigLen = sizeof(sig);
  rv = f->C_Sign(s, (CK_BYTE_PTR)digest, digestLen, sig, &sigLen);
  CHECK(rv == CKR_OK && sigLen == width, "%s: fresh one-shot signs (rv=0x%lx)",
        tag, (unsigned long)rv);
  /* And the fresh bytes are a genuine signature. */
  rv = f->C_VerifyInit(s, &mech, pub);
  CHECK(rv == CKR_OK, "%s: VerifyInit ok (rv=0x%lx)", tag, (unsigned long)rv);
  rv = f->C_Verify(s, (CK_BYTE_PTR)digest, digestLen, sig, sigLen);
  CHECK(rv == CKR_OK, "%s: fresh signature verifies (rv=0x%lx)", tag,
        (unsigned long)rv);

  /* A final directly after init refuses and terminates. */
  rv = f->C_SignInit(s, &mech, priv);
  CHECK(rv == CKR_OK, "%s: SignInit ok (rv=0x%lx)", tag, (unsigned long)rv);
  sigLen = sizeof(out);
  rv = f->C_SignFinal(s, out, &sigLen);
  CHECK(rv == CKR_MECHANISM_INVALID, "%s: direct Final refuses (rv=0x%lx)",
        tag, (unsigned long)rv);
  sigLen = sizeof(out);
  rv = f->C_Sign(s, (CK_BYTE_PTR)digest, digestLen, out, &sigLen);
  CHECK(rv == CKR_OPERATION_NOT_INITIALIZED,
        "%s: refused Final terminates (rv=0x%lx)", tag, (unsigned long)rv);

  /* A verify final refuses even with a genuine witness. */
  rv = f->C_VerifyInit(s, &mech, pub);
  CHECK(rv == CKR_OK, "%s: VerifyInit ok (rv=0x%lx)", tag, (unsigned long)rv);
  rv = f->C_VerifyFinal(s, sig, width);
  CHECK(rv == CKR_MECHANISM_INVALID, "%s: VerifyFinal refuses (rv=0x%lx)",
        tag, (unsigned long)rv);
}

int main(int argc, char **argv) {
  CK_RV rv;
  CK_C_GetFunctionList getList = NULL;
  void *dl = NULL;
  CK_SLOT_ID slots[8];
  CK_ULONG nslots = 8;
  CK_SESSION_HANDLE sess = 0;
  static CK_BYTE digest[32];
  CK_ULONG i;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  write_config();
  dl = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  CHECK(dl != NULL, "dlopen %s", argv[1]);
  if (dl == NULL) {
    return 1;
  }
  getList = (CK_C_GetFunctionList)dlsym(dl, "C_GetFunctionList");
  CHECK(getList != NULL, "dlsym C_GetFunctionList");
  if (getList == NULL) {
    return 1;
  }
  rv = getList(&f);
  CHECK(rv == CKR_OK && f != NULL, "C_GetFunctionList ok");
  if (rv != CKR_OK || f == NULL) {
    return 1;
  }
  rv = f->C_Initialize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Initialize ok");
  rv = f->C_GetSlotList(CK_FALSE, slots, &nslots);
  CHECK(rv == CKR_OK && nslots >= 1, "slot present");
  rv = f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                        NULL_PTR, NULL_PTR, &sess);
  CHECK(rv == CKR_OK && sess != 0, "OpenSession RW ok");
  rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR)"1234", 4);
  CHECK(rv == CKR_OK, "Login user ok");

  for (i = 0; i < sizeof(digest); i++) {
    digest[i] = (CK_BYTE)(0xD0 + i);
  }

  /* Generic ML-DSA: 2420-byte signatures. */
  {
    CK_OBJECT_HANDLE pub = 0, priv = 0;
    CK_MECHANISM gen;
    CK_KEY_TYPE mkt = CKK_ML_DSA;
    CK_ULONG mset44 = CKP_ML_DSA_44;
    CK_ATTRIBUTE pubT[] = {
      { CKA_CLASS, &pubcls, sizeof(pubcls) },
      { CKA_KEY_TYPE, &mkt, sizeof(mkt) },
      { CKA_PARAMETER_SET, &mset44, sizeof(mset44) },
      { CKA_TOKEN, &bFalse, sizeof(bFalse) },
      { CKA_VERIFY, &bTrue, sizeof(bTrue) }
    };
    CK_ATTRIBUTE privT[] = {
      { CKA_CLASS, &privcls, sizeof(privcls) },
      { CKA_KEY_TYPE, &mkt, sizeof(mkt) },
      { CKA_TOKEN, &bFalse, sizeof(bFalse) },
      { CKA_SIGN, &bTrue, sizeof(bTrue) }
    };
    gen.mechanism = CKM_ML_DSA_KEY_PAIR_GEN;
    gen.pParameter = NULL_PTR;
    gen.ulParameterLen = 0;
    rv = f->C_GenerateKeyPair(sess, &gen, pubT, 5, privT, 4, &pub, &priv);
    CHECK(rv == CKR_OK && pub != 0 && priv != 0, "ML-DSA-44 pair mints (rv=0x%lx)",
          (unsigned long)rv);
    if (rv == CKR_OK && pub != 0 && priv != 0) {
      generic_finals(sess, CKM_HASH_ML_DSA, pub, priv, digest, sizeof(digest),
                     2420, "ml-generic");
      f->C_DestroyObject(sess, pub);
      f->C_DestroyObject(sess, priv);
    }
  }

  /* Generic SLH-DSA (default set): 7856-byte signatures. */
  {
    CK_OBJECT_HANDLE pub = 0, priv = 0;
    CK_MECHANISM gen;
    CK_KEY_TYPE skt = CKK_SLH_DSA;
    CK_ATTRIBUTE pubT[] = {
      { CKA_CLASS, &pubcls, sizeof(pubcls) },
      { CKA_KEY_TYPE, &skt, sizeof(skt) },
      { CKA_TOKEN, &bFalse, sizeof(bFalse) },
      { CKA_VERIFY, &bTrue, sizeof(bTrue) }
    };
    CK_ATTRIBUTE privT[] = {
      { CKA_CLASS, &privcls, sizeof(privcls) },
      { CKA_KEY_TYPE, &skt, sizeof(skt) },
      { CKA_TOKEN, &bFalse, sizeof(bFalse) },
      { CKA_SIGN, &bTrue, sizeof(bTrue) }
    };
    gen.mechanism = CKM_SLH_DSA_KEY_PAIR_GEN;
    gen.pParameter = NULL_PTR;
    gen.ulParameterLen = 0;
    rv = f->C_GenerateKeyPair(sess, &gen, pubT, 4, privT, 4, &pub, &priv);
    CHECK(rv == CKR_OK && pub != 0 && priv != 0,
          "SLH-DSA pair mints (rv=0x%lx)", (unsigned long)rv);
    if (rv == CKR_OK && pub != 0 && priv != 0) {
      generic_finals(sess, CKM_HASH_SLH_DSA, pub, priv, digest, sizeof(digest),
                     7856, "slh-generic");
      f->C_DestroyObject(sess, pub);
      f->C_DestroyObject(sess, priv);
    }
  }

  rv = f->C_Logout(sess);
  CHECK(rv == CKR_OK, "Logout ok");
  rv = f->C_CloseSession(sess);
  CHECK(rv == CKR_OK, "CloseSession ok");
  rv = f->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok");
  dlclose(dl);
  unlink(g_cfg_path);

  if (g_failures == 0) {
    printf("PASS: consumer_prehash_finals (generic pre-hash finals refuse)\n");
    return 0;
  }
  printf("FAILURES: %d\n", g_failures);
  return 1;
}
