/* tests/c/consumer_rsa_pkcs_cipher.c - raw RSA PKCS#1 v1.5
 * single-part cipher end to end.
 *
 * CKM_RSA_PKCS serves single-part encrypt/decrypt only: inits admit
 * the unpadded shape, one-shots round-trip modulus-wide blobs with
 * the k-11 input bound, padding failures surface
 * CKR_ENCRYPTED_DATA_INVALID, and every multipart entry (updates,
 * finals) refuses CKR_MECHANISM_INVALID and terminates the slot.
 * The raw row keeps its signature legs (block-type-1 regression).
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and drives it through the pinned 3.2 headers.
 * This TU deliberately includes ONLY the pinned vendor headers; it never
 * consumes provider-generated artifacts (enforced by the driver script's
 * independence guard).
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_rsa_pkcs_cipher <path-to-libhaskoki.so>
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
  char tmpl[] = "/tmp/haskoki-pkcs-cipher-XXXXXX";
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

int main(int argc, char **argv) {
  CK_RV rv;
  CK_C_GetFunctionList getList = NULL;
  void *dl = NULL;
  CK_SLOT_ID slots[8];
  CK_ULONG nslots = 8;
  CK_SESSION_HANDLE sess = 0;
  CK_OBJECT_HANDLE pub = 0, priv = 0;
  CK_MECHANISM gen, m;
  CK_KEY_TYPE rkt = CKK_RSA;
  CK_ULONG bits2048 = 2048;
  CK_MECHANISM_INFO mi;
  static CK_BYTE msg[] = "c-surface-v15-secret";
  static CK_BYTE ct[512], pt[512], bad[512], over[512];
  CK_ULONG ctLen, ptLen, badLen, i;
  CK_ATTRIBUTE pubT[] = {
    { CKA_CLASS, &pubcls, sizeof(pubcls) },
    { CKA_KEY_TYPE, &rkt, sizeof(rkt) },
    { CKA_MODULUS_BITS, &bits2048, sizeof(bits2048) },
    { CKA_TOKEN, &bFalse, sizeof(bFalse) },
    { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
    { CKA_VERIFY, &bTrue, sizeof(bTrue) }
  };
  CK_ATTRIBUTE privT[] = {
    { CKA_CLASS, &privcls, sizeof(privcls) },
    { CKA_KEY_TYPE, &rkt, sizeof(rkt) },
    { CKA_TOKEN, &bFalse, sizeof(bFalse) },
    { CKA_DECRYPT, &bTrue, sizeof(bTrue) },
    { CKA_SIGN, &bTrue, sizeof(bTrue) }
  };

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

  /* The raw row advertises the full served set, encrypt/decrypt
   * included. */
  rv = f->C_GetMechanismInfo(slots[0], CKM_RSA_PKCS, &mi);
  CHECK(rv == CKR_OK && mi.ulMinKeySize == 512 && mi.ulMaxKeySize == 4096 &&
            mi.flags == (CKF_SIGN | CKF_VERIFY | CKF_ENCRYPT | CKF_DECRYPT |
                         CKF_WRAP | CKF_UNWRAP | CKF_MESSAGE_SIGN |
                         CKF_MESSAGE_VERIFY | CKF_MESSAGE_ENCRYPT |
                         CKF_MESSAGE_DECRYPT | CKF_SIGN_RECOVER |
                         CKF_VERIFY_RECOVER),
        "RSA_PKCS info: 512..4096, sign/verify/encrypt/decrypt/wrap/message/recover (rv=0x%lx flags=0x%lx)",
        (unsigned long)rv, (unsigned long)mi.flags);

  gen.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;
  gen.pParameter = NULL_PTR;
  gen.ulParameterLen = 0;
  rv = f->C_GenerateKeyPair(sess, &gen, pubT, 6, privT, 5, &pub, &priv);
  CHECK(rv == CKR_OK && pub != 0 && priv != 0, "RSA-2048 pair mints (rv=0x%lx)",
        (unsigned long)rv);
  if (rv != CKR_OK || pub == 0 || priv == 0) {
    return 1;
  }
  m.mechanism = CKM_RSA_PKCS;
  m.pParameter = NULL_PTR;
  m.ulParameterLen = 0;

  /* One-shot round-trip: decrypt(encrypt(x)) == x, modulus-wide. */
  rv = f->C_EncryptInit(sess, &m, pub);
  CHECK(rv == CKR_OK, "EncryptInit ok (rv=0x%lx)", (unsigned long)rv);
  ctLen = sizeof(ct);
  rv = f->C_Encrypt(sess, msg, sizeof(msg) - 1, ct, &ctLen);
  CHECK(rv == CKR_OK && ctLen == 256, "Encrypt seals 256 (rv=0x%lx len=%lu)",
        (unsigned long)rv, (unsigned long)ctLen);
  rv = f->C_DecryptInit(sess, &m, priv);
  CHECK(rv == CKR_OK, "DecryptInit ok (rv=0x%lx)", (unsigned long)rv);
  ptLen = sizeof(pt);
  rv = f->C_Decrypt(sess, ct, ctLen, pt, &ptLen);
  CHECK(rv == CKR_OK && ptLen == sizeof(msg) - 1 &&
            memcmp(pt, msg, ptLen) == 0,
        "Decrypt recovers (rv=0x%lx len=%lu)", (unsigned long)rv,
        (unsigned long)ptLen);

  /* Key-role validation on the P-04 route: RSA PKCS encryption
   * takes a public key, decryption a private key. The private
   * half carries defaulted-true CKA_ENCRYPT (generation-time
   * default), yet encrypt init still refuses at init. */
  rv = f->C_EncryptInit(sess, &m, priv);
  CHECK(rv == CKR_KEY_TYPE_INCONSISTENT,
        "private-key encrypt init refuses (rv=0x%lx)", (unsigned long)rv);
  rv = f->C_DecryptInit(sess, &m, pub);
  CHECK(rv == CKR_KEY_TYPE_INCONSISTENT,
        "public-key decrypt init refuses (rv=0x%lx)", (unsigned long)rv);

  /* Multipart updates refuse and terminate the slot. */
  rv = f->C_EncryptInit(sess, &m, pub);
  CHECK(rv == CKR_OK, "EncryptInit ok (rv=0x%lx)", (unsigned long)rv);
  badLen = sizeof(bad);
  rv = f->C_EncryptUpdate(sess, msg, sizeof(msg) - 1, bad, &badLen);
  CHECK(rv == CKR_MECHANISM_INVALID, "EncryptUpdate refuses (rv=0x%lx)",
        (unsigned long)rv);
  ctLen = sizeof(ct);
  rv = f->C_Encrypt(sess, msg, sizeof(msg) - 1, ct, &ctLen);
  CHECK(rv == CKR_OPERATION_NOT_INITIALIZED,
        "refused update terminates (rv=0x%lx)", (unsigned long)rv);

  /* Multipart finals refuse likewise. */
  rv = f->C_EncryptInit(sess, &m, pub);
  CHECK(rv == CKR_OK, "EncryptInit ok (rv=0x%lx)", (unsigned long)rv);
  badLen = sizeof(bad);
  rv = f->C_EncryptFinal(sess, bad, &badLen);
  CHECK(rv == CKR_MECHANISM_INVALID, "EncryptFinal refuses (rv=0x%lx)",
        (unsigned long)rv);
  rv = f->C_DecryptInit(sess, &m, priv);
  CHECK(rv == CKR_OK, "DecryptInit ok (rv=0x%lx)", (unsigned long)rv);
  badLen = sizeof(bad);
  rv = f->C_DecryptUpdate(sess, ct, ctLen, bad, &badLen);
  CHECK(rv == CKR_MECHANISM_INVALID, "DecryptUpdate refuses (rv=0x%lx)",
        (unsigned long)rv);
  rv = f->C_DecryptInit(sess, &m, priv);
  CHECK(rv == CKR_OK, "DecryptInit ok (rv=0x%lx)", (unsigned long)rv);
  badLen = sizeof(bad);
  rv = f->C_DecryptFinal(sess, bad, &badLen);
  CHECK(rv == CKR_MECHANISM_INVALID, "DecryptFinal refuses (rv=0x%lx)",
        (unsigned long)rv);

  /* A final after a one-shot size query refuses and terminates the
   * operation (single-part-only row; like every erroring final):
   * the one-shot recall then finds nothing active, and a fresh
   * init and one-shot encrypt works. */
  rv = f->C_EncryptInit(sess, &m, pub);
  CHECK(rv == CKR_OK, "EncryptInit ok (rv=0x%lx)", (unsigned long)rv);
  ctLen = 0;
  rv = f->C_Encrypt(sess, msg, sizeof(msg) - 1, NULL_PTR, &ctLen);
  CHECK(rv == CKR_OK && ctLen == 256, "encrypt size query reports 256 (rv=0x%lx len=%lu)",
        (unsigned long)rv, (unsigned long)ctLen);
  badLen = sizeof(bad);
  rv = f->C_EncryptFinal(sess, bad, &badLen);
  CHECK(rv == CKR_MECHANISM_INVALID, "Final after size query refuses (rv=0x%lx)",
        (unsigned long)rv);
  ctLen = sizeof(ct);
  rv = f->C_Encrypt(sess, msg, sizeof(msg) - 1, ct, &ctLen);
  CHECK(rv == CKR_OPERATION_NOT_INITIALIZED,
        "refused Final terminated the encrypt operation (rv=0x%lx)",
        (unsigned long)rv);
  rv = f->C_EncryptInit(sess, &m, pub);
  CHECK(rv == CKR_OK, "EncryptInit after termination ok (rv=0x%lx)", (unsigned long)rv);
  ctLen = sizeof(ct);
  rv = f->C_Encrypt(sess, msg, sizeof(msg) - 1, ct, &ctLen);
  CHECK(rv == CKR_OK && ctLen == 256, "fresh one-shot encrypt (rv=0x%lx len=%lu)",
        (unsigned long)rv, (unsigned long)ctLen);

  /* Same on the decrypt side after a short buffer: the final
   * refuses and terminates, a fresh one-shot recovers. */
  rv = f->C_DecryptInit(sess, &m, priv);
  CHECK(rv == CKR_OK, "DecryptInit ok (rv=0x%lx)", (unsigned long)rv);
  ptLen = 2;
  rv = f->C_Decrypt(sess, ct, ctLen, pt, &ptLen);
  CHECK(rv == CKR_BUFFER_TOO_SMALL && ptLen == sizeof(msg) - 1,
        "short decrypt buffer stages (rv=0x%lx len=%lu)", (unsigned long)rv,
        (unsigned long)ptLen);
  badLen = sizeof(bad);
  rv = f->C_DecryptFinal(sess, bad, &badLen);
  CHECK(rv == CKR_MECHANISM_INVALID, "DecryptFinal after short buffer refuses (rv=0x%lx)",
        (unsigned long)rv);
  ptLen = sizeof(pt);
  rv = f->C_Decrypt(sess, ct, ctLen, pt, &ptLen);
  CHECK(rv == CKR_OPERATION_NOT_INITIALIZED,
        "refused Final terminated the decrypt operation (rv=0x%lx)",
        (unsigned long)rv);
  rv = f->C_DecryptInit(sess, &m, priv);
  CHECK(rv == CKR_OK, "DecryptInit after termination ok (rv=0x%lx)", (unsigned long)rv);
  ptLen = sizeof(pt);
  rv = f->C_Decrypt(sess, ct, ctLen, pt, &ptLen);
  CHECK(rv == CKR_OK && ptLen == sizeof(msg) - 1 &&
            memcmp(pt, msg, ptLen) == 0,
        "fresh one-shot decrypt recovers (rv=0x%lx len=%lu)",
        (unsigned long)rv, (unsigned long)ptLen);

  /* The k-11 input bound (245 on a 2048-bit key): the 246th byte
   * is DATA_LEN_RANGE. */
  for (i = 0; i < 246; i++) {
    over[i] = (CK_BYTE)(0x41 + (i % 26));
  }
  rv = f->C_EncryptInit(sess, &m, pub);
  CHECK(rv == CKR_OK, "EncryptInit ok (rv=0x%lx)", (unsigned long)rv);
  ctLen = sizeof(ct);
  rv = f->C_Encrypt(sess, over, 246, ct, &ctLen);
  CHECK(rv == CKR_DATA_LEN_RANGE, "overlong encrypt refused (rv=0x%lx)",
        (unsigned long)rv);

  /* Malformed padding is ENCRYPTED_DATA_INVALID: the all-zero
   * block and the range-busting tamper. */
  memset(bad, 0, 256);
  rv = f->C_DecryptInit(sess, &m, priv);
  CHECK(rv == CKR_OK, "DecryptInit ok (rv=0x%lx)", (unsigned long)rv);
  ptLen = sizeof(pt);
  rv = f->C_Decrypt(sess, bad, 256, pt, &ptLen);
  CHECK(rv == CKR_ENCRYPTED_DATA_INVALID, "zero block refused (rv=0x%lx)",
        (unsigned long)rv);
  memcpy(bad, ct, 256);
  bad[0] = 0xFF;
  bad[1] = 0xFF;
  rv = f->C_DecryptInit(sess, &m, priv);
  CHECK(rv == CKR_OK, "DecryptInit ok (rv=0x%lx)", (unsigned long)rv);
  ptLen = sizeof(pt);
  rv = f->C_Decrypt(sess, bad, 256, pt, &ptLen);
  CHECK(rv == CKR_ENCRYPTED_DATA_INVALID, "tampered block refused (rv=0x%lx)",
        (unsigned long)rv);

  /* Explicit usage denial still refuses on a role-correct key:
   * a public key minted with CKA_ENCRYPT=FALSE cannot init
   * encrypt. The role check precedes the usage gate: a private
   * key refuses with the role code even when explicitly
   * encrypt-denied. */
  {
    CK_OBJECT_HANDLE pub2 = 0, priv2 = 0;
    CK_ATTRIBUTE pubT2[] = {
      { CKA_CLASS, &pubcls, sizeof(pubcls) },
      { CKA_KEY_TYPE, &rkt, sizeof(rkt) },
      { CKA_MODULUS_BITS, &bits2048, sizeof(bits2048) },
      { CKA_TOKEN, &bFalse, sizeof(bFalse) },
      { CKA_ENCRYPT, &bFalse, sizeof(bFalse) },
      { CKA_VERIFY, &bTrue, sizeof(bTrue) }
    };
    CK_ATTRIBUTE privT2[] = {
      { CKA_CLASS, &privcls, sizeof(privcls) },
      { CKA_KEY_TYPE, &rkt, sizeof(rkt) },
      { CKA_TOKEN, &bFalse, sizeof(bFalse) },
      { CKA_DECRYPT, &bTrue, sizeof(bTrue) },
      { CKA_SIGN, &bTrue, sizeof(bTrue) },
      { CKA_ENCRYPT, &bFalse, sizeof(bFalse) }
    };
    rv = f->C_GenerateKeyPair(sess, &gen, pubT2, 6, privT2, 6, &pub2, &priv2);
    CHECK(rv == CKR_OK && pub2 != 0 && priv2 != 0,
          "second pair mints (rv=0x%lx)", (unsigned long)rv);
    rv = f->C_EncryptInit(sess, &m, pub2);
    CHECK(rv == CKR_KEY_FUNCTION_NOT_PERMITTED,
          "explicit encrypt-false refuses (rv=0x%lx)", (unsigned long)rv);
    rv = f->C_EncryptInit(sess, &m, priv2);
    CHECK(rv == CKR_KEY_TYPE_INCONSISTENT,
          "role precedes usage (rv=0x%lx)", (unsigned long)rv);
    f->C_DestroyObject(sess, pub2);
    f->C_DestroyObject(sess, priv2);
  }

  /* The raw row keeps its signature legs (block-type-1): sign
   * over the private half verifies over the public half. */
  {
    static CK_BYTE sig[512];
    CK_ULONG sigLen = sizeof(sig);
    rv = f->C_SignInit(sess, &m, priv);
    CHECK(rv == CKR_OK, "SignInit ok (rv=0x%lx)", (unsigned long)rv);
    rv = f->C_Sign(sess, msg, sizeof(msg) - 1, sig, &sigLen);
    CHECK(rv == CKR_OK && sigLen == 256, "Sign seals 256 (rv=0x%lx len=%lu)",
          (unsigned long)rv, (unsigned long)sigLen);
    rv = f->C_VerifyInit(sess, &m, pub);
    CHECK(rv == CKR_OK, "VerifyInit ok (rv=0x%lx)", (unsigned long)rv);
    rv = f->C_Verify(sess, msg, sizeof(msg) - 1, sig, sigLen);
    CHECK(rv == CKR_OK, "raw signature verifies (rv=0x%lx)",
          (unsigned long)rv);
  }

  f->C_DestroyObject(sess, pub);
  f->C_DestroyObject(sess, priv);
  rv = f->C_Logout(sess);
  CHECK(rv == CKR_OK, "Logout ok");
  rv = f->C_CloseSession(sess);
  CHECK(rv == CKR_OK, "CloseSession ok");
  rv = f->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok");
  dlclose(dl);
  unlink(g_cfg_path);

  if (g_failures == 0) {
    printf("PASS: consumer_rsa_pkcs_cipher (raw v1.5 single-part cipher)\n");
    return 0;
  }
  printf("FAILURES: %d\n", g_failures);
  return 1;
}
