/* tests/c/consumer_key_templates.c - templates of new keys that name what
 * the token makes itself.
 *
 * PKCS#11 v3.2 section 4.2, table 13: an attribute with footnote 4 must
 * not be in the template of C_GenerateKey and C_GenerateKeyPair, one with
 * footnote 6 not in that of C_UnwrapKey. A template that names the value
 * of the new key (or a part of it, as CKA_MODULUS) asks for a key that it
 * does not get, so every call that makes a key has to refuse it and to
 * make no object. Parameters that the caller may repeat have to be the
 * ones of the key.
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_key_templates <path-to-libhaskoki.so>
 */
#define _GNU_SOURCE

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HSK_PRELUDE_QUIET_CHECK
#include "prelude.h"

static int g_failures = 0;

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define ATTR(type, v) {type, &(v), sizeof(v)}

static CK_FUNCTION_LIST_3_2_PTR f;
static CK_SESSION_HANDLE s;
static CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
static CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY,
                       privateClass = CKO_PRIVATE_KEY, dataClass = CKO_DATA;
static CK_KEY_TYPE aesType = CKK_AES, ecType = CKK_EC, rsaType = CKK_RSA;
static CK_BYTE junk[256];
static CK_BYTE p256[] = {6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
static CK_BYTE p384[] = {6, 5, 0x2b, 0x81, 4, 0, 0x22};
static CK_BYTE ed25519[] = {6, 3, 0x2b, 0x65, 0x70};
static CK_BYTE x25519[] = {6, 3, 0x2b, 0x65, 0x6e};

static CK_ULONG count_objects(void) {
  CK_OBJECT_HANDLE h[512];
  CK_ULONG n = 0;
  f->C_FindObjectsInit(s, NULL_PTR, 0);
  f->C_FindObjects(s, h, COUNT(h), &n);
  f->C_FindObjectsFinal(s);
  return n;
}

static void expect(CK_RV rv, CK_RV want, CK_ULONG before, const char *what,
                   const char *attr) {
  CK_ULONG now = count_objects();
  CHECK(rv == want, "%s, %s: 0x%lx, want 0x%lx", what, attr,
        (unsigned long)rv, (unsigned long)want);
  CHECK(want == CKR_OK || now == before, "%s, %s: %lu new objects", what,
        attr, (unsigned long)(now - before));
}

static const struct { CK_ATTRIBUTE_TYPE type; CK_ULONG len; const char *name; }
    made[] = {{CKA_VALUE, 32, "CKA_VALUE"},
              {CKA_MODULUS, 256, "CKA_MODULUS"},
              {CKA_PRIVATE_EXPONENT, 256, "CKA_PRIVATE_EXPONENT"},
              {CKA_PRIME_1, 128, "CKA_PRIME_1"},
              {CKA_PRIME_2, 128, "CKA_PRIME_2"},
              {CKA_EXPONENT_1, 128, "CKA_EXPONENT_1"},
              {CKA_EXPONENT_2, 128, "CKA_EXPONENT_2"},
              {CKA_COEFFICIENT, 128, "CKA_COEFFICIENT"},
              {CKA_EC_POINT, 67, "CKA_EC_POINT"},
              {CKA_SEED, 32, "CKA_SEED"}};

/* ---- C_GenerateKeyPair --------------------------------------------- */

static void leg_pairs(void) {
  CK_ULONG bits = 2048, set = 2;
  CK_ATTRIBUTE rsa = ATTR(CKA_MODULUS_BITS, bits),
               ec = {CKA_EC_PARAMS, p256, sizeof(p256)},
               ed = {CKA_EC_PARAMS, ed25519, sizeof(ed25519)},
               mont = {CKA_EC_PARAMS, x25519, sizeof(x25519)},
               pqc = ATTR(CKA_PARAMETER_SET, set);
  const struct { CK_MECHANISM_TYPE m; CK_ATTRIBUTE p; const char *name; }
      gens[] = {{CKM_RSA_PKCS_KEY_PAIR_GEN, rsa, "RSA pair"},
                {CKM_EC_KEY_PAIR_GEN, ec, "EC pair"},
                {CKM_EC_EDWARDS_KEY_PAIR_GEN, ed, "Ed25519 pair"},
                {CKM_EC_MONTGOMERY_KEY_PAIR_GEN, mont, "X25519 pair"},
                {CKM_ML_DSA_KEY_PAIR_GEN, pqc, "ML-DSA pair"},
                {CKM_ML_KEM_KEY_PAIR_GEN, pqc, "ML-KEM pair"},
                {CKM_SLH_DSA_KEY_PAIR_GEN, pqc, "SLH-DSA pair"}};
  for (size_t g = 0; g < COUNT(gens); g++) {
    CK_MECHANISM m = {gens[g].m, NULL_PTR, 0};
    CK_ATTRIBUTE pub[2] = {gens[g].p, {0, junk, 0}}, prv[1];
    for (size_t i = 0; i < COUNT(made); i++) {
      CK_OBJECT_HANDLE a = 0, b = 0;
      CK_ULONG n = count_objects();
      char what[64];
      pub[1].type = prv[0].type = made[i].type;
      pub[1].ulValueLen = prv[0].ulValueLen = made[i].len;
      prv[0].pValue = junk;
      snprintf(what, sizeof(what), "%s, public template", gens[g].name);
      expect(f->C_GenerateKeyPair(s, &m, pub, 2, NULL_PTR, 0, &a, &b),
             CKR_TEMPLATE_INCONSISTENT, n, what, made[i].name);
      n = count_objects();
      snprintf(what, sizeof(what), "%s, private template", gens[g].name);
      expect(f->C_GenerateKeyPair(s, &m, pub, 1, prv, 1, &a, &b),
             CKR_TEMPLATE_INCONSISTENT, n, what, made[i].name);
    }
  }
}

/* ---- one key: generate, derive, unwrap ------------------------------ */

static CK_OBJECT_HANDLE aes_key(CK_BBOOL *extractable) {
  CK_MECHANISM m = {CKM_AES_KEY_GEN, NULL_PTR, 0};
  CK_ULONG len = 32;
  CK_ATTRIBUTE t[] = {ATTR(CKA_VALUE_LEN, len), ATTR(CKA_WRAP, yes),
                      ATTR(CKA_UNWRAP, yes), ATTR(CKA_DERIVE, yes),
                      {CKA_EXTRACTABLE, extractable, sizeof(CK_BBOOL)}};
  CK_OBJECT_HANDLE k = 0;
  CK_RV rv = f->C_GenerateKey(s, &m, t, COUNT(t), &k);
  CHECK(rv == CKR_OK, "AES key 0x%lx", (unsigned long)rv);
  return k;
}

static void leg_single(CK_OBJECT_HANDLE kek) {
  CK_MECHANISM gen = {CKM_AES_KEY_GEN, NULL_PTR, 0},
               wrap = {CKM_AES_KEY_WRAP, NULL_PTR, 0};
  CK_KEY_DERIVATION_STRING_DATA sd = {junk, 32};
  CK_MECHANISM der = {CKM_AES_ECB_ENCRYPT_DATA, &sd, sizeof(sd)};
  CK_ULONG len = 32, blobLen = 64;
  CK_BYTE blob[64];
  CK_RV rv = f->C_WrapKey(s, &wrap, kek, aes_key(&yes), blob, &blobLen);
  CHECK(rv == CKR_OK, "wrap 0x%lx", (unsigned long)rv);
  for (size_t i = 0; i < COUNT(made); i++) {
    CK_OBJECT_HANDLE k = 0;
    CK_ATTRIBUTE t[] = {{made[i].type, junk, made[i].len},
                        ATTR(CKA_CLASS, secretClass),
                        ATTR(CKA_KEY_TYPE, aesType), ATTR(CKA_VALUE_LEN, len)};
    CK_ULONG n = count_objects();
    expect(f->C_GenerateKey(s, &gen, t, 4, &k), CKR_TEMPLATE_INCONSISTENT, n,
           "C_GenerateKey", made[i].name);
    expect(f->C_DeriveKey(s, &der, kek, t, 4, &k), CKR_TEMPLATE_INCONSISTENT,
           n, "C_DeriveKey", made[i].name);
    expect(f->C_UnwrapKey(s, &wrap, kek, blob, blobLen, t, 3, &k),
           CKR_TEMPLATE_INCONSISTENT, n, "C_UnwrapKey", made[i].name);
  }
}

/* ---- domain parameters, data, KEM ------------------------------------ */

static void leg_others(void) {
  CK_ULONG bits = 1024, n, len = 32, set = 2;
  CK_OBJECT_HANDLE k = 0;
  CK_MECHANISM dsa = {CKM_DSA_PARAMETER_GEN, NULL_PTR, 0};
  const struct { CK_ATTRIBUTE_TYPE type; const char *name; } parts[] = {
      {CKA_PRIME, "CKA_PRIME"}, {CKA_SUBPRIME, "CKA_SUBPRIME"},
      {CKA_BASE, "CKA_BASE"}, {CKA_VALUE, "CKA_VALUE"}};
  for (size_t i = 0; i < COUNT(parts); i++) {
    CK_ATTRIBUTE t[] = {ATTR(CKA_PRIME_BITS, bits), {parts[i].type, junk, 128}};
    n = count_objects();
    expect(f->C_GenerateKey(s, &dsa, t, 2, &k), CKR_TEMPLATE_INCONSISTENT, n,
           "DSA parameters", parts[i].name);
  }

  CK_KEY_TYPE genericType = CKK_GENERIC_SECRET;
  CK_ATTRIBUTE base[] = {ATTR(CKA_CLASS, secretClass),
                         ATTR(CKA_KEY_TYPE, genericType), {CKA_VALUE, junk, 32},
                         ATTR(CKA_DERIVE, yes)},
               data[] = {ATTR(CKA_CLASS, dataClass), ATTR(CKA_VALUE_LEN, len),
                         {CKA_VALUE, junk, 32}};
  CK_HKDF_PARAMS hp = {CK_TRUE, CK_TRUE, CKM_SHA256, CKF_HKDF_SALT_NULL,
                       NULL_PTR, 0, 0, NULL_PTR, 0};
  CK_MECHANISM hkdf = {CKM_HKDF_DATA, &hp, sizeof(hp)};
  CK_OBJECT_HANDLE ikm = 0;
  CK_RV rv = f->C_CreateObject(s, base, COUNT(base), &ikm);
  CHECK(rv == CKR_OK, "HKDF base key 0x%lx", (unsigned long)rv);
  n = count_objects();
  expect(f->C_DeriveKey(s, &hkdf, ikm, data, 3, &k), CKR_TEMPLATE_INCONSISTENT,
         n, "data object", "CKA_VALUE");
  expect(f->C_DeriveKey(s, &hkdf, ikm, data, 2, &k), CKR_OK, n, "data object",
         "without CKA_VALUE");

  CK_MECHANISM gen = {CKM_ML_KEM_KEY_PAIR_GEN, NULL_PTR, 0},
               kem = {CKM_ML_KEM, NULL_PTR, 0};
  CK_ATTRIBUTE pub[] = {ATTR(CKA_PARAMETER_SET, set), ATTR(CKA_ENCAPSULATE, yes)},
               prv[] = {ATTR(CKA_DECAPSULATE, yes)};
  CK_OBJECT_HANDLE a = 0, b = 0;
  rv = f->C_GenerateKeyPair(s, &gen, pub, 2, prv, 1, &a, &b);
  CHECK(rv == CKR_OK, "ML-KEM pair 0x%lx", (unsigned long)rv);
  for (size_t i = 0; i < COUNT(made); i++) {
    CK_BYTE ct[1600];
    CK_ULONG ctLen = sizeof(ct);
    CK_ATTRIBUTE t[] = {ATTR(CKA_CLASS, secretClass),
                        ATTR(CKA_KEY_TYPE, aesType), ATTR(CKA_VALUE_LEN, len),
                        {made[i].type, junk, made[i].len}};
    n = count_objects();
    expect(f->C_EncapsulateKey(s, &kem, a, t, 4, ct, &ctLen, &k),
           CKR_TEMPLATE_INCONSISTENT, n, "C_EncapsulateKey", made[i].name);
    ctLen = sizeof(ct);
    CK_OBJECT_HANDLE good = 0;
    rv = f->C_EncapsulateKey(s, &kem, a, t, 3, ct, &ctLen, &good);
    CHECK(rv == CKR_OK, "encapsulate 0x%lx", (unsigned long)rv);
    f->C_DestroyObject(s, good);
    expect(f->C_DecapsulateKey(s, &kem, b, t, 4, ct, ctLen, &k),
           CKR_TEMPLATE_INCONSISTENT, n, "C_DecapsulateKey", made[i].name);
  }
}

/* ---- parameters of an unwrapped private key --------------------------- */

static void unwrap_private(CK_OBJECT_HANDLE kek, CK_OBJECT_HANDLE prv,
                           CK_KEY_TYPE *type, CK_ATTRIBUTE given, CK_RV want,
                           const char *what) {
  CK_MECHANISM wrap = {CKM_AES_KEY_WRAP_PAD, NULL_PTR, 0};
  CK_BYTE blob[2400];
  CK_ULONG blobLen = sizeof(blob), n;
  CK_OBJECT_HANDLE k = 0;
  CK_ATTRIBUTE t[] = {ATTR(CKA_CLASS, privateClass),
                      {CKA_KEY_TYPE, type, sizeof(*type)}, given};
  CK_RV rv = f->C_WrapKey(s, &wrap, kek, prv, blob, &blobLen);
  CHECK(rv == CKR_OK, "%s: wrap 0x%lx", what, (unsigned long)rv);
  n = count_objects();
  expect(f->C_UnwrapKey(s, &wrap, kek, blob, blobLen, t, 3, &k), want, n,
         "C_UnwrapKey", what);
  if (k) f->C_DestroyObject(s, k);
}

static void leg_private(CK_OBJECT_HANDLE kek) {
  CK_MECHANISM ec = {CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0},
               rsa = {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0};
  CK_ULONG bits = 2048;
  CK_BYTE e3[] = {3}, f4[] = {1, 0, 1};
  CK_ATTRIBUTE ecPub[] = {{CKA_EC_PARAMS, p256, sizeof(p256)}},
               rsaPub[] = {ATTR(CKA_MODULUS_BITS, bits)},
               out[] = {ATTR(CKA_EXTRACTABLE, yes)};
  CK_OBJECT_HANDLE pub = 0, ecPrv = 0, rsaPrv = 0;
  CK_RV rv = f->C_GenerateKeyPair(s, &ec, ecPub, 1, out, 1, &pub, &ecPrv);
  CHECK(rv == CKR_OK, "EC pair 0x%lx", (unsigned long)rv);
  rv = f->C_GenerateKeyPair(s, &rsa, rsaPub, 1, out, 1, &pub, &rsaPrv);
  CHECK(rv == CKR_OK, "RSA pair 0x%lx", (unsigned long)rv);
  unwrap_private(kek, ecPrv, &ecType,
                 (CK_ATTRIBUTE){CKA_EC_PARAMS, p256, sizeof(p256)}, CKR_OK,
                 "its own curve");
  unwrap_private(kek, ecPrv, &ecType,
                 (CK_ATTRIBUTE){CKA_EC_PARAMS, p384, sizeof(p384)},
                 CKR_TEMPLATE_INCONSISTENT, "another curve");
  unwrap_private(kek, rsaPrv, &rsaType,
                 (CK_ATTRIBUTE){CKA_PUBLIC_EXPONENT, f4, sizeof(f4)}, CKR_OK,
                 "its own public exponent");
  unwrap_private(kek, rsaPrv, &rsaType,
                 (CK_ATTRIBUTE){CKA_PUBLIC_EXPONENT, e3, sizeof(e3)},
                 CKR_TEMPLATE_INCONSISTENT, "another public exponent");
  for (size_t i = 0; i < COUNT(made); i++) {
    unwrap_private(kek, i % 2 ? rsaPrv : ecPrv, i % 2 ? &rsaType : &ecType,
                   (CK_ATTRIBUTE){made[i].type, junk, made[i].len},
                   CKR_TEMPLATE_INCONSISTENT, made[i].name);
  }
}

int main(int argc, char **argv) {
  CK_SLOT_ID slots[8];
  CK_ULONG n = COUNT(slots);
  CK_VERSION v32 = {3, 2};
  CK_INTERFACE_PTR i = NULL_PTR;
  CK_C_GetInterface get;
  void *h = argc > 1 ? dlopen(argv[1], RTLD_NOW) : NULL;
  if (h == NULL) {
    fprintf(stderr, "usage: consumer_key_templates MODULE: %s\n",
            argc > 1 ? dlerror() : "no module");
    return 2;
  }
  *(void **)(&get) = dlsym(h, "C_GetInterface");
  get((CK_UTF8CHAR_PTR) "PKCS 11", &v32, &i, 0);
  f = (CK_FUNCTION_LIST_3_2_PTR)i->pFunctionList;
  memset(junk, 0x5b, sizeof(junk));
  CHECK(f->C_Initialize(NULL_PTR) == CKR_OK, "C_Initialize");
  f->C_GetSlotList(CK_TRUE, slots, &n);
  CHECK(f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                         NULL_PTR, NULL_PTR, &s) == CKR_OK, "C_OpenSession");
  CHECK(f->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4) == CKR_OK,
        "C_Login");
  CK_OBJECT_HANDLE kek = aes_key(&no);
  leg_pairs();
  leg_single(kek);
  leg_others();
  leg_private(kek);
  CHECK(f->C_Finalize(NULL_PTR) == CKR_OK, "C_Finalize");
  printf("consumer_key_templates: %s\n", g_failures ? "FAIL" : "PASS");
  return g_failures != 0;
}
