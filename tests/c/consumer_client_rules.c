/* tests/c/consumer_client_rules.c - calls that a normal client makes
 * and the answer that PKCS#11 v3.2 promises for them.
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and drives it through the pinned 3.2 headers.
 * This TU deliberately includes ONLY the pinned vendor headers; it never
 * consumes provider-generated artifacts (enforced by the driver script's
 * independence guard).
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_client_rules <path-to-libhaskoki.so>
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

#define HSK_PRELUDE_QUIET_CHECK
#include "prelude.h"

static int g_failures = 0;

#define CHECK_RV(got, want, tag)                                           \
  do {                                                                     \
    CK_RV rv_ = (got);                                                     \
    CHECK(rv_ == (want), "%s: 0x%lx, want 0x%lx", (tag),                   \
          (unsigned long)rv_, (unsigned long)(want));                      \
  } while (0)

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static CK_FUNCTION_LIST_PTR f = NULL;
static CK_SESSION_HANDLE s;
static CK_BBOOL bTrue = CK_TRUE, bFalse = CK_FALSE;
static CK_OBJECT_CLASS secret = CKO_SECRET_KEY;
static CK_KEY_TYPE generic = CKK_GENERIC_SECRET;

/* Import a readable session secret key with every usage. */
static CK_OBJECT_HANDLE import_key(CK_KEY_TYPE type, const CK_BYTE *value,
                                   CK_ULONG len) {
  CK_OBJECT_HANDLE h = 0;
  CK_ATTRIBUTE t[] = {{CKA_CLASS, &secret, sizeof(secret)},
                      {CKA_KEY_TYPE, &type, sizeof(type)},
                      {CKA_VALUE, (void *)value, len},
                      {CKA_SENSITIVE, &bFalse, sizeof(bFalse)},
                      {CKA_EXTRACTABLE, &bTrue, sizeof(bTrue)},
                      {CKA_ENCRYPT, &bTrue, sizeof(bTrue)},
                      {CKA_DECRYPT, &bTrue, sizeof(bTrue)},
                      {CKA_SIGN, &bTrue, sizeof(bTrue)},
                      {CKA_VERIFY, &bTrue, sizeof(bTrue)},
                      {CKA_WRAP, &bTrue, sizeof(bTrue)},
                      {CKA_UNWRAP, &bTrue, sizeof(bTrue)},
                      {CKA_DERIVE, &bTrue, sizeof(bTrue)}};
  CHECK_RV(f->C_CreateObject(s, t, COUNT(t), &h), CKR_OK, "import key");
  return h;
}

/* Read one attribute; returns its length, or 0 on refusal. */
static CK_ULONG read_attr(CK_OBJECT_HANDLE h, CK_ATTRIBUTE_TYPE type,
                          void *out, CK_ULONG cap) {
  CK_ATTRIBUTE a = {type, out, cap};
  return f->C_GetAttributeValue(s, h, &a, 1) == CKR_OK ? a.ulValueLen : 0;
}

/* The module is the proxy's shim, not Haskoki itself. */
static int proxied(void) {
  const char *t = getenv("HASKOKI_CONSUMER_TOPOLOGY");
  return t != NULL && strcmp(t, "proxy") == 0;
}

/* The pre-master key carries the version the client asked for; the
 * derive call returns it, and the key length is implicit. */
static void tls_master(void) {
  CK_BYTE pre[48], cr[32], sr[32], hash[32], full[48], implied[48];
  CK_SSL3_RANDOM_DATA rnd = {cr, sizeof(cr), sr, sizeof(sr)};
  CK_VERSION v;
  CK_SSL3_MASTER_KEY_DERIVE_PARAMS p10 = {rnd, &v};
  CK_TLS12_MASTER_KEY_DERIVE_PARAMS p12 = {rnd, &v, CKM_SHA256};
  CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS pext = {CKM_SHA256, hash,
                                                     sizeof(hash), &v};
  struct {
    const char *name;
    CK_MECHANISM m;
    int returnsVersion;
  } rows[] = {
      {"ssl3 master", {CKM_SSL3_MASTER_KEY_DERIVE, &p10, sizeof(p10)}, 1},
      {"tls master", {CKM_TLS_MASTER_KEY_DERIVE, &p10, sizeof(p10)}, 1},
      {"tls12 master", {CKM_TLS12_MASTER_KEY_DERIVE, &p12, sizeof(p12)}, 1},
      {"extended master",
       {CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE, &pext, sizeof(pext)},
       1},
      {"tls master dh", {CKM_TLS_MASTER_KEY_DERIVE_DH, &p10, sizeof(p10)}, 0},
  };
  CK_ULONG len = 48;
  CK_ATTRIBUTE t[] = {{CKA_SENSITIVE, &bFalse, sizeof(bFalse)},
                      {CKA_EXTRACTABLE, &bTrue, sizeof(bTrue)},
                      {CKA_CLASS, &secret, sizeof(secret)},
                      {CKA_KEY_TYPE, &generic, sizeof(generic)},
                      {CKA_VALUE_LEN, &len, sizeof(len)}};
  CK_OBJECT_HANDLE base, h;
  size_t i;

  memset(pre, 0x5a, sizeof(pre));
  pre[0] = 3;
  pre[1] = 2;
  memset(cr, 1, sizeof(cr));
  memset(sr, 2, sizeof(sr));
  memset(hash, 3, sizeof(hash));
  base = import_key(CKK_GENERIC_SECRET, pre, sizeof(pre));
  for (i = 0; i < COUNT(rows); i++) {
    v.major = v.minor = 9;
    CHECK_RV(f->C_DeriveKey(s, &rows[i].m, base, t, COUNT(t), &h), CKR_OK,
             rows[i].name);
    if (proxied() &&
        rows[i].m.mechanism == CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE) {
      /* https://github.com/mingulov/pkcs11-proxy-ng/issues/88 */
      CHECK(v.major == 9 && v.minor == 9, "%s: the proxy returns the version",
            rows[i].name);
      printf("topology: extended master: version not returned\n");
    } else if (rows[i].returnsVersion) {
      CHECK(v.major == 3 && v.minor == 2, "%s: version %d.%d, want 3.2",
            rows[i].name, v.major, v.minor);
    } else {
      CHECK(v.major == 9 && v.minor == 9, "%s: version was written",
            rows[i].name);
    }
    /* The same key without class, type and length in the template. */
    (void)read_attr(h, CKA_VALUE, full, sizeof(full));
    memset(implied, 0, sizeof(implied));
    CHECK_RV(f->C_DeriveKey(s, &rows[i].m, base, t, 2, &h), CKR_OK,
             rows[i].name);
    CHECK(read_attr(h, CKA_VALUE, implied, sizeof(implied)) == 48 &&
              memcmp(full, implied, sizeof(full)) == 0,
          "%s: implicit length gives another key", rows[i].name);
  }
  /* No version pointer: nothing to write, the key is still derived. */
  p10.pVersion = NULL;
  CHECK_RV(f->C_DeriveKey(s, &rows[1].m, base, t, COUNT(t), &h), CKR_OK,
           "tls master without version pointer");
}

/* IKE: one PRF output is the implicit length, and the IKEv1 expansion
 * without inputs starts with prf(K, 0x00). */
static void ike(void) {
  /* HMAC-SHA256 with 32 bytes of 'k': k1 = prf(00), k2 = prf(k1). */
  static const CK_BYTE want[48] = {
      0xaa, 0x4c, 0xfc, 0x79, 0x44, 0xe2, 0x86, 0xad,
      0x35, 0xd9, 0xa6, 0x80, 0x69, 0x09, 0x23, 0xf0,
      0x92, 0x14, 0x74, 0xf4, 0x13, 0x86, 0x0e, 0x3a,
      0x74, 0x92, 0x27, 0x63, 0xdf, 0x82, 0x84, 0x1a,
      0x65, 0x39, 0x73, 0xd1, 0xeb, 0x09, 0xea, 0x24,
      0xcf, 0x8d, 0x4d, 0x57, 0x59, 0x9d, 0xe9, 0xc7};
  CK_BYTE key[32], ni[8], out[64];
  CK_IKE_PRF_DERIVE_PARAMS prf = {CKM_SHA256_HMAC, CK_TRUE, CK_FALSE, ni, 8,
                                  ni, 8, 0};
  CK_IKE1_PRF_DERIVE_PARAMS prf1 = {CKM_SHA256_HMAC, CK_FALSE, 0, 0, ni, 8,
                                    ni, 8, 0};
  CK_IKE1_EXTENDED_DERIVE_PARAMS ext = {CKM_SHA256_HMAC, CK_FALSE, 0, NULL, 0};
  CK_MECHANISM mPrf = {CKM_IKE_PRF_DERIVE, &prf, sizeof(prf)};
  CK_MECHANISM mPrf1 = {CKM_IKE1_PRF_DERIVE, &prf1, sizeof(prf1)};
  CK_MECHANISM mExt = {CKM_IKE1_EXTENDED_DERIVE, &ext, sizeof(ext)};
  CK_KEY_TYPE hmac = CKK_SHA256_HMAC;
  CK_ULONG len = 48;
  CK_ATTRIBUTE t[] = {{CKA_SENSITIVE, &bFalse, sizeof(bFalse)},
                      {CKA_EXTRACTABLE, &bTrue, sizeof(bTrue)},
                      {CKA_CLASS, &secret, sizeof(secret)},
                      {CKA_KEY_TYPE, &hmac, sizeof(hmac)}};
  CK_ATTRIBUTE te[] = {{CKA_SENSITIVE, &bFalse, sizeof(bFalse)},
                       {CKA_EXTRACTABLE, &bTrue, sizeof(bTrue)},
                       {CKA_VALUE_LEN, &len, sizeof(len)}};
  CK_OBJECT_HANDLE base, h;

  memset(key, 'k', sizeof(key));
  memset(ni, 1, sizeof(ni));
  base = import_key(CKK_GENERIC_SECRET, key, sizeof(key));
  prf1.hKeygxy = base;
  CHECK_RV(f->C_DeriveKey(s, &mPrf, base, t, 2, &h), CKR_OK, "ike prf");
  CHECK(read_attr(h, CKA_VALUE, out, sizeof(out)) == 32, "ike prf length");
  CHECK_RV(f->C_DeriveKey(s, &mPrf1, base, t, COUNT(t), &h), CKR_OK,
           "ike1 prf to an HMAC key");
  CHECK(read_attr(h, CKA_VALUE, out, sizeof(out)) == 32, "ike1 prf length");
  CHECK_RV(f->C_DeriveKey(s, &mExt, base, te, COUNT(te), &h), CKR_OK,
           "ike1 expansion");
  CHECK(read_attr(h, CKA_VALUE, out, sizeof(out)) == 48 &&
            memcmp(out, want, sizeof(want)) == 0,
        "ike1 expansion: wrong key");
  /* Up to one PRF output the result is the truncated base key. */
  len = 20;
  CHECK_RV(f->C_DeriveKey(s, &mExt, base, te, COUNT(te), &h), CKR_OK,
           "ike1 truncation");
  CHECK(read_attr(h, CKA_VALUE, out, sizeof(out)) == 20 &&
            memcmp(out, key, 20) == 0,
        "ike1 truncation: wrong key");
  /* IKE PRF output is always one PRF output: an explicit length must
   * match it, while IKEv1 PRF truncates (#93). */
  len = 32;
  CHECK_RV(f->C_DeriveKey(s, &mPrf, base, te, COUNT(te), &h), CKR_OK,
           "ike prf explicit prf length");
  CHECK(read_attr(h, CKA_VALUE, out, sizeof(out)) == 32,
        "ike prf explicit length");
  len = 16;
  CHECK_RV(f->C_DeriveKey(s, &mPrf, base, te, COUNT(te), &h),
           CKR_KEY_SIZE_RANGE, "ike prf short length refused");
  len = 64;
  CHECK_RV(f->C_DeriveKey(s, &mPrf, base, te, COUNT(te), &h),
           CKR_KEY_SIZE_RANGE, "ike prf long length refused");
  len = 16;
  CHECK_RV(f->C_DeriveKey(s, &mPrf1, base, te, COUNT(te), &h), CKR_OK,
           "ike1 prf short length truncates");
  CHECK(read_attr(h, CKA_VALUE, out, sizeof(out)) == 16,
        "ike1 prf truncated length");
  /* Chained derivation: the previous key's material prefixes the
   * PRF input, and the same chain derives the same bytes twice. */
  {
    CK_IKE1_PRF_DERIVE_PARAMS chained = {CKM_SHA256_HMAC, CK_TRUE, 0, 0, ni, 8,
                                         ni, 8, 1};
    CK_MECHANISM mChained = {CKM_IKE1_PRF_DERIVE, &chained, sizeof(chained)};
    CK_OBJECT_HANDLE skeyid = 0, first = 0, second = 0;
    CK_BYTE got1[64], got2[64];
    CK_ULONG n1 = 0, n2 = 0;
    CHECK_RV(f->C_DeriveKey(s, &mPrf1, base, t, COUNT(t), &skeyid), CKR_OK,
             "ike1 prf chain head");
    chained.hKeygxy = base;
    chained.hPrevKey = skeyid;
    CHECK_RV(f->C_DeriveKey(s, &mChained, base, t, COUNT(t), &first), CKR_OK,
             "ike1 prf chained derive");
    n1 = read_attr(first, CKA_VALUE, got1, sizeof(got1));
    CHECK(n1 == 32, "ike1 prf chained length");
    CHECK_RV(f->C_DeriveKey(s, &mChained, base, t, COUNT(t), &second), CKR_OK,
             "ike1 prf chained derive repeats");
    n2 = read_attr(second, CKA_VALUE, got2, sizeof(got2));
    CHECK(n1 == n2 && n2 == 32 && memcmp(got1, got2, 32) == 0,
          "ike1 prf chained bytes stable");
  }
}

/* The handle of an optional key counts only when its flag says so: the
 * key is the same with any number in an unused field. */
static void unused_handles(void) {
  static const CK_OBJECT_HANDLE stray[2] = {0, 0x7fffffff};
  CK_BYTE key[32], salt[4] = {1, 2, 3, 4}, out[2][64];
  CK_OBJECT_HANDLE base, h;
  CK_IKE2_PRF_PLUS_DERIVE_PARAMS plus = {CKM_SHA256_HMAC, CK_FALSE, 0, salt, 4};
  CK_IKE_PRF_DERIVE_PARAMS prf = {CKM_SHA256_HMAC, CK_TRUE, CK_FALSE, salt, 4,
                                  salt, 4, 0};
  CK_IKE1_PRF_DERIVE_PARAMS prf1 = {CKM_SHA256_HMAC, CK_FALSE, 0, 0, salt, 4,
                                    salt, 4, 0};
  CK_IKE1_EXTENDED_DERIVE_PARAMS ext = {CKM_SHA256_HMAC, CK_FALSE, 0, salt, 4};
  CK_HKDF_PARAMS data = {CK_TRUE, CK_TRUE, CKM_SHA256, CKF_HKDF_SALT_DATA,
                         salt, 4, 0, NULL, 0};
  CK_HKDF_PARAMS null = {CK_TRUE, CK_TRUE, CKM_SHA256, CKF_HKDF_SALT_NULL,
                         NULL, 0, 0, NULL, 0};
  struct {
    const char *name;
    CK_MECHANISM m;
    CK_OBJECT_HANDLE *unused;
  } rows[] = {
      {"ike2 prf+", {CKM_IKE2_PRF_PLUS_DERIVE, &plus, sizeof(plus)},
       &plus.hSeedKey},
      {"ike prf", {CKM_IKE_PRF_DERIVE, &prf, sizeof(prf)}, &prf.hNewKey},
      {"ike1 prf", {CKM_IKE1_PRF_DERIVE, &prf1, sizeof(prf1)}, &prf1.hPrevKey},
      {"ike1 extended", {CKM_IKE1_EXTENDED_DERIVE, &ext, sizeof(ext)},
       &ext.hKeygxy},
      {"hkdf data salt", {CKM_HKDF_DERIVE, &data, sizeof(data)},
       &data.hSaltKey},
      {"hkdf null salt", {CKM_HKDF_DERIVE, &null, sizeof(null)},
       &null.hSaltKey},
  };
  CK_KEY_TYPE generic = CKK_GENERIC_SECRET;
  CK_ULONG len = 32;
  CK_ATTRIBUTE t[] = {{CKA_SENSITIVE, &bFalse, sizeof(bFalse)},
                      {CKA_EXTRACTABLE, &bTrue, sizeof(bTrue)},
                      {CKA_CLASS, &secret, sizeof(secret)},
                      {CKA_KEY_TYPE, &generic, sizeof(generic)},
                      {CKA_VALUE_LEN, &len, sizeof(len)}};

  memset(key, 'k', sizeof(key));
  base = import_key(CKK_GENERIC_SECRET, key, sizeof(key));
  prf1.hKeygxy = base;
  for (size_t i = 0; i < COUNT(rows); i++) {
    for (size_t j = 0; j < 2; j++) {
      *rows[i].unused = stray[j];
      h = 0;
      CHECK_RV(f->C_DeriveKey(s, &rows[i].m, base, t, COUNT(t), &h), CKR_OK,
               rows[i].name);
      CHECK(read_attr(h, CKA_VALUE, out[j], sizeof(out[j])) == 32,
            "%s: key length", rows[i].name);
    }
    CHECK(memcmp(out[0], out[1], 32) == 0,
          "%s: the unused handle changes the key", rows[i].name);
  }
}

/* A private key that leaves the token wrapped comes back usable, and
 * its type must be the one that the template names. */
static void unwrap_private(void) {
  static const CK_BYTE kek[32] = {7};
  CK_BYTE p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
  CK_ULONG bits = 2048, set = 2;
  CK_OBJECT_CLASS priv = CKO_PRIVATE_KEY;
  CK_MECHANISM kwp = {CKM_AES_KEY_WRAP_KWP, NULL, 0};
  CK_OBJECT_HANDLE w = import_key(CKK_AES, kek, sizeof(kek));
  struct {
    CK_MECHANISM_TYPE gen, sign;
    CK_KEY_TYPE type;
    CK_ATTRIBUTE pub;
  } rows[] = {
      {CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_SHA256_RSA_PKCS, CKK_RSA,
       {CKA_MODULUS_BITS, &bits, sizeof(bits)}},
      {CKM_EC_KEY_PAIR_GEN, CKM_ECDSA_SHA256, CKK_EC,
       {CKA_EC_PARAMS, p256, sizeof(p256)}},
      {CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA, CKK_ML_DSA,
       {CKA_PARAMETER_SET, &set, sizeof(set)}},
  };
  for (size_t i = 0; i < COUNT(rows); i++) {
    static CK_BYTE blob[8192], sig[8192];
    CK_ULONG n = sizeof(blob), sn = sizeof(sig);
    CK_OBJECT_HANDLE pub = 0, prv = 0, back = 0;
    CK_KEY_TYPE wrong = rows[i].type == CKK_RSA ? CKK_EC : CKK_RSA;
    CK_BBOOL local = CK_TRUE;
    CK_MECHANISM gen = {rows[i].gen, NULL, 0}, sign = {rows[i].sign, NULL, 0};
    CK_ATTRIBUTE pt[] = {rows[i].pub, {CKA_VERIFY, &bTrue, sizeof(bTrue)}};
    CK_ATTRIBUTE st[] = {{CKA_SIGN, &bTrue, sizeof(bTrue)},
                         {CKA_SENSITIVE, &bFalse, sizeof(bFalse)},
                         {CKA_EXTRACTABLE, &bTrue, sizeof(bTrue)}};
    CK_ATTRIBUTE ut[] = {{CKA_CLASS, &priv, sizeof(priv)},
                         {CKA_KEY_TYPE, &rows[i].type, sizeof(CK_KEY_TYPE)},
                         {CKA_SIGN, &bTrue, sizeof(bTrue)}};
    CHECK_RV(f->C_GenerateKeyPair(s, &gen, pt, COUNT(pt), st, COUNT(st), &pub,
                                  &prv),
             CKR_OK, "private unwrap: generate");
    CHECK_RV(f->C_WrapKey(s, &kwp, w, prv, blob, &n), CKR_OK,
             "private unwrap: wrap");
    CHECK_RV(f->C_UnwrapKey(s, &kwp, w, blob, n, ut, COUNT(ut), &back), CKR_OK,
             "private unwrap: unwrap");
    CHECK(read_attr(back, CKA_LOCAL, &local, sizeof(local)) == 1 && !local,
          "private unwrap: CKA_LOCAL");
    CHECK_RV(f->C_SignInit(s, &sign, back), CKR_OK, "private unwrap: init");
    CHECK_RV(f->C_Sign(s, (CK_BYTE_PTR) "msg", 3, sig, &sn), CKR_OK,
             "private unwrap: sign");
    CHECK_RV(f->C_VerifyInit(s, &sign, pub), CKR_OK, "private unwrap: vinit");
    CHECK_RV(f->C_Verify(s, (CK_BYTE_PTR) "msg", 3, sig, sn), CKR_OK,
             "private unwrap: the original public key verifies");
    ut[1].pValue = &wrong;
    CHECK_RV(f->C_UnwrapKey(s, &kwp, w, blob, n, ut, COUNT(ut), &back),
             CKR_WRAPPED_KEY_INVALID, "private unwrap: wrong key type");
  }
}

static CK_OBJECT_HANDLE g_rsa_pub, g_rsa_prv; /* 2048 bits */

static void rsa_pair(void) {
  CK_ULONG bits = 2048;
  CK_MECHANISM gen = {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0};
  CK_ATTRIBUTE pt[] = {{CKA_MODULUS_BITS, &bits, sizeof(bits)},
                       {CKA_VERIFY, &bTrue, sizeof(bTrue)},
                       {CKA_ENCRYPT, &bTrue, sizeof(bTrue)}};
  CK_ATTRIBUTE st[] = {{CKA_SIGN, &bTrue, sizeof(bTrue)},
                       {CKA_DECRYPT, &bTrue, sizeof(bTrue)}};
  CHECK_RV(f->C_GenerateKeyPair(s, &gen, pt, COUNT(pt), st, COUNT(st),
                                &g_rsa_pub, &g_rsa_prv),
           CKR_OK, "rsa pair");
}

/* CKM_RSA_PKCS takes data of any length up to k - 11, also none. */
static void rsa_empty_data(void) {
  CK_MECHANISM m = {CKM_RSA_PKCS, NULL, 0};
  CK_BYTE sig[256], none = 0;
  CK_ULONG n = sizeof(sig);
  CHECK_RV(f->C_SignInit(s, &m, g_rsa_prv), CKR_OK, "rsa empty: sign init");
  CHECK_RV(f->C_Sign(s, &none, 0, sig, &n), CKR_OK, "rsa empty: sign");
  CHECK_RV(f->C_VerifyInit(s, &m, g_rsa_pub), CKR_OK, "rsa empty: init");
  CHECK_RV(f->C_Verify(s, &none, 0, sig, n), CKR_OK, "rsa empty: verify");
  /* A signature over other data stays wrong for no data. */
  CHECK_RV(f->C_SignInit(s, &m, g_rsa_prv), CKR_OK, "rsa one byte: sign init");
  CHECK_RV(f->C_Sign(s, &none, 1, sig, &n), CKR_OK, "rsa one byte: sign");
  CHECK_RV(f->C_VerifyInit(s, &m, g_rsa_pub), CKR_OK, "rsa one byte: init");
  CHECK_RV(f->C_Verify(s, &none, 0, sig, n), CKR_SIGNATURE_INVALID,
           "rsa one byte: verify as no data");
}

/* The PSS salt goes up to k - 2 - hLen (6.1.10): 222 bytes here. */
static void pss_salt(void) {
  static const CK_ULONG salts[] = {64, 65, 222, 223};
  for (size_t i = 0; i < COUNT(salts); i++) {
    CK_ULONG salt = salts[i];
    CK_RSA_PKCS_PSS_PARAMS p = {CKM_SHA256, CKG_MGF1_SHA256, salt};
    CK_MECHANISM m = {CKM_SHA256_RSA_PKCS_PSS, &p, sizeof(p)};
    CK_RV want = salt <= 222 ? CKR_OK : CKR_MECHANISM_PARAM_INVALID;
    CK_BYTE sig[256];
    CK_ULONG n = sizeof(sig);
    CHECK_RV(f->C_SignInit(s, &m, g_rsa_prv), want, "pss salt: sign init");
    CHECK_RV(f->C_VerifyInit(s, &m, g_rsa_pub), want, "pss salt: verify init");
    if (want != CKR_OK) break;
    CHECK_RV(f->C_Sign(s, (CK_BYTE_PTR) "msg", 3, sig, &n), CKR_OK,
             "pss salt: sign");
    CHECK_RV(f->C_Verify(s, (CK_BYTE_PTR) "msg", 3, sig, n), CKR_OK,
             "pss salt: verify");
  }
}

/* The DES3 mechanisms take a double-length key (6.18): the result is
 * that of the triple-length key K1, K2, K1. */
static void des2_key(void) {
  static const CK_BYTE two[16] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                                  0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98,
                                  0x76, 0x54, 0x32, 0x10};
  CK_BYTE three[24], iv[8] = {1};
  CK_OBJECT_HANDLE k2 = import_key(CKK_DES2, two, sizeof(two)), k3;
  CK_MECHANISM enc[] = {{CKM_DES3_ECB, NULL, 0},
                        {CKM_DES3_CBC, iv, sizeof(iv)},
                        {CKM_DES3_CBC_PAD, iv, sizeof(iv)}};
  CK_MECHANISM mac[] = {{CKM_DES3_MAC, NULL, 0}, {CKM_DES3_CMAC, NULL, 0}};
  CK_MECHANISM gen = {CKM_DES2_KEY_GEN, NULL, 0};
  CK_ATTRIBUTE gt[] = {{CKA_ENCRYPT, &bTrue, sizeof(bTrue)}};
  CK_BYTE in[16] = {5}, a[32], b[32];
  CK_ULONG na, nb;
  memcpy(three, two, 16);
  memcpy(three + 16, two, 8);
  k3 = import_key(CKK_DES3, three, sizeof(three));
  for (size_t i = 0; i < COUNT(enc); i++) {
    na = nb = sizeof(a);
    CHECK_RV(f->C_EncryptInit(s, &enc[i], k2), CKR_OK, "des2: encrypt init");
    CHECK_RV(f->C_Encrypt(s, in, sizeof(in), a, &na), CKR_OK, "des2: encrypt");
    CHECK_RV(f->C_EncryptInit(s, &enc[i], k3), CKR_OK, "des3: encrypt init");
    CHECK_RV(f->C_Encrypt(s, in, sizeof(in), b, &nb), CKR_OK, "des3: encrypt");
    CHECK(na == nb && memcmp(a, b, na) == 0, "des2 encrypt differs");
  }
  for (size_t i = 0; i < COUNT(mac); i++) {
    na = nb = sizeof(a);
    CHECK_RV(f->C_SignInit(s, &mac[i], k2), CKR_OK, "des2: sign init");
    CHECK_RV(f->C_Sign(s, in, sizeof(in), a, &na), CKR_OK, "des2: sign");
    CHECK_RV(f->C_SignInit(s, &mac[i], k3), CKR_OK, "des3: sign init");
    CHECK_RV(f->C_Sign(s, in, sizeof(in), b, &nb), CKR_OK, "des3: sign");
    CHECK(na == nb && memcmp(a, b, na) == 0, "des2 mac differs");
  }
  CHECK_RV(f->C_GenerateKey(s, &gen, gt, COUNT(gt), &k2), CKR_OK, "des2: gen");
  CHECK_RV(f->C_EncryptInit(s, &enc[0], k2), CKR_OK, "des2: generated key");
  na = sizeof(a);
  CHECK_RV(f->C_Encrypt(s, in, sizeof(in), a, &na), CKR_OK, "des2: use");
  {
    CK_KEY_DERIVATION_STRING_DATA d = {in, sizeof(in)};
    CK_MECHANISM m = {CKM_DES3_ECB_ENCRYPT_DATA, &d, sizeof(d)};
    CK_OBJECT_HANDLE out;
    CHECK_RV(f->C_DeriveKey(s, &m, import_key(CKK_DES2, two, sizeof(two)),
                            NULL, 0, &out),
             CKR_OK, "des2: encrypt-data derive");
  }
  /* A single DES key stays refused. */
  CHECK_RV(f->C_EncryptInit(s, &enc[0], import_key(CKK_DES, two, 8)),
           CKR_KEY_TYPE_INCONSISTENT, "des key with a des3 mechanism");
}

/* CKM_AES_CTR counts in the low ulCounterBits bits (6.11.2). Data that
 * needs more counter values is refused, in one call or in parts: the
 * nonce bits must not change and no key stream may come twice. */
static void ctr_bits(void) {
  static const CK_ULONG widths[] = {1, 8, 9, 32, 64, 127, 128};
  static const CK_BYTE value[16] = {9};
  CK_OBJECT_HANDLE key = import_key(CKK_AES, value, sizeof(value));
  CK_BYTE in[33] = {1}, ecb[32], out[64], part[64];
  CK_ULONG n;
  for (size_t i = 0; i < COUNT(widths); i++) {
    CK_ULONG bits = widths[i];
    CK_AES_CTR_PARAMS p = {bits, {0}};
    CK_MECHANISM m = {CKM_AES_CTR, &p, sizeof(p)};
    CK_MECHANISM e = {CKM_AES_ECB, NULL, 0};
    CK_BYTE blocks[32];
    /* The last two counter values, below a nonce of 0xa5 bytes. */
    memset(p.cb, 0xa5, 16);
    for (CK_ULONG b = 0; b < bits; b++)
      p.cb[15 - b / 8] |= (CK_BYTE)(1u << (b % 8));
    memcpy(blocks + 16, p.cb, 16);
    p.cb[15] &= 0xfe;
    memcpy(blocks, p.cb, 16);
    n = sizeof(ecb);
    CHECK_RV(f->C_EncryptInit(s, &e, key), CKR_OK, "ctr: ecb init");
    CHECK_RV(f->C_Encrypt(s, blocks, 32, ecb, &n), CKR_OK, "ctr: ecb");
    for (int j = 0; j < 32; j++) ecb[j] ^= in[j];

    CHECK_RV(f->C_EncryptInit(s, &m, key), CKR_OK, "ctr: init");
    n = sizeof(out);
    CHECK_RV(f->C_Encrypt(s, in, 32, out, &n), CKR_OK, "ctr: two blocks");
    CHECK(n == 32 && memcmp(out, ecb, 32) == 0, "ctr %lu bits: wrong", bits);
    CHECK_RV(f->C_EncryptInit(s, &m, key), CKR_OK, "ctr: init");
    n = sizeof(out);
    CHECK_RV(f->C_Encrypt(s, in, 33, out, &n), CKR_DATA_LEN_RANGE,
             "ctr: one byte too many");

    CHECK_RV(f->C_EncryptInit(s, &m, key), CKR_OK, "ctr: init");
    n = sizeof(part);
    CHECK_RV(f->C_EncryptUpdate(s, in, 16, part, &n), CKR_OK, "ctr: part 1");
    n = sizeof(part);
    CHECK_RV(f->C_EncryptUpdate(s, in + 16, 16, part, &n), CKR_OK,
             "ctr: part 2");
    CHECK(n == 16 && memcmp(part, ecb + 16, 16) == 0, "ctr part 2 differs");
    n = sizeof(part);
    CHECK_RV(f->C_EncryptUpdate(s, in, 1, part, &n), CKR_DATA_LEN_RANGE,
             "ctr: part 3");
  }
  for (int i = 0; i < 2; i++) {
    CK_AES_CTR_PARAMS p = {i == 0 ? 0 : 129, {0}};
    CK_MECHANISM m = {CKM_AES_CTR, &p, sizeof(p)};
    CHECK_RV(f->C_EncryptInit(s, &m, key), CKR_MECHANISM_PARAM_INVALID,
             "ctr: width out of range");
  }
}

/* CKA_CHECK_VALUE (4.11) is computed: a template may name the right one
 * or, empty, ask for none. */
static void check_value(void) {
  static const struct {
    CK_KEY_TYPE type;
    CK_BYTE fill;
    CK_ULONG len;
    CK_BYTE kcv[3];
  } keys[] = {{CKK_AES, 0, 16, {0x66, 0xe9, 0x4b}},
              {CKK_AES, 0, 32, {0xdc, 0x95, 0xc0}},
              {CKK_DES3, 1, 24, {0x8c, 0xa6, 0x4d}},
              {CKK_DES2, 1, 16, {0x8c, 0xa6, 0x4d}},
              {CKK_GENERIC_SECRET, 0, 16, {0xe1, 0x29, 0xf2}},
              {CKK_CHACHA20, 0, 32, {0xde, 0x8a, 0x84}}};
  CK_BYTE wrong[3] = {1, 2, 3}, got[4];
  CK_ULONG len = 16, n = 0;
  CK_MECHANISM gen = {CKM_AES_KEY_GEN, NULL, 0};
  CK_OBJECT_HANDLE h = 0, found[8];
  for (size_t i = 0; i < COUNT(keys); i++) {
    CK_KEY_TYPE type = keys[i].type;
    CK_BYTE value[32];
    CK_ATTRIBUTE t[] = {{CKA_CLASS, &secret, sizeof(secret)},
                        {CKA_KEY_TYPE, &type, sizeof(type)},
                        {CKA_VALUE, value, keys[i].len},
                        {CKA_SENSITIVE, &bTrue, sizeof(bTrue)},
                        {CKA_CHECK_VALUE, (void *)keys[i].kcv, 3}};
    CK_ATTRIBUTE set = {CKA_CHECK_VALUE, wrong, 3};
    memset(value, keys[i].fill, sizeof(value));
    CHECK_RV(f->C_CreateObject(s, t, COUNT(t) - 1, &h), CKR_OK, "kcv: create");
    CHECK(read_attr(h, CKA_CHECK_VALUE, got, sizeof(got)) == 3 &&
              memcmp(got, keys[i].kcv, 3) == 0,
          "kcv: key %lu reads %02x%02x%02x", (unsigned long)i, got[0], got[1],
          got[2]);
    CHECK_RV(f->C_FindObjectsInit(s, &t[4], 1), CKR_OK, "kcv: find init");
    CHECK_RV(f->C_FindObjects(s, found, COUNT(found), &n), CKR_OK, "kcv: find");
    CHECK(n > 0 && found[n - 1] == h, "kcv: found %lu", (unsigned long)n);
    CHECK_RV(f->C_FindObjectsFinal(s), CKR_OK, "kcv: find final");
    CHECK_RV(f->C_CopyObject(s, h, &t[4], 1, &h), CKR_OK, "kcv: copy");
    CHECK_RV(f->C_SetAttributeValue(s, h, &set, 1), CKR_ATTRIBUTE_READ_ONLY,
             "kcv: set");
    set.ulValueLen = 0;
    CHECK_RV(f->C_SetAttributeValue(s, h, &set, 1), CKR_OK, "kcv: destroy");
    CHECK(read_attr(h, CKA_CHECK_VALUE, got, sizeof(got)) == 0,
          "kcv: still there");
    CHECK_RV(f->C_CreateObject(s, t, COUNT(t), &h), CKR_OK, "kcv: right");
    t[4].pValue = wrong;
    CHECK_RV(f->C_CreateObject(s, t, COUNT(t), &h), CKR_ATTRIBUTE_VALUE_INVALID,
             "kcv: wrong");
    t[4].ulValueLen = 0;
    CHECK_RV(f->C_CreateObject(s, t, COUNT(t), &h), CKR_OK, "kcv: none");
    CHECK(read_attr(h, CKA_CHECK_VALUE, got, sizeof(got)) == 0, "kcv: not none");
  }
  for (n = 0; n <= 3; n += 3) {
    CK_ATTRIBUTE t[] = {{CKA_VALUE_LEN, &len, sizeof(len)},
                        {CKA_CHECK_VALUE, n ? wrong : NULL, n}};
    CHECK_RV(f->C_GenerateKey(s, &gen, t, COUNT(t), &h),
             n ? CKR_ATTRIBUTE_VALUE_INVALID : CKR_OK, "kcv: gen");
  }
}

/* A private key answers the public key that belongs to it (4.9), also
 * when the public key object is gone; the token computes it. */
static void public_key_info(void) {
  CK_BYTE p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
  CK_BYTE ed25519[] = {0x06, 0x03, 0x2b, 0x65, 0x70};
  CK_BYTE ed448[] = {0x06, 0x03, 0x2b, 0x65, 0x71};
  CK_BYTE x25519[] = {0x06, 0x03, 0x2b, 0x65, 0x6e};
  CK_BYTE x448[] = {0x06, 0x03, 0x2b, 0x65, 0x6f};
  CK_ULONG bits = 2048, set = 2;
  struct {
    CK_MECHANISM_TYPE gen;
    CK_ATTRIBUTE pub;
  } rows[] = {
      {CKM_RSA_PKCS_KEY_PAIR_GEN, {CKA_MODULUS_BITS, &bits, sizeof(bits)}},
      {CKM_EC_KEY_PAIR_GEN, {CKA_EC_PARAMS, p256, sizeof(p256)}},
      {CKM_EC_EDWARDS_KEY_PAIR_GEN, {CKA_EC_PARAMS, ed25519, sizeof(ed25519)}},
      {CKM_EC_EDWARDS_KEY_PAIR_GEN, {CKA_EC_PARAMS, ed448, sizeof(ed448)}},
      {CKM_EC_MONTGOMERY_KEY_PAIR_GEN, {CKA_EC_PARAMS, x25519, sizeof(x25519)}},
      {CKM_EC_MONTGOMERY_KEY_PAIR_GEN, {CKA_EC_PARAMS, x448, sizeof(x448)}},
      {CKM_ML_DSA_KEY_PAIR_GEN, {CKA_PARAMETER_SET, &set, sizeof(set)}},
      {CKM_ML_KEM_KEY_PAIR_GEN, {CKA_PARAMETER_SET, &set, sizeof(set)}},
      {CKM_SLH_DSA_KEY_PAIR_GEN, {CKA_PARAMETER_SET, &set, sizeof(set)}},
  };
  for (size_t i = 0; i < COUNT(rows); i++) {
    static CK_BYTE a[4096], b[4096];
    CK_ULONG an, bn, n = 0;
    CK_OBJECT_HANDLE pub = 0, prv = 0, copy = 0, found[2];
    CK_MECHANISM gen = {rows[i].gen, NULL, 0};
    CK_ATTRIBUTE st[] = {{CKA_SENSITIVE, &bTrue, sizeof(bTrue)}};
    CK_ATTRIBUTE info = {CKA_PUBLIC_KEY_INFO, a, 0};
    CHECK_RV(f->C_GenerateKeyPair(s, &gen, &rows[i].pub, 1, st, 1, &pub, &prv),
             CKR_OK, "public key info: generate");
    an = read_attr(pub, CKA_PUBLIC_KEY_INFO, a, sizeof(a));
    bn = read_attr(prv, CKA_PUBLIC_KEY_INFO, b, sizeof(b));
    CHECK(an > 0 && a[0] == 0x30 && an == bn && memcmp(a, b, an) == 0,
          "public key info: row %lu: public %lu, private %lu bytes",
          (unsigned long)i, (unsigned long)an, (unsigned long)bn);
    CHECK_RV(f->C_DestroyObject(s, pub), CKR_OK, "public key info: destroy");
    info.ulValueLen = an;
    CHECK_RV(f->C_FindObjectsInit(s, &info, 1), CKR_OK, "public key info: init");
    CHECK_RV(f->C_FindObjects(s, found, 2, &n), CKR_OK, "public key info: find");
    CHECK_RV(f->C_FindObjectsFinal(s), CKR_OK, "public key info: final");
    CHECK(n == 1 && found[0] == prv, "public key info: found %lu",
          (unsigned long)n);
    /* It may be named, if it is the right one, or empty. */
    CHECK_RV(f->C_CopyObject(s, prv, &info, 1, &copy), CKR_OK,
             "public key info: copy");
    CHECK_RV(f->C_SetAttributeValue(s, prv, &info, 1), CKR_OK,
             "public key info: set");
    a[an - 1] ^= 1;
    CHECK_RV(f->C_CopyObject(s, prv, &info, 1, &copy),
             CKR_ATTRIBUTE_VALUE_INVALID, "public key info: wrong copy");
    CHECK_RV(f->C_SetAttributeValue(s, prv, &info, 1),
             CKR_ATTRIBUTE_VALUE_INVALID, "public key info: wrong set");
    info.ulValueLen = 0;
    CHECK_RV(f->C_SetAttributeValue(s, prv, &info, 1), CKR_OK,
             "public key info: set empty");
    CHECK(read_attr(prv, CKA_PUBLIC_KEY_INFO, a, sizeof(a)) == bn,
          "public key info: gone after an empty value");
  }
}

/* Every object has its own CKA_UNIQUE_ID, assigned by the token
 * (4.4.1). A search by it finds exactly that object. */
static void unique_id(void) {
  static const CK_BYTE value[16] = {3};
  CK_OBJECT_HANDLE a = import_key(CKK_AES, value, sizeof(value));
  CK_OBJECT_HANDLE b = import_key(CKK_AES, value, sizeof(value));
  CK_OBJECT_HANDLE copy = 0, found[4];
  CK_BYTE ia[64], ib[64], ic[64];
  CK_ULONG na = read_attr(a, CKA_UNIQUE_ID, ia, sizeof(ia));
  CK_ULONG nb = read_attr(b, CKA_UNIQUE_ID, ib, sizeof(ib)), n = 0;
  CK_ATTRIBUTE q = {CKA_UNIQUE_ID, ia, na};
  CHECK(na > 0 && nb > 0 && (na != nb || memcmp(ia, ib, na) != 0),
        "unique id: missing or shared");
  CHECK_RV(f->C_FindObjectsInit(s, &q, 1), CKR_OK, "unique id: find init");
  CHECK_RV(f->C_FindObjects(s, found, COUNT(found), &n), CKR_OK,
           "unique id: find");
  CHECK(n == 1 && found[0] == a, "unique id: found %lu objects", n);
  CHECK_RV(f->C_FindObjectsFinal(s), CKR_OK, "unique id: find final");
  CHECK_RV(f->C_CopyObject(s, a, NULL, 0, &copy), CKR_OK, "unique id: copy");
  n = read_attr(copy, CKA_UNIQUE_ID, ic, sizeof(ic));
  CHECK(n > 0 && (n != na || memcmp(ia, ic, n) != 0), "unique id: copied");
  CHECK_RV(f->C_CopyObject(s, a, &q, 1, &copy), CKR_ATTRIBUTE_READ_ONLY,
           "unique id: in a copy template");
  CHECK_RV(f->C_SetAttributeValue(s, a, &q, 1), CKR_ATTRIBUTE_READ_ONLY,
           "unique id: set");
}

/* An empty CK_DATE is the default and means no date (4.6, 4.7). */
static void empty_date(void) {
  static const CK_BYTE value[16] = {3};
  CK_KEY_TYPE aes = CKK_AES;
  CK_OBJECT_HANDLE h;
  CK_ATTRIBUTE t[] = {{CKA_CLASS, &secret, sizeof(secret)},
                      {CKA_KEY_TYPE, &aes, sizeof(aes)},
                      {CKA_VALUE, (void *)value, sizeof(value)},
                      {CKA_START_DATE, NULL, 0},
                      {CKA_END_DATE, NULL, 0}};
  CHECK_RV(f->C_CreateObject(s, t, COUNT(t), &h), CKR_OK, "empty date");
  t[3].pValue = "2026";
  t[3].ulValueLen = 4;
  CHECK_RV(f->C_CreateObject(s, t, COUNT(t), &h), CKR_ATTRIBUTE_VALUE_INVALID,
           "short date");
}

/* C_SetAttributeValue does not move an object into the token (4.4);
 * C_CopyObject does. */
static void set_token(void) {
  static const CK_BYTE value[16] = {3};
  CK_OBJECT_HANDLE h = import_key(CKK_AES, value, sizeof(value)), copy;
  CK_ATTRIBUTE t = {CKA_TOKEN, &bTrue, sizeof(bTrue)};
  CHECK_RV(f->C_SetAttributeValue(s, h, &t, 1), CKR_ATTRIBUTE_READ_ONLY,
           "set CKA_TOKEN");
  CHECK_RV(f->C_CopyObject(s, h, &t, 1, &copy), CKR_OK, "copy to the token");
  CHECK_RV(f->C_DestroyObject(s, copy), CKR_OK, "destroy the copy");
  t.pValue = &bFalse;
  CHECK_RV(f->C_SetAttributeValue(s, h, &t, 1), CKR_OK, "same CKA_TOKEN");
}

/* Raw RSA input that is as long as the modulus but not below it is bad
 * data (6.1.12). */
static void x509_range(void) {
  CK_MECHANISM m = {CKM_RSA_X_509, NULL, 0};
  CK_BYTE in[256], out[256];
  CK_ULONG n = sizeof(out);
  memset(in, 0xff, sizeof(in));
  CHECK_RV(f->C_EncryptInit(s, &m, g_rsa_pub), CKR_OK, "x509: encrypt init");
  CHECK_RV(f->C_Encrypt(s, in, sizeof(in), out, &n), CKR_DATA_INVALID,
           "x509: encrypt");
  n = sizeof(out);
  CHECK_RV(f->C_SignInit(s, &m, g_rsa_prv), CKR_OK, "x509: sign init");
  CHECK_RV(f->C_Sign(s, in, sizeof(in), out, &n), CKR_DATA_INVALID,
           "x509: sign");
  in[0] = 0;
  n = sizeof(out);
  CHECK_RV(f->C_SignInit(s, &m, g_rsa_prv), CKR_OK, "x509: sign init");
  CHECK_RV(f->C_Sign(s, in, sizeof(in), out, &n), CKR_OK, "x509: below n");
}

/* An unwrapped key knows its length without CKA_VALUE_LEN in the template;
 * Java reads it before it uses a key. DES keys do not have the attribute. */
static void unwrapped_length(void) {
  static const CK_BYTE value[32] = {3};
  CK_MECHANISM kw = {CKM_AES_KEY_WRAP, NULL, 0};
  struct {
    CK_KEY_TYPE type;
    CK_ULONG len, want;
  } rows[] = {{CKK_AES, 16, 16}, {CKK_AES, 32, 32}, {CKK_GENERIC_SECRET, 24, 24},
              {CKK_DES3, 24, 0}, {CKK_SEED, 16, 0}};
  CK_OBJECT_HANDLE kek = import_key(CKK_AES, value, 16);
  for (size_t i = 0; i < COUNT(rows); i++) {
    CK_OBJECT_HANDLE h = 0, copy = 0;
    CK_BYTE blob[64];
    CK_ULONG n = sizeof(blob), len = 0, found = 0;
    CK_ATTRIBUTE t[] = {{CKA_CLASS, &secret, sizeof(secret)},
                        {CKA_KEY_TYPE, &rows[i].type, sizeof(rows[i].type)},
                        {CKA_LABEL, "unwrapped", 9},
                        {CKA_SENSITIVE, &bTrue, sizeof(bTrue)}};
    CK_ATTRIBUTE q[] = {{CKA_KEY_TYPE, &rows[i].type, sizeof(rows[i].type)},
                        {CKA_LABEL, "unwrapped", 9},
                        {CKA_VALUE_LEN, &rows[i].len, sizeof(rows[i].len)}};
    CHECK_RV(f->C_WrapKey(s, &kw, kek, import_key(rows[i].type, value, rows[i].len),
                          blob, &n), CKR_OK, "unwrapped length: wrap");
    CHECK_RV(f->C_UnwrapKey(s, &kw, kek, blob, n, t, COUNT(t), &h), CKR_OK,
             "unwrapped length: unwrap");
    read_attr(h, CKA_VALUE_LEN, &len, sizeof(len));
    CHECK(len == rows[i].want, "unwrapped length: row %zu: %lu", i, len);
    len = 0;
    CHECK_RV(f->C_CopyObject(s, h, NULL, 0, &copy), CKR_OK, "unwrapped length: copy");
    read_attr(copy, CKA_VALUE_LEN, &len, sizeof(len));
    CHECK(len == rows[i].want, "unwrapped length: copy of row %zu: %lu", i, len);
    CHECK_RV(f->C_FindObjectsInit(s, q, 3), CKR_OK, "unwrapped length: find init");
    CHECK_RV(f->C_FindObjects(s, &copy, 1, &found), CKR_OK, "unwrapped length: find");
    CHECK_RV(f->C_FindObjectsFinal(s), CKR_OK, "unwrapped length: find final");
    CHECK(found == (rows[i].want != 0), "unwrapped length: row %zu: %lu found", i, found);
  }
}

/* Unwrapped material must fit the template's key type: 16 bytes
 * are no DES key, however they arrive. */
static void unwrap_type_mismatch(void) {
  static const CK_BYTE kek[32] = {9};
  static const CK_BYTE key16[16] = {1, 2, 3, 4, 5, 6, 7, 8,
                                    9, 10, 11, 12, 13, 14, 15, 16};
  CK_MECHANISM kwp = {CKM_AES_KEY_WRAP_KWP, NULL, 0};
  CK_MECHANISM pkcs = {CKM_RSA_PKCS, NULL, 0};
  CK_MECHANISM genmech = {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0};
  CK_ULONG bits = 2048;
  CK_ATTRIBUTE pt[] = {{CKA_MODULUS_BITS, &bits, sizeof(bits)},
                       {CKA_WRAP, &bTrue, sizeof(bTrue)}};
  CK_ATTRIBUTE st[] = {{CKA_UNWRAP, &bTrue, sizeof(bTrue)}};
  CK_OBJECT_HANDLE w = import_key(CKK_AES, kek, sizeof(kek));
  CK_OBJECT_HANDLE src = import_key(CKK_AES, key16, sizeof(key16));
  CK_OBJECT_HANDLE gen = import_key(CKK_GENERIC_SECRET, key16, sizeof(key16));
  CK_OBJECT_HANDLE rpub = 0, rprv = 0;
  CHECK_RV(f->C_GenerateKeyPair(s, &genmech, pt, COUNT(pt), st, COUNT(st),
                                &rpub, &rprv),
           CKR_OK, "unwrap mismatch: rsa pair");
  CK_KEY_TYPE des = CKK_DES;
  CK_ATTRIBUTE ut[] = {{CKA_CLASS, &secret, sizeof(secret)},
                       {CKA_KEY_TYPE, &des, sizeof(des)}};
  static CK_BYTE blob[4096];
  CK_ULONG n = sizeof(blob);
  CK_OBJECT_HANDLE back = 0;
  CHECK_RV(f->C_WrapKey(s, &kwp, w, src, blob, &n), CKR_OK,
           "unwrap mismatch: kwp wrap");
  CHECK_RV(f->C_UnwrapKey(s, &kwp, w, blob, n, ut, COUNT(ut), &back),
           CKR_WRAPPED_KEY_LEN_RANGE, "unwrap mismatch: kwp 16 bytes are no DES");
  n = sizeof(blob);
  CHECK_RV(f->C_WrapKey(s, &pkcs, rpub, gen, blob, &n), CKR_OK,
           "unwrap mismatch: pkcs wrap");
  back = 0;
  CHECK_RV(f->C_UnwrapKey(s, &pkcs, rprv, blob, n, ut, COUNT(ut), &back),
           CKR_WRAPPED_KEY_LEN_RANGE, "unwrap mismatch: pkcs 16 bytes are no DES");
}

/* Certificates and data objects answer the attributes that have a default
 * in the standard, and a search finds them by it. */
static void object_defaults(void) {
  CK_OBJECT_CLASS data = CKO_DATA, cert = CKO_CERTIFICATE;
  CK_CERTIFICATE_TYPE x509 = CKC_X_509;
  CK_BYTE none = 0;
  CK_ULONG category = CK_CERTIFICATE_CATEGORY_UNSPECIFIED;
  CK_ATTRIBUTE d[] = {{CKA_CLASS, &data, sizeof(data)}, {CKA_LABEL, "bare", 4}};
  CK_ATTRIBUTE c[] = {{CKA_CLASS, &cert, sizeof(cert)},
                      {CKA_LABEL, "bare", 4},
                      {CKA_CERTIFICATE_TYPE, &x509, sizeof(x509)},
                      {CKA_SUBJECT, "subject", 7},
                      {CKA_VALUE, "value", 5}};
  CK_ATTRIBUTE want[] = {{CKA_APPLICATION, &none, 0},
                         {CKA_VALUE, &none, 0},
                         {CKA_TRUSTED, &bFalse, sizeof(bFalse)},
                         {CKA_CERTIFICATE_CATEGORY, &category, sizeof(category)},
                         {CKA_START_DATE, &none, 0},
                         {CKA_END_DATE, &none, 0},
                         {CKA_PUBLIC_KEY_INFO, &none, 0},
                         {CKA_ID, &none, 0},
                         {CKA_ISSUER, &none, 0},
                         {CKA_SERIAL_NUMBER, &none, 0},
                         {CKA_HASH_OF_SUBJECT_PUBLIC_KEY, &none, 0},
                         {CKA_HASH_OF_ISSUER_PUBLIC_KEY, &none, 0}};
  CK_OBJECT_HANDLE dh = 0, ch = 0;
  CHECK_RV(f->C_CreateObject(s, d, COUNT(d), &dh), CKR_OK, "defaults: data object");
  CHECK_RV(f->C_CreateObject(s, c, COUNT(c), &ch), CKR_OK, "defaults: certificate");
  for (size_t i = 0; i < COUNT(want); i++) {
    CK_OBJECT_HANDLE h = i < 2 ? dh : ch, got = 0;
    CK_BYTE buf[16];
    CK_ULONG n = 0;
    CK_ATTRIBUTE a = {want[i].type, buf, sizeof(buf)};
    CK_ATTRIBUTE q[] = {i < 2 ? d[0] : c[0], d[1], want[i]};
    CHECK_RV(f->C_GetAttributeValue(s, h, &a, 1), CKR_OK, "defaults: read");
    CHECK(a.ulValueLen == want[i].ulValueLen &&
              memcmp(buf, want[i].pValue, want[i].ulValueLen) == 0,
          "defaults: attribute 0x%lx, length %lu", want[i].type, a.ulValueLen);
    CHECK_RV(f->C_FindObjectsInit(s, q, 3), CKR_OK, "defaults: find init");
    CHECK_RV(f->C_FindObjects(s, &got, 1, &n), CKR_OK, "defaults: find");
    CHECK_RV(f->C_FindObjectsFinal(s), CKR_OK, "defaults: find final");
    CHECK(n == 1 && got == h, "defaults: not found by 0x%lx", want[i].type);
  }
}

/* A template error has the code that the standard gives it (PKCS#11 v3.2
 * sections 4.1.1, 5.7.6 and 5.1.6). */
static void template_codes(void) {
  static const CK_BYTE value[16] = {5};
  CK_OBJECT_CLASS data = CKO_DATA, odd = 0x7fff1234, pub = CKO_PUBLIC_KEY;
  CK_KEY_TYPE aes = CKK_AES, unknown = 0x7fff1234, vendor = 0x80001234,
              generic = CKK_GENERIC_SECRET, rsa = CKK_RSA;
  CK_BYTE four[4] = {1};
  CK_BYTE modulus[128] = {0xc1};
  modulus[127] = 1;
#define KEY(t) {CKA_CLASS, &secret, sizeof(secret)}, {CKA_KEY_TYPE, &(t), sizeof(t)}
#define VALUE {CKA_VALUE, (CK_VOID_PTR)value, sizeof(value)}
  struct {
    const char *what;
    CK_ATTRIBUTE t[4];
    CK_ULONG n;
    CK_RV want;
  } rows[] = {
      {"CKA_LOCAL", {KEY(aes), VALUE, {CKA_LOCAL, &bTrue, 1}}, 4, CKR_ATTRIBUTE_READ_ONLY},
      {"CKA_ALWAYS_SENSITIVE", {KEY(aes), VALUE, {CKA_ALWAYS_SENSITIVE, &bTrue, 1}}, 4,
       CKR_ATTRIBUTE_READ_ONLY},
      {"CKA_TOKEN of 4 bytes", {{CKA_CLASS, &data, sizeof(data)}, {CKA_TOKEN, four, 4}}, 2,
       CKR_ATTRIBUTE_VALUE_INVALID},
      {"unknown class", {{CKA_CLASS, &odd, sizeof(odd)}}, 1, CKR_ATTRIBUTE_VALUE_INVALID},
      {"unknown key type", {KEY(unknown), VALUE}, 3, CKR_ATTRIBUTE_VALUE_INVALID},
      {"vendor key type", {KEY(vendor), VALUE}, 3, CKR_OK},
      {"CKA_MODULUS on an AES key", {KEY(aes), VALUE, {CKA_MODULUS, modulus, sizeof(modulus)}},
       4, CKR_TEMPLATE_INCONSISTENT},
  };
  CK_OBJECT_HANDLE h = 0;
  for (size_t i = 0; i < COUNT(rows); i++) {
    CK_RV rv = f->C_CreateObject(s, rows[i].t, rows[i].n, &h);
    CHECK(rv == rows[i].want, "create with %s: 0x%lx", rows[i].what, rv);
  }

  CK_MECHANISM gen = {CKM_AES_KEY_GEN, NULL, 0}, sha = {CKM_SHA256, NULL, 0};
  CK_ULONG len = 16;
  CK_ATTRIBUTE g[] = {{CKA_VALUE_LEN, &len, sizeof(len)}, {CKA_LOCAL, &bFalse, 1}};
  CHECK_RV(f->C_GenerateKey(s, &gen, g, 2, &h), CKR_ATTRIBUTE_READ_ONLY,
           "generate with CKA_LOCAL");

  CK_ATTRIBUTE fixed[] = {{CKA_CLASS, &data, sizeof(data)}, {CKA_MODIFIABLE, &bFalse, 1}};
  CK_ATTRIBUTE label = {CKA_LABEL, "new", 3};
  CK_OBJECT_HANDLE copy = 0;
  CHECK_RV(f->C_CreateObject(s, fixed, 2, &h), CKR_OK, "not modifiable: create");
  CHECK_RV(f->C_SetAttributeValue(s, h, &label, 1), CKR_ACTION_PROHIBITED,
           "not modifiable: set");
  CHECK_RV(f->C_CopyObject(s, h, &label, 1, &copy), CKR_ATTRIBUTE_READ_ONLY,
           "not modifiable: copy with a label");
  h = import_key(generic, value, sizeof(value));
  CHECK_RV(f->C_SetAttributeValue(s, h, &(CK_ATTRIBUTE){CKA_SENSITIVE, four, 4}, 1),
           CKR_ATTRIBUTE_VALUE_INVALID, "set CKA_SENSITIVE of 4 bytes");

  CK_ATTRIBUTE p[] = {{CKA_CLASS, &pub, sizeof(pub)},
                      {CKA_KEY_TYPE, &rsa, sizeof(rsa)},
                      {CKA_MODULUS, modulus, sizeof(modulus)},
                      {CKA_PUBLIC_EXPONENT, "\x01\x00\x01", 3}};
  CHECK_RV(f->C_CreateObject(s, p, 4, &h), CKR_OK, "public key: create");
  CHECK_RV(f->C_DigestInit(s, &sha), CKR_OK, "public key: digest init");
  CHECK_RV(f->C_DigestKey(s, h), CKR_KEY_INDIGESTIBLE, "public key: digest");
#undef KEY
#undef VALUE
}

/* A MAC of a wrong length is a length error, a wrong MAC of the right
 * length is not (5.1.6). */
static void mac_length(void) {
  static const CK_BYTE value[32] = {3};
  CK_BYTE msg[16] = {0};
  struct {
    CK_MECHANISM m;
    CK_KEY_TYPE type;
    CK_ULONG key, tag;
  } rows[] = {{{CKM_SHA256_HMAC, NULL, 0}, CKK_GENERIC_SECRET, 32, 32},
              {{CKM_AES_CMAC, NULL, 0}, CKK_AES, 16, 16},
              {{CKM_AES_MAC, NULL, 0}, CKK_AES, 16, 8},
              {{CKM_AES_XCBC_MAC, NULL, 0}, CKK_AES, 16, 16},
              {{CKM_DES3_MAC, NULL, 0}, CKK_DES2, 16, 4},
              {{CKM_POLY1305, NULL, 0}, CKK_POLY1305, 32, 16}};
  for (size_t i = 0; i < COUNT(rows); i++) {
    CK_OBJECT_HANDLE h = import_key(rows[i].type, value, rows[i].key);
    CK_BYTE tag[33];
    CK_ULONG n = sizeof(tag);
    CHECK_RV(f->C_SignInit(s, &rows[i].m, h), CKR_OK, "mac: sign init");
    CHECK_RV(f->C_Sign(s, msg, 16, tag, &n), CKR_OK, "mac: sign");
    CHECK(n == rows[i].tag, "mac %zu: %lu bytes", i, n);
    for (CK_ULONG k = n - 1; k <= n + 1; k++) {
      CK_RV want = k == n ? CKR_OK : CKR_SIGNATURE_LEN_RANGE;
      CHECK_RV(f->C_VerifyInit(s, &rows[i].m, h), CKR_OK, "mac: init");
      CHECK_RV(f->C_Verify(s, msg, 16, tag, k), want, "mac: length");
    }
    tag[0] ^= 1;
    CHECK_RV(f->C_VerifyInit(s, &rows[i].m, h), CKR_OK, "mac: init");
    CHECK_RV(f->C_Verify(s, msg, 16, tag, n), CKR_SIGNATURE_INVALID,
             "mac: wrong tag");
  }
}

/* NSS gives the plain HMAC mechanisms the full MAC length as a parameter. The
 * standard has no parameter there; that one value changes nothing. */
static void hmac_length_parameter(void) {
  static const CK_BYTE value[32] = {3};
  static const struct {
    CK_MECHANISM_TYPE type;
    CK_ULONG len;
  } rows[] = {{CKM_SHA_1_HMAC, 20}, {CKM_SHA256_HMAC, 32}, {CKM_SHA384_HMAC, 48}};
  CK_OBJECT_HANDLE h = import_key(CKK_GENERIC_SECRET, value, sizeof(value));
  CK_BYTE msg[40] = {7};
  for (size_t i = 0; i < COUNT(rows); i++) {
    CK_ULONG len = rows[i].len, n;
    CK_MECHANISM plain = {rows[i].type, NULL, 0}, with = {rows[i].type, &len, sizeof(len)};
    CK_BYTE want[64], got[64];
    n = sizeof(want);
    CHECK_RV(f->C_SignInit(s, &plain, h), CKR_OK, "hmac parameter: plain init");
    CHECK_RV(f->C_Sign(s, msg, sizeof(msg), want, &n), CKR_OK, "hmac parameter: plain sign");
    CHECK_RV(f->C_SignInit(s, &with, h), CKR_OK, "hmac parameter: sign init");
    n = 0;
    CHECK_RV(f->C_Sign(s, msg, sizeof(msg), NULL, &n), CKR_OK, "hmac parameter: length");
    CHECK(n == len, "hmac parameter: length %lu", n);
    n = sizeof(got);
    CHECK_RV(f->C_Sign(s, msg, sizeof(msg), got, &n), CKR_OK, "hmac parameter: sign");
    CHECK(n == len && memcmp(got, want, len) == 0, "hmac parameter: other MAC");
    memset(got, 0, sizeof(got));
    n = sizeof(got);
    CHECK_RV(f->C_SignInit(s, &with, h), CKR_OK, "hmac parameter: parts init");
    CHECK_RV(f->C_SignUpdate(s, msg, 9), CKR_OK, "hmac parameter: part 1");
    CHECK_RV(f->C_SignUpdate(s, msg + 9, sizeof(msg) - 9), CKR_OK, "hmac parameter: part 2");
    CHECK_RV(f->C_SignFinal(s, got, &n), CKR_OK, "hmac parameter: sign final");
    CHECK(n == len && memcmp(got, want, len) == 0, "hmac parameter: other MAC in parts");
    CHECK_RV(f->C_VerifyInit(s, &with, h), CKR_OK, "hmac parameter: verify init");
    CHECK_RV(f->C_Verify(s, msg, sizeof(msg), want, len), CKR_OK, "hmac parameter: verify");
    CHECK_RV(f->C_VerifyInit(s, &with, h), CKR_OK, "hmac parameter: verify parts init");
    CHECK_RV(f->C_VerifyUpdate(s, msg, 9), CKR_OK, "hmac parameter: verify part 1");
    CHECK_RV(f->C_VerifyUpdate(s, msg + 9, sizeof(msg) - 9), CKR_OK, "hmac parameter: verify part 2");
    CHECK_RV(f->C_VerifyFinal(s, want, len), CKR_OK, "hmac parameter: verify final");
    with.ulParameterLen = 4;
    CHECK_RV(f->C_SignInit(s, &with, h), CKR_MECHANISM_PARAM_INVALID, "hmac parameter: 4 bytes");
    CHECK_RV(f->C_VerifyInit(s, &with, h), CKR_MECHANISM_PARAM_INVALID, "hmac parameter: 4 bytes, verify");
    with.ulParameterLen = sizeof(len);
    for (len = rows[i].len - 1; len <= rows[i].len + 1; len += 2) {
      CHECK_RV(f->C_SignInit(s, &with, h), CKR_MECHANISM_PARAM_INVALID, "hmac parameter: other length");
      CHECK_RV(f->C_VerifyInit(s, &with, h), CKR_MECHANISM_PARAM_INVALID, "hmac parameter: other length, verify");
    }
  }
}

/* CKM_AES_GCM and CKM_AES_GMAC take a long IV, up to the 128 bytes of
 * libcrypto. */
static void gcm_iv(void) {
  static const CK_BYTE value[16] = {3};
  CK_OBJECT_HANDLE h = import_key(CKK_AES, value, sizeof(value));
  static CK_BYTE iv[129];
  for (CK_ULONG n = 64; n <= 129; n = n == 65 ? 128 : n + 1) {
    CK_GCM_PARAMS p = {iv, n, n * 8, NULL, 0, 128};
    CK_MECHANISM enc = {CKM_AES_GCM, &p, sizeof(p)};
    CK_MECHANISM mac = {CKM_AES_GMAC, &p, sizeof(p)};
    CK_RV want = n <= 128 ? CKR_OK : CKR_MECHANISM_PARAM_INVALID;
    CK_BYTE ct[32], pt[32];
    CK_ULONG cn = sizeof(ct), pn = sizeof(pt);
    CHECK_RV(f->C_EncryptInit(s, &enc, h), want, "gcm iv: init");
    CHECK_RV(f->C_SignInit(s, &mac, h), want, "gmac iv: init");
    if (want != CKR_OK) break;
    CHECK_RV(f->C_Encrypt(s, (CK_BYTE_PTR) "msg", 3, ct, &cn), CKR_OK,
             "gcm iv: encrypt");
    CHECK_RV(f->C_DecryptInit(s, &enc, h), CKR_OK, "gcm iv: decrypt init");
    CHECK_RV(f->C_Decrypt(s, ct, cn, pt, &pn), CKR_OK, "gcm iv: decrypt");
    CHECK(pn == 3 && memcmp(pt, "msg", 3) == 0, "gcm iv: wrong text");
    cn = sizeof(ct);
    CHECK_RV(f->C_Sign(s, (CK_BYTE_PTR) "msg", 3, ct, &cn), CKR_OK,
             "gmac iv: sign");
  }
}

/* A too large object and a full store answer CKR_DEVICE_MEMORY, and the
 * store serves on. Only a store on disk has limits. */
static void store_limits(void) {
  static CK_BYTE value[300000];
  char dir[] = "/tmp/haskoki-client-rules-XXXXXX", cfg[64];
  CK_OBJECT_CLASS data = CKO_DATA;
  CK_SLOT_ID slot;
  CK_ULONG n = 1, made = 0;
  CK_OBJECT_HANDLE h, last = 0;
  CK_RV rv = CKR_OK;
  CK_ATTRIBUTE t[] = {{CKA_CLASS, &data, sizeof(data)},
                      {CKA_TOKEN, &bTrue, sizeof(bTrue)},
                      {CKA_VALUE, value, sizeof(value)}};
  FILE *out;
  CHECK(mkdtemp(dir) != NULL, "limits: mkdtemp");
  snprintf(cfg, sizeof(cfg), "%s/c.toml", dir);
  out = fopen(cfg, "w");
  if (out == NULL) {
    CHECK(0, "limits: config file");
    return;
  }
  fprintf(out, "schema_version = 1\n[storage]\nkind = \"sqlite\"\n"
               "path = \"%s/t.sqlite\"\n", dir);
  fclose(out);
  setenv("HASKOKI_CONFIG", cfg, 1);
  CHECK_RV(f->C_Initialize(NULL), CKR_OK, "limits: initialize");
  CHECK_RV(f->C_GetSlotList(CK_TRUE, &slot, &n), CKR_OK, "limits: slots");
  CHECK_RV(f->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL,
                            NULL, &s), CKR_OK, "limits: session");
  CHECK_RV(f->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4), CKR_OK,
           "limits: login");
  CHECK_RV(f->C_CreateObject(s, t, COUNT(t), &h), CKR_DEVICE_MEMORY,
           "limits: large object");
  t[2].ulValueLen = 90000;
  while (made < 200 && (rv = f->C_CreateObject(s, t, COUNT(t), &h)) == CKR_OK) {
    last = h;
    made++;
  }
  CHECK_RV(rv, CKR_DEVICE_MEMORY, "limits: full store");
  CHECK(made > 0 && made < 200, "limits: %lu objects", made);
  CHECK_RV(f->C_DestroyObject(s, last), CKR_OK, "limits: destroy");
  CHECK_RV(f->C_CreateObject(s, t, COUNT(t), &h), CKR_OK, "limits: room again");
  CHECK_RV(f->C_Finalize(NULL), CKR_OK, "limits: finalize");
}

/* An EC mechanism names the fields, the curve forms and the point forms
 * that it takes (6.3). */
static void ec_flags(CK_SLOT_ID slot) {
  static const CK_FLAGS all = CKF_EC_F_P | CKF_EC_F_2M | CKF_EC_ECPARAMETERS |
                              CKF_EC_OID | CKF_EC_UNCOMPRESS |
                              CKF_EC_COMPRESS | CKF_EC_CURVENAME;
  static const CK_FLAGS ec =
      CKF_EC_F_P | CKF_EC_F_2M | CKF_EC_OID | CKF_EC_UNCOMPRESS;
  struct {
    CK_MECHANISM_TYPE m;
    CK_FLAGS want;
  } rows[] = {{CKM_EC_KEY_PAIR_GEN, ec},
              {CKM_ECDSA, ec},
              {CKM_ECDH1_DERIVE, ec | CKF_EC_COMPRESS},
              {CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
               CKF_EC_F_P | CKF_EC_OID | CKF_EC_CURVENAME},
              {CKM_EDDSA, CKF_EC_F_P | CKF_EC_OID | CKF_EC_CURVENAME},
              {CKM_RSA_PKCS, 0}};
  for (size_t i = 0; i < COUNT(rows); i++) {
    CK_MECHANISM_INFO info;
    CHECK_RV(f->C_GetMechanismInfo(slot, rows[i].m, &info), CKR_OK, "ec info");
    CHECK((info.flags & all) == rows[i].want, "ec flags of 0x%lx: 0x%lx",
          rows[i].m, info.flags);
  }
}

/* CKA_WRAP_TEMPLATE and its relatives (5.18.3 to 5.18.7): stored, read
 * back by the rules of C_GetAttributeValue on each level, and obeyed. */
static void key_templates(CK_FUNCTION_LIST_3_2_PTR f32) {
  static const CK_BYTE v[32] = {9};
  CK_KEY_TYPE aes = CKK_AES;
  CK_ULONG set = CKP_ML_KEM_768, len = 32, n;
  CK_ATTRIBUTE wt[] = {{CKA_CLASS, &secret, sizeof(secret)},
                       {CKA_KEY_TYPE, &aes, sizeof(aes)}};
  CK_ATTRIBUTE ut[] = {{CKA_EXTRACTABLE, &bFalse, 1},
                       {CKA_LABEL, (void *)"tmpl", 4}};
  CK_ATTRIBUTE loop[] = {{CKA_WRAP_TEMPLATE, NULL, 0}};
  CK_ATTRIBUTE many[65];
  CK_ATTRIBUTE key[] = {{CKA_CLASS, &secret, sizeof(secret)},
                        {CKA_KEY_TYPE, &aes, sizeof(aes)},
                        {CKA_VALUE, (void *)v, sizeof(v)},
                        {CKA_DERIVE, &bTrue, 1},
                        {CKA_WRAP_TEMPLATE, wt, sizeof(wt)},
                        {CKA_UNWRAP_TEMPLATE, ut, sizeof(ut)},
                        {CKA_DERIVE_TEMPLATE, ut, sizeof(ut)}};
  CK_ATTRIBUTE child[] = {{CKA_CLASS, &secret, sizeof(secret)},
                          {CKA_KEY_TYPE, &aes, sizeof(aes)},
                          {CKA_VALUE_LEN, &len, sizeof(len)},
                          {CKA_EXTRACTABLE, &bTrue, 1}};
  CK_MECHANISM kwp = {CKM_AES_KEY_WRAP_KWP, NULL, 0};
  CK_MECHANISM sha = {CKM_SHA256_KEY_DERIVATION, NULL, 0};
  CK_MECHANISM gen = {CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0};
  CK_MECHANISM kem = {CKM_ML_KEM, NULL, 0};
  CK_OBJECT_HANDLE w = 0, h = 0, pub = 0, prv = 0, found[2];
  CK_BYTE blob[64], label[8], ct[2048];
  CK_BBOOL b = CK_TRUE;
  CK_OBJECT_CLASS gotClass = 0;
  CK_KEY_TYPE gotType = 0;
  CK_ATTRIBUTE in[2], out = {CKA_WRAP_TEMPLATE, NULL, 0};
  CK_OBJECT_HANDLE a = import_key(CKK_AES, v, sizeof(v));
  CK_OBJECT_HANDLE g = import_key(CKK_GENERIC_SECRET, v, sizeof(v));

  CHECK_RV(f->C_CreateObject(s, key, COUNT(key), &w), CKR_OK, "templates: key");
  /* Reading: the size, then type and size of each attribute, then all. */
  CHECK_RV(f->C_GetAttributeValue(s, w, &out, 1), CKR_OK, "templates: size");
  CHECK(out.ulValueLen == sizeof(wt), "templates: size %lu",
        (unsigned long)out.ulValueLen);
  memset(in, 0, sizeof(in));
  out.pValue = in;
  CHECK_RV(f->C_GetAttributeValue(s, w, &out, 1), CKR_OK, "templates: types");
  CHECK(in[0].type == CKA_CLASS && in[0].ulValueLen == sizeof(secret) &&
            in[1].type == CKA_KEY_TYPE && in[1].ulValueLen == sizeof(aes),
        "templates: types and sizes");
  in[0].pValue = &gotClass;
  in[1].pValue = &gotType;
  CHECK_RV(f->C_GetAttributeValue(s, w, &out, 1), CKR_OK, "templates: values");
  CHECK(gotClass == secret && gotType == aes, "templates: values");
  in[0].ulValueLen = 1;
  CHECK_RV(f->C_GetAttributeValue(s, w, &out, 1), CKR_BUFFER_TOO_SMALL,
           "templates: short value");
  CHECK(in[0].ulValueLen == CK_UNAVAILABLE_INFORMATION &&
            in[1].ulValueLen == sizeof(aes),
        "templates: short value, sizes");
  if (!proxied()) { /* The proxy 0.3.1 answers CKR_HOST_MEMORY. */
    out.ulValueLen = sizeof(in[0]);
    CHECK_RV(f->C_GetAttributeValue(s, w, &out, 1), CKR_BUFFER_TOO_SMALL,
             "templates: short array");
    CHECK(out.ulValueLen == CK_UNAVAILABLE_INFORMATION,
          "templates: short array, size");
  }
  CHECK_RV(f->C_FindObjectsInit(s, &key[4], 1), CKR_OK, "templates: init");
  CHECK_RV(f->C_FindObjects(s, found, 2, &n), CKR_OK, "templates: find");
  CHECK(n == 1 && found[0] == w, "templates: found %lu", (unsigned long)n);
  CHECK_RV(f->C_FindObjectsFinal(s), CKR_OK, "templates: final");
  /* A key without one has an empty one. */
  out.pValue = NULL;
  CHECK_RV(f->C_GetAttributeValue(s, a, &out, 1), CKR_OK, "templates: none");
  CHECK(out.ulValueLen == 0, "templates: none, size");

  n = sizeof(blob);
  CHECK_RV(f->C_WrapKey(s, &kwp, w, g, blob, &n), CKR_KEY_HANDLE_INVALID,
           "templates: wrap another type");
  CHECK_RV(f->C_WrapKey(s, &kwp, w, a, blob, &n), CKR_OK, "templates: wrap");
  CHECK_RV(f->C_UnwrapKey(s, &kwp, w, blob, n, child, 2, &h), CKR_OK,
           "templates: unwrap");
  CHECK(read_attr(h, CKA_EXTRACTABLE, &b, 1) == 1 && !b &&
            read_attr(h, CKA_LABEL, label, sizeof(label)) == 4 &&
            memcmp(label, "tmpl", 4) == 0,
        "templates: unwrapped key");
  child[2] = child[3];
  CHECK_RV(f->C_UnwrapKey(s, &kwp, w, blob, n, child, 3, &h),
           CKR_TEMPLATE_INCONSISTENT, "templates: unwrap, conflict");
  child[2].type = CKA_VALUE_LEN;
  child[2].pValue = &len;
  child[2].ulValueLen = sizeof(len);
  b = CK_TRUE;
  key[1].pValue = &generic;
  CHECK_RV(f->C_CreateObject(s, key, COUNT(key), &w), CKR_OK,
           "templates: generic secret");
  CHECK_RV(f->C_DeriveKey(s, &sha, w, child, 3, &h), CKR_OK,
           "templates: derive");
  CHECK(read_attr(h, CKA_EXTRACTABLE, &b, 1) == 1 && !b,
        "templates: derived key");
  CHECK_RV(f->C_DeriveKey(s, &sha, w, child, 4, &h), CKR_TEMPLATE_INCONSISTENT,
           "templates: derive, conflict");
  /* The proxy 0.3.1 sends the pointers in these two templates as they are,
   * and its daemon crashes. */
  if (proxied()) return;
  if (f32 != NULL) {
    CK_ATTRIBUTE pt[] = {{CKA_PARAMETER_SET, &set, sizeof(set)},
                         {CKA_ENCAPSULATE_TEMPLATE, ut, sizeof(ut)}};
    CK_ATTRIBUTE st[] = {{CKA_DECAPSULATE_TEMPLATE, ut, sizeof(ut)}};
    CHECK_RV(f->C_GenerateKeyPair(s, &gen, pt, 2, st, 1, &pub, &prv), CKR_OK,
             "templates: key pair");
    n = sizeof(ct);
    CHECK_RV(f32->C_EncapsulateKey(s, &kem, pub, child, 4, ct, &n, &h),
             CKR_TEMPLATE_INCONSISTENT, "templates: encapsulate, conflict");
    CHECK_RV(f32->C_EncapsulateKey(s, &kem, pub, child, 3, ct, &n, &h), CKR_OK,
             "templates: encapsulate");
    b = CK_TRUE;
    CHECK(read_attr(h, CKA_EXTRACTABLE, &b, 1) == 1 && !b,
          "templates: encapsulated key");
    CHECK_RV(f32->C_DecapsulateKey(s, &kem, prv, child, 4, ct, n, &h),
             CKR_TEMPLATE_INCONSISTENT, "templates: decapsulate, conflict");
    CHECK_RV(f32->C_DecapsulateKey(s, &kem, prv, child, 3, ct, n, &h), CKR_OK,
             "templates: decapsulate");
  }
  /* What is no array of attributes, or has no end, is refused. */
  loop[0].pValue = loop;
  loop[0].ulValueLen = sizeof(loop);
  key[4].pValue = loop;
  key[4].ulValueLen = sizeof(loop);
  CHECK_RV(f->C_CreateObject(s, key, 5, &h), CKR_ATTRIBUTE_VALUE_INVALID,
           "templates: contains itself");
  for (size_t i = 0; i < COUNT(many); i++) many[i] = ut[0];
  key[4].pValue = many;
  key[4].ulValueLen = sizeof(many);
  CHECK_RV(f->C_CreateObject(s, key, 5, &h), CKR_ATTRIBUTE_VALUE_INVALID,
           "templates: 65 attributes");
  key[4].ulValueLen = sizeof(many[0]) + 1;
  CHECK_RV(f->C_CreateObject(s, key, 5, &h), CKR_ATTRIBUTE_VALUE_INVALID,
           "templates: odd size");
  many[0].pValue = NULL;
  key[4].ulValueLen = sizeof(many[0]);
  CHECK_RV(f->C_CreateObject(s, key, 5, &h), CKR_ATTRIBUTE_VALUE_INVALID,
           "templates: size without a value");
}

/* CKA_WRAP_WITH_TRUSTED: only a key that the SO made trusted wraps it. */
static void wrap_with_trusted(void) {
  static const CK_BYTE v[32] = {8};
  CK_ATTRIBUTE on = {CKA_WRAP_WITH_TRUSTED, &bTrue, 1};
  CK_ATTRIBUTE off = {CKA_WRAP_WITH_TRUSTED, &bFalse, 1};
  CK_ATTRIBUTE trusted = {CKA_TRUSTED, &bTrue, 1};
  CK_MECHANISM kwp = {CKM_AES_KEY_WRAP_KWP, NULL, 0};
  CK_OBJECT_HANDLE w = import_key(CKK_AES, v, sizeof(v));
  CK_OBJECT_HANDLE k = import_key(CKK_AES, v, sizeof(v)), copy = 0;
  CK_BYTE blob[64];
  CK_ULONG n = sizeof(blob);
  CK_BBOOL b = CK_FALSE;
  CHECK_RV(f->C_SetAttributeValue(s, k, &on, 1), CKR_OK, "trusted: set");
  CHECK(read_attr(k, CKA_WRAP_WITH_TRUSTED, &b, 1) == 1 && b, "trusted: read");
  CHECK_RV(f->C_SetAttributeValue(s, k, &off, 1), CKR_ATTRIBUTE_READ_ONLY,
           "trusted: unset");
  CHECK_RV(f->C_CopyObject(s, k, &off, 1, &copy), CKR_ATTRIBUTE_READ_ONLY,
           "trusted: copy without");
  CHECK_RV(f->C_WrapKey(s, &kwp, w, k, blob, &n), CKR_KEY_NOT_WRAPPABLE,
           "trusted: wrap with an untrusted key");
  CHECK_RV(f->C_SetAttributeValue(s, w, &trusted, 1), CKR_ATTRIBUTE_READ_ONLY,
           "trusted: by the user");
  CHECK_RV(f->C_Logout(s), CKR_OK, "trusted: logout");
  CHECK_RV(f->C_Login(s, CKU_SO, (CK_UTF8CHAR_PTR) "5678", 4), CKR_OK,
           "trusted: SO");
  CHECK_RV(f->C_SetAttributeValue(s, w, &trusted, 1), CKR_OK,
           "trusted: by the SO");
  CHECK_RV(f->C_Logout(s), CKR_OK, "trusted: SO logout");
  CHECK_RV(f->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4), CKR_OK,
           "trusted: user");
  n = sizeof(blob);
  CHECK_RV(f->C_WrapKey(s, &kwp, w, k, blob, &n), CKR_OK,
           "trusted: wrap with a trusted key");
}

/* The profiles that the token claims, in the order of their numbers. */
static CK_ULONG claimed(CK_ULONG *ids, CK_ULONG cap, CK_OBJECT_HANDLE *first) {
  CK_OBJECT_CLASS profile = CKO_PROFILE;
  CK_ATTRIBUTE t = {CKA_CLASS, &profile, sizeof(profile)};
  CK_OBJECT_HANDLE h[16];
  CK_ULONG n = 0;
  CHECK_RV(f->C_FindObjectsInit(s, &t, 1), CKR_OK, "profiles: find init");
  CHECK_RV(f->C_FindObjects(s, h, cap, &n), CKR_OK, "profiles: find");
  CHECK_RV(f->C_FindObjectsFinal(s), CKR_OK, "profiles: find final");
  for (CK_ULONG i = 0; i < n; i++)
    CHECK(read_attr(h[i], CKA_PROFILE_ID, &ids[i], sizeof(ids[i])) ==
              sizeof(ids[i]), "profiles: no id");
  *first = h[0];
  return n;
}

/* Profile objects (4.7) are there without a login and read-only. The one for
 * public certificates holds only while all certificates are public. */
static void profiles(void) {
  static const CK_ULONG all[] = {
      CKP_BASELINE_PROVIDER, CKP_EXTENDED_PROVIDER, CKP_AUTHENTICATION_TOKEN,
      CKP_PUBLIC_CERTIFICATES_TOKEN};
  static const CK_ATTRIBUTE_TYPE no[] = {CKA_PRIVATE, CKA_MODIFIABLE,
                                         CKA_COPYABLE, CKA_DESTROYABLE};
  CK_ULONG ids[16] = {0}, n;
  CK_OBJECT_CLASS profile = CKO_PROFILE, cert = CKO_CERTIFICATE;
  CK_CERTIFICATE_TYPE x509 = CKC_X_509;
  CK_OBJECT_HANDLE h = 0, c = 0, copy = 0;
  CK_BBOOL b = CK_FALSE;
  CK_ATTRIBUTE label = {CKA_LABEL, (void *)"x", 1};
  CK_ATTRIBUTE mine[] = {{CKA_CLASS, &profile, sizeof(profile)},
                         {CKA_PROFILE_ID, &ids[15], sizeof(ids[15])}};
  CK_ATTRIBUTE ct[] = {{CKA_CLASS, &cert, sizeof(cert)},
                       {CKA_CERTIFICATE_TYPE, &x509, sizeof(x509)},
                       {CKA_SUBJECT, (void *)"s", 1},
                       {CKA_VALUE, (void *)"v", 1},
                       {CKA_TOKEN, &bTrue, sizeof(bTrue)},
                       {CKA_PRIVATE, &bTrue, sizeof(bTrue)}};
  CHECK_RV(f->C_CreateObject(s, mine, COUNT(mine), &h),
           CKR_ATTRIBUTE_VALUE_INVALID, "profiles: create");
  CHECK_RV(f->C_CreateObject(s, ct, COUNT(ct), &c), CKR_OK,
           "profiles: private certificate");
  n = claimed(ids, 16, &h);
  CHECK(n == COUNT(all) - 1 && ids[2] == CKP_AUTHENTICATION_TOKEN,
        "profiles: %lu with a private certificate", (unsigned long)n);
  CHECK_RV(f->C_DestroyObject(s, c), CKR_OK, "profiles: destroy certificate");
  CHECK_RV(f->C_Logout(s), CKR_OK, "profiles: logout");
  n = claimed(ids, 16, &h);
  CHECK(n == COUNT(all) && memcmp(ids, all, sizeof(all)) == 0,
        "profiles: %lu without a login", (unsigned long)n);
  CHECK(read_attr(h, CKA_TOKEN, &b, 1) == 1 && b, "profiles: CKA_TOKEN");
  for (size_t i = 0; i < COUNT(no); i++) {
    b = CK_TRUE;
    CHECK(read_attr(h, no[i], &b, 1) == 1 && !b, "profiles: flag %lu",
          (unsigned long)i);
  }
  CHECK_RV(f->C_SetAttributeValue(s, h, &label, 1), CKR_ACTION_PROHIBITED,
           "profiles: set");
  CHECK_RV(f->C_CopyObject(s, h, NULL, 0, &copy), CKR_ACTION_PROHIBITED,
           "profiles: copy");
  CHECK_RV(f->C_DestroyObject(s, h), CKR_ACTION_PROHIBITED,
           "profiles: destroy");
}

/* C_GetInfo has the version of the function list that it belongs to; the
 * library, the slot and the token have the version of the release. */
static void versions(void *so, CK_SLOT_ID slot) {
  CK_C_GetInterface get;
  CK_VERSION v[] = {{2, 40}, {3, 0}, {3, 1}, {3, 2}};
  CK_TOKEN_INFO token;
  CK_SLOT_INFO info;
  *(void **)(&get) = dlsym(so, "C_GetInterface");
  CHECK_RV(f->C_GetTokenInfo(slot, &token), CKR_OK, "versions: token");
  CHECK_RV(f->C_GetSlotInfo(slot, &info), CKR_OK, "versions: slot");
  for (size_t i = 0; i < COUNT(v); i++) {
    CK_INTERFACE_PTR face = NULL;
    CK_INFO got;
    if (i > 0)
      CHECK_RV(get((CK_UTF8CHAR_PTR) "PKCS 11", &v[i], &face, 0), CKR_OK,
               "versions: interface");
    if (i > 0 && face == NULL) continue;
    CHECK_RV((i == 0 ? f : (CK_FUNCTION_LIST_PTR)face->pFunctionList)
                 ->C_GetInfo(&got),
             CKR_OK, "versions: info");
    CHECK(memcmp(&got.cryptokiVersion, &v[i], sizeof(v[i])) == 0,
          "versions: %d.%d in the list of %d.%d", got.cryptokiVersion.major,
          got.cryptokiVersion.minor, v[i].major, v[i].minor);
    CHECK(memcmp(&got.libraryVersion, &token.firmwareVersion, 2) == 0 &&
              memcmp(&got.libraryVersion, &info.firmwareVersion, 2) == 0,
          "versions: library, token and slot differ");
  }
}

int main(int argc, char **argv) {
  void *so;
  CK_C_GetFunctionList getList;
  CK_SLOT_ID slots[16];
  CK_ULONG n = COUNT(slots);

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  so = dlopen(argv[1], RTLD_NOW);
  if (so == NULL) {
    fprintf(stderr, "dlopen: %s\n", dlerror());
    return 2;
  }
  *(void **)(&getList) = dlsym(so, "C_GetFunctionList");
  if (getList == NULL || getList(&f) != CKR_OK ||
      f->C_Initialize(NULL) != CKR_OK ||
      f->C_GetSlotList(CK_TRUE, slots, &n) != CKR_OK || n == 0 ||
      f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL,
                       NULL, &s) != CKR_OK ||
      f->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4) != CKR_OK) {
    printf("FAIL: setup\n");
    return 1;
  }
  tls_master();
  ike();
  unused_handles();
  unwrap_private();
  rsa_pair();
  rsa_empty_data();
  pss_salt();
  des2_key();
  ctr_bits();
  check_value();
  public_key_info();
  unique_id();
  empty_date();
  set_token();
  x509_range();
  unwrapped_length();
  unwrap_type_mismatch();
  object_defaults();
  template_codes();
  mac_length();
  hmac_length_parameter();
  gcm_iv();
  ec_flags(slots[0]);
  {
    CK_C_GetInterface get;
    CK_VERSION v32 = {3, 2};
    CK_INTERFACE_PTR face = NULL;
    *(void **)(&get) = dlsym(so, "C_GetInterface");
    if (get == NULL || get((CK_UTF8CHAR_PTR) "PKCS 11", &v32, &face, 0) != CKR_OK)
      face = NULL;
    key_templates(face ? (CK_FUNCTION_LIST_3_2_PTR)face->pFunctionList : NULL);
  }
  wrap_with_trusted();
  profiles();
  if (!proxied()) versions(so, slots[0]);
  CHECK_RV(f->C_Finalize(NULL), CKR_OK, "finalize");
  if (proxied()) /* The daemon keeps its own store and configuration. */
    printf("topology: store limits: direct only\n");
  else
    store_limits();
  if (g_failures != 0) {
    printf("consumer_client_rules: %d FAILURES\n", g_failures);
    return 1;
  }
  printf("consumer_client_rules: all checks passed\n");
  return 0;
}
