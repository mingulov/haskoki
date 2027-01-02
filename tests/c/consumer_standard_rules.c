/* tests/c/consumer_standard_rules.c - answers that PKCS#11 v3.2 fixes and
 * that pkcs11-check lists as "expected to fail" when they differ.
 *
 * Each leg names its section. A derived value is compared with one that
 * the leg makes from the raw secret with C_Digest or C_Sign.
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_standard_rules <path-to-libhaskoki.so>
 */
#define _GNU_SOURCE

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HSK_PRELUDE_QUIET_CHECK
#include "prelude.h"

static int g_failures = 0;

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define ATTR(type, v) {type, &(v), sizeof(v)}
#define WANT(rv, want, ...) want_rv(rv, want, #want, __VA_ARGS__)

static CK_FUNCTION_LIST_3_2_PTR f;
static CK_SESSION_HANDLE s;
static CK_SLOT_ID slot[8];
static CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
static CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY, publicClass = CKO_PUBLIC_KEY,
                       privateClass = CKO_PRIVATE_KEY, dataClass = CKO_DATA;
static CK_KEY_TYPE genericType = CKK_GENERIC_SECRET, aesType = CKK_AES,
                   desType = CKK_DES, des3Type = CKK_DES3, ecType = CKK_EC;
static CK_BYTE p256[] = {6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
static CK_BYTE secret32[32];

static void want_rv(CK_RV rv, CK_RV want, const char *name, const char *fmt, ...) {
  char what[200];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(what, sizeof what, fmt, ap);
  va_end(ap);
  CHECK(rv == want, "%s: 0x%lx, want %s", what, (unsigned long)rv, name);
}

static CK_OBJECT_HANDLE secret(CK_KEY_TYPE type, const void *v, CK_ULONG n) {
  CK_OBJECT_HANDLE h = 0;
  CK_ATTRIBUTE t[] = {ATTR(CKA_CLASS, secretClass), ATTR(CKA_KEY_TYPE, type),
                      {CKA_VALUE, (void *)v, n}, ATTR(CKA_DERIVE, yes),
                      ATTR(CKA_SIGN, yes), ATTR(CKA_WRAP, yes), ATTR(CKA_UNWRAP, yes),
                      ATTR(CKA_ENCRYPT, yes), ATTR(CKA_DECRYPT, yes),
                      ATTR(CKA_SENSITIVE, no), ATTR(CKA_EXTRACTABLE, yes)};
  CHECK(f->C_CreateObject(s, t, COUNT(t), &h) == CKR_OK, "a secret key of type 0x%lx", type);
  return h;
}

static CK_ULONG value_of(CK_OBJECT_HANDLE h, CK_ATTRIBUTE_TYPE type, CK_BYTE *out, CK_ULONG n) {
  CK_ATTRIBUTE a = {type, out, n};
  return f->C_GetAttributeValue(s, h, &a, 1) == CKR_OK ? a.ulValueLen : 0;
}

/* One readable key; type 0 and len 0 leave the attribute out. */
static CK_RV derive(CK_MECHANISM *m, CK_OBJECT_HANDLE base, CK_KEY_TYPE *type,
                    CK_ULONG len, CK_OBJECT_HANDLE *h) {
  CK_ATTRIBUTE t[5] = {ATTR(CKA_SENSITIVE, no), ATTR(CKA_EXTRACTABLE, yes),
                       ATTR(CKA_CLASS, secretClass)};
  CK_ULONG n = 3;
  if (type != NULL) t[n++] = (CK_ATTRIBUTE){CKA_KEY_TYPE, type, sizeof(*type)};
  if (len != 0) t[n++] = (CK_ATTRIBUTE){CKA_VALUE_LEN, &len, sizeof(len)};
  *h = 0;
  return f->C_DeriveKey(s, m, base, t, n, h);
}

static CK_ULONG digest(CK_MECHANISM_TYPE type, const CK_BYTE *in, CK_ULONG n, CK_BYTE *out) {
  CK_MECHANISM m = {type, NULL_PTR, 0};
  CK_ULONG outLen = 64;
  f->C_DigestInit(s, &m);
  return f->C_Digest(s, (CK_BYTE *)in, n, out, &outLen) == CKR_OK ? outLen : 0;
}

static CK_OBJECT_HANDLE ec_pair(CK_BYTE *point, CK_ULONG *pointLen, CK_OBJECT_HANDLE *pub) {
  CK_MECHANISM m = {CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0};
  CK_ATTRIBUTE pubT[] = {{CKA_EC_PARAMS, p256, sizeof p256}, ATTR(CKA_VERIFY, yes)};
  CK_ATTRIBUTE prvT[] = {ATTR(CKA_DERIVE, yes), ATTR(CKA_SIGN, yes), ATTR(CKA_SENSITIVE, no),
                         ATTR(CKA_EXTRACTABLE, yes)};
  CK_OBJECT_HANDLE prv = 0;
  CHECK(f->C_GenerateKeyPair(s, &m, pubT, 2, prvT, 4, pub, &prv) == CKR_OK, "an EC pair");
  *pointLen = value_of(*pub, CKA_EC_POINT, point, *pointLen);
  return prv;
}

/* 6.43.2 to 6.43.7, 6.20 to 6.23: without a length, a key type has to have
 * one of its own. */
static void leg_length_of_a_type(void) {
  CK_OBJECT_HANDLE base = secret(CKK_GENERIC_SECRET, secret32, 32), h;
  CK_KEY_DERIVATION_STRING_DATA data = {secret32, 32};
  CK_EXTRACT_PARAMS bit = 8;
  struct { CK_MECHANISM m; const char *name; CK_ULONG natural; } row[] = {
      {{CKM_CONCATENATE_BASE_AND_KEY, &base, sizeof base}, "base and key", 64},
      {{CKM_CONCATENATE_BASE_AND_DATA, &data, sizeof data}, "base and data", 64},
      {{CKM_CONCATENATE_DATA_AND_BASE, &data, sizeof data}, "data and base", 64},
      {{CKM_XOR_BASE_AND_DATA, &data, sizeof data}, "XOR", 32},
      {{CKM_EXTRACT_KEY_FROM_KEY, &bit, sizeof bit}, "extract", 0},
      {{CKM_SHAKE_128_KEY_DERIVATION, NULL_PTR, 0}, "SHAKE128", 0},
      {{CKM_SHAKE_256_KEY_DERIVATION, NULL_PTR, 0}, "SHAKE256", 0},
      {{CKM_SHA256_KEY_DERIVATION, NULL_PTR, 0}, "SHA-256", 32}};
  for (unsigned i = 0; i < COUNT(row); i++) {
    CK_BYTE v[64], odd = 1;
    CK_ULONG n;
    /* NSS joins the secrets of a hybrid TLS handshake like this. SHAKE
     * has no length of its own, and a part of a key needs one. */
    CK_RV open = row[i].natural == 0 ? CKR_TEMPLATE_INCOMPLETE : CKR_OK;
    CK_KEY_TYPE any[] = {CKK_GENERIC_SECRET, CKK_HKDF};
    for (unsigned k = 0; k < 2; k++) {
      WANT(derive(&row[i].m, base, &any[k], 0, &h), open, "%s, type 0x%lx without a length",
           row[i].name, any[k]);
      if (open == CKR_OK)
        CHECK(value_of(h, CKA_VALUE, v, 64) == row[i].natural, "%s, type 0x%lx has all bytes",
              row[i].name, any[k]);
    }
    WANT(derive(&row[i].m, base, &aesType, 0, &h), CKR_TEMPLATE_INCOMPLETE,
         "%s, AES without a length", row[i].name);
    WANT(derive(&row[i].m, base, &desType, 0, &h), CKR_OK, "%s, DES without a length", row[i].name);
    CHECK(value_of(h, CKA_VALUE, v, 32) == 8, "%s, DES has 8 bytes", row[i].name);
    WANT(derive(&row[i].m, base, &des3Type, 0, &h), CKR_OK, "%s, DES3 without a length", row[i].name);
    n = value_of(h, CKA_VALUE, v, 32);
    for (CK_ULONG k = 0; k < n; k++) odd &= (CK_BYTE)__builtin_parity(v[k]);
    CHECK(n == 24 && odd, "%s, DES3 has 24 bytes with parity", row[i].name);
  }
}

/* 6.20.5 and its like: "another secret key", of any type. */
static void leg_digest_of_any_key(void) {
  static const struct { CK_MECHANISM_TYPE kdf, hash; } row[] = {
      {CKM_MD5_KEY_DERIVATION, CKM_MD5}, {CKM_SHA1_KEY_DERIVATION, CKM_SHA_1},
      {CKM_SHA256_KEY_DERIVATION, CKM_SHA256}, {CKM_SHA512_KEY_DERIVATION, CKM_SHA512},
      {CKM_SHA3_256_KEY_DERIVATION, CKM_SHA3_256}};
  CK_OBJECT_HANDLE base[] = {secret(CKK_AES, secret32, 32), secret(CKK_CHACHA20, secret32, 32),
                             secret(CKK_SHA256_HMAC, secret32, 32)}, h;
  for (unsigned i = 0; i < COUNT(row); i++)
    for (unsigned k = 0; k < COUNT(base); k++) {
      CK_MECHANISM m = {row[i].kdf, NULL_PTR, 0};
      CK_BYTE got[64], hash[64];
      CK_ULONG n = digest(row[i].hash, secret32, 32, hash);
      WANT(derive(&m, base[k], NULL, 0, &h), CKR_OK, "digest 0x%lx of key %u", row[i].kdf, k);
      CHECK(value_of(h, CKA_VALUE, got, 64) == n && memcmp(got, hash, n) == 0,
            "digest 0x%lx of key %u has the digest's value", row[i].kdf, k);
    }
}

/* 5.1.6: CKR_MECHANISM_PARAM_INVALID is for parameters. */
static void leg_missing_parameters(void) {
  static const CK_MECHANISM_TYPE row[] = {
      CKM_CONCATENATE_BASE_AND_KEY, CKM_CONCATENATE_BASE_AND_DATA, CKM_CONCATENATE_DATA_AND_BASE,
      CKM_XOR_BASE_AND_DATA, CKM_EXTRACT_KEY_FROM_KEY, CKM_HKDF_DERIVE, CKM_HKDF_DATA,
      CKM_TLS12_KDF, CKM_SSL3_MASTER_KEY_DERIVE, CKM_TLS12_MASTER_KEY_DERIVE,
      CKM_TLS12_KEY_AND_MAC_DERIVE, CKM_IKE_PRF_DERIVE, CKM_IKE1_PRF_DERIVE,
      CKM_IKE2_PRF_PLUS_DERIVE, CKM_SP800_108_COUNTER_KDF};
  CK_BYTE fixed[48] = {3, 3};
  CK_OBJECT_HANDLE base = secret(CKK_GENERIC_SECRET, secret32, 32), h,
                   master = secret(CKK_GENERIC_SECRET, fixed, 48);
  for (unsigned i = 0; i < COUNT(row); i++) {
    CK_MECHANISM m = {row[i], NULL_PTR, 0};
    CK_BBOOL tls = row[i] == CKM_SSL3_MASTER_KEY_DERIVE || row[i] == CKM_TLS12_MASTER_KEY_DERIVE ||
                   row[i] == CKM_TLS12_KEY_AND_MAC_DERIVE;
    WANT(derive(&m, tls ? master : base, &genericType, 16, &h), CKR_MECHANISM_PARAM_INVALID,
         "0x%lx without its parameters", row[i]);
  }
}

/* 6.64.3, case 3: prf(baseKey, hNewKey | Ni | Nr). */
static void leg_ike_rekey(void) {
  CK_BYTE ni[16], nr[20], shared[32], text[68], got[64], mac[64];
  CK_ULONG n = 64;
  CK_MECHANISM hmac = {CKM_SHA256_HMAC, NULL_PTR, 0};
  CK_OBJECT_HANDLE base, fresh, h;
  CK_IKE_PRF_DERIVE_PARAMS p = {CKM_SHA256_HMAC, CK_FALSE, CK_TRUE, ni, 16, nr, 20, 0};
  CK_MECHANISM m = {CKM_IKE_PRF_DERIVE, &p, sizeof p};
  memset(ni, 1, 16); memset(nr, 2, 20); memset(shared, 3, 32);
  memcpy(text, shared, 32); memcpy(text + 32, ni, 16); memcpy(text + 48, nr, 20);
  base = secret(CKK_SHA256_HMAC, secret32, 32);
  fresh = secret(CKK_GENERIC_SECRET, shared, 32);
  f->C_SignInit(s, &hmac, base);
  f->C_Sign(s, text, 68, mac, &n);
  WANT(derive(&m, base, &genericType, 32, &h), CKR_KEY_HANDLE_INVALID, "IKE rekey without a new key");
  p.hNewKey = fresh;
  WANT(derive(&m, base, &genericType, 32, &h), CKR_OK, "IKE rekey");
  CHECK(value_of(h, CKA_VALUE, got, 64) == 32 && memcmp(got, mac, 32) == 0, "the value of IKE rekey");
  p.bDataAsKey = CK_TRUE;
  WANT(derive(&m, fresh, &genericType, 32, &h), CKR_ARGUMENTS_BAD, "IKE rekey with data as key");
}

/* 6.62.2: the salt of HKDF can be a key, the hash any digest. */
static void leg_hkdf_salt_key(void) {
  static const struct { CK_MECHANISM_TYPE hash, hmac; CK_KEY_TYPE type; CK_ULONG len; } row[] = {
      {CKM_SHA256, CKM_SHA256_HMAC, CKK_SHA256_HMAC, 32},
      {CKM_SHA3_256, CKM_SHA3_256_HMAC, CKK_SHA3_256_HMAC, 32},
      {CKM_MD5, CKM_MD5_HMAC, CKK_MD5_HMAC, 16},
      {CKM_RIPEMD160, CKM_RIPEMD160_HMAC, CKK_RIPEMD160_HMAC, 20}};
  CK_BYTE salt[20], got[32], prk[32], okm[32], one[6] = {'i', 'n', 'f', 'o', '!', 1};
  CK_OBJECT_HANDLE ikm, sk, h;
  memset(salt, 0x5a, 20);
  sk = secret(CKK_GENERIC_SECRET, salt, 20);
  for (unsigned i = 0; i < COUNT(row); i++) {
    CK_HKDF_PARAMS p = {CK_TRUE, CK_TRUE, row[i].hash, CKF_HKDF_SALT_KEY, NULL_PTR, 0, sk, one, 5};
    CK_MECHANISM m = {CKM_HKDF_DERIVE, &p, sizeof p}, hmac = {row[i].hmac, NULL_PTR, 0};
    CK_ULONG n = 32, len = row[i].len;
    ikm = secret(CKK_GENERIC_SECRET, secret32, len);
    f->C_SignInit(s, &hmac, secret(row[i].type, salt, 20));
    f->C_Sign(s, secret32, len, prk, &n);
    n = 32;
    f->C_SignInit(s, &hmac, secret(row[i].type, prk, len));
    f->C_Sign(s, one, 6, okm, &n);
    WANT(derive(&m, ikm, &genericType, len, &h), CKR_OK, "HKDF 0x%lx with a salt key", row[i].hash);
    CHECK(value_of(h, CKA_VALUE, got, 32) == len && memcmp(got, okm, len) == 0,
          "the value of HKDF 0x%lx with a salt key", row[i].hash);
    p.ulSaltType = CKF_HKDF_SALT_DATA; p.pSalt = salt; p.ulSaltLen = 20; p.hSaltKey = 0;
    WANT(derive(&m, ikm, &genericType, len, &h), CKR_OK, "HKDF 0x%lx with the same bytes", row[i].hash);
    CHECK(value_of(h, CKA_VALUE, got, 32) == len && memcmp(got, okm, len) == 0,
          "the value of HKDF 0x%lx with the same bytes", row[i].hash);
    p.ulSaltType = CKF_HKDF_SALT_KEY; p.hSaltKey = 0;
    WANT(derive(&m, ikm, &genericType, len, &h), CKR_MECHANISM_PARAM_INVALID, "HKDF without the salt key");
    p.hSaltKey = 0x7fffff;
    CK_RV rv = derive(&m, ikm, &genericType, len, &h);
    if (proxied()) /* pkcs11-proxy-ng#93 */
      WANT(rv, CKR_OBJECT_HANDLE_INVALID, "HKDF with a wrong salt key");
    else
      WANT(rv, CKR_KEY_HANDLE_INVALID, "HKDF with a wrong salt key");
  }
}

/* 6.62.3, RFC 5869: the secret can have any length. TLS 1.3 extracts from
 * the 32 bytes of X25519 with SHA-384, and from the 64 of a hybrid group. */
static void leg_hkdf_any_base(void) {
  static const struct { CK_MECHANISM_TYPE hash, hmac; CK_KEY_TYPE type; CK_ULONG len, base; } row[] = {
      {CKM_SHA256, CKM_SHA256_HMAC, CKK_SHA256_HMAC, 32, 64},
      {CKM_SHA256, CKM_SHA256_HMAC, CKK_SHA256_HMAC, 32, 16},
      {CKM_SHA384, CKM_SHA384_HMAC, CKK_SHA384_HMAC, 48, 32}};
  CK_BYTE ikm[64], salt[20], got[64], prk[64];
  CK_OBJECT_HANDLE h;
  memset(ikm, 0x0b, 64); memset(salt, 0x5a, 20);
  for (unsigned i = 0; i < COUNT(row); i++) {
    CK_HKDF_PARAMS p = {CK_TRUE, CK_FALSE, row[i].hash, CKF_HKDF_SALT_DATA, salt, 20, 0, NULL_PTR, 0};
    CK_MECHANISM m = {CKM_HKDF_DERIVE, &p, sizeof p}, hmac = {row[i].hmac, NULL_PTR, 0};
    CK_ULONG n = 64;
    f->C_SignInit(s, &hmac, secret(row[i].type, salt, 20));
    f->C_Sign(s, ikm, row[i].base, prk, &n);
    WANT(derive(&m, secret(CKK_GENERIC_SECRET, ikm, row[i].base), &genericType, 0, &h), CKR_OK,
         "HKDF 0x%lx from %lu bytes", row[i].hash, row[i].base);
    CHECK(value_of(h, CKA_VALUE, got, 64) == row[i].len && memcmp(got, prk, row[i].len) == 0,
          "the value of HKDF 0x%lx from %lu bytes", row[i].hash, row[i].base);
  }
}

/* RFC 5869, A.1: a secret of 22 bytes with SHA-256. */
static void leg_hkdf_rfc(void) {
  static const CK_BYTE want[42] = {
      0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
      0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
      0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65};
  CK_BYTE ikm[22], salt[13], info[10], got[42];
  CK_HKDF_PARAMS p = {CK_TRUE, CK_TRUE, CKM_SHA256, CKF_HKDF_SALT_DATA, salt, 13, 0, info, 10};
  CK_MECHANISM m = {CKM_HKDF_DERIVE, &p, sizeof p};
  CK_OBJECT_HANDLE h;
  memset(ikm, 0x0b, 22);
  for (int i = 0; i < 13; i++) salt[i] = (CK_BYTE)i;
  for (int i = 0; i < 10; i++) info[i] = (CK_BYTE)(0xf0 + i);
  WANT(derive(&m, secret(CKK_GENERIC_SECRET, ikm, 22), &genericType, 42, &h), CKR_OK, "HKDF, RFC 5869 A.1");
  CHECK(value_of(h, CKA_VALUE, got, 42) == 42 && memcmp(got, want, 42) == 0, "the value of RFC 5869 A.1");
}

/* A secret salt makes a secret key, as a second key does in every derivation. */
static void leg_hkdf_sealed_salt(void) {
  CK_BYTE salt[20], flag[2] = {9, 9}, got[32];
  CK_OBJECT_HANDLE ikm = secret(CKK_GENERIC_SECRET, secret32, 32), sk = 0, h = 0;
  CK_ATTRIBUTE saltT[] = {ATTR(CKA_CLASS, secretClass), ATTR(CKA_KEY_TYPE, genericType),
                          {CKA_VALUE, salt, 20}, ATTR(CKA_DERIVE, yes), ATTR(CKA_SENSITIVE, yes),
                          ATTR(CKA_EXTRACTABLE, no)};
  CK_ULONG n = 32;
  CK_ATTRIBUTE t[] = {ATTR(CKA_VALUE_LEN, n)};
  CK_HKDF_PARAMS p = {CK_TRUE, CK_TRUE, CKM_SHA256, CKF_HKDF_SALT_KEY, NULL_PTR, 0, 0, NULL_PTR, 0};
  CK_MECHANISM m = {CKM_HKDF_DERIVE, &p, sizeof p};
  memset(salt, 0x5a, 20);
  CHECK(f->C_CreateObject(s, saltT, COUNT(saltT), &sk) == CKR_OK, "a sealed salt");
  p.hSaltKey = sk;
  WANT(f->C_DeriveKey(s, &m, ikm, t, 1, &h), CKR_OK, "HKDF with a sealed salt");
  value_of(h, CKA_SENSITIVE, flag, 1);
  value_of(h, CKA_EXTRACTABLE, flag + 1, 1);
  CHECK(flag[0] == CK_TRUE && flag[1] == CK_FALSE, "the key of a sealed salt is sealed (%d, %d)",
        flag[0], flag[1]);
  CHECK(value_of(h, CKA_VALUE, got, 32) == 0, "the key of a sealed salt cannot be read");
}

/* 6.42.7: each additional key starts with new output of the PRF, also when
 * its length comes from its type. */
static void leg_sp800_more_keys(void) {
  CK_OBJECT_HANDLE base = secret(CKK_SHA256_HMAC, secret32, 32), h, more[2];
  CK_SP800_108_COUNTER_FORMAT ctr = {CK_FALSE, 16};
  CK_PRF_DATA_PARAM d[] = {{CK_SP800_108_ITERATION_VARIABLE, &ctr, sizeof ctr},
                           {CK_SP800_108_BYTE_ARRAY, secret32, 7}};
  CK_ULONG len = 24;
  CK_BYTE v[2][24];
  CK_ATTRIBUTE t[] = {ATTR(CKA_CLASS, secretClass), ATTR(CKA_KEY_TYPE, des3Type),
                      ATTR(CKA_SENSITIVE, no), ATTR(CKA_EXTRACTABLE, yes), ATTR(CKA_VALUE_LEN, len)};
  for (CK_ULONG i = 0; i < 2; i++) { /* without the length, with it */
    CK_DERIVED_KEY extra = {t, 4 + i, &more[i]};
    CK_SP800_108_KDF_PARAMS p = {CKM_SHA256_HMAC, 2, d, 1, &extra};
    CK_MECHANISM m = {CKM_SP800_108_COUNTER_KDF, &p, sizeof p};
    WANT(f->C_DeriveKey(s, &m, base, t, 4 + i, &h), CKR_OK, "two DES3 keys, %lu attributes", 4 + i);
    CHECK(value_of(more[i], CKA_VALUE, v[i], 24) == 24, "the second DES3 key, %lu attributes", 4 + i);
  }
  CHECK(memcmp(v[0], v[1], 24) == 0, "the second DES3 key is the same without a length");
}

/* Lengths whose sum wraps around a machine word. */
static void leg_sp800_wrapping_lengths(void) {
  CK_OBJECT_HANDLE base = secret(CKK_SHA256_HMAC, secret32, 32), h, more[3];
  CK_PRF_DATA_PARAM d[] = {{CK_SP800_108_ITERATION_VARIABLE, NULL_PTR, 0},
                           {CK_SP800_108_BYTE_ARRAY, secret32, 7}};
  CK_ULONG len = (CK_ULONG)1 << 62;
  CK_ATTRIBUTE t[] = {ATTR(CKA_CLASS, secretClass), ATTR(CKA_KEY_TYPE, genericType),
                      ATTR(CKA_VALUE_LEN, len)};
  CK_DERIVED_KEY extra[] = {{t, 3, &more[0]}, {t, 3, &more[1]}, {t, 3, &more[2]}};
  for (CK_ULONG n = 1; n <= 3; n += 2) { /* 2^63, 2^64 */
    CK_SP800_108_FEEDBACK_KDF_PARAMS p = {CKM_SHA256_HMAC, 2, d, 0, NULL_PTR, n, extra};
    CK_MECHANISM m = {CKM_SP800_108_FEEDBACK_KDF, &p, sizeof p};
    WANT(f->C_DeriveKey(s, &m, base, t, 3, &h), CKR_KEY_SIZE_RANGE, "%lu keys of 2^62 bytes", n + 1);
  }
}

/* 5.9.2: a token can limit the IVs it makes; one that is given has no limit. */
static void leg_generated_iv(void) {
  static CK_BYTE iv[257], tag[16], in[16], out[16];
  CK_OBJECT_HANDLE key = secret(CKK_AES, secret32, 16);
  CK_MECHANISM m = {CKM_AES_GCM, NULL_PTR, 0};
  for (CK_ULONG ivLen = 256; ivLen <= 257; ivLen++) {
    CK_GCM_MESSAGE_PARAMS p = {iv, ivLen, 0, CKG_GENERATE, tag, 128};
    CK_ULONG n = 16;
    m.pParameter = &p; m.ulParameterLen = sizeof p;
    WANT(f->C_MessageEncryptInit(s, &m, key), CKR_OK, "GCM messages");
    if (ivLen == 256)
      WANT(f->C_EncryptMessage(s, &p, sizeof p, NULL_PTR, 0, in, 16, out, &n), CKR_OK,
           "a generated IV of %lu bytes", ivLen);
    else
      WANT(f->C_EncryptMessage(s, &p, sizeof p, NULL_PTR, 0, in, 16, out, &n),
           CKR_MECHANISM_PARAM_INVALID, "a generated IV of %lu bytes", ivLen);
    f->C_MessageEncryptFinal(s);
  }
}

/* Table 196: both CMACs are PRFs of SP 800-108. */
static void leg_sp800_cmac(void) {
  static const struct { CK_MECHANISM_TYPE mac; CK_KEY_TYPE type; CK_ULONG key, out; } row[] = {
      {CKM_AES_CMAC, CKK_AES, 16, 16}, {CKM_DES3_CMAC, CKK_DES3, 24, 8},
      {CKM_DES3_CMAC, CKK_DES2, 16, 8}};
  CK_BYTE v[24], text[9] = {0, 1, 'l', 'a', 'b', 'e', 'l', 'x', 'y'}, want[32], got[32];
  for (int i = 0; i < 24; i++) v[i] = (CK_BYTE)(i * 16 + 1); /* odd parity */
  for (unsigned i = 0; i < COUNT(row); i++) {
    CK_SP800_108_COUNTER_FORMAT ctr = {CK_FALSE, 16};
    CK_PRF_DATA_PARAM d[] = {{CK_SP800_108_ITERATION_VARIABLE, &ctr, sizeof ctr},
                             {CK_SP800_108_BYTE_ARRAY, text + 2, 7}};
    CK_SP800_108_KDF_PARAMS p = {row[i].mac, 2, d, 0, NULL_PTR};
    CK_MECHANISM m = {CKM_SP800_108_COUNTER_KDF, &p, sizeof p}, mac = {row[i].mac, NULL_PTR, 0};
    CK_OBJECT_HANDLE key = secret(row[i].type, v, row[i].key), h;
    for (CK_ULONG at = 0; at < 32; at += row[i].out) {
      CK_ULONG n = 32 - at;
      text[1] = (CK_BYTE)(at / row[i].out + 1);
      f->C_SignInit(s, &mac, key);
      f->C_Sign(s, text, 9, want + at, &n);
    }
    WANT(derive(&m, key, &genericType, 32, &h), CKR_OK, "SP800-108 with 0x%lx, key type 0x%lx",
         row[i].mac, row[i].type);
    CHECK(value_of(h, CKA_VALUE, got, 32) == 32 && memcmp(got, want, 32) == 0,
          "the value of SP800-108 with 0x%lx", row[i].mac);
  }
}

/* The longest vector of RFC 6070. */
static void leg_pbkdf2_iterations(void) {
  static const CK_BYTE want[20] = {0xee, 0xfe, 0x3d, 0x61, 0xcd, 0x4d, 0xa4, 0xe4, 0xe9, 0x94,
                                   0x5b, 0x3d, 0x6b, 0xa2, 0x15, 0x8c, 0x26, 0x34, 0xe9, 0x84};
  CK_BYTE got[20];
  CK_ULONG n = 20;
  CK_PKCS5_PBKD2_PARAMS2 p = {CKZ_SALT_SPECIFIED, (void *)"salt", 4, 16777216,
                              CKP_PKCS5_PBKD2_HMAC_SHA1, NULL_PTR, 0, (CK_UTF8CHAR_PTR)"password", 8};
  CK_MECHANISM m = {CKM_PKCS5_PBKD2, &p, sizeof p};
  CK_ATTRIBUTE t[] = {ATTR(CKA_CLASS, secretClass), ATTR(CKA_KEY_TYPE, genericType),
                      ATTR(CKA_VALUE_LEN, n), ATTR(CKA_SENSITIVE, no), ATTR(CKA_EXTRACTABLE, yes)};
  CK_OBJECT_HANDLE h;
  WANT(f->C_GenerateKey(s, &m, t, 5, &h), CKR_OK, "PBKDF2 with 2^24 iterations");
  CHECK(value_of(h, CKA_VALUE, got, 20) == 20 && memcmp(got, want, 20) == 0, "the vector of RFC 6070");
}

/* 6.3: broken parameters are not an unknown curve. */
static void leg_curve_codes(void) {
  static const struct { CK_BYTE v[8]; CK_ULONG n; CK_RV want; } row[] = {
      {{6, 5, 0x2b, 0x81}, 4, CKR_DOMAIN_PARAMS_INVALID},
      {{6, 3, 0, 0, 0}, 5, CKR_CURVE_NOT_SUPPORTED}};
  CK_MECHANISM m = {CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0};
  for (unsigned i = 0; i < COUNT(row); i++) {
    CK_ATTRIBUTE t[] = {{CKA_EC_PARAMS, (void *)row[i].v, row[i].n}}, none[] = {ATTR(CKA_TOKEN, no)};
    CK_OBJECT_HANDLE a, b;
    CHECK(f->C_GenerateKeyPair(s, &m, t, 1, none, 1, &a, &b) == row[i].want, "EC parameters %u", i);
  }
}

/* 6.3.17: the null function takes no shared data; the SP800-56A functions
 * hash counter | Z | data, the X9.63 ones Z | counter | data. BLAKE2b has
 * SP800-56A only. */
static void leg_ecdh_functions(void) {
  static const struct { CK_EC_KDF_TYPE x963, sp800; CK_MECHANISM_TYPE hash; } row[] = {
      {CKD_SHA1_KDF, CKD_SHA1_KDF_SP800, CKM_SHA_1},
      {CKD_SHA224_KDF, CKD_SHA224_KDF_SP800, CKM_SHA224},
      {CKD_SHA256_KDF, CKD_SHA256_KDF_SP800, CKM_SHA256},
      {CKD_SHA384_KDF, CKD_SHA384_KDF_SP800, CKM_SHA384},
      {CKD_SHA512_KDF, CKD_SHA512_KDF_SP800, CKM_SHA512},
      {CKD_SHA3_224_KDF, CKD_SHA3_224_KDF_SP800, CKM_SHA3_224},
      {CKD_SHA3_256_KDF, CKD_SHA3_256_KDF_SP800, CKM_SHA3_256},
      {CKD_SHA3_384_KDF, CKD_SHA3_384_KDF_SP800, CKM_SHA3_384},
      {CKD_SHA3_512_KDF, CKD_SHA3_512_KDF_SP800, CKM_SHA3_512},
      {0, CKD_BLAKE2B_160_KDF, CKM_BLAKE2B_160},
      {0, CKD_BLAKE2B_256_KDF, CKM_BLAKE2B_256},
      {0, CKD_BLAKE2B_384_KDF, CKM_BLAKE2B_384},
      {0, CKD_BLAKE2B_512_KDF, CKM_BLAKE2B_512}};
  CK_BYTE a[100], b[100], z[32], info[5] = {9, 8, 7, 6, 5}, got[128];
  CK_ULONG an = 100, bn = 100;
  CK_OBJECT_HANDLE pubA, pubB, prvA = ec_pair(a, &an, &pubA), h;
  CK_ECDH1_DERIVE_PARAMS p = {CKD_NULL, 0, NULL_PTR, 0, NULL_PTR};
  CK_MECHANISM m = {CKM_ECDH1_DERIVE, &p, sizeof p};
  (void)ec_pair(b, &bn, &pubB);
  p.pPublicData = b; p.ulPublicDataLen = bn;
  WANT(derive(&m, prvA, &genericType, 32, &h), CKR_OK, "ECDH");
  value_of(h, CKA_VALUE, z, 32);
  p.pSharedData = info; p.ulSharedDataLen = 5;
  WANT(derive(&m, prvA, &genericType, 32, &h), CKR_MECHANISM_PARAM_INVALID,
       "ECDH with the null function and shared data");
  for (unsigned i = 0; i < COUNT(row); i++)
    for (int sp = row[i].x963 == 0; sp < 2; sp++) {
      CK_BYTE in[41], want[128];
      CK_ULONG w = 0;
      for (CK_BYTE c = 1; w < 70; c++) {
        CK_BYTE ctr[4] = {0, 0, 0, c};
        memcpy(in + (sp ? 0 : 32), ctr, 4);
        memcpy(in + (sp ? 4 : 0), z, 32);
        memcpy(in + 36, info, 5);
        w += digest(row[i].hash, in, 41, want + w);
        if (w > 64 && c > 8) break;
      }
      p.kdf = sp ? row[i].sp800 : row[i].x963;
      WANT(derive(&m, prvA, &genericType, 64, &h), CKR_OK, "ECDH with function 0x%lx", p.kdf);
      CHECK(value_of(h, CKA_VALUE, got, 128) == 64 && memcmp(got, want, 64) == 0,
            "the value of ECDH with function 0x%lx", p.kdf);
    }
}

/* 6.4.6 with X9.42: H(Z || counter || OtherInfo), or the counter in the DER. */
static void leg_x942_functions(void) {
  /* SEQUENCE { SEQUENCE { AES-256 wrap, OCTET STRING counter }, [2] { OCTET STRING } } */
  static const CK_BYTE other[] = {
      0x30, 0x1b, 0x30, 0x11, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2d,
      0x04, 0x04, 0, 0, 0, 1, 0xa2, 0x06, 0x04, 0x04, 0, 0, 1, 0};
  enum { AT = 17 };
  CK_MECHANISM par = {CKM_X9_42_DH_PARAMETER_GEN, NULL_PTR, 0};
  CK_MECHANISM gen = {CKM_X9_42_DH_KEY_PAIR_GEN, NULL_PTR, 0};
  CK_ULONG pbits = 1024, qbits = 160;
  CK_BYTE prime[256], base[256], q[64], y[256], z[256], in[600], want[80], got[80];
  CK_ATTRIBUTE dt[] = {ATTR(CKA_PRIME_BITS, pbits), ATTR(CKA_SUBPRIME_BITS, qbits)};
  CK_OBJECT_HANDLE dom = 0, pub = 0, prv = 0, h = 0;
  WANT(f->C_GenerateKey(s, &par, dt, 2, &dom), CKR_OK, "an X9.42 domain");
  CK_ATTRIBUTE pt[] = {{CKA_PRIME, prime, value_of(dom, CKA_PRIME, prime, 256)},
                       {CKA_BASE, base, value_of(dom, CKA_BASE, base, 256)},
                       {CKA_SUBPRIME, q, value_of(dom, CKA_SUBPRIME, q, 64)}};
  CK_ATTRIBUTE vt[] = {ATTR(CKA_DERIVE, yes)};
  WANT(f->C_GenerateKeyPair(s, &gen, pt, 3, vt, 1, &pub, &prv), CKR_OK, "an X9.42 pair");
  CK_X9_42_DH1_DERIVE_PARAMS p = {CKD_NULL, 0, NULL_PTR, value_of(pub, CKA_VALUE, y, 256), y};
  CK_MECHANISM m = {CKM_X9_42_DH_DERIVE, &p, sizeof p};
  WANT(derive(&m, prv, &genericType, 0, &h), CKR_OK, "X9.42 with the null function");
  CK_ULONG zn = value_of(h, CKA_VALUE, z, 256);
  for (int der = 0; der < 2; der++) {
    for (CK_BYTE c = 1; c <= 3; c++) {
      CK_ULONG n = zn;
      CK_BYTE ctr[4] = {0, 0, 0, c};
      memcpy(in, z, zn);
      if (!der) { memcpy(in + n, ctr, 4); n += 4; }
      memcpy(in + n, other, sizeof other);
      if (der) memcpy(in + n + AT, ctr, 4);
      digest(CKM_SHA_1, in, n + sizeof other, want + 20 * (c - 1));
    }
    p.kdf = der ? CKD_SHA1_KDF_ASN1 : CKD_SHA1_KDF_CONCATENATE;
    p.pOtherInfo = (CK_BYTE_PTR)other;
    p.ulOtherInfoLen = sizeof other;
    WANT(derive(&m, prv, &genericType, 50, &h), CKR_OK, "X9.42 with function %lu", p.kdf);
    CHECK(value_of(h, CKA_VALUE, got, 80) == 50 && memcmp(got, want, 50) == 0,
          "the value of X9.42 with function %lu", p.kdf);
  }
  p.kdf = CKD_SHA1_KDF_ASN1;
  p.ulOtherInfoLen = 10;
  WANT(derive(&m, prv, &genericType, 20, &h), CKR_MECHANISM_PARAM_INVALID, "a cut OtherInfo");
}

/* 6.43.8: "for all private key types supported", however the key came. */
static void leg_public_from_private(void) {
  CK_BYTE point[100], d[32], back[100];
  CK_ULONG n = 100;
  CK_OBJECT_HANDLE pub, prv = ec_pair(point, &n, &pub), in = 0, h = 0;
  CK_MECHANISM m = {CKM_PUB_KEY_FROM_PRIV_KEY, NULL_PTR, 0};
  CK_ATTRIBUTE t[] = {ATTR(CKA_CLASS, privateClass), ATTR(CKA_KEY_TYPE, ecType),
                      {CKA_EC_PARAMS, p256, sizeof p256}, {CKA_VALUE, d, 32}, ATTR(CKA_DERIVE, yes)};
  CK_ATTRIBUTE pt[] = {ATTR(CKA_CLASS, publicClass), ATTR(CKA_KEY_TYPE, ecType)};
  CHECK(value_of(prv, CKA_VALUE, d, 32) == 32, "the private value");
  WANT(f->C_CreateObject(s, t, COUNT(t), &in), CKR_OK, "import of an EC private key");
  WANT(f->C_DeriveKey(s, &m, in, pt, 2, &h), CKR_OK, "the public key of an imported private key");
  CHECK(value_of(h, CKA_EC_POINT, back, 100) == n && memcmp(back, point, n) == 0,
        "the public key is that of the pair");
}

/* 5.18.3: C_WrapKey is for private and secret keys. */
static void leg_wrap_public(void) {
  static const CK_MECHANISM_TYPE row[] = {CKM_AES_KEY_WRAP_PAD, CKM_AES_KEY_WRAP_KWP,
                                          CKM_AES_CBC_PAD};
  CK_BYTE point[100], out[512], iv[16] = {0};
  CK_ULONG n = 100;
  CK_OBJECT_HANDLE pub, prv = ec_pair(point, &n, &pub), aes = secret(CKK_AES, secret32, 32);
  for (unsigned i = 0; i < COUNT(row); i++) {
    CK_MECHANISM m = {row[i], row[i] == CKM_AES_CBC_PAD ? iv : NULL_PTR,
                      row[i] == CKM_AES_CBC_PAD ? 16 : 0};
    CK_ULONG len = sizeof out;
    WANT(f->C_WrapKey(s, &m, aes, prv, out, &len), CKR_OK, "0x%lx wraps a private key", row[i]);
    len = sizeof out;
    WANT(f->C_WrapKey(s, &m, aes, pub, out, &len), CKR_KEY_NOT_WRAPPABLE,
         "0x%lx wraps a public key", row[i]);
  }
}

/* 4.5, table 20: nothing forbids a new value of a data object. */
static void leg_data_value(void) {
  CK_BYTE one[3] = {1, 2, 3}, two[5] = {5, 5, 5, 5, 5}, got[8];
  CK_OBJECT_HANDLE h = 0, fixed = 0;
  CK_ATTRIBUTE t[] = {ATTR(CKA_CLASS, dataClass), {CKA_VALUE, one, 3}, ATTR(CKA_MODIFIABLE, yes)};
  CK_ATTRIBUTE v = {CKA_VALUE, two, 5};
  f->C_CreateObject(s, t, 3, &h);
  WANT(f->C_SetAttributeValue(s, h, &v, 1), CKR_OK, "a new value of a data object");
  CHECK(value_of(h, CKA_VALUE, got, 8) == 5 && memcmp(got, two, 5) == 0, "the data object has it");
  t[2].pValue = &no;
  f->C_CreateObject(s, t, 3, &fixed);
  WANT(f->C_SetAttributeValue(s, fixed, &v, 1), CKR_ACTION_PROHIBITED, "a fixed data object");
}

/* 5.1.6: the length of a signature is judged before its value. */
static void leg_signature_length(void) {
  CK_BYTE point[100], sig[200], data[32] = {0};
  CK_ULONG n = 100, len = 200;
  CK_OBJECT_HANDLE pub, prv = ec_pair(point, &n, &pub);
  CK_MECHANISM m = {CKM_ECDSA, NULL_PTR, 0};
  static const CK_ULONG bad[] = {1, 63, 65, 66, 128};
  f->C_SignInit(s, &m, prv);
  f->C_Sign(s, data, 32, sig, &len);
  for (unsigned i = 0; i < COUNT(bad); i++) {
    f->C_VerifyInit(s, &m, pub);
    WANT(f->C_Verify(s, data, 32, sig, bad[i]), CKR_SIGNATURE_LEN_RANGE,
         "an ECDSA signature of %lu bytes", bad[i]);
  }
  /* "may have a shorter length": r and s of 16 bytes each. */
  f->C_VerifyInit(s, &m, pub);
  WANT(f->C_Verify(s, data, 32, sig, 32), CKR_SIGNATURE_INVALID, "a short ECDSA signature");
  sig[5] ^= 1;
  f->C_VerifyInit(s, &m, pub);
  WANT(f->C_Verify(s, data, 32, sig, 64), CKR_SIGNATURE_INVALID, "a wrong ECDSA signature");
}

/* 6.13.1: the IV of GCM has 1 to 2^32 - 1 bytes. */
static void leg_long_iv(void) {
  static const CK_ULONG len[] = {1, 12, 128, 129, 256, 257, 4096, 70000};
  CK_OBJECT_HANDLE aes = secret(CKK_AES, secret32, 32);
  CK_BYTE *iv = calloc(1, 70000);
  for (unsigned i = 0; i < COUNT(len); i++) {
    CK_BYTE in[20] = {7}, ct[36], out[36];
    CK_ULONG n = 36, k = 36;
    CK_GCM_PARAMS p = {iv, len[i], 0, NULL_PTR, 0, 128};
    CK_MECHANISM m = {CKM_AES_GCM, &p, sizeof p};
    WANT(f->C_EncryptInit(s, &m, aes), CKR_OK, "GCM, IV of %lu bytes", len[i]);
    WANT(f->C_Encrypt(s, in, 20, ct, &n), CKR_OK, "GCM encrypt, IV of %lu bytes", len[i]);
    f->C_DecryptInit(s, &m, aes);
    WANT(f->C_Decrypt(s, ct, n, out, &k), CKR_OK, "GCM decrypt, IV of %lu bytes", len[i]);
    CHECK(k == 20 && memcmp(in, out, 20) == 0, "GCM, IV of %lu bytes, same text", len[i]);
    /* GMAC is GCM with the data as additional data only. */
    CK_GCM_PARAMS only = {iv, len[i], 0, in, 20, 128}, gp = {iv, len[i], 0, NULL_PTR, 0, 128};
    CK_MECHANISM g = {CKM_AES_GCM, &only, sizeof only}, mac = {CKM_AES_GMAC, &gp, sizeof gp};
    n = k = 36;
    f->C_EncryptInit(s, &g, aes);
    f->C_Encrypt(s, NULL_PTR, 0, ct, &n);
    WANT(f->C_SignInit(s, &mac, aes), CKR_OK, "GMAC, IV of %lu bytes", len[i]);
    WANT(f->C_Sign(s, in, 20, out, &k), CKR_OK, "GMAC sign, IV of %lu bytes", len[i]);
    CHECK(k == 16 && n == 16 && memcmp(ct, out, 16) == 0, "GMAC, IV of %lu bytes, same tag", len[i]);
  }
  free(iv);
}

/* 6.58, table 256: a 96-bit nonce leaves 32 bits for the block number. */
static void leg_last_block(void) {
  CK_BYTE nonce[12] = {0}, last[4] = {0xff, 0xff, 0xff, 0xff}, in[65] = {0}, out[65];
  CK_CHACHA20_PARAMS p = {last, 32, nonce, 96};
  CK_MECHANISM m = {CKM_CHACHA20, &p, sizeof p};
  CK_OBJECT_HANDLE key = secret(CKK_CHACHA20, secret32, 32);
  CK_ULONG n = 65;
  f->C_EncryptInit(s, &m, key);
  WANT(f->C_Encrypt(s, in, 64, out, &n), CKR_OK, "ChaCha20, the last block");
  n = 65;
  f->C_EncryptInit(s, &m, key);
  WANT(f->C_Encrypt(s, in, 65, out, &n), CKR_DATA_LEN_RANGE, "ChaCha20 after the last block");
  n = 65;
  f->C_EncryptInit(s, &m, key);
  WANT(f->C_EncryptUpdate(s, in, 40, out, &n), CKR_OK, "ChaCha20, a part of the last block");
  n = 65;
  WANT(f->C_EncryptUpdate(s, in, 40, out, &n), CKR_DATA_LEN_RANGE,
       "ChaCha20, a part after the last block");
}

/* 6.58.5, table 256: the original variant has a nonce and a counter of 64
 * bits, so its high counter word stands where the IETF nonce begins. */
static void leg_original_chacha(void) {
  CK_BYTE c64[8] = {0xfe, 0xff, 0xff, 0xff, 9}, n64[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  CK_BYTE low[4] = {0xfe, 0xff, 0xff, 0xff}, n96[12] = {9, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8};
  CK_BYTE in[200] = {0}, whole[200], parts[200], ietf[128];
  CK_CHACHA20_PARAMS p = {c64, 64, n64, 64}, q = {low, 32, n96, 96};
  CK_MECHANISM m = {CKM_CHACHA20, &p, sizeof p}, i = {CKM_CHACHA20, &q, sizeof q};
  CK_OBJECT_HANDLE key = secret(CKK_CHACHA20, secret32, 32);
  CK_ULONG n = 200;
  WANT(f->C_EncryptInit(s, &m, key), CKR_OK, "ChaCha20 with a 64-bit nonce");
  WANT(f->C_Encrypt(s, in, 200, whole, &n), CKR_OK, "ChaCha20 over the low counter word");
  n = 128;
  f->C_EncryptInit(s, &i, key);
  f->C_Encrypt(s, in, 128, ietf, &n);
  CHECK(memcmp(whole, ietf, 128) == 0, "both variants give the same blocks");
  f->C_EncryptInit(s, &m, key);
  for (CK_ULONG at = 0; at < 200; at += n) {
    n = 50;
    WANT(f->C_EncryptUpdate(s, in, 50, parts + at, &n), CKR_OK, "ChaCha20 in parts, at %lu", at);
    if (n == 0) break;
  }
  CHECK(memcmp(whole, parts, 200) == 0, "ChaCha20 in parts gives the same");
  n = 0;
  f->C_EncryptFinal(s, parts, &n);
}

/* 6.1.8: hashAlg is any digest; CKM_SHA512_256 is one of ours. */
static void leg_oaep_hash(void) {
  static const CK_MECHANISM_TYPE row[] = {CKM_SHA256, CKM_SHA512_224, CKM_SHA512_256};
  CK_ULONG bits = 2048;
  CK_MECHANISM gen = {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0};
  CK_ATTRIBUTE pubT[] = {ATTR(CKA_MODULUS_BITS, bits), ATTR(CKA_ENCRYPT, yes), ATTR(CKA_VERIFY, yes)};
  CK_ATTRIBUTE prvT[] = {ATTR(CKA_DECRYPT, yes), ATTR(CKA_SIGN, yes)};
  CK_OBJECT_HANDLE pub, prv;
  WANT(f->C_GenerateKeyPair(s, &gen, pubT, 3, prvT, 2, &pub, &prv), CKR_OK, "an RSA pair");
  for (unsigned i = 0; i < COUNT(row); i++) {
    CK_BYTE in[20] = {3}, ct[256], out[256];
    CK_ULONG n = 256, k = 256;
    CK_RSA_PKCS_OAEP_PARAMS p = {row[i], CKG_MGF1_SHA1, CKZ_DATA_SPECIFIED, NULL_PTR, 0};
    CK_MECHANISM m = {CKM_RSA_PKCS_OAEP, &p, sizeof p};
    WANT(f->C_EncryptInit(s, &m, pub), CKR_OK, "OAEP with hash 0x%lx", row[i]);
    f->C_Encrypt(s, in, 20, ct, &n);
    WANT(f->C_DecryptInit(s, &m, prv), CKR_OK, "OAEP decrypt with hash 0x%lx", row[i]);
    WANT(f->C_Decrypt(s, ct, n, out, &k), CKR_OK, "OAEP decrypts with hash 0x%lx", row[i]);
    CHECK(k == 20 && memcmp(in, out, 20) == 0, "OAEP with hash 0x%lx, same text", row[i]);
  }
}

/* FIPS 203 and 204 check a private key before its use. One that no
 * operation can take is refused when it comes in. */
static void leg_broken_pq_key(void) {
  CK_BYTE *v = malloc(5000), *w = malloc(6000), *x = malloc(6000), iv[16] = {0};
  CK_OBJECT_HANDLE aes = secret(CKK_AES, secret32, 32);
  static const struct { CK_MECHANISM_TYPE gen; CK_KEY_TYPE type; CK_ULONG set, at; const char *name; }
      row[] = {{CKM_ML_DSA_KEY_PAIR_GEN, CKK_ML_DSA, CKP_ML_DSA_44, 200, "ML-DSA-44"},
               {CKM_ML_DSA_KEY_PAIR_GEN, CKK_ML_DSA, CKP_ML_DSA_65, 200, "ML-DSA-65"},
               {CKM_ML_KEM_KEY_PAIR_GEN, CKK_ML_KEM, CKP_ML_KEM_512, 0, "ML-KEM-512"},
               {CKM_ML_KEM_KEY_PAIR_GEN, CKK_ML_KEM, CKP_ML_KEM_768, 0, "ML-KEM-768"}};
  for (unsigned i = 0; i < COUNT(row); i++) {
    CK_MECHANISM m = {row[i].gen, NULL_PTR, 0};
    CK_ULONG set = row[i].set, n;
    CK_KEY_TYPE type = row[i].type;
    CK_ATTRIBUTE pubT[] = {ATTR(CKA_PARAMETER_SET, set)};
    CK_ATTRIBUTE prvT[] = {ATTR(CKA_SENSITIVE, no), ATTR(CKA_EXTRACTABLE, yes)};
    CK_OBJECT_HANDLE pub, prv, h = 0;
    WANT(f->C_GenerateKeyPair(s, &m, pubT, 1, prvT, 2, &pub, &prv), CKR_OK, "%s pair", row[i].name);
    n = value_of(prv, CKA_VALUE, v, 5000);
    CK_ATTRIBUTE t[] = {ATTR(CKA_CLASS, privateClass), ATTR(CKA_KEY_TYPE, type),
                        ATTR(CKA_PARAMETER_SET, set), {CKA_VALUE, v, n}};
    WANT(f->C_CreateObject(s, t, 4, &h), CKR_OK, "%s, its own value", row[i].name);
    /* ML-DSA: a packed s1 coefficient out of range; ML-KEM: the stored
     * hash of the public key no longer fits. */
    if (row[i].at) v[row[i].at] = 0xff;
    else v[n - 40] ^= 1;
    WANT(f->C_CreateObject(s, t, 4, &h), CKR_ATTRIBUTE_VALUE_INVALID, "%s, broken value", row[i].name);
    /* 5.18.4: the same key, broken inside its wrapping. */
    CK_ATTRIBUTE u[] = {ATTR(CKA_CLASS, privateClass), ATTR(CKA_KEY_TYPE, type)};
    CK_MECHANISM cbc = {CKM_AES_CBC_PAD, iv, 16};
    CK_ULONG blob = 6000, plain = 6000;
    WANT(f->C_WrapKey(s, &cbc, aes, prv, w, &blob), CKR_OK, "%s, wrapped", row[i].name);
    WANT(f->C_UnwrapKey(s, &cbc, aes, w, blob, u, 2, &h), CKR_OK, "%s, unwrapped", row[i].name);
    f->C_DecryptInit(s, &cbc, aes);
    f->C_Decrypt(s, w, blob, x, &plain);
    /* The value ends the encoding. */
    if (row[i].at) x[plain - n + row[i].at] = 0xff;
    else x[plain - 40] ^= 1;
    f->C_EncryptInit(s, &cbc, aes);
    blob = 6000;
    f->C_Encrypt(s, x, plain, w, &blob);
    WANT(f->C_UnwrapKey(s, &cbc, aes, w, blob, u, 2, &h), CKR_WRAPPED_KEY_INVALID,
         "%s, broken and wrapped", row[i].name);
  }
  free(v); free(w); free(x);
}

/* Table 284 and 290: the public template names the parameter set. */
static void leg_parameter_set(void) {
  static const CK_MECHANISM_TYPE row[] = {CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_KEM_KEY_PAIR_GEN,
                                          CKM_SLH_DSA_KEY_PAIR_GEN};
  for (unsigned i = 0; i < COUNT(row); i++) {
    CK_MECHANISM m = {row[i], NULL_PTR, 0};
    CK_OBJECT_HANDLE a, b;
    CK_ATTRIBUTE t[] = {ATTR(CKA_TOKEN, no)};
    WANT(f->C_GenerateKeyPair(s, &m, t, 1, t, 1, &a, &b), CKR_TEMPLATE_INCOMPLETE,
         "0x%lx without a parameter set", row[i]);
  }
}

/* Dates: a CK_DATE or empty, and a key may get another one (table 26,
 * footnote 8), in place or in a copy. */
static void leg_dates(void) {
  static const struct { const char *date; CK_RV want; } row[] = {
    {"20240131", CKR_OK}, {"", CKR_OK}, {"99991231", CKR_OK},
    {"20241301", CKR_ATTRIBUTE_VALUE_INVALID}, {"20240001", CKR_ATTRIBUTE_VALUE_INVALID},
    {"20240132", CKR_ATTRIBUTE_VALUE_INVALID}, {"20240100", CKR_ATTRIBUTE_VALUE_INVALID},
    {"2024013", CKR_ATTRIBUTE_VALUE_INVALID}, {"2024o131", CKR_ATTRIBUTE_VALUE_INVALID}};
  static const CK_ATTRIBUTE_TYPE which[] = {CKA_START_DATE, CKA_END_DATE};
  CK_BYTE back[8];
  for (size_t w = 0; w < COUNT(which); w++) {
    for (size_t i = 0; i < COUNT(row); i++) {
      const char *d = row[i].date;
      CK_OBJECT_HANDLE key = secret(aesType, secret32, 32), copy = 0;
      CK_ATTRIBUTE a = {which[w], (void *)d, strlen(d)};
      CK_ATTRIBUTE t[] = {ATTR(CKA_CLASS, secretClass), ATTR(CKA_KEY_TYPE, aesType),
                          {CKA_VALUE, secret32, 32}, a};
      WANT(f->C_CopyObject(s, key, &a, 1, &copy), row[i].want, "a copy with the date '%s'", d);
      WANT(f->C_SetAttributeValue(s, key, &a, 1), row[i].want, "another date '%s'", d);
      if (row[i].want == CKR_OK)
        CHECK(value_of(key, which[w], back, 8) == strlen(d) && memcmp(back, d, strlen(d)) == 0,
              "the date '%s' of the key", d);
      WANT(f->C_CreateObject(s, t, COUNT(t), &key), row[i].want, "a new key with the date '%s'", d);
    }
  }
}

/* 5.5.6: a key of the smallest size of C_GetMechanismInfo works, and one
 * with a byte less does not. Made-up keys: n, d, p, q, dp, dq, qinv. */
static void leg_smallest_rsa_key(void) {
  static const struct { CK_ULONG bits; CK_BYTE len[7]; const char *hex; } key[] = {
    {512, {64, 64, 32, 32, 32, 32, 32},
     "98785a30b87624cb76aebebda62f9d171e55c5ba6cd2c21cc2b8994c1fef2c14889152ca94d64285223334c7271a7b24"
     "c3172922aebab067955e75c1d7b1f0053d975087a1dc47dcd122a1f6a66d517e07490ac8d631052ced13f9092155526e"
     "8c52db9992a594e8bd1453226bd4dceb51483f868142e1569ce330b7b9f0fcf9fe111b10b2e6e7f886b4fe79b4853ef9"
     "75b81e21858931b92202d2eace651a7f99a158eda21f3e408b5a7861116d54754655f6fffe300ed34a65f7a2c6254b7b"
     "8b958e4f205b283b2c9727f069b38323beff46de97e50642766322ca0a5715b594f5ee1d13da496919f591cd44b18677"
     "e3c80ca3f09a3675c6a891f14140fe2b1cfc2a282ca193c4063d21fd46f092d3fa42a4532d75019fd18b15df413fcc98"},
    {616, {77, 77, 39, 39, 39, 39, 39},
     "9f1b7685f877c1581fa325a5dbf3bca382b4ebea489d106e5e722aa5c4bfedd6abdc0ba7c1ebc136f904f3072fa3138b"
     "b2551b6ae3616fe74be19fc146c840cf5e3ebae5830286ffb1c8a58ac7896e0f5268ec07f5365e95864e169a3a220c64"
     "3a59be5113044158d516bd3192db9f95f1b16efc0af6378ca2639a6e123d273b1bdb87ee6e13a21c4b8beb856f35910a"
     "d97ddac2b151a3bf04010cba02ab71fc206429ae5caf72a7861c14477a1cef88f35ae3fcd93d6a39e892b6182eb14783"
     "f70c807f620782aa3fd8bb2194541757520c38a0ed22eab8c48c05ea72ea0524672174a95869dbb10ad84bc41b6af593"
     "452d8f4ff70d28ac2edfc6007862a4b5d448383b2c95524a0b204a51c9967b0a338c3e0c8cd5a9558b9521f8e036f38f"
     "5f62093e75b3a145f4c9d34d1c3711245e9294bf84710b4716814d5acbdde1e2e2433c28fdd3fe38d92f19a1cc93175b"
     "c8c09b5cdede37f7dcbe1f4084"},
    {617, {78, 77, 39, 39, 39, 39, 39},
     "0154d7b56a87f0614900f1e4529dfbea14d9cc97cd55e25f49b5ec72dc2840b025bdc18ecc48eea000bace214e943c11"
     "91832de137a84be5bfca118054f32135b07d56cb2a3a107aafc5ae5c5895825374afc648d8ba145d69a3597b3097466c"
     "5f83091ae4ba8790609ee3d950412e1c6ba09b266ad5cff0b378be1b43b3992fb15911a5f82e9c265d46b301d8132daa"
     "68c957728bf876523d39851fb4e12c80f945e727e3a39cf83f13a70741a9926de408b83651d1b0367bbe7066681615e0"
     "74cb0abff9f838e1f136ba1077cf7cb4980ba725b47be935871dc98d615595a795b5267c11ed381c1f0eb8efa1b99585"
     "c6eaf7c1be1e6b3395e841ae1a871a4e8e32f2d4fa0ca272f0402ceeac63d7f702624cc755a615de73290fc8fdf8f6f7"
     "2e9c58085ad1ba234afd85a67b47ed157d716a70574f351c8c8b6c68350f7c72b3fddfc01ff4b9b8032ec21918d895ca"
     "32576b2aeaa142dc93ecee2ce62d"},
    {744, {93, 93, 47, 47, 47, 47, 47},
     "a107a45f9c8091dbf1170250c199cb0238664619eda623353b95fdf7b510dae342c4b5a7607e16028082b1ffa5e6f711"
     "9c65729e9ca27eac7205e464a201bb214c886ebf577d8b345d7c4fccca0bc73b087a3046036aca0b98bf0872050d1f8f"
     "50cf7356efc2c52a462491010f6c4341814971d9bab3e17472248a7c1c3b4bc6b61e52083f29f3fcc7a5e09bb9e36506"
     "6990ed5814fcd8e4a745610851bd574b94eabe20a4717c081bbdd09a05f48f56f8abdc60694eefcc08e10e7d98cfb0d5"
     "2ada3032bdf368a58cba2fa36b6b5c5a7faeb051872ffcc5629a62eae538eb357ac081fd9adc6b39e90b1cd9fc25a59f"
     "a824f37fedcac6e4f34be5e7f74e4c30dca4068a292994533f5c0acd28149b101176cd75b53989bd03a967612c6d61ab"
     "cb3c3755f81ec586131db7ba649715e6ddf56c350b2a11f5b3836a334cf4b1b54de3f92b34096901a530e4f311f57468"
     "9c2099ad470b48b63900c20db69c195eb3952b08fbebe35a9642cfa75559e8ac0539632e74a502b33c7d2dfe5538158b"
     "672b1ded0928861efe503bc52731fd4ae398cbafa0c787dd66b9520d9a98a56e6b8efd5cc8"},
    {745, {94, 94, 47, 47, 47, 46, 47},
     "01096fcd9386ac3d4df3b70007ba1439bcbb1c934ec6897ae6e28947d537f116d7c4e057267a2bac487eb77e710f8604"
     "087c7bfabbdef091fd7ffaa506cc1eb18ea903d437f419654f21a6b06e42805a1e53893fec2b4bffbec47e32e23b0106"
     "d51c5cde57a30493353be46acf2834c79a8e0accf0c92fe2554939ca01023b79892302c8aa8217eed1c7743088c0b340"
     "338f991ce46fc6b432cceac8cd4227240b75e7ac21fe33cc2d35971a5422faf238eec41824e1d7b3b04100111b61afc1"
     "0d908b6efe01960f9676eccfcc7f09b89d39ec9fefb41ba77d87a900af978c2ac5a88cad546ff71eff5e8509b1a910ac"
     "683dc78ac5abea0ef13dc5c02cb810bc636dba39b0faadcf05cfdabd9d91510b970aeb4976d8428cf9bf10aeed8247fc"
     "89286075a0f3f06e978d690102704cc3ed4be9a628af5d89d9cc4430a743ac592d15b2fbe16b2e976dcb0a5c14df0a7e"
     "f2f9ad511f1bd9c3fe2f2a782411b67e900dccd4bfa568162b8162cc50b870ea433e77ff29ed9d05e6bb8a8eed85d836"
     "c50080cfb1bdcacdaeda98ae5e7841492d0f10aef8fb70a290e45e06ebebe029e7a3e30f858f"},
  };
  static const struct { CK_MECHANISM_TYPE type; CK_ULONG min; } row[] = {
    {CKM_SHA1_RSA_PKCS, 512}, {CKM_SHA256_RSA_PKCS, 512}, {CKM_SHA384_RSA_PKCS, 617},
    {CKM_SHA512_RSA_PKCS, 745}, {CKM_SHA3_384_RSA_PKCS, 617}, {CKM_SHA3_512_RSA_PKCS, 745}};
  static const CK_ATTRIBUTE_TYPE part[] = {CKA_MODULUS, CKA_PRIVATE_EXPONENT, CKA_PRIME_1,
    CKA_PRIME_2, CKA_EXPONENT_1, CKA_EXPONENT_2, CKA_COEFFICIENT};
  static CK_KEY_TYPE rsaType = CKK_RSA;
  static CK_BYTE e[] = {1, 0, 1};
  for (size_t k = 0; k < COUNT(key); k++) {
    CK_BYTE raw[600], sig[128];
    CK_OBJECT_HANDLE pub = 0, prv = 0;
    CK_ATTRIBUTE vt[11] = {ATTR(CKA_CLASS, privateClass), ATTR(CKA_KEY_TYPE, rsaType),
                           ATTR(CKA_SIGN, yes), {CKA_PUBLIC_EXPONENT, e, sizeof e}};
    CK_ATTRIBUTE pt[5] = {ATTR(CKA_CLASS, publicClass), ATTR(CKA_KEY_TYPE, rsaType),
                          ATTR(CKA_VERIFY, yes), {CKA_PUBLIC_EXPONENT, e, sizeof e}};
    for (size_t i = 0; key[k].hex[2 * i]; i++) sscanf(key[k].hex + 2 * i, "%2hhx", raw + i);
    CK_BYTE *at = raw;
    for (size_t i = 0; i < 7; at += key[k].len[i++])
      vt[4 + i] = (CK_ATTRIBUTE){part[i], at, key[k].len[i]};
    pt[4] = vt[4];
    WANT(f->C_CreateObject(s, vt, 11, &prv), CKR_OK, "an RSA key of %lu bits", key[k].bits);
    WANT(f->C_CreateObject(s, pt, 5, &pub), CKR_OK, "its public key");
    for (size_t i = 0; i < COUNT(row); i++) {
      CK_MECHANISM m = {row[i].type, NULL_PTR, 0};
      CK_MECHANISM_INFO info = {0, 0, 0};
      CK_ULONG n = sizeof sig, bits = key[k].bits;
      CK_RV want = bits >= row[i].min ? CKR_OK : CKR_KEY_SIZE_RANGE;
      WANT(f->C_GetMechanismInfo(slot[0], m.mechanism, &info), CKR_OK, "0x%lx", m.mechanism);
      CHECK(info.ulMinKeySize == row[i].min, "the smallest key of 0x%lx is %lu", m.mechanism,
            info.ulMinKeySize);
      WANT(f->C_SignInit(s, &m, prv), want, "0x%lx with %lu bits", m.mechanism, bits);
      WANT(f->C_VerifyInit(s, &m, pub), want, "a check of 0x%lx with %lu bits", m.mechanism, bits);
      if (want != CKR_OK) continue;
      WANT(f->C_Sign(s, secret32, 32, sig, &n), CKR_OK, "a signature of 0x%lx", m.mechanism);
      WANT(f->C_Verify(s, secret32, 32, sig, n), CKR_OK, "the signature of 0x%lx", m.mechanism);
    }
  }
}

int main(int argc, char **argv) {
  CK_ULONG n = COUNT(slot);
  void *module = dlopen(argc > 1 ? argv[1] : "", RTLD_NOW | RTLD_LOCAL);
  CK_C_GetInterface get;
  CK_INTERFACE_PTR face = NULL_PTR;
  CK_VERSION v32 = {3, 2};
  if (module == NULL) {
    printf("%s\n", dlerror());
    return 2;
  }
  *(void **)&get = dlsym(module, "C_GetInterface");
  get((CK_UTF8CHAR *)"PKCS 11", &v32, &face, 0);
  f = face->pFunctionList;
  for (unsigned i = 0; i < 32; i++) secret32[i] = (CK_BYTE)(i * 7 + 1);
  CHECK(f->C_Initialize(NULL_PTR) == CKR_OK, "C_Initialize");
  f->C_GetSlotList(CK_TRUE, slot, &n);
  f->C_OpenSession(slot[0], CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &s);
  f->C_Login(s, CKU_USER, (CK_UTF8CHAR *)"1234", 4);
  leg_length_of_a_type();
  leg_digest_of_any_key();
  leg_missing_parameters();
  leg_ike_rekey();
  leg_hkdf_salt_key();
  leg_sp800_cmac();
  leg_curve_codes();
  leg_pbkdf2_iterations();
  leg_ecdh_functions();
  leg_x942_functions();
  leg_public_from_private();
  leg_wrap_public();
  leg_data_value();
  leg_signature_length();
  leg_long_iv();
  leg_last_block();
  leg_original_chacha();
  leg_oaep_hash();
  leg_broken_pq_key();
  leg_hkdf_any_base();
  leg_hkdf_rfc();
  leg_hkdf_sealed_salt();
  leg_sp800_more_keys();
  leg_sp800_wrapping_lengths();
  leg_generated_iv();
  leg_parameter_set();
  leg_dates();
  leg_smallest_rsa_key();
  f->C_Finalize(NULL_PTR);
  if (g_failures != 0) {
    printf("consumer_standard_rules: FAIL (%d)\n", g_failures);
    return 1;
  }
  printf("consumer_standard_rules: PASS\n");
  return 0;
}
