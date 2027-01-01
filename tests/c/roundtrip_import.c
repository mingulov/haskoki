/* roundtrip_import.c: key-import, PSS/OAEP and ECDH legs plus their oracles (split of consumer_roundtrip.c, verbatim;
 * the driver calls roundtrip_import_legs()/roundtrip_import_close_legs() in the original position (the keymat legs run between the two calls)).
 */
#define _POSIX_C_SOURCE 200809L

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
/* NULL_PTR comes from the vendored PD header (always defined). */
#include "pkcs11.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "prelude.h"
#include "roundtrip.h"

/* Import state shared by the import and close legs (one block in
 * the driver before the split). */
static CK_OBJECT_CLASS prvcls, pubcls;
static CK_KEY_TYPE rsakt, eckt;
static CK_BYTE n[256], e[8], d[256];
static CK_BYTE p[128], q[128], dp[128], dq[128], qi[128];
static CK_BYTE scalar[32], point[67];
static CK_BYTE rparams[] = {
  0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
};
static CK_OBJECT_HANDLE rsaPriv, rsaPub, ecPriv, ecPub;

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static CK_ULONG hex_to_bytes(const char *hex, CK_BYTE *out, CK_ULONG outlen) {
  CK_ULONG i = 0, n = 0;
  while (hex[i] && hex[i + 1] && n < outlen) {
    int hi = hex_nibble(hex[i]), lo = hex_nibble(hex[i + 1]);
    if (hi < 0 || lo < 0) break;
    out[n++] = (CK_BYTE)((hi << 4) | lo);
    i += 2;
  }
  return n;
}

/* XOR_BASE_AND_DATA over unequal lengths (PKCS#11 3.x 6.43.6):
 * the result covers the shorter of base and data. Base bytes are
 * (13i+5) and data bytes (37i+11), mod 256; the expected bytes come
 * from an independent Python XOR of the truncated operands. Legs:
 * base 16 / data 24 and base 24 / data 16 give 16 bytes with or
 * without a template length; CKA_VALUE_LEN 17 refuses. */
static void xor_unequal_legs(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s) {
  static const CK_BYTE want[16] = {
    0x0e, 0x22, 0x4a, 0x56, 0xa6, 0x82, 0xba, 0x6e,
    0x5e, 0x22, 0xfa, 0x36, 0x66, 0x42, 0xaa, 0xfe
  };
  static const CK_ULONG baseLens[2] = { 16, 24 };
  static const CK_ULONG dataLens[2] = { 24, 16 };
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
  CK_BBOOL t = CK_TRUE, fa = CK_FALSE;
  CK_ULONG len16 = 16, len17 = 17;
  int leg, i;
  for (leg = 0; leg < 2; leg++) {
    CK_BYTE base[24], data[24], got[24];
    CK_OBJECT_HANDLE hb = 0, hd = 0;
    CK_KEY_DERIVATION_STRING_DATA sd;
    CK_MECHANISM m;
    CK_RV r;
    /* Explicitly readable base: absent flags report
     * unextractable, which would refuse the readable output
     * template below. */
    CK_ATTRIBUTE baseT[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &fa, sizeof(fa) },
      { CKA_DERIVE, &t, sizeof(t) },
      { CKA_SENSITIVE, &fa, sizeof(fa) },
      { CKA_EXTRACTABLE, &t, sizeof(t) },
      { CKA_VALUE, base, baseLens[leg] },
    };
    CK_ATTRIBUTE outT[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &fa, sizeof(fa) },
      { CKA_SENSITIVE, &fa, sizeof(fa) },
      { CKA_EXTRACTABLE, &t, sizeof(t) },
      { CKA_VALUE_LEN, &len16, sizeof(len16) },
    };
    CK_ATTRIBUTE g[] = { { CKA_VALUE, got, sizeof(got) } };
    for (i = 0; i < 24; i++) {
      base[i] = (CK_BYTE)(i * 13 + 5);
      data[i] = (CK_BYTE)(i * 37 + 11);
    }
    r = f->C_CreateObject(s, baseT, 7, &hb);
    CHECKC(r == CKR_OK && hb != 0, "xor-unequal/%lu-%lu: base imports",
           baseLens[leg], dataLens[leg]);
    sd.pData = data;
    sd.ulLen = dataLens[leg];
    m.mechanism = CKM_XOR_BASE_AND_DATA;
    m.pParameter = &sd;
    m.ulParameterLen = sizeof(sd);
    /* Explicit length at the minimum, then no length (natural). */
    for (i = 0; i < 2; i++) {
      CK_ULONG n = i == 0 ? 6 : 5;
      hd = 0;
      r = f->C_DeriveKey(s, &m, hb, outT, n, &hd);
      CHECKC(r == CKR_OK && hd != 0, "xor-unequal/%lu-%lu/%s: derive ok rv=0x%lx",
             baseLens[leg], dataLens[leg], i == 0 ? "len16" : "natural",
             (unsigned long)r);
      memset(got, 0, sizeof(got));
      g[0].ulValueLen = sizeof(got);
      r = f->C_GetAttributeValue(s, hd, g, 1);
      CHECKC(r == CKR_OK && g[0].ulValueLen == 16 && memcmp(got, want, 16) == 0,
             "xor-unequal/%lu-%lu/%s: 16 bytes match the oracle",
             baseLens[leg], dataLens[leg], i == 0 ? "len16" : "natural");
      if (hd != 0) f->C_DestroyObject(s, hd);
    }
    outT[5].pValue = &len17;
    hd = 0;
    r = f->C_DeriveKey(s, &m, hb, outT, 6, &hd);
    CHECKC(r == CKR_KEY_SIZE_RANGE && hd == 0,
           "xor-unequal/%lu-%lu: length 17 past the shorter operand refused rv=0x%lx",
           baseLens[leg], dataLens[leg], (unsigned long)r);
    if (hd != 0) f->C_DestroyObject(s, hd);
    if (hb != 0) f->C_DestroyObject(s, hb);
  }
}

/* Wycheproof rsa_pss_2048_sha256_mgf1_{0,32}, tcId 3: message
 * "Test", public vectors. */
static CK_BYTE pssKatN[256] = {
  0xa2, 0xb4, 0x51, 0xa0, 0x7d, 0x0a, 0xa5, 0xf9, 0x6e, 0x45, 0x56, 0x71,
  0x51, 0x35, 0x50, 0x51, 0x4a, 0x8a, 0x5b, 0x46, 0x2e, 0xbe, 0xf7, 0x17,
  0x09, 0x4f, 0xa1, 0xfe, 0xe8, 0x22, 0x24, 0xe6, 0x37, 0xf9, 0x74, 0x6d,
  0x3f, 0x7c, 0xaf, 0xd3, 0x18, 0x78, 0xd8, 0x03, 0x25, 0xb6, 0xef, 0x5a,
  0x17, 0x00, 0xf6, 0x59, 0x03, 0xb4, 0x69, 0x42, 0x9e, 0x89, 0xd6, 0xea,
  0xc8, 0x84, 0x50, 0x97, 0xb5, 0xab, 0x39, 0x31, 0x89, 0xdb, 0x92, 0x51,
  0x2e, 0xd8, 0xa7, 0x71, 0x1a, 0x12, 0x53, 0xfa, 0xcd, 0x20, 0xf7, 0x9c,
  0x15, 0xe8, 0x24, 0x7f, 0x3d, 0x3e, 0x42, 0xe4, 0x6e, 0x48, 0xc9, 0x8e,
  0x25, 0x4a, 0x2f, 0xe9, 0x76, 0x53, 0x13, 0xa0, 0x3e, 0xff, 0x8f, 0x17,
  0xe1, 0xa0, 0x29, 0x39, 0x7a, 0x1f, 0xa2, 0x6a, 0x8d, 0xce, 0x26, 0xf4,
  0x90, 0xed, 0x81, 0x29, 0x96, 0x15, 0xd9, 0x81, 0x4c, 0x22, 0xda, 0x61,
  0x04, 0x28, 0xe0, 0x9c, 0x7d, 0x96, 0x58, 0x59, 0x42, 0x66, 0xf5, 0xc0,
  0x21, 0xd0, 0xfc, 0xec, 0xa0, 0x8d, 0x94, 0x5a, 0x12, 0xbe, 0x82, 0xde,
  0x4d, 0x1e, 0xce, 0x6b, 0x4c, 0x03, 0x14, 0x5b, 0x5d, 0x34, 0x95, 0xd4,
  0xed, 0x54, 0x11, 0xeb, 0x87, 0x8d, 0xaf, 0x05, 0xfd, 0x7a, 0xfc, 0x3e,
  0x09, 0xad, 0xa0, 0xf1, 0x12, 0x64, 0x22, 0xf5, 0x90, 0x97, 0x5a, 0x19,
  0x69, 0x81, 0x6f, 0x48, 0x69, 0x8b, 0xcb, 0xba, 0x1b, 0x4d, 0x9c, 0xae,
  0x79, 0xd4, 0x60, 0xd8, 0xf9, 0xf8, 0x5e, 0x79, 0x75, 0x00, 0x5d, 0x9b,
  0xc2, 0x2c, 0x4e, 0x5a, 0xc0, 0xf7, 0xc1, 0xa4, 0x5d, 0x12, 0x56, 0x9a,
  0x62, 0x80, 0x7d, 0x3b, 0x9a, 0x02, 0xe5, 0xa5, 0x30, 0xe7, 0x73, 0x06,
  0x6f, 0x45, 0x3d, 0x1f, 0x5b, 0x4c, 0x2e, 0x9c, 0xf7, 0x82, 0x02, 0x83,
  0xf7, 0x42, 0xb9, 0xd5,
};
static CK_BYTE pssKatSig0[256] = {
  0x2b, 0x31, 0x55, 0xb1, 0x49, 0x71, 0xf7, 0x9c, 0x9e, 0x32, 0x94, 0x72,
  0x3c, 0x7e, 0x41, 0xde, 0xd4, 0x1a, 0xf7, 0x09, 0xf6, 0xed, 0xb2, 0xc1,
  0x9f, 0x35, 0x26, 0x58, 0x4a, 0xaa, 0x1e, 0xf2, 0xde, 0x2e, 0x7a, 0x8d,
  0xca, 0xf5, 0xd7, 0xc3, 0x23, 0x9f, 0x60, 0x4c, 0x42, 0x16, 0x56, 0xdc,
  0x58, 0xe8, 0xb0, 0x85, 0x2f, 0x7a, 0x65, 0xcd, 0x55, 0x77, 0x24, 0xa9,
  0xb2, 0xa1, 0x7c, 0xac, 0x38, 0xd8, 0x02, 0x0e, 0x93, 0x9b, 0xfe, 0xfe,
  0xc5, 0xdc, 0xe0, 0xd8, 0x99, 0x3e, 0x75, 0x61, 0x5b, 0x97, 0x49, 0x44,
  0xe4, 0xc4, 0xa8, 0x11, 0xe4, 0x0d, 0xb6, 0x3f, 0x13, 0xd2, 0xb6, 0x26,
  0xbf, 0x26, 0x25, 0x7a, 0x70, 0x6a, 0x7b, 0xed, 0xc8, 0x63, 0xd0, 0x10,
  0x0b, 0x67, 0x6a, 0xb7, 0x0d, 0x4a, 0x4f, 0x6e, 0xaf, 0x46, 0x92, 0xe0,
  0xb6, 0x9e, 0xe4, 0x42, 0x6c, 0xfe, 0x7c, 0xfc, 0x3e, 0x92, 0xd9, 0x3b,
  0xb8, 0x04, 0x56, 0x98, 0x83, 0xcf, 0x31, 0xfb, 0x28, 0x2e, 0xfa, 0x5a,
  0x81, 0xce, 0x9f, 0x6d, 0x9f, 0x0e, 0xd7, 0x92, 0x51, 0xef, 0x2a, 0x0b,
  0x59, 0x6f, 0x80, 0xe0, 0xeb, 0x96, 0xed, 0xe6, 0x7e, 0x30, 0x45, 0x7a,
  0x07, 0x65, 0x5d, 0x77, 0x79, 0x28, 0xb8, 0x98, 0xed, 0x16, 0x79, 0x04,
  0x66, 0x73, 0xe4, 0x89, 0xd9, 0xc6, 0x30, 0x5d, 0xee, 0x05, 0xab, 0xfd,
  0xeb, 0xa7, 0x35, 0x70, 0x99, 0xf9, 0xcf, 0xfd, 0x00, 0x73, 0x51, 0x65,
  0xdd, 0xc3, 0x9a, 0xa7, 0x35, 0x5b, 0x10, 0xa8, 0xb8, 0x61, 0x2d, 0xfa,
  0x2f, 0x83, 0x6f, 0xb9, 0xf5, 0xf8, 0x9f, 0x14, 0x07, 0x36, 0x5d, 0x6b,
  0x39, 0xa3, 0x9e, 0x89, 0xc6, 0x64, 0x7f, 0xf9, 0xda, 0x5f, 0xc6, 0xf9,
  0x60, 0x30, 0x66, 0x86, 0xa8, 0xed, 0x8e, 0x2c, 0xe1, 0x2c, 0xc7, 0xfd,
  0x98, 0x70, 0xd5, 0x76,
};
static CK_BYTE pssKatSig32[256] = {
  0x40, 0x1e, 0xb0, 0x3c, 0xdb, 0x47, 0xca, 0x88, 0x03, 0x3e, 0x30, 0x30,
  0xf6, 0xbd, 0xec, 0xba, 0xc8, 0xf5, 0xc8, 0xfc, 0x1d, 0xd6, 0xa1, 0x3d,
  0x23, 0xd3, 0x79, 0xed, 0x9a, 0x2b, 0x30, 0x98, 0x91, 0xd1, 0x3d, 0x74,
  0xfe, 0xa9, 0xd2, 0x1d, 0x15, 0x9b, 0x9e, 0x6d, 0x8f, 0x37, 0xef, 0xa2,
  0x48, 0x99, 0x62, 0xe2, 0x45, 0x55, 0xf5, 0x6d, 0xd4, 0x34, 0xff, 0x1d,
  0x31, 0xce, 0x4f, 0x9f, 0x5a, 0xbd, 0x3f, 0x22, 0xcb, 0xea, 0x8b, 0x69,
  0x1d, 0x6a, 0x11, 0xe4, 0x4e, 0xfb, 0x83, 0xe2, 0xbc, 0xa1, 0x55, 0xe6,
  0xa1, 0x64, 0x32, 0x5e, 0x0f, 0xde, 0x2a, 0x88, 0x65, 0xaf, 0xd5, 0xc9,
  0xf5, 0x11, 0x61, 0xa9, 0xd6, 0x15, 0xf6, 0x2a, 0xf7, 0xec, 0x2e, 0x31,
  0xb3, 0xe5, 0xab, 0x64, 0x9c, 0x16, 0x44, 0x90, 0xd3, 0x1d, 0x88, 0xcf,
  0xae, 0x35, 0xb8, 0x4a, 0xea, 0x79, 0x25, 0x69, 0x0f, 0x92, 0x9a, 0x14,
  0x4b, 0x6d, 0x2f, 0x48, 0xe8, 0xfb, 0x89, 0x4a, 0x52, 0xde, 0xec, 0xd1,
  0xb9, 0xa6, 0x49, 0x69, 0x90, 0xc4, 0xec, 0xf1, 0x58, 0x86, 0x99, 0xa4,
  0x2c, 0xac, 0xd1, 0x0c, 0x53, 0xaf, 0x35, 0x05, 0x14, 0xe4, 0x29, 0x1e,
  0xa9, 0xa0, 0x58, 0xe7, 0x7f, 0x10, 0x1e, 0x32, 0xc1, 0xc0, 0xce, 0xfa,
  0x61, 0xd9, 0x45, 0xf7, 0xbc, 0x93, 0x1f, 0x8b, 0xd1, 0x9e, 0x7b, 0xa3,
  0x16, 0x93, 0x58, 0xa6, 0x0e, 0x5a, 0x8b, 0x01, 0x23, 0xbc, 0x31, 0x99,
  0xb9, 0xfd, 0xca, 0xfe, 0x8e, 0x51, 0x9c, 0x41, 0xba, 0x67, 0x54, 0x91,
  0xa2, 0x7b, 0x85, 0xe4, 0x4e, 0xf2, 0xd7, 0x72, 0x77, 0xc1, 0x0f, 0xe1,
  0x07, 0x29, 0x3c, 0x82, 0x90, 0x18, 0x69, 0x13, 0xbc, 0x9a, 0x99, 0xb6,
  0x40, 0xd8, 0xda, 0x04, 0x1b, 0x64, 0xf3, 0x1e, 0xab, 0x1d, 0x35, 0x92,
  0x09, 0x85, 0xf4, 0xa5,
};
static CK_BYTE pssKatHash[32] = {
  0x53, 0x2e, 0xaa, 0xbd, 0x95, 0x74, 0x88, 0x0d, 0xbf, 0x76, 0xb9, 0xb8,
  0xcc, 0x00, 0x83, 0x2c, 0x20, 0xa6, 0xec, 0x11, 0x3d, 0x68, 0x22, 0x99,
  0x55, 0x0d, 0x7a, 0x6e, 0x0f, 0x34, 0x5e, 0x25,
};

/* Raw CKM_RSA_PKCS_PSS takes the digest itself: its signatures and
 * the hashing mechanisms' signatures are interchangeable. */
static void pssRawChecks(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess,
                         CK_OBJECT_HANDLE priv, CK_OBJECT_HANDLE pub) {
  static const struct {
    CK_MECHANISM_TYPE hash, mgf, bound;
    CK_ULONG len;
  } rows[] = {
    { CKM_SHA_1, CKG_MGF1_SHA1, CKM_SHA1_RSA_PKCS_PSS, 20 },
    { CKM_SHA224, CKG_MGF1_SHA224, CKM_SHA224_RSA_PKCS_PSS, 28 },
    { CKM_SHA256, CKG_MGF1_SHA256, CKM_SHA256_RSA_PKCS_PSS, 32 },
    { CKM_SHA384, CKG_MGF1_SHA384, CKM_SHA384_RSA_PKCS_PSS, 48 },
    { CKM_SHA512, CKG_MGF1_SHA512, CKM_SHA512_RSA_PKCS_PSS, 64 },
  };
  CK_BYTE msg[3] = { 'a', 'b', 'c' };
  size_t i;
  for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
    int salted;
    for (salted = 0; salted < 2; salted++) {
      CK_RSA_PKCS_PSS_PARAMS pp;
      CK_MECHANISM raw = { CKM_RSA_PKCS_PSS, &pp, sizeof(pp) };
      CK_MECHANISM bound = { rows[i].bound, &pp, sizeof(pp) };
      CK_MECHANISM hm = { rows[i].hash, NULL_PTR, 0 };
      CK_BYTE digest[64], sig[256];
      CK_ULONG dlen = sizeof(digest), slen = sizeof(sig);
      CK_RV rv;
      pp.hashAlg = rows[i].hash;
      pp.mgf = rows[i].mgf;
      pp.sLen = salted ? rows[i].len : 0;
      rv = f->C_DigestInit(sess, &hm);
      if (rv == CKR_OK)
        rv = f->C_Digest(sess, msg, sizeof(msg), digest, &dlen);
      CHECKC(rv == CKR_OK && dlen == rows[i].len, "PSS raw: digest");
      rv = f->C_SignInit(sess, &raw, priv);
      if (rv == CKR_OK)
        rv = f->C_Sign(sess, digest, dlen, sig, &slen);
      CHECKC(rv == CKR_OK && slen == 256, "PSS raw sign");
      rv = f->C_VerifyInit(sess, &bound, pub);
      if (rv == CKR_OK)
        rv = f->C_Verify(sess, msg, sizeof(msg), sig, slen);
      CHECKC(rv == CKR_OK, "PSS raw signature verifies as hashed");
      slen = sizeof(sig);
      rv = f->C_SignInit(sess, &bound, priv);
      if (rv == CKR_OK)
        rv = f->C_Sign(sess, msg, sizeof(msg), sig, &slen);
      CHECKC(rv == CKR_OK, "PSS hashed sign");
      rv = f->C_VerifyInit(sess, &raw, pub);
      if (rv == CKR_OK)
        rv = f->C_Verify(sess, digest, dlen, sig, slen);
      CHECKC(rv == CKR_OK, "PSS hashed signature verifies raw");
      slen = sizeof(sig);
      rv = f->C_SignInit(sess, &raw, priv);
      if (rv == CKR_OK)
        rv = f->C_Sign(sess, digest, dlen - 1, sig, &slen);
      CHECKC(rv == CKR_DATA_LEN_RANGE, "PSS raw sign refuses a short digest");
      rv = f->C_VerifyInit(sess, &raw, pub);
      if (rv == CKR_OK)
        rv = f->C_Verify(sess, digest, dlen - 1, sig, 256);
      CHECKC(rv == CKR_DATA_LEN_RANGE,
             "PSS raw verify refuses a short digest");
    }
  }
  {
    CK_OBJECT_CLASS cls = CKO_PUBLIC_KEY;
    CK_KEY_TYPE kt = CKK_RSA;
    CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
    CK_BYTE e[3] = { 1, 0, 1 };
    CK_ATTRIBUTE t[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_VERIFY, &yes, sizeof(yes) },
      { CKA_MODULUS, pssKatN, sizeof(pssKatN) },
      { CKA_PUBLIC_EXPONENT, e, sizeof(e) },
    };
    CK_OBJECT_HANDLE kat = 0;
    int salted;
    CK_RV rv = f->C_CreateObject(sess, t, 6, &kat);
    CHECKC(rv == CKR_OK, "PSS KAT key imports");
    for (salted = 0; salted < 2; salted++) {
      CK_RSA_PKCS_PSS_PARAMS pp = { CKM_SHA256, CKG_MGF1_SHA256, 0 };
      CK_MECHANISM raw = { CKM_RSA_PKCS_PSS, &pp, sizeof(pp) };
      pp.sLen = salted ? 32 : 0;
      rv = f->C_VerifyInit(sess, &raw, kat);
      if (rv == CKR_OK)
        rv = f->C_Verify(sess, pssKatHash, sizeof(pssKatHash),
                         salted ? pssKatSig32 : pssKatSig0, 256);
      CHECKC(rv == CKR_OK, "PSS raw verifies the published vector");
    }
  }
}

/* AES-CTR never runs past the counter maximum: one-shot and
 * multi-part, both directions, with a partial last block in range. */
static void ctrLimitChecks(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess) {
  CK_MECHANISM gen = { CKM_AES_KEY_GEN, NULL_PTR, 0 };
  CK_ULONG klen = 16;
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_ATTRIBUTE t[] = {
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_VALUE_LEN, &klen, sizeof(klen) },
    { CKA_ENCRYPT, &yes, sizeof(yes) },
    { CKA_DECRYPT, &yes, sizeof(yes) },
  };
  CK_OBJECT_HANDLE key = 0;
  CK_BYTE in[48] = { 0 }, out[64];
  int dec;
  CK_RV rv = f->C_GenerateKey(sess, &gen, t, 4, &key);
  CHECKC(rv == CKR_OK, "ctr limit key");
  for (dec = 0; dec < 2; dec++) {
    CK_RV over = dec ? CKR_ENCRYPTED_DATA_LEN_RANGE : CKR_DATA_LEN_RANGE;
    CK_RV (*init)(CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE) =
        dec ? f->C_DecryptInit : f->C_EncryptInit;
    CK_RV (*one)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR,
                 CK_ULONG_PTR) = dec ? f->C_Decrypt : f->C_Encrypt;
    CK_RV (*update)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR,
                    CK_ULONG_PTR) =
        dec ? f->C_DecryptUpdate : f->C_EncryptUpdate;
    CK_RV (*final)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR) =
        dec ? f->C_DecryptFinal : f->C_EncryptFinal;
    CK_AES_CTR_PARAMS cp;
    CK_MECHANISM m = { CKM_AES_CTR, &cp, sizeof(cp) };
    CK_ULONG n, done;
    /* two counter values left */
    cp.ulCounterBits = 128;
    memset(cp.cb, 0xff, sizeof(cp.cb));
    cp.cb[15] = 0xfe;

    n = sizeof(out);
    rv = init(sess, &m, key);
    if (rv == CKR_OK)
      rv = one(sess, in, 33, out, &n);
    CHECKC(rv == over, "ctr one-shot past the maximum refuses");

    n = sizeof(out);
    rv = init(sess, &m, key);
    if (rv == CKR_OK)
      rv = one(sess, in, 20, out, &n);
    CHECKC(rv == CKR_OK && n == 20, "ctr one-shot partial block in range");

    rv = init(sess, &m, key);
    n = sizeof(out);
    if (rv == CKR_OK)
      rv = update(sess, in, 16, out, &n);
    CHECKC(rv == CKR_OK && n == 16, "ctr update in range");
    n = sizeof(out);
    rv = update(sess, in, 16, out, &n);
    CHECKC(rv == CKR_OK && n == 16, "ctr update takes the last block");
    n = sizeof(out);
    rv = update(sess, in, 1, out, &n);
    CHECKC(rv == over, "ctr update past the maximum refuses");

    /* one byte over, met across two updates */
    rv = init(sess, &m, key);
    n = sizeof(out);
    if (rv == CKR_OK)
      rv = update(sess, in, 16, out, &n);
    n = sizeof(out);
    if (rv == CKR_OK)
      rv = update(sess, in, 17, out, &n);
    CHECKC(rv == over, "ctr update refuses a tail past the maximum");

    rv = init(sess, &m, key);
    done = sizeof(out);
    if (rv == CKR_OK)
      rv = update(sess, in, 16, out, &done);
    n = sizeof(out) - done;
    if (rv == CKR_OK)
      rv = update(sess, in, 4, out + done, &n);
    done += n;
    n = sizeof(out) - done;
    if (rv == CKR_OK)
      rv = final(sess, out + done, &n);
    CHECKC(rv == CKR_OK && done == 20 && n == 0,
           "ctr multi-part partial block in range");
  }
}

/* Each refusal answers a code its function lists and that names
 * the bad input. */
static void refusalCodeChecks(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE sess,
                              CK_OBJECT_HANDLE rsaPriv) {
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_OBJECT_CLASS secret = CKO_SECRET_KEY;
  CK_KEY_TYPE aes = CKK_AES, xts = CKK_AES_XTS;
  CK_MECHANISM gen = { CKM_AES_KEY_GEN, NULL_PTR, 0 };
  CK_ULONG klen = 16;
  CK_ATTRIBUTE kekT[] = {
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_VALUE_LEN, &klen, sizeof(klen) },
    { CKA_WRAP, &yes, sizeof(yes) },
    { CKA_UNWRAP, &yes, sizeof(yes) },
    { CKA_EXTRACTABLE, &yes, sizeof(yes) },
  };
  CK_ATTRIBUTE outT[] = {
    { CKA_CLASS, &secret, sizeof(secret) },
    { CKA_KEY_TYPE, &aes, sizeof(aes) },
    { CKA_TOKEN, &no, sizeof(no) },
  };
  CK_OBJECT_HANDLE kek = 0, out = 0;
  const CK_OBJECT_HANDLE gone = 0x7fffff;
  CK_BYTE blob[64] = { 0 }, iv[16] = { 0 };
  CK_ULONG blobLen;
  CK_MECHANISM kw[] = {
    { CKM_AES_KEY_WRAP, NULL_PTR, 0 },
    { CKM_AES_KEY_WRAP_KWP, NULL_PTR, 0 },
    { CKM_AES_CBC_PAD, iv, sizeof(iv) },
  };
  size_t i;
  CK_RV rv = f->C_GenerateKey(sess, &gen, kekT, 5, &kek);
  CHECKC(rv == CKR_OK, "refusal codes: wrapping key");

  for (i = 0; i < sizeof(kw) / sizeof(kw[0]); i++) {
    blobLen = sizeof(blob);
    rv = f->C_WrapKey(sess, &kw[i], kek, kek, blob, &blobLen);
    CHECKC(rv == CKR_OK, "wrap for the integrity legs");
    /* in CBC this flips the last pad byte itself */
    blob[blobLen - 17] ^= 0x55;
    rv = f->C_UnwrapKey(sess, &kw[i], kek, blob, blobLen, outT, 3, &out);
    CHECKC(rv == CKR_WRAPPED_KEY_INVALID,
           "damaged wrapped key is WRAPPED_KEY_INVALID");
    rv = f->C_UnwrapKey(sess, &kw[i], kek, blob, blobLen - 1, outT, 3, &out);
    CHECKC(rv == CKR_WRAPPED_KEY_LEN_RANGE,
           "misframed wrapped key is WRAPPED_KEY_LEN_RANGE");
  }

  blobLen = sizeof(blob);
  rv = f->C_WrapKey(sess, &kw[0], gone, kek, blob, &blobLen);
  CHECKC(rv == CKR_WRAPPING_KEY_HANDLE_INVALID, "wrap: bad wrapping handle");
  blobLen = sizeof(blob);
  rv = f->C_WrapKey(sess, &kw[0], kek, gone, blob, &blobLen);
  CHECKC(rv == CKR_KEY_HANDLE_INVALID, "wrap: bad target handle");
  rv = f->C_UnwrapKey(sess, &kw[0], gone, blob, 24, outT, 3, &out);
  CHECKC(rv == CKR_UNWRAPPING_KEY_HANDLE_INVALID,
         "unwrap: bad unwrapping handle");

  {
    CK_MECHANISM pk = { CKM_RSA_PKCS, NULL_PTR, 0 };
    CK_BYTE data[250] = { 0 }, sig[256];
    CK_ULONG slen = sizeof(sig);
    rv = f->C_SignInit(sess, &pk, rsaPriv);
    if (rv == CKR_OK)
      rv = f->C_Sign(sess, data, sizeof(data), sig, &slen);
    CHECKC(rv == CKR_DATA_LEN_RANGE, "RSA_PKCS oversize is DATA_LEN_RANGE");
  }

  {
    static CK_BYTE badOid[] = { 0x06, 0x03, 0x2a, 0x03, 0x04 };
    static CK_BYTE junk[] = { 0xff, 0x01, 0x02 };
    static CK_BYTE curveName[] = "\x13\x09secp256r1";
    static const CK_MECHANISM_TYPE pairs[] = {
      CKM_EC_KEY_PAIR_GEN, CKM_EC_EDWARDS_KEY_PAIR_GEN,
      CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
    };
    for (i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
      CK_MECHANISM kp = { pairs[i], NULL_PTR, 0 };
      CK_ATTRIBUTE pubT[] = { { CKA_EC_PARAMS, badOid, sizeof(badOid) } };
      CK_OBJECT_HANDLE a = 0, b = 0;
      rv = f->C_GenerateKeyPair(sess, &kp, pubT, 1, NULL_PTR, 0, &a, &b);
      CHECKC(rv == CKR_CURVE_NOT_SUPPORTED, "unknown curve OID");
      pubT[0].pValue = junk;
      pubT[0].ulValueLen = sizeof(junk);
      rv = f->C_GenerateKeyPair(sess, &kp, pubT, 1, NULL_PTR, 0, &a, &b);
      CHECKC(rv == CKR_DOMAIN_PARAMS_INVALID, "malformed EC parameters");
      pubT[0].pValue = curveName;
      pubT[0].ulValueLen = sizeof(curveName) - 1;
      rv = f->C_GenerateKeyPair(sess, &kp, pubT, 1, NULL_PTR, 0, &a, &b);
      CHECKC(rv == CKR_DOMAIN_PARAMS_INVALID, "curve name instead of an OID");
    }
  }

  {
    CK_BYTE value[48] = { 1, 2, 3 };
    CK_ATTRIBUTE t[] = {
      { CKA_CLASS, &secret, sizeof(secret) },
      { CKA_KEY_TYPE, &xts, sizeof(xts) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_ENCRYPT, &yes, sizeof(yes) },
      { CKA_VALUE, value, sizeof(value) },
    };
    CK_MECHANISM m = { CKM_AES_XTS, iv, sizeof(iv) };
    CK_OBJECT_HANDLE key = 0;
    rv = f->C_CreateObject(sess, t, 5, &key);
    CHECKC(rv == CKR_OK, "48-byte XTS key imports");
    rv = f->C_EncryptInit(sess, &m, key);
    CHECKC(rv == CKR_KEY_SIZE_RANGE, "48-byte XTS key is KEY_SIZE_RANGE");
  }
}

void roundtrip_import_legs(struct rt_fixture *fx, CK_SESSION_HANDLE sess) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  int isProxy = fx->isProxy;
  CK_RV rv;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
    /* ---- key import: RSA/EC component templates create keys ---- */
    {
      /* OpenSSL 4.0.2 vectors (shared with KeyImportSpec). */
      static const char hn[] =
      "bf249542389ea0de381c11c04c7777e6c56106165ec581cc378e6f9022cd2b4f"
      "efd66e575e7043004afef1e4916177cea097cef02d4f09de587d869840cd75ec"
      "a6adb70c19824f9a8a573c9ac337876cd2c490e6c5d69a686386009d54d13f1b"
      "1be0a71055f23717d81bdc060c29d0ec7a6d8280a677ab92d65c9b64981300e4"
      "a4eb60e4180189362c964ba3d55ca2db2d2998331ea0e87ab44d577fe8533717"
      "9f02cf8d71404b4f8bd99e4e3e636c45ceea91e7660165f35451ee15fd44b42a"
      "5eee7552aaccc25737be7f3d43542a43cc46b39fb127608c5a055327d339855e"
      "838995295160067a417cc8c3095ee012bf078da33c71becae36b9805c174f357";
      static const char he[] =
      "010001";
      static const char hd[] =
      "02147aaaa8fabcedbe219165e22478ac626079befb92b2fa0f1960886a8088b9"
      "f5765966b4fde16a1ae6d1a8b6eb9f1b4e0468e43f31f97daf167fef9f363d29"
      "7144e4558adf855092b47bfc83d1a7b51cf40ba449e9d9c34cb5f4181788b162"
      "f0f78db4854d934b91f6a25079ddbdf5722847ea70cff8e62a540152e3bec287"
      "3598079bf1965083cca686d500ab2867c43db553dd2894a3014fa30814f58966"
      "b7f91e71b9c6928f41d22587daa3a939b409b9aeac3765404b0b3a890000c2e3"
      "480d90950529f73df1340f69cc8be3c69def997524a3883cc618f51a81130842"
      "f094b95699d093acb3e8c59a9a65b968101f6220638265e398f8f65ba6363ca5";
      static const char hp[] =
      "f38edb79d7c425b930bee769f17aa3cc565f6e0a72b7fd0c734a0257960213f5"
      "c5c5d16887e80d0d8c9136daa855e26e38319f7cd5f454b875e9eff1c9a6dc88"
      "753a65d825d079d1fd9b8d1843e250793279877e1db7bd932b09473a1973ce71"
      "0f5179baf192a17052a66c5247205bdad49fb48938b6590d5f2154820337498b";
      static const char hq[] =
      "c8e8439d64764eaff4f6bf45bc56df3280d3c5aeedae00f0099f3d169db75f3a"
      "0105900eef944f120f0d49d63d623e07b6feafa043914bf8e4ae243a9f82b853"
      "dc1e347b262a250423d1f53f097cdce6677813a277f8eca15b5a61acb08bbdc2"
      "042a0457492f09488ab22936aa8e098798484a230f3c4d27294589d4c8a1bee5";
      static const char hdp[] =
      "17e28b9d804e6910a73a21819f3fd2ae684e05819acc76517140f1c7db1b2b0f"
      "f02c3d240e27f097c2903f1be4643fc765556079a295ca7528831f97cb99c488"
      "d14e3fcc99b0bf319bb85476ebb95700fbb5355765dcae07afb1c23d6d5f9100"
      "3f6b530fc53f06fbf7ef0032756d33f4dae32a96466c83812f321a9281743b8f";
      static const char hdq[] =
      "80b900096a02bb2bd5e1fa6f2ddae32ab28bfd0eb54e555f766ac673251e062f"
      "5dd43896b93de6e3852d586fa1e8be21a747cb32fdd7ac3b8e195d310a5e70c7"
      "9a32e8213734ad7ed78c807ba112955e325127136396e3d606780438e6ecc1e9"
      "fb4d0876fc76dc95d3f78e9c6dee8f80873b59f4d8a02436c124c2c8c8bb8959";
      static const char hqi[] =
      "3cefd2574cbb2056d55f71c3fe82090a9797c6c038d1ef045e0373081801f4e4"
      "68f7822b9580bcd21aac3c601a330ca745978cd01761cbccf29201086defab1f"
      "08ec5024b60b79ed839dbf43c9c35a07da5cf8163fc4c57a1e06b20378077dab"
      "fb54e39d56bf2a4d478187829ec00236001f1503a903482246a21aac1c04ae4f";
      static const char hscalar[] =
      "5bc5fc2e1cb344d11de202ea057cbfd5da5f9a9a54a83fda363e5742b044366c";
      static const char hpoint[] =
      "044104a113ffac941b89a293f5bb308496c60f74732c92b5724a97191ba3f76d"
      "afa9b00ba279852742b80f7e8bc51f7fd41b368d1c611c391a4abd0559ddf16b"
      "63ee01";
      prvcls = CKO_PRIVATE_KEY;
      pubcls = CKO_PUBLIC_KEY;
      rsakt = CKK_RSA;
      eckt = CKK_EC;
      rsaPriv = 0;
      rsaPub = 0;
      ecPriv = 0;
      ecPub = 0;
      CHECKC(hex_to_bytes(hn, n, sizeof(n)) == sizeof(n), "fixture n parses");
      CHECKC(hex_to_bytes(he, e, sizeof(e)) == 3, "fixture e parses");
      CHECKC(hex_to_bytes(hd, d, sizeof(d)) == sizeof(d), "fixture d parses");
      CHECKC(hex_to_bytes(hp, p, sizeof(p)) == sizeof(p), "fixture p parses");
      CHECKC(hex_to_bytes(hq, q, sizeof(q)) == sizeof(q), "fixture q parses");
      CHECKC(hex_to_bytes(hdp, dp, sizeof(dp)) == sizeof(dp), "fixture dp parses");
      CHECKC(hex_to_bytes(hdq, dq, sizeof(dq)) == sizeof(dq), "fixture dq parses");
      CHECKC(hex_to_bytes(hqi, qi, sizeof(qi)) == sizeof(qi), "fixture qi parses");
      CHECKC(hex_to_bytes(hscalar, scalar, sizeof(scalar)) == sizeof(scalar),
             "fixture scalar parses");
      CHECKC(hex_to_bytes(hpoint, point, sizeof(point)) == sizeof(point),
             "fixture point parses");
      {
        CK_ATTRIBUTE rtmpl[] = {
          { CKA_CLASS, &prvcls, sizeof(prvcls) },
          { CKA_KEY_TYPE, &rsakt, sizeof(rsakt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_SENSITIVE, &no, sizeof(no) },
          { CKA_EXTRACTABLE, &yes, sizeof(yes) },
          { CKA_MODULUS, n, sizeof(n) },
          { CKA_PUBLIC_EXPONENT, e, 3 },
          { CKA_PRIVATE_EXPONENT, d, sizeof(d) },
          { CKA_PRIME_1, p, sizeof(p) },
          { CKA_PRIME_2, q, sizeof(q) },
          { CKA_EXPONENT_1, dp, sizeof(dp) },
          { CKA_EXPONENT_2, dq, sizeof(dq) },
          { CKA_COEFFICIENT, qi, sizeof(qi) },
        };
        CK_ATTRIBUTE g[] = { { CKA_MODULUS, NULL_PTR, 0 } };
        CK_BYTE got[256];
        rv = f->C_CreateObject(sess, rtmpl, 13, &rsaPriv);
        CHECKC(rv == CKR_OK && rsaPriv != 0, "RSA private import ok");
        g[0].pValue = got;
        g[0].ulValueLen = sizeof(got);
        rv = f->C_GetAttributeValue(sess, rsaPriv, g, 1);
        CHECKC(rv == CKR_OK && g[0].ulValueLen == sizeof(n) &&
                   memcmp(got, n, sizeof(n)) == 0,
               "RSA modulus reads back");
      }
      {
        CK_ATTRIBUTE rtmpl[] = {
          { CKA_CLASS, &pubcls, sizeof(pubcls) },
          { CKA_KEY_TYPE, &rsakt, sizeof(rsakt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_MODULUS, n, sizeof(n) },
          { CKA_PUBLIC_EXPONENT, e, 3 },
        };
        rv = f->C_CreateObject(sess, rtmpl, 5, &rsaPub);
        CHECKC(rv == CKR_OK && rsaPub != 0, "RSA public import ok");
      }
      /* Native struct params: real CK_RSA_PKCS_PSS_PARAMS and
       * CK_RSA_PKCS_OAEP_PARAMS through the Init planners. */
      {
        CK_ATTRIBUTE pssPrivT[] = {
          { CKA_CLASS, &prvcls, sizeof(prvcls) },
          { CKA_KEY_TYPE, &rsakt, sizeof(rsakt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_SENSITIVE, &no, sizeof(no) },
          { CKA_EXTRACTABLE, &yes, sizeof(yes) },
          { CKA_SIGN, &yes, sizeof(yes) },
          { CKA_DECRYPT, &yes, sizeof(yes) },
          { CKA_DERIVE, &yes, sizeof(yes) },
          { CKA_MODULUS, n, sizeof(n) },
          { CKA_PUBLIC_EXPONENT, e, 3 },
          { CKA_PRIVATE_EXPONENT, d, sizeof(d) },
          { CKA_PRIME_1, p, sizeof(p) },
          { CKA_PRIME_2, q, sizeof(q) },
          { CKA_EXPONENT_1, dp, sizeof(dp) },
          { CKA_EXPONENT_2, dq, sizeof(dq) },
          { CKA_COEFFICIENT, qi, sizeof(qi) },
        };
        CK_ATTRIBUTE pssPubT[] = {
          { CKA_CLASS, &pubcls, sizeof(pubcls) },
          { CKA_KEY_TYPE, &rsakt, sizeof(rsakt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_VERIFY, &yes, sizeof(yes) },
          { CKA_ENCRYPT, &yes, sizeof(yes) },
          { CKA_MODULUS, n, sizeof(n) },
          { CKA_PUBLIC_EXPONENT, e, 3 },
        };
        CK_OBJECT_HANDLE pssPriv = 0, pssPub = 0;
        CK_RSA_PKCS_PSS_PARAMS pss;
        CK_RSA_PKCS_OAEP_PARAMS oaep;
        CK_MECHANISM sm, em;
        CK_BYTE psig[256], ctext[256], back[256];
        CK_ULONG psigLen, ctextLen, backLen;
        CK_BYTE labelL[] = { 'L' }, labelX[] = { 'X' };
        CK_BYTE msg[] = { 'a', 'b', 'c' };
        /* Deliberately not block-aligned (27 bytes): OAEP inputs
         * are length-bounded, never block-framed. */
        CK_BYTE plain[27] = { 'O','A','E','P',' ','p','a','r','a','m',
                              'e','t','e','r','-','f','i','d','e','l',
                              'i','t','y',' ','p','r','o' };
        CK_BYTE big[200] = { 0 };
        rv = f->C_CreateObject(sess, pssPrivT, 16, &pssPriv);
        CHECKC(rv == CKR_OK && pssPriv != 0, "PSS RSA private imports");
        rv = f->C_CreateObject(sess, pssPubT, 7, &pssPub);
        CHECKC(rv == CKR_OK && pssPub != 0, "PSS RSA public imports");
        pss.hashAlg = CKM_SHA256;
        pss.mgf = CKG_MGF1_SHA256;
        pss.sLen = 32;
        sm.mechanism = CKM_SHA256_RSA_PKCS_PSS;
        sm.pParameter = &pss;
        sm.ulParameterLen = sizeof(pss);
        rv = f->C_SignInit(sess, &sm, pssPriv);
        CHECKC(rv == CKR_OK, "PSS native-struct SignInit ok");
        psigLen = sizeof(psig);
        rv = f->C_Sign(sess, msg, sizeof(msg), psig, &psigLen);
        CHECKC(rv == CKR_OK && psigLen == 256, "PSS sign yields 256 bytes");
        rv = f->C_VerifyInit(sess, &sm, pssPub);
        CHECKC(rv == CKR_OK, "PSS native-struct VerifyInit ok");
        rv = f->C_Verify(sess, msg, sizeof(msg), psig, psigLen);
        CHECKC(rv == CKR_OK, "PSS verify of its own signature ok");
        pssRawChecks(f, sess, pssPriv, pssPub);
        ctrLimitChecks(f, sess);
        refusalCodeChecks(f, sess, pssPriv);
        oaep.hashAlg = CKM_SHA256;
        oaep.mgf = CKG_MGF1_SHA256;
        oaep.source = CKZ_DATA_SPECIFIED;
        oaep.pSourceData = NULL_PTR;
        oaep.ulSourceDataLen = 0;
        em.mechanism = CKM_RSA_PKCS_OAEP;
        em.pParameter = &oaep;
        em.ulParameterLen = sizeof(oaep);
        rv = f->C_EncryptInit(sess, &em, pssPub);
        CHECKC(rv == CKR_OK, "OAEP native-struct EncryptInit ok");
        ctextLen = sizeof(ctext);
        rv = f->C_Encrypt(sess, plain, sizeof(plain), ctext, &ctextLen);
        CHECKC(rv == CKR_OK && ctextLen == 256, "OAEP encrypt yields 256 bytes");
        rv = f->C_DecryptInit(sess, &em, pssPriv);
        CHECKC(rv == CKR_OK, "OAEP native-struct DecryptInit ok");
        backLen = sizeof(back);
        rv = f->C_Decrypt(sess, ctext, ctextLen, back, &backLen);
        CHECKC(rv == CKR_OK && backLen == sizeof(plain) &&
                   memcmp(back, plain, sizeof(plain)) == 0,
               "OAEP decrypt round-trips");
        /* Labeled OAEP: the same label round-trips, a wrong label
         * refuses (this leg proves the label pointer is chased). */
        oaep.pSourceData = labelL;
        oaep.ulSourceDataLen = sizeof(labelL);
        rv = f->C_EncryptInit(sess, &em, pssPub);
        CHECKC(rv == CKR_OK, "labeled OAEP EncryptInit ok");
        ctextLen = sizeof(ctext);
        rv = f->C_Encrypt(sess, plain, sizeof(plain), ctext, &ctextLen);
        CHECKC(rv == CKR_OK, "labeled OAEP encrypt ok");
        rv = f->C_DecryptInit(sess, &em, pssPriv);
        CHECKC(rv == CKR_OK, "labeled OAEP DecryptInit ok");
        backLen = sizeof(back);
        rv = f->C_Decrypt(sess, ctext, ctextLen, back, &backLen);
        CHECKC(rv == CKR_OK && backLen == sizeof(plain) &&
                   memcmp(back, plain, sizeof(plain)) == 0,
               "labeled OAEP decrypt round-trips");
        oaep.pSourceData = labelX;
        oaep.ulSourceDataLen = sizeof(labelX);
        rv = f->C_DecryptInit(sess, &em, pssPriv);
        CHECKC(rv == CKR_OK, "wrong-label OAEP DecryptInit ok");
        backLen = sizeof(back);
        rv = f->C_Decrypt(sess, ctext, ctextLen, back, &backLen);
        CHECKC(rv != CKR_OK, "wrong-label OAEP decrypt refuses");
        /* Over-long input refuses (backend k-2*hLen-2 bound:
         * 200 > 256-64-2). */
        oaep.pSourceData = NULL_PTR;
        oaep.ulSourceDataLen = 0;
        rv = f->C_EncryptInit(sess, &em, pssPub);
        CHECKC(rv == CKR_OK, "over-long OAEP EncryptInit ok");
        ctextLen = sizeof(ctext);
        rv = f->C_Encrypt(sess, big, sizeof(big), ctext, &ctextLen);
        CHECKC(rv != CKR_OK, "over-long OAEP encrypt refuses");
        /* ECDH + SHA-KDF derive through the opaque intake. */
        {
          CK_OBJECT_CLASS seccls = CKO_SECRET_KEY;
          CK_KEY_TYPE genkt = CKK_GENERIC_SECRET;
          CK_ULONG vlen = 32;
          CK_ATTRIBUTE ecBaseT[] = {
            { CKA_CLASS, &prvcls, sizeof(prvcls) },
            { CKA_KEY_TYPE, &eckt, sizeof(eckt) },
            { CKA_TOKEN, &no, sizeof(no) },
            { CKA_SENSITIVE, &no, sizeof(no) },
            { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            { CKA_DERIVE, &yes, sizeof(yes) },
            { CKA_EC_PARAMS, rparams, sizeof(rparams) },
            { CKA_VALUE, scalar, sizeof(scalar) },
          };
          CK_BYTE genval[32] = { 'b','a','s','e','-','m','a','t','e','r','i','a','l','!','!','!',
                                 '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f' };
          CK_ATTRIBUTE genBaseT[] = {
            { CKA_CLASS, &seccls, sizeof(seccls) },
            { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
            { CKA_TOKEN, &no, sizeof(no) },
            { CKA_DERIVE, &yes, sizeof(yes) },
            { CKA_VALUE, genval, sizeof(genval) },
          };
          CK_ATTRIBUTE dtmpl[] = {
            { CKA_CLASS, &seccls, sizeof(seccls) },
            { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
            { CKA_VALUE_LEN, &vlen, sizeof(vlen) },
            { CKA_TOKEN, &no, sizeof(no) },
            { CKA_SENSITIVE, &no, sizeof(no) },
            { CKA_EXTRACTABLE, &yes, sizeof(yes) },
          };
          CK_OBJECT_HANDLE ecBase = 0, genBase = 0;
          CK_OBJECT_HANDLE d1 = 0, d2 = 0, d3 = 0, d4 = 0, d5 = 0;
          CK_ECDH1_DERIVE_PARAMS ecdh;
          CK_MECHANISM dm, km, shm;
          CK_BYTE sec1[32], sec2[32], kd1[32], kd2[32], dgst[32];
          CK_ULONG secLen, secLen2, kdLen, kdLen2, dgstLen;
          CK_ATTRIBUTE gsec[] = { { CKA_VALUE, sec1, sizeof(sec1) } };
          CK_ATTRIBUTE gsec2[] = { { CKA_VALUE, sec2, sizeof(sec2) } };
          CK_ATTRIBUTE gkd[] = { { CKA_VALUE, kd1, sizeof(kd1) } };
          CK_ATTRIBUTE gkd2[] = { { CKA_VALUE, kd2, sizeof(kd2) } };
          CK_BYTE garbage[65] = { 0 };
          CK_MECHANISM badm;
          rv = f->C_CreateObject(sess, ecBaseT, 8, &ecBase);
          CHECKC(rv == CKR_OK && ecBase != 0, "ECDH base imports");
          /* The fixture point is DER-wrapped (04 41 || raw); the
           * peer travels as the raw 65-byte point. */
          ecdh.kdf = CKD_NULL;
          ecdh.ulSharedDataLen = 0;
          ecdh.pSharedData = NULL_PTR;
          ecdh.ulPublicDataLen = sizeof(point) - 2;
          ecdh.pPublicData = point + 2;
          dm.mechanism = CKM_ECDH1_DERIVE;
          dm.pParameter = &ecdh;
          dm.ulParameterLen = sizeof(ecdh);
          rv = f->C_DeriveKey(sess, &dm, ecBase, dtmpl, 6, &d1);
          CHECKC(rv == CKR_OK && d1 != 0, "ECDH derive ok");
          secLen = sizeof(sec1);
          gsec[0].ulValueLen = secLen;
          rv = f->C_GetAttributeValue(sess, d1, gsec, 1);
          CHECKC(rv == CKR_OK && gsec[0].ulValueLen == 32,
                 "ECDH secret reads 32 bytes");
          rv = f->C_DeriveKey(sess, &dm, ecBase, dtmpl, 6, &d2);
          CHECKC(rv == CKR_OK && d2 != 0, "ECDH derive replays");
          secLen2 = sizeof(sec2);
          gsec2[0].ulValueLen = secLen2;
          rv = f->C_GetAttributeValue(sess, d2, gsec2, 1);
          CHECKC(rv == CKR_OK && gsec2[0].ulValueLen == 32 &&
                     memcmp(sec1, sec2, 32) == 0,
                 "ECDH secret deterministic");
          /* Wrong-typed base refuses before params are examined. */
          badm.mechanism = CKM_ECDH1_DERIVE;
          badm.pParameter = garbage;
          badm.ulParameterLen = sizeof(garbage);
          rv = f->C_DeriveKey(sess, &badm, pssPriv, dtmpl, 6, &d3);
          if (!isProxy) {
            CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT && d3 == 0,
                   "ECDH with RSA base and garbage params refused typed");
          } else {
            /* Derive-path shape gate refuses the garbage params
             * before the key-type check runs: known divergence
             * (direct reports KEY_TYPE_INCONSISTENT). */
            CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && d3 == 0,
                   "proxied ECDH-RSA-garbage refused params-first");
          }
          rv = f->C_DeriveKey(sess, &dm, pssPriv, dtmpl, 6, &d3);
          CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT && d3 == 0,
                 "ECDH with RSA base and valid params refused typed");
          rv = f->C_DestroyObject(sess, d2);
          CHECKC(rv == CKR_OK, "second secret destroyed");
          km.mechanism = CKM_SHA3_256_KEY_DERIVE;
          km.pParameter = NULL_PTR;
          km.ulParameterLen = 0;
          rv = f->C_DeriveKey(sess, &km, d2, dtmpl, 6, &d4);
          CHECKC(rv == CKR_KEY_HANDLE_INVALID && d4 == 0,
                 "derive with destroyed base refused typed");
          rv = f->C_CreateObject(sess, genBaseT, 5, &genBase);
          CHECKC(rv == CKR_OK && genBase != 0, "KDF base imports");
          rv = f->C_DeriveKey(sess, &km, genBase, dtmpl, 6, &d3);
          CHECKC(rv == CKR_OK && d3 != 0, "SHA3-256 derive ok");
          kdLen = sizeof(kd1);
          gkd[0].ulValueLen = kdLen;
          rv = f->C_GetAttributeValue(sess, d3, gkd, 1);
          CHECKC(rv == CKR_OK && gkd[0].ulValueLen == 32,
                 "SHA3-256 derived value reads 32 bytes");
          rv = f->C_DeriveKey(sess, &km, genBase, dtmpl, 6, &d4);
          CHECKC(rv == CKR_OK && d4 != 0, "SHA3-256 derive replays");
          kdLen2 = sizeof(kd2);
          gkd2[0].ulValueLen = kdLen2;
          rv = f->C_GetAttributeValue(sess, d4, gkd2, 1);
          CHECKC(rv == CKR_OK && gkd2[0].ulValueLen == 32 &&
                     memcmp(kd1, kd2, 32) == 0,
                 "SHA3-256 derived value deterministic");
          rv = f->C_DeriveKey(sess, &km, ecBase, dtmpl, 6, &d5);
          CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT && d5 == 0,
                 "SHA3-256 derive with EC base refused typed");
          /* Token self-consistency: derived == Digest(base). */
          shm.mechanism = CKM_SHA3_256;
          shm.pParameter = NULL_PTR;
          shm.ulParameterLen = 0;
          rv = f->C_DigestInit(sess, &shm);
          CHECKC(rv == CKR_OK, "SHA3-256 DigestInit ok");
          dgstLen = sizeof(dgst);
          rv = f->C_Digest(sess, genval, sizeof(genval), dgst, &dgstLen);
          CHECKC(rv == CKR_OK && dgstLen == 32 && memcmp(dgst, kd1, 32) == 0,
                 "SHA3-256 derived equals token digest");
          /* 11g MD5-KD: digest-width derive through the opaque intake. */
          {
            CK_ULONG vlen16 = 16;
            CK_ATTRIBUTE mdtmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &vlen16, sizeof(vlen16) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_MECHANISM mdm;
            CK_OBJECT_HANDLE md1 = 0, md2 = 0;
            CK_BYTE mdv1[16], mdv2[16];
            CK_ATTRIBUTE gmd[] = { { CKA_VALUE, mdv1, sizeof(mdv1) } };
            CK_ATTRIBUTE gmd2[] = { { CKA_VALUE, mdv2, sizeof(mdv2) } };
            mdm.mechanism = CKM_MD5_KEY_DERIVATION;
            mdm.pParameter = NULL_PTR;
            mdm.ulParameterLen = 0;
            rv = f->C_DeriveKey(sess, &mdm, genBase, mdtmpl, 6, &md1);
            CHECKC(rv == CKR_OK && md1 != 0, "MD5 derive ok");
            rv = f->C_GetAttributeValue(sess, md1, gmd, 1);
            CHECKC(rv == CKR_OK && gmd[0].ulValueLen == 16,
                   "MD5 derived value reads 16 bytes");
            rv = f->C_DeriveKey(sess, &mdm, genBase, mdtmpl, 6, &md2);
            CHECKC(rv == CKR_OK && md2 != 0, "MD5 derive replays");
            rv = f->C_GetAttributeValue(sess, md2, gmd2, 1);
            CHECKC(rv == CKR_OK && memcmp(mdv1, mdv2, 16) == 0,
                   "MD5 derived value deterministic");
          }
          /* 11g SHAKE-KD: variable-length XOF derive; the length
           * rides the template, truncation is the prefix, and the
           * over-ceiling request refuses typed. */
          {
            CK_ULONG vlen64b = 64, vlenHuge = 65537;
            CK_ATTRIBUTE xtmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &vlen64b, sizeof(vlen64b) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_ATTRIBUTE xhuge[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &vlenHuge, sizeof(vlenHuge) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_MECHANISM xm;
            CK_OBJECT_HANDLE x1 = 0, x2 = 0, xbad = 0;
            CK_BYTE xv1[32], xv2[64];
            CK_ATTRIBUTE gx[] = { { CKA_VALUE, xv1, sizeof(xv1) } };
            CK_ATTRIBUTE gx2[] = { { CKA_VALUE, xv2, sizeof(xv2) } };
            xm.mechanism = CKM_SHAKE_128_KEY_DERIVATION;
            xm.pParameter = NULL_PTR;
            xm.ulParameterLen = 0;
            rv = f->C_DeriveKey(sess, &xm, genBase, dtmpl, 6, &x1);
            CHECKC(rv == CKR_OK && x1 != 0, "SHAKE-128 derive ok");
            rv = f->C_GetAttributeValue(sess, x1, gx, 1);
            CHECKC(rv == CKR_OK && gx[0].ulValueLen == 32,
                   "SHAKE-128 derived value reads 32 bytes");
            rv = f->C_DeriveKey(sess, &xm, genBase, xtmpl, 6, &x2);
            CHECKC(rv == CKR_OK && x2 != 0, "SHAKE-128 derive at 64 ok");
            rv = f->C_GetAttributeValue(sess, x2, gx2, 1);
            CHECKC(rv == CKR_OK && gx2[0].ulValueLen == 64 &&
                       memcmp(xv1, xv2, 32) == 0,
                   "SHAKE-128 truncation is the prefix");
            rv = f->C_DeriveKey(sess, &xm, genBase, xhuge, 6, &xbad);
            CHECKC(rv == CKR_KEY_SIZE_RANGE && xbad == 0,
                   "SHAKE-128 over-ceiling refused typed");
          }
          /* TLS-PRF: C-surface KAT (libcrypto-oracle bytes), replay,
           * and typed refusals. */
          {
            CK_BYTE ksec[48];
            CK_BYTE prf1[48], prf2[48];
            CK_ULONG prfLen, prfLen2, vlen48 = 48;
            CK_OBJECT_HANDLE prfBase = 0, pd1 = 0, pd2 = 0, pd3 = 0;
            CK_TLS_PRF_PARAMS prf;
            CK_MECHANISM pm, badpm;
            CK_BYTE label[] = "test label";
            CK_BYTE seed[] = "0123456789abcdef";
            CK_BYTE want[48] = {
              0x7b,0x98,0x6b,0x57,0xec,0xc5,0x57,0x5e,0x7a,0xc2,0x6a,0x43,
              0xf5,0x03,0xa3,0xb4,0xb2,0xd0,0x72,0x1c,0x16,0xa9,0x17,0x6f,
              0x2f,0x6d,0x6e,0xc4,0x26,0x29,0x49,0x04,0xa1,0x21,0x84,0x2a,
              0x6d,0x2c,0x1c,0x7a,0x1c,0xd0,0x0f,0xc0,0xf4,0x8e,0xd8,0xa8
            };
            CK_ATTRIBUTE prfBaseT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_VALUE, ksec, sizeof(ksec) },
            };
            CK_ATTRIBUTE ptmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &vlen48, sizeof(vlen48) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_ATTRIBUTE gprf[] = { { CKA_VALUE, prf1, sizeof(prf1) } };
            CK_ATTRIBUTE gprf2[] = { { CKA_VALUE, prf2, sizeof(prf2) } };
            int i;
            for (i = 0; i < 48; i++) ksec[i] = (CK_BYTE)i;
            rv = f->C_CreateObject(sess, prfBaseT, 5, &prfBase);
            CHECKC(rv == CKR_OK && prfBase != 0, "TLS-PRF base imports");
            prf.pSeed = seed;
            prf.ulSeedLen = sizeof(seed) - 1;
            prf.pLabel = label;
            prf.ulLabelLen = sizeof(label) - 1;
            prf.pOutput = NULL_PTR;
            prf.pulOutputLen = NULL_PTR;
            pm.mechanism = CKM_TLS_PRF;
            pm.pParameter = &prf;
            pm.ulParameterLen = sizeof(prf);
            rv = f->C_DeriveKey(sess, &pm, prfBase, ptmpl, 6, &pd1);
            CHECKC(rv == CKR_OK && pd1 != 0, "TLS-PRF derive ok");
            prfLen = sizeof(prf1);
            gprf[0].ulValueLen = prfLen;
            rv = f->C_GetAttributeValue(sess, pd1, gprf, 1);
            CHECKC(rv == CKR_OK && gprf[0].ulValueLen == 48 &&
                       memcmp(prf1, want, 48) == 0,
                   "TLS-PRF derived matches KAT bytes");
            rv = f->C_DeriveKey(sess, &pm, prfBase, ptmpl, 6, &pd2);
            CHECKC(rv == CKR_OK && pd2 != 0, "TLS-PRF derive replays");
            prfLen2 = sizeof(prf2);
            gprf2[0].ulValueLen = prfLen2;
            rv = f->C_GetAttributeValue(sess, pd2, gprf2, 1);
            CHECKC(rv == CKR_OK && gprf2[0].ulValueLen == 48 &&
                       memcmp(prf1, prf2, 48) == 0,
                   "TLS-PRF derived deterministic");
            rv = f->C_DeriveKey(sess, &pm, ecBase, ptmpl, 6, &pd3);
            CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT && pd3 == 0,
                   "TLS-PRF with EC base refused typed");
            badpm.mechanism = CKM_TLS_PRF;
            badpm.pParameter = garbage;
            badpm.ulParameterLen = sizeof(garbage);
            rv = f->C_DeriveKey(sess, &badpm, prfBase, ptmpl, 6, &pd3);
            if (!isProxy) {
              CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && pd3 == 0,
                     "TLS-PRF with garbage params refused typed");
            } else {
              /* Derive-path shape gate fails closed on the zero
               * image: known divergence (direct reports
               * ARGUMENTS_BAD; v0.2.0 served an empty-params
               * derive via the NULL-on-miss contract). */
              CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && pd3 == 0,
                     "proxied zero-image params refused closed");
            }
            rv = f->C_DestroyObject(sess, pd2);
            CHECKC(rv == CKR_OK, "second TLS-PRF secret destroyed");
          }
          {
            /* SP 800-108 through the native KDF structs
             * (HMAC-SHA256 PRF, oracle-profile data params):
             * counter + feedback KAT bytes, replay
             * determinism, and typed refusals. */
            CK_BYTE kmat[32];
            CK_BYTE gotc[16], gotc2[16], gotf[16];
            CK_OBJECT_HANDLE kbase = 0, kd1 = 0, kd2 = 0, kd3 = 0;
            CK_SP800_108_COUNTER_FORMAT cf;
            CK_SP800_108_DKM_LENGTH_FORMAT dlf;
            CK_PRF_DATA_PARAM dps[5];
            CK_PRF_DATA_PARAM dpsFb[5];
            CK_SP800_108_KDF_PARAMS kp;
            CK_SP800_108_FEEDBACK_KDF_PARAMS fp;
            CK_MECHANISM km, fm, badkm;
            CK_BYTE slabel[] = "SP800-108 test label";
            CK_BYTE sctx[] = "SP800-108 test context";
            CK_BYTE ssep[] = { 0x00 };
            CK_BYTE siv[16];
            CK_BYTE wantc[16] = {
              0xca,0xff,0x7a,0x6a,0x35,0xca,0x9b,0x35,
              0xaf,0xcc,0x64,0xfa,0x65,0x8d,0x8b,0xc2
            };
            CK_BYTE wantf[16] = {
              0x6e,0x5e,0x3e,0x70,0x4d,0x68,0x2f,0x4c,
              0x42,0x06,0x81,0xf6,0x0d,0x46,0xda,0x54
            };
            CK_ULONG vlen16 = 16;
            CK_ATTRIBUTE kbaseT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_VALUE, kmat, sizeof(kmat) },
            };
            CK_ATTRIBUTE ktmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &vlen16, sizeof(vlen16) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_ATTRIBUTE gkc[] = { { CKA_VALUE, gotc, sizeof(gotc) } };
            CK_ATTRIBUTE gkc2[] = { { CKA_VALUE, gotc2, sizeof(gotc2) } };
            CK_ATTRIBUTE gkf[] = { { CKA_VALUE, gotf, sizeof(gotf) } };
            int i;
            for (i = 0; i < 32; i++) kmat[i] = (CK_BYTE)i;
            for (i = 0; i < 16; i++) siv[i] = (CK_BYTE)i;
            rv = f->C_CreateObject(sess, kbaseT, 5, &kbase);
            CHECKC(rv == CKR_OK && kbase != 0, "SP800 base imports");
            cf.bLittleEndian = CK_FALSE;
            cf.ulWidthInBits = 32;
            dlf.dkmLengthMethod = CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS;
            dlf.bLittleEndian = CK_FALSE;
            dlf.ulWidthInBits = 32;
            dps[0].type = CK_SP800_108_ITERATION_VARIABLE;
            dps[0].pValue = &cf;
            dps[0].ulValueLen = sizeof(cf);
            dps[1].type = CK_SP800_108_BYTE_ARRAY;
            dps[1].pValue = slabel;
            dps[1].ulValueLen = sizeof(slabel) - 1;
            dps[2].type = CK_SP800_108_BYTE_ARRAY;
            dps[2].pValue = ssep;
            dps[2].ulValueLen = sizeof(ssep);
            dps[3].type = CK_SP800_108_BYTE_ARRAY;
            dps[3].pValue = sctx;
            dps[3].ulValueLen = sizeof(sctx) - 1;
            dps[4].type = CK_SP800_108_DKM_LENGTH;
            dps[4].pValue = &dlf;
            dps[4].ulValueLen = sizeof(dlf);
            kp.prfType = CKM_SHA256_HMAC;
            kp.ulNumberOfDataParams = 5;
            kp.pDataParams = dps;
            kp.ulAdditionalDerivedKeys = 0;
            kp.pAdditionalDerivedKeys = NULL_PTR;
            km.mechanism = CKM_SP800_108_COUNTER_KDF;
            km.pParameter = &kp;
            km.ulParameterLen = sizeof(kp);
            rv = f->C_DeriveKey(sess, &km, kbase, ktmpl, 6, &kd1);
            CHECKC(rv == CKR_OK && kd1 != 0, "SP800 counter derive ok");
            gkc[0].ulValueLen = sizeof(gotc);
            rv = f->C_GetAttributeValue(sess, kd1, gkc, 1);
            CHECKC(rv == CKR_OK && gkc[0].ulValueLen == 16 &&
                       memcmp(gotc, wantc, 16) == 0,
                   "SP800 counter matches KAT bytes");
            rv = f->C_DeriveKey(sess, &km, kbase, ktmpl, 6, &kd2);
            CHECKC(rv == CKR_OK && kd2 != 0, "SP800 counter replays");
            gkc2[0].ulValueLen = sizeof(gotc2);
            rv = f->C_GetAttributeValue(sess, kd2, gkc2, 1);
            CHECKC(rv == CKR_OK && gkc2[0].ulValueLen == 16 &&
                       memcmp(gotc, gotc2, 16) == 0,
                   "SP800 counter deterministic");
            /* Feedback callers send the iteration variable as
             * NULL/0 (no counter in this mode). */
            dpsFb[0].type = CK_SP800_108_ITERATION_VARIABLE;
            dpsFb[0].pValue = NULL_PTR;
            dpsFb[0].ulValueLen = 0;
            for (i = 1; i < 5; i++) dpsFb[i] = dps[i];
            fp.prfType = CKM_SHA256_HMAC;
            fp.ulNumberOfDataParams = 5;
            fp.pDataParams = dpsFb;
            fp.ulIVLen = sizeof(siv);
            fp.pIV = siv;
            fp.ulAdditionalDerivedKeys = 0;
            fp.pAdditionalDerivedKeys = NULL_PTR;
            fm.mechanism = CKM_SP800_108_FEEDBACK_KDF;
            fm.pParameter = &fp;
            fm.ulParameterLen = sizeof(fp);
            rv = f->C_DeriveKey(sess, &fm, kbase, ktmpl, 6, &kd3);
            CHECKC(rv == CKR_OK && kd3 != 0, "SP800 feedback derive ok");
            gkf[0].ulValueLen = sizeof(gotf);
            rv = f->C_GetAttributeValue(sess, kd3, gkf, 1);
            CHECKC(rv == CKR_OK && gkf[0].ulValueLen == 16 &&
                       memcmp(gotf, wantf, 16) == 0,
                   "SP800 feedback matches KAT bytes");
            rv = f->C_DeriveKey(sess, &km, ecBase, ktmpl, 6, &kd3);
            CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
                   "SP800 with EC base refused typed");
            badkm.mechanism = CKM_SP800_108_COUNTER_KDF;
            badkm.pParameter = garbage;
            badkm.ulParameterLen = sizeof(garbage);
            rv = f->C_DeriveKey(sess, &badkm, kbase, ktmpl, 6, &kd3);
            CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                   "SP800 with garbage params refused typed");
            rv = f->C_DestroyObject(sess, kd2);
            CHECKC(rv == CKR_OK, "second SP800 secret destroyed");
          }
          {
            /* TLS-KDF through the native derive structs: the TLS
             * 1.0 master, TLS 1.2 master, extended master, and
             * free-label KDF (RFC 5705 context) shapes. Outputs
             * are the 16-byte prefixes of the committed KATs
             * (base 0..47, client random 0..31, server random
             * 32..63, session hash 0..31); plus replay
             * determinism and typed refusals. The DH legs share
             * these intakes (pinned in Haskell). */
            CK_BYTE tsec[48];
            CK_BYTE tcli[32], tsrv[32], tsess[32];
            CK_BYTE got10[16], got12[16], gotx[16], gotk[16], gotk2[16];
            CK_OBJECT_HANDLE tbase = 0, td1 = 0, td2 = 0, td3 = 0, td4 = 0, td5 = 0;
            CK_VERSION tver;
            CK_SSL3_MASTER_KEY_DERIVE_PARAMS m10;
            CK_TLS12_MASTER_KEY_DERIVE_PARAMS m12;
            CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS mx;
            CK_TLS_KDF_PARAMS mk;
            CK_MECHANISM mm10, mm12, mmx, mmk, badkm;
            CK_BYTE tlabel[] = "key expansion";
            CK_BYTE tctx[] = "context-info";
            CK_BYTE want10[16] = {
              0x53,0x93,0x91,0x82,0x8d,0x1d,0x13,0x16,
              0x78,0x64,0x61,0x80,0xc5,0xbd,0xa5,0xc9
            };
            CK_BYTE want12[16] = {
              0x2b,0x7c,0xcc,0xb6,0xd4,0x8a,0xdb,0x86,
              0x92,0xdf,0x64,0x0b,0x92,0x52,0x50,0x2f
            };
            CK_BYTE wantx[16] = {
              0xc3,0xd5,0xea,0x08,0xb4,0x72,0xcb,0xb6,
              0x7e,0x20,0x57,0x11,0xe5,0x00,0x66,0x47
            };
            CK_BYTE wantk[16] = {
              0x5c,0x01,0x25,0xc5,0xf2,0x81,0x48,0x8f,
              0x68,0x13,0x49,0x49,0x9f,0x25,0x2d,0xf0
            };
            CK_ULONG vlen16 = 16;
            CK_ATTRIBUTE tbaseT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_VALUE, tsec, sizeof(tsec) },
            };
            CK_ATTRIBUTE ttmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &vlen16, sizeof(vlen16) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_ATTRIBUTE gt10[] = { { CKA_VALUE, got10, sizeof(got10) } };
            CK_ATTRIBUTE gt12[] = { { CKA_VALUE, got12, sizeof(got12) } };
            CK_ATTRIBUTE gtx[] = { { CKA_VALUE, gotx, sizeof(gotx) } };
            CK_ATTRIBUTE gtk[] = { { CKA_VALUE, gotk, sizeof(gotk) } };
            CK_ATTRIBUTE gtk2[] = { { CKA_VALUE, gotk2, sizeof(gotk2) } };
            int i;
            for (i = 0; i < 48; i++) tsec[i] = (CK_BYTE)i;
            for (i = 0; i < 32; i++) tcli[i] = (CK_BYTE)i;
            for (i = 0; i < 32; i++) tsrv[i] = (CK_BYTE)(i + 32);
            for (i = 0; i < 32; i++) tsess[i] = (CK_BYTE)i;
            tver.major = 3;
            tver.minor = 3;
            rv = f->C_CreateObject(sess, tbaseT, 5, &tbase);
            CHECKC(rv == CKR_OK && tbase != 0, "TLS-KDF base imports");
            m10.RandomInfo.pClientRandom = tcli;
            m10.RandomInfo.ulClientRandomLen = sizeof(tcli);
            m10.RandomInfo.pServerRandom = tsrv;
            m10.RandomInfo.ulServerRandomLen = sizeof(tsrv);
            m10.pVersion = &tver;
            mm10.mechanism = CKM_TLS_MASTER_KEY_DERIVE;
            mm10.pParameter = &m10;
            mm10.ulParameterLen = sizeof(m10);
            rv = f->C_DeriveKey(sess, &mm10, tbase, ttmpl, 6, &td1);
            CHECKC(rv == CKR_OK && td1 != 0, "TLS 1.0 master derive ok");
            gt10[0].ulValueLen = sizeof(got10);
            rv = f->C_GetAttributeValue(sess, td1, gt10, 1);
            CHECKC(rv == CKR_OK && gt10[0].ulValueLen == 16 &&
                       memcmp(got10, want10, 16) == 0,
                   "TLS 1.0 master matches KAT bytes");
            m12.RandomInfo.pClientRandom = tcli;
            m12.RandomInfo.ulClientRandomLen = sizeof(tcli);
            m12.RandomInfo.pServerRandom = tsrv;
            m12.RandomInfo.ulServerRandomLen = sizeof(tsrv);
            m12.pVersion = &tver;
            m12.prfHashMechanism = CKM_SHA256;
            mm12.mechanism = CKM_TLS12_MASTER_KEY_DERIVE;
            mm12.pParameter = &m12;
            mm12.ulParameterLen = sizeof(m12);
            rv = f->C_DeriveKey(sess, &mm12, tbase, ttmpl, 6, &td2);
            CHECKC(rv == CKR_OK && td2 != 0, "TLS 1.2 master derive ok");
            gt12[0].ulValueLen = sizeof(got12);
            rv = f->C_GetAttributeValue(sess, td2, gt12, 1);
            CHECKC(rv == CKR_OK && gt12[0].ulValueLen == 16 &&
                       memcmp(got12, want12, 16) == 0,
                   "TLS 1.2 master matches KAT bytes");
            mx.prfHashMechanism = CKM_SHA256;
            mx.pSessionHash = tsess;
            mx.ulSessionHashLen = sizeof(tsess);
            mx.pVersion = &tver;
            mmx.mechanism = CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE;
            mmx.pParameter = &mx;
            mmx.ulParameterLen = sizeof(mx);
            rv = f->C_DeriveKey(sess, &mmx, tbase, ttmpl, 6, &td3);
            CHECKC(rv == CKR_OK && td3 != 0, "TLS extended master derive ok");
            gtx[0].ulValueLen = sizeof(gotx);
            rv = f->C_GetAttributeValue(sess, td3, gtx, 1);
            CHECKC(rv == CKR_OK && gtx[0].ulValueLen == 16 &&
                       memcmp(gotx, wantx, 16) == 0,
                   "TLS extended master matches KAT bytes");
            mk.prfMechanism = CKM_SHA256;
            mk.pLabel = tlabel;
            mk.ulLabelLength = sizeof(tlabel) - 1;
            mk.RandomInfo.pClientRandom = tcli;
            mk.RandomInfo.ulClientRandomLen = sizeof(tcli);
            mk.RandomInfo.pServerRandom = tsrv;
            mk.RandomInfo.ulServerRandomLen = sizeof(tsrv);
            mk.pContextData = tctx;
            mk.ulContextDataLength = sizeof(tctx) - 1;
            mmk.mechanism = CKM_TLS12_KDF;
            mmk.pParameter = &mk;
            mmk.ulParameterLen = sizeof(mk);
            rv = f->C_DeriveKey(sess, &mmk, tbase, ttmpl, 6, &td4);
            CHECKC(rv == CKR_OK && td4 != 0, "TLS KDF derive ok");
            gtk[0].ulValueLen = sizeof(gotk);
            rv = f->C_GetAttributeValue(sess, td4, gtk, 1);
            CHECKC(rv == CKR_OK && gtk[0].ulValueLen == 16 &&
                       memcmp(gotk, wantk, 16) == 0,
                   "TLS KDF matches KAT bytes");
            rv = f->C_DeriveKey(sess, &mmk, tbase, ttmpl, 6, &td5);
            CHECKC(rv == CKR_OK && td5 != 0, "TLS KDF derive replays");
            gtk2[0].ulValueLen = sizeof(gotk2);
            rv = f->C_GetAttributeValue(sess, td5, gtk2, 1);
            CHECKC(rv == CKR_OK && gtk2[0].ulValueLen == 16 &&
                       memcmp(gotk, gotk2, 16) == 0,
                   "TLS KDF derived deterministic");
            rv = f->C_DeriveKey(sess, &mmk, ecBase, ttmpl, 6, &td5);
            CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
                   "TLS KDF with EC base refused typed");
            badkm.mechanism = CKM_TLS12_KDF;
            badkm.pParameter = garbage;
            badkm.ulParameterLen = sizeof(garbage);
            rv = f->C_DeriveKey(sess, &badkm, tbase, ttmpl, 6, &td5);
            if (!isProxy) {
              CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                     "TLS KDF with garbage params refused typed");
            } else {
              /* The shim sends the undersized image (65 < 72) as
               * unmodeled Raw bytes, which the daemon rejects at
               * the FFI boundary (proxy ffi_conversion.rs: the
               * Raw arm errors MECHANISM_PARAM_INVALID so stale
               * client pointers never dereference). */
              CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                     "proxied undersized TLS-KDF image refused at shim");
            }
            rv = f->C_DestroyObject(sess, td5);
            CHECKC(rv == CKR_OK, "second TLS-KDF secret destroyed");
          }
          {
            /* IKE through the native derive structs: prf+,
             * single-shot PRF (data-as-key order), IKEv1 PRF
             * with a keygxy handle, and the extended derive
             * with keygxy + extra data. Outputs are the 16-byte
             * prefixes of the committed KATs (base 0..31, aux
             * 32..63, Ni 16x01, Nr 16x02); plus replay
             * determinism and typed refusals. */
            CK_BYTE ksec[32], kaux[32], kni[16], knr[16], kseed[32];
            CK_BYTE kgot0[16], kgot1[32], kgot2[16], kgot3[16], kgot0b[16];
            CK_OBJECT_HANDLE kbase = 0, kauxh = 0, kd0 = 0, kd1 = 0, kd2 = 0, kd3 = 0, kd0b = 0;
            CK_IKE2_PRF_PLUS_DERIVE_PARAMS kplus;
            CK_IKE_PRF_DERIVE_PARAMS kprf;
            CK_IKE1_PRF_DERIVE_PARAMS kike1;
            CK_IKE1_EXTENDED_DERIVE_PARAMS kext;
            CK_MECHANISM km0, km1, km2, km3, kbad;
            CK_BYTE kwant0[16] = {
              0xe3,0x70,0x3e,0xe9,0x05,0x29,0x5e,0x6c,
              0x01,0x41,0xc9,0x8f,0x38,0x2e,0x17,0xe9
            };
            CK_BYTE kwant1[16] = {
              0x90,0x9b,0xe3,0x92,0x79,0xfe,0xc3,0xad,
              0x8b,0x16,0x54,0x6a,0x95,0x69,0x74,0xee
            };
            CK_BYTE kwant2[16] = {
              0x61,0x28,0x02,0xec,0xc3,0x78,0xea,0x82,
              0x89,0x8f,0x41,0x68,0x65,0xa5,0x1c,0x36
            };
            CK_BYTE kwant3[16] = {
              0x1c,0x81,0xc4,0xb9,0xc9,0x08,0x36,0x05,
              0x36,0x2e,0x98,0xbe,0xd8,0x9e,0x4e,0xef
            };
            CK_ULONG kvlen = 16;
            CK_ATTRIBUTE kbaseT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_VALUE, ksec, sizeof(ksec) },
            };
            CK_ATTRIBUTE kauxT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_VALUE, kaux, sizeof(kaux) },
            };
            CK_ATTRIBUTE kdtmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &kvlen, sizeof(kvlen) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_ATTRIBUTE kg0[] = { { CKA_VALUE, kgot0, sizeof(kgot0) } };
            CK_ATTRIBUTE kg1[] = { { CKA_VALUE, kgot1, sizeof(kgot1) } };
            CK_ATTRIBUTE kg2[] = { { CKA_VALUE, kgot2, sizeof(kgot2) } };
            CK_ATTRIBUTE kg3[] = { { CKA_VALUE, kgot3, sizeof(kgot3) } };
            CK_ATTRIBUTE kg0b[] = { { CKA_VALUE, kgot0b, sizeof(kgot0b) } };
            int ki;
            for (ki = 0; ki < 32; ki++) ksec[ki] = (CK_BYTE)ki;
            for (ki = 0; ki < 32; ki++) kaux[ki] = (CK_BYTE)(ki + 32);
            for (ki = 0; ki < 16; ki++) kni[ki] = 1;
            for (ki = 0; ki < 16; ki++) knr[ki] = 2;
            for (ki = 0; ki < 16; ki++) kseed[ki] = 1;
            for (ki = 0; ki < 16; ki++) kseed[ki + 16] = 2;
            rv = f->C_CreateObject(sess, kbaseT, 5, &kbase);
            CHECKC(rv == CKR_OK && kbase != 0, "IKE base imports");
            rv = f->C_CreateObject(sess, kauxT, 5, &kauxh);
            CHECKC(rv == CKR_OK && kauxh != 0, "IKE aux imports");
            kplus.prfMechanism = CKM_SHA256_HMAC;
            kplus.bHasSeedKey = CK_FALSE;
            kplus.hSeedKey = 0;
            kplus.pSeedData = kseed;
            kplus.ulSeedDataLen = sizeof(kseed);
            km0.mechanism = CKM_IKE2_PRF_PLUS_DERIVE;
            km0.pParameter = &kplus;
            km0.ulParameterLen = sizeof(kplus);
            rv = f->C_DeriveKey(sess, &km0, kbase, kdtmpl, 6, &kd0);
            CHECKC(rv == CKR_OK && kd0 != 0, "IKE prf+ derive ok");
            kg0[0].ulValueLen = sizeof(kgot0);
            rv = f->C_GetAttributeValue(sess, kd0, kg0, 1);
            CHECKC(rv == CKR_OK && kg0[0].ulValueLen == 16 &&
                       memcmp(kgot0, kwant0, 16) == 0,
                   "IKE prf+ matches KAT bytes");
            kprf.prfMechanism = CKM_SHA256_HMAC;
            kprf.bDataAsKey = CK_TRUE;
            kprf.bRekey = CK_FALSE;
            kprf.pNi = kni;
            kprf.ulNiLen = sizeof(kni);
            kprf.pNr = knr;
            kprf.ulNrLen = sizeof(knr);
            kprf.hNewKey = 0;
            km1.mechanism = CKM_IKE_PRF_DERIVE;
            km1.pParameter = &kprf;
            km1.ulParameterLen = sizeof(kprf);
            /* A short length refuses: IKE PRF output is one PRF output (#93). */
            rv = f->C_DeriveKey(sess, &km1, kbase, kdtmpl, 6, &kd1);
            CHECKC(rv == CKR_KEY_SIZE_RANGE, "IKE PRF short length refused");
            kvlen = 32;
            rv = f->C_DeriveKey(sess, &km1, kbase, kdtmpl, 6, &kd1);
            CHECKC(rv == CKR_OK && kd1 != 0, "IKE PRF derive ok");
            kg1[0].ulValueLen = sizeof(kgot1);
            rv = f->C_GetAttributeValue(sess, kd1, kg1, 1);
            CHECKC(rv == CKR_OK && kg1[0].ulValueLen == 32 &&
                       memcmp(kgot1, kwant1, 16) == 0,
                   "IKE PRF matches KAT bytes");
            kvlen = 16;
            /* The keygxy-carrying legs (IKEv1 PRF, extended)
             * run direct-only: the pinned proxy daemon
             * virtualizes object handles per client session
             * (context_manager.rs object_handles HandleMap)
             * and translates top-level handles, but the
             * param-embedded hKeygxy passes through
             * untranslated - the first proxied session
             * coincides (virtual == backend, rv OK) and every
             * later session fails KEY_HANDLE_INVALID
             * (nondeterministic by daemon state, so no stable
             * proxied expectation exists). Upstream gap, not a
             * backend refusal: direct derives both legs. */
            if (!isProxy) {
              kike1.prfMechanism = CKM_SHA256_HMAC;
              kike1.bHasPrevKey = CK_FALSE;
              kike1.hKeygxy = kauxh;
              kike1.hPrevKey = 0;
              kike1.pCKYi = kni;
              kike1.ulCKYiLen = sizeof(kni);
              kike1.pCKYr = knr;
              kike1.ulCKYrLen = sizeof(knr);
              kike1.keyNumber = 7;
              km2.mechanism = CKM_IKE1_PRF_DERIVE;
              km2.pParameter = &kike1;
              km2.ulParameterLen = sizeof(kike1);
              rv = f->C_DeriveKey(sess, &km2, kbase, kdtmpl, 6, &kd2);
              CHECKC(rv == CKR_OK && kd2 != 0, "IKEv1 PRF derive ok");
              kg2[0].ulValueLen = sizeof(kgot2);
              rv = f->C_GetAttributeValue(sess, kd2, kg2, 1);
              CHECKC(rv == CKR_OK && kg2[0].ulValueLen == 16 &&
                         memcmp(kgot2, kwant2, 16) == 0,
                     "IKEv1 PRF matches KAT bytes");
              kext.prfMechanism = CKM_SHA256_HMAC;
              kext.bHasKeygxy = CK_TRUE;
              kext.hKeygxy = kauxh;
              kext.pExtraData = kseed;
              kext.ulExtraDataLen = sizeof(kseed);
              km3.mechanism = CKM_IKE1_EXTENDED_DERIVE;
              km3.pParameter = &kext;
              km3.ulParameterLen = sizeof(kext);
              rv = f->C_DeriveKey(sess, &km3, kbase, kdtmpl, 6, &kd3);
              CHECKC(rv == CKR_OK && kd3 != 0, "IKE extended derive ok");
              kg3[0].ulValueLen = sizeof(kgot3);
              rv = f->C_GetAttributeValue(sess, kd3, kg3, 1);
              CHECKC(rv == CKR_OK && kg3[0].ulValueLen == 16 &&
                         memcmp(kgot3, kwant3, 16) == 0,
                     "IKE extended matches KAT bytes");
            } else {
              printf("crypto: skip: IKE keygxy legs need embedded-handle translation the pinned proxy lacks\n");
            }
            rv = f->C_DeriveKey(sess, &km0, kbase, kdtmpl, 6, &kd0b);
            CHECKC(rv == CKR_OK && kd0b != 0, "IKE prf+ derive replays");
            kg0b[0].ulValueLen = sizeof(kgot0b);
            rv = f->C_GetAttributeValue(sess, kd0b, kg0b, 1);
            CHECKC(rv == CKR_OK && kg0b[0].ulValueLen == 16 &&
                       memcmp(kgot0, kgot0b, 16) == 0,
                   "IKE prf+ derived deterministic");
            rv = f->C_DeriveKey(sess, &km0, ecBase, kdtmpl, 6, &kd0b);
            CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
                   "IKE prf+ with EC base refused typed");
            kbad.mechanism = CKM_IKE1_PRF_DERIVE;
            kbad.pParameter = garbage;
            kbad.ulParameterLen = sizeof(garbage);
            rv = f->C_DeriveKey(sess, &kbad, kbase, kdtmpl, 6, &kd0b);
            if (!isProxy) {
              CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                     "IKE with garbage params refused typed");
            } else {
              /* The shim sends the undersized image (65 < 72) as
               * unmodeled Raw bytes, refused at the FFI boundary
               * (same Raw arm as the TLS-KDF leg above). */
              CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                     "proxied undersized IKE image refused at shim");
            }
            rv = f->C_DestroyObject(sess, kd0b);
            CHECKC(rv == CKR_OK, "replay IKE secret destroyed");
          }
          {
            /* Byte-op derives through the native params: the bare
             * second handle (concat-key), the string-data struct
             * (both concat-data directions + XOR), and the bare
             * bit offset (extract). Bases 0..31 / 32..63; data
             * 16x01; XOR data 32x0f. Outputs are exact bytes
             * (full and truncated), plus typed refusals. */
            CK_BYTE bsec[32], baux[32], bdat[16], bxor[32];
            CK_BYTE bgot0[64], bgot1[16], bgot2[16], bgot3[16], bgot4[2];
            CK_OBJECT_HANDLE bbase = 0, bauxh = 0, bd0 = 0, bd1 = 0, bd2 = 0, bd3 = 0, bd4 = 0;
            CK_KEY_DERIVATION_STRING_DATA bsd, bsx;
            CK_OBJECT_HANDLE bsecond;
            CK_ULONG boff0 = 0, boff4 = 4;
            CK_MECHANISM bm0, bm1, bm2, bm3, bm4;
            CK_BYTE bwant3[16] = {
              0x0f,0x0e,0x0d,0x0c,0x0b,0x0a,0x09,0x08,
              0x07,0x06,0x05,0x04,0x03,0x02,0x01,0x00
            };
            CK_BYTE bwant4[2] = { 0x00, 0x10 };
            CK_ULONG bv64 = 64, bv16 = 16, bv2 = 2;
            /* Explicitly readable bases: absent flags report
             * unextractable, which would refuse the readable
             * derive template below. */
            CK_ATTRIBUTE bbaseT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
              { CKA_VALUE, bsec, sizeof(bsec) },
            };
            CK_ATTRIBUTE bauxT[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_DERIVE, &yes, sizeof(yes) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
              { CKA_VALUE, baux, sizeof(baux) },
            };
            CK_ATTRIBUTE bdtmpl[] = {
              { CKA_CLASS, &seccls, sizeof(seccls) },
              { CKA_KEY_TYPE, &genkt, sizeof(genkt) },
              { CKA_VALUE_LEN, &bv64, sizeof(bv64) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            CK_ATTRIBUTE bg0[] = { { CKA_VALUE, bgot0, sizeof(bgot0) } };
            CK_ATTRIBUTE bg1[] = { { CKA_VALUE, bgot1, sizeof(bgot1) } };
            CK_ATTRIBUTE bg2[] = { { CKA_VALUE, bgot2, sizeof(bgot2) } };
            CK_ATTRIBUTE bg3[] = { { CKA_VALUE, bgot3, sizeof(bgot3) } };
            CK_ATTRIBUTE bg4[] = { { CKA_VALUE, bgot4, sizeof(bgot4) } };
            int bi, bok0, bok1, bok2;
            for (bi = 0; bi < 32; bi++) bsec[bi] = (CK_BYTE)bi;
            for (bi = 0; bi < 32; bi++) baux[bi] = (CK_BYTE)(bi + 32);
            for (bi = 0; bi < 16; bi++) bdat[bi] = 1;
            for (bi = 0; bi < 32; bi++) bxor[bi] = 0x0f;
            rv = f->C_CreateObject(sess, bbaseT, 7, &bbase);
            CHECKC(rv == CKR_OK && bbase != 0, "byte-op base imports");
            rv = f->C_CreateObject(sess, bauxT, 7, &bauxh);
            CHECKC(rv == CKR_OK && bauxh != 0, "byte-op aux imports");
            bsecond = bauxh;
            if (!isProxy) {
              /* Direct-only: the pinned proxy daemon passes
               * param-embedded object handles through
               * untranslated (same HandleMap gap as the IKE
               * keygxy legs, cited there). */
              bm0.mechanism = CKM_CONCATENATE_BASE_AND_KEY;
              bm0.pParameter = &bsecond;
              bm0.ulParameterLen = sizeof(bsecond);
              rv = f->C_DeriveKey(sess, &bm0, bbase, bdtmpl, 6, &bd0);
              CHECKC(rv == CKR_OK && bd0 != 0, "concat-key derive ok");
              bg0[0].ulValueLen = sizeof(bgot0);
              rv = f->C_GetAttributeValue(sess, bd0, bg0, 1);
              bok0 = 1;
              for (bi = 0; bi < 64; bi++)
                if (bgot0[bi] != (CK_BYTE)bi) bok0 = 0;
              CHECKC(rv == CKR_OK && bg0[0].ulValueLen == 64 && bok0,
                     "concat-key matches bytes");
            } else {
              printf("crypto: skip: concat-key needs embedded-handle translation the pinned proxy lacks\n");
            }
            bsd.pData = bdat;
            bsd.ulLen = sizeof(bdat);
            bdtmpl[2].pValue = &bv16;
            bm1.mechanism = CKM_CONCATENATE_BASE_AND_DATA;
            bm1.pParameter = &bsd;
            bm1.ulParameterLen = sizeof(bsd);
            rv = f->C_DeriveKey(sess, &bm1, bbase, bdtmpl, 6, &bd1);
            CHECKC(rv == CKR_OK && bd1 != 0, "concat-data derive ok");
            bg1[0].ulValueLen = sizeof(bgot1);
            rv = f->C_GetAttributeValue(sess, bd1, bg1, 1);
            bok1 = 1;
            for (bi = 0; bi < 16; bi++)
              if (bgot1[bi] != (CK_BYTE)bi) bok1 = 0;
            CHECKC(rv == CKR_OK && bg1[0].ulValueLen == 16 && bok1,
                   "concat-data truncates to base prefix");
            bm2.mechanism = CKM_CONCATENATE_DATA_AND_BASE;
            bm2.pParameter = &bsd;
            bm2.ulParameterLen = sizeof(bsd);
            rv = f->C_DeriveKey(sess, &bm2, bbase, bdtmpl, 6, &bd2);
            CHECKC(rv == CKR_OK && bd2 != 0, "data-concat derive ok");
            bg2[0].ulValueLen = sizeof(bgot2);
            rv = f->C_GetAttributeValue(sess, bd2, bg2, 1);
            bok2 = 1;
            for (bi = 0; bi < 16; bi++)
              if (bgot2[bi] != 1) bok2 = 0;
            CHECKC(rv == CKR_OK && bg2[0].ulValueLen == 16 && bok2,
                   "data-concat truncates to data");
            bsx.pData = bxor;
            bsx.ulLen = sizeof(bxor);
            bm3.mechanism = CKM_XOR_BASE_AND_DATA;
            bm3.pParameter = &bsx;
            bm3.ulParameterLen = sizeof(bsx);
            rv = f->C_DeriveKey(sess, &bm3, bbase, bdtmpl, 6, &bd3);
            CHECKC(rv == CKR_OK && bd3 != 0, "xor derive ok");
            bg3[0].ulValueLen = sizeof(bgot3);
            rv = f->C_GetAttributeValue(sess, bd3, bg3, 1);
            CHECKC(rv == CKR_OK && bg3[0].ulValueLen == 16 &&
                       memcmp(bgot3, bwant3, 16) == 0,
                   "xor matches bytes");
            bm4.mechanism = CKM_EXTRACT_KEY_FROM_KEY;
            bm4.pParameter = &boff0;
            bm4.ulParameterLen = sizeof(boff0);
            rv = f->C_DeriveKey(sess, &bm4, bbase, bdtmpl, 6, &bd4);
            CHECKC(rv == CKR_OK && bd4 != 0, "extract derive ok");
            bdtmpl[2].pValue = &bv2;
            bm4.pParameter = &boff4;
            rv = f->C_DeriveKey(sess, &bm4, bbase, bdtmpl, 6, &bd4);
            CHECKC(rv == CKR_OK && bd4 != 0, "extract sub-byte derive ok");
            bg4[0].ulValueLen = sizeof(bgot4);
            rv = f->C_GetAttributeValue(sess, bd4, bg4, 1);
            CHECKC(rv == CKR_OK && bg4[0].ulValueLen == 2 &&
                       memcmp(bgot4, bwant4, 2) == 0,
                   "extract sub-byte matches bytes");
            bdtmpl[2].pValue = &bv16;
            bm1.pParameter = garbage;
            bm1.ulParameterLen = 8;
            rv = f->C_DeriveKey(sess, &bm1, bbase, bdtmpl, 6, &bd4);
            if (!isProxy) {
              CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                     "concat-data with short params refused typed");
            } else {
              /* The shim sends the undersized image (8 < 16)
               * as unmodeled Raw bytes, refused at the FFI
               * boundary (an oversized image would read as a
               * struct prefix instead). */
              CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                     "proxied undersized byte-op image refused at shim");
            }
            rv = f->C_DestroyObject(sess, bd4);
            CHECKC(rv == CKR_OK, "byte-op secret destroyed");
            xor_unequal_legs(f, sess);
          }
        }
      }
    }
}

void roundtrip_import_close_legs(struct rt_fixture *fx, CK_SESSION_HANDLE sess) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  CK_RV rv;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
      {
        CK_ATTRIBUTE ptmpl[] = {
          { CKA_CLASS, &prvcls, sizeof(prvcls) },
          { CKA_KEY_TYPE, &eckt, sizeof(eckt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_SENSITIVE, &no, sizeof(no) },
          { CKA_EXTRACTABLE, &yes, sizeof(yes) },
          { CKA_EC_PARAMS, rparams, sizeof(rparams) },
          { CKA_VALUE, scalar, sizeof(scalar) },
        };
        rv = f->C_CreateObject(sess, ptmpl, 7, &ecPriv);
        CHECKC(rv == CKR_OK && ecPriv != 0, "EC private import ok");
      }
      {
        CK_ATTRIBUTE ptmpl[] = {
          { CKA_CLASS, &pubcls, sizeof(pubcls) },
          { CKA_KEY_TYPE, &eckt, sizeof(eckt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_EC_PARAMS, rparams, sizeof(rparams) },
          { CKA_EC_POINT, point, sizeof(point) },
        };
        CK_ATTRIBUTE g[] = { { CKA_EC_POINT, NULL_PTR, 0 } };
        CK_BYTE got[67];
        rv = f->C_CreateObject(sess, ptmpl, 5, &ecPub);
        CHECKC(rv == CKR_OK && ecPub != 0, "EC public import ok");
        g[0].pValue = got;
        g[0].ulValueLen = sizeof(got);
        rv = f->C_GetAttributeValue(sess, ecPub, g, 1);
        CHECKC(rv == CKR_OK && g[0].ulValueLen == sizeof(point) &&
                   memcmp(got, point, sizeof(point)) == 0,
               "EC point reads back");
      }
      {
        CK_OBJECT_HANDLE bad = 0;
        CK_ATTRIBUTE btmpl[] = {
          { CKA_CLASS, &prvcls, sizeof(prvcls) },
          { CKA_KEY_TYPE, &rsakt, sizeof(rsakt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_MODULUS, n, sizeof(n) },
          { CKA_PUBLIC_EXPONENT, e, 3 },
        };
        rv = f->C_CreateObject(sess, btmpl, 5, &bad);
        CHECKC(rv == CKR_TEMPLATE_INCOMPLETE && bad == 0,
               "partial RSA import incomplete");
      }
      rv = f->C_DestroyObject(sess, rsaPriv);
      CHECKC(rv == CKR_OK, "imported RSA priv destroyed");
      rv = f->C_DestroyObject(sess, rsaPub);
      CHECKC(rv == CKR_OK, "imported RSA pub destroyed");
      rv = f->C_DestroyObject(sess, ecPriv);
      CHECKC(rv == CKR_OK, "imported EC priv destroyed");
      rv = f->C_DestroyObject(sess, ecPub);
      CHECKC(rv == CKR_OK, "imported EC pub destroyed");
}
