/* roundtrip_sign.c: sign/verify (ECDSA, HMAC, OTP, DSA, DH) legs (C3 split of consumer_roundtrip.c, verbatim;
 * driver calls roundtrip_sign_legs() in the original position).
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
/* ---- DSA domain-parameter oracle helpers --------------------------
 * CKA_PRIME / CKA_SUBPRIME / CKA_BASE are unsigned big-endian
 * integers: the length a provider reports is the minimal encoding of
 * the value, so a valid generator g (a random element mod p) is
 * shorter than |p| with probability about 1/256 per byte position.
 * The oracle therefore (a) reads the lengths the provider returns,
 * (b) validates the value (bit length, range), and (c) forwards
 * exactly those lengths to key templates -- never a fixed width with
 * an unfilled tail.
 *
 * Fixed deterministic domain (FIPS 186 shape, p 1024-bit, q 160-bit),
 * generated offline with Python pow()/Miller-Rabin (seed 20261015):
 * q prime with bit 159 set, p = k*q + 1 prime with 1024 bits, and
 * g = h^((p-1)/q) mod p for the smallest h (24) whose result is
 * shorter than 128 bytes.  Verified: g^q mod p == 1, 1 < g < p-1,
 * q | p-1, p.bit_length()==1024, q.bit_length()==160.  g is 127
 * bytes (1013 bits, leading byte 0x1c) so its minimal encoding is
 * one byte shorter than p's. */
static const CK_BYTE kDsaP[128] = {
    0xcd, 0xb5, 0xd2, 0x81, 0x97, 0x06, 0x98, 0xde,
    0xd8, 0x9f, 0xdb, 0x8b, 0x9b, 0x92, 0x53, 0x0b,
    0x2f, 0xc7, 0x78, 0x8e, 0xa1, 0x13, 0x90, 0xbe,
    0xca, 0x58, 0x1f, 0x1d, 0x85, 0x72, 0x13, 0x96,
    0x0f, 0x36, 0x9b, 0xed, 0x9c, 0x50, 0x1b, 0x70,
    0xbc, 0x42, 0x6a, 0x60, 0x01, 0xcf, 0x0f, 0x4e,
    0x97, 0xfb, 0xb7, 0x24, 0x09, 0xa7, 0xae, 0xd7,
    0x01, 0xdd, 0xfd, 0x99, 0xec, 0x97, 0xce, 0x0c,
    0x17, 0xdb, 0xa5, 0xd6, 0xc4, 0xcb, 0xc5, 0x75,
    0xe7, 0xfc, 0x59, 0xc8, 0xaf, 0xac, 0xcc, 0x36,
    0x91, 0x1a, 0xbb, 0xf7, 0xce, 0xc2, 0x99, 0x02,
    0x2b, 0x9f, 0xa2, 0x91, 0xde, 0x09, 0xf1, 0xa6,
    0xea, 0x83, 0x0f, 0xdf, 0x1b, 0x3a, 0xac, 0x6a,
    0xa2, 0x6e, 0xf6, 0x53, 0x29, 0x95, 0xb2, 0xd3,
    0xa3, 0x77, 0xb9, 0xec, 0x31, 0xfc, 0x19, 0x92,
    0x8a, 0x7a, 0xc6, 0x25, 0x15, 0xe5, 0x67, 0x2b,
};
static const CK_BYTE kDsaQ[20] = {
    0xb2, 0x41, 0x53, 0x54, 0xa0, 0x92, 0x47, 0x23,
    0x79, 0x4e, 0xf9, 0xb8, 0x3e, 0x81, 0xfc, 0x5b,
    0x22, 0x7d, 0x6a, 0xcb,
};
static const CK_BYTE kDsaG127[127] = {
    0x1c, 0x7f, 0x7c, 0xe8, 0xc2, 0xac, 0x2c, 0x29,
    0x6d, 0x08, 0x99, 0xcd, 0x76, 0xb5, 0x47, 0x7b,
    0x1d, 0x1a, 0x23, 0x25, 0x15, 0x83, 0xb3, 0x43,
    0xf3, 0x8d, 0xba, 0x82, 0x0e, 0x62, 0x91, 0xdf,
    0x84, 0xd9, 0x9e, 0xda, 0x11, 0x95, 0xf8, 0x65,
    0xa3, 0x95, 0x0b, 0xfd, 0x56, 0x59, 0x68, 0x78,
    0xa8, 0x70, 0xfa, 0x5e, 0x0e, 0x8b, 0x1e, 0x39,
    0x65, 0x5d, 0xcb, 0x2d, 0x29, 0x33, 0xb6, 0x06,
    0x1e, 0xdc, 0x6f, 0xa3, 0x41, 0x50, 0x12, 0xa0,
    0x12, 0xa9, 0x96, 0x59, 0xa0, 0x2a, 0xc1, 0x13,
    0x06, 0x2b, 0xbc, 0x9b, 0xac, 0x0b, 0x8b, 0xfa,
    0x9e, 0x29, 0x09, 0x53, 0x50, 0x0d, 0x23, 0x37,
    0xee, 0x7c, 0xc4, 0xe2, 0xbe, 0xf6, 0x7c, 0xfe,
    0xe2, 0xda, 0x76, 0x86, 0xc8, 0xea, 0xf1, 0x71,
    0x9a, 0x40, 0xe2, 0x98, 0x5c, 0x5a, 0x47, 0x2f,
    0x65, 0x29, 0xa0, 0x02, 0xfa, 0x36, 0xf6,
};

/* Bit length of an unsigned big-endian integer (leading zeros ignored). */
static unsigned be_bitlen(const CK_BYTE *v, CK_ULONG n) {
  CK_ULONG i = 0;
  unsigned b = 0;
  CK_BYTE top;
  while (i < n && v[i] == 0) i++;
  if (i == n) return 0;
  top = v[i];
  while (top) { b++; top >>= 1; }
  return b + (unsigned) (n - i - 1) * 8u;
}

/* Compare unsigned big-endian integers (leading zeros ignored). */
static int be_cmp(const CK_BYTE *a, CK_ULONG an, const CK_BYTE *b, CK_ULONG bn) {
  unsigned ab = be_bitlen(a, an), bb = be_bitlen(b, bn);
  CK_ULONG ai, bi;
  if (ab != bb) return ab < bb ? -1 : 1;
  if (ab == 0) return 0;
  ai = an - (CK_ULONG) ((ab + 7) / 8);
  bi = bn - (CK_ULONG) ((bb + 7) / 8);
  for (; ai < an; ai++, bi++) {
    if (a[ai] != b[bi]) return a[ai] < b[bi] ? -1 : 1;
  }
  return 0;
}

static void dump_hex(const char *label, const CK_BYTE *v, CK_ULONG n) {
  CK_ULONG i;
  printf("crypto: diag: %s (%lu bytes):", label, (unsigned long) n);
  for (i = 0; i < n; i++) printf("%s%02x", (i % 32 == 0) ? "\n  " : "", v[i]);
  printf("\n");
}

/* Mint an (unwrapped, session) DSA pair from explicit domain bytes of
 * the given lengths.  Returns the C_GenerateKeyPair result and the
 * handles; on failure dumps what was forwarded. */
static CK_RV dsa_pair_from_domain(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s,
                                  const CK_BYTE *p, CK_ULONG pl,
                                  const CK_BYTE *q, CK_ULONG ql,
                                  const CK_BYTE *g, CK_ULONG gl,
                                  CK_OBJECT_HANDLE *pub,
                                  CK_OBJECT_HANDLE *priv) {
  CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY, scls = CKO_PRIVATE_KEY;
  CK_KEY_TYPE kt = CKK_DSA;
  CK_BBOOL bF = CK_FALSE, bT = CK_TRUE;
  CK_MECHANISM m;
  CK_ATTRIBUTE pubT[7], privT[4];
  *pub = 0;
  *priv = 0;
  pubT[0].type = CKA_CLASS; pubT[0].pValue = &pcls; pubT[0].ulValueLen = sizeof(pcls);
  pubT[1].type = CKA_KEY_TYPE; pubT[1].pValue = &kt; pubT[1].ulValueLen = sizeof(kt);
  pubT[2].type = CKA_PRIME; pubT[2].pValue = (CK_VOID_PTR) p; pubT[2].ulValueLen = pl;
  pubT[3].type = CKA_SUBPRIME; pubT[3].pValue = (CK_VOID_PTR) q; pubT[3].ulValueLen = ql;
  pubT[4].type = CKA_BASE; pubT[4].pValue = (CK_VOID_PTR) g; pubT[4].ulValueLen = gl;
  pubT[5].type = CKA_TOKEN; pubT[5].pValue = &bF; pubT[5].ulValueLen = sizeof(bF);
  pubT[6].type = CKA_VERIFY; pubT[6].pValue = &bT; pubT[6].ulValueLen = sizeof(bT);
  privT[0].type = CKA_CLASS; privT[0].pValue = &scls; privT[0].ulValueLen = sizeof(scls);
  privT[1].type = CKA_KEY_TYPE; privT[1].pValue = &kt; privT[1].ulValueLen = sizeof(kt);
  privT[2].type = CKA_TOKEN; privT[2].pValue = &bF; privT[2].ulValueLen = sizeof(bF);
  privT[3].type = CKA_SIGN; privT[3].pValue = &bT; privT[3].ulValueLen = sizeof(bT);
  m.mechanism = CKM_DSA_KEY_PAIR_GEN;
  m.pParameter = NULL_PTR;
  m.ulParameterLen = 0;
  return f->C_GenerateKeyPair(s, &m, pubT, 7, privT, 4, pub, priv);
}

/* Sign/verify/tamper round-trip on a minted DSA pair. */
static void dsa_pair_roundtrip(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s,
                               CK_OBJECT_HANDLE pub, CK_OBJECT_HANDLE priv,
                               const char *tag) {
  CK_MECHANISM m;
  CK_BYTE sg[64];
  CK_ULONG sl = sizeof(sg);
  CK_RV r;
  m.mechanism = CKM_DSA_SHA256;
  m.pParameter = NULL_PTR;
  m.ulParameterLen = 0;
  r = f->C_SignInit(s, &m, priv);
  CHECKC(r == CKR_OK, "%s: DSA SignInit ok", tag);
  r = f->C_Sign(s, (CK_BYTE_PTR) "dsa-domain", 10, sg, &sl);
  CHECKC(r == CKR_OK && sl == 40, "%s: DSA sign yields 40 bytes", tag);
  r = f->C_VerifyInit(s, &m, pub);
  CHECKC(r == CKR_OK, "%s: DSA VerifyInit ok", tag);
  r = f->C_Verify(s, (CK_BYTE_PTR) "dsa-domain", 10, sg, sl);
  CHECKC(r == CKR_OK, "%s: DSA verify ok", tag);
  r = f->C_VerifyInit(s, &m, pub);
  CHECKC(r == CKR_OK, "%s: DSA re-init for tamper", tag);
  sg[sl - 1] ^= 0xFF;
  r = f->C_Verify(s, (CK_BYTE_PTR) "dsa-domain", 10, sg, sl);
  CHECKC(r == CKR_SIGNATURE_INVALID, "%s: tampered DSA refused", tag);
}

/* A C_Sign answer for CKM_HOTP: CK_OTP_SIGNATURE_INFO with one
 * CK_OTP_VALUE entry, pointers inside the buffer (#94). */
static int otp_info_ok(const CK_BYTE *sig, CK_ULONG sigLen,
                       const char *want, CK_ULONG wantLen) {
  const CK_OTP_SIGNATURE_INFO *info = (const CK_OTP_SIGNATURE_INFO *)sig;
  const CK_OTP_PARAM *param;
  if (sigLen != 16 + 24 + wantLen)
    return 0;
  if (info->ulCount != 1 ||
      info->pParams != (const CK_OTP_PARAM *)(sig + 16))
    return 0;
  param = info->pParams;
  return param->type == CK_OTP_VALUE && param->ulValueLen == wantLen &&
         param->pValue == (const void *)(sig + 40) &&
         memcmp(param->pValue, want, wantLen) == 0;
}

void roundtrip_sign_legs(struct rt_fixture *fx) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  int isProxy = fx->isProxy;
  CK_RV rv;
  /* ---- sign/verify are real: ECDSA + HMAC one-shot
   * and multipart on a real session, both topologies ---- */
  {
    static const CK_BYTE p256oid[] = {
      0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
    };
    CK_SESSION_HANDLE ssess = 0;
    CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY;
    CK_OBJECT_CLASS scls = CKO_PRIVATE_KEY;
    CK_OBJECT_CLASS ckcls = CKO_SECRET_KEY;
    CK_KEY_TYPE ekt = CKK_EC;
    CK_KEY_TYPE gkt = CKK_GENERIC_SECRET;
    CK_ULONG vlen = 16;
    CK_BBOOL bFalse = CK_FALSE;
    CK_BBOOL bTrue = CK_TRUE;
    CK_OBJECT_HANDLE pub = 0, priv = 0, hmkey = 0;
    CK_BYTE sig[128];
    CK_ULONG sigLen;
    CK_MECHANISM kgm;
    CK_MECHANISM sm;
    CK_MECHANISM hm;
    CK_MECHANISM gm;
    CK_ULONG gpar = 16;
    rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &ssess);
    if (rv == CKR_SLOT_ID_INVALID) {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &ssess);
      }
    }
    CHECKC(rv == CKR_OK && ssess != 0, "sign session opens");
    {
      CK_ATTRIBUTE pubT[] = {
        { CKA_CLASS, &pcls, sizeof(pcls) },
        { CKA_KEY_TYPE, &ekt, sizeof(ekt) },
        { CKA_EC_PARAMS, (CK_VOID_PTR) p256oid, sizeof(p256oid) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE privT[] = {
        { CKA_CLASS, &scls, sizeof(scls) },
        { CKA_KEY_TYPE, &ekt, sizeof(ekt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        /* Absent usage flags default true at keygen; the
         * sign-only refusal leg needs an explicit false. */
        { CKA_VERIFY, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE htmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_VALUE_LEN, &vlen, sizeof(vlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      sm.mechanism = CKM_ECDSA_SHA256;
      sm.pParameter = NULL_PTR;
      sm.ulParameterLen = 0;
      kgm.mechanism = CKM_EC_KEY_PAIR_GEN;
      kgm.pParameter = NULL_PTR;
      kgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(ssess, &kgm, pubT, 5, privT, 5,
                                &pub, &priv);
      CHECKC(rv == CKR_OK && pub != 0 && priv != 0, "sign EC pair mints");
      hm.mechanism = CKM_GENERIC_SECRET_KEY_GEN;
      hm.pParameter = NULL_PTR;
      hm.ulParameterLen = 0;
      rv = f->C_GenerateKey(ssess, &hm, htmpl, 6, &hmkey);
      CHECKC(rv == CKR_OK && hmkey != 0, "sign HMAC key mints");
    }
    /* ECDSA one-shot + edges. */
    sigLen = sizeof(sig);
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, sig, &sigLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "sign without init is NOT_INITIALIZED");
    rv = f->C_SignInit(ssess, NULL_PTR, priv);
    CHECKC(rv == CKR_OK, "SignInit NULL mech with nothing active");
    rv = f->C_SignInit(ssess, &sm, 9999);
    /* PKCS#11 v3.1 section 5.1.6: an unknown key handle at init is
     * CKR_KEY_HANDLE_INVALID (the init return lists carry it). */
    CHECKC(rv == CKR_KEY_HANDLE_INVALID, "SignInit bad key refused");
    rv = f->C_SignInit(ssess, &sm, pub);
    CHECKC(rv == CKR_KEY_FUNCTION_NOT_PERMITTED,
           "SignInit with verify-only key refused");
    rv = f->C_SignInit(ssess, &sm, priv);
    CHECKC(rv == CKR_OK, "ECDSA SignInit ok");
    rv = f->C_SignInit(ssess, &sm, priv);
    CHECKC(rv == CKR_OPERATION_ACTIVE, "second SignInit is ACTIVE");
    sigLen = 0;
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, NULL_PTR, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 64,
           "sign size query reports raw length");
    /* The query leaves the op live: the follow-up one-shot signs. */
    sigLen = sizeof(sig);
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, sig, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 64,
           "one-shot after query yields raw bytes");
    rv = f->C_SignInit(ssess, &sm, priv);
    CHECKC(rv == CKR_OK, "re-init after one-shot");
    sigLen = 10;
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, sig, &sigLen);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && sigLen == 64,
           "short sign buffer reports raw length");
    sigLen = sizeof(sig);
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, sig, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 64,
           "one-shot sign yields raw bytes");
    /* ECDSA verify one-shot + tamper. */
    rv = f->C_Verify(ssess, (CK_BYTE_PTR) "abc", 3, sig, sigLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "verify without init is NOT_INITIALIZED");
    rv = f->C_VerifyInit(ssess, &sm, priv);
    CHECKC(rv == CKR_KEY_FUNCTION_NOT_PERMITTED,
           "VerifyInit with sign-only key refused");
    rv = f->C_VerifyInit(ssess, &sm, pub);
    CHECKC(rv == CKR_OK, "ECDSA VerifyInit ok");
    rv = f->C_Verify(ssess, (CK_BYTE_PTR) "abc", 3, sig, sigLen);
    CHECKC(rv == CKR_OK, "ECDSA verify ok");
    rv = f->C_VerifyInit(ssess, &sm, pub);
    CHECKC(rv == CKR_OK, "re-init for tamper");
    sig[((size_t) sigLen) - 1] ^= 0xFF;
    rv = f->C_Verify(ssess, (CK_BYTE_PTR) "abc", 3, sig, sigLen);
    CHECKC(rv == CKR_SIGNATURE_INVALID, "tampered ECDSA refused");
    /* Explicit DER encoding stays available on request (our
     * vendor params convention), direct and proxied alike: init
     * params are forwarded to the backend, so the one-shot Sign
     * below terminates the op in both topologies. */
    {
      CK_MECHANISM dsm;
      CK_BYTE derp[] = { 'D', 'E', 'R' };
      dsm.mechanism = CKM_ECDSA_SHA256;
      dsm.pParameter = derp;
      dsm.ulParameterLen = sizeof(derp);
      rv = f->C_SignInit(ssess, &dsm, priv);
      if (!isProxy) {
        CHECKC(rv == CKR_OK, "DER SignInit ok");
        sigLen = sizeof(sig);
        rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, sig, &sigLen);
        CHECKC(rv == CKR_OK && sigLen > 64 && sigLen <= 72 && sig[0] == 0x30,
               "explicit DER yields DER bytes");
      } else {
        /* Init params are forwarded to the backend, so the vendor
         * DER convention works through the proxy exactly as direct
         * (v0.2.0 refused shim-side with PARAM_INVALID). */
        CHECKC(rv == CKR_OK, "proxied DER SignInit ok");
        sigLen = sizeof(sig);
        rv = f->C_Sign(ssess, (CK_BYTE_PTR) "abc", 3, sig, &sigLen);
        CHECKC(rv == CKR_OK && sigLen > 64 && sigLen <= 72 && sig[0] == 0x30,
               "proxied explicit DER yields DER bytes");
      }
    }
    /* ECDSA multipart. */
    rv = f->C_SignUpdate(ssess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "sign update without init refused");
    rv = f->C_SignFinal(ssess, sig, &sigLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "sign final without init refused");
    rv = f->C_SignInit(ssess, &sm, priv);
    CHECKC(rv == CKR_OK, "multipart sign init ok");
    rv = f->C_SignUpdate(ssess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OK, "multipart sign update one ok");
    rv = f->C_SignUpdate(ssess, (CK_BYTE_PTR) "bc", 2);
    CHECKC(rv == CKR_OK, "multipart sign update two ok");
    sigLen = sizeof(sig);
    rv = f->C_SignFinal(ssess, sig, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 64,
           "multipart sign final yields raw");
    /* Final size query preserves the staged signature. */
    rv = f->C_SignInit(ssess, &sm, priv);
    CHECKC(rv == CKR_OK, "sign init for final-query");
    rv = f->C_SignUpdate(ssess, (CK_BYTE_PTR) "abc", 3);
    CHECKC(rv == CKR_OK, "sign update for final-query");
    sigLen = 0;
    rv = f->C_SignFinal(ssess, NULL_PTR, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 64,
           "sign final query reports raw length");
    sigLen = sizeof(sig);
    rv = f->C_SignFinal(ssess, sig, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 64,
           "sign final after query yields raw bytes");
    rv = f->C_VerifyUpdate(ssess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "verify update without init refused");
    rv = f->C_VerifyInit(ssess, &sm, pub);
    CHECKC(rv == CKR_OK, "multipart verify init ok");
    rv = f->C_VerifyUpdate(ssess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OK, "multipart verify update one ok");
    rv = f->C_VerifyUpdate(ssess, (CK_BYTE_PTR) "bc", 2);
    CHECKC(rv == CKR_OK, "multipart verify update two ok");
    rv = f->C_VerifyFinal(ssess, sig, sigLen);
    CHECKC(rv == CKR_OK, "multipart verify final ok");
    /* HMAC one-shot + GENERAL truncation. */
    hm.mechanism = CKM_SHA256_HMAC;
    hm.pParameter = NULL_PTR;
    hm.ulParameterLen = 0;
    rv = f->C_SignInit(ssess, &hm, hmkey);
    CHECKC(rv == CKR_OK, "HMAC SignInit ok");
    sigLen = sizeof(sig);
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "Hi There", 8, sig, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 32, "HMAC sign yields 32 bytes");
    rv = f->C_VerifyInit(ssess, &hm, hmkey);
    CHECKC(rv == CKR_OK, "HMAC VerifyInit ok");
    rv = f->C_Verify(ssess, (CK_BYTE_PTR) "Hi There", 8, sig, sigLen);
    CHECKC(rv == CKR_OK, "HMAC verify ok");
    /* Key-type matrix: wrong-typed keys refuse INCONSISTENT. */
    {
      CK_KEY_TYPE aakt = CKK_AES;
      CK_ULONG avlen = 16;
      CK_ATTRIBUTE atmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &aakt, sizeof(aakt) },
        { CKA_VALUE_LEN, &avlen, sizeof(avlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM agm, cm;
      CK_BYTE iv[16] = { 0 };
      CK_OBJECT_HANDLE aeskey = 0;
      agm.mechanism = CKM_AES_KEY_GEN;
      agm.pParameter = NULL_PTR;
      agm.ulParameterLen = 0;
      rv = f->C_GenerateKey(ssess, &agm, atmpl, 6, &aeskey);
      CHECKC(rv == CKR_OK && aeskey != 0, "matrix AES key mints");
      rv = f->C_SignInit(ssess, &hm, aeskey);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "HMAC SignInit with AES key refused");
      cm.mechanism = CKM_AES_CBC;
      cm.pParameter = iv;
      cm.ulParameterLen = sizeof(iv);
      rv = f->C_EncryptInit(ssess, &cm, hmkey);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "AES-CBC EncryptInit with generic key refused");
    }
    /* Per-digest HMAC key types serve their own mechanism only. */
    {
      CK_KEY_TYPE h256kt = CKK_SHA256_HMAC, h512kt = CKK_SHA512_HMAC;
      CK_BYTE hval[32] = { 0 };
      CK_OBJECT_HANDLE h256 = 0, h512 = 0;
      CK_ATTRIBUTE ht[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &h256kt, sizeof(h256kt) },
        { CKA_VALUE, hval, sizeof(hval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) }
      };
      rv = f->C_CreateObject(ssess, ht, 5, &h256);
      CHECKC(rv == CKR_OK && h256 != 0, "SHA256-HMAC key imports");
      ht[1].pValue = &h512kt;
      rv = f->C_CreateObject(ssess, ht, 5, &h512);
      CHECKC(rv == CKR_OK && h512 != 0, "SHA512-HMAC key imports");
      rv = f->C_SignInit(ssess, &hm, h256);
      CHECKC(rv == CKR_OK, "HMAC SignInit with matching HMAC key ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "x", 1, sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 32, "matching HMAC key signs");
      rv = f->C_SignInit(ssess, &hm, h512);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "HMAC SignInit with mismatched HMAC key refused");
    }
    /* HOTP matrix row: CKK_HOTP keys only; RFC 4226 vector 0. */
    {
      CK_KEY_TYPE hotpkt = CKK_HOTP;
      CK_BYTE hotpval[20] = { '1','2','3','4','5','6','7','8','9','0',
                                 '1','2','3','4','5','6','7','8','9','0' };
      CK_OBJECT_HANDLE hotpk = 0;
      CK_ATTRIBUTE hott[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &hotpkt, sizeof(hotpkt) },
        { CKA_VALUE, hotpval, sizeof(hotpval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM hotpm;
      /* Standard CK_OTP_PARAMS (PKCS#11 6.53.7.1): CK_OTP_COUNTER is
       * 8 bytes big-endian; CK_OTP_OUTPUT_LENGTH is a CK_ULONG. */
      CK_BYTE hotpctr[8] = { 0,0,0,0,0,0,0,0 };
      CK_BYTE hotpctr1[8] = { 0,0,0,0,0,0,0,1 };
      CK_ULONG hotplen8 = 8;
      CK_OTP_PARAM hotpent[2];
      CK_OTP_PARAMS hotpp;
      hotpent[0].type = CK_OTP_COUNTER;
      hotpent[0].pValue = hotpctr;
      hotpent[0].ulValueLen = sizeof(hotpctr);
      hotpent[1].type = CK_OTP_OUTPUT_LENGTH;
      hotpent[1].pValue = &hotplen8;
      hotpent[1].ulValueLen = sizeof(hotplen8);
      hotpp.pParams = hotpent;
      hotpp.ulCount = 1;
      rv = f->C_CreateObject(ssess, hott, 6, &hotpk);
      CHECKC(rv == CKR_OK && hotpk != 0, "HOTP key imports");
      hotpm.mechanism = CKM_HOTP;
      hotpm.pParameter = &hotpp;
      hotpm.ulParameterLen = sizeof(hotpp);
      if (!isProxy) {
        CK_BYTE_PTR digits = NULL_PTR;
        int otpOk = 0;
        rv = f->C_SignInit(ssess, &hotpm, hmkey);
        CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
               "HOTP SignInit with generic key refused");
        rv = f->C_SignInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_OK, "HOTP SignInit with HOTP key ok");
        sigLen = 0;
        rv = f->C_Sign(ssess, (CK_BYTE_PTR) "", 0, NULL_PTR, &sigLen);
        CHECKC(rv == CKR_OK && sigLen == 46,
               "HOTP size query is the info struct");
        sigLen = sizeof(sig);
        rv = f->C_Sign(ssess, (CK_BYTE_PTR) "", 0, sig, &sigLen);
        otpOk = rv == CKR_OK && otp_info_ok(sig, sigLen, "755224", 6);
        CHECKC(otpOk, "HOTP counter 0 yields 755224 in CK_OTP_SIGNATURE_INFO");
        digits = otpOk ? ((CK_OTP_SIGNATURE_INFO *)sig)->pParams->pValue
                       : NULL_PTR;
        rv = f->C_VerifyInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_OK, "HOTP VerifyInit with HOTP key ok");
        rv = f->C_Verify(ssess, (CK_BYTE_PTR) "", 0, digits, 6);
        CHECKC(rv == CKR_OK, "HOTP verify of its own digits ok");
        /* A code of another length than the asked one. */
        rv = f->C_VerifyInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_OK, "HOTP VerifyInit again");
        rv = f->C_Verify(ssess, (CK_BYTE_PTR) "", 0, digits, 5);
        CHECKC(rv == CKR_SIGNATURE_LEN_RANGE, "HOTP code of 5 digits rv=0x%lx",
               (unsigned long)rv);
        /* C_SignFinal answers the struct too. */
        rv = f->C_SignInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_OK, "HOTP SignInit for final ok");
        sigLen = 0;
        rv = f->C_SignFinal(ssess, NULL_PTR, &sigLen);
        CHECKC(rv == CKR_OK && sigLen == 46,
               "HOTP final size query is the info struct");
        sigLen = sizeof(sig);
        rv = f->C_SignFinal(ssess, sig, &sigLen);
        CHECKC(rv == CKR_OK && otp_info_ok(sig, sigLen, "755224", 6),
               "HOTP final yields the info struct");
        /* RFC 4226 vector 1 with an 8-digit output-length entry:
         * the 31-bit value 1094287082 gives "94287082". */
        hotpent[0].pValue = hotpctr1;
        hotpp.ulCount = 2;
        rv = f->C_SignInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_OK, "HOTP SignInit with counter 1 and 8 digits ok");
        sigLen = sizeof(sig);
        rv = f->C_Sign(ssess, (CK_BYTE_PTR) "", 0, sig, &sigLen);
        CHECKC(rv == CKR_OK && otp_info_ok(sig, sigLen, "94287082", 8),
               "HOTP counter 1, 8 digits yields 94287082");
        /* Verify needs the counter (6.53.9.3): the counter-free array
         * (output length only) refuses, and so does sign, since this
         * stateless profile keeps no token counter. */
        hotpp.pParams = &hotpent[1];
        hotpp.ulCount = 1;
        rv = f->C_VerifyInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "HOTP VerifyInit without a counter refused rv=0x%lx", (unsigned long)rv);
        rv = f->C_SignInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "HOTP SignInit without a counter refused rv=0x%lx", (unsigned long)rv);
        /* A short counter and an empty array refuse. */
        hotpp.pParams = hotpent;
        hotpent[0].ulValueLen = 4;
        rv = f->C_SignInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "HOTP 4-byte counter refused rv=0x%lx", (unsigned long)rv);
        hotpent[0].ulValueLen = sizeof(hotpctr);
        hotpp.ulCount = 0;
        rv = f->C_SignInit(ssess, &hotpm, hotpk);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "HOTP empty CK_OTP_PARAMS refused rv=0x%lx", (unsigned long)rv);
        /* Decoder guards over the real struct. Each shape refuses at
         * init for sign and verify; none may reach the recipe. */
        {
          /* The pre-v0.5 hotp-params/1 image (counter 1, 6 digits,
           * both u64 big-endian) is no longer a caller format. */
          CK_BYTE oldimg[16] = { 0,0,0,0,0,0,0,1, 0,0,0,0,0,0,0,6 };
          CK_MECHANISM oldm = { CKM_HOTP, oldimg, sizeof(oldimg) };
          CK_ULONG len4 = 4, len9 = 9;
          CK_OTP_PARAM many[9];
          CK_ULONG k;
          rv = f->C_SignInit(ssess, &oldm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP old 16-byte image refused for sign rv=0x%lx", (unsigned long)rv);
          rv = f->C_VerifyInit(ssess, &oldm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP old 16-byte image refused for verify rv=0x%lx", (unsigned long)rv);
          /* NULL entry array with a nonzero count. */
          hotpp.pParams = NULL_PTR;
          hotpp.ulCount = 1;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP NULL entry array refused rv=0x%lx", (unsigned long)rv);
          /* More than eight entries, all well formed counters. */
          for (k = 0; k < 9; k++) {
            many[k].type = CK_OTP_COUNTER;
            many[k].pValue = hotpctr;
            many[k].ulValueLen = sizeof(hotpctr);
          }
          hotpp.pParams = many;
          hotpp.ulCount = 9;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP nine entries refused rv=0x%lx", (unsigned long)rv);
          /* Duplicate counter entries. */
          hotpp.ulCount = 2;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP duplicate counter refused rv=0x%lx", (unsigned long)rv);
          /* A foreign entry type next to a valid counter. */
          many[1].type = CK_OTP_PIN;
          rv = f->C_VerifyInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP foreign CK_OTP_PIN entry refused rv=0x%lx", (unsigned long)rv);
          /* Output-length entries: a value shorter than a CK_ULONG, a
           * NULL value of CK_ULONG size, and out-of-range lengths. */
          many[1].type = CK_OTP_OUTPUT_LENGTH;
          many[1].pValue = &hotplen8;
          many[1].ulValueLen = sizeof(CK_ULONG) - 1;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP short output-length value refused rv=0x%lx", (unsigned long)rv);
          many[1].pValue = NULL_PTR;
          many[1].ulValueLen = sizeof(CK_ULONG);
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP NULL output-length value refused rv=0x%lx", (unsigned long)rv);
          many[1].pValue = &len9;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP 9-digit output length refused rv=0x%lx", (unsigned long)rv);
          many[1].pValue = &len4;
          rv = f->C_VerifyInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP 4-digit output length refused rv=0x%lx", (unsigned long)rv);
          /* A NULL counter value of the right length. */
          many[0].pValue = NULL_PTR;
          hotpp.ulCount = 1;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                 "HOTP NULL counter value refused rv=0x%lx", (unsigned long)rv);
          /* The guards refuse without poisoning the key: the valid
           * counter-0 struct still signs 755224. */
          hotpp.pParams = hotpent;
          hotpent[0].pValue = hotpctr;
          rv = f->C_SignInit(ssess, &hotpm, hotpk);
          sigLen = sizeof(sig);
          if (rv == CKR_OK)
            rv = f->C_Sign(ssess, (CK_BYTE_PTR) "", 0, sig, &sigLen);
          CHECKC(rv == CKR_OK && otp_info_ok(sig, sigLen, "755224", 6),
                 "HOTP valid struct still signs after refusals rv=0x%lx", (unsigned long)rv);
        }
      } else {
        /* The shim's check_operation rejects parameterized
         * invocations for mechanisms absent from its shape
         * registry (0x291 unmapped in
         * mechanism_params_default.toml) with PARAM_INVALID
         * before forwarding - the ECDSA-DER precedent. */
        rv = f->C_SignInit(ssess, &hotpm, hmkey);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "proxied HOTP params are PARAM_INVALID");
      }
    }
    /* 11f MAC slice: AES-MAC half-block KAT, GENERAL
     * truncation, XCBC/XCBC-96 RFC 3566 KATs, GMAC over
     * CK_GCM_PARAMS, and the ARIA matrix row. */
    {
      CK_KEY_TYPE makt = CKK_AES;
      CK_BYTE maval[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
      };
      CK_OBJECT_HANDLE makey = 0;
      CK_ATTRIBUTE matmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &makt, sizeof(makt) },
        { CKA_VALUE, maval, sizeof(maval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM mam;
      CK_ULONG maglen = 12;
      CK_BYTE mab1[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
      };
      CK_BYTE ma8[8] = { 0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30 };
      CK_BYTE mx16[16] = {
        0xd2, 0xa2, 0x46, 0xfa, 0x34, 0x9b, 0x68, 0xa7,
        0x99, 0x98, 0xa4, 0x39, 0x4f, 0xf7, 0xa2, 0x63
      };
      CK_BYTE mx96[12] = {
        0xd2, 0xa2, 0x46, 0xfa, 0x34, 0x9b, 0x68, 0xa7,
        0x99, 0x98, 0xa4, 0x39
      };
      CK_BYTE mgiv[12] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
      CK_AES_GCM_PARAMS mgp;
      CK_BYTE mg16[16] = {
        0xe0, 0x13, 0x12, 0x14, 0x61, 0x76, 0xab, 0xd6,
        0x43, 0xfc, 0xee, 0x9d, 0x4a, 0x64, 0x01, 0x84
      };
      CK_KEY_TYPE markt = CKK_ARIA;
      CK_BYTE marval[16] = {
        0x6d, 0xe7, 0x4e, 0xbf, 0x33, 0x9e, 0xe3, 0x4b,
        0x1a, 0xba, 0xf3, 0xfb, 0xab, 0x7f, 0xee, 0xe5
      };
      CK_OBJECT_HANDLE markey = 0;
      CK_ATTRIBUTE martmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &markt, sizeof(markt) },
        { CKA_VALUE, marval, sizeof(marval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_BYTE mar1[16] = {
        0xf7, 0xa6, 0x89, 0x4b, 0x0a, 0x98, 0xa6, 0x91,
        0x10, 0x16, 0x59, 0xf3, 0x22, 0x5c, 0x28, 0xea
      };
      CK_BYTE mar8[8] = { 0xb5, 0xc1, 0x1c, 0x14, 0x94, 0x61, 0x5d, 0xc7 };
      rv = f->C_CreateObject(ssess, matmpl, 6, &makey);
      CHECKC(rv == CKR_OK && makey != 0, "mac AES key imports");
      /* AES-MAC: FIPS-197 block emits the half-block tag. */
      mam.mechanism = CKM_AES_MAC;
      mam.pParameter = NULL_PTR;
      mam.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "aes-mac SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, mab1, sizeof(mab1), sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 8 && memcmp(sig, ma8, 8) == 0,
             "aes-mac yields the half-block KAT");
      rv = f->C_VerifyInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "aes-mac VerifyInit ok");
      rv = f->C_Verify(ssess, mab1, sizeof(mab1), sig, sigLen);
      CHECKC(rv == CKR_OK, "aes-mac verify ok");
      /* GENERAL truncation. */
      mam.mechanism = CKM_AES_MAC_GENERAL;
      mam.pParameter = &maglen;
      mam.ulParameterLen = sizeof(maglen);
      rv = f->C_SignInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "aes-mac-general SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, mab1, sizeof(mab1), sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 12, "aes-mac-general yields 12 bytes");
      rv = f->C_VerifyInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "aes-mac-general VerifyInit ok");
      rv = f->C_Verify(ssess, mab1, sizeof(mab1), sig, sigLen);
      CHECKC(rv == CKR_OK, "aes-mac-general verify ok");
      /* XCBC + XCBC-96: RFC 3566 case #3. */
      mam.mechanism = CKM_AES_XCBC_MAC;
      mam.pParameter = NULL_PTR;
      mam.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "xcbc SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, maval, sizeof(maval), sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 16 && memcmp(sig, mx16, 16) == 0,
             "xcbc yields RFC 3566 case 3");
      rv = f->C_VerifyInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "xcbc VerifyInit ok");
      rv = f->C_Verify(ssess, maval, sizeof(maval), sig, sigLen);
      CHECKC(rv == CKR_OK, "xcbc verify ok");
      mam.mechanism = CKM_AES_XCBC_MAC_96;
      rv = f->C_SignInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "xcbc-96 SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, maval, sizeof(maval), sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 12 && memcmp(sig, mx96, 12) == 0,
             "xcbc-96 yields the 96-bit prefix");
      /* GMAC over CK_GCM_PARAMS (message as AAD). */
      mgp.pIv = mgiv;
      mgp.ulIvLen = sizeof(mgiv);
      mgp.ulIvBits = sizeof(mgiv) * 8;
      mgp.pAAD = NULL_PTR;
      mgp.ulAADLen = 0;
      mgp.ulTagBits = 128;
      mam.mechanism = CKM_AES_GMAC;
      mam.pParameter = &mgp;
      mam.ulParameterLen = sizeof(mgp);
      rv = f->C_SignInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "gmac SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "aad-data", 8, sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 16 && memcmp(sig, mg16, 16) == 0,
             "gmac yields the pinned tag");
      rv = f->C_VerifyInit(ssess, &mam, makey);
      CHECKC(rv == CKR_OK, "gmac VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "aad-data", 8, sig, sigLen);
      CHECKC(rv == CKR_OK, "gmac verify ok");
      /* ARIA matrix row: AES keys refuse, ARIA keys serve. */
      rv = f->C_CreateObject(ssess, martmpl, 6, &markey);
      CHECKC(rv == CKR_OK && markey != 0, "mac ARIA key imports");
      mam.mechanism = CKM_ARIA_MAC;
      mam.pParameter = NULL_PTR;
      mam.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &mam, makey);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "aria-mac SignInit with AES key refused");
      rv = f->C_SignInit(ssess, &mam, markey);
      CHECKC(rv == CKR_OK, "aria-mac SignInit with ARIA key ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, mar1, sizeof(mar1), sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 8 && memcmp(sig, mar8, 8) == 0,
             "aria-mac yields the oracle KAT");
    }
    /* BLAKE2B-512: digest KAT, HMAC keygen (exact-64) ->
     * sign/verify KAT, GENERAL truncation, typed refuses. */
    {
      static const CK_BYTE b2abc[64] = {
        0xba, 0x80, 0xa5, 0x3f, 0x98, 0x1c, 0x4d, 0x0d, 0x6a, 0x27,
        0x97, 0xb6, 0x9f, 0x12, 0xf6, 0xe9, 0x4c, 0x21, 0x2f, 0x14,
        0x68, 0x5a, 0xc4, 0xb7, 0x4b, 0x12, 0xbb, 0x6f, 0xdb, 0xff,
        0xa2, 0xd1, 0x7d, 0x87, 0xc5, 0x39, 0x2a, 0xab, 0x79, 0x2d,
        0xc2, 0x52, 0xd5, 0xde, 0x45, 0x33, 0xcc, 0x95, 0x18, 0xd3,
        0x8a, 0xa8, 0xdb, 0xf1, 0x92, 0x5a, 0xb9, 0x23, 0x86, 0xed,
        0xd4, 0x00, 0x99, 0x23
      };
      static const CK_BYTE b2tc1[64] = {
        0x35, 0x8a, 0x6a, 0x18, 0x49, 0x24, 0x89, 0x4f, 0xc3, 0x4b,
        0xee, 0x56, 0x80, 0xee, 0xdf, 0x57, 0xd8, 0x4a, 0x37, 0xbb,
        0x38, 0x83, 0x2f, 0x28, 0x8e, 0x3b, 0x27, 0xdc, 0x63, 0xa9,
        0x8c, 0xc8, 0xc9, 0x1e, 0x76, 0xda, 0x47, 0x6b, 0x50, 0x8b,
        0xc6, 0xb2, 0xd4, 0x08, 0xa2, 0x48, 0x85, 0x74, 0x52, 0x90,
        0x6e, 0x4a, 0x20, 0xb4, 0x8c, 0x6b, 0x4b, 0x55, 0xd2, 0xdf,
        0x0f, 0xe1, 0xdd, 0x24
      };
      CK_MECHANISM b2dm, b2hm, b2gm, b2kg;
      CK_KEY_TYPE b2kt = CKK_BLAKE2B_512_HMAC;
      CK_ULONG b2vlen = 64, b2trunc = 32;
      CK_BYTE b2dig[64], b2key[20], b2hb[64], b2g[32];
      CK_ULONG b2digLen, b2hbLen, b2gLen;
      CK_OBJECT_HANDLE b2h = 0, b2gkey = 0;
      CK_ATTRIBUTE b2tmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &b2kt, sizeof(b2kt) },
        { CKA_VALUE, b2key, sizeof(b2key) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE b2gtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &b2kt, sizeof(b2kt) },
        { CKA_VALUE_LEN, &b2vlen, sizeof(b2vlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      memset(b2key, 0x0b, sizeof(b2key));
      b2dm.mechanism = CKM_BLAKE2B_512;
      b2dm.pParameter = NULL_PTR;
      b2dm.ulParameterLen = 0;
      rv = f->C_DigestInit(ssess, &b2dm);
      CHECKC(rv == CKR_OK, "BLAKE2B-512 DigestInit ok");
      b2digLen = sizeof(b2dig);
      rv = f->C_Digest(ssess, (CK_BYTE_PTR) "abc", 3, b2dig, &b2digLen);
      CHECKC(rv == CKR_OK && b2digLen == 64 &&
             memcmp(b2dig, b2abc, 64) == 0, "BLAKE2B-512 digest KAT");
      b2kg.mechanism = CKM_BLAKE2B_512_KEY_GEN;
      b2kg.pParameter = NULL_PTR;
      b2kg.ulParameterLen = 0;
      rv = f->C_GenerateKey(ssess, &b2kg, b2gtmpl, 6, &b2gkey);
      CHECKC(rv == CKR_OK && b2gkey != 0, "BLAKE2B-512 keygen ok");
      /* HMAC keygens take a VALUE_LEN-sized key (slice 11a):
       * 32 bytes mint where the old exact-64 arm refused. */
      b2vlen = 32;
      b2gkey = 0;
      rv = f->C_GenerateKey(ssess, &b2kg, b2gtmpl, 6, &b2gkey);
      CHECKC(rv == CKR_OK && b2gkey != 0,
             "BLAKE2B-512 keygen short width ok");
      b2vlen = 64;
      rv = f->C_CreateObject(ssess, b2tmpl, 6, &b2h);
      CHECKC(rv == CKR_OK && b2h != 0, "BLAKE2B-512-HMAC key imports");
      b2hm.mechanism = CKM_BLAKE2B_512_HMAC;
      b2hm.pParameter = NULL_PTR;
      b2hm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &b2hm, b2h);
      CHECKC(rv == CKR_OK, "BLAKE2B-512-HMAC SignInit ok");
      b2hbLen = sizeof(b2hb);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "Hi There", 8, b2hb, &b2hbLen);
      CHECKC(rv == CKR_OK && b2hbLen == 64 &&
             memcmp(b2hb, b2tc1, 64) == 0, "BLAKE2B-512-HMAC KAT");
      rv = f->C_VerifyInit(ssess, &b2hm, b2h);
      CHECKC(rv == CKR_OK, "BLAKE2B-512-HMAC VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "Hi There", 8, b2hb, b2hbLen);
      CHECKC(rv == CKR_OK, "BLAKE2B-512-HMAC verify ok");
      b2gm.mechanism = CKM_BLAKE2B_512_HMAC_GENERAL;
      b2gm.pParameter = &b2trunc;
      b2gm.ulParameterLen = sizeof(b2trunc);
      rv = f->C_SignInit(ssess, &b2gm, b2h);
      CHECKC(rv == CKR_OK, "BLAKE2B-512-HMAC-GENERAL SignInit ok");
      b2gLen = sizeof(b2g);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "Hi There", 8, b2g, &b2gLen);
      CHECKC(rv == CKR_OK && b2gLen == 32 &&
             memcmp(b2g, b2tc1, 32) == 0, "GENERAL truncation is the prefix");
    }
    /* BLAKE2B HMAC key types (PKCS#11 3.1 6.34.3, table 175: "generic
     * secret or CKK_BLAKE2B_256_HMAC"): a generic-secret key signs and
     * verifies BLAKE2B-256-HMAC (tag from Python hmac over
     * hashlib.blake2b(digest_size=32), key 32 x 0x0b, "Hi There"); an
     * AES key is outside the list and refuses KEY_TYPE_INCONSISTENT. */
    {
      static const CK_BYTE b2gs256[32] = {
        0xad, 0x64, 0x79, 0xe4, 0xa9, 0x5c, 0xb3, 0x42, 0x62, 0x6a,
        0x25, 0x6e, 0xc9, 0x75, 0x56, 0x7f, 0x51, 0xc9, 0x02, 0xf2,
        0xb8, 0x37, 0x1a, 0x58, 0x59, 0x93, 0x13, 0x68, 0x11, 0x15,
        0x74, 0x7c
      };
      CK_KEY_TYPE gskt = CKK_GENERIC_SECRET, aeskt = CKK_AES;
      CK_BYTE gsval[32], gstag[32];
      CK_ULONG gstagLen;
      CK_OBJECT_HANDLE gsh = 0, aesh = 0;
      CK_MECHANISM gsm;
      CK_ATTRIBUTE gstmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gskt, sizeof(gskt) },
        { CKA_VALUE, gsval, sizeof(gsval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE aestmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &aeskt, sizeof(aeskt) },
        { CKA_VALUE, gsval, sizeof(gsval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      memset(gsval, 0x0b, sizeof(gsval));
      rv = f->C_CreateObject(ssess, gstmpl, 6, &gsh);
      CHECKC(rv == CKR_OK && gsh != 0, "blake2b-key-type: generic secret imports");
      gsm.mechanism = CKM_BLAKE2B_256_HMAC;
      gsm.pParameter = NULL_PTR;
      gsm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &gsm, gsh);
      CHECKC(rv == CKR_OK, "blake2b-key-type: generic secret SignInit ok rv=0x%lx",
             (unsigned long)rv);
      gstagLen = sizeof(gstag);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "Hi There", 8, gstag, &gstagLen);
      CHECKC(rv == CKR_OK && gstagLen == 32 && memcmp(gstag, b2gs256, 32) == 0,
             "blake2b-key-type: generic secret tag matches the oracle");
      rv = f->C_VerifyInit(ssess, &gsm, gsh);
      CHECKC(rv == CKR_OK, "blake2b-key-type: generic secret VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "Hi There", 8, gstag, gstagLen);
      CHECKC(rv == CKR_OK, "blake2b-key-type: generic secret verify ok");
      rv = f->C_CreateObject(ssess, aestmpl, 6, &aesh);
      CHECKC(rv == CKR_OK && aesh != 0, "blake2b-key-type: AES key imports");
      rv = f->C_SignInit(ssess, &gsm, aesh);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "blake2b-key-type: AES key refused KEY_TYPE_INCONSISTENT rv=0x%lx",
             (unsigned long)rv);
      rv = f->C_VerifyInit(ssess, &gsm, aesh);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "blake2b-key-type: AES key verify refused KEY_TYPE_INCONSISTENT rv=0x%lx",
             (unsigned long)rv);
      if (gsh != 0) f->C_DestroyObject(ssess, gsh);
      if (aesh != 0) f->C_DestroyObject(ssess, aesh);
    }
    gm.mechanism = CKM_SHA256_HMAC_GENERAL;
    gm.pParameter = &gpar;
    gm.ulParameterLen = sizeof(gpar);
    rv = f->C_SignInit(ssess, &gm, hmkey);
    CHECKC(rv == CKR_OK, "HMAC-GENERAL SignInit ok");
    sigLen = sizeof(sig);
    rv = f->C_Sign(ssess, (CK_BYTE_PTR) "Hi There", 8, sig, &sigLen);
    CHECKC(rv == CKR_OK && sigLen == 16, "HMAC-GENERAL sign yields 16 bytes");
    rv = f->C_VerifyInit(ssess, &gm, hmkey);
    CHECKC(rv == CKR_OK, "HMAC-GENERAL VerifyInit ok");
    rv = f->C_Verify(ssess, (CK_BYTE_PTR) "Hi There", 8, sig, sigLen);
    CHECKC(rv == CKR_OK, "HMAC-GENERAL verify ok");
    gm.ulParameterLen = 0;
    rv = f->C_SignInit(ssess, &gm, hmkey);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "HMAC-GENERAL empty params refused");
    /* DSA: paramgen(1024) -> keypair -> sign/verify + raw floor. */
    {
      CK_OBJECT_CLASS dpcls = CKO_DOMAIN_PARAMETERS;
      CK_KEY_TYPE dkt = CKK_DSA;
      CK_ULONG pbits = 1024;
      CK_OBJECT_HANDLE dparams = 0, dpub = 0, dpriv = 0;
      CK_BYTE pbuf[128], qbuf[32], gbuf[128];
      CK_MECHANISM dpgm, dsm, drm;
      CK_ATTRIBUTE pgtmpl[] = {
        { CKA_CLASS, &dpcls, sizeof(dpcls) },
        { CKA_KEY_TYPE, &dkt, sizeof(dkt) },
        { CKA_PRIME_BITS, &pbits, sizeof(pbits) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE pgshort[] = {
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE pget[3];
      CK_ULONG plen = 0, qlen = 0, glen = 0;
      int dsaOk = 0;
      CK_BYTE digest[20] = { 1 };
      CK_BYTE shortd[7] = { 0 };
      dpgm.mechanism = CKM_DSA_PARAMETER_GEN;
      dpgm.pParameter = NULL_PTR;
      dpgm.ulParameterLen = 0;
      rv = f->C_GenerateKey(ssess, &dpgm, pgshort, 1, &dparams);
      CHECKC(rv == CKR_TEMPLATE_INCOMPLETE,
             "DSA paramgen without prime bits is INCOMPLETE");
      rv = f->C_GenerateKey(ssess, &dpgm, pgtmpl, 4, &dparams);
      CHECKC(rv == CKR_OK && dparams != 0, "DSA params mint");
      /* Query the lengths the provider reports, then fill with exactly
       * those (a value's minimal encoding may be shorter than |p|). */
      memset(pbuf, 0xA5, sizeof(pbuf));
      memset(qbuf, 0xA5, sizeof(qbuf));
      memset(gbuf, 0xA5, sizeof(gbuf));
      pget[0].type = CKA_PRIME;
      pget[0].pValue = NULL_PTR;
      pget[0].ulValueLen = 0;
      pget[1].type = CKA_SUBPRIME;
      pget[1].pValue = NULL_PTR;
      pget[1].ulValueLen = 0;
      pget[2].type = CKA_BASE;
      pget[2].pValue = NULL_PTR;
      pget[2].ulValueLen = 0;
      rv = f->C_GetAttributeValue(ssess, dparams, pget, 3);
      plen = pget[0].ulValueLen;
      qlen = pget[1].ulValueLen;
      glen = pget[2].ulValueLen;
      CHECKC(rv == CKR_OK && plen >= 1 && plen <= sizeof(pbuf) &&
                 qlen >= 1 && qlen <= sizeof(qbuf) &&
                 glen >= 1 && glen <= sizeof(gbuf),
             "DSA params length query is sane");
      if (rv != CKR_OK || plen > sizeof(pbuf) || qlen > sizeof(qbuf) ||
          glen > sizeof(gbuf) || plen == 0 || qlen == 0 || glen == 0) {
        printf("crypto: diag: DSA length query rv=0x%lx p=%lu q=%lu g=%lu\n",
               (unsigned long) rv, (unsigned long) plen, (unsigned long) qlen,
               (unsigned long) glen);
        plen = qlen = glen = 0;
      }
      pget[0].pValue = pbuf;
      pget[0].ulValueLen = plen;
      pget[1].pValue = qbuf;
      pget[1].ulValueLen = qlen;
      pget[2].pValue = gbuf;
      pget[2].ulValueLen = glen;
      rv = f->C_GetAttributeValue(ssess, dparams, pget, 3);
      CHECKC(rv == CKR_OK && pget[0].ulValueLen == plen &&
                 pget[1].ulValueLen == qlen && pget[2].ulValueLen == glen,
             "DSA params fill returns the queried lengths");
      /* Value oracle (unsigned big-endian): p 1024-bit, q 160-bit,
       * 1 < g < p, independent of how many bytes each takes. */
      dsaOk = be_bitlen(pbuf, plen) == 1024 && be_bitlen(qbuf, qlen) == 160 &&
              be_bitlen(gbuf, glen) >= 2 && be_cmp(gbuf, glen, pbuf, plen) < 0;
      CHECKC(dsaOk, "DSA params are 1024/160-bit with 1 < g < p");
      if (!dsaOk || rv != CKR_OK) {
        printf("crypto: diag: DSA params rv=0x%lx lens p=%lu q=%lu g=%lu "
               "bits p=%u q=%u g=%u\n",
               (unsigned long) rv, (unsigned long) plen, (unsigned long) qlen,
               (unsigned long) glen, be_bitlen(pbuf, plen),
               be_bitlen(qbuf, qlen), be_bitlen(gbuf, glen));
        dump_hex("p", pbuf, plen);
        dump_hex("q", qbuf, qlen);
        dump_hex("g", gbuf, glen);
      }
      rv = dsa_pair_from_domain(f, ssess, pbuf, plen, qbuf, qlen, gbuf, glen,
                                &dpub, &dpriv);
      CHECKC(rv == CKR_OK && dpub != 0 && dpriv != 0, "DSA pair mints");
      if (rv != CKR_OK) {
        printf("crypto: diag: DSA pair rv=0x%lx forwarded lens p=%lu q=%lu "
               "g=%lu\n", (unsigned long) rv, (unsigned long) plen,
               (unsigned long) qlen, (unsigned long) glen);
        dump_hex("p", pbuf, plen);
        dump_hex("q", qbuf, qlen);
        dump_hex("g", gbuf, glen);
      }
      dsm.mechanism = CKM_DSA_SHA256;
      dsm.pParameter = NULL_PTR;
      dsm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &dsm, dpriv);
      CHECKC(rv == CKR_OK, "DSA SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "dsa-consumer", 12, sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 40, "DSA sign yields 40 bytes");
      rv = f->C_VerifyInit(ssess, &dsm, dpub);
      CHECKC(rv == CKR_OK, "DSA VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "dsa-consumer", 12, sig, sigLen);
      CHECKC(rv == CKR_OK, "DSA verify ok");
      rv = f->C_VerifyInit(ssess, &dsm, dpub);
      CHECKC(rv == CKR_OK, "DSA re-init for tamper");
      sig[sigLen - 1] ^= 0xFF;
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "dsa-consumer", 12, sig, sigLen);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "tampered DSA refused");
      drm.mechanism = CKM_DSA;
      drm.pParameter = NULL_PTR;
      drm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &drm, dpriv);
      CHECKC(rv == CKR_OK, "raw DSA SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, shortd, sizeof(shortd), sig, &sigLen);
      CHECKC(rv == CKR_DATA_LEN_RANGE, "raw DSA short digest refused");
      rv = f->C_SignInit(ssess, &drm, dpriv);
      CHECKC(rv == CKR_OK, "raw DSA re-init ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, digest, sizeof(digest), sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 40, "raw DSA signs 20 bytes");
      rv = f->C_VerifyInit(ssess, &drm, dpub);
      CHECKC(rv == CKR_OK, "raw DSA VerifyInit ok");
      rv = f->C_Verify(ssess, digest, sizeof(digest), sig, sigLen);
      CHECKC(rv == CKR_OK, "raw DSA verify ok");
    }
    /* DSA fixed-domain fixtures: a valid domain whose generator has a
     * SHORTER minimal encoding (127 < 128 bytes) must import, read back
     * with its true length, and mint a working pair; malformed domains
     * stay refused.  Deterministic -- the random paramgen path above only
     * hits a shorter g about 1 run in 256. */
    {
      CK_OBJECT_CLASS fpcls = CKO_DOMAIN_PARAMETERS;
      CK_KEY_TYPE fkt = CKK_DSA;
      CK_OBJECT_HANDLE fdp = 0, fpub = 0, fpriv = 0;
      CK_BYTE fp[128], fq[32], fg[128];
      CK_BYTE gpad[128], gtail[128], gone[1] = { 1 };
      CK_ATTRIBUTE fct[] = {
        { CKA_CLASS, &fpcls, sizeof(fpcls) },
        { CKA_KEY_TYPE, &fkt, sizeof(fkt) },
        { CKA_PRIME, (CK_VOID_PTR) kDsaP, sizeof(kDsaP) },
        { CKA_SUBPRIME, (CK_VOID_PTR) kDsaQ, sizeof(kDsaQ) },
        { CKA_BASE, (CK_VOID_PTR) kDsaG127, sizeof(kDsaG127) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE fget[3];
      memset(gpad, 0, sizeof(gpad));
      memcpy(gpad + 1, kDsaG127, sizeof(kDsaG127));
      memset(gtail, 0, sizeof(gtail));
      memcpy(gtail, kDsaG127, sizeof(kDsaG127)); /* g * 256: tail byte 0 */
      rv = f->C_CreateObject(ssess, fct, 6, &fdp);
      CHECKC(rv == CKR_OK && fdp != 0, "DSA fixture domain imports");
      memset(fp, 0xA5, sizeof(fp));
      memset(fq, 0xA5, sizeof(fq));
      memset(fg, 0xA5, sizeof(fg));
      fget[0].type = CKA_PRIME; fget[0].pValue = NULL_PTR; fget[0].ulValueLen = 0;
      fget[1].type = CKA_SUBPRIME; fget[1].pValue = NULL_PTR; fget[1].ulValueLen = 0;
      fget[2].type = CKA_BASE; fget[2].pValue = NULL_PTR; fget[2].ulValueLen = 0;
      rv = f->C_GetAttributeValue(ssess, fdp, fget, 3);
      CHECKC(rv == CKR_OK && fget[0].ulValueLen == 128 &&
                 fget[1].ulValueLen == 20 &&
                 fget[2].ulValueLen == sizeof(kDsaG127),
             "DSA fixture lengths are 128/20/127 (shorter generator)");
      if (rv != CKR_OK || fget[0].ulValueLen != 128 || fget[1].ulValueLen != 20 ||
          fget[2].ulValueLen != sizeof(kDsaG127)) {
        printf("crypto: diag: DSA fixture rv=0x%lx lens p=%lu q=%lu g=%lu\n",
               (unsigned long) rv, (unsigned long) fget[0].ulValueLen,
               (unsigned long) fget[1].ulValueLen,
               (unsigned long) fget[2].ulValueLen);
      }
      fget[0].pValue = fp;
      fget[1].pValue = fq;
      fget[2].pValue = fg;
      rv = f->C_GetAttributeValue(ssess, fdp, fget, 3);
      CHECKC(rv == CKR_OK && fget[0].ulValueLen == 128 &&
                 fget[1].ulValueLen == 20 &&
                 fget[2].ulValueLen == sizeof(kDsaG127) &&
                 memcmp(fp, kDsaP, 128) == 0 && memcmp(fq, kDsaQ, 20) == 0 &&
                 memcmp(fg, kDsaG127, sizeof(kDsaG127)) == 0,
             "DSA fixture reads back byte-exact at its true lengths");
      if (rv != CKR_OK || memcmp(fg, kDsaG127, sizeof(kDsaG127)) != 0) {
        printf("crypto: diag: DSA fixture fill rv=0x%lx\n", (unsigned long) rv);
        dump_hex("p", fp, fget[0].ulValueLen);
        dump_hex("q", fq, fget[1].ulValueLen);
        dump_hex("g", fg, fget[2].ulValueLen);
      }
      CHECKC(be_bitlen(kDsaP, 128) == 1024 && be_bitlen(kDsaQ, 20) == 160 &&
                 be_bitlen(kDsaG127, 127) == 1013 &&
                 be_cmp(kDsaG127, 127, kDsaP, 128) < 0,
             "DSA fixture oracle: 1024/160-bit, g shorter than p and < p");
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaQ, 20, kDsaG127,
                                sizeof(kDsaG127), &fpub, &fpriv);
      CHECKC(rv == CKR_OK && fpub != 0 && fpriv != 0,
             "DSA pair mints from the shorter-generator fixture");
      if (rv != CKR_OK) {
        printf("crypto: diag: DSA fixture pair rv=0x%lx (p=128 q=20 g=127)\n",
               (unsigned long) rv);
      } else {
        dsa_pair_roundtrip(f, ssess, fpub, fpriv, "fixture g127");
      }
      /* Leading zero on the generator is the same unsigned value. */
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaQ, 20, gpad,
                                sizeof(gpad), &fpub, &fpriv);
      CHECKC(rv == CKR_OK && fpub != 0 && fpriv != 0,
             "DSA pair mints from a leading-zero generator encoding");
      if (rv != CKR_OK) {
        printf("crypto: diag: DSA leading-zero g rv=0x%lx\n", (unsigned long) rv);
      } else {
        dsa_pair_roundtrip(f, ssess, fpub, fpriv, "fixture g128-padded");
      }
      /* Malformed-domain controls: each must be refused with no handles.
       * (Exact CKR for a semantically invalid domain is the provider's
       * choice; the oracle pins refusal, not the code, except the
       * structural empty-value case.) */
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaQ, 20, gone,
                                sizeof(gone), &fpub, &fpriv);
      CHECKC(rv != CKR_OK && fpub == 0 && fpriv == 0, "DSA g=1 domain refused");
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaQ, 20, kDsaP, 128,
                                &fpub, &fpriv);
      CHECKC(rv != CKR_OK && fpub == 0 && fpriv == 0, "DSA g=p domain refused");
      /* The old fixed-width forwarding: the 127-byte g followed by an
       * unfilled (zero) tail byte is the value g*256, NOT the domain's g. */
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaQ, 20, gtail, 128,
                                &fpub, &fpriv);
      CHECKC(rv != CKR_OK && fpub == 0 && fpriv == 0,
             "DSA g with an unfilled fixed-width tail refused");
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaQ, 20, kDsaG127, 0,
                                &fpub, &fpriv);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID && fpub == 0 && fpriv == 0,
             "DSA empty generator is an invalid value");
      rv = dsa_pair_from_domain(f, ssess, kDsaP, 128, kDsaP, 20, kDsaG127, 127,
                                &fpub, &fpriv);
      CHECKC(rv != CKR_OK && fpub == 0 && fpriv == 0,
             "DSA domain with q not dividing p-1 refused");
    }
    /* DH: two PKCS#3 pairs on ffdhe2048 agree both directions;
     * keygen without CKA_BASE is INCOMPLETE, derive without the
     * peer value is PARAM_INVALID. */
    {
      static const CK_BYTE ffdhe2048[256] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xad, 0xf8, 0x54, 0x58, 0xa2, 0xbb, 0x4a, 0x9a,
        0xaf, 0xdc, 0x56, 0x20, 0x27, 0x3d, 0x3c, 0xf1, 0xd8, 0xb9, 0xc5, 0x83, 0xce, 0x2d, 0x36, 0x95,
        0xa9, 0xe1, 0x36, 0x41, 0x14, 0x64, 0x33, 0xfb, 0xcc, 0x93, 0x9d, 0xce, 0x24, 0x9b, 0x3e, 0xf9,
        0x7d, 0x2f, 0xe3, 0x63, 0x63, 0x0c, 0x75, 0xd8, 0xf6, 0x81, 0xb2, 0x02, 0xae, 0xc4, 0x61, 0x7a,
        0xd3, 0xdf, 0x1e, 0xd5, 0xd5, 0xfd, 0x65, 0x61, 0x24, 0x33, 0xf5, 0x1f, 0x5f, 0x06, 0x6e, 0xd0,
        0x85, 0x63, 0x65, 0x55, 0x3d, 0xed, 0x1a, 0xf3, 0xb5, 0x57, 0x13, 0x5e, 0x7f, 0x57, 0xc9, 0x35,
        0x98, 0x4f, 0x0c, 0x70, 0xe0, 0xe6, 0x8b, 0x77, 0xe2, 0xa6, 0x89, 0xda, 0xf3, 0xef, 0xe8, 0x72,
        0x1d, 0xf1, 0x58, 0xa1, 0x36, 0xad, 0xe7, 0x35, 0x30, 0xac, 0xca, 0x4f, 0x48, 0x3a, 0x79, 0x7a,
        0xbc, 0x0a, 0xb1, 0x82, 0xb3, 0x24, 0xfb, 0x61, 0xd1, 0x08, 0xa9, 0x4b, 0xb2, 0xc8, 0xe3, 0xfb,
        0xb9, 0x6a, 0xda, 0xb7, 0x60, 0xd7, 0xf4, 0x68, 0x1d, 0x4f, 0x42, 0xa3, 0xde, 0x39, 0x4d, 0xf4,
        0xae, 0x56, 0xed, 0xe7, 0x63, 0x72, 0xbb, 0x19, 0x0b, 0x07, 0xa7, 0xc8, 0xee, 0x0a, 0x6d, 0x70,
        0x9e, 0x02, 0xfc, 0xe1, 0xcd, 0xf7, 0xe2, 0xec, 0xc0, 0x34, 0x04, 0xcd, 0x28, 0x34, 0x2f, 0x61,
        0x91, 0x72, 0xfe, 0x9c, 0xe9, 0x85, 0x83, 0xff, 0x8e, 0x4f, 0x12, 0x32, 0xee, 0xf2, 0x81, 0x83,
        0xc3, 0xfe, 0x3b, 0x1b, 0x4c, 0x6f, 0xad, 0x73, 0x3b, 0xb5, 0xfc, 0xbc, 0x2e, 0xc2, 0x20, 0x05,
        0xc5, 0x8e, 0xf1, 0x83, 0x7d, 0x16, 0x83, 0xb2, 0xc6, 0xf3, 0x4a, 0x26, 0xc1, 0xb2, 0xef, 0xfa,
        0x88, 0x6b, 0x42, 0x38, 0x61, 0x28, 0x5c, 0x97, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
      };
      static CK_BYTE dhg[1] = { 0x02 };
      CK_KEY_TYPE dhkt = CKK_DH, dhgenkt = CKK_GENERIC_SECRET;
      CK_OBJECT_CLASS dhseccls = CKO_SECRET_KEY;
      CK_ULONG dhvlen = 256;
      CK_OBJECT_HANDLE dhPubA = 0, dhPrivA = 0, dhPubB = 0, dhPrivB = 0;
      CK_OBJECT_HANDLE dhS1 = 0, dhS2 = 0, dhBad = 0;
      CK_MECHANISM dhkgm, dhdm;
      CK_ATTRIBUTE dhPubT[6], dhPrivT[4], dhShortT[5];
      CK_ATTRIBUTE dhDtmpl[] = {
        { CKA_CLASS, &dhseccls, sizeof(dhseccls) },
        { CKA_KEY_TYPE, &dhgenkt, sizeof(dhgenkt) },
        { CKA_VALUE_LEN, &dhvlen, sizeof(dhvlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
      };
      CK_BYTE dhYA[256], dhYB[256], dhSAB[256], dhSBA[256];
      CK_ULONG dhLenA = 0, dhLenB = 0, dhLenS1 = 0;
      CK_ATTRIBUTE dhGY[1], dhGS[1];
      dhPubT[0].type = CKA_CLASS;
      dhPubT[0].pValue = &pcls;
      dhPubT[0].ulValueLen = sizeof(pcls);
      dhPubT[1].type = CKA_KEY_TYPE;
      dhPubT[1].pValue = &dhkt;
      dhPubT[1].ulValueLen = sizeof(dhkt);
      dhPubT[2].type = CKA_PRIME;
      dhPubT[2].pValue = (CK_VOID_PTR) ffdhe2048;
      dhPubT[2].ulValueLen = sizeof(ffdhe2048);
      dhPubT[3].type = CKA_BASE;
      dhPubT[3].pValue = dhg;
      dhPubT[3].ulValueLen = sizeof(dhg);
      dhPubT[4].type = CKA_TOKEN;
      dhPubT[4].pValue = &bFalse;
      dhPubT[4].ulValueLen = sizeof(bFalse);
      dhPubT[5].type = CKA_DERIVE;
      dhPubT[5].pValue = &bTrue;
      dhPubT[5].ulValueLen = sizeof(bTrue);
      dhPrivT[0].type = CKA_CLASS;
      dhPrivT[0].pValue = &scls;
      dhPrivT[0].ulValueLen = sizeof(scls);
      dhPrivT[1].type = CKA_KEY_TYPE;
      dhPrivT[1].pValue = &dhkt;
      dhPrivT[1].ulValueLen = sizeof(dhkt);
      dhPrivT[2].type = CKA_TOKEN;
      dhPrivT[2].pValue = &bFalse;
      dhPrivT[2].ulValueLen = sizeof(bFalse);
      dhPrivT[3].type = CKA_DERIVE;
      dhPrivT[3].pValue = &bTrue;
      dhPrivT[3].ulValueLen = sizeof(bTrue);
      dhkgm.mechanism = CKM_DH_PKCS_KEY_PAIR_GEN;
      dhkgm.pParameter = NULL_PTR;
      dhkgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(ssess, &dhkgm, dhPubT, 6, dhPrivT, 4,
                                &dhPubA, &dhPrivA);
      CHECKC(rv == CKR_OK && dhPubA != 0 && dhPrivA != 0, "DH pair A mints");
      rv = f->C_GenerateKeyPair(ssess, &dhkgm, dhPubT, 6, dhPrivT, 4,
                                &dhPubB, &dhPrivB);
      CHECKC(rv == CKR_OK && dhPubB != 0 && dhPrivB != 0, "DH pair B mints");
      /* CKA_VALUE of a DH public key is an unsigned big integer: its
       * minimal encoding is shorter than 256 bytes whenever the top byte
       * is zero (about 1 pair in 128).  Read the returned lengths and
       * forward exactly those as the peer value. */
      memset(dhYA, 0xA5, sizeof(dhYA));
      memset(dhYB, 0xA5, sizeof(dhYB));
      dhGY[0].type = CKA_VALUE;
      dhGY[0].pValue = dhYA;
      dhGY[0].ulValueLen = sizeof(dhYA);
      rv = f->C_GetAttributeValue(ssess, dhPubA, dhGY, 1);
      dhLenA = dhGY[0].ulValueLen;
      CHECKC(rv == CKR_OK && dhLenA >= 1 && dhLenA <= 256 &&
                 be_bitlen(dhYA, dhLenA) >= 2,
             "DH pub A reads a valid public value");
      dhGY[0].pValue = dhYB;
      dhGY[0].ulValueLen = sizeof(dhYB);
      rv = f->C_GetAttributeValue(ssess, dhPubB, dhGY, 1);
      dhLenB = dhGY[0].ulValueLen;
      CHECKC(rv == CKR_OK && dhLenB >= 1 && dhLenB <= 256 &&
                 be_bitlen(dhYB, dhLenB) >= 2,
             "DH pub B reads a valid public value");
      if (dhLenA > 256 || dhLenB > 256 || dhLenA == 0 || dhLenB == 0) {
        printf("crypto: diag: DH pub lens A=%lu B=%lu rv=0x%lx\n",
               (unsigned long) dhLenA, (unsigned long) dhLenB, (unsigned long) rv);
        dhLenA = dhLenB = 256;
      }
      dhdm.mechanism = CKM_DH_PKCS_DERIVE;
      dhdm.pParameter = dhYB;
      dhdm.ulParameterLen = dhLenB;
      rv = f->C_DeriveKey(ssess, &dhdm, dhPrivA, dhDtmpl, 6, &dhS1);
      CHECKC(rv == CKR_OK && dhS1 != 0, "DH derive A->B ok");
      dhdm.pParameter = dhYA;
      dhdm.ulParameterLen = dhLenA;
      rv = f->C_DeriveKey(ssess, &dhdm, dhPrivB, dhDtmpl, 6, &dhS2);
      CHECKC(rv == CKR_OK && dhS2 != 0, "DH derive B->A ok");
      dhGS[0].type = CKA_VALUE;
      dhGS[0].pValue = dhSAB;
      dhGS[0].ulValueLen = sizeof(dhSAB);
      rv = f->C_GetAttributeValue(ssess, dhS1, dhGS, 1);
      dhLenS1 = dhGS[0].ulValueLen;
      CHECKC(rv == CKR_OK && dhLenS1 == 256, "DH secret reads 256 bytes");
      dhGS[0].pValue = dhSBA;
      dhGS[0].ulValueLen = sizeof(dhSBA);
      rv = f->C_GetAttributeValue(ssess, dhS2, dhGS, 1);
      CHECKC(rv == CKR_OK && dhGS[0].ulValueLen == 256 &&
                 memcmp(dhSAB, dhSBA, 256) == 0,
             "DH agreement commutes");
      if (rv != CKR_OK || dhGS[0].ulValueLen != 256 ||
          memcmp(dhSAB, dhSBA, 256) != 0) {
        printf("crypto: diag: DH rv=0x%lx pub lens A=%lu B=%lu secret lens "
               "%lu/%lu\n", (unsigned long) rv, (unsigned long) dhLenA,
               (unsigned long) dhLenB, (unsigned long) dhLenS1,
               (unsigned long) dhGS[0].ulValueLen);
        dump_hex("YA", dhYA, dhLenA);
        dump_hex("YB", dhYB, dhLenB);
        dump_hex("S(A,YB)", dhSAB, 256);
        dump_hex("S(B,YA)", dhSBA, 256);
      }
      /* Deterministic shorter-public fixture.  xA/xB are fixed 256-bit
       * private exponents with g = 2 over ffdhe2048, chosen offline
       * (Python pow(), seed 20261015) so that YA = 2^xA mod p is 255
       * bytes (2039 bits) and YB = 2^xB mod p is 255 bytes (2040 bits);
       * Z = YA^xB = YB^xA mod p is the independent expected secret. */
      {
        static const CK_BYTE xA[32] = {
        0xf9, 0xdc, 0xa8, 0xbc, 0x90, 0x15, 0x10, 0x10,
        0x1e, 0x29, 0x05, 0xaf, 0x97, 0x1e, 0x9d, 0x64,
        0xd9, 0x32, 0xe6, 0x68, 0xab, 0xd0, 0x8c, 0xf3,
        0x4b, 0x5c, 0x01, 0x3e, 0xeb, 0x0b, 0xd8, 0x8c
        };
        static const CK_BYTE yA255[255] = {
        0x73, 0x54, 0xf7, 0x1d, 0x79, 0x32, 0xb6, 0xdc,
        0xea, 0xc7, 0xe5, 0x28, 0x40, 0xea, 0x2f, 0x83,
        0x40, 0x8f, 0x45, 0x33, 0x7f, 0xbc, 0x2a, 0x3a,
        0xa3, 0x71, 0xbf, 0x20, 0x95, 0xdd, 0xe7, 0xdd,
        0x40, 0xb2, 0x01, 0xb1, 0x75, 0x77, 0xc7, 0x94,
        0x01, 0xd8, 0xca, 0x66, 0x07, 0x9d, 0x38, 0xc3,
        0x2a, 0xe1, 0xcc, 0x6f, 0xe6, 0xaf, 0x08, 0xe6,
        0x4e, 0x64, 0xeb, 0xc9, 0xcb, 0xea, 0x76, 0x73,
        0x89, 0x7b, 0xc9, 0x12, 0x71, 0x10, 0xbd, 0xc9,
        0xab, 0xa6, 0x8c, 0x9c, 0x86, 0x71, 0xf6, 0x8f,
        0xfc, 0x6e, 0x7e, 0xa3, 0x3b, 0x3e, 0x73, 0x39,
        0xe3, 0xdb, 0xa4, 0xe5, 0xa0, 0x41, 0x9f, 0x00,
        0x4e, 0x91, 0x12, 0xa9, 0xc0, 0xa0, 0xdd, 0x4d,
        0xb3, 0x2a, 0xab, 0xbd, 0xd0, 0xdb, 0x64, 0x5d,
        0x37, 0x8f, 0x47, 0x9c, 0x12, 0x00, 0x6e, 0x3e,
        0x10, 0xaf, 0xc7, 0xb6, 0x45, 0xc8, 0x92, 0x26,
        0xae, 0x3c, 0xcd, 0xe1, 0x10, 0x8c, 0x4d, 0x35,
        0x93, 0x62, 0x9c, 0xcd, 0x67, 0x04, 0x0b, 0xee,
        0x50, 0x04, 0xa3, 0x3e, 0x85, 0x42, 0x99, 0x2e,
        0xf0, 0xf3, 0x36, 0x36, 0xaf, 0x72, 0xcc, 0xf1,
        0x50, 0x11, 0x50, 0xad, 0x50, 0xad, 0xfe, 0x70,
        0xee, 0xc9, 0xc7, 0xe3, 0x3a, 0x15, 0x39, 0xc9,
        0x63, 0x3f, 0x2c, 0x2c, 0x33, 0x03, 0x45, 0x1c,
        0x59, 0x8a, 0x5d, 0x08, 0x42, 0x3b, 0xbd, 0xb6,
        0x0f, 0x9f, 0xf3, 0x17, 0x65, 0xef, 0x0d, 0xb1,
        0x58, 0xa4, 0xd0, 0xda, 0x70, 0xeb, 0x53, 0x4b,
        0x12, 0x01, 0x08, 0x0e, 0x09, 0x23, 0xb4, 0x34,
        0xd0, 0xf4, 0xbd, 0x80, 0x0d, 0x2e, 0xaf, 0xf2,
        0x0c, 0xb0, 0xc6, 0x45, 0x23, 0xb0, 0x6f, 0xa4,
        0xbe, 0xba, 0x96, 0xb4, 0x7d, 0x8a, 0x76, 0x9f,
        0x88, 0x4a, 0xdb, 0x52, 0x1a, 0x77, 0x90, 0x85,
        0x4a, 0xc9, 0x47, 0x0f, 0xdf, 0x5e, 0xae
        };
        static const CK_BYTE xB[32] = {
        0xf4, 0xdc, 0x30, 0xc7, 0x7b, 0x2c, 0xca, 0x08,
        0xb9, 0xb4, 0xd0, 0xa2, 0x38, 0x51, 0xe8, 0x39,
        0x67, 0xb1, 0x00, 0xa8, 0x94, 0x98, 0x48, 0xf9,
        0xf8, 0x8e, 0x97, 0xf0, 0x10, 0x94, 0x13, 0x6e
        };
        static const CK_BYTE yB255[255] = {
        0xb3, 0x34, 0xbf, 0x3e, 0x62, 0x95, 0xbc, 0xde,
        0x5a, 0x7e, 0xac, 0x27, 0x6a, 0x39, 0x0c, 0xf0,
        0xad, 0xf8, 0x01, 0x35, 0xc2, 0xba, 0xbc, 0xc6,
        0xfc, 0x7a, 0xeb, 0x09, 0x2a, 0xe4, 0x8e, 0x71,
        0x7b, 0xa1, 0x0d, 0xe2, 0xac, 0x5d, 0xd2, 0x07,
        0x5a, 0xcb, 0x27, 0x28, 0x18, 0x7e, 0x9d, 0xe8,
        0x49, 0x71, 0x19, 0x93, 0x56, 0x08, 0x55, 0x2c,
        0x6b, 0x35, 0x29, 0x28, 0xb2, 0x08, 0x6a, 0x51,
        0xde, 0xfc, 0x0c, 0x51, 0x0b, 0xf5, 0x63, 0xe7,
        0xae, 0xf1, 0x9e, 0xc7, 0xa1, 0xba, 0x29, 0xb9,
        0x0b, 0x0d, 0xba, 0x2b, 0xbc, 0x86, 0xd1, 0xee,
        0x7e, 0x0b, 0x51, 0xd8, 0x24, 0xfa, 0xcf, 0x5f,
        0xcb, 0xf7, 0x2a, 0x1f, 0xb0, 0x7b, 0x9f, 0xc2,
        0x8a, 0x8b, 0x42, 0xe3, 0x8d, 0x82, 0x78, 0x13,
        0xb8, 0x14, 0xfe, 0xfa, 0xae, 0xc9, 0x0f, 0x8f,
        0x99, 0x42, 0x9a, 0x3e, 0x71, 0x84, 0xa1, 0x5c,
        0xb8, 0xbc, 0x59, 0xd9, 0xf7, 0xe2, 0xa5, 0x54,
        0xf6, 0x17, 0x26, 0xa8, 0xbd, 0xf1, 0xa6, 0x27,
        0x2f, 0x14, 0x78, 0xcd, 0xc2, 0x4f, 0xc1, 0x33,
        0x05, 0x90, 0x09, 0x01, 0x54, 0x8f, 0xfd, 0x8d,
        0xd4, 0x54, 0x4b, 0x2a, 0x3f, 0x38, 0x2f, 0x8a,
        0x18, 0x41, 0x98, 0x58, 0x8c, 0x8c, 0xb1, 0xf6,
        0x7a, 0x42, 0xf4, 0x3c, 0x74, 0xb8, 0x59, 0x05,
        0x7f, 0x80, 0x48, 0x72, 0x53, 0x46, 0x84, 0x85,
        0x31, 0x53, 0xc1, 0x46, 0x6f, 0x99, 0x75, 0x94,
        0x8c, 0x78, 0x22, 0x8a, 0x34, 0x79, 0x07, 0x2b,
        0x17, 0x78, 0x3e, 0x10, 0x9a, 0xdc, 0x0b, 0x22,
        0x14, 0xad, 0x79, 0x5e, 0xe5, 0x64, 0xe5, 0xad,
        0x72, 0x1d, 0x99, 0x93, 0x6d, 0x10, 0x42, 0xbc,
        0x7d, 0x95, 0xc9, 0x47, 0x74, 0x4e, 0x13, 0xae,
        0x79, 0xc6, 0xed, 0x4f, 0xef, 0x3e, 0x64, 0xfb,
        0x21, 0xba, 0x22, 0xa6, 0xd8, 0x8b, 0x70
        };
        static const CK_BYTE zExp[256] = {
        0x42, 0xb8, 0x29, 0x49, 0x99, 0xd5, 0x38, 0x58,
        0x8b, 0x43, 0x5a, 0x6b, 0xc0, 0x8c, 0x58, 0xdf,
        0x87, 0x3f, 0x8a, 0xdb, 0x5e, 0x8e, 0x4d, 0x60,
        0x81, 0xb4, 0x1c, 0x39, 0xda, 0xe8, 0x76, 0x8f,
        0x58, 0xdf, 0x80, 0x4c, 0x78, 0xda, 0x0d, 0x01,
        0x52, 0xd6, 0x7d, 0xc6, 0xa7, 0xbc, 0x68, 0xeb,
        0x23, 0x19, 0xee, 0x59, 0xfa, 0x91, 0x48, 0x0a,
        0xe4, 0xdd, 0x7e, 0xfb, 0xf4, 0x56, 0xcc, 0xcf,
        0xcb, 0xd7, 0x53, 0xcb, 0x8c, 0x24, 0xcd, 0x68,
        0x74, 0x26, 0xb3, 0xde, 0xd2, 0x39, 0x19, 0xb8,
        0x79, 0xed, 0x68, 0x28, 0x3f, 0xce, 0x4c, 0x1e,
        0x72, 0xe7, 0x74, 0xda, 0xe3, 0xe5, 0x19, 0x9a,
        0x21, 0x66, 0x3a, 0x9d, 0xdd, 0xeb, 0xe0, 0xd3,
        0x02, 0x03, 0x25, 0xb3, 0x60, 0x26, 0x11, 0x2f,
        0x97, 0xbb, 0xb0, 0x2e, 0xd5, 0xfd, 0xb2, 0xee,
        0x3f, 0x2a, 0x06, 0x19, 0xe8, 0xb3, 0xd5, 0x8b,
        0xcf, 0xb8, 0xf9, 0x47, 0x61, 0x53, 0x11, 0x1a,
        0xa4, 0xc5, 0xbd, 0xbf, 0x48, 0xbf, 0x12, 0x1a,
        0x95, 0xf3, 0x60, 0xfe, 0x36, 0xf4, 0x9c, 0xdc,
        0x53, 0x6e, 0x5f, 0x43, 0xbc, 0x80, 0xb0, 0x50,
        0x74, 0xb0, 0x6e, 0x50, 0x0f, 0x93, 0x63, 0xc4,
        0xfe, 0x9f, 0xcc, 0xb2, 0x24, 0x74, 0x28, 0x61,
        0xe9, 0x9a, 0x3e, 0xf5, 0xe1, 0x8f, 0xaf, 0x88,
        0x09, 0x41, 0xe5, 0xb4, 0x66, 0x51, 0x2f, 0xf5,
        0x58, 0xf2, 0xbc, 0x93, 0xa2, 0x17, 0x52, 0x89,
        0x2c, 0xca, 0x58, 0xe5, 0x7f, 0x9e, 0xb0, 0xa2,
        0x87, 0x7e, 0x74, 0xc6, 0x14, 0x94, 0xf2, 0xef,
        0x4c, 0x82, 0x90, 0xee, 0xe8, 0x22, 0x8c, 0xd0,
        0xfa, 0xfe, 0x49, 0x62, 0x3a, 0xa4, 0xb9, 0x71,
        0xa4, 0x7e, 0x45, 0x05, 0xfc, 0x72, 0x1f, 0xf8,
        0x5b, 0xae, 0x5e, 0x77, 0x7c, 0x60, 0x29, 0x0f,
        0xaa, 0xf8, 0xe0, 0x05, 0x5f, 0x09, 0x76, 0x25
        };
        CK_OBJECT_CLASS fvcls = CKO_PRIVATE_KEY;
        CK_OBJECT_HANDLE fhA = 0, fhB = 0, fs1 = 0, fs2 = 0, fs3 = 0, fs4 = 0;
        CK_BYTE yA256[256], tailed[256], got[256];
        CK_ATTRIBUTE fvA[] = {
          { CKA_CLASS, &fvcls, sizeof(fvcls) },
          { CKA_KEY_TYPE, &dhkt, sizeof(dhkt) },
          { CKA_PRIME, (CK_VOID_PTR) ffdhe2048, sizeof(ffdhe2048) },
          { CKA_BASE, dhg, sizeof(dhg) },
          { CKA_VALUE, (CK_VOID_PTR) xA, sizeof(xA) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_DERIVE, &bTrue, sizeof(bTrue) }
        };
        CK_ATTRIBUTE fvB[7];
        CK_ATTRIBUTE fget[1];
        memcpy(fvB, fvA, sizeof(fvA));
        fvB[4].pValue = (CK_VOID_PTR) xB;
        memset(yA256, 0, sizeof(yA256));
        memcpy(yA256 + 1, yA255, sizeof(yA255));
        memset(tailed, 0xA5, sizeof(tailed));
        memcpy(tailed, yA255, sizeof(yA255));
        CHECKC(be_bitlen(yA255, 255) == 2039 && be_bitlen(yB255, 255) == 2040,
               "DH fixture publics are shorter than 256 bytes");
        rv = f->C_CreateObject(ssess, fvA, 7, &fhA);
        CHECKC(rv == CKR_OK && fhA != 0, "DH fixture private A imports");
        rv = f->C_CreateObject(ssess, fvB, 7, &fhB);
        CHECKC(rv == CKR_OK && fhB != 0, "DH fixture private B imports");
        fget[0].type = CKA_VALUE;
        dhdm.mechanism = CKM_DH_PKCS_DERIVE;
        /* peer = YB (255 bytes, true length) -> A. */
        dhdm.pParameter = (CK_VOID_PTR) yB255;
        dhdm.ulParameterLen = sizeof(yB255);
        rv = f->C_DeriveKey(ssess, &dhdm, fhA, dhDtmpl, 6, &fs1);
        CHECKC(rv == CKR_OK && fs1 != 0, "DH short-peer derive A ok");
        /* peer = YA (255 bytes) -> B. */
        dhdm.pParameter = (CK_VOID_PTR) yA255;
        dhdm.ulParameterLen = sizeof(yA255);
        rv = f->C_DeriveKey(ssess, &dhdm, fhB, dhDtmpl, 6, &fs2);
        CHECKC(rv == CKR_OK && fs2 != 0, "DH short-peer derive B ok");
        /* peer = YA with a leading zero byte (256 bytes): same value. */
        dhdm.pParameter = yA256;
        dhdm.ulParameterLen = sizeof(yA256);
        rv = f->C_DeriveKey(ssess, &dhdm, fhB, dhDtmpl, 6, &fs3);
        CHECKC(rv == CKR_OK && fs3 != 0, "DH leading-zero peer derive ok");
        fget[0].pValue = got; fget[0].ulValueLen = sizeof(got);
        rv = f->C_GetAttributeValue(ssess, fs1, fget, 1);
        CHECKC(rv == CKR_OK && fget[0].ulValueLen == 256 &&
                   memcmp(got, zExp, 256) == 0,
               "DH short-peer secret A equals independent expected");
        if (rv != CKR_OK || memcmp(got, zExp, 256) != 0) {
          printf("crypto: diag: DH fixture A rv=0x%lx len=%lu\n",
                 (unsigned long) rv, (unsigned long) fget[0].ulValueLen);
          dump_hex("got", got, fget[0].ulValueLen <= 256 ? fget[0].ulValueLen : 256);
          dump_hex("expected", zExp, 256);
        }
        fget[0].pValue = got; fget[0].ulValueLen = sizeof(got);
        rv = f->C_GetAttributeValue(ssess, fs2, fget, 1);
        CHECKC(rv == CKR_OK && fget[0].ulValueLen == 256 &&
                   memcmp(got, zExp, 256) == 0,
               "DH short-peer secret B equals independent expected");
        if (rv != CKR_OK || memcmp(got, zExp, 256) != 0) {
          printf("crypto: diag: DH fixture B rv=0x%lx len=%lu\n",
                 (unsigned long) rv, (unsigned long) fget[0].ulValueLen);
          dump_hex("got", got, fget[0].ulValueLen <= 256 ? fget[0].ulValueLen : 256);
          dump_hex("expected", zExp, 256);
        }
        fget[0].pValue = got; fget[0].ulValueLen = sizeof(got);
        rv = f->C_GetAttributeValue(ssess, fs3, fget, 1);
        CHECKC(rv == CKR_OK && fget[0].ulValueLen == 256 &&
                   memcmp(got, zExp, 256) == 0,
               "DH leading-zero peer gives the same secret");
        /* Control: the old fixed-width forwarding (255-byte YA followed
         * by an unfilled tail, length 256) is a DIFFERENT number; it must
         * not yield the agreed secret.  This is the failure shape of the
         * former oracle whenever a public value was shorter. */
        dhdm.pParameter = tailed;
        dhdm.ulParameterLen = sizeof(tailed);
        rv = f->C_DeriveKey(ssess, &dhdm, fhB, dhDtmpl, 6, &fs4);
        if (rv == CKR_OK) {
          fget[0].pValue = got; fget[0].ulValueLen = sizeof(got);
          rv = f->C_GetAttributeValue(ssess, fs4, fget, 1);
          CHECKC(rv == CKR_OK && memcmp(got, zExp, 256) != 0,
                 "DH peer with an unfilled fixed-width tail does not agree");
        } else {
          CHECKC(fs4 == 0, "DH peer with an unfilled fixed-width tail refused");
        }
      }
      dhdm.pParameter = NULL_PTR;
      dhdm.ulParameterLen = 0;
      rv = f->C_DeriveKey(ssess, &dhdm, dhPrivA, dhDtmpl, 6, &dhBad);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && dhBad == 0,
             "DH derive without peer refused typed");
      memcpy(dhShortT, dhPubT, sizeof(dhPubT[0]) * 3);
      memcpy(&dhShortT[3], &dhPubT[4], sizeof(dhPubT[0]) * 2);
      rv = f->C_GenerateKeyPair(ssess, &dhkgm, dhShortT, 5, dhPrivT, 4,
                                &dhBad, &dhS1);
      CHECKC(rv == CKR_TEMPLATE_INCOMPLETE, "DH keygen without base is INCOMPLETE");
    }
    /* EdDSA: Edwards keypair -> sign/verify. The struct is
     * optional (v3.2 Table 73: Ed25519 params Not Required; the
     * rc2 oracle registry marks param_required=False): NULL
     * serves pure. The shim maps CKM_EDDSA both
     * parameterless and as the eddsa shape, so both forms
     * forward transparently in both topologies (no
     * ECDSA-DER-style proxy branch needed). */
    {
      CK_KEY_TYPE ekt = CKK_EC_EDWARDS;
      CK_OBJECT_HANDLE epub = 0, epriv = 0;
      CK_BYTE edParams[] = { 0x06, 0x03, 0x2B, 0x65, 0x70 };
      CK_MECHANISM ekgm, esm, enm, ebm;
      CK_EDDSA_PARAMS epure, ebad;
      CK_ATTRIBUTE epubT[5];
      CK_ATTRIBUTE eprivT[4];
      CK_ATTRIBUTE eshortT[3];
      ekgm.mechanism = CKM_EC_EDWARDS_KEY_PAIR_GEN;
      ekgm.pParameter = NULL_PTR;
      ekgm.ulParameterLen = 0;
      eshortT[0].type = CKA_CLASS;
      eshortT[0].pValue = &pcls;
      eshortT[0].ulValueLen = sizeof(pcls);
      eshortT[1].type = CKA_KEY_TYPE;
      eshortT[1].pValue = &ekt;
      eshortT[1].ulValueLen = sizeof(ekt);
      eshortT[2].type = CKA_TOKEN;
      eshortT[2].pValue = &bFalse;
      eshortT[2].ulValueLen = sizeof(bFalse);
      eprivT[0].type = CKA_CLASS;
      eprivT[0].pValue = &scls;
      eprivT[0].ulValueLen = sizeof(scls);
      eprivT[1].type = CKA_KEY_TYPE;
      eprivT[1].pValue = &ekt;
      eprivT[1].ulValueLen = sizeof(ekt);
      eprivT[2].type = CKA_TOKEN;
      eprivT[2].pValue = &bFalse;
      eprivT[2].ulValueLen = sizeof(bFalse);
      eprivT[3].type = CKA_SIGN;
      eprivT[3].pValue = &bTrue;
      eprivT[3].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKeyPair(ssess, &ekgm, eshortT, 3, eprivT, 4,
                                &epub, &epriv);
      CHECKC(rv == CKR_TEMPLATE_INCOMPLETE,
             "Edwards keypair without EC_PARAMS is INCOMPLETE");
      epubT[0].type = CKA_CLASS;
      epubT[0].pValue = &pcls;
      epubT[0].ulValueLen = sizeof(pcls);
      epubT[1].type = CKA_KEY_TYPE;
      epubT[1].pValue = &ekt;
      epubT[1].ulValueLen = sizeof(ekt);
      epubT[2].type = CKA_EC_PARAMS;
      epubT[2].pValue = edParams;
      epubT[2].ulValueLen = sizeof(edParams);
      epubT[3].type = CKA_TOKEN;
      epubT[3].pValue = &bFalse;
      epubT[3].ulValueLen = sizeof(bFalse);
      epubT[4].type = CKA_VERIFY;
      epubT[4].pValue = &bTrue;
      epubT[4].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKeyPair(ssess, &ekgm, epubT, 5, eprivT, 4,
                                &epub, &epriv);
      CHECKC(rv == CKR_OK && epub != 0 && epriv != 0, "Edwards pair mints");
      epure.phFlag = CK_FALSE;
      epure.ulContextDataLen = 0;
      epure.pContextData = NULL_PTR;
      esm.mechanism = CKM_EDDSA;
      esm.pParameter = &epure;
      esm.ulParameterLen = sizeof(epure);
      enm.mechanism = CKM_EDDSA;
      enm.pParameter = NULL_PTR;
      enm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &esm, epriv);
      CHECKC(rv == CKR_OK, "EdDSA struct SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "eddsa-consumer", 14, sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 64, "EdDSA sign yields 64 bytes");
      rv = f->C_VerifyInit(ssess, &esm, epub);
      CHECKC(rv == CKR_OK, "EdDSA struct VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "eddsa-consumer", 14, sig, sigLen);
      CHECKC(rv == CKR_OK, "EdDSA struct verify ok");
      ebad.phFlag = CK_TRUE;
      ebad.ulContextDataLen = 0;
      ebad.pContextData = NULL_PTR;
      ebm.mechanism = CKM_EDDSA;
      ebm.pParameter = &ebad;
      ebm.ulParameterLen = sizeof(ebad);
      rv = f->C_SignInit(ssess, &ebm, epriv);
      /* PKCS#11 v3.1 section 5.1.6: an invalid mechanism parameter value
       * is CKR_MECHANISM_PARAM_INVALID. */
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
             "EdDSA prehash struct refused");
      rv = f->C_SignInit(ssess, &enm, epriv);
      CHECKC(rv == CKR_OK,
             "EdDSA NULL-params SignInit ok");
      sigLen = sizeof(sig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "eddsa-consumer", 14, sig, &sigLen);
      CHECKC(rv == CKR_OK && sigLen == 64,
             "EdDSA NULL-params sign yields 64 bytes");
      rv = f->C_VerifyInit(ssess, &enm, epub);
      CHECKC(rv == CKR_OK,
             "EdDSA NULL-params VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "eddsa-consumer", 14, sig, sigLen);
      CHECKC(rv == CKR_OK,
             "EdDSA NULL-params verify ok");
      /* Tamper under the struct params (sig holds 64 valid
       * bytes; re-init for tamper). */
      rv = f->C_VerifyInit(ssess, &esm, epub);
      CHECKC(rv == CKR_OK, "EdDSA re-init for tamper");
      sig[sigLen - 1] ^= 0xFF;
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "eddsa-consumer", 14, sig, sigLen);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "tampered EdDSA refused");
    }
    roundtrip_sign_pqc_legs(fx, ssess);
    /* DES3-MAC: keygen (16/24 via CKA_VALUE_LEN) -> sign/verify.
     * The plain row emits the first 4 of the CBC-MAC block (the
     * spec half-block rule); the GENERAL row the requested
     * 1..8 prefix. Ragged input zero-pads. */
    {
      CK_KEY_TYPE dkt = CKK_DES3;
      CK_OBJECT_CLASS dcls = CKO_SECRET_KEY;
      CK_OBJECT_HANDLE dkey = 0, dkey2 = 0;
      CK_ULONG dvlen = 24;
      CK_MECHANISM dkgm, dnm, dgm, dbm;
      CK_ULONG dmacLen = 8;
      CK_ATTRIBUTE dktmpl[6];
      CK_BYTE dtag[8];
      CK_ULONG dtagLen;
      dkgm.mechanism = CKM_DES3_KEY_GEN;
      dkgm.pParameter = NULL_PTR;
      dkgm.ulParameterLen = 0;
      dktmpl[0].type = CKA_CLASS;
      dktmpl[0].pValue = &dcls;
      dktmpl[0].ulValueLen = sizeof(dcls);
      dktmpl[1].type = CKA_KEY_TYPE;
      dktmpl[1].pValue = &dkt;
      dktmpl[1].ulValueLen = sizeof(dkt);
      dktmpl[2].type = CKA_VALUE_LEN;
      dktmpl[2].pValue = &dvlen;
      dktmpl[2].ulValueLen = sizeof(dvlen);
      dktmpl[3].type = CKA_TOKEN;
      dktmpl[3].pValue = &bFalse;
      dktmpl[3].ulValueLen = sizeof(bFalse);
      dktmpl[4].type = CKA_SIGN;
      dktmpl[4].pValue = &bTrue;
      dktmpl[4].ulValueLen = sizeof(bTrue);
      dktmpl[5].type = CKA_VERIFY;
      dktmpl[5].pValue = &bTrue;
      dktmpl[5].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKey(ssess, &dkgm, dktmpl, 6, &dkey);
      CHECKC(rv == CKR_OK && dkey != 0, "DES3-24 keygen ok");
      dvlen = 16;
      rv = f->C_GenerateKey(ssess, &dkgm, dktmpl, 6, &dkey2);
      CHECKC(rv == CKR_OK && dkey2 != 0 && dkey2 != dkey, "DES3-16 keygen ok");
      dvlen = 32;
      dkey2 = 0;
      rv = f->C_GenerateKey(ssess, &dkgm, dktmpl, 6, &dkey2);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID, "DES3-32 refused");
      dnm.mechanism = CKM_DES3_MAC;
      dnm.pParameter = NULL_PTR;
      dnm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &dnm, dkey);
      CHECKC(rv == CKR_OK, "DES3-MAC SignInit ok");
      dtagLen = sizeof(dtag);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "des3-mac-consumer-data!", 21, dtag, &dtagLen);
      CHECKC(rv == CKR_OK && dtagLen == 4, "DES3-MAC sign yields 4 bytes");
      rv = f->C_VerifyInit(ssess, &dnm, dkey);
      CHECKC(rv == CKR_OK, "DES3-MAC VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "des3-mac-consumer-data!", 21, dtag, dtagLen);
      CHECKC(rv == CKR_OK, "DES3-MAC verify ok");
      dgm.mechanism = CKM_DES3_MAC_GENERAL;
      dgm.pParameter = &dmacLen;
      dgm.ulParameterLen = sizeof(dmacLen);
      rv = f->C_SignInit(ssess, &dgm, dkey);
      CHECKC(rv == CKR_OK, "DES3-MAC-GENERAL SignInit ok");
      dtagLen = sizeof(dtag);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "des3-mac-consumer-data!", 21, dtag, &dtagLen);
      CHECKC(rv == CKR_OK && dtagLen == 8, "DES3-MAC-GENERAL sign yields 8 bytes");
      rv = f->C_VerifyInit(ssess, &dgm, dkey);
      CHECKC(rv == CKR_OK, "DES3-MAC-GENERAL VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "des3-mac-consumer-data!", 21, dtag, dtagLen);
      CHECKC(rv == CKR_OK, "DES3-MAC-GENERAL verify ok");
      dmacLen = 9;
      rv = f->C_SignInit(ssess, &dgm, dkey);
      /* PKCS#11 v3.1 section 5.1.6: invalid mechanism parameters are
       * CKR_MECHANISM_PARAM_INVALID (CKR_ARGUMENTS_BAD is generic). */
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "DES3-MAC-GENERAL length 9 refused");
      dbm.mechanism = CKM_DES3_MAC;
      dbm.pParameter = &dmacLen;
      dbm.ulParameterLen = sizeof(dmacLen);
      rv = f->C_SignInit(ssess, &dbm, dkey);
      if (!isProxy) {
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "DES3-MAC nonempty params refused");
      } else {
        /* Init params are forwarded to the backend, whose
         * MECHANISM_PARAM_INVALID (section 5.1.6) surfaces unchanged. */
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "proxied DES3-MAC nonempty params surfaces backend PARAM_INVALID");
      }
      rv = f->C_VerifyInit(ssess, &dnm, dkey);
      CHECKC(rv == CKR_OK, "DES3-MAC re-init for tamper");
      dtag[0] ^= 0xFF;
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "des3-mac-consumer-data!", 21, dtag, 4);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "tampered DES3-MAC refused");
    }
    rv = f->C_CloseSession(ssess);
    CHECKC(rv == CKR_OK, "sign session closes");
  }
}
