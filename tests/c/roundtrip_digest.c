/* roundtrip_digest.c: digest (one-shot/multipart + routed trampolines) legs (C3 split of consumer_roundtrip.c, verbatim;
 * driver calls roundtrip_digest_legs() in the original position).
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
/* FIPS 180-4: SHA-256("abc"). */
static const CK_BYTE kWant[32] = {
  0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde,
  0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
  0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};

void roundtrip_digest_legs(struct rt_fixture *fx) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  void *handle = fx->handle;
  int isProxy = fx->isProxy;
  CK_RV rv;
  CK_MECHANISM mech;
  CK_BYTE out[64];
  CK_ULONG outLen;
  CK_BYTE routed[64];
  CK_ULONG routedLen;
  int routedRan = 0;
  fn_crypto_open pOpen;
  fn_crypto_close pClose;
  fn_crypto_digest_init pInit;
  fn_crypto_digest pDigest;
  haskoki_crypto_ctx_t ctx;
  mech.mechanism = CKM_SHA256;
  mech.pParameter = NULL_PTR;
  mech.ulParameterLen = 0;
  /* ---- REAL digest via the routed engine: one-shot,
   * size-query, short-buffer recall, and multipart, on a real
   * session in both topologies (the shim forwards opened
   * handles). ---- */
  {
    static const CK_BYTE kWant1[20] = {
      0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
      0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
    };
    static const CK_BYTE kWant512[64] = {
      0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41,
      0x73, 0x49, 0xae, 0x20, 0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e,
      0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55,
      0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8,
      0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d,
      0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f,
      0xa5, 0x4c, 0xa4, 0x9f
    };
    CK_SESSION_HANDLE dsess = 0;
    CK_BYTE big[64];
    CK_ULONG bigLen;
    rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &dsess);
    if (rv == CKR_SLOT_ID_INVALID) {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &dsess);
      }
    }
    CHECKC(rv == CKR_OK && dsess != 0, "digest session opens");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "digest without init is NOT_INITIALIZED");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "DigestInit SHA256 ok");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OPERATION_ACTIVE, "second DigestInit is ACTIVE");
    outLen = 0;
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, NULL_PTR, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32, "size query reports 32");
    /* A successful size query does not terminate the op (PKCS#11 v3.1
     * C_Digest: a call "to determine the length of the buffer needed"
     * leaves the operation live): the follow-up one-shot completes. */
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "one-shot after query completes with FIPS bytes");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "re-init after one-shot");
    outLen = 8;
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && outLen == 32,
           "short buffer reports 32");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "recall completes with FIPS bytes");
    /* A query finalizes the one-shot: updates refuse, but the staged
     * output stays for the recall. */
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "re-init for query-update edge");
    outLen = 0;
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, NULL_PTR, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32, "edge query reports 32");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "abc", 3);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "update after query is NOT_INITIALIZED");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "recall after refused update keeps FIPS bytes");
    /* A second size query re-reports the length; the op stays live. */
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "re-init for double query");
    outLen = 0;
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, NULL_PTR, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32, "first query reports 32");
    outLen = 0;
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, NULL_PTR, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32, "second query reports 32");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "one-shot after double query completes");
    rv = f->C_DigestInit(dsess, NULL_PTR);
    CHECKC(rv == CKR_OK, "NULL mechanism with nothing active is OK");
    mech.mechanism = 0xDEADUL;
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_MECHANISM_INVALID, "bogus init is MECHANISM_INVALID");
    mech.mechanism = CKM_SHA_1;
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "SHA-1 init ok (multi-digest)");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 20 && memcmp(out, kWant1, 20) == 0,
           "SHA-1 one-shot FIPS bytes");
    mech.mechanism = CKM_SHA512;
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "SHA-512 init ok");
    bigLen = sizeof(big);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, big, &bigLen);
    CHECKC(rv == CKR_OK && bigLen == 64 && memcmp(big, kWant512, 64) == 0,
           "SHA-512 one-shot FIPS bytes");
    mech.mechanism = CKM_SHA256;
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "update without init is NOT_INITIALIZED");
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "final without init is NOT_INITIALIZED");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "multipart init ok");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OK, "multipart update one ok");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "bc", 2);
    CHECKC(rv == CKR_OK, "multipart update two ok");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OPERATION_ACTIVE, "one-shot over buffered is ACTIVE");
    /* The refused one-shot terminates the op (spec: every error
     * other than BUFFER_TOO_SMALL terminates); a re-init follows. */
    outLen = sizeof(out);
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "final after refused one-shot is NOT_INITIALIZED");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "re-init after termination ok");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "abc", 3);
    CHECKC(rv == CKR_OK, "update after re-init ok");
    outLen = sizeof(out);
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "multipart final FIPS bytes");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "a", 1);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "update after final is NOT_INITIALIZED");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "init for final-query");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "abc", 3);
    CHECKC(rv == CKR_OK, "update for final-query");
    outLen = 0;
    rv = f->C_DigestFinal(dsess, NULL_PTR, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32, "final query reports 32");
    outLen = sizeof(out);
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "final after query completes with FIPS bytes");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "init for short final");
    rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "abc", 3);
    CHECKC(rv == CKR_OK, "update for short final");
    outLen = 8;
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && outLen == 32,
           "short final reports 32");
    /* A second short call re-reports the required length. */
    outLen = 8;
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && outLen == 32,
           "second short final reports 32");
    outLen = sizeof(out);
    rv = f->C_DigestFinal(dsess, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32 && memcmp(out, kWant, 32) == 0,
           "final recall FIPS bytes");
    rv = f->C_DigestInit(dsess, &mech);
    CHECKC(rv == CKR_OK, "re-init after final");
    outLen = sizeof(out);
    rv = f->C_Digest(dsess, (CK_BYTE_PTR) "abc", 3, out, &outLen);
    CHECKC(rv == CKR_OK && outLen == 32, "terminating one-shot");
    {
      /* C_DigestKey feeds the secret value exactly like an update:
       * digest-of-key equals digest-of-extracted-value. */
      CK_OBJECT_HANDLE dkey = 0;
      CK_OBJECT_CLASS dcls = CKO_SECRET_KEY;
      CK_KEY_TYPE dkt = CKK_AES;
      CK_ULONG dlen = 16;
      CK_BBOOL bFalse = CK_FALSE, bTrue = CK_TRUE;
      CK_BYTE kval[32];
      CK_BYTE d1[64], d2[64];
      CK_ULONG d1Len, d2Len;
      CK_MECHANISM dkgm;
      CK_ATTRIBUTE dtmpl[] = {
        { CKA_CLASS, &dcls, sizeof(dcls) },
        { CKA_KEY_TYPE, &dkt, sizeof(dkt) },
        { CKA_VALUE_LEN, &dlen, sizeof(dlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE vtmpl[] = {
        { CKA_VALUE, kval, sizeof(kval) }
      };
      dkgm.mechanism = CKM_AES_KEY_GEN;
      dkgm.pParameter = NULL_PTR;
      dkgm.ulParameterLen = 0;
      rv = f->C_GenerateKey(dsess, &dkgm, dtmpl, 6, &dkey);
      CHECKC(rv == CKR_OK && dkey != 0, "digest-key AES keygen ok");
      rv = f->C_DigestInit(dsess, &mech);
      CHECKC(rv == CKR_OK, "init for digest-key");
      rv = f->C_DigestKey(dsess, dkey);
      CHECKC(rv == CKR_OK, "digest-key feeds");
      d1Len = sizeof(d1);
      rv = f->C_DigestFinal(dsess, d1, &d1Len);
      CHECKC(rv == CKR_OK && d1Len == 32, "digest-key final ok");
      /* The op stays multipart-capable: key bytes mix with updates. */
      rv = f->C_DigestInit(dsess, &mech);
      CHECKC(rv == CKR_OK, "init for mixed feed");
      rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "pre", 3);
      CHECKC(rv == CKR_OK, "mixed update ok");
      rv = f->C_DigestKey(dsess, dkey);
      CHECKC(rv == CKR_OK, "mixed digest-key ok");
      rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "post", 4);
      CHECKC(rv == CKR_OK, "mixed trailing update ok");
      d2Len = sizeof(d2);
      rv = f->C_DigestFinal(dsess, d2, &d2Len);
      CHECKC(rv == CKR_OK && d2Len == 32, "mixed final ok");
      rv = f->C_GetAttributeValue(dsess, dkey, vtmpl, 1);
      CHECKC(rv == CKR_OK && vtmpl[0].ulValueLen == 16,
             "key value extracts");
      rv = f->C_DigestInit(dsess, &mech);
      CHECKC(rv == CKR_OK, "init for value comparison");
      rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "pre", 3);
      CHECKC(rv == CKR_OK, "comparison update ok");
      rv = f->C_DigestUpdate(dsess, kval, 16);
      CHECKC(rv == CKR_OK, "comparison value update ok");
      rv = f->C_DigestUpdate(dsess, (CK_BYTE_PTR) "post", 4);
      CHECKC(rv == CKR_OK, "comparison trailing update ok");
      d1Len = sizeof(d1);
      rv = f->C_DigestFinal(dsess, d1, &d1Len);
      CHECKC(rv == CKR_OK && d1Len == 32 &&
                 memcmp(d1, d2, 32) == 0,
             "digest-key equals digest-of-value");
      rv = f->C_DigestKey(dsess, dkey);
      CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
             "digest-key without init is NOT_INITIALIZED");
      rv = f->C_DigestInit(dsess, &mech);
      CHECKC(rv == CKR_OK, "init for bad-handle leg");
      rv = f->C_DigestKey(dsess, 0xFFFFFFFFUL);
      /* PKCS#11 v3.1 section 5.1.6; C_DigestKey (5.12.4) lists
       * CKR_KEY_HANDLE_INVALID, not CKR_OBJECT_HANDLE_INVALID. */
      CHECKC(rv == CKR_KEY_HANDLE_INVALID,
             "digest-key bad handle is KEY_HANDLE_INVALID");
      rv = f->C_DigestInit(dsess, &mech);
      CHECKC(rv == CKR_OK, "re-init after bad handle ok (terminated)");
      rv = f->C_DestroyObject(dsess, dkey);
      CHECKC(rv == CKR_OK, "digest key destroys");
      d1Len = sizeof(d1);
      rv = f->C_DigestFinal(dsess, d1, &d1Len);
      CHECKC(rv == CKR_OK && d1Len == 32, "cleanup final ok");
    }
    {
      /* The engine recipe requires empty digest params
       * (checkMechParams): a stray param byte is
       * MECHANISM_PARAM_INVALID (PKCS#11 v3.1 section 5.1.6: invalid
       * parameters supplied to the mechanism). */
      CK_MECHANISM bad;
      CK_BYTE param = 0;
      bad.mechanism = CKM_SHA256;
      bad.pParameter = &param;
      bad.ulParameterLen = 1;
      rv = f->C_DigestInit(dsess, &bad);
      if (!isProxy) {
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "SHA-256 with stray param is MECHANISM_PARAM_INVALID");
      } else {
        /* Init params are forwarded to the backend, whose
         * MECHANISM_PARAM_INVALID surfaces unchanged. */
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
               "proxied stray param surfaces backend PARAM_INVALID");
      }
    }
    rv = f->C_CloseSession(dsess);
    CHECKC(rv == CKR_OK, "digest session closes");
  }

  /* ---- SAME bytes via the routed Haskell-engine trampolines ----
   * Direct topology only: the shim exports no vendor trampolines. */
  pOpen = (fn_crypto_open)dlsym(handle, "haskoki_crypto_open");
  pClose = (fn_crypto_close)dlsym(handle, "haskoki_crypto_close");
  pInit = (fn_crypto_digest_init)dlsym(handle, "haskoki_crypto_digest_init");
  pDigest = (fn_crypto_digest)dlsym(handle, "haskoki_crypto_digest");
  if (!pOpen || !pClose || !pInit || !pDigest) {
    if (!isProxy) {
      CHECKR(0, "routed trampolines resolve");
    } else {
      printf("routed: skip: shim has no vendor trampolines\n");
    }
  } else {
    ctx = pOpen();
    CHECKR(ctx != NULL, "routed ctx opens");
    if (ctx != NULL) {
      rv = pInit(ctx, 1, CKM_SHA256, NULL_PTR, 0);
      CHECKR(rv == CKR_OK, "routed digest init ok");
      routedLen = sizeof(routed);
      rv = pDigest(ctx, 1, (CK_BYTE_PTR) "abc", 3, routed, &routedLen);
      CHECKR(rv == CKR_OK && routedLen == 32 && memcmp(routed, kWant, 32) == 0,
             "routed digest yields FIPS bytes");
      routedRan = (rv == CKR_OK && routedLen == 32);
      pClose(ctx);
    }
  }
  if (!isProxy && routedRan) {
    CHECKR(memcmp(out, routed, 32) == 0,
           "C-surface and routed bytes agree");
  }
}
