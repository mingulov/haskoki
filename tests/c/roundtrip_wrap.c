/* roundtrip_wrap.c: wrap/unwrap (AES-CBC/PAD, KW/KWP, RSA, EC) legs (C3 split of consumer_roundtrip.c, verbatim;
 * driver calls roundtrip_wrap_legs() in the original position).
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
void roundtrip_wrap_legs(struct rt_fixture *fx) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  CK_RV rv;
  /* ---- wrap/unwrap/derive are real: AES-CBC wrap
   * round-trip plus an HKDF-subset derive; non-HKDF derive
   * stays honestly unsupported ---- */
    CK_SESSION_HANDLE wsess = 0;
    CK_OBJECT_CLASS ckcls = CKO_SECRET_KEY;
    CK_KEY_TYPE akt = CKK_AES;
    CK_KEY_TYPE gkt = CKK_GENERIC_SECRET;
    CK_ULONG vlen = 32;
    CK_ULONG tlen = 16;
    CK_ULONG hlen = 32;
    CK_BBOOL bFalse = CK_FALSE;
    CK_BBOOL bTrue = CK_TRUE;
    CK_OBJECT_HANDLE wrapKey = 0, targetKey = 0, sealedKey = 0;
    CK_OBJECT_HANDLE hkdfBase = 0;
    CK_OBJECT_HANDLE unwrapped = 0;
    CK_BYTE iv[16];
    CK_BYTE blob[64];
    CK_BYTE probe[64];
    CK_ULONG blobLen;
    CK_ULONG probeLen;
    CK_MECHANISM wm;
    CK_MECHANISM um;
    CK_MECHANISM dmpad;
    memset(iv, 0x1B, sizeof(iv));
    rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &wsess);
    if (rv == CKR_SLOT_ID_INVALID) {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &wsess);
      }
    }
    CHECKC(rv == CKR_OK && wsess != 0, "wrap session opens");
    {
      CK_ATTRIBUTE wtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_VALUE_LEN, &vlen, sizeof(vlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) },
        { CKA_UNWRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE ttmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_VALUE_LEN, &tlen, sizeof(tlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) },
        /* Absent usage flags default true at keygen; the
         * no-WRAP-mark refusal leg needs an explicit false. */
        { CKA_WRAP, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE stmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_VALUE_LEN, &tlen, sizeof(tlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_DERIVE, &bTrue, sizeof(bTrue) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM kgm;
      kgm.mechanism = CKM_AES_KEY_GEN;
      kgm.pParameter = NULL_PTR;
      kgm.ulParameterLen = 0;
      rv = f->C_GenerateKey(wsess, &kgm, wtmpl, 6, &wrapKey);
      CHECKC(rv == CKR_OK && wrapKey != 0, "wrapping key mints");
      rv = f->C_GenerateKey(wsess, &kgm, ttmpl, 8, &targetKey);
      CHECKC(rv == CKR_OK && targetKey != 0, "wrap target mints");
      rv = f->C_GenerateKey(wsess, &kgm, stmpl, 6, &sealedKey);
      CHECKC(rv == CKR_OK && sealedKey != 0, "derive base mints");
      /* HKDF takes a hash-long generic-secret base (spec 6.62);
       * the sealed AES key keeps the wrap legs, a 32-byte generic
       * base feeds the SHA-256 HKDF legs. */
      {
        CK_KEY_TYPE gskt = CKK_GENERIC_SECRET;
        CK_MECHANISM gsgen;
        CK_ATTRIBUTE gtmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gskt, sizeof(gskt) },
          { CKA_VALUE_LEN, &hlen, sizeof(hlen) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_DERIVE, &bTrue, sizeof(bTrue) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        gsgen.mechanism = CKM_GENERIC_SECRET_KEY_GEN;
        gsgen.pParameter = NULL_PTR;
        gsgen.ulParameterLen = 0;
        rv = f->C_GenerateKey(wsess, &gsgen, gtmpl, 6, &hkdfBase);
        CHECKC(rv == CKR_OK && hkdfBase != 0, "HKDF base mints");
      }
    }
    wm.mechanism = CKM_AES_CBC;
    wm.pParameter = iv;
    wm.ulParameterLen = sizeof(iv);
    um.mechanism = CKM_AES_CBC;
    um.pParameter = iv;
    um.ulParameterLen = sizeof(iv);
    /* Wrap dialogue: query, short, full. */
    rv = f->C_WrapKey(wsess, NULL_PTR, wrapKey, targetKey, blob, &blobLen);
    CHECKC(rv == CKR_ARGUMENTS_BAD, "WrapKey NULL mech refused");
    dmpad.mechanism = CKM_AES_CTR;
    dmpad.pParameter = iv;
    dmpad.ulParameterLen = sizeof(iv);
    blobLen = sizeof(blob);
    rv = f->C_WrapKey(wsess, &dmpad, wrapKey, targetKey, blob, &blobLen);
    CHECKC(rv == CKR_MECHANISM_INVALID, "WrapKey CTR mech refused");
    blobLen = 0;
    rv = f->C_WrapKey(wsess, &wm, wrapKey, targetKey, NULL_PTR, &blobLen);
    CHECKC(rv == CKR_OK && blobLen == 16, "wrap size query reports 16");
    blobLen = 8;
    rv = f->C_WrapKey(wsess, &wm, wrapKey, targetKey, blob, &blobLen);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && blobLen == 16,
           "short wrap buffer reports 16");
    blobLen = sizeof(blob);
    rv = f->C_WrapKey(wsess, &wm, wrapKey, targetKey, blob, &blobLen);
    CHECKC(rv == CKR_OK && blobLen == 16, "wrap yields 16 bytes");
    probeLen = sizeof(probe);
    rv = f->C_WrapKey(wsess, &wm, targetKey, sealedKey, probe, &probeLen);
    CHECKC(rv == CKR_KEY_FUNCTION_NOT_PERMITTED,
           "wrap without WRAP mark refused");
    /* Wrap/unwrap with a non-AES key is a key-type refusal. */
    {
      static const CK_BYTE wp256oid[] = {
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
      };
      CK_OBJECT_CLASS wpubcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS wprvcls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE wekt = CKK_EC;
      CK_ATTRIBUTE wpubT[] = {
        { CKA_CLASS, &wpubcls, sizeof(wpubcls) },
        { CKA_KEY_TYPE, &wekt, sizeof(wekt) },
        { CKA_EC_PARAMS, (CK_VOID_PTR) wp256oid, sizeof(wp256oid) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE wprivT[] = {
        { CKA_CLASS, &wprvcls, sizeof(wprvcls) },
        { CKA_KEY_TYPE, &wekt, sizeof(wekt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) },
        { CKA_UNWRAP, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM wkgm;
      CK_OBJECT_HANDLE wecPub = 0, wecPriv = 0;
      wkgm.mechanism = CKM_EC_KEY_PAIR_GEN;
      wkgm.pParameter = NULL_PTR;
      wkgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(wsess, &wkgm, wpubT, 5, wprivT, 6,
                                &wecPub, &wecPriv);
      CHECKC(rv == CKR_OK && wecPub != 0 && wecPriv != 0,
             "wrap EC pair mints");
      probeLen = sizeof(probe);
      rv = f->C_WrapKey(wsess, &wm, wecPriv, targetKey, probe, &probeLen);
      CHECKC(rv == CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
             "wrap with EC key refused");
      {
        CK_OBJECT_HANDLE badw = 0;
        CK_ATTRIBUTE dwtmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &akt, sizeof(akt) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) }
        };
        rv = f->C_UnwrapKey(wsess, &um, wecPriv, blob, blobLen,
                            dwtmpl, 3, &badw);
        CHECKC(rv == CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
               "unwrap with EC key refused");
        CHECKC(badw == 0, "refused unwrap writes no handle");
      }
      /* Generic-secret import (the oracle's negotiated wrong-key
       * setup) refuses the same way. */
      {
        CK_BYTE gmat[32];
        CK_OBJECT_HANDLE genKey = 0;
        CK_ATTRIBUTE gtmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_WRAP, &bTrue, sizeof(bTrue) },
          { CKA_UNWRAP, &bTrue, sizeof(bTrue) },
          { CKA_VALUE, gmat, sizeof(gmat) }
        };
        memset(gmat, 0x42, sizeof(gmat));
        rv = f->C_CreateObject(wsess, gtmpl, 6, &genKey);
        CHECKC(rv == CKR_OK && genKey != 0, "generic key imports");
        probeLen = sizeof(probe);
        rv = f->C_WrapKey(wsess, &wm, genKey, targetKey, probe, &probeLen);
        CHECKC(rv == CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
               "wrap with generic key refused");
      }
    }
    /* Unwrap into a working key. */
    {
      CK_ATTRIBUTE dtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM noiv;
      noiv.mechanism = CKM_AES_CBC;
      noiv.pParameter = NULL_PTR;
      noiv.ulParameterLen = 0;
      rv = f->C_UnwrapKey(wsess, &noiv, wrapKey, blob, blobLen,
                          dtmpl, 6, &unwrapped);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "UnwrapKey empty IV refused");
      rv = f->C_UnwrapKey(wsess, &um, wrapKey, blob, blobLen,
                          dtmpl, 6, &unwrapped);
      CHECKC(rv == CKR_OK && unwrapped != 0 && unwrapped != targetKey,
             "unwrap mints a distinct key");
      {
        CK_MECHANISM cem;
        CK_BYTE ct[32];
        CK_BYTE pt[32];
        CK_ULONG ctl = sizeof(ct);
        CK_ULONG ptl = sizeof(pt);
        cem.mechanism = CKM_AES_CBC_PAD;
        cem.pParameter = iv;
        cem.ulParameterLen = sizeof(iv);
        rv = f->C_EncryptInit(wsess, &cem, unwrapped);
        CHECKC(rv == CKR_OK, "unwrapped key encrypts");
        rv = f->C_Encrypt(wsess, (CK_BYTE_PTR) "wrap-proved", 11, ct, &ctl);
        CHECKC(rv == CKR_OK && ctl == 16, "unwrapped encrypt yields 16");
        rv = f->C_DecryptInit(wsess, &cem, targetKey);
        CHECKC(rv == CKR_OK, "target key decrypts");
        rv = f->C_Decrypt(wsess, ct, ctl, pt, &ptl);
        CHECKC(rv == CKR_OK && ptl == 11 &&
                   memcmp(pt, "wrap-proved", 11) == 0,
               "target decrypts unwrapped-key ciphertext");
      }
      /* Zero padding carries no check: only the framing can refuse. */
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_UnwrapKey(wsess, &um, wrapKey, blob, blobLen - 1,
                            dtmpl, 6, &bad);
        CHECKC(rv == CKR_WRAPPED_KEY_LEN_RANGE, "ragged blob refused");
        CHECKC(bad == 0, "refused unwrap writes no handle");
      }
      /* The PKCS#7 form: 16 bytes wrap to 32, one data block then a
       * block of 16 x 0x10. XOR-ing 0x10 into the last byte of the
       * previous block turns the last pad byte into 0x00. */
      {
        CK_MECHANISM pm;
        CK_BYTE pblob[64];
        CK_ULONG plen = sizeof(pblob);
        CK_OBJECT_HANDLE got = 0, bad = 0;
        pm.mechanism = CKM_AES_CBC_PAD;
        pm.pParameter = iv;
        pm.ulParameterLen = sizeof(iv);
        rv = f->C_WrapKey(wsess, &pm, wrapKey, targetKey, pblob, &plen);
        CHECKC(rv == CKR_OK && plen == 32, "CBC_PAD wrap yields 32 bytes");
        rv = f->C_UnwrapKey(wsess, &pm, wrapKey, pblob, plen,
                            dtmpl, 6, &got);
        CHECKC(rv == CKR_OK && got != 0, "CBC_PAD unwrap mints a key");
        pblob[plen - 17] ^= 0x10;
        rv = f->C_UnwrapKey(wsess, &pm, wrapKey, pblob, plen,
                            dtmpl, 6, &bad);
        CHECKC(rv == CKR_WRAPPED_KEY_INVALID, "tampered blob refused");
        CHECKC(bad == 0, "tampered unwrap writes no handle");
      }
    }
    /* AES-KW wrap/unwrap: the 16-byte target wraps to 24 (+8 IV);
     * KWP agrees on block-aligned input and unwraps the same way. */
    {
      CK_ATTRIBUTE kwdtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM kwm;
      CK_MECHANISM kwum;
      CK_OBJECT_HANDLE kwUnwrapped = 0;
      CK_BYTE kwblob[64];
      CK_ULONG kwblobLen;
      kwm.mechanism = CKM_AES_KEY_WRAP;
      kwm.pParameter = NULL_PTR;
      kwm.ulParameterLen = 0;
      kwum = kwm;
      kwblobLen = 0;
      rv = f->C_WrapKey(wsess, &kwm, wrapKey, targetKey, NULL_PTR, &kwblobLen);
      CHECKC(rv == CKR_OK && kwblobLen == 24, "kw size query reports 24");
      kwblobLen = 16;
      rv = f->C_WrapKey(wsess, &kwm, wrapKey, targetKey, kwblob, &kwblobLen);
      CHECKC(rv == CKR_BUFFER_TOO_SMALL && kwblobLen == 24,
             "short kw buffer reports 24");
      kwblobLen = sizeof(kwblob);
      rv = f->C_WrapKey(wsess, &kwm, wrapKey, targetKey, kwblob, &kwblobLen);
      CHECKC(rv == CKR_OK && kwblobLen == 24, "kw wrap yields 24 bytes");
      rv = f->C_UnwrapKey(wsess, &kwum, wrapKey, kwblob, kwblobLen,
                          kwdtmpl, 6, &kwUnwrapped);
      CHECKC(rv == CKR_OK && kwUnwrapped != 0 && kwUnwrapped != targetKey,
             "kw unwrap mints a distinct key");
      kwblob[kwblobLen - 1] ^= 0xFF;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_UnwrapKey(wsess, &kwum, wrapKey, kwblob, kwblobLen,
                            kwdtmpl, 6, &bad);
        CHECKC(rv == CKR_WRAPPED_KEY_INVALID, "tampered kw blob refused");
        CHECKC(bad == 0, "refused kw unwrap writes no handle");
      }
      kwblob[kwblobLen - 1] ^= 0xFF;
    }
    /* AES-KWP object path: same 24-byte framing on aligned input. */
    {
      CK_ATTRIBUTE kwpdtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM kwpm;
      CK_OBJECT_HANDLE kwpUnwrapped = 0;
      CK_BYTE kwpblob[64];
      CK_ULONG kwpblobLen = sizeof(kwpblob);
      kwpm.mechanism = CKM_AES_KEY_WRAP_KWP;
      kwpm.pParameter = NULL_PTR;
      kwpm.ulParameterLen = 0;
      rv = f->C_WrapKey(wsess, &kwpm, wrapKey, targetKey, kwpblob, &kwpblobLen);
      CHECKC(rv == CKR_OK && kwpblobLen == 24, "kwp wrap yields 24 bytes");
      rv = f->C_UnwrapKey(wsess, &kwpm, wrapKey, kwpblob, kwpblobLen,
                          kwpdtmpl, 6, &kwpUnwrapped);
      CHECKC(rv == CKR_OK && kwpUnwrapped != 0 && kwpUnwrapped != targetKey,
             "kwp unwrap mints a distinct key");
    }
    /* The unwrapped length must suit the key type and the template. */
    {
      CK_KEY_TYPE gkt = CKK_GENERIC_SECRET;
      CK_ULONG len20 = 20, len24 = 24;
      CK_BYTE v20[20] = { 7 };
      CK_ATTRIBUTE src[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_VALUE, v20, sizeof(v20) }
      };
      CK_ATTRIBUTE dst[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_VALUE_LEN, &len24, sizeof(len24) }
      };
      CK_MECHANISM lm = { CKM_AES_KEY_WRAP_KWP, NULL_PTR, 0 };
      CK_OBJECT_HANDLE h20 = 0, out = 0;
      CK_BYTE lblob[64];
      CK_ULONG lblobLen = sizeof(lblob);
      rv = f->C_CreateObject(wsess, src, 5, &h20);
      CHECKC(rv == CKR_OK && h20 != 0, "20-byte secret imports");
      rv = f->C_WrapKey(wsess, &lm, wrapKey, h20, lblob, &lblobLen);
      CHECKC(rv == CKR_OK, "20-byte secret wraps");
      rv = f->C_UnwrapKey(wsess, &lm, wrapKey, lblob, lblobLen, dst, 4, &out);
      CHECKC(rv == CKR_WRAPPED_KEY_LEN_RANGE && out == 0,
             "CKA_VALUE_LEN 24 for 20 bytes refused");
      dst[1].pValue = &akt;
      rv = f->C_UnwrapKey(wsess, &lm, wrapKey, lblob, lblobLen, dst, 3, &out);
      CHECKC(rv == CKR_WRAPPED_KEY_LEN_RANGE && out == 0,
             "20 bytes as an AES key refused");
      dst[1].pValue = &gkt;
      dst[3].pValue = &len20;
      rv = f->C_UnwrapKey(wsess, &lm, wrapKey, lblob, lblobLen, dst, 4, &out);
      CHECKC(rv == CKR_OK && out != 0, "matching CKA_VALUE_LEN unwraps");
    }
    /* CKM_AES_KEY_WRAP takes keys of any length: a 20-byte secret is
     * padded with zeros and cut again, and so is the encoding of an EC
     * private key. */
    {
      CK_KEY_TYPE gkt = CKK_GENERIC_SECRET, eckt = CKK_EC;
      CK_OBJECT_CLASS prvc = CKO_PRIVATE_KEY;
      CK_ULONG len20 = 20;
      CK_BYTE v20[20] = { 7, 8, 9 };
      CK_BYTE back[20];
      CK_BYTE curve[] = { 0x06, 0x08, 0x2a, 0x86, 0x48,
                          0xce, 0x3d, 0x03, 0x01, 0x07 };
      CK_ATTRIBUTE src[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_VALUE, v20, sizeof(v20) }
      };
      CK_ATTRIBUTE dst[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_VALUE_LEN, &len20, sizeof(len20) }
      };
      CK_ATTRIBUTE want = { CKA_VALUE, back, sizeof(back) };
      CK_ATTRIBUTE epub[] = {
        { CKA_EC_PARAMS, curve, sizeof(curve) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE eprv[] = {
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE edst[] = {
        { CKA_CLASS, &prvc, sizeof(prvc) },
        { CKA_KEY_TYPE, &eckt, sizeof(eckt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_MECHANISM am = { CKM_AES_KEY_WRAP, NULL_PTR, 0 };
      CK_MECHANISM eg = { CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0 };
      CK_OBJECT_HANDLE h20 = 0, out = 0, pubh = 0, prvh = 0, prvo = 0;
      CK_BYTE ablob[256];
      CK_ULONG ablobLen = 0;
      rv = f->C_CreateObject(wsess, src, 5, &h20);
      CHECKC(rv == CKR_OK && h20 != 0, "kw: 20-byte secret imports");
      rv = f->C_WrapKey(wsess, &am, wrapKey, h20, NULL_PTR, &ablobLen);
      CHECKC(rv == CKR_OK && ablobLen == 32, "kw: 20 bytes wrap to 32");
      rv = f->C_WrapKey(wsess, &am, wrapKey, h20, ablob, &ablobLen);
      CHECKC(rv == CKR_OK && ablobLen == 32, "kw: 20-byte secret wraps");
      rv = f->C_UnwrapKey(wsess, &am, wrapKey, ablob, ablobLen, dst, 5, &out);
      CHECKC(rv == CKR_OK && out != 0, "kw: 20-byte secret unwraps");
      rv = f->C_GetAttributeValue(wsess, out, &want, 1);
      CHECKC(rv == CKR_OK && want.ulValueLen == 20 &&
                 memcmp(back, v20, 20) == 0,
             "kw: the unwrapped secret is the wrapped one");
      rv = f->C_GenerateKeyPair(wsess, &eg, epub, 2, eprv, 2, &pubh, &prvh);
      CHECKC(rv == CKR_OK && prvh != 0, "kw: EC pair mints");
      {
        CK_BBOOL wwt = CK_TRUE;
        CK_ATTRIBUTE q = { CKA_WRAP_WITH_TRUSTED, &wwt, sizeof(wwt) };
        rv = f->C_GetAttributeValue(wsess, prvh, &q, 1);
        CHECKC(rv == CKR_OK && wwt == CK_FALSE,
               "a private key answers CKA_WRAP_WITH_TRUSTED");
      }
      ablobLen = sizeof(ablob);
      rv = f->C_WrapKey(wsess, &am, wrapKey, prvh, ablob, &ablobLen);
      CHECKC(rv == CKR_OK && ablobLen % 8 == 0, "kw: EC private key wraps");
      rv = f->C_UnwrapKey(wsess, &am, wrapKey, ablob, ablobLen, edst, 3,
                          &prvo);
      CHECKC(rv == CKR_OK && prvo != 0, "kw: EC private key unwraps");
    }
    /* AES-KW-PKCS7 object path: the 16-byte target pads to 24 and
     * wraps to 32 (+8 IV) under a caller IV; unwrap under the same
     * IV mints a distinct key, under the default AIV fails closed.
     * The raw path round-trips 20 bytes to 32 and back. */
    {
      CK_ATTRIBUTE kw7dtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM kw7m;
      CK_MECHANISM kw7um;
      CK_MECHANISM kw7noiv;
      CK_BYTE kw7iv[8] = { 0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33 };
      CK_BYTE kw7iv4[4] = { 0x01, 0x02, 0x03, 0x04 };
      CK_OBJECT_HANDLE kw7Unwrapped = 0;
      CK_OBJECT_HANDLE kw7bad = 0;
      CK_BYTE kw7blob[64];
      CK_ULONG kw7blobLen = 0;
      kw7m.mechanism = CKM_AES_KEY_WRAP_PKCS7;
      kw7m.pParameter = kw7iv;
      kw7m.ulParameterLen = sizeof(kw7iv);
      kw7um = kw7m;
      rv = f->C_WrapKey(wsess, &kw7m, wrapKey, targetKey, NULL_PTR, &kw7blobLen);
      CHECKC(rv == CKR_OK && kw7blobLen == 32, "kw-pkcs7 size query reports 32");
      kw7m.pParameter = kw7iv4;
      kw7m.ulParameterLen = sizeof(kw7iv4);
      kw7blobLen = sizeof(kw7blob);
      rv = f->C_WrapKey(wsess, &kw7m, wrapKey, targetKey, kw7blob, &kw7blobLen);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "kw-pkcs7 ragged iv refused");
      kw7m.pParameter = kw7iv;
      kw7m.ulParameterLen = sizeof(kw7iv);
      kw7blobLen = sizeof(kw7blob);
      rv = f->C_WrapKey(wsess, &kw7m, wrapKey, targetKey, kw7blob, &kw7blobLen);
      CHECKC(rv == CKR_OK && kw7blobLen == 32, "kw-pkcs7 wrap yields 32 bytes");
      rv = f->C_UnwrapKey(wsess, &kw7um, wrapKey, kw7blob, kw7blobLen,
                          kw7dtmpl, 6, &kw7Unwrapped);
      CHECKC(rv == CKR_OK && kw7Unwrapped != 0 && kw7Unwrapped != targetKey,
             "kw-pkcs7 unwrap mints a distinct key");
      kw7noiv.mechanism = CKM_AES_KEY_WRAP_PKCS7;
      kw7noiv.pParameter = NULL_PTR;
      kw7noiv.ulParameterLen = 0;
      rv = f->C_UnwrapKey(wsess, &kw7noiv, wrapKey, kw7blob, kw7blobLen,
                          kw7dtmpl, 6, &kw7bad);
      CHECKC(rv == CKR_WRAPPED_KEY_INVALID, "kw-pkcs7 wrong iv fails closed");
      CHECKC(kw7bad == 0, "wrong-iv unwrap writes no handle");
      {
        CK_MECHANISM cem;
        CK_BYTE rawpt[20];
        CK_BYTE rawct[64];
        CK_BYTE rawback[64];
        CK_ULONG rawctl = sizeof(rawct);
        CK_ULONG rawbackl = sizeof(rawback);
        unsigned ui;
        for (ui = 0; ui < sizeof(rawpt); ui++) rawpt[ui] = (CK_BYTE)(0x40 + ui);
        cem.mechanism = CKM_AES_KEY_WRAP_PKCS7;
        cem.pParameter = NULL_PTR;
        cem.ulParameterLen = 0;
        rv = f->C_EncryptInit(wsess, &cem, targetKey);
        CHECKC(rv == CKR_OK, "kw-pkcs7 raw encrypt inits");
        rv = f->C_Encrypt(wsess, rawpt, sizeof(rawpt), rawct, &rawctl);
        CHECKC(rv == CKR_OK && rawctl == 32, "kw-pkcs7 raw encrypt yields 32");
        rv = f->C_DecryptInit(wsess, &cem, targetKey);
        CHECKC(rv == CKR_OK, "kw-pkcs7 raw decrypt inits");
        rv = f->C_Decrypt(wsess, rawct, rawctl, rawback, &rawbackl);
        CHECKC(rv == CKR_OK && rawbackl == 20 &&
                   memcmp(rawback, rawpt, 20) == 0,
               "kw-pkcs7 raw decrypt inverts");
      }
    }
    /* ECDH wrap compositions: the private EC key agrees against
     * an ephemeral transport pair, first ulAESKeyBits bits seal
     * the target under KWP. Plain P-256 blobs are 65+24, cofactor
     * 67+24 (OCTET framing), X25519 56 (32+24). Strength mismatch
     * fails closed; the X row refuses EC keys. The params ride the
     * true header struct (aes-bits-first field order). */
    {
      static const CK_BYTE cp256oid[] = {
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
      };
      CK_OBJECT_CLASS cpubcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS cprvcls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE cekt = CKK_EC;
      CK_ATTRIBUTE cpubT[] = {
        { CKA_CLASS, &cpubcls, sizeof(cpubcls) },
        { CKA_KEY_TYPE, &cekt, sizeof(cekt) },
        { CKA_EC_PARAMS, (CK_VOID_PTR) cp256oid, sizeof(cp256oid) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE cprivT[] = {
        { CKA_CLASS, &cprvcls, sizeof(cprvcls) },
        { CKA_KEY_TYPE, &cekt, sizeof(cekt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) },
        { CKA_UNWRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE cdtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_MECHANISM ckgm, cwm, cum, ccm, cxc;
      CK_ECDH_AES_KEY_WRAP_PARAMS cwp128, cwp256;
      CK_OBJECT_HANDLE cecPub = 0, cecPriv = 0, cUnwrapped = 0, cBad = 0;
      CK_BYTE cblob[256];
      CK_ULONG cblobLen = 0;
      ckgm.mechanism = CKM_EC_KEY_PAIR_GEN;
      ckgm.pParameter = NULL_PTR;
      ckgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(wsess, &ckgm, cpubT, 5, cprivT, 5,
                                &cecPub, &cecPriv);
      CHECKC(rv == CKR_OK && cecPub != 0 && cecPriv != 0,
             "comp EC pair mints");
      cwp128.ulAESKeyBits = 128;
      cwp128.kdf = CKD_NULL;
      cwp128.ulSharedDataLen = 0;
      cwp128.pSharedData = NULL_PTR;
      cwp256 = cwp128;
      cwp256.ulAESKeyBits = 256;
      cwm.mechanism = CKM_ECDH_AES_KEY_WRAP;
      cwm.pParameter = &cwp128;
      cwm.ulParameterLen = sizeof(cwp128);
      rv = f->C_WrapKey(wsess, &cwm, cecPub, targetKey, NULL_PTR, &cblobLen);
      CHECKC(rv == CKR_OK && cblobLen == 89, "comp plain size query reports 89");
      cblobLen = sizeof(cblob);
      rv = f->C_WrapKey(wsess, &cwm, cecPub, targetKey, cblob, &cblobLen);
      CHECKC(rv == CKR_OK && cblobLen == 89, "comp plain wrap yields 89");
      { CK_ULONG savedLen = cblobLen;
        cblobLen = sizeof(cblob);
        rv = f->C_WrapKey(wsess, &cwm, cecPriv, targetKey, cblob, &cblobLen);
        CHECKC(rv == CKR_WRAPPING_KEY_TYPE_INCONSISTENT, "comp private-half wrap refused");
        cblobLen = savedLen;
      }
      cum = cwm;
      rv = f->C_UnwrapKey(wsess, &cum, cecPriv, cblob, cblobLen,
                          cdtmpl, 3, &cUnwrapped);
      CHECKC(rv == CKR_OK && cUnwrapped != 0 && cUnwrapped != targetKey,
             "comp plain unwrap mints a distinct key");
      cum.pParameter = &cwp256;
      rv = f->C_UnwrapKey(wsess, &cum, cecPriv, cblob, cblobLen,
                          cdtmpl, 3, &cBad);
      CHECKC(rv == CKR_WRAPPED_KEY_INVALID, "comp cross-strength fails closed");
      CHECKC(cBad == 0, "cross-strength unwrap writes no handle");
      ccm.mechanism = CKM_ECDH_COF_AES_KEY_WRAP;
      ccm.pParameter = &cwp128;
      ccm.ulParameterLen = sizeof(cwp128);
      cblobLen = sizeof(cblob);
      rv = f->C_WrapKey(wsess, &ccm, cecPub, targetKey, cblob, &cblobLen);
      CHECKC(rv == CKR_OK && cblobLen == 91, "comp cof wrap yields 91");
      cUnwrapped = 0;
      rv = f->C_UnwrapKey(wsess, &ccm, cecPriv, cblob, cblobLen,
                          cdtmpl, 3, &cUnwrapped);
      CHECKC(rv == CKR_OK && cUnwrapped != 0, "comp cof unwrap mints");
      cxc.mechanism = CKM_ECDH_X_AES_KEY_WRAP;
      cxc.pParameter = &cwp128;
      cxc.ulParameterLen = sizeof(cwp128);
      cblobLen = sizeof(cblob);
      rv = f->C_WrapKey(wsess, &cxc, cecPub, targetKey, cblob, &cblobLen);
      CHECKC(rv == CKR_WRAPPING_KEY_TYPE_INCONSISTENT, "comp X over EC refused");
    }
    {
      CK_OBJECT_CLASS xpubcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS xprvcls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE xkt = CKK_EC_MONTGOMERY;
      CK_BYTE xcurve[] = { 'X', '2', '5', '5', '1', '9' };
      CK_ATTRIBUTE xpubT[] = {
        { CKA_CLASS, &xpubcls, sizeof(xpubcls) },
        { CKA_KEY_TYPE, &xkt, sizeof(xkt) },
        { CKA_EC_PARAMS, xcurve, sizeof(xcurve) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE xprivT[] = {
        { CKA_CLASS, &xprvcls, sizeof(xprvcls) },
        { CKA_KEY_TYPE, &xkt, sizeof(xkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) },
        { CKA_UNWRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE xdtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_MECHANISM xkgm, xwm;
      CK_ECDH_AES_KEY_WRAP_PARAMS xwp;
      CK_OBJECT_HANDLE xPub = 0, xPriv = 0, xUnwrapped = 0;
      CK_BYTE xblob[256];
      CK_ULONG xblobLen = sizeof(xblob);
      xkgm.mechanism = CKM_EC_MONTGOMERY_KEY_PAIR_GEN;
      xkgm.pParameter = NULL_PTR;
      xkgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(wsess, &xkgm, xpubT, 5, xprivT, 5,
                                &xPub, &xPriv);
      CHECKC(rv == CKR_OK && xPub != 0 && xPriv != 0,
             "comp Montgomery pair mints");
      xwp.ulAESKeyBits = 128;
      xwp.kdf = CKD_NULL;
      xwp.ulSharedDataLen = 0;
      xwp.pSharedData = NULL_PTR;
      xwm.mechanism = CKM_ECDH_X_AES_KEY_WRAP;
      xwm.pParameter = &xwp;
      xwm.ulParameterLen = sizeof(xwp);
      rv = f->C_WrapKey(wsess, &xwm, xPub, targetKey, xblob, &xblobLen);
      CHECKC(rv == CKR_OK && xblobLen == 56, "comp X wrap yields 56");
      rv = f->C_UnwrapKey(wsess, &xwm, xPriv, xblob, xblobLen,
                          xdtmpl, 3, &xUnwrapped);
      CHECKC(rv == CKR_OK && xUnwrapped != 0 && xUnwrapped != targetKey,
             "comp X unwrap mints a distinct key");
    }
    /* RSA composition: a random temp KEK at ulAESKeyBits,
     * OAEP-sealed under the recipient PUBLIC key, KWP-seals the
     * target. RSA-2048/SHA-256 blobs are 256+24. Wrap takes the
     * public half, unwrap the private; the OAEP frame rides a
     * nested struct (empty label here). Strength mismatch fails
     * closed; the private half refuses as a wrapping key. */
    {
      CK_OBJECT_CLASS rpubcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS rprvcls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE rkt = CKK_RSA;
      CK_ULONG rbits = 2048;
      CK_ATTRIBUTE rpubT[] = {
        { CKA_CLASS, &rpubcls, sizeof(rpubcls) },
        { CKA_KEY_TYPE, &rkt, sizeof(rkt) },
        { CKA_MODULUS_BITS, &rbits, sizeof(rbits) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE rprivT[] = {
        { CKA_CLASS, &rprvcls, sizeof(rprvcls) },
        { CKA_KEY_TYPE, &rkt, sizeof(rkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_WRAP, &bTrue, sizeof(bTrue) },
        { CKA_UNWRAP, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE rdtmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_MECHANISM rkgm, rwm, rum;
      CK_RSA_PKCS_OAEP_PARAMS roaep;
      CK_RSA_AES_KEY_WRAP_PARAMS rwp;
      CK_OBJECT_HANDLE rPub = 0, rPriv = 0, rUnwrapped = 0;
      CK_BYTE rblob[512];
      CK_ULONG rblobLen = 0;
      rkgm.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;
      rkgm.pParameter = NULL_PTR;
      rkgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(wsess, &rkgm, rpubT, 5, rprivT, 5,
                                &rPub, &rPriv);
      CHECKC(rv == CKR_OK && rPub != 0 && rPriv != 0,
             "comp RSA pair mints");
      roaep.hashAlg = CKM_SHA256;
      roaep.mgf = CKG_MGF1_SHA256;
      roaep.source = CKZ_DATA_SPECIFIED;
      roaep.pSourceData = NULL_PTR;
      roaep.ulSourceDataLen = 0;
      rwp.ulAESKeyBits = 256;
      rwp.pOAEPParams = &roaep;
      rwm.mechanism = CKM_RSA_AES_KEY_WRAP;
      rwm.pParameter = &rwp;
      rwm.ulParameterLen = sizeof(rwp);
      rv = f->C_WrapKey(wsess, &rwm, rPub, targetKey, NULL_PTR, &rblobLen);
      CHECKC(rv == CKR_OK && rblobLen == 280, "comp RSA size query reports 280");
      rblobLen = sizeof(rblob);
      rv = f->C_WrapKey(wsess, &rwm, rPub, targetKey, rblob, &rblobLen);
      CHECKC(rv == CKR_OK && rblobLen == 280, "comp RSA wrap yields 280");
      { CK_ULONG savedLen = rblobLen;
        rblobLen = sizeof(rblob);
        rv = f->C_WrapKey(wsess, &rwm, rPriv, targetKey, rblob, &rblobLen);
        CHECKC(rv == CKR_WRAPPING_KEY_TYPE_INCONSISTENT, "comp RSA private-half wrap refused");
        rblobLen = savedLen;
      }
      rum = rwm;
      rv = f->C_UnwrapKey(wsess, &rum, rPriv, rblob, rblobLen,
                          rdtmpl, 3, &rUnwrapped);
      CHECKC(rv == CKR_OK && rUnwrapped != 0 && rUnwrapped != targetKey,
             "comp RSA unwrap mints a distinct key");
      rwp.ulAESKeyBits = 128;
      rv = f->C_UnwrapKey(wsess, &rum, rPriv, rblob, rblobLen,
                          rdtmpl, 3, &rUnwrapped);
      CHECKC(rv == CKR_GENERAL_ERROR, "comp RSA cross-strength fails closed");
    }
    fx->wsess = wsess;
    fx->sealedKey = sealedKey;
    fx->hkdfBase = hkdfBase;
}
