/* roundtrip_derive.c: derive (pub-from-priv, HKDF, PBKDF2, ECDH) legs (C3 split of consumer_roundtrip.c, verbatim;
 * driver calls roundtrip_derive_legs() in the original position).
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
void roundtrip_derive_legs(struct rt_fixture *fx) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  int isProxy = fx->isProxy;
  CK_RV rv;
  CK_SESSION_HANDLE wsess = fx->wsess;
  CK_OBJECT_HANDLE sealedKey = fx->sealedKey;
  CK_OBJECT_HANDLE hkdfBase = fx->hkdfBase;
    CK_OBJECT_CLASS ckcls = CKO_SECRET_KEY;
    CK_KEY_TYPE gkt = CKK_GENERIC_SECRET;
    CK_ULONG dlen = 32;
    CK_ULONG hlen = 32;
    CK_BBOOL bFalse = CK_FALSE;
    CK_BBOOL bTrue = CK_TRUE;
    CK_MECHANISM dhkdf;
    CK_MECHANISM decdh;
    CK_HKDF_PARAMS hkdf;
    CK_BYTE infoA[] = { 'c', 't', 'x', 'A' };
    CK_BYTE infoB[] = { 'c', 't', 'x', 'B' };
    CK_OBJECT_HANDLE derived = 0, derived2 = 0;
    /* Pub-from-priv: C_DeriveKey with no parameters derives a
     * public key from a private base, ignoring CKA_DERIVE (the
     * only row allowed to). RSA-2048 and P-256 halves re-export
     * byte-identical components; usage halves reflect across
     * the map; params, public bases, and class mismatches
     * refuse. */
    {
      CK_OBJECT_CLASS ppubcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS pprvcls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE pkt = CKK_RSA;
      CK_ULONG pbits = 2048;
      CK_ATTRIBUTE ppubT[] = {
        { CKA_CLASS, &ppubcls, sizeof(ppubcls) },
        { CKA_KEY_TYPE, &pkt, sizeof(pkt) },
        { CKA_MODULUS_BITS, &pbits, sizeof(pbits) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE pprivT[] = {
        { CKA_CLASS, &pprvcls, sizeof(pprvcls) },
        { CKA_KEY_TYPE, &pkt, sizeof(pkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DERIVE, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE pdtmpl[] = {
        { CKA_CLASS, &ppubcls, sizeof(ppubcls) },
        { CKA_KEY_TYPE, &pkt, sizeof(pkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_MECHANISM pkgm, pdm;
      CK_OBJECT_HANDLE pPub = 0, pPriv = 0, pDerived = 0;
      CK_BYTE pmod0[256], pmod1[256], pexp[8];
      CK_BBOOL penc = CK_FALSE;
      CK_ATTRIBUTE pget[1];
      pkgm.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;
      pkgm.pParameter = NULL_PTR;
      pkgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(wsess, &pkgm, ppubT, 4, pprivT, 5,
                                &pPub, &pPriv);
      CHECKC(rv == CKR_OK && pPub != 0 && pPriv != 0,
             "pubpriv RSA pair mints");
      pdm.mechanism = CKM_PUB_KEY_FROM_PRIV_KEY;
      pdm.pParameter = NULL_PTR;
      pdm.ulParameterLen = 0;
      rv = f->C_DeriveKey(wsess, &pdm, pPriv, pdtmpl, 3, &pDerived);
      CHECKC(rv == CKR_OK && pDerived != 0 && pDerived != pPub,
             "pubpriv RSA derive mints a distinct key");
      pget[0].type = CKA_MODULUS;
      pget[0].pValue = pmod0;
      pget[0].ulValueLen = sizeof(pmod0);
      rv = f->C_GetAttributeValue(wsess, pPub, pget, 1);
      CHECKC(rv == CKR_OK && pget[0].ulValueLen == 256,
             "pubpriv RSA original modulus reads");
      pget[0].pValue = pmod1;
      pget[0].ulValueLen = sizeof(pmod1);
      rv = f->C_GetAttributeValue(wsess, pDerived, pget, 1);
      CHECKC(rv == CKR_OK && pget[0].ulValueLen == 256 &&
                 memcmp(pmod0, pmod1, 256) == 0,
             "pubpriv RSA modulus matches");
      pget[0].type = CKA_PUBLIC_EXPONENT;
      pget[0].pValue = pexp;
      pget[0].ulValueLen = sizeof(pexp);
      rv = f->C_GetAttributeValue(wsess, pDerived, pget, 1);
      CHECKC(rv == CKR_OK && pget[0].ulValueLen == 3 && pexp[0] == 1 &&
                 pexp[1] == 0 && pexp[2] == 1,
             "pubpriv RSA exponent reads 65537");
      pget[0].type = CKA_ENCRYPT;
      pget[0].pValue = &penc;
      pget[0].ulValueLen = sizeof(penc);
      rv = f->C_GetAttributeValue(wsess, pDerived, pget, 1);
      CHECKC(rv == CKR_OK && penc == CK_TRUE,
             "pubpriv RSA encrypt reflects decrypt");
      pdm.pParameter = pmod0;
      pdm.ulParameterLen = 1;
      pDerived = 0;
      rv = f->C_DeriveKey(wsess, &pdm, pPriv, pdtmpl, 3, &pDerived);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && pDerived == 0,
             "pubpriv RSA params refused");
      pdm.pParameter = NULL_PTR;
      pdm.ulParameterLen = 0;
      rv = f->C_DeriveKey(wsess, &pdm, pPub, pdtmpl, 3, &pDerived);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "pubpriv RSA public base refused");
    }
    /* Pub-from-priv over P-256: the derived point equals the
     * minted half's, and the curve params copy from the base. */
    {
      static const CK_BYTE pp256oid[] = {
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
      };
      CK_OBJECT_CLASS qpubcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS qprvcls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE qkt = CKK_EC;
      CK_ATTRIBUTE qpubT[] = {
        { CKA_CLASS, &qpubcls, sizeof(qpubcls) },
        { CKA_KEY_TYPE, &qkt, sizeof(qkt) },
        { CKA_EC_PARAMS, (CK_VOID_PTR) pp256oid, sizeof(pp256oid) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE qprivT[] = {
        { CKA_CLASS, &qprvcls, sizeof(qprvcls) },
        { CKA_KEY_TYPE, &qkt, sizeof(qkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE qdtmpl[] = {
        { CKA_CLASS, &qpubcls, sizeof(qpubcls) },
        { CKA_KEY_TYPE, &qkt, sizeof(qkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_MECHANISM qkgm, qdm;
      CK_OBJECT_HANDLE qPub = 0, qPriv = 0, qDerived = 0;
      CK_BYTE qpt0[72], qpt1[72], qpar[12];
      CK_ATTRIBUTE qget[1];
      qkgm.mechanism = CKM_EC_KEY_PAIR_GEN;
      qkgm.pParameter = NULL_PTR;
      qkgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(wsess, &qkgm, qpubT, 4, qprivT, 3,
                                &qPub, &qPriv);
      CHECKC(rv == CKR_OK && qPub != 0 && qPriv != 0,
             "pubpriv EC pair mints");
      qdm.mechanism = CKM_PUB_KEY_FROM_PRIV_KEY;
      qdm.pParameter = NULL_PTR;
      qdm.ulParameterLen = 0;
      rv = f->C_DeriveKey(wsess, &qdm, qPriv, qdtmpl, 3, &qDerived);
      CHECKC(rv == CKR_OK && qDerived != 0 && qDerived != qPub,
             "pubpriv EC derive mints a distinct key");
      qget[0].type = CKA_EC_POINT;
      qget[0].pValue = qpt0;
      qget[0].ulValueLen = sizeof(qpt0);
      rv = f->C_GetAttributeValue(wsess, qPub, qget, 1);
      CHECKC(rv == CKR_OK && qget[0].ulValueLen == 67,
             "pubpriv EC original point reads");
      qget[0].pValue = qpt1;
      qget[0].ulValueLen = sizeof(qpt1);
      rv = f->C_GetAttributeValue(wsess, qDerived, qget, 1);
      CHECKC(rv == CKR_OK && qget[0].ulValueLen == 67 &&
                 memcmp(qpt0, qpt1, 67) == 0,
             "pubpriv EC point matches");
      qget[0].type = CKA_EC_PARAMS;
      qget[0].pValue = qpar;
      qget[0].ulValueLen = sizeof(qpar);
      rv = f->C_GetAttributeValue(wsess, qDerived, qget, 1);
      CHECKC(rv == CKR_OK && qget[0].ulValueLen == sizeof(pp256oid) &&
                 memcmp(qpar, pp256oid, sizeof(pp256oid)) == 0,
             "pubpriv EC params copy from base");
      {
        CK_ATTRIBUTE qfind[] = {
          { CKA_CLASS, &qpubcls, sizeof(qpubcls) },
          { CKA_KEY_TYPE, &qkt, sizeof(qkt) },
          { CKA_EC_PARAMS, (CK_VOID_PTR) pp256oid, sizeof(pp256oid) },
        };
        CK_OBJECT_HANDLE qfound[16];
        CK_ULONG qnfound = 16;
        CK_ULONG qi = 0;
        int qsawOrig = 0, qsawDerived = 0;
        rv = f->C_FindObjectsInit(wsess, qfind, 3);
        CHECKC(rv == CKR_OK, "pubpriv EC find init");
        rv = f->C_FindObjects(wsess, qfound, 16, &qnfound);
        CHECKC(rv == CKR_OK, "pubpriv EC find");
        for (qi = 0; qi < qnfound; qi++) {
          if (qfound[qi] == qPub) {
            qsawOrig = 1;
          }
          if (qfound[qi] == qDerived) {
            qsawDerived = 1;
          }
        }
        CHECKC(qsawOrig && qsawDerived, "pubpriv EC find hits both");
        rv = f->C_FindObjectsFinal(wsess);
        CHECKC(rv == CKR_OK, "pubpriv EC find final");
      }
    }
    /* HKDF derive: the PRF names a SHA-2 hash (SHA-1 through
     * SHA-512/224), expand-only and extract-and-expand served
     * with NULL/DATA salt. Malformed calls refuse ARGUMENTS_BAD;
     * well-formed but unserved profiles refuse
     * MECHANISM_PARAM_INVALID. */
    {
      CK_ATTRIBUTE ktmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_VALUE_LEN, &dlen, sizeof(dlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      CK_BYTE valA[32];
      CK_BYTE valB[32];
      CK_BYTE valE[32];
      CK_BYTE salt3[] = { 0x53, 0x41, 0x4C };
      CK_ATTRIBUTE get[1];
      dhkdf.mechanism = CKM_HKDF_DERIVE;
      dhkdf.pParameter = &hkdf;
      dhkdf.ulParameterLen = sizeof(hkdf);
      hkdf.bExtract = CK_FALSE;
      hkdf.bExpand = CK_TRUE;
      hkdf.prfHashMechanism = CKM_SHA256;
      hkdf.ulSaltType = CKF_HKDF_SALT_NULL;
      hkdf.pSalt = NULL_PTR;
      hkdf.ulSaltLen = 0;
      hkdf.hSaltKey = 0;
      hkdf.pInfo = infoA;
      hkdf.ulInfoLen = sizeof(infoA);
      rv = f->C_DeriveKey(wsess, NULL_PTR, sealedKey, ktmpl, 5, &derived);
      CHECKC(rv == CKR_ARGUMENTS_BAD, "DeriveKey NULL mech refused");
      rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &derived);
      CHECKC(rv == CKR_OK && derived != 0, "HKDF derive ok");
      /* HMAC hashes a key that is longer than its block, so a long salt
       * gives the key that its hash gives. */
      {
        static CK_BYTE longSalt[70000];
        CK_BYTE saltHash[32], got[2][32];
        CK_ULONG hashLen = sizeof(saltHash);
        CK_MECHANISM sha = { CKM_SHA256, NULL_PTR, 0 };
        int i;
        memset(longSalt, 0x5A, sizeof(longSalt));
        longSalt[sizeof(longSalt) - 1] = 7;
        rv = f->C_DigestInit(wsess, &sha);
        if (rv == CKR_OK) rv = f->C_Digest(wsess, longSalt, sizeof(longSalt), saltHash, &hashLen);
        CHECKC(rv == CKR_OK, "HKDF long salt hashed");
        hkdf.bExtract = CK_TRUE;
        hkdf.ulSaltType = CKF_HKDF_SALT_DATA;
        for (i = 0; i < 2; i++) {
          CK_ATTRIBUTE want = { CKA_VALUE, got[i], sizeof(got[i]) };
          CK_OBJECT_HANDLE fromSalt = 0;
          memset(got[i], i, sizeof(got[i]));
          hkdf.pSalt = i == 0 ? longSalt : saltHash;
          hkdf.ulSaltLen = i == 0 ? sizeof(longSalt) : sizeof(saltHash);
          rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &fromSalt);
          CHECKC(rv == CKR_OK, "HKDF derive with a long salt and with its hash");
          rv = f->C_GetAttributeValue(wsess, fromSalt, &want, 1);
          CHECKC(rv == CKR_OK, "HKDF key from a long salt read");
          f->C_DestroyObject(wsess, fromSalt);
        }
        CHECKC(memcmp(got[0], got[1], 32) == 0, "HKDF long salt equals its hash");
        hkdf.bExtract = CK_FALSE;
        hkdf.ulSaltType = CKF_HKDF_SALT_NULL;
        hkdf.pSalt = NULL_PTR;
        hkdf.ulSaltLen = 0;
      }
      /* Only generic-secret and HKDF keys feed HKDF (spec
       * 6.62.3): an HMAC base refuses, whatever its length. */
      {
        CK_KEY_TYPE hkt = CKK_SHA256_HMAC;
        CK_MECHANISM hgen;
        CK_OBJECT_HANDLE hmacBase = 0, hderived = 0;
        CK_ATTRIBUTE htmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &hkt, sizeof(hkt) },
          { CKA_VALUE_LEN, &hlen, sizeof(hlen) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_DERIVE, &bTrue, sizeof(bTrue) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        hgen.mechanism = CKM_SHA256_KEY_GEN;
        hgen.pParameter = NULL_PTR;
        hgen.ulParameterLen = 0;
        rv = f->C_GenerateKey(wsess, &hgen, htmpl, 6, &hmacBase);
        CHECKC(rv == CKR_OK && hmacBase != 0, "HKDF HMAC base mints");
        rv = f->C_DeriveKey(wsess, &dhkdf, hmacBase, ktmpl, 5, &hderived);
        CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT && hderived == 0,
               "HKDF refuses an HMAC base");
      }
      get[0].type = CKA_VALUE;
      get[0].pValue = valA;
      get[0].ulValueLen = sizeof(valA);
      rv = f->C_GetAttributeValue(wsess, derived, get, 1);
      CHECKC(rv == CKR_OK && get[0].ulValueLen == 32,
             "derived VALUE reads 32 bytes");
      hkdf.pInfo = infoB;
      hkdf.ulInfoLen = sizeof(infoB);
      rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &derived2);
      CHECKC(rv == CKR_OK && derived2 != 0 && derived2 != derived,
             "second info derives distinct key");
      get[0].type = CKA_VALUE;
      get[0].pValue = valB;
      get[0].ulValueLen = sizeof(valB);
      rv = f->C_GetAttributeValue(wsess, derived2, get, 1);
      CHECKC(rv == CKR_OK && memcmp(valA, valB, 32) != 0,
             "distinct infos derive distinct bytes");
      /* Extract-and-expand with DATA salt is served. */
      hkdf.bExtract = CK_TRUE;
      hkdf.ulSaltType = CKF_HKDF_SALT_DATA;
      hkdf.pSalt = salt3;
      hkdf.ulSaltLen = sizeof(salt3);
      {
        CK_OBJECT_HANDLE ext = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &ext);
        CHECKC(rv == CKR_OK && ext != 0, "extract-and-expand ok");
        get[0].type = CKA_VALUE;
        get[0].pValue = valE;
        get[0].ulValueLen = sizeof(valE);
        rv = f->C_GetAttributeValue(wsess, ext, get, 1);
        CHECKC(rv == CKR_OK && memcmp(valB, valE, 32) != 0,
               "extract changes the derived bytes");
      }
      /* Extract-and-expand against NULL salt (HashLen zeros). */
      hkdf.ulSaltType = CKF_HKDF_SALT_NULL;
      hkdf.pSalt = NULL_PTR;
      hkdf.ulSaltLen = 0;
      {
        CK_OBJECT_HANDLE ext0 = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &ext0);
        CHECKC(rv == CKR_OK && ext0 != 0, "extract with NULL salt ok");
      }
      /* A missing length defaults to the hash length (32). */
      {
        CK_ATTRIBUTE noLen[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_OBJECT_HANDLE def = 0;
        CK_BYTE valD[32];
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, noLen, 4, &def);
        CHECKC(rv == CKR_OK && def != 0, "missing length defaults ok");
        get[0].type = CKA_VALUE;
        get[0].pValue = valD;
        get[0].ulValueLen = sizeof(valD);
        rv = f->C_GetAttributeValue(wsess, def, get, 1);
        CHECKC(rv == CKR_OK && get[0].ulValueLen == 32,
               "defaulted VALUE reads 32 bytes");
      }
      /* The HMAC mechanism names the same PRF as its hash (Java,
       * GnuTLS); each pair runs over a base as long as its own
       * hash (§6.62.3). */
      hkdf.bExtract = CK_FALSE;
      {
        const CK_MECHANISM_TYPE pairs[][2] = {
          { CKM_SHA_1, CKM_SHA_1_HMAC },
          { CKM_SHA224, CKM_SHA224_HMAC },
          { CKM_SHA256, CKM_SHA256_HMAC },
          { CKM_SHA384, CKM_SHA384_HMAC },
          { CKM_SHA512, CKM_SHA512_HMAC },
          { CKM_SHA512_224, CKM_SHA512_224_HMAC },
          { CKM_SHA512_256, CKM_SHA512_256_HMAC }
        };
        const CK_ULONG widths[] = { 20, 28, 32, 48, 64, 28, 32 };
        CK_KEY_TYPE gskt = CKK_GENERIC_SECRET;
        CK_MECHANISM gsgen;
        size_t pi = 0;
        gsgen.mechanism = CKM_GENERIC_SECRET_KEY_GEN;
        gsgen.pParameter = NULL_PTR;
        gsgen.ulParameterLen = 0;
        for (pi = 0; pi < sizeof(pairs) / sizeof(pairs[0]); pi++) {
          CK_BYTE out[2][32];
          CK_OBJECT_HANDLE pbase = 0;
          CK_ULONG pw = widths[pi];
          CK_ATTRIBUTE ptmpl[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &gskt, sizeof(gskt) },
            { CKA_VALUE_LEN, &pw, sizeof(pw) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_DERIVE, &bTrue, sizeof(bTrue) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          int leg = 0;
          rv = f->C_GenerateKey(wsess, &gsgen, ptmpl, 6, &pbase);
          CHECKC(rv == CKR_OK && pbase != 0, "pair base mints");
          for (leg = 0; leg < 2; leg++) {
            CK_OBJECT_HANDLE h = 0;
            hkdf.prfHashMechanism = pairs[pi][leg];
            rv = f->C_DeriveKey(wsess, &dhkdf, pbase, ktmpl, 5, &h);
            CHECKC(rv == CKR_OK && h != 0, "HKDF hash and HMAC PRF served");
            get[0].type = CKA_VALUE;
            get[0].pValue = out[leg];
            get[0].ulValueLen = sizeof(out[leg]);
            rv = f->C_GetAttributeValue(wsess, h, get, 1);
            CHECKC(rv == CKR_OK && get[0].ulValueLen == 32, "PRF VALUE read");
          }
          CHECKC(memcmp(out[0], out[1], 32) == 0,
                 "HMAC PRF derives the bytes of its hash");
        }
      }
      hkdf.prfHashMechanism = CKM_SHA512;
      {
        CK_OBJECT_HANDLE h512 = 0, b512 = 0;
        CK_BYTE val512[32];
        CK_KEY_TYPE gskt = CKK_GENERIC_SECRET;
        CK_ULONG w64 = 64;
        CK_MECHANISM gsgen;
        CK_ATTRIBUTE btmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gskt, sizeof(gskt) },
          { CKA_VALUE_LEN, &w64, sizeof(w64) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_DERIVE, &bTrue, sizeof(bTrue) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        gsgen.mechanism = CKM_GENERIC_SECRET_KEY_GEN;
        gsgen.pParameter = NULL_PTR;
        gsgen.ulParameterLen = 0;
        rv = f->C_GenerateKey(wsess, &gsgen, btmpl, 6, &b512);
        CHECKC(rv == CKR_OK && b512 != 0, "SHA-512 base mints");
        rv = f->C_DeriveKey(wsess, &dhkdf, b512, ktmpl, 5, &h512);
        CHECKC(rv == CKR_OK && h512 != 0, "SHA-512 PRF served");
        get[0].type = CKA_VALUE;
        get[0].pValue = val512;
        get[0].ulValueLen = sizeof(val512);
        rv = f->C_GetAttributeValue(wsess, h512, get, 1);
        CHECKC(rv == CKR_OK && memcmp(valA, val512, 32) != 0,
               "SHA-512 derives distinct bytes");
      }
      hkdf.prfHashMechanism = CKM_SHA3_256;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &bad);
        CHECKC(rv == CKR_OK && bad != 0, "SHA-3 PRF served");
        rv = f->C_DestroyObject(wsess, bad);
        CHECKC(rv == CKR_OK, "SHA-3 key destroyed");
        bad = 0;
        hkdf.prfHashMechanism = CKM_AES_ECB;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "a cipher as the PRF refused");
        CHECKC(bad == 0, "refused derive writes no handle");
      }
      /* Extract-only gives a key as long as the hash. */
      hkdf.prfHashMechanism = CKM_SHA256;
      hkdf.bExtract = CK_TRUE;
      hkdf.bExpand = CK_FALSE;
      {
        CK_OBJECT_HANDLE prk = 0;
        CK_BYTE valP[64];
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &prk);
        CHECKC(rv == CKR_OK && prk != 0, "extract-only ok");
        get[0].type = CKA_VALUE;
        get[0].pValue = valP;
        get[0].ulValueLen = sizeof(valP);
        rv = f->C_GetAttributeValue(wsess, prk, get, 1);
        CHECKC(rv == CKR_OK && get[0].ulValueLen == 32,
               "extract-only VALUE reads 32 bytes");
      }
      /* The salt can be a key; consumer_standard_rules compares the values. */
      hkdf.bExpand = CK_TRUE;
      hkdf.ulSaltType = CKF_HKDF_SALT_KEY;
      {
        CK_OBJECT_HANDLE salted = 0, bad = 0;
        hkdf.hSaltKey = hkdfBase;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &salted);
        CHECKC(rv == CKR_OK && salted != 0, "salt-key served");
        rv = f->C_DestroyObject(wsess, salted);
        CHECKC(rv == CKR_OK, "salted key destroyed");
        hkdf.hSaltKey = 0xdeadUL;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &bad);
        /* The proxy has its own code for it, pkcs11-proxy-ng#93. */
        CHECKC(rv == (isProxy ? CKR_OBJECT_HANDLE_INVALID : CKR_KEY_HANDLE_INVALID) &&
                   bad == 0,
               "unknown salt key refused");
      }
      hkdf.hSaltKey = 0;
      /* Malformed calls are PARAM_INVALID. */
      hkdf.ulSaltType = CKF_HKDF_SALT_NULL;
      hkdf.bExtract = CK_FALSE;
      hkdf.bExpand = CK_FALSE;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "no stage selected refused");
      }
      hkdf.bExpand = CK_TRUE;
      /* The stage that does not run takes nothing from its fields. The
       * proxy checks them itself. */
      if (!isProxy) {
        CK_OBJECT_HANDLE part = 0;
        hkdf.pInfo = infoA;
        hkdf.ulInfoLen = sizeof(infoA);
        hkdf.ulSaltType = 0;
        hkdf.pSalt = NULL_PTR;
        hkdf.ulSaltLen = 3;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &part);
        CHECKC(rv == CKR_OK && part != 0, "expand ignores the salt fields");
        get[0].type = CKA_VALUE;
        get[0].pValue = valE;
        get[0].ulValueLen = sizeof(valE);
        rv = f->C_GetAttributeValue(wsess, part, get, 1);
        CHECKC(rv == CKR_OK && memcmp(valA, valE, 32) == 0,
               "expand gives the same key without a salt type");
        hkdf.bExtract = CK_TRUE;
        hkdf.bExpand = CK_FALSE;
        hkdf.ulSaltType = CKF_HKDF_SALT_NULL;
        hkdf.ulSaltLen = 0;
        hkdf.pInfo = NULL_PTR;
        part = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &part);
        CHECKC(rv == CKR_OK && part != 0, "extract ignores the info fields");
        hkdf.pInfo = infoB;
        hkdf.ulInfoLen = sizeof(infoB);
        hkdf.bExpand = CK_TRUE;
      }
      hkdf.bExtract = CK_TRUE;
      hkdf.ulSaltType = 0x99;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "unknown salt type refused");
      }
      hkdf.ulSaltType = CKF_HKDF_SALT_DATA;
      hkdf.pSalt = NULL_PTR;
      hkdf.ulSaltLen = 3;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_DeriveKey(wsess, &dhkdf, hkdfBase, ktmpl, 5, &bad);
        /* The malformed call is refused in both topologies; the
         * backend's code surfaces unchanged through
         * the proxy (v0.2.0 refused shim-side with PARAM_INVALID). */
        if (!isProxy) {
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "NULL salt with length refused");
        } else {
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && bad == 0,
                 "proxied NULL salt refused with the backend code");
        }
      }
      /* 11g HKDF-DATA: the same KDF with data-object outputs. */
      {
        CK_OBJECT_CLASS datcls = CKO_DATA;
        CK_ULONG datLen = 32;
        CK_ATTRIBUTE dattmpl[] = {
          { CKA_CLASS, &datcls, sizeof(datcls) },
          { CKA_VALUE_LEN, &datLen, sizeof(datLen) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        };
        CK_MECHANISM ddat;
        CK_OBJECT_HANDLE dobj = 0, bad = 0;
        CK_BYTE datVal[32];
        CK_OBJECT_CLASS gotcls = 0;
        CK_ATTRIBUTE gdat[] = { { CKA_VALUE, datVal, sizeof(datVal) } };
        CK_ATTRIBUTE gcls[] = { { CKA_CLASS, &gotcls, sizeof(gotcls) } };
        ddat.mechanism = CKM_HKDF_DATA;
        ddat.pParameter = &hkdf;
        ddat.ulParameterLen = sizeof(hkdf);
        hkdf.bExtract = CK_FALSE;
        hkdf.bExpand = CK_TRUE;
        hkdf.prfHashMechanism = CKM_SHA256;
        hkdf.ulSaltType = CKF_HKDF_SALT_NULL;
        hkdf.pSalt = NULL_PTR;
        hkdf.ulSaltLen = 0;
        hkdf.hSaltKey = 0;
        hkdf.pInfo = infoA;
        hkdf.ulInfoLen = sizeof(infoA);
        rv = f->C_DeriveKey(wsess, &ddat, hkdfBase, dattmpl, 3, &dobj);
        CHECKC(rv == CKR_OK && dobj != 0, "HKDF-DATA derive ok");
        rv = f->C_GetAttributeValue(wsess, dobj, gdat, 1);
        CHECKC(rv == CKR_OK && gdat[0].ulValueLen == 32,
               "HKDF-DATA value reads 32 bytes");
        rv = f->C_GetAttributeValue(wsess, dobj, gcls, 1);
        CHECKC(rv == CKR_OK && gotcls == CKO_DATA,
               "HKDF-DATA class reads DATA");
        /* The standard names the hash; pkcs11-check looks at that here. */
        hkdf.prfHashMechanism = CKM_SHA256_HMAC;
        rv = f->C_DeriveKey(wsess, &ddat, hkdfBase, dattmpl, 3, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && bad == 0,
               "HKDF-DATA with an HMAC PRF refused");
        hkdf.prfHashMechanism = CKM_SHA256;
        /* Key-class templates deny typed. */
        rv = f->C_DeriveKey(wsess, &ddat, hkdfBase, ktmpl, 5, &bad);
        CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT && bad == 0,
               "HKDF-DATA with key template refused typed");
      }
    /* PBKD2 keygen: the PARAMS2 struct carries the password
     * inline; the derived key matches RFC 6070. Malformed
     * selectors and counts refuse PARAM_INVALID; the length is
     * required, positive, and capped by the shared ceiling. */
      CK_MECHANISM gpbkd2;
      CK_PKCS5_PBKD2_PARAMS2 p2;
      CK_BYTE salt[] = { 's', 'a', 'l', 't' };
      CK_BYTE pwd[] = { 'p', 'a', 's', 's', 'w', 'o', 'r', 'd' };
      CK_BYTE rfc[20] = { 0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71,
                          0xf3, 0xa9, 0xb5, 0x24, 0xaf, 0x60, 0x12, 0x06,
                          0x2f, 0xe0, 0x37, 0xa6 };
      CK_BYTE got[20];
      CK_BYTE got2[20];
      CK_ULONG klen = 20;
      CK_ULONG zeroLen = 0;
      CK_ULONG bigLen = 8161;
      CK_ATTRIBUTE ptmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_VALUE_LEN, &klen, sizeof(klen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE pget[1];
      CK_OBJECT_HANDLE dk = 0, dk2 = 0;
      gpbkd2.mechanism = CKM_PKCS5_PBKD2;
      gpbkd2.pParameter = &p2;
      gpbkd2.ulParameterLen = sizeof(p2);
      p2.saltSource = CKZ_SALT_SPECIFIED;
      p2.pSaltSourceData = salt;
      p2.ulSaltSourceDataLen = sizeof(salt);
      p2.iterations = 1;
      p2.prf = CKP_PKCS5_PBKD2_HMAC_SHA1;
      p2.pPrfData = NULL_PTR;
      p2.ulPrfDataLen = 0;
      p2.pPassword = pwd;
      p2.ulPasswordLen = sizeof(pwd);
      rv = f->C_GenerateKey(wsess, &gpbkd2, ptmpl, 5, &dk);
      CHECKC(rv == CKR_OK && dk != 0, "PBKD2 keygen ok");
      pget[0].type = CKA_VALUE;
      pget[0].pValue = got;
      pget[0].ulValueLen = sizeof(got);
      rv = f->C_GetAttributeValue(wsess, dk, pget, 1);
      CHECKC(rv == CKR_OK && pget[0].ulValueLen == 20 &&
             memcmp(got, rfc, 20) == 0, "PBKD2 matches RFC 6070 c=1");
      rv = f->C_GenerateKey(wsess, &gpbkd2, ptmpl, 5, &dk2);
      CHECKC(rv == CKR_OK && dk2 != 0 && dk2 != dk,
             "second PBKD2 mints distinct key");
      pget[0].type = CKA_VALUE;
      pget[0].pValue = got2;
      pget[0].ulValueLen = sizeof(got2);
      rv = f->C_GetAttributeValue(wsess, dk2, pget, 1);
      CHECKC(rv == CKR_OK && memcmp(got, got2, 20) == 0,
             "PBKD2 material deterministic");
      p2.prf = 0;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_GenerateKey(wsess, &gpbkd2, ptmpl, 5, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "bad PRF refused typed");
        CHECKC(bad == 0, "refused PBKD2 writes no handle");
      }
      p2.prf = CKP_PKCS5_PBKD2_HMAC_GOSTR3411;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_GenerateKey(wsess, &gpbkd2, ptmpl, 5, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "GOST PRF refused typed");
      }
      p2.prf = CKP_PKCS5_PBKD2_HMAC_SHA1;
      p2.iterations = 0;
      {
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_GenerateKey(wsess, &gpbkd2, ptmpl, 5, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "zero iters refused");
      }
      p2.iterations = 1;
      {
        CK_ATTRIBUTE noLen[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_GenerateKey(wsess, &gpbkd2, noLen, 4, &bad);
        CHECKC(rv == CKR_TEMPLATE_INCOMPLETE, "missing length refused");
      }
      {
        CK_ATTRIBUTE zeroTmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
          { CKA_VALUE_LEN, &zeroLen, sizeof(zeroLen) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_GenerateKey(wsess, &gpbkd2, zeroTmpl, 5, &bad);
        CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID, "zero length refused");
      }
      {
        CK_ATTRIBUTE bigTmpl[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
          { CKA_VALUE_LEN, &bigLen, sizeof(bigLen) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_OBJECT_HANDLE bad = 0;
        rv = f->C_GenerateKey(wsess, &gpbkd2, bigTmpl, 5, &bad);
        CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID, "over-ceiling refused");
      }
    /* PBE keygen: CK_PBE_PARAMS carries password/salt/iters;
     * the 8-byte IV lands in pInitVector and the key matches
     * the section 6.38 KAT (parity-adjusted). Fixed key type
     * and length per row; type/length/param violations refuse
     * typed with no writes. */
      {
        CK_MECHANISM gpbe;
        CK_PBE_PARAMS pp;
        CK_BYTE pbePw[] = { 'T', 'e', 's', 't', 'P', 'a', 's', 's', 'w', 'o',
                            'r', 'd', '1', '2', '3', '!' };
        CK_BYTE pbeSalt[] = { 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe };
        CK_BYTE pbeIv[8];
        CK_BYTE pbeWantIv[] = { 0xf7, 0xeb, 0x3b, 0x1c, 0x7d, 0x9c, 0xe2, 0xa0 };
        CK_BYTE pbeWant3[] = { 0x73, 0xb9, 0x3b, 0xb0, 0xf7, 0x97, 0xb5, 0x64,
                              0xf7, 0xd9, 0x02, 0x16, 0xb3, 0x7f, 0x0e, 0xe9,
                              0xe9, 0xbc, 0x80, 0x04, 0x02, 0x1f, 0xd3, 0x9d };
        CK_BYTE pbeWant2[] = { 0x73, 0xb9, 0x3b, 0xb0, 0xf7, 0x97, 0xb5, 0x64,
                              0xf7, 0xd9, 0x02, 0x16, 0xb3, 0x7f, 0x0e, 0xe9 };
        CK_BYTE pbeGot[24];
        CK_KEY_TYPE d3kt = CKK_DES3, d2kt = CKK_DES2;
        CK_ULONG len24 = 24, len16 = 16;
        CK_ATTRIBUTE t3[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &d3kt, sizeof(d3kt) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_ATTRIBUTE t2[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &d2kt, sizeof(d2kt) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_ATTRIBUTE t3len[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &d3kt, sizeof(d3kt) },
          { CKA_VALUE_LEN, &len16, sizeof(len16) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_ATTRIBUTE t2len[] = {
          { CKA_CLASS, &ckcls, sizeof(ckcls) },
          { CKA_KEY_TYPE, &d2kt, sizeof(d2kt) },
          { CKA_VALUE_LEN, &len24, sizeof(len24) },
          { CKA_TOKEN, &bFalse, sizeof(bFalse) },
          { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
        };
        CK_ATTRIBUTE pbeGet[1];
        CK_OBJECT_HANDLE k3 = 0, k2 = 0, bad = 0;
        gpbe.mechanism = CKM_PBE_SHA1_DES3_EDE_CBC;
        gpbe.pParameter = &pp;
        gpbe.ulParameterLen = sizeof(pp);
        pp.pInitVector = pbeIv;
        pp.pPassword = pbePw;
        pp.ulPasswordLen = sizeof(pbePw);
        pp.pSalt = pbeSalt;
        pp.ulSaltLen = sizeof(pbeSalt);
        pp.ulIteration = 1024;
        memset(pbeIv, 0, sizeof(pbeIv));
        rv = f->C_GenerateKey(wsess, &gpbe, t3, 4, &k3);
        CHECKC(rv == CKR_OK && k3 != 0, "PBE-DES3 keygen ok");
        /* v0.2.0: the shim writes the embedded OUT IV back
         * (a48b60b dropped it, buffer untouched); proxied IV is
         * KAT-exact like direct (R5 DBG evidence: bytes equal). */
        CHECKC(memcmp(pbeIv, pbeWantIv, 8) == 0, "PBE-DES3 IV matches KAT");
        pbeGet[0].type = CKA_VALUE;
        pbeGet[0].pValue = pbeGot;
        pbeGet[0].ulValueLen = sizeof(pbeGot);
        rv = f->C_GetAttributeValue(wsess, k3, pbeGet, 1);
        CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 24 &&
               memcmp(pbeGot, pbeWant3, 24) == 0, "PBE-DES3 key matches KAT");
        gpbe.mechanism = CKM_PBE_SHA1_DES2_EDE_CBC;
        memset(pbeIv, 0, sizeof(pbeIv));
        rv = f->C_GenerateKey(wsess, &gpbe, t2, 4, &k2);
        CHECKC(rv == CKR_OK && k2 != 0 && k2 != k3, "PBE-DES2 keygen ok");
        /* v0.2.0: OUT IV written back like direct (see DES3). */
        CHECKC(memcmp(pbeIv, pbeWantIv, 8) == 0, "PBE-DES2 IV matches KAT");
        pbeGet[0].type = CKA_VALUE;
        pbeGet[0].pValue = pbeGot;
        pbeGet[0].ulValueLen = sizeof(pbeGot);
        rv = f->C_GetAttributeValue(wsess, k2, pbeGet, 1);
        CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 16 &&
               memcmp(pbeGot, pbeWant2, 16) == 0, "PBE-DES2 key matches KAT");
        gpbe.mechanism = CKM_PBE_SHA1_DES3_EDE_CBC;
        rv = f->C_GenerateKey(wsess, &gpbe, t3len, 5, &bad);
        CHECKC(rv == CKR_TEMPLATE_INCONSISTENT && bad == 0,
               "PBE-DES3 wrong length refused typed");
        gpbe.mechanism = CKM_PBE_SHA1_DES2_EDE_CBC;
        rv = f->C_GenerateKey(wsess, &gpbe, t2len, 5, &bad);
        CHECKC(rv == CKR_TEMPLATE_INCONSISTENT && bad == 0,
               "PBE-DES2 wrong length refused typed");
        gpbe.mechanism = CKM_PBE_SHA1_DES3_EDE_CBC;
        pp.ulIteration = 0;
        memset(pbeIv, 0xA5, sizeof(pbeIv));
        rv = f->C_GenerateKey(wsess, &gpbe, t3, 4, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && bad == 0,
               "PBE zero iters refused typed");
        {
          CK_BYTE sent[8] = { 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5 };
          CHECKC(memcmp(pbeIv, sent, 8) == 0, "PBE refusal writes no IV");
        }
        pp.ulIteration = 1024;
        pp.pInitVector = NULL_PTR;
        rv = f->C_GenerateKey(wsess, &gpbe, t3, 4, &bad);
        CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && bad == 0,
               "PBE null IV refused typed");
        pp.pInitVector = pbeIv;
        /* 11q SHA1 rows: CAST128/RC2 take raw KDF bytes plus the
         * IV; RC4 rows take raw bytes with a NULL IV and publish
         * handle-only. A present IV on an RC4 row refuses typed. */
        {
          CK_BYTE pbeWantRaw16[] = { 0x72, 0xb9, 0x3b, 0xb1, 0xf7, 0x96, 0xb4, 0x64,
                                     0xf6, 0xd8, 0x03, 0x17, 0xb2, 0x7e, 0x0f, 0xe8 };
          CK_BYTE pbeWantRaw5[] = { 0x72, 0xb9, 0x3b, 0xb1, 0xf7 };
          CK_KEY_TYPE c5kt = CKK_CAST128, r4kt = CKK_RC4, r2kt = CKK_RC2;
          CK_ULONG len5 = 5;
          CK_ATTRIBUTE t5[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &c5kt, sizeof(c5kt) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_ATTRIBUTE t6[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &r4kt, sizeof(r4kt) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_ATTRIBUTE ta[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &r2kt, sizeof(r2kt) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_ATTRIBUTE tb[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &r2kt, sizeof(r2kt) },
            { CKA_VALUE_LEN, &len5, sizeof(len5) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_OBJECT_HANDLE k5 = 0, k6 = 0, k7 = 0, ka = 0, kb = 0;
          gpbe.mechanism = CKM_PBE_SHA1_CAST128_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, t5, 4, &k5);
          CHECKC(rv == CKR_OK && k5 != 0, "PBE-CAST128 keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, pbeWantIv, 8) == 0, "PBE-CAST128 IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, k5, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 16 &&
                 memcmp(pbeGot, pbeWantRaw16, 16) == 0, "PBE-CAST128 key matches KAT");
          gpbe.mechanism = CKM_PBE_SHA1_RC4_128;
          pp.pInitVector = NULL_PTR;
          rv = f->C_GenerateKey(wsess, &gpbe, t6, 4, &k6);
          CHECKC(rv == CKR_OK && k6 != 0, "PBE-RC4-128 null-IV keygen ok");
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, k6, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 16 &&
                 memcmp(pbeGot, pbeWantRaw16, 16) == 0, "PBE-RC4-128 key matches KAT");
          gpbe.mechanism = CKM_PBE_SHA1_RC4_40;
          rv = f->C_GenerateKey(wsess, &gpbe, t6, 4, &k7);
          CHECKC(rv == CKR_OK && k7 != 0, "PBE-RC4-40 null-IV keygen ok");
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, k7, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 5 &&
                 memcmp(pbeGot, pbeWantRaw5, 5) == 0, "PBE-RC4-40 key matches KAT");
          /* RC4 needs no IV, so the pointer is ignored. */
          pp.pInitVector = pbeIv;
          memset(pbeIv, 0x5A, sizeof(pbeIv));
          {
            CK_OBJECT_HANDLE k8 = 0;
            rv = f->C_GenerateKey(wsess, &gpbe, t6, 4, &k8);
            CHECKC(rv == CKR_OK && k8 != 0, "PBE-RC4 with an IV pointer ok");
            CHECKC(pbeIv[0] == 0x5A && pbeIv[7] == 0x5A,
                   "PBE-RC4 writes no IV");
          }
          gpbe.mechanism = CKM_PBE_SHA1_RC2_128_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, ta, 4, &ka);
          CHECKC(rv == CKR_OK && ka != 0, "PBE-RC2-128 keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, pbeWantIv, 8) == 0, "PBE-RC2-128 IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, ka, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 16 &&
                 memcmp(pbeGot, pbeWantRaw16, 16) == 0, "PBE-RC2-128 key matches KAT");
          gpbe.mechanism = CKM_PBE_SHA1_RC2_40_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, tb, 5, &kb);
          CHECKC(rv == CKR_OK && kb != 0, "PBE-RC2-40 keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, pbeWantIv, 8) == 0, "PBE-RC2-40 IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, kb, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 5 &&
                 memcmp(pbeGot, pbeWantRaw5, 5) == 0, "PBE-RC2-40 key matches KAT");
          f->C_DestroyObject(wsess, k5);
          f->C_DestroyObject(wsess, k6);
          f->C_DestroyObject(wsess, k7);
          f->C_DestroyObject(wsess, ka);
          f->C_DestroyObject(wsess, kb);
        }
        /* 11q MD5 rows: the D-chain over MD5 (D1 is the provider
         * PBKDF1 root); DES takes parity-adjusted bytes, the CAST
         * rows raw bytes, each with its 8-byte IV. */
        {
          CK_BYTE md5DesKey[] = { 0xfe, 0xd5, 0x4f, 0x04, 0xef, 0xa4, 0x4a, 0x7a };
          CK_BYTE md5DesIv[] = { 0xf3, 0xa2, 0xad, 0xee, 0x8f, 0xa9, 0x8e, 0x67 };
          CK_BYTE md5CastKey[] = { 0xff, 0xd5, 0x4e, 0x05, 0xee };
          CK_BYTE md5CastIv[] = { 0xa4, 0x4b, 0x7b, 0xf3, 0xa2, 0xad, 0xee, 0x8f };
          CK_BYTE md5Cast3Key[] = { 0xff, 0xd5, 0x4e, 0x05, 0xee, 0xa4, 0x4b, 0x7b };
          CK_BYTE md5Cast3Iv[] = { 0xf3, 0xa2, 0xad, 0xee, 0x8f, 0xa9, 0x8e, 0x67 };
          CK_BYTE md5C128Key[] = { 0xff, 0xd5, 0x4e, 0x05, 0xee, 0xa4, 0x4b, 0x7b,
                                   0xf3, 0xa2, 0xad, 0xee, 0x8f, 0xa9, 0x8e, 0x67 };
          CK_BYTE md5C128Iv[] = { 0x69, 0xfb, 0xa8, 0xad, 0x29, 0x4f, 0xa2, 0x20 };
          CK_KEY_TYPE dkt = CKK_DES, ckt = CKK_CAST, c3kt = CKK_CAST3, c8kt = CKK_CAST128;
          CK_ULONG len5b = 5, len8 = 8, len16 = 16;
          CK_ATTRIBUTE td[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &dkt, sizeof(dkt) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_ATTRIBUTE tc[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &ckt, sizeof(ckt) },
            { CKA_VALUE_LEN, &len5b, sizeof(len5b) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_ATTRIBUTE t3[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &c3kt, sizeof(c3kt) },
            { CKA_VALUE_LEN, &len8, sizeof(len8) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_ATTRIBUTE t8[] = {
            { CKA_CLASS, &ckcls, sizeof(ckcls) },
            { CKA_KEY_TYPE, &c8kt, sizeof(c8kt) },
            { CKA_VALUE_LEN, &len16, sizeof(len16) },
            { CKA_TOKEN, &bFalse, sizeof(bFalse) },
            { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
          };
          CK_OBJECT_HANDLE kd = 0, kc = 0, k3c = 0, k8 = 0;
          gpbe.mechanism = CKM_PBE_MD5_DES_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, td, 4, &kd);
          CHECKC(rv == CKR_OK && kd != 0, "PBE-MD5-DES keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, md5DesIv, 8) == 0, "PBE-MD5-DES IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, kd, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 8 &&
                 memcmp(pbeGot, md5DesKey, 8) == 0, "PBE-MD5-DES key matches KAT");
          gpbe.mechanism = CKM_PBE_MD5_CAST_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, tc, 5, &kc);
          CHECKC(rv == CKR_OK && kc != 0, "PBE-MD5-CAST keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, md5CastIv, 8) == 0, "PBE-MD5-CAST IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, kc, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 5 &&
                 memcmp(pbeGot, md5CastKey, 5) == 0, "PBE-MD5-CAST key matches KAT");
          gpbe.mechanism = CKM_PBE_MD5_CAST3_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, t3, 5, &k3c);
          CHECKC(rv == CKR_OK && k3c != 0, "PBE-MD5-CAST3 keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, md5Cast3Iv, 8) == 0, "PBE-MD5-CAST3 IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, k3c, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 8 &&
                 memcmp(pbeGot, md5Cast3Key, 8) == 0, "PBE-MD5-CAST3 key matches KAT");
          gpbe.mechanism = CKM_PBE_MD5_CAST128_CBC;
          memset(pbeIv, 0, sizeof(pbeIv));
          rv = f->C_GenerateKey(wsess, &gpbe, t8, 5, &k8);
          CHECKC(rv == CKR_OK && k8 != 0, "PBE-MD5-CAST128 keygen ok");
          if (!isProxy) {
            CHECKC(memcmp(pbeIv, md5C128Iv, 8) == 0, "PBE-MD5-CAST128 IV matches KAT");
          }
          pbeGet[0].type = CKA_VALUE;
          pbeGet[0].pValue = pbeGot;
          pbeGet[0].ulValueLen = sizeof(pbeGot);
          rv = f->C_GetAttributeValue(wsess, k8, pbeGet, 1);
          CHECKC(rv == CKR_OK && pbeGet[0].ulValueLen == 16 &&
                 memcmp(pbeGot, md5C128Key, 16) == 0, "PBE-MD5-CAST128 key matches KAT");
          f->C_DestroyObject(wsess, kd);
          f->C_DestroyObject(wsess, kc);
          f->C_DestroyObject(wsess, k3c);
          f->C_DestroyObject(wsess, k8);
        }
        f->C_DestroyObject(wsess, k3);
        f->C_DestroyObject(wsess, k2);
      }
      /* (PBKD2 block ends: the ECDH legs below reuse ktmpl.) */
      decdh.mechanism = CKM_ECDH1_DERIVE;
      decdh.pParameter = NULL_PTR;
      decdh.ulParameterLen = 0;
      {
        CK_OBJECT_HANDLE bad = 0;
        /* ECDH is wired now: the AES wrap key refuses typed
         * (key-type check runs before parameter shape). */
        rv = f->C_DeriveKey(wsess, &decdh, sealedKey, ktmpl, 5, &bad);
        CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
               "ECDH with AES base refused typed");
        CHECKC(bad == 0, "refused ECDH derive writes no handle");
      }
    }
    rv = f->C_CloseSession(wsess);
    CHECKC(rv == CKR_OK, "wrap session closes");
}
