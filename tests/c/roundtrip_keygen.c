/* roundtrip_keygen.c: keygen and random legs (split of consumer_roundtrip.c, verbatim;
 * the driver calls roundtrip_keygen_legs()/roundtrip_random_legs() in the original position).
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

void roundtrip_keygen_legs(struct rt_fixture *fx) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  CK_RV rv;
  /* ---- keygen is real: AES + RSA pair on a real
   * session, both topologies (public session objects: no login
   * dependence) ---- */
  {
    CK_SESSION_HANDLE ksess = 0;
    CK_OBJECT_CLASS cls;
    CK_KEY_TYPE kt;
    CK_ULONG vlen;
    CK_BBOOL bFalse = CK_FALSE;
    CK_BBOOL bTrue = CK_TRUE;
    CK_OBJECT_HANDLE key = 0, key2 = 0, pub = 0, priv = 0;
    CK_ULONG rlen;
    CK_OBJECT_CLASS rcls;
    CK_ATTRIBUTE get[1];
    CK_MECHANISM kgm;
    rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &ksess);
    if (rv == CKR_SLOT_ID_INVALID) {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &ksess);
      }
    }
    CHECKC(rv == CKR_OK && ksess != 0, "keygen session opens");
    cls = CKO_SECRET_KEY;
    kt = CKK_AES;
    vlen = 16;
    {
      CK_BYTE val1[16];
      CK_BYTE val2[16];
      CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &cls, sizeof(cls) },
        { CKA_KEY_TYPE, &kt, sizeof(kt) },
        { CKA_VALUE_LEN, &vlen, sizeof(vlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_PRIVATE, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      kgm.mechanism = CKM_AES_KEY_GEN;
      kgm.pParameter = NULL_PTR;
      kgm.ulParameterLen = 0;
      rv = f->C_GenerateKey(ksess, NULL_PTR, tmpl, 6, &key);
      CHECKC(rv == CKR_ARGUMENTS_BAD, "GenerateKey NULL mech refused");
      rv = f->C_GenerateKey(ksess, &kgm, tmpl, 6, NULL_PTR);
      CHECKC(rv == CKR_ARGUMENTS_BAD, "GenerateKey NULL handle refused");
      rv = f->C_GenerateKey(ksess, &kgm, tmpl, 6, &key);
      CHECKC(rv == CKR_OK && key != 0, "AES-128 keygen ok");
      get[0].type = CKA_VALUE_LEN;
      get[0].pValue = &rlen;
      get[0].ulValueLen = sizeof(rlen);
      rv = f->C_GetAttributeValue(ksess, key, get, 1);
      CHECKC(rv == CKR_OK && rlen == 16, "genned key VALUE_LEN 16");
      get[0].type = CKA_VALUE;
      get[0].pValue = val1;
      get[0].ulValueLen = sizeof(val1);
      rv = f->C_GetAttributeValue(ksess, key, get, 1);
      CHECKC(rv == CKR_OK && get[0].ulValueLen == 16, "genned key VALUE reads");
      rv = f->C_GenerateKey(ksess, &kgm, tmpl, 6, &key2);
      CHECKC(rv == CKR_OK && key2 != 0 && key2 != key, "second AES keygen ok");
      get[0].type = CKA_VALUE;
      get[0].pValue = val2;
      get[0].ulValueLen = sizeof(val2);
      rv = f->C_GetAttributeValue(ksess, key2, get, 1);
      CHECKC(rv == CKR_OK && memcmp(val1, val2, 16) != 0,
             "two keygens differ (fresh randomness)");
      key2 = 0;
      vlen = 15;
      rv = f->C_GenerateKey(ksess, &kgm, tmpl, 6, &key2);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID, "AES-15 refused");
      CHECKC(key2 == 0, "refused keygen writes no handle");
      rv = f->C_GenerateKey(ksess, &kgm, tmpl, 2, &key2);
      CHECKC(rv == CKR_TEMPLATE_INCOMPLETE, "missing VALUE_LEN incomplete");
    }
    /* RSA pairgen is real (spec real: tested): the pair
     * lands with distinct handles, honest classes, and stamped
     * components (256-byte modulus, default exponent).
     * Out-of-window sizes refuse without writing handles. */
    {
      CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS scls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE rkt = CKK_RSA;
      CK_ULONG bits = 2048;
      CK_ULONG rbits = 0;
      CK_BYTE ebuf[8];
      static CK_BYTE mod[256];
      CK_ATTRIBUTE pubT[] = {
        { CKA_CLASS, &pcls, sizeof(pcls) },
        { CKA_KEY_TYPE, &rkt, sizeof(rkt) },
        { CKA_MODULUS_BITS, &bits, sizeof(bits) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      CK_ATTRIBUTE privT[] = {
        { CKA_CLASS, &scls, sizeof(scls) },
        { CKA_KEY_TYPE, &rkt, sizeof(rkt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) }
      };
      pub = 0;
      priv = 0;
      kgm.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;
      kgm.pParameter = NULL_PTR;
      kgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(ksess, &kgm, pubT, 4, privT, 3, &pub, &priv);
      CHECKC(rv == CKR_OK && pub != 0 && priv != 0 && pub != priv,
             "RSA pair ok with distinct handles");
      get[0].type = CKA_CLASS;
      get[0].pValue = &rcls;
      get[0].ulValueLen = sizeof(rcls);
      rv = f->C_GetAttributeValue(ksess, pub, get, 1);
      CHECKC(rv == CKR_OK && rcls == CKO_PUBLIC_KEY,
             "RSA pair pub class reads");
      get[0].type = CKA_MODULUS;
      get[0].pValue = mod;
      get[0].ulValueLen = sizeof(mod);
      rv = f->C_GetAttributeValue(ksess, pub, get, 1);
      CHECKC(rv == CKR_OK && get[0].ulValueLen == 256,
             "RSA pair modulus reads 256 bytes");
      get[0].type = CKA_PUBLIC_EXPONENT;
      get[0].pValue = ebuf;
      get[0].ulValueLen = sizeof(ebuf);
      rv = f->C_GetAttributeValue(ksess, pub, get, 1);
      CHECKC(rv == CKR_OK && get[0].ulValueLen == 3 && ebuf[0] == 1 &&
                 ebuf[1] == 0 && ebuf[2] == 1,
             "RSA pair default exponent reads 65537");
      get[0].type = CKA_MODULUS_BITS;
      get[0].pValue = &rbits;
      get[0].ulValueLen = sizeof(rbits);
      rv = f->C_GetAttributeValue(ksess, pub, get, 1);
      CHECKC(rv == CKR_OK && rbits == 2048,
             "RSA pair modulus bits read 2048");
      get[0].type = CKA_MODULUS_BITS;
      get[0].pValue = &rbits;
      get[0].ulValueLen = sizeof(rbits);
      rv = f->C_GetAttributeValue(ksess, priv, get, 1);
      CHECKC(rv == CKR_ATTRIBUTE_TYPE_INVALID &&
                 get[0].ulValueLen == CK_UNAVAILABLE_INFORMATION,
             "RSA private modulus bits invalid");
      bits = 512;
      pub = 0;
      priv = 0;
      rv = f->C_GenerateKeyPair(ksess, &kgm, pubT, 4, privT, 3, &pub, &priv);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID, "RSA-512 refused");
      CHECKC(pub == 0 && priv == 0, "refused pairgen writes no handles");
    }
    /* EC P-256 pairgen is real (spec real: tested): the pair
     * lands with distinct handles, honest classes, and private
     * material; the sign section below proves it signs. */
    {
      static const CK_BYTE p256oid[] = {
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
      };
      CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY;
      CK_OBJECT_CLASS scls = CKO_PRIVATE_KEY;
      CK_KEY_TYPE ekt = CKK_EC;
      CK_ATTRIBUTE pubT[] = {
        { CKA_CLASS, &pcls, sizeof(pcls) },
        { CKA_KEY_TYPE, &ekt, sizeof(ekt) },
        { CKA_EC_PARAMS, (CK_VOID_PTR) p256oid, sizeof(p256oid) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_PRIVATE, &bFalse, sizeof(bFalse) },
        { CKA_VERIFY, &bTrue, sizeof(bTrue) }
      };
      CK_ATTRIBUTE privT[] = {
        { CKA_CLASS, &scls, sizeof(scls) },
        { CKA_KEY_TYPE, &ekt, sizeof(ekt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_PRIVATE, &bFalse, sizeof(bFalse) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) }
      };
      CK_ULONG vlen2 = 0;
      pub = 0;
      priv = 0;
      kgm.mechanism = CKM_EC_KEY_PAIR_GEN;
      kgm.pParameter = NULL_PTR;
      kgm.ulParameterLen = 0;
      rv = f->C_GenerateKeyPair(ksess, NULL_PTR, pubT, 6, privT, 6,
                                &pub, &priv);
      CHECKC(rv == CKR_ARGUMENTS_BAD, "GenerateKeyPair NULL mech refused");
      rv = f->C_GenerateKeyPair(ksess, &kgm, pubT, 6, privT, 6, &pub, &priv);
      CHECKC(rv == CKR_OK && pub != 0 && priv != 0 && pub != priv,
             "EC P-256 pair ok with distinct handles");
      get[0].type = CKA_CLASS;
      get[0].pValue = &rcls;
      get[0].ulValueLen = sizeof(rcls);
      rv = f->C_GetAttributeValue(ksess, pub, get, 1);
      CHECKC(rv == CKR_OK && rcls == CKO_PUBLIC_KEY, "EC pair pub class reads");
      rv = f->C_GetAttributeValue(ksess, priv, get, 1);
      CHECKC(rv == CKR_OK && rcls == CKO_PRIVATE_KEY,
             "EC pair priv class reads");
      get[0].type = CKA_VALUE;
      get[0].pValue = NULL_PTR;
      get[0].ulValueLen = 0;
      rv = f->C_GetAttributeValue(ksess, priv, get, 1);
      vlen2 = get[0].ulValueLen;
      CHECKC(rv == CKR_OK && vlen2 == 32,
             "EC pair priv value is the raw scalar");
    }
    rv = f->C_CloseSession(ksess);
    CHECKC(rv == CKR_OK, "keygen session closes");
  }
}

void roundtrip_random_legs(struct rt_fixture *fx) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  CK_RV rv;
  /* ---- random is real: GenerateRandom yields
   * fresh bytes; SeedRandom mixes caller seed into the DRBG ---- */
  {
    CK_SESSION_HANDLE rsess = 0;
    CK_BYTE r1[32];
    CK_BYTE r2[32];
    CK_BYTE seed[16];
    rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &rsess);
    if (rv == CKR_SLOT_ID_INVALID) {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &rsess);
      }
    }
    CHECKC(rv == CKR_OK && rsess != 0, "random session opens");
    rv = f->C_GenerateRandom(rsess, NULL_PTR, 32);
    CHECKC(rv == CKR_ARGUMENTS_BAD, "GenerateRandom NULL buffer refused");
    rv = f->C_GenerateRandom(9999, r1, 32);
    CHECKC(rv == CKR_SESSION_HANDLE_INVALID,
           "GenerateRandom bad session refused");
    rv = f->C_GenerateRandom(rsess, r1, 0);
    CHECKC(rv == CKR_OK, "GenerateRandom zero length ok");
    rv = f->C_GenerateRandom(rsess, r1, 32);
    CHECKC(rv == CKR_OK, "GenerateRandom 32 ok");
    rv = f->C_GenerateRandom(rsess, r2, 32);
    CHECKC(rv == CKR_OK && memcmp(r1, r2, 32) != 0, "two randoms differ");
    memset(seed, 0xA5, sizeof(seed));
    rv = f->C_SeedRandom(rsess, seed, sizeof(seed));
    CHECKC(rv == CKR_OK, "SeedRandom 16 ok");
    rv = f->C_GenerateRandom(rsess, r1, 32);
    CHECKC(rv == CKR_OK, "GenerateRandom 32 ok after seed");
    rv = f->C_GenerateRandom(rsess, r2, 32);
    CHECKC(rv == CKR_OK && memcmp(r1, r2, 32) != 0,
           "randoms differ after seed");
    rv = f->C_SeedRandom(rsess, NULL_PTR, 32);
    /* v0.2.0: the shim no longer normalizes NULL input bytes to
     * empty (a48b60b served a vacuous OK here); proxied refuses
     * ARGS_BAD exactly like direct (R5 rv evidence). */
    CHECKC(rv == CKR_ARGUMENTS_BAD, "SeedRandom NULL seed refused");
    rv = f->C_SeedRandom(9999, seed, sizeof(seed));
    CHECKC(rv == CKR_SESSION_HANDLE_INVALID,
           "SeedRandom bad session refused");
    rv = f->C_SeedRandom(rsess, seed, 0);
    CHECKC(rv == CKR_OK, "SeedRandom zero length ok");
    rv = f->C_SeedRandom(rsess, NULL_PTR, 0);
    CHECKC(rv == CKR_OK, "SeedRandom NULL zero length ok");
    /* Oversize lengths refuse before any allocation (the oracle's
     * 4 GiB probe OOM-killed the process pre-bound). 2 MiB real
     * buffers keep the pins safe in every revision. */
    {
      static const CK_ULONG big = 2 * 1024 * 1024;
      CK_BYTE_PTR gbuf = (CK_BYTE_PTR) malloc(big);
      CK_BYTE_PTR sbuf = (CK_BYTE_PTR) malloc(big);
      CHECKC(gbuf != NULL_PTR && sbuf != NULL_PTR, "oversize buffers allocate");
      if (gbuf != NULL_PTR && sbuf != NULL_PTR) {
        memset(sbuf, 0x5A, big);
        rv = f->C_GenerateRandom(rsess, gbuf, big);
        CHECKC(rv == CKR_DATA_LEN_RANGE,
               "GenerateRandom oversize refused before alloc");
        rv = f->C_SeedRandom(rsess, sbuf, big);
        CHECKC(rv == CKR_ARGUMENTS_BAD,
               "SeedRandom oversize refused before copy");
      }
      free(gbuf);
      free(sbuf);
    }
    rv = f->C_CloseSession(rsess);
    CHECKC(rv == CKR_OK, "random session closes");
  }
}
