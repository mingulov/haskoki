/* roundtrip_cipher.c: encrypt/decrypt (AES-CBC-PAD, CBC, CTR) legs (C3 split of consumer_roundtrip.c, verbatim;
 * driver calls roundtrip_cipher_legs() in the original position).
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
void roundtrip_cipher_legs(struct rt_fixture *fx) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  CK_RV rv;
  /* ---- encrypt/decrypt are real: AES-CBC-PAD and
   * AES-CBC one-shot and multipart on a real session, both
   * topologies ---- */
  {
    CK_SESSION_HANDLE esess = 0;
    CK_OBJECT_CLASS ckcls = CKO_SECRET_KEY;
    CK_KEY_TYPE akt = CKK_AES;
    CK_ULONG vlen = 32;
    CK_BBOOL bFalse = CK_FALSE;
    CK_BBOOL bTrue = CK_TRUE;
    CK_OBJECT_HANDLE ekey = 0;
    CK_BYTE iv[16];
    CK_BYTE ct[64];
    CK_BYTE pt[64];
    CK_ULONG ctLen;
    CK_ULONG ptLen;
    CK_ULONG partLen = 0;
    CK_MECHANISM em;
    CK_MECHANISM dm;
    CK_MECHANISM cm;
    memset(iv, 0xA5, sizeof(iv));
    rv = f->C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                          NULL_PTR, &esess);
    if (rv == CKR_SLOT_ID_INVALID) {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                              NULL_PTR, NULL_PTR, &esess);
      }
    }
    CHECKC(rv == CKR_OK && esess != 0, "crypt session opens");
    {
      CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &ckcls, sizeof(ckcls) },
        { CKA_KEY_TYPE, &akt, sizeof(akt) },
        { CKA_VALUE_LEN, &vlen, sizeof(vlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_MECHANISM kgm;
      kgm.mechanism = CKM_AES_KEY_GEN;
      kgm.pParameter = NULL_PTR;
      kgm.ulParameterLen = 0;
      rv = f->C_GenerateKey(esess, &kgm, tmpl, 6, &ekey);
      CHECKC(rv == CKR_OK && ekey != 0, "crypt AES-256 key mints");
    }
    em.mechanism = CKM_AES_CBC_PAD;
    em.pParameter = iv;
    em.ulParameterLen = sizeof(iv);
    dm.mechanism = CKM_AES_CBC_PAD;
    dm.pParameter = iv;
    dm.ulParameterLen = sizeof(iv);
    /* Encrypt one-shot + edges. */
    ctLen = sizeof(ct);
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, ct, &ctLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "encrypt without init is NOT_INITIALIZED");
    rv = f->C_EncryptInit(esess, NULL_PTR, ekey);
    CHECKC(rv == CKR_OK, "EncryptInit NULL mech with nothing active");
    {
      CK_MECHANISM noiv;
      noiv.mechanism = CKM_AES_CBC_PAD;
      noiv.pParameter = NULL_PTR;
      noiv.ulParameterLen = 0;
      rv = f->C_EncryptInit(esess, &noiv, ekey);
      /* PKCS#11 v3.1 section 5.1.6: invalid mechanism parameters are
       * CKR_MECHANISM_PARAM_INVALID (CKR_ARGUMENTS_BAD is generic). */
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "EncryptInit empty IV refused");
    }
    rv = f->C_EncryptInit(esess, &em, 9999);
    /* PKCS#11 v3.1 section 5.1.6: an unknown key handle at init is
     * CKR_KEY_HANDLE_INVALID (the init return lists carry it). */
    CHECKC(rv == CKR_KEY_HANDLE_INVALID, "EncryptInit bad key refused");
    rv = f->C_EncryptInit(esess, &em, ekey);
    CHECKC(rv == CKR_OK, "CBC-PAD EncryptInit ok");
    rv = f->C_EncryptInit(esess, &em, ekey);
    CHECKC(rv == CKR_OPERATION_ACTIVE, "second EncryptInit is ACTIVE");
    ctLen = 0;
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, NULL_PTR, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "encrypt size query reports 16");
    /* The query leaves the op live: the follow-up one-shot encrypts. */
    ctLen = sizeof(ct);
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, ct, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "one-shot after query yields 16 bytes");
    rv = f->C_EncryptInit(esess, &em, ekey);
    CHECKC(rv == CKR_OK, "re-init after one-shot");
    ctLen = 8;
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, ct, &ctLen);
    CHECKC(rv == CKR_BUFFER_TOO_SMALL && ctLen == 16,
           "short encrypt buffer reports 16");
    ctLen = sizeof(ct);
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, ct, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "one-shot encrypt yields 16 bytes");
    /* Decrypt one-shot + tamper. */
    ptLen = sizeof(pt);
    rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "decrypt without init is NOT_INITIALIZED");
    rv = f->C_DecryptInit(esess, &dm, ekey);
    CHECKC(rv == CKR_OK, "CBC-PAD DecryptInit ok");
    ptLen = sizeof(pt);
    rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 3 && memcmp(pt, "abc", 3) == 0,
           "one-shot decrypt recovers abc");
    /* Decrypt size query preserves the staged plaintext. */
    rv = f->C_DecryptInit(esess, &dm, ekey);
    CHECKC(rv == CKR_OK, "re-init for decrypt query");
    ptLen = 0;
    rv = f->C_Decrypt(esess, ct, ctLen, NULL_PTR, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 3, "decrypt size query reports 3");
    ptLen = sizeof(pt);
    rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 3 && memcmp(pt, "abc", 3) == 0,
           "one-shot after query recovers abc");
    /* Deterministic padding tamper.  Flipping a ciphertext byte
     * randomizes the whole last plaintext block, so the padding is still
     * valid about 1 time in 256.  Instead use CBC malleability: the
     * single plaintext block is "abc" + 13 x 0x0d, and P = D(C) xor IV,
     * so XOR-ing 0x0d into IV[15] turns the pad byte into 0x00, which is
     * never valid PKCS#7 padding (valid is 1..16). */
    {
      CK_BYTE badIv[16];
      CK_MECHANISM bdm;
      memcpy(badIv, iv, sizeof(badIv));
      badIv[15] ^= 0x0d;
      bdm = dm;
      bdm.pParameter = badIv;
      bdm.ulParameterLen = sizeof(badIv);
      rv = f->C_DecryptInit(esess, &bdm, ekey);
      CHECKC(rv == CKR_OK, "re-init for tamper");
      ptLen = sizeof(pt);
      rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
      CHECKC(rv == CKR_ENCRYPTED_DATA_INVALID, "tampered ciphertext refused");
      if (rv != CKR_ENCRYPTED_DATA_INVALID) {
        printf("crypto: diag: padding tamper rv=0x%lx ptLen=%lu\n",
               (unsigned long) rv, (unsigned long) ptLen);
      }
    }
    /* AES-XTS: import a 32-byte CKK_AES_XTS key, one-shot a 21-byte
     * data unit under the 16-byte tweak, roundtrip; short units
     * refused at the planner floor. */
    {
      CK_OBJECT_CLASS xtcls = CKO_SECRET_KEY;
      CK_KEY_TYPE xtkt = CKK_AES_XTS;
      CK_BYTE xtval[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
        0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf
      };
      CK_ATTRIBUTE xttmpl[] = {
        { CKA_CLASS, &xtcls, sizeof(xtcls) },
        { CKA_KEY_TYPE, &xtkt, sizeof(xtkt) },
        { CKA_VALUE, xtval, sizeof(xtval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_OBJECT_HANDLE xtkey = 0;
      CK_BYTE tweak[16] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
      };
      CK_MECHANISM xtm;
      CK_BYTE xtct[64], xtpt[64];
      CK_ULONG xtctLen, xtptLen;
      rv = f->C_CreateObject(esess, xttmpl, 6, &xtkey);
      CHECKC(rv == CKR_OK && xtkey != 0, "xts key imports");
      xtm.mechanism = CKM_AES_XTS;
      xtm.pParameter = tweak;
      xtm.ulParameterLen = sizeof(tweak);
      rv = f->C_EncryptInit(esess, &xtm, xtkey);
      CHECKC(rv == CKR_OK, "xts EncryptInit ok");
      xtctLen = sizeof(xtct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "twenty-one byte unit!", 21, xtct, &xtctLen);
      CHECKC(rv == CKR_OK && xtctLen == 21, "xts one-shot yields 21 bytes");
      rv = f->C_DecryptInit(esess, &xtm, xtkey);
      CHECKC(rv == CKR_OK, "xts DecryptInit ok");
      xtptLen = sizeof(xtpt);
      rv = f->C_Decrypt(esess, xtct, xtctLen, xtpt, &xtptLen);
      CHECKC(rv == CKR_OK && xtptLen == 21
             && memcmp(xtpt, "twenty-one byte unit!", 21) == 0,
             "xts decrypt recovers");
      rv = f->C_EncryptInit(esess, &xtm, xtkey);
      CHECKC(rv == CKR_OK, "xts re-init for short");
      xtctLen = sizeof(xtct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "short", 5, xtct, &xtctLen);
      CHECKC(rv == CKR_DATA_LEN_RANGE, "xts short unit refused");
    }
    /* Cipher-tail slice: ARIA-CBC-PAD pads unaligned input,
     * CAMELLIA-CTR streams it, AES-CBC-ENCRYPT_DATA derives from
     * it. */
    {
      CK_OBJECT_CLASS adcls = CKO_SECRET_KEY;
      CK_KEY_TYPE adkt = CKK_ARIA;
      CK_BYTE adval[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
      };
      CK_ATTRIBUTE adtmpl[] = {
        { CKA_CLASS, &adcls, sizeof(adcls) },
        { CKA_KEY_TYPE, &adkt, sizeof(adkt) },
        { CKA_VALUE, adval, sizeof(adval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_OBJECT_HANDLE adkey = 0;
      CK_BYTE adiv[16] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
      };
      CK_MECHANISM adm, ddm;
      CK_BYTE adct[32], adpt[32];
      CK_ULONG adctLen, adptLen;
      rv = f->C_CreateObject(esess, adtmpl, 6, &adkey);
      CHECKC(rv == CKR_OK && adkey != 0, "aria key imports");
      adm.mechanism = CKM_ARIA_CBC_PAD;
      adm.pParameter = adiv;
      adm.ulParameterLen = sizeof(adiv);
      ddm.mechanism = CKM_ARIA_CBC_PAD;
      ddm.pParameter = adiv;
      ddm.ulParameterLen = sizeof(adiv);
      rv = f->C_EncryptInit(esess, &adm, adkey);
      CHECKC(rv == CKR_OK, "aria-pad EncryptInit ok");
      adctLen = sizeof(adct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, adct, &adctLen);
      CHECKC(rv == CKR_OK && adctLen == 16, "aria-pad one-shot yields 16 bytes");
      rv = f->C_DecryptInit(esess, &ddm, adkey);
      CHECKC(rv == CKR_OK, "aria-pad DecryptInit ok");
      adptLen = sizeof(adpt);
      rv = f->C_Decrypt(esess, adct, adctLen, adpt, &adptLen);
      CHECKC(rv == CKR_OK && adptLen == 3 && memcmp(adpt, "abc", 3) == 0,
             "aria-pad decrypt recovers abc");
    }
    {
      CK_OBJECT_CLASS ctcls = CKO_SECRET_KEY;
      CK_KEY_TYPE ctkt = CKK_CAMELLIA;
      CK_BYTE ctval[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
      };
      CK_ATTRIBUTE cttmpl[] = {
        { CKA_CLASS, &ctcls, sizeof(ctcls) },
        { CKA_KEY_TYPE, &ctkt, sizeof(ctkt) },
        { CKA_VALUE, ctval, sizeof(ctval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
      };
      CK_OBJECT_HANDLE ctkey = 0;
      CK_CAMELLIA_CTR_PARAMS ctpar;
      CK_MECHANISM ctm, dtm;
      CK_BYTE ctct[64], ctpt[64];
      CK_ULONG ctctLen, ctptLen;
      CK_BYTE cticb[16] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
      };
      rv = f->C_CreateObject(esess, cttmpl, 6, &ctkey);
      CHECKC(rv == CKR_OK && ctkey != 0, "camellia key imports");
      ctpar.ulCounterBits = 128;
      memcpy(ctpar.cb, cticb, sizeof(cticb));
      ctm.mechanism = CKM_CAMELLIA_CTR;
      ctm.pParameter = &ctpar;
      ctm.ulParameterLen = sizeof(ctpar);
      dtm.mechanism = CKM_CAMELLIA_CTR;
      dtm.pParameter = &ctpar;
      dtm.ulParameterLen = sizeof(ctpar);
      rv = f->C_EncryptInit(esess, &ctm, ctkey);
      CHECKC(rv == CKR_OK, "camellia-ctr EncryptInit ok");
      ctctLen = sizeof(ctct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "ragged stream input!!", 21, ctct, &ctctLen);
      CHECKC(rv == CKR_OK && ctctLen == 21, "camellia-ctr streams 21 bytes");
      rv = f->C_DecryptInit(esess, &dtm, ctkey);
      CHECKC(rv == CKR_OK, "camellia-ctr DecryptInit ok");
      ctptLen = sizeof(ctpt);
      rv = f->C_Decrypt(esess, ctct, ctctLen, ctpt, &ctptLen);
      CHECKC(rv == CKR_OK && ctptLen == 21
             && memcmp(ctpt, "ragged stream input!!", 21) == 0,
             "camellia-ctr decrypt recovers");
    }
    {
      CK_OBJECT_CLASS edcls = CKO_SECRET_KEY;
      CK_KEY_TYPE edkt = CKK_AES;
      CK_BYTE edval[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
      };
      CK_ATTRIBUTE edtmpl[] = {
        { CKA_CLASS, &edcls, sizeof(edcls) },
        { CKA_KEY_TYPE, &edkt, sizeof(edkt) },
        { CKA_VALUE, edval, sizeof(edval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_DERIVE, &bTrue, sizeof(bTrue) }
      };
      CK_OBJECT_HANDLE edkey = 0;
      CK_BYTE ediv[16] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
      };
      CK_BYTE eddata[32] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
        0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00
      };
      CK_AES_CBC_ENCRYPT_DATA_PARAMS edpar;
      CK_MECHANISM edm;
      CK_OBJECT_CLASS eddcls = CKO_SECRET_KEY;
      CK_KEY_TYPE eddkt = CKK_GENERIC_SECRET;
      CK_ULONG edlen = 32;
      CK_ATTRIBUTE eddtmpl[] = {
        { CKA_CLASS, &eddcls, sizeof(eddcls) },
        { CKA_KEY_TYPE, &eddkt, sizeof(eddkt) },
        { CKA_VALUE_LEN, &edlen, sizeof(edlen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_SENSITIVE, &bFalse, sizeof(bFalse) }
      };
      CK_OBJECT_HANDLE edderived = 0;
      CK_BYTE edgot[32];
      CK_ATTRIBUTE edget[] = {
        { CKA_VALUE, edgot, sizeof(edgot) }
      };
      rv = f->C_CreateObject(esess, edtmpl, 5, &edkey);
      CHECKC(rv == CKR_OK && edkey != 0, "encrypt-data base imports");
      memcpy(edpar.iv, ediv, sizeof(ediv));
      edpar.pData = eddata;
      edpar.length = sizeof(eddata);
      edm.mechanism = CKM_AES_CBC_ENCRYPT_DATA;
      edm.pParameter = &edpar;
      edm.ulParameterLen = sizeof(edpar);
      rv = f->C_DeriveKey(esess, &edm, edkey, eddtmpl, 6, &edderived);
      CHECKC(rv == CKR_OK && edderived != 0, "encrypt-data derives");
      edget[0].ulValueLen = sizeof(edgot);
      rv = f->C_GetAttributeValue(esess, edderived, edget, 1);
      CHECKC(rv == CKR_OK && edget[0].ulValueLen == 32,
             "derived value spans the data width");
      /* Malformed frames fail closed (never accepted). */
      edpar.pData = NULL_PTR;
      edpar.length = sizeof(eddata);
      edderived = 0;
      rv = f->C_DeriveKey(esess, &edm, edkey, eddtmpl, 6, &edderived);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && edderived == 0,
             "null data with length refused");
      edpar.pData = eddata;
      edpar.length = 20;
      rv = f->C_DeriveKey(esess, &edm, edkey, eddtmpl, 6, &edderived);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && edderived == 0,
             "ragged data refused");
    }
    {
      CK_OBJECT_CLASS eecls = CKO_SECRET_KEY;
      CK_KEY_TYPE eekt = CKK_AES;
      CK_BYTE eeval[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
      };
      CK_ATTRIBUTE eetmpl[] = {
        { CKA_CLASS, &eecls, sizeof(eecls) },
        { CKA_KEY_TYPE, &eekt, sizeof(eekt) },
        { CKA_VALUE, eeval, sizeof(eeval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_DERIVE, &bTrue, sizeof(bTrue) }
      };
      CK_OBJECT_HANDLE eekey = 0;
      CK_BYTE eedata[32] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
        0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00
      };
      CK_KEY_DERIVATION_STRING_DATA eepar;
      CK_MECHANISM eem;
      CK_OBJECT_CLASS eedcls = CKO_SECRET_KEY;
      CK_KEY_TYPE eedkt = CKK_GENERIC_SECRET;
      CK_ULONG eelen = 32;
      CK_ATTRIBUTE eedtmpl[] = {
        { CKA_CLASS, &eedcls, sizeof(eedcls) },
        { CKA_KEY_TYPE, &eedkt, sizeof(eedkt) },
        { CKA_VALUE_LEN, &eelen, sizeof(eelen) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
        { CKA_SENSITIVE, &bFalse, sizeof(bFalse) }
      };
      CK_OBJECT_HANDLE eederived = 0;
      CK_BYTE eegot[32];
      CK_ATTRIBUTE eeget[] = {
        { CKA_VALUE, eegot, sizeof(eegot) }
      };
      rv = f->C_CreateObject(esess, eetmpl, 5, &eekey);
      CHECKC(rv == CKR_OK && eekey != 0, "ecb base imports");
      eepar.pData = eedata;
      eepar.ulLen = sizeof(eedata);
      eem.mechanism = CKM_AES_ECB_ENCRYPT_DATA;
      eem.pParameter = &eepar;
      eem.ulParameterLen = sizeof(eepar);
      rv = f->C_DeriveKey(esess, &eem, eekey, eedtmpl, 6, &eederived);
      CHECKC(rv == CKR_OK && eederived != 0, "ecb derives");
      eeget[0].ulValueLen = sizeof(eegot);
      rv = f->C_GetAttributeValue(esess, eederived, eeget, 1);
      CHECKC(rv == CKR_OK && eeget[0].ulValueLen == 32,
             "ecb value spans the data width");
      eepar.pData = NULL_PTR;
      eepar.ulLen = sizeof(eedata);
      eederived = 0;
      rv = f->C_DeriveKey(esess, &eem, eekey, eedtmpl, 6, &eederived);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID && eederived == 0,
             "ecb null data with length refused");
    }
    /* Multipart (sub-block updates buffer; final emits). */
    rv = f->C_EncryptUpdate(esess, (CK_BYTE_PTR) "a", 1, ct, &partLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "encrypt update without init refused");
    rv = f->C_EncryptFinal(esess, ct, &ctLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "encrypt final without init refused");
    rv = f->C_EncryptInit(esess, &em, ekey);
    CHECKC(rv == CKR_OK, "multipart encrypt init ok");
    partLen = sizeof(ct);
    rv = f->C_EncryptUpdate(esess, (CK_BYTE_PTR) "a", 1, ct, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "encrypt update buffers");
    partLen = sizeof(ct);
    rv = f->C_EncryptUpdate(esess, (CK_BYTE_PTR) "bc", 2, ct, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "encrypt update two buffers");
    ctLen = sizeof(ct);
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "d", 1, ct, &ctLen);
    CHECKC(rv == CKR_OPERATION_ACTIVE, "one-shot over buffered is ACTIVE");
    /* The refused one-shot terminates the op (spec: every error
     * other than BUFFER_TOO_SMALL terminates); a re-init follows. */
    ctLen = sizeof(ct);
    rv = f->C_EncryptFinal(esess, ct, &ctLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "final after refused one-shot is NOT_INITIALIZED");
    rv = f->C_EncryptInit(esess, &em, ekey);
    CHECKC(rv == CKR_OK, "re-init after termination ok");
    partLen = sizeof(ct);
    rv = f->C_EncryptUpdate(esess, (CK_BYTE_PTR) "abc", 3, ct, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "update after re-init buffers");
    ctLen = sizeof(ct);
    rv = f->C_EncryptFinal(esess, ct, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "encrypt final yields 16 bytes");
    /* Encrypt-final size query preserves the staged block. */
    rv = f->C_EncryptInit(esess, &em, ekey);
    CHECKC(rv == CKR_OK, "encrypt init for final-query");
    partLen = sizeof(ct);
    rv = f->C_EncryptUpdate(esess, (CK_BYTE_PTR) "abc", 3, ct, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "encrypt update for final-query buffers");
    ctLen = 0;
    rv = f->C_EncryptFinal(esess, NULL_PTR, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "encrypt final query reports 16");
    ctLen = sizeof(ct);
    rv = f->C_EncryptFinal(esess, ct, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "encrypt final after query yields 16 bytes");
    rv = f->C_DecryptUpdate(esess, ct, 8, pt, &partLen);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "decrypt update without init refused");
    rv = f->C_DecryptInit(esess, &dm, ekey);
    CHECKC(rv == CKR_OK, "multipart decrypt init ok");
    partLen = sizeof(pt);
    rv = f->C_DecryptUpdate(esess, ct, 8, pt, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "decrypt update buffers");
    partLen = sizeof(pt);
    rv = f->C_DecryptUpdate(esess, ct + 8, 8, pt, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "decrypt update two buffers");
    ptLen = sizeof(pt);
    rv = f->C_DecryptFinal(esess, pt, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 3 && memcmp(pt, "abc", 3) == 0,
           "decrypt final recovers abc");
    /* Decrypt-final size query preserves the staged plaintext. */
    rv = f->C_DecryptInit(esess, &dm, ekey);
    CHECKC(rv == CKR_OK, "decrypt init for final-query");
    partLen = sizeof(pt);
    rv = f->C_DecryptUpdate(esess, ct, 8, pt, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "decrypt update for final-query buffers");
    partLen = sizeof(pt);
    rv = f->C_DecryptUpdate(esess, ct + 8, 8, pt, &partLen);
    CHECKC(rv == CKR_OK && partLen == 0, "decrypt update two for final-query buffers");
    ptLen = 0;
    rv = f->C_DecryptFinal(esess, NULL_PTR, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 3, "decrypt final query reports 3");
    ptLen = sizeof(pt);
    rv = f->C_DecryptFinal(esess, pt, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 3 && memcmp(pt, "abc", 3) == 0,
           "decrypt final after query recovers abc");
    /* Streaming updates: releasable blocks emit, the suffix retains,
     * queries and short buffers consume nothing. */
    {
      CK_BYTE longPt[48];
      CK_BYTE streamCt[64];
      CK_BYTE streamPt[64];
      CK_ULONG streamLen;
      CK_ULONG finalLen;
      memset(longPt, 0x41, sizeof(longPt));
      rv = f->C_EncryptInit(esess, &em, ekey);
      CHECKC(rv == CKR_OK, "stream encrypt init ok");
      streamLen = 0;
      rv = f->C_EncryptUpdate(esess, longPt, 17, NULL_PTR, &streamLen);
      CHECKC(rv == CKR_OK && streamLen == 16, "update query reports 16");
      streamLen = sizeof(streamCt);
      rv = f->C_EncryptUpdate(esess, longPt, 17, streamCt, &streamLen);
      CHECKC(rv == CKR_OK && streamLen == 16,
             "update streams 16 (query consumed nothing)");
      streamLen = 1;
      rv = f->C_EncryptUpdate(esess, longPt + 17, 31, streamCt + 16, &streamLen);
      CHECKC(rv == CKR_BUFFER_TOO_SMALL && streamLen == 32,
             "short update refuses with the streamable length");
      streamLen = sizeof(streamCt) - 16;
      rv = f->C_EncryptUpdate(esess, longPt + 17, 31, streamCt + 16, &streamLen);
      CHECKC(rv == CKR_OK && streamLen == 32,
             "retry after short streams 32 (consumed nothing)");
      finalLen = sizeof(streamCt) - 48;
      rv = f->C_EncryptFinal(esess, streamCt + 48, &finalLen);
      CHECKC(rv == CKR_OK && finalLen == 16, "stream final yields the pad block");
      rv = f->C_DecryptInit(esess, &dm, ekey);
      CHECKC(rv == CKR_OK, "stream decrypt init ok");
      ptLen = sizeof(streamPt);
      rv = f->C_Decrypt(esess, streamCt, 64, streamPt, &ptLen);
      CHECKC(rv == CKR_OK && ptLen == 48 && memcmp(streamPt, longPt, 48) == 0,
             "streamed ciphertext decrypts to 48 bytes");
      /* ECB drains fully yet stays multipart-started. */
      {
        CK_MECHANISM ecbm;
        ecbm.mechanism = CKM_AES_ECB;
        ecbm.pParameter = NULL_PTR;
        ecbm.ulParameterLen = 0;
        rv = f->C_EncryptInit(esess, &ecbm, ekey);
        CHECKC(rv == CKR_OK, "ECB init ok");
        streamLen = sizeof(streamCt);
        rv = f->C_EncryptUpdate(esess, (CK_BYTE_PTR) "0123456789ABCDEF", 16,
                                streamCt, &streamLen);
        CHECKC(rv == CKR_OK && streamLen == 16, "ECB update streams 16");
        ctLen = sizeof(ct);
        rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "x", 1, ct, &ctLen);
        CHECKC(rv == CKR_OPERATION_ACTIVE, "one-shot after drained update");
      }
    }
    /* Unpadded CBC: aligned round-trips, ragged refused. */
    cm.mechanism = CKM_AES_CBC;
    cm.pParameter = iv;
    cm.ulParameterLen = sizeof(iv);
    rv = f->C_EncryptInit(esess, &cm, ekey);
    CHECKC(rv == CKR_OK, "CBC EncryptInit ok");
    ctLen = sizeof(ct);
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "0123456789ABCDEF", 16, ct, &ctLen);
    CHECKC(rv == CKR_OK && ctLen == 16, "CBC encrypt yields 16 bytes");
    rv = f->C_DecryptInit(esess, &cm, ekey);
    CHECKC(rv == CKR_OK, "CBC DecryptInit ok");
    ptLen = sizeof(pt);
    rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
    CHECKC(rv == CKR_OK && ptLen == 16 &&
               memcmp(pt, "0123456789ABCDEF", 16) == 0,
           "CBC decrypt recovers 16 bytes");
    /* AES-GCM: tag-appended round-trip; tamper, short input, and the
     * provider-generated-IV shape fail closed. */
    {
      CK_BYTE giv[12] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
      CK_BYTE gaad[2] = { 'A', 'D' };
      CK_AES_GCM_PARAMS gp;
      CK_MECHANISM gm;
      gp.pIv = giv;
      gp.ulIvLen = sizeof(giv);
      gp.ulIvBits = sizeof(giv) * 8;
      gp.pAAD = gaad;
      gp.ulAADLen = sizeof(gaad);
      gp.ulTagBits = 128;
      gm.mechanism = CKM_AES_GCM;
      gm.pParameter = &gp;
      gm.ulParameterLen = sizeof(gp);
      rv = f->C_EncryptInit(esess, &gm, ekey);
      CHECKC(rv == CKR_OK, "GCM EncryptInit ok");
      ctLen = sizeof(ct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "hello!", 6, ct, &ctLen);
      CHECKC(rv == CKR_OK && ctLen == 22, "GCM encrypt appends 16-byte tag");
      rv = f->C_DecryptInit(esess, &gm, ekey);
      CHECKC(rv == CKR_OK, "GCM DecryptInit ok");
      ptLen = sizeof(pt);
      rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
      CHECKC(rv == CKR_OK && ptLen == 6 && memcmp(pt, "hello!", 6) == 0,
             "GCM decrypt recovers hello!");
      ct[ctLen - 1] ^= 0x01;
      rv = f->C_DecryptInit(esess, &gm, ekey);
      CHECKC(rv == CKR_OK, "GCM DecryptInit for tamper ok");
      ptLen = sizeof(pt);
      rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
      CHECKC(rv == CKR_ENCRYPTED_DATA_INVALID, "GCM tamper fails closed");
      ct[ctLen - 1] ^= 0x01;
      rv = f->C_DecryptInit(esess, &gm, ekey);
      CHECKC(rv == CKR_OK, "GCM DecryptInit for short ok");
      ptLen = sizeof(pt);
      rv = f->C_Decrypt(esess, ct, 4, pt, &ptLen);
      CHECKC(rv == CKR_ENCRYPTED_DATA_INVALID, "GCM short input fails closed");
      gp.ulIvLen = 0;
      gp.ulIvBits = 96;
      rv = f->C_EncryptInit(esess, &gm, ekey);
      /* PKCS#11 v3.1 section 5.1.6: invalid mechanism parameters are
       * CKR_MECHANISM_PARAM_INVALID (CKR_ARGUMENTS_BAD is generic). */
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "GCM generated-IV refused");
    }
    /* ChaCha20: keygen (exact-32) -> raw-stream KAT (RFC 8439
     * 2.4.2) -> Poly1305 AEAD KAT (RFC 8439 2.8.2) + tamper
     * closed. The full legs run in both topologies: the pinned
     * shim forwards both chacha shapes byte-intact (probed
     * direct==proxied on 0x1226), so no PARAM_INVALID branch. */
    {
      static const char csun[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
      static const CK_BYTE c20ct[114] = {
        0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba,
        0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81, 0xe9, 0x7e, 0x7a, 0xec,
        0x1d, 0x43, 0x60, 0xc2, 0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f,
        0xae, 0x0b, 0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab,
        0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57, 0x16, 0x39,
        0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab, 0x8f, 0x53, 0x0c, 0x35,
        0x9f, 0x08, 0x61, 0xd8, 0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d,
        0x6a, 0x61, 0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
        0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06, 0x81, 0x8c,
        0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36, 0x5a, 0xf9, 0x0b, 0xbf,
        0x74, 0xa3, 0x5b, 0xe6, 0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78,
        0x5e, 0x42, 0x87, 0x4d
      };
      static const CK_BYTE c20pct[114] = {
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86,
        0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51,
        0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee,
        0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12,
        0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71,
        0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
        0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
        0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85,
        0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0,
        0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce,
        0xc6, 0x4b, 0x61, 0x16
      };
      static const CK_BYTE c20tag[16] = {
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91
      };
      CK_OBJECT_CLASS ccls = CKO_SECRET_KEY;
      CK_KEY_TYPE ckt = CKK_CHACHA20;
      CK_BBOOL cFalse = CK_FALSE, cTrue = CK_TRUE;
      CK_ULONG cvlen = 32;
      CK_BYTE ckey[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
      };
      CK_BYTE pkey[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
      };
      CK_BYTE ctr1[4] = { 0x01, 0x00, 0x00, 0x00 };
      CK_BYTE ctr0[4] = { 0x00, 0x00, 0x00, 0x00 };
      CK_BYTE cnonce[12] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a,
        0x00, 0x00, 0x00, 0x00
      };
      CK_BYTE pnonce[12] = {
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43,
        0x44, 0x45, 0x46, 0x47
      };
      CK_BYTE paad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
        0xc4, 0xc5, 0xc6, 0xc7
      };
      CK_BYTE cct[130], cpt[130];
      CK_ULONG cctLen, cptLen;
      CK_OBJECT_HANDLE c20key = 0, c20pkey = 0, c20gkey = 0;
      CK_MECHANISM c20kg, c20m, c20pm;
      CK_CHACHA20_PARAMS c20p;
      CK_SALSA20_CHACHA20_POLY1305_PARAMS c20pp;
      CK_ATTRIBUTE ctmpl[] = {
        { CKA_CLASS, &ccls, sizeof(ccls) },
        { CKA_KEY_TYPE, &ckt, sizeof(ckt) },
        { CKA_VALUE, ckey, sizeof(ckey) },
        { CKA_TOKEN, &cFalse, sizeof(cFalse) },
        { CKA_ENCRYPT, &cTrue, sizeof(cTrue) },
        { CKA_DECRYPT, &cTrue, sizeof(cTrue) }
      };
      CK_ATTRIBUTE cptmpl[] = {
        { CKA_CLASS, &ccls, sizeof(ccls) },
        { CKA_KEY_TYPE, &ckt, sizeof(ckt) },
        { CKA_VALUE, pkey, sizeof(pkey) },
        { CKA_TOKEN, &cFalse, sizeof(cFalse) },
        { CKA_ENCRYPT, &cTrue, sizeof(cTrue) },
        { CKA_DECRYPT, &cTrue, sizeof(cTrue) }
      };
      CK_ATTRIBUTE cgtmpl[] = {
        { CKA_CLASS, &ccls, sizeof(ccls) },
        { CKA_KEY_TYPE, &ckt, sizeof(ckt) },
        { CKA_VALUE_LEN, &cvlen, sizeof(cvlen) },
        { CKA_TOKEN, &cFalse, sizeof(cFalse) },
        { CKA_ENCRYPT, &cTrue, sizeof(cTrue) },
        { CKA_DECRYPT, &cTrue, sizeof(cTrue) }
      };
      CK_ATTRIBUTE cgtmplNoLen[] = {
        { CKA_CLASS, &ccls, sizeof(ccls) },
        { CKA_KEY_TYPE, &ckt, sizeof(ckt) },
        { CKA_TOKEN, &cFalse, sizeof(cFalse) },
        { CKA_ENCRYPT, &cTrue, sizeof(cTrue) },
        { CKA_DECRYPT, &cTrue, sizeof(cTrue) }
      };
      CHECKC(sizeof(csun) - 1 == 114, "sunscreen vector is 114 bytes");
      c20kg.mechanism = CKM_CHACHA20_KEY_GEN;
      c20kg.pParameter = NULL_PTR;
      c20kg.ulParameterLen = 0;
      rv = f->C_GenerateKey(esess, &c20kg, cgtmpl, 6, &c20gkey);
      CHECKC(rv == CKR_OK && c20gkey != 0, "CHACHA20 keygen ok");
      cvlen = 16;
      c20gkey = 0;
      rv = f->C_GenerateKey(esess, &c20kg, cgtmpl, 6, &c20gkey);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID,
             "CHACHA20 keygen off-width refused");
      cvlen = 32;
      rv = f->C_GenerateKey(esess, &c20kg, cgtmplNoLen, 5, &c20gkey);
      CHECKC(rv == CKR_TEMPLATE_INCOMPLETE,
             "CHACHA20 keygen missing length incomplete");
      rv = f->C_CreateObject(esess, ctmpl, 6, &c20key);
      CHECKC(rv == CKR_OK && c20key != 0, "CHACHA20 key imports");
      rv = f->C_CreateObject(esess, cptmpl, 6, &c20pkey);
      CHECKC(rv == CKR_OK && c20pkey != 0, "CHACHA20 poly key imports");
      c20p.pBlockCounter = ctr1;
      c20p.blockCounterBits = 32;
      c20p.pNonce = cnonce;
      c20p.ulNonceBits = 96;
      c20m.mechanism = CKM_CHACHA20;
      c20m.pParameter = &c20p;
      c20m.ulParameterLen = sizeof(c20p);
      rv = f->C_EncryptInit(esess, &c20m, c20key);
      CHECKC(rv == CKR_OK, "CHACHA20 EncryptInit ok");
      cctLen = sizeof(cct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) csun, 114, cct, &cctLen);
      CHECKC(rv == CKR_OK && cctLen == 114 &&
             memcmp(cct, c20ct, 114) == 0, "CHACHA20 RFC 2.4.2 KAT");
      rv = f->C_DecryptInit(esess, &c20m, c20key);
      CHECKC(rv == CKR_OK, "CHACHA20 DecryptInit ok");
      cptLen = sizeof(cpt);
      rv = f->C_Decrypt(esess, cct, cctLen, cpt, &cptLen);
      CHECKC(rv == CKR_OK && cptLen == 114 &&
             memcmp(cpt, csun, 114) == 0, "CHACHA20 decrypt recovers");
      c20p.pBlockCounter = ctr0;
      rv = f->C_EncryptInit(esess, &c20m, c20key);
      CHECKC(rv == CKR_OK, "CHACHA20 counter-0 init ok");
      cctLen = sizeof(cct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) csun, 114, cct, &cctLen);
      CHECKC(rv == CKR_OK && cctLen == 114 &&
             memcmp(cct, c20ct, 114) != 0,
             "CHACHA20 counter 0 differs");
      c20p.pBlockCounter = ctr1;
      c20pp.pNonce = pnonce;
      c20pp.ulNonceLen = 8 * sizeof(pnonce); /* bits, per the standard */
      c20pp.pAAD = paad;
      c20pp.ulAADLen = sizeof(paad);
      c20pm.mechanism = CKM_CHACHA20_POLY1305;
      c20pm.pParameter = &c20pp;
      c20pm.ulParameterLen = sizeof(c20pp);
      rv = f->C_EncryptInit(esess, &c20pm, c20pkey);
      CHECKC(rv == CKR_OK, "CHACHA20-POLY1305 EncryptInit ok");
      cctLen = sizeof(cct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) csun, 114, cct, &cctLen);
      CHECKC(rv == CKR_OK && cctLen == 130 &&
             memcmp(cct, c20pct, 114) == 0 &&
             memcmp(cct + 114, c20tag, 16) == 0,
             "CHACHA20-POLY1305 RFC 2.8.2 KAT");
      rv = f->C_DecryptInit(esess, &c20pm, c20pkey);
      CHECKC(rv == CKR_OK, "CHACHA20-POLY1305 DecryptInit ok");
      cptLen = sizeof(cpt);
      rv = f->C_Decrypt(esess, cct, cctLen, cpt, &cptLen);
      CHECKC(rv == CKR_OK && cptLen == 114 &&
             memcmp(cpt, csun, 114) == 0,
             "CHACHA20-POLY1305 decrypt recovers");
      c20pp.ulNonceLen = sizeof(pnonce);
      rv = f->C_EncryptInit(esess, &c20pm, c20pkey);
      CHECKC(rv == CKR_OK, "CHACHA20-POLY1305 byte-count nonce accepted");
      cptLen = sizeof(cpt);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) csun, 114, cpt, &cptLen);
      CHECKC(rv == CKR_OK && cptLen == 130 &&
             memcmp(cpt, c20pct, 114) == 0,
             "CHACHA20-POLY1305 byte-count nonce same bytes");
      c20pp.ulNonceLen = 16;
      rv = f->C_EncryptInit(esess, &c20pm, c20pkey);
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
             "CHACHA20-POLY1305 other nonce length refused");
      c20pp.ulNonceLen = 8 * sizeof(pnonce);
      cct[cctLen - 1] ^= 0x01;
      rv = f->C_DecryptInit(esess, &c20pm, c20pkey);
      CHECKC(rv == CKR_OK, "CHACHA20-POLY1305 DecryptInit for tamper ok");
      cptLen = sizeof(cpt);
      rv = f->C_Decrypt(esess, cct, cctLen, cpt, &cptLen);
      CHECKC(rv == CKR_ENCRYPTED_DATA_INVALID,
             "CHACHA20-POLY1305 tamper fails closed");
    }
    /* Non-AES block ciphers route identically: an imported ARIA-256
     * key (typed CKK_ARIA, verbatim value) drives ARIA-256-CBC while
     * the AES key object is refused by the key-type matrix. Runs
     * before the ragged check: a length-range denial keeps the
     * slot (later updates can repair it), so ragged goes last. */
    {
      CK_OBJECT_CLASS acls = CKO_SECRET_KEY;
      CK_KEY_TYPE arkt = CKK_ARIA;
      CK_BBOOL aFalse = CK_FALSE, aTrue = CK_TRUE;
      CK_BYTE akey[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
      };
      CK_ATTRIBUTE itmpl[] = {
        { CKA_CLASS, &acls, sizeof(acls) },
        { CKA_KEY_TYPE, &arkt, sizeof(arkt) },
        { CKA_VALUE, akey, sizeof(akey) },
        { CKA_TOKEN, &aFalse, sizeof(aFalse) },
        { CKA_ENCRYPT, &aTrue, sizeof(aTrue) },
        { CKA_DECRYPT, &aTrue, sizeof(aTrue) }
      };
      CK_OBJECT_HANDLE ario = 0;
      CK_MECHANISM am;
      am.mechanism = CKM_ARIA_CBC;
      am.pParameter = iv;
      am.ulParameterLen = sizeof(iv);
      rv = f->C_CreateObject(esess, itmpl, 6, &ario);
      CHECKC(rv == CKR_OK && ario != 0, "ARIA key imports");
      rv = f->C_EncryptInit(esess, &am, ekey);
      CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
             "ARIA-CBC EncryptInit with AES key refused");
      rv = f->C_EncryptInit(esess, &am, ario);
      CHECKC(rv == CKR_OK, "ARIA-CBC EncryptInit ok");
      ctLen = sizeof(ct);
      rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "0123456789ABCDEF", 16, ct,
                        &ctLen);
      CHECKC(rv == CKR_OK && ctLen == 16, "ARIA-CBC encrypt yields 16 bytes");
      rv = f->C_DecryptInit(esess, &am, ario);
      CHECKC(rv == CKR_OK, "ARIA-CBC DecryptInit ok");
      ptLen = sizeof(pt);
      rv = f->C_Decrypt(esess, ct, ctLen, pt, &ptLen);
      CHECKC(rv == CKR_OK && ptLen == 16 &&
                 memcmp(pt, "0123456789ABCDEF", 16) == 0,
             "ARIA-CBC decrypt recovers 16 bytes");
    }
    rv = f->C_EncryptInit(esess, &cm, ekey);
    CHECKC(rv == CKR_OK, "re-init for ragged");
    ctLen = sizeof(ct);
    rv = f->C_Encrypt(esess, (CK_BYTE_PTR) "abc", 3, ct, &ctLen);
    CHECKC(rv == CKR_DATA_LEN_RANGE, "ragged CBC encrypt refused");
    rv = f->C_CloseSession(esess);
    CHECKC(rv == CKR_OK, "crypt session closes");
  }
}
