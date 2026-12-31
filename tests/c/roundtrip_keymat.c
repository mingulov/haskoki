/* roundtrip_keymat.c: TLS/SP800 key-material legs (split of consumer_roundtrip.c, verbatim;
 * the driver calls roundtrip_keymat_legs() in the original position).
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

void roundtrip_keymat_legs(struct rt_fixture *fx, CK_SESSION_HANDLE sess) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  int isProxy = fx->isProxy;
  CK_RV rv;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
      {
        /* TLS key-material trio + SP800 additional keys. PMS
         * bytes 0..47, client random 0..31, server random
         * 32..63 (the oracle's constants); expected blocks are
         * the oracle-cross-checked PRF outputs. */
        CK_BYTE kpms[48], kcr[32], ksr[32];
        CK_BYTE kivc[16], kivs[16];
        CK_BYTE kgot[20];
        int ki, kok;
        CK_OBJECT_HANDLE kbase = 0;
        CK_OBJECT_CLASS kseccls = CKO_SECRET_KEY;
        CK_KEY_TYPE kgenkt = CKK_GENERIC_SECRET;
        CK_OBJECT_HANDLE kcm = 0, ksm = 0, kck = 0, ksk = 0;
        CK_OBJECT_HANDLE kph = 0;
        CK_MECHANISM km;
        CK_ATTRIBUTE kbaseT[] = {
          { CKA_CLASS, &kseccls, sizeof(kseccls) },
          { CKA_KEY_TYPE, &kgenkt, sizeof(kgenkt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_DERIVE, &yes, sizeof(yes) },
          { CKA_SENSITIVE, &no, sizeof(no) },
          { CKA_EXTRACTABLE, &yes, sizeof(yes) },
          { CKA_VALUE, kpms, sizeof(kpms) },
        };
        CK_ATTRIBUTE kdtmpl[] = {
          { CKA_CLASS, &kseccls, sizeof(kseccls) },
          { CKA_KEY_TYPE, &kgenkt, sizeof(kgenkt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_SENSITIVE, &no, sizeof(no) },
          { CKA_EXTRACTABLE, &yes, sizeof(yes) },
        };
        CK_ATTRIBUTE kg[] = { { CKA_VALUE, kgot, sizeof(kgot) } };
        static const CK_BYTE k10ck[16] = { 0xf3, 0x77, 0x1f, 0x99, 0xcf, 0x91, 0x85, 0x87, 0x48, 0xdc, 0x50, 0xed, 0x54, 0x0e, 0xdc, 0x39 };
        static const CK_BYTE k10sk[16] = { 0xef, 0xb0, 0x6a, 0x25, 0x6d, 0xcd, 0x4d, 0x9f, 0xfd, 0xf8, 0x72, 0x98, 0xf7, 0x2c, 0xf7, 0x00 };
        static const CK_BYTE k10ivc[16] = { 0xf5, 0x58, 0x5f, 0x14, 0xe9, 0xdb, 0x80, 0xe3, 0xaf, 0x1a, 0x7c, 0xcc, 0x2c, 0x21, 0x8d, 0x42 };
        static const CK_BYTE k10ivs[16] = { 0xb3, 0x6a, 0xa1, 0xa7, 0x58, 0x44, 0x98, 0xf7, 0x5e, 0xda, 0xca, 0x5b, 0xf8, 0xf8, 0x63, 0x28 };
        static const CK_BYTE k12cm[20] = { 0xfb, 0xe0, 0xdb, 0xb7, 0x1e, 0x90, 0x97, 0xfc, 0xfe, 0x64, 0x43, 0x17, 0xa1, 0x6d, 0x33, 0x4f, 0xac, 0x72, 0x1a, 0x5f };
        static const CK_BYTE k12sm[20] = { 0x82, 0x27, 0x30, 0x46, 0x8a, 0x36, 0x6a, 0x4e, 0xf2, 0xf2, 0x20, 0x68, 0x48, 0x09, 0x2b, 0x65, 0xca, 0x8b, 0x00, 0xc3 };
        static const CK_BYTE k12ck[16] = { 0x56, 0x74, 0x2c, 0xd5, 0xba, 0xe7, 0x0e, 0xd8, 0xac, 0x35, 0xe7, 0x09, 0x45, 0xa5, 0x30, 0x33 };
        static const CK_BYTE k12ivc[16] = { 0x2f, 0x25, 0x84, 0x95, 0x5a, 0x68, 0xb8, 0x7c, 0x9d, 0x19, 0x8c, 0xe2, 0xc5, 0x5c, 0x20, 0x4f };
        static const CK_BYTE k12ivs[16] = { 0x05, 0x3d, 0xdd, 0xc6, 0xf5, 0xce, 0x4f, 0x96, 0xc2, 0x42, 0xe8, 0xbb, 0x75, 0x8c, 0xd5, 0xfa };
        static const CK_BYTE kSafeCk[16] = { 0xfb, 0xe0, 0xdb, 0xb7, 0x1e, 0x90, 0x97, 0xfc, 0xfe, 0x64, 0x43, 0x17, 0xa1, 0x6d, 0x33, 0x4f };
        static const CK_BYTE kSafeSk[16] = { 0xac, 0x72, 0x1a, 0x5f, 0x82, 0x27, 0x30, 0x46, 0x8a, 0x36, 0x6a, 0x4e, 0xf2, 0xf2, 0x20, 0x68 };
        for (ki = 0; ki < 48; ki++) kpms[ki] = (CK_BYTE)ki;
        for (ki = 0; ki < 32; ki++) kcr[ki] = (CK_BYTE)ki;
        for (ki = 0; ki < 32; ki++) ksr[ki] = (CK_BYTE)(ki + 32);
        rv = f->C_CreateObject(sess, kbaseT, 7, &kbase);
        CHECKC(rv == CKR_OK && kbase != 0, "keymat base imports");
        if (!isProxy) {
          CK_SSL3_RANDOM_DATA ri10 = { kcr, 32, ksr, 32 };
          CK_SSL3_KEY_MAT_OUT out10;
          CK_SSL3_KEY_MAT_PARAMS p10;
          memset(&out10, 0, sizeof(out10));
          out10.pIVClient = kivc;
          out10.pIVServer = kivs;
          p10.ulMacSizeInBits = 0;
          p10.ulKeySizeInBits = 128;
          p10.ulIVSizeInBits = 128;
          p10.bIsExport = CK_FALSE;
          p10.RandomInfo = ri10;
          p10.pReturnedKeyMaterial = &out10;
          km.mechanism = CKM_TLS_KEY_AND_MAC_DERIVE;
          km.pParameter = &p10;
          km.ulParameterLen = sizeof(p10);
          rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, NULL);
          CHECKC(rv == CKR_OK, "tls10 keymat derives with NULL phKey");
          CHECKC(out10.hClientKey != 0 && out10.hServerKey != 0, "tls10 keys returned");
          CHECKC(out10.hClientMacSecret == 0 && out10.hServerMacSecret == 0, "tls10 mac0 creates no macs");
          kck = out10.hClientKey;
          ksk = out10.hServerKey;
          kg[0].pValue = kgot;
          kg[0].ulValueLen = sizeof(kgot);
          rv = f->C_GetAttributeValue(sess, kck, kg, 1);
          kok = rv == CKR_OK && kg[0].ulValueLen == 16 && memcmp(kgot, k10ck, 16) == 0;
          CHECKC(kok, "tls10 client key matches KAT");
          kg[0].ulValueLen = sizeof(kgot);
          rv = f->C_GetAttributeValue(sess, ksk, kg, 1);
          kok = rv == CKR_OK && kg[0].ulValueLen == 16 && memcmp(kgot, k10sk, 16) == 0;
          CHECKC(kok, "tls10 server key matches KAT");
          CHECKC(memcmp(kivc, k10ivc, 16) == 0, "tls10 client IV matches KAT");
          CHECKC(memcmp(kivs, k10ivs, 16) == 0, "tls10 server IV matches KAT");
          /* A non-NULL phKey is accepted and zeroed (no
           * primary key exists for these rows). */
          kph = 99;
          memset(&out10, 0, sizeof(out10));
          out10.pIVClient = kivc;
          out10.pIVServer = kivs;
          rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, &kph);
          CHECKC(rv == CKR_OK && kph == 0, "tls10 non-NULL phKey zeroed");
          f->C_DestroyObject(sess, out10.hClientKey);
          f->C_DestroyObject(sess, out10.hServerKey);
          /* A template VALUE_LEN that is not the length of the
           * write keys refuses. */
          {
            CK_ULONG klen = 8;
            CK_ATTRIBUTE kbad[] = {
              { CKA_CLASS, &kseccls, sizeof(kseccls) },
              { CKA_KEY_TYPE, &kgenkt, sizeof(kgenkt) },
              { CKA_VALUE_LEN, &klen, sizeof(klen) },
              { CKA_TOKEN, &no, sizeof(no) },
              { CKA_SENSITIVE, &no, sizeof(no) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
            };
            memset(&out10, 0, sizeof(out10));
            out10.pIVClient = kivc;
            out10.pIVServer = kivs;
            rv = f->C_DeriveKey(sess, &km, kbase, kbad, 6, NULL);
            CHECKC(rv == CKR_TEMPLATE_INCONSISTENT, "keymat template length refused");
          }
          /* Protection differing from the base refuses (the
           * oracle's template-conflict leg). */
          {
            CK_ATTRIBUTE kconf[] = {
              { CKA_CLASS, &kseccls, sizeof(kseccls) },
              { CKA_KEY_TYPE, &kgenkt, sizeof(kgenkt) },
              { CKA_SENSITIVE, &yes, sizeof(yes) },
              { CKA_EXTRACTABLE, &yes, sizeof(yes) },
              { CKA_TOKEN, &no, sizeof(no) },
            };
            memset(&out10, 0, sizeof(out10));
            out10.pIVClient = kivc;
            out10.pIVServer = kivs;
            rv = f->C_DeriveKey(sess, &km, kbase, kconf, 5, NULL);
            CHECKC(rv == CKR_TEMPLATE_INCONSISTENT, "keymat protection conflict refused");
          }
          /* Export refuses typed. */
          p10.bIsExport = CK_TRUE;
          memset(&out10, 0, sizeof(out10));
          out10.pIVClient = kivc;
          out10.pIVServer = kivs;
          rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, NULL);
          CHECKC(rv == CKR_ARGUMENTS_BAD, "keymat export refused");
          rv = f->C_DestroyObject(sess, kck);
          CHECKC(rv == CKR_OK, "tls10 client key destroyed");
          rv = f->C_DestroyObject(sess, ksk);
          CHECKC(rv == CKR_OK, "tls10 server key destroyed");
          /* NSS says the length of the write keys in the
           * template of each key block. */
          {
            static const CK_MECHANISM_TYPE nm[] = {
              CKM_SSL3_KEY_AND_MAC_DERIVE, CKM_TLS_KEY_AND_MAC_DERIVE, CKM_TLS12_KEY_AND_MAC_DERIVE,
              CKM_TLS12_KEY_SAFE_DERIVE };
            static const struct { CK_KEY_TYPE type; CK_ULONG len, mac; } nk[] = {
              { CKK_AES, 16, 0 }, { CKK_AES, 32, 20 }, { CKK_DES3, 24, 20 } };
            size_t mi, ni;
            for (mi = 0; mi < sizeof(nm) / sizeof(nm[0]); mi++)
              for (ni = 0; ni < sizeof(nk) / sizeof(nk[0]); ni++) {
                CK_KEY_TYPE ntype = nk[ni].type;
                CK_ULONG nlen = nk[ni].len, got = 0;
                CK_ATTRIBUTE nt[] = {
                  { CKA_CLASS, &kseccls, sizeof(kseccls) },
                  { CKA_KEY_TYPE, &ntype, sizeof(ntype) },
                  { CKA_VALUE_LEN, &nlen, sizeof(nlen) },
                  { CKA_ENCRYPT, &yes, sizeof(yes) },
                };
                CK_ATTRIBUTE ng = { CKA_VALUE_LEN, &got, sizeof(got) };
                CK_TLS12_KEY_MAT_PARAMS np;
                memset(&np, 0, sizeof(np));
                memset(&out10, 0, sizeof(out10));
                np.ulMacSizeInBits = nk[ni].mac * 8;
                np.ulKeySizeInBits = nlen * 8;
                np.RandomInfo = ri10;
                np.pReturnedKeyMaterial = &out10;
                np.prfHashMechanism = CKM_SHA256;
                km.mechanism = nm[mi];
                km.pParameter = &np;
                km.ulParameterLen = mi < 2 ? sizeof(CK_SSL3_KEY_MAT_PARAMS) : sizeof(np);
                rv = f->C_DeriveKey(sess, &km, kbase, nt, 4, NULL);
                CHECKC(rv == CKR_OK, "keymat with the length of the write keys derives");
                if (rv != CKR_OK) continue;
                if (ntype == CKK_AES) {
                  rv = f->C_GetAttributeValue(sess, out10.hServerKey, &ng, 1);
                  CHECKC(rv == CKR_OK && got == nlen, "write key has the length");
                }
                if (nk[ni].mac) {
                  rv = f->C_GetAttributeValue(sess, out10.hServerMacSecret, &ng, 1);
                  CHECKC(rv == CKR_OK && got == nk[ni].mac, "mac secret keeps its own length");
                  f->C_DestroyObject(sess, out10.hClientMacSecret);
                  f->C_DestroyObject(sess, out10.hServerMacSecret);
                }
                f->C_DestroyObject(sess, out10.hClientKey);
                f->C_DestroyObject(sess, out10.hServerKey);
                nlen = 20;
                rv = f->C_DeriveKey(sess, &km, kbase, nt, 4, NULL);
                CHECKC(rv == CKR_TEMPLATE_INCONSISTENT, "keymat with the length of the mac refused");
              }
          }
        } else {
          /* The pinned shim models ssl3_key_mat for 0x3e1 /
           * 0x3e3 only: 0x376 has no entry (mechanism_
           * params_default.toml) and arrives as unmodeled
           * Raw, refused at the FFI boundary. The dummy
           * phKey is load-bearing: the shim rejects a NULL
           * phKey with ARGUMENTS_BAD before modeling
           * params, so only a non-NULL slot observes the
           * 0x71 refusal. */
          CK_SSL3_RANDOM_DATA ri10 = { kcr, 32, ksr, 32 };
          CK_SSL3_KEY_MAT_OUT out10;
          CK_SSL3_KEY_MAT_PARAMS p10;
          memset(&out10, 0, sizeof(out10));
          out10.pIVClient = kivc;
          out10.pIVServer = kivs;
          p10.ulMacSizeInBits = 0;
          p10.ulKeySizeInBits = 128;
          p10.ulIVSizeInBits = 128;
          p10.bIsExport = CK_FALSE;
          p10.RandomInfo = ri10;
          p10.pReturnedKeyMaterial = &out10;
          km.mechanism = CKM_TLS_KEY_AND_MAC_DERIVE;
          km.pParameter = &p10;
          km.ulParameterLen = sizeof(p10);
          kph = 0;
          rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, &kph);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "proxied tls10 keymat refused at shim");
        }
        {
          /* TLS 1.2 rows in both topologies: the shim models
           * the key-mat shape for 0x3e1/0x3e3. */
          CK_SSL3_RANDOM_DATA ri12 = { kcr, 32, ksr, 32 };
          CK_SSL3_KEY_MAT_OUT out12;
          CK_TLS12_KEY_MAT_PARAMS p12;
          memset(&out12, 0, sizeof(out12));
          out12.pIVClient = kivc;
          out12.pIVServer = kivs;
          p12.ulMacSizeInBits = 160;
          p12.ulKeySizeInBits = 128;
          p12.ulIVSizeInBits = 128;
          p12.bIsExport = CK_FALSE;
          p12.RandomInfo = ri12;
          p12.pReturnedKeyMaterial = &out12;
          p12.prfHashMechanism = CKM_SHA256;
          km.mechanism = CKM_TLS12_KEY_AND_MAC_DERIVE;
          km.pParameter = &p12;
          km.ulParameterLen = sizeof(p12);
          rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, isProxy ? &kph : NULL);
          CHECKC(rv == CKR_OK, "tls12 keymat derives");
          kcm = out12.hClientMacSecret;
          ksm = out12.hServerMacSecret;
          kck = out12.hClientKey;
          ksk = out12.hServerKey;
          CHECKC(kcm != 0 && ksm != 0 && kck != 0 && ksk != 0, "tls12 four keys returned");
          /* v0.2.0: OUT-struct embedded handles enter the
           * proxy's handle map (a48b60b left them unmapped,
           * reads 0x82); proxied reads + KATs match direct
           * (R5 rv evidence), IV checks hoisted from the old
           * proxied-only branch. */
          CHECKC(memcmp(kivc, k12ivc, 16) == 0, "tls12 client IV matches KAT");
          CHECKC(memcmp(kivs, k12ivs, 16) == 0, "tls12 server IV matches KAT");
          kg[0].pValue = kgot;
          kg[0].ulValueLen = sizeof(kgot);
          rv = f->C_GetAttributeValue(sess, kcm, kg, 1);
          kok = rv == CKR_OK && kg[0].ulValueLen == 20 && memcmp(kgot, k12cm, 20) == 0;
          CHECKC(kok, "tls12 client mac matches KAT");
          kg[0].ulValueLen = sizeof(kgot);
          rv = f->C_GetAttributeValue(sess, ksm, kg, 1);
          kok = rv == CKR_OK && kg[0].ulValueLen == 20 && memcmp(kgot, k12sm, 20) == 0;
          CHECKC(kok, "tls12 server mac matches KAT");
          kg[0].ulValueLen = sizeof(kgot);
          rv = f->C_GetAttributeValue(sess, kck, kg, 1);
          kok = rv == CKR_OK && kg[0].ulValueLen == 16 && memcmp(kgot, k12ck, 16) == 0;
          CHECKC(kok, "tls12 client key matches KAT");
          /* KEY_SAFE: same keys, no IVs produced. */
          {
            CK_SSL3_KEY_MAT_OUT outs;
            CK_TLS12_KEY_MAT_PARAMS ps;
            memset(&outs, 0, sizeof(outs));
            ps.ulMacSizeInBits = 0;
            ps.ulKeySizeInBits = 128;
            ps.ulIVSizeInBits = 0;
            ps.bIsExport = CK_FALSE;
            ps.RandomInfo = ri12;
            ps.pReturnedKeyMaterial = &outs;
            ps.prfHashMechanism = CKM_SHA256;
            km.mechanism = CKM_TLS12_KEY_SAFE_DERIVE;
            km.pParameter = &ps;
            km.ulParameterLen = sizeof(ps);
            rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, isProxy ? &kph : NULL);
            CHECKC(rv == CKR_OK, "key-safe derives");
            CHECKC(outs.hClientKey != 0 && outs.hServerKey != 0, "key-safe keys returned");
            /* v0.2.0: embedded handles mapped (see tls12). */
            kg[0].pValue = kgot;
            kg[0].ulValueLen = sizeof(kgot);
            rv = f->C_GetAttributeValue(sess, outs.hClientKey, kg, 1);
            kok = rv == CKR_OK && kg[0].ulValueLen == 16 && memcmp(kgot, kSafeCk, 16) == 0;
            CHECKC(kok, "key-safe client key matches KAT");
            kg[0].ulValueLen = sizeof(kgot);
            rv = f->C_GetAttributeValue(sess, outs.hServerKey, kg, 1);
            kok = rv == CKR_OK && kg[0].ulValueLen == 16 && memcmp(kgot, kSafeSk, 16) == 0;
            CHECKC(kok, "key-safe server key matches KAT");
            f->C_DestroyObject(sess, outs.hClientKey);
            f->C_DestroyObject(sess, outs.hServerKey);
          }
          /* KEY_SAFE with a nonzero IV size: the size is
           * ignored (v3.2 section 6.40.7) - the derive succeeds and
           * the IV buffers keep their sentinels. */
          {
            CK_BYTE ksivc[16], ksivs[16];
            CK_BYTE wantc[16], wants[16];
            CK_SSL3_KEY_MAT_OUT outs;
            CK_TLS12_KEY_MAT_PARAMS ps;
            memset(ksivc, 0xA5, sizeof(ksivc));
            memset(ksivs, 0x5A, sizeof(ksivs));
            memset(wantc, 0xA5, sizeof(wantc));
            memset(wants, 0x5A, sizeof(wants));
            memset(&outs, 0, sizeof(outs));
            outs.pIVClient = ksivc;
            outs.pIVServer = ksivs;
            ps.ulMacSizeInBits = 0;
            ps.ulKeySizeInBits = 128;
            ps.ulIVSizeInBits = 128;
            ps.bIsExport = CK_FALSE;
            ps.RandomInfo = ri12;
            ps.pReturnedKeyMaterial = &outs;
            ps.prfHashMechanism = CKM_SHA256;
            km.mechanism = CKM_TLS12_KEY_SAFE_DERIVE;
            km.pParameter = &ps;
            km.ulParameterLen = sizeof(ps);
            rv = f->C_DeriveKey(sess, &km, kbase, kdtmpl, 5, isProxy ? &kph : NULL);
            CHECKC(rv == CKR_OK, "key-safe ignores iv size");
            CHECKC(outs.hClientKey != 0 && outs.hServerKey != 0, "key-safe iv128 keys returned");
            CHECKC(memcmp(ksivc, wantc, 16) == 0, "key-safe client IV untouched");
            CHECKC(memcmp(ksivs, wants, 16) == 0, "key-safe server IV untouched");
            if (!isProxy) {
              kg[0].pValue = kgot;
              kg[0].ulValueLen = sizeof(kgot);
              rv = f->C_GetAttributeValue(sess, outs.hClientKey, kg, 1);
              kok = rv == CKR_OK && kg[0].ulValueLen == 16 && memcmp(kgot, kSafeCk, 16) == 0;
              CHECKC(kok, "key-safe iv128 client key matches KAT");
              f->C_DestroyObject(sess, outs.hClientKey);
              f->C_DestroyObject(sess, outs.hServerKey);
            }
          }
          /* v0.2.0: embedded handles mapped (see tls12). */
          rv = f->C_DestroyObject(sess, kcm);
          CHECKC(rv == CKR_OK, "tls12 mac destroyed");
          f->C_DestroyObject(sess, ksm);
          f->C_DestroyObject(sess, kck);
          f->C_DestroyObject(sess, ksk);
        }
        {
          /* SSL3 quintet (11n): master rows derive KAT-exact in
           * both topologies (the shim models
           * ssl3_master_key_derive natively for 0x371/0x373);
           * keymat derives KAT-exact in both topologies (the
           * shim models ssl3_key_mat natively for 0x372):
           * direct with NULL phKey, proxied with a dummy
           * slot; v0.2.0 maps the OUT-struct embedded
           * handles (a48b60b left them unmapped, reads 0x82).
           * MACs sign KAT-exact in both topologies
           * (mac_general override, bit lengths; embedded
           * lists 0x380/0x381 under NULL params). */
          CK_BYTE spms[48], sdh[32], scr[28], ssr[28];
          CK_BYTE sgot[48], skgot[32];
          CK_OBJECT_CLASS sseccls = CKO_SECRET_KEY;
          CK_KEY_TYPE sgenkt = CKK_GENERIC_SECRET;
          CK_BBOOL syes = CK_TRUE, sno = CK_FALSE;
          CK_ULONG sv48 = 48;
          CK_VERSION sver;
          CK_OBJECT_HANDLE sbase = 0, sdhb = 0, smst = 0, smdh = 0;
          CK_MECHANISM smm;
          CK_SSL3_MASTER_KEY_DERIVE_PARAMS smp;
          CK_SSL3_RANDOM_DATA sri;
          CK_BYTE smwant[48] = {
            0xfa,0xf3,0xf2,0x03,0x43,0xe5,0x3b,0xd6,
            0xb6,0xd8,0x1b,0x36,0x42,0xa2,0xf7,0x8a,
            0x64,0xe1,0xb5,0x83,0x7a,0xac,0xe5,0xb9,
            0xce,0x41,0xe8,0xe1,0x4f,0xf1,0x14,0x0d,
            0x39,0x08,0xba,0xc0,0x2e,0x5a,0xfe,0x34,
            0x65,0x26,0x44,0xa9,0x0d,0xbb,0x5f,0x59
          };
          CK_BYTE smdhwant[48] = {
            0x15,0x9c,0xe4,0x6f,0xa9,0x01,0xe7,0x0e,
            0x79,0xd3,0x51,0x59,0x9f,0xd2,0x4c,0xdc,
            0x5e,0x98,0xc7,0xdb,0x79,0x21,0x97,0x2a,
            0xa8,0xc6,0x71,0x51,0x65,0x7a,0xa8,0x92,
            0x32,0xe3,0xb0,0x1d,0x3f,0xb0,0x95,0x84,
            0xbf,0xd6,0x78,0xb5,0x2b,0x31,0xe3,0x02
          };
          CK_ATTRIBUTE sbaseT[] = {
            { CKA_CLASS, &sseccls, sizeof(sseccls) },
            { CKA_KEY_TYPE, &sgenkt, sizeof(sgenkt) },
            { CKA_TOKEN, &sno, sizeof(sno) },
            { CKA_DERIVE, &syes, sizeof(syes) },
            { CKA_VALUE, spms, sizeof(spms) },
          };
          CK_ATTRIBUTE sdhT[] = {
            { CKA_CLASS, &sseccls, sizeof(sseccls) },
            { CKA_KEY_TYPE, &sgenkt, sizeof(sgenkt) },
            { CKA_TOKEN, &sno, sizeof(sno) },
            { CKA_DERIVE, &syes, sizeof(syes) },
            { CKA_VALUE, sdh, sizeof(sdh) },
          };
          CK_ATTRIBUTE smtmpl[] = {
            { CKA_CLASS, &sseccls, sizeof(sseccls) },
            { CKA_KEY_TYPE, &sgenkt, sizeof(sgenkt) },
            { CKA_VALUE_LEN, &sv48, sizeof(sv48) },
            { CKA_TOKEN, &sno, sizeof(sno) },
            { CKA_SENSITIVE, &sno, sizeof(sno) },
            { CKA_EXTRACTABLE, &syes, sizeof(syes) },
            { CKA_DERIVE, &syes, sizeof(syes) },
          };
          CK_ATTRIBUTE smget[] = { { CKA_VALUE, sgot, sizeof(sgot) } };
          int si;
          for (si = 0; si < 48; si++) spms[si] = (CK_BYTE)si;
          spms[0] = 0x03; spms[1] = 0x00;
          for (si = 0; si < 32; si++) sdh[si] = (CK_BYTE)si;
          for (si = 0; si < 28; si++) scr[si] = (CK_BYTE)si;
          for (si = 0; si < 28; si++) ssr[si] = (CK_BYTE)(si + 28);
          sver.major = 3; sver.minor = 0;
          rv = f->C_CreateObject(sess, sbaseT, 5, &sbase);
          CHECKC(rv == CKR_OK && sbase != 0, "ssl3 base imports");
          rv = f->C_CreateObject(sess, sdhT, 5, &sdhb);
          CHECKC(rv == CKR_OK && sdhb != 0, "ssl3 dh base imports");
          sri.pClientRandom = scr;
          sri.ulClientRandomLen = sizeof(scr);
          sri.pServerRandom = ssr;
          sri.ulServerRandomLen = sizeof(ssr);
          smp.RandomInfo = sri;
          smp.pVersion = &sver;
          smm.mechanism = CKM_SSL3_MASTER_KEY_DERIVE;
          smm.pParameter = &smp;
          smm.ulParameterLen = sizeof(smp);
          rv = f->C_DeriveKey(sess, &smm, sbase, smtmpl, 7, &smst);
          CHECKC(rv == CKR_OK && smst != 0, "ssl3 master derives");
          smget[0].ulValueLen = sizeof(sgot);
          rv = f->C_GetAttributeValue(sess, smst, smget, 1);
          CHECKC(rv == CKR_OK && smget[0].ulValueLen == 48 &&
                     memcmp(sgot, smwant, 48) == 0,
                 "ssl3 master matches KAT bytes");
          smp.pVersion = NULL;
          smm.mechanism = CKM_SSL3_MASTER_KEY_DERIVE_DH;
          rv = f->C_DeriveKey(sess, &smm, sdhb, smtmpl, 7, &smdh);
          CHECKC(rv == CKR_OK && smdh != 0, "ssl3 dh master derives");
          smget[0].ulValueLen = sizeof(sgot);
          rv = f->C_GetAttributeValue(sess, smdh, smget, 1);
          CHECKC(rv == CKR_OK && smget[0].ulValueLen == 48 &&
                     memcmp(sgot, smdhwant, 48) == 0,
                 "ssl3 dh master matches KAT bytes");
          f->C_DestroyObject(sess, smdh);
          {
            CK_BYTE scm[16] = {
              0x69,0x8e,0x32,0x65,0x82,0x53,0x26,0xfd,
              0xf5,0x74,0x44,0xe2,0xb1,0xe4,0x50,0x64
            };
            CK_BYTE ssm[16] = {
              0xcc,0xeb,0x12,0x67,0xb8,0x4f,0x81,0xe1,
              0x4a,0x1c,0xe6,0xc2,0xd9,0x69,0x60,0x31
            };
            CK_BYTE sck[16] = {
              0xf9,0xef,0xaf,0x9d,0x8e,0x27,0x95,0x5f,
              0x63,0x8b,0xda,0x4d,0x0d,0xf1,0xd6,0xab
            };
            CK_BYTE ssk[16] = {
              0x0e,0xca,0x6d,0xcc,0xab,0xd2,0x9f,0xdf,
              0xf2,0x01,0xda,0x98,0x98,0x70,0xbc,0xea
            };
            CK_BYTE svc[16] = {
              0x08,0x3e,0xa2,0xe0,0x73,0x85,0xc9,0x58,
              0x0f,0x7c,0xf0,0x1d,0xb3,0x5d,0x0a,0x20
            };
            CK_BYTE svs[16] = {
              0xe6,0x01,0x71,0x9a,0x5c,0x2a,0x08,0x8b,
              0xd3,0x47,0x84,0x36,0xd4,0x2f,0xe5,0x69
            };
            CK_BYTE skivc[16], skivs[16];
            CK_SSL3_KEY_MAT_OUT sout;
            CK_SSL3_KEY_MAT_PARAMS skp;
            CK_MECHANISM skm;
            CK_OBJECT_HANDLE skph = 0;
            CK_ATTRIBUTE skdtmpl[] = {
              { CKA_CLASS, &sseccls, sizeof(sseccls) },
              { CKA_KEY_TYPE, &sgenkt, sizeof(sgenkt) },
              { CKA_TOKEN, &sno, sizeof(sno) },
              { CKA_SENSITIVE, &sno, sizeof(sno) },
              { CKA_EXTRACTABLE, &syes, sizeof(syes) },
            };
            CK_ATTRIBUTE skg[] = { { CKA_VALUE, skgot, sizeof(skgot) } };
            int sok;
            memset(&sout, 0, sizeof(sout));
            sout.pIVClient = skivc;
            sout.pIVServer = skivs;
            skp.ulMacSizeInBits = 128;
            skp.ulKeySizeInBits = 128;
            skp.ulIVSizeInBits = 128;
            skp.bIsExport = CK_FALSE;
            skp.RandomInfo = sri;
            skp.pReturnedKeyMaterial = &sout;
            skm.mechanism = CKM_SSL3_KEY_AND_MAC_DERIVE;
            skm.pParameter = &skp;
            skm.ulParameterLen = sizeof(skp);
            rv = f->C_DeriveKey(sess, &skm, smst, skdtmpl, 5, isProxy ? &skph : NULL);
            CHECKC(rv == CKR_OK, "ssl3 keymat derives");
            CHECKC(sout.hClientMacSecret != 0 && sout.hServerMacSecret != 0 &&
                       sout.hClientKey != 0 && sout.hServerKey != 0,
                   "ssl3 four keys returned");
            /* v0.2.0: embedded handles mapped (see tls12). */
            skg[0].ulValueLen = sizeof(skgot);
            rv = f->C_GetAttributeValue(sess, sout.hClientMacSecret, skg, 1);
            sok = rv == CKR_OK && skg[0].ulValueLen == 16 &&
                  memcmp(skgot, scm, 16) == 0;
            CHECKC(sok, "ssl3 client mac matches KAT");
            skg[0].ulValueLen = sizeof(skgot);
            rv = f->C_GetAttributeValue(sess, sout.hServerMacSecret, skg, 1);
            sok = rv == CKR_OK && skg[0].ulValueLen == 16 &&
                  memcmp(skgot, ssm, 16) == 0;
            CHECKC(sok, "ssl3 server mac matches KAT");
            skg[0].ulValueLen = sizeof(skgot);
            rv = f->C_GetAttributeValue(sess, sout.hClientKey, skg, 1);
            sok = rv == CKR_OK && skg[0].ulValueLen == 16 &&
                  memcmp(skgot, sck, 16) == 0;
            CHECKC(sok, "ssl3 client key matches KAT");
            skg[0].ulValueLen = sizeof(skgot);
            rv = f->C_GetAttributeValue(sess, sout.hServerKey, skg, 1);
            sok = rv == CKR_OK && skg[0].ulValueLen == 16 &&
                  memcmp(skgot, ssk, 16) == 0;
            CHECKC(sok, "ssl3 server key matches KAT");
            CHECKC(memcmp(skivc, svc, 16) == 0, "ssl3 client IV matches KAT");
            CHECKC(memcmp(skivs, svs, 16) == 0, "ssl3 server IV matches KAT");
            f->C_DestroyObject(sess, sout.hClientMacSecret);
            f->C_DestroyObject(sess, sout.hServerMacSecret);
            f->C_DestroyObject(sess, sout.hClientKey);
            f->C_DestroyObject(sess, sout.hServerKey);
          }
          {
            CK_BYTE smkey[16], smmsg[] = "test handshake data";
            CK_ULONG smbits;
            CK_MECHANISM smec;
            CK_BYTE smout[20];
            CK_ULONG smoutlen;
            CK_BYTE smd5[16] = {
              0xf8,0xad,0xc4,0xaa,0x29,0x94,0xad,0x22,
              0x96,0xec,0x75,0x9d,0x1a,0x32,0x1b,0x0b
            };
            CK_BYTE smsha[20] = {
              0xd5,0x0a,0xea,0xde,0xf9,0xad,0x76,0x78,
              0x02,0x8f,0x41,0x88,0xd0,0x59,0x89,0xfc,
              0x86,0x9e,0x57,0xca
            };
            CK_OBJECT_HANDLE smkeyh = 0;
            CK_ATTRIBUTE smkeyT[] = {
              { CKA_CLASS, &sseccls, sizeof(sseccls) },
              { CKA_KEY_TYPE, &sgenkt, sizeof(sgenkt) },
              { CKA_TOKEN, &sno, sizeof(sno) },
              { CKA_SIGN, &syes, sizeof(syes) },
              { CKA_VERIFY, &syes, sizeof(syes) },
              { CKA_VALUE, smkey, sizeof(smkey) },
            };
            for (si = 0; si < 16; si++) smkey[si] = (CK_BYTE)si;
            rv = f->C_CreateObject(sess, smkeyT, 6, &smkeyh);
            CHECKC(rv == CKR_OK && smkeyh != 0, "ssl3 mac key imports");
            smbits = 8; /* bytes */
            smec.mechanism = CKM_SSL3_MD5_MAC;
            smec.pParameter = &smbits;
            smec.ulParameterLen = sizeof(smbits);
            rv = f->C_SignInit(sess, &smec, smkeyh);
            CHECKC(rv == CKR_OK, "ssl3 md5 init ok");
            smoutlen = sizeof(smout);
            rv = f->C_Sign(sess, smmsg, sizeof(smmsg) - 1, smout, &smoutlen);
            CHECKC(rv == CKR_OK && smoutlen == 8 && memcmp(smout, smd5, 8) == 0,
                   "ssl3 md5 matches KAT bytes");
            smec.mechanism = CKM_SSL3_SHA1_MAC;
            rv = f->C_SignInit(sess, &smec, smkeyh);
            CHECKC(rv == CKR_OK, "ssl3 sha1 init ok");
            smoutlen = sizeof(smout);
            rv = f->C_Sign(sess, smmsg, sizeof(smmsg) - 1, smout, &smoutlen);
            CHECKC(rv == CKR_OK && smoutlen == 8 && memcmp(smout, smsha, 8) == 0,
                   "ssl3 sha1 matches KAT bytes");
            f->C_DestroyObject(sess, smkeyh);
            {
              CK_KEY_TYPE smaes = CKK_AES;
              smkeyT[1].pValue = &smaes;
              smkeyh = 0;
              rv = f->C_CreateObject(sess, smkeyT, 6, &smkeyh);
              CHECKC(rv == CKR_OK && smkeyh != 0, "aes key with sign imports");
              smec.mechanism = CKM_SSL3_MD5_MAC;
              CHECKC(f->C_SignInit(sess, &smec, smkeyh) ==
                     CKR_KEY_TYPE_INCONSISTENT, "ssl3 md5 refuses an aes key");
              CHECKC(f->C_VerifyInit(sess, &smec, smkeyh) ==
                     CKR_KEY_TYPE_INCONSISTENT, "ssl3 md5 verify refuses an aes key");
              smec.mechanism = CKM_SSL3_SHA1_MAC;
              CHECKC(f->C_SignInit(sess, &smec, smkeyh) ==
                     CKR_KEY_TYPE_INCONSISTENT, "ssl3 sha1 refuses an aes key");
              CHECKC(f->C_VerifyInit(sess, &smec, smkeyh) ==
                     CKR_KEY_TYPE_INCONSISTENT, "ssl3 sha1 verify refuses an aes key");
              f->C_DestroyObject(sess, smkeyh);
              smkeyT[1].pValue = &sgenkt;
            }
          }
          f->C_DestroyObject(sess, sbase);
          f->C_DestroyObject(sess, sdhb);
          f->C_DestroyObject(sess, smst);
        }
        {
          /* 11o serve quintet, both topologies: RSA-X9.31 raw and
           * SHA-1 rows roundtrip over a generated RSA-2048 pair
           * (off-rule digest lengths refuse
           * CKR_MECHANISM_INVALID); Poly1305 tags KAT-exact;
           * DH-PKCS parameter generation lands readable domain
           * parameters; EC extra-bits keygen mints a signing
           * pair. */
          CK_OBJECT_CLASS opcls = CKO_PUBLIC_KEY;
          CK_OBJECT_CLASS oscls = CKO_PRIVATE_KEY;
          CK_OBJECT_CLASS ockcls = CKO_SECRET_KEY;
          CK_OBJECT_CLASS odcls = CKO_DOMAIN_PARAMETERS;
          CK_KEY_TYPE orkt = CKK_RSA;
          CK_KEY_TYPE oect = CKK_EC;
          CK_KEY_TYPE opkt = CKK_POLY1305;
          CK_KEY_TYPE odht = CKK_DH;
          CK_ULONG obits = 2048;
          CK_ULONG oprm = 1024;
          CK_ULONG osub = 160;
          CK_BBOOL oyes = CK_TRUE, ono = CK_FALSE;
          CK_OBJECT_HANDLE opub = 0, opriv = 0, omkey = 0, oparm = 0;
          CK_OBJECT_HANDLE oepub = 0, oepriv = 0;
          CK_MECHANISM omm;
          CK_ULONG osiglen;
          CK_BYTE osig[512];
          CK_BYTE odig[32];
          CK_BYTE odig28[28];
          CK_BYTE opmsg[] = "Poly1305 KAT message, second vector";
          CK_BYTE opkey[32] = {
            0x60,0xae,0x20,0xbd,0x93,0x02,0xae,0xa3,0x4c,0xaf,0xbc,0x62,0x00,0x11,0xe1,0x7b,
            0x77,0x74,0xe9,0x77,0x64,0xb9,0xbb,0x6e,0x03,0x5f,0xfb,0x2b,0x8b,0x63,0xbe,0x9f
          };
          CK_BYTE optag[16] = {
            0xf7,0x0a,0x35,0x0e,0xd7,0x94,0xa7,0xe0,0x66,0x0b,0xba,0x76,0x38,0xf5,0xa6,0xd2
          };
          CK_BYTE ogot[16];
          CK_ATTRIBUTE opubT[] = {
            { CKA_CLASS, &opcls, sizeof(opcls) },
            { CKA_KEY_TYPE, &orkt, sizeof(orkt) },
            { CKA_MODULUS_BITS, &obits, sizeof(obits) },
            { CKA_TOKEN, &ono, sizeof(ono) },
            { CKA_VERIFY, &oyes, sizeof(oyes) }
          };
          CK_ATTRIBUTE oprivT[] = {
            { CKA_CLASS, &oscls, sizeof(oscls) },
            { CKA_KEY_TYPE, &orkt, sizeof(orkt) },
            { CKA_TOKEN, &ono, sizeof(ono) },
            { CKA_SIGN, &oyes, sizeof(oyes) }
          };
          CK_ATTRIBUTE omkT[] = {
            { CKA_CLASS, &ockcls, sizeof(ockcls) },
            { CKA_KEY_TYPE, &opkt, sizeof(opkt) },
            { CKA_TOKEN, &ono, sizeof(ono) },
            { CKA_SIGN, &oyes, sizeof(oyes) },
            { CKA_VERIFY, &oyes, sizeof(oyes) },
            { CKA_VALUE, opkey, sizeof(opkey) }
          };
          CK_ATTRIBUTE oparT[] = {
            { CKA_CLASS, &odcls, sizeof(odcls) },
            { CKA_KEY_TYPE, &odht, sizeof(odht) },
            { CKA_PRIME_BITS, &oprm, sizeof(oprm) },
            { CKA_SUBPRIME_BITS, &osub, sizeof(osub) },
            { CKA_TOKEN, &ono, sizeof(ono) }
          };
          CK_BYTE oprime[128];
          CK_ATTRIBUTE oget[] = { { CKA_PRIME, oprime, sizeof(oprime) } };
          static const CK_BYTE op256[] = {
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
          };
          CK_ATTRIBUTE oepubT[] = {
            { CKA_CLASS, &opcls, sizeof(opcls) },
            { CKA_KEY_TYPE, &oect, sizeof(oect) },
            { CKA_EC_PARAMS, (CK_VOID_PTR)op256, sizeof(op256) },
            { CKA_TOKEN, &ono, sizeof(ono) },
            { CKA_VERIFY, &oyes, sizeof(oyes) }
          };
          CK_ATTRIBUTE oeprivT[] = {
            { CKA_CLASS, &oscls, sizeof(oscls) },
            { CKA_KEY_TYPE, &oect, sizeof(oect) },
            { CKA_TOKEN, &ono, sizeof(ono) },
            { CKA_SIGN, &oyes, sizeof(oyes) }
          };
          int oi;
          for (oi = 0; oi < 32; oi++) odig[oi] = (CK_BYTE)(oi * 7 + 1);
          for (oi = 0; oi < 28; oi++) odig28[oi] = (CK_BYTE)oi;
          omm.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;
          omm.pParameter = NULL_PTR;
          omm.ulParameterLen = 0;
          rv = f->C_GenerateKeyPair(sess, &omm, opubT, 5, oprivT, 4, &opub, &opriv);
          CHECKC(rv == CKR_OK && opub != 0 && opriv != 0, "x931 RSA pair mints");
          omm.mechanism = CKM_RSA_X9_31;
          omm.pParameter = NULL_PTR;
          omm.ulParameterLen = 0;
          rv = f->C_SignInit(sess, &omm, opriv);
          CHECKC(rv == CKR_OK, "x931 raw init ok");
          osiglen = sizeof(osig);
          rv = f->C_Sign(sess, odig, sizeof(odig), osig, &osiglen);
          CHECKC(rv == CKR_OK && osiglen == 256, "x931 raw signs 256 bytes");
          rv = f->C_VerifyInit(sess, &omm, opub);
          CHECKC(rv == CKR_OK, "x931 raw verify-init ok");
          rv = f->C_Verify(sess, odig, sizeof(odig), osig, osiglen);
          CHECKC(rv == CKR_OK, "x931 raw roundtrips");
          osig[0] ^= 0x01;
          rv = f->C_VerifyInit(sess, &omm, opub);
          CHECKC(rv == CKR_OK, "x931 tampered verify-init ok");
          rv = f->C_Verify(sess, odig, sizeof(odig), osig, osiglen);
          CHECKC(rv == CKR_SIGNATURE_INVALID, "x931 tampered fails");
          osig[0] ^= 0x01;
          {
            /* The standard's input: digest plus hash identifier. */
            CK_BYTE otrail[33];
            CK_BYTE osig2[512];
            CK_ULONG osig2len = sizeof(osig2);
            memcpy(otrail, odig, sizeof(odig));
            otrail[32] = 0x34;
            rv = f->C_SignInit(sess, &omm, opriv);
            CHECKC(rv == CKR_OK, "x931 trailer init ok");
            rv = f->C_Sign(sess, otrail, sizeof(otrail), osig2, &osig2len);
            CHECKC(rv == CKR_OK && osig2len == osiglen &&
                   memcmp(osig, osig2, osiglen) == 0,
                   "x931 trailer form signs like the bare digest");
          }
          rv = f->C_SignInit(sess, &omm, opriv);
          CHECKC(rv == CKR_OK, "x931 28-byte init ok");
          osiglen = sizeof(osig);
          rv = f->C_Sign(sess, odig28, sizeof(odig28), osig, &osiglen);
          CHECKC(rv == CKR_DATA_LEN_RANGE, "x931 28-byte digest refused");
          {
            CK_BYTE obad[34];
            memset(obad, 0x42, sizeof(obad));
            rv = f->C_SignInit(sess, &omm, opriv);
            CHECKC(rv == CKR_OK, "x931 long input init ok");
            osiglen = sizeof(osig);
            rv = f->C_Sign(sess, obad, 34, osig, &osiglen);
            CHECKC(rv == CKR_DATA_LEN_RANGE, "x931 34-byte input refused");
            /* 32 digest bytes followed by another hash's identifier. */
            obad[32] = 0x33;
            rv = f->C_SignInit(sess, &omm, opriv);
            CHECKC(rv == CKR_OK, "x931 wrong identifier init ok");
            osiglen = sizeof(osig);
            rv = f->C_Sign(sess, obad, 33, osig, &osiglen);
            CHECKC(rv == CKR_DATA_INVALID, "x931 wrong identifier refused");
            rv = f->C_VerifyInit(sess, &omm, opub);
            CHECKC(rv == CKR_OK, "x931 wrong identifier verify-init ok");
            rv = f->C_Verify(sess, obad, 33, osig, 256);
            CHECKC(rv == CKR_DATA_INVALID,
                   "x931 wrong identifier refused on verify");
          }
          omm.mechanism = CKM_SHA1_RSA_X9_31;
          rv = f->C_SignInit(sess, &omm, opriv);
          CHECKC(rv == CKR_OK, "x931 sha1 init ok");
          osiglen = sizeof(osig);
          rv = f->C_Sign(sess, odig, sizeof(odig), osig, &osiglen);
          CHECKC(rv == CKR_OK && osiglen == 256, "x931 sha1 signs");
          rv = f->C_VerifyInit(sess, &omm, opub);
          CHECKC(rv == CKR_OK, "x931 sha1 verify-init ok");
          rv = f->C_Verify(sess, odig, sizeof(odig), osig, osiglen);
          CHECKC(rv == CKR_OK, "x931 sha1 roundtrips");
          rv = f->C_CreateObject(sess, omkT, 6, &omkey);
          CHECKC(rv == CKR_OK && omkey != 0, "poly1305 key imports");
          omm.mechanism = CKM_POLY1305; /* NULL params: P11C-009 pins accept */
          rv = f->C_SignInit(sess, &omm, omkey);
          CHECKC(rv == CKR_OK, "poly1305 init ok");
          osiglen = sizeof(osig);
          rv = f->C_Sign(sess, opmsg, sizeof(opmsg) - 1, osig, &osiglen);
          CHECKC(rv == CKR_OK && osiglen == 16 && memcmp(osig, optag, 16) == 0,
                 "poly1305 matches KAT bytes");
          rv = f->C_VerifyInit(sess, &omm, omkey);
          CHECKC(rv == CKR_OK, "poly1305 verify-init ok");
          rv = f->C_Verify(sess, opmsg, sizeof(opmsg) - 1, optag, 16);
          CHECKC(rv == CKR_OK, "poly1305 verifies KAT");
          ogot[0] = optag[0] ^ 0x01;
          memcpy(ogot + 1, optag + 1, 15);
          rv = f->C_VerifyInit(sess, &omm, omkey);
          CHECKC(rv == CKR_OK, "poly1305 tampered verify-init ok");
          rv = f->C_Verify(sess, opmsg, sizeof(opmsg) - 1, ogot, 16);
          CHECKC(rv == CKR_SIGNATURE_INVALID, "poly1305 tampered fails");
          omm.mechanism = CKM_DH_PKCS_PARAMETER_GEN;
          rv = f->C_GenerateKey(sess, &omm, oparT, 5, &oparm);
          CHECKC(rv == CKR_OK && oparm != 0, "dh-pkcs params mint");
          oget[0].ulValueLen = sizeof(oprime);
          rv = f->C_GetAttributeValue(sess, oparm, oget, 1);
          CHECKC(rv == CKR_OK && oget[0].ulValueLen == 128,
                 "dh-pkcs prime reads 128 bytes");
          omm.mechanism = CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS;
          rv = f->C_GenerateKeyPair(sess, &omm, oepubT, 5, oeprivT, 4, &oepub, &oepriv);
          CHECKC(rv == CKR_OK && oepub != 0 && oepriv != 0 && oepub != oepriv,
                 "ec extra-bits pair mints");
          omm.mechanism = CKM_ECDSA_SHA256;
          rv = f->C_SignInit(sess, &omm, oepriv);
          CHECKC(rv == CKR_OK, "ec extra-bits signs");
          osiglen = sizeof(osig);
          rv = f->C_Sign(sess, odig, sizeof(odig), osig, &osiglen);
          CHECKC(rv == CKR_OK && osiglen == 64, "ec extra-bits sig length");
          f->C_DestroyObject(sess, opub);
          f->C_DestroyObject(sess, opriv);
          f->C_DestroyObject(sess, omkey);
          f->C_DestroyObject(sess, oparm);
          f->C_DestroyObject(sess, oepub);
          f->C_DestroyObject(sess, oepriv);
        }
        {
          /* 11p legacy serve set, both topologies: RC2 rows through
           * the native CK_RC2_PARAMS / CK_RC2_CBC_PARAMS structs
           * (effective-bits word translated LE->canonical at the
           * FFI); DES-ECB FIPS anchor; RC4 RSA anchor; DES-CFB8
           * cross-checked pin; and the six CBC_PAD oracle vectors
           * (pad framing over the shared CBC specs). Bad RC2
           * effective bits and mistimed images refuse
           * CKR_MECHANISM_PARAM_INVALID at init (PKCS#11 v3.1
           * section 5.1.6: invalid mechanism parameters). */
          CK_OBJECT_CLASS qckcls = CKO_SECRET_KEY;
          CK_KEY_TYPE qdes = CKK_DES, qrc2 = CKK_RC2, qrc4 = CKK_RC4;
          CK_KEY_TYPE qcast = CKK_CAST128, qidea = CKK_IDEA;
          CK_KEY_TYPE qseed = CKK_SEED, qbf = CKK_BLOWFISH;
          CK_KEY_TYPE qc40 = CKK_CAST, qc80 = CKK_CAST3;
          CK_BBOOL qyes = CK_TRUE, qno = CK_FALSE;
          CK_OBJECT_HANDLE qdesF = 0, qdesP = 0, qrc2k = 0, qrc4k = 0;
          CK_OBJECT_HANDLE qcastk = 0, qideak = 0, qseedk = 0, qbfk = 0;
          CK_OBJECT_HANDLE qc40k = 0, qc80k = 0;
          CK_OBJECT_HANDLE qdesC = 0;
          CK_MECHANISM qm;
          CK_ULONG qlen;
          CK_BYTE qout[64];
          CK_BYTE qdesFipsK[8] = { 0x13,0x34,0x57,0x79,0x9b,0xbc,0xdf,0xf1 };
          CK_BYTE qdesFipsP[8] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef };
          CK_BYTE qdesFipsC[8] = { 0x85,0xe8,0x13,0x54,0x0f,0x0a,0xb4,0x05 };
          CK_BYTE qdesPadK[8] = { 0x54,0x0b,0x31,0x6b,0x5c,0xd4,0x17,0xe5 };
          CK_BYTE qdesPadI[8] = { 0x05,0x52,0xd6,0x68,0xd3,0x31,0x95,0x83 };
          CK_BYTE qdesPadP[15] = { 0xc6,0x87,0x00,0x7e,0xd5,0x97,0x2d,0xe9,
                                   0xe3,0x1b,0x5a,0xa7,0x74,0x53,0x68 };
          CK_BYTE qdesPadC[16] = { 0xcc,0xfe,0xc8,0xfe,0x28,0xd5,0x82,0x8e,
                                   0x52,0x34,0x0c,0x1a,0xa4,0x45,0xfc,0x61 };
          CK_BYTE qrc2K[16] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                                0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f };
          CK_BYTE qrc2I[8] = { 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08 };
          CK_BYTE qrc2EcbP[8] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef };
          CK_BYTE qrc2EcbC[8] = { 0xc1,0xde,0x66,0x97,0x2a,0x5e,0xfb,0x2b };
          CK_BYTE qrc2CbcP[16] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
                                   0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10 };
          CK_BYTE qrc2CbcC[16] = { 0x5d,0xc0,0x6d,0xb7,0xaf,0xa1,0x89,0x6a,
                                   0xa2,0xc2,0x6c,0x09,0x63,0x09,0xb4,0xbf };
          CK_BYTE qrc2PadP[9] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x00 };
          CK_BYTE qrc2PadC[16] = { 0x5d,0xc0,0x6d,0xb7,0xaf,0xa1,0x89,0x6a,
                                   0xd3,0x8f,0xbf,0xa9,0xfe,0x21,0x5a,0xb3 };
          CK_BYTE qrc4P[] = "Plaintext";
          CK_BYTE qrc4C[9] = { 0xbb,0xf3,0x16,0xe8,0xd9,0x40,0xaf,0x0a,0xd3 };
          CK_BYTE qcastK[16] = { 0x01,0x23,0x45,0x67,0x12,0x34,0x56,0x78,
                                 0x23,0x45,0x67,0x89,0x34,0x56,0x78,0x9a };
          CK_BYTE qcastI[8] = { 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08 };
          CK_BYTE qcastP[9] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x00 };
          CK_BYTE qcastC[16] = { 0xc5,0xaa,0x82,0xa2,0xa6,0xc9,0x7d,0x5c,
                                 0xe4,0x8c,0x18,0xe4,0xfb,0xda,0x3d,0x5d };
          CK_BYTE qideaK[16] = { 0x1f,0x8e,0x49,0x73,0x95,0x3f,0x3f,0xb0,
                                 0xbd,0x6b,0x16,0x66,0x2e,0x9a,0x3c,0x17 };
          CK_BYTE qideaI[8] = { 0x2f,0xe2,0xb3,0x33,0xce,0xda,0x8f,0x98 };
          CK_BYTE qideaP[15] = { 0x45,0xcf,0x12,0x96,0x4f,0xc8,0x24,0xab,
                                 0x76,0x61,0x6a,0xe2,0xf4,0xbf,0x08 };
          CK_BYTE qideaC[16] = { 0x2c,0xb1,0x0d,0x22,0xac,0x22,0xa3,0x75,
                                 0x55,0x03,0x2f,0x85,0xbc,0x5d,0x38,0x06 };
          CK_BYTE qseedK[16] = { 0x42,0x83,0x47,0xc5,0x86,0x3b,0xd4,0x34,
                                 0x8f,0x1e,0x9e,0x2f,0xec,0x80,0x85,0x13 };
          CK_BYTE qseedI[16] = { 0x86,0x22,0xf0,0x29,0x10,0x38,0xb9,0xf3,
                                 0x42,0x17,0x73,0x2a,0x92,0x69,0x7c,0x8e };
          CK_BYTE qseedP[15] = { 0xae,0x96,0xf5,0x5b,0xe2,0xbf,0x3c,0xae,
                                 0xef,0x84,0x8d,0xda,0x2e,0x20,0x0a };
          CK_BYTE qseedC[16] = { 0x19,0x9c,0xa4,0x2d,0xab,0x51,0x8b,0xf9,
                                 0xf9,0x60,0x5f,0x89,0x2c,0x3d,0x56,0x7a };
          CK_BYTE qc40K[5] = { 0x01,0x23,0x45,0x67,0x12 };
          CK_BYTE qc40EcbP[8] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef };
          CK_BYTE qc40EcbC[8] = { 0x7a,0xc8,0x16,0xd1,0x6e,0x9b,0x30,0x2e };
          CK_BYTE qc40I[8] = { 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08 };
          CK_BYTE qc40CbcP[16] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
                                   0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10 };
          CK_BYTE qc40CbcC[16] = { 0x43,0x60,0xa2,0xe6,0xae,0x5a,0x42,0x92,
                                   0xdb,0x4e,0xd4,0x77,0x76,0xa1,0x38,0x28 };
          CK_BYTE qc80K[10] = { 0x01,0x23,0x45,0x67,0x12,0x34,0x56,0x78,0x23,0x45 };
          CK_BYTE qc80EcbC[8] = { 0xeb,0x6a,0x71,0x1a,0x2c,0x02,0x27,0x1b };
          CK_BYTE qc80CbcC[16] = { 0x1f,0xad,0x40,0xc9,0x5b,0x8a,0x7e,0xa6,
                                   0x98,0xf2,0x76,0xf3,0x0c,0x2b,0x92,0x2a };
          CK_BYTE qbfK[8] = { 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00 };
          CK_BYTE qbfI[8] = { 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00 };
          CK_BYTE qbfP[7] = { 0x00,0x00,0x00,0x00,0x00,0x00,0x00 };
          CK_BYTE qbfC[8] = { 0x64,0xed,0x06,0x57,0x57,0x51,0x1f,0xa7 };
          CK_BYTE qcfbK[8] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef };
          CK_BYTE qcfbI[8] = { 0x12,0x34,0x56,0x78,0x90,0xab,0xcd,0xef };
          CK_BYTE qcfbP[8] = { 'N','o','w',' ','i','s',' ','t' };
          CK_BYTE qcfbC[8] = { 0xf3,0x1f,0xda,0x07,0x01,0x14,0x62,0xee };
          CK_RC2_CBC_PARAMS qrc2cb;
          CK_RC2_PARAMS qrc2ecb = 128;
          CK_RC2_CBC_PARAMS qrc2bad;
          CK_ATTRIBUTE qdesFT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qdes, sizeof(qdes) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qdesFipsK, sizeof(qdesFipsK) }
          };
          CK_ATTRIBUTE qdesPT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qdes, sizeof(qdes) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qdesPadK, sizeof(qdesPadK) }
          };
          CK_ATTRIBUTE qrc2T[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qrc2, sizeof(qrc2) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qrc2K, sizeof(qrc2K) }
          };
          CK_ATTRIBUTE qrc4T[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qrc4, sizeof(qrc4) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, "Key", 3 }
          };
          CK_ATTRIBUTE qcastT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qcast, sizeof(qcast) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qcastK, sizeof(qcastK) }
          };
          CK_ATTRIBUTE qideaT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qidea, sizeof(qidea) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qideaK, sizeof(qideaK) }
          };
          CK_ATTRIBUTE qc40T[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qc40, sizeof(qc40) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qc40K, sizeof(qc40K) }
          };
          /* The 80-bit RFC 2144 key: too long for CAST3. */
          CK_ATTRIBUTE qc80T[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qcast, sizeof(qcast) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qc80K, sizeof(qc80K) }
          };
          CK_ATTRIBUTE qseedT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qseed, sizeof(qseed) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qseedK, sizeof(qseedK) }
          };
          CK_ATTRIBUTE qbfT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qbf, sizeof(qbf) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qbfK, sizeof(qbfK) }
          };
          CK_ATTRIBUTE qcfbT[] = {
            { CKA_CLASS, &qckcls, sizeof(qckcls) },
            { CKA_KEY_TYPE, &qdes, sizeof(qdes) },
            { CKA_TOKEN, &qno, sizeof(qno) },
            { CKA_ENCRYPT, &qyes, sizeof(qyes) },
            { CKA_DECRYPT, &qyes, sizeof(qyes) },
            { CKA_VALUE, qcfbK, sizeof(qcfbK) }
          };
          rv = f->C_CreateObject(sess, qdesFT, 6, &qdesF);
          CHECKC(rv == CKR_OK && qdesF != 0, "des key imports");
          rv = f->C_CreateObject(sess, qdesPT, 6, &qdesP);
          CHECKC(rv == CKR_OK && qdesP != 0, "des pad key imports");
          rv = f->C_CreateObject(sess, qrc2T, 6, &qrc2k);
          CHECKC(rv == CKR_OK && qrc2k != 0, "rc2 key imports");
          rv = f->C_CreateObject(sess, qrc4T, 6, &qrc4k);
          CHECKC(rv == CKR_OK && qrc4k != 0, "rc4 key imports");
          rv = f->C_CreateObject(sess, qcastT, 6, &qcastk);
          CHECKC(rv == CKR_OK && qcastk != 0, "cast128 key imports");
          rv = f->C_CreateObject(sess, qc40T, 6, &qc40k);
          CHECKC(rv == CKR_OK && qc40k != 0, "cast key imports");
          rv = f->C_CreateObject(sess, qc80T, 6, &qc80k);
          CHECKC(rv == CKR_OK && qc80k != 0, "80-bit cast128 key imports");
          rv = f->C_CreateObject(sess, qideaT, 6, &qideak);
          CHECKC(rv == CKR_OK && qideak != 0, "idea key imports");
          rv = f->C_CreateObject(sess, qseedT, 6, &qseedk);
          CHECKC(rv == CKR_OK && qseedk != 0, "seed key imports");
          rv = f->C_CreateObject(sess, qbfT, 6, &qbfk);
          CHECKC(rv == CKR_OK && qbfk != 0, "blowfish key imports");
          rv = f->C_CreateObject(sess, qcfbT, 6, &qdesC);
          CHECKC(rv == CKR_OK && qdesC != 0, "des cfb key imports");
          qm.mechanism = CKM_DES_ECB;
          qm.pParameter = NULL_PTR;
          qm.ulParameterLen = 0;
          rv = f->C_EncryptInit(sess, &qm, qdesF);
          CHECKC(rv == CKR_OK, "des-ecb init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qdesFipsP, sizeof(qdesFipsP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 8 && memcmp(qout, qdesFipsC, 8) == 0,
                 "des-ecb FIPS KAT");
          qm.mechanism = CKM_DES_CBC_PAD;
          qm.pParameter = qdesPadI;
          qm.ulParameterLen = sizeof(qdesPadI);
          rv = f->C_EncryptInit(sess, &qm, qdesP);
          CHECKC(rv == CKR_OK, "des-cbc-pad init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qdesPadP, sizeof(qdesPadP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qdesPadC, 16) == 0,
                 "des-cbc-pad oracle KAT");
          rv = f->C_DecryptInit(sess, &qm, qdesP);
          CHECKC(rv == CKR_OK, "des-cbc-pad decrypt-init ok");
          qlen = sizeof(qout);
          rv = f->C_Decrypt(sess, qdesPadC, sizeof(qdesPadC), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 15 && memcmp(qout, qdesPadP, 15) == 0,
                 "des-cbc-pad decrypt recovers");
          qm.mechanism = CKM_DES_CFB8;
          qm.pParameter = qcfbI;
          qm.ulParameterLen = sizeof(qcfbI);
          rv = f->C_EncryptInit(sess, &qm, qdesC);
          CHECKC(rv == CKR_OK, "des-cfb8 init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qcfbP, sizeof(qcfbP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 8 && memcmp(qout, qcfbC, 8) == 0,
                 "des-cfb8 cross-checked KAT");
          qrc2cb.ulEffectiveBits = 128;
          memcpy(qrc2cb.iv, qrc2I, 8);
          qm.mechanism = CKM_RC2_CBC;
          qm.pParameter = &qrc2cb;
          qm.ulParameterLen = sizeof(qrc2cb);
          rv = f->C_EncryptInit(sess, &qm, qrc2k);
          CHECKC(rv == CKR_OK, "rc2-cbc init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qrc2CbcP, sizeof(qrc2CbcP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qrc2CbcC, 16) == 0,
                 "rc2-cbc oracle KAT");
          rv = f->C_DecryptInit(sess, &qm, qrc2k);
          CHECKC(rv == CKR_OK, "rc2-cbc decrypt-init ok");
          qlen = sizeof(qout);
          rv = f->C_Decrypt(sess, qrc2CbcC, sizeof(qrc2CbcC), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qrc2CbcP, 16) == 0,
                 "rc2-cbc decrypt recovers");
          qm.mechanism = CKM_RC2_ECB;
          qm.pParameter = &qrc2ecb;
          qm.ulParameterLen = sizeof(qrc2ecb);
          rv = f->C_EncryptInit(sess, &qm, qrc2k);
          CHECKC(rv == CKR_OK, "rc2-ecb init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qrc2EcbP, sizeof(qrc2EcbP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 8 && memcmp(qout, qrc2EcbC, 8) == 0,
                 "rc2-ecb oracle KAT");
          {
            /* Multi-part RC2 keeps its effective-bits parameter
             * across updates and matches the one-shot vectors. */
            struct {
              CK_MECHANISM_TYPE mech;
              void *param; CK_ULONG paramLen;
              const CK_BYTE *pt; CK_ULONG ptLen;
              const CK_BYTE *ct; CK_ULONG ctLen;
            } rc2[] = {
              { CKM_RC2_CBC, &qrc2cb, sizeof(qrc2cb),
                qrc2CbcP, sizeof(qrc2CbcP), qrc2CbcC, sizeof(qrc2CbcC) },
              { CKM_RC2_CBC_PAD, &qrc2cb, sizeof(qrc2cb),
                qrc2PadP, sizeof(qrc2PadP), qrc2PadC, sizeof(qrc2PadC) },
              { CKM_RC2_ECB, &qrc2ecb, sizeof(qrc2ecb),
                NULL, 16, NULL, 16 },
            };
            CK_BYTE twoP[16], twoC[16];
            size_t ri;
            memcpy(twoP, qrc2EcbP, 8);
            memcpy(twoP + 8, qrc2EcbP, 8);
            memcpy(twoC, qrc2EcbC, 8);
            memcpy(twoC + 8, qrc2EcbC, 8);
            rc2[2].pt = twoP;
            rc2[2].ct = twoC;
            for (ri = 0; ri < sizeof(rc2) / sizeof(rc2[0]); ri++) {
              int dec;
              for (dec = 0; dec < 2; dec++) {
                const CK_BYTE *in = dec ? rc2[ri].ct : rc2[ri].pt;
                const CK_BYTE *want = dec ? rc2[ri].pt : rc2[ri].ct;
                CK_ULONG inLen = dec ? rc2[ri].ctLen : rc2[ri].ptLen;
                CK_ULONG wantLen = dec ? rc2[ri].ptLen : rc2[ri].ctLen;
                CK_ULONG done = 0, off = 0, n;
                qm.mechanism = rc2[ri].mech;
                qm.pParameter = rc2[ri].param;
                qm.ulParameterLen = rc2[ri].paramLen;
                rv = dec ? f->C_DecryptInit(sess, &qm, qrc2k)
                         : f->C_EncryptInit(sess, &qm, qrc2k);
                CHECKC(rv == CKR_OK, "rc2 multipart init");
                while (off < inLen) {
                  CK_ULONG part = inLen - off < 8 ? inLen - off : 8;
                  n = sizeof(qout) - done;
                  rv = dec ? f->C_DecryptUpdate(sess, (CK_BYTE_PTR) in + off,
                                                part, qout + done, &n)
                           : f->C_EncryptUpdate(sess, (CK_BYTE_PTR) in + off,
                                                part, qout + done, &n);
                  CHECKC(rv == CKR_OK, "rc2 multipart update");
                  if (rv != CKR_OK) break;
                  off += part;
                  done += n;
                }
                if (rv != CKR_OK) continue;
                n = sizeof(qout) - done;
                rv = dec ? f->C_DecryptFinal(sess, qout + done, &n)
                         : f->C_EncryptFinal(sess, qout + done, &n);
                CHECKC(rv == CKR_OK && done + n == wantLen &&
                       memcmp(qout, want, wantLen) == 0,
                       "rc2 multipart matches one-shot");
              }
            }
          }
          qm.mechanism = CKM_RC2_CBC_PAD;
          qm.pParameter = &qrc2cb;
          qm.ulParameterLen = sizeof(qrc2cb);
          rv = f->C_EncryptInit(sess, &qm, qrc2k);
          CHECKC(rv == CKR_OK, "rc2-cbc-pad init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qrc2PadP, sizeof(qrc2PadP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qrc2PadC, 16) == 0,
                 "rc2-cbc-pad oracle KAT");
          qrc2bad.ulEffectiveBits = 0;
          memcpy(qrc2bad.iv, qrc2I, 8);
          qm.mechanism = CKM_RC2_CBC;
          qm.pParameter = &qrc2bad;
          qm.ulParameterLen = sizeof(qrc2bad);
          rv = f->C_EncryptInit(sess, &qm, qrc2k);
          CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "rc2 zero bits refused");
          qm.pParameter = &qrc2ecb;
          qm.ulParameterLen = sizeof(qrc2ecb);
          rv = f->C_EncryptInit(sess, &qm, qrc2k);
          if (!isProxy) {
            CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "rc2-cbc word-only image refused");
          } else {
            /* Init params are forwarded to the backend, whose
             * MECHANISM_PARAM_INVALID (section 5.1.6) surfaces unchanged. */
            CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
                   "proxied rc2-cbc word-only image surfaces backend PARAM_INVALID");
          }
          qm.mechanism = CKM_RC4;
          qm.pParameter = NULL_PTR;
          qm.ulParameterLen = 0;
          rv = f->C_EncryptInit(sess, &qm, qrc4k);
          CHECKC(rv == CKR_OK, "rc4 init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qrc4P, sizeof(qrc4P) - 1, qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 9 && memcmp(qout, qrc4C, 9) == 0,
                 "rc4 RSA KAT");
          qm.mechanism = CKM_CAST128_CBC_PAD;
          qm.pParameter = qcastI;
          qm.ulParameterLen = sizeof(qcastI);
          rv = f->C_EncryptInit(sess, &qm, qcastk);
          CHECKC(rv == CKR_OK, "cast128-cbc-pad init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qcastP, sizeof(qcastP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qcastC, 16) == 0,
                 "cast128-cbc-pad oracle KAT");
          /* 11r CAST/CAST3: RFC 2144 Appendix B ECB anchors plus
           * CBC vectors cross-checked against the pinned provider. */
          qm.mechanism = CKM_CAST_ECB;
          qm.pParameter = NULL_PTR;
          qm.ulParameterLen = 0;
          rv = f->C_EncryptInit(sess, &qm, qc40k);
          CHECKC(rv == CKR_OK, "cast-ecb init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qc40EcbP, sizeof(qc40EcbP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 8 && memcmp(qout, qc40EcbC, 8) == 0,
                 "cast-ecb RFC 2144 KAT");
          qm.mechanism = CKM_CAST_CBC;
          qm.pParameter = qc40I;
          qm.ulParameterLen = sizeof(qc40I);
          rv = f->C_EncryptInit(sess, &qm, qc40k);
          CHECKC(rv == CKR_OK, "cast-cbc init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qc40CbcP, sizeof(qc40CbcP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qc40CbcC, 16) == 0,
                 "cast-cbc provider KAT");
          qm.mechanism = CKM_CAST128_ECB;
          qm.pParameter = NULL_PTR;
          qm.ulParameterLen = 0;
          rv = f->C_EncryptInit(sess, &qm, qc80k);
          CHECKC(rv == CKR_OK, "cast128-ecb-80 init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qc40EcbP, sizeof(qc40EcbP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 8 && memcmp(qout, qc80EcbC, 8) == 0,
                 "cast128-ecb-80 RFC 2144 KAT");
          qm.mechanism = CKM_CAST128_CBC;
          qm.pParameter = qc40I;
          qm.ulParameterLen = sizeof(qc40I);
          rv = f->C_EncryptInit(sess, &qm, qc80k);
          CHECKC(rv == CKR_OK, "cast128-cbc-80 init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qc40CbcP, sizeof(qc40CbcP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qc80CbcC, 16) == 0,
                 "cast128-cbc-80 provider KAT");
          {
            /* The standard's key range: a generated 8-byte key
             * serves both families, a 1-byte one too; other lengths
             * are refused at init. */
            static const struct {
              CK_MECHANISM_TYPE gen, cbc;
              CK_ULONG len;
            } legs[] = { { CKM_CAST_KEY_GEN, CKM_CAST_CBC, 8 },
                         { CKM_CAST3_KEY_GEN, CKM_CAST3_CBC, 8 },
                         { CKM_CAST3_KEY_GEN, CKM_CAST3_CBC, 1 } };
            CK_BYTE wide[16] = { 0 };
            CK_OBJECT_HANDLE qwide = 0;
            CK_ATTRIBUTE wideT[] = {
              { CKA_CLASS, &qckcls, sizeof(qckcls) },
              { CKA_KEY_TYPE, &qc80, sizeof(qc80) },
              { CKA_TOKEN, &qno, sizeof(qno) },
              { CKA_VALUE, wide, sizeof(wide) },
              { CKA_ENCRYPT, &qyes, sizeof(qyes) },
              { CKA_DECRYPT, &qyes, sizeof(qyes) },
            };
            size_t li;
            qm.pParameter = qc40I;
            qm.ulParameterLen = sizeof(qc40I);
            for (li = 0; li < sizeof(legs) / sizeof(legs[0]); li++) {
              CK_OBJECT_HANDLE qg = 0;
              CK_ULONG glen = legs[li].len;
              CK_BYTE back[16];
              CK_ULONG backLen = sizeof(back);
              CK_ATTRIBUTE genT[] = {
                { CKA_VALUE_LEN, &glen, sizeof(glen) },
                { CKA_TOKEN, &qno, sizeof(qno) },
                { CKA_ENCRYPT, &qyes, sizeof(qyes) },
                { CKA_DECRYPT, &qyes, sizeof(qyes) },
              };
              qm.mechanism = legs[li].gen;
              qm.pParameter = NULL_PTR;
              qm.ulParameterLen = 0;
              rv = f->C_GenerateKey(sess, &qm, genT, 4, &qg);
              CHECKC(rv == CKR_OK && qg != 0, "cast keygen in range");
              qm.mechanism = legs[li].cbc;
              qm.pParameter = qc40I;
              qm.ulParameterLen = sizeof(qc40I);
              rv = f->C_EncryptInit(sess, &qm, qg);
              CHECKC(rv == CKR_OK, "cast generated key init");
              qlen = sizeof(qout);
              rv = f->C_Encrypt(sess, qc40CbcP, sizeof(qc40CbcP), qout, &qlen);
              CHECKC(rv == CKR_OK && qlen == 16, "cast generated key encrypts");
              rv = f->C_DecryptInit(sess, &qm, qg);
              CHECKC(rv == CKR_OK, "cast generated key decrypt init");
              rv = f->C_Decrypt(sess, qout, qlen, back, &backLen);
              CHECKC(rv == CKR_OK && backLen == 16 &&
                     memcmp(back, qc40CbcP, 16) == 0,
                     "cast generated key roundtrips");
              f->C_DestroyObject(sess, qg);
            }
            rv = f->C_CreateObject(sess, wideT, 6, &qwide);
            CHECKC(rv == CKR_OK && qwide != 0, "16-byte cast3 key imports");
            qm.mechanism = CKM_CAST3_CBC;
            rv = f->C_EncryptInit(sess, &qm, qwide);
            CHECKC(rv == CKR_KEY_SIZE_RANGE, "cast3 16-byte encrypt refused");
            rv = f->C_DecryptInit(sess, &qm, qwide);
            CHECKC(rv == CKR_KEY_SIZE_RANGE, "cast3 16-byte decrypt refused");
            f->C_DestroyObject(sess, qwide);
          }
          qm.mechanism = CKM_IDEA_CBC_PAD;
          qm.pParameter = qideaI;
          qm.ulParameterLen = sizeof(qideaI);
          rv = f->C_EncryptInit(sess, &qm, qideak);
          CHECKC(rv == CKR_OK, "idea-cbc-pad init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qideaP, sizeof(qideaP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qideaC, 16) == 0,
                 "idea-cbc-pad oracle KAT");
          qm.mechanism = CKM_SEED_CBC_PAD;
          qm.pParameter = qseedI;
          qm.ulParameterLen = sizeof(qseedI);
          rv = f->C_EncryptInit(sess, &qm, qseedk);
          CHECKC(rv == CKR_OK, "seed-cbc-pad init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qseedP, sizeof(qseedP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 16 && memcmp(qout, qseedC, 16) == 0,
                 "seed-cbc-pad oracle KAT");
          qm.mechanism = CKM_BLOWFISH_CBC_PAD;
          qm.pParameter = qbfI;
          qm.ulParameterLen = sizeof(qbfI);
          rv = f->C_EncryptInit(sess, &qm, qbfk);
          CHECKC(rv == CKR_OK, "blowfish-cbc-pad init ok");
          qlen = sizeof(qout);
          rv = f->C_Encrypt(sess, qbfP, sizeof(qbfP), qout, &qlen);
          CHECKC(rv == CKR_OK && qlen == 8 && memcmp(qout, qbfC, 8) == 0,
                 "blowfish-cbc-pad oracle KAT");
          f->C_DestroyObject(sess, qdesF);
          f->C_DestroyObject(sess, qdesP);
          f->C_DestroyObject(sess, qdesC);
          f->C_DestroyObject(sess, qrc2k);
          f->C_DestroyObject(sess, qrc4k);
          f->C_DestroyObject(sess, qcastk);
          f->C_DestroyObject(sess, qc40k);
          f->C_DestroyObject(sess, qc80k);
          f->C_DestroyObject(sess, qideak);
          f->C_DestroyObject(sess, qseedk);
          f->C_DestroyObject(sess, qbfk);
        }
        {
          /* SP800-108 counter with one additional key: the
           * primary and the additional handle both land,
           * each from its own PRF output. */
          CK_BYTE klabel[8] = { 'l', 'a', 'b', 'e', 'l', 0, 0, 0 };
          CK_SP800_108_KDF_PARAMS sp;
          CK_PRF_DATA_PARAM sdp[5];
          CK_SP800_108_COUNTER_FORMAT scf;
          CK_SP800_108_DKM_LENGTH_FORMAT sdf;
          CK_BYTE ssep = 0;
          CK_BYTE sctx[8] = { 'c', 'o', 'n', 't', 'e', 'x', 't', 'x' };
          CK_ATTRIBUTE sattr[6];
          CK_ULONG sclass = CKO_SECRET_KEY;
          CK_KEY_TYPE saes = CKK_AES;
          CK_ULONG svlen = 16;
          CK_DERIVED_KEY sdk;
          CK_OBJECT_HANDLE spri = 0, sadd = 0;
          CK_BYTE saddv[16];
          CK_ATTRIBUTE saddg[] = { { CKA_VALUE, saddv, sizeof(saddv) } };
          CK_ATTRIBUTE spri_t[] = {
            { CKA_CLASS, &kseccls, sizeof(kseccls) },
            { CKA_KEY_TYPE, &kgenkt, sizeof(kgenkt) },
            { CKA_VALUE_LEN, &svlen, sizeof(svlen) },
            { CKA_TOKEN, &no, sizeof(no) },
            { CKA_SENSITIVE, &no, sizeof(no) },
            { CKA_EXTRACTABLE, &yes, sizeof(yes) },
          };
          scf.bLittleEndian = CK_FALSE;
          scf.ulWidthInBits = 32;
          sdf.dkmLengthMethod = CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS;
          sdf.bLittleEndian = CK_FALSE;
          sdf.ulWidthInBits = 32;
          sdp[0].type = CK_SP800_108_ITERATION_VARIABLE;
          sdp[0].pValue = &scf;
          sdp[0].ulValueLen = sizeof(scf);
          sdp[1].type = CK_SP800_108_BYTE_ARRAY;
          sdp[1].pValue = klabel;
          sdp[1].ulValueLen = sizeof(klabel);
          sdp[2].type = CK_SP800_108_BYTE_ARRAY;
          sdp[2].pValue = &ssep;
          sdp[2].ulValueLen = sizeof(ssep);
          sdp[3].type = CK_SP800_108_BYTE_ARRAY;
          sdp[3].pValue = sctx;
          sdp[3].ulValueLen = sizeof(sctx);
          sdp[4].type = CK_SP800_108_DKM_LENGTH;
          sdp[4].pValue = &sdf;
          sdp[4].ulValueLen = sizeof(sdf);
          sp.prfType = CKM_SHA256_HMAC;
          sp.ulNumberOfDataParams = 5;
          sp.pDataParams = sdp;
          sp.ulAdditionalDerivedKeys = 1;
          sp.pAdditionalDerivedKeys = &sdk;
          sattr[0].type = CKA_CLASS;
          sattr[0].pValue = &sclass;
          sattr[0].ulValueLen = sizeof(sclass);
          sattr[1].type = CKA_KEY_TYPE;
          sattr[1].pValue = &saes;
          sattr[1].ulValueLen = sizeof(saes);
          sattr[2].type = CKA_VALUE_LEN;
          sattr[2].pValue = &svlen;
          sattr[2].ulValueLen = sizeof(svlen);
          sattr[3].type = CKA_SENSITIVE;
          sattr[3].pValue = &no;
          sattr[3].ulValueLen = sizeof(no);
          sattr[4].type = CKA_EXTRACTABLE;
          sattr[4].pValue = &yes;
          sattr[4].ulValueLen = sizeof(yes);
          sattr[5].type = CKA_TOKEN;
          sattr[5].pValue = &no;
          sattr[5].ulValueLen = sizeof(no);
          sdk.pTemplate = sattr;
          sdk.ulAttributeCount = 6;
          sdk.phKey = &sadd;
          km.mechanism = CKM_SP800_108_COUNTER_KDF;
          km.pParameter = &sp;
          km.ulParameterLen = sizeof(sp);
          rv = f->C_DeriveKey(sess, &km, kbase, spri_t, 6, &spri);
          CHECKC(rv == CKR_OK && spri != 0 && sadd != 0, "sp800 additional handle lands");
          saddg[0].ulValueLen = sizeof(saddv);
          rv = f->C_GetAttributeValue(sess, sadd, saddg, 1);
          kok = rv == CKR_OK && saddg[0].ulValueLen == 16;
          CHECKC(kok, "sp800 additional key reads 16 bytes");
          f->C_DestroyObject(sess, spri);
          f->C_DestroyObject(sess, sadd);
        }
        rv = f->C_DestroyObject(sess, kbase);
        CHECKC(rv == CKR_OK, "keymat base destroyed");
      }
}
