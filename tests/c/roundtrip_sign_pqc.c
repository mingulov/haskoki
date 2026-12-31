/* roundtrip_sign_pqc.c: ML-DSA/SLH-DSA legs (split of roundtrip_sign.c,
 * verbatim; roundtrip_sign_legs() calls roundtrip_sign_pqc_legs() in the
 * original position).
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

void roundtrip_sign_pqc_legs(struct rt_fixture *fx, CK_SESSION_HANDLE ssess) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  CK_RV rv;
  /* Template constants the PQC blocks shared with the sign block
   * (read-only there: addresses and sizes only). */
  CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY;
  CK_OBJECT_CLASS scls = CKO_PRIVATE_KEY;
  CK_BBOOL bFalse = CK_FALSE;
  CK_BBOOL bTrue = CK_TRUE;
    /* ML-DSA: keypair (the set rides the public template; the
     * mechanism takes no parameter) -> sign/verify. The struct
     * is OPTIONAL (PKCS #11 v3.2: absent means hedge-preferred,
     * empty context): NULL params serve - same as EdDSA.
     * Hedge 0/1/2 serve; anything else refuses
     * ARGUMENTS_BAD. */
    {
      CK_KEY_TYPE mkt = CKK_ML_DSA;
      CK_OBJECT_HANDLE mpub = 0, mpriv = 0;
      CK_OBJECT_HANDLE dpub = 0, dpriv = 0;
      CK_ULONG mset44 = CKP_ML_DSA_44;
      CK_ULONG msetBad = 7;
      CK_MECHANISM mkgm, mnm, msm, mcm, mdm, mbm;
      CK_SIGN_ADDITIONAL_CONTEXT mctx, mdet, mbad;
      CK_BYTE mctxBuf[] = { 'C', 'T', 'X' };
      CK_ATTRIBUTE mpubT[5];
      CK_ATTRIBUTE mprivT[4];
      CK_ATTRIBUTE mshortT[4];
      CK_BYTE msig[5000];
      CK_BYTE mdet1[5000];
      CK_ULONG msigLen;
      CK_ULONG mdetLen;
      mkgm.mechanism = CKM_ML_DSA_KEY_PAIR_GEN;
      mkgm.pParameter = NULL_PTR;
      mkgm.ulParameterLen = 0;
      mshortT[0].type = CKA_CLASS;
      mshortT[0].pValue = &pcls;
      mshortT[0].ulValueLen = sizeof(pcls);
      mshortT[1].type = CKA_KEY_TYPE;
      mshortT[1].pValue = &mkt;
      mshortT[1].ulValueLen = sizeof(mkt);
      mshortT[2].type = CKA_TOKEN;
      mshortT[2].pValue = &bFalse;
      mshortT[2].ulValueLen = sizeof(bFalse);
      mshortT[3].type = CKA_VERIFY;
      mshortT[3].pValue = &bTrue;
      mshortT[3].ulValueLen = sizeof(bTrue);
      mprivT[0].type = CKA_CLASS;
      mprivT[0].pValue = &scls;
      mprivT[0].ulValueLen = sizeof(scls);
      mprivT[1].type = CKA_KEY_TYPE;
      mprivT[1].pValue = &mkt;
      mprivT[1].ulValueLen = sizeof(mkt);
      mprivT[2].type = CKA_TOKEN;
      mprivT[2].pValue = &bFalse;
      mprivT[2].ulValueLen = sizeof(bFalse);
      mprivT[3].type = CKA_SIGN;
      mprivT[3].pValue = &bTrue;
      mprivT[3].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKeyPair(ssess, &mkgm, mshortT, 4, mprivT, 4,
                                &dpub, &dpriv);
      CHECKC(rv == CKR_OK && dpub != 0 && dpriv != 0,
             "ML-DSA pair mints without a set (default 65)");
      mpubT[0].type = CKA_CLASS;
      mpubT[0].pValue = &pcls;
      mpubT[0].ulValueLen = sizeof(pcls);
      mpubT[1].type = CKA_KEY_TYPE;
      mpubT[1].pValue = &mkt;
      mpubT[1].ulValueLen = sizeof(mkt);
      mpubT[2].type = CKA_PARAMETER_SET;
      mpubT[2].pValue = &mset44;
      mpubT[2].ulValueLen = sizeof(mset44);
      mpubT[3].type = CKA_TOKEN;
      mpubT[3].pValue = &bFalse;
      mpubT[3].ulValueLen = sizeof(bFalse);
      mpubT[4].type = CKA_VERIFY;
      mpubT[4].pValue = &bTrue;
      mpubT[4].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKeyPair(ssess, &mkgm, mpubT, 5, mprivT, 4,
                                &mpub, &mpriv);
      CHECKC(rv == CKR_OK && mpub != 0 && mpriv != 0, "ML-DSA-44 pair mints");
      mpubT[2].pValue = &msetBad;
      rv = f->C_GenerateKeyPair(ssess, &mkgm, mpubT, 5, mprivT, 4,
                                &dpub, &dpriv);
      CHECKC(rv == CKR_PARAMETER_SET_NOT_SUPPORTED,
             "ML-DSA keypair with unknown set is not supported");
      mnm.mechanism = CKM_ML_DSA;
      mnm.pParameter = NULL_PTR;
      mnm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &mnm, mpriv);
      CHECKC(rv == CKR_OK, "ML-DSA NULL-params SignInit ok");
      msigLen = sizeof(msig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, &msigLen);
      CHECKC(rv == CKR_OK && msigLen == 2420, "ML-DSA sign yields 2420 bytes");
      rv = f->C_VerifyInit(ssess, &mnm, mpub);
      CHECKC(rv == CKR_OK, "ML-DSA NULL-params VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, msigLen);
      CHECKC(rv == CKR_OK, "ML-DSA NULL-params verify ok");
      mctx.hedgeVariant = CKH_HEDGE_PREFERRED;
      mctx.pContext = mctxBuf;
      mctx.ulContextLen = sizeof(mctxBuf);
      msm.mechanism = CKM_ML_DSA;
      msm.pParameter = &mctx;
      msm.ulParameterLen = sizeof(mctx);
      rv = f->C_SignInit(ssess, &msm, mpriv);
      CHECKC(rv == CKR_OK, "ML-DSA context SignInit ok");
      msigLen = sizeof(msig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, &msigLen);
      CHECKC(rv == CKR_OK && msigLen == 2420, "ML-DSA context sign yields 2420 bytes");
      rv = f->C_VerifyInit(ssess, &msm, mpub);
      CHECKC(rv == CKR_OK, "ML-DSA context VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, msigLen);
      CHECKC(rv == CKR_OK, "ML-DSA context verify ok");
      rv = f->C_VerifyInit(ssess, &mnm, mpub);
      CHECKC(rv == CKR_OK, "ML-DSA re-init pure for separation");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, msigLen);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "context sig under pure refused");
      mdet.hedgeVariant = CKH_DETERMINISTIC_REQUIRED;
      mdet.pContext = NULL_PTR;
      mdet.ulContextLen = 0;
      mdm.mechanism = CKM_ML_DSA;
      mdm.pParameter = &mdet;
      mdm.ulParameterLen = sizeof(mdet);
      mcm.mechanism = CKM_ML_DSA;
      mcm.pParameter = &mdet;
      mcm.ulParameterLen = sizeof(mdet);
      rv = f->C_SignInit(ssess, &mdm, mpriv);
      CHECKC(rv == CKR_OK, "ML-DSA deterministic SignInit ok");
      mdetLen = sizeof(mdet1);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, mdet1, &mdetLen);
      CHECKC(rv == CKR_OK && mdetLen == 2420, "ML-DSA deterministic signs");
      rv = f->C_SignInit(ssess, &mdm, mpriv);
      CHECKC(rv == CKR_OK, "ML-DSA deterministic re-init ok");
      msigLen = sizeof(msig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, &msigLen);
      CHECKC(rv == CKR_OK && msigLen == mdetLen &&
                 memcmp(msig, mdet1, msigLen) == 0,
             "ML-DSA deterministic reproduces");
      rv = f->C_VerifyInit(ssess, &mcm, mpub);
      CHECKC(rv == CKR_OK, "ML-DSA deterministic VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, msigLen);
      CHECKC(rv == CKR_OK, "ML-DSA deterministic verify ok");
      mbad.hedgeVariant = 3;
      mbad.pContext = NULL_PTR;
      mbad.ulContextLen = 0;
      mbm.mechanism = CKM_ML_DSA;
      mbm.pParameter = &mbad;
      mbm.ulParameterLen = sizeof(mbad);
      rv = f->C_SignInit(ssess, &mbm, mpriv);
      /* PKCS#11 v3.1 section 5.1.6: an invalid mechanism parameter value
       * is CKR_MECHANISM_PARAM_INVALID. */
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "ML-DSA bad-hedge struct refused");
      /* Tamper under NULL params (msig still holds the 2420
       * deterministic-signed bytes; the refusal started no op). */
      rv = f->C_VerifyInit(ssess, &mnm, mpub);
      CHECKC(rv == CKR_OK, "ML-DSA re-init for tamper");
      msig[msigLen - 1] ^= 0xFF;
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "mldsa-consumer", 14, msig, msigLen);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "tampered ML-DSA refused");
    }
    /* SLH-DSA: keypair (the set rides the public template; the
     * mechanism takes no parameter) -> sign/verify. Like ML-DSA
     * the context struct is OPTIONAL (absent means
     * hedge-preferred, empty context): NULL params serve pure.
     * Hedge 0/1/2 serve; anything else refuses
     * ARGUMENTS_BAD. Default set is 1 (SHA2-128s). */
    {
      CK_KEY_TYPE skt = CKK_SLH_DSA;
      CK_OBJECT_HANDLE spub = 0, spriv = 0;
      CK_OBJECT_HANDLE dpub = 0, dpriv = 0;
      CK_ULONG sset1 = CKP_SLH_DSA_SHA2_128S;
      CK_ULONG ssetBad = 13;
      CK_MECHANISM skgm, snm, ssm, scm, sdm, sbm;
      CK_SIGN_ADDITIONAL_CONTEXT sctx, sdet, sbad;
      CK_BYTE sctxBuf[] = { 'C', 'T', 'X' };
      CK_ATTRIBUTE spubT[5];
      CK_ATTRIBUTE sprivT[4];
      CK_ATTRIBUTE sshortT[4];
      CK_BYTE ssig[8000];
      CK_BYTE sdet1[8000];
      CK_ULONG ssigLen;
      CK_ULONG sdetLen;
      skgm.mechanism = CKM_SLH_DSA_KEY_PAIR_GEN;
      skgm.pParameter = NULL_PTR;
      skgm.ulParameterLen = 0;
      sshortT[0].type = CKA_CLASS;
      sshortT[0].pValue = &pcls;
      sshortT[0].ulValueLen = sizeof(pcls);
      sshortT[1].type = CKA_KEY_TYPE;
      sshortT[1].pValue = &skt;
      sshortT[1].ulValueLen = sizeof(skt);
      sshortT[2].type = CKA_TOKEN;
      sshortT[2].pValue = &bFalse;
      sshortT[2].ulValueLen = sizeof(bFalse);
      sshortT[3].type = CKA_VERIFY;
      sshortT[3].pValue = &bTrue;
      sshortT[3].ulValueLen = sizeof(bTrue);
      sprivT[0].type = CKA_CLASS;
      sprivT[0].pValue = &scls;
      sprivT[0].ulValueLen = sizeof(scls);
      sprivT[1].type = CKA_KEY_TYPE;
      sprivT[1].pValue = &skt;
      sprivT[1].ulValueLen = sizeof(skt);
      sprivT[2].type = CKA_TOKEN;
      sprivT[2].pValue = &bFalse;
      sprivT[2].ulValueLen = sizeof(bFalse);
      sprivT[3].type = CKA_SIGN;
      sprivT[3].pValue = &bTrue;
      sprivT[3].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKeyPair(ssess, &skgm, sshortT, 4, sprivT, 4,
                                &dpub, &dpriv);
      CHECKC(rv == CKR_OK && dpub != 0 && dpriv != 0,
             "SLH-DSA pair mints without a set (default SHA2-128s)");
      spubT[0].type = CKA_CLASS;
      spubT[0].pValue = &pcls;
      spubT[0].ulValueLen = sizeof(pcls);
      spubT[1].type = CKA_KEY_TYPE;
      spubT[1].pValue = &skt;
      spubT[1].ulValueLen = sizeof(skt);
      spubT[2].type = CKA_PARAMETER_SET;
      spubT[2].pValue = &sset1;
      spubT[2].ulValueLen = sizeof(sset1);
      spubT[3].type = CKA_TOKEN;
      spubT[3].pValue = &bFalse;
      spubT[3].ulValueLen = sizeof(bFalse);
      spubT[4].type = CKA_VERIFY;
      spubT[4].pValue = &bTrue;
      spubT[4].ulValueLen = sizeof(bTrue);
      rv = f->C_GenerateKeyPair(ssess, &skgm, spubT, 5, sprivT, 4,
                                &spub, &spriv);
      CHECKC(rv == CKR_OK && spub != 0 && spriv != 0, "SLH-DSA-128s pair mints");
      spubT[2].pValue = &ssetBad;
      rv = f->C_GenerateKeyPair(ssess, &skgm, spubT, 5, sprivT, 4,
                                &dpub, &dpriv);
      CHECKC(rv == CKR_PARAMETER_SET_NOT_SUPPORTED,
             "SLH-DSA keypair with unknown set is not supported");
      snm.mechanism = CKM_SLH_DSA;
      snm.pParameter = NULL_PTR;
      snm.ulParameterLen = 0;
      rv = f->C_SignInit(ssess, &snm, spriv);
      CHECKC(rv == CKR_OK, "SLH-DSA NULL-params SignInit ok");
      ssigLen = sizeof(ssig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, &ssigLen);
      CHECKC(rv == CKR_OK && ssigLen == 7856, "SLH-DSA sign yields 7856 bytes");
      rv = f->C_VerifyInit(ssess, &snm, spub);
      CHECKC(rv == CKR_OK, "SLH-DSA NULL-params VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, ssigLen);
      CHECKC(rv == CKR_OK, "SLH-DSA NULL-params verify ok");
      sctx.hedgeVariant = CKH_HEDGE_PREFERRED;
      sctx.pContext = sctxBuf;
      sctx.ulContextLen = sizeof(sctxBuf);
      ssm.mechanism = CKM_SLH_DSA;
      ssm.pParameter = &sctx;
      ssm.ulParameterLen = sizeof(sctx);
      rv = f->C_SignInit(ssess, &ssm, spriv);
      CHECKC(rv == CKR_OK, "SLH-DSA context SignInit ok");
      ssigLen = sizeof(ssig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, &ssigLen);
      CHECKC(rv == CKR_OK && ssigLen == 7856, "SLH-DSA context sign yields 7856 bytes");
      rv = f->C_VerifyInit(ssess, &ssm, spub);
      CHECKC(rv == CKR_OK, "SLH-DSA context VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, ssigLen);
      CHECKC(rv == CKR_OK, "SLH-DSA context verify ok");
      rv = f->C_VerifyInit(ssess, &snm, spub);
      CHECKC(rv == CKR_OK, "SLH-DSA re-init pure for separation");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, ssigLen);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "context sig under pure refused");
      sdet.hedgeVariant = CKH_DETERMINISTIC_REQUIRED;
      sdet.pContext = NULL_PTR;
      sdet.ulContextLen = 0;
      sdm.mechanism = CKM_SLH_DSA;
      sdm.pParameter = &sdet;
      sdm.ulParameterLen = sizeof(sdet);
      scm.mechanism = CKM_SLH_DSA;
      scm.pParameter = &sdet;
      scm.ulParameterLen = sizeof(sdet);
      rv = f->C_SignInit(ssess, &sdm, spriv);
      CHECKC(rv == CKR_OK, "SLH-DSA deterministic SignInit ok");
      sdetLen = sizeof(sdet1);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, sdet1, &sdetLen);
      CHECKC(rv == CKR_OK && sdetLen == 7856, "SLH-DSA deterministic signs");
      rv = f->C_SignInit(ssess, &sdm, spriv);
      CHECKC(rv == CKR_OK, "SLH-DSA deterministic re-init ok");
      ssigLen = sizeof(ssig);
      rv = f->C_Sign(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, &ssigLen);
      CHECKC(rv == CKR_OK && ssigLen == sdetLen &&
                 memcmp(ssig, sdet1, ssigLen) == 0,
             "SLH-DSA deterministic reproduces");
      rv = f->C_VerifyInit(ssess, &scm, spub);
      CHECKC(rv == CKR_OK, "SLH-DSA deterministic VerifyInit ok");
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, ssigLen);
      CHECKC(rv == CKR_OK, "SLH-DSA deterministic verify ok");
      sbad.hedgeVariant = 3;
      sbad.pContext = NULL_PTR;
      sbad.ulContextLen = 0;
      sbm.mechanism = CKM_SLH_DSA;
      sbm.pParameter = &sbad;
      sbm.ulParameterLen = sizeof(sbad);
      rv = f->C_SignInit(ssess, &sbm, spriv);
      /* PKCS#11 v3.1 section 5.1.6: an invalid mechanism parameter value
       * is CKR_MECHANISM_PARAM_INVALID. */
      CHECKC(rv == CKR_MECHANISM_PARAM_INVALID, "SLH-DSA bad-hedge struct refused");
      /* Tamper under NULL params (ssig still holds the 7856
       * deterministic-signed bytes; the refusal started no op). */
      rv = f->C_VerifyInit(ssess, &snm, spub);
      CHECKC(rv == CKR_OK, "SLH-DSA re-init for tamper");
      ssig[ssigLen - 1] ^= 0xFF;
      rv = f->C_Verify(ssess, (CK_BYTE_PTR) "slhdsa-consumer", 15, ssig, ssigLen);
      CHECKC(rv == CKR_SIGNATURE_INVALID, "tampered SLH-DSA refused");
    }
}
