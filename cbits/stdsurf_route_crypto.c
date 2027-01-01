/* cbits/stdsurf_route_crypto.c - routed bodies: digest, sign,
 * verify, encrypt, decrypt, dual operations, random, wrap/unwrap,
 * encapsulate/decapsulate, derive.
 *
 * One of the three routed-body TUs behind cbits/standard_surface.c
 * (see also stdsurf_route_general.c and stdsurf_route_message.c).
 * Lock discipline: see stdsurf_resolve in cbits/stdsurf_internal.h.
 */

#include <stdlib.h>

#include "stdsurf_internal.h"

/* ---------- routed bodies: digest ---------- */

CK_RV std_DigestInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism) {
  STD_ENTER();
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_DIGEST);
  }
  if (null_input(pMechanism->pParameter, pMechanism->ulParameterLen)) {
    return CKR_ARGUMENTS_BAD;
  }
  STD_RETURN(haskoki_std_digest_init(inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
                                     (uint8_t *)pMechanism->pParameter,
                                     (uint64_t)pMechanism->ulParameterLen));
}

CK_RV std_Digest(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen,
                 CK_BYTE_PTR pDigest, CK_ULONG_PTR pulDigestLen) {
  STD_ENTER();
  if (pulDigestLen == NULL_PTR || null_input(pData, ulDataLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_DIGEST);
  }
  STD_RETURN(haskoki_std_digest(inst, (uint64_t)hSession, (uint8_t *)pData, (uint64_t)ulDataLen,
                                (uint8_t *)pDigest, (uint64_t *)pulDigestLen));
}

CK_RV std_DigestUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart, CK_ULONG ulPartLen) {
  STD_ENTER();
  if (null_input(pPart, ulPartLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_DIGEST);
  }
  STD_RETURN(
      haskoki_std_digest_update(inst, (uint64_t)hSession, (uint8_t *)pPart, (uint64_t)ulPartLen));
}

CK_RV std_DigestKey(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hKey) {
  STD_ENTER();
  STD_RETURN(haskoki_std_digest_key(inst, (uint64_t)hSession, (uint64_t)hKey));
}

CK_RV std_DigestFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pDigest, CK_ULONG_PTR pulDigestLen) {
  STD_ENTER();
  if (pulDigestLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_DIGEST);
  }
  STD_RETURN(haskoki_std_digest_final(inst, (uint64_t)hSession, (uint8_t *)pDigest,
                                      (uint64_t *)pulDigestLen));
}

CK_RV std_GenerateKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                      CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount, CK_OBJECT_HANDLE_PTR phKey,
                      int64_t entry_mech, int64_t entry_rev) {
  STD_ENTER();
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR || phKey == NULL_PTR || null_input(pTemplate, ulCount)) {
    return CKR_ARGUMENTS_BAD;
  }
  rv = haskoki_std_pack_template(pTemplate, (unsigned long)ulCount, &frame, &frameLen);
  if (rv != CKR_OK) {
    return rv;
  }
  STD_CALL(rv, haskoki_std_generate_key(inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
                                        frame, frameLen, (uint8_t *)pMechanism->pParameter,
                                        (uint64_t)pMechanism->ulParameterLen, (uint64_t *)phKey,
                                        entry_mech, entry_rev));
  free(frame);
  return rv;
}

CK_RV std_GenerateKeyPair(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                          CK_ATTRIBUTE_PTR pPublicKeyTemplate, CK_ULONG ulPublicKeyAttributeCount,
                          CK_ATTRIBUTE_PTR pPrivateKeyTemplate, CK_ULONG ulPrivateKeyAttributeCount,
                          CK_OBJECT_HANDLE_PTR phPublicKey, CK_OBJECT_HANDLE_PTR phPrivateKey,
                          int64_t entry_mech, int64_t entry_rev) {
  STD_ENTER();
  uint8_t *pubFrame = NULL;
  uint64_t pubLen = 0;
  uint8_t *privFrame = NULL;
  uint64_t privLen = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR || phPublicKey == NULL_PTR || phPrivateKey == NULL_PTR ||
      null_input(pPublicKeyTemplate, ulPublicKeyAttributeCount) ||
      null_input(pPrivateKeyTemplate, ulPrivateKeyAttributeCount)) {
    return CKR_ARGUMENTS_BAD;
  }
  rv = haskoki_std_pack_template(pPublicKeyTemplate, (unsigned long)ulPublicKeyAttributeCount,
                                 &pubFrame, &pubLen);
  if (rv != CKR_OK) {
    return rv;
  }
  rv = haskoki_std_pack_template(pPrivateKeyTemplate, (unsigned long)ulPrivateKeyAttributeCount,
                                 &privFrame, &privLen);
  if (rv != CKR_OK) {
    free(pubFrame);
    return rv;
  }
  STD_CALL(rv, haskoki_std_generate_key_pair(inst, (uint64_t)hSession,
                                             (uint64_t)pMechanism->mechanism, pubFrame, pubLen,
                                             privFrame, privLen, (uint64_t *)phPublicKey,
                                             (uint64_t *)phPrivateKey, entry_mech, entry_rev));
  free(pubFrame);
  free(privFrame);
  return rv;
}

CK_RV std_SignInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey) {
  STD_ENTER();
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_SIGN);
  }
  if (null_input(pMechanism->pParameter, pMechanism->ulParameterLen)) {
    return CKR_ARGUMENTS_BAD;
  }
  STD_RETURN(haskoki_std_sign_init(inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
                                   (uint8_t *)pMechanism->pParameter,
                                   (uint64_t)pMechanism->ulParameterLen, (uint64_t)hKey));
}

CK_RV std_Sign(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen,
               CK_BYTE_PTR pSignature, CK_ULONG_PTR pulSignatureLen) {
  STD_ENTER();
  if (pulSignatureLen == NULL_PTR || null_input(pData, ulDataLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_SIGN);
  }
  STD_RETURN(haskoki_std_sign(inst, (uint64_t)hSession, (uint8_t *)pData, (uint64_t)ulDataLen,
                              (uint8_t *)pSignature, (uint64_t *)pulSignatureLen));
}

CK_RV std_SignUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart, CK_ULONG ulPartLen) {
  STD_ENTER();
  if (null_input(pPart, ulPartLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_SIGN);
  }
  STD_RETURN(
      haskoki_std_sign_update(inst, (uint64_t)hSession, (uint8_t *)pPart, (uint64_t)ulPartLen));
}

CK_RV std_SignFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSignature,
                    CK_ULONG_PTR pulSignatureLen) {
  STD_ENTER();
  if (pulSignatureLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_SIGN);
  }
  STD_RETURN(haskoki_std_sign_final(inst, (uint64_t)hSession, (uint8_t *)pSignature,
                                    (uint64_t *)pulSignatureLen));
}

CK_RV std_VerifyInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                     CK_OBJECT_HANDLE hKey) {
  STD_ENTER();
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_VERIFY);
  }
  if (null_input(pMechanism->pParameter, pMechanism->ulParameterLen)) {
    return CKR_ARGUMENTS_BAD;
  }
  STD_RETURN(haskoki_std_verify_init(inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
                                     (uint8_t *)pMechanism->pParameter,
                                     (uint64_t)pMechanism->ulParameterLen, (uint64_t)hKey));
}

CK_RV std_Verify(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen,
                 CK_BYTE_PTR pSignature, CK_ULONG ulSignatureLen) {
  STD_ENTER();
  if (null_input(pData, ulDataLen) || null_input(pSignature, ulSignatureLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  STD_RETURN(haskoki_std_verify(inst, (uint64_t)hSession, (uint8_t *)pData, (uint64_t)ulDataLen,
                                (uint8_t *)pSignature, (uint64_t)ulSignatureLen));
}

CK_RV std_VerifyUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart, CK_ULONG ulPartLen) {
  STD_ENTER();
  if (null_input(pPart, ulPartLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  STD_RETURN(
      haskoki_std_verify_update(inst, (uint64_t)hSession, (uint8_t *)pPart, (uint64_t)ulPartLen));
}

CK_RV std_VerifyFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSignature, CK_ULONG ulSignatureLen) {
  STD_ENTER();
  if (null_input(pSignature, ulSignatureLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  STD_RETURN(haskoki_std_verify_final(inst, (uint64_t)hSession, (uint8_t *)pSignature,
                                      (uint64_t)ulSignatureLen));
}

CK_RV std_VerifySignatureInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                              CK_OBJECT_HANDLE hKey, CK_BYTE_PTR pSignature,
                              CK_ULONG ulSignatureLen) {
  STD_ENTER();
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_VERIFY);
  }
  if ((pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) ||
      (ulSignatureLen > 0 && pSignature == NULL_PTR)) {
    return CKR_ARGUMENTS_BAD;
  }
  STD_RETURN(haskoki_std_verify_signature_init(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism, (uint8_t *)pMechanism->pParameter,
      (uint64_t)pMechanism->ulParameterLen, (uint64_t)hKey, (uint8_t *)pSignature,
      (uint64_t)ulSignatureLen));
}

CK_RV std_VerifySignature(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen) {
  STD_ENTER();
  if (null_input(pData, ulDataLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  STD_RETURN(haskoki_std_verify_signature(inst, (uint64_t)hSession, (uint8_t *)pData,
                                          (uint64_t)ulDataLen));
}

CK_RV std_VerifySignatureUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart, CK_ULONG ulPartLen) {
  STD_ENTER();
  if (null_input(pPart, ulPartLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  STD_RETURN(haskoki_std_verify_signature_update(inst, (uint64_t)hSession, (uint8_t *)pPart,
                                                 (uint64_t)ulPartLen));
}

CK_RV std_VerifySignatureFinal(CK_SESSION_HANDLE hSession) {
  STD_ENTER();
  STD_RETURN(haskoki_std_verify_signature_final(inst, (uint64_t)hSession));
}

CK_RV std_SignRecoverInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                          CK_OBJECT_HANDLE hKey) {
  STD_ENTER();
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_SIGN_RECOVER);
  }
  if (null_input(pMechanism->pParameter, pMechanism->ulParameterLen)) {
    return CKR_ARGUMENTS_BAD;
  }
  STD_RETURN(haskoki_std_sign_recover_init(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism, (uint8_t *)pMechanism->pParameter,
      (uint64_t)pMechanism->ulParameterLen, (uint64_t)hKey));
}

CK_RV std_SignRecover(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen,
                      CK_BYTE_PTR pSignature, CK_ULONG_PTR pulSignatureLen) {
  STD_ENTER();
  if (pulSignatureLen == NULL_PTR || null_input(pData, ulDataLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_SIGN);
  }
  STD_RETURN(haskoki_std_sign_recover(inst, (uint64_t)hSession, (uint8_t *)pData,
                                      (uint64_t)ulDataLen, (uint8_t *)pSignature,
                                      (uint64_t *)pulSignatureLen));
}

CK_RV std_VerifyRecoverInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                            CK_OBJECT_HANDLE hKey) {
  STD_ENTER();
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_VERIFY_RECOVER);
  }
  if (null_input(pMechanism->pParameter, pMechanism->ulParameterLen)) {
    return CKR_ARGUMENTS_BAD;
  }
  STD_RETURN(haskoki_std_verify_recover_init(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism, (uint8_t *)pMechanism->pParameter,
      (uint64_t)pMechanism->ulParameterLen, (uint64_t)hKey));
}

CK_RV std_VerifyRecover(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSignature, CK_ULONG ulSignatureLen,
                        CK_BYTE_PTR pData, CK_ULONG_PTR pulDataLen) {
  STD_ENTER();
  if (pulDataLen == NULL_PTR || null_input(pSignature, ulSignatureLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  STD_RETURN(haskoki_std_verify_recover(inst, (uint64_t)hSession, (uint8_t *)pSignature,
                                        (uint64_t)ulSignatureLen, (uint8_t *)pData,
                                        (uint64_t *)pulDataLen));
}

CK_RV std_EncryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                      CK_OBJECT_HANDLE hKey) {
  STD_ENTER();
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_ENCRYPT);
  }
  if (null_input(pMechanism->pParameter, pMechanism->ulParameterLen)) {
    return CKR_ARGUMENTS_BAD;
  }
  STD_RETURN(haskoki_std_encrypt_init(inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
                                      (uint8_t *)pMechanism->pParameter,
                                      (uint64_t)pMechanism->ulParameterLen, (uint64_t)hKey));
}

CK_RV std_Encrypt(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen,
                  CK_BYTE_PTR pEncryptedData, CK_ULONG_PTR pulEncryptedDataLen) {
  STD_ENTER();
  if (pulEncryptedDataLen == NULL_PTR || null_input(pData, ulDataLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  STD_RETURN(haskoki_std_encrypt(inst, (uint64_t)hSession, (uint8_t *)pData, (uint64_t)ulDataLen,
                                 (uint8_t *)pEncryptedData, (uint64_t *)pulEncryptedDataLen));
}

CK_RV std_EncryptUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart, CK_ULONG ulPartLen,
                        CK_BYTE_PTR pEncryptedPart, CK_ULONG_PTR pulEncryptedPartLen) {
  STD_ENTER();
  if (pulEncryptedPartLen == NULL_PTR || null_input(pPart, ulPartLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  STD_RETURN(haskoki_std_encrypt_update(inst, (uint64_t)hSession, (uint8_t *)pPart,
                                        (uint64_t)ulPartLen, (uint8_t *)pEncryptedPart,
                                        (uint64_t *)pulEncryptedPartLen));
}

CK_RV std_EncryptFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pLastEncryptedPart,
                       CK_ULONG_PTR pulLastEncryptedPartLen) {
  STD_ENTER();
  if (pulLastEncryptedPartLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  STD_RETURN(haskoki_std_encrypt_final(inst, (uint64_t)hSession, (uint8_t *)pLastEncryptedPart,
                                       (uint64_t *)pulLastEncryptedPartLen));
}

CK_RV std_DecryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                      CK_OBJECT_HANDLE hKey) {
  STD_ENTER();
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_DECRYPT);
  }
  if (null_input(pMechanism->pParameter, pMechanism->ulParameterLen)) {
    return CKR_ARGUMENTS_BAD;
  }
  STD_RETURN(haskoki_std_decrypt_init(inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
                                      (uint8_t *)pMechanism->pParameter,
                                      (uint64_t)pMechanism->ulParameterLen, (uint64_t)hKey));
}

CK_RV std_Decrypt(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pEncryptedData,
                  CK_ULONG ulEncryptedDataLen, CK_BYTE_PTR pData, CK_ULONG_PTR pulDataLen) {
  STD_ENTER();
  if (pulDataLen == NULL_PTR || null_input(pEncryptedData, ulEncryptedDataLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  STD_RETURN(haskoki_std_decrypt(inst, (uint64_t)hSession, (uint8_t *)pEncryptedData,
                                 (uint64_t)ulEncryptedDataLen, (uint8_t *)pData,
                                 (uint64_t *)pulDataLen));
}

CK_RV std_DecryptUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pEncryptedPart,
                        CK_ULONG ulEncryptedPartLen, CK_BYTE_PTR pPart, CK_ULONG_PTR pulPartLen) {
  STD_ENTER();
  if (pulPartLen == NULL_PTR || null_input(pEncryptedPart, ulEncryptedPartLen)) {
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  STD_RETURN(haskoki_std_decrypt_update(inst, (uint64_t)hSession, (uint8_t *)pEncryptedPart,
                                        (uint64_t)ulEncryptedPartLen, (uint8_t *)pPart,
                                        (uint64_t *)pulPartLen));
}

CK_RV std_DecryptFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pLastPart,
                       CK_ULONG_PTR pulLastPartLen) {
  STD_ENTER();
  if (pulLastPartLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  STD_RETURN(haskoki_std_decrypt_final(inst, (uint64_t)hSession, (uint8_t *)pLastPart,
                                       (uint64_t *)pulLastPartLen));
}

/* Dual combined updates: a malformed pointer terminates both
 * sides (the joint step ends on both slots). */
CK_RV std_DigestEncryptUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart, CK_ULONG ulPartLen,
                              CK_BYTE_PTR pEncryptedPart, CK_ULONG_PTR pulEncryptedPartLen) {
  STD_ENTER();
  if (pulEncryptedPartLen == NULL_PTR || null_input(pPart, ulPartLen)) {
    (void)refuse_null_arg(hSession, HSK_SLOT_DIGEST);
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  STD_RETURN(haskoki_std_dual_digest_encrypt(inst, (uint64_t)hSession, (uint8_t *)pPart,
                                             (uint64_t)ulPartLen, (uint8_t *)pEncryptedPart,
                                             (uint64_t *)pulEncryptedPartLen));
}

CK_RV std_DecryptDigestUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pEncryptedPart,
                              CK_ULONG ulEncryptedPartLen, CK_BYTE_PTR pPart,
                              CK_ULONG_PTR pulPartLen) {
  STD_ENTER();
  if (pulPartLen == NULL_PTR || null_input(pEncryptedPart, ulEncryptedPartLen)) {
    (void)refuse_null_arg(hSession, HSK_SLOT_DIGEST);
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  STD_RETURN(haskoki_std_dual_decrypt_digest(inst, (uint64_t)hSession, (uint8_t *)pEncryptedPart,
                                             (uint64_t)ulEncryptedPartLen, (uint8_t *)pPart,
                                             (uint64_t *)pulPartLen));
}

CK_RV std_SignEncryptUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart, CK_ULONG ulPartLen,
                            CK_BYTE_PTR pEncryptedPart, CK_ULONG_PTR pulEncryptedPartLen) {
  STD_ENTER();
  if (pulEncryptedPartLen == NULL_PTR || null_input(pPart, ulPartLen)) {
    (void)refuse_null_arg(hSession, HSK_SLOT_SIGN);
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  STD_RETURN(haskoki_std_dual_sign_encrypt(inst, (uint64_t)hSession, (uint8_t *)pPart,
                                           (uint64_t)ulPartLen, (uint8_t *)pEncryptedPart,
                                           (uint64_t *)pulEncryptedPartLen));
}

CK_RV std_DecryptVerifyUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pEncryptedPart,
                              CK_ULONG ulEncryptedPartLen, CK_BYTE_PTR pPart,
                              CK_ULONG_PTR pulPartLen) {
  STD_ENTER();
  if (pulPartLen == NULL_PTR || null_input(pEncryptedPart, ulEncryptedPartLen)) {
    (void)refuse_null_arg(hSession, HSK_SLOT_VERIFY);
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  STD_RETURN(haskoki_std_dual_decrypt_verify(inst, (uint64_t)hSession, (uint8_t *)pEncryptedPart,
                                             (uint64_t)ulEncryptedPartLen, (uint8_t *)pPart,
                                             (uint64_t *)pulPartLen));
}

CK_RV std_GenerateRandom(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pRandomData,
                         CK_ULONG ulRandomLen) {
  STD_ENTER();
  if (pRandomData == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  STD_RETURN(haskoki_std_generate_random(inst, (uint64_t)hSession, (uint8_t *)pRandomData,
                                         (uint64_t)ulRandomLen));
}

CK_RV std_SeedRandom(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSeed, CK_ULONG ulSeedLen) {
  STD_ENTER();
  /* No C-level NULL check here (unlike std_GenerateRandom): NULL
   * with length 0 is a vacuous OK, and the bad-session-first
   * precedence lives in Haskell, which owns the buffer checks. */
  STD_RETURN(
      haskoki_std_seed_random(inst, (uint64_t)hSession, (uint8_t *)pSeed, (uint64_t)ulSeedLen));
}

CK_RV std_WrapKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                  CK_OBJECT_HANDLE hWrappingKey, CK_OBJECT_HANDLE hKey, CK_BYTE_PTR pWrappedKey,
                  CK_ULONG_PTR pulWrappedKeyLen) {
  STD_ENTER();
  if (pMechanism == NULL_PTR || pulWrappedKeyLen == NULL_PTR ||
      null_input(pMechanism->pParameter, pMechanism->ulParameterLen)) {
    return CKR_ARGUMENTS_BAD;
  }
  STD_RETURN(haskoki_std_wrap_key(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism, (uint8_t *)pMechanism->pParameter,
      (uint64_t)pMechanism->ulParameterLen, (uint64_t)hWrappingKey, (uint64_t)hKey,
      (uint8_t *)pWrappedKey, (uint64_t *)pulWrappedKeyLen));
}

CK_RV std_UnwrapKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                    CK_OBJECT_HANDLE hUnwrappingKey, CK_BYTE_PTR pWrappedKey,
                    CK_ULONG ulWrappedKeyLen, CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulAttributeCount,
                    CK_OBJECT_HANDLE_PTR phKey) {
  STD_ENTER();
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR || phKey == NULL_PTR ||
      null_input(pMechanism->pParameter, pMechanism->ulParameterLen) ||
      null_input(pWrappedKey, ulWrappedKeyLen) || null_input(pTemplate, ulAttributeCount)) {
    return CKR_ARGUMENTS_BAD;
  }
  rv = haskoki_std_pack_template(pTemplate, (unsigned long)ulAttributeCount, &frame, &frameLen);
  if (rv != CKR_OK) {
    return rv;
  }
  STD_CALL(rv, haskoki_std_unwrap_key(
                   inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
                   (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
                   (uint64_t)hUnwrappingKey, (uint8_t *)pWrappedKey, (uint64_t)ulWrappedKeyLen,
                   frame, frameLen, (uint64_t *)phKey));
  free(frame);
  return rv;
}

CK_RV std_WrapKeyAuthenticated(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                               CK_OBJECT_HANDLE hWrappingKey, CK_OBJECT_HANDLE hKey,
                               CK_BYTE_PTR pAssociatedData, CK_ULONG ulAssociatedDataLen,
                               CK_BYTE_PTR pWrappedKey, CK_ULONG_PTR pulWrappedKeyLen) {
  STD_ENTER();
  if (pMechanism == NULL_PTR || pulWrappedKeyLen == NULL_PTR ||
      null_input(pMechanism->pParameter, pMechanism->ulParameterLen) ||
      null_input(pAssociatedData, ulAssociatedDataLen)) {
    return CKR_ARGUMENTS_BAD;
  }
  STD_RETURN(haskoki_std_wrap_key_authenticated(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism, (uint8_t *)pMechanism->pParameter,
      (uint64_t)pMechanism->ulParameterLen, (uint64_t)hWrappingKey, (uint64_t)hKey,
      (uint8_t *)pAssociatedData, (uint64_t)ulAssociatedDataLen, (uint8_t *)pWrappedKey,
      (uint64_t *)pulWrappedKeyLen));
}

CK_RV std_UnwrapKeyAuthenticated(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                                 CK_OBJECT_HANDLE hUnwrappingKey, CK_BYTE_PTR pWrappedKey,
                                 CK_ULONG ulWrappedKeyLen, CK_ATTRIBUTE_PTR pTemplate,
                                 CK_ULONG ulAttributeCount, CK_BYTE_PTR pAssociatedData,
                                 CK_ULONG ulAssociatedDataLen, CK_OBJECT_HANDLE_PTR phKey) {
  STD_ENTER();
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR || phKey == NULL_PTR ||
      null_input(pMechanism->pParameter, pMechanism->ulParameterLen) ||
      null_input(pWrappedKey, ulWrappedKeyLen) || null_input(pTemplate, ulAttributeCount) ||
      null_input(pAssociatedData, ulAssociatedDataLen)) {
    return CKR_ARGUMENTS_BAD;
  }
  rv = haskoki_std_pack_template(pTemplate, (unsigned long)ulAttributeCount, &frame, &frameLen);
  if (rv != CKR_OK) {
    return rv;
  }
  STD_CALL(rv, haskoki_std_unwrap_key_authenticated(
                   inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
                   (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
                   (uint64_t)hUnwrappingKey, (uint8_t *)pWrappedKey, (uint64_t)ulWrappedKeyLen,
                   frame, frameLen, (uint8_t *)pAssociatedData, (uint64_t)ulAssociatedDataLen,
                   (uint64_t *)phKey));
  free(frame);
  return rv;
}

CK_RV std_EncapsulateKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                         CK_OBJECT_HANDLE hPublicKey, CK_ATTRIBUTE_PTR pTemplate,
                         CK_ULONG ulAttributeCount, CK_BYTE_PTR pCiphertext,
                         CK_ULONG_PTR pulCiphertextLen, CK_OBJECT_HANDLE_PTR phKey) {
  STD_ENTER();
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV rv = 0;
  /* NULL pCiphertext is the length query (legal); the length
   * out-word and the key handle out-pointer are mandatory. */
  if (pMechanism == NULL_PTR || pulCiphertextLen == NULL_PTR || phKey == NULL_PTR ||
      null_input(pMechanism->pParameter, pMechanism->ulParameterLen) ||
      null_input(pTemplate, ulAttributeCount)) {
    return CKR_ARGUMENTS_BAD;
  }
  rv = haskoki_std_pack_template(pTemplate, (unsigned long)ulAttributeCount, &frame, &frameLen);
  if (rv != CKR_OK) {
    return rv;
  }
  STD_CALL(rv, haskoki_std_encapsulate_key(
                   inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
                   (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
                   (uint64_t)hPublicKey, frame, frameLen, (uint8_t *)pCiphertext,
                   (uint64_t *)pulCiphertextLen, (uint64_t *)phKey));
  free(frame);
  return rv;
}

CK_RV std_DecapsulateKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                         CK_OBJECT_HANDLE hPrivateKey, CK_ATTRIBUTE_PTR pTemplate,
                         CK_ULONG ulAttributeCount, CK_BYTE_PTR pCiphertext,
                         CK_ULONG ulCiphertextLen, CK_OBJECT_HANDLE_PTR phKey) {
  STD_ENTER();
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR || phKey == NULL_PTR ||
      null_input(pMechanism->pParameter, pMechanism->ulParameterLen) ||
      null_input(pCiphertext, ulCiphertextLen) || null_input(pTemplate, ulAttributeCount)) {
    return CKR_ARGUMENTS_BAD;
  }
  rv = haskoki_std_pack_template(pTemplate, (unsigned long)ulAttributeCount, &frame, &frameLen);
  if (rv != CKR_OK) {
    return rv;
  }
  STD_CALL(rv, haskoki_std_decapsulate_key(
                   inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
                   (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
                   (uint64_t)hPrivateKey, (uint8_t *)pCiphertext, (uint64_t)ulCiphertextLen, frame,
                   frameLen, (uint64_t *)phKey));
  free(frame);
  return rv;
}

/* HKDF parameter classes: the engine serves extract, expand and
 * both with a SHA-2 hash and NULL/DATA
 * salt. Malformed calls (bad pointers, unknown salt type, no
 * stage selected) are ARGUMENTS_BAD; well-formed but unserved
 * profiles (other PRFs, salt-as-key) are
 * MECHANISM_PARAM_INVALID. Nothing is silently reinterpreted. */
typedef enum hkdf_class { HKDF_SERVE = 0, HKDF_MALFORMED = 1, HKDF_UNSERVED = 2 } hkdf_class_t;

/* Native PRF hash mechanism onto the engine-local digest code
 * (core/Haskoki/Recipe/Kdf.hs kdfCodeDigest): the served class is
 * SHA-1 and the six SHA-2 hashes, each named by the hash or by its
 * HMAC mechanism (Java 25 and GnuTLS pass the latter; the standard has
 * the hash, and CKM_HKDF_DATA takes only that). Anything else
 * (SHA-3, MD5, unknown ids) maps to 0 and refuses UNSERVED. */
static uint64_t hkdf_prf_code(CK_MECHANISM_TYPE prf) {
  switch (prf) {
    case CKM_SHA_1:
    case CKM_SHA_1_HMAC:
      return 2ULL;
    case CKM_SHA224:
    case CKM_SHA224_HMAC:
      return 3ULL;
    case CKM_SHA256:
    case CKM_SHA256_HMAC:
      return 4ULL;
    case CKM_SHA384:
    case CKM_SHA384_HMAC:
      return 5ULL;
    case CKM_SHA512:
    case CKM_SHA512_HMAC:
      return 6ULL;
    case CKM_SHA512_224:
    case CKM_SHA512_224_HMAC:
      return 7ULL;
    case CKM_SHA512_256:
    case CKM_SHA512_256_HMAC:
      return 8ULL;
    default:
      return 0ULL;
  }
}

static int hkdf_prf_is_hmac(CK_MECHANISM_TYPE prf) {
  return prf == CKM_SHA_1_HMAC || prf == CKM_SHA224_HMAC || prf == CKM_SHA256_HMAC ||
         prf == CKM_SHA384_HMAC || prf == CKM_SHA512_HMAC || prf == CKM_SHA512_224_HMAC ||
         prf == CKM_SHA512_256_HMAC;
}

static hkdf_class_t hkdf_params_class(CK_MECHANISM_TYPE mech, const CK_HKDF_PARAMS *hp) {
  if (hp->bExtract == CK_FALSE && hp->bExpand == CK_FALSE) {
    return HKDF_MALFORMED;
  }
  /* The salt belongs to the extract stage, the info string to the
   * expand stage; without its stage a field is ignored. */
  if (hp->bExtract != CK_FALSE) {
    switch (hp->ulSaltType) {
      case CKF_HKDF_SALT_NULL:
        if (hp->ulSaltLen != 0) return HKDF_MALFORMED;
        break;
      case CKF_HKDF_SALT_DATA:
        if (hp->ulSaltLen > 0 && hp->pSalt == NULL_PTR) return HKDF_MALFORMED;
        break;
      case CKF_HKDF_SALT_KEY:
        if (hp->hSaltKey == 0) return HKDF_MALFORMED;
        break;
      default:
        return HKDF_MALFORMED;
    }
    if (hp->ulSaltType != CKF_HKDF_SALT_KEY && hp->hSaltKey != 0) {
      return HKDF_MALFORMED;
    }
  }
  if (hp->bExpand != CK_FALSE && hp->ulInfoLen > 0 && hp->pInfo == NULL_PTR) {
    return HKDF_MALFORMED;
  }
  if (hkdf_prf_code(hp->prfHashMechanism) == 0ULL ||
      (mech == CKM_HKDF_DATA && hkdf_prf_is_hmac(hp->prfHashMechanism))) {
    return HKDF_UNSERVED;
  }
  if (hp->bExtract != CK_FALSE && hp->ulSaltType == CKF_HKDF_SALT_KEY) {
    return HKDF_UNSERVED;
  }
  return HKDF_SERVE;
}

/* Derive mechanisms served through the opaque Haskell intake
 * (ECDH + DH + SHA-KDF rows + PBKD2 + the DES/SEED encrypt-data
 * rows + TLS-PRF + SP 800-108 rows + TLS-KDF
 * rows + the pub-from-priv row; mirrors the
 * Haskoki.Recipe.Ecdh/Dh/Kdf/TlsPrf/Sp800108/TlsKdf/Ssl3/PubPriv
 * tables - Haskell re-checks membership before planning). */
static int derive_opaque_ok(CK_MECHANISM_TYPE mech) {
  switch (mech) {
    case CKM_TLS_PRF:
    case CKM_SP800_108_COUNTER_KDF:
    case CKM_SP800_108_FEEDBACK_KDF:
    case CKM_SP800_108_DOUBLE_PIPELINE_KDF:
    case CKM_TLS_MASTER_KEY_DERIVE:
    case CKM_TLS_MASTER_KEY_DERIVE_DH:
    case CKM_TLS12_MASTER_KEY_DERIVE:
    case CKM_TLS12_MASTER_KEY_DERIVE_DH:
    case CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE:
    case CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH:
    case CKM_TLS12_KDF:
    case CKM_TLS_KDF:
    case CKM_BLAKE2B_160_KEY_DERIVE:
    case CKM_BLAKE2B_256_KEY_DERIVE:
    case CKM_BLAKE2B_384_KEY_DERIVE:
    case CKM_BLAKE2B_512_KEY_DERIVE:
    case CKM_AES_CBC_ENCRYPT_DATA:
    case CKM_AES_ECB_ENCRYPT_DATA:
    case CKM_ARIA_CBC_ENCRYPT_DATA:
    case CKM_ARIA_ECB_ENCRYPT_DATA:
    case CKM_CAMELLIA_CBC_ENCRYPT_DATA:
    case CKM_CAMELLIA_ECB_ENCRYPT_DATA:
    case CKM_DES3_CBC_ENCRYPT_DATA:
    case CKM_DES3_ECB_ENCRYPT_DATA:
    case CKM_DES_CBC_ENCRYPT_DATA:
    case CKM_DES_ECB_ENCRYPT_DATA:
    case CKM_SEED_CBC_ENCRYPT_DATA:
    case CKM_SEED_ECB_ENCRYPT_DATA:
    case CKM_ECDH1_DERIVE:
    case CKM_ECDH1_COFACTOR_DERIVE:
    case CKM_DH_PKCS_DERIVE:
    case CKM_X9_42_DH_DERIVE:
    case CKM_PKCS5_PBKD2:
    case CKM_MD5_KEY_DERIVATION:
    case CKM_SHAKE_128_KEY_DERIVATION:
    case CKM_SHAKE_256_KEY_DERIVATION:
    case CKM_SHA1_KEY_DERIVATION:
    case CKM_SHA224_KEY_DERIVATION:
    case CKM_SHA256_KEY_DERIVATION:
    case CKM_SHA384_KEY_DERIVATION:
    case CKM_SHA512_KEY_DERIVATION:
    case CKM_SHA512_224_KEY_DERIVATION:
    case CKM_SHA512_256_KEY_DERIVATION:
    case CKM_SHA3_224_KEY_DERIVATION:
    case CKM_SHA3_256_KEY_DERIVATION:
    case CKM_SHA3_384_KEY_DERIVATION:
    case CKM_SHA3_512_KEY_DERIVATION:
    case CKM_IKE2_PRF_PLUS_DERIVE:
    case CKM_IKE_PRF_DERIVE:
    case CKM_IKE1_PRF_DERIVE:
    case CKM_IKE1_EXTENDED_DERIVE:
    case 0x54:       /* CKM_IKE2_PRF_MULTI_KEY_DERIVE (experimental, opt-in gated in Haskell) */
    case 0x55:       /* CKM_IKE2_PRF_RESUME_DERIVE (experimental, opt-in gated in Haskell) */
    case 0x80535348: /* CKM_HASKOKI_SSH_KDF (experimental, opt-in gated in Haskell) */
    case CKM_CONCATENATE_BASE_AND_KEY:
    case CKM_CONCATENATE_BASE_AND_DATA:
    case CKM_CONCATENATE_DATA_AND_BASE:
    case CKM_XOR_BASE_AND_DATA:
    case CKM_EXTRACT_KEY_FROM_KEY:
    case CKM_TLS_KEY_AND_MAC_DERIVE:
    case CKM_TLS12_KEY_AND_MAC_DERIVE:
    case CKM_TLS12_KEY_SAFE_DERIVE:
    case CKM_SSL3_MASTER_KEY_DERIVE:
    case CKM_SSL3_MASTER_KEY_DERIVE_DH:
    case CKM_SSL3_KEY_AND_MAC_DERIVE:
    case CKM_PUB_KEY_FROM_PRIV_KEY:
      return 1;
    default:
      return 0;
  }
}

/* The key-material quartet accepts a NULL phKey: its outputs live in
 * the mechanism params (v3.2 section 6.39.6/section 6.40.6: phKey "should be a
 * NULL_PTR"). Every other row still demands the slot. */
static int derive_null_phkey_ok(CK_MECHANISM_TYPE mech) {
  return mech == CKM_TLS_KEY_AND_MAC_DERIVE || mech == CKM_TLS12_KEY_AND_MAC_DERIVE ||
         mech == CKM_TLS12_KEY_SAFE_DERIVE || mech == CKM_SSL3_KEY_AND_MAC_DERIVE;
}

/* Opaque derive arm: pack the template frame and forward the
 * mechanism id plus the raw parameter image; struct decoding and
 * all checks after the frame pack run in Haskell (ECDH base
 * resolution and the EC key-type check run before parameter shape
 * is examined). */
static CK_RV std_derive_opaque(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                               CK_OBJECT_HANDLE hBaseKey, CK_ATTRIBUTE_PTR pTemplate,
                               CK_ULONG ulAttributeCount, CK_OBJECT_HANDLE_PTR phKey) {
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV rv = 0;
  if (null_input(pTemplate, ulAttributeCount)) {
    return CKR_ARGUMENTS_BAD;
  }
  rv = haskoki_std_pack_template(pTemplate, (unsigned long)ulAttributeCount, &frame, &frameLen);
  if (rv != CKR_OK) {
    return rv;
  }
  STD_CALL(rv, haskoki_std_derive_opaque(inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
                                         (uint8_t *)pMechanism->pParameter,
                                         (uint64_t)pMechanism->ulParameterLen, (uint64_t)hBaseKey,
                                         frame, frameLen, (uint64_t *)phKey));
  free(frame);
  return rv;
}

CK_RV std_DeriveKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                    CK_OBJECT_HANDLE hBaseKey, CK_ATTRIBUTE_PTR pTemplate,
                    CK_ULONG ulAttributeCount, CK_OBJECT_HANDLE_PTR phKey) {
  STD_ENTER();
  const CK_HKDF_PARAMS *hp = NULL;
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (phKey == NULL_PTR && !derive_null_phkey_ok(pMechanism->mechanism)) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pMechanism->mechanism != CKM_HKDF_DERIVE && pMechanism->mechanism != CKM_HKDF_DATA) {
    if (!derive_opaque_ok(pMechanism->mechanism)) {
      return CKR_MECHANISM_INVALID;
    }
    return std_derive_opaque(hSession, pMechanism, hBaseKey, pTemplate, ulAttributeCount, phKey);
  }
  if (pMechanism->pParameter == NULL_PTR ||
      pMechanism->ulParameterLen != (CK_ULONG)sizeof(CK_HKDF_PARAMS)) {
    return CKR_ARGUMENTS_BAD;
  }
  hp = (const CK_HKDF_PARAMS *)pMechanism->pParameter;
  {
    hkdf_class_t cls = hkdf_params_class(pMechanism->mechanism, hp);
    if (cls == HKDF_MALFORMED) {
      return CKR_ARGUMENTS_BAD;
    }
    if (cls == HKDF_UNSERVED) {
      return CKR_MECHANISM_PARAM_INVALID;
    }
  }
  if (null_input(pTemplate, ulAttributeCount)) {
    return CKR_ARGUMENTS_BAD;
  }
  rv = haskoki_std_pack_template(pTemplate, (unsigned long)ulAttributeCount, &frame, &frameLen);
  if (rv != CKR_OK) {
    return rv;
  }
  const int salted = hp->bExtract != CK_FALSE;
  const int informed = hp->bExpand != CK_FALSE;
  STD_CALL(rv, haskoki_std_derive_hkdf(
                   inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
                   informed ? (uint8_t *)hp->pInfo : NULL, informed ? (uint64_t)hp->ulInfoLen : 0,
                   salted ? (uint8_t *)hp->pSalt : NULL, salted ? (uint64_t)hp->ulSaltLen : 0,
                   (salted ? 1ULL : 0ULL) | (informed ? 2ULL : 0ULL),
                   hkdf_prf_code(hp->prfHashMechanism), (uint64_t)hBaseKey, frame, frameLen,
                   (uint64_t *)phKey));
  free(frame);
  return rv;
}
