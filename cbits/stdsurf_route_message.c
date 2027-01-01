/* cbits/stdsurf_route_message.c - routed bodies: the 3.0 message
 * calls (encrypt/decrypt/sign/verify, one-shot/begin/next/final).
 *
 * One of the three routed-body TUs behind cbits/standard_surface.c
 * (see also stdsurf_route_general.c and stdsurf_route_crypto.c).
 * Lock discipline: see stdsurf_resolve in cbits/stdsurf_internal.h.
 */

#include "stdsurf_internal.h"

CK_RV std_MessageEncryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism,
                             CK_OBJECT_HANDLE hKey) {
  STD_ENTER();
  if (pMechanism == NULL) return terminate_operation(hSession, HSK_OP_MESSAGE_ENCRYPT);
  if (null_input(pMechanism->pParameter, pMechanism->ulParameterLen)) return CKR_ARGUMENTS_BAD;
  STD_RETURN(haskoki_std_message_encrypt_init(inst, hSession, pMechanism->mechanism,
                                              (unsigned char *)pMechanism->pParameter,
                                              pMechanism->ulParameterLen, hKey));
}

CK_RV std_EncryptMessage(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen,
                         CK_BYTE *pAssociatedData, CK_ULONG ulAssociatedDataLen,
                         CK_BYTE *pPlaintext, CK_ULONG ulPlaintextLen, CK_BYTE *pCiphertext,
                         CK_ULONG *pulCiphertextLen) {
  STD_ENTER();
  if (pulCiphertextLen == NULL || null_input(pParameter, ulParameterLen) ||
      null_input(pAssociatedData, ulAssociatedDataLen) || null_input(pPlaintext, ulPlaintextLen))
    return CKR_ARGUMENTS_BAD;
  STD_RETURN(haskoki_std_message_encrypt(
      inst, hSession, (unsigned char *)pParameter, ulParameterLen, pAssociatedData,
      ulAssociatedDataLen, pPlaintext, ulPlaintextLen, pCiphertext, pulCiphertextLen));
}

CK_RV std_EncryptMessageBegin(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen,
                              CK_BYTE *pAssociatedData, CK_ULONG ulAssociatedDataLen) {
  STD_ENTER();
  if (null_input(pParameter, ulParameterLen) || null_input(pAssociatedData, ulAssociatedDataLen))
    return CKR_ARGUMENTS_BAD;
  STD_RETURN(haskoki_std_message_encrypt_begin(inst, hSession, (unsigned char *)pParameter,
                                               ulParameterLen, pAssociatedData,
                                               ulAssociatedDataLen));
}

CK_RV std_EncryptMessageNext(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen,
                             CK_BYTE *pPlaintextPart, CK_ULONG ulPlaintextPartLen,
                             CK_BYTE *pCiphertextPart, CK_ULONG *pulCiphertextPartLen,
                             CK_FLAGS flags) {
  STD_ENTER();
  /* A malformed Next aborts the open message (v3.2 5.9.4): the
   * refusal still reports bad arguments. */
  if (pulCiphertextPartLen == NULL || null_input(pParameter, ulParameterLen) ||
      null_input(pPlaintextPart, ulPlaintextPartLen) || ((flags & ~CKF_END_OF_MESSAGE) != 0)) {
    STD_RETURN(haskoki_std_message_abort_next(inst, hSession, HSK_OP_MESSAGE_ENCRYPT));
  }
  STD_RETURN(haskoki_std_message_encrypt_next(inst, hSession, (unsigned char *)pParameter,
                                              ulParameterLen, pPlaintextPart, ulPlaintextPartLen,
                                              pCiphertextPart, pulCiphertextPartLen,
                                              (flags & CKF_END_OF_MESSAGE) ? 1UL : 0UL));
}

CK_RV std_MessageEncryptFinal(CK_SESSION_HANDLE hSession) {
  STD_ENTER();
  STD_RETURN(haskoki_std_message_encrypt_final(inst, hSession));
}

CK_RV std_MessageDecryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism,
                             CK_OBJECT_HANDLE hKey) {
  STD_ENTER();
  if (pMechanism == NULL) return terminate_operation(hSession, HSK_OP_MESSAGE_DECRYPT);
  if (null_input(pMechanism->pParameter, pMechanism->ulParameterLen)) return CKR_ARGUMENTS_BAD;
  STD_RETURN(haskoki_std_message_decrypt_init(inst, hSession, pMechanism->mechanism,
                                              (unsigned char *)pMechanism->pParameter,
                                              pMechanism->ulParameterLen, hKey));
}

CK_RV std_DecryptMessage(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen,
                         CK_BYTE *pAssociatedData, CK_ULONG ulAssociatedDataLen,
                         CK_BYTE *pCiphertext, CK_ULONG ulCiphertextLen, CK_BYTE *pPlaintext,
                         CK_ULONG *pulPlaintextLen) {
  STD_ENTER();
  if (pulPlaintextLen == NULL || null_input(pParameter, ulParameterLen) ||
      null_input(pAssociatedData, ulAssociatedDataLen) || null_input(pCiphertext, ulCiphertextLen))
    return CKR_ARGUMENTS_BAD;
  STD_RETURN(haskoki_std_message_decrypt(
      inst, hSession, (unsigned char *)pParameter, ulParameterLen, pAssociatedData,
      ulAssociatedDataLen, pCiphertext, ulCiphertextLen, pPlaintext, pulPlaintextLen));
}

CK_RV std_DecryptMessageBegin(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen,
                              CK_BYTE *pAssociatedData, CK_ULONG ulAssociatedDataLen) {
  STD_ENTER();
  if (null_input(pParameter, ulParameterLen) || null_input(pAssociatedData, ulAssociatedDataLen))
    return CKR_ARGUMENTS_BAD;
  STD_RETURN(haskoki_std_message_decrypt_begin(inst, hSession, (unsigned char *)pParameter,
                                               ulParameterLen, pAssociatedData,
                                               ulAssociatedDataLen));
}

CK_RV std_DecryptMessageNext(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen,
                             CK_BYTE *pCiphertextPart, CK_ULONG ulCiphertextPartLen,
                             CK_BYTE *pPlaintextPart, CK_ULONG *pulPlaintextPartLen,
                             CK_FLAGS flags) {
  STD_ENTER();
  /* A malformed Next aborts the open message (v3.2 5.11.4): the
   * refusal still reports bad arguments. */
  if (pulPlaintextPartLen == NULL || null_input(pParameter, ulParameterLen) ||
      null_input(pCiphertextPart, ulCiphertextPartLen) || ((flags & ~CKF_END_OF_MESSAGE) != 0)) {
    STD_RETURN(haskoki_std_message_abort_next(inst, hSession, HSK_OP_MESSAGE_DECRYPT));
  }
  STD_RETURN(haskoki_std_message_decrypt_next(inst, hSession, (unsigned char *)pParameter,
                                              ulParameterLen, pCiphertextPart, ulCiphertextPartLen,
                                              pPlaintextPart, pulPlaintextPartLen,
                                              (flags & CKF_END_OF_MESSAGE) ? 1UL : 0UL));
}

CK_RV std_MessageDecryptFinal(CK_SESSION_HANDLE hSession) {
  STD_ENTER();
  STD_RETURN(haskoki_std_message_decrypt_final(inst, hSession));
}

CK_RV std_MessageSignInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism,
                          CK_OBJECT_HANDLE hKey) {
  STD_ENTER();
  if (pMechanism == NULL) return terminate_operation(hSession, HSK_OP_MESSAGE_SIGN);
  if (null_input(pMechanism->pParameter, pMechanism->ulParameterLen)) return CKR_ARGUMENTS_BAD;
  STD_RETURN(haskoki_std_message_sign_init(inst, hSession, pMechanism->mechanism,
                                           (unsigned char *)pMechanism->pParameter,
                                           pMechanism->ulParameterLen, hKey));
}

CK_RV std_SignMessage(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen,
                      CK_BYTE *pData, CK_ULONG ulDataLen, CK_BYTE *pSignature,
                      CK_ULONG *pulSignatureLen) {
  STD_ENTER();
  if (pulSignatureLen == NULL || null_input(pParameter, ulParameterLen) ||
      null_input(pData, ulDataLen))
    return CKR_ARGUMENTS_BAD;
  STD_RETURN(haskoki_std_message_sign(inst, hSession, (unsigned char *)pParameter, ulParameterLen,
                                      pData, ulDataLen, pSignature, pulSignatureLen));
}

CK_RV std_SignMessageBegin(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen) {
  STD_ENTER();
  if (null_input(pParameter, ulParameterLen)) return CKR_ARGUMENTS_BAD;
  STD_RETURN(
      haskoki_std_message_sign_begin(inst, hSession, (unsigned char *)pParameter, ulParameterLen));
}

CK_RV std_SignMessageNext(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen,
                          CK_BYTE *pDataPart, CK_ULONG ulDataPartLen, CK_BYTE *pSignature,
                          CK_ULONG *pulSignatureLen) {
  STD_ENTER();
  /* A malformed Next aborts the open message (v3.2 5.14.4): the
   * refusal still reports bad arguments. */
  if (null_input(pParameter, ulParameterLen) || null_input(pDataPart, ulDataPartLen)) {
    STD_RETURN(haskoki_std_message_abort_next(inst, hSession, HSK_OP_MESSAGE_SIGN));
  }
  STD_RETURN(haskoki_std_message_sign_next(inst, hSession, (unsigned char *)pParameter,
                                           ulParameterLen, pDataPart, ulDataPartLen, pSignature,
                                           pulSignatureLen));
}

CK_RV std_MessageSignFinal(CK_SESSION_HANDLE hSession) {
  STD_ENTER();
  STD_RETURN(haskoki_std_message_sign_final(inst, hSession));
}

CK_RV std_MessageVerifyInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism,
                            CK_OBJECT_HANDLE hKey) {
  STD_ENTER();
  if (pMechanism == NULL) return terminate_operation(hSession, HSK_OP_MESSAGE_VERIFY);
  if (null_input(pMechanism->pParameter, pMechanism->ulParameterLen)) return CKR_ARGUMENTS_BAD;
  STD_RETURN(haskoki_std_message_verify_init(inst, hSession, pMechanism->mechanism,
                                             (unsigned char *)pMechanism->pParameter,
                                             pMechanism->ulParameterLen, hKey));
}

CK_RV std_VerifyMessage(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen,
                        CK_BYTE *pData, CK_ULONG ulDataLen, CK_BYTE *pSignature,
                        CK_ULONG ulSignatureLen) {
  STD_ENTER();
  if (null_input(pParameter, ulParameterLen) || null_input(pData, ulDataLen) ||
      null_input(pSignature, ulSignatureLen))
    return CKR_ARGUMENTS_BAD;
  STD_RETURN(haskoki_std_message_verify(inst, hSession, (unsigned char *)pParameter, ulParameterLen,
                                        pData, ulDataLen, pSignature, ulSignatureLen));
}

CK_RV std_VerifyMessageBegin(CK_SESSION_HANDLE hSession, void *pParameter,
                             CK_ULONG ulParameterLen) {
  STD_ENTER();
  if (null_input(pParameter, ulParameterLen)) return CKR_ARGUMENTS_BAD;
  STD_RETURN(haskoki_std_message_verify_begin(inst, hSession, (unsigned char *)pParameter,
                                              ulParameterLen));
}

CK_RV std_VerifyMessageNext(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen,
                            CK_BYTE *pDataPart, CK_ULONG ulDataPartLen, CK_BYTE *pSignature,
                            CK_ULONG ulSignatureLen) {
  STD_ENTER();
  /* A malformed Next aborts the open message (v3.2 5.14.4): the
   * refusal still reports bad arguments. */
  if (null_input(pParameter, ulParameterLen) || null_input(pDataPart, ulDataPartLen) ||
      null_input(pSignature, ulSignatureLen)) {
    STD_RETURN(haskoki_std_message_abort_next(inst, hSession, HSK_OP_MESSAGE_VERIFY));
  }
  STD_RETURN(haskoki_std_message_verify_next(inst, hSession, (unsigned char *)pParameter,
                                             ulParameterLen, pDataPart, ulDataPartLen, pSignature,
                                             ulSignatureLen));
}

CK_RV std_MessageVerifyFinal(CK_SESSION_HANDLE hSession) {
  STD_ENTER();
  STD_RETURN(haskoki_std_message_verify_final(inst, hSession));
}
