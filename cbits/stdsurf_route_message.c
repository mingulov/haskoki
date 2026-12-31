/* cbits/stdsurf_route_message.c - routed bodies: the 3.0 message
 * calls (encrypt/decrypt/sign/verify, one-shot/begin/next/final).
 *
 * One of the three routed-body TUs behind cbits/standard_surface.c
 * (see also stdsurf_route_general.c and stdsurf_route_crypto.c).
 * Lock discipline: see stdsurf_resolve in cbits/stdsurf_internal.h.
 */

#include "stdsurf_internal.h"

CK_RV std_MessageEncryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pMechanism == NULL) return terminate_operation(hSession, HSK_OP_MESSAGE_ENCRYPT);
  if (pMechanism->pParameter == NULL && pMechanism->ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_encrypt_init(inst, hSession, pMechanism->mechanism, (unsigned char *)pMechanism->pParameter, pMechanism->ulParameterLen, hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_EncryptMessage(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pAssociatedData, CK_ULONG ulAssociatedDataLen, CK_BYTE *pPlaintext, CK_ULONG ulPlaintextLen, CK_BYTE *pCiphertext, CK_ULONG *pulCiphertextLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pulCiphertextLen == NULL) return CKR_ARGUMENTS_BAD;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  if (pAssociatedData == NULL && ulAssociatedDataLen > 0) return CKR_ARGUMENTS_BAD;
  if (pPlaintext == NULL && ulPlaintextLen > 0) return CKR_ARGUMENTS_BAD;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_encrypt(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pAssociatedData, ulAssociatedDataLen, pPlaintext, ulPlaintextLen, pCiphertext, pulCiphertextLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_EncryptMessageBegin(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pAssociatedData, CK_ULONG ulAssociatedDataLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  if (pAssociatedData == NULL && ulAssociatedDataLen > 0) return CKR_ARGUMENTS_BAD;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_encrypt_begin(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pAssociatedData, ulAssociatedDataLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_EncryptMessageNext(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pPlaintextPart, CK_ULONG ulPlaintextPartLen, CK_BYTE *pCiphertextPart, CK_ULONG *pulCiphertextPartLen, CK_FLAGS flags) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  /* A malformed Next aborts the open message (v3.2 5.9.4): the
   * refusal still reports bad arguments. */
  if (pulCiphertextPartLen == NULL || (pParameter == NULL && ulParameterLen > 0) ||
      (pPlaintextPart == NULL && ulPlaintextPartLen > 0) || ((flags & ~CKF_END_OF_MESSAGE) != 0)) {
    rv = (CK_RV)haskoki_std_message_abort_next(inst, hSession, HSK_OP_MESSAGE_ENCRYPT);
    (void)haskoki_state_unlock();
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_encrypt_next(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pPlaintextPart, ulPlaintextPartLen, pCiphertextPart, pulCiphertextPartLen, (flags & CKF_END_OF_MESSAGE) ? 1UL : 0UL);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_MessageEncryptFinal(CK_SESSION_HANDLE hSession) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_encrypt_final(inst, hSession);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_MessageDecryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pMechanism == NULL) return terminate_operation(hSession, HSK_OP_MESSAGE_DECRYPT);
  if (pMechanism->pParameter == NULL && pMechanism->ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_decrypt_init(inst, hSession, pMechanism->mechanism, (unsigned char *)pMechanism->pParameter, pMechanism->ulParameterLen, hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DecryptMessage(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pAssociatedData, CK_ULONG ulAssociatedDataLen, CK_BYTE *pCiphertext, CK_ULONG ulCiphertextLen, CK_BYTE *pPlaintext, CK_ULONG *pulPlaintextLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pulPlaintextLen == NULL) return CKR_ARGUMENTS_BAD;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  if (pAssociatedData == NULL && ulAssociatedDataLen > 0) return CKR_ARGUMENTS_BAD;
  if (pCiphertext == NULL && ulCiphertextLen > 0) return CKR_ARGUMENTS_BAD;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_decrypt(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pAssociatedData, ulAssociatedDataLen, pCiphertext, ulCiphertextLen, pPlaintext, pulPlaintextLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DecryptMessageBegin(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pAssociatedData, CK_ULONG ulAssociatedDataLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  if (pAssociatedData == NULL && ulAssociatedDataLen > 0) return CKR_ARGUMENTS_BAD;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_decrypt_begin(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pAssociatedData, ulAssociatedDataLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DecryptMessageNext(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pCiphertextPart, CK_ULONG ulCiphertextPartLen, CK_BYTE *pPlaintextPart, CK_ULONG *pulPlaintextPartLen, CK_FLAGS flags) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  /* A malformed Next aborts the open message (v3.2 5.11.4): the
   * refusal still reports bad arguments. */
  if (pulPlaintextPartLen == NULL || (pParameter == NULL && ulParameterLen > 0) ||
      (pCiphertextPart == NULL && ulCiphertextPartLen > 0) || ((flags & ~CKF_END_OF_MESSAGE) != 0)) {
    rv = (CK_RV)haskoki_std_message_abort_next(inst, hSession, HSK_OP_MESSAGE_DECRYPT);
    (void)haskoki_state_unlock();
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_decrypt_next(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pCiphertextPart, ulCiphertextPartLen, pPlaintextPart, pulPlaintextPartLen, (flags & CKF_END_OF_MESSAGE) ? 1UL : 0UL);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_MessageDecryptFinal(CK_SESSION_HANDLE hSession) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_decrypt_final(inst, hSession);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_MessageSignInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pMechanism == NULL) return terminate_operation(hSession, HSK_OP_MESSAGE_SIGN);
  if (pMechanism->pParameter == NULL && pMechanism->ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_sign_init(inst, hSession, pMechanism->mechanism, (unsigned char *)pMechanism->pParameter, pMechanism->ulParameterLen, hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SignMessage(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pData, CK_ULONG ulDataLen, CK_BYTE *pSignature, CK_ULONG *pulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pulSignatureLen == NULL) return CKR_ARGUMENTS_BAD;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  if (pData == NULL && ulDataLen > 0) return CKR_ARGUMENTS_BAD;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_sign(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pData, ulDataLen, pSignature, pulSignatureLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SignMessageBegin(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_sign_begin(inst, hSession, (unsigned char *)pParameter, ulParameterLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SignMessageNext(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pDataPart, CK_ULONG ulDataPartLen, CK_BYTE *pSignature, CK_ULONG *pulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  /* A malformed Next aborts the open message (v3.2 5.14.4): the
   * refusal still reports bad arguments. */
  if ((pParameter == NULL && ulParameterLen > 0) || (pDataPart == NULL && ulDataPartLen > 0)) {
    rv = (CK_RV)haskoki_std_message_abort_next(inst, hSession, HSK_OP_MESSAGE_SIGN);
    (void)haskoki_state_unlock();
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_sign_next(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pDataPart, ulDataPartLen, pSignature, pulSignatureLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_MessageSignFinal(CK_SESSION_HANDLE hSession) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_sign_final(inst, hSession);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_MessageVerifyInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pMechanism == NULL) return terminate_operation(hSession, HSK_OP_MESSAGE_VERIFY);
  if (pMechanism->pParameter == NULL && pMechanism->ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_verify_init(inst, hSession, pMechanism->mechanism, (unsigned char *)pMechanism->pParameter, pMechanism->ulParameterLen, hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifyMessage(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pData, CK_ULONG ulDataLen, CK_BYTE *pSignature, CK_ULONG ulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  if (pData == NULL && ulDataLen > 0) return CKR_ARGUMENTS_BAD;
  if (pSignature == NULL && ulSignatureLen > 0) return CKR_ARGUMENTS_BAD;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_verify(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pData, ulDataLen, pSignature, ulSignatureLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifyMessageBegin(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_verify_begin(inst, hSession, (unsigned char *)pParameter, ulParameterLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifyMessageNext(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pDataPart, CK_ULONG ulDataPartLen, CK_BYTE *pSignature, CK_ULONG ulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  /* A malformed Next aborts the open message (v3.2 5.14.4): the
   * refusal still reports bad arguments. */
  if ((pParameter == NULL && ulParameterLen > 0) || (pDataPart == NULL && ulDataPartLen > 0) ||
      (pSignature == NULL && ulSignatureLen > 0)) {
    rv = (CK_RV)haskoki_std_message_abort_next(inst, hSession, HSK_OP_MESSAGE_VERIFY);
    (void)haskoki_state_unlock();
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_verify_next(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pDataPart, ulDataPartLen, pSignature, ulSignatureLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_MessageVerifyFinal(CK_SESSION_HANDLE hSession) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  inst = stdsurf_resolve(&rv);
  if (inst == NULL) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_message_verify_final(inst, hSession);
  (void)haskoki_state_unlock();
  return rv;
}
