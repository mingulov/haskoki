/* tests/c/message_routed.h -- private fixture shared by the message legs.
 *
 * message_routed.c is one driver binary split by family (v0.10.0
 * followup): the driver keeps the prelude, the fixture, main and the
 * boundary/encrypt/decrypt/sign/verify/sweep/shape legs, while
 * message_aead.c owns the AEAD legs verbatim. This header carries
 * what the legs share: the API/fixture/output types, the token
 * slot, the verdict helpers, and the AEAD entry point.
 * Include AFTER "pkcs11.h" (with the TU's CK_* defines).
 */
#ifndef HASKOKI_MESSAGE_ROUTED_H
#define HASKOKI_MESSAGE_ROUTED_H

typedef struct {
  CK_C_Initialize C_Initialize;
  CK_C_Finalize C_Finalize;
  CK_C_GetSlotList C_GetSlotList;
  CK_C_OpenSession C_OpenSession;
  CK_C_CloseSession C_CloseSession;
  CK_C_CreateObject C_CreateObject;
  CK_C_GetOperationState C_GetOperationState;
  CK_C_GetMechanismList C_GetMechanismList;
  CK_C_GetMechanismInfo C_GetMechanismInfo;
  CK_C_GenerateKeyPair C_GenerateKeyPair;
  CK_C_EncryptInit C_EncryptInit;
  CK_C_Encrypt C_Encrypt;
  CK_C_EncryptUpdate C_EncryptUpdate;
  CK_C_DecryptInit C_DecryptInit;
  CK_C_Decrypt C_Decrypt;
  CK_C_DecryptUpdate C_DecryptUpdate;
  CK_C_SignInit C_SignInit;
  CK_C_Sign C_Sign;
  CK_C_VerifyInit C_VerifyInit;
  CK_C_Verify C_Verify;
  CK_C_MessageEncryptInit C_MessageEncryptInit;
  CK_C_EncryptMessage C_EncryptMessage;
  CK_C_EncryptMessageBegin C_EncryptMessageBegin;
  CK_C_EncryptMessageNext C_EncryptMessageNext;
  CK_C_MessageEncryptFinal C_MessageEncryptFinal;
  CK_C_MessageDecryptInit C_MessageDecryptInit;
  CK_C_DecryptMessage C_DecryptMessage;
  CK_C_DecryptMessageBegin C_DecryptMessageBegin;
  CK_C_DecryptMessageNext C_DecryptMessageNext;
  CK_C_MessageDecryptFinal C_MessageDecryptFinal;
  CK_C_MessageSignInit C_MessageSignInit;
  CK_C_SignMessage C_SignMessage;
  CK_C_SignMessageBegin C_SignMessageBegin;
  CK_C_SignMessageNext C_SignMessageNext;
  CK_C_MessageSignFinal C_MessageSignFinal;
  CK_C_MessageVerifyInit C_MessageVerifyInit;
  CK_C_VerifyMessage C_VerifyMessage;
  CK_C_VerifyMessageBegin C_VerifyMessageBegin;
  CK_C_VerifyMessageNext C_VerifyMessageNext;
  CK_C_MessageVerifyFinal C_MessageVerifyFinal;
} MessageApi;
typedef struct { CK_SESSION_HANDLE session; CK_OBJECT_HANDLE aes, mac, noSign, noVerify; } Fixture;
typedef struct { CK_BYTE bytes[66]; CK_ULONG length; } Output;

/* What the family legs inherit: the token slot under test, plus the
 * GCM key/nonce shared by the AEAD and GMAC/initial-IV legs. */
extern CK_SLOT_ID tokenSlot;
extern CK_BYTE gcmKeyBytes[16];
extern CK_BYTE gcmNonce[12];

void check(const char *entry, const char *leg, int good);
void rv(const char *entry, const char *leg, CK_RV got, CK_RV want);
CK_OBJECT_HANDLE make_key(MessageApi *a, CK_SESSION_HANDLE session, CK_KEY_TYPE type, CK_BYTE *value, CK_ULONG n, CK_BBOOL enc, CK_BBOOL dec, CK_BBOOL sign, CK_BBOOL verify);

void aead_legs(MessageApi *a);

#endif /* HASKOKI_MESSAGE_ROUTED_H */
