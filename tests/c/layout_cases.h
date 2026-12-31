/* tests/c/layout_cases.h -- shared layout/prototype probe skeleton.
 *
 * The 3.x layout probes (layout_300.c, layout_310.c, layout_320.c)
 * pasted the same skeleton: LP64 scalar/struct pins, bedrock constant
 * pins, the CHECK_FN position/prototype macro over the ordered
 * function tables, and the counting CHECK/slot_nonnull runtime
 * prelude. This header owns that skeleton; each probe includes it,
 * keeps its version-pinned extras (alias pairs, table extents, its
 * main), and deletes its copy. Every shared assertion below is
 * byte-identical to the pasted copies it replaces.
 *
 * layout_240.c deliberately does NOT include this header: the
 * --negative leg of scripts/test-c-abi.sh compiles a scratch copy of
 * that file with only -Ispec/vendor -Icbits and greps a literal
 * CHECK_FN anchor in it. Its pins stay literal (an intentional
 * mirror of the shared block below), so the scratch copy keeps
 * compiling standalone and the sensitivity leg keeps its meaning.
 *
 * Oracle independence (enforced by the test-c-abi.sh guard): this
 * header includes ONLY the pinned vendor pkcs11.h (via the including
 * TU, see below) and system headers, never provider-generated
 * artifacts. Include AFTER "pkcs11.h" (with the TU's CK_* defines);
 * define LAYOUT_TAG to the probe's version digits ("300", "310",
 * "320") before including so failure lines blame the right probe.
 */
#ifndef HASKOKI_LAYOUT_CASES_H
#define HASKOKI_LAYOUT_CASES_H

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* ============ shared compile-time pins (LP64, Linux x86-64) ============ */

_Static_assert(sizeof(CK_ULONG) == 8, "CK_ULONG width");
/* NOTE: no CK_LONG assertion: the type is vestigial (defined but
 * never used by any struct or prototype in the standard) and the
 * pinned header omits it. All load-bearing scalar widths are
 * asserted below. */
_Static_assert(sizeof(CK_FLAGS) == 8, "CK_FLAGS width");
_Static_assert(sizeof(CK_RV) == 8, "CK_RV width");
_Static_assert(sizeof(CK_BYTE) == 1, "CK_BYTE width");
_Static_assert(sizeof(CK_BBOOL) == 1, "CK_BBOOL width");
_Static_assert(sizeof(CK_UTF8CHAR) == 1, "CK_UTF8CHAR width");
_Static_assert(sizeof(CK_SLOT_ID) == 8, "CK_SLOT_ID width");
_Static_assert(sizeof(CK_SESSION_HANDLE) == 8, "CK_SESSION_HANDLE width");
_Static_assert(sizeof(CK_OBJECT_HANDLE) == 8, "CK_OBJECT_HANDLE width");
_Static_assert(sizeof(CK_MECHANISM_TYPE) == 8, "CK_MECHANISM_TYPE width");
_Static_assert(sizeof(CK_USER_TYPE) == 8, "CK_USER_TYPE width");
_Static_assert(sizeof(CK_NOTIFICATION) == 8, "CK_NOTIFICATION width");
_Static_assert(_Alignof(CK_ULONG) == 8, "CK_ULONG alignment");

_Static_assert(sizeof(CK_VERSION) == 2, "CK_VERSION size");
_Static_assert(offsetof(CK_VERSION, major) == 0, "CK_VERSION.major");
_Static_assert(offsetof(CK_VERSION, minor) == 1, "CK_VERSION.minor");

_Static_assert(sizeof(CK_INFO) == 88, "CK_INFO size");
_Static_assert(offsetof(CK_INFO, cryptokiVersion) == 0, "CK_INFO.version");
_Static_assert(offsetof(CK_INFO, manufacturerID) == 2, "CK_INFO.manufacturer");
_Static_assert(offsetof(CK_INFO, flags) == 40, "CK_INFO.flags");
_Static_assert(offsetof(CK_INFO, libraryDescription) == 48, "CK_INFO.desc");
_Static_assert(offsetof(CK_INFO, libraryVersion) == 80, "CK_INFO.libversion");

_Static_assert(sizeof(CK_SLOT_INFO) == 112, "CK_SLOT_INFO size");
_Static_assert(offsetof(CK_SLOT_INFO, slotDescription) == 0, "slot.desc");
_Static_assert(offsetof(CK_SLOT_INFO, manufacturerID) == 64, "slot.manufacturer");
_Static_assert(offsetof(CK_SLOT_INFO, flags) == 96, "slot.flags");
_Static_assert(offsetof(CK_SLOT_INFO, hardwareVersion) == 104, "slot.hw");
_Static_assert(offsetof(CK_SLOT_INFO, firmwareVersion) == 106, "slot.fw");

_Static_assert(sizeof(CK_TOKEN_INFO) == 208, "CK_TOKEN_INFO size");
_Static_assert(offsetof(CK_TOKEN_INFO, label) == 0, "token.label");
_Static_assert(offsetof(CK_TOKEN_INFO, manufacturerID) == 32, "token.manufacturer");
_Static_assert(offsetof(CK_TOKEN_INFO, model) == 64, "token.model");
_Static_assert(offsetof(CK_TOKEN_INFO, serialNumber) == 80, "token.serial");
_Static_assert(offsetof(CK_TOKEN_INFO, flags) == 96, "token.flags");
_Static_assert(offsetof(CK_TOKEN_INFO, ulMaxSessionCount) == 104, "token.maxsess");
_Static_assert(offsetof(CK_TOKEN_INFO, ulSessionCount) == 112, "token.sess");
_Static_assert(offsetof(CK_TOKEN_INFO, ulMaxRwSessionCount) == 120, "token.maxrw");
_Static_assert(offsetof(CK_TOKEN_INFO, ulRwSessionCount) == 128, "token.rw");
_Static_assert(offsetof(CK_TOKEN_INFO, ulMaxPinLen) == 136, "token.maxpin");
_Static_assert(offsetof(CK_TOKEN_INFO, ulMinPinLen) == 144, "token.minpin");
_Static_assert(offsetof(CK_TOKEN_INFO, ulTotalPublicMemory) == 152, "token.totpub");
_Static_assert(offsetof(CK_TOKEN_INFO, ulFreePublicMemory) == 160, "token.freepub");
_Static_assert(offsetof(CK_TOKEN_INFO, ulTotalPrivateMemory) == 168, "token.totpriv");
_Static_assert(offsetof(CK_TOKEN_INFO, ulFreePrivateMemory) == 176, "token.freepriv");
_Static_assert(offsetof(CK_TOKEN_INFO, hardwareVersion) == 184, "token.hw");
_Static_assert(offsetof(CK_TOKEN_INFO, firmwareVersion) == 186, "token.fw");
_Static_assert(offsetof(CK_TOKEN_INFO, utcTime) == 188, "token.utc");

_Static_assert(sizeof(CK_SESSION_INFO) == 32, "CK_SESSION_INFO size");
_Static_assert(offsetof(CK_SESSION_INFO, slotID) == 0, "session.slot");
_Static_assert(offsetof(CK_SESSION_INFO, state) == 8, "session.state");
_Static_assert(offsetof(CK_SESSION_INFO, flags) == 16, "session.flags");
_Static_assert(offsetof(CK_SESSION_INFO, ulDeviceError) == 24, "session.err");

_Static_assert(sizeof(CK_ATTRIBUTE) == 24, "CK_ATTRIBUTE size");
_Static_assert(offsetof(CK_ATTRIBUTE, type) == 0, "attr.type");
_Static_assert(offsetof(CK_ATTRIBUTE, pValue) == 8, "attr.value");
_Static_assert(offsetof(CK_ATTRIBUTE, ulValueLen) == 16, "attr.len");

_Static_assert(sizeof(CK_MECHANISM) == 24, "CK_MECHANISM size");
_Static_assert(offsetof(CK_MECHANISM, mechanism) == 0, "mech.type");
_Static_assert(offsetof(CK_MECHANISM, pParameter) == 8, "mech.param");
_Static_assert(offsetof(CK_MECHANISM, ulParameterLen) == 16, "mech.paramlen");

_Static_assert(sizeof(CK_MECHANISM_INFO) == 24, "CK_MECHANISM_INFO size");
_Static_assert(offsetof(CK_MECHANISM_INFO, ulMinKeySize) == 0, "mechinfo.min");
_Static_assert(offsetof(CK_MECHANISM_INFO, ulMaxKeySize) == 8, "mechinfo.max");
_Static_assert(offsetof(CK_MECHANISM_INFO, flags) == 16, "mechinfo.flags");

_Static_assert(sizeof(CK_C_INITIALIZE_ARGS) == 48, "init-args size");
_Static_assert(offsetof(CK_C_INITIALIZE_ARGS, CreateMutex) == 0, "init.create");
_Static_assert(offsetof(CK_C_INITIALIZE_ARGS, DestroyMutex) == 8, "init.destroy");
_Static_assert(offsetof(CK_C_INITIALIZE_ARGS, LockMutex) == 16, "init.lock");
_Static_assert(offsetof(CK_C_INITIALIZE_ARGS, UnlockMutex) == 24, "init.unlock");
_Static_assert(offsetof(CK_C_INITIALIZE_ARGS, flags) == 32, "init.flags");
_Static_assert(offsetof(CK_C_INITIALIZE_ARGS, pReserved) == 40, "init.reserved");

_Static_assert(sizeof(CK_INTERFACE) == 24, "CK_INTERFACE size");
_Static_assert(offsetof(CK_INTERFACE, pInterfaceName) == 0, "iface.name");
_Static_assert(offsetof(CK_INTERFACE, pFunctionList) == 8, "iface.list");
_Static_assert(offsetof(CK_INTERFACE, flags) == 16, "iface.flags");

/* Bedrock constants. */
_Static_assert(CK_UNAVAILABLE_INFORMATION == ~0UL, "sentinel unavailable");
_Static_assert(CK_EFFECTIVELY_INFINITE == 0UL, "sentinel infinite");
_Static_assert(CK_INVALID_HANDLE == 0UL, "invalid handle");
_Static_assert(CKM_SHA256 == 0x250UL, "CKM_SHA256");
_Static_assert(CKR_OK == 0x0UL, "CKR_OK");
_Static_assert(CKR_GENERAL_ERROR == 0x5UL, "CKR_GENERAL_ERROR");
_Static_assert(CKR_ARGUMENTS_BAD == 0x7UL, "CKR_ARGUMENTS_BAD");
_Static_assert(CKR_NEED_TO_CREATE_THREADS == 0x9UL, "CKR_NEED_TO_CREATE_THREADS");
_Static_assert(CKR_FUNCTION_NOT_PARALLEL == 0x51UL, "CKR_FUNCTION_NOT_PARALLEL");
_Static_assert(CKR_FUNCTION_NOT_SUPPORTED == 0x54UL, "CKR_FUNCTION_NOT_SUPPORTED");
_Static_assert(CKR_BUFFER_TOO_SMALL == 0x150UL, "CKR_BUFFER_TOO_SMALL");
_Static_assert(CKR_CRYPTOKI_NOT_INITIALIZED == 0x190UL, "CKR_NOT_INITIALIZED");
_Static_assert(CKR_CRYPTOKI_ALREADY_INITIALIZED == 0x191UL, "CKR_ALREADY_INIT");
_Static_assert(CKF_LIBRARY_CANT_CREATE_OS_THREADS == 0x1UL, "CKF_CANT_THREADS");
_Static_assert(CKF_OS_LOCKING_OK == 0x2UL, "CKF_OS_LOCKING_OK");
_Static_assert(CKF_DIGEST == 0x400UL, "CKF_DIGEST");
_Static_assert(CKF_INTERFACE_FORK_SAFE == 0x1UL, "CKF_INTERFACE_FORK_SAFE");
_Static_assert(CKF_END_OF_MESSAGE == 0x1UL, "CKF_END_OF_MESSAGE");

/* Each CHECK_FN pins the hardcoded ordinal (byte offset) AND the exact
 * prototype via the pinned CK_C_* typedef. */
#define CHECK_FN(listtype, idx, name) \
  _Static_assert(offsetof(struct listtype, name) == 8 + (idx)*8, \
                 "offset " #name); \
  _Static_assert(_Generic(((struct listtype *)0)->name, CK_##name: 1, \
                           default: 0), \
                 "prototype " #name)

/* The 68 legacy ordinals, in order: the 2.40 table and the prefix of
 * every 3.x table. X(idx, name) per entry. */
#define LAYOUT_LEGACY_68(X) \
  X(0, C_Initialize); \
  X(1, C_Finalize); \
  X(2, C_GetInfo); \
  X(3, C_GetFunctionList); \
  X(4, C_GetSlotList); \
  X(5, C_GetSlotInfo); \
  X(6, C_GetTokenInfo); \
  X(7, C_GetMechanismList); \
  X(8, C_GetMechanismInfo); \
  X(9, C_InitToken); \
  X(10, C_InitPIN); \
  X(11, C_SetPIN); \
  X(12, C_OpenSession); \
  X(13, C_CloseSession); \
  X(14, C_CloseAllSessions); \
  X(15, C_GetSessionInfo); \
  X(16, C_GetOperationState); \
  X(17, C_SetOperationState); \
  X(18, C_Login); \
  X(19, C_Logout); \
  X(20, C_CreateObject); \
  X(21, C_CopyObject); \
  X(22, C_DestroyObject); \
  X(23, C_GetObjectSize); \
  X(24, C_GetAttributeValue); \
  X(25, C_SetAttributeValue); \
  X(26, C_FindObjectsInit); \
  X(27, C_FindObjects); \
  X(28, C_FindObjectsFinal); \
  X(29, C_EncryptInit); \
  X(30, C_Encrypt); \
  X(31, C_EncryptUpdate); \
  X(32, C_EncryptFinal); \
  X(33, C_DecryptInit); \
  X(34, C_Decrypt); \
  X(35, C_DecryptUpdate); \
  X(36, C_DecryptFinal); \
  X(37, C_DigestInit); \
  X(38, C_Digest); \
  X(39, C_DigestUpdate); \
  X(40, C_DigestKey); \
  X(41, C_DigestFinal); \
  X(42, C_SignInit); \
  X(43, C_Sign); \
  X(44, C_SignUpdate); \
  X(45, C_SignFinal); \
  X(46, C_SignRecoverInit); \
  X(47, C_SignRecover); \
  X(48, C_VerifyInit); \
  X(49, C_Verify); \
  X(50, C_VerifyUpdate); \
  X(51, C_VerifyFinal); \
  X(52, C_VerifyRecoverInit); \
  X(53, C_VerifyRecover); \
  X(54, C_DigestEncryptUpdate); \
  X(55, C_DecryptDigestUpdate); \
  X(56, C_SignEncryptUpdate); \
  X(57, C_DecryptVerifyUpdate); \
  X(58, C_GenerateKey); \
  X(59, C_GenerateKeyPair); \
  X(60, C_WrapKey); \
  X(61, C_UnwrapKey); \
  X(62, C_DeriveKey); \
  X(63, C_SeedRandom); \
  X(64, C_GenerateRandom); \
  X(65, C_GetFunctionStatus); \
  X(66, C_CancelFunction); \
  X(67, C_WaitForSlotEvent);

/* The 24 message-era additions (3.0 ordinals 68-91). */
#define LAYOUT_V30_EXTRA_24(X) \
  X(68, C_GetInterfaceList); \
  X(69, C_GetInterface); \
  X(70, C_LoginUser); \
  X(71, C_SessionCancel); \
  X(72, C_MessageEncryptInit); \
  X(73, C_EncryptMessage); \
  X(74, C_EncryptMessageBegin); \
  X(75, C_EncryptMessageNext); \
  X(76, C_MessageEncryptFinal); \
  X(77, C_MessageDecryptInit); \
  X(78, C_DecryptMessage); \
  X(79, C_DecryptMessageBegin); \
  X(80, C_DecryptMessageNext); \
  X(81, C_MessageDecryptFinal); \
  X(82, C_MessageSignInit); \
  X(83, C_SignMessage); \
  X(84, C_SignMessageBegin); \
  X(85, C_SignMessageNext); \
  X(86, C_MessageSignFinal); \
  X(87, C_MessageVerifyInit); \
  X(88, C_VerifyMessage); \
  X(89, C_VerifyMessageBegin); \
  X(90, C_VerifyMessageNext); \
  X(91, C_MessageVerifyFinal);

/* The 12 3.2 additions (ordinals 92-103). */
#define LAYOUT_V32_EXTRA_12(X) \
  X(92, C_EncapsulateKey); \
  X(93, C_DecapsulateKey); \
  X(94, C_VerifySignatureInit); \
  X(95, C_VerifySignature); \
  X(96, C_VerifySignatureUpdate); \
  X(97, C_VerifySignatureFinal); \
  X(98, C_GetSessionValidationFlags); \
  X(99, C_AsyncComplete); \
  X(100, C_AsyncGetID); \
  X(101, C_AsyncJoin); \
  X(102, C_WrapKeyAuthenticated); \
  X(103, C_UnwrapKeyAuthenticated);

/* ============ shared run-time prelude ============ */

#define CHECK(cond, ...) \
  do { \
    g_checks++; \
    if (!(cond)) { \
      g_fails++; \
      printf("FAIL layout_" LAYOUT_TAG ":%d: ", __LINE__); \
      printf(__VA_ARGS__); \
      printf("\n"); \
    } \
  } while (0)

static inline int slot_nonnull(const void *slot) {
  static const char zero[sizeof(void *)] = {0};
  return memcmp(slot, zero, sizeof(void *)) != 0;
}

#endif /* HASKOKI_LAYOUT_CASES_H */
