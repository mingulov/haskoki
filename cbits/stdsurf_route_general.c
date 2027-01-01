/* cbits/stdsurf_route_general.c - routed bodies: slots, mechanisms,
 * sessions, async byte jobs, objects, login/logout, provisioning.
 *
 * One of the three routed-body TUs behind cbits/standard_surface.c
 * (see also stdsurf_route_crypto.c and stdsurf_route_message.c).
 * Every body runs under the caller's C state lock with the Haskell
 * side owning all instance synchronization (the control-entry
 * precedent: this TU never takes the legacy state lock itself,
 * except through stdsurf_resolve).
 */

#include <stdlib.h>
#include <string.h>

#include "stdsurf_internal.h"
#include "mech_catalog.inc"
#include "mech_catalog_experimental.inc"
#include "haskoki_version.h"

/* ---------- routed bodies: slots, mechanisms, sessions ---------- */

/* Refuse a NULL argument after terminating the session's active op
 * of this slot kind (spec: every error other than BUFFER_TOO_SMALL
 * terminates; only the successful length query keeps the slot).
 * Lock failures and dead instances still refuse: there is nothing
 * to terminate, but the caller's pointers are still NULL. */
CK_RV refuse_null_arg(CK_SESSION_HANDLE hSession, uint64_t slot) {
  CK_RV lr = 0;
  void *inst = 0;
  /* Liveness peek before the lock, like every other routed body: a
   * fork child that inherited a held state lock fails fast here
   * instead of deadlocking on it (NOT_INITIALIZED keeps
   * precedence over the NULL-arg refusal). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = live_std();
  if (inst != 0) {
    (void)haskoki_std_terminate_slot(inst, (uint64_t)hSession, slot);
  }
  (void)haskoki_state_unlock();
  return CKR_ARGUMENTS_BAD;
}


/* An Init call with a NULL mechanism ends that function's active
 * operation and nothing else. The caller has passed the notification
 * and liveness checks. */
CK_RV terminate_operation(CK_SESSION_HANDLE hSession, uint64_t op) {
  CK_RV rv = 0;
  void *inst = 0;
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_terminate_operation(inst, (uint64_t)hSession, op);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_GetSlotList(CK_BBOOL tokenPresent, CK_SLOT_ID_PTR pSlotList,
                      CK_ULONG_PTR pulCount) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_get_slot_list(inst, (uint8_t)tokenPresent,
                                        (uint64_t *)pSlotList,
                                        (uint64_t *)pulCount);
  (void)haskoki_state_unlock();
  return rv;
}

/* Configured slot record: static strings and one captured serving snapshot,
 * including known-empty slots. Publish the complete record under the lock. */
CK_RV std_GetSlotInfo(CK_SLOT_ID slotID, CK_SLOT_INFO_PTR pInfo) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  static const char kDesc[] = "haskoki soft slot";
  static const char kManu[] = "haskoki contributors";
  void *inst = 0;
  CK_SLOT_INFO tmp = {0};
  unsigned long flags = 0;
  CK_RV rv = 0;
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_get_slot_flags(inst, slotID, &flags);
  if (rv != CKR_OK) {
    (void)haskoki_state_unlock();
    return rv;
  }
  if (pInfo == NULL_PTR) {
    (void)haskoki_state_unlock();
    return CKR_ARGUMENTS_BAD;
  }
  memset(tmp.slotDescription, ' ', sizeof(tmp.slotDescription));
  memcpy(tmp.slotDescription, kDesc, sizeof(kDesc) - 1);
  memset(tmp.manufacturerID, ' ', sizeof(tmp.manufacturerID));
  memcpy(tmp.manufacturerID, kManu, sizeof(kManu) - 1);
  tmp.flags = flags;
  tmp.hardwareVersion.major = 1;
  tmp.hardwareVersion.minor = 0;
  tmp.firmwareVersion.major = HASKOKI_VERSION_MAJOR;
  tmp.firmwareVersion.minor = HASKOKI_VERSION_MINOR;
  memcpy(pInfo, &tmp, sizeof(tmp));
  (void)haskoki_state_unlock();
  return CKR_OK;
}

/* Provisioned token record: per-slot label plus live session
 * counts and PIN-state flags from the model. Session maxima and
 * PIN bounds come from the ONE effective policy
 * (Haskoki.Session.effectivePolicy via haskoki_std_token_policy),
 * the same policy session admission reads - never a second
 * hand-maintained table here. The serial is the slot's durable
 * token identity in canonical 16-char lowercase hex
 * (haskoki_std_token_serial): independent of slot and label, so it
 * follows a moved token (the home token keeps ...0001). */
CK_RV std_GetTokenInfo(CK_SLOT_ID slotID, CK_TOKEN_INFO_PTR pInfo) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  static const char kManu[] = "haskoki contributors";
  static const char kModel[] = "soft-token";
  static const char kUtc[] = "0000000000000000";
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_TOKEN_INFO tmp = {0};
  CK_RV rv = 0;
  uint64_t nSess = 0, nRw = 0, uLock = 0, sLock = 0, uState = 0, sState = 0;
  uint64_t provMax = 0, tokMax = 0, rwMax = 0, pinMin = 0, pinMax = 0,
           attempts = 0, uInit = 1, uProtected = 0;
  uint8_t label32[32];
  uint8_t serial16[16];
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  /* Bad slots refuse first (before the NULL check below). */
  rv = (CK_RV)haskoki_std_token_label(inst, (uint64_t)slotID, label32);
  if (rv != CKR_OK) {
    (void)haskoki_state_unlock();
    return rv;
  }
  rv = (CK_RV)haskoki_std_token_live(inst, (uint64_t)slotID, &nSess, &nRw,
                                     &uLock, &sLock, &uState, &sState);
  if (rv != CKR_OK) {
    (void)haskoki_state_unlock();
    return rv;
  }
  rv = (CK_RV)haskoki_std_token_policy(inst, (uint64_t)slotID, &provMax,
                                       &tokMax, &rwMax, &pinMin, &pinMax,
                                       &attempts);
  if (rv != CKR_OK) {
    (void)haskoki_state_unlock();
    return rv;
  }
  rv = (CK_RV)haskoki_std_token_user_init(inst, (uint64_t)slotID, &uInit);
  if (rv != CKR_OK) {
    (void)haskoki_state_unlock();
    return rv;
  }
  rv = (CK_RV)haskoki_std_write_protected(inst, (uint64_t)slotID,
                                          &uProtected);
  if (rv != CKR_OK) {
    (void)haskoki_state_unlock();
    return rv;
  }
  rv = (CK_RV)haskoki_std_token_serial(inst, (uint64_t)slotID, serial16);
  if (rv != CKR_OK) {
    (void)haskoki_state_unlock();
    return rv;
  }
  if (pInfo == NULL_PTR) {
    (void)haskoki_state_unlock();
    return CKR_ARGUMENTS_BAD;
  }
  memcpy(tmp.label, label32, sizeof(tmp.label));
  memset(tmp.manufacturerID, ' ', sizeof(tmp.manufacturerID));
  memcpy(tmp.manufacturerID, kManu, sizeof(kManu) - 1);
  memset(tmp.model, ' ', sizeof(tmp.model));
  memcpy(tmp.model, kModel, sizeof(kModel) - 1);
  /* Exactly 16 identity bytes, no terminator (the field is
   * fixed-width, not a C string). */
  memcpy(tmp.serialNumber, serial16, sizeof(tmp.serialNumber));
  tmp.flags = (CK_FLAGS)(CKF_RNG | CKF_LOGIN_REQUIRED |
                         CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED |
                         CKF_ASYNC_SESSION_SUPPORTED);
  if (uInit != 1) {
    tmp.flags &= (CK_FLAGS)~CKF_USER_PIN_INITIALIZED;
  }
  if (uInit == 2) { /* blank */
    tmp.flags &= (CK_FLAGS)~CKF_TOKEN_INITIALIZED;
  }
  if (uProtected != 0) {
    tmp.flags |= CKF_WRITE_PROTECTED;
  }
  if (uLock != 0) {
    tmp.flags |= CKF_USER_PIN_LOCKED;
  } else {
    if (uState & 1) tmp.flags |= CKF_USER_PIN_COUNT_LOW;
    if (uState & 2) tmp.flags |= CKF_USER_PIN_FINAL_TRY;
  }
  if (uState & 4) tmp.flags |= CKF_USER_PIN_TO_BE_CHANGED;
  if (uState & 8) tmp.flags |= CKF_PROTECTED_AUTHENTICATION_PATH;
  if (sLock != 0) {
    tmp.flags |= CKF_SO_PIN_LOCKED;
  } else {
    if (sState & 1) tmp.flags |= CKF_SO_PIN_COUNT_LOW;
    if (sState & 2) tmp.flags |= CKF_SO_PIN_FINAL_TRY;
  }
  /* Effective policy: per-token maxima and PIN bounds from the
   * Haskell side (the same policy admission enforces). provMax is
   * the provider-wide admission capacity the gate counts against
   * (CK_TOKEN_INFO has no provider field, so it is documented,
   * not reported). */
  (void)provMax;
  (void)attempts;
  tmp.ulMaxSessionCount = (CK_ULONG)tokMax;
  tmp.ulSessionCount = (CK_ULONG)nSess;
  tmp.ulMaxRwSessionCount = (CK_ULONG)rwMax;
  tmp.ulRwSessionCount = (CK_ULONG)nRw;
  tmp.ulMaxPinLen = (CK_ULONG)pinMax;
  tmp.ulMinPinLen = (CK_ULONG)pinMin;
  tmp.ulTotalPublicMemory = CK_UNAVAILABLE_INFORMATION;
  tmp.ulFreePublicMemory = CK_UNAVAILABLE_INFORMATION;
  tmp.ulTotalPrivateMemory = CK_UNAVAILABLE_INFORMATION;
  tmp.ulFreePrivateMemory = CK_UNAVAILABLE_INFORMATION;
  tmp.hardwareVersion.major = 1;
  tmp.hardwareVersion.minor = 0;
  tmp.firmwareVersion.major = HASKOKI_VERSION_MAJOR;
  tmp.firmwareVersion.minor = HASKOKI_VERSION_MINOR;
  memcpy(tmp.utcTime, kUtc, sizeof(tmp.utcTime));
  memcpy(pInfo, &tmp, sizeof(tmp));
  (void)haskoki_state_unlock();
  return CKR_OK;
}

/* Whether the live control file hides one mechanism id. Under the
 * lock. The trace tells it for the function named, if there is a
 * name. */
static int mech_id_hidden(void *inst, CK_SLOT_ID slotID, uint64_t id,
                          const char *name, int64_t entry_hide,
                          int64_t entry_mech, int64_t entry_rev) {
  return haskoki_live_active() &&
         haskoki_std_live_hidden(inst, (uint64_t)slotID, id, (void *)name,
                                 entry_hide, entry_mech, entry_rev);
}

/* Whether the live control file hides catalog row i. Under the lock. The
 * trace tells it for the function named, if there is a name. */
static int mech_hidden(void *inst, CK_SLOT_ID slotID, size_t i,
                       const char *name, int64_t entry_hide,
                       int64_t entry_mech, int64_t entry_rev) {
  return mech_id_hidden(inst, slotID, (uint64_t)haskoki_mech_catalog[i].id,
                        name, entry_hide, entry_mech, entry_rev);
}

/* Whether the live control file hides experimental catalog row i. */
static int mech_experimental_hidden(void *inst, CK_SLOT_ID slotID, size_t i,
                                    const char *name, int64_t entry_hide,
                                    int64_t entry_mech, int64_t entry_rev) {
  return mech_id_hidden(inst, slotID,
                        (uint64_t)haskoki_mech_experimental[i].id,
                        name, entry_hide, entry_mech, entry_rev);
}

CK_RV std_GetMechanismList(CK_SLOT_ID slotID,
                           CK_MECHANISM_TYPE_PTR pMechanismList,
                           CK_ULONG_PTR pulCount, int64_t entry_hide,
                           int64_t entry_mech, int64_t entry_rev) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  CK_RV rv = CKR_OK;
  size_t i = 0;
  CK_ULONG n = 0;
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  /* Bad slots refuse first (before the NULL check below). */
  rv = (CK_RV)haskoki_std_slot_present(inst, (uint64_t)slotID);
  if (rv != CKR_OK) {
    (void)haskoki_state_unlock();
    return rv;
  }
  if (pulCount == NULL_PTR) {
    (void)haskoki_state_unlock();
    return CKR_ARGUMENTS_BAD;
  }
  /* Experimental rows list only with the opt-in (one upcall). */
  {
    int experimental = haskoki_std_experimental(inst);
    for (i = 0; i < (size_t)HASKOKI_MECH_COUNT; i++) {
      n += !mech_hidden(inst, slotID, i, "C_GetMechanismList", entry_hide, entry_mech, entry_rev);
    }
    if (experimental) {
      for (i = 0; i < (size_t)HASKOKI_MECH_EXPERIMENTAL_COUNT; i++) {
        n += !mech_experimental_hidden(inst, slotID, i, "C_GetMechanismList",
                                       entry_hide, entry_mech, entry_rev);
      }
    }
    if (pMechanismList != NULL_PTR && *pulCount < n) {
      rv = CKR_BUFFER_TOO_SMALL;
    } else if (pMechanismList != NULL_PTR) {
      for (i = 0; i < (size_t)HASKOKI_MECH_COUNT; i++) {
        if (!mech_hidden(inst, slotID, i, NULL, entry_hide, entry_mech, entry_rev)) {
          *pMechanismList++ = (CK_MECHANISM_TYPE)haskoki_mech_catalog[i].id;
        }
      }
      if (experimental) {
        for (i = 0; i < (size_t)HASKOKI_MECH_EXPERIMENTAL_COUNT; i++) {
          if (!mech_experimental_hidden(inst, slotID, i, NULL, entry_hide, entry_mech, entry_rev)) {
            *pMechanismList++ = (CK_MECHANISM_TYPE)haskoki_mech_experimental[i].id;
          }
        }
      }
    }
  }
  *pulCount = n;
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_GetMechanismInfo(CK_SLOT_ID slotID, CK_MECHANISM_TYPE type,
                           CK_MECHANISM_INFO_PTR pInfo, int64_t entry_hide,
                           int64_t entry_mech, int64_t entry_rev) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  CK_RV rv = CKR_MECHANISM_INVALID;
  size_t i = 0;
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  /* Bad slots refuse first (before the NULL check below). */
  {
    CK_RV present = (CK_RV)haskoki_std_slot_present(inst, (uint64_t)slotID);
    if (present != CKR_OK) {
      (void)haskoki_state_unlock();
      return present;
    }
  }
  if (pInfo == NULL_PTR) {
    (void)haskoki_state_unlock();
    return CKR_ARGUMENTS_BAD;
  }
  for (i = 0; i < (size_t)HASKOKI_MECH_COUNT; i++) {
    if ((CK_MECHANISM_TYPE)haskoki_mech_catalog[i].id == type &&
        !mech_hidden(inst, slotID, i, "C_GetMechanismInfo", entry_hide, entry_mech, entry_rev)) {
      pInfo->ulMinKeySize = (CK_ULONG)haskoki_mech_catalog[i].min_key;
      pInfo->ulMaxKeySize = (CK_ULONG)haskoki_mech_catalog[i].max_key;
      pInfo->flags = (CK_FLAGS)haskoki_mech_catalog[i].flags;
      rv = CKR_OK;
      /* A generation allowlist narrows the bounds of its slot. */
      if (haskoki_live_active()) {
        uint64_t lo = 0, hi = 0;
        if (haskoki_std_live_gen_bounds(inst, (uint64_t)slotID, (uint64_t)type,
                                        &lo, &hi)) {
          pInfo->ulMinKeySize = (CK_ULONG)lo;
          pInfo->ulMaxKeySize = (CK_ULONG)hi;
        }
      }
      break;
    }
  }
  /* Experimental rows answer only with the opt-in (one upcall). */
  if (rv != CKR_OK && haskoki_std_experimental(inst)) {
    for (i = 0; i < (size_t)HASKOKI_MECH_EXPERIMENTAL_COUNT; i++) {
      if ((CK_MECHANISM_TYPE)haskoki_mech_experimental[i].id == type &&
          !mech_experimental_hidden(inst, slotID, i, "C_GetMechanismInfo",
                                    entry_hide, entry_mech, entry_rev)) {
        pInfo->ulMinKeySize = (CK_ULONG)haskoki_mech_experimental[i].min_key;
        pInfo->ulMaxKeySize = (CK_ULONG)haskoki_mech_experimental[i].max_key;
        pInfo->flags = (CK_FLAGS)haskoki_mech_experimental[i].flags;
        rv = CKR_OK;
        break;
      }
    }
  }
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_OpenSession(CK_SLOT_ID slotID, CK_FLAGS flags,
                      CK_VOID_PTR pApplication, CK_NOTIFY Notify,
                      CK_SESSION_HANDLE_PTR phSession) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  if (phSession == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  /* Both native values may independently be null. Standard retains the pair
   * before publishing the admitted handle and retires it with that session.
   * Registration itself never invokes the application callback. */
  if ((flags & CKF_SERIAL_SESSION) == 0) {
    return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
  }
  if ((flags & ~(CKF_SERIAL_SESSION | CKF_RW_SESSION | CKF_ASYNC_SESSION)) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_open_session(
      inst, (unsigned long)slotID,
      (flags & CKF_RW_SESSION) != 0 ? 0UL : 1UL,
      (unsigned long)((flags & CKF_ASYNC_SESSION) != 0), pApplication,
#ifdef HASKOKI_HAVE_STD_STUB_H
      (HsFunPtr)Notify,
#else
      Notify,
#endif
      phSession);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_CloseSession(CK_SESSION_HANDLE hSession) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_close_session(inst, (uint64_t)hSession);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_CloseAllSessions(CK_SLOT_ID slotID) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_close_all_sessions(inst, (uint64_t)slotID);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SessionCancel(CK_SESSION_HANDLE hSession, CK_FLAGS flags) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_session_cancel(inst, (uint64_t)hSession,
                                         (uint64_t)flags);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_GetOperationState(CK_SESSION_HANDLE hSession,
                            CK_BYTE_PTR pOperationState,
                            CK_ULONG_PTR pulOperationStateLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  CK_RV rv = 0;
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  if (pulOperationStateLen == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_get_operation_state(
      inst, (uint64_t)hSession, (uint8_t *)pOperationState,
      (uint64_t *)pulOperationStateLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SetOperationState(CK_SESSION_HANDLE hSession,
                            CK_BYTE_PTR pOperationState,
                            CK_ULONG ulOperationStateLen,
                            CK_OBJECT_HANDLE hEncryptionKey,
                            CK_OBJECT_HANDLE hAuthenticationKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  CK_RV rv = 0;
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  if (pOperationState == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_set_operation_state(
      inst, (uint64_t)hSession, (uint8_t *)pOperationState,
      (uint64_t)ulOperationStateLen, (uint64_t)hEncryptionKey,
      (uint64_t)hAuthenticationKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_GetSessionInfo(CK_SESSION_HANDLE hSession,
                         CK_SESSION_INFO_PTR pInfo) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  uint64_t slot = 0, ro = 0, login = 0, devErr = 0, async = 0;
  CK_STATE state = 0;
  if (pInfo == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_get_session_info(inst, (uint64_t)hSession, &slot,
                                           &ro, &login, &devErr, &async);
  (void)haskoki_state_unlock();
  if (rv != CKR_OK) {
    return rv;
  }
  /* Login codes are provider-local (0 public, 1 user, 2 SO,
   * 3 context grant). RO+SO is unreachable (admission denies
   * both directions) and maps defensively to RO public. */
  if (ro != 0) {
    if (login == 1 || login == 3) {
      state = CKS_RO_USER_FUNCTIONS;
    } else {
      state = CKS_RO_PUBLIC_SESSION;
    }
  } else {
    if (login == 1 || login == 3) {
      state = CKS_RW_USER_FUNCTIONS;
    } else if (login == 2) {
      state = CKS_RW_SO_FUNCTIONS;
    } else {
      state = CKS_RW_PUBLIC_SESSION;
    }
  }
  pInfo->slotID = (CK_SLOT_ID)slot;
  pInfo->state = state;
  pInfo->flags = CKF_SERIAL_SESSION;
  if (ro == 0) {
    pInfo->flags |= CKF_RW_SESSION;
  }
  if (async != 0) {
    pInfo->flags |= CKF_ASYNC_SESSION;
  }
  pInfo->ulDeviceError = (CK_ULONG)devErr;
  return CKR_OK;
}

/* ---------- routed bodies: async byte jobs ---------- */

CK_RV std_AsyncComplete(CK_SESSION_HANDLE hSession,
    CK_UTF8CHAR *pFunctionName, CK_ASYNC_DATA *pResult) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* The initial peek preserves lifecycle precedence; live_std() under
   * the state lock is authoritative, as for the classic bodies. */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  if (pFunctionName == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pResult == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_async_complete(inst, hSession, pFunctionName, pResult);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_AsyncGetID(CK_SESSION_HANDLE hSession,
    CK_UTF8CHAR *pFunctionName, CK_ULONG *pulID) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  if (pFunctionName == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pulID == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_async_get_id(inst, hSession, pFunctionName, pulID);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_AsyncJoin(CK_SESSION_HANDLE hSession,
    CK_UTF8CHAR *pFunctionName, CK_ULONG ulID,
    CK_BYTE *pData, CK_ULONG ulData) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  if (pFunctionName == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pData == NULL_PTR && ulData > 0) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_async_join(inst, hSession, pFunctionName, ulID,
                                    pData, ulData);
  (void)haskoki_state_unlock();
  return rv;
}

/* ---------- routed bodies: objects ---------- */

CK_RV std_CreateObject(CK_SESSION_HANDLE hSession,
                       CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                       CK_OBJECT_HANDLE_PTR phObject) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV rv = 0;
  if (phObject == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  rv = haskoki_std_pack_template(pTemplate, (unsigned long)ulCount, &frame,
                                &frameLen);
  if (rv != CKR_OK) {
    return rv;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    free(frame);
    return rv;
  }
  rv = (CK_RV)haskoki_std_create_object(inst, (uint64_t)hSession, frame,
                                        frameLen, (uint64_t *)phObject);
  (void)haskoki_state_unlock();
  free(frame);
  return rv;
}

CK_RV std_CopyObject(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject,
                     CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                     CK_OBJECT_HANDLE_PTR phNewObject) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV rv = 0;
  if (phNewObject == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  rv = haskoki_std_pack_template(pTemplate, (unsigned long)ulCount, &frame,
                                &frameLen);
  if (rv != CKR_OK) {
    return rv;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    free(frame);
    return rv;
  }
  rv = (CK_RV)haskoki_std_copy_object(inst, (uint64_t)hSession,
                                      (uint64_t)hObject, frame, frameLen,
                                      (uint64_t *)phNewObject);
  (void)haskoki_state_unlock();
  free(frame);
  return rv;
}

CK_RV std_SetAttributeValue(CK_SESSION_HANDLE hSession,
                           CK_OBJECT_HANDLE hObject,
                           CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV rv = 0;
  if (ulCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  rv = haskoki_std_pack_template(pTemplate, (unsigned long)ulCount, &frame,
                                &frameLen);
  if (rv != CKR_OK) {
    return rv;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    free(frame);
    return rv;
  }
  rv = (CK_RV)haskoki_std_set_attribute_value(inst, (uint64_t)hSession,
                                              (uint64_t)hObject, frame,
                                              frameLen);
  (void)haskoki_state_unlock();
  free(frame);
  return rv;
}

CK_RV std_DestroyObject(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_destroy_object(inst, (uint64_t)hSession,
                                         (uint64_t)hObject);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_GetObjectSize(CK_SESSION_HANDLE hSession,
                        CK_OBJECT_HANDLE hObject, CK_ULONG_PTR pulSize) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  if (pulSize == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_get_object_size(inst, (uint64_t)hSession,
                                          (uint64_t)hObject,
                                          (uint64_t *)pulSize);
  (void)haskoki_state_unlock();
  return rv;
}

/* The live control rule "stop": as CKR_ATTRIBUTE_TYPE_INVALID, and the
 * rest of the template stays untouched. Never leaves this file. */
#define HASKOKI_ATTR_STOP (~(CK_RV)0)

CK_RV std_GetAttributeValue(CK_SESSION_HANDLE hSession,
                            CK_OBJECT_HANDLE hObject,
                            CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                            int64_t entry_attr, int64_t entry_rev) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV overall = CKR_OK;
  CK_ULONG i = 0;
  int sawSens = 0, sawType = 0, sawShort = 0, aborted = 0;
  if (ulCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  /* Same template-entry bound as the pack path (haskoki_std_pack_template):
   * the per-attribute loop below dereferences pTemplate[i], so an
   * unbounded count reads out of bounds (oracle: template_count
   * overflow probes segfaulted). Refuse loudly, never truncate. */
  if (ulCount > HASKOKI_STD_TEMPLATE_MAX_ATTRS) {
    return CKR_ARGUMENTS_BAD;
  }
  CK_RV rv = 0;
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  /* Whole-call handle validation ahead of the list: an invalid
   * session or object refuses independently of the attributes
   * (this also covers the zero-count call, which never reaches
   * the per-attribute entry). */
  {
    CK_RV pre = (CK_RV)haskoki_std_check_get_attr(
        inst, (uint64_t)hSession, (uint64_t)hObject);
    if (pre != CKR_OK) {
      (void)haskoki_state_unlock();
      return pre;
    }
  }
  for (i = 0; i < ulCount; i++) {
    CK_RV r = (CK_RV)haskoki_std_get_one_attr(
        inst, (uint64_t)hSession, (uint64_t)hObject,
        (uint64_t)pTemplate[i].type, (uint8_t *)pTemplate[i].pValue,
        (uint64_t *)&pTemplate[i].ulValueLen, entry_attr, entry_rev);
    if (r == CKR_OK) {
      continue;
    }
    if (r == CKR_ATTRIBUTE_SENSITIVE) {
      sawSens = 1;
      continue;
    }
    if (r == CKR_ATTRIBUTE_TYPE_INVALID) {
      sawType = 1;
      continue;
    }
    if (r == CKR_BUFFER_TOO_SMALL) {
      sawShort = 1;
      continue;
    }
    if (r == HASKOKI_ATTR_STOP) {
      sawType = 1;
      break;
    }
    /* Whole-call failure (bad session/object, general error):
     * abort; untouched entries stay untouched. */
    overall = r;
    aborted = 1;
    break;
  }
  (void)haskoki_state_unlock();
  if (!aborted) {
    if (sawSens) {
      overall = CKR_ATTRIBUTE_SENSITIVE;
    } else if (sawType) {
      overall = CKR_ATTRIBUTE_TYPE_INVALID;
    } else if (sawShort) {
      overall = CKR_BUFFER_TOO_SMALL;
    }
  }
  return overall;
}

CK_RV std_FindObjectsInit(CK_SESSION_HANDLE hSession,
                          CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV rv = 0;
  if (ulCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  rv = haskoki_std_pack_template(pTemplate, (unsigned long)ulCount, &frame,
                                &frameLen);
  if (rv != CKR_OK) {
    return rv;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    free(frame);
    return rv;
  }
  rv = (CK_RV)haskoki_std_find_init(inst, (uint64_t)hSession, frame, frameLen);
  (void)haskoki_state_unlock();
  free(frame);
  return rv;
}

CK_RV std_FindObjects(CK_SESSION_HANDLE hSession,
                      CK_OBJECT_HANDLE_PTR phObject, CK_ULONG ulMaxObjectCount,
                      CK_ULONG_PTR pulObjectCount) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  if (pulObjectCount == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulMaxObjectCount > 0 && phObject == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_find(inst, (uint64_t)hSession,
                               (uint64_t)ulMaxObjectCount,
                               (uint64_t *)phObject,
                               (uint64_t *)pulObjectCount);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_FindObjectsFinal(CK_SESSION_HANDLE hSession) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_find_final(inst, (uint64_t)hSession);
  (void)haskoki_state_unlock();
  return rv;
}

/* The token claims no validation (it has no CKO_VALIDATION object), so no
 * flag of any type is ever set. The return list has no CKR_ARGUMENTS_BAD:
 * a NULL output is CKR_FUNCTION_FAILED. */
CK_RV std_GetSessionValidationFlags(CK_SESSION_HANDLE hSession,
                                    CK_SESSION_VALIDATION_FLAGS_TYPE type,
                                    CK_FLAGS_PTR pFlags) {
  CK_SESSION_INFO info;
  CK_RV rv = std_GetSessionInfo(hSession, &info);
  if (rv != CKR_OK) {
    return rv;
  }
  (void)type;
  if (pFlags == NULL_PTR) {
    return CKR_FUNCTION_FAILED;
  }
  *pFlags = 0;
  return CKR_OK;
}

/* ---------- routed bodies: login/logout ---------- */

CK_RV std_LoginUser(CK_SESSION_HANDLE hSession, CK_USER_TYPE userType,
                    CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen,
                    CK_UTF8CHAR_PTR pUsername, CK_ULONG ulUsernameLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  if ((ulPinLen > 0 && pPin == NULL_PTR) ||
      (ulUsernameLen > 0 && pUsername == NULL_PTR)) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_login_user(
      inst, (uint64_t)hSession, (uint64_t)userType, (uint8_t *)pPin,
      (uint64_t)ulPinLen, (uint8_t *)pUsername, (uint64_t)ulUsernameLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_Login(CK_SESSION_HANDLE hSession, CK_USER_TYPE userType,
                CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen) {
  return std_LoginUser(hSession, userType, pPin, ulPinLen, NULL_PTR, 0);
}

CK_RV std_Logout(CK_SESSION_HANDLE hSession) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_logout(inst, (uint64_t)hSession);
  (void)haskoki_state_unlock();
  return rv;
}

/* ---------- routed bodies: provisioning (init-token/init-pin/set-pin) ---------- */

CK_RV std_InitToken(CK_SLOT_ID slotID, CK_UTF8CHAR_PTR pPin,
                    CK_ULONG ulPinLen, CK_UTF8CHAR_PTR pLabel) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  if (pPin == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  /* No NULL-label check here: bad slots refuse first (the
   * token-info discipline), so the Haskell side validates the
   * slot before the label pointer. */
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_init_token(inst, (uint64_t)slotID, (uint8_t *)pPin,
                                     (uint64_t)ulPinLen, (uint8_t *)pLabel);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_InitPIN(CK_SESSION_HANDLE hSession, CK_UTF8CHAR_PTR pPin,
                  CK_ULONG ulPinLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  if (pPin == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_init_pin(inst, (uint64_t)hSession, (uint8_t *)pPin,
                                   (uint64_t)ulPinLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SetPIN(CK_SESSION_HANDLE hSession, CK_UTF8CHAR_PTR pOldPin,
                 CK_ULONG ulOldLen, CK_UTF8CHAR_PTR pNewPin,
                 CK_ULONG ulNewLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV rv = 0;
  if (pOldPin == NULL_PTR || pNewPin == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  inst = stdsurf_resolve(&rv);
  if (inst == 0) {
    return rv;
  }
  rv = (CK_RV)haskoki_std_set_pin(inst, (uint64_t)hSession, (uint8_t *)pOldPin,
                                  (uint64_t)ulOldLen, (uint8_t *)pNewPin,
                                  (uint64_t)ulNewLen);
  (void)haskoki_state_unlock();
  return rv;
}
