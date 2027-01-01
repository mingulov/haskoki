/* cbits/stdsurf_internal.h - private shared declarations for the
 * standard-surface translation units (standard_surface.c,
 * stdsurf_route_*.c, stdsurf_template.c). Not installed, not part
 * of the ABI; function_tables.c and exports.c keep using
 * standard_surface.h plus their own externs.
 *
 * Contents: the pinned-header setup, the Haskell instance imports
 * (GHC stub header when available, manual decls otherwise), the C
 * interval lock, the op/slot code mirrors, the live-instance
 * resolver, and the two shared routed-body helpers.
 */

#ifndef HASKOKI_STDSURF_INTERNAL_H
#define HASKOKI_STDSURF_INTERNAL_H

#include "caller_memory.h"
#include <stddef.h>
#include <stdint.h>

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
/* NULL_PTR comes from the vendored PD header (always defined). */
#include "pkcs11.h"

#include "haskoki_shared.h"
#include "standard_surface.h"
#include "abi_probe.h"
#include "notify_guard.h"

#include "standard_exports.h"

/* C interval state lock (cbits/function_tables.c): every routed
 * body holds it across its Haskell call, honoring the negotiated
 * host-mutex contract exactly like the original slice. Lock order is
 * globally C-then-Haskell (Haskell never calls back into C). */
extern CK_RV haskoki_state_lock(void);
extern CK_RV haskoki_state_unlock(void);

/* Shared routed-body helpers, defined in
 * cbits/stdsurf_route_general.c. */
CK_RV refuse_null_arg(CK_SESSION_HANDLE hSession, uint64_t slot);
CK_RV terminate_operation(CK_SESSION_HANDLE hSession, uint64_t op);

/* Resolve the live instance or report NOT_INITIALIZED (defensive:
 * live_interval gates first; both must agree). Call ONLY with
 * the state lock held - C_Finalize closes under that same lock, so
 * a handle resolved here stays live through the Haskell entry. */
static inline void *live_std(void) {
  if (!haskoki_live_interval()) {
    return 0;
  }
  return haskoki_std_get();
}

/* Lock, resolve, and report the failure code. Every routed
 * body calls this after its notify/liveness/argument checks:
 * the state lock is held on success (the caller unlocks),
 * released on the dead-instance path. Returns NULL with
 * *fail_rv set on lock failure (the lock code) or a dead
 * instance (NOT_INITIALIZED). */
static inline void *stdsurf_resolve(CK_RV *fail_rv) {
  CK_RV lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    *fail_rv = lr;
    return 0;
  }
  {
    void *inst = live_std();
    if (inst == 0) {
      (void)haskoki_state_unlock();
      *fail_rv = CKR_CRYPTOKI_NOT_INITIALIZED;
      return 0;
    }
    return inst;
  }
}

/* The start of every routed body. A call from inside a notification fails,
 * and CKR_CRYPTOKI_NOT_INITIALIZED goes before every check of the arguments.
 * This is a first look only: stdsurf_resolve asks again under the lock. */
#define STD_ENTER()                                                     \
  do {                                                                  \
    if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;                \
    if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;  \
  } while (0)

/* Run one Haskell call on the live instance `inst`, under the state lock. */
#define STD_CALL(rv, call)                 \
  do {                                     \
    void *inst = stdsurf_resolve(&(rv));   \
    if (inst != 0) {                       \
      (rv) = (CK_RV)(call);                \
      (void)haskoki_state_unlock();        \
    }                                      \
  } while (0)

/* STD_CALL as the last step of a body. */
#define STD_RETURN(call)       \
  do {                         \
    CK_RV call_rv = CKR_OK;    \
    STD_CALL(call_rv, call);   \
    return call_rv;            \
  } while (0)

/* STD_RETURN for a call that takes a template: packed to `frame` with
 * `frameLen` bytes. */
#define STD_RETURN_TEMPLATE(tmpl, count, call)                            \
  do {                                                                    \
    uint8_t *frame = NULL;                                                \
    uint64_t frameLen = 0;                                                \
    CK_RV call_rv = haskoki_std_pack_template((tmpl), (unsigned long)(count), \
                                              &frame, &frameLen);         \
    if (call_rv == CKR_OK) {                                              \
      STD_CALL(call_rv, call);                                            \
      free(frame);                                                        \
    }                                                                     \
    return call_rv;                                                       \
  } while (0)

/* A mechanism or a parameter that names memory which is not there. */
static inline int false_mechanism(CK_MECHANISM_PTR m) {
  return !haskoki_readable(m, sizeof *m) ||
         (m->pParameter != NULL_PTR && no_input(m->pParameter, m->ulParameterLen));
}

/* The same, or no mechanism, or a parameter length without a parameter. */
static inline int no_mechanism(CK_MECHANISM_PTR m) {
  return false_mechanism(m) || no_input(m->pParameter, m->ulParameterLen);
}

/* No room for this many handles. Nobody has as many as fill the most
 * memory that is looked at. */
static inline int no_handles(CK_OBJECT_HANDLE_PTR at, CK_ULONG n) {
  return !haskoki_writable(at, n < HSK_INPUT_MAX / sizeof *at ? n * sizeof *at : HSK_INPUT_MAX);
}

#endif /* HASKOKI_STDSURF_INTERNAL_H */
