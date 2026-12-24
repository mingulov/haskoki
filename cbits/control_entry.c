/* cbits/control_entry.c - the instance behind C_WaitForSlotEvent.
 *
 * Owns the per-init-interval instance handle (a StablePtr from
 * Haskoki.FFI.Instance): installed by C_Initialize, uninstalled by
 * C_Finalize. Haskell manages the handle lifetime (open/close exports).
 * Close discards pending flags and makes undecided waiters runnable.
 *
 * The wait never takes the C state lock: a blocking call must not stop
 * the module.
 *
 * The handle is an atomic pointer: install release-stores under the init
 * lock, the wait acquire-loads lock-free, shutdown exchange-NULLs under
 * the init lock. A wait that took the handle before a close is safe one
 * layer up: the Haskell liveness cell (Instance.hs) is never freed, and a
 * closed cell answers CKR_CRYPTOKI_NOT_INITIALIZED. A C-side generation
 * counter could not promise that (C cannot see when Haskell entry ends).
 */

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#include "notify_guard.h"

/* Haskell instance exports (ffi/Haskoki/FFI/Instance.hs). Prefer the
 * GHC-generated stub header when available; else the manual
 * declarations below (HsPtr/HsWord64/HsWord8 shapes). */
#if defined(__has_include)
#if __has_include("Haskoki/FFI/Instance_stub.h")
#include "Haskoki/FFI/Instance_stub.h"
#define HASKOKI_HAVE_INSTANCE_STUB_H 1
#elif __has_include("Haskoki_FFI_Instance_stub.h")
#include "Haskoki_FFI_Instance_stub.h"
#define HASKOKI_HAVE_INSTANCE_STUB_H 1
#endif
#endif
#ifndef HASKOKI_HAVE_INSTANCE_STUB_H
#include <stdint.h>
extern void *haskoki_instance_open(void);
extern void haskoki_instance_close(void *instance);
extern unsigned long haskoki_wait_for_slot_event(void *instance, unsigned long flags,
                                                 unsigned long *p_slot);
#endif

/* Local cryptoki values come generated (rv_values.inc): this TU
 * serves the table body too, so it cannot assume the caller's
 * headers. */
#include "rv_values.inc"

/* The live instance handle, or NULL outside an init interval.
 * Atomic: install release-stores under the init lock while serving
 * bodies acquire-load lock-free, so no serving call can hoist a
 * stale load and every install is visible cross-thread. */
static _Atomic(void *) g_haskoki_instance = ATOMIC_VAR_INIT(0);

/* Install (C_Initialize) / uninstall (C_Finalize) the handle. */
void haskoki_instance_install(void *instance) {
  atomic_store_explicit(&g_haskoki_instance, instance, memory_order_release);
}

void *haskoki_instance_get(void) {
  return atomic_load_explicit(&g_haskoki_instance, memory_order_acquire);
}

/* Open a fresh owned instance (C_Initialize path). */
void *haskoki_instance_open_fresh(void) { return haskoki_instance_open(); }

/* Under init + state locks, unpublish first, then close/unbind through Haskell
 * before Standard teardown. The emptied InstanceCell/StablePtr is retained
 * forever (one per interval); it is not freed here or by Haskell. A waiter
 * which captured it before this exchange may enter safely after reopen and
 * still observes the old closed interval. Idempotent on NULL. The historical
 * plain-pointer publication race is distinct from that retained-cell lease. */
void haskoki_instance_shutdown(void) {
  void *inst =
      atomic_exchange_explicit(&g_haskoki_instance, 0, memory_order_acq_rel);
  if (inst != 0) {
    haskoki_instance_close(inst);
  }
}

/* Blocking/nonblocking slot-event wait body for the legacy table
 * slot (and, through it, the 3.x tables). Never takes the C state
 * lock: blocking calls must not serialize the module. The single
 * acquire-load snapshot either enters Haskell with a published
 * handle (the Haskell liveness cell re-validates before serving)
 * or fails fast. Never reload the root after capturing this interval. */
unsigned long haskoki_instance_wait_for_slot_event(unsigned long flags, unsigned long *p_slot) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED_INSTANCE;
  void *inst = atomic_load_explicit(&g_haskoki_instance, memory_order_acquire);
  if (inst == 0) {
    return (uint64_t)CKR_CRYPTOKI_NOT_INITIALIZED_INSTANCE;
  }
  if (p_slot == 0) {
    return (uint64_t)CKR_ARGUMENTS_BAD_INSTANCE;
  }
  return haskoki_wait_for_slot_event(inst, flags, p_slot);
}
