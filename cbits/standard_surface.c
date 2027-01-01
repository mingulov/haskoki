/* cbits/standard_surface.c - standard-surface integrator.
 *
 * Owns the per-init-interval standard-surface instance handle (a
 * StablePtr from Haskoki.FFI.Standard): installed by C_Initialize,
 * uninstalled by C_Finalize, resolved by every routed table body
 * (cbits/stdsurf_route_*.c) through haskoki_std_get(), so all
 * standard calls in one process share one Env, one backend, and one
 * store binding.
 *
 * The routed table bodies live in cbits/stdsurf_route_general.c
 * (slots, mechanisms, sessions, async jobs, objects, login,
 * provisioning), cbits/stdsurf_route_crypto.c (digest, sign, verify,
 * cipher, dual, random, wrap, derive) and
 * cbits/stdsurf_route_message.c (message calls); the template-frame
 * packer lives in cbits/stdsurf_template.c. Shared private
 * declarations are in cbits/stdsurf_internal.h.
 */

#include <stdatomic.h>

#include "stdsurf_internal.h"

/* Single lock discipline: the handle is an atomic pointer, not
 * a lock-guarded plain one, because readers resolve it under the
 * state lock while install runs under the init lock. Install
 * release-stores; serving bodies acquire-load under the state lock;
 * shutdown exchange-NULLs while C_Finalize holds BOTH locks across
 * teardown, so no entrant can resolve a handle being closed. */
static _Atomic(void *) g_std_instance = ATOMIC_VAR_INIT(0);

/* Install (C_Initialize) / uninstall (C_Finalize) the handle. */
void haskoki_std_install(void *instance) {
  atomic_store_explicit(&g_std_instance, instance, memory_order_release);
}

void *haskoki_std_get(void) {
  return atomic_load_explicit(&g_std_instance, memory_order_acquire);
}

/* Open a fresh owned instance (C_Initialize path). The RTS is up by
 * construction (rts_ensure runs first in on_Initialize). */
void *haskoki_std_open_fresh(void *ops_instance_cell) {
  return haskoki_std_open(ops_instance_cell);
}

/* Close the installed handle: shuts the backend and the process
 * store, then uninstalls. Idempotent on NULL. */
void haskoki_std_shutdown(void) {
  void *inst =
      atomic_exchange_explicit(&g_std_instance, 0, memory_order_acq_rel);
  if (inst != 0) {
    haskoki_std_close(inst);
  }
}
