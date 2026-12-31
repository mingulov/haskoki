/* cbits/standard_surface.c - standard-surface integrator.
 *
 * Owns the per-init-interval standard-surface instance handle (a
 * StablePtr from Haskoki.FFI.Standard): installed by C_Initialize,
 * uninstalled by C_Finalize. Every routed table body resolves the
 * SAME handle through haskoki_std_get(), so all standard calls in
 * one process share one Env, one backend, and one store binding.
 *
 * Also the template-frame packer (haskoki_std_pack_template) and
 * the routed table bodies (on_*), which run under the
 * caller's C state lock with the Haskell side owning all instance
 * synchronization (the control-entry precedent: this TU never takes the
 * legacy state lock itself).
 *
 * This TU includes the pinned 3.2 headers (real CK_ATTRIBUTE field
 * layout for the packer, CKF_* macros for the mechanism/info
 * and token/slot records). Cross-TU function bodies bridge to the
 * mirror TU (cbits/function_tables.c) by name with
 * ABI-identical signatures (unsigned long + pointers on LP64);
 * the compiler checks each TU separately, as with the
 * re-homing casts in cbits/exports.c.
 */

#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
/* NULL_PTR comes from the vendored PD header (always defined). */
#include "haskoki_version.h"
#include "pkcs11.h"

#include "abi_probe.h"
#include "mech_catalog.inc"
#include "mech_catalog_experimental.inc"
#include "standard_surface.h"
#include "notify_guard.h"

/* Haskell instance exports (ffi/Haskoki/FFI/Standard.hs). Prefer
 * the GHC-generated stub header when available; else the manual
 * declarations below (HsPtr shape). */
#if defined(__has_include)
#if __has_include("Haskoki/FFI/Standard_stub.h")
#include "Haskoki/FFI/Standard_stub.h"
#define HASKOKI_HAVE_STD_STUB_H 1
#elif __has_include("Haskoki_FFI_Standard_stub.h")
#include "Haskoki_FFI_Standard_stub.h"
#define HASKOKI_HAVE_STD_STUB_H 1
#endif
#endif
#ifndef HASKOKI_HAVE_STD_STUB_H
#include <stdint.h>
extern void *haskoki_std_open(void *ops_instance_cell);
extern void haskoki_std_close(void *instance);
extern uint64_t haskoki_std_terminate_slot(void *instance, uint64_t h_session,
                                               uint64_t slot);
extern uint64_t haskoki_std_get_slot_list(void *instance, uint8_t token_present,
                                          uint64_t *p_slot_list,
                                          uint64_t *p_count);
extern unsigned long haskoki_std_open_session(void *instance, unsigned long slot,
    unsigned long read_only, unsigned long async_session,
    void *application, CK_NOTIFY notify, unsigned long *ph_session);
extern uint64_t haskoki_std_close_session(void *instance, uint64_t h_session);
extern uint64_t haskoki_std_close_all_sessions(void *instance, uint64_t slot);
extern uint64_t haskoki_std_terminate_operation(void *instance,
                                                uint64_t h_session,
                                                uint64_t op);
extern uint64_t haskoki_std_get_operation_state(void *instance,
                                                uint64_t h_session,
                                                uint8_t *p_state,
                                                uint64_t *pul_len);
extern uint64_t haskoki_std_set_operation_state(void *instance,
                                                uint64_t h_session,
                                                uint8_t *p_state,
                                                uint64_t len,
                                                uint64_t h_enc_key,
                                                uint64_t h_auth_key);
extern uint64_t haskoki_std_session_cancel(void *instance, uint64_t h_session,
                                           uint64_t flags);
unsigned long haskoki_std_async_complete(void *instance,
    unsigned long session, unsigned char *functionName, void *result);
unsigned long haskoki_std_async_get_id(void *instance,
    unsigned long session, unsigned char *functionName, unsigned long *id);
unsigned long haskoki_std_async_join(void *instance,
    unsigned long session, unsigned char *functionName, unsigned long id,
    unsigned char *data, unsigned long capacity);
extern uint64_t haskoki_std_get_session_info(void *instance, uint64_t h_session,
                                             uint64_t *p_slot, uint64_t *p_ro,
                                             uint64_t *p_login,
                                             uint64_t *p_deverr,
                                             uint64_t *p_async);
extern uint64_t haskoki_std_token_live(void *instance, uint64_t slot,
                                       uint64_t *p_sess, uint64_t *p_rw,
                                       uint64_t *p_ulock, uint64_t *p_slock,
                                       uint64_t *p_urem, uint64_t *p_srem);
extern uint64_t haskoki_std_token_policy(void *instance, uint64_t slot,
                                         uint64_t *p_prov_max,
                                         uint64_t *p_tok_max,
                                         uint64_t *p_rw_max,
                                         uint64_t *p_pin_min,
                                         uint64_t *p_pin_max,
                                         uint64_t *p_attempts);
extern uint64_t haskoki_std_token_label(void *instance, uint64_t slot,
                                        uint8_t *p_label32);
extern uint64_t haskoki_std_token_serial(void *instance, uint64_t slot,
                                         uint8_t *p_serial16);
extern uint64_t haskoki_std_slot_present(void *instance, uint64_t slot);
extern unsigned long haskoki_std_get_slot_flags(void *instance, unsigned long slot,
                                              unsigned long *flags);
extern uint64_t haskoki_std_create_object(void *instance, uint64_t h_session,
                                          uint8_t *p_frame, uint64_t frame_len,
                                          uint64_t *ph_object);
extern uint64_t haskoki_std_copy_object(void *instance, uint64_t h_session,
                                        uint64_t h_object, uint8_t *p_frame,
                                        uint64_t frame_len, uint64_t *ph_new);
extern uint64_t haskoki_std_set_attribute_value(void *instance,
                                                uint64_t h_session,
                                                uint64_t h_object,
                                                uint8_t *p_frame,
                                                uint64_t frame_len);
extern uint64_t haskoki_std_destroy_object(void *instance, uint64_t h_session,
                                           uint64_t h_object);
extern uint64_t haskoki_std_check_get_attr(void *instance, uint64_t h_session,
                                             uint64_t h_object);
extern uint64_t haskoki_std_get_one_attr(void *instance, uint64_t h_session,
                                         uint64_t h_object, uint64_t cka_id,
                                         uint8_t *p_value, uint64_t *p_len,
                                         int64_t entry_attr, int64_t entry_rev);
extern uint64_t haskoki_std_get_object_size(void *instance, uint64_t h_session,
                                            uint64_t h_object,
                                            uint64_t *p_size);
extern uint64_t haskoki_std_find_init(void *instance, uint64_t h_session,
                                      uint8_t *p_frame, uint64_t frame_len);
extern uint64_t haskoki_std_find(void *instance, uint64_t h_session,
                                 uint64_t max_count, uint64_t *p_handles,
                                 uint64_t *p_count);
extern uint64_t haskoki_std_find_final(void *instance, uint64_t h_session);
extern uint64_t haskoki_std_login_user(void *instance, uint64_t h_session,
                                       uint64_t user_type, uint8_t *p_pin,
                                       uint64_t pin_len, uint8_t *p_name,
                                       uint64_t name_len);
extern uint64_t haskoki_std_logout(void *instance, uint64_t h_session);
extern uint64_t haskoki_std_init_token(void *instance, uint64_t slot,
                                       uint8_t *p_pin, uint64_t pin_len,
                                       uint8_t *p_label32);
extern uint64_t haskoki_std_init_pin(void *instance, uint64_t h_session,
                                     uint8_t *p_pin, uint64_t pin_len);
extern uint64_t haskoki_std_set_pin(void *instance, uint64_t h_session,
                                    uint8_t *p_old, uint64_t old_len,
                                    uint8_t *p_new, uint64_t new_len);
extern uint64_t haskoki_std_write_protected(void *instance, uint64_t slot,
                                            uint64_t *out);
extern int haskoki_std_live_hidden(void *instance, uint64_t slot,
                                   uint64_t mechanism, const char *name,
                                   int64_t entry_hide, int64_t entry_mech,
                                   int64_t entry_rev);
extern int haskoki_std_experimental(void *instance);
extern int haskoki_std_live_gen_bounds(void *instance, uint64_t slot,
                                       uint64_t mechanism, uint64_t *p_min,
                                       uint64_t *p_max);
extern uint64_t haskoki_std_token_user_init(void *instance, uint64_t slot,
                                            uint64_t *p_init);
extern uint64_t haskoki_std_digest_init(void *instance, uint64_t h_session,
                                        uint64_t mechanism, uint8_t *p_params,
                                        uint64_t params_len);
extern uint64_t haskoki_std_digest(void *instance, uint64_t h_session,
                                   uint8_t *p_data, uint64_t data_len,
                                   uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_digest_update(void *instance, uint64_t h_session,
                                          uint8_t *p_data, uint64_t data_len);
extern uint64_t haskoki_std_digest_key(void *instance, uint64_t h_session,
                                       uint64_t h_key);
extern uint64_t haskoki_std_digest_final(void *instance, uint64_t h_session,
                                         uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_generate_key(void *instance, uint64_t h_session,
                                         uint64_t mechanism, uint8_t *p_frame,
                                         uint64_t frame_len, uint8_t *p_params,
                                         uint64_t params_len, uint64_t *ph_key,
                                         int64_t entry_mech, int64_t entry_rev);
extern uint64_t haskoki_std_generate_key_pair(void *instance, uint64_t h_session,
                                              uint64_t mechanism,
                                              uint8_t *p_pub_frame,
                                              uint64_t pub_len,
                                              uint8_t *p_priv_frame,
                                              uint64_t priv_len,
                                              uint64_t *ph_pub,
                                              uint64_t *ph_priv,
                                              int64_t entry_mech, int64_t entry_rev);
extern uint64_t haskoki_std_sign_init(void *instance, uint64_t h_session,
                                      uint64_t mechanism, uint8_t *p_params,
                                      uint64_t params_len, uint64_t h_key);
extern uint64_t haskoki_std_sign(void *instance, uint64_t h_session,
                                 uint8_t *p_data, uint64_t data_len,
                                 uint8_t *p_sig, uint64_t *p_len);
extern uint64_t haskoki_std_sign_update(void *instance, uint64_t h_session,
                                        uint8_t *p_part, uint64_t part_len);
extern uint64_t haskoki_std_sign_final(void *instance, uint64_t h_session,
                                       uint8_t *p_sig, uint64_t *p_len);
extern uint64_t haskoki_std_verify_init(void *instance, uint64_t h_session,
                                        uint64_t mechanism, uint8_t *p_params,
                                        uint64_t params_len, uint64_t h_key);
extern uint64_t haskoki_std_verify(void *instance, uint64_t h_session,
                                   uint8_t *p_data, uint64_t data_len,
                                   uint8_t *p_sig, uint64_t sig_len);
extern uint64_t haskoki_std_verify_update(void *instance, uint64_t h_session,
                                          uint8_t *p_part, uint64_t part_len);
extern uint64_t haskoki_std_verify_final(void *instance, uint64_t h_session,
                                         uint8_t *p_sig, uint64_t sig_len);
extern uint64_t haskoki_std_verify_signature_init(
    void *instance, uint64_t h_session, uint64_t mechanism, uint8_t *p_params,
    uint64_t params_len, uint64_t h_key, uint8_t *p_sig, uint64_t sig_len);
extern uint64_t haskoki_std_verify_signature(void *instance, uint64_t h_session,
                                             uint8_t *p_data, uint64_t data_len);
extern uint64_t haskoki_std_verify_signature_update(void *instance,
                                                    uint64_t h_session,
                                                    uint8_t *p_part,
                                                    uint64_t part_len);
extern uint64_t haskoki_std_verify_signature_final(void *instance,
                                                   uint64_t h_session);
extern uint64_t haskoki_std_sign_recover_init(void *instance, uint64_t h_session,
                                              uint64_t mechanism,
                                              uint8_t *p_params,
                                              uint64_t params_len,
                                              uint64_t h_key);
extern uint64_t haskoki_std_sign_recover(void *instance, uint64_t h_session,
                                         uint8_t *p_data, uint64_t data_len,
                                         uint8_t *p_sig, uint64_t *p_len);
extern uint64_t haskoki_std_verify_recover_init(void *instance,
                                                uint64_t h_session,
                                                uint64_t mechanism,
                                                uint8_t *p_params,
                                                uint64_t params_len,
                                                uint64_t h_key);
extern uint64_t haskoki_std_verify_recover(void *instance, uint64_t h_session,
                                           uint8_t *p_block, uint64_t block_len,
                                           uint8_t *p_data, uint64_t *p_len);
extern uint64_t haskoki_std_encrypt_init(void *instance, uint64_t h_session,
                                         uint64_t mechanism, uint8_t *p_params,
                                         uint64_t params_len, uint64_t h_key);
extern uint64_t haskoki_std_encrypt(void *instance, uint64_t h_session,
                                    uint8_t *p_data, uint64_t data_len,
                                    uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_encrypt_update(void *instance, uint64_t h_session,
                                           uint8_t *p_part, uint64_t part_len,
                                           uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_encrypt_final(void *instance, uint64_t h_session,
                                          uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_decrypt_init(void *instance, uint64_t h_session,
                                         uint64_t mechanism, uint8_t *p_params,
                                         uint64_t params_len, uint64_t h_key);
extern uint64_t haskoki_std_decrypt(void *instance, uint64_t h_session,
                                    uint8_t *p_data, uint64_t data_len,
                                    uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_decrypt_update(void *instance, uint64_t h_session,
                                           uint8_t *p_part, uint64_t part_len,
                                           uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_decrypt_final(void *instance, uint64_t h_session,
                                          uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_dual_digest_encrypt(void *instance, uint64_t h_session,
                                               uint8_t *p_part, uint64_t part_len,
                                               uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_dual_decrypt_digest(void *instance, uint64_t h_session,
                                               uint8_t *p_part, uint64_t part_len,
                                               uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_dual_sign_encrypt(void *instance, uint64_t h_session,
                                             uint8_t *p_part, uint64_t part_len,
                                             uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_dual_decrypt_verify(void *instance, uint64_t h_session,
                                               uint8_t *p_part, uint64_t part_len,
                                               uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_generate_random(void *instance, uint64_t h_session,
                                            uint8_t *p_out, uint64_t out_len);
extern uint64_t haskoki_std_seed_random(void *instance, uint64_t h_session,
                                        uint8_t *p_seed, uint64_t seed_len);
extern uint64_t haskoki_std_wrap_key(void *instance, uint64_t h_session,
                                     uint64_t mechanism, uint8_t *p_iv,
                                     uint64_t iv_len, uint64_t h_wrap,
                                     uint64_t h_target, uint8_t *p_out,
                                     uint64_t *p_len);
extern uint64_t haskoki_std_unwrap_key(void *instance, uint64_t h_session,
                                       uint64_t mechanism, uint8_t *p_iv,
                                       uint64_t iv_len, uint64_t h_wrap,
                                       uint8_t *p_blob, uint64_t blob_len,
                                       uint8_t *p_frame, uint64_t frame_len,
                                       uint64_t *ph_key);
extern uint64_t haskoki_std_wrap_key_authenticated(
    void *instance, uint64_t h_session, uint64_t mechanism, uint8_t *p_iv,
    uint64_t iv_len, uint64_t h_wrap, uint64_t h_target, uint8_t *p_aad,
    uint64_t aad_len, uint8_t *p_out, uint64_t *p_len);
extern uint64_t haskoki_std_unwrap_key_authenticated(
    void *instance, uint64_t h_session, uint64_t mechanism, uint8_t *p_iv,
    uint64_t iv_len, uint64_t h_wrap, uint8_t *p_blob, uint64_t blob_len,
    uint8_t *p_frame, uint64_t frame_len, uint8_t *p_aad, uint64_t aad_len,
    uint64_t *ph_key);
extern uint64_t haskoki_std_derive_hkdf(void *instance, uint64_t h_session,
                                        uint64_t mechanism,
                                        uint8_t *p_info, uint64_t info_len,
                                        uint8_t *p_salt, uint64_t salt_len,
                                        uint64_t hkdf_mode, uint64_t hkdf_prf,
                                        uint64_t h_base, uint8_t *p_frame,
                                        uint64_t frame_len, uint64_t *ph_key);
extern uint64_t haskoki_std_derive_opaque(void *instance, uint64_t h_session,
                                          uint64_t mechanism, uint8_t *p_params,
                                          uint64_t params_len, uint64_t h_base,
                                          uint8_t *p_frame, uint64_t frame_len,
                                          uint64_t *ph_key);
extern uint64_t haskoki_std_encapsulate_key(void *instance, uint64_t h_session,
                                            uint64_t mechanism, uint8_t *p_params,
                                            uint64_t params_len, uint64_t h_key,
                                            uint8_t *p_frame, uint64_t frame_len,
                                            uint8_t *p_out, uint64_t *p_len,
                                            uint64_t *ph_key);
extern uint64_t haskoki_std_decapsulate_key(void *instance, uint64_t h_session,
                                            uint64_t mechanism, uint8_t *p_params,
                                            uint64_t params_len, uint64_t h_key,
                                            uint8_t *p_ct, uint64_t ct_len,
                                            uint8_t *p_frame, uint64_t frame_len,
                                            uint64_t *ph_key);

unsigned long haskoki_std_message_encrypt_init(void *ctx, unsigned long session,
    unsigned long mechanism, unsigned char *params, unsigned long paramsLen,
    unsigned long key);
unsigned long haskoki_std_message_encrypt(void *ctx, unsigned long session,
    unsigned char *params, unsigned long paramsLen,
    unsigned char *aad, unsigned long aadLen,
    unsigned char *input, unsigned long inputLen,
    unsigned char *output, unsigned long *outputLen);
unsigned long haskoki_std_message_encrypt_begin(void *ctx, unsigned long session,
    unsigned char *params, unsigned long paramsLen,
    unsigned char *aad, unsigned long aadLen);
unsigned long haskoki_std_message_encrypt_next(void *ctx, unsigned long session,
    unsigned char *params, unsigned long paramsLen,
    unsigned char *part, unsigned long partLen,
    unsigned char *output, unsigned long *outputLen, unsigned long end);
unsigned long haskoki_std_message_abort_next(void *ctx, unsigned long session,
    unsigned long op);
unsigned long haskoki_std_message_encrypt_final(void *ctx, unsigned long session);

unsigned long haskoki_std_message_decrypt_init(void *ctx, unsigned long session,
    unsigned long mechanism, unsigned char *params, unsigned long paramsLen,
    unsigned long key);
unsigned long haskoki_std_message_decrypt(void *ctx, unsigned long session,
    unsigned char *params, unsigned long paramsLen,
    unsigned char *aad, unsigned long aadLen,
    unsigned char *input, unsigned long inputLen,
    unsigned char *output, unsigned long *outputLen);
unsigned long haskoki_std_message_decrypt_begin(void *ctx, unsigned long session,
    unsigned char *params, unsigned long paramsLen,
    unsigned char *aad, unsigned long aadLen);
unsigned long haskoki_std_message_decrypt_next(void *ctx, unsigned long session,
    unsigned char *params, unsigned long paramsLen,
    unsigned char *part, unsigned long partLen,
    unsigned char *output, unsigned long *outputLen, unsigned long end);
unsigned long haskoki_std_message_decrypt_final(void *ctx, unsigned long session);

unsigned long haskoki_std_message_sign_init(void *ctx, unsigned long session,
    unsigned long mechanism, unsigned char *params, unsigned long paramsLen,
    unsigned long key);
unsigned long haskoki_std_message_sign(void *ctx, unsigned long session,
    unsigned char *params, unsigned long paramsLen,
    unsigned char *input, unsigned long inputLen,
    unsigned char *signature, unsigned long *signatureLen);
unsigned long haskoki_std_message_sign_begin(void *ctx, unsigned long session,
    unsigned char *params, unsigned long paramsLen);
unsigned long haskoki_std_message_sign_next(void *ctx, unsigned long session,
    unsigned char *params, unsigned long paramsLen,
    unsigned char *part, unsigned long partLen,
    unsigned char *signature, unsigned long *signatureLen);
unsigned long haskoki_std_message_sign_final(void *ctx, unsigned long session);

unsigned long haskoki_std_message_verify_init(void *ctx, unsigned long session,
    unsigned long mechanism, unsigned char *params, unsigned long paramsLen,
    unsigned long key);
unsigned long haskoki_std_message_verify(void *ctx, unsigned long session,
    unsigned char *params, unsigned long paramsLen,
    unsigned char *input, unsigned long inputLen,
    unsigned char *signature, unsigned long signatureLen);
unsigned long haskoki_std_message_verify_begin(void *ctx, unsigned long session,
    unsigned char *params, unsigned long paramsLen);
unsigned long haskoki_std_message_verify_next(void *ctx, unsigned long session,
    unsigned char *params, unsigned long paramsLen,
    unsigned char *part, unsigned long partLen,
    unsigned char *signature, unsigned long signatureLen);
unsigned long haskoki_std_message_verify_final(void *ctx, unsigned long session);
#endif

/* C interval state lock (cbits/function_tables.c): every routed
 * body holds it across its Haskell call, honoring the negotiated
 * host-mutex contract exactly like the original slice. Lock order is
 * globally C-then-Haskell (Haskell never calls back into C). */
extern CK_RV haskoki_state_lock(void);
extern CK_RV haskoki_state_unlock(void);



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

/* The direct surface, C-owned (no Haskell global). The
 * provider-liveness flag lives here beside g_std_instance under the
 * same atomic discipline; the completed-interval flag g_initialized
 * in function_tables.c is a separate lifecycle twin (set only after
 * a full C_Initialize, cleared first in C_Finalize). Tri-state
 * contract, kept bit-for-bit from the Haskell version: direct-init
 * sets (ALREADY if set), direct-finalize clears (NOT_INITIALIZED if
 * clear), direct slot-list observes (NOT_INITIALIZED unless set).
 * Behavior matrix pinned by tests/c/loader.c case T00D. */
static _Atomic(int) g_provider_live = ATOMIC_VAR_INIT(0);

uint64_t haskoki_initialize(void) {
  int was =
      atomic_exchange_explicit(&g_provider_live, 1, memory_order_acq_rel);
  return was ? CKR_CRYPTOKI_ALREADY_INITIALIZED : CKR_OK;
}

uint64_t haskoki_finalize(void) {
  int was =
      atomic_exchange_explicit(&g_provider_live, 0, memory_order_acq_rel);
  return was ? CKR_OK : CKR_CRYPTOKI_NOT_INITIALIZED;
}

uint64_t haskoki_get_slot_list(uint8_t token_present,
                               uint64_t *p_slot_list, uint64_t *p_count) {
  uint64_t want;
  if (!atomic_load_explicit(&g_provider_live, memory_order_acquire)) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  if (p_count == NULL) {
    return CKR_ARGUMENTS_BAD;
  }
  want = (token_present == 0) ? 1u : 0u;
  if (p_slot_list == NULL) {
    *p_count = want;
    return CKR_OK;
  }
  if (*p_count < want) {
    *p_count = want;
    return CKR_BUFFER_TOO_SMALL;
  }
  if (want == 1u) {
    *p_slot_list = 0u;
  }
  *p_count = want;
  return CKR_OK;
}

/* Frame sizing: 8-byte count header, 16 bytes of record headers
 * per attribute, values capped at 16 MiB each and in total. */
#define STD_VALUE_MAX 16777216UL
#define STD_FRAME_MAX (16777216UL + 8UL + 16UL * 64UL)

static void put_u64le(uint8_t *dst, uint64_t v) {
  int i;
  for (i = 0; i < 8; i++) {
    dst[i] = (uint8_t)((v >> (8 * i)) & 0xFFU);
  }
}

/* ---------- routed bodies: slots, mechanisms, sessions ---------- */

/* Resolve the live instance or report NOT_INITIALIZED (defensive:
 * live_interval gates first; both must agree). Call ONLY with
 * the state lock held - C_Finalize closes under that same lock, so
 * a handle resolved here stays live through the Haskell entry. */
static void *live_std(void) {
  if (!haskoki_live_interval()) {
    return 0;
  }
  return haskoki_std_get();
}

/* Op-slot codes for haskoki_std_terminate_slot (mirrored by
 * decodeSlotKind in ffi/Haskoki/FFI/Standard.hs). */
#define HSK_SLOT_DIGEST 0u
#define HSK_SLOT_SIGN 1u
#define HSK_SLOT_VERIFY 2u
#define HSK_SLOT_ENCRYPT 3u
#define HSK_SLOT_DECRYPT 4u

/* Refuse a NULL argument after terminating the session's active op
 * of this slot kind (spec: every error other than BUFFER_TOO_SMALL
 * terminates; only the successful length query keeps the slot).
 * Lock failures and dead instances still refuse: there is nothing
 * to terminate, but the caller's pointers are still NULL. */
static CK_RV refuse_null_arg(CK_SESSION_HANDLE hSession, uint64_t slot) {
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

/* Operation codes for haskoki_std_terminate_operation (mirrored by
 * decodeOperationCode in ffi/Haskoki/FFI/Standard.hs). */
#define HSK_OP_DIGEST 0u
#define HSK_OP_SIGN 1u
#define HSK_OP_VERIFY 2u
#define HSK_OP_ENCRYPT 3u
#define HSK_OP_DECRYPT 4u
#define HSK_OP_SIGN_RECOVER 5u
#define HSK_OP_VERIFY_RECOVER 6u
#define HSK_OP_MESSAGE_ENCRYPT 7u
#define HSK_OP_MESSAGE_DECRYPT 8u
#define HSK_OP_MESSAGE_SIGN 9u
#define HSK_OP_MESSAGE_VERIFY 10u

/* An Init call with a NULL mechanism ends that function's active
 * operation and nothing else. The caller has passed the notification
 * and liveness checks. */
static CK_RV terminate_operation(CK_SESSION_HANDLE hSession, uint64_t op) {
  CK_RV lr = 0;
  CK_RV rv = 0;
  void *inst = 0;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  uint64_t nSess = 0, nRw = 0, uLock = 0, sLock = 0, uState = 0, sState = 0;
  uint64_t provMax = 0, tokMax = 0, rwMax = 0, pinMin = 0, pinMax = 0,
           attempts = 0, uInit = 1, uProtected = 0;
  uint8_t label32[32];
  uint8_t serial16[16];
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = CKR_OK;
  size_t i = 0;
  CK_ULONG n = 0;
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = CKR_MECHANISM_INVALID;
  size_t i = 0;
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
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
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  if (pulOperationStateLen == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  if (pOperationState == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  uint64_t slot = 0, ro = 0, login = 0, devErr = 0, async = 0;
  CK_STATE state = 0;
  if (pInfo == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pFunctionName == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pResult == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pFunctionName == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pulID == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pFunctionName == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pData == NULL_PTR && ulData > 0) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (phObject == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pTemplate, (unsigned long)ulCount, &frame,
                                &frameLen) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    free(frame);
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    free(frame);
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (phNewObject == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pTemplate, (unsigned long)ulCount, &frame,
                                &frameLen) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    free(frame);
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    free(frame);
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (ulCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pTemplate, (unsigned long)ulCount, &frame,
                                &frameLen) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    free(frame);
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    free(frame);
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulSize == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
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
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (ulCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pTemplate, (unsigned long)ulCount, &frame,
                                &frameLen) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    free(frame);
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    free(frame);
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulObjectCount == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulMaxObjectCount > 0 && phObject == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if ((ulPinLen > 0 && pPin == NULL_PTR) ||
      (ulUsernameLen > 0 && pUsername == NULL_PTR)) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pPin == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  /* No NULL-label check here: bad slots refuse first (the
   * token-info discipline), so the Haskell side validates the
   * slot before the label pointer. */
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pPin == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pOldPin == NULL_PTR || pNewPin == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_set_pin(inst, (uint64_t)hSession, (uint8_t *)pOldPin,
                                  (uint64_t)ulOldLen, (uint8_t *)pNewPin,
                                  (uint64_t)ulNewLen);
  (void)haskoki_state_unlock();
  return rv;
}

/* ---------- routed bodies: digest ---------- */

CK_RV std_DigestInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_DIGEST);
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_digest_init(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_Digest(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
                 CK_ULONG ulDataLen, CK_BYTE_PTR pDigest,
                 CK_ULONG_PTR pulDigestLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulDigestLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_DIGEST);
  }
  if (ulDataLen > 0 && pData == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_DIGEST);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_digest(inst, (uint64_t)hSession, (uint8_t *)pData,
                                 (uint64_t)ulDataLen, (uint8_t *)pDigest,
                                 (uint64_t *)pulDigestLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DigestUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                       CK_ULONG ulPartLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (ulPartLen > 0 && pPart == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_DIGEST);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_digest_update(inst, (uint64_t)hSession,
                                        (uint8_t *)pPart,
                                        (uint64_t)ulPartLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DigestKey(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_digest_key(inst, (uint64_t)hSession,
                                     (uint64_t)hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DigestFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pDigest,
                      CK_ULONG_PTR pulDigestLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulDigestLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_DIGEST);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_digest_final(inst, (uint64_t)hSession,
                                       (uint8_t *)pDigest,
                                       (uint64_t *)pulDigestLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_GenerateKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                      CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                      CK_OBJECT_HANDLE_PTR phKey,
                      int64_t entry_mech, int64_t entry_rev) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR || phKey == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pTemplate, (unsigned long)ulCount, &frame,
                                &frameLen) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    free(frame);
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    free(frame);
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_generate_key(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism, frame,
      frameLen, (uint8_t *)pMechanism->pParameter,
      (uint64_t)pMechanism->ulParameterLen, (uint64_t *)phKey,
      entry_mech, entry_rev);
  (void)haskoki_state_unlock();
  free(frame);
  return rv;
}

CK_RV std_GenerateKeyPair(CK_SESSION_HANDLE hSession,
                          CK_MECHANISM_PTR pMechanism,
                          CK_ATTRIBUTE_PTR pPublicKeyTemplate,
                          CK_ULONG ulPublicKeyAttributeCount,
                          CK_ATTRIBUTE_PTR pPrivateKeyTemplate,
                          CK_ULONG ulPrivateKeyAttributeCount,
                          CK_OBJECT_HANDLE_PTR phPublicKey,
                          CK_OBJECT_HANDLE_PTR phPrivateKey,
                          int64_t entry_mech, int64_t entry_rev) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  uint8_t *pubFrame = NULL;
  uint64_t pubLen = 0;
  uint8_t *privFrame = NULL;
  uint64_t privLen = 0;
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR || phPublicKey == NULL_PTR ||
      phPrivateKey == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulPublicKeyAttributeCount > 0 && pPublicKeyTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulPrivateKeyAttributeCount > 0 && pPrivateKeyTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pPublicKeyTemplate,
                                (unsigned long)ulPublicKeyAttributeCount,
                                &pubFrame, &pubLen) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pPrivateKeyTemplate,
                                (unsigned long)ulPrivateKeyAttributeCount,
                                &privFrame, &privLen) != 0) {
    free(pubFrame);
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    free(pubFrame);
    free(privFrame);
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    free(pubFrame);
    free(privFrame);
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_generate_key_pair(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism, pubFrame,
      pubLen, privFrame, privLen, (uint64_t *)phPublicKey,
      (uint64_t *)phPrivateKey, entry_mech, entry_rev);
  (void)haskoki_state_unlock();
  free(pubFrame);
  free(privFrame);
  return rv;
}

CK_RV std_SignInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                   CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_SIGN);
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_sign_init(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_Sign(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen,
               CK_BYTE_PTR pSignature, CK_ULONG_PTR pulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulSignatureLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_SIGN);
  }
  if (ulDataLen > 0 && pData == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_SIGN);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_sign(inst, (uint64_t)hSession, (uint8_t *)pData,
                               (uint64_t)ulDataLen, (uint8_t *)pSignature,
                               (uint64_t *)pulSignatureLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SignUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                     CK_ULONG ulPartLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (ulPartLen > 0 && pPart == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_SIGN);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_sign_update(inst, (uint64_t)hSession, (uint8_t *)pPart,
                                      (uint64_t)ulPartLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SignFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSignature,
                    CK_ULONG_PTR pulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulSignatureLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_SIGN);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_sign_final(inst, (uint64_t)hSession,
                                     (uint8_t *)pSignature,
                                     (uint64_t *)pulSignatureLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifyInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                     CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_VERIFY);
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_verify_init(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_Verify(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
                 CK_ULONG ulDataLen, CK_BYTE_PTR pSignature,
                 CK_ULONG ulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (ulDataLen > 0 && pData == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  if (ulSignatureLen > 0 && pSignature == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_verify(inst, (uint64_t)hSession, (uint8_t *)pData,
                                 (uint64_t)ulDataLen, (uint8_t *)pSignature,
                                 (uint64_t)ulSignatureLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifyUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                       CK_ULONG ulPartLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (ulPartLen > 0 && pPart == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_verify_update(inst, (uint64_t)hSession,
                                        (uint8_t *)pPart, (uint64_t)ulPartLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifyFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSignature,
                      CK_ULONG ulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (ulSignatureLen > 0 && pSignature == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_verify_final(inst, (uint64_t)hSession,
                                       (uint8_t *)pSignature,
                                       (uint64_t)ulSignatureLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifySignatureInit(CK_SESSION_HANDLE hSession,
                              CK_MECHANISM_PTR pMechanism,
                              CK_OBJECT_HANDLE hKey, CK_BYTE_PTR pSignature,
                              CK_ULONG ulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_VERIFY);
  }
  if ((pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) ||
      (ulSignatureLen > 0 && pSignature == NULL_PTR)) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_verify_signature_init(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hKey, (uint8_t *)pSignature, (uint64_t)ulSignatureLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifySignature(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
                          CK_ULONG ulDataLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (ulDataLen > 0 && pData == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_verify_signature(inst, (uint64_t)hSession, (uint8_t *)pData,
      (uint64_t)ulDataLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifySignatureUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                                CK_ULONG ulPartLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (ulPartLen > 0 && pPart == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_verify_signature_update(inst, (uint64_t)hSession, (uint8_t *)pPart,
      (uint64_t)ulPartLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifySignatureFinal(CK_SESSION_HANDLE hSession) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_verify_signature_final(inst, (uint64_t)hSession);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SignRecoverInit(CK_SESSION_HANDLE hSession,
                          CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_SIGN_RECOVER);
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_sign_recover_init(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SignRecover(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
                      CK_ULONG ulDataLen, CK_BYTE_PTR pSignature,
                      CK_ULONG_PTR pulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulSignatureLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_SIGN);
  }
  if (ulDataLen > 0 && pData == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_SIGN);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_sign_recover(inst, (uint64_t)hSession,
                                       (uint8_t *)pData, (uint64_t)ulDataLen,
                                       (uint8_t *)pSignature,
                                       (uint64_t *)pulSignatureLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifyRecoverInit(CK_SESSION_HANDLE hSession,
                            CK_MECHANISM_PTR pMechanism,
                            CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_VERIFY_RECOVER);
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_verify_recover_init(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifyRecover(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSignature,
                        CK_ULONG ulSignatureLen, CK_BYTE_PTR pData,
                        CK_ULONG_PTR pulDataLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulDataLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  if (ulSignatureLen > 0 && pSignature == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_VERIFY);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_verify_recover(inst, (uint64_t)hSession,
                                         (uint8_t *)pSignature,
                                         (uint64_t)ulSignatureLen,
                                         (uint8_t *)pData,
                                         (uint64_t *)pulDataLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_EncryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                      CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_ENCRYPT);
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_encrypt_init(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_Encrypt(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
                  CK_ULONG ulDataLen, CK_BYTE_PTR pEncryptedData,
                  CK_ULONG_PTR pulEncryptedDataLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulEncryptedDataLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  if (ulDataLen > 0 && pData == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_encrypt(inst, (uint64_t)hSession, (uint8_t *)pData,
                                  (uint64_t)ulDataLen, (uint8_t *)pEncryptedData,
                                  (uint64_t *)pulEncryptedDataLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_EncryptUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                        CK_ULONG ulPartLen, CK_BYTE_PTR pEncryptedPart,
                        CK_ULONG_PTR pulEncryptedPartLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulEncryptedPartLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  if (ulPartLen > 0 && pPart == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_encrypt_update(
      inst, (uint64_t)hSession, (uint8_t *)pPart, (uint64_t)ulPartLen,
      (uint8_t *)pEncryptedPart, (uint64_t *)pulEncryptedPartLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_EncryptFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pLastEncryptedPart,
                       CK_ULONG_PTR pulLastEncryptedPartLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulLastEncryptedPartLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_encrypt_final(inst, (uint64_t)hSession,
                                        (uint8_t *)pLastEncryptedPart,
                                        (uint64_t *)pulLastEncryptedPartLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DecryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                      CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR) {
    return terminate_operation(hSession, HSK_OP_DECRYPT);
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_decrypt_init(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_Decrypt(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pEncryptedData,
                  CK_ULONG ulEncryptedDataLen, CK_BYTE_PTR pData,
                  CK_ULONG_PTR pulDataLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulDataLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  if (ulEncryptedDataLen > 0 && pEncryptedData == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_decrypt(inst, (uint64_t)hSession,
                                  (uint8_t *)pEncryptedData,
                                  (uint64_t)ulEncryptedDataLen, (uint8_t *)pData,
                                  (uint64_t *)pulDataLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DecryptUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pEncryptedPart,
                        CK_ULONG ulEncryptedPartLen, CK_BYTE_PTR pPart,
                        CK_ULONG_PTR pulPartLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulPartLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  if (ulEncryptedPartLen > 0 && pEncryptedPart == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_decrypt_update(
      inst, (uint64_t)hSession, (uint8_t *)pEncryptedPart,
      (uint64_t)ulEncryptedPartLen, (uint8_t *)pPart, (uint64_t *)pulPartLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DecryptFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pLastPart,
                       CK_ULONG_PTR pulLastPartLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulLastPartLen == NULL_PTR) {
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_decrypt_final(inst, (uint64_t)hSession,
                                        (uint8_t *)pLastPart,
                                        (uint64_t *)pulLastPartLen);
  (void)haskoki_state_unlock();
  return rv;
}

/* Dual combined updates: a malformed pointer terminates both
 * sides (the joint step ends on both slots). */
CK_RV std_DigestEncryptUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                              CK_ULONG ulPartLen, CK_BYTE_PTR pEncryptedPart,
                              CK_ULONG_PTR pulEncryptedPartLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulEncryptedPartLen == NULL_PTR) {
    (void)refuse_null_arg(hSession, HSK_SLOT_DIGEST);
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  if (ulPartLen > 0 && pPart == NULL_PTR) {
    (void)refuse_null_arg(hSession, HSK_SLOT_DIGEST);
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_dual_digest_encrypt(
      inst, (uint64_t)hSession, (uint8_t *)pPart, (uint64_t)ulPartLen,
      (uint8_t *)pEncryptedPart, (uint64_t *)pulEncryptedPartLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DecryptDigestUpdate(CK_SESSION_HANDLE hSession,
                              CK_BYTE_PTR pEncryptedPart,
                              CK_ULONG ulEncryptedPartLen, CK_BYTE_PTR pPart,
                              CK_ULONG_PTR pulPartLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulPartLen == NULL_PTR) {
    (void)refuse_null_arg(hSession, HSK_SLOT_DIGEST);
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  if (ulEncryptedPartLen > 0 && pEncryptedPart == NULL_PTR) {
    (void)refuse_null_arg(hSession, HSK_SLOT_DIGEST);
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_dual_decrypt_digest(
      inst, (uint64_t)hSession, (uint8_t *)pEncryptedPart,
      (uint64_t)ulEncryptedPartLen, (uint8_t *)pPart, (uint64_t *)pulPartLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SignEncryptUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                            CK_ULONG ulPartLen, CK_BYTE_PTR pEncryptedPart,
                            CK_ULONG_PTR pulEncryptedPartLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulEncryptedPartLen == NULL_PTR) {
    (void)refuse_null_arg(hSession, HSK_SLOT_SIGN);
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  if (ulPartLen > 0 && pPart == NULL_PTR) {
    (void)refuse_null_arg(hSession, HSK_SLOT_SIGN);
    return refuse_null_arg(hSession, HSK_SLOT_ENCRYPT);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_dual_sign_encrypt(
      inst, (uint64_t)hSession, (uint8_t *)pPart, (uint64_t)ulPartLen,
      (uint8_t *)pEncryptedPart, (uint64_t *)pulEncryptedPartLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DecryptVerifyUpdate(CK_SESSION_HANDLE hSession,
                              CK_BYTE_PTR pEncryptedPart,
                              CK_ULONG ulEncryptedPartLen, CK_BYTE_PTR pPart,
                              CK_ULONG_PTR pulPartLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pulPartLen == NULL_PTR) {
    (void)refuse_null_arg(hSession, HSK_SLOT_VERIFY);
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  if (ulEncryptedPartLen > 0 && pEncryptedPart == NULL_PTR) {
    (void)refuse_null_arg(hSession, HSK_SLOT_VERIFY);
    return refuse_null_arg(hSession, HSK_SLOT_DECRYPT);
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_dual_decrypt_verify(
      inst, (uint64_t)hSession, (uint8_t *)pEncryptedPart,
      (uint64_t)ulEncryptedPartLen, (uint8_t *)pPart, (uint64_t *)pulPartLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_GenerateRandom(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pRandomData,
                         CK_ULONG ulRandomLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pRandomData == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_generate_random(inst, (uint64_t)hSession,
                                          (uint8_t *)pRandomData,
                                          (uint64_t)ulRandomLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SeedRandom(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSeed,
                     CK_ULONG ulSeedLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  /* No C-level NULL check here (unlike std_GenerateRandom): NULL
   * with length 0 is a vacuous OK, and the bad-session-first
   * precedence lives in Haskell, which owns the buffer checks. */
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_seed_random(inst, (uint64_t)hSession,
                                      (uint8_t *)pSeed,
                                      (uint64_t)ulSeedLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_WrapKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                  CK_OBJECT_HANDLE hWrappingKey, CK_OBJECT_HANDLE hKey,
                  CK_BYTE_PTR pWrappedKey, CK_ULONG_PTR pulWrappedKeyLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR || pulWrappedKeyLen == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_wrap_key(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hWrappingKey, (uint64_t)hKey, (uint8_t *)pWrappedKey,
      (uint64_t *)pulWrappedKeyLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_UnwrapKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                    CK_OBJECT_HANDLE hUnwrappingKey, CK_BYTE_PTR pWrappedKey,
                    CK_ULONG ulWrappedKeyLen, CK_ATTRIBUTE_PTR pTemplate,
                    CK_ULONG ulAttributeCount, CK_OBJECT_HANDLE_PTR phKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR || phKey == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulWrappedKeyLen > 0 && pWrappedKey == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulAttributeCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pTemplate, (unsigned long)ulAttributeCount,
                                &frame, &frameLen) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    free(frame);
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    free(frame);
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_unwrap_key(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hUnwrappingKey, (uint8_t *)pWrappedKey,
      (uint64_t)ulWrappedKeyLen, frame, frameLen, (uint64_t *)phKey);
  (void)haskoki_state_unlock();
  free(frame);
  return rv;
}

CK_RV std_WrapKeyAuthenticated(CK_SESSION_HANDLE hSession,
                               CK_MECHANISM_PTR pMechanism,
                               CK_OBJECT_HANDLE hWrappingKey,
                               CK_OBJECT_HANDLE hKey,
                               CK_BYTE_PTR pAssociatedData,
                               CK_ULONG ulAssociatedDataLen,
                               CK_BYTE_PTR pWrappedKey,
                               CK_ULONG_PTR pulWrappedKeyLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR || pulWrappedKeyLen == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulAssociatedDataLen > 0 && pAssociatedData == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_wrap_key_authenticated(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hWrappingKey, (uint64_t)hKey, (uint8_t *)pAssociatedData,
      (uint64_t)ulAssociatedDataLen, (uint8_t *)pWrappedKey,
      (uint64_t *)pulWrappedKeyLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_UnwrapKeyAuthenticated(
    CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
    CK_OBJECT_HANDLE hUnwrappingKey, CK_BYTE_PTR pWrappedKey,
    CK_ULONG ulWrappedKeyLen, CK_ATTRIBUTE_PTR pTemplate,
    CK_ULONG ulAttributeCount, CK_BYTE_PTR pAssociatedData,
    CK_ULONG ulAssociatedDataLen, CK_OBJECT_HANDLE_PTR phKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR || phKey == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulWrappedKeyLen > 0 && pWrappedKey == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulAttributeCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulAssociatedDataLen > 0 && pAssociatedData == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pTemplate, (unsigned long)ulAttributeCount,
                                &frame, &frameLen) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    free(frame);
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    free(frame);
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_unwrap_key_authenticated(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hUnwrappingKey, (uint8_t *)pWrappedKey,
      (uint64_t)ulWrappedKeyLen, frame, frameLen, (uint8_t *)pAssociatedData,
      (uint64_t)ulAssociatedDataLen, (uint64_t *)phKey);
  (void)haskoki_state_unlock();
  free(frame);
  return rv;
}

CK_RV std_EncapsulateKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                         CK_OBJECT_HANDLE hPublicKey, CK_ATTRIBUTE_PTR pTemplate,
                         CK_ULONG ulAttributeCount, CK_BYTE_PTR pCiphertext,
                         CK_ULONG_PTR pulCiphertextLen, CK_OBJECT_HANDLE_PTR phKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV lr = 0;
  CK_RV rv = 0;
  /* NULL pCiphertext is the length query (legal); the length
   * out-word and the key handle out-pointer are mandatory. */
  if (pMechanism == NULL_PTR || pulCiphertextLen == NULL_PTR ||
      phKey == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulAttributeCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pTemplate, (unsigned long)ulAttributeCount,
                                &frame, &frameLen) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    free(frame);
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    free(frame);
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_encapsulate_key(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hPublicKey, frame, frameLen, (uint8_t *)pCiphertext,
      (uint64_t *)pulCiphertextLen, (uint64_t *)phKey);
  (void)haskoki_state_unlock();
  free(frame);
  return rv;
}

CK_RV std_DecapsulateKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                         CK_OBJECT_HANDLE hPrivateKey, CK_ATTRIBUTE_PTR pTemplate,
                         CK_ULONG ulAttributeCount, CK_BYTE_PTR pCiphertext,
                         CK_ULONG ulCiphertextLen, CK_OBJECT_HANDLE_PTR phKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR || phKey == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pMechanism->ulParameterLen > 0 && pMechanism->pParameter == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulCiphertextLen > 0 && pCiphertext == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (ulAttributeCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pTemplate, (unsigned long)ulAttributeCount,
                                &frame, &frameLen) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    free(frame);
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    free(frame);
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_decapsulate_key(
      inst, (uint64_t)hSession, (uint64_t)pMechanism->mechanism,
      (uint8_t *)pMechanism->pParameter, (uint64_t)pMechanism->ulParameterLen,
      (uint64_t)hPrivateKey, (uint8_t *)pCiphertext,
      (uint64_t)ulCiphertextLen, frame, frameLen, (uint64_t *)phKey);
  (void)haskoki_state_unlock();
  free(frame);
  return rv;
}

/* HKDF parameter classes: the engine serves extract, expand and
 * both with a SHA-2 hash and NULL/DATA
 * salt. Malformed calls (bad pointers, unknown salt type, no
 * stage selected) are ARGUMENTS_BAD; well-formed but unserved
 * profiles (other PRFs, salt-as-key) are
 * MECHANISM_PARAM_INVALID. Nothing is silently reinterpreted. */
typedef enum hkdf_class {
  HKDF_SERVE = 0,
  HKDF_MALFORMED = 1,
  HKDF_UNSERVED = 2
} hkdf_class_t;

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
  return prf == CKM_SHA_1_HMAC || prf == CKM_SHA224_HMAC ||
         prf == CKM_SHA256_HMAC || prf == CKM_SHA384_HMAC ||
         prf == CKM_SHA512_HMAC || prf == CKM_SHA512_224_HMAC ||
         prf == CKM_SHA512_256_HMAC;
}

static hkdf_class_t hkdf_params_class(CK_MECHANISM_TYPE mech,
                                      const CK_HKDF_PARAMS *hp) {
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
  case 0x54: /* CKM_IKE2_PRF_MULTI_KEY_DERIVE (experimental, opt-in gated in Haskell) */
  case 0x55: /* CKM_IKE2_PRF_RESUME_DERIVE (experimental, opt-in gated in Haskell) */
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
  return mech == CKM_TLS_KEY_AND_MAC_DERIVE ||
         mech == CKM_TLS12_KEY_AND_MAC_DERIVE ||
         mech == CKM_TLS12_KEY_SAFE_DERIVE ||
         mech == CKM_SSL3_KEY_AND_MAC_DERIVE;
}

/* Opaque derive arm: pack the template frame and forward the
 * mechanism id plus the raw parameter image; struct decoding and
 * all checks after the frame pack run in Haskell (ECDH base
 * resolution and the EC key-type check run before parameter shape
 * is examined). */
static CK_RV std_derive_opaque(CK_SESSION_HANDLE hSession,
                               CK_MECHANISM_PTR pMechanism,
                               CK_OBJECT_HANDLE hBaseKey,
                               CK_ATTRIBUTE_PTR pTemplate,
                               CK_ULONG ulAttributeCount,
                               CK_OBJECT_HANDLE_PTR phKey) {
  void *inst = 0;
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (ulAttributeCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pTemplate, (unsigned long)ulAttributeCount,
                                &frame, &frameLen) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    free(frame);
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    free(frame);
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_derive_opaque(inst, (uint64_t)hSession,
                                        (uint64_t)pMechanism->mechanism,
                                        (uint8_t *)pMechanism->pParameter,
                                        (uint64_t)pMechanism->ulParameterLen,
                                        (uint64_t)hBaseKey, frame, frameLen,
                                        (uint64_t *)phKey);
  (void)haskoki_state_unlock();
  free(frame);
  return rv;
}

CK_RV std_DeriveKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                    CK_OBJECT_HANDLE hBaseKey, CK_ATTRIBUTE_PTR pTemplate,
                    CK_ULONG ulAttributeCount, CK_OBJECT_HANDLE_PTR phKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst = 0;
  /* Fast-path precedence peek (the resolve under the state lock
   * below is authoritative; this keeps NOT_INITIALIZED first). */
  if (!haskoki_live_interval()) {
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  const CK_HKDF_PARAMS *hp = NULL;
  uint8_t *frame = NULL;
  uint64_t frameLen = 0;
  CK_RV lr = 0;
  CK_RV rv = 0;
  if (pMechanism == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (phKey == NULL_PTR && !derive_null_phkey_ok(pMechanism->mechanism)) {
    return CKR_ARGUMENTS_BAD;
  }
  if (pMechanism->mechanism != CKM_HKDF_DERIVE &&
      pMechanism->mechanism != CKM_HKDF_DATA) {
    if (!derive_opaque_ok(pMechanism->mechanism)) {
      return CKR_MECHANISM_INVALID;
    }
    return std_derive_opaque(hSession, pMechanism, hBaseKey, pTemplate,
                             ulAttributeCount, phKey);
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
  if (ulAttributeCount > 0 && pTemplate == NULL_PTR) {
    return CKR_ARGUMENTS_BAD;
  }
  if (haskoki_std_pack_template(pTemplate, (unsigned long)ulAttributeCount,
                                &frame, &frameLen) != 0) {
    return CKR_ARGUMENTS_BAD;
  }
  lr = haskoki_state_lock();
  if (lr != CKR_OK) {
    free(frame);
    return lr;
  }
  inst = live_std();
  if (inst == 0) {
    free(frame);
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  {
    uint64_t hkdfMode = (hp->bExtract == CK_FALSE ? 0ULL : 1ULL) |
                        (hp->bExpand == CK_FALSE ? 0ULL : 2ULL);
    uint64_t hkdfPrf = hkdf_prf_code(hp->prfHashMechanism);
    int salted = hp->bExtract != CK_FALSE;
    int informed = hp->bExpand != CK_FALSE;
    rv = (CK_RV)haskoki_std_derive_hkdf(inst, (uint64_t)hSession,
                                        (uint64_t)pMechanism->mechanism,
                                        informed ? (uint8_t *)hp->pInfo : NULL,
                                        informed ? (uint64_t)hp->ulInfoLen : 0,
                                        salted ? (uint8_t *)hp->pSalt : NULL,
                                        salted ? (uint64_t)hp->ulSaltLen : 0,
                                        hkdfMode, hkdfPrf,
                                        (uint64_t)hBaseKey, frame, frameLen,
                                        (uint64_t *)phKey);
  }
  (void)haskoki_state_unlock();
  free(frame);
  return rv;
}

CK_RV std_MessageEncryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pMechanism == NULL) return terminate_operation(hSession, HSK_OP_MESSAGE_ENCRYPT);
  if (pMechanism->pParameter == NULL && pMechanism->ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_encrypt_init(inst, hSession, pMechanism->mechanism, (unsigned char *)pMechanism->pParameter, pMechanism->ulParameterLen, hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_EncryptMessage(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pAssociatedData, CK_ULONG ulAssociatedDataLen, CK_BYTE *pPlaintext, CK_ULONG ulPlaintextLen, CK_BYTE *pCiphertext, CK_ULONG *pulCiphertextLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pulCiphertextLen == NULL) return CKR_ARGUMENTS_BAD;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  if (pAssociatedData == NULL && ulAssociatedDataLen > 0) return CKR_ARGUMENTS_BAD;
  if (pPlaintext == NULL && ulPlaintextLen > 0) return CKR_ARGUMENTS_BAD;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_encrypt(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pAssociatedData, ulAssociatedDataLen, pPlaintext, ulPlaintextLen, pCiphertext, pulCiphertextLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_EncryptMessageBegin(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pAssociatedData, CK_ULONG ulAssociatedDataLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  if (pAssociatedData == NULL && ulAssociatedDataLen > 0) return CKR_ARGUMENTS_BAD;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_encrypt_begin(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pAssociatedData, ulAssociatedDataLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_EncryptMessageNext(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pPlaintextPart, CK_ULONG ulPlaintextPartLen, CK_BYTE *pCiphertextPart, CK_ULONG *pulCiphertextPartLen, CK_FLAGS flags) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_encrypt_final(inst, hSession);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_MessageDecryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pMechanism == NULL) return terminate_operation(hSession, HSK_OP_MESSAGE_DECRYPT);
  if (pMechanism->pParameter == NULL && pMechanism->ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_decrypt_init(inst, hSession, pMechanism->mechanism, (unsigned char *)pMechanism->pParameter, pMechanism->ulParameterLen, hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DecryptMessage(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pAssociatedData, CK_ULONG ulAssociatedDataLen, CK_BYTE *pCiphertext, CK_ULONG ulCiphertextLen, CK_BYTE *pPlaintext, CK_ULONG *pulPlaintextLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pulPlaintextLen == NULL) return CKR_ARGUMENTS_BAD;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  if (pAssociatedData == NULL && ulAssociatedDataLen > 0) return CKR_ARGUMENTS_BAD;
  if (pCiphertext == NULL && ulCiphertextLen > 0) return CKR_ARGUMENTS_BAD;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_decrypt(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pAssociatedData, ulAssociatedDataLen, pCiphertext, ulCiphertextLen, pPlaintext, pulPlaintextLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DecryptMessageBegin(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pAssociatedData, CK_ULONG ulAssociatedDataLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  if (pAssociatedData == NULL && ulAssociatedDataLen > 0) return CKR_ARGUMENTS_BAD;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_decrypt_begin(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pAssociatedData, ulAssociatedDataLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_DecryptMessageNext(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pCiphertextPart, CK_ULONG ulCiphertextPartLen, CK_BYTE *pPlaintextPart, CK_ULONG *pulPlaintextPartLen, CK_FLAGS flags) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_decrypt_final(inst, hSession);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_MessageSignInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pMechanism == NULL) return terminate_operation(hSession, HSK_OP_MESSAGE_SIGN);
  if (pMechanism->pParameter == NULL && pMechanism->ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_sign_init(inst, hSession, pMechanism->mechanism, (unsigned char *)pMechanism->pParameter, pMechanism->ulParameterLen, hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SignMessage(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pData, CK_ULONG ulDataLen, CK_BYTE *pSignature, CK_ULONG *pulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pulSignatureLen == NULL) return CKR_ARGUMENTS_BAD;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  if (pData == NULL && ulDataLen > 0) return CKR_ARGUMENTS_BAD;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_sign(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pData, ulDataLen, pSignature, pulSignatureLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SignMessageBegin(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_sign_begin(inst, hSession, (unsigned char *)pParameter, ulParameterLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_SignMessageNext(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pDataPart, CK_ULONG ulDataPartLen, CK_BYTE *pSignature, CK_ULONG *pulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_sign_final(inst, hSession);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_MessageVerifyInit(CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism, CK_OBJECT_HANDLE hKey) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pMechanism == NULL) return terminate_operation(hSession, HSK_OP_MESSAGE_VERIFY);
  if (pMechanism->pParameter == NULL && pMechanism->ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_verify_init(inst, hSession, pMechanism->mechanism, (unsigned char *)pMechanism->pParameter, pMechanism->ulParameterLen, hKey);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifyMessage(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pData, CK_ULONG ulDataLen, CK_BYTE *pSignature, CK_ULONG ulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  if (pData == NULL && ulDataLen > 0) return CKR_ARGUMENTS_BAD;
  if (pSignature == NULL && ulSignatureLen > 0) return CKR_ARGUMENTS_BAD;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_verify(inst, hSession, (unsigned char *)pParameter, ulParameterLen, pData, ulDataLen, pSignature, ulSignatureLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifyMessageBegin(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (pParameter == NULL && ulParameterLen > 0) return CKR_ARGUMENTS_BAD;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_verify_begin(inst, hSession, (unsigned char *)pParameter, ulParameterLen);
  (void)haskoki_state_unlock();
  return rv;
}

CK_RV std_VerifyMessageNext(CK_SESSION_HANDLE hSession, void *pParameter, CK_ULONG ulParameterLen, CK_BYTE *pDataPart, CK_ULONG ulDataPartLen, CK_BYTE *pSignature, CK_ULONG ulSignatureLen) {
  if (haskoki_in_notify()) return CKR_FUNCTION_FAILED;
  void *inst;
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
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
  CK_RV lr, rv;
  if (!haskoki_live_interval()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  lr = haskoki_state_lock();
  if (lr != CKR_OK) return lr;
  inst = live_std();
  if (inst == NULL) {
    (void)haskoki_state_unlock();
    return CKR_CRYPTOKI_NOT_INITIALIZED;
  }
  rv = (CK_RV)haskoki_std_message_verify_final(inst, hSession);
  (void)haskoki_state_unlock();
  return rv;
}

int haskoki_std_pack_template(const void *tmpl, unsigned long count,
                              uint8_t **out, uint64_t *out_len) {
  const CK_ATTRIBUTE_PTR attrs = (const CK_ATTRIBUTE_PTR)tmpl;
  uint64_t total = 8;
  uint8_t *buf = NULL;
  uint8_t *p = NULL;
  unsigned long i = 0;
  if (out == NULL || out_len == NULL) {
    return -1;
  }
  *out = NULL;
  *out_len = 0;
  if (count > HASKOKI_STD_TEMPLATE_MAX_ATTRS) {
    return -1;
  }
  if (count > 0 && tmpl == NULL) {
    return -1;
  }
  for (i = 0; i < count; i++) {
    uint64_t vlen = 0;
    if (attrs[i].pValue == NULL_PTR && attrs[i].ulValueLen != 0) {
      return -1;
    }
    if (attrs[i].ulValueLen > STD_VALUE_MAX) {
      return -1;
    }
    vlen = (uint64_t)attrs[i].ulValueLen;
    if (total > (uint64_t)STD_FRAME_MAX - 16U - vlen) {
      return -1;
    }
    total += 16U + vlen;
  }
  buf = (uint8_t *)malloc((size_t)total);
  if (buf == NULL) {
    return -1;
  }
  p = buf;
  put_u64le(p, (uint64_t)count);
  p += 8;
  for (i = 0; i < count; i++) {
    uint64_t vlen = (uint64_t)attrs[i].ulValueLen;
    put_u64le(p, (uint64_t)attrs[i].type);
    put_u64le(p + 8, vlen);
    if (vlen > 0) {
      memcpy(p + 16, attrs[i].pValue, (size_t)vlen);
    }
    p += 16 + vlen;
  }
  *out = buf;
  *out_len = total;
  return 0;
}
