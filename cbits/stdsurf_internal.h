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
extern uint64_t haskoki_std_derive_key(void *instance, uint64_t h_session,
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
