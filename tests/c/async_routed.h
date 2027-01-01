/* tests/c/async_routed.h -- private fixture shared by the async legs.
 *
 * async_routed.c is one driver binary split by family (v0.10.0
 * followup): the driver keeps the prelude, the fixture, main and the
 * shared assert/submit helpers, while async_digest.c owns the digest
 * phases, async_sign.c the attached-sign phases plus the sign
 * helpers, and async_cancel.c the cancellation/restart/rejoin
 * phases. This header carries what the legs share: the output/result
 * types, the sentinel macros, the fixture state, the shared
 * helpers, and the phase entry points. Include AFTER "pkcs11.h"
 * (with the TU's CK_* defines).
 */
#ifndef HASKOKI_ASYNC_ROUTED_H
#define HASKOKI_ASYNC_ROUTED_H

#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <sys/types.h>

#define ID_SENTINEL 0xa5a5a5a5a5a5a5a5UL
#define INVALID_SESSION (~0UL)
#define UNKNOWN_ID (~0UL)
#define ARRAY_COUNT(a) (sizeof(a) / sizeof((a)[0]))

typedef struct {
  CK_BYTE prefix[16], bytes[64], tail[16];
  CK_ULONG length;
} Output;

/* Signature output: room for a 2048-bit RSA signature. */
typedef struct {
  CK_BYTE prefix[16], bytes[256], tail[16];
  CK_ULONG length;
} SigOutput;

typedef struct {
  CK_BYTE prefix[16];
  CK_ASYNC_DATA data;
  CK_BYTE tail[16];
} Result;

typedef struct Race Race;
typedef struct {
  Race *race;
  Result result;
  CK_RV code;
  int barrier_status;
} Completer;
struct Race {
  CK_SESSION_HANDLE session;
  pthread_barrier_t barrier;
  pthread_mutex_t mutex;
  pthread_cond_t ready;
  int start;
  Completer workers[2];
};

/* What the family legs inherit: the loaded table, the fixture state,
 * and the digest/sign oracles. (Defined in the driver.) */
extern CK_FUNCTION_LIST_3_2 *api;
extern CK_SLOT_ID home_slot;
extern unsigned failures, assertions;
extern int initialized;
extern void *module;
extern char fixture_dir[256];
extern const char *g_module_path;
extern int fixture_owns_dir;
extern pid_t fixture_child;
extern volatile sig_atomic_t interrupted;
extern const CK_BYTE sha256_abc[32];
extern CK_UTF8CHAR digest_name[9];
extern CK_UTF8CHAR digest_update_name[15];
extern CK_UTF8CHAR sign_name[7];
extern CK_UTF8CHAR wrong_name[8];
extern const CK_BYTE hmac_abc[32];

/* Race-thread counters (the digest race phase owns the threads). */
typedef struct {
  int index;
  int iters;
  int submits;
  int lost;
  int wrong;
  int unflipped;
} race_arg_t;

/* Shared assert/submit helpers (defined in the driver). */
void check(const char *entry, const char *leg, int good);
const char *rv_name(CK_RV code);
int expect_rv(const char *entry, const char *leg, CK_RV got, CK_RV want);
int all_a5(const void *memory, size_t size);
void same_output(const char *entry, const char *leg, const Output *got,
                 const Output *before);
void same_result(const char *leg, const Result *got, const Result *before);
void clean_output(const char *entry, const char *leg, const Output *output,
                  CK_ULONG length);
void digest_bytes(const char *entry, const char *leg, const Output *output);
void delivered(const char *leg, const Result *result, const Output *output,
               CK_ULONG original_capacity);
int digest_init(CK_SESSION_HANDLE session, const char *leg);
int submit(CK_SESSION_HANDLE session, Output *output, CK_ULONG capacity,
           const char *leg);
void refuse_complete(CK_SESSION_HANDLE session, CK_UTF8CHAR *name, CK_RV want,
                     Output *output, const char *leg);
void refuse_id(CK_SESSION_HANDLE session, CK_UTF8CHAR *name, CK_RV want,
               Output *output, const char *leg);
void refuse_join(CK_SESSION_HANDLE session, CK_UTF8CHAR *name, CK_ULONG id,
                 CK_BYTE *buffer, CK_ULONG capacity, CK_RV want, Output *output,
                 const char *leg);
void complete_pair(CK_SESSION_HANDLE session, Output *output, Result *result,
                   const char *leg);
void complete_sequence(CK_SESSION_HANDLE session, Output *output, Result *result,
                       unsigned pendings, const char *leg);
CK_ULONG detach(CK_SESSION_HANDLE session, Output *output, CK_ULONG initial_id,
                const char *leg);
void join_ok(CK_SESSION_HANDLE session, CK_ULONG id, Output *output,
             CK_ULONG capacity, const char *leg);
void reset_output(Output *output, CK_ULONG capacity);
void reset_result(Result *result, CK_BYTE *incoming);

/* Fixture mechanics (defined in the driver). */
void fixture_configure(int sqlite);
CK_C_GetInterface fixture_load(const char *path);
void fixture_initialize(const char *leg);
CK_SESSION_HANDLE fixture_session(int async);
void fixture_close(CK_SESSION_HANDLE session);
void fixture_finalize(const char *leg);
void fixture_cleanup(void);
CK_BYTE *fixture_pages(size_t *page_size);
void fixture_unmap(CK_BYTE *pages, size_t page_size);
void fixture_race(Race *race);
void fixture_fail(const char *what);
void fixture_borrow_directory(const char *path);
void fixture_write_id(CK_ULONG id);
CK_ULONG fixture_read_id(void);
int fixture_run_child(const char *path, const char *mode);
void fixture_supervisor(void);
CK_SLOT_ID fixture_other_slot(void);
CK_SESSION_HANDLE fixture_slot_session(CK_SLOT_ID slot, int async);

/* Live-config writer (defined in async_cancel.c; every unit tunes). */
void live_set(const char *text);

/* Sign helpers shared with the digest matrices (defined in async_sign.c). */
CK_OBJECT_HANDLE sign_import_hmac(CK_SESSION_HANDLE session, CK_BBOOL marked,
                                 const char *leg);
int sign_init(CK_SESSION_HANDLE session, CK_MECHANISM_TYPE mech,
              CK_OBJECT_HANDLE key, const char *leg);
int sign_submit(CK_SESSION_HANDLE session, CK_MECHANISM_TYPE mech,
                CK_OBJECT_HANDLE key, SigOutput *output, CK_ULONG capacity,
                const char *leg);
void sign_complete_pair(CK_SESSION_HANDLE session, SigOutput *output,
                        Result *result, CK_ULONG tag, const char *leg);
void refuse_sign_complete(CK_SESSION_HANDLE session, CK_UTF8CHAR *name,
                          CK_RV want, SigOutput *output, const char *leg);

/* Completer worker (defined in async_digest.c; the driver's
 * fixture_race spawns it). */
void *completer_thread(void *argument);

/* Digest phases (defined in async_digest.c). */
void guards_and_names(void);
void attached_fields(void);
void synchronous_controls(void);
void occupied_and_classic_refusals(void);
void memory_no_store(void);
void cancellations(void);
void session_churn(void);
void job_table_full(void);
void concurrent_completers(void);
void selector_pages(void);
void race_submit_phase(void);
void pending_polls_matrix(void);
void sqlite_join_matrix(void);
void sqlite_join_effect_matrix(void);
void sqlite_join_flip_matrix(void);
void actual_output_capacity(void);
void digest_logout_retires(void);

/* Attached-sign phases (defined in async_sign.c). */
void sign_hmac_attached(void);
void sign_sizing_and_sync_controls(void);
void sign_rsa_attached(void);
void sign_cancel_close_removal(void);
void sign_login_and_key_loss(void);
void sign_always_auth(void);
void sign_cross_family_active(void);
void sign_sqlite_unsaveable(void);

/* Cancellation/restart/rejoin phases (defined in async_cancel.c). */
void hold_join(void);
void cross_process_cancel_keeps_join(void);
void protected_cancel_retries_refusal(void);
void protected_cancel_joined(void);
void protected_close_relinquishes(void);
void protected_cancel_session_only(void);
void protected_cancel_stale_terminal(void);
void failed_write_cancel_retries_write(void);
void joined_cancellation(void);
void detached_cancellation(void);
void protected_rejoin(void);

#endif /* HASKOKI_ASYNC_ROUTED_H */
