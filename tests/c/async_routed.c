/* Independent PKCS #11 3.2 async table consumer: attached execution,
 * per-entry behavior, allocation revocation, and executed SQLite recovery.
 * Attached one-shot C_Sign (HMAC-SHA-256 and RSA PKCS v1.5) runs the same
 * pending/complete dialogue with KAT, sync-control, and verify checks.
 * Only discovery is resolved by symbol name. No provider header, generated
 * layout, private trampoline, or numeric handle serves as an oracle.
 * Part of scripts/test-consumers.sh (named explicitly in its scenario list).
 *
 * V4b matrix legs (each a no-op unless selected; default behavior is
 * unchanged when neither selector is set):
 *   HASKOKI_ASYNC_REROUTE=1        run the sqlite lifecycle before
 *                                  the memory lifecycle (storage
 *                                  order reroute; same legs, only
 *                                  the order changes)
 *   HASKOKI_ASYNC_PARALLEL_SEED=N  N threads (1..16) attempt 25
 *                                  C_SeedRandom calls each on their
 *                                  own sessions; every attempt must
 *                                  succeed (parallel seed-attempt
 *                                  leg; the roundtrip consumer pins
 *                                  the single-call SeedRandom shape)
 */
#define _GNU_SOURCE
#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "async_routed.h"

_Static_assert(sizeof(CK_ULONG) == 8, "independent LP64 CK_ULONG");
_Static_assert(sizeof(void *) == 8, "independent LP64 pointer");
_Static_assert(sizeof(CK_ASYNC_DATA) == 40, "independent async result size");
_Static_assert(offsetof(CK_ASYNC_DATA, ulVersion) == 0, "version offset");
_Static_assert(offsetof(CK_ASYNC_DATA, pValue) == 8, "value offset");
_Static_assert(offsetof(CK_ASYNC_DATA, ulValue) == 16, "length offset");
_Static_assert(offsetof(CK_ASYNC_DATA, hObject) == 24, "object offset");
_Static_assert(offsetof(CK_ASYNC_DATA, hAdditionalObject) == 32,
               "additional object offset");

CK_FUNCTION_LIST_3_2 *api;CK_SLOT_ID home_slot;unsigned failures, assertions;int initialized;void *module;char fixture_dir[256];const char *g_module_path = NULL;int fixture_owns_dir;pid_t fixture_child = -1;volatile sig_atomic_t interrupted;const CK_BYTE sha256_abc[32] = {  0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
  0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
  0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
  0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};
CK_UTF8CHAR digest_name[] = "C_Digest";CK_UTF8CHAR digest_update_name[] = "C_DigestUpdate";CK_UTF8CHAR sign_name[] = "C_Sign";CK_UTF8CHAR wrong_name[] = "C_Wrong";/* HMAC-SHA-256(key = 20 x 0x0b, "abc"), via python hashlib. */
const CK_BYTE hmac_abc[32] = {  0x72, 0x1e, 0x28, 0x1e, 0x92, 0x41, 0x0e, 0x54,
  0x5a, 0x43, 0x1e, 0xac, 0x66, 0x26, 0x77, 0x21,
  0xb9, 0x17, 0xc6, 0xbe, 0xaf, 0x08, 0xa8, 0x6d,
  0x6e, 0x4b, 0xc6, 0x7b, 0x65, 0x7b, 0x92, 0xde
};

/* Assertion helpers: a dropped route, early publication, rebound allocation,
 * wrong selector/precedence, or extra completion must fail independently of
 * provider implementation details. */
void check(const char *entry, const char *leg, int good) {  ++assertions;
  printf("async:%s/%s/3.2 check=%s\n", entry, leg, good ? "ok" : "FAIL");
  if (!good) ++failures;
}

const char *rv_name(CK_RV code) {  switch (code) {
  case CKR_OK: return "CKR_OK";
  case CKR_HOST_MEMORY: return "CKR_HOST_MEMORY";
  case CKR_PENDING: return "CKR_PENDING";
  case CKR_CRYPTOKI_NOT_INITIALIZED: return "CKR_CRYPTOKI_NOT_INITIALIZED";
  case CKR_ARGUMENTS_BAD: return "CKR_ARGUMENTS_BAD";
  case CKR_SESSION_HANDLE_INVALID: return "CKR_SESSION_HANDLE_INVALID";
  case CKR_OPERATION_NOT_INITIALIZED: return "CKR_OPERATION_NOT_INITIALIZED";
  case CKR_OPERATION_ACTIVE: return "CKR_OPERATION_ACTIVE";
  case CKR_BUFFER_TOO_SMALL: return "CKR_BUFFER_TOO_SMALL";
  case CKR_GENERAL_ERROR: return "CKR_GENERAL_ERROR";
  case CKR_STATE_UNSAVEABLE: return "CKR_STATE_UNSAVEABLE";
  case CKR_SAVED_STATE_INVALID: return "CKR_SAVED_STATE_INVALID";
  case CKR_SESSION_ASYNC_NOT_SUPPORTED: return "CKR_SESSION_ASYNC_NOT_SUPPORTED";
  case CKR_FUNCTION_CANCELED: return "CKR_FUNCTION_CANCELED";
  case CKR_OPERATION_CANCEL_FAILED: return "CKR_OPERATION_CANCEL_FAILED";
  case CKR_TOKEN_WRITE_PROTECTED: return "CKR_TOKEN_WRITE_PROTECTED";
  case CKR_FUNCTION_NOT_SUPPORTED: return "CKR_FUNCTION_NOT_SUPPORTED";
  case CKR_FUNCTION_FAILED: return "CKR_FUNCTION_FAILED";
  case CKR_USER_NOT_LOGGED_IN: return "CKR_USER_NOT_LOGGED_IN";
  default: return "CKR_UNEXPECTED";
  }
}

int expect_rv(const char *entry, const char *leg, CK_RV got, CK_RV want) {  ++assertions;
  printf("async:%s/%s/3.2 rv=%s(0x%lx) expected=%s(0x%lx)\n",
         entry, leg, rv_name(got), got, rv_name(want), want);
  /* No table leg has CKR_FUNCTION_NOT_SUPPORTED in its success set. */
  if (got != want || got == CKR_FUNCTION_NOT_SUPPORTED) {
    ++failures;
    return 0;
  }
  return 1;
}

int all_a5(const void *memory, size_t size) {  const CK_BYTE *bytes = memory;
  for (size_t i = 0; i < size; ++i)
    if (bytes[i] != 0xa5) return 0;
  return 1;
}

void same_output(const char *entry, const char *leg,                        const Output *got, const Output *before) {
  check(entry, leg, memcmp(got, before, sizeof(*got)) == 0);
}

void same_result(const char *leg, const Result *got,                        const Result *before) {
  /* Includes every one of the 40 public bytes and both adjacent canaries. */
  check("C_AsyncComplete", leg, memcmp(got, before, sizeof(*got)) == 0);
}

void clean_output(const char *entry, const char *leg,                         const Output *output, CK_ULONG length) {
  printf("async:%s/%s/3.2 length=%lu expected=%lu\n",
         entry, leg, output->length, length);
  check(entry, leg, output->length == length &&
        all_a5(output->prefix, sizeof(output->prefix)) &&
        all_a5(output->bytes, sizeof(output->bytes)) &&
        all_a5(output->tail, sizeof(output->tail)));
}

void digest_bytes(const char *entry, const char *leg,                         const Output *output) {
  printf("async:%s/%s/3.2 length=32 hex=", entry, leg);
  for (size_t i = 0; i < sizeof(sha256_abc); ++i)
    printf("%02x", output->bytes[i]);
  putchar('\n');
  check(entry, leg, memcmp(output->bytes, sha256_abc, sizeof(sha256_abc)) == 0 &&
        all_a5(output->prefix, sizeof(output->prefix)) &&
        all_a5(output->bytes + 32, sizeof(output->bytes) - 32) &&
        all_a5(output->tail, sizeof(output->tail)));
}

void delivered(const char *leg, const Result *result,                      const Output *output, CK_ULONG original_capacity) {
  printf("async:C_AsyncComplete/%s/3.2 length=%lu expected=32\n",
         leg, result->data.ulValue);
  check("C_AsyncComplete", leg,
        result->data.ulVersion == 0 && result->data.pValue == output->bytes &&
        result->data.ulValue == 32 && result->data.hObject == 0 &&
        result->data.hAdditionalObject == 0 &&
        all_a5(result->prefix, sizeof(result->prefix)) &&
        all_a5(result->tail, sizeof(result->tail)));
  check("C_Digest", "original-length-not-retained",
        output->length == original_capacity);
  digest_bytes("C_AsyncComplete", leg, output);
}

int digest_init(CK_SESSION_HANDLE session, const char *leg) {  CK_MECHANISM mechanism = {CKM_SHA256, NULL, 0};
  return expect_rv("C_DigestInit", leg,
                   api->C_DigestInit(session, &mechanism), CKR_OK);
}

int submit(CK_SESSION_HANDLE session, Output *output,                  CK_ULONG capacity, const char *leg) {
  CK_BYTE input[] = {'a', 'b', 'c'};
  reset_output(output, capacity);
  Output before = *output;
  if (!digest_init(session, leg)) return 0;
  int good = expect_rv("C_Digest", leg,
      api->C_Digest(session, input, sizeof(input), output->bytes,
                    &output->length), CKR_PENDING);
  same_output("C_Digest", "pending-output-and-length", output, &before);
  /* Subsequent completion must use the submitted bytes, not this address.
   * Volatile stores prevent optimization of the ownership test away. */
  volatile CK_BYTE *overwrite = input;
  for (size_t i = 0; i < sizeof(input); ++i) overwrite[i] = 0xa5;
  check("C_Digest", "input-overwritten-after-submission",
        input[0] == 0xa5 && input[1] == 0xa5 && input[2] == 0xa5);
  return good;
}

void refuse_complete(CK_SESSION_HANDLE session, CK_UTF8CHAR *name,                            CK_RV want, Output *output, const char *leg) {
  Result result;
  reset_result(&result, output->bytes);
  Result before = result;
  Output saved = *output;
  expect_rv("C_AsyncComplete", leg,
            api->C_AsyncComplete(session, name, &result.data), want);
  same_result(leg, &result, &before);
  same_output("C_AsyncComplete", leg, output, &saved);
}

void refuse_id(CK_SESSION_HANDLE session, CK_UTF8CHAR *name,                      CK_RV want, Output *output, const char *leg) {
  CK_ULONG id = ID_SENTINEL;
  Output saved = *output;
  expect_rv("C_AsyncGetID", leg, api->C_AsyncGetID(session, name, &id), want);
  check("C_AsyncGetID", leg, id == ID_SENTINEL);
  same_output("C_AsyncGetID", leg, output, &saved);
}

void refuse_join(CK_SESSION_HANDLE session, CK_UTF8CHAR *name,                        CK_ULONG id, CK_BYTE *buffer, CK_ULONG capacity,
                        CK_RV want, Output *output, const char *leg) {
  Output saved = *output;
  expect_rv("C_AsyncJoin", leg,
            api->C_AsyncJoin(session, name, id, buffer, capacity), want);
  same_output("C_AsyncJoin", leg, output, &saved);
}

void complete_pair(CK_SESSION_HANDLE session, Output *output,                          Result *result, const char *leg) {
  char pending[128];
  snprintf(pending, sizeof(pending), "%s-pending", leg);
  Result before = *result;
  Output saved = *output;
  CK_ULONG capacity = output->length;
  expect_rv("C_AsyncComplete", pending,
            api->C_AsyncComplete(session, digest_name, &result->data),
            CKR_PENDING);
  same_result(pending, result, &before);
  same_output("C_AsyncComplete", pending, output, &saved);
  expect_rv("C_AsyncComplete", leg,
            api->C_AsyncComplete(session, digest_name, &result->data), CKR_OK);
  delivered(leg, result, output, capacity);
}

void complete_sequence(CK_SESSION_HANDLE session, Output *output,                              Result *result, unsigned pendings,
                              const char *leg) {
  for (unsigned i = 0; i < pendings; ++i) {
    char step[192];
    snprintf(step, sizeof(step), "%s-pending-%u", leg, i);
    Result before = *result;
    Output saved = *output;
    expect_rv("C_AsyncComplete", step,
              api->C_AsyncComplete(session, digest_name, &result->data),
              CKR_PENDING);
    same_result(step, result, &before);
    same_output("C_AsyncComplete", step, output, &saved);
  }
  expect_rv("C_AsyncComplete", leg,
            api->C_AsyncComplete(session, digest_name, &result->data), CKR_OK);
  delivered(leg, result, output, 32);
}

CK_ULONG detach(CK_SESSION_HANDLE session, Output *output,                       CK_ULONG initial_id, const char *leg) {
  CK_ULONG id = initial_id;
  Output before = *output;
  expect_rv("C_AsyncGetID", leg,
            api->C_AsyncGetID(session, digest_name, &id), CKR_OK);
  check("C_AsyncGetID", "scalar-id-published", id != 0 && id != initial_id);
  same_output("C_AsyncGetID", leg, output, &before);
  refuse_complete(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                  output, "after-detach");
  refuse_id(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
            output, "repeat-after-detach");
  return id;
}

void join_ok(CK_SESSION_HANDLE session, CK_ULONG id, Output *output,                    CK_ULONG capacity, const char *leg) {
  Output before = *output;
  expect_rv("C_AsyncJoin", leg,
            api->C_AsyncJoin(session, digest_name, id, output->bytes, capacity),
            CKR_OK);
  same_output("C_AsyncJoin", leg, output, &before);
}

static int discovery(CK_C_GetInterface get_interface) {
  CK_VERSION requested = {3, 2}, actual = {0, 0};
  CK_INTERFACE_PTR interface = NULL;
  if (!expect_rv("C_GetInterface", "discover-before-init",
                 get_interface(NULL, &requested, &interface, 0), CKR_OK))
    return 0;
  check("C_GetInterface", "table-present",
        interface != NULL && interface->pFunctionList != NULL);
  if (interface == NULL || interface->pFunctionList == NULL) return 0;
  /* Read only the common version prefix before trusting the table's extent. */
  memcpy(&actual, interface->pFunctionList, sizeof(actual));
  check("C_GetInterface", "version", actual.major == 3 && actual.minor == 2);
  if (actual.major != 3 || actual.minor != 2) return 0;
  api = interface->pFunctionList;
  check("C_AsyncComplete", "slot-present", api->C_AsyncComplete != NULL);
  check("C_AsyncGetID", "slot-present", api->C_AsyncGetID != NULL);
  check("C_AsyncJoin", "slot-present", api->C_AsyncJoin != NULL);
  check("fixture", "standard-members-present",
        api->C_Initialize && api->C_Finalize && api->C_GetSlotList &&
        api->C_GetTokenInfo && api->C_OpenSession && api->C_CloseSession &&
        api->C_GetSessionInfo && api->C_DigestInit && api->C_Digest &&
        api->C_DigestUpdate && api->C_DigestFinal && api->C_Sign &&
        api->C_SessionCancel);
  return failures == 0;
}

static void lifecycle(const char *phase) {
  static const char *const shapes[] = {
    "null-name", "null-output", "both-null", "well-shaped"
  };
  for (size_t i = 0; i < ARRAY_COUNT(shapes); ++i) {
    Output output;
    Result result;
    CK_ULONG id = ID_SENTINEL;
    char leg[128];
    reset_output(&output, 32);
    reset_result(&result, output.bytes);
    Output saved = output;
    Result before = result;
    snprintf(leg, sizeof(leg), "%s-%s", phase, shapes[i]);
    CK_UTF8CHAR *name = (i == 0 || i == 2) ? NULL : digest_name;
    expect_rv("C_AsyncComplete", leg,
        api->C_AsyncComplete(INVALID_SESSION, name,
                            (i == 1 || i == 2) ? NULL : &result.data),
        CKR_CRYPTOKI_NOT_INITIALIZED);
    same_result(leg, &result, &before);
    same_output("C_AsyncComplete", leg, &output, &saved);
    expect_rv("C_AsyncGetID", leg,
        api->C_AsyncGetID(INVALID_SESSION, name,
                         (i == 1 || i == 2) ? NULL : &id),
        CKR_CRYPTOKI_NOT_INITIALIZED);
    check("C_AsyncGetID", leg, id == ID_SENTINEL);
    same_output("C_AsyncGetID", leg, &output, &saved);
  }
  /* Include both accepted zero shapes as well as every structural null
   * combination; liveness must win before session, name, id, or capacity. */
  for (unsigned i = 0; i < 7; ++i) {
    static const char *const join_shapes[] = {
      "null-name", "null-nonzero", "both-null-nonzero",
      "null-zero", "present-zero", "both-null-zero", "well-shaped"
    };
    Output output;
    char leg[128];
    reset_output(&output, 32);
    snprintf(leg, sizeof(leg), "%s-%s", phase, join_shapes[i]);
    refuse_join(INVALID_SESSION,
                (i == 0 || i == 2 || i == 5) ? NULL : digest_name,
                UNKNOWN_ID,
                (i == 1 || i == 2 || i == 3 || i == 5) ? NULL : output.bytes,
                (i == 3 || i == 4 || i == 5) ? 0 : 32,
                CKR_CRYPTOKI_NOT_INITIALIZED, &output, leg);
  }
}

CK_SLOT_ID fixture_other_slot(void) {  CK_ULONG count = 0;
  if (api->C_GetSlotList(CK_TRUE, NULL, &count) != CKR_OK || count < 2)
    fixture_fail("other-slot-count");
  CK_SLOT_ID *slots = calloc((size_t)count, sizeof(*slots));
  if (!slots) fixture_fail("other-slot-allocation");
  CK_ULONG capacity = count;
  CK_RV code = api->C_GetSlotList(CK_TRUE, slots, &count);
  CK_SLOT_ID other = home_slot;
  if (code == CKR_OK) {
    for (CK_ULONG i = 0; i < count; ++i)
      if (slots[i] != home_slot) other = slots[i];
  }
  free(slots);
  if (code != CKR_OK || count > capacity || other == home_slot)
    fixture_fail("other-slot");
  return other;
}

CK_SESSION_HANDLE fixture_slot_session(CK_SLOT_ID slot, int async) {  CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
  CK_FLAGS flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
  if (async) flags |= CKF_ASYNC_SESSION;
  if (!expect_rv("C_OpenSession", "other-slot",
                 api->C_OpenSession(slot, flags, NULL, NULL, &session), CKR_OK))
    fixture_fail("other-open-session");
  return session;
}

/* The live async_pending_polls setting (#122): exact pending sequences
 * for 0, 1 and 3 polls, budget snapshots, unconsumed refusals,
 * cancellation, per-slot independence and detach/join preservation. */
static void restart_write(void) {
  unsigned before = failures;
  fixture_initialize("restart-write");
  CK_SESSION_HANDLE source = fixture_session(1);
  CK_SESSION_HANDLE abandoned = fixture_session(1);
  Output old, pending;
  reset_output(&old, 64);
  reset_output(&pending, 32);
  /* The detached record keeps the original 64-byte allocation while
   * the restart reader joins with exactly the 32-byte output (#100). */
  if (submit(source, &old, 64, "restart-write-source")) {
    CK_ULONG id = detach(source, &old, ID_SENTINEL, "restart-write-detach");
    if (failures == before) fixture_write_id(id);
  }
  /* Leave this binding and both sessions open: Finalize must cancel the
   * non-detached job, while the detached idle record survives the process. */
  submit(abandoned, &pending, 32, "restart-write-finalize-cancellation");
  fixture_finalize("restart-write");
  clean_output("restart", "write-detached-not-delivered", &old, 64);
  clean_output("restart", "write-attached-canceled-without-delivery", &pending, 32);
  check("restart", "write", failures == before);
}

static void restart_read(int delivered_id) {
  unsigned before = failures;
  const char *leg = delivered_id ? "restart-delivered" : "restart-read";
  CK_ULONG id = fixture_read_id();
  fixture_initialize(leg);
  CK_SESSION_HANDLE target = fixture_session(1);
  Output fresh;
  Result result;
  reset_output(&fresh, 32);
  if (digest_init(target, leg)) {
    check("restart", "never-issued-id-distinct", id != UNKNOWN_ID);
    refuse_join(target, digest_name, UNKNOWN_ID, fresh.bytes, 32,
                CKR_SAVED_STATE_INVALID, &fresh, "restart-never-issued-id");
    /* The writer left a second job attached: it got no id. */
    refuse_join(target, digest_name, id + 1, fresh.bytes, 32,
                CKR_SAVED_STATE_INVALID, &fresh, "restart-attached-not-saved");
    if (delivered_id) {
      refuse_join(target, digest_name, id, fresh.bytes, 32,
                  CKR_ARGUMENTS_BAD, &fresh, "restart-delivered-id");
      refuse_complete(target, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                      &fresh, "restart-delivered-no-attachment");
    } else {
      join_ok(target, id, &fresh, 32, "restart-read-fresh-allocation");
      reset_result(&result, NULL);
      complete_pair(target, &fresh, &result, "restart-read-delivery");
    }
  }
  fixture_close(target);
  fixture_finalize(leg);
  check("restart", delivered_id ? "delivered-refused" : "delivery", failures == before);
}

typedef struct {
  int index;
  int iters;
  CK_RV worst;
} seed_arg_t;

static void *seed_thread(void *arg) {
  seed_arg_t *sa = (seed_arg_t *)arg;
  CK_SESSION_HANDLE sess = CK_INVALID_HANDLE;
  CK_RV rv = api->C_OpenSession(home_slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                NULL, NULL, &sess);
  sa->worst = rv;
  if (rv == CKR_OK && sess != CK_INVALID_HANDLE) {
    int k;
    for (k = 0; k < sa->iters; k++) {
      CK_BYTE seed[16];
      memset(seed, 0xA5 + sa->index + k, sizeof(seed));
      rv = api->C_SeedRandom(sess, seed, sizeof(seed));
      if (rv != CKR_OK) {
        sa->worst = rv;
        break;
      }
    }
    rv = api->C_CloseSession(sess);
    if (sa->worst == CKR_OK) sa->worst = rv;
  }
  return NULL;
}

static int parallel_seed_count(void) {
  const char *text = getenv("HASKOKI_ASYNC_PARALLEL_SEED");
  char *end = NULL;
  long n;
  if (text == NULL || *text == '\0') return 0;
  n = strtol(text, &end, 10);
  if (end == text || *end != '\0' || n < 1 || n > 16) return 0;
  return (int)n;
}

static void parallel_seed_phase(int nthreads) {
  pthread_t threads[16];
  seed_arg_t args[16];
  int created = 0, i;
  for (i = 0; i < nthreads; i++) {
    args[i].index = i;
    args[i].iters = 25;
    args[i].worst = CKR_GENERAL_ERROR;
    if (pthread_create(&threads[i], NULL, seed_thread, &args[i]) != 0) {
      check("seed", "parallel-spawn", 0);
      break;
    }
    created++;
  }
  for (i = 0; i < created; i++) pthread_join(threads[i], NULL);
  for (i = 0; i < created; i++) {
    char leg[48];
    snprintf(leg, sizeof(leg), "parallel-seed-%d", args[i].index);
    expect_rv("C_SeedRandom", leg, args[i].worst, CKR_OK);
  }
  check("seed", "parallel", created == nthreads);
}

/* One route-parameterized runner for both legs: the memory and sqlite
 * routes share the fixture framing (configure/lifecycle/initialize,
 * then finalize/lifecycle) and differ only in their phase table. */
struct async_phase {
  void (*run)(void);
};

static void seed_phase(void) {
  int seeds = parallel_seed_count();
  if (seeds > 0) parallel_seed_phase(seeds);
}

static const struct async_phase memory_phases[] = {
  {seed_phase},
  {guards_and_names},
  {attached_fields},
  {synchronous_controls},
  {occupied_and_classic_refusals},
  {memory_no_store},
  {cancellations},
  {session_churn},
  {job_table_full},
  {concurrent_completers},
  {race_submit_phase},
  {selector_pages},
  {sign_hmac_attached},
  {sign_sizing_and_sync_controls},
  {sign_rsa_attached},
  {sign_cancel_close_removal},
  {sign_login_and_key_loss},
  {sign_always_auth},
  {sign_cross_family_active},
  {digest_logout_retires},
};

static const struct async_phase sqlite_phases[] = {
  {sqlite_join_matrix},
  {sqlite_join_effect_matrix},
  {sqlite_join_flip_matrix},
  {actual_output_capacity},
  {pending_polls_matrix},
  {sign_sqlite_unsaveable},
  {joined_cancellation},
  {detached_cancellation},
  {cross_process_cancel_keeps_join},
  {protected_cancel_retries_refusal},
  {protected_cancel_session_only},
  {protected_cancel_stale_terminal},
  {protected_cancel_joined},
  {protected_close_relinquishes},
  {failed_write_cancel_retries_write},
};

static void run_route(int sqlite, const char *tag,
                      const struct async_phase *phases, size_t count) {
  char before[64];
  char after[64];
  fixture_configure(sqlite);
  snprintf(before, sizeof(before), "%s-before-init", tag);
  lifecycle(before);
  fixture_initialize(tag);
  for (size_t i = 0; i < count; ++i) phases[i].run();
  fixture_finalize(tag);
  snprintf(after, sizeof(after), "%s-after-finalize", tag);
  lifecycle(after);
}

static void memory_leg(void) {
  run_route(0, "memory", memory_phases, ARRAY_COUNT(memory_phases));
}

static void sqlite_leg(void) {
  run_route(1, "sqlite", sqlite_phases, ARRAY_COUNT(sqlite_phases));
}

static int table_proofs(const char *path) {
  g_module_path = path;
  const char *reroute = getenv("HASKOKI_ASYNC_REROUTE");
  int sqlite_first = reroute != NULL && strcmp(reroute, "1") == 0;
  fixture_configure(0);
  if (!discovery(fixture_load(path))) return 1;
  if (sqlite_first) {
    printf("async:reroute/order/3.2 sqlite-first\n");
    sqlite_leg();
    memory_leg();
  } else {
    memory_leg();
    sqlite_leg();
  }
  protected_rejoin();
  fixture_cleanup();
  printf("async:summary/assertions/3.2 assertions=%u failures=%u\n", assertions, failures);
  return failures ? 1 : 0;
}

int main(int argc, char **argv) {
  if (argc != 2 && (argc != 4 ||
      (strcmp(argv[2], "restart-write") != 0 &&
       strcmp(argv[2], "restart-read") != 0 &&
       strcmp(argv[2], "restart-delivered") != 0 &&
       strcmp(argv[2], "hold-join") != 0))) {
    fprintf(stderr, "usage: async_routed <module> [restart-write|restart-read|restart-delivered|hold-join <directory>]\n");
    return 2;
  }
  if (setvbuf(stdout, NULL, _IOLBF, 0) != 0) return 2;
  if (atexit(fixture_cleanup) != 0) return 2;
  if (argc == 4) {
    fixture_borrow_directory(argv[3]);
    fixture_configure(1);
    if (!discovery(fixture_load(argv[1]))) return 1;
    if (strcmp(argv[2], "restart-write") == 0) restart_write();
    else if (strcmp(argv[2], "hold-join") == 0) hold_join();
    else restart_read(strcmp(argv[2], "restart-delivered") == 0);
    fixture_cleanup();
    printf("async:summary/%s/3.2 assertions=%u failures=%u\n", argv[2], assertions, failures);
    return failures ? 1 : 0;
  }

  /* The supervisor never loads the module, so fork never copies a live RTS,
   * session or worker. All files belong to this one mkdtemp directory. */
  fixture_supervisor();
  fixture_configure(0);
  fixture_configure(1);
  if (!fixture_run_child(argv[1], "table-proofs")) goto done;
  if (!fixture_run_child(argv[1], "restart-write")) goto done;
  if (!fixture_run_child(argv[1], "restart-read")) goto done;
  fixture_run_child(argv[1], "restart-delivered");
done:
  fixture_cleanup();
  printf("async:summary/coordinator/3.2 assertions=%u failures=%u\n", assertions, failures);
  if (interrupted) return 128 + interrupted;
  if (failures) return 1;
  puts("PASS: async_routed (attached, revocation, executed SQLite restart)");
  return 0;
}

/* Fixture helpers are added only after the recorded missing-helper build. */
void fixture_fail(const char *what) {  fprintf(stderr, "async:fixture/%s/3.2 setup-failure\n", what);
  exit(2);
}

void reset_output(Output *output, CK_ULONG capacity) {  memset(output, 0xa5, sizeof(*output));
  output->length = capacity;
}

void reset_result(Result *result, CK_BYTE *incoming) {  memset(result, 0xa5, sizeof(*result));
  /* Use a real pointer representation even when the other public fields are
   * sentinels. The provider must ignore all incoming fields. */
  result->data.pValue = incoming;
}

void fixture_configure(int sqlite) {  if (!fixture_dir[0]) {
    if (mkdir("/tmp/haskoki-async-routing", 0700) != 0 && errno != EEXIST)
      fixture_fail("scratch-directory");
    char pattern[] = "/tmp/haskoki-async-routing/consumer-XXXXXX";
    if (!mkdtemp(pattern)) fixture_fail("temporary-directory");
    snprintf(fixture_dir, sizeof(fixture_dir), "%s", pattern);
    fixture_owns_dir = 1;
  }
  char path[512];
  snprintf(path, sizeof(path), "%s/%s.toml",
           fixture_dir, sqlite ? "sqlite" : "memory");
  if (!fixture_owns_dir) {
    /* Executed children reuse their parent's configuration verbatim. */
    struct stat info;
    if (lstat(path, &info) != 0 || !S_ISREG(info.st_mode) ||
        info.st_uid != geteuid()) fixture_fail("borrowed-config");
    if (setenv("HASKOKI_CONFIG", path, 1) != 0) fixture_fail("config-environment");
    return;
  }
  FILE *file = fopen(path, "w");
  if (!file) fixture_fail("config-open");
  int written = fprintf(file,
      "schema_version = 1\n"
      "[tokens]\n"
      "labels = [\"haskoki-demo\", \"haskoki-standby\"]\n"
      "so_pins = [\"5678\", \"5678\"]\n"
      "user_pins = [\"1234\", \"1234\"]\n"
      "[storage]\n"
      "kind = \"%s\"\n", sqlite ? "sqlite" : "memory");
  int path_written = 0;
  if (sqlite) path_written = fprintf(file, "path = \"%s/jobs.db\"\n", fixture_dir);
  int control_written = fprintf(file,
      "[control]\n"
      "file = \"%s/live.toml\"\n", fixture_dir);
  int engine_written = fprintf(file,
      "[trace]\n"
      "enabled = false\n");
  int closed = fclose(file);
  if (written < 0 || path_written < 0 || control_written < 0 ||
      engine_written < 0 || closed != 0)
    fixture_fail("config-write");
  if (setenv("HASKOKI_CONFIG", path, 1) != 0) fixture_fail("config-environment");
}

void fixture_borrow_directory(const char *path) {  struct stat info;
  if (strlen(path) >= sizeof(fixture_dir) || lstat(path, &info) != 0 ||
      !S_ISDIR(info.st_mode) || info.st_uid != geteuid() ||
      (info.st_mode & 0777) != 0700) fixture_fail("borrowed-directory");
  snprintf(fixture_dir, sizeof(fixture_dir), "%s", path);
  fixture_owns_dir = 0;
}

void fixture_write_id(CK_ULONG id) {  char path[512];
  snprintf(path, sizeof(path), "%s/id", fixture_dir);
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) fixture_fail("handoff-create");
  FILE *file = fdopen(fd, "w");
  if (!file) {
    close(fd);
    fixture_fail("handoff-stream");
  }
  /* Only the decimal persistent scalar and a line terminator cross exec. */
  int written = fprintf(file, "%lu\n", id);
  int closed = fclose(file);
  if (written < 0 || closed != 0) fixture_fail("handoff-write");
}

CK_ULONG fixture_read_id(void) {  char path[512], text[32];
  snprintf(path, sizeof(path), "%s/id", fixture_dir);
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) fixture_fail("handoff-open");
  FILE *file = fdopen(fd, "r");
  if (!file) {
    close(fd);
    fixture_fail("handoff-stream");
  }
  size_t size = fread(text, 1, sizeof(text), file);
  int error = ferror(file);
  int closed = fclose(file);
  if (error || closed != 0 || size < 2 || size >= sizeof(text) ||
      text[size - 1] != '\n') fixture_fail("handoff-read");
  for (size_t i = 0; i < size - 1; ++i)
    if (text[i] < '0' || text[i] > '9') fixture_fail("handoff-non-decimal");
  text[size - 1] = '\0';
  errno = 0;
  char *end;
  CK_ULONG id = strtoul(text, &end, 10);
  if (errno || *end || id == 0) fixture_fail("handoff-invalid-id");
  return id;
}

static void fixture_interrupted(int signo) {
  interrupted = signo;
}

void fixture_supervisor(void) {  /* Faulting children must fail, without leaving a core file in the caller's
   * directory. No protection-fault handler is installed in any process. */
  const struct rlimit limit = {0, 0};
  if (setrlimit(RLIMIT_CORE, &limit) != 0) fixture_fail("disable-core-files");
  struct sigaction action = {0};
  action.sa_handler = fixture_interrupted;
  sigemptyset(&action.sa_mask);
  if (sigaction(SIGINT, &action, NULL) != 0 ||
      sigaction(SIGTERM, &action, NULL) != 0 ||
      sigaction(SIGHUP, &action, NULL) != 0) fixture_fail("supervisor-signals");
}

int fixture_run_child(const char *path, const char *mode) {  if (interrupted) {
    check("child", mode, 0);
    return 0;
  }
  if (fflush(NULL) != 0) fixture_fail("child-flush");
  fixture_child = fork();
  if (fixture_child < 0) fixture_fail("child-fork");
  if (fixture_child == 0) {
    fixture_child = -1;
    fixture_owns_dir = 0;
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) != 0 ||
        sigaction(SIGTERM, &action, NULL) != 0 ||
        sigaction(SIGHUP, &action, NULL) != 0) _Exit(2);
    if (strcmp(mode, "table-proofs") == 0) exit(table_proofs(path));
    execl("/proc/self/exe", "async_routed", path, mode, fixture_dir, (char *)NULL);
    fixture_fail("child-exec");
  }
  int status;
  for (;;) {
    if (interrupted && kill(fixture_child, SIGKILL) != 0 && errno != ESRCH)
      fixture_fail("child-interrupt");
    pid_t waited = waitpid(fixture_child, &status, WNOHANG);
    if (waited == fixture_child) break;
    if (waited < 0 && errno != EINTR) {
      if (errno == ECHILD) fixture_child = -1;
      fixture_fail("child-wait");
    }
    /* A bounded sleep closes the flag-before-wait signal race; it also lets
     * the supervisor cancel/reap just its own child on interruption. */
    const struct timespec pause = {0, 10000000};
    nanosleep(&pause, NULL);
  }
  fixture_child = -1;
  if (WIFEXITED(status))
    printf("async:child/%s/3.2 exit=%d\n", mode, WEXITSTATUS(status));
  else if (WIFSIGNALED(status))
    printf("async:child/%s/3.2 signal=%d\n", mode, WTERMSIG(status));
  int good = !interrupted && WIFEXITED(status) && WEXITSTATUS(status) == 0;
  check("child", mode, good);
  return good;
}

CK_C_GetInterface fixture_load(const char *path) {  module = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (!module) {
    fprintf(stderr, "async:fixture/load/3.2 %s\n", dlerror());
    fixture_fail("load");
  }
  /* The only dlsym lookup in this consumer is public discovery. */
  CK_C_GetInterface get_interface = (CK_C_GetInterface)dlsym(module, "C_GetInterface");
  if (!get_interface) fixture_fail("discovery-symbol");
  return get_interface;
}

void fixture_initialize(const char *leg) {  if (!expect_rv("C_Initialize", leg, api->C_Initialize(NULL), CKR_OK))
    fixture_fail("initialize");
  initialized = 1;
  CK_ULONG count = 0;
  if (!expect_rv("C_GetSlotList", "token-present-count",
                 api->C_GetSlotList(CK_TRUE, NULL, &count), CKR_OK) ||
      count == 0 || count > 64)
    fixture_fail("slot-count");
  CK_SLOT_ID *slots = calloc((size_t)count, sizeof(*slots));
  if (!slots) fixture_fail("slot-allocation");
  CK_ULONG capacity = count;
  CK_RV code = api->C_GetSlotList(CK_TRUE, slots, &count);
  if (!expect_rv("C_GetSlotList", "token-present",
                 code, CKR_OK) || count == 0 || count > capacity) {
    free(slots);
    fixture_fail("slot-list");
  }
  static const char label[] = "haskoki-demo";
  unsigned matches = 0;
  for (CK_ULONG i = 0; i < count; ++i) {
    CK_TOKEN_INFO info;
    if (!expect_rv("C_GetTokenInfo", "discovered-token",
                   api->C_GetTokenInfo(slots[i], &info), CKR_OK)) {
      free(slots);
      fixture_fail("token-info");
    }
    int matches_label = memcmp(info.label, label, sizeof(label) - 1) == 0;
    for (size_t j = sizeof(label) - 1; j < sizeof(info.label); ++j)
      matches_label &= info.label[j] == ' ';
    if (matches_label) {
      home_slot = slots[i];
      ++matches;
      check("C_GetTokenInfo", "attached-async-capability",
            (info.flags & CKF_ASYNC_SESSION_SUPPORTED) != 0);
    }
  }
  free(slots);
  check("fixture", "unique-discovered-home-token", matches == 1);
  if (matches != 1) fixture_fail("home-token");
}

CK_SESSION_HANDLE fixture_session(int async) {  CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
  CK_FLAGS flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
  if (async) flags |= CKF_ASYNC_SESSION;
  const char *leg = async ? "explicit-async" : "ordinary";
  if (!expect_rv("C_OpenSession", leg,
                 api->C_OpenSession(home_slot, flags, NULL, NULL, &session), CKR_OK))
    fixture_fail("open-session");
  CK_SESSION_INFO info;
  if (!expect_rv("C_GetSessionInfo", leg,
                 api->C_GetSessionInfo(session, &info), CKR_OK))
    fixture_fail("session-info");
  check("C_GetSessionInfo", leg,
        info.slotID == home_slot &&
        (info.flags & (CKF_SERIAL_SESSION | CKF_RW_SESSION | CKF_ASYNC_SESSION)) == flags);
  return session;
}

void fixture_close(CK_SESSION_HANDLE session) {  if (!expect_rv("C_CloseSession", "cleanup", api->C_CloseSession(session), CKR_OK))
    fixture_fail("close-session");
}

void fixture_finalize(const char *leg) {  if (!expect_rv("C_Finalize", leg, api->C_Finalize(NULL), CKR_OK))
    fixture_fail("finalize");
  initialized = 0;
}

void fixture_cleanup(void) {  int failed = 0;
  if (fixture_child > 0) {
    if (kill(fixture_child, SIGKILL) != 0 && errno != ESRCH) failed = 1;
    pid_t waited;
    do {
      waited = waitpid(fixture_child, NULL, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != fixture_child) failed = 1;
    fixture_child = -1;
  }
  /* Normal paths close sessions while their caller allocations remain live.
   * This is the setup-failure unwind; no fixture exits with running threads. */
  if (initialized && api) {
    if (api->C_Finalize(NULL) != CKR_OK) failed = 1;
    initialized = 0;
  }
  if (module) {
    if (dlclose(module) != 0) failed = 1;
    module = NULL;
  }
  if (fixture_owns_dir && fixture_dir[0]) {
    static const char *const files[] = {
      "memory.toml", "sqlite.toml", "jobs.db", "jobs.db-wal",
      "jobs.db-shm", "jobs.db-journal", "jobs.db.lock", "id",
      "hold.pid", "hold.ready", "hold.go", "hold.verdict",
      "live.toml", "live.new"
    };
    for (size_t i = 0; i < ARRAY_COUNT(files); ++i) {
      char path[512];
      snprintf(path, sizeof(path), "%s/%s", fixture_dir, files[i]);
      if (unlink(path) != 0 && errno != ENOENT) failed = 1;
    }
    if (rmdir(fixture_dir) != 0) failed = 1;
    fixture_dir[0] = '\0';
  }
  if (failed) {
    fputs("async:fixture/cleanup/3.2 setup-failure\n", stderr);
    _Exit(2);
  }
}

CK_BYTE *fixture_pages(size_t *page_size) {  long measured = sysconf(_SC_PAGESIZE);
  if (measured < 32) fixture_fail("page-size");
  *page_size = (size_t)measured;
  CK_BYTE *pages = mmap(NULL, 2 * *page_size, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (pages == MAP_FAILED) fixture_fail("page-allocation");
  if (mprotect(pages + *page_size, *page_size, PROT_NONE) != 0) {
    munmap(pages, 2 * *page_size);
    fixture_fail("page-protection");
  }
  return pages;
}

void fixture_unmap(CK_BYTE *pages, size_t page_size) {  if (munmap(pages, 2 * page_size) != 0) fixture_fail("page-release");
}

void fixture_race(Race *race) {  if (pthread_mutex_init(&race->mutex, NULL) != 0)
    fixture_fail("race-mutex");
  if (pthread_cond_init(&race->ready, NULL) != 0) {
    pthread_mutex_destroy(&race->mutex);
    fixture_fail("race-condition");
  }
  if (pthread_barrier_init(&race->barrier, NULL, 3) != 0) {
    pthread_cond_destroy(&race->ready);
    pthread_mutex_destroy(&race->mutex);
    fixture_fail("race-barrier");
  }
  pthread_t threads[2];
  unsigned created = 0;
  int error = 0;
  for (; created < 2; ++created) {
    error = pthread_create(&threads[created], NULL, completer_thread,
                           &race->workers[created]);
    if (error != 0) break;
  }
  /* The condition gate lets a partially constructed fixture release and join
   * any created worker without stranding it at a three-party barrier. */
  pthread_mutex_lock(&race->mutex);
  race->start = error == 0 ? 1 : -1;
  pthread_cond_broadcast(&race->ready);
  pthread_mutex_unlock(&race->mutex);
  if (error == 0) {
    int status = pthread_barrier_wait(&race->barrier);
    if (status != 0 && status != PTHREAD_BARRIER_SERIAL_THREAD) error = status;
  }
  for (unsigned i = 0; i < created; ++i) {
    int status = pthread_join(threads[i], NULL);
    if (status != 0) error = status;
  }
  int barrier_error = pthread_barrier_destroy(&race->barrier);
  int cond_error = pthread_cond_destroy(&race->ready);
  int mutex_error = pthread_mutex_destroy(&race->mutex);
  if (error || barrier_error || cond_error || mutex_error)
    fixture_fail("race-threads");
}
