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

_Static_assert(sizeof(CK_ULONG) == 8, "independent LP64 CK_ULONG");
_Static_assert(sizeof(void *) == 8, "independent LP64 pointer");
_Static_assert(sizeof(CK_ASYNC_DATA) == 40, "independent async result size");
_Static_assert(offsetof(CK_ASYNC_DATA, ulVersion) == 0, "version offset");
_Static_assert(offsetof(CK_ASYNC_DATA, pValue) == 8, "value offset");
_Static_assert(offsetof(CK_ASYNC_DATA, ulValue) == 16, "length offset");
_Static_assert(offsetof(CK_ASYNC_DATA, hObject) == 24, "object offset");
_Static_assert(offsetof(CK_ASYNC_DATA, hAdditionalObject) == 32,
               "additional object offset");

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

static CK_FUNCTION_LIST_3_2 *api;
static CK_SLOT_ID home_slot;
static unsigned failures, assertions;
static int initialized;
static void *module;
static char fixture_dir[256];
static const char *g_module_path = NULL;
static int fixture_owns_dir;
static pid_t fixture_child = -1;
static volatile sig_atomic_t interrupted;
static const CK_BYTE sha256_abc[32] = {
  0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
  0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
  0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
  0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};
static CK_UTF8CHAR digest_name[] = "C_Digest";
static CK_UTF8CHAR digest_update_name[] = "C_DigestUpdate";
static CK_UTF8CHAR sign_name[] = "C_Sign";
static CK_UTF8CHAR wrong_name[] = "C_Wrong";
/* HMAC-SHA-256(key = 20 x 0x0b, "abc"), via python hashlib. */
static const CK_BYTE hmac_abc[32] = {
  0x72, 0x1e, 0x28, 0x1e, 0x92, 0x41, 0x0e, 0x54,
  0x5a, 0x43, 0x1e, 0xac, 0x66, 0x26, 0x77, 0x21,
  0xb9, 0x17, 0xc6, 0xbe, 0xaf, 0x08, 0xa8, 0x6d,
  0x6e, 0x4b, 0xc6, 0x7b, 0x65, 0x7b, 0x92, 0xde
};

/* Fixture bodies intentionally follow every behavioral assertion. The first
 * recorded build is made with these declarations and no fixture definitions. */
static void fixture_configure(int sqlite);
static CK_C_GetInterface fixture_load(const char *path);
static void fixture_initialize(const char *leg);
static CK_SESSION_HANDLE fixture_session(int async);
static void fixture_close(CK_SESSION_HANDLE session);
static void fixture_finalize(const char *leg);
static void fixture_cleanup(void);
static CK_BYTE *fixture_pages(size_t *page_size);
static void fixture_unmap(CK_BYTE *pages, size_t page_size);
static void fixture_race(Race *race);
static void fixture_fail(const char *what);
static void fixture_borrow_directory(const char *path);
static void fixture_write_id(CK_ULONG id);
static CK_ULONG fixture_read_id(void);
static int fixture_run_child(const char *path, const char *mode);
static void fixture_supervisor(void);
static void reset_output(Output *output, CK_ULONG capacity);
static void reset_result(Result *result, CK_BYTE *incoming);

/* Assertion helpers: a dropped route, early publication, rebound allocation,
 * wrong selector/precedence, or extra completion must fail independently of
 * provider implementation details. */
static void check(const char *entry, const char *leg, int good) {
  ++assertions;
  printf("async:%s/%s/3.2 check=%s\n", entry, leg, good ? "ok" : "FAIL");
  if (!good) ++failures;
}

static const char *rv_name(CK_RV code) {
  switch (code) {
  case CKR_OK: return "CKR_OK";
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

static int expect_rv(const char *entry, const char *leg, CK_RV got, CK_RV want) {
  ++assertions;
  printf("async:%s/%s/3.2 rv=%s(0x%lx) expected=%s(0x%lx)\n",
         entry, leg, rv_name(got), got, rv_name(want), want);
  /* No table leg has CKR_FUNCTION_NOT_SUPPORTED in its success set. */
  if (got != want || got == CKR_FUNCTION_NOT_SUPPORTED) {
    ++failures;
    return 0;
  }
  return 1;
}

static int all_a5(const void *memory, size_t size) {
  const CK_BYTE *bytes = memory;
  for (size_t i = 0; i < size; ++i)
    if (bytes[i] != 0xa5) return 0;
  return 1;
}

static void same_output(const char *entry, const char *leg,
                        const Output *got, const Output *before) {
  check(entry, leg, memcmp(got, before, sizeof(*got)) == 0);
}

static void same_result(const char *leg, const Result *got,
                        const Result *before) {
  /* Includes every one of the 40 public bytes and both adjacent canaries. */
  check("C_AsyncComplete", leg, memcmp(got, before, sizeof(*got)) == 0);
}

static void clean_output(const char *entry, const char *leg,
                         const Output *output, CK_ULONG length) {
  printf("async:%s/%s/3.2 length=%lu expected=%lu\n",
         entry, leg, output->length, length);
  check(entry, leg, output->length == length &&
        all_a5(output->prefix, sizeof(output->prefix)) &&
        all_a5(output->bytes, sizeof(output->bytes)) &&
        all_a5(output->tail, sizeof(output->tail)));
}

static void digest_bytes(const char *entry, const char *leg,
                         const Output *output) {
  printf("async:%s/%s/3.2 length=32 hex=", entry, leg);
  for (size_t i = 0; i < sizeof(sha256_abc); ++i)
    printf("%02x", output->bytes[i]);
  putchar('\n');
  check(entry, leg, memcmp(output->bytes, sha256_abc, sizeof(sha256_abc)) == 0 &&
        all_a5(output->prefix, sizeof(output->prefix)) &&
        all_a5(output->bytes + 32, sizeof(output->bytes) - 32) &&
        all_a5(output->tail, sizeof(output->tail)));
}

static void delivered(const char *leg, const Result *result,
                      const Output *output, CK_ULONG original_capacity) {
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

static int digest_init(CK_SESSION_HANDLE session, const char *leg) {
  CK_MECHANISM mechanism = {CKM_SHA256, NULL, 0};
  return expect_rv("C_DigestInit", leg,
                   api->C_DigestInit(session, &mechanism), CKR_OK);
}

static int submit(CK_SESSION_HANDLE session, Output *output,
                  CK_ULONG capacity, const char *leg) {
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

static void refuse_complete(CK_SESSION_HANDLE session, CK_UTF8CHAR *name,
                            CK_RV want, Output *output, const char *leg) {
  Result result;
  reset_result(&result, output->bytes);
  Result before = result;
  Output saved = *output;
  expect_rv("C_AsyncComplete", leg,
            api->C_AsyncComplete(session, name, &result.data), want);
  same_result(leg, &result, &before);
  same_output("C_AsyncComplete", leg, output, &saved);
}

static void refuse_id(CK_SESSION_HANDLE session, CK_UTF8CHAR *name,
                      CK_RV want, Output *output, const char *leg) {
  CK_ULONG id = ID_SENTINEL;
  Output saved = *output;
  expect_rv("C_AsyncGetID", leg, api->C_AsyncGetID(session, name, &id), want);
  check("C_AsyncGetID", leg, id == ID_SENTINEL);
  same_output("C_AsyncGetID", leg, output, &saved);
}

static void refuse_join(CK_SESSION_HANDLE session, CK_UTF8CHAR *name,
                        CK_ULONG id, CK_BYTE *buffer, CK_ULONG capacity,
                        CK_RV want, Output *output, const char *leg) {
  Output saved = *output;
  expect_rv("C_AsyncJoin", leg,
            api->C_AsyncJoin(session, name, id, buffer, capacity), want);
  same_output("C_AsyncJoin", leg, output, &saved);
}

static void complete_pair(CK_SESSION_HANDLE session, Output *output,
                          Result *result, const char *leg) {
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

static void complete_sequence(CK_SESSION_HANDLE session, Output *output,
                              Result *result, unsigned pendings,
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

static CK_ULONG detach(CK_SESSION_HANDLE session, Output *output,
                       CK_ULONG initial_id, const char *leg) {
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

static void join_ok(CK_SESSION_HANDLE session, CK_ULONG id, Output *output,
                    CK_ULONG capacity, const char *leg) {
  Output before = *output;
  expect_rv("C_AsyncJoin", leg,
            api->C_AsyncJoin(session, digest_name, id, output->bytes, capacity),
            CKR_OK);
  same_output("C_AsyncJoin", leg, output, &before);
}

static void reset_sig_output(SigOutput *output, CK_ULONG capacity) {
  memset(output, 0xa5, sizeof(*output));
  output->length = capacity;
}

static void same_sig_output(const char *entry, const char *leg,
                            const SigOutput *got, const SigOutput *before) {
  check(entry, leg, memcmp(got, before, sizeof(*got)) == 0);
}

static void clean_sig_output(const char *entry, const char *leg,
                             const SigOutput *output, CK_ULONG length) {
  printf("async:%s/%s/3.2 length=%lu expected=%lu\n",
         entry, leg, output->length, length);
  check(entry, leg, output->length == length &&
        all_a5(output->prefix, sizeof(output->prefix)) &&
        all_a5(output->bytes, sizeof(output->bytes)) &&
        all_a5(output->tail, sizeof(output->tail)));
}

static void sign_delivered(const char *leg, const Result *result,
                           SigOutput *output, CK_ULONG original_capacity,
                           CK_ULONG tag) {
  printf("async:C_AsyncComplete/%s/3.2 length=%lu expected=%lu\n",
         leg, result->data.ulValue, tag);
  check("C_AsyncComplete", leg,
        result->data.ulVersion == 0 && result->data.pValue == output->bytes &&
        result->data.ulValue == tag && result->data.hObject == 0 &&
        result->data.hAdditionalObject == 0 &&
        all_a5(result->prefix, sizeof(result->prefix)) &&
        all_a5(result->tail, sizeof(result->tail)));
  check("C_Sign", "sign-original-length-not-retained",
        output->length == original_capacity);
  check("C_AsyncComplete", leg,
        all_a5(output->prefix, sizeof(output->prefix)) &&
        all_a5(output->bytes + tag, sizeof(output->bytes) - tag) &&
        all_a5(output->tail, sizeof(output->tail)));
}

static CK_OBJECT_HANDLE sign_import_hmac(CK_SESSION_HANDLE session,
                                         CK_BBOOL marked, const char *leg) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  static CK_BYTE value[20] = {
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
  };
  CK_BBOOL priv = marked ? yes : no;
  CK_ATTRIBUTE tmpl[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_VALUE, value, sizeof(value) },
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_PRIVATE, &priv, sizeof(priv) },
    { CKA_SIGN, &yes, sizeof(yes) },
    { CKA_VERIFY, &yes, sizeof(yes) },
    { CKA_ALWAYS_AUTHENTICATE, &marked, sizeof(marked) }
  };
  CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
  if (!expect_rv("C_CreateObject", leg,
                 api->C_CreateObject(session, tmpl, 8, &key), CKR_OK))
    return CK_INVALID_HANDLE;
  check("C_CreateObject", leg, key != CK_INVALID_HANDLE);
  return key;
}

static void sign_rsa_keypair(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE *pub,
                             CK_OBJECT_HANDLE *priv, const char *leg) {
  CK_MECHANISM gen = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0 };
  CK_OBJECT_CLASS pub_cls = CKO_PUBLIC_KEY, priv_cls = CKO_PRIVATE_KEY;
  CK_KEY_TYPE rsa = CKK_RSA;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_ULONG bits = 2048;
  CK_BYTE exp[] = { 1, 0, 1 };
  CK_ATTRIBUTE pub_tmplt[] = {
    { CKA_CLASS, &pub_cls, sizeof(pub_cls) },
    { CKA_KEY_TYPE, &rsa, sizeof(rsa) },
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_MODULUS_BITS, &bits, sizeof(bits) },
    { CKA_PUBLIC_EXPONENT, exp, sizeof(exp) },
    { CKA_VERIFY, &yes, sizeof(yes) }
  };
  CK_ATTRIBUTE priv_tmplt[] = {
    { CKA_CLASS, &priv_cls, sizeof(priv_cls) },
    { CKA_KEY_TYPE, &rsa, sizeof(rsa) },
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_PRIVATE, &no, sizeof(no) },
    { CKA_SIGN, &yes, sizeof(yes) }
  };
  *pub = CK_INVALID_HANDLE;
  *priv = CK_INVALID_HANDLE;
  if (!expect_rv("C_GenerateKeyPair", leg,
                 api->C_GenerateKeyPair(session, &gen, pub_tmplt, 6,
                                        priv_tmplt, 5, pub, priv), CKR_OK))
    return;
  check("C_GenerateKeyPair", leg,
        *pub != CK_INVALID_HANDLE && *priv != CK_INVALID_HANDLE);
}

static int sign_init(CK_SESSION_HANDLE session, CK_MECHANISM_TYPE mech,
                     CK_OBJECT_HANDLE key, const char *leg) {
  CK_MECHANISM mechanism = { mech, NULL, 0 };
  return expect_rv("C_SignInit", leg,
                   api->C_SignInit(session, &mechanism, key), CKR_OK);
}

static int sign_submit(CK_SESSION_HANDLE session, CK_MECHANISM_TYPE mech,
                       CK_OBJECT_HANDLE key, SigOutput *output,
                       CK_ULONG capacity, const char *leg) {
  CK_BYTE input[] = { 'a', 'b', 'c' };
  reset_sig_output(output, capacity);
  SigOutput before = *output;
  if (!sign_init(session, mech, key, leg)) return 0;
  int good = expect_rv("C_Sign", leg,
      api->C_Sign(session, input, sizeof(input), output->bytes,
                  &output->length), CKR_PENDING);
  same_sig_output("C_Sign", "sign-pending-output-and-length", output, &before);
  return good;
}

static void sign_complete_pair(CK_SESSION_HANDLE session, SigOutput *output,
                               Result *result, CK_ULONG tag, const char *leg) {
  char pending[128];
  snprintf(pending, sizeof(pending), "%s-pending", leg);
  Result before = *result;
  SigOutput saved = *output;
  CK_ULONG capacity = output->length;
  expect_rv("C_AsyncComplete", pending,
            api->C_AsyncComplete(session, sign_name, &result->data),
            CKR_PENDING);
  same_result(pending, result, &before);
  same_sig_output("C_AsyncComplete", pending, output, &saved);
  expect_rv("C_AsyncComplete", leg,
            api->C_AsyncComplete(session, sign_name, &result->data), CKR_OK);
  sign_delivered(leg, result, output, capacity, tag);
}

static void refuse_sign_complete(CK_SESSION_HANDLE session, CK_UTF8CHAR *name,
                                 CK_RV want, SigOutput *output,
                                 const char *leg) {
  Result result;
  reset_result(&result, output->bytes);
  Result before = result;
  SigOutput saved = *output;
  expect_rv("C_AsyncComplete", leg,
            api->C_AsyncComplete(session, name, &result.data), want);
  same_result(leg, &result, &before);
  same_sig_output("C_AsyncComplete", leg, output, &saved);
}

static void refuse_sign_id(CK_SESSION_HANDLE session, CK_UTF8CHAR *name,
                           CK_RV want, SigOutput *output, const char *leg) {
  CK_ULONG id = ID_SENTINEL;
  SigOutput saved = *output;
  expect_rv("C_AsyncGetID", leg, api->C_AsyncGetID(session, name, &id), want);
  check("C_AsyncGetID", leg, id == ID_SENTINEL);
  same_sig_output("C_AsyncGetID", leg, output, &saved);
}

/* A terminal failure retires the binding and publishes its pointer
 * into the result; every other result byte stays a canary. */
static void terminal_published(const char *leg, const Result *result,
                               const SigOutput *output) {
  unsigned char raw[sizeof(*result)];
  memcpy(raw, result, sizeof(raw));
  memset(raw + offsetof(Result, data) + offsetof(CK_ASYNC_DATA, pValue),
         0xa5, sizeof(result->data.pValue));
  check("C_AsyncComplete", leg,
        result->data.pValue == output->bytes && all_a5(raw, sizeof(raw)));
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

static void guards_and_names(void) {
  CK_SESSION_HANDLE session = fixture_session(1);
  CK_SESSION_HANDLE other = fixture_session(1);
  Output output, spare;
  Result result;
  reset_output(&spare, 32);
  if (!submit(session, &output, 32, "guards-source")) goto done;
  for (unsigned invalid = 0; invalid < 2; ++invalid) {
    CK_SESSION_HANDLE selected = invalid ? INVALID_SESSION : session;
    const char *scope = invalid ? "invalid-session" : "valid-session";
    for (unsigned shape = 0; shape < 3; ++shape) {
      char leg[128];
      static const char *const shapes[] = {"null-name", "null-output", "both-null"};
      snprintf(leg, sizeof(leg), "live-%s-%s", scope, shapes[shape]);
      CK_UTF8CHAR *name = shape == 1 ? digest_name : NULL;
      reset_result(&result, spare.bytes);
      Result before = result;
      Output saved = output;
      CK_ULONG id = ID_SENTINEL;
      expect_rv("C_AsyncComplete", leg,
          api->C_AsyncComplete(selected, name, shape == 0 ? &result.data : NULL),
          CKR_ARGUMENTS_BAD);
      same_result(leg, &result, &before);
      same_output("C_AsyncComplete", leg, &output, &saved);
      expect_rv("C_AsyncGetID", leg,
          api->C_AsyncGetID(selected, name, shape == 0 ? &id : NULL),
          CKR_ARGUMENTS_BAD);
      check("C_AsyncGetID", leg, id == ID_SENTINEL);
      same_output("C_AsyncGetID", leg, &output, &saved);
      refuse_join(selected, name, UNKNOWN_ID,
                  shape == 0 ? spare.bytes : NULL, 32,
                  CKR_ARGUMENTS_BAD, &spare, leg);
    }
  }
  CK_UTF8CHAR unterminated[32];
  CK_UTF8CHAR last_nul[32];
  CK_UTF8CHAR non_ascii[] = {0x80, 0};
  memset(unterminated, 'x', sizeof(unterminated));
  memset(last_nul, 'x', sizeof(last_nul));
  last_nul[31] = 0;
  struct {
    const char *leg;
    CK_UTF8CHAR *name;
  } names[] = {
    {"empty", (CK_UTF8CHAR *)""},
    {"case-prefix", (CK_UTF8CHAR *)"c_Digest"},
    {"case-body", (CK_UTF8CHAR *)"C_DIGEST"},
    {"suffix", (CK_UTF8CHAR *)"C_Digestx"},
    {"non-ascii", non_ascii},
    {"numeric-sign", (CK_UTF8CHAR *)"1"},
    {"numeric-digest", (CK_UTF8CHAR *)"2"},
    {"short-sign", (CK_UTF8CHAR *)"sign"},
    {"short-digest", (CK_UTF8CHAR *)"digest"},
    {"misspelled", (CK_UTF8CHAR *)"C_Wrong"},
    {"unterminated-32", unterminated},
    {"terminator-at-32", last_nul}
  };
  for (size_t i = 0; i < ARRAY_COUNT(names); ++i) {
    char leg[128];
    snprintf(leg, sizeof(leg), "name-%s", names[i].leg);
    refuse_complete(session, names[i].name, CKR_ARGUMENTS_BAD, &output, leg);
    refuse_id(session, names[i].name, CKR_ARGUMENTS_BAD, &output, leg);
    refuse_join(other, names[i].name, UNKNOWN_ID, spare.bytes, 32,
                CKR_ARGUMENTS_BAD, &spare, leg);
    snprintf(leg, sizeof(leg), "session-before-%s", names[i].leg);
    refuse_complete(INVALID_SESSION, names[i].name, CKR_SESSION_HANDLE_INVALID,
                    &output, leg);
    refuse_id(INVALID_SESSION, names[i].name, CKR_SESSION_HANDLE_INVALID,
              &output, leg);
    refuse_join(INVALID_SESSION, names[i].name, UNKNOWN_ID, spare.bytes, 0,
                CKR_SESSION_HANDLE_INVALID, &spare, leg);
  }
  /* Valid spellings of idle operations: a different family while the
   * digest is pending must not disturb it, and digest-family aliases
   * select nothing, even on the live session: only the canonical
   * spelling addresses the pending job. Join applies the same
   * selector rule, so only canonical spellings reach the id check.
   * Join on memory has no store. */
  struct {
    const char *leg;
    CK_UTF8CHAR *name;
    int same_family;
    int canonical;
  } idle[] = {
    {"sign-init", (CK_UTF8CHAR *)"C_SignInit", 0, 0},
    {"sign-update", (CK_UTF8CHAR *)"C_SignUpdate", 0, 0},
    {"sign-final", (CK_UTF8CHAR *)"C_SignFinal", 0, 0},
    {"sign-recover", (CK_UTF8CHAR *)"C_SignRecover", 0, 0},
    {"sign-recover-init", (CK_UTF8CHAR *)"C_SignRecoverInit", 0, 0},
    {"digest-init", (CK_UTF8CHAR *)"C_DigestInit", 1, 0},
    {"digest-update", (CK_UTF8CHAR *)"C_DigestUpdate", 1, 0},
    {"digest-final", (CK_UTF8CHAR *)"C_DigestFinal", 1, 0},
    {"digest-key", (CK_UTF8CHAR *)"C_DigestKey", 1, 0},
    {"generate-key", (CK_UTF8CHAR *)"C_GenerateKey", 0, 1},
    {"generate-key-pair", (CK_UTF8CHAR *)"C_GenerateKeyPair", 0, 1}
  };
  for (size_t i = 0; i < ARRAY_COUNT(idle); ++i) {
    char leg[128];
    /* Same-family aliases would select session's live digest; probe
     * them on the idle session instead. */
    CK_SESSION_HANDLE target = idle[i].same_family ? other : session;
    Output *guard = idle[i].same_family ? &spare : &output;
    snprintf(leg, sizeof(leg), "idle-%s", idle[i].leg);
    refuse_complete(target, idle[i].name, CKR_OPERATION_NOT_INITIALIZED,
                    guard, leg);
    refuse_id(target, idle[i].name, CKR_OPERATION_NOT_INITIALIZED,
              guard, leg);
    if (idle[i].same_family) {
      snprintf(leg, sizeof(leg), "live-%s", idle[i].leg);
      refuse_complete(session, idle[i].name, CKR_OPERATION_NOT_INITIALIZED,
                      &output, leg);
      refuse_id(session, idle[i].name, CKR_OPERATION_NOT_INITIALIZED,
                &output, leg);
    }
    refuse_join(other, idle[i].name, UNKNOWN_ID, spare.bytes, 32,
                idle[i].canonical ? CKR_GENERAL_ERROR
                                 : CKR_ARGUMENTS_BAD,
                &spare, leg);
    snprintf(leg, sizeof(leg), "session-before-idle-%s", idle[i].leg);
    refuse_complete(INVALID_SESSION, idle[i].name, CKR_SESSION_HANDLE_INVALID,
                    guard, leg);
    refuse_id(INVALID_SESSION, idle[i].name, CKR_SESSION_HANDLE_INVALID,
              guard, leg);
    refuse_join(INVALID_SESSION, idle[i].name, UNKNOWN_ID, spare.bytes, 0,
                CKR_SESSION_HANDLE_INVALID, &spare, leg);
  }
  refuse_complete(INVALID_SESSION, digest_name, CKR_SESSION_HANDLE_INVALID,
                  &output, "invalid-session");
  refuse_id(INVALID_SESSION, digest_name, CKR_SESSION_HANDLE_INVALID,
            &output, "invalid-session");
  refuse_join(INVALID_SESSION, digest_name, UNKNOWN_ID, spare.bytes, 32,
              CKR_SESSION_HANDLE_INVALID, &spare, "invalid-session");
  refuse_join(INVALID_SESSION, digest_name, UNKNOWN_ID, NULL, 0,
              CKR_SESSION_HANDLE_INVALID, &spare, "session-before-null-zero");
  refuse_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                  &output, "sign-does-not-select-digest");
  refuse_id(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
            &output, "sign-does-not-select-digest");
  refuse_complete(other, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                  &output, "other-session");
  refuse_id(other, digest_name, CKR_OPERATION_NOT_INITIALIZED,
            &output, "other-session");
  CK_UTF8CHAR suffix[] = "C_Digest\0junk";
  refuse_complete(other, suffix, CKR_OPERATION_NOT_INITIALIZED,
                  &output, "nul-ignores-suffix");
  refuse_id(other, suffix, CKR_OPERATION_NOT_INITIALIZED,
            &output, "nul-ignores-suffix");
  reset_result(&result, spare.bytes);
  complete_pair(session, &output, &result, "guards-preserve-two-polls");
  clean_output("C_AsyncComplete", "alternate-guard-output", &spare, 32);
done:
  fixture_close(other);
  fixture_close(session);
}

static void attached_fields(void) {
  unsigned before = failures;
  for (unsigned alternate = 0; alternate < 2; ++alternate) {
    const char *leg = alternate ? "public-alternate-zero-capacity" : "public-null-zero";
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output, spare;
    Result result;
    reset_output(&spare, 0);
    if (submit(session, &output, 32, leg)) {
      reset_result(&result, NULL);
      if (alternate) {
        result.data.pValue = spare.bytes;
        result.data.ulValue = 0;
      } else {
        memset(&result.data, 0, sizeof(result.data));
        result.data.pValue = NULL;
      }
      complete_pair(session, &output, &result, leg);
      clean_output("C_AsyncComplete", "alternate-not-rebound", &spare, 0);
      refuse_complete(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                      &output, "repeat-complete");
      refuse_id(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                &output, "get-id-after-delivery");
    }
    fixture_close(session);
  }
  check("attached", "completion", failures == before);
}

static void synchronous_controls(void) {
  CK_BYTE input[] = {'a', 'b', 'c'};
  for (unsigned shape = 0; shape < 4; ++shape) {
    static const char *const legs[] = {
      "ordinary", "null-query", "present-zero", "short-31"
    };
    CK_SESSION_HANDLE session = fixture_session(shape != 0);
    Output output;
    CK_ULONG capacity = shape == 2 ? 0 : shape == 3 ? 31 : 32;
    /* Poison query length so the assertion proves that 32 was published. */
    reset_output(&output, shape == 1 ? 0xa5a5a5a5a5a5a5a5UL : capacity);
    if (digest_init(session, legs[shape])) {
      expect_rv("C_Digest", legs[shape],
          api->C_Digest(session, input, sizeof(input),
                        shape == 1 ? NULL : output.bytes, &output.length),
          shape >= 2 ? CKR_BUFFER_TOO_SMALL : CKR_OK);
      check("C_Digest", legs[shape], output.length == 32);
      if (shape == 0) digest_bytes("C_Digest", "ordinary", &output);
      else clean_output("C_Digest", legs[shape], &output, 32);
      refuse_complete(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                      &output, legs[shape]);
      refuse_id(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                &output, legs[shape]);
      if (shape != 0) {
        expect_rv("C_Digest", "adequate-staged-recall",
            api->C_Digest(session, input, sizeof(input), output.bytes,
                          &output.length), CKR_OK);
        check("C_Digest", "staged-recall-length", output.length == 32);
        digest_bytes("C_Digest", "adequate-staged-recall", &output);
        refuse_complete(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                        &output, "staged-recall-no-job");
      }
    }
    fixture_close(session);
  }
}

static void occupied_and_classic_refusals(void) {
  CK_BYTE input[] = {'x', 'y', 'z'};
  CK_MECHANISM mechanism = {CKM_SHA256, NULL, 0};
  CK_SESSION_HANDLE session = fixture_session(1);
  Output output, spare;
  Result result;
  reset_output(&spare, 32);
  if (submit(session, &output, 32, "occupied-source")) {
    expect_rv("C_Digest", "occupied",
        api->C_Digest(session, input, sizeof(input), spare.bytes, &spare.length),
        CKR_OPERATION_ACTIVE);
    expect_rv("C_DigestInit", "occupied",
              api->C_DigestInit(session, &mechanism), CKR_OPERATION_ACTIVE);
    expect_rv("C_DigestUpdate", "occupied",
              api->C_DigestUpdate(session, input, sizeof(input)), CKR_OPERATION_ACTIVE);
    expect_rv("C_DigestFinal", "occupied",
              api->C_DigestFinal(session, spare.bytes, &spare.length),
              CKR_OPERATION_ACTIVE);
    /* A classic structural refusal in Sign must not retire Digest. */
    expect_rv("C_Sign", "invalid-unrelated-slot",
              api->C_Sign(session, NULL, 1, spare.bytes, NULL), CKR_ARGUMENTS_BAD);
    clean_output("C_Digest", "occupied-spare-unchanged", &spare, 32);
    reset_result(&result, NULL);
    complete_pair(session, &output, &result, "occupied-binding-preserved");
  }
  fixture_close(session);
  for (unsigned shape = 0; shape < 4; ++shape) {
    static const char *const legs[] = {
      "classic-null-length", "classic-null-input",
      "classic-update-null-input", "classic-final-null-length"
    };
    CK_SESSION_HANDLE victim = fixture_session(1);
    CK_SESSION_HANDLE keeper = fixture_session(1);
    Output victim_out, keeper_out;
    reset_output(&spare, 32);
    int victim_started = submit(victim, &victim_out, 32, legs[shape]);
    int keeper_started = submit(keeper, &keeper_out, 32, "classic-other-session");
    if (victim_started && keeper_started) {
      CK_RV code;
      if (shape == 0)
        code = api->C_Digest(victim, input, sizeof(input), spare.bytes, NULL);
      else if (shape == 1)
        code = api->C_Digest(victim, NULL, 1, spare.bytes, &spare.length);
      else if (shape == 2)
        code = api->C_DigestUpdate(victim, NULL, 1);
      else code = api->C_DigestFinal(victim, spare.bytes, NULL);
      expect_rv(shape < 2 ? "C_Digest" : shape == 2 ? "C_DigestUpdate" :
                "C_DigestFinal", legs[shape], code, CKR_ARGUMENTS_BAD);
      refuse_complete(victim, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                      &victim_out, legs[shape]);
      refuse_id(victim, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                &victim_out, legs[shape]);
      clean_output("C_Digest", "classic-victim-not-written", &victim_out, 32);
      clean_output("C_Digest", "classic-spare-not-written", &spare, 32);
      reset_result(&result, NULL);
      complete_pair(keeper, &keeper_out, &result, "classic-other-binding-retained");
    }
    fixture_close(keeper);
    fixture_close(victim);
  }
}

static void memory_no_store(void) {
  CK_SESSION_HANDLE session = fixture_session(1);
  CK_SESSION_HANDLE target = fixture_session(1);
  Output output, spare;
  Result result;
  reset_output(&spare, 32);
  if (submit(session, &output, 32, "memory-no-store")) {
    CK_ULONG id = ID_SENTINEL;
    expect_rv("C_AsyncGetID", "memory-no-store",
              api->C_AsyncGetID(session, digest_name, &id), CKR_STATE_UNSAVEABLE);
    check("C_AsyncGetID", "memory-id-zero", id == 0);
    clean_output("C_AsyncGetID", "memory-output-retained", &output, 32);
    digest_init(target, "memory-join-target");
    refuse_join(target, digest_name, UNKNOWN_ID, spare.bytes, 32,
                CKR_GENERAL_ERROR, &spare, "memory-no-store");
    reset_result(&result, NULL);
    complete_pair(session, &output, &result, "memory-refusal-retains-binding");
  }
  fixture_close(target);
  fixture_close(session);
}

static void cancellations(void) {
  for (unsigned mode = 0; mode < 3; ++mode) {
    static const char *const legs[] = {
      "cancel-first", "completion-first", "unrelated-selector"
    };
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output;
    Result result;
    if (submit(session, &output, 32, legs[mode])) {
      reset_result(&result, NULL);
      if (mode == 1) complete_pair(session, &output, &result, legs[mode]);
      Output before = output;
      expect_rv("C_SessionCancel", legs[mode],
                api->C_SessionCancel(session, mode == 2 ? CKF_SIGN : CKF_DIGEST),
                CKR_OK);
      same_output("C_SessionCancel", legs[mode], &output, &before);
      if (mode == 2) complete_pair(session, &output, &result, legs[mode]);
      else {
        refuse_complete(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                        &output, legs[mode]);
        refuse_id(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                  &output, legs[mode]);
        if (mode == 0)
          clean_output("C_SessionCancel", "cancel-first-no-delivery", &output, 32);
        else digest_bytes("C_SessionCancel", "completion-cannot-be-undone", &output);
      }
    }
    fixture_close(session);
  }
}

/* Workers do not print or modify shared assertion counters. The coordinator
 * joins them, then normalizes winner/loser labels independently of scheduling. */
static void *completer_thread(void *argument) {
  Completer *worker = argument;
  Race *race = worker->race;
  pthread_mutex_lock(&race->mutex);
  while (race->start == 0) pthread_cond_wait(&race->ready, &race->mutex);
  int run = race->start > 0;
  pthread_mutex_unlock(&race->mutex);
  if (!run) return NULL;
  worker->barrier_status = pthread_barrier_wait(&race->barrier);
  if (worker->barrier_status == 0 ||
      worker->barrier_status == PTHREAD_BARRIER_SERIAL_THREAD)
    worker->code = api->C_AsyncComplete(race->session, digest_name,
                                       &worker->result.data);
  return NULL;
}

static void session_churn(void) {
  /* Retirement accounting: repeated async open/submit/close churn must keep
   * serving new sessions (close retires the live job and the session), and
   * a sync session stays sync throughout. */
  for (unsigned round = 0; round < 25; ++round) {
    char leg[64];
    snprintf(leg, sizeof(leg), "churn-deliver-%u", round);
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output;
    Result result;
    if (submit(session, &output, 32, leg)) {
      reset_result(&result, NULL);
      complete_pair(session, &output, &result, leg);
    }
    fixture_close(session);
  }
  /* Abandoned jobs cancel at close: later sessions are unaffected. */
  for (unsigned round = 0; round < 10; ++round) {
    char leg[64];
    snprintf(leg, sizeof(leg), "churn-abandon-%u", round);
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output;
    submit(session, &output, 32, leg);
    fixture_close(session);
  }
  /* A double close refuses; the facility keeps serving new sessions. */
  CK_SESSION_HANDLE retired = fixture_session(1);
  fixture_close(retired);
  expect_rv("C_CloseSession", "churn-double-close",
            api->C_CloseSession(retired), CKR_SESSION_HANDLE_INVALID);
  CK_SESSION_HANDLE fresh = fixture_session(1);
  CK_SESSION_HANDLE sync = fixture_session(0);
  Output output;
  Result result;
  CK_BYTE input[] = {'a', 'b', 'c'};
  if (submit(fresh, &output, 32, "churn-fresh-async")) {
    reset_result(&result, NULL);
    complete_pair(fresh, &output, &result, "churn-fresh-async");
  }
  reset_output(&output, 32);
  if (digest_init(sync, "churn-sync")) {
    expect_rv("C_Digest", "churn-sync",
              api->C_Digest(sync, input, sizeof(input), output.bytes,
                            &output.length),
              CKR_OK);
    check("C_Digest", "churn-sync-length", output.length == 32);
    digest_bytes("C_Digest", "churn-sync", &output);
    refuse_complete(sync, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                    &output, "churn-sync-no-job");
  }
  fixture_close(sync);
  fixture_close(fresh);
}

static void concurrent_completers(void) {
  CK_SESSION_HANDLE session = fixture_session(1);
  Output output;
  Result pending;
  if (submit(session, &output, 32, "concurrent-source")) {
    reset_result(&pending, NULL);
    Result before = pending;
    Output saved = output;
    expect_rv("C_AsyncComplete", "concurrent-first-pending",
              api->C_AsyncComplete(session, digest_name, &pending.data),
              CKR_PENDING);
    same_result("concurrent-first-pending", &pending, &before);
    same_output("C_AsyncComplete", "concurrent-first-pending", &output, &saved);
    Race race = {.session = session};
    Result snapshots[2];
    for (unsigned i = 0; i < 2; ++i) {
      race.workers[i].race = &race;
      race.workers[i].code = CKR_GENERAL_ERROR;
      reset_result(&race.workers[i].result, NULL);
      snapshots[i] = race.workers[i].result;
    }
    fixture_race(&race);
    unsigned winners = 0, losers = 0;
    for (unsigned i = 0; i < 2; ++i) {
      Completer *worker = &race.workers[i];
      check("C_AsyncComplete", "concurrent-barrier",
            worker->barrier_status == 0 ||
            worker->barrier_status == PTHREAD_BARRIER_SERIAL_THREAD);
      winners += worker->code == CKR_OK;
      losers += worker->code == CKR_OPERATION_NOT_INITIALIZED;
    }
    check("C_AsyncComplete", "concurrent-exactly-one-winner-and-loser",
          winners == 1 && losers == 1);
    /* Always print the winner before the loser, regardless of thread order.
     * On failure these selections still report the unexpected return codes. */
    unsigned winner = race.workers[0].code == CKR_OK ? 0 : 1;
    unsigned loser = 1 - winner;
    expect_rv("C_AsyncComplete", "concurrent-winner",
              race.workers[winner].code, CKR_OK);
    if (race.workers[winner].code == CKR_OK)
      delivered("concurrent-one-delivery", &race.workers[winner].result, &output, 32);
    expect_rv("C_AsyncComplete", "concurrent-loser", race.workers[loser].code,
              CKR_OPERATION_NOT_INITIALIZED);
    same_result("concurrent-loser-untouched", &race.workers[loser].result,
                &snapshots[loser]);
    digest_bytes("C_AsyncComplete", "concurrent-canaries", &output);
    /* Repaint the delivered allocation: an illicit later delivery would now
     * be observable, rather than hidden by writing the same digest twice. */
    reset_output(&output, 32);
    refuse_complete(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                    &output, "concurrent-no-later-write");
    clean_output("C_AsyncComplete", "concurrent-repaint-preserved", &output, 32);
  }
  fixture_close(session);
}

static void selector_pages(void) {
  size_t page_size;
  CK_BYTE *pages = fixture_pages(&page_size);
  CK_BYTE *end = pages + page_size;
  CK_SESSION_HANDLE session = fixture_session(1);
  CK_SESSION_HANDLE other = fixture_session(1);
  Output output, spare;
  Result result;
  reset_output(&spare, 32);
  if (!submit(session, &output, 32, "page-source")) goto done;
  /* Even wholly unreadable contents must not beat invalid-session lookup. */
  refuse_complete(INVALID_SESSION, end, CKR_SESSION_HANDLE_INVALID,
                  &output, "page-session-before-read");
  refuse_id(INVALID_SESSION, end, CKR_SESSION_HANDLE_INVALID,
            &output, "page-session-before-read");
  refuse_join(INVALID_SESSION, end, UNKNOWN_ID, spare.bytes, 0,
              CKR_SESSION_HANDLE_INVALID, &spare, "page-session-before-read");
  memset(end - 32, 'x', 32);
  refuse_complete(session, end - 32, CKR_ARGUMENTS_BAD,
                  &output, "page-bound-32");
  refuse_id(session, end - 32, CKR_ARGUMENTS_BAD, &output, "page-bound-32");
  refuse_join(other, end - 32, UNKNOWN_ID, spare.bytes, 32,
              CKR_ARGUMENTS_BAD, &spare, "page-bound-32");
  end[-1] = 0;
  refuse_complete(session, end - 32, CKR_ARGUMENTS_BAD,
                  &output, "page-final-permitted-nul");
  refuse_id(session, end - 32, CKR_ARGUMENTS_BAD,
            &output, "page-final-permitted-nul");
  refuse_join(other, end - 32, UNKNOWN_ID, spare.bytes, 32,
              CKR_ARGUMENTS_BAD, &spare, "page-final-permitted-nul");
  memcpy(end - sizeof(digest_name), digest_name, sizeof(digest_name));
  CK_UTF8CHAR *bounded_name = end - sizeof(digest_name);
  CK_ULONG id = ID_SENTINEL;
  expect_rv("C_AsyncGetID", "page-stop-at-nul",
            api->C_AsyncGetID(session, bounded_name, &id), CKR_STATE_UNSAVEABLE);
  check("C_AsyncGetID", "page-no-store-id-zero", id == 0);
  clean_output("C_AsyncGetID", "page-no-store-buffer", &output, 32);
  refuse_join(other, bounded_name, UNKNOWN_ID, spare.bytes, 32,
              CKR_GENERAL_ERROR, &spare, "page-stop-at-nul");
  reset_result(&result, NULL);
  Result before = result;
  Output saved = output;
  expect_rv("C_AsyncComplete", "page-stop-at-nul",
            api->C_AsyncComplete(session, bounded_name, &result.data), CKR_PENDING);
  same_result("page-stop-at-nul", &result, &before);
  same_output("C_AsyncComplete", "page-stop-at-nul", &output, &saved);
  expect_rv("C_AsyncComplete", "page-delivery",
            api->C_AsyncComplete(session, bounded_name, &result.data), CKR_OK);
  delivered("page-delivery", &result, &output, 32);
done:
  fixture_close(other);
  fixture_close(session);
  fixture_unmap(pages, page_size);
}

/* Cross-process cancel vs join, and cancel retries (#97 follow-up).
 * The hold files live next to the restart handoff but never touch it. */
static void hold_path(char *buf, size_t len, const char *name) {
  snprintf(buf, len, "%s/%s", fixture_dir, name);
}

static void hold_write(const char *name, const char *text) {
  char path[512];
  hold_path(path, sizeof(path), name);
  FILE *file = fopen(path, "w");
  if (!file || fputs(text, file) < 0 || fclose(file) != 0)
    fixture_fail("hold-write");
}

static int hold_read_line(const char *name, char *buf, size_t len) {
  char path[512];
  hold_path(path, sizeof(path), name);
  FILE *file = fopen(path, "r");
  if (!file) return 0;
  int ok = fgets(buf, len, file) != NULL;
  fclose(file);
  return ok;
}

/* A bounded event wait: 10ms slices up to the timeout, fail-closed.
 * It waits for an event that always comes, never asserts timing. */
static int hold_wait(const char *name, int timeout_ms) {
  char path[512];
  hold_path(path, sizeof(path), name);
  int waited = 0;
  for (;;) {
    struct stat info;
    if (stat(path, &info) == 0) return 1;
    if (waited >= timeout_ms) return 0;
    const struct timespec pause = {0, 10000000};
    nanosleep(&pause, NULL);
    waited += 10;
  }
}

static pid_t hold_spawn(void) {
  if (g_module_path == NULL) fixture_fail("hold-no-module");
  if (fflush(NULL) != 0) fixture_fail("child-flush");
  pid_t child = fork();
  if (child < 0) fixture_fail("child-fork");
  if (child == 0) {
    execl("/proc/self/exe", "async_routed", g_module_path, "hold-join",
          fixture_dir, (char *)NULL);
    _Exit(127);
  }
  return child;
}

/* Child mode: join the id from hold.pid, hold it until hold.go, then
 * complete and report. A fresh process with a fresh module load. */
static void hold_join(void) {
  unsigned before = failures;
  char line[64];
  if (!hold_read_line("hold.pid", line, sizeof(line)))
    fixture_fail("hold-pid");
  CK_ULONG id = strtoul(line, NULL, 10);
  fixture_initialize("hold-join");
  CK_SESSION_HANDLE session = fixture_session(1);
  Output bound;
  Result result;
  reset_output(&bound, 32);
  int ok = digest_init(session, "hold-target");
  if (ok)
    ok = expect_rv("C_AsyncJoin", "hold-join",
        api->C_AsyncJoin(session, digest_name, id, bound.bytes, 32),
        CKR_OK);
  hold_write("hold.ready", ok ? "join-ok\n" : "join-FAIL\n");
  if (!ok) {
    fixture_close(session);
    fixture_finalize("hold-join");
    return;
  }
  if (!hold_wait("hold.go", 60000)) {
    hold_write("hold.verdict", "deliver-FAIL:go-timeout\n");
    fixture_close(session);
    fixture_finalize("hold-join");
    return;
  }
  reset_result(&result, NULL);
  int pending = expect_rv("C_AsyncComplete", "hold-pending",
      api->C_AsyncComplete(session, digest_name, &result.data), CKR_PENDING);
  int done = expect_rv("C_AsyncComplete", "hold-deliver",
      api->C_AsyncComplete(session, digest_name, &result.data), CKR_OK);
  if (pending && done) delivered("hold-deliver", &result, &bound, 32);
  hold_write("hold.verdict",
             pending && done && failures == before ? "deliver-ok\n"
                                                    : "deliver-FAIL\n");
  fixture_close(session);
  fixture_finalize("hold-join");
}

/* A cancel in this process must not steal a job another process holds:
 * while the other process holds it, a further join here refuses
 * already-attached (never canceled), and the holder still delivers. */
static void cross_process_cancel_keeps_join(void) {
  CK_SESSION_HANDLE source = fixture_session(1);
  CK_SESSION_HANDLE target = fixture_session(1);
  Output old, bound;
  reset_output(&bound, 32);
  if (submit(source, &old, 32, "xproc-source")) {
    CK_ULONG id = detach(source, &old, ID_SENTINEL, "xproc-detach");
    char text[64], stale[512];
    snprintf(text, sizeof(text), "%lu\n", id);
    hold_path(stale, sizeof(stale), "hold.ready");
    unlink(stale);
    hold_path(stale, sizeof(stale), "hold.go");
    unlink(stale);
    hold_path(stale, sizeof(stale), "hold.verdict");
    unlink(stale);
    hold_write("hold.pid", text);
    pid_t child = hold_spawn();
    int joined = hold_wait("hold.ready", 30000);
    check("hold-join", "xproc-child-joined", joined);
    char line[64] = {0};
    if (joined) hold_read_line("hold.ready", line, sizeof(line));
    check("hold-join", "xproc-join-ok", strcmp(line, "join-ok\n") == 0);
    expect_rv("C_SessionCancel", "xproc-cancel-while-joined",
              api->C_SessionCancel(source, CKF_DIGEST), CKR_OK);
    digest_init(target, "xproc-target");
    refuse_join(target, digest_name, id, bound.bytes, 32,
                CKR_ARGUMENTS_BAD, &bound, "xproc-still-held");
    hold_write("hold.go", "go\n");
    int status = 0;
    if (waitpid(child, &status, 0) != child) fixture_fail("child-wait");
    check("hold-join", "xproc-child-clean",
          WIFEXITED(status) && WEXITSTATUS(status) == 0);
    char verdict[64] = {0};
    hold_read_line("hold.verdict", verdict, sizeof(verdict));
    check("hold-join", "xproc-child-delivered",
          strcmp(verdict, "deliver-ok\n") == 0);
    clean_output("C_AsyncGetID", "xproc-old-untouched", &old, 32);
  }
  fixture_close(target);
  fixture_close(source);
}

/* The way the live file is meant to be changed: new file, renamed over. */
static void live_set(const char *text) {
  char tmp[512], live[512];
  hold_path(tmp, sizeof(tmp), "live.new");
  hold_path(live, sizeof(live), "live.toml");
  FILE *file = fopen(tmp, "w");
  if (!file || fputs(text, file) < 0 || fclose(file) != 0)
    fixture_fail("live-write");
  if (rename(tmp, live) != 0) fixture_fail("live-rename");
}

/* A cancel refused for write protection stays refused on retry: the
 * retry must not report OK with nothing canceled. */
static void protected_cancel_retries_refusal(void) {
  CK_SESSION_HANDLE source = fixture_session(1);
  CK_SESSION_HANDLE target = fixture_session(1);
  Output old, bound;
  reset_output(&bound, 32);
  if (submit(source, &old, 32, "prot-source")) {
    CK_ULONG id = detach(source, &old, ID_SENTINEL, "prot-detach");
    CK_SESSION_HANDLE getter = fixture_session(1);
    Output gout;
    int gpending = submit(getter, &gout, 32, "prot-getid-submit");
    live_set("write_protected = true\n");
    expect_rv("C_SessionCancel", "prot-cancel-refused",
              api->C_SessionCancel(source, CKF_DIGEST),
              CKR_OPERATION_CANCEL_FAILED);
    expect_rv("C_SessionCancel", "prot-cancel-retry-refused",
              api->C_SessionCancel(source, CKF_DIGEST),
              CKR_OPERATION_CANCEL_FAILED);
    /* Join must record its claim, so a protected token refuses with
     * the listed CKR_GENERAL_ERROR (#112) and consumes nothing: the
     * record stays idle for the cancel below. */
    refuse_join(target, digest_name, id, bound.bytes, 32,
                CKR_GENERAL_ERROR, &bound, "prot-join-refused");
    /* A pending digest would store its record, so GetID refuses too,
     * with the listed CKR_STATE_UNSAVEABLE (v3.2 5.21.2). */
    if (gpending) {
      CK_ULONG gid = ID_SENTINEL;
      expect_rv("C_AsyncGetID", "prot-getid-refused",
                api->C_AsyncGetID(getter, digest_name, &gid),
                CKR_STATE_UNSAVEABLE);
      check("C_AsyncGetID", "prot-getid-id-zero", gid == 0);
    }
    live_set("write_protected = false\n");
    fixture_close(getter);
    expect_rv("C_SessionCancel", "prot-cancel-after-clear",
              api->C_SessionCancel(source, CKF_DIGEST), CKR_OK);
    fixture_close(source);
    source = CK_INVALID_HANDLE;
    digest_init(target, "prot-target");
    refuse_join(target, digest_name, id, bound.bytes, 32,
                CKR_SAVED_STATE_INVALID, &bound, "prot-refuses-join");
    clean_output("C_AsyncGetID", "prot-old-untouched", &old, 32);
  }
  live_set("write_protected = false\n");
  fixture_close(target);
  if (source != CK_INVALID_HANDLE) fixture_close(source);
}

/* A joined cancel on a write-protected token refuses upfront with
 * nothing touched: the durable mark the cancel needs cannot land,
 * so success would cover a row that stays live. The retry refuses
 * again; after the clear the cancel lands and a later join finds
 * the record canceled instead of resurrecting it. */
static void protected_cancel_joined(void) {
  CK_SESSION_HANDLE source = fixture_session(1);
  CK_SESSION_HANDLE target = fixture_session(1);
  CK_SESSION_HANDLE late = fixture_session(1);
  Output old, bound, lateout;
  reset_output(&bound, 32);
  reset_output(&lateout, 32);
  if (submit(source, &old, 32, "jprot-submit")) {
    CK_ULONG id = detach(source, &old, ID_SENTINEL, "jprot-detach");
    join_ok(target, id, &bound, 32, "jprot-join");
    live_set("write_protected = true\n");
    expect_rv("C_SessionCancel", "jprot-cancel-refused",
              api->C_SessionCancel(target, CKF_DIGEST),
              CKR_OPERATION_CANCEL_FAILED);
    expect_rv("C_SessionCancel", "jprot-cancel-retry-refused",
              api->C_SessionCancel(target, CKF_DIGEST),
              CKR_OPERATION_CANCEL_FAILED);
    live_set("write_protected = false\n");
    expect_rv("C_SessionCancel", "jprot-cancel-after-clear",
              api->C_SessionCancel(target, CKF_DIGEST), CKR_OK);
    refuse_join(late, digest_name, id, lateout.bytes, 32,
                CKR_SAVED_STATE_INVALID, &lateout, "jprot-no-resurrect");
    clean_output("C_AsyncGetID", "jprot-old-untouched", &old, 32);
  }
  live_set("write_protected = false\n");
  fixture_close(late);
  fixture_close(target);
  fixture_close(source);
}

/* Closing a session that joined a digest relinquishes it: the local
 * job is abandoned, the claim released, and the durable row stays
 * live, so a later session joins and completes it - even when the
 * close lands under write protection. */
static void protected_close_relinquishes(void) {
  CK_SESSION_HANDLE source = fixture_session(1);
  CK_SESSION_HANDLE target = fixture_session(1);
  CK_SESSION_HANDLE late = fixture_session(1);
  Output old, bound, lateout;
  Result result;
  reset_output(&bound, 32);
  reset_output(&lateout, 32);
  if (submit(source, &old, 32, "jclose-submit")) {
    CK_ULONG id = detach(source, &old, ID_SENTINEL, "jclose-detach");
    join_ok(target, id, &bound, 32, "jclose-join");
    live_set("write_protected = true\n");
    expect_rv("C_CloseSession", "jclose-close",
              api->C_CloseSession(target), CKR_OK);
    live_set("write_protected = false\n");
    join_ok(late, id, &lateout, 32, "jclose-rejoin");
    reset_result(&result, NULL);
    complete_pair(late, &lateout, &result, "jclose-complete");
  }
  live_set("write_protected = false\n");
  fixture_close(late);
  fixture_close(source);
}

/* A session-only cancel on a write-protected token succeeds: with no
 * detached records the cancel touches memory only, so protection must
 * not block it, and the live digest is gone afterwards. */
static void protected_cancel_session_only(void) {
  CK_SESSION_HANDLE session = fixture_session(1);
  digest_init(session, "sessonly-init");
  live_set("write_protected = true\n");
  expect_rv("C_SessionCancel", "sessonly-cancel-ok",
            api->C_SessionCancel(session, CKF_DIGEST), CKR_OK);
  live_set("write_protected = false\n");
  digest_init(session, "sessonly-reinit");
  fixture_close(session);
}

/* A stale detached id needs no write: the source detached, another
 * session joined and completed, and the cancel under write
 * protection still clears the find cursor and answers OK. A retry
 * answers OK too instead of refusing again. */
static void protected_cancel_stale_terminal(void) {
  CK_SESSION_HANDLE source = fixture_session(1);
  CK_SESSION_HANDLE target = fixture_session(1);
  Output old, bound;
  Result result;
  reset_output(&bound, 32);
  if (submit(source, &old, 32, "stale-submit")) {
    CK_ULONG id = detach(source, &old, ID_SENTINEL, "stale-detach");
    join_ok(target, id, &bound, 32, "stale-join");
    reset_result(&result, NULL);
    complete_pair(target, &bound, &result, "stale-delivery");
    live_set("write_protected = true\n");
    if (expect_rv("C_FindObjectsInit", "stale-find-init",
                  api->C_FindObjectsInit(source, NULL, 0), CKR_OK)) {
      expect_rv("C_SessionCancel", "stale-cancel-ok",
                api->C_SessionCancel(source, CKF_DIGEST | CKF_FIND_OBJECTS),
                CKR_OK);
      expect_rv("C_FindObjectsInit", "stale-cursor-dropped",
                api->C_FindObjectsInit(source, NULL, 0), CKR_OK);
      api->C_FindObjectsFinal(source);
      expect_rv("C_SessionCancel", "stale-cancel-retry-ok",
                api->C_SessionCancel(source, CKF_DIGEST | CKF_FIND_OBJECTS),
                CKR_OK);
    }
    live_set("write_protected = false\n");
  }
  fixture_close(target);
  fixture_close(source);
}

/* A cancel whose durable write fails stays failed on retry: the retry
 * re-drives the write instead of reporting OK. The file cap fails
 * every store commit (a held descriptor outlives chmod); the window
 * holds two calls only, and stdout stays a pipe. */
static void failed_write_cancel_retries_write(void) {
  CK_SESSION_HANDLE source = fixture_session(1);
  CK_SESSION_HANDLE target = fixture_session(1);
  Output old, bound;
  struct rlimit saved;
  int have_limit = getrlimit(RLIMIT_FSIZE, &saved) == 0;
  reset_output(&bound, 32);
  if (submit(source, &old, 32, "wr-source")) {
    CK_ULONG id = detach(source, &old, ID_SENTINEL, "wr-detach");
    void (*sig_before)(int) = signal(SIGXFSZ, SIG_IGN);
    int capped_ok = 0;
    if (have_limit) {
      struct rlimit capped;
      capped.rlim_cur = 0;
      capped.rlim_max = saved.rlim_max;
      capped_ok = setrlimit(RLIMIT_FSIZE, &capped) == 0;
    }
    check("rlimit", "wr-capped", capped_ok);
    expect_rv("C_SessionCancel", "wr-cancel-fails",
              api->C_SessionCancel(source, CKF_DIGEST), CKR_GENERAL_ERROR);
    expect_rv("C_SessionCancel", "wr-cancel-retry-fails",
              api->C_SessionCancel(source, CKF_DIGEST), CKR_GENERAL_ERROR);
    if (have_limit) setrlimit(RLIMIT_FSIZE, &saved);
    signal(SIGXFSZ, sig_before);
    expect_rv("C_SessionCancel", "wr-cancel-after-restore",
              api->C_SessionCancel(source, CKF_DIGEST), CKR_OK);
    fixture_close(source);
    source = CK_INVALID_HANDLE;
    digest_init(target, "wr-target");
    refuse_join(target, digest_name, id, bound.bytes, 32,
                CKR_SAVED_STATE_INVALID, &bound, "wr-refuses-join");
    clean_output("C_AsyncGetID", "wr-old-untouched", &old, 32);
  }
  if (have_limit) setrlimit(RLIMIT_FSIZE, &saved);
  signal(SIGXFSZ, SIG_DFL);
  fixture_close(target);
  if (source != CK_INVALID_HANDLE) fixture_close(source);
}

static CK_SLOT_ID fixture_other_slot(void) {
  CK_ULONG count = 0;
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

static CK_SESSION_HANDLE fixture_slot_session(CK_SLOT_ID slot, int async) {
  CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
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
static void pending_polls_matrix(void) {
  static const unsigned counts[] = {0, 1, 3};
  for (size_t i = 0; i < ARRAY_COUNT(counts); ++i) {
    char leg[64], setting[64];
    snprintf(setting, sizeof(setting), "async_pending_polls = %u\n", counts[i]);
    live_set(setting);
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output;
    Result result;
    snprintf(leg, sizeof(leg), "polls-%u-submit", counts[i]);
    if (submit(session, &output, 32, leg)) {
      reset_result(&result, NULL);
      snprintf(leg, sizeof(leg), "polls-%u", counts[i]);
      complete_sequence(session, &output, &result, counts[i], leg);
    }
    fixture_close(session);
  }
  /* A change between submissions affects only the later job. */
  {
    live_set("async_pending_polls = 3\n");
    CK_SESSION_HANDLE first = fixture_session(1);
    CK_SESSION_HANDLE second = fixture_session(1);
    Output out_first, out_second;
    Result res_first, res_second;
    if (submit(first, &out_first, 32, "midway-first-submit")) {
      live_set("async_pending_polls = 0\n");
      if (submit(second, &out_second, 32, "midway-second-submit")) {
        reset_result(&res_second, NULL);
        complete_sequence(second, &out_second, &res_second, 0, "midway-second-fast");
      }
      reset_result(&res_first, NULL);
      complete_sequence(first, &out_first, &res_first, 3, "midway-first-slow");
    }
    fixture_close(second);
    fixture_close(first);
  }
  /* An invalid file is ignored: the previous state (0 polls) stays. */
  {
    live_set("async_pending_polls = 1001\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output;
    Result result;
    if (submit(session, &output, 32, "invalid-submit")) {
      reset_result(&result, NULL);
      complete_sequence(session, &output, &result, 0, "invalid-keeps-previous");
    }
    fixture_close(session);
  }
  /* Rejected selectors consume no poll. */
  {
    live_set("async_pending_polls = 3\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output;
    Result result;
    if (submit(session, &output, 32, "selector-submit")) {
      refuse_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                      &output, "polls-selector-idle");
      refuse_complete(session, wrong_name, CKR_ARGUMENTS_BAD,
                      &output, "polls-selector-unknown");
      reset_result(&result, NULL);
      complete_sequence(session, &output, &result, 3, "polls-after-selectors");
    }
    fixture_close(session);
  }
  /* An injected pre-call failure consumes no poll: short-buffer codes
   * do not end the operation, so the full budget is still ahead. */
  {
    live_set("async_pending_polls = 3\n"
             "fail = [\"C_AsyncComplete:1:CKR_BUFFER_TOO_SMALL\"]\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output;
    Result result;
    if (submit(session, &output, 32, "injected-submit")) {
      refuse_complete(session, digest_name, CKR_BUFFER_TOO_SMALL,
                      &output, "polls-injected-first");
      reset_result(&result, NULL);
      complete_sequence(session, &output, &result, 3, "polls-after-injection");
    }
    fixture_close(session);
  }
  /* An injected completion failure ends the selected family's
   * operation: the failed sign completion kills the sign operation,
   * so the retry finds nothing instead of delivering. */
  {
    live_set("async_pending_polls = 3\n"
             "fail = [\"C_AsyncComplete:1:CKR_DEVICE_ERROR\"]\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "selfail-key");
    if (key != CK_INVALID_HANDLE) {
      SigOutput sout;
      if (sign_submit(session, CKM_SHA256_HMAC, key, &sout, 32, "selfail-sign")) {
        Result result;
        reset_result(&result, NULL);
        expect_rv("C_AsyncComplete", "selfail-complete",
                  api->C_AsyncComplete(session, sign_name, &result.data),
                  CKR_DEVICE_ERROR);
        live_set("async_pending_polls = 3\n");
        {
          CK_RV retry = CKR_PENDING;
          for (unsigned i = 0; i < 6 && retry == CKR_PENDING; ++i)
            retry = api->C_AsyncComplete(session, sign_name, &result.data);
          expect_rv("C_AsyncComplete", "selfail-retry-terminal", retry,
                    CKR_OPERATION_NOT_INITIALIZED);
        }
        refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                             &sout, "selfail-sign-retired");
        sign_init(session, CKM_SHA256_HMAC, key, "selfail-sign-reinit");
      }
    }
    fixture_close(session);
  }
  /* A submit-time report rule must not surface while the job owns
   * the caller's buffer: the submit stays pending and the
   * completion reports the injected error, retiring the sign
   * operation so a fresh init works. */
  {
    live_set("report = [\"C_Sign:1:CKR_DEVICE_ERROR\"]\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "subreport-key");
    if (key != CK_INVALID_HANDLE) {
      SigOutput sout;
      if (sign_submit(session, CKM_SHA256_HMAC, key, &sout, 32,
                      "subreport-sign")) {
        Result result;
        reset_result(&result, NULL);
        expect_rv("C_AsyncComplete", "subreport-pending",
                  api->C_AsyncComplete(session, sign_name, &result.data),
                  CKR_PENDING);
        reset_result(&result, NULL);
        expect_rv("C_AsyncComplete", "subreport-complete",
                  api->C_AsyncComplete(session, sign_name, &result.data),
                  CKR_DEVICE_ERROR);
        live_set("async_pending_polls = 1\n");
        refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                             &sout, "subreport-sign-retired");
        sign_init(session, CKM_SHA256_HMAC, key, "subreport-sign-reinit");
      }
    }
    fixture_close(session);
  }
  /* An unrelated same-session operation between submit and drive
   * must not stale the job: the reservation pins its own slot, so
   * a sync encrypt while a sign pends delivers the signature. */
  {
    CK_SESSION_HANDLE session = fixture_session(1);
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "unrelated-key");
    if (key != CK_INVALID_HANDLE) {
      SigOutput sout;
      if (sign_submit(session, CKM_SHA256_HMAC, key, &sout, 32,
                      "unrelated-sign")) {
        CK_MECHANISM genmech = { CKM_AES_KEY_GEN, NULL_PTR, 0 };
        CK_MECHANISM emech = { CKM_AES_ECB, NULL_PTR, 0 };
        CK_OBJECT_CLASS skc = CKO_SECRET_KEY;
        CK_KEY_TYPE akt = CKK_AES;
        CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
        CK_ULONG keylen = 16;
        CK_ATTRIBUTE tmpl[] = {
          { CKA_CLASS, &skc, sizeof(skc) },
          { CKA_KEY_TYPE, &akt, sizeof(akt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_PRIVATE, &no, sizeof(no) },
          { CKA_VALUE_LEN, &keylen, sizeof(keylen) },
          { CKA_ENCRYPT, &yes, sizeof(yes) }
        };
        CK_OBJECT_HANDLE enckey = CK_INVALID_HANDLE;
        CK_BYTE plain[16] = { 0 };
        CK_BYTE cipher[16];
        CK_ULONG cipherlen = sizeof(cipher);
        Result result;
        if (expect_rv("C_GenerateKey", "unrelated-enckey",
                      api->C_GenerateKey(session, &genmech, tmpl, 6, &enckey),
                      CKR_OK) && enckey != CK_INVALID_HANDLE) {
          expect_rv("C_EncryptInit", "unrelated-encryptinit",
                    api->C_EncryptInit(session, &emech, enckey), CKR_OK);
          expect_rv("C_Encrypt", "unrelated-encrypt",
                    api->C_Encrypt(session, plain, sizeof(plain), cipher,
                                   &cipherlen), CKR_OK);
        }
        reset_result(&result, NULL);
        expect_rv("C_AsyncComplete", "unrelated-pending",
                  api->C_AsyncComplete(session, sign_name, &result.data),
                  CKR_PENDING);
        reset_result(&result, NULL);
        if (expect_rv("C_AsyncComplete", "unrelated-complete",
                      api->C_AsyncComplete(session, sign_name, &result.data),
                      CKR_OK)) {
          check("C_AsyncComplete", "unrelated-bytes",
                memcmp(sout.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
        }
      }
    }
    fixture_close(session);
  }
  /* A completion publishes only its own slot: a multipart encrypt
   * still live when the pending sign completes keeps its slot, so
   * the final answers OK instead of not-initialized. */
  {
    CK_SESSION_HANDLE session = fixture_session(1);
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "mergekeep-key");
    if (key != CK_INVALID_HANDLE) {
      SigOutput sout;
      if (sign_submit(session, CKM_SHA256_HMAC, key, &sout, 32,
                      "mergekeep-sign")) {
        CK_MECHANISM genmech = { CKM_AES_KEY_GEN, NULL_PTR, 0 };
        CK_MECHANISM emech = { CKM_AES_ECB, NULL_PTR, 0 };
        CK_OBJECT_CLASS skc = CKO_SECRET_KEY;
        CK_KEY_TYPE akt = CKK_AES;
        CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
        CK_ULONG keylen = 16;
        CK_ATTRIBUTE tmpl[] = {
          { CKA_CLASS, &skc, sizeof(skc) },
          { CKA_KEY_TYPE, &akt, sizeof(akt) },
          { CKA_TOKEN, &no, sizeof(no) },
          { CKA_PRIVATE, &no, sizeof(no) },
          { CKA_VALUE_LEN, &keylen, sizeof(keylen) },
          { CKA_ENCRYPT, &yes, sizeof(yes) }
        };
        CK_OBJECT_HANDLE enckey = CK_INVALID_HANDLE;
        CK_BYTE plain[16] = { 0 };
        CK_BYTE upd[16];
        CK_ULONG updlen = sizeof(upd);
        CK_BYTE fin[16];
        CK_ULONG finlen = sizeof(fin);
        Result result;
        if (expect_rv("C_GenerateKey", "mergekeep-enckey",
                      api->C_GenerateKey(session, &genmech, tmpl, 6, &enckey),
                      CKR_OK) && enckey != CK_INVALID_HANDLE) {
          expect_rv("C_EncryptInit", "mergekeep-encryptinit",
                    api->C_EncryptInit(session, &emech, enckey), CKR_OK);
          expect_rv("C_EncryptUpdate", "mergekeep-encryptupdate",
                    api->C_EncryptUpdate(session, plain, sizeof(plain), upd,
                                         &updlen), CKR_OK);
        }
        reset_result(&result, NULL);
        expect_rv("C_AsyncComplete", "mergekeep-pending",
                  api->C_AsyncComplete(session, sign_name, &result.data),
                  CKR_PENDING);
        reset_result(&result, NULL);
        if (expect_rv("C_AsyncComplete", "mergekeep-complete",
                      api->C_AsyncComplete(session, sign_name, &result.data),
                      CKR_OK)) {
          check("C_AsyncComplete", "mergekeep-bytes",
                memcmp(sout.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
        }
        expect_rv("C_EncryptFinal", "mergekeep-encryptfinal",
                  api->C_EncryptFinal(session, fin, &finlen), CKR_OK);
      }
    }
    fixture_close(session);
  }
  /* A submit-time flip without a report defers the same way: the
   * completion delivers with the last byte flipped. */
  {
    live_set("output = [\"C_Sign:flip\"]\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "subflip-key");
    if (key != CK_INVALID_HANDLE) {
      SigOutput sout;
      if (sign_submit(session, CKM_SHA256_HMAC, key, &sout, 32,
                      "subflip-sign")) {
        Result result;
        reset_result(&result, NULL);
        expect_rv("C_AsyncComplete", "subflip-pending",
                  api->C_AsyncComplete(session, sign_name, &result.data),
                  CKR_PENDING);
        reset_result(&result, NULL);
        if (expect_rv("C_AsyncComplete", "subflip-complete",
                      api->C_AsyncComplete(session, sign_name, &result.data),
                      CKR_OK)) {
          check("C_AsyncComplete", "subflip-bytes",
                memcmp(sout.bytes, hmac_abc, sizeof(hmac_abc) - 1) == 0 &&
                sout.bytes[sizeof(hmac_abc) - 1] ==
                  (CK_BYTE)(hmac_abc[sizeof(hmac_abc) - 1] ^ 1));
        }
        live_set("async_pending_polls = 1\n");
      }
    }
    fixture_close(session);
  }
  /* A submit-time report of a retry code is not a terminal
   * verdict: the completion answers the real status instead of
   * looking pending after retiring the job. */
  {
    live_set("report = [\"C_Digest:1:CKR_PENDING\"]\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output;
    if (submit(session, &output, 32, "subpending-digest")) {
      Result result;
      reset_result(&result, NULL);
      expect_rv("C_AsyncComplete", "subpending-poll",
                api->C_AsyncComplete(session, digest_name, &result.data),
                CKR_PENDING);
      reset_result(&result, NULL);
      expect_rv("C_AsyncComplete", "subpending-complete",
                api->C_AsyncComplete(session, digest_name, &result.data),
                CKR_OK);
      live_set("async_pending_polls = 1\n");
      refuse_complete(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                      &output, "subpending-retired");
      digest_init(session, "subpending-reinit");
    }
    fixture_close(session);
  }
  /* Short buffer is the other retry code: reporting it for a retired
   * job would strand the client's retry at not-initialized, so the
   * completion answers the real status like the pending leg. */
  {
    live_set("report = [\"C_Digest:1:CKR_BUFFER_TOO_SMALL\"]\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output;
    if (submit(session, &output, 32, "subshort-digest")) {
      Result result;
      reset_result(&result, NULL);
      expect_rv("C_AsyncComplete", "subshort-poll",
                api->C_AsyncComplete(session, digest_name, &result.data),
                CKR_PENDING);
      reset_result(&result, NULL);
      expect_rv("C_AsyncComplete", "subshort-complete",
                api->C_AsyncComplete(session, digest_name, &result.data),
                CKR_OK);
      live_set("async_pending_polls = 1\n");
      refuse_complete(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                      &output, "subshort-retired");
      digest_init(session, "subshort-reinit");
    }
    fixture_close(session);
  }
  /* The digest submitter defers the same way: pending at submit,
   * the injected error at completion, operation retired. */
  {
    live_set("report = [\"C_Digest:1:CKR_DEVICE_ERROR\"]\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output;
    if (submit(session, &output, 32, "subreport-digest")) {
      Result result;
      reset_result(&result, NULL);
      expect_rv("C_AsyncComplete", "subreport-digest-pending",
                api->C_AsyncComplete(session, digest_name, &result.data),
                CKR_PENDING);
      reset_result(&result, NULL);
      expect_rv("C_AsyncComplete", "subreport-digest-complete",
                api->C_AsyncComplete(session, digest_name, &result.data),
                CKR_DEVICE_ERROR);
      live_set("async_pending_polls = 1\n");
      refuse_complete(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                      &output, "subreport-digest-retired");
      digest_init(session, "subreport-digest-reinit");
    }
    fixture_close(session);
  }
  /* An injected failure on an alias poll ends nothing: the alias
   * names no pending job, so the failed call must not disturb the
   * live signature. */
  {
    live_set("fail = [\"C_AsyncComplete:1:CKR_DEVICE_ERROR\"]\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "aliasfail-key");
    if (key != CK_INVALID_HANDLE) {
      SigOutput sout;
      if (sign_submit(session, CKM_SHA256_HMAC, key, &sout, 32, "aliasfail-sign")) {
        Result result;
        reset_result(&result, NULL);
        expect_rv("C_AsyncComplete", "aliasfail-complete",
                  api->C_AsyncComplete(session, (CK_UTF8CHAR *)"C_SignInit", &result.data),
                  CKR_DEVICE_ERROR);
        live_set("async_pending_polls = 1\n");
        reset_result(&result, NULL);
        sign_complete_pair(session, &sout, &result, 32, "aliasfail-delivery");
        check("C_AsyncComplete", "aliasfail-kat",
              memcmp(sout.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
      }
    }
    fixture_close(session);
  }
  /* An injected failure on a jobless poll ends nothing either: with
   * no pending job the failed call must not disturb the classic
   * operation on the session. */
  {
    live_set("fail = [\"C_AsyncComplete:1:CKR_DEVICE_ERROR\"]\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "joblessfail-key");
    if (key != CK_INVALID_HANDLE &&
        sign_init(session, CKM_SHA256_HMAC, key, "joblessfail-init")) {
      Result result;
      CK_BYTE input[] = {'a', 'b', 'c'};
      reset_result(&result, NULL);
      expect_rv("C_AsyncComplete", "joblessfail-complete",
                api->C_AsyncComplete(session, sign_name, &result.data),
                CKR_DEVICE_ERROR);
      live_set("async_pending_polls = 3\n");
      expect_rv("C_SignUpdate", "joblessfail-classic-survives",
                api->C_SignUpdate(session, input, sizeof(input)), CKR_OK);
    }
    fixture_close(session);
  }
  /* An injected failure on a wrong-family poll spares the pending
   * job: completing for sign while a digest pends must not end the
   * digest operation. */
  {
    live_set("fail = [\"C_AsyncComplete:1:CKR_DEVICE_ERROR\"]\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output;
    if (submit(session, &output, 32, "crossfail-submit")) {
      Result result;
      reset_result(&result, NULL);
      expect_rv("C_AsyncComplete", "crossfail-complete",
                api->C_AsyncComplete(session, sign_name, &result.data),
                CKR_DEVICE_ERROR);
      live_set("async_pending_polls = 1\n");
      reset_result(&result, NULL);
      complete_pair(session, &output, &result, "crossfail-delivery");
    }
    fixture_close(session);
  }
  /* Cancel before the last poll: nothing delivers later. */
  {
    live_set("async_pending_polls = 3\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    Output output;
    Result result;
    if (submit(session, &output, 32, "cancel-submit")) {
      reset_result(&result, NULL);
      for (unsigned i = 0; i < 2; ++i) {
        char step[64];
        snprintf(step, sizeof(step), "polls-cancel-pending-%u", i);
        Result before = result;
        Output saved = output;
        expect_rv("C_AsyncComplete", step,
                  api->C_AsyncComplete(session, digest_name, &result.data),
                  CKR_PENDING);
        same_result(step, &result, &before);
        same_output("C_AsyncComplete", step, &output, &saved);
      }
      Output before = output;
      expect_rv("C_SessionCancel", "polls-cancel-before-last",
                api->C_SessionCancel(session, CKF_DIGEST), CKR_OK);
      same_output("C_SessionCancel", "polls-cancel-before-last", &output, &before);
      refuse_complete(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                      &output, "polls-cancel-no-delivery");
      refuse_id(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                &output, "polls-cancel-no-detach");
      clean_output("C_AsyncComplete", "polls-cancel-untouched", &output, 32);
    }
    fixture_close(session);
  }
  /* A size query stays synchronous under a nonzero budget. */
  {
    live_set("async_pending_polls = 3\n");
    CK_SESSION_HANDLE session = fixture_session(1);
    CK_BYTE input[] = {'a', 'b', 'c'};
    Output output;
    reset_output(&output, 0xa5a5a5a5a5a5a5a5UL);
    if (digest_init(session, "polls-query-init")) {
      expect_rv("C_Digest", "polls-query-sync",
                api->C_Digest(session, input, sizeof(input), NULL, &output.length),
                CKR_OK);
      check("C_Digest", "polls-query-sync", output.length == 32);
      clean_output("C_Digest", "polls-query-sync", &output, 32);
      refuse_complete(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                      &output, "polls-query-no-job");
    }
    fixture_close(session);
  }
  /* Per-slot override: the other token finishes while home still pends. */
  {
    CK_SLOT_ID other = fixture_other_slot();
    char setting[128];
    snprintf(setting, sizeof(setting),
             "async_pending_polls = 3\n[slot.%lu]\nasync_pending_polls = 0\n",
             (unsigned long)other);
    live_set(setting);
    CK_SESSION_HANDLE home = fixture_session(1);
    CK_SESSION_HANDLE away = fixture_slot_session(other, 1);
    Output out_home, out_away;
    Result res_home, res_away;
    int home_started = submit(home, &out_home, 32, "slots-home-submit");
    int away_started = submit(away, &out_away, 32, "slots-away-submit");
    if (home_started && away_started) {
      reset_result(&res_away, NULL);
      complete_sequence(away, &out_away, &res_away, 0, "slots-away-fast");
      reset_result(&res_home, NULL);
      complete_sequence(home, &out_home, &res_home, 3, "slots-home-slow");
    }
    fixture_close(away);
    fixture_close(home);
  }
  /* Detach preserves the remaining budget across the join. */
  {
    live_set("async_pending_polls = 3\n");
    CK_SESSION_HANDLE source = fixture_session(1);
    CK_SESSION_HANDLE target = fixture_session(1);
    Output old, bound;
    Result result;
    reset_output(&bound, 32);
    if (submit(source, &old, 32, "rejoin-submit")) {
      reset_result(&result, NULL);
      Result before = result;
      Output saved = old;
      expect_rv("C_AsyncComplete", "polls-rejoin-first",
                api->C_AsyncComplete(source, digest_name, &result.data),
                CKR_PENDING);
      same_result("polls-rejoin-first", &result, &before);
      same_output("C_AsyncComplete", "polls-rejoin-first", &old, &saved);
      CK_ULONG id = detach(source, &old, ID_SENTINEL, "polls-rejoin-detach");
      fixture_close(source);
      source = CK_INVALID_HANDLE;
      join_ok(target, id, &bound, 32, "polls-rejoin-join");
      reset_result(&result, NULL);
      complete_sequence(target, &bound, &result, 2, "polls-rejoin-remainder");
      clean_output("C_AsyncGetID", "polls-rejoin-old-untouched", &old, 32);
    }
    fixture_close(target);
    if (source != CK_INVALID_HANDLE) fixture_close(source);
  }
  live_set("");
}

static void sqlite_join_matrix(void) {
  CK_SESSION_HANDLE source = fixture_session(1);
  CK_SESSION_HANDLE target = fixture_session(1);
  CK_SESSION_HANDLE observer = fixture_session(1);
  CK_SESSION_HANDLE ordinary = fixture_session(0);
  CK_SESSION_HANDLE source_two = fixture_session(1);
  Output old, bound, spare, old_two;
  Result result;
  reset_output(&bound, 32);
  reset_output(&spare, 32);
  if (!submit(source, &old, 32, "sqlite-source")) goto done;
  CK_ULONG id = detach(source, &old, ID_SENTINEL, "sqlite-detach");
  /* Closing the source must not cancel the now idle durable record
   * (cancel-after-detach is covered by detached_cancellation). */
  fixture_close(source);
  source = CK_INVALID_HANDLE;
  digest_init(observer, "join-observer");
  digest_init(ordinary, "join-ordinary");
  refuse_join(target, digest_name, UNKNOWN_ID, bound.bytes, 32,
              CKR_SAVED_STATE_INVALID, &bound, "unknown-id");
  refuse_join(target, digest_name, UNKNOWN_ID, bound.bytes, 0,
              CKR_SAVED_STATE_INVALID, &bound, "unknown-id-before-zero-capacity");
  refuse_join(target, digest_name, UNKNOWN_ID, NULL, 0,
              CKR_SAVED_STATE_INVALID, &bound, "unknown-id-before-null-zero");
  refuse_join(target, sign_name, id, bound.bytes, 32,
              CKR_ARGUMENTS_BAD, &bound, "idle-id-wrong-function");
  refuse_join(target, digest_update_name, id, bound.bytes, 32,
              CKR_ARGUMENTS_BAD, &bound, "idle-id-noncanonical-spelling");
  refuse_join(ordinary, digest_name, id, spare.bytes, 32,
              CKR_ARGUMENTS_BAD, &spare, "ordinary-target");
  /* No C_DigestInit on the target (#92): the mechanism belongs to the
   * detached job. The shape refusals below run on the cold session. */
  refuse_join(target, digest_name, id, NULL, 32,
              CKR_ARGUMENTS_BAD, &bound, "null-nonzero-capacity");
  refuse_join(target, digest_name, id, NULL, 0,
              CKR_ARGUMENTS_BAD, &bound, "null-zero-capacity");
  refuse_join(target, digest_name, id, bound.bytes, 0,
              CKR_ARGUMENTS_BAD, &bound, "present-zero-capacity");
  refuse_join(target, digest_name, id, bound.bytes, 1,
              CKR_BUFFER_TOO_SMALL, &bound, "short-capacity-1");
  refuse_join(target, digest_name, id, bound.bytes, 31,
              CKR_BUFFER_TOO_SMALL, &bound, "short-capacity-31");
  join_ok(target, id, &bound, 32, "join-without-init-after-refusals");
  refuse_join(observer, digest_name, id, spare.bytes, 32,
              CKR_ARGUMENTS_BAD, &spare, "attached-id");
  refuse_join(observer, sign_name, id, spare.bytes, 32,
              CKR_ARGUMENTS_BAD, &spare, "active-id-before-sign");
  refuse_join(observer, digest_name, id, spare.bytes, 1,
              CKR_ARGUMENTS_BAD, &spare, "active-id-before-short");
  refuse_complete(observer, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                  &spare, "join-refusals-install-nothing");
  refuse_id(observer, digest_name, CKR_OPERATION_NOT_INITIALIZED,
            &spare, "join-refusals-install-nothing");
  if (submit(source_two, &old_two, 32, "occupied-target-source")) {
    CK_ULONG second_id = detach(source_two, &old_two, 0, "detach-zero-incoming-id");
    refuse_join(target, digest_name, second_id, spare.bytes, 32,
                CKR_ARGUMENTS_BAD, &spare, "occupied-target");
    clean_output("C_AsyncJoin", "occupied-original-binding", &bound, 32);
    join_ok(observer, second_id, &spare, 32, "occupied-refusal-retry");
    reset_result(&result, NULL);
    complete_pair(observer, &spare, &result, "occupied-refusal-retry-delivery");
    clean_output("C_AsyncGetID", "second-old-output-never-written", &old_two, 32);
  }
  reset_result(&result, NULL);
  complete_pair(target, &bound, &result, "joined-delivery");
  refuse_complete(target, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                  &bound, "joined-repeat");
  refuse_id(target, digest_name, CKR_OPERATION_NOT_INITIALIZED,
            &bound, "sqlite-get-id-after-delivery");
  refuse_join(observer, digest_name, id, spare.bytes, 32,
              CKR_ARGUMENTS_BAD, &spare, "delivered-id");
  clean_output("C_AsyncGetID", "old-output-never-written", &old, 32);
  /* A live binding of another family occupies the target too: joining
   * a digest into a session with a pending sign refuses, so delivery
   * order can never strand the digest. Both jobs still finish. */
  CK_SESSION_HANDLE cross_source = fixture_session(1);
  if (submit(cross_source, &old_two, 32, "cross-family-source")) {
    CK_ULONG cross_id = detach(cross_source, &old_two, 0, "cross-family-detach");
    CK_SESSION_HANDLE signer = fixture_session(1);
    CK_OBJECT_HANDLE skey = sign_import_hmac(signer, CK_FALSE, "cross-family-key");
    if (skey != CK_INVALID_HANDLE) {
      SigOutput sout;
      if (sign_submit(signer, CKM_SHA256_HMAC, skey, &sout, 32, "cross-family-sign")) {
        refuse_join(signer, digest_name, cross_id, spare.bytes, 32,
                    CKR_ARGUMENTS_BAD, &spare, "cross-family-occupied");
        reset_result(&result, NULL);
        sign_complete_pair(signer, &sout, &result, 32, "cross-family-sign-delivery");
        join_ok(observer, cross_id, &spare, 32, "cross-family-retry");
        reset_result(&result, NULL);
        complete_pair(observer, &spare, &result, "cross-family-digest-delivery");
      }
    }
    fixture_close(signer);
    fixture_close(cross_source);
  } else {
    fixture_close(cross_source);
  }
done:
  fixture_close(source_two);
  fixture_close(ordinary);
  fixture_close(observer);
  fixture_close(target);
  if (source != CK_INVALID_HANDLE) fixture_close(source);
}

static void sqlite_join_effect_matrix(void) {
  /* A submit-time live report rides the detached record: whoever
   * completes the job answers the injected error, not a silent OK. */
  live_set("report = [\"C_Digest:1:CKR_DEVICE_ERROR\"]\n");
  CK_SESSION_HANDLE source = fixture_session(1);
  CK_SESSION_HANDLE target = fixture_session(1);
  Output old, bound;
  Result result;
  reset_output(&bound, 32);
  if (!submit(source, &old, 32, "effect-source")) goto done;
  CK_ULONG id = detach(source, &old, ID_SENTINEL, "effect-detach");
  fixture_close(source);
  source = CK_INVALID_HANDLE;
  join_ok(target, id, &bound, 32, "effect-join");
  reset_result(&result, NULL);
  Result before = result;
  Output saved = bound;
  expect_rv("C_AsyncComplete", "effect-poll",
            api->C_AsyncComplete(target, digest_name, &result.data),
            CKR_PENDING);
  same_result("effect-poll", &result, &before);
  same_output("C_AsyncComplete", "effect-poll", &bound, &saved);
  expect_rv("C_AsyncComplete", "effect-complete",
            api->C_AsyncComplete(target, digest_name, &result.data),
            CKR_DEVICE_ERROR);
  refuse_complete(target, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                  &bound, "effect-retired");
done:
  live_set("async_pending_polls = 1\n");
  fixture_close(target);
  if (source != CK_INVALID_HANDLE) fixture_close(source);
}

static void sqlite_join_flip_matrix(void) {
  /* A submit-time flip rides the record the same way: the joined
   * delivery lands with the last byte flipped. */
  live_set("output = [\"C_Digest:flip\"]\n");
  CK_SESSION_HANDLE source = fixture_session(1);
  CK_SESSION_HANDLE target = fixture_session(1);
  Output old, bound;
  Result result;
  reset_output(&bound, 32);
  if (!submit(source, &old, 32, "flipx-source")) goto done;
  CK_ULONG id = detach(source, &old, ID_SENTINEL, "flipx-detach");
  fixture_close(source);
  source = CK_INVALID_HANDLE;
  join_ok(target, id, &bound, 32, "flipx-join");
  reset_result(&result, NULL);
  expect_rv("C_AsyncComplete", "flipx-poll",
            api->C_AsyncComplete(target, digest_name, &result.data),
            CKR_PENDING);
  reset_result(&result, NULL);
  if (expect_rv("C_AsyncComplete", "flipx-complete",
                api->C_AsyncComplete(target, digest_name, &result.data),
                CKR_OK)) {
    check("C_AsyncComplete", "flipx-bytes",
          memcmp(bound.bytes, sha256_abc, sizeof(sha256_abc) - 1) == 0 &&
          bound.bytes[sizeof(sha256_abc) - 1] ==
            (CK_BYTE)(sha256_abc[sizeof(sha256_abc) - 1] ^ 1));
  }
done:
  live_set("async_pending_polls = 1\n");
  fixture_close(target);
  if (source != CK_INVALID_HANDLE) fixture_close(source);
}

static void actual_output_capacity(void) {
  CK_SESSION_HANDLE source = fixture_session(1);
  CK_SESSION_HANDLE target = fixture_session(1);
  Output old, bound;
  Result result;
  /* Original 64 sizes against the 32-byte output (#100): 31 refuses
   * without consumption, 32 joins and delivers exactly once. */
  reset_output(&bound, 32);
  if (submit(source, &old, 64, "original-capacity-64")) {
    CK_ULONG id = detach(source, &old, ID_SENTINEL, "detach-capacity-64");
    digest_init(target, "actual-target");
    refuse_join(target, digest_name, id, bound.bytes, 31,
                CKR_BUFFER_TOO_SMALL, &bound, "pending-64-refuses-31");
    join_ok(target, id, &bound, 32, "pending-64-joins-32");
    reset_result(&result, NULL);
    complete_pair(target, &bound, &result, "capacity-64-delivers-32");
    refuse_complete(target, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                    &bound, "capacity-64-delivers-once");
    clean_output("C_AsyncGetID", "capacity-64-old-untouched", &old, 64);
  }
  fixture_close(target);
  fixture_close(source);
  /* A larger allocation still joins and keeps its tail. */
  source = fixture_session(1);
  target = fixture_session(1);
  Output old_tail, bound_tail;
  reset_output(&bound_tail, 64);
  if (submit(source, &old_tail, 64, "original-capacity-64-tail")) {
    CK_ULONG id = detach(source, &old_tail, ID_SENTINEL, "detach-capacity-64-tail");
    join_ok(target, id, &bound_tail, 64, "pending-64-joins-64-without-init");
    reset_result(&result, NULL);
    complete_pair(target, &bound_tail, &result, "capacity-64-tail-preserved");
    clean_output("C_AsyncGetID", "capacity-64-old-tail-untouched", &old_tail, 64);
  }
  fixture_close(target);
  fixture_close(source);
}

static void joined_cancellation(void) {
  for (unsigned completion_first = 0; completion_first < 2; ++completion_first) {
    const char *leg = completion_first ? "joined-completion-first" : "joined-cancel-first";
    CK_SESSION_HANDLE source = fixture_session(1);
    CK_SESSION_HANDLE target = fixture_session(1);
    CK_SESSION_HANDLE retry = fixture_session(1);
    Output old, bound, spare;
    Result result;
    reset_output(&bound, 32);
    reset_output(&spare, 32);
    if (submit(source, &old, 32, leg)) {
      CK_ULONG id = detach(source, &old, ID_SENTINEL, leg);
      digest_init(target, leg);
      digest_init(retry, "joined-terminal-retry");
      join_ok(target, id, &bound, 32, leg);
      reset_result(&result, NULL);
      if (completion_first) complete_pair(target, &bound, &result, leg);
      Output before = bound;
      expect_rv("C_SessionCancel", leg,
                api->C_SessionCancel(target, CKF_DIGEST), CKR_OK);
      same_output("C_SessionCancel", leg, &bound, &before);
      refuse_complete(target, digest_name, CKR_OPERATION_NOT_INITIALIZED, &bound, leg);
      refuse_id(target, digest_name, CKR_OPERATION_NOT_INITIALIZED, &bound, leg);
      refuse_join(retry, digest_name, id, spare.bytes, 32,
                  completion_first ? CKR_ARGUMENTS_BAD : CKR_SAVED_STATE_INVALID,
                  &spare, leg);
      if (completion_first)
        digest_bytes("C_SessionCancel", "joined-delivery-cannot-be-undone", &bound);
      else clean_output("C_SessionCancel", "joined-no-delivery", &bound, 32);
      clean_output("C_AsyncGetID", "joined-cancel-old-untouched", &old, 32);
    }
    fixture_close(retry);
    fixture_close(target);
    fixture_close(source);
  }
}

static void detached_cancellation(void) {
  /* Matching cancel after GetID prevents later delivery. */
  {
    CK_SESSION_HANDLE source = fixture_session(1);
    CK_SESSION_HANDLE target = fixture_session(1);
    Output old, bound;
    reset_output(&bound, 32);
    if (submit(source, &old, 32, "cancel-source")) {
      CK_ULONG id = detach(source, &old, ID_SENTINEL, "cancel-detach");
      expect_rv("C_SessionCancel", "cancel-matching",
                api->C_SessionCancel(source, CKF_DIGEST), CKR_OK);
      fixture_close(source);
      source = CK_INVALID_HANDLE;
      digest_init(target, "cancel-target");
      refuse_join(target, digest_name, id, bound.bytes, 32,
                  CKR_SAVED_STATE_INVALID, &bound, "cancel-refuses-join");
      refuse_complete(target, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                      &bound, "cancel-installs-nothing");
      clean_output("C_AsyncGetID", "cancel-old-untouched", &old, 32);
    }
    fixture_close(target);
    if (source != CK_INVALID_HANDLE) fixture_close(source);
  }
  /* Zero flags change nothing: the detached job still delivers. */
  {
    CK_SESSION_HANDLE source = fixture_session(1);
    CK_SESSION_HANDLE target = fixture_session(1);
    Output old, bound;
    Result result;
    reset_output(&bound, 32);
    if (submit(source, &old, 32, "zero-source")) {
      CK_ULONG id = detach(source, &old, ID_SENTINEL, "zero-detach");
      expect_rv("C_SessionCancel", "cancel-zero-flags",
                api->C_SessionCancel(source, 0), CKR_OK);
      fixture_close(source);
      source = CK_INVALID_HANDLE;
      digest_init(target, "zero-target");
      join_ok(target, id, &bound, 32, "zero-still-joins");
      reset_result(&result, NULL);
      complete_pair(target, &bound, &result, "zero-still-delivers");
      clean_output("C_AsyncGetID", "zero-old-untouched", &old, 32);
    }
    fixture_close(target);
    if (source != CK_INVALID_HANDLE) fixture_close(source);
  }
  /* Unrelated flags change nothing: the detached job still delivers. */
  {
    CK_SESSION_HANDLE source = fixture_session(1);
    CK_SESSION_HANDLE target = fixture_session(1);
    Output old, bound;
    Result result;
    reset_output(&bound, 32);
    if (submit(source, &old, 32, "unrelated-source")) {
      CK_ULONG id = detach(source, &old, ID_SENTINEL, "unrelated-detach");
      expect_rv("C_SessionCancel", "cancel-unrelated-flags",
                api->C_SessionCancel(source, CKF_SIGN), CKR_OK);
      fixture_close(source);
      source = CK_INVALID_HANDLE;
      digest_init(target, "unrelated-target");
      join_ok(target, id, &bound, 32, "unrelated-still-joins");
      reset_result(&result, NULL);
      complete_pair(target, &bound, &result, "unrelated-still-delivers");
      clean_output("C_AsyncGetID", "unrelated-old-untouched", &old, 32);
    }
    fixture_close(target);
    if (source != CK_INVALID_HANDLE) fixture_close(source);
  }
  /* Cancel on one session leaves another session's detached job intact. */
  {
    CK_SESSION_HANDLE first = fixture_session(1);
    CK_SESSION_HANDLE second = fixture_session(1);
    CK_SESSION_HANDLE target = fixture_session(1);
    Output old_first, old_second, bound;
    Result result;
    reset_output(&bound, 32);
    if (submit(first, &old_first, 32, "intact-first") &&
        submit(second, &old_second, 32, "intact-second")) {
      CK_ULONG first_id = detach(first, &old_first, ID_SENTINEL, "intact-detach-first");
      CK_ULONG second_id = detach(second, &old_second, ID_SENTINEL, "intact-detach-second");
      expect_rv("C_SessionCancel", "intact-cancel-first",
                api->C_SessionCancel(first, CKF_DIGEST), CKR_OK);
      digest_init(target, "intact-target");
      refuse_join(target, digest_name, first_id, bound.bytes, 32,
                  CKR_SAVED_STATE_INVALID, &bound, "intact-first-refused");
      join_ok(target, second_id, &bound, 32, "intact-second-joins");
      reset_result(&result, NULL);
      complete_pair(target, &bound, &result, "intact-second-delivers");
    }
    fixture_close(target);
    fixture_close(second);
    fixture_close(first);
  }
  /* Cancellation survives finalize/reopen; an uncancelled job still delivers. */
  {
    CK_SESSION_HANDLE source = fixture_session(1);
    CK_SESSION_HANDLE keeper = fixture_session(1);
    Output old_cancelled, old_kept;
    int both = submit(source, &old_cancelled, 32, "reopen-cancel-source") &&
               submit(keeper, &old_kept, 32, "reopen-keep-source");
    CK_ULONG cancelled = ID_SENTINEL, kept = ID_SENTINEL;
    if (both) {
      cancelled = detach(source, &old_cancelled, ID_SENTINEL, "reopen-detach-cancelled");
      kept = detach(keeper, &old_kept, ID_SENTINEL, "reopen-detach-kept");
      expect_rv("C_SessionCancel", "reopen-cancel",
                api->C_SessionCancel(source, CKF_DIGEST), CKR_OK);
    }
    fixture_close(source);
    fixture_close(keeper);
    if (both) {
      fixture_finalize("cancel-reopen");
      fixture_initialize("cancel-reopen");
      CK_SESSION_HANDLE target = fixture_session(1);
      Output bound;
      Result result;
      reset_output(&bound, 32);
      digest_init(target, "reopen-target");
      refuse_join(target, digest_name, cancelled, bound.bytes, 32,
                  CKR_SAVED_STATE_INVALID, &bound, "reopen-cancel-sticks");
      join_ok(target, kept, &bound, 32, "reopen-kept-joins");
      reset_result(&result, NULL);
      complete_pair(target, &bound, &result, "reopen-kept-delivers");
      fixture_close(target);
    }
  }
}

/* This allocation is independent of selector_pages(): every old byte,
 * including the payload's prefix/tail and page slack, starts as 0xa5. The
 * length out-parameter is outside it so the whole page has one canary. */
static void protected_rejoin(void) {
  unsigned before = failures;
  long measured = sysconf(_SC_PAGESIZE);
  if (measured < 64) fixture_fail("revocation-page-size");
  size_t size = (size_t)measured;
  CK_BYTE *old = mmap(NULL, size, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (old == MAP_FAILED) fixture_fail("revocation-allocation");
  memset(old, 0xa5, size);
  int protected = 0;
  /* Detach needs the persistent store. Select it here: the leg that ran
   * last may have left the memory configuration in place (the reroute
   * order runs the memory lifecycle second). */
  fixture_configure(1);
  fixture_initialize("revocation-source");
  CK_SESSION_HANDLE source = fixture_session(1);
  CK_BYTE input[] = {'a', 'b', 'c'};
  CK_ULONG length = 32, id = ID_SENTINEL;
  if (!digest_init(source, "revocation-source")) goto done;
  if (!expect_rv("C_Digest", "revocation-source",
                 api->C_Digest(source, input, sizeof(input), old + 16, &length),
                 CKR_PENDING)) goto done;
  volatile CK_BYTE *overwrite = input;
  for (size_t i = 0; i < sizeof(input); ++i) overwrite[i] = 0xa5;
  check("revocation", "submission-canary", length == 32 && all_a5(old, size));
  if (!expect_rv("C_AsyncGetID", "revocation-detach",
                 api->C_AsyncGetID(source, digest_name, &id), CKR_OK)) goto done;
  check("revocation", "detached-canary-and-id",
        all_a5(old, size) && id != 0 && id != ID_SENTINEL);
  if (failures != before) goto done;
  if (mprotect(old, size, PROT_NONE) != 0) fixture_fail("revocation-protect");
  protected = 1;
  /* No handler catches a protection fault. The supervisor records the fatal
   * child exit and removes its owned files. Keep the page inaccessible through
   * both finalizations as well as reopen, Join, and completion. */
  fixture_finalize("revocation-source");
  fixture_initialize("revocation-same-sqlite-path");
  CK_SESSION_HANDLE target = fixture_session(1);
  Output fresh;
  Result result;
  reset_output(&fresh, 32);
  if (digest_init(target, "revocation-fresh-target")) {
    join_ok(target, id, &fresh, 32, "revocation-fresh-allocation");
    reset_result(&result, NULL);
    complete_pair(target, &fresh, &result, "revocation-delivery");
  }
  fixture_close(target);
done:
  fixture_finalize("revocation-cleanup");
  if (protected && mprotect(old, size, PROT_READ) != 0)
    fixture_fail("revocation-restore-read");
  check("revocation", "entire-old-allocation-canary", all_a5(old, size));
  if (munmap(old, size) != 0) fixture_fail("revocation-release");
  check("revocation", "rejoin", protected && failures == before);
}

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

typedef struct {
  int index;
  int iters;
  int submits;
  int lost;
  int wrong;
  int unflipped;
} race_arg_t;

/* Assertion-free: worker threads only count, the main thread judges. */
static void *race_thread(void *arg) {
  race_arg_t *ra = (race_arg_t *)arg;
  CK_SESSION_HANDLE sess = CK_INVALID_HANDLE;
  CK_MECHANISM mechanism = {CKM_SHA256, NULL, 0};
  if (api->C_OpenSession(home_slot,
                         CKF_SERIAL_SESSION | CKF_RW_SESSION | CKF_ASYNC_SESSION,
                         NULL, NULL, &sess) != CKR_OK) {
    ra->wrong++;
    return NULL;
  }
  int i;
  for (i = 0; i < ra->iters; i++) {
    CK_BYTE input[3] = {'a', 'b', 'c'};
    CK_BYTE out[32];
    CK_ULONG len = sizeof(out);
    Result result;
    CK_RV rv;
    int t;
    if (api->C_DigestInit(sess, &mechanism) != CKR_OK) { ra->wrong++; continue; }
    if (api->C_Digest(sess, input, sizeof(input), out, &len) != CKR_PENDING) {
      ra->wrong++;
      continue;
    }
    ra->submits++;
    reset_result(&result, NULL);
    rv = CKR_PENDING;
    for (t = 0; t < 10 && rv == CKR_PENDING; t++)
      rv = api->C_AsyncComplete(sess, digest_name, &result.data);
    if (rv == CKR_OPERATION_NOT_INITIALIZED) ra->lost++;
    else if (rv != CKR_OK) ra->wrong++;
    /* A lost flip still completes OK: only the delivered bytes
     * prove every binding kept its submit-time effect. */
    else if (len != sizeof(sha256_abc) ||
             memcmp(out, sha256_abc, sizeof(sha256_abc) - 1) != 0 ||
             out[sizeof(sha256_abc) - 1] !=
               (CK_BYTE)(sha256_abc[sizeof(sha256_abc) - 1] ^ 1))
      ra->unflipped++;
  }
  if (api->C_CloseSession(sess) != CKR_OK) ra->wrong++;
  return NULL;
}

static void race_submit_phase(void) {
  /* Concurrent submits under a flip rule must never lose a live
   * binding: every completion delivers, none answers
   * not-initialized for a job the submit accepted. */
  pthread_t threads[8];
  race_arg_t args[8];
  int i, submits = 0, lost = 0, wrong = 0, unflipped = 0;
  live_set("output = [\"C_Digest:flip\"]\n");
  for (i = 0; i < 8; i++) {
    args[i].index = i;
    args[i].iters = 25;
    args[i].submits = 0;
    args[i].lost = 0;
    args[i].wrong = 0;
    args[i].unflipped = 0;
    if (pthread_create(&threads[i], NULL, race_thread, &args[i]) != 0) {
      check("race", "race-spawn", 0);
      break;
    }
  }
  int created = i;
  for (i = 0; i < created; i++) pthread_join(threads[i], NULL);
  for (i = 0; i < created; i++) {
    submits += args[i].submits;
    lost += args[i].lost;
    wrong += args[i].wrong;
    unflipped += args[i].unflipped;
  }
  check("race", "race-threads", created == 8);
  check("race", "race-submits", submits == 200);
  check("race", "race-no-lost-binding", lost == 0);
  check("race", "race-deliveries", wrong == 0);
  check("race", "race-no-lost-flip", unflipped == 0);
  live_set("async_pending_polls = 1\n");
}

static void sign_hmac_attached(void) {
  CK_SESSION_HANDLE session = fixture_session(1);
  CK_SESSION_HANDLE other = fixture_session(1);
  CK_SESSION_HANDLE sync = fixture_session(0);
  SigOutput output, control;
  Result result;
  CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "sign-key");
  if (key == CK_INVALID_HANDLE) goto done;
  if (!sign_submit(session, CKM_SHA256_HMAC, key, &output, 32, "sign-source"))
    goto done;
  /* A digest selector cannot consume the sign job; only the exact
   * one-shot spelling addresses it, and only on its own session. */
  refuse_sign_complete(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                       &output, "digest-does-not-select-sign");
  refuse_sign_id(session, digest_name, CKR_OPERATION_NOT_INITIALIZED,
                 &output, "digest-does-not-select-sign");
  refuse_sign_complete(session, (CK_UTF8CHAR *)"C_SignInit",
                       CKR_OPERATION_NOT_INITIALIZED, &output, "sign-alias-idle");
  refuse_sign_id(session, (CK_UTF8CHAR *)"C_SignFinal",
                 CKR_OPERATION_NOT_INITIALIZED, &output, "sign-alias-idle");
  refuse_sign_complete(other, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                       &output, "sign-other-session");
  refuse_sign_id(other, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                 &output, "sign-other-session");
  /* Attached-only: persisting refuses without disturbing the job. */
  {
    CK_ULONG id = ID_SENTINEL;
    SigOutput saved = output;
    expect_rv("C_AsyncGetID", "sign-memory-unsaveable",
              api->C_AsyncGetID(session, sign_name, &id), CKR_STATE_UNSAVEABLE);
    check("C_AsyncGetID", "sign-unsaveable-id-zero", id == 0);
    same_sig_output("C_AsyncGetID", "sign-memory-unsaveable", &output, &saved);
  }
  reset_result(&result, NULL);
  sign_complete_pair(session, &output, &result, 32, "sign-hmac-delivery");
  check("C_AsyncComplete", "sign-hmac-kat",
        memcmp(output.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
  /* Synchronous control on an ordinary session agrees byte for byte,
   * and submits no job. */
  {
    CK_BYTE input[] = { 'a', 'b', 'c' };
    reset_sig_output(&control, 32);
    if (sign_init(sync, CKM_SHA256_HMAC, key, "sign-sync-control")) {
      expect_rv("C_Sign", "sign-sync-control",
                api->C_Sign(sync, input, sizeof(input), control.bytes,
                            &control.length), CKR_OK);
      check("C_Sign", "sign-sync-length", control.length == 32);
      check("C_Sign", "sign-async-matches-sync",
            memcmp(control.bytes, output.bytes, 32) == 0);
      refuse_sign_complete(sync, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                           &control, "sign-sync-no-job");
    }
  }
  /* The delivered tag verifies; a second completion cannot redeliver. */
  {
    CK_BYTE input[] = { 'a', 'b', 'c' };
    CK_MECHANISM mechanism = { CKM_SHA256_HMAC, NULL, 0 };
    expect_rv("C_VerifyInit", "sign-verify",
              api->C_VerifyInit(session, &mechanism, key), CKR_OK);
    expect_rv("C_Verify", "sign-verify",
              api->C_Verify(session, input, sizeof(input), output.bytes, 32),
              CKR_OK);
  }
  reset_sig_output(&output, 32);
  refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                       &output, "sign-no-later-write");
  clean_sig_output("C_AsyncComplete", "sign-repaint-preserved", &output, 32);
done:
  fixture_close(sync);
  fixture_close(other);
  fixture_close(session);
}

static void sign_sizing_and_sync_controls(void) {
  CK_BYTE input[] = { 'a', 'b', 'c' };
  /* Undersized initial call: normal size and retry behavior, no job. */
  {
    CK_SESSION_HANDLE session = fixture_session(1);
    SigOutput output;
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "sign-short-key");
    if (key != CK_INVALID_HANDLE &&
        sign_init(session, CKM_SHA256_HMAC, key, "sign-short")) {
      reset_sig_output(&output, 31);
      expect_rv("C_Sign", "sign-short",
                api->C_Sign(session, input, sizeof(input), output.bytes,
                            &output.length), CKR_BUFFER_TOO_SMALL);
      check("C_Sign", "sign-short-length", output.length == 32);
      check("C_Sign", "sign-short-untouched",
            all_a5(output.bytes, sizeof(output.bytes)));
      refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                           &output, "sign-short-no-job");
      reset_sig_output(&output, 32);
      expect_rv("C_Sign", "sign-staged-recall",
                api->C_Sign(session, input, sizeof(input), output.bytes,
                            &output.length), CKR_OK);
      check("C_Sign", "sign-recall-kat",
            output.length == 32 &&
            memcmp(output.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
      refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                           &output, "sign-recall-no-job");
    }
    fixture_close(session);
  }
  /* Queries stay synchronous: the recall delivers the staged tag. */
  {
    CK_SESSION_HANDLE session = fixture_session(1);
    SigOutput output;
    CK_ULONG length = 0xa5a5a5a5a5a5a5a5UL;
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "sign-query-key");
    if (key != CK_INVALID_HANDLE &&
        sign_init(session, CKM_SHA256_HMAC, key, "sign-query")) {
      expect_rv("C_Sign", "sign-query",
                api->C_Sign(session, input, sizeof(input), NULL, &length),
                CKR_OK);
      check("C_Sign", "sign-query-length", length == 32);
      reset_sig_output(&output, 32);
      expect_rv("C_Sign", "sign-query-recall",
                api->C_Sign(session, input, sizeof(input), output.bytes,
                            &output.length), CKR_OK);
      check("C_Sign", "sign-query-kat",
            output.length == 32 &&
            memcmp(output.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
      refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                           &output, "sign-query-no-job");
    }
    fixture_close(session);
  }
  /* Other mechanisms stay synchronous on async sessions. */
  {
    CK_SESSION_HANDLE session = fixture_session(1);
    SigOutput output;
    CK_ULONG tag16 = 16;
    CK_MECHANISM general = { CKM_SHA256_HMAC_GENERAL, &tag16, sizeof(tag16) };
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "sign-general-key");
    if (key != CK_INVALID_HANDLE) {
      reset_sig_output(&output, 16);
      expect_rv("C_SignInit", "sign-general",
                api->C_SignInit(session, &general, key), CKR_OK);
      expect_rv("C_Sign", "sign-general",
                api->C_Sign(session, input, sizeof(input), output.bytes,
                            &output.length), CKR_OK);
      check("C_Sign", "sign-general-truncated",
            output.length == 16 &&
            memcmp(output.bytes, hmac_abc, 16) == 0);
      refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                           &output, "sign-general-no-job");
    }
    fixture_close(session);
  }
  /* Multipart finals stay synchronous on async sessions. */
  {
    CK_SESSION_HANDLE session = fixture_session(1);
    SigOutput output;
    CK_BYTE first[] = { 'a' };
    CK_BYTE rest[] = { 'b', 'c' };
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "sign-final-key");
    if (key != CK_INVALID_HANDLE &&
        sign_init(session, CKM_SHA256_HMAC, key, "sign-final")) {
      expect_rv("C_SignUpdate", "sign-final",
                api->C_SignUpdate(session, first, sizeof(first)), CKR_OK);
      expect_rv("C_SignUpdate", "sign-final",
                api->C_SignUpdate(session, rest, sizeof(rest)), CKR_OK);
      reset_sig_output(&output, 32);
      expect_rv("C_SignFinal", "sign-final",
                api->C_SignFinal(session, output.bytes, &output.length), CKR_OK);
      check("C_SignFinal", "sign-final-kat",
            output.length == 32 &&
            memcmp(output.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
      refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                           &output, "sign-final-no-job");
    }
    fixture_close(session);
  }
}

static void sign_rsa_attached(void) {
  CK_SESSION_HANDLE session = fixture_session(1);
  CK_SESSION_HANDLE sync = fixture_session(0);
  SigOutput output, control;
  Result result;
  CK_BYTE input[] = { 'a', 'b', 'c' };
  CK_OBJECT_HANDLE pub, priv;
  sign_rsa_keypair(session, &pub, &priv, "sign-rsa-key");
  if (pub == CK_INVALID_HANDLE) goto done;
  if (!sign_submit(session, CKM_SHA256_RSA_PKCS, priv, &output, 256, "sign-rsa-source"))
    goto done;
  reset_result(&result, NULL);
  sign_complete_pair(session, &output, &result, 256, "sign-rsa-delivery");
  /* RSA PKCS v1.5 is deterministic: the synchronous control agrees,
   * and the delivered signature verifies under the public key. */
  {
    CK_MECHANISM mechanism = { CKM_SHA256_RSA_PKCS, NULL, 0 };
    reset_sig_output(&control, 256);
    if (sign_init(sync, CKM_SHA256_RSA_PKCS, priv, "sign-rsa-control")) {
      expect_rv("C_Sign", "sign-rsa-control",
                api->C_Sign(sync, input, sizeof(input), control.bytes,
                            &control.length), CKR_OK);
      check("C_Sign", "sign-rsa-control-length", control.length == 256);
      check("C_Sign", "sign-rsa-async-matches-sync",
            memcmp(control.bytes, output.bytes, 256) == 0);
    }
    expect_rv("C_VerifyInit", "sign-rsa-verify",
              api->C_VerifyInit(session, &mechanism, pub), CKR_OK);
    expect_rv("C_Verify", "sign-rsa-verify",
              api->C_Verify(session, input, sizeof(input), output.bytes, 256),
              CKR_OK);
  }
  /* Undersized RSA keeps the normal size and retry behavior. */
  if (sign_init(session, CKM_SHA256_RSA_PKCS, priv, "sign-rsa-short")) {
    reset_sig_output(&output, 255);
    expect_rv("C_Sign", "sign-rsa-short",
              api->C_Sign(session, input, sizeof(input), output.bytes,
                          &output.length), CKR_BUFFER_TOO_SMALL);
    check("C_Sign", "sign-rsa-short-length", output.length == 256);
    reset_sig_output(&output, 256);
    expect_rv("C_Sign", "sign-rsa-short-recall",
              api->C_Sign(session, input, sizeof(input), output.bytes,
                          &output.length), CKR_OK);
    check("C_Sign", "sign-rsa-short-recall-length", output.length == 256);
  }
done:
  fixture_close(sync);
  fixture_close(session);
}

static void sign_cancel_close_removal(void) {
  /* Matching cancel prevents delivery; an unrelated selector does not. */
  for (unsigned mode = 0; mode < 2; ++mode) {
    const char *leg = mode == 0 ? "sign-cancel-first" : "sign-unrelated-selector";
    CK_SESSION_HANDLE session = fixture_session(1);
    SigOutput output;
    Result result;
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, leg);
    if (key != CK_INVALID_HANDLE &&
        sign_submit(session, CKM_SHA256_HMAC, key, &output, 32, leg)) {
      reset_result(&result, NULL);
      SigOutput before = output;
      expect_rv("C_SessionCancel", leg,
                api->C_SessionCancel(session, mode == 0 ? CKF_SIGN : CKF_DIGEST),
                CKR_OK);
      same_sig_output("C_SessionCancel", leg, &output, &before);
      if (mode == 0) {
        refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                             &output, leg);
        refuse_sign_id(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                       &output, leg);
        clean_sig_output("C_SessionCancel", "sign-cancel-first-no-delivery",
                         &output, 32);
      } else {
        sign_complete_pair(session, &output, &result, 32, leg);
        check("C_AsyncComplete", "sign-unrelated-delivers-kat",
              memcmp(output.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
      }
    }
    fixture_close(session);
  }
  /* Closing the session retires the job; a fresh session is unaffected. */
  {
    CK_SESSION_HANDLE session = fixture_session(1);
    SigOutput output;
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "sign-close-key");
    if (key != CK_INVALID_HANDLE)
      sign_submit(session, CKM_SHA256_HMAC, key, &output, 32, "sign-close-abandon");
    fixture_close(session);
    session = fixture_session(1);
    Result result;
    key = sign_import_hmac(session, CK_FALSE, "sign-close-fresh-key");
    if (key != CK_INVALID_HANDLE &&
        sign_submit(session, CKM_SHA256_HMAC, key, &output, 32, "sign-close-fresh")) {
      reset_result(&result, NULL);
      sign_complete_pair(session, &output, &result, 32, "sign-close-fresh");
      check("C_AsyncComplete", "sign-close-fresh-kat",
            memcmp(output.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
    }
    fixture_close(session);
  }
  /* Token removal retires the session and its job with no delivery. */
  {
    CK_SESSION_HANDLE session = fixture_session(1);
    SigOutput output;
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "sign-removal-key");
    if (key != CK_INVALID_HANDLE &&
        sign_submit(session, CKM_SHA256_HMAC, key, &output, 32, "sign-removal")) {
      live_set("token_present = false\n");
      refuse_sign_complete(session, sign_name, CKR_SESSION_HANDLE_INVALID,
                           &output, "sign-removed-session");
      clean_sig_output("C_AsyncComplete", "sign-removed-no-delivery", &output, 32);
    }
    live_set("token_present = true\n");
    session = fixture_session(1);
    Result result;
    key = sign_import_hmac(session, CK_FALSE, "sign-removal-fresh-key");
    if (key != CK_INVALID_HANDLE &&
        sign_submit(session, CKM_SHA256_HMAC, key, &output, 32, "sign-removal-fresh")) {
      reset_result(&result, NULL);
      sign_complete_pair(session, &output, &result, 32, "sign-removal-fresh");
      check("C_AsyncComplete", "sign-removal-fresh-kat",
            memcmp(output.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
    }
    fixture_close(session);
  }
}

static void sign_login_and_key_loss(void) {
  /* A lost login fails completion without delivery or state repair. */
  {
    CK_SESSION_HANDLE session = fixture_session(1);
    SigOutput output;
    Result result;
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "sign-logout-key");
    if (key != CK_INVALID_HANDLE) {
      expect_rv("C_Login", "sign-logout",
                api->C_Login(session, CKU_USER, (CK_UTF8CHAR_PTR)"1234", 4),
                CKR_OK);
      if (sign_submit(session, CKM_SHA256_HMAC, key, &output, 32, "sign-logout")) {
        expect_rv("C_Logout", "sign-logout", api->C_Logout(session), CKR_OK);
        reset_result(&result, NULL);
        Result before = result;
        SigOutput saved = output;
        expect_rv("C_AsyncComplete", "sign-logged-out-pending",
                  api->C_AsyncComplete(session, sign_name, &result.data),
                  CKR_PENDING);
        same_result("sign-logged-out-pending", &result, &before);
        same_sig_output("C_AsyncComplete", "sign-logged-out-pending", &output, &saved);
        expect_rv("C_AsyncComplete", "sign-logged-out",
                  api->C_AsyncComplete(session, sign_name, &result.data),
                  CKR_GENERAL_ERROR);
        terminal_published("sign-logged-out", &result, &output);
        same_sig_output("C_AsyncComplete", "sign-logged-out", &output, &saved);
        CK_SESSION_INFO info;
        expect_rv("C_GetSessionInfo", "sign-stays-logged-out",
                  api->C_GetSessionInfo(session, &info), CKR_OK);
        check("C_GetSessionInfo", "sign-stays-logged-out",
              info.state == CKS_RW_PUBLIC_SESSION);
        refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                             &output, "sign-logged-out-retired");
        /* The terminal failure retires the operation too: a fresh
         * init works on the same session. */
        sign_init(session, CKM_SHA256_HMAC, key, "sign-logged-out-reinit");
      }
    }
    fixture_close(session);
  }
  /* A destroyed key fails completion without delivery. */
  {
    CK_SESSION_HANDLE session = fixture_session(1);
    SigOutput output;
    Result result;
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "sign-destroy-key");
    if (key != CK_INVALID_HANDLE &&
        sign_submit(session, CKM_SHA256_HMAC, key, &output, 32, "sign-destroy")) {
      expect_rv("C_DestroyObject", "sign-destroy",
                api->C_DestroyObject(session, key), CKR_OK);
      reset_result(&result, NULL);
      Result before = result;
      SigOutput saved = output;
      expect_rv("C_AsyncComplete", "sign-key-gone-pending",
                api->C_AsyncComplete(session, sign_name, &result.data),
                CKR_PENDING);
      same_result("sign-key-gone-pending", &result, &before);
      same_sig_output("C_AsyncComplete", "sign-key-gone-pending", &output, &saved);
      expect_rv("C_AsyncComplete", "sign-key-gone",
                api->C_AsyncComplete(session, sign_name, &result.data),
                CKR_FUNCTION_FAILED);
      terminal_published("sign-key-gone", &result, &output);
      same_sig_output("C_AsyncComplete", "sign-key-gone", &output, &saved);
    }
    fixture_close(session);
  }
}

static void sign_always_auth(void) {
  CK_SESSION_HANDLE session = fixture_session(1);
  CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
  CK_BYTE input[] = { 'a', 'b', 'c' };
  /* A standing user login carries the session; each use of the
   * marked key needs its own context grant on top of it. */
  expect_rv("C_Login", "sign-auth-setup",
            api->C_Login(session, CKU_USER, (CK_UTF8CHAR_PTR)"1234", 4), CKR_OK);
  key = sign_import_hmac(session, CK_TRUE, "sign-auth-key");
  if (key == CK_INVALID_HANDLE) goto done;
  /* No grant, no use: init is allowed, the data call is refused. */
  if (sign_init(session, CKM_SHA256_HMAC, key, "sign-auth-no-grant")) {
    SigOutput output;
    reset_sig_output(&output, 32);
    expect_rv("C_Sign", "sign-auth-no-grant",
              api->C_Sign(session, input, sizeof(input), output.bytes,
                          &output.length), CKR_USER_NOT_LOGGED_IN);
    refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                         &output, "sign-auth-no-grant-no-job");
  }
  /* Async use spends the grant exactly once: delivery works, and a
   * bare re-init cannot start another use. The grant binds to the
   * pending init, so init comes before the context login. */
  {
    SigOutput output;
    Result result;
    CK_BYTE first[] = { 'a', 'b', 'c' };
    reset_sig_output(&output, 32);
    if (sign_init(session, CKM_SHA256_HMAC, key, "sign-auth-first")) {
      expect_rv("C_Login", "sign-auth-first",
                api->C_Login(session, CKU_CONTEXT_SPECIFIC,
                             (CK_UTF8CHAR_PTR)"1234", 4), CKR_OK);
      SigOutput before = output;
      expect_rv("C_Sign", "sign-auth-first",
                api->C_Sign(session, first, sizeof(first), output.bytes,
                            &output.length), CKR_PENDING);
      same_sig_output("C_Sign", "sign-pending-output-and-length", &output, &before);
      reset_result(&result, NULL);
      sign_complete_pair(session, &output, &result, 32, "sign-auth-first");
      check("C_AsyncComplete", "sign-auth-first",
            memcmp(output.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
    }
    if (sign_init(session, CKM_SHA256_HMAC, key, "sign-auth-spent")) {
      reset_sig_output(&output, 32);
      expect_rv("C_Sign", "sign-auth-spent",
                api->C_Sign(session, input, sizeof(input), output.bytes,
                            &output.length), CKR_USER_NOT_LOGGED_IN);
      refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                           &output, "sign-auth-spent-no-job");
    }
  }
  /* The one-use rule survives queries: sizing consumes the grant and
   * stages, the recall delivers, and the next use needs a fresh login. */
  {
    SigOutput output;
    CK_ULONG length = 0;
    if (sign_init(session, CKM_SHA256_HMAC, key, "sign-auth-query")) {
      expect_rv("C_Login", "sign-auth-query",
                api->C_Login(session, CKU_CONTEXT_SPECIFIC,
                             (CK_UTF8CHAR_PTR)"1234", 4), CKR_OK);
      expect_rv("C_Sign", "sign-auth-query",
                api->C_Sign(session, input, sizeof(input), NULL, &length),
                CKR_OK);
      check("C_Sign", "sign-auth-query-length", length == 32);
      reset_sig_output(&output, 32);
      expect_rv("C_Sign", "sign-auth-query-recall",
                api->C_Sign(session, input, sizeof(input), output.bytes,
                            &output.length), CKR_OK);
      check("C_Sign", "sign-auth-query-kat",
            output.length == 32 &&
            memcmp(output.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
      refuse_sign_complete(session, sign_name, CKR_OPERATION_NOT_INITIALIZED,
                           &output, "sign-auth-query-no-job");
    }
    if (sign_init(session, CKM_SHA256_HMAC, key, "sign-auth-query-spent")) {
      reset_sig_output(&output, 32);
      expect_rv("C_Sign", "sign-auth-query-spent",
                api->C_Sign(session, input, sizeof(input), output.bytes,
                            &output.length), CKR_USER_NOT_LOGGED_IN);
    }
  }
  /* The one-use rule survives retries: the short call consumes the
   * grant, the roomier recall delivers, and the next use is refused. */
  {
    SigOutput output;
    if (sign_init(session, CKM_SHA256_HMAC, key, "sign-auth-retry")) {
      expect_rv("C_Login", "sign-auth-retry",
                api->C_Login(session, CKU_CONTEXT_SPECIFIC,
                             (CK_UTF8CHAR_PTR)"1234", 4), CKR_OK);
      reset_sig_output(&output, 8);
      expect_rv("C_Sign", "sign-auth-retry-short",
                api->C_Sign(session, input, sizeof(input), output.bytes,
                            &output.length), CKR_BUFFER_TOO_SMALL);
      check("C_Sign", "sign-auth-retry-length", output.length == 32);
      reset_sig_output(&output, 32);
      expect_rv("C_Sign", "sign-auth-retry-recall",
                api->C_Sign(session, input, sizeof(input), output.bytes,
                            &output.length), CKR_OK);
      check("C_Sign", "sign-auth-retry-kat",
            output.length == 32 &&
            memcmp(output.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
    }
    if (sign_init(session, CKM_SHA256_HMAC, key, "sign-auth-retry-spent")) {
      reset_sig_output(&output, 32);
      expect_rv("C_Sign", "sign-auth-retry-spent",
                api->C_Sign(session, input, sizeof(input), output.bytes,
                            &output.length), CKR_USER_NOT_LOGGED_IN);
    }
  }
done:
  /* The logout also destroys the private session key. */
  expect_rv("C_Logout", "sign-auth-cleanup", api->C_Logout(session), CKR_OK);
  fixture_close(session);
}

static void sign_cross_family_active(void) {
  CK_BYTE input[] = { 'x', 'y', 'z' };
  CK_MECHANISM digest_mech = { CKM_SHA256, NULL, 0 };
  CK_MECHANISM sign_mech = { CKM_SHA256_HMAC, NULL, 0 };
  /* A pending sign blocks digest entries on its session. */
  {
    CK_SESSION_HANDLE session = fixture_session(1);
    SigOutput sout;
    Output dout;
    Result result;
    reset_output(&dout, 32);
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "sign-blocks-digest");
    if (key != CK_INVALID_HANDLE &&
        sign_submit(session, CKM_SHA256_HMAC, key, &sout, 32, "sign-blocks-digest")) {
      expect_rv("C_DigestInit", "sign-blocks-digest",
                api->C_DigestInit(session, &digest_mech), CKR_OPERATION_ACTIVE);
      expect_rv("C_Digest", "sign-blocks-digest",
                api->C_Digest(session, input, sizeof(input), dout.bytes,
                              &dout.length), CKR_OPERATION_ACTIVE);
      clean_output("C_Digest", "sign-blocks-digest-spare", &dout, 32);
      reset_result(&result, NULL);
      sign_complete_pair(session, &sout, &result, 32, "sign-blocks-digest");
    }
    fixture_close(session);
  }
  /* A pending digest blocks sign entries on its session. */
  {
    CK_SESSION_HANDLE session = fixture_session(1);
    Output dout;
    SigOutput sout;
    Result result;
    CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "digest-blocks-sign");
    if (key != CK_INVALID_HANDLE && submit(session, &dout, 32, "digest-blocks-sign")) {
      expect_rv("C_SignInit", "digest-blocks-sign",
                api->C_SignInit(session, &sign_mech, key), CKR_OPERATION_ACTIVE);
      reset_sig_output(&sout, 32);
      expect_rv("C_Sign", "digest-blocks-sign",
                api->C_Sign(session, input, sizeof(input), sout.bytes,
                            &sout.length), CKR_OPERATION_ACTIVE);
      clean_sig_output("C_Sign", "digest-blocks-sign-spare", &sout, 32);
      reset_result(&result, NULL);
      complete_pair(session, &dout, &result, "digest-blocks-sign");
    }
    fixture_close(session);
  }
}

static void sign_sqlite_unsaveable(void) {
  CK_SESSION_HANDLE session = fixture_session(1);
  SigOutput output;
  Result result;
  CK_OBJECT_HANDLE key = sign_import_hmac(session, CK_FALSE, "sign-sqlite-key");
  if (key == CK_INVALID_HANDLE) goto done;
  if (!sign_submit(session, CKM_SHA256_HMAC, key, &output, 32, "sign-sqlite")) goto done;
  /* Attached-only even with a store: no record is written, the job
   * stays completable, and digests still detach afterwards. */
  {
    CK_ULONG id = ID_SENTINEL;
    SigOutput saved = output;
    expect_rv("C_AsyncGetID", "sign-sqlite-unsaveable",
              api->C_AsyncGetID(session, sign_name, &id), CKR_STATE_UNSAVEABLE);
    check("C_AsyncGetID", "sign-sqlite-id-zero", id == 0);
    same_sig_output("C_AsyncGetID", "sign-sqlite-unsaveable", &output, &saved);
    /* Saveability precedes writability: no write could ever happen. */
    live_set("write_protected = true\n");
    expect_rv("C_AsyncGetID", "sign-protected-unsaveable",
              api->C_AsyncGetID(session, sign_name, &id), CKR_STATE_UNSAVEABLE);
    live_set("write_protected = false\n");
  }
  reset_result(&result, NULL);
  sign_complete_pair(session, &output, &result, 32, "sign-sqlite-delivery");
  check("C_AsyncComplete", "sign-sqlite-kat",
        memcmp(output.bytes, hmac_abc, sizeof(hmac_abc)) == 0);
done:
  fixture_close(session);
}

static void digest_logout_retires(void) {
  /* A terminal completion retires the digest operation too, like the
   * sign one: a fresh init works on the same session. */
  CK_SESSION_HANDLE session = fixture_session(1);
  Output output;
  Result result;
  expect_rv("C_Login", "digest-logout",
            api->C_Login(session, CKU_USER, (CK_UTF8CHAR_PTR)"1234", 4),
            CKR_OK);
  if (submit(session, &output, 32, "digest-logout")) {
    expect_rv("C_Logout", "digest-logout", api->C_Logout(session), CKR_OK);
    reset_result(&result, NULL);
    expect_rv("C_AsyncComplete", "digest-logged-out-pending",
              api->C_AsyncComplete(session, digest_name, &result.data),
              CKR_PENDING);
    expect_rv("C_AsyncComplete", "digest-logged-out",
              api->C_AsyncComplete(session, digest_name, &result.data),
              CKR_GENERAL_ERROR);
    digest_init(session, "digest-logged-out-reinit");
  }
  fixture_close(session);
}

static void memory_leg(void) {
  int seeds;
  fixture_configure(0);
  lifecycle("memory-before-init");
  fixture_initialize("memory");
  seeds = parallel_seed_count();
  if (seeds > 0) parallel_seed_phase(seeds);
  guards_and_names();
  attached_fields();
  synchronous_controls();
  occupied_and_classic_refusals();
  memory_no_store();
  cancellations();
  session_churn();
  concurrent_completers();
  race_submit_phase();
  selector_pages();
  sign_hmac_attached();
  sign_sizing_and_sync_controls();
  sign_rsa_attached();
  sign_cancel_close_removal();
  sign_login_and_key_loss();
  sign_always_auth();
  sign_cross_family_active();
  digest_logout_retires();
  fixture_finalize("memory");
  lifecycle("memory-after-finalize");
}

static void sqlite_leg(void) {
  fixture_configure(1);
  lifecycle("sqlite-before-init");
  fixture_initialize("sqlite");
  sqlite_join_matrix();
  sqlite_join_effect_matrix();
  sqlite_join_flip_matrix();
  actual_output_capacity();
  pending_polls_matrix();
  sign_sqlite_unsaveable();
  joined_cancellation();
  detached_cancellation();
  cross_process_cancel_keeps_join();
  protected_cancel_retries_refusal();
  protected_cancel_session_only();
  protected_cancel_stale_terminal();
  protected_cancel_joined();
  protected_close_relinquishes();
  failed_write_cancel_retries_write();
  fixture_finalize("sqlite");
  lifecycle("sqlite-after-finalize");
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
static void fixture_fail(const char *what) {
  fprintf(stderr, "async:fixture/%s/3.2 setup-failure\n", what);
  exit(2);
}

static void reset_output(Output *output, CK_ULONG capacity) {
  memset(output, 0xa5, sizeof(*output));
  output->length = capacity;
}

static void reset_result(Result *result, CK_BYTE *incoming) {
  memset(result, 0xa5, sizeof(*result));
  /* Use a real pointer representation even when the other public fields are
   * sentinels. The provider must ignore all incoming fields. */
  result->data.pValue = incoming;
}

static void fixture_configure(int sqlite) {
  if (!fixture_dir[0]) {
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

static void fixture_borrow_directory(const char *path) {
  struct stat info;
  if (strlen(path) >= sizeof(fixture_dir) || lstat(path, &info) != 0 ||
      !S_ISDIR(info.st_mode) || info.st_uid != geteuid() ||
      (info.st_mode & 0777) != 0700) fixture_fail("borrowed-directory");
  snprintf(fixture_dir, sizeof(fixture_dir), "%s", path);
  fixture_owns_dir = 0;
}

static void fixture_write_id(CK_ULONG id) {
  char path[512];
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

static CK_ULONG fixture_read_id(void) {
  char path[512], text[32];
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

static void fixture_supervisor(void) {
  /* Faulting children must fail, without leaving a core file in the caller's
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

static int fixture_run_child(const char *path, const char *mode) {
  if (interrupted) {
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

static CK_C_GetInterface fixture_load(const char *path) {
  module = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (!module) {
    fprintf(stderr, "async:fixture/load/3.2 %s\n", dlerror());
    fixture_fail("load");
  }
  /* The only dlsym lookup in this consumer is public discovery. */
  CK_C_GetInterface get_interface = (CK_C_GetInterface)dlsym(module, "C_GetInterface");
  if (!get_interface) fixture_fail("discovery-symbol");
  return get_interface;
}

static void fixture_initialize(const char *leg) {
  if (!expect_rv("C_Initialize", leg, api->C_Initialize(NULL), CKR_OK))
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

static CK_SESSION_HANDLE fixture_session(int async) {
  CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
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

static void fixture_close(CK_SESSION_HANDLE session) {
  if (!expect_rv("C_CloseSession", "cleanup", api->C_CloseSession(session), CKR_OK))
    fixture_fail("close-session");
}

static void fixture_finalize(const char *leg) {
  if (!expect_rv("C_Finalize", leg, api->C_Finalize(NULL), CKR_OK))
    fixture_fail("finalize");
  initialized = 0;
}

static void fixture_cleanup(void) {
  int failed = 0;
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

static CK_BYTE *fixture_pages(size_t *page_size) {
  long measured = sysconf(_SC_PAGESIZE);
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

static void fixture_unmap(CK_BYTE *pages, size_t page_size) {
  if (munmap(pages, 2 * page_size) != 0) fixture_fail("page-release");
}

static void fixture_race(Race *race) {
  if (pthread_mutex_init(&race->mutex, NULL) != 0)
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
