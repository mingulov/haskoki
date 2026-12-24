/* tests/c/control_events.c - slot events from the control file.
 *
 * A native thread blocks in C_WaitForSlotEvent on the loaded module;
 * the control file (docs/live-control.md) puts the token back; the
 * waiter WAKES with the slot event. Around it: the removal event, the
 * slot flags, the filtered slot list and an empty CKF_DONT_BLOCK poll.
 *
 * The standard surface is reached through the pinned 2.40 headers +
 * C_GetFunctionList only.
 *
 * Compile with -Ispec/vendor. Part of
 * scripts/test-control-events.sh.
 * Usage: control_events <path-to-libhaskoki.so>
 */
#define _GNU_SOURCE

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
/* NULL_PTR comes from the vendored PD header (always defined). */
#include "pkcs11.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int g_failures = 0;

#define CHECK(cond, ...)                                                   \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("FAIL [%s:%d]: ", __FILE__, __LINE__);                        \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("ok: ");                                                      \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

typedef struct waiter_arg {
  CK_C_WaitForSlotEvent fn;
  CK_RV rv;
  CK_SLOT_ID slot;
  atomic_int done;
  int started;
  pthread_mutex_t mutex;
  pthread_cond_t ready;
} waiter_arg;

static void *waiter_thread(void *arg) {
  waiter_arg *wa = (waiter_arg *)arg;
  pthread_mutex_lock(&wa->mutex);
  wa->started = 1;
  pthread_cond_signal(&wa->ready);
  pthread_mutex_unlock(&wa->mutex);
  wa->slot = 0xa5a5a5a5a5a5a5a5UL;
  wa->rv = wa->fn(0 /* blocking */, &wa->slot, NULL_PTR);
  atomic_store(&wa->done, 1);
  return 0;
}

static char g_cfg[64], g_live[80], g_new[80];

static void write_file(const char *path, const char *text) {
  FILE *f = fopen(path, "w");
  if (!f || fputs(text, f) < 0 || fclose(f) != 0) {
    perror(path);
    exit(2);
  }
}

static void write_test_config(void) {
  char body[256];
  char tmpl[] = "/tmp/haskoki-proof-XXXXXX";
  int fd = mkstemp(tmpl);
  if (fd < 0) {
    perror("mkstemp");
    exit(2);
  }
  close(fd);
  snprintf(g_cfg, sizeof(g_cfg), "%s", tmpl);
  snprintf(g_live, sizeof(g_live), "%s.live", tmpl);
  snprintf(g_new, sizeof(g_new), "%s.new", tmpl);
  snprintf(body, sizeof(body),
           "schema_version = 1\n[control]\nfile = \"%s\"\n"
           "[trace]\nenabled = true\n", g_live);
  write_file(g_cfg, body);
}

/* The way the file is meant to be changed: a new file, renamed over. */
static void set_token(CK_SLOT_ID slot, const char *present) {
  char body[96];
  snprintf(body, sizeof(body), "[slot.%lu]\ntoken_present = %s\n", slot, present);
  write_file(g_new, body);
  if (rename(g_new, g_live) != 0) {
    perror("rename");
    exit(2);
  }
}

int main(int argc, char **argv) {
  void *handle;
  CK_C_GetFunctionList pGetList;
  CK_FUNCTION_LIST_PTR fns = 0;
  CK_RV rv;
  waiter_arg wa;
  pthread_t th;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }

  write_test_config();
  setenv("HASKOKI_CONFIG", g_cfg, 1);

  handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  CHECK(handle != 0, "dlopen module");
  if (!handle) {
    fprintf(stderr, "dlerror: %s\n", dlerror());
    return 1;
  }
  pGetList = (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
  CHECK(pGetList != 0, "dlsym C_GetFunctionList");
  if (!pGetList) {
    return 1;
  }

  rv = pGetList(&fns);
  CHECK(rv == CKR_OK && fns != 0, "C_GetFunctionList ok");
  rv = fns->C_Initialize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Initialize ok (rv=%lu)", rv);

  /* Discovery supplies the comparison identity. Startup is already present;
   * remove A and consume that indication before testing blocking reinsertion. */
  CK_SLOT_ID slots[16]; CK_ULONG slot_count = 16;
  rv = fns->C_GetSlotList(CK_TRUE, slots, &slot_count);
  CHECK(rv == CKR_OK && slot_count > 0, "discover logical slot-A");
  if (rv != CKR_OK || !slot_count) { fns->C_Finalize(NULL_PTR); return 1; }
  CK_SLOT_ID slot_a = slots[0];
  set_token(slot_a, "false");
  CK_SLOT_ID indication = 0xa5a5a5a5a5a5a5a5UL;
  rv = fns->C_WaitForSlotEvent(CKF_DONT_BLOCK, &indication, NULL_PTR);
  CHECK(rv == CKR_OK && indication == slot_a, "initial removal event is slot-A");
  CK_SLOT_INFO slot_info;
  rv = fns->C_GetSlotInfo(slot_a, &slot_info);
  CHECK(rv == CKR_OK && slot_info.flags == CKF_REMOVABLE_DEVICE,
        "removal query agrees with event");
  CK_ULONG present = 0;
  rv = fns->C_GetSlotList(CK_TRUE, NULL_PTR, &present);
  CHECK(rv == CKR_OK && present + 1 == slot_count, "removed slot absent from filtered list");
  if (g_failures) { fns->C_Finalize(NULL_PTR); return 1; }

  memset(&wa, 0, sizeof(wa));
  atomic_init(&wa.done, 0);
  if (pthread_mutex_init(&wa.mutex, NULL) || pthread_cond_init(&wa.ready, NULL)) return 2;
  wa.fn = fns->C_WaitForSlotEvent;
  CHECK(wa.fn != 0, "table carries C_WaitForSlotEvent");
  if (pthread_create(&th, 0, waiter_thread, &wa) != 0) return 2;
  struct timespec until;
  clock_gettime(CLOCK_REALTIME, &until); until.tv_sec += 10;
  pthread_mutex_lock(&wa.mutex);
  while (!wa.started) {
    if (pthread_cond_timedwait(&wa.ready, &wa.mutex, &until)) {
      pthread_mutex_unlock(&wa.mutex); fns->C_Finalize(NULL_PTR); return 2;
    }
  }
  pthread_mutex_unlock(&wa.mutex);
  /* This acknowledges native entry preparation, not Haskell STM admission.
   * The real transition below remains pending until one waiter consumes it. */
  set_token(slot_a, "true"); /* no call here: the waiter itself looks */
  clock_gettime(CLOCK_REALTIME, &until); until.tv_sec += 10;
  if (pthread_timedjoin_np(th, NULL, &until)) { fns->C_Finalize(NULL_PTR); return 2; }
  CHECK(atomic_load(&wa.done) == 1, "waiter returned");
  CHECK(wa.rv == CKR_OK, "waiter woke with CKR_OK (rv=%lu)", wa.rv);
  CHECK(wa.slot == slot_a, "waiter reports discovered slot-A");
  rv = fns->C_GetSlotInfo(slot_a, &slot_info);
  CHECK(rv == CKR_OK && slot_info.flags == (CKF_REMOVABLE_DEVICE | CKF_TOKEN_PRESENT),
        "insertion query agrees with event");
  rv = fns->C_GetSlotList(CK_TRUE, NULL_PTR, &present);
  CHECK(rv == CKR_OK && present == slot_count, "inserted slot restored to filtered list");
  pthread_cond_destroy(&wa.ready); pthread_mutex_destroy(&wa.mutex);

  /* DON'T_BLOCK with an empty queue: immediate NO_EVENT. */
  {
    CK_SLOT_ID s = 0xDEADu;
    rv = fns->C_WaitForSlotEvent(CKF_DONT_BLOCK, &s, NULL_PTR);
    CHECK(rv == CKR_NO_EVENT, "dont-block empty -> NO_EVENT (rv=%lu)", rv);
  }

  /* A refused control file is reported in the trace; the driver looks. */
  write_file(g_live, "nonsense = 1\n");
  CK_INFO info;
  rv = fns->C_GetInfo(&info);
  CHECK(rv == CKR_OK, "a refused control file changes nothing (rv=%lu)", rv);

  rv = fns->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok (rv=%lu)", rv);

  unlink(g_cfg);
  unlink(g_live);
  dlclose(handle);

  if (g_failures == 0) {
    printf("PASS: control_events (%s)\n", argv[1]);
    return 0;
  }
  printf("FAIL: control_events (%d failures)\n", g_failures);
  return 1;
}
