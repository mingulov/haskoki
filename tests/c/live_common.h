/* tests/c/live_common.h -- what the live-control race drivers share: a
 * config whose [control] file the driver rewrites while a delayed call
 * is in flight, the loaded module with its first slot, and the verdict.
 * Include after "pkcs11.h" and define g_failures; CHECK comes from
 * prelude.h. */
#ifndef HASKOKI_LIVE_COMMON_H
#define HASKOKI_LIVE_COMMON_H

#include "prelude.h"

struct live {
  char cfg[64], rules[80]; /* config file and [control] file */
  void *handle;
  CK_FUNCTION_LIST_PTR fns;
  CK_SLOT_ID slot;
};

static inline void write_file(const char *path, const char *text) {
  FILE *f = fopen(path, "w");
  if (!f || fputs(text, f) < 0 || fclose(f) != 0) {
    perror(path);
    exit(2);
  }
}

/* One size query of the mechanism list, for a thread of its own. */
typedef struct query_arg {
  CK_C_GetMechanismList fn;
  CK_SLOT_ID slot;
  CK_RV rv;
} query_arg;

static inline void *query_thread(void *arg) {
  query_arg *qa = (query_arg *)arg;
  CK_ULONG count = 0;
  qa->rv = qa->fn(qa->slot, NULL_PTR, &count);
  return 0;
}

/* Write both files, load the module, initialize and pick a slot.
 * Returns 0, else the driver's exit code. */
static inline int live_begin(struct live *l, const char *so, const char *tag,
                             const char *rules) {
  char tmpl[64], body[256];
  CK_C_GetFunctionList pGetList;
  CK_SLOT_ID slots[16];
  CK_ULONG slot_count = 16;
  CK_RV rv;
  snprintf(tmpl, sizeof(tmpl), "/tmp/haskoki-%s-XXXXXX", tag);
  int fd = mkstemp(tmpl);
  if (fd < 0) {
    perror("mkstemp");
    return 2;
  }
  close(fd);
  snprintf(l->cfg, sizeof(l->cfg), "%s", tmpl);
  snprintf(l->rules, sizeof(l->rules), "%s.live", tmpl);
  snprintf(body, sizeof(body),
           "schema_version = 1\n[control]\nfile = \"%s\"\n"
           "[trace]\nenabled = true\n",
           l->rules);
  write_file(l->cfg, body);
  setenv("HASKOKI_CONFIG", l->cfg, 1);
  write_file(l->rules, rules);

  l->handle = dlopen(so, RTLD_NOW | RTLD_LOCAL);
  CHECK(l->handle != 0, "dlopen module");
  if (!l->handle) {
    fprintf(stderr, "dlerror: %s\n", dlerror());
    return 1;
  }
  pGetList = (CK_C_GetFunctionList)dlsym(l->handle, "C_GetFunctionList");
  CHECK(pGetList != 0, "dlsym C_GetFunctionList");
  if (!pGetList) {
    return 1;
  }

  l->fns = 0;
  rv = pGetList(&l->fns);
  CHECK(rv == CKR_OK && l->fns != 0, "C_GetFunctionList ok");
  rv = l->fns->C_Initialize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Initialize ok (rv=%lu)", rv);

  rv = l->fns->C_GetSlotList(CK_TRUE, slots, &slot_count);
  CHECK(rv == CKR_OK && slot_count > 0, "discover one slot");
  if (rv != CKR_OK || !slot_count) {
    l->fns->C_Finalize(NULL_PTR);
    return 1;
  }
  l->slot = slots[0];
  return 0;
}

/* Finalize, remove the files and print the verdict; returns the exit
 * code. */
static inline int live_end(struct live *l, const char *name, const char *so) {
  CK_RV rv = l->fns->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok (rv=%lu)", rv);

  unlink(l->cfg);
  unlink(l->rules);
  dlclose(l->handle);

  if (g_failures == 0) {
    printf("PASS: %s (%s)\n", name, so);
    return 0;
  }
  printf("FAIL: %s (%d failures)\n", name, g_failures);
  return 1;
}

#endif /* HASKOKI_LIVE_COMMON_H */
