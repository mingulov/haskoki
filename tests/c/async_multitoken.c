/* tests/c/async_multitoken.c - multi-token SQLite digest recovery proof.
 *
 * Standard PKCS#11 3.2 surface (direct dlopen only; the proxy refuses
 * handoff). Hermetic self-written 2-token catalog (labels
 * "haskoki-demo"/"haskoki-ops", pinned token_ids ["1","2"], SQLite in
 * the runner's directory, trace off).
 *
 * Modes (each a separate OS process; the runner hands pids over stdout):
 *
 *   A <so> <dir>   - init; async digest "abc" on slot 0 ("haskoki-demo"),
 *                     "def" on slot 1 ("haskoki-ops"); GetID both; print
 *                     "PID0=<id> PID1=<id>"; finalize; exit.
 *   B <so> <dir> <pid0> <pid1>
 *                   - init the same store; fresh async sessions; a
 *                     wrong-token join is refused without consumption;
 *                     each id joins on its own token and delivers its
 *                     KAT exactly once; rejoin and short joins refuse.
 *   C <so> <dir>   - competing joiners: forks BEFORE dlopen (fork
 *                     safety: no provider state exists yet), parent and
 *                     child each dlopen and initialize independently.
 *                     Parent detaches on slot 0; pipe ordering hands the
 *                     id to the child, which joins first and wins; the
 *                     parent's join refuses while the claim is held, and
 *                     reports the terminal fate after delivery.
 *   D <so> <dir>   - cancel and reinit isolation: detach on both slots;
 *                     cancel slot 0's detached job (its join reports
 *                     canceled); reinitialize slot 1 (its detached job
 *                     is gone while slot 0's survivor still joins and
 *                     delivers); a fresh post-reinit detach on slot 1
 *                     joins normally.
 *
 * Only discovery is resolved by symbol name. No provider header,
 * generated layout, private trampoline, or numeric handle serves as
 * an oracle. Exit status: 0 iff every check passes.
 */

#define _POSIX_C_SOURCE 200809L

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static CK_FUNCTION_LIST_3_2 *api;
static void *module;
static unsigned failures;
static unsigned assertions;

static const CK_BYTE kAbc[32] = {
  0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
  0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
  0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
  0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};
static const CK_BYTE kDef[32] = {
  0xcb, 0x83, 0x79, 0xac, 0x20, 0x98, 0xaa, 0x16,
  0x50, 0x29, 0xe3, 0x93, 0x8a, 0x51, 0xda, 0x0b,
  0xce, 0xcf, 0xc0, 0x08, 0xfd, 0x67, 0x95, 0xf4,
  0x01, 0x17, 0x86, 0x47, 0xf9, 0x6c, 0x5b, 0x34
};

static CK_UTF8CHAR digest_name[] = "C_Digest";

static const char *rv_name(CK_RV rv) {
  switch (rv) {
  case CKR_OK: return "CKR_OK";
  case CKR_ARGUMENTS_BAD: return "CKR_ARGUMENTS_BAD";
  case CKR_BUFFER_TOO_SMALL: return "CKR_BUFFER_TOO_SMALL";
  case CKR_FUNCTION_CANCELED: return "CKR_FUNCTION_CANCELED";
  case CKR_GENERAL_ERROR: return "CKR_GENERAL_ERROR";
  case CKR_OPERATION_ACTIVE: return "CKR_OPERATION_ACTIVE";
  case CKR_OPERATION_NOT_INITIALIZED: return "CKR_OPERATION_NOT_INITIALIZED";
  case CKR_PENDING: return "CKR_PENDING";
  case CKR_SAVED_STATE_INVALID: return "CKR_SAVED_STATE_INVALID";
  case CKR_SESSION_HANDLE_INVALID: return "CKR_SESSION_HANDLE_INVALID";
  case CKR_STATE_UNSAVEABLE: return "CKR_STATE_UNSAVEABLE";
  default: return "CKR_UNEXPECTED";
  }
}

static void check(const char *entry, const char *leg, int cond) {
  ++assertions;
  if (!cond) {
    printf("mt:%s/%s/3.2 check=FAIL\n", entry, leg);
    ++failures;
  }
}

static int expect_rv(const char *entry, const char *leg, CK_RV got, CK_RV want) {
  ++assertions;
  printf("mt:%s/%s/3.2 rv=%s(0x%lx) expected=%s(0x%lx)\n",
         entry, leg, rv_name(got), got, rv_name(want), want);
  if (got != want) ++failures;
  return got == want;
}

typedef struct {
  CK_BYTE prefix[16], bytes[32], tail[16];
  CK_ULONG length;
} Output;

typedef struct {
  CK_BYTE prefix[16];
  CK_ASYNC_DATA data;
  CK_BYTE tail[16];
} Result;

static int all_a5(const CK_BYTE *p, size_t n) {
  for (size_t i = 0; i < n; ++i)
    if (p[i] != 0xa5) return 0;
  return 1;
}

static void reset_output(Output *output, CK_ULONG capacity) {
  memset(output, 0xa5, sizeof(*output));
  output->length = capacity;
}

static void same_output(const char *entry, const char *leg,
                        const Output *got, const Output *before) {
  check(entry, leg, memcmp(got, before, sizeof(*got)) == 0);
}

static void reset_result(Result *result, CK_BYTE *incoming) {
  memset(result, 0xa5, sizeof(*result));
  result->data.ulVersion = 0;
  result->data.pValue = incoming;
  result->data.ulValue = 0;
  result->data.hObject = 0;
  result->data.hAdditionalObject = 0;
}

static void fail(const char *leg) {
  printf("mt:fixture/%s/3.2 check=FAIL\n", leg);
  ++failures;
  printf("mt:summary/%s/3.2 assertions=%u failures=%u\n",
         leg, assertions, failures);
  exit(1);
}

static void write_config(const char *dir) {
  char cfg[4096], db[4096];
  snprintf(cfg, sizeof(cfg), "%s/mt.toml", dir);
  snprintf(db, sizeof(db), "%s/jobs.db", dir);
  FILE *f = fopen(cfg, "w");
  if (!f) {
    perror("fopen config");
    exit(2);
  }
  fprintf(f,
          "schema_version = 1\n"
          "[storage]\n"
          "kind = \"sqlite\"\n"
          "path = \"%s\"\n"
          "[trace]\n"
          "enabled = false\n"
          "[tokens]\n"
          "labels = [\"haskoki-demo\", \"haskoki-ops\"]\n"
          "so_pins = [\"5678\", \"6789\"]\n"
          "user_pins = [\"1234\", \"2345\"]\n"
          "token_ids = [\"1\", \"2\"]\n",
          db);
  if (fclose(f) != 0) {
    perror("fclose config");
    exit(2);
  }
  if (setenv("HASKOKI_CONFIG", cfg, 1) != 0) {
    perror("setenv");
    exit(2);
  }
}

static void load_and_init(const char *so, const char *leg) {
  module = dlopen(so, RTLD_NOW | RTLD_LOCAL);
  if (!module) {
    fprintf(stderr, "mt:fixture/%s/3.2 %s\n", leg, dlerror());
    fail("load");
  }
  CK_C_GetInterface get_interface =
      (CK_C_GetInterface)dlsym(module, "C_GetInterface");
  if (!get_interface) fail("discovery-symbol");
  CK_VERSION requested = {3, 2}, actual = {0, 0};
  CK_INTERFACE_PTR interface = NULL;
  if (!expect_rv("C_GetInterface", leg,
                 get_interface(NULL, &requested, &interface, 0), CKR_OK))
    fail("discover");
  check("C_GetInterface", leg,
        interface != NULL && interface->pFunctionList != NULL);
  if (interface == NULL || interface->pFunctionList == NULL) fail("table");
  memcpy(&actual, interface->pFunctionList, sizeof(actual));
  check("C_GetInterface", leg, actual.major == 3 && actual.minor == 2);
  if (actual.major != 3 || actual.minor != 2) fail("version");
  api = interface->pFunctionList;
  check("fixture", "async-members-present",
        api->C_AsyncComplete && api->C_AsyncGetID && api->C_AsyncJoin);
  if (!expect_rv("C_Initialize", leg, api->C_Initialize(NULL), CKR_OK))
    fail("initialize");
}

/* Resolve the two slots by token label (blank-padded), never by position. */
static void resolve_slots(CK_SLOT_ID *demo, CK_SLOT_ID *ops, const char *leg) {
  CK_ULONG count = 0;
  if (!expect_rv("C_GetSlotList", leg,
                 api->C_GetSlotList(CK_TRUE, NULL, &count), CKR_OK) ||
      count != 2)
    fail("slot-count");
  CK_SLOT_ID slots[2];
  CK_ULONG capacity = 2;
  if (!expect_rv("C_GetSlotList", leg,
                 api->C_GetSlotList(CK_TRUE, slots, &capacity), CKR_OK))
    fail("slot-list");
  *demo = 0;
  *ops = 0;
  for (unsigned i = 0; i < 2; ++i) {
    CK_TOKEN_INFO info;
    if (!expect_rv("C_GetTokenInfo", leg,
                   api->C_GetTokenInfo(slots[i], &info), CKR_OK))
      fail("token-info");
    if (memcmp(info.label, "haskoki-demo", 12) == 0) *demo = slots[i];
    if (memcmp(info.label, "haskoki-ops", 11) == 0 &&
        (info.label[11] == ' ' || info.label[11] == '\0')) *ops = slots[i];
  }
  /* After a reinit the ops slot carries its new label; fall back to the
   * non-demo slot so later phases keep working. */
  if (*ops == 0) {
    for (unsigned i = 0; i < 2; ++i)
      if (slots[i] != *demo) *ops = slots[i];
  }
  check("C_GetTokenInfo", leg, *demo != *ops);
  if (*demo == *ops) fail("slot-identity");
}

static CK_SESSION_HANDLE open_async(CK_SLOT_ID slot, const char *leg) {
  CK_SESSION_HANDLE session = 0;
  if (!expect_rv("C_OpenSession", leg,
                 api->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION |
                                          CKF_ASYNC_SESSION,
                                    NULL, NULL, &session),
                 CKR_OK))
    fail("open-session");
  return session;
}

static void close_session(CK_SESSION_HANDLE session, const char *leg) {
  expect_rv("C_CloseSession", leg, api->C_CloseSession(session), CKR_OK);
}

static void finalize(const char *leg) {
  expect_rv("C_Finalize", leg, api->C_Finalize(NULL), CKR_OK);
  printf("mt:summary/%s/3.2 assertions=%u failures=%u\n",
         leg, assertions, failures);
}

/* Submit an attached digest; the caller finalizes or completes it. */
static void submit(CK_SESSION_HANDLE session, const CK_BYTE *input,
                   CK_ULONG n, Output *output, const char *leg) {
  CK_MECHANISM mechanism = {CKM_SHA256, NULL, 0};
  reset_output(output, 32);
  Output before = *output;
  expect_rv("C_DigestInit", leg,
            api->C_DigestInit(session, &mechanism), CKR_OK);
  expect_rv("C_Digest", leg,
            api->C_Digest(session, (CK_BYTE_PTR)input, n, output->bytes,
                          &output->length),
            CKR_PENDING);
  same_output("C_Digest", leg, output, &before);
}

static CK_ULONG detach(CK_SESSION_HANDLE session, const char *leg) {
  CK_ULONG id = 0xa5a5a5a5a5a5a5a5UL;
  expect_rv("C_AsyncGetID", leg,
            api->C_AsyncGetID(session, digest_name, &id), CKR_OK);
  check("C_AsyncGetID", leg, id != 0 && id != 0xa5a5a5a5a5a5a5a5UL);
  return id;
}

static void refuse_join(CK_SESSION_HANDLE session, CK_ULONG id,
                        CK_RV want, Output *output, const char *leg) {
  Output saved = *output;
  expect_rv("C_AsyncJoin", leg,
            api->C_AsyncJoin(session, digest_name, id, output->bytes, 32),
            want);
  same_output("C_AsyncJoin", leg, output, &saved);
}

/* Join and deliver exactly once against the expected KAT bytes. */
static void join_and_deliver(CK_SESSION_HANDLE session, CK_ULONG id,
                             Output *output, const CK_BYTE *want,
                             const char *leg) {
  Result result;
  reset_result(&result, NULL);
  Result before = result;
  Output saved = *output;
  char pending[128];
  snprintf(pending, sizeof(pending), "%s-pending", leg);
  expect_rv("C_AsyncJoin", leg,
            api->C_AsyncJoin(session, digest_name, id, output->bytes, 32),
            CKR_OK);
  expect_rv("C_AsyncComplete", pending,
            api->C_AsyncComplete(session, digest_name, &result.data),
            CKR_PENDING);
  check("C_AsyncComplete", pending,
        memcmp(&result, &before, sizeof(result)) == 0);
  same_output("C_AsyncComplete", pending, output, &saved);
  expect_rv("C_AsyncComplete", leg,
            api->C_AsyncComplete(session, digest_name, &result.data), CKR_OK);
  printf("mt:C_AsyncComplete/%s/3.2 length=%lu expected=32\n",
         leg, result.data.ulValue);
  check("C_AsyncComplete", leg,
        result.data.ulVersion == 0 && result.data.pValue == output->bytes &&
        result.data.ulValue == 32 && result.data.hObject == 0 &&
        result.data.hAdditionalObject == 0);
  check("C_AsyncComplete", leg,
        memcmp(output->bytes, want, 32) == 0 &&
        all_a5(output->prefix, sizeof(output->prefix)) &&
        all_a5(output->tail, sizeof(output->tail)));
}

/* Process A: detach one digest per token, then exit without completing. */
static int run_a(const char *so, const char *dir) {
  CK_SLOT_ID demo, ops;
  write_config(dir);
  load_and_init(so, "A-init");
  resolve_slots(&demo, &ops, "A-slots");
  CK_SESSION_HANDLE s0 = open_async(demo, "A-session-0");
  CK_SESSION_HANDLE s1 = open_async(ops, "A-session-1");
  Output o0, o1;
  static const CK_BYTE abc[] = {'a', 'b', 'c'};
  static const CK_BYTE def[] = {'d', 'e', 'f'};
  submit(s0, abc, sizeof(abc), &o0, "A-submit-0");
  submit(s1, def, sizeof(def), &o1, "A-submit-1");
  CK_ULONG pid0 = detach(s0, "A-detach-0");
  CK_ULONG pid1 = detach(s1, "A-detach-1");
  check("C_AsyncGetID", "A-distinct", pid0 != pid1);
  close_session(s0, "A-close-0");
  close_session(s1, "A-close-1");
  finalize("A");
  if (failures) return 1;
  printf("PID0=%lu PID1=%lu\n", pid0, pid1);
  printf("PASS: async_multitoken A (%u checks)\n", assertions);
  return 0;
}

/* Process B: resume each id on its own token; wrong-token joins refuse
 * without consumption. */
static int run_b(const char *so, const char *dir, CK_ULONG pid0, CK_ULONG pid1) {
  CK_SLOT_ID demo, ops;
  write_config(dir);
  load_and_init(so, "B-init");
  resolve_slots(&demo, &ops, "B-slots");
  CK_SESSION_HANDLE s0 = open_async(demo, "B-session-0");
  CK_SESSION_HANDLE s1 = open_async(ops, "B-session-1");
  Output o0, o1;
  reset_output(&o0, 32);
  reset_output(&o1, 32);
  /* Wrong-token joins are unknown to the other token. */
  refuse_join(s1, pid0, CKR_SAVED_STATE_INVALID, &o1, "B-cross-0-on-1");
  refuse_join(s0, pid1, CKR_SAVED_STATE_INVALID, &o0, "B-cross-1-on-0");
  /* Unknown ids and short storage refuse without effect. */
  refuse_join(s0, pid0 + 1000, CKR_SAVED_STATE_INVALID, &o0, "B-unknown");
  {
    Output saved = o0;
    expect_rv("C_AsyncJoin", "B-short",
              api->C_AsyncJoin(s0, digest_name, pid0, o0.bytes, 8),
              CKR_BUFFER_TOO_SMALL);
    same_output("C_AsyncJoin", "B-short", &o0, &saved);
  }
  /* Each id still joins on its own token and delivers its own KAT. */
  join_and_deliver(s0, pid0, &o0, kAbc, "B-resume-0");
  join_and_deliver(s1, pid1, &o1, kDef, "B-resume-1");
  /* Delivered ids report their terminal fate, not active. */
  refuse_join(s0, pid0, CKR_ARGUMENTS_BAD, &o0, "B-rejoin-0");
  refuse_join(s1, pid1, CKR_ARGUMENTS_BAD, &o1, "B-rejoin-1");
  close_session(s0, "B-close-0");
  close_session(s1, "B-close-1");
  finalize("B");
  if (failures) return 1;
  printf("PASS: async_multitoken B (%u checks)\n", assertions);
  return 0;
}

/* Competing joiners over two pipes (no sleeps): one line per turn,
 * each side blocking on the other's line. */
static void pipe_write(int fd, const char *line) {
  size_t n = strlen(line);
  if (write(fd, line, n) != (ssize_t)n) {
    perror("pipe write");
    exit(2);
  }
}

static void pipe_read_line(int fd, char *buf, size_t cap) {
  size_t n = 0;
  while (n + 1 < cap) {
    ssize_t r = read(fd, buf + n, 1);
    if (r != 1) {
      perror("pipe read");
      exit(2);
    }
    if (buf[n] == '\n') {
      buf[n + 1] = '\0';
      return;
    }
    ++n;
  }
  fprintf(stderr, "pipe line too long\n");
  exit(2);
}

/* Parent side: detach, hand the id over, lose the race, then observe
 * the terminal fate. */
static int run_c_parent(const char *so, const char *dir, int wfd, int rfd,
                        pid_t child) {
  CK_SLOT_ID demo, ops;
  char line[64];
  write_config(dir);
  load_and_init(so, "C-parent-init");
  resolve_slots(&demo, &ops, "C-parent-slots");
  CK_SESSION_HANDLE s0 = open_async(demo, "C-parent-session");
  Output out;
  static const CK_BYTE abc[] = {'a', 'b', 'c'};
  submit(s0, abc, sizeof(abc), &out, "C-parent-submit");
  CK_ULONG pid = detach(s0, "C-parent-detach");
  snprintf(line, sizeof(line), "%lu\n", pid);
  pipe_write(wfd, line);
  /* The child joins first and holds the claim; our join refuses. */
  pipe_read_line(rfd, line, sizeof(line));
  check("pipe", "C-parent-joined", strcmp(line, "joined\n") == 0);
  reset_output(&out, 32);
  refuse_join(s0, pid, CKR_OPERATION_ACTIVE, &out, "C-parent-competing");
  pipe_write(wfd, "competed\n");
  /* After the child delivers, the id reports terminal, not active. */
  pipe_read_line(rfd, line, sizeof(line));
  check("pipe", "C-parent-done", strcmp(line, "done\n") == 0);
  refuse_join(s0, pid, CKR_ARGUMENTS_BAD, &out, "C-parent-terminal");
  close_session(s0, "C-parent-close");
  finalize("C-parent");
  int status = 0;
  if (waitpid(child, &status, 0) != child) {
    perror("waitpid");
    return 1;
  }
  check("waitpid", "C-child-exit",
        WIFEXITED(status) && WEXITSTATUS(status) == 0);
  if (failures) return 1;
  printf("PASS: async_multitoken C parent (%u checks)\n", assertions);
  return 0;
}

/* Child side: join first (win), hold the claim across the parent's
 * attempt, then deliver. */
static int run_c_child(const char *so, const char *dir, int wfd, int rfd) {
  CK_SLOT_ID demo, ops;
  char line[64];
  CK_ULONG pid = 0;
  pipe_read_line(rfd, line, sizeof(line));
  if (sscanf(line, "%lu", &pid) != 1 || pid == 0) {
    fprintf(stderr, "child: bad pid line %s\n", line);
    return 1;
  }
  write_config(dir);
  load_and_init(so, "C-child-init");
  resolve_slots(&demo, &ops, "C-child-slots");
  CK_SESSION_HANDLE s0 = open_async(demo, "C-child-session");
  Output out;
  reset_output(&out, 32);
  Result result;
  reset_result(&result, NULL);
  expect_rv("C_AsyncJoin", "C-child-join",
            api->C_AsyncJoin(s0, digest_name, pid, out.bytes, 32), CKR_OK);
  pipe_write(wfd, "joined\n");
  pipe_read_line(rfd, line, sizeof(line));
  check("pipe", "C-child-competed", strcmp(line, "competed\n") == 0);
  expect_rv("C_AsyncComplete", "C-child-pending",
            api->C_AsyncComplete(s0, digest_name, &result.data), CKR_PENDING);
  expect_rv("C_AsyncComplete", "C-child-deliver",
            api->C_AsyncComplete(s0, digest_name, &result.data), CKR_OK);
  check("C_AsyncComplete", "C-child-kat",
        result.data.ulValue == 32 &&
        memcmp(out.bytes, kAbc, 32) == 0);
  close_session(s0, "C-child-close");
  finalize("C-child");
  pipe_write(wfd, "done\n");
  if (failures) return 1;
  printf("PASS: async_multitoken C child (%u checks)\n", assertions);
  return 0;
}

/* Mode C forks BEFORE dlopen: neither side inherits provider state. */
static int run_c(const char *so, const char *dir) {
  int p2c[2], c2p[2];
  if (pipe(p2c) != 0 || pipe(c2p) != 0) {
    perror("pipe");
    return 2;
  }
  fflush(NULL);
  pid_t child = fork();
  if (child < 0) {
    perror("fork");
    return 2;
  }
  if (child == 0) {
    close(p2c[1]);
    close(c2p[0]);
    int rc = run_c_child(so, dir, c2p[1], p2c[0]);
    close(p2c[0]);
    close(c2p[1]);
    /* Flush before _exit so the child's report is not lost; the
     * parent's waitpid observes the exit status. */
    fflush(NULL);
    _exit(rc);
  }
  close(p2c[0]);
  close(c2p[1]);
  int rc = run_c_parent(so, dir, p2c[1], c2p[0], child);
  close(p2c[1]);
  close(c2p[0]);
  return rc;
}

/* Process D: cancel one token's detached job, reinitialize the other,
 * and prove the survivor is unaffected. */
static int run_d(const char *so, const char *dir) {
  CK_SLOT_ID demo, ops;
  write_config(dir);
  load_and_init(so, "D-init");
  resolve_slots(&demo, &ops, "D-slots");
  CK_SESSION_HANDLE s0 = open_async(demo, "D-session-0");
  CK_SESSION_HANDLE s1 = open_async(ops, "D-session-1");
  Output o0, o1;
  static const CK_BYTE abc[] = {'a', 'b', 'c'};
  static const CK_BYTE def[] = {'d', 'e', 'f'};
  submit(s0, abc, sizeof(abc), &o0, "D-submit-0");
  submit(s1, def, sizeof(def), &o1, "D-submit-1");
  CK_ULONG pid0 = detach(s0, "D-detach-0");
  CK_ULONG pid1 = detach(s1, "D-detach-1");
  /* Canceling slot 0's detached job resolves it canceled; the join
   * reports the winner instead of delivering. */
  expect_rv("C_SessionCancel", "D-cancel",
            api->C_SessionCancel(s0, CKF_DIGEST), CKR_OK);
  refuse_join(s0, pid0, CKR_FUNCTION_CANCELED, &o0, "D-canceled");
  /* A survivor detached after the cancel rides out the other
   * token's reinitialization on its original session. */
  submit(s0, abc, sizeof(abc), &o0, "D-submit-survivor");
  CK_ULONG survivor = detach(s0, "D-detach-survivor");
  /* Reinit needs the slot's sessions closed first. */
  close_session(s1, "D-close-pre-reinit");
  {
    CK_UTF8CHAR label[32];
    memset(label, ' ', sizeof(label));
    memcpy(label, "haskoki-ops2", 12);
    expect_rv("C_InitToken", "D-reinit",
              api->C_InitToken(ops, (CK_UTF8CHAR_PTR)"6789", 4, label),
              CKR_OK);
  }
  refuse_join(s0, pid1, CKR_SAVED_STATE_INVALID, &o0, "D-reinit-drops-1");
  CK_SESSION_HANDLE s1b = open_async(ops, "D-session-1b");
  refuse_join(s1b, pid1, CKR_SAVED_STATE_INVALID, &o1, "D-reinit-gone");
  join_and_deliver(s0, survivor, &o0, kAbc, "D-survivor");
  /* The reinitialized token detaches and rejoins normally again. */
  submit(s1b, def, sizeof(def), &o1, "D-submit-fresh");
  CK_ULONG fresh = detach(s1b, "D-detach-fresh");
  close_session(s1b, "D-close-1b");
  CK_SESSION_HANDLE s1c = open_async(ops, "D-session-1c");
  join_and_deliver(s1c, fresh, &o1, kDef, "D-fresh");
  close_session(s0, "D-close-0");
  close_session(s1c, "D-close-1c");
  finalize("D");
  if (failures) return 1;
  printf("PASS: async_multitoken D (%u checks)\n", assertions);
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 4) {
    fprintf(stderr, "usage: %s A|B|C|D <libhaskoki.so> <dir> [pid0 pid1]\n",
            argv[0]);
    return 2;
  }
  if (strcmp(argv[1], "A") == 0 && argc == 4) return run_a(argv[2], argv[3]);
  if (strcmp(argv[1], "B") == 0 && argc == 6) {
    CK_ULONG pid0 = 0, pid1 = 0;
    if (sscanf(argv[4], "%lu", &pid0) != 1 ||
        sscanf(argv[5], "%lu", &pid1) != 1 || pid0 == 0 || pid1 == 0) {
      fprintf(stderr, "usage: %s B <so> <dir> <pid0> <pid1>\n", argv[0]);
      return 2;
    }
    return run_b(argv[2], argv[3], pid0, pid1);
  }
  if (strcmp(argv[1], "C") == 0 && argc == 4) return run_c(argv[2], argv[3]);
  if (strcmp(argv[1], "D") == 0 && argc == 4) return run_d(argv[2], argv[3]);
  fprintf(stderr, "unknown mode %s\n", argv[1]);
  return 2;
}
