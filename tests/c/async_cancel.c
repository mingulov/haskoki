/* async_cancel.c: cancellation, cross-process, restart and rejoin phases (split of async_routed.c, verbatim;
 * the driver calls the phase entries in the original positions).
 */
#define _GNU_SOURCE
#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
#include "pkcs11.h"

#include <signal.h>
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
void hold_join(void) {  unsigned before = failures;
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
void cross_process_cancel_keeps_join(void) {  CK_SESSION_HANDLE source = fixture_session(1);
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
void live_set(const char *text) {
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
void protected_cancel_retries_refusal(void) {  CK_SESSION_HANDLE source = fixture_session(1);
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
void protected_cancel_joined(void) {  CK_SESSION_HANDLE source = fixture_session(1);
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
void protected_close_relinquishes(void) {  CK_SESSION_HANDLE source = fixture_session(1);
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
void protected_cancel_session_only(void) {  CK_SESSION_HANDLE session = fixture_session(1);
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
void protected_cancel_stale_terminal(void) {  CK_SESSION_HANDLE source = fixture_session(1);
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
void failed_write_cancel_retries_write(void) {  CK_SESSION_HANDLE source = fixture_session(1);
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

void joined_cancellation(void) {  for (unsigned completion_first = 0; completion_first < 2; ++completion_first) {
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

void detached_cancellation(void) {  /* Matching cancel after GetID prevents later delivery. */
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
void protected_rejoin(void) {  unsigned before = failures;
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

