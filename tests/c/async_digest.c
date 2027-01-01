/* async_digest.c: digest phases (guards, attached fields, sync controls, refusals, churn, completers, matrices) (split of async_routed.c, verbatim;
 * the driver calls the phase entries in the original positions).
 */
#define _GNU_SOURCE
#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
#include "pkcs11.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include "async_routed.h"

void guards_and_names(void) {  CK_SESSION_HANDLE session = fixture_session(1);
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

void attached_fields(void) {  unsigned before = failures;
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

void synchronous_controls(void) {  CK_BYTE input[] = {'a', 'b', 'c'};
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

void occupied_and_classic_refusals(void) {  CK_BYTE input[] = {'x', 'y', 'z'};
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

void memory_no_store(void) {  CK_SESSION_HANDLE session = fixture_session(1);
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

void cancellations(void) {  for (unsigned mode = 0; mode < 3; ++mode) {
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

/* The provider holds eight open jobs; a ninth submit is refused and the
 * eight keep running. */
void job_table_full(void) {
  CK_BYTE input[] = {'a', 'b', 'c'};
  CK_SESSION_HANDLE sessions[9];
  Output outputs[9];
  Result result;
  unsigned open = 0;
  while (open < 8) {
    sessions[open] = fixture_session(1);
    if (!submit(sessions[open], &outputs[open], 32, "table-fill")) {
      ++open;
      goto done;
    }
    ++open;
  }
  sessions[open] = fixture_session(1);
  reset_output(&outputs[open], 32);
  if (digest_init(sessions[open], "table-ninth")) {
    expect_rv("C_Digest", "table-ninth",
        api->C_Digest(sessions[open], input, sizeof(input), outputs[open].bytes,
                      &outputs[open].length), CKR_HOST_MEMORY);
    clean_output("C_Digest", "table-ninth-not-written", &outputs[open], 32);
  }
  ++open;
  for (unsigned i = 0; i < 8; ++i) {
    reset_result(&result, NULL);
    complete_pair(sessions[i], &outputs[i], &result, "table-held");
  }
done:
  while (open > 0) fixture_close(sessions[--open]);
}

/* Workers do not print or modify shared assertion counters. The coordinator
 * joins them, then normalizes winner/loser labels independently of scheduling. */
void *completer_thread(void *argument) {  Completer *worker = argument;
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

void session_churn(void) {  /* Retirement accounting: repeated async open/submit/close churn must keep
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

void concurrent_completers(void) {  CK_SESSION_HANDLE session = fixture_session(1);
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

void selector_pages(void) {  size_t page_size;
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

void pending_polls_matrix(void) {  static const unsigned counts[] = {0, 1, 3};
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

void sqlite_join_matrix(void) {  CK_SESSION_HANDLE source = fixture_session(1);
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

void sqlite_join_effect_matrix(void) {  /* A submit-time live report rides the detached record: whoever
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

void sqlite_join_flip_matrix(void) {  /* A submit-time flip rides the record the same way: the joined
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

void actual_output_capacity(void) {  CK_SESSION_HANDLE source = fixture_session(1);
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

void race_submit_phase(void) {  /* Concurrent submits under a flip rule must never lose a live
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

void digest_logout_retires(void) {  /* A terminal completion retires the digest operation too, like the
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

