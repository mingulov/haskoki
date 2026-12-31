/* async_sign.c: attached-sign phases plus the sign helpers (split of async_routed.c, verbatim;
 * the driver calls the phase entries in the original positions).
 */
#define _GNU_SOURCE
#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
#include "pkcs11.h"

#include <stdio.h>
#include <string.h>
#include "async_routed.h"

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

CK_OBJECT_HANDLE sign_import_hmac(CK_SESSION_HANDLE session,                                         CK_BBOOL marked, const char *leg) {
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

int sign_init(CK_SESSION_HANDLE session, CK_MECHANISM_TYPE mech,                     CK_OBJECT_HANDLE key, const char *leg) {
  CK_MECHANISM mechanism = { mech, NULL, 0 };
  return expect_rv("C_SignInit", leg,
                   api->C_SignInit(session, &mechanism, key), CKR_OK);
}

int sign_submit(CK_SESSION_HANDLE session, CK_MECHANISM_TYPE mech,                       CK_OBJECT_HANDLE key, SigOutput *output,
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

void sign_complete_pair(CK_SESSION_HANDLE session, SigOutput *output,                               Result *result, CK_ULONG tag, const char *leg) {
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

void refuse_sign_complete(CK_SESSION_HANDLE session, CK_UTF8CHAR *name,                                 CK_RV want, SigOutput *output,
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

void sign_hmac_attached(void) {  CK_SESSION_HANDLE session = fixture_session(1);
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

void sign_sizing_and_sync_controls(void) {  CK_BYTE input[] = { 'a', 'b', 'c' };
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

void sign_rsa_attached(void) {  CK_SESSION_HANDLE session = fixture_session(1);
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

void sign_cancel_close_removal(void) {  /* Matching cancel prevents delivery; an unrelated selector does not. */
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

void sign_login_and_key_loss(void) {  /* A lost login fails completion without delivery or state repair. */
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

void sign_always_auth(void) {  CK_SESSION_HANDLE session = fixture_session(1);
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

void sign_cross_family_active(void) {  CK_BYTE input[] = { 'x', 'y', 'z' };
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

void sign_sqlite_unsaveable(void) {  CK_SESSION_HANDLE session = fixture_session(1);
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

