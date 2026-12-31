/* consumer_live_control.c - one client process, one loaded module, and a
 * control file that changes under it (docs/live-control.md).
 *
 * Every effect is driven the way a client test would drive it: the
 * module stays loaded, sessions stay open, and only the file changes.
 * Nothing here measures time: a delayed call is only expected to be
 * served.
 *
 * Usage: consumer_live_control /path/to/libhaskoki.so [RULE FOR A CHILD]
 * HASKOKI_LIVE_DIR names the directory for the files; behind a proxy the
 * daemon was started with the haskoki.toml in it.
 */
#define _GNU_SOURCE
#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_failures = 0;

#define CHECK(cond, ...)                              \
  do {                                                \
    if (!(cond)) {                                    \
      printf("FAIL [%s:%d]: ", __FILE__, __LINE__);   \
      g_failures++;                                   \
    } else {                                          \
      printf("ok: ");                                 \
    }                                                 \
    printf(__VA_ARGS__);                              \
    printf("\n");                                     \
  } while (0)

static CK_FUNCTION_LIST_3_2 *g_api;
static CK_FUNCTION_LIST *g_api240;
static CK_SLOT_ID g_slot;
static int g_proxied; /* HASKOKI_LIVE_DIR is given */
static char g_dir[64], g_cfg[128], g_live[128], g_tmp[128], g_trace[128];

static void die(const char *what) {
  fprintf(stderr, "live control setup failed: %s\n", what);
  exit(2);
}

static void write_file(const char *path, const char *text) {
  FILE *f = fopen(path, "w");
  if (!f || fputs(text, f) < 0 || fclose(f) != 0) die(path);
}

/* The way the file is meant to be changed: a new file, renamed over. */
static void live(const char *text) {
  write_file(g_tmp, text);
  if (rename(g_tmp, g_live) != 0) die("rename");
}

static long g_trace_from; /* where the rows of this run begin */

static void setup(void) {
  char text[640];
  char pattern[] = "/tmp/haskoki-live-XXXXXX";
  const char *given = getenv("HASKOKI_LIVE_DIR");
  FILE *f;
  g_proxied = given != NULL;
  if (!given && !mkdtemp(pattern)) die("mkdtemp");
  snprintf(g_dir, sizeof(g_dir), "%s", given ? given : pattern);
  snprintf(g_cfg, sizeof(g_cfg), "%s/haskoki.toml", g_dir);
  snprintf(g_live, sizeof(g_live), "%s/live.toml", g_dir);
  snprintf(g_tmp, sizeof(g_tmp), "%s/live.new", g_dir);
  snprintf(g_trace, sizeof(g_trace), "%s/trace.jsonl", g_dir);
  snprintf(text, sizeof(text),
           "schema_version = 1\n"
           "[control]\nfile = \"%s\"\n"
           "[trace]\nenabled = true\npath = \"%s\"\n",
           g_live, g_trace);
  write_file(g_cfg, text);
  unlink(g_live);
  if (setenv("HASKOKI_CONFIG", g_cfg, 1) != 0) die("setenv");
  f = fopen(g_trace, "r"); /* a proxy daemon appends to an older one */
  if (f && fseek(f, 0, SEEK_END) == 0) g_trace_from = ftell(f);
  if (f) fclose(f);
}

static int trace_has(const char *text) {
  static char buf[1 << 20];
  size_t n;
  FILE *f = fopen(g_trace, "r");
  if (!f) return 0;
  n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  buf[n] = 0;
  return strstr(buf, text) != NULL;
}

/* Whether the trace has a row for this rule on this function. */
static int hit(const char *function, const char *rule) {
  char row[256];
  FILE *f = fopen(g_trace, "r");
  int found = 0;
  char line[1024];
  if (f) fseek(f, g_trace_from, SEEK_SET);
  snprintf(row, sizeof(row), "\"disposition\":\"rule\",\"reason\":\"%s\"", rule);
  while (f && !found && fgets(line, sizeof(line), f)) {
    char name[128];
    snprintf(name, sizeof(name), "\"function\":\"%s\"", function);
    found = strstr(line, row) != NULL && strstr(line, name) != NULL;
  }
  if (f) fclose(f);
  return found;
}

/* ---------- small client helpers ---------- */

static CK_RV open_session(CK_FLAGS flags, CK_SESSION_HANDLE *ph) {
  *ph = 0;
  return g_api->C_OpenSession(g_slot, CKF_SERIAL_SESSION | flags, NULL_PTR, NULL_PTR, ph);
}

static CK_RV session_alive(CK_SESSION_HANDLE h) {
  CK_SESSION_INFO info;
  return g_api->C_GetSessionInfo(h, &info);
}

static CK_RV token_flags(CK_FLAGS *flags) {
  CK_TOKEN_INFO info;
  CK_RV rv = g_api->C_GetTokenInfo(g_slot, &info);
  *flags = rv == CKR_OK ? info.flags : 0;
  return rv;
}

static CK_ULONG slots(CK_BBOOL present) {
  CK_ULONG n = 99;
  return g_api->C_GetSlotList(present, NULL_PTR, &n) == CKR_OK ? n : 99;
}

static CK_RV create_data(CK_SESSION_HANDLE h, CK_BBOOL token, CK_OBJECT_HANDLE *ph) {
  CK_OBJECT_CLASS klass = CKO_DATA;
  CK_BBOOL no = CK_FALSE;
  CK_ATTRIBUTE t[] = {{CKA_CLASS, &klass, sizeof(klass)},
                      {CKA_TOKEN, &token, sizeof(token)},
                      {CKA_PRIVATE, &no, sizeof(no)}};
  return g_api->C_CreateObject(h, t, 3, ph);
}

static CK_RV create_mac_key(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE *ph) {
  CK_OBJECT_CLASS klass = CKO_SECRET_KEY;
  CK_KEY_TYPE type = CKK_GENERIC_SECRET;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_BYTE value[32];
  CK_ATTRIBUTE t[] = {{CKA_CLASS, &klass, sizeof(klass)},
                      {CKA_KEY_TYPE, &type, sizeof(type)},
                      {CKA_TOKEN, &no, sizeof(no)},
                      {CKA_PRIVATE, &no, sizeof(no)},
                      {CKA_SIGN, &yes, sizeof(yes)},
                      {CKA_VALUE, value, sizeof(value)}};
  memset(value, 0x6b, sizeof(value));
  return g_api->C_CreateObject(h, t, 6, ph);
}

static CK_RV sign_init(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE key) {
  CK_MECHANISM m = {CKM_SHA256_HMAC, NULL_PTR, 0};
  return g_api->C_SignInit(h, &m, key);
}

static CK_RV sign(CK_SESSION_HANDLE h) {
  CK_BYTE data[] = "abc", mac[32];
  CK_ULONG n = sizeof(mac);
  return g_api->C_Sign(h, data, 3, mac, &n);
}

/* ---------- the effects ---------- */

/* A configured file that does not exist changes nothing. */
static void no_file(void) {
  CK_SESSION_HANDLE h;
  CK_OBJECT_HANDLE key = 0;
  CK_FLAGS flags;
  CHECK(slots(CK_TRUE) == 1, "no file: the token is there");
  CHECK(token_flags(&flags) == CKR_OK && (flags & CKF_WRITE_PROTECTED) == 0,
        "no file: not write-protected");
  CHECK(open_session(CKF_RW_SESSION, &h) == CKR_OK, "no file: read/write session");
  CHECK(create_mac_key(h, &key) == CKR_OK && sign_init(h, key) == CKR_OK &&
            sign(h) == CKR_OK,
        "no file: signing works");
  CHECK(g_api->C_CloseSession(h) == CKR_OK, "no file: close");
}

static void failures(void) {
  CK_SESSION_HANDLE h;
  CK_OBJECT_HANDLE key = 0;
  CK_BYTE r[8];
  CK_ULONG n = 0;
  CK_INFO info;
  CHECK(open_session(CKF_RW_SESSION, &h) == CKR_OK && create_mac_key(h, &key) == CKR_OK,
        "fail: client is set up");
  live("fail = [\"C_Sign:2:CKR_DEVICE_ERROR\", \"C_GetSlotList:*:CKR_GENERAL_ERROR\"]\n");
  CHECK(sign_init(h, key) == CKR_OK && sign(h) == CKR_OK, "fail: call 1 is served");
  CHECK(sign_init(h, key) == CKR_OK, "fail: next operation starts");
  CHECK(sign(h) == CKR_DEVICE_ERROR, "fail: call 2 fails with the named code");
  CHECK(sign(h) == CKR_OPERATION_NOT_INITIALIZED, "fail: the error ended the operation");
  CHECK(sign_init(h, key) == CKR_OK && sign(h) == CKR_OK, "fail: a new one is served");
  CHECK(g_api->C_GetSlotList(CK_FALSE, NULL_PTR, &n) == CKR_GENERAL_ERROR &&
            g_api240->C_GetSlotList(CK_FALSE, NULL_PTR, &n) == CKR_GENERAL_ERROR,
        "fail: * hits every call, through every function list");

  /* A new version of the file counts from the start again. */
  live("fail = [\"C_GenerateRandom:1:CKR_FUNCTION_FAILED\"] # again\n");
  CHECK(g_api->C_GenerateRandom(h, r, 8) == CKR_FUNCTION_FAILED &&
            g_api->C_GenerateRandom(h, r, 8) == CKR_OK,
        "fail: first call only");
  live("fail = [\"C_GenerateRandom:1:CKR_FUNCTION_FAILED\"]\n");
  CHECK(g_api->C_GenerateRandom(h, r, 8) == CKR_FUNCTION_FAILED,
        "fail: a new version starts a new count");

  /* Entries of each layout, implemented or not. */
  live("fail = [\"C_GetInfo:*:CKR_HOST_MEMORY\", \"C_CancelFunction:*:CKR_HOST_MEMORY\","
       " \"C_SessionCancel:*:CKR_HOST_MEMORY\", \"C_VerifySignatureFinal:*:CKR_HOST_MEMORY\","
       " \"C_AsyncGetID:*:CKR_VENDOR_DEFINED\"]\n");
  CHECK(g_api->C_GetInfo(&info) == CKR_HOST_MEMORY &&
            g_api240->C_GetInfo(&info) == CKR_HOST_MEMORY,
        "fail: C_GetInfo");
  CHECK(g_api->C_CancelFunction(h) == CKR_HOST_MEMORY, "fail: C_CancelFunction");
  CHECK(g_api->C_SessionCancel(h, 0) == CKR_HOST_MEMORY, "fail: C_SessionCancel");
  CHECK(g_api->C_VerifySignatureFinal(h) == CKR_HOST_MEMORY,
        "fail: C_VerifySignatureFinal");
  /* pkcs11-proxy-ng answers this one itself. */
  if (!g_proxied)
    CHECK(g_api->C_AsyncGetID(h, (CK_UTF8CHAR *)"C_Digest", &n) == CKR_VENDOR_DEFINED,
          "fail: C_AsyncGetID");

  if (unlink(g_live) != 0) die("unlink");
  CHECK(g_api->C_GetInfo(&info) == CKR_OK && slots(CK_FALSE) == 1,
        "fail: no file, no failures");
  CHECK(g_api->C_CloseSession(h) == CKR_OK, "fail: close");
}

/* The number and the function part of a rule, `report` and `output`. */
static void rules(void) {
  CK_SESSION_HANDLE h;
  CK_OBJECT_HANDLE key = 0, obj = 0;
  CK_BYTE data[] = "abc", right[32], mac[40];
  CK_ULONG n = 0, count = 0;
  CK_OBJECT_CLASS klass = CKO_DATA;
  CK_ATTRIBUTE only_data = {CKA_CLASS, &klass, sizeof(klass)};
  int i;
  CHECK(open_session(CKF_RW_SESSION, &h) == CKR_OK && create_mac_key(h, &key) == CKR_OK &&
            sign_init(h, key) == CKR_OK,
        "rules: client is set up");
  n = sizeof(right);
  if (g_api->C_Sign(h, data, 3, right, &n) != CKR_OK || n != 32) die("the right signature");

  live("fail = [\"C_GenerateR*:2-3:0x80000001\", \"C_GetSessionInfo:2-:0x30\"]\n");
  for (i = 1; i <= 4; i++) {
    CK_BYTE b[8];
    CK_RV rv = g_api->C_GenerateRandom(h, b, 8);
    CHECK(rv == (i == 2 || i == 3 ? 0x80000001UL : CKR_OK), "rules: 2-3, call %d", i);
    rv = session_alive(h);
    CHECK(rv == (i >= 2 ? CKR_DEVICE_ERROR : CKR_OK), "rules: 2-, call %d", i);
  }
  live("fail = [\"C_Sign*:2:CKR_DEVICE_ERROR\"]\n");
  CHECK(sign_init(h, key) == CKR_OK && sign(h) == CKR_DEVICE_ERROR && sign_init(h, key) == CKR_OK &&
            sign(h) == CKR_OK,
        "rules: C_Sign* counts C_SignInit and C_Sign together");
  CHECK(hit("C_Sign", "fail C_Sign*:2:CKR_DEVICE_ERROR, call 2") &&
            !hit("C_SignInit", "fail C_Sign*:2:CKR_DEVICE_ERROR, call 1"),
        "trace: the rule that fired");
  live("fail = [\"*:*:CKR_DEVICE_REMOVED\"]\n");
  CHECK(session_alive(h) == CKR_DEVICE_REMOVED && sign_init(h, key) == CKR_DEVICE_REMOVED,
        "rules: * is every function");

  live("report = [\"C_CreateObject:1:CKR_DEVICE_ERROR\", \"C_Verify:*:CKR_OK\"]\n");
  /* a token object: the proxy hides a session object that it did not see made */
  CHECK(create_data(h, CK_TRUE, &obj) == CKR_DEVICE_ERROR, "report: C_CreateObject answers an error");
  CHECK(g_api->C_FindObjectsInit(h, &only_data, 1) == CKR_OK &&
            g_api->C_FindObjects(h, &obj, 1, &count) == CKR_OK && count == 1 &&
            g_api->C_FindObjectsFinal(h) == CKR_OK,
        "report: and the object is there");
  CHECK(hit("C_CreateObject", "report C_CreateObject:1:CKR_DEVICE_ERROR, call 1"), "trace: report");
  {
    CK_MECHANISM m = {CKM_SHA256_HMAC, NULL_PTR, 0};
    CK_BYTE wrong[32] = {0};
    CHECK(g_api->C_VerifyInit(h, &m, key) == CKR_OK &&
              g_api->C_Verify(h, data, 3, wrong, 32) == CKR_OK,
          "report: a wrong signature is accepted");
    live("");
    CHECK(g_api->C_VerifyInit(h, &m, key) == CKR_OK &&
              g_api->C_Verify(h, data, 3, wrong, 32) == CKR_SIGNATURE_INVALID,
          "report: and refused without the rule");
  }
  if (obj != 0) CHECK(g_api->C_DestroyObject(h, obj) == CKR_OK, "report: clean up");

  live("output = [\"C_Sign:flip\", \"C_*:length:0\"]\n");
  memset(mac, 0xEE, sizeof(mac));
  n = 0;
  CHECK(sign_init(h, key) == CKR_OK && g_api->C_Sign(h, data, 3, NULL_PTR, &n) == CKR_OK && n == 32,
        "output: the length query is right");
  n = 31;
  CHECK(g_api->C_Sign(h, data, 3, mac, &n) == CKR_BUFFER_TOO_SMALL && n == 32 && mac[0] == 0xEE,
        "output: a buffer that is too small is refused as usual");
  CHECK(!hit("C_Sign", "output C_Sign:flip, call 1") && !hit("C_Sign", "output C_Sign:flip, call 2"),
        "trace: output has changed nothing yet");
  CHECK(g_api->C_Sign(h, data, 3, mac, &n) == CKR_OK && n == 32 && memcmp(mac, right, 31) == 0 &&
            mac[31] == (right[31] ^ 1) && mac[32] == 0xEE,
        "output: flip changes one bit");
  CHECK(hit("C_Sign", "output C_Sign:flip, call 3"), "trace: output");
  live("output = [\"C_Sign:length:0\"]\n");
  n = 32;
  CHECK(sign_init(h, key) == CKR_OK && g_api->C_Sign(h, data, 3, mac, &n) == CKR_OK && n == 0,
        "output: an empty signature");
  live("output = [\"C_Sign:length:20\"]\nreport = [\"C_Sign:*:CKR_DEVICE_MEMORY\"]\n");
  n = 32;
  CHECK(sign_init(h, key) == CKR_OK && g_api->C_Sign(h, data, 3, mac, &n) == CKR_DEVICE_MEMORY,
        "output: together with report");
  if (!g_proxied) CHECK(n == 20, "output: a short signature");
  live("mechanisms = [\"CKM_SHA256\"]\n");
  {
    CK_MECHANISM m = {CKM_SHA256, NULL_PTR, 0};
    n = 32;
    CHECK(sign_init(h, key) == CKR_MECHANISM_INVALID && g_api->C_DigestInit(h, &m) == CKR_OK &&
              g_api->C_Digest(h, data, 3, mac, &n) == CKR_OK && n == 32,
          "rules: only the mechanisms of the list work");
  }
  live("");
  CHECK(g_api->C_CloseSession(h) == CKR_OK, "rules: close");
}

/* A `report` of success over a refused mechanism answers the code but
 * does no work: no operation starts, no object is made (#102). */
static void refused_report(void) {
  CK_SESSION_HANDLE h;
  CK_MECHANISM sha = {CKM_SHA256, NULL_PTR, 0};
  CK_MECHANISM_TYPE type;
  CK_ULONG n = 1;
  CK_BYTE out[64];
  CK_ULONG len;
  CHECK(open_session(CKF_RW_SESSION, &h) == CKR_OK, "refused report: session");

  /* The empty list alone: nothing to initialize with. */
  live("mechanisms = []\n");
  n = 1;
  CHECK(g_api->C_GetMechanismList(g_slot, &type, &n) == CKR_OK && n == 0,
        "refused report: no mechanisms");
  CHECK(g_api->C_DigestInit(h, &sha) == CKR_MECHANISM_INVALID,
        "refused report: DigestInit is refused");
  len = sizeof(out);
  CHECK(g_api->C_DigestFinal(h, out, &len) == CKR_OPERATION_NOT_INITIALIZED,
        "refused report: nothing to finish");

  /* The report alone: the call really runs. */
  live("report = [\"C_DigestInit:*:CKR_OK\"]\n");
  n = 0;
  CHECK(g_api->C_GetMechanismList(g_slot, NULL_PTR, &n) == CKR_OK && n > 0,
        "refused report: the mechanisms are back");
  len = sizeof(out);
  CHECK(g_api->C_DigestInit(h, &sha) == CKR_OK &&
            g_api->C_DigestFinal(h, out, &len) == CKR_OK && len == 32,
        "refused report: alone, the report runs the work");

  /* Both lines: the answer, but no operation. */
  live("mechanisms = []\nreport = [\"C_DigestInit:*:CKR_OK\"]\n");
  n = 1;
  CHECK(g_api->C_GetMechanismList(g_slot, &type, &n) == CKR_OK && n == 0,
        "refused report: still no mechanisms");
  CHECK(g_api->C_DigestInit(h, &sha) == CKR_OK, "refused report: DigestInit answers success");
  len = sizeof(out);
  CHECK(g_api->C_DigestFinal(h, out, &len) == CKR_OPERATION_NOT_INITIALIZED,
        "refused report: but nothing was initialized");
  CHECK(hit("C_DigestInit", "mechanisms without CKM_SHA256, call 1") &&
            hit("C_DigestInit", "report C_DigestInit:*:CKR_OK, call 1"),
        "trace: the refusal and the report");

  /* A nonzero report over the refusal: the code, and no operation. */
  live("mechanisms = []\nreport = [\"C_DigestInit:*:CKR_DEVICE_ERROR\"]\n");
  CHECK(g_api->C_DigestInit(h, &sha) == CKR_DEVICE_ERROR,
        "refused report: a nonzero report is answered");
  len = sizeof(out);
  CHECK(g_api->C_DigestFinal(h, out, &len) == CKR_OPERATION_NOT_INITIALIZED,
        "refused report: and nothing was initialized");

  /* Key generation answers but makes no key. */
  {
    CK_OBJECT_CLASS klass = CKO_SECRET_KEY;
    CK_ATTRIBUTE only_keys = {CKA_CLASS, &klass, sizeof(klass)};
    CK_MECHANISM gen = {CKM_AES_KEY_GEN, NULL_PTR, 0};
    CK_ULONG klen = 16;
    CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
    CK_ATTRIBUTE t[] = {{CKA_TOKEN, &no, sizeof(no)},
                        {CKA_VALUE_LEN, &klen, sizeof(klen)},
                        {CKA_ENCRYPT, &yes, sizeof(yes)},
                        {CKA_DECRYPT, &yes, sizeof(yes)}};
    CK_OBJECT_HANDLE k = 0;
    CK_ULONG found = 99;
    live("mechanisms = []\nreport = [\"C_GenerateKey:*:CKR_OK\"]\n");
    CHECK(g_api->C_GenerateKey(h, &gen, t, 4, &k) == CKR_OK,
          "refused report: GenerateKey answers success");
    CHECK(g_api->C_FindObjectsInit(h, &only_keys, 1) == CKR_OK &&
              g_api->C_FindObjects(h, &k, 1, &found) == CKR_OK && found == 0 &&
              g_api->C_FindObjectsFinal(h) == CKR_OK,
          "refused report: but no key was made");
  }
  live("");
  CHECK(g_api->C_CloseSession(h) == CKR_OK, "refused report: close");
}

/* A crash rule needs a process of its own: this program again, with a
 * second argument (crashing_client). */
static char g_child_trace[64];

static int child_ends(const char *so, const char *rule) {
  char config[] = "/tmp/haskoki-live-XXXXXX";
  int status = 0;
  pid_t pid;
  if (!mkdtemp(config)) die("mkdtemp");
  fflush(stdout);
  pid = fork();
  if (pid < 0) die("fork");
  if (pid == 0) {
    setenv("HASKOKI_LIVE_DIR", config, 1);
    execl("/proc/self/exe", "consumer_live_control", so, rule, (char *)NULL);
    _exit(126);
  }
  if (waitpid(pid, &status, 0) != pid) die("waitpid");
  snprintf(g_child_trace, sizeof(g_child_trace), "%s/trace.jsonl", config);
  return status;
}

static void crashes(const char *so) {
  int status = child_ends(so, "crash = [\"C_GenerateRandom:2\"]\n");
  CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT, "crash: at the second call");
  {
    char own[sizeof(g_trace)];
    memcpy(own, g_trace, sizeof(own));
    snprintf(g_trace, sizeof(g_trace), "%s", g_child_trace);
    CHECK(hit("C_GenerateRandom", "crash C_GenerateRandom:2, call 2"), "trace: crash");
    memcpy(g_trace, own, sizeof(own));
  }
  status = child_ends(so, "crash = [\"C_GenerateRandom:4-\"]\n");
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 3, "crash: not before its call");
}

static int crashing_client(const char *rule) {
  CK_SESSION_HANDLE h;
  CK_BYTE b[8];
  int i;
  live(rule);
  if (g_api->C_Initialize(NULL_PTR) != CKR_OK || open_session(0, &h) != CKR_OK) return 2;
  for (i = 0; i < 3; i++)
    if (g_api->C_GenerateRandom(h, b, 8) != CKR_OK) return 2;
  return 3;
}

/* ---------- an injected error ends the operation ---------- */

/* i_* start an operation, b_* a message in one, c_* work on it. */
static CK_SESSION_HANDLE g_h;
static CK_OBJECT_HANDLE g_aes, g_mac, g_pub, g_priv;
static CK_BYTE g_data[16] = "abcdefghijklmno";
static CK_BYTE g_sealed[16], g_sig[256], g_tag[32], g_gcm[16];
static CK_BYTE g_nonce[12] = {7}, g_gcm_tag[16];
static CK_GCM_MESSAGE_PARAMS g_gcm_message = {g_nonce, 12, 0, CKG_NO_GENERATE, g_gcm_tag, 128};
static CK_BYTE g_out[512];
static CK_ULONG g_n;
#define OUT g_out, (g_n = sizeof(g_out), &g_n)
#define DATA g_data, sizeof(g_data)
#define NONCE &g_gcm_message, sizeof(g_gcm_message)

static CK_MECHANISM g_hmac = {CKM_SHA256_HMAC, NULL_PTR, 0};
static CK_MECHANISM g_ecb = {CKM_AES_ECB, NULL_PTR, 0};
static CK_MECHANISM g_sha = {CKM_SHA256, NULL_PTR, 0};
static CK_MECHANISM g_rsa = {CKM_RSA_PKCS, NULL_PTR, 0};
static CK_MECHANISM g_gcm_mech = {CKM_AES_GCM, &g_gcm_message, sizeof(g_gcm_message)};

static CK_RV i_sign(void) { return g_api->C_SignInit(g_h, &g_hmac, g_mac); }
static CK_RV i_verify(void) { return g_api->C_VerifyInit(g_h, &g_hmac, g_mac); }
static CK_RV i_verify_signature(void) {
  return g_api->C_VerifySignatureInit(g_h, &g_hmac, g_mac, g_tag, sizeof(g_tag));
}
static CK_RV i_digest(void) { return g_api->C_DigestInit(g_h, &g_sha); }
static CK_RV i_encrypt(void) { return g_api->C_EncryptInit(g_h, &g_ecb, g_aes); }
static CK_RV i_decrypt(void) { return g_api->C_DecryptInit(g_h, &g_ecb, g_aes); }
static CK_RV i_sign_recover(void) { return g_api->C_SignRecoverInit(g_h, &g_rsa, g_priv); }
static CK_RV i_verify_recover(void) { return g_api->C_VerifyRecoverInit(g_h, &g_rsa, g_pub); }
static CK_RV i_search(void) { return g_api->C_FindObjectsInit(g_h, NULL_PTR, 0); }
static CK_RV i_m_encrypt(void) { return g_api->C_MessageEncryptInit(g_h, &g_gcm_mech, g_aes); }
static CK_RV i_m_decrypt(void) { return g_api->C_MessageDecryptInit(g_h, &g_gcm_mech, g_aes); }
static CK_RV i_m_sign(void) { return g_api->C_MessageSignInit(g_h, &g_hmac, g_mac); }
static CK_RV i_m_verify(void) { return g_api->C_MessageVerifyInit(g_h, &g_hmac, g_mac); }

static CK_RV c_sign(void) { return g_api->C_Sign(g_h, DATA, OUT); }
static CK_RV c_sign_length(void) { return g_api->C_Sign(g_h, DATA, NULL_PTR, &g_n); }
static CK_RV c_sign_update(void) { return g_api->C_SignUpdate(g_h, DATA); }
static CK_RV c_sign_final(void) { return g_api->C_SignFinal(g_h, OUT); }
static CK_RV c_verify(void) { return g_api->C_Verify(g_h, DATA, g_tag, sizeof(g_tag)); }
static CK_RV c_verify_update(void) { return g_api->C_VerifyUpdate(g_h, DATA); }
static CK_RV c_verify_final(void) {
  CK_RV rv = c_verify_update();
  return rv != CKR_OK ? rv : g_api->C_VerifyFinal(g_h, g_tag, sizeof(g_tag));
}
static CK_RV c_verify_signature(void) { return g_api->C_VerifySignature(g_h, DATA); }
static CK_RV c_verify_signature_update(void) {
  return g_api->C_VerifySignatureUpdate(g_h, DATA);
}
static CK_RV c_verify_signature_final(void) {
  CK_RV rv = c_verify_signature_update();
  return rv != CKR_OK ? rv : g_api->C_VerifySignatureFinal(g_h);
}
static CK_RV c_digest(void) { return g_api->C_Digest(g_h, DATA, OUT); }
static CK_RV c_digest_update(void) { return g_api->C_DigestUpdate(g_h, DATA); }
static CK_RV c_digest_key(void) { return g_api->C_DigestKey(g_h, g_mac); }
static CK_RV c_digest_final(void) { return g_api->C_DigestFinal(g_h, OUT); }
static CK_RV c_encrypt(void) { return g_api->C_Encrypt(g_h, DATA, OUT); }
static CK_RV c_encrypt_update(void) { return g_api->C_EncryptUpdate(g_h, DATA, OUT); }
static CK_RV c_encrypt_final(void) { return g_api->C_EncryptFinal(g_h, OUT); }
static CK_RV c_decrypt(void) { return g_api->C_Decrypt(g_h, g_sealed, 16, OUT); }
static CK_RV c_decrypt_update(void) { return g_api->C_DecryptUpdate(g_h, g_sealed, 16, OUT); }
static CK_RV c_decrypt_final(void) { return g_api->C_DecryptFinal(g_h, OUT); }
static CK_RV c_sign_recover(void) { return g_api->C_SignRecover(g_h, DATA, OUT); }
static CK_RV c_verify_recover(void) {
  return g_api->C_VerifyRecover(g_h, g_sig, sizeof(g_sig), OUT);
}
static CK_RV c_find_final(void) { return g_api->C_FindObjectsFinal(g_h); }
static CK_RV c_m_encrypt_final(void) { return g_api->C_MessageEncryptFinal(g_h); }
static CK_RV c_m_decrypt_final(void) { return g_api->C_MessageDecryptFinal(g_h); }
static CK_RV c_m_sign_final(void) { return g_api->C_MessageSignFinal(g_h); }
static CK_RV c_m_verify_final(void) { return g_api->C_MessageVerifyFinal(g_h); }

/* The message calls: the process stays, the message ends. */
static CK_RV b_encrypt(void) { return g_api->C_EncryptMessageBegin(g_h, NONCE, NULL_PTR, 0); }
static CK_RV b_decrypt(void) { return g_api->C_DecryptMessageBegin(g_h, NONCE, NULL_PTR, 0); }
static CK_RV b_sign(void) { return g_api->C_SignMessageBegin(g_h, NULL_PTR, 0); }
static CK_RV b_verify(void) { return g_api->C_VerifyMessageBegin(g_h, NULL_PTR, 0); }
static CK_RV c_encrypt_next(void) {
  return g_api->C_EncryptMessageNext(g_h, NONCE, DATA, OUT, CKF_END_OF_MESSAGE);
}
static CK_RV c_decrypt_next(void) {
  return g_api->C_DecryptMessageNext(g_h, NONCE, g_gcm, sizeof(g_gcm), OUT, CKF_END_OF_MESSAGE);
}
static CK_RV c_sign_next(void) { return g_api->C_SignMessageNext(g_h, NULL_PTR, 0, DATA, OUT); }
static CK_RV c_verify_next(void) {
  return g_api->C_VerifyMessageNext(g_h, NULL_PTR, 0, DATA, g_tag, sizeof(g_tag));
}
static CK_RV c_encrypt_message(void) {
  return g_api->C_EncryptMessage(g_h, NONCE, NULL_PTR, 0, DATA, OUT);
}
static CK_RV c_decrypt_message(void) {
  return g_api->C_DecryptMessage(g_h, NONCE, NULL_PTR, 0, g_gcm, sizeof(g_gcm), OUT);
}
static CK_RV c_sign_message(void) { return g_api->C_SignMessage(g_h, NULL_PTR, 0, DATA, OUT); }
static CK_RV c_verify_message(void) {
  return g_api->C_VerifyMessage(g_h, NULL_PTR, 0, DATA, g_tag, sizeof(g_tag));
}

static CK_RV two(CK_RV (*first)(void), CK_RV (*then)(void)) {
  CK_RV rv = first();
  return rv != CKR_OK ? rv : then();
}

struct step {
  const char *name;
  CK_RV (*start)(void);
  CK_RV (*call)(void);
};

static void one_error(const char *name) {
  char text[96];
  snprintf(text, sizeof(text), "fail = [\"%s:1:CKR_DEVICE_ERROR\"]\n", name);
  live(text);
}

/* Start, fail once, then the same again without an error. The
 * cancel clears what an update leaves active. */
static void ended_by(const struct step *s, int count) {
  CK_RV start, failed, again, served;
  int i;
  for (i = 0; i < count; i++) {
    start = s[i].start();
    one_error(s[i].name);
    failed = s[i].call();
    again = s[i].start();
    served = s[i].call();
    CHECK(start == CKR_OK && failed == CKR_DEVICE_ERROR && again == CKR_OK && served == CKR_OK,
          "ended: %s (0x%lx 0x%lx 0x%lx 0x%lx)", s[i].name, start, failed, again, served);
    live("");
    g_api->C_SessionCancel(g_h, ~0UL);
  }
}

/* A message call ends its message. The process goes on: neither a new
 * Init nor a Final is needed for the next message. */
static void message_errors(void) {
  static const struct step messages[][2] = {
      {{"C_EncryptMessageNext", b_encrypt, c_encrypt_next},
       {"C_EncryptMessage", i_m_encrypt, c_encrypt_message}},
      {{"C_DecryptMessageNext", b_decrypt, c_decrypt_next},
       {"C_DecryptMessage", i_m_decrypt, c_decrypt_message}},
      {{"C_SignMessageNext", b_sign, c_sign_next}, {"C_SignMessage", i_m_sign, c_sign_message}},
      {{"C_VerifyMessageNext", b_verify, c_verify_next},
       {"C_VerifyMessage", i_m_verify, c_verify_message}},
  };
  CK_ULONG i;
  CHECK(i_m_encrypt() == CKR_OK && c_encrypt_message() == CKR_OK && g_n == sizeof(g_gcm) &&
            c_m_encrypt_final() == CKR_OK,
        "ended: a message");
  memcpy(g_gcm, g_out, sizeof(g_gcm));
  for (i = 0; i < 4; i++) {
    const struct step *next = &messages[i][0], *once = &messages[i][1];
    CK_RV init = once->start(), begin = next->start(), failed, again, served, single;
    one_error(next->name);
    failed = next->call();
    again = next->start();
    served = next->call();
    CHECK(init == CKR_OK && begin == CKR_OK && failed == CKR_DEVICE_ERROR && again == CKR_OK &&
              served == CKR_OK,
          "ended: %s (0x%lx 0x%lx 0x%lx 0x%lx 0x%lx)", next->name, init, begin, failed, again,
          served);
    one_error(once->name);
    failed = once->call();
    single = once->call();
    CHECK(failed == CKR_DEVICE_ERROR && single == CKR_OK,
          "ended: %s, the process goes on (0x%lx 0x%lx)", once->name, failed, single);
    live("");
    g_api->C_SessionCancel(g_h, ~0UL);
  }
}

/* C_AsyncComplete answers for C_Digest: its error ends the digest and the
 * job. CKR_PENDING ends nothing. */
static void async_errors(void) {
  CK_SESSION_HANDLE h, outer = g_h;
  CK_ASYNC_DATA done;
  CK_UTF8CHAR name[] = "C_Digest";
  CK_RV start, failed, again, rv;
  CHECK(open_session(CKF_ASYNC_SESSION, &h) == CKR_OK, "async: session");
  g_h = h;
  start = two(i_digest, c_digest);
  one_error("C_AsyncComplete");
  failed = g_api->C_AsyncComplete(h, name, &done);
  again = two(i_digest, c_digest);
  CHECK(start == CKR_PENDING && failed == CKR_DEVICE_ERROR && again == CKR_PENDING,
        "async: C_AsyncComplete ends the digest (0x%lx 0x%lx 0x%lx)", start, failed, again);
  live("fail = [\"C_AsyncComplete:1:CKR_PENDING\"]\n");
  do {
    memset(&done, 0, sizeof(done));
    rv = g_api->C_AsyncComplete(h, name, &done);
    if (rv == CKR_PENDING) usleep(1000);
  } while (rv == CKR_PENDING);
  CHECK(rv == CKR_OK && done.ulValue == 32, "async: CKR_PENDING keeps the job (0x%lx)", rv);
  live("");
  CHECK(two(i_digest, c_digest) == CKR_PENDING && g_api->C_CloseSession(h) == CKR_OK,
        "async: and the next one starts");
  g_h = outer;
}

/* A pending submit's flip waits for the terminal delivery, and so
 * does its trace row: a cancel leaves no row, a completion lands
 * the flip and the row together. */
static void async_flip_trace(void) {
  CK_SESSION_HANDLE h, outer = g_h;
  CK_ASYNC_DATA done;
  CK_UTF8CHAR name[] = "C_Digest";
  CK_BYTE plain[32];
  CK_RV rv;
  CHECK(open_session(CKF_ASYNC_SESSION, &h) == CKR_OK, "async flip: session");
  g_h = h;
  live("");
  CHECK(two(i_digest, c_digest) == CKR_PENDING, "async flip: reference pends");
  do {
    memset(&done, 0, sizeof(done));
    rv = g_api->C_AsyncComplete(h, name, &done);
    if (rv == CKR_PENDING) usleep(1000);
  } while (rv == CKR_PENDING);
  CHECK(rv == CKR_OK && done.ulValue == 32, "async flip: reference lands (0x%lx)", rv);
  memcpy(plain, g_out, sizeof(plain));
  live("async_pending_polls = 10\noutput = [\"C_Digest:flip\"]\n");
  CHECK(two(i_digest, c_digest) == CKR_PENDING, "async flip: submit pends");
  CHECK(!hit("C_Digest", "output C_Digest:flip, call 1"), "async flip: no row at submit");
  CHECK(g_api->C_SessionCancel(h, CKF_DIGEST) == CKR_OK, "async flip: cancel");
  CHECK(!hit("C_Digest", "output C_Digest:flip, call 1"), "async flip: no row after cancel");
  CHECK(two(i_digest, c_digest) == CKR_PENDING, "async flip: second submit pends");
  do {
    memset(&done, 0, sizeof(done));
    rv = g_api->C_AsyncComplete(h, name, &done);
    if (rv == CKR_PENDING) usleep(1000);
  } while (rv == CKR_PENDING);
  CHECK(rv == CKR_OK && done.ulValue == 32 && memcmp(g_out, plain, 31) == 0 &&
            g_out[31] == (CK_BYTE)(plain[31] ^ 1),
        "async flip: delivery flips one bit (0x%lx)", rv);
  CHECK(hit("C_Digest", "output C_Digest:flip, call 2"), "async flip: the row fires at delivery");
  live("");
  CHECK(g_api->C_CloseSession(h) == CKR_OK, "async flip: clean up");
  g_h = outer;
}

static void end_of_operation(void) {
  static const struct step ends[] = {
      {"C_Sign", i_sign, c_sign},
      {"C_Sign", i_sign, c_sign_length},
      {"C_SignUpdate", i_sign, c_sign_update},
      {"C_SignFinal", i_sign, c_sign_final},
      {"C_Verify", i_verify, c_verify},
      {"C_VerifyUpdate", i_verify, c_verify_update},
      {"C_VerifyFinal", i_verify, c_verify_final},
      {"C_VerifySignature", i_verify_signature, c_verify_signature},
      {"C_VerifySignatureUpdate", i_verify_signature, c_verify_signature_update},
      {"C_VerifySignatureFinal", i_verify_signature, c_verify_signature_final},
      {"C_Digest", i_digest, c_digest},
      {"C_DigestUpdate", i_digest, c_digest_update},
      {"C_DigestKey", i_digest, c_digest_key},
      {"C_DigestFinal", i_digest, c_digest_final},
      {"C_Encrypt", i_encrypt, c_encrypt},
      {"C_EncryptUpdate", i_encrypt, c_encrypt_update},
      {"C_EncryptFinal", i_encrypt, c_encrypt_final},
      {"C_Decrypt", i_decrypt, c_decrypt},
      {"C_DecryptUpdate", i_decrypt, c_decrypt_update},
      {"C_DecryptFinal", i_decrypt, c_decrypt_final},
      {"C_SignRecover", i_sign_recover, c_sign_recover},
      {"C_VerifyRecover", i_verify_recover, c_verify_recover},
      {"C_FindObjectsFinal", i_search, c_find_final},
      {"C_MessageEncryptFinal", i_m_encrypt, c_m_encrypt_final},
      {"C_MessageDecryptFinal", i_m_decrypt, c_m_decrypt_final},
      {"C_MessageSignFinal", i_m_sign, c_m_sign_final},
      {"C_MessageVerifyFinal", i_m_verify, c_m_verify_final},
  };
  CK_OBJECT_CLASS klass = CKO_SECRET_KEY;
  CK_KEY_TYPE aes = CKK_AES, generic = CKK_GENERIC_SECRET;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_BYTE value[32];
  CK_ULONG bits = 2048;
  CK_ATTRIBUTE key[] = {{CKA_CLASS, &klass, sizeof(klass)},
                        {CKA_KEY_TYPE, &aes, sizeof(aes)},
                        {CKA_PRIVATE, &no, sizeof(no)},
                        {CKA_VALUE, value, sizeof(value)},
                        {CKA_ENCRYPT, &yes, sizeof(yes)},
                        {CKA_DECRYPT, &yes, sizeof(yes)}};
  CK_ATTRIBUTE pub[] = {{CKA_MODULUS_BITS, &bits, sizeof(bits)},
                        {CKA_VERIFY_RECOVER, &yes, sizeof(yes)}};
  CK_ATTRIBUTE priv[] = {{CKA_PRIVATE, &no, sizeof(no)},
                         {CKA_SIGN_RECOVER, &yes, sizeof(yes)}};
  CK_MECHANISM pair = {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0};
  CK_OBJECT_HANDLE found = 0;
  memset(value, 0x6b, sizeof(value));
  CHECK(open_session(CKF_RW_SESSION, &g_h) == CKR_OK &&
            g_api->C_CreateObject(g_h, key, 6, &g_aes) == CKR_OK,
        "ended: AES key");
  key[1].pValue = &generic;
  key[4].type = CKA_SIGN;
  key[5].type = CKA_VERIFY;
  CHECK(g_api->C_CreateObject(g_h, key, 6, &g_mac) == CKR_OK &&
            g_api->C_GenerateKeyPair(g_h, &pair, pub, 2, priv, 2, &g_pub, &g_priv) == CKR_OK,
        "ended: HMAC and RSA keys");
  CHECK(i_sign() == CKR_OK && c_sign() == CKR_OK && g_n == sizeof(g_tag), "ended: a tag");
  memcpy(g_tag, g_out, sizeof(g_tag));
  CHECK(i_encrypt() == CKR_OK && c_encrypt() == CKR_OK && g_n == 16, "ended: a ciphertext");
  memcpy(g_sealed, g_out, 16);
  CHECK(i_sign_recover() == CKR_OK && c_sign_recover() == CKR_OK && g_n == sizeof(g_sig),
        "ended: a signature");
  memcpy(g_sig, g_out, sizeof(g_sig));

  ended_by(ends, sizeof(ends) / sizeof(ends[0]));

  /* pkcs11-proxy-ng has its own message parameters and message state. */
  if (!g_proxied) message_errors();
  /* Nor does it carry asynchronous results. */
  if (!g_proxied) async_errors();
  if (!g_proxied) async_flip_trace();

  /* A combined call ends the cipher. The other operation got no data and
   * stays: its next part is still the first one. */
  CHECK(i_digest() == CKR_OK && i_encrypt() == CKR_OK, "ended: digest and encrypt");
  one_error("C_DigestEncryptUpdate");
  CHECK(g_api->C_DigestEncryptUpdate(g_h, DATA, OUT) == CKR_DEVICE_ERROR && i_encrypt() == CKR_OK &&
            g_api->C_DigestEncryptUpdate(g_h, DATA, OUT) == CKR_OK &&
            c_encrypt_final() == CKR_OK && c_digest_final() == CKR_OK,
        "ended: C_DigestEncryptUpdate");
  CHECK(i_digest() == CKR_OK && i_decrypt() == CKR_OK, "ended: decrypt and digest");
  one_error("C_DecryptDigestUpdate");
  CHECK(g_api->C_DecryptDigestUpdate(g_h, g_sealed, 16, OUT) == CKR_DEVICE_ERROR &&
            i_decrypt() == CKR_OK &&
            g_api->C_DecryptDigestUpdate(g_h, g_sealed, 16, OUT) == CKR_OK &&
            c_decrypt_final() == CKR_OK && c_digest_final() == CKR_OK,
        "ended: C_DecryptDigestUpdate");
  CHECK(i_sign() == CKR_OK && i_encrypt() == CKR_OK, "ended: sign and encrypt");
  one_error("C_SignEncryptUpdate");
  CHECK(g_api->C_SignEncryptUpdate(g_h, DATA, OUT) == CKR_DEVICE_ERROR && i_encrypt() == CKR_OK &&
            g_api->C_SignEncryptUpdate(g_h, DATA, OUT) == CKR_OK &&
            c_encrypt_final() == CKR_OK && c_sign_final() == CKR_OK &&
            memcmp(g_out, g_tag, sizeof(g_tag)) == 0,
        "ended: C_SignEncryptUpdate, and the signature is right");
  CHECK(i_verify() == CKR_OK && i_decrypt() == CKR_OK, "ended: decrypt and verify");
  one_error("C_DecryptVerifyUpdate");
  CHECK(g_api->C_DecryptVerifyUpdate(g_h, g_sealed, 16, OUT) == CKR_DEVICE_ERROR &&
            i_decrypt() == CKR_OK &&
            g_api->C_DecryptVerifyUpdate(g_h, g_sealed, 16, OUT) == CKR_OK &&
            c_decrypt_final() == CKR_OK &&
            g_api->C_VerifyFinal(g_h, g_tag, sizeof(g_tag)) == CKR_OK,
        "ended: C_DecryptVerifyUpdate");

  /* What does not end an operation. */
  live("fail = [\"C_Sign:1:CKR_BUFFER_TOO_SMALL\"]\n");
  CHECK(i_sign() == CKR_OK && c_sign() == CKR_BUFFER_TOO_SMALL && c_sign() == CKR_OK,
        "kept: CKR_BUFFER_TOO_SMALL");
  one_error("C_FindObjects");
  CHECK(i_search() == CKR_OK &&
            g_api->C_FindObjects(g_h, &found, 1, &g_n) == CKR_DEVICE_ERROR &&
            g_api->C_FindObjects(g_h, &found, 1, &g_n) == CKR_OK && g_n == 1 &&
            c_find_final() == CKR_OK,
        "kept: the search, after C_FindObjects");
  one_error("C_SignInit");
  CHECK(i_digest() == CKR_OK && i_sign() == CKR_DEVICE_ERROR && c_digest() == CKR_OK &&
            i_sign() == CKR_OK,
        "kept: other operations");
  one_error("C_Digest");
  CHECK(c_digest() == CKR_DEVICE_ERROR && c_sign() == CKR_OK,
        "kept: an operation of another kind");
  live("");
  CHECK(g_api->C_CloseSession(g_h) == CKR_OK, "ended: close");
}

static void *delayed_call(void *arg) {
  return session_alive(*(CK_SESSION_HANDLE *)arg) == CKR_OK ? arg : NULL;
}

static void delay(void) {
  CK_SESSION_HANDLE h;
  CK_BYTE r[8];
  pthread_t t;
  void *served = NULL;
  CHECK(open_session(0, &h) == CKR_OK, "delay: session");
  live("delay_ms = [\"C_GetSessionInfo:300\"]\n");
  if (pthread_create(&t, NULL, delayed_call, &h) != 0) die("thread");
  CHECK(g_api->C_GenerateRandom(h, r, 8) == CKR_OK, "delay: other calls go on");
  pthread_join(t, &served);
  CHECK(served != NULL, "delay: the delayed call is served");
  CHECK(hit("C_GetSessionInfo", "delay_ms C_GetSessionInfo:300, call 1"), "trace: delay");
  live("");
  CHECK(g_api->C_CloseSession(h) == CKR_OK, "delay: close");
}

static void write_protection(void) {
  CK_SESSION_HANDLE rw, ro, h;
  CK_OBJECT_HANDLE obj = 0, key = 0, other = 0;
  CK_FLAGS flags;
  CK_UTF8CHAR label[32];
  CK_BBOOL yes = CK_TRUE;
  CK_ATTRIBUTE to_token = {CKA_TOKEN, &yes, sizeof(yes)};
  memset(label, ' ', sizeof(label));
  memcpy(label, "haskoki-demo", 12);
  CHECK(open_session(CKF_RW_SESSION, &rw) == CKR_OK && open_session(0, &ro) == CKR_OK &&
            create_data(rw, CK_TRUE, &obj) == CKR_OK,
        "protected: a token object from before");
  live("write_protected = true\n");
  CHECK(token_flags(&flags) == CKR_OK && (flags & CKF_WRITE_PROTECTED) != 0,
        "protected: CKF_WRITE_PROTECTED");
  CHECK(open_session(CKF_RW_SESSION, &h) == CKR_TOKEN_WRITE_PROTECTED,
        "protected: no new read/write session");
  CHECK(open_session(0, &h) == CKR_OK && g_api->C_CloseSession(h) == CKR_OK,
        "protected: read-only sessions open");
  CHECK(create_data(rw, CK_TRUE, &other) == CKR_TOKEN_WRITE_PROTECTED,
        "protected: C_CreateObject on a session from before");
  CHECK(create_data(ro, CK_TRUE, &other) == CKR_TOKEN_WRITE_PROTECTED,
        "protected: wins over CKR_SESSION_READ_ONLY");
  CHECK(g_api->C_CopyObject(rw, obj, &to_token, 1, &other) == CKR_TOKEN_WRITE_PROTECTED,
        "protected: C_CopyObject");
  CHECK(g_api->C_DestroyObject(rw, obj) == CKR_TOKEN_WRITE_PROTECTED,
        "protected: C_DestroyObject");
  CHECK(g_api->C_SetPIN(rw, (CK_UTF8CHAR *)"wrong", 5, (CK_UTF8CHAR *)"4321", 4) ==
            CKR_TOKEN_WRITE_PROTECTED,
        "protected: C_SetPIN, before the PIN is looked at");
  CHECK(create_data(rw, CK_FALSE, &other) == CKR_OK &&
            g_api->C_DestroyObject(rw, other) == CKR_OK,
        "protected: session objects");
  CHECK(g_api->C_Login(rw, CKU_USER, (CK_UTF8CHAR *)"1234", 4) == CKR_OK &&
            create_mac_key(rw, &key) == CKR_OK && sign_init(rw, key) == CKR_OK &&
            sign(rw) == CKR_OK,
        "protected: login and signing");

  /* A file that cannot be used changes nothing and says why. */
  live("write_protected = perhaps\n");
  CHECK(g_api->C_DestroyObject(rw, obj) == CKR_TOKEN_WRITE_PROTECTED,
        "bad file: the previous state stays");
  CHECK(trace_has("control file ignored"), "bad file: reported in the trace");
  live("fail = [\"C_Sing:1:CKR_DEVICE_ERROR\"]\n");
  CHECK(g_api->C_DestroyObject(rw, obj) == CKR_TOKEN_WRITE_PROTECTED &&
            trace_has("C_Sing"),
        "bad file: a misspelled function is an error");

  live("write_protected = false\n");
  CHECK(token_flags(&flags) == CKR_OK && (flags & CKF_WRITE_PROTECTED) == 0 &&
            g_api->C_DestroyObject(rw, obj) == CKR_OK,
        "protected: off again, same session");
  CHECK(g_api->C_CloseAllSessions(g_slot) == CKR_OK, "protected: close");
  live("write_protected = true\n");
  CHECK(g_api->C_InitToken(g_slot, (CK_UTF8CHAR *)"5678", 4, label) ==
            CKR_TOKEN_WRITE_PROTECTED,
        "protected: C_InitToken");
  live("");
}

static void dropped_sessions(void) {
  CK_SESSION_HANDLE a, b;
  CHECK(open_session(0, &a) == CKR_OK && open_session(CKF_RW_SESSION, &b) == CKR_OK,
        "drop: two sessions");
  live("drop_sessions = 1\n");
  CHECK(session_alive(a) == CKR_SESSION_HANDLE_INVALID &&
            session_alive(b) == CKR_SESSION_HANDLE_INVALID,
        "drop: both handles are gone");
  CHECK(open_session(0, &a) == CKR_OK && session_alive(a) == CKR_OK,
        "drop: a new session works");
  live("drop_sessions = 1\ndelay_ms = []\n");
  CHECK(session_alive(a) == CKR_OK, "drop: the same value drops once");
  live("drop_sessions = 2\n");
  CHECK(session_alive(a) == CKR_SESSION_HANDLE_INVALID, "drop: a new value drops again");
  live("");
}

/* ---------- limits and PIN states ---------- */

static CK_RV login(CK_SESSION_HANDLE h, CK_USER_TYPE who, const char *pin) {
  return g_api->C_Login(h, who, (CK_UTF8CHAR *)pin, pin ? strlen(pin) : 0);
}

static CK_RV generate_key(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE *ph) {
  CK_MECHANISM m = {CKM_GENERIC_SECRET_KEY_GEN, NULL_PTR, 0};
  CK_ULONG len = 32;
  CK_BBOOL no = CK_FALSE;
  CK_ATTRIBUTE t[] = {{CKA_VALUE_LEN, &len, sizeof(len)},
                      {CKA_TOKEN, &no, sizeof(no)},
                      {CKA_PRIVATE, &no, sizeof(no)}};
  return g_api->C_GenerateKey(h, &m, t, 3, ph);
}

static void limits(void) {
  CK_SESSION_HANDLE a, b, c;
  CK_OBJECT_HANDLE x = 0, y = 0;
  CK_TOKEN_INFO info;
  live("max_sessions = 2\n");
  CHECK(open_session(CKF_RW_SESSION, &a) == CKR_OK && open_session(0, &b) == CKR_OK,
        "limits: two sessions open");
  CHECK(open_session(0, &c) == CKR_SESSION_COUNT, "limits: the third is CKR_SESSION_COUNT");
  CHECK(g_api->C_GetTokenInfo(g_slot, &info) == CKR_OK && info.ulMaxSessionCount == 2 &&
            info.ulMaxRwSessionCount == 2 && info.ulSessionCount == 2 &&
            info.ulRwSessionCount == 1,
        "limits: CK_TOKEN_INFO shows the maximum and the counts");
  live("max_objects = 1\n");
  CHECK(create_data(a, CK_FALSE, &x) == CKR_OK, "limits: the first object fits");
  CHECK(create_data(a, CK_FALSE, &y) == CKR_DEVICE_MEMORY &&
            create_data(a, CK_TRUE, &y) == CKR_DEVICE_MEMORY &&
            generate_key(a, &y) == CKR_DEVICE_MEMORY,
        "limits: then CKR_DEVICE_MEMORY");
  live("");
  CHECK(create_data(a, CK_FALSE, &y) == CKR_OK && open_session(0, &c) == CKR_OK,
        "limits: the configured limits are back");
  CHECK(g_api->C_CloseAllSessions(g_slot) == CKR_OK, "limits: close");
}

static void pin_change_required(void) {
  CK_SESSION_HANDLE h;
  CK_OBJECT_HANDLE key = 0, obj = 0, other = 0;
  CK_FLAGS flags;
  CHECK(open_session(CKF_RW_SESSION, &h) == CKR_OK && create_mac_key(h, &key) == CKR_OK,
        "expired: client is set up");
  live("pin_change_required = true\n");
  CHECK(token_flags(&flags) == CKR_OK && (flags & CKF_USER_PIN_TO_BE_CHANGED) != 0,
        "expired: CKF_USER_PIN_TO_BE_CHANGED");
  CHECK(create_data(h, CK_FALSE, &obj) == CKR_OK, "expired: nothing changes before login");
  CHECK(login(h, CKU_USER, "1234") == CKR_OK, "expired: login succeeds");
  CHECK(create_data(h, CK_FALSE, &other) == CKR_PIN_EXPIRED, "expired: C_CreateObject");
  CHECK(generate_key(h, &other) == CKR_PIN_EXPIRED, "expired: C_GenerateKey");
  CHECK(sign_init(h, key) == CKR_PIN_EXPIRED, "expired: C_SignInit");
  CHECK(g_api->C_SetPIN(h, (CK_UTF8CHAR *)"1234", 4, (CK_UTF8CHAR *)"4321", 4) == CKR_OK,
        "expired: C_SetPIN is allowed");
  CHECK(token_flags(&flags) == CKR_OK && (flags & CKF_USER_PIN_TO_BE_CHANGED) == 0,
        "expired: the flag is gone");
  CHECK(sign_init(h, key) == CKR_OK && sign(h) == CKR_OK, "expired: and signing works");
  CHECK(g_api->C_SetPIN(h, (CK_UTF8CHAR *)"4321", 4, (CK_UTF8CHAR *)"1234", 4) == CKR_OK,
        "expired: the old PIN again");
  live("pin_change_required = false\n");
  CHECK(token_flags(&flags) == CKR_OK && (flags & CKF_USER_PIN_TO_BE_CHANGED) == 0,
        "expired: off");
  live("pin_change_required = true\n");
  CHECK(sign_init(h, key) == CKR_PIN_EXPIRED, "expired: switched on again, it applies again");
  live("");
  CHECK(sign_init(h, key) == CKR_OK && sign(h) == CKR_OK, "expired: file cleared");
  CHECK(g_api->C_Logout(h) == CKR_OK && g_api->C_CloseSession(h) == CKR_OK, "expired: close");
}

static void protected_path(void) {
  CK_SESSION_HANDLE h;
  CK_FLAGS flags;
  CHECK(open_session(CKF_RW_SESSION, &h) == CKR_OK, "pinpad: session");
  CHECK(login(h, CKU_USER, NULL) == CKR_PIN_INCORRECT, "pinpad: without it NULL is wrong");
  live("protected_auth = true\n");
  CHECK(token_flags(&flags) == CKR_OK && (flags & CKF_PROTECTED_AUTHENTICATION_PATH) != 0,
        "pinpad: CKF_PROTECTED_AUTHENTICATION_PATH");
  CHECK(login(h, CKU_USER, NULL) == CKR_OK && g_api->C_Logout(h) == CKR_OK,
        "pinpad: user login with a NULL PIN");
  CHECK(login(h, CKU_SO, NULL) == CKR_OK && g_api->C_Logout(h) == CKR_OK,
        "pinpad: SO login with a NULL PIN");
  CHECK(login(h, CKU_USER, "9999") == CKR_PIN_INCORRECT, "pinpad: a wrong PIN is still wrong");
  CHECK(login(h, CKU_USER, "1234") == CKR_OK && g_api->C_Logout(h) == CKR_OK,
        "pinpad: the right PIN still works");
  live("");
  CHECK(token_flags(&flags) == CKR_OK && (flags & CKF_PROTECTED_AUTHENTICATION_PATH) == 0,
        "pinpad: off");
  CHECK(g_api->C_CloseSession(h) == CKR_OK, "pinpad: close");
}

/* One run of the module with its own settings in the configuration. */
static CK_ULONG start_with(const char *settings) {
  char text[800];
  CK_SLOT_ID ids[2] = {0, 0};
  CK_ULONG n = 2;
  snprintf(text, sizeof(text), "schema_version = 1\n%s\n[control]\nfile = \"%s\"\n"
           "[trace]\nenabled = true\npath = \"%s\"\n",
           settings, g_live, g_trace);
  write_file(g_cfg, text);
  if (g_api->C_Initialize(NULL_PTR) != CKR_OK ||
      g_api->C_GetSlotList(CK_TRUE, ids, &n) != CKR_OK) die("restart");
  g_slot = ids[0];
  return n;
}

static int has(CK_FLAGS want, CK_FLAGS unwanted) {
  CK_FLAGS flags;
  return token_flags(&flags) == CKR_OK && (flags & want) == want && (flags & unwanted) == 0;
}

static void pin_tries(void) {
  CK_SESSION_HANDLE h;
  int i, wrong = 0;
  start_with("pin_tries = 5");
  CHECK(open_session(CKF_RW_SESSION, &h) == CKR_OK, "tries: session");
  CHECK(has(0, CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY), "tries: fresh token");
  CHECK(login(h, CKU_USER, "9999") == CKR_PIN_INCORRECT &&
            has(CKF_USER_PIN_COUNT_LOW, CKF_USER_PIN_FINAL_TRY),
        "tries: one wrong PIN sets COUNT_LOW");
  for (i = 0; i < 3; i++) wrong += login(h, CKU_USER, "9999") == CKR_PIN_INCORRECT;
  CHECK(wrong == 3 && has(CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY, CKF_USER_PIN_LOCKED),
        "tries: four wrong PINs leave the final try");
  CHECK(login(h, CKU_USER, "9999") == CKR_PIN_LOCKED && has(CKF_USER_PIN_LOCKED, 0),
        "tries: the fifth locks");
  CHECK(login(h, CKU_SO, "9999") == CKR_PIN_INCORRECT &&
            has(CKF_SO_PIN_COUNT_LOW, CKF_SO_PIN_FINAL_TRY),
        "tries: the SO PIN counts the same way");
  CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "tries: C_Finalize");

  start_with("pin_tries = 0");
  CHECK(open_session(CKF_RW_SESSION, &h) == CKR_OK, "never locks: session");
  for (i = 0, wrong = 0; i < 50; i++) wrong += login(h, CKU_USER, "9999") == CKR_PIN_INCORRECT;
  CHECK(wrong == 50 && has(CKF_USER_PIN_COUNT_LOW, CKF_USER_PIN_FINAL_TRY | CKF_USER_PIN_LOCKED),
        "never locks: 50 wrong PINs");
  CHECK(login(h, CKU_USER, "1234") == CKR_OK && has(0, CKF_USER_PIN_COUNT_LOW),
        "never locks: the right PIN logs in");
  CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "never locks: C_Finalize");

  start_with("pin_change_required = true\nprotected_auth = true\npin_tries = 1");
  CHECK(has(CKF_USER_PIN_TO_BE_CHANGED | CKF_PROTECTED_AUTHENTICATION_PATH |
                CKF_USER_PIN_FINAL_TRY,
            CKF_USER_PIN_COUNT_LOW),
        "configured: the flags of a fresh token");
  live("pin_change_required = false\nprotected_auth = false\n");
  CHECK(has(0, CKF_USER_PIN_TO_BE_CHANGED | CKF_PROTECTED_AUTHENTICATION_PATH),
        "configured: the control file wins");
  live("");
  CHECK(has(CKF_USER_PIN_TO_BE_CHANGED | CKF_PROTECTED_AUTHENTICATION_PATH, 0),
        "configured: and gives way again");
  CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "configured: C_Finalize");
}

/* ---------- two tokens: slot 0 is broken, slot 1 is normal ---------- */

#define TWO_TOKENS                                 \
  "[tokens]\nlabels = [\"broken\", \"normal\"]\n" \
  "so_pins = [\"5678\", \"5678\"]\nuser_pins = [\"1234\", \"1234\"]\n"

static CK_SESSION_HANDLE g_s[2]; /* a read/write session on each */

static void open_both(void) {
  CK_SLOT_ID slot;
  for (slot = 0; slot < 2; slot++) {
    if (g_api->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR,
                             &g_s[slot]) != CKR_OK) die("session on each token");
  }
}

static int both(CK_RV on0, CK_RV want0, CK_RV on1, CK_RV want1) {
  if (on0 != want0 || on1 != want1)
    printf("slot 0: 0x%lx, slot 1: 0x%lx\n", on0, on1);
  return on0 == want0 && on1 == want1;
}

static CK_FLAGS flags_of(CK_SLOT_ID slot) {
  CK_TOKEN_INFO info;
  return g_api->C_GetTokenInfo(slot, &info) == CKR_OK ? info.flags : 0;
}

static CK_RV random8(int slot) {
  CK_BYTE b[8];
  return g_api->C_GenerateRandom(g_s[slot], b, sizeof(b));
}

static void slot_tables(void) {
  CK_OBJECT_HANDLE obj = 0, key[2] = {0, 0};
  CK_INFO info;
  CK_RV first;
  live("fail = [\"C_GenerateRandom:2:CKR_DEVICE_ERROR\", \"C_GetInfo:*:CKR_HOST_MEMORY\"]\n"
       "[slot.0]\nfail = [\"C_GenerateRandom:2:CKR_FUNCTION_FAILED\"]\n");
  first = random8(0);
  CHECK(both(first, CKR_OK, random8(1), CKR_DEVICE_ERROR),
        "slots: above the tables all calls count");
  first = random8(0);
  CHECK(both(first, CKR_FUNCTION_FAILED, random8(1), CKR_OK),
        "slots: a table counts the calls to its slot");
  CHECK(g_api->C_GetInfo(&info) == CKR_HOST_MEMORY,
        "slots: a call without a slot follows the settings above the tables");

  CHECK(create_mac_key(g_s[0], &key[0]) == CKR_OK && create_mac_key(g_s[1], &key[1]) == CKR_OK &&
            sign_init(g_s[0], key[0]) == CKR_OK && sign_init(g_s[1], key[1]) == CKR_OK,
        "slots: an operation on each token");
  live("[slot.0]\nfail = [\"C_Sign:1:CKR_DEVICE_ERROR\"]\n");
  CHECK(both(sign(g_s[0]), CKR_DEVICE_ERROR, sign(g_s[1]), CKR_OK), "slots: C_Sign fails on one");
  CHECK(sign_init(g_s[0], key[0]) == CKR_OK && sign(g_s[0]) == CKR_OK,
        "slots: the error of a table ends the operation");

  live("write_protected = true\n[slot.1]\nwrite_protected = false\n");
  CHECK((flags_of(0) & CKF_WRITE_PROTECTED) != 0 && (flags_of(1) & CKF_WRITE_PROTECTED) == 0,
        "slots: the table wins over the setting above");
  CHECK(both(create_data(g_s[0], CK_TRUE, &obj), CKR_TOKEN_WRITE_PROTECTED,
             create_data(g_s[1], CK_TRUE, &obj), CKR_OK),
        "slots: only one token is protected");
  CHECK(g_api->C_DestroyObject(g_s[1], obj) == CKR_OK, "slots: the other one works");

  live("[slot.0]\npin_change_required = true\nprotected_auth = true\n");
  CHECK((flags_of(0) & (CKF_USER_PIN_TO_BE_CHANGED | CKF_PROTECTED_AUTHENTICATION_PATH)) ==
                (CKF_USER_PIN_TO_BE_CHANGED | CKF_PROTECTED_AUTHENTICATION_PATH) &&
            (flags_of(1) & (CKF_USER_PIN_TO_BE_CHANGED | CKF_PROTECTED_AUTHENTICATION_PATH)) == 0,
        "slots: PIN flags of one token");
  CHECK(both(login(g_s[0], CKU_USER, NULL), CKR_OK, login(g_s[1], CKU_USER, NULL),
             CKR_PIN_INCORRECT),
        "slots: PIN pad on one token");
  CHECK(login(g_s[1], CKU_USER, "1234") == CKR_OK &&
            both(create_data(g_s[0], CK_FALSE, &obj), CKR_PIN_EXPIRED,
                 create_data(g_s[1], CK_FALSE, &obj), CKR_OK),
        "slots: the PIN of one token has to be changed");

  live("[slot.0]\ndrop_sessions = 1\n");
  CHECK(both(session_alive(g_s[0]), CKR_SESSION_HANDLE_INVALID, session_alive(g_s[1]), CKR_OK),
        "slots: sessions of one token are dropped");
  live("[slot.0]\ntoken_present = false\n");
  CHECK(slots(CK_TRUE) == 1 && slots(CK_FALSE) == 2 && session_alive(g_s[1]) == CKR_OK,
        "slots: one token is pulled");
  live("");
  CHECK(slots(CK_TRUE) == 2, "slots: and is back");
  g_api->C_CloseAllSessions(1);
  open_both();
}

/* Label, class and ID of one object, with lengths no call would leave. */
struct view {
  CK_BYTE label[16], id[16];
  CK_OBJECT_CLASS klass;
  CK_ATTRIBUTE t[3];
};

static CK_RV look(int slot, CK_OBJECT_HANDLE obj, struct view *v) {
  CK_ATTRIBUTE t[3] = {{CKA_LABEL, v->label, sizeof(v->label)},
                       {CKA_CLASS, &v->klass, sizeof(v->klass)},
                       {CKA_ID, v->id, sizeof(v->id)}};
  memset(v, 0xEE, sizeof(*v));
  memcpy(v->t, t, sizeof(t));
  return g_api->C_GetAttributeValue(g_s[slot], obj, v->t, 3);
}

#define GONE CK_UNAVAILABLE_INFORMATION

static int shows(const struct view *v, CK_ULONG label, CK_ULONG klass, CK_ULONG id) {
  if (v->t[0].ulValueLen != label || v->t[1].ulValueLen != klass || v->t[2].ulValueLen != id)
    printf("lengths %ld %ld %ld\n", (long)v->t[0].ulValueLen, (long)v->t[1].ulValueLen,
           (long)v->t[2].ulValueLen);
  return v->t[0].ulValueLen == label && v->t[1].ulValueLen == klass && v->t[2].ulValueLen == id;
}

static CK_RV labelled_key(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE *ph) {
  CK_BYTE id[] = {1, 2, 3};
  CK_ATTRIBUTE t[] = {{CKA_LABEL, (void *)"real", 4}, {CKA_ID, id, sizeof(id)}};
  CK_RV rv = create_mac_key(h, ph);
  return rv != CKR_OK ? rv : g_api->C_SetAttributeValue(h, *ph, t, 2);
}

static CK_ULONG found_by_label(int slot, const char *label) {
  CK_ATTRIBUTE t = {CKA_LABEL, (void *)label, strlen(label)};
  CK_OBJECT_HANDLE h[4];
  CK_ULONG n = 99;
  if (g_api->C_FindObjectsInit(g_s[slot], &t, 1) != CKR_OK ||
      g_api->C_FindObjects(g_s[slot], h, 4, &n) != CKR_OK ||
      g_api->C_FindObjectsFinal(g_s[slot]) != CKR_OK) return 99;
  return n;
}

static void wrong_attributes(void) {
  CK_OBJECT_HANDLE key[2] = {0, 0};
  struct view v;
  CK_BYTE big[300];
  CK_ATTRIBUTE one = {CKA_ID, NULL_PTR, 0};
  CK_ATTRIBUTE vendor = {CKA_VENDOR_DEFINED | 7, big, sizeof(big)};
  const CK_ULONG k = sizeof(CK_OBJECT_CLASS);
  CK_RV rv;
  CHECK(labelled_key(g_s[0], &key[0]) == CKR_OK && labelled_key(g_s[1], &key[1]) == CKR_OK,
        "attributes: a key on each token");
  CHECK(look(0, key[0], &v) == CKR_OK && shows(&v, 4, k, 3), "attributes: without a rule");

  live("[slot.0]\nattributes = [\"CKA_LABEL:missing\"]\n");
  CHECK(look(0, key[0], &v) == CKR_ATTRIBUTE_TYPE_INVALID && shows(&v, GONE, k, 3) &&
            v.label[0] == 0xEE && v.klass == CKO_SECRET_KEY && v.id[2] == 3,
        "attributes: missing, the others are answered");
  CHECK(hit("C_GetAttributeValue", "attributes CKA_LABEL:missing, call 1"), "trace: attributes");
  CHECK(look(1, key[1], &v) == CKR_OK && shows(&v, 4, k, 3), "attributes: slot 1 is normal");
  CHECK(found_by_label(0, "real") == 1, "attributes: search works with the real value");
  CHECK(sign_init(g_s[0], key[0]) == CKR_OK && sign(g_s[0]) == CKR_OK,
        "attributes: and so does the key");

  live("[slot.0]\nattributes = [\"0x3:stop\"]\n");
  CHECK(look(0, key[0], &v) == CKR_ATTRIBUTE_TYPE_INVALID && shows(&v, GONE, k, 16) &&
            v.klass != CKO_SECRET_KEY && v.id[0] == 0xEE,
        "attributes: stop, the rest is not touched");

  live("[slot.0]\nattributes = [\"CKA_LABEL:length:0\", \"CKA_ID:length:300\"]\n");
  rv = g_api->C_GetAttributeValue(g_s[0], key[0], &one, 1);
  CHECK(rv == CKR_OK && one.ulValueLen == 300, "attributes: length, asked for");
  one.pValue = big;
  memset(big, 0, sizeof(big));
  rv = g_api->C_GetAttributeValue(g_s[0], key[0], &one, 1);
  CHECK(rv == CKR_OK && one.ulValueLen == 300 && big[0] == 1 && big[2] == 3 && big[299] == 3,
        "attributes: length, the real value repeated");
  CHECK(look(0, key[0], &v) == CKR_BUFFER_TOO_SMALL && shows(&v, 0, k, GONE) &&
            v.id[0] == 0xEE,
        "attributes: length 0, and too long for the buffer");
  live("[slot.0]\nattributes = [\"CKA_LABEL:length:2\"]\n");
  CHECK(look(0, key[0], &v) == CKR_OK && shows(&v, 2, k, 3) && v.label[1] == 'e' &&
            v.label[2] == 0xEE,
        "attributes: length, the real value cut");

  live("[slot.0]\nattributes = [\"CKA_CLASS:value:0200000000000000\","
       " \"0x80000007:value:c3\"]\n");
  CHECK(look(0, key[0], &v) == CKR_OK && v.klass == CKO_PUBLIC_KEY,
        "attributes: value");
  CHECK(g_api->C_GetAttributeValue(g_s[0], key[0], &vendor, 1) == CKR_OK &&
            vendor.ulValueLen == 1 && big[0] == 0xc3,
        "attributes: value of an attribute the object does not have");
  vendor.ulValueLen = sizeof(big);
  CHECK(g_api->C_GetAttributeValue(g_s[0], 9999, &vendor, 1) == CKR_OBJECT_HANDLE_INVALID,
        "attributes: but the object has to exist");
  live("");
  CHECK(look(0, key[0], &v) == CKR_OK && shows(&v, 4, k, 3) && memcmp(v.label, "real", 4) == 0,
        "attributes: nothing was stored");
}

static int listed(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_ULONG *n) {
  static CK_MECHANISM_TYPE list[1024];
  CK_ULONG i, asked = 0;
  int hits = 0;
  if (g_api->C_GetMechanismList(slot, NULL_PTR, &asked) != CKR_OK || asked > 1024) return -1;
  *n = asked;
  if (g_api->C_GetMechanismList(slot, list, n) != CKR_OK || *n != asked) return -1;
  for (i = 0; i < *n; i++) hits += list[i] == type;
  return hits;
}

static void hidden_mechanisms(void) {
  CK_MECHANISM_INFO info;
  CK_ULONG broken = 0, normal = 0;
  CK_OBJECT_HANDLE key = 0;
  live("[slot.0]\nhide_mechanisms = [\"CKM_SHA256_HMAC\", \"0x1087\"]\n");
  CHECK(listed(0, CKM_SHA256_HMAC, &broken) == 0 && listed(1, CKM_SHA256_HMAC, &normal) == 1 &&
            broken + 2 == normal,
        "mechanisms: gone from one list");
  CHECK(both(g_api->C_GetMechanismInfo(0, CKM_AES_GCM, &info), CKR_MECHANISM_INVALID,
             g_api->C_GetMechanismInfo(1, CKM_AES_GCM, &info), CKR_OK),
        "mechanisms: C_GetMechanismInfo");
  CHECK(hit("C_GetMechanismList", "hide_mechanisms CKM_SHA256_HMAC, call 1") &&
            hit("C_GetMechanismInfo", "hide_mechanisms 0x1087, call 1"),
        "trace: hidden mechanisms");
  CHECK(create_mac_key(g_s[0], &key) == CKR_OK && sign_init(g_s[0], key) == CKR_OK &&
            sign(g_s[0]) == CKR_OK,
        "mechanisms: a hidden one still works");
  live("");
}

/* With `mechanisms` the others are not there, in every call that takes one. */
static void only_mechanisms(void) {
  CK_MECHANISM_TYPE list[4];
  CK_MECHANISM_INFO info;
  CK_MECHANISM hmac = {CKM_SHA256_HMAC, NULL_PTR, 0}, sha = {CKM_SHA256, NULL_PTR, 0};
  CK_MECHANISM gen = {CKM_AES_KEY_GEN, NULL_PTR, 0};
  CK_SESSION_HANDLE s = g_s[0];
  CK_OBJECT_HANDLE key = 0, k1 = 0, k2 = 0;
  CK_BYTE out[256];
  CK_ULONG n = 4, len = sizeof(out);
  size_t i;
  CHECK(create_mac_key(s, &key) == CKR_OK, "only: a key");
  live("[slot.0]\nmechanisms = [\"CKM_AES_ECB\", \"CKM_SHA256\", \"0x80000099\"]\n"
       "hide_mechanisms = [\"CKM_AES_ECB\"]\n");
  CHECK(g_api->C_GetMechanismList(0, list, &n) == CKR_OK && n == 1 && list[0] == CKM_SHA256,
        "only: the list");
  CHECK(both(g_api->C_GetMechanismInfo(0, CKM_SHA256_HMAC, &info), CKR_MECHANISM_INVALID,
             g_api->C_GetMechanismInfo(1, CKM_SHA256_HMAC, &info), CKR_OK) &&
            g_api->C_GetMechanismInfo(0, CKM_SHA256, &info) == CKR_OK,
        "only: C_GetMechanismInfo");
  {
    const struct {
      const char *name;
      CK_RV rv;
    } calls[] = {
        {"C_EncryptInit", g_api->C_EncryptInit(s, &hmac, key)},
        {"C_DecryptInit", g_api->C_DecryptInit(s, &hmac, key)},
        {"C_DigestInit", g_api->C_DigestInit(s, &hmac)},
        {"C_SignInit", g_api->C_SignInit(s, &hmac, key)},
        {"C_SignRecoverInit", g_api->C_SignRecoverInit(s, &hmac, key)},
        {"C_VerifyInit", g_api->C_VerifyInit(s, &hmac, key)},
        {"C_VerifyRecoverInit", g_api->C_VerifyRecoverInit(s, &hmac, key)},
        {"C_VerifySignatureInit", g_api->C_VerifySignatureInit(s, &hmac, key, out, 32)},
        {"C_MessageEncryptInit", g_api->C_MessageEncryptInit(s, &hmac, key)},
        {"C_MessageDecryptInit", g_api->C_MessageDecryptInit(s, &hmac, key)},
        {"C_MessageSignInit", g_api->C_MessageSignInit(s, &hmac, key)},
        {"C_MessageVerifyInit", g_api->C_MessageVerifyInit(s, &hmac, key)},
        {"C_GenerateKey", g_api->C_GenerateKey(s, &gen, NULL_PTR, 0, &k1)},
        {"C_GenerateKeyPair",
         g_api->C_GenerateKeyPair(s, &gen, NULL_PTR, 0, NULL_PTR, 0, &k1, &k2)},
        {"C_WrapKey", g_api->C_WrapKey(s, &gen, key, key, out, &len)},
        {"C_UnwrapKey", g_api->C_UnwrapKey(s, &gen, key, out, 32, NULL_PTR, 0, &k1)},
        {"C_DeriveKey", g_api->C_DeriveKey(s, &gen, key, NULL_PTR, 0, &k1)},
        {"C_EncapsulateKey",
         g_api->C_EncapsulateKey(s, &gen, key, NULL_PTR, 0, out, &len, &k1)},
        {"C_DecapsulateKey",
         g_api->C_DecapsulateKey(s, &gen, key, NULL_PTR, 0, out, 32, &k1)},
        {"C_WrapKeyAuthenticated",
         g_api->C_WrapKeyAuthenticated(s, &gen, key, key, NULL_PTR, 0, out, &len)},
        {"C_UnwrapKeyAuthenticated",
         g_api->C_UnwrapKeyAuthenticated(s, &gen, key, out, 32, NULL_PTR, 0, NULL_PTR, 0, &k1)},
    };
    for (i = 0; i < sizeof(calls) / sizeof(calls[0]); i++)
      CHECK(calls[i].rv == CKR_MECHANISM_INVALID, "only: %s refuses (0x%lx)", calls[i].name,
            calls[i].rv);
  }
  CHECK(g_api->C_DigestInit(s, &sha) == CKR_OK && g_api->C_DigestInit(s, NULL_PTR) == CKR_OK,
        "only: a named one works, and can be ended");
  CHECK(g_api->C_DigestInit(9999, &hmac) == CKR_SESSION_HANDLE_INVALID,
        "only: a wrong session is a wrong session");
  CHECK(hit("C_GetMechanismInfo", "mechanisms without CKM_SHA256_HMAC, call 1") &&
            hit("C_SignInit", "mechanisms without CKM_SHA256_HMAC, call 1"),
        "trace: refused mechanisms");
  live("");
  CHECK(g_api->C_SignInit(s, &hmac, key) == CKR_OK && sign(s) == CKR_OK, "only: all are back");
}

static CK_ULONG privkeys_on(CK_SESSION_HANDLE h) {
  CK_OBJECT_CLASS priv = CKO_PRIVATE_KEY;
  CK_ATTRIBUTE only_priv = {CKA_CLASS, &priv, sizeof(priv)};
  CK_OBJECT_HANDLE found[64];
  CK_ULONG total = 0;
  if (g_api->C_FindObjectsInit(h, &only_priv, 1) != CKR_OK) die("find init");
  for (;;) {
    CK_ULONG got = 0;
    if (g_api->C_FindObjects(h, found, 64, &got) != CKR_OK) die("find");
    if (got == 0) break;
    total += got;
  }
  if (g_api->C_FindObjectsFinal(h) != CKR_OK) die("find final");
  return total;
}

static CK_RV gen_ec(CK_SESSION_HANDLE h, const CK_BYTE *params, CK_ULONG n,
                   CK_OBJECT_HANDLE *pub, CK_OBJECT_HANDLE *priv) {
  CK_MECHANISM gen = {CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0};
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_ATTRIBUTE pubT[] = {{CKA_TOKEN, &no, sizeof(no)},
                         {CKA_EC_PARAMS, (void *)params, n}};
  CK_ATTRIBUTE privT[] = {{CKA_TOKEN, &no, sizeof(no)},
                          {CKA_SENSITIVE, &no, sizeof(no)},
                          {CKA_EXTRACTABLE, &yes, sizeof(yes)}};
  *pub = *priv = 0;
  return g_api->C_GenerateKeyPair(h, &gen, pubT, 2, privT, 3, pub, priv);
}

static CK_RV gen_rsa(CK_SESSION_HANDLE h, CK_ULONG bits, CK_OBJECT_HANDLE *pub,
                     CK_OBJECT_HANDLE *priv) {
  CK_MECHANISM gen = {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0};
  CK_BBOOL no = CK_FALSE;
  CK_ATTRIBUTE pubT[] = {{CKA_TOKEN, &no, sizeof(no)},
                         {CKA_MODULUS_BITS, &bits, sizeof(bits)}};
  CK_ATTRIBUTE privT[] = {{CKA_TOKEN, &no, sizeof(no)}};
  *pub = *priv = 0;
  return g_api->C_GenerateKeyPair(h, &gen, pubT, 2, privT, 1, pub, priv);
}

/* Generation allowlists: slot 0 generates a subset, slot 1 all (#127). */
static void gen_allowances(void) {
  static const CK_BYTE p256[] = {0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE,
                                 0x3D, 0x03, 0x01, 0x07};
  static const CK_BYTE p384[] = {0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22};
  static const CK_BYTE p521[] = {0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23};
  static const CK_BYTE junk[] = {0xFF, 0x01, 0x02};
  CK_MECHANISM_INFO info;
  CK_OBJECT_HANDLE mac = 0, pub = 0, priv = 0, moved = 0, aes = 0;
  CK_ULONG before;
  CK_BYTE d[66];
  CK_ATTRIBUTE rd = {CKA_VALUE, d, sizeof(d)};

  CHECK(g_api->C_GetMechanismInfo(0, CKM_EC_KEY_PAIR_GEN, &info) == CKR_OK &&
            info.ulMinKeySize == 160 && info.ulMaxKeySize == 571,
        "gen: stock EC bounds");
  CHECK(g_api->C_GetMechanismInfo(0, CKM_RSA_PKCS_KEY_PAIR_GEN, &info) == CKR_OK &&
            info.ulMinKeySize == 1024 && info.ulMaxKeySize == 4096,
        "gen: stock RSA bounds");
  CHECK(create_mac_key(g_s[0], &mac) == CKR_OK, "gen: an existing key");

  live("[slot.0]\ngen_ec_curves = [\"P-256\", \"P-384\"]\ngen_rsa_sizes = [\"1024\", \"2048\"]\n");
  CHECK(g_api->C_GetMechanismInfo(0, CKM_EC_KEY_PAIR_GEN, &info) == CKR_OK &&
            info.ulMinKeySize == 256 && info.ulMaxKeySize == 384,
        "gen: narrowed EC bounds");
  CHECK(g_api->C_GetMechanismInfo(1, CKM_EC_KEY_PAIR_GEN, &info) == CKR_OK &&
            info.ulMinKeySize == 160 && info.ulMaxKeySize == 571,
        "gen: the other slot keeps its EC bounds");
  CHECK(g_api->C_GetMechanismInfo(0, CKM_RSA_PKCS_KEY_PAIR_GEN, &info) == CKR_OK &&
            info.ulMinKeySize == 1024 && info.ulMaxKeySize == 2048,
        "gen: narrowed RSA bounds");
  CHECK(g_api->C_GetMechanismInfo(1, CKM_RSA_PKCS_KEY_PAIR_GEN, &info) == CKR_OK &&
            info.ulMinKeySize == 1024 && info.ulMaxKeySize == 4096,
        "gen: the other slot keeps its RSA bounds");

  before = privkeys_on(g_s[0]);
  CHECK(gen_ec(g_s[0], p521, sizeof(p521), &pub, &priv) == CKR_CURVE_NOT_SUPPORTED &&
            pub == 0 && priv == 0 && privkeys_on(g_s[0]) == before,
        "gen: P-521 is refused with no objects");
  CHECK(gen_rsa(g_s[0], 1536, &pub, &priv) == CKR_KEY_SIZE_RANGE && pub == 0 &&
            priv == 0 && privkeys_on(g_s[0]) == before,
        "gen: an interior RSA size is refused with no objects");
  CHECK(gen_ec(g_s[0], p256, sizeof(p256), &pub, &priv) == CKR_OK &&
            privkeys_on(g_s[0]) == before + 1,
        "gen: P-256 works");
  CHECK(gen_rsa(g_s[0], 2048, &pub, &priv) == CKR_OK &&
            privkeys_on(g_s[0]) == before + 2,
        "gen: RSA-2048 works");
  CHECK(gen_ec(g_s[1], p521, sizeof(p521), &pub, &priv) == CKR_OK,
        "gen: the other slot still takes P-521");

  CHECK(sign_init(g_s[0], mac) == CKR_OK && sign(g_s[0]) == CKR_OK,
        "gen: an existing key still signs");
  CHECK(g_api->C_GetAttributeValue(g_s[1], priv, &rd, 1) == CKR_OK &&
            rd.ulValueLen == sizeof(d),
        "gen: the P-521 value exports");
  {
    CK_OBJECT_CLASS privcls = CKO_PRIVATE_KEY;
    CK_KEY_TYPE eckt = CKK_EC;
    CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
    CK_MECHANISM ecdsa = {CKM_ECDSA, NULL_PTR, 0};
    CK_BYTE digest[32], sig[256];
    CK_ULONG siglen = sizeof(sig);
    CK_ATTRIBUTE imp[] = {{CKA_CLASS, &privcls, sizeof(privcls)},
                          {CKA_KEY_TYPE, &eckt, sizeof(eckt)},
                          {CKA_TOKEN, &no, sizeof(no)},
                          {CKA_SIGN, &yes, sizeof(yes)},
                          {CKA_EC_PARAMS, (void *)p521, sizeof(p521)},
                          {CKA_VALUE, d, sizeof(d)}};
    memset(digest, 0x3c, sizeof(digest));
    CHECK(g_api->C_CreateObject(g_s[0], imp, 6, &moved) == CKR_OK,
          "gen: a P-521 key still imports");
    CHECK(g_api->C_SignInit(g_s[0], &ecdsa, moved) == CKR_OK &&
              g_api->C_Sign(g_s[0], digest, sizeof(digest), sig, &siglen) == CKR_OK &&
              siglen == 132,
          "gen: and signs");
  }
  {
    CK_MECHANISM aesgen = {CKM_AES_KEY_GEN, NULL_PTR, 0};
    CK_OBJECT_CLASS seck = CKO_SECRET_KEY;
    CK_KEY_TYPE aeskt = CKK_AES;
    CK_ULONG vlen = 16;
    CK_BBOOL no = CK_FALSE;
    CK_ATTRIBUTE atmpl[] = {{CKA_CLASS, &seck, sizeof(seck)},
                            {CKA_KEY_TYPE, &aeskt, sizeof(aeskt)},
                            {CKA_VALUE_LEN, &vlen, sizeof(vlen)},
                            {CKA_TOKEN, &no, sizeof(no)}};
    CHECK(g_api->C_GenerateKey(g_s[0], &aesgen, atmpl, 4, &aes) == CKR_OK,
          "gen: other mechanisms are unchanged");
  }
  {
    CK_MECHANISM rsa = {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0};
    CK_BBOOL no = CK_FALSE;
    CK_ATTRIBUTE empty[] = {{CKA_TOKEN, &no, sizeof(no)}};
    CHECK(g_api->C_GenerateKeyPair(g_s[0], &rsa, empty, 1, empty, 1, &pub, &priv) ==
                  CKR_TEMPLATE_INCOMPLETE &&
              gen_ec(g_s[0], junk, sizeof(junk), &pub, &priv) == CKR_DOMAIN_PARAMS_INVALID,
          "gen: malformed templates keep their errors");
  }
  {
    CK_MECHANISM extra = {CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS, NULL_PTR, 0};
    CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
    CK_ATTRIBUTE pubT[] = {{CKA_TOKEN, &no, sizeof(no)},
                           {CKA_EC_PARAMS, (void *)p521, sizeof(p521)}};
    CK_ATTRIBUTE privT[] = {{CKA_TOKEN, &no, sizeof(no)},
                            {CKA_SENSITIVE, &no, sizeof(no)},
                            {CKA_EXTRACTABLE, &yes, sizeof(yes)}};
    pub = priv = 0;
    CHECK(g_api->C_GenerateKeyPair(g_s[0], &extra, pubT, 2, privT, 3, &pub, &priv) == CKR_OK,
          "gen: the extra-bits variant is not governed");
  }

  live("[slot.0]\nmechanisms = [\"CKM_SHA256\"]\ngen_ec_curves = [\"P-256\"]\n");
  CHECK(gen_ec(g_s[0], p256, sizeof(p256), &pub, &priv) == CKR_MECHANISM_INVALID,
        "gen: no allowlist enables a refused mechanism");

  live("gen_ec_curves = [\"P-256\"]\n[slot.0]\ngen_ec_curves = [\"P-384\"]\n");
  CHECK(g_api->C_GetMechanismInfo(0, CKM_EC_KEY_PAIR_GEN, &info) == CKR_OK &&
            info.ulMinKeySize == 384 && info.ulMaxKeySize == 384 &&
            g_api->C_GetMechanismInfo(1, CKM_EC_KEY_PAIR_GEN, &info) == CKR_OK &&
            info.ulMinKeySize == 256 && info.ulMaxKeySize == 256,
        "gen: one list per slot");
  CHECK(gen_ec(g_s[0], p384, sizeof(p384), &pub, &priv) == CKR_OK &&
            gen_ec(g_s[0], p256, sizeof(p256), &pub, &priv) == CKR_CURVE_NOT_SUPPORTED,
        "gen: the slot table wins on its slot");
  CHECK(gen_ec(g_s[1], p256, sizeof(p256), &pub, &priv) == CKR_OK &&
            gen_ec(g_s[1], p384, sizeof(p384), &pub, &priv) == CKR_CURVE_NOT_SUPPORTED,
        "gen: the other slot falls back to global");

  live("");
  CHECK(g_api->C_GetMechanismInfo(0, CKM_EC_KEY_PAIR_GEN, &info) == CKR_OK &&
            info.ulMinKeySize == 160 && info.ulMaxKeySize == 571 &&
            g_api->C_GetMechanismInfo(0, CKM_RSA_PKCS_KEY_PAIR_GEN, &info) == CKR_OK &&
            info.ulMinKeySize == 1024 && info.ulMaxKeySize == 4096,
        "gen: clearing restores discovery");
  CHECK(gen_ec(g_s[0], p521, sizeof(p521), &pub, &priv) == CKR_OK,
        "gen: clearing restores generation");
}

static void long_output(void) {
  CK_MECHANISM m = {CKM_SHA256, NULL_PTR, 0};
  CK_BYTE out[48];
  CK_ULONG n = 0;
  int slot, i, intact;
  live("[slot.0]\noutput = [\"C_Digest:longer:5\"]\n");
  for (slot = 0; slot < 2; slot++) {
    CK_ULONG want = slot == 0 ? 37 : 32;
    memset(out, 0xEE, sizeof(out));
    CHECK(g_api->C_DigestInit(g_s[slot], &m) == CKR_OK &&
              g_api->C_Digest(g_s[slot], (CK_BYTE *)"abc", 3, NULL_PTR, &n) == CKR_OK && n == 32,
          "long output: the length query of slot %d is right", slot);
    n = 31;
    CHECK(g_api->C_Digest(g_s[slot], (CK_BYTE *)"abc", 3, out, &n) == CKR_BUFFER_TOO_SMALL &&
              n == 32 && out[0] == 0xEE,
          "long output: a refused call of slot %d is right", slot);
    CHECK(g_api->C_Digest(g_s[slot], (CK_BYTE *)"abc", 3, out, &n) == CKR_OK && n == want,
          "long output: slot %d reports %lu bytes for a buffer of 32", slot, want);
    for (i = 32, intact = 1; i < 48; i++) intact &= out[i] == 0xEE;
    CHECK(intact && out[0] == 0xba && out[31] == 0xad,
          "long output: slot %d wrote the digest and nothing behind it", slot);
  }
  live("");
}

/* A mistake keeps the previous state. */
static void refused_tables(void) {
  static const char *const bad[] = {
      "[slot.0]\nmax_sessions = 1\n",
      "[slot.0]\nmax_objects = 1\n",
      "[slot.2]\nwrite_protected = true\n",
      "[slot.0]\nfail = [\"C_GetSlotList:*:CKR_HOST_MEMORY\"]\n",
      "attributes = [\"CKA_LABLE:missing\"]\n",
      "hide_mechanisms = [\"CKM_AES_GMC\"]\n",
      "gen_rsa_sizes = []\n",
      "gen_rsa_sizes = [\"1025\"]\n",
      "gen_ec_curves = [\"P-999\"]\n",
      "gen_ec_curves = []\n",
      "output = [\"C_SignInit:longer:4\"]\n",
      "fail = [\"C_Sign:5-3:CKR_DEVICE_ERROR\"]\n",
  };
  size_t i;
  live("[slot.0]\nfail = [\"C_GenerateRandom:*:CKR_DEVICE_ERROR\"]\n");
  CHECK(both(random8(0), CKR_DEVICE_ERROR, random8(1), CKR_OK), "refused: the state before");
  for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    live(bad[i]);
    CHECK(both(random8(0), CKR_DEVICE_ERROR, random8(1), CKR_OK), "refused: %s", bad[i]);
  }
  live("");
}

/* One token of a store is protected: the other one still stores. */
static void protected_store(void) {
  char settings[400];
  CK_OBJECT_HANDLE obj = 0;
  int i;
  snprintf(settings, sizeof(settings),
           TWO_TOKENS "[storage]\nkind = \"sqlite\"\npath = \"%s/two.db\"\n", g_dir);
  if (start_with(settings) != 2) die("two stored tokens");
  open_both();
  live("[slot.0]\nwrite_protected = true\n");
  CHECK(both(create_data(g_s[0], CK_TRUE, &obj), CKR_TOKEN_WRITE_PROTECTED,
             create_data(g_s[1], CK_TRUE, &obj), CKR_OK),
        "store: only slot 1 stores");
  CHECK(create_data(g_s[0], CK_FALSE, &obj) == CKR_OK, "store: session objects on slot 0");
  for (i = 0; i < 2; i++)
    CHECK(both(login(g_s[0], CKU_USER, "9999"), CKR_PIN_INCORRECT,
               login(g_s[1], CKU_USER, "9999"), CKR_PIN_INCORRECT),
          "store: wrong PIN %d", i + 1);
  CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "store: C_Finalize");
  live("");
  if (start_with(settings) != 2) die("two stored tokens again");
  CHECK((flags_of(0) & CKF_USER_PIN_FINAL_TRY) == 0 && (flags_of(1) & CKF_USER_PIN_FINAL_TRY) != 0,
        "store: wrong PINs are stored for slot 1 only");
  open_both();
  for (i = 0; i < 2; i++) {
    CK_ULONG n = 99;
    CK_OBJECT_CLASS data = CKO_DATA;
    CK_ATTRIBUTE only_data = {CKA_CLASS, &data, sizeof(data)};
    CHECK(g_api->C_FindObjectsInit(g_s[i], &only_data, 1) == CKR_OK &&
              g_api->C_FindObjects(g_s[i], &obj, 1, &n) == CKR_OK && n == (CK_ULONG)i,
          "store: slot %d holds %d objects", i, i);
  }
  CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "store: C_Finalize again");
}

static void two_tokens(void) {
  if (start_with(TWO_TOKENS) != 2) die("two tokens");
  open_both();
  slot_tables();
  wrong_attributes();
  hidden_mechanisms();
  only_mechanisms();
  gen_allowances();
  long_output();
  refused_tables();
  CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "two tokens: C_Finalize");
  protected_store();
}

struct wait {
  CK_RV rv;
  CK_SLOT_ID slot;
};

static void *wait_for_event(void *arg) {
  struct wait *w = arg;
  w->rv = g_api->C_WaitForSlotEvent(0, &w->slot, NULL_PTR);
  return NULL;
}

static void removed_token(void) {
  CK_SESSION_HANDLE h;
  CK_SLOT_ID slot = 77;
  CK_SLOT_INFO info;
  CK_FLAGS flags;
  struct wait w = {CKR_GENERAL_ERROR, 77};
  pthread_t t;
  CHECK(open_session(0, &h) == CKR_OK, "removed: session");
  CHECK(g_api->C_WaitForSlotEvent(CKF_DONT_BLOCK, &slot, NULL_PTR) == CKR_NO_EVENT,
        "removed: no event yet");
  /* Nobody else calls the module: the waiting call itself must see the
   * change. pkcs11-proxy-ng forwards no blocking wait: poll there. */
  if (g_proxied) {
    live("token_present = false\n");
    w.rv = g_api->C_WaitForSlotEvent(CKF_DONT_BLOCK, &w.slot, NULL_PTR);
  } else {
    if (pthread_create(&t, NULL, wait_for_event, &w) != 0) die("thread");
    live("token_present = false\n");
    pthread_join(t, NULL);
  }
  CHECK(w.rv == CKR_OK && w.slot == g_slot, "removed: the waiting call reports the slot");
  CHECK(slots(CK_TRUE) == 0 && slots(CK_FALSE) == 1, "removed: slot without token");
  CHECK(g_api->C_GetSlotInfo(g_slot, &info) == CKR_OK &&
            (info.flags & CKF_TOKEN_PRESENT) == 0 &&
            (info.flags & CKF_REMOVABLE_DEVICE) != 0,
        "removed: slot flags");
  CHECK(token_flags(&flags) == CKR_TOKEN_NOT_PRESENT, "removed: C_GetTokenInfo");
  CHECK(session_alive(h) == CKR_SESSION_HANDLE_INVALID, "removed: the session is gone");
  CHECK(open_session(0, &h) == CKR_TOKEN_NOT_PRESENT, "removed: C_OpenSession");
  live("token_present = true\n");
  CHECK(slots(CK_TRUE) == 1 && open_session(0, &h) == CKR_OK, "removed: back again");
  CHECK(g_api->C_WaitForSlotEvent(CKF_DONT_BLOCK, &slot, NULL_PTR) == CKR_OK && slot == g_slot,
        "removed: insertion is an event too");
  CHECK(g_api->C_CloseSession(h) == CKR_OK, "removed: close");
}

/* C_Finalize always works and ends a waiting call; C_Initialize can
 * fail, and discovery cannot. */
static void intervals(void) {
  struct wait w = {CKR_OK, 77};
  pthread_t t;
  CK_FUNCTION_LIST *list = NULL;
  CK_INTERFACE *iface = NULL;
  CK_FLAGS flags;
  if (pthread_create(&t, NULL, wait_for_event, &w) != 0) die("thread");
  /* Give the thread time to enter the wait; either order must end it. */
  usleep(200000);
  live("fail = [\"C_Initialize:*:CKR_DEVICE_ERROR\"]\nwrite_protected = true\n");
  CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "intervals: C_Finalize");
  pthread_join(t, NULL);
  CHECK(w.rv == CKR_CRYPTOKI_NOT_INITIALIZED, "intervals: the waiting call ends");
  CHECK(g_api->C_Initialize(NULL_PTR) == CKR_DEVICE_ERROR, "intervals: C_Initialize fails");
  CHECK(token_flags(&flags) == CKR_CRYPTOKI_NOT_INITIALIZED,
        "intervals: and nothing is initialized");
  CHECK(g_api->C_GetFunctionList(&list) == CKR_OK && list == g_api240 &&
            g_api->C_GetInterface(NULL_PTR, NULL_PTR, &iface, 0) == CKR_OK,
        "intervals: discovery works");
  live("report = [\"C_Initialize:*:CKR_CRYPTOKI_ALREADY_INITIALIZED\"]\n");
  CHECK(g_api->C_Initialize(NULL_PTR) == CKR_CRYPTOKI_ALREADY_INITIALIZED && slots(CK_TRUE) == 1 &&
            g_api->C_Finalize(NULL_PTR) == CKR_OK,
        "intervals: C_Initialize works and reports an error");
  live("fail = [\"*:*:CKR_DEVICE_ERROR\"]\nwrite_protected = true\n");
  CHECK(g_api->C_Initialize(NULL_PTR) == CKR_OK && slots(CK_TRUE) == 99,
        "intervals: a * leaves C_Initialize alone");
  live("write_protected = true\n");
  CHECK(token_flags(&flags) == CKR_OK && (flags & CKF_WRITE_PROTECTED) != 0,
        "intervals: the file counts from the first call on");
  CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "intervals: C_Finalize again");
  live("token_present = false\n");
  CHECK(g_api->C_Initialize(NULL_PTR) == CKR_OK && slots(CK_FALSE) == 1 &&
            slots(CK_TRUE) == 0,
        "intervals: a start without the token");
  live("token_present = true\n");
  CHECK(slots(CK_TRUE) == 1, "intervals: the token comes later");
  CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "intervals: C_Finalize, last");
}

int main(int argc, char **argv) {
  void *so;
  CK_C_GetInterface get_interface;
  CK_C_GetFunctionList get_list;
  CK_INTERFACE *iface = NULL;
  CK_VERSION v = {3, 2};
  if (argc != 2 && argc != 3) die("usage");
  alarm(300); /* hang guard */
  setup();
  so = dlopen(argv[1], RTLD_NOW);
  if (!so) die(dlerror());
  *(void **)&get_interface = dlsym(so, "C_GetInterface");
  *(void **)&get_list = dlsym(so, "C_GetFunctionList");
  if (!get_interface || !get_list) die("dlsym");
  if (get_interface((CK_UTF8CHAR *)"PKCS 11", &v, &iface, 0) != CKR_OK ||
      get_list(&g_api240) != CKR_OK) die("discovery");
  g_api = (CK_FUNCTION_LIST_3_2 *)iface->pFunctionList;
  if (argc == 3) return crashing_client(argv[2]);

  CHECK(g_api->C_Initialize(NULL_PTR) == CKR_OK, "C_Initialize");
  {
    CK_ULONG n = 1; /* a proxy numbers the slots itself */
    if (g_api->C_GetSlotList(CK_TRUE, &g_slot, &n) != CKR_OK || n != 1) die("slot");
  }
  no_file();
  failures();
  rules();
  refused_report();
  if (!g_proxied) crashes(argv[1]);
  end_of_operation();
  delay();
  write_protection();
  limits();
  pin_change_required();
  /* Whether a NULL PIN arrives as one is the transport's business. */
  if (!g_proxied) protected_path();
  dropped_sessions();
  removed_token();
  /* A proxy daemon keeps its module initialized. */
  if (!g_proxied) intervals();
  if (!g_proxied) pin_tries();
  if (!g_proxied) two_tokens();

  printf(g_failures ? "consumer_live_control: %d FAILURES\n"
                    : "consumer_live_control: all passing (%d failures)\n",
         g_failures);
  return g_failures ? 1 : 0;
}
