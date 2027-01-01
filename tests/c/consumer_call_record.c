/* tests/c/consumer_call_record.c - HASKOKI_CALLS and HASKOKI_CALL_LOG.
 *
 * A child process makes a known set of calls: before C_Initialize, in two
 * intervals, from two threads, from a fork child, and after the last
 * C_Finalize. The parent then reads both files: every call is counted
 * once, in the right set, and the log has each of them with its order.
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_call_record <path-to-libhaskoki.so>
 */
#define _POSIX_C_SOURCE 200809L

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include <pthread.h>
#include <sys/wait.h>

#include "prelude.h"

#define PER_THREAD 500

static int g_failures = 0;
static CK_FUNCTION_LIST_3_2_PTR f;

static void *random_calls(void *arg) {
  CK_SESSION_HANDLE s = *(CK_SESSION_HANDLE *)arg;
  CK_BYTE b[16];
  int i;
  for (i = 0; i < PER_THREAD; i++)
    (void)f->C_GenerateRandom(s, b, sizeof b);
  return NULL;
}

/* The calls. Their return codes are what the files must show. */
static int workload(const char *module) {
  CK_MECHANISM sha = {CKM_SHA256, NULL_PTR, 0};
  CK_VERSION v = {3, 2};
  CK_INTERFACE_PTR face = NULL_PTR;
  CK_INFO info;
  CK_SLOT_ID slots[16];
  CK_SESSION_HANDLE s[2] = {0, 0};
  CK_BYTE out[32];
  CK_ULONG n = 16, len;
  pthread_t t[2];
  pid_t kid;
  int i;
  void *h = dlopen(module, RTLD_NOW | RTLD_LOCAL);
  CK_C_GetInterface get =
      h ? (CK_C_GetInterface)dlsym(h, "C_GetInterface") : NULL;
  if (!get || get((CK_UTF8CHAR_PTR) "PKCS 11", &v, &face, 0) != CKR_OK)
    return 2;
  f = (CK_FUNCTION_LIST_3_2_PTR)face->pFunctionList;

  (void)f->C_CloseSession(1); /* too early: CKR_CRYPTOKI_NOT_INITIALIZED */
  (void)f->C_Initialize(NULL_PTR);
  (void)f->C_GetInfo(&info);
  (void)f->C_GetSlotList(CK_TRUE, slots, &n);
  (void)f->C_OpenSession(slots[0], CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, s);
  (void)f->C_Login(s[0], CKU_USER, (CK_UTF8CHAR_PTR) "notthepin", 9);
  for (i = 0; i < 3; i++) {
    len = sizeof out;
    (void)f->C_DigestInit(s[0], &sha);
    (void)f->C_Digest(s[0], (CK_BYTE_PTR) "plaintext", 9, out, &len);
  }
  len = sizeof out;
  (void)f->C_Digest(s[0], (CK_BYTE_PTR) "abc", 3, out, &len); /* no init */
  (void)f->C_Finalize(NULL_PTR);

  (void)f->C_Initialize(NULL_PTR);
  for (i = 0; i < 2; i++)
    (void)f->C_OpenSession(slots[0], CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR,
                           &s[i]);
  for (i = 0; i < 2; i++)
    (void)pthread_create(&t[i], NULL, random_calls, &s[i]);
  for (i = 0; i < 2; i++)
    (void)pthread_join(t[i], NULL);
  kid = fork();
  if (kid == 0) {
    (void)f->C_CloseSession(7); /* not initialized in the child */
    exit(0);
  }
  (void)waitpid(kid, NULL, 0);
  (void)f->C_Finalize(NULL_PTR);

  (void)f->C_Finalize(NULL_PTR); /* not initialized any more */
  return 0;
}

static char *slurp(const char *path) {
  FILE *in = fopen(path, "r");
  char *text = calloc(1, 4u << 20);
  if (in && text)
    (void)!fread(text, 1, (4u << 20) - 1, in);
  if (in)
    fclose(in);
  return text;
}

static int count_of(const char *text, const char *what) {
  int n = 0;
  for (; (text = strstr(text, what)) != NULL; text += strlen(what))
    n++;
  return n;
}

/* The first line with all three texts, or "". */
static const char *line_with(char *text, const char *a, const char *b,
                             const char *c) {
  static char line[65536];
  char *at = text, *end;
  for (; (end = strchr(at, '\n')) != NULL; at = end + 1) {
    size_t n = (size_t)(end - at);
    if (n >= sizeof line)
      continue;
    memcpy(line, at, n);
    line[n] = 0;
    if (strstr(line, a) && strstr(line, b) && strstr(line, c))
      return line;
  }
  return "";
}

static void check_counts(char *text, const char *pid) {
  const char *one = line_with(text, pid, "\"set\":1,", "\"event\":\"end\"");
  CHECK(strstr(one, "\"why\":\"finalize\"") != NULL, "set 1 ends at C_Finalize");
  CHECK(strstr(one, "\"calls\":15,") != NULL, "set 1 has 15 calls");
  CHECK(strstr(one, "\"lost\":0,") != NULL, "set 1 lost nothing");
  CHECK(strstr(one, "{\"fn\":\"C_GetInterface\",\"rv\":0,\"n\":1}") != NULL,
        "discovery is counted");
  CHECK(strstr(one, "{\"fn\":\"C_CloseSession\",\"rv\":400,\"n\":1}") != NULL,
        "the call before C_Initialize is counted");
  CHECK(strstr(one, "{\"fn\":\"C_GetInfo\",\"rv\":0,\"n\":1}") != NULL,
        "C_GetInfo of a versioned table counts once");
  CHECK(strstr(one, "{\"fn\":\"C_DigestInit\",\"rv\":0,\"mechanism\":592,"
                    "\"n\":3}") != NULL,
        "an init names its mechanism");
  CHECK(strstr(one, "{\"fn\":\"C_Digest\",\"rv\":0,\"n\":3}") != NULL &&
            strstr(one, "{\"fn\":\"C_Digest\",\"rv\":145,\"n\":1}") != NULL,
        "each return code has its own number");
  CHECK(strstr(one, "{\"fn\":\"C_Login\",\"rv\":160,\"n\":1}") != NULL,
        "the wrong PIN is counted");
  CHECK(strstr(one, "{\"fn\":\"C_Finalize\",\"rv\":0,\"n\":1}") != NULL,
        "C_Finalize is in the set that it ends");

  one = line_with(text, pid, "\"set\":2,", "\"event\":\"end\"");
  CHECK(strstr(one, "{\"fn\":\"C_GenerateRandom\",\"rv\":0,\"n\":1000}") != NULL,
        "calls of two threads are all counted");
  CHECK(strstr(one, "C_CloseSession") == NULL,
        "the call of the fork child is not in the parent's set");
  one = line_with(text, pid, "\"set\":3,", "\"event\":\"end\"");
  CHECK(strstr(one, "\"why\":\"exit\"") != NULL &&
            strstr(one, "{\"fn\":\"C_Finalize\",\"rv\":400,\"n\":1}") != NULL,
        "calls after the last C_Finalize are written at exit");
  CHECK(count_of(text, pid) == 6, "three sets, each with a start and an end");
  CHECK(count_of(text, "\"event\":\"start\"") == 4 &&
            count_of(text, "\"event\":\"end\"") == 4,
        "the fork child has a set of its own");
}

static void check_log(char *text, const char *pid) {
  static unsigned char seen[8192];
  int calls = 0, ordered = 1, most = 0, i, whole = 1;
  char *at = text, *end;
  for (; (end = strchr(at, '\n')) != NULL; at = end + 1) {
    const char *in, *out;
    int a, b;
    *end = 0;
    in = strstr(at, "\"in\":");
    out = strstr(at, "\"out\":");
    if (strstr(at, pid) && in && out) {
      a = atoi(in + 5);
      b = atoi(out + 6);
      calls++;
      if (a >= b || b >= (int)sizeof seen || seen[a] || seen[b])
        ordered = 0;
      else
        seen[a] = seen[b] = 1;
      if (b > most)
        most = b;
    }
    *end = '\n';
  }
  for (i = 0; i <= most; i++)
    whole = whole && seen[i];
  CHECK(calls == 15 + 1004 + 1, "the log has every call (%d)", calls);
  CHECK(ordered, "a call ends after it began, and no number comes twice");
  CHECK(whole && most == 2 * calls - 1, "the numbers have no gap");
  CHECK(strstr(line_with(text, "\"C_GetSlotList\"", pid, "\"rv\":0"),
               "\"args\":[1,\"ptr\",1]") != NULL,
        "an argument is its value, a pointer or the number it gave out");
  CHECK(strstr(line_with(text, "\"C_DigestInit\"", pid, "\"rv\":0"),
               "{\"mechanism\":592}]") != NULL,
        "a mechanism is its type");
  CHECK(strstr(line_with(text, "\"C_Digest\"", pid, "\"rv\":0"),
               ",\"ptr\",9,\"ptr\",32]") != NULL,
        "C_Digest shows its lengths");
  CHECK(strstr(line_with(text, "\"C_Initialize\"", pid, "\"rv\":0"),
               "\"args\":[null]") != NULL,
        "a NULL pointer is null");
  CHECK(!strstr(text, "notthepin") && !strstr(text, "plaintext"),
        "no PIN and no data in the log");
}

int main(int argc, char **argv) {
  char cfg[256] = "", dir[] = "/tmp/hsk-calls-XXXXXX", counts[64], log[64];
  char pid[32], *text;
  int status = 0;
  pid_t kid;
  if (argc != 2 || !mkdtemp(dir)) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  hsk_write_default_config(cfg, sizeof cfg, "calls");
  snprintf(counts, sizeof counts, "%s/counts", dir);
  snprintf(log, sizeof log, "%s/log", dir);
  setenv("HASKOKI_CALLS", counts, 1);
  setenv("HASKOKI_CALL_LOG", log, 1);
  kid = fork();
  if (kid == 0)
    exit(workload(argv[1]));
  (void)waitpid(kid, &status, 0);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "the workload runs");
  snprintf(pid, sizeof pid, "\"pid\":%ld,", (long)kid);

  text = slurp(counts);
  check_counts(text, pid);
  CHECK(!strstr(text, "\"event\":\"call\""), "the counts have no single call");
  free(text);
  text = slurp(log);
  check_log(text, pid);
  free(text);

  /* A file that cannot be opened changes no call. */
  setenv("HASKOKI_CALLS", "/nonexistent/counts", 1);
  unsetenv("HASKOKI_CALL_LOG");
  kid = fork();
  if (kid == 0)
    exit(workload(argv[1]));
  (void)waitpid(kid, &status, 0);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "the workload runs without its file");

  unlink(counts);
  unlink(log);
  rmdir(dir);
  unlink(cfg);
  printf("%s: consumer_call_record\n", g_failures == 0 ? "PASS" : "FAIL");
  return g_failures == 0 ? 0 : 1;
}
