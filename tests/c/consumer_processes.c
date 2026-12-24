/* tests/c/consumer_processes.c - several processes use one token.
 *
 * The parent starts workers (this program again, one process each) that
 * load the module on the same SQLite store, and tells them over a pipe
 * what to call. So every step has a fixed order across processes, with
 * no sleeps. The legs: objects, handles, PINs, login state, C_InitToken,
 * detached jobs, kill -9, first creation, and a load of many processes
 * of which one is killed in the middle.
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_processes <path-to-libhaskoki.so>
 */
#define _GNU_SOURCE

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define HANG_GUARD 300
#define USER_PIN "1234"
#define SO_PIN "5678"
#define MAX_FOUND 512

static int g_failures = 0;
static const char *g_self;
static const char *g_so;
static char g_dir[256];
static char g_db[300];
static char g_cfg[300];

#define CHECK(cond, ...)                                                   \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("FAIL [%s:%d]: ", __FILE__, __LINE__);                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("ok: ");                                                      \
    }                                                                      \
    printf(__VA_ARGS__);                                                   \
    printf("\n");                                                          \
  } while (0)

static void die(const char *what) {
  perror(what);
  exit(2);
}

/* ---- the worker: one process with the module loaded ---------------- */

static CK_FUNCTION_LIST_3_2 *api;
static CK_BYTE g_digest[64];

static void load_module(const char *so) {
  CK_VERSION want = {3, 2};
  CK_INTERFACE_PTR iface = NULL;
  CK_C_GetInterface get = NULL;
  void *module = dlopen(so, RTLD_NOW | RTLD_LOCAL);
  if (module == NULL) {
    fprintf(stderr, "dlopen: %s\n", dlerror());
    exit(2);
  }
  *(void **)(&get) = dlsym(module, "C_GetInterface");
  if (get == NULL || get(NULL, &want, &iface, 0) != CKR_OK) {
    fprintf(stderr, "no 3.2 interface\n");
    exit(2);
  }
  api = (CK_FUNCTION_LIST_3_2 *)iface->pFunctionList;
}

/* An HMAC key: its value can be read, so one object serves the attribute
 * and the key legs. */
static CK_RV create_key(CK_SESSION_HANDLE s, const char *label,
                        const char *value, CK_BBOOL token,
                        CK_OBJECT_HANDLE *out) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE type = CKK_GENERIC_SECRET;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_ATTRIBUTE t[] = {
      {CKA_CLASS, &cls, sizeof(cls)},
      {CKA_KEY_TYPE, &type, sizeof(type)},
      {CKA_TOKEN, &token, sizeof(token)},
      {CKA_PRIVATE, &no, sizeof(no)},
      {CKA_SENSITIVE, &no, sizeof(no)},
      {CKA_EXTRACTABLE, &yes, sizeof(yes)},
      {CKA_SIGN, &yes, sizeof(yes)},
      {CKA_LABEL, (void *)label, strlen(label)},
      {CKA_VALUE, (void *)value, strlen(value)},
  };
  return api->C_CreateObject(s, t, sizeof(t) / sizeof(t[0]), out);
}

/* All objects with a label ("*" = every object). */
static CK_RV find_all(CK_SESSION_HANDLE s, const char *label,
                      CK_OBJECT_HANDLE *found, CK_ULONG *n) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_ATTRIBUTE all = {CKA_CLASS, &cls, sizeof(cls)};
  CK_ATTRIBUTE one = {CKA_LABEL, (void *)label, strlen(label)};
  CK_ULONG got = 0;
  CK_RV rv = api->C_FindObjectsInit(s, strcmp(label, "*") == 0 ? &all : &one, 1);
  *n = 0;
  while (rv == CKR_OK && *n < MAX_FOUND) {
    rv = api->C_FindObjects(s, found + *n, MAX_FOUND - *n, &got);
    if (got == 0) break;
    *n += got;
  }
  if (rv == CKR_OK) rv = api->C_FindObjectsFinal(s);
  return rv;
}

static CK_RV get_text(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h,
                      CK_ATTRIBUTE_TYPE type, char *out, size_t cap) {
  CK_ATTRIBUTE t = {type, out, cap - 1};
  CK_RV rv = api->C_GetAttributeValue(s, h, &t, 1);
  out[rv == CKR_OK ? t.ulValueLen : 0] = '\0';
  return rv;
}

static CK_RV hmac(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h) {
  CK_MECHANISM m = {CKM_SHA256_HMAC, NULL, 0};
  CK_BYTE mac[32];
  CK_ULONG len = sizeof(mac);
  CK_RV rv = api->C_SignInit(s, &m, h);
  if (rv != CKR_OK) return rv;
  return api->C_Sign(s, (CK_BYTE *)"abc", 3, mac, &len);
}

/* One load round after the other: create two objects, look for one, read
 * it back, destroy the other. Reports each round, so the parent can kill
 * in the middle of the work. */
static CK_RV load_loop(CK_SESSION_HANDLE s, const char *name, int rounds) {
  CK_OBJECT_HANDLE keep, drop, found[MAX_FOUND];
  char label[64], text[64];
  CK_ULONG n;
  for (int i = 0; i < rounds; i++) {
    snprintf(label, sizeof(label), "%s-keep-%d", name, i);
    CK_RV rv = create_key(s, label, label, CK_TRUE, &keep);
    if (rv != CKR_OK) return rv;
    rv = create_key(s, "drop", label, CK_TRUE, &drop);
    if (rv != CKR_OK) return rv;
    rv = find_all(s, label, found, &n);
    if (rv != CKR_OK) return rv;
    if (n != 1) return CKR_DATA_INVALID;
    rv = get_text(s, found[0], CKA_VALUE, text, sizeof(text));
    if (rv != CKR_OK) return rv;
    if (strcmp(text, label) != 0) return CKR_DATA_INVALID;
    rv = api->C_DestroyObject(s, drop);
    if (rv != CKR_OK) return rv;
    printf("round %d\n", i);
    fflush(stdout);
  }
  return CKR_OK;
}

/* Reads one command per line, answers "<rv> <number> <text>". */
static int worker(const char *so) {
  char line[512], op[32], a[128], b[128], c[128];
  alarm(HANG_GUARD);
  load_module(so);
  while (fgets(line, sizeof(line), stdin) != NULL) {
    unsigned long s = 0;
    unsigned long out = 0;
    char text[256] = "-";
    CK_RV rv = CKR_FUNCTION_NOT_SUPPORTED;
    CK_OBJECT_HANDLE found[MAX_FOUND];
    a[0] = b[0] = c[0] = '\0';
    if (sscanf(line, "%31s %lu %127s %127s %127s", op, &s, a, b, c) < 1) continue;
    CK_OBJECT_HANDLE h = strtoul(a, NULL, 10);
    if (strcmp(op, "init") == 0) {
      rv = api->C_Initialize(NULL);
    } else if (strcmp(op, "fini") == 0) {
      rv = api->C_Finalize(NULL);
    } else if (strcmp(op, "open") == 0 || strcmp(op, "openasync") == 0) {
      CK_FLAGS f = CKF_SERIAL_SESSION | CKF_RW_SESSION;
      if (strcmp(op, "openasync") == 0) f |= CKF_ASYNC_SESSION;
      rv = api->C_OpenSession(0, f, NULL, NULL, &out);
    } else if (strcmp(op, "close") == 0) {
      rv = api->C_CloseSession(s);
    } else if (strcmp(op, "login") == 0) {
      rv = api->C_Login(s, CKU_USER, (CK_BYTE *)a, strlen(a));
    } else if (strcmp(op, "solog") == 0) {
      rv = api->C_Login(s, CKU_SO, (CK_BYTE *)a, strlen(a));
    } else if (strcmp(op, "logout") == 0) {
      rv = api->C_Logout(s);
    } else if (strcmp(op, "state") == 0) {
      CK_SESSION_INFO info;
      rv = api->C_GetSessionInfo(s, &info);
      out = info.state;
    } else if (strcmp(op, "tokenflags") == 0) {
      CK_TOKEN_INFO info;
      rv = api->C_GetTokenInfo(0, &info);
      out = info.flags;
    } else if (strcmp(op, "tokenlabel") == 0) {
      CK_TOKEN_INFO info;
      rv = api->C_GetTokenInfo(0, &info);
      snprintf(text, sizeof(text), "%.*s", (int)strcspn((char *)info.label, " "), (char *)info.label);
    } else if (strcmp(op, "setpin") == 0) {
      rv = api->C_SetPIN(s, (CK_BYTE *)a, strlen(a), (CK_BYTE *)b, strlen(b));
    } else if (strcmp(op, "initpin") == 0) {
      rv = api->C_InitPIN(s, (CK_BYTE *)a, strlen(a));
    } else if (strcmp(op, "inittoken") == 0) {
      CK_BYTE label[32];
      memset(label, ' ', sizeof(label));
      if (b[0] == '\0') strcpy(b, "haskoki-demo");
      memcpy(label, b, strlen(b));
      rv = api->C_InitToken(0, (CK_BYTE *)a, strlen(a), label);
    } else if (strcmp(op, "create") == 0) {
      rv = create_key(s, a, b, strcmp(c, "session") == 0 ? CK_FALSE : CK_TRUE, &out);
    } else if (strcmp(op, "find") == 0) {
      CK_ULONG n = 0;
      rv = find_all(s, a, found, &n);
      out = n > 0 ? found[0] : 0;
      snprintf(text, sizeof(text), "%lu", n);
    } else if (strcmp(op, "findinit") == 0) {
      CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
      CK_ATTRIBUTE t = {CKA_CLASS, &cls, sizeof(cls)};
      rv = api->C_FindObjectsInit(s, &t, 1);
    } else if (strcmp(op, "findrest") == 0) {
      CK_ULONG n = 0;
      rv = api->C_FindObjects(s, found, MAX_FOUND, &n);
      out = n;
      if (rv == CKR_OK) rv = api->C_FindObjectsFinal(s);
    } else if (strcmp(op, "label") == 0) {
      rv = get_text(s, h, CKA_LABEL, text, sizeof(text));
    } else if (strcmp(op, "value") == 0) {
      rv = get_text(s, h, CKA_VALUE, text, sizeof(text));
    } else if (strcmp(op, "relabel") == 0) {
      CK_ATTRIBUTE t = {CKA_LABEL, b, strlen(b)};
      rv = api->C_SetAttributeValue(s, h, &t, 1);
    } else if (strcmp(op, "totoken") == 0) {
      CK_BBOOL yes = CK_TRUE;
      CK_ATTRIBUTE t = {CKA_TOKEN, &yes, sizeof(yes)};
      rv = api->C_CopyObject(s, h, &t, 1, &out);
    } else if (strcmp(op, "destroy") == 0) {
      rv = api->C_DestroyObject(s, h);
    } else if (strcmp(op, "hmac") == 0) {
      rv = hmac(s, h);
    } else if (strcmp(op, "digestinit") == 0) {
      CK_MECHANISM m = {CKM_SHA256, NULL, 0};
      rv = api->C_DigestInit(s, &m);
    } else if (strcmp(op, "update") == 0) {
      rv = api->C_DigestUpdate(s, (CK_BYTE *)a, strlen(a));
    } else if (strcmp(op, "final") == 0) {
      CK_ULONG n = sizeof(g_digest);
      rv = api->C_DigestFinal(s, g_digest, &n);
      snprintf(text, sizeof(text), "%02x%02x%02x%02x", g_digest[0], g_digest[1],
               g_digest[2], g_digest[3]);
    } else if (strcmp(op, "digest") == 0) {
      CK_ULONG n = 32;
      rv = api->C_Digest(s, (CK_BYTE *)"abc", 3, g_digest, &n);
    } else if (strcmp(op, "getid") == 0) {
      rv = api->C_AsyncGetID(s, (CK_BYTE *)"C_Digest", &out);
    } else if (strcmp(op, "join") == 0) {
      rv = api->C_AsyncJoin(s, (CK_BYTE *)"C_Digest", h, g_digest, 32);
    } else if (strcmp(op, "complete") == 0) {
      CK_ASYNC_DATA data;
      memset(&data, 0, sizeof(data));
      do {
        rv = api->C_AsyncComplete(s, (CK_BYTE *)"C_Digest", &data);
      } while (rv == CKR_PENDING);
    } else if (strcmp(op, "keypair") == 0) {
      CK_MECHANISM m = {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0};
      CK_ULONG bits = 2048;
      CK_BBOOL yes = CK_TRUE;
      CK_ATTRIBUTE pub[] = {{CKA_TOKEN, &yes, 1}, {CKA_MODULUS_BITS, &bits, sizeof(bits)},
                            {CKA_LABEL, a, strlen(a)}};
      CK_ATTRIBUTE priv[] = {{CKA_TOKEN, &yes, 1}, {CKA_PRIVATE, &yes, 1}, {CKA_LABEL, a, strlen(a)}};
      CK_OBJECT_HANDLE hp = 0;
      rv = api->C_GenerateKeyPair(s, &m, pub, 3, priv, 3, &hp, &out);
    } else if (strcmp(op, "load") == 0) {
      rv = load_loop(s, a, atoi(b));
    }
    printf("= %lx %lu %s\n", rv, out, text[0] == '\0' ? "-" : text);
    fflush(stdout);
  }
  return 0;
}

/* ---- the parent --------------------------------------------------- */

typedef struct {
  pid_t pid;
  FILE *in, *out;
  CK_SESSION_HANDLE s;
  /* the last answer */
  CK_RV rv;
  unsigned long n;
  char text[256];
} Worker;

static void start(Worker *w) {
  int to[2], from[2];
  if (pipe2(to, O_CLOEXEC) != 0 || pipe2(from, O_CLOEXEC) != 0) die("pipe");
  fflush(stdout);
  w->pid = fork();
  if (w->pid < 0) die("fork");
  if (w->pid == 0) {
    if (dup2(to[0], 0) < 0 || dup2(from[1], 1) < 0) die("dup2");
    execl(g_self, g_self, "--worker", g_so, (char *)NULL);
    die("exec");
  }
  close(to[0]);
  close(from[1]);
  w->in = fdopen(to[1], "w");
  w->out = fdopen(from[0], "r");
  if (w->in == NULL || w->out == NULL) die("fdopen");
}

static void send_cmd(Worker *w, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(w->in, fmt, ap);
  va_end(ap);
  fputc('\n', w->in);
  fflush(w->in);
}

/* The answer of the running command; progress lines are skipped. */
static CK_RV answer(Worker *w) {
  char line[512];
  while (fgets(line, sizeof(line), w->out) != NULL) {
    if (sscanf(line, "= %lx %lu %255s", &w->rv, &w->n, w->text) == 3) return w->rv;
  }
  w->rv = CKR_VENDOR_DEFINED; /* the worker is gone */
  return w->rv;
}

#define CALL(w, ...) (send_cmd(w, __VA_ARGS__), answer(w))

static void quit(Worker *w) {
  int st = 0;
  fclose(w->in);
  while (fgetc(w->out) != EOF) {
  }
  fclose(w->out);
  waitpid(w->pid, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "worker ended cleanly");
}

static void kill_worker(Worker *w) {
  int st = 0;
  kill(w->pid, SIGKILL);
  waitpid(w->pid, &st, 0);
  fclose(w->in);
  fclose(w->out);
}

/* A worker with the module initialized and one session. */
static void begin(Worker *w, const char *who) {
  start(w);
  CHECK(CALL(w, "init") == CKR_OK, "%s: C_Initialize (0x%lx)", who, w->rv);
  CALL(w, "open");
  CHECK(w->rv == CKR_OK, "%s: C_OpenSession (0x%lx)", who, w->rv);
  w->s = w->n;
}

static void finish(Worker *w) {
  CHECK(CALL(w, "fini") == CKR_OK, "C_Finalize (0x%lx)", w->rv);
  quit(w);
}

/* A fresh store for each leg. */
static void new_store(const char *leg) {
  FILE *f;
  snprintf(g_db, sizeof(g_db), "%s/%s.db", g_dir, leg);
  snprintf(g_cfg, sizeof(g_cfg), "%s/%s.toml", g_dir, leg);
  f = fopen(g_cfg, "w");
  if (f == NULL) die("config");
  fprintf(f,
          "schema_version = 1\n"
          "[storage]\nkind = \"sqlite\"\npath = \"%s\"\n"
          "[trace]\nenabled = false\n",
          g_db);
  fclose(f);
  if (setenv("HASKOKI_CONFIG", g_cfg, 1) != 0) die("setenv");
  printf("-- %s\n", leg);
}

static void leg_objects(void) {
  Worker a, b;
  unsigned long ha, hb, sess;
  new_store("objects");
  begin(&a, "A");
  begin(&b, "B");

  CHECK(CALL(&a, "create %lu one first-value-0123", a.s) == CKR_OK, "A creates (0x%lx)", a.rv);
  ha = a.n;
  CALL(&b, "find %lu one", b.s);
  hb = b.n;
  CHECK(b.rv == CKR_OK && strcmp(b.text, "1") == 0, "B finds it at the next call");
  CALL(&b, "value %lu %lu", b.s, hb);
  CHECK(b.rv == CKR_OK && strcmp(b.text, "first-value-0123") == 0, "B reads the value");
  CHECK(CALL(&b, "hmac %lu %lu", b.s, hb) == CKR_OK, "B uses the key");

  CHECK(CALL(&b, "relabel %lu %lu two", b.s, hb) == CKR_OK, "B changes the label");
  CALL(&a, "label %lu %lu", a.s, ha);
  CHECK(a.rv == CKR_OK && strcmp(a.text, "two") == 0, "A sees the new label on its old handle");

  /* Work that runs in A is not disturbed by a change in B. */
  CHECK(CALL(&a, "create %lu mine session-value-0123 session", a.s) == CKR_OK, "A creates a session object");
  sess = a.n;
  CHECK(CALL(&a, "digestinit %lu", a.s) == CKR_OK, "A starts a digest");
  CHECK(CALL(&a, "update %lu ab", a.s) == CKR_OK, "A feeds it");
  CHECK(CALL(&a, "findinit %lu", a.s) == CKR_OK, "A starts a search");
  CHECK(CALL(&b, "create %lu three third-value-0123", b.s) == CKR_OK, "B creates another object");
  CHECK(CALL(&b, "find %lu mine", b.s) == CKR_OK && strcmp(b.text, "0") == 0, "B does not see A's session object");
  CHECK(CALL(&a, "update %lu c", a.s) == CKR_OK, "A feeds the digest again");
  CALL(&a, "final %lu", a.s);
  CHECK(a.rv == CKR_OK && strcmp(a.text, "ba7816bf") == 0, "A's digest is right");
  CHECK(CALL(&a, "findrest %lu", a.s) == CKR_OK && a.n == 2, "A's search serves what it found");
  CALL(&a, "value %lu %lu", a.s, sess);
  CHECK(a.rv == CKR_OK && strcmp(a.text, "session-value-0123") == 0, "A's session object is untouched");

  CHECK(CALL(&b, "destroy %lu %lu", b.s, hb) == CKR_OK, "B destroys the first object");
  CHECK(CALL(&a, "label %lu %lu", a.s, ha) == CKR_OBJECT_HANDLE_INVALID, "A's handle is invalid (0x%lx)", a.rv);
  CHECK(CALL(&a, "hmac %lu %lu", a.s, ha) == CKR_KEY_HANDLE_INVALID, "A cannot use the key (0x%lx)", a.rv);
  CHECK(CALL(&a, "destroy %lu %lu", a.s, ha) == CKR_OBJECT_HANDLE_INVALID, "A cannot destroy it again (0x%lx)", a.rv);

  /* A new object does not come back under the old handle. */
  CHECK(CALL(&b, "create %lu four fourth-value-0123", b.s) == CKR_OK, "B creates a new object");
  CHECK(CALL(&a, "label %lu %lu", a.s, ha) == CKR_OBJECT_HANDLE_INVALID, "A's old handle stays invalid");

  /* A session object copied to the token is shared then. */
  CHECK(CALL(&a, "totoken %lu %lu", a.s, sess) == CKR_OK, "A copies its session object to the token");
  CALL(&b, "find %lu mine", b.s);
  CHECK(b.rv == CKR_OK && strcmp(b.text, "1") == 0, "B finds it now");
  CALL(&b, "value %lu %lu", b.s, b.n);
  CHECK(strcmp(b.text, "session-value-0123") == 0, "B reads its value");

  /* Key pairs: the slow work does not need the store. */
  CHECK(CALL(&a, "login %lu " USER_PIN, a.s) == CKR_OK, "A logs in");
  send_cmd(&a, "keypair %lu pair", a.s);
  CHECK(CALL(&b, "create %lu five fifth-value-0123", b.s) == CKR_OK, "B creates while A makes a key pair");
  CHECK(answer(&a) == CKR_OK, "A has the key pair (0x%lx)", a.rv);
  CALL(&b, "find %lu pair", b.s);
  CHECK(b.rv == CKR_OK && strcmp(b.text, "1") == 0, "B sees the public key only (%s): its login state is its own", b.text);

  /* Session and token objects of A keep apart after a change in B. */
  CHECK(CALL(&a, "create %lu s1 session-value-0123 session", a.s) == CKR_OK, "A has a session object (0x%lx)", a.rv);
  CHECK(CALL(&b, "create %lu six sixth-value-0123", b.s) == CKR_OK, "B creates (0x%lx)", b.rv);
  CHECK(CALL(&a, "create %lu seven seventh-value-01", a.s) == CKR_OK, "A creates a token object (0x%lx)", a.rv);
  for (int i = 0; i < 3; i++)
    CHECK(CALL(&a, "create %lu s2 session-value-0123 session", a.s) == CKR_OK, "A creates session object %d after it (0x%lx)", i, a.rv);
  finish(&a);
  finish(&b);
}

static void leg_pins(void) {
  Worker a, b;
  new_store("pins");
  begin(&a, "A");
  begin(&b, "B");
  CHECK(CALL(&a, "login %lu " USER_PIN, a.s) == CKR_OK, "A logs in");
  CALL(&b, "state %lu", b.s);
  CHECK(b.n == CKS_RW_PUBLIC_SESSION, "B is not logged in by that");

  CHECK(CALL(&a, "setpin %lu " USER_PIN " 4321", a.s) == CKR_OK, "A changes the user PIN");
  CHECK(CALL(&b, "login %lu " USER_PIN, b.s) == CKR_PIN_INCORRECT, "B: the old PIN is wrong (0x%lx)", b.rv);
  CALL(&a, "tokenflags");
  CHECK((a.n & CKF_USER_PIN_COUNT_LOW) != 0, "A sees the wrong try of B");
  CHECK(CALL(&b, "login %lu 4321", b.s) == CKR_OK, "B: the new PIN works");
  CALL(&a, "tokenflags");
  CHECK((a.n & CKF_USER_PIN_COUNT_LOW) == 0, "A sees the count cleared");

  CHECK(CALL(&b, "logout %lu", b.s) == CKR_OK, "B logs out");
  CALL(&a, "state %lu", a.s);
  CHECK(a.n == CKS_RW_USER_FUNCTIONS, "A stays logged in");

  /* The tries of both processes count together. */
  CHECK(CALL(&a, "logout %lu", a.s) == CKR_OK, "A logs out");
  for (int i = 0; i < 20 && a.rv != CKR_PIN_LOCKED; i++) {
    Worker *w = i % 2 == 0 ? &b : &a;
    CALL(w, "login %lu 9999", w->s);
    CALL(&a, "tokenflags");
    if ((a.n & CKF_USER_PIN_LOCKED) != 0) break;
  }
  CHECK((a.n & CKF_USER_PIN_LOCKED) != 0, "wrong PINs from both lock the user");
  CHECK(CALL(&a, "login %lu 4321", a.s) == CKR_PIN_LOCKED, "A: locked (0x%lx)", a.rv);
  CHECK(CALL(&b, "login %lu 4321", b.s) == CKR_PIN_LOCKED, "B: locked (0x%lx)", b.rv);
  CHECK(CALL(&a, "solog %lu " SO_PIN, a.s) == CKR_OK, "A: the SO logs in");
  CHECK(CALL(&a, "initpin %lu 7777", a.s) == CKR_OK, "A: the SO sets a new user PIN");
  CHECK(CALL(&b, "login %lu 7777", b.s) == CKR_OK, "B logs in with it");
  finish(&a);
  finish(&b);
}

static void leg_init_token(void) {
  Worker a, b, c;
  new_store("inittoken");
  begin(&a, "A");
  begin(&b, "B");
  CHECK(CALL(&a, "create %lu one first-value-0123", a.s) == CKR_OK, "A creates");
  CHECK(CALL(&a, "close %lu", a.s) == CKR_OK, "A closes its session");
  CHECK(CALL(&a, "inittoken 0 " SO_PIN) == CKR_SESSION_EXISTS, "a session of B refuses C_InitToken (0x%lx)", a.rv);
  CHECK(CALL(&b, "close %lu", b.s) == CKR_OK, "B closes its session");
  CHECK(CALL(&a, "inittoken 0 " SO_PIN) == CKR_OK, "C_InitToken works then (0x%lx)", a.rv);
  CHECK(CALL(&a, "inittoken 0 " SO_PIN " renamed") == CKR_OK, "C_InitToken with a new label (0x%lx)", a.rv);
  CHECK(CALL(&b, "tokenlabel") == CKR_OK && strcmp(b.text, "renamed") == 0, "B sees the new label (%s)", b.text);
  begin(&c, "C");
  CHECK(CALL(&c, "tokenlabel") == CKR_OK && strcmp(c.text, "renamed") == 0, "a new process does too (%s)", c.text);
  finish(&c);
  CHECK(CALL(&b, "open") == CKR_OK, "B opens a new session");
  b.s = b.n;
  CALL(&b, "find %lu *", b.s);
  CHECK(b.rv == CKR_OK && strcmp(b.text, "0") == 0, "B sees an empty token");
  CHECK(CALL(&b, "login %lu " USER_PIN, b.s) == CKR_USER_PIN_NOT_INITIALIZED, "B: the user PIN is gone (0x%lx)", b.rv);
  /* A killed process does not leave a session behind. */
  kill_worker(&b);
  CHECK(CALL(&a, "inittoken 0 " SO_PIN) == CKR_OK, "after kill -9 of B, C_InitToken works (0x%lx)", a.rv);
  finish(&a);
}

static void leg_jobs(void) {
  Worker a, b, c;
  unsigned long id, sa, sb, sc;
  new_store("jobs");
  begin(&a, "A");
  begin(&b, "B");
  begin(&c, "C");
  CHECK(CALL(&a, "openasync") == CKR_OK, "A opens an async session");
  sa = a.n;
  CHECK(CALL(&b, "openasync") == CKR_OK, "B opens an async session");
  sb = b.n;
  CHECK(CALL(&c, "openasync") == CKR_OK, "C opens an async session");
  sc = c.n;
#define DETACH(w, sess)                                                     \
  do {                                                                      \
    CHECK(CALL(w, "digestinit %lu", sess) == CKR_OK, "digest init");        \
    CHECK(CALL(w, "digest %lu", sess) == CKR_PENDING, "digest is pending"); \
    CHECK(CALL(w, "getid %lu", sess) == CKR_OK, "detached (0x%lx)", (w)->rv); \
    id = (w)->n;                                                            \
  } while (0)
  DETACH(&a, sa);
  CHECK(CALL(&b, "digestinit %lu", sb) == CKR_OK, "B prepares");
  CHECK(CALL(&b, "join %lu %lu", sb, id) == CKR_OK, "B joins the job of A (0x%lx)", b.rv);
  CHECK(CALL(&a, "join %lu %lu", sa, id) == CKR_OPERATION_ACTIVE, "A cannot join it now (0x%lx)", a.rv);
  CHECK(CALL(&c, "digestinit %lu", sc) == CKR_OK, "C prepares");
  CHECK(CALL(&c, "join %lu %lu", sc, id) == CKR_OPERATION_ACTIVE, "nor can C (0x%lx)", c.rv);
  CHECK(CALL(&b, "complete %lu", sb) == CKR_OK, "B completes it (0x%lx)", b.rv);
  CHECK(CALL(&a, "join %lu %lu", sa, id) == CKR_ARGUMENTS_BAD, "A: it is delivered (0x%lx)", a.rv);
  CHECK(CALL(&c, "join %lu %lu", sc, id) == CKR_ARGUMENTS_BAD, "C: it is delivered (0x%lx)", c.rv);

  /* The process that joined dies: the job can be joined again. */
  CHECK(CALL(&a, "digest %lu", sa) == CKR_PENDING, "A starts another job");
  CHECK(CALL(&a, "getid %lu", sa) == CKR_OK, "A detaches it");
  id = a.n;
  CHECK(CALL(&c, "join %lu %lu", sc, id) == CKR_OK, "C joins it (0x%lx)", c.rv);
  kill_worker(&c);
  CHECK(CALL(&b, "digestinit %lu", sb) == CKR_OK, "B prepares again");
  CHECK(CALL(&b, "join %lu %lu", sb, id) == CKR_OK, "after kill -9 of C, B joins it (0x%lx)", b.rv);
  CHECK(CALL(&b, "complete %lu", sb) == CKR_OK, "B completes it (0x%lx)", b.rv);
  finish(&a);
  finish(&b);
}

/* Several processes meet on a store that does not exist yet. */
static void leg_first_creation(void) {
  Worker w[6];
  int n = (int)(sizeof(w) / sizeof(w[0]));
  new_store("first");
  for (int i = 0; i < n; i++) start(&w[i]);
  for (int i = 0; i < n; i++) send_cmd(&w[i], "init");
  for (int i = 0; i < n; i++)
    CHECK(answer(&w[i]) == CKR_OK, "process %d initializes the new store (0x%lx)", i, w[i].rv);
  for (int i = 0; i < n; i++) {
    CALL(&w[i], "open");
    CHECK(CALL(&w[i], "login %lu " USER_PIN, w[i].n) == CKR_OK, "process %d logs in (0x%lx)", i, w[i].rv);
  }
  for (int i = 0; i < n; i++) finish(&w[i]);
}

/* A creation that died leaves an empty file. */
static void leg_empty_file(void) {
  Worker a;
  FILE *f;
  new_store("empty");
  f = fopen(g_db, "w");
  if (f == NULL) die("empty store");
  fclose(f);
  begin(&a, "A");
  finish(&a);
}

#define LOADERS 5
#define ROUNDS 25
#define KILL_AT 8

static void leg_load(void) {
  Worker w[LOADERS], after;
  char line[256];
  int last = -1;
  unsigned long kept = 0;
  new_store("load");
  for (int i = 0; i < LOADERS; i++) begin(&w[i], "loader");
  for (int i = 0; i < LOADERS; i++) send_cmd(&w[i], "load %lu p%d %d", w[i].s, i, ROUNDS);
  /* Loader 0 dies somewhere in the round after KILL_AT. */
  while (last < KILL_AT && fgets(line, sizeof(line), w[0].out) != NULL) {
    if (sscanf(line, "round %d", &last) != 1) break;
  }
  CHECK(last == KILL_AT, "loader 0 is at work");
  kill_worker(&w[0]);
  for (int i = 1; i < LOADERS; i++)
    CHECK(answer(&w[i]) == CKR_OK, "loader %d did all rounds (0x%lx)", i, w[i].rv);
  begin(&after, "a later process");
  for (int i = 0; i < LOADERS; i++) {
    int want = i == 0 ? KILL_AT + 1 : ROUNDS, good = 0;
    for (int r = 0; r < want; r++) {
      CALL(&after, "find %lu p%d-keep-%d", after.s, i, r);
      if (after.rv == CKR_OK && strcmp(after.text, "1") == 0) good++;
    }
    CHECK(good == want, "every object of loader %d is there once (%d of %d)", i, good, want);
  }
  for (int i = 1; i < LOADERS; i++) {
    CALL(&w[i], "find %lu *", w[i].s);
    if (i == 1) kept = strtoul(w[i].text, NULL, 10);
    CHECK(w[i].rv == CKR_OK && strtoul(w[i].text, NULL, 10) == kept, "loader %d counts %lu objects", i, kept);
  }
  CALL(&after, "find %lu drop", after.s);
  CHECK(strtoul(after.text, NULL, 10) <= 1, "at most the killed one left a second object");
  for (int i = 1; i < LOADERS; i++) finish(&w[i]);
  finish(&after);
}

/* Wrong PINs at the same moment: none is lost. */
static void leg_wrong_pins(void) {
  Worker w[2], after;
  new_store("wrongpins");
  begin(&w[0], "A");
  begin(&w[1], "B");
  for (int i = 0; i < 2; i++) send_cmd(&w[i], "login %lu 9999", w[i].s);
  for (int i = 0; i < 2; i++)
    CHECK(answer(&w[i]) == CKR_PIN_INCORRECT, "wrong PIN %d (0x%lx)", i, w[i].rv);
  begin(&after, "a later process");
  CALL(&after, "tokenflags");
  CHECK((after.n & CKF_USER_PIN_FINAL_TRY) != 0, "two wrong tries of three were counted");
  for (int i = 0; i < 2; i++) finish(&w[i]);
  finish(&after);
}

int main(int argc, char **argv) {
  if (argc == 3 && strcmp(argv[1], "--worker") == 0) return worker(argv[2]);
  if (argc != 2) {
    fprintf(stderr, "usage: %s <path-to-libhaskoki.so>\n", argv[0]);
    return 2;
  }
  alarm(HANG_GUARD);
  signal(SIGPIPE, SIG_IGN);
  setvbuf(stdout, NULL, _IOLBF, 0);
  g_self = argv[0];
  g_so = argv[1];
  snprintf(g_dir, sizeof(g_dir), "/tmp/haskoki-processes-XXXXXX");
  if (mkdtemp(g_dir) == NULL) die("mkdtemp");
  leg_objects();
  leg_pins();
  leg_wrong_pins();
  leg_init_token();
  leg_jobs();
  leg_first_creation();
  leg_empty_file();
  leg_load();
  printf("consumer_processes: %s (%d failures)\n", g_failures == 0 ? "PASS" : "FAIL", g_failures);
  return g_failures == 0 ? 0 : 1;
}
