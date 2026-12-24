/* consumer_blank_token.c - a client that sets up its own token: a slot with
 * a blank token next to a normal one, C_InitToken, C_InitPIN, and the same
 * token after a restart (a store) or blank again (memory).
 *
 * Usage: consumer_blank_token /path/to/libhaskoki.so
 * HASKOKI_BLANK_SHARED=1: behind a proxy, whose daemon keeps its token.
 */
#define _GNU_SOURCE
#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_failures = 0;

#define CHECK(cond, ...)                            \
  do {                                              \
    if (!(cond)) {                                  \
      printf("FAIL [%s:%d]: ", __FILE__, __LINE__); \
      g_failures++;                                 \
    } else {                                        \
      printf("ok: ");                               \
    }                                               \
    printf(__VA_ARGS__);                            \
    printf("\n");                                   \
  } while (0)

static CK_FUNCTION_LIST_3_2 *g_api;
static CK_SLOT_ID g_slots[2];
static char g_dir[] = "/tmp/haskoki-blank-XXXXXX";

static void die(const char *what) {
  fprintf(stderr, "blank token setup failed: %s\n", what);
  exit(2);
}

static void start(const char *storage) {
  char path[128];
  CK_ULONG n = 2;
  FILE *f;
  snprintf(path, sizeof(path), "%s/haskoki.toml", g_dir);
  f = fopen(path, "w");
  if (!f || fprintf(f, "schema_version = 1\n%s[tokens]\nlabels = [\"app\", \"\"]\n", storage) < 0 ||
      fclose(f) != 0 || setenv("HASKOKI_CONFIG", path, 1) != 0) die(path);
  if (g_api->C_Initialize(NULL_PTR) != CKR_OK) die("C_Initialize");
  if (g_api->C_GetSlotList(CK_TRUE, g_slots, &n) != CKR_OK || n != 2) die("two slots");
}

static CK_FLAGS flags_and_label(CK_SLOT_ID slot, char label[33]) {
  CK_TOKEN_INFO info;
  memset(&info, 0, sizeof(info));
  if (g_api->C_GetTokenInfo(slot, &info) != CKR_OK) die("C_GetTokenInfo");
  memcpy(label, info.label, 32);
  label[32] = 0;
  return info.flags;
}

static CK_RV init_token(CK_SLOT_ID slot, const char *pin, const char *name) {
  CK_UTF8CHAR label[32];
  memset(label, ' ', sizeof(label));
  memcpy(label, name, strlen(name));
  return g_api->C_InitToken(slot, (CK_UTF8CHAR *)pin, strlen(pin), label);
}

static CK_RV open_rw(CK_SLOT_ID slot, CK_SESSION_HANDLE *h) {
  return g_api->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, h);
}

static CK_RV login(CK_SESSION_HANDLE h, CK_USER_TYPE who, const char *pin) {
  return g_api->C_Login(h, who, (CK_UTF8CHAR *)pin, strlen(pin));
}

#define READY (CKF_TOKEN_INITIALIZED | CKF_USER_PIN_INITIALIZED)

static void blank(const char *what) {
  CK_SESSION_HANDLE h = 0;
  CK_SLOT_INFO slot;
  char label[33];
  CK_FLAGS flags = flags_and_label(g_slots[1], label);
  CHECK((flags & READY) == 0 && strspn(label, " ") == 32, "%s: no label and no PINs", what);
  CHECK(g_api->C_GetSlotInfo(g_slots[1], &slot) == CKR_OK && (slot.flags & CKF_TOKEN_PRESENT) != 0,
        "%s: the token is there", what);
  CHECK(open_rw(g_slots[1], &h) == CKR_TOKEN_NOT_INITIALIZED &&
            g_api->C_OpenSession(g_slots[1], CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &h) ==
                CKR_TOKEN_NOT_INITIALIZED,
        "%s: no session, so no login and no object", what);
  flags = flags_and_label(g_slots[0], label);
  CHECK((flags & READY) == READY && strncmp(label, "app ", 4) == 0, "%s: slot 0 is a normal token",
        what);
}

/* What every client does with a new token. */
static void set_up(void) {
  CK_SESSION_HANDLE h = 0;
  CK_FLAGS flags;
  char label[33];
  CHECK(init_token(g_slots[1], "123", "mine") == CKR_PIN_LEN_RANGE &&
            init_token(g_slots[1], "so-pin-1", "app") == CKR_ARGUMENTS_BAD &&
            (flags_and_label(g_slots[1], label) & READY) == 0,
        "set up: a refused C_InitToken leaves it blank");
  CHECK(init_token(g_slots[1], "so-pin-1", "mine") == CKR_OK, "set up: any label and SO PIN");
  flags = flags_and_label(g_slots[1], label);
  CHECK((flags & READY) == CKF_TOKEN_INITIALIZED && strncmp(label, "mine ", 5) == 0,
        "set up: initialized, without a user PIN");
  CHECK(init_token(g_slots[1], "so-pin-2", "other") == CKR_PIN_INCORRECT,
        "set up: only once, then the SO PIN counts");
  CHECK(open_rw(g_slots[1], &h) == CKR_OK &&
            login(h, CKU_USER, "1234") == CKR_USER_PIN_NOT_INITIALIZED &&
            login(h, CKU_SO, "so-pin-1") == CKR_OK &&
            g_api->C_InitPIN(h, (CK_UTF8CHAR *)"user-1", 6) == CKR_OK &&
            g_api->C_Logout(h) == CKR_OK,
        "set up: C_InitPIN");
}

static void use(const char *what) {
  CK_SESSION_HANDLE h = 0;
  CK_OBJECT_HANDLE obj = 0;
  CK_OBJECT_CLASS klass = CKO_DATA;
  CK_BBOOL yes = CK_TRUE;
  CK_ATTRIBUTE t[] = {{CKA_CLASS, &klass, sizeof(klass)}, {CKA_TOKEN, &yes, sizeof(yes)}};
  CK_ULONG n = 0;
  char label[33];
  CHECK((flags_and_label(g_slots[1], label) & READY) == READY && strncmp(label, "mine ", 5) == 0,
        "%s: label and flags", what);
  CHECK(open_rw(g_slots[1], &h) == CKR_OK && login(h, CKU_USER, "user-1") == CKR_OK,
        "%s: login", what);
  CHECK(g_api->C_FindObjectsInit(h, t, 1) == CKR_OK &&
            g_api->C_FindObjects(h, &obj, 1, &n) == CKR_OK && g_api->C_FindObjectsFinal(h) == CKR_OK,
        "%s: search", what);
  CHECK(n == 1 || g_api->C_CreateObject(h, t, 2, &obj) == CKR_OK, "%s: an object", what);
  CHECK(n == (strcmp(what, "after a restart") == 0), "%s: objects from before", what);
  CHECK(g_api->C_CloseSession(h) == CKR_OK, "%s: close", what);
}

int main(int argc, char **argv) {
  void *so;
  CK_C_GetInterface get_interface;
  CK_INTERFACE *iface = NULL;
  CK_VERSION v = {3, 2};
  char storage[160];
  if (argc != 2) die("usage");
  alarm(120); /* hang guard */
  if (!mkdtemp(g_dir)) die("mkdtemp");
  so = dlopen(argv[1], RTLD_NOW);
  if (!so) die(dlerror());
  *(void **)&get_interface = dlsym(so, "C_GetInterface");
  if (!get_interface || get_interface((CK_UTF8CHAR *)"PKCS 11", &v, &iface, 0) != CKR_OK)
    die("discovery");
  g_api = (CK_FUNCTION_LIST_3_2 *)iface->pFunctionList;

  start("");
  blank("memory");
  set_up();
  use("memory, ready");
  CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "memory: C_Finalize");
  if (getenv("HASKOKI_BLANK_SHARED") == NULL) {
    start("");
    blank("memory, started again");
    CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "memory: C_Finalize again");

    snprintf(storage, sizeof(storage), "[storage]\nkind = \"sqlite\"\npath = \"t.sqlite\"\n");
    start(storage);
    blank("store");
    CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "store: C_Finalize");
    start(storage);
    blank("store, started again");
    set_up();
    use("store, ready");
    CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "store: C_Finalize");
    start(storage);
    use("after a restart");
    CHECK(init_token(g_slots[1], "1234", "other") == CKR_PIN_INCORRECT,
          "after a restart: the SO PIN is kept");
    CHECK(g_api->C_Finalize(NULL_PTR) == CKR_OK, "store: C_Finalize, last");
  }
  printf(g_failures ? "consumer_blank_token: %d FAILURES\n"
                    : "consumer_blank_token: all passing (%d failures)\n",
         g_failures);
  return g_failures ? 1 : 0;
}
