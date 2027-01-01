/* consumer_misuse: no wrong call may crash the module.
 *
 * Two legs, each in a process of its own, over every function of the 3.2
 * table (tests/c/functions.inc):
 *
 *   false addresses  one pointer of a call at a time names memory that is
 *                    not there, may not be read, may not be written or ends
 *                    too early; the call must fail
 *   wrong calls      random handles, lengths, mechanisms, parameters and
 *                    templates, in any order; only the crash counts
 *
 * Every other pointer is good for the length that it goes with, up to the
 * 16 MiB that one call takes. What no library can notice is left out: a
 * length that is too long for its buffer but stays in mapped memory.
 *
 * usage: consumer_misuse MODULE [SEED CALLS]
 */
#define _GNU_SOURCE
#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "prelude.h"

/* name, and a letter for each argument: s session, k object, i slot,
 * n number, c number of attributes, l length, m mechanism, t template,
 * p other pointer, v pointer that is only handed through, f callback */
static const struct {
  const char *name, *args;
} FN[] = {
#include "functions.inc"
};
#define COUNT(a) ((int)(sizeof(a) / sizeof *(a)))
#define PICK(a) (a)[rnd() % (CK_ULONG)COUNT(a)]

typedef CK_ULONG W;
typedef CK_RV (*any_call)(W, W, W, W, W, W, W, W, W, W, W, W);

/* One number that is a good address and a good length at once, so that a
 * struct full of it has good pointers wherever they are. */
#define GOOD 0x10000UL
#define AREA 0x1200000UL /* more than 16 MiB, for each area */
#define AREAS 5

static CK_FUNCTION_LIST_3_2_PTR f;
static W g_false[7]; /* addresses: see map_memory */
static W g_read_only;
static W g_keys[16], g_mechanisms[600], g_sessions[3];
static int g_key_count;
static CK_ULONG g_mechanism_count;

static struct {
  int done, failures;
  char call[1200];
} *shared;

static W g_state;
static W rnd(void) {
  g_state ^= g_state << 13;
  g_state ^= g_state >> 7;
  g_state ^= g_state << 17;
  return (g_state * 2685821657736338717UL) >> 11;
}

static W *area(int i) { return (W *)(0x2000000UL * (W)(i + 1) + GOOD); }

static int map_at(W at, W size) {
  return mmap((void *)at, size, PROT_READ | PROT_WRITE,
              MAP_NORESERVE | MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
              -1, 0) != (void *)at;
}

static int map_memory(void) {
  const W page = 65536;
  char *p;
  int i;
  if (map_at(GOOD, AREA)) return 1;
  for (i = 0; i < AREAS; i++)
    if (map_at((W)area(i), AREA)) return 1;
  p = mmap(NULL, 4 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
           -1, 0);
  if (p == MAP_FAILED) return 1;
  (void)mprotect(p + page, page, PROT_NONE);
  (void)mprotect(p + 2 * page, page, PROT_READ);
  (void)munmap(p + 3 * page, page);
  g_false[0] = 16;                       /* a small number */
  g_false[1] = (W)p + page;              /* no access */
  g_false[2] = (W)p + 3 * page;          /* not mapped */
  g_false[3] = 1UL << 62;                /* no address of a process */
  g_false[4] = (W)p + page - 1;          /* ends after one byte */
  g_false[5] = ~0UL;                     /* the last address */
  g_false[6] = CKM_RSA_PKCS;             /* a number below one word */
  g_read_only = (W)p + 2 * page;
  return 0;
}

static void fill(W *at, int words, int style) {
  int i;
  for (i = 0; i < words; i++)
    at[i] = style == 0   ? 0
            : style == 1 ? GOOD
            : style == 2 ? ((rnd() & 1) ? GOOD : 0)
            : (rnd() & 7) ? GOOD
                          : PICK(g_false);
}

static void add_key(CK_RV rv, W key) {
  if (rv == CKR_OK) g_keys[g_key_count++] = key;
}

static void add_pair(CK_MECHANISM_TYPE type, CK_ATTRIBUTE *pub_t, W pub_n,
                     CK_ATTRIBUTE *priv_t, W priv_n) {
  CK_MECHANISM m = {type, NULL_PTR, 0};
  CK_OBJECT_HANDLE pub = 0, priv = 0;
  CK_RV rv = f->C_GenerateKeyPair(g_sessions[0], &m, pub_t, pub_n, priv_t, priv_n,
                                  &pub, &priv);
  add_key(rv, pub);
  add_key(rv, priv);
}

static int start(void) {
  CK_BBOOL yes = CK_TRUE;
  CK_ULONG bits = 2048, size = 32, set = 2, n = 1;
  CK_BYTE p256[] = {6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
  CK_BYTE ed25519[] = {6, 3, 0x2b, 0x65, 0x70};
  CK_ATTRIBUTE secret[] = {{CKA_LABEL, "label", 5},
                           
      {CKA_VALUE_LEN, &size, sizeof size}, {CKA_ENCRYPT, &yes, 1},
      {CKA_DECRYPT, &yes, 1},              {CKA_SIGN, &yes, 1},
      {CKA_VERIFY, &yes, 1},               {CKA_WRAP, &yes, 1},
      {CKA_UNWRAP, &yes, 1},               {CKA_DERIVE, &yes, 1}};
  CK_ATTRIBUTE rsa[] = {{CKA_MODULUS_BITS, &bits, sizeof bits},
                        {CKA_ENCRYPT, &yes, 1},
                        {CKA_VERIFY, &yes, 1},
                        {CKA_WRAP, &yes, 1}};
  CK_ATTRIBUTE own[] = {{CKA_SIGN, &yes, 1},
                            {CKA_DECRYPT, &yes, 1},
                            {CKA_UNWRAP, &yes, 1}};
  CK_ATTRIBUTE ec[] = {{CKA_EC_PARAMS, p256, sizeof p256}};
  CK_ATTRIBUTE ed[] = {{CKA_EC_PARAMS, ed25519, sizeof ed25519}};
  CK_ATTRIBUTE pq[] = {{CKA_PARAMETER_SET, &set, sizeof set}};
  CK_MECHANISM aes = {CKM_AES_KEY_GEN, NULL_PTR, 0};
  CK_MECHANISM generic = {CKM_GENERIC_SECRET_KEY_GEN, NULL_PTR, 0};
  CK_SLOT_ID slot = 0;
  CK_OBJECT_HANDLE key = 0;
  CK_RV rv;
  if (f->C_Initialize(NULL_PTR) != CKR_OK) return 1;
  (void)f->C_GetSlotList(CK_TRUE, &slot, &n);
  g_mechanism_count = 600;
  if (f->C_GetMechanismList(slot, g_mechanisms, &g_mechanism_count) != CKR_OK)
    return 1;
  for (n = 0; n < 2; n++)
    if (f->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                         NULL_PTR, &g_sessions[n]) != CKR_OK)
      return 1;
  g_sessions[2] = 999;
  if (f->C_Login(g_sessions[0], CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4) !=
      CKR_OK)
    return 1;
  g_key_count = 0;
  rv = f->C_GenerateKey(g_sessions[0], &aes, secret, COUNT(secret), &key);
  add_key(rv, key);
  rv = f->C_GenerateKey(g_sessions[0], &generic, secret, COUNT(secret), &key);
  add_key(rv, key);
  add_pair(CKM_RSA_PKCS_KEY_PAIR_GEN, rsa, 4, own, 3);
  add_pair(CKM_EC_KEY_PAIR_GEN, ec, 1, own, 1);
  add_pair(CKM_EC_EDWARDS_KEY_PAIR_GEN, ed, 1, own, 1);
  add_pair(CKM_ML_DSA_KEY_PAIR_GEN, pq, 1, own, 1);
  add_pair(CKM_ML_KEM_KEY_PAIR_GEN, pq, 1, NULL_PTR, 0);
  if (g_key_count != 12) return 1;
  g_keys[g_key_count++] = 0;
  g_keys[g_key_count++] = 123456;
  return 0;
}

/* An operation or a message that runs, so that the next call has one. */
static void begin_something(void) {
  static const W signs[] = {CKM_SHA256_HMAC, CKM_AES_CMAC, CKM_ECDSA_SHA256,
                            CKM_SHA256_RSA_PKCS, CKM_ML_DSA, CKM_EDDSA};
  static const W ciphers[] = {CKM_AES_CBC_PAD, CKM_AES_ECB, CKM_RSA_PKCS};
  W iv[2] = {0, 0};
  W s = g_sessions[rnd() % 2], k = g_keys[rnd() % (W)g_key_count];
  CK_MECHANISM m = {CKM_SHA256_HMAC, NULL_PTR, 0};
  CK_MECHANISM cipher = {PICK(ciphers), NULL_PTR, 0};
  if (cipher.mechanism == CKM_AES_CBC_PAD) {
    cipher.pParameter = iv;
    cipher.ulParameterLen = sizeof iv;
  }
  switch (rnd() % 12) {
    case 0:
      m.mechanism = CKM_SHA256;
      (void)f->C_DigestInit(s, &m);
      break;
    case 1:
    case 2:
      m.mechanism = PICK(signs);
      (void)f->C_SignInit(s, &m, k);
      break;
    case 3:
      m.mechanism = PICK(signs);
      (void)f->C_VerifyInit(s, &m, k);
      break;
    case 4:
      (void)f->C_EncryptInit(s, &cipher, k);
      break;
    case 5:
      (void)f->C_DecryptInit(s, &cipher, k);
      break;
    case 6:
      (void)f->C_FindObjectsInit(s, NULL_PTR, 0);
      break;
    case 7:
      (void)f->C_MessageSignInit(s, &m, k);
      (void)f->C_SignMessageBegin(s, NULL_PTR, 0);
      break;
    case 8:
      (void)f->C_MessageVerifyInit(s, &m, k);
      break;
    case 9:
      (void)f->C_VerifySignatureInit(s, &m, k, (CK_BYTE_PTR)iv, sizeof iv);
      break;
    case 10:
      m.mechanism = CKM_AES_GCM;
      (void)f->C_MessageEncryptInit(s, &m, k);
      break;
    default:
      (void)f->C_SessionCancel(s, ~0UL);
  }
}

static CK_RV make(int fn, const W *x) {
  const any_call *table = (const any_call *)((const char *)f + sizeof(void *));
  char *to = shared->call;
  int i;
  to += sprintf(to, "%s(", FN[fn].name);
  for (i = 0; FN[fn].args[i]; i++) to += sprintf(to, " %lx", x[i]);
  to += sprintf(to, " )");
  for (i = 0; FN[fn].args[i]; i++) {
    const W *at = (const W *)x[i];
    if (FN[fn].args[i] == 'm' && x[i] == (W)area(i % AREAS))
      to += sprintf(to, " mechanism %lx %lx %lx", at[0], at[1], at[2]);
    if (FN[fn].args[i] == 't' && x[i] == (W)area(i % AREAS))
      to += sprintf(to, " template %lx %lx %lx, %lx %lx %lx", at[0], at[1],
                    at[2], at[3], at[4], at[5]);
  }
  shared->done++;
  return table[fn](x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], x[8], x[9],
                   x[10], x[11]);
}

static int skipped(const char *name) {
  return !strcmp(name, "C_Initialize") || !strcmp(name, "C_Finalize") ||
         !strcmp(name, "C_CloseAllSessions") || !strcmp(name, "C_InitToken");
}

static void expect_error(int fn, const W *x, const char *what) {
  CK_RV rv = make(fn, x);
  if (rv != CKR_OK) return;
  printf("not ok - %s: %s -> 0x%lx\n", what, shared->call, rv);
  shared->failures++;
}

/* Puts a running operation into the session, whatever the call needs. */
static void begin_for(const char *name) {
  CK_BYTE iv[16] = {0};
  W s = g_sessions[0];
  CK_MECHANISM sha = {CKM_SHA256, NULL_PTR, 0}, mac = {CKM_SHA256_HMAC, NULL_PTR, 0},
               cbc = {CKM_AES_CBC, iv, sizeof iv};
  (void)f->C_SessionCancel(s, ~0UL);
  if (strstr(name, "Init")) return;
  (void)f->C_FindObjectsInit(s, NULL_PTR, 0);
  (void)f->C_DigestInit(s, &sha);
  if (strstr(name, "Message")) return;
  (void)f->C_SignInit(s, &mac, g_keys[1]);
  if (strstr(name, "VerifySignature"))
    (void)f->C_VerifySignatureInit(s, &mac, g_keys[1], (CK_BYTE_PTR)iv, 16);
  else
    (void)f->C_VerifyInit(s, &mac, g_keys[1]);
  (void)f->C_EncryptInit(s, &cbc, g_keys[0]);
  (void)f->C_DecryptInit(s, &cbc, g_keys[0]);
}

static int false_addresses(void) {
  int fn, i, j, k;
  if (start()) return 2;
  for (fn = 0; fn < COUNT(FN); fn++) {
    const char *args = FN[fn].args;
    W good[12] = {0};
    if (skipped(FN[fn].name)) continue;
    fill((W *)GOOD, 0x10000 / 8 + 64, 1);
    *(W *)GOOD = 64; /* also a length */
    for (i = 0; args[i]; i++) {
      W *at = area(i);
      good[i] = args[i] == 's'   ? g_sessions[0]
                : args[i] == 'k' ? g_keys[0]
                : args[i] == 'l' ? 32
                : args[i] == 'c' ? 1
                : strchr("mtp", args[i]) ? (W)(i < AREAS ? at : (W *)GOOD)
                                         : 0;
      if (i >= AREAS) continue;
      memset(at, 0, 4096);
      if (args[i] == 'm') at[0] = CKM_SHA256_HMAC;
      if (args[i] == 't') {
        at[0] = CKA_LABEL;
        at[1] = GOOD;
        at[2] = 8;
      }
      if (args[i] == 'p') at[0] = 64;
    }
    for (i = 0; args[i]; i++) {
      W x[12];
      if (!strchr("mtpf", args[i])) continue;
      for (j = 0; j < COUNT(g_false); j++) {
        memcpy(x, good, sizeof x);
        x[i] = g_false[j];
        /* One byte is enough for a name, and for the first of its bytes. */
        if (j == 4 && (args[i] == 'f' || strstr(FN[fn].name, "Async") ||
                       !strcmp(FN[fn].name, "C_GetInterface")))
          continue;
        begin_for(FN[fn].name);
        expect_error(fn, x, "false address");
        /* The same address, one level down. */
        if (i >= AREAS || (args[i] != 'm' && args[i] != 't')) continue;
        for (k = 1; k < 3; k++) {
          W *at = area(i), kept[3];
          memcpy(kept, at, sizeof kept);
          at[1] = g_false[j];
          at[2] = k == 1 ? 16 : 24;
          begin_for(FN[fn].name);
          expect_error(fn, good, "false address inside");
          memcpy(at, kept, sizeof kept);
        }
      }
    }
  }
  /* Output into memory that can only be read. */
  {
    W s = g_sessions[0], n = 64, *read_only = (W *)g_read_only;
    CK_ATTRIBUTE a = {CKA_CLASS, read_only, 8};
    CK_RV rv[6];
    begin_for("C_Sign");
    rv[0] = f->C_Sign(s, (CK_BYTE_PTR) "abc", 3, (CK_BYTE_PTR)read_only, &n);
    rv[1] = f->C_DigestFinal(s, (CK_BYTE_PTR)GOOD, read_only);
    rv[2] = f->C_GenerateRandom(s, (CK_BYTE_PTR)read_only, 16);
    rv[3] = f->C_GetAttributeValue(s, g_keys[0], &a, 1);
    rv[4] = f->C_GetSessionInfo(s, (CK_SESSION_INFO_PTR)read_only);
    rv[5] = f->C_GetSlotList(CK_TRUE, NULL_PTR, read_only);
    for (i = 0; i < 6; i++)
      if (rv[i] != CKR_ARGUMENTS_BAD) {
        printf("not ok - read-only output %d -> 0x%lx\n", i, rv[i]);
        shared->failures++;
      }
  }
  return f->C_Finalize(NULL_PTR) != CKR_OK;
}

static void refused(const char *what, CK_RV rv) {
  shared->done++;
  if (rv == CKR_ARGUMENTS_BAD) return;
  printf("not ok - %s -> 0x%lx\n", what, rv);
  shared->failures++;
}

/* Data is no function, although it can be read. */
static void false_functions(void) {
  CK_C_INITIALIZE_ARGS args = {(CK_CREATEMUTEX)GOOD, (CK_DESTROYMUTEX)GOOD,
                               (CK_LOCKMUTEX)GOOD, (CK_UNLOCKMUTEX)GOOD, 0,
                               NULL_PTR};
  (void)snprintf(shared->call, sizeof shared->call, "C_Initialize, data as functions");
  refused(shared->call, f->C_Initialize(&args));
}

static void false_notify(void) {
  CK_SESSION_HANDLE s = 0;
  (void)snprintf(shared->call, sizeof shared->call, "C_OpenSession, data as Notify");
  refused(shared->call, f->C_OpenSession(0, CKF_SERIAL_SESSION, NULL_PTR,
                                         (CK_NOTIFY)GOOD, &s));
}

/* ---------- pointers inside parameters ---------- */

enum { ENCRYPT, SIGN, DERIVE, GENERATE, MESSAGE };
static W *g_next; /* free words of the parameter area */

static W *words(int n, const W *from) {
  W *at = g_next;
  g_next += n;
  memcpy(at, from, (size_t)n * sizeof(W));
  return at;
}
#define WORDS(...)                                           \
  words(sizeof((W[]){__VA_ARGS__}) / sizeof(W), (W[]){__VA_ARGS__})

static W secret_key(CK_KEY_TYPE type, W size) {
  CK_OBJECT_CLASS class = CKO_SECRET_KEY;
  CK_BBOOL yes = CK_TRUE;
  CK_OBJECT_HANDLE key = 0;
  CK_ATTRIBUTE t[] = {{CKA_CLASS, &class, sizeof class},
                      {CKA_KEY_TYPE, &type, sizeof type},
                      {CKA_VALUE, (void *)GOOD, size},
                      {CKA_DERIVE, &yes, 1},
                      {CKA_ENCRYPT, &yes, 1}};
  (void)f->C_CreateObject(g_sessions[0], t, COUNT(t), &key);
  return key;
}

static CK_RV use(int how, CK_MECHANISM *m, W key) {
  static CK_BBOOL yes = CK_TRUE;
  static W size = 32, type = CKK_GENERIC_SECRET;
  CK_ATTRIBUTE t[] = {{CKA_EXTRACTABLE, &yes, 1},
                      {CKA_VALUE_LEN, &size, 8},
                      {CKA_KEY_TYPE, &type, 8}};
  W s = g_sessions[0], out = 0, n = 64;
  CK_BYTE text[64];
  CK_RV rv;
  (void)f->C_SessionCancel(s, ~0UL);
  shared->done++;
  switch (how) {
    case ENCRYPT: return f->C_EncryptInit(s, m, key);
    case SIGN: return f->C_SignInit(s, m, key);
    case GENERATE: return f->C_GenerateKey(
        s, m, t, m->mechanism == CKM_PKCS5_PBKD2 ? 3 : 1, &out);
    case MESSAGE:
      rv = f->C_MessageEncryptInit(s, m, key);
      return rv != CKR_OK ? rv
                          : f->C_EncryptMessage(s, m->pParameter,
                                                m->ulParameterLen, NULL_PTR, 0,
                                                (CK_BYTE_PTR) "text", 4, text,
                                                &n);
    default:
      /* Key material has its handles in the parameter. */
      n = m->mechanism == CKM_TLS12_KEY_AND_MAC_DERIVE ||
                  m->mechanism == CKM_CONCATENATE_BASE_AND_DATA ? 0
          : m->mechanism == CKM_TLS12_MASTER_KEY_DERIVE         ? 1
                                                                : 2;
      return f->C_DeriveKey(s, m, key, t, n,
                            m->mechanism == CKM_TLS12_KEY_AND_MAC_DERIVE
                                ? NULL_PTR
                                : &out);
  }
}

/* The parameter is good. Then each of its pointers, and each pointer in
 * what it points to, gets each false address in turn. */
static void try_parameter(const char *what, int how, CK_MECHANISM_TYPE type,
                          W key, W *parameter, W size) {
  CK_MECHANISM m = {type, parameter, size};
  CK_RV rv = use(how, &m, key);
  W *at;
  int j;
  (void)snprintf(shared->call, sizeof shared->call, "%s", what);
  if (rv != CKR_OK) {
    printf("not ok - %s: the good parameter -> 0x%lx\n", what, rv);
    shared->failures++;
  }
  for (at = area(0); at < g_next; at++) {
    W kept = *at;
    if (kept < GOOD || kept >= (W)area(AREAS)) continue;
    for (j = 0; j < COUNT(g_false); j++) {
      *at = g_false[j];
      (void)snprintf(shared->call, sizeof shared->call, "%s word %ld = %lx",
                     what, (long)(at - area(0)), g_false[j]);
      rv = use(how, &m, key);
      if (rv == CKR_OK || rv == CKR_GENERAL_ERROR) {
        printf("not ok - %s -> 0x%lx\n", shared->call, rv);
        shared->failures++;
      }
      *at = kept;
    }
  }
  g_next = area(0);
}

static int parameters(void) {
  const W d = GOOD, out = (W)area(1), *p;
  W aes, generic, pre, ec_pub, ec_priv, *point = area(2);
  CK_ATTRIBUTE a = {CKA_EC_POINT, point, 200};
  CK_BBOOL derive = CK_TRUE;
  CK_BYTE p256[] = {6, 8, 42, 134, 72, 206, 61, 3, 1, 7};
  CK_ATTRIBUTE pub_t[] = {{CKA_EC_PARAMS, p256, sizeof p256}};
  CK_ATTRIBUTE priv_t[] = {{CKA_DERIVE, &derive, 1}};
  CK_MECHANISM pair = {CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0};
  int i;
  false_functions();
  if (start()) return 2;
  false_notify();
  memset((void *)GOOD, 3, 4096);
  aes = secret_key(CKK_AES, 32);
  generic = secret_key(CKK_GENERIC_SECRET, 32);
  pre = secret_key(CKK_GENERIC_SECRET, 48);
  if (f->C_GenerateKeyPair(g_sessions[0], &pair, pub_t, 1, priv_t, 1, &ec_pub,
                           &ec_priv) != CKR_OK ||
      f->C_GetAttributeValue(g_sessions[0], ec_pub, &a, 1) != CKR_OK)
    return 2;
  g_next = area(0);
#define TRY(how, type, key, ...)                                            \
  (p = WORDS(__VA_ARGS__),                                                  \
   try_parameter(#type, how, type, key, (W *)p,                             \
                 sizeof((W[]){__VA_ARGS__})))
  TRY(ENCRYPT, CKM_AES_GCM, aes, d, 12, 96, d, 20, 128);
  TRY(ENCRYPT, CKM_AES_CCM, aes, 64, d, 12, d, 20, 16);
  for (i = 0; i < COUNT(g_keys) && i < g_key_count; i++) {
    W type = 0;
    CK_ATTRIBUTE kind[] = {{CKA_KEY_TYPE, &type, 8}, {CKA_ENCRYPT, &derive, 1}};
    (void)f->C_GetAttributeValue(g_sessions[0], g_keys[i], kind, 2);
    if (type != CKK_RSA || !derive) continue;
    TRY(ENCRYPT, CKM_RSA_PKCS_OAEP, g_keys[i], CKM_SHA256, CKG_MGF1_SHA256, 1,
        d, 20);
    break;
  }
  TRY(MESSAGE, CKM_AES_GCM, aes, d, 12, 0, CKG_NO_GENERATE, out, 128);
  TRY(MESSAGE, CKM_AES_GCM, aes, out, 12, 0, CKG_GENERATE_RANDOM, out + 64, 128);
  TRY(DERIVE, CKM_ECDH1_DERIVE, ec_priv, CKD_SHA256_KDF, 20, d, a.ulValueLen,
      (W)point);
  TRY(DERIVE, CKM_HKDF_DERIVE, generic, 0x0101, CKM_SHA256,
      CKF_HKDF_SALT_DATA, d, 20, 0, d, 20);
  TRY(DERIVE, CKM_CONCATENATE_BASE_AND_DATA, generic, d, 20);
  for (i = 0; i <= COUNT(g_false); i++) {
    W *place = (W *)(i < COUNT(g_false) ? g_false[i] : g_read_only);
    CK_MECHANISM m = {CKM_CONCATENATE_BASE_AND_DATA, WORDS(d, 20), 16};
    (void)snprintf(shared->call, sizeof shared->call, "C_DeriveKey, phKey %p",
                   (void *)place);
    refused(shared->call,
            f->C_DeriveKey(g_sessions[0], &m, generic, NULL_PTR, 0, place));
  }
  g_next = area(0);
  TRY(DERIVE, CKM_AES_CBC_ENCRYPT_DATA, aes, 1, 2, d, 32);
  TRY(DERIVE, CKM_IKE_PRF_DERIVE, generic, CKM_SHA256_HMAC, 0x01, d, 16, d, 16,
      0);
  TRY(DERIVE, CKM_TLS12_MASTER_KEY_DERIVE, pre, d, 32, d, 32, out, CKM_SHA256);
  p = WORDS(0, 0, 0, 0, out, out + 64);
  TRY(DERIVE, CKM_TLS12_KEY_AND_MAC_DERIVE, pre, 256, 128, 128, 0, d, 32, d, 32,
      (W)p, CKM_SHA256);
  *(W *)out = CKK_GENERIC_SECRET;
  p = WORDS(CK_SP800_108_ITERATION_VARIABLE, (W)WORDS(0, 32), 16,
            CK_SP800_108_BYTE_ARRAY, d, 20);
  {
    const W *keys = WORDS((W)WORDS(CKA_KEY_TYPE, out, 8, CKA_VALUE_LEN,
                                   (W)WORDS(32), 8),
                          2, out + 64);
    TRY(DERIVE, CKM_SP800_108_COUNTER_KDF, generic, CKM_SHA256_HMAC, 2, (W)p, 1,
        (W)keys);
  }
  TRY(GENERATE, CKM_PKCS5_PBKD2, 0, CKZ_SALT_SPECIFIED, d, 16, 1000,
      CKP_PKCS5_PBKD2_HMAC_SHA256, 0, 0, d, 8);
  TRY(GENERATE, CKM_PBE_SHA1_DES3_EDE_CBC, 0, out, d, 8, d, 8, 100);
#undef TRY
  return f->C_Finalize(NULL_PTR) != CKR_OK;
}

static int wrong_calls(W seed, int calls) {
  static const W lengths[] = {0,      1,          7,          8,
                              16,     16,         24,         32,
                              32,     64,         128,        256,
                              GOOD,   1UL << 24,  (1UL << 24) + 1,
                              1UL << 32, 1UL << 62, 1UL << 63, ~0UL};
  static const W types[] = {
      CKA_CLASS,         CKA_TOKEN,         CKA_LABEL,
      CKA_VALUE,         CKA_KEY_TYPE,      CKA_ID,
      CKA_SENSITIVE,     CKA_ENCRYPT,       CKA_WRAP,
      CKA_SIGN,          CKA_DERIVE,        CKA_MODULUS,
      CKA_MODULUS_BITS,  CKA_PUBLIC_EXPONENT, CKA_PRIME,
      CKA_VALUE_LEN,     CKA_EXTRACTABLE,   CKA_EC_PARAMS,
      CKA_EC_POINT,      CKA_WRAP_TEMPLATE, CKA_UNWRAP_TEMPLATE,
      CKA_DERIVE_TEMPLATE, CKA_ALLOWED_MECHANISMS, CKA_PARAMETER_SET,
      CKA_SEED,          ~0UL};
  int fn, i, j, n;
  g_state = seed * 1000003 + 1;
  /* The first calls come before C_Initialize. */
  for (i = 0; i < 600; i++) g_mechanisms[i] = (W)i;
  g_mechanism_count = 600;
  g_key_count = 1;
  for (n = 0; n < calls; n++) {
    const char *args;
    W x[12] = {0};
    if (n % 4000 == 1000) {
      if (n > 1000) (void)f->C_Finalize(NULL_PTR);
      if (start()) return 2;
    }
    fn = (int)(rnd() % (W)COUNT(FN));
    args = FN[fn].args;
    if (skipped(FN[fn].name)) continue;
    (void)alarm(300); /* a call that never ends */
    if (n > 1000) begin_something();
    fill((W *)GOOD, 0x10000 / 8 + 64, (int)(rnd() % 4));
    for (i = 0; args[i]; i++) {
      W *at = area(i % AREAS);
      switch (args[i]) {
        case 's':
          x[i] = g_sessions[rnd() % 8 ? rnd() % 2 : 2];
          break;
        case 'k':
          x[i] = g_keys[rnd() % (W)g_key_count];
          break;
        case 'i':
          x[i] = rnd() % 6 ? 0 : rnd();
          break;
        case 'n':
          x[i] = rnd() % 4 ? rnd() % 8 | 1 : rnd() | 1;
          break;
        case 'c':
          x[i] = rnd() % 8 ? rnd() % 6 : PICK(lengths);
          break;
        case 'l':
          x[i] = PICK(lengths);
          break;
        case 'f':
          x[i] = rnd() % 2 ? 0 : PICK(g_false);
          break;
        case 'm':
          at[0] = rnd() % 12 ? g_mechanisms[rnd() % g_mechanism_count] : rnd();
          fill(at + 64, 200, (int)(rnd() % 4));
          at[1] = rnd() % 5 ? (W)(at + 64) : rnd() % 2 ? 0 : PICK(g_false);
          at[2] = rnd() % 4 ? 8 * (rnd() % 20) : PICK(lengths);
          x[i] = rnd() % 12 ? (W)at : rnd() % 2 ? 0 : PICK(g_false);
          break;
        case 't':
          for (j = 0; j < 70; j++) {
            at[3 * j] = PICK(types);
            at[3 * j + 1] = rnd() % 5 ? GOOD : rnd() % 2 ? 0 : PICK(g_false);
            at[3 * j + 2] = PICK(lengths);
          }
          x[i] = rnd() % 12 ? (W)at : rnd() % 2 ? 0 : PICK(g_false);
          break;
        default:
          x[i] = rnd() % 5 ? GOOD : rnd() % 2 ? 0 : PICK(g_false);
      }
    }
    if (make(fn, x) == CKR_GENERAL_ERROR) {
      printf("not ok - CKR_GENERAL_ERROR: %s\n", shared->call);
      shared->failures++;
    }
  }
  (void)alarm(0);
  return f->C_Finalize(NULL_PTR) != CKR_OK;
}

static int leg(const char *module, const char *what, W seed, int calls) {
  int status = 0;
  pid_t kid;
  shared->done = 0;
  (void)fflush(stdout);
  kid = fork();
  if (kid == 0) {
    CK_VERSION v = {3, 2};
    CK_INTERFACE_PTR face = NULL_PTR;
    void *h = dlopen(module, RTLD_NOW | RTLD_LOCAL);
    CK_C_GetInterface get =
        h ? (CK_C_GetInterface)dlsym(h, "C_GetInterface") : NULL;
    int rc;
    if (!get || get((CK_UTF8CHAR_PTR) "PKCS 11", &v, &face, 0) != CKR_OK)
      _exit(2);
    f = (CK_FUNCTION_LIST_3_2_PTR)face->pFunctionList;
    rc = calls > 0    ? wrong_calls(seed, calls)
         : calls == 0 ? false_addresses()
                      : parameters();
    (void)fflush(stdout);
    _exit(rc);
  }
  if (kid < 0 || waitpid(kid, &status, 0) != kid) return 1;
  if (WIFSIGNALED(status)) {
    printf("not ok - %s: signal %d in %s\n", what, WTERMSIG(status),
           shared->call);
    return 1;
  }
  if (WEXITSTATUS(status) != 0) {
    printf("not ok - %s: the leg ends with %d\n", what, WEXITSTATUS(status));
    return 1;
  }
  printf("%s - %s: %d calls\n", shared->failures ? "not ok" : "ok", what,
         shared->done);
  return shared->failures != 0;
}

int main(int argc, char **argv) {
  int bad;
  (void)setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc != 2 && argc != 4) return 2;
  shared = mmap(NULL, sizeof *shared, PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (shared == MAP_FAILED || map_memory()) {
    printf("not ok - cannot map the memory\n");
    return 1;
  }
  bad = leg(argv[1], "false addresses", 0, 0);
  bad |= leg(argv[1], "false addresses in parameters", 0, -1);
  bad |= leg(argv[1], "wrong calls", argc == 4 ? strtoul(argv[2], NULL, 10) : 1,
             argc == 4 ? atoi(argv[3]) : 12000);
  return bad;
}
