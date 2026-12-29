/* KMAC consumer (experimental E04): the enabled KMAC rows through the C
 * surface, plus the disabled-discovery proof for every other
 * experimental id.
 *
 * Phase 1 (default config, both topologies): the KMAC ids are absent
 * from discovery and refused at init. Phase 2 (direct only, after
 * re-initializing with experimental_mechanisms = true): discovery
 * serves the ids, sign/verify KATs match the CLI-verified vectors,
 * multipart equals one-shot, invalid parameters refuse typed, and
 * CKK_KMAC objects create and use. Phase 3 (both topologies):
 * every other experimental id stays undiscoverable and refused.
 *
 * Scenario lines carry "crypto:" (excluded from the proxy parity
 * diff; asserted strictly per mode). Shared legs print retained
 * "ok:" lines, identical in both modes: the parity server runs the
 * default config, so proxy mode observes phase 1 and phase 3 only.
 */
#define _POSIX_C_SOURCE 200809L

#include "pkcs11.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Experimental ids (local defines: the 3.2 header has none). */
#define MECH_KMAC128 ((CK_MECHANISM_TYPE)0x1eUL)
#define MECH_KMAC256 ((CK_MECHANISM_TYPE)0x22UL)
#define MECH_SHAKE128 ((CK_MECHANISM_TYPE)0x2fUL)
#define MECH_SHAKE256 ((CK_MECHANISM_TYPE)0x35UL)
#define MECH_MU_GEN ((CK_MECHANISM_TYPE)0x403bUL)
#define MECH_COMP_SIG_GEN ((CK_MECHANISM_TYPE)0x403dUL)
#define MECH_COMP_SIG ((CK_MECHANISM_TYPE)0x403eUL)
#define MECH_COMP_SIG_EH ((CK_MECHANISM_TYPE)0x403fUL)
#define MECH_COMP_KEM_GEN ((CK_MECHANISM_TYPE)0x4040UL)
#define MECH_COMP_KEM ((CK_MECHANISM_TYPE)0x4041UL)
#define MECH_IKE2_MULTI ((CK_MECHANISM_TYPE)0x54UL)
#define MECH_IKE2_RESUME ((CK_MECHANISM_TYPE)0x55UL)
#define KEY_KMAC ((CK_KEY_TYPE)0x4eUL)
#define KEY_COMP_SIG ((CK_KEY_TYPE)0x4dUL)

/* CK_KMAC_PARAMS image (working header layout at the frozen pin). */
typedef struct {
  CK_OBJECT_HANDLE hKey;
  CK_ULONG ulMacLength;
  CK_VOID_PTR pCustomizationString;
  CK_ULONG ulCustomizationStringLen;
} KMAC_PARAMS;

static int g_failures = 0;
static int g_isProxy = 0;

#define CHECK(cond, ...)                                                   \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("FAIL [%s:%d]: ", __FILE__, __LINE__);                        \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("ok: ");                                                      \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

#define CHECKC(cond, ...)                                                  \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("crypto: FAIL [%s:%d]: ", __FILE__, __LINE__);                \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("crypto: ok: ");                                              \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

static char g_cfg_path[256];

static void write_config(int experimental) {
  char body[256];
  char tmpl[] = "/tmp/haskoki-kmac-XXXXXX";
  int fd;
  size_t want;
  snprintf(body, sizeof(body),
           "schema_version = 1\n"
           "experimental_mechanisms = %s\n"
           "[storage]\n"
           "kind = \"memory\"\n"
           "[trace]\n"
           "enabled = false\n",
           experimental ? "true" : "false");
  if (g_cfg_path[0] == '\0') {
    fd = mkstemp(tmpl);
    if (fd < 0) {
      perror("mkstemp");
      exit(2);
    }
    snprintf(g_cfg_path, sizeof(g_cfg_path), "%s", tmpl);
  } else {
    fd = open(g_cfg_path, O_WRONLY | O_TRUNC);
    if (fd < 0) {
      perror("open");
      exit(2);
    }
  }
  want = strlen(body);
  if (write(fd, body, want) != (ssize_t)want) {
    perror("write");
    exit(2);
  }
  close(fd);
  if (setenv("HASKOKI_CONFIG", g_cfg_path, 1) != 0) {
    perror("setenv");
    exit(2);
  }
}

static int list_has(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot,
                    CK_MECHANISM_TYPE want) {
  CK_MECHANISM_TYPE list[520];
  CK_ULONG n = sizeof(list) / sizeof(list[0]);
  CK_ULONG i;
  if (f->C_GetMechanismList(slot, list, &n) != CKR_OK)
    return -1;
  for (i = 0; i < n; i++) {
    if (list[i] == want)
      return 1;
  }
  return 0;
}

/* Phase 1: default config hides and refuses the KMAC ids. Retained:
 * both topologies observe this (the parity server runs default). The
 * retained init legs carry no parameters: the pinned proxy cannot
 * transport an unknown mechanism's struct (its shim refuses 0x71
 * before the call reaches the server), so the struct-carrying legs
 * assert per mode below. */
static void run_default_phase(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot,
                              CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE key) {
  CK_MECHANISM_INFO info;
  KMAC_PARAMS p;
  CK_MECHANISM m;
  CK_RV rv;
  CHECK(list_has(f, slot, MECH_KMAC128) == 0, "default hides KMAC128");
  CHECK(list_has(f, slot, MECH_KMAC256) == 0, "default hides KMAC256");
  CHECK(f->C_GetMechanismInfo(slot, MECH_KMAC128, &info) == CKR_MECHANISM_INVALID,
        "default info refuses KMAC128");
  CHECK(f->C_GetMechanismInfo(slot, MECH_KMAC256, &info) == CKR_MECHANISM_INVALID,
        "default info refuses KMAC256");
  m.mechanism = MECH_KMAC128;
  m.pParameter = NULL_PTR;
  m.ulParameterLen = 0;
  CHECK(f->C_SignInit(sess, &m, key) == CKR_MECHANISM_INVALID,
        "default sign refuses KMAC128");
  m.mechanism = MECH_KMAC256;
  CHECK(f->C_SignInit(sess, &m, key) == CKR_MECHANISM_INVALID,
        "default sign refuses KMAC256");
  /* Struct-carrying inits refuse in both modes: at the served id gate
   * in direct mode, at the shim's unknown-shape check behind the proxy. */
  p.hKey = key;
  p.ulMacLength = 32;
  p.pCustomizationString = NULL_PTR;
  p.ulCustomizationStringLen = 0;
  m.mechanism = MECH_KMAC128;
  m.pParameter = &p;
  m.ulParameterLen = sizeof(p);
  rv = f->C_SignInit(sess, &m, key);
  if (!g_isProxy)
    CHECKC(rv == CKR_MECHANISM_INVALID,
           "default sign refuses KMAC128 struct (rv=0x%lx)", (unsigned long)rv);
  else
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "proxy sign refuses KMAC128 struct (rv=0x%lx)", (unsigned long)rv);
  m.mechanism = MECH_KMAC256;
  rv = f->C_SignInit(sess, &m, key);
  if (!g_isProxy)
    CHECKC(rv == CKR_MECHANISM_INVALID,
           "default sign refuses KMAC256 struct (rv=0x%lx)", (unsigned long)rv);
  else
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "proxy sign refuses KMAC256 struct (rv=0x%lx)", (unsigned long)rv);
}

/* Phase 3: every other experimental id stays undiscoverable and
 * refused, with or without the opt-in. Retained: identical in both
 * topologies. */
static void run_unserved_phase(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot,
                               CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE key) {
  static const CK_MECHANISM_TYPE ids[] = {
    MECH_SHAKE128, MECH_SHAKE256, MECH_COMP_SIG_GEN,
    MECH_COMP_SIG, MECH_COMP_SIG_EH, MECH_COMP_KEM_GEN, MECH_COMP_KEM
  };
  static const char *names[] = {
    "SHAKE128", "SHAKE256", "COMP-SIG-GEN", "COMP-SIG",
    "COMP-SIG-EH", "COMP-KEM-GEN", "COMP-KEM"
  };
  size_t i;
  for (i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
    CK_MECHANISM_INFO info;
    CK_MECHANISM m;
    CHECK(list_has(f, slot, ids[i]) == 0, "unserved %s hidden", names[i]);
    CHECK(f->C_GetMechanismInfo(slot, ids[i], &info) == CKR_MECHANISM_INVALID,
          "unserved %s info refused", names[i]);
    m.mechanism = ids[i];
    m.pParameter = NULL_PTR;
    m.ulParameterLen = 0;
    CHECK(f->C_SignInit(sess, &m, key) == CKR_MECHANISM_INVALID,
          "unserved %s sign refused", names[i]);
  }
}

/* CLI-verified KAT: key bytes 0x00..0x1f, message "abc",
 * KMAC128/32/custom "tag". */
static const CK_BYTE kat_key[32] = {
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
  0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
  0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
  0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};
static const CK_BYTE kat_tag[32] = {
  0xe9, 0x15, 0x64, 0x7f, 0x3a, 0xae, 0xde, 0x44,
  0x3b, 0x01, 0x81, 0x8e, 0xef, 0x56, 0x41, 0x0b,
  0xb7, 0xfe, 0x3e, 0x4a, 0xc6, 0x46, 0xbb, 0x65,
  0xbd, 0xcb, 0x6c, 0x47, 0xb7, 0x7d, 0xab, 0xe8
};

static CK_OBJECT_HANDLE make_secret(CK_FUNCTION_LIST_3_2_PTR f,
                                    CK_SESSION_HANDLE sess, CK_KEY_TYPE kt,
                                    const char *tag) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_BBOOL yes = CK_TRUE;
  CK_BBOOL no = CK_FALSE;
  CK_ATTRIBUTE t[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_SIGN, &yes, sizeof(yes) },
    { CKA_VERIFY, &yes, sizeof(yes) },
    { CKA_VALUE, (CK_VOID_PTR)kat_key, sizeof(kat_key) }
  };
  CK_OBJECT_HANDLE h = 0;
  CK_RV rv = f->C_CreateObject(sess, t, 6, &h);
  CHECKC(rv == CKR_OK && h != 0, "%s creates (rv=0x%lx)", tag,
         (unsigned long)rv);
  return h;
}

/* Phase 2 (direct only): the enabled rows serve with the opt-in. */
static void run_experimental_phase(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot,
                                   CK_SESSION_HANDLE sess) {
  CK_MECHANISM_INFO info;
  CK_OBJECT_HANDLE key;
  CK_MECHANISM m;
  KMAC_PARAMS p;
  CK_BYTE sig[256];
  CK_ULONG sigLen;
  CK_RV rv;

  CHECKC(list_has(f, slot, MECH_KMAC128) == 1, "opt-in lists KMAC128");
  CHECKC(list_has(f, slot, MECH_KMAC256) == 1, "opt-in lists KMAC256");
  rv = f->C_GetMechanismInfo(slot, MECH_KMAC128, &info);
  CHECKC(rv == CKR_OK && info.ulMinKeySize == 4 && info.ulMaxKeySize == 512 &&
             (info.flags & (CKF_SIGN | CKF_VERIFY)) == (CKF_SIGN | CKF_VERIFY),
         "opt-in KMAC128 info (rv=0x%lx)", (unsigned long)rv);

  key = make_secret(f, sess, CKK_GENERIC_SECRET, "generic key");
  if (key == 0)
    return;

  /* KAT sign/verify. */
  p.hKey = key;
  p.ulMacLength = 32;
  p.pCustomizationString = (CK_VOID_PTR)"tag";
  p.ulCustomizationStringLen = 3;
  m.mechanism = MECH_KMAC128;
  m.pParameter = &p;
  m.ulParameterLen = sizeof(p);
  CHECKC(f->C_SignInit(sess, &m, key) == CKR_OK, "kat sign inits");
  sigLen = sizeof(sig);
  rv = f->C_Sign(sess, (CK_BYTE_PTR)"abc", 3, sig, &sigLen);
  CHECKC(rv == CKR_OK && sigLen == 32 && memcmp(sig, kat_tag, 32) == 0,
         "kat sign matches (rv=0x%lx)", (unsigned long)rv);
  CHECKC(f->C_VerifyInit(sess, &m, key) == CKR_OK, "kat verify inits");
  CHECKC(f->C_Verify(sess, (CK_BYTE_PTR)"abc", 3, sig, sigLen) == CKR_OK,
         "kat verifies");

  /* Multipart equals one-shot. */
  CHECKC(f->C_SignInit(sess, &m, key) == CKR_OK, "multi sign inits");
  if (f->C_SignUpdate(sess, (CK_BYTE_PTR)"a", 1) == CKR_OK &&
      f->C_SignUpdate(sess, (CK_BYTE_PTR)"bc", 2) == CKR_OK) {
    CK_BYTE msig[256];
    CK_ULONG mlen = sizeof(msig);
    rv = f->C_SignFinal(sess, msig, &mlen);
    CHECKC(rv == CKR_OK && mlen == 32 && memcmp(msig, kat_tag, 32) == 0,
           "multi equals one-shot (rv=0x%lx)", (unsigned long)rv);
  } else {
    CHECKC(0, "multi updates feed");
  }

  /* Large multipart streams past the buffer bound instead of
   * refusing DATA_LEN_RANGE on the second update. */
  {
    static CK_BYTE big[17 * 1024 * 1024];
    CK_BYTE lsig[256], osig[256];
    CK_ULONG llen = sizeof(lsig), olen = sizeof(osig);
    memset(big, 0x61, sizeof(big));
    CHECKC(f->C_SignInit(sess, &m, key) == CKR_OK, "large multi inits");
    if (f->C_SignUpdate(sess, big, 9 * 1024 * 1024) == CKR_OK &&
        f->C_SignUpdate(sess, big + 9 * 1024 * 1024, 8 * 1024 * 1024) == CKR_OK) {
      rv = f->C_SignFinal(sess, lsig, &llen);
      CHECKC(rv == CKR_OK && llen == 32, "large multi finalizes (rv=0x%lx)",
             (unsigned long)rv);
    } else {
      CHECKC(0, "large multi updates stream");
    }
    CHECKC(f->C_SignInit(sess, &m, key) == CKR_OK, "large re-stream inits");
    if (f->C_SignUpdate(sess, big, 9 * 1024 * 1024) == CKR_OK &&
        f->C_SignUpdate(sess, big + 9 * 1024 * 1024, 8 * 1024 * 1024) == CKR_OK) {
      rv = f->C_SignFinal(sess, osig, &olen);
      if (rv == CKR_OK && olen == 32 && llen == 32) {
        CHECKC(memcmp(lsig, osig, 32) == 0, "large stream is deterministic");
      } else {
        CHECKC(0, "large stream finals agree (rv=0x%lx)", (unsigned long)rv);
      }
    } else {
      CHECKC(0, "large re-stream updates stream");
    }
  }

  /* Invalid parameters refuse typed. */
  p.ulMacLength = 0;
  CHECKC(f->C_SignInit(sess, &m, key) == CKR_MECHANISM_PARAM_INVALID,
         "zero length refused");
  p.ulMacLength = 257;
  CHECKC(f->C_SignInit(sess, &m, key) == CKR_MECHANISM_PARAM_INVALID,
         "over-max length refused");
  p.ulMacLength = 32;
  p.hKey = key + 1000;
  CHECKC(f->C_SignInit(sess, &m, key) == CKR_MECHANISM_PARAM_INVALID,
         "handle mismatch refused");
  p.hKey = key;
  p.pCustomizationString = NULL_PTR;
  p.ulCustomizationStringLen = 5;
  CHECKC(f->C_SignInit(sess, &m, key) == CKR_MECHANISM_PARAM_INVALID,
         "null custom with length refused");
  p.pCustomizationString = (CK_VOID_PTR)"tag";
  p.ulCustomizationStringLen = 3;
  {
    CK_MECHANISM nm;
    nm.mechanism = MECH_KMAC128;
    nm.pParameter = NULL_PTR;
    nm.ulParameterLen = 0;
    CHECKC(f->C_SignInit(sess, &nm, key) == CKR_MECHANISM_PARAM_INVALID,
           "missing struct refused");
  }
  /* The pinned backend takes 4..512-byte keys and 0..512 bytes of
   * customization: out-of-range inits refuse typed, at init. */
  {
    static CK_BYTE big[513];
    memset(big, 0x63, sizeof(big));
    p.pCustomizationString = big;
    p.ulCustomizationStringLen = sizeof(big);
    CHECKC(f->C_SignInit(sess, &m, key) == CKR_MECHANISM_PARAM_INVALID,
           "over-max customization refused");
    p.pCustomizationString = (CK_VOID_PTR)"tag";
    p.ulCustomizationStringLen = 3;
  }
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
    CK_BBOOL yes = CK_TRUE;
    CK_BBOOL no = CK_FALSE;
    static CK_BYTE tiny[3] = {1, 2, 3};
    static CK_BYTE huge[513];
    CK_ATTRIBUTE t[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_SIGN, &yes, sizeof(yes) },
      { CKA_VALUE, tiny, sizeof(tiny) }
    };
    CK_OBJECT_HANDLE small = 0, large = 0;
    memset(huge, 0x0b, sizeof(huge));
    if (f->C_CreateObject(sess, t, 5, &small) == CKR_OK && small != 0) {
      KMAC_PARAMS sp = { small, 32, (CK_VOID_PTR)"tag", 3 };
      CK_MECHANISM sm = { MECH_KMAC128, &sp, sizeof(sp) };
      CHECKC(f->C_SignInit(sess, &sm, small) == CKR_KEY_SIZE_RANGE,
             "short key refused");
      f->C_DestroyObject(sess, small);
    } else {
      CHECKC(0, "short key creates");
    }
    t[4].pValue = huge;
    t[4].ulValueLen = sizeof(huge);
    if (f->C_CreateObject(sess, t, 5, &large) == CKR_OK && large != 0) {
      KMAC_PARAMS lp = { large, 32, (CK_VOID_PTR)"tag", 3 };
      CK_MECHANISM lm = { MECH_KMAC128, &lp, sizeof(lp) };
      CHECKC(f->C_SignInit(sess, &lm, large) == CKR_KEY_SIZE_RANGE,
             "long key refused");
      f->C_DestroyObject(sess, large);
    } else {
      CHECKC(0, "long key creates");
    }
  }
  CHECKC(f->C_VerifyInit(sess, &m, key) == CKR_OK, "verify inits");
  CHECKC(f->C_Verify(sess, (CK_BYTE_PTR)"abc", 3, sig, 16) == CKR_SIGNATURE_LEN_RANGE,
         "short tag refused");

  /* CKK_KMAC objects create and use. */
  {
    CK_OBJECT_HANDLE kh = make_secret(f, sess, KEY_KMAC, "kmac key");
    if (kh != 0) {
      KMAC_PARAMS kp;
      CK_MECHANISM km;
      CK_BYTE ksig[256];
      CK_ULONG klen = sizeof(ksig);
      kp.hKey = kh;
      kp.ulMacLength = 32;
      kp.pCustomizationString = (CK_VOID_PTR)"tag";
      kp.ulCustomizationStringLen = 3;
      km.mechanism = MECH_KMAC128;
      km.pParameter = &kp;
      km.ulParameterLen = sizeof(kp);
      CHECKC(f->C_SignInit(sess, &km, kh) == CKR_OK, "kmac key sign inits");
      rv = f->C_Sign(sess, (CK_BYTE_PTR)"abc", 3, ksig, &klen);
      CHECKC(rv == CKR_OK && klen == 32 && memcmp(ksig, kat_tag, 32) == 0,
             "kmac key signs the KAT (rv=0x%lx)", (unsigned long)rv);
    }
  }

  /* Composite key types have no creation path. */
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = KEY_COMP_SIG;
    CK_BBOOL no = CK_FALSE;
    CK_ATTRIBUTE t[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_VALUE, (CK_VOID_PTR)kat_key, sizeof(kat_key) }
    };
    CK_OBJECT_HANDLE h = 0;
    rv = f->C_CreateObject(sess, t, 4, &h);
    CHECKC(rv != CKR_OK, "composite key type refused (rv=0x%lx)",
           (unsigned long)rv);
  }
}

static CK_SLOT_ID pick_slot(CK_FUNCTION_LIST_3_2_PTR f) {
  CK_SLOT_ID slots[8];
  CK_ULONG n = sizeof(slots) / sizeof(slots[0]);
  if (f->C_GetSlotList(CK_TRUE, slots, &n) != CKR_OK || n == 0)
    return (CK_SLOT_ID)(~0UL);
  return slots[0];
}

static CK_SESSION_HANDLE open_session(CK_FUNCTION_LIST_3_2_PTR f,
                                      CK_SLOT_ID slot) {
  CK_SESSION_HANDLE sess = 0;
  if (f->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                       NULL_PTR, NULL_PTR, &sess) != CKR_OK)
    return 0;
  return sess;
}

static CK_OBJECT_HANDLE make_default_key(CK_FUNCTION_LIST_3_2_PTR f,
                                         CK_SESSION_HANDLE sess,
                                         const char *tag) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
  CK_BBOOL yes = CK_TRUE;
  CK_BBOOL no = CK_FALSE;
  CK_ATTRIBUTE t[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_SIGN, &yes, sizeof(yes) },
    { CKA_VERIFY, &yes, sizeof(yes) },
    { CKA_VALUE, (CK_VOID_PTR)kat_key, sizeof(kat_key) }
  };
  CK_OBJECT_HANDLE h = 0;
  CK_RV rv = f->C_CreateObject(sess, t, 6, &h);
  CHECK(rv == CKR_OK && h != 0, "%s creates (rv=0x%lx)", tag,
        (unsigned long)rv);
  return h;
}

int main(int argc, char **argv) {
  void *handle;
  CK_C_GetFunctionList pGetList;
  CK_C_GetInterface pGetInterface;
  CK_FUNCTION_LIST_PTR legacy = NULL_PTR;
  CK_FUNCTION_LIST_3_2_PTR tab32 = NULL_PTR;
  CK_INTERFACE_PTR pIf = NULL_PTR;
  CK_VERSION v;
  CK_RV rv;
  CK_SLOT_ID slot;
  CK_SESSION_HANDLE sess;
  CK_OBJECT_HANDLE key;
  const char *topo;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  topo = getenv("HASKOKI_CONSUMER_TOPOLOGY");
  g_isProxy = topo && strcmp(topo, "proxy") == 0;
  printf("topology: %s\n", g_isProxy ? "proxy" : "direct");
  write_config(0);
  handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!handle) {
    fprintf(stderr, "dlopen failed: %s\n", dlerror());
    return 2;
  }
  pGetList = (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
  pGetInterface = (CK_C_GetInterface)dlsym(handle, "C_GetInterface");
  CHECK(pGetList && pGetInterface, "discovery symbols resolve");
  if (!pGetList || !pGetInterface) {
    return 2;
  }
  rv = pGetList(&legacy);
  CHECK(rv == CKR_OK && legacy != NULL_PTR, "legacy table fetched");
  if (!legacy) {
    return 2;
  }

  v.major = 3;
  v.minor = 2;
  rv = pGetInterface((CK_UTF8CHAR_PTR)"PKCS 11", &v, &pIf, 0);
  CHECK(rv == CKR_OK && pIf != NULL_PTR, "GetInterface selects 3.2");
  if (pIf != NULL_PTR) {
    tab32 = (CK_FUNCTION_LIST_3_2_PTR)pIf->pFunctionList;
  }
  if (!tab32) {
    return 2;
  }

  rv = legacy->C_Initialize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Initialize ok (rv=0x%lx)", (unsigned long)rv);
  if (rv != CKR_OK) {
    return 2;
  }
  slot = pick_slot(tab32);
  CHECK(slot != (CK_SLOT_ID)(~0UL), "token slot found");
  if (slot == (CK_SLOT_ID)(~0UL)) {
    return 2;
  }

  /* Phase 1 (both topologies): default config. */
  sess = open_session(tab32, slot);
  CHECK(sess != 0, "default session opens");
  if (sess == 0) {
    return 2;
  }
  key = make_default_key(tab32, sess, "default key");
  if (key == 0) {
    return 2;
  }
  run_default_phase(tab32, slot, sess, key);

  if (!g_isProxy) {
    /* Phase 2 (direct only): re-initialize opted in. */
    rv = tab32->C_Finalize(NULL_PTR);
    CHECKC(rv == CKR_OK, "re-init finalize ok (rv=0x%lx)", (unsigned long)rv);
    write_config(1);
    rv = legacy->C_Initialize(NULL_PTR);
    CHECKC(rv == CKR_OK, "opt-in C_Initialize ok (rv=0x%lx)",
           (unsigned long)rv);
    if (rv != CKR_OK) {
      return 2;
    }
    slot = pick_slot(tab32);
    sess = open_session(tab32, slot);
    if (sess == 0) {
      CHECKC(0, "opt-in session opens");
      return 2;
    }
    run_experimental_phase(tab32, slot, sess);
  } else {
    printf("invent: proxy server runs the default config; "
           "experimental legs skipped\n");
  }

  /* Phase 3 (both topologies): still refused, with or without the
   * opt-in. The fresh key keeps the retained lines identical. */
  sess = open_session(tab32, slot);
  key = make_default_key(tab32, sess, "unserved key");
  if (key != 0) {
    run_unserved_phase(tab32, slot, sess, key);
  }

  rv = tab32->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok");

  unlink(g_cfg_path);
  if (g_failures) {
    printf("FAIL: %d check(s) failed\n", g_failures);
    return 1;
  }
  printf("PASS: kmac consumer\n");
  return 0;
}
