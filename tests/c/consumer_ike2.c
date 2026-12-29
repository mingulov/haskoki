/* IKEv2 consumer (experimental M04/R04): the multi-key (0x54) and
 * resumption (0x55) rows through the C surface.
 *
 * Phase 1 (default config, both topologies): the ids are absent
 * from discovery and refused at derive. Phase 2 (direct only,
 * after re-initializing with experimental_mechanisms = true):
 * discovery serves the ids, derive KATs match the CLI-verified
 * vectors, and invalid parameters refuse typed.
 *
 * Scenario lines carry "crypto:" (excluded from the proxy parity
 * diff; asserted strictly per mode). Shared legs print retained
 * "ok:" lines, identical in both modes: the parity server runs the
 * default config, so proxy mode observes phase 1 only.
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
#define MECH_IKE2_MULTI ((CK_MECHANISM_TYPE)0x54UL)
#define MECH_IKE2_RESUME ((CK_MECHANISM_TYPE)0x55UL)
#define PRF_SHA256_HMAC ((CK_MECHANISM_TYPE)0x251UL)
#define PRF_SHA384_HMAC ((CK_MECHANISM_TYPE)0x261UL)
#define PRF_SHA512_HMAC ((CK_MECHANISM_TYPE)0x271UL)

/* Native struct images (LP64 field order). */
typedef struct {
  CK_ULONG prf;
  CK_BYTE plus;
  CK_BYTE pad[7];
  CK_BYTE_PTR pNi;
  CK_ULONG ulNiLen;
  CK_BYTE_PTR pNr;
  CK_ULONG ulNrLen;
  CK_ULONG_PTR pSk;
  CK_ULONG ulSkLen;
} IKE2_MULTI_PARAMS;

typedef struct {
  CK_ULONG prf;
  CK_BYTE_PTR pNi;
  CK_ULONG ulNiLen;
  CK_BYTE_PTR pNr;
  CK_ULONG ulNrLen;
} IKE2_RESUME_PARAMS;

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
  char tmpl[] = "/tmp/haskoki-ike2-XXXXXX";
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
  CK_MECHANISM_TYPE list[560];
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

static CK_OBJECT_HANDLE make_secret(CK_FUNCTION_LIST_3_2_PTR f,
                                    CK_SESSION_HANDLE sess, const char *val,
                                    const char *tag, int scoped) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
  CK_BBOOL yes = CK_TRUE;
  CK_BBOOL no = CK_FALSE;
  CK_ATTRIBUTE t[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_DERIVE, &yes, sizeof(yes) },
    { CKA_VALUE, (CK_VOID_PTR)val, strlen(val) }
  };
  CK_OBJECT_HANDLE h = 0;
  CK_RV rv = f->C_CreateObject(sess, t, 5, &h);
  /* The experimental phase runs direct-only; its setup lines are
   * topology-scoped like the journey checks. */
  if (scoped)
    CHECKC(rv == CKR_OK && h != 0, "%s creates (rv=0x%lx)", tag,
           (unsigned long)rv);
  else
    CHECK(rv == CKR_OK && h != 0, "%s creates (rv=0x%lx)", tag,
          (unsigned long)rv);
  return h;
}

/* Phase 1: default config hides and refuses the ids. Retained. */
static void run_default_phase(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot,
                              CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE base) {
  CK_MECHANISM_INFO info;
  CK_MECHANISM m;
  IKE2_MULTI_PARAMS mp;
  CK_OBJECT_HANDLE out = 0;
  CK_ATTRIBUTE dt[1];
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  dt[0].type = CKA_CLASS;
  dt[0].pValue = &cls;
  dt[0].ulValueLen = sizeof(cls);
  CHECK(list_has(f, slot, MECH_IKE2_MULTI) == 0, "default hides multi");
  CHECK(list_has(f, slot, MECH_IKE2_RESUME) == 0, "default hides resume");
  CHECK(f->C_GetMechanismInfo(slot, MECH_IKE2_MULTI, &info) == CKR_MECHANISM_INVALID,
        "default info refuses multi");
  CHECK(f->C_GetMechanismInfo(slot, MECH_IKE2_RESUME, &info) == CKR_MECHANISM_INVALID,
        "default info refuses resume");
  memset(&mp, 0, sizeof(mp));
  m.mechanism = MECH_IKE2_MULTI;
  m.pParameter = &mp;
  m.ulParameterLen = sizeof(mp);
  /* The shim cannot encode vendor-mech params, so the proxied
   * derive never reaches the backend's refusal; direct only. */
  if (!g_isProxy) {
    CHECKC(f->C_DeriveKey(sess, &m, base, dt, 1, &out) == CKR_MECHANISM_INVALID,
           "default derive refuses multi");
    m.mechanism = MECH_IKE2_RESUME;
    CHECKC(f->C_DeriveKey(sess, &m, base, dt, 1, &out) == CKR_MECHANISM_INVALID,
           "default derive refuses resume");
  } else {
    printf("invent: proxy skips vendor-mech derive legs\n");
  }
}

/* CLI-verified vectors (M02/R02 inputs): base "secret", SK pair,
 * nonces 16x01/16x02. */
static const CK_BYTE k_multi_prf[32] = {
  0x32, 0xb4, 0x1a, 0x7f, 0x86, 0x46, 0x26, 0xb3,
  0xcb, 0xb2, 0x1c, 0x3b, 0x91, 0xef, 0x78, 0x21,
  0xc0, 0xeb, 0x97, 0xba, 0x91, 0xb2, 0xd9, 0x97,
  0x5a, 0xfd, 0x1a, 0x46, 0x1f, 0x7b, 0x66, 0x67
};
static const CK_BYTE k_multi_plus[48] = {
  0xd8, 0xe3, 0xba, 0xe4, 0xcd, 0x36, 0x7e, 0x62,
  0xad, 0x3c, 0xa3, 0xcf, 0x81, 0xa3, 0x30, 0xd5,
  0xed, 0xd6, 0x08, 0xb1, 0xab, 0xd8, 0x06, 0xf2,
  0xf9, 0x86, 0xe7, 0x5d, 0x5f, 0x4d, 0x64, 0x3b,
  0x77, 0x13, 0x3b, 0x67, 0x75, 0xe0, 0xf5, 0xe0,
  0x63, 0xff, 0xbc, 0xc9, 0x13, 0xae, 0x27, 0x8b
};
static const CK_BYTE k_resume_256[32] = {
  0x31, 0xce, 0x24, 0xbf, 0x14, 0x22, 0x82, 0xce,
  0xf6, 0x04, 0x36, 0x92, 0xd1, 0x4b, 0x3a, 0xa6,
  0xb0, 0xf5, 0x6b, 0x37, 0x62, 0x7f, 0x7b, 0xd4,
  0x92, 0x96, 0xb1, 0x90, 0x14, 0x0e, 0x12, 0x7b
};
static const CK_BYTE k_resume_512[64] = {
  0x52, 0xeb, 0x36, 0x63, 0x90, 0x81, 0x94, 0xc6,
  0x39, 0x34, 0x61, 0x9d, 0xe7, 0x32, 0xa5, 0x36,
  0x0f, 0x05, 0x18, 0x1e, 0x07, 0x37, 0x95, 0x5f,
  0xfe, 0x49, 0x53, 0xf0, 0x7b, 0xe1, 0x3c, 0x7f,
  0xd5, 0x56, 0x86, 0xff, 0x98, 0xd4, 0xe4, 0xcd,
  0x09, 0x58, 0x72, 0x47, 0x09, 0xe8, 0x8c, 0x64,
  0x59, 0x3d, 0x78, 0xbe, 0xe0, 0x4f, 0x33, 0x63,
  0x66, 0x98, 0x2c, 0x6c, 0xd8, 0x54, 0x28, 0x66
};

static int read_value(CK_FUNCTION_LIST_3_2_PTR f, CK_SESSION_HANDLE sess,
                      CK_OBJECT_HANDLE h, CK_BYTE *buf, CK_ULONG *len) {
  CK_ATTRIBUTE t[1];
  t[0].type = CKA_VALUE;
  t[0].pValue = buf;
  t[0].ulValueLen = *len;
  if (f->C_GetAttributeValue(sess, h, t, 1) != CKR_OK)
    return 0;
  *len = t[0].ulValueLen;
  return 1;
}

static CK_OBJECT_HANDLE derive_multi(CK_FUNCTION_LIST_3_2_PTR f,
                                     CK_SESSION_HANDLE sess,
                                     CK_OBJECT_HANDLE base, CK_ULONG prf,
                                     int plus, CK_ULONG *sk, CK_ULONG nsk,
                                     CK_BYTE *ni, CK_BYTE *nr, CK_ULONG outLen,
                                     CK_RV *rvOut) {
  IKE2_MULTI_PARAMS p;
  CK_MECHANISM m;
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
  CK_BBOOL no = CK_FALSE;
  CK_BBOOL yes = CK_TRUE;
  CK_ATTRIBUTE dt[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_VALUE_LEN, &outLen, sizeof(outLen) },
    { CKA_EXTRACTABLE, &yes, sizeof(yes) },
    { CKA_SENSITIVE, &no, sizeof(no) }
  };
  CK_OBJECT_HANDLE out = 0;
  memset(&p, 0, sizeof(p));
  p.prf = prf;
  p.plus = plus ? 1 : 0;
  p.pNi = ni;
  p.ulNiLen = 16;
  p.pNr = nr;
  p.ulNrLen = 16;
  p.pSk = sk;
  p.ulSkLen = nsk;
  m.mechanism = MECH_IKE2_MULTI;
  m.pParameter = &p;
  m.ulParameterLen = sizeof(p);
  *rvOut = f->C_DeriveKey(sess, &m, base, dt, 6, &out);
  return out;
}

/* Phase 2 (direct only): the enabled rows serve with the opt-in. */
static void run_experimental_phase(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot,
                                   CK_SESSION_HANDLE sess) {
  CK_MECHANISM_INFO info;
  CK_OBJECT_HANDLE base, sk0, sk1, out;
  CK_BYTE ni[16], nr[16], buf[128];
  CK_ULONG sk[2], len;
  CK_MECHANISM m;
  IKE2_MULTI_PARAMS mp;
  IKE2_RESUME_PARAMS rp;
  CK_RV rv;
  size_t i;

  CHECKC(list_has(f, slot, MECH_IKE2_MULTI) == 1, "opt-in lists multi");
  CHECKC(list_has(f, slot, MECH_IKE2_RESUME) == 1, "opt-in lists resume");
  rv = f->C_GetMechanismInfo(slot, MECH_IKE2_MULTI, &info);
  CHECKC(rv == CKR_OK && info.ulMinKeySize == 0 && info.ulMaxKeySize == 0 &&
             (info.flags & CKF_DERIVE) != 0,
         "opt-in multi info (rv=0x%lx)", (unsigned long)rv);

  base = make_secret(f, sess, "secret", "base key", 1);
  sk0 = make_secret(f, sess, "sk0key", "sk0 key", 1);
  sk1 = make_secret(f, sess, "sk1key", "sk1 key", 1);
  if (base == 0 || sk0 == 0 || sk1 == 0)
    return;
  memset(ni, 1, sizeof(ni));
  memset(nr, 2, sizeof(nr));
  sk[0] = sk0;
  sk[1] = sk1;

  /* Multi KATs. */
  out = derive_multi(f, sess, base, PRF_SHA256_HMAC, 0, sk, 2, ni, nr, 32, &rv);
  CHECKC(rv == CKR_OK && out != 0, "multi prf derives (rv=0x%lx)",
         (unsigned long)rv);
  len = sizeof(buf);
  CHECKC(read_value(f, sess, out, buf, &len) && len == 32 &&
             memcmp(buf, k_multi_prf, 32) == 0,
         "multi prf matches");
  out = derive_multi(f, sess, base, PRF_SHA256_HMAC, 1, sk, 2, ni, nr, 48, &rv);
  CHECKC(rv == CKR_OK && out != 0, "multi prf+ derives (rv=0x%lx)",
         (unsigned long)rv);
  len = sizeof(buf);
  CHECKC(read_value(f, sess, out, buf, &len) && len == 48 &&
             memcmp(buf, k_multi_plus, 48) == 0,
         "multi prf+ matches");

  /* Resume KATs (no length: the width is the row's). */
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
    CK_BBOOL no = CK_FALSE;
    CK_BBOOL yes = CK_TRUE;
    CK_ATTRIBUTE dt[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_EXTRACTABLE, &yes, sizeof(yes) },
      { CKA_SENSITIVE, &no, sizeof(no) }
    };
    memset(&rp, 0, sizeof(rp));
    rp.prf = PRF_SHA256_HMAC;
    rp.pNi = ni;
    rp.ulNiLen = 16;
    rp.pNr = nr;
    rp.ulNrLen = 16;
    m.mechanism = MECH_IKE2_RESUME;
    m.pParameter = &rp;
    m.ulParameterLen = sizeof(rp);
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 5, &out);
    CHECKC(rv == CKR_OK && out != 0, "resume 256 derives (rv=0x%lx)",
           (unsigned long)rv);
    len = sizeof(buf);
    CHECKC(read_value(f, sess, out, buf, &len) && len == 32 &&
               memcmp(buf, k_resume_256, 32) == 0,
           "resume 256 matches");
    rp.prf = PRF_SHA512_HMAC;
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 5, &out);
    CHECKC(rv == CKR_OK && out != 0, "resume 512 derives (rv=0x%lx)",
           (unsigned long)rv);
    len = sizeof(buf);
    CHECKC(read_value(f, sess, out, buf, &len) && len == 64 &&
               memcmp(buf, k_resume_512, 64) == 0,
           "resume 512 matches");
    /* A length contradicts the row. */
    {
      CK_ULONG want = 32;
      CK_ATTRIBUTE bad[6];
      for (i = 0; i < 5; i++)
        bad[i] = dt[i];
      bad[5].type = CKA_VALUE_LEN;
      bad[5].pValue = &want;
      bad[5].ulValueLen = sizeof(want);
      out = 0;
      rv = f->C_DeriveKey(sess, &m, base, bad, 6, &out);
      CHECKC(rv == CKR_TEMPLATE_INCONSISTENT,
             "resume length refused (rv=0x%lx)", (unsigned long)rv);
    }
  }

  /* Invalid parameters refuse typed. */
  memset(&mp, 0, sizeof(mp));
  mp.prf = 0x9999UL;
  mp.pNi = ni;
  mp.ulNiLen = 16;
  mp.pNr = nr;
  mp.ulNrLen = 16;
  mp.pSk = sk;
  mp.ulSkLen = 2;
  m.mechanism = MECH_IKE2_MULTI;
  m.pParameter = &mp;
  m.ulParameterLen = sizeof(mp);
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_ULONG want = 32;
    CK_ATTRIBUTE dt[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_VALUE_LEN, &want, sizeof(want) }
    };
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 2, &out);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "unknown prf refused (rv=0x%lx)", (unsigned long)rv);
  }
  mp.prf = PRF_SHA256_HMAC;
  mp.ulSkLen = 0;
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_ULONG want = 32;
    CK_ATTRIBUTE dt[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_VALUE_LEN, &want, sizeof(want) }
    };
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 2, &out);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "empty SK refused (rv=0x%lx)", (unsigned long)rv);
  }
  {
    CK_ULONG bad[1] = { 0xffffffUL };
    mp.ulSkLen = 1;
    mp.pSk = bad;
    m.ulParameterLen = sizeof(mp);
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_ULONG want = 32;
    CK_ATTRIBUTE dt[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_VALUE_LEN, &want, sizeof(want) }
    };
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 2, &out);
    CHECKC(rv == CKR_KEY_HANDLE_INVALID,
           "unknown SK refused (rv=0x%lx)", (unsigned long)rv);
  }
  mp.pSk = sk;
  mp.ulSkLen = 2;
  m.ulParameterLen = sizeof(mp) - 1;
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_ULONG want = 32;
    CK_ATTRIBUTE dt[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_VALUE_LEN, &want, sizeof(want) }
    };
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 2, &out);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "short struct refused (rv=0x%lx)", (unsigned long)rv);
  }
  (void)slot;
  (void)i;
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
  CK_OBJECT_HANDLE base;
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
  base = make_secret(tab32, sess, "secret", "default base", 0);
  if (base == 0) {
    return 2;
  }
  run_default_phase(tab32, slot, sess, base);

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

  rv = tab32->C_Finalize(NULL_PTR);
  CHECK(rv == CKR_OK, "C_Finalize ok");

  unlink(g_cfg_path);
  if (g_failures) {
    printf("FAIL: %d check(s) failed\n", g_failures);
    return 1;
  }
  printf("PASS: ike2 consumer\n");
  return 0;
}

