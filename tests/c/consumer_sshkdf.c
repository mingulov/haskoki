/* SSH-KDF consumer (experimental S04): the 0x80535348 row through
 * the C surface.
 *
 * Phase 1 (default config, both topologies): the id is absent
 * from discovery and refused at derive. Phase 2 (direct only,
 * after re-initializing with experimental_mechanisms = true):
 * discovery serves the id, derive KATs match the CLI-verified
 * vectors (generic, AES-typed, IV data with readback, MAC usage
 * fill), and invalid parameters refuse typed.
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

/* Experimental id (local define: no OASIS allocation at the pin). */
#define MECH_SSH_KDF ((CK_MECHANISM_TYPE)0x80535348UL)

/* Native struct image (LP64 field order). */
typedef struct {
  CK_MECHANISM_TYPE prfHash;
  CK_ULONG derivedKeyType;
  CK_BYTE_PTR pExchangeHash;
  CK_ULONG ulExchangeHashLen;
  CK_BYTE_PTR pSessionId;
  CK_ULONG ulSessionIdLen;
} SSH_KDF_PARAMS;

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
  char tmpl[] = "/tmp/haskoki-sshkdf-XXXXXX";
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

/* Phase 1: default config hides and refuses the id. Retained. */
static void run_default_phase(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot,
                              CK_SESSION_HANDLE sess, CK_OBJECT_HANDLE base) {
  CK_MECHANISM_INFO info;
  CK_MECHANISM m;
  SSH_KDF_PARAMS p;
  CK_OBJECT_HANDLE out = 0;
  CK_ATTRIBUTE dt[1];
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  dt[0].type = CKA_CLASS;
  dt[0].pValue = &cls;
  dt[0].ulValueLen = sizeof(cls);
  CHECK(list_has(f, slot, MECH_SSH_KDF) == 0, "default hides ssh-kdf");
  CHECK(f->C_GetMechanismInfo(slot, MECH_SSH_KDF, &info) == CKR_MECHANISM_INVALID,
        "default info refuses ssh-kdf");
  memset(&p, 0, sizeof(p));
  m.mechanism = MECH_SSH_KDF;
  m.pParameter = &p;
  m.ulParameterLen = sizeof(p);
  /* The shim cannot encode vendor-mech params, so the proxied derive
   * never reaches the backend's refusal; direct only. */
  if (!g_isProxy) {
    CHECKC(f->C_DeriveKey(sess, &m, base, dt, 1, &out) == CKR_MECHANISM_INVALID,
           "default derive refuses ssh-kdf");
  } else {
    printf("invent: proxy skips vendor-mech derive legs\n");
  }
}

/* CLI-verified vectors (S02 inputs): K 01..20, H a0..bf, S c0..df. */
static const CK_BYTE k_enc_c32[32] = {
  0x44, 0xa9, 0xf6, 0xc6, 0x67, 0xf1, 0xf0, 0x59,
  0x61, 0x82, 0x25, 0xbc, 0x72, 0xd1, 0xb9, 0x2b,
  0xf4, 0x19, 0x40, 0x09, 0x5c, 0x33, 0x52, 0x0a,
  0x1d, 0xee, 0x37, 0x25, 0x38, 0x3c, 0xca, 0xa4
};
static const CK_BYTE k_enc_c40[40] = {
  0x44, 0xa9, 0xf6, 0xc6, 0x67, 0xf1, 0xf0, 0x59,
  0x61, 0x82, 0x25, 0xbc, 0x72, 0xd1, 0xb9, 0x2b,
  0xf4, 0x19, 0x40, 0x09, 0x5c, 0x33, 0x52, 0x0a,
  0x1d, 0xee, 0x37, 0x25, 0x38, 0x3c, 0xca, 0xa4,
  0xe0, 0xf8, 0x9d, 0xc4, 0x56, 0xd4, 0xde, 0xb5
};
static const CK_BYTE k_iv_a32[32] = {
  0xca, 0xd7, 0x90, 0xed, 0x37, 0xe4, 0x73, 0xda,
  0xfa, 0x23, 0x27, 0xee, 0x4d, 0xbf, 0xdb, 0x46,
  0x0e, 0x56, 0x83, 0xab, 0x69, 0x20, 0xb3, 0x93,
  0x7f, 0x4e, 0xc6, 0xc3, 0x84, 0x6f, 0x37, 0x7f
};

static int read_attr(CK_FUNCTION_LIST_3_2_PTR f, CK_SESSION_HANDLE sess,
                     CK_OBJECT_HANDLE h, CK_ATTRIBUTE_TYPE t, CK_BYTE *buf,
                     CK_ULONG *len) {
  CK_ATTRIBUTE a[1];
  a[0].type = t;
  a[0].pValue = buf;
  a[0].ulValueLen = *len;
  if (f->C_GetAttributeValue(sess, h, a, 1) != CKR_OK)
    return 0;
  *len = a[0].ulValueLen;
  return 1;
}

/* Phase 2 (direct only): the enabled row serves with the opt-in. */
static void run_experimental_phase(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot,
                                   CK_SESSION_HANDLE sess) {
  CK_MECHANISM_INFO info;
  CK_MECHANISM m;
  SSH_KDF_PARAMS p;
  CK_BYTE kb[32], hb[32], sb[32], buf[128];
  CK_ULONG len, i;
  CK_RV rv;
  CK_OBJECT_HANDLE base, out;

  CHECKC(list_has(f, slot, MECH_SSH_KDF) == 1, "opt-in lists ssh-kdf");
  rv = f->C_GetMechanismInfo(slot, MECH_SSH_KDF, &info);
  CHECKC(rv == CKR_OK && info.ulMinKeySize == 0 && info.ulMaxKeySize == 0 &&
             (info.flags & CKF_DERIVE) != 0,
         "opt-in ssh-kdf info (rv=0x%lx)", (unsigned long)rv);

  for (i = 0; i < 32; i++) {
    kb[i] = (CK_BYTE)(i + 1);
    hb[i] = (CK_BYTE)(0xa0 + i);
    sb[i] = (CK_BYTE)(0xc0 + i);
  }
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
    CK_BBOOL yes = CK_TRUE;
    CK_BBOOL no = CK_FALSE;
    CK_ATTRIBUTE t[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_DERIVE, &yes, sizeof(yes) },
      { CKA_VALUE, kb, sizeof(kb) }
    };
    base = 0;
    rv = f->C_CreateObject(sess, t, 5, &base);
    CHECKC(rv == CKR_OK && base != 0, "base creates (rv=0x%lx)",
           (unsigned long)rv);
    if (base == 0)
      return;
  }

  /* ENC generic KAT (selector C, 40 bytes). */
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
    CK_BBOOL no = CK_FALSE;
    CK_BBOOL yes = CK_TRUE;
    CK_ULONG want = 40;
    CK_ATTRIBUTE dt[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_VALUE_LEN, &want, sizeof(want) },
      { CKA_EXTRACTABLE, &yes, sizeof(yes) },
      { CKA_SENSITIVE, &no, sizeof(no) }
    };
    memset(&p, 0, sizeof(p));
    p.prfHash = CKM_SHA256;
    p.derivedKeyType = 3;
    p.pExchangeHash = hb;
    p.ulExchangeHashLen = sizeof(hb);
    p.pSessionId = sb;
    p.ulSessionIdLen = sizeof(sb);
    m.mechanism = MECH_SSH_KDF;
    m.pParameter = &p;
    m.ulParameterLen = sizeof(p);
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 6, &out);
    CHECKC(rv == CKR_OK && out != 0, "ENC derives (rv=0x%lx)",
           (unsigned long)rv);
    len = sizeof(buf);
    CHECKC(read_attr(f, sess, out, CKA_VALUE, buf, &len) && len == 40 &&
               memcmp(buf, k_enc_c40, 40) == 0,
           "ENC matches");
    /* The token filled the role usages. */
    {
      CK_BBOOL enc = CK_FALSE, dec = CK_FALSE;
      CK_ULONG elen = sizeof(enc), dlen = sizeof(dec);
      CHECKC(read_attr(f, sess, out, CKA_ENCRYPT, (CK_BYTE *)&enc, &elen) && enc == CK_TRUE,
             "ENC sets encrypt");
      CHECKC(read_attr(f, sess, out, CKA_DECRYPT, (CK_BYTE *)&dec, &dlen) && dec == CK_TRUE,
             "ENC sets decrypt");
    }
  }

  /* ENC AES-256 leg (the proposal sample's shape). */
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_AES;
    CK_BBOOL no = CK_FALSE;
    CK_BBOOL yes = CK_TRUE;
    CK_ULONG want = 32;
    CK_ATTRIBUTE dt[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_VALUE_LEN, &want, sizeof(want) },
      { CKA_ENCRYPT, &yes, sizeof(yes) },
      { CKA_EXTRACTABLE, &yes, sizeof(yes) },
      { CKA_SENSITIVE, &no, sizeof(no) }
    };
    CK_BBOOL dec = CK_FALSE;
    CK_ULONG dlen = sizeof(dec);
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 7, &out);
    CHECKC(rv == CKR_OK && out != 0, "AES derives (rv=0x%lx)",
           (unsigned long)rv);
    len = sizeof(buf);
    CHECKC(read_attr(f, sess, out, CKA_VALUE, buf, &len) && len == 32 &&
               memcmp(buf, k_enc_c32, 32) == 0,
           "AES matches");
    CHECKC(read_attr(f, sess, out, CKA_DECRYPT, (CK_BYTE *)&dec, &dlen) && dec == CK_TRUE,
           "AES fills decrypt");
  }

  /* IV data leg (selector A): a readable data object. */
  {
    CK_OBJECT_CLASS cls = CKO_DATA;
    CK_BBOOL no = CK_FALSE;
    CK_ULONG want = 32;
    CK_ATTRIBUTE dt[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_VALUE_LEN, &want, sizeof(want) }
    };
    CK_OBJECT_CLASS got = 0;
    CK_ULONG glen = sizeof(got);
    p.derivedKeyType = 1;
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 3, &out);
    CHECKC(rv == CKR_OK && out != 0, "IV data derives (rv=0x%lx)",
           (unsigned long)rv);
    CHECKC(read_attr(f, sess, out, CKA_CLASS, (CK_BYTE *)&got, &glen) &&
               got == CKO_DATA,
           "IV data has data class");
    len = sizeof(buf);
    CHECKC(read_attr(f, sess, out, CKA_VALUE, buf, &len) && len == 32 &&
               memcmp(buf, k_iv_a32, 32) == 0,
           "IV data matches");
  }

  /* IV secret leg: forced readable. */
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
    CK_BBOOL no = CK_FALSE;
    CK_ULONG want = 16;
    CK_ATTRIBUTE dt[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_VALUE_LEN, &want, sizeof(want) }
    };
    CK_BBOOL ext = CK_FALSE, sen = CK_TRUE;
    CK_ULONG elen = sizeof(ext), slen = sizeof(sen);
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 4, &out);
    CHECKC(rv == CKR_OK && out != 0, "IV secret derives (rv=0x%lx)",
           (unsigned long)rv);
    CHECKC(read_attr(f, sess, out, CKA_EXTRACTABLE, (CK_BYTE *)&ext, &elen) && ext == CK_TRUE,
           "IV secret extractable");
    CHECKC(read_attr(f, sess, out, CKA_SENSITIVE, (CK_BYTE *)&sen, &slen) && sen == CK_FALSE,
           "IV secret not sensitive");
  }

  /* MAC leg (selector E): the token fills sign and verify. */
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
    CK_BBOOL no = CK_FALSE;
    CK_ULONG want = 20;
    CK_ATTRIBUTE dt[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_VALUE_LEN, &want, sizeof(want) }
    };
    CK_BBOOL sign = CK_FALSE, ver = CK_FALSE;
    CK_ULONG slen = sizeof(sign), vlen = sizeof(ver);
    p.derivedKeyType = 5;
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 4, &out);
    CHECKC(rv == CKR_OK && out != 0, "MAC derives (rv=0x%lx)",
           (unsigned long)rv);
    CHECKC(read_attr(f, sess, out, CKA_SIGN, (CK_BYTE *)&sign, &slen) && sign == CK_TRUE,
           "MAC sets sign");
    CHECKC(read_attr(f, sess, out, CKA_VERIFY, (CK_BYTE *)&ver, &vlen) && ver == CK_TRUE,
           "MAC sets verify");
  }

  /* Invalid parameters refuse typed. */
  p.derivedKeyType = 3;
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_ULONG want = 32;
    CK_ATTRIBUTE dt[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_VALUE_LEN, &want, sizeof(want) }
    };
    /* Foreign hash. */
    p.prfHash = 0x9999UL;
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 2, &out);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "foreign hash refused (rv=0x%lx)", (unsigned long)rv);
    /* Foreign selector. */
    p.prfHash = CKM_SHA256;
    p.derivedKeyType = 7;
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 2, &out);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "foreign selector refused (rv=0x%lx)", (unsigned long)rv);
    /* Short struct. */
    p.derivedKeyType = 3;
    m.ulParameterLen = sizeof(p) - 1;
    out = 0;
    rv = f->C_DeriveKey(sess, &m, base, dt, 2, &out);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "short struct refused (rv=0x%lx)", (unsigned long)rv);
    m.ulParameterLen = sizeof(p);
    /* Missing length. */
    {
      CK_ATTRIBUTE bare[] = {
        { CKA_CLASS, &cls, sizeof(cls) }
      };
      out = 0;
      rv = f->C_DeriveKey(sess, &m, base, bare, 1, &out);
      CHECKC(rv == CKR_TEMPLATE_INCOMPLETE,
             "missing length refused (rv=0x%lx)", (unsigned long)rv);
    }
    /* Conflicting role usage. */
    {
      CK_BBOOL no = CK_FALSE;
      CK_ATTRIBUTE bad[] = {
        { CKA_CLASS, &cls, sizeof(cls) },
        { CKA_VALUE_LEN, &want, sizeof(want) },
        { CKA_DECRYPT, &no, sizeof(no) }
      };
      out = 0;
      rv = f->C_DeriveKey(sess, &m, base, bad, 3, &out);
      CHECKC(rv == CKR_TEMPLATE_INCONSISTENT,
             "role conflict refused (rv=0x%lx)", (unsigned long)rv);
    }
    /* Data on ENC. */
    {
      CK_OBJECT_CLASS dc = CKO_DATA;
      CK_BBOOL no = CK_FALSE;
      CK_ATTRIBUTE dd[] = {
        { CKA_CLASS, &dc, sizeof(dc) },
        { CKA_TOKEN, &no, sizeof(no) },
        { CKA_VALUE_LEN, &want, sizeof(want) }
      };
      out = 0;
      rv = f->C_DeriveKey(sess, &m, base, dd, 3, &out);
      CHECKC(rv == CKR_TEMPLATE_INCONSISTENT,
             "data on ENC refused (rv=0x%lx)", (unsigned long)rv);
    }
    /* Non-generic base. */
    {
      CK_OBJECT_CLASS cls2 = CKO_SECRET_KEY;
      CK_KEY_TYPE hk = CKK_SHA256_HMAC;
      CK_BBOOL yes = CK_TRUE;
      CK_BBOOL no = CK_FALSE;
      CK_BYTE hv[32];
      CK_ATTRIBUTE ht[] = {
        { CKA_CLASS, &cls2, sizeof(cls2) },
        { CKA_KEY_TYPE, &hk, sizeof(hk) },
        { CKA_TOKEN, &no, sizeof(no) },
        { CKA_DERIVE, &yes, sizeof(yes) },
        { CKA_VALUE, hv, sizeof(hv) }
      };
      CK_OBJECT_HANDLE hbase = 0;
      memset(hv, 9, sizeof(hv));
      rv = f->C_CreateObject(sess, ht, 5, &hbase);
      if (rv == CKR_OK && hbase != 0) {
        out = 0;
        rv = f->C_DeriveKey(sess, &m, hbase, dt, 2, &out);
        CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
               "hmac base refused (rv=0x%lx)", (unsigned long)rv);
      } else {
        CHECKC(0, "hmac base creates (rv=0x%lx)", (unsigned long)rv);
      }
    }
  }
  (void)slot;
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
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
    CK_BBOOL yes = CK_TRUE;
    CK_BBOOL no = CK_FALSE;
    CK_ATTRIBUTE t[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_DERIVE, &yes, sizeof(yes) },
      { CKA_VALUE, (CK_VOID_PTR)"secret", 6 }
    };
    base = 0;
    rv = tab32->C_CreateObject(sess, t, 5, &base);
    CHECK(rv == CKR_OK && base != 0, "default base creates (rv=0x%lx)",
          (unsigned long)rv);
    if (base == 0) {
      return 2;
    }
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
  printf("PASS: sshkdf consumer\n");
  return 0;
}
