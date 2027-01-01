/* tests/c/prelude.h -- shared C consumer prelude (header-only).
 *
 * The standalone C consumers (tests/c/consumer_*.c) each pasted the same
 * ~60-line prelude: CHECK verdict macros, a hermetic HASKOKI_CONFIG
 * writer, module load (dlopen + C_GetFunctionList/C_GetInterface),
 * first-slot/session helpers, and the initialize/finalize + unlink +
 * PASS/FAIL framing. This header owns that prelude; every participating
 * consumer includes it and deletes its copy.
 *
 * Oracle independence (enforced by the driver scripts' guards): this
 * header includes ONLY the pinned vendor pkcs11.h (via the including
 * TU, see below) and system headers. It must never include
 * provider-generated artifacts (the generated ABI header, stubs, or
 * inventory), and there is deliberately no prelude.c unit: every
 * helper is static inline, so each consumer binary stays
 * self-contained exactly as before.
 *
 * Include AFTER "pkcs11.h" (with the TU's CK_* defines) and the TU's
 * _POSIX_C_SOURCE/_GNU_SOURCE feature macro; the helpers need the
 * 3.2 table types and mkstemp/setenv. The TU keeps its own
 * `g_failures`/`g_isProxy` globals: the CHECK macros expand at the use
 * site, and the checked helpers take file/line/failures explicitly so
 * failure lines keep the consumer's file with the call-site line.
 * Success output is byte-identical to the historical pasted prelude.
 *
 * Define HSK_PRELUDE_CRYPTO_CHECK before including to get the
 * "crypto:"-prefixed CHECK spelling, or HSK_PRELUDE_QUIET_CHECK for
 * a CHECK that prints only failures; the default CHECK is the plain
 * "ok:"/"FAIL" spelling. A consumer with a verdict line of its own
 * defines CHECK before including (CHECKC and CHECKM likewise).
 */
#ifndef HASKOKI_CONSUMER_PRELUDE_H
#define HASKOKI_CONSUMER_PRELUDE_H

#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The module is the proxy's shim, not Haskoki itself. */
static inline int proxied(void) {
  const char *t = getenv("HASKOKI_CONSUMER_TOPOLOGY");
  return t != NULL && strcmp(t, "proxy") == 0;
}

#if defined(CHECK)
/* The consumer's own spelling. */
#elif defined(HSK_PRELUDE_QUIET_CHECK)
#define CHECK(cond, ...)                                                   \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("FAIL [%s:%d]: ", __FILE__, __LINE__);                        \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    }                                                                      \
  } while (0)
#elif defined(HSK_PRELUDE_CRYPTO_CHECK)
#define CHECK(cond, ...)                                                   \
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
#else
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
#endif

#ifndef CHECKC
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
#endif

#ifndef CHECKM
#define CHECKM(cond, ...)                                                  \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("invent: FAIL [%s:%d]: ", __FILE__, __LINE__);                \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("invent: ok: ");                                              \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)
#endif

/* The default hermetic config body every plain consumer wrote. A
 * string-literal macro (not a static array) so TUs that only write
 * experimental bodies pay no -Wunused-const-variable price. */
#define HSK_DEFAULT_CONFIG                                                 \
  "schema_version = 1\n"                                                   \
  "[storage]\n"                                                           \
  "kind = \"memory\"\n"                                                   \
  "[trace]\n"                                                            \
  "enabled = false\n"

/* The loaded module: dlopen handle plus the fetched tables. */
struct hsk_mod {
  void *handle;
  CK_FUNCTION_LIST_PTR legacy;
  CK_FUNCTION_LIST_3_2_PTR tab32;
  CK_C_GetInterface pGetInterface;
};

/* One verdict line in the CHECK shape, for the checked helpers below:
 * kind ' ' = CHECK, 'c' = CHECKC, 'm' = CHECKM. The caller passes its
 * own __FILE__/__LINE__ so failures blame the call site. */
static inline void hsk_report(int *failures, const char *file, int line,
                              char kind, int cond, const char *fmt, ...) {
  va_list ap;
#ifdef HSK_PRELUDE_QUIET_CHECK
  if (cond && kind == ' ')
    return;
#endif
  if (cond) {
    if (kind == 'c')
      printf("crypto: ok: ");
    else if (kind == 'm')
      printf("invent: ok: ");
    else
      printf("ok: ");
  } else {
    if (kind == 'c')
      printf("crypto: FAIL [%s:%d]: ", file, line);
    else if (kind == 'm')
      printf("invent: FAIL [%s:%d]: ", file, line);
    else
      printf("FAIL [%s:%d]: ", file, line);
  }
  va_start(ap, fmt);
  vprintf(fmt, ap);
  va_end(ap);
  printf("\n");
  if (!cond)
    (*failures)++;
}

/* How many mechanisms the token lists: 329 of the standard and, unless the
 * configuration switches them off, 6 of the 3.3 draft (CKM_KMAC128 is one). */
#define HSK_MECHS_MAX 335
static inline CK_ULONG hsk_mech_count(CK_C_GetMechanismInfo info, CK_SLOT_ID slot) {
  CK_MECHANISM_INFO mi;
  return info(slot, 0x1eUL, &mi) == CKR_OK ? 335 : 329;
}

/* The experimental-mechanisms config body the two-phase consumers
 * snprintf; out must hold it (256 sufficed historically). */
static inline void hsk_experimental_body(int on, char *out, size_t n) {
  snprintf(out, n,
           "schema_version = 1\n"
           "experimental_mechanisms = %s\n"
           "[storage]\n"
           "kind = \"memory\"\n"
           "[trace]\n"
           "enabled = false\n",
           on ? "true" : "false");
}

/* The [control] variant (mechobj's live-allowlist leg); live == NULL
 * writes the plain experimental body. */
static inline void hsk_control_body(int on, const char *live, char *out,
                                    size_t n) {
  if (live == NULL) {
    hsk_experimental_body(on, out, n);
    return;
  }
  snprintf(out, n,
           "schema_version = 1\n"
           "experimental_mechanisms = %s\n"
           "[storage]\n"
           "kind = \"memory\"\n"
           "[trace]\n"
           "enabled = false\n"
           "[control]\n"
           "file = \"%s\"\n",
           on ? "true" : "false", live);
}

/* Hermetic config mechanics: mkstemp /tmp/haskoki-<tag>-XXXXXX on first
 * write (empty path), truncate-and-rewrite on later writes; point
 * HASKOKI_CONFIG at it. Exits 2 with perror exactly like the pasted
 * copies did. */
static inline void hsk_write_config(char *path, size_t pathlen,
                                    const char *tag, const char *body,
                                    size_t bodylen) {
  char tmpl[128];
  int fd;
  snprintf(tmpl, sizeof(tmpl), "/tmp/haskoki-%s-XXXXXX", tag);
  if (path[0] == '\0') {
    fd = mkstemp(tmpl);
    if (fd < 0) {
      perror("mkstemp");
      exit(2);
    }
    snprintf(path, pathlen, "%s", tmpl);
  } else {
    fd = open(path, O_WRONLY | O_TRUNC);
    if (fd < 0) {
      perror("open");
      exit(2);
    }
  }
  if (write(fd, body, bodylen) != (ssize_t)bodylen) {
    perror("write");
    exit(2);
  }
  close(fd);
  if (setenv("HASKOKI_CONFIG", path, 1) != 0) {
    perror("setenv");
    exit(2);
  }
}

/* The default config in a new file; path must be empty on entry. */
static inline void hsk_write_default_config(char *path, size_t pathlen,
                                            const char *tag) {
  hsk_write_config(path, pathlen, tag, HSK_DEFAULT_CONFIG,
                   sizeof(HSK_DEFAULT_CONFIG) - 1);
}

/* The default config in a new file under TMPDIR (else /tmp). */
static inline void hsk_write_tmpdir_config(char *path, size_t pathlen,
                                           const char *tag) {
  const char *dir = getenv("TMPDIR");
  int fd;
  if (dir == NULL || dir[0] == '\0')
    dir = "/tmp";
  if (snprintf(path, pathlen, "%s/haskoki-%s-XXXXXX", dir, tag) >=
      (int)pathlen)
    exit(2);
  fd = mkstemp(path);
  if (fd < 0) {
    perror("mkstemp");
    exit(2);
  }
  close(fd);
  hsk_write_config(path, pathlen, tag, HSK_DEFAULT_CONFIG,
                   sizeof(HSK_DEFAULT_CONFIG) - 1);
}

/* Lower-case hex; out holds 2n+1 bytes. */
static inline void hsk_hex_of(const CK_BYTE *b, CK_ULONG n, char *out) {
  static const char *d = "0123456789abcdef";
  CK_ULONG i;
  for (i = 0; i < n; i++) {
    out[2 * i] = d[(b[i] >> 4) & 0xf];
    out[2 * i + 1] = d[b[i] & 0xf];
  }
  out[2 * n] = '\0';
}

/* A C_Sign answer for CKM_HOTP: CK_OTP_SIGNATURE_INFO with one
 * CK_OTP_VALUE entry, pointers inside the buffer (#94). */
static inline int otp_info_ok(const CK_BYTE *sig, CK_ULONG sigLen,
                       const char *want, CK_ULONG wantLen) {
  const CK_OTP_SIGNATURE_INFO *info = (const CK_OTP_SIGNATURE_INFO *)sig;
  const CK_OTP_PARAM *param;
  if (sigLen != 16 + 24 + wantLen)
    return 0;
  if (info->ulCount != 1 ||
      info->pParams != (const CK_OTP_PARAM *)(sig + 16))
    return 0;
  param = info->pParams;
  return param->type == CK_OTP_VALUE && param->ulValueLen == wantLen &&
         param->pValue == (const void *)(sig + 40) &&
         memcmp(param->pValue, want, wantLen) == 0;
}

/* A config over a new SQLite store in a new directory. The names are
 * filled in; HASKOKI_CONFIG stays as it is. */
static inline void hsk_new_sql_config(const char *tag, char *dir,
                                      size_t dirlen, char *db, size_t dblen,
                                      char *cfg, size_t cfglen) {
  char dirtmpl[128], cfgtmpl[128], body[1024];
  int fd;
  snprintf(dirtmpl, sizeof(dirtmpl), "/tmp/haskoki-%s-db-XXXXXX", tag);
  snprintf(cfgtmpl, sizeof(cfgtmpl), "/tmp/haskoki-%s-cfg-XXXXXX", tag);
  if (mkdtemp(dirtmpl) == NULL) {
    perror("mkdtemp");
    exit(2);
  }
  snprintf(dir, dirlen, "%s", dirtmpl);
  snprintf(db, dblen, "%s/store.db", dirtmpl);
  snprintf(body, sizeof(body),
           "schema_version = 1\n"
           "[storage]\n"
           "kind = \"sqlite\"\n"
           "path = \"%s\"\n"
           "[trace]\n"
           "enabled = false\n",
           db);
  fd = mkstemp(cfgtmpl);
  if (fd < 0) {
    perror("mkstemp");
    exit(2);
  }
  if (write(fd, body, strlen(body)) != (ssize_t)strlen(body)) {
    perror("write");
    exit(2);
  }
  close(fd);
  snprintf(cfg, cfglen, "%s", cfgtmpl);
}

/* First token slot, or ~0UL when none is listed. */
static inline CK_SLOT_ID hsk_pick_slot(CK_FUNCTION_LIST_3_2_PTR f) {
  CK_SLOT_ID slots[8];
  CK_ULONG n = sizeof(slots) / sizeof(slots[0]);
  if (f->C_GetSlotList(CK_TRUE, slots, &n) != CKR_OK || n == 0)
    return (CK_SLOT_ID)(~0UL);
  return slots[0];
}

/* One RW session on the slot, or 0 when it does not open. */
static inline CK_SESSION_HANDLE
hsk_open_session(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot) {
  CK_SESSION_HANDLE sess = 0;
  if (f->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                       NULL_PTR, NULL_PTR, &sess) != CKR_OK)
    return 0;
  return sess;
}

/* 1 when the slot lists the mechanism, 0 when absent, -1 on error. */
static inline int hsk_list_has(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot,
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

/* dlopen the module and fetch its legacy list, for the drivers that
 * print nothing on success. Returns 0, else 2. */
static inline int hsk_load_plain(const char *path, void **handle,
                                 CK_FUNCTION_LIST_PTR *f) {
  CK_C_GetFunctionList pGetList;
  CK_RV rv;
  *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (*handle == NULL) {
    fprintf(stderr, "dlopen failed: %s\n", dlerror());
    return 2;
  }
  pGetList = (CK_C_GetFunctionList)dlsym(*handle, "C_GetFunctionList");
  if (pGetList == NULL) {
    fprintf(stderr, "dlsym C_GetFunctionList failed: %s\n", dlerror());
    return 2;
  }
  rv = pGetList(f);
  if (rv != CKR_OK || *f == NULL_PTR) {
    fprintf(stderr, "C_GetFunctionList failed: 0x%lx\n", (unsigned long)rv);
    return 2;
  }
  return 0;
}

/* The start of a driver: usage check, topology detect+print, config
 * write, dlopen. Returns 0 with *handle filled, else 2. */
static inline int hsk_open_module(int argc, char **argv, int *isProxy,
                                  const char *cfg_tag, const char *cfg_body,
                                  size_t cfg_len, char *cfg_path,
                                  size_t cfg_pathlen, void **handle) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  *isProxy = proxied();
  printf("topology: %s\n", *isProxy ? "proxy" : "direct");
  hsk_write_config(cfg_path, cfg_pathlen, cfg_tag, cfg_body, cfg_len);
  *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!*handle) {
    fprintf(stderr, "dlopen failed: %s\n", dlerror());
    return 2;
  }
  return 0;
}

/* Shared argv-to-3.2-table prefix: usage check, topology detect+print,
 * config write, dlopen, discovery/legacy/3.2 fetch with the historical
 * CHECK lines. Returns 0 with *m filled, or 2 (the caller returns 2)
 * after printing through the failing stage. */
static inline int hsk_open_tables(const char *file, int line, int *failures,
                                  int *isProxy, int argc, char **argv,
                                  const char *cfg_tag, const char *cfg_body,
                                  size_t cfg_len, char *cfg_path,
                                  size_t cfg_pathlen, struct hsk_mod *m) {
  CK_C_GetFunctionList pGetList;
  CK_INTERFACE_PTR pIf = NULL_PTR;
  CK_VERSION v;
  CK_RV rv;
  if (hsk_open_module(argc, argv, isProxy, cfg_tag, cfg_body, cfg_len,
                      cfg_path, cfg_pathlen, &m->handle) != 0)
    return 2;
  pGetList = (CK_C_GetFunctionList)dlsym(m->handle, "C_GetFunctionList");
  m->pGetInterface =
      (CK_C_GetInterface)dlsym(m->handle, "C_GetInterface");
  hsk_report(failures, file, line, ' ', pGetList && m->pGetInterface,
             "discovery symbols resolve");
  if (!pGetList || !m->pGetInterface)
    return 2;
  m->legacy = NULL_PTR;
  rv = pGetList(&m->legacy);
  hsk_report(failures, file, line, ' ',
             rv == CKR_OK && m->legacy != NULL_PTR, "legacy table fetched");
  if (!m->legacy)
    return 2;
  v.major = 3;
  v.minor = 2;
  rv = m->pGetInterface((CK_UTF8CHAR_PTR)"PKCS 11", &v, &pIf, 0);
  hsk_report(failures, file, line, ' ',
             rv == CKR_OK && pIf != NULL_PTR, "GetInterface selects 3.2");
  m->tab32 = NULL_PTR;
  if (pIf != NULL_PTR)
    m->tab32 = (CK_FUNCTION_LIST_3_2_PTR)pIf->pFunctionList;
  if (!m->tab32)
    return 2;
  return 0;
}

/* Full two-phase prelude (ike2, sshkdf, mugen, kmac, mechobj):
 * hsk_open_tables, C_Initialize (0x rv spelling), first slot, default
 * session. Returns 0 with slot and sess filled, else 2. */
static inline int hsk_begin_session(const char *file, int line, int *failures,
                                    int *isProxy, int argc, char **argv,
                                    const char *cfg_tag, const char *cfg_body,
                                    size_t cfg_len, char *cfg_path,
                                    size_t cfg_pathlen, struct hsk_mod *m,
                                    CK_SLOT_ID *slot,
                                    CK_SESSION_HANDLE *sess) {
  CK_RV rv;
  if (hsk_open_tables(file, line, failures, isProxy, argc, argv, cfg_tag,
                      cfg_body, cfg_len, cfg_path, cfg_pathlen, m) != 0)
    return 2;
  rv = m->legacy->C_Initialize(NULL_PTR);
  hsk_report(failures, file, line, ' ', rv == CKR_OK,
             "C_Initialize ok (rv=0x%lx)", (unsigned long)rv);
  if (rv != CKR_OK)
    return 2;
  *slot = hsk_pick_slot(m->tab32);
  hsk_report(failures, file, line, ' ',
             *slot != (CK_SLOT_ID)(~0UL), "token slot found");
  if (*slot == (CK_SLOT_ID)(~0UL))
    return 2;
  *sess = hsk_open_session(m->tab32, *slot);
  hsk_report(failures, file, line, ' ', *sess != 0,
             "default session opens");
  if (*sess == 0)
    return 2;
  return 0;
}

/* Single-phase prelude (authwrap, kem, session_cancel): hsk_open_tables
 * plus C_Initialize in the historical %lu rv spelling. The caller runs
 * its own scenario legs (they open their own sessions). When tab30 is
 * not NULL (session_cancel's second scenario family) the 3.0 table is
 * fetched between the 3.2 fetch and the initialize, exactly as the
 * pasted prelude did. Returns 0 with *m (and *tab30) filled, else 2. */
static inline int hsk_begin_init(const char *file, int line, int *failures,
                                 int *isProxy, int argc, char **argv,
                                 const char *cfg_tag, const char *cfg_body,
                                 size_t cfg_len, char *cfg_path,
                                 size_t cfg_pathlen, struct hsk_mod *m,
                                 CK_FUNCTION_LIST_3_0_PTR *tab30) {
  CK_INTERFACE_PTR pIf;
  CK_VERSION v;
  CK_RV rv;
  if (hsk_open_tables(file, line, failures, isProxy, argc, argv, cfg_tag,
                      cfg_body, cfg_len, cfg_path, cfg_pathlen, m) != 0)
    return 2;
  if (tab30 != NULL) {
    pIf = NULL_PTR;
    v.major = 3;
    v.minor = 0;
    rv = m->pGetInterface((CK_UTF8CHAR_PTR)"PKCS 11", &v, &pIf, 0);
    hsk_report(failures, file, line, ' ',
               rv == CKR_OK && pIf != NULL_PTR, "GetInterface selects 3.0");
    *tab30 = NULL_PTR;
    if (pIf != NULL_PTR)
      *tab30 = (CK_FUNCTION_LIST_3_0_PTR)pIf->pFunctionList;
    if (!*tab30)
      return 2;
  }
  rv = m->legacy->C_Initialize(NULL_PTR);
  hsk_report(failures, file, line, ' ', rv == CKR_OK,
             "C_Initialize ok (rv=%lu)", (unsigned long)rv);
  if (rv != CKR_OK)
    return 2;
  return 0;
}

/* The opt-in re-initialization between the default and experimental
 * phases: finalize (CHECKC "re-init finalize ok", no early return),
 * config rewrite, initialize (CHECKC "opt-in C_Initialize ok",
 * return 2 on failure), fresh slot+session (CHECKC "opt-in session
 * opens" only when the session fails). Returns 0, else 2. */
static inline int hsk_optin(const char *file, int line, int *failures,
                            struct hsk_mod *m, const char *cfg_tag,
                            const char *cfg_body, size_t cfg_len,
                            char *cfg_path, size_t cfg_pathlen,
                            CK_SLOT_ID *slot, CK_SESSION_HANDLE *sess) {
  CK_RV rv = m->tab32->C_Finalize(NULL_PTR);
  hsk_report(failures, file, line, 'c', rv == CKR_OK,
             "re-init finalize ok (rv=0x%lx)", (unsigned long)rv);
  hsk_write_config(cfg_path, cfg_pathlen, cfg_tag, cfg_body, cfg_len);
  rv = m->legacy->C_Initialize(NULL_PTR);
  hsk_report(failures, file, line, 'c', rv == CKR_OK,
             "opt-in C_Initialize ok (rv=0x%lx)", (unsigned long)rv);
  if (rv != CKR_OK)
    return 2;
  *slot = hsk_pick_slot(m->tab32);
  *sess = hsk_open_session(m->tab32, *slot);
  if (*sess == 0) {
    hsk_report(failures, file, line, 'c', 0, "opt-in session opens");
    return 2;
  }
  return 0;
}

/* dlopen the module and fetch its legacy function list. Returns 0, else
 * 1 (the caller returns 1) after printing through the failing stage. */
static inline int hsk_load_list(const char *file, int line, int *failures,
                                const char *path, void **dl,
                                CK_FUNCTION_LIST_PTR *f) {
  CK_C_GetFunctionList getList;
  CK_RV rv;
  *dl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  hsk_report(failures, file, line, ' ', *dl != NULL, "dlopen %s", path);
  if (*dl == NULL)
    return 1;
  getList = (CK_C_GetFunctionList)dlsym(*dl, "C_GetFunctionList");
  hsk_report(failures, file, line, ' ', getList != NULL,
             "dlsym C_GetFunctionList");
  if (getList == NULL)
    return 1;
  rv = getList(f);
  hsk_report(failures, file, line, ' ', rv == CKR_OK && *f != NULL,
             "C_GetFunctionList ok");
  return rv == CKR_OK && *f != NULL ? 0 : 1;
}

/* hsk_load_list, C_Initialize and an RW session on the first slot, which
 * *slot receives unless it is NULL. */
static inline int hsk_begin_rw(const char *file, int line, int *failures,
                               const char *path, void **dl,
                               CK_FUNCTION_LIST_PTR *f,
                               CK_SLOT_ID *slot, CK_SESSION_HANDLE *sess) {
  CK_SLOT_ID slots[8];
  CK_ULONG nslots = 8;
  CK_RV rv;
  if (hsk_load_list(file, line, failures, path, dl, f) != 0)
    return 1;
  rv = (*f)->C_Initialize(NULL_PTR);
  hsk_report(failures, file, line, ' ', rv == CKR_OK,
             "C_Initialize ok (rv=0x%lx)", (unsigned long)rv);
  rv = (*f)->C_GetSlotList(CK_FALSE, slots, &nslots);
  hsk_report(failures, file, line, ' ', rv == CKR_OK && nslots >= 1,
             "slot present (rv=0x%lx)", (unsigned long)rv);
  if (rv != CKR_OK || nslots < 1)
    return 1;
  if (slot != NULL)
    *slot = slots[0];
  rv = (*f)->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                           NULL_PTR, NULL_PTR, sess);
  hsk_report(failures, file, line, ' ', rv == CKR_OK && *sess != 0,
             "OpenSession RW ok (rv=0x%lx)", (unsigned long)rv);
  return rv == CKR_OK && *sess != 0 ? 0 : 1;
}

/* hsk_begin_rw, logged in as the default user. */
static inline int hsk_begin_user(const char *file, int line, int *failures,
                                 const char *path, void **dl,
                                 CK_FUNCTION_LIST_PTR *f,
                                 CK_SLOT_ID *slot, CK_SESSION_HANDLE *sess) {
  CK_RV rv;
  if (hsk_begin_rw(file, line, failures, path, dl, f, slot, sess) != 0)
    return 1;
  rv = (*f)->C_Login(*sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
  hsk_report(failures, file, line, ' ', rv == CKR_OK, "Login user ok");
  return 0;
}

/* Every table of the serving catalog. */
struct hsk_catalog {
  void *handle;
  CK_FUNCTION_LIST_PTR legacy;
  CK_FUNCTION_LIST_3_2_PTR tab32;
  CK_FUNCTION_LIST_3_0_PTR tab31, tab30;
};

/* dlopen the module, select 3.2, 3.1 and 3.0 by GetInterface and fetch
 * the legacy list. 3.1 exists direct-only; behind the proxy the
 * backend-published one is merged into the live catalog. Returns 0, 2
 * when the module does not load, 1 when a required table is missing. */
static inline int hsk_open_catalog(const char *file, int line, int *failures,
                                   int isProxy, const char *path,
                                   struct hsk_catalog *c) {
  CK_C_GetFunctionList pGetList;
  CK_C_GetInterfaceList pGetInterfaceList;
  CK_C_GetInterface pGetInterface;
  CK_INTERFACE_PTR p32 = NULL_PTR, p31 = NULL_PTR, p30 = NULL_PTR;
  CK_VERSION v;
  CK_RV rv;
  c->legacy = NULL_PTR;
  c->tab32 = NULL_PTR;
  c->tab31 = NULL_PTR;
  c->tab30 = NULL_PTR;
  c->handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (!c->handle) {
    fprintf(stderr, "dlopen failed: %s\n", dlerror());
    return 2;
  }
  pGetList = (CK_C_GetFunctionList)dlsym(c->handle, "C_GetFunctionList");
  pGetInterfaceList =
      (CK_C_GetInterfaceList)dlsym(c->handle, "C_GetInterfaceList");
  pGetInterface = (CK_C_GetInterface)dlsym(c->handle, "C_GetInterface");
  hsk_report(failures, file, line, ' ',
             pGetList && pGetInterfaceList && pGetInterface,
             "discovery symbols resolve");

  v.major = 3;
  v.minor = 2;
  rv = pGetInterface((CK_UTF8CHAR_PTR) "PKCS 11", &v, &p32, 0);
  hsk_report(failures, file, line, ' ', rv == CKR_OK && p32 != NULL_PTR,
             "GetInterface selects 3.2");
  v.minor = 1;
  rv = pGetInterface((CK_UTF8CHAR_PTR) "PKCS 11", &v, &p31, 0);
  hsk_report(failures, file, line, 'm', rv == CKR_OK && p31 != NULL_PTR,
             isProxy ? "GetInterface selects proxied 3.1"
                     : "GetInterface selects 3.1");
  v.minor = 0;
  rv = pGetInterface((CK_UTF8CHAR_PTR) "PKCS 11", &v, &p30, 0);
  hsk_report(failures, file, line, ' ', rv == CKR_OK && p30 != NULL_PTR,
             "GetInterface selects 3.0");
  if (p32 != NULL_PTR)
    c->tab32 = (CK_FUNCTION_LIST_3_2_PTR)p32->pFunctionList;
  if (p31 != NULL_PTR)
    c->tab31 = (CK_FUNCTION_LIST_3_0_PTR)p31->pFunctionList;
  if (p30 != NULL_PTR)
    c->tab30 = (CK_FUNCTION_LIST_3_0_PTR)p30->pFunctionList;
  rv = pGetList(&c->legacy);
  hsk_report(failures, file, line, ' ', rv == CKR_OK && c->legacy,
             "legacy GetFunctionList resolves");
  hsk_report(failures, file, line, ' ',
             c->legacy->version.major == 2 && c->legacy->version.minor == 40,
             "legacy table version is 2.40");
  hsk_report(failures, file, line, ' ', c->tab32 && c->tab30,
             "3.2 and 3.0 tables selected");
  if (!c->tab32 || !c->tab30 || !c->legacy) {
    printf("FAIL: required tables missing; aborting\n");
    return 1;
  }
  return 0;
}

/* Standard teardown: C_Finalize ("C_Finalize ok"), config unlink, the
 * FAIL/PASS summary. Returns the process exit code (0/1). */
static inline int hsk_finish(const char *file, int line, int *failures,
                             CK_RV (*pFinalize)(CK_VOID_PTR),
                             const char *cfg_path, const char *tag) {
  CK_RV rv = pFinalize(NULL_PTR);
  hsk_report(failures, file, line, ' ', rv == CKR_OK, "C_Finalize ok");
  unlink(cfg_path);
  if (*failures) {
    printf("FAIL: %d check(s) failed\n", *failures);
    return 1;
  }
  printf("PASS: %s\n", tag);
  return 0;
}

#endif /* HASKOKI_CONSUMER_PRELUDE_H */
