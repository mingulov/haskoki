/* Mechanism-object consumer (experimental D04): the read-only
 * CKO_MECHANISM discovery objects through the C surface.
 *
 * Phase 1 (default config, both topologies): no mechanism
 * objects are found. Phase 2 (direct only, after
 * re-initializing with experimental_mechanisms = true): one
 * object per listed mechanism, CKA_FLAGS mirroring
 * C_GetMechanismInfo, CKA_SUPPORTED_PARAMETER_SETS carrying
 * the actual per-operation sets in native order, and every
 * mutation refused.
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

/* 3.3 attribute ids (local defines: the 3.2 header has none). */
#define CKA_FLAGS_X ((CK_ATTRIBUTE_TYPE)0x638UL)
#define CKA_SETS_X ((CK_ATTRIBUTE_TYPE)0x639UL)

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

static void write_config(int experimental, const char *live) {
  char body[512];
  char tmpl[] = "/tmp/haskoki-mechobj-XXXXXX";
  int fd;
  size_t want;
  if (live != NULL) {
    snprintf(body, sizeof(body),
             "schema_version = 1\n"
             "experimental_mechanisms = %s\n"
             "[storage]\n"
             "kind = \"memory\"\n"
             "[trace]\n"
             "enabled = false\n"
             "[control]\n"
             "file = \"%s\"\n",
             experimental ? "true" : "false", live);
  } else {
    snprintf(body, sizeof(body),
             "schema_version = 1\n"
             "experimental_mechanisms = %s\n"
             "[storage]\n"
             "kind = \"memory\"\n"
             "[trace]\n"
             "enabled = false\n",
             experimental ? "true" : "false");
  }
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

static CK_ULONG find_mech_objects(CK_FUNCTION_LIST_3_2_PTR f,
                                  CK_SESSION_HANDLE sess,
                                  CK_MECHANISM_TYPE only,
                                  CK_OBJECT_HANDLE *out, CK_ULONG cap) {
  CK_OBJECT_CLASS cls = CKO_MECHANISM;
  CK_ATTRIBUTE t[2];
  CK_ULONG tmpl = 1, n = 0;
  t[0].type = CKA_CLASS;
  t[0].pValue = &cls;
  t[0].ulValueLen = sizeof(cls);
  if (only != (CK_MECHANISM_TYPE)(~0UL)) {
    t[1].type = CKA_MECHANISM_TYPE;
    t[1].pValue = &only;
    t[1].ulValueLen = sizeof(only);
    tmpl = 2;
  }
  if (f->C_FindObjectsInit(sess, t, tmpl) != CKR_OK)
    return (CK_ULONG)(~0UL);
  if (f->C_FindObjects(sess, out, cap, &n) != CKR_OK)
    n = (CK_ULONG)(~0UL);
  f->C_FindObjectsFinal(sess);
  return n;
}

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

/* Phase 1: default config finds no mechanism objects. Retained. */
static void run_default_phase(CK_FUNCTION_LIST_3_2_PTR f,
                              CK_SESSION_HANDLE sess) {
  CK_OBJECT_HANDLE hs[8];
  CK_ULONG n = find_mech_objects(f, sess, (CK_MECHANISM_TYPE)(~0UL), hs, 8);
  CHECK(n == 0, "default finds no mechanism objects (n=%lu)",
        (unsigned long)n);
}

/* Phase 2 (direct only): the objects serve with the opt-in. */
static void run_experimental_phase(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot,
                                   CK_SESSION_HANDLE sess) {
  CK_OBJECT_HANDLE hs[560];
  CK_MECHANISM_TYPE list[560];
  CK_ULONG n = 0, ln = sizeof(list) / sizeof(list[0]), i;
  CK_RV rv;

  rv = f->C_GetMechanismList(slot, list, &ln);
  CHECKC(rv == CKR_OK, "mechanism list reads (rv=0x%lx)", (unsigned long)rv);
  n = find_mech_objects(f, sess, (CK_MECHANISM_TYPE)(~0UL), hs, 560);
  CHECKC(n != (CK_ULONG)(~0UL) && n == ln,
         "one object per listed mechanism (%lu vs %lu)", (unsigned long)n,
         (unsigned long)ln);
  if (n == (CK_ULONG)(~0UL))
    return;
  /* Every object names a listed mechanism. */
  for (i = 0; i < n; i++) {
    CK_MECHANISM_TYPE got = 0;
    CK_ULONG glen = sizeof(got), j;
    int listed = 0;
    if (!read_attr(f, sess, hs[i], CKA_MECHANISM_TYPE, (CK_BYTE *)&got, &glen) ||
        glen != sizeof(got)) {
      CHECKC(0, "object %lu names its mechanism", (unsigned long)i);
      return;
    }
    for (j = 0; j < ln; j++) {
      if (list[j] == got) {
        listed = 1;
        break;
      }
    }
    if (!listed) {
      CHECKC(0, "object %lu mechanism 0x%lx unlisted", (unsigned long)i,
             (unsigned long)got);
      return;
    }
  }
  CHECKC(1, "every object names a listed mechanism");

  /* Spot pins: flags mirror the info, sets ride the PQC rows in
   * native order, empty elsewhere. */
  {
    struct {
      CK_MECHANISM_TYPE mech;
      CK_FLAGS flags;
      CK_ULONG sets[12];
      CK_ULONG nsets;
    } spots[] = {
      { 0x1dUL, 0x2818UL, { 1, 2, 3 }, 3 }, /* ML-DSA */
      { 0x403bUL, 0, { 1, 2, 3 }, 3 }, /* mu producer: flags from info, all 3 sets */
      { 0x17UL, 0x30000000UL, { 1, 2, 3 }, 3 }, /* ML-KEM */
      { 0x2eUL, 0x2818UL, { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 }, 12 },
      { 0x1082UL, 0, { 0 }, 0 }, /* AES-CBC: flags from info, no sets */
      { 0x80535348UL, 0x80000UL, { 0 }, 0 } /* SSH-KDF: flags, no OASIS sets */
    };
    for (i = 0; i < sizeof(spots) / sizeof(spots[0]); i++) {
      CK_OBJECT_HANDLE one[2];
      CK_ULONG got1;
      CK_MECHANISM_INFO info;
      CK_FLAGS flags = 0;
      CK_ULONG flen = sizeof(flags), slen;
      CK_BYTE sbuf[12 * 8];
      CK_ULONG k;
      got1 = find_mech_objects(f, sess, spots[i].mech, one, 2);
      if (got1 != 1) {
        CHECKC(0, "one object for 0x%lx (got %lu)", (unsigned long)spots[i].mech,
               (unsigned long)got1);
        continue;
      }
      rv = f->C_GetMechanismInfo(slot, spots[i].mech, &info);
      if (rv != CKR_OK) {
        CHECKC(0, "info reads for 0x%lx", (unsigned long)spots[i].mech);
        continue;
      }
      if (!read_attr(f, sess, one[0], CKA_FLAGS_X, (CK_BYTE *)&flags, &flen) ||
          flen != sizeof(flags)) {
        CHECKC(0, "flags read for 0x%lx", (unsigned long)spots[i].mech);
        continue;
      }
      CHECKC(flags == info.flags, "flags mirror 0x%lx (0x%lx)",
             (unsigned long)spots[i].mech, (unsigned long)flags);
      if (spots[i].flags != 0) {
        CHECKC(flags == spots[i].flags, "flags pin 0x%lx",
               (unsigned long)spots[i].mech);
      }
      slen = sizeof(sbuf);
      if (!read_attr(f, sess, one[0], CKA_SETS_X, sbuf, &slen)) {
        CHECKC(0, "sets read for 0x%lx", (unsigned long)spots[i].mech);
        continue;
      }
      CHECKC(slen == spots[i].nsets * 8, "sets length 0x%lx (%lu)",
             (unsigned long)spots[i].mech, (unsigned long)slen);
      for (k = 0; k < spots[i].nsets; k++) {
        CK_ULONG w = 0;
        memcpy(&w, sbuf + k * 8, 8);
        if (w != spots[i].sets[k]) {
          CHECKC(0, "sets value 0x%lx[%lu]", (unsigned long)spots[i].mech,
                 (unsigned long)k);
          break;
        }
      }
      if (k == spots[i].nsets) {
        CHECKC(1, "sets match 0x%lx", (unsigned long)spots[i].mech);
      }
    }
  }

  /* Every mutation refuses. */
  {
    CK_OBJECT_HANDLE one[2];
    CK_ULONG got1 = find_mech_objects(f, sess, 0x1dUL, one, 2);
    if (got1 == 1) {
      CK_OBJECT_HANDLE cp = 0;
      CK_BYTE lbl[] = "x";
      CK_ATTRIBUTE t[] = {
        { CKA_LABEL, lbl, sizeof(lbl) - 1 }
      };
      rv = f->C_CopyObject(sess, one[0], t, 1, &cp);
      CHECKC(rv == CKR_ACTION_PROHIBITED,
             "copy refused (rv=0x%lx)", (unsigned long)rv);
      rv = f->C_SetAttributeValue(sess, one[0], t, 1);
      CHECKC(rv == CKR_ACTION_PROHIBITED,
             "set refused (rv=0x%lx)", (unsigned long)rv);
      rv = f->C_DestroyObject(sess, one[0]);
      CHECKC(rv == CKR_ACTION_PROHIBITED,
             "destroy refused (rv=0x%lx)", (unsigned long)rv);
    } else {
      CHECKC(0, "mutation target found");
    }
    {
      CK_OBJECT_CLASS cls = CKO_MECHANISM;
      CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &cls, sizeof(cls) }
      };
      CK_OBJECT_HANDLE h = 0;
      rv = f->C_CreateObject(sess, t, 1, &h);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID,
             "create refused (rv=0x%lx)", (unsigned long)rv);
    }
  }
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
  const char *topo;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  topo = getenv("HASKOKI_CONSUMER_TOPOLOGY");
  g_isProxy = topo && strcmp(topo, "proxy") == 0;
  printf("topology: %s\n", g_isProxy ? "proxy" : "direct");
  write_config(0, NULL);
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
  run_default_phase(tab32, sess);

  if (!g_isProxy) {
    /* Phase 2 (direct only): re-initialize opted in. */
    rv = tab32->C_Finalize(NULL_PTR);
    CHECKC(rv == CKR_OK, "re-init finalize ok (rv=0x%lx)", (unsigned long)rv);
    write_config(1, NULL);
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

    /* Phase 3 (direct only): the live allowlist filters mechanism
     * objects exactly like the mechanism list. */
    {
      char livtmpl[] = "/tmp/haskoki-mechobj-live-XXXXXX";
      const char *livebody = "mechanisms = [\"CKM_SHA256\"]\n";
      int lfd = mkstemp(livtmpl);
      if (lfd >= 0 && write(lfd, livebody, strlen(livebody)) ==
                        (ssize_t)strlen(livebody)) {
        CK_MECHANISM_TYPE one = CKM_SHA256;
        CK_OBJECT_HANDLE found[400];
        CK_ULONG n, ln = 0;
        CK_MECHANISM_TYPE list[400];
        close(lfd);
        rv = tab32->C_Finalize(NULL_PTR);
        CHECKC(rv == CKR_OK, "allowlist finalize ok (rv=0x%lx)",
               (unsigned long)rv);
        write_config(1, livtmpl);
        rv = legacy->C_Initialize(NULL_PTR);
        CHECKC(rv == CKR_OK, "allowlist C_Initialize ok (rv=0x%lx)",
               (unsigned long)rv);
        if (rv == CKR_OK) {
          slot = pick_slot(tab32);
          sess = open_session(tab32, slot);
          if (sess != 0) {
            ln = 400;
            rv = tab32->C_GetMechanismList(slot, list, &ln);
            CHECKC(rv == CKR_OK && ln == 1 && list[0] == CKM_SHA256,
                   "allowlist lists one (rv=0x%lx n=%lu)",
                   (unsigned long)rv, (unsigned long)ln);
            n = find_mech_objects(tab32, sess, (CK_MECHANISM_TYPE)(~0UL),
                                  found, 400);
            CHECKC(n == 1, "allowlist finds one object (n=%lu)",
                   (unsigned long)n);
            n = find_mech_objects(tab32, sess, one, found, 400);
            CHECKC(n == 1, "allowlist finds the allowed row (n=%lu)",
                   (unsigned long)n);
            /* A policy change between pages filters the next page:
             * clear the file, open a broad search, page once, then
             * narrow the file and page again. */
            {
              CK_OBJECT_CLASS mcls = CKO_MECHANISM;
              CK_ATTRIBUTE mtmpl[1];
              CK_OBJECT_HANDLE p1[10], p2[400];
              CK_ULONG n1 = 0, n2 = 0;
              CK_MECHANISM_TYPE got = 0;
              CK_ULONG glen = sizeof(got);
              int wfd = open(livtmpl, O_WRONLY | O_TRUNC);
              if (wfd >= 0) {
                const char *empty = "";
                if (write(wfd, empty, 0) == 0) {
                  close(wfd);
                  mtmpl[0].type = CKA_CLASS;
                  mtmpl[0].pValue = &mcls;
                  mtmpl[0].ulValueLen = sizeof(mcls);
                  if (tab32->C_FindObjectsInit(sess, mtmpl, 1) == CKR_OK &&
                      tab32->C_FindObjects(sess, p1, 10, &n1) == CKR_OK &&
                      n1 == 10) {
                    int nfd = open(livtmpl, O_WRONLY | O_TRUNC);
                    if (nfd >= 0 &&
                        write(nfd, livebody, strlen(livebody)) ==
                          (ssize_t)strlen(livebody)) {
                      close(nfd);
                      if (tab32->C_FindObjects(sess, p2, 400, &n2) == CKR_OK &&
                          n2 == 1 &&
                          read_attr(tab32, sess, p2[0], CKA_MECHANISM_TYPE,
                                    (CK_BYTE *)&got, &glen) &&
                          got == CKM_SHA256) {
                        CHECKC(1, "narrowed page holds the allowed row");
                      } else {
                        CHECKC(0, "narrowed page holds one sha256 (n=%lu)",
                               (unsigned long)n2);
                      }
                    } else {
                      CHECKC(0, "allowlist file narrows");
                      if (nfd >= 0)
                        close(nfd);
                    }
                  } else {
                    CHECKC(0, "broad page reads ten (n=%lu)",
                           (unsigned long)n1);
                  }
                  tab32->C_FindObjectsFinal(sess);
                  /* One handle at a time past the narrowing: the next
                   * page skips hidden rows instead of reading empty. */
                  {
                    int cfd = open(livtmpl, O_WRONLY | O_TRUNC);
                    if (cfd >= 0) {
                      close(cfd);
                      if (tab32->C_FindObjectsInit(sess, mtmpl, 1) == CKR_OK &&
                          tab32->C_FindObjects(sess, p1, 10, &n1) == CKR_OK &&
                          n1 == 10) {
                        int sfd = open(livtmpl, O_WRONLY | O_TRUNC);
                        if (sfd >= 0 &&
                            write(sfd, livebody, strlen(livebody)) ==
                              (ssize_t)strlen(livebody)) {
                          CK_OBJECT_HANDLE solo[1];
                          CK_ULONG ns = 0, ne = 0;
                          CK_MECHANISM_TYPE sgot = 0;
                          CK_ULONG sglen = sizeof(sgot);
                          close(sfd);
                          if (tab32->C_FindObjects(sess, solo, 1, &ns) == CKR_OK &&
                              ns == 1 &&
                              read_attr(tab32, sess, solo[0],
                                        CKA_MECHANISM_TYPE, (CK_BYTE *)&sgot,
                                        &sglen) &&
                              sgot == CKM_SHA256 &&
                              tab32->C_FindObjects(sess, solo, 1, &ne) == CKR_OK &&
                              ne == 0) {
                            CHECKC(1, "single pages skip hidden rows");
                          } else {
                            CHECKC(0, "single pages skip hidden (ns=%lu ne=%lu)",
                                   (unsigned long)ns, (unsigned long)ne);
                          }
                        } else {
                          CHECKC(0, "single file narrows");
                          if (sfd >= 0)
                            close(sfd);
                        }
                      } else {
                        CHECKC(0, "single broad page reads ten (n=%lu)",
                               (unsigned long)n1);
                      }
                      tab32->C_FindObjectsFinal(sess);
                    } else {
                      CHECKC(0, "single file clears");
                    }
                  }
                } else {
                  CHECKC(0, "allowlist file clears");
                  close(wfd);
                }
              } else {
                CHECKC(0, "allowlist file opens");
              }
            }
          } else {
            CHECKC(0, "allowlist session opens");
          }
        }
        unlink(livtmpl);
      } else {
        CHECKC(0, "allowlist file writes");
        if (lfd >= 0)
          close(lfd);
      }
    }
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
  printf("PASS: mechobj consumer\n");
  return 0;
}
