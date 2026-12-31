/* External-mu consumer (experimental G04): the 0x403b producer row
 * through the C surface.
 *
 * Phase 1 (default config, both topologies): the id is absent
 * from discovery and refused at digest-init. Phase 2 (direct
 * only, after re-initializing with experimental_mechanisms =
 * true): discovery serves the id, the TR-leg KAT matches, the
 * multipart form equals the one-shot, the handle leg resolves
 * and is deterministic, and invalid parameters refuse typed.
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

#include "prelude.h"

/* Experimental id (local define: the 3.2 header has none). */
#define MECH_MU_GEN ((CK_MECHANISM_TYPE)0x403bUL)

/* Native struct image (LP64 field order). */
typedef struct {
  CK_OBJECT_HANDLE hKey;
  CK_BYTE_PTR pTR;
  CK_ULONG ulTRLen;
  CK_BYTE_PTR pCtx;
  CK_ULONG ulCtxLen;
} MU_GEN_PARAMS;

static int g_failures = 0;
static int g_isProxy = 0;

static char g_cfg_path[256];
static CK_BYTE g_saved[4096];
static CK_ULONG g_savedlen = 0;

/* Phase 1: default config hides and refuses the id. Retained. */
static void run_default_phase(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot,
                              CK_SESSION_HANDLE sess) {
  CK_MECHANISM_INFO info;
  CK_MECHANISM m;
  MU_GEN_PARAMS p;
  memset(&p, 0, sizeof(p));
  CHECK(hsk_list_has(f, slot, MECH_MU_GEN) == 0, "default hides mu-gen");
  CHECK(f->C_GetMechanismInfo(slot, MECH_MU_GEN, &info) == CKR_MECHANISM_INVALID,
        "default info refuses mu-gen");
  m.mechanism = MECH_MU_GEN;
  m.pParameter = &p;
  m.ulParameterLen = sizeof(p);
  /* The shim cannot encode vendor-mech params, so the proxied init
   * never reaches the backend's refusal; direct only. */
  if (!g_isProxy) {
    CHECKC(f->C_DigestInit(sess, &m) == CKR_MECHANISM_INVALID,
           "default digest-init refuses mu-gen");
  } else {
    printf("invent: proxy skips vendor-mech digest-init leg\n");
  }
}

/* hashlib-oracle vector V1 (G02): TR 64x07, ctx "ctx", M "hello world". */
static const CK_BYTE k_mu_v1[64] = {
  0x78, 0x28, 0x9c, 0x8b, 0xc2, 0xcf, 0xc2, 0x10,
  0x85, 0xfb, 0x7c, 0x6a, 0xa4, 0x54, 0x24, 0x7f,
  0x2b, 0x6b, 0x2b, 0x32, 0x27, 0x61, 0x15, 0xd8,
  0x22, 0x90, 0xe3, 0xea, 0x94, 0xac, 0x5d, 0x3c,
  0x79, 0x97, 0xff, 0xca, 0xec, 0x39, 0xc8, 0x3a,
  0x0b, 0x04, 0x12, 0x7a, 0x66, 0x99, 0x7c, 0xdf,
  0x33, 0x75, 0x45, 0xd5, 0xc6, 0x81, 0x28, 0x6d,
  0x3c, 0x96, 0x78, 0x41, 0xf2, 0x3f, 0x6b, 0xa9
};

/* Phase 2 (direct only): the enabled row serves with the opt-in. */
static void run_experimental_phase(CK_FUNCTION_LIST_3_2_PTR f, CK_SLOT_ID slot,
                                   CK_SESSION_HANDLE sess) {
  CK_MECHANISM_INFO info;
  CK_MECHANISM m;
  MU_GEN_PARAMS p;
  CK_BYTE tr[64], out[64], multi[64];
  CK_ULONG len;
  CK_RV rv;

  CHECKC(hsk_list_has(f, slot, MECH_MU_GEN) == 1, "opt-in lists mu-gen");
  rv = f->C_GetMechanismInfo(slot, MECH_MU_GEN, &info);
  CHECKC(rv == CKR_OK && info.ulMinKeySize == 1312 &&
             info.ulMaxKeySize == 2592 && (info.flags & CKF_DIGEST) != 0,
         "opt-in mu-gen info (rv=0x%lx)", (unsigned long)rv);

  /* TR-leg one-shot KAT. */
  memset(tr, 7, sizeof(tr));
  memset(&p, 0, sizeof(p));
  p.hKey = 0;
  p.pTR = tr;
  p.ulTRLen = sizeof(tr);
  p.pCtx = (CK_BYTE_PTR)"ctx";
  p.ulCtxLen = 3;
  m.mechanism = MECH_MU_GEN;
  m.pParameter = &p;
  m.ulParameterLen = sizeof(p);
  rv = f->C_DigestInit(sess, &m);
  CHECKC(rv == CKR_OK, "TR leg inits (rv=0x%lx)", (unsigned long)rv);
  len = sizeof(out);
  rv = f->C_Digest(sess, (CK_BYTE_PTR)"hello world", 11, out, &len);
  CHECKC(rv == CKR_OK && len == 64 && memcmp(out, k_mu_v1, 64) == 0,
         "TR leg matches");

  /* Multipart equals the one-shot. */
  rv = f->C_DigestInit(sess, &m);
  CHECKC(rv == CKR_OK, "multipart inits (rv=0x%lx)", (unsigned long)rv);
  rv = f->C_DigestUpdate(sess, (CK_BYTE_PTR)"hello ", 6);
  CHECKC(rv == CKR_OK, "update feeds (rv=0x%lx)", (unsigned long)rv);
  rv = f->C_DigestUpdate(sess, (CK_BYTE_PTR)"world", 5);
  CHECKC(rv == CKR_OK, "update feeds (rv=0x%lx)", (unsigned long)rv);
  len = sizeof(multi);
  rv = f->C_DigestFinal(sess, multi, &len);
  CHECKC(rv == CKR_OK && len == 64 && memcmp(multi, out, 64) == 0,
         "multipart equals one-shot");

  /* Handle leg: generate ML-DSA-44, digest over the public half. */
  {
    CK_MECHANISM gm;
    CK_ULONG set = CKP_ML_DSA_44;
    CK_BBOOL no = CK_FALSE;
    CK_ATTRIBUTE pubT[] = {
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_PARAMETER_SET, &set, sizeof(set) }
    };
    CK_ATTRIBUTE privT[] = {
      { CKA_TOKEN, &no, sizeof(no) }
    };
    CK_OBJECT_HANDLE pub = 0, priv = 0;
    CK_BYTE h1[64], h2[64];
    gm.mechanism = CKM_ML_DSA_KEY_PAIR_GEN;
    gm.pParameter = NULL_PTR;
    gm.ulParameterLen = 0;
    rv = f->C_GenerateKeyPair(sess, &gm, pubT, 2, privT, 1, &pub, &priv);
    CHECKC(rv == CKR_OK && pub != 0 && priv != 0,
           "ml-dsa pair generates (rv=0x%lx)", (unsigned long)rv);
    if (pub != 0) {
      memset(&p, 0, sizeof(p));
      p.hKey = pub;
      p.pTR = NULL_PTR;
      p.ulTRLen = 0;
      p.pCtx = (CK_BYTE_PTR)"ctx";
      p.ulCtxLen = 3;
      m.pParameter = &p;
      m.ulParameterLen = sizeof(p);
      rv = f->C_DigestInit(sess, &m);
      CHECKC(rv == CKR_OK, "handle leg inits (rv=0x%lx)", (unsigned long)rv);
      len = sizeof(h1);
      rv = f->C_Digest(sess, (CK_BYTE_PTR)"hello world", 11, h1, &len);
      CHECKC(rv == CKR_OK && len == 64, "handle leg digests (rv=0x%lx)",
             (unsigned long)rv);
      rv = f->C_DigestInit(sess, &m);
      len = sizeof(h2);
      rv = f->C_Digest(sess, (CK_BYTE_PTR)"hello world", 11, h2, &len);
      CHECKC(rv == CKR_OK && len == 64 && memcmp(h1, h2, 64) == 0,
             "handle leg is deterministic");
      CHECKC(memcmp(h1, out, 64) != 0, "handle leg differs from the TR leg");
    }
    if (priv != 0 && pub != 0) {
      /* The private half carries tr at bytes 64..127 of the
       * expanded key, so it digests to the same mu as the
       * public half (frozen proposal: hKey is public or
       * private). */
      CK_BYTE h3[64];
      memset(&p, 0, sizeof(p));
      p.hKey = priv;
      p.pTR = NULL_PTR;
      p.ulTRLen = 0;
      p.pCtx = (CK_BYTE_PTR)"ctx";
      p.ulCtxLen = 3;
      m.pParameter = &p;
      m.ulParameterLen = sizeof(p);
      rv = f->C_DigestInit(sess, &m);
      CHECKC(rv == CKR_OK, "private handle inits (rv=0x%lx)",
             (unsigned long)rv);
      len = sizeof(h3);
      rv = f->C_Digest(sess, (CK_BYTE_PTR)"hello world", 11, h3, &len);
      CHECKC(rv == CKR_OK && len == 64 && memcmp(h1, h3, 64) == 0,
             "private handle matches the public mu (rv=0x%lx)",
             (unsigned long)rv);
    }
  }

  /* Invalid parameters refuse typed. */
  {
    CK_OBJECT_HANDLE bad = 0xffffffUL;
    /* Both inputs. */
    memset(&p, 0, sizeof(p));
    p.hKey = bad;
    p.pTR = tr;
    p.ulTRLen = sizeof(tr);
    m.pParameter = &p;
    m.ulParameterLen = sizeof(p);
    rv = f->C_DigestInit(sess, &m);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "both inputs refused (rv=0x%lx)", (unsigned long)rv);
    /* Neither input. */
    memset(&p, 0, sizeof(p));
    rv = f->C_DigestInit(sess, &m);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "neither input refused (rv=0x%lx)", (unsigned long)rv);
    /* Short TR. */
    p.pTR = tr;
    p.ulTRLen = 32;
    rv = f->C_DigestInit(sess, &m);
    CHECKC(rv == CKR_MECHANISM_PARAM_INVALID,
           "short TR refused (rv=0x%lx)", (unsigned long)rv);
    /* Unknown handle. */
    memset(&p, 0, sizeof(p));
    p.hKey = bad;
    rv = f->C_DigestInit(sess, &m);
    CHECKC(rv == CKR_KEY_HANDLE_INVALID,
           "unknown handle refused (rv=0x%lx)", (unsigned long)rv);
    /* Non-ML-DSA handle. */
    {
      CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
      CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
      CK_BBOOL no = CK_FALSE;
      CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &cls, sizeof(cls) },
        { CKA_KEY_TYPE, &kt, sizeof(kt) },
        { CKA_TOKEN, &no, sizeof(no) },
        { CKA_VALUE, (CK_VOID_PTR)"k", 1 }
      };
      CK_OBJECT_HANDLE gen = 0;
      rv = f->C_CreateObject(sess, t, 4, &gen);
      if (rv == CKR_OK && gen != 0) {
        memset(&p, 0, sizeof(p));
        p.hKey = gen;
        rv = f->C_DigestInit(sess, &m);
        CHECKC(rv == CKR_KEY_TYPE_INCONSISTENT,
               "generic handle refused (rv=0x%lx)", (unsigned long)rv);
      } else {
        CHECKC(0, "generic key creates (rv=0x%lx)", (unsigned long)rv);
      }
    }
  }

  /* Mu is no dual peer: a joint update refuses before either side
   * runs, and both inits survive the refusal. */
  {
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_AES;
    CK_BBOOL no = CK_FALSE;
    CK_BYTE aeskey[16] = {0};
    CK_BYTE iv[16] = {0};
    CK_ATTRIBUTE t[] = {
      { CKA_CLASS, &cls, sizeof(cls) },
      { CKA_KEY_TYPE, &kt, sizeof(kt) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_VALUE, aeskey, sizeof(aeskey) }
    };
    CK_OBJECT_HANDLE aes = 0;
    CK_MECHANISM em = { CKM_AES_CBC_PAD, iv, sizeof(iv) };
    CK_BYTE part[16] = {1};
    CK_BYTE enc[32];
    CK_ULONG enclen = sizeof(enc);
    CK_BYTE dig[64];
    CK_ULONG diglen = sizeof(dig);
    rv = f->C_CreateObject(sess, t, 4, &aes);
    if (rv == CKR_OK && aes != 0) {
      memset(&p, 0, sizeof(p));
      p.hKey = 0;
      p.pTR = tr;
      p.ulTRLen = sizeof(tr);
      m.mechanism = MECH_MU_GEN;
      m.pParameter = &p;
      m.ulParameterLen = sizeof(p);
      if (f->C_DigestInit(sess, &m) == CKR_OK &&
          f->C_EncryptInit(sess, &em, aes) == CKR_OK) {
        enclen = sizeof(enc);
        rv = f->C_DigestEncryptUpdate(sess, part, sizeof(part), enc, &enclen);
        CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
               "mu dual refuses (rv=0x%lx)", (unsigned long)rv);
        diglen = sizeof(dig);
        CHECKC(f->C_Digest(sess, (CK_BYTE_PTR)"m", 1, dig, &diglen) == CKR_OK,
               "mu init survives");
        enclen = sizeof(enc);
        CHECKC(f->C_EncryptUpdate(sess, part, sizeof(part), enc, &enclen) == CKR_OK,
               "cipher init survives");
        enclen = sizeof(enc);
        rv = f->C_EncryptFinal(sess, enc, &enclen);
        CHECKC(rv == CKR_OK, "cipher final ends it (rv=0x%lx)",
               (unsigned long)rv);
      } else {
        CHECKC(0, "dual inits establish");
      }
      f->C_DestroyObject(sess, aes);
    } else {
      CHECKC(0, "aes key creates (rv=0x%lx)", (unsigned long)rv);
    }
  }

  /* Mu state saves and restores within the opt-in; the bytes are
   * kept for the opt-out leg in main. */
  {
    CK_ULONG need = 0;
    CK_BYTE fin[64];
    CK_ULONG flen;
    memset(&p, 0, sizeof(p));
    p.hKey = 0;
    p.pTR = tr;
    p.ulTRLen = sizeof(tr);
    m.mechanism = MECH_MU_GEN;
    m.pParameter = &p;
    m.ulParameterLen = sizeof(p);
    rv = f->C_DigestInit(sess, &m);
    CHECKC(rv == CKR_OK, "mu save-leg inits (rv=0x%lx)", (unsigned long)rv);
    if (rv != CKR_OK) { g_savedlen = 0; }
    else {
      rv = f->C_DigestUpdate(sess, (CK_BYTE_PTR)"m", 1);
      CHECKC(rv == CKR_OK, "mu save-leg updates (rv=0x%lx)", (unsigned long)rv);
    }
    if (rv != CKR_OK) { g_savedlen = 0; }
    else {
      rv = f->C_GetOperationState(sess, NULL_PTR, &need);
      CHECKC(rv == CKR_OK, "mu save-leg sizes (rv=0x%lx need=%lu)",
             (unsigned long)rv, (unsigned long)need);
    }
    if (rv == CKR_OK && need <= sizeof(g_saved)) {
      g_savedlen = sizeof(g_saved);
      if (f->C_GetOperationState(sess, g_saved, &g_savedlen) == CKR_OK) {
        CHECKC(f->C_SetOperationState(sess, g_saved, g_savedlen, 0, 0) == CKR_OK,
               "mu state restores opted in");
        flen = sizeof(fin);
        CHECKC(f->C_DigestFinal(sess, fin, &flen) == CKR_OK && flen == 64,
               "restored mu finalizes");
      } else {
        CHECKC(0, "mu state saves");
        g_savedlen = 0;
      }
    } else {
      CHECKC(0, "mu state sizes");
      g_savedlen = 0;
    }
  }
  (void)slot;
}

int main(int argc, char **argv) {
  struct hsk_mod m;
  CK_FUNCTION_LIST_PTR legacy;
  CK_FUNCTION_LIST_3_2_PTR tab32;
  CK_RV rv;
  CK_SLOT_ID slot;
  CK_SESSION_HANDLE sess;
  char body[256];

  hsk_experimental_body(0, body, sizeof(body));
  if (hsk_begin_session(__FILE__, __LINE__, &g_failures, &g_isProxy, argc,
                        argv, "mugen", body, strlen(body), g_cfg_path,
                        sizeof(g_cfg_path), &m, &slot, &sess) != 0) {
    return 2;
  }
  legacy = m.legacy;
  tab32 = m.tab32;

  /* Phase 1 (both topologies): default config. */
  run_default_phase(tab32, slot, sess);

  if (!g_isProxy) {
    /* Phase 2 (direct only): re-initialize opted in. */
    hsk_experimental_body(1, body, sizeof(body));
    if (hsk_optin(__FILE__, __LINE__, &g_failures, &m, "mugen", body,
                  strlen(body), g_cfg_path, sizeof(g_cfg_path), &slot,
                  &sess) != 0) {
      return 2;
    }
    run_experimental_phase(tab32, slot, sess);

    /* Phase 3 (direct only): a mu snapshot saved opted in refuses
     * against an opted-out instance. */
    if (g_savedlen > 0) {
      rv = tab32->C_Finalize(NULL_PTR);
      CHECKC(rv == CKR_OK, "opt-out finalize ok (rv=0x%lx)",
             (unsigned long)rv);
      hsk_experimental_body(0, body, sizeof(body));
      hsk_write_config(g_cfg_path, sizeof(g_cfg_path), "mugen", body,
                       strlen(body));
      rv = legacy->C_Initialize(NULL_PTR);
      CHECKC(rv == CKR_OK, "opt-out C_Initialize ok (rv=0x%lx)",
             (unsigned long)rv);
      if (rv == CKR_OK) {
        slot = hsk_pick_slot(tab32);
        sess = hsk_open_session(tab32, slot);
        if (sess != 0) {
          rv = tab32->C_SetOperationState(sess, g_saved, g_savedlen, 0, 0);
          CHECKC(rv == CKR_SAVED_STATE_INVALID,
                 "mu snapshot refused opted out (rv=0x%lx)",
                 (unsigned long)rv);
        } else {
          CHECKC(0, "opt-out session opens");
        }
      }
    } else {
      CHECKC(0, "mu snapshot kept for the opt-out leg");
    }
  } else {
    printf("invent: proxy server runs the default config; "
           "experimental legs skipped\n");
  }

  return hsk_finish(__FILE__, __LINE__, &g_failures, m.tab32->C_Finalize,
                    g_cfg_path, "mugen consumer");
}
