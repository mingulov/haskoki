/* tests/c/consumer_sealed_derive.c - keys made from the bytes of a
 * sensitive key.
 *
 * PKCS#11 v3.2 section 6.43 (EXTRACT, XOR, CONCATENATE) and section 6.64.6
 * (IKEv1 extended derive without g^xy and extra data): a sensitive,
 * unextractable base key derives as any other key does, also a shorter one
 * and of any key type. The new key is sensitive and unextractable too, and a
 * template that asks for a readable one gets CKR_TEMPLATE_INCONSISTENT. The
 * last part is what IPsec does: one long IKEv2 key, then EXTRACT several
 * times.
 *
 * The value of such a key cannot be read, so its HMAC is compared with the
 * HMAC of a key created from the expected bytes.
 *
 * Standalone C consumer (non-Haskell executable): dlopen()s the built
 * libhaskoki shared module and drives it through the pinned 3.2 headers.
 * This TU deliberately includes ONLY the pinned vendor headers; it never
 * consumes provider-generated artifacts (enforced by the driver script's
 * independence guard).
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_sealed_derive <path-to-libhaskoki.so>
 */
#define _POSIX_C_SOURCE 200809L

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HSK_PRELUDE_QUIET_CHECK
#include "prelude.h"

static int g_failures = 0;

static CK_FUNCTION_LIST_PTR f = NULL;
static CK_BBOOL bTrue = CK_TRUE, bFalse = CK_FALSE;

#include "object_common.h"

#define CHILD "derived-child"

/* A class, a key type, a length unless it is 0, and what the caller adds. */
static CK_RV derive(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE base,
                    CK_KEY_TYPE kt, CK_ULONG len, int readable,
                    CK_OBJECT_HANDLE *h) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_ULONG n = 5;
  CK_ATTRIBUTE t[8] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_TOKEN, &bFalse, sizeof(bFalse) },
    { CKA_SIGN, &bTrue, sizeof(bTrue) },
    { CKA_LABEL, (CK_VOID_PTR)CHILD, sizeof(CHILD) - 1 }
  };
  if (len != 0) {
    t[n].type = CKA_VALUE_LEN;
    t[n].pValue = &len;
    t[n++].ulValueLen = sizeof(len);
  }
  if (readable) {
    t[n].type = CKA_SENSITIVE;
    t[n].pValue = &bFalse;
    t[n++].ulValueLen = sizeof(bFalse);
    t[n].type = CKA_EXTRACTABLE;
    t[n].pValue = &bTrue;
    t[n++].ulValueLen = sizeof(bTrue);
  }
  *h = 0;
  return f->C_DeriveKey(s, m, base, t, n, h);
}

static void expect_sealed(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, const char *what) {
  CK_BBOOL sens = 0xa5, extr = 0xa5;
  CK_BYTE value[256];
  CK_ATTRIBUTE q[] = {
    { CKA_SENSITIVE, &sens, sizeof(sens) },
    { CKA_EXTRACTABLE, &extr, sizeof(extr) }
  };
  CK_ATTRIBUTE v = { CKA_VALUE, value, sizeof(value) };
  CK_RV rv = f->C_GetAttributeValue(s, h, q, 2);
  CHECK(rv == CKR_OK && sens == CK_TRUE && extr == CK_FALSE,
        "%s is sensitive and unextractable (rv=0x%lx)", what, (unsigned long)rv);
  rv = f->C_GetAttributeValue(s, h, &v, 1);
  CHECK(rv == CKR_ATTRIBUTE_SENSITIVE, "%s cannot be read (rv=0x%lx)", what,
        (unsigned long)rv);
}

static void mac(CK_SESSION_HANDLE s, CK_MECHANISM_TYPE mech, CK_OBJECT_HANDLE h,
                CK_BYTE *tag, CK_ULONG tagLen, const char *what) {
  CK_MECHANISM m = { mech, NULL_PTR, 0 };
  CK_BYTE msg[] = "which key is this";
  CK_ULONG n = tagLen;
  CK_RV rv = f->C_SignInit(s, &m, h);
  memset(tag, 0, tagLen);
  if (rv == CKR_OK) {
    rv = f->C_Sign(s, msg, sizeof(msg) - 1, tag, &n);
  }
  CHECK(rv == CKR_OK && n == tagLen, "%s signs (rv=0x%lx)", what, (unsigned long)rv);
}

static void expect_key(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_BYTE *want,
                       CK_ULONG n, const char *what) {
  CK_BYTE a[32], b[32];
  CK_OBJECT_HANDLE twin = mksecret(s, "twin", want, n, CK_FALSE, CK_TRUE);
  mac(s, CKM_SHA256_HMAC, h, a, sizeof(a), what);
  mac(s, CKM_SHA256_HMAC, twin, b, sizeof(b), "twin");
  CHECK(memcmp(a, b, sizeof(a)) == 0, "%s has the expected bytes", what);
  CHECK(f->C_DestroyObject(s, twin) == CKR_OK, "twin destroyed");
}

/* One derivation from a sensitive base: the key, its bytes unless want is
 * NULL, and the refusal of a readable one. */
static void sealed_leg(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE base,
                       CK_KEY_TYPE kt, CK_ULONG len, CK_BYTE *want, CK_ULONG n,
                       const char *what) {
  CK_OBJECT_HANDLE h = 0;
  CK_RV rv = derive(s, m, base, kt, len, 0, &h);
  CHECK(rv == CKR_OK && h != 0, "%s derives (rv=0x%lx)", what, (unsigned long)rv);
  if (rv == CKR_OK && h != 0) {
    expect_sealed(s, h, what);
    if (want != NULL) {
      expect_key(s, h, want, n, what);
    }
    CHECK(f->C_DestroyObject(s, h) == CKR_OK, "%s destroyed", what);
  }
  rv = derive(s, m, base, kt, len, 1, &h);
  CHECK(rv == CKR_TEMPLATE_INCONSISTENT && h == 0, "%s refuses a readable key (rv=0x%lx)",
        what, (unsigned long)rv);
  CHECK(count_label(s, CHILD) == 0, "%s leaves no object", what);
}

/* A protected key gives no key that is short enough to guess. */
static void cut_refused(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE base,
                        CK_ULONG len, const char *what) {
  CK_OBJECT_HANDLE h = 0;
  CK_RV rv = derive(s, m, base, CKK_GENERIC_SECRET, len, 0, &h);
  CHECK(rv == CKR_KEY_SIZE_RANGE && h == 0, "%s is refused (rv=0x%lx)", what,
        (unsigned long)rv);
}

int main(int argc, char **argv) {
  CK_RV rv;
  void *dl = NULL;
  CK_SLOT_ID slot = 0;
  CK_SESSION_HANDLE sess = 0;
  CK_OBJECT_HANDLE sealed = 0, aux = 0, open = 0, h = 0;
  CK_BYTE val[16], auxval[16], buf[48], zeros[112];
  CK_ULONG i, bit = 0;
  CK_KEY_DERIVATION_STRING_DATA sd = { zeros, 16 };
  CK_MECHANISM ext = { CKM_EXTRACT_KEY_FROM_KEY, &bit, sizeof(bit) };
  CK_MECHANISM xr = { CKM_XOR_BASE_AND_DATA, &sd, sizeof(sd) };
  CK_MECHANISM cat = { CKM_CONCATENATE_BASE_AND_DATA, &sd, sizeof(sd) };
  CK_MECHANISM pre = { CKM_CONCATENATE_DATA_AND_BASE, &sd, sizeof(sd) };
  CK_MECHANISM two = { CKM_CONCATENATE_BASE_AND_KEY, &aux, sizeof(aux) };

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  if (hsk_begin_user(__FILE__, __LINE__, &g_failures, argv[1],
                     &dl, &f, &slot, &sess) != 0) {
    return 1;
  }
  for (i = 0; i < 16; i++) {
    val[i] = (CK_BYTE)(0x30 + i);
    auxval[i] = (CK_BYTE)(0x50 + i);
  }
  memset(zeros, 0, sizeof(zeros));
  sealed = mksecret(sess, "sealed-base", val, 16, CK_TRUE, CK_FALSE);
  aux = mksecret(sess, "sealed-aux", auxval, 16, CK_TRUE, CK_FALSE);
  open = mksecret(sess, "open-base", val, 16, CK_FALSE, CK_TRUE);

  /* A key of a few bytes is found by trying them all, and with it that part
   * of the base. Cut keys have at least 8 bytes; an open base has no limit. */
  cut_refused(sess, &ext, sealed, 1, "extract 1 byte");
  cut_refused(sess, &ext, sealed, 7, "extract 7 bytes");
  sealed_leg(sess, &ext, sealed, CKK_GENERIC_SECRET, 8, val, 8, "extract 8 bytes");
  rv = derive(sess, &ext, open, CKK_GENERIC_SECRET, 1, 0, &h);
  CHECK(rv == CKR_OK, "extract 1 byte of an open key (rv=0x%lx)", (unsigned long)rv);
  CHECK(f->C_DestroyObject(sess, h) == CKR_OK, "open child destroyed");
  sealed_leg(sess, &ext, sealed, CKK_GENERIC_SECRET, 16, val, 16, "extract all");
  bit = 64;
  sealed_leg(sess, &ext, sealed, CKK_GENERIC_SECRET, 8, val + 8, 8, "extract at bit 64");
  bit = 4;
  for (i = 0; i < 8; i++) {
    buf[i] = (CK_BYTE)((val[i] << 4) | (val[i + 1] >> 4));
  }
  sealed_leg(sess, &ext, sealed, CKK_GENERIC_SECRET, 8, buf, 8, "extract at bit 4");
  bit = 0;
  sealed_leg(sess, &ext, sealed, CKK_AES, 16, NULL, 0, "extract an AES key");
  rv = derive(sess, &ext, sealed, CKK_GENERIC_SECRET, 17, 0, &h);
  CHECK(rv == CKR_KEY_SIZE_RANGE && h == 0, "extract past the end (rv=0x%lx)",
        (unsigned long)rv);

  sealed_leg(sess, &xr, sealed, CKK_GENERIC_SECRET, 0, val, 16, "xor");
  sealed_leg(sess, &xr, sealed, CKK_GENERIC_SECRET, 8, val, 8, "xor, cut");
  cut_refused(sess, &xr, sealed, 1, "xor, cut to 1 byte");
  sd.ulLen = 1;
  cut_refused(sess, &xr, sealed, 0, "xor with 1 byte of data");
  sd.ulLen = 8;
  sealed_leg(sess, &xr, sealed, CKK_GENERIC_SECRET, 0, val, 8, "xor with short data");

  sd.ulLen = 16;
  memcpy(buf, val, 16);
  memset(buf + 16, 0, 16);
  sealed_leg(sess, &cat, sealed, CKK_GENERIC_SECRET, 0, buf, 32, "base and data");
  sealed_leg(sess, &cat, sealed, CKK_GENERIC_SECRET, 8, buf, 8, "base and data, cut");
  cut_refused(sess, &cat, sealed, 1, "base and data, cut to 1 byte");
  memset(buf, 0, 16);
  memcpy(buf + 16, val, 16);
  sealed_leg(sess, &pre, sealed, CKK_GENERIC_SECRET, 0, buf, 32, "data and base");
  sealed_leg(sess, &pre, sealed, CKK_GENERIC_SECRET, 24, buf, 24, "data and base, cut");
  memcpy(buf, val, 16);
  memcpy(buf + 16, auxval, 16);
  sealed_leg(sess, &two, sealed, CKK_GENERIC_SECRET, 0, buf, 32, "two keys");
  sealed_leg(sess, &two, sealed, CKK_GENERIC_SECRET, 20, buf, 20, "two keys, cut");
  sealed_leg(sess, &two, open, CKK_GENERIC_SECRET, 20, buf, 20, "two keys, one open");

  /* Other key types. */
  sealed_leg(sess, &pre, sealed, CKK_POLY1305, 0, NULL, 0, "a Poly1305 key");
  sd.ulLen = 8;
  sealed_leg(sess, &pre, sealed, CKK_DES3, 0, NULL, 0, "a DES3 key");
  sd.ulLen = 112;
  sealed_leg(sess, &cat, sealed, CKK_RC2, 128, NULL, 0, "an RC2 key");

  /* CKA_DERIVE still decides. */
  {
    CK_OBJECT_HANDLE no = mksecret_derive(sess, "no-derive", val, 16, CK_TRUE,
                                          CK_FALSE, CK_FALSE);
    rv = derive(sess, &ext, no, CKK_GENERIC_SECRET, 1, 0, &h);
    CHECK(rv == CKR_KEY_FUNCTION_NOT_PERMITTED && h == 0,
          "a base without CKA_DERIVE refuses (rv=0x%lx)", (unsigned long)rv);
    CHECK(f->C_DestroyObject(sess, no) == CKR_OK, "no-derive destroyed");
  }

  /* IKEv1: the base key cut to length. */
  {
    CK_IKE1_EXTENDED_DERIVE_PARAMS p = { CKM_SHA256_HMAC, CK_FALSE, 0, NULL_PTR, 0 };
    CK_MECHANISM m = { CKM_IKE1_EXTENDED_DERIVE, &p, sizeof(p) };
    sealed_leg(sess, &m, sealed, CKK_GENERIC_SECRET, 8, val, 8, "IKEv1 extended, cut");
    sealed_leg(sess, &m, sealed, CKK_GENERIC_SECRET, 16, val, 16, "IKEv1 extended, whole");
  }

  /* IKEv2: one long key, then the keys of the connection out of it. The open
   * base has the same bytes, so its long key tells what to expect. */
  {
    CK_BYTE seed[] = "nonces and SPIs";
    CK_IKE2_PRF_PLUS_DERIVE_PARAMS p = { CKM_SHA256_HMAC, CK_FALSE, 0, seed,
                                         sizeof(seed) - 1 };
    CK_MECHANISM m = { CKM_IKE2_PRF_PLUS_DERIVE, &p, sizeof(p) };
    CK_OBJECT_HANDLE mine = 0, known = 0;
    CK_ATTRIBUTE v = { CKA_VALUE, buf, sizeof(buf) };
    rv = derive(sess, &m, open, CKK_GENERIC_SECRET, 48, 1, &known);
    CHECK(rv == CKR_OK, "IKEv2 keys from the open base (rv=0x%lx)", (unsigned long)rv);
    rv = f->C_GetAttributeValue(sess, known, &v, 1);
    CHECK(rv == CKR_OK && v.ulValueLen == 48, "IKEv2 keys read (rv=0x%lx)",
          (unsigned long)rv);
    CHECK(f->C_DestroyObject(sess, known) == CKR_OK, "known IKEv2 keys destroyed");
    {
      CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
      CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
      CK_ULONG len = 48;
      CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &cls, sizeof(cls) },
        { CKA_KEY_TYPE, &kt, sizeof(kt) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_DERIVE, &bTrue, sizeof(bTrue) },
        { CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
        { CKA_EXTRACTABLE, &bFalse, sizeof(bFalse) },
        { CKA_VALUE_LEN, &len, sizeof(len) }
      };
      rv = f->C_DeriveKey(sess, &m, sealed, t, 7, &mine);
      CHECK(rv == CKR_OK, "IKEv2 keys from the sealed base (rv=0x%lx)", (unsigned long)rv);
    }
    for (bit = 0; bit < 48 * 8; bit += 16 * 8) {
      sealed_leg(sess, &ext, mine, CKK_GENERIC_SECRET, 16, buf + bit / 8, 16,
                 "a key of the connection");
    }
    CHECK(f->C_DestroyObject(sess, mine) == CKR_OK, "IKEv2 keys destroyed");
  }

  CHECK(f->C_DestroyObject(sess, sealed) == CKR_OK, "sealed base destroyed");
  bit = 0;
  sealed = mksecret(sess, "sealed-short", val, 5, CK_TRUE, CK_FALSE);
  sealed_leg(sess, &ext, sealed, CKK_GENERIC_SECRET, 5, val, 5, "all of a short key");
  cut_refused(sess, &ext, sealed, 4, "a part of a short key");
  CHECK(f->C_DestroyObject(sess, sealed) == CKR_OK, "short base destroyed");
  CHECK(f->C_DestroyObject(sess, aux) == CKR_OK, "sealed aux destroyed");
  CHECK(f->C_DestroyObject(sess, open) == CKR_OK, "open base destroyed");
  CHECK(f->C_Logout(sess) == CKR_OK, "Logout ok");
  CHECK(f->C_CloseSession(sess) == CKR_OK, "CloseSession ok");
  CHECK(f->C_Finalize(NULL_PTR) == CKR_OK, "C_Finalize ok");
  dlclose(dl);

  if (g_failures == 0) {
    printf("PASS: consumer_sealed_derive (keys made from a sensitive key)\n");
    return 0;
  }
  printf("FAILURES: %d\n", g_failures);
  return 1;
}
