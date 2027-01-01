/* tests/c/copy_common.h -- what a refused C_CopyObject must leave behind.
 * Include after "pkcs11.h", where the driver has its CHECK, its function
 * list f and bTrue/bFalse, with COPY_TAG (the prefix of the RSA parts)
 * defined. */
#ifndef HASKOKI_COPY_COMMON_H
#define HASKOKI_COPY_COMMON_H

/* Handles minted by refused copies (only when the refusal is
 * missing): tracked so cleanup stays complete either way. */
static CK_OBJECT_HANDLE g_leaked[64];
static int g_nleaked = 0;

static inline void track(CK_OBJECT_HANDLE h) {
  if (h != 0 && g_nleaked < 64) {
    g_leaked[g_nleaked++] = h;
  }
}

static inline CK_ULONG count_all(CK_SESSION_HANDLE s, const char *what) {
  CK_OBJECT_HANDLE found[64];
  CK_ULONG total = 0, n = 0;
  CK_RV rv = f->C_FindObjectsInit(s, NULL_PTR, 0);
  CHECK(rv == CKR_OK, "find-all init %s (rv=0x%lx)", what, (unsigned long)rv);
  if (rv != CKR_OK) {
    return 9999;
  }
  do {
    n = 0;
    rv = f->C_FindObjects(s, found, 64, &n);
    CHECK(rv == CKR_OK, "find-all %s (rv=0x%lx)", what, (unsigned long)rv);
    if (rv != CKR_OK) {
      break;
    }
    total += n;
  } while (n == 64);
  rv = f->C_FindObjectsFinal(s);
  CHECK(rv == CKR_OK, "find-all final %s (rv=0x%lx)", what, (unsigned long)rv);
  return total;
}

static inline void check_refused(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE src,
                          CK_ATTRIBUTE *over, CK_ULONG nover,
                          const char *what) {
  CK_ULONG before = count_all(s, what);
  CK_OBJECT_HANDLE h2 = 0;
  CK_ULONG after = 0;
  CK_RV rv = f->C_CopyObject(s, src, over, nover, &h2);
  if (h2 != 0) {
    track(h2);
  }
  CHECK(rv == CKR_ATTRIBUTE_READ_ONLY && h2 == 0,
        "%s refused read-only (rv=0x%lx h=%lu)", what, (unsigned long)rv,
        (unsigned long)h2);
  after = count_all(s, what);
  CHECK(after == before, "%s leaves the count unchanged (%lu -> %lu)", what,
        (unsigned long)before, (unsigned long)after);
}

/* The RSA private parts of the driver: opaque bytes, never used as a key. */
static CK_BYTE mod[] = COPY_TAG "-modulus";
static CK_BYTE pub[] = COPY_TAG "-pubexp";
static CK_BYTE prv[] = COPY_TAG "-privexp";
static CK_BYTE p1[] = COPY_TAG "-p1";
static CK_BYTE p2[] = COPY_TAG "-p2";
static CK_BYTE e1[] = COPY_TAG "-e1";
static CK_BYTE e2[] = COPY_TAG "-e2";
static CK_BYTE cc[] = COPY_TAG "-cc";

static inline CK_RV import_rsa_private(CK_SESSION_HANDLE s, CK_BBOOL sens,
                                       CK_BBOOL extr, CK_OBJECT_HANDLE *h) {
  CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
  CK_KEY_TYPE kt = CKK_RSA;
  CK_ATTRIBUTE t[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_TOKEN, &bFalse, sizeof(bFalse) },
    { CKA_SENSITIVE, &sens, sizeof(sens) },
    { CKA_EXTRACTABLE, &extr, sizeof(extr) },
    { CKA_MODULUS, mod, sizeof(mod) - 1 },
    { CKA_PUBLIC_EXPONENT, pub, sizeof(pub) - 1 },
    { CKA_PRIVATE_EXPONENT, prv, sizeof(prv) - 1 },
    { CKA_PRIME_1, p1, sizeof(p1) - 1 },
    { CKA_PRIME_2, p2, sizeof(p2) - 1 },
    { CKA_EXPONENT_1, e1, sizeof(e1) - 1 },
    { CKA_EXPONENT_2, e2, sizeof(e2) - 1 },
    { CKA_COEFFICIENT, cc, sizeof(cc) - 1 }
  };
  return f->C_CreateObject(s, t, 13, h);
}

#endif /* HASKOKI_COPY_COMMON_H */
