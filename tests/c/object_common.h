/* tests/c/object_common.h -- object helpers of the derive, copy and sealing drivers.
 * Include after "pkcs11.h", where the driver has its CHECK, its function
 * list f and bTrue/bFalse. */
#ifndef HASKOKI_OBJECT_COMMON_H
#define HASKOKI_OBJECT_COMMON_H

static inline CK_OBJECT_HANDLE mksecret_derive(CK_SESSION_HANDLE s, const char *label,
                                               CK_BYTE *val, CK_ULONG vlen,
                                               CK_BBOOL sens, CK_BBOOL extr,
                                               CK_BBOOL derive) {
  CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
  CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
  CK_ATTRIBUTE t[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_LABEL, (CK_VOID_PTR)label, (CK_ULONG)strlen(label) },
    { CKA_TOKEN, &bFalse, sizeof(bFalse) },
    { CKA_PRIVATE, &bTrue, sizeof(bTrue) },
    { CKA_DERIVE, &derive, sizeof(derive) },
    { CKA_SENSITIVE, &sens, sizeof(sens) },
    { CKA_EXTRACTABLE, &extr, sizeof(extr) },
    { CKA_VALUE, val, vlen }
  };
  CK_OBJECT_HANDLE h = 0;
  CK_RV rv = f->C_CreateObject(s, t, 9, &h);
  CHECK(rv == CKR_OK && h != 0, "import %s (rv=0x%lx)",
        label, (unsigned long)rv);
  return h;
}

/* A generic secret that derives. */
static inline CK_OBJECT_HANDLE mksecret(CK_SESSION_HANDLE s, const char *label,
                                        CK_BYTE *val, CK_ULONG vlen,
                                        CK_BBOOL sens, CK_BBOOL extr) {
  return mksecret_derive(s, label, val, vlen, sens, extr, CK_TRUE);
}

static inline CK_ULONG count_match(CK_SESSION_HANDLE s, CK_ATTRIBUTE *match,
                            CK_ULONG nmatch) {
  CK_OBJECT_HANDLE found[64];
  CK_ULONG n = 0, total = 0;
  CK_RV rv = f->C_FindObjectsInit(s, match, nmatch);
  CHECK(rv == CKR_OK, "find init (rv=0x%lx)", (unsigned long)rv);
  if (rv != CKR_OK) {
    return 9999;
  }
  do {
    rv = f->C_FindObjects(s, found, 64, &n);
    CHECK(rv == CKR_OK, "find (rv=0x%lx)", (unsigned long)rv);
    if (rv != CKR_OK) {
      break;
    }
    total += n;
  } while (n == 64);
  rv = f->C_FindObjectsFinal(s);
  CHECK(rv == CKR_OK, "find final (rv=0x%lx)", (unsigned long)rv);
  return total;
}

static inline CK_ULONG count_label(CK_SESSION_HANDLE s, const char *label) {
  CK_ATTRIBUTE match[] = {
    { CKA_LABEL, (CK_VOID_PTR)label, (CK_ULONG)strlen(label) }
  };
  return count_match(s, match, 1);
}

/* A throwaway session data object: its handle samples the
 * object-handle counter (handles are allocated sequentially; the
 * control below pins that token and session objects share it). */
static inline CK_OBJECT_HANDLE mkprobe(CK_SESSION_HANDLE s) {
  CK_OBJECT_CLASS cls = CKO_DATA;
  CK_BYTE v = 0x42;
  CK_ATTRIBUTE t[] = {
    { CKA_CLASS, &cls, sizeof(cls) },
    { CKA_TOKEN, &bFalse, sizeof(bFalse) },
    { CKA_VALUE, &v, sizeof(v) }
  };
  CK_OBJECT_HANDLE h = 0;
  CK_RV rv = f->C_CreateObject(s, t, 3, &h);
  CHECK(rv == CKR_OK && h != 0, "probe object (rv=0x%lx)",
        (unsigned long)rv);
  return h;
}

static inline CK_ULONG read_ulong(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h,
                           CK_ATTRIBUTE_TYPE at, const char *what) {
  CK_ULONG v = 0xa5a5a5a5UL;
  CK_ATTRIBUTE q[] = { { at, &v, sizeof(v) } };
  CK_RV rv = f->C_GetAttributeValue(s, h, q, 1);
  CHECK(rv == CKR_OK && q[0].ulValueLen == sizeof(v),
        "%s reads attribute 0x%lx (rv=0x%lx)", what, (unsigned long)at,
        (unsigned long)rv);
  return v;
}

/* Expect the exact readable bytes. */
static inline void expect_bytes(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h,
                         CK_BYTE *want, CK_ULONG wantLen, const char *what) {
  CK_BYTE got[96];
  CK_ATTRIBUTE g[] = { { CKA_VALUE, got, sizeof(got) } };
  memset(got, 0, sizeof(got));
  g[0].ulValueLen = sizeof(got);
  CK_RV rv = f->C_GetAttributeValue(s, h, g, 1);
  CHECK(rv == CKR_OK && g[0].ulValueLen == wantLen &&
        memcmp(got, want, wantLen) == 0,
        "%s reads exact bytes (rv=0x%lx)", what, (unsigned long)rv);
}

/* A real expanded private key and its seed: the import refuses a seed
 * that does not belong to the value. The generated pair is destroyed. */
static inline void generate_halves(CK_SESSION_HANDLE s, CK_MECHANISM_TYPE gen,
                            CK_ULONG set, CK_BYTE *val, CK_ULONG valLen,
                            CK_BYTE *seed, CK_ULONG seedLen) {
  CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
  CK_MECHANISM m = { gen, NULL_PTR, 0 };
  CK_ATTRIBUTE pubT[] = {
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_PARAMETER_SET, &set, sizeof(set) }
  };
  CK_ATTRIBUTE privT[] = {
    { CKA_TOKEN, &no, sizeof(no) },
    { CKA_SENSITIVE, &no, sizeof(no) },
    { CKA_EXTRACTABLE, &yes, sizeof(yes) }
  };
  CK_ATTRIBUTE rd[] = {
    { CKA_VALUE, val, valLen },
    { CKA_SEED, seed, seedLen }
  };
  CK_OBJECT_HANDLE pub = 0, priv = 0;
  CK_RV rv = f->C_GenerateKeyPair(s, &m, pubT, 2, privT, 3, &pub, &priv);
  if (rv == CKR_OK) {
    rv = f->C_GetAttributeValue(s, priv, rd, 2);
    f->C_DestroyObject(s, pub);
    f->C_DestroyObject(s, priv);
  }
  CHECK(rv == CKR_OK, "fixture key generates (rv=0x%lx)", (unsigned long)rv);
}

/* True when every byte is still the 0xA5 canary. */
static inline int filled_canary(const CK_BYTE *p, CK_ULONG n) {
  CK_ULONG j;
  for (j = 0; j < n; j++) {
    if (p[j] != 0xA5) {
      return 0;
    }
  }
  return 1;
}

/* A token-less signing pair; set 0 leaves the default parameter set. */
static inline CK_RV mint_pqc_pair(CK_SESSION_HANDLE s, CK_MECHANISM_TYPE mech,
                                  CK_KEY_TYPE kt, CK_ULONG set,
                                  CK_OBJECT_HANDLE *pub,
                                  CK_OBJECT_HANDLE *priv) {
  CK_OBJECT_CLASS pcls = CKO_PUBLIC_KEY, scls = CKO_PRIVATE_KEY;
  CK_MECHANISM gen = { mech, NULL_PTR, 0 };
  CK_ATTRIBUTE pubT[5] = {
    { CKA_CLASS, &pcls, sizeof(pcls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_TOKEN, &bFalse, sizeof(bFalse) },
    { CKA_VERIFY, &bTrue, sizeof(bTrue) },
    { CKA_PARAMETER_SET, &set, sizeof(set) }
  };
  CK_ATTRIBUTE privT[] = {
    { CKA_CLASS, &scls, sizeof(scls) },
    { CKA_KEY_TYPE, &kt, sizeof(kt) },
    { CKA_TOKEN, &bFalse, sizeof(bFalse) },
    { CKA_SIGN, &bTrue, sizeof(bTrue) }
  };
  return f->C_GenerateKeyPair(s, &gen, pubT, set != 0 ? 5 : 4, privT, 4, pub,
                              priv);
}

#endif /* HASKOKI_OBJECT_COMMON_H */
