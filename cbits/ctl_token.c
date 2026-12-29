/* See ctl_token.h. The module is loaded as any client loads it, so the
 * objects are the ones a client would have created. */
#define _POSIX_C_SOURCE 200809L

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#include "pkcs11.h"

#include "ctl_token.h"

#include <dlfcn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/pemerr.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

/* PKCS#11 3.x values the 2.40 header does not carry. */
#define TK_CKK_EC_EDWARDS 0x40UL
#define TK_CKK_EC_MONTGOMERY 0x41UL

#define TK_MAX_ITEMS 64
#define TK_MAX_ID 255

typedef struct {
  EVP_PKEY *key; /* a key pair, or */
  X509 *cert;    /* a certificate */
  char *label;
  unsigned char id[TK_MAX_ID];
  size_t idlen;
  int seed; /* 1-based CKA_ID of a seed key; 0 for an import */
} tk_item;

struct hsk_tk {
  tk_item items[TK_MAX_ITEMS];
  int n;
};

static int say(char *err, size_t errlen, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(err, errlen, fmt, ap);
  va_end(ap);
  return -1;
}

hsk_tk *hsk_tk_new(void) { return calloc(1, sizeof(hsk_tk)); }

void hsk_tk_free(hsk_tk *tk) {
  if (tk == NULL)
    return;
  for (int i = 0; i < tk->n; i++) {
    EVP_PKEY_free(tk->items[i].key);
    X509_free(tk->items[i].cert);
    free(tk->items[i].label);
  }
  free(tk);
}

/* Takes ownership of key or cert, also on failure. */
static tk_item *add_item(hsk_tk *tk, EVP_PKEY *key, X509 *cert,
                         const char *label, int seed, char *err,
                         size_t errlen) {
  tk_item *it = NULL;
  char *copy = strdup(label);
  if (tk->n >= TK_MAX_ITEMS || copy == NULL) {
    say(err, errlen, "too many objects");
    goto refuse;
  }
  for (int i = 0; i < tk->n; i++) {
    const tk_item *o = &tk->items[i];
    if (strcmp(o->label, label) != 0)
      continue;
    if ((key != NULL && o->key != NULL) || (cert != NULL && o->cert != NULL)) {
      say(err, errlen, "two %s would get the label \"%s\"",
          key != NULL ? "private keys" : "certificates", label);
      goto refuse;
    }
  }
  it = &tk->items[tk->n++];
  it->key = key;
  it->cert = cert;
  it->label = copy;
  it->seed = seed;
  if (seed != 0) {
    it->id[0] = (unsigned char)seed;
    it->idlen = 1;
  } else {
    it->idlen = strlen(label) < TK_MAX_ID ? strlen(label) : TK_MAX_ID;
    memcpy(it->id, label, it->idlen);
  }
  return it;
refuse:
  free(copy);
  EVP_PKEY_free(key);
  X509_free(cert);
  return NULL;
}

static int supported_key(const EVP_PKEY *k) {
  switch (EVP_PKEY_get_base_id(k)) {
  case EVP_PKEY_RSA:
  case EVP_PKEY_EC:
  case EVP_PKEY_ED25519:
  case EVP_PKEY_ED448:
  case EVP_PKEY_X25519:
  case EVP_PKEY_X448:
    return 1;
  default:
    return 0;
  }
}

/* A certificate for the key, signed by it, valid for a year. */
static X509 *self_signed(EVP_PKEY *key, const char *cn) {
  X509 *x = X509_new();
  unsigned char serial[8];
  BIGNUM *bn = NULL;
  int ok = 0;
  if (x == NULL || RAND_bytes(serial, sizeof serial) != 1)
    goto out;
  serial[0] &= 0x7f;
  bn = BN_bin2bn(serial, sizeof serial, NULL);
  if (bn == NULL || BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x)) == NULL)
    goto out;
  if (X509_set_version(x, X509_VERSION_3) != 1 ||
      X509_gmtime_adj(X509_getm_notBefore(x), -3600) == NULL ||
      X509_time_adj_ex(X509_getm_notAfter(x), 3652, 0, NULL) == NULL ||
      X509_set_pubkey(x, key) != 1)
    goto out;
  X509_NAME *name = X509_NAME_new();
  if (name == NULL ||
      X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
                                 (const unsigned char *)cn, -1, -1, 0) != 1 ||
      X509_set_subject_name(x, name) != 1 || X509_set_issuer_name(x, name) != 1) {
    X509_NAME_free(name);
    goto out;
  }
  X509_NAME_free(name);
  ok = X509_sign(x, key, EVP_sha256()) > 0;
out:
  BN_free(bn);
  if (!ok) {
    X509_free(x);
    return NULL;
  }
  return x;
}

int hsk_tk_seed_keys(hsk_tk *tk, char *err, size_t errlen) {
  static const char *labels[] = {"seed-rsa", "seed-ec", "seed-ed25519"};
  for (int i = 0; i < 3; i++) {
    EVP_PKEY *k = i == 0   ? EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048)
                  : i == 1 ? EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256")
                           : EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    if (k == NULL)
      return say(err, errlen, "cannot make the %s key", labels[i]);
    if (add_item(tk, k, NULL, labels[i], i + 1, err, errlen) == NULL)
      return -1;
    if (i < 2) {
      X509 *x = self_signed(k, labels[i]);
      if (x == NULL)
        return say(err, errlen, "cannot make the %s certificate", labels[i]);
      if (add_item(tk, NULL, x, labels[i], i + 1, err, errlen) == NULL)
        return -1;
    }
  }
  return 0;
}

/* One PEM block. Returns 1 when it added an object, 0 when the block carries
 * none, -1 on refusal. */
static int add_block(hsk_tk *tk, const char *path, const char *label,
                     const char *name, const char *header,
                     const unsigned char *der, long len, char *err,
                     size_t errlen) {
  const unsigned char *p = der;
  if (strcmp(name, "ENCRYPTED PRIVATE KEY") == 0 ||
      strstr(header, "ENCRYPTED") != NULL)
    return say(err, errlen, "%s: the key is encrypted; decrypt it first", path);
  if (strcmp(name, "CERTIFICATE") == 0 ||
      strcmp(name, "X509 CERTIFICATE") == 0 ||
      strcmp(name, "TRUSTED CERTIFICATE") == 0) {
    X509 *x = strcmp(name, "TRUSTED CERTIFICATE") == 0
                  ? d2i_X509_AUX(NULL, &p, len)
                  : d2i_X509(NULL, &p, len);
    if (x == NULL)
      return say(err, errlen, "%s: unreadable certificate", path);
    return add_item(tk, NULL, x, label, 0, err, errlen) == NULL ? -1 : 1;
  }
  if (strcmp(name, "PRIVATE KEY") == 0 || strcmp(name, "RSA PRIVATE KEY") == 0 ||
      strcmp(name, "EC PRIVATE KEY") == 0) {
    EVP_PKEY *k = d2i_AutoPrivateKey(NULL, &p, len);
    if (k == NULL)
      return say(err, errlen, "%s: unreadable private key", path);
    if (!supported_key(k)) {
      EVP_PKEY_free(k);
      return say(err, errlen,
                 "%s: unsupported key type (RSA, EC, Ed25519/448 and "
                 "X25519/448 can be imported)",
                 path);
    }
    return add_item(tk, k, NULL, label, 0, err, errlen) == NULL ? -1 : 1;
  }
  if (strcmp(name, "EC PARAMETERS") == 0)
    return 0;
  return say(err, errlen, "%s: cannot import a PEM block of type %s", path,
             name);
}

/* Whether the BIO remainder holds a line starting with five dashes: an
   unfinished PEM delimiter the scanner skipped over (#105 follow-up).
   Base64 has no dash, so a dashed line is always delimiter-shaped.
   Reads from the current position; O(1) memory. */
static int tail_has_dashes(BIO *in) {
  char buf[4096];
  int at_start = 1, run = 0;
  for (;;) {
    int n = BIO_read(in, buf, (int)sizeof(buf));
    int i;
    if (n <= 0)
      return 0;
    for (i = 0; i < n; i++) {
      if (buf[i] == '\n') {
        at_start = 1;
        run = 0;
      } else if (at_start && buf[i] == '-') {
        if (++run >= 5)
          return 1;
      } else if (at_start) {
        at_start = 0;
        run = 0;
      }
    }
  }
}

int hsk_tk_add_pem(hsk_tk *tk, const char *path, const char *label, char *err,
                   size_t errlen) {
  BIO *in = BIO_new_file(path, "rb");
  if (in == NULL)
    return say(err, errlen, "%s: cannot read the file", path);
  int added = 0, rc = 0;
  for (;;) {
    char *name = NULL, *header = NULL;
    unsigned char *der = NULL;
    long len = 0;
    long pos = BIO_tell(in);
    if (PEM_read_bio(in, &name, &header, &der, &len) != 1) {
      /* A truncated block fails differently from a clean end: only
         "no start line" means there is simply nothing more (#105).
         But the scanner also skips an unfinished opening delimiter
         with "no start line", so a dashed tail line refuses too.
         Unseekable inputs keep the old verdict. */
      int clean =
          ERR_GET_REASON(ERR_peek_error()) == PEM_R_NO_START_LINE;
      ERR_clear_error();
      if (clean && pos >= 0 && BIO_seek(in, pos) != -1 &&
          tail_has_dashes(in))
        clean = 0;
      if (!clean) {
        say(err, errlen, "%s: incomplete or malformed PEM block", path);
        rc = -1;
      }
      break;
    }
    rc = add_block(tk, path, label, name, header, der, len, err, errlen);
    OPENSSL_free(name);
    OPENSSL_free(header);
    OPENSSL_free(der);
    if (rc < 0)
      break;
    added += rc;
  }
  BIO_free(in);
  if (rc < 0)
    return -1;
  if (added == 0)
    return say(err, errlen, "%s: no PEM private key or certificate in it", path);
  return 0;
}

int hsk_tk_link(hsk_tk *tk, char *err, size_t errlen) {
  for (int i = 0; i < tk->n; i++) {
    tk_item *c = &tk->items[i];
    if (c->cert == NULL)
      continue;
    const EVP_PKEY *pub = X509_get0_pubkey(c->cert);
    for (int j = 0; j < tk->n; j++) {
      const tk_item *k = &tk->items[j];
      if (k->key == NULL)
        continue;
      if (pub != NULL && EVP_PKEY_eq(pub, k->key) == 1) {
        char *label = strdup(k->label);
        if (label == NULL)
          return say(err, errlen, "out of memory");
        free(c->label);
        c->label = label;
        memcpy(c->id, k->id, k->idlen);
        c->idlen = k->idlen;
        break;
      }
    }
  }
  for (int i = 0; i < tk->n; i++) {
    const tk_item *c = &tk->items[i];
    if (c->cert == NULL)
      continue;
    for (int j = 0; j < tk->n; j++) {
      const tk_item *o = &tk->items[j];
      if (j == i || o->idlen != c->idlen ||
          memcmp(o->id, c->id, c->idlen) != 0)
        continue;
      if (o->key != NULL && EVP_PKEY_eq(X509_get0_pubkey(c->cert), o->key) != 1)
        return say(err, errlen,
                   "the certificate \"%s\" does not belong to the key of that "
                   "name",
                   c->label);
      if (o->cert != NULL)
        return say(err, errlen, "two certificates would get the label \"%s\"",
                   c->label);
    }
  }
  return 0;
}

/* ---- templates ---------------------------------------------------------- */

#define TK_MAX_ATTRS 24

/* A template and the storage its values point into. */
typedef struct {
  CK_ATTRIBUTE a[TK_MAX_ATTRS];
  unsigned char *owned[TK_MAX_ATTRS];
  CK_ULONG ulongs[TK_MAX_ATTRS];
  CK_ULONG n;
  int bad;
} tmpl;

static CK_BBOOL tk_true = CK_TRUE;
static CK_BBOOL tk_false = CK_FALSE;

static void put_ref(tmpl *t, CK_ATTRIBUTE_TYPE type, void *p, size_t len) {
  if (t->n >= TK_MAX_ATTRS) {
    t->bad = 1;
    return;
  }
  t->a[t->n].type = type;
  t->a[t->n].pValue = p;
  t->a[t->n].ulValueLen = (CK_ULONG)len;
  t->n++;
}

static void put_copy(tmpl *t, CK_ATTRIBUTE_TYPE type, const void *p,
                     size_t len) {
  unsigned char *copy = OPENSSL_memdup(p, len);
  if (copy == NULL || t->n >= TK_MAX_ATTRS) {
    OPENSSL_free(copy);
    t->bad = 1;
    return;
  }
  t->owned[t->n] = copy;
  put_ref(t, type, copy, len);
}

static void put_bool(tmpl *t, CK_ATTRIBUTE_TYPE type, int v) {
  put_ref(t, type, v ? &tk_true : &tk_false, sizeof(CK_BBOOL));
}

static void put_ulong(tmpl *t, CK_ATTRIBUTE_TYPE type, CK_ULONG v) {
  if (t->n >= TK_MAX_ATTRS) {
    t->bad = 1;
    return;
  }
  t->ulongs[t->n] = v;
  put_ref(t, type, &t->ulongs[t->n], sizeof(CK_ULONG));
}

static void tmpl_free(tmpl *t) {
  for (CK_ULONG i = 0; i < t->n; i++)
    if (t->owned[i] != NULL)
      OPENSSL_clear_free(t->owned[i], t->a[i].ulValueLen);
}

static void put_bn(tmpl *t, CK_ATTRIBUTE_TYPE type, const EVP_PKEY *k,
                   const char *param, int width) {
  BIGNUM *bn = NULL;
  unsigned char buf[2048];
  int len = 0;
  if (EVP_PKEY_get_bn_param(k, param, &bn) == 1) {
    len = width > 0 ? width : BN_num_bytes(bn);
    if (len > (int)sizeof buf || BN_bn2binpad(bn, buf, len) != len)
      len = 0;
  }
  if (len > 0)
    put_copy(t, type, buf, (size_t)len);
  else
    t->bad = 1;
  OPENSSL_cleanse(buf, sizeof buf);
  BN_clear_free(bn);
}

static void put_curve_oid(tmpl *t, int nid) {
  unsigned char *der = NULL;
  const ASN1_OBJECT *obj = nid == NID_undef ? NULL : OBJ_nid2obj(nid);
  int len = obj == NULL ? -1 : i2d_ASN1_OBJECT(obj, &der);
  if (len > 0)
    put_copy(t, CKA_EC_PARAMS, der, (size_t)len);
  else
    t->bad = 1;
  OPENSSL_free(der);
}

/* CKA_EC_POINT of a Weierstrass curve: a DER OCTET STRING. */
static void put_ec_point(tmpl *t, EVP_PKEY *k) {
  unsigned char raw[200], *der = NULL;
  size_t len = 0;
  ASN1_OCTET_STRING *os = ASN1_OCTET_STRING_new();
  int derlen = -1;
  if (os != NULL &&
      EVP_PKEY_set_utf8_string_param(
          k, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "uncompressed") == 1 &&
      EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, raw,
                                      sizeof raw, &len) == 1 &&
      ASN1_OCTET_STRING_set(os, raw, (int)len) == 1)
    derlen = i2d_ASN1_OCTET_STRING(os, &der);
  if (derlen > 0)
    put_copy(t, CKA_EC_POINT, der, (size_t)derlen);
  else
    t->bad = 1;
  OPENSSL_free(der);
  ASN1_OCTET_STRING_free(os);
}

/* The private and the public template of one key pair. Returns the type
 * name for the report. */
static const char *key_templates(EVP_PKEY *k, tmpl *prv, tmpl *pub) {
  int id = EVP_PKEY_get_base_id(k);
  if (id == EVP_PKEY_RSA) {
    static const struct {
      CK_ATTRIBUTE_TYPE type;
      const char *param;
    } parts[] = {
        {CKA_MODULUS, OSSL_PKEY_PARAM_RSA_N},
        {CKA_PUBLIC_EXPONENT, OSSL_PKEY_PARAM_RSA_E},
        {CKA_PRIVATE_EXPONENT, OSSL_PKEY_PARAM_RSA_D},
        {CKA_PRIME_1, OSSL_PKEY_PARAM_RSA_FACTOR1},
        {CKA_PRIME_2, OSSL_PKEY_PARAM_RSA_FACTOR2},
        {CKA_EXPONENT_1, OSSL_PKEY_PARAM_RSA_EXPONENT1},
        {CKA_EXPONENT_2, OSSL_PKEY_PARAM_RSA_EXPONENT2},
        {CKA_COEFFICIENT, OSSL_PKEY_PARAM_RSA_COEFFICIENT1},
    };
    put_ulong(prv, CKA_KEY_TYPE, CKK_RSA);
    put_ulong(pub, CKA_KEY_TYPE, CKK_RSA);
    for (size_t i = 0; i < sizeof parts / sizeof parts[0]; i++)
      put_bn(prv, parts[i].type, k, parts[i].param, 0);
    put_bn(pub, CKA_MODULUS, k, OSSL_PKEY_PARAM_RSA_N, 0);
    put_bn(pub, CKA_PUBLIC_EXPONENT, k, OSSL_PKEY_PARAM_RSA_E, 0);
    put_bool(prv, CKA_SIGN, 1);
    put_bool(prv, CKA_DECRYPT, 1);
    put_bool(prv, CKA_UNWRAP, 1);
    put_bool(pub, CKA_VERIFY, 1);
    put_bool(pub, CKA_ENCRYPT, 1);
    put_bool(pub, CKA_WRAP, 1);
    return "RSA";
  }
  if (id == EVP_PKEY_EC) {
    char group[80];
    int nid = NID_undef;
    if (EVP_PKEY_get_group_name(k, group, sizeof group, NULL) == 1)
      nid = OBJ_txt2nid(group);
    EC_GROUP *g = nid == NID_undef ? NULL : EC_GROUP_new_by_curve_name(nid);
    int width = g == NULL ? 0 : (EC_GROUP_order_bits(g) + 7) / 8;
    EC_GROUP_free(g);
    put_ulong(prv, CKA_KEY_TYPE, CKK_EC);
    put_ulong(pub, CKA_KEY_TYPE, CKK_EC);
    put_curve_oid(prv, nid);
    put_curve_oid(pub, nid);
    if (width > 0)
      put_bn(prv, CKA_VALUE, k, OSSL_PKEY_PARAM_PRIV_KEY, width);
    else
      prv->bad = 1;
    put_ec_point(pub, k);
    put_bool(prv, CKA_SIGN, 1);
    put_bool(prv, CKA_DERIVE, 1);
    put_bool(pub, CKA_VERIFY, 1);
    return "EC";
  }
  {
    int sign = id == EVP_PKEY_ED25519 || id == EVP_PKEY_ED448;
    CK_ULONG kt = sign ? TK_CKK_EC_EDWARDS : TK_CKK_EC_MONTGOMERY;
    unsigned char raw[64];
    size_t len = sizeof raw;
    put_ulong(prv, CKA_KEY_TYPE, kt);
    put_ulong(pub, CKA_KEY_TYPE, kt);
    put_curve_oid(prv, id);
    put_curve_oid(pub, id);
    if (EVP_PKEY_get_raw_private_key(k, raw, &len) == 1)
      put_copy(prv, CKA_VALUE, raw, len);
    else
      prv->bad = 1;
    OPENSSL_cleanse(raw, sizeof raw);
    len = sizeof raw;
    if (EVP_PKEY_get_raw_public_key(k, raw, &len) == 1)
      put_copy(pub, CKA_EC_POINT, raw, len);
    else
      pub->bad = 1;
    if (sign) {
      put_bool(prv, CKA_SIGN, 1);
      put_bool(pub, CKA_VERIFY, 1);
    } else {
      put_bool(prv, CKA_DERIVE, 1);
    }
    return id == EVP_PKEY_ED25519   ? "Ed25519"
           : id == EVP_PKEY_ED448   ? "Ed448"
           : id == EVP_PKEY_X25519 ? "X25519"
                                    : "X448";
  }
}

static void put_common(tmpl *t, CK_OBJECT_CLASS cls, const tk_item *it) {
  put_ulong(t, CKA_CLASS, cls);
  put_bool(t, CKA_TOKEN, 1);
  put_bool(t, CKA_PRIVATE, cls == CKO_PRIVATE_KEY || cls == CKO_SECRET_KEY);
  put_copy(t, CKA_LABEL, it->label, strlen(it->label));
  put_copy(t, CKA_ID, it->id, it->idlen);
}

static void put_der(tmpl *t, CK_ATTRIBUTE_TYPE type, unsigned char *der,
                    int len) {
  if (len > 0)
    put_copy(t, type, der, (size_t)len);
  else
    t->bad = 1;
  OPENSSL_free(der);
}

static void cert_template(X509 *x, tmpl *t) {
  unsigned char *der = NULL;
  int len;
  put_ulong(t, CKA_CERTIFICATE_TYPE, CKC_X_509);
  len = i2d_X509(x, &der);
  put_der(t, CKA_VALUE, der, len);
  der = NULL;
  len = i2d_X509_NAME(X509_get_subject_name(x), &der);
  put_der(t, CKA_SUBJECT, der, len);
  der = NULL;
  len = i2d_X509_NAME(X509_get_issuer_name(x), &der);
  put_der(t, CKA_ISSUER, der, len);
  der = NULL;
  len = i2d_ASN1_INTEGER(X509_get0_serialNumber(x), &der);
  put_der(t, CKA_SERIAL_NUMBER, der, len);
}

/* ---- the module --------------------------------------------------------- */

typedef struct {
  char *report;
  size_t len, used;
} tk_report;

static void report_line(tk_report *r, int slot, const char *kind,
                        const char *type, const tk_item *it) {
  char hex[2 * TK_MAX_ID + 1];
  for (size_t i = 0; i < it->idlen; i++)
    snprintf(hex + 2 * i, 3, "%02x", it->id[i]);
  hex[2 * it->idlen] = 0;
  if (r->used < r->len) {
    int n = snprintf(r->report + r->used, r->len - r->used, "%d|%s|%s|%s|%s\n",
                     slot, kind, type, it->label, hex);
    if (n > 0)
      r->used += (size_t)n;
  }
}

#define CALL(what, expr)                                                      \
  do {                                                                        \
    CK_RV rv_ = (expr);                                                       \
    if (rv_ != CKR_OK) {                                                      \
      say(err, errlen, "%s: the module answered CKR 0x%08lx", (what),         \
          (unsigned long)rv_);                                                \
      goto fail;                                                              \
    }                                                                         \
  } while (0)

static int create_object(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s, tmpl *t,
                         const char *label, char *err, size_t errlen) {
  CK_OBJECT_HANDLE h;
  CK_RV rv;
  if (t->bad)
    return say(err, errlen, "\"%s\": cannot read the key's parts", label);
  rv = f->C_CreateObject(s, t->a, t->n, &h);
  if (rv != CKR_OK)
    return say(err, errlen, "\"%s\": C_CreateObject answered CKR 0x%08lx", label,
               (unsigned long)rv);
  return 0;
}

static int store_item(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s, tk_item *it,
                      tk_report *r, int slot, char *err, size_t errlen) {
  int rc;
  if (it->cert != NULL) {
    tmpl c = {0};
    put_common(&c, CKO_CERTIFICATE, it);
    cert_template(it->cert, &c);
    rc = create_object(f, s, &c, it->label, err, errlen);
    tmpl_free(&c);
    if (rc == 0)
      report_line(r, slot, "certificate", "X.509", it);
    return rc;
  }
  tmpl prv = {0}, pub = {0};
  put_common(&prv, CKO_PRIVATE_KEY, it);
  put_common(&pub, CKO_PUBLIC_KEY, it);
  put_bool(&prv, CKA_SENSITIVE, 1);
  put_bool(&prv, CKA_EXTRACTABLE, 0);
  const char *type = key_templates(it->key, &prv, &pub);
  rc = create_object(f, s, &prv, it->label, err, errlen);
  if (rc == 0) {
    report_line(r, slot, "private key", type, it);
    rc = create_object(f, s, &pub, it->label, err, errlen);
  }
  if (rc == 0)
    report_line(r, slot, "public key", type, it);
  tmpl_free(&prv);
  tmpl_free(&pub);
  return rc;
}

static int make_aes(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s, tk_report *r,
                    int slot, char *err, size_t errlen) {
  CK_MECHANISM mech = {CKM_AES_KEY_GEN, NULL_PTR, 0};
  CK_OBJECT_HANDLE h;
  tk_item it = {0};
  tmpl t = {0};
  it.label = "seed-aes";
  it.id[0] = 4;
  it.idlen = 1;
  put_common(&t, CKO_SECRET_KEY, &it);
  put_ulong(&t, CKA_VALUE_LEN, 32);
  put_bool(&t, CKA_SENSITIVE, 1);
  put_bool(&t, CKA_EXTRACTABLE, 0);
  put_bool(&t, CKA_ENCRYPT, 1);
  put_bool(&t, CKA_DECRYPT, 1);
  put_bool(&t, CKA_WRAP, 1);
  put_bool(&t, CKA_UNWRAP, 1);
  CK_RV rv = t.bad ? CKR_HOST_MEMORY
                   : f->C_GenerateKey(s, &mech, t.a, t.n, &h);
  tmpl_free(&t);
  if (rv != CKR_OK)
    return say(err, errlen, "C_GenerateKey: the module answered CKR 0x%08lx",
               (unsigned long)rv);
  report_line(r, slot, "secret key", "AES", &it);
  return 0;
}

static CK_FUNCTION_LIST_PTR load_module(const char *module, char *err,
                                        size_t errlen) {
  CK_FUNCTION_LIST_PTR f = NULL;
  CK_C_GetFunctionList get;
  void *h = dlopen(module, RTLD_NOW | RTLD_LOCAL);
  if (h == NULL) {
    say(err, errlen, "cannot load the module: %s", dlerror());
    return NULL;
  }
  *(void **)&get = dlsym(h, "C_GetFunctionList");
  if (get == NULL) {
    say(err, errlen, "%s is not a PKCS#11 module", module);
    return NULL;
  }
  CALL("C_GetFunctionList", get(&f));
  return f;
fail:
  return NULL;
}

int hsk_tk_start(const char *module, char *err, size_t errlen) {
  CK_FUNCTION_LIST_PTR f = load_module(module, err, errlen);
  if (f == NULL)
    return -1;
  CALL("C_Initialize", f->C_Initialize(NULL_PTR));
  CALL("C_Finalize", f->C_Finalize(NULL_PTR));
  return 0;
fail:
  return -1;
}

int hsk_tk_create(hsk_tk *tk, const char *module,
                  const char *user_pin, int seed_aes, char *report,
                  size_t reportlen, char *err, size_t errlen) {
  tk_report r = {report, reportlen, 0};
  CK_FUNCTION_LIST_PTR f = load_module(module, err, errlen);
  CK_SLOT_ID slots[32];
  CK_ULONG count = 32;
  CK_SESSION_HANDLE s;
  int initialised = 0;
  if (reportlen > 0)
    report[0] = 0;
  if (f == NULL)
    return -1;
  /* The first C_Initialize makes the store and seats the configured tokens. */
  CALL("C_Initialize", f->C_Initialize(NULL_PTR));
  initialised = 1;
  CALL("C_GetSlotList", f->C_GetSlotList(CK_TRUE, slots, &count));
  if (count == 0) {
    say(err, errlen, "the module shows no token");
    goto fail;
  }
  CALL("C_OpenSession",
       f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                        NULL_PTR, NULL_PTR, &s));
  CALL("C_Login", f->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR)user_pin,
                             (CK_ULONG)strlen(user_pin)));
  for (int j = 0; j < tk->n; j++)
    if (store_item(f, s, &tk->items[j], &r, 0, err, errlen) != 0)
      goto fail;
  if (seed_aes && make_aes(f, s, &r, 0, err, errlen) != 0)
    goto fail;
  initialised = 0;
  CALL("C_Finalize", f->C_Finalize(NULL_PTR));
  return 0;
fail:
  if (initialised)
    f->C_Finalize(NULL_PTR);
  return -1;
}

/* The shapes hsk_tk_seed_keys mints: label and which kinds. Imports land
 * on the first token, so a selected slot 0 must refuse an import that
 * repeats one of these for the same kind, with add_item's rule and words. */
static int seed_import_clash(const hsk_tk *tk, char *err, size_t errlen) {
  static const struct {
    const char *label;
    int key, cert;
  } seeds[] = {{"seed-rsa", 1, 1}, {"seed-ec", 1, 1}, {"seed-ed25519", 1, 0}};
  for (int i = 0; i < tk->n; i++) {
    const tk_item *it = &tk->items[i];
    for (size_t s = 0; s < sizeof(seeds) / sizeof(seeds[0]); s++) {
      if (strcmp(it->label, seeds[s].label) != 0)
        continue;
      if ((it->key != NULL && seeds[s].key) ||
          (it->cert != NULL && seeds[s].cert)) {
        say(err, errlen, "two %s would get the label \"%s\"",
            it->key != NULL && seeds[s].key ? "private keys" : "certificates",
            it->label);
        return 1;
      }
    }
  }
  return 0;
}

int hsk_tk_create_selected(hsk_tk *tk, const char *module,
                           const char *user_pin, const int *seed_slots,
                           int n_seed_slots, char *report, size_t reportlen,
                           char *err, size_t errlen) {
  tk_report r = {report, reportlen, 0};
  CK_FUNCTION_LIST_PTR f = load_module(module, err, errlen);
  CK_SLOT_ID slots[32];
  CK_ULONG count = 32;
  CK_SESSION_HANDLE s;
  int initialised = 0;
  if (reportlen > 0)
    report[0] = 0;
  if (f == NULL)
    return -1;
  if (seed_slots == NULL || n_seed_slots <= 0)
    return say(err, errlen, "no token selected");
  for (int i = 0; i < n_seed_slots; i++)
    if (seed_slots[i] == 0 && seed_import_clash(tk, err, errlen))
      return -1;
  CALL("C_Initialize", f->C_Initialize(NULL_PTR));
  initialised = 1;
  CALL("C_GetSlotList", f->C_GetSlotList(CK_TRUE, slots, &count));
  if (count == 0) {
    say(err, errlen, "the module shows no token");
    goto fail;
  }
  for (int i = 0; i < n_seed_slots; i++) {
    if (seed_slots[i] < 0 || (CK_ULONG)seed_slots[i] >= count) {
      say(err, errlen, "no token in slot %d", seed_slots[i]);
      goto fail;
    }
  }
  /* Imports keep their place on the first token. */
  CALL("C_OpenSession",
       f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                        NULL_PTR, NULL_PTR, &s));
  CALL("C_Login", f->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR)user_pin,
                             (CK_ULONG)strlen(user_pin)));
  for (int j = 0; j < tk->n; j++)
    if (store_item(f, s, &tk->items[j], &r, 0, err, errlen) != 0)
      goto fail;
  CALL("C_CloseSession", f->C_CloseSession(s));
  /* Each selected token mints its own seed set. */
  for (int i = 0; i < n_seed_slots; i++) {
    int at = seed_slots[i];
    hsk_tk *fresh = hsk_tk_new();
    if (fresh == NULL) {
      say(err, errlen, "out of memory");
      goto fail;
    }
    if (hsk_tk_seed_keys(fresh, err, errlen) != 0) {
      hsk_tk_free(fresh);
      goto fail;
    }
    CK_RV orv = f->C_OpenSession(slots[at],
                                 CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR,
                                 NULL_PTR, &s);
    if (orv != CKR_OK) {
      hsk_tk_free(fresh);
      say(err, errlen, "C_OpenSession: the module answered CKR 0x%08lx",
          (unsigned long)orv);
      goto fail;
    }
    CK_RV lrv = f->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR)user_pin,
                           (CK_ULONG)strlen(user_pin));
    if (lrv != CKR_OK) {
      hsk_tk_free(fresh);
      say(err, errlen, "C_Login: the module answered CKR 0x%08lx",
          (unsigned long)lrv);
      goto fail;
    }
    int rc = 0;
    for (int j = 0; j < fresh->n && rc == 0; j++)
      rc = store_item(f, s, &fresh->items[j], &r, at, err, errlen);
    if (rc == 0)
      rc = make_aes(f, s, &r, at, err, errlen);
    hsk_tk_free(fresh);
    f->C_CloseSession(s);
    if (rc != 0)
      goto fail;
  }
  initialised = 0;
  CALL("C_Finalize", f->C_Finalize(NULL_PTR));
  return 0;
fail:
  if (initialised)
    f->C_Finalize(NULL_PTR);
  return -1;
}
