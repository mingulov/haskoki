/* A hybrid key exchange through PKCS#11 3.2: X25519 and ML-KEM-768, both
 * shared secrets joined, hashed, and expanded through HKDF-SHA256, one
 * AES-256 key on each side.
 *
 * "Alice" sends two public keys, "Bob" answers with a public key and an
 * ML-KEM ciphertext; here both live in one session. The secrets never leave
 * the token. The two 32-byte secrets are joined (ML-KEM first), hashed to
 * 32 bytes (HKDF takes hash-long input keys only, spec 6.62.3), and
 * expanded with the example's own info word, not a protocol's.
 *
 * Build and run, from the repository (the headers are the OASIS 3.2 ones):
 *   cc -Ispec/vendor -o hybrid-kex examples/hybrid-kex/hybrid-kex.c -ldl
 *   ./hybrid-kex "$HASKOKI_MODULE"
 * The user PIN is taken from HASKOKI_USER_PIN (default 1234).
 */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
#include "pkcs11.h"

static CK_FUNCTION_LIST_3_2 *p11;
static CK_SESSION_HANDLE session;

static void check(CK_RV rv, const char *what) {
  if (rv != CKR_OK) {
    fprintf(stderr, "hybrid-kex: %s: CKR 0x%lx\n", what, (unsigned long)rv);
    exit(1);
  }
}

static CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
static CK_OBJECT_CLASS secret_class = CKO_SECRET_KEY;
static CK_KEY_TYPE generic = CKK_GENERIC_SECRET, aes = CKK_AES;
static CK_ULONG len32 = 32, len64 = 64;

/* A secret that stays in the token and can be derived from. */
#define SECRET_TEMPLATE(len)                                               \
  {{CKA_CLASS, &secret_class, sizeof(secret_class)},                       \
   {CKA_KEY_TYPE, &generic, sizeof(generic)},                              \
   {CKA_VALUE_LEN, &(len), sizeof(len)},                                   \
   {CKA_TOKEN, &no, sizeof(no)},                                           \
   {CKA_SENSITIVE, &yes, sizeof(yes)},                                     \
   {CKA_EXTRACTABLE, &no, sizeof(no)},                                     \
   {CKA_DERIVE, &yes, sizeof(yes)}}

static void x25519_pair(CK_OBJECT_HANDLE *pub, CK_OBJECT_HANDLE *priv) {
  CK_BYTE curve[] = {0x06, 0x03, 0x2b, 0x65, 0x6e}; /* 1.3.101.110 */
  CK_MECHANISM m = {CKM_EC_MONTGOMERY_KEY_PAIR_GEN, NULL, 0};
  CK_ATTRIBUTE pubT[] = {{CKA_EC_PARAMS, curve, sizeof(curve)},
                         {CKA_TOKEN, &no, sizeof(no)}};
  CK_ATTRIBUTE privT[] = {{CKA_TOKEN, &no, sizeof(no)},
                          {CKA_DERIVE, &yes, sizeof(yes)}};
  check(p11->C_GenerateKeyPair(session, &m, pubT, 2, privT, 2, pub, priv),
        "X25519 key pair");
}

/* My private key and the peer's public key give the X25519 secret. */
static CK_OBJECT_HANDLE x25519_secret(CK_OBJECT_HANDLE priv,
                                      CK_OBJECT_HANDLE peer) {
  CK_BYTE point[64];
  CK_ATTRIBUTE get = {CKA_EC_POINT, point, sizeof(point)};
  CK_ECDH1_DERIVE_PARAMS p;
  CK_MECHANISM m = {CKM_ECDH1_DERIVE, &p, sizeof(p)};
  CK_ATTRIBUTE t[] = SECRET_TEMPLATE(len32);
  CK_OBJECT_HANDLE key = 0;
  check(p11->C_GetAttributeValue(session, peer, &get, 1), "peer public key");
  memset(&p, 0, sizeof(p));
  p.kdf = CKD_NULL;
  p.pPublicData = point;
  p.ulPublicDataLen = get.ulValueLen;
  check(p11->C_DeriveKey(session, &m, priv, t, 7, &key), "X25519");
  return key;
}

/* ML-KEM secret, then X25519 secret, joined, hashed to the hash
 * length, and expanded through HKDF to an AES-256 key. */
static CK_OBJECT_HANDLE combine(CK_OBJECT_HANDLE kem, CK_OBJECT_HANDLE ecdh) {
  CK_MECHANISM cat = {CKM_CONCATENATE_BASE_AND_KEY, &ecdh, sizeof(ecdh)};
  CK_MECHANISM sha = {CKM_SHA256_KEY_DERIVATION, NULL, 0};
  CK_ATTRIBUTE bothT[] = SECRET_TEMPLATE(len64);
  CK_ATTRIBUTE digT[] = SECRET_TEMPLATE(len32);
  CK_BYTE info[] = "channel key";
  CK_HKDF_PARAMS p;
  CK_MECHANISM hkdf = {CKM_HKDF_DERIVE, &p, sizeof(p)};
  CK_ATTRIBUTE keyT[] = {{CKA_CLASS, &secret_class, sizeof(secret_class)},
                         {CKA_KEY_TYPE, &aes, sizeof(aes)},
                         {CKA_VALUE_LEN, &len32, sizeof(len32)},
                         {CKA_TOKEN, &no, sizeof(no)},
                         {CKA_SENSITIVE, &yes, sizeof(yes)},
                         {CKA_EXTRACTABLE, &no, sizeof(no)},
                         {CKA_ENCRYPT, &yes, sizeof(yes)},
                         {CKA_DECRYPT, &yes, sizeof(yes)}};
  CK_OBJECT_HANDLE both = 0, dig = 0, key = 0;
  check(p11->C_DeriveKey(session, &cat, kem, bothT, 7, &both),
        "join the secrets");
  check(p11->C_DeriveKey(session, &sha, both, digT, 7, &dig),
        "hash the joined secrets");
  memset(&p, 0, sizeof(p));
  p.bExtract = CK_FALSE;
  p.bExpand = CK_TRUE;
  p.prfHashMechanism = CKM_SHA256;
  p.ulSaltType = CKF_HKDF_SALT_NULL;
  p.pSalt = NULL;
  p.ulSaltLen = 0;
  p.pInfo = info;
  p.ulInfoLen = sizeof(info) - 1;
  check(p11->C_DeriveKey(session, &hkdf, dig, keyT, 8, &key), "HKDF");
  return key;
}

int main(int argc, char **argv) {
  const char *module = argc > 1 ? argv[1] : getenv("HASKOKI_MODULE");
  const char *pin = getenv("HASKOKI_USER_PIN");
  CK_VERSION v32 = {3, 2};
  CK_INTERFACE *iface = NULL;
  CK_C_GetInterface get_interface;
  CK_SLOT_ID slots[16];
  CK_ULONG nslots = 16;
  void *dl;

  if (module == NULL) {
    fprintf(stderr, "usage: hybrid-kex MODULE\n");
    return 2;
  }
  if (pin == NULL) pin = "1234";
  dl = dlopen(module, RTLD_NOW);
  if (dl == NULL) {
    fprintf(stderr, "hybrid-kex: %s\n", dlerror());
    return 2;
  }
  get_interface = (CK_C_GetInterface)dlsym(dl, "C_GetInterface");
  if (get_interface == NULL) {
    fprintf(stderr, "hybrid-kex: the module has no PKCS#11 3.x interface\n");
    return 2;
  }
  check(get_interface((CK_UTF8CHAR *)"PKCS 11", &v32, &iface, 0),
        "the 3.2 interface");
  p11 = iface->pFunctionList;
  check(p11->C_Initialize(NULL), "C_Initialize");
  check(p11->C_GetSlotList(CK_TRUE, slots, &nslots), "slot list");
  if (nslots == 0) {
    fprintf(stderr, "hybrid-kex: no token\n");
    return 1;
  }
  check(p11->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                           NULL, NULL, &session),
        "session");
  check(p11->C_Login(session, CKU_USER, (CK_UTF8CHAR *)pin,
                     (CK_ULONG)strlen(pin)),
        "login");

  /* Alice: two key pairs; she sends the public keys. */
  CK_OBJECT_HANDLE a_x_pub, a_x_priv, a_kem_pub, a_kem_priv;
  CK_ULONG set = CKP_ML_KEM_768;
  CK_MECHANISM gen = {CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0};
  CK_ATTRIBUTE kemPubT[] = {{CKA_PARAMETER_SET, &set, sizeof(set)},
                            {CKA_TOKEN, &no, sizeof(no)},
                            {CKA_ENCAPSULATE, &yes, sizeof(yes)}};
  CK_ATTRIBUTE kemPrivT[] = {{CKA_TOKEN, &no, sizeof(no)},
                             {CKA_DECAPSULATE, &yes, sizeof(yes)}};
  x25519_pair(&a_x_pub, &a_x_priv);
  check(p11->C_GenerateKeyPair(session, &gen, kemPubT, 3, kemPrivT, 2,
                               &a_kem_pub, &a_kem_priv),
        "ML-KEM-768 key pair");

  /* Bob: his X25519 pair and an encapsulation to Alice's ML-KEM key. */
  CK_OBJECT_HANDLE b_x_pub, b_x_priv, b_kem = 0, b_key;
  CK_MECHANISM kem = {CKM_ML_KEM, NULL, 0};
  CK_ATTRIBUTE secretT[] = SECRET_TEMPLATE(len32);
  CK_BYTE ciphertext[1088];
  CK_ULONG ciphertext_len = sizeof(ciphertext);
  x25519_pair(&b_x_pub, &b_x_priv);
  check(p11->C_EncapsulateKey(session, &kem, a_kem_pub, secretT, 7,
                              ciphertext, &ciphertext_len, &b_kem),
        "encapsulate");
  b_key = combine(b_kem, x25519_secret(b_x_priv, a_x_pub));

  /* Alice: the same two secrets from Bob's answer. */
  CK_OBJECT_HANDLE a_kem = 0, a_key;
  check(p11->C_DecapsulateKey(session, &kem, a_kem_priv, secretT, 7,
                              ciphertext, ciphertext_len, &a_kem),
        "decapsulate");
  a_key = combine(a_kem, x25519_secret(a_x_priv, b_x_pub));

  /* Both keys are the same: what Bob encrypts, Alice reads. */
  CK_BYTE iv[12] = {0}, message[] = "hello from Bob";
  CK_BYTE box[sizeof(message) + 16], back[sizeof(message) + 16];
  CK_ULONG box_len = sizeof(box), back_len = sizeof(back);
  CK_GCM_PARAMS gcm = {iv, sizeof(iv), sizeof(iv) * 8, NULL, 0, 128};
  CK_MECHANISM seal = {CKM_AES_GCM, &gcm, sizeof(gcm)};
  check(p11->C_EncryptInit(session, &seal, b_key), "C_EncryptInit");
  check(p11->C_Encrypt(session, message, sizeof(message), box, &box_len),
        "C_Encrypt");
  check(p11->C_DecryptInit(session, &seal, a_key), "C_DecryptInit");
  check(p11->C_Decrypt(session, box, box_len, back, &back_len),
        "C_Decrypt");
  if (back_len != sizeof(message) || memcmp(back, message, back_len) != 0) {
    fprintf(stderr, "hybrid-kex: the two keys differ\n");
    return 1;
  }
  check(p11->C_Finalize(NULL), "C_Finalize");
  printf("hybrid-kex-ok: X25519 + ML-KEM-768 into HKDF-SHA256, "
         "both sides have the same AES-256 key\n");
  return 0;
}
