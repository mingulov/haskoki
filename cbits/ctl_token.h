/* The native half of `haskoki-ctl token new` (Haskoki.Ctl.Token): read PEM
 * files, make the seed keys, and put them on a token through a PKCS#11
 * module's public entry points. */
#ifndef HSK_CTL_TOKEN_H
#define HSK_CTL_TOKEN_H

#include <stddef.h>

typedef struct hsk_tk hsk_tk;

hsk_tk *hsk_tk_new(void);
void hsk_tk_free(hsk_tk *tk);

/* Every function returns 0, or -1 with a message in err. */

/* RSA 2048, EC P-256 and Ed25519 pairs, certificates for the first two. */
int hsk_tk_seed_keys(hsk_tk *tk, char *err, size_t errlen);

/* The private keys and certificates of one PEM file. */
int hsk_tk_add_pem(hsk_tk *tk, const char *path, const char *label,
                   char *err, size_t errlen);

/* Give every certificate its key's label and CKA_ID; refuse clashes. */
int hsk_tk_link(hsk_tk *tk, char *err, size_t errlen);

/* Open the module's store and put the objects (and an AES key when seed_aes)
 * on the token in the first slot. report gets one
 * "slot|kind|type|label|id-hex" line per object (slot 0 here). */
int hsk_tk_create(hsk_tk *tk, const char *module,
                  const char *user_pin, int seed_aes, char *report,
                  size_t reportlen, char *err, size_t errlen);

/* The imports in tk go to the first slot; each slot in seed_slots (positions
 * into the slot list, n_seed_slots of them) gets its own fresh seed set and
 * AES key. report lines carry their slot position. */
int hsk_tk_create_selected(hsk_tk *tk, const char *module,
                           const char *user_pin, const int *seed_slots,
                           int n_seed_slots, char *report, size_t reportlen,
                           char *err, size_t errlen);

/* Whether the module starts: C_Initialize and C_Finalize, nothing else. */
int hsk_tk_start(const char *module, char *err, size_t errlen);

#endif
