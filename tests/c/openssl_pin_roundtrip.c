/* tests/c/openssl_pin_roundtrip.c - the PIN in openssl.cnf is the PIN.
 *
 * `haskoki-ctl token new` writes openssl.cnf for pkcs11-provider, which
 * reads pkcs11-module-token-pin through NCONF. NCONF strips unquoted
 * leading and trailing spaces and drops an unquoted backquote, so the
 * writer quotes or escapes (#115). This helper loads the file the way
 * the provider does, through the system libcrypto, and compares the
 * parsed bytes with the expected PIN.
 *
 * Usage: openssl_pin_roundtrip <openssl.cnf> <expected-pin>
 * Exit 0 with PIN-OK when the bytes agree, 1 otherwise.
 */
#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef struct conf_st CONF;
typedef CONF *(*nconf_new_fn)(void *);
typedef int (*nconf_load_fn)(CONF *, const char *, long *);
typedef const char *(*nconf_get_fn)(CONF *, const char *, const char *);
typedef void (*nconf_free_fn)(CONF *);

static void hex_of(const char *s) {
  for (size_t i = 0; i < strlen(s); i++)
    printf("%02x", (unsigned char)s[i]);
}

int main(int argc, char **argv) {
  static const char *const libs[] = {
      "libcrypto.so.3",
      "/usr/lib64/libcrypto.so.3",
      "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
  };
  void *handle = NULL;
  const char *used = NULL;
  nconf_new_fn n_new;
  nconf_load_fn n_load;
  nconf_get_fn n_get;
  nconf_free_fn n_free;
  CONF *conf;
  long eline = 0;
  const char *got;

  if (argc != 3) {
    fprintf(stderr, "usage: %s <openssl.cnf> <expected-pin>\n", argv[0]);
    return 2;
  }
  for (size_t i = 0; i < sizeof libs / sizeof libs[0]; i++) {
    handle = dlopen(libs[i], RTLD_NOW | RTLD_LOCAL);
    if (handle) {
      used = libs[i];
      break;
    }
  }
  if (!handle) {
    printf("PIN-LOAD-FAIL no system libcrypto: %s\n", dlerror());
    return 1;
  }
  n_new = (nconf_new_fn)dlsym(handle, "NCONF_new");
  n_load = (nconf_load_fn)dlsym(handle, "NCONF_load");
  n_get = (nconf_get_fn)dlsym(handle, "NCONF_get_string");
  n_free = (nconf_free_fn)dlsym(handle, "NCONF_free");
  if (!n_new || !n_load || !n_get || !n_free) {
    printf("PIN-LOAD-FAIL no NCONF in %s\n", used);
    return 1;
  }
  conf = n_new(NULL);
  if (!conf) {
    printf("PIN-LOAD-FAIL NCONF_new\n");
    return 1;
  }
  if (!n_load(conf, argv[1], &eline)) {
    printf("PIN-LOAD-FAIL %s line %ld\n", argv[1], eline);
    n_free(conf);
    return 1;
  }
  got = n_get(conf, "pkcs11_sect", "pkcs11-module-token-pin");
  if (!got) {
    printf("PIN-LOAD-FAIL no pkcs11-module-token-pin in %s\n", argv[1]);
    n_free(conf);
    return 1;
  }
  if (strcmp(got, argv[2]) != 0) {
    printf("PIN-MISMATCH want ");
    hex_of(argv[2]);
    printf(" got ");
    hex_of(got);
    printf(" via %s\n", used);
    n_free(conf);
    return 1;
  }
  printf("PIN-OK via %s\n", used);
  n_free(conf);
  return 0;
}
