/* tests/c/consumer_openssl_conf.c - the application's OpenSSL
 * configuration stays the application's.
 *
 * OPENSSL_CONF names a provider "marker" (a copy of legacy.so). The
 * module's private OpenSSL must not load it: a configuration that loads
 * a PKCS#11 provider would call C_Initialize from inside C_Initialize.
 * The module's own legacy provider must still load.
 *
 * Compile with -Ispec/vendor. Part of scripts/test-consumers.sh.
 * Usage: consumer_openssl_conf <path-to-libhaskoki.so>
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
#include <unistd.h>

static int copy_file(const char *from, const char *to) {
  char buf[65536];
  size_t n;
  FILE *in = fopen(from, "rb");
  FILE *out = in ? fopen(to, "wb") : NULL;
  int ok = out != NULL;
  while (ok && (n = fread(buf, 1, sizeof buf, in)) > 0)
    ok = fwrite(buf, 1, n, out) == n;
  if (in)
    fclose(in);
  if (out && fclose(out) != 0)
    ok = 0;
  return ok;
}

static int mapped(const char *name) {
  char line[4096];
  int found = 0;
  FILE *maps = fopen("/proc/self/maps", "r");
  if (!maps)
    return -1;
  while (fgets(line, sizeof line, maps))
    if (strstr(line, name))
      found = 1;
  fclose(maps);
  return found;
}

int main(int argc, char **argv) {
  static const char *const legacy[] = {
      "/opt/openssl/lib64/ossl-modules/legacy.so",
      "/opt/openssl/lib/ossl-modules/legacy.so",
      "/usr/lib64/ossl-modules/legacy.so"};
  char dir[] = "/tmp/haskoki-conf-XXXXXX";
  char marker[256], conf[256];
  void *handle;
  CK_C_GetFunctionList get_list;
  CK_FUNCTION_LIST_PTR fns = NULL_PTR;
  CK_RV rv;
  FILE *f;
  int failures = 0;

  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  if (!mkdtemp(dir)) {
    perror("mkdtemp");
    return 2;
  }
  snprintf(marker, sizeof marker, "%s/marker.so", dir);
  snprintf(conf, sizeof conf, "%s/openssl.cnf", dir);
  if (!copy_file(legacy[0], marker) && !copy_file(legacy[1], marker) &&
      !copy_file(legacy[2], marker)) {
    fprintf(stderr, "no legacy.so to copy\n");
    return 2;
  }
  f = fopen(conf, "w");
  if (!f) {
    perror("openssl.cnf");
    return 2;
  }
  fprintf(f,
          "openssl_conf = init\n[init]\nproviders = provs\n"
          "[provs]\nmarker = m\n[m]\nmodule = %s\nactivate = 1\n",
          marker);
  fclose(f);
  setenv("OPENSSL_CONF", conf, 1);

  handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!handle) {
    fprintf(stderr, "dlopen failed: %s\n", dlerror());
    return 2;
  }
  get_list = (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
  if (!get_list || get_list(&fns) != CKR_OK) {
    fprintf(stderr, "no function list\n");
    return 2;
  }
  rv = fns->C_Initialize(NULL_PTR);
  if (rv != CKR_OK) {
    printf("CHECK-FAIL C_Initialize: 0x%lx\n", (unsigned long)rv);
    return 1;
  }
  if (mapped("marker.so") != 0) {
    printf("CHECK-FAIL a provider from OPENSSL_CONF was loaded\n");
    failures++;
  }
  if (mapped("legacy.so") != 1) {
    printf("CHECK-FAIL the module's legacy provider is not loaded\n");
    failures++;
  }
  fns->C_Finalize(NULL_PTR);
  unlink(marker);
  unlink(conf);
  rmdir(dir);
  if (failures == 0)
    printf("consumer_openssl_conf: PASS\n");
  return failures == 0 ? 0 : 1;
}
