/* tests/c/matrix_common.h -- what the versioned matrix consumers share
 * (consumer_certificates.c, notifications_routed.c): the assertion lines,
 * the table of one API version, and the parent that runs every
 * version x store x leg in its own child process.
 * Include after "pkcs11.h" and the system headers, with MATRIX_NAME (the
 * prefix of every line) defined. MATRIX_RESULT, if defined, adds the
 * "<it>: ..." verdict lines. */
#ifndef HASKOKI_MATRIX_COMMON_H
#define HASKOKI_MATRIX_COMMON_H

#define SENTINEL 0xa5a5a5a5a5a5a5a5UL
#define N(a) (sizeof(a) / sizeof((a)[0]))
#define REQUIRE(c, s) do { if (!check((c), (s))) return; } while (0)
#define RV(c, w, s) do { if (!expect((c), (w), (s))) return; } while (0)
#define STEP(c) do { c; if (failed) return; } while (0)

static CK_C_GetFunctionList get_list;
static CK_C_GetInterface get_interface;
static CK_C_GetInterfaceList get_interfaces;
static const char *version, *storage, *leg, *directory;
static const char *versions[] = {"2.40", "3.0", "3.1", "3.2"};
static const char *stores[] = {"memory", "sqlite"};
static int failed;
static unsigned assertions;
static void *module;

static int check(int good, const char *name) {
  if (failed) return 0;
  ++assertions;
  printf(MATRIX_NAME ":%s/%s/%s/%s check=%s\n", leg, name, version, storage,
    good ? "pass" : "FAIL");
  if (!good) failed = 1;
  return good;
}
static int expect(CK_RV got, CK_RV want, const char *name) {
  if (failed) return 0;
  printf(MATRIX_NAME ":%s/%s/%s/%s rv=0x%lx expected=0x%lx\n", leg, name,
    version, storage, (unsigned long)got, (unsigned long)want);
  return check(got == want, name);
}
static int filled(const void *memory, size_t n) {
  const CK_BYTE *p = memory;
  for (size_t i = 0; i < n; ++i) if (p[i] != 0xa5) return 0;
  return 1;
}
static void setup_error(const char *what) {
  printf(MATRIX_NAME ":%s/setup-error/%s/%s reason=%s\n", leg, version, storage, what);
#ifdef MATRIX_RESULT
  printf(MATRIX_RESULT ": SETUP-FAIL version=%s storage=%s leg=%s\n", version, storage, leg);
#endif
  /* Process exit, never a semantic-red relabel. Parent reaps this child. */
  _Exit(2);
}

/* Load the module and return its table of versions[index], or NULL after
 * a failed check. */
static void *matrix_table(const char *path, unsigned index) {
  module = dlopen(path, RTLD_NOW | RTLD_LOCAL); if (!module) setup_error("module-load");
  get_list = (CK_C_GetFunctionList)dlsym(module, "C_GetFunctionList");
  get_interface = (CK_C_GetInterface)dlsym(module, "C_GetInterface");
  get_interfaces = (CK_C_GetInterfaceList)dlsym(module, "C_GetInterfaceList");
  if (!get_list || !get_interface || !get_interfaces) setup_error("discovery-symbols");
  if (index == 0) {
    CK_FUNCTION_LIST *table = NULL;
    if (!expect(get_list(&table), CKR_OK, "legacy-discovery") ||
        !check(table != NULL, "legacy-table") ||
        !check(table->version.major == 2 && table->version.minor == 40, "legacy-version"))
      return NULL;
    return table;
  }
  CK_VERSION want = {3, (CK_BYTE)(index - 1)}, actual;
  CK_INTERFACE *interface = NULL;
  if (!expect(get_interface(NULL, &want, &interface, 0), CKR_OK, "requested-discovery") ||
      !check(interface && interface->pFunctionList, "requested-table"))
    return NULL;
  memcpy(&actual, interface->pFunctionList, sizeof(actual));
  if (!check(actual.major == want.major && actual.minor == want.minor, "requested-version"))
    return NULL;
  return interface->pFunctionList;
}

/* One consumer's matrix: its legs, the files a child may leave, and the
 * child itself. */
struct matrix {
  const char **legs;
  unsigned nlegs;
  const char **files;
  unsigned nfiles;
  int (*child)(const char *path, unsigned v, unsigned s, unsigned l);
};

static void remove_owned(const struct matrix *m, const char *dir) {
  char path[PATH_MAX];
  for (unsigned i = 0; i < m->nfiles; ++i) {
    int n = snprintf(path, sizeof(path), "%s/%s", dir, m->files[i]);
    if (n < 0 || (size_t)n >= sizeof(path)) setup_error("cleanup-path");
    if (unlink(path) && errno != ENOENT) setup_error("cleanup-owned-file");
  }
  if (rmdir(dir)) setup_error("cleanup-owned-directory");
}

/* The main function: one child run, or the parent of all of them. */
static int matrix_main(int argc, char **argv, const struct matrix *m) {
  setvbuf(stdout, NULL, _IONBF, 0);
  version = "setup"; storage = "setup"; leg = "fixture";
  if (argc == 10 && !strcmp(argv[2], "--version") && !strcmp(argv[4], "--storage") &&
      !strcmp(argv[6], "--leg") && !strcmp(argv[8], "--directory")) {
    unsigned v, s, l;
    for (v = 0; v < N(versions) && strcmp(versions[v], argv[3]); ++v) {}
    for (s = 0; s < N(stores) && strcmp(stores[s], argv[5]); ++s) {}
    for (l = 0; l < m->nlegs && strcmp(m->legs[l], argv[7]); ++l) {}
    if (v == N(versions) || s == N(stores) || l == m->nlegs) return 2;
    version = versions[v]; storage = stores[s]; leg = m->legs[l]; directory = argv[9];
    return m->child(argv[1], v, s, l);
  }
  if (argc != 2) { puts(MATRIX_NAME ":setup-error usage"); return 2; }
  if (mkdir("/tmp/haskoki-" MATRIX_NAME, 0700) && errno != EEXIST) return 2;
  if (mkdir("/tmp/haskoki-" MATRIX_NAME "/native", 0700) && errno != EEXIST) return 2;
  char base[] = "/tmp/haskoki-" MATRIX_NAME "/native/full-XXXXXX";
  if (!mkdtemp(base)) return 2;
  int result = 0;
  for (unsigned v = 0; v < N(versions); ++v) for (unsigned s = 0; s < N(stores); ++s)
    for (unsigned l = 0; l < m->nlegs; ++l) {
      char dir[PATH_MAX]; int n = snprintf(dir, sizeof(dir), "%s/%u-%u-%u", base, v, s, l);
      if (n < 0 || (size_t)n >= sizeof(dir) || mkdir(dir, 0700)) setup_error("child-directory");
      pid_t pid = fork(); if (pid < 0) setup_error("fork");
      if (!pid) {
        alarm(180);
        execl(argv[0], argv[0], argv[1], "--version", versions[v], "--storage", stores[s],
              "--leg", m->legs[l], "--directory", dir, (char *)NULL); _exit(2);
      }
      int status;
      while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) setup_error("waitpid");
      int rc = WIFEXITED(status) ? WEXITSTATUS(status) : 2;
      if (rc > 2) rc = 2;
      if (rc > result) result = rc;
#ifdef MATRIX_RESULT
      printf(MATRIX_RESULT ": %s version=%s storage=%s leg=%s\n",
        rc == 0 ? "PASS" : rc == 1 ? "ASSERT-FAIL" : "SETUP-FAIL",
        versions[v], stores[s], m->legs[l]);
#endif
      remove_owned(m, dir);
    }
  if (rmdir(base)) setup_error("parent-directory");
  printf(MATRIX_NAME ":matrix legs=%u exit=%d child_leaks=0\n",
    (unsigned)(N(versions) * N(stores)) * m->nlegs, result);
  return result;
}

#endif /* HASKOKI_MATRIX_COMMON_H */
