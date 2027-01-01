/* tests/c/consumer_rts_race.c - concurrent first-call RTS-start race.
 *
 * haskoki_rts_ensure starts the RTS. A caller that loses the
 * compare-and-swap must wait until the winner's hs_init_ghc has
 * returned before it enters Haskell; entering early kills the process
 * with "newBoundTask: RTS is not initialised".
 *
 * Each child process loads the built module fresh (the RTS starts
 * once per process) and releases 8 threads from a pthread barrier
 * onto their first call. Every other thread calls haskoki_rts_ensure
 * itself first, which takes no lock, so that it meets the C_Initialize
 * that the other threads make. Exactly one C_Initialize must answer
 * CKR_OK and the rest CKR_CRYPTOKI_ALREADY_INITIALIZED, and
 * C_Finalize must succeed. Then each child forks once more: the
 * post-init fork child must refuse (haskoki_rts_ensure answers -1,
 * C_Initialize answers CKR_GENERAL_ERROR) instead of entering
 * inherited Haskell state; the child's exit status is that leg's
 * verdict. The parent runs 20 such fresh processes and requires every
 * one to succeed.
 *
 * Usage: consumer_rts_race <module.so>               (parent: runs 20 children)
 *        consumer_rts_race <module.so> child <i>      (one child; run by the parent)
 */
#define _GNU_SOURCE

#include "pkcs11.h"

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

typedef int (*fn_ensure)(void);

#define NTHREADS 8
#define NPROCS 20

static int g_failures = 0;

#define CHECK(cond, ...)                                                   \
  do {                                                                     \
    if (!(cond)) {                                                         \
      printf("FAIL [%s:%d]: ", __FILE__, __LINE__);                        \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
      g_failures++;                                                        \
    } else {                                                               \
      printf("ok: ");                                                      \
      printf(__VA_ARGS__);                                                 \
      printf("\n");                                                        \
    }                                                                      \
  } while (0)

/* Hermetic config (consumer_rts_caps.c precedent): real-crypto
 * engine, trace off (no stray files), memory storage. The parent
 * writes it once; children inherit HASKOKI_CONFIG across exec. The
 * parent unlinks it after the last child is reaped. */
static char g_cfg_path[256];

static void write_config(void) {
  static const char body[] = "schema_version = 1\n"
                             "[storage]\n"
                             "kind = \"memory\"\n"
                             "[trace]\n"
                             "enabled = false\n";
  const char *tmpd = getenv("TMPDIR");
  char tmpl[256];
  int fd;
  size_t want;
  if (tmpd == NULL || tmpd[0] == '\0') {
    tmpd = "/tmp";
  }
  snprintf(tmpl, sizeof(tmpl), "%s/haskoki-rts-race-XXXXXX", tmpd);
  fd = mkstemp(tmpl);
  if (fd < 0) {
    perror("mkstemp");
    exit(2);
  }
  want = sizeof(body) - 1;
  if (write(fd, body, want) != (ssize_t)want) {
    perror("write");
    exit(2);
  }
  close(fd);
  snprintf(g_cfg_path, sizeof(g_cfg_path), "%s", tmpl);
  if (setenv("HASKOKI_CONFIG", g_cfg_path, 1) != 0) {
    perror("setenv");
    exit(2);
  }
}

static CK_FUNCTION_LIST_PTR g_fl;
static fn_ensure g_ensure;
static pthread_barrier_t g_bar;
static CK_RV g_results[NTHREADS];
static int g_ensured[NTHREADS];

static void *worker(void *arg) {
  long i = (long)arg;
  int brc = pthread_barrier_wait(&g_bar);
  (void)brc;
  g_ensured[i] = (i % 2 == 0) ? g_ensure() : 0;
  g_results[i] = g_fl->C_Initialize(NULL_PTR);
  return NULL;
}

/* One child: load the module, then make the first provider call from
 * 8 barrier-released threads at once. Nothing here may enter the
 * provider before the barrier (dlopen/dlsym stay outside Haskell).
 * A 60s self-alarm bounds a wedged child; the post-init fork child
 * below carries its own 10s alarm. */
static int run_child(const char *mod, const char *tag) {
  void *handle;
  pthread_t threads[NTHREADS];
  long i;
  int winners = 0;
  int others = 0;
  CK_C_GetFunctionList get_list;
  pid_t fork_pid;
  int fork_st;
  int fork_w;

  alarm(60);
  handle = dlopen(mod, RTLD_NOW | RTLD_LOCAL);
  CHECK(handle != NULL, "child %s: dlopen ok", tag);
  if (handle == NULL) {
    printf("dlopen failed: %s\n", dlerror());
    return 1;
  }
  get_list = (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
  g_ensure = (fn_ensure)dlsym(handle, "haskoki_rts_ensure");
  CHECK(get_list != NULL && g_ensure != NULL, "child %s: symbols resolve", tag);
  if (get_list == NULL || g_ensure == NULL) {
    printf("dlsym failed: %s\n", dlerror());
    return 1;
  }
  if (get_list(&g_fl) != CKR_OK || g_fl == NULL_PTR) {
    printf("child %s: FAIL: function list unavailable\n", tag);
    return 1;
  }
  if (pthread_barrier_init(&g_bar, NULL, NTHREADS) != 0) {
    printf("child %s: FAIL: barrier init failed\n", tag);
    return 1;
  }
  for (i = 0; i < NTHREADS; i++) {
    if (pthread_create(&threads[i], NULL, worker, (void *)i) != 0) {
      printf("child %s: FAIL: thread %ld did not start\n", tag, i);
      return 1;
    }
  }
  for (i = 0; i < NTHREADS; i++) {
    pthread_join(threads[i], NULL);
  }
  pthread_barrier_destroy(&g_bar);
  for (i = 0; i < NTHREADS; i++) {
    if (g_results[i] == CKR_OK) {
      winners++;
    } else if (g_results[i] != CKR_CRYPTOKI_ALREADY_INITIALIZED ||
               g_ensured[i] != 0) {
      printf("child %s: thread %ld: rv=0x%lx ensure=%d\n", tag, i,
             (unsigned long)g_results[i], g_ensured[i]);
      others++;
    }
  }
  CHECK(winners == 1 && others == 0,
        "child %s: one C_Initialize wins, the rest find it initialized", tag);
  if (winners != 1 || others != 0) {
    return 1;
  }
  CHECK(g_fl->C_Finalize(NULL_PTR) == CKR_OK, "child %s: C_Finalize ok", tag);
  /* Post-init fork leg: a child forked after the start completed
   * must refuse instead of entering inherited Haskell state. The
   * forked child is silent; its exit status is the verdict. */
  fflush(stdout);
  fork_pid = fork();
  if (fork_pid < 0) {
    printf("child %s: FAIL: post-init fork failed\n", tag);
    return 1;
  }
  if (fork_pid == 0) {
    int e;
    CK_RV r;
    alarm(10);
    e = g_ensure();
    r = g_fl->C_Initialize(NULL_PTR);
    _exit(e == -1 && r == CKR_GENERAL_ERROR ? 0 : 1);
  }
  fork_w = waitpid(fork_pid, &fork_st, 0);
  while (fork_w < 0 && errno == EINTR) {
    fork_w = waitpid(fork_pid, &fork_st, 0);
  }
  if (fork_w < 0) {
    printf("child %s: FAIL: post-init waitpid failed\n", tag);
    return 1;
  }
  if (WIFEXITED(fork_st) && WEXITSTATUS(fork_st) == 0) {
    printf("ok: child %s: post-init fork refuses the native surface\n", tag);
  } else if (WIFSIGNALED(fork_st)) {
    printf("child %s: FAIL: post-init fork child took signal %d\n", tag,
           WTERMSIG(fork_st));
    return 1;
  } else {
    printf("child %s: FAIL: post-init fork child entered Haskell state\n",
           tag);
    return 1;
  }
  printf("child %s: PASS\n", tag);
  return g_failures == 0 ? 0 : 1;
}

static int run_parent(const char *self, const char *mod) {
  int i;
  int failed = 0;

  write_config();
  for (i = 0; i < NPROCS; i++) {
    char tag[32];
    pid_t pid;
    int st;
    int w;
    snprintf(tag, sizeof(tag), "%d", i);
    pid = fork();
    if (pid < 0) {
      perror("fork");
      unlink(g_cfg_path);
      return 1;
    }
    if (pid == 0) {
      char *const args[] = { (char *)self, (char *)mod, (char *)"child",
                             (char *)tag, NULL };
      execv(self, args);
      perror("execv");
      _exit(2);
    }
    w = waitpid(pid, &st, 0);
    while (w < 0 && errno == EINTR) {
      w = waitpid(pid, &st, 0);
    }
    if (w < 0) {
      printf("proc %s: FAIL (waitpid failed)\n", tag);
      failed = 1;
      continue;
    }
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
      printf("proc %s: PASS\n", tag);
    } else if (WIFEXITED(st)) {
      printf("proc %s: FAIL (exit %d)\n", tag, WEXITSTATUS(st));
      failed = 1;
    } else if (WIFSIGNALED(st)) {
      printf("proc %s: FAIL (signal %d)\n", tag, WTERMSIG(st));
      failed = 1;
    } else {
      printf("proc %s: FAIL (unknown wait status)\n", tag);
      failed = 1;
    }
  }
  unlink(g_cfg_path);
  if (failed) {
    printf("FAIL: concurrent first-call race (%d procs)\n", NPROCS);
    return 1;
  }
  printf("PASS: concurrent first-call race (%d procs x %d threads)\n", NPROCS,
         NTHREADS);
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 4 && strcmp(argv[2], "child") == 0) {
    return run_child(argv[1], argv[3]);
  }
  if (argc != 2) {
    fprintf(stderr, "usage: %s <libhaskoki.so>\n", argv[0]);
    return 2;
  }
  return run_parent(argv[0], argv[1]);
}
