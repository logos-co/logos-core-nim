/* The C test host (C1 plan §2.8; DECISIONS G1110-G1113, G1116, G1125): a
 * Module Host program written against lcn/member.h only, as a
 * Basecamp-style host program is. `cmember_host.nim` links it to the kit from
 * the tree under test, with the suite's memory manager and sanitizer.
 * `testing/modulehostbuild` returns it for LCN_TEST_HOST_FORM=c.
 *
 * Every member runs with LCN_MEMBER_RETURN (Fable's review §6, question 3), so
 * the C form covers the return at release, the plain host the exit.
 *
 * Switches, after the Runtime's own arguments (lcn_host_start reads those):
 *   --record=<file>        appends what the kit and the hooks gave, a line
 *                          each: "start sandbox=<lcn_member_fds_t.sandbox>",
 *                          "before_load <module> <suite> <digest hex> <path>",
 *                          "on_main <1 on the main thread, else 0>",
 *                          "status <member> <lcn_member_run's status>"
 *   --refuse-load=<why>    before_load refuses with <why>
 *   --main-loop            members run on threads of their own; run_on_main
 *                          runs each entry on the main thread
 *   --skip-sandbox         never calls lcn_member_sandbox, even under --sandbox
 *   --two-members=<carrier>,<listener>
 *                          a second member: its carrier connected to the
 *                          local socket <carrier>, its listener bound at
 *                          <listener> (empty: none)
 *   --second-first         makes the second member before the sandbox entry
 *
 * The sandbox entry's extras (G1117-G1119; test support only: a real host
 * program never takes its read-only paths from its arguments, HOST-PROGRAM.md
 * §9). Each opens what it names before lcn_member_sandbox:
 *   --sandbox-read=<path>  a read-only path (repeatable, at most 8)
 *   --sandbox-keep=<sock>  connects to the local socket <sock> and keeps it;
 *                          after the sandbox the report goes there, a line
 *                          each: "closed <1: the --sandbox-open descriptor is
 *                          closed>", "read <path> <1: readable>",
 *                          "dlopen <1: loaded> <its lcn_probe_value()>",
 *                          "exec <1: spawned>",
 *                          "new_member <1: made> <the refusal>", "end"
 *   --sandbox-keep-file=<f>, --sandbox-keep-listen=<sock>, --sandbox-keep-dgram,
 *   --sandbox-keep-fd=<n>  keeps a regular file, a listening socket, one end
 *                          of a datagram pair, or descriptor <n> as it is
 *   --sandbox-open=<f>     opens <f> and does not keep it
 *   --sandbox-thread       starts a thread first
 *   --sandbox-probe=<path> reads <path> after the sandbox (repeatable, at most 8)
 *   --sandbox-dlopen=<lib> loads <lib> after the sandbox
 *   --sandbox-exec=<prog>  spawns <prog> after the sandbox, with no arguments,
 *                          no environment and the report closed in it, and
 *                          waits for it
 *   --sandbox-new-member   asks for another member after the sandbox
 *
 * It ends with _exit(status): as the plain host, no exit handlers run (and a
 * sanitizer's leak check stays as the plain host's). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <spawn.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "lcn/member.h"

#ifdef LCN_TEST_STATIC_KIT
/* The kit is linked into this program, which has no Nim main (--noMain). */
extern void NimMain(void);
#endif

static const char *record_path;
static const char *refuse_reason;
static pthread_mutex_t record_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t main_thread;

static void record(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void record(const char *fmt, ...) {
  if (!record_path) return;
  pthread_mutex_lock(&record_lock);
  FILE *f = fopen(record_path, "a");
  if (f) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
  }
  pthread_mutex_unlock(&record_lock);
}

static int before_load(void *host_data, const char *module, const char *suite,
                       const uint8_t *digest, size_t digest_len, const char *path,
                       char *reason, size_t reason_cap) {
  (void)host_data;
  char hex[2 * 64 + 1] = "";
  for (size_t i = 0; i < digest_len && i < 64; i++)
    snprintf(hex + 2 * i, 3, "%02x", digest[i]);
  record("before_load %s %s %s %s", module, suite, digest_len ? hex : "-", path);
  if (!refuse_reason) return 0;
  snprintf(reason, reason_cap, "%s", refuse_reason);
  return 1;
}

/* --main-loop: one request at a time, as a toolkit's event loop runs them. */
typedef struct {
  void (*fn)(void *);
  void *arg;
  int done;
} main_call_t;

static pthread_mutex_t loop_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t loop_cond = PTHREAD_COND_INITIALIZER;
static main_call_t *pending;
static int members_left;

static void run_on_main(void *host_data, void (*fn)(void *), void *arg) {
  (void)host_data;
  main_call_t c = {fn, arg, 0};
  pthread_mutex_lock(&loop_lock);
  while (pending) pthread_cond_wait(&loop_cond, &loop_lock);
  pending = &c;
  pthread_cond_broadcast(&loop_cond);
  while (!c.done) pthread_cond_wait(&loop_cond, &loop_lock);
  pthread_mutex_unlock(&loop_lock);
}

static void main_loop(void) {
  pthread_mutex_lock(&loop_lock);
  for (;;) {
    while (!pending && members_left > 0) pthread_cond_wait(&loop_cond, &loop_lock);
    if (!pending) break;
    main_call_t *c = pending;
    pthread_mutex_unlock(&loop_lock);
    record("on_main %d", pthread_equal(pthread_self(), main_thread) ? 1 : 0);
    c->fn(c->arg);
    pthread_mutex_lock(&loop_lock);
    c->done = 1;
    pending = NULL;
    pthread_cond_broadcast(&loop_cond);
  }
  pthread_mutex_unlock(&loop_lock);
}

typedef struct {
  lcn_member_t *m;
  int index;
  int status;
} member_run_t;

static void *member_thread(void *p) {
  member_run_t *r = p;
  r->status = lcn_member_run(r->m);
  record("status %d %d", r->index, r->status);
  pthread_mutex_lock(&loop_lock);
  members_left--;
  pthread_cond_broadcast(&loop_cond);
  pthread_mutex_unlock(&loop_lock);
  return NULL;
}

static int connect_to(const char *path) {
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof a.sun_path) return -1;
  strcpy(a.sun_path, path);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int listen_at(const char *path) {
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof a.sun_path) return -1;
  strcpy(a.sun_path, path);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 16) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static void *idle_thread(void *p) {
  (void)p;
  for (;;) pause();
  return NULL;
}

static void fail(const char *what, const char *err) {
  fprintf(stderr, "cmember_host: %s: %s\n", what, err);
  _exit(71);
}

/* --two-members: the second member, on its own carrier and listener. */
static int add_second(member_run_t *runs, int n, const char *second,
                      const lcn_member_hooks_t *hooks) {
  char buf[512], err[512];
  snprintf(buf, sizeof buf, "%s", second);
  char *comma = strchr(buf, ',');
  if (!comma) fail("--two-members", "no comma");
  *comma = '\0';
  lcn_member_fds_t f2;
  memset(&f2, 0, sizeof f2);
  f2.size = sizeof f2;
  f2.carrier = connect_to(buf);
  if (f2.carrier < 0) fail("--two-members", strerror(errno));
  f2.listener = comma[1] ? listen_at(comma + 1) : -1;
  if (comma[1] && f2.listener < 0) fail("--two-members listener", strerror(errno));
  f2.lock = -1;
  f2.system = -1;
  runs[n].m = lcn_member_new(&f2, hooks, err, sizeof err);
  if (!runs[n].m) fail("lcn_member_new (second)", err);
  runs[n].index = n;
  return n + 1;
}

int main(int argc, char **argv) {
#ifdef LCN_TEST_STATIC_KIT
  NimMain();
#endif
  main_thread = pthread_self();
  lcn_member_fds_t fds;
  memset(&fds, 0, sizeof fds);
  fds.size = sizeof fds;
  lcn_host_start(argc, argv, &fds);

  int main_loop_wanted = 0;
  int skip_sandbox = 0;
  int second_first = 0;
  const char *second = NULL;
  const char *sb_read[8], *sb_probe[8];
  size_t n_read = 0, n_probe = 0;
  const char *sb_keep = NULL, *sb_keep_file = NULL, *sb_keep_listen = NULL;
  const char *sb_open = NULL, *sb_dlopen = NULL, *sb_exec = NULL;
  int sb_keep_dgram = 0, sb_keep_fd = -1, sb_thread = 0, sb_new_member = 0;
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (strncmp(a, "--record=", 9) == 0) record_path = a + 9;
    else if (strncmp(a, "--refuse-load=", 14) == 0) refuse_reason = a + 14;
    else if (strcmp(a, "--main-loop") == 0) main_loop_wanted = 1;
    else if (strcmp(a, "--skip-sandbox") == 0) skip_sandbox = 1;
    else if (strncmp(a, "--two-members=", 14) == 0) second = a + 14;
    else if (strcmp(a, "--second-first") == 0) second_first = 1;
    else if (strncmp(a, "--sandbox-read=", 15) == 0 && n_read < 8) sb_read[n_read++] = a + 15;
    else if (strncmp(a, "--sandbox-probe=", 16) == 0 && n_probe < 8) sb_probe[n_probe++] = a + 16;
    else if (strncmp(a, "--sandbox-keep=", 15) == 0) sb_keep = a + 15;
    else if (strncmp(a, "--sandbox-keep-file=", 20) == 0) sb_keep_file = a + 20;
    else if (strncmp(a, "--sandbox-keep-listen=", 22) == 0) sb_keep_listen = a + 22;
    else if (strcmp(a, "--sandbox-keep-dgram") == 0) sb_keep_dgram = 1;
    else if (strncmp(a, "--sandbox-keep-fd=", 18) == 0) sb_keep_fd = atoi(a + 18);
    else if (strncmp(a, "--sandbox-open=", 15) == 0) sb_open = a + 15;
    else if (strncmp(a, "--sandbox-dlopen=", 17) == 0) sb_dlopen = a + 17;
    else if (strncmp(a, "--sandbox-exec=", 15) == 0) sb_exec = a + 15;
    else if (strcmp(a, "--sandbox-thread") == 0) sb_thread = 1;
    else if (strcmp(a, "--sandbox-new-member") == 0) sb_new_member = 1;
  }

  record("start sandbox=%d", fds.sandbox);

  lcn_member_hooks_t hooks;
  memset(&hooks, 0, sizeof hooks);
  hooks.size = sizeof hooks;
  hooks.flags = LCN_MEMBER_RETURN;
  hooks.before_load = before_load;
  if (main_loop_wanted) hooks.run_on_main = run_on_main;

  char err[512];
  member_run_t runs[2];
  int n = 0;
  runs[n].m = lcn_member_new(&fds, &hooks, err, sizeof err);
  if (!runs[n].m) fail("lcn_member_new", err);
  runs[n].index = n;
  n++;
  if (second && second_first) n = add_second(runs, n, second, &hooks);

  int keep[5];
  size_t n_keep = 0;
  int report = -1;
  if (sb_keep) {
    report = connect_to(sb_keep);
    if (report < 0) fail("--sandbox-keep", strerror(errno));
    keep[n_keep++] = report;
  }
  if (sb_keep_file) {
    int f = open(sb_keep_file, O_RDONLY | O_CLOEXEC);
    if (f < 0) fail("--sandbox-keep-file", strerror(errno));
    keep[n_keep++] = f;
  }
  if (sb_keep_listen) {
    int l = listen_at(sb_keep_listen);
    if (l < 0) fail("--sandbox-keep-listen", strerror(errno));
    keep[n_keep++] = l;
  }
  if (sb_keep_dgram) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) fail("--sandbox-keep-dgram", strerror(errno));
    keep[n_keep++] = sv[0];
  }
  if (sb_keep_fd >= 0) keep[n_keep++] = sb_keep_fd;
  int opened = -1;
  if (sb_open) {
    opened = open(sb_open, O_RDONLY | O_CLOEXEC);
    if (opened < 0) fail("--sandbox-open", strerror(errno));
  }
  if (sb_thread) {
    pthread_t t;
    if (pthread_create(&t, NULL, idle_thread, NULL) != 0) fail("--sandbox-thread", "pthread_create");
  }
  lcn_sandbox_extra_t extra;
  memset(&extra, 0, sizeof extra);
  extra.size = sizeof extra;
  extra.read_only = sb_read;
  extra.read_only_len = n_read;
  extra.keep_fds = keep;
  extra.keep_fds_len = n_keep;
  int sandboxed = 0;
  if (fds.sandbox && !skip_sandbox) {
    if (lcn_member_sandbox(runs[0].m, (n_read || n_keep) ? &extra : NULL, err, sizeof err) != 0)
      fprintf(stderr, "cmember_host: lcn_member_sandbox: %s\n", err); /* run ends it */
    else
      sandboxed = 1;
  }
  if (sandboxed && report >= 0) {
    /* First, before anything here opens a descriptor that could take its number. */
    errno = 0;
    int closed = opened >= 0 && fcntl(opened, F_GETFD) == -1 && errno == EBADF;
    dprintf(report, "closed %d\n", closed);
    for (size_t i = 0; i < n_probe; i++) {
      int f = open(sb_probe[i], O_RDONLY | O_CLOEXEC);
      char c;
      int ok = f >= 0 && read(f, &c, 1) >= 0;
      if (f >= 0) close(f);
      dprintf(report, "read %s %d\n", sb_probe[i], ok);
    }
    if (sb_dlopen) {
      void *h = dlopen(sb_dlopen, RTLD_NOW | RTLD_LOCAL);
      int (*value)(void) = h ? (int (*)(void))dlsym(h, "lcn_probe_value") : NULL;
      dprintf(report, "dlopen %d %d\n", h != NULL, value ? value() : -1);
    }
    if (sb_exec) {
      /* [G1117; Fable's M2 code review, finding 3] Linux never executes a
         read-only path; macOS does under process_spawn, confined. */
      (void)fcntl(report, F_SETFD, FD_CLOEXEC);
      char *const av[] = {(char *)sb_exec, NULL};
      char *const ev[] = {NULL};
      pid_t pid = -1;
      int rc = posix_spawn(&pid, sb_exec, NULL, NULL, av, ev);
      if (rc == 0) {
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
        }
      }
      dprintf(report, "exec %d\n", rc == 0);
    }
    if (sb_new_member) {
      char why[512] = "";
      lcn_member_fds_t f2;
      memset(&f2, 0, sizeof f2);
      f2.size = sizeof f2;
      f2.carrier = report; /* never reached: the library refuses first */
      f2.listener = f2.lock = f2.system = -1;
      lcn_member_t *x = lcn_member_new(&f2, &hooks, why, sizeof why);
      dprintf(report, "new_member %d %s\n", x != NULL, why);
    }
    dprintf(report, "end\n");
  }

  if (second && !second_first) {
    n = add_second(runs, n, second, &hooks);
  }
  int status = 0;
  if (!main_loop_wanted && n == 1) {
    status = lcn_member_run(runs[0].m);
    record("status 0 %d", status);
  } else {
    pthread_t t[2];
    members_left = n;
    for (int i = 0; i < n; i++)
      if (pthread_create(&t[i], NULL, member_thread, &runs[i]) != 0)
        fail("pthread_create", strerror(errno));
    main_loop();
    for (int i = 0; i < n; i++) {
      pthread_join(t[i], NULL);
      if (runs[i].status != 0) status = runs[i].status;
    }
  }
  for (int i = 0; i < n; i++) lcn_member_free(runs[i].m);
  _exit(status);
}
