/* The C test host (C1 plan §2.8; DECISIONS G1110-G1113, G1116, G1125, G1313): a
 * Module Host program written against lcn/member.h only, as a
 * custom host program is. `cmember_host.nim` links it to the kit from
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
 *   --shared               its members say that they share the process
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
#ifdef _WIN32

#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lcn/member.h"

#ifdef LCN_TEST_STATIC_KIT
extern void NimMain(void);
#endif

static const char *record_path;
static const char *refuse_reason;
static const char *refuse_member_inst;
static const char *refuse_load_inst;
static int group_mode = 0;
static CRITICAL_SECTION record_lock;
static CRITICAL_SECTION loop_lock;
static CONDITION_VARIABLE loop_cond;
static DWORD main_thread_id;

typedef struct {
  uint64_t seq;
  char module[65];
  char instance[129];
} group_member_ctx_t;

static void record(const char *fmt, ...) {
  if (!record_path) return;
  EnterCriticalSection(&record_lock);
  FILE *f = fopen(record_path, "a");
  if (f) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
  }
  LeaveCriticalSection(&record_lock);
}

static int before_load(void *host_data, const char *module, const char *suite,
                       const uint8_t *digest, size_t digest_len, const char *path,
                       char *reason, size_t reason_cap) {
  char hex[2 * 64 + 1] = "";
  for (size_t i = 0; i < digest_len && i < 64; i++)
    snprintf(hex + 2 * i, 3, "%02x", digest[i]);
  record("before_load %s %s %s %s", module, suite, digest_len ? hex : "-", path);
  if (group_mode && host_data != NULL) {
    group_member_ctx_t *ctx = (group_member_ctx_t *)host_data;
    void *cur = lcn_current_member_host_data();
    record("group_before_load %s %s match=%d on_main=%d",
           ctx->module, ctx->instance, cur == host_data ? 1 : 0,
           GetCurrentThreadId() == main_thread_id ? 1 : 0);
    if (refuse_load_inst && strcmp(refuse_load_inst, ctx->instance) == 0) {
      snprintf(reason, reason_cap, "refused instance %s in before_load", ctx->instance);
      return 1;
    }
  }
  if (!refuse_reason) return 0;
  snprintf(reason, reason_cap, "%s", refuse_reason);
  return 1;
}

typedef struct {
  void (*fn)(void *);
  void *arg;
  int done;
} main_call_t;

static main_call_t *pending;
static int members_left;

static void run_on_main(void *host_data, void (*fn)(void *), void *arg) {
  if (group_mode && host_data != NULL) {
    group_member_ctx_t *ctx = (group_member_ctx_t *)host_data;
    void *cur = lcn_current_member_host_data();
    record("group_run_on_main %s %s caller_match=%d",
           ctx->module, ctx->instance, cur == host_data ? 1 : 0);
  }
  main_call_t c = {fn, arg, 0};
  EnterCriticalSection(&loop_lock);
  while (pending) SleepConditionVariableCS(&loop_cond, &loop_lock, INFINITE);
  pending = &c;
  WakeAllConditionVariable(&loop_cond);
  while (!c.done) SleepConditionVariableCS(&loop_cond, &loop_lock, INFINITE);
  LeaveCriticalSection(&loop_lock);
}

static int group_on_member_add(void *group_data, uint64_t member_seq,
                               const char *module, const char *instance,
                               lcn_member_hooks_t *out_hooks,
                               char *reason, size_t reason_cap) {
  (void)group_data;
  if (refuse_member_inst && instance && strcmp(refuse_member_inst, instance) == 0) {
    record("group_add_refused %llu %s %s", (unsigned long long)member_seq,
           module ? module : "-", instance);
    snprintf(reason, reason_cap, "refused member %s in on_member_add", instance);
    return 1;
  }
  group_member_ctx_t *ctx = (group_member_ctx_t *)calloc(1, sizeof(group_member_ctx_t));
  if (!ctx) {
    snprintf(reason, reason_cap, "out of memory");
    return 1;
  }
  ctx->seq = member_seq;
  if (module) snprintf(ctx->module, sizeof ctx->module, "%s", module);
  if (instance) snprintf(ctx->instance, sizeof ctx->instance, "%s", instance);
  out_hooks->host_data = ctx;
  record("group_add %llu %s %s", (unsigned long long)member_seq, ctx->module, ctx->instance);
  return 0;
}

static void group_on_member_remove(void *group_data, uint64_t member_seq,
                                   void *member_host_data, int exit_status) {
  (void)group_data;
  group_member_ctx_t *ctx = (group_member_ctx_t *)member_host_data;
  if (ctx) {
    record("group_remove %llu %s %s status=%d", (unsigned long long)member_seq,
           ctx->module, ctx->instance, exit_status);
    free(ctx);
  } else {
    record("group_remove %llu - - status=%d", (unsigned long long)member_seq, exit_status);
  }
}

typedef struct {
  const lcn_member_fds_t *fds;
  const lcn_member_hooks_t *hooks;
  const lcn_group_hooks_t *ghooks;
  int status;
} group_run_t;

static DWORD WINAPI group_thread_fn(LPVOID p) {
  group_run_t *g = (group_run_t *)p;
  char err[512] = "";
  g->status = lcn_group_run(g->fds, g->hooks, g->ghooks, err, sizeof err);
  record("group_exit %d %s", g->status, err[0] ? err : "-");
  EnterCriticalSection(&loop_lock);
  members_left--;
  WakeAllConditionVariable(&loop_cond);
  LeaveCriticalSection(&loop_lock);
  return 0;
}

static void main_loop(void) {
  EnterCriticalSection(&loop_lock);
  for (;;) {
    while (!pending && members_left > 0)
      SleepConditionVariableCS(&loop_cond, &loop_lock, INFINITE);
    if (!pending) break;
    main_call_t *c = pending;
    LeaveCriticalSection(&loop_lock);
    record("on_main %d", GetCurrentThreadId() == main_thread_id ? 1 : 0);
    int before_null = group_mode ? (lcn_current_member_host_data() == NULL ? 1 : 0) : 1;
    c->fn(c->arg);
    if (group_mode) {
      int after_null = lcn_current_member_host_data() == NULL ? 1 : 0;
      record("on_main_tls before_null=%d after_null=%d", before_null, after_null);
    }
    EnterCriticalSection(&loop_lock);
    c->done = 1;
    pending = NULL;
    WakeAllConditionVariable(&loop_cond);
  }
  LeaveCriticalSection(&loop_lock);
}

typedef struct {
  lcn_member_t *m;
  int index;
  int status;
} member_run_t;

static DWORD WINAPI member_thread(LPVOID p) {
  member_run_t *r = (member_run_t *)p;
  r->status = lcn_member_run(r->m);
  record("status %d %d", r->index, r->status);
  EnterCriticalSection(&loop_lock);
  members_left--;
  WakeAllConditionVariable(&loop_cond);
  LeaveCriticalSection(&loop_lock);
  return 0;
}

static void fail(const char *what, const char *err) {
  fprintf(stderr, "cmember_host: %s: %s\n", what, err);
  _exit(71);
}

int main(int argc, char **argv) {
#ifdef LCN_TEST_STATIC_KIT
  NimMain();
#endif
  InitializeCriticalSection(&record_lock);
  InitializeCriticalSection(&loop_lock);
  InitializeConditionVariable(&loop_cond);
  main_thread_id = GetCurrentThreadId();

  lcn_member_fds_t fds;
  memset(&fds, 0, sizeof fds);
  fds.size = sizeof fds;
  lcn_host_start(argc, argv, &fds);

  int main_loop_wanted = 0;
  const char *env_val = getenv("LCN_CMEMBER_RECORD");
  if (env_val && env_val[0]) record_path = env_val;
  env_val = getenv("LCN_CMEMBER_REFUSE_LOAD");
  if (env_val && env_val[0]) refuse_reason = env_val;
  env_val = getenv("LCN_CMEMBER_REFUSE_MEMBER");
  if (env_val && env_val[0]) refuse_member_inst = env_val;
  env_val = getenv("LCN_CMEMBER_REFUSE_LOAD_INSTANCE");
  if (env_val && env_val[0]) refuse_load_inst = env_val;
  env_val = getenv("LCN_CMEMBER_MAIN_LOOP");
  if (env_val && strcmp(env_val, "1") == 0) main_loop_wanted = 1;

  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (strncmp(a, "--record=", 9) == 0) record_path = a + 9;
    else if (strncmp(a, "--refuse-load=", 14) == 0) refuse_reason = a + 14;
    else if (strncmp(a, "--refuse-member=", 16) == 0) refuse_member_inst = a + 16;
    else if (strncmp(a, "--refuse-load-instance=", 23) == 0) refuse_load_inst = a + 23;
    else if (strcmp(a, "--main-loop") == 0) main_loop_wanted = 1;
  }

  if (fds.group) {
    group_mode = 1;
    record("start sandbox=%d group=%d", fds.sandbox, fds.group);
    lcn_member_hooks_t hooks;
    memset(&hooks, 0, sizeof hooks);
    hooks.size = sizeof hooks;
    hooks.flags = LCN_MEMBER_RETURN | LCN_MEMBER_SHARED;
    hooks.before_load = before_load;
    if (main_loop_wanted) hooks.run_on_main = run_on_main;

    lcn_group_hooks_t ghooks;
    memset(&ghooks, 0, sizeof ghooks);
    ghooks.size = sizeof ghooks;
    ghooks.on_member_add = group_on_member_add;
    ghooks.on_member_remove = group_on_member_remove;

    int status = 0;
    if (!main_loop_wanted) {
      char err[512] = "";
      status = lcn_group_run(&fds, &hooks, &ghooks, err, sizeof err);
      record("group_exit %d %s", status, err[0] ? err : "-");
    } else {
      group_run_t gr = {&fds, &hooks, &ghooks, 0};
      members_left = 1;
      HANDLE gt = CreateThread(NULL, 0, group_thread_fn, &gr, 0, NULL);
      if (!gt) fail("CreateThread", "failed");
      main_loop();
      WaitForSingleObject(gt, INFINITE);
      CloseHandle(gt);
      status = gr.status;
    }
    _exit(status);
  }

  record("start sandbox=%d", fds.sandbox);
  lcn_member_hooks_t hooks;
  memset(&hooks, 0, sizeof hooks);
  hooks.size = sizeof hooks;
  hooks.flags = LCN_MEMBER_RETURN;
  hooks.before_load = before_load;
  if (main_loop_wanted) hooks.run_on_main = run_on_main;

  char err[512] = "";
  member_run_t run;
  run.m = lcn_member_new(&fds, &hooks, err, sizeof err);
  if (!run.m) fail("lcn_member_new", err);
  run.index = 0;
  run.status = 0;

  int status = 0;
  if (!main_loop_wanted) {
    status = lcn_member_run(run.m);
    record("status 0 %d", status);
  } else {
    members_left = 1;
    HANDLE mt = CreateThread(NULL, 0, member_thread, &run, 0, NULL);
    if (!mt) fail("CreateThread", "failed");
    main_loop();
    WaitForSingleObject(mt, INFINITE);
    CloseHandle(mt);
    status = run.status;
  }
  lcn_member_free(run.m);
  _exit(status);
}

#else

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <spawn.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/xattr.h>
#ifndef FS_IOC32_SETFLAGS
#define FS_IOC32_SETFLAGS _IOW('f', 2, int)
#endif
#endif

#include "lcn/member.h"

#ifdef LCN_TEST_STATIC_KIT
/* The kit is linked into this program, which has no Nim main (--noMain). */
extern void NimMain(void);
#endif

static const char *record_path;
static const char *refuse_reason;
static const char *refuse_member_inst;
static const char *refuse_load_inst;
static const char *channel_role;
static const char *channel_send_file;
static const char *channel_barrier;
static int channel_report_fd = -1;
static int main_seq = 0;
static int group_mode = 0;
static pthread_mutex_t record_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t main_thread;

typedef struct {
  uint64_t seq;
  char module[65];
  char instance[129];
} group_member_ctx_t;

static void record(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void record(const char *fmt, ...) {
  if (!record_path && channel_report_fd < 0) return;
  pthread_mutex_lock(&record_lock);
  if (record_path) {
    FILE *f = fopen(record_path, "a");
    if (f) {
      va_list ap;
      va_start(ap, fmt);
      vfprintf(f, fmt, ap);
      va_end(ap);
      fputc('\n', f);
      fclose(f);
    }
  }
  if (channel_report_fd >= 0) {
    va_list ap;
    va_start(ap, fmt);
    vdprintf(channel_report_fd, fmt, ap);
    va_end(ap);
    dprintf(channel_report_fd, "\n");
  }
  pthread_mutex_unlock(&record_lock);
}

static int wait_fd_ready(int fd, short ev, int timeout_ms) {
  struct pollfd p;
  p.fd = fd;
  p.events = ev;
  p.revents = 0;
  for (;;) {
    int r = poll(&p, 1, timeout_ms);
    if (r < 0 && errno == EINTR) continue;
    return r;
  }
}

static int send_msg_with_opt_fd(int sock, const char *msg, size_t len, int pass_fd) {
  struct iovec iov;
  iov.iov_base = (void *)msg;
  iov.iov_len = len;
  struct msghdr m;
  memset(&m, 0, sizeof m);
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  union {
    char buf[CMSG_SPACE(sizeof(int))];
    struct cmsghdr align;
  } u;
  if (pass_fd >= 0) {
    memset(&u, 0, sizeof u);
    m.msg_control = u.buf;
    m.msg_controllen = sizeof u.buf;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &pass_fd, sizeof(int));
  }
  if (wait_fd_ready(sock, POLLOUT, 3000) <= 0) return -1;
  ssize_t n;
  do {
    n = sendmsg(sock, &m, 0);
  } while (n < 0 && errno == EINTR);
  return n == (ssize_t)len ? 0 : -1;
}

static ssize_t recv_msg_with_opt_fd(int sock, char *buf, size_t cap, int *out_fd) {
  *out_fd = -1;
  if (wait_fd_ready(sock, POLLIN, 3000) <= 0) return -1;
  struct iovec iov;
  iov.iov_base = buf;
  iov.iov_len = cap;
  struct msghdr m;
  memset(&m, 0, sizeof m);
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  union {
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct cmsghdr align;
  } u;
  memset(&u, 0, sizeof u);
  m.msg_control = u.cbuf;
  m.msg_controllen = sizeof u.cbuf;
  ssize_t n;
  do {
    n = recvmsg(sock, &m, 0);
  } while (n < 0 && errno == EINTR);
  if (n > 0) {
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c != NULL; c = CMSG_NXTHDR(&m, c)) {
      if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
          c->cmsg_len >= CMSG_LEN(sizeof(int))) {
        int fd = -1;
        memcpy(&fd, CMSG_DATA(c), sizeof(int));
        *out_fd = fd;
        break;
      }
    }
  }
  return n;
}

static void on_channel(void *host_data, const char *channel,
                       const char *peer_module, const char *peer_instance,
                       int fd) {
  if (group_mode && host_data != NULL) {
    group_member_ctx_t *ctx = (group_member_ctx_t *)host_data;
    void *cur = lcn_current_member_host_data();
    record("group_on_channel %s %s %s match=%d", channel, ctx->module, ctx->instance,
           cur == host_data ? 1 : 0);
  }
  record("channel %s %s %s fd=%d", channel, peer_module, peer_instance, fd);
  if (channel_barrier) {
    FILE *bf = fopen(channel_barrier, "w");
    if (bf) fclose(bf);
    char go_path[512];
    snprintf(go_path, sizeof go_path, "%s.go", channel_barrier);
    while (access(go_path, F_OK) != 0) {
      usleep(5000);
    }
    record("channel_barrier_done %s", channel);
    close(fd);
    return;
  }
  if (channel_role && strcmp(channel_role, "send") == 0) {
    int pass_fd = -1;
    if (channel_send_file) pass_fd = open(channel_send_file, O_RDONLY | O_CLOEXEC);
    int s_ok = (send_msg_with_opt_fd(fd, "ping", 4, pass_fd) == 0);
    if (pass_fd >= 0) close(pass_fd);
    char reply[96] = "";
    int rfd = -1;
    ssize_t rn = recv_msg_with_opt_fd(fd, reply, sizeof reply - 1, &rfd);
    if (rfd >= 0) close(rfd);
    if (rn > 0) reply[rn] = '\0';
    record("channel_io %s %s ok=%d reply=%s", channel, peer_instance,
           s_ok && rn >= 4 && strncmp(reply, "pong", 4) == 0, rn > 0 ? reply : "-");
    close(fd);
    return;
  }
  if (channel_role && strcmp(channel_role, "recv") == 0) {
    char buf[32] = "";
    int rfd = -1;
    ssize_t n = recv_msg_with_opt_fd(fd, buf, sizeof buf - 1, &rfd);
    if (n > 0) buf[n] = '\0';
    char fbuf[64] = "-";
    char out[96];
    if (rfd >= 0) {
      ssize_t fn = read(rfd, fbuf, sizeof fbuf - 1);
      if (fn >= 0) fbuf[fn] = '\0';
      close(rfd);
      snprintf(out, sizeof out, "pong:%s", fbuf);
    } else {
      snprintf(out, sizeof out, "pong");
    }
    int w_ok = (n > 0 && send_msg_with_opt_fd(fd, out, strlen(out), -1) == 0);
    record("channel_io %s %s got=%s fd=%s ok=%d", channel, peer_instance,
           n > 0 ? buf : "-", fbuf, w_ok);
    close(fd);
    return;
  }
  if (channel_role && strcmp(channel_role, "hold") == 0) {
    /* Keep fd open for the host's lifetime so the peer sees EOF only when this host exits. */
    return;
  }
  if (channel_role && strcmp(channel_role, "eof") == 0) {
    char buf[16];
    ssize_t n = -1;
    if (wait_fd_ready(fd, POLLIN, 5000) > 0) {
      do {
        n = read(fd, buf, sizeof buf);
      } while (n < 0 && errno == EINTR);
    }
    record("channel_eof %s %s n=%zd", channel, peer_instance, n);
    close(fd);
    return;
  }
  close(fd);
}

static int before_load(void *host_data, const char *module, const char *suite,
                       const uint8_t *digest, size_t digest_len, const char *path,
                       char *reason, size_t reason_cap) {
  char hex[2 * 64 + 1] = "";
  for (size_t i = 0; i < digest_len && i < 64; i++)
    snprintf(hex + 2 * i, 3, "%02x", digest[i]);
  record("before_load %s %s %s %s", module, suite, digest_len ? hex : "-", path);
  if (group_mode && host_data != NULL) {
    group_member_ctx_t *ctx = (group_member_ctx_t *)host_data;
    void *cur = lcn_current_member_host_data();
    record("group_before_load %s %s match=%d on_main=%d",
           ctx->module, ctx->instance, cur == host_data ? 1 : 0,
           pthread_equal(pthread_self(), main_thread) ? 1 : 0);
    if (refuse_load_inst && strcmp(refuse_load_inst, ctx->instance) == 0) {
      snprintf(reason, reason_cap, "refused instance %s in before_load", ctx->instance);
      return 1;
    }
  }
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
  if (group_mode && host_data != NULL) {
    group_member_ctx_t *ctx = (group_member_ctx_t *)host_data;
    void *cur = lcn_current_member_host_data();
    record("group_run_on_main %s %s caller_match=%d",
           ctx->module, ctx->instance, cur == host_data ? 1 : 0);
  }
  main_call_t c = {fn, arg, 0};
  pthread_mutex_lock(&loop_lock);
  while (pending) pthread_cond_wait(&loop_cond, &loop_lock);
  pending = &c;
  pthread_cond_broadcast(&loop_cond);
  while (!c.done) pthread_cond_wait(&loop_cond, &loop_lock);
  pthread_mutex_unlock(&loop_lock);
}

static int group_on_member_add(void *group_data, uint64_t member_seq,
                               const char *module, const char *instance,
                               lcn_member_hooks_t *out_hooks,
                               char *reason, size_t reason_cap) {
  (void)group_data;
  if (refuse_member_inst && instance && strcmp(refuse_member_inst, instance) == 0) {
    record("group_add_refused %llu %s %s", (unsigned long long)member_seq,
           module ? module : "-", instance);
    snprintf(reason, reason_cap, "refused member %s in on_member_add", instance);
    return 1;
  }
  group_member_ctx_t *ctx = (group_member_ctx_t *)calloc(1, sizeof(group_member_ctx_t));
  if (!ctx) {
    snprintf(reason, reason_cap, "out of memory");
    return 1;
  }
  ctx->seq = member_seq;
  if (module) snprintf(ctx->module, sizeof ctx->module, "%s", module);
  if (instance) snprintf(ctx->instance, sizeof ctx->instance, "%s", instance);
  out_hooks->host_data = ctx;
  record("group_add %llu %s %s", (unsigned long long)member_seq, ctx->module, ctx->instance);
  return 0;
}

static void group_on_member_remove(void *group_data, uint64_t member_seq,
                                   void *member_host_data, int exit_status) {
  (void)group_data;
  group_member_ctx_t *ctx = (group_member_ctx_t *)member_host_data;
  if (ctx) {
    record("group_remove %llu %s %s status=%d", (unsigned long long)member_seq,
           ctx->module, ctx->instance, exit_status);
    free(ctx);
  } else {
    record("group_remove %llu - - status=%d", (unsigned long long)member_seq, exit_status);
  }
}

typedef struct {
  const lcn_member_fds_t *fds;
  const lcn_member_hooks_t *hooks;
  const lcn_group_hooks_t *ghooks;
  int status;
} group_run_t;

static void *group_thread_fn(void *p) {
  group_run_t *g = (group_run_t *)p;
  char err[512] = "";
  g->status = lcn_group_run(g->fds, g->hooks, g->ghooks, err, sizeof err);
  record("group_exit %d %s", g->status, err[0] ? err : "-");
  pthread_mutex_lock(&loop_lock);
  members_left--;
  pthread_cond_broadcast(&loop_cond);
  pthread_mutex_unlock(&loop_lock);
  return NULL;
}

static void main_loop(void) {
  pthread_mutex_lock(&loop_lock);
  for (;;) {
    while (!pending && members_left > 0) pthread_cond_wait(&loop_cond, &loop_lock);
    if (!pending) break;
    main_call_t *c = pending;
    pthread_mutex_unlock(&loop_lock);
    record("on_main %d", pthread_equal(pthread_self(), main_thread) ? 1 : 0);
    if (channel_barrier) record("on_main_seq %d", ++main_seq);
    int before_null = group_mode ? (lcn_current_member_host_data() == NULL ? 1 : 0) : 1;
    c->fn(c->arg);
    if (group_mode) {
      int after_null = lcn_current_member_host_data() == NULL ? 1 : 0;
      record("on_main_tls before_null=%d after_null=%d", before_null, after_null);
    }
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
  int shared = 0;
  int on_channel_wanted = 0;
  const char *second = NULL;
  const char *sb_read[8], *sb_probe[8];
  size_t n_read = 0, n_probe = 0;
  const char *sb_keep = NULL, *sb_keep_file = NULL, *sb_keep_listen = NULL;
  const char *sb_open = NULL, *sb_dlopen = NULL, *sb_exec = NULL;
  const char *sb_write_probe = NULL, *sb_meta_probe = NULL;
  int sb_keep_dgram = 0, sb_keep_fd = -1, sb_thread = 0, sb_new_member = 0;
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (strncmp(a, "--record=", 9) == 0) record_path = a + 9;
    else if (strncmp(a, "--refuse-load=", 14) == 0) refuse_reason = a + 14;
    else if (strncmp(a, "--refuse-member=", 16) == 0) refuse_member_inst = a + 16;
    else if (strncmp(a, "--refuse-load-instance=", 23) == 0) refuse_load_inst = a + 23;
    else if (strcmp(a, "--main-loop") == 0) main_loop_wanted = 1;
    else if (strcmp(a, "--skip-sandbox") == 0) skip_sandbox = 1;
    else if (strcmp(a, "--on-channel") == 0) on_channel_wanted = 1;
    else if (strncmp(a, "--channel-role=", 15) == 0) {
      on_channel_wanted = 1;
      channel_role = a + 15;
    } else if (strncmp(a, "--channel-send-file=", 20) == 0) {
      channel_send_file = a + 20;
    } else if (strncmp(a, "--channel-barrier=", 18) == 0) {
      on_channel_wanted = 1;
      channel_barrier = a + 18;
    } else if (strncmp(a, "--two-members=", 14) == 0) second = a + 14;
    else if (strcmp(a, "--second-first") == 0) second_first = 1;
    else if (strcmp(a, "--shared") == 0) shared = 1;
    else if (strncmp(a, "--sandbox-read=", 15) == 0 && n_read < 8) sb_read[n_read++] = a + 15;
    else if (strncmp(a, "--sandbox-probe=", 16) == 0 && n_probe < 8) sb_probe[n_probe++] = a + 16;
    else if (strncmp(a, "--sandbox-write-probe=", 22) == 0) sb_write_probe = a + 22;
    else if (strncmp(a, "--sandbox-meta-probe=", 21) == 0) sb_meta_probe = a + 21;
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

  if (fds.group) {
    group_mode = 1;
    record("start sandbox=%d group=%d", fds.sandbox, fds.group);
    lcn_member_hooks_t hooks;
    memset(&hooks, 0, sizeof hooks);
    hooks.size = sizeof hooks;
    hooks.flags = LCN_MEMBER_RETURN | LCN_MEMBER_SHARED;
    hooks.before_load = before_load;
    if (main_loop_wanted) hooks.run_on_main = run_on_main;
    if (on_channel_wanted) hooks.on_channel = on_channel;

    lcn_group_hooks_t ghooks;
    memset(&ghooks, 0, sizeof ghooks);
    ghooks.size = sizeof ghooks;
    ghooks.on_member_add = group_on_member_add;
    ghooks.on_member_remove = group_on_member_remove;

    int status = 0;
    if (!main_loop_wanted) {
      char err[512] = "";
      status = lcn_group_run(&fds, &hooks, &ghooks, err, sizeof err);
      record("group_exit %d %s", status, err[0] ? err : "-");
    } else {
      group_run_t gr = {&fds, &hooks, &ghooks, 0};
      pthread_t gt;
      members_left = 1;
      if (pthread_create(&gt, NULL, group_thread_fn, &gr) != 0)
        fail("pthread_create", strerror(errno));
      main_loop();
      pthread_join(gt, NULL);
      status = gr.status;
    }
    _exit(status);
  }

  record("start sandbox=%d", fds.sandbox);

  lcn_member_hooks_t hooks;
  memset(&hooks, 0, sizeof hooks);
  hooks.size = sizeof hooks;
  hooks.flags = LCN_MEMBER_RETURN | (shared ? LCN_MEMBER_SHARED : 0);
  hooks.before_load = before_load;
  if (main_loop_wanted) hooks.run_on_main = run_on_main;
  if (on_channel_wanted) hooks.on_channel = on_channel;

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
    if (sb_write_probe) {
      int f = open(sb_write_probe, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
      int ok = f >= 0;
      if (f >= 0) close(f);
      dprintf(report, "write %s %d\n", sb_write_probe, ok);
    }
#ifdef __linux__
    if (sb_meta_probe) {
      int f = open(sb_meta_probe, O_RDONLY | O_CLOEXEC);
      if (f < 0) {
        dprintf(report, "meta open_err %d\n", errno);
      } else {
        errno = 0;
        int rc_chmod = fchmod(f, 0600);
        int e_chmod = rc_chmod == 0 ? 0 : errno;
        struct timespec ts[2] = {{0, UTIME_NOW}, {0, UTIME_NOW}};
        errno = 0;
        int rc_utime = futimens(f, ts);
        int e_utime = rc_utime == 0 ? 0 : errno;
        errno = 0;
        int rc_xattr = fsetxattr(f, "user.lcn_test", "1", 1, 0);
        int e_xattr = rc_xattr == 0 ? 0 : errno;
        long fl = 0;
        errno = 0;
        int rc_ioc = ioctl(f, FS_IOC_SETFLAGS, &fl);
        int e_ioc = rc_ioc == 0 ? 0 : errno;
        int fl32 = 0;
        errno = 0;
        int rc_ioc32 = ioctl(f, FS_IOC32_SETFLAGS, &fl32);
        int e_ioc32 = rc_ioc32 == 0 ? 0 : errno;
        close(f);
        int mfd = memfd_create("lcn_wl_shm", MFD_CLOEXEC);
        int shm_ok = 0;
        if (mfd >= 0) {
          if (ftruncate(mfd, 4096) == 0) {
            void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
            if (p != MAP_FAILED) {
              ((char *)p)[0] = 42;
              munmap(p, 4096);
              shm_ok = 1;
            }
          }
          close(mfd);
        }
        dprintf(report, "meta fchmod=%d futimens=%d fsetxattr=%d ioc=%d ioc32=%d shm=%d\n",
                e_chmod, e_utime, e_xattr, e_ioc, e_ioc32, shm_ok);
      }
    }
#endif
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
    if (on_channel_wanted) {
      channel_report_fd = report;
    }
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

#endif /* _WIN32 */
