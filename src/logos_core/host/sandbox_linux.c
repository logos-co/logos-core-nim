/* Linux unprivileged sandbox backend: setrlimit -> PR_SET_NO_NEW_PRIVS ->
   Landlock LSM (raw syscalls 444/445/446, ABI v1-v6+) -> seccomp-bpf
   (x86_64 and aarch64). Zero external library dependencies.

   What the filter adds to Landlock (Fable's Track B review, 2026-12-09):
   x32 call numbers refused on x86_64 (finding 1); signals and `prlimit64`
   only at the host's own process (finding 2); file mode, owner, extended
   attributes and times refused by path (finding 4); `TIOCSTI` and
   `TIOCLINUX` refused (finding 6). A granted path must be its own canonical
   form, here as in the Runtime (finding 5). What stays open is in
   docs/PERMISSIONS.md ("What the Linux sandbox does not confine").

   Must be called while the Module Host is strictly single-threaded (B-C2),
   before spawning any threads or calling dlopen() on module artifacts. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "sandbox_linux.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define LCN_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define LCN_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#define LCN_AUDIT_ARCH 0
#endif

/* Raw Landlock syscall numbers (identical on x86_64 and aarch64). */
#ifndef LCN_SYS_landlock_create_ruleset
#define LCN_SYS_landlock_create_ruleset 444
#endif
#ifndef LCN_SYS_landlock_add_rule
#define LCN_SYS_landlock_add_rule 445
#endif
#ifndef LCN_SYS_landlock_restrict_self
#define LCN_SYS_landlock_restrict_self 446
#endif

/* Calls newer than some kernel headers: from 424 on, every architecture uses
   the same number, so a filter built against older headers still names them. */
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_fchmodat2
#define __NR_fchmodat2 452
#endif
#ifndef __NR_setxattrat
#define __NR_setxattrat 463
#endif
#ifndef __NR_removexattrat
#define __NR_removexattrat 466
#endif
#ifndef __NR_file_setattr
#define __NR_file_setattr 469 /* Linux 6.17; x86_64 and asm-generic tables agree */
#endif

/* x86_64's x32 ABI: the same AUDIT_ARCH_X86_64, with bit 30 of the call
   number set (the kernel's __X32_SYSCALL_BIT). */
#define LCN_X32_SYSCALL_BIT 0x40000000U

#ifndef TIOCLINUX
#define TIOCLINUX 0x541C
#endif
#ifndef FIOSETOWN
#define FIOSETOWN 0x8901
#endif
#ifndef SIOCSPGRP
#define SIOCSPGRP 0x8902
#endif
#ifndef FS_IOC_SETFLAGS
#define FS_IOC_SETFLAGS _IOW('f', 2, long)
#endif
#ifndef FS_IOC32_SETFLAGS
#define FS_IOC32_SETFLAGS _IOW('f', 2, int)
#endif
#ifndef FS_IOC_FSSETXATTR
#define FS_IOC_FSSETXATTR _IOW('X', 32, struct fsxattr)
#endif

#define LCN_LL_CREATE_RULESET_VERSION (1U << 0)
#define LCN_LL_RULE_PATH_BENEATH 1
#define LCN_LL_RULE_NET_PORT 2

#define LCN_LL_FS_EXECUTE     (1ULL << 0)
#define LCN_LL_FS_WRITE_FILE  (1ULL << 1)
#define LCN_LL_FS_READ_FILE   (1ULL << 2)
#define LCN_LL_FS_READ_DIR    (1ULL << 3)
#define LCN_LL_FS_REMOVE_DIR  (1ULL << 4)
#define LCN_LL_FS_REMOVE_FILE (1ULL << 5)
#define LCN_LL_FS_MAKE_CHAR   (1ULL << 6)
#define LCN_LL_FS_MAKE_DIR    (1ULL << 7)
#define LCN_LL_FS_MAKE_REG    (1ULL << 8)
#define LCN_LL_FS_MAKE_SOCK   (1ULL << 9)
#define LCN_LL_FS_MAKE_FIFO   (1ULL << 10)
#define LCN_LL_FS_MAKE_BLOCK  (1ULL << 11)
#define LCN_LL_FS_MAKE_SYM    (1ULL << 12)
#define LCN_LL_FS_REFER       (1ULL << 13) /* ABI v2 */
#define LCN_LL_FS_TRUNCATE    (1ULL << 14) /* ABI v3 */
#define LCN_LL_FS_IOCTL_DEV   (1ULL << 15) /* ABI v5 */

#define LCN_LL_FS_FILE_ONLY \
  (LCN_LL_FS_EXECUTE | LCN_LL_FS_WRITE_FILE | LCN_LL_FS_READ_FILE | \
   LCN_LL_FS_TRUNCATE | LCN_LL_FS_IOCTL_DEV)

#define LCN_LL_NET_BIND_TCP    (1ULL << 0) /* ABI v4 */
#define LCN_LL_NET_CONNECT_TCP (1ULL << 1) /* ABI v4 */

#define LCN_LL_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0) /* ABI v6 */
#define LCN_LL_SCOPE_SIGNAL               (1ULL << 1) /* ABI v6 */

struct lcn_ll_ruleset_attr {
  uint64_t handled_access_fs;
  uint64_t handled_access_net;
  uint64_t scoped;
};

struct lcn_ll_path_beneath_attr {
  uint64_t allowed_access;
  int32_t parent_fd;
} __attribute__((packed));

struct lcn_ll_net_port_attr {
  uint64_t allowed_access;
  uint64_t port;
};

static void set_err(char *buf, int cap, const char *msg) {
  if (!buf || cap <= 0) return;
  snprintf(buf, (size_t)cap, "%s", msg ? msg : "sandbox error");
}

static void set_err_errno(char *buf, int cap, const char *what, int err) {
  if (!buf || cap <= 0) return;
  snprintf(buf, (size_t)cap, "%s: %s (errno=%d)", what, strerror(err), err);
}

int lcn_sandbox_linux_probe(void) {
#if LCN_AUDIT_ARCH == 0
  return 0;
#else
  long abi = syscall(LCN_SYS_landlock_create_ruleset, NULL, (size_t)0,
                     (uint32_t)LCN_LL_CREATE_RULESET_VERSION);
  if (abi < 1) return 0;
  /* Check seccomp availability without altering process state. */
  if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) < 0 && errno == EINVAL) return 0;
  return (int)abi;
#endif
}

int lcn_sandbox_linux_abi_check(int abi, char *errbuf, int errcap) {
  if (abi < 1) {
    set_err(errbuf, errcap, "Landlock LSM is unavailable on this kernel");
    return -1;
  }
  if (abi < LCN_SANDBOX_LINUX_MIN_ABI) {
    if (errbuf && errcap > 0)
      snprintf(errbuf, (size_t)errcap,
               "Landlock ABI %d is below %d, the sandbox's floor (Linux 6.2): "
               "below it open() with O_TRUNC empties a file the module may only read",
               abi, LCN_SANDBOX_LINUX_MIN_ABI);
    return -1;
  }
  return 0;
}

static int apply_rlimit(int res, uint64_t limit, const char *name,
                        char *errbuf, int errcap) {
  struct rlimit cur;
  if (getrlimit(res, &cur) != 0) {
    set_err_errno(errbuf, errcap, name, errno);
    return -1;
  }
  rlim_t want = (rlim_t)limit;
  if (cur.rlim_max != RLIM_INFINITY && want > cur.rlim_max) {
    want = cur.rlim_max;
  }
  struct rlimit nl;
  nl.rlim_cur = want;
  nl.rlim_max = want;
  if (setrlimit(res, &nl) != 0) {
    set_err_errno(errbuf, errcap, name, errno);
    return -1;
  }
  return 0;
}

/* [Fable finding 5] A granted path (`fs-read`, `fs-write`) must be its own
   canonical form: no symbolic link anywhere on it, now, as the Runtime found
   when it compiled the policy. Otherwise whoever can replace a directory on it
   with a link moves the grant. The message names no path: it reaches the
   Loader's error (LOADER §10). */
static int grant_not_canonical(char *errbuf, int errcap) {
  set_err(errbuf, errcap,
          "a granted path is not canonical (a symbolic link is on it)");
  return -1;
}

/* `granted`: an operator's grant, held to `grant_not_canonical`. The rest are
   the host's own paths (the staged library, the state directory, system
   directories such as a merged-/usr /lib), which may be links. */
static int add_ll_path(int ruleset_fd, const char *path, uint64_t access,
                       uint64_t handled_fs, int required, int granted,
                       char *errbuf, int errcap) {
  if (!path || !path[0]) return 0;
  char resolved[PATH_MAX];
  if (!realpath(path, resolved)) {
    if (!required && (errno == ENOENT || errno == ENOTDIR || errno == EACCES)) {
      return 0;
    }
    set_err_errno(errbuf, errcap, "landlock realpath", errno);
    return -1;
  }
  if (granted && strcmp(resolved, path) != 0) {
    return grant_not_canonical(errbuf, errcap);
  }
  /* A link put at the last component after realpath() is opened as itself,
     not followed, and refused below. */
  int fd = open(resolved, O_PATH | O_CLOEXEC | (granted ? O_NOFOLLOW : 0));
  if (fd < 0) {
    if (!required && (errno == ENOENT || errno == EACCES)) return 0;
    set_err_errno(errbuf, errcap, "landlock open", errno);
    return -1;
  }
  struct stat st;
  if (fstat(fd, &st) != 0) {
    int e = errno;
    close(fd);
    if (!required) return 0;
    set_err_errno(errbuf, errcap, "landlock fstat", e);
    return -1;
  }
  if (granted) {
    /* What was opened is the granted path itself: a directory on it replaced
       by a link between realpath() and open() shows here. */
    char fdpath[64];
    char actual[PATH_MAX];
    snprintf(fdpath, sizeof fdpath, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(fdpath, actual, sizeof actual - 1);
    if (n >= 0) actual[n] = '\0';
    /* [G997; Fable's Track B fixes review, finding 5] What cannot be read
       back cannot be shown to be the granted path: refused too, saying so
       (Fable's recheck: no link need be on it). */
    if (n < 0) {
      int e = errno;
      close(fd);
      set_err_errno(errbuf, errcap,
                    "a granted path cannot be shown canonical: its /proc/self/fd entry cannot be read",
                    e);
      return -1;
    }
    if (S_ISLNK(st.st_mode) || strcmp(actual, path) != 0) {
      close(fd);
      return grant_not_canonical(errbuf, errcap);
    }
  }
  uint64_t eff = access & handled_fs;
  if (!S_ISDIR(st.st_mode)) {
    eff &= LCN_LL_FS_FILE_ONLY;
  }
  if (eff == 0) {
    close(fd);
    return 0;
  }
  struct lcn_ll_path_beneath_attr attr;
  attr.allowed_access = eff;
  attr.parent_fd = fd;
  long r = syscall(LCN_SYS_landlock_add_rule, ruleset_fd,
                   LCN_LL_RULE_PATH_BENEATH, &attr, (uint32_t)0);
  int e = errno;
  close(fd);
  if (r != 0) {
    if (!required) return 0;
    set_err_errno(errbuf, errcap, "landlock_add_rule(path)", e);
    return -1;
  }
  return 0;
}

/* [G1133; C2-C3; PM l.1181-1190] Packaged resource folder: canonical, non-root,
   opened O_NOFOLLOW, verified via /proc/self/fd, and strictly a directory
   (S_ISDIR). Error messages never echo host paths (LOADER l.633-635). */
static int add_ll_resource_dir(int ruleset_fd, const char *path, uint64_t access,
                               uint64_t handled_fs, char *errbuf, int errcap) {
  if (!path || path[0] != '/' || strcmp(path, "/") == 0) {
    set_err(errbuf, errcap, "the resource folder is invalid");
    return -1;
  }
  char resolved[PATH_MAX];
  if (!realpath(path, resolved)) {
    set_err_errno(errbuf, errcap, "the resource folder cannot be resolved", errno);
    return -1;
  }
  if (strcmp(resolved, path) != 0) {
    set_err(errbuf, errcap,
            "the resource folder is not canonical (a symbolic link is on it)");
    return -1;
  }
  int fd = open(resolved, O_PATH | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    set_err_errno(errbuf, errcap, "the resource folder cannot be opened", errno);
    return -1;
  }
  struct stat st;
  if (fstat(fd, &st) != 0) {
    int e = errno;
    close(fd);
    set_err_errno(errbuf, errcap, "the resource folder cannot be stat'd", e);
    return -1;
  }
  char fdpath[64];
  char actual[PATH_MAX];
  snprintf(fdpath, sizeof fdpath, "/proc/self/fd/%d", fd);
  ssize_t n = readlink(fdpath, actual, sizeof actual - 1);
  if (n < 0) {
    int e = errno;
    close(fd);
    set_err_errno(errbuf, errcap,
                  "the resource folder cannot be shown canonical: /proc/self/fd unreadable",
                  e);
    return -1;
  }
  actual[n] = '\0';
  if (S_ISLNK(st.st_mode) || strcmp(actual, path) != 0) {
    close(fd);
    set_err(errbuf, errcap,
            "the resource folder is not canonical (a symbolic link is on it)");
    return -1;
  }
  if (!S_ISDIR(st.st_mode)) {
    close(fd);
    set_err(errbuf, errcap, "the resource folder is not a directory");
    return -1;
  }
  uint64_t eff = access & handled_fs;
  struct lcn_ll_path_beneath_attr attr;
  attr.allowed_access = eff;
  attr.parent_fd = fd;
  long r = syscall(LCN_SYS_landlock_add_rule, ruleset_fd,
                   LCN_LL_RULE_PATH_BENEATH, &attr, (uint32_t)0);
  int e = errno;
  close(fd);
  if (r != 0) {
    set_err_errno(errbuf, errcap, "landlock_add_rule(resource_dir)", e);
    return -1;
  }
  return 0;
}

static int add_ll_port(int ruleset_fd, uint16_t port, uint64_t access,
                       char *errbuf, int errcap) {
  struct lcn_ll_net_port_attr attr;
  attr.allowed_access = access;
  attr.port = (uint64_t)port;
  if (syscall(LCN_SYS_landlock_add_rule, ruleset_fd,
              LCN_LL_RULE_NET_PORT, &attr, (uint32_t)0) != 0) {
    set_err_errno(errbuf, errcap, "landlock_add_rule(net_port)", errno);
    return -1;
  }
  return 0;
}

static int parent_dir_of(const char *path, char *out, size_t cap) {
  char resolved[PATH_MAX];
  if (!realpath(path, resolved)) return -1;
  char *slash = strrchr(resolved, '/');
  if (!slash) return -1;
  if (slash == resolved) {
    if (cap < 2) return -1;
    out[0] = '/';
    out[1] = '\0';
    return 0;
  }
  *slash = '\0';
  size_t len = strlen(resolved);
  if (len + 1 > cap) return -1;
  memcpy(out, resolved, len + 1);
  return 0;
}

/* Dynamic BPF builder so jump offsets stay exact and readable. */
#define LCN_MAX_BPF 512
typedef struct {
  struct sock_filter insns[LCN_MAX_BPF];
  int len;
  int overflow;
} bpf_buf_t;

static void bpf_emit(bpf_buf_t *b, struct sock_filter f) {
  if (b->len >= LCN_MAX_BPF) {
    b->overflow = 1;
    return;
  }
  b->insns[b->len++] = f;
}

static void bpf_deny_nr(bpf_buf_t *b, uint32_t nr, uint32_t ret_val) {
  bpf_emit(b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
  bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_val));
}

/* Offsets of the low and high 32 bits of argument `i`. Every argument these
   rules read is a 32-bit `int`, `pid_t` or `unsigned int` the kernel takes
   from the low half, but for a pointer, which is compared whole. */
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define LCN_ARG_LO(i) ((uint32_t)offsetof(struct seccomp_data, args[i]))
#define LCN_ARG_HI(i) ((uint32_t)offsetof(struct seccomp_data, args[i]) + 4)
#else
#define LCN_ARG_LO(i) ((uint32_t)offsetof(struct seccomp_data, args[i]) + 4)
#define LCN_ARG_HI(i) ((uint32_t)offsetof(struct seccomp_data, args[i]))
#endif

/* For call `nr`: allowed when the low half of argument `arg` is one of
   `vals`, `ret_else` otherwise. The accumulator holds the call number on
   entry, and still does when `nr` is another call. Every path inside ends in
   a return. */
static void bpf_nr_arg_in(bpf_buf_t *b, uint32_t nr, int arg,
                          const uint32_t *vals, int n, uint32_t ret_else) {
  bpf_emit(b, (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JEQ | BPF_K, nr, 0, (uint8_t)(n + 3)));
  bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, LCN_ARG_LO(arg)));
  for (int k = 1; k <= n; k++) {
    bpf_emit(b, (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, vals[k - 1], (uint8_t)(n + 1 - k), 0));
  }
  bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_else));
  bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
}

/* For call `nr`: `ret_val` when the low half of argument `arg` is one of
   `vals`, allowed otherwise (`nr` has no other rule). */
static void bpf_nr_arg_deny(bpf_buf_t *b, uint32_t nr, int arg,
                            const uint32_t *vals, int n, uint32_t ret_val) {
  bpf_emit(b, (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JEQ | BPF_K, nr, 0, (uint8_t)(n + 3)));
  bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, LCN_ARG_LO(arg)));
  for (int k = 1; k <= n; k++) {
    bpf_emit(b, (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, vals[k - 1], (uint8_t)(n + 1 - k), 0));
  }
  bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
  bpf_emit(b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_val));
}

static int install_seccomp(const lcn_sandbox_linux_cfg_t *cfg, int abi,
                           char *errbuf, int errcap) {
#if LCN_AUDIT_ARCH == 0
  (void)cfg;
  (void)abi;
  set_err(errbuf, errcap, "seccomp unsupported on this CPU architecture");
  return -1;
#else
  bpf_buf_t b;
  memset(&b, 0, sizeof b);

  const uint32_t ret_eperm = SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);
  const uint32_t ret_enosys = SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA);
  const int allow_tcp = cfg->net_outbound_tcp || cfg->net_listen_tcp;
  const int allow_udp = cfg->net_outbound_udp || cfg->net_listen_udp;
  const int allow_any_net = allow_tcp || allow_udp;
  const int allow_outbound = cfg->net_outbound_tcp || cfg->net_outbound_udp;
  const int allow_listen = cfg->net_listen_tcp || cfg->net_listen_udp;

  /* [B-C6] First instruction: validate seccomp_data.arch, KILL_PROCESS on mismatch. */
  bpf_emit(&b, (struct sock_filter)BPF_STMT(
      BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch)));
  bpf_emit(&b, (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)LCN_AUDIT_ARCH, 1, 0));
  bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

  /* Load syscall number. */
  bpf_emit(&b, (struct sock_filter)BPF_STMT(
      BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)));

#if defined(__x86_64__)
  /* [Fable finding 1] An x32 call has AUDIT_ARCH_X86_64 too, and the same
     numbers with LCN_X32_SYSCALL_BIT set, so no rule below would match it.
     Refused, whether or not the kernel was built with x32. EPERM rather than
     a kill: a kernel without x32 answers ENOSYS, so a test can tell the
     filter's refusal from the kernel's. */
  bpf_emit(&b, (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JGE | BPF_K, LCN_X32_SYSCALL_BIT, 0, 1));
  bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm));
#endif

  /* [B-C1, Q8] Filter socket(domain, type, protocol). */
  int j_not_socket = b.len;
  bpf_emit(&b, (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_socket, 0, 0)); /* patched */
  {
    /* Load arg0 = domain */
    bpf_emit(&b, (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[0])));

    /* [B-C1] Always block AF_UNIX in sandbox. */
    bpf_emit(&b, (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_UNIX, 0, 1));
    bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm));

    /* [Q8] AF_NETLINK: allow NETLINK_ROUTE (arg2 == 0) ONLY when net_* is granted. */
    if (allow_any_net) {
      bpf_emit(&b, (struct sock_filter)BPF_JUMP(
          BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_NETLINK, 0, 4));
      bpf_emit(&b, (struct sock_filter)BPF_STMT(
          BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[2])));
      bpf_emit(&b, (struct sock_filter)BPF_JUMP(
          BPF_JMP | BPF_JEQ | BPF_K, 0 /* NETLINK_ROUTE */, 0, 1));
      bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
      bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm));
    } else {
      bpf_emit(&b, (struct sock_filter)BPF_JUMP(
          BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_NETLINK, 0, 1));
      bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm));
    }

    if (allow_any_net) {
      /* Check AF_INET or AF_INET6; deny any other domain. */
      bpf_emit(&b, (struct sock_filter)BPF_JUMP(
          BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_INET, 1, 0));
      bpf_emit(&b, (struct sock_filter)BPF_JUMP(
          BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_INET6, 0, 1));
      int j_check_type = b.len;
      bpf_emit(&b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JA, 1, 0, 0));
      (void)j_check_type;
      bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm));

      /* Load arg1 = type, mask low 4 bits (SOCK_STREAM=1, SOCK_DGRAM=2; block SOCK_RAW=3). */
      bpf_emit(&b, (struct sock_filter)BPF_STMT(
          BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[1])));
      bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0FU));
      if (allow_tcp) {
        bpf_emit(&b, (struct sock_filter)BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SOCK_STREAM, 0, 1));
        bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
      }
      if (allow_udp) {
        bpf_emit(&b, (struct sock_filter)BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SOCK_DGRAM, 0, 1));
        bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
      }
      bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm));
    } else {
      /* Default-deny: all socket() calls fail with EPERM. */
      bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm));
    }
  }
  b.insns[j_not_socket].jf = (uint8_t)(b.len - j_not_socket - 1);

  /* [B-C1, G1070; Fable's Track B finding 12] socketpair() makes AF_UNIX
     stream and sequenced-packet pairs only. A datagram pair was the one
     AF_UNIX socket the rule above left a module, and its sendto() reaches any
     path-named datagram socket the user can write to (the journal's, syslog's
     /dev/log): Landlock checks no right for it, and its scope (ABI 6) covers
     abstract names only. Measured before this rule on kernels 6.8 and 7.0:
     delivered. A stream pair answers an address with EISCONN; a
     sequenced-packet pair sends to its peer only. Any other family is refused
     before the kernel looks it up, so none is loaded on the way (TIPC
     implements socketpair). chronos' datagram pair is its fallback where
     eventfd is missing, not Linux. At every ABI and whatever the network
     grants: AF_UNIX is never a network permission. */
#ifdef __NR_socketpair
  bpf_emit(&b, (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_socketpair, 0, 8));
  bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, LCN_ARG_LO(0)));
  bpf_emit(&b, (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_UNIX, 0, 4));
  bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, LCN_ARG_LO(1)));
  bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0FU));
  bpf_emit(&b, (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SOCK_STREAM, 2, 0));
  bpf_emit(&b, (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SOCK_SEQPACKET, 1, 0));
  bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm));
  bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
#else
#error "no __NR_socketpair: the G1070 rule would be dropped (Fable's addendum R4)"
#endif

  /* Block bind/listen when net-listen is absent. */
  if (!allow_listen) {
#ifdef __NR_bind
    bpf_deny_nr(&b, __NR_bind, ret_eperm);
#endif
#ifdef __NR_listen
    bpf_deny_nr(&b, __NR_listen, ret_eperm);
#endif
  }

  /* Block connect when net-outbound is absent. */
  if (!allow_outbound) {
#ifdef __NR_connect
    bpf_deny_nr(&b, __NR_connect, ret_eperm);
#endif
  }

  /* Process spawn restrictions when process-spawn is absent. */
  if (!cfg->process_spawn) {
#ifdef __NR_fork
    bpf_deny_nr(&b, __NR_fork, ret_eperm);
#endif
#ifdef __NR_vfork
    bpf_deny_nr(&b, __NR_vfork, ret_eperm);
#endif
#ifdef __NR_execve
    bpf_deny_nr(&b, __NR_execve, ret_eperm);
#endif
#ifdef __NR_execveat
    bpf_deny_nr(&b, __NR_execveat, ret_eperm);
#endif
#ifdef __NR_clone3
    /* Return ENOSYS so glibc/musl pthread_create falls back to clone(CLONE_THREAD). */
    bpf_deny_nr(&b, __NR_clone3, ret_enosys);
#endif
#ifdef __NR_clone
    /* Allow clone ONLY when (arg0 & CLONE_THREAD) != 0. */
    bpf_emit(&b, (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_clone, 0, 4));
    bpf_emit(&b, (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[0])));
    bpf_emit(&b, (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JSET | BPF_K, (uint32_t)CLONE_THREAD, 0, 1));
    bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm));
#endif
  }

  /* [Fable finding 2] Signals reach the host's own process only. Landlock
     scopes signals to the sandbox's domain from ABI 6; below it nothing did,
     and a module with no permission could stop the Runtime or any process of
     the user. The process id is known here, at lockdown. A child that
     `process-spawn` allows inherits this filter with the host's id in it, so
     below ABI 6 it may signal only the host, not itself; from ABI 6 with
     `process-spawn` the Landlock scope alone holds, which lets the children
     of one sandbox signal each other. Group and broadcast targets (0, -1, a
     negative id) are refused: the host could join the Runtime's process
     group first. */
  const uint32_t own_pid = (uint32_t)getpid();
  const uint32_t own_only[] = {own_pid};
  const int confine_signals = abi < 6 || !cfg->process_spawn;
  if (confine_signals) {
#ifdef __NR_kill
    bpf_nr_arg_in(&b, __NR_kill, 0, own_only, 1, ret_eperm);
#endif
#ifdef __NR_tkill
    bpf_nr_arg_in(&b, __NR_tkill, 0, own_only, 1, ret_eperm);
#endif
#ifdef __NR_tgkill
    bpf_nr_arg_in(&b, __NR_tgkill, 0, own_only, 1, ret_eperm);
#endif
#ifdef __NR_rt_sigqueueinfo
    bpf_nr_arg_in(&b, __NR_rt_sigqueueinfo, 0, own_only, 1, ret_eperm);
#endif
#ifdef __NR_rt_tgsigqueueinfo
    bpf_nr_arg_in(&b, __NR_rt_tgsigqueueinfo, 0, own_only, 1, ret_eperm);
#endif
    /* pidfd_send_signal() can then reach only a descriptor of the host itself
       (or, with process-spawn, of its own children). */
    bpf_nr_arg_in(&b, __NR_pidfd_open, 0, own_only, 1, ret_eperm);
  }
  /* Signal-driven I/O names its target too: F_SETOWN to the host or none;
     F_SETOWN_EX (a pointer), FIOSETOWN and SIOCSPGRP refused. Kept at every
     ABI: Landlock's scope covers the signal, not the setting. */
#ifdef __NR_fcntl
  {
    bpf_emit(&b, (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_fcntl, 0, 8));
    bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, LCN_ARG_LO(1)));
    bpf_emit(&b, (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)F_SETOWN_EX, 5, 0));
    bpf_emit(&b, (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)F_SETOWN, 0, 3));
    bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, LCN_ARG_LO(2)));
    bpf_emit(&b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
    bpf_emit(&b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, own_pid, 0, 1));
    bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm));
  }
#endif
  /* prlimit64 changes or reads another process's limits: the host's own only
     (0 is the caller), at every ABI, since Landlock does not scope it. */
#ifdef __NR_prlimit64
  {
    const uint32_t self_ids[] = {0U, own_pid};
    bpf_nr_arg_in(&b, __NR_prlimit64, 0, self_ids, 2, ret_eperm);
  }
#endif

  /* [Fable finding 6; G1136; C2-C1] Terminal input injection through the
     inherited output: TIOCSTI and TIOCLINUX are refused on every descriptor;
     so are FIOSETOWN and SIOCSPGRP, the ioctl forms of F_SETOWN above.
     When `stateless_display` is active (display granted, no fs-write, no
     state_dir), also refuse FS_IOC_SETFLAGS, FS_IOC32_SETFLAGS (64-bit compat
     ioctl accepted by Linux filesystems), and FS_IOC_FSSETXATTR in the SINGLE
     __NR_ioctl rule (bpf_nr_arg_deny emits SECCOMP_RET_ALLOW on mismatch). */
  const int stateless_display =
      (cfg->display != 0 && cfg->fs_write_len == 0 &&
       (cfg->state_dir == NULL || cfg->state_dir[0] == '\0'));
#ifdef __NR_ioctl
  {
    const uint32_t bad_ioctls[] = {
        (uint32_t)TIOCSTI, (uint32_t)TIOCLINUX,
        (uint32_t)FIOSETOWN, (uint32_t)SIOCSPGRP,
        (uint32_t)FS_IOC_SETFLAGS, (uint32_t)FS_IOC32_SETFLAGS,
        (uint32_t)FS_IOC_FSSETXATTR,
    };
    const int n_bad_ioctls = stateless_display ? 7 : 4;
    bpf_nr_arg_deny(&b, __NR_ioctl, 1, bad_ioctls, n_bad_ioctls, ret_eperm);
  }
#else
#error "no __NR_ioctl: the ioctl seccomp rule would be dropped (C2-C1)"
#endif

  /* [Fable finding 4] Landlock has no right for a file's mode, owner,
     extended attributes or times, so their path forms are refused everywhere,
     the state directory included. The descriptor forms (fchmod, fchown,
     fsetxattr, fremovexattr, futimens) stay: they need a descriptor that
     Landlock let the module open. Reading metadata (stat, access, getxattr,
     readlink, statfs) and inotify stay open: docs/PERMISSIONS.md. */
#ifdef __NR_chmod
  bpf_deny_nr(&b, __NR_chmod, ret_eperm);
#endif
#ifdef __NR_fchmodat
  bpf_deny_nr(&b, __NR_fchmodat, ret_eperm);
#endif
  bpf_deny_nr(&b, __NR_fchmodat2, ret_eperm);
#ifdef __NR_chown
  bpf_deny_nr(&b, __NR_chown, ret_eperm);
#endif
#ifdef __NR_lchown
  bpf_deny_nr(&b, __NR_lchown, ret_eperm);
#endif
#ifdef __NR_fchownat
  bpf_deny_nr(&b, __NR_fchownat, ret_eperm);
#endif
#ifdef __NR_setxattr
  bpf_deny_nr(&b, __NR_setxattr, ret_eperm);
#endif
#ifdef __NR_lsetxattr
  bpf_deny_nr(&b, __NR_lsetxattr, ret_eperm);
#endif
#ifdef __NR_removexattr
  bpf_deny_nr(&b, __NR_removexattr, ret_eperm);
#endif
#ifdef __NR_lremovexattr
  bpf_deny_nr(&b, __NR_lremovexattr, ret_eperm);
#endif
  bpf_deny_nr(&b, __NR_setxattrat, ret_eperm);
  bpf_deny_nr(&b, __NR_removexattrat, ret_eperm);
  /* [G996] The path form of the inode's fs attributes (Linux 6.17), named in
     Fable's Track B fixes review, finding 4. */
  bpf_deny_nr(&b, __NR_file_setattr, ret_eperm);
#ifdef __NR_utime
  bpf_deny_nr(&b, __NR_utime, ret_eperm);
#endif
#ifdef __NR_utimes
  bpf_deny_nr(&b, __NR_utimes, ret_eperm);
#endif
#ifdef __NR_futimesat
  bpf_deny_nr(&b, __NR_futimesat, ret_eperm);
#endif
#ifndef __NR_fchmod
#error "no __NR_fchmod: the G1136 stateless-display rule would be dropped (C2-C1)"
#endif
#ifndef __NR_fchown
#error "no __NR_fchown: the G1136 stateless-display rule would be dropped (C2-C1)"
#endif
#ifndef __NR_fsetxattr
#error "no __NR_fsetxattr: the G1136 stateless-display rule would be dropped (C2-C1)"
#endif
#ifndef __NR_fremovexattr
#error "no __NR_fremovexattr: the G1136 stateless-display rule would be dropped (C2-C1)"
#endif
#ifndef __NR_utimensat
#error "no __NR_utimensat: the G1136 stateless-display rule would be dropped (C2-C1)"
#endif
  if (stateless_display) {
    /* [G1136; C2-C1] Stateless display sandbox (no fs-write, no state_dir):
       refuse descriptor-form inode metadata writes on read-only descriptors
       (including picked files passed over a host channel). */
    bpf_deny_nr(&b, __NR_fchmod, ret_eperm);
    bpf_deny_nr(&b, __NR_fchown, ret_eperm);
    bpf_deny_nr(&b, __NR_fsetxattr, ret_eperm);
    bpf_deny_nr(&b, __NR_fremovexattr, ret_eperm);
    bpf_deny_nr(&b, __NR_utimensat, ret_eperm);
  } else {
    /* utimensat(fd, NULL, ...) is futimens(): allowed. Any path is refused. */
    bpf_emit(&b, (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_utimensat, 0, 6));
    bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, LCN_ARG_LO(1)));
    bpf_emit(&b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3));
    bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, LCN_ARG_HI(1)));
    bpf_emit(&b, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1));
    bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm));
  }
  /* Always-blocked dangerous syscalls. */
#ifdef __NR_ptrace
  bpf_deny_nr(&b, __NR_ptrace, ret_eperm);
#endif
#ifdef __NR_process_vm_readv
  bpf_deny_nr(&b, __NR_process_vm_readv, ret_eperm);
#endif
#ifdef __NR_process_vm_writev
  bpf_deny_nr(&b, __NR_process_vm_writev, ret_eperm);
#endif
#ifdef __NR_mount
  bpf_deny_nr(&b, __NR_mount, ret_eperm);
#endif
#ifdef __NR_umount2
  bpf_deny_nr(&b, __NR_umount2, ret_eperm);
#endif
#ifdef __NR_pivot_root
  bpf_deny_nr(&b, __NR_pivot_root, ret_eperm);
#endif
#ifdef __NR_chroot
  bpf_deny_nr(&b, __NR_chroot, ret_eperm);
#endif
#ifdef __NR_unshare
  bpf_deny_nr(&b, __NR_unshare, ret_eperm);
#endif
#ifdef __NR_setns
  bpf_deny_nr(&b, __NR_setns, ret_eperm);
#endif
#ifdef __NR_bpf
  bpf_deny_nr(&b, __NR_bpf, ret_eperm);
#endif
#ifdef __NR_io_uring_setup
  bpf_deny_nr(&b, __NR_io_uring_setup, ret_eperm);
#endif
#ifdef __NR_io_uring_enter
  bpf_deny_nr(&b, __NR_io_uring_enter, ret_eperm);
#endif
#ifdef __NR_io_uring_register
  bpf_deny_nr(&b, __NR_io_uring_register, ret_eperm);
#endif
#ifdef __NR_perf_event_open
  bpf_deny_nr(&b, __NR_perf_event_open, ret_eperm);
#endif
#ifdef __NR_kexec_load
  bpf_deny_nr(&b, __NR_kexec_load, ret_eperm);
#endif
#ifdef __NR_kexec_file_load
  bpf_deny_nr(&b, __NR_kexec_file_load, ret_eperm);
#endif
#ifdef __NR_init_module
  bpf_deny_nr(&b, __NR_init_module, ret_eperm);
#endif
#ifdef __NR_finit_module
  bpf_deny_nr(&b, __NR_finit_module, ret_eperm);
#endif
#ifdef __NR_delete_module
  bpf_deny_nr(&b, __NR_delete_module, ret_eperm);
#endif
#ifdef __NR_keyctl
  bpf_deny_nr(&b, __NR_keyctl, ret_eperm);
#endif
#ifdef __NR_add_key
  bpf_deny_nr(&b, __NR_add_key, ret_eperm);
#endif
#ifdef __NR_request_key
  bpf_deny_nr(&b, __NR_request_key, ret_eperm);
#endif
#ifdef __NR_userfaultfd
  bpf_deny_nr(&b, __NR_userfaultfd, ret_eperm);
#endif
#ifdef __NR_open_by_handle_at
  bpf_deny_nr(&b, __NR_open_by_handle_at, ret_eperm);
#endif
#ifdef __NR_personality
  bpf_deny_nr(&b, __NR_personality, ret_eperm);
#endif
#ifdef __NR_reboot
  bpf_deny_nr(&b, __NR_reboot, ret_eperm);
#endif
#ifdef __NR_swapon
  bpf_deny_nr(&b, __NR_swapon, ret_eperm);
#endif
#ifdef __NR_swapoff
  bpf_deny_nr(&b, __NR_swapoff, ret_eperm);
#endif
#ifdef __NR_syslog
  bpf_deny_nr(&b, __NR_syslog, ret_eperm);
#endif
#ifdef __NR_acct
  bpf_deny_nr(&b, __NR_acct, ret_eperm);
#endif
#ifdef __NR_quotactl
  bpf_deny_nr(&b, __NR_quotactl, ret_eperm);
#endif

  bpf_emit(&b, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

  if (b.overflow) {
    set_err(errbuf, errcap, "seccomp BPF program overflow");
    return -1;
  }

  struct sock_fprog prog;
  prog.len = (unsigned short)b.len;
  prog.filter = b.insns;

#ifdef SYS_seccomp
  if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) {
    set_err_errno(errbuf, errcap, "seccomp(SECCOMP_SET_MODE_FILTER)", errno);
    return -1;
  }
#else
  if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
    set_err_errno(errbuf, errcap, "prctl(PR_SET_SECCOMP)", errno);
    return -1;
  }
#endif
  return 0;
#endif
}

static int self_maps_nix_store(void) {
  FILE *f = fopen("/proc/self/maps", "r");
  if (!f) return 0;
  char line[512];
  int found = 0;
  while (fgets(line, sizeof line, f)) {
    if (strstr(line, "/nix/store/") != NULL) {
      found = 1;
      break;
    }
  }
  fclose(f);
  return found;
}

static int path_is_subpath(const char *child, const char *parent) {
  if (!child || !parent || !child[0] || !parent[0]) return 0;
  if (strcmp(parent, "/") == 0) return child[0] == '/';
  size_t plen = strlen(parent);
  if (strncmp(child, parent, plen) != 0) return 0;
  return child[plen] == '\0' || child[plen] == '/';
}

static int paths_overlap(const char *a, const char *b) {
  return path_is_subpath(a, b) || path_is_subpath(b, a);
}

int lcn_sandbox_linux_apply(const lcn_sandbox_linux_cfg_t *cfg,
                            char *errbuf, int errcap) {
  if (!cfg || !cfg->artifact_path || !cfg->artifact_path[0]) {
    set_err(errbuf, errcap, "missing sandbox configuration or artifact path");
    return -1;
  }

  int abi = lcn_sandbox_linux_probe();
  if (lcn_sandbox_linux_abi_check(abi, errbuf, errcap) != 0) return -1;

  /* [B-C6 / Q7 / CAP-0084] Fail closed on constraints Linux cannot enforce. */
  if (cfg->max_memory_bytes > 0) {
    set_err(errbuf, errcap, "max_memory_bytes is not enforceable on Linux without cgroup v2");
    return -1;
  }
  if (cfg->max_processes > 0) {
    set_err(errbuf, errcap, "max_processes is not enforceable on Linux (RLIMIT_NPROC is per-UID)");
    return -1;
  }
  if (cfg->max_open_files > 0 && cfg->max_open_files < 128) {
    set_err(errbuf, errcap, "max_open_files must be at least 128");
    return -1;
  }
  if (cfg->net_outbound_scope == 1 || cfg->net_listen_scope == 1) {
    set_err(errbuf, errcap, "network scope 'loopback' is not enforceable by Linux Landlock");
    return -1;
  }
  if ((cfg->net_outbound_tcp_ports_len > 0 || cfg->net_listen_tcp_ports_len > 0) &&
      abi < 4) {
    set_err(errbuf, errcap, "tcp_ports requires Linux Landlock ABI >= 4");
    return -1;
  }
  if (cfg->net_listen_udp && !cfg->net_outbound_udp) {
    set_err(errbuf, errcap,
            "net-listen UDP without net-outbound UDP is not enforceable on Linux");
    return -1;
  }
  if (cfg->net_outbound_udp && cfg->net_listen_tcp && !cfg->net_listen_udp) {
    set_err(errbuf, errcap,
            "net-outbound UDP with TCP-only net-listen is not enforceable on Linux");
    return -1;
  }
  if (abi < 4 && (cfg->net_outbound_tcp != cfg->net_listen_tcp) &&
      (cfg->net_outbound_udp || cfg->net_listen_udp)) {
    set_err(errbuf, errcap,
            "asymmetric TCP direction with UDP requires Linux Landlock ABI >= 4");
    return -1;
  }

  /* W^X defense-in-depth: Landlock rights are additive, so granting EXECUTE on
     fs-read when process-spawn is enabled must fail closed if any canonical
     fs-read path equals or encloses state_dir or any canonical fs-write path. */
  if (cfg->process_spawn && cfg->fs_read_len > 0) {
    char state_real[PATH_MAX];
    state_real[0] = '\0';
    if (cfg->state_dir && cfg->state_dir[0]) {
      if (!realpath(cfg->state_dir, state_real)) {
        set_err_errno(errbuf, errcap, "realpath(state_dir)", errno);
        return -1;
      }
    }
    for (int i = 0; i < cfg->fs_read_len; i++) {
      char r_real[PATH_MAX];
      if (!cfg->fs_read[i] || !realpath(cfg->fs_read[i], r_real)) {
        set_err_errno(errbuf, errcap, "realpath(fs_read)", errno);
        return -1;
      }
      if (state_real[0] && path_is_subpath(state_real, r_real)) {
        set_err(errbuf, errcap,
                "process-spawn with fs-read enclosing state_dir violates W^X");
        return -1;
      }
      for (int j = 0; j < cfg->fs_write_len; j++) {
        char w_real[PATH_MAX];
        if (!cfg->fs_write[j] || !realpath(cfg->fs_write[j], w_real)) {
          set_err_errno(errbuf, errcap, "realpath(fs_write)", errno);
          return -1;
        }
        if (path_is_subpath(w_real, r_real)) {
          set_err(errbuf, errcap,
                  "process-spawn with fs-read enclosing fs-write violates W^X");
          return -1;
        }
      }
    }
  }

  /* 1. Apply POSIX rlimits before NO_NEW_PRIVS/seccomp. */
  if (cfg->max_open_files > 0) {
    if (apply_rlimit(RLIMIT_NOFILE, cfg->max_open_files, "RLIMIT_NOFILE",
                     errbuf, errcap) != 0) {
      return -1;
    }
  }
  if (cfg->max_file_size_bytes > 0) {
    if (apply_rlimit(RLIMIT_FSIZE, cfg->max_file_size_bytes, "RLIMIT_FSIZE",
                     errbuf, errcap) != 0) {
      return -1;
    }
  }
  if (cfg->max_cpu_seconds > 0) {
    if (apply_rlimit(RLIMIT_CPU, cfg->max_cpu_seconds, "RLIMIT_CPU",
                     errbuf, errcap) != 0) {
      return -1;
    }
  }

  /* 2. Build Landlock ruleset for detected ABI. */
  uint64_t handled_fs =
      LCN_LL_FS_EXECUTE | LCN_LL_FS_WRITE_FILE | LCN_LL_FS_READ_FILE |
      LCN_LL_FS_READ_DIR | LCN_LL_FS_REMOVE_DIR | LCN_LL_FS_REMOVE_FILE |
      LCN_LL_FS_MAKE_CHAR | LCN_LL_FS_MAKE_DIR | LCN_LL_FS_MAKE_REG |
      LCN_LL_FS_MAKE_SOCK | LCN_LL_FS_MAKE_FIFO | LCN_LL_FS_MAKE_BLOCK |
      LCN_LL_FS_MAKE_SYM;
  /* [G996] apply refuses below LCN_SANDBOX_LINUX_MIN_ABI (3), so REFER (ABI 2)
     and TRUNCATE (ABI 3) are always handled. */
  handled_fs |= LCN_LL_FS_REFER | LCN_LL_FS_TRUNCATE;
  if (abi >= 5) handled_fs |= LCN_LL_FS_IOCTL_DEV;

  uint64_t handled_net = 0;
  if (abi >= 4) {
    if (!cfg->net_outbound_tcp || cfg->net_outbound_tcp_ports_len > 0) {
      handled_net |= LCN_LL_NET_CONNECT_TCP;
    }
    if (!cfg->net_listen_tcp || cfg->net_listen_tcp_ports_len > 0) {
      handled_net |= LCN_LL_NET_BIND_TCP;
    }
  }

  uint64_t scoped = 0;
  if (abi >= 6) {
    /* [B-C1] Restrict abstract UNIX sockets and cross-sandbox signals. */
    scoped = LCN_LL_SCOPE_ABSTRACT_UNIX_SOCKET | LCN_LL_SCOPE_SIGNAL;
  }

  struct lcn_ll_ruleset_attr attr;
  memset(&attr, 0, sizeof attr);
  attr.handled_access_fs = handled_fs;
  attr.handled_access_net = handled_net;
  attr.scoped = scoped;

  size_t attr_size;
  if (abi >= 6) {
    attr_size = sizeof(struct lcn_ll_ruleset_attr);
  } else if (abi >= 4) {
    attr_size = offsetof(struct lcn_ll_ruleset_attr, scoped);
  } else {
    attr_size = offsetof(struct lcn_ll_ruleset_attr, handled_access_net);
  }

  int rs = (int)syscall(LCN_SYS_landlock_create_ruleset, &attr, attr_size,
                        (uint32_t)0);
  if (rs < 0) {
    set_err_errno(errbuf, errcap, "landlock_create_ruleset", errno);
    return -1;
  }

  const uint64_t acc_rx = LCN_LL_FS_READ_FILE | LCN_LL_FS_READ_DIR | LCN_LL_FS_EXECUTE;
  const uint64_t acc_ro = LCN_LL_FS_READ_FILE | LCN_LL_FS_READ_DIR;
  const uint64_t acc_rw_noexec =
      LCN_LL_FS_READ_FILE | LCN_LL_FS_READ_DIR | LCN_LL_FS_WRITE_FILE |
      LCN_LL_FS_REMOVE_DIR | LCN_LL_FS_REMOVE_FILE | LCN_LL_FS_MAKE_DIR |
      LCN_LL_FS_MAKE_REG | LCN_LL_FS_MAKE_FIFO | LCN_LL_FS_MAKE_SYM |
      LCN_LL_FS_REFER | LCN_LL_FS_TRUNCATE;

  /* Staged artifact directory (RX). */
  char art_dir[PATH_MAX];
  if (parent_dir_of(cfg->artifact_path, art_dir, sizeof art_dir) != 0) {
    close(rs);
    set_err(errbuf, errcap, "cannot resolve staged artifact directory");
    return -1;
  }
  if (add_ll_path(rs, art_dir, acc_rx, handled_fs, 1, 0, errbuf, errcap) != 0) {
    close(rs);
    return -1;
  }

  /* OS shared library directories (best-effort if absent on distro). */
  const char *sys_rx[] = {"/lib", "/lib64", "/usr/lib", "/usr/lib64", "/etc/ld.so.cache"};
  for (size_t i = 0; i < sizeof(sys_rx) / sizeof(sys_rx[0]); i++) {
    if (add_ll_path(rs, sys_rx[i], acc_rx, handled_fs, 0, 0, errbuf, errcap) != 0) {
      close(rs);
      return -1;
    }
  }

  /* Allow /nix/store RX when host binary or artifact lives under /nix/store. */
  char self_exe[PATH_MAX];
  ssize_t self_len = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
  if (self_len > 0) {
    self_exe[self_len] = '\0';
  } else {
    self_exe[0] = '\0';
  }
  if (strncmp(art_dir, "/nix/store/", 11) == 0 ||
      strncmp(self_exe, "/nix/store/", 11) == 0 ||
      self_maps_nix_store()) {
    if (add_ll_path(rs, "/nix/store", acc_rx, handled_fs, 0, 0, errbuf, errcap) != 0) {
      close(rs);
      return -1;
    }
  }

  /* Assigned state_dir (RW + create/remove/truncate/refer, NO EXECUTE, NO CHAR/BLOCK/SOCK). */
  if (cfg->state_dir && cfg->state_dir[0]) {
    if (add_ll_path(rs, cfg->state_dir, acc_rw_noexec, handled_fs, 1, 0,
                    errbuf, errcap) != 0) {
      close(rs);
      return -1;
    }
  }

  /* Minimal /dev and /proc/self entries for libc/allocators/sanitizers. */
  if (add_ll_path(rs, "/dev/null",
                  LCN_LL_FS_READ_FILE | LCN_LL_FS_WRITE_FILE | LCN_LL_FS_TRUNCATE,
                  handled_fs, 0, 0, errbuf, errcap) != 0) {
    close(rs);
    return -1;
  }
  const char *dev_ro[] = {
      "/dev/urandom", "/dev/zero",
      "/proc/self/maps", "/proc/self/stat", "/proc/self/statm", "/proc/self/exe"};
  for (size_t i = 0; i < sizeof(dev_ro) / sizeof(dev_ro[0]); i++) {
    if (add_ll_path(rs, dev_ro[i], acc_ro, handled_fs, 0, 0, errbuf, errcap) != 0) {
      close(rs);
      return -1;
    }
  }

  /* DNS and TLS CA roots ONLY when net-outbound with scope == "any" is granted. */
  if ((cfg->net_outbound_tcp || cfg->net_outbound_udp) &&
      cfg->net_outbound_scope == 2) {
    const char *net_ro[] = {
        "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf",
        "/etc/ssl/certs", "/etc/ca-certificates"};
    for (size_t i = 0; i < sizeof(net_ro) / sizeof(net_ro[0]); i++) {
      if (add_ll_path(rs, net_ro[i], acc_ro, handled_fs, 0, 0, errbuf, errcap) != 0) {
        close(rs);
        return -1;
      }
    }
  }

  /* Explicit fs-read grants (required; fail-closed). Grant EXECUTE when
     process-spawn is enabled (W^X overlap with state_dir/fs-write already
     refused above). */
  const uint64_t fs_read_acc = cfg->process_spawn ? acc_rx : acc_ro;
  for (int i = 0; i < cfg->fs_read_len; i++) {
    if (add_ll_path(rs, cfg->fs_read[i], fs_read_acc, handled_fs, 1, 1, errbuf, errcap) != 0) {
      close(rs);
      return -1;
    }
  }

  /* Explicit fs-write grants (required; fail-closed; NO EXECUTE). */
  for (int i = 0; i < cfg->fs_write_len; i++) {
    if (add_ll_path(rs, cfg->fs_write[i], acc_rw_noexec, handled_fs, 1, 1,
                    errbuf, errcap) != 0) {
      close(rs);
      return -1;
    }
  }

  /* [G1117] The host program's own read-only paths: read, never EXECUTE (a
     library maps from them: Landlock checks execute only at execve, G1061),
     held to a grant's canonical form. */
  for (int i = 0; i < cfg->extra_read_len; i++) {
    if (add_ll_path(rs, cfg->extra_read[i], acc_ro, handled_fs, 1, 1, errbuf, errcap) != 0) {
      close(rs);
      return -1;
    }
  }

  /* [G1133; C2-C3; PM l.1181-1190] Packaged resource folder: read-only,
     NEVER execute (even when process_spawn is enabled), disjoint from art_dir,
     host_dir, state_dir, fs_write, and extra_read. */
  if (cfg->resource_dir && cfg->resource_dir[0]) {
    char res_real[PATH_MAX];
    if (cfg->resource_dir[0] != '/' || strcmp(cfg->resource_dir, "/") == 0 ||
        !realpath(cfg->resource_dir, res_real) ||
        strcmp(res_real, cfg->resource_dir) != 0) {
      close(rs);
      set_err(errbuf, errcap,
              "the resource folder is invalid or not canonical");
      return -1;
    }
    if (paths_overlap(res_real, art_dir)) {
      close(rs);
      set_err(errbuf, errcap,
              "the resource folder overlaps the staged artifact directory");
      return -1;
    }
    char host_dir[PATH_MAX];
    host_dir[0] = '\0';
    if (self_exe[0] && parent_dir_of(self_exe, host_dir, sizeof host_dir) == 0) {
      if (paths_overlap(res_real, host_dir)) {
        close(rs);
        set_err(errbuf, errcap,
                "the resource folder overlaps the host executable directory");
        return -1;
      }
    }
    if (cfg->state_dir && cfg->state_dir[0]) {
      char sd_real[PATH_MAX];
      if (!realpath(cfg->state_dir, sd_real)) {
        close(rs);
        set_err_errno(errbuf, errcap, "realpath(state_dir)", errno);
        return -1;
      }
      if (paths_overlap(res_real, sd_real)) {
        close(rs);
        set_err(errbuf, errcap,
                "the resource folder overlaps the state directory");
        return -1;
      }
    }
    for (int i = 0; i < cfg->fs_write_len; i++) {
      char w_real[PATH_MAX];
      if (!cfg->fs_write[i] || !realpath(cfg->fs_write[i], w_real)) {
        close(rs);
        set_err_errno(errbuf, errcap, "realpath(fs_write)", errno);
        return -1;
      }
      if (paths_overlap(res_real, w_real)) {
        close(rs);
        set_err(errbuf, errcap,
                "the resource folder overlaps a writable grant");
        return -1;
      }
    }
    for (int i = 0; i < cfg->extra_read_len; i++) {
      char e_real[PATH_MAX];
      if (!cfg->extra_read[i] || !realpath(cfg->extra_read[i], e_real)) {
        close(rs);
        set_err_errno(errbuf, errcap, "realpath(extra_read)", errno);
        return -1;
      }
      if (paths_overlap(res_real, e_real)) {
        close(rs);
        set_err(errbuf, errcap,
                "the resource folder overlaps a host read-only path");
        return -1;
      }
    }
    if (add_ll_resource_dir(rs, cfg->resource_dir, acc_ro, handled_fs, errbuf, errcap) != 0) {
      close(rs);
      return -1;
    }
  }

  /* [G1135; G1069] Display permission: read-only system font and time-zone
     paths for software rendering (resolved and skipped when absent). */
  if (cfg->display) {
    const char *display_ro[] = {
        "/etc/fonts",
        "/usr/share/fontconfig",
        "/usr/share/fonts",
        "/usr/local/share/fonts",
        "/var/cache/fontconfig",
        "/etc/localtime",
        "/usr/share/zoneinfo",
    };
    for (size_t i = 0; i < sizeof(display_ro) / sizeof(display_ro[0]); i++) {
      if (add_ll_path(rs, display_ro[i], acc_ro, handled_fs, 0, 0, errbuf, errcap) != 0) {
        close(rs);
        return -1;
      }
    }
  }

  /* Landlock ABI v4+ TCP port rules. */
  if (abi >= 4) {
    if (cfg->net_outbound_tcp && cfg->net_outbound_tcp_ports_len > 0) {
      for (int i = 0; i < cfg->net_outbound_tcp_ports_len; i++) {
        if (add_ll_port(rs, cfg->net_outbound_tcp_ports[i],
                        LCN_LL_NET_CONNECT_TCP, errbuf, errcap) != 0) {
          close(rs);
          return -1;
        }
      }
    }
    if (cfg->net_listen_tcp && cfg->net_listen_tcp_ports_len > 0) {
      for (int i = 0; i < cfg->net_listen_tcp_ports_len; i++) {
        if (add_ll_port(rs, cfg->net_listen_tcp_ports[i],
                        LCN_LL_NET_BIND_TCP, errbuf, errcap) != 0) {
          close(rs);
          return -1;
        }
      }
    }
  }

  /* 3. Lock NO_NEW_PRIVS, enforce Landlock, then install seccomp-bpf. */
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    int e = errno;
    close(rs);
    set_err_errno(errbuf, errcap, "prctl(PR_SET_NO_NEW_PRIVS)", e);
    return -1;
  }

  if (syscall(LCN_SYS_landlock_restrict_self, rs, (uint32_t)0) != 0) {
    int e = errno;
    close(rs);
    set_err_errno(errbuf, errcap, "landlock_restrict_self", e);
    return -1;
  }
  close(rs);

  if (install_seccomp(cfg, abi, errbuf, errcap) != 0) {
    return -1;
  }

  return 0;
}
