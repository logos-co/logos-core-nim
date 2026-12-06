/* Linux unprivileged sandbox backend: setrlimit -> PR_SET_NO_NEW_PRIVS ->
   Landlock LSM (raw syscalls 444/445/446, ABI v1-v6+) -> seccomp-bpf
   (x86_64 and aarch64). Zero external library dependencies.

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
#include <linux/seccomp.h>
#include <sched.h>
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

static int add_ll_path(int ruleset_fd, const char *path, uint64_t access,
                       uint64_t handled_fs, int required,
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
  int fd = open(resolved, O_PATH | O_CLOEXEC);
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
#define LCN_MAX_BPF 256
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

static int install_seccomp(const lcn_sandbox_linux_cfg_t *cfg,
                           char *errbuf, int errcap) {
#if LCN_AUDIT_ARCH == 0
  (void)cfg;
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

int lcn_sandbox_linux_apply(const lcn_sandbox_linux_cfg_t *cfg,
                            char *errbuf, int errcap) {
  if (!cfg || !cfg->artifact_path || !cfg->artifact_path[0]) {
    set_err(errbuf, errcap, "missing sandbox configuration or artifact path");
    return -1;
  }

  int abi = lcn_sandbox_linux_probe();
  if (abi < 1) {
    set_err(errbuf, errcap, "Landlock LSM is unavailable on this kernel");
    return -1;
  }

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
  if (abi >= 2) handled_fs |= LCN_LL_FS_REFER;
  if (abi >= 3) handled_fs |= LCN_LL_FS_TRUNCATE;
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
  if (add_ll_path(rs, art_dir, acc_rx, handled_fs, 1, errbuf, errcap) != 0) {
    close(rs);
    return -1;
  }

  /* OS shared library directories (best-effort if absent on distro). */
  const char *sys_rx[] = {"/lib", "/lib64", "/usr/lib", "/usr/lib64", "/etc/ld.so.cache"};
  for (size_t i = 0; i < sizeof(sys_rx) / sizeof(sys_rx[0]); i++) {
    if (add_ll_path(rs, sys_rx[i], acc_rx, handled_fs, 0, errbuf, errcap) != 0) {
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
    if (add_ll_path(rs, "/nix/store", acc_rx, handled_fs, 0, errbuf, errcap) != 0) {
      close(rs);
      return -1;
    }
  }

  /* Assigned state_dir (RW + create/remove/truncate/refer, NO EXECUTE, NO CHAR/BLOCK/SOCK). */
  if (cfg->state_dir && cfg->state_dir[0]) {
    if (add_ll_path(rs, cfg->state_dir, acc_rw_noexec, handled_fs, 1,
                    errbuf, errcap) != 0) {
      close(rs);
      return -1;
    }
  }

  /* Minimal /dev and /proc/self entries for libc/allocators/sanitizers. */
  if (add_ll_path(rs, "/dev/null",
                  LCN_LL_FS_READ_FILE | LCN_LL_FS_WRITE_FILE | LCN_LL_FS_TRUNCATE,
                  handled_fs, 0, errbuf, errcap) != 0) {
    close(rs);
    return -1;
  }
  const char *dev_ro[] = {
      "/dev/urandom", "/dev/zero",
      "/proc/self/maps", "/proc/self/stat", "/proc/self/statm", "/proc/self/exe"};
  for (size_t i = 0; i < sizeof(dev_ro) / sizeof(dev_ro[0]); i++) {
    if (add_ll_path(rs, dev_ro[i], acc_ro, handled_fs, 0, errbuf, errcap) != 0) {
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
      if (add_ll_path(rs, net_ro[i], acc_ro, handled_fs, 0, errbuf, errcap) != 0) {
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
    if (add_ll_path(rs, cfg->fs_read[i], fs_read_acc, handled_fs, 1, errbuf, errcap) != 0) {
      close(rs);
      return -1;
    }
  }

  /* Explicit fs-write grants (required; fail-closed; NO EXECUTE). */
  for (int i = 0; i < cfg->fs_write_len; i++) {
    if (add_ll_path(rs, cfg->fs_write[i], acc_rw_noexec, handled_fs, 1,
                    errbuf, errcap) != 0) {
      close(rs);
      return -1;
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

  if (install_seccomp(cfg, errbuf, errcap) != 0) {
    return -1;
  }

  return 0;
}
