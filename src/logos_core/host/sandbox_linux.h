/* Linux unprivileged sandbox backend: Landlock LSM + seccomp-bpf + setrlimit.
   Single header imported only by `src/logos_core/sandbox.nim` (`cimports.py`). */

#ifndef LCN_SANDBOX_LINUX_H
#define LCN_SANDBOX_LINUX_H

#include <stdint.h>

typedef struct {
  const char *artifact_path;
  const char *state_dir;    /* NULL if none */
  const char *resource_dir; /* [G1133] NULL if none; canonical dir, RO noexec */
  int display;              /* [G1135] non-zero when logos-core-nim.display is held */
  char *const *fs_read;
  int fs_read_len;
  char *const *fs_write;
  int fs_write_len;
  /* [G1117] The host program's own read-only paths (the sandbox entry's
     extra): read only, never executable, whatever process_spawn says;
     each canonical, as a grant is. NULL/0: none. */
  char *const *extra_read;
  int extra_read_len;
  int net_outbound_tcp;
  int net_outbound_udp;
  int net_outbound_scope; /* 0=none, 1=loopback, 2=any */
  const uint16_t *net_outbound_tcp_ports;
  int net_outbound_tcp_ports_len;
  int net_listen_tcp;
  int net_listen_udp;
  int net_listen_scope; /* 0=none, 1=loopback, 2=any */
  const uint16_t *net_listen_tcp_ports;
  int net_listen_tcp_ports_len;
  int process_spawn;
  uint16_t max_processes;
  uint64_t max_memory_bytes;
  uint32_t max_open_files;
  uint64_t max_file_size_bytes;
  uint64_t max_cpu_seconds;
} lcn_sandbox_linux_cfg_t;

/* [G996; owner 2026-12-09, "Kernel 6.2+ only"] The lowest Landlock ABI the
   sandbox runs on. Below ABI 3 truncation is not a right Landlock handles, so
   open(path, O_RDONLY | O_TRUNC) empties a file the module may only read: the
   Runtime does not advertise `sandbox` there, and the host refuses to apply. */
#define LCN_SANDBOX_LINUX_MIN_ABI 3

/* The detected Landlock ABI (>= 1) when Landlock and seccomp are available on
   this kernel and architecture, else 0. The raw value: the caller compares it
   with LCN_SANDBOX_LINUX_MIN_ABI (lcn_sandbox_linux_abi_check). */
int lcn_sandbox_linux_probe(void);

/* 0 when `abi` reaches LCN_SANDBOX_LINUX_MIN_ABI; else -1 with the reason in
   errbuf. lcn_sandbox_linux_apply calls it first. */
int lcn_sandbox_linux_abi_check(int abi, char *errbuf, int errcap);

/* Installs setrlimit, PR_SET_NO_NEW_PRIVS, Landlock FS/Net/Scope rules, and
   seccomp-bpf on the current (single-threaded) process. Returns 0 on success,
   or -1 with a human-readable message in errbuf on failure (fail-closed). */
int lcn_sandbox_linux_apply(const lcn_sandbox_linux_cfg_t *cfg,
                            char *errbuf, int errcap);

#endif /* LCN_SANDBOX_LINUX_H */
