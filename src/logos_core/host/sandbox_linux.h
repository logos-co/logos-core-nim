/* Linux unprivileged sandbox backend: Landlock LSM + seccomp-bpf + setrlimit.
   Single header imported only by `src/logos_core/sandbox.nim` (`cimports.py`). */

#ifndef LCN_SANDBOX_LINUX_H
#define LCN_SANDBOX_LINUX_H

#include <stdint.h>

typedef struct {
  const char *artifact_path;
  const char *state_dir; /* NULL if none */
  const char *const *fs_read;
  int fs_read_len;
  const char *const *fs_write;
  int fs_write_len;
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

/* Returns detected Landlock ABI version (>= 1) when Landlock + seccomp are
   available on this kernel and architecture, or 0 if unsupported. */
int lcn_sandbox_linux_probe(void);

/* Installs setrlimit, PR_SET_NO_NEW_PRIVS, Landlock FS/Net/Scope rules, and
   seccomp-bpf on the current (single-threaded) process. Returns 0 on success,
   or -1 with a human-readable message in errbuf on failure (fail-closed). */
int lcn_sandbox_linux_apply(const lcn_sandbox_linux_cfg_t *cfg,
                            char *errbuf, int errcap);

#endif /* LCN_SANDBOX_LINUX_H */
