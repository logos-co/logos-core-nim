/* macOS Seatbelt sandbox backend + setrlimit.
   Single header imported only by `src/logos_core/sandbox.nim` (`cimports.py`). */

#ifndef LCN_SANDBOX_DARWIN_H
#define LCN_SANDBOX_DARWIN_H

#include <stdint.h>

typedef struct {
  const char *artifact_path;
  const char *state_dir;    /* NULL if none */
  const char *resource_dir; /* [G1133] NULL if none; canonical dir, RO noexec */
  char *const *fs_read;
  int fs_read_len;
  char *const *fs_write;
  int fs_write_len;
  /* [G1117] The host program's own read-only paths (the sandbox entry's
     extra): file-read* only, each canonical, as a grant is. A library loads
     from them; under process_spawn's global process-exec a program there can
     run, inheriting this sandbox. NULL/0: none. */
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
} lcn_sandbox_darwin_cfg_t;

/* Returns 1 when Seatbelt can be installed (not already inside an outer
   Seatbelt sandbox such as Nix's macOS build sandbox), or 0 otherwise. */
int lcn_sandbox_darwin_probe(void);

/* Installs setrlimit and Seatbelt SBPL on the current (single-threaded)
   process. Returns 0 on success, or -1 with message in errbuf (fail-closed). */
int lcn_sandbox_darwin_apply(const lcn_sandbox_darwin_cfg_t *cfg,
                             char *errbuf, int errcap);

#endif /* LCN_SANDBOX_DARWIN_H */
