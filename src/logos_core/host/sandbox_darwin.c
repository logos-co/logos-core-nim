/* macOS Seatbelt sandbox backend (sandbox_init + setrlimit).
   - Startup probe via sandbox_check(getpid(), NULL, SANDBOX_FILTER_NONE):
     returns 0 (unsupported) inside Nix's outer macOS build sandbox because XNU
     forbids nested Seatbelt profiles (fail-closed -> Loader omits `sandbox`).
   - Canonicalizes all granted paths with realpath() (B-C5: /var -> /private/var,
     /tmp -> /private/tmp) and rejects SBPL-unsafe path characters.
   - Blocks AF_UNIX connect/bind (B-C1), process-fork/process-exec unless
     process-spawn, and enforces protocols + scope ("loopback"/"any") + tcp_ports.
   - Must be called while the Module Host is strictly single-threaded (B-C2). */

#include "sandbox_darwin.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <sandbox.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

/* Private-but-stable libSystem symbol used to detect nested Seatbelt (e.g. Nix). */
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);
#ifndef SANDBOX_FILTER_NONE
#define SANDBOX_FILTER_NONE 0
#endif

static void set_err(char *buf, int cap, const char *msg) {
  if (!buf || cap <= 0) return;
  snprintf(buf, (size_t)cap, "%s", msg ? msg : "sandbox error");
}

static void set_err_errno(char *buf, int cap, const char *what, int err) {
  if (!buf || cap <= 0) return;
  snprintf(buf, (size_t)cap, "%s: %s (errno=%d)", what, strerror(err), err);
}

int lcn_sandbox_darwin_probe(void) {
  int r = sandbox_check(getpid(), NULL, SANDBOX_FILTER_NONE);
  return (r == 0) ? 1 : 0;
}

typedef struct {
  char *data;
  size_t len;
  size_t cap;
  int oom;
} sbpl_buf_t;

static void sb_appendf(sbpl_buf_t *b, const char *fmt, ...) {
  if (b->oom) return;
  va_list ap;
  va_start(ap, fmt);
  int need = vsnprintf(NULL, 0, fmt, ap);
  va_end(ap);
  if (need < 0) {
    b->oom = 1;
    return;
  }
  size_t req = b->len + (size_t)need + 1;
  if (req > b->cap) {
    size_t ncap = b->cap ? b->cap * 2 : 4096;
    while (ncap < req) ncap *= 2;
    char *nd = (char *)realloc(b->data, ncap);
    if (!nd) {
      b->oom = 1;
      return;
    }
    b->data = nd;
    b->cap = ncap;
  }
  va_start(ap, fmt);
  vsnprintf(b->data + b->len, (size_t)need + 1, fmt, ap);
  va_end(ap);
  b->len += (size_t)need;
}

static void sb_append_quoted(sbpl_buf_t *b, const char *s) {
  /* Emit an SBPL double-quoted string with \ and " escaped. */
  sb_appendf(b, "\"");
  if (s) {
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
      if (*p == '\\' || *p == '"') {
        sb_appendf(b, "\\%c", (char)*p);
      } else {
        sb_appendf(b, "%c", (char)*p);
      }
    }
  }
  sb_appendf(b, "\"");
}

static void sb_append_subpath(sbpl_buf_t *b, const char *prefix, const char *path,
                              const char *suffix) {
  sb_appendf(b, "%s(subpath ", prefix);
  sb_append_quoted(b, path);
  sb_appendf(b, ")%s", suffix);
}

static void sb_append_subpath_and_literal(sbpl_buf_t *b, const char *prefix,
                                          const char *path, const char *suffix) {
  sb_appendf(b, "%s(subpath ", prefix);
  sb_append_quoted(b, path);
  sb_appendf(b, ") (literal ");
  sb_append_quoted(b, path);
  sb_appendf(b, ")%s", suffix);
}

static int path_safe_for_sbpl(const char *p) {
  if (!p || p[0] != '/') return 0;
  for (const unsigned char *s = (const unsigned char *)p; *s; s++) {
    if (*s < 0x20 || *s == 0x7f) return 0;
  }
  return 1;
}

static int resolve_path(const char *in, char *out, char *errbuf, int errcap) {
  if (!in || !in[0]) {
    set_err(errbuf, errcap, "empty sandbox path");
    return -1;
  }
  if (!realpath(in, out)) {
    set_err_errno(errbuf, errcap, "seatbelt realpath", errno);
    return -1;
  }
  if (!path_safe_for_sbpl(out)) {
    set_err(errbuf, errcap, "sandbox path contains characters disallowed in SBPL");
    return -1;
  }
  return 0;
}

/* [Fable finding 5] An operator's grant (`fs-read`, `fs-write`) must be its
   own canonical form: no symbolic link on it, as the Runtime found when it
   compiled the policy. The profile then names the path the module reaches,
   and Seatbelt checks each access against the resolved path, so a link put
   there later leads outside the grant. On macOS an operator writes
   `/private/var/...`, not `/var/...`. The message names no path: it reaches
   the Loader's error (LOADER §10). */
static int resolve_grant(const char *in, char *out, char *errbuf, int errcap) {
  if (resolve_path(in, out, errbuf, errcap) != 0) return -1;
  if (strcmp(in, out) != 0) {
    set_err(errbuf, errcap,
            "a granted path is not canonical (a symbolic link is on it)");
    return -1;
  }
  return 0;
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

/* [G1133; C2-C3; PM l.1181-1190] Verify resource_dir is canonical, non-root,
   opened O_NOFOLLOW, F_GETPATH-verified, and strictly a directory (S_ISDIR). */
static int resolve_resource_dir(const char *in, char *out, char *errbuf, int errcap) {
  if (!in || in[0] != '/' || strcmp(in, "/") == 0) {
    set_err(errbuf, errcap, "the resource folder is invalid");
    return -1;
  }
  if (!realpath(in, out)) {
    set_err_errno(errbuf, errcap, "the resource folder cannot be resolved", errno);
    return -1;
  }
  if (strcmp(in, out) != 0) {
    set_err(errbuf, errcap,
            "the resource folder is not canonical (a symbolic link is on it)");
    return -1;
  }
  if (!path_safe_for_sbpl(out)) {
    set_err(errbuf, errcap, "the resource folder contains characters disallowed in SBPL");
    return -1;
  }
  int fd = open(out, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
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
  char actual[PATH_MAX];
  if (fcntl(fd, F_GETPATH, actual) != 0) {
    int e = errno;
    close(fd);
    set_err_errno(errbuf, errcap, "the resource folder cannot be verified", e);
    return -1;
  }
  close(fd);
  if (S_ISLNK(st.st_mode) || strcmp(actual, in) != 0) {
    set_err(errbuf, errcap,
            "the resource folder is not canonical (a symbolic link is on it)");
    return -1;
  }
  if (!S_ISDIR(st.st_mode)) {
    set_err(errbuf, errcap, "the resource folder is not a directory");
    return -1;
  }
  return 0;
}

static int parent_dir_of(const char *in, char *out, char *errbuf, int errcap) {
  char resolved[PATH_MAX];
  if (resolve_path(in, resolved, errbuf, errcap) != 0) return -1;
  char *slash = strrchr(resolved, '/');
  if (!slash) {
    set_err(errbuf, errcap, "invalid resolved path");
    return -1;
  }
  if (slash == resolved) {
    out[0] = '/';
    out[1] = '\0';
    return 0;
  }
  *slash = '\0';
  strcpy(out, resolved);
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

int lcn_sandbox_darwin_apply(const lcn_sandbox_darwin_cfg_t *cfg,
                             char *errbuf, int errcap) {
  if (!cfg || !cfg->artifact_path || !cfg->artifact_path[0]) {
    set_err(errbuf, errcap, "missing sandbox configuration or artifact path");
    return -1;
  }
  if (!lcn_sandbox_darwin_probe()) {
    set_err(errbuf, errcap, "Seatbelt is unavailable (already inside an outer sandbox)");
    return -1;
  }

  /* [B-C6 / Q7] Fail closed on constraints macOS cannot enforce per-sandbox. */
  if (cfg->max_memory_bytes > 0) {
    set_err(errbuf, errcap, "max_memory_bytes is not enforceable on macOS");
    return -1;
  }
  if (cfg->max_processes > 0) {
    set_err(errbuf, errcap, "max_processes is not enforceable on macOS (RLIMIT_NPROC is per-UID)");
    return -1;
  }
  if (cfg->max_open_files > 0 && cfg->max_open_files < 128) {
    set_err(errbuf, errcap, "max_open_files must be at least 128");
    return -1;
  }

  /* 1. Apply POSIX rlimits. */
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

  /* 2. Resolve canonical artifact dir, executable path, and state_dir. */
  char art_dir[PATH_MAX];
  if (parent_dir_of(cfg->artifact_path, art_dir, errbuf, errcap) != 0) {
    return -1;
  }

  char state_real[PATH_MAX];
  state_real[0] = '\0';
  if (cfg->state_dir && cfg->state_dir[0]) {
    if (resolve_path(cfg->state_dir, state_real, errbuf, errcap) != 0) {
      return -1;
    }
  }

  char exe_raw[PATH_MAX];
  char exe_real[PATH_MAX];
  char host_dir[PATH_MAX];
  exe_real[0] = '\0';
  host_dir[0] = '\0';
  uint32_t exe_sz = (uint32_t)sizeof(exe_raw);
  if (_NSGetExecutablePath(exe_raw, &exe_sz) == 0) {
    if (!realpath(exe_raw, exe_real)) {
      exe_real[0] = '\0';
    } else if (parent_dir_of(exe_real, host_dir, errbuf, errcap) != 0) {
      host_dir[0] = '\0';
    }
  }

  /* [G1133; C2-C3] Validate packaged resource_dir (canonical, non-root,
     S_ISDIR, disjoint from art_dir, host_dir, state_dir). Disjointness against
     fs_write and extra_read is checked as those arrays are resolved below. */
  char resource_real[PATH_MAX];
  resource_real[0] = '\0';
  if (cfg->resource_dir && cfg->resource_dir[0]) {
    if (resolve_resource_dir(cfg->resource_dir, resource_real, errbuf, errcap) != 0) {
      return -1;
    }
    if (paths_overlap(resource_real, art_dir)) {
      set_err(errbuf, errcap,
              "the resource folder overlaps the staged artifact directory");
      return -1;
    }
    if (host_dir[0] && paths_overlap(resource_real, host_dir)) {
      set_err(errbuf, errcap,
              "the resource folder overlaps the host executable directory");
      return -1;
    }
    if (state_real[0] && paths_overlap(resource_real, state_real)) {
      set_err(errbuf, errcap,
              "the resource folder overlaps the state directory");
      return -1;
    }
  }

  /* 3. Build SBPL profile. */
  sbpl_buf_t sb;
  memset(&sb, 0, sizeof sb);

  sb_appendf(&sb,
             "(version 1)\n"
             "(deny default)\n"
             "(allow process-info-pidinfo (target self))\n"
             "(allow process-info-setcontrol (target self))\n"
             "(allow signal (target self))\n"
             "(allow sysctl-read)\n"
             "(allow file-read-metadata)\n"
             "(allow file-read* file-map-executable\n"
             "  (subpath \"/usr/lib\")\n"
             "  (subpath \"/System/Library\")\n"
             "  (subpath \"/Library/Apple\"))\n"
             "(allow file-read*\n"
             "  (literal \"/dev/null\")\n"
             "  (literal \"/dev/zero\")\n"
             "  (literal \"/dev/urandom\")\n"
             "  (literal \"/dev/random\"))\n"
             "(allow file-write* (literal \"/dev/null\"))\n");
  sb_append_subpath(&sb, "(allow file-read* file-map-executable ", art_dir, ")\n");

  /* Allow /nix/store RX when host or artifact uses Nix libraries. */
  if (strncmp(art_dir, "/nix/store/", 11) == 0 ||
      strncmp(exe_real, "/nix/store/", 11) == 0) {
    sb_appendf(&sb, "(allow file-read* file-map-executable (subpath \"/nix/store\"))\n");
  }
  /* Allow /opt/homebrew/lib RX when host/module links Homebrew libraries. */
  if (access("/opt/homebrew/lib", F_OK) == 0) {
    sb_appendf(&sb, "(allow file-read* file-map-executable (subpath \"/opt/homebrew/lib\"))\n");
  }

  /* Process spawn: emitted BEFORE final state_dir / fs-write deny rules because
     Apple SBPL (version 1) is last-match-wins. dyld opens literal "/" on exec
     to resolve the shared cache volume UUID. */
  if (cfg->process_spawn) {
    sb_appendf(&sb,
               "(allow process-fork)\n"
               "(allow process-exec)\n"
               "(allow file-read-data (literal \"/\"))\n");
  }

  /* Assigned state_dir: RW (noexec enforced at the end of the profile). */
  if (state_real[0]) {
    sb_append_subpath_and_literal(&sb, "(allow file-read* file-write* ", state_real, ")\n");
  }

  /* Explicit fs-read paths (realpath-canonicalized, B-C5). When process-spawn
     is granted, allow file-map-executable on fs-read paths so non-Nix binaries
     under fs-read can execute; trailing W^X denies still protect state_dir and
     fs-write. */
  for (int i = 0; i < cfg->fs_read_len; i++) {
    char p[PATH_MAX];
    if (resolve_grant(cfg->fs_read[i], p, errbuf, errcap) != 0) {
      free(sb.data);
      return -1;
    }
    if (cfg->process_spawn) {
      sb_append_subpath_and_literal(&sb, "(allow file-read* file-map-executable ", p, ")\n");
    } else {
      sb_append_subpath_and_literal(&sb, "(allow file-read* ", p, ")\n");
    }
  }

  /* [G1117] The host program's own read-only paths: file-read* alone, which
     lets a library load under this default-deny profile (checked on macOS
     27.2: dlopen from a path granted file-read* only). Leaving out
     file-map-executable does not keep programs from running there: under
     process_spawn the global (allow process-exec) lets one run, inheriting
     this sandbox, and file-read* is enough (Fable's M2 code review, finding
     3; test_sandbox_c "sandbox.entry"). The paths are the program's own, and
     the module already holds process creation. */
  for (int i = 0; i < cfg->extra_read_len; i++) {
    char p[PATH_MAX];
    if (resolve_grant(cfg->extra_read[i], p, errbuf, errcap) != 0) {
      free(sb.data);
      return -1;
    }
    if (resource_real[0] && paths_overlap(resource_real, p)) {
      free(sb.data);
      set_err(errbuf, errcap, "the resource folder overlaps a host read-only path");
      return -1;
    }
    sb_append_subpath_and_literal(&sb, "(allow file-read* ", p, ")\n");
  }

  /* [G1133; C2-C3; PM l.1181-1190] Packaged resource folder: read-only, with
     trailing file-map-executable and process-exec denies below. */
  if (resource_real[0]) {
    sb_append_subpath_and_literal(&sb, "(allow file-read* ", resource_real, ")\n");
  }

  /* Resolve and allow explicit fs-write paths (realpath-canonicalized, B-C5). */
  char **write_reals = NULL;
  if (cfg->fs_write_len > 0) {
    write_reals = (char **)calloc((size_t)cfg->fs_write_len, sizeof(char *));
    if (!write_reals) {
      free(sb.data);
      set_err(errbuf, errcap, "out of memory resolving fs-write paths");
      return -1;
    }
    for (int i = 0; i < cfg->fs_write_len; i++) {
      char p[PATH_MAX];
      if (resolve_grant(cfg->fs_write[i], p, errbuf, errcap) != 0) {
        for (int j = 0; j < i; j++) free(write_reals[j]);
        free(write_reals);
        free(sb.data);
        return -1;
      }
      if (resource_real[0] && paths_overlap(resource_real, p)) {
        for (int j = 0; j < i; j++) free(write_reals[j]);
        free(write_reals);
        free(sb.data);
        set_err(errbuf, errcap, "the resource folder overlaps a writable grant");
        return -1;
      }
      write_reals[i] = strdup(p);
      if (!write_reals[i]) {
        for (int j = 0; j < i; j++) free(write_reals[j]);
        free(write_reals);
        free(sb.data);
        set_err(errbuf, errcap, "out of memory duplicating fs-write path");
        return -1;
      }
      sb_append_subpath_and_literal(&sb, "(allow file-read* file-write* ", write_reals[i], ")\n");
    }
  }

  /* Network outbound (never permits AF_UNIX; B-C1). */
  if (cfg->net_outbound_tcp || cfg->net_outbound_udp) {
    const char *host = (cfg->net_outbound_scope == 1) ? "localhost" : "*";
    if (cfg->net_outbound_tcp) {
      if (cfg->net_outbound_tcp_ports_len == 0) {
        sb_appendf(&sb, "(allow network-outbound (remote tcp \"%s:*\"))\n", host);
      } else {
        for (int i = 0; i < cfg->net_outbound_tcp_ports_len; i++) {
          sb_appendf(&sb, "(allow network-outbound (remote tcp \"%s:%u\"))\n",
                     host, (unsigned)cfg->net_outbound_tcp_ports[i]);
        }
      }
    }
    if (cfg->net_outbound_udp) {
      sb_appendf(&sb, "(allow network-outbound (remote udp \"%s:*\"))\n", host);
    }
    if (cfg->net_outbound_scope == 2) {
      sb_appendf(&sb,
                 "(allow file-read*\n"
                 "  (literal \"/private/etc/hosts\")\n"
                 "  (literal \"/private/etc/resolv.conf\")\n"
                 "  (literal \"/private/var/run/resolv.conf\"))\n");
    }
  }

  /* Network listen (never permits AF_UNIX; B-C1). */
  if (cfg->net_listen_tcp || cfg->net_listen_udp) {
    const char *host = (cfg->net_listen_scope == 1) ? "localhost" : "*";
    if (cfg->net_listen_tcp) {
      if (cfg->net_listen_tcp_ports_len == 0) {
        sb_appendf(&sb,
                   "(allow network-bind (local tcp \"%s:*\"))\n"
                   "(allow network-inbound (local tcp \"%s:*\"))\n",
                   host, host);
      } else {
        for (int i = 0; i < cfg->net_listen_tcp_ports_len; i++) {
          sb_appendf(&sb,
                     "(allow network-bind (local tcp \"%s:%u\"))\n"
                     "(allow network-inbound (local tcp \"%s:%u\"))\n",
                     host, (unsigned)cfg->net_listen_tcp_ports[i],
                     host, (unsigned)cfg->net_listen_tcp_ports[i]);
        }
      }
    }
    if (cfg->net_listen_udp) {
      sb_appendf(&sb,
                 "(allow network-bind (local udp \"%s:*\"))\n"
                 "(allow network-inbound (local udp \"%s:*\"))\n",
                 host, host);
    }
  }

  /* Final W^X denies (last-match-wins in SBPL v1): ALWAYS forbid mapping or
     executing anything inside state_dir or any fs-write path, even when
     process-spawn is granted or an fs-read path encloses them. */
  if (state_real[0]) {
    sb_append_subpath_and_literal(&sb, "(deny file-map-executable ", state_real, ")\n");
    sb_append_subpath_and_literal(&sb, "(deny process-exec ", state_real, ")\n");
  }
  if (resource_real[0]) {
    /* [G1133; C2-C3; PM l.1189] Neither kind authorizes execution. */
    sb_append_subpath_and_literal(&sb, "(deny file-map-executable ", resource_real, ")\n");
    sb_append_subpath_and_literal(&sb, "(deny process-exec ", resource_real, ")\n");
  }
  for (int i = 0; i < cfg->fs_write_len; i++) {
    sb_append_subpath_and_literal(&sb, "(deny file-map-executable ", write_reals[i], ")\n");
    sb_append_subpath_and_literal(&sb, "(deny process-exec ", write_reals[i], ")\n");
    free(write_reals[i]);
  }
  free(write_reals);

  if (sb.oom || !sb.data) {
    free(sb.data);
    set_err(errbuf, errcap, "out of memory building Seatbelt profile");
    return -1;
  }

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  char *sberr = NULL;
  int rc = sandbox_init(sb.data, 0, &sberr);
#pragma clang diagnostic pop
  free(sb.data);

  if (rc != 0) {
    set_err(errbuf, errcap, sberr ? sberr : "sandbox_init failed");
    if (sberr) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
      sandbox_free_error(sberr);
#pragma clang diagnostic pop
    }
    return -1;
  }
  return 0;
}
