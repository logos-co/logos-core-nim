/* liblcn_member: run Logos Core module instances (members) in a host program.
 *
 * logos-core-nim docs/HOST-PROGRAM.md is the contract: §3 the process duties
 * (lcn_host_start), §5 running a member, §6 the hooks, §8 this library, §9 the
 * sandbox entry. DECISIONS G1110-G1119, G1124.
 *
 * Linux and macOS. Build the host program and the Runtime from one core
 * revision: a host refuses a Runtime with another protocol (§4). */
#ifndef LCN_MEMBER_H
#define LCN_MEMBER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LCN_MEMBER_API_VERSION 2

typedef struct lcn_member lcn_member_t;

/* What lcn_host_start found (§3). */
typedef struct {
  uint32_t size; /* sizeof(lcn_member_fds_t) */
  int carrier, listener, lock, system; /* -1: none */
  int sandbox; /* 1: started with --sandbox; call lcn_member_sandbox (§9) */
} lcn_member_fds_t;

/* §6.1. 0: load it. Anything else refuses, with a NUL-terminated reason
 * written to `reason` (at most reason_cap bytes, NUL included). */
typedef int (*lcn_member_before_load_fn)(void *host_data, const char *module,
                                         const char *hash_suite,
                                         const uint8_t *digest, size_t digest_len,
                                         const char *path, char *reason,
                                         size_t reason_cap);

/* §6.2. Runs fn(arg) on the program's main thread and returns after it. */
typedef void (*lcn_member_run_on_main_fn)(void *host_data, void (*fn)(void *),
                                          void *arg);

/* §6.3 [G1129]. Runtime delivered one end of a configured host channel.
 * Ownership of `fd` (a connected, close-on-exec AF_UNIX SOCK_STREAM socket)
 * transfers to the host program; the host program MUST close it when done.
 * `channel`, `peer_module`, and `peer_instance` are borrowed NUL-terminated
 * UTF-8 strings valid only for the duration of the callback.
 * Invoked on a kit delivery thread (never on the carrier reader thread), and
 * drained/joined before `_MODULE_destroy` runs on `release`. MUST return
 * promptly and MUST NOT call back into the kit. */
typedef void (*lcn_member_channel_fn)(void *host_data, const char *channel,
                                      const char *peer_module,
                                      const char *peer_instance, int fd);

/* lcn_member_run returns at release instead of ending the process (G1112). */
#define LCN_MEMBER_RETURN 1u

typedef struct {
  uint32_t size; /* sizeof(lcn_member_hooks_t) */
  uint32_t flags; /* LCN_MEMBER_RETURN */
  void *host_data;
  lcn_member_before_load_fn before_load; /* NULL: every load is allowed */
  lcn_member_run_on_main_fn run_on_main; /* NULL: the lifecycle thread */
  lcn_member_channel_fn on_channel;      /* NULL: close received fd */
} lcn_member_hooks_t;

/* §3. The process duties, first in main. Never returns on a failure: the
 * process ends with 2 (not started by a Loader) or 70. */
void lcn_host_start(int argc, char **argv, lcn_member_fds_t *out);

/* §9. What the program adds to the policy (G1117), at most 64 of each.
 * read_only: its own install files it reads after the sandbox (libraries,
 * plugins, data), each absolute, canonical, present and not "/"; read only. A
 * library loads from them. On Linux a program there is never executed; on
 * macOS, when the permission settings allow process creation, one can run,
 * confined as the module is. keep_fds: descriptors it opened before and keeps,
 * each above 2, none of the member's (the carrier, fds 4 to 6), and a
 * connected AF_UNIX stream or sequenced-packet socket that is not listening.
 * Network, process creation and limits are the permission settings' alone. */
typedef struct {
  uint32_t size; /* sizeof(lcn_sandbox_extra_t) */
  const char *const *read_only;
  size_t read_only_len;
  const int *keep_fds;
  size_t keep_fds_len;
} lcn_sandbox_extra_t;

/* §9. Main thread, one thread in the process, before lcn_member_run; extra
 * may be NULL (none). Reads hello and the sandbox message, checks extra,
 * closes every descriptor but 0-2, the member's and keep_fds, applies the
 * sandbox and acknowledges (G1117-G1119). The process's only member: after
 * it, lcn_member_new refuses. 0, or -1 with a NUL-terminated message in err
 * (at most err_cap bytes); lcn_member_run then ends the process with 70. */
int lcn_member_sandbox(lcn_member_t *m, const lcn_sandbox_extra_t *extra,
                       char *err, size_t err_cap);

/* A member on fds->carrier. hooks may be NULL (none). NULL, with err, on a
 * failure. */
lcn_member_t *lcn_member_new(const lcn_member_fds_t *fds,
                             const lcn_member_hooks_t *hooks, char *err,
                             size_t err_cap);

/* §5. On the thread that should read the carrier. Without LCN_MEMBER_RETURN
 * the release ends the process; with it, the exit status the plain host would
 * have ended with. */
int lcn_member_run(lcn_member_t *m);

/* After lcn_member_run returned. */
void lcn_member_free(lcn_member_t *m);

/* §4's identifier, "lcn.carrier/" and 64 hex digits. */
const char *lcn_member_protocol(void);

#ifdef __cplusplus
}
#endif

#endif
