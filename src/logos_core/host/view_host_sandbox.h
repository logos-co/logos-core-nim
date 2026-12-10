/* View-host confinement: the entry Basecamp's out-of-process QML view host
   calls before it starts Qt (DECISIONS G1060-G1069; the plan:
   tier5-plans/view-host-confinement-plan.md, draft 3).

   The policy for a view host is core's, in one place: this entry checks the
   process (one thread, its descriptors, the paths it is given), adds core's
   own list of system paths, and applies the backends' sandbox
   (`lcn_sandbox_linux_apply`): Landlock, seccomp, NO_NEW_PRIVS. There is no
   switch and no second deny list in the caller. Off Linux the probe answers 0
   and the entry refuses.

   Shipped as `include/lcn/view_host_sandbox.h` with the static archive
   `lib/liblcn_view_host_sandbox.a` (the flake's `view-host-sandbox` output).
   C and C++. */

#ifndef LCN_VIEW_HOST_SANDBOX_H
#define LCN_VIEW_HOST_SANDBOX_H

#ifdef __cplusplus
extern "C" {
#endif

/* Raised when a field or a rule a caller depends on changes. */
#define LCN_VIEW_HOST_SANDBOX_VERSION 1

typedef struct {
  /* The app's verified UI resource: read only. Absolute, canonical (no
     symbolic link on it), and a directory that holds neither the host's own
     directory nor a read_only path. Required. */
  const char *app_root;

  /* Basecamp's own install paths, read only: the vetted Logos.* QML
     libraries, and in a portable bundle its lib/ (Qt's libraries, plugins
     and QML), found by the host from /proc/self/exe. Each absolute,
     canonical and present. Never a path from the environment or one a
     package named, and never a system path: those are core's (fonts, the
     time zone), added inside. Read is enough to load a library: Landlock
     checks execute at execve only (DECISIONS G1061). */
  const char *const *read_only;
  int read_only_len;

  /* A private writable directory, or NULL for none (the default in this cut
     unless the measured run needs one). When given: a directory, mode 0700,
     owned by the caller's uid, canonical, and neither inside nor around the
     app root, a read_only path or the host's own directory. Read + write, no
     execute, no device or socket nodes. */
  const char *runtime_dir;

  /* Descriptors to keep besides 0-2 (the Wayland connection, the control
     socket, the view connection). Each >= 3, and, like 1 and 2, a connected
     AF_UNIX socket of type SOCK_STREAM or SOCK_SEQPACKET that is not
     listening. Descriptor 0 must be /dev/null. Every other descriptor is
     closed. */
  const int *keep_fds;
  int keep_fds_len;
} lcn_view_host_cfg_t;

/* "Can the host run here?": the Landlock ABI when it is at least the
   sandbox's floor (3) and seccomp is there, else 0. Always 0 off Linux.
   It does not answer whether an app the operator did not state may open:
   that is the shell's `confinementAvailable()`, after the gate. */
int lcn_view_host_probe(void);

/* Confines the calling process for good. Call it from main, before Qt or
   anything else starts a thread and before anything under the app root is
   opened. Returns 0 when confined. Returns -1 with a reason in errbuf
   (NUL-terminated, at most errcap bytes) when it refused or failed; the
   host must then exit without loading QML. A refusal found by the checks
   leaves the process as it was; a failure while applying can leave it
   partly confined, so exit either way. */
int lcn_view_host_confine(const lcn_view_host_cfg_t *cfg, char *errbuf,
                          int errcap);

#ifdef __cplusplus
}
#endif

#endif /* LCN_VIEW_HOST_SANDBOX_H */
