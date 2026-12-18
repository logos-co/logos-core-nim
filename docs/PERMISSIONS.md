# Permissions: the profile, its definition, and what is enforced

A module instance reaches operating-system and platform access only through permissions. A
permission is a name that a selected **permission profile** defines, with one deterministic-CBOR
**constraints** value its definition's CDDL admits (CA §3.5 l.383-388). This page is the
deployment document for the profile this repository ships (CA l.388, l.404; BCP l.369), and for how
the Runtime applies an instance's permission settings (RUNTIME §9.3 l.2450-2532). DECISIONS I93
records how it is built; G110, G279, G280 and G283 record the choices, and G990 to G999 the
sandbox placement (Track B, with the fixes of Fable's review of 2026-12-09).

## The profiles

This repository ships three built-in permission profiles, selected by `app-config.v1` `permissions.profile` (`docs/HOST-CONFIG.md`, `permissions`):

| | `logos-core-nim.permission-profile.v1` (frozen, G279) | `logos-core-nim.permission-profile.v2` (frozen) | `logos-core-nim.permission-profile.v3` (G1134) |
|---|---|---|---|
| Definitions | one: `logos-core-nim.host-ambient` | seven: `fs-read`, `fs-write`, `host-ambient`, `net-listen`, `net-outbound`, `process-spawn`, `resources` (all prefixed `logos-core-nim.`) | eight: `v2` plus `logos-core-nim.display` |
| Minimum (`direct_*`, `hosted_dynamic(process)`) | `logos-core-nim.host-ambient` | `logos-core-nim.host-ambient` | `logos-core-nim.host-ambient` |
| Minimum (`hosted_dynamic(sandbox)`) | N/A (`v1` defines no sandbox permissions) | `[]` (empty — default-deny OS sandbox) | `[]` (empty — default-deny OS sandbox) |
| Placement enforcement | Runtime admission only | Runtime admission (`host-ambient` on `direct_*` / `process`); OS sandbox backend (six `epOperatingSystem` permissions on `sandbox` only — CAP-0084) | Same as `v2`, plus `logos-core-nim.display` (`epOperatingSystem`, Linux `linux-landlock-seccomp` ABI >= 3 only; fails closed elsewhere and for any non-empty `features`) |

`logos-core-nim.permission-profile.v1` and `logos-core-nim.permission-profile.v2` are frozen and unchanged.

With no profile selected, no permission is defined: the Capability Authority answers every
permission scope `unknown-permission`, and the Runtime keeps the constant form of permission settings
(`docs/HOST-CONFIG.md`, "Permission settings in direct mode"; G229).

The minimum is not CA l.341's "every required permission scope": under the interim of G217 an
execution decision covers every permission the instance's saved settings name, and the minimum is
what the settings themselves must hold before the Runtime asks for that decision.

## OS-enforced sandbox permissions (`logos-core-nim.permission-profile.v2`)

When an instance is realized with `placement: "sandbox"`, the Module Host installs operating-system
confinement on its single-threaded main thread **before** spawning worker threads or calling
`dlopen()` (so native library constructors run already confined). The Runtime compiles the
installed permission snapshot into an OS policy and passes it privately to the Module Host over
the carrier (`lcn.carrier_sandbox`); public Module Loader descriptors carry no policy or grant data.
Sandboxed consumer hosts never access `runtime.endpoint_dir` or call `connect(AF_UNIX)`: the
Runtime brokers authorized local-transport route connections over the carrier (`SCM_RIGHTS` on
POSIX, `WSADuplicateSocketW` on Windows).

The Module Loader's start checks that the host carries a sandbox policy exactly when the placement
is `sandbox`, and fails the realization `realization-failed` otherwise, before anything is staged or
spawned (LOADER l.428, l.665-666; G996). The operating system is probed once per process; the
Loader's advertisement, the Runtime's policy and the authority's `enforceable` use that one answer.

**Granting a v2 permission takes two writes.** The instance's permission settings name it, and,
under `capability-authority`, an authority rule or grant the operator writes allows it: the
bootstrap rules carry only the ambient scope (`compose.nim`), so without such a rule a sandboxed
instance whose settings name `fs-read` is refused at admission.

All six OS-enforced definitions have `enforcement = epOperatingSystem`, `containment = true`,
`unenforceable = ueFailOperation` (fail closed), and `revoked = rvStopExecution`. They are **refused**
on `direct_*` and `hosted_dynamic(process)` placements (`CAP-0084`), and `logos-core-nim.host-ambient`
is **refused** on `hosted_dynamic(sandbox)`.

All set arrays (`paths`, `protocols`, `tcp_ports`, `features`) must be non-empty, duplicate-free, and strictly
ascending in Logos deterministic-CBOR order. For the `v2` upper-bound and filter constraints (`net-outbound`,
`net-listen`, `process-spawn`, `resources`), every absent optional field in a broader constraint is unconstrained
for containment. **`logos-core-nim.display` (`v3`, G1134) has additive polarity:** an absent `features` field
means `{}` (the narrowest set, zero optional UI integration features), never unconstrained, so containment is
set inclusion (`narrow.features ⊆ broad.features`).

| Name | Supporting schema | Constraints & Containment |
|---|---|---|
| `logos-core-nim.display` (`v3`, G1134) | `permissions/display.cddl` | `{ ? features: [* ("clipboard" / "input-method" / "notifications")] }` — additive polarity (absent `features` = `{}`). Empty `{}` grants Linux read-only system font and time-zone paths (`/etc/fonts`, `/usr/share/fontconfig`, `/usr/share/fonts`, `/usr/local/share/fonts`, `/var/cache/fontconfig`, `/etc/localtime`, `/usr/share/zoneinfo`, resolved and skipped when absent) and satisfies `require_display: true` on `host_channels`. When combined with no `fs-write` and no `state_dir`, the Linux seccomp filter also refuses descriptor-form metadata writes (`fchmod`, `fchown`, `fsetxattr`, `fremovexattr`, `utimensat`, `ioctl(FS_IOC_SETFLAGS / FS_IOC32_SETFLAGS / FS_IOC_FSSETXATTR)`, G1136). Fails closed on non-Linux backends and whenever `features` is non-empty (`CAP-0084`). |
| `logos-core-nim.fs-read` | `permissions/fs_read.cddl` | `{ paths: [* tstr] }` — normalized absolute paths (no `..`, no trailing `/`). At each start every path must be its own canonical form (`realpath`): a path with a symbolic link on it is refused, by the Runtime and again by the Module Host at lockdown (G997). On macOS write `/private/var/...`, not `/var/...`. Containment: every narrow path equals or is a subpath of a broad path, compared as text, which the canonical rule makes a comparison of what is reached. |
| `logos-core-nim.fs-write` | `permissions/fs_write.cddl` | `{ paths: [* tstr] }` — same form, canonical rule & containment as `fs-read`, with no-execute enforcement. Fails closed if any path overlaps or encloses Runtime `store_dir`, `work_dir`, or `endpoint_dir`. |
| `logos-core-nim.net-outbound` | `permissions/net_outbound.cddl` | `{ ? protocols: [* ("tcp" / "udp")], ? scope: "loopback" / "any", ? tcp_ports: [* uint16] }`. Containment: `loopback <= any`, protocol/port subset, absent broad field unconstrained. |
| `logos-core-nim.net-listen` | `permissions/net_listen.cddl` | Same constraints and containment as `net-outbound`. |
| `logos-core-nim.process-spawn` | `permissions/process_spawn.cddl` | `{ ? max_processes: uint16 }` (`1..1024`). Containment: `narrow.max_processes <= broad.max_processes` (absent broad = unconstrained). |
| `logos-core-nim.resources` | `permissions/resources.cddl` | `{ ? max_memory_bytes: uint64, ? max_open_files: uint32 (>= 128), ? max_file_size_bytes: uint64, ? max_cpu_seconds: uint64 }`. Containment: per-field `<=` (absent broad = unconstrained). |

### Platform enforcement matrix & fail-closed boundaries

The Module Loader advertises `placement: "sandbox"` **only** when the startup platform probe succeeds;
when unavailable (for example, Linux kernels below Landlock ABI 3, macOS already running inside an
outer Seatbelt sandbox such as Nix builds, and Windows, see below), the Loader omits `sandbox` and
`realize` fails closed with `unsupported-strategy` (`LDR-0067`) without loading module code.

**The Linux floor: Landlock ABI 3, Linux 6.2 (G996; owner, 2026-12-09: "Kernel 6.2+ only").** Below ABI 3
truncation is not a right Landlock handles, so `open(path, O_RDONLY | O_TRUNC)` would empty any file
the module may read and the user may write. On those kernels the probe fails: `sandbox` is not
advertised, a `sandbox` start is refused, and the Module Host refuses to apply a policy (fail-closed,
as on Windows). Kernels 5.13 to 6.1 lose the `sandbox` placement, for example Debian 12's 6.1 and
Ubuntu 22.04's GA kernel 5.15; Ubuntu 22.04 with the HWE kernel (6.8) keeps it.

"Enforced" below is what the backend sets; "tested" is what a live case of `tests/test_sandbox.nim`
shows on that system. CI's Linux `nimble` jobs (x86_64) set `LCN_SANDBOX_LIVE_REQUIRED=1`, so
those cases fail there when they would be skipped (G999); on macOS they run in the `nimble` jobs
without that setting, and are skipped inside Nix builds, which already run in a Seatbelt sandbox.

| Platform | Mechanism | Enforced | Fails closed (unenforceable) |
|---|---|---|---|
| **Linux** (x86_64, aarch64) | Landlock LSM (ABI 3 or later; up to v6+) + `NO_NEW_PRIVS` + seccomp-bpf (with `AUDIT_ARCH_*` check) + `setrlimit` | Default-deny FS + `state_dir` RW/noexec, `fs-read` (`RX` when `process-spawn` is granted), `fs-write` (noexec), `AF_UNIX` blocked, `net-outbound`/`net-listen` (`scope: "any"`, `tcp_ports` on ABI >= 4, `AF_NETLINK` `NETLINK_ROUTE` only when net granted), `process-spawn` (threads allowed via `CLONE_THREAD`, `clone3` returns `ENOSYS`), `RLIMIT_NOFILE`/`FSIZE`/`CPU`, ABI v6 abstract-socket scoping. The filter also refuses: x32 call numbers on x86_64; `kill`, `tkill`, `tgkill`, `rt_(tg)sigqueueinfo`, `pidfd_open`, `prlimit64`, `F_SETOWN` aimed anywhere but the host itself, and `F_SETOWN_EX`, `FIOSETOWN`, `SIOCSPGRP` (from ABI 6 with `process-spawn`, Landlock's signal scope confines the signals instead); `socketpair` other than `AF_UNIX` stream and sequenced-packet pairs (G1070); a file's mode, owner, extended attributes, fs attributes and times by path (`chmod`, `chown`, `*xattr`, `file_setattr`, `utime(n)sat` with a path, …), the descriptor forms staying (see below); `TIOCSTI` and `TIOCLINUX` on any descriptor (G996). Granted paths must be canonical (G997). | Landlock ABI < 3 (the whole placement), `scope: "loopback"`, `tcp_ports` on Landlock ABI < 4, `max_memory_bytes`, `max_processes`, `net-listen` UDP without `net-outbound` UDP, `net-outbound` UDP with TCP-only `net-listen`, asymmetric TCP direction with UDP on Landlock ABI < 4, `process-spawn` with `fs-read` enclosing `state_dir` or `fs-write` (W^X), a granted path with a symbolic link on it |
| **macOS** | Seatbelt (`sandbox_init`, probed via `sandbox_check`) + `setrlimit` | Default-deny FS + `state_dir` RW/noexec, `fs-read` (`file-map-executable` when `process-spawn` is granted), `fs-write` (trailing W^X `noexec`), all canonical (G997) & SBPL-escaped, `AF_UNIX` blocked, `net-outbound`/`net-listen` (`protocols`, `scope: "loopback" / "any"`, `tcp_ports`), `process-spawn`, `RLIMIT_NOFILE`/`FSIZE`/`CPU`, signals to the host itself only, metadata writes outside the grants denied (default deny) | Nested Seatbelt (`sandbox_check != 0` omits `sandbox`), `max_memory_bytes`, `max_processes`, a granted path with a symbolic link on it |
| **Windows** | **Not advertised** (G998). An AppContainer backend exists (`CreateAppContainerProfile` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`, an extended Job Object, child-process mitigation, scoped DACLs), but it has never passed a live suite and has six known defects (W1–W6, below). The probe answers "unsupported" unless the build sets `-d:lcnWindowsSandbox`. | Nothing: no Windows deployment claims sandbox enforcement. | `placement: "sandbox"` itself: `realize` fails `unsupported-strategy` |

**Windows: the work before `sandbox` is advertised there (G998).** W1–W4 from Fable's review, and two
found when `red-masters` ran logosd's `test_daemon_sandbox` on Windows (2026-12-09):

- **W5:** the AppContainer spawn gets no `LOCALAPPDATA`. `build_wide_env` (`transport/io/sock_win.c`)
  adds only `SystemRoot` and `PATH` to the host's environment, and `CreateProcessW` for an AppContainer
  fails with error 203 (`ERROR_ENVVAR_NOT_FOUND`).
- **W6:** with `LOCALAPPDATA` passed, the Module Host ends before sandbox lockdown: the carrier is lost
  with no reason and no crash report. Not diagnosed.
- **The error text.** `win32_neg` (`sock_win.c`) reports every Windows error it does not name as `EIO`,
  so W5 read "Input/output error". The Loader's reason for a failed realization now reaches the host's
  log on every system (G505, widened).

### What the Linux sandbox does not confine

Listed so that no document claims more (Fable's review, findings 2, 4, 6, 7, 10 to 12; G996):

- **Metadata reads and watches**: `stat`, `access`, `readlink`, `getxattr`, `listxattr`, `statfs`
  and `inotify` work on any path, so a module learns which files exist, their sizes, owners, modes and
  times, and when they change.
- **Metadata through a descriptor.** `fchmod`, `fchown`, `fsetxattr`, `fremovexattr` and `futimens`
  need a descriptor, not write access, and a read-only one will do. So do the attribute `ioctl`s
  `FS_IOC_SETFLAGS`, `FS_IOC32_SETFLAGS` and `FS_IOC_FSSETXATTR` (`<linux/fs.h>`), which need ownership of the file: the
  descriptor form of what `file_setattr` does by path (Fable's recheck, point 2). Under `fs-read` a
  module can change the mode, times, attributes and inode flags (no access time, no dump; not
  immutable or append-only, which need a privilege) of the user's files in the grant; Landlock still
  refuses to open them for writing. With no permission at all it can do the same to the other modules'
  staged libraries, to the host program through `/proc/self/exe` when the user owns it (not in a Nix
  store), and to the file behind the inherited output.
  **Exception for stateless display sandboxes (G1136):** when `logos-core-nim.display` is granted with
  no `fs-write` and no `state_dir`, the Linux seccomp filter additionally refuses `fchmod`, `fchown`,
  `fsetxattr`, `fremovexattr`, all `utimensat`, and `ioctl` with `FS_IOC_SETFLAGS`, `FS_IOC32_SETFLAGS`,
  or `FS_IOC_FSSETXATTR` with `EPERM`, so a stateless display module cannot mutate inode metadata on
  read-only descriptors (including files passed over a host channel). When a display module also holds
  `state_dir` or `fs-write`, the descriptor forms stay open as for general backends.
- **Metadata by path, the module's own files included.** The path forms are refused everywhere, the
  state directory too: `chmod` or `utimes` on the module's own files fails with `EPERM` on Linux, and
  works on macOS. Nim's `setFilePermissions` and `setLastModificationTime` use the path forms; use the
  descriptor forms.
- **Children below ABI 6.** With `process-spawn` on a kernel below Landlock ABI 6 (Linux 6.12), a
  child inherits the filter with the host's process id in it: it may signal the host but not itself,
  so `raise()` and `abort()` in a child do not deliver their signal. The same rule refuses the host's
  `kill(child)` and `pidfd_open(child)`: a module that supervises a helper cannot stop it there, Ubuntu
  24.04's 6.8 included.
- **`setpgid`** is not filtered: a module may move itself into another process group of its session.
  Signals aimed at a group are refused by the filter, and from ABI 6 Landlock scopes signals by domain.
- **System V IPC.** `shmget`, `shmat`, `msgget` and `semget` are outside the filter, and Landlock does
  not cover them: a module can attach to the segments and queues of the same user that their modes
  allow. From reading; not run.
- **Other processes' scheduling**: `setpriority`, `sched_setaffinity` and `sched_setscheduler` on
  another process of the user (within what an unprivileged user may do) are not filtered.
- **No execute** means no `execve` from the state directory and `fs-write` paths; mapping a written
  file as code is not stopped. With `process-spawn`, an `fs-read` path that lies inside an `fs-write`
  path or the state directory is executable: the policy compiler refuses only the other direction, an
  `fs-read` path that encloses them (`sandbox.nim`, `compileSandboxPolicy`).
- **Staged libraries.** The sandbox reads and executes the directory of its staged library, which
  every hosted module shares, so it can read the other modules' libraries.
- **The whole Nix store**, for backends and view hosts both (G1061). On a system with Nix a confined
  process reads and maps every store path when its host or library is a store path: that shows what is
  installed, and anything a user wrongly put in the store. A grant of the host's own closure only
  comes later, for both at once.
- **Guard rails on granted paths** cover `fs-write` on the work, endpoint and store directories only:
  `fs-read` on those, or `fs-write` on the state root, another instance's state or the directory of the
  host program, is not refused. These paths come from the operator's settings.
- **The inherited standard output and error** stay the Runtime's: a module can write to them, and on
  a terminal it can change the terminal's settings and its foreground group (`TCSETS`, `TIOCSPGRP`).

On macOS Seatbelt's default deny covers signals (to the host itself only) and metadata writes; the
metadata reads, staged libraries and guard rails above hold there as well. The other items were not
checked on macOS.

## The view host (Basecamp's QML views; G1060–G1069)

A view's QML can write any file its process can, so Basecamp runs an app's views in a separate
process, its view host, and that process confines itself with core's entry before Qt starts:
`lcn_view_host_confine` (`src/logos_core/host/view_host_sandbox.h`; the flake's `view-host-sandbox`
output). The policy is core's and applies the backends' Linux sandbox above with no network and no
process spawn. Linux only, at the same floor (Landlock ABI 3); elsewhere the probe answers 0, the entry
refuses, and Basecamp opens only stated apps, in its own process (G1064).

| Grant | Access |
|---|---|
| the host's own directory (from `/proc/self/exe`); `/nix/store` when the host is a store path; `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`, `/etc/ld.so.cache` | read + execute |
| the app's verified UI resource (the app root); Basecamp's vetted QML libraries | read only |
| core's system paths: fonts (`/etc/fonts`, `/usr/share/fontconfig`, `/usr/share/fonts`, `/usr/local/share/fonts`, `/var/cache/fontconfig`) and the time zone (`/etc/localtime`, `/usr/share/zoneinfo`), each resolved and skipped when absent | read only |
| a private writable directory, only if Basecamp passes one (none is: the real host needs none, measured) | read + write, no execute |
| `/dev/null` | read + write |
| `/dev/zero`, `/dev/urandom`, `/proc/self/{maps,stat,statm,exe}` | read |
| its kept descriptors: connected local stream or sequenced-packet sockets (the Wayland connection, the control socket, the view connection, stdout and stderr) | already open |

The entry refuses, changing nothing, unless the process has one thread, descriptor 0 is `/dev/null`,
descriptors 1, 2 and the kept ones are connected `AF_UNIX` stream or sequenced-packet sockets that are
not listening, every path is canonical and present, and the app root is a directory holding neither
the host's own directory nor a `read_only` path; every other descriptor is closed, and if
`close_range` is refused the entry refuses. A module cannot make a datagram pair: the backends'
filter lets `socketpair` make `AF_UNIX` stream and sequenced-packet pairs only (G1070), so no datagram
socket exists in a view host to send to a path-named socket outside.

**What a confined view host still reaches** (G1068), besides what the list above names for backends:

- **Its three sockets.** Native code in the host can write any byte on them: the shell's Wayland server
  (in the shell's process: a fault there is the way out), the control socket's parser, and the view
  connection. Clipboard, drag and drop and input methods are the shell's compositor's to grant.
- **Loading a library is not execute.** A readable file can be mapped as code; the loaded code runs
  under the same filter and grants (G1061).
- **No GPU and no screen reader.** There is no `/dev/dri`, so views render in software, and no D-Bus,
  so AT-SPI cannot see a confined view's controls.
- **No icon or cursor theme, no system MIME database.** `/usr/share/icons` and `/usr/share/mime` are not
  granted (the measured run, G1061): a view's theme icons and cursor shapes fall back, and Qt uses its
  built-in MIME database. They stay off the list (Fable's view-host review).
- **No fonts of a person's own.** The host has no home and nothing under a home is granted, so fonts a
  person installed for themselves (`~/.local/share/fonts`, `~/.fonts`) do not show in a view; the
  system's fonts do.

## A host program's sandbox entry (G1117–G1120)

A host program of its own (docs/HOST-PROGRAM.md §9) confines itself with the kit's entry,
`lcn_member_sandbox`, and the policy is the instance's, as for `logos-module-host`: the `sandbox`
message the Runtime compiles from its settings, the backends' rules above. The program adds only what
it brings itself, never a widening of network, process creation or limits:

- **Its read-only paths** (at most 64): its own install files, each absolute, canonical, present and
  not `/`. Read only; a library still loads from them. On Linux a program there is never executed; on
  macOS, when `process_spawn` is granted, one can run, confined as the module is.
- **Its kept descriptors** (at most 64): connected `AF_UNIX` stream or sequenced-packet sockets that
  are not listening, above 2 and none of the member's own.

The entry refuses, changing nothing, unless the process has one thread and made one member; every
other descriptor is closed; a refusal ends the host. The view host's entry above stays until the
refactor's step C2 maps it onto this one (G1120).

## `logos-core-nim.host-ambient`

| | |
|---|---|
| Name | `logos-core-nim.host-ambient` (D25, G110) |
| Constraints | the empty map, `lcn_permissions.host_ambient = {}` (`src/logos_core/permissions/host_ambient.cddl`, a supporting schema); its only value encodes as `0xa0` |
| Containment (CA l.132) | equality of the decoded value: `0xa0` contains `0xa0` |
| Facility classes (CA l.396-402) | all seven: network, filesystem, persistent state, process, device, resources, placement |
| Enforcement component (CA l.404) | Runtime admission: the Runtime refuses to ask the Module Loader to realize an instance whose settings lack it, or whose execution decision does not allow it (G110, as revised 2026-11-13) |
| When it cannot be enforced (CA l.360, l.415) | the operation fails: the start or recovery is refused |
| When it is revoked (CA l.945-946) | the Runtime stops the execution form; intent and its origin are kept (RUNTIME l.3663) |
| Containment claim (CA l.362) | none |

**What it means.** host-ambient stands for the access an in-process module has anyway: whatever the
host process may do. Granting it grants all of it. No per-class limit can be expressed: the
constraints are the empty map, so a profile entry for "network only" or "this directory only" does
not exist here (G283). A module in a direct implementation runs in the host's address space, so
nothing between the module and the host's facilities could hold such a limit (SECURITY l.203-205).

**What is not enforced** for an instance holding `host-ambient` (`direct_*` and
`hosted_dynamic(process)`; a `sandbox` instance cannot hold it):
- No per-class or per-resource limit, no sandbox, container or operating-system enforcement: those
  belong to `permission-profile.v2` under `placement: "sandbox"` (G990), and containers to no
  profile.
- No per-module device restriction: the profile claims none, so CA l.406-407 do not apply (CAP-0292,
  CAP-0293).
- No permission is enforced by a module provider (CA l.417-420 do not apply, G286 as amended by G993).
- The Module Loader enforces nothing of its own for these placements (G280): it receives no decision,
  grant or settings. For `sandbox` the Loader and the Module Host enforce the compiled policy (G990).

## In policy

The Capability Authority gets the same profile through its wiring. A policy rule names a permission
with a `permission` pattern (`docs/AUTHORITY-POLICY.md`, "Scope patterns"), and a start is allowed only
by one rule, or one grant, holding its execution scope and every permission scope (G207, amended
2026-11-14). An undefined name or constraints that do not conform refuse the policy; in a request
they are `unknown-permission` and `invalid-constraints`. A grant naming a permission the selected
profile no longer defines, while it is active, keeps the authority from opening (fail closed).

## An instance's settings

While a profile is selected every module instance has its own **permission settings**: a complete,
ascending array of permissions with their constraints, a positive `revision`, and an application
status, `pending`, `applied` or `failed` (RUNTIME §9.3 l.2450-2532; DECISIONS I93). They are saved in
the instance's `prm` side record before any reply that reports them, and survive restarts. What the
host sees of them is in `docs/HOST-CONFIG.md`, "Permission settings with a profile"; the rules are:

- **Initial settings** (l.2468-2470; G110). The host provisions them in `permissions.initial`, by
  instance or by module; otherwise an instance starts with none (revision 1, `[]`, `applied`). A
  module's declaration (`requested_permissions`) never supplies them: it is what the module asks for,
  not what it is given. The Module Loader's settings are its construction's: the profile's minimum
  (G253).
- **Replacement** (l.2510-2516). `update_permission_settings` replaces the whole array at the expected
  revision. It is checked first (ascending, defined, conforming; RUN-0892), then saved, then
  reconciled. Settings authority is its own: it starts nothing and changes no intent (l.2508,
  l.2521).
- **Reconciliation: stop, then recovery** (l.2518-2529; G281). A direct module runs in the host
  process, so its access cannot be changed while it runs: every replacement of a running instance,
  widening or narrowing, stops it, keeping its execution intent and origin and with no failure
  classification (RUN-0914, RUN-1066). The settings are `pending` until nothing of the realization
  is left, then `applied`; the next admission enforces them, and orchestration resumes the instance
  by `recover_module`, decided for its retained origin with the new settings (l.2524, l.2526). An
  instance that is not running applies a replacement at once.
- **`failed`** (l.2519-2520; G281, G285). The settings are `failed`, with `failure:
  "enforcement-failed"`, when the stop passes its deadline (the old realization may persist with the
  old access), when a replacement arrives while such a realization may persist, and when a named
  permission is one no active point enforces (G280). The instance stays stopped: admission refuses it
  until a replacement is accepted, and the late end of the old cleanup restores nothing.
- **Restart** (l.2471, l.2518). Settings come back with their revision and status. No realization
  survives the process, so `pending` settles as the Runtime opens. A hosted instance whose Module
  Host of the previous run may still be running (its restart lock is held, G275) is the exception:
  its `pending` settings stay `pending` until the lock is taken, and then settle and are published. A
  store whose settings the selected profile cannot read (no profile, or an undefined permission) is
  refused: accepted settings are never dropped silently.

## Admission and the snapshot

The Runtime enforces host-ambient at admission, the one point it controls (G110, G284):

1. **Before any decision**, a start or recovery is refused `NOT_AUTHORISED` when the instance's
   settings are `failed` (classification `permission-enforcement-failed`) or lack the profile's minimum
   (`authority-denied`; l.2465). No authority is asked; a diagnostic names what is lacking.
2. **The execution decision** covers the execution scope and one permission scope per saved setting,
   as one set (CA l.339-341; G217). Under `capability-authority` one allow rule or one grant must hold
   all of them (G207). An allowed permission scope may be narrower than the one asked for; one
   broader, missing, or not asked for is an evaluation failure (CA l.560-561; CAP-0068, CAP-0084).
3. **The snapshot.** What the decision allowed is installed for that realization, and
   `get_execution_permissions` answers it (RUNTIME l.2491-2504; G282): the saved settings, or the
   narrower constraints the authority allowed, never the declaration. A replacement does not touch a
   running realization's snapshot (it stops the realization); a renewal that narrows an installed
   permission ends the execution like a denial.
4. **Revocation** (CA l.945-946). A revoked grant or a policy change that ends the execution
   authorization stops the instance (`authority-revoked`), intent and origin kept (CAP-0192,
   RUN-1066). `pending` is no grace period (RUNTIME l.2529).

Without a profile none of this runs: the decision carries the execution scope alone, and
`get_execution_permissions` is `unavailable`.

## Hosted instances

A `hosted_dynamic` instance runs in a Module Host process of its own (`docs/HOST-CONFIG.md`,
`module_host`; DECISIONS G264), and the same rules hold, with the Runtime still enforcing at
admission (DECISIONS I93, part 4b-4c):

- **Admission** (CA l.345-349; CAP-0065, CAP-0066). The Runtime refuses a start before the Loader is
  asked to realize the host's process, exactly as above. The execution decision's execution scope
  names the mode `local-transport` and the placement the instance's record selects (G272, amended by
  G992), beside the permission scopes. A decision allowing `sandbox` is enforceable only when the
  operating-system probe succeeded; a container is always an evaluation failure.
- **The snapshot.** A module in a host calls `get_execution_permissions` through its own Runtime
  Control binding and gets its realization's snapshot, as in process.
- **Reconciliation.** A replacement stops the hosted instance; its host is released and ends, then
  the settings are `applied`.
- **A stop past its deadline** (G269, G285). The Runtime ends the host by force: `cleanup-timeout`
  is recorded and the host's process group is killed. The old access ends with the process, so the
  settings stay `pending` until that end is confirmed and then become `applied`. The instance stays
  `error` (owner batch C 13), and orchestration resumes it on the settings event. The same holds at
  the shutdown grace and after the Module Loader's loss.
- **A host nothing ends.** When a release fails and the Loader still holds the realization
  (`cleanup-failed`), or an answer is lost while the Loader stays bound, the host may live on with its
  old access, as a direct realization may. The settings are then `failed`.
- **Process vs sandbox placement.** A `placement: "process"` host is a separate address space, not a
  sandbox: it gets the same operating-system access as any process of the Runtime's user, so
  `host-ambient` means the same thing there (SECURITY l.207-210), and OS-enforced permissions are
  refused on it (`CAP-0084`). A `placement: "sandbox"` host under `permission-profile.v2` enforces
  the installed `epOperatingSystem` snapshot at the OS kernel boundary before `dlopen()`, claims
  containment for the six sandbox permissions, and refuses `host-ambient`.

## A trap

An authorized `update_permission_settings` that removes host-ambient from the orchestration or the
authority instance stops it, and every later bring-up then fails `NOT_AUTHORISED` until the settings
are replaced. The library leaves this to the host's policy: grant no module the administration of
system instances' settings. logosd's default policy will not (step 4b-6).

## What BCP asks to be documented

- *The explicit permissions needed by deployed bootstrap and system-service integrations* (BCP
  l.365): host-ambient, for the orchestration instance and, under `capability-authority`, the
  authority instance; `create` refuses a configuration that does not provision them
  (`docs/HOST-CONFIG.md`, `permissions`). The Module Loader holds it by construction.
- *Permission definitions, constraint mappings, and the component that enforces each constraint*
  (BCP l.369): the table above; host-ambient's constraints are the empty map, and Runtime admission
  enforces it.
