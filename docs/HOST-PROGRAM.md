# Host programs and the host kit

**Contract for custom host programs and shared host groups.** Specs at `6cac8335` plus provisional `[D32]`
shared-module-host overlay (`98328ef0`); `l.N` is a line of the named spec at `6cac8335`.
Rows: G1110–G1137 (single-member host kit, host channels, resource folders, display sandbox),
G1300–G1306 (POSIX host groups), G1311–G1314 (Windows host groups and UCRT `lcn_member.dll`).

A **host program** is the program the Module Loader starts for a `hosted_dynamic` realization. Core ships one,
`logos-module-host` (the plain host). A deployment may name others in protected configuration and choose one per
module (§7). Every host program is built on the **host kit**: the member runtime, which core publishes as the C
library `liblcn_member` (§8), and links statically into the plain host.

This document is the contract between core and a host program. It says how the Loader starts one, what it
receives, what it must do, what it may do, and what it must not do. Anything it does not allow is not allowed.

## 1. What a host program is

- **Loader machinery.** A Module Host has no module identity, route, authority or lifecycle of its own (LOADER
  l.97-98). It performs the process-local ABI operations for one instance and destroys the context before an
  orderly end (l.93-95). [SPEC LOADER §1]
- **Deployment input.** Which program runs a module is a choice of process supervision and platform settings,
  which deployment configuration makes (LOADER l.107-110). It is not a field of a realization descriptor, a
  package manifest or a module's configuration. [SPEC LOADER l.107-110; G1121]
- **One instance.** In this revision a host program serves exactly one module instance (LOADER l.200). The kit
  keeps all of a member's state in one object (§5), so a later revision can run several members in one process
  without private copies of the library.
- **The ABI caller.** The kit is the ABI caller of LOADER §6 (l.385-403): it maps the staged library, resolves the
  ABI symbols, checks the module's name, initializes, serves, and destroys. A host program never does any of these
  itself (§6).

## 2. How the Loader starts a host program

The Runtime's supervision starts it (`runtime/hostsup.nim`, `runtime/hostspawn.c`). [G264, I147]

**On Linux and macOS:**

| What | Value |
|---|---|
| program | the absolute path that protected configuration names (§7), checked when the configuration is read: not a symbolic link, a regular file owned by the Runtime's user or by root, writable by its owner only, executable by its owner |
| `argv[0]` | the program's file name |
| arguments | `--parent=<pid>` (the Runtime's process); `--sandbox` for a `sandbox` placement; `--allow-core-dumps` when the host configuration allows core dumps (G795). Nothing else, and nothing per instance. |
| environment | only the names the configuration lists for that program (`env`, else `runtime.module_host_env`), each with the Runtime's own value; not even `PATH` |
| fd 0 | `/dev/null` |
| fds 1, 2 | the Runtime's own (its log) |
| fd 3 | **the carrier**: a connected `AF_UNIX` stream socket, the Runtime's private channel to this instance (`runtime/carrier.cddl`) |
| fd 4 | a provider's listener, when the instance provides a contract; else closed |
| fd 5 | the restart lock (G275); else closed |
| fd 6 | the system-service listener of the marked Package Manager (G492); else closed |
| other descriptors | closed |
| process | a process group of its own; every signal unblocked; SIGPIPE, SIGTERM, SIGINT and SIGHUP at their defaults; started with `posix_spawn`, never `fork` |
| macOS only | with `disclaim_responsibility` set for the program (§7), the spawn disclaims responsibility, so the system's privacy prompts name the program's own bundle whatever started the Runtime [G1101, G1123] |

**On Windows** both the plain host (`logos-module-host.exe`) and custom host programs linking `lcn_member.dll`
(`LCN_MEMBER_API_VERSION 3`, UCRT cross-built via `lib.mkLcnMember`; G1313–G1314) are supported for both solo
(`process`) and `--group` shared-host realizations. The arguments carry the handles (`--parent=<pid>`,
`--parent-handle=<h>`, `--carrier=<h>`, `--lock=<h>`, plus `--listener=<h>` and `--system=<h>` in solo mode, or
`--group` in group mode). In `--group` mode, `lcn.carrier_group_add_member` transfers each joining member's
connected `AF_UNIX` carrier (and optional provider listener) in-band via `WSADuplicateSocketW`
(`win_carrier_proto` / `win_listener_proto`, TRN-0358 live target-process handle authentication, G1311), and
the group host runs inside a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object (G1312). `lcn_member_sandbox`
fails closed on Windows (G998), and `host_channels` remain POSIX-only (C2).

## 3. What a host program must do first: the process duties

Before any member runs, and before anything else of the program's own that could start a thread, load a library
or open a descriptor that a module could later reach, a host program calls **`lcn_host_start`** (§8) on its main
thread. It does what the plain host does today, in this order: [G264, G795, G1111]

1. **Core dumps** off, unless `--allow-core-dumps` is among the arguments (G795).
2. **SIGPIPE ignored.** A write to a closed connection returns an error instead of ending the process.
3. **The parent.** On Linux the parent-death signal is set (`PR_SET_PDEATHSIG`); then, on every platform, the
   `--parent` pid is compared with the process's parent, so a Runtime that ended before that point is noticed. No
   `--parent` ends the process with status 2; one that does not match, with 70. **macOS has no parent watch:**
   there the carrier's end (§5) is what ends the host when the Runtime goes. None is added: it would need a thread,
   which the sandbox entry forbids (§9).
4. **fds 4 to 6** are kept close-on-exec. An open one is checked: fds 4 and 6 must be listening local stream
   sockets, fd 5 a regular file (the lock); anything else ends the process with status 2, since load-time code of
   the program could have opened that number before `lcn_host_start` ran. A number the Runtime left closed is held
   on `/dev/null`, so nothing the program opens later takes it and is served as a listener. (The Runtime's spawner
   closes fds 4 and 5 when it gives none, so its own descriptors never arrive there.)
5. **The carrier.** fd 3 must be a connected local stream socket, or the program was not started by a Loader: it
   prints that and ends with status 2. The carrier moves to a close-on-exec descriptor above 64 and is made
   non-blocking.

`lcn_host_start` returns the member's descriptors and whether `--sandbox` was given (§8), so a host program never
reads the arguments itself. It never returns on a failure: it ends the process with the status above, as the
plain host does, so every host program fails the same way.

A host program may do its own process duties after `lcn_host_start` (a GUI toolkit's settings, for example), as
long as they follow §6 and §9.

## 4. The carrier protocol

The carrier is private to core: its messages are `runtime/carrier.cddl`, and a host program never reads or writes
the carrier itself. The kit does.

- **The protocol's identifier.** The first frame the Runtime sends is `hello`, with the exact identifier of the
  protocol it speaks: `lcn.carrier/` and the lowercase hex BLAKE3-256 digest of, in order, `runtime/carrier.cddl`'s
  bytes (comments included), the names of the transport settings' fields in the order `init.transport` lists them
  (`carrier.cddl` l.161), and a fixed text describing the program's arguments and fds 3 to 6 (§2). It is computed
  from what the build embeds, never typed by hand. [G1114]
- **A different identifier is refused.** The kit compares it with its own. On a difference it sends
  `hello_refused` with both identifiers, prints them, and ends the process with status 3. A member that shares its
  process (`LCN_MEMBER_SHARED`, or a host group's) ends alone, and the process goes on [G1436]. The Runtime fails the
  realization with `realization-failed`: "the Module Host speaks carrier protocol <its>; this Runtime
  speaks <ours>: build both from one core revision". A first frame that is not `hello` (a Runtime older than this
  rule) is refused the same way. The shapes of `hello` and `hello_refused` never change, so every version can read
  them. [G1114]
- **The Runtime never loses the refusal.** It sends `hello` and goes on without waiting; when a later write fails
  because the host has already ended, it reads lane 0 before reporting the end, and `hello_refused` is an orderly
  end whose message the record keeps. [G1128]
- **So the Runtime and every host program must come from one core revision.** Downstream flakes follow the core
  revision the Runtime is built with.
- **Then**, for a `sandbox` placement, the `sandbox` message (§9); then `init`, and the instance's lane-0, lane-1
  and lane-2 traffic as `carrier.cddl` describes.
- **`init` carries the accepted artifact's digest** (`artifact_hash`, 32 bytes, and `hash_suite`), the values the
  Runtime accepted from the Package Manager or from protected bootstrap input (LOADER l.207-209), beside the
  staged path. The kit passes them to the before-load hook (§6.1). [G1115]

## 5. Running a member

A host program creates the member with `lcn_member_new` (the descriptors from `lcn_host_start`, its hooks) and
runs it with `lcn_member_run` on a thread of its choice. A member may run on another carrier the program holds:
`lcn_member_new` takes any connected local stream socket and makes it non-blocking and close-on-exec, as
`lcn_host_start` does fd 3. [G1110, G1111]

- **The thread that calls `lcn_member_run` reads the carrier** and never runs module code. The plain host calls it
  on its main thread. A host program whose main thread runs an event loop calls it on another thread.
- **The kit's own threads, per member:** the lifecycle thread (`init`, `apply`, `release` in order), the event and
  completion workers of the Runtime Control binding, the consumer's workers, its transport loop and its timer,
  and, for a provider, the endpoint's loop and dispatch workers. Module code runs on these, and on threads the
  module makes itself.
- **Every member's state is one object** (`host/state.nim`): its carrier and reply slots, its lifecycle, its
  binding, its consumer, its endpoint and its selected contracts. Nothing per instance is a process global. A
  callback from the module finds its member through the pointer the ABI hands back (the Runtime Control
  binding's `state`, the publish callback's user data, a handle); a kit thread knows its member from the start.
  [G1110]
- **The release.** At `release` the kit waits for the callbacks in flight, calls `_MODULE_destroy` exactly once,
  and sends `released` (LOADER §9; G267). Then, by default, it **ends the process at once** with status 0 (97 in
  an armed audit build, I92), without exit handlers, as the plain host always has. A host program that sets
  `LCN_MEMBER_RETURN` instead gets `lcn_member_run`'s return with that status, once the member's threads have
  ended and its descriptors are closed; the restart lock (fd 5) stays open until the process ends (G275). Nothing
  the Runtime waits for follows `released` on the carrier in either mode. Once `_MODULE_destroy` has returned, no
  callback of the module's begins: no event handler, observer, subscription-end report or completion, whether of
  a route handle or of the Runtime Control binding (a module that left one open at destroy is at fault, as with a
  leaked handle). A program ends the process with that status promptly after its last member returns: the
  Runtime's stop waits for the process's end (LDR-0117, LDR-0138), bounded by the stop deadline, and the member's
  own end in the return mode (its threads stopped and joined, its jobs run to their end) counts against that
  deadline too. [G1112]
- **Carrier loss ends the process** at once with status 70, without destroying the context, in every mode
  (RUNTIME l.909-911; RUN-0812): a frame that does not decode, an unexpected message, a reply to no request, the
  carrier's end before `released`. [SPEC RUNTIME l.909-911]
- **Initialization failures** come back to the Runtime as `init_failed`, and the Runtime ends the host. A host
  program does nothing for them.
- **Under `--sandbox`, no member runs unsandboxed:** if `lcn_host_start` reported `--sandbox` and
  `lcn_member_sandbox` was never called, or returned -1, `lcn_member_run` ends the process with status 70 (§9).
- **An ended member's state stays** for the life of the process: the binding's `state`, the publish callback's
  user data and route handles lead to it, so a module thread that outlives `_MODULE_destroy` (a module fault) gets
  NOT_READY from the kit instead of reading freed memory. `lcn_member_free` frees only what `lcn_member_run` no
  longer needs. [G1110]

## 6. Hooks

A host program passes `lcn_member_hooks_t` to `lcn_member_new`. Each hook may be `NULL`.

### 6.1 Before the load: "may this be loaded?"

`before_load(host_data, module, hash_suite, digest, digest_len, path, reason, reason_cap)` [G1113]

- **When.** On the member's lifecycle thread, after `init` arrived and after the sandbox was applied (§9), before
  the library at `path` is mapped. Once per member.
- **What it gets.** `module`: the expected module name (`init.module`, which the ABI symbols must carry,
  LOADER l.391-392). `hash_suite` and `digest`: the accepted artifact's digest (§4). `path`: the Loader's private,
  read-only copy of the library, which `stage` checked against that digest before the host was started
  (`runtime/artifact.nim`; LOADER l.212-215).
- **What it answers.** 0: load it. Anything else: refuse, with a reason in `reason` (at most `reason_cap` bytes,
  UTF-8, NUL-terminated). The kit replaces invalid bytes and clips the whole message below to 512 bytes (the
  limit of `init_failed`'s message), so a long reason loses its end.
- **A refusal fails that member alone:** `init_failed` with `realization-failed` in phase `bind`, message "the host
  program refused to load <module>: <reason>". The library is never mapped and none of its code runs. [G1113]
- **It compares digests, not files.** The bytes the kit maps are the bytes the Loader checked against the same
  digest. The hook needs no second read; it must not open another file in the library's place, and must not keep
  `path` for later.
- **It must return promptly** (the startup deadline bounds the whole start) and must not call back into the kit.
- **A host program whose library path can reach code that only a checked module may load** (an adapter its stubs
  forward to, for example) **must have this hook,** and must not give that code's folder to any other host
  program.

### 6.2 The main thread: "run this there"

`run_on_main(host_data, fn, arg)` [G1116]

- **What the kit runs through it:** exactly the three lifecycle entries of the module, `_MODULE_init`, the live
  configuration hook, and `_MODULE_destroy`. Nothing else: provider calls, event handlers and completions run on
  the kit's workers (INTERFACE l.1942-1947), and the ABI makes no fixed thread part of it (RUNTIME l.1066-1067).
- **All three `_MODULE_destroy` calls go through it:** at release, after an `init` that returned an invalid
  result, and when the provider's endpoint cannot be served.
- **What it must do:** run `fn(arg)` on the program's main thread and return after `fn` returned. Called on the main
  thread itself, it calls `fn` at once. The kit's lifecycle thread waits meanwhile. A hook that returns without
  having run `fn` ends the process with 70: the entry's result would otherwise read as success. Qt's
  `BlockingQueuedConnection` returns so when the receiver's loop ended before the call ran, so the loop must keep
  running until `lcn_member_run` has returned (below).
- **`fn` marks the thread for the call:** it makes the member current and marks the thread as the host's (the mark
  Runtime Control calls carry as `runtime_thread`), and restores both after. The host program does nothing for it.
- **The library's load-time code** (its constructors, static initializers) runs on the lifecycle thread when the
  kit maps it, not through this hook. It must create no toolkit objects; a toolkit's libraries that modules need
  are linked into the host program itself.
- **Without it** (`NULL`) the kit calls the entries on its lifecycle thread, as the plain host does.
- **The main thread's rules** while a member lives:
  - it keeps running its loop, so posted work runs;
  - it never waits for something a lifecycle entry may need: a member's `init` or `destroy` could be waiting for
    it. The case to name: with the executor set, a synchronous Runtime Control call made on the main thread whose
    completion needs a lifecycle entry of another member of the same host (stopping, starting or reconfiguring
    it) cannot finish, and the stop deadline then ends the host (design note O7's "known price"). With one member
    per host, as in this revision, it cannot happen. It is a rule for host programs and the modules they run; the
    kit refuses no such call, since the spec allows it and one member cannot deadlock on it;
  - its loop ends only after `lcn_member_run` has returned (or the process has ended at release).
- **A module still must not rely on the main thread** (RUNTIME l.1066; INTERFACE l.1946): another host program, or
  a direct realization, calls it elsewhere. An adapter that needs a toolkit's thread moves its work there itself;
  the hook only saves it a hop.

### 6.3 Host channels: `on_channel`

`on_channel(host_data, channel, peer_module, peer_instance, fd)` [G1129, G1130]

- **What it delivers:** one end of a Runtime-created `AF_UNIX` `SOCK_STREAM` socket pair (`O_CLOEXEC`, `O_NONBLOCK`,
  and `SO_NOSIGPIPE` on Darwin) between two running Module Hosts configured via `host_channels` (or
  `runtimeSetHostChannel`, G1132). Both endpoints must have completed `initialized` (`Ready`) before the Runtime sends
  `lcn.carrier_channel_open`; direct realizations never match. `peer_module` and `peer_instance` are the Runtime's
  authenticated records, never supplied by the peer.
- **Ownership & lifetime:** ownership of `fd` transfers to the host program, which MUST close it when done. The three
  strings are borrowed NUL-terminated UTF-8 strings valid only for the duration of the callback. When `on_channel` is
  `NULL`, the kit closes the received descriptor immediately.
- **Thread & teardown:** invoked on a dedicated per-member kit delivery thread (never on the carrier reader thread),
  fed from a bounded queue (capacity 64; overflow closes and drops the descriptor rather than stalling the carrier).
  At `release`, **before** `_MODULE_destroy` runs (in both default and `LCN_MEMBER_RETURN` modes), the kit closes the
  queue, closes any undelivered descriptors, and joins the delivery thread so no `on_channel` callback can race with
  or run after `_MODULE_destroy`. The callback must return promptly and must not call back into the kit.

## 7. Choosing the host program

[G1121, G1122, G1123]

- **`runtime.module_host`** stays the default program for every `hosted_dynamic` instance (docs/HOST-CONFIG.md).
- **`runtime.host_programs`** names further programs: each a `name` (1 to 64 bytes, each once), an absolute `path`
  checked as `module_host` is, an optional `env` list that replaces `module_host_env` for it (absent: it gets
  `module_host_env`'s names), and, on macOS only, `disclaim_responsibility`. They need `module_host`.
- **`host_program_assignments`** chooses one per module: an entry names a `module` and optionally an `instance`,
  and the `program` by name; each module, and each instance, once. The entry naming the instance (under that
  module) wins, else the module's entry, else `module_host`; created instances and package-backed ones resolve
  the same way, by their module. A name no program defines, and the Module Loader, are refused when the
  configuration is read. The engine picks the program where the realization goes to the Loader, and the
  supervisor spawns that path with that program's environment.
- **An installer picks a name, never a path.** The names and their paths are protected deployment input; only the
  assignment of a defined name to a module may come from an installer's approval, through the daemon that writes
  the configuration. A module, a package or a caller never supplies a path.
- **Changing an assignment at run time.** An in-process daemon calls
  `runtimeSetHostProgram(rt, module, program: Opt[string])` (not exported from `liblogos_runtime`, like
  `runtimeReplaceProtectedInput`, G965): `program` names a program `host_programs` defines, or none to remove the
  module's entry. Module-wide entries only: an instance's entry stays the configuration's. It applies to hosts
  started afterwards (starts, restarts, created instances); a running host keeps its program. Anything refused
  changes nothing. It does not write the configuration: the daemon writes the entry too, in the same operation,
  so it survives a restart, where the configuration is the truth. Without it a newly installed module's
  assignment would wait for the node's restart. [G1126]
- **Optionally, package-backed processes need an assignment.** With `runtime.require_host_assignment: true`, a
  package-backed instance placed in `process` with no assignment (instance or module) is refused at each start,
  restarts included, by the Runtime before it calls the Loader (classification `other`, the reason naming the
  module; the host's log says so too), whoever granted its permissions. Configured entries that are not package-backed keep `module_host`. An explicit assignment to a
  program whose path is the plain host is then how a deployment states that a module runs unsandboxed (Windows
  needs it). [G1127]
- **`disclaim_responsibility`** (macOS): the spawn looks up `responsibility_spawnattrs_setdisclaim` with
  `dlsym` (a private call: nothing links against it) and calls it on the spawn's attributes, so the program is
  responsible for itself. It is for a program inside an app bundle, so the privacy prompts of the system name that
  bundle whatever started the Runtime (spike experiment 1, G1101). Without the call, or if it fails, the spawn
  fails (`loader-realization-failed`): the operator asked for it. A configuration that sets it on another
  platform is refused. Only a named program's spawn uses it; `module_host`, the remote programs and listeners do
  not. [G1123]

## 8. The library: `liblcn_member`

The Nix output `lcn-member` holds `lib/liblcn_member.so` (Linux) or `lib/liblcn_member.dylib` (macOS, install name
`@rpath/liblcn_member.dylib`), `include/lcn/member.h` and `lib/pkgconfig/lcn-member.pc`. C and C++. [G1124]

```c
#define LCN_MEMBER_API_VERSION 3

typedef struct lcn_member lcn_member_t;

typedef struct {
  uint32_t size;          /* sizeof(lcn_member_fds_t) */
  int carrier, listener, lock, system;   /* -1: none */
  int sandbox;            /* 1: started with --sandbox; call lcn_member_sandbox (§9) */
  int group;              /* 1: started with --group; call lcn_group_run (v3) */
} lcn_member_fds_t;

typedef int (*lcn_member_before_load_fn)(void *host_data, const char *module,
    const char *hash_suite, const uint8_t *digest, size_t digest_len,
    const char *path, char *reason, size_t reason_cap);
typedef void (*lcn_member_run_on_main_fn)(void *host_data, void (*fn)(void *), void *arg);
typedef void (*lcn_member_channel_fn)(void *host_data, const char *channel,
    const char *peer_module, const char *peer_instance, int fd);

#define LCN_MEMBER_RETURN 1u  /* lcn_member_run returns at release instead of ending the process */
#define LCN_MEMBER_SHARED 2u  /* member shares the process (carrier loss ends this member only) */

typedef struct {
  uint32_t size;          /* sizeof(lcn_member_hooks_t) */
  uint32_t flags;
  void *host_data;
  lcn_member_before_load_fn before_load;   /* NULL: every load is allowed */
  lcn_member_run_on_main_fn run_on_main;   /* NULL: the lifecycle thread */
  lcn_member_channel_fn on_channel;        /* NULL: close received fd */
} lcn_member_hooks_t;

typedef int (*lcn_group_member_add_fn)(void *group_data, uint64_t member_seq,
    const char *module, const char *instance, lcn_member_hooks_t *out_hooks,
    char *reason, size_t reason_cap);
typedef void (*lcn_group_member_remove_fn)(void *group_data, uint64_t member_seq,
    void *member_host_data, int exit_status);

typedef struct {
  uint32_t size;          /* sizeof(lcn_group_hooks_t) */
  void *group_data;
  lcn_group_member_add_fn on_member_add;       /* NULL: inherit base hooks */
  lcn_group_member_remove_fn on_member_remove; /* NULL: no removal callback */
} lcn_group_hooks_t;

/* §3. Never returns on a failure. */
void lcn_host_start(int argc, char **argv, lcn_member_fds_t *out);

/* §9. Main thread, one thread in the process, before lcn_member_run. 0, or -1 and err. */
typedef struct {
  uint32_t size;
  const char *const *read_only; size_t read_only_len;
  const int *keep_fds;          size_t keep_fds_len;
} lcn_sandbox_extra_t;
int lcn_member_sandbox(lcn_member_t *m, const lcn_sandbox_extra_t *extra, char *err, size_t err_cap);

lcn_member_t *lcn_member_new(const lcn_member_fds_t *fds, const lcn_member_hooks_t *hooks,
                             char *err, size_t err_cap);
int lcn_member_run(lcn_member_t *m);     /* §5 */
void lcn_member_free(lcn_member_t *m);   /* after lcn_member_run returned */
int lcn_group_run(const lcn_member_fds_t *fds, const lcn_member_hooks_t *hooks,
                  const lcn_group_hooks_t *group_hooks, char *err, size_t err_cap);
void *lcn_current_member_host_data(void);
const char *lcn_member_protocol(void);   /* §4's identifier */
```

- **A struct's `size`** is the caller's `sizeof`, and must be this library's: a size smaller than this version's
  (`lcn_sandbox_extra_t` version 1; `lcn_member_hooks_t` version 2; `lcn_member_fds_t` and `lcn_group_hooks_t`
  version 3) is refused, and so is a
  larger one, which comes from a newer header than the library (§4: build both from one core revision).
- **Host groups (`--group`, `lcn_group_run`, `LCN_MEMBER_API_VERSION 3`; [G1300–G1302, G1311–G1314]).** When the
  Runtime starts a shared group host (`host_groups`, `placement: "process"` on POSIX and Windows), it passes
  `--group` (setting `lcn_member_fds_t.group = 1`; never combined with `--sandbox`). The host program calls
  `lcn_group_run`, which accepts member additions over the group control carrier (`group_add_member` carrying the
  Runtime-authenticated `module` and `instance` identifiers plus transferred `carrier`/`listener` descriptors via
  `SCM_RIGHTS` on POSIX or `WSADuplicateSocketW` `win_carrier_proto`/`win_listener_proto` on Windows), invokes
  optional `group_hooks->on_member_add` to customize per-member `out_hooks` (e.g., distinct `host_data`), runs each
  member on its own thread with `LCN_MEMBER_RETURN | LCN_MEMBER_SHARED` (never unmapping loaded member code while
  the group runs, `LDR-A013`), and invokes `group_hooks->on_member_remove` after each member thread finishes. On
  Windows, `groupRun` always adopts duplicated handles upfront and closes them via `fdClose` on any `on_member_add`
  refusal (`gaError`) so refused admissions never leak sockets (`P6-C4`). Inside any member-scoped callback
  (`before_load`, `run_on_main`, `on_channel`, or module lifecycle code invoked via `run_on_main` on the main
  thread), `lcn_current_member_host_data()` returns the active member's `host_data` (or `NULL` outside a member
  scope).
- **`lcn_member_new` refuses fd 0, 1 or 2** as `listener`, `lock` or `system`: none is -1, and only a struct left
  at zero names them.
- **The library holds its own Nim runtime,** started when it is loaded, and installs no signal handler (built
  with `-d:noSignalHandler`, G340). It exports the `lcn_` functions above and, as every Nim library built with
  `libvisibility` does, its own `liblcn_memberNimMain` and `liblcn_memberNimDestroyGlobals` and BLAKE3's
  functions (`blake3_`, and on x86_64 Linux its assembly's `_blake3_` names; the flake check `lcn-member-link`).
- **`lcn_member_sandbox`** takes the program's extra read-only paths and kept descriptors (§9).
- **Nix:** `packages.<system>.lcn-member`, or `lib.mkLcnMember { pkgs }` to build it from another nixpkgs (common's
  Nim overlay applied to it; whether Nim and the locked dependencies build there is the caller's check).
- **Build the host program and the Runtime from one core revision** (§4).
- **Windows (`G1313`–`G1314`):** `lib.mkLcnMember { pkgs }` cross-builds UCRT `bin/lcn_member.dll` +
  `lib/liblcn_member.dll.a` (verified by `checks.x86_64-linux.lcn-member-windows-ucrt`: UCRT `api-ms-win-crt-*`
  only, zero `msvcrt.dll`, exact 8 `lcn_*` exports, zero test hooks). `LCN_MEMBER_API_VERSION 3` stays ABI-identical
  across Linux, macOS, and Windows by holding Windows `parentHandle`/`lockHandle` process-globally after
  `lcn_host_start`; `lcn_member_sandbox` fails closed with `-1` (`G998`).

## 9. The sandbox entry

For a `sandbox` placement the Runtime starts the program with `--sandbox` and sends the `sandbox` message before
`init`. A host program then calls **`lcn_member_sandbox`** before `lcn_member_run`, on its main thread, while the
process has one thread: before it starts a toolkit, a thread pool or anything else that may start a thread.
[G1117–G1120]

- **What it does.** It reads `hello` first and checks the protocol (§4), so a wrong protocol is refused before
  anything changes. Then it reads the `sandbox` message from the member's carrier: the policy the Runtime compiled
  from the instance's permission settings (`sandbox.compileSandboxPolicy`): reads, writes, network, process
  creation and limits. It adds the caller's read-only paths and kept descriptors, applies the platform's sandbox
  (Linux: Landlock, seccomp and `NO_NEW_PRIVS`; macOS: the Seatbelt profile), and acknowledges. On a failure it
  reports it to the Runtime and returns -1 with the reason. Nothing of the module has been loaded.
- **The kit does not rely on the program to stop.** After a -1, and when `lcn_host_start` reported `--sandbox` but
  the entry was never called, `lcn_member_run` ends the process itself with status 70. [G1118]
- **The parameters name only read-only paths and descriptors.** Network, process creation and limits come from the
  permission settings alone, and the caller has no second deny list. [G1117]
  - **`read_only`**: the program's own install files it must read after the sandbox (its libraries, plugins, data
    files). Each absolute, canonical (the path is its own `realpath`), present, and not `/`. Read is enough to
    load a library: Landlock checks execute only at `execve` (G1061), and on macOS `file-read*` lets a library load
    under a default-deny profile (checked on macOS 27.2). A program there is never executed on Linux (no `EXECUTE`
    in the rule); on macOS, when the permission settings allow process creation, one can run, inheriting the
    sandbox. Never a path from the program's arguments or environment, from a package or from a module. A refusal
    names the entry by its position (`read_only[2]`), never the path: it reaches the Loader's error (LOADER
    l.633-635).
  - **`keep_fds`**: descriptors the program opened before the sandbox and keeps after it: a channel to another
    process, for example. Each above 2, none of the member's own (the carrier, fds 4 to 6), and a connected
    `AF_UNIX` stream or sequenced-packet socket that is not listening. A file or a listening socket is refused: an
    open file keeps the access it was opened with, and files are granted as paths. Fd 3 is free once
    `lcn_host_start` moved the carrier, so a program's first socket may be kept where it lands.
  - At most 64 of each.
- **Every other descriptor is closed,** besides 0 to 2, the member's own (the carrier, fds 4 to 6) and `keep_fds`,
  after the checks and before the sandbox: Linux `close_range`, macOS the process's own list. [G1118]
  - **macOS guarded descriptors.** A system library may open a descriptor with a close guard, and closing one ends
    the process with signal 9: the host is gone with no reason acknowledged. That fails closed, but call the entry
    before anything that may open one (a framework's start-up, say), as the one-thread rule already asks.
- **One member.** The sandbox confines the whole process to one member's policy: the entry refuses when the process
  made another member, and `lcn_member_new` refuses after it. [G1118]
- **One thread.** The entry refuses to run in a process with more than one thread: Landlock binds the calling
  thread, and a thread started before it would run unconfined. [G1119]
- **Resource folder & display integration (C2, G1133–G1136).** The `sandbox` message carries an optional
  read-only `resource_dir` (from protected `resource_folders`) and optional `display: true` (Linux Landlock
  ABI ≥ 3 font/timezone rules), replacing the retired legacy Linux sandbox C helper (G1321). [G1120, G1133–G1136]
- **Off Linux and macOS** the entry refuses: Windows advertises no `sandbox` placement (G998).

## 10. What a host program must not do

- Read or write the carrier, fds 4 to 6, or a member's descriptors after handing them to the kit.
- Map, load or call into the module's library itself, or load any other copy of it.
- Pass anything from its own arguments, environment or files to a module as configuration, state or a path. A
  module's inputs come from the Runtime in `init`.
- Change SIGPIPE's disposition, or install handlers for signals the kit's threads rely on.
- Create a child with `fork` while a member lives.
- End the process while a member's `init` or `destroy` runs, except through the kit (§5).

## 11. Tests

- **The plain host** links the member code statically and runs every hosted suite as before.
- **Through the C entry:** `src/logos_core/testing/cmember_host.c` is a host program written against `lcn/member.h`
  and linked to `liblcn_member`. `test_module_host`, `test_hosted`, `test_hosted_routes` and `test_sandbox` run with
  it as well as with the plain host (`LCN_TEST_HOST_FORM=c`, test support only), so the published entry is tested.
- **Per-member state:** the same C host runs two members on two carriers in one process (test support only; the
  Runtime starts no such host in this revision), with `LCN_MEMBER_RETURN`: a Runtime Control call from one
  reaches its own carrier only, the other keeps serving its endpoint after the first's release, and a thread of
  the first module that calls its binding after its member ended gets NOT_READY.
- **The hooks:** a refusal from `before_load` (phase `bind`, no code mapped, the reason in the record); the
  arguments it gets; `run_on_main` running the three entries on the C host's main thread and nothing else there.
- **The protocol:** a host program from another protocol is refused with both identifiers, and a first frame
  other than `hello` is refused; the refusal reaches the record even when the Runtime's next write fails (a 1 MiB
  configuration). In a shared process both end that member only: the other keeps running and is released in order
  (H-32), and a group host goes on (HG-41) [G1436].
- **The C form runs with `LCN_MEMBER_RETURN`;** the plain host keeps ending the process at release, so both endings
  are tested.
- **Start and sandbox:** wrong kinds on fds 4 to 6 end with 2; `--sandbox` is reported; `lcn_member_run` ends with
  70 when the sandbox entry failed (`test_sandbox` in the C form) or was never called under `--sandbox`.
- **The sandbox entry's extras** (`test_sandbox_c`, "sandbox.entry"): a read-only path is readable after the
  sandbox and a library loads from it, a path outside is not; the kept socket works; a descriptor not kept is
  closed; no member is made after it; each refusal (a second thread, `/`, a relative path, a link, an absent path,
  a kept file, listening socket, datagram socket, 0 to 2 or the member's own, another member made first) is
  acknowledged with its reason and the run ends with 70.
- **Host programs** (`test_hosted`, "host programs per module", with a stand-in program,
  `tests/support/hostprogstand.nim`, that records its path, its variables and its responsibility, then becomes the
  plain host) and **host groups** (`test_host_groups`, `test_host_groups_c` exercising `LCN_MEMBER_API_VERSION 3`,
  `lcn_group_run`, `lcn_group_hooks_t`, `lcn_current_member_host_data`, `--main-loop`, and `on_channel` across
  interleaved group members).
  host): an assignment chooses the program and its variables replace `module_host_env`, the instance's entry wins,
  `runtimeSetHostProgram` changes the program of the next start and not a running host's, none removes it, and an
  undefined name is refused; on the Mac the disclaimed program is responsible for itself and a missing call fails
  the start. `test_host` refuses each wrong configuration; `test_package_selection` refuses a package-backed
  process with no assignment under `require_host_assignment`.
