# Mobile embedding guide (Android and iOS)

This document describes how to embed Logos Core (`liblogos_runtime` / `LogosRuntime.framework`) and native modules inside an Android or iOS application using the direct-static mobile baseline (mobile tiers M1 and M2; `docs/DECISIONS.md` G900–G948, G954–G956).

> **Status and scope:** Mobile is an experimental embedding target and makes **no conformance claim** in M2.
> Per D5 and G103 (b), only `storage_module` and `delivery_module` (without RLN and without discovery) are in scope for mobile product planning; `rln_module` and `openmetrics_module` are built and loaded in the M2 demo apps (`logos-node-nim/mobile/`) for integration testing only and are **not supported on mobile**.

## 1. Platform floors and target matrix

| Platform | Minimum OS / API floor | Built and audited | Run in M2 |
|---|---|---|---|
| **Android** | API 33 (Android 13; I46) | `arm64-v8a` (`aarch64-linux-android33`), `x86_64` (`x86_64-linux-android33`) | `x86_64` on API 35 KVM emulator (G124 (a)) |
| **iOS** | iOS 15.0 (I47) | `arm64` device (`iphoneos`), `arm64` simulator (`iphonesimulator`; `x86_64-apple-ios` dropped, G910) | `arm64` on newest installed iOS Simulator (iOS 27.2; G124 (a)) |

- **Floors are build settings:** Nothing in M1 or M2 executes at API 33 or iOS 15.0, and no physical phone or tablet is run (G124 (a)).
- **Android 16 KiB page alignment:** Every Android `.so` (Runtime, modules, and host JNI libraries) is linked with `-Wl,-z,max-page-size=16384`, and APKs are aligned with `zipalign -f -P 16 4` before signing with `apksigner` (G910, G946).
- **Android SDK/NDK:** Nix builds source the NDK and SDK solely from `logos-sdk-common` (`android-ndk`, `android-sdk`; I46, G915, G920). iOS builds invoke the host Mac's Xcode (`DEVELOPER_DIR`, `SDKROOT`, and deployment targets unset; D31, I47).

## 2. Direct-static architecture

Mobile applications run Logos Core and all modules inside a single OS process (D11, D19, G106 (a)):

1. **`-d:lcnDirectStaticOnly` (G900):** Enabled by default in core's source for Android and iOS builds. The Module Loader advertises and realizes `direct_static` alone; configuration validation refuses `direct_dynamic`, `hosted_dynamic`, `module_host`, and `remote_program`, and runtime `create_module` with `direct_dynamic` answers `unsupported-strategy`. No `dlopen`, `dlsym`, `posix_spawn`, `fork`, or `exec*` symbols are linked from core objects.
2. **One library per module, strict symbol isolation (G106, G910):** Each module is built as its own shared library (`.so` on Android; `.framework` or `@rpath` `.dylib` embedded in `App.app/Frameworks/` on iOS) with an explicit linker export list (`.map` on ELF, `.exports`/`.exp` on Mach-O) and passes `logos-sdk-common`'s `mobile-audit`:
   - exports match the module's linker list exactly;
   - zero undefined symbols resolved across our libraries (every undefined symbol belongs to the platform C/system libraries);
   - zero `libc++_shared.so` (Android C++ dependencies link `-lc++_static -lc++abi`);
   - zero forbidden loader/process-spawn symbols (`dlopen`, `android_dlopen_ext`, `dlsym`, `dlvsym`, `posix_spawn*`, `fork`, `vfork`, `exec*`, `fexecve`, `system`, `popen`).
3. **Static registration tables (`lcn-common static-table`, G905):** For every module (Nim, Rust, or C++), generate `<module>_static.{h,c}` directly from the module's linker export list:
   ```sh
   lcn-common static-table --out:gen --module:<module_name> <linker-list.{map,exports,exp}>
   ```
   Link the generated `.c` files with the host and register each `logos_runtime_native_binding_t` via `logos_runtime_register_binding` before `logos_runtime_start`. The host itself links zero `dlopen`/`dlsym`/`dlvsym` calls.
4. **Built-in reference orchestrator (`builtin_orchestrator: true`, G954–G956):** Because the Host Embedding API's six C functions expose no module call surface (`RUNTIME` l.3971–3972), set `builtin_orchestrator: true` in `logos-core-nim.app-config.v1` and name an orchestration instance on `lcn_orchestrator`. `liblogos_runtime` registers its built-in orchestrator automatically, starts the Capability Authority (`ca`) and all configured modules, preserves persisted intents across restarts and `SIGKILL` (`store_dir`), and enforces per-instance restart policies.
   - **Mandatory `"disabled"` restart overrides (G956):** Configure `restart: "disabled"` overrides in the orchestrator's provisioned settings for `storage`, `delivery`, and `rln` (which cannot safely re-initialize after failure in the same process lifetime).
5. **App-side caller module (`demo_module`, G944):** To invoke module contracts from native app code, embed a small confined caller module (`lcn-gen kit --module:<name>` + `lcn-gen calls`) realized `direct_static` beside the other modules, exposing one C entry point (allowed by name in `mobile-audit`) that calls modules over Runtime routes. It must never hold `start_module` or `module-execution` grants; the built-in orchestrator owns startup.
6. **Build-time configuration generation (G955):** Generate `logos-core-nim.app-config.v1` CBOR using a tool compiled against the **exact same `logos-core-nim` revision** as `liblogos_runtime`, including:
   - real `capability-authority` policy (`logos_capability_authority`, not `allow-all`), using `orchestratorNeeds(settings)` for `orch`'s grants and least-privilege route/event rules for every module;
   - primary contract and implemented interface `logos.schema_commitment` entries computed from the shipped CDDL documents (G924);
   - module configuration declarations (`configuration-declaration.cbor`) and provisioned configuration CBOR.

## 3. Mandatory host rules

Every Android and iOS embedding host **must** follow these rules (enforced in `logos-node-nim/mobile/demo/demo_host.c` and the Android/iOS demo shells, G945–G947):

1. **Read-only `app-config.cbor`:** Load the configuration bytes from read-only application content — APK `assets/` via `AAssetManager` on Android, and `Bundle.main` on iOS. Never load `app-config.cbor` from a world- or app-writable data directory.
2. **Redirect `stderr` before `logos_runtime_create`:** Redirect file descriptor 2 (`dup2`) to an app-internal log file before calling `logos_runtime_create`, so Runtime and built-in orchestrator diagnostics (`lcn_orchestrator`, G955) are captured cleanly.
3. **Ignore `SIGPIPE` before `logos_runtime_create`:** Install `SIG_IGN` for `SIGPIPE` via `sigaction` on **both iOS and Android** before `logos_runtime_create` (G924, G945). The Runtime leaves signal dispositions untouched (G340); without `SIG_IGN`, a peer socket drop while backgrounded or mid-transfer terminates the app process with `SIGPIPE`.
4. **Raise soft `RLIMIT_NOFILE` on iOS before `logos_runtime_create`:** iOS processes start with a low soft file-descriptor limit (256 on the simulator, G924). Raise `rlim_cur` (e.g., to 4096, capped at `rlim_max`) before `logos_runtime_create`. (Android API 35 already provides `32768`.)
5. **Single Runtime per process lifetime:** Never create a second `logos_runtime_t` in the same process (even after `logos_runtime_destroy`). On Android, host the Runtime inside a **Foreground Service** with a declared `android:foregroundServiceType` (e.g., `dataSync`) so the Runtime outlives `Activity` recreation and backgrounding (G946).
6. **Terminate clean shutdown with `_exit(0)`:** After `logos_runtime_request_shutdown` → `logos_runtime_wait_for_shutdown` → `logos_runtime_destroy`, flush and `fsync` logs and terminate the process with **`_exit(0)`** — never `exit()` and never returning from `main` (G945). Modules such as `delivery_module` can retain detached background threads (G531) that race C++/Nim/Rust static destructors during normal `exit()`.
7. **Zero dynamic loading in the host:** Verify with `llvm-nm` / `nm -u` that the Android JNI library and iOS app executable contain zero undefined `dlopen`, `dlsym`, `dlvsym`, or `android_dlopen_ext` references. On iOS Swift apps, compile with `-Xfrontend -disable-autolinking-runtime-compatibility*` so Swift back-deploy shims do not pull `_dlsym` (G947).
8. **Android local transport (`logos.local.unix-stream`, G925):** Android keeps the local unix-stream profile (`SO_ACCEPTCONN` and `SO_PEERCRED` both work inside `untrusted_app`). The endpoint base (`runtime.endpoint_dir`) **must** be a `0700` directory owned by the app under `files/` — never `files/` itself, which the Android framework creates with mode `0771` and `checkBase` refuses. Leaving `runtime.endpoint_dir` unset uses the Runtime's default `<work_dir>/endpoints`, which the Runtime creates with mode `0700` (and sockets `0600`).

## 4. State directories, backups, and keystores

- **App-internal storage only:** Place `work_dir`, `store_dir`, and `state_root` strictly inside the app's private internal storage — never on external or shared storage:
  - Android: `/data/user/0/<applicationId>/files/<subdir>/{work,store,state}`
  - iOS: `<AppDataContainer>/Library/Application Support/<subdir>/{work,store,state}`
- **Path separation:** All three paths must be absolute, and `store_dir` must be distinct from `work_dir` and `state_root` (`docs/HOST-CONFIG.md`).
- **iOS and Android backup exclusion (required):** Before calling `logos_runtime_create`, create the state root directory (and `store_dir`, `key_file`, and `snapshot_file` parent directories when `remote.in_process` is used) with mode `0700`, set `URLResourceValues.isExcludedFromBackup = true` on iOS (G947), and disable Android Auto Backup (`android:allowBackup="false"` / `fullBackupContent` exclusion). Private keys (`key_file`), trust snapshots (`snapshot_file`), durable trust-mark / exposure state (`store_dir`), RLN keystores, and local block stores must never be copied to iCloud, Android Backup, or host backups.
- **A missing remote trust mark (`remote.in_process`, G1002):** a start that finds no `<store_dir>/remote-trust-mark.cbor` in a store that is not new is refused until `remote.in_process.trust_reestablish_revision` names the snapshot's revision; remove the field after that start, since a start that carries it while the mark exists is refused (`docs/HOST-CONFIG.md`). Deleting the whole store still resets the mark: a store that did not exist, or held nothing but its lock file, when the start took the store lock is new, and its first start takes the snapshot whole (G1002). Keeping `store_dir` and `snapshot_file` out of backups is what stops an older store and snapshot coming back together.
  - **Who sets the field:** on a phone the app writes the configuration, so the field must come from an explicit act, by a person or by the channel that delivered the snapshot, and never from a retry. An app that answers the refusal by setting the field to the snapshot's revision and starting again has turned the owner's "new store only" back into "keep as built".
  - **Remote turned on for an existing store:** an app that ran without `remote.in_process` and adds it in an update has a store that is not new and no mark, so its first start with remote is refused until the field is set once. For a shipped app this is the likeliest case.
  - **An interrupted first start:** the engine writes the store before the mark is written, so a first start killed, or failing, between the two leaves a store that is not new and holds no mark, and every later start is refused. Nothing in that store was used: delete the store, or set the field once.
  - **An app without a key:** one that only connects to providers for everyone (Open Admission) needs no `key_file` and no certificate (G1540). With `in_process: {}` from its first start it has its trust mark early, so a later update can add a key without `trust_reestablish_revision`.
  - **Keep `key_file` and `snapshot_file` outside `store_dir`:** a file there means the store is never new, so the very first start is refused as a missing mark. The configuration does not refuse that layout.
- **Case-insensitive filesystems (iOS Simulator):** `storage_module`'s default `fs` datastore shards blocks into 2-character case-sensitive Base58 directories (e.g., `blocks/ug` vs `blocks/Ug`), which collide on macOS APFS Case-insensitive filesystems under CoreSimulator. Set `store.kind: "sqlite"` in `storage_module`'s provisioned configuration on case-insensitive volumes (G944).
- **Keystores on phones:**
  - `rln_module` uses its file-backed keystore under `<state_root>/rln` (the macOS Keychain backend is compiled only for `target_os = "macos"`, not iOS; G927).
  - `delivery_module` writes its identity key to `<state_root>/delivery/node.key` with mode `0600`.
  - All state directories, Runtime store locks (`runtime-state.cbor`), RLN keystore locks, and Storage/Delivery databases survive abrupt `SIGKILL` / `am force-stop` recovery (verified 10/10 on both platforms, G948).

## 5. Package Manager status and in-process mobile remote transport (`G125 (b)`)

- **No Package Manager in M2 (G105 (a), G490):** M2 runs the built-in Module Loader, built-in reference orchestrator, and built-in Capability Authority, with **no Package Manager**. This is **not** a decision reversing G105 (a) or G490; `-d:lcnDirectStaticOnly` deliberately adds no rule refusing `package_manager` (`package_manager` is refused only by G490's own check). Both G105 (a) and G490 remain **open with M12**, and M2 makes no conformance claim for mobile.
- **What the in-process form gives up (G1003; owner decision B1 on mobile, 2026-12-09):** on desktop no TLS process holds the remote TLS key (G410). Here one process holds the ML-DSA-65 key, the signer, the TLS record parser and every `direct_static` module, so a memory error in the TLS code or in any module reaches the key, and so does the app's own code. It goes the other way too: on desktop the TLS processes hold no module code and no engine state either, and here the TLS parser reads bytes from a peer that has not yet authenticated inside the app's own process, so a memory error there reaches every module's memory and the app's own, not only the key. SECURITY l.203-204 allows in-process code only when it is trusted for the deployment: an app that configures `remote.in_process` takes BoringSSL and every module it links as trusted (`docs/REMOTE.md`).
- **In-process remote transport for mobile (`G125 (b)`):** `-d:lcnDirectStaticOnly` still refuses `remote_program` (zero `fork`/`exec`/`posix_spawn`), and enables `lcnInProcessRemote` so `liblogos_runtime` realizes `logos.remote.tls-tcp` in-process when `remote.in_process` is configured (`docs/HOST-CONFIG.md`, `docs/REMOTE.md`). It uses anonymous `socketpair` local legs + virtual `ServedEndpoint`s (zero filesystem unix-stream sockets, working identically on iOS and Android SELinux), durable `<store_dir>/remote-trust-mark.cbor` (G408) and `<store_dir>/remote-exposure.cbor` (G412), and `transport/tls/hidden.c` ELF weak-hook closure (`OPENSSL_memory_{alloc,free,get_size}`) on Android so `liblogos_runtime.so` preserves exact 6 exports and zero cross-library dynamic symbols. `tests/test_remote_inproc.nim` covers it, and CI runs it on Linux and macOS only. `tests/mobile.list` marks it for Android and iOS, but no CI job runs it on a phone until M12 (`.github/workflows/ci.yml`), so any phone run is a run by hand, recorded with the commit it ran at (G1004). `logos.remote.quic` remains deferred.

## 6. Known limits (stated, not solved in M2)

- **No physical device runs and no floor runs:** Only `x86_64` Android API 35 emulator and `arm64` iOS 27.2 Simulator executed; `arm64` device binaries are built and audited only (G124 (a)).
- **Background execution:** iOS suspends background apps and Android Doze restricts/stops background sockets. M2 does not promise message delivery while suspended, and the iOS Simulator does not reproduce iOS device socket suspension.
- **`rln_module` has no reachable registry on phones:** `lez_rln_module` is out of M2 scope (M3, or remote over `logos.remote.tls-tcp` with M12). Without a configured registry, `rln_module` unlocks its keystore and `validate_proof` answers `not_ready`.
- **Single-instance-per-process limits:** `storage_module` enforces one live instance per process (G935); `delivery_module` (G940) and `rln_module` (G928) enforce one instance per process lifetime. A failed `rln_module` stays failed until the OS process restarts (`"disabled"` restart override, G956).
- **Single-process fault domain (D11):** A native crash in any module terminates the host app process. `rln_module`'s `mobile` Cargo profile (`panic = "unwind"`, G926–G928) contains most Rust panics and marks the instance failed, but double-panics (panic while unwinding), panics crossing an unguarded `extern "C"` boundary, and out-of-memory aborts still abort the process.
- **Process-global shared state:** Every library in the app shares signal dispositions (checked by G340), current working directory, environment variables, `RLIMIT_NOFILE`, `stderr`, and libc's `rand()` state:
  - **Load-time `srand()` (G923, G934, G939):** Both `storage_module` and `delivery_module` link `lsquic` (via `nim-libp2p`), whose `lsquic_global_init` calls `srand()` with a BoringSSL seed during `NimMainInit` at library load. A host application's `rand()` sequence does not survive loading either library. No audit rule is added; the remedy is upstream (`nim-libp2p` / `lsquic`).
  - **BoringSSL ELF weak allocator hooks (G934, G939, G125 (b)):** On ELF targets (Linux desktop and Android), `liblogos_runtime` (when `lcnInProcessRemote` is enabled, via `src/logos_core/transport/tls/hidden.c`), `storage_module`, and `delivery_module` close BoringSSL's weak undefined `OPENSSL_memory_{alloc,free,get_size}` hooks at link time (verified with dynamic-table checks and planted controls). Mach-O does not declare these hooks.
- **iOS Rust `std` symbols (G919, G926):** Rust's `libstd` for `aarch64-apple-ios` contains references to `dlopen`, `dlsym`, `fork`, `execvp`, and `posix_spawnp`. Neither `meter_module` nor `rln_module` pulls them in, and `logos-sdk-rust` passes `-Wl,-dead_strip_dylibs` so `libc`'s unused `libiconv` link is dropped. A future Rust module that pulls those `std` paths will be refused by `mobile-audit` on iOS and must be evaluated case by case.
- **Storage QUIC / TLS pin (G922):** At the M2 pin, `storage_module` builds a TCP+Noise switch only (`withTcpTransport`), so its statically linked BoringSSL is unreachable. Whenever the `storage_module` pin moves, check for `withQuicTransport` and re-verify concurrent BoringSSL TLS in both `storage_module` and `delivery_module`.

## 7. Module matrix and M2.7 acceptance measurements

### Built libraries (four phone targets each)

| Library | Language | Mobile status | Android `x86_64` / `arm64` size | iOS `iphoneos` / `sim` size | Exports | Decision rows |
|---|---|---|---|---|---|---|
| `liblogos_runtime` / `LogosRuntime.framework` | Nim (`orc`) | Core Runtime (`direct_static` only) | Built & audited (API 33) | Built & audited (iOS 15.0) | 6 | G900, G910, G954–G956 |
| `storage_module` | Nim (`refc`) | M2 baseline (D5/G103) | 25.7 MiB / 24.8 MiB | 21.9 MiB / 22.1 MiB | 48 | G934–G938 |
| `delivery_module` | Nim (`refc`) | M2 baseline, no RLN/discovery (D5/G103) | 28.3 MiB / 27.4 MiB | 24.8 MiB / 25.0 MiB | 19 | G939–G943 |
| `rln_module` | Rust (`mobile` unwind) | **Demo only (not supported, D5/G103)** | 5.83 MiB / 5.73 MiB | 5.17 MiB / 5.18 MiB | 21 | G926–G930 |
| `openmetrics_module` | C++20 | **Demo only (not supported, D5/G103)** | 1.01 MiB / 0.98 MiB (stripped) | 0.88 MiB / 0.86 MiB | 10 | G931–G933 |
| `demo_module` | Nim (`orc`) | Demo caller (`logos-node-nim/mobile/`) | Built & audited | Built & audited | 4 | G944–G948 |

### M2.7 §5 acceptance summary (G948)

| Measurement / Check | Android API 35 `x86_64` Emulator | iOS 27.2 `arm64` Simulator |
|---|---|---|
| All 5 instances + `ca` + `orch` reach `running` (`capability-authority`) | `1.94 s` (`DemoService` foreground `dataSync`) | `1.30 s` (`UIApplication` + `UISceneDelegate`) |
| Storage 1 MiB put + local read-back | `78 ms` (`fs` store) | `251 ms` (`sqlite` store) |
| Delivery bidirectional QUIC (no RLN) + concurrent 8 MiB C2 storage fetch | PASS (overlap `16/128 -> 112/128 -> 128/128`, 8 MiB verified) | PASS (overlap `46/128 -> 128/128`, 8 MiB verified) |
| RLN keystore + `validate_proof` (0 registries) | `Not_ready/Not_ready` | `Not_ready/Not_ready` |
| OpenMetrics plain native TCP `127.0.0.1/metrics` | `106,121 B` (over G925 local unix-stream `0700`/`0600`) | `106,126 B` |
| 60 s background/resume + host-stop while backgrounded | PASS (hot resume `26 ms`, survived host drop, fresh exchange PASS) | PASS (survived host drop, fresh exchange PASS) |
| Clean shutdown (`request_shutdown` -> `wait` -> `destroy` -> `_exit(0)`) | `10/10`, 0 `logcat` crashes/tombstones | `10/10`, 0 `DiagnosticReports` crashes |
| Kill test (`am force-stop` / `kill -9` mid-run -> restart -> 1 MiB verify) | `10/10` (`53–56 ms` verify) | `10/10` (`72–78 ms` verify) |
| Memory (idle -> after Step 3) | PSS `157.5 MiB` -> `179.4 MiB` (RSS `275.0` -> `297.9 MiB`) | RSS `290.3 MiB` -> `318.3 MiB` |
| Open FDs / threads / `RLIMIT_NOFILE` | `153` fds, `60` threads, limit `32768` | `49` fds, `58 -> 53` threads, limit `256 -> 4096 -> 6400` |
| `G106` isolation (all 6 libs, both ABIs/targets) & `G340` signals | 0 clashes, signals equal across all snapshots | 0 clashes, signals equal across all snapshots |

## 8. Post-C3 / Phase 6 `direct_static` Verification & Scope Boundary (`G1320`)

- **Core `-d:lcnDirectStaticOnly` & Android NDK API 33 verification:** Re-verified after Phase 3 (`C3` host groups) and Phase 6 (`WS6-1` Windows host groups, `WS6-6` Stage R-A cleanup): `test_direct_static`, `logos-runtime-android-x86_64`, `logos-runtime-android-arm64`, `no-test-hooks-android`, `mobile-list`, and `mobile-paths` all pass with zero forbidden `dlopen`/`dlsym`/`posix_spawn`/`fork`/`exec*` symbols in `liblogos_runtime.so`, and `DirectStaticOnly` refuses `host_groups`, `host_programs`, and `host_channels` at decode time (`host_config.nim`).
- **`logos-core-mobile-demo` provenance:** `logos-core-mobile-demo` remains pinned to the pre-overlay `v0.6.x` line until the spec owner answers `logos-lips` `98328ef0` (rebuilding its remote client against `v0.7.0-rc` moves its Runtime Control contract root under `D32` / `Q-E` Option 1).
- **Out-of-scope / unreviewed:** Mobile GUI host builds (Android/iOS) were not reviewed in Phase 6 and remain out of scope (`G1320`).
