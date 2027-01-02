# Logos Core Nim (`logos-core-nim`) Architecture Guide

> **Audience:** Engineers onboarding onto `logos-core-nim`, module authors integrating with the Runtime, and host or daemon developers embedding `liblogos_runtime`.
>
> **Specification Baseline:** Built and verified against `logos-lips` `draft/logos-core-module-specs` at revision `91b1e4cd` plus the rebased `D32` `shared-module-host` provisional overlay (`D33`, `I226`, `I252`). That revision has 13 Logos Core specifications; 12 are implemented and claimed across the four Nim packages, and the optional Credential Store (Layer 3) is not claimed. Core conformance: **2,847/2,847** core claimed units (`TRN` 376, `IFC` 160, `RUN` 1009, `CFG` 117, `LDR` 174, `PKG` 492, `CAP` 495, `SEC` 0, `BCP` 24); see [CONFORMANCE.md](CONFORMANCE.md) and [SPEC-STATUS.md](SPEC-STATUS.md).
>
> **Revision:** Checked against local `master` `7c292fe5`. Statements marked *(local)* hold only for the commits after `origin/master` `8139841f` (the Track A, Track B and view-host confinement merges), which are not pushed yet.

---

## Table of Contents

1. [Mental Model & Ecosystem Layered Architecture](#1-mental-model--ecosystem-layered-architecture)
2. [Master Specification-to-Codebase Traceability](#2-master-specification-to-codebase-traceability)
3. [Contracts, cdCDDLe, Commitments, Hash Profile & Error Taxonomy](#3-contracts-cdcddle-commitments-hash-profile--error-taxonomy)
4. [Runtime Core, Lifecycle & Host Embedding](#4-runtime-core-lifecycle--host-embedding)
5. [Module Loader, Module Host & OS Sandboxing](#5-module-loader-module-host--os-sandboxing)
6. [Capability Authority & Audit Evidence](#6-capability-authority--audit-evidence)
7. [Transport — Local IPC & Remote Mutual-TLS](#7-transport--local-ipc--remote-mutual-tls)
8. [Orchestration & Two-Phase Shutdown](#8-orchestration--two-phase-shutdown)
9. [Packaging, Post-Quantum Provenance & Package Manager](#9-packaging-post-quantum-provenance--package-manager)
10. [Security Model, Cross-Cutting Invariants & Deep-Dive Index](#10-security-model-cross-cutting-invariants--deep-dive-index)

---

## 1. Mental Model & Ecosystem Layered Architecture

### Why Logos Core Exists

Traditional native plugin systems link shared libraries into a single process, call arbitrary C symbols across module boundaries, and implicitly trust every loaded library with the host's entire memory space, filesystem, network, and lifecycle. That design collapses as soon as modules come from independent teams, multiple languages (Nim, Rust, C++20), or separate processes and machines.

**Logos Core** replaces ambient linking with four foundational principles:

1. **Contract-First Interaction (`LOGOS-MODULE-INTERFACE`):** Modules never link against each other's symbols. Every interaction happens through a versioned CDDL contract whose canonical schema and every method/event declaration have a cryptographic BLAKE3-256 identity (**schema root** and **declaration subtree roots**).
2. **Execution-Boundary Invariance (`INTERFACE` Abstract, `RUNTIME` Abstract):** Whether two modules run in the same process (`direct_static` or `direct_dynamic`), across separate OS processes (`hosted_dynamic` over `logos.local.unix-stream`), or across machines (`remote-transport` over mutual-TLS 1.3 `logos.remote.tls-tcp`), callers observe the exact same typed payloads, status codes, event semantics, and error contracts.
3. **Explicit Authority (`LOGOS-MODULE-CAPABILITY-AUTHORITY`):** Every module start, OS permission snapshot, provider discovery, route establishment, method call, event publication/subscription, and remote Runtime forward is decided under the Runtime's active policy (`spec-module-runtime.md` l.1547 allows the policy to be internal or externalized). Under `lcn.app_policy` `capability-authority` that is an auditable Capability Authority decision, and nothing is permitted without a rule (the policy engine is default-deny). `allow-all` exists for trusted local deployments and allows everything.
4. **Control/Data Plane Separation:** The Runtime engine owns lifecycle state, the enforcement of authorization decisions, route tickets, and admission control, not module data. Between hosted modules, between a remote listener or target process and a hosted module, and between the Package Manager and a hosted Storage provider, payloads flow directly between the two processes; the Runtime brokers the connection and sees only control messages and commitments. The exception is a module placed `direct_static` or `direct_dynamic`: its code runs in the Runtime's process, so its payloads are handled there, on the Runtime's I/O thread and, for local-transport routes, the Runtime thread (§4, "Payload path").

### What `logos-core-nim` Provides vs. Companion Repositories

The Logos Core workspace is split cleanly across repositories along specification-layer boundaries:

| Artifact / Repository | Responsibility |
|---|---|
| **`logos-sdk-common`** | Layer-1 primitives shared across all languages and tools: deterministic CBOR codec, BLAKE3-256, `cdCDDLe` canonicalizer, commitment & hash-profile engine, the INTERFACE §3 reverse mapper, C ABI headers (`logos_types.h`, `logos_runtime.h`, from `lcn-common logos-types` / `logos-runtime`), `lcn-common` static-table generator, `mobile-audit` (`tools/libaudit.py`), `spectrace` conformance tooling, shared lints, and the Nix library. Also the cdCDDLe, COMMITMENT and HASH pins and ledgers. |
| **`logos-sdk-nim`**, **`logos-sdk-cpp`**, **`logos-sdk-rust`** | Language-specific code generators (`lcn-gen`, `logos-cpp-gen`, `logos-sdk-gen`) and module kits (exported `_MODULE_*` lifecycle symbols, typed dispatch, response owners, typed route callers, event helpers). Core itself depends on `logos-sdk-nim`: the Capability Authority, Loader, Orchestrator and Package Manager are `lcn-gen` kits. |
| **`logos-core-nim`** *(this repository)* | The core engine, system services, supervision processes, and packaging tools: the Nim package `logos_core` (Host Embedding API in `runtime/host.nim`), **`liblogos_runtime`** (the same API as a 6-function C library, embedding the Runtime engine, built-in `logos_module_loader`, built-in `logos_capability_authority`, and optional built-in `lcn_orchestrator`), **`liblcn_member`** (the host-kit C library for custom Module Host programs on Linux, macOS, and Windows), **`logos-module-host`** (isolated process/sandbox/group host binary), **`logos_remote`** (out-of-process TLS 1.3 listener/target carrier), the sources of **`liblogos_package_manager`** (hosted `logos_package_manager` system service; core's flake has no package for it, `logosd-nim` builds it), **`lcn-pkg`** (package producer/signer/verifier/catalog CLI), and **`lcn-app-config`** (the policy rules and entries an app's configuration needs for its bridge module; [APP-BRIDGE.md](APP-BRIDGE.md)). |
| **`logosd-nim`** | Concrete desktop/server daemon host. It links `logos_core` as a Nim package and drives the Runtime through `runtime/host.nim`: the six Host Embedding procedures plus Nim-only hooks (remote signing, package pins, protected grants and inputs, instance handoff, call-record sink, termination hook). Programs: **`logosd`** (composes `daemon-config.v1`, system policy rules, call-evidence store, and service supervision), **`logosctl`** (operator CLI & persistent control module), **`lcn_call`** (generic contract caller), and **`logos_keyholder`** (isolated TLS signing-key process). |

```mermaid
flowchart TB
  subgraph HostLayer["Host & Application Layer (Above Core Stack)"]
    DAEMON["logosd-nim\n(logosd daemon, logosctl, lcn_call, logos_keyholder)"]
    APP["Standalone & Mobile Apps\n(C++20 / Android / iOS hosts + app-bridge module)"]
    CLI["lcn-pkg CLI\n(src/lcn_pkg.nim)"]
  end

  subgraph CoreLib["logos-core-nim: logos_core / liblogos_runtime"]
    HAPI["Host Embedding API\n(runtime/host.nim; C ABI in src/liblogos_runtime.nim)"]
    ENG["Runtime Engine Thread\n(runtime/engine.nim, routes, config, store)"]
    LOADER["logos_module_loader\n(direct_static, direct_dynamic, hosted_dynamic)"]
    CA["logos_capability_authority\n(policy, grants, audit, facts)"]
    ORCH["lcn_orchestrator\n(reconciliation, backoff, stop/shutdown prepare)"]
    TIO["Local Transport I/O Thread\n(transport/io/*, unix-stream)"]
    INPROC["In-Process Remote TLS\n(optional -d:lcnInProcessRemote)"]
  end

  subgraph ChildProcs["Supervised Out-of-Process Binaries (logos-core-nim)"]
    MHOST["logos-module-host\n(src/logos_module_host.nim)\nProcess or OS Sandbox"]
    PM["liblogos_package_manager\n(hosted inside logos-module-host)"]
    REM["logos_remote\n(src/logos_remote.nim)\nListener & Target TLS 1.3"]
  end

  subgraph SDKLayer["Layer-1 Foundation & Language SDKs"]
    COMMON["logos-sdk-common\n(Det-CBOR, BLAKE3, cdCDDLe, Commitments, C ABI)"]
    SDKS["logos-sdk-nim / logos-sdk-cpp / logos-sdk-rust\n(lcn-gen codegen & Module Kits)"]
  end

  DAEMON -->|"Nim API (runtime/host.nim)"| HAPI
  APP -->|"6 C functions (logos_runtime.h)"| HAPI
  HAPI --> ENG
  ENG <-->|"SideTable + Loader contract"| LOADER
  ENG <-->|"Authz evaluation lane + facts"| CA
  ORCH -->|"Runtime Control binding"| ENG
  ENG <-->|"IoCommand / IoEvent"| TIO
  ENG <-->|"3-lane private carrier"| MHOST
  MHOST --- PM
  ENG <-->|"System-service channel (fd 6)"| PM
  ENG <-->|"Remote control & signing carrier"| REM
  ENG -.->|"Mobile direct-static builds"| INPROC
  MHOST <-->|"Payloads host to host\n(connection brokered by the Runtime)"| MHOST
  MHOST <-->|"Payloads to/from direct modules\nin the Runtime process"| TIO
  REM <-->|"Local-leg unix-stream"| MHOST
  REM <-->|"Local leg to a direct provider"| TIO
  CLI -->|"LGX + SLH-DSA + Catalog"| CoreLib
  CLI -->|"CBOR, BLAKE3"| COMMON
  CoreLib --> COMMON
  CoreLib -->|"logos-sdk-nim: module kit, lcn-gen"| SDKS
  ChildProcs --> COMMON
  ChildProcs -->|"logos-sdk-nim: module kit"| SDKS
  SDKS --> COMMON
```

### Source Tree Directory Map

Every runtime capability in `logos-core-nim` lives under `src/`:

| Path | Role |
|---|---|
| `src/liblogos_runtime.nim` | Shared-library entry point (`.so`/`.dylib`/`.dll`, and the dynamic iOS `LogosRuntime.framework`; no static build) exporting the 6 `logos_runtime_*` C ABI functions with hidden symbol visibility and preserved host signal handlers. |
| `src/logos_core.nim` | Umbrella module of the `logos_core` Nim package. |
| `src/logos_module_host.nim` | Entry point for `logos-module-host` (disables core dumps first, then runs `host/main.nim`). |
| `src/logos_remote.nim` | Entry point for `logos_remote` (disables core dumps first, then dispatches listener or target role). |
| `src/logos_package_manager.nim` | Dynamic library entry point exporting the `logos_package_manager` hosted module facade. |
| `src/lcn_pkg.nim` | Package-authoring CLI: `keygen`, `manifest build`, `sign`, `lgx pack`, `pack`, `merge-stages`, `verify`, `catalog`, `catalog-from`, `repo-sync`. |
| `src/lcn_app_config.nim` | `lcn-app-config`: from an app bridge's `.bridge` file, what the app's configuration needs for it (`bridge`), and from a provider's own configuration the file an app's facade needs (`provider`). For a provider for everyone: its file and its Runtime's rules (`public-provider`), and what the module that uses it needs (`remote-module`). The rules are `src/logos_core/orchestration/`'s `bridgeneeds.nim`, `remoteneeds.nim` and `routerules.nim` ([APP-BRIDGE.md](APP-BRIDGE.md)). |
| `src/logos_core/runtime/` | Runtime engine thread, Host Embedding API, `app-config.v1`, lifecycle state machine, routes, sync/async invocation, events, configuration, permission settings, durable store, state transfers, `SideTable`, host & remote supervision, call audit & evidence, system-service binding. |
| `src/logos_core/loader/` | `logos_module_loader` module (`direct_static`, `direct_dynamic`, `hosted_dynamic`), pinned Loader contract roots, and hosted realization driver. |
| `src/logos_core/host/` | The host kit and `logos-module-host` runtime: per-member state (G1110), the process duties and members (`hostStart`, `memberNew`, `memberSandbox`, `memberRun`, `memberFree`; G1111), lane-0/1/2 carrier handlers, provider endpoint, consumer route handles, dispatch pool, the sandbox entry's checks (`member_sandbox.c`, `entrysandbox.nim`; G1117-G1119), and Linux/macOS OS sandbox C backends (`sandbox_linux.c`, `sandbox_darwin.c`). |
| `src/liblcn_member.nim`, `src/lcn/member.h` | `liblcn_member`, the published C library a host program of its own links (the `lcn-member` Nix output, `lib.mkLcnMember`; Linux, macOS, and Windows UCRT; G1124, G1313–G1314; docs/HOST-PROGRAM.md). |
| `src/logos_core/authority/` | `logos_capability_authority` module: single-threaded policy engine, G47 facts view, scope containment, grant table, cursors, audit ring & segments, durable state, `watch_changes`. |
| `src/logos_core/transport/` | Sans-I/O message envelope, framing, Hello/ticket exchange, session state machine, payload commitment boundary, chronos `logos.local.unix-stream` I/O loop (POSIX + Windows), and BoringSSL TLS 1.3 carrier (`transport/tls/`). |
| `src/logos_core/remote/` | `logos_remote` listener and target async cores, private control/signing carrier (`remote/carrier.cddl`), local-leg bridge (`leg.nim`), and handshake failure folding (`failfold.nim`). |
| `src/logos_core/orchestration/` | `lcn_orchestrator` consumer-only reference orchestration module: reconciliation worker, dependency checks, retry accounting, backoff policy, and the stop/shutdown preparation service. |
| `src/logos_core/package/` | Sans-I/O package primitives: LGX v1 USTAR/gzip reader & writer, manifest validation, SemVer 2.0.0, COSE_Sign1 SLH-DSA-SHA2-192s signing, trust documents (`trust.v2`), and resumable bounded-backtracking dependency resolver. |
| `src/logos_core/pm/` | `logos_package_manager` hosted module: pure state-machine engine, chronos kit shell, `lcn.storage_fetch` fetcher, catalog verification, LRU verification cache, background spool/extract worker, installed-state store, and Runtime handoff builder. |
| `src/logos_core/crypto/` | COSE_Sign1 wrapper (`cose.nim`) and FIPS 205 SLH-DSA-SHA2-192s bindings (`slhdsa.nim`) over vendored portable C90 `slhdsa-c` (`crypto/slhdsa/`). |
| `src/logos_core/permissions/` | The 7 supporting CDDL schemas defining constraints for `permission-profile.v1` and `permission-profile.v2`. |
| `src/logos_core/testing/` | Test helpers shipped with the package for dependents' tests. |
| `src/logos_core/*.nim` | Shared cross-cutting utilities: `directstatic.nim` (compile-time build profile switches), `coredumps.nim` (core dump suppression), `durable.nim` (atomic fsync/rename + `flock`/`LockFileEx`), `permissions.nim` (profile definitions & containment), `sandbox.nim` (sandbox capability probe & policy compiler), `pins.nim` (generated by `spectrace pins --write`: package-manifest roots and the mirrored TRANSPORT and Package Manager documents), `schemas.nim` (locates core's own schema documents, such as `runtime/host_config.cddl` and `authority/policy.cddl`, for dependents), and the façades `transport.nim` and `orchestration.nim` (`OrchestratorBinding`, `orchestratorStaticSymbols`). |

---

## 2. Master Specification-to-Codebase Traceability

Logos Core is defined by **13 specifications** at `91b1e4cd` (plus the rebased `D32` provisional overlay), arranged in a three-layer stack (`LOGOS-MODULE-SYSTEM-BCP` §1) plus cross-cutting security analysis (`LOGOS-MODULE-SECURITY-CONSIDERATIONS`); cdCDDLe is a schema input to Layer 1 rather than a member of it (BCP §1). Twelve are implemented and claimed in the four Nim packages; the optional Credential Store (Layer 3) is not claimed and has no ledger, claims file or mirror here. Core's own conformance gate covers nine ledgers (TRN, IFC, RUN, CFG, LDR, PKG, CAP, SEC, BCP); the cdCDDLe, COMMITMENT and HASH ledgers (CDE, CMT, HSH) belong to `logos-sdk-common`. All section numbers below reflect the pinned specification revision `91b1e4cd` (`draft/logos-core-module-specs`).

| # | Specification | Stack Layer | Key Sections (`91b1e4cd`) | Primary `logos-core-nim` Implementation | Deep-Dive Docs |
|---|---|---|---|---|---|
| 1 | `spec-cdcddle.md` (**cdCDDLe**) | Layer 1 (Input) | §5 Processing Model, §7 Canonicalization Rules (§7.1–§7.4), §8 Schema-As-Data, §9 Deterministic CBOR, §10 Decoding & Checking | Consumed from `logos-sdk-common`, which holds the cdCDDLe, COMMITMENT and HASH pins (`logos_sdk_common/pins.nim`) and ledgers | [CONFORMANCE.md](CONFORMANCE.md), [SPEC-STATUS.md](SPEC-STATUS.md) |
| 2 | `spec-module-commitment-model.md` (**COMMITMENT**) | Layer 1 | §2 Source Model, §3 Canonical Schema Model, §4 Schema Identity, §5 Prelude & Imports, §7 Canonical Value Model, §8 Semantic Value Tree, §9 Canonical Shapes (§9.1–§9.4) | Used at every boundary check, contract check, manifest, and call commitment (`runtime/callcheck.nim`, `runtime/callaudit.nim`, `transport/boundary.nim`, `package/manifest.nim`) | [CONFORMANCE.md](CONFORMANCE.md) |
| 3 | `spec-module-hash-profile.md` (**HASH**) | Layer 1 | §3–§4 Packing & Chunking, §5 Physical Layout Nodes, §6 Hashing & Domain Separation (§6.1 BLAKE3-256), §7 Canonical Hash Payloads (§7.1–§7.6), §8 Verified Views | Consumed from `logos-sdk-common`; enforced on manifests, call evidence (`runtime/evidence.nim`), and transport commitments (`transport/boundary.nim`) | [CONFORMANCE.md](CONFORMANCE.md) |
| 4 | `spec-module-interface.md` (**INTERFACE**) | Layer 1 | §1.2.1 & §1.4.1 Sensitive Payloads (`_sensitive`), §2 CDDL-to-C Mapping (§2.4–§2.9), §3 C-to-CDDL Reverse Mapping, §4.4 Deterministic CBOR, §4.5.1 Value Nesting, §4.6 Contract Outcomes & Invocation Failures, §5 Common Schema Surface | Runtime side of §2.4–§2.9, §4 and §5: `src/logos_core/runtime/{bindings,callside,callcheck,invoke,asynccall,events,entryframe,subend,native,remotemarked}.nim`, `src/logos_core/host/{endpoint,consumer,rcbinding}.nim`. §2 code generation is `logos-sdk-common`'s `codegen/` and `logos-sdk-nim`'s `lcn-gen`; §3 (reverse mapping, `iface/{cparse,cmap,rmap}.nim`, `lcn-common cddl`) and the IFC ledger are `logos-sdk-common`'s | [CONFORMANCE.md](CONFORMANCE.md), [HOST-CONFIG.md](HOST-CONFIG.md) |
| 5 | `spec-module-configuration.md` (**CONFIG**) | Layer 2 | §1 Responsibility & Invariants, §2 Configuration Schema, §3 Values & State, §4 Sources & Provenance, §5 Runtime Control Ops, §6 Startup Delivery & Promotion, §8 Live Reconfiguration & Events, §9 Canonical Types | `src/logos_core/runtime/{config,configcheck,engine,store}.nim`, `src/logos_core/loader/hosted.nim` | [HOST-CONFIG.md](HOST-CONFIG.md) |
| 6 | `spec-module-runtime.md` (**RUNTIME**) | Layer 2 | §2 Native Loading, §3 Service Registry & §3.4 Module States, §4 Routing & §4.2.1 Out-of-Process Bindings, §5 Process Model, §6 Threading, §7 Invocation & Event Delivery (§7.3.1 Scoped Events), §8 Module Inputs, §9 Runtime Control (§9.1–§9.3.19), §10 Error Handling & Shutdown, §13 Host Embedding API | `src/liblogos_runtime.nim`, `src/logos_core/runtime/*.nim`, `src/logos_core/orchestration/*.nim` | [HOST-CONFIG.md](HOST-CONFIG.md), [MOBILE.md](MOBILE.md), [STANDALONE-APP.md](STANDALONE-APP.md) |
| 7 | `spec-module-transport.md` (**TRANSPORT**) | Layer 2 | §1 Message Envelope (§1.1–§1.4), §2 Stream Binding (§2.1–§2.3), §3 Connection Lifecycle (§3.1–§3.4), §4 Request/Response, §5 Events, §6 Cancellation, §7 Multiplexing, §8 Security (§8.1.1 Route Tickets, §8.1.2 System-Service Sessions, §8.2 Protected Unix-Stream, §8.2.1 Windows, §8.4.1 TLS/TCP, §8.6 Resource Limits), §9 Selection | `src/logos_core/transport/*.nim`, `src/logos_core/transport/io/*`, `src/logos_core/transport/tls/*`, `src/logos_core/remote/*`, `src/logos_remote.nim`, `src/logos_core/runtime/{tport,served,transported,sessionauth,sysbind}.nim` | [REMOTE.md](REMOTE.md), [CONFORMANCE.md](CONFORMANCE.md) |
| 8 | `spec-module-capability-authority.md` (**CA**) | Layer 3 | §2 Addresses & Call Context, §3 Authority Scopes (§3.1–§3.5), §4 Commitment Requirements, §5 Decisions (§5.1 Renewal), §6 Grants & Revocation, §7 Errors & Denials, §8 Notification, Caching & Enforcement (§8.1 Observation), §9 Audit Records (§9.1 Call-Evidence Profile), §10 Methods & Events, §11 Route Boundary | `src/logos_core/authority/*.nim`, `src/logos_core/authority/{policy,state}.cddl`, `src/logos_core/permissions.nim`, `src/logos_core/permissions/*.cddl`, `src/logos_core/runtime/{authz,authbinding,authscopes,dcache,execauth,callaudit,evidence,settings}.nim` | [AUTHORITY-POLICY.md](AUTHORITY-POLICY.md), [PERMISSIONS.md](PERMISSIONS.md) |
| 9 | `spec-module-loader.md` (**LOADER**) | Layer 3 | §1 Responsibility Split, §3 Realization Descriptors, §4 Loader Capabilities, §5 Realization Handoffs (§5.1–§5.4), §6 Realize, §7 Records & Status, §8 Live Config, §9 Release, §10 Errors, §11 Concurrency, §12 Security, §13 Methods | `src/logos_core/loader/*.nim`, `src/logos_core/host/*`, `src/logos_module_host.nim`, `src/logos_core/sandbox.nim`, `src/logos_core/runtime/{realizer,loaderbinding,sidetable,artifact,hostsup,hostlock,carrier,hostio,hostcall}.nim`, `src/logos_core/runtime/hostspawn.c` | [HOST-CONFIG.md](HOST-CONFIG.md), [PERMISSIONS.md](PERMISSIONS.md) |
| 10 | `spec-module-package-manager.md` (**PM**) | Layer 3 | §2 Eligibility, §3 Manifest Encoding, §4 Schema Identity (§4.1 Trust, §4.2 Catalog, §4.3 SLH-DSA Signature, §4.4 Boundaries), §5 Package Records, §6 Catalog & Source, §7.1 LGX Profile, §8 Validation, §9–§10 Declarations & Artifacts, §11 Dependencies & Limits, §12 Runtime Handoff, §13 Storage Role, §14 Errors, §15 Methods (§15.1–§15.2) | `src/lcn_pkg.nim`, `src/logos_package_manager.nim`, `src/logos_core/package/*.nim`, `src/logos_core/pm/*.nim`, `src/logos_core/crypto/{cose,slhdsa}.nim`, `src/logos_core/runtime/{handoffcheck,sysbind}.nim` | [PACKAGE-MANAGER.md](PACKAGE-MANAGER.md) |
| 11 | `spec-module-security-considerations.md` (**SECURITY**) | Cross-Cutting | §2 Threat Model, §3 Independent Trust Decisions, §4–§5 Execution Placement & Isolation (§5.1 Containment), §6 Authority & Remote Access, §7 Dangerous Operations, §8 Schemas & Commitments, §9 Audit & Evidence, §11 Platform Models, §12–§14 Baselines & Defaults | Enforced across `coredumps.nim`, `durable.nim`, `sandbox.nim`, `host/{sandbox_linux.c,sandbox_darwin.c}`, `runtime/remotemarked.nim`, `runtime/artifact.nim`, `transport/io/peercred.nim`, `transport/tls/verify.nim`, `authority/facts.nim` | [PERMISSIONS.md](PERMISSIONS.md), [REMOTE.md](REMOTE.md), [MOBILE.md](MOBILE.md) |
| 12 | `spec-module-system-bcp.md` (**SYSTEM BCP**) | Cross-Cutting | §1 Three-Layer Stack (§1.1 Exceptions), §2 System Roles, §3 Layer Responsibilities, §4 Evidence Through Stack, §5 Core Profiles & Conformance (§5.1–§5.5) | `conformance/` ledgers & claims (verified by `spectrace gate`) | [CONFORMANCE.md](CONFORMANCE.md), [SPEC-STATUS.md](SPEC-STATUS.md) |
| 13 | `spec-module-credential-store.md` (**CREDENTIAL STORE**) | Layer 3 (optional) | — | Not implemented and not claimed | [CONFORMANCE.md](CONFORMANCE.md) |

```mermaid
flowchart LR
  S_CD["cdCDDLe\n(schema input to Layer 1)"]
  subgraph L1["Layer 1: Interface & Commitment"]
    S_CMT["COMMITMENT"]
    S_HSH["HASH (BLAKE3-256)"]
    S_IFC["INTERFACE"]
  end

  subgraph L2["Layer 2: Config, Runtime & Transport"]
    S_CFG["CONFIGURATION"]
    S_RUN["RUNTIME"]
    S_TRN["TRANSPORT"]
  end

  subgraph L3["Layer 3: Runtime-Adjacent Services"]
    S_CA["CAPABILITY AUTHORITY"]
    S_LDR["MODULE LOADER"]
    S_PM["PACKAGE MANAGER"]
    S_CS["CREDENTIAL STORE\n(optional; not claimed)"]
  end

  subgraph XC["Cross-Cutting"]
    S_SEC["SECURITY CONSIDERATIONS"]
    S_BCP["SYSTEM BCP"]
  end

  subgraph Code["logos-core-nim Subsystems"]
    C_PINS["logos-sdk-common\n(pins, ledgers, codecs)\n+ core pins.nim"]
    C_RT["runtime/* + liblogos_runtime.nim\n+ orchestration/*"]
    C_TR["transport/* + remote/*\n+ logos_remote.nim"]
    C_CA["authority/* + permissions/*"]
    C_LD["loader/* + host/* + sandbox.nim\n+ logos_module_host.nim"]
    C_PM["package/* + pm/* + crypto/*\n+ lcn_pkg.nim + logos_package_manager.nim"]
  end

  S_CD --> C_PINS
  S_CMT --> C_PINS
  S_HSH --> C_PINS
  S_IFC --> C_RT
  S_CFG --> C_RT
  S_RUN --> C_RT
  S_TRN --> C_TR
  S_CA --> C_CA
  S_LDR --> C_LD
  S_PM --> C_PM
  S_SEC -.->|"Invariants & sandboxing"| C_RT
  S_SEC -.-> C_LD
  S_SEC -.-> C_TR
  S_BCP -.->|"Profile matrix & gates"| C_PINS
```

---

## 3. Contracts, cdCDDLe, Commitments, Hash Profile & Error Taxonomy

### From CDDL Contract to Cryptographic Identity

Every module contract begins as a `.cddl` file constrained to the **cdCDDLe** subset (`spec-cdcddle.md` §5.1). `logos-sdk-common` (consumed directly by `logos-core-nim`) transforms that schema through a deterministic three-stage pipeline:

1. **Canonical Schema-As-Data (`spec-cdcddle.md` §7–§9):** Top-level rules are sorted by name and map members by key; choice order is preserved (`§7.2`), with nested choices flattened in order (`§7.4`); named references stay reference nodes and are never inlined (`§7.3`). The result is encoded as **Logos deterministic CBOR** (`spec-module-interface.md` §4.4: shortest-form arguments, bytewise-lexicographic map keys, definite lengths, no duplicate keys, and only major types 0–5 plus `false`/`true`, so no tags, floats, `null` or `undefined`).
2. **Semantic Schema & Value Trees (`spec-module-commitment-model.md` §3–§9):**
   - Each contract schema produces a canonical **Schema Identity** (`logos.schema_commitment`): a 32-byte `schema_root` plus the commitment model revision, the hash-profile identifier and the hash-suite identifier.
   - Each method request, method response, and event declaration receives a unique 32-byte **declaration subtree root** (`schema_subtree_root`).
   - Any concrete CBOR payload validated against a declaration normalizes into a **Semantic Value Tree** (`COMMITMENT` §8), independent of wire map key order. Absent optional fields are not dropped: each becomes an explicit absent node, so proofs of absence are possible.
3. **Physical Hashing & Verified Views (`spec-module-hash-profile.md` §3–§8):**
   - Scalar lists are packed and byte strings chunked according to canonical boundary rules (`HASH` §3–§4).
   - Every internal and leaf node is hashed with **BLAKE3-256** (`logos.hash-suite.blake3-256`, `HASH` §6.1). Each hash input is a record of a per-object domain tag, the hash profile identifier (`logos.hash-profile.2026-08.choice-index`), the suite identifier, the model revision and the payload (`HASH` §6).
   - This produces a 32-byte **value root** (`value_root`) that commits to the exact semantic payload and supports **Verified Views** (`HASH` §8) for selective-disclosure proofs in call evidence (`CA` §9.1).

### Contract Compatibility (`primary_contract`, `implements`, `extends`)

A module provider advertises its exact call surface via `_MODULE_call_surface()` (`INTERFACE` §2.6), which the Runtime verifies against the expected `primary_contract`, `implements` (interface contracts), and `extends` (evolved ancestor contracts) declared in protected host configuration or a Package Manager handoff (`runtime/records.nim`, `runtime/servedroots.nim`).

- A consumer can open a route targeting the module's `primary_contract`, any implemented interface in `implements`, or any extended contract in `extends`. The route carries what that one contract defines: an interface's methods and events need a route to the interface, also when the module's own contract implements it (`RUNTIME` §4.2; DECISIONS G1425).
- On every provider session, the boundary projects validation and dispatch strictly to the **selected contract** of that route (`transport/boundary.nim`, `host/selected.nim`).
- Spec-pinned roots are data recomputed from mirrored spec text, in three places. Core's `src/logos_core/pins.nim` (generated by `spectrace pins --write`) holds the package-manifest roots and the mirrored TRANSPORT and Package Manager documents. The Loader and Capability Authority roots are recomputed at run time from `spec/mirrors/LDR/` and `spec/mirrors/CAP/` (`loader/contract.nim`, `authority/scopes.nim`). The Runtime Control mirror and the cdCDDLe, COMMITMENT and HASH pins live in `logos-sdk-common`. The `spec-pins` and `spec-mirrors` checks keep them in step.

### Payload Depth Bounds (`INTERFACE` §4.5.1)

Every CBOR payload decoded at a boundary—route requests/responses, asynchronous calls, events, Runtime Control calls, and configuration values—is checked against `runtime.max_payload_depth` (configurable 128..1024, default **1024**). The Runtime checks it for direct modules (`runtime/callcheck.nim`); each Module Host checks it for its hosted module, with the limit it receives at `init` (`host/main.nim`, `host/selected.nim`). Container nesting is counted from the payload's own root map (depth 1); byte-string contents are not traversed. Over-deep requests are rejected before dispatch with `LOGOS_ERR_INVALID_PARAMS`.

### The Three-Layer Error Taxonomy (`INTERFACE` §4.6, `TRANSPORT` §1.3, §4.2)

A core invariant of Logos Core is never conflating transport corruption, infrastructure/authorization failures, and expected application-level failures:

| Layer | Category | Representation | Examples & Semantics |
|---|---|---|---|
| **Layer 0** | **Transport Protocol Error** | `ProtocolError` envelope (kind `6`; rules in `TRANSPORT` §1.3, §2.1, §2.3, §3.1–§3.3) followed by immediate connection termination | Malformed or non-deterministic CBOR framing, oversized frame, unknown message kind, invalid Hello or bad route ticket (`NOT_AUTHORISED`), post-establishment Hello. Never correlated to a single RPC. A peer-credential mismatch is not a ProtocolError: the caller closes the connection before Hello, without disclosing or consuming the ticket, and fails the call locally with `LOGOS_ERR_TRANSPORT` (`TRANSPORT` §8.2). |
| **Layer 1** | **Correlated Invocation Failure** | Nonzero `logos.error_code` (`logos_result_t` in direct mode; `Response` with `error` arm in transport mode, `INTERFACE` §4.6, `TRANSPORT` §4.2) | `LOGOS_ERR_INVALID_PARAMS` (schema/CBOR validation failure), `LOGOS_ERR_NOT_AUTHORISED` (Capability Authority denial, or a revoked or expired route), `LOGOS_ERR_NOT_READY` (provider/route/prerequisite not ready), `LOGOS_ERR_METHOD_NOT_FOUND`, `LOGOS_ERR_CANCELLED`, `LOGOS_ERR_TIMEOUT`, `LOGOS_ERR_TRANSPORT` (peer dropped mid-call), `LOGOS_ERR_MODULE` (provider crash, ABI violation, or internal error). No contract response is constructed. |
| **Layer 2** | **Contract Outcome** | `LOGOS_OK` with a schema-valid response payload (`Response` with `result` arm + `logos.value_commitment`) | Both application successes **and** expected domain failures (e.g., `"not-found"`, `"insufficient-funds"`, `"not-ready"` application state before login). Providers MUST return `LOGOS_OK` for expected domain outcomes (`RUNTIME` §3.4) and MUST NOT repurpose `LOGOS_ERR_NOT_READY` for application setup state. |

---

## 4. Runtime Core, Lifecycle & Host Embedding

### Threading & Ownership Architecture (`src/logos_core/runtime/`)

`logos-core-nim` is built around a **single-owner event-driven Runtime thread** (`runtime/engine.nim`) backed by specialized worker pools so that mutations obey a single total order (`RUNTIME` §9.1) while module code can never stall or deadlock the engine:

- **Runtime Thread (`engine.nim`, `bell.nim`, `plumbing.nim`):** Exclusively owns the module-instance registry, route table, configuration states, permission settings, durable store writer (`store.nim`), ticket store (`sessionauth.nim`), and decision cache (`dcache.nim`). Callers on any thread enqueue value-only messages (`no ref`, safe across both ORC and `refc`) and wait on a reply channel; `bell.nim` wakes the thread for incoming messages or the next monotonic deadline.
- **Lifecycle Worker Pool:** Executes module binding (`dlopen`, `_MODULE_name`, `_MODULE_call_surface`), `_MODULE_init`, `_MODULE_apply_configuration`, `_MODULE_destroy`, Loader method calls, `observe_end` callbacks, async completion callbacks, and `request_cancel`. Because module code never runs on the Runtime thread, `_MODULE_init` can safely invoke Runtime Control synchronously without deadlocking. Overflow workers prevent nested-call deadlocks.
- **Call Worker Pool (`asynccall.nim`, `served.nim`, `hostcall.nim`):** Executes asynchronous route calls and incoming transported provider calls so slow provider methods never block lifecycle operations or the transport I/O loop; overflow call workers start when the pool is starved. An async call through a *transported* handle is sent by the Runtime thread itself, with no call worker.
- **Event Workers (`events.nim`, `rcevents.nim`, `subend.nim`):** Deliver Runtime Control events, transported subscription events, and `observe_subscription_end` notifications in strict commitment order, one delivery at a time per subscription.
- **Authority Evaluation Lane (`authbinding.nim`):** Evaluates Capability Authority requests off the Runtime thread while parking awaiting engine operations, keeping the Runtime responsive even under slow policy checks.
- **Transport I/O Thread (`tport.nim`, `transport/io/loop.nim`):** One chronos loop per Runtime process, started at open when a routing rule selects local transport, Module Hosts are configured, or remote transport is active (an engine with none of these never starts one). It owns the transport sockets. Each Module Host runs its own loop.
- **Further threads:** the execution-renewal lane (`CA` §5.1), the system-service call lane, the Package Manager handoff verifier, and the HostSupervisor's supervision thread, which polls every live carrier (`plumbing.nim`, `hostsup.nim`).

**Payload path.** Which thread touches a route payload depends on placement. Between hosted modules the payload never enters the Runtime process (§5). With a `direct_*` provider on a local-transport route, the I/O thread posts each Request, params included, to the Runtime thread's inbox, and the Runtime thread copies them into the call (`engine.nim` `ioSink`, `servedDispatch`); the call worker then hands the Response straight to the I/O thread (`asynccall.nim`). With a `direct_*` consumer on a transported handle, the Runtime thread submits the call and receives its responses and events (`transported.nim`, `engine.nim` `linkResponse`, `linkEvent`). A direct publisher's event data goes from the publishing thread to the I/O thread without passing the Runtime thread (`events.nim`). This adds no process hop, since the direct module already lives in the Runtime process.

### Host Embedding C ABI (`src/liblogos_runtime.nim`, `runtime/host.nim`)

Embedding hosts (C, C++20, Swift, Kotlin/JNI or Rust) interact with `liblogos_runtime` through the **6-function C ABI** defined in `RUNTIME` §13 (`logos_runtime.h`, generated by `lcn-common logos-runtime` and shipped by `logos-sdk-common` and the Nix outputs, not checked in here). Nim hosts such as `logosd` import `runtime/host.nim` directly, which offers the same six procedures plus Nim-only hooks.

1. `logos_runtime_create(config, out_runtime)` — Validates ABI version, struct size, and the deterministic-CBOR `logos-core-nim.app-config.v1` blob (`runtime/host_config.{cddl,nim}`). Opens no file except the configured `call_audit.evidence` key, spawns no threads, runs no module code.
2. `logos_runtime_register_binding(runtime, binding)` — Registers static module symbol tables (`logos_runtime_native_binding_t`) for `direct_static` modules before `start`.
3. `logos_runtime_start(runtime)` — Opens durable state, verifies static bindings, bootstraps `logos_module_loader`, realizes the orchestration instance (and Capability Authority when configured), and returns once orchestration reaches `ready` (or fails).
4. `logos_runtime_request_shutdown(runtime)` — Initiates graceful shutdown without blocking; safe to call from any thread (even overlapping `start`, which cancels startup).
5. `logos_runtime_wait_for_shutdown(runtime)` — Blocks until shutdown finishes and returns the single shared shutdown outcome (refused with `LOGOS_ERR_NOT_READY` if called from a Runtime-owned thread or inside module code).
6. `logos_runtime_destroy(runtime)` — Releases handle storage after shutdown completes; refuses while module code still occupies a worker thread.

`liblogos_runtime` is compiled with `--nimMainPrefix:liblogos_runtime`, hidden non-ABI symbols (preventing ELF global-scope clashes with loaded module shared libraries), and `-d:noSignalHandler` plus `restoreHostSignals()` so loading the library never alters the host process's signal handlers.

### Module Instance Lifecycle State Machine (`RUNTIME` §3.4, `runtime/engine.nim`)

Every module instance transitions through five logical Runtime-owned states (`unloaded`, `loaded`, `ready`, `stopping`, `error`), tracked alongside a durable **execution intent** (`uninitialized`, `requested`, `stopped`) and **intent origin**:

```mermaid
stateDiagram-v2
  [*] --> unloaded : create_module or configured at start

  unloaded --> loaded : start_module / recover_module (admission + authz + realize)
  loaded --> ready : init + call-surface + endpoint checks pass (durable commit)
  loaded --> error : init failed / ABI violation / startup_deadline_ms expired
  loaded --> stopping : stop_module / shutdown before readiness

  ready --> stopping : stop_module / authority ended / permission reconcile / shutdown
  ready --> error : report_failure / host-terminated

  stopping --> unloaded : routes drained + _MODULE_destroy + Loader release complete
  stopping --> error : cleanup fails

  error --> loaded : start_module or recover_module (cleanup resolved)
  error --> stopping : stop_module (clears error once cleanup resolved)

  unloaded --> [*] : retire_module
```

A drain deadline (`stop_deadline_ms`, `shutdown_grace_ms`) that expires does not leave `stopping`: the instance reports `cleanup-timeout` until the stop completes or its cleanup fails, and a hosted instance's Module Host is ended (`RUNTIME` §3.4). When an execution authorization ends (renewal deny or narrowed allow, expiry, revocation), the instance goes `stopping` then `unloaded` with `failure` `authority-denied`, `authority-expired` or `authority-revoked`. `recover_module` also needs execution intent `requested`.

Key lifecycle invariants:
- **Deadlines (`runtime/engine.nim`, `docs/HOST-CONFIG.md`):**
  - `startup_deadline_ms` (default 120 s): bounds binding, `_MODULE_init`, and readiness checks; expiry enters `error` (`startup-timeout`).
  - `stop_deadline_ms` (default 10 s; per-module/instance overridable via `stop_deadlines`): bounds explicit/enforcement stops; past it the instance stays `stopping` and records `cleanup-timeout`, a hosted Module Host is force-killed, and a direct realization stays non-restartable (`LOGOS_ERR_NOT_READY`) until its thread finishes cleanup.
  - `shutdown_grace_ms` (default 10 s): sole bound on releases during Runtime shutdown; expiry also records `cleanup-timeout`.
  - `cancelled_start_ms` (default 2 s and at most a fifth of the stop's deadline or the shutdown's grace; a set figure up to four fifths of it): bounds the initialization of a hosted module that is stopped while it starts, as part of that stop's deadline; past it the module's host is ended and the stop completes without a failure [G1436]. So an initialization can be cut at any point, as by a power cut, and long work belongs behind it.
  - `apply_deadline_ms` (default 120 s): bounds live `_MODULE_apply_configuration`.
- **Durable Runtime State (`runtime/store.{cddl,nim}`, `durable.nim`):** When `runtime.store_dir` is set, `<store_dir>/runtime-state.cbor` is atomically rewritten (`tmp` + `fsync`/`F_FULLFSYNC` + `rename` + dir-sync) before any state change is exposed to callers or observers. Side records persist per-instance configuration and permission settings (`prm`). On restart, retained instances, intents, origins, and `create_module` request-key associations are restored and reconciled. Route `request_key`s live in memory only, and routes are not persisted.
- **State Transfers (`runtime/statexfer.nim`):** Explicit `state_transfers` (`move` or bounded `copy`) migrate an instance's state directory, whether it is running or already retired, to a fresh replacement instance during bootstrap, retiring the source; never inferred implicitly from module names or versions. A `copy` streams the bytes through the Runtime process. `stateadmin.nim` is the offline state list/purge used by `logosctl`; a purge writes one record into the Runtime's state, that it was made [G1524].

### Runtime Control, Routes & End-to-End RPC Flow

Each execution attempt receives its own bound `LogosRuntimeControlBinding` (`runtime/bindings.nim`). Every Runtime Control call passes through the strict 8-step validation order (`RUNTIME` §9.3.1):

1. Method recognition
2. Caller binding association & targetless method authorization
3. Payload CBOR/schema/depth validation
4. Target authorization & non-disclosure check
5. Expected revision check (optimistic concurrency)
6. Precondition table evaluation in spec order
7. Caller binding readiness (`originReady`, including for idempotent replays)
8. Contract root verification

**Idempotency Keys (`request_key`):** `create_module`, `establish_route` and `renew_route` accept a caller-scoped `request_key`; the lifecycle requests (`start_module`, `stop_module`, `recover_module`) carry `expected_execution_revision` instead. Replaying the same key with matching parameters returns the retained outcome without duplicating side effects (for transported routes, replays omit the one-time `invocation` ticket so tickets are never re-disclosed).

```mermaid
sequenceDiagram
  autonumber
  participant C as Consumer Module
  participant RT as Runtime Engine Thread
  participant CA as Capability Authority
  participant P as Provider

  C->>RT: establish_route(contract, access, request_key)
  RT->>CA: evaluate(consumer, provider-access: establish-route)
  CA-->>RT: Allow(decision_id, allowed_scopes, valid_until)
  alt Direct Mode Route
    RT-->>C: RouteRecord(route_id, mode="direct", expires_at)
    C->>RT: materialize_route(route_id)
    RT-->>C: Direct RouteHandle
    C->>RT: admit(route, method), no payload
    RT->>CA: evaluate/cache(consumer, provider-access: call)
    CA-->>RT: Allow(commitment_reqs)
    RT-->>C: verdict
    C->>P: validate + _MODULE_dispatch / _CALL_<method> (on caller thread)
    P-->>C: LOGOS_OK + response (call audit recorded if required)
  else Local-Transport Mode Route (hosted provider)
    RT->>RT: Mint 256-bit one-time RouteTicket (60s TTL, BLAKE3 digest stored)
    RT-->>C: RouteRecord(route_id, mode="local-transport", invocation={endpoint, ticket})
    C->>RT: materialize_route(route_id)
    C->>P: Connect AF_UNIX + verify the endpoint's peer credentials + send Hello(module, ticket, schema)
    P->>RT: io_hello: judge Hello (ticket digest, route scope, provider readiness)
    RT-->>P: io_admit_established(HelloAck bytes, selected contract, roots, ends_in)
    P-->>C: HelloAck
    C->>RT: rc_link_admit(op, method): consumer-side admission, no payload
    C->>P: Request(call_id, method, params, value_commitment)
    P->>RT: io_dispatch (per-call authority check, no params)
    RT-->>P: admit_verdict(allow, consumer, commitment_reqs)
    P->>P: Validate schema + commitment, invoke provider, compute response commitment
    P-->>C: Response(call_id, result, response_commitment)
    P->>RT: call_ended(outcome, roots where retain_request / retain_response asked)
  end
```

The diagram's local-transport branch is the hosted case. When the provider is `direct_*` and the route is local-transport, the Runtime process itself serves the endpoint and the Request's params pass through the Runtime thread (see "Payload path" above). For a direct consumer, the consumer-side admission is `linkAdmits` on the Runtime thread rather than `rc_link_admit`.

### Sync vs. Async Calls & Ordinary vs. Invocation-Scoped Events

- **Synchronous & Asynchronous Calls (`invoke.nim`, `asynccall.nim`, `callside.nim`):** Callers may issue blocking calls or prepare asynchronous calls (`prepare_call`, then the call's `submit`, `cancel` and `release`, `INTERFACE` §2.9.1) with per-call deadlines. Providers always implement the synchronous dispatch ABI; they may add the deferred `LogosAsyncProviderApi` (`INTERFACE` §2.9.2), which does not replace `_MODULE_dispatch`, to complete calls asynchronously and receive `request_cancel` notifications.
- **Ordinary Events (`events.nim`):** Published by a provider via its `LogosPublishFn` callback. On direct routes, handlers run synchronously on the publishing thread (a nested publication on the same thread re-enters the subscription's gate; deliveries that find the gate held by another thread wait in a 1,024-delivery / 16 MiB queue, and overflow ends the subscription with `LOGOS_ERR_MODULE` and invokes `observe_subscription_end`). On transported routes, events are delivered asynchronously on event workers in strict commitment order. Every activation (`subscribe`) and every individual delivery is authorized (`publish-event` + `subscribe-event`).
- **Invocation-Scoped Events (`RUNTIME` §7.3.1, `entryframe.nim`):** While executing a provider method, the provider may publish events scoped to the active invocation frame (`LogosInvocationAccess`). Only the specific route and call that originated the invocation receives those events—essential for streaming progress (e.g., `logos_package_manager` operation progress and `logos_capability_authority`'s `watch_changes`).

### Configuration Declarations & Live Reconfiguration (`CONFIG` §2–§8)

Modules may declare a configuration schema binding (`configuration_declaration`) and optional package default (`runtime/config.nim`, `runtime/configcheck.nim`):
- **Sources (`CONFIG` §4):** Package default, host-provisioned value (`provisioned_configuration` in `app-config.v1`), or Runtime Control `update_configuration` (validated off the Runtime thread against the schema root).
- **Startup Delivery (`CONFIG` §6):** Before `_MODULE_init`, the Runtime selects the highest-precedence valid value and hands it to the Loader; successful initialization promotes it to the active applied revision.
- **Live Reconfiguration (`CONFIG` §8):** `apply_configuration` validates preconditions in spec table order, invokes `_MODULE_apply_configuration` on a lifecycle worker bounded by `apply_deadline_ms` while provider calls continue running, promotes on success, or enters `error` (`configuration-indeterminate`) if the deadline expires. Changes emit `configuration_state_changed_event`.

### `SideTable` & Protected Realization Inputs (`runtime/sidetable.nim`, `protinput.nim`)

`LOADER` §5 forbids placing instance-bound native function pointers, host process handles, or sensitive deployment inputs inside public Loader contract records. `logos-core-nim` solves this with `SideTable`, a shared-memory, lock-protected pointer table owned by the engine:

- **Inbound slot** (keyed by `instance_id`, lifetime = one `realize` attempt): carries `LogosRuntimeControlBinding`, `LogosPublishFn`, `LogosInvocationAccess`, the attempt's `hostsup.Host` (for hosted realizations), protected realization input pointer, and canonical sandbox policy digest (included in realization key equality so mismatched handoffs fail with `instance-conflict`). The Loader records `FailedPhase` (`fpInit`) and sanitized init failure notes back into this slot.
- **Outbound slot** (keyed by `realization_id`, lifetime = active realization until `_MODULE_destroy` returns): carries the direct provider's `_MODULE_dispatch`, `_MODULE_free`, `LogosAsyncProviderApi`, and `LogosModuleContext` pointers, plus `host` and `declaresEvents`.
- **Protected inputs table** (keyed by `instance_id`): stores host-supplied `protected_inputs` (such as `lcn.pm_input` for `logos_package_manager`) and supports atomic updates via `replaceProtected` while an instance is `unloaded` with no active inbound handoff. At realization, the Loader writes the bytes to `<state_dir>/.lcn-protected-input` (`protinput.nim`) and unlinks the file immediately after `_MODULE_init` returns, at release, or at retirement.

### Mobile & Standalone Embedding (`directstatic.nim`, `docs/MOBILE.md`, `docs/STANDALONE-APP.md`)

- **Standalone C++20/Native Hosts:** Link `liblogos_runtime`, enable `builtin_orchestrator: true`, and link a tiny `direct_static` **app-bridge module** to expose typed calls/callbacks to `main()` while keeping `logos_runtime.h` strictly lifecycle-only.
- **Mobile Builds (`-d:lcnDirectStaticOnly`):** Enabled automatically on Android (API 33+, 16 KiB ELF alignment) and iOS (15.0+). Eliminates all `dlopen`/`dlsym`/`posix_spawn`/`fork`/`exec*` symbols so every library passes `mobile-audit`, restricts the Loader to `direct_static` alone, and enables `-d:lcnInProcessRemote` (`runtime/remoteinproc.nim`) to realize `logos.remote.tls-tcp` and `logos.remote.open.tls-tcp` in-process over anonymous `socketpair` legs with zero filesystem sockets. That form gives up the separation of the TLS key from the record parser that `logos_remote` gives on desktop (G410; *(local)* G1003, owner decision B1 on mobile): the ML-DSA-65 key, the signer, the TLS record parser and every `direct_static` module share one address space, so a memory error in any of them reaches the key ([REMOTE.md](REMOTE.md), [MOBILE.md](MOBILE.md) §5).

---

## 5. Module Loader, Module Host & OS Sandboxing

### The Loader Boundary (`src/logos_core/loader/`, `runtime/realizer.nim`)

The Runtime's bootstrap mechanism realizes **only** the `logos_module_loader` instance (`direct_static`, `loader/provider.nim`, `loader/core.nim`). Every other module instance—including `logos_capability_authority`, `lcn_orchestrator`, `logos_package_manager`, and all application modules—is realized and released through the Loader's contract (`LOADER` §6, §9, §13). If the Module Loader itself is lost, the Runtime terminates all active hosts and refuses further realizations (`RUNTIME` §10.1).

### Realization Strategies & Anti-TOCTOU Artifact Verification

| Strategy | Placement | Address Space | Enforcement | Artifact Handling |
|---|---|---|---|---|
| `direct_static` | In-process | Host process | Runtime admission (`host-ambient`) | Registered symbol table via `logos_runtime_register_binding` (`runtime/native.nim`). |
| `direct_dynamic` | In-process | Host process | Runtime admission (`host-ambient`) | **Copy-Verify-Map (`runtime/artifact.nim`):** copies `.so`/`.dylib`/`.dll` into a private `0700` directory under `work_dir`, verifies exact BLAKE3-256 hash on the private copy, maps from the copy (eliminating path-replacement TOCTOU), validates `_MODULE_name` and `_MODULE_call_surface`. |
| `hosted_dynamic` | `process` | Dedicated `logos-module-host` child process | Runtime admission (`host-ambient`) + OS process fault isolation | Verified copy passed to `logos-module-host`; routes forced to `local-transport`. |
| `hosted_dynamic` | `sandbox` | Dedicated confined `logos-module-host` child process | **OS Kernel Sandbox (`permission-profile.v2`)** installed pre-`dlopen` | Default-deny FS/net/proc/resource confinement; `host-ambient` refused; carrier-brokered route sockets. |
| `package` | `process` or `sandbox` *(local; on `origin/master` always `process`)* | Same as `hosted_dynamic` | Same as chosen placement | Resolved fresh via authenticated Package Manager `get_runtime_handoff` before every start, restart, and recovery (`runtime/handoffcheck.nim`). |

### `logos-module-host` & The 3-Lane Private Carrier (`src/logos_core/host/`, `runtime/carrier.cddl`)

When `runtime.module_host` is configured (verified at load to be a non-symlink regular file owned by the user or root and not group/world-writable), `HostSupervisor` (`runtime/hostsup.nim`, `runtime/hostspawn.c`) spawns one `logos-module-host` process per hosted realization with a scrubbed environment (`module_host_env` allowlist only), an exclusive restart lock (`<work_dir>/hosts/<hash>.lock`, `runtime/hostlock.nim`) so crashed runs never adopt stale processes, and a private connected `AF_UNIX` stream socket pair carrying `logos-core-nim.carrier.v1` (`runtime/carrier.cddl`):

- **Lane 0 — Loader & Sandbox Lifecycle:** `sandbox` / `sandbox_ack` (for `placement: "sandbox"`, executed while single-threaded **before** thread spawn or `dlopen`), `init` / `initialized` / `init_failed`, `apply` / `applied`, `release` / `released`, `fatal`, and `connect_route` / `connect_route_reply` (carrier-brokered socket handoff for sandboxed consumers).
- **Lane 1 — Runtime Control Proxy (`host/rcbinding.nim`, `host/consumer.nim`):** Every Runtime Control call, subscription and prepared call (with its bytes), route materialization, and `connect_remote` from the hosted module crosses Lane 1 to the Runtime, which binds the request to the carrier's authenticated attempt (the host can never spoof `consumer`, `instance`, or route tickets). For route handles only the admission crosses: `rc_link_admit` carries the operation and the method or event name, never the payload; route calls, prepared route calls and route subscriptions then go on the host's own transport connection. Lane 1 also carries the hosted provider's payload-free publication routing (`rc_publish`, `rc_deliver`) and handle lifecycle messages (`rc_link_result`, `rc_link_closed`, `rc_link_released`, `route_ended`).
- **Lane 2 — Provider & Consumer Boundary Admission (`runtime/hostio.nim`, `host/endpoint.nim`, `host/consumer.nim`):**
  - The Runtime creates and validates the provider's listening socket and transfers it (fd 4) to the host.
  - **Payloads stay peer-to-peer:** Consumers connect directly to the Module Host's endpoint (or via carrier-brokered fd for sandboxed consumers). The host validates deterministic CBOR, schema conformance, and payload commitments locally (`host/selected.nim`, `runtime/callcheck.nim`), sends only metadata and admission requests over Lane 2 (`io_hello`, `io_dispatch` without params, `io_subscribe`, `call_ended` with the requested roots, and the invocation-scoped `scoped_check` / `scoped_admit` / `scoped_done`, none of which carries a payload), and executes provider code on its bounded dispatch pool (`host/dispatchcount.nim`). The Runtime never forwards a successful Response or Event to a host (`runtime/hostio.nim`). What does cross the carrier is control data: Runtime Control params, results and events, configuration bytes, the call surface, the consumer's Hello frame and the HelloAck, and failure text.
  - The Package Manager's Module Host also receives the system-service listener (fd 6), on which the Runtime connects as a caller for `get_runtime_handoff` (`TRANSPORT` §8.1.2).

### The Host Kit, `liblcn_member` & Host Programs (`src/logos_core/host/`, `docs/HOST-PROGRAM.md`)

A Module Host is any program built on the host kit: `logos-module-host` is the plain one, and another program (a view host, say) links `liblcn_member` (`include/lcn/member.h`) and runs Logos Core module instances itself (C1, I220, I221):

- **One process, its members.** `lcn_host_start` does the process duties once (the descriptors' kinds, the carrier above 64, signals; G1111); each realization is a member (`lcn_member_new`, `lcn_member_run`, `lcn_member_free`) with its own state, so two members in one process share nothing per instance (G1110). `hello` names the exact carrier protocol first, and a host refuses another (G1114); `init` carries the accepted digest (G1115). Hooks (`LCN_MEMBER_API_VERSION 2`, G1138): before the load, the main thread, and `on_channel` for Runtime-opened POSIX socketpair channels (`lcn.carrier_channel_open` with `SCM_RIGHTS`, delivered on a bounded 64-slot thread drained and joined before `_MODULE_destroy`; G1113, G1116, G1129). With `LCN_MEMBER_RETURN` the run returns at the release instead of ending the process (G1112).
- **The sandbox entry.** A host started with `--sandbox` calls `lcn_member_sandbox` with one member and one thread: the policy is the `sandbox` message's (including any read-only non-executable `resource_dir`, G1133), plus the program's own read-only install paths and kept local sockets (G1117), every other descriptor closed, and a refusal ends the host (G1118, G1119).
- **Host programs, host channels, and resource folders per module.** `runtime.host_programs` names programs beside `module_host`, and `host_program_assignments` (or `runtimeSetHostProgram` at run time) picks one per module or instance; the supervisor spawns it with its own environment, on macOS optionally responsible for itself (G1121-G1123, G1126). `require_host_assignment` refuses a package-backed `process` instance without one (G1127). `host_channels` (and `runtimeSetHostChannel` / `runtimeRemoveHostChannel`) pairs hosted POSIX instances symmetrically on `Ready` with optional `require_display` snapshot gating (G1130-G1132). `resource_folders` (and `runtimeSetResourceFolder`) assigns canonical read-only non-executable packaged resource directories (G1133).

### OS Sandboxing & Permission Profiles (`permissions.nim`, `sandbox.nim`, `docs/PERMISSIONS.md`)

`logos-core-nim` ships three built-in permission profiles selected via `permissions.profile` in `app-config.v1`:

- **`logos-core-nim.permission-profile.v1`** *(frozen)*: Defines one permission—`logos-core-nim.host-ambient` (`permissions/host_ambient.cddl`, empty map `{}`), enforced at Runtime admission for `direct_*` and `hosted_dynamic(process)`.
- **`logos-core-nim.permission-profile.v2`**: Adds six OS-enforced (`epOperatingSystem`) permissions strictly for `hosted_dynamic(sandbox)` (and refuses `host-ambient` on `sandbox`, while refusing the six OS permissions on `direct_*` and `process`).
- **`logos-core-nim.permission-profile.v3`**: Extends `v2` with `logos-core-nim.display` (`permissions/display.cddl`, `fcUiIntegration`, `rvStopExecution`; G1134-G1136), enforced on Linux Landlock ABI ≥ 3 (system font/timezone read-only paths, `wl_shm` memfd, and stateless display seccomp metadata-write guard) and refused fail-closed on platforms without display enforcement.

| Permission Name | Schema File | Enforced Constraint Domain |
|---|---|---|
| `logos-core-nim.host-ambient` | `src/logos_core/permissions/host_ambient.cddl` | Ambient host process access (`{}`); `direct_*` and `process` only. |
| `logos-core-nim.fs-read` | `src/logos_core/permissions/fs_read.cddl` | Normalized absolute read paths, each its own canonical form: a path with a symbolic link on it is refused, by the Runtime and again by the Module Host (*(local)* G997; `origin/master` resolves such paths through `realpath`); RX only if `process-spawn` also granted. |
| `logos-core-nim.fs-write` | `src/logos_core/permissions/fs_write.cddl` | Normalized absolute write paths, canonical as for `fs-read`, enforced no-execute (W^X); fails closed if overlapping `store_dir`, `work_dir`, or `endpoint_dir`. |
| `logos-core-nim.net-outbound` | `src/logos_core/permissions/net_outbound.cddl` | Outbound `protocols` (`tcp`/`udp`), `scope` (`loopback`/`any`), `tcp_ports`. |
| `logos-core-nim.net-listen` | `src/logos_core/permissions/net_listen.cddl` | Inbound listening `protocols`, `scope`, `tcp_ports`. |
| `logos-core-nim.process-spawn` | `src/logos_core/permissions/process_spawn.cddl` | Subprocess creation (`max_processes` 1..1024 in the schema; every backend refuses a `max_processes` limit). |
| `logos-core-nim.resources` | `src/logos_core/permissions/resources.cddl` | `max_memory_bytes` (refused by every backend), `max_open_files` (>=128), `max_file_size_bytes`, `max_cpu_seconds`. |
| `logos-core-nim.display` | `src/logos_core/permissions/display.cddl` | Display integration (`{}` / additive `features` schema; only empty `{}` enforced today; Linux Landlock ABI ≥ 3 only, fail-closed elsewhere; G1134-G1136). |

The schemas accept more than the backends enforce; what a backend cannot enforce it refuses, so the realization fails closed. Every advertised backend refuses `process-spawn.max_processes` and `resources.max_memory_bytes`. Linux also refuses `scope: "loopback"`, needs Landlock ABI ≥ 4 for `tcp_ports`, and refuses some TCP/UDP combinations it cannot express (`sandbox.nim`, `host/sandbox_linux.c`).

**Platform Sandbox Backends (`sandbox.nim`):**
The Loader runs `sandboxCapabilities()` at startup and advertises `placement: "sandbox"` **only** if the host OS supports confinement (otherwise `realize` fails closed with `unsupported-strategy`). What each backend leaves open is listed in [PERMISSIONS.md](PERMISSIONS.md) (*(local)* G996):
- **Linux (`host/sandbox_linux.c`):** `setrlimit` → `PR_SET_NO_NEW_PRIVS` → Landlock LSM (*(local)* ABI 3 or later, Linux 6.2+: below it `sandbox` is not advertised and the host refuses to apply, G996; `origin/master` has no such floor; TCP ports on ABI ≥ 4, abstract-socket/signal scoping on ABI ≥ 6) → seccomp-bpf (with `AUDIT_ARCH_*` verification; `socket(AF_UNIX, …)` refused, while *(local)* `socketpair(AF_UNIX, SOCK_STREAM|SOCK_SEQPACKET)` is allowed (G1070) and other pairs refused; when `process-spawn` is not granted, fork/exec are refused, `clone` is allowed only with `CLONE_THREAD`, and `clone3` returns `ENOSYS`).
- **macOS (`host/sandbox_darwin.c`):** Probed via `sandbox_check` (fails closed inside nested Seatbelt such as Nix build sandboxes) → `setrlimit` → `sandbox_init` with escaped SBPL rules over canonical paths (*(local)* a granted path with a symbolic link on it is refused, G997), trailing W^X `noexec`, and `AF_UNIX` denied.
- **Windows (`transport/io/winhandoff.nim`, `transport/io/sock_win.c`): not advertised** *(local, G998; on `origin/master` Windows is probed with no build gate)*. The probe answers "unsupported" unless a build sets `-d:lcnWindowsSandbox`, which none does: the backend has never passed a live suite and has known defects (W1–W6). It is AppContainer (`CreateAppContainerProfile`, Job Object and DACLs in `winhandoff.nim`; the spawn with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` and the child-process policy in `sock_win.c`) + per-instance scoped DACLs (cleaned up before release confirmation).
- **Brokered Route Connections:** Because sandboxed hosts have `AF_UNIX` blocked and cannot access `runtime.endpoint_dir`, `host/consumer.nim` requests `connect_route(link)` over Lane 0; the Runtime connects to the authorized provider endpoint and passes the connected socket fd via `SCM_RIGHTS` (POSIX) or `WSADuplicateSocketW` (Windows).

### Core Dump Suppression (`src/logos_core/coredumps.nim`)

`logos-module-host`, `logos_remote`, `lcn-pkg`, `lcn-app-config` and `logosd-nim`'s `logos_keyholder` call `guardCoreDumps()` **before** loading modules, snapshots, or keys. `logosd` and `logosctl` use the two-step `holdCoreDumps()` then `settleCoreDumps(allow)`, so that `logosd` can honour its own `allow_core_dumps` setting once its configuration is read:
- **Linux:** Sets `RLIMIT_CORE` soft and hard to `1` (which aborts both file dumps and piped `core_pattern` dumps; a hard limit already inherited as `0` stays `0`) **and** writes `0` to `/proc/self/coredump_filter` so no heap, stack, or static memory is dumped.
- **macOS:** Sets `RLIMIT_CORE` soft and hard to `0`.
- Opt-in debugging override `runtime.allow_core_dumps: true` passes `--allow-core-dumps` and logs a warning that marked payloads and keys may reach core images. `liblogos_runtime` never modifies the embedding host's process limits.

```mermaid
flowchart TB
  subgraph RTProc["Runtime Process (liblogos_runtime)"]
    ENG["Runtime Engine"]
    LDR["logos_module_loader\n(direct_static)"]
    ST["SideTable\n(Inbound / Outbound / Protected)"]
    SUP["HostSupervisor\n(hostsup.nim + hostspawn.c)"]
    DS["Direct Static Module\n(direct_static)"]
    DD["Direct Dynamic Module\n(work_dir private verified copy)"]
  end

  subgraph HostProc["logos-module-host (placement: process)"]
    HM1["Host Main + Carrier Client"]
    MOD1["Module Shared Library\n(separate address space,\nhost-ambient admission)"]
    EP1["Hosted Provider Endpoint\n(fd 4 AF_UNIX listener)"]
  end

  subgraph SandboxProc["logos-module-host (placement: sandbox)"]
    HM2["Host Main (single-threaded)\n1. guardCoreDumps()\n2. applySandbox() pre-dlopen\n   (Landlock+seccomp / Seatbelt;\n   AppContainer not advertised)"]
    MOD2["Confined Module Library\n(default-deny FS/Net/Proc/AF_UNIX)"]
    EP2["Hosted Endpoint (fd 4)\n+ Brokered Route FDs (SCM_RIGHTS)"]
  end

  ENG <-->|"Loader contract + SideTable"| LDR
  LDR --- ST
  LDR -->|"direct_static"| DS
  LDR -->|"Copy + BLAKE3 + dlopen"| DD
  LDR -->|"hosted_dynamic"| SUP
  SUP <-->|"3-Lane Carrier (AF_UNIX pair)\nLane 0: sandbox/init/release\nLane 1: Runtime Control\nLane 2: Admission (no payloads)"| HM1
  SUP <-->|"3-Lane Carrier +\nSCM_RIGHTS / WSADuplicateSocketW"| HM2
  HM1 --- MOD1
  MOD1 --- EP1
  HM2 --> MOD2
  MOD2 --- EP2
  EP1 <-->|"Direct peer-to-peer local-transport payloads"| EP2
```

---

## 6. Capability Authority & Audit Evidence

The Capability Authority (`src/logos_core/authority/`, `docs/AUTHORITY-POLICY.md`) runs as the `direct_static` module `logos_capability_authority` on its own dedicated single-owner thread (`authority/core.nim`), communicating over value-only channels. When `policy.kind == "capability-authority"`, it is the sole policy decision point for the Runtime (an embedding host may select `"allow-all"` only for fully trusted local-only deployments; the in-process remote form, `remote.in_process`, refuses `"allow-all"`, while the out-of-process `runtime.remote_program` form leaves that check to the host, as `logosd` does).

### Policy Model (`logos-core-nim.authority-policy.v1`, `authority/policy.{cddl,nim}`)

- **Unordered, Set-Canonical Input:** Every array in the deterministic-CBOR policy must be duplicate-free and sorted strictly ascending by element CBOR bytes. Malformed or unresolvable policies are rejected whole.
- **Five Rule Kinds:**
  - `allow` — Grants a `subject` a set of `scopes` (plus optional `commitment` retention requirements for `request` and/or `response` value roots). Valid for `decision_validity_ms` (default 3,600,000 ms).
  - `deny` — Overrides every `allow` rule and every active grant. Carries `code`: `consumer-denied` (default, takes precedence when multiple denies match) or `target-denied` (must explicitly name targets).
  - `issue` — Permits a `subject` to dynamically issue grants to `targets` (a subject selector or `"self"`) bounded by `max_validity_ms`.
  - `revoke` — Permits revoking grants targeting matching subjects, `"self"`, or `"issued"`.
  - `inspect` — Controls visibility for `get_grant`, `list_grants`, `query_audit`, and `policy_changes`. Hidden grants return `grant-not-found` or empty pages (non-disclosure).
- **Protected G47 Attribute Facts (`authority/facts.nim`):** Subjects match against `{runtimes, instances, modules, signers, packages}` (fields AND, list elements OR). Facts are read exclusively from the Runtime's protected in-process `SharedFacts` registry—never from caller-supplied request fields:
  - **Local vs. Forwarded Consumers:** A subject omitting `runtimes` matches **local instances only** (`{}` matches every local instance and **zero** remote consumers). Forwarded consumers from another enrolled Runtime match only rules explicitly naming that Runtime's UUIDv4 in `runtimes` (never combined with `modules`/`signers`/`packages`).
  - **Signer Freshness:** For package-backed instances, `selection.signer` reflects the 48-byte SLH-DSA public key verified by the current run's Package Manager handoff; if missing when a rule depends on `signers`, evaluation fails closed with `authority-unavailable` rather than guessing.
- **Four Scope Families (`authority/scopes.nim`):**
  1. `provider-access`: `contract` (commitment or `"capability-authority"` / `"runtime-control"`), `actions` (`discover`, `establish-route`, `renew-route`, `call`, `publish-event`, `subscribe-event`), optional `providers` selector and `access` method/event roots.
  2. `runtime-control`: Runtime Control `methods`, `events` (kept distinct from methods in denies), local `targets`, or, in a deny, `runtimes` (every remote use of those Runtimes).
  3. `module-execution`: `targets`, `actions` (`start`/`stop`), optional `modes` (`direct`/`local-transport`) and `placements` (`process`/`sandbox`/`container`).
  4. `permission`: Profile-defined permission name and broadest allowed `constraints`, evaluated via each definition's `Containment` predicate (`permissions.nim`). **Atomicity rule:** A `start` request must have its `module-execution` scope and *all* of its `permission` scopes covered by a **single** rule or a **single** grant.
- **Never Narrowing & Restricted Declarations:** The authority never silently returns less than requested. `grant_changed` and `policy_changed` subscriptions are restricted exclusively to the Runtime engine and cannot be granted to ordinary modules.

### Decision Caching, Grants, Revocation Cascades & Execution Renewal

- **Decision Cache (`runtime/dcache.nim`):** Caches only time-bounded `allow` decisions (`valid_until`). `renew-route` and all `module-execution` decisions bypass the cache.
- **Grants (`authority/grants.nim`, `ids.nim`, `cursor.nim`):** Issued grants carry random-prefixed unique IDs (`g-<32 hex>-<16 hex>`), snapshot their target's facts at issuance for historical audit queries, and expire deterministically. Revoking a grant is idempotent and durable before taking effect.
- **Revocation & Policy-Change Cascades (`runtime/execauth.nim`, `engine.nim`):** Whenever a grant is revoked, expires, or policy is replaced (`replacePolicy`), the authority emits `grant_changed` / `policy_changed` to the Runtime:
  - Cached decisions dependent on the revoked grant or changed policy revision are evicted immediately.
  - Affected active routes are re-authorized or terminated (`authority-revoked`), closing underlying local/remote sessions and cancelling subscriptions.
  - Affected running instances whose execution authorization ends are stopped and end `unloaded` with a `failure` that names the cause, while retaining execution intent and origin for orchestration (`execauth.nim`): a revocation gives `authority-revoked`; a renewal that is denied or narrows an installed permission gives `authority-denied`; a renewal whose evaluation fails is retried, and if the decision's validity ends first the instance stops with `authority-expired`.

### Durable Persistence, Audit Ring & Signed Call Evidence

- **Authority State (`authority/persist.nim`, `authority/state.cddl`):** Stored in the authority instance's own `0700` state directory (`lock`, `meta.cbor` holding policy digest/revision and last 64 policy changes, `grants/<id>.cbor` fsynced *before* replying or notifying, and `audit/<seq>.cbor` 256-record segments). Once it is open, one thread does all the writing (`authority/writer.nim`); the authority waits for a grant or a policy, and never for its audit records.
- **Fail-Closed Audit Backlog (`authority/audit.nim`):** Evaluation audit records are acknowledged in memory up to a backlog limit of **4,096 unwritten records**; if the backlog fills or a disk write fails, every subsequent `evaluate` fails closed with `authority-unavailable` until persistence recovers. This check runs before any rule is evaluated, so it fails denies too. A disk that stands still is no failure: decisions go on up to that limit. The records that Open Admission consumers cause are written early, at a quarter of it, can fill at most half of it, and are kept in a log of their own (`audit.admission_records`), so they neither fill the backlog nor push out other records.
- **Runtime Call Records & SLH-DSA Call Evidence (`runtime/callaudit.nim`, `runtime/evidence.nim`, `CA` §9.1):** Distinct from authority audit records, when an `allow` decision specifies `commitment` retention (`request` and/or `response`), the payload commitments are computed at the invocation boundary (by the Runtime for a direct provider; by the provider's Module Host for a hosted one, which reports them in `call_ended`) and the Runtime appends a `call` record to its in-memory ring (`call_audit.call_records`, default 4,096; those of Open Admission consumers have their own, `call_audit.admission_call_records`, default 1,024) and optional host sink (`runtimeSetCallRecordSink`). `exportCallEvidence(rt, index)` wraps a retained record into a signed **`logos.call-evidence.cose-sign1-slh-dsa-sha2-192s`** container using the Runtime's dedicated 96-byte FIPS 205 evidence key (`call_audit.evidence`).

```mermaid
flowchart TD
  REQ["Engine AuthzRequest\n(consumer, operation, scopes)"] --> CHK{"Bypass cache?\n(module-execution or renew-route)"}
  CHK -->|"No"| CACHE{"Decision Cache\n(runtime/dcache.nim)\nhit & valid_until > now?"}
  CACHE -->|"Hit"| ALLOW_C["Return Cached Allow"]
  CACHE -->|"Miss"| LANE["Authz Evaluation Lane\n(runtime/authbinding.nim)"]
  CHK -->|"Yes"| LANE

  LANE --> AUD{"Audit backlog < 4096\n& disk writes healthy?"}
  AUD -->|"No"| FAIL_CLOSED["authority-unavailable\n(Fail Closed)"]
  AUD -->|"Yes"| FACTS["Read Protected SharedFacts\n(authority/facts.nim)"]
  FACTS -->|"Unavailable"| FAIL_CLOSED
  FACTS -->|"OK"| EVAL["Evaluate Policy + Active Grants\n(authority/core.nim)"]

  EVAL --> SIGNER{"A deny or allow rule could match\nonce a missing signer is known?"}
  SIGNER -->|"Yes"| FAIL_CLOSED
  SIGNER -->|"No"| DENY{"Any matching deny rule?\n(consumer-denied before target-denied)"}
  DENY -->|"Yes"| RES_DENY["Deny (consumer-denied / target-denied)"]
  DENY -->|"No"| COVER{"Single allow rule OR single active grant\ncovers ALL requested scopes?"}
  COVER -->|"Yes"| RES_ALLOW["Allow(decision_id, valid_until,\ncommitment_reqs union)"]
  COVER -->|"No"| REASON["Deny in spec order:\ngrant-revoked -> grant-expired ->\nscope-denied -> not-granted"]

  REV["Grant Revoked / Expired\nor Policy Revision Changed"] --> NOTIFY["grant_changed / policy_changed\n(Runtime-only event)"]
  NOTIFY --> EVICT["Evict Affected Cache Entries"]
  NOTIFY --> REAUTH["Re-evaluate Active Routes\n& Terminate Denied Sessions"]
  NOTIFY --> STOP["Stop Affected Running Instances\n(authority-revoked / -denied / -expired,\nkeep intent)"]
```

---

## 7. Transport — Local IPC & Remote Mutual-TLS

### Sans-I/O Protocol Core (`src/logos_core/transport/`)

The wire protocol is completely decoupled from OS sockets and event loops so the exact same state machine drives both local Unix streams and remote TLS streams:

- **Framing (`framing.nim`, `TRANSPORT` §2.1):** 4-byte big-endian unsigned length prefix followed by one Logos deterministic-CBOR envelope body (`frame_limit` ≥ 16 MiB, configurable via `app_transport`).
- **Ten Message Kinds (`envelope.nim`, `protocddl.nim`, and the mirrored §1.1/§1.3 documents in `src/logos_core/pins.nim`, `TRANSPORT` §1.2–§1.3):**
  `0` `Hello`, `1` `Request`, `2` `Response`, `3` `Subscribe`, `4` `Unsubscribe`, `5` `Event`, `6` `ProtocolError`, `7` `Cancel`, `8` `SubscriptionResult`, `9` `SubscriptionEnd`.
- **Route Tickets (`ticket.nim`, `hello.nim`, `TRANSPORT` §8.1.1):** `logos.route-ticket.random-256` issues 32 random bytes per route establishment/renewal, stored in the Runtime **only as its BLAKE3-256 digest** (`runtime/sessionauth.nim`), single-use, valid for at most 60 seconds (or the route's expiry if sooner), bound to the exact consumer, provider, contract, and authority decision.
- **System-Service Sessions (`TRANSPORT` §8.1.2, `runtime/sysbind.nim`):** The Runtime creates a system-service endpoint and hands its listener to the Package Manager's Module Host before the spawn (fd 6; `--system` on Windows). The host serves it, and the Runtime connects to it as a caller with its own ticket store (`sysTickets`). It carries one method, `get_runtime_handoff`, and no events.
- **Session State Machine & Boundary (`session.nim`, `boundary.nim`, `access.nim`, `limits.nim`):** Enforces request/response correlation, subscription lifecycle, cancellation, route access scope (allowed method/event subtree roots), and payload commitment verification on every message.

### Local IPC: `logos.local.unix-stream` (`src/logos_core/transport/io/`)

Each process that uses the transport runs one chronos I/O thread (`loop.nim`, `api.nim`): the Runtime's, started at open when needed (§4), and each Module Host's own. It drives that process's stream connections via value-only `IoCommand` / `IoEvent` queues:

- **Endpoint Hardening (`endpoint.nim`):** The base `endpoint_dir` must be a real directory owned by the effective user with no group or other write permission, or a root-owned sticky directory. Each endpoint gets a fresh `0700` `<endpoint_dir>/<8 hex>/` directory and a `0600` socket `logos_<module>.sock` (the filename is shortened automatically when needed for `sun_path` bounds: 104 bytes on macOS, 108 on Linux).
- **Peer Credential Verification (`peercred.nim`, `caller.nim`, `sock.c`, `sock_win.c`, `TRANSPORT` §8.2):** Before sending a single byte of Hello, the caller verifies that the endpoint belongs to the Runtime that bound it; on a mismatch it closes the connection without disclosing the ticket. The callee records the peer's credentials for diagnostics only and admits the consumer by its one-time route ticket. The kernel sources are:
  - **Linux & Android:** `SO_PEERCRED` (UID + PID).
  - **macOS & iOS:** `getpeereid` + `LOCAL_PEERPID`.
  - **Windows (`TRANSPORT` §8.2.1, `winbuild.nim`, `winasync.nim`, `winhandoff.nim`):** Qualified OS + `afunix.sys` build verification, `SIO_AF_UNIX_GETPEERPID` checked against a held `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` handle, `WSAEventSelect` + chronos waitable readiness, and `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` restricted handle inheritance.
- **Aggregate Resource Limits (`aggregate.nim`, `conn.nim`, `TRANSPORT` §8.6):** Enforces loop-wide pending output byte pools, per-connection output caps, caller undelivered byte caps, max inbound/outbound connections, max concurrent calls, and max in-flight execution slots (held until provider work completes, with delayed admission).

### Remote Mutual-TLS: `logos.remote.tls-tcp` (`transport/tls/`, `remote/`, `src/logos_remote.nim`)

Remote communication connects independently administered Runtimes over mutual-TLS 1.3 (`TRANSPORT` §8.4.1, `docs/REMOTE.md`; `logos.remote.quic` is explicitly out-of-scope and refused fail-closed):

- **Identity, Direct Anchors & Clock Floor (`tls/mldsa65.nim`, `x509.nim`, `trust.nim`, `trustsnap.nim`, `verify.nim`):** *(The trust-mark text below describes `logosd` together with core; `logosd` keeps the mark and its reestablish command.)*
  - Each Runtime has a persistent lowercase UUIDv4 `runtime_instance_id` and an **ML-DSA-65** self-signed X.509 certificate (or ML-DSA-65 chain) held by peers as a **direct anchor** or anchor chain (`logos.runtime_trust`, `D33`); all production remote TLS 1.3 connections enforce `X25519MLKEM768` (`0x11EC`) and `TLS_AES_256_GCM_SHA384` / `TLS_CHACHA20_POLY1305_SHA256` (`TRANSPORT §8.4`). Both Mutual Runtime Enrollment (`logos.remote.tls-tcp`) and Open Admission (`logos.remote.open.tls-tcp`, server-only TLS + ALPN + RFC 8446 §7.5 exporter proof, `share_control_connection: false`) are supported; established provider sessions support in-place `SessionRenewal` (`10`/`11`).
  - Handshakes verify certificate validity against the host wall clock with a hard clock floor (`2026-11-17T00:00:00Z`) to catch epoch resets.
  - Trust snapshots (`lcn.rch_snapshot`) are loaded offline at startup with strict anti-rollback continuity marks (`remote-trust-mark.cbor`): a stale record, or a key the mark holds that the snapshot omits, refuses the start. A missing mark refuses it too: under logosd always (`logosctl remote trust reestablish --revision N`, G408), and *(local)* in the in-process form unless the store is new (`remote.in_process.trust_reestablish_revision`, G1002). *(local)* Deleting the whole store still resets the mark: a store that did not exist, or held nothing but its lock file, when the start took the store lock is new, and its first start takes the snapshot whole (G1002).
- **Isolated Signing Seam (`tls/signing.nim`, `runtime/signsvc.nim`):** on desktop, `logos_remote` processes hold **zero private keys** (G410); the in-process form for mobile gives this up (*(local)* G1003, below). During each TLS 1.3 handshake, `tls/engine.nim` hands the `CertificateVerify` input to a `Signer`; in a `logos_remote` process that signer sends a `sign` request over Lane 1 of `remote/carrier.cddl` to the host's sign hook (under `logosd`, `logosd` itself or the isolated `logos_keyholder`; in the in-process form, `signsvc.nim`), which verifies the fixed TLS role (`client` or `server`), ML-DSA-65 algorithm (`D33`), and a token-bucket rate limit (100 sig/s, burst 200).
- **Process Separation (`src/logos_remote.nim`, `remote/{listener,listener_core,target,target_core}.nim`, `runtime/remotesup.nim`):**
  - **Listener process** (one per enabled listener record): Accepts inbound TLS 1.3 connections on fd 4, validates peer against the startup trust snapshot, folds failed handshakes (`failfold.nim`), relays remote Runtime Control calls (`runtime/remoterc.nim`) for forwarded consumers, and bridges provider sessions over a **local leg** (`remote/leg.nim`) directly to the provider's served endpoint using a Runtime-minted local ticket and RFC 9266 `tls-exporter` channel binding. The listener relays the TLS stream and the leg itself; the Runtime only judges Hello and admits calls. **For a hosted provider no module payload passes through the Runtime process.** For a `direct_*` provider the leg ends at the Runtime process's own endpoint, so the payloads are handled on its I/O thread, the Runtime thread and the call workers (§4, "Payload path").
  - **Target process** (one per connected remote Runtime, and one per started facade; spawned on demand and ended after a 2 s idle grace): Maintains outbound mTLS connections for `connect_remote` bindings (`runtime/remotesrc.nim`), remote provider routes, and transparent **remote-module facades** (`runtime/facades.nim`, `remote.facades` in `app-config.v1`; facades themselves do no I/O) with bounded continuation hops (`max_continuation_hops`). A hosted consumer's Module Host connects directly to the target process's fd-4 local leg with a local ticket, and the target relays the stream; only Runtime Control for the binding passes through the Runtime. A `direct_*` consumer's link runs on the Runtime's I/O thread and its frames are handled on the Runtime thread.
  - **Parent-Death Coupling:** Every `logos_remote` process ends when its parent dies: on Linux `PR_SET_PDEATHSIG(SIGKILL)` plus a watcher on the control fd's hang-up; on macOS a `kqueue` `NOTE_EXIT` thread that then calls `exitnow`. Neither path runs cleanup (`logos-sdk-common` `base/parentwatch.nim`).
  - **Durable Disables:** Disabling a listener or provider export via Runtime Control persists across restarts, whereas enabling lasts for the current run only. Under `logosd`, `logosd` keeps them (`logos_daemon/remoteexposure.nim`, `state/remote-exposure.cbor`); `runtime/remotepersist.nim` is the in-process form's store (`<store_dir>/remote-exposure.cbor`).
  - **Marked Payload Refusal (`runtime/remotemarked.nim`):** Because TLS libraries retain plaintext inside opaque record buffers, routes whose allowed scope includes any `_sensitive` method are refused before ticket issuance (`LOGOS_ERR_INVALID_PARAMS`).

```mermaid
flowchart LR
  subgraph NodeA["Source Runtime (Node A)"]
    CA_MOD["Local Consumer Module\n(hosted; a direct one links\nthrough Runtime A's I/O thread)"]
    RT_A["Runtime A\n(facades.nim, remotesrc.nim)"]
    TGT["logos_remote (target role)\nBoringSSL TLS 1.3 Client\n(holds NO private key)"]
    SIGN_A["Signing Service\n(logosd or logos_keyholder)"]
  end

  subgraph NodeB["Target Runtime (Node B)"]
    LST["logos_remote (listener role)\nBoringSSL TLS 1.3 Server\n(holds NO private key)"]
    SIGN_B["Signing Service\n(logosd or logos_keyholder)"]
    RT_B["Runtime B\n(remoterc.nim, remoteroutes.nim,\nCapability Authority)"]
    PROV_B["Exported Provider\n(logos-module-host; a direct one is\nserved by Runtime B's own endpoint)"]
  end

  CA_MOD -->|"Route via remote facade or connect_remote"| RT_A
  CA_MOD <-->|"Local leg (AF_UNIX)"| TGT
  RT_A <-->|"Control carrier (Lane 0)"| TGT
  TGT <-->|"CertificateVerify sign (Lane 1)"| SIGN_A

  TGT <-->|"PQ TLS 1.3 (X25519MLKEM768 + ML-DSA-65 +\nRFC 9266 tls-exporter channel binding)"| LST

  LST <-->|"CertificateVerify sign (Lane 1)"| SIGN_B
  LST <-->|"Control carrier: Hello judge & Remote RC\n(NO module payloads)"| RT_B
  LST <-->|"Local leg (AF_UNIX + local one-time ticket)"| PROV_B
  PROV_B <-->|"Lane 2 admission (no payloads)"| RT_B
```

```mermaid
sequenceDiagram
  autonumber
  participant C as Consumer (Node A)
  participant RTA as Runtime A + Target Process
  participant LST as Listener Process (Node B)
  participant RTB as Runtime B + CA (Node B)
  participant P as Exported Provider (Node B)

  C->>RTA: establish_route (via facade or connect_remote)
  RTA->>LST: Open mTLS 1.3 RC conn (Hello token = CBOR consumer address)
  LST->>RTB: hello_judge (peer Runtime A, forwarded consumer)
  RTB-->>LST: hello_admit (RC session bound to Runtime A consumer)
  RTA->>RTB: establish_route(contract, access) over remote RC
  RTB->>RTB: Verify export + listener + CA allow for runtimes:[A] + reject _sensitive
  RTB->>RTB: Mint remote 256-bit RouteTicket (60s TTL)
  RTB-->>RTA: RouteRecord(mode="remote-transport", listener_addr, ticket)

  RTA->>LST: Open new mTLS 1.3 provider conn + Hello(module, ticket, schema)
  LST->>RTB: hello_judge(ticket, tls-exporter channel binding)
  RTB->>RTB: Redeem remote ticket + mint local-leg one-time ticket
  RTB-->>LST: hello_admit(local_endpoint, local_ticket)
  LST->>P: Open local leg AF_UNIX + Hello(module, local_ticket, schema)
  P->>RTB: Admit local-leg Hello (binds forwarded consumer address)
  RTB-->>P: Admit(session, consumer=NodeA/C)
  P-->>LST: HelloAck
  LST-->>RTA: HelloAck
  Note over C,P: Framed payloads stream end-to-end (Consumer <-> Target <-> Listener <-> Provider) without crossing either Runtime, when both ends are hosted
```

---

## 8. Orchestration & Two-Phase Shutdown

Logos Core separates **mechanism** (the Runtime engine) from **policy of bring-up and recovery** (the orchestration module, `RUNTIME` Terminology & §10.1). `logos-core-nim` ships a complete reference orchestration module, **`lcn_orchestrator`** (`src/logos_core/orchestration/`, enabled in `app-config.v1` via `builtin_orchestrator: true` or registered explicitly by the host):

- **Zero Special Privilege (`orchestrator.cddl`, `needs.nim`):** `lcn_orchestrator` is a consumer-only module with no exported methods and no ambient backdoors. Its name confers no authority (`RUN-0785`); the host designates its instance in `app-config.v1`'s `orchestration` field and grants it the exact Runtime Control and `module-execution` rules computed by `orchestratorNeeds(settings)`.
- **Four-Phase Worker Loop (`worker.nim`):**
  1. **Identity:** Calls `get_self` to learn its own address and `runtime_instance_id`.
  2. **Authority Bring-Up:** If an `authority` target is configured, starts it under the derived bootstrap rules until ready.
  3. **Binding Probe:** Polls `list_modules(limit: 1)` until the Capability Authority is bound and answering.
  4. **Operational Reconciliation:** Subscribes to five Runtime Control events (`module_state_changed`, `execution_state_changed`, `inventory_changed`, `configuration_state_changed`, `permission_settings_changed`), coalescing callbacks into a 128-slot shared-memory hint ring (overflow triggers a full traversal), plus periodic `resync_ms` full passes.
- **Guarded Startup Defaults & Ordering (`config.cddl`, `settings.nim`):** Applies configured `defaults` (`start` or `stop`) **only** while an instance's durable intent is `uninitialized`—never overriding an operator's persisted intent after a restart. Respects `ordering` prerequisites (`dependent` waits until `prerequisite` is `ready`) and dispatches up to 16 concurrent asynchronous lifecycle calls (`prepare_call`), re-reading `get_readiness` after every completion.
- **Restart Policy & Persistent Retry Accounting (`policy.nim`, `accounting.nim`, `state.cddl`):**
  - Supports `disabled` and `backoff` (`initial_delay_ms`, `max_delay_ms`, `multiplier`, optional `max_attempts`, `stable_ms`).
  - Persists per-instance retry episodes keyed by `intent_revision` to `<state_dir>/orchestrator-state.cbor`. Distinguishes **resumptions** (recovery after permission reconciliation or enforcement stops, which do not burn retry budget) from **failure retries**.
  - [MOBILE.md](MOBILE.md) makes `disabled` a deployment rule on mobile for single-instance-per-process modules such as `storage`, `delivery` and `rln`; the code does not enforce it.
- **Stop & Two-Phase Shutdown Preparation (`orchestration.nim`, `prepare.nim`):**
  - Before stopping a module or shutting down the Runtime, a host can ask the orchestrator's preparation service to invoke deployment-configured preparation methods (e.g., flushing state or draining connections). `prepareForStop(runtimeId, module, instance)` prepares only the instance being stopped. `prepareForShutdown(runtimeId, preparations, prepareGraceMs)` prepares every configured member, dependents before their prerequisites.
  - Each preparation opens an ephemeral single-method route (`lprep-*` key), invokes the method with its bounded deadline (up to 16 concurrent), releases the route, and refuses any `_sensitive` method (since preparation requests are deployment configuration).
  - A shutdown preparation phase **quiesces** the orchestrator (suppressing `start_module`/`recover_module` for up to `QuiesceLimitMs` = 60 s or until `endPreparation` / destroy).
  - Undo is for a stop or shutdown that did not happen. `undoPreparation(runtimeId, module, instance)` runs the configured `undo` method for one instance whose stop was refused (or whose outcome is unknown) after it was prepared or timed out. `endPreparation(runtimeId, prepareGraceMs)`, called when a shutdown phase is not followed by a shutdown, ends quiescing and runs `undo` for the prepared or timed-out members, prerequisites first. A failed phase triggers no undo by itself. `cancelPreparation` aborts a running phase.

```mermaid
sequenceDiagram
  autonumber
  participant Host as Host / Daemon
  participant Orch as lcn_orchestrator Worker
  participant RT as Runtime Engine
  participant ModB as Dependent Module B
  participant ModA as Prerequisite Module A

  Note over Orch,ModA: Normal Bring-Up & Reconciliation
  Orch->>RT: subscribe(module_state, execution_state, inventory, config, permissions)
  Orch->>RT: list_modules() -> ModA(unloaded, uninitialized), ModB(unloaded, uninitialized)
  Orch->>RT: start_module(ModA) [prerequisite first]
  RT-->>Orch: module_state_changed(ModA -> ready)
  Orch->>RT: start_module(ModB) [now that ModA is ready]
  RT-->>Orch: module_state_changed(ModB -> ready)

  Note over Host,ModA: Two-Phase Graceful Shutdown
  Host->>Orch: prepareForShutdown(runtimeId, preparations, prepareGraceMs)
  Orch->>Orch: Enter quiesced mode (block new starts/recoveries)
  Orch->>RT: Open ephemeral single-method route to ModB
  Orch->>ModB: Call prepare method (dependent before prerequisite)
  ModB-->>Orch: LOGOS_OK (or timeout/failure)
  Orch->>RT: Close route to ModB
  Orch->>RT: Open ephemeral single-method route to ModA
  Orch->>ModA: Call prepare method
  ModA-->>Orch: LOGOS_OK
  Orch->>RT: Close route to ModA
  Orch-->>Host: PreparationReport(outcomes)

  alt Shutdown refused or not carried out
    Host->>Orch: endPreparation(runtimeId, prepareGraceMs)
    Orch->>Orch: Leave quiesced mode
    Orch->>ModA: Call undo method (prepared / timed-out members, prerequisites first)
    Orch->>ModB: Call undo method
  else Proceed to Shutdown
    Host->>RT: logos_runtime_request_shutdown()
    RT->>ModB: Stop & drain -> _MODULE_destroy -> release (dependents first)
    RT->>ModA: Stop & drain -> _MODULE_destroy -> release
    Note over RT,Orch: The orchestrator is released like any instance (no rule makes it last)
    Host->>RT: logos_runtime_wait_for_shutdown() -> LOGOS_OK
  end
```

---

## 9. Packaging, Post-Quantum Provenance & Package Manager

### LGX v1 Archive Format & Post-Quantum Signatures (`src/logos_core/package/`, `src/logos_core/crypto/`)

`logos-core-nim` implements the mandatory **`lgx`** realization profile (`PM` §7.1) and the mandatory post-quantum package-signing profile **`logos.package-signing.cose-sign1-slh-dsa-sha2-192s`** (`PM` §4.3) (optional Nix realization and SLSA provenance profiles are explicitly out-of-scope and refused fail-closed):

- **Archive Structure (`package/lgx.nim`, `manifest.nim`):** An `.lgx` file is a gzip-compressed (RFC 1952) USTAR tar archive containing strictly:
  - `manifest.cbor` — Logos deterministic-CBOR `logos.package_manifest.manifest`, verified against pinned `PackageManifestSchemaRoot` and `PackageManifestSubtreeRoot` (`pins.nim`), declaring package identity (`package`, SemVer 2.0.0 `version`), dependencies (`semver.nim`), requested permissions, module declarations, configuration declarations, and per-platform variants with exact BLAKE3-256 artifact hashes.
  - `manifest.cose` — Tagged RFC 9052 `COSE_Sign1` (`crypto/cose.nim`, `package/signing.nim`) whose protected header contains **only** `kid`, unprotected header is empty, payload is the deterministic-CBOR commitment claim over `manifest.cbor`, and signature is a 16,224-byte pure **SLH-DSA-SHA2-192s** signature (FIPS 205, vendored portable C90 `slhdsa-c` in `src/logos_core/crypto/slhdsa/`).
  - `variants/<variant_id>/...` — Platform-specific module binaries, resources, data, and schema files (no extra root entries, symlinks, hardlinks, or path traversal permitted).
- **Package Signing Trust (`package/trust.nim`, `trustdoc.{cddl,nim}`):** `logos-core-nim.trust.v2` binds each accepted `kid` to exactly one 48-byte SLH-DSA-SHA2-192s public key and a non-empty sorted list of **exact** package names (byte equality; no wildcards or prefixes), under a single monotonic `revision`. Anchors marked `development: true` are active only when the file's `development` switch is enabled.
- **Authoring & Verification CLI (`src/lcn_pkg.nim`):** Producers generate keys (`lcn-pkg keygen`), build or pack single/multi-platform LGX archives (`pack`, `merge-stages`, `manifest build`, `sign` including offline `--emit-tbs`/`--attach-sig`, `lgx pack`), verify archives against a trust file (`verify`), and generate unsigned canonical catalog documents (`catalog`, `catalog-from`, `repo-sync`).

### Sans-I/O Dependency Resolver (`src/logos_core/package/resolver.nim`)

Resolution (`PM` §11) is implemented as a deterministic, heap-allocated, **resumable** chronological backtracking search with zero recursion:
- Picks the lexicographically smallest unresolved package name (UTF-8 byte order), tests satisfying candidates in descending SemVer precedence, and tracks dependency depth incrementally.
- Enforces the four protected deployment limits (`names`, `depth`, `candidates`, `attempts`)—never influenceable by manifests, catalogs, or callers.
- Yields cleanly whenever an archive needs retrieval/inspection or every `ResolverTurnWork` units so the Package Manager's module thread stays responsive to events, cancellations, and concurrent queries. All values crossing between the module thread and background worker are statically checked reference-free (`package/reffree.nim`).

### The Hosted `logos_package_manager` Service (`src/logos_core/pm/`, `src/logos_package_manager.nim`)

The reserved module `logos_package_manager` runs in its own `hosted_dynamic` Module Host process (placement `process` or `sandbox`), as the instance the host's top-level `package_manager` entry names (`logosd` calls it `package_manager`; `runtime/host_config.nim`, `docs/PACKAGE-MANAGER.md`):

- **Protected Input (`pm/input.{cddl,nim}`):** Delivered via `<state_dir>/.lcn-protected-input` (`SideTable` protected realization input, never via module configuration), supplying the accepted `trust.v2` bytes, `lcn.storage_fetch` provider bindings, pinned catalog `{storage, object, digest}`, required `resolver_limits`, operational bounds, and authorized `readers`.
- **Zero Linked Storage Library:** All catalog and archive bytes are fetched exclusively over Runtime routes to `lcn.storage_fetch` providers (`pm/fetcher.nim`, `pm/shell.nim`, 1 MiB chunked reads with bounded retries), on the Package Manager host's own connections. With a hosted storage provider the bytes go host to host; with a `direct_*` one they pass through the Runtime process (§4, "Payload path"). Flake check `lint-nostorage` guarantees no storage library ever enters `pm/` or `package/` dependencies.
- **Catalog Pinning & Verification Cache (`pm/catalog.{cddl,nim}`, `pm/vcache.nim`):** The catalog document is verified against its operator-pinned BLAKE3-256 digest and checked for monotonic `sequence` against `catalog.kept` (anti-mistype continuity, making no freshness claim). An LRU in-memory verification cache (bounded by `cache_entries` and 256 KiB per entry) caches verified inspections by archive BLAKE3-256, re-checking every cache hit against the active trust anchors (`PKG-0077`).
- **Spooled Atomic Extraction & Installed Store (`pm/worker.nim`, `jobs.nim`, `spool.nim`, `extract.nim`, `store.nim`, `installed.{cddl,nim}`, `admission.nim`):**
  - Archives (up to 1 GiB) are streamed to disk spool files—never buffered whole in memory—verified by the background worker, and extracted via POSIX descriptor-relative syscalls (`openat` / `O_NOFOLLOW`) into staged directories before atomic commit into the installed index.
  - Operation execution is serialized across two explicit slots (`pm/slots.nim`) with progress events (`PM` §15.2) and `watch_installed_packages` (`PM` §15.1).
- **Authenticated Runtime Handoff (`pm/handoff.nim`, `runtime/sysbind.nim`, `runtime/handoffcheck.nim`):**
  - For every `strategy: "package"` instance (configured pin or in-process `runtimeSetPackagePin`), the Runtime calls `get_runtime_handoff` over its private system-service session (fd 6, `TRANSPORT` §8.1.2) **before every start, restart, and recovery**.
  - The Runtime independently re-verifies the handoff's commitment, contract roots, artifact BLAKE3 hash, and retained package selection (`handoffcheck.nim`)—permitting only `local_path` updates and equal-commitment signer rotation—and updates `SharedFacts` so Capability Authority signer rules stay fresh.

```mermaid
flowchart LR
  subgraph Producer["Package Producer (lcn-pkg)"]
    SRC["Module Binary + CDDL\n+ Config Decl"] --> PACK["lcn-pkg pack / sign\n(COSE_Sign1 SLH-DSA-SHA2-192s)"]
    PACK --> LGX["PACKAGE.lgx\n(manifest.cbor + manifest.cose\n+ variants/)"]
    LGX --> CAT["lcn-pkg catalog\n(BLAKE3-pinned catalog.cbor)"]
  end

  subgraph Storage["Storage Providers (lcn.storage_fetch)"]
    OBJ["Object Store\n(Catalog + LGX Archives)"]
  end

  subgraph PMHost["logos_package_manager (Hosted Module Process)"]
    PIN["Protected Input\n(.lcn-protected-input:\ntrust.v2 + catalog digest + limits)"]
    ENG["PM Engine + Resumable Resolver\n(pm/engine.nim, package/resolver.nim)"]
    VC["Verification Cache\n(re-checked vs trust.v2)"]
    WRK["Background Worker\n(spool -> SLH-DSA verify ->\nopenat extract -> atomic store)"]
  end

  subgraph RT["Runtime Engine"]
    SB["System-Service Binding\n(TRANSPORT §8.1.2, fd 6)"]
    HC["Independent Handoff Check\n(runtime/handoffcheck.nim)"]
    LDR["logos_module_loader\n(hosted_dynamic realization)"]
  end

  LGX --> OBJ
  CAT --> OBJ
  OBJ -->|"1 MiB chunked read_object\n(local-transport, host to host\nfor a hosted provider)"| ENG
  PIN --> ENG
  ENG <--> VC
  ENG <-->|"Ref-free jobs"| WRK
  SB -->|"get_runtime_handoff(pkg, ver)"| ENG
  ENG -->|"Handoff record + verified paths"| SB
  SB --> HC
  HC -->|"Verified artifact + facts"| LDR
```

---

## 10. Security Model, Cross-Cutting Invariants & Deep-Dive Index

### Threat Model & Independent Trust Decisions (`SECURITY` §2–§3)

`logos-core-nim` enforces strict separation between **structural validation** (deterministic CBOR, CDDL schema conformance, valid commitments) and **trust decisions** (who signed a package, which Runtime enrolled a peer certificate, which policy rule grants a capability). Neither a module, a catalog, a Storage provider, nor a remote peer can inject trust anchors, bypass admission, or forge caller identity:

- **Caller Authentication Is Always Bound to the Channel:** Direct bindings, Module Host carriers, Runtime-minted one-time route tickets (local Unix stream), and mTLS direct-anchor certificates + `tls-exporter` channel bindings determine caller identity—never a field inside a payload. Peer credentials on a Unix stream work the other way: they let the caller authenticate the endpoint, that is, the Runtime that bound the listener (`TRANSPORT` §8.2).
- **Fail-Closed Defaults Everywhere:** Missing sandbox capability omits `sandbox` placement; missing audit capacity closes evaluation; missing signer facts close signer-dependent decisions; stale remote trust marks or unsupported profile selections (QUIC, Nix, SLSA provenance, catalog freshness profiles) refuse startup rather than downgrading silently. (The in-process part of the missing-mark rule is *(local)*, G1002.)

### `_sensitive` Payload Erasure Lifecycle (`INTERFACE` §1.2.1, §1.4.1)

Contracts may mark sensitive request or response declarations with `_sensitive = ["..."]`. Because sensitivity participates in canonical schema identity, neither providers nor callers can strip it:

- **Explicit Buffer Wiping:** Across the Runtime, served endpoints, Module Host, transport buffers, commitment intermediates, hashers, and `lcn-gen`-generated codecs, every owned copy of a marked payload is zeroed before deallocation or reuse (`logos_sdk_common/base/wipe`), including on validation failures, cancellations, and errors.
- **ORC Requirement:** The Runtime and the Module Host erase their copies because they are built with ORC, whose channels move a message instead of copying it. No other build of them exists: core refuses another memory manager when it is compiled (G1503). A module may still be built with `refc`; its own copies are its own (G277).
- **Zero Leakage:** Marked payloads and their `value_root`s never enter logs, diagnostics, carrier metadata, or `INVALID_PARAMS` error details (error reporting stops before any payload-derived key).
- **Policy Retention Conflict Refusal:** If active Capability Authority policy requires retaining the value commitment of a marked payload (`call_audit`), the Runtime refuses the call with `LOGOS_ERR_NOT_AUTHORISED` **before** dispatch (`IFC-0581`).
- **Remote Prohibition (`runtime/remotemarked.nim`):** No remote transport profile (`logos.remote.tls-tcp`, `logos.remote.quic`, their Open Admission forms, or any other) guarantees erasure inside third-party TLS record buffers, so any remote route whose allowed scope covers a marked method is rejected with `LOGOS_ERR_INVALID_PARAMS`.

The diagram below shows the boundary role. For a direct provider that is the Runtime; for a hosted provider it is the provider's Module Host, which validates, runs and commits the call itself, while the Runtime receives only `io_dispatch` without params and answers with `admit_verdict`, which is where the retention refusal (`IFC-0581`) is decided. The host then reports only the requested commitments in `call_ended`.

```mermaid
sequenceDiagram
  autonumber
  participant Host as Embedding Host
  participant ST as SideTable & Loader
  participant C as Consumer (ORC build)
  participant RT as Boundary (Runtime for direct, provider's Module Host for hosted)
  participant P as Provider

  Note over Host,ST: Protected Realization Input Lifecycle (non-secret deployment config)
  Host->>ST: app-config.v1 protected_inputs (or replaceProtected while unloaded)
  ST->>ST: Write <state_dir>/.lcn-protected-input before _MODULE_init
  P->>P: Read once during _MODULE_init
  ST->>ST: Unlink .lcn-protected-input immediately when _MODULE_init returns

  Note over C,P: Marked _sensitive Payload Invocation Lifecycle
  C->>RT: establish_route(contract with _sensitive)
  alt Remote Transport
    RT-->>C: Refused (LOGOS_ERR_INVALID_PARAMS)
  else Local Route
    RT-->>C: Route Established
    C->>RT: call(marked_method, sensitive_params)
    RT->>RT: Check CA decision: retains marked value_root?
    alt Policy Requires Retention
      RT-->>C: LOGOS_ERR_NOT_AUTHORISED (refused before dispatch, IFC-0581)
    else No Retention of Marked Side
      RT->>RT: Validate + compute transient commitment (zero intermediates)
      RT->>P: Dispatch marked request (never logged or audited)
      P->>P: Handle request + wipe local temporary buffers
      P-->>RT: Response
      RT->>RT: Zero transport / codec / hasher buffers before free
      RT-->>C: Response (caller wipes owned copies on cleanup)
    end
  end
```

### Durability, Crash Containment & Build-Time Quality Gates

- **Crash-Safe Persistence (`src/logos_core/durable.nim`):** Every durable file (Runtime store, Capability Authority metadata & grants, remote exposure & trust marks, orchestrator retry accounting, Package Manager kept catalog & installed index) is written to `<name>.tmp`, flushed to storage (`fsync` on Linux, `fcntl(F_FULLFSYNC)` on macOS, `FlushFileBuffers` + `MOVEFILE_WRITE_THROUGH` on Windows), atomically renamed, and parent-directory synced. Directories enforce exclusive `flock`/`LockFileEx` locks and strict owner-only permissions (`0700` dirs, `0600` files, or self-only Windows DACLs). The Runtime store is written on the Runtime thread, once for all the changes that thread makes while it works through the messages that wait; nothing that such a change permits begins before that write (G1397, G1431). The instances that a start of the Runtime makes share one group: their records are flushed together, then one state write names them all (G1435).
- **Automated Architectural & Conformance Gates (`nix flake check`):**
  - `spec-ledger` (runs `spectrace check`), `spec-gate`, `spec-mirrors`, `spec-pins`, `spec-owners`, `spec-pending`: verify that every pinned unit in core's nine ledgers (TRN, IFC, RUN, CFG, LDR, PKG, CAP, SEC, BCP) has live test or inspection coverage (0 deferred units across Tiers 1–5), and that pins and mirrors match the spec text. The cdCDDLe, COMMITMENT and HASH ledgers are gated in `logos-sdk-common`.
  - `no-test-hooks`: Guarantees test-only hooks (`-d:lcnTestHooks`, `-d:logosTestSigning`, `testsigner.nim`) never appear in release binaries.
  - `lint-nostorage`: Enforces that `pm/` and `package/` never link a storage implementation library (it also checks every dependency list).
  - `mobile-audit` (`logos-sdk-common`'s `tools/libaudit.py`): run while installing the Android runtime libraries (`logos-runtime-android-{x86_64,arm64}`, which are checks where Android outputs exist) and by the `build-ios-runtime` app, which is not a check. It enforces exact symbol export lists, dynamic links to platform libraries only (Android: libc, libm, libdl, liblog; iOS: libSystem, libc++), 16 KiB Android page alignment, and zero `dlopen`/`dlsym`/`fork`/`exec*` references.
  - Per-suite flake checks `<suite>-{orc,orc-release}`, plus `-asan`, `-tsan` and `-msan` on Linux, and `<suite>-kit-refc` for the suites that load modules: an ORC host with its modules built with `refc`. The first ones exist as nimble tasks too: `test`, `test_release` (orc with `-d:release`), `test_asan`, `test_tsan`, `test_msan`.
  - No check has a time limit of its own: a suite that hangs runs until its CI job's limit (`.github/ci-matrix.json`), and in a build by hand until somebody ends it.

### Deep-Dive Documentation Index

| Document | Topic |
|---|---|
| [HOST-CONFIG.md](HOST-CONFIG.md) | Complete schema and field reference for `logos-core-nim.app-config.v1`, deadlines, state transfers, protected inputs, and `lcn_orchestrator` duties. |
| [AUTHORITY-POLICY.md](AUTHORITY-POLICY.md) | Complete specification of `logos-core-nim.authority-policy.v1`, G47 facts, rule/scope semantics, limits, audit retention, and `watch_changes`. |
| [PERMISSIONS.md](PERMISSIONS.md) | `permission-profile.v1` and `permission-profile.v2`, the 7 permission definitions, the Linux and macOS sandbox enforcement matrices, and fail-closed boundaries; *(local)* Windows not advertised, what each backend leaves open, and the view-host section. |
| [REMOTE.md](REMOTE.md) | `logos.remote.tls-tcp` operator guide: UUIDv4 identities, direct-anchor enrollment, key cutover rotation, signing seam (`logos_keyholder`), listeners, exports, and remote Runtime Control. |
| [PACKAGE-MANAGER.md](PACKAGE-MANAGER.md) | `logos_package_manager` internals: protected input, pinned catalog, `lcn.storage_fetch` retrieval, verification cache, resumable resolution, spooling, and installed state. |
| [MOBILE.md](MOBILE.md) | Direct-static embedding guide for Android (API 33+) and iOS (15.0+), mandatory host rules, in-process remote transport, backup exclusions, and module matrix. |
| [STANDALONE-APP.md](STANDALONE-APP.md) | Step-by-step tutorial on hosting `liblogos_runtime` inside a standalone C++20 application with Rust and C++20 modules and hybrid remote facades. |
| [STANDALONE-APP-PUBLIC.md](STANDALONE-APP-PUBLIC.md) | Such an application for a provider that is offered to everyone (Open Admission), without a key. Linux and macOS. |
| [CONFORMANCE.md](CONFORMANCE.md) | `spectrace` requirement ledgers, multi-package claim ownership, and Tier 1–5 conformance verification records. |
| [SPEC-STATUS.md](SPEC-STATUS.md) | Detailed status ledger across Tiers 1–5, spec re-pins, and resolved/open interims. |
| [DECISIONS.md](DECISIONS.md) | Numbered architectural and implementation decisions (`D*`, `G*`, `I*`) referenced throughout source code and docs. |
