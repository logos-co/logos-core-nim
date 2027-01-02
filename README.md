# logos-core-nim

> [!WARNING]
> **Spec Revision `91b1e4cd` + Provisional Spec Overlay (`D32` — `shared-module-host`, `D33`):** `master` builds on `logos-lips` `draft/logos-core-module-specs` at `91b1e4cd` plus `logos-sdk-common`'s rebased `spec/overlay/shared-module-host.patch` (proposed amendment `logos-lips` `98328ef0`, awaiting spec-owner acceptance). Because the overlay extends the Module Loader, Capability Authority, and Runtime Control schemas, builds from `master` (`v0.7.0`) do **not** conform to the published `91b1e4cd` contracts until the amendment is accepted. Conformant `6cac8335` releases live on `release/v0.6.x`.
>
> **Clean start across the `513c8faa` / overlay contract-root changes (`Q-E` Option 1, `D33`):** Pre-upgrade Capability Authority state stores and legacy `logos.runtime_enrollment` trust files fail closed cleanly when opened against the `513c8faa` + overlay contract roots; there is no automatic store migration. Start with fresh state directories when upgrading from `release/v0.6.x`. From `513c8faa` to `91b1e4cd` the state is kept, but the contract root of Runtime Control changed: a Runtime of one revision cannot open Runtime Control to a Runtime of the other, and modules have to be built again (`DECISIONS` `G1492`).

The Logos Core Runtime engine, Module Loader, Capability Authority, reference orchestrator, Module Host (`logos-module-host`), remote transport (`logos_remote`), Package Manager (`lcn-pkg`, `liblogos_package_manager`), and Host Embedding API (`liblogos_runtime`, with `lcn-app-config` for the configuration of an app that embeds it) in Nim.

Companion repositories:
- `logos-sdk-nim`: layer-1 primitives, `lcn-gen`, module kit, `spectrace`, and shared Nix/lint tooling.
- `logosd-nim`: the `logosd` daemon, `logosctl` CLI, `lcn_call`, and `logos_keyholder`.

## Building and testing

### With Nix

```bash
nix flake check
nix build .#logos-module-host .#logos-remote .#lcn-pkg .#lcn-app-config
nix run .#lcn-gen -- --help
```

The Host Embedding C library for phones ([docs/HOST-CONFIG.md](docs/HOST-CONFIG.md), "Direct-static builds"):

```bash
nix build .#logos-runtime-android-arm64 .#logos-runtime-android-x86_64 # on x86_64 Linux
nix run .#build-ios-runtime -- build/ios                               # on Apple silicon with Xcode
```

Each passes the audit of a library for a phone, logos-sdk-common's `mobile-audit`.

### With Nimble

Every Nimble command passes `--useSystemNim` so Nimble uses the pinned Nim 2.2.14 compiler on `PATH` and never writes a `nim` entry into `nimble.lock`:

```bash
nimble --useSystemNim setup -l
nimble --useSystemNim test
nimble --useSystemNim test_release
nimble --useSystemNim build_runtime_lib
```

On macOS, sanitizers run through the Xcode toolchain:

```bash
nimble --useSystemNim test_asan
nimble --useSystemNim test_tsan
```

To regenerate committed `lcn-gen` outputs:

```bash
nimble --useSystemNim regen
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — comprehensive architecture guide: mental model, subsystem deep dives, Mermaid diagrams, and exact specification traceability across all 12 Logos Core specs.
- [docs/STANDALONE-APP.md](docs/STANDALONE-APP.md) — step-by-step tutorial on hosting Logos Core inside a standalone C++20 application with Nix, Rust and C++20 modules, and remote Runtimes.
- [docs/STANDALONE-APP-PUBLIC.md](docs/STANDALONE-APP-PUBLIC.md) — such an application for a provider that is offered to everyone (Open Admission): no key, a module that holds the connection, and what a person sees while the provider is away. Linux and macOS.
- [docs/SPEC-STATUS.md](docs/SPEC-STATUS.md) — spec status and roadmap.
- [docs/CONFORMANCE.md](docs/CONFORMANCE.md) — conformance claims and verification.
- [docs/HOST-CONFIG.md](docs/HOST-CONFIG.md) — host configuration and orchestrator.
- [docs/AUTHORITY-POLICY.md](docs/AUTHORITY-POLICY.md) — Capability Authority policy format.
- [docs/APP-BRIDGE.md](docs/APP-BRIDGE.md) — the rules and entries for the module through which an app calls others, and for one that uses a provider for everyone (`lcn-app-config`).
- [docs/PERMISSIONS.md](docs/PERMISSIONS.md) — permission profile.
- [docs/REMOTE.md](docs/REMOTE.md) — remote Runtime transport (`tls-tcp`).
- [docs/MOBILE.md](docs/MOBILE.md) — mobile embedding guide (Android and iOS), host rules, floors, limits, and module matrix.
- [docs/DECISIONS.md](docs/DECISIONS.md) — architectural and design decisions.
