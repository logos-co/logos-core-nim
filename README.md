# logos-core-nim

The Logos Core Runtime engine, Module Loader, Capability Authority, reference orchestrator, Module Host (`logos-module-host`), remote transport (`logos_remote`), Package Manager (`lcn-pkg`, `liblogos_package_manager`), and Host Embedding API (`liblogos_runtime`) in Nim.

Companion repositories:
- `logos-sdk-nim`: layer-1 primitives, `lcn-gen`, module kit, `spectrace`, and shared Nix/lint tooling.
- `logosd-nim`: the `logosd` daemon, `logosctl` CLI, `lcn_call`, and `logos_keyholder`.

## Building and testing

### With Nix

```bash
nix flake check
nix build .#logos-module-host .#logos-remote .#lcn-pkg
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
nimble --useSystemNim test_refc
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
- [docs/SPEC-STATUS.md](docs/SPEC-STATUS.md) — spec status and roadmap.
- [docs/CONFORMANCE.md](docs/CONFORMANCE.md) — conformance claims and verification.
- [docs/HOST-CONFIG.md](docs/HOST-CONFIG.md) — host configuration and orchestrator.
- [docs/AUTHORITY-POLICY.md](docs/AUTHORITY-POLICY.md) — Capability Authority policy format.
- [docs/PERMISSIONS.md](docs/PERMISSIONS.md) — permission profile.
- [docs/REMOTE.md](docs/REMOTE.md) — remote Runtime transport (`tls-tcp`).
- [docs/MOBILE.md](docs/MOBILE.md) — mobile embedding guide (Android and iOS), host rules, floors, limits, and module matrix.
- [docs/DECISIONS.md](docs/DECISIONS.md) — architectural and design decisions.
