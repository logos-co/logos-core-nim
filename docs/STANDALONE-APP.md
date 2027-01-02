# Tutorial: Hosting Logos Core in a Standalone C++20 Application

This tutorial walks step-by-step through embedding **Logos Core (`liblogos_runtime`)** inside a standalone **C++20** application built reproducibly with **Nix**, running capability modules written in **Rust** (`logos-sdk-rust`) and **C++20** (`logos-sdk-cpp`), following the architecture outlined in [Host Logos Core in your application](https://docs.logos.co/build-an-app#host-logos-core-in-your-application).

> **For Linux and macOS.** The project's `flake.nix` names Linux (x86_64 and aarch64) and macOS on Apple silicon. **The example has not been built for Windows:** its programs and shell commands use POSIX signals, file modes and tools. `liblogos_runtime`, modules and the generated bridge can be built for Windows, but this tutorial does not show how.

You will build one standalone C++20 host application (`host_app`) and run it in two deployment topologies **without changing a single line of application or module source code**:

1. **Example 1 — Local Multi-Module Host App:** Your C++20 application embeds `liblogos_runtime`, runs two cooperating capability modules locally (`counter_module` in **Rust** isolated inside a `logos-module-host` child process, and `tally_module` in **C++20** loaded in-process as a `direct_dynamic` shared library), receives live `counter.ticked_event` notifications via a C++ callback, and invokes typed methods that return results directly to the host application.
2. **Example 2 — Hybrid Local + Remote Runtime (Same Machine or Separate Machine):** Your C++20 application keeps the C++20 `tally_module` running locally while the Rust `counter_module` runs inside a **separate Logos Core Runtime** (on `127.0.0.1` or on another machine over mutual-TLS 1.3 `logos.remote.tls-tcp`). Using a **remote-module facade (`remote.facades`)** in `app-config.cbor`, both `tally_module` and `host_app` interact with the remote `counter_module` through the exact same typed contract calls and event subscriptions.

We conclude with a short recipe for pointing the same standalone C++20 host application at a **`logosd`** node managed with `logosctl`.

> For the full configuration reference, see [HOST-CONFIG.md](HOST-CONFIG.md), [AUTHORITY-POLICY.md](AUTHORITY-POLICY.md), [REMOTE.md](REMOTE.md), and [MOBILE.md](MOBILE.md). For authoring capability modules in Rust, C++20, or Nim, see the SDK guides: [logos-sdk-rust MODULE-KIT.md](https://github.com/logos-co/logos-sdk-rust/blob/master/docs/MODULE-KIT.md), [logos-sdk-cpp MODULE-KIT.md](https://github.com/logos-co/logos-sdk-cpp/blob/master/docs/MODULE-KIT.md), and [logos-sdk-nim MODULE-KIT.md](https://github.com/logos-co/logos-sdk-nim/blob/master/docs/MODULE-KIT.md).

---

## Architecture Overview

When you host Logos Core directly inside your own standalone application instead of running inside a host application or `logosd`:

1. **Bundle the runtime and modules with Nix:** A single `flake.nix` compiles `liblogos_runtime` (which exposes the 6-function C Host Embedding API in `logos_runtime.h`), builds and audits your Rust and C++20 module shared libraries (`mkLogosRustModule` and `mkLogosCppModule`), and compiles your C++20 `host_app` and `serve_app` alongside a C++20 configuration generator (`gen_config`) that emits deterministic-CBOR `logos-core-nim.app-config.v1` bundles using header-only `logos-sdk-cpp`.
2. **Start Logos Core at application startup:** Your C++20 host creates a Runtime handle (`logos_runtime_create`), registers static module symbol tables (`logos_runtime_register_binding`), and boots the Runtime (`logos_runtime_start`). Logos Core manages its own worker threads and leaves your application's main loop and signal handlers untouched.
3. **Delegate lifecycle, supervision, and authorization:** Setting `builtin_orchestrator: true` and `policy.kind: "capability-authority"` activates the built-in reference orchestrator (`lcn_orchestrator`) and Capability Authority (`logos_capability_authority`), which bring modules up in dependency order, enforce least-privilege contract grants, and shut everything down cleanly on `logos_runtime_request_shutdown`.
4. **Bridge module calls and events into C++20:** `logos_runtime.h`'s 6 C functions govern Runtime lifecycle alone (`RUNTIME §13`): a call, a subscription and a route belong to a module. So your executable contains a small `direct_static` module of its own, its **bridge**. You do not write it. You name the contracts, methods and events your application uses, and two things are generated from that one list: the C++20 class your code holds (`logos::host::AppBridge`, by `logos-sdk-cpp`), and the authority rules that permit exactly those (`lcn-app-config bridge`, [APP-BRIDGE.md](APP-BRIDGE.md)). They cannot differ, and a difference would be hard to find: a route that is refused, or an event that never arrives, with no error anywhere.

```text
Example 1: All-Local Standalone C++20 App
┌────────────────────────────────────────────────────────────────────────────┐
│ host_app (C++20 + header-only logos-sdk-cpp)                               │
│   ├── logos_runtime.h ──► liblogos_runtime (ca + lcn_orchestrator)         │
│   ├── app_bridge (direct_static, generated) ──► C++ results & callbacks    │
│   │      ├── typed call ──► tally_module (direct_dynamic, C++20)           │
│   │      │                     └── typed call ──┐                          │
│   │      └── event sub & call ──────────────────▼                          │
│   └── logos-module-host (child process) ──► counter_module (Rust)          │
└────────────────────────────────────────────────────────────────────────────┘

Example 2: Hybrid Local + Remote Runtime (Zero Code Changes)
┌───────────────────────────────────────────┐       logos.remote.tls-tcp       ┌──────────────────────────────────────┐
│ host_app (Machine A / Terminal 2, C++20)  │    (Mutual TLS 1.3, ML-DSA-65)   │ Remote Runtime (Machine B / Term 1)  │
│   ├── app_bridge (direct_static)          │                                  │   (serve_app or logosd)              │
│   ├── tally_module (direct_dynamic, C++)  │                                  │   └── counter_module (Rust, exported)│
│   └── remote.facades: "remote-counter" ───┼──────────────────────────────────┼──────► counter.increment / get       │
│          (transparent contract route)     │◄─────────────────────────────────┼─────── counter.ticked_event          │
└───────────────────────────────────────────┘                                  └──────────────────────────────────────┘
```

---

## Step 1: Project Layout & Module Contracts (CDDL)

Create a new project directory with the following structure:

```sh
mkdir -p logos-host-tutorial/{contracts,rust-counter/src,cpp-tally/src,host-app/src}
cd logos-host-tutorial
```

```text
logos-host-tutorial/
├── flake.nix
├── contracts/
│   ├── counter_module.cddl
│   └── tally_module.cddl
├── rust-counter/
│   ├── Cargo.toml
│   ├── Cargo.lock
│   └── src/
│       └── lib.rs
├── cpp-tally/
│   ├── CMakeLists.txt
│   └── src/
│       └── tally_impl.cpp
└── host-app/
    └── src/
        ├── gen_config.cpp
        ├── host_app.cpp
        ├── runtime_host.hpp
        └── serve_app.cpp
```

Every Logos capability module defines its public interface as a CDDL contract. Modules interact strictly through contract routes rather than linking against each other's symbols, which allows Rust, C++20, and Nim modules to interoperate seamlessly across process and network boundaries.

Create **`contracts/counter_module.cddl`**, which maintains named counters and publishes `counter.ticked_event` on every increment:

```cddl contracts/counter_module.cddl
; -- metadata --
_module = "counter_module"

counter.increment_request = {
  key: tstr .size (1..64),
  step: uint64,
}

counter.increment_response = {
  key: tstr .size (1..64),
  total: uint64,
}

counter.get_request = {
  key: tstr .size (1..64),
}

counter.get_response = {
  key: tstr .size (1..64),
  total: uint64,
}

counter.ticked_event = {
  key: tstr .size (1..64),
  total: uint64,
}
```

Create **`contracts/tally_module.cddl`**, which accepts a batch of increments for a key, forwards each step to `counter_module` over a Runtime route, and returns the batch count and latest total:

```cddl contracts/tally_module.cddl
; -- metadata --
_module = "tally_module"

tally.record_batch_request = {
  key: tstr .size (1..64),
  steps: [* uint64],
}

tally.record_batch_response = {
  key: tstr .size (1..64),
  count: uint64,
  latest_total: uint64,
}
```

---

## Step 2: Write the Rust Capability Provider (`counter_module`)

We implement `counter_module` in 100% safe Rust (`#![deny(unsafe_code)]`) using **`logos-sdk-rust`**. At Nix build time, `logos-sdk-gen render` generates `counter_module_types.rs`, `counter_module_provider.rs`, and `counter_module_module.rs` under `src/generated/`, and `mkLogosRustModule` verifies both the compiled library's ABI export surface (`logos-module-check`) and that author code contains zero `unsafe`, `extern "C"`, or `#[no_mangle]` items (`logos-rust-lint`).

Create **`rust-counter/Cargo.toml`**:

```toml rust-counter/Cargo.toml
[package]
name = "counter-module"
version = "0.1.0"
edition = "2024"
rust-version = "1.85"
publish = false

[lib]
name = "counter_module"
crate-type = ["cdylib"]

[dependencies]
logos-sdk = { path = "./logos-sdk-rust/crates/logos-sdk" }

[profile.release]
panic = "unwind"
```

> **Why `panic = "unwind"`?** The Logos Rust SDK catches panics at the C ABI boundary (`std::panic::catch_unwind`), transitions the module instance into a poisoned state, and reports a structured failure to Logos Core rather than aborting the host application process.

Because `logos-sdk` has zero dependencies beyond Rust's `std`, **`rust-counter/Cargo.lock`** is minimal and enables 100% offline Nix builds (`cargo build --release --offline --locked`):

```toml rust-counter/Cargo.lock
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "counter-module"
version = "0.1.0"
dependencies = [
 "logos-sdk",
]

[[package]]
name = "logos-sdk"
version = "0.2.0"
```

Create **`rust-counter/src/lib.rs`**:

```rust rust-counter/src/lib.rs
#![deny(unsafe_code)]

#[allow(unsafe_code)]
#[rustfmt::skip]
mod generated {
    pub mod counter_module_types;
    pub mod counter_module_provider;
    pub mod counter_module_module;

    pub type Hooks = logos_sdk::provider::SharedHooks<
        counter_module_provider::Runtime<crate::imp::Counter>,
    >;
}

pub use generated::counter_module_module::*;

#[forbid(unsafe_code)]
mod imp {
    use super::generated::counter_module_provider::Provider;
    use super::generated::counter_module_types::counter::{
        GetRequest, GetResponse, IncrementRequest, IncrementResponse, TickedEvent,
    };
    use logos_sdk::failure::{ErrorCode, Failure};
    use logos_sdk::provider::{ModuleInit, Services};
    use logos_sdk::typed::BoundedText;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Debug)]
    pub struct Counter {
        services: Services,
        totals: Mutex<BTreeMap<BoundedText<1, 64>, u64>>,
    }

    impl Provider for Counter {
        fn init(init: ModuleInit) -> Result<Self, Failure> {
            Ok(Self {
                services: init.services,
                totals: Mutex::new(BTreeMap::new()),
            })
        }

        fn increment(&self, req: IncrementRequest) -> Result<IncrementResponse, Failure> {
            if req.step == 0 {
                return Err(Failure::new(ErrorCode::InvalidParams, "step must be positive"));
            }
            // Drop the lock before publishing so direct subscribers may safely re-enter.
            let next = {
                let mut totals = self
                    .totals
                    .lock()
                    .map_err(|_| Failure::module("counter mutex poisoned"))?;
                let entry = totals.entry(req.key.clone()).or_insert(0);
                *entry = entry.saturating_add(req.step);
                *entry
            };
            let _ = self.services.publish(&TickedEvent {
                key: req.key.clone(),
                total: next,
            });
            Ok(IncrementResponse {
                key: req.key,
                total: next,
            })
        }

        fn get(&self, req: GetRequest) -> Result<GetResponse, Failure> {
            let total = {
                let totals = self
                    .totals
                    .lock()
                    .map_err(|_| Failure::module("counter mutex poisoned"))?;
                totals.get(&req.key).copied().unwrap_or(0)
            };
            Ok(GetResponse {
                key: req.key,
                total,
            })
        }
    }
}
```

---

## Step 3: Write the C++20 Capability Consumer & Provider (`tally_module`)

Next, we implement `tally_module` in **C++20** using **`logos-sdk-cpp`**. `tally_module` is both a capability **provider** (implementing `TallyModuleBase::record_batch`) and a capability **consumer** (opening a contract route to `counter_module` via `logos::sdk::RouteSet` and calling `CounterModuleClient::increment`).

Notice that `tally_impl.cpp` opens its route by `counter_module`'s **contract root** (`::logos::sdk::gen::doc_counter::document.root`) rather than by an instance name or network address. Whether `counter_module` runs in a local `logos-module-host` process (Example 1) or on another machine behind `remote.facades` (Example 2), `tally_impl.cpp` executes the exact same code.

Create **`cpp-tally/CMakeLists.txt`**:

```cmake cpp-tally/CMakeLists.txt
cmake_minimum_required(VERSION 3.24)
project(tally_module LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(LogosSdk REQUIRED)

add_library(tally_module SHARED
  "${LOGOS_GENERATED_DIR}/tally_module_module.cpp"
  src/tally_impl.cpp)
target_include_directories(tally_module PRIVATE "${LOGOS_GENERATED_DIR}")
target_compile_options(tally_module PRIVATE -Wall -Wextra -Wpedantic -Werror)

logos_configure_module_target(
  TARGET tally_module
  EXPORTS_MAP "${LOGOS_GENERATED_DIR}/tally_module.map"
  EXPORTS_EXP "${LOGOS_GENERATED_DIR}/tally_module.exp"
  PLACEMENT "${LOGOS_PLACEMENT}"
)
```

Create **`cpp-tally/src/tally_impl.cpp`**:

```cpp cpp-tally/src/tally_impl.cpp
#include "tally_module.hpp"
#include "counter_module_client.hpp"
#include "contract_schemas.hpp"

#include <logos/sdk/consumer.hpp>

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>

namespace {

using namespace logos::sdk;
using logos::client::CounterModuleClient;
using logos::module::TallyModuleBase;

class TallyModule final : public TallyModuleBase {
public:
    explicit TallyModule(RouteSet set) : set_(std::move(set)) {}

    void destroy() noexcept override {
        {
            std::lock_guard<std::mutex> lock(mu_);
            counter_route_.reset();
        }
        set_.close();
    }

    Result<::tally::Record_batch_response> record_batch(
        Invocation&, const ::tally::Record_batch_request& req) override {
        if (req.steps.empty()) {
            return unexpected(Failure(ErrorCode::InvalidParams, "steps must not be empty"));
        }

        std::lock_guard<std::mutex> lock(mu_);
        if (!counter_route_.has_value()) {
            RouteRequest rr;
            rr.cardinality = RouteCardinality::Single;
            rr.contract_root = ::logos::sdk::gen::doc_counter::document.root;
            rr.schema_cbor.assign(tutorial_schemas::kCounterSchemaCbor.begin(),
                                  tutorial_schemas::kCounterSchemaCbor.end());
            // Only what this module calls. A list left out would ask for everything, and the authority allows a
            // request as a whole or not at all, so its rule would have to allow everything too.
            rr.access.methods = CounterModuleClient::access({CounterModuleClient::method_root_increment});
            rr.access.publish_events.emplace();
            rr.access.subscribe_events.emplace();
            auto opened = set_.open_route(rr);
            if (!opened) return unexpected(std::move(opened).error());
            if (opened->routes.size() != 1 || !opened->routes[0].route) {
                return unexpected(Failure(ErrorCode::NotReady, "expected 1 counter_module provider"));
            }
            counter_route_.emplace(std::move(*opened->routes[0].route));
        }

        CounterModuleClient counter(*counter_route_);
        std::uint64_t latest = 0;
        for (std::uint64_t step : req.steps) {
            ::counter::Increment_request inc;
            inc.key = req.key;
            inc.step = step;
            auto resp = counter.increment(inc);
            if (!resp) return unexpected(std::move(resp).error());
            latest = resp->total;
        }

        ::tally::Record_batch_response out;
        out.key = req.key;
        out.count = static_cast<std::uint64_t>(req.steps.size());
        out.latest_total = latest;
        return out;
    }

private:
    std::mutex mu_;
    RouteSet set_;
    std::optional<Route> counter_route_;
};

}  // namespace

namespace logos {
namespace module LOGOS_SDK_HIDDEN {

::logos::sdk::Result<std::unique_ptr<TallyModuleBase>> create_tally_module(
    const ::logos::sdk::ModuleInit& init) {
    return std::unique_ptr<TallyModuleBase>(
        std::make_unique<TallyModule>(RouteSet::create(init.services)));
}

}  // namespace module
}  // namespace logos
```

---

## Step 4: Write the Standalone C++20 Host Application (`host_app.cpp`)

The application holds one object of the generated class `logos::host::AppBridge`. Step 6 generates it from this list:

| Binding | Contract | Methods | Events |
|---|---|---|---|
| `counter` | `counter_module` | `get` | all: `counter.ticked_event` |
| `tally` | `tally_module` | all: `record_batch` | all: there are none |

The bridge opens a route for each binding, keeps it renewed, and opens a new one when a provider comes back. Your code asks it for the typed client at each use, `app.tally()` or `app.counter()`, and keeps none. The route asks for no more than the list, and the rules allow no more. So the Runtime refuses what the list leaves out, here `increment`, although the typed client has a function for every method of the contract: `host_app` can count only through `tally_module`.

> **An application with a window** uses the same class differently. These calls make their thread wait, which the window's thread never may. Mark that thread with `logos::host::WindowThread`, use `calls()` and `events()`, which return at once, and put the rest into `on_worker`. The end below may wait too, for the shutdown and for the bridge's destructor, so it belongs on another thread than the window's. See "A host app's bridge" in [logos-sdk-cpp MODULE-KIT.md](https://github.com/logos-co/logos-sdk-cpp/blob/master/docs/MODULE-KIT.md).

### What Both Programs Share

Example 2 needs a second program, which exports `counter_module` from a Runtime of its own. Both start the Runtime and end it in the same way, so that part is a header of its own. **The order at the end matters:**

1. `logos_runtime_request_shutdown`, then `logos_runtime_wait_for_shutdown`.
2. Only when the wait has answered `LOGOS_OK`: let go of everything that came from the bridge's clients, destroy the Runtime, and destroy the bridge last. Not earlier: the end of a client's subscription waits for a call that another thread has under way on the same route, and only the shutdown ends that call. `with_runtime` below takes a function for this step. `host_app` ends its subscription there, and `main` holds the bridge itself.
3. After any other answer of the wait, code may still run that nobody can end. Let go of nothing, and end the process with `std::_Exit`.

The host also ignores `SIGPIPE` before it creates the Runtime, a rule for every host with socket transports ([MOBILE.md](MOBILE.md)).

Create **`host-app/src/runtime_host.hpp`**:

```cpp host-app/src/runtime_host.hpp
// What both programs share: they start the Runtime with their one bridge, and end it in the order that a bridge needs.
#pragma once

#include <logos/sdk/failure.hpp>

#include <logos_runtime.h>

#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace tutorial {

// One whole line to stdout. Events arrive on other threads than main()'s, and the `<<` pieces of two lines would
// interleave.
template <typename... Parts>
void say(const Parts&... parts) {
    static std::mutex mu;
    const std::lock_guard<std::mutex> lock(mu);
    (std::cout << ... << parts) << std::endl;
}

inline std::string describe_failure(const ::logos::sdk::Failure& f) {
    std::string s = "code=" + std::to_string(static_cast<int>(f.code));
    if (f.message.has_value() && !f.message->empty()) s += ": " + *f.message;
    return s;
}

inline bool check_logos(const char* step, logos_result_t r) {
    if (r.code == LOGOS_OK) return true;
    std::cerr << step << " failed (code=" << static_cast<int>(r.code)
              << "): " << (r.message != nullptr ? r.message : "") << "\n";
    return false;
}

inline std::optional<std::vector<std::uint8_t>> read_file_bytes(const char* path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return std::nullopt;
    const auto sz = in.tellg();
    if (sz <= 0) return std::nullopt;
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(sz));
    in.seekg(0);
    if (!in.read(reinterpret_cast<char*>(buf.data()), sz)) return std::nullopt;
    return buf;
}

// Runs `body` while the Runtime runs, and gives its result. `let_go` ends what the program still holds from the
// bridge's clients. It runs once a shutdown has ended their calls, also the one after a start that failed. It does not
// run if the shutdown failed, or if no Runtime was created. When this returns with the Runtime gone, the caller
// destroys the bridge last.
inline int with_runtime(const char* config_path, const logos_runtime_native_binding_t& bridge,
                        const std::function<int()>& body, const std::function<void()>& let_go = [] {}) {
    // Host rule: ignore SIGPIPE before creating the Runtime.
    struct sigaction ignore{};
    ignore.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &ignore, nullptr);

    const auto cfg_bytes = read_file_bytes(config_path);
    if (!cfg_bytes.has_value()) {
        std::cerr << "cannot read " << config_path << "\n";
        return 1;
    }
    logos_runtime_config_t config{
        .abi_version = LOGOS_RUNTIME_HOST_ABI_VERSION,
        .struct_size = sizeof(config),
        .configuration_format = LCN_RUNTIME_CONFIG_FORMAT_APP_V1,
        .configuration = cfg_bytes->data(),
        .configuration_len = cfg_bytes->size(),
    };
    logos_runtime_t* runtime = nullptr;
    if (!check_logos("logos_runtime_create", logos_runtime_create(&config, &runtime))) return 1;

    int exit_code = 1;
    if (check_logos("logos_runtime_register_binding", logos_runtime_register_binding(runtime, &bridge)) &&
        check_logos("logos_runtime_start", logos_runtime_start(runtime))) {
        exit_code = body();
    }

    // From here on the order matters.
    const bool asked = check_logos("logos_runtime_request_shutdown", logos_runtime_request_shutdown(runtime));
    if (!check_logos("logos_runtime_wait_for_shutdown", logos_runtime_wait_for_shutdown(runtime))) {
        // Something in this process may still run that nobody can end, and the bridge's destructor would wait for it
        // for ever. So let go of nothing: no return, and no std::exit either.
        std::cout.flush();
        std::_Exit(1);
    }
    let_go();
    const bool gone = check_logos("logos_runtime_destroy", logos_runtime_destroy(runtime));
    return asked && gone ? exit_code : 1;
}

}  // namespace tutorial
```

### The Application

`host_app` waits until both bindings have a route, subscribes to `counter.ticked_event`, calls `tally.record_batch("orders", {10, 25, 5})` and `counter.get("orders")`, prints the events and the answers, and shuts the Runtime down.

Create **`host-app/src/host_app.cpp`**:

```cpp host-app/src/host_app.cpp
#include "app_bridge_host.hpp"  // generated: logos::host::AppBridge
#include "runtime_host.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string_view>
#include <thread>
#include <utility>

namespace {

using logos::host::AppBridge;
using tutorial::describe_failure;
using tutorial::say;

// The events of counter_module, and the subscription that brings them. Its handler runs on another thread, and its end
// waits for the handler. So what the handler uses is declared before it.
struct Ticks {
    std::atomic<std::uint64_t> events{0};
    std::atomic<std::uint64_t> last_total{0};
    std::optional<logos::sdk::Subscription> subscription;
};

int use_the_modules(AppBridge& app, Ticks& ticks) {
    // Until the bridge runs and both modules have a route. The failure names the one that has none.
    if (auto ready = app.wait_ready(std::chrono::seconds(15)); !ready) {
        std::cerr << "host_app: wait_ready failed: " << describe_failure(ready.error()) << "\n";
        return 1;
    }

    auto sub = app.counter().subscribe_ticked_event([&ticks](const counter::Ticked_event& ev) {
        ticks.last_total = ev.total;
        say("[host event #", ++ticks.events, "] counter.ticked_event: key=", ev.key, " total=", ev.total);
    });
    if (!sub) {
        std::cerr << "host_app: subscribe failed: " << describe_failure(sub.error()) << "\n";
        return 1;
    }
    ticks.subscription = std::move(*sub);

    // Take the client from the bridge at each use, and keep none.
    tally::Record_batch_request batch;
    batch.key = "orders";
    batch.steps = {10, 25, 5};
    auto recorded = app.tally().record_batch(batch);
    if (!recorded) {
        std::cerr << "host_app: record_batch failed: " << describe_failure(recorded.error()) << "\n";
        return 1;
    }
    say("[host result] tally.record_batch: key=", recorded->key, " count=", recorded->count,
        " latest_total=", recorded->latest_total);

    counter::Get_request get;
    get.key = "orders";
    auto current = app.counter().get(get);
    if (!current) {
        std::cerr << "host_app: get failed: " << describe_failure(current.error()) << "\n";
        return 1;
    }
    say("[host result] counter.get: key=orders total=", current->total);

    for (int i = 0; i < 40 && ticks.events < 3; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    say("[host summary] events_received=", ticks.events, " last_event_total=", ticks.last_total);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: " << argv[0] << " <app-config.cbor>\n";
        return 2;
    }

    logos::host::BridgeCallbacks callbacks;
    // On a thread of the bridge's. An app with a window notes the state here and shows it on the window's thread.
    callbacks.on_state = [](std::string_view module, const logos::host::BindingState& s) {
        if (s.state == logos::host::State::Failing && s.failure.has_value()) {
            say("[bridge] ", module, " fails: ", describe_failure(*s.failure));
        }
    };
    auto bridge = AppBridge::create(std::move(callbacks));
    if (!bridge) {
        std::cerr << "host_app: " << describe_failure(bridge.error()) << "\n";
        return 1;
    }
    Ticks ticks;
    return tutorial::with_runtime(
        argv[1], (*bridge)->binding(), [&] { return use_the_modules(**bridge, ticks); },
        [&] { ticks.subscription.reset(); });
}
```

### The Program That Serves `counter_module`

`serve_app` exports `counter_module` on `<host>:<port>` until `SIGINT` or `SIGTERM`. It calls two methods of Runtime Control, `list_modules` and `set_provider_export`. The second one opens a module to other machines, which `host_app` has no reason to do. That is why it is a program of its own with a bridge of its own, `logos::host::ServeBridge`: with one bridge for both, `host_app` would have that permission too. It calls no method of `counter_module` itself. The bridge still has a binding for it, because a route there means that the module runs, and a binding names at least one method or event. Step 6 names `get`, which only reads.

Create **`host-app/src/serve_app.cpp`**:

```cpp host-app/src/serve_app.cpp
#include "runtime_host.hpp"
#include "serve_bridge_host.hpp"  // generated: logos::host::ServeBridge

#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>
#include <utility>

namespace {

namespace rc = logos::runtime_control;
using logos::host::ServeBridge;
using tutorial::describe_failure;
using tutorial::say;

volatile std::sig_atomic_t g_stop = 0;

void on_stop_signal(int) { g_stop = 1; }

int serve(ServeBridge& app, const std::string& host, std::uint16_t port) {
    // The bridge has a route to counter_module, so the module runs.
    if (auto ready = app.wait_ready(std::chrono::seconds(15)); !ready) {
        std::cerr << "serve_app: wait_ready failed: " << describe_failure(ready.error()) << "\n";
        return 1;
    }

    // A provider's id exists only once its Runtime runs, so the export is made here and not in the configuration.
    auto modules = app.runtime_control().list_modules({});
    if (!modules) {
        std::cerr << "serve_app: list_modules failed: " << describe_failure(modules.error()) << "\n";
        return 1;
    }
    for (const auto& m : modules->modules) {
        if (m.module != "counter_module" || !m.provider.has_value()) continue;

        logos::runtime::Tls_tcp_runtime_address address;
        address.host = host;
        address.port = port;
        address.profile = "logos.remote.tls-tcp";

        rc::Set_provider_export_request request;
        request.export_.enabled = true;
        request.export_.listener.arm = std::move(address);
        request.export_.provider.provider = m.provider->provider;
        if (auto done = app.runtime_control().set_provider_export(request); !done) {
            std::cerr << "serve_app: set_provider_export failed: " << describe_failure(done.error()) << "\n";
            return 1;
        }
        say("SERVER_READY ", host, ":", port, " provider=", m.provider->provider);
        while (g_stop == 0) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        return 0;
    }
    std::cerr << "serve_app: no provider of counter_module\n";
    return 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 4) {
        std::cerr << "Usage: " << argv[0] << " <host> <port> <app-config.cbor>\n";
        return 2;
    }
    const std::string host = argv[1];
    const auto port = static_cast<std::uint16_t>(std::strtoul(argv[2], nullptr, 10));

    struct sigaction stop{};
    stop.sa_handler = on_stop_signal;
    sigaction(SIGINT, &stop, nullptr);
    sigaction(SIGTERM, &stop, nullptr);

    auto bridge = ServeBridge::create();
    if (!bridge) {
        std::cerr << "serve_app: " << describe_failure(bridge.error()) << "\n";
        return 1;
    }
    return tutorial::with_runtime(argv[3], (*bridge)->binding(), [&] { return serve(**bridge, host, port); });
}
```

---

## Step 5: C++20 Deployment Configuration Generator (`host-app/src/gen_config.cpp`)

`logos_runtime_create` takes a deterministic-CBOR **`logos-core-nim.app-config.v1`** bundle ([HOST-CONFIG.md](HOST-CONFIG.md)) containing:

- **Runtime paths & `logos-module-host`:** `work_dir`, `state_root`, `store_dir`, and (when isolating `hosted_dynamic` modules in child processes) `module_host`. Because Logos Core rejects symbolic links for `module_host` and module artifacts, `gen_config` canonicalizes paths via `std::filesystem::canonical` (`realpath`).
- **Module inventory, compiled-in contract roots & BLAKE3 digests:** Every dynamic library's exact 32-byte BLAKE3 digest and contract commitment root (`::logos::sdk::gen::doc_counter::document.root` and `::logos::sdk::gen::doc_tally::document.root` from the generated C++20 headers), plus static binding names for `ca` and `orch` (configured via typed `lcn_orchestrator.hpp`).
- **Least-privilege Capability Authority policy ([AUTHORITY-POLICY.md](AUTHORITY-POLICY.md)):** Explicit `allow` grants for `orch`, `ca`, `counter`, and `tally` (with `decision_validity_ms` set so remote decisions carry a valid expiry).
- **The bridge's entries ([APP-BRIDGE.md](APP-BRIDGE.md)):** Step 6 runs `lcn-app-config bridge` once for each of the two bridges. `gen_config` reads its files (`--bridge-rules`) and puts each value where it belongs: the bridge's own rules and its entry in `modules`, the orchestrator's default and its scope to start the bridge, and `core_version`, so that a Runtime of another version refuses the configuration. The rules for `remote` mode are the exception. They name the two `runtime_instance_id`s, which `gen_config` makes in the same run, so it writes the rules for the client's bridge itself, on both sides. They are the ones that `lcn-app-config` would write, and as narrow: the methods and events of Step 4's table, and no Runtime Control event. An application that keeps its identity lets `lcn-app-config` write those too, with `reach = "facade"` on the binding in Step 6 and `--facade` for the program.
- **The rule of `tally`:** the same scopes, written by hand in both modes, for the one method that `tally_module` calls. Its route asks for that method alone (Step 3).
- **Remote use:** In `remote` mode the client's `bridge` and `tally` also need a `remote-use` scope: it names the one server Runtime they may use and its exact address, `logos.remote.tls-tcp` profile included.
- **Remote mutual-TLS 1.3 & `remote.facades` ([REMOTE.md](REMOTE.md)):** In `remote` mode, `gen_config` mints two ML-DSA-65 X.509 Runtime identities (`server` and `client`) with OpenSSL `libcrypto` (3.5 or newer), writes mutual trust snapshots (`trust.cbor`), configures a `logos.remote.tls-tcp` listener on `server/app-config.cbor`, and registers a **`remote.facades`** entry on `client/app-config.cbor` targeting `module: "counter_module"` on the server Runtime.

> **Tip — Assembling configuration in-memory at startup:** `gen_config.cpp` is written in C++20 using the exact same header-only `<logos/sdk/cbor.hpp>` deterministic-CBOR encoder and generated headers as `host_app.cpp`. In a desktop or mobile app where `work_dir`, `state_root`, or peer Runtime addresses are resolved at launch time, you can run the same `logos::sdk::cbor::encode(...)` builder directly inside `host_app` and pass the in-memory `std::vector<std::uint8_t>` buffer straight to `logos_runtime_create`.

Create **`host-app/src/gen_config.cpp`**:

```cpp host-app/src/gen_config.cpp
#include "counter_module.hpp"
#include "counter_module_client.hpp"
#include "tally_module.hpp"
#include "tally_module_client.hpp"
#include "lcn_orchestrator.hpp"
#include "contract_schemas.hpp"

#include <logos/sdk/cbor.hpp>

extern "C" {
#include <blake3.h>
}

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace fs = std::filesystem;
using ::logos::client::CounterModuleClient;
using ::logos::client::TallyModuleClient;
using ::logos::sdk::cbor::Entry;
using ::logos::sdk::cbor::Value;

// Declaration roots: the methods or the events of a contract, as a policy and a route request name them.
using Roots = std::vector<std::array<std::uint8_t, 32>>;

[[noreturn]] void die(std::string_view msg) {
    std::cerr << "gen_config: " << msg << "\n";
    std::exit(1);
}

Value cbor_map(std::initializer_list<std::pair<std::string_view, Value>> kvs) {
    std::vector<Entry> entries;
    entries.reserve(kvs.size());
    for (const auto& kv : kvs) {
        entries.push_back(Entry{Value::text(kv.first), kv.second});
    }
    return Value::map(std::move(entries));
}

Value cbor_map_vec(std::vector<std::pair<std::string_view, Value>> kvs) {
    std::vector<Entry> entries;
    entries.reserve(kvs.size());
    for (auto& kv : kvs) {
        entries.push_back(Entry{Value::text(kv.first), std::move(kv.second)});
    }
    return Value::map(std::move(entries));
}

Value cbor_set(std::vector<Value> items) {
    struct Encoded {
        std::vector<std::uint8_t> bytes;
        Value val;
    };
    std::vector<Encoded> pairs;
    pairs.reserve(items.size());
    for (auto& it : items) {
        auto b = ::logos::sdk::cbor::encode(it);
        pairs.push_back(Encoded{std::move(b), std::move(it)});
    }
    std::sort(pairs.begin(), pairs.end(), [](const Encoded& a, const Encoded& b) {
        return ::logos::sdk::cbor::Decoder::compare(a.bytes, b.bytes) < 0;
    });
    pairs.erase(
        std::unique(pairs.begin(), pairs.end(),
                    [](const Encoded& a, const Encoded& b) { return a.bytes == b.bytes; }),
        pairs.end());
    std::vector<Value> out;
    out.reserve(pairs.size());
    for (auto& p : pairs) out.push_back(std::move(p.val));
    return Value::array(std::move(out));
}

Value cbor_text_set(std::initializer_list<std::string_view> strs) {
    std::vector<Value> items;
    items.reserve(strs.size());
    for (std::string_view s : strs) items.push_back(Value::text(s));
    return cbor_set(std::move(items));
}

std::vector<std::uint8_t> read_file_bytes(const fs::path& p) {
    std::ifstream in(p, std::ios::binary | std::ios::ate);
    if (!in) die("cannot read " + p.string());
    const auto sz = in.tellg();
    if (sz < 0) die("cannot stat " + p.string());
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(sz));
    in.seekg(0);
    if (sz > 0 && !in.read(reinterpret_cast<char*>(buf.data()), sz)) {
        die("short read on " + p.string());
    }
    return buf;
}

std::array<std::uint8_t, 32> blake3_digest(std::span<const std::uint8_t> data) {
    blake3_hasher h;
    blake3_hasher_init(&h);
    if (!data.empty()) blake3_hasher_update(&h, data.data(), data.size());
    std::array<std::uint8_t, 32> out{};
    blake3_hasher_finalize(&h, out.data(), out.size());
    return out;
}

std::string to_hex(std::span<const std::uint8_t> bytes) {
    std::string out;
    out.reserve(bytes.size() * 2u);
    char buf[3];
    for (std::uint8_t b : bytes) {
        std::snprintf(buf, sizeof(buf), "%02x", static_cast<unsigned>(b));
        out += buf;
    }
    return out;
}

void write_file_mode(const fs::path& p, std::span<const std::uint8_t> data, mode_t mode) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    fs::remove(p, ec);
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    if (!out) die("cannot open " + p.string());
    if (!data.empty()) {
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
    out.close();
    if (!out) die("write failed on " + p.string());
    if (::chmod(p.c_str(), mode) != 0) die("chmod failed on " + p.string());
}

Value schema_commitment(std::span<const std::uint8_t> root) {
    return cbor_map({
        {"commitment_model", Value::text(LOGOS_SCHEMA_COMMITMENT_COMMITMENT_MODEL_LITERAL)},
        {"hash_profile", Value::text(LOGOS_SCHEMA_COMMITMENT_HASH_PROFILE_LITERAL)},
        {"hash_suite", Value::text(LOGOS_SCHEMA_COMMITMENT_HASH_SUITE_LITERAL)},
        {"schema_root", Value::bytes(root)},
    });
}

Value pa_scope(Value contract, std::initializer_list<std::string_view> actions,
               std::optional<Value> access = std::nullopt, std::optional<Value> providers = std::nullopt) {
    std::vector<std::pair<std::string_view, Value>> fields{
        {"kind", Value::text("provider-access")},
        {"contract", std::move(contract)},
        {"actions", cbor_text_set(actions)},
    };
    if (access.has_value()) fields.emplace_back("access", std::move(*access));
    if (providers.has_value()) fields.emplace_back("providers", std::move(*providers));
    return cbor_map_vec(std::move(fields));
}

Value roots_set(const Roots& roots) {
    std::vector<Value> items;
    items.reserve(roots.size());
    for (const auto& root : roots) items.push_back(Value::bytes(root));
    return cbor_set(std::move(items));
}

Value rc_methods_scope(std::initializer_list<std::string_view> methods) {
    return cbor_map({
        {"kind", Value::text("runtime-control")},
        {"methods", cbor_text_set(methods)},
    });
}

// Lets a local module use the Runtime `peer_runtime_id` at exactly this address.
// The address must equal the facade's target and the provider's listener, byte for byte.
Value remote_use_scope(std::string_view peer_runtime_id, Value address) {
    return cbor_map({
        {"kind", Value::text("remote-use")},
        {"binding", cbor_map({{"runtime_instance_id", Value::text(peer_runtime_id)},
                              {"address", std::move(address)}})},
    });
}

Value allow_rule(Value subject, std::vector<Value> scopes) {
    return cbor_map({
        {"kind", Value::text("allow")},
        {"subject", std::move(subject)},
        {"scopes", cbor_set(std::move(scopes))},
    });
}

// Adds what a module needs for its route to `contract` on `provider`, and no more: the scopes that
// `lcn-app-config bridge` writes for a binding (APP-BRIDGE.md). `methods` and `events` are the lists of its route
// request. Each action has a scope of its own, because a scope covers a request only if it has every list of it: a call
// names no event, and a subscription no method.
void add_route(std::vector<Value>& scopes, std::span<const std::uint8_t> contract, const Value& provider,
               const Roots& methods, const Roots& events) {
    const auto add = [&](std::initializer_list<std::string_view> actions, std::optional<Value> access,
                         std::optional<Value> providers) {
        scopes.push_back(
            pa_scope(schema_commitment(contract), actions, std::move(access), std::move(providers)));
    };
    // About no provider by name. Without it, one that is not there yet looks like one that is forbidden.
    add({"discover"}, std::nullopt, std::nullopt);
    add({"establish-route", "renew-route"},
        cbor_map({{"methods", roots_set(methods)},
                  {"publish_events", roots_set(events)},
                  {"subscribe_events", roots_set(events)}}),
        provider);
    if (!methods.empty()) add({"call"}, cbor_map({{"methods", roots_set(methods)}}), provider);
    if (!events.empty()) add({"subscribe-event"}, cbor_map({{"subscribe_events", roots_set(events)}}), provider);
}

// The two rules of a module that has routes. The first allows `scopes` and the calls that keep a route. An allow of
// Runtime Control methods covers its events too, and those are about every module, so the second denies them all: a
// `methods` list that is empty covers no method, and an `events` list that is left out covers every event
// (AUTHORITY-POLICY.md).
void add_caller(std::vector<Value>& rules, const Value& caller, std::vector<Value> scopes) {
    scopes.push_back(rc_methods_scope({"close_route", "establish_route", "renew_route"}));
    rules.push_back(allow_rule(caller, std::move(scopes)));
    rules.push_back(cbor_map({
        {"kind", Value::text("deny")},
        {"subject", caller},
        {"scopes", Value::array({rc_methods_scope({})})},
    }));
}

std::vector<std::uint8_t> orchestrator_declaration_cbor() {
    const auto& roots = ::logos::sdk::gen::desc_lcn_orchestrator::configuration_roots;
    const std::string_view doc(
        reinterpret_cast<const char*>(tutorial_schemas::kOrchConfigCddl.data()),
        tutorial_schemas::kOrchConfigCddl.size());
    Value decl = cbor_map({
        {"schema",
         cbor_map({
             {"root", Value::text("lcn_orchestrator.config")},
             {"document", Value::text(doc)},
             {"schema_commitment",
              cbor_map({
                  {"commitment_model",
                   Value::text(LOGOS_SCHEMA_COMMITMENT_COMMITMENT_MODEL_LITERAL)},
                  {"hash_profile", Value::text(LOGOS_SCHEMA_COMMITMENT_HASH_PROFILE_LITERAL)},
                  {"hash_suite", Value::text(LOGOS_SCHEMA_COMMITMENT_HASH_SUITE_LITERAL)},
                  {"schema_root", Value::bytes(roots.schema_root)},
                  {"schema_subtree_root", Value::bytes(roots.subtree_root)},
              })},
         })},
    });
    return ::logos::sdk::cbor::encode(decl);
}

std::vector<std::uint8_t> orchestrator_settings_cbor(
    std::initializer_list<std::pair<std::string_view, std::string_view>> defaults) {
    ::lcn_orchestrator::Config cfg;
    ::lcn_orchestrator::Target auth;
    auth.module = "logos_capability_authority";
    auth.instance = "ca";
    cfg.authority = std::move(auth);

    std::vector<::lcn_orchestrator::Default> defs;
    for (const auto& [mod, inst] : defaults) {
        ::lcn_orchestrator::Default d;
        d.module = std::string(mod);
        d.instance = std::string(inst);
        defs.push_back(std::move(d));
    }
    cfg.defaults = std::move(defs);

    auto encoded = ::logos::sdk::encode(cfg);
    if (!encoded) die("failed to encode lcn_orchestrator.config");
    return std::move(*encoded);
}

// What `lcn-app-config bridge` wrote for a bridge, by the place that each value has below (APP-BRIDGE.md).
struct BridgeEntries {
    std::string core_version;
    Value module;
    std::vector<Value> rules;
    std::string default_module;
    std::string default_instance;
    Value orchestrator_scope;
};

BridgeEntries read_bridge_entries(const fs::path& file) {
    auto doc = ::logos::sdk::cbor::decode(read_file_bytes(file));
    if (!doc) die("not a CBOR value: " + file.string());
    const auto at = [&](const Value& v, std::string_view key) -> const Value& {
        const Value* x = v.find(key);
        if (x == nullptr) die(file.string() + " has no " + std::string(key));
        return *x;
    };
    if (at(*doc, "format").text_view() != "logos-core-nim.app-bridge.v1") {
        die(file.string() + " is not the output of lcn-app-config bridge");
    }
    const Value& deflt = at(*doc, "orchestrator_default");
    return BridgeEntries{
        .core_version = std::string(at(*doc, "core_version").text_view()),
        .module = at(*doc, "module"),
        .rules = at(*doc, "rules").items(),
        .default_module = std::string(at(deflt, "module").text_view()),
        .default_instance = std::string(at(deflt, "instance").text_view()),
        .orchestrator_scope = at(*doc, "orchestrator_scope"),
    };
}

// `bridge` is the scope that lets the orchestrator start the bridge. It belongs in the orchestrator's one rule.
std::vector<Value> base_ca_and_orch_rules(std::initializer_list<std::string_view> starts,
                                          std::optional<Value> bridge = std::nullopt) {
    std::vector<Value> start_vals;
    start_vals.push_back(Value::text("ca"));
    for (std::string_view s : starts) start_vals.push_back(Value::text(s));

    Value ca_rule = allow_rule(
        cbor_map({{"modules", cbor_text_set({"logos_capability_authority"})}}),
        {pa_scope(Value::text("capability-authority"), {"publish-event"},
                  cbor_map({{"publish_events", cbor_text_set({"observed_change"})}}))});

    Value orch_exec = cbor_map({
        {"kind", Value::text("module-execution")},
        {"targets", cbor_map({{"instances", cbor_set(std::move(start_vals))}})},
        {"actions", cbor_text_set({"start"})},
    });

    std::vector<Value> orch_scopes{
        rc_methods_scope({"get_readiness", "get_self", "list_modules", "recover_module", "start_module"}),
        std::move(orch_exec)};
    if (bridge.has_value()) orch_scopes.push_back(std::move(*bridge));
    Value orch_rule =
        allow_rule(cbor_map({{"instances", cbor_text_set({"orch"})}}), std::move(orch_scopes));

    return {std::move(ca_rule), std::move(orch_rule)};
}

Value static_module(std::string_view instance, std::string_view mod, std::string_view binding) {
    return cbor_map({
        {"instance", Value::text(instance)},
        {"module", Value::text(mod)},
        {"implementation",
         cbor_map({{"strategy", Value::text("direct_static")},
                   {"binding", Value::text(binding)}})},
        {"state_assignment", Value::text(instance)},
    });
}

Value orch_module(
    std::initializer_list<std::pair<std::string_view, std::string_view>> defaults) {
    return cbor_map({
        {"instance", Value::text("orch")},
        {"module", Value::text("lcn_orchestrator")},
        {"implementation",
         cbor_map({{"strategy", Value::text("direct_static")},
                   {"binding", Value::text("lcn_orchestrator")}})},
        {"state_assignment", Value::text("orch")},
        {"configuration", Value::bytes(orchestrator_declaration_cbor())},
        {"provisioned_configuration", Value::bytes(orchestrator_settings_cbor(defaults))},
    });
}

Value dynamic_module(std::string_view instance, std::string_view mod,
                     const fs::path& lib_path, std::span<const std::uint8_t> root,
                     bool hosted) {
    const fs::path real_lib = fs::canonical(lib_path);
    const auto digest = blake3_digest(read_file_bytes(real_lib));
    Value artifact = cbor_map({
        {"id", Value::text(instance)},
        {"local_path", Value::text(real_lib.string())},
        {"hash", Value::bytes(digest)},
        {"hash_suite", Value::text("logos.hash-suite.blake3-256")},
    });
    Value impl = hosted
                     ? cbor_map({{"strategy", Value::text("hosted_dynamic")},
                                 {"placement", Value::text("process")},
                                 {"artifact", std::move(artifact)}})
                     : cbor_map({{"strategy", Value::text("direct_dynamic")},
                                 {"artifact", std::move(artifact)}});
    return cbor_map({
        {"instance", Value::text(instance)},
        {"module", Value::text(mod)},
        {"implementation", std::move(impl)},
        {"primary_contract", schema_commitment(root)},
        {"state_assignment", Value::text(instance)},
    });
}

struct Identity {
    std::string id;
    std::vector<std::uint8_t> pkcs8;
    std::vector<std::uint8_t> cert;
    std::vector<std::uint8_t> spki;
    std::string anchor_id;
};

std::string new_uuid_v4() {
    std::array<std::uint8_t, 16> b{};
    if (RAND_bytes(b.data(), static_cast<int>(b.size())) != 1) die("RAND_bytes failed");
    b[6] = static_cast<std::uint8_t>((b[6] & 0x0fu) | 0x40u);
    b[8] = static_cast<std::uint8_t>((b[8] & 0x3fu) | 0x80u);
    char uuid[37];
    std::snprintf(
        uuid, sizeof(uuid),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return std::string(uuid);
}

Identity make_identity() {
    const std::string id = new_uuid_v4();

    EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65");
    if (pkey == nullptr) die("ML-DSA-65 keygen failed (OpenSSL 3.5 or newer is needed)");

    // The Runtime reads the private key as PKCS#8 that holds the 32-byte seed alone (RFC 9881).
    // OpenSSL's own PKCS#8 encoder adds the expanded key by default, so the fixed DER header
    // is written here: version 0, the algorithm id-ml-dsa-65, and the seed as [0].
    std::vector<std::uint8_t> pkcs8{0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06,
                                    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                                    0x03, 0x12, 0x04, 0x22, 0x80, 0x20};
    std::array<std::uint8_t, 32> seed{};
    std::size_t seed_len = 0;
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ML_DSA_SEED, seed.data(),
                                        seed.size(), &seed_len) != 1 ||
        seed_len != seed.size()) {
        die("reading the ML-DSA-65 seed failed");
    }
    pkcs8.insert(pkcs8.end(), seed.begin(), seed.end());
    OPENSSL_cleanse(seed.data(), seed.size());

    const int spki_len = i2d_PUBKEY(pkey, nullptr);
    if (spki_len <= 0) die("i2d_PUBKEY failed");
    std::vector<std::uint8_t> spki(static_cast<std::size_t>(spki_len));
    {
        unsigned char* p = spki.data();
        i2d_PUBKEY(pkey, &p);
    }

    X509* x = X509_new();
    if (x == nullptr) die("X509_new failed");
    X509_set_version(x, 2L);
    BIGNUM* bn = BN_new();
    if (bn == nullptr || BN_rand(bn, 127, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) != 1 ||
        BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x)) == nullptr) {
        die("X509 serial generation failed");
    }
    BN_free(bn);

    const std::time_t now = std::time(nullptr);
    ASN1_TIME_set(X509_getm_notBefore(x), now - 3600);
    ASN1_TIME_set(X509_getm_notAfter(x), now + 365L * 86400L);

    X509_NAME* subj = X509_get_subject_name(x);
    const std::string cn = "logos runtime " + id;
    if (X509_NAME_add_entry_by_NID(
            subj, NID_commonName, MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>(cn.data()),
            static_cast<int>(cn.size()), -1, 0) != 1 ||
        X509_set_issuer_name(x, subj) != 1 || X509_set_pubkey(x, pkey) != 1) {
        die("X509 subject/pubkey setup failed");
    }

    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, x, x, nullptr, nullptr, 0);
    X509_EXTENSION* ku =
        X509V3_EXT_nconf_nid(nullptr, &v3ctx, NID_key_usage, "critical,digitalSignature");
    if (ku == nullptr || X509_add_ext(x, ku, -1) != 1) die("X509 keyUsage failed");
    X509_EXTENSION_free(ku);

    // ML-DSA signs the certificate itself: there is no separate digest.
    if (X509_sign(x, pkey, nullptr) <= 0) die("X509_sign failed");
    const int cert_len = i2d_X509(x, nullptr);
    if (cert_len <= 0) die("i2d_X509 failed");
    std::vector<std::uint8_t> cert(static_cast<std::size_t>(cert_len));
    {
        unsigned char* p = cert.data();
        i2d_X509(x, &p);
    }
    X509_free(x);
    EVP_PKEY_free(pkey);

    const auto cert_hash = blake3_digest(cert);
    return Identity{
        .id = id,
        .pkcs8 = std::move(pkcs8),
        .cert = std::move(cert),
        .spki = std::move(spki),
        .anchor_id = to_hex(cert_hash),
    };
}

// A Runtime that is configured elsewhere (Step 9): its certificate is its own trust anchor, and
// its private key stays where it is.
Identity peer_identity(const std::string& id, const fs::path& cert_file) {
    std::vector<std::uint8_t> cert = read_file_bytes(cert_file);
    const unsigned char* in = cert.data();
    X509* x = d2i_X509(nullptr, &in, static_cast<long>(cert.size()));
    if (x == nullptr) die("not a DER certificate: " + cert_file.string());
    const int spki_len = i2d_PUBKEY(X509_get0_pubkey(x), nullptr);
    if (spki_len <= 0) die("i2d_PUBKEY failed");
    std::vector<std::uint8_t> spki(static_cast<std::size_t>(spki_len));
    {
        unsigned char* p = spki.data();
        i2d_PUBKEY(X509_get0_pubkey(x), &p);
    }
    X509_free(x);

    const auto cert_hash = blake3_digest(cert);
    return Identity{
        .id = id,
        .pkcs8 = {},
        .cert = std::move(cert),
        .spki = std::move(spki),
        .anchor_id = to_hex(cert_hash),
    };
}

std::vector<std::uint8_t> snapshot_for_peer(const Identity& peer) {
    Value snap = cbor_map({
        {"kind", Value::text("snapshot")},
        {"revision", Value::uint(1u)},
        {"anchors",
         Value::array({cbor_map({{"id", Value::text(peer.anchor_id)},
                                 {"certificate", Value::bytes(peer.cert)}})})},
        {"records",
         Value::array({cbor_map({
             {"runtime_instance_id", Value::text(peer.id)},
             {"revision", Value::uint(1u)},
             {"status", Value::text("active")},
             {"anchor", Value::text(peer.anchor_id)},
             {"keys", Value::array({Value::bytes(peer.spki)})},
         })})},
    });
    return ::logos::sdk::cbor::encode(snap);
}

Value authority_policy(std::string_view source, std::vector<Value> rules) {
    return cbor_map({
        {"kind", Value::text("capability-authority")},
        {"authority", Value::text("ca")},
        {"policy",
         cbor_map({
             {"format", Value::text("logos-core-nim.authority-policy.v1")},
             {"source", Value::text(source)},
             {"decision_validity_ms", Value::uint(600000u)},
             {"rules", cbor_set(std::move(rules))},
         })},
    });
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2 || (std::strcmp(argv[1], "local") != 0 && std::strcmp(argv[1], "remote") != 0)) {
        die("usage: gen_config <local|remote> --out DIR --state-base DIR "
            "--counter-lib PATH --tally-lib PATH --bridge-rules DIR [--module-host PATH] "
            "[--module-host-env V1,V2] [--host IP --port PORT] "
            "[--server-id UUID --server-cert FILE]");
    }

    const std::string mode = argv[1];
    std::string out_dir;
    std::string state_base;
    std::string counter_lib;
    std::string tally_lib;
    std::string bridge_rules;
    std::string module_host;
    std::vector<Value> module_host_env;
    std::string host = "127.0.0.1";
    std::uint16_t port = 19443;
    std::string server_runtime_id;
    std::string server_cert;

    for (int i = 2; i < argc; ++i) {
        auto next_val = [&](const char* flag) -> std::string {
            if (++i >= argc) die(std::string(flag) + " needs a value");
            return argv[i];
        };
        const std::string_view arg = argv[i];
        if (arg == "--out") out_dir = next_val("--out");
        else if (arg == "--state-base") state_base = next_val("--state-base");
        else if (arg == "--counter-lib") counter_lib = next_val("--counter-lib");
        else if (arg == "--tally-lib") tally_lib = next_val("--tally-lib");
        else if (arg == "--bridge-rules") bridge_rules = next_val("--bridge-rules");
        else if (arg == "--module-host") module_host = next_val("--module-host");
        else if (arg == "--module-host-env") {
            const std::string csv = next_val("--module-host-env");
            std::size_t pos = 0;
            while (pos < csv.size()) {
                const auto comma = csv.find(',', pos);
                const auto len = (comma == std::string::npos) ? (csv.size() - pos) : (comma - pos);
                if (len > 0) module_host_env.push_back(Value::text(std::string_view(csv).substr(pos, len)));
                if (comma == std::string::npos) break;
                pos = comma + 1;
            }
        }
        else if (arg == "--host") host = next_val("--host");
        else if (arg == "--port") port = static_cast<std::uint16_t>(std::stoul(next_val("--port")));
        else if (arg == "--server-id") server_runtime_id = next_val("--server-id");
        else if (arg == "--server-cert") server_cert = next_val("--server-cert");
        else die("unknown flag: " + std::string(arg));
    }

    if (out_dir.empty() || state_base.empty() || counter_lib.empty() || tally_lib.empty() ||
        bridge_rules.empty()) {
        die("missing required --out, --state-base, --counter-lib, --tally-lib, or --bridge-rules");
    }
    if (server_runtime_id.empty() != server_cert.empty()) {
        die("--server-id and --server-cert go together");
    }

    fs::create_directories(out_dir);
    fs::create_directories(state_base);
    const fs::path out_abs = fs::canonical(out_dir);
    const fs::path base_abs = fs::canonical(state_base);

    const auto& counter_root = ::logos::sdk::gen::doc_counter::document.root;
    const auto& tally_root = ::logos::sdk::gen::doc_tally::document.root;
    // What tally_module asks for when it opens its route (Step 3).
    const Roots increment{CounterModuleClient::method_root_increment};
    const Value tally_here = cbor_map({{"instances", cbor_text_set({"tally"})}});
    const Value counter_here = cbor_map({{"instances", cbor_text_set({"counter"})}});

    // The bridge of host_app. Its module, its start and `core_version` are the same in both modes.
    BridgeEntries bridge = read_bridge_entries(fs::path(bridge_rules) / "app-bridge.cbor");

    if (mode == "local") {
        // The bridge's rules, and the one that lets counter publish the event for it, are generated.
        auto rules = base_ca_and_orch_rules({"counter", "tally"}, bridge.orchestrator_scope);
        rules.insert(rules.end(), bridge.rules.begin(), bridge.rules.end());
        std::vector<Value> tally_scopes;
        add_route(tally_scopes, counter_root, counter_here, increment, {});
        add_caller(rules, tally_here, std::move(tally_scopes));

        const bool use_hosted = !module_host.empty();
        std::vector<std::pair<std::string_view, Value>> rt_fields{
            {"work_dir", Value::text((base_abs / "work").string())},
            {"state_root", Value::text((base_abs / "state").string())},
            {"store_dir", Value::text((base_abs / "store").string())},
        };
        if (use_hosted) {
            rt_fields.emplace_back("module_host",
                                   Value::text(fs::canonical(module_host).string()));
            if (!module_host_env.empty()) {
                rt_fields.emplace_back("module_host_env",
                                       Value::array(std::move(module_host_env)));
            }
        }

        Value cfg = cbor_map({
            {"core_version", Value::text(bridge.core_version)},
            {"runtime", cbor_map_vec(std::move(rt_fields))},
            {"policy", authority_policy("tutorial.local", std::move(rules))},
            {"orchestration", Value::text("orch")},
            {"builtin_orchestrator", Value::boolean(true)},
            {"modules",
             Value::array({
                 orch_module({{"counter_module", "counter"},
                              {"tally_module", "tally"},
                              {bridge.default_module, bridge.default_instance}}),
                 static_module("ca", "logos_capability_authority", "logos_capability_authority"),
                 bridge.module,
                 dynamic_module("counter", "counter_module", counter_lib, counter_root, use_hosted),
                 dynamic_module("tally", "tally_module", tally_lib, tally_root, false),
             })},
        });

        const auto bytes = ::logos::sdk::cbor::encode(cfg);
        write_file_mode(out_abs / "app-config.cbor", bytes, 0644);
        std::cout << "Wrote " << (out_abs / "app-config.cbor").string() << "\n";
        return 0;
    }

    const Identity client_id = make_identity();
    const bool own_server = server_cert.empty();
    const Identity server_id =
        own_server ? make_identity() : peer_identity(server_runtime_id, server_cert);
    const fs::path srv_dir = out_abs / "server";
    const fs::path cli_dir = out_abs / "client";
    const fs::path srv_base = base_abs / "server";
    const fs::path cli_base = base_abs / "client";

    write_file_mode(cli_dir / "key.p8", client_id.pkcs8, 0600);
    write_file_mode(cli_dir / "cert.der", client_id.cert, 0644);
    write_file_mode(cli_dir / "trust.cbor", snapshot_for_peer(server_id), 0600);

    Value tls_addr = cbor_map({
        {"transport", Value::text("tls-tcp")},
        {"profile", Value::text("logos.remote.tls-tcp")},
        {"host", Value::text(host)},
        {"port", Value::uint(port)},
    });

    // The bridge's rules by hand, for the table of Step 4. Change both when the bridge's list changes. The client knows
    // its counter_module by the module of the facade, and the server by its own instance.
    const Roots get{CounterModuleClient::method_root_get};
    const Roots ticked{CounterModuleClient::event_root_ticked_event};
    const Roots record_batch{TallyModuleClient::method_root_record_batch};
    const Value counter_there = cbor_map({{"modules", cbor_text_set({"counter_module"})}});
    const Value bridge_here = cbor_map({{"instances", cbor_text_set({"bridge"})}});

    auto cli_rules = base_ca_and_orch_rules({"tally"}, bridge.orchestrator_scope);
    std::vector<Value> tally_scopes{remote_use_scope(server_id.id, tls_addr)};
    add_route(tally_scopes, counter_root, counter_there, increment, {});
    add_caller(cli_rules, tally_here, std::move(tally_scopes));
    std::vector<Value> bridge_scopes{remote_use_scope(server_id.id, tls_addr)};
    add_route(bridge_scopes, counter_root, counter_there, get, ticked);
    add_route(bridge_scopes, tally_root, tally_here, record_batch, {});
    add_caller(cli_rules, bridge_here, std::move(bridge_scopes));

    Value cli_cfg = cbor_map({
        {"core_version", Value::text(bridge.core_version)},
        {"runtime",
         cbor_map({
             {"work_dir", Value::text((cli_base / "work").string())},
             {"state_root", Value::text((cli_base / "state").string())},
             {"store_dir", Value::text((cli_base / "store").string())},
             {"runtime_instance_id", Value::text(client_id.id)},
         })},
        {"policy", authority_policy("tutorial.remote-client", std::move(cli_rules))},
        {"orchestration", Value::text("orch")},
        {"builtin_orchestrator", Value::boolean(true)},
        {"modules",
         Value::array({
             orch_module({{"tally_module", "tally"}, {bridge.default_module, bridge.default_instance}}),
             static_module("ca", "logos_capability_authority", "logos_capability_authority"),
             bridge.module,
             dynamic_module("tally", "tally_module", tally_lib, tally_root, false),
         })},
        {"remote",
         cbor_map({
             {"snapshot_file", Value::text((cli_dir / "trust.cbor").string())},
             {"in_process",
              cbor_map({{"key_file", Value::text((cli_dir / "key.p8").string())},
                        {"certificate_file", Value::text((cli_dir / "cert.der").string())}})},
             {"facades",
              Value::array({cbor_map({
                  {"provider", Value::text("remote-counter")},
                  {"module", Value::text("counter_module")},
                  {"primary_contract", schema_commitment(counter_root)},
                  {"target",
                   cbor_map({{"runtime_instance_id", Value::text(server_id.id)},
                             {"address", tls_addr},
                             {"module", Value::text("counter_module")}})},
                  {"started", Value::boolean(true)},
              })})},
         })},
    });
    write_file_mode(cli_dir / "app-config.cbor", ::logos::sdk::cbor::encode(cli_cfg), 0644);

    std::cout << "Wrote " << (cli_dir / "app-config.cbor").string()
              << " (Runtime " << client_id.id << ")\n";
    if (!own_server) return 0;

    write_file_mode(srv_dir / "key.p8", server_id.pkcs8, 0600);
    write_file_mode(srv_dir / "cert.der", server_id.cert, 0644);
    write_file_mode(srv_dir / "trust.cbor", snapshot_for_peer(client_id), 0600);

    BridgeEntries serve = read_bridge_entries(fs::path(bridge_rules) / "serve-bridge.cbor");
    auto srv_rules = base_ca_and_orch_rules({"counter"}, serve.orchestrator_scope);
    srv_rules.insert(srv_rules.end(), serve.rules.begin(), serve.rules.end());
    srv_rules.push_back(allow_rule(
        counter_here, {pa_scope(schema_commitment(counter_root), {"publish-event"},
                                cbor_map({{"publish_events", roots_set(ticked)}}))}));
    // This Runtime decides for itself what the client's two modules may do here.
    const auto of_client = [&](std::string_view instance) {
        return cbor_map({{"runtimes", cbor_text_set({client_id.id})}, {"instances", cbor_text_set({instance})}});
    };
    std::vector<Value> tally_there;
    add_route(tally_there, counter_root, counter_here, increment, {});
    add_caller(srv_rules, of_client("tally"), std::move(tally_there));
    std::vector<Value> bridge_there;
    add_route(bridge_there, counter_root, counter_here, get, ticked);
    add_caller(srv_rules, of_client("bridge"), std::move(bridge_there));

    Value srv_cfg = cbor_map({
        {"core_version", Value::text(serve.core_version)},
        {"runtime",
         cbor_map({
             {"work_dir", Value::text((srv_base / "work").string())},
             {"state_root", Value::text((srv_base / "state").string())},
             {"store_dir", Value::text((srv_base / "store").string())},
             {"runtime_instance_id", Value::text(server_id.id)},
         })},
        {"policy", authority_policy("tutorial.remote-server", std::move(srv_rules))},
        {"orchestration", Value::text("orch")},
        {"builtin_orchestrator", Value::boolean(true)},
        {"modules",
         Value::array({
             orch_module({{"counter_module", "counter"}, {serve.default_module, serve.default_instance}}),
             static_module("ca", "logos_capability_authority", "logos_capability_authority"),
             serve.module,
             dynamic_module("counter", "counter_module", counter_lib, counter_root, false),
         })},
        {"remote",
         cbor_map({
             {"snapshot_file", Value::text((srv_dir / "trust.cbor").string())},
             {"in_process",
              cbor_map({{"key_file", Value::text((srv_dir / "key.p8").string())},
                        {"certificate_file", Value::text((srv_dir / "cert.der").string())}})},
             {"listeners",
              Value::array({cbor_map({{"address", tls_addr},
                                      {"enabled", Value::boolean(true)},
                                      {"runtime_control_enabled", Value::boolean(true)}})})},
         })},
    });
    write_file_mode(srv_dir / "app-config.cbor", ::logos::sdk::cbor::encode(srv_cfg), 0644);
    std::cout << "Wrote " << (srv_dir / "app-config.cbor").string()
              << " (Runtime " << server_id.id << ")\n";
    return 0;
}
```

---

## Step 6: Build Everything Reproducibly with Nix (`flake.nix`)

Now wire the entire project together in **`flake.nix`**:

1. **`liblogosRuntime`:** Compiles `liblogos_runtime` with `-d:lcnInProcessRemote` so the standalone C++20 host supports both local modules (`direct_static`, `direct_dynamic`, `hosted_dynamic` via `logos-module-host`) and in-process `logos.remote.tls-tcp` (`remote.in_process`).
   > Desktop `logosd` builds omit `-d:lcnInProcessRemote` so the daemon itself links zero `libssl` symbols and delegates TLS to `logos_remote` helper processes ([REMOTE.md](REMOTE.md)). Enabling `-d:lcnInProcessRemote` embeds `logos.remote.tls-tcp` directly inside `liblogos_runtime` for standalone C/C++ applications.
2. **`generated`:** Runs `lcn-common describe` on both CDDL contracts and `lcn_orchestrator` (`config.cddl`), renders Rust bindings (`logos-sdk-gen render`), C++20 provider/client/config headers (`logos-cpp-gen render` / `client`), `logos_types.h`, and deterministic-CBOR schema headers (`contract_schemas.hpp`).
3. **`counterModule` (`mkLogosRustModule`):** Builds `libcounter_module` offline and runs `logos-module-check` and `logos-rust-lint` during `checkPhase` (plus `passthru.conformCheck` via `lcn-conform`).
4. **`tallyModule` (`mkLogosCppModule`):** Builds `libtally_module` with CMake + C++20 and runs `logos-module-check` during `checkPhase` (plus `passthru.conformCheck` via `lcn-conform`).
5. **`appBridge` and `serveBridge` (`mkLogosCppHostBridge`):** Generate the two bridge classes. `bindings` is the table of Step 4: a binding takes all methods and events of its contract, or those you name. **`bridgeRules`** runs `lcn-app-config bridge` on the `.bridge` file that comes with each. When your application needs one more method, you name it here and nowhere else.
6. **`hostApp`:** Compiles the three C++20 executables (`host_app`, `serve_app` and `gen_config`) under `-std=c++20 -Wall -Wextra -Wpedantic -Werror`, linking `liblogos_runtime`, the generated sources of each program's bridge, portable BLAKE3, and OpenSSL `libcrypto`, and bundles them with `logos-module-host`, the shared libraries, the bridges' rules, and the `.cddl` contracts under `$out`.

Create **`flake.nix`**:

```nix flake.nix
{
  description = "Standalone C++20 Logos Core host application with Rust and C++20 modules";

  inputs = {
    logos-sdk-common.url = "github:logos-co/logos-sdk-common";
    logos-sdk-nim = {
      url = "github:logos-co/logos-sdk-nim";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
    };
    logos-core-nim = {
      url = "github:logos-co/logos-core-nim";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
    };
    logosd-nim = {
      url = "github:logos-co/logosd-nim";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
      inputs.logos-core-nim.follows = "logos-core-nim";
    };
    logos-sdk-rust = {
      url = "github:logos-co/logos-sdk-rust";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
      inputs.logos-sdk-nim.follows = "logos-sdk-nim";
      inputs.logosd-nim.follows = "logosd-nim";
    };
    logos-sdk-cpp = {
      url = "github:logos-co/logos-sdk-cpp";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
    };
    nixpkgs.follows = "logos-sdk-common/nixpkgs";
  };

  outputs =
    {
      self,
      nixpkgs,
      logos-sdk-common,
      logos-sdk-nim,
      logos-core-nim,
      logos-sdk-rust,
      logos-sdk-cpp,
      ...
    }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: lib.genAttrs systems f;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
          ext = pkgs.stdenv.hostPlatform.extensions.sharedLibrary;
          cxxStdenv = if isDarwin then pkgs.llvmPackages_21.stdenv else pkgs.gcc15Stdenv;

          lcnCommon = logos-sdk-common.packages.${system}.lcn-common;
          logosSdkGen = logos-sdk-rust.packages.${system}.logos-sdk-gen;
          logosSdkCpp = logos-sdk-cpp.packages.${system}.logos-sdk-cpp;
          logosModuleHost = logos-core-nim.packages.${system}.logos-module-host;
          lcnAppConfig = logos-core-nim.packages.${system}.lcn-app-config;

          t = logos-sdk-nim.lib.forSystem system;
          coreDeps =
            logos-sdk-nim.lib.mkDeps {
              inherit pkgs;
              lockFile = "${logos-core-nim}/nimble.lock";
              hashesFile = "${logos-core-nim}/nix/nimble-deps.json";
              overrides = {
                logos_sdk_common = logos-sdk-common;
                logos_sdk = logos-sdk-nim;
              };
            }
            // {
              logos_core = {
                name = "logos_core";
                version = "0.7.0";
                dirName = "logos_core-local";
                src = logos-core-nim;
              };
            };
          nimDerivation = t.mkNimDerivation {
            inherit (t) nim;
            deps = coreDeps;
          };

          # 1. Host Embedding C library built with -d:lcnInProcessRemote so a standalone
          #    C++20 host app supports both local modules and in-process logos.remote.tls-tcp.
          liblogosRuntime =
            let
              libName = "liblogos_runtime${ext}";
              installName = lib.optionalString isDarwin " --passL:-Wl,-install_name,@rpath/${libName}";
            in
            nimDerivation {
              pname = "liblogos-runtime-inproc";
              version = "0.7.0";
              src = logos-core-nim;
              buildPhase = ''
                runHook preBuild
                mkdir -p build/lib
                nim c --mm:orc --app:lib --nimMainPrefix:liblogos_runtime \
                  -d:noSignalHandler -d:lcnInProcessRemote -d:release${installName} \
                  -o:build/lib/${libName} src/liblogos_runtime.nim
                runHook postBuild
              '';
              installPhase = ''
                install -Dm755 build/lib/${libName} $out/lib/${libName}
              '';
            };

          # 2. Describe CDDL contracts & generate Rust / C++20 bindings, typed clients,
          #    and embedded deterministic-CBOR schema responses.
          generated =
            pkgs.runCommand "tutorial-generated"
              {
                nativeBuildInputs = [
                  lcnCommon
                  logosSdkGen
                  logosSdkCpp
                  pkgs.python3
                ];
              }
              ''
                set -euo pipefail
                mkdir -p $out/desc $out/rust $out/cpp

                lcn-common describe --out:$out/desc ${./contracts/counter_module.cddl}
                lcn-common describe --out:$out/desc ${./contracts/tally_module.cddl}
                lcn-common describe \
                  --configuration:${logos-core-nim}/src/logos_core/orchestration/config.cddl \
                  --configuration-root:lcn_orchestrator.config \
                  --module:lcn_orchestrator \
                  --out:$out/desc

                # Rust bindings for counter_module
                logos-sdk-gen render --out $out/rust $out/desc/counter_module.lcnbd

                # C++20 bindings & typed clients for tally_module and lcn_orchestrator
                cp $out/desc/*_types.h $out/cpp/
                lcn-common logos-types --out:$out/cpp

                logos-cpp-gen render $out/desc/tally_module.lcnbd --out:$out/cpp
                logos-cpp-gen render $out/desc/counter_module.lcnbd --out:$out/cpp
                logos-cpp-gen client $out/desc/counter_module.lcnbd --out:$out/cpp
                logos-cpp-gen client $out/desc/tally_module.lcnbd --out:$out/cpp
                logos-cpp-gen render $out/desc/lcn_orchestrator.lcnbd --out:$out/cpp

                python3 - ${./contracts/counter_module.cddl} ${./contracts/tally_module.cddl} \
                  ${logos-core-nim}/src/logos_core/orchestration/config.cddl \
                  $out/cpp/contract_schemas.hpp <<'PY'
                import sys
                from pathlib import Path

                def head(major: int, n: int) -> bytes:
                    mt = major << 5
                    if n < 24: return bytes([mt | n])
                    if n < 0x100: return bytes([mt | 24, n])
                    if n < 0x10000: return bytes([mt | 25]) + n.to_bytes(2, "big")
                    return bytes([mt | 26]) + n.to_bytes(4, "big")

                def text(s: str) -> bytes:
                    raw = s.encode("utf-8")
                    return head(3, len(raw)) + raw

                def schema_cbor(cddl_path: str) -> bytes:
                    cddl = Path(cddl_path).read_text(encoding="utf-8")
                    return (
                        head(5, 3)
                        + text("schema") + text(cddl)
                        + text("interface_schemas") + head(4, 0)
                        + text("supporting_schemas") + head(4, 0)
                    )

                counter_cbor = schema_cbor(sys.argv[1])
                tally_cbor = schema_cbor(sys.argv[2])
                orch_cddl = Path(sys.argv[3]).read_bytes()

                def fmt_arr(name: str, data: bytes) -> str:
                    hexes = ", ".join(f"0x{b:02x}" for b in data)
                    return f"inline constexpr std::array<std::uint8_t, {len(data)}> {name}{{{{{hexes}}}}};"

                Path(sys.argv[4]).write_text(
                    "#pragma once\n#include <array>\n#include <cstdint>\n"
                    "namespace tutorial_schemas {\n"
                    + fmt_arr("kCounterSchemaCbor", counter_cbor) + "\n"
                    + fmt_arr("kTallySchemaCbor", tally_cbor) + "\n"
                    + fmt_arr("kOrchConfigCddl", orch_cddl) + "\n"
                    "}  // namespace tutorial_schemas\n",
                    encoding="utf-8",
                )
                PY
              '';

          # 3. Rust provider module: counter_module (audited by logos-rust-lint, logos-module-check, lcn-conform)
          rustCounterSrc = pkgs.runCommand "rust-counter-src" { } ''
            mkdir -p $out/src/generated
            cp ${./rust-counter/Cargo.toml} $out/Cargo.toml
            cp ${./rust-counter/Cargo.lock} $out/Cargo.lock
            cp ${./rust-counter/src/lib.rs} $out/src/lib.rs
            cp ${generated}/rust/* $out/src/generated/
            cp -r ${logos-sdk-rust} $out/logos-sdk-rust
          '';

          counterModule = logos-sdk-rust.lib.mkLogosRustModule {
            inherit system;
            pname = "counter-module";
            src = rustCounterSrc;
            moduleName = "counter_module";
            exportsFile =
              if isDarwin then
                "${generated}/rust/counter_module.exports"
              else
                "${generated}/rust/counter_module.map";
            descFile = "${generated}/desc/counter_module.lcnbd";
            placement = "direct";
            lintSrcDir = "src";
          };

          # 4. C++20 consumer + provider module: tally_module (audited by logos-module-check, lcn-conform)
          tallyModule = logos-sdk-cpp.lib.mkLogosCppModule {
            inherit system;
            stdenv = cxxStdenv;
            pname = "tally-module";
            src = ./cpp-tally;
            moduleName = "tally_module";
            exportsFile =
              if isDarwin then
                "${generated}/cpp/tally_module.exp"
              else
                "${generated}/cpp/tally_module.map";
            descFile = "${generated}/desc/tally_module.lcnbd";
            placement = "direct";
            cmakeFlags = [
              "-DLOGOS_GENERATED_DIR=${generated}/cpp"
            ];
          };

          # 5. The bridges of the two programs, and the rules that permit exactly what each of them asks for
          appBridge = logos-sdk-cpp.lib.mkLogosCppHostBridge {
            inherit system;
            moduleName = "app_bridge"; # logos::host::AppBridge
            bindings = {
              counter = {
                description = "${generated}/desc/counter_module.lcnbd";
                methods = [ "get" ];
              };
              tally.description = "${generated}/desc/tally_module.lcnbd";
            };
          };
          serveBridge = logos-sdk-cpp.lib.mkLogosCppHostBridge {
            inherit system;
            moduleName = "serve_bridge"; # logos::host::ServeBridge
            bindings.counter = {
              description = "${generated}/desc/counter_module.lcnbd";
              methods = [ "get" ];
              events = [ ];
            };
            runtimeControl = [
              "list_modules"
              "set_provider_export"
            ];
          };
          bridgeRules = pkgs.runCommand "tutorial-bridge-rules" { nativeBuildInputs = [ lcnAppConfig ]; } ''
            mkdir -p $out
            lcn-app-config bridge ${appBridge}/app_bridge.bridge --instance:bridge \
              --local:counter=counter --local:tally=tally --out:$out/app-bridge.cbor
            lcn-app-config bridge ${serveBridge}/serve_bridge.bridge --instance:bridge \
              --local:counter=counter --out:$out/serve-bridge.cbor
          '';

          # 6. The two C++20 programs (`host_app`, `serve_app`) and the C++20 config generator (`gen_config`)
          blake3Dir = "${logos-sdk-common}/logos_sdk_common/crypto/blake3";
          hostApp = cxxStdenv.mkDerivation {
            pname = "logos-tutorial-host-app";
            version = "0.1.0";
            src = ./host-app;
            buildInputs = [ pkgs.openssl ];
            buildPhase = ''
              runHook preBuild
              mkdir -p build
              program() { # NAME BRIDGE: a program with the sources of its bridge
                cc -std=c11 -O2 -Wall -Wextra -Werror -I$2/include -c $2/src/*.c -o build/$1_static.o
                c++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -pthread \
                  -I${logosSdkCpp}/include \
                  -I$2/include \
                  src/$1.cpp $2/src/*.cpp build/$1_static.o \
                  -L${liblogosRuntime}/lib -llogos_runtime \
                  -Wl,-rpath,${liblogosRuntime}/lib \
                  -o build/$1
              }
              program host_app ${appBridge}
              program serve_app ${serveBridge}

              cp "${blake3Dir}/blake3.h" build/blake3.h
              for f in blake3 blake3_dispatch blake3_portable; do
                cc -std=c11 -O2 \
                  -DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512 -DBLAKE3_USE_NEON=0 \
                  -I${blake3Dir} \
                  -c "${blake3Dir}/''${f}.c" \
                  -o "build/''${f}.o"
              done
              c++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror \
                -I${logosSdkCpp}/include \
                -I${generated}/cpp \
                -Ibuild \
                src/gen_config.cpp \
                build/blake3.o build/blake3_dispatch.o build/blake3_portable.o \
                -lcrypto \
                -o build/gen_config
              runHook postBuild
            '';
            installPhase = ''
              install -Dm755 build/host_app $out/bin/host_app
              install -Dm755 build/serve_app $out/bin/serve_app
              install -Dm755 build/gen_config $out/bin/gen_config
            '';
          };

          # Combined convenience bundle
          bundle = pkgs.runCommand "logos-host-tutorial-bundle" { } ''
            mkdir -p $out/bin $out/lib $out/share/contracts
            ln -s ${hostApp}/bin/host_app $out/bin/host_app
            ln -s ${hostApp}/bin/serve_app $out/bin/serve_app
            ln -s ${hostApp}/bin/gen_config $out/bin/gen_config
            ln -s ${logosModuleHost}/bin/logos-module-host $out/bin/logos-module-host
            ln -s ${liblogosRuntime}/lib/liblogos_runtime${ext} $out/lib/liblogos_runtime${ext}
            ln -s ${counterModule}/lib/libcounter_module${ext} $out/lib/libcounter_module${ext}
            ln -s ${tallyModule}/lib/libtally_module${ext} $out/lib/libtally_module${ext}
            cp ${./contracts/counter_module.cddl} $out/share/contracts/counter_module.cddl
            cp ${./contracts/tally_module.cddl} $out/share/contracts/tally_module.cddl
            ln -s ${bridgeRules} $out/share/bridge-rules
          '';
        in
        {
          counter-module = counterModule;
          tally-module = tallyModule;
          inherit generated;
          liblogos-runtime = liblogosRuntime;
          host-app = hostApp;
          app-bridge = appBridge;
          bridge-rules = bridgeRules;
          default = bundle;
        }
      );
    };
}
```

Build the complete bundle with Nix:

```sh
# Note: if your directory is a git repository, run `git add .` first so Nix sees all files.
nix build -o out/bundle
```

> **Tip — Building against local workspace checkouts:** If you have local checkouts of `logos-sdk-common`, `logos-sdk-nim`, `logos-core-nim`, `logosd-nim`, `logos-sdk-rust`, and `logos-sdk-cpp`, pass `--override-input <name> path:/abs/path/to/<repo>` to `nix build`. You can also run `lcn-conform` ABI conformance tests against either module via `nix build .#counter-module.conformCheck .#tally-module.conformCheck`.

Set `LIB_EXT` for your platform (`dylib` on macOS, `so` on Linux):

```sh
case "$(uname -s)" in
  Darwin) LIB_EXT=dylib ;;
  *)      LIB_EXT=so ;;
esac
```

---

## Step 7: Example 1 — Run Local Rust & C++20 Modules and Expose Results to the Host App

Generate the all-local `app-config.cbor` bundle, passing `--module-host ./out/bundle/bin/logos-module-host` so Logos Core supervises the Rust `counter_module` inside an isolated `logos-module-host` child process while running the C++20 `tally_module` (`direct_dynamic`) and the generated `app_bridge` (`direct_static`) in-process:

```sh
rm -rf /tmp/logos-tutorial-local ./deploy/local
./out/bundle/bin/gen_config local \
  --out ./deploy/local \
  --state-base /tmp/logos-tutorial-local \
  --counter-lib "./out/bundle/lib/libcounter_module.${LIB_EXT}" \
  --tally-lib "./out/bundle/lib/libtally_module.${LIB_EXT}" \
  --bridge-rules ./out/bundle/share/bridge-rules \
  --module-host ./out/bundle/bin/logos-module-host
```

Now run your standalone C++20 `host_app`:

```sh
./out/bundle/bin/host_app ./deploy/local/app-config.cbor
```

Expected output:

```text
lcn_orchestrator: waiting for the authority ca to be ready
lcn_orchestrator: start_module ca: answered ready
lcn_orchestrator: operational
lcn_orchestrator: start_module bridge: answered ready
lcn_orchestrator: start_module tally: answered ready
lcn_orchestrator: start_module counter: answered ready
[host event #1] counter.ticked_event: key=orders total=10
[host event #2] counter.ticked_event: key=orders total=35
[host event #3] counter.ticked_event: key=orders total=40
[host result] tally.record_batch: key=orders count=3 latest_total=40
[host result] counter.get: key=orders total=40
[host summary] events_received=3 last_event_total=40
```

A line such as `[bridge] tally fails: code=8: no selected provider is ready` may stand between these, for `tally` and for `counter`. It is no error: the bridge asks for its routes as soon as it starts, before the two modules are there. It asks again by itself, and `host_app` waits for them.

What happened under the hood:

1. `host_app` created and started `liblogos_runtime`, registering the bridge's binding.
2. `lcn_orchestrator` started `ca`, `bridge` (C++20 `direct_static`), `tally` (C++20 `direct_dynamic`), and spawned `logos-module-host` to host `counter` (Rust `hosted_dynamic`).
3. The bridge opened a route to `counter` and one to `tally`. `host_app` subscribed to `counter.ticked_event` and called `record_batch("orders", {10, 25, 5})` through it.
4. `TallyModule` forwarded `10`, `25`, and `5` to the Rust `counter_module` over IPC; each increment published a `counter.ticked_event` (`10`, `35`, `40`) straight into `host_app`'s C++ lambda callback and returned the final batch summary (`count=3`, `latest_total=40`) to `main()`.

> **If you change a contract or a configuration schema later,** the Runtime does not run the instance that it has on record with the old one: that module needs a new instance id, or while you develop an empty state folder, which the `rm -rf` above makes. The same holds for each version of your app that you ship. See [APP-BRIDGE.md](APP-BRIDGE.md), "The next version of an app".

---

## Step 8: Example 2 — Hybrid Local + Remote Runtime (Same Machine or Separate Machine)

Now we run the **exact same `host_app`, `libtally_module`, and `libcounter_module` binaries** split across **two separate Logos Core Runtimes**, the second one started by `serve_app`:

- **Remote Runtime (`deploy/remote/server/`):** Runs the Rust `counter_module` and exports it on a mutual-TLS 1.3 (`logos.remote.tls-tcp`) listener.
- **Client Host App (`deploy/remote/client/`):** Runs the generated `app_bridge` and the C++20 `tally_module` locally, plus a **`remote.facades`** entry (`"remote-counter"`) pointing at the remote Runtime's `runtime_instance_id` and `host:port`.

### Running Both Runtimes on the Same Machine (`127.0.0.1`)

Generate the paired server and client configurations and mutual ML-DSA-65 trust snapshots:

```sh
rm -rf /tmp/logos-tutorial-remote ./deploy/remote
./out/bundle/bin/gen_config remote \
  --out ./deploy/remote \
  --state-base /tmp/logos-tutorial-remote \
  --counter-lib "./out/bundle/lib/libcounter_module.${LIB_EXT}" \
  --tally-lib "./out/bundle/lib/libtally_module.${LIB_EXT}" \
  --bridge-rules ./out/bundle/share/bridge-rules \
  --host 127.0.0.1 \
  --port 19443
```

In **Terminal 1**, start the separate provider Runtime:

```sh
./out/bundle/bin/serve_app 127.0.0.1 19443 ./deploy/remote/server/app-config.cbor
```

Wait until Terminal 1 prints `SERVER_READY 127.0.0.1:19443 provider=p-...`. Then in **Terminal 2**, run your standalone client `host_app` **twice**:

```sh
./out/bundle/bin/host_app ./deploy/remote/client/app-config.cbor
./out/bundle/bin/host_app ./deploy/remote/client/app-config.cbor
```

On the **first** client run, the remote Rust `counter_module` advances `0 → 10 → 35 → 40`:

```text
[host event #1] counter.ticked_event: key=orders total=10
[host event #2] counter.ticked_event: key=orders total=35
[host event #3] counter.ticked_event: key=orders total=40
[host result] tally.record_batch: key=orders count=3 latest_total=40
[host result] counter.get: key=orders total=40
[host summary] events_received=3 last_event_total=40
```

On the **second** client run, the client `host_app` starts a fresh local Runtime session, reconnects to the **still-running** remote Runtime over mutual-TLS 1.3, and advances the remote state `40 → 50 → 75 → 80`:

```text
[host event #1] counter.ticked_event: key=orders total=50
[host event #2] counter.ticked_event: key=orders total=75
[host event #3] counter.ticked_event: key=orders total=80
[host result] tally.record_batch: key=orders count=3 latest_total=80
[host result] counter.get: key=orders total=80
[host summary] events_received=3 last_event_total=80
```

Press `Ctrl-C` (or send `SIGTERM`) in Terminal 1 to shut the remote Runtime down cleanly.

### Running Across Two Separate Machines

To run the two Runtimes across two separate machines (`Machine A` for the client host app and `Machine B` at `<MACHINE_B_IP>` for the remote `counter_module` Runtime):

1. Build `./out/bundle` on each machine (or cross-build via Nix) so `--counter-lib` and `--tally-lib` match each machine's `/nix/store` path and BLAKE3 digest.
2. Run `gen_config remote ... --host <MACHINE_B_IP> --port 19443`, copy `deploy/remote/server/` (`app-config.cbor`, `key.p8` with mode `0600`, `cert.der`, `trust.cbor` with mode `0600`) to `Machine B`, and copy `deploy/remote/client/` to `Machine A`.
3. Ensure TCP port `19443` is reachable on `Machine B`, run `serve_app <MACHINE_B_IP> 19443 .../server/app-config.cbor` on `Machine B`, and run `host_app .../client/app-config.cbor` on `Machine A`. Mutual TLS 1.3 authenticates both Runtimes strictly by their pinned `RuntimeInstanceId` and ML-DSA-65 SPKI keys in `trust.cbor` ([REMOTE.md](REMOTE.md)).

---

## Step 9: Connecting Your Standalone C++20 Host App to a `logosd` Node

Because `remote.facades` speaks the standard `logos.remote.tls-tcp` wire protocol, your standalone C++20 `host_app` can consume modules exported by a full **`logosd`** daemon (`logosd-nim`) without changing a line of C++20 code (see also the [logosd-nim Tutorial](https://github.com/logos-co/logosd-nim/blob/master/docs/TUTORIAL.md)). Here `logosd` takes the place of the provider Runtime of Step 8, on the same machine.

1. **Build `logosd` and `logosctl`**, and describe the node. `logosctl` checks the configuration before it writes it, so the configuration names the two programs that come with `logosd`:
   ```sh
   nix build 'github:logos-co/logosd-nim#logosd' -o out/logosd
   nix build 'github:logos-co/logosd-nim#logosctl' -o out/logosctl
   export PATH="$PWD/out/logosctl/bin:$PATH"
   export LOGOSCTL_SESSION_DIR=/tmp/logos-tutorial-node

   PROGRAMS="$(realpath out/logosd)/libexec/logos-core"
   cat > node.diag <<EOF
   {
     "format": "logos-core-nim.daemon-config.v1",
     "runtime": {
       "runtime_instance_id": "assigned-by-init",
       "module_host": "$PROGRAMS/logos-module-host",
       "remote_program": "$PROGRAMS/logos_remote"
     },
     "policy": {"kind": "capability-authority", "source": "tutorial.node", "recovery": true, "rules": []},
     "remote": {
       "enabled": true,
       "listeners": [
         {
           "address": {"transport": "tls-tcp", "profile": "logos.remote.tls-tcp", "host": "127.0.0.1", "port": 19443},
           "enabled": true,
           "runtime_control_enabled": true
         }
       ]
     }
   }
   EOF
   ```
2. **Create the session**, add `counter_module`, and create the node's ML-DSA-65 credential and its empty trust file. `init` prints the node's `runtime_instance_id`:
   ```sh
   logosctl init --config @node.diag
   logosctl daemon config add-module --instance counter --module counter_module \
     --lib "$(realpath "out/bundle/lib/libcounter_module.${LIB_EXT}")" \
     --contract @contracts/counter_module.cddl --auto-start
   logosctl remote credential new
   logosctl remote trust init
   ```
3. **Generate the app's configuration for this node.** With `--server-id` and `--server-cert`, `gen_config` writes `client/` only: its trust file, its `remote-use` scopes and its facade name the node instead of a generated server. It prints the client's `runtime_instance_id`:
   ```sh
   NODE_ID=...     # printed by logosctl init
   ./out/bundle/bin/gen_config remote \
     --out ./deploy/logosd \
     --state-base /tmp/logos-tutorial-logosd-client \
     --counter-lib "./out/bundle/lib/libcounter_module.${LIB_EXT}" \
     --tally-lib "./out/bundle/lib/libtally_module.${LIB_EXT}" \
     --bridge-rules ./out/bundle/share/bridge-rules \
     --host 127.0.0.1 \
     --port 19443 \
     --server-id "$NODE_ID" \
     --server-cert "$LOGOSCTL_SESSION_DIR/remote/credential/cert.der"
   ```
4. **Let the node trust the app, and grant it `counter_module`.** The rules are those of `server/app-config.cbor` in Step 8: the module publishes its event, and the app's `bridge` and `tally` instances use the route methods and the module's contract:
   ```sh
   CLIENT_ID=...   # printed by gen_config
   CERT=./deploy/logosd/client/cert.der
   logosctl remote trust build-record --runtime "$CLIENT_ID" --profile logos.remote.tls-tcp \
     --revision 1 --anchor "@$CERT" --spki "@$CERT" --out client-record.cbor
   logosctl remote trust anchor add "$CERT"
   logosctl remote trust enroll add @client-record.cbor

   NODE_CONFIG="$LOGOSCTL_SESSION_DIR/daemon-config.cbor"
   logosctl policy add-rule --file "$NODE_CONFIG" --subject-instance counter \
     --scope provider-access --contract @contracts/counter_module.cddl --action publish-event
   logosctl policy add-rule --file "$NODE_CONFIG" \
     --subject-runtime "$CLIENT_ID" --subject-instance bridge,tally --scope runtime-control \
     --method get_self,get_readiness,list_modules,describe_provider,establish_route,renew_route,close_route
   logosctl policy add-rule --file "$NODE_CONFIG" \
     --subject-runtime "$CLIENT_ID" --subject-instance bridge,tally \
     --scope provider-access --contract @contracts/counter_module.cddl \
     --action call,discover,establish-route,renew-route,subscribe-event
   ```
5. **Start the node and export the module.** `module ls` prints the provider ID of `counter`, which starts with `p-`:
   ```sh
   logosctl daemon start --wait-ready
   logosctl module ls
   PROVIDER=p-...  # the provider of instance counter
   logosctl remote export enable --listener 127.0.0.1:19443 --provider "$PROVIDER" --persist
   ```
6. **Run the app twice**, as in Step 8. The totals are the same, `40` and then `80`, because the counter now lives in the node:
   ```sh
   ./out/bundle/bin/host_app ./deploy/logosd/client/app-config.cbor
   ./out/bundle/bin/host_app ./deploy/logosd/client/app-config.cbor
   logosctl daemon stop --wait
   ```

For a node on another machine, put its address in `node.diag` and in `--host`, build this project there for `counter_module`, and copy only the two `cert.der` files between the machines: each private key stays where it was made.
