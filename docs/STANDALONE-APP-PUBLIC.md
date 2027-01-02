# An app that uses a provider for everyone

A node can offer a module to callers that it does not know: a counter, a name service, a chain's public data. This page
builds an app for such a provider, in C++20: nobody enrolls the app at the node, and the app needs no key and no
certificate. In the specifications this is **Open Admission** (RUNTIME §9.3.9, TRANSPORT §8.4.3).

> **It runs on Linux and macOS, and not on Windows.** The app has the remote connection inside its own process
> (`remote.in_process`), and in this version that needs a pair of connected sockets that Windows does not have. So on
> Windows no call of such an app gets through to the provider.

Read [STANDALONE-APP.md](STANDALONE-APP.md) first: this page takes the host program, the bridge and `counter_module` from
there, and explains only what is new. [APP-BRIDGE.md](APP-BRIDGE.md), "A provider for everyone", is the reference for the
two files that the provider and the app exchange.

```text
 your app's process                                        somebody else's node
┌───────────────────────────────────────────────┐         ┌────────────────────────────┐
│ app ── bridge ──▶ relay_module                │   TLS   │ Runtime ──▶ counter_module │
│  ▲                 │ connect_remote, a lease ─┼────────▶│   (exported to everyone)   │
│  └── events ◀──────┘ tries again by itself    │         │                            │
└───────────────────────────────────────────────┘         └────────────────────────────┘
```

**Why a module in between.** A connection to another node waits for the network, is lost, and has to be made again. None
of that belongs on the thread of an app's window. So the app has a module of its own, compiled into the same program. The
module holds the connection, and can always say at once how things stand.

## What a person sees

The network is not always there, and the app says so. The module has four states, and each has its own line in this example.
In an app with a window it is the same four:

| State | When | What the app shows | What the module does |
|---|---|---|---|
| `connecting` | At the start, and at each new try | `connecting; no value yet`, or the last value if there is one | Waits for the answer, for 10 seconds at most |
| `connected` | The provider answers | `connected: 5`, and each change at once | Renews the route in time |
| `waiting` | There was no answer, or the connection was lost | `no connection; the last value was 5; next try in about 2 s` | Tries again after 2, 4, 8 … 60 seconds |
| `refused` | The node answered and takes no such app now | `the provider does not take this app now; …; next try in about 10 s` | Tries again after 10, 20, 40, 60 seconds |

- **The last value stays on the screen,** marked as the last one. Nothing is shown as current that is not.
- **`refused` is not final, and the text must not say that it is.** A node gives a stranger the same answer whether the
  app is forbidden for good or the provider is only not started yet, as in the seconds after the node's own restart. So
  the module goes on trying, and the app does not ask the person to do anything.
- **What a person does while there is no connection fails at once** and says so: `not added: there is no connection`.
  Nothing is kept to be sent later: the person would not know whether it was done.
- **What a person does while the provider does not answer has a third result.** After 10 seconds the app says `nobody can say
  whether 10 was added`. The provider may have done it, and the value that it reports next tells. An app that said "failed"
  here would make people do it twice.

## 1. The project

Make a folder `public/` inside the project of [STANDALONE-APP.md](STANDALONE-APP.md), and copy the provider's module and its
contract. They are used as they are:

```sh
mkdir -p public/contracts public/src && cd public
cp ../contracts/counter_module.cddl contracts/
cp -r ../rust-counter .
```

### What the app asks its module: `contracts/relay_module.cddl`

The state is one value, in the answer to `status` and in the event. `revision` tells two of them apart, because an event may
arrive later than an answer that is newer.

```cddl contracts/relay_module.cddl
; -- metadata --
_module = "relay_module"

; "waiting": there is no connection now, and the next try comes by itself.
; "refused": the provider's Runtime does not take this app now. The module goes on trying, more slowly.
relay.link = "connecting" / "connected" / "waiting" / "refused"

relay.state = {
  revision: uint64,     ; one more with each change: of two, the higher is the newer
  link: relay.link,
  ? total: uint64,      ; the last value that arrived, also while there is no connection
  ? retry_in_s: uint64, ; in "waiting" and "refused"
}

relay.status_request = {}
relay.status_response = {
  state: relay.state,
}

relay.add_request = {
  step: uint64,
}
; "unknown": the provider was asked and did not answer in time. It may have added the number, or not.
relay.outcome = "added" / "not-added" / "unknown"
relay.add_response = {
  outcome: relay.outcome,
  ? total: uint64,      ; in "added"
}

relay.changed_event = {
  state: relay.state,
}
```

The module is told where the provider is by its configuration, so the address is in no source file:

```cddl contracts/relay_config.cddl
; The configuration of relay_module: what `lcn-app-config remote-module` wrote as `endpoint`.
relay_module.config = {
  endpoint: bstr .size (1..4096),
}
```

### The module: `src/relay_impl.cpp`

One thread makes one connection after the other. Each ends in `hold`, which returns when the connection is lost:

```cpp src/relay_impl.cpp
#include "counter_module_client.hpp"
#include "relay_module.hpp"

#include <logos/sdk/consumer.hpp>
#include <logos/sdk/gen/logos_runtime_control.hpp>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace logos::sdk;
using logos::client::CounterModuleClient;
using logos::module::RelayModuleBase;
using std::chrono::seconds;
using std::chrono::steady_clock;
using Lock = std::unique_lock<std::mutex>;

const std::string kKey = "visits";         // the one counter that this app shows
constexpr seconds kFirstWait{2};           // after a loss: 2, 4, 8 ... 60 s
constexpr seconds kFirstWaitRefused{10};   // after a refusal: 10, 20, 40, 60 s
constexpr seconds kLongestWait{60};
constexpr seconds kQuiet{60};              // see hold()
constexpr std::uint64_t kAnswerMs = 10'000;

class RelayModule final : public RelayModuleBase {
public:
    RelayModule(const Services& services, std::vector<std::uint8_t> endpoint)
        : services_(services), set_(RouteSet::create(services)), endpoint_(std::move(endpoint)) {
        state_.link = ::relay::Link::Connecting;
        // connect_remote waits for the network, so it has a thread of its own.
        worker_ = std::thread([this] { run(); });
    }

    void destroy() noexcept override {
        {
            const Lock lock(mu_);
            stopping_ = true;
        }
        wake_.notify_all();
        worker_.join();
        set_.close();
    }

    Result<::relay::Status_response> status(Invocation&, const ::relay::Status_request&) override {
        const Lock lock(mu_);
        ::relay::Status_response out;
        out.state = state_;
        return out;
    }

    // Passed on to the provider, and the app's call waits for the answer, for kAnswer at most. Nothing is kept for later:
    // while there is no connection the app is told so at once.
    Result<::relay::Add_response> add(Invocation&, const ::relay::Add_request& req) override {
        std::optional<RouteLease> lease;
        {
            const Lock lock(mu_);
            lease = lease_;
        }
        ::relay::Add_response out;
        out.outcome = ::relay::Outcome::Not_added;
        if (!lease) return out;
        ::counter::Increment_request inc;
        inc.key = kKey;
        inc.step = req.step;
        auto answer = std::make_shared<std::promise<Result<::counter::Increment_response>>>();
        auto call = CounterModuleClient(*lease).prepare_increment(
            inc, kAnswerMs, [answer](Result<::counter::Increment_response> r) { answer->set_value(std::move(r)); });
        if (!call || !call->submit()) return out;
        const auto done = answer->get_future().get();
        if (done) {
            out.outcome = ::relay::Outcome::Added;
            out.total = done->total;
        } else if (!retry_is_safe(done.error())) {
            out.outcome = ::relay::Outcome::Unknown;  // all but the refusals, which come before the provider runs
        }
        return out;
    }

private:
    // How one connection ended.
    struct End {
        ErrorCode code;
        bool served;  // the app was connected
    };

    // The module's thread: one connection after the other, until the module is destroyed.
    void run() {
        seconds wait{0};
        while (!stopping()) {
            tell(::relay::Link::Connecting, std::nullopt);
            const End end = connection();
            if (stopping()) return;
            // The Runtime there answers a stranger the same where a rule is missing for good and where its provider is
            // only not started yet. So a refusal is no reason to give up, only to ask less often.
            const bool refused = !end.served && end.code == ErrorCode::NotAuthorised;
            if (end.served) wait = seconds{0};
            wait = std::clamp(wait * 2, refused ? kFirstWaitRefused : kFirstWait, kLongestWait);
            tell(refused ? ::relay::Link::Refused : ::relay::Link::Waiting, wait);
            // Up to a quarter more, at random. Otherwise all the apps that lost a provider at the same moment would
            // also come back at the same moment.
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(wait);
            std::uniform_int_distribution<std::int64_t> more(0, ms.count() / 4);
            Lock lock(mu_);
            wake_.wait_for(lock, ms + std::chrono::milliseconds(more(random_)), [this] { return stopping_; });
        }
    }

    // One connection to the provider's Runtime, from connect_remote to its end.
    End connection() {
        auto there = set_.connect_remote(endpoint_, gen::desc_logos_runtime_control::expected_rc_schema_root);
        if (!there) return {there.error().code, false};
        {
            const Lock lock(mu_);
            lost_.reset();
        }

        // Exactly what the provider's rules allow. A list that is left out would ask for everything.
        RouteRequest request = CounterModuleClient::route_request();
        request.access.methods = CounterModuleClient::access(
            {CounterModuleClient::method_root_get, CounterModuleClient::method_root_increment});
        request.access.publish_events = CounterModuleClient::access({CounterModuleClient::event_root_ticked_event});
        request.access.subscribe_events = request.access.publish_events;

        LeaseOptions options;
        options.on_end = [this](ErrorCode code) {
            {
                const Lock lock(mu_);
                if (!lost_) lost_ = code;
            }
            wake_.notify_all();
        };
        auto lease = there->route_set().lease(request, std::move(options));
        if (!lease) return {lease.error().code, false};

        // First the events, then the value: what changes between the two arrives as an event.
        CounterModuleClient counter(*lease);
        auto ticks = counter.subscribe_ticked_event([this](const ::counter::Ticked_event& ev) {
            if (ev.key == kKey) tell(std::nullopt, std::nullopt, ev.total);
        });
        if (!ticks) return {ticks.error().code, false};
        ::counter::Get_request get;
        get.key = kKey;
        const auto now = counter.get(get);
        if (!now) return {now.error().code, false};

        {
            const Lock lock(mu_);
            lease_ = *lease;
        }
        tell(::relay::Link::Connected, std::nullopt, now->total);
        const ErrorCode code = hold(*lease);
        {
            const Lock lock(mu_);
            lease_.reset();
        }
        return {code, true};
        // Here `ticks` ends, then the lease, and then `there`, which gives the connection back.
    }

    // Keeps the connection until it is lost or the module stops. A lease renews at each call. This module may only
    // listen for hours, so it asks once a second whether a renewal is due. And it renews once a minute in any case: the
    // provider ends a connection on which nothing happens (after five minutes, if its operator set nothing else).
    ErrorCode hold(RouteLease& lease) {
        auto renewed = steady_clock::now();
        for (;;) {
            {
                Lock lock(mu_);
                wake_.wait_for(lock, seconds(1), [this] { return stopping_ || lost_.has_value(); });
                if (lost_) return *lost_;
                if (stopping_) return ErrorCode::Cancelled;
            }
            // A failed renewal needs no answer here. When the lease has nothing left, its `on_end` says so.
            if (steady_clock::now() - renewed >= kQuiet) {
                (void)lease.renew_now();
                renewed = steady_clock::now();
            } else {
                (void)lease.renew_if_due();
            }
        }
    }

    bool stopping() {
        const Lock lock(mu_);
        return stopping_;
    }

    // Changes the state and publishes it, never under the lock. A value that is left out stays as it was, but a wait
    // belongs to the state it came with.
    void tell(std::optional<::relay::Link> link, std::optional<seconds> retry,
              std::optional<std::uint64_t> total = std::nullopt) {
        ::relay::Changed_event event;
        {
            const Lock lock(mu_);
            ++state_.revision;
            if (link) {
                state_.link = *link;
                state_.retry_in_s.reset();
                if (retry) state_.retry_in_s = static_cast<std::uint64_t>(retry->count());
            }
            if (total) state_.total = *total;
            event.state = state_;
        }
        (void)publish(services_, event);
    }

    Services services_;
    RouteSet set_;
    const std::vector<std::uint8_t> endpoint_;
    std::minstd_rand random_{std::random_device{}()};
    std::mutex mu_;
    std::condition_variable wake_;
    bool stopping_ = false;
    std::optional<ErrorCode> lost_;     // why the connection of now ended
    std::optional<RouteLease> lease_;   // while connected
    ::relay::State state_;
    std::thread worker_;  // the last member: it uses all the others
};

}  // namespace

namespace logos {
namespace module LOGOS_SDK_HIDDEN {

// The SDK has checked the configuration against its schema already.
::logos::sdk::Result<std::unique_ptr<RelayModuleBase>> create_relay_module(const ::logos::sdk::ModuleInit& init,
                                                                           const ::relay_module::Config& config) {
    return std::unique_ptr<RelayModuleBase>(std::make_unique<RelayModule>(init.services, config.endpoint));
}

}  // namespace module
}  // namespace logos
```

Six things in it are easy to get wrong:

1. **The route asks for exactly what the provider's rules allow.** A request without the two lists asks for the whole
   contract, and is refused when the operator allows less.
2. **First the subscription, then the value.** The other way round, a change between the two would be lost.
3. **A lease over `connect_remote` ends with its connection,** and never connects again. `on_end` is the sign to start
   anew: a new connection, a new lease, a new subscription, and the value read again.
4. **A module that only listens must still say something.** The provider's node ends a connection on which no request and
   no event went by for a while: five minutes, if its operator set nothing else. Hence `renew_now` once a minute.
5. **The wait has a random part.** When a node restarts, all its apps lose it in the same moment.
6. **The call to the provider has a limit,** and only a refusal means that nothing was done. `retry_is_safe` tells the two
   apart.

### The app's configuration: `src/app_config.hpp`

STANDALONE-APP.md writes this file's content with a program of its own (`gen_config`). Here the app makes it in memory at
each start, because its parts are three files that come from elsewhere: the bridge's rules, which are part of the app, what
`lcn-app-config remote-module` wrote (step 3 below), and the id that the app's Runtime got at its first start.

```cpp src/app_config.hpp
// The configuration of this app's Runtime, made in memory at each start (HOST-CONFIG.md). The app has no key: it only
// connects to others, and under Open Admission nobody asks who it is.
#pragma once

#include "config_schemas.hpp"  // generated: the text of the two configuration schemas
#include "lcn_orchestrator.hpp"
#include "relay_module_client.hpp"

#include <logos/sdk/cbor.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace app {

namespace fs = std::filesystem;
namespace cbor = ::logos::sdk::cbor;
using cbor::Value;
using ::logos::client::RelayModuleClient;
using Bytes = std::vector<std::uint8_t>;

// The id of the app's module in this Runtime. The bridge's is in its file. Both stay the same from one version of the app
// to the next, unless a contract or a configuration schema changed.
constexpr std::string_view kRelay = "relay";

inline Bytes read_bytes(const fs::path& file) {
    std::ifstream in(file, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read " + file.string());
    return Bytes(std::istreambuf_iterator<char>(in), {});
}

inline Value text(std::string_view s) { return Value::text(s); }

inline Value map(std::initializer_list<std::pair<std::string_view, Value>> fields) {
    std::vector<cbor::Entry> entries;
    for (const auto& [key, value] : fields) entries.push_back(cbor::Entry{Value::text(key), value});
    return Value::map(std::move(entries));
}

// The policy format's sets: in the order of their encodings, each once.
inline Value set(std::vector<Value> items) {
    std::vector<std::pair<Bytes, Value>> sorted;
    for (auto& item : items) sorted.emplace_back(cbor::encode(item), std::move(item));
    std::sort(sorted.begin(), sorted.end(),
              [](const auto& a, const auto& b) { return cbor::Decoder::compare(a.first, b.first) < 0; });
    std::vector<Value> out;
    for (std::size_t i = 0; i < sorted.size(); ++i) {
        if (i == 0 || sorted[i].first != sorted[i - 1].first) out.push_back(std::move(sorted[i].second));
    }
    return Value::array(std::move(out));
}

inline Value texts(std::initializer_list<std::string_view> names) {
    std::vector<Value> items;
    for (const auto name : names) items.push_back(text(name));
    return set(std::move(items));
}

inline Value allow(Value subject, std::vector<Value> scopes) {
    return map({{"kind", text("allow")}, {"subject", std::move(subject)}, {"scopes", set(std::move(scopes))}});
}

// What a file that lcn-app-config wrote has at `key`.
inline const Value& at(const Value& file, std::string_view key) {
    const Value* value = file.find(key);
    if (value == nullptr) throw std::runtime_error("a file of lcn-app-config has no " + std::string(key));
    return *value;
}

// A file that lcn-app-config wrote (APP-BRIDGE.md).
inline Value read_needs(const fs::path& file, std::string_view format) {
    auto read = cbor::decode(read_bytes(file));
    if (!read) throw std::runtime_error(file.string() + " is no CBOR value");
    if (at(*read, "format").text_view() != format) {
        throw std::runtime_error(file.string() + " is no " + std::string(format));
    }
    return std::move(*read);
}

inline Value commitment(std::initializer_list<std::pair<std::string_view, std::span<const std::uint8_t>>> roots) {
    std::vector<cbor::Entry> entries{
        {text("commitment_model"), text(LOGOS_SCHEMA_COMMITMENT_COMMITMENT_MODEL_LITERAL)},
        {text("hash_profile"), text(LOGOS_SCHEMA_COMMITMENT_HASH_PROFILE_LITERAL)},
        {text("hash_suite"), text(LOGOS_SCHEMA_COMMITMENT_HASH_SUITE_LITERAL)},
    };
    for (const auto& [name, root] : roots) entries.push_back({text(name), Value::bytes(root)});
    return Value::map(std::move(entries));
}

// The declaration of a module's configuration: its schema's text, the name of the schema's root and its commitment.
template <typename Roots>
Value declaration(std::string_view root, std::string_view document, const Roots& roots) {
    return Value::bytes(cbor::encode(map(
        {{"schema", map({{"root", text(root)},
                         {"document", text(document)},
                         {"schema_commitment", commitment({{"schema_root", roots.schema_root},
                                                           {"schema_subtree_root", roots.subtree_root}})}})}})));
}

template <typename Config>
Value encoded(const Config& config) {
    auto bytes = ::logos::sdk::encode(config);
    if (!bytes) throw std::runtime_error("a module's configuration does not encode");
    return Value::bytes(*bytes);
}

// The id of this app's Runtime: made once, and kept with the rest of its state.
inline std::string runtime_id(const fs::path& base) {
    const fs::path file = base / "runtime-id";
    if (fs::exists(file)) {
        const Bytes kept = read_bytes(file);
        return std::string(kept.begin(), kept.end());
    }
    std::random_device random;
    std::uniform_int_distribution<unsigned> byte(0, 255);
    std::string id;
    for (int i = 0; i < 16; ++i) {
        unsigned b = byte(random);
        if (i == 6) b = (b & 0x0fu) | 0x40u;  // a UUID of version 4
        if (i == 8) b = (b & 0x3fu) | 0x80u;
        char hex[3];
        std::snprintf(hex, sizeof(hex), "%02x", b);
        if (i == 4 || i == 6 || i == 8 || i == 10) id += '-';
        id += hex;
    }
    // Written beside the file and renamed: if the app is killed now, the next start must not read half an id.
    const fs::path fresh = base / "runtime-id.new";
    std::ofstream out(fresh, std::ios::trunc);
    out << id;
    out.close();
    if (!out) throw std::runtime_error("cannot write " + fresh.string());
    fs::rename(fresh, file);
    return id;
}

// `bridge_file`: `lcn-app-config bridge`'s output, a part of the app. `relay_file`: `lcn-app-config remote-module`'s.
// `state`: a folder of the app's own.
inline Bytes config(const fs::path& bridge_file, const fs::path& relay_file, const fs::path& state) {
    const Value bridge = read_needs(bridge_file, "logos-core-nim.app-bridge.v1");
    const Value relay = read_needs(relay_file, "logos-core-nim.remote-module.v1");
    if (at(bridge, "core_version").text_view() != at(relay, "core_version").text_view()) {
        throw std::runtime_error("the bridge's rules and the module's are of two versions of logos-core-nim");
    }
    fs::create_directories(state);
    fs::permissions(state, fs::perms::owner_all);
    const fs::path base = fs::canonical(state);

    // The bridge's rules and the module's are generated. By hand: the authority's own, and the orchestrator's one rule,
    // which lets it start the three modules.
    std::vector<Value> rules = at(bridge, "rules").items();
    for (const Value& rule : at(relay, "rules").items()) rules.push_back(rule);
    rules.push_back(allow(map({{"modules", texts({"logos_capability_authority"})}}),
                          {map({{"kind", text("provider-access")},
                                {"contract", text("capability-authority")},
                                {"actions", texts({"publish-event"})},
                                {"access", map({{"publish_events", texts({"observed_change"})}})}})}));
    rules.push_back(allow(
        map({{"instances", texts({"orch"})}}),
        {map({{"kind", text("runtime-control")},
              {"methods", texts({"get_readiness", "get_self", "list_modules", "recover_module", "start_module"})}}),
         map({{"kind", text("module-execution")},
              {"targets", map({{"instances", texts({"ca", kRelay})}})},
              {"actions", texts({"start"})}}),
         at(bridge, "orchestrator_scope")}));

    // Every module of this app is compiled into it.
    const auto built_in = [](std::string_view module) {
        return map({{"strategy", text("direct_static")}, {"binding", text(module)}});
    };

    ::lcn_orchestrator::Config start;
    ::lcn_orchestrator::Target authority;
    authority.module = "logos_capability_authority";
    authority.instance = "ca";
    start.authority = authority;
    const Value& own = at(bridge, "orchestrator_default");
    start.defaults.emplace();
    for (const auto& [module, instance] : std::initializer_list<std::pair<std::string_view, std::string_view>>{
             {"relay_module", kRelay}, {own.find("module")->text_view(), own.find("instance")->text_view()}}) {
        ::lcn_orchestrator::Default entry;
        entry.module = std::string(module);
        entry.instance = std::string(instance);
        start.defaults->push_back(std::move(entry));
    }

    ::relay_module::Config endpoint;
    const auto bytes = at(relay, "endpoint").data();
    endpoint.endpoint.assign(bytes.begin(), bytes.end());

    namespace orch_gen = ::logos::sdk::gen::desc_lcn_orchestrator;
    namespace relay_gen = ::logos::sdk::gen::desc_relay_module;
    return cbor::encode(map({
        {"core_version", at(bridge, "core_version")},
        {"runtime", map({{"work_dir", text((base / "work").string())},
                         {"state_root", text((base / "state").string())},
                         {"store_dir", text((base / "store").string())},
                         {"runtime_instance_id", text(runtime_id(base))}})},
        {"policy", map({{"kind", text("capability-authority")},
                        {"authority", text("ca")},
                        {"policy", map({{"format", text("logos-core-nim.authority-policy.v1")},
                                        {"source", text("public_app")},
                                        {"decision_validity_ms", Value::uint(600'000u)},
                                        {"rules", set(std::move(rules))}})}})},
        {"orchestration", text("orch")},
        {"builtin_orchestrator", Value::boolean(true)},
        {"modules",
         Value::array({
             map({{"instance", text("orch")},
                  {"module", text("lcn_orchestrator")},
                  {"implementation", built_in("lcn_orchestrator")},
                  {"state_assignment", text("orch")},
                  {"configuration",
                   declaration("lcn_orchestrator.config", schemas::kOrchestrator, orch_gen::configuration_roots)},
                  {"provisioned_configuration", encoded(start)}}),
             map({{"instance", text("ca")},
                  {"module", text("logos_capability_authority")},
                  {"implementation", built_in("logos_capability_authority")},
                  {"state_assignment", text("ca")}}),
             at(bridge, "module"),
             map({{"instance", text(kRelay)},
                  {"module", text("relay_module")},
                  {"implementation", built_in("relay_module")},
                  {"primary_contract", commitment({{"schema_root", RelayModuleClient::contract_root}})},
                  {"state_assignment", text(kRelay)},
                  {"configuration",
                   declaration("relay_module.config", schemas::kRelay, relay_gen::configuration_roots)},
                  {"provisioned_configuration", encoded(endpoint)}}),
         })},
        // No key and no certificate: `in_process` is there and empty.
        {"remote", map({{"in_process", map({})}, {"snapshot", at(relay, "snapshot")}})},
    }));
}

}  // namespace app
```

`"in_process": {}` is what makes this an app without a key: remote is on, and there is neither `key_file` nor a
certificate ([HOST-CONFIG.md](HOST-CONFIG.md), `remote`). Such an app can connect to providers for everyone and to nothing
else.

### The app: `src/public_app.cpp`

```cpp src/public_app.cpp
// public_app BRIDGE_FILE RELAY_FILE STATE_DIR: shows the counter of a provider that is there for everyone, and adds each
// number that you type to it.
#include "app_bridge_host.hpp"  // generated: logos::host::AppBridge
#include "app_config.hpp"
#include "relay_module_static.h"  // generated: the module that is compiled in

#include <logos_runtime.h>

#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

namespace {

using logos::host::AppBridge;

// One whole line to stdout, from any thread.
template <typename... Parts>
void say(const Parts&... parts) {
    static std::mutex mu;
    const std::lock_guard<std::mutex> lock(mu);
    (std::cout << ... << parts) << std::endl;
}

bool worked(const char* step, logos_result_t r) {
    if (r.code == LOGOS_OK) return true;
    std::cerr << step << ": " << (r.message != nullptr ? r.message : "failed") << "\n";
    return false;
}

// What the person sees. In an app with a window this is its state, and `show` runs on the window's thread.
class Screen {
public:
    void show(const relay::State& s) {
        const std::lock_guard<std::mutex> lock(mu_);
        // Two events can overtake each other on their way here.
        if (shown_ && s.revision <= *shown_) return;
        shown_ = s.revision;
        const std::string last = s.total ? "the last value was " + std::to_string(*s.total) : "no value yet";
        const std::string next = "next try in about " + std::to_string(s.retry_in_s.value_or(0)) + " s";
        switch (s.link) {
            case relay::Link::Connecting: say("[app] connecting; ", last); break;
            case relay::Link::Connected: say("[app] connected: ", s.total.value_or(0)); break;
            case relay::Link::Waiting: say("[app] no connection; ", last, "; ", next); break;
            case relay::Link::Refused: say("[app] the provider does not take this app now; ", last, "; ", next); break;
        }
    }

private:
    std::mutex mu_;
    std::optional<std::uint64_t> shown_;
};

int run(AppBridge& app, Screen& screen, std::optional<logos::sdk::Subscription>& changes) {
    // Until the app's own module runs. That says nothing of the provider, which may be away for hours.
    if (auto ready = app.wait_ready(std::chrono::seconds(15)); !ready) {
        std::cerr << "public_app: " << ready.error().message.value_or("the module did not start") << "\n";
        return 1;
    }
    auto sub = app.relay().subscribe_changed_event([&screen](const relay::Changed_event& e) { screen.show(e.state); });
    if (!sub) return 1;
    changes = std::move(*sub);
    if (auto now = app.relay().status({})) screen.show(now->state);

    for (std::string line; std::getline(std::cin, line);) {
        relay::Add_request add;
        add.step = std::strtoull(line.c_str(), nullptr, 10);
        if (add.step == 0) continue;
        const auto done = app.relay().add(add);
        if (!done || done->outcome == relay::Outcome::Unknown) {
            say("[app] nobody can say whether ", add.step, " was added: the provider did not answer");
        } else if (done->outcome == relay::Outcome::Added) {
            say("[app] added ", add.step, ", which makes ", done->total.value_or(0));
        } else {
            say("[app] not added: there is no connection");
        }
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 4) {
        std::cerr << "Usage: " << argv[0] << " BRIDGE_FILE RELAY_FILE STATE_DIR\n";
        return 2;
    }
    app::Bytes bytes;
    try {
        bytes = app::config(argv[1], argv[2], argv[3]);
    } catch (const std::exception& e) {
        std::cerr << "public_app: " << e.what() << "\n";
        return 1;
    }

    Screen screen;
    std::optional<logos::sdk::Subscription> changes;
    auto bridge = AppBridge::create({});
    if (!bridge) return 1;

    // The Runtime, in the order that the tutorial explains (STANDALONE-APP.md, Step 4).
    std::signal(SIGPIPE, SIG_IGN);
    logos_runtime_config_t config{
        .abi_version = LOGOS_RUNTIME_HOST_ABI_VERSION,
        .struct_size = sizeof(config),
        .configuration_format = LCN_RUNTIME_CONFIG_FORMAT_APP_V1,
        .configuration = bytes.data(),
        .configuration_len = bytes.size(),
    };
    logos_runtime_t* runtime = nullptr;
    if (!worked("create", logos_runtime_create(&config, &runtime))) return 1;
    int code = 1;
    if (worked("register app_bridge", logos_runtime_register_binding(runtime, &(*bridge)->binding())) &&
        worked("register relay_module", logos_runtime_register_binding(runtime, &lcn_relay_module_static_binding)) &&
        worked("start", logos_runtime_start(runtime))) {
        code = run(**bridge, screen, changes);
    }
    const bool asked = worked("shutdown", logos_runtime_request_shutdown(runtime));
    if (!worked("wait for the shutdown", logos_runtime_wait_for_shutdown(runtime))) {
        std::cout.flush();
        std::_Exit(1);  // something still runs that nobody can end: let go of nothing
    }
    changes.reset();
    return worked("destroy", logos_runtime_destroy(runtime)) && asked ? code : 1;
}
```

`wait_ready` waits for the app's own module and not for the provider. So the app is there at once, also without a network.
This app may wait in `add`, since it has nothing else to do. An app with a window makes that call with `calls()` instead, which
returns at once ([STANDALONE-APP.md](STANDALONE-APP.md), "An application with a window").

### The build: `flake.nix`

```nix flake.nix
{
  description = "An app that uses a provider for everyone, through a module of its own";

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
    in
    {
      packages = lib.genAttrs [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ] (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
          ext = pkgs.stdenv.hostPlatform.extensions.sharedLibrary;
          cxxStdenv = if isDarwin then pkgs.llvmPackages_21.stdenv else pkgs.gcc15Stdenv;
          symbols = if isDarwin then "exp" else "map";

          lcnCommon = logos-sdk-common.packages.${system}.lcn-common;
          logosSdkGen = logos-sdk-rust.packages.${system}.logos-sdk-gen;
          logosSdkCpp = logos-sdk-cpp.packages.${system}.logos-sdk-cpp;
          lcnAppConfig = logos-core-nim.packages.${system}.lcn-app-config;

          # 1. The Runtime as a library, with remote inside the app's own process (-d:lcnInProcessRemote).
          t = logos-sdk-nim.lib.forSystem system;
          liblogosRuntime = (t.mkNimDerivation {
            inherit (t) nim;
            deps =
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
          }) {
            pname = "liblogos-runtime-inproc";
            version = "0.7.0";
            src = logos-core-nim;
            buildPhase = ''
              runHook preBuild
              mkdir -p build/lib
              nim c --mm:orc --app:lib --nimMainPrefix:liblogos_runtime \
                -d:noSignalHandler -d:lcnInProcessRemote -d:release \
                ${lib.optionalString isDarwin "--passL:-Wl,-install_name,@rpath/liblogos_runtime${ext}"} \
                -o:build/lib/liblogos_runtime${ext} src/liblogos_runtime.nim
              runHook postBuild
            '';
            installPhase = "install -Dm755 build/lib/liblogos_runtime${ext} $out/lib/liblogos_runtime${ext}";
          };

          # 2. What is generated from the contracts.
          generated =
            pkgs.runCommand "public-generated"
              {
                nativeBuildInputs = [
                  lcnCommon
                  logosSdkGen
                  logosSdkCpp
                ];
              }
              ''
                mkdir -p $out/desc $out/rust $out/cpp
                # The provider's module says that it also takes callers that no Runtime vouches for.
                lcn-common describe --out:$out/desc --accepts-admission-reference ${./contracts/counter_module.cddl}
                lcn-common describe --out:$out/desc ${./contracts/relay_module.cddl} \
                  --configuration:${./contracts/relay_config.cddl} --configuration-root:relay_module.config
                lcn-common describe --out:$out/desc --module:lcn_orchestrator \
                  --configuration:${logos-core-nim}/src/logos_core/orchestration/config.cddl \
                  --configuration-root:lcn_orchestrator.config

                logos-sdk-gen render --out $out/rust $out/desc/counter_module.lcnbd

                cp $out/desc/*_types.h $out/cpp/
                lcn-common logos-types --out:$out/cpp
                for m in counter_module relay_module lcn_orchestrator; do
                  logos-cpp-gen render $out/desc/$m.lcnbd --out:$out/cpp
                done
                logos-cpp-gen client $out/desc/counter_module.lcnbd --out:$out/cpp
                logos-cpp-gen client $out/desc/relay_module.lcnbd --out:$out/cpp
                lcn-common static-table --module:relay_module --out:$out/cpp $out/cpp/relay_module.${symbols}

                text() { printf 'inline constexpr std::string_view %s = R"cddl(' "$1"; cat "$2"; echo ')cddl";'; }
                {
                  echo '#pragma once'
                  echo '#include <string_view>'
                  echo 'namespace app::schemas {'
                  text kOrchestrator ${logos-core-nim}/src/logos_core/orchestration/config.cddl
                  text kRelay ${./contracts/relay_config.cddl}
                  echo '}'
                } > $out/cpp/config_schemas.hpp
              '';

          # 3. The provider's module, in Rust: the tutorial's, described for everyone.
          counterModule = logos-sdk-rust.lib.mkLogosRustModule {
            inherit system;
            pname = "counter-module";
            src = pkgs.runCommand "rust-counter-src" { } ''
              mkdir -p $out/src/generated
              cp ${./rust-counter/Cargo.toml} $out/Cargo.toml
              cp ${./rust-counter/Cargo.lock} $out/Cargo.lock
              cp ${./rust-counter/src/lib.rs} $out/src/lib.rs
              cp ${generated}/rust/* $out/src/generated/
              cp -r ${logos-sdk-rust} $out/logos-sdk-rust
            '';
            moduleName = "counter_module";
            exportsFile = "${generated}/rust/counter_module.${if isDarwin then "exports" else "map"}";
            descFile = "${generated}/desc/counter_module.lcnbd";
            placement = "direct";
            lintSrcDir = "src";
          };

          # 4. The app's bridge: the app calls its own module and nothing else.
          appBridge = logos-sdk-cpp.lib.mkLogosCppHostBridge {
            inherit system;
            moduleName = "app_bridge";
            bindings.relay.description = "${generated}/desc/relay_module.lcnbd";
          };

          # 5. The app, one program with both of its modules in it.
          publicApp = cxxStdenv.mkDerivation {
            pname = "public-app";
            version = "0.1.0";
            src = ./src;
            nativeBuildInputs = [ lcnAppConfig ];
            buildPhase = ''
              runHook preBuild
              cc -std=c11 -O2 -Wall -Wextra -Werror -I${appBridge}/include -c ${appBridge}/src/*.c -o bridge_static.o
              cc -std=c11 -O2 -Wall -Wextra -Werror -I${appBridge}/include -I${generated}/cpp \
                -c ${generated}/cpp/relay_module_static.c -o relay_static.o
              c++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -pthread \
                -I${logosSdkCpp}/include -I${appBridge}/include -I${generated}/cpp \
                public_app.cpp relay_impl.cpp ${generated}/cpp/relay_module_module.cpp ${appBridge}/src/*.cpp \
                bridge_static.o relay_static.o \
                -L${liblogosRuntime}/lib -llogos_runtime -Wl,-rpath,${liblogosRuntime}/lib -o public_app
              lcn-app-config bridge ${appBridge}/app_bridge.bridge --instance:bridge --local:relay=relay --out:app-bridge.cbor
              runHook postBuild
            '';
            installPhase = ''
              install -Dm755 public_app $out/bin/public_app
              install -Dm644 app-bridge.cbor $out/share/app-bridge.cbor
            '';
          };
        in
        {
          inherit generated;
          counter-module = counterModule;
          public-app = publicApp;
          liblogos-runtime = liblogosRuntime;
          default = pkgs.runCommand "public-provider-example" { } ''
            mkdir -p $out/bin $out/lib $out/share
            ln -s ${publicApp}/bin/public_app ${lcnAppConfig}/bin/lcn-app-config $out/bin/
            ln -s ${counterModule}/lib/libcounter_module${ext} $out/lib/
            ln -s ${publicApp}/share/app-bridge.cbor ${generated}/desc/counter_module.lcnbd $out/share/
          '';
        }
      );
    };
}
```

Against the flake of STANDALONE-APP.md two things are new: `--accepts-admission-reference`, with which the provider's module
says that it takes callers that no Runtime vouches for (INTERFACE §2.6), and `relay_module`, whose sources and
`lcn-common static-table` output are compiled into the app.

```sh
nix build . -o out
export PATH="$PWD/out/bin:$PATH"
```

## 2. The node with the provider

This is what the provider's operator does, here on the same machine, in the folder `public/`. First the daemon and its
command, as in Step 9 of STANDALONE-APP.md:

```sh
nix build 'github:logos-co/logosd-nim#logosd' -o out-logosd
nix build 'github:logos-co/logosd-nim#logosctl' -o out-logosctl
```

Open Admission needs two listeners: one for Runtime Control, and one through which the provider is reached. Both have the
profile `logos.remote.open.tls-tcp`.

```sh
export PATH="$PWD/out/bin:$PWD/out-logosd/bin:$PWD/out-logosctl/bin:$PATH"
export LOGOSCTL_SESSION_DIR=/tmp/logos-public-node
case "$(uname -s)" in Darwin) LIB_EXT=dylib ;; *) LIB_EXT=so ;; esac
PROGRAMS="$(realpath out-logosd)/libexec/logos-core"
listener() { # PORT RUNTIME_CONTROL
  echo '{"address": {"transport": "tls-tcp", "profile": "logos.remote.open.tls-tcp", "host": "127.0.0.1", "port": '"$1"'},
         "enabled": true, "runtime_control_enabled": '"$2"'}'
}
cat > node.diag <<EOF
{
  "format": "logos-core-nim.daemon-config.v1",
  "runtime": {
    "runtime_instance_id": "assigned-by-init",
    "module_host": "$PROGRAMS/logos-module-host",
    "remote_program": "$PROGRAMS/logos_remote"
  },
  "policy": {"kind": "capability-authority", "source": "public.node", "recovery": true, "rules": []},
  "remote": {"enabled": true, "listeners": [$(listener 19444 true), $(listener 19445 false)]}
}
EOF
logosctl init --config @node.diag
logosctl daemon config add-module --instance counter --module counter_module \
  --lib "$(realpath "out/lib/libcounter_module.$LIB_EXT")" --contract @contracts/counter_module.cddl --auto-start
logosctl remote credential new --profile open-tls-tcp
logosctl remote trust init

logosctl policy add-rule --file "$LOGOSCTL_SESSION_DIR/daemon-config.cbor" \
  --subject-instance logosctl --scope runtime-control --method set_provider_export
logosctl daemon start --wait-ready
logosctl module ls
```

`module ls` shows the id of the provider, which begins with `p-`. Now the operator offers it to everyone:

```sh
NODE_ID=...      # printed by logosctl init
PROVIDER=p-...   # the provider of instance counter
lcn-app-config public-provider out/share/counter_module.lcnbd \
  --runtime:"$NODE_ID" --instance:counter --provider:"$PROVIDER" \
  --control:127.0.0.1:19444 --listener:127.0.0.1:19445 \
  --certificate:"$LOGOSCTL_SESSION_DIR/remote/credential/cert.der" \
  --out:counter.provider --rules:rules
for rule in rules/*.cbor; do logosctl policy add-rule "@$rule"; done
logosctl remote export enable 127.0.0.1:19445 "$PROVIDER" --profile logos.remote.open.tls-tcp --persist
```

- `lcn-app-config public-provider` writes `counter.provider`, **the file to give to everyone who writes an app**, and in
  `rules/` the rules that the node needs for it: everyone may call `get` and `increment` of this one provider and hear its
  event, and nothing else ([APP-BRIDGE.md](APP-BRIDGE.md)).
- The rule for `logosctl` before the start is the operator's own word that this node may offer something to strangers at
  all. Without it `remote export enable` is refused, and it can be given only while the daemon is stopped.
- For other machines, put the node's own address into `node.diag` and into the two options, and open both ports.

## 3. The app

`lcn-app-config remote-module` makes the module's part from the provider's file. `relay` is the instance's id,
`kRelay` in `app_config.hpp`. The file has nothing secret, and the app needs nothing else:

```sh
lcn-app-config remote-module counter.provider --instance:relay --out:relay.cbor
public_app out/share/app-bridge.cbor relay.cbor /tmp/logos-public-app
```

```text
[app] connected: 0
```

A line `[app] connecting; no value yet` before it means that the answer took a moment. What `lcn_orchestrator` says goes to
standard error.

Type `5` and Enter, and then `2`:

```text
5
[app] added 5, which makes 5
[app] connected: 5
2
[app] added 2, which makes 7
[app] connected: 7
```

The line `connected` comes from the provider's event, as it would for a change by somebody else's app. So it may also come
before the answer. Start a second app with another folder in place of `/tmp/logos-public-app`, and each shows what the other
adds.

## 4. When the provider is away

Leave the app running, and in the operator's shell:

```sh
logosctl daemon stop --wait
```

```text
[app] no connection; the last value was 7; next try in about 2 s
[app] connecting; the last value was 7
[app] no connection; the last value was 7; next try in about 4 s
```

Type `1` now, and it says `[app] not added: there is no connection`. Then start the node again:

```sh
logosctl daemon start --wait-ready
```

The app finds it at its next try, after a minute or so at most, and shows `connected: 0`. This small `counter_module` keeps
its numbers in memory, so the node's restart set it back, and the app shows what is true now. Between the two there may be one
line with `the provider does not take this app now`. The node listens before its module runs, and until then it answers like
that.

The operator can also take the offer back:

```sh
logosctl remote export disable 127.0.0.1:19445 "$PROVIDER" --profile logos.remote.open.tls-tcp
```

```text
[app] no connection; the last value was 0; next try in about 2 s
[app] connecting; the last value was 0
[app] the provider does not take this app now; the last value was 0; next try in about 10 s
```

First the app only hears that its connection ended, and the next try tells it more. With `enable` in place of `disable` the
app comes back by itself.

Close the app with the end of its input (Ctrl-D). That takes no time in any of the four states, also while it waits for an
address that says nothing: the Runtime ends the module's `connect_remote` when it stops the module.

What the module was told in each case, and with which code, is in [APP-BRIDGE.md](APP-BRIDGE.md), "What the module is told
while the provider is away".

## 5. An app without a key, and one that gets a key later

Nobody asks this app who it is, and it could not say: under Open Admission the connecting side shows no certificate. What
follows from that:

- **The provider cannot tell its callers apart,** not by name and not whether two calls come from the same app. A module
  that is offered this way treats every caller as a stranger, and its operator sets limits for all of them together.
- **The app knows the provider.** Its Runtime checks the node's certificate against the one in `counter.provider`.
- **What needs a key is refused, and the error says so:** a listener of the app's own, a facade, and `connect_remote` to an
  address of the profile `logos.remote.tls-tcp`.
- **The app can get a key later.** Give `key_file` and the certificate in `remote.in_process` at some start. The Runtime's
  id, the store and the modules' state stay, and the providers for everyone are used as before. Only the nodes that shall
  know the app then have to enroll it ([STANDALONE-APP.md](STANDALONE-APP.md), Step 8).

## 6. Before you ship it

- **Give out `counter.provider` like source code.** It has nothing secret, and nothing signs it. Who can change it can send
  your users to another node.
- **The app's file is made at build time** from it. When the node's address or certificate changes, the app needs a new one.
  [APP-BRIDGE.md](APP-BRIDGE.md), "When to make them again", has the cases, and what to do when the app moves to another
  provider (`--former`).
- **The next version of your app starts on the state of this one.** If you changed `relay_module.cddl` by then, give both
  instances new ids: `kRelay` in `app_config.hpp`, `--instance` of `remote-module`, and `--instance` and `--local` in
  `flake.nix`, for example `relay-2` and `bridge-2`. After a change of `relay_config.cddl` it is `relay-2` alone. Without that
  the new version says `the bridge's module is not running` on each device that had the old one, and never on yours if you
  always start with an empty folder ([APP-BRIDGE.md](APP-BRIDGE.md), "The next version of an app").
- **More than one provider:** one `relay_module` instance for each is the simplest way. All their anchors and records go
  into one snapshot, which the app then makes itself.
- **Windows:** see the top of this page.
