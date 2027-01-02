# An app's bridge module, and a module that uses a public provider: rules and entries

An application that contains the Runtime ([HOST-CONFIG.md](HOST-CONFIG.md)) calls other modules through a
module of its own, its **bridge**. The Host Embedding API starts and stops the Runtime, and nothing more: a
call, a subscription and a route belong to a module. The bridge is a `direct_static` module built into the app.

Two things about a bridge must name exactly the same methods and events: its code, which asks for a route, and
the authority policy, which allows it. A difference between them gives no useful error. The route is refused,
or it opens and each call is refused, or everything answers OK and no event ever arrives. So both are made
from one file:

| File | Made by | Read by |
|---|---|---|
| `MODULE.bridge` (`logos-host-bridge`) | `lcn-common bridge`, from the providers' `.lcnbd` descriptions | the SDK's generator, for the code, and `lcn-app-config` |
| the rules file (`logos-core-nim.app-bridge.v1`) | `lcn-app-config bridge` | the app's own configuration generator |
| a provider file (`logos-core-nim.app-provider.v1`) | `lcn-app-config provider`, on the provider's side | `lcn-app-config bridge`, for a provider on another Runtime |

This page is the part of this repository: the two formats of `lcn-app-config`, where each value goes, and what
the rules do not cover (DECISIONS G1422 to G1424). An app written in Nim calls the same functions, in
`logos_core/orchestration/bridgeneeds` and, for a public provider, `logos_core/orchestration/remoteneeds`.

## A provider in the app's own Runtime

```bash
lcn-app-config bridge app_bridge.bridge --instance:bridge --local:counter=counter-1 --out:app-bridge.cbor
```

`--instance` is the instance id the bridge will have. Each binding of the file takes one `--local:ALIAS=INSTANCE`,
the instance id of its provider. The output has a value for each of these places in `lcn.app_config`:

| Value | Where it goes |
|---|---|
| `core_version` | `core_version`. `logos_runtime_create` then refuses the configuration if the library is another version than the one the rules were made for |
| `module` | One more entry of `modules`. Its `binding` is the module's name, the id to register the bridge's symbols under |
| `rules` | `policy.policy.rules`, together with the app's own. The array stays sorted by encoding, without duplicates ([AUTHORITY-POLICY.md](AUTHORITY-POLICY.md)) |
| `orchestrator_default` | `defaults` in the value of the reference orchestration module (`lcn_orchestrator.config`), after its providers' |
| `orchestrator_scope` | One more scope of the app's allow rule for its orchestrator, sorted likewise. It is no rule of its own, because the authority covers a start and the permissions it needs from one rule only |
| `facades` | With a provider behind a facade: the `target` of the entry of `remote.facades` that has this `module` |

`core_revision` is for people. Nothing compares it.

**With a permission profile selected**, the bridge needs `logos-core-nim.host-ambient` as every direct module
does ([PERMISSIONS.md](PERMISSIONS.md)). Whether an app selects a profile is its own decision, so the output
does not have that scope: add it to the same orchestrator rule.

### What the rules allow

For one binding, with contract C, methods M, events E and provider P, the bridge gets, in one rule:

1. the Runtime Control methods `establish_route`, `renew_route` and `close_route`, and those named with
   `lcn-common bridge --runtime-control`;
2. `establish-route` and `renew-route` of C on P, with the lists M, E and E. This is exactly what the bridge's
   class asks for. An empty list allows none, and a list left out would allow any;
3. `call` of C on P, with M;
4. `subscribe-event` of C on P, with E;
5. `discover` of C, for no provider by name.

A second rule denies the bridge every Runtime Control event. And P gets a rule of its own: `publish-event` of C
with E.

- **2, 3 and 4 are three scopes.** The authority compares every list of a request. A call names only a method, so
  a scope that also has event lists refuses it.
- **Without 5,** a provider that does not exist yet looks the same as one that is forbidden: `NOT_AUTHORISED` at
  once, and not `NOT_READY`, after which an app would wait.
- **The deny is there** because an allow of Runtime Control methods covers the events too, about every module, and
  no allow can say "and no event" ([AUTHORITY-POLICY.md](AUTHORITY-POLICY.md)). A deny wins over every allow. So if
  the app's own code in the bridge is to observe a Runtime Control event, give this rule an `events` list of those
  it must not see. Without the rule it sees all.
- **Without P's rule** every call answers OK, the subscription too, and no event arrives. Neither side sees an
  error. C is the *route's* contract here: if the provider's own is a later one that extends it, a rule with the
  provider's contract allows nothing for this bridge.
- **An interface of the provider is a binding of its own.** A route to a module's contract does not carry the
  interfaces that the contract implements (DECISIONS G1425), so an app that uses one binds the interface's
  description too, with the same provider: `--local:relay=relay-1 --local:pulse=relay-1`.
- **One contract has one provider** in this version of the format. An app that uses one interface at two modules can
  bind it for one of them only.

## A provider behind a facade

A provider on another Runtime is reached through an entry of the app's `remote.facades`. Two authorities decide,
the app's and the provider's, so two operators must agree, and an address must be the same on both sides, byte
for byte, its `profile` and `server_name` included. So nobody types one:

1. **On the provider's side**, from that Runtime's own configuration:

   ```bash
   lcn-app-config provider server.cbor --instance:ledger-1 --out:ledger.provider
   ```

   The file has the Runtime's id, the instance with its module's name, and two addresses: the listener of its Runtime
   Control, and the listener the instance is exported through. With one enabled listener both are that one. With
   several, name them with `--listener:HOST:PORT` and `--control:HOST:PORT`: a configuration cannot say which one an
   instance will be exported through, since its provider id exists only once the Runtime runs.

2. **On the app's side**, with the module name of the facade's entry and that file:

   ```bash
   lcn-app-config bridge app_bridge.bridge --instance:bridge --runtime:APP_RUNTIME_ID \
     --facade:ledger=ledger_module,ledger.provider --out:app-bridge.cbor
   ```

   The bridge's rule then names the provider by the facade's *module*, the one name the app's Runtime has for it,
   and has a `remote-use` scope for each of the two addresses. If the listener's is missing, the route opens and
   its handle is refused. The facade's own `target` must have the same address as the rule, so it is in the
   output too, as `facades`.

3. **Back on the provider's side**, its operator adds the rules that the program prints, also in the output as
   `operators`. Their subject is the bridge, by the app's Runtime and its instance; that of `publish-event` is the
   provider. One of them is the deny of Runtime Control events, as in the app's own policy. Here it matters most: the
   app's deny does not reach the provider's Runtime, and without this one the bridge can observe every module there.
   The two rules in `optional` are not needed for a call. They are for requests that the app's Runtime makes by itself:

   - `describe_provider`, for the bridge's own providers alone: what each of them offers.
   - `list_modules` shows the app **every module** of the provider's Runtime, because a list cannot be limited
     ([AUTHORITY-POLICY.md](AUTHORITY-POLICY.md)). Without it, a provider that has a new id stays `NOT_READY` for the
     app until the app's Runtime starts again. A provider keeps its id when its Runtime restarts. It gets a new one if
     that Runtime's stored state is lost, or if the instance is made again.

   Leave out a rule that the policy already has: two bridges that use one provider's events ask for the same rule
   P, and a policy that has a rule twice does not load.

**Know this about the module's name:** a rule that names the provider by the facade's module holds for every
provider of that module in the app's Runtime. If the app also has an instance of it, the bridge may use that one too.
The name is the app's own choice, and one that no module of the app has avoids this. The entry's `target` then needs
a `module`, the module's name on the other Runtime. The program puts it there when the provider's configuration has
the instance. Otherwise it prints a note, and you add the name by hand.

**What these rules do not cover:**

- *Another listener.* If the provider's operator adds, removes or changes one, make the provider file again and
  the rules after it. A route may use a listener the app has no rule for, and the app is then refused.
- *A listener that was disabled while the Runtime ran.* It stays disabled after a restart, and the configuration
  still has it as enabled. The program reads only the configuration, so it can write such a listener into the file.
- *A provider that the other Runtime only passes on*, a facade of its own. The app would need `remote-use` for
  the third Runtime, and that one's operator a rule for the app.
- *Open Admission.* `lcn-common bridge` knows the reach `open-admission`, and this version makes no rules for it. A
  module of the app's own can use such a provider, and the next section has its rules.

## A provider for everyone

A Runtime can offer a provider to callers that it does not know: **Open Admission** (RUNTIME §9.3.9). Nobody enrolls
the app there, and the app needs no key ([HOST-CONFIG.md](HOST-CONFIG.md), `remote`). The connection is made by a module
of the app with `connect_remote`, and never by the bridge: it waits for the network, which a call from an app's window
must not do. So the app calls its own module over its bridge, and that module uses the provider.
[STANDALONE-APP-PUBLIC.md](STANDALONE-APP-PUBLIC.md) is such an app, whole.

Two files again, so that nobody types an address or a key twice (DECISIONS G1539, G1542):

| File | Made by | Read by |
|---|---|---|
| a public provider's file (`logos-core-nim.public-provider.v1`) | `lcn-app-config public-provider`, by the provider's operator | `lcn-app-config remote-module`, by everyone who writes an app for it |
| the module's file (`logos-core-nim.remote-module.v1`) | `lcn-app-config remote-module` | the app's own configuration generator |

1. **On the provider's side.** The operator of any Runtime can do this; the reference daemon has each value.

   ```bash
   lcn-app-config public-provider counter_module.lcnbd --runtime:RUNTIME_ID --instance:counter-1 --provider:PROVIDER_ID \
     --control:node.example:7443 --listener:node.example:7444 --certificate:cert.der \
     --out:counter.provider --rules:rules
   ```

   It writes the file for everyone, and prints the rules for that Runtime's own policy. Their subject is `admission`:
   every caller that comes in this way. They allow points 1 to 4 above, for the contract's methods and events or for
   those of `--methods` and `--events`, and the `admission` of this one export. They have no `discover`: an admission
   names its provider, so there is nothing to discover, and every answer is the same without it. `--rules` writes each
   rule to a file of its own too. What the program refuses, no app could use: a module that was not described with
   `--accepts-admission-reference`, or a certificate that an app's Runtime would not accept.

   The file has nothing secret, and nothing signs it: who can change it can send an app's users to another Runtime.
   Give it out, and fetch it, as you do source code.

2. **On the app's side**, from that file:

   ```bash
   lcn-app-config remote-module counter.provider --instance:relay-1 --out:relay.cbor
   ```

   | Value | Where it goes |
   |---|---|
   | `core_version` | `core_version`, as the bridge's |
   | `rules` | `policy.policy.rules`. One rule: the module may use that Runtime, for that provider |
   | `snapshot` | `remote.snapshot`. `remote.in_process` beside it is `{}` |
   | `endpoint` | The module's own configuration. It gives these bytes to `connect_remote` |

**One `remote-use` scope, not two.** Its `address` is the listener of Runtime Control, and its `admission` names the
provider with the listener that it is exported through. For an enrolled Runtime there is one scope for each address
(above). Here two scopes without an `admission` do not even load. The endpoint is the same value, and the authority
compares the two byte for byte.

**What the module is told while the provider is away.** No file is wrong in any of these, and the same one works again:

| State of the provider | The module's call | Code |
|---|---|---|
| It is stopped, and its Runtime runs | `establish_route` | `NOT_READY` |
| Its Runtime is gone, or the network is | `connect_remote` | `TRANSPORT_ERROR` |
| Its Runtime is back and has not started or exported it yet | `connect_remote` | `NOT_AUTHORISED` |

The last is also the answer where a rule is missing for good. The Runtime does not tell a stranger which of them it is, so
a module goes on trying after it too, only more slowly.

**When to make them again.** The app is refused after one of these, until it has the new file:

- an address or the certificate changes. With another certificate the operator gives a higher `--revision`, since an
  app's Runtime refuses a changed snapshot that has the old one. A Runtime has one certificate at a time, so there is no
  overlap: send the new file to the apps before the change;
- the provider gets a new id. It keeps its id when its Runtime restarts, and loses it when that Runtime's stored state is
  lost or the instance is made again.

**When an app moves to a provider of another Runtime** (another `runtime_instance_id`), its next version gives the last file
of the old one too, and every version after it: `--former:old.provider`. The old Runtime is then in the snapshot as revoked.
Without it that version does not start at all on a device that ran the one before, because a Runtime refuses a snapshot that
leaves out an enrollment it once took ([REMOTE.md](REMOTE.md)). The snapshot's own revision is the sum of the revisions in
it, so it rises with each of these changes and nobody counts it. To go *back* to a former Runtime, the app needs a file of
it whose `--revision` is at least two higher than that of the one it gave as former.

**An app with two such providers, or with enrolled Runtimes too,** puts the anchors and records of all into one snapshot
by itself ([REMOTE.md](REMOTE.md)): the program makes one for a single provider.

## The next version of an app

The next version of an app starts on the store of the version before. The Runtime there has a record of each instance. If
what the app says of an instance now is not what the record says, the Runtime does not run that instance: it stays `unloaded`
with `static-binding-mismatch`. `start` itself does not fail, and what the app sees is a bridge that never gets ready
([HOST-CONFIG.md](HOST-CONFIG.md), "Instances and the configuration"). So for the next version:

- **Only code changed, or a value in a module's configuration:** there is nothing to do.
- **A module's contract or the schema of its configuration changed:** give the module a new instance id, `relay-2` for
  `relay`. **A contract that the bridge uses changed:** the bridge needs a new one too. The ids are in the app's configuration
  and in the options `--instance` and `--local` of `bridge` and `remote-module`.
- **The module has files of its own:** the new instance gets them with `state_transfers` ([HOST-CONFIG.md](HOST-CONFIG.md),
  "State transfer to a replacement instance"). Without it the new instance starts with an empty folder.

The old instances stay in the store and are not run, since no rule names them any more. `lcn_orchestrator` asks for them at
each start and prints `NOT_AUTHORISED`, which is right. If the person goes back to the version before, it finds them there,
except one whose state was moved.

## Schema

`src/logos_core/orchestration/app_bridge.cddl` and `app_remote.cddl`. The types named `lcn.app_*` that are not here are the host
configuration's ([HOST-CONFIG.md](HOST-CONFIG.md)), and `lcn.ap_*` the authority policy's
([AUTHORITY-POLICY.md](AUTHORITY-POLICY.md)). Each file is one Logos deterministic-CBOR value.

```cddl
; logos-core-nim.app-bridge.v1 and logos-core-nim.app-provider.v1 (DECISIONS
; G1422, G1424): the files lcn-app-config writes, each one Logos
; deterministic-CBOR value. docs/APP-BRIDGE.md documents them. The other types
; they name are the app configuration's (runtime/host_config.cddl) and the
; authority policy's (authority/policy.cddl).

; What an app's configuration needs for its bridge module.
lcn.app_bridge = {
  format: "logos-core-nim.app-bridge.v1",
  ; for core_version (G1423)
  core_version: tstr .size (1..64),
  ; the source revision of the tool, where its build knew it: for people
  ? core_revision: tstr .size (1..64),
  ; for modules
  module: lcn.app_module,
  ; for the policy's rules
  rules: [* lcn.ap_rule],
  ; for the defaults in the orchestrator's value (lcn_orchestrator.config)
  orchestrator_default: lcn.app_bridge_default,
  ; for the scopes of the orchestrator's own allow rule
  orchestrator_scope: lcn.ap_scope,
  ; for the entries of remote.facades
  ? facades: [* lcn.app_bridge_facade],
  ; what each other Runtime's operator is asked for
  ? operators: [* lcn.app_bridge_operator],
}

lcn.app_bridge_default = {
  module: tstr .size (1..64),
  instance: lcn.app_instance_id,
}

; The target of the entry with this module, from its provider's file. It names no
; provider: the app's Runtime learns that id from the other one.
lcn.app_bridge_facade = {
  module: tstr .size (1..64),
  target: lcn.app_remote_facade_target,
}

lcn.app_bridge_operator = {
  runtime_instance_id: tstr .size 36,
  rules: [* lcn.ap_rule],
  ; what the app's Runtime asks for by itself, one rule for each method
  optional: [* lcn.ap_rule],
}

; One provider on another Runtime, written on that Runtime's side.
lcn.app_provider = {
  format: "logos-core-nim.app-provider.v1",
  runtime_instance_id: tstr .size 36,
  instance: lcn.app_instance_id,
  ; the instance's, where the configuration has the instance: for the module of a
  ; facade's target, whose own name the app may choose
  ? module: tstr .size (1..64),
  ; the listener of its Runtime Control: a facade's target address
  control: lcn.ap_remote_address,
  ; the listener its provider is exported through
  listener: lcn.ap_remote_address,
}
```

```cddl
; logos-core-nim.public-provider.v1 and logos-core-nim.remote-module.v1
; (DECISIONS G1539, G1542): the files lcn-app-config writes for a module that
; uses a provider which is there for everyone (Open Admission), each one Logos
; deterministic-CBOR value. docs/APP-BRIDGE.md documents them. The other types
; they name are the app configuration's (runtime/host_config.cddl) and the
; authority policy's (authority/policy.cddl).

; One provider that a Runtime offers to everyone, written on that Runtime's side
; and given to every app that uses it. It holds no secret.
lcn.public_provider = {
  format: "logos-core-nim.public-provider.v1",
  runtime_instance_id: tstr .size 36,
  ; the listener of its Runtime Control
  control: lcn.ap_remote_address,
  ; the listener its provider is exported through
  listener: lcn.ap_remote_address,
  ; the provider's id there
  provider: tstr .size (1..128),
  ; the contract that it is offered with
  contract: logos.schema_commitment,
  ; the Runtime's own certificate, DER
  certificate: bstr .size (1..16384),
  ; higher in each file with another certificate
  revision: uint64,
}

; What an app's configuration needs for its module that uses one.
lcn.remote_module = {
  format: "logos-core-nim.remote-module.v1",
  ; for core_version (G1423)
  core_version: tstr .size (1..64),
  ; the source revision of the tool, where its build knew it: for people
  ? core_revision: tstr .size (1..64),
  ; for the policy's rules
  rules: [* lcn.ap_rule],
  ; for remote.snapshot
  snapshot: bstr .size (1..16842752),
  ; for the module's own configuration: what it gives to connect_remote
  endpoint: bstr .size (1..65536),
}
```
