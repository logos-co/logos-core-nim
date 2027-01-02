# Remote Runtimes: identity, trust, listeners and Runtime Control

This page is for an operator who connects two logosd Runtimes with `logos.remote.tls-tcp` (RUNTIME
§9.3.7; TRANSPORT §8.4.1). It covers what Tier 5 steps 5-7a-1 to 5-7a-4 built: the Runtime's identity,
the remote trust input, the TLS credential and who signs with it; the listener and target processes and
how they end with logosd; listener and export records; Runtime Control served to another Runtime's
consumers; remote routes to this Runtime's providers with their provider sessions; and this Runtime as
a source connecting to another Runtime's Runtime Control and providers.

The decisions are DECISIONS G407 to G417 and G570 to G575. The files and commands are in
[DAEMON.md](https://github.com/logos-co/logosd-nim/blob/master/docs/DAEMON.md) §3 (the `remote` section), §6a (the remote trust input), §6b (the TLS
credential), §6c (durable disables) and §10 (remote surfaces).

## The model

- **One identity per session.** `logosctl init` gives the session a Runtime id, a lowercase UUID version
  4, kept for the session's life. With `remote.enabled` a start is refused unless the configured id has
  that form (RUNTIME l.2592-2593). The id is not derived from the key, so a key rotation keeps it. A new id
  means a new session, and every peer then needs a new enrollment (l.2597).
- **One credential.** An ML-DSA-65 key and a self-signed certificate (`D33`, `TRANSPORT §8.4`), made offline by `logosctl remote
  credential new`. Each peer holds the certificate as a *direct anchor*: the exact DER certificate this
  Runtime presents (owner decision B2; DECISIONS G324). No certificate authority is involved, and no
  certificate that is not itself an anchor is accepted.
- **Time assurance** (RUN-0940; DECISIONS G325, D33). A peer's certificate must be valid at the time of its
  handshake, by the host's wall clock (`transport/tls/verify.nim`, steps 1 and 6). A clock that cannot be
  read, or reads before a floor fixed in the source (2026-11-17T00:00:00Z), fails every handshake. The
  floor catches a clock reset to the epoch, not one a few days off. There is no skew tolerance, and
  `TlsStream.armCertExpiry` enforces continuous `notAfter` expiry on every open connection, closing it no
  later than own or peer certificate `notAfter` (`TRANSPORT §8.4`), by the wall clock or by a monotonic one
  started with the connection, whichever ends first: a wall clock set back does not extend it (G1340).
  Certificate validity, decision expiry and
  route deadlines rest on that one clock, each read on its own: the last two are also held on a monotonic
  clock ([HOST-CONFIG.md](HOST-CONFIG.md), "Under `capability-authority`"), and the floor is the
  handshake's alone.
- **One trust input.** `<session>/remote/trust.cbor` holds the anchors of the peers this Runtime trusts
  and their enrollment records, under one revision with its own continuity mark. It is apart from the
  package trust file, and its records are RUNTIME's published `logos.runtime_trust` schema (`D33`)
  unchanged.
- **Trust updates** (owner decision B3; `D33`). While `logosd` runs, `logosctl remote trust anchor`,
  `enroll` and `import`, and `logosctl reload-remote-trust FILE`, go through it and apply at once. `init`,
  `reestablish`, and any of them with `--offline`, hold the session lock, are refused while logosd runs, and
  apply at its next start. At the `liblogos_runtime` seam, hosts push a higher-revision trust snapshot live via
  `runtimeUpdateRemoteTrust` (`host.nim`), which immediately closes active connections and associations
  whose peer enrollment or Open Admission trust was revoked or invalidated. The routes to and from a Runtime
  that is not trusted any more are revoked, and stay so when the trust comes back (G1457). When
  the Capability Authority or the Runtime does not take the update, the call reports that, and every other
  part applies the new trust all the same: do not push the old snapshot again.

## Enrolling two Runtimes

On each Runtime, A and B:

1. Set `remote: {enabled: true}` in the daemon configuration (`logosctl daemon config set @FILE` with
   logosd stopped; DAEMON.md §3), then `logosctl remote trust init`, which writes an empty input at
   revision 1 and its mark.
2. `logosctl remote credential new`. It writes `remote/credential/peer.cbor`: this Runtime's anchor
   and its enrollment record at revision 1, naming that anchor with the one key.

Then give each Runtime the other's peer file over a channel you trust for its integrity (the file is
public, but whoever can change it in transit chooses whom you trust), and on each:

3. `logosctl remote trust import @peer.cbor`: the anchor and the record as one change, at revision + 1.
4. Start logosd. It logs `remote trust: revision …` and `remote credential: certificate sha-256 …`.

Before you rely on the enrollment, compare by a second channel the anchor id that each side's `remote
credential show` prints with the one the other side's `remote trust show` lists (the BLAKE3-256 of the
certificate's DER).

**Interoperation** (TRANSPORT l.1245). This implementation accepts only direct anchors, so a peer of
another implementation must support the direct-anchor case to enroll this Runtime's certificate, and
must itself present a certificate DER-equal to an anchor held here. Two Runtimes of this implementation
interoperate.

## The two stricter rules, and their cost

RUNTIME l.2650-2656 judges each enrollment key on its own. Two rules here are stricter than the text
(DECISIONS G408):

| Rule | What the text allows | What this implementation does | The cost |
|---|---|---|---|
| A **stale record**: a lower revision than the one accepted for its key | ignore that record | refuse the whole start | one stale record, for example from restoring an old `trust.cbor`, stops logosd until the file is fixed; nothing starts on a file older than what this node accepted |
| A **key the mark holds that the file omits** | not stated: the text has revocation, not deletion | refuse the whole start | a record can never be removed, only revoked; the input grows with every Runtime ever enrolled |

Both rules make a file that went backwards fail loudly instead of quietly re-trusting a peer that was
revoked. `logosctl remote trust show` names what a start would refuse, and every writer refuses to write
a file a start would refuse, so neither case can come from the commands; it takes a file copied in by
hand or restored from a backup. After a lost mark, `logosctl remote trust reestablish --revision N`
writes a new one from the current file (l.2680-2682).

A **conflict** (two different records at the same revision for one key) is not one of these: logosd
starts, that Runtime is rejected, and the start logs `remote-trust-report: Runtime … has 2 conflicting
records`, until a later file carries a higher revision for it.

## Rotating the key

An enrollment names one anchor and a direct anchor has one key, so the old and the new key cannot both
be accepted at once: a rotation is a **cutover** (DECISIONS G324 limit 1, G409). On the Runtime that
rotates, A:

1. With logosd stopped (the command is refused while it runs), `logosctl remote credential rotate`. It
   writes the next credential to `remote/credential-next/` and its peer file, the record at the
   current revision + 1 with the new key alone. A keeps using the old credential until its next start.
2. On every peer: stop logosd, `logosctl remote trust import @peer.cbor` with A's new peer file, start
   logosd. From now on the peer accepts only A's new key: connections between A and that peer fail.
3. On A: restart logosd. The start takes the rotation up (logged as `remote credential: the rotation is
   taken up`): the old key is overwritten and removed, and A presents the new certificate. Connections
   work again.

Between the first of these restarts and the last, A and the peers on the other side of the cutover
cannot connect, whichever order you take, so do them one after the other. A start interrupted during
the take-up finishes it at the next start. Renewing the certificate with the same key is not offered: the
new certificate would be a new anchor at every peer all the same (G324 limit 2).

## Who signs

The processes that run TLS hold no key. Each sends the CertificateVerify input of its handshake over its
control channel and waits for the signature (owner decision B1; DECISIONS G410). Daemon configuration
`remote.signing` chooses who holds the key:

| `remote.signing` | Who holds the key | |
|---|---|---|
| absent or `logosd` | logosd's signing service | the default |
| `key-holder` | `logos_keyholder`, a separate process (`remote.key_holder` names the program; logosd's package installs it at `../libexec/logos-core/logos_keyholder`) | logosd never opens `key.p8` |
| `process-copy` | each TLS process | tests only: a packaged logosd refuses it |

Either signer checks every request before it signs: a TLS 1.3 CertificateVerify input for the role
logosd fixed for that process (a request cannot name another), ML-DSA-65 only (`D33`), and a rate
limit of 100 signatures a second with bursts of 200 [IMPL]. A refused request fails that handshake.

### What the key-holder mode gives, and what it does not

In key-holder mode logosd relays each request to the holder after the same checks, under its own
request id, and relays the answer back. The holder runs the checks again with its own rate limit, and
keeps its own count of signatures and refusals in `remote/keyholder.count`, which logosd neither writes
nor reads (`logosctl remote credential show` prints it). The key is not in logosd's memory. logosd
decodes what remote peers send, so this matters in two different cases:

- **A fault that makes logosd ask for signatures** (a peer steering logosd's signing requests, say):
  logosd can obtain signatures only while the fault lasts, at the holder's rate at most, each counted
  where logosd does not write, and the key never leaves the holder. Nothing has to be rotated afterwards.
  A fault that discloses logosd's memory discloses no key.
- **Code running as logosd's user:** the holder runs as that user, so such code can read the key from
  the holder's memory or from `key.p8`. The mode gives no protection here: rotate the credential.

So the mode guards against faults that disclose logosd's memory or misuse its signing requests, not
against code execution as logosd's user. logosd starts the holder at its start, before any listener
process; the holder exits when logosd is gone.

## The listener process and its end

Each enabled listener record is one `logos_remote` process (DECISIONS G411). logosd's supervision
thread binds the address, takes the restart lock `<session>/work/remote/listener-<hash>.lock`, spawns
the program (`runtime.remote_program`) with the socket and a control channel, and reports the listener
enabled once the process listens. The process authenticates each peer against this start's trust
snapshot and relays to logosd only what Runtime Control needs; no module payload passes through logosd.
A process that ends while its record is enabled is started again after 1 s, doubling to 30 s.

Before it reads its control channel, each `logos_remote` process turns its own core dumps off, as a
Module Host does ([HOST-CONFIG.md](HOST-CONFIG.md), "Module Hosts", "Core dumps"; DECISIONS G795). With
`runtime.allow_core_dumps` it gets the argument `--allow-core-dumps` and says so in one warning line.

The process ends with logosd however logosd ends (owner decision B3), and its connections with it:

| logosd | How the process ends |
|---|---|
| stops in order | logosd stops each process, waits, kills what is left after 2 s, and reaps them all before it exits, so every lock is free |
| is killed (SIGKILL) | the process's control channel ends, and its parent watch fires: `PR_SET_PDEATHSIG` on Linux, a kqueue `NOTE_EXIT` watch on macOS, on a watcher thread that needs no event loop, so a wedged loop does not delay it |
| was already gone when the process started | the process compares its parent with the pid it was given, after registering the watch, and exits at once (code 70) |

**A stopped process** (SIGSTOP, say, by a debugger) cannot run its watch. When logosd is killed, the
process's group becomes an orphaned process group with a stopped member, and the system sends it SIGHUP
then SIGCONT, which ends it; on Linux the parent-death signal ends it too. Should a process still hold
its lock, the next start is refused, naming the lock and the pid written in it, and never takes over a
process it did not start. Kill that process to start again.

## Listeners and exports

A listener record names an address and whether it is `enabled` and whether it serves Runtime Control
(`runtime_control_enabled`); an export record names a provider of this Runtime and the listener it is
exported through (RUNTIME §9.3.9; DECISIONS G412). Both are disabled by default, and a listener alone
exports nothing: a provider is reachable remotely only through an enabled export through an enabled
listener, and only for a consumer the policy allows.

- **Where they come from:** `remote.listeners` and `remote.exports` in the daemon configuration (only
  with `remote.enabled`), validated as Runtime Control validates the same records, a bad one refusing
  the start; and `set_remote_listener` and `set_provider_export` through Runtime Control, by a consumer
  the policy allows. Package installation and module realization never create one.
- **What fails:** an address whose `profile` contradicts its transport is INVALID_PARAMS; enabling a
  `quic` listener (step 5-12), or any listener on a logosd without `runtime.remote_program`, is
  MODULE_ERROR with the state unchanged; an address that cannot be bound is TRANSPORT_ERROR and the
  listener is not reported enabled. An export naming no listener record, or another Runtime's
  provider, is INVALID_PARAMS.
- **Disabling** a listener stops new connections at its address. Turning its Runtime Control off ends
  its Runtime Control sessions and refuses new ones. A caller that turns it off on the listener it is
  connected through may get the answer, or lose it with the session (RUNTIME l.3305-3306):
  `list_remote_listeners`, through another session, shows whether the change took.
- **Which changes last** (Q4): a disable through Runtime Control stays across restarts and crashes, an
  enable through Runtime Control lasts for the run. An operator who shuts a listener through Runtime
  Control during an incident does not get it back, enabled, at the next start. The disables are kept in
  `state/remote-exposure.cbor`; `logosctl remote exposure list` shows them, `logosctl remote exposure
  reset` removes them at the next start, and changing the listener's or export's configuration entry
  drops its disable ([DAEMON.md](https://github.com/logos-co/logosd-nim/blob/master/docs/DAEMON.md) §6c). A disable whose record cannot be written stays in
  force for the run and its call fails, saying so.

## Runtime Control for another Runtime's consumers

A listener with `runtime_control_enabled` serves the `logos_runtime_control` endpoint (RUNTIME
l.2741-2747; DECISIONS G413). An enrolled source Runtime opens one TLS connection per consumer it
authenticated, and its Transport Hello names that consumer: the `token` is the exact deterministic CBOR
of the consumer's `logos.runtime.module_instance_address`, whose `runtime_instance_id` must be the
source Runtime's own (l.1694-1699). Any other token (missing, empty, malformed, non-deterministic,
with trailing bytes, or naming a consumer of another Runtime) is refused with ProtocolError
NOT_AUTHORISED before any method runs, and the answer's token is empty.

Every call on the connection is made as that **forwarded consumer**, which logosd's policy must allow:

- Only a capability-authority rule whose subject names the source Runtime in `runtimes` matches it
  ([AUTHORITY-POLICY.md](AUTHORITY-POLICY.md), "Subjects and facts"; G415). An empty subject, or one
  naming only instances or modules, never does, so enabling remote gives another Runtime nothing until
  the policy says so. `policy: allow-all` with `remote.enabled` refuses the start.
- The method is authorized before its payload is decoded or validated (RUNTIME l.1835): a method the
  consumer may not call is NOT_AUTHORISED whatever it sends.
- `get_self` names the consumer with its own Runtime. `get_execution_permissions` and `report_failure`
  are NOT_AUTHORISED: the consumer has no realization here.
- **Discovery** (`describe_provider`) shows only a provider with an enabled export through an enabled
  listener, and then only as the consumer's `discover` rules allow (l.2765-2767, l.427).
- **Listing** (`list_modules`) is Runtime Control observation, not discovery (l.3214). It shows what
  the consumer's `list_modules` rule admits, and no `discover` rule is asked. A forwarded consumer is
  also not shown the record of an instance whose provider has no enabled export through an enabled
  listener (G413, the stricter reading). An instance without a provider is listed. So a consumer that
  the policy lets stop an instance may not find that instance in the list when its provider is not
  exported. Only these two methods filter by export: `get_readiness`, `list_routes` and
  `get_execution_summary` answer by the consumer's Runtime Control rules alone.
- Audit records, decisions and grants name the consumer by its own address, its Runtime included.

`establish_route`, `renew_route` and `close_route` make and end remote routes ("Remote routes to this
Runtime's providers", below). Runtime Control event subscriptions (`subscribe`/`unsubscribe`) are served to
forwarded consumers (DECISIONS G699, lifting G413's interim): each delivery re-checks the forwarded consumer's
observation authority (`RUN-0676`) and applies export filtering on `module_state_changed` and `inventory_changed`
so unexported local instances and facades are never revealed (`RUN-0677`). Subscriptions end automatically when
the connection closes or its listener is disabled.

An example rule letting the consumers of Runtime `0b6f3c3e-…` list and change this Runtime's listeners:

```text
{
  "kind": "allow",
  "subject": {"runtimes": ["0b6f3c3e-9d0f-4c1a-8f43-7a8f2b9b1a01"]},
  "scopes": [{
    "kind": "runtime-control",
    "methods": ["list_remote_listeners", "set_remote_listener"]
  }]
}
```

## Remote routes to this Runtime's providers

A forwarded consumer establishes a route to one of this Runtime's providers with `establish_route` on
its Runtime Control connection, as a local consumer does (RUNTIME l.2755-2766, l.2879-2904; DECISIONS
G414). What differs:

- **Candidates.** Only a provider with an enabled export through an enabled listener is one. Any other
  is left out unseen, and no decision is asked for it. A provider exported through several listeners
  is routed through the lowest-ordered enabled listener address [IMPL].
- **The decision.** Only the bound capability authority decides for a forwarded consumer (G415); an
  export authorizes nothing by itself. The `establish-route` decision narrows the scope as for a local
  consumer. If the narrowed scope still permits a method whose request or response is marked
  sensitive, the request is INVALID_PARAMS, before readiness and before any ticket (l.3149-3153;
  TRANSPORT l.1315-1319): no marked payload crosses a remote profile, over Mutual Runtime Enrollment or
  Open Admission. Neither the profile nor the admission is evidence that every participant erases such
  payloads, and this Runtime knows no other, so its list of profiles that may carry them is empty and
  an unknown profile is refused too. To route to such a contract, name its unmarked methods in
  `access`, or have the authority narrow the scope to them.
- **The route.** Its mode is `remote-transport`. The answer's descriptor names this Runtime, the
  provider, the listener's address with its `profile` (`logos.remote.tls-tcp`) and a ticket. The route
  always has `expires_at`, the end of the authority decision's validity, never shortened (l.2893-2896).
  An allow without one is refused (l.3068), so core's fallback, one hour from the decision [IMPL], is
  a backstop no route reaches. It has no setting. `list_routes`, audit records and events show the
  route without its descriptor.
- **The ticket.** 32 random bytes, kept only as their BLAKE3 digest. It must be redeemed within 60 s,
  or by the route's expiry if that is sooner, once, by the consumer's own Runtime, at the listener the
  descriptor names. Any other use is ProtocolError NOT_AUTHORISED, and the connection closes.
  `renew_route` returns a fresh ticket and descriptor.

### The provider session

The source Runtime opens a new TLS connection to that listener for each provider session. Its first
Transport Hello names the provider's module and the route's contract, with the ticket as `token`. The
listener process relays that Hello to logosd, which judges it. All of these must hold:

- the route is ready and its scope still permits no marked method;
- the listener and the export are still enabled;
- the provider is ready at its served endpoint;
- the ticket is valid for the Runtime the connection authenticated.

On success logosd redeems the ticket and binds the session to the connection's RFC 9266 `tls-exporter`
value (TRANSPORT l.1264-1272). A connection carries one session, which never moves to another route.

Then the listener process opens the session's **local leg** (LOADER §5.4) to the provider's served
endpoint: a Module Host's listener for a hosted provider, logosd's own endpoint for a direct one. It
connects as a local caller does, presenting a one-time local ticket that logosd minted for that
session under the same decision, scope and expiry. The served endpoint asks the Runtime to judge the
leg's Hello and every call on it, exactly as for a local session. So the route's scope, expiry and
revocation are enforced in one place, and the provider sees the forwarded consumer, with its own
Runtime, as its caller. From then on the listener process relays frames both ways and judges nothing.
No payload passes through logosd, and the Module Host never sees the ticket, the channel binding or
any key.

How a session ends:

| What happens | The session |
|---|---|
| The TLS connection closes | its leg closes, and the session ends |
| The leg closes (the provider stops, its host ends) | the TLS connection closes |
| The route is revoked or expires | the served endpoint ends the leg with ProtocolError NOT_AUTHORISED, which reaches the source, then the connection closes |
| `close_route` | the leg ends as a local session of that route does, then the connection closes |
| The export or the listener is disabled | the route is revoked (`export-disabled`, `listener-disabled`), and its sessions end as above |
| `renew_route` | the open session keeps its own decision and expiry; the fresh ticket opens another |

### What the Runtime records (G417, G570, G571)

logosd's diagnostics are the retained observation of these outcomes (RUNTIME l.3140-3156). They never
hold a ticket or a channel binding (l.2919).

| Outcome | The diagnostic names |
|---|---|
| An admission | the session, its route, and its consumer with its Runtime |
| A refused ticket | `hrTicket` and its cause: `malformed`, `unknown` (never issued, consumed, revoked, or expired and swept), `expired` (found at lookup, then deleted) or `wrongly bound`; the authenticated source Runtime; no route |
| A refused route state | `hrState` and its condition (the route's state and failure code, the listener disabled, the provider not exported, a marked method, the provider not serving); the source Runtime and the route, whose ticket validated |
| An end | the session, its route, and its cause: its connection, its local leg, or its route's end with the route's state and failure code |
| No exported provider | a forwarded `establish_route` that found only unexported providers, and its consumer |
| A failed handshake at a listener | the listener, a count, the cause and, for `authentication` and `enrollment`, the TLS verifier's step (below); never the peer |
| A connection closed unread over a bound | the listener and a count (`over_bound`): `maxHandshakes` or `maxConnections` was reached, and no handshake began |
| Open Admission: a refused Hello, an admission and its end, a failed route request, a provider connection refused, opened or ended | its cause, and the admission and route once they are established; past the first 16 one line a minute with how many there were for each cause ("Open Admission limits" in [HOST-CONFIG.md](HOST-CONFIG.md)) |

A deny and an evaluation failure of the authority are told apart in the decision records
(`AuthzOutcome`), which name the forwarded consumer (G413).

**The wire answer is the same for every cause:** a ProtocolError `NOT_AUTHORISED` with no message
or detail (TRANSPORT l.993-997). The engine answers the listener process with the text
`not authorised`, but the listener process relays a refused Hello's code alone
(`remoterc.protocolError`). The cause is kept only in the Runtime's record.

**A failed handshake** (RUNTIME l.3144; G571) is recorded by its cause. The step is the verifier's
(`transport/tls/verify.nim`):

| Cause | What failed | Step |
|---|---|---|
| `authentication` | the peer's certificate: time, chain, key, anchor, validity, Key Usage, Extended Key Usage, extensions | 1, 2, 4 to 9 |
| `authentication` | after the certificate passed the check: its CertificateVerify or Finished did not verify, or the peer ended the handshake | 10 |
| `authentication` | the client presented no certificate | 0 |
| `enrollment` | no Runtime holds the key, several do, or its Runtime is revoked or conflicting | 3 |
| `timeout` | no handshake within `handshakeTimeoutMs` (`remote.handshake_timeout_ms`, 10 s by default; G1200) | |
| `tls` | anything else before the check: a protocol or version failure, bytes that are not TLS (a scanner, a TCP health check) | |
| `local` | the listener's own: its signer refused or did not answer, the check could not run, no engine, the channel binding | |

A record never names the peer: no failed handshake authenticated it, and an address is no identity
(TRANSPORT l.1254). A handshake that the listener's stop ended is not recorded.

**A cause can be less exact** when the peer closes the connection right after it sent its certificate, for
instance because it sees itself that the certificate has expired. The listener may learn of the close
before it has read the certificate, as seen on Windows. The failure is then recorded as `tls`. It is
counted all the same.

The line reads `remote listener <host:port>: <n> TLS handshake(s) failed (<cause>[, step <s>])`, or for
the bound `remote listener <host:port>: <n> connection(s) closed unread over the handshake or connection
bound`. It is a diagnostic, not a warning: a refused peer is the Runtime working.

**Its limit** (TRANSPORT l.1329-1331): the listener process folds the failures per (cause, step) before
it reports them to logosd. A key's first failure goes at once, with a count of 1. The ones after it are
counted and sent when the key's window ends. The window is 1 s; it doubles while the key keeps
failing, up to 60 s, and is 1 s again after a window with none. There are 15 keys, so one listener
records at most 15 lines a second, and 15 a minute under a steady flood. Nothing is dropped: a burst
becomes a count. At a stop the process sends what it holds, before it closes a connection (G1433). One
that does not end within 2 s is killed, and the line `remote listener <host:port>: the process did not
end within 2000 ms of its stop and is killed; failed handshakes that it counted may be missing here`
says so. A process that crashes loses what it holds.

## Source side: connecting to another Runtime (G416, G572 to G575)

A local module (direct or hosted) connects to another Runtime's Runtime Control through
`connect_remote` on its own Runtime Control binding (INTERFACE §5.2; RUNTIME §4.4, §9.3; DECISIONS
G416). Each target Runtime that a source Runtime dials is served by one supervised `logos_remote`
process in the `target` role (`runtime/remotesup.nim`; `remote/target.nim`):

- **Process lifecycle and costs (G572):** A target process is started on demand by the first
  `connect_remote`, the first remote route materialization, or a forwarded `renew_route`/`close_route`
  when no remote binding is open (a once-only connection). It holds its own restart lock
  `<work_dir>/remote/target-<hash>.lock` on fd 5, adopts its local-leg unix-stream listener on fd 4,
  and ends 2 s `[IMPL]` after its last binding, session, and once-only connection close. It is never
  restarted automatically on crash: a crash fails every open binding and session for that target with
  `TRANSPORT_ERROR` and never replays a call (RUN-0045). Every `logos_remote target` process shares
  the same signing seam (`tlsClient` role) and parent-death rules as a listener process.
- **One connection per binding and per session:** Each `connect_remote` opens one TLS 1.3 connection
  carrying the caller's deterministic-CBOR `logos.runtime.module_instance_address` as the Hello token
  (RUN-0337, RUN-0339, RUN-0341), and validates the target's Hello (`module`, empty `token`, and
  `expected_root`) before returning the binding. Releasing the binding closes that RC connection, once
  no prepared call of it still runs (G710), while leaving materialized provider sessions open
  (RUN-0341). Each materialized route opens its own TLS
  connection with its single-use route ticket (never reused, RUN-0535) and binds its local leg to the
  connection's `tls-exporter` value (TRN-0231).
- **Hosted consumers (G573):** For a `process_hosted_dynamic` consumer, the Runtime holds the remote
  RC binding under a per-host carrier handle and releases all handles if the host exits or dies
  (IFC-0508). When the hosted consumer materializes a remote route, the host connects directly to the
  target process's local-leg unix socket using the returned path and one-time local ticket; no module
  payload passes through `logosd`.
- **Source-side authority and its cost (G574, G1395):** Before dialing, the source Runtime checks that
  the target Runtime is enrolled and asks its own Capability Authority for the remote use of one exact
  binding: the target Runtime and the address (`remote-use` in `AUTHORITY-POLICY.md`). An allow rule or
  a grant therefore names each address. A deny rule needs no address: a `runtime-control` pattern with
  `runtimes` alone refuses every remote use of those Runtimes, over Open Admission too, and when it
  arrives in a running Runtime it ends what is open to them. The same pattern in an allow or an issue
  rule allows nothing, and the policy's load report says so.
  **Cost:** under Mutual Runtime Enrollment the source operator can limit which remote Runtimes a local
  module may connect to, not which providers on those Runtimes it may reach; provider-level
  enforcement belongs to the target Runtime's Capability Authority (RUN-0577, RUN-0578). A policy or
  grant change, or the end of the trust in a module's package signer, is applied to open bindings too:
  each is evaluated again before its next operation, and a deny or a narrowed allow fails it with
  `NOT_AUTHORISED` (CA l.929-943).
- **Remote use and an open session (G1368):** a provider session does not end with the `remote_use_scope`
  decision it was opened under. The Runtime asks for the route's next one ahead of its end: twice
  `evaluation_deadline_ms`, but a fifth of the decision's validity at most. It asks again if that evaluation
  fails or gets no answer. It does the same for each Runtime Control binding and Open Admission association, also
  for one that nothing uses (G1491). When a decision ends without another, the route's sessions and the
  binding's subscriptions end with `NOT_AUTHORISED` at that time; when the policy denies, at once. So an authority has for its answer
  `evaluation_deadline_ms`, or a tenth of the validity where that is less: with `remote_use_decision_ttl_ms`
  at 20 s and the default deadline of 5 s, that is 2 s. One that always needs longer loses the open sessions at
  the end of each decision.
  `remote_use_decision_ttl_ms` (five minutes by default) is so the longest time a session goes on while the
  authority does not answer. The decision is no part of a session's own end: `session.expires_at` and
  `valid_for_ms` after a `renew_route` are those of the renewed route and of the certificates (RUNTIME l.3629).
- **Two addresses, two rules (G1379):** under Mutual Runtime Enrollment a session needs a `remote-use` decision
  for the target's Runtime Control address and one for the address of the provider's listener, which the target
  names in the route. Where they are the same address, one decision serves. A policy with the Control address
  alone lets a module connect and establish a route, and refuses the session with `NOT_AUTHORISED`. When the
  policy denies either one, the route's sessions end, also after the module released its binding. Addresses are
  compared as written: another spelling of the host, or a `server_name` in one of them only, is another address
  and needs its own rule.
- **Stop deadline enforcement (G575):** When a module instance begins stopping, admission closes on
  its remote bindings and in-flight calls are signalled to cancel. Before the instance's stop
  deadline (`cleanup-timeout`), any remaining in-flight synchronous remote calls are aborted with
  `TRANSPORT_ERROR` and their connections closed (with no replay) so `_MODULE_destroy` completes on
  time.
- **Routes after a consumer's stop (G573):** The stop closes the consumer's remote routes, and the
  Runtimes that own them are asked to close them too, over the connections the consumer still has. A
  consumer that starts again establishes with a new `request_key`: the old one replays a route that is
  closed here. The stop does not wait for those answers: each such connection is kept, out of the
  consumer's reach, until its answers or the consumer's stop deadline (2 s at least), and keeps the
  target process in use meanwhile. A close that is refused or not answered by then is recorded in the
  Runtime's diagnostics, one line per stop and owning Runtime, with the count and the route but no
  ticket; that route stays ready at its owner until it expires.
- **A `close_route` without an answer (G1352):** a consumer's own `close_route` waits 5 s `[IMPL]` for
  the target, or the caller's limit if that is shorter, then fails with `TIMEOUT`. However it ends without
  an answer, the call fails and the route is closed in this Runtime: its handles and sessions end, and an
  Open Admission connection that nothing else uses is closed, so that the next `connect_remote` opens a new
  one. The target may still hold the route until it expires; the diagnostic is the one above. A second
  `close_route` answers `closed`, and is sent again while a connection to its Runtime remains. A refusal is an
  answer and ends nothing. An Open Admission that ends while the call is under way, for example because its
  connection is lost, ends the route as it does without the call: `revoked`.
- **`NOT_AUTHORISED` on a remote handle under Open Admission (G1457)** need not be a refusal by a policy. The
  admission ends with its Control connection, so a connection that is lost says the same. A session that is lost
  alone, or first, says `TRANSPORT_ERROR`. After either one the consumer asks for a new route, as a route lease does by
  itself.
- **Marked methods and dial failures:** Source-side materialization refuses any remote route whose
  permitted scope includes a marked method before opening a session (defence in depth beside target
  enforcement). Dial-side TLS handshake failures are folded and recorded by cause and verifier step,
  naming no peer (RUN-0587).
- **A `connect_remote` this Runtime refuses itself** is NOT_AUTHORISED for the module and leaves one of
  three diagnostics, each with the consumer and the Runtime it asked for:
  `connect_remote to the Runtime <id>: not enrolled for consumer <c>` (RUN-0587),
  `…: refused under decision <decision> for consumer <c>`, a deny or an allow narrower than the scope,
  and apart from it `…: no authority decision could be obtained or validated (<id>) for consumer <c>`
  (RUN-0589). They are folded like the failed handshakes above, per consumer and kind: a line that
  stands for several names the last of them and ends in `(<n> since the last such line)`. The last two
  are counted per Runtime, the first for all together: `(<n> since the last such line, of any Runtime)`.
  Each line names its decision; the decisions a line only counts are in the Capability Authority's audit
  records (`query_audit`), as far back as `audit.records` keeps them. A failed evaluation made no
  decision: the id in its line is this Runtime's own.

## Remote-module facades and continuations (G355, G356, G697, G698)

A remote-module facade is a local provider record declared in protected host configuration
(`lcn.app_remote.facades`, `docs/HOST-CONFIG.md`) that points to a provider on an enrolled remote Runtime.
It is routing state, never a local module instance, never realized by the Module Loader, and never persisted
as local execution intent (`RUN-0286`, `RUN-0628`, `RUN-0992`, `RUN-1050`).

- **Process layout.** Each started facade pins one dedicated `logos_remote target` process keyed by
  `facade:<providerId>` (`remotesup.nim`). Module payloads pass directly between the consumer (direct or Module
  Host) and that target process's unix-stream local leg; no module payload crosses the engine or `logosd`.
  Unexpected target-process exit transitions the facade to `error` + `facade-failed`, emits
  `module_state_changed_event`, and terminates directly-backed routes (`RUN-0607`, `RUN-0608`, `RUN-0610`).
- **Consumer-attributed reflection and NL-07 state.** Reflection runs only when a local consumer calls
  `establish_route` (no background polling, `RUN-0600`, `RUN-0601`), using that consumer's own outbound Runtime
  Control connection. Refresh results commit only when `(providerId, configGen)` still matches a locally started,
  non-failed facade (`RUN-1045`–`RUN-1049`). Reflected state older than `facade_freshness_ms` (default 30 s) or
  timed out reports `error` + `remote-state-unknown` (`RUN-1054`, `RUN-1058`, `RUN-1061`, `RUN-1062`, `RUN-1190`).
  Each call of a refresh waits `min(max(facade_freshness_ms, 500), facade_refresh_timeout_ms)` (5 s by default;
  G797, G1200).
  State mapping (NL-07 / G355): locally stopped -> `unloaded` (no failure); started with `remote-not-ready` or
  `remote-stopped` -> `loaded`; started with `remote-state-unknown`, `facade-failed`, `remote-unreachable`,
  `remote-failed` or `contract-mismatch` -> `error`; fresh compatible readiness -> `ready`
  (clearing prior failure, `RUN-1059`). A target's refusal of the consumer itself (`NOT_AUTHORISED`,
  `INVALID_PARAMS`) is answered to that caller and changes no state.
- **Continuations.** For a forwarded consumer, an authorized, started, exported facade whose remote target
  provider is known emits a `route_continuation` (`RUN-0554`, `RUN-0560`, `RUN-0561`) instead of dialing onward;
  unexported, unauthorized, or stopped facades are hidden. For a local consumer, the Runtime transparently
  follows continuations within `max_continuation_hops` (default 4) with `(runtimeId, providerId)` cycle detection
  (`RUN-0562`) and enrolled-target authentication at every hop (`RUN-0868`, `RUN-0937`). A resolved route whose
  identifier collides with any route the consumer already holds (local or remote) fails that resolution with
  `TRANSPORT_ERROR` (`RUN-1167`); an `all-runtime-visible` request omits it. Final resolved routes carry the final
  provider's route id, `target_provider`,
  and descriptor bound to the original consumer (`TXT-0182`–`TXT-0185`), are materializable, renewable, and
  closable directly on the consumer's local Runtime Control binding (direct and hosted), and stay independent of
  traversed intermediate facades (`TXT-0186`, `TXT-0187`). Over a `connect_remote` binding, `resp.continuations`
  is passed through unchanged to the module (`TXT-0188`).

## In-process realization for mobile / direct-static builds (G125 (b))

On mobile and other direct-static builds where `lcnInProcessRemote` is enabled (on by default with
`lcnDirectStaticOnly`, off on desktop builds so desktop `liblogos_runtime` and `logosd` keep zero `libssl`
symbols per G409), `logos.remote.tls-tcp` can run in-process inside `liblogos_runtime` by configuring
`remote.in_process` in `logos-core-nim.app-config.v1` ([HOST-CONFIG.md](HOST-CONFIG.md), `remote`):

- **What this form gives up (G1003):** on desktop no TLS process holds the key (G410, owner decision B1):
  logosd or `logos_keyholder` signs, so a TLS process taken over through a malformed record can ask for
  signatures, under a rate limit, but cannot read the key. In the in-process form one process holds the
  ML-DSA-65 key, the signer, the TLS record parser and every `direct_static` module. A memory error in the TLS
  code or in any module reaches the key, and so does the app's own code. It goes the other way too: B1's TLS
  processes hold no module code and no engine state either, and here the TLS parser reads bytes from a peer
  that has not yet authenticated inside the app's own process, so a memory error there reaches every
  module's memory and the app's own, not only the key. SECURITY l.203-204 allows
  in-process code only when it is trusted for that deployment: a deployment of this form takes BoringSSL
  and every module it links as trusted. The owner accepted this for mobile on 2026-12-09 ("yes" to B1 on
  mobile); desktop keeps G410.
- **Without a key (G1540):** an app that only connects to others under Open Admission needs no credential, since the
  connecting side shows no certificate there (TRANSPORT §8.4.3). It gives neither `key_file` nor a certificate, and
  there is then no key that a memory error could reach. Listeners, facades and connections to enrolled Runtimes are
  refused with an error that names what is missing ([HOST-CONFIG.md](HOST-CONFIG.md), `remote`).
- **Thread and signing layout:** One chronos event-loop thread (`inprocThread`) runs the shared TLS 1.3
  listener and target cores (`remote/listener_core.nim`, `remote/target_core.nim`) over `SO_NOSIGPIPE`
  TCP sockets (on Darwin/iOS) with `BORINGSSL_ZERO_RECORD_BUFFERS` enabled (G327) and `remotemarked.refusesMarked`
  enforced unconditionally (`TRANSPORT §8.4 l.1315-1319`). A dedicated signing thread (`signThread`) answers
  CertificateVerify requests via `transport/tls/signsvc.nim` with `checkSignInput` and independent per-listener
  and per-target rate limits, freeing and wiping key material on `logos_runtime_destroy`.
- **Anonymous `socketpair` local legs and virtual `ServedEndpoint`:** Provider sessions never bind or
  connect filesystem unix-stream sockets. Inbound legs adopt anonymous `socketpair(AF_UNIX, SOCK_STREAM)`
  descriptors into virtual `inproc:<id>` endpoints (`cmdServeVirtual`, `cmdAdoptCallee`, `cmdAdoptCaller`),
  populating self `PeerCred` without `getpeereid` so both iOS and Android SELinux domains work identically
  with zero spawned processes.
- **Durable trust-mark and exposure persistence (`store_dir`):** `remote.in_process` requires BOTH
  `runtime.store_dir` and an explicit canonical lowercase UUIDv4 `runtime.runtime_instance_id`, under
  `capability-authority`. Before the trust snapshot (`remote.snapshot` XOR `remote.snapshot_file`, mode `0600`)
  becomes effective at `logos_runtime_start`, `liblogos_runtime` validates it against
  `<store_dir>/remote-trust-mark.cbor` (rejecting snapshot rollbacks, same-revision conflicts, omitted retained
  enrollments, and enrollment-revision rollbacks; synthesizing `conflicting` on conflicting records at a higher
  snapshot revision, G408) and commits the mark atomically under the store lock. Runtime Control
  `set_remote_listener` and `set_provider_export` disables are persisted in `<store_dir>/remote-exposure.cbor`
  and re-applied on restart (G412).
- **A missing mark (G1002, the owner's "new store only"):** a missing `remote-trust-mark.cbor` is a first
  start only when the store is new, judged when the start takes the store lock; otherwise the retained state
  was lost, and the start is refused until `remote.in_process.trust_reestablish_revision` names the
  snapshot's revision (the in-process counterpart of `logosctl remote trust reestablish --revision N`).
  Remove the field after that start: a start that carries it while the mark exists is refused, so it never lets
  an older snapshot in, nor, after a later loss, another snapshot of the revision it named (G1005). Deleting the
  whole store still resets the mark: a store that did not exist, or held nothing but its lock file, when the
  start took the store lock is new, and its first start takes the snapshot whole (G1002).
- **One snapshot revision, merged key by key (G1005):** when the snapshot's revision equals the mark's, the
  anchor sets must be equal, and the records are compared one key at a time (RUNTIME l.2650-2654, l.2678):
  an omitted enrollment or a lower enrollment revision is refused, a different record at one enrollment
  revision becomes `conflicting`, and a new identity is added. The mark's digest is not compared, so a host
  can add an enrollment without raising the snapshot revision. logosd differs: G299's table refuses other
  contents at one revision of `remote/trust.cbor`.
- **Teardown and shutdown:** Disabling a listener or export, revoking a route, hitting certificate
  `notAfter`, updating trust live (`runtimeUpdateRemoteTrust`), or hitting a stop deadline
  (G575) closes the affected active TLS streams and their `socketpair` legs. `logos_runtime_destroy` closes
  the remote parts before it frees the engine, also after `request_shutdown` without `wait_for_shutdown`
  (G1001), stops all tasks, closes the chronos dispatcher's descriptor, drains channels and joins both
  threads without altering host signal dispositions (G340). A TLS close that was started and not finished
  when the loop stops is not awaited: with a peer that does not read, its descriptor can stay until the
  process ends (G1006).
- **An outbound leg's descriptor has one owner (G1000):** once the engine hands the consumer's
  `socketpair` end to the transport I/O thread, that thread closes it, and every later answer says so; the
  binding closes only a descriptor it still owns.
- **Supported profiles:** Both `logos.remote.tls-tcp` and `logos.remote.open.tls-tcp` are supported in
  `remote.in_process` configurations; `logos.remote.quic` and `logos.remote.open.quic` remain deferred
  (`VERSION_MISMATCH`, G702).

## Open Admission (`logos.remote.open.tls-tcp`) limits (TRANSPORT §8.6)

The host's switch `runtimeSetOpenAdmissionEnabled` refuses every Open Admission while it is off. Set
before `runtimeStart`, it is in force before the first listener opens; the Runtime does not store it.

Every `logos.remote.open.tls-tcp` listener enforces bounded pre-Hello framing and bounded admission
evaluation / association resources (`src/logos_core/transport/tls/params.nim`,
`src/logos_core/runtime/engine.nim`, `D33`):

| Limit | Scope | Default | Exhaustion behavior |
|---|---|---|---|
| `OpenFirstFrameLimit` | Pre-Hello first frame (each direction) | `8192` bytes (8 KiB) | Length prefix rejected in `TlsStream.absorb` **before** allocating or reading payload bytes; seals `ProtocolError(INVALID_PARAMS)` and closes the stream (`TRANSPORT §2.1, §8.4.3`). |
| `openMaxEvalsPerListener` | Concurrent in-flight admission evaluations per listener | `16` | Uniform `ProtocolError(NOT_AUTHORISED)` with no `message` and no `detail`, then close (`RUNTIME §9.3.9.1`). |
| `openMaxEvalsTotal` | Concurrent in-flight admission evaluations across all listeners | `64` | Uniform `ProtocolError(NOT_AUTHORISED)` with no `message` and no `detail`, then close. |
| `openEvalRatePerSecPerListener` | Admission evaluation rate per listener (token bucket) | `64 / s` | Uniform `ProtocolError(NOT_AUTHORISED)` with no `message` and no `detail`, then close. |
| `openEvalRatePerSecTotal` | Admission evaluation rate across all listeners (token bucket) | `256 / s` | Uniform `ProtocolError(NOT_AUTHORISED)` with no `message` and no `detail`, then close. |
| `openMaxAssociationsPerListener` | Live Open Admission Control associations per listener | `256` | Uniform `ProtocolError(NOT_AUTHORISED)` with no `message` and no `detail`, then close. |
| `openMaxAssociationsTotal` | Live Open Admission Control associations across all listeners | `1024` | Uniform `ProtocolError(NOT_AUTHORISED)` with no `message` and no `detail`, then close. |
| `openMaxRoutesPerAdmission` | Live routes of one admission | `16` | One more `establish_route` is `MODULE_ERROR`, after its decision. |
| `openKeptPerAdmission` | Kept for one admission while it lives: replay answers, and as many ended route records | `64` | The oldest goes; its `request_key` is evaluated afresh. |
| `openKeptTotal` | The same for all admissions together | `4096` | The admission that has the most loses its oldest. |
| `openEndedRoutesKept` | Ended route records of all admissions that ended, together, for observation | `4096` | The oldest goes. |
| `openIdleMs` | An admission with no Runtime Control request and no traffic on a session | `300000` ms | Its routes end `failed` (`route-timeout`), then the admission ends and its connections are closed. |
| `openDiagnosticLines` | Things these consumers cause in one interval that are diagnostics of their own | `16` | What follows in it is counted, by what happened and why. |
| `openDiagnosticIntervalMs` | Such an interval, from the first thing that happens in it | `60000` ms | One diagnostic for what was counted in it. |
| `openDiagnosticsKept` | Their diagnostics kept, apart from all others, and as many of the Runtime's answers to them (`answers`) | `256` | The oldest of them goes. |
| `openHintIntervalMs` | Time in which one subscription to `inventory_changed` gets one hint at most for what these consumers did to one list | `1000` ms | What they do meanwhile waits for the next hint. |
| `openPendingBytes` | Runtime Control requests of one admission that wait or run in the Runtime, each counted with 1 KiB of its own | `65536` bytes (64 KiB) | Its connection's next frame is not read until enough of them have ended. The frame that passed the limit stays counted in `sharedLimit`. |
| `openMaxReevals` | Live admissions, and routes of theirs, evaluated again at once after a policy change | `16` | The other admissions wait their turn. What they ask for waits with them; one whose deadline passes meanwhile ends. A route of one that had its turn is evaluated when it is used. |
| `openControlWorkers` | Of the 8 threads that serve remote Runtime Control, those that Open Admission connections may keep busy | `4` | What else they ask for waits. |
| `openEvalWorkers` | Of the 4 threads that ask the Capability Authority, those that evaluations for Open Admission consumers may keep busy | `2` | Up to 256 more wait apart from the others; one more is an evaluation failure. |
| `openMaxOutgoing` | Associations this Runtime opens to others for its own consumers, live or being opened | `256` | One more `connect_remote` is `MODULE_ERROR`; nothing is contacted. |
| `openMaxOutgoingPerConsumer` | The same, for one consumer | `64` | The same. |
| First frame | Time for a connection's whole first frame | `remote.handshake_timeout_ms` (10 s) | Closed without a `ProtocolError`; its place is free again. |
| `VerdictWaitMs` | Time a Hello waits for the Runtime's verdict | 90 s | Uniform `ProtocolError(NOT_AUTHORISED)` for a Control Hello, `ProtocolError(MODULE_ERROR)` for one that redeems a ticket, then close; a verdict that comes later leaves no admission. |
| `sharedLimit` | Transport input and output held by all connections of one listener, beyond 16 KiB each | 128 MiB | The connection whose frame does not fit is closed ([CONFORMANCE.md](CONFORMANCE.md), "The tls-tcp carrier's limits"). |
| `progressWaitMs` | Time for the next 64 KiB of a frame body being read, or of output being sent | 10 s | The connection is closed. |
| Keep-alive, on both ends of the Control connection and of its provider sessions | Silence before the first TCP probe, time between probes, and probes without an answer | `remote.keep_alive_idle_ms` (15 s), `remote.keep_alive_interval_ms` (5 s), `remote.keep_alive_probes` (3) | The connection ends; with a Control connection, its admission, routes and sessions. |
| `unacknowledgedMs`, on both ends of the Control connection | Time that data sent may wait for the peer's system to acknowledge it | `remote.unacknowledged_ms` (30 s) | The same. |

The evaluations of live admissions, which the Runtime makes again ahead of each decision's end, count in the
first limits on evaluations too and go before new Hellos (G1489, G1490). One that finds no room waits for it;
an admission whose decision ends meanwhile ends with its routes. How to set the limits for that is in
[HOST-CONFIG.md](HOST-CONFIG.md), "Live admissions are decided again".

How a peer that no longer answers is noticed (G1353):

- This is what ends the admission of a consumer that vanished with a live subscription, and at the consumer's
  Runtime the association with a target that vanished. No decision's end does it, since each is replaced in time.
- The peer's operating system answers the probes, not its program. A phone whose app is suspended keeps
  its admission while its system answers. One that loses its network for 30 s loses the admission, and has
  to connect again.
- A Runtime that has stopped while its system still answers is not noticed this way. A consumer's
  `close_route` ends the route then ("A `close_route` without an answer", above).
- A provider session has no limit on unacknowledged data. On Linux that limit also ends a connection whose
  peer answers but has no room for more, which is what a consumer looks like that takes its events late.
  The cost: Linux sends no keep-alive probe while data waits for an acknowledgement, so a session whose
  path is lost with data under way ends only when the system gives up sending it again, by its default
  after about 15 minutes, or with its Control connection.
- `logos.remote.tls-tcp` connections have neither yet.
- A socket option that the system refuses is said once per process, and the connection goes on.

The engine's own limits, those named `open…`, are set in the application configuration
(`remote.open_admission`; [HOST-CONFIG.md](HOST-CONFIG.md), "Open Admission limits").

What stays after an admission ends is its audit records and the records of its ended routes, which
`list_routes` shows with their state and failure code. Every admission is a new consumer, so its replay
answers, tickets and cached decisions could never be used again, and they are dropped when it ends. The
ended routes of all such admissions have one limit (`openEndedRoutesKept`); one in which a provider's
call still runs counts from when that call returns. The forwarded consumers of an enrolled Runtime keep
the ordinary limits, 4096 replay answers and 4096 ended routes each.

No load of such callers pushes out what the Runtime records of enrolled Runtimes and local modules. Their
diagnostics, their records in the authority's audit log (`audit.admission_records`) and their call
records (`call_audit.admission_call_records`) each have a limit of their own.

What `sharedLimit` means for a provider with many consumers:

- An answer counts twice while the listener relays it, once as it comes from the provider and once as
  it waits for its consumer, and in full until the consumer has taken all of it. The default relays
  about four answers of 16 MiB, the largest frame, at one time, or more of smaller ones.
- One answer more does not wait for room: its connection is closed, and the calls open on it fail with
  `TRANSPORT_ERROR`.
- While the limit is filled, whether by many consumers or by a few that take their answers as slowly as
  `progressWaitMs` allows, only large frames fail: those over 16 KiB, and a provider's answers over
  8 KiB, because they count twice. Smaller ones pass, so admission, Runtime Control and small calls go
  on.
- The limit has no setting yet.
