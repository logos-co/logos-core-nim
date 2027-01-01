# Capability Authority policy: `logos-core-nim.authority-policy.v1`

The Capability Authority (CA §1-§11) decides route, call and grant requests for the Runtime. Its rules
are deployment input (BCP l.365): this page is the format, what each rule means, and how a deployment
runs the authority (BCP l.364, l.373, l.385, l.399-400). The authority is built as the `direct_static`
module `logos_capability_authority` (DECISIONS I84). The host configuration kind that selects it comes
with step 8b; until then the host configuration's `policy` is `allow-all` only (HOST-CONFIG.md).

| | |
|---|---|
| Identifier | `logos-core-nim.authority-policy.v1` |
| Encoding | one Logos deterministic-CBOR value (INTERFACE §4.4), nothing after it |
| Schema | `lcn.authority_policy`, below (`src/logos_core/authority/policy.cddl`) |
| Digest | BLAKE3 of the bytes: a changed digest is a new policy revision |

A policy that does not decode, is not canonical, breaks a rule below or names something that does not
resolve is refused whole: the authority does not start with it, and `replacePolicy` keeps the policy
it has.

## The format

```cddl
; logos-core-nim.authority-policy.v1: the Capability Authority's policy input
; (BCP l.365; DECISIONS I84). One Logos deterministic-CBOR lcn.authority_policy
; value. docs/AUTHORITY-POLICY.md documents each rule.
;
; Every array is a set: strictly ascending by its elements' deterministic-CBOR
; bytes, with no duplicates (CA l.133-140 applied to this input), and non-empty,
; except a method or event list, which permits none of that kind when empty
; (CA l.129). The checks the schema cannot express (order, non-empty arrays, the
; source pattern, bounds, names that resolve, restricted declarations, a
; target-denied rule that names no target) are applied when the policy is
; loaded (authority/policy.nim).

lcn.authority_policy = {
  format: "logos-core-nim.authority-policy.v1",
  source: tstr .size (1..128),
  ? decision_validity_ms: uint64,
  ? remote_use_decision_ttl_ms: uint64,
  ? audit: { ? records: uint64, ? admission_records: uint64 },
  rules: [* lcn.ap_rule],
}

lcn.ap_rule = lcn.ap_allow / lcn.ap_deny / lcn.ap_issue / lcn.ap_revoke / lcn.ap_inspect

lcn.ap_allow = {
  kind: "allow",
  subject: lcn.ap_subject,
  scopes: [* lcn.ap_scope],
  ? commitment: lcn.ap_commitment,
}

lcn.ap_deny = {
  kind: "deny",
  subject: lcn.ap_subject,
  scopes: [* lcn.ap_scope],
  ? code: "consumer-denied" / "target-denied",
}

lcn.ap_issue = {
  kind: "issue",
  subject: lcn.ap_subject,
  targets: lcn.ap_target,
  scopes: [* lcn.ap_scope],
  ? max_validity_ms: uint64,
}

lcn.ap_revoke = {
  kind: "revoke",
  subject: lcn.ap_subject,
  targets: lcn.ap_target,
}

lcn.ap_inspect = {
  kind: "inspect",
  subject: lcn.ap_subject,
  ? grants: lcn.ap_target,
  ? audit: lcn.ap_target,
  ? policy_changes: true,
}

; G47 facts. Fields AND, list entries OR. [G415; owner decision B5, item O1 (a)]
; A subject that names no Runtime matches local instances only; a consumer of
; another Runtime (a forwarded consumer, RUNTIME l.1685-1699) is matched only by
; a subject whose runtimes names that Runtime, and only while that Runtime is
; actively enrolled. So {} matches any local instance. runtimes holds lowercase
; UUIDv4 Runtime ids, never this Runtime's own, and is never combined with
; modules, signers or packages, which a forwarded consumer does not carry. In an
; inspect rule's grants and audit, a subject naming no Runtime covers the
; records of every consumer, local and forwarded (O1's inspect choice (x)).
lcn.ap_subject = {
  ? runtimes: [* tstr .size (1..128)],
  ? instances: [* tstr .size (1..128)],
  ? modules: [* tstr .size (1..64)],
  ? signers: [* bstr .size 48],
  ? packages: [* tstr .size (1..128)],
  ? admission: true,
}

; [G415] What provider selectors and the targets of runtime-control and
; module-execution scopes name: this Runtime's own instances and providers
; (RUNTIME l.1829, l.2541-2542), so no runtimes.
lcn.ap_selector = {
  ? instances: [* tstr .size (1..128)],
  ? modules: [* tstr .size (1..64)],
  ? signers: [* bstr .size 48],
  ? packages: [* tstr .size (1..128)],
}

lcn.ap_target = lcn.ap_subject / "self" / "issued"

lcn.ap_scope =
  lcn.ap_provider_access / lcn.ap_runtime_control / lcn.ap_module_execution /
  lcn.ap_remote_trust / lcn.ap_remote_use / lcn.ap_admission /
  lcn.ap_permission

lcn.ap_provider_access = {
  kind: "provider-access",
  contract: logos.schema_commitment / "capability-authority" / "runtime-control",
  actions: [* lcn.ap_action],
  ? providers: lcn.ap_selector,
  ? access: lcn.ap_access,
}

lcn.ap_action =
  "discover" / "establish-route" / "renew-route" / "call" / "publish-event" /
  "subscribe-event"

lcn.ap_access = {
  ? methods: [* lcn.ap_decl],
  ? publish_events: [* lcn.ap_decl],
  ? subscribe_events: [* lcn.ap_decl],
}

; [G574, G1395] A runtime-control rule naming no `runtimes` covers this
; Runtime only. `runtimes` holds lowercase UUIDv4 Runtime ids, never this
; Runtime's own. In a deny rule such a pattern refuses every remote use of
; those Runtimes, at any address, and has no `methods`, `events` or `targets`.
; In an allow or issue rule it allows nothing, and the load report names it:
; remote use is allowed for one address at a time, with `remote-use`.
lcn.ap_runtime_control = {
  kind: "runtime-control",
  ? methods: [* lcn.ap_decl],
  ? events: [* lcn.ap_decl],
  ? targets: lcn.ap_selector,
  ? runtimes: [* tstr .size (1..128)],
}

lcn.ap_module_execution = {
  kind: "module-execution",
  targets: lcn.ap_selector,
  actions: [* ("start" / "stop")],
  ? modes: [* ("direct" / "local-transport")],
  ? placements: [* ("process" / "sandbox" / "container")],
  ; [AMEND CA §3, §3.3] Absent = empty set on allow/issue (permits no host group);
  ; absent on deny = matches both solo and host-group starts. When present,
  ; modes MUST be ["local-transport"] and placements MUST be ["process"].
  ? host_groups: [* tstr .size (1..128)],
}

; A permission scope (CA l.214-218; DECISIONS I93): the name, and the broadest
; constraints allowed (one deterministic-CBOR value of the definition); without
; constraints any conforming value. Both are checked against the selected
; permission profile when the policy is loaded. A start is allowed only by one
; rule holding its execution scope and every permission scope (G207).
lcn.ap_permission = {
  kind: "permission",
  permission: tstr .size (1..128),
  ? constraints: bstr .size (1..1048576),
}

; [SPEC CA §3.4] Changes to remote trust records. A rule without remote_runtime
; covers every other Runtime, one without profile every transport profile; a
; requested scope always names both.
lcn.ap_remote_trust = {
  kind: "remote-trust",
  ? remote_runtime: tstr .size (1..128),
  ? profile: tstr .size (1..128),
  actions: [* ("provision" / "refresh" / "revoke")],
}

; [SPEC CA §3.6, §3.7; PLAN-C1; Owner A4] Exact remote listener address, export
; reference, and remote binding input shapes matching logos.runtime / CA §3.
lcn.ap_remote_address =
  {
    transport: "tls-tcp",
    host: tstr .size (1..255),
    port: uint16,
    ? server_name: tstr .size (1..255),
    profile: tstr .size (1..128),
  } /
  {
    transport: "quic",
    host: tstr .size (1..255),
    port: uint16,
    ? server_name: tstr .size (1..255),
    profile: tstr .size (1..128),
  }

lcn.ap_export_reference = {
  listener: lcn.ap_remote_address,
  provider: tstr .size (1..128),
}

lcn.ap_remote_binding = {
  runtime_instance_id: tstr .size (1..128),
  address: lcn.ap_remote_address,
  ? admission: lcn.ap_export_reference,
}

; [SPEC CA §3.7; Owner A4] Source-side remote binding acquisition and continued
; use. Containment is exact deterministic-CBOR equality of `binding`.
lcn.ap_remote_use = {
  kind: "remote-use",
  binding: lcn.ap_remote_binding,
}

; [SPEC CA §3.6] Target-side Open Admission scope (evaluate-only; prohibited in
; issue rules and grants). `validity_ms` bounds the finite `valid_until` on allow.
lcn.ap_admission = {
  kind: "admission",
  export: lcn.ap_export_reference,
  ? validity_ms: uint64,
}

; a declaration root, or a name the contract's pinned schema resolves (only with
; "capability-authority" or "runtime-control")
lcn.ap_decl = bstr .size 32 / tstr .size (1..128)

; logos.capability_authority.commitment_requirements, repeated (test_nimgen)
lcn.ap_commitment = {
  ? request: "retain-root",
  ? response: "retain-root",
}
```

Rules have no order, and every array is a set: the authority sorts nothing it receives. Write each
array in ascending order of its elements' deterministic-CBOR bytes, with no duplicates. The policy is
refused otherwise ("not a set").

| Field | Meaning |
|---|---|
| `source` | `[a-z0-9][a-z0-9._-]{0,127}`. Names the policy in logs; not used for decisions. |
| `decision_validity_ms` | How long an allow from a rule stays valid: 1,000 to 86,400,000 ms, default 3,600,000. An allow from a grant ends at the earlier of this and the grant's `expires_at`. It also sets how often each live Open Admission is decided again, and so how many audit records that makes (docs/HOST-CONFIG.md, "Live admissions are decided again"). |
| `audit.records` | How many audit records are kept: 1,024 to 1,048,576, default 65,536 (below, "Retention"). |
| `audit.admission_records` | How many of them are kept for what the consumers of Open Admission cause, beside the others: 1,024 to 1,048,576, default 16,384. |
| `rules` | At least one rule. |

## Rules

**`allow`.** A consumer matching `subject` may do what the rule covers whole: every requested scope
inside some pattern of this one rule (DECISIONS G207). An `evaluate` the rule covers is allowed with
`requested_scopes` as `allowed_scopes` and `valid_until` = now + `decision_validity_ms`. `commitment` adds call-record retention requirements to the decision (the
Runtime's call records, `docs/HOST-CONFIG.md` `call_audit`); the decision's commitment is the union of
the request's, every covering rule's and every supporting grant's.

The rules for the module through which an app that contains the Runtime calls others are made by a program,
`lcn-app-config` ([APP-BRIDGE.md](APP-BRIDGE.md), which also says why each of them is needed).

**`deny`.** A consumer matching `subject` is refused a request when any of `scopes` covers any
requested scope, a permission scope included, with `code`. Deny overrides allow and every grant: rules
have no order. A rule states one code (CA l.783-784; DECISIONS G377):
- `consumer-denied`, the default, denies the consumer the operation;
- `target-denied` denies it for the targets the rule names. Only a rule whose every pattern names a
  provider, module or instance may say it: a pattern with `{}`, no `targets` or `providers`, or a
  permission is refused at load.

When several deny rules match, the answer is `consumer-denied` if any of them says it, else
`target-denied` (CA l.794), whichever rule comes first. A deny names no grant and no validity.

*Changed with the re-pin to `6cac8335`:* a deny rule with no `code` answered `scope-denied` and now
answers `consumer-denied`, and a policy naming `scope-denied` as a code no longer loads.

**`issue`.** A module matching `subject` may issue grants to targets matching `targets`, for scopes
that some of `scopes` covers, valid for at most `max_validity_ms` (a grant without `expires_at` needs
a rule without `max_validity_ms`). `targets` is a subject or `"self"` (the issuer itself). A caller no
`issue` rule matches is denied `not-granted` before anything it names is looked up, so issuance
reveals nothing about other instances (CAP-0262, CAP-0263). A caller with an `issue` rule that does not
fit is denied `scope-denied` when one of its `issue` rules covers the action of a requested scope,
whatever its targets, and `not-granted` otherwise (G377; issuance has no deny rule, so neither
`consumer-denied` nor `target-denied`).

**`revoke`.** A module matching `subject` may revoke grants whose target matches `targets`: a subject,
`"self"` (grants targeting the caller) or `"issued"` (grants the caller issued). A module may always see
the grants it may revoke.

**`inspect`.** A module matching `subject` may read:
- `grants`: grants whose target matches (`get_grant`, `list_grants`), and `"self"` or `"issued"` as for
  `revoke`;
- `audit`: records whose subject matches (`query_audit`); `"self"` is a record whose consumer or
  target is the caller, `"issued"` a record of a grant the caller issued;
- `policy_changes: true`: the policy-change records.

A module no rule lets see something gets `grant-not-found` for it, or an empty result, never an error
that tells it the thing exists.

### Subjects and facts (G47)

A subject is a set of facts that must all match; within one field, any entry matches. `{}` matches
every local instance.

| Field | Matches |
|---|---|
| `runtimes` | the Runtime that owns the consumer: only for a consumer of another Runtime (G415) |
| `instances` | the instance id |
| `modules` | the module name |
| `signers` | the exact 48-byte signer public key of the instance's accepted selection |
| `packages` | the package name of the instance's accepted selection |

The facts come from the engine's own registry, not from deployment input and never from a request's
fields: for the consumer, the target, and the instance backing each provider, the module name and the
retained selection (RUNTIME l.3388). The authority reads them over a protected in-process path, not
through Runtime Control (CA l.107) and not through `evaluate` (l.108).

- **Freshness.** Module name and package identity (`package`, `version`) are fixed for an instance's life
  (RUNTIME l.3411, l.3490). For package-backed instances, `selection.signer` is the signer the last Package
  Manager handoff of this run verified: at creation for form `(a2)`/`(b)` instances created in this run, at the
  first start's handoff for configured form `(a)` instances and for every instance after a restart of the
  Runtime. It is refreshed on equal-commitment signer rotation before the next admission and cleared when a
  handoff is refused or unavailable (`PKG-0423`, `PKG-0424`, `RUN-0996`; DECISIONS G696, I179, G726). What an
  earlier run verified is provenance and never a policy fact. Each signer update bumps the attribute source's
  version (so `FactsView` refreshes on the next evaluation, grant, or audit operation) and evicts
  cached decisions for the instance as consumer, target, or backing provider. At retirement the instance is
  removed, so every later evaluation sees it as unknown (`invalid-request`).
- **Failure.** When the facts cannot be read, `evaluate` fails `authority-unavailable`; it is never
  a deny (CA l.109). A package-backed instance with no current signer is the same case for the decisions that
  depend on it (DECISIONS G727): when a `deny` rule naming `signers` would apply if the signer were the one it
  names, or when no rule or grant allows the request and an `allow` rule naming `signers` would, `evaluate` fails
  `authority-unavailable` (`issue_grant` too, for an `issue` rule). A policy that names no signers is not affected.
  A start can depend on the signer in its `module-execution` rule, which is decided after the handoff of that
  start. It cannot in the `runtime-control` rule for `start_module`: such a request names its target's module
  beside the instance, and only `targets` with `modules` alone cover it (G295), whether the signer is known or
  not.
- **Non-package instances.** Direct and non-package hosted implementations have no signer or package, so
  only `instances` and `modules` can match them. A rule with `signers` or `packages` matches no non-package
  instance; that is a known absence, not a missing fact.
- **Trust.** Rules name exact signer keys, not trust anchors. Changing which signer keys policy allows is a
  policy revision, with its own `policy_changed` event (invalidating dependent running executions and cached
  decisions); rotating a package's signing key under an equal manifest commitment refreshes the instance's
  `selection.signer` in the attribute source before the next admission.
- **Consumers of another Runtime** (owner decision B5, item O1 (a); DECISIONS G415). A Runtime with an
  active `logos.remote.tls-tcp` enrollment may forward Runtime Control for the consumers it owns
  (RUNTIME l.1686-1693). The authority learns the enrolled Runtimes from logosd at its realization, never
  from a request. **A subject that names no Runtime matches local instances only; a consumer of another
  Runtime is matched only by a subject whose `runtimes` names that Runtime, while it is enrolled.** Its
  facts are its instance id and its Runtime, so `{"runtimes": [R], "instances": ["m1"]}` matches the
  consumer `m1` of R and nothing on this Runtime, and `{"instances": ["m1"]}` never matches it (an
  instance id is scoped to its Runtime, l.2549-2550). `runtimes` holds lowercase UUIDv4s, never this
  Runtime's own id, never beside `modules`, `signers` or `packages`, and is never empty; an id with no
  enrollment loads, matches nothing, and the load report names it. Provider selectors and the targets
  of `runtime-control` and `module-execution` scopes (`lcn.ap_selector`) take no `runtimes`: they name
  this Runtime's own records (l.1829). In an `inspect` rule's `grants` and `audit`, a target naming no
  Runtime covers every consumer's records, local and forwarded (O1 (x)); `runtimes: [R]` narrows it to
  R's. A grant target on an enrolled Runtime is issued without its instance being checked (CA l.77); on
  any other Runtime it is `invalid-request`. With `remote.enabled`, `policy: allow-all` refuses the
  start (O1 (i)), and the engine never lets allow-all, test or derived rules decide for a forwarded
  consumer.
- **History.** A grant's target and an audit record's subject are matched with the facts as they were
  when the grant or record was made, so a retired address can still be filtered (CA l.79-80). These
  snapshots never authenticate anything (l.81). A failure recorded before the consumer's facts could be
  read carries its instance id alone, which matches no subject naming modules, signers or packages. A snapshot
  taken while a package-backed instance had no current signer has no signer either (DECISIONS G727).

### Scope patterns

A pattern covers a requested scope when everything the scope asks for is inside the pattern:

- **`provider-access`.** `contract` is a schema commitment or one of the two symbolic contracts,
  `"capability-authority"` and `"runtime-control"`, resolved to the pinned roots of their mirrored
  schemas. `actions` must hold the requested action. `providers`, when present, must match the
  instance backing the requested provider. `access`, when present, must hold every requested method
  and event root; when absent, any.
  **A pattern covers its own contract only, never an interface that the contract implements** (DECISIONS
  G1425). Two things are needed for a consumer to use an interface of a module:
  - *The consumer asks for a route to the interface.* On a route to the module's contract an interface's
    method is answered `LOGOS_ERR_METHOD_NOT_FOUND` and a subscription to its event
    `LOGOS_ERR_NOT_AUTHORISED`, whatever the rules say. A request for a route to the module's contract whose
    access lists a method or an event of an interface is refused as a whole, with `LOGOS_ERR_INVALID_PARAMS`
    when the rules allow the request and `LOGOS_ERR_NOT_AUTHORISED` when they do not: there is no route, not
    for the module's own methods either.
  - *A pattern on the interface's root allows it*, beside the one on the module's contract. Without it the
    route to the interface is `LOGOS_ERR_NOT_AUTHORISED`. In the `access` of a pattern on the module's
    contract, an interface's method or event gives nothing: move it to the interface's pattern.

  For the interface's events the module itself needs `publish-event` on the interface's root. Without it
  the events are dropped: the subscriber hears nothing, and neither side gets an error. (Only for an event
  that the module publishes within a call does the module read `LOGOS_ERR_NOT_AUTHORISED`.)
  A `deny` on an interface holds the same way: it refuses the interface whatever is allowed on the module's
  contract.
  *A policy from before 0.7.0:* the Runtime let a route to the module's contract carry the interfaces'
  methods and events too, so an `allow` on that contract without `access` gave them, and a `deny` on the
  interface did not stop it. Such an `allow` now gives the module's own methods and events. The policy still
  loads.
  A `deny` on the module's contract stopped the interfaces' methods and events too, and now it stops none of
  them. The update alone opens nothing, since no pattern allows the interface yet. Where such a `deny` was meant
  for a method or an event of an interface, repeat it on the interface's root before you allow the interface.
  No diagnostic names such a rule.
  *Where to look:* when a module calls a method of an interface, or subscribes to its event, on a route to
  the contract of another module of this Runtime, a diagnostic names the caller, the method or event, and
  the interface's root, which is the `contract` of the pattern to write. One line for a caller and an
  interface, at most eight for a caller, and none of them twice before the Runtime starts again. There is none
  when the consumer or the provider is in another Runtime, for a request refused because its access lists an
  interface's method or event, or for an event dropped because `publish-event` is missing.
- **`runtime-control`.** Runtime Control methods and events, and the instances they target. An absent
  list is any; an empty list is none. **Two exceptions keep methods and events apart** (DECISIONS G701). A
  pattern that lists `events` and has no `methods` covers no method call, in an allow or a deny rule. In a
  `deny` rule, a pattern that lists `methods` and has no `events` covers no event subscription. In an allow
  rule such a pattern does cover events. To deny events, write them: `methods: []` with the `events`, or with
  no `events` for every one. A method request carries no event list, so a `deny` that lists a method and has
  `events` beside it, an empty list too, would refuse none of its methods: it is refused at load (DECISIONS G1381).
  Write two patterns. *A policy from before G701:* a `deny` with `methods` and no `events` refused
  event subscriptions too, and no longer does; add that scope to keep it so.
  A pattern that names no `runtimes` covers this Runtime only (DECISIONS G574). One with `runtimes`
  (lowercase UUIDv4 ids, never this Runtime's own) is for `deny` rules (DECISIONS G1395): it refuses
  every remote use of those Runtimes, that is `connect_remote` and what goes on over a connection, at
  any address, under Mutual Runtime Enrollment and Open Admission, whatever an allow rule or a grant
  permits. The Runtimes need no enrollment. When it arrives in a running Runtime, what is open to them
  ends. It refuses remote use only, not a change to their trust records: deny that with `remote-trust`.
  A `deny` that has `methods`, `events` or `targets` beside `runtimes` is refused at load: to refuse a
  part, write the rule in the target Runtime's policy.
  In an `allow` or `issue` rule a pattern with `runtimes` allows nothing, whatever else it has. Until
  spec revision `513c8faa` it allowed `connect_remote`; now each address of the other Runtime, that of
  its Runtime Control and each at which its providers are reached, needs a `remote-use` pattern. The
  old rule still loads, and the load report has a line for each of these patterns. The report is made
  when the configuration is read: a policy that replaces it in a running Runtime is not reported. A
  pattern with `targets` covers only a request that names its
  subjects (instances, modules or providers) and no route. So it never covers a request that names no
  subject: a list method (`list_modules`, `list_routes`, `list_remote_listeners`), a Runtime Control
  subscription, a Runtime-wide method or `establish_route`. Nor does it cover `renew_route` or
  `close_route`, which name a route. Deny rules match the same way: a `deny` with `targets` does not
  apply to a list, so a list that an allow rule permits shows every record, the deny's targets'
  included (see "Never narrowing" below; DECISIONS G402). To keep a module from seeing records, grant
  it no list method.
  A lifecycle or observation request names its target's module beside the instance, and only
  `targets` with `modules` alone cover it (G295). So the `targets` of a `deny` scope name modules
  alone; any other is refused at load, since it would refuse no such request of an instance or a
  module. To deny every target, leave `targets` out: `targets: {}` is refused as well. An `allow` with
  other `targets` loads, and allows none of them.
- **`module-execution`.** Starting or stopping instances matching `targets`. `modes` and `placements`
  restrict how; `placements` needs `modes` to be exactly `["local-transport"]`.
  Optional `host_groups` (`[AMEND CA §3.3]`; `D32`) lists the host-group names the rule permits for
  hosted `process` placement (each `1..128` UTF-8 bytes, strictly ascending, unique; refused beside
  `"direct"` mode or any placement other than `"process"`). Absent `host_groups` means the empty set
  (permits solo execution only, never any host group); a listed host group also permits solo execution
  in a Module Host of its own.
- **Clean start across the `shared-module-host` overlay (`Q-E` Option 1).** Extending
  `logos.capability_authority.module_execution_scope` with `host_groups` changes the Capability
  Authority contract root. Opening a pre-overlay CA state directory (`meta.cbor` pinned to the
  pre-overlay `6cac8335` contract root) fails closed cleanly; start with a fresh state directory.
- **`remote-trust`.** Changes to the Runtime's remote trust records (CA §3.4): `provision` establishes
  active trust where no active record is in effect, `refresh` replaces an active record with another
  active one, `revoke` installs a revoked record. Without `remote_runtime` the pattern covers every
  other Runtime, and without `profile` every transport profile; this Runtime's own id is refused. A
  request always names one record and one action, and so does the decision, however wide the rule is.
  The host that applies a change for a module asks first (`runtimeAuthorizeRemoteTrust`), once per
  record. An allow admits the change only: it validates no record and authorizes no remote use.
- **`permission`.** A permission the selected permission profile defines (`docs/PERMISSIONS.md`), with
  the broadest `constraints` allowed. The pattern covers a requested permission scope of the same name
  whose constraints are contained in the pattern's under the definition's containment (CA l.132); with
  no `constraints`, any conforming value. A pattern naming a permission the profile does not define, or
  constraints that do not conform, refuses the policy.

**Names and roots.** A method or event is named by its 32-byte declaration root, or by its name for the
two symbolic contracts only. Names resolve when the policy is loaded; an unknown name refuses the
policy. Event names may omit the `_event` suffix.

**Never narrowing.** The authority allows what was asked or nothing; it never answers with less (CA
l.124). As modules see it:
- an `all-runtime-visible` discovery is all or nothing per contract;
- a route asked for with unconstrained `access` is refused whenever the covering rule or grant
  constrains methods or events. Ask for the methods and events you need.

**Restricted declarations** (CA l.924, l.1423; RUNTIME l.1578). Whatever the rules say, no rule or
grant contains a `subscribe-event` naming `grant_changed` or `policy_changed` on the authority's
contract (those events go only to the Runtime):
- such a request is denied `scope-denied` when an allow rule or active grant covers its action (an
  allow rule for `subscribe-event` on the authority's contract, say), and `not-granted` otherwise;
- an `issue_grant` naming one is answered the same way from the caller's `issue` rules;
- a policy rule naming either is refused at load, and so is a grant scope naming one.

Routes, `discover` and `renew-route` to the authority with unconstrained `access` are ordinary scopes.

**`evaluate` for oneself** (CA l.1416-1421; DECISIONS G378, G379). The Runtime evaluates on its
protected path. A module may also call `evaluate`, with itself as `consumer` and never with
`execution_renewal`, when an allow rule for it, or an active grant to it, names a `call` of `evaluate`
on the authority's contract in `access.methods`:
- only a scope that names `evaluate` contains a call of it. A rule, grant or `issue` rule with no
  `access`, or no method list, never does: the right comes from naming it, never "merely because" of
  another (l.1419-1420). A deny rule matches it like any other method, so a broad deny still denies it;
- the authority checks the right itself, before evaluation begins: under the internal `allow-all`
  policy the Runtime never asks it about the route call, and over a transport nothing else does. A
  module without it, or naming another consumer, is `not-authorised`, and nothing is recorded;
- **a module asks only about itself** (G379, an interim on TF-61). Its scopes name no instance and no
  provider but its own: any other, known or not, is `invalid-request`, so the answer tells it nothing
  about other instances. An execution scope names its own instance. A scope that names no provider
  (a contract, say) goes to a decision;
- its evaluations share the log and the backlog with the Runtime's: a module with the right can push
  older records out of a bounded log, and can fill the backlog so that every evaluation fails closed
  until it drains (Audit retention).

**Permission scopes** (CA l.214-218, l.383-388; DECISIONS I93). The host selects a permission profile
in protected configuration (`docs/HOST-CONFIG.md`, `permissions`); the authority gets the same profile
through its wiring. A permission scope names no target: it is tied to the start it stands beside, and
only there.
- **A start needs its execution scope and its permission scopes in the same rule or grant.** Two
  separate grants, or two rules, that cover the request only together are denied (G207, our choice
  under TL-04). A rule allowing `logos-core-nim.host-ambient` on its own would otherwise lend it to
  every module its subject may start.
- A permission scope beside anything but one `module-execution` `start` is `invalid-request`, with and
  without a profile (CA l.476-478).
- With no profile selected every permission scope is `unknown-permission`, and a policy with a
  permission pattern does not load. The Runtime then sends none (the constant form of
  `docs/HOST-CONFIG.md`, G229).

## Grants

- **Issuer.** `issuer` is never taken from a request: it is the calling module, or `protected-policy`
  with the `source` the protected issuance gives. Protected issuance and revocation are a Nim call for
  the embedding host (`issueProtected`, `revokeProtected`); their records have no consumer.
- **Validity.** `expires_at` must be in the future. An expired grant supports nothing. The expiry is
  recorded once, at `expires_at`, even when the authority was down then.
- **Revocation** keeps the time and reason. Revoking a revoked grant returns it unchanged and records
  nothing (CA l.811), protected revocation included. Revoking an expired grant is `grant-not-active`.
- **Use.** A grant supports an evaluation when its target is the consumer, it is active, and it covers
  the whole request: every requested scope inside one of its scopes (G207). Permission scopes are
  contained through their definitions (CAP-0021). When several do, the decision names the one that lasts longest (no
  `expires_at` first, then the latest, then the lower id) and ends with it. Without a supporting rule
  or grant the deny is the first that applies (CA l.785-789, l.794): `grant-revoked` when a revoked
  grant alone would contain the whole request, else `grant-expired` when an expired one would, else
  `scope-denied` when an allow rule or active grant covers the action of a requested scope, else
  `not-granted`. Under G207 one rule or grant holds the whole request, so a mix of revoked and expired
  grants is never counted together (TL-04).
- **Ids.** `d-` and `g-` ids carry a random prefix drawn at every start, so ids never repeat, even for a
  copied state directory.

## Error codes and the order of checks (TL-04, extended)

The specification orders the denial codes (CA l.779-794): the first in its table that applies. This
order assigns the rest, and places the denials among the errors; the first that applies wins.

| Step | Condition | `evaluate` | `issue_grant` | `revoke_grant` | `get_grant` | `list_grants` | `query_audit` |
|---|---|---|---|---|---|---|---|
| 1 | Wrong caller kind, or `consumer` is not the caller; for a module's `evaluate`, no rule or grant naming it, or `execution_renewal` | `not-authorised` | same | same | same | same | same |
| 2 | Queue full, timed out before it ran, or authority closed | `authority-unavailable` | same | same | same | same | same |
| 3 | Form: set order or duplicates, shape (a permission scope beside anything but a `start`, for `evaluate`), `expires_at` not in the future, limit, cursor, `since > until` | `invalid-request` | `invalid-request` | | | `invalid-request` | `invalid-request` |
| 4 | A scope naming another Runtime's provider | `unsupported-scope` | same | | | | |
| 5 | A permission the selected profile does not define; then constraints that do not conform to their definition | `unknown-permission`; `invalid-constraints` | same | | | | |
| 6 | Facts unavailable, writes failing, out of ids or room, notification lost | `authority-unavailable` | same | same | same | same | same |
| 6a | No `issue` rule matches the caller | | deny `not-granted` | | | | |
| 6b | An unknown consumer, target, instance or provider; package facts that differ; for a module's `evaluate`, any instance or provider but its own (G379) | `invalid-request` | same | | | | |
| 7 | Grant unknown or hidden | | | `grant-not-found` | `grant-not-found` | omitted | omitted |
| 8 | Policy refuses | deny: the deny rules' code (`consumer-denied` before `target-denied`), `grant-revoked`, `grant-expired`, `scope-denied`, `not-granted` | deny: `scope-denied` or `not-granted` | `not-authorised` | | | |
| 9 | State | | | `grant-not-active` | | | |

- A caller the authority does not know (retired) is `not-authorised` for every module method, and
  nothing is recorded.
- Step 5 checks every permission name before any constraints, so an undefined name wins over
  constraints that do not conform (G205).
- Each code and denial has one fixed message, with no ids, paths or policy text.
- Steps 6a and 8 are recorded as denials. Steps 3 to 7 and 9, and step 8 of `revoke_grant`, are
  recorded as failures. Steps 1 and 2 are not recorded.

## Explicit permissions for bootstrap and system services (BCP l.365)

Nothing is allowed by default. A deployment needs at least:

- **The authority's own notifications.** `watch_changes` delivers `observed_change` events from the
  authority instance, so it needs `publish-event` for `observed_change` on its own contract.
- **Module consumers of the authority.** Routes to the authority and calls to the methods each module
  uses. `grant_changed` and `policy_changed` cannot be granted (above). A module that evaluates for
  itself needs a rule or grant whose `access.methods` names `evaluate` ("`evaluate` for oneself").
- **The orchestration instance.** Runtime Control and module execution for the instance named by the
  host configuration's `orchestration`. Step 8b states the exact rules when the binding lands. With a
  permission profile selected, each `module-execution` `start` pattern holds, in the same rule, a
  `permission` pattern for every permission the started instances' settings name: at least
  `logos-core-nim.host-ambient` (DECISIONS G110, G207).

The example below has them, plus an administration console that issues, revokes and inspects, a module
that is refused the authority altogether, and the rule that lets every module see its own grants and
records. It is a test input (`tests/test_authority.nim`): it loads as written.

```cbor-diag
{
  "audit": {"records": 65536},
  "rules": [
    {
      "kind": "allow",
      "scopes": [
        {
          "kind": "provider-access",
          "access": {"publish_events": ["observed_change"]},
          "actions": ["publish-event"],
          "contract": "capability-authority"
        }
      ],
      "subject": {"modules": ["logos_capability_authority"]}
    },
    {
      "kind": "allow",
      "scopes": [
        {
          "kind": "provider-access",
          "access": {
            "methods": [
              "get_grant",
              "issue_grant",
              "list_grants",
              "query_audit",
              "revoke_grant",
              "watch_changes"
            ],
            "subscribe_events": ["observed_change"]
          },
          "actions": ["call", "discover", "renew-route", "establish-route", "subscribe-event"],
          "contract": "capability-authority"
        }
      ],
      "subject": {}
    },
    {
      "kind": "allow",
      "scopes": [
        {"kind": "runtime-control"},
        {
          "kind": "module-execution",
          "actions": ["stop", "start"],
          "targets": {}
        }
      ],
      "subject": {"instances": ["orchestrator"]}
    },
    {
      "kind": "revoke",
      "subject": {"modules": ["admin_console"]},
      "targets": {}
    },
    {
      "code": "consumer-denied",
      "kind": "deny",
      "scopes": [
        {
          "kind": "provider-access",
          "actions": ["call", "discover", "renew-route", "establish-route", "subscribe-event"],
          "contract": "capability-authority"
        }
      ],
      "subject": {"modules": ["untrusted_tool"]}
    },
    {
      "kind": "inspect",
      "audit": "self",
      "grants": "self",
      "subject": {}
    },
    {
      "kind": "issue",
      "scopes": [
        {
          "kind": "module-execution",
          "actions": ["stop", "start"],
          "targets": {}
        }
      ],
      "subject": {"modules": ["admin_console"]},
      "targets": {},
      "max_validity_ms": 86400000
    },
    {
      "kind": "inspect",
      "audit": {},
      "grants": {},
      "subject": {"modules": ["admin_console"]},
      "policy_changes": true
    }
  ],
  "format": "logos-core-nim.authority-policy.v1",
  "source": "example.policy",
  "decision_validity_ms": 3600000
}
```

## Administration

- **Fixed per start.** The policy is read when the authority starts. Starting with a changed digest is
  the next revision, recorded as one policy-change record at that time; the same digest keeps the
  revision.
- **Live replacement.** `replacePolicy` is the only live path, a Nim call for the embedding host. A
  replacement with the same digest changes nothing. Otherwise the revision goes up, the change is
  recorded and made durable, and one `policy_changed` goes to the Runtime.
- **What a replacement ends.** A running module keeps its authorization when the authority can show that
  the new policy still allows it (CA §8, `affected_executions`). Adding an allow rule, a pattern or an
  instance ends nothing, unless the rule has a `commitment`. What a rule loses ends the instances it
  lists; for a pattern that names no instance they cannot be listed, and every execution a decision of
  the authority allowed ends. The same holds for a new `commitment`, for another `subject` or permission
  pattern in a rule, and for an added or removed deny. A shorter `decision_validity_ms` ends every one.
  The Runtime stops the modules whose authorization ends.
  A host group taken from a rule ends the instances the authority allowed to run in that group since it
  started, and no others.
- **No approval step.** There is no user-facing approval (BCP l.385 does not apply): whoever writes the
  policy decides.

## Limits (BCP l.375)

| Limit | Value |
|---|---|
| Scopes per request | 64, and at most 4,194,304 encoded bytes for the array (CA l.1199); past either, `invalid-request` |
| Queued module requests | 1,024; a request not started within 30 s is withdrawn (`authority-unavailable`) |
| Grants kept | 16,384; past it the oldest revoked or expired grant goes, and with all active, issuance is `authority-unavailable` |
| Audit records kept | `audit.records` (default 65,536), and `audit.admission_records` (default 16,384) of Open Admission consumers |
| Unwritten audit records | 4,096, of which at most 2,048 of Open Admission consumers, past which only their evaluations are refused; at 4,096, or while a write of audit state is failing, evaluations are `authority-unavailable` until the backlog is written (Audit retention) |
| Watches | 64, 8 per consumer, 256 queued notifications each |
| Executions in host groups remembered | 4,096 pairs of an instance and its groups; past it, taking a host group from a rule ends every execution |
| `list_grants` | default 100, at most 1,000 per page; a cursor lives 600 s and dies at restart |
| `query_audit` | at most 1,000 records; a result over the response budget is cut to the most recent records that fit (G51, UF-54) |
| A response | at most 15 MiB; a longer list is cut, with a cursor |

## State

**Where it lives.** The authority's state is its instance's state assignment (under the host's
`state_root`), not the Runtime store. A replacement authority instance gets a fresh assignment and
starts with no grants (RUNTIME l.3414).

| File | Content | Written |
|---|---|---|
| `lock` | held while the authority runs: a second authority on the directory does not start | at start |
| `meta.cbor` | format, Runtime id, authority contract root, policy digest, revision and time, the two audit floors, the last 64 policy-change records | at start, at a policy change, when a segment is dropped |
| `grants/<grant id>.cbor` | the grant, its target's facts, and its issue, revoke and expiry records | before each change takes effect |
| `audit/<16 hex>.cbor` | up to 256 other records, from the named sequence number; those of Open Admission consumers in files of their own | in the background, once the request queues are empty (Audit retention) |

- **Durability.** A grant change or policy change is on disk before it takes effect, before its event
  and before the reply. Evaluation records are acknowledged before they are written: see Audit
  retention below for what a crash can lose.
- **A failed grant or policy write** fails the change with `authority-unavailable` and nothing applied;
  evaluation keeps answering. The next change tries again. A failed write of audit records closes
  evaluation instead (Audit retention).
- **Protection at rest.** Owner-only directories (0700) and files (0600); no encryption. A directory
  others can read refuses to start.
- **Refusal to start**, with every file left as it is: state from another Runtime, written under
  another authority contract, in an unknown format, or a file that does not decode.
- **Contract replacement** (CA l.749-753). State carries the contract root it was written under. A
  different contract does not start, and Tier 4 has no migration: keep the old directory for its
  records.
- **Backup and rollback** (BCP l.399). Back up `state_root` and the Runtime store together, with the
  Runtime stopped. Restoring an older directory brings back every grant revoked since the backup, so
  never restore across a revocation.
- **Retention is two counts** (U6). `audit.records` bounds all consumers but those of Open Admission
  together, and the oldest go first, in whole segments, and only once written: one consumer's evaluations
  can push others' evaluation records out (CA l.1396 assumes otherwise). `audit.admission_records` bounds
  those of Open Admission consumers the same way. Whoever reaches such a listener causes an evaluation
  with each connection, and pushes out only the records of others like it. An evaluation whether a
  provider may publish an event to such a consumer's route is one of theirs too, though its consumer is
  the provider: the Runtime's identifier for such a route begins with `route-open-`. Grant records stay
  with their grant until the grant itself goes. State from before there were two counts may hold both kinds in one
  file; `audit.records` bounds those files.

**Audit retention** (CA l.1207-1214; DECISIONS G376). The point at which an evaluation's audit
record counts as retained, as CA l.1208 asks the deployment to define:
- **Acknowledged at the append.** The record is acknowledged when the authority appends it to its
  log in memory while fewer than 4,096 records (the backlog bound, Limits) wait to be written and no
  write of audit state is failing; for an Open Admission consumer, also while fewer than 2,048 of theirs
  wait. Only then does `evaluate` return its allow or deny. Otherwise the
  evaluation fails closed with `authority-unavailable` and no decision (CA l.1210, l.1214).
- **Written later.** Records go to `audit/` on a thread of its own, a second after the first of them,
  and no decision waits for that (DECISIONS G1526). No time bound is promised.
- **A disk that stands still** is no failed write. Decisions go on meanwhile, up to the backlog bound. A grant
  that is issued or revoked and a new policy do wait for the disk, and with them every evaluation that comes
  after. Once a write has taken three seconds, the Runtime's diagnostics say how many records wait, at most once
  a minute, and they say when the disk answers again.
- **What a crash loses.** An acknowledged record that the disk write has not reached when the process
  dies is lost: at most 4,096 records, the backlog bound. While the disk stands still that many can gather.
- **A failed write closes evaluation.** From the first failed write of audit state until a later
  write succeeds, every evaluation fails closed. The failure record is still attempted: it is
  appended while the backlog is under the bound, and absent past it (CA l.1211-1212).
- **Retention waits for the write.** No record is dropped by either count before it is on disk, so
  while writes fail the backlog bound is reached instead.
- **One point only.** This implementation offers this one acknowledgement point. A deployment that
  needs each record on disk before its decision cannot select that here.
- **Admission is unchanged.** A request refused before evaluation begins (its form, the 4 MiB scope
  bound, a full queue) gets the same answer whatever the audit state (CA l.1203-1205).
- **Retirement is not deletion** (BCP l.400). A retired instance's grants and records stay until
  retention removes them, and queries can still name its address.

**Call records** are made and kept by the Runtime, not the authority (CA l.1373-1374): `query_audit`
returns only the authority's records. Step 8b says where call records are read.

## `watch_changes`

- **Who.** A module, watching as itself: `consumer` is its own address. A `SYSTEM_SERVICE` caller, or
  a `consumer` naming another instance, is `not-authorised`. A watch is not audited: it changes
  nothing.
- **How to call it.** Asynchronously, and cancel it to end it: a synchronous call blocks the calling
  thread until the watch ends. Activate the `observed_change` subscription on the same route first. A
  change before the watch is registered is not delivered.
- **What arrives.** One `observed_change` per change the watcher may see under the policy and facts at
  that change: a grant it may inspect (an `inspect.grants` rule, or a `revoke` rule for the grants it
  issued), whole; a policy change only with `inspect.policy_changes`, with `changed_at` and both
  revisions and never `affected_executions`. It is published in the watch's invocation scope, so only
  the route the watch was called through receives it. Two equivalent watches get the same bytes; there
  is no watch id.
- **No snapshot.** There is no readiness signal: read the current state with `list_grants` and
  `query_audit` after the watch starts.
- **How it ends.** Cancellation (seen within 50 ms, with or without changes), the authority stopping,
  or its route ending gives `{}`. A watch that falls 256 changes behind ends with
  `authority-unavailable`; what it already delivered stays delivered. Ending a watch revokes nothing.
- **Limits.** 64 watches, 8 per consumer: past either, `watch_changes` answers `authority-unavailable`
  at once. A watch never holds up evaluation or the engine's notifications.

## Running the authority

The module is `logos_capability_authority`, a `direct_static` binding of the same name
(`caStaticRegistration()`), with a state assignment. The embedding host wires each instance before
starting it (RUNTIME l.1597, l.2981): `wireAuthority(stateDir, wiring)` with the policy bytes, the
Runtime id, the facts table, the clock and the limits, keyed by the instance's state directory. An
instance without wiring does not start (MODULE_ERROR). The wiring stays until `unwireAuthority`, so a
stopped instance starts again on the same state. Step 8b does this from the host configuration.

**Under logosd.** logosd's authority instance is `authority`. logosd merges the operator's rules in
daemon-config with its own system rules (S1-S5), which let the orchestrator and the `logosctl`
instance do their work and keep `logosctl` from stopping or reconfiguring the Module Loader, the
authority and itself; a deny wins, so an operator rule cannot undo them. It also provisions the
system instances' permission settings. [DAEMON.md](https://github.com/logos-co/logosd-nim/blob/master/docs/DAEMON.md) §5 lists the rules.
