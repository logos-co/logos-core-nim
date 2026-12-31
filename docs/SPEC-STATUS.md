# Spec status: what is built against which open item

> [!WARNING]
> **Spec Revision `91b1e4cd` + Provisional Spec Overlay (`D32` — `shared-module-host`, `D33`):** `master` (`v0.7.0-rc`) builds on `logos-lips` `draft/logos-core-module-specs` at `91b1e4cd` (`91b1e4cda0e6050e0a07e646ce2b123385c7827d`) plus `logos-sdk-common`'s rebased `spec/overlay/shared-module-host.patch` (proposed amendment `logos-lips` `98328ef0`, awaiting spec-owner acceptance; with its Appendix E, admission into a live host group, `G1477`). Builds from `master` do **not** conform to the published `91b1e4cd` contracts until the amendment is accepted; conformant `6cac8335` builds live on `release/v0.6.x`.
>
> - **`91b1e4cd` upgrade (`G1488`–`G1492`, `I252`):** An Open Admission lives on while its Runtime obtains a fresh decision before each one ends; the Hello's answer and `connect_remote` name no deadline any more (Runtime Control ABI 6, C mapping revision 8); the source Runtime asks for its next remote-use decision also for quiet bindings, and neither decision limits a session. The contract root of Runtime Control changes, so a Runtime of this revision and one of `513c8faa` cannot open Runtime Control to each other. Core claimed units at `91b1e4cd` + `D32`: **2,847/2,847** (`TRN` 376, `IFC` 160, `RUN` 1009, `CFG` 117, `LDR` 174, `PKG` 492, `CAP` 495, `SEC` 0, `BCP` 24).
> - **`513c8faa` upgrade (`D33`, `I226`, Owner A1–A4):** Retires `G122` (unified `logos.value_commitment`), `G86` (post-quantum TLS 1.3 `X25519MLKEM768` + `ML-DSA-65` + `TLS_AES_256_GCM_SHA384`/`TLS_CHACHA20_POLY1305_SHA256`), and `G498` (Package Manager `"denied"` code without `message`); renames `logos.runtime_enrollment` to `logos.runtime_trust`; adds 6-arg `connect_remote` + `remote_use_scope` (`remote_use_decision_ttl_ms = 300_000` ms `[IMPL]`), established provider `SessionRenewal` (`10`/`11`) with shared remote route sessions, `start_module` `request_key` + `get_start_receipt`, Call Evidence `common_schema`/`authority_schema_root` + `admission_reference` verifier check, and full target-side + consumer-side Open Admission over TLS/TCP (`logos.remote.open.tls-tcp`, `share_control_connection: false` always, 8 KiB pre-Hello cap, constant-time RFC 9266 + RFC 8446 §7.5 exporter proof before ticket redemption). Optional QUIC profiles (`logos.remote.quic`, `logos.remote.open.quic`) remain out of scope (`G702`). Core claimed units at `513c8faa` + `D32`: **2,839/2,839** (`TRN` 376, `IFC` 162, `RUN` 1004, `CFG` 117, `LDR` 174, `PKG` 492, `CAP` 490, `SEC` 0, `BCP` 24).
> - **Clean start (`Q-E` Option 1, `D33`):** Pre-upgrade CA state stores and legacy `logos.runtime_enrollment` trust files fail closed cleanly on open; no migration code is carried. (`logos-core-mobile-demo` remains pinned to pre-overlay `v0.6.x` until `98328ef0` is answered; `G1320`.)
> - **Windows host groups (`G1311`–`G1314`, Phase 6 `WS6-1`):** Both POSIX (Linux and macOS) and Windows now advertise `force_release: true` and `host_groups: true` on `hosted_dynamic` (`process` placement only; `sandbox` remains unadvertised on Windows per `G998`, and `host_channels` remains POSIX-only per `G1129`). `lib.mkLcnMember` builds UCRT `lcn_member.dll` (`LCN_MEMBER_API_VERSION 3`, zero `msvcrt.dll`), and `view_host_sandbox` has been retired (`G1321`, Stage R-A).

The specs are logos-lips `draft/logos-core-module-specs` at `91b1e4cd` (the `logos-lips` flake input, `I252`; previously `513c8faa` from 2026-12-20, `D33`, `I226`; `6cac8335` from the re-pin P0 to P9, 2026-11-18 to 2026-11-20, DECISIONS I104 to I113; `6a4dfa28` from
2026-11-10, before that `f4f83471`. The spec owner revised them after four reports in
`docs/logos-core/discussion/` of logos-lips:
`claude-spec-comments.md` (C-, CM-, IF-, EC-, TR-, RT-, CA-, PM-, SO-), `human-spec-comments.md`
(HC-), `claude-spec-comments-2.md` (NX-, NE-, NI-, NL-, NA-, NR-, ND-, NP-, NC-, NS-, NO-, NF-) and
`module-port-gaps.md`, and answered every item except the HC- items, the Fable 5.1 items (G151,
G153–G156) and NP-11 to NP-14. Work is ordered so the parts least likely to change are built first.
A follow-up report at 6a4dfa28, `claude-spec-comments-3.md` (TF-, TL-, TS-, TP-; logos-lips `68628d95`),
carries the gaps found since (DECISIONS G157–G166) and restates the unanswered ones. G167 was found
after that report (2026-11-11) and is not yet reported.

**Corrected 2026-11-11 (review against 6a4dfa28, items E2, E8, C10):** the paragraph above overstates
two things and is out of date on one. The owner answered two documents, `claude-spec-comments.md` and
`claude-spec-comments-2.md`; `human-spec-comments.md` has no reply, and `module-port-gaps.md` was never
committed to logos-lips. The items with no answer are NE-07, NL-12, NA-12, ND-10 (G151), ND-12 (G153),
NP-11 to NP-15 (NP-15 is G156) and the HC- items. Of the HC- items, the 6a4dfa28 text settles HC-01, 03,
05, 06, 08, 09, 11, 12 and 13 (`claude-spec-comments-3.md` Appendix C), so HC-02, 04, 07 and 10 stay
open. G154 (ND-13) is settled by spec text and G155 (ND-14) is moot. NE-07, NL-12, NA-12 and NP-14 have
no row below; `claude-spec-comments-2.md`, "Remarks on the responses", restates them. G167 is now
reported as TF-12 in `claude-spec-comments-3.md`, logos-lips `457527eb` (branch
`draft/logos-core-module-specs-discussion`). The re-pin's reports to that document add TF-53 on.
Line numbers in the rows below are those of the report that raised each item (`f4f83471`); the Status
column is current.

Paths below are where the files are since the SDK moved to `sdk/` (DECISIONS R7). Rows of
`docs/DECISIONS.md` keep the paths they were written with; `tools/restructure/pathmap.toml` maps them.

## Tiers at 6cac8335

A row that closed its tier records the tier's state then, with that revision's ids: the Tier 4b row's
BCP-0093 is BCP-0103 at 6cac8335 (re-pin P9).

| Tier | Area | State |
|---|---|---|
| 1 | Deterministic CBOR, BLAKE3, cdCDDLe, HASH, COMMITMENT | Built and adapted. Every risky interim the owner answered matched (G1, G2, G4, G6–G10, G12–G14, G119, G120, G122, G152); G11 moved to RFC 9682; floats and depth follow INTERFACE §4.4–§4.5.1 (I48). The commitment pipeline now counts containers, so it supports the full payload depth (I51). Open: G151, G153, G156 (Fable items, sent as ND-10, ND-12, NP-15) and G157; G154 is settled by spec text and G155 is moot. |
| 2 | INTERFACE acceptance and the C mapping | Rebuilt to C mapping revision 3: explicit bindings (`lcn-gen types --module`), per-document groups and root checks, interfaces importing supporting schemas, floats and depth in the payload decoder. Promoted on 2026-11-10 (ABI v2, part A): §2.4 `_FN_t` typedefs and `_CALL_` provider functions, §2.6 `_MODULE_` symbols (I64, I65). Part B: `abi/` mirrors every §5.2 struct (layout compared with `logos_types.h`) and holds the §2.4, §2.6, §2.9 and §5.2 checks (I66). Part C: the §2.6 provider call-surface descriptor, encoded from a binding and validated as an ABI caller must (I67). IFC gate 383/383. The common section of `logos_types.h` waits on G158. Settled at 6cac8335 (re-pin P2): the §5.2 listing, copied (I26). |
| 3 | TRANSPORT sans-I/O; PM artifacts | TRANSPORT receiver and sender rules done, with §3.4 and the per-connection part of §8.6 now claimed; §8.1.2 system-service sessions are a non-claim (a MAY profile that G48 leaves unused by keeping the Loader and CA direct; step 10a); G165 is open for the Tier 4 publish adapter. LGX done (I49). Package signing is SLH-DSA-SHA2-192s over vendored slhdsa-c (R4, I68), with PM §4.3 claimed. Promoted on 2026-11-11 as sans-I/O: PM §6 catalog entries and inspection records, §11 dependency resolution over installed records, catalog entries and protected limits (I69), with PM §6 and §11 claimed (PKG gate 209/209); G167 (recorded edges of an installed package reused as a dependency) decided (a), reported as TF-12 (`claude-spec-comments-3.md`, logos-lips `457527eb`). Re-pin P7b (2026-11-19, I110): §11 follows 6cac8335 (greatest-path depth, every examined record charged, documented maxima under G361, `contracts`, installed-record eligibility); G167 is settled by PM l.1304-1307. |
| 4 | RUNTIME, RC, LOADER, CONFIG, CA; unix-stream transport with I/O | No spec item blocks it any more (corrected 2026-11-11, review item E7: G165 blocks the Tier 4 publish adapter and G107 the Windows local transport, G168 (reported in TF-10) runs on an interim, and the review's owner decisions on G47, G61, G82, G110, G140, I52 and the Tier 4b rows were taken on 2026-11-11, after the Fable session's review of the recommendations; DECISIONS, "Re-decided 2026-11-11"); INTERFACE ABI v2 is done (Tier 2, parts A–C), and the Nim module kit opens it: part A is built (exported identity, lifecycle and provider symbols, the `_MODULE_dispatch` adapter and publish helpers, tested in process and as shared libraries; I70, I71), and so is part B (the typed `_CALL_` provider functions: C converters, arena response owners, failure rollback; I72), with the INTERFACE §2.3, §2.4 and §2.6–§2.8 provider-side units claimed; and so is part C (`lcn-gen calls`: typed call helpers over a route handle for Nim and C callers, with their §2.7.2 cleanup helpers; I73), with §2.7.2 and the route caller's §5.2 units claimed (IFC gate 449/449). The typed converters and the Nim codecs keep their frames on the heap, so a provider entry at the default payload depth limit fits a macOS or iOS secondary thread (I79, resolving review item A26). The direct-mode Runtime slice has started (owner, 2026-11-11: G52, G53, G55 re-decided): step 1, the internal Module Loader for `direct_static` and `direct_dynamic` (verified copies, symbol and call-surface checks, realize, release, get_status), is built (I74), and so is step 2, the module-instance registry and lifecycle (create, start, stop, report_failure, ordering, startup and stop deadlines, shutdown, the test authorizer; I75), and so is step 3, Runtime Control and direct routes (the per-attempt Runtime Control binding with nine methods, establish, renew and close of local direct routes, `materialize_route` and route handles with response copy, `observe_end`, the invocation context, routes that follow their provider and consumer; I76). Building it found five gaps, G169–G173, reported as TF-16 to TF-20 (`claude-spec-comments-3.md`, logos-lips working tree, not yet committed), each built on its interim. So is step 4, events and asynchronous calls (route subscriptions, direct and invocation-scoped publication, the per-delivery `publish-event` and `subscribe-event` decisions, asynchronous calls through route handles and Runtime Control, deferred provider completion; I78), with the Runtime's INTERFACE §2.5 and §2.9 units claimed (IFC gate 506/506). Its owner decisions are G174, G175 and G177 (2026-11-11), and it found G174's code, G175's activation check, G176 and G178, reported as TF-21 to TF-24 (logos-lips `a9fe9c66`); G178 keeps Runtime Control subscriptions out until it is answered. The step-3 leftovers are built too: ended route records are dropped per consumer once nothing reaches them, and a stop past its deadline records `cleanup-timeout` (I80); what the end of that cleanup does is G180, on its interim. So is step 5, the start path and the Host Embedding API (`liblogos_runtime` and `logos_runtime.h`, the `logos-core-nim.app-config.v1` host configuration documented in `docs/HOST-CONFIG.md`, the bootstrap of the orchestration instance, shutdown, waiting and destruction, and Runtime Control `get_readiness`; I81), with RUNTIME §13 claimed (RUN gate 49/49). Building it found G190–G192 (where bootstrap ends and what `start` returns; the bootstrap-realized instance's intent; host acceptance of a Runtime-generated id), reported as TF-25 to TF-27 (logos-lips `bf9b325f`), each built on an interim the owner accepted. So is step 6a, persistent Runtime state (`durable.nim` and `runtime/store.nim`: one deterministic-CBOR snapshot written before each change is exposed, revisions past every earlier run, a restart that restores instances, intents and origins, reconciles the configuration and resumes orchestration; `runtime.store_dir` and `runtime.runtime_instance_id`; I82), and so is step 6b, Runtime Control `recover_module`, `retire_module` and `create_module`, with `declarations` in the host configuration (I82). Step 6 found G193 (what a preserved instance is after an unclean end), G194 and G195 (the codes for a `retire_module` target on another Runtime and for `create_module` with no declaration), reported as TF-29 and TF-30 (logos-lips `9a8d4c14`), each built on the owner's interim, and built G160's rewritten interim (TF-08), G191's second question (TF-26) and G192's persistence part (TF-27). Transport step 10a is built (I83): part 1, the unix-stream I/O thread, endpoints, the peer check and the Hello over sockets; part 2, calls and events over sockets, event output and its overflow, execution slots held until the provider's work ends with delayed admission (A21), the route's access scope, the end of a session, and the aggregate limits, documented in `docs/CONFORMANCE.md`. TRANSPORT §5.2, §8.2 (not §8.2.1), §8.5, §8.6 and §9 are claimed and §8.1.2 is a non-claim (TRN gate 232/232), with CA §11's CAP-0253, CAP-0255 and CAP-0256 (CAP gate 3/3); the Runtime integration is 4b (10b). Step 8a, the Capability Authority, is built (I84): the `logos-core-nim.authority-policy.v1` policy (`docs/AUTHORITY-POLICY.md`), G47 facts, scopes, `evaluate`, grants, `list_grants`, `query_audit`, notification and its own durable state (8a.1), and the `direct_static` module `logos_capability_authority` with `watch_changes` and the wiring step 8b uses (8a.2), on the interims G205–G207 (TL-04, extended). CA l.388 (no permission profile selected) is recorded, and CAP-0307 to CAP-0321 do not apply (no protected-renewal profile). The engine wiring is 8b. Step 8b-1, its binding and decisions, is built (I85): the Capability Authority binding and its notices, evaluation off the Runtime thread with parked operations, the decision cache (G52's open half), the bootstrap and recovery rules, the execution decision at `start_module` and `recover_module`, route `valid_until`, `expires_at` and expiry, and the `capability-authority` host configuration parsed and checked but refused until 8b-2. It builds G217 (TF-32) and G218 (TL-03) on interims approved with the step plan. So is step 8b-2, authority over time (I85): execution renewal on its own lane, the policy-change retention rule and grant endings, enforcement stops (G168 extended), route re-authorization after a notice (G216, TF-33), events under the authority (G175 re-checked), routed authority calls (G215, TF-31), and the `capability-authority` host configuration accepted, with the library's own authority wired at its state directory (H4 runs it through the host API). G170, G174 and G190 are re-checked on their interims. Step 9a, module configuration, is built (I87): configuration declarations in the host configuration and `declarations`, the per-instance state with its own side record in `store_dir`, the package default and the protected provisioned value (re-staged by value root, G141), Runtime Control `get_configuration_schema`, `get_configuration_summary`, `get_configuration` and `update_configuration` with `configuration_state_changed`, the selection of a value at start, recovery and bootstrap with its handoff to `_MODULE_init`, and `lcn-gen kit --configuration` (typed values, the embedded commitment and the input checks in the kit). It found G233 to G236 (the 16 MiB frame bound on a state, the revision headroom, a summary without a binding, the applied revision of a failed apply), reported as TF-30 points 3 and 4 and TL-09, TL-10, each built on its interim; G21, G141, G162, G171, G190 and G228 are built or extended. So is step 9b, live reconfiguration (I87): `apply_configuration` with CONFIG §8's preconditions in table order, the hook on a lifecycle worker under `apply_deadline_ms` (G61's fourth deadline, 120 s by default) and excluded from release, promotion with the attempted record's value revision (G236), rejection, indeterminate outcomes, stops, shutdown and a reported failure that wait for the hook, and provider calls that keep running meanwhile (IFC-0270 claimed; IFC gate 507/507); G237 (an application deadline that passes while stopping) is built on its interim, an addition to TF-28 not yet sent. The tests reference 111 of the 151 CFG units, with CFG-0010, CFG-0129 and CFG-0134 by inspection; CONFIG §7's declaration updates are not built (a binding is fixed for its instance). No CA section is claimed yet (step 11 claims); the tests now reference 218 CAP and 322 RUN units, 71 and 51 of them new since step 8a (23 and 6 in 8b-2). Prerequisites: the redone rows (G27, G47, G49–G53, G55, G61, G82); R4 is built (I68). G58: no same-identity claim (decided 2026-11-10). Gaps G159–G162 have interims; G163 and G164 are settled by spec text (review 2026-11-11, items B10, B11). **Closed on 2026-11-13** (step 11, I88). Steps 6 (persistence and recovery, I82), 8a (the Capability Authority, I84), 8b (the Runtime side of authority, I85), 7 (observation and Runtime Control events, I86), 9 (configuration, I87), 10a (the unix-stream transport I/O layer, I83) and 11 (deviations and claims, I88) are built. RUNTIME (for the Runtime engine; the host supplies the orchestration module, whose duties `docs/HOST-CONFIG.md` lists), CONFIG, the Capability Authority and TRANSPORT are claimed, with the Runtime's INTERFACE units; LOADER is not: the in-process realizer is a LOADER-shaped implementation-local mechanism, not a Module Loader instance (S11-1 option (b); G230; TF-36), so LOADER is `deferred:tier-4b` as a whole and its tests keep their tags as evidence (until Tier 4b step 4b-1, below). `spectrace gate --closed-tier 1 --closed-tier 2 --closed-tier 3 --closed-tier 4` (the flake's `spec-gate`): RUN 756/756, CFG 122/122, CAP 365/365, TRN 232/232, IFC 610/610, PKG 210/210, BCP 3/3, SEC 1/1; deferred to Tier 4b: RUN 82, LDR 136, CAP 19, TRN 10, IFC 15, PKG 12, BCP 46, SEC 1; to Tier 5: RUN 124, CAP 1, TRN 58, IFC 171, PKG 298, BCP 4, SEC 1. What is not claimed carries its reason in `conformance/claims/` (`docs/CONFORMANCE.md`, "What is claimed at the end of Tier 4"): RUNTIME §5.2.1 singleton mode is a MAY not taken (l.1023); TRANSPORT §8.1.2 is a MAY profile left unused under G48(a) (l.1056), with RUN-0318. Step 11 fixed I78's nested-call deadlock by overflow workers on both pools (G242), C-08 and IF-02 (G241), refuses routes to contracts that mark a payload (G244), and keeps four deviations (I88); closing the claims found and fixed three holes: an authority record without a contract had no provider record, `execution_release` did not close admission, and `logos.schema` answered from a consumer's construction input (I88). Open items carried forward: TF-36 (G230), G178, TL-08, TF-03. |
| 4b | logosctl, logosd, module host | After the Tier 4 engine. D13 (persistent logosctl module, owner-only socket) and D27 (protected-configuration switch, testnet = production) were re-decided on 2026-11-10; on 2026-11-11 D27 was completed (non-production identification, locally generated dev keys, the switch in the trust file), and G82 (`logosctl authz check` dropped), G92 and G143 (upgrade by explicit transfer of the state assignment) were re-decided; on 2026-11-15 G92 was re-decided again (batch F, item 21): no assignment moves, the replacement gets a fresh one filled by `copy` or `move`. Deferred here from the Runtime slice step 6 (I82): the RUNTIME §10.1 units that bind the orchestration module (RUN-0684, RUN-0685, RUN-0686, RUN-0687's orchestration half, RUN-1063, RUN-1065, RUN-0696) and RUN-0025, as requirements on the orchestration module; Takes over from Tier 4 at its close (`deferred:tier-4b`, I88): the realizer as a `logos_module_loader` instance (S11-1 option (a), the first item; TF-36), **built in step 4b-1 (I89, 2026-11-13)**: the Runtime binds the Loader and realizes every other instance through it, LOADER is claimed for the direct strategies (G248), and RUNTIME's Loader-conditional rules are claimed with it, Loader loss (RUN-1067 to RUN-1072; G246, G249, G252) and the shutdown order (RUN-1075, RUN-1076) included; the owner's batch A (2026-11-13) answered S4b1-1 to S4b1-4 (G249 to G252) and amended D27 (the test-hook rule) and G110 (the enforcer is Runtime admission); the gate after 4b-1: RUN 763/763, LDR 117/117 (19 deferred), BCP 3/3 (BCP-0021 to BCP-0024 tagged, still deferred). The default orchestration module, **built in step 4b-5 (I94, 2026-11-13; parts 4b-5a and 4b-5b; part 4b-5c, the permission settings hint, 2026-11-14)**: `lcn_orchestrator`, a consumer-only kit module a host registers and names in `orchestration` (G53 resolved by decision 8: its name confers nothing), acting only through its Runtime Control binding; guarded startup defaults, reconciliation with hints and periodic resync, the restart policy with its retry accounting in its state directory, resumption against retry (G289, which amends G193 as the owner answered S4b5-1 in batch B 9), lifecycle ordering seen by orchestration (G287), probes for what permissions or authority hold back (G288, owner batch B 10), the binding inferred from `list_modules` (G290) and an enforcement stop past its deadline as a resumption (G291), no shutdown sequencing (G292); `docs/HOST-CONFIG.md` "The reference orchestration module". RUN-0021, RUN-0025, RUN-0684 to RUN-0687, RUN-1063 and RUN-1065 are claimed; RUN-0696 is claimed with part 4b-5c; G290 and G291 were decided by the owner (2026-11-13), and whether to ask for a Runtime start marker (an addition to TF-29) is the owner's call; the gate after 4b-5b, merged with 4b-2a: RUN 780/780 (56 deferred to Tier 4b). Then the rest of LOADER (the hosted strategy, §5.3, §5.4) with the Module Host (4b-3), **part 4b-3.1a built (I91, 2026-11-14)**: `logos-module-host` (G264), its supervision (G265) and the carrier (G266), the Loader's hosted driver advertising `hosted_dynamic {process}` only when `runtime.module_host` is set, and hosted consumer-only modules started and stopped, their Runtime Control calls, events and asynchronous calls answered through their attempt's own binding (G267, G271) and their execution requests naming `local-transport` in a `process` (G272); **part 4b-3.1b built (I91, 2026-11-14)**: a host's own end and a broken carrier (`host-terminated`, G268), deadlines that end a host (G269), a live application whose host ends (G270), the Module Loader's loss with live hosts, and the restart lock after an unclean end (G275, amending G193; G180 amended for hosts); LDR-0034, LDR-0040, RUN-0169 to RUN-0172, RUN-0180, RUN-0227, RUN-0284 and RUN-0812 to RUN-0814 are claimed (gate: RUN 804/804 with 158 deferred, LDR 119/119 with 17), and **part 4b-3.2 built (I91, 2026-11-14; the owner's direct layout)**: the hosted provider endpoint (§5.3, §5.4), made and validated by the Runtime and served by the host, with payloads going between the consumer's process and the host directly while the Runtime admits every Hello, call, subscription and delivery from what the host reports without payloads (G267; the same payload checks in the host, RUN-0815), the host committing each Response (G273, the K38 interim) and reporting the commitments a call record retains (G274, the K44 interim), and routes to it `local-transport` (G272); `test_hosted_routes` P-1 to P-14; **part 4b-3.3 built (I91, 2026-11-14)**: hosted consumers' route handles, in the host, which keeps each route's invocation material and connects to the provider itself while the Runtime admits each materialization and operation (G267, with plan R11's acknowledgement replaced by the Runtime's first cause); `test_hosted_routes` C-1 to C-8 and S-18; **part 4b-3.4 built (I91, 2026-11-14)**: the boundary-invariance suite (one case table, four placements, every answer, delivery and completion the direct run's) and the claims of 4b-3.2 to 4b-3.4: RUNTIME §4.2.1 and §6.2, LOADER §5.3, TRN-0184 to TRN-0186, inspection items RUN-0173, RUN-0179 and LDR-0125, LOADER §5.4 (K3) and LDR-0163, LDR-0164 (K7) `out-of-scope` (gate, merged with 4b-5c: RUN 826/826 with 136 deferred, 10 of them to Tier 4b; LDR 131/131, none deferred; TRN 242/242); CAP-0065 and CAP-0066 stay with 4b-4; the Module Host and hosted placements (RUNTIME §4.2.1, §6.2; CA hosted placements); step 10b, now step 4b-2 (transported routes and tickets, the decision, expiry and revocation the route ticket carries: CAP-0254, TRN-0153, TRN-0185, TRN-0317; G165, NA-04), **part 4b-2a built (I90, 2026-11-13)**: routing rules (G254), the transport I/O thread in the engine, tickets at establish and renew with replays that omit them (G255, the NA-04 interim), the Runtime-served endpoint of a direct provider (G257) with Hello, calls, Cancel and introspection, and the end of a route on the provider side (G260, G174 amended); RUN-0220, RUN-0226, RUN-0229, RUN-0230, RUN-0501, RUN-1161, RUN-0543, RUN-0544, RUN-1179, TRN-0153, TRN-0195, TRN-0317, CAP-0254 and LDR-0021 are claimed, and RUN-0045, RUN-0552 and IFC-0010 move to Tier 5; **part 4b-2b built (I90, 2026-11-13)**: the consumer's transported handle on the Runtime thread (one connection and one ticket per handle, G164, G258; the handle's two codes and TRANSPORT_ERROR for a lost connection, G256; a peer mismatch fails the route, G259; the consumer side of a route's end, G260; Cancel for asynchronous calls), with RUN-0007, RUN-0008, RUN-0014, RUN-0800 to RUN-0806, TRN-0187, TRN-0191, TRN-0278, IFC-0729 and INTERFACE's execution-boundary invariance claimed, and parity suites that rerun the route and asynchronous-call suites over sockets; **part 4b-2c built (I90, 2026-11-13)**: events over local transport (a subscription activated by the provider's Runtime before `subscribe` returns, delivery on the event workers in commitment order, the publish adapter with G165 (a) and D3 (a) (G261), scoped publication over a session with its exact codes), with RUN-0192, RUN-0234, RUN-0246, RUN-0832 and TRN-0290 claimed and the event suites rerun over sockets; the default orchestration module (RUNTIME l.185, l.3631-3668; built in 4b-5, above); package-backed selection, the Package Manager handoff and the pin table (RT-04, G55), moved to Tier 5 (owner decision 1 (a), 2026-11-13; I97); upgrade transfer (G92, G143), **part 4b-7a built (I96, 2026-11-16)**: `state_transfers` in `app-config.v1` and `daemon-config.v1`, applied once at `start`: the replacement gets a fresh assignment (G305) filled by `move`, a rename of the source's directory (G307), on the protected entry's authority (G306); the source is retired in the write that creates the replacement, and refused while anything of a realization is left, while a hosted source's restart lock is missing or held, or while another instance's retained intent names it; a committed rename is completed at the next start, and a replacement whose directory is missing is never started on an empty one; RUN-0925 and RUN-0998 are claimed and RUN-1000 moves to Tier 5 (package acceptance); **part 4b-7b built (I96, 2026-11-16)**: `copy`, measured first (directories and regular files only, `max_bytes`, entries, depth, free space), staged and flushed before the commit, the source's directory left as the rollback, the bytes read in the Runtime's process through one zeroed buffer (the owner's F1), not on Windows; **part 4b-7c built (I96, 2026-11-16)**: `logosctl state list` and `state purge` (G143 re-decided), offline, a purge only of a retired instance's preserved directory and never while a transfer from it is owed; permission enforcement (G110, with RUN-0914, RUN-1066 and RUN-0923), **part 4b-4a built (I93, 2026-11-14)**: the permission registry and the shipped profile `logos-core-nim.permission-profile.v1` with `logos-core-nim.host-ambient` (G279, G280, G283, G286; `docs/PERMISSIONS.md`), and the Capability Authority's side: `unknown-permission`, then `invalid-constraints`, permission scopes only beside a start, and one rule or one grant for a whole request (G205 and G207 amended, owner batch D 17); CA §3.5 is claimed (CAP 382/382; CAP-0065 and CAP-0066 wait for 4b-4c, CAP-0192 for 4b-4b); **part 4b-4b built (I93, 2026-11-14)**: the Runtime's half in direct mode: the profile selected and new instances provisioned in `app-config.v1` `permissions` (G110), each instance's settings saved and restored (`prm`), replaced and reconciled by stop and re-realize with intent and origin kept (G281, G285), refused before any decision when `failed` or lacking host-ambient (G284; owner batch D 15), the execution decision's permission scopes (G217 amended), the installed snapshot (G282), the stop when a grant is revoked and `permission_settings_changed_event`; RUN-0914, RUN-1066, RUN-0923 and CAP-0192 are claimed, G229's constant form stays for no profile, PKG-0335 moves to Tier 5; the gate after 4b-4b: RUN 797/797, CAP 383/383 (CAP-0065 and CAP-0066 wait for 4b-4c); **part 4b-4c built (I93, 2026-11-14)**: hosted instances: the execution decision before the Loader realizes a Module Host's process, covering `local-transport` in a `process` and the permission scopes (CAP-0065, CAP-0066 claimed; G272), settlement once a host's forced end is confirmed and `failed` where nothing ends it (G285 amended), settings held `pending` while a host of the previous run may still run (G275 amended), and `get_execution_permissions` from a host; the gate after 4b-4c: CAP 385/385, none deferred; marked-payload erasure (INTERFACE §1.4.1; SEC-0057 until re-pin P6b retired it), **built in step 4b-3b (I92, 2026-11-15)**: the Runtime, its served endpoints, the Module Host and generated code zero their copies of a marked payload (byte buffers always, trees, commitment intermediates and hashers when marked, generated code for marked declarations only; G276), no marked value or value root reaches a diagnostic, a record or the carrier and a marked request's INVALID_PARAMS path stops before the first key taken from the payload (G278, S4b3b-2 (b)), a decision that retains a marked side is refused before dispatch on every path (IFC-0581), and G244's refusal is lifted for the participants the Runtime controls, hosted ends included, in orc and arc builds, while a refc Runtime or host refuses every marked contract (G277, the owner's reading S4b3b-1, batch C 14, with the build condition after the Fable check; the orc-only claim scope accepted by the owner 2026-11-15, R5); IFC-0575 to IFC-0577, IFC-0580 and IFC-0581 are claimed for orc builds (SEC-0057 too, until re-pin P6b), with the non-claims in `docs/CONFORMANCE.md` (a host ended by force, K43; refc builds of the Runtime or the host, which refuse instead; refs in generated values under refc; the kit's per-thread failure text; stack values); the gate after 4b-3b: IFC 624/624 (none deferred to Tier 4b), SEC 2/2; logosd and logosctl (D13, D27), **built in step 4b-6 (I95, 2026-11-15; parts 4b-6a to 4b-6c)**: `daemon-config.v1` (G293), logosd's composition and its system rules (G294, G295), the trust file, its mark and the development switch (G299, G300), the persistent `logosctl` instance and its owner-only socket (G296, D13 (a)), request keys (G297), the shell (G303), logosd's process with Loader-loss supervision (G302), the in-process Host API additions (G304), the call-evidence store and its export (G301; G115, G143 and G149 built for logosd), no remote surface (G298, K19), packaging and service units (G146); the eight void rows (G76, G78, G79, G80, G83, G84, G85, G87) redone; BCP-0084, BCP-0086 to BCP-0090 and BCP-0093 to BCP-0096 are claimed, BCP-0036, BCP-0049, BCP-0050 and BCP-0092 tagged and left to 4b-8; and complete-system composition (BCP), **closed in step 4b-8 (I97, 2026-11-16; parts 4b-8a to 4b-8c) without a complete-system claim** (owner decision 10 (a): no Package Manager, K18): a unit that is met is claimed whether or not the whole is (I97's rule; BCP-0021 to BCP-0024 by logosd's tests, G310), the §5.2, §5.3 and §5.5 profile rules by tags and inspection items (G311, G312), and BCP §5.4 by `docs/DEPLOYMENT.md`, logosd's deployment document, every gated unit answered under G309 and kept in step with the code by `spectrace deploydoc` (flake check `spec-deploydoc`) and `tests/test_deployment.nim`; PKG-0422 is claimed with a true "no" (G137 amended, owner 2026-11-16), RUN-0844 by inspection, PKG-0288 by tags. **Closed on 2026-11-16** (step 4b-8, I97). Steps 4b-1 to 4b-8 (I89 to I97) are built. `spectrace gate --closed-tier 1 --closed-tier 2 --closed-tier 3 --closed-tier 4 --closed-tier 4b` (the flake's `spec-gate`): RUN 829/829, LDR 131/131, CFG 122/122, CAP 385/385, TRN 242/242, IFC 624/624, PKG 212/212, BCP 49/49, SEC 2/2; nothing deferred to Tier 4b; to Tier 5: RUN 133, TRN 58, IFC 172, PKG 308, BCP 4, SEC 1 (`docs/CONFORMANCE.md`, "What is claimed at the end of Tier 4b"). |
| 5 | The Package Manager (trust in use, sources and catalog, the Storage role, installation, the service, package-backed selection; SLSA provenance and the Nix profile, droppable); remote Runtimes and their transport (`tls-tcp`; QUIC, droppable); the reverse mapper; the Windows local transport, by its spike | **Closed on 2026-12-01** (step 5-13, DECISIONS G702, I178). Planned in `TIER5-PLAN.md` (owner decisions batches A–E in `tier5-plans/owner-decisions.md`). Built and claimed: reverse mapper (`5-1`, I98), `logos.remote.tls-tcp` carrier and remote Runtimes/facades/continuations (`5-2`, `5-7a`, `5-7b`, I99/I117/I174), Package Manager trust/catalog/Storage role/installation/service/isolation/selection (`5-3a`, `5-3b`, `5-3c`, `5-5`, `5-6a`, `5-6b`, `PKG-0559`, `5-8`, I114/I116/I121/I122/I140/I141/I143/I144/I148/I173/I175), Windows local transport `§8.2.1` (`5-4`, `5-9`, I100/I177), and complete-system claim for `logosd` on Linux & macOS (Batch E1 & E3, `TF-43` interim confirmed). Dropped optional profiles relabelled `out-of-scope` under Batch E2 (`G702`): Nix PM profile (`5-10`), SLSA provenance (`5-11`), and QUIC (`5-12`), keeping all refusal/baseline units claimed. Core gate (`--closed-tier 1` to `--closed-tier 5`): **TRN 323/323, IFC 155/155, RUN 890/890, CFG 119/119, LDR 159/159, PKG 473/473, CAP 451/451, SEC 0/0, BCP 20/20** (**2,590/2,590** core claimed; 4,014/4,014 across all 4 packages; 0 deferred; `spec/repin-pending.toml` empty). Outside Tier 5: sandbox/container placements and OS-enforced permissions (D16), the Credential Store (owner row 38, G159), mobile and full Windows daemon (M12). Signer policy attributes (D8, G696) were lifted post-Tier-5 (`I179`). |

## The Tier 5 plan

From the Tier 5 plan (`TIER5-PLAN.md` in the workspace) as of 2026-11-17 (step 5-0, DECISIONS I103). No
Tier 5 merge comes before step 4b-8's closing checks and step 5-0 (plan A9). Each step adds its line to
the log at the end of this section, re-opens the inspection items its work makes untrue, and updates
`docs/DEPLOYMENT.md` where it changes an answer, in its own merge.

### Areas and units

The 676 units `deferred:tier-5` at `3c6f3c3`. Areas A1 and A3 are counted by work (PM l.1667-1724's
inspect, install, remove and update units and the §14 result encoders are installation's), the others by
section; *Steps* says whose work makes each unit claimable. The PKG units are listed by step after the
table (each unit with its reason: the workspace's `tier5-plans/step5-0-pkg-recount.tsv`).

| Area | What | Units | Steps |
|---|---|---|---|
| A4 | Signing-trust continuity in use (PM §4.1-§4.3) | PKG 30 | 5-3a 5, 5-3b 15, 5-5 7, 5-8 2, 5-7a 1 (PKG-0435, the TLS key) |
| A2 | Sources, the catalog document and the Storage role (PM §2, §4, §4.4, §6, §13) | PKG 13 | 5-3b 10, 5-6a 2, 5-8 1 |
| A3 | Installation and installed state (PM §1, §5, §7-§8, §10, §14; §15's inspect, install, remove and update) | PKG 63; BCP-0033, BCP-0035 | 5-5 |
| A1 | The `logos_package_manager` service: contract, queries, watch, progress (PM Abstract, §15-§15.2) | PKG 77 | 5-6a-1 20, 5-6a-2 2, 5-6b 55 |
| B | Package-backed selection and the handoff's use (PM §4, §9, §11, §12; RUNTIME §9.3) | PKG 19; RUN 7 (RUN-0995 to RUN-0997, RUN-1000, RUN-1023 to RUN-1025) | 5-8 |
| C | SLSA provenance (PM §4.5 and its §14 codes), droppable | PKG 75 | 5-3a 2, 5-3b 1, 5-11 72 |
| D | Nix realization profile (PM §2, §7.3, §8), droppable | PKG 31; BCP-0034 | 5-10 |
| E1 | `logos.remote.tls-tcp` (TRANSPORT §8.4, §8.4.1) | TRN 36 | 5-2 |
| E2 | `logos.remote.quic` (TRANSPORT §8.4.2), droppable | TRN 5; BCP-0032; RUN-0503 (counted in F) | 5-12 |
| F | Remote Runtimes (RUNTIME §9, §9.3; INTERFACE §5.2) | RUN 126; IFC 20 | 5-7a, 5-7b |
| G | Windows local transport (TRANSPORT §8.2.1) | TRN 17; **claimed by 5-4 (TRN-0352) and 5-9 (TRN-0351, TRN-0353..0367; I177)** | 5-4 (spike, G329-G333), 5-9 |
| H | The reverse mapper (INTERFACE §3) | IFC 152, and IFC-0887, IFC-0904 to re-evidence; **claimed by 5-1 (I98)** | 5-1 |
| K | Mobile baseline (`SEC-0044` retired at `6cac8335`; M1/M2 direct-static builds and demo acceptance documented in [docs/MOBILE.md](MOBILE.md) with no mobile conformance claim). The `sandbox` placement with OS-enforced permissions (`permission-profile.v2`, extended in `permission-profile.v3` with `logos-core-nim.display` alongside generic host channels and `resource_folders`, G1129-G1138) is built after Tier 5 on Linux 6.2 and later (Landlock ABI 3, G996) and macOS (Track B and its fixes, G990-G999; Windows does not advertise it, G998), claimed through the CAP inspection items re-read for it. Mobile remote transport (`G125` (b)) is built after Tier 5 in the in-process form (Track A and its fixes, G1000-G1009), with no mobile conformance claim: on mobile one process holds the TLS key, the signer, the TLS parser and every `direct_static` module (owner decision B1 for mobile, G1003), a missing trust mark is a first start only in a new store (G1002), and no CI job runs its suite on a phone (G1004). Container placement and mobile Package Manager (`G105`/`G490`) stay outside Tier 5 | SEC 0 (retired) | outside Tier 5: M12; `sandbox`: Track B & C2; in-process remote transport: Track A |
| | **Total** | **676**: PKG 308, RUN 133, IFC 172, TRN 58, BCP 4, SEC 1 | |

The 308 PKG units by step (`PKG-` omitted):

| Step | Area | Units | Ids |
|---|---|---|---|
| 5-3a | A4 | 5 | 0083, 0418-0421 |
| 5-3a | C | 2 | 0166, 0169 |
| 5-3b | A2 | 10 | 0019, 0021, 0069, 0114, 0115, 0353, 0449, 0472-0474 |
| 5-3b | A4 | 15 | 0076, 0077, 0079, 0081, 0082, 0085-0093, 0112 |
| 5-3b | C | 1 | 0167 |
| 5-5 | A3 | 63 | 0011, 0012, 0172, 0177, 0178, 0181, 0182, 0189, 0190, 0192, 0204, 0219, 0222, 0271, 0274, 0291-0293, 0356, 0357, 0359-0363, 0389-0411, 0468-0471, 0487-0489, 0493, 0498-0500, 0534-0537 |
| 5-5 | A4 | 7 | 0080, 0436-0441 |
| 5-6a-1 | A1 | 20 | 0003-0008, 0366, 0367, 0369-0377, 0379, 0519, 0521 |
| 5-6a-1 | A2 | 2 | 0513, 0514 |
| 5-6a-2 | A1 | 2 | 0380, 0388 (built, I141; with App A's copy 0650) |
| 5-6b | A1 | 55 | 0368, 0378, 0381, 0383-0387, 0520, 0522-0533, 0538-0542, 0544-0562, 0564-0573 (5-6b-1 built 22, I143: 0368, 0378, 0381, 0383-0387, 0525-0533, 0538-0542; with App A's copies 0638 and 0648. 5-6b-2 built 29, I144: 0520, 0522-0524, 0544-0553, 0556-0558, 0560-0562, 0564-0572, four by inspection; with App A's copies 0632, 0634-0636. 5-6b-3 built 3, I148: 0554, 0555 and 0573, two by inspection; 0559 built & claimed in Wave 5 pre-close, G700 / I175, resolving G504) |
| 5-7a | A4 | 1 | 0435 |
| 5-8 | B | 19 | 0060, 0287, 0289, 0335, 0337-0345, 0347-0351, 0512 (and TXT-0545, riding on 0351: G391) |
| 5-8 | A2 | 1 | 0354 |
| 5-8 | A4 | 2 | 0423, 0424 |
| 5-10 | D | 31 | 0017, 0224-0252, 0273 |
| 5-11 | C | 72 | 0118-0165, 0168, 0170, 0450-0467, 0515-0518 |

**Re-pin P7a (2026-11-19, I110):** PKG-0275 is stale (G156 settled), PKG-0365 (`_module`) now heads PM §4.3
and is claimed with it. PKG-0273, which names only the realized output at 6cac8335, is deferred to 5-10, and
PKG-0274, whose LGX half is the extraction check, to 5-5 (G362). App A's 38 rules are new units, copies of rules
the sections state: ten are claimed and 28 are deferred by name with their twins, five to 5-5, two to 5-8 and 21 to 5-6a
(G363). PKG-0568 is now deferred by name to 5-6b (G362). The count by step above is still that of 6a4dfa28, except
that planning's rulings on step 5-3a's plan (2026-11-20, Q8, Q18, Q19) moved PKG-0083 from 5-3b to 5-3a,
PKG-0166 and PKG-0169 from 5-11 to 5-3a, and PKG-0167 from 5-11 to 5-3b. Planning's ruling on step 5-5's plan
(2026-11-22, Q-P1 (a)) and TIER5-PLAN's row 5-5 moved PKG-0060, PKG-0337, PKG-0339 to PKG-0344 and PKG-0348 from 5-8
to 5-5, which builds and tests them; 5-8 keeps PKG-0338, PKG-0347 and PKG-0351 (G391), built at 5-5-1. Step 5-6's
plan (draft 3 §8, 2026-11-23) splits 5-6a into 5-6a-1 and 5-6a-2 and moves PKG-0368, PKG-0378, PKG-0520 and PKG-0522
to PKG-0524 (list and watch responses, the events) from 5-6a to 5-6b.

A dropped area's units that bind without it stay and are claimed in their own steps: TRN-0352, PKG-0190,
PKG-0166, PKG-0167, PKG-0169, the `nix` and `quic` refusals (plan A1). At the close (5-13) every unit
still deferred is relabelled by decision E2, with the status keys that name Tier 5, so that
`--closed-tier 5` passes.

### Open items and their interims

The plan's §6, with the owner's decisions so far. *Open* names the decision that will settle it.

| Step | Item | Interim | State |
|---|---|---|---|
| 5-1 | TL-01 (G158) | recognize the common type names we generate; G158 is the limit of IFC-0003, IFC-0004 and the §3.8 units | decided (A10); settled by spec text at 6cac8335 (re-pin P2): the §5.2 listing states the names, and the limit is gone |
| 5-2 | TS-04 | follow the text: one connection per route, one per consumer for control, a session reused only by the same route (TRANSPORT l.1274; RUNTIME l.1698) | decided (B9) |
| 5-2 | G86, real Runtimes' TLS credentials | a P-256 key and a self-signed certificate as a direct anchor (G86 as re-decided; 5-2's G324) | decided (B2) |
| 5-2, 5-7a | marked payloads on remote paths (G277; 5-2's G327) | `tls-tcp` and `quic` carry no marked payload (TRANSPORT l.1188-1189; RUNTIME l.1808, l.2939): re-pin P4d built the refusal (`runtime/remotemarked`), which 5-7a-3 calls (G414), and took 5-2d's opt-in `BORINGSSL_ZERO_RECORD_BUFFERS` off again; the carrier erases its own copies (G276). At 513c8faa every remote profile, Open Admission included (RUNTIME l.3196-3201; TRANSPORT l.1315-1319) | decided 2026-11-17 (owner); settled by spec text at 6cac8335 (re-pin P4d) |
| 5-3a | the package trust file; provenance continuity | the package trust file v2: anchors with exact names, the development marker and the catalog and provenance selections under one revision, a selection refused until a profile is built; administered offline by `logosctl trust` (G396 to G398) | decided (C2, C3); built in 5-3a-2 (I114) |
| 5-3a | the `lcn.storage_fetch` contract has no readiness signal (G91, G136) | 5-3a adds one | built (5-3a-1, G395): `fetch_readiness` and `fetch_readiness_changed_event`; N-4 builds the phases |
| 5-3b | NP-12 | no platform tag in the catalog document | decided (C7); built in 5-3b-1 (I116): the catalog document has no platform field, and a catalog with one package per platform resolves, each candidate judged in order (G401, G405) |
| 5-3b | TF-07 (G166) | the plan's §6 wording; the answer to PM l.408 stays *no* | decided (C5); built for inspection in 5-3b-1 (G403): a cached verification is judged again against the trust input in use; recovery by re-install is PM l.1675 at 6cac8335 (PKG-0608, 5-5) |
| 5-3b | no §4.2 freshness profile is defined | claim the baseline; a configuration that asks for a profile is refused | decided (C9); built in 5-3b-1 (G404): §4.2 and §4.4 claimed as the baseline, a selection refused at logosd's start and by the Package Manager's input check |
| 5-5 | PM-11 (G93) | `local_path` per artifact; one self-contained module library | decided (C8, 2026-11-19); built in 5-5: one self-contained library per module, sibling libraries are not loaded |
| 5-5 | NP-15 (G156), PKG-0275 | keep G156; PKG-0275 by reading | settled by PM l.1096-1101 at 6cac8335 (re-pin P7a): PKG-0275 is stale |
| 5-5 | TF-12, TF-14 | keep I69's interims; exclude an installed candidate whose signer is no longer accepted | TF-12 settled by PM l.1304-1307 at 6cac8335 (G167); the signer exclusion built at re-pin P7b (I110) |
| 5-5 | the no-op install and update while the retained signer is not accepted (TF-07's second point); a D9 stop | fail with `signature-verification-failed` | decided (C6: fail); built at re-pin P7b, the update half in the resolver and the install half at resolution (G166) |
| 5-6a | where the Package Manager runs | hosted in its own process, the engine's binding over TRANSPORT §8.1.2 | decided (C1; the owner's Q2, 2026-11-23: logosd composes it); hosted built in 5-6a-1 (G490, G491): the reserved instance `package_manager`, marked in the host configuration; the binding built in 5-6a-2 (G492, G493, I141): the system-service endpoint on fd 6, its own ticket store, the engine's queue and the binding's own worker |
| 5-6b | package record observation | deny by default; the grant is protected deployment input | decided (C4); built in 5-6b-1 (G498, I143): `package_manager.readers`, else `lcn_call`, carried in `lcn.pm_input` with the Runtime id; a non-reader is `MODULE_ERROR` with a log line; watch and progress for readers are 5-6b-2's |
| 5-7a | the remote trust input: its own input and revision, apart from the package trust file | — | decided (C2); built 2026-11-22 by 5-7a-1 (G408): `remote/trust.cbor` and its mark, `logosctl remote trust` |
| 5-7a | NF-06 (G81), the authority part | G81 (a) narrowed | decided (B5); compared with CA l.77-78 at 6cac8335 (re-pin P6a): the enrolled half of TXT-0359 (claimed for the half with no Runtime enrolled) and TXT-0360 (riding RUN-1125) are 5-7a's; built 2026-11-22 by 5-7a-2 (G415), TXT-0359's enrolled half tested, TXT-0360 cleared by 5-7a-4 (G574) |
| 5-7a | NA-04 (G255); TF-30 point 1 (G194) | kept | decided (B9) |
| 5-7a | enrollment and trust-anchor changes (G87) | offline, under the session lock, at the next start | decided (B3) |
| 5-7a | G298 | its answers stay for a profile the build lacks; *no record is kept* is re-decided with listener records | decided (B8); re-decided 2026-11-22 by 5-7a-2 (G412): records kept, only enabling fails |
| 5-7a, 5-7b | the remote process layout; facades | Runtime-owned TLS processes, a signing seam (logosd signs by default); a facade is a provider record, never served by logosd | decided (B1, B4); built in 5-7a & 5-7b Phase A (G697, I174) |
| 5-7b | NL-07 (G355) | the `route_failure` spellings and the state table | decided (B6, row 37); built in 5-7b Phase A (G355, G697, I174) |
| 5-7b | NR-04 (G356) | transparent resolution for local consumers; `connect_remote` pass-through | decided (B7, row 37); built in 5-7b Phase A (G356, G698, I174); `lcn_call` hop following in Phase B |
| 5-7b | Runtime Control events to a consumer of another Runtime (G413's interim) | remote forwarded subscribers receive RC events with per-delivery authority recheck and export filtering (`RUN-0676`, `RUN-0677`) | built in 5-7b Phase A (G699, I174), lifting G413's Subscribe interim |
| 5-8 | TF-44 (G351); a D9 stop | fresh handoff on every start/restart/recovery; `local_path` and equal-commitment `signer` (retaining original signer) alone may differ | decided (D2, owner row 38); built in 5-8 Phase A (G692, I173) |
| 5-8 | how a package-backed instance comes to exist | configured entries `(a)`/`(a2)` and in-process protected pins `(b)` (`runtimeSetPackagePin`) | decided (D1); built in 5-8 Phase A (G691, I173) |
| 5-8 | TF-04, TS-06, TP-07 | `requires` stays advisory; a pin is protected input; `create_module` carries none | decided (D3); built in 5-8 Phase A (G693, I173) |
| 5-8 | TF-30 point 2 (G195) | `declaration-unavailable` at `create_module`; `prerequisite-unavailable` with cause in `reason` at start/restart/recovery (PM not ready is transient) | decided (D7); G195 settled at 6cac8335 (re-pin P4a); built in 5-8 Phase A (G695, I173) |
| 5-4, 5-9 | the Windows readings: logosd's own user; the build key | one user is not a security boundary (G58's non-claim); keyed on the OS and `afunix.sys` builds (5-4's G332, G333) | decided 2026-11-17 (owner); built and claimed in 5-9 (I177) |
| 5-11 | NP-13 | provenance attests the assembled archive | dropped with optional SLSA provenance profile (Wave 5 / Batch E2; DECISIONS G702) |
| 5-13 | TF-43 (G310); the units still deferred | the member set of E1; E2's relabels | decided (E1, E2, E3, 2026-12-01; DECISIONS G702, I178) |
| N-2 | marked methods through the CLI | local targets only (INTERFACE l.368-369, l.373): a marked request from files or stdin, a marked response to stdout, every copy erased; non-local targets refused | decided 2026-11-17 (owner); built in N-2d (G349, I102) |
| N-3 | the blockchain module's placements: NP-14, a module cannot declare the placements it supports (G421) | `hosted_dynamic` with placement `process` only, one node per process, stated in `docs/DEPLOYMENT.md` §26 and the module's README; nothing refuses another placement | decided 2026-11-21 (planning's ruling on the library's threads); built in N-3.3 (I118); NP-14 open |
| N-5 | blockchain's v2 D6 row: a supported machine whose slowest proof is over 5 s (G475) | (i): no preparation method; destroy waits for a running spend; the stop figure 10 s | decided 2026-11-22 (owner, Q4 (i) on desktops and servers, Linux and macOS); built in N-5.2 (I126); provisional until the mobile exploration at the end of the work, where a phone over 5 s brings (ii) as v3 extending v2 |

Unanswered upstream and bearing on Tier 5: NP-12 to NP-14 (NP-11 is settled by text: PM l.964, l.1172, and
NP-15 by PM l.1096-1101 at 6cac8335),
NE-07, NL-12, NA-12, HC-02, HC-04, HC-07, HC-10; in `claude-spec-comments-3.md` TF-07, TF-43, TF-44,
TF-45, TF-52, TS-04 to TS-06, TP-07, the TF-06 remarks of G352 and G354, and the items the re-pin opened,
TF-54 to TF-62 (DECISIONS, "Open items"). TL-01, TL-02, TF-04, TF-12, TF-14 and TF-30 are resolved at
6cac8335: the comments document lists them among the items the current specs resolve (re-pin P9).

### Inspection items that hold only while a feature is absent

- CAP-0075 to CAP-0082 (the permission profiles; G283, G991) and CAP-0292 to CAP-0297 (not applicable;
  G286 as amended by G993): re-read for `permission-profile.v2` and the `sandbox` placement (Track B,
  G990-G999), and re-checked again only if a container placement, another enforcement point, another
  profile or Windows sandbox enforcement is built. LOADER has no such item: an unadvertised placement
  is absent (LOADER l.255), as `sandbox` is on Windows (G998).
- RUN-0488 (facades come with remote transport) and the claimed RUN units whose evidence shows only that
  there is no remote: step 5-7 re-opens them.
- `docs/DEPLOYMENT.md`'s `None` and `Not supported` rows that name Tier 5 change with the step that builds
  their facility (`spectrace deploydoc` fails until the row, its inspection reason and the facts agree).
- BCP-0101 (BCP l.374; row 24 of `docs/DEPLOYMENT.md`, `None`; G159): holds while no Credential Store is
  deployed, and is re-checked if one ever is.

### Log

- 2026-11-17, step 5-0 (I103): this section; records only, no unit changes status.
- 2026-11-17, step 5-2 (I99), E1, the `logos.remote.tls-tcp` carrier's library, parts 5-2b, 5-2a and 5-2d:
  TLS 1.3 only with mutual authentication through a `PeerCheck`, the channel binding, the signing seam
  (G323), the parameters (G326), P-256 credentials and streams over chronos (5-2b); the trust snapshot
  and the enrollment checks under B2's direct anchors (G324) with accepted time (G325) (5-2a);
  nim-boringssl 0.0.16 with `BORINGSSL_ZERO_RECORD_BUFFERS` on and the carrier's own copies erased (G327;
  5-2d); pyOpenSSL as the independent peer in the suite's Nix checks (G128; 5-2c). 17 TRN units claimed: TRN-0216, TRN-0219 to TRN-0221, TRN-0223 to TRN-0226, TRN-0228,
  TRN-0233, TRN-0370 to TRN-0376. E1's other 19 units are 5-7a's, but for TRN-0222, which is 5-7b's (the
  facade process passes the invocation's Runtime as the one expected); remote paths refuse marked
  contracts until 5-7a shows the TLS processes' erasure (G277). The re-pin's P4d removed the option again:
  `tls-tcp` and `quic` never carry a marked payload (G327).
- 2026-11-18, step 5-1 (I98), H, the reverse mapper, parts 5-1a to 5-1c: `lcn-gen cddl` reconstructs the
  schema documents and module binding of an explicit C header set (G317 to G322). 152 IFC units claimed,
  IFC-0887 and IFC-0904 re-evidenced in both directions; the gate is IFC 776/776 with 20 units left to 5-7a
  and 5-7b. G158's interim stays the limit of IFC-0003, IFC-0004 and the §3.8 units.
- 2026-11-19, step 5-4 (I100), G, the Windows spike and the Windows CI leg, parts 5-4a to 5-4c: the
  probes (go on three builds, no chronos fork; G329 to G333) and the `windows` job (G334), blocking since
  5-4c. 1 TRN unit claimed: TRN-0352, whose evidence runs on the Windows leg only; the other 16 G units
  are 5-9's.
- 2026-11-19, re-pin P2 (I105), the INTERFACE ABI at 6cac8335: C mapping revision `4u`, ABI version 3 with
  `observe_subscription_end` on both vtables (registration only until P3), `logos_publish_fn` returning
  `logos_error_code_t` (interim result, I105), `logos_types.h` as the copied §5.2 listing (G158 settled: the
  limit of IFC-0003, IFC-0004 and the §3.8 units is gone) and the reverse mapper's subject as input (G318).
  IFC-0959 and IFC-0971 to IFC-0975 and IFC-0981 claimed; IFC-0170, IFC-0884 and IFC-0935 retired.
- 2026-11-19, re-pin P3a (I106), events and subscription ends at 6cac8335: one event-name check on
  every binding operation and carrier name; the publish result of IF l.3351 (I105's interim completed);
  SubscriptionEnd and coded termination on the session; the Runtime's ends of route and Runtime
  Control subscriptions, reported through `observe_subscription_end` (G225 settled by spec text);
  direct delivery behind a busy handler queued with a copy, a nested publication behind it run in
  place, the bound ending the subscription at once (G176 settled by spec text). 29 units claimed:
  IFC-0960 to IFC-0967, IFC-0970, RUN-1094, RUN-1095, RUN-1098, RUN-1099, RUN-1159, TRN-0388,
  TRN-0389, TRN-0391 to TRN-0395, and the changed IFC-0280, IFC-0712, TRN-0016, TRN-0040, TRN-0045,
  TRN-0125, TRN-0163, TRN-0274; stale IFC-0186 and TRN-0200 re-evidenced; 48 text entries cleared,
  TXT-0168 and TXT-0169 moved to P5. P3b's 23 entries remain.
- 2026-11-19, re-pin P3b (I107), the remote profiles at 6cac8335: a Runtime Control listener address
  whose `profile` or `alpn` contradicts its transport is INVALID_PARAMS without detail after what is
  authorized without the payload (M8); `connect_remote` refuses an endpoint with no Runtime identity, a
  non-remote address, this Runtime or a mismatching profile before NOT_AUTHORISED; the `tls-tcp` carrier
  checks `profile` and sends and selects no ALPN. RUN-1152 to RUN-1155, TRN-0396, TRN-0399, TRN-0400,
  IFC-0939 and IFC-0940 claimed (RUN-1154, RUN-1155 and TRN-0400 by inspection); TRN-0397 deferred to
  5-7a, TRN-0401 to TRN-0403 to step 5-12; 12 text entries cleared. P3 holds no pending entry.
- 2026-11-19, re-pin P4d (I108), marked payloads on the remote profiles at 6cac8335: a route on `tls-tcp`
  or `quic` whose permitted scope includes a marked method is INVALID_PARAMS (`runtime/remotemarked`, which
  5-7a calls; G277); nim-boringssl's `BORINGSSL_ZERO_RECORD_BUFFERS` is off again and the carrier's
  conditional refusal gone (G327); the free scan leaves BoringSSL's C++ out (G276). TXT-0157 and TXT-0129
  cleared; RUN-1163 and TRN-0398 stay deferred to 5-7a.
- 2026-11-19, re-pin P4a (I108), Runtime Control's typed errors at 6cac8335: a stale revision at the
  seven guarded methods is a successful response holding the error arm, `stale-revision` with the
  current revision, and changes nothing; `create_module` with no declaration is `declaration-unavailable`
  to a caller authorized to create the module and NOT_AUTHORISED to any other (G195 replaced);
  `configuration-rejected` is the type and the arm only (produced from re-pin P6b on). logosctl exits 4 with the code,
  and orchestration counts the error arm as a refusal. `rc_types` regenerated, the enrollment rules
  mirrored from §9.3.7, App B decoded. RUN-1113, RUN-1114, RUN-1127 to RUN-1138, RUN-1146 to RUN-1150,
  RUN-1185, RUN-1187, RUN-1203 to RUN-1206 and RUN-1208 claimed, with CFG-0152, CFG-0154 and CFG-0155
  (moved from P6); RUN-1124, RUN-1125 and TXT-0163 deferred to 5-7a; 17 text entries cleared and 15
  stale ids replaced.
- 2026-11-19, re-pin P4b (I108), the order of checks at 6cac8335:
  - What is authorized without the payload comes before payload validation, for Runtime Control
    and for ordinary calls.
  - Readiness comes after each handler's expected revision and precondition rows, in row order,
    and before every success.
  - A transported Request whose params fail their schema goes to its owner, which checks it after
    admission. An ordinary transported call that is both malformed and denied answers
    INVALID_PARAMS, not NOT_AUTHORISED (G171's interim reading, Fable synthesis §8).
  - `stop_module` answers on acceptance (`stopping`).
  - The provider status set is checked at the five ABI call sites, and a Capability Authority
    status outside it is a failed evaluation.

  G171, G172, G173, G194 and G228 are settled by spec text. Claimed: RUN-1115 to RUN-1123,
  RUN-1141, RUN-1162, RUN-1188, IFC-0979 and IFC-0980. Stale ids: RUN-0347 and RUN-0548 replaced;
  RUN-0268 moved to P8, and RUN-0630, RUN-0639, RUN-0675, RUN-0912 and RUN-1053 to P5, where their
  successors are claimed. 9 text entries cleared.
- 2026-11-19, re-pin P4c (I108), route selection, a narrowed allow and the route states at 6cac8335:
  - A `single` request without an exact provider decides every candidate in one batch, ready ones
    first, and selects the first allowed one; a denial or a failed evaluation hides a candidate (M7,
    G169 settled).
  - An allow narrower than a route's bound scope revokes it with `authority-denied`, at renewal and
    at re-authorization (M9, G170 and G216 settled); [IMPL] a narrowed execution renewal ends the
    execution as `authority-denied` too.
  - A route at its authority's validity end is `revoked` with `authority-expired` (G218 settled).
  - A `connect_remote` binding passes continuations through to the module (G356 settled by l.3030-3031
    and owner row 37); continuations and facades are 5-7b's.

  Claimed: CAP-0429, CAP-0432 to CAP-0434, RUN-1107, RUN-1161, RUN-1164, RUN-1168 to RUN-1171,
  RUN-1173 and RUN-1179 to RUN-1181, with RUN-1106 and RUN-1165 by inspection; CAP-0305, IFC-0581,
  RUN-0289, RUN-0326 and RUN-0360 compared. RUN-1167 and RUN-1174 to RUN-1176 deferred to 5-7b, with
  TXT-0182 to TXT-0188 riding on RUN-1167. Thirteen stale ids replaced or recorded. 56 text entries
  cleared and TXT-0269 moved to P5. P4 holds no pending entry.
- 2026-11-19, re-pin P5a (I109), the lifecycle at 6cac8335:
  - A stop past its deadline, or past the shutdown deadline, stays `stopping` with `cleanup-timeout`
    until its cleanup ends, which completes it `unloaded` (or `error` if the cleanup fails); a Module
    Host is ended then. G180 is settled by RUNTIME l.575-577, its interim reversed.
  - An indeterminate configuration application during a stop leaves the instance `stopping` (G237
    settled by CONFIGURATION l.327-329).
  - A stop of an `error` instance goes through `stopping` (M10), and every state change fits the
    lifecycle table (RUN-1091; G358, checked under `lcnTestHooks` in every suite).
  - Shutdown expiry releases what ordering held back and reports what is still `stopping` (M11).
  - An unclean end restores `error` with `host-terminated` (G193 replaced); the store, format v2,
    marks a completed shutdown's last record (G357, the TF-58 interim). An older build refuses a v2
    store.

  Claimed: RUN-1087 to RUN-1093, RUN-1096, RUN-1097, RUN-1110, RUN-1142, RUN-1194 to RUN-1197 and
  RUN-1200, with RUN-1089, RUN-1096 and RUN-1097 also by inspection; RUN-0070, RUN-0100, RUN-0121,
  RUN-0227 and RUN-0707 compared. Stale ids RUN-0061, RUN-0109, RUN-0111 and RUN-0912 replaced. 39
  text entries cleared, and TXT-0275 and TXT-0323 moved to P8.
- 2026-11-19, re-pin P5b (I109), classifications and recovery at 6cac8335:
  - Three classifications join `FailureKind` in l.3605's order: `configuration-missing`,
    `static-binding-mismatch` and `prerequisite-unavailable`. An older build refuses a store that
    holds one.
  - An `unloaded` instance with `requested` intent reports what keeps it from starting (M13, l.3613):
    missing configuration at refusal (G162 settled), an unready prerequisite at refusal and after each
    committed step (G359, the UF-42 interim), the denial and enforcement causes as before (G168
    settled). A refusal for configuration or a mismatch replaces an `error` instance's cause, and both
    join orchestration's resumable set (G291 amended).
  - A retained static instance whose facts or binding no longer match is not refused at `start`: it
    keeps its record, is never realized that run, and reports `static-binding-mismatch` (M14,
    l.1319-1322; G160 changed, G243 changed). A dynamic one keeps G160's startup refusal.
  - Every failure change commits and is reported by `execution_state_changed_event` (G227 settled);
    G268 to G270 and G275 are settled by l.3606 and l.3634-3637, behaviour unchanged.

  Claimed: RUN-1102, RUN-1103, RUN-1183, RUN-1184, RUN-1191, RUN-1192 and RUN-1193, with RUN-1102
  also by inspection; RUN-0696 compared. RUN-1190 deferred to 5-7b with G355, with TXT-0205 and
  TXT-0206 riding on it. Stale ids RUN-0630, RUN-0639, RUN-0675 and RUN-1053 replaced. 13 text
  entries cleared.
- 2026-11-19, re-pin P5c (I109), Loader loss, shutdown and startup at 6cac8335:
  - The Module Loader has failed only when its instance leaves `ready` (M16, l.3686-3687). An invalid
    answer no longer fails it: the operation goes the way a failed invocation of it goes (G252
    narrowed). An authority ending of a Loader that owns realizations is its failure (reading D1). A
    Module Host that ended before its Loader failed now resolves when the Loader fails. G360 records the
    TF-57 interim in Fable's wording, the reproductions, the lost-answer dead end and the UF-47 interim.
  - During shutdown the authority keeps renewing executions and is released after them (M12, l.3731;
    I85 amended).
  - `start` answers from this run only (l.3838, l.3938-3940, l.3955; G190 replaced): TIMEOUT for an
    expired startup deadline, the orchestration's or the Loader's (G61), and its own code at once for
    a refusal that records no failure. G191 and G192 are settled by l.1557-1559 and l.2587-2588.

  Claimed: RUN-1108, RUN-1109, RUN-1198, RUN-1199, RUN-1201 and RUN-1202. 17 text entries cleared,
  App A's by typed readings.
- 2026-11-19, re-pin P5d (I109), route ends at 6cac8335:
  - An admitted call that its route's end ends is TRANSPORT_ERROR (l.1271; G174 replaced), and a call
    a revocation or expiry finds not yet admitted is NOT_AUTHORISED (l.1261). This reverses the batch
    B 7 amendment the owner saw: a transported or hosted provider's in-flight Request is no longer
    answered NOT_AUTHORISED; its session ends and the caller fails it TRANSPORT_ERROR at the close
    (P5 Q3 (a); TRANSPORT l.979). G260's revoked row follows.
  - A provider realization's end and a local refusal after the Runtime admitted the call are
    TRANSPORT_ERROR too; a CANCELLED that a route's end caused completes TRANSPORT_ERROR (reading d4).
  - M17 conforms on reading: only the caller's own deadline on an invocation is TIMEOUT
    (INTERFACE l.2025); a `route-timeout` end is a loss of readiness, NOT_READY (l.1263).

  Claimed: RUN-1100 and RUN-1101. 3 text entries cleared. P5 closed.
- 2026-11-19, re-pin P7a (I110), the manifest, signing and LGX at 6cac8335:
  - The manifest gains `extends`, a dependency's `contracts` and `contract_documents` (UF-15, UF-38 and
    UF-39 as written), checked for order, uniqueness and non-emptiness. The roots are recomputed from the
    mirror (`d517cf20…`, `23de138c…`).
  - A claim that names another manifest schema is `unsupported-manifest`, judged after the signature and
    the profile and before the manifest decodes (M26; G29 revised).
  - A wrong artifact kind and a path-rule violation are `invalid-package`. Every variant's paths and
    files are checked, and a file missing from any variant is `artifact-integrity-failed` (M23 to M25;
    I37, G40, G41).
  - G156 is settled. PKG-0273 is deferred to 5-10 and PKG-0274 to 5-5, and TXT-0463 and TXT-0472 ride PKG-0418
    (5-3a) and PKG-0293 (5-5); TXT-0497 and TXT-0498 ride PKG-0568 (5-6b) (G362).
  - App A: the §10, §12 and appendix blocks are mirrored and pinned, and one test compares the appendix's 38 rules
    with the section excerpts in spec order. A copy takes its twin's status (G363).

  Claimed: PKG-0576, PKG-0581 to PKG-0588 and PKG-0591; PKG-0365 moved to §4.3; App A's PKG-0613 to PKG-0617,
  PKG-0621 to PKG-0623, PKG-0625 and PKG-0629, with 28 copies deferred. 36 text entries cleared and 4 deferred.
- 2026-11-19, re-pin P7b (I110), the resolver at 6cac8335:
  - Depth is the greatest path from the root, recomputed after each bind; every examined record is charged, an
    ineligible one and each root record too; the limits have documented maxima (G361; `docs/CONFORMANCE.md`,
    "Resolver limits"), and a chain of 4,096 names resolves at them.
  - A dependency's `contracts` must all be provided. An installed record is ineligible for an unsupported schema
    or a signer no longer accepted, and a `retained` hook fails the operation on absent or altered bytes.
  - Pins apply per record (Q8); an update walks the newer releases and reports `unchanged` when none applies,
    under the owner's interims on TF-59 and TF-60 (B3, Q6, Q7; owner row 40).
  - G167 is settled; G166 is partly settled, with TXT-0493 to TXT-0495 riding PKG-0608 to 5-5.

  Claimed: PKG-0592, PKG-0593 and PKG-0597 to PKG-0607 (PKG-0597, PKG-0604 and PKG-0605 by inspection;
  PKG-0594 to PKG-0596 out of scope); PKG-0317 is stale. 19 text entries cleared and 3 deferred. P7 closed.
- 2026-11-19, re-pin P6a (I111), the Capability Authority at 6cac8335:
  - The denial codes follow CA §7's table: the first that applies, with "covers" by kind and action (G377). A deny
    rule states `consumer-denied` (the default) or `target-denied`, and `consumer-denied` wins across rules; the
    lapsed-grant codes keep G207's one holder while TL-04 is open; `issue_grant` answers `not-granted` or
    `scope-denied` under UF-53.
  - No `evaluate` decision before its record is acknowledged: at its append under the backlog bound, with no audit
    write failing (G376). Retention drops only written segments.
  - A module evaluates for itself under a rule or grant naming `evaluate`, which the authority checks itself (G378),
    and its scopes name only its own instance and providers (G379, the interim on TF-61).
  - A repeated revoke records nothing (G206 settled, reversed); `scopes` is limited to 4,194,304 encoded bytes;
    App A is mirrored and tied to the body; a `query_audit` result is cut to what fits (G51, UF-54). G217 and G226
    are settled by the text, G205 in part.
  - `spectrace` lets a deferred text entry ride another spec's unit when its sentence names that spec's section:
    TXT-0360 rides RUN-1125 to 5-7a. TXT-0359 is claimed for the half with no Runtime enrolled.

  Claimed: CAP-0430, CAP-0431, CAP-0435 to CAP-0444 (CAP-0436 and CAP-0439 by inspection) and App A's CAP-0446 to
  CAP-0495; CAP-0393 and CAP-0422 re-read. 44 text entries cleared and 1 deferred.
- 2026-11-19, re-pin P6b (I111), Configuration, the Loader, BCP and SECURITY at 6cac8335:
  - A valid rejection of a live configuration is the `configuration-rejected` error arm (CFG l.323); a Runtime
    Control state over the frame is INVALID_PARAMS without detail (CFG l.198, G233 settled for that path); a held
    realization's absent or non-live binding comes before NOT_READY, and an instance with no realization stays
    NOT_READY (G171 restated). G234, G235 and G236 are settled by the text, behaviour unchanged.
  - LOADER's Appendix A is mirrored and tied to the body (LDR-0167 to LDR-0191). BCP-0104: a scan finds every
    `logos.` identifier the code names mirrored or listed with its line, and no provenance profile.
  - BCP-0098, SEC-0021 and SEC-0057 are retired, so `conformance/claims/SEC.toml` claims no unit. P6 is closed.

  Claimed: CFG-0151, CFG-0153, CFG-0156, LDR-0167 to LDR-0191 and BCP-0104. 54 text entries cleared; BCP-0098,
  CFG-0046, CFG-0145, SEC-0021 and SEC-0057 retired.
- 2026-11-20, re-pin P8a (I112), contract extension in the SDK and the Package Manager at 6cac8335:
  - COMMITMENT §9.1's relation is decided on two constructed models (`extendsContract`); a model no document built is
    refused, and `_module` is compared as written (TF-55; G392).
  - A binding keeps the earlier contracts it extends, and the descriptor carries them in `extends`: each accepted as its own
    set, related to the described contract of its namespace, out of the binding's set rules, identity checked across the
    three arrays (I67 revised; G392 r2-r7). `matchesContracts` takes the extended set. An earlier root answers `logos.schema`
    with its own documents.
  - The Package Manager builds every contract document from the selected variant and compares its root, judges reserved
    names per document, and checks each `extends` entry against the declaration's contracts under G392's rule (I37).
  - After P8a no record can state `extends`, so no route selects an earlier root; P8b adds the Runtime.

  Claimed: CMT-0242, IFC-0958 (its SDK half until P8b), IFC-0968, IFC-0969, PKG-0577 to PKG-0580, PKG-0589 and PKG-0590;
  IFC-0226, IFC-0230 and IFC-0245 compared. 14 text entries cleared. IFC-0246 stays pending until P8b.
- 2026-11-20, re-pin P8b (I112 part b), contract extension in the Runtime at 6cac8335:
  - A record may state `extends` (host configuration, store, static records); each set it states must equal the validated
    descriptor's, and an `extends` entry that does not hold fails the bind (G394 r10, r11).
  - A route may select an earlier contract the provider extends and resolves only that contract's methods and events
    (r12); its schema answer is built when the route is made and held by it, with the 8 MiB check (r14). The Runtime's
    endpoint and a Module Host's serve the earlier roots through one function (Q4), and each session builds its boundary
    from the selected root's own input, so payloads stay between the caller and the provider.
  - `describe_provider` asks a discover decision per extended view (r15); `list_modules` reports `extends` (r13).
  - PKG-0338, PKG-0347 and PKG-0351, the handoff's `extends`, are deferred by name to 5-8, and TXT-0545 rides PKG-0351
    there (G391); `spectrace` derives a section-less new-side entry's section from its lines (Q1).
  - Held on TF-62 until P8c: the rule for a record that omits a field (IFC-0246's engine half) and RUN-0258's record.

  Claimed: IFC-0957, RUN-1104 and RUN-1105, and IFC-0958's route half; RUN-0265 and RUN-0267 compared; RUN-0268 stale
  (RUN-1105). 11 text entries cleared, TXT-0545 deferred.
- 2026-11-20, re-pin P8c (I112 part c), the items held on TF-62:
  - Once a record supplies any contract reference, an omitted primary is none and an omitted `implements` or `extends` is
    empty, and each is compared with the validated descriptor; a record stating fewer references than its descriptor
    declares fails at bind (G393, the interim on TF-62 the owner decided 2026-11-20). No fixture needed a change.

  IFC-0246 compared (both halves) and RUN-0258 compared (the stored record of a host-configuration input; the handoff is
  5-8's). P8 closed.
- 2026-11-20, re-pin P9 (I113), the Credential Store scope, claims, docs and the close:
  - `docs/DEPLOYMENT.md` at 6cac8335: rows 24 (Credential Store, `None`) and 25 (admission pools, the totals and
    per-consumer limits in the facts), row 22 on BCP l.403-406's four mechanisms by name (D27's note), the duty table
    re-anchored and swept again (G309's note).
  - The Credential Store is not claimed (G159 settled); a RUNTIME claim covers logosd's Runtime instance as the engine
    with `lcn_orchestrator`, jointly with a host-supplied orchestration module (BCP l.286; I94's note).
  - `spec/repin-pending.toml` holds only what stays deferred past the re-pin: 53 units and 19 text entries, each owned by
    a Tier 5 work item (I104's note).
  - Citations in the living documents, the claims and inspection files and `host_config.nim` cite 6cac8335
    (`tools/cites/`; "When a spec revision lands", step 6).

  Claimed: BCP-0101, BCP-0102 and BCP-0103; BCP-0093 retired. TXT-0350 and TXT-0555 cleared by test. P9 closed, and with
  it the re-pin.
- 2026-11-20, Tier 5 step 5-3a-1 (I114), the `lcn.storage_fetch` contract (G395; G91, G136, G140 amended):
  the interface document and its generated code and root in `logos_sdk/contracts/`; the reference fake
  `fetch_fake_module` and the conformance harness in the SDK's testing package; `sdk/docs/STORAGE-FETCH.md`.
  A hosted consumer reads 4 MiB from a hosted provider and no carrier frame holds the bytes (RUN-0815
  re-tested). No unit changes status: the contract is half of PKG-0474's evidence, which 5-3b claims.

- 2026-11-20, Tier 5 step N-2b (I102), the CLI module `lcn_call` (G343-G350; planning's rulings P1-P6, plan R7):
  `logosctl call`, `describe` and `module wait`; `lcn_call` hosted and started on demand through the logosctl
  instance, its socket `logos-core-nim.cli.v1` (DAEMON.md §7a), system rules S6-S8 and the events rule.
  Payloads go between `lcn_call`'s host and the provider's; logosd sees only the route's control. The
  first run fixed a Module Host defect: a prepared `establish_route` or `renew_route` kept no route
  material (RUN-0174), so an asynchronous hosted consumer could not materialize (`test_hosted_routes`
  C-2b). No unit changes status: BCP-0085 (inspection) and BCP-0086 to BCP-0090 gain the CLI socket as
  evidence beside the logosctl socket's, and IFC-0942 the projected `describe`.

- 2026-11-20, Tier 5 step N-1 (I101), the module kit's gaps on the node track (G335-G342), sub-parts 1 to
  6: modules built with the other memory manager, export lists and the kit's signal rule (1); typed
  consumer helpers (2); the thread-confined mode, so a refc module may keep GC'd state (3); the deferred
  provider `_MODULE_async_api` and `invokeAsync` (4); interface-only provider kits and `--extends` (5);
  the confined kit in logosd's two placements, the `kit-toolchains-storage` and `-delivery` checks with
  storage's and delivery's switch sets, and the author's guide `sdk/docs/MODULE-KIT.md` (6). IFC-0281 and IFC-0282 claimed for
  confined modules (3), and twelve provider units for `_MODULE_async_api` (4): IFC-0743, 0746, 0748, 0750
  to 0752, 0754, 0762, 0763, 0766, 0769 and 0779. IFC-0671 taken for Nim; IFC-0758 and IFC-0767 stay out
  of scope. I71's refc limit now holds for kits without `--confined` only. The sanitizer pass over
  N-1's suites is planning's to schedule.

- 2026-11-20, Tier 5 step N-2c (I102), streams (G346, G349): `logosctl subscribe` and `events`, a bounded
  queue per stream, ends reported by route handle and subscription identifier, exit 6 for a stream the
  route, its session, the authority or `lcn_call` ends, or a terminal that does not keep up. Events go
  from the provider's host to `lcn_call`'s. No unit changes status: RUN-1095 and TRN-0392 gain
  end-to-end evidence in logosd (a revoked grant).

- 2026-11-20, Tier 5 step 5-3a-2 (I114; G396, G397, G398), the package trust file:
  - `<session>/trust.cbor` is `logos-core-nim.trust.v2`, closed: one revision covers the switch, the signing profile,
    every anchor (kid, 48-byte key, exact names, development marker) and the catalog and provenance selections. Its
    schema and rules are core's (`package/trustdoc`), so the Package Manager reads the same document in 5-3b. A Tier 4b
    v1 file is still read.
  - logosd applies the rules, key separation from every evidence key and the conversion at both reads of a start,
    before continuity, so a refused file never moves the mark; a selected catalog or provenance profile is refused,
    naming it (C3, C9). The accepted package-signing input is kept for 5-3b.
  - `logosctl trust` gains `anchor add|remove|add-names|remove-names`; every writer checks its result as a start
    would, writes revision + 1 (one added name included) and writes nothing for a change that changes nothing;
    `trust show` shows the anchors and why a file is refused; `trust reestablish` refuses a file logosd would.
  - `docs/DEPLOYMENT.md`: row 5b is Supported; §1's answer to PM l.408 stays *no* on new grounds; §2, §5 and §20 follow.
    The inspection items for PKG-0422, BCP-0042, BCP-0074, BCP-0094 and BCP-0096 are re-read.

  Claimed: PKG-0083, PKG-0166, PKG-0169 and PKG-0418 to PKG-0421 (seven units; planning's rulings moved PKG-0083 from
  5-3b and PKG-0166 and PKG-0169 from 5-11). TXT-0463 cleared by test with PKG-0418. PKG-0167 goes to 5-3b.

- 2026-11-21, Tier 5 step 5-3b-1 (I116; G399's value, G401, G402's retrieval, G403, G404, G405's driver and engine,
  G406; G90 amended, G150 replaced), the Package Manager's engine:
  - `src/logos_core/pm/`: the protected input `lcn.pm_input` and its check; the catalog document
    `logos-core-nim.catalog.v1` (canonical order, bounds, pinned by its digest), the kept catalog and sequence
    continuity, with no refresh; one retrieval over `lcn.storage_fetch` (`stat_object`, then 1 MiB reads, the
    retries and the 300 s deadline); the verification cache, each hit judged again against the trust input; the
    resolution driver over a memo; the sans-I/O engine with its routes, fresh request keys and renewal.
  - `lcn-pkg catalog` writes the canonical document and prints its digest.
  - No storage library: `tools/lint/nostorage.py` (flake check `lint-nostorage`) and `layers.toml`'s
    `pm_external_allowlist`.
  - `docs/PACKAGE-MANAGER.md`, all but the channel and the daemon's section (5-3b-2).

  Claimed: §4.2 (PKG-0085 to PKG-0093) and §4.4 (PKG-0114, PKG-0115, PKG-0449) as the baseline; PKG-0353 through §13
  (PKG-0354 deferred to 5-8, PKG-0513 and PKG-0514 to 5-6a); PKG-0019, PKG-0021, PKG-0069, PKG-0076, PKG-0077,
  PKG-0079, PKG-0081, PKG-0082, PKG-0112, PKG-0167, PKG-0472 and PKG-0473. 25 units, PKG-0085, PKG-0089 and
  PKG-0449 by inspection. PKG-0474 waits for 5-3b-2; PKG-0080 stays with 5-5, its inspection half tagged here.

- 2026-11-22, Tier 5 step 5-3b-2 (I116 closed; G399's daemon section, G400, G402's grants and hosted case, G405's
  shell, G443; G140 and G361 amended), the Package Manager as a hosted module:
  - The protected realization input (G400): `protected_inputs` in `app-config.v1`. At each realization attempt the
    Module Loader writes an instance's input to `<state_dir>/.lcn-protected-input`, and removes it when
    initialization returns, at release and at retirement (`runtime/protinput.nim`).
  - logosd's `package_manager` section (G399): its checks, and the composed `lcn.pm_input`, the instance's only
    protected input, with the trust file the start accepted. The resolver limits are the operator's, or logosd's
    preset when the section has none (G443: 256, 32, 256, 1,024); the start line names which.
  - S9 to S11 (G402; DAEMON.md §5): the Package Manager's routes to its Storage providers, the three calls, the
    readiness event, and `list_modules`. S9's Runtime Control rule names no `targets`, so the Package Manager can
    read every module record; a rule with `targets`, allow or deny, never matches a list (AUTHORITY-POLICY.md).
  - `pm/shell.nim` runs the engine in a hosted module (G405); `pmtest_module` is the test module that wraps it.
    The fake provider serves `fetch-fake/state/<name>` from its state directory (STORAGE-FETCH §5).
  - The resolver limits (planning's rulings M1 to M6 and of 2026-11-22): `tests/support/pmshapes.nim` holds the
    wide, dense, layered, chain and hub shapes, `tools/pmbench.nim` times them and `test_pm_driver` asserts their
    counts; `docs/CONFORMANCE.md`, "Resolver limits", gives the measured cost at the preset and at the maxima, on
    macOS and Linux, and DEPLOYMENT §12 what raising a limit costs. `bindCand` makes one cycle walk per bind (G361's
    amendment), checked against the old walk on seeded catalogs. The cost fix is a step of its own after 5-3b,
    gated before 5-5.
  - Suites `test_protected_input`, `test_pm_hosted` and `test_logosd_pm`, and cases in `test_daemon_config`,
    `test_loader`, `test_authority`, `test_resolver` and `test_pm_driver`.

  Claimed: PKG-0474 (the bindings' retrieval API and locator encodings: PACKAGE-MANAGER.md §4, STORAGE-FETCH §5,
  DAEMON.md §3), and PKG-0353's hosted half, under logosd. PKG 279/279.

- 2026-11-22, Tier 5 step 5-7a-1 (I117; G407-G411; G264 amended; G86, G87, G194, G255 and G324 noted),
  remote Runtimes' foundations, with no remote process yet:
  - The Module Host binds itself to the pid its spawner names (`logos_sdk/base/parentwatch.nim`).
  - The daemon configuration's `remote` section; with `remote.enabled` the Runtime id must be a
    lowercase UUIDv4 (G407).
  - The remote trust input `remote/trust.cbor` and its mark, RUNTIME's enrollment schema held unchanged,
    G299's start table and the rules per key (two stricter than the text), the loader report,
    `logosctl remote trust`, and the verifier's snapshot (G408). The carried 5-3a item is closed.
  - The TLS credential and `logosctl remote credential new|show|rotate`, rotation as a cutover taken up
    at the next start (G409).
  - The remote control channel's CDDL, logosd's signing service, the relay to `logos_keyholder` with its
    own checks, limit and count, and the test-only process copy (G410, G411). Handshakes signed all
    three ways in `test_remote_tls`. logosd spawning the holder, and the remote processes, are 5-7a-2's.
  - `libcrypto` is split from `libssl` (`transport/tls/p256.nim`), and logosd imports no libssl binding
    (lint `daemon-no-ssl`). Its link drops libssl's objects, and its binary is checked to hold no libssl
    code (G409: `test_logosd` on plain builds, the flake check `logosd-no-ssl` on the deployed logosd).
  - `docs/REMOTE.md` (new), `docs/DAEMON.md` §2, §3, §6a, §6b, `docs/DEPLOYMENT.md` §2 and §5 (row 5d
    Supported), `docs/HOST-CONFIG.md` (the host's argv).

  Claimed: RUN-0493 to RUN-0500, RUN-0869, RUN-0928, RUN-0929, TRN-0217, TRN-0369 and PKG-0435 (14
  units).

- 2026-11-22, Tier 5 step 5-7a-2 (I117; G412, G413, G415; G298 re-decided; G81 and G205 amended; Q4 as
  planning ruled), the target side of remote Runtime Control:
  - Authority: a consumer of an actively enrolled Runtime is matched only by a subject naming that
    Runtime (`runtimes`), and `policy: allow-all` with `remote.enabled` refuses the start (G415).
  - Listener and export records from the configuration and Runtime Control, with their origin. A record
    of any profile may be kept disabled; only enabling `quic`, or any profile without a remote program,
    is G298's MODULE_ERROR (G412).
  - Runtime Control disables last across restarts in `state/remote-exposure.cbor`; enables last for the
    run. `logosctl remote exposure list|reset` (Q4).
  - The `logos_remote` program's listener role, supervised by logosd from one thread, ending with logosd
    whatever ends it. logosd spawns `logos_keyholder` (G411).
  - Inbound Runtime Control: the Hello token rules, the forwarded consumer, the order of checks of
    l.1835, forwarded discovery. `get_execution_permissions` and `report_failure` are NOT_AUTHORISED for
    a forwarded consumer. `establish_route` (until 5-7a-3) and event subscriptions (until 5-7b) are
    interim MODULE_ERROR (G413).
  - `docs/REMOTE.md`, `DAEMON.md` §2, §6c (new), §10, `DEPLOYMENT.md` §4 and §5d, `AUTHORITY-POLICY.md`,
    `HOST-CONFIG.md`.

  Claimed: 38 RUN units (RUN-0092, RUN-0336 to RUN-0340, RUN-0342 to RUN-0344, RUN-0502, RUN-0503,
  RUN-0508 to RUN-0510, RUN-0513, RUN-0514, RUN-0516 to RUN-0518, RUN-0595, RUN-0596, RUN-0598,
  RUN-0613 to RUN-0618, RUN-0621, RUN-0622, RUN-0898, RUN-0984 to RUN-0989, RUN-1124), TRN-0206 and
  TRN-0227 (40 units), and TXT-0359's enrolled half. RUN-0341 moves to 5-7a-4; RUN-0511, RUN-0512 and
  RUN-0515 to 5-7a-3. TXT-0163 rides on RUN-1125 now, and TXT-0360 stays with it (5-7a-4).

- 2026-11-22, Tier 5 step N-3 (I118), the blockchain node as a Logos Core module (G419-G424, G441; D10 revised,
  G97 and G144 amended): a Nim confined kit module over the library's C binding, linked in as a static archive, in
  the library's clone (`lcn/blockchain-module`). Contract v1 (three reads and `chain_progress_event`), the typed
  configuration with no environment and no home directory, `_init` starting the node and an unprepared destroy
  stopping it, placement `hosted_dynamic`/`process` only (NP-14 open; the open-items row). T9 runs it under logosd
  in a Module Host with `logosctl`: a call, events, `describe`, a failure the restart policy recovers, five clean
  stops, and a start refused without host-ambient. `docs/DEPLOYMENT.md` §26 answers for it as a payload module
  (placement, resources, keystore, stop figure, NTP, NAT, the bootstrap period); no row of the item table changes,
  and no inspection item is made untrue: CAP-0075 to CAP-0082 still hold (one permission, host-ambient), and rows
  8b, 9 and 21 hold for the node's state and keystore. `docs/DAEMON.md` gains the module as the Grants example.
  No unit changes status.

- 2026-11-22, Tier 5 restructure step R9 with R10b (W2-X X0.1; R8): each claimed unit belongs to the package
  that implements its rule, and its evidence is in that package's own tree (a tagged test there, or an item
  in its `conformance/inspection/`). `spectrace gate`, `owners` and `deploydoc` count only the owner's tree.
  - INTERFACE's ledger, main claims file and inspection file are under `sdk/conformance/`. Core claims the
    Runtime's 143 IFC units in `conformance/claims/IFC.toml`, 13 of them by inspection
    (`conformance/inspection/IFC.toml`).
  - The SDK claims 124 RUN units and 7 CFG units in `sdk/conformance/claims/`: the Runtime Control schema and
    header, and the kit's side of configuration delivery.
  - The SDK's tests now carry the 11 IFC units whose only evidence was in core's suites: ten in `test_kit`,
    `test_kit_confined` and `test_calls`, and IFC-0577 in a new audit-build suite, `sdk/tests/test_wipe_kit.nim`
    (the ledger's marked `seal`, with no Runtime). IFC-0518's inspection item is reworded and the unit tested too.
  - No unit changes status. The claimed set is unchanged, unit for unit (`tools/restructure/claim_split.py
    --compare`, 3572 units). Per package at the branch point: IFC core 143, SDK 665; RUN core 767, SDK 124; CFG
    core 119, SDK 7. Merged with master (5-7a's claims), RUN core is 816.

- 2026-11-22, Tier 5 step 5-3c-1 (I122; G454), the resolver's incremental search:
  - `package/resolver.nim` keeps the search's state incrementally and gives the same results: the unresolved names
    on a heap, each bound name's depth with a trail of what each bind changed, propagation in ascending depth
    before the bind, the depth limit over what a bind changed, a frame's versions tested as they come, the cycle
    walk pruned by depth, and its work counted. Writing the closure reads candidates in place (it was cubic in a
    dense closure). 5-3b-2's test hook is gone.
  - The frozen oracle `tests/support/oracle_resolver.nim` (the search at `10cc598`), compared by `test_resolver` on
    2,000 seeded catalogs, 1,000 seeded acyclic catalogs and the bench's shapes at the preset and the maxima;
    thirteen mutations of the four parts each fail it.
  - `tests/support/pmshapes.nim` gains the `lift` shape and a synchronous input, `tools/pmbench.nim` a
    `--sync new|oracle|input` mode, `test_pm_driver` the `lift` counts; CONFORMANCE "Resolver limits" and DEPLOYMENT §12
    the new costs. The driver still reruns from the root (5-3c-2).
  - The probe `test_iterprobe` checks the closure-iterator rules 5-3c-2 relies on, under orc, refc and orc-release.
  - For 5-5: CONFORMANCE "The archive's inspection", the verification cache's hold and peak memory with the
    in-memory reader at 1 MiB, 64 MiB and 1 GiB (`tools/pmbench.nim archive`, `inspect`).

  No unit changes status; PKG §11's stay claimed on the same tests, which the oracle suite strengthens.

- 2026-11-22, Tier 5 step 5-3c-2 (I122; G455), the resumable run and slicing:
  - `package/resolver.nim` runs the search as a resumable run (closure iterators): a turn ends where the run needs
    an inspection or an installed record's retained-bytes answer (5-5's suspension point), or once
    `ResolverTurnWork` (32,768) units of work are spent; its state is then freed a turn at a time. The synchronous
    `resolve` drives it with no budget. The resolver's setup over the catalog is the run's first turns: done at once
    it held the thread for about 0.4 s at the catalog's 65,536 entries. A list's growth counts as work, and a
    maximum-size manifest's dependency list is built once and copied nowhere. None of it changes a result.
  - `pm/driver.nim` holds the run for the operation's life and no longer reruns it (G405 amended). `pm/engine.nim`
    issues `cmContinue` for a spent turn, frees finished and cancelled runs by continues of their own, cancels an
    operation its caller gave up, and answers the running ones at `stop`. `pm/shell.nim` runs each continue from a
    `callSoon` of its own, so I/O and timers go between two turns (F2).
  - The operation bound's resolver half (G477): `ResolverInput.operationEntries` counts the inputs one root
    operation reads (each record once, with its dependency entries, the contracts they list and its provided
    contracts: one walk, `inputUnits`, beside `Inspection`), and the read that takes the count over it ends the
    operation with `package-unavailable` (PM l.1308-1309), the four limits untouched. The synchronous API runs with
    none; 5-5-3 adds the protected key `operation_entries` and weighs its cache over the same walk. No unit changes
    status.
  - Contracts within the turn bound (5-3c-3, G455): each is numbered once per run at G477's read point, in a sliced
    step that counts it with its bytes. Requirements and candidates hold spans of numbers, compared by binary search
    with each probe counted, and a name's need is gathered once per frame. Before it, one entry listing 18,000
    contracts held the thread for 5.2 s in one turn. No unit changes status.
  - `test_resolver` drives 2,000 seeded catalogs through the run under six turn budgets against the oracle;
    `test_pm_driver` gains the engine's turns (alternation, stop, cancel, release) and each shape under every
    budget; `test_pm_hosted` a sliced operation with a second operation and a readiness event between its turns.
    `pmtest_module` takes turns of one work unit. CONFORMANCE "The resumable run" and DEPLOYMENT §12 give the
    costs. G443's gate is amended to before 5-5-3.

  No unit changes status.

- 2026-11-23, Tier 5 step N-5 (I126), the blockchain module's contract v2 (G469-G476, G479, G481, I130, I131,
  I133; D20, G97, G419, G422 and G340 amended): v2 extends v1, frozen at N-5.1's first commit, with the library's
  reads, typed (blocks, transactions, the wallet, Blend, PoW, the deployment), the events `new_block_event` and
  `lib_event`, the spends with a caller-chosen request id and a synced record each (`spend_status`), and the key
  methods (a copy renamed over the keystore, for the next start), served by seven glue workers with delayed
  Responses. v2 and the configuration schema froze at the library clone's `a834055da`. The module calls the
  library's stock start (the owner's (b)): its HTTP API on `127.0.0.1` and `SystemSig`'s hold on SIGINT, which
  `docs/DEPLOYMENT.md` §26 already stated; §26 gains the new state (the spend records, the key methods' files),
  mining as configuration and destroy's wait for a running spend. `docs/DAEMON.md`'s Grants example moves to v2's
  root, with v1's rule beside it. The open-items table gains the v2 D6 row, provisional until the mobile
  exploration. No row of the item table changes, and no inspection item is made untrue: CAP-0075 to CAP-0082 still
  hold (one permission, host-ambient), and rows 8b, 9 and 21 hold for the node's state, keystore and spend
  records. No unit changes status.

- 2026-11-23, Tier 5 step N-4 (I119; G425-G432, G480; G91, G97, G99, G100, G136 and G147 amended), storage_module,
  sub-parts N-4.1 to N-4.5. The Storage node is a `hosted_dynamic` module in `logos_module/` on storage's
  `logos-core-module` branch (`ca6b8687`), with storage's files as they are at `4fe02344` (G432):
  - the module: the confined refc kit, typed configuration with the `extip` default, one start phase, `storage.stop`
    and the strict destroy (G426, G427, G430, G431);
  - it provides `lcn.storage_fetch` (G428), and core's `test_storage_fetch` runs it as the provider, opt in, under orc,
    refc and orc-release;
  - its data methods and paths (G425, G429);
  - its lifecycle under logosd (`test_module_hosted`).

  Its contract and configuration schema freeze at N-4.5's merge (G480). No unit changes status: the module's hosted
  case adds evidence for RUN-0815, claimed since step 4b-3.2.

- 2026-11-23, Tier 5 step N-5.4 (I134; I124's item for N-3), the blockchain module on the foreign-thread entry rule:
  `report_failure` through `RouteSet.prepareRc` (G464), the procedures its workers and subscriptions post marked
  `{.lcnModuleThread.}` (G465), and the library clone's flake check `blockchain-module-lint-callbacks` (G467;
  0 findings), merged at the clone's `407dfb768`. In package mode a module suite that builds core's daemon needs
  core's own dependencies, which `sdk/docs/MODULE-KIT.md` §9 now says. v2's contract and root are unchanged. No
  unit changes status.

- 2026-11-22, Tier 5 step 5-5-1 (I121; G445's files, G450, G451, G452), installed records, responses, the
  handoff's construction and the admission bound, all pure code:
  - `pm/installed.nim` and `pm/installed.cddl`: the installed record from a verified package, its record file
    and the index, each checked on load against its text, App A and the signed manifest.
  - `pm/responses.nim`: one encoder per §15 response variant, the 512-byte message cut and `MODULE_ERROR`.
  - `pm/handoff.nim`: `runtime_handoff` for a selected module, with its configuration declaration accepted
    under LOGOS-MODULE-CONFIGURATION; PKG-0060 at inspection in `vcache.inspect`.
  - `pm/admission.nim`: each required result in its real Transport envelope within the 16 MiB body.
  - Suite `test_pm_records`, and cases in `test_pm_vcache`; `tests/support/lgxbuild.nim` builds signed packages
    with modules and configurations.

  Claimed: PKG-0060, PKG-0172, PKG-0177, PKG-0178, PKG-0291, PKG-0337, PKG-0339 to PKG-0344, PKG-0348, PKG-0356,
  PKG-0357, PKG-0359 to PKG-0362, PKG-0438, PKG-0468, PKG-0469, and App A's PKG-0618 to PKG-0620, PKG-0624 and
  PKG-0628. 27 units; PKG-0338, PKG-0347 and PKG-0351 are built and stay deferred to 5-8. PKG 307/307, with
  5-7a-1's PKG-0435.

- 2026-11-22, Tier 5 step 5-5-2 (I121; G444, the rest of G445, G446's writing half), the installed-state
  store and extraction, a synchronous library that 5-5-3's worker and 5-5-4's operations call:
  - `pm/store.nim`: the root `<state_dir>/install/` with its lock and path-rule probe, staging, the commit
    (one `writeAtomic` of the index after `syncfs` on Linux ext4 from 5.8, or a `fsync` of each file and
    directory elsewhere), the start, deferred retirement and the retained hash.
  - `pm/extract.nim`: descriptor-relative writes, no link followed, 0400 files in 0700 directories; reads below
    a record the same way.
  - `LgxPackage.signature` keeps the verified `manifest.cose`; `handoff.admissionHandoffs` gives the admission
    bound each module's handoff. `durable.nim` is unchanged.
  - Suite `test_pm_store` (POSIX only; Windows skips it).

  Claimed: PKG-0181, PKG-0182, PKG-0204, PKG-0219, PKG-0274, PKG-0292, PKG-0293 (with TXT-0472), PKG-0471,
  PKG-0487, PKG-0489, PKG-0499, PKG-0500, PKG-0610 and PKG-0611 by test; PKG-0488 and PKG-0498 by inspection.
  16 units. PKG-0487 to PKG-0489 rest on the owner's Q5 (a), answered 2026-11-22. PKG 323/323.

- 2026-11-23, Tier 5 step 5-5-3 (I121; G447, G446's spool half, G453's limits, G75's note, G477's key), the
  worker and the spool:
  - `pm/worker.nim`: one thread per instance, started at `_MODULE_init` after the store's start (moved here from
    5-5-4) and joined at `_MODULE_destroy`; answers reach the module thread through the kit's `post`.
  - `pm/jobs.nim`: the jobs and answers, checked free of references at compile time; a judgment crosses with its
    contracts encoded and is decoded a turn at a time (1,024 entries and contracts). Two departures from the plan,
    the encoded judgment (D1) and no failure event (D2), accepted by planning with Fable's conditions.
  - `pm/spool.nim`: `<state_dir>/install/spool/`, each archive appended 1 MiB at a time with its BLAKE3, 0600 and
    exclusive, judged and deleted; the inspections' share of 4 × `archive_bytes`; a write that fails makes the
    archive unavailable.
  - The verification cache keeps no inspection over 256 KiB by the walk's estimate; `lcn.pm_limits` gains
    `operation_entries` and `operation_deadline_ms`; the LGX limits scale with `archive_bytes` (the owner's Q3 (d)).
  - Suite "the worker and the spool" in `test_pm_driver`, cases in `test_pm_input` and `test_pm_vcache`;
    `tools/pmbench.nim spool` and `receive`; CONFORMANCE "The worker and the spool"; DEPLOYMENT §12's budget.

  Claimed: PKG-0011, PKG-0012, PKG-0192 and PKG-0271. 4 units. PKG 327/327.

- 2026-11-23, Tier 5 step 5-5-4 (I121; G448, G449, G453's target platform; G446's spool budget; G447's stop
  corrected), the operations. Step 5-5 is complete with it:
  - `pm/slots.nim`: two slots, inspections and installed-state mutations, each with a queue of 16 behind it;
    `MODULE_ERROR` past that.
  - The engine's operations: `inspect`, `install`, `remove`, `update` and the `handoff` query; the snapshot of
    shared immutable records with its holds, the retired list and `wjCollect`; `operation_deadline_ms` and the
    last-commit rule; the fault map; a log line for each operation; the mutation's spool budget with the refetch
    by digest; the retained check on the worker.
  - The store in two halves (Fable's design A): the worker owns the files from the start's hand-over, the module
    thread owns the snapshot.
  - `pmtest_module` gains the five methods, and its kit the asynchronous provider API, so that a stop cancels an
    operation's call (0.49 s, against 10.08 s without it).
  - Suite `test_pm_install` (39 cases), cases in `test_pm_hosted` and `test_logosd_pm`; `tools/pmbench.nim
    installed`, `module`, `commit`, `start` and `reply`; CONFORMANCE "The operations"; DEPLOYMENT rows 1, 12b
    and 16a, §1, §12 and four duty rows; PACKAGE-MANAGER §11.
  - Limits stated in G449: no job cancel, a call cancelled after its last commit began, a worker that hangs. And
    in G445: the store's start takes about 1 ms a record under orc on the Mac, so the default startup deadline
    holds about 120,000 records, below the index's 200,000 (DEPLOYMENT §12).
  - The worker encodes each response, and the module thread carries the bytes (G447). Their way out is a stated
    exception, a confined kit module's: a 16 MiB `{installed}` holds the module thread 99 ms under orc and 175 ms
    under refc on the Mac, about 200 ms and 390 ms on server.lan (the host's check and commitment, the SDK's
    completion copy, the kit's second encoding), left to the core item "large-response completion". Those are the
    one-string case: 5-6a-1's structured record takes seconds (G497). pmtest's `install` went in 5-6a-2 (G496), so
    they can no longer be rerun from `tools/pmbench.nim`.

  Claimed: PKG-0080, PKG-0189, PKG-0190, PKG-0389 to PKG-0410, PKG-0436, PKG-0437, PKG-0439, PKG-0440, PKG-0470,
  PKG-0534 to PKG-0537, PKG-0608 and PKG-0609 by test; PKG-0222, PKG-0363, PKG-0441 and PKG-0493 by inspection;
  BCP-0033 and BCP-0035. 40 PKG units and 2 BCP units. PKG-0411 is `out-of-scope`: a MAY not taken, since every
  installed-state mutation is serialized in one slot (G449). TXT-0493 to TXT-0495 and PKG-0608 and PKG-0609 leave
  the re-pin's deferred list. PKG 367/367, BCP 53/53. Areas A3 and A4's 5-5 units are all claimed.

- 2026-11-23, Tier 5 step 5-3c-4 (I122; G482; G447, G455 and G477 amended), inspections carry contract encodings:
  - `package/resolver.nim`: an eligible `Inspection` holds its contracts as their deterministic encodings, in one
    private buffer with `int32` ends, built only by `eligibleInspection` and checked free of references
    (`package/reffree.nim`). The numbering moves a catalog record's encodings into its walk and hashes ranges of
    them with the same function; G477's walk reads lengths.
  - `pm/jobs.nim` and `pm/engine.nim`: a judgment crosses as it is and is cached and supplied in the turn it
    arrives; D1's decode is left for the staged record. `pm/vcache.nim`: the estimate by lengths, and
    `ContractUnitBytes` 192, measured (it was 1,024).
  - The oracle keeps the values shape as a test-side type (`tests/support/valueinspection.nim`), and every oracle
    suite checks the builder against it. New cases in `test_resolver`, `test_pm_vcache` and `test_pm_driver`.
  - Every resolver count is unchanged for a run that ends by itself, with three exceptions (CONFORMANCE "The
    resumable run"); a judgment's decode turns are gone (100 for the bench's maximal judgment, 80,000 entries and 22,000
    contracts; none now).

  No unit changes status. PKG 367/367.

- 2026-11-23, Tier 5 step 5-6a-1 (I140; G490, G491, G494, G495, G496, G500; G399 revised, G405 amended; the owner's
  Q2, Q7 (b), Q11), the Package Manager instance:
  - The module `logos_package_manager` on a kit generated from the pinned contract, its requests mapped onto the
    engine's operations and its responses handed to the kit pre-encoded (G494: `KitOptions.encodedResponses`,
    lcn-gen `--encoded-response`; the boundary still checks them).
  - The mark (G490): the host configuration's top-level `package_manager`; only that instance's Module Host accepts
    the reserved name and the `logos.` rules, and the Runtime binds it as a system service. logosd refuses operator
    modules and declarations named `logos_…`.
  - The composition (G491): the reserved instance `package_manager`, `hosted_dynamic`, its state
    `package_manager.state`, the library logosd ships (its hash compiled in, `pmLib` in the flake) or
    `package_manager.artifact`; started after the operator's list; S12. The old `instance` field is refused.
    logosctl's checks compose a stand-in for the companion library (`pmCompanion`), found while building.
  - What ordinary routes reach (G495): the four operations; the observation methods and an ordinary caller's
    `get_runtime_handoff` are `MODULE_ERROR` with no message or detail. `list_packages`' selection and order
    (G500). `pmtest_module` keeps `status`, `resolve`, `install` and `handoff` (G496).
  - Suites `test_pm_module` and `test_listing`; `test_logosd_pm` rewritten; cases in `test_host`,
    `test_daemon_config`, `test_deployment`, `test_pm_hosted`, `test_kit` and `test_nimgen`.

  Claimed: PKG-0003 to PKG-0008 (PKG-0005 and PKG-0006 also by inspection), PKG-0366, PKG-0367, PKG-0369 to PKG-0377,
  PKG-0379, PKG-0513, PKG-0514, PKG-0519 and PKG-0521, and the App A copies PKG-0630, PKG-0631, PKG-0633, PKG-0637,
  PKG-0639 to PKG-0647 and PKG-0649, which leave the re-pin's deferred list. 36 units. PKG 403/403.
  - G497's figures (measured 2026-11-24 after 5-3c-4; the owner's choice, "Merge, state the limit"):
    - a reply's way out costs per node, in three passes: the module thread, its host's I/O thread, the receiver's
      I/O thread;
    - a maximal `{installed}` holds the module thread 5.4 s under orc on the Mac and 24.9 s under refc on server.lan
      (medians);
    - the limits are stated in DEPLOYMENT §12, "A large reply's passes": a Hello times out, the Package Manager
      answers nothing else, a stop waits, the receiver's host stalls, `logosctl`'s default `--timeout` is missed,
      and the write stall is close;
    - the fix is the core item "large-response completion", held until after the pause and needed before a
      release.

- 2026-11-24, Tier 5 restructure clean-up (I135; wave 2), from master d042407:
  - The Module Host checks a Runtime Control call's outcome with the SDK's `checkOutcome` and releases the
    buffer only when the call transferred it (INTERFACE §5.2 l.3860-3864). A bad shape is `MODULE_ERROR`.
  - One `clipUtf8` in `logos_sdk/base/utf8clip` behind every clip helper, so a cut text that reaches a `tstr` stays
    valid UTF-8 (the Module Host's publish-failure, call-failure and local-failure events among them).
  - Tools: four checkers exit 2 on a missing or empty root; six walkers skip exFAT's `._` files;
    `tools/drvcmp.sh` is committed. CI weights for the 12 checks with an analog; logosd-no-ssl keeps its group's
    mean until a CI run builds it.
  - X0.1's list: IFC-0043's reason; the SDK's inspection items scoped to the SDK's code (IFC-0077, 0252, 0587,
    0679, 0953, 0966) and IFC-0602 with the reverse mapper; the `cddl` paths in CDE.toml and CMT.toml; core's
    two registration tests that tagged IFC-0981 (they keep TXT-0085). Cites of direct delivery moved to
    6cac8335's lines.

  No unit changes status.

- 2026-11-24, Tier 5 step 5-6a-2 (I141, I146; G492, G493; G496 finished; the owner's Q3 (a), Q4 (a)), the Package
  Manager's system-service binding:
  - The marked instance's Module Host serves a second listener, the system-service endpoint (fd 6, its own private
    directory). A Hello on it is judged against the system-service ticket store alone, and the session is
    `get_runtime_handoff` alone, with no event; the provider sees the SYSTEM_SERVICE caller (G492).
  - The Runtime's engine holds the binding (`runtime/sysbind.nim`): made when the instance is ready, its Hello
    retried from 1 s doubling to 30 s, one Request in flight and 64 parked, each with its own end, and its own call
    worker outside the shared pool (G493). Nothing in logosd asks for a handoff before 5-8; G493 states the
    handoff's bound for it (the 4 MiB case, about 1.3 s on the Mac under orc to about 5.9 s on server.lan under
    refc on `logosd`'s I/O thread; a module start waits about three times that).
  - The Module Host's dispatch pool claims a worker at each post (I146).
  - G496 finished: pmtest's `install` and `handoff` went, and `test_pm_hosted`'s handoff case is
    `test_system_binding`'s. `tools/pmbench.nim reply` times the facade only, so 5-5-4's one-string figures can no
    longer be rerun from it.
  - Suite `test_system_binding` (12 cases); cases in `test_transport`, `test_module_host` and `test_logosd_pm`.

  Claimed: TRANSPORT §8.1.2, TRN-0328 to TRN-0345 (18 units), RUN-0318, PKG-0380, PKG-0388 and the App A copy
  PKG-0650, which leaves the re-pin's deferred list. `test_system_binding` also carries RUN-0313 to RUN-0317,
  RUN-0319, RUN-0700, RUN-0851 to RUN-0855, TRN-0182 to TRN-0192, TRN-0194 and TRN-0349 for the binding. PKG-0559
  stays not met (the held large-reply item).

- 2026-11-24, Tier 5 step 5-6 G160 (I145; G505, amending G160's dynamic half and closing G491's open item; the
  owner's 2026-11-23 (a)), artifact adoption for logosd's own instances:
  - The host configuration's `artifact_adoption` lists instances whose retained record may take a new artifact hash
    at a start when every other fact is equal; logosd lists `lcn_call` and `package_manager` and nothing else, and
    an override must carry its companion's id. The record takes the hash in bootstrap's equal-facts write, before
    anything runs, and a diagnostic names both digests; any other change keeps G160's refusal, now saying "cannot
    be upgraded in place (G505)" for a listed instance.
  - The Loader's integrity refusal names the accepted digest and the one found, and reaches the host's log.
  - The Package Manager reads its installed files' format number before any write and refuses another one,
    changing nothing (`sfFormat`).
  - Cases in `test_host`, `test_daemon_config`, `test_persist`, `test_pm_store` and `test_logosd_pm`; no new suite.

  No unit changes status: RUNTIME l.1316-1322 name continuity for static bindings only, and G160's dynamic half
  stays an interim (TF-08); PKG-0513 and PKG-0514 keep their evidence, the latter now on the same session.

- 2026-11-24, Tier 5 step 5-6b-1 (I143; G498, G499, G500 completed; C4; the owner's Q7 (b)), the Package Manager's
  readers, cursors and lists:
  - Readers (C4): `package_manager.readers`, else `lcn_call` when logosd composes it, carried with the Runtime id
    in `lcn.pm_input`; the facade checks the authenticated caller on every call, and anyone else is
    `MODULE_ERROR` with no message and one log line (G498).
  - `list_packages` from the catalog's entries, encoded once; `list_installed_packages` as page jobs on a second,
    read-only worker, so the first worker's handoffs and stages never wait behind a page; pages of at most `limit`
    records and 256 KiB, always one; 2 page jobs per origin and 8 in all, a refusal logged with its bound (G500).
  - Cursors: 32 random bytes keying origin, method, filter, snapshot and place; superseded by a commit or another
    catalog; 8 per origin and 256 in all, 60 s idle and 10 min absolute, reclaimed each query and each second; an
    origin at its limit loses its own oldest (G499).
  - A reader's `get_runtime_handoff` is a page job on the read-only worker, the binding's bytes.
  - Suite `test_pm_queries` (new); cases in `test_pm_install`, `test_system_binding`, `test_pm_input` and
    `test_daemon_config`.

  Claimed: PKG-0368, PKG-0378, PKG-0381, PKG-0383 to PKG-0387, PKG-0525 to PKG-0533 and PKG-0538 to PKG-0542, and
  App A's copies PKG-0638 and PKG-0648, which leave the re-pin's deferred list (24 units). PKG-0558 waits for
  5-6b-2's watch bounds; PKG-0559 stays not met.

- 2026-11-24, Tier 5 step 5-6b-2 (I144; G501, G502, G504; the owner's Q11 and Q12 (a); ruling 4), the Package
  Manager's watch and progress:
  - The watch: a reader's, one `installed_packages_changed` through its own call per landed commit, coalesced while
    one is in flight; 4 per caller and 16 in all, each admission and refusal logged; the Runtime's cancel (the
    caller's, a lost session, a deadline) ends it at once, and ending touches no operation (G501).
  - Progress: a reader's operation with a `progress_key` publishes `operation_progress` through its own call, the key
    echoed; the engine's phases with measured counters (fetching, verifying), none for resolving, installing and
    removing (G502).
  - The Package Manager can hold 58 of the Runtime's 128 call workers, a stated limit (HOST-CONFIG; G501).
  - PKG-0559 is recorded as not met until the held large-reply core item (G504).
  - Cases in `test_pm_install`, `test_pm_queries`, `test_system_binding`; `test_logosd_pm` lists through `lcn_call`,
    the default reader.

  Claimed: PKG-0520, PKG-0522 to PKG-0524, PKG-0544 to PKG-0553, PKG-0556 to PKG-0558, PKG-0560 to PKG-0562 and
  PKG-0564 to PKG-0572 (PKG-0547 to PKG-0549 and PKG-0560 by inspection), and App A's copies PKG-0632 and PKG-0634 to
  PKG-0636, which leave the re-pin's deferred list with TXT-0497 and TXT-0498 (33 units). PKG-0554, PKG-0555 and
  PKG-0573, the consumer's, wait for 5-6b-3; PKG-0559 is not met.

- 2026-11-25, Tier 5 step 5-6b-3 (I148; G503; the owner's Q14 (a); ruling 4), `logosctl package` and `catalog`
  through `lcn_call`:
  - The commands list, inspect, install, remove, update, hand off and watch on the composed Package Manager, typed
    from its described contract; every page of a list, started over at most 3 times when a commit supersedes it.
  - `lcn_call` holds its own page calls and watches within the per-caller bounds; an opaque refusal names its three
    causes; the error arm is exit 5.
  - `--progress` and the watch subscribe and call on one route, since the Package Manager publishes in the call's
    own scope; progress lines on stderr; the watch lists at each hint, every 30 s and after a loss.
  - S13 (the Package Manager publishes its events) and, with `lcn_call`, S14 (its access, the operations included).
  - Cases in `test_cli`, `test_daemon_config` and `test_logosd_pm`.

  Claimed by test: PKG-0554, PKG-0555 (through the test hook `LCN_TEST_CLI_WATCH`) and PKG-0573 (3 units).

  The merge follow-up (Fable §17, planning 2026-11-25): a cancelled page job keeps its place until its job has ended
  (PKG-0558); a lost watch is made again for 30 s, with a notice, and survives a stop and start of the Package Manager
  (PKG-0555); a fifth watch's notice and `--for` deadline; the refusal lines limited per caller (G495); PKG-0559
  deferred by name with G504's five conditions.

- 2026-11-25, Tier 5 restructure step X0.2 (G459, G506, I123; stepW2-X-plan §4), from master b823baa:
  - Core's test helpers are `src/logos_core/testing/`, installed and test-only (`core_testing` in `layers.toml`),
    with the vault and bulk kits under `testing/kit/` and `testing/generated/` and `coreKitTreeOf` in `kittree`. A
    helper finds the suite's files from the working directory and core's own from `coreSrcDir`.
  - `specdata` finds a mirror or a pin in the suite's repository first, then beside the SDK. Every mirror and pin
    names its package; `spectrace mirror` and `pins` check that the packages' sets are disjoint.
  - The SDK's meter fixture exports the documents it was generated from (`meterDocuments()`).
  - The cross-package lint (`tools/lint/xpkg.py`, the flake check `lint-xpkg`; G506) over the lift's
    path map (`tools/restructure/liftmap.toml`): 361 findings at this step, each allowed or pending a named step
    (`tools/lint/xpkg.toml`), and two known blind cases.

  No unit changes status.

- 2026-11-26, Tier 5 restructure step X0.3 (I123, G506; stepW2-X-plan §4), from master b2718f4: the five cuts between
  core and the daemon.
  - BCP-0104 is claimed by one case per package: the SDK's `test_logos_names`, core's `test_logos_names_core` and the
    daemon's in `test_deployment`, each over its own sources against its own mirrored names and its bases'.
  - G38's scan is core's and the SDK's sources in `test_transport` and the daemon's in `test_cli`.
  - CAP-0415's call record sink: core's contract with a test sink in `test_host_authority`; logosd's `evidenceSink` in
    `test_evidence_store`.
  - The daemon's generated modules and round trips are `test_daemon_gen_current` and `test_daemon_rmap`; the handshakes
    signed over logosd's channel are `test_remote_signing`'s.

  No unit changes status.

- 2026-11-27, Tier 5 restructure step X0.4 (G461, I123; stepW2-X-plan §4.2), from master d2f839a: claims by
  implementer, with a third owner, the daemon (`daemon/conformance/`), in `spectrace owners`.
  - The daemon claims 53 units it implements: BCP 32 (the §5.4 deployment document, activation, the wire form, the
    non-production designation, build mode), PKG 9 (the trust file's continuity, logosd's Package Manager
    duties), RUN 11 and TRN 1. Their inspection items moved with them. BCP-0104 has one claimant, the SDK.
  - Core keeps BCP-0088, PKG-0004, PKG-0418, PKG-0474, PKG-0498 and PKG-0514, each with evidence in core's tree
    (new cases in test_loader_engine, test_pm_module and test_trustdoc; core inspection items, PKG-0498's on
    PACKAGE-MANAGER.md §13; tags). Eight core items name logosd or the daemon's documents only as pointers.
  - Thirty-three RUN and TRN units of core's remote layer are on the owners' pending list
    (`conformance/owners-pending.toml`, at most 33): their evidence is the daemon's test_remote_rc until 5-7a-3's
    core suite, test_remote_routes, and the list is empty by 5-7a-4's merge or X0.9's lift.

  RUN-0337 and RUN-0339 return from claimed to `deferred:tier-5`, beside RUN-0341, for 5-7a-4's source side: the
  claimed units go from 3,859 to 3,857.

- 2026-11-26, Tier 5 wave 3 step W3-S, the core part (I171; G561-G567, G569; stepW3-S-plan draft 3), from master
  b2718f4, rebased onto 4e022fc (X0.4):
  - Per-module stop deadlines: the host field `stop_deadlines` (G561), an explicit or enforcement stop's figure and
    its route drains; inside a Runtime shutdown `shutdown_grace_ms` alone bounds the releases (RUNTIME l.3700,
    l.3723), and HOST-CONFIG.md states the budget's relation (G566).
  - The orderly-end diagnostic: a Module Host that ends after its last message with a nonzero status, the Runtime
    not having caused it, gives one line (G567).
  - The preparation service (RUNTIME l.3739-3740): `lcn_orchestrator` calls the deployment's preparation methods
    over routes of its own before a stop (`prepareForStop`, with `undoPreparation` after a refused stop) and before
    a shutdown (`prepareForShutdown`, dependents first, within `prepare_grace_ms`, quiescing; `endPreparation`,
    `cancelPreparation`), the entries passed with each stop's or shutdown's P7 request and kept until the phase
    ends, each bound the caller's own wait (G562-G565). logosd's paths are W3-S.3, after X0.5.
  - A finding recorded: a static system instance's declaration cannot change under a retained store (RUNTIME
    l.1319-1322; G569), with an end-list item for a replacement path before L3.
  - Cases in `test_host`, `test_engine`, `test_hosted`, `test_hosted_permissions`, `test_wipe_routes`,
    `test_orchestration` and `test_orchestration_host`.

  No unit changes status: RUN-1079 is the daemon's, claimed in W3-S.3.

- 2026-11-27, Tier 5 restructure step X0.5 (G459, G506, I123; stepW2-X-plan §4), from master 4e022fc, rebased onto
  W3-S's merge: the daemon under `daemon/`, its own Nimble package, `logos_daemon`.
  - 105 files moved by `tools/restructure/pathmap.toml`'s X0.5 entries: the daemon's and the CLI's sources, its
    programs, its 16 suites and their support, DAEMON.md, DEPLOYMENT.md, `contrib/` and two tools. The six support
    files of core's that the daemon's suites imported are `logos_core/testing/`, beside the new `coredocs`.
  - Every leg runs the same 125 suites (core 84, the SDK 25, the daemon 16). The `gate` and every generated file are
    unchanged.
  - `spectrace owners` checks that each other package's claims file gives a claimed unit
    `out-of-scope:<claimant>`. The SDK's RUN file had fallen behind core's: 36 `deferred:tier-5` entries go, and
    RUN-0318 is `out-of-scope:core`.

  No unit changes status: the claimed units stay 3,857.

- 2026-11-27, Tier 5 wave 3 step W3-S.3, the daemon part of W3-S (I172; G568; stepW3-S-plan §4.2-§4.3, §6-§7), on
  master c214316 (X0.5, SDK-2a, G651 and sdk-2a-fix merged):
  - daemon-config's `orchestration.preparations` and `prepare_grace_ms` and a top-level `stop_deadlines`, checked
    at load with core's validator and logosd's rules, handed to logosd's requesting paths in process and never put
    in the orchestrator's value (G569); S2 grants the preparations' routes (P5, now with
    `PreparationRcMethods`).
  - The first SIGTERM or SIGINT and `logosctl daemon stop` run the shutdown's preparation phase before the shutdown
    request; a second signal cuts it short; `logosctl module stop` prepares the instance and undoes a stop that is
    not accepted (G563, G564). Every other path requests at once, and an unavailable service never holds the
    shutdown (RUNTIME l.3740).
  - DAEMON.md §5, §7, §13, §14 and DEPLOYMENT.md §1 and §13 (the sixth deadline, the stop-timeout sum, G569's
    sentence); cases in `test_daemon_config`, `test_logosd` and `test_deployment`. Core's stopper fixture moves to
    `logos_core/testing/kit` for the daemon's suite.

  RUN-1079 (RUNTIME l.3738) goes from `out-of-scope:a requirement on deployments` to claimed by the daemon, and core's
  and the SDK's files give it `out-of-scope:daemon` (X0.5's claimant rule): the claimed units go from 3,857 to 3,858.

- 2026-11-26, Tier 5 step 5-7a-3, the core part (I117; G414, G417, G570, G571; G413's `establish_route` interim lifted), from
  master b2718f4, rebased onto X0.5 (199fd11), the target side of remote routes:
  - A forwarded consumer's `establish_route` and `renew_route` make `remote-transport` routes, only to a provider
    with an enabled export through an enabled listener, refused INVALID_PARAMS when the narrowed scope permits a
    marked method. The descriptor names this Runtime, the provider, the listener with its profile and a one-time
    ticket; `expires_at` is the authority's validity end, with a backstop of one hour that no route reaches.
  - A provider session's Hello is judged by logosd, which redeems the ticket once, for the consumer's Runtime at
    its listener, and binds the session to the connection's `tls-exporter` value. The listener process then
    relays it over a local leg to the provider's served endpoint, where the Runtime judges it as any local
    session (LOADER §5.4). The provider sees the forwarded consumer, of its own Runtime, as its caller.
  - Revocation, expiry and listener or export disables end the route's sessions and close their connections.
  - The retained observation (G570): each refused Hello's cause (`malformed`, `unknown`, `expired` or `wrongly
    bound` for a ticket, the failed condition for the route state), each session's end with its cause, and a
    forwarded `establish_route` that found no exported provider, all in logosd's diagnostics. The wire answer is
    the one NOT_AUTHORISED with one text.
  - Failed handshakes at the listener (G571): the listener process reports each by its cause and the TLS
    verifier's step, folded per (cause, step) to at most 15 lines a second, and logosd records each report in its
    diagnostics, naming no peer. A connection closed unread over a bound is recorded apart (`over_bound`).
  - `docs/REMOTE.md` ("Remote routes to this Runtime's providers"), `HOST-CONFIG.md` (`remote`), `CONFORMANCE.md`.

  Claimed (`tests/test_remote_routes.nim`): 19 RUN units, 14 TRN units and LOADER §5.4 (LDR-0055 to LDR-0057),
  some by inspection; RUN-1163, TRN-0397 and TRN-0398 leave `spec/repin-pending.toml`; TXT-0362, TXT-0363 and
  TXT-0365 are re-evidenced with a forwarded consumer (I117 has the lists). With G570's reading of RUN-0590
  (one kind of ticket failure), RUN-0585, RUN-0586, RUN-0588 to RUN-0591, RUN-0594 and RUN-0597 are claimed;
  with G571's reading of RUN-0587 (one kind of transport authentication or enrollment failure), RUN-0587 is
  claimed for a listener (the dial's side comes with 5-7a-4). The daemon commit after X0.5 adds the
  enrollment-start events (G417), `DAEMON.md` §6a and §10, and `DEPLOYMENT.md` rows 4b (the target side of
  `logos.remote.tls-tcp`, Supported) and 4c (the source side, Not supported until 5-7a-4), with the facts'
  `remote_profiles`.

  The claimed units go from 3,858 to 3,903 (RUN 28, TRN 14, LDR 3); the SDK's and the daemon's claims files
  give each `out-of-scope:core`. RUN-0514, already tagged in `test_remote_routes`, leaves the owners' pending
  list (at most 32). The other 32 follow with core's own cases in `test_remote_routes` (RUN-0338 and RUN-0598
  also in `test_authority`; RUN-0344 also by inspection, since core originates no Runtime-to-Runtime
  coordination), which empties the list (at most 0). `test_remote_rc` drops their tags and keeps
  its cases as logosd's integration tests; the claimed count is unchanged, and none is pending.

- 2026-11-30, Tier 5 step 5-7a-4 (G416, G572-G575; `logos-sdk-common` v0.1.2/v0.1.3, `logos-sdk-nim` v0.2.2,
  `logos-core-nim` v0.2.1): the source side of remote routes over `logos.remote.tls-tcp`, both direct and
  hosted consumers:
  - SDK (`logos-sdk-nim` v0.2.2): `logos_sdk/kit/remote.nim` + `remotereg.nim` typed `RemoteBinding` wrapper,
    lifecycle-integrated cleanup in `kitrt.nim` and `confinedrt.nim`, `tests/test_kit_remote.nim` (incl. G575
    failed-binding release). Claims `IFC-0501`, `IFC-0503` to `IFC-0507`.
  - Core (`logos-core-nim` v0.2.1): `logos_remote target` role (`remote/target.nim`, shared `remote/leg.nim`),
    on-demand target supervision with 2 s idle grace and once-only renew/close connections (`runtime/remotesup.nim`,
    G572), source-side outbound RC and route materialization (`runtime/remotesrc.nim`, `bindings.nim`, `invoke.nim`,
    `engine.nim`), G574 `runtime-control` `runtimes` policy grammar and narrowed-allow refusal (`authority/policy.*`,
    `runtime/authscopes.nim`), G575 stop-deadline abort before `cleanup-timeout`, and hosted consumer remote
    bindings with direct local legs to the target process (`runtime/hostsup.nim`, `host/rcbinding.nim`,
    `host/consumer.nim`, G573). Rewrote `RUN-0344` inspection item and relabeled G413 owed comment.
  - Tests: `tests/test_remote_source.nim` (honest two-Runtime pair + scripted TLS target), `tests/test_hosted_routes.nim`
    (hosted consumer remote routes + `IFC-0508`), `tests/test_boundary_invariance.nim` (`IFC-0010`),
    `tests/test_runtime_authority.nim` (`TXT-0360`, G574), `tests/test_host.nim` (C Host API keeps `connect_remote`
    refused, G416).
  - Claims: un-deferred `RUN-0045`, `RUN-0337`, `RUN-0339`, `RUN-0341`, `RUN-0532`, `RUN-0535`, `RUN-0538`,
    `RUN-0577`, `RUN-0578`, `RUN-1125`; claimed `TRN-0209`, `TRN-0222`, `TRN-0231`; claimed `IFC-0010`,
    `IFC-0493` to `IFC-0500`, `IFC-0502`, `IFC-0508`, `IFC-0941`; cleared `RUN-1125`, `TXT-0163`, `TXT-0360`
    from `spec/repin-pending.toml`.

- 2026-11-27, Tier 5 restructure step X0.6 (G462, I123; stepW2-X-plan §4), from X0.5's branch, rebased onto master
  9546b9b (5-7a-3): the flake as three package bodies, `nix/sdk.nix`, `nix/core.nix` and `nix/daemon.nix`, which
  the root `flake.nix` wires and each lifted repository's `flake.nix` will call unchanged.
  - The SDK exports the shared tooling as `lib`. Core re-exports `lcn-gen`, and the daemon re-exports
    `logos-module-host`. The lock reader takes `overrides`, with the input's revision checked against the lock;
    `nimble-deps-overrides` checks them on G651's fixture lock, and G651's `nimble-deps-dirnames` is the SDK's.
  - Every suite's derivation is unchanged. The five per-package lints run in each package over its own tree, and
    their three runs cover what the one run covered.

  No unit changes status.

- 2026-11-27, Tier 5 restructure step X0.7 (G670-G677, I123; stepW2-X-plan §4), from master b45b124: spectrace
  across the three package roots, so that each repository can gate its own claims after the lift.
  - Each package's run (`--package`, with `--sdk-root` and `--core-root` for its upstreams) checks its own ledgers,
    spec data, claims and evidence. The daemon's `implementation` gate covers all three trees, and the monorepo's
    `gate` is that gate.
  - The SDK carries an extract of core's ledgers, the 136 units of BCP, CFG and RUN it claims or cites, which core's
    gate holds against core's ledgers.
  - `sdk/conformance/every-package.toml` lists BCP-0104, and each package's gate requires its own runnable case.
  - `deploydoc` is the daemon's.
  - `pending`, the re-pin's list, runs in core and in the daemon (G675); its files stay core's.
  - Who answers a unit is read from the ledger owner's file (G674). Another package's file holds only its claims and
    a default that points to the owner: 801 unit entries and 82 section entries leave eight files, and their 329
    claims stay.
  - In lifted trees each package's source directory is declared, not guessed, and core's `--base-spec` is its whole
    base set (G676). Every path the re-pin's list and the owners' pending list name must be a file (G677).
  - In the flake each package's body runs its own spec checks; the root keeps only `oracle-selftest` (G670, G462).

  No unit changes status: the claimed units stay 3,903.

- 2026-11-27, Tier 5 restructure step X0.8 (G690, I123; stepW2-X-plan §4), from master 98d910c3: each read of another
  package's tree, and each path the lift copies as it is, holds in the monorepo and in the lifted repositories.
  - The mirror reads are `mirror()` calls. Core's and the daemon's reads of the SDK's tree go through its
    self-locating constants, and the daemon's tests find their own source root in either layout.
  - The SDK's CDDL comments and its two guides' `cddl` blocks name paths that hold in both layouts. The regenerated
    kits change only in the documents they embed; every root is unchanged.

  No unit changes status.

- 2026-11-27, Tier 5 restructure step X0.9's tooling (G680-G685, I123; stepW2-X-plan §4 row X0.9), built from
  master 62f131e and rebased onto b276c149: the tools X0.9 runs once X0.6-X0.8 are in, and G569's pins.
  - `tools/extract/lift.py` writes a package's tree from a monorepo commit by `tools/restructure/liftmap.toml`.
    `apply.py` makes that tree a checkout's commit, and `compare.py` checks the commit against the source, file by
    file (G680, G681). The mirrors, the CDDL documents, lcn-gen's output and Markdown ```cddl blocks are copied as
    they are.
  - `bump.py` moves a lifted package's pins of the others, and stops a lock whose SDK is not the one its core
    locks (G682, O2). The flake templates (G683) and
    `specgates.py` are also here: specgates runs each package's spec checks in both layouts and compares them
    (G684).
  - G569's pins (G685): `test_system_facts` pins how core encodes the declaration facts and the inputs core owns,
    and `test_daemon_facts` pins logosd's five system records as compose builds them. Each table is written only
    by its own suite's `--write`.
  - A rehearsal on the Mac: the three packages lifted `--dry-run` from this branch on 62f131e, committed by
    `apply.py` (0 compare findings), then their 127 suites under orc. Passing: the SDK 25 of 26, core 37 of 85,
    the daemon 5 of 16.
    - The failures from sites on X0.8's list are counted as "X0.8": the SDK 1, core 47, the daemon 11.
    - Core's `test_pm_driver` is counted as "Mac TMPDIR". The dry run used run.sh's TMPDIR, on the Mac's exFAT
      disk, and that explains this one suite. With TMPDIR on APFS it passes 36 of 36, its real result. X0.9's
      real pass runs core's suites with TMPDIR on APFS.
    - The rehearsal found what the tools now handle: CDDL respelled in the documents, in the kits that embed them
      and in the guides that quote them (test_nimgen, test_kit, test_storage_fetch_contract). It also found a
      climb from a path constant, `test_kit_dylib.nim:972`, an X0.8 item.
  - specgates on X0.7's spectrace (stepX0-7 35d3c36 and 8a8283b): 17 of 17 checks the same.
  - N-5d's Mac runs overlapped eight of core's rehearsal suites. At 13:44:35-13:45:41 -03 it was test_lgx_equiv.
    At 14:07:29-14:09:06 and 14:09:49-14:10:24 it was test_system_binding through test_windows_profile.
    test_lgx_equiv, test_transport_io, test_trustdoc and test_windows_profile passed. test_system_binding,
    test_transfer, test_transport and test_transported fail at their X0.8 sites, which a missing file decides,
    not the load. Nothing was rerun.

  This step changes no claimed unit.

- 2026-11-28, Tier 5 restructure step X0.9-rest (I123, G680-G685; stepW2-X-plan §4 row X0.9), from master `d2aaead5`:
  clears the last three `X0.9` flake blind reads, wires single-repository tooling and overlays, adds
  `monorepoChecks.specgates`, and completes the real S-X1 lift rehearsal.
  - Cleared all three `[[blind]]` entries in `tools/lint/xpkg.toml` (`lintNostorage`, `kitChecks`, `pmLib`); `xpkg`
    now reports 0 blind cases with `steps = ["lift"]`.
  - Added single-repository/option-(c) support to `layers.py`, `packaging.py`, `affected_suites.py`, `dlopen_suites.py`,
    `ctortry.py`, and `firstwrite.py`; exported `bump` and `overrides` flake apps and `sdk.lib.repoChecks` in `nix/sdk.nix`
    wired into the three lifted flake templates; added `test*`/`regen`/`build_lcn_call` tasks to SDK and daemon `.nimble`
    files and core's three lifted `logos_core.nimble` edits; shared `tools/sanitizer/reports.sh`; updated
    `nix/update-nimble-deps.sh` to skip our flake-overridden packages.
  - Added per-repository overlays under `tools/extract/overlays/{sdk,core,core-keep-daemon,daemon}/` and added
    `monorepoChecks.specgates` to `flake.nix` (17/17 checks identical in Nix sandbox).
  - Real S-X1 rehearsal at `eae4dc8` on `framework.lan`: all four lifted trees (`logos-sdk-nim`, `logos-core-nim` commit 1
    without `flake.lock`, `logos-core-nim` commit 2, `logosd-nim`) passed non-dry-run `lift.py`/`compare.py` (0 findings
    before commit and `--lifted-rev HEAD`), both Nimble install modes for `logos-sdk-nim`, real offline `bump.py` with
    Nimble 0.26.2, `overrides.py`, `nix flake check --no-build`, and Linux flake check/package/suite builds (20/20 SDK,
    11/11 core commit 1, 20/20 core commit 2, 20/20 daemon).

  No unit changes status: the claimed units stay 3,903.

- 2026-12-01, Tier 5 step 5-8 Phase A (core) (I173; G351, G92, G691-G696; owner Batch D1-D4, D7, D8), package-backed
  selection and Runtime handoff:
  - Schemas and persistence: `host_config.cddl` gains `lcn.app_package_pin`, a `strategy: "package"` arm on
    `lcn.app_implementation` (supporting forms `(a)` in `modules` and `(a2)` in `declarations`, realized strictly as
    `hosted_dynamic` `process`), and `permissions.default_package_permissions` (Batch D4); `store.cddl` persists
    `package_pin`, `package_selection` (manifest commitment + accepted signer) and pending placeholders, backwards-compatible
    with v2 stores and refused in v1.
  - Handoff verification (`runtime/handoffcheck.nim`): independently verifies pin identity, non-system module, manifest
    commitment, signer, artifact hash/suite/local_path (`PKG-0354`), `configuration` roots & default (`PKG-0345`),
    advisory `requires` (D3), explanatory `requested_permissions.reason` (`PKG-0335`), and exact D2 retention match
    (`matchesRetainedHandoff`: only `local_path` and equal-commitment `signer`, keeping original signer per owner row 38,
    may differ).
  - Engine lifecycle and authority (`runtime/engine.nim`, `authz.nim`, `authscopes.nim`, `authority/provider.nim`,
    `runtime/host.nim`): fresh handoff before every start, restart and recovery (D2 / TF-44); `declaration-unavailable`
    at `create_module` and `prerequisite-unavailable` with cause in `reason` at start/restart/recovery (D7); exact
    `primary_contract`/`implements`/`extends` matching against `call_surface` (`PKG-0289`, `PKG-0349` to `PKG-0351`,
    `TXT-0545`); `package`/`version`/`artifact` on `ModuleExecutionScope` (`PKG-0512`); `selection.package` and
    `selection.signer` on `get_execution_summary`; `InstanceFacts.selection.package` populated for CA `packages: [...]`
    rules while `selection.signer` stays `none` (Tier 5 limit, Batch D8); pin changes on existing instances and
    `artifact_adoption` refused (upgrades use replacement + `state_transfers`, G92); in-process host hooks
    (`runtimeSetPackagePin`, `runtimeClearPackagePin`, `runtimeInstanceHandoff`, `runtimeSetOnRetire`,
    `runtimeIssueProtectedGrant`, `runtimeRevokeProtectedGrant`).
  - Suite `tests/test_package_selection.nim` (8 suites/cases) and extended `test_store.nim` and `test_host.nim`.

  Claimed (core): 15 PKG units (`PKG-0287`, `PKG-0289`, `PKG-0335`, `PKG-0338`, `PKG-0345`, `PKG-0347`, `PKG-0349` to
  `PKG-0351`, `PKG-0354`, `PKG-0423` [inspection, D8], `PKG-0424`, `PKG-0512`, `PKG-0626`, `PKG-0627`, closing PKG §12)
  and 7 RUN units (`RUN-0995`, `RUN-0996` [inspection, D8], `RUN-0997`, `RUN-1000`, `RUN-1023` to `RUN-1025`), plus
  positive evidence on `RUN-0258`, `RUN-0637`, `RUN-0994`, re-read inspection items `RUN-0638`, `RUN-0844`, `RUN-0865`,
  and `PKG-0338`, `PKG-0347`, `PKG-0351`, `PKG-0626`, `PKG-0627` and `TXT-0545` cleared from `spec/repin-pending.toml`.
  Core gate: PKG 472/472 (104 deferred), RUN 849/849 (41 deferred). Phase B (`logosd-nim`) follows separately.

- 2026-12-01, Tier 5 step 5-7b Phase A (core) (I174; G355, G356, G413, G697-G699; owner rows 5, 7, 37, 38),
  remote-module facades, continuations and remote Runtime Control events:
  - Configuration and provider facts: `host_config.cddl` adds `? facades: [* lcn.app_remote_facade]`,
    `? facade_freshness_ms: uint32` (100 ms–3,600,000 ms, default 30,000 ms), and `? max_continuation_hops: uint8`
    (1–16, default 4) under `lcn.app_remote`, strictly rejecting local realization fields (`RUN-0286`);
    `authority/facts.nim` gains an optional `"f"` facade provider map (`putFacade`/`removeFacade`) so module-scoped
    rules match facades while `instances: [...]` selectors never match.
  - Facade state model & process supervision (`runtime/facades.nim`, `remotesup.nim`, `engine.nim`, `host.nim`):
    `State.facades` stays strictly separate from `State.instances` and `store.nim` (`RUN-0628`, `RUN-0992`,
    `RUN-1050`); each started facade pins one dedicated `logos_remote target` process keyed by `facade:<providerId>`
    with unexpected-exit notification (`mkFacadeProcEnded` -> `msError` + `facade-failed`, `RUN-0607`, `RUN-0608`,
    `RUN-0610`); exact NL-07 `state`/`failure` mapping (`msUnloaded` when stopped, `msLoaded` for `remote-not-ready`
    and `remote-stopped`, `msError` for `remote-state-unknown`, `facade-failed`, `remote-unreachable`, `remote-failed`,
    `contract-mismatch`, `authority-denied`); lifecycle name-only counting across instances + facades (`RUN-1044`)
    and `expected_execution_revision` refusal without detail (`RUN-1043`); `configGen`-guarded refresh commits
    (`RUN-1045`–`RUN-1049`).
  - Consumer-attributed refresh & continuations (`runtime/remotesrc.nim`, `bindings.nim`, `invoke.nim`, `engine.nim`):
    strictly consumer-attributed refresh at `establish_route` with zero background polling (`RUN-0600`, `RUN-0601`);
    forwarded continuation emission for authorized started exported facades (`RUN-0554`, `RUN-0560`, `RUN-0561`);
    transparent continuation resolution for local consumers within `max_continuation_hops` with cycle detection
    (`RUN-0562`) and enrolled-target authentication (`RUN-0868`, `RUN-0937`); route-ID collision refusal with
    `TRANSPORT_ERROR` (`RUN-1167`); final-provider independence (`TXT-0182`–`TXT-0187`); `connect_remote`
    pass-through (`TXT-0188`); direct and hosted Module Host local-binding materialization, renewal and closure.
  - Remote Runtime Control event subscriptions (`runtime/remoterc.nim`, `engine.nim`): G413's Subscribe interim
    lifted (`G699`) with per-delivery authority recheck (`RUN-0676`) and export filtering (`RUN-0677`).
  - Suites `tests/test_remote_facades.nim` (7 tests) and `tests/test_remote_continuations.nim` (4 tests).

  Claimed (core): all 41 remaining deferred RUN units (`RUN-0286`, `RUN-0529`, `RUN-0530`, `RUN-0554`, `RUN-0560` to
  `RUN-0562`, `RUN-0600`, `RUN-0601`, `RUN-0603` to `RUN-0605`, `RUN-0607` to `RUN-0611`, `RUN-0628`, `RUN-0868`,
  `RUN-0935` to `RUN-0937`, `RUN-0992`, `RUN-1043` to `RUN-1050`, `RUN-1054`, `RUN-1058`, `RUN-1059`, `RUN-1061`,
  `RUN-1062`, `RUN-1167`, `RUN-1174` to `RUN-1176`, `RUN-1190`); `RUN-1167`, `RUN-1174` to `RUN-1176`, `RUN-1190`,
  `TXT-0182` to `TXT-0188`, `TXT-0205` and `TXT-0206` cleared from `spec/repin-pending.toml`; inspection items
  `RUN-0488`, `RUN-0528` and `RUN-0941` updated. Core RUN gate: **890/890 (0 deferred)**. Phase B (`logosd-nim`)
  follows separately.

- 2026-12-01, Tier 5 pre-close mandatory item `PKG-0559` (I175; G504 resolved, G700), dedicated system-service
  isolation in hosted endpoints and transport output pools:
  - Piece (b) off the module thread (`host/endpoint.nim`): `completeOp` copies the outcome payload into shared wiped
    buffers on `HostInv`, releases `owner`, and enqueues `jkComplete` onto a host worker pool instead of running
    `checkResponse`, scoped-publication drain, and `d.commit` synchronously on the confined module thread.
  - System-session output headroom (`transport/io/{api,loop,conn,callee}.nim`): `serveSystem` / `system` propagated
    from `HostSystemEndpoint` onto `Serve`, `Conn`, and `cmdRespond`; ordinary traffic leaves `systemOutputReserve`
    (at least one maximal frame) reserved in both `lp.pendingOut` and `io.outputPool`.
  - Dedicated host-side system workers (`host/endpoint.nim`): `sv.sysPool` (`MaxSystemWorkers = 4`) serves all
    `d.system` admissions, cancel hooks, and completions outside the 64 ordinary `sv.pool` workers.
    Since G732 (2026-12-02) completions and cancel hooks have pools of their own (`PoolKind`).
  - New acceptance suite `tests/test_system_isolation.nim` (`[PKG-0559]`, registered in `nix/msan-dlopen-suites.json`)
    plus transport-level reserve unit check in `tests/transport_io_body.nim`.

  Claimed (core): `PKG-0559` (the last mandatory deferred unit in Tier 5; Core PKG gate: **473/473**, 103 optional
  deferred for 5-10/5-11).

- 2026-12-01, Tier 5 pre-close mandatory items `G161` and `no-test-hooks` C library scan (I176; G161 resolved,
  G701; `TIER5-PLAN.md` §8):
  - `authority/policy.nim` (`patternContains`, `containsAny`) and `authority/core.nim`: fixed `pkControl` containment
    so a method-only deny (`methods` non-empty, `events` omitted) does not block Runtime Control event requests and
    an event-only pattern (`events` non-empty, `methods` omitted) does not block method requests, while preserving
    wildcard `{}`, S2/S6 allow rules, and S3/S7/S9 event denies; verified in `tests/test_authority.nim`.
  - `nix/core.nix`: added `packages.liblogos-runtime` (`liblogos_runtime.{so,dylib}` built in release mode with
    `--mm:orc --app:lib --nimMainPrefix:liblogos_runtime -d:noSignalHandler -d:release`), automatically scanned by
    `checks.no-test-hooks` via `deployedOf packages apps`.

- 2026-12-01, Tier 5 step 5-9 (I177; G107, G329–G333; owner 2026-11-17 items 6 & 7), Windows local-transport
  profile G (`TRANSPORT §8.2.1`):
  - Pre-claim `winvm-other` probes: Probe 3 verified cross-user DACL denial (`WSAEACCES (10013)` /
    `ERROR_ACCESS_DENIED (5)` on every connect/write/delete/rename/sibling operation) and reverse G330
    rejection before Hello; Probe 4 verified real non-elevated standard logon (`TokenIsElevated=0`, Medium
    integrity `0x2000`, no `SeBackup`/`SeRestore`) matching committed `26200.9974-winvm-winprobe.txt` and
    `loopprobe` (0 diffs), recorded in `tools/winprobe/facts/26200.9974-winvm-other-standard.txt`.
  - Built Winsock2 `AF_UNIX` layer (`sock_win.{h,c}`, `sock.nim`), G329 `WSAEventSelect` + chronos 4.4.1
    `registerWaitable` readiness backend (`watch.nim`, no chronos fork), G330 held-handle peer verification
    (`peercred.nim`, `0x00101000` minimal rights, zero `OpenProcess` calls in `transport/io/`), G331
    `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + targeted `WSADuplicateSocketW` + Job Object + Q12 carrier pair
    (`winhandoff.nim`), G332 protected `D:P` DACLs + volume/`IO_REPARSE_TAG_AF_UNIX`/`FileIdInfo`/final-path/
    Q10 ancestor walk (`endpoint.nim`), and G333 OS + `afunix.sys` build allowlist (`winbuild.nim`).
  - Comprehensive Windows suite `tests/test_windows_profile.nim` + `tests/support/winpeer.nim` covering all 17
    §8.2.1 units (`TRN-0351`..`TRN-0367`) + G329 stress/backpressure/unhold/disconnect (8/8 OK in `orc` and
    `orc-release` on both `winvm.lan` and `winvm-other`).

  Claimed (core): `TRANSPORT §8.2.1` in full (16 newly claimed units `TRN-0351`, `TRN-0353`..`TRN-0367`, joining
  `TRN-0352`; only optional QUIC §8.4.2 units remain deferred in `TRN.toml`).

- 2026-12-01, Tier 5 step 5-13 (core half) (I178; G702; owner Batch E1–E3 & Wave 5 decisions), Tier 5 close:
  - Re-read and re-tested claimed BCP units for Tier 5 (`conformance/inspection/BCP.toml`: `BCP-0004`, `BCP-0027`,
    `BCP-0028`, `BCP-0061`, `BCP-0062`; Tier 5 `[BCP-0028]`, `[BCP-0036]`, and `[BCP-0063]` evidence in
    `tests/test_remote_routes.nim`, `tests/test_pm_install.nim`, `tests/test_trustdoc.nim`).
  - Eliminated all remaining `deferred:tier-5` keys under Batch E2 (`G702`): `SEC.toml` (`default = "informative"`,
    0 live gated units at `6cac8335`), `PKG.toml` (`default = "claimed"`, Nix `§7.3`/`PKG-0017`/`PKG-0273` and SLSA
    provenance `§4.5`/`PKG-0515`..`PKG-0518` relabelled `out-of-scope`; `§10`, `§14`, `§17` set to `"claimed"`;
    `PKG-0166`, `0167`, `0169`, `0190` kept claimed), `TRN.toml` (`§8.4 = "claimed"`, QUIC `§8.4.2` and
    `TRN-0401`..`TRN-0403` relabelled `out-of-scope`; `TRN-0206` kept claimed), and `BCP.toml` (`BCP-0032`,
    `BCP-0034` relabelled `out-of-scope`; `BCP-0033`, `BCP-0035` kept claimed).
  - Cleared `spec/repin-pending.toml` (`[deferred]` empty: 0 units, 0 text entries, 0 findings), updated
    `spec/repin-text-cleared.toml` (`PKG-0273`, `TRN-0401`..`TRN-0403` -> `decision = "G702"`), appended
    `"--closed-tier", "5"` in `tools/extract/specgates.py`, and recorded the E1 complete-system claim (`logosd` on
    Linux & macOS; members: Runtime + `lcn_orchestrator`, Module Loader, Capability Authority, Package Manager; no
    Credential Store; `TF-43` interim confirmed under E3) in `docs/CONFORMANCE.md` and `conformance/claims/BCP.toml`.

  Core gate (`spectrace gate --closed-tier 1 --closed-tier 2 --closed-tier 3 --closed-tier 4 --closed-tier 4b --closed-tier 5`):
  **TRN 323/323** (17 out-of-scope), **IFC 155/155** (705 out-of-scope), **RUN 890/890** (3 informative, 159 out-of-scope),
  **CFG 119/119** (7 out-of-scope), **LDR 159/159** (2 out-of-scope), **PKG 473/473** (118 out-of-scope), **CAP 451/451**,
  **SEC 0/0**, **BCP 20/20** (46 out-of-scope) — **2,590/2,590** core claimed units with evidence, a tagged test
  or an inspection item (**4,014/4,014** across all 4 packages), **0 deferred**, **0 findings**. Tier 5 closed.

- 2026-12-02, the fixes of `tier5-plans/review-2026-12-02.md`, section E (G765 to G769):
  - `PKG-0453`, `PKG-0460`, `PKG-0466`, `PKG-0467` and `PKG-0518` claimed (G767): core PKG 478 (113 out-of-scope),
    core 2,595, all four packages 4,019, 0 deferred. 294 of the 4,019 (223 of core's) rest on an inspection item
    alone (G766).
  - `conformance/inspection/RUN.toml` (and CAP, LDR and PKG items) re-read against the code after Tier 5; RUN-0019,
    RUN-0033 and RUN-1154 have tests as well (`tests/test_remote_facades.nim`, `tests/test_runtime_authority.nim`,
    `tests/test_remote_routes.nim`). No unit changes status by it.

- 2026-12-17, Basecamp refactor step C1 `core-host-kit` (I220, I221; G1110-G1128): under LOADER §5, the
  hosted strategy's Module Host is any program on the host kit (`liblcn_member`, docs/HOST-PROGRAM.md), chosen per
  module from `runtime.host_programs` (LOADER l.107-108: each is protected deployment input, as `module_host` is).
  What the Loader and the Runtime do for a hosted realization does not change, so no unit changes status and
  no spec item is opened: `hello`'s protocol identifier, the digest in `init` and the sandbox entry's extras are
  the private carrier's and the program's (G266), not a spec's.

- 2026-12-17, the remote timeouts in `remote` (G1200, G797 answered by the owner): a facade refresh's call cap,
  the remote TLS handshake, the open of a connection and a remote process's start are optional host
  configuration fields with today's values as defaults, in place of two test hooks and two constants. No pinned
  spec gives these values (TRANSPORT l.1329 asks only that they be finite, enforced and documented), so no unit
  changes status and no spec item is opened.

## Tiers at f4f83471 (the original plan)

| Tier | Area | Verdict |
|---|---|---|
| 1 — build now | Deterministic CBOR (INTERFACE §4.1–4.4, cdCDDLe §9), BLAKE3, cdCDDLe, HASH layout and payloads, COMMITMENT schema model and identity | Safe. No item changes det-CBOR rules or cdCDDLe bytes of existing constructs, and no normative vector is reported wrong. The risky rules (CM-01/G1, CM-02/G2, CM-04/G7, CM-05/G8, CM-07, G9) each live in one named proc with an `[IMPL-DECISION]` test. |
| 2 — build now, types only | INTERFACE §1 schema conventions, §4.5/§5.3 validation, §4.6 outcomes, §5.1 common schema, call surface; C type mapping §2.1–2.3, §2.5, §2.7, §3.9 forward cases | Safe for schema handling. Generated C is stamped provisional; no `_dispatch`/`_destroy`/export set. |
| 3 — build now, sans-I/O | TRANSPORT §1, §2, §4.1, §6, §7, §8.1, §8.3; PM §4 manifest, §4.1 trust input, §4.3 COSE_Sign1/Ed25519, §7.1 LGX | Codecs and state machines are safe when generated from the mirrored CDDL. No sockets, fetch or catalog. |
| 4 — after the revision | RUNTIME engine, RC, stop/shutdown; LOADER; CONFIG; CA | Registry, persistence, workers and direct routes are stable; the stop sequence, authorization point and handle-to-session model are likely redesigned. |
| 5 — blocked | PM fetch/catalog/storage role; logosctl/logosd; payload modules; module host; reverse mapper; QUIC/Nix/SLSA; mobile/Windows | Wait for the revision. |

Three spec facts drive the order:

1. Pinned values ripple. Every imported reference commits to the whole common-schema root
   (COMMITMENT l.657, l.705), and the hash-profile and commitment-model ids are literals inside
   `logos.schema_commitment` (INTERFACE l.2401-2406). Any common-type addition, error-code value or
   profile bump changes the common root, the nine subtree roots in COMMITMENT §5, both PM manifest roots
   and every contract root that imports a common type. So every pinned value lives in
   `spec/pins.toml` and is recomputed from `spec/mirrors/`, never typed into code.
2. The init struct and both vtables are append-only (INTERFACE l.2769, l.2780-2784), so many fixes are
   additive. `_dispatch`, typed method functions, `_destroy` and `logos_publish_fn` are not versioned,
   and several reports target exactly those.
3. Transport envelope maps are closed (TRANSPORT l.124-126, l.1167): any field addition breaks old
   peers, so the envelope codec is generated from the mirrored CDDL.

## When a spec revision lands

1. Bump the `logos-lips` input: change the `rev=` in `flake.nix` (line 12 pins it), then run
   `nix flake update logos-lips`; the update alone does not move a pinned `rev` (corrected 2026-11-11,
   review item E8).
2. `spectrace sync --specs <raw dir>` lists added, changed and retired requirement IDs per section.
3. `spectrace mirror` and `spectrace pins` fail where CDDL or pinned values changed; review the diff,
   run `spectrace mirror --write`, re-copy the pins, and let the recompute tests confirm.
4. **The pending list** (the re-pin to `6cac8335`, DECISIONS I104). List what still follows the old text
   in a pending file, freeze a copy as the baseline (its SHA-256 in `tools/spectrace/spectrace.py`), and
   let each sub-step clear its entries, with their evidence, into the cleared record; `spectrace pending`
   checks all three. `6cac8335`'s files (`spec/repin-pending.toml`, `-baseline.toml`,
   `-text-cleared.toml`) stay as that re-pin's record: the pending file holds only what stays deferred
   past it, and the checks keep the cleared entries' test tags and readings until the next revision's
   pending file replaces them.
5. **The duty sweep.** `python3 tools/cites/sweep.py <old raw dir> <new raw dir>` prints each new or
   changed line that asks for documentation; each becomes a row of `docs/DEPLOYMENT.md`'s duty table or
   is read as no duty (G309).
6. **Citations through the line map** (`tools/cites/`, re-pin P9).
   - `python3 tools/cites/cites.py <repo> <old raw dir> <new raw dir> <last commit before the re-pin>
     <out.tsv> <file>…` over the living documents under `docs/` (not `DECISIONS.md`: its rows keep
     their revision's lines), the claims and inspection files, and the code files a step touched. It
     skips fenced blocks, which tests compare with the code.
   - Drop the rows in record sections (here: the Log and the dated tier tables; CONFORMANCE's dated
     "What … changes" sections), then `python3 tools/cites/triage.py <dir with spec-old/ and spec-new/>
     <repo> <in.tsv> <out.tsv> --write` rewrites the `shift` bucket.
   - Read the `hand` bucket by hand: no spec named, a changed or widened range, blame and text that
     disagree. At `6cac8335` the reading also found wrong `shift` rows (a spec's name in prose taken for
     a label, a citation already wrong before) and old citations on lines a step edited, so read too
     the `shift` rows whose text shares nothing with the cited lines, and the `current` rows whose text
     also matches the old lines.
   - Re-run `cites.py` before committing: no `shift` row and no presumed-old `hand` row is left.
   - To replay a verified line-keyed rewrite table cleanly onto a later tree without rebasing, run
     `python3 tools/cites/repin_cites.py <repo> --phase 1` then `--phase 2` (which also resyncs
     verbatim ` ```cddl ` doc fences when a `.cddl` file changes; run `nimble --useSystemNim regen`
     afterwards), and run a neighbour scan on mechanical shifts to catch cites that were already
     misplaced at the old pin.
7. Walk the rows below (settled / changed / still open) and update `docs/DECISIONS.md`.
8. Re-tier what is left and report before continuing.

## Columns

- **Milestones** are those of the original full plan (M0 foundations … M13 live acceptance). The tier is
  the earliest tier any of them falls in (M1 → 1, M2 → 2, M5/M7 → 3, M3/M4 → 4, later → 5); an item
  can also matter to later tiers.
- **Risk** rates what changes if the owner settles the item differently from our interim choice:
  HIGH = bytes, roots, the C ABI or a core rule; `-n` = small blast radius; `-c` = only if another fix
  lands. "=s" in the note means our interim choice already equals the suggested fix.
- **Code / test** points at the isolated rule once it exists.
- **Status**: `open`, `settled by spec text (…)`, `resolved in <rev>`, or `changed in <rev>`.

## Counts

| Tier | Items | HIGH |
|---|---|---|
| 0 | 4 | 0 |
| 1 | 34 | 15 |
| 2 | 41 | 12 |
| 3 | 62 | 6 |
| 4 | 58 | 1 |
| 5 | 18 | 2 |
| all | 217 | 36 |

## Tier 0 — foundations

| ID | Report | Spec §§ | Milestones | Risk | Likely fix, interim choice | Code / test | Status |
|---|---|---|---|---|---|---|---|
| C-12 | claude-spec-comments | BCP §1 vs §5.3; RUNTIME §9 | M0,M3,M4 | MED | If audit/evidence types move namespace, their roots and evidence bytes change. | — | resolved in 6a4dfa28: upward dependencies listed (BCP §1.1); audit and evidence keep their namespace |
| GN-01 | claude-spec-comments | all | M0 (all) | LOW | Editorial. | — | resolved in 6a4dfa28: every spec declares BCP 14 language |
| NX-05 | claude-spec-comments-2 | RUNTIME References; BCP §1 | M0, M3 | LOW | Additive: Y. Add normative references. The "move shared records into RUNTIME" option would rename them, changing their C names and roots. | — | resolved in 6a4dfa28: references repaired; no records moved |
| SO-10 | claude-spec-comments | mirrors; cdCDDLe §12 | M0,M1 | LOW | Published vectors would expose any CM-xx divergence. | — | resolved in 6a4dfa28 (no change); the owner points to mirrors and a corpus that logos-lips does not hold; remarked in `claude-spec-comments.md`, "Remarks on the response" (logos-lips `68628d95`) |

## Tier 1 — encoding, hashing, commitments

| ID | Report | Spec §§ | Milestones | Risk | Likely fix, interim choice | Code / test | Status |
|---|---|---|---|---|---|---|---|
| NC-05 | claude-spec-comments-2 | HASH §5, §6.1 l.506-509; cdCDDLe §5.1; CA §4, §9, §13 | M1, M2, M4 | HIGH | Additive: P [REV]. `sensitive` marker with salted commitments and zeroization (touches the HASH algorithm and the model). The per-method no-retain option would be LOW. | `commitment/schema.nim` `methodBodyOf`, `commitment/construct.nim` `sensitiveNames`; suite `commitment: sensitivity`; retention of a marked payload refused before dispatch, `engine.admit` (I85), tests `[IFC-0581]` in `tests/test_wipe_routes.nim` (W-9, on direct, transported and hosted routes; I92) | resolved in 6a4dfa28: `_sensitive` declarations, no hash change (CMT-0227..0233); built in `commitment/construct.nim` |
| ND-01 | claude-spec-comments-2 | INTERFACE §1.7, §5.1; BCP §5.3 | M1, M2, M8 | HIGH | Additive: Y [CR]. `logos.uint256` or `logos.decimal_uint` common type. A native scalar kind would be [REV]. | — | resolved in 6a4dfa28 (declined) |
| ND-04 | claude-spec-comments-2 | cdCDDLe §5.1, §9; COMMITMENT l.1295-1296 | M1, M2 | HIGH | Additive: Y [REV?]. Bounded arrays `[n*m T]`. The cdCDDLe occurrence node already carries min/max (cdCDDLe l.496-500). | `runtime/routes.nim` `checkAccessOrder`; `authority/scopes.nim` `checkScopeSet`; tests `[RUN-0547] [RUN-0548]`, `[CAP-0022]`..`[CAP-0025]` | resolved in 6a4dfa28 (declined); remarked in `claude-spec-comments-2.md`, "Remarks on the responses" (logos-lips `68628d95`; review item E5); Tier 4 interims, built: `route_access` lists (RUNTIME l.3024-3025) INVALID_PARAMS without detail, never sorted (I76); CA set arrays (CA l.130-131, l.138) `invalid-request`, never sorted (I84); permission names (RUNTIME l.2537): no definition exists, so any named permission is INVALID_PARAMS (G229, I86) |
| ND-05 | claude-spec-comments-2 | cdCDDLe l.171; COMMITMENT; HASH §5 | M1, M2, M10 | HIGH | Additive: Y [REV]. Typed `{*K=&gt;V}` maps: new model kind and a keyed HASH layout. The association-list option only adds a validator rule. | — | resolved in 6a4dfa28 (declined) |
| ND-06 | claude-spec-comments-2 | INTERFACE l.425, §5.1; HASH §4 | M1, M2 | HIGH | Additive: Y [CR]/[REV]. `bstr .cbor T` and/or `logos.json_text`. | — | resolved in 6a4dfa28: embedded encodings are contract semantics |
| ND-08 | claude-spec-comments-2 | INTERFACE l.97, l.111-112; COMMITMENT l.352-353 | M1, M2, M8, M10 | HIGH | Additive: Y [REV?]. New import forms between contracts; existing schemas are unchanged. COMMITMENT l.745 names "add import forms" as a revision trigger. | `iface/accept.nim` `supportingOf`, `iface/surface.nim`; tests `[IFC-0021] [IFC-0025] [IFC-0560]`, `[IFC-0930] [IFC-0931]` | changed in 6a4dfa28: interfaces may import leaf supporting schemas (I18 reversed): done |
| NR-08 | claude-spec-comments-2 | TRANSPORT §2, §5, §7, §8.4.2; INTERFACE §5.1 l.2479-2484 | M1, M2, M5, M11 | HIGH | Additive: N [CR]. New value in the closed error-code set; overload rejection without closing the connection; limits; second QUIC stream. | `transport/limits.nim` `TransportLimits`; suite `trn.limits` | resolved in 6a4dfa28 (declined): existing aggregate bounds; no new error code; per-connection limits documented (I52) |
| C-01 | claude-spec-comments | COMMITMENT §5 l.697 vs INTERFACE §1.1/§5.3, BCP §6.1 | M1,M2 | LOW | Only changes what the parser accepts; roots unaffected. =s | — | resolved in 6a4dfa28 (COMMITMENT §5); =s |
| C-02 | claude-spec-comments | COMMITMENT §3.1 vs INTERFACE §2, §3.8 | M1,M2,M10 | LOW | Affects only names we already reject. =s | — | resolved in 6a4dfa28: one segment below the namespace (COMMITMENT §3.1); =s |
| CM-01 | claude-spec-comments | COMMITMENT §8, §9.2; HASH §7.3 | M1 | **HIGH** | Value roots through alias chains. poc2 does the opposite (outermost). cl l.183-188 | `commitment/normalize.nim` `throughLocal`; tests `[CMT-0224…0226]` (App B.1), `[IMPL-DECISION G1]` | resolved in 6a4dfa28 (COMMITMENT §8, App B.1 vector passes); =s |
| CM-02 | claude-spec-comments | COMMITMENT §8, §9.3; HASH §5, §7.4 | M1 (values in M3/M5) | **HIGH** | Field 1 under reference-value nodes, for every value with common or Runtime Control types. poc2 does the opposite. cl l.190-197 | `hash/layout.nim` `rootBelowReference`, `hash/view.nim` `verifyView`; tests `hash: App B.4 imported reference context` | resolved in 6a4dfa28 (HASH §7.4 l.707-712, checked by §8 l.1239-1242; App B.4 vectors pass; citation corrected 2026-11-11, review item D3); =s |
| CM-03 | claude-spec-comments | INTERFACE §1.1/§1.7; COMMITMENT §5 | M1,M2 | LOW | Acceptance only. =s | — | resolved in 6a4dfa28 (COMMITMENT §5); =s |
| CM-04 | claude-spec-comments | COMMITMENT §9.4; HASH §8 | M1,M4 | **HIGH-n** | What a view discloses; changes view and evidence bytes, not roots. cl l.205-209 | `hash/view.nim` `viewOf` / `verifyView` (field and tuple-position segments); test `[IMPL-DECISION G7]` | resolved in 6a4dfa28 (HASH §8); =s |
| CM-05 | claude-spec-comments | COMMITMENT §9.4 | M1,M4 | **HIGH-n** | Bytes of semantic paths in views and evidence. cl l.211-214 | `hash/view.nim` `verifyView` (choice step); test `[IMPL-DECISION G8]` | resolved in 6a4dfa28 (COMMITMENT §9.4); =s |
| CM-06 | claude-spec-comments | COMMITMENT §3.1 l.490-503 | M1 | MED | Changes which schemas are accepted, not the roots of accepted ones. | — | resolved in 6a4dfa28 (COMMITMENT §3.1, with examples) |
| CM-07 | claude-spec-comments | HASH §4 l.162-165 | M1 | **HIGH-n** | Packing of literal-element lists, and so their value roots. cl l.223-227 | `commitment/normalize.nim` `packKindOf` (G119); test `[IMPL-DECISION G119] [IMPL-DECISION CM-07]` | resolved in 6a4dfa28 (HASH §4); =s |
| CM-08 | claude-spec-comments | HASH §8, §9 | M1 | LOW | An input of the verifier API. | `hash/view.nim` `ViewSchema`, `verifyView(schema)` (G120); test `[IMPL-DECISION G120]` | resolved in 6a4dfa28 (HASH §8); =s |
| CM-09 | claude-spec-comments | COMMITMENT §6; HASH §7.2 | M1 | MED | "Remove it" drops a domain tag → new profile id → every pinned root changes. | — | resolved in 6a4dfa28 (HASH §7.2: kept, unused); no root moved |
| CM-10 | claude-spec-comments | cdCDDLe §5.1 l.172 | M1 | LOW | Acceptance. =s | `cddl/syntax.nim` `parseMember`; test `[IMPL-DECISION G10]` | resolved in 6a4dfa28 (cdCDDLe §5.1); =s |
| CM-11 | claude-spec-comments | cdCDDLe §5 l.125/455 | M1 | LOW | Escape spelling is not kept in canonical form. | `cddl/syntax.nim` `readEscape`, `bracedScalar`, `isC1`; tests `[CDE-0203]…[CDE-0209]`, `[IMPL-DECISION G157]` | changed in 6a4dfa28: RFC 9682 §2 strings; done (G11); line breaks in byte strings are G157 |
| CM-12 | claude-spec-comments | cdCDDLe §5.1 l.163 | M1 | LOW | Acceptance. | `cddl/syntax.nim` `checkRangeBound`; test `[IMPL-DECISION G12]` | resolved in 6a4dfa28 (cdCDDLe §5.1); =s |
| CM-13 | claude-spec-comments | cdCDDLe §7.4 (doc says "§7.2 / l.332"), §10 | M1 | LOW | Decoder rejection list. =s | `cddl/codec.nim` `decodeType`; test `[IMPL-DECISION G13]` | resolved in 6a4dfa28 (cdCDDLe §10); =s |
| CM-14 | claude-spec-comments | cdCDDLe §8; COMMITMENT §5 | M1 | MED | Changes cdCDDLe document content only; no root or vector impact. | `cddl/canon.nim` `canonicalize(scope)`; test `[IMPL-DECISION G14]` | resolved in 6a4dfa28 (COMMITMENT §5); =s |
| HC-11 | human-spec-comments | INTERFACE §2.1/§2.3; COMMITMENT §9.1 l.1288 | M1,M2,M10 | **HIGH-c** | Only if fixing HC-04 needs an ordering that stays stable when fields are added: struct layout, `_ARM_&lt;i&gt;` values, choice-index hashing. hc l.239-252 | — | resolved in 6a4dfa28 by spec text (no reply; review 2026-11-11, item E1): fields and parameters ordered by field-name bytes, source order not ABI-visible (INTERFACE l.895-897); deterministic, not append-stable; `claude-spec-comments-3.md` Appendix C |
| IF-01 | claude-spec-comments | INTERFACE §4.4/§4.5; TRANSPORT §2.3 | M1,M5 | MED | Which layer rejects floats; the encoder is unchanged. | `cbor/decode.nim` (`allowFloats`, I48), `transport/envelope.nim` `decodeValue`, `checkPayload` (I58); tests `[IFC-0976]`, `[IFC-0920]`, `[TRN-0203]` | changed in 6a4dfa28: floats rejected at any depth: decoder (I48) and transport close done |
| IF-02 | claude-spec-comments | INTERFACE §4.5/§5.1 | M1,M2 (+ripple) | **HIGH** | The suggested new reason value edits the common schema → every pinned root changes. cl l.284-290 | `cbor/decode.nim` `maxDepth`/`maxTagDepth` (I48); `iface/payload.nim` `ContractValidator.maxDepth` (I61); `transport/limits.nim` (I52, I59); commitment pipeline counts containers (I51); tests `[IFC-0923] [IFC-0926] [IFC-0928] [IFC-0929]`, `[IFC-0925] [IFC-0927]`, `[TRN-0269]`..`[TRN-0271]`; `runtime.max_payload_depth` (I88, G241); suite `run.depth` in `tests/test_async.nim`, tests `[IMPL-DECISION G241]` | resolved in 6a4dfa28 (INTERFACE §4.5.1): arrays and maps only, ≥ 128, configurable: done in every layer; the Runtime's one setting is `runtime.max_payload_depth` in app-config v1 (128 to 1024, default 1024; I88, G241), and 10b passes it, plus the envelope's levels, to the transport |
| NA-01 | claude-spec-comments-2 | CA §5, §7; INTERFACE §5.1 l.2503-2506; RUNTIME §9.3 | M1, M2, M3, M4 | MED | Additive: P [CR]. Detail allowed under NOT_AUTHORISED (N, changes the detail table) or a consumer-scoped pending event (Y). | — | resolved in 6a4dfa28 (declined) |
| NC-03 | claude-spec-comments-2 | INTERFACE §5.1; CONFIG §5; RUNTIME §9.3 | M1, M2, M4 | MED | Additive: N [CR]. New value in the closed `invalid_params_reason` set, or typed failure arms. | `iface/outcome.nim` `toFailure`; common roots in `spec/pins.toml`; test `[IFC-0441]` | changed in 6a4dfa28: new reason `configuration-schema-mismatch`, common roots recomputed: done; produced since I87 (`update_configuration`, test `[IFC-0441]` in `tests/test_config.nim`); remarked in `claude-spec-comments.md` (with EC-01 to EC-04) and `claude-spec-comments-2.md`, "Remarks on the responses" (logos-lips `68628d95`; review item E5) |
| ND-02 | claude-spec-comments-2 | INTERFACE §5.1 | M1, M2, M3, M4 | LOW | Additive: Y [CR]. Timestamp and duration common types. | — | resolved in 6a4dfa28 (declined) |
| ND-07 | claude-spec-comments-2 | INTERFACE §1.4, §5.1; PM §15; CA; LOADER | M1, M2, M4, M7, M8 | MED | Additive: P [CR]. `logos.domain_error`; PM, CA and LOADER switching to it changes their schemas and generated names. | — | resolved in 6a4dfa28 (declined) |
| NX-02 | claude-spec-comments-2 | TRANSPORT §5.1; INTERFACE §2.6, §5.1 | M1, M2, M5 | LOW | Additive: Y [CR]. Restrict the snapshot-event model to Runtime contracts (editorial). Add `logos.revision`. Optional on-subscription hook. | — | resolved in 6a4dfa28: no snapshot protocol; contracts define reconciliation |
| G151 | claude-spec-comments-2 (ND-10) | cdCDDLe §5.1 l.164 vs §8 l.530, l.537 | M1 | LOW | §5.1 allows `.size` on any target; the §8 node holds only a primitive. Interim: `x .size n` with `x` a rule name is rejected as unsupported, so no bytes are committed to. | `cddl/syntax.nim` `checkSize`; vector `unsupported-size-named-target` | settled in 6cac8335: cdCDDLe §5.1 l.157 limits the target (DECISIONS G151) |
| G152 | claude-spec-comments-2 (ND-11) | COMMITMENT §4 l.560-562 vs §8 l.1101 | M1 | **HIGH-n** | A leaf-bodied declaration's own node gets two identities (subtree root, leaf hash at `[]`); decides the schema identity in value nodes typed by it, so value roots. Interim: the subtree root. | `commitment/schema.nim` `nodeIdentity`, `commitment/normalize.nim` `identityOf`; tests `[IMPL-DECISION G152]` | settled by spec text (COMMITMENT §4 l.569-571); =s |
| PM-06 | claude-spec-comments | PM §4.3; CA §9.1 | M1,M7 | MED | Signature edge cases; no byte change. | `crypto/slhdsa.nim`, `crypto/cose.nim`, `package/signing.nim` (I68), `runtime/evidence.nim` (I85); PKG §4.3 claimed; suite `run.evidence` in `tests/test_evidence.nim` | changed in 6a4dfa28: SLH-DSA-SHA2-192s replaces Ed25519; built 2026-11-10 (R4, I68) |

## Tier 2 — schema surface and C types

| ID | Report | Spec §§ | Milestones | Risk | Likely fix, interim choice | Code / test | Status |
|---|---|---|---|---|---|---|---|
| NL-01 | claude-spec-comments-2 | RUNTIME §3.4, §10.2; INTERFACE §2.6, §2.8; LOADER §9; PM §4; BCP §5.4 | M2, M3, M4, M5, M7, M9 | HIGH | Additive: P. Declared stop budget [MR] plus a deadline handed to the module: either a `prepare_stop` hook (Y) or a `_destroy` parameter (N, changes the ABI). | — | resolved in 6a4dfa28 (declined; review item E6): drain and cleanup deadlines are deployment-supplied (RUNTIME l.3835; BCP l.372); a long flush goes into a declared method called before stop (RUNTIME l.3871) |
| NL-02 | claude-spec-comments-2 | RUNTIME §3.4 l.592-600, §10.2 l.3253-3261, §3.7 | M2, M3, M4 | HIGH | Additive: N. Rewrites the stop sequence: consumer routes stay open during a pre-stop phase, and admission closes per instance in reverse order. | — | resolved in 6a4dfa28 (declined) |
| NL-03 | claude-spec-comments-2 | INTERFACE §2.6; RUNTIME §3.4, §10.2 | M2, M3 | HIGH | Additive: P. `_destroy` returns `logos_result_t` (N) or a `report_cleanup` call is appended to the vtable (Y). | — | resolved in 6a4dfa28 (declined) |
| NR-11 | claude-spec-comments-2 | INTERFACE §2.8, §5.2; RUNTIME §4.1 | M2, M3, M5 | HIGH | Additive: Y. Async call appended to the route vtable, or several handles sharing one session (the handle-to-session model goes N:1). | `runtime/asynccall.nim`; tests `tests/test_async.nim` | changed in 6a4dfa28: async calls with independently owned prepared handles (INTERFACE ABI v2): built (I78) |
| AP-9 | claude-spec-comments | INTERFACE §1.1/§1.8 | M2 | LOW | Answered. | — | resolved in 6a4dfa28 |
| C-04 | claude-spec-comments | INTERFACE §2.3 vs §2 intro | M2 | LOW | Both suggested fixes accept "always emit the tag". =s | G64: `iface/cmap.nim` `choiceDef` always emits `kind`; test `[IFC-0148]` (tagged map union) | resolved in 6a4dfa28: tagged-map arms keep the literal tag; =s |
| C-05 | claude-spec-comments | INTERFACE A.4/A.5 vs RUNTIME §4.1 | M2,M3 | LOW | Helper names that are never exported. =s | — | resolved in 6a4dfa28 |
| C-06 | claude-spec-comments | RUNTIME §1.3 vs TRANSPORT §8.2 | M2,M5 | LOW | Socket path layout. =s | — | resolved in 6a4dfa28 |
| C-11 | claude-spec-comments | INTERFACE A.3; SECURITY l.230/441 | M2,M9 | LOW | Editorial. | — | resolved in 6a4dfa28 (no change); remarked in `claude-spec-comments.md`, "Remarks on the response" (logos-lips `68628d95`; review item E5) |
| HC-02 | human-spec-comments | LOADER §1/§3/§6; RUNTIME §5.2/5.3/7.5; TRANSPORT §1.3/§5 | M2,M5,M8 | **HIGH** | Subscribe `{0,id,event}` (l.193) gains a filter; one host per instance is broken. hc l.57-76 | — | awaiting owner follow-up |
| HC-03 | human-spec-comments | INTERFACE §2.4/§2.6; CA §2/§3.1; PM §15 | M2,M3,M4,M7,M8 | **HIGH** | Consumer passed into the unversioned `_dispatch` and typed signatures. hc l.80-98 | — | resolved in 6a4dfa28 by spec text (no reply; review 2026-11-11, item E1): the invocation context's `caller` supplies the authenticated origin (INTERFACE l.2181-2186); `claude-spec-comments-3.md` Appendix C |
| HC-04 | human-spec-comments | INTERFACE §1.2/1.4; TRANSPORT §3.1/§8.3/§10; CA §3.1; PM §4 | M2,M4,M5,M7 | **HIGH** | Exact-root identity, Hello equality, bare-name rule. hc l.102-122 | — | awaiting owner follow-up |
| HC-05 | human-spec-comments | INTERFACE §2.8/§5.2; TRANSPORT §5.3 | M2,M3 | MED | An async op can be appended to the vtable. | — | resolved in 6a4dfa28 by spec text (no reply; review 2026-11-11, item E1): `prepare_call` on Runtime Control and route bindings (INTERFACE l.2013-2016); several prepared calls may be outstanding on one handle (RUNTIME l.1363-1364); `claude-spec-comments-3.md` Appendix C |
| HC-06 | human-spec-comments | INTERFACE §5.1/§5.2; TRANSPORT §6 | M2,M3,M5 | MED | Cancel can be appended; HIGH if `call` gains a timeout parameter. | — | resolved in 6a4dfa28 by spec text (no reply; review 2026-11-11, item E1): a prepared call takes a caller-selected timeout (INTERFACE l.2059) and ends with TIMEOUT or, after `cancel`, CANCELLED (l.2067); `claude-spec-comments-3.md` Appendix C |
| HC-07 | human-spec-comments | INTERFACE §2.6/§2.8/A.3; BCP §6.1 | M2,M8 | **HIGH** | The mandatory export set would change. hc l.166-182 | — | awaiting owner follow-up |
| HC-10 | human-spec-comments | INTERFACE §5.2 l.2626, A.4; RUNTIME §7.3 | M2,M3,M8 | **HIGH** | `logos_publish_fn` return type and the publish helpers. hc l.221-237 | `runtime/events.nim`, `host/rcbinding.nim` `publishOp`; `codegen/kitrt.nim` `publishEncoded`; tests `[RUN-0242]`, `[TXT-0061]` | resolved in 6cac8335 by spec text: the callback returns `logos_error_code_t`, the publisher-side result (INTERFACE §5.2 l.3351; RUNTIME §7.3 l.1148-1149), and the kit passes it through (App A.4). Built in re-pin P2 with an interim result (I105) that P3 completes |
| IF-03 | claude-spec-comments | INTERFACE §2.3; RUNTIME l.1814; CA l.1001 | M2,M3,M4 | **HIGH** | C names and struct shape for tuple arms and list items. cl l.293-298 | `iface/cmap.nim`: the `_LIST`, `_TUPLE` and `_BSTR` families and the `_LI`, `_TU<i>`, `_AR_<Label>`, `_AR<i>` steps; tests `[IFC-0632] [IFC-0914] [IFC-0915] [IFC-0916]` | changed in 6a4dfa28: shape =s, names per C mapping revision 3 (G62 retired): done |
| IF-04 | claude-spec-comments | INTERFACE §1.5 vs §2.5 | M2 | **HIGH-n** | C form of choice-of-maps events. cl l.300-303 | `iface/cmap.nim` `choiceDef`; test `[IFC-0866] [IFC-0867]` | changed in 6a4dfa28: ordinary tagged union, `_event` stem kept (G63 retired): done |
| IF-05 | claude-spec-comments | INTERFACE §2.3, §3.5 | M2,M10 | LOW | Header text, not ABI. | — | resolved in 6a4dfa28 |
| IF-06 | claude-spec-comments | INTERFACE §3.4 | M2,M10 | **HIGH-n** | Position of the `has_` flag is struct layout. =s. cl l.311-314 | `iface/cmap.nim`; test `[IFC-0631]` | resolved in 6a4dfa28; =s (G66) |
| IF-07 | claude-spec-comments | INTERFACE §2.7 | M2 | MED | Allocation unit and free order. | `codegen/callrt.nim` `CallArena`, response owners (I72); suite `ifc.kit: typed provider functions` in `sdk/tests/test_kit.nim` | resolved in 6a4dfa28: built by I72 (review 2026-11-11, item C6) |
| IF-08 | claude-spec-comments | INTERFACE §2.7, A.5 | M2 | MED | Name of a non-exported free helper. | `lcn_clear_<namespace>_<Method>` in `codegen/cmirror.nim`, `codegen/callsgen.nim` (I73); suites `ifc.calls` in `sdk/tests/test_calls.nim` | resolved in 6a4dfa28: our helpers are `lcn_clear_…` (I73), built (review 2026-11-11, item C6) |
| IF-09 | claude-spec-comments | INTERFACE §1.3/§2.1; RUNTIME §1.3 | M2 | LOW | Name reservation; HIGH only if the symbol-derivation scheme changes. =s | `iface/names.nim` (the G69 checks removed) | resolved in 6a4dfa28: no extra reservation; G69 retired: done |
| IF-10 | claude-spec-comments | INTERFACE §5.2; RUNTIME §4.2 | M2,M6 | LOW | Editorial. | — | resolved in 6a4dfa28 |
| IF-11 | claude-spec-comments | INTERFACE §2.1 | M2 | LOW | Header order, not ABI. | `iface/cmap.nim` `emit`, `ordered`; test `[IFC-0882]` (§3.9.3 byte for byte) | resolved in 6a4dfa28: placement is not canonical; ours is I60 |
| NA-06 | claude-spec-comments-2 | CA §3.5, §10, §12; INTERFACE §2.6 | M2, M4 | MED | Additive: P. Scoped CA check method for providers (Y), or the allowed scope delivered with each dispatch (N, changes `_dispatch`). Depends on HC-03. | — | resolved in 6a4dfa28: restricted integration, no `_dispatch` change |
| NC-01 | claude-spec-comments-2 | CONFIG §3, §4, §7; INTERFACE §2.6 | M2, M4, M7 | MED | Additive: Y. Optional migration hook; MAY→MUST on retaining configuration. | — | resolved in 6a4dfa28 (declined) |
| ND-03 | claude-spec-comments-2 | TRANSPORT §2.1, §3.1; INTERFACE §4.6 | M2, M3, M5 | MED | Additive: N. Sender-side size check with a named reason (maybe [CR]); Hello maximum would be [W]. | `transport/framing.nim` `fits`, `frame`; `transport/session.nim`; suite `trn.size` | resolved in 6a4dfa28: sender-side size checks, MODULE_ERROR, no Hello maximum: done (I53) |
| ND-09 | claude-spec-comments-2 | INTERFACE §1.2, §5.3; cdCDDLe §7 | M2 | LOW | Additive: Y. Doc-comment convention; comments are still stripped before hashing. | — | resolved in 6a4dfa28 (declined) |
| NE-03 | claude-spec-comments-2 | INTERFACE §5.2; RUNTIME §4.4, §7.5, §9.3; CA §3 | M2, M3, M4 | MED | Additive: P. An ended-callback on subscribe is N if the `subscribe` signature changes and Y if it is appended. Default own-route observation plus a `consumers` scope selector is Y. | `runtime/bindings.nim` `routeObserveEndOp`, `runtime/events.nim`; tests `tests/test_routes.nim`, `tests/test_events.nim` | changed in 6a4dfa28: required `observe_end` on the route binding: built (I76); a route's end deactivates its subscriptions (I78) |
| NE-04 | claude-spec-comments-2 | INTERFACE §2.6; RUNTIME §9.3 | M2, M3 | LOW | Additive: Y. Provider session-end notification; `consumer` on `route_state_changed_event`. | — | resolved in 6a4dfa28 (declined) |
| NI-01 | claude-spec-comments-2 | INTERFACE §5.2; RUNTIME §9.3 | M2, M3 | LOW | Additive: Y. Append the ids to `logos_module_init_input_t` (l.2769), or add `describe_self`. | — | resolved in 6a4dfa28: `get_self` in Runtime Control; no ABI change |
| NL-05 | claude-spec-comments-2 | RUNTIME §3.4, §13; INTERFACE §2.6; SECURITY §11.5 | M2, M3, M12 | MED | Additive: Y. Suspend/resume host operations plus an optional hook; no new state proposed. The engine needs a quiesce-without-destroy path. | — | resolved in 6a4dfa28 (declined) |
| NL-09 | claude-spec-comments-2 | INTERFACE (new profile); TRANSPORT §3.2, §5.1 | M2, M8 | LOW | Additive: Y. Long-running-operation conventions. | — | resolved in 6a4dfa28 (declined; review item E6): one delayed result is one Request and its final Response (TRANSPORT l.841-843); anything longer is a contract-defined resource, no generic job protocol (l.851, l.858) |
| NR-12 | claude-spec-comments-2 | INTERFACE §2.6; TRANSPORT §6 | M2, M5 | MED | Additive: P. Statement or optional `_cancel` (Y). Its token needs a `_dispatch` change (N) or an appended getter (Y). | `runtime/invoke.nim`, `runtime/asynccall.nim`; tests `tests/test_routes.nim`, `tests/test_async.nim` | changed in 6a4dfa28: sticky cancellation in the invocation context (I76), optional `request_cancel` (I78): built |
| NX-04 | claude-spec-comments-2 | INTERFACE §2, §2.1, §3.9.5 | M2, M10 | MED | Additive: N (narrowing). Acceptance rule that rejects derived C names equal to `logos_types.h` names, or reserved namespaces. No accepted schema's generated name changes. It becomes HIGH only if the owner re-prefixes the common types instead. | `iface/cmap.nim` `cDeclarations` at acceptance (I23); test `[IFC-0123]` | resolved in 6a4dfa28: capitalized stems avoid the collision; the I23 interim is gone: done |
| PM-11 | claude-spec-comments | PM §10/§12; LOADER §3/§5; INTERFACE §2.6 | M2,M4,M7,M8 | MED | OPEN; the init input can grow compatibly. | — | resolved in 6a4dfa28: documented deployment convention (G93); remarked in `claude-spec-comments.md`, "Remarks on the response" (logos-lips `68628d95`; review item E5) |
| SO-07 | claude-spec-comments | INTERFACE §1.3 | M2,M7,M8 | MED | Renaming `lcn.` changes our own roots and C symbols. | — | resolved in 6a4dfa28 (declined; review item E6): only `logos.`, `logos-` and `logos_` are reserved (INTERFACE l.256-258); clashes surface through the collision rules |
| G153 | claude-spec-comments-2 (ND-12) | INTERFACE §2, §2.1, §5.3 | M2 | LOW | A cycle of local aliases (`a = b`, `b = a`) resolves and has a root but no value and no C form. Interim: rejected at acceptance; cycles through a structure are recursion and stay. Narrowing only. | `commitment/construct.nim` `checkAliasCycles`; tests `[CMT-0240]`, `[IMPL-DECISION G153]` | settled in 6cac8335: COMMITMENT §3 l.188 (DECISIONS G153) |
| G154 | claude-spec-comments-2 (ND-13) | INTERFACE §2.1, §2.3 | M2 | LOW | §2.3 forward-declares only targets of recursive by-value edges, so `{ kids: [* demo.node] }` inside `demo.node` does not compile. Interim: a list target on a cycle of by-value and list edges also gets a forward typedef. Header text only. | `iface/cmap.nim` `ordered`, `resolveGraph`; test `[IFC-0633]` | settled by spec text in 6a4dfa28 (INTERFACE §2.3 l.1077) |
| G155 | claude-spec-comments-2 (ND-14) | INTERFACE §2.1 l.676-679 vs §3.9.3 | M2 | LOW | CONTRA: least-name topological order gives `left, node, branch, right`; the required §3.9.3 header has `left, node, right, branch`. Interim: dependency depth, then qualified name, which reproduces §3.9.3. Header order only. | `iface/cmap.nim` `ordered`; test `[IFC-0882]` | moot in 6a4dfa28: placement is not canonical (IF-11) |

## Tier 3 — sans-I/O transport codecs, PM artifacts

| ID | Report | Spec §§ | Milestones | Risk | Likely fix, interim choice | Code / test | Status |
|---|---|---|---|---|---|---|---|
| NE-05 | claude-spec-comments-2 | TRANSPORT §5.2, §1.3; INTERFACE §2.8, §5.2; BCP §5.4 | M5 | HIGH | Additive: N [W]. Per-subscription buffering, a lag marker or closing one subscription, a coalesce hint on Subscribe. This replaces "close the connection" and needs new fields in closed envelope maps. | — | resolved in 6a4dfa28 (declined): bounded admission, backpressure or close; no envelope field |
| NP-02 | claude-spec-comments-2 | PM §4, §7.1 l.837/846, §10; LOADER §3 | M5, M7, M12 | HIGH | Additive: Y [MR]. Executable artifact kind (0755, symlinks) plus a new realization strategy where the signed executable acts as the Module Host. | — | resolved in 6a4dfa28 (declined) |
| NR-14 | claude-spec-comments-2 | TRANSPORT §8.2 l.951-967; SECURITY §11 | M5, M9 | HIGH | Additive: N. Security fix: a per-route socketpair or nonce instead of a socket path changes the endpoint model. Only MED if the owner picks uid+pid checks instead. | — | resolved in 6a4dfa28: same-identity protection needs distinct OS identities or failing the placement; G58 decided 2026-11-10: no same-identity claim (corrected 2026-11-11, review item E3) |
| AP-7 (G108) | claude-spec-comments | LOADER l.330 | M5 | LOW | Answered. | — | resolved in 6a4dfa28 |
| C-07 | claude-spec-comments | PM §4 l.341/363 vs §8 | M7 | MED | Validation rule, error value, check precedence. =s | `package/manifest.nim` `checkManifest` (shared schema/default artifacts allowed, one implementation artifact per module), `package/lgx.nim` `openLgx` (G29 check order); tests `[PKG-0053] [PKG-0054]`, `[PKG-0267]` | resolved in 6a4dfa28 (PM §4, §8 l.1070); =s |
| C-08 | claude-spec-comments | LOADER §6, §10 l.612 | M4,M5 | MED | Meaning of an error value; a new value would change the Loader root. =s | `runtime/artifact.nim` `stage` (`sfControls`), `runtime/realizer.nim` `runBind`; test `[LDR-0144]` | changed in 6a4dfa28 (review 2026-11-11, item A3): an advertised strategy whose required controls cannot be established fails with `realization-failed` (LOADER l.628); `unsupported-strategy` stays for an unadvertised one (l.377); G28's weaker-substitute refusal changes; done: `hosted_dynamic` is `unsupported-strategy` before anything is read (I74); a direct-dynamic staging control that cannot be established is `realization-failed`, an unreadable source stays `artifact-unavailable` (I88); hosted placements' controls come with the Module Host (Tier 4b) |
| C-10 | claude-spec-comments | RUNTIME Abs vs LOADER §5, §5.4 | M4,M5 | LOW | An in-process Loader fits both suggested fixes. =s | — | resolved in 6a4dfa28: separate-process compositions provide implementation-defined handoffs; remarked in `claude-spec-comments.md`, "Remarks on the response" (logos-lips `68628d95`; review item E5) |
| EC-05 | claude-spec-comments | RUNTIME §4.1; INTERFACE §5.2 | M3,M5 | MED | Error code. | — | resolved in 6a4dfa28: NOT_AUTHORISED vs NOT_READY by enforcement cause |
| EC-06 | claude-spec-comments | RUNTIME §3.4 | M3,M5 | MED | Error code. | — | resolved in 6a4dfa28: NOT_READY while stopping |
| HC-01 | human-spec-comments | INTERFACE §1.2/1.3; RUNTIME §9.3; PM §4.1; CA §3.1/3.3 | M4,M6,M7 | MED | Fields for publisher selection. | — | resolved in 6a4dfa28 by spec text (no reply; review 2026-11-11, item E1): the verified signer and package of a selection are observable provenance, not publisher identity (RUNTIME l.3519-3525); equal names or commitments establish no equal behaviour (l.1436-1437); a route request can pin one provider (l.3141); `claude-spec-comments-3.md` Appendix C |
| NC-04 | claude-spec-comments-2 | RUNTIME §8, §9.3; PM §4 | M3, M4, M7 | LOW | Additive: Y [MR]. Persistent-state declaration. | — | resolved in 6a4dfa28 (declined) for PM; state carriers are a Runtime/profile matter |
| NC-06 | claude-spec-comments-2 | TRANSPORT §8.2; SECURITY §11 | M5, M12 | LOW | Additive: Y. Likely a "files travel as bytes" statement. | — | resolved in 6a4dfa28: files through an ordinary broker contract |
| NE-01 | claude-spec-comments-2 | TRANSPORT §5.2-5.3; INTERFACE §1.5, §5.2; RUNTIME §7.3 | M5, M8 | LOW | Additive: Y. State the notify-then-fetch rule; optional targeted publish. | `runtime/asynccall.nim`, `runtime/events.nim`; tests `tests/test_async.nim`, `tests/test_events.nim` | resolved in 6a4dfa28 (adapted): one-shot deferred result, invocation-scoped events: built (I78) |
| NE-02 | claude-spec-comments-2 | TRANSPORT §5.3, §6, §7; RUNTIME §6.4, §7.2; INTERFACE §2.8 | M3, M5 | MED | Additive: N. Events caused by a call are delivered after its Response, so publishing inside direct-mode dispatch must be deferred. HIGH [W] if a correlation field is added to Event instead. | — | resolved in 6a4dfa28 (declined): no Response-before-Event barrier; never reorder |
| NI-04 | claude-spec-comments-2 | RUNTIME §9.3; PM §15 | M3, M4, M7 | MED | Additive: P. New `destroy_module` (Y). `remove_package` fails with `package-in-use` (N for PM). | — | resolved in 6a4dfa28: `retire_module`; package removal retires nothing |
| NI-06 | claude-spec-comments-2 | PM §5, §6, §12; CA §3.3 | M3, M4, M7 | LOW | Additive: Y. Add `signer` to PM records and the handoff; optional signer constraint in scopes. | — | resolved in 6a4dfa28 (adopted): the verified signer is kept with records and handoffs; `VerifiedPackage.signer` changes with R4 |
| NL-04 | claude-spec-comments-2 | RUNTIME §6.2, §10.1; LOADER §6, §9, §11 | M4, M5 | MED | Additive: N. Source of the startup timeout, overrun behaviour, recovery carve-out. | — | resolved in 6a4dfa28: startup expiry prevents readiness; owner supplies deadlines |
| NL-07 | claude-spec-comments-2 | RUNTIME §9.3; LOADER §10; CONFIG §8 | M3, M4, M5, M6 | MED | Additive: P. `? failure` field (Y). A facade `unknown` state extends the closed `state` enum (N). | — | resolved in 6a4dfa28: machine-readable classifications over open failure codes; remarked in `claude-spec-comments-2.md`, "Remarks on the responses" (logos-lips `68628d95`; review item E5); a facade record's `failure` and `state`: interim G355 (owner, B6, 2026-11-17), Tier 5 step 5-7b |
| NL-08 | claude-spec-comments-2 | LOADER §7; RUNTIME §10.1 | M4, M5 | LOW | Additive: Y. Optional liveness probe. | — | resolved in 6a4dfa28 (declined) |
| NO-03 | claude-spec-comments-2 | RUNTIME §9.3; PM §4 | M3, M4, M7 | LOW | Additive: Y [MR]. Usage method; footprint field. | — | resolved in 6a4dfa28 (declined) |
| NP-01 | claude-spec-comments-2 | PM §4, §6; RUNTIME §9.3 | M3, M7 | LOW | Additive: Y [MR]. Optional signed metadata; operator label. | — | resolved in 6a4dfa28 (declined) |
| NP-03 | claude-spec-comments-2 | PM §4, §9; LOADER §3; BCP §5.3 | M3, M4, M7, M12 | MED | Additive: P [MR]. `module-binary` no longer mandatory (code that assumes a binary must handle its absence). | — | resolved in 6a4dfa28 (declined) |
| NP-04 | claude-spec-comments-2 | PM §4, §12; RUNTIME §13.3 | M4, M7, M12 | MED | Additive: P [MR]. `runtime_handoff.artifact` becomes optional. | — | resolved in 6a4dfa28 (declined) |
| NP-05 | claude-spec-comments-2 | PM §4, §10 | M7 | LOW | Additive: Y [MR]. Licence metadata. | — | resolved in 6a4dfa28 (review item E6): licence material as verified `resource` artifacts; replacing executable bytes goes through acceptance, never an in-place swap (PM l.1202-1203) |
| NP-06 | claude-spec-comments-2 | PM §4, §7.1 | M7 | LOW | Additive: Y [MR]. `requires_runtime`. | — | resolved in 6a4dfa28 (declined): deployment-documented values; G73 is such a profile |
| NP-07 | claude-spec-comments-2 | PM §7.1; BCP §5.4 | M7, M9 | LOW | Additive: Y. Define the installation root. | — | resolved in 6a4dfa28: installation root and inventory scope are documented deployment choices |
| NP-08 | claude-spec-comments-2 | PM §15; RUNTIME §9.3 | M3, M7 | LOW | Additive: Y. PM events; record-created event. | — | resolved in 6a4dfa28 (adopted): `watch_installed_packages`, `progress_key`; Tier 5 |
| NP-09 | claude-spec-comments-2 | PM; CA §3.5; SECURITY | M7, M9, M12 | LOW | Additive: Y [MR]. Platform-integration artifact. | — | resolved in 6a4dfa28 (declined) |
| NP-10 | claude-spec-comments-2 | PM §4.1; CA §8 | M4, M7 | MED | Additive: N. Anti-rollback for trust input; withdrawn-signer default. | — | resolved in 6a4dfa28 (adopted): monotonic trust revision and high-water mark; G137 continuity decided 2026-11-10 (one protected trust file with a monotonic revision and a compiled-in floor); the dev anchor is an entry of the trust file, its switch or marker inside the same revisioned file (re-decided 2026-11-11, review items E4, A12) |
| NP-11 | claude-spec-comments-2 | PM §7.1, §10 | M7 | MED | Additive: Y [MR]. LGX `common/` directory. | — | open (not answered) |
| NP-12 | claude-spec-comments-2 | PM §4.5, §5, §6 | M7, M11 | MED | Additive: P. Several manifests per identity, or a split distribution form. | — | open (not answered) |
| NR-06 | claude-spec-comments-2 | TRANSPORT §8.1 | M5, M6 | LOW | Additive: Y. Clarify that renewal rebinds live sessions. | — | resolved in 6a4dfa28: renewal never rebinds a live session |
| NR-13 | claude-spec-comments-2 | TRANSPORT §3.1, §8.2; RUNTIME App B.1 | M5, M6 | LOW | Additive: P. Define a local control profile or delete the unused variant. | — | resolved in 6a4dfa28: no general local Runtime Control profile |
| NS-01 | claude-spec-comments-2 | SECURITY §11; LOADER §1, §3 | M5, M9, M12 | LOW | Additive: Y. Statement plus placement profile. | — | resolved in 6a4dfa28: profiles name the consent principal and bypass controls |
| NS-02 | claude-spec-comments-2 | RUNTIME §4.2.1, §10.1; LOADER §7 | M5 | MED | Additive: N. Module Host stops and exits when it loses its Runtime connection. | — | resolved in 6a4dfa28: loss of owner control ends hosted admission |
| PM-01 | claude-spec-comments | PM §4.5/§5/§6/§13 | M7,M8 | **HIGH** | OPEN; locator encoding and fetch contract are undefined. cl l.546-553 | — | resolved in 6a4dfa28: implementation-defined, documented locators (G5 closes) |
| PM-02 | claude-spec-comments | PM §5/§7/§13 | M7,M9 | MED | Additive source kind. | — | resolved in 6a4dfa28; =s |
| PM-03 | claude-spec-comments | PM §15 | M7 | MED | Follows HC-03. | — | changed in 6a4dfa28: observation policy, not method permission (G39); Tier 5; cursors and snapshot accounting are keyed on the caller from the invocation context (PM l.1625, l.1704; INTERFACE l.2181-2183), no deviation needed (review 2026-11-11, item A11) |
| PM-04 | claude-spec-comments | PM §4, §7.1 | M7 | MED | Pax touches only the reader; shrinking the path limit changes manifest roots. | `package/lgx.nim` `splitPath`; test `[IMPL-DECISION G40]` | resolved in 6a4dfa28 (PM §7.1 l.920-924); =s |
| PM-05 | claude-spec-comments | PM §7.1 | M7 | MED | Archive acceptance. | `package/lgx.nim` `gunzip`, `readTar`, `writeLgx`, `checkStructure`; tests `[IMPL-DECISION G41]`, `[PKG-0492]` | resolved in 6a4dfa28 (PM §7.1); =s, plus whole-block padding: done (I49) |
| PM-07 | claude-spec-comments | PM §11/§15 | M7 | MED | Tie-break. | — | resolved in 6a4dfa28 (PM §11); =s |
| PM-08 | claude-spec-comments | PM §11 | M7 | MED | Error. | — | resolved in 6a4dfa28 (PM §11); =s |
| PM-09 | claude-spec-comments | PM §3, §7.1 | M7 | LOW | Diagnostic file. | `package/lgx.nim` `checkStructure`; test `[PKG-0477]` (a root `manifest.json`) | changed in 6a4dfa28: `manifest.json` removed; a root one is `invalid-package`; done (I49) |
| PM-10 | claude-spec-comments | PM §10 l.1082 (doc says §7.1), §4 l.316 | M7,M9,M12 | MED | Platform strings; turning them into an enum would change manifest roots. | `package/lgx.nim` `compatible`, `checkInstallPaths`, `hostPathRules`, `hostPlatform`; tests `[PKG-0486]`, `[PKG-0495]` | changed in 6a4dfa28: deployment-defined values, undefined values never match, install-namespace collisions; done (I49) |
| PM-15 | claude-spec-comments | PM Scope/§11 | M7 | MED | Manifest field → manifest roots change. | — | resolved in 6a4dfa28 (PM §11); =s |
| RT-04 | claude-spec-comments | RUNTIME §9.3; PM §5/§11; CA §3.3 | M3,M4,M7 | MED | Possible new `create_module` field. | `runtime/host_config.nim` (`modules`, `declarations`), `runtime/engine.nim` `createModule` | changed in 6a4dfa28: exact pinned package selection (G55); done for direct records: the host's `modules` and `declarations` are the protected exact pins (I82, G55 re-decided 2026-11-11), and `create_module` has no selector; the package pin table comes with the Package Manager handoff (Tier 5, owner decision 1 (a); I97) |
| RT-05 | claude-spec-comments | LOADER §7; RUNTIME §10 | M4,M5 | MED | Adopt-or-terminate rule. | — | resolved in 6a4dfa28: Loader loss keeps custody; replacement waits for confirmed end; remarked in `claude-spec-comments.md`, "Remarks on the response" (logos-lips `68628d95`; review item E5) |
| RT-06 | claude-spec-comments | RUNTIME §9.3 | M3,M4,M7 | MED | New Runtime Control op (additive). | — | resolved in 6a4dfa28: explicit replacement instance and state migration |
| SO-01 | claude-spec-comments | PM §4.2/§4.4/§6/§11/§13/§15 | M7,M9,M13 | **HIGH** | Our catalog document would be replaced. cl l.657-670 | — | resolved in 6a4dfa28: implementation-defined and documented (G90, G150, G74 stand) |
| SO-02 | claude-spec-comments | PM §4.5/§6/§13 | M7,M8 | **HIGH** | `lcn.storage_fetch` would become a spec contract. cl l.672-679 | — | resolved in 6a4dfa28: no common fetch interface (`lcn.storage_fetch` stands) |
| SO-05 | claude-spec-comments | CA §3.5; PM §4 | M4,M7,M8 | MED | Permission names. | — | resolved in 6a4dfa28 (declined): deployments document permissions (G110) |
| SO-09 | claude-spec-comments | RUNTIME §12; TRANSPORT §2.1 | M8 (M5) | MED | The spec calls streaming "future". | — | resolved in 6a4dfa28: no streaming protocol; sender size checks only |
| TR-01 | claude-spec-comments | TRANSPORT §1.2/§1.4/§2.3/§3.3 | M5 | MED | Receiver rule. | `transport/session.nim` `receive` (both sides), `transport/hello.nim` `acceptHello`; tests `[TRN-0272]`..`[TRN-0275]` (suites `trn.direction`, `trn.hello`) | resolved in 6a4dfa28 (TRANSPORT §2.3); =s, plus a first ProtocolError closes without a reply (G30): done |
| TR-02 | claude-spec-comments | §1.4, §5.1, §6 | M5 | MED | Receiver rule. | `transport/session.nim` `abandon`, `abandonSubscription`, `onResponse`; tests `[TRN-0280]`..`[TRN-0289]` (suite `trn.correlation`) | changed in 6a4dfa28 (TRANSPORT §3.4): the first late reply to an abandoned call is validated, then discarded (G31): done |
| TR-03 | claude-spec-comments | §5.1 | M5 | MED | Error code. | `transport/session.nim` `onSubscribe`, `onUnsubscribe`, `subscribe`, `unsubscribe`; tests `[TRN-0302]`..`[TRN-0306]` (suite `trn.subscribe`) | changed in 6a4dfa28 (TRANSPORT §5.1): overlapping operations close; failed and ended ids count as used (G32): done |
| TR-04 | claude-spec-comments | §3.1 | M5 | MED | Error code. | `transport/hello.nim` `acceptHelloResponse`; test `[TRN-0277] [TRN-0070]` | resolved in 6a4dfa28 (TRANSPORT §3.1); =s |
| TR-05 | claude-spec-comments | §3.1/§3.2/§8.1.1; INTERFACE §4.6 | M5,M6 | MED | When the Hello happens. | `transport/hello.nim` `acceptHelloResponse` (the callee's ProtocolError code is the outcome); suite `trn.hello`. When the Hello runs is 10b (Tier 4b) | resolved in 6a4dfa28 (RUNTIME §4.1); =s |
| TR-06 | claude-spec-comments | §8.1; CA §8 | M4,M5 | MED | HIGH only if a new message kind is added. | `transport/session.nim` `beginTermination`, `finishTermination`; tests `[TRN-0321]`..`[TRN-0324]` (suite `trn.termination`) | resolved in 6a4dfa28 (TRANSPORT §8.1); =s (G35); termination mode done (I57) |
| TR-07 | claude-spec-comments | §4.1 | M5 | MED | Close vs error response. | `transport/boundary.nim` `acceptResponse`, `acceptEvent`; test `[TRN-0097] [TRN-0300]` | resolved in 6a4dfa28 (TRANSPORT §4.1); =s |
| TR-08 | claude-spec-comments | §4.1 | M5 | MED | Check precedence. | `transport/boundary.nim` `acceptRequest`; tests `[TRN-0292]`..`[TRN-0298]` | resolved in 6a4dfa28 (TRANSPORT §4.1 l.655-673): the code's order conforms; G37 restated |
| TR-09 | claude-spec-comments | §8.2, §9.1 | M5,M12 | MED | Windows mechanism. | — | resolved in 6a4dfa28: conditional Windows applicability with stated requirements (G107 spike) |
| G156 | claude-spec-comments-2 (NP-15) | PM §8 l.1000 vs §4 l.326 and §8 l.974 | M7 | LOW | An artifact without its `hash` is named `artifact-integrity-failed` by §8 l.1000, but the §4 CDDL requires the field, so the manifest fails validation, which l.974 makes `invalid-package`. Error code only; no bytes change. Interim: `invalid-package` (the schema check runs first, G29). | `package/manifest.nim` `decodeManifest`; test `[PKG-0258]` | settled at 6cac8335 (re-pin P7a): PM l.1096-1101 drops the bullet, so the interim is the text; PKG-0275 is stale |

## Tier 4 — runtime, Loader, CONFIG, CA

| ID | Report | Spec §§ | Milestones | Risk | Likely fix, interim choice | Code / test | Status |
|---|---|---|---|---|---|---|---|
| NX-03 | claude-spec-comments-2 | CA §3, §3.1, §5, §8, §9, §9.1; RUNTIME §4.1, §4.3, §9; TRANSPORT §8.1 | M3, M4 | HIGH | Additive: P. Core rule: whether each call is an authorization decision point. Either per-call evaluation is added on the call path, or the CA `call` action is dropped. Call audit and evidence records change either way. | `runtime/callaudit.nim`, `engine.captureOf` (I85); suite `run.audit` in `tests/test_audit.nim` | changed in 6a4dfa28: every call is an authorization point; cached decisions allowed (G52) |
| AP-1 (G54) | claude-spec-comments | RUNTIME l.164 | M3 | LOW | Answered. | — | resolved in 6a4dfa28 |
| AP-2 (G57) | claude-spec-comments | RUNTIME l.3060 | M4 | LOW | Answered. | — | resolved in 6a4dfa28 |
| AP-4 (G60) | claude-spec-comments | RUNTIME §13.3/13.4 | M3 | LOW | Answered. | — | resolved in 6a4dfa28 |
| AP-5 (G50) | claude-spec-comments | CA l.1049 | M4 | LOW | Answered. | `runtime/evidence.nim` `checkSide` (I85); suite `run.evidence` | changed in 6a4dfa28: empty sides omitted |
| AP-8 | claude-spec-comments | RUNTIME §4.2 | M3,M8 | LOW | Answered. | — | resolved in 6a4dfa28 |
| C-09 | claude-spec-comments | CA §2 vs RUNTIME §9 | M4,M6 | MED | Policy rule. =s | — | declined in 6a4dfa28 (corrected 2026-11-17, step 5-0: `claude-spec-comments-3.md` Appendix B lists it as declined; no definition of "resolve" for an address owned by another Runtime was added, while historical addresses were, CA l.77-80); remarked as NF-06 in `claude-spec-comments-2.md`, "Remarks on the responses" (logos-lips `68628d95`; review item E5); interim: G81 (a) narrowed (owner, B5, 2026-11-17), Tier 5 step 5-7a |
| CA-01 | claude-spec-comments | CA §3.3, §8 | M4 | MED | Rule. | — | resolved in 6a4dfa28; =s (G46) |
| CA-02 | claude-spec-comments | CA §2 | M4 | MED | Possible new field on `evaluate`. | `authority/facts.nim`, `policy.nim` (I84); suite `cap.evaluate` in `tests/test_authority.nim` | changed in 6a4dfa28: protected attribute integration (G47) |
| CA-03 | claude-spec-comments | CA §3.1 | M4 | MED | OPEN; removing it changes a CA schema; tied to HC-02. | `authority/scopes.nim`, `core.nim` (the publisher is the consumer; I84); suites `cap.scopes`, `cap.evaluate` | changed in 6a4dfa28: `publish-event` enforced at publish and delivery (G49) |
| CA-04 | claude-spec-comments | CA §9.1 | M4 | MED | Array order is bytes, but CA l.110-115 already points to our choice. | — | resolved in 6a4dfa28; =s |
| CA-05 | claude-spec-comments | CA §6, §9 | M4 | MED | Ordering and cursors. | `authority/cursor.nim`, `audit.nim` (I84); suites `cap.list`, `cap.audit` | changed in 6a4dfa28: live `list_grants` continuation, timestamp-ordered audit (G51) |
| CA-06 | claude-spec-comments | CA §9 | M3,M4 | MED | Which `decision_id`. | `runtime/dcache.nim`, `engine.decide`, `engine.captureOf` (I85); suites `run.authority` in `tests/test_runtime_authority.nim` and `run.audit` in `tests/test_audit.nim` | changed in 6a4dfa28: the actual call decision (G52) |
| CA-07 | claude-spec-comments | CA §9.1 | M4 | MED | Additive method. | `host.exportCallEvidence` (I85, in-process); suite `run.host-api` in `tests/test_host_authority.nim` | resolved in 6a4dfa28; =s (G115) |
| EC-01 | claude-spec-comments | RUNTIME §9.3 | M3 | MED | Error code. | — | resolved in 6a4dfa28: precondition table; remarked in `claude-spec-comments.md`, "Remarks on the response" (logos-lips `68628d95`; review item E5) |
| EC-02 | claude-spec-comments | RUNTIME §9.1/§9.3; CONFIG §3 | M3,M4 | MED | Error code. | — | resolved in 6a4dfa28: precondition table; remarked in `claude-spec-comments.md`, "Remarks on the response" (logos-lips `68628d95`; review item E5) |
| EC-03 | claude-spec-comments | RUNTIME §9.3 | M3 | MED | Error code. | — | resolved in 6a4dfa28: precondition table; remarked in `claude-spec-comments.md`, "Remarks on the response" (logos-lips `68628d95`; review item E5) |
| EC-04 | claude-spec-comments | CONFIG §8; RUNTIME §9.3 | M4 | MED | Error code; a failure arm would change the Runtime Control root. | — | resolved in 6a4dfa28: CONFIG table with VERSION_MISMATCH and TRANSPORT_ERROR (G21); remarked in `claude-spec-comments.md`, "Remarks on the response" (logos-lips `68628d95`; review item E5) |
| EC-07 | claude-spec-comments | RUNTIME Sys. Svc Availability | M3,M4 | MED | Error code. | — | resolved in 6a4dfa28: precondition table |
| EC-08 | claude-spec-comments | INTERFACE §5.2 | M3,M6 | MED | Error code. | `abi/checks.nim` (I66); suites `ifc.abi-*` in `sdk/tests/test_abi.nim` | changed in 6a4dfa28 (review 2026-11-11, item A4): VERSION_MISMATCH only for an unsupported version or extent; a null vtable, state or required operation is MODULE_ERROR (INTERFACE l.3819-3820); G25 superseded; done in `abi/checks.nim` (I66) |
| EC-10 | claude-spec-comments | RUNTIME §9.3 | M3,M4,M6 | MED | Free text becomes an enum → Runtime Control root changes. | — | changed in 6a4dfa28: open failure codes with defined lists (G27) |
| EC-11 | claude-spec-comments | RUNTIME §13.3/§13.4 | M3 | MED | Error code. (For all EC items: allocating *new* codes instead would cause the common-schema ripple.) | — | resolved in 6a4dfa28 |
| HC-08 | human-spec-comments | INTERFACE Invariance; RUNTIME §12; CONFIG §1/§6 | M3,M8 | MED | Affects our methods that take host paths (G99). | — | resolved in 6a4dfa28 by spec text (no reply; review 2026-11-11, item E1): a path grants no access in another realization (RUNTIME l.3910); co-location gives no shared namespace, and a contract taking a path defines whose namespace and the failure (l.3917-3920); G99 is decided per contract when the payload modules are ported (re-decided 2026-11-11, review item A9); `claude-spec-comments-3.md` Appendix C |
| HC-09 | human-spec-comments | CA §9; RUNTIME | M3,M4 | MED | Additive. | — | resolved in 6a4dfa28 by spec text (no reply; review 2026-11-11, item E1): no Core logging facility; optional diagnostic logging through ordinary module contracts and deployment integration (BCP l.550-552); `claude-spec-comments-3.md` Appendix C |
| HC-12 | human-spec-comments | RUNTIME §9.2/§9.3 | M3 | MED | Field (changes the Runtime Control root). | — | resolved in 6a4dfa28 by spec text (no reply; review 2026-11-11, item E1): `create_module_request` carries only `request_key` and `module` (RUNTIME l.2233-2236), the key is idempotency only (l.3627); `claude-spec-comments-3.md` Appendix C |
| HC-13 | human-spec-comments | CA §5/§8; RUNTIME §4.3/§9 | M4 | MED | Pending-decision state. | — | resolved in 6a4dfa28 by spec text (no reply; review 2026-11-11, item E1): each call is an authorization point (RUNTIME l.1732-1735); a denial is final and approval workflows are ordinary module contracts (l.741-743); `claude-spec-comments-3.md` Appendix C |
| NA-02 | claude-spec-comments-2 | CA §8, §9; RUNTIME §2.4 | M4 | LOW | Additive: Y. Pending-approval event; approver role. | — | resolved in 6a4dfa28 (declined) |
| NA-03 | claude-spec-comments-2 | RUNTIME §9.3 | M3 | LOW | Additive: Y. Always set `expires_at`. | `runtime/routes.nim`, `engine.establish`, `engine.renew` (I85; G218); suite `run.authority` | resolved in 6a4dfa28 |
| NA-04 | claude-spec-comments-2 | RUNTIME §9.3 | M3, M4 | MED | Additive: N. `request_key` retains only successful results. | — | resolved in 6a4dfa28: use the spec's replay rule; remarked in `claude-spec-comments-2.md`, "Remarks on the responses" (logos-lips `68628d95`; review item E5); interim decided by the owner (decision 12, 2026-11-13) and built in Tier 4b step 4b-2a (I90, G255): a replay returns the retained record without `invocation`, and the consumer renews |
| NA-05 | claude-spec-comments-2 | CA §6, §9 | M4 | LOW | Additive: Y. `issuer`, `decision_id` on grants. | `authority/core.nim` (I84); suite `cap.grants` | resolved in 6a4dfa28: `issuer` added |
| NA-07 | claude-spec-comments-2 | CA §8; RUNTIME §4.4, §9.3 | M3, M4 | MED | Additive: N. Eager re-evaluation of live routes on policy change. | `engine.notice`, `runtime/dcache.nim`, `engine.reauthRoutes` (I85, G216); suite `run.authority` | resolved in 6a4dfa28: re-evaluation at admission; how a route is re-authorized is G216 (TF-33) |
| NA-08 | claude-spec-comments-2 | CA §3, §5, §9 | M4 | LOW | Additive: Y. Unique `decision_id` (random 128-bit ids satisfy it now). | `authority/ids.nim` (I84); suite `cap.ids` | resolved in 6a4dfa28 |
| NA-09 | claude-spec-comments-2 | RUNTIME §7.5; CA §5, §6; BCP §2 | M3, M4 | MED | Additive: Y. Optional `on_behalf_of`; the specs defer delegation by design. | — | resolved in 6a4dfa28 (declined) |
| NA-10 | claude-spec-comments-2 | CA §9, §9.1 | M4 | LOW | Additive: Y. Redacted scope form. | — | resolved in 6a4dfa28 (declined) |
| NA-11 | claude-spec-comments-2 | RUNTIME §9, §10.1; CA §1, §8 | M4 | MED | Additive: N. Bootstrap versus CA precedence rule. | `engine.derivedRule`, `engine.checkBinding` (I85); suite `run.authority` | resolved in 6a4dfa28 |
| NC-02 | claude-spec-comments-2 | CONFIG §4; RUNTIME §9.3 | M4 | MED | Additive: P. Package-default acceptance MAY→MUST; reset action; refusal code. | — | resolved in 6a4dfa28: NOT_READY keeps intent (gap G162) |
| NE-06 | claude-spec-comments-2 | RUNTIME §3.4, §9.3, §10.2 | M3 | MED | Additive: N. One ordering rule within `stopping`. | — | resolved in 6a4dfa28 (declined; review item E6): delivery of an event published while stopping is not guaranteed (RUNTIME l.1239-1241) |
| NI-02 | claude-spec-comments-2 | RUNTIME §9.3, §2.4, §10.1; CA §3.1 | M3, M4, M6 | MED | Additive: N. Provider id bound to the instance for its whole life, so it must be persisted. | `runtime/store.nim`, `engine.restore` (I82); suite `run.persist` in `tests/test_persist.nim` | resolved in 6a4dfa28 |
| NI-03 | claude-spec-comments-2 | RUNTIME Term., §9.3; CONFIG §3; CA §6 | M3, M4 | MED | Additive: N. Persist both ids in every profile; define what happens to records that name a lost identity. | `runtime/store.nim`, `engine.load` (I82, G192); `tests/test_persist.nim`, `tests/test_host.nim` | resolved in 6a4dfa28 |
| NI-05 | claude-spec-comments-2 | RUNTIME §9.3 | M3 | MED | Additive: N. `instance` becomes mandatory on events and the stop response; ambiguity error code. | — | changed in 6a4dfa28: exactly one of `instance` or `provider` |
| NI-07 | claude-spec-comments-2 | CA §6; RUNTIME §9.3 | M3, M4 | MED | Additive: P. New `orphaned` grant status (the closed enum grows) or a stable-selector target. | — | resolved in 6a4dfa28 (declined) |
| NL-06 | claude-spec-comments-2 | RUNTIME §3.4, §9.3 | M3, M4 | MED | Additive: N. `error` persists until an explicit start, recover or stop; align `start_module`. | — | resolved in 6a4dfa28 |
| NL-10 | claude-spec-comments-2 | RUNTIME §10.1, §9.3 | M3, M4 | LOW | Additive: Y. MUST resume retained intent (matches the plan's decision D24); `restart_module`. | `engine.recover`, `engine.bootstrap` (I82, the engine half of D24); `tests/test_persist.nim` | resolved in 6a4dfa28 |
| NL-11 | claude-spec-comments-2 | CONFIG §8; RUNTIME §9.1 | M4 | MED | Additive: N. Mandatory deadline for `apply_configuration`. | — | resolved in 6a4dfa28: mandatory application deadline (G61) |
| NO-01 | claude-spec-comments-2 | RUNTIME §9.3 | M3, M6 | LOW | Additive: Y. Cursors on list methods. | `runtime/inventory.nim`, `runtime/observe.nim`, `engine.listModules`, `engine.listRoutes` (I86; G161, G226); suites `run.rc: list_modules`, `run.rc: list_routes` in `tests/test_observe.nim` and `tests/test_observe_ca.nim` | resolved in 6a4dfa28 |
| NO-02 | claude-spec-comments-2 | RUNTIME §9.3 | M3, M6 | MED | Additive: P. New fields and events (Y); `instance` mandatory (N). | `runtime/rcevents.nim`, `engine.observedRc`, `engine.hintRc`, `engine.routeEndedRc` (I86 part 7b; G178, G225, G226); suites `run.rc: the events`, `run.rc: inventory_changed` in `tests/test_rcevents.nim` and `tests/test_rcevents_ca.nim` | resolved in 6a4dfa28: `inventory_changed` hint |
| NO-04 | claude-spec-comments-2 | RUNTIME §9.3 | M3 | LOW | Additive: Y. `describe_runtime`. | — | resolved in 6a4dfa28 (declined) |
| NO-05 | claude-spec-comments-2 | RUNTIME §9.3 l.2243 | M3, M4 | MED | Additive: N. Initial permission-settings state. | `engine.permissionSettings` (I86; the constant form of direct mode, G229); suite `run.rc: permission settings in direct mode` in `tests/test_observe.nim`; with a profile, `runtime/settings.nim` and `engine.createInst` (I93; G110, G281), suite `run.permissions: settings` in `tests/test_permissions.nim` | resolved in 6a4dfa28 |
| NO-06 | claude-spec-comments-2 | RUNTIME §9.3, §10.1 | M4 | MED | Additive: N. Effect of widening a running instance's permissions. | `engine.profiledSettings`, `engine.settleSettings` (I93; reconciliation by stop and re-realize, G281); suite `run.permissions: reconciliation` in `tests/test_permissions.nim` | resolved in 6a4dfa28 |
| NO-07 | claude-spec-comments-2 | CA §3.3; RUNTIME §9.3 | M3, M4 | MED | Additive: N. Table mapping lifecycle methods to CA actions; `load`/`unload` may be dropped. | `runtime/authscopes.nim`, `engine.execute` (I85); suite `run.authority` | resolved in 6a4dfa28: CA actions `start` and `stop` |
| NR-04 | claude-spec-comments-2 | RUNTIME §9.3; INTERFACE §5.2 | M3, M6 | MED | Additive: P. Drop `continuations` from the module-facing response (N) or define a follow-up call (Y). | — | resolved in 6a4dfa28; remarked in `claude-spec-comments-2.md`, "Remarks on the responses" (logos-lips `68628d95`; review item E5); continuations on a `connect_remote` binding: interim G356, resolve or fail (owner, B7, 2026-11-17), Tier 5 step 5-7b |
| NX-01 | claude-spec-comments-2 | CA §8, §10; RUNTIME §7.3, §9.3; INTERFACE §2.5 | M3, M4 | MED | Additive: P. Likely: `grant_changed` carries only a revision and subscribers fetch the grant (N for the CA contract). Alternatives: the Runtime filters by target (Y), or a provider admission hook plus targeted publish (Y, new ABI). | `authority/provider.nim` `watch_changes` (I84); `engine.subscribe` refuses ordinary subscriptions to the notices (I85); suites `cap.watch`, `run.authority` | changed in 6a4dfa28: `watch_changes`, restricted subscriptions (G82) |
| NX-06 | claude-spec-comments-2 | RUNTIME §9.3 | M3 | LOW | Additive: Y. Content rule for `reason`; Runtime MAY withhold module text. | — | resolved in 6a4dfa28 |
| RT-02 | claude-spec-comments | RUNTIME §9, §10.2 | M3,M4 | MED | Authority basis for engine calls. =s | — | resolved in 6a4dfa28; =s (G48) |
| RT-03 | claude-spec-comments | RUNTIME §1.3 | M4 | LOW | A name. | — | changed in 6a4dfa28: no canonical name; `logos_` reserved (G53); the reference orchestration module is `lcn_orchestrator`, which the host names (I94) |
| SO-03 | claude-spec-comments | RUNTIME §3.6/§3.7/§8/§9.3/§10.1/§13.3; PM; CONFIG §4; CA §9.1 | M4,M6,M9 | MED | Config file format. | — | resolved in 6a4dfa28 (declined; review item E6): encodings stay deployment-defined, and BCP l.359 now requires the deployment to document accepted representations, provisioning, validation and when replacement or revocation takes effect |
| SO-04 | claude-spec-comments | RUNTIME §9; CA §1/§6 | M4 | MED | Policy format. | — | resolved in 6a4dfa28 (declined; review item E6): no policy language; BCP l.360 now requires the deployment to document its policy input format and the permissions its bootstrap and system-service integrations need |
| SO-06 | claude-spec-comments | BCP §2; SECURITY §13/§14; CA §10 | M4,M6 | MED | HIGH if the CA gains a human principal. | — | resolved in 6a4dfa28: no human principal in the CA |

## Tier 5 — blocked or later milestones

| ID | Report | Spec §§ | Milestones | Risk | Likely fix, interim choice | Code / test | Status |
|---|---|---|---|---|---|---|---|
| NR-01 | claude-spec-comments-2 | TRANSPORT §3.1 l.422, §8.4; RUNTIME §9.3 | M6, M11, M12 | HIGH | Additive: Y. New provider-initiated or relayed carrier and address kind; reverses "caller opens the connection" for that profile only. Existing tls-tcp code is untouched. | — | resolved in 6a4dfa28 (declined) |
| AP-3 (G26) | claude-spec-comments | RUNTIME l.433 | M6 | LOW | Answered. | — | resolved in 6a4dfa28 |
| AP-6 (G83) | claude-spec-comments | RUNTIME l.35-38 | M6 | LOW | Answered. | — | resolved in 6a4dfa28 |
| C-03 | claude-spec-comments | INTERFACE Abs/§3/§3.8/§3.9 vs BCP §6.1 | M10 | LOW | Wording about conformance classes; decides whether M10 is mandatory. | — | resolved in 6a4dfa28: mapping conformance needs both directions (G139) |
| EC-09 | claude-spec-comments | RUNTIME §9.3 l.2991-3017 | M6 | MED | Error code. | — | resolved in 6a4dfa28 |
| NP-13 | claude-spec-comments-2 | PM §4.5 | M11 | MED | Additive: P. Per-variant provenance. | — | open (not answered) |
| NR-02 | claude-spec-comments-2 | RUNTIME §9.3; CA §3.4 | M6 | LOW | Additive: Y. Pairing bundle plus provisioning method (large, but new). | — | resolved in 6a4dfa28 (declined) |
| NR-03 | claude-spec-comments-2 | RUNTIME §9.3 | M6 | LOW | Additive: Y. Facade set/remove methods. | — | resolved in 6a4dfa28 (declined) |
| NR-05 | claude-spec-comments-2 | RUNTIME §9.3; TRANSPORT §3.2 | M6 | MED | Additive: N. Define "remote runtime disconnect". | — | resolved in 6a4dfa28 |
| NR-07 | claude-spec-comments-2 | TRANSPORT §8.4.1-2 | M6, M11 | LOW | Additive: Y. TCP keepalive / QUIC PING; no envelope change. | — | resolved in 6a4dfa28 (declined; review item E6): no keepalive; facade readiness needs fresh evidence (RUNTIME l.3764-3765) and callers bound calls with a timeout (INTERFACE l.2059) |
| NR-09 | claude-spec-comments-2 | RUNTIME §9.3; TRANSPORT §8.4.1 | M6 | MED | Additive: P. Provider's clock governs expiry, or a relative `expires_in_ms`. | — | resolved in 6a4dfa28 |
| NR-10 | claude-spec-comments-2 | TRANSPORT §8.4.1 | M6 | LOW | Additive: Y. Clarify SPKI pinning, no host-name check, SNI only. | — | resolved in 6a4dfa28 |
| NS-03 | claude-spec-comments-2 | SECURITY §11; BCP §5.4 | M9, M12 | LOW | Additive: Y. Checklist items. | — | resolved in 6a4dfa28 |
| PM-12 | claude-spec-comments | PM §4.5 | M11 | MED | Profile. | — | changed in 6a4dfa28: spec DSSE SLH-DSA profile (G94) |
| PM-13 | claude-spec-comments | PM §4.5/§14 | M11 | MED | Error mapping. | — | changed in 6a4dfa28 (review 2026-11-11, item A5): an absent required provenance locator is `invalid-package`, only retrieval failure is `package-unavailable` (PM l.1487-1488); G113's missing-locator mapping changes; not built (Tier 5) |
| PM-14 | claude-spec-comments | PM §4.5 | M11 | MED | Rule. | — | changed in 6a4dfa28: direct Nix root is `unsupported-source` (G114) |
| RT-01 | claude-spec-comments | RUNTIME Term/§9/§9.3; BCP §2/§5.1/§7 | M6,M9 | **HIGH** | A local activation profile would replace the logosctl design (D13). cl l.441-452 | — | resolved in 6a4dfa28: activation deployment-defined; D13 re-decided 2026-11-10: a persistent logosctl module behind an owner-only socket |
| SO-08 | claude-spec-comments | SECURITY §13 etc. | M9 | LOW | Additive. | — | changed in 6a4dfa28: build mode alone must not enable development trust; D27 re-decided 2026-11-10: a protected-configuration switch |
