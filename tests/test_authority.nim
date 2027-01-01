## The Capability Authority (step 8a; DECISIONS I84, G205-G207): scopes,
## policy, evaluate, ids, grants, lists, audit, notification, persistence and
## watches on the CA thread, and the provider module through a stand-in
## Runtime (`support/cafake.nim`). No engine and no dlopen: the engine suite
## is `test_authority_module`.

import
  std/[
    algorithm, atomics, math, monotimes, os, random, sequtils, sets, strutils, tables,
    times,
  ]
when defined(windows):
  from ../src/logos_core/transport/io/sock import winProtectPath
import unittest2
import logos_sdk_common/testing/repopaths
import logos_sdk_common/cbor
import
  ../src/logos_core/authority/
    [audit, core, cursor, ids, persist, policy, policy_types, state_types, writer]
import logos_sdk_common/iface/accept
import logos_sdk_common/commitment
import logos_sdk_common/iface/names
from ../src/logos_core/runtime/authscopes import evaluateRequest
from ../src/logos_core/runtime/authz import AuthzAction, AuthzRequest
from ../src/logos_core/runtime/forwarded import admissionConsumerId
from ../src/logos_core/durable import noteDiskForTests, notedDiskForTests
from logos_sdk_common/contracts/rc_types import
  rcDocuments, LogosNSRuntimeControlExecutionSelectionImplementationChoice,
  LogosNSRuntimeControlExecutionSelectionImplementationChoiceKind,
  LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicMap,
  LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicPlacementChoice,
  LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicPlacementChoiceKind,
  LogosNSRuntimeControlExecutionSelectionPackageMap,
  LogosNSRuntimeControlExecutionSelectionSignerMap
import
  ../src/logos_core/testing/[authfixture, slowdown],
  ./support/[cafake, permfixture, powercut],
  logos_sdk/testing/kitbuild

let
  repo = repoRoot(1)
  work = scratchBase(repo / "build") / "authority" / kitVariant
removeDir(work)
createDir(work)

var dirs = 0

proc freshDir(): string =
  inc dirs
  work / ("a" & $dirs)

# Response helpers ---------------------------------------------------------------------

proc decisionOf(r: EvaluateResponse): Decision =
  doAssert r.kind == LogosNSCapabilityAuthorityEvaluateResponseKind.Map_decision,
    "not a decision"
  r.arm_Map_decision.decision

proc errorOf(r: EvaluateResponse): CaCode =
  doAssert r.kind == LogosNSCapabilityAuthorityEvaluateResponseKind.Map_error,
    "not an error"
  r.arm_Map_error.error.code.kind

func allowed(d: Decision): bool =
  d.result.kind == LogosNSCapabilityAuthorityDecisionResultKind.Allow

func denialOf(d: Decision): DenialKind =
  d.denial.get.code.kind

proc grantOf(r: IssueGrantResponse): Grant =
  doAssert r.kind == LogosNSCapabilityAuthorityIssueGrantResponseKind.Map_grant, $r.kind
  r.arm_Map_grant.grant

proc issueErrorOf(r: IssueGrantResponse): CaCode =
  doAssert r.kind == LogosNSCapabilityAuthorityIssueGrantResponseKind.Map_error, $r.kind
  r.arm_Map_error.error.code.kind

proc issueDenialOf(r: IssueGrantResponse): DenialKind =
  doAssert r.kind == LogosNSCapabilityAuthorityIssueGrantResponseKind.Map_denial,
    $r.kind
  r.arm_Map_denial.denial.code.kind

proc grantOf(r: RevokeGrantResponse): Grant =
  doAssert r.kind == LogosNSCapabilityAuthorityRevokeGrantResponseKind.Map_grant,
    $r.kind
  r.arm_Map_grant.grant

proc revokeErrorOf(r: RevokeGrantResponse): CaCode =
  doAssert r.kind == LogosNSCapabilityAuthorityRevokeGrantResponseKind.Map_error,
    $r.kind
  r.arm_Map_error.error.code.kind

proc grantOf(r: GetGrantResponse): Grant =
  doAssert r.kind == LogosNSCapabilityAuthorityGetGrantResponseKind.Map_grant, $r.kind
  r.arm_Map_grant.grant

proc getErrorOf(r: GetGrantResponse): CaCode =
  doAssert r.kind == LogosNSCapabilityAuthorityGetGrantResponseKind.Map_error, $r.kind
  r.arm_Map_error.error.code.kind

proc listOf(
    r: ListGrantsResponse
): LogosNSCapabilityAuthorityListGrantsResponseARMapGrantsMap =
  doAssert r.kind == LogosNSCapabilityAuthorityListGrantsResponseKind.Map_grants,
    $r.kind
  r.arm_Map_grants

proc listErrorOf(r: ListGrantsResponse): LogosNSCapabilityAuthorityError =
  doAssert r.kind == LogosNSCapabilityAuthorityListGrantsResponseKind.Map_error, $r.kind
  r.arm_Map_error.error

proc recordsOf(r: QueryAuditResponse): seq[AuditRecord] =
  doAssert r.kind == LogosNSCapabilityAuthorityQueryAuditResponseKind.Map_records,
    $r.kind
  r.arm_Map_records.records

proc queryErrorOf(r: QueryAuditResponse): CaCode =
  doAssert r.kind == LogosNSCapabilityAuthorityQueryAuditResponseKind.Map_error, $r.kind
  r.arm_Map_error.error.code.kind

proc same[T](a, b: T): bool =
  ## Equality by det-CBOR: the generated choice types have no `==`.
  when T is seq:
    if a.len != b.len:
      return false
    for i in 0 ..< a.len:
      if not same(a[i], b[i]):
        return false
    true
  else:
    encodeCbor(toCbor(a)) == encodeCbor(toCbor(b))

func statusKind(g: Grant): GrantStatusKind =
  g.status.kind

# Instances from a package ----------------------------------------------------------------

let hostedImpl = LogosNSRuntimeControlExecutionSelectionImplementationChoice(
  kind: LogosNSRuntimeControlExecutionSelectionImplementationChoiceKind.Hosted_dynamic,
  arm_Hosted_dynamic: LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicMap(
    placement: LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicPlacementChoice(
      kind:
        LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicPlacementChoiceKind.Process
    )
  ),
)
proc pkgFacts(
    module = "pkg_mod",
    pkg = "pkg.one",
    ver = "1.0.0",
    sig = Opt.none(seq[byte]),
    impl = hostedImpl,
): InstanceFacts =
  ## A hosted instance started from a package, signed by `sig` when that is known.
  var sel = ExecutionSelection(
    implementation: impl,
    package: Opt.some(
      LogosNSRuntimeControlExecutionSelectionPackageMap(package: pkg, version: ver)
    ),
  )
  if sig.isSome:
    sel.signer =
      Opt.some(LogosNSRuntimeControlExecutionSelectionSignerMap(public_key: sig.get))
  InstanceFacts(module: module, selection: Opt.some(sel))

# Common policies -----------------------------------------------------------------------

const
  M1 = 10'u8 ## the method root alpha may call
  M2 = 11'u8 ## a method root nobody may call

proc alphaCalls(): LcnApRule =
  ## alpha may call M1 on the test contract through any provider.
  allowRule(
    subject(modules = @["alpha"]),
    @[
      paPattern(
        @[LcnApActionKind.Call],
        exact = testContract(),
        access = Opt.some(LcnApAccess(methods: decls(@[declRoot(root(M1))]))),
      )
    ],
  )

proc everythingFor(mods: seq[string]): seq[LcnApRule] =
  ## The grant rules a test needs: beta issues anything on the test contract
  ## to anyone, revokes and inspects what it issued; everyone inspects grants
  ## targeting itself and its own audit.
  @[
    issueRule(
      subject(modules = mods),
      targetSubject(anyone()),
      @[
        paPattern(
          @[
            LcnApActionKind.Call, LcnApActionKind.Discover,
            LcnApActionKind.Establish_route, LcnApActionKind.Subscribe_event,
          ],
          exact = testContract(),
        ),
        mePattern(anyone(), @[LcnApModuleExecutionActionsLIChoiceKind.Start]),
      ],
    ),
    revokeRule(subject(modules = mods), targetIssued()),
    inspectRule(
      anyone(), grants = Opt.some(targetSelf()), audit = Opt.some(targetSelf())
    ),
  ]

type Env = object
  dir: string
  facts: SharedFacts
  clock: Clock
  sink: ChannelSink
  profile: ProfileSource
  a: Authority

proc open(
    policy: seq[byte],
    limits = AuthorityLimits(),
    dir = "",
    facts: SharedFacts = nil,
    profile: ProfileSource = nil,
    enrolled: seq[string] = @[],
    runtimeId = Rt,
): Env =
  result.dir =
    if dir.len > 0:
      dir
    else:
      freshDir()
  result.facts =
    if facts == nil:
      fakeFacts()
    else:
      facts
  result.clock = newTestClock()
  result.sink = newChannelSink()
  result.profile = profile
  result.a = openTest(
    result.dir,
    policy,
    result.facts,
    result.clock,
    result.sink.sink,
    limits,
    runtimeId = runtimeId,
    profile = profile,
    enrolled = enrolled,
  )

proc close(e: var Env) =
  closeAuthority(e.a)
  freeChannelSink(e.sink)
  freeClock(e.clock)
  freeSharedFacts(e.facts)

proc reopen(e: var Env, policy: seq[byte], limits = AuthorityLimits()) =
  closeAuthority(e.a)
  e.a =
    openTest(e.dir, policy, e.facts, e.clock, e.sink.sink, limits, profile = e.profile)

proc now(e: Env): uint64 =
  uint64(e.clock.wallMs)

proc issue(
    e: Env, issuer, target: string, scopes: seq[Scope], expiresAt = Opt.none(uint64)
): IssueGrantResponse =
  e.a.issueGrant(
    moduleCaller(issuer),
    IssueGrantRequest(
      consumer: address(issuer),
      target: address(target),
      scopes: scopes,
      expires_at: expiresAt,
    ),
  )

proc revoke(
    e: Env, caller, gid: string, reason = Opt.none(string)
): RevokeGrantResponse =
  e.a.revokeGrant(
    moduleCaller(caller),
    RevokeGrantRequest(consumer: address(caller), grant_id: gid, reason: reason),
  )

proc get(e: Env, caller, gid: string): GetGrantResponse =
  e.a.getGrant(
    moduleCaller(caller), GetGrantRequest(consumer: address(caller), grant_id: gid)
  )

proc query(e: Env, caller: string, q = QueryAuditRequest()): seq[AuditRecord] =
  var r = q
  r.consumer = address(caller)
  recordsOf(e.a.queryAudit(moduleCaller(caller), r))

proc evaluate(e: Env, consumer: string, scopes: seq[Scope]): EvaluateResponse =
  e.a.evaluate(systemCaller(), evalRequest(consumer, scopes))

proc callM1(provider = "p-a"): Scope =
  callScope(root(M1), provider = provider)

proc auditAll(e: Env): seq[AuditRecord] =
  ## Every record, through a second authority-wide inspector.
  e.query("m-c")

proc rcModules(n: int): seq[Scope] =
  ## A runtime-control scope valid in every other respect: one method and a
  ## sorted `modules` list of `n` 64-character names, 66 encoded bytes each.
  var mods = newSeqOfCap[string](n)
  for i in 0 ..< n:
    mods.add "m" & align($i, 63, '0')
  @[
    toScope(
      RuntimeControlScope(
        runtime: Rt,
        contract: rcContract(),
        methods: Opt.some(@[rcContractInfo().methods.getOrDefault("stop_module")]),
        modules: Opt.some(mods),
      )
    )
  ]

proc scopesSize(s: seq[Scope]): int =
  ## The deterministic-CBOR length of a `scopes` array.
  var items: seq[CborValue]
  for x in s:
    items.add toCbor(x)
  encodeCbor(cborArray(items)).len

proc overMaxScopes(): seq[Scope] =
  ## The shortest such array over `MaxScopesBytes` (CA l.1199): past 23
  ## elements the list's head is 3 bytes, against 1 for one element.
  let n = (MaxScopesBytes - (scopesSize(rcModules(1)) - 67 + 3)) div 66
  rcModules(n + 1)

# cap.scopes ---------------------------------------------------------------------------

suite "cap.scopes: form, locality and containment":
  test "[CAP-0022] [CAP-0023] [CAP-0024] [CAP-0025] an empty or unordered set array or a duplicate is invalid-request, and nothing is sorted":
    var e = open(policyBytes(@[alphaCalls()]))
    let empty = pa(@[], routes = Opt.some(@["r-1"]))
    check e.evaluate("m-a", @[empty]).errorOf == CaCode.Invalid_request
    let b = callScope(root(M1), provider = "p-b")
    let a = callScope(root(M1), provider = "p-a")
    var unordered = @[a, b]
    if isSet(unordered):
      unordered = @[b, a]
    let before = enc(unordered[0]) & enc(unordered[1])
    check validateScopes(unordered, Rt, 64, evaluating = false).error.code ==
      CaCode.Invalid_request
    check enc(unordered[0]) & enc(unordered[1]) == before
    var actions = pa(@[PaActionKind.Subscribe_event, PaActionKind.Call])
    check checkScope(actions).error.code == CaCode.Invalid_request
    let dupRoutes = pa(@[PaActionKind.Call], routes = Opt.some(@["r-1", "r-1"]))
    check checkScope(dupRoutes).error.code == CaCode.Invalid_request
    var canon = @[actions]
    canonicalOrder(canon)
    check checkScopeSet(canon).isOk
    e.close()

  test "[CAP-0016] [CAP-0017] [CAP-0020] [CAP-0286] [CAP-0287] containment":
    let broad = pa(
      @[PaActionKind.Call, PaActionKind.Subscribe_event],
      routes = Opt.none(seq[string]),
      access = access(methods = Opt.some(@[root(1), root(2)])),
    )
    let narrow = pa(
      @[PaActionKind.Call],
      routes = Opt.some(@["r-1"]),
      access = access(methods = Opt.some(@[root(1)])),
    )
    check covers(broad, narrow, Rt)
    check not covers(narrow, broad, Rt)
    # equal identities: another contract is never covered
    check not covers(broad, pa(@[PaActionKind.Call], contract = testContract(2)), Rt)
    # a broader access needs a narrower one
    check not covers(broad, pa(@[PaActionKind.Call]), Rt)
    # an absent broader list is unconstrained; an empty one permits none
    let noMethods =
      pa(@[PaActionKind.Call], access = access(methods = Opt.some(newSeq[seq[byte]]())))
    let events =
      pa(@[PaActionKind.Call], access = access(subscribe = Opt.some(@[root(5)])))
    check covers(pa(@[PaActionKind.Call], access = access()), events, Rt)
    check not covers(noMethods, narrow, Rt)
    check covers(
      noMethods,
      pa(@[PaActionKind.Call], access = access(methods = Opt.some(newSeq[seq[byte]]()))),
      Rt,
    )
    # an absent optional identity is unconstrained, a present one must match
    check covers(meScope("alpha"), meScope("alpha", instance = Opt.some("m-a")), Rt)
    check not covers(meScope("alpha", instance = Opt.some("m-a")), meScope("alpha"), Rt)

  test "[CAP-0038] [CAP-0039] an omitted provider runtime id is the local one; a foreign one is unsupported and never matches":
    let local = pa(@[PaActionKind.Call], providers = Opt.some(@[providerAddr("p-a")]))
    let named = pa(
      @[PaActionKind.Call], providers = Opt.some(@[providerAddr("p-a", Opt.some(Rt))])
    )
    let foreign = pa(
      @[PaActionKind.Call],
      providers = Opt.some(@[providerAddr("p-a", Opt.some("rt-9"))]),
    )
    check covers(local, named, Rt)
    check covers(named, local, Rt)
    check not covers(local, foreign, Rt)
    check checkLocality(foreign, Rt).error.code == CaCode.Unsupported_scope

  test "[CAP-0054] [CAP-0056] [CAP-0509] [CAP-0510] [CAP-0511] [CAP-0512] [RUN-1224] [TXT-0385] Runtime Control: another contract is invalid-request, another runtime unsupported-scope; remote_trust_scope naming owning runtime is invalid-request":
    let other = toScope(RuntimeControlScope(runtime: Rt, contract: testContract()))
    check validateScopes(@[other], Rt, 64, false).error.code == CaCode.Invalid_request
    let remote = toScope(RuntimeControlScope(runtime: "rt-9", contract: rcContract()))
    check validateScopes(@[remote], Rt, 64, false).error.code == CaCode.Unsupported_scope
    let fine = toScope(RuntimeControlScope(runtime: Rt, contract: rcContract()))
    check validateScopes(@[fine], Rt, 64, false).isOk
    # [SPEC CA §3.4] `remote_trust_scope` is valid for a foreign runtime, and
    # `invalid-request` if it names the owning Runtime.
    let trustLocal = toScope(
      RemoteTrustScope(
        remote_runtime: Rt,
        profile: "logos.remote.tls-tcp",
        actions: @[RtAction(kind: RtActionKind.Provision)],
      )
    )
    check validateScopes(@[trustLocal], Rt, 64, true).error.code ==
      CaCode.Invalid_request
    check validateScopes(@[trustLocal], Rt, 64, false).error.code ==
      CaCode.Invalid_request
    let trustRemote = toScope(
      RemoteTrustScope(
        remote_runtime: "rt-9",
        profile: "logos.remote.tls-tcp",
        actions: @[RtAction(kind: RtActionKind.Provision)],
      )
    )
    check validateScopes(@[trustRemote], Rt, 64, true).isOk
    check validateScopes(@[trustRemote], Rt, 64, false).isOk
    var e = open(policyBytes(everythingFor(@["beta"])))
    check e.evaluate("m-b", @[trustLocal]).errorOf == CaCode.Invalid_request
    check e.issue("m-b", "m-a", @[trustLocal]).issueErrorOf == CaCode.Invalid_request
    check e.evaluate("m-b", @[trustRemote]).decisionOf.result.kind ==
      LogosNSCapabilityAuthorityDecisionResultKind.Deny
    e.close()

  test "[CAP-0059] [CAP-0060] [CAP-0061] module-execution shape rules":
    var s = ModuleExecutionScope(
      runtime: Rt, module: "alpha", actions: @[MeAction(kind: MeActionKind.Start)]
    )
    s.version = Opt.some("1")
    check checkShape(toScope(s)).error.code == CaCode.Invalid_request
    s.version = Opt.none(string)
    s.artifact = Opt.some("a")
    check checkShape(toScope(s)).error.code == CaCode.Invalid_request
    s.artifact = Opt.none(string)
    s.placements = Opt.some(@[Placement(kind: PlacementKind.Process)])
    check checkShape(toScope(s)).error.code == CaCode.Invalid_request
    s.modes = Opt.some(
      @[
        ExecMode(kind: ExecModeKind.Direct),
        ExecMode(kind: ExecModeKind.Local_transport),
      ]
    )
    check checkShape(toScope(s)).error.code == CaCode.Invalid_request
    s.modes = Opt.some(@[ExecMode(kind: ExecModeKind.Local_transport)])
    check checkShape(toScope(s)).isOk
    check validateScopes(@[meScope("alpha", runtimeId = "rt-9")], Rt, 64, false).error.code ==
      CaCode.Unsupported_scope

  test "[CAP-0060] [G272] [Track B] a sandbox start is allowed by a rule whose placements name sandbox, or that names none, and denied by one naming only process; a placements rule does not cover a start that names no placement":
    # The Runtime asks for a hosted start with `modes: [local-transport]` and
    # the one placement it selected (G272); a rule's `placements` must hold it
    # (CA l.320).
    proc startRule(
        placements: seq[LcnApModuleExecutionPlacementsLIChoiceKind]
    ): LcnApRule =
      var p = mePattern(
        subject(modules = @["alpha"]), @[LcnApModuleExecutionActionsLIChoiceKind.Start]
      )
      if placements.len > 0:
        p.arm_lcn_Ap_module_execution.modes = Opt.some(
          @[
            LcnApModuleExecutionModesLIChoice(
              kind: LcnApModuleExecutionModesLIChoiceKind.Local_transport
            )
          ]
        )
        var ps: seq[LcnApModuleExecutionPlacementsLIChoice]
        for k in placements:
          ps.add LcnApModuleExecutionPlacementsLIChoice(kind: k)
        sortSet(ps)
        p.arm_lcn_Ap_module_execution.placements = Opt.some(ps)
      allowRule(subject(modules = @["beta"]), @[p])

    proc startIn(placement: Opt[PlacementKind]): Scope =
      var s = ModuleExecutionScope(
        runtime: Rt, module: "alpha", actions: @[MeAction(kind: MeActionKind.Start)]
      )
      s.modes = Opt.some(@[ExecMode(kind: ExecModeKind.Local_transport)])
      if placement.isSome:
        s.placements = Opt.some(@[Placement(kind: placement.get)])
      toScope(s)

    type K = LcnApModuleExecutionPlacementsLIChoiceKind
    let
      sandboxStart = startIn(Opt.some(PlacementKind.Sandbox))
      processStart = startIn(Opt.some(PlacementKind.Process))
      noPlacement = startIn(Opt.none(PlacementKind))
    for (placements, sandboxAllowed, processAllowed, unplacedAllowed) in [
      (@[K.Sandbox], true, false, false),
      (@[K.Process, K.Sandbox], true, true, false),
      (@[K.Process], false, true, false),
      (newSeq[K](), true, true, true),
    ]:
      checkpoint("rule placements " & $placements)
      var e = open(policyBytes(@[startRule(placements)]))
      for (scope, want) in [
        (sandboxStart, sandboxAllowed),
        (processStart, processAllowed),
        (noPlacement, unplacedAllowed),
      ]:
        let d = e.evaluate("m-b", @[scope]).decisionOf
        check d.allowed == want
        if not want and not d.allowed:
          # The rule covers the start action, not with this placement: step 5
          # (CA l.788, l.792-793).
          check d.denialOf == DenialKind.Scope_denied
      e.close()

  test "[CAP-0096] [CAP-0097] [CAP-0288] one operation, one action, and a publisher backed by the consumer":
    var e = open(policyBytes(@[alphaCalls()]))
    let two = @[callM1(), callScope(root(M1), provider = "p-b")]
    var twoSorted = two
    sortSet(twoSorted)
    check e.evaluate("m-a", twoSorted).errorOf == CaCode.Invalid_request
    let twoActions = pa(
      @[PaActionKind.Call, PaActionKind.Discover],
      providers = Opt.some(@[providerAddr("p-a")]),
      routes = Opt.some(@["r-1"]),
      access = access(methods = Opt.some(@[root(M1)])),
    )
    check e.evaluate("m-a", @[twoActions]).errorOf == CaCode.Invalid_request
    let publish = pa(
      @[PaActionKind.Publish_event],
      providers = Opt.some(@[providerAddr("p-b")]),
      routes = Opt.some(@["r-1"]),
      access = access(publish = Opt.some(@[root(5)])),
    )
    check e.evaluate("m-a", @[publish]).errorOf == CaCode.Invalid_request
    e.close()

  test "[CAP-0435] [TXT-0398] a scopes array over 4,194,304 encoded bytes is invalid-request, for evaluate and issue_grant":
    let over = overMaxScopes()
    let under = rcModules(over[0].rc.modules.get.len - 1)
    check scopesSize(under) <= MaxScopesBytes and scopesSize(under) > MaxScopesBytes - 66
    check scopesSize(over) > MaxScopesBytes
    check validateScopes(under, Rt, 64, true).isOk
    check validateScopes(over, Rt, 64, true).error.code == CaCode.Invalid_request
    var e = open(
      policyBytes(
        @[
          allowRule(subject(modules = @["alpha"]), @[rcPattern()]),
          issueRule(
            subject(modules = @["beta"]), targetSubject(anyone()), @[rcPattern()]
          ),
        ]
      )
    )
    check e.evaluate("m-a", under).decisionOf.allowed
    check e.evaluate("m-a", over).errorOf == CaCode.Invalid_request
    check e.issue("m-b", "m-c", under).grantOf.scopes.len == 1
    check e.issue("m-b", "m-c", over).issueErrorOf == CaCode.Invalid_request
    e.close()

# cap.policy -----------------------------------------------------------------------------

suite "cap.policy: load, names and revisions":
  test "[IMPL] the documented example policy loads; non-canonical bytes and an unordered rule array are refused":
    let doc = readFile(repo / "docs" / "AUTHORITY-POLICY.md")
    let start = doc.find("```cbor-diag\n")
    check start >= 0
    let stop = doc.find("```", start + 12)
    let example = parseDiag(doc[start + 13 ..< stop]).expect("diagnostic notation")
    let bytes = encodeCbor(example)
    check loadPolicy(bytes).isOk
    var longer = @[0xB9'u8, 0x00, byte(example.entries.len)]
    longer.add bytes[1 .. ^1]
    check loadPolicy(longer).isErr
    var p = policyValue(@[alphaCalls(), inspectRule(anyone(), policyChanges = true)])
    if isSet(p.rules):
      p.rules = @[p.rules[1], p.rules[0]]
    check loadPolicy(encode(p).get).error.contains("not a set")

  test "[IMPL] the documented format is policy.cddl, verbatim":
    let doc = readFile(repo / "docs" / "AUTHORITY-POLICY.md")
    let start = doc.find("```cddl\n")
    check start >= 0
    let stop = doc.find("```", start + 8)
    let cddl = readFile(repo / "src" / "logos_core" / "authority" / "policy.cddl")
    check doc[start + 8 ..< stop] == cddl

  test "[CAP-0089] [CAP-0090] names resolve to the roots of the mirrored schemas; unknown or non-symbolic names are refused":
    let ca = acceptContractSet(
      caDocuments()[0], caDocuments()[1], caDocuments()[2], AcceptOptions(system: true)
    ).get
    check caContract().schema_root == @(ca.primary.root)
    let rc = acceptContractSet(
      rcDocuments()[0], rcDocuments()[1], rcDocuments()[2], AcceptOptions(system: true)
    ).get
    check rcContract().schema_root == @(rc.primary.root)
    var found = 0
    for m in ca.primary.model.methods:
      if bareMethodName(m.name, ca.primary.model.namespace) == "get_grant":
        inc found
        check caMethodRoot("get_grant") == @(declarationRoot(ca.primary.model, m))
    check found == 1
    let named = policyBytes(
      @[
        allowRule(
          anyone(),
          @[
            paPattern(
              @[LcnApActionKind.Call],
              contract = crCa,
              access = Opt.some(LcnApAccess(methods: decls(@[declName("get_grant")]))),
            )
          ],
        )
      ]
    )
    let p = loadPolicy(named).get
    check p.rules[0].allow[0].access.get.methods.get == @[caMethodRoot("get_grant")]
    let unknown = policyBytes(
      @[
        allowRule(
          anyone(),
          @[
            paPattern(
              @[LcnApActionKind.Call],
              contract = crCa,
              access =
                Opt.some(LcnApAccess(methods: decls(@[declName("no_such_method")]))),
            )
          ],
        )
      ]
    )
    check loadPolicy(unknown).isErr
    let exactNamed = policyBytes(
      @[
        allowRule(
          anyone(),
          @[
            paPattern(
              @[LcnApActionKind.Call],
              exact = testContract(),
              access = Opt.some(LcnApAccess(methods: decls(@[declName("get_grant")]))),
            )
          ],
        )
      ]
    )
    check loadPolicy(exactNamed).error.contains("symbolic")
    let rcNamed = policyBytes(
      @[allowRule(anyone(), @[rcPattern(methods = decls(@[declName("start_module")]))])]
    )
    check loadPolicy(rcNamed).get.rules[0].allow[0].methods.get ==
      @[rcMethodRoot("start_module")]

  test "[CAP-0248] [CAP-0356] [IMPL-DECISION G378] a rule naming grant_changed or policy_changed is refused at load; one naming evaluate loads":
    for (m, ev) in [
      (@[declName("evaluate")], newSeq[LcnApDecl]()),
      (newSeq[LcnApDecl](), @[declName("grant_changed")]),
      (newSeq[LcnApDecl](), @[declName("policy_changed_event")]),
    ]:
      var acc = LcnApAccess()
      if m.len > 0:
        acc.methods = decls(m)
      if ev.len > 0:
        acc.subscribe_events = decls(ev)
      let bytes = policyBytes(
        @[
          allowRule(
            anyone(),
            @[
              paPattern(
                @[LcnApActionKind.Call], contract = crCa, access = Opt.some(acc)
              )
            ],
          )
        ]
      )
      if m.len > 0:
        check loadPolicy(bytes).get.rules[0].allow[0].access.get.methods.get ==
          @[caMethodRoot("evaluate")]
      else:
        check loadPolicy(bytes).error.contains("restricted")
    let rcRestricted = policyBytes(
      @[
        allowRule(
          anyone(),
          @[rcPattern(events = decls(@[declRoot(caEventRoot("grant_changed"))]))],
        )
      ]
    )
    check loadPolicy(rcRestricted).error.contains("restricted")

  test "[CAP-0074] a permission pattern cannot be written, and the other bounds are checked":
    # lcn.ap_scope has no permission arm: such a rule does not decode.
    var v = toCbor(policyValue(@[alphaCalls()]))
    let perm =
      cborMap((cbor("kind"), cbor("permission")), (cbor("permission"), cbor("net")))
    for (k, x) in v.entries.mitems:
      if k.text == "rules":
        for (rk, rv) in x.items[0].entries.mitems:
          if rk.text == "scopes":
            rv.items[0] = perm
    check loadPolicy(encodeCbor(v)).isErr
    check loadPolicy(policyBytes(@[alphaCalls()], source = "Bad Source")).isErr
    check loadPolicy(policyBytes(@[alphaCalls()], validityMs = Opt.some(999'u64))).isErr
    check loadPolicy(policyBytes(@[alphaCalls()], records = Opt.some(100'u64))).isErr
    check loadPolicy(policyBytes(@[])).isErr
    let issuedIssue = policyBytes(
      @[
        issueRule(
          anyone(),
          targetIssued(),
          @[mePattern(anyone(), @[LcnApModuleExecutionActionsLIChoiceKind.Start])],
        )
      ]
    )
    check loadPolicy(issuedIssue).error.contains("issued")

  test "[SPEC CA §3.4] a remote-trust rule without remote_runtime or profile covers every one; a named Runtime is a UUIDv4 and not this one":
    const
      Peer = "11111111-1111-4111-8111-111111111111"
      Own = "22222222-2222-4222-8222-222222222222"
    let refresh = @[LcnApRemoteTrustActionsLIChoiceKind.Refresh]

    proc loads(r: LcnApRule): Result[Policy, string] =
      loadPolicy(policyBytes(@[r]), runtimeId = Own)

    check loads(allowRule(anyone(), @[rtPattern(refresh)])).isOk
    check loads(allowRule(anyone(), @[rtPattern(refresh, runtime = Peer)])).isOk
    check loads(allowRule(anyone(), @[rtPattern(refresh, runtime = "rt-9")])).error
      .contains("UUIDv4")
    check loads(allowRule(anyone(), @[rtPattern(refresh, runtime = Own)])).error
      .contains("names this Runtime")
    # A target-denied rule names its target: here the record's Runtime.
    let targetDenied = Opt.some(LcnApDenyCodeChoiceKind.Target_denied)
    check loads(denyRule(anyone(), @[rtPattern(refresh)], targetDenied)).error.contains(
      "names no target"
    )
    check loads(denyRule(anyone(), @[rtPattern(refresh, runtime = Peer)], targetDenied)).isOk

  test "[CAP-0160] a restart with a changed digest is the next revision with one policy-change record at changed_at":
    let p1 = policyBytes(@[alphaCalls(), inspectRule(anyone(), policyChanges = true)])
    var e = open(p1)
    check e.a.policyRevision == 1
    e.reopen(p1)
    check e.a.policyRevision == 1
    check e.query("m-a").len == 0
    e.clock.advance(5_000)
    let p2 = policyBytes(@[inspectRule(anyone(), policyChanges = true)])
    e.reopen(p2)
    check e.a.policyRevision == 2
    let rs = e.query("m-a")
    check rs.len == 1
    check rs[0].kind == AuditKind.Policy_change_success
    check rs[0].arm_Policy_change_success.timestamp == e.now
    e.close()

# cap.evaluate --------------------------------------------------------------------------

suite "cap.evaluate: decisions":
  test "[CAP-0108] [CAP-0111] a rule allow repeats the requested scopes and is valid for the policy's validity":
    var e = open(policyBytes(@[alphaCalls()], validityMs = Opt.some(60_000'u64)))
    let d = e.evaluate("m-a", @[callM1()]).decisionOf
    check d.allowed
    check same(d.allowed_scopes.get, d.requested_scopes)
    check same(d.requested_scopes, @[callM1()])
    check d.issued_at < d.valid_until.get
    check d.valid_until.get == d.issued_at + 60_000
    check d.grant_ids.isNone
    check d.decision_id.startsWith("d-") and d.decision_id.len == IdLen
    check d.policy_revision == 1
    e.close()

  test "[CAP-0109] a deny carries only the denial, with the rule's code":
    var e = open(
      policyBytes(
        @[
          alphaCalls(),
          denyRule(
            subject(instances = @["m-a"]),
            @[paPattern(@[LcnApActionKind.Call], exact = testContract())],
            Opt.some(LcnApDenyCodeChoiceKind.Consumer_denied),
          ),
        ]
      )
    )
    let d = e.evaluate("m-a", @[callM1()]).decisionOf
    check not d.allowed
    check d.denialOf == DenialKind.Consumer_denied
    check d.allowed_scopes.isNone and d.valid_until.isNone and d.grant_ids.isNone and
      d.commitment.isNone
    e.close()

  test "[CAP-0110] [CAP-0302] [CAP-0017] a grant allow lists its grant and ends by its expiry; a grant that does not cover supports nothing":
    var e = open(policyBytes(everythingFor(@["beta"])))
    let exp = e.now + 10_000
    let g = e.issue("m-b", "m-a", @[callM1()], Opt.some(exp)).grantOf
    let d = e.evaluate("m-a", @[callM1()]).decisionOf
    check d.allowed
    check d.grant_ids.get == @[g.grant_id]
    check d.valid_until.get == exp
    # the grant covers the call action, not the method (CA l.788, l.792)
    check e.evaluate("m-a", @[callScope(root(M2))]).decisionOf.denialOf ==
      DenialKind.Scope_denied
    check e.evaluate("m-b", @[callM1()]).decisionOf.denialOf == DenialKind.Not_granted
    e.close()

  test "[CAP-0430] [TXT-0375] [TXT-0376] [TXT-0379] [IMPL-DECISION G377] the deny codes: grant-revoked, grant-expired, else not-granted; a revoked holder comes before an expired one":
    var e = open(policyBytes(everythingFor(@["beta"])))
    let g1 = e.issue("m-b", "m-a", @[callM1()]).grantOf
    discard e.revoke("m-b", g1.grant_id).grantOf
    check e.evaluate("m-a", @[callM1()]).decisionOf.denialOf == DenialKind.Grant_revoked
    discard e.issue("m-b", "m-c", @[callM1()], Opt.some(e.now + 1_000)).grantOf
    e.clock.advance(1_000)
    check e.evaluate("m-c", @[callM1()]).decisionOf.denialOf == DenialKind.Grant_expired
    check e.evaluate("m-b", @[callM1()]).decisionOf.denialOf == DenialKind.Not_granted
    # A revoked and an expired grant that each contain the request: revoked
    # comes first in the table (CA l.785-786, l.794). Under G207 one grant
    # holds the whole request; "together with" waits on TL-04.
    discard e.issue("m-b", "m-a", @[callM1()], Opt.some(e.now + 1_000)).grantOf
    e.clock.advance(1_000)
    check e.evaluate("m-a", @[callM1()]).decisionOf.denialOf == DenialKind.Grant_revoked
    e.close()

  test "[CAP-0430] [TXT-0373] [TXT-0374] [TXT-0378] [TXT-0381] [TXT-0382] [IMPL-DECISION G377] the first applicable denial in table order":
    # 1. Explicit denials: consumer-denied before target-denied, whichever
    #    rule matches first, and before every lapsed grant (l.783-784, l.794).
    let toPa = paPattern(
      @[LcnApActionKind.Call],
      exact = testContract(),
      providers = Opt.some(subject(instances = @["m-a"])),
    )
    let anyCall = paPattern(@[LcnApActionKind.Call], exact = testContract())
    var e = open(
      policyBytes(
        everythingFor(@["beta"]) &
          @[
            denyRule(
              subject(modules = @["gamma"]),
              @[toPa],
              Opt.some(LcnApDenyCodeChoiceKind.Target_denied),
            ),
            denyRule(subject(modules = @["gamma"]), @[anyCall]),
            denyRule(
              subject(modules = @["alpha"]),
              @[toPa],
              Opt.some(LcnApDenyCodeChoiceKind.Target_denied),
            ),
          ]
      )
    )
    check e.evaluate("m-c", @[callM1()]).decisionOf.denialOf ==
      DenialKind.Consumer_denied
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    discard e.revoke("m-b", g.grant_id).grantOf
    check e.evaluate("m-a", @[callM1()]).decisionOf.denialOf == DenialKind.Target_denied
    # through another provider the target-denied rule does not apply
    discard e.issue("m-b", "m-a", @[callM1(provider = "p-b")]).grantOf
    check e.evaluate("m-a", @[callM1(provider = "p-b")]).decisionOf.allowed
    e.close()
    # 2. A revoked grant comes before scope-denied, which an allow rule
    #    covering only the action gives (l.785, l.788).
    e = open(
      policyBytes(
        everythingFor(@["beta"]) &
          @[
            allowRule(
              subject(modules = @["alpha"]),
              @[
                paPattern(
                  @[LcnApActionKind.Call],
                  exact = testContract(),
                  access = Opt.some(LcnApAccess(methods: decls(@[declRoot(root(M2))]))),
                )
              ],
            )
          ]
      )
    )
    check e.evaluate("m-a", @[callM1()]).decisionOf.denialOf == DenialKind.Scope_denied
    let r = e.issue("m-b", "m-a", @[callM1()]).grantOf
    discard e.revoke("m-b", r.grant_id).grantOf
    check e.evaluate("m-a", @[callM1()]).decisionOf.denialOf == DenialKind.Grant_revoked
    # 5. The action is covered whatever the contract, method or route
    #    (l.792): a call on another contract is scope-denied, not not-granted.
    check e.evaluate("m-a", @[callScope(root(M2), contract = testContract(2))]).decisionOf.denialOf ==
      DenialKind.Scope_denied
    # 6. Another action, or another consumer, is not-granted (l.789).
    check e.evaluate(
      "m-a",
      @[pa(@[PaActionKind.Discover], providers = Opt.some(@[providerAddr("p-a")]))],
    ).decisionOf.denialOf == DenialKind.Not_granted
    check e.evaluate("m-c", @[callM1()]).decisionOf.denialOf == DenialKind.Not_granted
    e.close()
    # A runtime-control scope's action is its Runtime and contract (l.793): a
    # rule for one method covers every other method's action.
    e = open(
      policyBytes(
        @[
          allowRule(
            subject(modules = @["alpha"]),
            @[rcPattern(methods = decls(@[declName("list_modules")]))],
          )
        ]
      )
    )
    let rcCall = proc(name: string): Scope =
      toScope(
        RuntimeControlScope(
          runtime: Rt,
          contract: rcContract(),
          methods: Opt.some(@[rcContractInfo().methods[name]]),
        )
      )
    check e.evaluate("m-a", @[rcCall("list_modules")]).decisionOf.allowed
    check e.evaluate("m-a", @[rcCall("get_self")]).decisionOf.denialOf ==
      DenialKind.Scope_denied
    check e.evaluate("m-b", @[rcCall("get_self")]).decisionOf.denialOf ==
      DenialKind.Not_granted
    e.close()
    # A permission scope's action is its name (l.793): constraints beyond the
    # rule's are scope-denied; a name no rule holds, beside a start no rule
    # holds, is not-granted.
    e = open(
      policyBytes(
        @[
          allowRule(
            subject(modules = @["beta"]), @[permPattern(Quota, Opt.some(quota(10)))]
          )
        ]
      ),
      profile = testProfile,
    )
    let start = meScope("alpha", instance = Opt.some("m-a"))
    var over = @[start, permissionScope(Quota, quota(11))]
    sortSet(over)
    check e.evaluate("m-b", over).decisionOf.denialOf == DenialKind.Scope_denied
    var ambient = @[start, permissionScope(HostAmbient, HostAmbientConstraints)]
    sortSet(ambient)
    check e.evaluate("m-b", ambient).decisionOf.denialOf == DenialKind.Not_granted
    e.close()
    # A target-denied rule must name its targets: `{}`, no providers, or a
    # permission names none, and the policy does not load (l.784).
    for bad in [
      anyCall,
      paPattern(
        @[LcnApActionKind.Call], exact = testContract(), providers = Opt.some(anyone())
      ),
      rcPattern(methods = decls(@[declName("stop_module")])),
      mePattern(anyone(), @[LcnApModuleExecutionActionsLIChoiceKind.Stop]),
    ]:
      check loadPolicy(
        policyBytes(
          @[denyRule(anyone(), @[bad], Opt.some(LcnApDenyCodeChoiceKind.Target_denied))]
        )
      ).error
        .contains("names no target")
    check loadPolicy(
      policyBytes(
        @[denyRule(anyone(), @[toPa], Opt.some(LcnApDenyCodeChoiceKind.Target_denied))]
      )
    ).isOk

  test "[CAP-0098] [CAP-0152] [CAP-0278] [CAP-0283] [CAP-0441] [TXT-0391] lost facts give authority-unavailable, never a deny, recorded with the scopes":
    var e = open(
      policyBytes(
        @[
          alphaCalls(), inspectRule(anyone(), audit = Opt.some(targetSubject(anyone())))
        ]
      )
    )
    let other = fakeFacts()
    e.facts.close()
    check e.evaluate("m-a", @[callM1()]).errorOf == CaCode.Authority_unavailable
    closeAuthority(e.a)
    e.a = openTest(
      e.dir,
      policyBytes(
        @[
          alphaCalls(), inspectRule(anyone(), audit = Opt.some(targetSubject(anyone())))
        ]
      ),
      other,
      e.clock,
      e.sink.sink,
    )
    let rs = e.query("m-a")
    check rs.len == 1
    check rs[0].kind == AuditKind.Evaluate_failure
    check same(rs[0].arm_Evaluate_failure.scopes.get, @[callM1()])
    check rs[0].arm_Evaluate_failure.error.kind == CaCode.Authority_unavailable
    freeSharedFacts(other)
    e.close()

  test "[CAP-0270] [CAP-0273] an unknown consumer is invalid-request; after retirement a grant for the old address supports nothing":
    var e = open(policyBytes(everythingFor(@["beta"])))
    check e.evaluate("m-zz", @[callM1()]).errorOf == CaCode.Invalid_request
    discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check e.facts.removeInstance("m-a").isOk
    check e.evaluate("m-a", @[callM1(provider = "p-b")]).errorOf ==
      CaCode.Invalid_request
    e.close()

  test "[CAP-0274] [CAP-0275] [CAP-0276] [CAP-0277] [CAP-0091] subjects match the facts, never the scope's fields":
    let pattern = paPattern(@[LcnApActionKind.Call], exact = testContract())
    var e = open(
      policyBytes(
        @[
          allowRule(subject(signers = @[gammaSigner()]), @[pattern]),
          allowRule(
            subject(modules = @["beta"]),
            @[
              mePattern(
                subject(packages = @["pkg.gamma"]),
                @[LcnApModuleExecutionActionsLIChoiceKind.Start],
              )
            ],
          ),
        ]
      )
    )
    check e.evaluate("m-c", @[callM1()]).decisionOf.allowed
    check e.evaluate("m-a", @[callM1()]).decisionOf.denialOf == DenialKind.Not_granted
    let ok =
      meScope("gamma", instance = Opt.some("m-c"), package = Opt.some("pkg.gamma"))
    check e.evaluate("m-b", @[ok]).decisionOf.allowed
    let lie =
      meScope("gamma", instance = Opt.some("m-c"), package = Opt.some("pkg.other"))
    check e.evaluate("m-b", @[lie]).errorOf == CaCode.Invalid_request
    let claimed =
      meScope("alpha", instance = Opt.some("m-a"), package = Opt.some("pkg.gamma"))
    check e.evaluate("m-b", @[claimed]).errorOf == CaCode.Invalid_request
    e.close()

  test "[CAP-0279] [CAP-0280] [CAP-0281] [CAP-0282] [CAP-0284] a facts change is seen by the next evaluation; validity is the policy's":
    var e = open(policyBytes(@[alphaCalls()]))
    let d = e.evaluate("m-a", @[callM1()]).decisionOf
    check d.valid_until.get == d.issued_at + DefaultValidityMs
    check e.facts.removeProvider("p-a").isOk
    check e.evaluate("m-a", @[callM1()]).errorOf == CaCode.Invalid_request
    e.close()

  test "[PKG-0423] [PKG-0424] [RUN-0996] updateInstanceSelection resolves, rotates and clears the signer, rejects other mutations, and bumps FactsView version":
    let signer1 = gammaSigner()
    var signer2 = newSeq[byte](48)
    for i in 0 ..< 48:
      signer2[i] = byte(0xA0 + i)
    let pattern = paPattern(@[LcnApActionKind.Call], exact = testContract())
    var e = open(
      policyBytes(
        @[
          allowRule(subject(signers = @[signer1]), @[pattern]),
          allowRule(
            subject(modules = @["beta"]),
            @[
              mePattern(
                subject(signers = @[signer2]),
                @[LcnApModuleExecutionActionsLIChoiceKind.Start],
              )
            ],
          ),
        ]
      )
    )
    type UpRes = Result[bool, string]
    # Initial insert without signer (form (a) pending first handoff).
    check e.facts.updateInstanceSelection("m-p", pkgFacts()) == UpRes.ok(true)
    # Idempotent no-op returns ok(false).
    check e.facts.updateInstanceSelection("m-p", pkgFacts()) == UpRes.ok(false)
    # [SPEC CA l.109] Without the signer the rules naming signers cannot be decided.
    check e.evaluate("m-p", @[callM1()]).errorOf == CaCode.Authority_unavailable

    # First handoff resolution: none -> some(signer1).
    check e.facts.updateInstanceSelection("m-p", pkgFacts(sig = Opt.some(signer1))) ==
      UpRes.ok(true)
    check e.facts.updateInstanceSelection("m-p", pkgFacts(sig = Opt.some(signer1))) ==
      UpRes.ok(false)
    check e.evaluate("m-p", @[callM1()]).decisionOf.allowed
    let startScope =
      meScope("pkg_mod", instance = Opt.some("m-p"), package = Opt.some("pkg.one"))
    check e.evaluate("m-b", @[startScope]).decisionOf.denialOf == DenialKind.Scope_denied

    # Equal-commitment signer rotation: some(signer1) -> some(signer2).
    check e.facts.updateInstanceSelection("m-p", pkgFacts(sig = Opt.some(signer2))) ==
      UpRes.ok(true)
    check e.evaluate("m-p", @[callM1()]).decisionOf.denialOf == DenialKind.Not_granted
    check e.evaluate("m-b", @[startScope]).decisionOf.allowed

    # A refused handoff: some(signer2) -> none, and back with the next one.
    check e.facts.updateInstanceSelection("m-p", pkgFacts()) == UpRes.ok(true)
    check e.evaluate("m-p", @[callM1()]).errorOf == CaCode.Authority_unavailable
    check e.evaluate("m-b", @[startScope]).errorOf == CaCode.Authority_unavailable
    check e.facts.updateInstanceSelection("m-p", pkgFacts(sig = Opt.some(signer2))) ==
      UpRes.ok(true)

    # Disallowed mutations MUST fail with the fixed-for-life error.
    let fixedMsg = "the facts of instance m-p are fixed for its life"
    check e.facts.updateInstanceSelection(
      "m-p", pkgFacts(module = "other_mod", sig = Opt.some(signer2))
    ) == UpRes.err(fixedMsg)
    check e.facts.updateInstanceSelection(
      "m-p", pkgFacts(pkg = "pkg.other", sig = Opt.some(signer2))
    ) == UpRes.err(fixedMsg)
    check e.facts.updateInstanceSelection(
      "m-p", pkgFacts(ver = "2.0.0", sig = Opt.some(signer2))
    ) == UpRes.err(fixedMsg)
    check e.facts.updateInstanceSelection("m-p", pkgFacts(pkg = "pkg.other")) ==
      UpRes.err(fixedMsg)
    check e.facts.updateInstanceSelection(
      "m-p", pkgFacts(sig = Opt.some(signer2), impl = gammaSelection().implementation)
    ) == UpRes.err(fixedMsg)
    # Non-package instance cannot be mutated to carry a signer.
    check e.facts.updateInstanceSelection(
      "m-a", pkgFacts(module = "alpha", sig = Opt.some(signer1))
    ) == UpRes.err("the facts of instance m-a are fixed for its life")

    # Source loss closes SharedFacts and fails closed.
    e.facts.close()
    check e.facts.updateInstanceSelection("m-p", pkgFacts(sig = Opt.some(signer1))).isErr
    check e.evaluate("m-p", @[callM1()]).errorOf == CaCode.Authority_unavailable
    e.close()

  test "[CAP-0278] [PKG-0423] [PKG-0424] [RUN-0996] [IMPL-DECISION G727] a missing signer fails an evaluation that depends on it, and no other":
    proc pkgFacts(sig = Opt.none(seq[byte])): InstanceFacts =
      var sel = gammaSelection()
      sel.package = Opt.some(
        LogosNSRuntimeControlExecutionSelectionPackageMap(
          package: "pkg.one", version: "1.0.0"
        )
      )
      sel.signer =
        if sig.isSome:
          Opt.some(
            LogosNSRuntimeControlExecutionSelectionSignerMap(public_key: sig.get)
          )
        else:
          Opt.none(LogosNSRuntimeControlExecutionSelectionSignerMap)
      InstanceFacts(module: "pkg_mod", selection: Opt.some(sel))

    let
      banned = newSeqWith(48, 0xB0'u8)
      other = newSeqWith(48, 0xC0'u8)
      starts = @[LcnApModuleExecutionActionsLIChoiceKind.Start]
      pattern = paPattern(@[LcnApActionKind.Call], exact = testContract())
      ofP = paPattern(
        @[LcnApActionKind.Call],
        exact = testContract(),
        providers = Opt.some(subject(signers = @[other])),
      )
      startScope = meScope("pkg_mod", instance = Opt.some("m-p"))
      onP = callM1("p-p")
    var e = open(
      policyBytes(
        @[
          # m-b starts pkg_mod, but nothing of the banned signer.
          allowRule(
            subject(modules = @["beta"]),
            @[mePattern(subject(modules = @["pkg_mod"]), starts)],
          ),
          denyRule(
            subject(modules = @["beta"]),
            @[mePattern(subject(signers = @[banned]), starts)],
          ),
          # m-a calls only what `other` signed.
          allowRule(subject(modules = @["alpha"]), @[ofP]),
          # Runtime Control by the signer of the target.
          allowRule(
            subject(modules = @["beta"]),
            @[rcPattern(targets = Opt.some(subject(signers = @[other])))],
          ),
          # m-c may issue to what `other` signed.
          issueRule(
            subject(instances = @["m-c"]),
            targetSubject(subject(signers = @[other])),
            @[pattern],
          ),
          inspectRule(
            subject(instances = @["m-c"]), audit = Opt.some(targetSubject(anyone()))
          ),
        ]
      )
    )
    let rcScope = toScope(
      RuntimeControlScope(
        runtime: Rt,
        contract: rcContract(),
        methods: Opt.some(@[rcContractInfo().methods.getOrDefault("start_module")]),
        instances: Opt.some(@["m-p"]),
      )
    )
    check e.facts.updateInstanceSelection("m-p", pkgFacts()).isOk
    check e.facts.putProvider("p-p", "m-p").isOk
    # Unresolved: the deny is not skipped, no denial is invented, and no grant is issued.
    check e.evaluate("m-b", @[startScope]).errorOf == CaCode.Authority_unavailable
    check e.evaluate("m-a", @[onP]).errorOf == CaCode.Authority_unavailable
    check e.evaluate("m-b", @[rcScope]).errorOf == CaCode.Authority_unavailable
    check e.issue("m-c", "m-p", @[callM1()]).issueErrorOf == CaCode.Authority_unavailable
    # What does not depend on it is decided as before: an instance with no package has no
    # signer (a known absence), and a request no rule could contain is denied.
    check e.evaluate("m-a", @[callM1()]).decisionOf.denialOf == DenialKind.Scope_denied
    check e.evaluate("m-a", @[startScope]).decisionOf.denialOf == DenialKind.Not_granted
    check e.issue("m-c", "m-a", @[callM1()]).issueDenialOf == DenialKind.Scope_denied
    # The failure is recorded with the scopes it could not decide (CA l.1211).
    check e.auditAll().anyIt(
      it.kind == AuditKind.Evaluate_failure and
        it.arm_Evaluate_failure.error.kind == CaCode.Authority_unavailable and
        same(it.arm_Evaluate_failure.scopes.get, @[startScope])
    )

    # Resolved, the rules decide.
    check e.facts.updateInstanceSelection("m-p", pkgFacts(Opt.some(other))).isOk
    check e.evaluate("m-b", @[startScope]).decisionOf.allowed
    check e.evaluate("m-a", @[onP]).decisionOf.allowed
    check e.evaluate("m-b", @[rcScope]).decisionOf.allowed
    check e.issue("m-c", "m-p", @[callM1()]).grantOf.grant_id.len > 0
    check e.facts.updateInstanceSelection("m-p", pkgFacts(Opt.some(banned))).isOk
    check e.evaluate("m-b", @[startScope]).decisionOf.denialOf ==
      DenialKind.Consumer_denied
    check e.evaluate("m-a", @[onP]).decisionOf.denialOf == DenialKind.Scope_denied
    e.close()

  test "[IMPL-DECISION G295] a runtime-control deny whose targets do not name modules alone is refused at load, and at a replacement; a modules-only one refuses a lifecycle request":
    let retire = decls(@[declName("retire_module")])

    proc policyWith(t: LcnApSubject): seq[byte] =
      policyBytes(
        @[
          allowRule(anyone(), @[rcPattern(methods = retire)]),
          denyRule(anyone(), @[rcPattern(methods = retire, targets = Opt.some(t))]),
        ]
      )

    # What the Runtime asks before it retires m-b, of module beta.
    let request = toScope(
      RuntimeControlScope(
        runtime: Rt,
        contract: rcContract(),
        methods: Opt.some(@[rcMethodRoot("retire_module")]),
        modules: Opt.some(@["beta"]),
        instances: Opt.some(@["m-b"]),
      )
    )
    var e = open(policyWith(subject(modules = @["beta"])))
    check not e.evaluate("m-a", @[request]).decisionOf.allowed
    for t in [
      subject(instances = @["m-b"]),
      subject(signers = @[newSeq[byte](48)]),
      subject(packages = @["logos-b"]),
      subject(instances = @["m-b"], modules = @["beta"]),
      anyone(),
    ]:
      let refused = loadPolicy(policyWith(t))
      check refused.isErr
      if refused.isErr:
        check refused.error.contains("name modules alone")
      check e.a.replacePolicy(policyWith(t)).isErr
    # The policy in force is still the first.
    check not e.evaluate("m-a", @[request]).decisionOf.allowed
    e.close()
    # An allow with such targets, and a deny without targets, load.
    check loadPolicy(
      policyBytes(
        @[
          allowRule(
            anyone(),
            @[
              rcPattern(
                methods = retire, targets = Opt.some(subject(instances = @["m-b"]))
              )
            ],
          ),
          denyRule(anyone(), @[rcPattern(methods = retire)]),
        ]
      )
    ).isOk

  test "[IMPL-DECISION G1381] a runtime-control deny that lists events beside a method is refused at load, and at a replacement; the same lists in two patterns refuse both":
    let
      list = decls(@[declName("list_modules")])
      changed = decls(@[declName("inventory_changed")])
      none = decls(@[])

    proc policyWith(deny: varargs[LcnApScope]): seq[byte] =
      policyBytes(@[allowRule(anyone(), @[rcPattern()]), denyRule(anyone(), @deny)])

    # What the Runtime asks before a list, and before a subscription.
    let
      call = toScope(
        RuntimeControlScope(
          runtime: Rt,
          contract: rcContract(),
          methods: Opt.some(@[rcMethodRoot("list_modules")]),
        )
      )
      watch = toScope(
        RuntimeControlScope(
          runtime: Rt,
          contract: rcContract(),
          methods: Opt.some(newSeq[Root]()),
          events: Opt.some(@[rcEventRoot("inventory_changed")]),
        )
      )
    var e =
      open(policyWith(rcPattern(methods = none, events = changed), rcPattern(list)))
    check not e.evaluate("m-a", @[call]).decisionOf.allowed
    check not e.evaluate("m-a", @[watch]).decisionOf.allowed
    for deny in [
      rcPattern(methods = list, events = changed),
      rcPattern(methods = list, events = none),
      rcPattern(
        methods = list,
        events = changed,
        targets = Opt.some(subject(modules = @["beta"])),
      ),
    ]:
      let refused = loadPolicy(policyWith(deny))
      check refused.isErr
      if refused.isErr:
        check refused.error.contains("in a pattern of their own")
      check e.a.replacePolicy(policyWith(deny)).isErr
    # The policy in force is still the first.
    check not e.evaluate("m-a", @[call]).decisionOf.allowed
    check not e.evaluate("m-a", @[watch]).decisionOf.allowed
    e.close()
    # A deny of methods, one of events, and an allow with both lists load as before.
    for deny in [
      rcPattern(methods = list),
      rcPattern(events = changed),
      rcPattern(methods = none, events = changed),
      rcPattern(methods = none),
    ]:
      check loadPolicy(policyWith(deny)).isOk
    check loadPolicy(
      policyBytes(
        @[allowRule(anyone(), @[rcPattern(methods = list, events = changed)])]
      )
    ).isOk

  test "[IMPL-DECISION G574] a runtime-control deny with runtimes that lists methods, events or targets is refused at load, and at a replacement; one with runtimes alone loads":
    const Far = "3f0c2f4e-2f51-4d55-8a0e-6c0c1c9b7a11"

    proc far(p: LcnApScope): LcnApScope =
      result = p
      result.arm_lcn_Ap_runtime_control.runtimes = Opt.some(@[Far])

    proc policyWith(deny: LcnApScope): seq[byte] =
      policyBytes(@[allowRule(anyone(), @[rcPattern()]), denyRule(anyone(), @[deny])])

    var e = open(policyBytes(@[allowRule(anyone(), @[rcPattern()])]), enrolled = @[Far])
    check e.a.replacePolicy(policyWith(far(rcPattern()))).get == 2
    for deny in [
      far(rcPattern(methods = decls(@[declName("retire_module")]))),
      far(rcPattern(methods = Opt.some(newSeq[LcnApDecl]()))),
      far(rcPattern(events = decls(@[declName("module_state_changed")]))),
      far(rcPattern(targets = Opt.some(subject(modules = @["beta"])))),
    ]:
      let refused = loadPolicy(policyWith(deny))
      check refused.isErr
      if refused.isErr:
        check refused.error.contains("has no methods, events or targets")
      check e.a.replacePolicy(policyWith(deny)).isErr
    # The policy in force is still the deny of the whole Runtime.
    check e.a.policyRevision == 2
    e.close()

  test "[CAP-0093] [CAP-0094] the commitment is the union of request, rule and grant":
    let retain = LcnApCommitment(response: Opt.some("retain-root"))
    var e = open(
      policyBytes(
        @[
          allowRule(
            subject(modules = @["alpha"]),
            @[paPattern(@[LcnApActionKind.Call], exact = testContract())],
            Opt.some(retain),
          )
        ] & everythingFor(@["beta"])
      )
    )
    let req = Opt.some(CommitmentRequirements(request: Opt.some("retain-root")))
    let d =
      e.a.evaluate(systemCaller(), evalRequest("m-a", @[callM1()], req)).decisionOf
    check d.commitment.get.request == Opt.some("retain-root")
    check d.commitment.get.response == Opt.some("retain-root")
    discard e.a.issueGrant(
      moduleCaller("m-b"),
      IssueGrantRequest(
        consumer: address("m-b"),
        target: address("m-c"),
        scopes: @[callM1()],
        commitment: Opt.some(CommitmentRequirements(response: Opt.some("retain-root"))),
      ),
    ).grantOf
    let g =
      e.a.evaluate(systemCaller(), evalRequest("m-c", @[callM1()], req)).decisionOf
    check g.commitment.get.request == Opt.some("retain-root")
    check g.commitment.get.response == Opt.some("retain-root")
    check e.evaluate("m-a", @[callScope(root(M2))]).decisionOf.commitment.get.response ==
      Opt.some("retain-root")
    e.close()

  test "[CAP-0248] [CAP-0356] [IMPL-DECISION G378] grant_changed and policy_changed are denied under any rule; evaluate under a rule naming no methods; other CA scopes are not":
    var e = open(
      policyBytes(
        @[
          allowRule(
            anyone(),
            @[
              paPattern(
                @[
                  LcnApActionKind.Call, LcnApActionKind.Discover,
                  LcnApActionKind.Establish_route, LcnApActionKind.Subscribe_event,
                ],
                contract = crCa,
              )
            ],
          )
        ]
      )
    )
    let ca = caContract()
    let prov = Opt.some(@[providerAddr("p-a")])
    let route = Opt.some(@["r-1"])
    for ev in ["grant_changed", "policy_changed"]:
      let s = pa(
        @[PaActionKind.Subscribe_event],
        ca,
        prov,
        route,
        access(subscribe = Opt.some(@[caEventRoot(ev)])),
      )
      check e.evaluate("m-a", @[s]).decisionOf.denialOf == DenialKind.Scope_denied
    let call = pa(
      @[PaActionKind.Call],
      ca,
      prov,
      route,
      access(methods = Opt.some(@[caMethodRoot("evaluate")])),
    )
    check e.evaluate("m-a", @[call]).decisionOf.denialOf == DenialKind.Scope_denied
    let watch = pa(
      @[PaActionKind.Call],
      ca,
      prov,
      route,
      access(methods = Opt.some(@[caMethodRoot("watch_changes")])),
    )
    check e.evaluate("m-a", @[watch]).decisionOf.allowed
    check e.evaluate("m-a", @[pa(@[PaActionKind.Establish_route], ca, prov, route)]).decisionOf.allowed
    check e.evaluate("m-a", @[pa(@[PaActionKind.Discover], ca, prov)]).decisionOf.allowed
    e.close()

  test "[CAP-0248] [IMPL-DECISION G378] a call of evaluate is contained only by a rule, grant or issue rule naming it; a broad deny still matches it":
    let evalCall = callScope(caMethodRoot("evaluate"), caContract())
    let named = paPattern(
      @[LcnApActionKind.Call],
      contract = crCa,
      access = Opt.some(LcnApAccess(methods: decls(@[declName("evaluate")]))),
    )
    let broad = paPattern(@[LcnApActionKind.Call], contract = crCa)
    # A rule naming it allows it.
    var e = open(policyBytes(@[allowRule(anyone(), @[named])]))
    check e.evaluate("m-a", @[evalCall]).decisionOf.allowed
    e.close()
    # A broad deny beside it denies it.
    e =
      open(policyBytes(@[allowRule(anyone(), @[named]), denyRule(anyone(), @[broad])]))
    check e.evaluate("m-a", @[evalCall]).decisionOf.denialOf ==
      DenialKind.Consumer_denied
    e.close()
    # A grant with no method list covers its action, not the call.
    e = open(policyBytes(everythingFor(@["beta"])))
    let bare = pa(@[PaActionKind.Call], caContract())
    discard e.a.issueProtected(Source, address("m-a"), @[bare]).get
    check e.evaluate("m-a", @[evalCall]).decisionOf.denialOf == DenialKind.Scope_denied
    let g = e.a.issueProtected(Source, address("m-a"), @[evalCall]).get
    let d = e.evaluate("m-a", @[evalCall]).decisionOf
    check d.allowed and d.grant_ids.get == @[g.grant_id]
    e.close()
    # An issue rule with no method list does not issue a grant naming it; one
    # naming it does.
    e = open(
      policyBytes(
        @[
          issueRule(subject(modules = @["beta"]), targetSubject(anyone()), @[broad]),
          issueRule(subject(modules = @["gamma"]), targetSubject(anyone()), @[named]),
        ]
      )
    )
    check e.issue("m-b", "m-a", @[evalCall]).issueDenialOf == DenialKind.Scope_denied
    check e.issue("m-c", "m-a", @[evalCall]).grantOf.target == address("m-a")
    e.close()

  test "[CAP-0022] an empty method list is valid; empty actions are invalid-request":
    var e = open(
      policyBytes(
        @[
          allowRule(
            anyone(),
            @[paPattern(@[LcnApActionKind.Establish_route], exact = testContract())],
          )
        ]
      )
    )
    let eventsOnly = pa(
      @[PaActionKind.Establish_route],
      providers = Opt.some(@[providerAddr("p-a")]),
      routes = Opt.some(@["r-1"]),
      access = access(
        methods = Opt.some(newSeq[seq[byte]]()), subscribe = Opt.some(@[root(4)])
      ),
    )
    check e.evaluate("m-a", @[eventsOnly]).decisionOf.allowed
    check e.evaluate("m-a", @[pa(@[], routes = Opt.some(@["r-1"]))]).errorOf ==
      CaCode.Invalid_request
    e.close()

  test "[CAP-0072] [CAP-0073] [CAP-0074] [CAP-0202] [CAP-0423] [CAP-0427] without a permission profile a permission scope is unknown-permission, recorded without scopes":
    var e = open(
      policyBytes(
        @[alphaCalls(), inspectRule(anyone(), audit = Opt.some(targetSelf()))]
      )
    )
    var scopes = @[meScope("alpha", instance = Opt.some("m-a")), permissionScope()]
    sortSet(scopes)
    check e.evaluate("m-a", scopes).errorOf == CaCode.Unknown_permission
    let rs = e.query("m-a")
    check rs.len == 1
    check rs[0].arm_Evaluate_failure.error.kind == CaCode.Unknown_permission
    check rs[0].arm_Evaluate_failure.scopes.isNone
    e.close()

  test "[CAP-0204] N evaluations give N records":
    var e = open(
      policyBytes(
        @[alphaCalls(), inspectRule(anyone(), audit = Opt.some(targetSelf()))]
      )
    )
    for i in 0 ..< 7:
      discard e.evaluate(
        "m-a",
        @[
          if i mod 2 == 0:
            callM1()
          else:
            callScope(root(M2))
        ],
      )
    check e.query("m-a").len == 7
    e.close()

  test "[CAP-0092] nothing in a request adds a trust anchor":
    var e = open(
      policyBytes(
        @[
          allowRule(
            subject(signers = @[gammaSigner()]),
            @[paPattern(@[LcnApActionKind.Call], exact = testContract())],
          )
        ]
      )
    )
    check e.evaluate("m-a", @[callM1()]).decisionOf.denialOf == DenialKind.Not_granted
    e.close()

  test "[IMPL] a rule with `targets`, deny or allow, never matches a request without selectors: a list is decided whole (AUTHORITY-POLICY.md)":
    # An untargeted allow of list_modules and a targeted deny of it. A list's
    # request names no subject (DECISIONS I86), so the deny does not match it:
    # the list is allowed with its scope as asked, no selector added, and the
    # Runtime, which admits each record against the allowed scopes, shows
    # every record, the deny's target's included (fable-checks/step5-3b-plan.md
    # §7.3). A request that names the target is denied.
    let listOnly = rcPattern(methods = decls(@[declName("list_modules")]))
    var e = open(
      policyBytes(
        @[
          allowRule(subject(modules = @["alpha"]), @[listOnly]),
          denyRule(
            subject(modules = @["alpha"]),
            @[
              rcPattern(
                methods = decls(@[declName("list_modules")]),
                targets = Opt.some(subject(modules = @["beta"])),
              )
            ],
            Opt.some(LcnApDenyCodeChoiceKind.Target_denied),
          ),
        ]
      )
    )
    let listM = rcContractInfo().methods["list_modules"]
    let whole = toScope(
      RuntimeControlScope(
        runtime: Rt, contract: rcContract(), methods: Opt.some(@[listM])
      )
    )
    let d = e.evaluate("m-a", @[whole]).decisionOf
    check d.allowed
    check same(d.allowed_scopes.get, d.requested_scopes)
    let naming = proc(module: string): Scope =
      toScope(
        RuntimeControlScope(
          runtime: Rt,
          contract: rcContract(),
          methods: Opt.some(@[listM]),
          modules: Opt.some(@[module]),
        )
      )
    check e.evaluate("m-a", @[naming("beta")]).decisionOf.denialOf ==
      DenialKind.Target_denied
    check e.evaluate("m-a", @[naming("alpha")]).decisionOf.allowed
    e.close()

  test "[IMPL-DECISION G161] a method-only Runtime Control deny does not block RC events, an event-only deny does not block RC methods, and wildcard or empty-methods denies keep their scope":
    let stopM = rcContractInfo().methods["stop_module"]
    let listM = rcContractInfo().methods["list_modules"]
    let mscEv = rcContractInfo().events["module_state_changed"]
    let invEv = rcContractInfo().events["inventory_changed"]
    let reqMethod = proc(m: seq[byte], emptyEvents = false): Scope =
      toScope(
        RuntimeControlScope(
          runtime: Rt,
          contract: rcContract(),
          methods: Opt.some(@[m]),
          events:
            if emptyEvents:
              Opt.some(newSeq[seq[byte]]())
            else:
              Opt.none(seq[seq[byte]]),
        )
      )
    let reqEvent = proc(ev: seq[byte]): Scope =
      toScope(
        RuntimeControlScope(
          runtime: Rt,
          contract: rcContract(),
          methods: Opt.some(newSeq[seq[byte]]()),
          events: Opt.some(@[ev]),
        )
      )

    # 1. Method-only deny (`methods: ["stop_module"]`, `events` omitted) blocks
    #    stop_module only — NOT list_modules and NOT subscribe events!
    var e = open(
      policyBytes(
        @[
          allowRule(subject(modules = @["alpha"]), @[rcPattern()]),
          denyRule(
            subject(modules = @["alpha"]),
            @[rcPattern(methods = decls(@[declName("stop_module")]))],
          ),
        ]
      )
    )
    check e.evaluate("m-a", @[reqMethod(stopM)]).decisionOf.denialOf ==
      DenialKind.Consumer_denied
    check e.evaluate("m-a", @[reqMethod(listM)]).decisionOf.allowed
    check e.evaluate("m-a", @[reqEvent(mscEv)]).decisionOf.allowed
    check e.evaluate("m-a", @[reqEvent(invEv)]).decisionOf.allowed
    e.close()

    # 2. Event-only deny (`events: ["module_state_changed"]`, `methods` omitted)
    #    blocks module_state_changed only — NOT inventory_changed and NOT methods
    #    (whether the method request omits `events` or carries `events: []`).
    e = open(
      policyBytes(
        @[
          allowRule(subject(modules = @["alpha"]), @[rcPattern()]),
          denyRule(
            subject(modules = @["alpha"]),
            @[rcPattern(events = decls(@[declName("module_state_changed")]))],
          ),
        ]
      )
    )
    check e.evaluate("m-a", @[reqEvent(mscEv)]).decisionOf.denialOf ==
      DenialKind.Consumer_denied
    check e.evaluate("m-a", @[reqEvent(invEv)]).decisionOf.allowed
    check e.evaluate("m-a", @[reqMethod(listM)]).decisionOf.allowed
    check e.evaluate("m-a", @[reqMethod(listM, emptyEvents = true)]).decisionOf.allowed
    e.close()

    # 3. Wildcard deny `{}` (both omitted) still blocks BOTH methods and events.
    e = open(
      policyBytes(
        @[
          allowRule(subject(modules = @["alpha"]), @[rcPattern()]),
          denyRule(subject(modules = @["alpha"]), @[rcPattern()]),
        ]
      )
    )
    check e.evaluate("m-a", @[reqMethod(listM)]).decisionOf.denialOf ==
      DenialKind.Consumer_denied
    check e.evaluate("m-a", @[reqEvent(mscEv)]).decisionOf.denialOf ==
      DenialKind.Consumer_denied
    e.close()

    # 4. S2/S6 allow (`methods: ["list_modules"]`, `events` omitted) + S3/S7
    #    event denies (`methods: []`, `events` omitted or listed) keep working.
    e = open(
      policyBytes(
        @[
          allowRule(
            subject(modules = @["alpha"]),
            @[rcPattern(methods = decls(@[declName("list_modules")]))],
          ),
          denyRule(
            subject(modules = @["alpha"]),
            @[
              rcPattern(
                methods = decls(@[]), events = decls(@[declName("inventory_changed")])
              )
            ],
          ),
        ]
      )
    )
    check e.evaluate("m-a", @[reqMethod(listM)]).decisionOf.allowed
    check e.evaluate("m-a", @[reqEvent(mscEv)]).decisionOf.allowed
    check e.evaluate("m-a", @[reqEvent(invEv)]).decisionOf.denialOf ==
      DenialKind.Consumer_denied
    e.close()

    e = open(
      policyBytes(
        @[
          allowRule(
            subject(modules = @["alpha"]),
            @[rcPattern(methods = decls(@[declName("list_modules")]))],
          ),
          denyRule(subject(modules = @["alpha"]), @[rcPattern(methods = decls(@[]))]),
        ]
      )
    )
    check e.evaluate("m-a", @[reqMethod(listM)]).decisionOf.allowed
    check e.evaluate("m-a", @[reqEvent(mscEv)]).decisionOf.denialOf ==
      DenialKind.Consumer_denied
    e.close()

  test "[SPEC CA §3.4] remote trust changes: each decision is for one record and one action, a deny rule wins, and each is recorded":
    const
      Peer1 = "11111111-1111-4111-8111-111111111111"
      Peer2 = "22222222-2222-4222-8222-222222222222"
      Tls = "logos.remote.tls-tcp"
      Open = "logos.remote.open.tls-tcp"
    type Act = LcnApRemoteTrustActionsLIChoiceKind
    let b = subject(instances = @["m-b"])
    var e = open(
      policyBytes(
        @[
          allowRule(b, @[rtPattern(@[Act.Refresh, Act.Revoke])]),
          allowRule(b, @[rtPattern(@[Act.Provision], runtime = Peer1, profile = Tls)]),
          denyRule(b, @[rtPattern(@[Act.Revoke], runtime = Peer2)]),
          inspectRule(anyone(), audit = Opt.some(targetSelf())),
        ]
      )
    )
    defer:
      e.close()

    proc change(runtime, profile: string, action: RtActionKind): Scope =
      toScope(
        RemoteTrustScope(
          remote_runtime: runtime, profile: profile, actions: @[RtAction(kind: action)]
        )
      )

    for (runtime, profile, action, allow) in [
      (Peer1, Tls, RtActionKind.Refresh, true),
      (Peer2, Open, RtActionKind.Refresh, true),
      (Peer1, Tls, RtActionKind.Provision, true),
      (Peer1, Open, RtActionKind.Provision, false),
      (Peer2, Tls, RtActionKind.Provision, false),
      (Peer1, Tls, RtActionKind.Revoke, true),
      (Peer2, Tls, RtActionKind.Revoke, false),
    ]:
      checkpoint runtime & " " & profile & " " & $action
      let s = change(runtime, profile, action)
      let d = e.evaluate("m-b", @[s]).decisionOf
      check d.allowed == allow
      if allow:
        # The rule is wide, the decision is not: it names the record's key.
        check same(d.allowed_scopes.get, @[s])
    check e.query("m-b").len == 7
    check not e.evaluate("m-a", @[change(Peer1, Tls, RtActionKind.Refresh)]).decisionOf.allowed

# cap.permissions --------------------------------------------------------------------------

proc startA(action = MeActionKind.Start): Scope =
  meScope("alpha", instance = Opt.some("m-a"), action = action)

proc startReq(perms: varargs[Scope]): seq[Scope] =
  ## A start of `m-a` with `perms`, in set order.
  result = @[startA()]
  for p in perms:
    result.add p
  sortSet(result)

proc permQuota(limit: uint64): Scope =
  permissionScope(Quota, quota(limit))

proc permAmbient(): Scope =
  permissionScope(HostAmbient, HostAmbientConstraints)

proc startRule(perms: seq[LcnApScope]): LcnApRule =
  ## beta may start any instance, with `perms`, in one rule.
  allowRule(
    subject(modules = @["beta"]),
    @[mePattern(anyone(), @[LcnApModuleExecutionActionsLIChoiceKind.Start])] & perms,
  )

proc issuePerms(
    perms = @[permPattern(HostAmbient), permPattern(Quota)]
): seq[LcnApRule] =
  ## beta issues starts with `perms` to anyone and revokes what it issued.
  @[
    issueRule(
      subject(modules = @["beta"]),
      targetSubject(anyone()),
      @[mePattern(anyone(), @[LcnApModuleExecutionActionsLIChoiceKind.Start])] & perms,
    ),
    revokeRule(subject(modules = @["beta"]), targetIssued()),
  ]

suite "cap.permissions: the selected profile (I93)":
  test "[CAP-0072] [CAP-0073] [CAP-0074] a defined permission passes; an undefined one is unknown-permission; constraints that do not conform are invalid-constraints; unknown wins":
    let t = testProfile()
    check validateScopes(startReq(permQuota(5), permAmbient()), Rt, 64, true, t).isOk
    check validateScopes(startReq(permissionScope("lcn-test.other")), Rt, 64, true, t).error.code ==
      CaCode.Unknown_permission
    let nonShortest = @[0xa1'u8, 0x65, 0x6c, 0x69, 0x6d, 0x69, 0x74, 0x18, 0x05]
    for bad in [
      @[0xa0'u8], # no limit
      nonShortest, # not deterministic
      quota(5) & @[0x00'u8], # trailing bytes
      encodeCbor(cborMap((cbor("limit"), cbor("five")))), # not a uint64
    ]:
      check validateScopes(startReq(permissionScope(Quota, bad)), Rt, 64, true, t).error.code ==
        CaCode.Invalid_constraints
    check validateScopes(
      startReq(permissionScope(HostAmbient, encodeCbor(cborMap((cbor("a"), cbor(1)))))),
      Rt,
      64,
      true,
      t,
    ).error.code == CaCode.Invalid_constraints
    # every name is checked before any constraints, whatever the order
    check validateScopes(
      startReq(permissionScope(Quota, @[0xa0'u8]), permissionScope("zz-unknown")),
      Rt,
      64,
      true,
      t,
    ).error.code == CaCode.Unknown_permission
    check validateScopes(
      startReq(permissionScope(Quota, @[0xa0'u8]), permissionScope("aa-unknown")),
      Rt,
      64,
      true,
      t,
    ).error.code == CaCode.Unknown_permission
    var e =
      open(policyBytes(@[startRule(@[permPattern(Quota)])]), profile = testProfile)
    check e.evaluate("m-b", startReq(permissionScope(Quota, @[0xa0'u8]))).errorOf ==
      CaCode.Invalid_constraints
    check e.evaluate("m-b", startReq(permissionScope("lcn-test.other"))).errorOf ==
      CaCode.Unknown_permission
    check e.evaluate("m-b", startReq(permQuota(5))).decisionOf.allowed
    e.close()

  test "[CAP-0021] containment is the definition's: host-ambient by equality, a quota within a larger one; a grant of 10 covers a request of 5":
    let t = testProfile()
    check covers(permQuota(10), permQuota(5), Rt, t)
    check covers(permQuota(5), permQuota(5), Rt, t)
    check not covers(permQuota(5), permQuota(10), Rt, t)
    check covers(permAmbient(), permAmbient(), Rt, t)
    check not covers(permAmbient(), permQuota(5), Rt, t)
    check not covers(permQuota(10), permQuota(5), Rt, NoProfile)
    check not covers(permQuota(10), permQuota(5), Rt)
    var e = open(policyBytes(issuePerms()), profile = testProfile)
    let g = e.issue("m-b", "m-c", startReq(permQuota(10))).grantOf
    let d = e.evaluate("m-c", startReq(permQuota(5))).decisionOf
    check d.allowed and d.grant_ids.get == @[g.grant_id]
    check same(d.allowed_scopes.get, startReq(permQuota(5)))
    # the grant covers the start and the quota's name, not 11 (CA l.788, l.793)
    check e.evaluate("m-c", startReq(permQuota(11))).decisionOf.denialOf ==
      DenialKind.Scope_denied
    e.close()

  test "[IMPL-DECISION G207] permission scopes stand only beside a start: alone, beside a stop or beside a provider call they are invalid-request, with and without a profile":
    for prof in @[ProfileSource(nil), ProfileSource(testProfile)]:
      var e = open(policyBytes(@[alphaCalls()]), profile = prof)
      check e.evaluate("m-a", @[permAmbient()]).errorOf == CaCode.Invalid_request
      var stop = @[startA(MeActionKind.Stop), permAmbient()]
      sortSet(stop)
      check e.evaluate("m-a", stop).errorOf == CaCode.Invalid_request
      var call = @[callM1(), permAmbient()]
      sortSet(call)
      check e.evaluate("m-a", call).errorOf == CaCode.Invalid_request
      check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
      e.close()

  test "[IMPL-DECISION G207] one allow rule must hold the start and every permission; two rules that each hold a part deny scope-denied; a deny pattern on a permission denies":
    var e = open(
      policyBytes(@[startRule(@[permPattern(HostAmbient)])]), profile = testProfile
    )
    check e.evaluate("m-b", startReq(permAmbient())).decisionOf.allowed
    check e.evaluate("m-b", startReq()).decisionOf.allowed
    # the rule covers the start's action (CA l.788, G377)
    check e.evaluate("m-b", startReq(permAmbient(), permQuota(1))).decisionOf.denialOf ==
      DenialKind.Scope_denied
    e.close()
    e = open(
      policyBytes(
        @[
          startRule(@[]),
          allowRule(subject(modules = @["beta"]), @[permPattern(HostAmbient)]),
        ]
      ),
      profile = testProfile,
    )
    check e.evaluate("m-b", startReq()).decisionOf.allowed
    check e.evaluate("m-b", startReq(permAmbient())).decisionOf.denialOf ==
      DenialKind.Scope_denied
    e.close()
    e = open(
      policyBytes(@[startRule(@[permPattern(Quota, Opt.some(quota(10)))])]),
      profile = testProfile,
    )
    check e.evaluate("m-b", startReq(permQuota(10))).decisionOf.allowed
    check e.evaluate("m-b", startReq(permQuota(11))).decisionOf.denialOf ==
      DenialKind.Scope_denied
    e.close()
    e = open(
      policyBytes(
        @[
          startRule(@[permPattern(Quota)]),
          denyRule(
            subject(modules = @["beta"]), @[permPattern(Quota, Opt.some(quota(100)))]
          ),
        ]
      ),
      profile = testProfile,
    )
    # a deny rule without a code is consumer-denied (G377)
    check e.evaluate("m-b", startReq(permQuota(5))).decisionOf.denialOf ==
      DenialKind.Consumer_denied
    check e.evaluate("m-b", startReq(permQuota(500))).decisionOf.allowed
    check e.evaluate("m-b", startReq()).decisionOf.allowed
    e.close()

  test "[CAP-0063] [IMPL-DECISION G207] one grant covering the start and its permissions allows and is listed; two grants that cover it only together deny":
    var e = open(policyBytes(issuePerms()), profile = testProfile)
    let exp = e.now + 10_000
    let g = e.issue("m-b", "m-c", startReq(permAmbient()), Opt.some(exp)).grantOf
    let d = e.evaluate("m-c", startReq(permAmbient())).decisionOf
    check d.allowed
    check d.grant_ids.get == @[g.grant_id]
    check d.valid_until.get <= exp
    check same(d.allowed_scopes.get, startReq(permAmbient()))
    # g holds the start but not the quota, and a grant of the quota alone
    # holds no start: neither contains the request, and both cover an action
    discard e.issue("m-b", "m-c", @[permQuota(10)]).grantOf
    check e.evaluate("m-c", startReq(permQuota(5))).decisionOf.denialOf ==
      DenialKind.Scope_denied
    let both = e.issue("m-b", "m-c", startReq(permQuota(10))).grantOf
    check e.evaluate("m-c", startReq(permQuota(5))).decisionOf.grant_ids.get ==
      @[both.grant_id]
    e.close()

  test "[CAP-0074] a policy naming an undefined permission or constraints that do not conform does not load; issue_grant validates permission scopes alike":
    let t = testProfile()
    check loadPolicy(policyBytes(@[startRule(@[permPattern(Quota)])]), t).isOk
    check loadPolicy(policyBytes(@[startRule(@[permPattern(Quota)])])).isErr
    check loadPolicy(policyBytes(@[startRule(@[permPattern("lcn-test.other")])]), t).error
      .contains("not defined")
    check loadPolicy(
      policyBytes(@[startRule(@[permPattern(Quota, Opt.some(@[0xa0'u8]))])]), t
    ).error
      .contains("conform")
    var e = open(policyBytes(issuePerms()), profile = testProfile)
    check e.issue("m-b", "m-c", startReq(permissionScope("lcn-test.other"))).issueErrorOf ==
      CaCode.Unknown_permission
    check e.issue("m-b", "m-c", startReq(permissionScope(Quota, @[0xa0'u8]))).issueErrorOf ==
      CaCode.Invalid_constraints
    check e.issue("m-b", "m-c", startReq(permissionScope(Unenforced, @[0xa0'u8]))).issueDenialOf ==
      DenialKind.Scope_denied
    discard e.issue("m-b", "m-c", startReq(permQuota(5))).grantOf
    check e.a.replacePolicy(policyBytes(issuePerms(@[permPattern(Unenforced)]))).isOk
    check e.a.replacePolicy(policyBytes(@[startRule(@[permPattern("lcn-test.other")])])).isErr
    e.close()

  test "[IMPL] an active grant naming a permission the selected profile does not define fails the open closed; a revoked one does not":
    var e = open(policyBytes(issuePerms()), profile = testProfile)
    let g = e.issue("m-b", "m-c", startReq(permQuota(5))).grantOf
    closeAuthority(e.a)
    let v1 = policyBytes(issuePerms(@[permPattern(HostAmbient)]))
    let refused = openAuthority(
      testConfig(e.dir, v1, e.facts, e.clock, e.sink.sink, profile = profileV1)
    )
    check refused.isErr and refused.error.contains("lcn-test.quota")
    e.a = openTest(
      e.dir,
      policyBytes(issuePerms()),
      e.facts,
      e.clock,
      e.sink.sink,
      profile = testProfile,
    )
    discard e.revoke("m-b", g.grant_id).grantOf
    closeAuthority(e.a)
    e.a = openTest(e.dir, v1, e.facts, e.clock, e.sink.sink, profile = profileV1)
    check e.evaluate("m-c", startReq(permQuota(5))).errorOf == CaCode.Unknown_permission
    e.close()

# cap.ids ---------------------------------------------------------------------------------

proc noEntropy(dest: var openArray[byte]): bool =
  false

suite "cap.ids: decision and grant ids":
  test "[CAP-0298] [CAP-0299] [CAP-0300] unique ids, a fresh prefix at every open, disjoint for copied state":
    var a = newIdAllocator().get
    var seen = initHashSet[string]()
    for i in 0 ..< 100_000:
      seen.incl a.nextId('d').get
    check seen.len == 100_000
    var e = open(policyBytes(@[alphaCalls()]))
    let d1 = e.evaluate("m-a", @[callM1()]).decisionOf.decision_id
    e.reopen(policyBytes(@[alphaCalls()]))
    let d2 = e.evaluate("m-a", @[callM1()]).decisionOf.decision_id
    check d1[2 .. 33] != d2[2 .. 33]
    closeAuthority(e.a)
    let copy = freshDir()
    copyDir(e.dir, copy)
    removeFile(copy / "lock")
    for d in [copy, copy / GrantsDir, copy / AuditDir]:
      when defined(windows):
        # `copyDir` makes directories with the DACL of where they are made,
        # which may let others write; `setFilePermissions` does not change it.
        # [G742] The counterpart of 0700.
        var errBuf: array[256, char]
        check winProtectPath(cstring(d), 1, addr errBuf[0], cint(errBuf.len)) == 0
      else:
        setFilePermissions(d, {fpUserRead, fpUserWrite, fpUserExec})
    var f = open(policyBytes(@[alphaCalls()]), dir = copy)
    e.a = openTest(e.dir, policyBytes(@[alphaCalls()]), e.facts, e.clock, e.sink.sink)
    let d3 = e.evaluate("m-a", @[callM1()]).decisionOf.decision_id
    let d4 = f.evaluate("m-a", @[callM1()]).decisionOf.decision_id
    check d3[2 .. 33] != d4[2 .. 33]
    f.close()
    e.close()

  test "[CAP-0301] no entropy fails the open; an exhausted allocator fails the evaluation without a decision":
    let facts = fakeFacts()
    var clock = newTestClock()
    var cfg = testConfig(
      freshDir(), policyBytes(@[alphaCalls()]), facts, clock, AuthoritySink()
    )
    cfg.entropy = noEntropy
    check openAuthority(cfg).error.contains("entropy")
    freeSharedFacts(facts)
    freeClock(clock)
    var a = newIdAllocator().get
    a.exhaustForTest()
    check a.nextId('d').isSome
    check a.nextId('d').isNone

# cap.grants --------------------------------------------------------------------------

suite "cap.grants: issue, revoke, expiry, issuers":
  test "[CAP-0137] [CAP-0138] [CAP-0139] an issued grant is active; a past expires_at is invalid-request":
    var e = open(policyBytes(everythingFor(@["beta"])))
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    check g.statusKind == GrantStatusKind.Active
    check g.grant_id.startsWith("g-") and g.grant_id.len == IdLen
    check e.issue("m-b", "m-a", @[callM1()], Opt.some(e.now)).issueErrorOf ==
      CaCode.Invalid_request
    e.close()

  test "[CAP-0140] [CAP-0144] [CAP-0522] expiry is read before the timer runs; the timer records it at expires_at and emits once":
    var e = open(policyBytes(everythingFor(@["beta"])))
    let exp = e.now + 2_000
    let g = e.issue("m-b", "m-a", @[callM1()], Opt.some(exp)).grantOf
    check e.sink.drain().len == 1
    e.clock.advance(2_000)
    check e.get("m-a", g.grant_id).grantOf.statusKind == GrantStatusKind.Expired
    e.a.tick()
    let evs = e.sink.drain()
    check evs.len == 1
    check evs[0].grant.status.kind == GrantStatusKind.Expired
    let rs = e.query("m-a", QueryAuditRequest(grant_id: Opt.some(g.grant_id)))
    check rs.len == 2
    check rs[0].kind == AuditKind.Grant_expired_success
    check rs[0].arm_Grant_expired_success.timestamp == exp
    e.a.tick()
    check e.sink.drain().len == 0
    e.close()

  test "[CAP-0141] [CAP-0142] [CAP-0143] [TXT-0389] revocation keeps the time and reason; an expired grant is not active; a repeat is idempotent":
    var e = open(policyBytes(everythingFor(@["beta"])))
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    e.clock.advance(10)
    let r = e.revoke("m-b", g.grant_id, Opt.some("done")).grantOf
    check r.statusKind == GrantStatusKind.Revoked
    check r.revoked_at.get == e.now
    check r.revocation_reason.get == "done"
    e.clock.advance(10)
    let again = e.revoke("m-b", g.grant_id).grantOf
    check same(again, r)
    let x = e.issue("m-b", "m-a", @[callM1()], Opt.some(e.now + 5)).grantOf
    e.clock.advance(5)
    check e.revoke("m-b", x.grant_id).revokeErrorOf == CaCode.Grant_not_active
    e.close()

  test "[CAP-0323] [IMPL-DECISION G377] issuance policy: not-granted, scope-denied, and max_validity_ms":
    var e = open(
      policyBytes(
        @[
          issueRule(
            subject(modules = @["beta"]),
            targetSubject(subject(modules = @["alpha"])),
            @[paPattern(@[LcnApActionKind.Call], exact = testContract())],
            Opt.some(5_000'u64),
          )
        ]
      )
    )
    # no issue rule for the caller; another target, under a rule covering the
    # action; an action no issue rule of the caller covers
    check e.issue("m-a", "m-a", @[callM1()]).issueDenialOf == DenialKind.Not_granted
    check e.issue("m-b", "m-c", @[callM1()], Opt.some(e.now + 1_000)).issueDenialOf ==
      DenialKind.Scope_denied
    check e.issue("m-b", "m-a", @[meScope("alpha")], Opt.some(e.now + 1_000)).issueDenialOf ==
      DenialKind.Not_granted
    check e.issue("m-b", "m-a", @[callM1()]).issueDenialOf == DenialKind.Scope_denied
    check e.issue("m-b", "m-a", @[callM1()], Opt.some(e.now + 5_001)).issueDenialOf ==
      DenialKind.Scope_denied
    discard e.issue("m-b", "m-a", @[callM1()], Opt.some(e.now + 5_000)).grantOf
    e.close()

  test "[CAP-0262] [CAP-0263] no existence oracle: a caller with no issue rule is not-granted whatever it names":
    var e = open(policyBytes(everythingFor(@["beta"])))
    check e.issue("m-a", "m-zz", @[callM1()]).issueDenialOf == DenialKind.Not_granted
    check e.issue("m-a", "m-b", @[callM1(provider = "p-zz")]).issueDenialOf ==
      DenialKind.Not_granted
    let pkg =
      meScope("gamma", instance = Opt.some("m-c"), package = Opt.some("pkg.other"))
    check e.issue("m-a", "m-b", @[pkg]).issueDenialOf == DenialKind.Not_granted
    check e.issue("m-b", "m-zz", @[callM1()]).issueErrorOf == CaCode.Invalid_request
    e.close()

  test "[TXT-0359] [IMPL-DECISION G81] the half with no Runtime enrolled: a grant target on another Runtime does not resolve, so issuance is invalid-request":
    # Remote enrollment is not built (5-7a), so no other Runtime is enrolled:
    # a target naming one never resolves, whether or not its instance id is
    # known here. 5-7a adds the enrolled half under the same tag.
    var e = open(policyBytes(everythingFor(@["beta"])))
    for instance in ["m-a", "m-zz"]:
      check e.a.issueGrant(
        moduleCaller("m-b"),
        IssueGrantRequest(
          consumer: address("m-b"),
          target: address(instance, "rt-9"),
          scopes: @[callM1()],
        ),
      ).issueErrorOf == CaCode.Invalid_request
    check e.query("m-b").len == 2
    e.close()

  test "[IMPL] D7: an expiry passed during the write fails invalid-request and leaves nothing; D8: a failed expiry write still emits":
    var e = open(policyBytes(everythingFor(@["beta"])))
    # D7 by a clock moved between the first check and the re-check: a deadline
    # of now + 0 is refused at the form step, so the re-check is shown with a
    # grant whose deadline is reached while its document is written, by moving
    # the clock from the sink of a concurrent grant.
    let base = e.now
    let g = e.issue("m-b", "m-a", @[callM1()], Opt.some(base + 3_000)).grantOf
    discard e.sink.drain()
    e.a.injectWriteFailures(all = true)
    e.clock.advance(3_000)
    e.a.tick()
    check e.sink.drain().len == 1 # emitted although its record could not be written
    e.a.injectWriteFailures()
    e.a.tick()
    check (e.dir / GrantsDir / (g.grant_id & ".cbor")).fileExists
    check e.query("m-a", QueryAuditRequest(grant_id: Opt.some(g.grant_id))).len == 2
    e.close()

  test "[IMPL] internal-error: an audit record that cannot be made fails issue_grant and revoke_grant, and changes nothing":
    var e = open(policyBytes(everythingFor(@["beta"])))
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    discard e.sink.drain()
    e.a.injectWriteFailures(records = true)
    check e.issue("m-b", "m-a", @[callM1()]).issueErrorOf == CaCode.Internal_error
    check e.revoke("m-b", g.grant_id).revokeErrorOf == CaCode.Internal_error
    e.a.injectWriteFailures()
    check e.sink.drain().len == 0
    check e.get("m-a", g.grant_id).grantOf.statusKind == GrantStatusKind.Active
    check e.evaluate("m-a", @[callM1()]).decisionOf.grant_ids.get == @[g.grant_id]
    e.close()

  test "[CAP-0431] validation before resolution, visibility before policy and state":
    var e = open(policyBytes(everythingFor(@["beta"])))
    # [SPEC CA l.810] A request is validated before anything it names is
    # resolved: a scope of another Runtime naming an unknown instance is
    # unsupported-scope, for an unknown consumer or target too.
    let foreign = meScope("zeta", instance = Opt.some("m-zz"), runtimeId = "rt-9")
    check e.evaluate("m-zz", @[foreign]).errorOf == CaCode.Unsupported_scope
    check e.issue("m-b", "m-zz", @[foreign]).issueErrorOf == CaCode.Unsupported_scope
    check e.evaluate("m-zz", @[callM1()]).errorOf == CaCode.Invalid_request
    check e.issue("m-b", "m-zz", @[callM1()]).issueErrorOf == CaCode.Invalid_request
    # Visibility before policy: a grant hidden from the caller is not found,
    # whether or not policy would let it revoke; a visible one is refused.
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    check e.revoke("m-c", g.grant_id).revokeErrorOf == CaCode.Grant_not_found
    check e.get("m-c", g.grant_id).getErrorOf == CaCode.Grant_not_found
    check e.revoke("m-a", g.grant_id).revokeErrorOf == CaCode.Not_authorised
    # Visibility and policy before state: an expired grant is not found when
    # hidden, refused when visible but not revocable, and not active only for
    # a caller that may revoke it.
    let x = e.issue("m-b", "m-a", @[callM1()], Opt.some(e.now + 5)).grantOf
    e.clock.advance(5)
    check e.revoke("m-c", x.grant_id).revokeErrorOf == CaCode.Grant_not_found
    check e.revoke("m-a", x.grant_id).revokeErrorOf == CaCode.Not_authorised
    check e.revoke("m-b", x.grant_id).revokeErrorOf == CaCode.Grant_not_active
    e.close()

  test "[TXT-0390] [TXT-0393] a refused revocation of a visible grant is not-authorised with a failure record; a repeat returns the grant and writes nothing":
    var e = open(
      policyBytes(
        everythingFor(@["beta"]) &
          @[
            inspectRule(
              subject(modules = @["gamma"]), audit = Opt.some(targetSubject(anyone()))
            )
          ]
      )
    )
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    check e.revoke("m-a", g.grant_id).revokeErrorOf == CaCode.Not_authorised
    check e.revoke("m-c", g.grant_id).revokeErrorOf == CaCode.Grant_not_found
    let first = e.revoke("m-b", g.grant_id).grantOf
    check same(e.revoke("m-b", g.grant_id).grantOf, first)
    let rs = e.query("m-c", QueryAuditRequest(grant_id: Opt.some(g.grant_id)))
    var successes, failures = 0
    for r in rs:
      if r.kind == AuditKind.Revoke_grant_success:
        inc successes
      if r.kind == AuditKind.Revoke_grant_failure:
        inc failures
    check successes == 1 # [SPEC CA l.811; G206]
    check failures == 2
    # a repeated protected revocation alike
    let p = e.a.issueProtected(Source, address("m-a"), @[callM1()]).get
    discard e.a.revokeProtected(Source, p.grant_id).get
    check same(
      e.a.revokeProtected(Source, p.grant_id).get, e.get("m-a", p.grant_id).grantOf
    )
    var protectedSuccesses = 0
    for r in e.query("m-c", QueryAuditRequest(grant_id: Opt.some(p.grant_id))):
      if r.kind == AuditKind.Revoke_grant_success:
        inc protectedSuccesses
    check protectedSuccesses == 1
    e.close()

  test "[CAP-0324] [CAP-0325] [CAP-0326] [CAP-0327] [CAP-0328] [CAP-0329] issuers: the caller, or the protected source without a consumer":
    var e = open(
      policyBytes(
        everythingFor(@["beta"]) &
          @[
            inspectRule(
              subject(modules = @["gamma"]),
              audit = Opt.some(targetSubject(anyone())),
              grants = Opt.some(targetSubject(anyone())),
            )
          ]
      )
    )
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    check g.issuer.kind == LogosNSCapabilityAuthorityGrantIssuerKind.Module
    check g.issuer.arm_Module.module == address("m-b")
    var raw = toCbor(
      IssueGrantRequest(
        consumer: address("m-b"), target: address("m-a"), scopes: @[callM1()]
      )
    )
    raw.entries.add((cbor("issuer"), cbor("x")))
    check decode(IssueGrantRequest, encodeCbor(raw)).isErr
    let p = e.a.issueProtected("boot.policy", address("m-a"), @[callM1()]).get
    check p.issuer.kind == LogosNSCapabilityAuthorityGrantIssuerKind.Protected_policy
    check p.issuer.arm_Protected_policy.source == "boot.policy"
    check e.a.issueProtected("Not Valid", address("m-a"), @[callM1()]).error.code ==
      CaCode.Invalid_request
    let rs = e.query("m-c", QueryAuditRequest(grant_id: Opt.some(p.grant_id)))
    check rs.len == 1
    check rs[0].arm_Issue_grant_success.consumer.isNone
    e.reopen(
      policyBytes(
        everythingFor(@["beta"]) &
          @[
            inspectRule(
              subject(modules = @["gamma"]),
              audit = Opt.some(targetSubject(anyone())),
              grants = Opt.some(targetSubject(anyone())),
            )
          ]
      )
    )
    check same(e.get("m-c", g.grant_id).grantOf.issuer, g.issuer)
    check same(e.get("m-c", p.grant_id).grantOf.issuer, p.issuer)
    e.close()

  test "[CAP-0145] [CAP-0146] [CAP-0147] the caller comes from context: another consumer or caller kind is not-authorised":
    var e = open(policyBytes(everythingFor(@["beta"])))
    let req = IssueGrantRequest(
      consumer: address("m-b"), target: address("m-a"), scopes: @[callM1()]
    )
    check e.a.issueGrant(moduleCaller("m-a"), req).issueErrorOf == CaCode.Not_authorised
    check e.a.issueGrant(systemCaller(), req).issueErrorOf == CaCode.Not_authorised
    check e.a.evaluate(moduleCaller("m-a"), evalRequest("m-a", @[callM1()])).errorOf ==
      CaCode.Not_authorised
    check e.a.getGrant(
      moduleCaller("m-a"), GetGrantRequest(consumer: address("m-b"), grant_id: "g")
    ).getErrorOf == CaCode.Not_authorised
    e.close()

  test "[CAP-0148] [CAP-0011] protected and module grants behave alike":
    var e = open(
      policyBytes(
        everythingFor(@["beta"]) &
          @[revokeRule(subject(modules = @["beta"]), targetSubject(anyone()))]
      )
    )
    let p = e.a.issueProtected(
      Source, address("m-a"), @[callM1()], Opt.some(e.now + 1_000)
    ).get
    check e.evaluate("m-a", @[callM1()]).decisionOf.grant_ids.get == @[p.grant_id]
    discard e.revoke("m-b", p.grant_id).grantOf
    check e.evaluate("m-a", @[callM1()]).decisionOf.denialOf == DenialKind.Grant_revoked
    let q = e.a.issueProtected(
      Source, address("m-c"), @[callM1()], Opt.some(e.now + 1_000)
    ).get
    discard e.a.revokeProtected(Source, q.grant_id).get
    check e.a.revokeProtected(Source, "g-none").error.code == CaCode.Grant_not_found
    e.close()

  test "[CAP-0336] a grant for one instance never supports another of the same module":
    let facts = fakeFacts()
    check facts.putInstance("m-a2", InstanceFacts(module: "alpha")).isOk
    var e = open(policyBytes(everythingFor(@["beta"])), facts = facts)
    discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    check e.evaluate("m-a2", @[callM1()]).decisionOf.denialOf == DenialKind.Not_granted
    e.close()

  test "[CAP-0122] [CAP-0252] a grant or decision id in a request field authorizes nothing":
    var e = open(policyBytes(everythingFor(@["beta"]) & @[alphaCalls()]))
    let d = e.evaluate("m-a", @[callM1()]).decisionOf
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    check e.evaluate("m-c", @[callScope(root(M1), route = d.decision_id)]).decisionOf.denialOf ==
      DenialKind.Not_granted
    check e.evaluate("m-c", @[callScope(root(M1), route = g.grant_id)]).decisionOf.denialOf ==
      DenialKind.Not_granted
    e.close()

  test "[IMPL] retention: past the bound the oldest terminal grant goes; with all active issuance is authority-unavailable":
    var limits = AuthorityLimits()
    limits.maxGrants = 3
    var e = open(policyBytes(everythingFor(@["beta"])), limits)
    var ids: seq[string]
    for i in 0 ..< 3:
      ids.add e.issue("m-b", "m-a", @[callM1()]).grantOf.grant_id
    check e.issue("m-b", "m-a", @[callM1()]).issueErrorOf == CaCode.Authority_unavailable
    e.clock.advance(1)
    discard e.revoke("m-b", ids[1]).grantOf
    e.clock.advance(1)
    discard e.revoke("m-b", ids[0]).grantOf
    discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    check e.get("m-a", ids[1]).getErrorOf == CaCode.Grant_not_found
    check e.get("m-a", ids[0]).grantOf.statusKind == GrantStatusKind.Revoked
    check not (e.dir / GrantsDir / (ids[1] & ".cbor")).fileExists
    e.close()

# D5 ------------------------------------------------------------------------------------

var
  gate: Atomic[bool]
  inSink: Atomic[bool] ## the CA thread is inside `blockSink`

proc blockSink(env: pointer) {.nimcall, gcsafe, raises: [].} =
  inSink.store(true)
  while not gate.load:
    sleep(1)

type ProtectedJob = object
  a: Authority

proc protectedIssue(j: ptr ProtectedJob) {.thread.} =
  discard j.a.issueProtected(Source, address("m-a"), @[callScope(root(M1))])

suite "cap.grants: giving up (D5)":
  test "[IMPL] D5: a module request withdrawn before the CA thread claims it is never processed":
    var limits = AuthorityLimits()
    limits.moduleTimeoutMs = 50
    var e = open(
      policyBytes(
        everythingFor(@["beta"]) &
          @[
            inspectRule(
              subject(modules = @["gamma"]), audit = Opt.some(targetSubject(anyone()))
            )
          ]
      ),
      limits,
    )
    gate.store(false)
    inSink.store(false)
    e.sink.setHook(blockSink)
    var job = ProtectedJob(a: e.a)
    var th: Thread[ptr ProtectedJob]
    createThread(th, protectedIssue, addr job)
    # The CA thread is held inside the sink of the protected issuance: the
    # module request below is never claimed before its 50 ms run out.
    while not inSink.load:
      sleep(1)
    let r = e.issue("m-b", "m-c", @[callM1()])
    check r.issueErrorOf == CaCode.Authority_unavailable
    gate.store(true)
    joinThread(th)
    e.sink.setHook(nil)
    let rs = e.query("m-c", QueryAuditRequest(target: Opt.some(address("m-c"))))
    check rs.len == 0
    e.close()

# cap.list -------------------------------------------------------------------------------

suite "cap.list: list_grants":
  proc lst(
      e: Env,
      caller: string,
      limit = Opt.none(uint16),
      cursor = Opt.none(string),
      target = Opt.none(Address),
  ): ListGrantsResponse =
    e.a.listGrants(
      moduleCaller(caller),
      ListGrantsRequest(
        consumer: address(caller), limit: limit, cursor: cursor, target: target
      ),
    )

  test "[CAP-0330] [CAP-0134] ascending ids; limit 0 and 1001 are invalid-request":
    var e = open(policyBytes(everythingFor(@["beta"])))
    for i in 0 ..< 4:
      discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    let gs = e.lst("m-a").listOf.grants
    check gs.len == 4
    for i in 1 ..< gs.len:
      check gs[i - 1].grant_id < gs[i].grant_id
    check e.lst("m-a", Opt.some(0'u16)).listErrorOf.code.kind == CaCode.Invalid_request
    check e.lst("m-a", Opt.some(1001'u16)).listErrorOf.code.kind ==
      CaCode.Invalid_request
    e.close()

  test "[CAP-0135] [CAP-0136] [CAP-0333] hidden grants never count":
    var e = open(policyBytes(everythingFor(@["beta"])))
    for i in 0 ..< 5:
      discard e.issue("m-b", "m-a", @[callM1()]).grantOf
      discard e.issue("m-b", "m-c", @[callM1()]).grantOf
    let five = e.lst("m-a", Opt.some(5'u16)).listOf
    check five.grants.len == 5 and five.next_cursor.isNone
    var counts: seq[int]
    var cursor = Opt.none(string)
    while true:
      let page = e.lst("m-a", Opt.some(2'u16), cursor).listOf
      counts.add page.grants.len
      if page.next_cursor.isNone:
        break
      cursor = page.next_cursor
    check counts == @[2, 2, 1]
    e.close()

  test "[CAP-0331] a continuation is live":
    var e = open(policyBytes(everythingFor(@["beta"])))
    var ids: seq[string]
    for i in 0 ..< 3:
      ids.add e.issue("m-b", "m-a", @[callM1()]).grantOf.grant_id
    let page = e.lst("m-a", Opt.some(1'u16)).listOf
    let later = e.issue("m-b", "m-a", @[callM1()]).grantOf
    var seen: seq[string] = @[page.grants[0].grant_id]
    var cursor = page.next_cursor
    while cursor.isSome:
      let p = e.lst("m-a", Opt.some(1'u16), cursor).listOf
      for g in p.grants:
        seen.add g.grant_id
      cursor = p.next_cursor
    check later.grant_id in seen
    check seen.len == 4
    e.close()

  test "[CAP-0334] [CAP-0335] stale, foreign, changed, tampered and pre-restart cursors fail alike":
    var e = open(
      policyBytes(
        everythingFor(@["beta"]) &
          @[inspectRule(anyone(), grants = Opt.some(targetSubject(anyone())))]
      )
    )
    for i in 0 ..< 3:
      discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    let c = e.lst("m-a", Opt.some(1'u16)).listOf.next_cursor.get
    let bad = e.lst("m-b", Opt.some(1'u16), Opt.some(c)).listErrorOf
    check bad.code.kind == CaCode.Invalid_request
    check e.lst("m-a", Opt.some(2'u16), Opt.some(c)).listErrorOf.same(bad)
    check e
      .lst("m-a", Opt.some(1'u16), Opt.some(c), Opt.some(address("m-a"))).listErrorOf
      .same(bad)
    var tampered = c
    tampered[^2] = (if tampered[^2] == 'A': 'B' else: 'A')
    check e.lst("m-a", Opt.some(1'u16), Opt.some(tampered)).listErrorOf.same(bad)
    check e.lst("m-a", Opt.some(1'u16), Opt.some(c)).kind ==
      LogosNSCapabilityAuthorityListGrantsResponseKind.Map_grants
    e.clock.advance(601_000)
    check e.lst("m-a", Opt.some(1'u16), Opt.some(c)).listErrorOf.same(bad)
    e.clock.advance(-601_000)
    e.reopen(
      policyBytes(
        everythingFor(@["beta"]) &
          @[inspectRule(anyone(), grants = Opt.some(targetSubject(anyone())))]
      )
    )
    check e.lst("m-a", Opt.some(1'u16), Opt.some(c)).listErrorOf.same(bad)
    e.close()

  test "[CAP-0332] responses are cut to the budget, with a cursor":
    var limits = AuthorityLimits()
    limits.responseBudget = 600
    var e = open(policyBytes(everythingFor(@["beta"])), limits)
    for i in 0 ..< 6:
      discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    let page = e.lst("m-a").listOf
    check page.grants.len >= 1 and page.grants.len < 6
    check page.next_cursor.isSome
    e.close()

  test "[CAP-0249] [CAP-0250] [CAP-0262] [CAP-0263] [TXT-0388] visibility: hidden is not found, self sees its own, revoke implies inspect, fields unchanged":
    var e = open(policyBytes(everythingFor(@["beta"])))
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    check e.get("m-c", g.grant_id).getErrorOf == CaCode.Grant_not_found
    check e.get("m-c", "g-unknown").getErrorOf == CaCode.Grant_not_found
    check same(e.get("m-a", g.grant_id).grantOf, g)
    check same(e.get("m-b", g.grant_id).grantOf, g)
    check encode(e.get("m-b", g.grant_id).grantOf).get == encode(g).get
    e.close()

# cap.audit ---------------------------------------------------------------------------

suite "cap.audit: query_audit":
  test "[CAP-0386] equal timestamps come back in reverse recording order":
    var e = open(
      policyBytes(
        @[alphaCalls(), inspectRule(anyone(), audit = Opt.some(targetSelf()))]
      )
    )
    var ids: seq[string]
    for i in 0 ..< 3:
      ids.add e.evaluate("m-a", @[callM1()]).decisionOf.decision_id
    let rs = e.query("m-a")
    check rs.len == 3
    for i in 0 ..< 3:
      check rs[i].decisionId.get == ids[2 - i]
    e.close()

  test "[CAP-0387] since is inclusive, until exclusive; since > until is invalid-request":
    var e = open(
      policyBytes(
        @[alphaCalls(), inspectRule(anyone(), audit = Opt.some(targetSelf()))]
      )
    )
    let t0 = e.now
    discard e.evaluate("m-a", @[callM1()])
    e.clock.advance(10)
    discard e.evaluate("m-a", @[callM1()])
    check e.query(
      "m-a", QueryAuditRequest(since: Opt.some(t0), until: Opt.some(t0 + 10))
    ).len == 1
    check e.query("m-a", QueryAuditRequest(since: Opt.some(t0 + 10))).len == 1
    check e.query("m-a", QueryAuditRequest(since: Opt.some(t0), until: Opt.some(t0))).len ==
      0
    check e.a.queryAudit(
      moduleCaller("m-a"),
      QueryAuditRequest(
        consumer: address("m-a"), since: Opt.some(t0 + 1), until: Opt.some(t0)
      ),
    ).queryErrorOf == CaCode.Invalid_request
    e.close()

  test "[IMPL-DECISION G51] a query_audit result over the response budget keeps the most recent records that fit":
    var limits = AuthorityLimits()
    limits.responseBudget = 1_000
    var e = open(
      policyBytes(
        @[alphaCalls(), inspectRule(anyone(), audit = Opt.some(targetSelf()))]
      ),
      limits,
    )
    var ids: seq[string]
    for i in 0 ..< 20:
      ids.add e.evaluate("m-a", @[callM1()]).decisionOf.decision_id
      e.clock.advance(1)
    let rs = e.query("m-a")
    check rs.len >= 1 and rs.len < 20
    for i in 0 ..< rs.len:
      check rs[i].decisionId.get == ids[19 - i]
    e.close()

  test "[IMPL] at most 1,000 records come back":
    var e = open(
      policyBytes(
        @[alphaCalls(), inspectRule(anyone(), audit = Opt.some(targetSelf()))]
      )
    )
    for i in 0 ..< 1_005:
      discard e.evaluate("m-a", @[callM1()])
    check e.query("m-a").len == 1_000
    e.close()

  test "[CAP-0243] [CAP-0421] [CAP-0419] [CAP-0420] records outside inspect.audit are omitted whole; each decodes as its variant":
    var e = open(
      policyBytes(
        @[
          alphaCalls(),
          inspectRule(
            subject(modules = @["beta"]),
            audit = Opt.some(targetSubject(subject(modules = @["alpha"]))),
          ),
        ]
      )
    )
    discard e.evaluate("m-a", @[callM1()])
    discard e.evaluate("m-c", @[callM1()])
    let rs = e.query("m-b")
    check rs.len == 1
    check rs[0].consumer.get.asModule == address("m-a")
    check e.query("m-c").len == 0
    for r in rs:
      check same(decode(AuditRecord, encode(r).get).get, r)
    e.close()

  test "[CAP-0203] a revoke-grant failure names its target only when the grant is visible":
    var e = open(
      policyBytes(
        everythingFor(@["beta"]) &
          @[
            inspectRule(
              subject(modules = @["gamma"]), audit = Opt.some(targetSubject(anyone()))
            )
          ]
      )
    )
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    discard e.revoke("m-c", g.grant_id) # hidden from m-c
    discard e.revoke("m-a", g.grant_id) # visible to m-a, not revocable
    var hidden, shown = 0
    for r in e.query("m-c", QueryAuditRequest(grant_id: Opt.some(g.grant_id))):
      if r.kind == AuditKind.Revoke_grant_failure:
        if r.arm_Revoke_grant_failure.target.isNone:
          inc hidden
        else:
          inc shown
    check hidden == 1 and shown == 1
    e.close()

  test "[CAP-0271] [CAP-0272] filters may name a retired address":
    var e = open(
      policyBytes(
        @[
          alphaCalls(),
          inspectRule(
            subject(modules = @["beta"]), audit = Opt.some(targetSubject(anyone()))
          ),
        ]
      )
    )
    discard e.evaluate("m-a", @[callM1()])
    check e.facts.removeInstance("m-a").isOk
    check e.query(
      "m-b", QueryAuditRequest(record_consumer: Opt.some(toConsumer(address("m-a"))))
    ).len == 1
    e.close()

  test "[CAP-0244] [CAP-0264] [CAP-0245] records carry only their schema fields, never the local subject detail":
    var e = open(
      policyBytes(
        everythingFor(@["beta"]) &
          @[
            alphaCalls(),
            inspectRule(
              subject(modules = @["gamma"]), audit = Opt.some(targetSubject(anyone()))
            ),
          ]
      )
    )
    discard e.evaluate("m-a", @[callM1()])
    discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    let allowedKeys = [
      "timestamp", "operation", "outcome", "consumer", "decision_id", "scopes",
      "denial", "error", "target", "grant_id", "commitments",
    ]
    for r in e.query("m-c"):
      let v = toCbor(r)
      for (k, _) in v.entries:
        check k.text in allowedKeys
    e.close()

  test "[CAP-0422] [CAP-0424] [CAP-0425] [CAP-0426] issue_grant with a permission scope records a failure without scopes":
    var e = open(
      policyBytes(
        everythingFor(@["beta"]) &
          @[
            inspectRule(
              subject(modules = @["gamma"]), audit = Opt.some(targetSubject(anyone()))
            )
          ]
      )
    )
    var scopes = @[callM1(), permissionScope()]
    sortSet(scopes)
    check e.issue("m-b", "m-a", scopes).issueErrorOf == CaCode.Unknown_permission
    let rs = e.query("m-c")
    check rs.len == 1
    let f = rs[0].arm_Issue_grant_failure
    check f.scopes.isNone
    check f.consumer == address("m-b") and f.target == address("m-a")
    check f.error.kind == CaCode.Unknown_permission
    e.close()

# cap.notify ------------------------------------------------------------------------------

var order: Atomic[int]

type EvalJob = object
  a: Authority
  go: Atomic[bool]
  allowed: Atomic[bool]

var evalJob: EvalJob

proc startEval(env: pointer) {.nimcall, gcsafe, raises: [].} =
  {.cast(gcsafe).}:
    evalJob.go.store(true)

proc evalThread(j: ptr EvalJob) {.thread.} =
  while not j.go.load:
    sleep(1)
  let r = j.a.evaluateEngine(evalRequest("m-a", @[callScope(root(M1))]))
  j.allowed.store(
    r.isOk and r.get.result.kind == LogosNSCapabilityAuthorityDecisionResultKind.Allow
  )

suite "cap.notify: the engine notification path":
  test "[CAP-0178] [CAP-0180] [CAP-0181] one grant_changed per transition, before the reply, with the state already active":
    var e = open(policyBytes(everythingFor(@["beta"])))
    e.sink.order = addr order
    evalJob.a = e.a
    evalJob.go.store(false)
    evalJob.allowed.store(false)
    e.sink.setHook(startEval)
    var th: Thread[ptr EvalJob]
    createThread(th, evalThread, addr evalJob)
    let g = e.issue("m-b", "m-a", @[callM1()], Opt.some(e.now + 1_000)).grantOf
    let repliedAt = order.fetchAdd(1)
    check e.sink.notifiedAt.load < repliedAt
    joinThread(th)
    check evalJob.allowed.load
    e.sink.setHook(nil)
    check e.sink.drain().len == 1
    discard e.revoke("m-b", g.grant_id).grantOf
    check e.sink.drain().len == 1
    discard e.revoke("m-b", g.grant_id).grantOf
    check e.sink.drain().len == 0
    let h = e.issue("m-b", "m-a", @[callM1()], Opt.some(e.now + 1_000)).grantOf
    discard e.sink.drain()
    e.clock.advance(1_000)
    e.a.tick()
    let evs = e.sink.drain()
    check evs.len == 1 and evs[0].grant.grant_id == h.grant_id
    e.close()

  test "[CAP-0182] an evaluation after revoke_grant returned never uses the grant":
    var e = open(policyBytes(everythingFor(@["beta"])))
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    discard e.revoke("m-b", g.grant_id).grantOf
    check not e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    e.close()

  test "[CAP-0179] [CAP-0163] replacePolicy emits one policy_changed with both revisions and provably complete affected_executions; an equal digest changes nothing":
    let p1 = policyBytes(@[alphaCalls()])
    var e = open(p1)
    check e.a.replacePolicy(p1).get == 1
    check e.sink.drain().len == 0
    let p2 = policyBytes(@[alphaCalls(), inspectRule(anyone(), policyChanges = true)])
    check e.a.replacePolicy(p2).get == 2
    let evs = e.sink.drain()
    check evs.len == 1
    check evs[0].kind == aePolicyChanged
    check evs[0].policy.previous_policy_revision == 1
    check evs[0].policy.policy_revision == 2
    # [RDC-F1] Adding an inspect rule provably affects zero executions.
    check evs[0].policy.affected_executions == Opt.some(newSeq[Address]())
    check e.a.replacePolicy(p2).get == 2
    check e.sink.drain().len == 0
    # Adding a wildcard module-execution deny omits affected_executions (fail closed).
    let p3 = policyBytes(
      @[
        alphaCalls(),
        inspectRule(anyone(), policyChanges = true),
        denyRule(
          subject(modules = @["beta"]),
          @[mePattern(anyone(), @[LcnApModuleExecutionActionsLIChoiceKind.Start])],
        ),
      ]
    )
    check e.a.replacePolicy(p3).get == 3
    let evs3 = e.sink.drain()
    check evs3.len == 1
    check evs3[0].policy.affected_executions.isNone
    check e.query("m-a").len == 2
    check e.a.replacePolicy(@[1'u8, 2, 3]).isErr
    e.close()

  test "[IMPL] a failing sink makes every later evaluation authority-unavailable":
    var e = open(policyBytes(everythingFor(@["beta"]) & @[alphaCalls()]))
    e.sink.setFailing(true)
    discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    check e.evaluate("m-a", @[callM1()]).errorOf == CaCode.Authority_unavailable
    e.close()

# cap.persist ----------------------------------------------------------------------------

suite "cap.persist: state across restarts and failures":
  test "[CAP-0326] [IMPL] a restart keeps grants, issuers, audit order and seq, decision ids and the revision":
    let p = policyBytes(
      everythingFor(@["beta"]) &
        @[
          alphaCalls(),
          inspectRule(
            subject(modules = @["gamma"]),
            audit = Opt.some(targetSubject(anyone())),
            grants = Opt.some(targetSubject(anyone())),
          ),
        ]
    )
    var e = open(p)
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    discard e.evaluate("m-a", @[callM1()])
    e.clock.advance(5)
    discard e.revoke("m-b", g.grant_id).grantOf
    let before = e.query("m-c")
    e.reopen(p)
    check e.get("m-c", g.grant_id).grantOf.statusKind == GrantStatusKind.Revoked
    check same(e.query("m-c"), before)
    check e.a.policyRevision == 1
    discard e.evaluate("m-a", @[callM1()])
    let after = e.query("m-c")
    check after.len == before.len + 1
    check after[0].kind == AuditKind.Evaluate_allow
    e.close()

  test "[CAP-0144] [IMPL] an expiry that fell due while the CA was down is recorded once, at expires_at":
    let p = policyBytes(everythingFor(@["beta"]))
    var e = open(p)
    let exp = e.now + 1_000
    let g = e.issue("m-b", "m-a", @[callM1()], Opt.some(exp)).grantOf
    closeAuthority(e.a)
    e.clock.advance(5_000)
    e.a = openTest(e.dir, p, e.facts, e.clock, e.sink.sink)
    e.a.tick()
    var rs = e.query("m-a", QueryAuditRequest(grant_id: Opt.some(g.grant_id)))
    check rs.len == 2
    check rs[0].arm_Grant_expired_success.timestamp == exp
    e.reopen(p)
    e.a.tick()
    rs = e.query("m-a", QueryAuditRequest(grant_id: Opt.some(g.grant_id)))
    check rs.len == 2
    e.close()

  test "[IMPL] a failed write fails closed, evaluation keeps working, and the next success clears it":
    var e = open(policyBytes(everythingFor(@["beta"]) & @[alphaCalls()]))
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    discard e.sink.drain()
    e.a.injectWriteFailures(all = true)
    check e.issue("m-b", "m-a", @[callM1()]).issueErrorOf == CaCode.Authority_unavailable
    check e.revoke("m-b", g.grant_id).revokeErrorOf == CaCode.Authority_unavailable
    check e.sink.drain().len == 0
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    e.a.injectWriteFailures()
    discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    discard e.revoke("m-b", g.grant_id).grantOf
    e.close()

  test "[CAP-0438] [CAP-0440] [CAP-0441] [CAP-0442] [CAP-0443] [IMPL-DECISION G376] a decision only after its record is acknowledged; a failed audit write closes evaluation until a write succeeds":
    var limits = AuthorityLimits()
    limits.maxUnwritten = 3
    var e = open(
      policyBytes(
        @[alphaCalls(), inspectRule(anyone(), audit = Opt.some(targetSelf()))]
      ),
      limits,
    )
    # Acknowledged at the append, under the backlog bound: readable at once,
    # before any write.
    e.a.injectWriteFailures(all = true)
    for i in 0 ..< 3:
      check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check e.query("m-a").len == 3
    # The backlog is full: no decision, and no record past the bound (l.1212).
    check e.evaluate("m-a", @[callM1()]).errorOf == CaCode.Authority_unavailable
    check e.query("m-a").len == 3
    e.a.injectWriteFailures()
    e.a.flushAudit()
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    # One failed write closes evaluation at once; the failure record is still
    # attempted, with the scopes (l.1211).
    e.a.injectWriteFailures(next = 1)
    e.a.flushAudit()
    check e.evaluate("m-a", @[callM1()]).errorOf == CaCode.Authority_unavailable
    let rs = e.query("m-a")
    check rs[0].kind == AuditKind.Evaluate_failure
    check rs[0].arm_Evaluate_failure.scopes.isSome
    # A successful retry opens it again.
    e.a.flushAudit()
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    e.close()

  test "[IMPL-DECISION G376] with audit.records at 1,024 and every write failing, no acknowledged record is dropped: evaluation fails closed at the backlog bound":
    var limits = AuthorityLimits()
    limits.maxUnwritten = 1_100
    var e = open(
      policyBytes(
        @[alphaCalls(), inspectRule(anyone(), audit = Opt.some(targetSelf()))],
        records = Opt.some(1_024'u64),
      ),
      limits,
    )
    e.a.injectWriteFailures(all = true)
    let first = e.evaluate("m-a", @[callM1()]).decisionOf.decision_id
    var allowed = 1
    for i in 1 ..< 1_100:
      if e.evaluate("m-a", @[callM1()]).decisionOf.allowed:
        inc allowed
    check allowed == 1_100
    check e.evaluate("m-a", @[callM1()]).errorOf == CaCode.Authority_unavailable
    check e.query("m-a", QueryAuditRequest(decision_id: Opt.some(first))).len == 1
    # Once written, retention drops the oldest segments again.
    e.a.injectWriteFailures()
    e.a.flushAudit()
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check e.query("m-a", QueryAuditRequest(decision_id: Opt.some(first))).len == 0
    e.close()

  test "[CAP-0437] an admission failure answers the same whatever the audit state":
    var limits = AuthorityLimits()
    limits.maxUnwritten = 3 # the two failure records of the first pass, and one allow
    var e = open(policyBytes(@[alphaCalls()]), limits)
    let b = callScope(root(M1), provider = "p-b")
    let a = callScope(root(M1), provider = "p-a")
    var unordered = @[a, b]
    if isSet(unordered):
      unordered = @[b, a]
    let over = overMaxScopes()
    for full in [false, true]:
      checkpoint $full
      if full:
        e.a.injectWriteFailures(all = true)
        check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
        check e.evaluate("m-a", @[callM1()]).errorOf == CaCode.Authority_unavailable
      check e.evaluate("m-a", unordered).errorOf == CaCode.Invalid_request
      check e.evaluate("m-a", over).errorOf == CaCode.Invalid_request
    e.a.injectWriteFailures()
    e.close()

  test "[IMPL] the start is refused, files unchanged, for a foreign runtime, another contract, a corrupt grant, an unknown format or a held lock (G111)":
    let p = policyBytes(everythingFor(@["beta"]))
    var e = open(p)
    discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    check openAuthority(testConfig(e.dir, p, e.facts, e.clock, e.sink.sink)).error
      .contains("in use")
    closeAuthority(e.a)
    let meta = readFile(e.dir / MetaName)
    check openAuthority(
      testConfig(e.dir, p, e.facts, e.clock, e.sink.sink, runtimeId = "rt-9")
    ).isErr
    check readFile(e.dir / MetaName) == meta
    var m = decode(LcnAsMeta, meta.toOpenArrayByte(0, meta.high)).get
    m.contract = root(9)
    writeFile(e.dir / MetaName, encode(m).get)
    check openAuthority(testConfig(e.dir, p, e.facts, e.clock, e.sink.sink)).error
      .contains("contract")
    var v = toCbor(decode(LcnAsMeta, meta.toOpenArrayByte(0, meta.high)).get)
    for (k, x) in v.entries.mitems:
      if k.text == "format":
        x = cbor("logos-core-nim.authority-state.v2")
    writeFile(e.dir / MetaName, encodeCbor(v))
    check openAuthority(testConfig(e.dir, p, e.facts, e.clock, e.sink.sink)).isErr
    writeFile(e.dir / MetaName, meta)
    writeFile(e.dir / GrantsDir / "g-bad.cbor", "not cbor")
    check openAuthority(testConfig(e.dir, p, e.facts, e.clock, e.sink.sink)).isErr
    check readFile(e.dir / GrantsDir / "g-bad.cbor") == "not cbor"
    removeFile(e.dir / GrantsDir / "g-bad.cbor")
    e.a = openTest(e.dir, p, e.facts, e.clock, e.sink.sink)
    e.close()

  test "[IMPL] C8: the refusal fires only for a really foreign id":
    let p = policyBytes(everythingFor(@["beta"]))
    var e = open(p)
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    e.reopen(p)
    check e.get("m-a", g.grant_id).grantOf.grant_id == g.grant_id
    closeAuthority(e.a)
    check openAuthority(
      testConfig(e.dir, p, e.facts, e.clock, e.sink.sink, runtimeId = "rt-2")
    ).error
      .contains("rt-1")
    e.a = openTest(e.dir, p, e.facts, e.clock, e.sink.sink)
    e.close()

  test "[IMPL] audit is on disk after close, and retention drops whole segments and advances the floor":
    var limits = AuthorityLimits()
    limits.segmentRecords = 4
    let p = policyBytes(
      @[alphaCalls(), inspectRule(anyone(), audit = Opt.some(targetSelf()))],
      records = Opt.some(1_024'u64),
    )
    var e = open(p, limits)
    for i in 0 ..< 1_030:
      discard e.evaluate("m-a", @[callM1()])
    closeAuthority(e.a)
    let m = decode(
      LcnAsMeta,
      readFile(e.dir / MetaName).toOpenArrayByte(0, readFile(e.dir / MetaName).high),
    ).get
    check m.audit_floor > 0
    var onDisk = 0
    for name in walkDir(e.dir / AuditDir, relative = true):
      let data = readFile(e.dir / AuditDir / name.path)
      let s = decode(LcnAsSegment, data.toOpenArrayByte(0, data.high)).get
      check s.first >= m.audit_floor
      onDisk += s.records.len
    check onDisk <= 1_024 and onDisk > 1_024 - 4
    e.a = openTest(e.dir, p, e.facts, e.clock, e.sink.sink, limits)
    check e.query("m-a").len == 1_000
    e.close()

proc tcpAddr(
    host = "127.0.0.1", port = 4433'u16, profile = "logos.remote.tls-tcp"
): RemoteListenerAddress =
  RemoteListenerAddress(
    kind: RemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
    arm_logos_NS_runtime_Tls_tcp_runtime_address:
      LogosNSRuntimeTlsTcpRuntimeAddress(host: host, port: port, profile: profile),
  )

proc apTcpAddr(
    host = "127.0.0.1", port = 4433'u16, profile = "logos.remote.tls-tcp"
): LcnApRemoteAddress =
  LcnApRemoteAddress(
    kind: LcnApRemoteAddressKind.Tls_tcp,
    arm_Tls_tcp: LcnApRemoteAddressARTlsTcpMap(host: host, port: port, profile: profile),
  )

# Open Admission consumers: anyone who reaches such a listener is one, and causes an
# evaluation with each connection.

proc admissionRule(): LcnApRule =
  ## Every admission to `p-open`'s export is allowed for 15 s.
  LcnApRule(
    kind: LcnApRuleKind.lcn_Ap_allow,
    arm_lcn_Ap_allow: LcnApAllow(
      subject: LcnApSubject(admission: Opt.some(true)),
      scopes: @[
        LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_admission,
          arm_lcn_Ap_admission: LcnApAdmission(
            `export`: LcnApExportReference(
              listener: apTcpAddr(port = 4444, profile = "logos.remote.open.tls-tcp"),
              provider: "p-open",
            ),
            validity_ms: Opt.some(15_000'u64),
          ),
        )
      ],
    ),
  )

proc admit(a: Authority, n: int): EvaluateResponse =
  ## The evaluation that the `n`th anonymous connection causes.
  var id = newSeq[byte](32)
  for i in 0 ..< 4:
    id[i] = byte((n shr (8 * i)) and 255)
  a.evaluate(
    systemCaller(),
    EvaluateRequest(
      consumer: toConsumer(AdmissionRef(target_runtime: Rt, admission_id: id)),
      scopes: @[
        toScope(
          AdmissionScope(
            `export`: ExportRef(
              listener: tcpAddr(port = 4444, profile = "logos.remote.open.tls-tcp"),
              provider: "p-open",
            )
          )
        )
      ],
    ),
  )

proc admit(e: Env, n: int): EvaluateResponse =
  e.a.admit(n)

proc segments(e: Env): seq[LcnAsSegment] =
  ## The audit segments on disk, by their first record.
  for name in walkDir(e.dir / AuditDir, relative = true):
    if name.kind != pcFile:
      continue
    let data = readFile(e.dir / AuditDir / name.path)
    result.add(decode(LcnAsSegment, data.toOpenArrayByte(0, data.high)).get)
  result.sort(
    proc(a, b: LcnAsSegment): int =
      cmp(a.first, b.first)
  )

proc admissions(s: LcnAsSegment): int =
  s.records.countIt(AuditRecord.decode(it.record).get.ofAdmission)

proc meta(e: Env): LcnAsMeta =
  let data = readFile(e.dir / MetaName)
  decode(LcnAsMeta, data.toOpenArrayByte(0, data.high)).get

suite "cap.audit: the records of Open Admission consumers are kept apart (CA §9 l.1202)":
  test "[IMPL-DECISION G1357] any number of their evaluations pushes out no record of another consumer, also after a restart":
    let p = policyBytes(
      @[
        alphaCalls(),
        admissionRule(),
        inspectRule(anyone(), audit = Opt.some(targetSelf())),
      ],
      records = Opt.some(1_024'u64),
    )
    var e = open(p)
    let mine = e.evaluate("m-a", @[callM1()]).decisionOf.decision_id
    for n in 1 .. 3_000:
      doAssert e.admit(n).decisionOf.allowed
    let q = QueryAuditRequest(decision_id: Opt.some(mine))
    check e.query("m-a", q).len == 1
    e.reopen(p)
    check e.query("m-a", q).len == 1
    # Their records and the others' never share a segment.
    for s in e.segments():
      check s.admissions in [0, s.records.len]
    # The other consumers' own bound holds as before.
    for _ in 1 .. 1_400:
      doAssert e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    e.a.flushAudit() # only what is written goes
    check e.query("m-a", q).len == 0
    e.close()

  test "[IMPL-DECISION G1357] an event's publication to their route is evaluated for the provider, and its record is one of theirs, allowed or not":
    proc publish(route: string): Scope =
      pa(
        @[PaActionKind.Publish_event],
        providers = Opt.some(@[providerAddr("p-a")]),
        routes = Opt.some(@[route]),
        access = access(publish = Opt.some(@[root(5)])),
      )

    var e =
      open(policyBytes(@[alphaCalls(), admissionRule()], records = Opt.some(1_024'u64)))
    let local = e.evaluate("m-a", @[publish("route-0123-1")]).decisionOf
    let theirs =
      e.evaluate("m-a", @[publish(AdmissionRoutePrefix & "0123-2")]).decisionOf
    check local.allowed == theirs.allowed
    e.a.flushAudit()
    let parts = e.segments()
    check parts.len == 2
    for s in parts:
      check s.records.len == 1
    check parts.mapIt(it.admissions) == @[0, 1]
    e.close()

  test "[IMPL-DECISION G1357] audit.admission_records bounds them, 1,024 to 1,048,576, 16,384 without it; the oldest segment goes first":
    let rules = @[
      alphaCalls(),
      admissionRule(),
      inspectRule(anyone(), audit = Opt.some(targetSelf())),
    ]
    check loadPolicy(policyBytes(rules)).get.admissionRecords == 16_384
    for n in [1_023'u64, 1_048_577]:
      check loadPolicy(policyBytes(rules, admissionRecords = Opt.some(n))).error ==
        "policy: audit.admission_records is outside 1024..1048576"
    var limits = AuthorityLimits()
    limits.segmentRecords = 4
    let p = policyBytes(rules, admissionRecords = Opt.some(1_024'u64))
    var e = open(p, limits)
    let mine = e.evaluate("m-a", @[callM1()]).decisionOf.decision_id
    for n in 1 .. 1_030:
      doAssert e.admit(n).decisionOf.allowed
    closeAuthority(e.a)
    let m = e.meta()
    check m.audit_floor == 0
    check m.admission_floor.get(0) > 0
    var kept = 0
    for s in e.segments():
      let n = s.admissions
      kept += n
      check n == 0 or s.first >= m.admission_floor.get(0)
    check kept <= 1_024 and kept > 1_024 - 4
    e.a = openTest(e.dir, p, e.facts, e.clock, e.sink.sink, limits)
    check e.query("m-a", QueryAuditRequest(decision_id: Opt.some(mine))).len == 1
    # What the next one drops is an admission's again.
    for n in 1_031 .. 1_040:
      doAssert e.admit(n).decisionOf.allowed
    e.a.flushAudit()
    check e.meta().admission_floor.get(0) > m.admission_floor.get(0)
    check e.meta().audit_floor == 0
    check e.query("m-a", QueryAuditRequest(decision_id: Opt.some(mine))).len == 1
    e.close()

  test "[IMPL-DECISION G1370] a record on disk in a full segment is not held in its encoded form too; it is read as before, and what is written later is whole, also after a restart":
    var limits = AuthorityLimits()
    limits.segmentRecords = 4
    let p = policyBytes(
      @[alphaCalls(), inspectRule(anyone(), audit = Opt.some(targetSelf()))]
    )
    var e = open(p, limits)
    for i in 0 ..< 42:
      discard e.evaluate("m-a", @[callM1()])
    let held = e.a.flushAudit()
    let before = e.query("m-a")
    check before.len == 42
    var
      onDisk = 0
      bytes = 0
    for s in e.segments():
      onDisk += s.records.len
      for r in s.records:
        bytes += r.record.len
    check onDisk == 42
    # Of 42 records the last two are in a segment that is written again.
    check held in 1 .. bytes div 42 * 3
    closeAuthority(e.a)
    e.a = openTest(e.dir, p, e.facts, e.clock, e.sink.sink, limits)
    check e.a.flushAudit() <= held
    check same(e.query("m-a"), before)
    for i in 0 ..< 4:
      discard e.evaluate("m-a", @[callM1()])
    e.a.flushAudit()
    let after = e.query("m-a")
    check after.len == 46
    check same(after[4 .. ^1], before)
    onDisk = 0
    for s in e.segments():
      check s.records.allIt(it.record.len > 0)
      onDisk += s.records.len
    check onDisk == 46
    e.close()

  test "[CAP-0442] [IMPL-DECISION G1357] however fast their evaluations come, no backlog of their records closes evaluation: at a quarter of it they are written, before their time":
    var limits = AuthorityLimits()
    limits.maxUnwritten = 8
    let onDisk = proc(e: Env): int =
      for s in e.segments():
        result += s.admissions
    # The clock stands still: no write falls due.
    var e = open(policyBytes(@[alphaCalls(), admissionRule()]), limits)
    for n in 1 .. 20:
      check e.admit(n).decisionOf.allowed
      e.a.tick() # no decision waits for the write (G1526): this does
      check n - e.onDisk <= 2
    # The others have the rest of the backlog, and it is full for everyone.
    for _ in 1 .. 6:
      check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check e.evaluate("m-a", @[callM1()]).errorOf == CaCode.Authority_unavailable
    # A stranger's evaluation has all that is owed written.
    discard e.admit(21)
    e.a.tick()
    check e.onDisk == 20
    check e.admit(22).decisionOf.allowed
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    e.close()

  test "[IMPL-DECISION G1357] a segment written before they were kept apart holds both, and is still read":
    let p = policyBytes(
      @[
        alphaCalls(),
        admissionRule(),
        inspectRule(anyone(), audit = Opt.some(targetSelf())),
      ]
    )
    var e = open(p)
    var mine: seq[string]
    for n in 1 .. 3:
      mine.add(e.evaluate("m-a", @[callM1()]).decisionOf.decision_id)
      doAssert e.admit(n).decisionOf.allowed
    closeAuthority(e.a)
    let parts = e.segments()
    check parts.len == 2
    var both = LcnAsSegment(first: parts[0].first)
    for s in parts:
      both.records.add(s.records)
    both.records.sort(
      proc(a, b: LcnAsRecord): int =
        cmp(a.seq, b.seq)
    )
    for s in parts:
      removeFile(e.dir / AuditDir / segmentName(s.first))
    writeFile(e.dir / AuditDir / segmentName(both.first), encode(both).get)
    e.a = openTest(e.dir, p, e.facts, e.clock, e.sink.sink)
    for id in mine:
      check e.query("m-a", QueryAuditRequest(decision_id: Opt.some(id))).len == 1
    # New records of the two kinds go apart.
    doAssert e.admit(9).decisionOf.allowed
    e.a.flushAudit()
    let last = e.segments()[^1]
    check last.admissions == 1 and last.records.len == 1
    e.close()

# cap.watch ------------------------------------------------------------------------------

type ObservedChange = LogosNSCapabilityAuthorityObservedChangeEvent

const
  GrantChanged = "logos.capability_authority.grant_changed_event"
  PolicyChanged = "logos.capability_authority.policy_changed_event"
  Observed = "logos.capability_authority.observed_change_event"

proc grantChange(g: Grant): seq[byte] =
  ## The one payload a watcher gets for a change of `g`: the grant alone.
  encode(
    ObservedChange(
      kind: LogosNSCapabilityAuthorityObservedChangeEventKind.Map_grant,
      arm_Map_grant:
        LogosNSCapabilityAuthorityObservedChangeEventARMapGrantMap(grant: g),
    )
  ).get

proc policyChange(at: uint64, previous, current: uint64): seq[byte] =
  ## The one payload a `policy_changes` watcher gets: no `affected_executions`.
  encode(
    ObservedChange(
      kind:
        LogosNSCapabilityAuthorityObservedChangeEventKind.Map_changed_at_policy_revision_previous_policy_revision,
      arm_Map_changed_at_policy_revision_previous_policy_revision: LogosNSCapabilityAuthorityObservedChangeEventARMapChangedAtPolicyRevisionPreviousPolicyRevisionMap(
        changed_at: at, previous_policy_revision: previous, policy_revision: current
      ),
    )
  ).get

proc watchOf(e: Env, instance: string): Watch =
  e.a.watch(moduleCaller(instance), address(instance)).expect("a watch")

proc changes(w: Watch): seq[seq[byte]] =
  while true:
    let c = w.nextChange()
    if c.isNone:
      break
    result.add c.get

proc eventually(cond: proc(): bool {.closure.}, seconds = 10): bool =
  ## Whether `cond` holds within `seconds` (times `Slow`), by the clock.
  let until = getMonoTime() + initDuration(seconds = seconds * Slow)
  while getMonoTime() < until:
    if cond():
      return true
    sleep(1)
  cond()

type ModuleIssueJob = object
  a: Authority

proc moduleIssue(j: ptr ModuleIssueJob) {.thread.} =
  discard j.a.issueGrant(
    moduleCaller("m-b"),
    IssueGrantRequest(
      consumer: address("m-b"), target: address("m-a"), scopes: @[callScope(root(M1))]
    ),
  )

type EngineEvalJob = object
  a: Authority
  done: Atomic[bool]

proc engineEval(j: ptr EngineEvalJob) {.thread.} =
  discard j.a.evaluateEngine(evalRequest("m-a", @[callScope(root(M1))]))
  j.done.store(true)

suite "cap.watch: ordinary change observation on the CA thread":
  test "[CAP-0364] [CAP-0145] a watch is a module caller's, as itself":
    var e = open(policyBytes(everythingFor(@["beta"])))
    check e.a.watch(systemCaller(), address("m-a")).error == CaCode.Not_authorised
    check e.a.watch(moduleCaller("m-a"), address("m-b")).error == CaCode.Not_authorised
    check e.a.watchCount == 0
    e.close()

  test "[CAP-0372] [CAP-0373] [CAP-0374] [CAP-0377] [CAP-0378] a watcher gets the changes it may see, whole, under the policy of each change":
    var e = open(policyBytes(everythingFor(@["beta"])))
    let w = e.watchOf("m-a")
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    discard e.issue("m-b", "m-c", @[callM1()]).grantOf # not m-a's to see
    check w.changes == @[grantChange(g)]
    let r = e.revoke("m-b", g.grant_id).grantOf
    check w.changes == @[grantChange(r)]
    # Without its inspect rule, m-a sees no further change of its own grants.
    check e.a.replacePolicy(policyBytes(everythingFor(@["beta"])[0 .. 1])).get == 2
    discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    check w.changes.len == 0
    e.a.unwatch(w)
    check e.a.watchCount == 0
    e.close()

  test "[CAP-0379] a policy change goes only to policy_changes inspectors, without affected_executions":
    let rules =
      everythingFor(@["beta"]) &
      @[inspectRule(subject(modules = @["gamma"]), policyChanges = true)]
    var e = open(policyBytes(rules))
    let wa = e.watchOf("m-a")
    let wc = e.watchOf("m-c")
    check e.a.replacePolicy(policyBytes(rules & @[alphaCalls()])).get == 2
    check wa.changes.len == 0
    check wc.changes == @[policyChange(e.now, 1, 2)]
    e.a.unwatch(wa)
    e.a.unwatch(wc)
    e.close()

  test "[CAP-0370] [CAP-0371] equivalent watches get identical payloads, with no watch id":
    var e = open(policyBytes(everythingFor(@["beta"])))
    let w1 = e.watchOf("m-a")
    let w2 = e.watchOf("m-a")
    let g = e.issue("m-b", "m-a", @[callM1()]).grantOf
    let one = w1.changes
    check one == @[grantChange(g)]
    check w2.changes == one
    e.a.unwatch(w1)
    e.a.unwatch(w2)
    e.close()

  test "[CAP-0380] [CAP-0383] 64 watches in all and 8 per consumer; past either, authority-unavailable":
    check AuthorityLimits().maxWatches == 64
    check AuthorityLimits().watchesPerConsumer == 8
    check AuthorityLimits().watchQueue == 256
    let facts = fakeFacts()
    for i in 0 .. 8:
      check facts.putInstance("w" & $i, InstanceFacts(module: "alpha")).isOk
    var e = open(policyBytes(everythingFor(@["beta"])), facts = facts)
    var ws: seq[Watch]
    for i in 0 .. 7:
      for k in 0 .. 7:
        ws.add e.watchOf("w" & $i)
    check e.a.watchCount == 64
    check e.a.watch(moduleCaller("w8"), address("w8")).error ==
      CaCode.Authority_unavailable
    e.a.unwatch(ws.pop())
    check e.a.watch(moduleCaller("w0"), address("w0")).error ==
      CaCode.Authority_unavailable
    ws.add e.watchOf("w8")
    check e.a.watchCount == 64
    for w in ws:
      e.a.unwatch(w)
    check e.a.watchCount == 0
    e.close()

  test "[CAP-0382] [CAP-0383] [CAP-0385] a change that does not fit overflows the watch without blocking; the sink still gets every event":
    var limits = AuthorityLimits()
    limits.watchQueue = 2
    var e = open(policyBytes(everythingFor(@["beta"])), limits)
    let w1 = e.watchOf("m-a")
    let w2 = e.watchOf("m-a")
    for i in 0 .. 2:
      discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    check w1.overflowed and w2.overflowed
    check e.sink.drain().len == 3
    discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    check e.sink.drain().len == 1
    check w1.changes.len == 2
    e.a.unwatch(w1)
    e.a.unwatch(w2)
    e.close()

  test "[CAP-0382] with the module inbox full and a watch overflowing, engine evaluation is taken first":
    var limits = AuthorityLimits()
    limits.watchQueue = 1
    limits.moduleQueue = 2
    var e = open(
      policyBytes(
        everythingFor(@["beta"]) &
          @[
            alphaCalls(),
            inspectRule(
              subject(modules = @["gamma"]), audit = Opt.some(targetSubject(anyone()))
            ),
          ]
      ),
      limits,
    )
    let w = e.watchOf("m-a")
    for i in 0 .. 1:
      discard e.issue("m-b", "m-a", @[callM1()]).grantOf
    check w.overflowed
    # The CA thread is held inside the sink of a protected issuance.
    gate.store(false)
    inSink.store(false)
    e.sink.setHook(blockSink)
    var pjob = ProtectedJob(a: e.a)
    var pth: Thread[ptr ProtectedJob]
    createThread(pth, protectedIssue, addr pjob)
    while not inSink.load:
      sleep(1)
    # Two module requests fill the module inbox; a third is refused at once.
    var mjob = ModuleIssueJob(a: e.a)
    var mth: array[2, Thread[ptr ModuleIssueJob]]
    for t in mth.mitems:
      createThread(t, moduleIssue, addr mjob)
    check eventually(
      proc(): bool =
        e.a.queuedRequests.module == 2
    )
    check e.issue("m-b", "m-a", @[callM1()]).issueErrorOf == CaCode.Authority_unavailable
    var ejob = EngineEvalJob(a: e.a)
    var eth: Thread[ptr EngineEvalJob]
    createThread(eth, engineEval, addr ejob)
    check eventually(
      proc(): bool =
        e.a.queuedRequests.engine == 1
    )
    gate.store(true)
    joinThread(pth)
    joinThread(eth)
    for t in mth.mitems:
      joinThread(t)
    e.sink.setHook(nil)
    # Newest first: the module issuances were recorded after the evaluation.
    var kinds: seq[LogosNSCapabilityAuthorityAuditRecordKind]
    for r in e.query("m-c"):
      kinds.add r.kind
    check kinds[0 .. 3] ==
      @[
        LogosNSCapabilityAuthorityAuditRecordKind.Issue_grant_success,
        LogosNSCapabilityAuthorityAuditRecordKind.Issue_grant_success,
        LogosNSCapabilityAuthorityAuditRecordKind.Evaluate_allow,
        LogosNSCapabilityAuthorityAuditRecordKind.Issue_grant_success,
      ]
    e.a.unwatch(w)
    e.close()

  test "[IMPL] closing the authority ends every watch; the watch is then freed without it":
    var e = open(policyBytes(everythingFor(@["beta"])))
    let w = e.watchOf("m-a")
    check not w.isEnded
    closeAuthority(e.a)
    check w.isEnded
    e.a.unwatch(w)
    freeChannelSink(e.sink)
    freeClock(e.clock)
    freeSharedFacts(e.facts)

# cap.writer -----------------------------------------------------------------------------

type PolicyJob = object
  a: Authority
  policy: seq[byte]
  outcome: Atomic[int] ## 0 while it waits, else the new revision, or -1: refused

proc replaceIt(j: ptr PolicyJob) {.thread.} =
  let r = j.a.replacePolicy(j.policy)
  j.outcome.store(
    if r.isOk:
      int(r.get)
    else:
      -1
  )

type AdmitJob = object
  a: Authority
  n: int
  allowed: Atomic[bool]

proc admitIt(j: ptr AdmitJob) {.thread.} =
  let r = j.a.admit(j.n)
  j.allowed.store(
    r.kind == LogosNSCapabilityAuthorityEvaluateResponseKind.Map_decision and
      r.decisionOf.allowed
  )

var notes: Channel[string]
notes.open()

proc note(env: pointer, text: string, warn: bool) {.nimcall, gcsafe, raises: [].} =
  {.cast(gcsafe).}:
    try:
      notes.send((if warn: "warn: " else: "") & text)
    except Exception:
      discard

proc noted(): seq[string] =
  while true:
    let (isThere, text) = notes.tryRecv()
    if not isThere:
      break
    result.add(text)

suite "cap.writer: no decision waits for the disk (G1526)":
  teardown:
    holdAuthorityWritesForTests(false)
    answerAtOnceForTests(false)
    noteDiskForTests(false)

  let selfAudit = inspectRule(anyone(), audit = Opt.some(targetSelf()))

  proc onDisk(e: Env): int =
    for s in e.segments():
      result += s.records.len

  proc standsStill(e: Env) =
    ## The disk stops, with a job in the writer's hands.
    let before = e.a.writeJobs
    holdAuthorityWritesForTests(true)
    e.clock.advance(1_000) # what is owed falls due
    discard e.get("m-a", "none") # wakes the thread: its own pause is up to a second
    doAssert eventually(
      proc(): bool =
        e.a.writeJobs > before
    )

  test "[IMPL-DECISION G1526] [CAP-0438] while the disk stands still evaluations are decided and their records read; all of them are on it once it answers":
    let p = policyBytes(@[alphaCalls(), selfAudit])
    var e = open(p)
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    e.standsStill()
    let jobs = e.a.writeJobs
    for _ in 1 .. 50:
      check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check e.query("m-a").len == 51
    # However much falls due meanwhile, one job of them is out.
    e.clock.advance(5_000)
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check e.a.writeJobs == jobs
    holdAuthorityWritesForTests(false)
    e.a.flushAudit()
    check e.onDisk == 52
    let before = e.query("m-a")
    e.reopen(p)
    check same(e.query("m-a"), before)
    e.close()

  test "[IMPL-DECISION G1526] [CAP-0442] the backlog is the limit as before: full, no decision and no record, until the disk answers":
    var limits = AuthorityLimits()
    limits.maxUnwritten = 4
    var e = open(policyBytes(@[alphaCalls(), selfAudit]), limits)
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    e.standsStill()
    for _ in 2 .. 4:
      check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    for _ in 1 .. 3:
      check e.evaluate("m-a", @[callM1()]).errorOf == CaCode.Authority_unavailable
    check e.query("m-a").len == 4
    holdAuthorityWritesForTests(false)
    e.a.flushAudit()
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check e.query("m-a").len == 5
    e.close()

  test "[IMPL-DECISION G1526] half of the backlog is the most that Open Admission consumers fill: then theirs are refused without a record, and the others go on":
    var limits = AuthorityLimits()
    limits.maxUnwritten = 8
    var e = open(policyBytes(@[alphaCalls(), admissionRule(), selfAudit]), limits)
    check e.admit(1).decisionOf.allowed
    e.standsStill()
    for n in 2 .. 4:
      check e.admit(n).decisionOf.allowed
    for n in 5 .. 9:
      check e.admit(n).errorOf == CaCode.Authority_unavailable
    for _ in 1 .. 4:
      check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check e.evaluate("m-a", @[callM1()]).errorOf == CaCode.Authority_unavailable
    holdAuthorityWritesForTests(false)
    e.a.flushAudit()
    check e.segments().mapIt(it.admissions) == @[4, 0]
    check e.onDisk == 8
    check e.admit(10).decisionOf.allowed
    e.close()

  test "[IMPL-DECISION G1526] [CAP-0144] a grant whose time is over ends at once, its event goes out, and its document follows when the disk answers":
    let p = policyBytes(everythingFor(@["beta"]))
    var e = open(p)
    let g = e.issue("m-b", "m-c", @[callM1()], Opt.some(e.now + 2_000)).grantOf.grant_id
    check e.evaluate("m-c", @[callM1()]).decisionOf.allowed
    let doc = readFile(e.dir / GrantsDir / g & ".cbor")
    discard e.sink.drain()
    e.standsStill()
    e.clock.advance(1_000)
    check e.evaluate("m-c", @[callM1()]).decisionOf.denialOf == DenialKind.Grant_expired
    let ends = proc(): bool =
      e.sink.drain().anyIt(
        it.kind == aeGrantChanged and it.grant.statusKind == GrantStatusKind.Expired
      )
    check eventually(ends)
    check readFile(e.dir / GrantsDir / g & ".cbor") == doc
    holdAuthorityWritesForTests(false)
    e.a.tick()
    check readFile(e.dir / GrantsDir / g & ".cbor") != doc
    e.reopen(p)
    check e.evaluate("m-c", @[callM1()]).decisionOf.denialOf == DenialKind.Grant_expired
    e.close()

  test "[IMPL-DECISION G1526] a policy counts when it is on the disk, and not before":
    let
      p = policyBytes(@[alphaCalls(), selfAudit])
      q = policyBytes(@[selfAudit])
    var e = open(p)
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    e.standsStill()
    var job = PolicyJob(a: e.a, policy: q)
    var th: Thread[ptr PolicyJob]
    let jobs = e.a.writeJobs
    createThread(th, replaceIt, addr job)
    check eventually(
      proc(): bool =
        e.a.writeJobs == jobs + 1
    )
    check job.outcome.load == 0
    check e.a.policyRevision == 1
    holdAuthorityWritesForTests(false)
    joinThread(th)
    check job.outcome.load == 2
    check not e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    e.reopen(q)
    check e.a.policyRevision == 2
    e.close()

  test "[IMPL-DECISION G1526] a policy whose write fails was never there: what retention writes at that time is built from the one that counts":
    var limits = AuthorityLimits()
    limits.segmentRecords = 512
    let
      p = policyBytes(@[alphaCalls(), selfAudit], records = Opt.some(1_024'u64))
      q = policyBytes(@[selfAudit], records = Opt.some(1_024'u64))
    var e = open(p, limits)
    for _ in 1 .. 1_030:
      doAssert e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    # The first segment goes once it is written: a floor is due when the three are. The
    # write after them fails, and only that one.
    e.a.injectWriteFailures(next = 1, after = 3)
    e.standsStill()
    var job = PolicyJob(a: e.a, policy: q)
    var th: Thread[ptr PolicyJob]
    let jobs = e.a.writeJobs
    createThread(th, replaceIt, addr job)
    check eventually(
      proc(): bool =
        e.a.writeJobs == jobs + 1
    )
    holdAuthorityWritesForTests(false)
    joinThread(th)
    check job.outcome.load == -1
    check e.a.policyRevision == 1
    e.a.flushAudit()
    let m = e.meta()
    check m.audit_floor == 512
    check m.policy.revision == 1
    check m.policy.digest == loadPolicy(p).get.digest
    check e.segments().len == 2
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    e.reopen(p, limits)
    check e.a.policyRevision == 1
    e.close()

  test "[IMPL-DECISION G1526] a segment that could not be removed is below the floor; it goes with the next one, also after a restart":
    var limits = AuthorityLimits()
    limits.segmentRecords = 512
    let p = policyBytes(@[alphaCalls(), selfAudit], records = Opt.some(1_024'u64))
    for restarts in [false, true]:
      var e = open(p, limits)
      for _ in 1 .. 1_030:
        doAssert e.evaluate("m-a", @[callM1()]).decisionOf.allowed
      # Three segments and the floor are written, the removal fails.
      e.a.injectWriteFailures(next = 1, after = 4)
      e.a.flushAudit()
      check e.meta().audit_floor == 512
      check e.segments().mapIt(it.first) == @[0'u64, 512, 1_024]
      check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
      if restarts:
        e.reopen(p, limits)
        check e.query("m-a").len == 519
      for _ in 1 .. 512:
        doAssert e.evaluate("m-a", @[callM1()]).decisionOf.allowed
      e.a.flushAudit()
      check e.meta().audit_floor == 1_024
      check e.segments().mapIt(it.first) == @[1_024'u64, 1_536]
      e.close()

  test "[IMPL-DECISION G1526] a queue of requests that is longer than the strangers' half refuses none of them while the disk keeps up":
    var limits = AuthorityLimits()
    limits.maxUnwritten = 8
    var e = open(
      policyBytes(everythingFor(@["beta"]) & @[admissionRule(), selfAudit]), limits
    )
    # A disk that takes no time: what waits is only what the thread did not look at.
    answerAtOnceForTests(true)
    gate.store(false)
    inSink.store(false)
    e.sink.setHook(blockSink)
    var holder = ProtectedJob(a: e.a)
    var th: Thread[ptr ProtectedJob]
    createThread(th, protectedIssue, addr holder)
    check eventually(
      proc(): bool =
        inSink.load
    )
    const Strangers = 12
    var
      jobs: array[Strangers, AdmitJob]
      ths: array[Strangers, Thread[ptr AdmitJob]]
    for i in 0 ..< Strangers:
      jobs[i].a = e.a
      jobs[i].n = i + 1
      createThread(ths[i], admitIt, addr jobs[i])
    check eventually(
      proc(): bool =
        e.a.queuedRequests.engine == Strangers
    )
    gate.store(true)
    joinThread(th)
    var allowed = 0
    for i in 0 ..< Strangers:
      joinThread(ths[i])
      if jobs[i].allowed.load:
        inc allowed
    check allowed == Strangers
    e.sink.setHook(nil)
    e.close()

  test "[IMPL-DECISION G1526] a segment that can never be removed keeps none of the others":
    var limits = AuthorityLimits()
    limits.segmentRecords = 512
    let p = policyBytes(@[alphaCalls(), selfAudit], records = Opt.some(1_024'u64))
    var e = open(p, limits)
    proc fill(records: int) =
      for _ in 1 .. records:
        doAssert e.evaluate("m-a", @[callM1()]).decisionOf.allowed
      e.a.flushAudit()

    defer:
      keepSegmentForTests(-1)
    keepSegmentForTests(0)
    fill(1_030)
    check e.meta().audit_floor == 512
    for floor in [1_024'u64, 1_536, 2_048]:
      fill(512)
      check e.meta().audit_floor == floor
    # Each removal behind it came at most one floor late.
    let left = e.segments().mapIt(it.first)
    checkpoint $left
    check left[0] == 0 and left[^2 ..^ 1] == @[2_048'u64, 2_560] and left.len <= 4
    # Once it can go, it does.
    keepSegmentForTests(-1)
    fill(1_024)
    check e.segments()[0].first >= 2_048
    e.close()

  test "[IMPL-DECISION G1526] a floor may come to the disk before the segment it names: what a process that ended there leaves takes new records, and keeps them":
    var limits = AuthorityLimits()
    limits.segmentRecords = 512
    let p = policyBytes(@[alphaCalls(), selfAudit], records = Opt.some(1_024'u64))
    var e = open(p, limits)
    for _ in 1 .. 512:
      doAssert e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    e.a.flushAudit()
    # No clock moves, so these wait, and the first segment goes before them.
    for _ in 1 .. 518:
      doAssert e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check eventually(
      proc(): bool =
        e.meta().audit_floor == 512 and e.segments().len == 0
    )
    # It writes nothing more, as if it were killed here.
    e.a.injectWriteFailures(all = true)
    e.reopen(p, limits)
    check e.query("m-a").len == 0
    for records in 1 .. 2:
      check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
      e.reopen(p, limits)
      check e.query("m-a").len == records
    e.close()

  test "[IMPL-DECISION G1526] [IMPL-DECISION G1435] a power cut at any moment leaves a state that opens, with every answer that was given, and with numbers that no record had":
    var limits = AuthorityLimits()
    limits.segmentRecords = 512
    let
      rules = everythingFor(@["beta"]) & @[alphaCalls(), admissionRule()]
      p = policyBytes(rules, records = Opt.some(1_024'u64))
      q = policyBytes(rules, records = Opt.some(1_025'u64))
    var e = open(p, limits)
    closeAuthority(e.a)
    var disk = loadDisk(e.dir)
    noteDiskForTests(true)
    e.a = openTest(e.dir, p, e.facts, e.clock, e.sink.sink, limits, profile = e.profile)

    type Mark = object ## What every image after the first `after` operations has.
      after: int
      active, revoked: seq[string]
      revision: uint64
      top: uint64 ## no new record has this number, or a lower one
      audit: uint64 ## the last record of a consumer but those of Open Admission

    proc numbers(e: Env): HashSet[uint64] =
      ## Of the records that an open finds.
      let m = e.meta()
      for s in e.segments():
        if s.first < (if s.admissions > 0: m.admission_floor.get(0)
        else: m.audit_floor):
          continue
        for r in s.records:
          doAssert not result.containsOrIncl(r.seq), "a number twice: " & $r.seq
      for r in m.policy_records:
        doAssert not result.containsOrIncl(r.seq), "a number twice: " & $r.seq

    var
      marks: seq[Mark]
      now = Mark(revision: 1)
    proc mark() =
      now.after = notedDiskForTests().len
      marks.add(now)

    proc isFloorAhead(e: Env): bool =
      ## Its floor is on the disk, and nothing from there on.
      if not fileExists(e.dir / MetaName):
        return false
      let floor = e.meta().audit_floor
      if floor == 0:
        return false
      for name in walkDir(e.dir / AuditDir, relative = true):
        if not name.path.endsWith(".cbor"):
          continue # what a cut left of a write; an open removes it
        let
          data = readFile(e.dir / AuditDir / name.path)
          s = decode(LcnAsSegment, data.toOpenArrayByte(0, data.high)).get
        if s.admissions == 0 and s.first >= floor:
          return false
      true

    proc flushed() =
      e.a.flushAudit()
      now.top = max(e.numbers().toSeq)
      now.audit = e.segments().filterIt(it.admissions == 0)[^1].records[^1].seq
      mark()

    proc evaluations(n: int) =
      for _ in 1 .. n:
        doAssert e.evaluate("m-a", @[callM1()]).decisionOf.allowed

    let g = e.issue("m-b", "m-c", @[callM1()]).grantOf.grant_id
    now.active = @[g]
    mark()
    for n in 1 .. 20:
      doAssert e.admit(n).decisionOf.allowed
    # To the last record of a segment: what comes after the flush is in the next one, and
    # no other record has a number as high as its floor.
    e.a.flushAudit()
    evaluations(
      512 - e.segments().filterIt(it.admissions == 0).mapIt(it.records.len).sum
    )
    flushed()
    evaluations(700) # a floor that goes ahead of the segment it names
    check eventually(
      proc(): bool =
        e.meta().audit_floor > 0
    )
    let h = e.issue("m-b", "m-c", @[callM1()]).grantOf.grant_id
    now.active.add(h)
    mark()
    discard e.revoke("m-b", g).grantOf
    now.active = @[h]
    now.revoked = @[g]
    mark()
    flushed()
    check e.a.replacePolicy(q).isOk
    now.revision = 2
    mark()
    evaluations(600)
    flushed()
    let ops = notedDiskForTests()
    noteDiskForTests(false)
    e.close()

    var
      rng = initRand(1526)
      cuts = 0
      opened = 0
      ahead = 0
    let at = freshDir()
    for i in 0 .. ops.len:
      if i > 0:
        disk.apply(ops[i - 1])
      var must = Mark(revision: 1)
      for m in marks:
        if m.after <= i:
          must = m
      for image in disk.images(rng):
        inc cuts
        image.putUnder(at)
        let isAhead = Env(dir: at).isFloorAhead
        if isAhead:
          inc ahead
        # The thread sanitizer and its like make an open dear.
        if Slow > 1 and cuts mod 5 != 0 and not isAhead:
          continue
        inc opened
        checkpoint "image " & $cuts & ", after " & $i & " of " & $ops.len & " operations"
        var c = open(p, limits, dir = at)
        check c.a.policyRevision >= must.revision
        for id in must.active:
          # It may be revoked already: the next operations are that.
          let s = c.get("m-b", id).grantOf.statusKind
          check s == GrantStatusKind.Active or s == GrantStatusKind.Revoked
        for id in must.revoked:
          check c.get("m-b", id).grantOf.statusKind == GrantStatusKind.Revoked
        # What the next process writes is there for the one after it, with a higher number
        # than all before it, and only what is below a floor is gone.
        c.a.flushAudit()
        let before = c.numbers()
        # The last one is there, or it was let go: it is below the floor.
        check must.top == 0 or must.audit in before or must.audit < c.meta().audit_floor
        check c.evaluate("m-a", @[callM1()]).decisionOf.allowed
        c.reopen(p, limits)
        c.a.flushAudit()
        let after = c.numbers()
        let fresh = (after - before).toSeq
        check fresh.len == 1
        check before.len == 0 or fresh[0] > max(before.toSeq)
        check must.top == 0 or fresh[0] > must.top
        let m = c.meta()
        for x in before - after:
          check x < max(m.audit_floor, m.admission_floor.get(0))
        c.close()
    echo "  ",
      cuts, " images, ", opened, " opened, of ", ops.len,
      " operations; the floor ahead: ", ahead
    check cuts > 50 and opened >= cuts div 5
    check ahead > 0
    removeDir(at)

  test "[IMPL-DECISION G1526] the operator reads once that the disk stands still, and once that it answers again":
    var e = open(policyBytes(@[alphaCalls(), selfAudit]))
    closeAuthority(e.a)
    var cfg = testConfig(
      e.dir, policyBytes(@[alphaCalls(), selfAudit]), e.facts, e.clock, e.sink.sink
    )
    cfg.notes.say = note
    e.a = openAuthority(cfg).expect("opens")
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    e.standsStill()
    e.clock.advance(2_000)
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check noted().len == 0
    e.clock.advance(1_000)
    for _ in 1 .. 3:
      check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check eventually(
      proc(): bool =
        notes.peek > 0
    )
    let lines = noted()
    check lines.len == 1
    check lines[0].startsWith(
      "warn: the disk has not answered the capability authority for 3 s: "
    )
    check lines[0].endsWith(
      " audit records wait to be written, and evaluation stops at 4096"
    )
    e.clock.advance(1_000)
    holdAuthorityWritesForTests(false)
    e.a.tick()
    check noted() == @["the disk answers the capability authority again, after 4 s"]
    e.close()

# cap.provider ---------------------------------------------------------------------------

type CaEnv = object
  dir: string
  facts: SharedFacts
  clock: Clock
  ctx: ptr LogosModuleContext

proc wiring(c: CaEnv, policy: seq[byte], limits = AuthorityLimits()): AuthorityWiring =
  AuthorityWiring(
    policy: policy, runtimeId: Rt, facts: c.facts, clock: c.clock, limits: limits
  )

proc openCa(policy: seq[byte], limits = AuthorityLimits(), publish = true): CaEnv =
  result.dir = freshDir()
  result.facts = fakeFacts()
  result.clock = newTestClock()
  doAssert wireAuthority(result.dir, result.wiring(policy, limits)).isOk
  let r = newCa(result.dir, publish)
  doAssert r.isOk, "the CA starts: " & r.error.message.get(r.error.reason)
  result.ctx = r.get

proc close(c: var CaEnv) =
  caDestroy(c.ctx)
  unwireAuthority(c.dir)
  freeClock(c.clock)
  freeSharedFacts(c.facts)

proc call[Q, T](c: CaEnv, bare: string, request: Q, _: typedesc[T]): T =
  ## One call on this thread, as whoever `actAs` last named.
  T.decode(callCa(c.ctx, bare, encode(request).get)).get

proc issue(c: CaEnv, issuer, target: string, scopes: seq[Scope]): IssueGrantResponse =
  actAs(issuer)
  c.call(
    "issue_grant",
    IssueGrantRequest(
      consumer: address(issuer), target: address(target), scopes: scopes
    ),
    IssueGrantResponse,
  )

proc revoke(c: CaEnv, caller, gid: string): RevokeGrantResponse =
  actAs(caller)
  c.call(
    "revoke_grant",
    RevokeGrantRequest(consumer: address(caller), grant_id: gid),
    RevokeGrantResponse,
  )

proc evaluate(c: CaEnv, consumer: string, scopes: seq[Scope]): EvaluateResponse =
  actAs("", system = true)
  c.call("evaluate", evalRequest(consumer, scopes), EvaluateResponse)

proc watchOutcome(bytes: openArray[byte]): Opt[CaCode] =
  ## none for `{}`, else the error's code.
  let r = WatchChangesResponse.decode(bytes).get
  if r.kind == LogosNSCapabilityAuthorityWatchChangesResponseKind.Map:
    Opt.none(CaCode)
  else:
    Opt.some(r.arm_Map_error.error.code.kind)

# A watch_changes body on its own thread, as an asynchronous call runs it.

const Watchers = ["m-a", "m-b", "m-c"]

type WatchJob = object
  ctx: ptr LogosModuleContext
  who: int
  hook: ScopedHook
  cancel: Atomic[bool]
  done: Atomic[bool]
  response: array[256, byte]
  responseLen: int

var
  hookCtx: ptr LogosModuleContext
  hookHold: Atomic[bool] ## `holdHook` waits while it is true
  hookHeld: Atomic[int]
  reentered: Atomic[int] ## `get_grant` successes from inside a publication

proc reenter() {.nimcall, gcsafe, raises: [].} =
  ## [CAP-0375] Calls `get_grant` for the change being published, from inside
  ## the publication.
  var gid = ""
  for p in publications():
    if p.scoped:
      let c = ObservedChange.decode(p.payload)
      if c.isOk and
          c.get.kind == LogosNSCapabilityAuthorityObservedChangeEventKind.Map_grant:
        gid = c.get.arm_Map_grant.grant.grant_id
  if gid.len == 0:
    return
  let r = GetGrantResponse.decode(
    callCa(
      hookCtx,
      "get_grant",
      encode(GetGrantRequest(consumer: address("m-a"), grant_id: gid)).get,
    )
  )
  if r.isOk and r.get.kind == LogosNSCapabilityAuthorityGetGrantResponseKind.Map_grant:
    reentered += 1

proc holdHook() {.nimcall, gcsafe, raises: [].} =
  hookHeld += 1
  while hookHold.load:
    sleep(1)

proc watchBody(j: ptr WatchJob) {.thread.} =
  actAs(
    Watchers[j.who],
    label = "route-" & Watchers[j.who],
    cancel = addr j.cancel,
    scoped = j.hook,
  )
  let r = callCa(
    j.ctx,
    "watch_changes",
    encode(WatchChangesRequest(consumer: address(Watchers[j.who]))).get,
  )
  j.responseLen = min(r.len, j.response.len)
  for i in 0 ..< j.responseLen:
    j.response[i] = r[i]
  j.done.store(true)

proc startWatch(
    c: CaEnv,
    j: var WatchJob,
    t: var Thread[ptr WatchJob],
    who: int,
    hook: ScopedHook = nil,
) =
  let a = authorityFor(c.dir).get
  let before = a.watchCount
  j.ctx = c.ctx
  j.who = who
  j.hook = hook
  j.cancel.store(false)
  j.done.store(false)
  createThread(t, watchBody, addr j)
  check eventually(
    proc(): bool =
      a.watchCount == before + 1
  )

proc outcome(j: var WatchJob): Opt[CaCode] =
  watchOutcome(j.response.toOpenArray(0, j.responseLen - 1))

type WiringJob = object
  dir: array[512, char]
  done: Atomic[bool]

proc initJob(j: var WiringJob, dir: string) =
  doAssert dir.len < j.dir.len
  for i, c in dir:
    j.dir[i] = c

proc wiredIssue(j: ptr WiringJob) {.thread.} =
  discard issueProtectedFor(
    $cast[cstring](addr j.dir[0]), Source, address("m-a"), @[callScope(root(M1))]
  )
  j.done.store(true)

proc unwire(j: ptr WiringJob) {.thread.} =
  unwireAuthority($cast[cstring](addr j.dir[0]))
  j.done.store(true)

suite "cap.provider: the module through its services":
  setup:
    clearPublications()

  test "[IMPL] the instance starts only when wired; one wiring per directory; a recovered instance starts again":
    let facts = fakeFacts()
    var clock = newTestClock()
    let p = policyBytes(everythingFor(@["beta"]))
    let w = AuthorityWiring(policy: p, runtimeId: Rt, facts: facts, clock: clock)
    check newCa("").error.code == ecModule
    let dir = freshDir()
    check newCa(dir).error.code == ecModule
    check wireAuthority("", w).isErr
    var nofacts = w
    nofacts.facts = nil
    check wireAuthority(dir, nofacts).isErr
    var noid = w
    noid.runtimeId = ""
    check wireAuthority(dir, noid).isErr
    check wireAuthority(dir, w).isOk
    check wireAuthority(dir, w).isErr
    let first = newCa(dir).get
    check authorityFor(dir).isSome
    check newCa(dir).error.code == ecModule # G111: one instance per state directory
    caDestroy(first)
    check authorityFor(dir).isNone
    let again = newCa(dir).get
    caDestroy(again)
    unwireAuthority(dir)
    check newCa(dir).error.code == ecModule
    freeClock(clock)
    freeSharedFacts(facts)

  test "[IMPL] a wiring added while another is being forgotten is kept (review C10)":
    var c = openCa(policyBytes(everythingFor(@["beta"])))
    let other = freshDir()
    var issue, gone: WiringJob
    issue.initJob(c.dir)
    gone.initJob(c.dir)
    # The issuance stays in flight, held inside its publication, so the unwiring waits for it.
    holdPublications()
    var ti, tg: Thread[ptr WiringJob]
    createThread(ti, wiredIssue, addr issue)
    sleep(200)
    createThread(tg, unwire, addr gone)
    sleep(200)
    check not issue.done.load and not gone.done.load
    check wireAuthority(other, c.wiring(policyBytes(everythingFor(@["beta"])))).isOk
    resumePublications()
    joinThread(ti)
    joinThread(tg)
    check wireAuthority(other, c.wiring(policyBytes(everythingFor(@["beta"])))).isErr
    unwireAuthority(other)
    c.close()

  test "[CAP-0358] [CAP-0366] [CAP-0367] grant_changed and policy_changed go through the publish callback once per transition, holding only their fields; observed_change never does":
    let rules = everythingFor(@["beta"])
    var c = openCa(policyBytes(rules))
    clearPublications()
    let g = c.issue("m-b", "m-a", @[callM1()]).grantOf
    var ps = publications()
    check ps.len == 1
    check ps[0].event == GrantChanged and not ps[0].scoped
    check ps[0].payload ==
      encode(LogosNSCapabilityAuthorityGrantChangedEvent(grant: g)).get
    clearPublications()
    let a = authorityFor(c.dir).get
    check a.replacePolicy(policyBytes(rules & @[alphaCalls()])).get == 2
    ps = publications()
    check ps.len == 1
    check ps[0].event == PolicyChanged and not ps[0].scoped
    check ps[0].payload ==
      encode(
        PolicyChangedEvent(
          changed_at: uint64(c.clock.wallMs),
          previous_policy_revision: 1,
          policy_revision: 2,
          affected_executions: Opt.some(newSeq[Address]()),
        )
      ).get
    # With a watch running, the change also goes to the watch's scope, and
    # only there as observed_change.
    var j: WatchJob
    var t: Thread[ptr WatchJob]
    c.startWatch(j, t, 0)
    clearPublications()
    let r = c.revoke("m-b", g.grant_id).grantOf
    check eventually(
      proc(): bool =
        publications().len == 2
    )
    ps = publications()
    var plain, scoped: seq[string]
    for p in ps:
      if p.scoped:
        scoped.add p.event
        check p.payload == grantChange(r)
        check p.label == "route-m-a"
      else:
        plain.add p.event
    check plain == @[GrantChanged]
    check scoped == @[Observed]
    j.cancel.store(true)
    joinThread(t)
    check j.outcome.isNone
    c.close()

  test "[IMPL] an instance without a publish callback does not start: the engine path always exists":
    let facts = fakeFacts()
    var clock = newTestClock()
    let dir = freshDir()
    check wireAuthority(
      dir,
      AuthorityWiring(
        policy: policyBytes(everythingFor(@["beta"])),
        runtimeId: Rt,
        facts: facts,
        clock: clock,
      ),
    ).isOk
    check newCa(dir, publish = false).error.code == ecModule
    check authorityFor(dir).isNone
    unwireAuthority(dir)
    freeClock(clock)
    freeSharedFacts(facts)

  test "[CAP-0248] [CAP-0364] [CAP-0146] the caller is the context's: a SYSTEM_SERVICE evaluates and cannot watch; a module evaluates only as itself":
    var c = openCa(policyBytes(everythingFor(@["beta"]) & @[alphaCalls()]))
    check c.evaluate("m-a", @[callM1()]).decisionOf.allowed
    actAs("", system = true)
    check watchOutcome(
      callCa(
        c.ctx,
        "watch_changes",
        encode(WatchChangesRequest(consumer: address("m-a"))).get,
      )
    ) == Opt.some(CaCode.Not_authorised)
    # With no rule or grant naming `evaluate`, not even for itself (G378).
    actAs("m-a")
    check c.call("evaluate", evalRequest("m-a", @[callM1()]), EvaluateResponse).errorOf ==
      CaCode.Not_authorised
    # A payload naming another consumer is refused: the caller is m-a.
    check c.call(
      "issue_grant",
      IssueGrantRequest(
        consumer: address("m-b"), target: address("m-a"), scopes: @[callM1()]
      ),
      IssueGrantResponse,
    ).issueErrorOf == CaCode.Not_authorised
    c.close()

  test "[TXT-0402] [CAP-0248] [IMPL-DECISION G378] a module evaluates for itself only under a rule or grant naming `evaluate`":
    let named = paPattern(
      @[LcnApActionKind.Call],
      contract = crCa,
      access = Opt.some(LcnApAccess(methods: decls(@[declName("evaluate")]))),
    )
    let broad = paPattern(@[LcnApActionKind.Call], contract = crCa)
    var c = openCa(
      policyBytes(
        everythingFor(@["beta"]) & @[alphaCalls()] &
          @[allowRule(subject(modules = @["alpha"]), @[named])]
      )
    )
    let a = authorityFor(c.dir).get
    proc evaluations(who: string): seq[AuditRecord] =
      for r in recordsOf(
        a.queryAudit(moduleCaller(who), QueryAuditRequest(consumer: address(who)))
      ):
        if r.kind in {
          AuditKind.Evaluate_allow, AuditKind.Evaluate_deny, AuditKind.Evaluate_failure
        }:
          result.add r

    # For itself: a decision, and an `evaluate` record.
    actAs("m-a")
    let d =
      c.call("evaluate", evalRequest("m-a", @[callM1()]), EvaluateResponse).decisionOf
    check d.allowed
    var rs = evaluations("m-a")
    check rs.len == 1 and rs[0].kind == AuditKind.Evaluate_allow
    check rs[0].arm_Evaluate_allow.decision_id == d.decision_id
    # For another consumer, or with `execution_renewal`: not-authorised, and
    # no record.
    check c.call("evaluate", evalRequest("m-b", @[callM1()]), EvaluateResponse).errorOf ==
      CaCode.Not_authorised
    var renewal = evalRequest("m-a", @[callM1()])
    renewal.execution_renewal = Opt.some(true)
    check c.call("evaluate", renewal, EvaluateResponse).errorOf == CaCode.Not_authorised
    check evaluations("m-a").len == 1
    # m-b has no rule naming it; a grant naming it is enough.
    actAs("m-b")
    check c.call("evaluate", evalRequest("m-b", @[callM1("p-b")]), EvaluateResponse).errorOf ==
      CaCode.Not_authorised
    let evalCall = callScope(caMethodRoot("evaluate"), caContract())
    discard a.issueProtected(Source, address("m-b"), @[evalCall]).get
    # A decision: scope-denied, as that grant covers the `call` action (G377).
    check c.call("evaluate", evalRequest("m-b", @[callM1("p-b")]), EvaluateResponse).decisionOf.denialOf ==
      DenialKind.Scope_denied
    c.close()
    # Under a rule with an unconstrained method list: the Runtime-path
    # evaluation of the call is denied, and the module may not evaluate.
    c = openCa(policyBytes(everythingFor(@["beta"]) & @[allowRule(anyone(), @[broad])]))
    check c.evaluate("m-a", @[evalCall]).decisionOf.denialOf == DenialKind.Scope_denied
    actAs("m-a")
    check c.call("evaluate", evalRequest("m-a", @[callM1()]), EvaluateResponse).errorOf ==
      CaCode.Not_authorised
    c.close()
    # A broad deny for the caller beside a rule naming it: not-authorised.
    c = openCa(
      policyBytes(
        everythingFor(@["beta"]) &
          @[
            allowRule(subject(modules = @["alpha"]), @[named]),
            denyRule(subject(modules = @["alpha"]), @[broad]),
          ]
      )
    )
    actAs("m-a")
    check c.call("evaluate", evalRequest("m-a", @[callM1()]), EvaluateResponse).errorOf ==
      CaCode.Not_authorised
    c.close()

  test "[IMPL-DECISION G379] a module's scopes name only its own instance and providers: unknown and other targets answer invalid-request alike":
    let named = paPattern(
      @[LcnApActionKind.Call],
      contract = crCa,
      access = Opt.some(LcnApAccess(methods: decls(@[declName("evaluate")]))),
    )
    var c = openCa(
      policyBytes(
        everythingFor(@["beta"]) & @[allowRule(subject(modules = @["alpha"]), @[named])]
      )
    )
    proc stopOn(instance: string): Scope =
      toScope(
        RuntimeControlScope(
          runtime: Rt,
          contract: rcContract(),
          methods: Opt.some(@[rcContractInfo().methods.getOrDefault("stop_module")]),
          instances: Opt.some(@[instance]),
        )
      )

    proc raw(scopes: seq[Scope]): seq[byte] =
      actAs("m-a")
      callCa(c.ctx, "evaluate", encode(evalRequest("m-a", scopes)).get)

    let cases = [
      @[stopOn("m-zz")], # an unknown instance
      @[stopOn("m-b")], # another module's instance
      @[callM1("p-b")], # another module's provider
      @[callM1("p-zz")], # an unknown provider
      @[meScope("beta", Opt.some("m-b"))], # another module's execution
    ]
    let first = raw(cases[0])
    check EvaluateResponse.decode(first).get.errorOf == CaCode.Invalid_request
    for x in cases[1 ..^ 1]:
      check raw(x) == first
    # Its own: a decision, and a wrong module for its own instance stays
    # invalid-request.
    check EvaluateResponse.decode(raw(@[stopOn("m-a")])).get.decisionOf.denialOf ==
      DenialKind.Not_granted
    check EvaluateResponse.decode(raw(@[meScope("alpha", Opt.some("m-a"))])).get.decisionOf.denialOf ==
      DenialKind.Not_granted
    check EvaluateResponse.decode(raw(@[meScope("beta", Opt.some("m-a"))])).get.errorOf ==
      CaCode.Invalid_request
    # A scope naming no provider goes to a decision.
    check EvaluateResponse.decode(raw(@[pa(@[PaActionKind.Discover])])).get.decisionOf.denialOf ==
      DenialKind.Not_granted
    c.close()

  test "[CAP-0375] [CAP-0384] [CAP-0368] [CAP-0369] [CAP-0381] a watch publishes with no CA lock held, and cancellation ends it with {} and no state change":
    var c = openCa(policyBytes(everythingFor(@["beta"])))
    hookCtx = c.ctx
    reentered.store(0)
    var j: WatchJob
    var t: Thread[ptr WatchJob]
    c.startWatch(j, t, 0, reenter)
    let g = c.issue("m-b", "m-a", @[callM1()]).grantOf
    check eventually(
      proc(): bool =
        reentered.load == 1
    )
    # Cancellation with nothing changing is seen by the next poll.
    let before = getMonoTime()
    j.cancel.store(true)
    joinThread(t)
    check getMonoTime() - before < initDuration(seconds = 2 * Slow)
    check j.outcome.isNone
    check authorityFor(c.dir).get.watchCount == 0
    actAs("m-a")
    let now = c.call(
      "get_grant",
      GetGrantRequest(consumer: address("m-a"), grant_id: g.grant_id),
      GetGrantResponse,
    )
    check same(now.grantOf, g)
    c.close()

  test "[CAP-0383] a watch that cannot keep up ends with authority-unavailable; the changes it took stay delivered":
    var limits = AuthorityLimits()
    limits.watchQueue = 1
    var c = openCa(policyBytes(everythingFor(@["beta"])), limits)
    hookHold.store(true)
    hookHeld.store(0)
    var j: WatchJob
    var t: Thread[ptr WatchJob]
    c.startWatch(j, t, 0, holdHook)
    discard c.issue("m-b", "m-a", @[callM1()]).grantOf
    check eventually(
      proc(): bool =
        hookHeld.load == 1
    )
    for i in 0 .. 1:
      discard c.issue("m-b", "m-a", @[callM1()]).grantOf
    hookHold.store(false)
    joinThread(t)
    check j.outcome == Opt.some(CaCode.Authority_unavailable)
    var scoped = 0
    for p in publications():
      if p.scoped:
        inc scoped
    check scoped == 1
    check authorityFor(c.dir).get.watchCount == 0
    c.close()

# cap.remote ----------------------------------------------------------------------------

const
  R2 = "2b1c7a7e-5a1f-4c3e-9d2a-0f6b8e4d1c2a" ## an enrolled Runtime
  R3 = "7d0e3f1a-9b2c-4a5d-8e6f-1a2b3c4d5e6f" ## a Runtime with no active enrollment
  R1 = "c0ffee00-1234-4abc-8def-0123456789ab" ## a UUIDv4 id for this Runtime

proc field(v: CborValue, name: string): CborValue =
  for e in v.entries:
    if e.key.kind == ckText and e.key.text == name:
      return e.value
  nil

proc withSelectorRuntimes(p: LcnAuthorityPolicy, id: string): seq[byte] =
  ## The first rule's first scope, a provider-access scope with `providers`,
  ## given `runtimes` there too: what `lcn.ap_selector` has no field for.
  let v = toCbor(p)
  let providers = v.field("rules").items[0].field("scopes").items[0].field("providers")
  providers.entries.add((cbor("runtimes"), cborArray(cbor(id))))
  encodeCbor(v)

proc remoteEval(
    e: Env, instance, runtime: string, scopes: seq[Scope]
): EvaluateResponse =
  e.a.evaluate(
    systemCaller(),
    EvaluateRequest(consumer: toConsumer(address(instance, runtime)), scopes: scopes),
  )

proc remoteIssue(
    e: Env, issuer, instance, runtime: string, scopes: seq[Scope]
): IssueGrantResponse =
  e.a.issueGrant(
    moduleCaller(issuer),
    IssueGrantRequest(
      consumer: address(issuer), target: address(instance, runtime), scopes: scopes
    ),
  )

proc mentions[T](x: T, id: string): bool =
  let b = encodeCbor(toCbor(x))
  var text = newString(b.len)
  for i, c in b:
    text[i] = char(c)
  id in text

proc anyCall(): LcnApScope =
  paPattern(@[LcnApActionKind.Call], exact = testContract())

suite "cap.remote: forwarded consumers [IMPL-DECISION G415]":
  test "[IMPL-DECISION G415] runtimes: lowercase UUIDv4s, never this Runtime's own, never beside modules, signers or packages, never empty, and only in subjects":
    proc load(rules: seq[LcnApRule], runtimeId = R1): bool =
      loadPolicy(policyBytes(rules), NoProfile, runtimeId).isOk

    check load(@[allowRule(subject(runtimes = @[R2]), @[anyCall()])])
    check load(
      @[allowRule(subject(runtimes = @[R2], instances = @["x"]), @[anyCall()])]
    )
    check not load(@[allowRule(subject(runtimes = @["rt-9"]), @[anyCall()])])
    check not load(@[allowRule(subject(runtimes = @[R2.toUpperAscii]), @[anyCall()])])
    check not load(@[allowRule(subject(runtimes = @[R1]), @[anyCall()])])
    check load(@[allowRule(subject(runtimes = @[R1]), @[anyCall()])], runtimeId = Rt)
    for s in [
      subject(runtimes = @[R2], modules = @["alpha"]),
      subject(runtimes = @[R2], signers = @[gammaSigner()]),
      subject(runtimes = @[R2], packages = @["pkg"]),
    ]:
      check not load(@[allowRule(s, @[anyCall()])])
    # issue, revoke and inspect targets are subjects too
    check not load(
      @[
        revokeRule(
          subject(modules = @["beta"]), targetSubject(subject(runtimes = @[R1]))
        )
      ]
    )
    check load(
      @[
        inspectRule(
          anyone(), grants = Opt.some(targetSubject(subject(runtimes = @[R2])))
        )
      ]
    )
    var empty = policyValue(@[allowRule(subject(runtimes = @[R2]), @[anyCall()])])
    empty.rules[0].arm_lcn_Ap_allow.subject.runtimes = Opt.some(newSeq[string]())
    check loadPolicy(encode(empty).get, NoProfile, R1).isErr
    # a provider selector names this Runtime's providers: no runtimes there
    let sel = policyValue(
      @[
        allowRule(
          anyone(),
          @[
            paPattern(
              @[LcnApActionKind.Call],
              exact = testContract(),
              providers = Opt.some(subject(instances = @["m-a"])),
            )
          ],
        )
      ]
    )
    check loadPolicy(encode(sel).get, NoProfile, R1).isOk
    check loadPolicy(withSelectorRuntimes(sel, R2), NoProfile, R1).isErr

  test "[RUN-0338] [RUN-0598] [IMPL-DECISION G415] a forwarded consumer is matched only by a subject naming its Runtime, while that Runtime is enrolled: what a local rule allows is never inferred for it":
    var e = open(
      policyBytes(
        @[
          allowRule(anyone(), @[anyCall()]),
          allowRule(subject(runtimes = @[R2], instances = @["x"]), @[anyCall()]),
        ]
      ),
      enrolled = @[R2],
    )
    # {} matches every local instance and no forwarded consumer
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    check e.remoteEval("x", R2, @[callM1()]).decisionOf.allowed
    check e.remoteEval("y", R2, @[callM1()]).decisionOf.denialOf ==
      DenialKind.Not_granted
    # a Runtime with no active enrollment: its consumer is unknown (CA l.76)
    check e.remoteEval("x", R3, @[callM1()]).errorOf == CaCode.Invalid_request
    e.close()

  test "[IMPL-DECISION G415] a Runtime named without an enrollment loads, matches nothing, and the load report names it":
    let bytes = policyBytes(
      @[
        allowRule(subject(runtimes = @[R2, R3]), @[anyCall()]),
        inspectRule(
          anyone(), audit = Opt.some(targetSubject(subject(runtimes = @[R3])))
        ),
      ]
    )
    let p = loadPolicy(bytes, NoProfile, R1).get
    let report = p.unenrolledRuntimes(@[R2])
    check report.len == 2
    check "rules[0].subject names Runtime " & R3 in report[0]
    check "rules[1].audit names Runtime " & R3 in report[1]
    check p.unenrolledRuntimes(@[R2, R3]).len == 0
    var e = open(bytes, enrolled = @[R2])
    check e.remoteEval("x", R2, @[callM1()]).decisionOf.allowed
    check e.remoteEval("x", R3, @[callM1()]).errorOf == CaCode.Invalid_request
    e.close()

  test "[TXT-0359] [IMPL-DECISION G415] the enrolled half: a grant targets a consumer of an enrolled Runtime without the instance being checked; of any other Runtime it is invalid-request":
    var e = open(
      policyBytes(
        @[
          issueRule(
            subject(modules = @["beta"]),
            targetSubject(subject(runtimes = @[R2])),
            @[paPattern(@[LcnApActionKind.Call], exact = testContract())],
          ),
          inspectRule(
            anyone(),
            grants = Opt.some(targetSubject(anyone())),
            audit = Opt.some(targetSubject(anyone())),
          ),
        ]
      ),
      enrolled = @[R2],
    )
    let g = e.remoteIssue("m-b", "x", R2, @[callM1()]).grantOf
    check g.target.runtime_instance_id == R2
    let d = e.remoteEval("x", R2, @[callM1()]).decisionOf
    check d.allowed and d.grant_ids.get == @[g.grant_id]
    check e.remoteEval("y", R2, @[callM1()]).decisionOf.denialOf ==
      DenialKind.Not_granted
    check e.remoteIssue("m-b", "x", R3, @[callM1()]).issueErrorOf ==
      CaCode.Invalid_request
    # a local target is not covered by a target naming R2 only
    check e.issue("m-b", "m-a", @[callM1()]).kind ==
      LogosNSCapabilityAuthorityIssueGrantResponseKind.Map_denial
    # (x): an inspect target naming no Runtime covers forwarded consumers' records
    var seen = 0
    for r in e.query("m-c"):
      if r.mentions(R2):
        inc seen
    check seen >= 2 # the issue and the evaluations of x and y
    let listed = e.a.listGrants(
      moduleCaller("m-c"), ListGrantsRequest(consumer: address("m-c"))
    ).listOf
    check listed.grants.len == 1
    e.close()

  test "[IMPL-DECISION G415] an inspect target naming a Runtime covers only that Runtime's consumers":
    var e = open(
      policyBytes(
        @[
          allowRule(subject(runtimes = @[R2]), @[anyCall()]),
          allowRule(anyone(), @[anyCall()]),
          inspectRule(
            subject(instances = @["m-c"]),
            audit = Opt.some(targetSubject(subject(runtimes = @[R2]))),
          ),
          inspectRule(
            subject(instances = @["m-b"]), audit = Opt.some(targetSubject(anyone()))
          ),
        ]
      ),
      enrolled = @[R2],
    )
    check e.remoteEval("x", R2, @[callM1()]).decisionOf.allowed
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    let narrow = e.query("m-c")
    check narrow.len == 1 and narrow[0].mentions(R2)
    let wide = e.query("m-b")
    check wide.len == 2
    e.close()

var
  rollbackClk: Atomic[pointer]
  rollbackDone: Atomic[bool]

proc rollbackOnSink(env: pointer) {.nimcall, gcsafe, raises: [].} =
  if not rollbackDone.exchange(true):
    let p = rollbackClk.load
    if p != nil:
      cast[Clock](p).advance(-5_000)

suite "cap.phase3a: 513c8faa remote_use_scope, admission_scope, and clock-rollback monotonicity (CA §3.6, §3.7, §5, §6; PLAN-C1; Owner A4)":
  const
    R1 = Rt
    R2 = "22222222-2222-4222-8222-222222222222"
    R3 = "33333333-3333-4333-8333-333333333333"
    Mutual = "logos.remote.tls-tcp"

  test "[SPEC CA §3.7; PLAN-C1; Owner A4] remote_use_scope: exact dCBOR binding equality, default 300_000 ms TTL, configurable remote_use_decision_ttl_ms, and commitment omitted":
    let b1 = RemoteBindingInput(runtime_instance_id: R2, address: tcpAddr(port = 4433))
    let b2 = RemoteBindingInput(runtime_instance_id: R2, address: tcpAddr(port = 4434))
    let ruScope1 = toScope(RemoteUseScope(binding: b1))
    let ruScope2 = toScope(RemoteUseScope(binding: b2))
    let apRu = LcnApScope(
      kind: LcnApScopeKind.lcn_Ap_remote_use,
      arm_lcn_Ap_remote_use: LcnApRemoteUse(
        binding:
          LcnApRemoteBinding(runtime_instance_id: R2, address: apTcpAddr(port = 4433))
      ),
    )
    let commit = Opt.some(LcnApCommitment(request: Opt.some("retain-root")))
    let allowRu = LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow:
        LcnApAllow(subject: anyone(), scopes: @[apRu], commitment: commit),
    )
    # Default remote_use_decision_ttl_ms is 300_000 ms (Owner A4), distinct from
    # decision_validity_ms (3_600_000 ms).
    let defaultDoc = encode(LcnAuthorityPolicy(source: "test", rules: @[allowRu])).get
    var e = open(defaultDoc)
    let t0 = e.clock.wallMs.uint64
    let d1 = e.evaluate("m-a", @[ruScope1]).decisionOf
    check d1.allowed
    check d1.valid_until.isSome
    check d1.valid_until.get == t0 + 300_000'u64
    # [PLAN-C1] evaluate omits commitment_requirements when evaluating remote_use_scope alone.
    check d1.commitment.isNone
    # Exact deterministic-CBOR equality of binding: different port must NOT match.
    let d2 = e.evaluate("m-a", @[ruScope2]).decisionOf
    check not d2.allowed
    check d2.denialOf in {DenialKind.Not_granted, DenialKind.Scope_denied}
    # Naming owning Runtime in remote_use_scope is invalid-request.
    let ruSelf = toScope(
      RemoteUseScope(
        binding: RemoteBindingInput(runtime_instance_id: R1, address: tcpAddr())
      )
    )
    check e.evaluate("m-a", @[ruSelf]).errorOf == CaCode.Invalid_request
    e.close()
    # Custom remote_use_decision_ttl_ms overrides the 300_000 ms default.
    let customDoc = encode(
      LcnAuthorityPolicy(
        source: "test",
        remote_use_decision_ttl_ms: Opt.some(12_000'u64),
        rules: @[allowRu],
      )
    ).get
    var e2 = open(customDoc)
    let t1 = e2.clock.wallMs.uint64
    let dCustom = e2.evaluate("m-a", @[ruScope1]).decisionOf
    check dCustom.allowed and dCustom.valid_until == Opt.some(t1 + 12_000'u64)
    e2.close()

  # What the Runtime itself asks about another Runtime (`authscopes.evaluateRequest`):
  # a scope written here by hand would hide a change of the request (G1395).

  const OpenProfile = "logos.remote.open.tls-tcp"

  proc remoteUseOf(
      target: string, port: uint16, consumer = "m-a", exported = ""
  ): AuthzRequest =
    ## Before `connect_remote` and while a session lasts: the use of `target` at one
    ## address; with `exported`, of that provider over Open Admission.
    var b = RemoteBindingInput(
      runtime_instance_id: target,
      address:
        tcpAddr(port = port, profile = if exported.len > 0: OpenProfile else: Mutual),
    )
    if exported.len > 0:
      b.admission = Opt.some(
        ExportRef(
          listener: tcpAddr(port = port + 1, profile = OpenProfile), provider: exported
        )
      )
    AuthzRequest(
      action: aaRemoteUse,
      operation: "connect_remote",
      consumer: consumer,
      target: target,
      targetRuntime: target,
      binding: encode(b).get,
      contract: rcContract().schema_root,
    )

  proc allowUse(target: string, port: uint16, exported = ""): LcnApScope =
    ## The remote-use pattern of the same binding.
    var b = LcnApRemoteBinding(
      runtime_instance_id: target,
      address:
        apTcpAddr(port = port, profile = if exported.len > 0: OpenProfile else: Mutual),
    )
    if exported.len > 0:
      b.admission = Opt.some(
        LcnApExportReference(
          listener: apTcpAddr(port = port + 1, profile = OpenProfile),
          provider: exported,
        )
      )
    LcnApScope(
      kind: LcnApScopeKind.lcn_Ap_remote_use,
      arm_lcn_Ap_remote_use: LcnApRemoteUse(binding: b),
    )

  proc ofRuntimes(runtimes: varargs[string]): LcnApScope =
    ## A runtime-control pattern with `runtimes`.
    result = rcPattern()
    result.arm_lcn_Ap_runtime_control.runtimes = Opt.some(@runtimes)

  proc asks(e: Env, q: AuthzRequest): EvaluateResponse =
    e.a.evaluate(systemCaller(), evaluateRequest(q, R1).get)

  proc answerTo(e: Env, q: AuthzRequest): string =
    ## `allow`, the denial's code, or the code of the evaluation failure.
    let r = e.asks(q)
    if r.kind == LogosNSCapabilityAuthorityEvaluateResponseKind.Map_error:
      return "failure " & $r.errorOf
    let d = r.decisionOf
    if d.allowed:
      "allow"
    else:
      $d.denialOf

  const Denied = $DenialKind.Consumer_denied

  test "[IMPL-DECISION G1395] a runtime-control deny that names a Runtime refuses every remote use of it, at each address, with an enrollment or without, over Open Admission too, against an allow and against a grant":
    let uses = [
      remoteUseOf(R2, 4433),
      remoteUseOf(R2, 4434),
      remoteUseOf(R2, 4435, exported = "p-open"),
    ]
    let patterns =
      @[allowUse(R2, 4433), allowUse(R2, 4434), allowUse(R2, 4435, exported = "p-open")]
    for enrolled in [@[R2], @[]]:
      for granted in [false, true]:
        checkpoint "enrolled " & $enrolled.len & ", granted " & $granted
        let rules =
          if granted:
            @[
              issueRule(subject(modules = @["beta"]), targetSubject(anyone()), patterns)
            ]
          else:
            @[allowRule(anyone(), patterns)]
        var e = open(policyBytes(rules), enrolled = enrolled)
        if granted:
          check e.answerTo(uses[0]) == $DenialKind.Not_granted
          for q in uses:
            discard e.issue("m-b", "m-a", evaluateRequest(q, R1).get.scopes).grantOf
        for q in uses:
          check e.answerTo(q) == "allow"
        check e.a.replacePolicy(
          policyBytes(rules & denyRule(anyone(), @[ofRuntimes(R2)]))
        ).isOk
        for q in uses:
          check e.answerTo(q) == Denied
        e.close()

  test "[IMPL-DECISION G1395] a runtime-control deny that names a Runtime refuses neither another Runtime, nor Runtime Control here, nor a change to its trust record, nor a consumer that its subject leaves out":
    let
      list = AuthzRequest(
        action: aaRuntimeControl, operation: "list_modules", consumer: "m-a"
      )
      refresh = AuthzRequest(
        action: aaRemoteTrust,
        operation: "refresh",
        consumer: "m-a",
        targetRuntime: R2,
        profile: Mutual,
      )
    var e = open(
      policyBytes(
        @[
          allowRule(
            anyone(),
            @[
              allowUse(R2, 4433),
              allowUse(R3, 4433),
              rcPattern(),
              rtPattern(@[LcnApRemoteTrustActionsLIChoiceKind.Refresh]),
            ],
          ),
          denyRule(subject(instances = @["m-a"]), @[ofRuntimes(R2)]),
        ]
      ),
      enrolled = @[R2, R3],
    )
    check e.answerTo(remoteUseOf(R2, 4433)) == Denied
    check e.answerTo(remoteUseOf(R3, 4433)) == "allow"
    check e.answerTo(list) == "allow"
    check e.answerTo(refresh) == "allow"
    check e.answerTo(remoteUseOf(R2, 4433, consumer = "m-b")) == "allow"
    e.close()

  test "[SPEC CA l.109] [IMPL-DECISION G1395] a runtime-control deny that names a Runtime for a signer's modules: no decision on a remote use while the consumer's signer is unknown, then the deny for that signer alone":
    let signer1 = gammaSigner()
    var signer2 = signer1
    signer2[0] = signer2[0] xor 1
    var e = open(
      policyBytes(
        @[
          allowRule(anyone(), @[allowUse(R2, 4433)]),
          denyRule(subject(signers = @[signer1]), @[ofRuntimes(R2)]),
        ]
      ),
      enrolled = @[R2],
    )
    let use = remoteUseOf(R2, 4433, consumer = "m-p")
    check e.facts.updateInstanceSelection("m-p", pkgFacts()).isOk
    check e.answerTo(use) == "failure " & $CaCode.Authority_unavailable
    check e.facts.updateInstanceSelection("m-p", pkgFacts(sig = Opt.some(signer2))).isOk
    check e.answerTo(use) == "allow"
    check e.facts.updateInstanceSelection("m-p", pkgFacts(sig = Opt.some(signer1))).isOk
    check e.answerTo(use) == Denied
    e.close()

  test "[IMPL-DECISION G1395] a runtime-control pattern with runtimes in an allow or an issue rule allows no remote use, and the load report has one line for each, with the form that does":
    let list = decls(@[declName("retire_module")])
    var narrowed = ofRuntimes(R2)
    narrowed.arm_lcn_Ap_runtime_control.methods = list
    let bytes = policyBytes(
      @[
        allowRule(anyone(), @[ofRuntimes(R2, R3), narrowed, rcPattern()]),
        issueRule(
          subject(modules = @["beta"]), targetSubject(anyone()), @[ofRuntimes(R2)]
        ),
      ]
    )
    var e = open(bytes, enrolled = @[R2])
    let use = remoteUseOf(R2, 4433)
    check e.answerTo(use) == $DenialKind.Not_granted
    check e.issue("m-b", "m-a", evaluateRequest(use, R1).get.scopes).kind ==
      LogosNSCapabilityAuthorityIssueGrantResponseKind.Map_denial
    e.close()
    let p = loadPolicy(bytes, NoProfile, R1).get
    let report = p.remoteControlReport
    check report.len == 3
    # In the order of the policy, whose arrays are sorted: the local pattern first.
    for i, start in [
      "rules[0].scopes[1] names Runtimes " & R2 & ", " & R3 & " in a",
      "rules[0].scopes[2] names Runtime " & R2 & " in a",
      "rules[1].scopes[0] names Runtime " & R2 & " in a",
    ]:
      if i < report.len:
        checkpoint report[i]
        check report[i].startsWith(start)
        check "allows nothing" in report[i]
        check "\"remote-use\"" in report[i] and "\"address\"" in report[i]
    # Not a second line for the same pattern, enrolled or not; none for a deny's.
    check p.unenrolledRuntimes(newSeq[string]()).len == 0
    let deny = loadPolicy(
      policyBytes(@[denyRule(anyone(), @[ofRuntimes(R2)])]), NoProfile, R1
    ).get
    check deny.unenrolledRuntimes(newSeq[string]()).len == 0
    check deny.remoteControlReport.len == 0

  test "[IMPL-DECISION G1395] every kind of pattern that a policy can hold, and each field of it, decides a request that the Runtime makes: a deny refuses it and an allow permits it, except the runtimes of a runtime-control pattern, which only refuse":
    type Case = object
      pattern: LcnApScope
      ask: AuthzRequest
      subject: LcnApSubject
      beside: seq[LcnApScope] ## what an allow rule needs with the pattern
      onlyDenies: bool

    func optionals[T](x: T): tuple[known, given: seq[string]] =
      ## The names of the optional fields of a pattern, and those that it has.
      for name, value in x.fieldPairs:
        when value is Opt:
          result.known.add(name)
          if value.isSome:
            result.given.add(name)

    let
      start = AuthzRequest(
        action: aaExecute,
        operation: "start_module",
        consumer: "m-b",
        module: "alpha",
        instance: "m-a",
        hosted: true,
        placement: "process",
        permissions: @[setting(Quota, quota(5))],
      )
      starts = @[LcnApModuleExecutionActionsLIChoiceKind.Start]
      exp = ExportRef(
        listener: tcpAddr(port = 4444, profile = OpenProfile), provider: "p-a"
      )
    var placed = mePattern(subject(modules = @["alpha"]), starts)
    placed.arm_lcn_Ap_module_execution.modes = Opt.some(
      @[
        LcnApModuleExecutionModesLIChoice(
          kind: LcnApModuleExecutionModesLIChoiceKind.Local_transport
        )
      ]
    )
    placed.arm_lcn_Ap_module_execution.placements = Opt.some(
      @[
        LcnApModuleExecutionPlacementsLIChoice(
          kind: LcnApModuleExecutionPlacementsLIChoiceKind.Process
        )
      ]
    )
    var grouped = placed
    grouped.arm_lcn_Ap_module_execution.host_groups = Opt.some(@["g1"])
    var inGroup = start
    inGroup.hostGroup = "g1"
    let cases = [
      Case(
        pattern: paPattern(
          @[LcnApActionKind.Call],
          exact = testContract(),
          providers = Opt.some(subject(modules = @["alpha"])),
          access = Opt.some(LcnApAccess(methods: decls(@[declRoot(root(M1))]))),
        ),
        ask: AuthzRequest(
          action: aaCall,
          operation: "read",
          consumer: "m-b",
          provider: "p-a",
          route: "r-1",
          contract: testContract().schema_root,
          declaration: root(M1),
        ),
      ),
      Case(
        pattern: rcPattern(
          methods = decls(@[declName("stop_module")]),
          targets = Opt.some(subject(modules = @["alpha"])),
        ),
        ask: AuthzRequest(
          action: aaLifecycle,
          operation: "stop_module",
          consumer: "m-b",
          module: "alpha",
          instance: "m-a",
        ),
      ),
      Case(
        pattern: rcPattern(events = decls(@[declName("inventory_changed")])),
        ask: AuthzRequest(
          action: aaObserveEvent, operation: "inventory_changed", consumer: "m-b"
        ),
      ),
      Case(pattern: ofRuntimes(R2), ask: remoteUseOf(R2, 4433), onlyDenies: true),
      Case(pattern: placed, ask: start, beside: @[permPattern(Quota)]),
      Case(pattern: grouped, ask: inGroup, beside: @[permPattern(Quota)]),
      Case(
        pattern: permPattern(Quota, Opt.some(quota(9))), ask: start, beside: @[placed]
      ),
      Case(
        pattern: rtPattern(
          @[LcnApRemoteTrustActionsLIChoiceKind.Refresh], runtime = R2, profile = Mutual
        ),
        ask: AuthzRequest(
          action: aaRemoteTrust,
          operation: "refresh",
          consumer: "m-b",
          targetRuntime: R2,
          profile: Mutual,
        ),
      ),
      Case(pattern: allowUse(R2, 4433), ask: remoteUseOf(R2, 4433)),
      Case(
        pattern: LcnApScope(
          kind: LcnApScopeKind.lcn_Ap_admission,
          arm_lcn_Ap_admission: LcnApAdmission(
            `export`: LcnApExportReference(
              listener: apTcpAddr(port = 4444, profile = OpenProfile), provider: "p-a"
            ),
            validity_ms: Opt.some(15_000'u64),
          ),
        ),
        ask: AuthzRequest(
          action: aaAdmission,
          operation: "admission",
          consumer: admissionConsumerId(R1, newSeq[byte](32)),
          binding: encode(exp).get,
        ),
        subject: LcnApSubject(admission: Opt.some(true)),
      ),
    ]
    var known, given: array[LcnApScopeKind, HashSet[string]]
    for c in cases:
      checkpoint $c.pattern.kind & ", " & $c.ask.action & " " & c.ask.operation
      let (all, has) =
        case c.pattern.kind
        of LcnApScopeKind.lcn_Ap_provider_access:
          c.pattern.arm_lcn_Ap_provider_access.optionals
        of LcnApScopeKind.lcn_Ap_runtime_control:
          c.pattern.arm_lcn_Ap_runtime_control.optionals
        of LcnApScopeKind.lcn_Ap_module_execution:
          c.pattern.arm_lcn_Ap_module_execution.optionals
        of LcnApScopeKind.lcn_Ap_permission:
          c.pattern.arm_lcn_Ap_permission.optionals
        of LcnApScopeKind.lcn_Ap_remote_trust:
          c.pattern.arm_lcn_Ap_remote_trust.optionals
        of LcnApScopeKind.lcn_Ap_remote_use:
          c.pattern.arm_lcn_Ap_remote_use.optionals
        of LcnApScopeKind.lcn_Ap_admission:
          c.pattern.arm_lcn_Ap_admission.optionals
      known[c.pattern.kind].incl(toHashSet(all & "kind"))
      given[c.pattern.kind].incl(toHashSet(has & "kind"))
      for (rule, answer) in {
        denyRule(c.subject, @[c.pattern]): Denied,
        allowRule(c.subject, c.beside & c.pattern):
          if c.onlyDenies:
            $DenialKind.Not_granted
          else:
            "allow",
      }:
        var e = open(policyBytes(@[rule]), enrolled = @[R2], profile = testProfile)
        check e.answerTo(c.ask) == answer
        e.close()
    for kind in LcnApScopeKind:
      checkpoint $kind
      check "kind" in given[kind]
      check known[kind] - given[kind] == initHashSet[string]()

  test "[SPEC CA §3.6; PLAN-C1] admission_scope: evaluate-only for admission_reference targeting owning Runtime, finite valid_until, rejected in issue_grant and issueProtected":
    let exp = ExportRef(
      listener: tcpAddr(port = 4444, profile = "logos.remote.open.tls-tcp"),
      provider: "p-open",
    )
    let admScope = toScope(AdmissionScope(`export`: exp))
    let apAdm = LcnApScope(
      kind: LcnApScopeKind.lcn_Ap_admission,
      arm_lcn_Ap_admission: LcnApAdmission(
        `export`: LcnApExportReference(
          listener: apTcpAddr(port = 4444, profile = "logos.remote.open.tls-tcp"),
          provider: "p-open",
        ),
        validity_ms: Opt.some(15_000'u64),
      ),
    )
    let admSubject = LcnApSubject(admission: Opt.some(true))
    let allowAdm = LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(subject: admSubject, scopes: @[apAdm]),
    )
    var e = open(policyBytes(@[allowAdm]))
    let admId = newSeq[byte](32)
    let admConsumer = toConsumer(AdmissionRef(target_runtime: R1, admission_id: admId))
    let t0 = e.clock.wallMs.uint64
    let resp = e.a.evaluate(
      CallerInfo(kind: ckSystem),
      EvaluateRequest(consumer: admConsumer, scopes: @[admScope]),
    )
    let d = resp.decisionOf
    check d.allowed
    check d.valid_until == Opt.some(t0 + 15_000'u64)
    # Wrong target_runtime in admission_reference -> invalid-request.
    let badTargetConsumer =
      toConsumer(AdmissionRef(target_runtime: R2, admission_id: admId))
    check e.a.evaluate(
      CallerInfo(kind: ckSystem),
      EvaluateRequest(consumer: badTargetConsumer, scopes: @[admScope]),
    ).errorOf == CaCode.Invalid_request
    # Module consumer evaluating admission_scope -> invalid-request.
    check e.evaluate("m-a", @[admScope]).errorOf == CaCode.Invalid_request
    # [SPEC CA §3.6; PLAN-C1] admission_scope is prohibited in issue_grant and issueProtected.
    check e.issue("m-b", "m-a", @[admScope]).issueErrorOf == CaCode.Invalid_request
    let prot = e.a.issueProtected("test-source", address("m-a"), @[admScope])
    check prot.isErr and prot.error.code == CaCode.Invalid_request
    e.close()

  test "[SPEC CA §5, §6] clock-rollback monotonicity: expired grant stays permanently expired when wall clock moves backward (live and across restart)":
    let dir = freshDir()
    var e = open(policyBytes(everythingFor(@["beta"])), dir = dir)
    let t0 = e.clock.wallMs.uint64
    let g =
      e.issue("m-b", "m-a", @[callM1()], expiresAt = Opt.some(t0 + 5_000'u64)).grantOf
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed
    # Advance past expires_at -> grant expires and latches Expired.
    e.clock.advance(6_000)
    let afterExp = e.evaluate("m-a", @[callM1()]).decisionOf
    check not afterExp.allowed and afterExp.denialOf == DenialKind.Grant_expired
    let gotExp = e.a.getGrant(
      moduleCaller("m-b"),
      GetGrantRequest(consumer: address("m-b"), grant_id: g.grant_id),
    )
    check gotExp.kind == LogosNSCapabilityAuthorityGetGrantResponseKind.Map_grant
    check gotExp.arm_Map_grant.grant.status.kind == GrantStatusKind.Expired
    # Move wall clock BACKWARD before expires_at -> grant MUST stay Expired!
    e.clock.advance(-4_000)
    check e.clock.wallMs.uint64 < t0 + 5_000'u64
    let afterRollback = e.evaluate("m-a", @[callM1()]).decisionOf
    check not afterRollback.allowed and
      afterRollback.denialOf == DenialKind.Grant_expired
    let gotBack = e.a.getGrant(
      moduleCaller("m-b"),
      GetGrantRequest(consumer: address("m-b"), grant_id: g.grant_id),
    )
    check gotBack.arm_Map_grant.grant.status.kind == GrantStatusKind.Expired
    # Restart CA with wall clock still rolled back -> MUST STILL stay Expired!
    let backWall = e.clock.wallMs
    e.close()
    var e2 = open(policyBytes(everythingFor(@["beta"])), dir = dir)
    e2.clock.advance(backWall - e2.clock.wallMs)
    check e2.clock.wallMs.uint64 < t0 + 5_000'u64
    let afterRestart = e2.evaluate("m-a", @[callM1()]).decisionOf
    check not afterRestart.allowed and afterRestart.denialOf == DenialKind.Grant_expired
    e2.close()

  test "[SPEC CA §6] clock-rollback CORE3A-F1B: pre-timer rollback latches expiry with event/audit and fresh post-rollback grant stays Active until its own expires_at":
    let dir = freshDir()
    var e = open(policyBytes(everythingFor(@["beta"])), dir = dir)
    let t0 = e.clock.wallMs.uint64
    # Issue G1 expiring at t0 + 5_000.
    let g1 =
      e.issue("m-b", "m-a", @[callM1()], expiresAt = Opt.some(t0 + 5_000'u64)).grantOf
    discard e.sink.drain()

    # Advance wall clock past G1's expires_at to t0 + 6_000, then trigger a `ca.now`
    # observation inside `doIssue` (for an unrelated grant G0) whose sink callback
    # rolls the wall clock backward to t0 + 1_000 BEFORE `processTimers()` runs.
    # G1 MUST be latched Expired during `ca.now` (no pre-timer resurrection window)
    # and `processTimers()` MUST still emit `aeGrantChanged` and record
    # `grant_expired` at t0 + 5_000 even though `now == t0 + 1_000 < t0 + 5_000`.
    rollbackClk.store(cast[pointer](e.clock))
    rollbackDone.store(false)
    e.sink.setHook(rollbackOnSink)

    e.clock.advance(6_000)
    discard
      e.issue("m-b", "m-c", @[callM1()], expiresAt = Opt.some(t0 + 20_000'u64)).grantOf
    e.sink.setHook(nil)
    rollbackClk.store(nil)
    check rollbackDone.load
    check e.clock.wallMs.uint64 == t0 + 1_000'u64

    e.a.tick()
    let evs = e.sink.drain()
    check evs.anyIt(
      it.kind == aeGrantChanged and it.grant.grant_id == g1.grant_id and
        it.grant.status.kind == GrantStatusKind.Expired
    )
    let g1Records = e.query("m-a", QueryAuditRequest(grant_id: Opt.some(g1.grant_id)))
    check g1Records.anyIt(
      it.kind == AuditKind.Grant_expired_success and
        it.arm_Grant_expired_success.timestamp == t0 + 5_000'u64
    )
    check e.get("m-b", g1.grant_id).grantOf.statusKind == GrantStatusKind.Expired
    check e.evaluate("m-a", @[callM1()]).decisionOf.denialOf == DenialKind.Grant_expired

    # Now issue a FRESH post-rollback grant G2 at t0 + 1_000 with expires_at = t0 + 3_000
    # (< old pre-rollback peak t0 + 6_000). G2 MUST stay Active across `tick()` at
    # t0 + 1_000 and t0 + 2_999, and expire only when wall time reaches t0 + 3_000.
    let g2 =
      e.issue("m-b", "m-a", @[callM1()], expiresAt = Opt.some(t0 + 3_000'u64)).grantOf
    discard e.sink.drain()
    e.a.tick()
    check e.sink.drain().len == 0
    check e.get("m-b", g2.grant_id).grantOf.statusKind == GrantStatusKind.Active
    let allowG2 = e.evaluate("m-a", @[callM1()]).decisionOf
    check allowG2.allowed and allowG2.grant_ids.get == @[g2.grant_id]

    e.clock.advance(1_999) # t0 + 2_999
    e.a.tick()
    check e.sink.drain().len == 0
    check e.get("m-b", g2.grant_id).grantOf.statusKind == GrantStatusKind.Active
    check e.evaluate("m-a", @[callM1()]).decisionOf.allowed

    e.clock.advance(1) # t0 + 3_000
    e.a.tick()
    let g2Evs = e.sink.drain()
    check g2Evs.len == 1 and g2Evs[0].grant.grant_id == g2.grant_id and
      g2Evs[0].grant.status.kind == GrantStatusKind.Expired
    check e.evaluate("m-a", @[callM1()]).decisionOf.denialOf == DenialKind.Grant_expired
    e.close()

# affected_executions (CA §8 l.945-960) ---------------------------------------------

proc execPattern(
    targets = anyone(),
    actions = @[
      LcnApModuleExecutionActionsLIChoiceKind.Start,
      LcnApModuleExecutionActionsLIChoiceKind.Stop,
    ],
    direct = false,
    placement = Opt.none(LcnApModuleExecutionPlacementsLIChoiceKind),
    groups: seq[string] = @[],
): LcnApScope =
  ## A module-execution pattern; by default for any realization outside a host
  ## group. `direct`: direct ones only; `placement`: hosted ones of that
  ## placement only; `groups`: in one of those host groups.
  type Mode = LcnApModuleExecutionModesLIChoice
  result = mePattern(targets, actions)
  template p(): untyped =
    result.arm_lcn_Ap_module_execution

  if direct:
    p.modes = Opt.some(@[Mode(kind: LcnApModuleExecutionModesLIChoiceKind.Direct)])
  if placement.isSome or groups.len > 0:
    p.modes =
      Opt.some(@[Mode(kind: LcnApModuleExecutionModesLIChoiceKind.Local_transport)])
    p.placements = Opt.some(
      @[
        LcnApModuleExecutionPlacementsLIChoice(
          kind: placement.get(LcnApModuleExecutionPlacementsLIChoiceKind.Process)
        )
      ]
    )
  if groups.len > 0:
    p.host_groups = Opt.some(groups)

proc on(instances: varargs[string]): LcnApSubject =
  subject(instances = @instances)

proc affectedBy(
    before, after: seq[LcnApRule], validity = (60_000'u64, 60_000'u64)
): Opt[seq[Address]] =
  ## What a Capability Authority under `before` says when `after` replaces it.
  var e =
    open(policyBytes(before, validityMs = Opt.some(validity[0])), profile = testProfile)
  defer:
    e.close()
  doAssert e.a.replacePolicy(policyBytes(after, validityMs = Opt.some(validity[1]))).isOk
  let evs = e.sink.drain()
  doAssert evs.len == 1 and evs[0].kind == aePolicyChanged
  evs[0].policy.affected_executions

const Unknown = Opt.none(seq[Address])

proc only(instances: varargs[string]): Opt[seq[Address]] =
  var r: seq[Address]
  for i in instances:
    r.add(address(i))
  Opt.some(r)

suite "cap.rdc_phase1: RDC-F1 affected_executions completeness & RDC-F4 live updateEnrolled":
  test "[SPEC CA §8 l.945-960] [RDC-F1] provably complete affected_executions vs fail-closed omission (targets, rkDeny pkPermission, validityMs, commitment, CAP-0379)":
    let baseExec = allowRule(
      subject(instances = @["m-b"]),
      @[
        mePattern(
          subject(instances = @["m-a"]),
          @[LcnApModuleExecutionActionsLIChoiceKind.Start],
        )
      ],
    )
    let p0 = policyBytes(
      @[baseExec, inspectRule(anyone(), policyChanges = true)],
      validityMs = Opt.some(60_000'u64),
    )
    var e = open(p0, profile = testProfile)
    defer:
      e.close()

    # 1. Non-execution rule change (provider-access) -> Opt.some(@[])
    let p1 = policyBytes(
      @[baseExec, alphaCalls(), inspectRule(anyone(), policyChanges = true)],
      validityMs = Opt.some(60_000'u64),
    )
    check e.a.replacePolicy(p1).get == 2
    var evs = e.sink.drain()
    check evs.len == 1
    check evs[0].policy.affected_executions == Opt.some(newSeq[Address]())

    # 2. Increasing decision_validity_ms with no execution-rule change -> Opt.some(@[])
    let p2 = policyBytes(
      @[baseExec, alphaCalls(), inspectRule(anyone(), policyChanges = true)],
      validityMs = Opt.some(120_000'u64),
    )
    check e.a.replacePolicy(p2).get == 3
    evs = e.sink.drain()
    check evs.len == 1
    check evs[0].policy.affected_executions == Opt.some(newSeq[Address]())

    # 3. Shortening decision_validity_ms -> Opt.none (fail closed)
    let p3 = policyBytes(
      @[baseExec, alphaCalls(), inspectRule(anyone(), policyChanges = true)],
      validityMs = Opt.some(30_000'u64),
    )
    check e.a.replacePolicy(p3).get == 4
    evs = e.sink.drain()
    check evs.len == 1
    check evs[0].policy.affected_executions.isNone

    # 4. A rule whose permissions change: the explicit module-execution target it
    #    allowed before (NEVER rule.subject "m-b"!), not the one it adds.
    let execNamed = allowRule(
      subject(instances = @["m-b"]),
      @[
        mePattern(
          subject(instances = @["m-a", "m-z-unregistered"]),
          @[
            LcnApModuleExecutionActionsLIChoiceKind.Start,
            LcnApModuleExecutionActionsLIChoiceKind.Stop,
          ],
        ),
        permPattern(Quota),
      ],
    )
    let p4 = policyBytes(
      @[execNamed, alphaCalls(), inspectRule(anyone(), policyChanges = true)],
      validityMs = Opt.some(30_000'u64),
    )
    check e.a.replacePolicy(p4).get == 5
    evs = e.sink.drain()
    check evs.len == 1
    check evs[0].policy.affected_executions.isSome
    let aff4 = evs[0].policy.affected_executions.get
    check aff4 == @[address("m-a")]
    check address("m-b") notin aff4

    # 5. Modifying ONLY commitment on an explicit-target execution allow -> detects change:
    #    exact sorted deduplicated targets, one unknown to the facts included.
    var execWithCommit = execNamed
    execWithCommit.arm_lcn_Ap_allow.commitment =
      Opt.some(LcnApCommitment(request: Opt.some("retain-root")))
    let p5 = policyBytes(
      @[execWithCommit, alphaCalls(), inspectRule(anyone(), policyChanges = true)],
      validityMs = Opt.some(30_000'u64),
    )
    check e.a.replacePolicy(p5).get == 6
    evs = e.sink.drain()
    check evs.len == 1
    check evs[0].policy.affected_executions ==
      Opt.some(@[address("m-a"), address("m-z-unregistered")])

    # 6. A wildcard `rkAllow` `pkExecution` more (`modules: ["alpha"]`), without a
    #    commitment: what was allowed stays allowed -> Opt.some(@[])
    let execWildcard = allowRule(
      subject(instances = @["m-b"]),
      @[
        mePattern(
          subject(modules = @["alpha"]),
          @[LcnApModuleExecutionActionsLIChoiceKind.Start],
        )
      ],
    )
    let p6 = policyBytes(
      @[
        execWithCommit,
        execWildcard,
        alphaCalls(),
        inspectRule(anyone(), policyChanges = true),
      ],
      validityMs = Opt.some(30_000'u64),
    )
    check e.a.replacePolicy(p6).get == 7
    evs = e.sink.drain()
    check evs.len == 1
    check evs[0].policy.affected_executions == Opt.some(newSeq[Address]())

    # 7. Adding `rkDeny` with `pkPermission` (no target selector!) -> Opt.none (fail closed, NC-P1-1!)
    let denyPerm = denyRule(anyone(), @[permPattern(Quota)])
    let p7 = policyBytes(
      @[
        execWithCommit,
        execWildcard,
        denyPerm,
        alphaCalls(),
        inspectRule(anyone(), policyChanges = true),
      ],
      validityMs = Opt.some(30_000'u64),
    )
    check e.a.replacePolicy(p7).get == 8
    evs = e.sink.drain()
    check evs.len == 1
    check evs[0].policy.affected_executions.isNone

    # 8. Adding `rkDeny` with ONLY explicit-instance `pkExecution` -> Opt.some(@[address("m-c")])
    let denyExplicit = denyRule(
      anyone(),
      @[
        mePattern(
          subject(instances = @["m-c"]),
          @[LcnApModuleExecutionActionsLIChoiceKind.Start],
        )
      ],
    )
    let p8 = policyBytes(
      @[
        execWithCommit,
        execWildcard,
        denyPerm,
        denyExplicit,
        alphaCalls(),
        inspectRule(anyone(), policyChanges = true),
      ],
      validityMs = Opt.some(30_000'u64),
    )
    check e.a.replacePolicy(p8).get == 9
    evs = e.sink.drain()
    check evs.len == 1
    check evs[0].policy.affected_executions == Opt.some(@[address("m-c")])

    # 9. [CAP-0379] Watcher `observed_change_event` STILL omits `affected_executions`
    #    even when `policy_changed_event` carries non-empty `affected_executions`.
    let w = e.a.watch(moduleCaller("m-a"), address("m-a")).get
    defer:
      e.a.unwatch(w)
    let p9 = policyBytes(
      @[
        execWithCommit,
        execWildcard,
        denyPerm,
        alphaCalls(),
        inspectRule(anyone(), policyChanges = true),
      ],
      validityMs = Opt.some(30_000'u64),
    )
    check e.a.replacePolicy(p9).get == 10
    evs = e.sink.drain()
    check evs.len == 1
    check evs[0].policy.affected_executions == Opt.some(@[address("m-c")])
    let wBytes = w.nextChange()
    check wBytes.isSome
    let wEv = decode(LogosNSCapabilityAuthorityObservedChangeEvent, wBytes.get).get
    check wEv.kind ==
      LogosNSCapabilityAuthorityObservedChangeEventKind.Map_changed_at_policy_revision_previous_policy_revision
    check wEv.arm_Map_changed_at_policy_revision_previous_policy_revision.affected_executions.isNone

  test "[SPEC CA §8 l.945-960] a policy that only adds to what allowed a start ends nothing: a pattern, an instance, a host group or a rule more, or a condition less":
    let
      ambient = permPattern(HostAmbient)
      retain = Opt.some(LcnApCommitment(request: Opt.some("retain-root")))
      hosted = Opt.some(LcnApModuleExecutionPlacementsLIChoiceKind.Process)
      b = on("m-b")
      any = allowRule(b, @[execPattern(), ambient])
      some = allowRule(b, @[execPattern(on("m-a")), ambient])
    for (what, before, after) in [
      (
        "a host group pattern beside one for every target",
        any,
        allowRule(b, @[execPattern(), ambient, execPattern(groups = @["g1"])]),
      ),
      (
        "a host group more",
        allowRule(b, @[execPattern(), ambient, execPattern(groups = @["g1"])]),
        allowRule(b, @[execPattern(), ambient, execPattern(groups = @["g1", "g2"])]),
      ),
      (
        "an instance more",
        some,
        allowRule(b, @[execPattern(on("m-a", "m-c")), ambient]),
      ),
      ("every target in place of one", some, any),
      (
        "every realization in place of one",
        allowRule(b, @[execPattern(placement = hosted), ambient]),
        any,
      ),
      (
        "every action in place of one",
        allowRule(
          b,
          @[
            execPattern(actions = @[LcnApModuleExecutionActionsLIChoiceKind.Start]),
            ambient,
          ],
        ),
        any,
      ),
    ]:
      checkpoint what
      check affectedBy(@[before], @[after]) == only()
    # Another allow rule, for every consumer and target.
    check affectedBy(@[some], @[some, allowRule(anyone(), @[execPattern()])]) == only()
    # The list of one rule split over two of the same subject.
    check affectedBy(
      @[allowRule(b, @[execPattern(on("m-a", "m-c")), ambient])],
      @[some, allowRule(b, @[execPattern(on("m-c")), ambient])],
    ) == only()
    # A longer validity.
    check affectedBy(@[any], @[any], (60_000'u64, 90_000'u64)) == only()
    # An instance more under a retention requirement: what was allowed stays, but
    # the new one, which a grant may have allowed without it, has it now.
    check affectedBy(
      @[allowRule(b, @[execPattern(on("m-a"))], retain)],
      @[allowRule(b, @[execPattern(on("m-a", "m-c"))], retain)],
    ) == only("m-c")

  test "[SPEC CA §8 l.945-960] what a policy takes from a start is never left out: less scope, a deny, another requirement, permission or subject, or a shorter validity":
    type Placement = LcnApModuleExecutionPlacementsLIChoiceKind
    let
      ambient = permPattern(HostAmbient)
      start = @[LcnApModuleExecutionActionsLIChoiceKind.Start]
      retain = Opt.some(LcnApCommitment(request: Opt.some("retain-root")))
      retainBoth = Opt.some(
        LcnApCommitment(
          request: Opt.some("retain-root"), response: Opt.some("retain-root")
        )
      )
      limited = permPattern(Quota, Opt.some(quota(5)))
      b = on("m-b")
      two = on("m-a", "m-c")
      extra = execPattern(on("m-b"), start) # an addition does not hide the rest
    proc wide(p: LcnApScope): LcnApRule =
      allowRule(b, @[p, ambient])

    # One rule changed: for every target nothing can be listed; for listed
    # instances those it can concern are.
    for name in [
      "fewer actions", "direct realizations only", "one placement only",
      "a retention requirement added", "a permission pattern removed",
      "a permission pattern added", "another subject", "the rule removed",
      "the execution and the permission in two rules", "a permission denied",
    ]:
      let what = name
      checkpoint what
      proc change(t: LcnApSubject): seq[LcnApRule] =
        case what
        of "fewer actions":
          @[wide(execPattern(t, start))]
        of "direct realizations only":
          @[wide(execPattern(t, direct = true))]
        of "one placement only":
          @[wide(execPattern(t, placement = Opt.some(Placement.Process)))]
        of "a retention requirement added":
          @[allowRule(b, @[execPattern(t), ambient], retain)]
        of "a permission pattern removed":
          @[allowRule(b, @[execPattern(t)])]
        of "a permission pattern added":
          @[allowRule(b, @[execPattern(t), ambient, limited])]
        of "another subject":
          @[allowRule(on("m-c"), @[execPattern(t), ambient])]
        of "the rule removed":
          @[inspectRule(anyone(), policyChanges = true)]
        of "the execution and the permission in two rules":
          @[
            allowRule(b, @[execPattern(t)]),
            allowRule(b, @[execPattern(on("m-z")), ambient]),
          ]
        else: # a permission denied
          @[wide(execPattern(t)), denyRule(b, @[ambient])]

      check affectedBy(
        @[wide(execPattern())], change(anyone()) & @[allowRule(b, @[extra])]
      ) == Unknown
      let listed =
        affectedBy(@[wide(execPattern(two))], change(two) & @[allowRule(b, @[extra])])
      if what == "a permission denied":
        check listed == Unknown
      else:
        check listed == only("m-a", "m-c")
    # Fewer targets.
    check affectedBy(
      @[wide(execPattern())], @[wide(execPattern(subject(modules = @["alpha"])))]
    ) == Unknown
    check affectedBy(@[wide(execPattern(two))], @[wide(execPattern(on("m-a")))]) ==
      only("m-c")
    # A narrower permission, and a requirement changed or removed.
    check affectedBy(
      @[allowRule(b, @[execPattern(two), permPattern(Quota)])],
      @[allowRule(b, @[execPattern(two), limited])],
    ) == only("m-a", "m-c")
    for after in [retainBoth, Opt.none(LcnApCommitment)]:
      check affectedBy(
        @[allowRule(b, @[execPattern(two)], retain)],
        @[allowRule(b, @[execPattern(two)], after)],
      ) == only("m-a", "m-c")
    # A new rule that asks for more retention than what is allowed already.
    check affectedBy(
      @[wide(execPattern(two))],
      @[wide(execPattern(two)), allowRule(anyone(), @[execPattern(on("m-a"))], retain)],
    ) == only("m-a")
    check affectedBy(
      @[wide(execPattern(two))],
      @[wide(execPattern(two)), allowRule(anyone(), @[execPattern()], retain)],
    ) == Unknown
    # A deny rule, added or removed.
    for added in [true, false]:
      for (_, targets, expected) in [
        ("listed", on("m-c"), only("m-c")),
        ("by module", subject(modules = @["gamma"]), Unknown),
        ("every", anyone(), Unknown),
      ]:
        let
          plain = @[wide(execPattern())]
          denied = plain & @[denyRule(b, @[execPattern(targets)])]
        check affectedBy((if added: plain else: denied), (if added: denied else: plain)) ==
          expected
    # A shorter validity ends all, whatever else is added.
    check affectedBy(
      @[wide(execPattern(two))], @[wide(execPattern())], (60_000'u64, 30_000'u64)
    ) == Unknown

  test "[SPEC CA §8 l.945-947] a host group less ends the executions the authority allowed in it, and no other; past the bound of what it remembers, every one":
    let
      ambient = permPattern(HostAmbient)
      b = on("m-b")
    proc policyWith(groups: seq[string], targets = anyone()): seq[byte] =
      var scopes = @[execPattern(targets), ambient]
      if groups.len > 0:
        scopes.add(execPattern(targets, groups = groups))
      policyBytes(@[allowRule(b, scopes)])

    proc startIn(instance, module, group: string): seq[Scope] =
      var me = ModuleExecutionScope(
        runtime: Rt,
        module: module,
        instance: Opt.some(instance),
        actions: @[MeAction(kind: MeActionKind.Start)],
        modes: Opt.some(@[ExecMode(kind: ExecModeKind.Local_transport)]),
        placements: Opt.some(@[Placement(kind: PlacementKind.Process)]),
      )
      if group.len > 0:
        me.host_groups = Opt.some(@[group])
      result = @[toScope(me), permAmbient()]
      sortSet(result)

    for limit in [4_096, 1]:
      checkpoint "remembered: " & $limit
      var e = open(
        policyWith(@["g1", "g2"]),
        limits = AuthorityLimits(groupedExecutions: limit),
        profile = testProfile,
      )
      check e.evaluate("m-b", startIn("m-b", "beta", "")).decisionOf.allowed
      check e.evaluate("m-b", startIn("m-a", "alpha", "g1")).decisionOf.allowed
      check e.evaluate("m-b", startIn("m-a", "alpha", "g1")).decisionOf.allowed
      check e.evaluate("m-b", startIn("m-c", "gamma", "g2")).decisionOf.allowed
      # A group more, and one that nothing ran in, end nothing.
      for (_, groups, ends) in [
        ("a third", @["g1", "g2", "g3"], only()),
        ("without the third", @["g1", "g2"], only()),
        ("without the second", @["g1"], only("m-c")),
        ("without any", newSeq[string](), only("m-a")),
      ]:
        checkpoint $groups
        check e.a.replacePolicy(policyWith(groups)).isOk
        let evs = e.sink.drain()
        check evs.len == 1
        let grows = groups.len == 3
        check evs[0].policy.affected_executions ==
          (if limit == 1 and not grows: Unknown else: ends)
      # Fewer targets as well: what ran in no group is not remembered.
      check e.a.replacePolicy(policyWith(@["g1"])).isOk
      check e.a.replacePolicy(policyWith(@[], subject(modules = @["alpha"]))).isOk
      check e.sink.drain()[^1].policy.affected_executions == Unknown
      e.close()

    # Listed targets: those that ran in the group, not the rest of the list.
    var e = open(policyWith(@["g1"], on("m-a", "m-c")), profile = testProfile)
    check e.evaluate("m-b", startIn("m-a", "alpha", "")).decisionOf.allowed
    check e.evaluate("m-b", startIn("m-c", "gamma", "g1")).decisionOf.allowed
    check e.a.replacePolicy(policyWith(@[], on("m-a", "m-c"))).isOk
    check e.sink.drain()[0].policy.affected_executions == only("m-c")
    e.close()

  test "[SPEC CA §8 l.946] what `affected_executions` leaves out is allowed after the transition as before it, with no more retention: random policies and changes, every request of a small deployment, with a grant":
    type
      Action = LcnApModuleExecutionActionsLIChoiceKind
      Placed = LcnApModuleExecutionPlacementsLIChoiceKind
      Outcome = tuple[allowed, byGrant, request, response: bool]
      Asked = tuple[target: Opt[Address], scopes: seq[Scope]]

    let
      profile = testProfile()
      facts = fakeFacts()
    defer:
      freeSharedFacts(facts)
    var view: FactsView
    view.refresh(facts)
    var rng = initRand(513)

    template oneOf(xs: untyped): untyped =
      xs[rng.rand(xs.high)]

    proc unique[T](xs: seq[T]): seq[T] =
      ## Without repetitions, told apart by their encoding.
      var seen: HashSet[seq[byte]]
      for x in xs:
        if not seen.containsOrIncl(enc(x)):
          result.add(x)

    proc targets(): LcnApSubject =
      case rng.rand(5)
      of 0, 1:
        anyone()
      of 2:
        on("m-a")
      of 3:
        on("m-a", "m-c")
      of 4:
        subject(modules = @["alpha", "gamma"])
      else:
        subject(instances = @["m-a", "m-b"], modules = @["alpha"])

    proc pattern(): LcnApScope =
      let actions = oneOf([@[Action.Start], @[Action.Start, Action.Stop]])
      case rng.rand(5)
      of 0, 1:
        execPattern(targets(), actions)
      of 2:
        execPattern(targets(), actions, direct = true)
      of 3:
        execPattern(
          targets(),
          actions,
          placement = Opt.some(oneOf([Placed.Process, Placed.Sandbox])),
        )
      else:
        execPattern(
          targets(), actions, groups = oneOf([@["g1"], @["g2"], @["g1", "g2"]])
        )

    proc permissions(): seq[LcnApScope] =
      if rng.rand(3) > 0:
        result.add(permPattern(HostAmbient))
      case rng.rand(3)
      of 0:
        result.add(permPattern(Quota))
      of 1:
        result.add(permPattern(Quota, Opt.some(quota(5))))
      else:
        discard

    proc requirement(): Opt[LcnApCommitment] =
      let kept = Opt.some("retain-root")
      case rng.rand(5)
      of 0:
        Opt.some(LcnApCommitment(request: kept))
      of 1:
        Opt.some(LcnApCommitment(request: kept, response: kept))
      else:
        Opt.none(LcnApCommitment)

    proc subjects(): LcnApSubject =
      oneOf([on("m-b"), on("m-b"), anyone(), subject(modules = @["beta", "gamma"])])

    proc rule(): LcnApRule =
      var scopes = @[pattern()]
      if rng.rand(1) == 0:
        scopes = unique(scopes & @[pattern()])
      if rng.rand(6) == 0:
        denyRule(subjects(), scopes)
      else:
        allowRule(subjects(), scopes & permissions(), requirement())

    proc changed(rules: seq[LcnApRule]): seq[LcnApRule] =
      ## One edit, as an operator or a composed policy makes it.
      result = rules
      let i = rng.rand(rules.high)
      case rng.rand(5)
      of 0:
        result.add(rule())
      of 1:
        result.del(i)
        result.add(rule())
      else:
        if result[i].kind != LcnApRuleKind.lcn_Ap_allow:
          return
        template r(): untyped =
          result[i].arm_lcn_Ap_allow

        # Initialized: without that a value the loop gave them leaks at a later
        # assignment (nim-lang/Nim#26725).
        var execs, perms = newSeq[LcnApScope]()
        for s in r.scopes:
          if s.kind == LcnApScopeKind.lcn_Ap_permission:
            perms.add(s)
          else:
            execs.add(s)
        case rng.rand(6)
        of 0, 1:
          execs.add(pattern())
        of 2:
          execs[rng.rand(execs.high)] = pattern()
        of 3:
          if execs.len > 1:
            execs.delete(rng.rand(execs.high))
        of 4:
          template p(): untyped =
            execs[0].arm_lcn_Ap_module_execution

          p.targets = selector(targets())
        of 5:
          perms = permissions()
        else:
          r.commitment = requirement()
        r.scopes = sorted(unique(execs) & perms)

    proc policyOf(rules: seq[LcnApRule]): Policy =
      loadPolicy(policyBytes(unique(rules)), profile, Rt).expect("a policy")

    proc requests(target: Opt[string], module: string): seq[seq[Scope]] =
      ## Every start or stop of `target` this small deployment asks for; with no
      ## target, those that name the module alone. These are in no host group:
      ## the authority remembers none of its groups once it allowed such a one.
      for action in [MeActionKind.Start, MeActionKind.Stop]:
        for form in 0 .. (if target.isSome: 5 else: 2):
          var me = ModuleExecutionScope(
            runtime: Rt,
            module: module,
            instance: target,
            actions: @[MeAction(kind: action)],
            modes: Opt.some(
              @[
                ExecMode(
                  kind: (
                    if form == 0: ExecModeKind.Direct else: ExecModeKind.Local_transport
                  )
                )
              ]
            ),
          )
          if form > 0:
            me.placements = Opt.some(
              @[
                Placement(
                  kind:
                    (if form == 1: PlacementKind.Sandbox else: PlacementKind.Process)
                )
              ]
            )
          if form > 2:
            me.host_groups = Opt.some(
              case form
              of 3:
                @["g1"]
              of 4:
                @["g2"]
              else:
                @["g1", "g2"]
            )
          for perms in [
            newSeq[Scope](),
            @[permAmbient()],
            @[permAmbient(), permQuota(3)],
            @[permQuota(9)],
          ]:
            var scopes = @[toScope(me)] & perms
            sortSet(scopes)
            result.add(scopes)

    proc held(id, module, group: string): seq[Scope] =
      ## What m-b holds a grant for: this start, with ambient host access.
      result = @[
        toScope(
          ModuleExecutionScope(
            runtime: Rt,
            module: module,
            instance: Opt.some(id),
            actions: @[MeAction(kind: MeActionKind.Start)],
            modes: Opt.some(@[ExecMode(kind: ExecModeKind.Local_transport)]),
            placements: Opt.some(@[Placement(kind: PlacementKind.Process)]),
            host_groups:
              if group.len > 0:
                Opt.some(@[group])
              else:
                Opt.none(seq[string]),
          )
        ),
        permAmbient(),
      ]
      sortSet(result)

    # Without a requirement of their own: the case in which a rule can add one.
    let grants = [held("m-a", "alpha", ""), held("m-c", "gamma", "g1")]

    proc outcome(p: Policy, consumer: FactsSnapshot, request: seq[Scope]): Outcome =
      ## `evaluate` for the rules and `grants`: a deny rule for any scope wins;
      ## else one allow rule must hold them all, and every one that does adds its
      ## retention requirements (G207, G377); else one grant must.
      for r in p.rules:
        if r.kind == rkDeny and r.subject.matches(consumer):
          for s in request:
            if r.deny.containsAny(s, view, profile, Rt, deny = true):
              return
      for r in p.rules:
        if r.kind == rkAllow and r.subject.matches(consumer) and
            r.allow.containsEach(request, view, profile, Rt):
          result.allowed = true
          if r.commitment.isSome:
            result.request = result.request or r.commitment.get.request.isSome
            result.response = result.response or r.commitment.get.response.isSome
      if not result.allowed and consumer.instance == "m-b":
        for g in grants:
          if g.coversEach(request, Rt, profile):
            result.allowed = true
            result.byGrant = true

    var consumers: seq[FactsSnapshot]
    for id in ["m-b", "m-c"]:
      consumers.add(snapshot(id, view.lookup(id).facts))
    var asked: seq[Asked]
    for (id, module) in [("m-a", "alpha"), ("m-b", "beta"), ("m-c", "gamma")]:
      for r in requests(Opt.some(id), module):
        asked.add((Opt.some(address(id)), r))
      for r in requests(Opt.none(string), module):
        asked.add((Opt.none(Address), r))

    var grouped: HashSet[GroupedExecution]
    var proved, kept, keptByGrant, keptModule, unknown, wrong = 0
    var rules = @[rule(), rule()]
    for step in 0 ..< 400:
      let next =
        if rules.len > 5:
          @[rule(), rule()]
        else:
          rules.changed
      let (before, after) = (policyOf(rules), policyOf(next))
      # As the authority remembers them, every one allowed up to now.
      for consumer in consumers:
        for (target, request) in asked:
          for s in request:
            if s.kind == skExecution and s.me.host_groups.isSome and
                before.outcome(consumer, request).allowed:
              grouped.incl((target.get.module_instance_id, s.me.host_groups.get))
      let affected = computeAffectedExecutions(
        before,
        after,
        Rt,
        (
          if step mod 3 == 0: Opt.none(HashSet[GroupedExecution])
          else: Opt.some(grouped)
        ),
      )
      if affected.isNone:
        inc unknown
      else:
        inc proved
        for consumer in consumers:
          for (target, request) in asked:
            # One without a target has none that could be listed.
            if target.isSome and target.get in affected.get:
              continue
            let was = before.outcome(consumer, request)
            if not was.allowed:
              continue
            inc kept
            if was.byGrant:
              inc keptByGrant
            if target.isNone:
              inc keptModule
            let now = after.outcome(consumer, request)
            if not now.allowed or (now.request and not was.request) or
                (now.response and not was.response):
              inc wrong
      rules = next
    checkpoint "proved " & $proved & ", unknown " & $unknown & ", kept " & $kept &
      ", of these by a grant " & $keptByGrant & ", for a module alone " & $keptModule
    check wrong == 0
    # Not vacuous.
    check proved > 100 and unknown > 50 and kept > 2_000
    check keptByGrant > 50 and keptModule > 50

  test "[SPEC RUNTIME §9.3.7] [RDC-F4] live updateEnrolled & provider replacePolicyFor/updateEnrolledFor":
    const PeerRt = "66666666-6666-4666-8666-666666666666"
    let allowPeer = allowRule(subject(runtimes = @[PeerRt]), @[anyCall()])
    let p1 = policyBytes(@[allowPeer, inspectRule(anyone(), policyChanges = true)])
    var c = openCa(p1)
    defer:
      c.close()
    let peerAddr = Address(runtime_instance_id: PeerRt, module_instance_id: "rem-1")
    let a = authorityFor(c.dir).get
    # Initially PeerRt is not enrolled -> invalid-request.
    check a.evaluate(
      systemCaller(),
      EvaluateRequest(consumer: toConsumer(peerAddr), scopes: @[callM1()]),
    ).errorOf == CaCode.Invalid_request
    # Live updateEnrolledFor enrolls PeerRt on CA actor thread -> immediately allowed!
    check updateEnrolledFor(c.dir, @[PeerRt]).isOk
    check a.evaluate(
      systemCaller(),
      EvaluateRequest(consumer: toConsumer(peerAddr), scopes: @[callM1()]),
    ).decisionOf.allowed
    # Live replacePolicyFor + policyRevisionFor through provider.nim.
    check policyRevisionFor(c.dir).get == 1
    let p2 = policyBytes(
      @[allowPeer, alphaCalls(), inspectRule(anyone(), policyChanges = true)]
    )
    check replacePolicyFor(c.dir, p2).get == 2
    check policyRevisionFor(c.dir).get == 2
    # Live updateEnrolledFor revoking PeerRt -> immediately invalid-request!
    check updateEnrolledFor(c.dir, newSeq[string]()).isOk
    check a.evaluate(
      systemCaller(),
      EvaluateRequest(consumer: toConsumer(peerAddr), scopes: @[callM1()]),
    ).errorOf == CaCode.Invalid_request
