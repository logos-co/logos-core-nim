## The Host Embedding API under 8a's Capability Authority (step 8b-2; DECISIONS
## I85, plan case H4): a `capability-authority` configuration started through
## `logos_runtime_start`, with the library's own authority binding wired at
## its state directory (C9) and deciding every module operation. The
## orchestration instance is routefixture's client module, the provider the
## meter kit module; the host issues and revokes grants through 8a's protected
## path (`issueProtected`, `revokeProtected`). Case H5 (step 8b-3): call records
## from a policy allow that retains commitments, read and exported as call
## evidence through the host (plan case E7).

import std/[atomics, locks, monotimes, os, sequtils, strutils, times, typedthreads]
import unittest2
import logos_sdk_common/testing/repopaths
import ../src/logos_core/runtime/[engine, host]
import ../src/logos_core/runtime/host_config_types except
  LcnAuthorityPolicy, LcnAuthorityPolicyAuditMap
import logos_sdk_common/abi/types
import logos_sdk_common/cbor
import logos_sdk_common/commitment
import logos_sdk_common/iface/[accept, outcome, surface]
import logos_sdk_common/codegen/common_types
import logos_sdk_common/testing/kitruntime, logos_sdk/testing/kitbuild
import ../src/logos_core/authority/provider except
  LogosNSRuntimeModuleInstanceAddress, LogosNSRuntimeModuleInstanceId,
  LogosNSRuntimeModuleName, LogosNSRuntimeModuleProviderAddress,
  LogosNSRuntimeModuleProviderId, LogosNSRuntimeModuleStateAssignmentId,
  LogosNSRuntimeRouteId, LogosNSRuntimeRuntimeInstanceId
import ../src/logos_core/testing/authfixture except
  LogosNSRuntimeModuleInstanceAddress, LogosNSRuntimeModuleInstanceId,
  LogosNSRuntimeModuleName, LogosNSRuntimeModuleProviderAddress,
  LogosNSRuntimeModuleProviderId, LogosNSRuntimeModuleStateAssignmentId,
  LogosNSRuntimeRouteId, LogosNSRuntimeRuntimeInstanceId
import logos_sdk/testing/fixtures/meter_impl
import logos_sdk/testing/generated/meter_module_calls
import ../src/logos_core/runtime/evidence
from ../src/logos_core/authority/writer import holdAuthorityWritesForTests
from ../src/logos_core/permissions import HostAmbient
from ../src/logos_core/crypto/slhdsa import generateKeyPair

let
  repo = repoRoot(1)
  work = scratchBase(repo / "build") / "host_authority" / kitVariant
removeDir(work)
createDir(work)

include ./support/routefixture

# The deployment -----------------------------------------------------------------------

const
  RtId = "rt-h4"
  Orch = "orch"
  Ca = "ca"
  Meter = "meter-1"
  CaAssignment = "ca-state"
  HostSource = "h4.host"

proc module(instance, module, binding: string): LcnAppModule =
  LcnAppModule(
    instance: instance,
    module: module,
    implementation: LcnAppImplementation(
      kind: LcnAppImplementationKind.Direct_static,
      arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: binding),
    ),
  )

proc h4Policy(): host_config_types.LcnAuthorityPolicy =
  ## The orchestrator may use Runtime Control; starting a module and reaching
  ## a provider take a grant.
  let bytes =
    policyBytes(@[allowRule(subject(modules = @["client_module"]), @[rcPattern()])])
  host_config_types.LcnAuthorityPolicy.fromCbor(decodeCbor(bytes).tryGet).tryGet

proc h4Config(dir: string): LcnAppConfig =
  var ca = module(Ca, "logos_capability_authority", "logos_capability_authority")
  ca.state_assignment = Opt.some(CaAssignment)
  var meter = module(Meter, "meter_module", "meter")
  meter.primary_contract = Opt.some(SchemaCommitment(schema_root: @meterRoot))
  LcnAppConfig(
    runtime: LcnAppRuntime(
      work_dir: dir / "w",
      state_root: Opt.some(dir / "state"),
      store_dir: Opt.some(dir / "store"),
      runtime_instance_id: Opt.some(RtId),
    ),
    policy: LcnAppPolicy(
      kind: LcnAppPolicyKind.Capability_authority,
      # A generous evaluation deadline, so a loaded sanitizer host does not
      # fail closed.
      arm_Capability_authority: LcnAppPolicyARCapabilityAuthorityMap(
        authority: Ca, policy: h4Policy(), evaluation_deadline_ms: Opt.some(60_000'u32)
      ),
    ),
    orchestration: Orch,
    modules: @[module(Orch, "client_module", "client"), ca, meter],
  )

proc execScopes(): seq[Scope] =
  ## The orchestrator may start the meter.
  @[meScope("meter_module", Opt.some(Meter), runtimeId = RtId)]

proc accessScopes(): seq[Scope] =
  ## The orchestrator may reach the meter's contract.
  let contract = SchemaCommitment(schema_root: @meterRoot)
  result = @[
    pa(@[PaActionKind.Establish_route], contract),
    pa(@[PaActionKind.Renew_route], contract),
    pa(@[PaActionKind.Call], contract),
  ]
  canonicalOrder(result)

# Host calls ---------------------------------------------------------------------------

proc ec(r: LogosResult): ErrorCode =
  errorCode(int64(r.code)).get

proc create(c: LcnAppConfig): ptr LogosRuntimeHandle =
  let bytes = c.encode.get
  var cfg = LogosRuntimeConfig(
    abiVersion: RuntimeHostAbiVersion,
    structSize: csize_t(sizeof(LogosRuntimeConfig)),
    configurationFormat: AppConfigFormat,
    configuration: cast[ptr UncheckedArray[uint8]](unsafeAddr bytes[0]),
    configurationLen: csize_t(bytes.len),
  )
  check runtimeCreate(addr cfg, addr result).ec == ecOk

proc register(
    rt: ptr LogosRuntimeHandle, id: string, table: openArray[(string, pointer)]
): ErrorCode =
  var names: seq[string]
  for (n, _) in table:
    names.add(n)
  var symbols = newSeq[LogosRuntimeNativeSymbol](table.len)
  for i in 0 ..< table.len:
    symbols[i] = LogosRuntimeNativeSymbol(
      name: cstring(names[i]), address: cast[LogosRuntimeSymbolAddress](table[i][1])
    )
  var b = LogosRuntimeNativeBinding(
    abiVersion: RuntimeHostAbiVersion,
    structSize: csize_t(sizeof(LogosRuntimeNativeBinding)),
    binding: cstring(id),
    symbols: cast[ptr UncheckedArray[LogosRuntimeNativeSymbol]](addr symbols[0]),
    symbolCount: csize_t(symbols.len),
  )
  runtimeRegisterBinding(rt, addr b).ec

proc shutDown(rt: ptr LogosRuntimeHandle) =
  check runtimeRequestShutdown(rt).ec == ecOk
  check runtimeWaitForShutdown(rt).ec == ecOk
  check runtimeDestroy(rt).ec == ecOk

proc latestClient(): ptr LogosRuntimeControlBinding =
  cast[ptr LogosRuntimeControlBinding](clients[(clientInits.load - 1) mod MaxClients].load)

proc reaches(e: Engine, instance: string, state: ModuleState): bool =
  result = waitUntil(
    proc(): bool =
      e.view(instance).tryGet.state == state
  )
  if not result:
    let v = e.view(instance).tryGet
    checkpoint(instance & " is " & $v.state & " with failure " & $v.failure)

proc routeState(e: Engine, route: string): LogosNSRuntimeControlRouteRecord =
  e.routes().filterIt(it.route == route)[0]

proc recoverReq(e: Engine, instance: string): seq[byte] =
  encode(
    LogosNSRuntimeControlRecoverModuleRequest(
      module: "meter_module",
      instance: instance,
      expected_execution_revision: e.view(instance).tryGet.execution.revision,
    )
  ).tryGet

# H4 -------------------------------------------------------------------------------------

suite "run.host-api: under 8a's Capability Authority (I85; C9)":
  test "[RUN-0185] [RUN-0321] [RUN-1066] [BCP-0073] start binds the library's authority; grants let orchestration start a module and reach it over a route; revoking them revokes the route and stops the module; a new grant lets recover_module start it again":
    let dir = work / "h4"
    let rt = create(h4Config(dir))
    check rt.register("client", clientTable()) == ecOk
    check rt.register("meter", meterModuleStaticSymbols()) == ecOk
    check runtimeStart(rt).ec == ecOk
    let e = engineOf(rt)
    let orch = latestClient()
    # [RUNTIME l.1548-1566] Bootstrap starts the orchestration instance, which
    # starts the authority under the derived rules; then it is bound.
    check not e.authorityBound()[0]
    check orch.lifecycle("start_module", "logos_capability_authority", Opt.some(Ca)).code ==
      ecOk
    check e.view(Ca).tryGet.state == msReady
    check e.authorityBound()[0]
    # No grant yet: the policy lets the orchestrator ask, not start.
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter)).code ==
      ecNotAuthorised
    check e.view(Meter).tryGet.state == msUnloaded
    let a = authorityFor(dir / "state" / CaAssignment).get
    let exec = a.issueProtected(HostSource, address(Orch, RtId), execScopes()).tryGet
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter)).code == ecOk
    check e.reaches(Meter, msReady)
    check orch.establish("h4-0").code == ecNotAuthorised
    let reach = a.issueProtected(HostSource, address(Orch, RtId), accessScopes()).tryGet
    let r = orch.establish("h4-1")
    check r.code == ecOk
    let route = r.routesOf.routes[0].route
    var h = orch.handle(route)
    check h.read(1).isOk
    # [CA l.895-944] A revocation reaches the Runtime as `grant_changed`: the
    # route it supported is re-authorized and denied.
    check a.revokeProtected(HostSource, reach.grant_id).isOk
    check waitUntil(
      proc(): bool =
        e.routeState(route).state.kind == LogosNSRuntimeControlRouteStateKind.Revoked
    )
    let ended = e.routeState(route)
    checkpoint $ended
    check ended.failure.isSome and ended.failure.get.code == "authority-denied"
    check h.read(1).isErr
    h.release()
    check e.view(Meter).tryGet.state == msReady
    # [CA l.880-885] The execution it supported ends.
    check a.revokeProtected(HostSource, exec.grant_id).isOk
    check e.reaches(Meter, msUnloaded)
    let stopped = e.view(Meter).tryGet
    check stopped.failure.isSome
    check stopped.failure.get.kind == fkAuthorityRevoked
    check stopped.execution.intent == inRequested
    # A new grant, and orchestration recovers the module.
    discard a.issueProtected(HostSource, address(Orch, RtId), execScopes()).tryGet
    check rcCall(orch, "recover_module", e.recoverReq(Meter)).code == ecOk
    check e.reaches(Meter, msReady)
    check e.view(Meter).tryGet.failure.isNone
    rt.shutDown()
    # [C9] Unwired at destroy: the directory can be wired again.
    let f = newSharedFacts(RtId)
    check wireAuthority(
      dir / "state" / CaAssignment, AuthorityWiring(runtimeId: RtId, facts: f)
    ).isOk
    unwireAuthority(dir / "state" / CaAssignment)
    freeSharedFacts(f)

  test "[IMPL-DECISION G1526] the host's diagnostics say once that the disk does not answer the library's authority, and once that it answers again; decisions go on meanwhile":
    let rt = create(h4Config(work / "h4-disk"))
    check rt.register("client", clientTable()) == ecOk
    check rt.register("meter", meterModuleStaticSymbols()) == ecOk
    check runtimeStart(rt).ec == ecOk
    let e = engineOf(rt)
    let orch = latestClient()
    check orch.lifecycle("start_module", "logos_capability_authority", Opt.some(Ca)).code ==
      ecOk
    proc said(text: string): int =
      e.diagnostics().countIt(text in it)

    holdAuthorityWritesForTests(true)
    defer:
      holdAuthorityWritesForTests(false)
    # The policy lets the orchestrator ask, not start: one record that waits.
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter)).code ==
      ecNotAuthorised
    check waitUntil(
      proc(): bool =
        said("the disk has not answered the capability authority for") == 1
    )
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter)).code ==
      ecNotAuthorised
    check said("the disk answers the capability authority again") == 0
    holdAuthorityWritesForTests(false)
    check waitUntil(
      proc(): bool =
        said("the disk answers the capability authority again") == 1
    )
    check said("the disk has not answered the capability authority for") == 1
    rt.shutDown()

# Remote trust changes ---------------------------------------------------------------------

proc trustConfig(dir, runtimeId: string, peer2: string): LcnAppConfig =
  ## The orchestrator may refresh and revoke any record except `peer2`'s, and
  ## start the meter, which has no remote-trust rule.
  type Act = policy_types.LcnApRemoteTrustActionsLIChoiceKind
  let orch = subject(modules = @["client_module"])
  let start = @[policy_types.LcnApModuleExecutionActionsLIChoiceKind.Start]
  let bytes = policyBytes(
    @[
      allowRule(orch, @[rcPattern()]),
      allowRule(orch, @[mePattern(subject(instances = @[Meter]), start)]),
      allowRule(orch, @[rtPattern(@[Act.Refresh, Act.Revoke])]),
      denyRule(orch, @[rtPattern(@[Act.Revoke], runtime = peer2)]),
    ]
  )
  result = h4Config(dir)
  result.runtime.runtime_instance_id = Opt.some(runtimeId)
  result.policy.arm_Capability_authority.policy =
    host_config_types.LcnAuthorityPolicy.fromCbor(decodeCbor(bytes).tryGet).tryGet

suite "run.host-api: remote trust changes under 8a's Capability Authority (CA §3.4)":
  test "[SPEC CA §3.4] [SPEC RUNTIME §9] runtimeAuthorizeRemoteTrust asks for each change, refuses all for one denial, and answers NOT_READY without an authority":
    const
      Own = "33333333-3333-4333-8333-333333333333"
      Peer1 = "11111111-1111-4111-8111-111111111111"
      Peer2 = "22222222-2222-4222-8222-222222222222"
      Tls = "logos.remote.tls-tcp"
    let dir = work / "trust"
    let rt = create(trustConfig(dir, Own, Peer2))

    proc change(
        runtimeId: string, action: RemoteTrustAction, profile = Tls
    ): RemoteTrustChange =
      RemoteTrustChange(runtimeId: runtimeId, profile: profile, action: action)

    proc ask(consumer: string, changes: varargs[RemoteTrustChange]): ErrorCode =
      let r = runtimeAuthorizeRemoteTrust(rt, consumer, changes)
      if r.isOk: ecOk else: r.error.code

    check ask(Orch, change(Peer1, rtaRefresh)) == ecNotReady # not started
    check rt.register("client", clientTable()) == ecOk
    check rt.register("meter", meterModuleStaticSymbols()) == ecOk
    check runtimeStart(rt).ec == ecOk
    defer:
      rt.shutDown()
    let e = engineOf(rt)
    let orch = latestClient()
    # No authority is bound yet: nothing decides, nothing is allowed.
    check ask(Orch, change(Peer1, rtaRefresh)) == ecNotReady
    check orch.lifecycle("start_module", "logos_capability_authority", Opt.some(Ca)).code ==
      ecOk
    check e.authorityBound()[0]

    check ask(Orch, change(Peer1, rtaRefresh)) == ecOk
    check ask(Orch, change(Peer1, rtaRevoke), change(Peer2, rtaRefresh)) == ecOk
    check ask(Orch, change(Peer1, rtaProvision)) == ecNotAuthorised # no rule
    check ask(Orch, change(Peer2, rtaRevoke)) == ecNotAuthorised # denied
    check ask(Orch, change(Peer1, rtaRefresh), change(Peer2, rtaRevoke)) ==
      ecNotAuthorised

    # Every change is a decision of the authority's own, never a kept one.
    var ids: seq[string]
    for a in e.answers():
      if a.request.action == aaRemoteTrust and a.source == psAuthority and
          a.outcome in {azAllow, azDeny}:
        check a.decisionId notin ids
        ids.add(a.decisionId)
    check ids.len == 7

    # The consumer is a running instance of this Runtime, never the host.
    check ask("", change(Peer1, rtaRefresh)) == ecInvalidParams
    check ask("nobody", change(Peer1, rtaRefresh)) == ecInvalidParams
    check ask(Meter, change(Peer1, rtaRefresh)) == ecInvalidParams # not running
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter)).code == ecOk
    check e.reaches(Meter, msReady)
    check ask(Meter, change(Peer1, rtaRefresh)) == ecNotAuthorised

    check ask(Orch, change("rt-9", rtaRefresh)) == ecInvalidParams
    check ask(Orch, change(Own, rtaRefresh)) == ecInvalidParams
    check ask(Orch, change(Peer1, rtaRefresh, profile = "")) == ecInvalidParams
    check ask(Orch) == ecOk # nothing to change

    # The authority gone: no decision, so NOT_READY, and never an allow.
    check e.stop(Ca).isOk
    check ask(Orch, change(Peer1, rtaRefresh)) == ecNotReady

# H6 -------------------------------------------------------------------------------------

const Meter2 = "meter-2"

proc h6Config(dir: string): LcnAppConfig =
  ## [I93] The shipped profile, every module provisioned with host-ambient. The
  ## orchestrator may start meter-1 by one rule holding its execution and
  ## host-ambient; the rule for meter-2 holds its execution alone.
  let amb = LcnAppPermissionSetting(permission: HostAmbient, constraints: @[0xA0'u8])
  let orch = subject(modules = @["client_module"])
  let start = @[policy_types.LcnApModuleExecutionActionsLIChoiceKind.Start]
  let bytes = policyBytes(
    @[
      allowRule(orch, @[rcPattern()]),
      allowRule(
        orch,
        @[mePattern(subject(instances = @[Meter]), start), permPattern(HostAmbient)],
      ),
      allowRule(orch, @[mePattern(subject(instances = @[Meter2]), start)]),
    ]
  )
  result = h4Config(dir)
  result.policy.arm_Capability_authority.policy =
    host_config_types.LcnAuthorityPolicy.fromCbor(decodeCbor(bytes).tryGet).tryGet
  var m2 = module(Meter2, "meter_module", "meter")
  m2.primary_contract = Opt.some(SchemaCommitment(schema_root: @meterRoot))
  result.modules.add(m2)
  result.permissions = Opt.some(
    LcnAppPermissions(
      initial: Opt.some(
        @[
          LcnAppInitialSettings(module: "client_module", permissions: @[amb]),
          LcnAppInitialSettings(
            module: "logos_capability_authority", permissions: @[amb]
          ),
          LcnAppInitialSettings(module: "meter_module", permissions: @[amb]),
        ]
      )
    )
  )

suite "run.host-api: permissions under 8a's Capability Authority (I93)":
  test "[CAP-0063] [CAP-0068] [CAP-0192] [RUN-1066] [IMPL-DECISION G207] with the shipped profile a start is allowed by one rule or grant holding its execution and host-ambient; a grant revoked stops it":
    let dir = work / "h6"
    let rt = create(h6Config(dir))
    check rt.register("client", clientTable()) == ecOk
    check rt.register("meter", meterModuleStaticSymbols()) == ecOk
    check runtimeStart(rt).ec == ecOk
    let e = engineOf(rt)
    let orch = latestClient()
    check orch.lifecycle("start_module", "logos_capability_authority", Opt.some(Ca)).code ==
      ecOk
    check e.authorityBound()[0]
    # [I93] The orchestrator's own snapshot: host-ambient, installed by its
    # protected bootstrap.
    let mine = rcCall(orch, "get_execution_permissions", [0xA0'u8])
    check mine.code == ecOk
    check LogosNSRuntimeControlGetExecutionPermissionsResponse.decode(mine.response).tryGet.kind ==
      LogosNSRuntimeControlGetExecutionPermissionsResponseKind.Available
    # One rule holds the start and host-ambient.
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter)).code == ecOk
    check e.reaches(Meter, msReady)
    # The rule for meter-2 lacks host-ambient: not granted.
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter2)).code ==
      ecNotAuthorised
    check e.view(Meter2).tryGet.failure.get.kind == fkAuthorityDenied
    # A grant of both lets it start; its revocation stops it (CA l.945-946).
    let a = authorityFor(dir / "state" / CaAssignment).get
    var scopes = @[
      meScope("meter_module", Opt.some(Meter2), runtimeId = RtId),
      permissionScope(HostAmbient, @[0xA0'u8]),
    ]
    canonicalOrder(scopes)
    let g = a.issueProtected(HostSource, address(Orch, RtId), scopes).tryGet
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter2)).code == ecOk
    check e.reaches(Meter2, msReady)
    check a.revokeProtected(HostSource, g.grant_id).isOk
    check e.reaches(Meter2, msUnloaded)
    let v = e.view(Meter2).tryGet
    check v.failure.get.kind == fkAuthorityRevoked
    check v.execution.intent == inRequested
    check e.view(Meter).tryGet.state == msReady
    rt.shutDown()

# H5 -------------------------------------------------------------------------------------

proc retainBoth(): Opt[policy_types.LcnApCommitment] =
  Opt.some(
    policy_types.LcnApCommitment(
      request: Opt.some("retain-root"), response: Opt.some("retain-root")
    )
  )

proc h5Config(dir, keyFile: string, kid: seq[byte]): LcnAppConfig =
  ## The orchestrator may start the meter and reach it; its calls to the
  ## meter retain both commitments. Two records are kept.
  let contract = SchemaCommitment(schema_root: @meterRoot)
  let orch = subject(modules = @["client_module"])
  let bytes = policyBytes(
    @[
      allowRule(
        orch,
        @[
          rcPattern(),
          mePattern(
            subject(instances = @[Meter]),
            @[policy_types.LcnApModuleExecutionActionsLIChoiceKind.Start],
          ),
          paPattern(
            @[
              policy_types.LcnApActionKind.Establish_route,
              policy_types.LcnApActionKind.Renew_route,
            ],
            exact = contract,
          ),
        ],
      ),
      allowRule(
        orch,
        @[paPattern(@[policy_types.LcnApActionKind.Call], exact = contract)],
        retainBoth(),
      ),
    ]
  )
  result = h4Config(dir)
  result.policy.arm_Capability_authority.policy =
    host_config_types.LcnAuthorityPolicy.fromCbor(decodeCbor(bytes).tryGet).tryGet
  result.call_audit = Opt.some(
    LcnAppCallAudit(
      call_records: Opt.some(2'u32),
      evidence: Opt.some(LcnAppEvidenceKey(kid: kid, secret_key_file: keyFile)),
    )
  )

# [IMPL-DECISION G304] A test sink: it copies each record it is handed, as it is handed, into
# memory no thread's heap owns, so the appending thread may call it under refc too.
var
  sinkLock: Lock
  sunk: array[8, tuple[index: uint64, len: int, data: ptr UncheckedArray[byte]]]
  sunkCount: int
  sunkData: pointer
initLock(sinkLock)

proc recordSink(
    data: pointer, index: uint64, bytes: openArray[byte]
) {.nimcall, gcsafe, raises: [].} =
  {.cast(gcsafe).}:
    withLock sinkLock:
      sunkData = data
      if sunkCount < sunk.len:
        let p = cast[ptr UncheckedArray[byte]](allocShared0(max(bytes.len, 1)))
        if bytes.len > 0:
          copyMem(p, unsafeAddr bytes[0], bytes.len)
        sunk[sunkCount] = (index, bytes.len, p)
      inc sunkCount

proc sunkRecords(): seq[(uint64, seq[byte])] =
  withLock sinkLock:
    for i in 0 ..< min(sunkCount, sunk.len):
      var b = newSeq[byte](sunk[i].len)
      if b.len > 0:
        copyMem(addr b[0], sunk[i].data, b.len)
      result.add((sunk[i].index, b))

suite "run.host-api: call records and call evidence (I85; CA §9, §9.1)":
  test "[RUN-0334] [CAP-0205] [CAP-0415] [CAP-0416] [CAP-0417] [CAP-0418] a policy allow that retains commitments leaves call records the host reads, newest kept; the host exports one as call evidence under its configured key with this Runtime as producer, and a record no longer kept is not exported":
    let dir = work / "h5"
    createDir(dir)
    let keyFile = dir / "evidence.key"
    let kid = @[0x68'u8, 0x35]
    var (key, pub) = generateKeyPair().tryGet
    removeFile(keyFile)
    check writeEvidenceKeyFile(keyFile, key).isOk
    key.clear()
    let rt = create(h5Config(dir, keyFile, kid))
    check rt.register("client", clientTable()) == ecOk
    check rt.register("meter", meterModuleStaticSymbols()) == ecOk
    check runtimeStart(rt).ec == ecOk
    let e = engineOf(rt)
    let orch = latestClient()
    check orch.lifecycle("start_module", "logos_capability_authority", Opt.some(Ca)).code ==
      ecOk
    check e.authorityBound()[0]
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter)).code == ecOk
    check e.reaches(Meter, msReady)
    let r = orch.establish("h5")
    check r.code == ecOk
    var h = orch.handle(r.routesOf.routes[0].route)
    for channel in 1'u32 .. 3:
      check h.read(channel).isOk
    h.release()
    # Only calls retain; the newest two of three are kept.
    let kept = rt.auditRecords
    check kept.mapIt(it.index) == @[1'u64, 2]
    check rt.exportCallEvidence(0).isErr
    let container = rt.exportCallEvidence(2)
    check container.isOk
    var ctx = newEvidenceContext()
    check ctx.accept(kid, RtId, pub).isOk
    let v = verifyEvidence(container.get, ctx)
    check v.isOk
    check v.get.producer == RtId
    check encode(v.get.record).tryGet == kept[1].bytes
    check v.get.record.kind == AuditKind.Call_success
    check v.get.record.arm_Call_success.consumer.asModule == address(Orch, RtId)
    check v.get.proofs.isNone
    rt.shutDown()
    removeFile(keyFile)

  test "[CAP-0415] [IMPL-DECISION G304] a call record sink set before start is handed every record as the Runtime retains it, with its index and its data pointer, in index order and with the bytes the ring holds; a nil sink is INVALID_PARAMS and one set after start NOT_READY":
    # logosd's sink, the call-evidence store, is test_evidence_store's (stepW2-X-plan §4 X0.3).
    let dir = work / "h7"
    createDir(dir)
    let keyFile = dir / "evidence.key"
    let kid = @[0x68'u8, 0x37]
    var (key, _) = generateKeyPair().tryGet
    check writeEvidenceKeyFile(keyFile, key).isOk
    key.clear()
    let rt = create(h5Config(dir, keyFile, kid))
    check runtimeSetCallRecordSink(rt, nil, addr sunkCount).ec == ecInvalidParams
    check runtimeSetCallRecordSink(rt, recordSink, addr sunkCount).ec == ecOk
    check rt.register("client", clientTable()) == ecOk
    check rt.register("meter", meterModuleStaticSymbols()) == ecOk
    check runtimeStart(rt).ec == ecOk
    check runtimeSetCallRecordSink(rt, recordSink, addr sunkCount).ec == ecNotReady
    let e = engineOf(rt)
    let orch = latestClient()
    check orch.lifecycle("start_module", "logos_capability_authority", Opt.some(Ca)).code ==
      ecOk
    check e.authorityBound()[0]
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter)).code == ecOk
    check e.reaches(Meter, msReady)
    let r = orch.establish("h7")
    check r.code == ecOk
    var h = orch.handle(r.routesOf.routes[0].route)
    for channel in 1'u32 .. 3:
      check h.read(channel).isOk
    h.release()
    let kept = rt.auditRecords
    check kept.mapIt(it.index) == @[1'u64, 2]
    let until = getMonoTime() + initDuration(seconds = 60)
    while sunkRecords().len < 3 and getMonoTime() < until:
      sleep(2)
    rt.shutDown()
    let got = sunkRecords()
    check got.mapIt(it[0]) == @[0'u64, 1, 2]
    check sunkData == addr sunkCount
    if got.len == 3:
      check got[1][1] == kept[0].bytes
      check got[2][1] == kept[1].bytes
      check AuditRecord.decode(got[0][1]).tryGet.kind == AuditKind.Call_success
    removeFile(keyFile)
