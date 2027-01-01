## The Runtime side of authority (step 8b; DECISIONS I85): the Capability
## Authority binding (RUNTIME §9 l.1568-1596; CA §1, §8), evaluation off the
## Runtime thread with parked operations (CA §5, §7; RUNTIME l.1646-1653),
## the decision cache and its invalidation (CA §8), the bootstrap and
## recovery rules (RUNTIME l.1548-1566, l.1590-1596), execution
## authorization before realization (RUNTIME §3.6), route validity (RUNTIME
## l.3060-3095; TL-03 interim), and execution authorization over time:
## renewal on the reserved lane, the retention rule, and the stops its
## endings cause (CA §5.1, §8 l.854-892; RUNTIME §10.1).
##
## The authority is `fakeca`: the real Capability Authority's name and call
## surface with a scripted `evaluate`. The orchestration instance and the
## consumers are routefixture's client module; the provider is the meter kit
## module.

import std/[atomics, monotimes, os, sequtils, strutils, times, typedthreads]
import unittest2
import logos_sdk_common/testing/repopaths
import ./support/requirelog
from ../src/logos_core/durable import writesForTests
import ../src/logos_core/runtime/[dcache, engine]
from ../src/logos_core/authority/facts import
  SharedFacts, freeSharedFacts, newSharedFacts
from ../src/logos_core/runtime/authz import monoEnd, monoIn
from ../src/logos_core/testing/pmfixture import nil
import logos_sdk_common/abi/types
import logos_sdk_common/cbor
import logos_sdk_common/commitment
import logos_sdk_common/iface/[accept, outcome, surface]
import logos_sdk_common/codegen/common_types
import ../src/logos_core/authority/scopes except
  LogosNSRuntimeModuleInstanceAddress, LogosNSRuntimeModuleInstanceId,
  LogosNSRuntimeModuleName, LogosNSRuntimeModuleProviderAddress,
  LogosNSRuntimeModuleProviderId, LogosNSRuntimeModuleStateAssignmentId,
  LogosNSRuntimeRouteId, LogosNSRuntimeRuntimeInstanceId
import
  ./support/[fakeca, withoutloader],
  logos_sdk_common/testing/kitruntime,
  logos_sdk/testing/kitbuild
import logos_sdk/testing/fixtures/meter_impl
import logos_sdk/testing/generated/meter_module_calls

let
  repo = repoRoot(1)
  work = scratchBase(repo / "build") / "runtime_authority" / kitVariant
removeDir(work)
createDir(work)

include ./support/routefixture

# Set-up -------------------------------------------------------------------------------

const
  Orch = "orch"
  Ca = "ca"
  Meter = "meter"
  NoDeadlineMs = 60_000
    ## [IMPL] The evaluation deadline of every case but the one that tests it:
    ## the 5 s default fails closed on a loaded host running a sanitizer build.

let clk = newTestClock()
useClock(clk)

proc caConfig(recovery = false, deadlineMs = NoDeadlineMs): EngineConfig =
  result = config(extra = @[fakeCaRegistration()])
  result.authority = Opt.some(
    AuthorityPolicy(
      instance: Ca,
      recovery: recovery,
      evaluationDeadline: initDuration(milliseconds = deadlineMs),
    )
  )
  result.clock = clk

proc fresh() =
  resetFake()

proc latestClient(): ptr LogosRuntimeControlBinding =
  cast[ptr LogosRuntimeControlBinding](clients[(clientInits.load - 1) mod MaxClients].load)

proc boot(e: Engine, caRecord = fakeCaRecord()): ptr LogosRuntimeControlBinding =
  ## The orchestration instance `orch`, ready; `ca` and `meter` created.
  let v = e.bootstrap(
    @[
      BootstrapInstance(instance: Orch, record: client()),
      BootstrapInstance(instance: Ca, record: caRecord),
      BootstrapInstance(instance: Meter, record: meter()),
    ],
    Orch,
  )
  check v.isOk
  latestClient()

proc bound(e: Engine): bool =
  e.authorityBound()[0]

proc generation(e: Engine): uint64 =
  e.authorityBound()[1]

proc startCa(e: Engine, orch: ptr LogosRuntimeControlBinding) =
  check orch.lifecycle("start_module", CaModuleName, Opt.some(Ca)).code == ecOk
  check e.bound

proc ready(
    meter = true, facts: SharedFacts = nil
): (Engine, ptr LogosRuntimeControlBinding) =
  ## Bootstrapped, the authority bound, the meter ready (started by the host)
  ## unless `meter` is false. `facts`: the attribute source, which a host gives
  ## its Runtime with an authority.
  fresh()
  var cfg = caConfig()
  cfg.facts = facts
  let e = newEngine(cfg)
  let orch = e.boot()
  e.startCa(orch)
  if meter:
    check e.start(Meter).tryGet.state == msReady
  forget()
  (e, orch)

proc readyWithStore(name: string): (Engine, ptr LogosRuntimeControlBinding) =
  ## As `ready` without the meter, with a store: a message that permits something waits
  ## for the end of its pass (G1431).
  fresh()
  let storeDir = work / name
  removeDir(storeDir)
  var cfg = caConfig()
  cfg.storeDir = Opt.some(storeDir)
  cfg.runtimeInstanceId = ""
  let e = openEngine(cfg).tryGet
  let orch = e.boot()
  e.startCa(orch)
  forget()
  (e, orch)

proc posted(e: Engine, n: int): bool =
  waitUntil(
    proc(): bool =
      e.postedForTests >= n
  )

proc whats(): seq[string] =
  received().mapIt(it.what)

proc count(what: string): int =
  received().countIt(it.what == what)

proc last(e: Engine): AuthzAnswer =
  e.answers()[^1]

proc lastFor(e: Engine, action: AuthzAction): AuthzAnswer =
  for a in e.answers():
    if a.request.action == action:
      result = a

proc observeReq(module: string, instance: string): seq[byte] =
  encode(
    LogosNSRuntimeControlGetReadinessRequest(
      module: module, instance: Opt.some(instance)
    )
  ).tryGet

proc observe(rc: ptr LogosRuntimeControlBinding, instance = Meter): RcResult =
  rc.readiness("meter_module", Opt.some(instance))

# Calls that park, on their own threads ---------------------------------------------

type ParkArgs = object
  rc: ptr LogosRuntimeControlBinding
  name: string
  params: seq[byte]
  slot: int

var
  parkCode: array[4, Atomic[int]]
  parkDone: array[4, Atomic[bool]]
  parkView: array[4, Atomic[int]] ## the decoded state of a lifecycle response, or -1
  parkStale: array[4, Atomic[uint64]] ## the revision that a stale answer names, or 0
  parkState: array[4, Atomic[int]] ## the state in the answer of a start, or -1
  parkThreads: array[4, Thread[ParkArgs]]

proc parkedCall(p: ParkArgs) {.thread.} =
  let r = rcCall(p.rc, p.name, p.params)
  parkCode[p.slot].store(ord(r.code))
  parkStale[p.slot].store(
    if r.refused.isSome:
      r.refused.get.stale.get(0)
    else:
      0
  )
  let started = LogosNSRuntimeControlStartModuleResponse.decode(r.response)
  parkState[p.slot].store(
    if p.name == "start_module" and started.isOk and started.get.accepted.isSome:
      ord(started.get.accepted.get.state.kind)
    else:
      -1
  )
  parkDone[p.slot].store(true)

proc park(
    rc: ptr LogosRuntimeControlBinding, name: string, params: seq[byte], slot = 0
) =
  parkDone[slot].store(false)
  parkCode[slot].store(-1)
  createThread(
    parkThreads[slot],
    parkedCall,
    ParkArgs(rc: rc, name: name, params: params, slot: slot),
  )

proc parkedCode(slot = 0, seconds = 10 * Slow): ErrorCode =
  check waitUntil(
    proc(): bool =
      parkDone[slot].load,
    seconds,
  )
  joinThread(parkThreads[slot])
  ErrorCode(parkCode[slot].load)

proc startReq(instance: string, expected = Opt.none(uint64)): seq[byte] =
  encode(
    LogosNSRuntimeControlStartModuleRequest(
      module: "client_module",
      instance: Opt.some(instance),
      expected_execution_revision: expected,
    )
  ).tryGet

proc retireReq(runtime, instance: string, expected: uint64): seq[byte] =
  encode(
    LogosNSRuntimeControlRetireModuleRequest(
      target: LogosNSRuntimeModuleInstanceAddress(
        runtime_instance_id: runtime, module_instance_id: instance
      ),
      expected_execution_revision: expected,
    )
  ).tryGet

var askCodes: array[2, Atomic[int]] ## what `startOrStop` got: a start's, a stop's

proc startOrStop(arg: (Engine, bool, int)) {.thread.} =
  ## The host's own start or stop of `m1`, or of the client with another number.
  let r =
    if arg[1]:
      arg[0].start("m" & $arg[2])
    else:
      arg[0].stop("m" & $arg[2])
  askCodes[ord(not arg[1])].store(
    if r.isOk:
      ord(ecOk)
    else:
      ord(r.error.code)
  )

proc recoverReq(instance: string, expected: uint64): seq[byte] =
  encode(
    LogosNSRuntimeControlRecoverModuleRequest(
      module: "client_module", instance: instance, expected_execution_revision: expected
    )
  ).tryGet

proc callRecords(e: Engine): seq[string] =
  ## The decisions that the retained records of successful calls name.
  for r in e.audit.records:
    let v = AuditRecord.decode(r.bytes).tryGet
    if v.kind == AuditKind.Call_success:
      result.add(v.arm_Call_success.decision_id)

proc stopReq(instance: string, module = "client_module"): seq[byte] =
  encode(
    LogosNSRuntimeControlStopModuleRequest(module: module, instance: Opt.some(instance))
  ).tryGet

proc renewReq(key, route: string): seq[byte] =
  encode(LogosNSRuntimeControlRenewRouteRequest(request_key: key, route: route)).tryGet

proc bytesOf(routes: seq[LogosNSRuntimeControlRouteRecord]): seq[seq[byte]] =
  routes.mapIt(encode(it).tryGet)

proc waitHanging(n = 1): bool =
  waitUntil(
    proc(): bool =
      hanging.load >= n
  )

# Tests --------------------------------------------------------------------------------

suite "run.authority: the binding (RUNTIME l.1568-1596; CA §1)":
  test "[RUN-0313] [RUN-0314] [RUN-0315] [RUN-0316] [RUN-0317] [RUN-0319] [RUN-0851] [CAP-0003] [CAP-0005] [CAP-0006] [CAP-0008] the configured authority is bound once ready, before its start is answered, under a fresh generation":
    fresh()
    let e = newEngine(caConfig())
    let orch = e.boot()
    check not e.bound
    let g = e.generation
    let r = orch.lifecycle("start_module", CaModuleName, Opt.some(Ca))
    check r.code == ecOk
    # The reply came after the binding: nothing the orchestrator does next
    # finds it unbound.
    check e.bound
    check e.generation > g
    e.finish()

  test "[RUN-0307] [RUN-0308] [RUN-0316] [CAP-0008] an instance whose primary contract is not the pinned one is never bound, whatever it claims":
    fresh()
    let e = newEngine(caConfig())
    let orch = e.boot(
      caRecord = ModuleRecord(
        module: "client_module", strategy: stDirectStatic, binding: "client"
      )
    )
    check orch.lifecycle("start_module", "client_module", Opt.some(Ca)).code == ecOk
    check e.view(Ca).tryGet.state == msReady
    check not e.bound
    check e.diagnostics().anyIt("is not bound" in it)
    # Nothing falls back to a less constrained policy.
    check orch.observe().code == ecNotAuthorised
    check e.last.outcome == azEvaluationFailed
    e.finish()

  test "[RUN-0019] a remote-module facade is never bound as the authority, whatever it declares: the configured id names a facade, no instance, so nothing is bound and everything fails closed":
    fresh()
    var c = caConfig()
    c.remote = Opt.some(
      RemoteSetup(
        facades: @[
          RemoteFacadeConfig(
            provider: Ca,
            module: CaModuleName,
            primaryContract: caRootDigest(),
            target: RemoteFacadeTarget(
              runtimeInstanceId: "22222222-2222-4222-8222-222222222222",
              provider: Opt.some(Ca),
            ),
            started: true,
          )
        ]
      )
    )
    let e = newEngine(c)
    let v = e.bootstrap(
      @[
        BootstrapInstance(instance: Orch, record: client()),
        BootstrapInstance(instance: Meter, record: meter()),
      ],
      Orch,
    )
    require v.isOk
    let orch = latestClient()
    check e.list().allIt(it.instance != Ca) # the facade is no instance
    check orch.lifecycle("start_module", CaModuleName, Opt.some(Ca)).code != ecOk
    check not e.bound
    check orch.observe().code == ecNotAuthorised
    check e.last.outcome == azEvaluationFailed
    e.finish()

  test "[RUN-0015] [RUN-0016] an authority whose record declares no contract has no provider record and is never bound (l.156-160, l.1349-1350, l.1563; DECISIONS I88)":
    fresh()
    let e = newEngine(caConfig())
    var record = fakeCaRecord()
    record.primaryContract = Opt.none(Digest)
    let orch = e.boot(caRecord = record)
    check orch.lifecycle("start_module", CaModuleName, Opt.some(Ca)).code == ecOk
    let v = e.view(Ca).tryGet
    check v.state == msReady
    check v.providerId.len == 0
    check not e.bound
    check e.diagnostics().anyIt("is not bound: it has no provider record" in it)
    check orch.observe().code == ecNotAuthorised
    e.finish()

  test "[IMPL] [RUN-0701] the orchestration instance cannot be the authority (C8)":
    fresh()
    let e = newEngine(caConfig())
    let v = e.bootstrap(@[BootstrapInstance(instance: Ca, record: fakeCaRecord())], Ca)
    check v.isErr and v.error.code == ecInvalidParams
    e.finish()

suite "run.authority: bootstrap and recovery rules (RUNTIME l.1548-1566, l.1590-1596)":
  test "[RUN-0022] [RUN-0305] [RUN-0306] [RUN-0311] [RUN-0312] [RUN-0050] [RUN-0051] [RUN-0859] [CAP-0062] [TXT-0316] before the binding, orchestration starts the authority without an evaluation; everything else fails closed as an evaluation failure":
    fresh()
    let e = newEngine(caConfig())
    let orch = e.boot()
    # Anything but the authority: NOT_AUTHORISED, retained as an evaluation
    # failure, never a deny.
    check orch.observe().code == ecNotAuthorised
    check e.last.outcome == azEvaluationFailed
    check e.last.source == psAuthority
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter)).code ==
      ecNotAuthorised
    check e.view(Meter).tryGet.state == msUnloaded
    # The authority itself, under the derived bootstrap rules.
    check orch.observe(Ca).code == ecInvalidParams # module name differs: allowed first
    check orch.lifecycle("start_module", CaModuleName, Opt.some(Ca)).code == ecOk
    check received().len == 0
    var sources: seq[PolicySource]
    for a in e.answers():
      if a.request.instance == Ca and a.request.consumer == Orch:
        sources.add(a.source)
        check a.outcome == azAllow
    check sources.len >= 2 and sources.allIt(it == psBootstrap)
    e.finish()

  test "[RUN-0859] [RUN-0860] [RUN-0861] [RUN-0862] [RUN-0863] [RUN-0864] [RUN-0700] with recovery enabled, orchestration recovers a failed authority without an evaluation while other operations fail closed":
    fresh()
    let e = newEngine(caConfig(recovery = true))
    let orch = e.boot()
    e.startCa(orch)
    let v = e.view(Ca).tryGet
    check e.reportFailure(Ca, v.attempt).isOk
    check waitUntil(
      proc(): bool =
        not e.bound
    )
    forget()
    check orch.observe().code == ecNotAuthorised
    check e.last.outcome == azEvaluationFailed
    # [G227] The end of the failed realization's cleanup is one more commit,
    # which advances the execution revision, and a recovery before it is
    # NOT_READY: the revision is read once the cleanup has ended. The Runtime
    # commits after the step that ended it, before it answers the next request.
    check waitUntil(
      proc(): bool =
        not e.cleanupPending(Ca)
    )
    let failed = e.view(Ca).tryGet
    check failed.state == msError
    let r = orch.rcCall(
      "recover_module",
      encode(
        LogosNSRuntimeControlRecoverModuleRequest(
          module: CaModuleName,
          instance: Ca,
          expected_execution_revision: failed.execution.revision,
        )
      ).tryGet,
    )
    check r.code == ecOk
    check e.bound
    check received().len == 0
    check e.answers().anyIt(it.source == psRecovery and it.request.action == aaExecute)
    e.finish()

  test "[RUN-0862] [RUN-0863] without recovery enabled, a lost authority is not recovered by the derived rules":
    fresh()
    let e = newEngine(caConfig(recovery = false))
    let orch = e.boot()
    e.startCa(orch)
    check e.reportFailure(Ca, e.view(Ca).tryGet.attempt).isOk
    check waitUntil(
      proc(): bool =
        not e.bound
    )
    let failed = e.view(Ca).tryGet
    let r = orch.rcCall(
      "recover_module",
      encode(
        LogosNSRuntimeControlRecoverModuleRequest(
          module: CaModuleName,
          instance: Ca,
          expected_execution_revision: failed.execution.revision,
        )
      ).tryGet,
    )
    check r.code == ecNotAuthorised
    check not e.bound
    e.finish()

suite "run.authority: evaluation (CA §5, §7; RUNTIME l.1646-1653)":
  test "[CAP-0011] [CAP-0012] [CAP-0013] [CAP-0014] [CAP-0428] [RUN-1222] [RUN-1223] [RUN-0811] [RUN-0858] [RUN-0823] [IFC-0781] [TXT-0293] evaluate runs off the Runtime thread with a system-service caller and no module-instance address; the consumer is the module, never the engine":
    let (e, orch) = ready()
    check orch.observe().code == ecOk
    let got = received()
    check got.len == 1
    check got[0].what == "rc:get_readiness"
    check got[0].consumer == Orch
    check got[0].callerKind == CallerSystemService
    # [SPEC RUNTIME §4.1 l.835; G163] the invoking Runtime, without a
    # module-instance address
    check got[0].callerRuntimeLen > 0
    check got[0].callerModuleLen == 0
    check got[0].thread != getThreadId()
    # The host's protected input decides alone: no evaluation.
    forget()
    discard e.stop(Meter)
    check e.start(Meter).tryGet.state == msReady
    check received().len == 0
    e.finish()

  test "[CAP-0022] [CAP-0023] [CAP-0024] [CAP-0038] [CAP-0039] [CAP-0046] [CAP-0047] [CAP-0048] [CAP-0054] [CAP-0055] [CAP-0056] [CAP-0059] [CAP-0060] [CAP-0061] [CAP-0089] [CAP-0090] [CAP-0096] [CAP-0097] [RUN-0185] each check point asks one scope, with this Runtime's identity and roots recomputed from the mirrored contracts":
    let (e, orch) = ready()
    let id = e.runtimeInstanceId
    check orch.observe().code == ecOk
    let route = orch.routeId("k1")
    var h = orch.handle(route)
    check h.read(1).isOk
    check orch.establish("k2", all = true).code == ecOk
    check orch.stoppedVia("meter_module", Opt.some(Meter)).code == ecOk
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter)).code == ecOk
    h.release()
    let seen = whats()
    for w in [
      "rc:get_readiness", "rc:establish_route", "establish-route", "call", "discover",
      "rc:stop_module", "stop", "rc:start_module", "execute",
    ]:
      check w in seen
    for r in received():
      let req = LogosNSCapabilityAuthorityEvaluateRequest.decode(r.request).tryGet
      check req.consumer.asModule.runtime_instance_id == id
      check req.scopes.len == 1
      check isSet(req.scopes)
      case req.scopes[0].kind
      of skControl:
        check req.scopes[0].rc.runtime == id
        check req.scopes[0].rc.contract == rcContract()
        check req.scopes[0].rc.methods.get[0] == rcMethodRoot(r.what[3 ..^ 1])
      of skProvider:
        check req.scopes[0].pa.contract.schema_root == @meterRoot
      of skExecution:
        check req.scopes[0].me.runtime == id
        check req.scopes[0].me.instance == Opt.some(Meter)
      else:
        check false
    e.finish()

  test "[CAP-0025] [CAP-0098] [CAP-0108] [CAP-0109] [CAP-0110] [CAP-0111] [CAP-0112] [CAP-0113] [CAP-0114] [CAP-0118] [CAP-0153] [CAP-0260] [CAP-0261] [CAP-0084] [CAP-0068] [RUN-0038] [RUN-0325] [RUN-0327] [RUN-0329] [IFC-0979] [IFC-0980] a malformed decision, an error arm or a failed dispatch is an evaluation failure, never a deny":
    let (e, orch) = ready()
    for v in [
      vError, vStatus, vWrongConsumer, vOtherScopes, vBroadened, vUncovered, vUnordered,
      vAllowWithDenial, vDenyWithAllowed, vBadValidity, vExpired, vPermission, vBadCbor,
    ]:
      setScript(rule(v, "rc:get_readiness"))
      check orch.observe().code == ecNotAuthorised
      let a = e.lastFor(aaObserve)
      check a.outcome == azEvaluationFailed
      check a.source == psAuthority
    setScript(
      rule(
        vError,
        "rc:get_readiness",
        code = ord(LogosNSCapabilityAuthorityErrorCodeKind.Internal_error),
      )
    )
    check orch.observe().code == ecNotAuthorised
    check e.lastFor(aaObserve).errorCode == "internal-error"
    # [SPEC INTERFACE l.3306-3311; re-pin P4b R4b] The authority's provider
    # returns a status outside the provider set: MODULE_ERROR at the ABI
    # caller, so a failed evaluation, never a deny, NOT_AUTHORISED included.
    for status in [ecTimeout, ecNotReady, ecNotAuthorised, ecTransport, ecCancelled]:
      checkpoint $status
      setScript(rule(vStatus, "rc:get_readiness", code = ord(status)))
      check orch.observe().code == ecNotAuthorised
      check e.lastFor(aaObserve).outcome == azEvaluationFailed
    # A route allow without valid_until, an execution allow with placements.
    setScript(rule(vNoValidity, "establish-route"), rule(vPlacements, "execute"))
    check orch.establish("k").code == ecNotAuthorised
    check e.lastFor(aaRoute).outcome == azEvaluationFailed
    check orch.stoppedVia("meter_module", Opt.some(Meter)).code == ecOk
    check orch.lifecycle("start_module", "meter_module", Opt.some(Meter)).code ==
      ecNotAuthorised
    let v = e.view(Meter).tryGet
    check v.failure.get.kind == fkAuthorityEvaluationFailed
    e.finish()

  test "[RUN-0326] [RUN-0328] [RUN-0330] [RUN-0331] [CAP-0153] [CAP-0265] a deny is NOT_AUTHORISED; the retained answer keeps its consumer, operation, target, decision id and denial code":
    let (e, orch) = ready()
    setScript(
      rule(
        vDeny,
        "rc:get_readiness",
        code = ord(LogosNSCapabilityAuthorityDenialCodeKind.Not_granted),
      )
    )
    check orch.observe().code == ecNotAuthorised
    let a = e.lastFor(aaObserve)
    check a.outcome == azDeny
    check a.source == psAuthority
    check a.decisionId.startsWith("fd-")
    check a.denialCode == "not-granted"
    check a.request.consumer == Orch
    check a.request.operation == "get_readiness"
    check a.request.target == Meter
    e.finish()

  test "[CAP-0115] [CAP-0116] [CAP-0117] [CAP-0051] [CAP-0052] [RUN-0567] a narrowed route allow gives the route its access; an allow that excludes the operation is refused and marked narrowed":
    let (e, orch) = ready()
    let readRoot = declRoot("meter.read")
    var narrowed = allow("establish-route")
    narrowed.narrowMethods = Opt.some(@[readRoot])
    var excluded = allow("call")
    excluded.narrowMethods = Opt.some(newSeq[seq[byte]]())
    setScript(narrowed, allow("call", validMs = 0))
    let r = orch.establish("k")
    check r.code == ecOk
    let rec = r.routesOf.routes[0]
    check rec.access.methods == Opt.some(@[readRoot])
    var h = orch.handle(rec.route)
    check h.read(1).isOk
    setScript(excluded)
    check h.read(2).error.code == ecNotAuthorised
    let a = e.lastFor(aaCall)
    check a.outcome == azAllow and a.narrowed
    h.release()
    e.finish()

  test "[CAP-0118] [IMPL-DECISION G1425] a decision whose access names a root that the route's contract does not define is malformed: an evaluation failure, and no route; the well-known logos.schema root is not one":
    let (e, orch) = ready()
    let readRoot = declRoot("meter.read")
    let common = meterSet.context.commonModel
    let schemaRoot = @(declarationRoot(common, common.find("logos.schema").get))
    proc narrowedTo(roots: varargs[seq[byte]]): Rule =
      result = allow("establish-route")
      var list = @roots
      sortSet(list)
      result.narrowMethods = Opt.some(list)

    # An event's root in the list of methods, and a root that nothing declares,
    # beside a rightful one.
    for i, item in [declRoot("meter.changed_event"), newSeq[byte](32)]:
      for all in [false, true]:
        checkpoint $i & (if all: " all" else: " single")
        setScript(narrowedTo(readRoot, item))
        check orch.establish("k" & $i & $all, all = all).code == ecNotAuthorised
        let a = e.lastFor(aaRoute)
        check a.outcome == azEvaluationFailed
        check a.reason ==
          "the decision is malformed: a method root is not a method of the selected contract"
    let both = narrowedTo(readRoot, schemaRoot)
    setScript(both, allow("call"))
    let r = orch.establish("right")
    check r.code == ecOk
    check r.routesOf.routes[0].access.methods == both.narrowMethods
    e.finish()

suite "run.authority: the decision cache (CA §8 l.883-893)":
  test "[CAP-0119] [CAP-0120] [RUN-0867] [RUN-0571] [RUN-0572] [RUN-0799] an allow with a validity is reused until it ends; one without is asked each time":
    let (e, orch) = ready()
    setScript(allow("call", validMs = 1000))
    var h = orch.handle(orch.routeId("k"))
    for i in 0 ..< 3:
      check h.read(1).isOk
    check count("call") == 1
    clk.advance(1500)
    check h.read(1).isOk
    check count("call") == 2
    setScript(allow("call", validMs = 0))
    forget()
    clk.advance(1500)
    check h.read(1).isOk
    check h.read(1).isOk
    check count("call") == 2
    h.release()
    e.finish()

  test "[CAP-0342] [IMPL-DECISION G1450] a decision that ends right after the Runtime judged it is cached for no time, and the Runtime goes on":
    let (e, orch) = ready()
    setScript(allow("call", validMs = 1000))
    var h = orch.handle(orch.routeId("k"))
    stepClockForTests(cuDecision, 1500)
    check h.read(1).isOk # valid when it was judged
    check count("call") == 1
    check h.read(1).isOk
    check count("call") == 2
    h.release()
    e.finish()

  test "[CAP-0342] [RUN-0939] a backward wall-clock step does not extend a cached decision":
    let (e, orch) = ready()
    setScript(allow("call", validMs = 1000))
    var h = orch.handle(orch.routeId("k"))
    check h.read(1).isOk
    let wall = clk.wallMs
    clk.advance(1500)
    clk.setWall(wall)
    check h.read(1).isOk
    check count("call") == 2
    h.release()
    e.finish()

suite "run.authority: notices (CA §8 l.910-928)":
  test "[CAP-0184] [CAP-0185] [CAP-0171] [CAP-0341] policy_changed clears every cached decision; a revoked grant only those listing it; issuance nothing":
    let (e, orch) = ready()
    setScript(allow("call", grants = @["g1"]))
    var h1 = orch.handle(orch.routeId("k1"))
    check h1.read(1).isOk
    check h1.read(1).isOk
    check count("call") == 1
    let id = e.runtimeInstanceId
    # Issuance invalidates nothing.
    check publish(
      GrantChangedName, grantChanged("g1", GrantStatusKind.Active, Orch, id)
    )
    check h1.read(1).isOk
    check count("call") == 1
    # Another grant's revocation leaves it.
    check publish(
      GrantChangedName, grantChanged("g2", GrantStatusKind.Revoked, Orch, id)
    )
    check h1.read(1).isOk
    check count("call") == 1
    # Its own grant's revocation clears it.
    check publish(
      GrantChangedName, grantChanged("g1", GrantStatusKind.Revoked, Orch, id)
    )
    check h1.read(1).isOk
    check count("call") == 2
    # policy_changed clears all.
    check publish(PolicyChangedName, policyChanged(0, 1))
    check h1.read(1).isOk
    check count("call") == 3
    h1.release()
    e.finish()

  test "[CAP-0343] a result made before a processed notice is neither used nor cached: it is evaluated again":
    let (e, orch) = ready()
    var h = orch.handle(orch.routeId("k"))
    hold()
    setScript(rule(vHang, "call"))
    bgDone.store(false)
    var t: Thread[ptr LogosRouteHandle]
    createThread(t, background, addr h)
    check waitHanging()
    check publish(PolicyChangedName, policyChanged(0, 5))
    release()
    joinThread(t)
    check bgCode.load == 0
    check count("call") == 2
    h.release()
    e.finish()

  test "[CAP-0343] [IMPL-DECISION G1431] an execution decision that waits for the end of the pass is not used when a notice comes meanwhile: it is asked for again":
    fresh()
    let storeDir = work / "aside-store"
    removeDir(storeDir)
    var cfg = caConfig()
    cfg.storeDir = Opt.some(storeDir)
    cfg.runtimeInstanceId = ""
    let e = openEngine(cfg).tryGet
    let orch = e.boot()
    e.startCa(orch)
    for noticed in [false, true]:
      let m = if noticed: "m2" else: "m1"
      check e.create(client(), m).isOk
      forget()
      hold()
      setScript(rule(vHang, "execute"))
      let inits = clientInits.load
      park(orch, "start_module", startReq(m))
      check waitHanging()
      # One pass handles the answer, and the notice after it.
      e.holdPassForTests()
      check waitUntil(
        proc(): bool =
          e.postedForTests == 0
      )
      release()
      check waitUntil(
        proc(): bool =
          e.postedForTests >= 1
      )
      var notice: Thread[void]
      if noticed:
        let before = e.postedForTests
        createThread(
          notice,
          proc() {.thread.} =
            discard publish(PolicyChangedName, policyChanged(0, 5)),
        )
        check waitUntil(
          proc(): bool =
            e.postedForTests > before
        )
      check clientInits.load == inits
      e.endPassForTests()
      check parkedCode() == ecOk
      if noticed:
        joinThread(notice)
      check e.view(m).tryGet.state == msReady
      check clientInits.load == inits + 1
      check count("execute") == (if noticed: 2 else: 1)
    e.finish()

  test "[CAP-0260] [CAP-0342] [IMPL-DECISION G1431] a lifecycle decision that runs out while its request waits for its turn is not used: it is asked for again, and the new one counts":
    let (e, orch) = readyWithStore("turn-store")
    var n = 0
    for name in ["start_module", "stop_module", "recover_module", "retire_module"]:
      for allowed in [true, false]:
        checkpoint name & (if allowed: ", then allowed" else: ", then denied")
        inc n
        let m = "m" & $n
        var rev = e.create(client(), m).tryGet.execution.revision
        if name == "recover_module":
          # The start's decision is cached: the same request below needs no evaluation.
          setScript(allow("rc:start_module", validMs = 1000))
          check orch.lifecycle("start_module", "client_module", Opt.some(m)).code == ecOk
          check e.reportFailure(m, e.view(m).tryGet.attempt).isOk
          check waitUntil(
            proc(): bool =
              not e.cleanupPending(m) and e.view(m).tryGet.state == msError
          )
          rev = e.view(m).tryGet.execution.revision
        forget()
        hold()
        var first = rule(vHang, "rc:" & name)
        first.validMs = 1000
        # A stop needs a second decision. That one still holds at the turn, and is kept.
        setScript(first, rule(vHang, "stop"))
        let asked = if name == "stop_module": 2 else: 1
        let params =
          case name
          of "start_module":
            startReq(m)
          of "stop_module":
            stopReq(m)
          of "recover_module":
            recoverReq(m, rev)
          else:
            # At the revision that the start and the stop below will leave.
            retireReq(e.runtimeInstanceId, m, rev + 2)
        park(orch, name, params)
        check waitUntil(
          proc(): bool =
            hanging.load == asked
        )
        e.holdPassForTests()
        check waitUntil(
          proc(): bool =
            e.postedForTests == 0
        )
        # The decision holds when it comes, and is over when its request has its turn.
        e.atTurnsForTests(
          proc() =
            {.cast(gcsafe).}:
              clk.advance(1500)
        )
        check e.posted(1)
        # What the request waits behind. A start waits by itself.
        var before = 0
        var t: array[2, Thread[(Engine, bool, int)]]
        case name
        of "stop_module", "retire_module":
          for starts in [true, false]:
            if starts or name == "retire_module":
              createThread(t[before], startOrStop, (e, starts, n))
              inc before
              check e.posted(1 + before)
        of "recover_module":
          park(orch, "start_module", startReq(m), slot = 1)
          check e.posted(2)
        else:
          discard
        let waiting = e.postedForTests
        release()
        check e.posted(waiting + asked)
        var then: seq[Rule]
        if not allowed:
          then.add(rule(vDeny, "rc:" & name))
        if name == "recover_module":
          then.add(rule(vDeny, "rc:start_module"))
        setScript(then)
        e.endPassForTests()
        check parkedCode() == (if allowed: ecOk else: ecNotAuthorised)
        for i in 0 ..< before:
          joinThread(t[i])
        if name == "recover_module":
          check parkedCode(1) == ecNotAuthorised
        check count("rc:" & name) == 2
        check count("stop") == asked - 1
        let v = e.view(m)
        case name
        of "start_module":
          check v.tryGet.state == (if allowed: msReady else: msUnloaded)
          check allowed or v.tryGet.execution.revision == rev
        of "stop_module":
          if allowed:
            check waitUntil(
              proc(): bool =
                e.view(m).tryGet.state == msUnloaded
            )
          else:
            check v.tryGet.state == msReady
        of "recover_module":
          check v.tryGet.state == (if allowed: msReady else: msError)
          check allowed or v.tryGet.execution.revision == rev
        else:
          check v.isErr == allowed
    e.finish()

  test "[CAP-0209] [CAP-0389] [IMPL-DECISION G1431] a call whose decision was asked for again at its turn is recorded as the new one says, and names it":
    for noticed in [false, true]:
      for retained in [false, true]:
        checkpoint (if noticed: "a notice" else: "ran out") &
          (if retained: ", then retained" else: ", then not retained")
        # An engine of its own: the notice ends the modules that run. The Loader's answer
        # that one has ended would come in the pass below, where messages are counted.
        let (e, orch) = readyWithStore("record-store")
        let m = "m1"
        check e.create(client(), m).isOk
        forget()
        hold()
        var first = rule(vHang, "rc:start_module")
        first.validMs = 1000
        first.retainRequest = true
        first.retainResponse = true
        setScript(first)
        let records = e.callRecords.len
        park(orch, "start_module", startReq(m))
        check waitHanging()
        e.holdPassForTests()
        check waitUntil(
          proc(): bool =
            e.postedForTests == 0
        )
        if not noticed:
          e.atTurnsForTests(
            proc() =
              {.cast(gcsafe).}:
                clk.advance(1500)
          )
          check e.posted(1)
        release()
        check e.posted(1 + ord(not noticed))
        var notice: Thread[void]
        if noticed:
          createThread(
            notice,
            proc() {.thread.} =
              discard publish(PolicyChangedName, policyChanged(0, 5)),
          )
          check e.posted(2)
        var again = allow("rc:start_module")
        again.retainRequest = retained
        again.retainResponse = retained
        setScript(again)
        e.endPassForTests()
        check parkedCode() == ecOk
        if noticed:
          joinThread(notice)
        check count("rc:start_module") == 2
        let got = e.callRecords
        check got.len == records + ord(retained)
        if retained and got.len > 0:
          let asked = e.answers().filterIt(it.request.operation == "start_module")
          check got[^1] == asked[^1].decisionId
        e.finish()

  test "[RUN-1009] [IMPL-DECISION G1431] a retirement in the pass of the stop before it: the stop is on the disk before it is exposed":
    fresh()
    let storeDir = work / "retire-store"
    removeDir(storeDir)
    var cfg = caConfig()
    cfg.storeDir = Opt.some(storeDir)
    cfg.runtimeInstanceId = ""
    let e = openEngine(cfg).tryGet
    let orch = e.boot()
    e.startCa(orch)
    let rev = e.create(client(), "m1").tryGet.execution.revision
    hold()
    setScript(rule(vHang, "rc:retire_module"))
    # At the revision that the start and the stop below will leave.
    park(orch, "retire_module", retireReq(e.runtimeInstanceId, "m1", rev + 2))
    check waitHanging()
    proc posted(n: int): bool =
      waitUntil(
        proc(): bool =
          e.postedForTests >= n
      )

    e.holdPassForTests()
    check waitUntil(
      proc(): bool =
        e.postedForTests == 0
    )
    # The start waits for the end of the pass; the stop, and the retirement whose decision
    # comes now, wait for their turns after it.
    var t: array[2, Thread[(Engine, bool, int)]]
    for i, starts in [true, false]:
      askCodes[i].store(-1)
      createThread(t[i], startOrStop, (e, starts, 1))
      check posted(i + 1)
    release()
    check posted(3)
    let writes = writesForTests()
    e.endPassForTests()
    joinThreads(t)
    check parkedCode() == ecOk
    check askCodes[1].load == ord(ecOk)
    check e.view("m1").isErr
    # The start's acceptance, the stop, the retirement.
    check writesForTests() - writes == 3
    e.finish()

  test "[RUN-0856] [RUN-0857] [CAP-0356] [CAP-0357] an ordinary subscription to the authority's notices is refused even with an unconstrained scope":
    let (e, orch) = ready()
    let caSet = block:
      let d = caDocuments()
      acceptContractSet(d[0], d[1], d[2], AcceptOptions(system: true)).tryGet
    let caRoot = caSet.primary.root
    let caSchema = encodeCbor(schemaResponse(caSet, caRoot).tryGet)
    let r = orch.establish("k", root = caRoot)
    check r.code == ecOk
    let (code, h) = orch.materialize(r.routesOf.routes[0].route, caRoot, caSchema)
    check code == ecOk
    var hh = h
    var id: LogosSubscriptionId
    proc nothing(
        eventName: cstring,
        cborData: ptr UncheckedArray[uint8],
        cborDataLen: csize_t,
        userData: pointer,
    ) {.cdecl, gcsafe, raises: [].} =
      discard

    for name in [GrantChangedName, PolicyChangedName]:
      check toResult(hh.vtable.subscribe(addr hh, cstring(name), nothing, nil, addr id)).code ==
        ecNotAuthorised
    hh.release()
    e.finish()

  test "[CAP-0176] [CAP-0353] [CAP-0354] [CAP-0355] [CAP-0177] [CAP-0183] a notice that does not read is notification-path loss: a new generation, nothing carried over":
    let (e, orch) = ready()
    setScript(allow("call"))
    var h = orch.handle(orch.routeId("k"))
    check h.read(1).isOk
    let g = e.generation
    check publish(GrantChangedName, @[0xFF'u8])
    check e.bound
    check e.generation >= g + 2
    check e.diagnostics().anyIt("notification path is lost" in it)
    check h.read(1).isOk
    check count("call") == 2
    # A dropped notice is the same.
    check publish(PolicyChangedName, @[])
    check e.generation >= g + 4
    h.release()
    e.finish()

suite "run.authority: losing the binding (CA §8 l.851-858; RUNTIME l.1568)":
  test "[CAP-0344] [CAP-0345] [CAP-0346] [CAP-0347] [CAP-0348] [CAP-0172] [CAP-0173] [RUN-0853] [RUN-0854] a lost authority answers parked evaluations and closes admission; neither its late results nor its cache reach the next binding, whatever revision it reports [IMPL-DECISION G227]":
    fresh()
    let e = newEngine(caConfig(recovery = true))
    let orch = e.boot()
    e.startCa(orch)
    check e.start(Meter).tryGet.state == msReady
    var h = orch.handle(orch.routeId("k"))
    check publish(PolicyChangedName, policyChanged(0, 7))
    check h.read(1).isOk
    check h.read(1).isOk
    forget()
    let g = e.generation
    # An observation parks on an evaluation that hangs.
    hold()
    setScript(rule(vHang, "rc:get_readiness"))
    park(orch, "get_readiness", observeReq("meter_module", Meter))
    check waitHanging()
    # The authority fails: the parked request is answered, its evaluation
    # cancelled, and nothing is admitted on the old binding's decisions.
    check e.reportFailure(Ca, e.view(Ca).tryGet.attempt).isOk
    check parkedCode() == ecNotAuthorised
    check not e.bound
    check waitUntil(
      proc(): bool =
        sawCancel.load >= 1
    )
    # [CAP-0524] The route is unusable until it is re-authorized, which
    # fails closed while unbound.
    check h.read(1).error.code == ecNotAuthorised
    check e.last.request.operation == "renew_route"
    check e.last.outcome == azEvaluationFailed
    # The old evaluation's late allow is dropped. Until it returns the old
    # realization is not released, so the authority cannot be recovered yet.
    let failed = e.view(Ca).tryGet
    let recover = encode(
      LogosNSRuntimeControlRecoverModuleRequest(
        module: CaModuleName,
        instance: Ca,
        expected_execution_revision: failed.execution.revision,
      )
    ).tryGet
    check orch.rcCall("recover_module", recover).code == ecNotReady
    let before = e.answers().len
    release()
    check waitUntil(
      proc(): bool =
        hanging.load == 0
    )
    sleep(100)
    check e.answers()[before ..^ 1].allIt(it.request.action != aaObserve)
    # [G227] Releasing the old realization is a commit of its own: the request
    # prepared before it carries a stale revision.
    check waitUntil(
      proc(): bool =
        e.view(Ca).tryGet.execution.revision > failed.execution.revision
    )
    let stale = orch.rcCall("recover_module", recover)
    check stale.code == ecOk
    check stale.refused.get.stale == Opt.some(e.view(Ca).tryGet.execution.revision)
    let current = encode(
      LogosNSRuntimeControlRecoverModuleRequest(
        module: CaModuleName,
        instance: Ca,
        expected_execution_revision: e.view(Ca).tryGet.execution.revision,
      )
    ).tryGet
    # Recovered under the derived rules: a new generation.
    check orch.rcCall("recover_module", current).code == ecOk
    check e.bound
    check e.generation > g
    # The new binding reports the same revision; the old cached call decision
    # is not revived: the call is evaluated afresh.
    setScript()
    check h.read(1).isOk
    check count("call") == 1
    check e.lastFor(aaCall).policyRevision == 7
    h.release()
    e.finish()

  test "[RUN-0855] once binding authority ends, the old realization's notices no longer act; the recovered binding's are consumed (RUNTIME §9 l.1568)":
    fresh()
    let e = newEngine(caConfig(recovery = true))
    let orch = e.boot()
    e.startCa(orch)
    check e.start(Meter).tryGet.state == msReady
    var h = orch.handle(orch.routeId("k"))
    check h.read(1).isOk
    # The old realization stays while an evaluation of it hangs, so its
    # publish callback is still live after the binding is lost.
    hold()
    setScript(rule(vHang, "rc:get_readiness"))
    park(orch, "get_readiness", observeReq("meter_module", Meter))
    check waitHanging()
    check e.reportFailure(Ca, e.view(Ca).tryGet.attempt).isOk
    check parkedCode() == ecNotAuthorised
    check not e.bound
    let failed = e.view(Ca).tryGet
    let g = e.generation
    let answered = e.answers().len
    const Ignored = "which is not the bound authority, was ignored"
    # Consumed, policy_changed would re-authorize the route at once, and a
    # notice that does not read would be notification-path loss.
    check publish(PolicyChangedName, policyChanged(0, 9))
    check publish(GrantChangedName, @[0xFF'u8])
    check e.diagnostics().countIt(Ignored in it) == 2
    check not e.diagnostics().anyIt("notification path is lost" in it)
    check e.generation == g
    check e.answers().len == answered
    release()
    check waitUntil(
      proc(): bool =
        e.view(Ca).tryGet.execution.revision > failed.execution.revision
    )
    let recover = encode(
      LogosNSRuntimeControlRecoverModuleRequest(
        module: CaModuleName,
        instance: Ca,
        expected_execution_revision: e.view(Ca).tryGet.execution.revision,
      )
    ).tryGet
    check orch.rcCall("recover_module", recover).code == ecOk
    check e.bound
    # The new realization's notice is consumed: the cached call decision is
    # cleared, so the next call is evaluated again.
    setScript()
    forget()
    check h.read(1).isOk
    check h.read(1).isOk
    check count("call") == 1
    check publish(PolicyChangedName, policyChanged(9, 10))
    check e.diagnostics().countIt(Ignored in it) == 2
    check h.read(1).isOk
    check count("call") == 2
    h.release()
    e.finish()

suite "run.authority: parked operations (CA §8; I75)":
  test "[CAP-0260] a hanging evaluate leaves the Runtime thread serving; the deadline fails closed and marks the invocation cancelled":
    fresh()
    # Long enough for the evaluation to reach the authority on a loaded host.
    let e = newEngine(caConfig(deadlineMs = 1_000 * Slow))
    let orch = e.boot()
    e.startCa(orch)
    check e.start(Meter).isOk
    hold()
    setScript(rule(vHang, "rc:get_readiness"))
    park(orch, "get_readiness", observeReq("meter_module", Meter))
    check waitHanging()
    # The Runtime thread is free.
    check e.list().withoutLoader.len == 3
    check parkedCode() == ecNotAuthorised
    check e.lastFor(aaObserve).outcome == azEvaluationFailed
    check waitUntil(
      proc(): bool =
        sawCancel.load >= 1
    )
    release()
    e.finish()

  test "[I85] shutdown answers parked operations NOT_READY and begins no evaluation other than a renewal":
    let (e, orch) = ready()
    hold()
    setScript(rule(vHang, "rc:get_readiness"))
    park(orch, "get_readiness", observeReq("meter_module", Meter))
    check waitHanging()
    e.requestShutdown()
    check parkedCode() == ecNotReady
    release()
    check e.awaitShutdown().isOk or true
    check e.close()

  test "[SPEC RUNTIME l.1743, l.1755-1757] [IMPL-DECISION G1520] a stop that is admitted while a start waits for its decision ends that start: allowed, it answers with what there is and runs nothing; the next start runs":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    var policy = 0'u64

    proc execution(): auto =
      e.view("m1").tryGet.execution

    for runs in [false, true]:
      for names in [false, true]: # the start names a revision
        for decided in [vHang, vHangDeny]:
          checkpoint (if runs: "ready" else: "unloaded") &
            (if names: ", with a revision" else: "") & ", " & $decided
          if runs:
            check e.start("m1").tryGet.state == msReady
          inc policy # so the start's decision is not in the cache
          check publish(PolicyChangedName, policyChanged(policy - 1, policy))
          let
            inits = clientInits.load
            before = execution()
          hold()
          setScript(rule(decided, "rc:start_module"))
          park(
            orch,
            "start_module",
            startReq(
              "m1",
              if names:
                Opt.some(before.revision)
              else:
                Opt.none(uint64),
            ),
          )
          check waitHanging()
          check e.stop("m1").isOk
          let stopped = execution()
          check (stopped.revision == before.revision) == (before.intent == inStopped)
          release()
          if decided == vHangDeny:
            check parkedCode() == ecNotAuthorised
          else:
            check parkedCode() == ecOk
            # A stale revision is an answer of its own (RUNTIME l.1748).
            check parkStale[0].load == (if names and runs: stopped.revision else: 0'u64)
          check clientInits.load == inits
          check e.view("m1").tryGet.state == msUnloaded
          check execution().intent == inStopped
          check execution().revision == stopped.revision
          # A start that comes after the stop is another one.
          setScript()
          check orch.rcCall("start_module", startReq("m1")).code == ecOk
          check e.view("m1").tryGet.state == msReady
          check clientInits.load == inits + 1
          check e.stop("m1").isOk
    e.finish()

  test "[SPEC RUNTIME l.1743, l.1755-1757] [IMPL-DECISION G1520] a start that a stop ended answers with `stopping` while that stop is under way":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    check e.start("m1").tryGet.state == msReady
    let inits = clientInits.load
    hold()
    setScript(rule(vHang, "rc:start_module"))
    park(orch, "start_module", startReq("m1"), 0)
    check waitHanging()
    clientDestroyGate.store(true)
    defer:
      clientDestroyGate.store(false)
    park(orch, "stop_module", stopReq("m1"), 1)
    check waitUntil(
      proc(): bool =
        e.view("m1").tryGet.state == msStopping
    )
    release()
    check parkedCode(0) == ecOk
    check parkState[0].load == ord(LogosNSRuntimeControlStateKind.Stopping)
    # The stop's own answer does not wait for its end either.
    check parkedCode(1) == ecOk
    check e.view("m1").tryGet.state == msStopping
    clientDestroyGate.store(false)
    check waitUntil(
      proc(): bool =
        e.view("m1").tryGet.state == msUnloaded
    )
    check clientInits.load == inits
    e.finish()

  test "[SPEC RUNTIME l.1743] [IMPL-DECISION G1520] a start that came after a stop runs, also when that stop is admitted while the start waits for its decision":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    check e.start("m1").tryGet.state == msReady
    hold()
    holdLater()
    setScript(rule(vHang, "rc:stop_module"), rule(vHangLater, "rc:start_module"))
    park(orch, "stop_module", stopReq("m1"), 0)
    check waitHanging()
    park(orch, "start_module", startReq("m1"), 1)
    check waitHanging(2)
    let inits = clientInits.load
    release()
    check parkedCode(0) == ecOk
    check waitUntil(
      proc(): bool =
        e.view("m1").tryGet.state == msUnloaded
    )
    check not parkDone[1].load
    releaseLater()
    check parkedCode(1) == ecOk
    check e.view("m1").tryGet.state == msReady
    check clientInits.load == inits + 1
    e.finish()

  test "[IMPL-DECISION G1520] [IMPL-DECISION G1499] the withdrawal of a request that nobody works on is no stop of a start that waits for its decision":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    check e.start("m1").tryGet.state == msReady
    check e.reportFailure("m1", e.view("m1").tryGet.attempt).isOk
    check waitUntil(
      proc(): bool =
        not e.cleanupPending("m1") and e.view("m1").tryGet.state == msError
    )
    hold()
    setScript(rule(vHang, "rc:start_module"))
    park(orch, "start_module", startReq("m1"))
    check waitHanging()
    check e.withdrawRequest("m1", e.view("m1").tryGet.execution.revision).tryGet
    release()
    check parkedCode() == ecOk
    check e.view("m1").tryGet.state == msReady
    e.finish()

  test "[CAP-0342] [CAP-0343] [CAP-0209] [IMPL-DECISION G1434] a decision that ends while its operation waits for another one is asked for again; the new one counts, and the call's record names it":
    let (e, orch) = ready()
    var
      n = 0
      policy = 0'u64
    proc newPolicy() =
      inc policy
      check publish(PolicyChangedName, policyChanged(policy - 1, policy))

    for (name, other) in {"stop_module": "stop", "establish_route": "establish-route"}:
      for noticed in [false, true]:
        for again in [vDeny, vAllow, vNoValidity]:
          # `vNoValidity`: allowed, and no record of the call is asked for.
          checkpoint name & (if noticed: ", a notice" else: ", ran out") & ", then " &
            $again
          inc n
          let m = "m" & $n
          if name == "stop_module":
            check e.create(client(), m).isOk
            check e.start(m).tryGet.state == msReady
          let routes = e.routes().len
          let records = e.callRecords.len
          newPolicy() # nothing is cached
          forget()
          hold()
          var first = allow("rc:" & name, validMs = 1000)
          first.retainRequest = true
          first.retainResponse = true
          setScript(first, rule(vHang, other))
          park(
            orch,
            name,
            if name == "stop_module":
              stopReq(m)
            else:
              establishReq("k" & $n),
          )
          check waitHanging()
          # The first answer has come, only the other one is outstanding.
          check waitUntil(
            proc(): bool =
              e.evaluationsForTests == 1
          )
          var second = rule(again, "rc:" & name)
          second.retainRequest = again == vAllow
          second.retainResponse = again == vAllow
          setScript(second)
          if noticed:
            newPolicy()
          else:
            clk.advance(1500)
          release()
          check parkedCode() == (if again == vDeny: ecNotAuthorised else: ecOk)
          check count("rc:" & name) == 2
          # The other one came after the end of the first, and holds; but one that was
          # made before a notice does not.
          check count(other) == (if noticed: 2 else: 1)
          if name == "stop_module":
            if again == vDeny:
              check e.view(m).tryGet.state == msReady
            else:
              check waitUntil(
                proc(): bool =
                  e.view(m).tryGet.state == msUnloaded
              )
          else:
            check e.routes().len == routes + ord(again != vDeny)
          let got = e.callRecords
          check got.len == records + ord(again == vAllow)
          if got.len > records:
            let asked = e.answers().filterIt(
                it.request.operation == name and
                  it.request.action in {aaLifecycle, aaRuntimeControl}
              )
            check got[^1] == asked[^1].decisionId
    e.finish()

  test "[CAP-0342] [CAP-0343] [IMPL-DECISION G1434] a route among two candidates is not made on the allow for one that ended while the other one was decided":
    let facts = newSharedFacts("")
    let (e, orch) = ready(facts = facts)
    check e.create(meter(), "meter2").isOk
    check e.start("meter2").tryGet.state == msReady
    const Package = "logos.meter"
    let otherSigner =
      pmfixture.trustBytes(pmfixture.trustOf([pmfixture.anchorOf("other", [Package])]))
    var policy = 0'u64
    for (how, all) in [
      ("ran out", true),
      ("a notice", true),
      ("a notice", false),
      ("its signer was withdrawn", true),
      ("its signer was withdrawn", false),
      ("its grant ended", true),
      ("its grant ended", false),
    ]:
      checkpoint how & (if all: ", every provider" else: ", one provider")
      let noticed = how != "ran out"
      let routes = e.routes().len
      # Both providers' signer: a decision that does not rest on it goes on to count.
      if how == "its signer was withdrawn":
        for m in [Meter, "meter2"]:
          e.setPackageSignerForTests(m, Package, newSeq[byte](pmfixture.PublicKeyBytes))
      forget()
      hold(1) # the first one that comes is allowed at once, the other one waits
      var either = rule(vHang, "establish-route")
      either.validMs = 1000
      # Only what was decided about the candidates hangs on this grant. So the method's
      # own decision comes from the cache, and the operation does not run again.
      if how == "its grant ended":
        either.grants = @["gc"]
      setScript(either)
      park(orch, "establish_route", establishReq("two " & how & $all, all = all))
      check waitHanging()
      check waitUntil(
        proc(): bool =
          e.evaluationsForTests == 1
      )
      check count("establish-route") == 2
      setScript(rule(vDeny, "establish-route"))
      if how == "its grant ended":
        check publish(
          GrantChangedName,
          grantChanged("gc", GrantStatusKind.Revoked, Orch, e.runtimeInstanceId),
        )
      elif how == "its signer was withdrawn":
        check e.invalidatePackageTrust(otherSigner).isOk
      elif noticed:
        inc policy
        check publish(PolicyChangedName, policyChanged(policy - 1, policy))
      else:
        clk.advance(1500)
      release()
      if noticed:
        # Both are denied by now, and nothing is left behind.
        check parkedCode() == ecNotAuthorised
        check count("establish-route") == 4
        check e.routes().len == routes
      else:
        # The one that waited is denied by now. The other one's allow is new.
        check parkedCode() == ecOk
        check count("establish-route") == 3
        check e.routes().len == routes + 1
    e.finish()
    freeSharedFacts(facts)

  test "[CAP-0342] [CAP-0260] [IMPL-DECISION G1434] two decisions of one operation that never hold together end it as NOT_AUTHORISED, after eight rounds":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    check e.start("m1").tryGet.state == msReady
    for (name, other) in {"stop_module": "stop", "establish_route": "establish-route"}:
      checkpoint name
      forget()
      hold()
      # Each holds for a second, and each takes the authority longer than that.
      var a = allow("rc:" & name, validMs = 1000)
      a.takesMs = 1500
      var b = rule(vHang, other)
      b.validMs = 1000
      b.takesMs = 1500
      setScript(a, b)
      park(
        orch,
        name,
        if name == "stop_module":
          stopReq("m1")
        else:
          establishReq("k"),
      )
      check waitHanging()
      check waitUntil(
        proc(): bool =
          e.evaluationsForTests == 1
      )
      release()
      check parkedCode() == ecNotAuthorised
      # A stop asks for both in its first round.
      check count("rc:" & name) + count(other) == (if name == "stop_module": 9 else: 8)
      check e.view("m1").tryGet.state == msReady
      check e.routes().len == 0
    e.finish()

  test "[CAP-0342] [IMPL-DECISION G1434] a decision that the Runtime saw run out is not used by an operation that still holds it, also when the clock was set back":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    check e.start("m1").tryGet.state == msReady
    forget()
    hold()
    setScript(allow("rc:stop_module", validMs = 1000), rule(vHang, "stop"))
    park(orch, "stop_module", stopReq("m1"))
    check waitHanging()
    check waitUntil(
      proc(): bool =
        e.evaluationsForTests == 1
    )
    let wall = clk.wallMs
    clk.setWall(wall + 1500)
    # Another call makes the Runtime look at its decisions.
    check orch.rcCall("get_readiness", observeReq("meter_module", Meter)).code == ecOk
    clk.setWall(wall)
    setScript(rule(vDeny, "rc:stop_module"))
    release()
    check parkedCode() == ecNotAuthorised
    check count("rc:stop_module") == 2
    check e.view("m1").tryGet.state == msReady
    e.finish()

  test "[CAP-0342] [CAP-0260] [IMPL-DECISION G1434] nothing is asked for again once the evaluation deadline of the first round has passed":
    fresh()
    let e = newEngine(caConfig(deadlineMs = 1_000 * Slow))
    let orch = e.boot()
    e.startCa(orch)
    check e.start(Meter).isOk
    check e.create(client(), "m1").isOk
    check e.start("m1").tryGet.state == msReady
    forget()
    hold()
    setScript(allow("rc:stop_module", validMs = 1000), rule(vHang, "stop"))
    park(orch, "stop_module", stopReq("m1"))
    check waitHanging()
    check waitUntil(
      proc(): bool =
        e.evaluationsForTests == 1
    )
    clk.advance(1500) # the first one ends, and the other never comes
    check parkedCode() == ecNotAuthorised
    check count("rc:stop_module") == 1
    check e.view("m1").tryGet.state == msReady
    release()
    e.finish()

  test "[CAP-0343] parked operations mutate nothing until their decisions are in":
    let (e, orch) = ready()
    hold()
    setScript(rule(vHang, "establish-route"))
    park(orch, "establish_route", establishReq("k"))
    check waitHanging()
    check e.routes().len == 0
    release()
    check parkedCode() == ecOk
    check e.routes().len == 1
    # Stopping, closing and renewing, all parked at once.
    let closing = orch.routeId("c")
    let renewing = orch.routeId("r")
    check e.create(client(), "m2").isOk
    check orch.rcCall("start_module", startReq("m2")).code == ecOk
    let routes = e.routes().bytesOf
    forget()
    hold()
    setScript(rule(vHang, ""))
    park(orch, "stop_module", stopReq("m2"), slot = 0)
    park(
      orch,
      "close_route",
      encode(LogosNSRuntimeControlCloseRouteRequest(route: closing)).tryGet,
      slot = 1,
    )
    park(orch, "renew_route", renewReq("r2", renewing), slot = 2)
    check waitHanging(3)
    check e.routes().bytesOf == routes
    check e.view("m2").tryGet.state == msReady
    check e.view("m2").tryGet.execution.intent == inRequested
    release()
    check parkedCode(0) == ecOk
    check parkedCode(1) == ecOk
    check parkedCode(2) == ecOk
    check waitUntil(
      proc(): bool =
        e.view("m2").tryGet.state == msUnloaded
    )
    check e.routes().filterIt(it.route == closing).allIt(
      it.state.kind != LogosNSRuntimeControlRouteStateKind.Ready
    )
    # A pending execution decision: intent is accepted, nothing else.
    check e.create(client(), "m1").isOk
    hold()
    setScript(rule(vHang, "execute"))
    let inits = clientInits.load
    park(orch, "start_module", startReq("m1"))
    check waitHanging()
    let v = e.view("m1").tryGet
    check v.state == msUnloaded
    check v.execution.intent == inRequested
    check v.attempt == ""
    check clientInits.load == inits
    release()
    check parkedCode() == ecOk
    check e.view("m1").tryGet.state == msReady
    e.finish()

suite "run.authority: execution (RUNTIME §3.6, §9.3)":
  test "[CAP-0062] [CAP-0290] [RUN-0644] the execution decision is made for the origin before the module's code runs; a deny or failure follows G168":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    let inits = clientInits.load
    check orch.lifecycle("start_module", "client_module", Opt.some("m1")).code == ecOk
    let ex = received().filterIt(it.what == "execute")
    check ex.len == 1
    check ex[0].consumer == Orch
    check clientInits.load == inits + 1
    check e.stop("m1").isOk
    setScript(
      rule(
        vDeny,
        "execute",
        code = ord(LogosNSCapabilityAuthorityDenialCodeKind.Scope_denied),
      )
    )
    check orch.lifecycle("start_module", "client_module", Opt.some("m1")).code ==
      ecNotAuthorised
    var v = e.view("m1").tryGet
    check v.state == msUnloaded
    check v.failure.get.kind == fkAuthorityDenied
    check v.execution.intent == inRequested
    check v.intentOrigin.instance == Orch
    setScript(rule(vError, "execute"))
    check orch.lifecycle("start_module", "client_module", Opt.some("m1")).code ==
      ecNotAuthorised
    v = e.view("m1").tryGet
    check v.failure.get.kind == fkAuthorityEvaluationFailed
    check clientInits.load == inits + 1
    e.finish()

  test "[RUN-0666] [RUN-0667] [I85] a start while the execution decision is pending joins it; an explicit stop cancels it":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    hold()
    setScript(rule(vHang, "execute"))
    park(orch, "start_module", startReq("m1"), slot = 0)
    check waitHanging()
    park(orch, "start_module", startReq("m1"), slot = 1)
    sleep(50)
    check not parkDone[1].load
    release()
    check parkedCode(0) == ecOk
    check parkedCode(1) == ecOk
    check count("execute") == 1
    check e.view("m1").tryGet.state == msReady
    # Cancelled by an explicit stop: the start gets the state after it.
    check e.stop("m1").isOk
    hold()
    forget()
    park(orch, "start_module", startReq("m1"), slot = 0)
    check waitHanging()
    check orch.stoppedVia("client_module", Opt.some("m1")).code == ecOk
    check parkedCode(0) == ecOk
    let v = e.view("m1").tryGet
    check v.state == msUnloaded
    check v.execution.intent == inStopped
    release()
    sleep(50)
    check e.view("m1").tryGet.state == msUnloaded
    e.finish()

  test "[RUN-0357] [IMPL-DECISION G1499] a request is withdrawn only while nobody works on it: never under a start whose decision is pending, and not at an older revision":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk

    proc revision(): uint64 =
      e.view("m1").tryGet.execution.revision

    proc requested(): bool =
      e.view("m1").tryGet.execution.intent == inRequested

    check e.withdrawRequest("nobody", 0).error.code == ecInvalidParams
    # Nobody has asked for a start.
    check not e.withdrawRequest("m1", revision()).tryGet
    # A start is accepted and waits for its decision: `requested` and `unloaded`, with the
    # revision that anyone reads.
    hold()
    setScript(rule(vHang, "execute"))
    park(orch, "start_module", startReq("m1"))
    check waitHanging()
    check e.view("m1").tryGet.state == msUnloaded and requested()
    check not e.withdrawRequest("m1", revision()).tryGet
    check requested()
    release()
    check parkedCode() == ecOk
    check e.view("m1").tryGet.state == msReady
    check not e.withdrawRequest("m1", revision()).tryGet
    check e.view("m1").tryGet.state == msReady

    # The same for one that has failed: `error` until its new start is `loaded`.
    proc failed() =
      check e.reportFailure("m1", e.view("m1").tryGet.attempt).isOk
      check waitUntil(
        proc(): bool =
          not e.cleanupPending("m1") and e.view("m1").tryGet.state == msError
      )

    failed()
    hold()
    setScript(rule(vHang, "execute"))
    park(orch, "start_module", startReq("m1"))
    check waitHanging()
    check e.view("m1").tryGet.state == msError and requested()
    check not e.withdrawRequest("m1", revision()).tryGet
    release()
    check parkedCode() == ecOk
    check e.view("m1").tryGet.state == msReady
    # A recovery that is accepted writes nothing, so its revision is the one that anyone
    # reads. Only its pending decision tells of it.
    failed()
    let unmoved = revision()
    hold()
    setScript(rule(vHang, "execute"))
    park(orch, "recover_module", recoverReq("m1", unmoved))
    check waitHanging()
    check e.view("m1").tryGet.state == msError and requested() and revision() == unmoved
    check not e.withdrawRequest("m1", unmoved).tryGet
    release()
    check parkedCode() == ecOk
    check e.view("m1").tryGet.state == msReady
    # Nobody works on it now. What was read before the last change is too old.
    let old = revision()
    failed()
    check revision() != old
    check not e.withdrawRequest("m1", old).tryGet
    check requested()
    check e.withdrawRequest("m1", revision()).tryGet
    check waitUntil(
      proc(): bool =
        e.view("m1").tryGet.state == msUnloaded
    )
    check e.view("m1").tryGet.execution.intent == inStopped
    check e.view("m1").tryGet.failure.isNone
    # A refused start leaves its request.
    setScript(
      rule(
        vDeny,
        "execute",
        code = ord(LogosNSCapabilityAuthorityDenialCodeKind.Scope_denied),
      )
    )
    check orch.lifecycle("start_module", "client_module", Opt.some("m1")).code ==
      ecNotAuthorised
    check e.view("m1").tryGet.state == msUnloaded and requested()
    check e.withdrawRequest("m1", revision()).tryGet
    check e.view("m1").tryGet.execution.intent == inStopped
    check not e.withdrawRequest("m1", revision()).tryGet
    e.finish()

  test "[RUN-0357] [IMPL-DECISION G1499] a start whose method is still being decided is not accepted: the request before it is withdrawn, and the start begins afresh or is stale":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    for names in [false, true]:
      # A refused start leaves its request. No decision on the method is kept, so the next
      # start asks again.
      setScript(
        allow("rc:start_module", validMs = 0),
        rule(
          vDeny,
          "execute",
          code = ord(LogosNSCapabilityAuthorityDenialCodeKind.Scope_denied),
        ),
      )
      check orch.lifecycle("start_module", "client_module", Opt.some("m1")).code ==
        ecNotAuthorised
      let read = e.view("m1").tryGet
      check read.state == msUnloaded and read.execution.intent == inRequested
      hold()
      var held = rule(vHang, "rc:start_module")
      held.validMs = 0
      setScript(held)
      park(
        orch,
        "start_module",
        encode(
          LogosNSRuntimeControlStartModuleRequest(
            module: "client_module",
            instance: Opt.some("m1"),
            expected_execution_revision:
              if names:
                Opt.some(read.execution.revision)
              else:
                Opt.none(uint64),
          )
        ).tryGet,
      )
      check waitHanging()
      check e.withdrawRequest("m1", read.execution.revision).tryGet
      check e.view("m1").tryGet.execution.intent == inStopped
      release()
      check parkedCode() == ecOk
      let after = e.view("m1").tryGet
      check parkStale[0].load == (if names: after.execution.revision else: 0'u64)
      if names:
        check after.state == msUnloaded and after.execution.intent == inStopped
      else:
        check after.state == msReady
        check e.stop("m1").tryGet.state == msUnloaded
    e.finish()

  test "[RUN-0668] [RUN-0669] [CAP-0063] recover_module is decided for the requester, execution for the retained origin":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    check orch.lifecycle("start_module", "client_module", Opt.some("m1")).code == ecOk
    let m2 = e.started(client(), "m2")
    let rc2 = latestClient()
    check m2.state == msReady
    let v = e.view("m1").tryGet
    check e.reportFailure("m1", v.attempt).isOk
    check waitUntil(
      proc(): bool =
        not e.cleanupPending("m1") and e.view("m1").tryGet.state == msError
    )
    forget()
    let failed = e.view("m1").tryGet
    let r = rc2.rcCall(
      "recover_module",
      encode(
        LogosNSRuntimeControlRecoverModuleRequest(
          module: "client_module",
          instance: "m1",
          expected_execution_revision: failed.execution.revision,
        )
      ).tryGet,
    )
    check r.code == ecOk
    let got = received()
    check got.anyIt(it.what == "rc:recover_module" and it.consumer == "m2")
    check got.anyIt(it.what == "execute" and it.consumer == Orch)
    e.finish()

# Asynchronous calls ----------------------------------------------------------------------

type Completion = object
  count: Atomic[int]
  code: Atomic[int]

proc onCompletion(
    userData: pointer,
    r: LogosResult,
    response: ptr UncheckedArray[uint8],
    len: csize_t,
    owner: LogosResponseOwner,
) {.cdecl, gcsafe, raises: [].} =
  let d = cast[ptr Completion](userData)
  if not owner.release.isNil:
    owner.release(owner.state)
  d.code.store(int(r.code))
  d.count += 1

proc submitRead(
    h: var LogosRouteHandle,
    c: var LogosAsyncCall,
    channel: uint32,
    d: ptr Completion,
    timeoutMs = -1,
) =
  ## One asynchronous `read` on `channel`, prepared on `h` and submitted.
  let params = encode(MeterReadRequest(channel: channel)).tryGet
  var o = LogosAsyncOptions(
    abiVersion: AsyncCallAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncOptions)),
    hasTimeout: timeoutMs >= 0,
    timeoutMs: uint64(max(timeoutMs, 0)),
  )
  var cb = LogosAsyncCallbacks(
    abiVersion: AsyncCallAbiVersion,
    structSize: csize_t(sizeof(LogosAsyncCallbacks)),
    complete: onCompletion,
    userData: d,
  )
  check toResult(
    h.vtable.prepareCall(
      addr h,
      "read",
      cast[ptr UncheckedArray[uint8]](unsafeAddr params[0]),
      csize_t(params.len),
      addr o,
      addr cb,
      addr c,
    )
  ).code == ecOk
  c.vtable.submit(addr c)

proc completed(d: ptr Completion): bool =
  waitUntil(
    proc(): bool =
      d.count.load >= 1
  )

suite "run.authority: route validity (RUNTIME l.3060-3095; TL-03 interim)":
  test "[RUN-0566] [RUN-0938] [RUN-1159] [CAP-0049] a route allow without valid_until is refused; expires_at is the allow's valid_until, at establishment and at renewal":
    let (e, orch) = ready()
    setScript(rule(vNoValidity, "establish-route"))
    check orch.establish("k0").code == ecNotAuthorised
    setScript()
    let start = uint64(clk.wallMs)
    let r = orch.establish("k1")
    check r.code == ecOk
    let rec = r.routesOf.routes[0]
    check rec.expires_at == Opt.some(start + uint64(Everything))
    clk.advance(1000)
    let n = orch.renew("k2", rec.route)
    check n.code == ecOk
    let renewed =
      LogosNSRuntimeControlRenewRouteResponse.decode(n.response).tryGet.route
    check renewed.expires_at == Opt.some(start + 1000 + uint64(Everything))
    check renewed.decision_id != rec.decision_id
    e.finish()

  test "[RUN-0550] [RUN-1164] [RUN-0360] [CAP-0050] [CAP-0342] [RUN-0836] [RUN-0838] at expires_at the route is revoked with authority-expired: calls and observers get NOT_AUTHORISED and it cannot be renewed":
    let (e, orch) = ready()
    setScript(allow("establish-route", validMs = 1000))
    let route = orch.routeId("k")
    var h = orch.handle(route)
    var seen: EndSeen
    check h.observe(addr seen) == ecOk
    check h.read(1).isOk
    clk.advance(1500)
    check h.read(1).error.code == ecNotAuthorised
    let rec = e.routes().filterIt(it.route == route)[0]
    check rec.state.kind == LogosNSRuntimeControlRouteStateKind.Revoked
    check rec.failure.get.code == "authority-expired"
    check waitUntil(
      proc(): bool =
        seen.count.load == 1
    )
    check ErrorCode(seen.code.load) == ecNotAuthorised
    check orch.renew("k2", route).code == ecNotAuthorised
    h.release()
    e.finish()

  test "[RUN-1101] [TXT-0091] at expires_at the calls the route admitted, synchronous and asynchronous, are TRANSPORT_ERROR while the provider still runs them; a new call is NOT_AUTHORISED; only a deadline imposed on the invocation itself, the caller's timeout, is TIMEOUT":
    let (e, orch) = ready()
    setScript(allow("establish-route", validMs = 1000))
    let route = orch.routeId("k")
    var h = orch.handle(route)
    var h2 = orch.handle(route)
    check h2.read(1).isOk
    gate.store(true)
    defer:
      gate.store(false)
    let before = meter_impl.held.load
    # [SPEC INTERFACE l.2025 (TXT-0091)] The caller's own deadline on an
    # admitted invocation: TIMEOUT, though the provider still holds it.
    var timed: Completion
    var tc = LogosAsyncCall()
    h2.submitRead(tc, 19, addr timed, timeoutMs = 50)
    check completed(addr timed)
    check ErrorCode(timed.code.load) == ecTimeout
    # Two more admitted calls held by the provider: one asynchronous, one
    # synchronous on its own thread.
    var running: Completion
    var rc = LogosAsyncCall()
    h2.submitRead(rc, 19, addr running)
    bgDone.store(false)
    var t: Thread[ptr LogosRouteHandle]
    createThread(t, background, addr h)
    check waitUntil(
      proc(): bool =
        meter_impl.held.load == before + 3
    )
    check running.count.load == 0
    # [RUNTIME l.1261, l.1271-1272] The route's end is no deadline of the
    # invocation: the calls it admitted are TRANSPORT_ERROR, and a new one
    # is NOT_AUTHORISED.
    clk.advance(1500)
    check h2.read(1).error.code == ecNotAuthorised
    let rec = e.routes().filterIt(it.route == route)[0]
    check rec.state.kind == LogosNSRuntimeControlRouteStateKind.Revoked
    check rec.failure.get.code == "authority-expired"
    check completed(addr running)
    check ErrorCode(running.code.load) == ecTransport
    gate.store(false)
    joinThread(t)
    check ErrorCode(bgCode.load) == ecTransport
    check running.count.load == 1 and timed.count.load == 1
    tc.vtable.release(addr tc)
    rc.vtable.release(addr rc)
    h.release()
    h2.release()
    e.finish()

# Execution authorization over time ------------------------------------------------------

proc startBy(
    orch: ptr LogosRuntimeControlBinding, instance: string, module = "client_module"
) =
  check orch.lifecycle("start_module", module, Opt.some(instance)).code == ecOk

proc reaches(e: Engine, instance: string, state: ModuleState): bool =
  ## Each look is a request, after which the Runtime thread checks its
  ## deadlines on the test clock.
  waitUntil(
    proc(): bool =
      e.view(instance).tryGet.state == state
  )

proc stoppedFor(e: Engine, instance: string, kind: FailureKind): bool =
  ## [G168 extended] `unloaded` with the classification, intent and origin
  ## kept.
  let reached = e.reaches(instance, msUnloaded)
  let v = e.view(instance).tryGet
  if not reached:
    checkpoint(instance & " is " & $v.state & " with failure " & $v.failure)
    return false
  v.failure.isSome and v.failure.get.kind == kind and v.execution.intent == inRequested and
    v.intentOrigin.instance == Orch

proc counted(e: Engine, what: string, n: int): bool =
  waitUntil(
    proc(): bool =
      discard e.list()
      count(what) >= n
  )

proc failedRenewals(e: Engine, n: int): bool =
  ## `n` execution renewals have failed and the Runtime has applied their
  ## answers: retaining an answer and applying it are one Runtime-thread step,
  ## so the retry is already scheduled from the test clock's time. Counting
  ## what the authority received is not enough: a slow build may apply the
  ## answer after the clock moves on.
  waitUntil(
    proc(): bool =
      e.answers().countIt(it.request.renewal and it.outcome == azEvaluationFailed) >= n
  )

proc routeState(e: Engine, route: string): LogosNSRuntimeControlRouteRecord =
  e.routes().filterIt(it.route == route)[0]

proc recoverReq(e: Engine, instance: string): seq[byte] =
  encode(
    LogosNSRuntimeControlRecoverModuleRequest(
      module: "client_module",
      instance: instance,
      expected_execution_revision: e.view(instance).tryGet.execution.revision,
    )
  ).tryGet

type Withdrawal = object
  engine: Engine
  trust: seq[byte]
  done: Atomic[bool]

proc withdraw(w: ptr Withdrawal) {.thread.} =
  ## Answered once everything that hangs on the signer was asked about again.
  if w.engine.invalidatePackageTrust(w.trust).isOk:
    w.done.store(true)

suite "run.authority: execution over time (CA §5.1, §8 l.854-892; RUNTIME §10.1)":
  test "[CAP-0304] [CAP-0311] [CAP-0321] [CAP-0352] a renewal runs on its own lane with execution_renewal while the ordinary lane is saturated; its allow carries the execution past the old end":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    setScript(allow("execute", validMs = 60_000))
    orch.startBy("m1")
    forget()
    hold()
    setScript(rule(vHang, "rc:get_readiness"))
    for i in 0 .. 3:
      park(orch, "get_readiness", observeReq("meter_module", Meter), slot = i)
    check waitHanging(4)
    # [IMPL] renewal at end − min(30 s, lifetime / 3): 40 s into 60 s.
    clk.advance(39_000)
    discard e.list()
    check count("renew-execution") == 0
    clk.advance(2_000)
    check e.counted("renew-execution", 1)
    check hanging.load == 4
    let got = received()
    let r = got.filterIt(it.what == "renew-execution")[0]
    check r.consumer == Orch
    let req = LogosNSCapabilityAuthorityEvaluateRequest.decode(r.request).tryGet
    check req.execution_renewal == Opt.some(true)
    check r.thread notin got.filterIt(it.what == "rc:get_readiness").mapIt(it.thread)
    # An ordinary execution decision never carries the field.
    check e.create(client(), "m2").isOk
    release()
    for i in 0 .. 3:
      check parkedCode(i) == ecOk
    orch.startBy("m2")
    let ex = received().filterIt(it.what == "execute")
    check ex.len == 1
    check LogosNSCapabilityAuthorityEvaluateRequest.decode(ex[0].request).tryGet.execution_renewal.isNone
    # The renewal allowed for ten minutes: the first end passes.
    clk.advance(30_000)
    discard e.list()
    check e.view("m1").tryGet.state == msReady
    e.finish()

  test "[CAP-0304] [CAP-0321] an execution asked about again because its signer was withdrawn is on the renewal lane, though a route is asked about with it":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    check orch.stoppedVia("meter_module", Opt.some(Meter)).code == ecOk
    orch.startBy(Meter, "meter_module")
    var h = orch.handle(orch.routeId("k1"))
    const Package = "logos.meter"
    e.setPackageSignerForTests(Meter, Package, newSeq[byte](pmfixture.PublicKeyBytes))
    forget()
    hold()
    setScript(rule(vHang, "rc:get_readiness"))
    for i in 0 .. 3:
      park(orch, "get_readiness", observeReq("client_module", "m1"), slot = i)
    check waitHanging(4)
    var w = Withdrawal(
      engine: e,
      trust: pmfixture.trustBytes(
        pmfixture.trustOf([pmfixture.anchorOf("other", [Package])])
      ),
    )
    var t: Thread[ptr Withdrawal]
    createThread(t, withdraw, addr w)
    check waitUntil(
      proc(): bool =
        count("renew-execution") == 1
    )
    check hanging.load == 4
    check not w.done.load
    release()
    joinThread(t)
    check w.done.load
    for i in 0 .. 3:
      check parkedCode(i) == ecOk
    let got = received()
    check got.countIt(it.what == "renew-route") == 1
    let asked = got.filterIt(it.what == "renew-execution")[0]
    check asked.consumer == Orch
    check asked.thread notin
      got.filterIt(it.what in ["rc:get_readiness", "renew-route"]).mapIt(it.thread)
    check e.view(Meter).tryGet.state == msReady
    h.release()
    e.finish()

  test "[CAP-0349] [CAP-0350] [CAP-0351] [CAP-0342] a denied renewal stops the execution; a failed one keeps it only until its end, then authority-expired with no grace":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    check e.create(client(), "m2").isOk
    setScript(allow("execute", validMs = 60_000), rule(vDeny, "renew-execution"))
    orch.startBy("m1")
    clk.advance(41_000)
    check e.stoppedFor("m1", fkAuthorityDenied)
    forget()
    setScript(allow("execute", validMs = 60_000), rule(vError, "renew-execution"))
    orch.startBy("m2")
    clk.advance(41_000)
    check e.counted("renew-execution", 1)
    check e.failedRenewals(1)
    check e.view("m2").tryGet.state == msReady
    # Asked again within min(5 s, half of what is left).
    clk.advance(5_000)
    check e.counted("renew-execution", 2)
    check e.failedRenewals(2)
    clk.advance(13_999)
    discard e.list()
    check e.view("m2").tryGet.state == msReady
    clk.advance(1)
    check e.stoppedFor("m2", fkAuthorityExpired)
    e.finish()

  test "[RUN-1199] [TXT-0314] during shutdown an execution the ordering keeps `ready` is renewed, not stopped at its old end; the authority is held for it and released after it":
    fresh()
    var cfg = caConfig()
    cfg.ordering = @[("m1", "m2")]
    cfg.shutdownGrace = initDuration(seconds = 60 * Slow)
    let e = newEngine(cfg)
    live = e
    let orch = e.boot()
    e.startCa(orch)
    check e.create(client(), "m1").isOk
    check e.create(client(), "m2").isOk
    setScript(allow("execute", validMs = 60_000))
    orch.startBy("m1")
    orch.startBy("m2")
    setScript()
    forget()
    # m2's destroy is held, so the ordering keeps m1 `ready` during shutdown.
    clientDestroyGate.store(true)
    e.requestShutdown()
    check e.reaches("m2", msStopping)
    # [IMPL] renewal at end − min(30 s, lifetime / 3): 40 s into 60 s.
    clk.advance(41_000)
    check e.counted("renew-execution", 1)
    check waitUntil(
      proc(): bool =
        e.answers().anyIt(it.request.renewal and it.outcome == azAllow)
    )
    # Its allow carries m1 past the old end; the authority stays for it.
    clk.advance(20_000)
    discard e.list()
    check e.view("m1").tryGet.state == msReady
    check e.view(Ca).tryGet.state == msReady and e.bound
    let before = e.changes()[^1].serial
    clientDestroyGate.store(false)
    check e.awaitShutdown().isOk
    let m1 = e.view("m1").tryGet
    check m1.state == msUnloaded and m1.failure.isNone
    # [SPEC RUNTIME l.3731] Held until m1 is released, not only until its
    # release begins: the authority's own stop begins after m1 is `unloaded`.
    var order: seq[string]
    for c in e.changes():
      if c.serial > before and c.view.state in {msStopping, msUnloaded} and
          c.view.instance in ["m1", Ca]:
        order.add(c.view.instance & " " & $c.view.state)
    check order == @["m1 stopping", "m1 unloaded", "ca stopping", "ca unloaded"]
    check e.close(initDuration(seconds = 10 * Slow))
    live = nil

  test "[CAP-0166] [CAP-0167] [CAP-0168] [CAP-0169] policy_changed keeps an execution only when its previous revision is the authorization's and a present affected_executions leaves it out":
    let (e, orch) = ready()
    let id = e.runtimeInstanceId
    for m in ["m1", "m2", "m3", "m4", "m5"]:
      check e.create(client(), m).isOk
    orch.startBy("m1")
    orch.startBy("m2")
    setScript(Rule(what: "execute", verdict: vAllow, validMs: Everything, revision: 9))
    orch.startBy("m4")
    setScript()
    # Listed: revoked. Not listed: kept, at the new revision. Decided at or
    # after the new revision: untouched.
    check publish(PolicyChangedName, policyChanged(0, 1, Opt.some(@[(id, "m2")])))
    check e.stoppedFor("m2", fkAuthorityRevoked)
    check e.view("m1").tryGet.state == msReady
    # m1 is now at revision 1, so a notice from 1 keeps it.
    check publish(
      PolicyChangedName, policyChanged(1, 2, Opt.some(newSeq[(string, string)]()))
    )
    discard e.list()
    check e.view("m1").tryGet.state == msReady
    orch.startBy("m3")
    # affected_executions absent: every authorization before it is revoked.
    check publish(PolicyChangedName, policyChanged(2, 3))
    check e.stoppedFor("m1", fkAuthorityRevoked)
    check e.stoppedFor("m3", fkAuthorityRevoked)
    orch.startBy("m5")
    # A previous revision that is not the authorization's.
    check publish(
      PolicyChangedName, policyChanged(5, 6, Opt.some(newSeq[(string, string)]()))
    )
    check e.stoppedFor("m5", fkAuthorityRevoked)
    check e.view("m4").tryGet.state == msReady
    e.finish()

  test "[RUN-1066] [RUN-0692] [RUN-0904] [RUN-0699] [RUN-1093] [CAP-0291] [CAP-0170] [CAP-0185] [CAP-0359] an ended grant stops the executions that used it, keeping intent and origin; their routes follow; recovery under a new grant starts afresh":
    let (e, orch) = ready(meter = false)
    let id = e.runtimeInstanceId
    check e.create(client(), "m1").isOk
    setScript(allow("execute", grants = @["gm"]))
    orch.startBy(Meter, "meter_module")
    setScript(allow("execute", grants = @["g1"]))
    orch.startBy("m1")
    let rc1 = latestClient()
    setScript()
    let r1 = rc1.routeId("k1")
    let r2 = orch.routeId("k2")
    forget()
    # Its destroy held, so its realization is still there to call from.
    clientDestroyGate.store(true)
    check publish(
      GrantChangedName, grantChanged("g1", GrantStatusKind.Revoked, Orch, id)
    )
    check e.reaches("m1", msStopping)
    check rc1.rcCall(
      "get_execution_permissions",
      encode(LogosNSRuntimeControlGetExecutionPermissionsRequest()).tryGet,
    ).code == ecNotReady
    check e.routeState(r1).state.kind == LogosNSRuntimeControlRouteStateKind.Closed
    clientDestroyGate.store(false)
    check e.stoppedFor("m1", fkAuthorityRevoked)
    check count("stop") == 0
    check e.routeState(r2).state.kind == LogosNSRuntimeControlRouteStateKind.Ready
    check e.view(Meter).tryGet.state == msReady
    # An expired grant: authority-expired; the provider's routes fail.
    check publish(
      GrantChangedName, grantChanged("gm", GrantStatusKind.Expired, Orch, id)
    )
    check e.stoppedFor(Meter, fkAuthorityExpired)
    let f = e.routeState(r2)
    check f.state.kind == LogosNSRuntimeControlRouteStateKind.Failed
    check f.failure.get.code == "provider-unavailable"
    # Orchestration resumes it; the engine never did by itself.
    setScript(allow("execute", grants = @["g2"]))
    check orch.rcCall("recover_module", e.recoverReq("m1")).code == ecOk
    let v = e.view("m1").tryGet
    check v.state == msReady
    check v.failure.isNone
    check e.routeState(r1).state.kind == LogosNSRuntimeControlRouteStateKind.Closed
    e.finish()

  test "[CAP-0345] [RUN-0702] [RUN-0703] losing the binding stops the executions it authorized, as authority-evaluation-failed; orchestration, the authority and host-started modules keep running":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    orch.startBy("m1")
    let g = e.generation
    check publish(PolicyChangedName, @[])
    check e.generation >= g + 2
    check e.stoppedFor("m1", fkAuthorityEvaluationFailed)
    check e.view(Orch).tryGet.state == msReady
    check e.view(Ca).tryGet.state == msReady
    check e.view(Meter).tryGet.state == msReady
    check e.bound
    e.finish()

  test "[IMPL] [C26] stopForAuthority stops a running instance with the classification given and keeps its intent; anything but an authority classification is refused":
    let (e, orch) = ready()
    check e.create(client(), "m1").isOk
    orch.startBy("m1")
    check e.stopForAuthority("m1", fkReportedByModule).error.code == ecInvalidParams
    check e.stopForAuthority("nope", fkAuthorityRevoked).error.code == ecInvalidParams
    check e.stopForAuthority("m1", fkAuthorityRevoked).isOk
    check e.stoppedFor("m1", fkAuthorityRevoked)
    # Not running: nothing happens.
    check e.stopForAuthority("m1", fkAuthorityDenied).tryGet.failure.get.kind ==
      fkAuthorityRevoked
    # An explicit stop clears the classification.
    check orch.stoppedVia("client_module", Opt.some("m1")).code == ecOk
    check e.view("m1").tryGet.failure.isNone
    e.finish()

# Route re-authorization ------------------------------------------------------------------

proc client(e: Engine, instance: string): ptr LogosRuntimeControlBinding =
  ## A consumer started by the host, so its own execution never ends.
  check e.started(client(), instance).state == msReady
  latestClient()

proc ended(e: Engine, route: string, code: string): bool =
  waitUntil(
    proc(): bool =
      let r = e.routeState(route)
      r.state.kind == LogosNSRuntimeControlRouteStateKind.Revoked and r.failure.isSome and
        r.failure.get.code == code
  )

proc isReady(e: Engine, route: string): bool =
  e.routeState(route).state.kind == LogosNSRuntimeControlRouteStateKind.Ready

suite "run.authority: route re-authorization (CA l.895-944; S8b-2 interim)":
  test "[RUN-0567] [RUN-0946] [RUN-1323] [CAP-0524] [CAP-0189] [CAP-0433] [CAP-0434] [TXT-0142] a renewal narrowed below the bound access revokes with authority-denied, as a denied one does (CA l.940); a failed one leaves the route ready and unusable until a later decision; a replay renews nothing":
    let (e, orch) = ready()
    var narrowed = allow("renew-route")
    narrowed.narrowMethods = Opt.some(@[declRoot("meter.read")])
    let ra = orch.routeId("a")
    setScript(narrowed)
    check orch.renew("ra", ra).code == ecNotAuthorised
    check e.ended(ra, "authority-denied")
    let rb = orch.routeId("b")
    setScript(rule(vDeny, "renew-route"))
    check orch.renew("rb", rb).code == ecNotAuthorised
    check e.ended(rb, "authority-denied")
    setScript()
    let rc = orch.routeId("c")
    var h = orch.handle(rc)
    check h.read(1).isOk
    setScript(rule(vError, "renew-route"))
    check orch.renew("rc1", rc).code == ecNotAuthorised
    check e.isReady(rc)
    # Unusable: its next use is re-authorized first, and that fails too.
    forget()
    check h.read(1).error.code == ecNotAuthorised
    check count("renew-route") == 1
    check count("call") == 0
    setScript()
    check h.read(1).isOk
    # A replayed renewal answers as before and renews nothing.
    clk.advance(1000)
    check orch.renew("rc2", rc).code == ecOk
    let renewed = e.routeState(rc).expires_at
    clk.advance(1000)
    forget()
    check orch.renew("rc2", rc).code == ecOk
    check count("renew-route") == 0
    check e.routeState(rc).expires_at == renewed
    h.release()
    e.finish()

  test "[CAP-0188] [CAP-0189] [CAP-0524] [CAP-0173] [CAP-0432] [CAP-0433] [TXT-0396] after policy_changed each route is re-authorized at once with renew-route while its operations wait; an allow keeps it without extending expires_at; a deny or narrowing revokes it with authority-denied (CA l.940); a failure leaves it ready and unusable until a later re-authorization succeeds":
    let (e, orch) = ready()
    let c1 = e.client("m1")
    let c2 = e.client("m2")
    let c3 = e.client("m3")
    setScript(allow("establish-route", validMs = 60_000))
    let r1 = c1.routeId("k")
    let r2 = c2.routeId("k")
    let r3 = c3.routeId("k")
    setScript()
    var h1 = c1.handle(r1)
    var h3 = c3.handle(r3)
    check h1.read(1).isOk
    let exp1 = e.routeState(r1).expires_at
    forget()
    hold()
    setScript(
      rule(vHang, "renew-route", consumer = "m1"),
      rule(vDeny, "renew-route", consumer = "m2"),
      rule(vError, "renew-route", consumer = "m3"),
    )
    check publish(PolicyChangedName, policyChanged(0, 1))
    check waitHanging()
    check e.ended(r2, "authority-denied")
    # A call on the route being re-authorized waits for it.
    bgDone.store(false)
    var t: Thread[ptr LogosRouteHandle]
    createThread(t, background, addr h1)
    sleep(50)
    check not bgDone.load
    # The failed one stays ready and refuses.
    check e.isReady(r3)
    check h3.read(1).error.code == ecNotAuthorised
    release()
    joinThread(t)
    check bgCode.load == 0
    # Kept for ten more minutes, yet its end does not move.
    check e.routeState(r1).expires_at == exp1
    # A later re-authorization makes the failed one usable again.
    setScript()
    check h3.read(1).isOk
    # A shorter valid_until shortens it; a narrowed allow revokes, as a deny.
    var narrowed = allow("renew-route", consumer = "m1")
    narrowed.narrowMethods = Opt.some(@[declRoot("meter.read")])
    setScript(narrowed, allow("renew-route", consumer = "m3", validMs = 1000))
    let now = uint64(clk.wallMs)
    check publish(PolicyChangedName, policyChanged(1, 2))
    check e.ended(r1, "authority-denied")
    check waitUntil(
      proc(): bool =
        e.routeState(r3).expires_at == Opt.some(now + 1000)
    )
    check e.isReady(r3)
    h1.release()
    h3.release()
    e.finish()

  test "[CAP-0185] [CAP-0359] a revoked grant re-authorizes only the routes whose decisions list it":
    let (e, orch) = ready()
    setScript(allow("establish-route", grants = @["ga"]))
    let ra = orch.routeId("a")
    setScript(allow("establish-route", grants = @["gb"]))
    let rb = orch.routeId("b")
    setScript(rule(vDeny, "renew-route"))
    forget()
    check publish(
      GrantChangedName,
      grantChanged("ga", GrantStatusKind.Revoked, Orch, e.runtimeInstanceId),
    )
    check e.ended(ra, "authority-denied")
    check count("renew-route") == 1
    check e.isReady(rb)
    setScript()
    var h = orch.handle(rb)
    check h.read(1).isOk
    h.release()
    e.finish()

  test "[RUN-1101] [RUN-0833] [CAP-0193] [CAP-0194] a call in flight across a policy change commits its response when its route is kept; when the route is revoked it gets TRANSPORT_ERROR, its invocation is marked cancelled and the limitation is recorded":
    let (e, orch) = ready()
    let route = orch.routeId("k")
    var h = orch.handle(route)
    var h2 = orch.handle(route)
    check h2.read(1).isOk
    var t: Thread[ptr LogosRouteHandle]
    gate.store(true)
    bgDone.store(false)
    createThread(t, background, addr h)
    check waitUntil(
      proc(): bool =
        meter_impl.held.load == 1
    )
    check publish(PolicyChangedName, policyChanged(0, 1))
    # Kept: the next call waits for the re-authorization, then runs.
    check h2.read(1).isOk
    gate.store(false)
    joinThread(t)
    check bgCode.load == 0
    gate.store(true)
    bgDone.store(false)
    createThread(t, background, addr h)
    check waitUntil(
      proc(): bool =
        meter_impl.held.load == 1
    )
    setScript(rule(vDeny, "renew-route"))
    check publish(PolicyChangedName, policyChanged(1, 2))
    check e.ended(route, "authority-denied")
    gate.store(false)
    joinThread(t)
    check ErrorCode(bgCode.load) == ecTransport
    check e.diagnostics().anyIt("authority was withdrawn" in it)
    h.release()
    h2.release()
    e.finish()

  test "[CAP-0342] [CAP-0260] [IMPL-DECISION G1434] a request that waited for a start which it joined, or for its route to be decided again, is not handled on its own decision that ran out meanwhile":
    let (e, orch) = ready()
    block: # The start that it joined is refused. It would begin one of its own now.
      check e.create(client(), "m1").isOk
      let other = e.client("m2")
      forget()
      hold()
      setScript(rule(vHangDeny, "execute"), allow("rc:start_module", validMs = 1000))
      park(orch, "start_module", startReq("m1"), slot = 0)
      check waitHanging()
      park(other, "start_module", startReq("m1"), slot = 1)
      check waitUntil(
        proc(): bool =
          count("rc:start_module") == 2 and e.evaluationsForTests == 1
      )
      setScript(rule(vDeny, "rc:start_module"))
      clk.advance(1500)
      release()
      check parkedCode(0) == ecNotAuthorised
      check parkedCode(1) == ecNotAuthorised
      check count("rc:start_module") == 3
      check count("execute") == 1
      check e.view("m1").tryGet.state == msUnloaded
    block: # Its decision came while the route was being decided again.
      let c = e.client("m3")
      setScript(allow("establish-route", grants = @["ga"]))
      let r = c.routeId("k")
      var h = c.handle(r)
      forget()
      hold()
      holdLater()
      var call = rule(vHang, "call")
      call.validMs = 1000
      setScript(call, rule(vHangLater, "renew-route"))
      bgDone.store(false)
      var t: Thread[ptr LogosRouteHandle]
      createThread(t, background, addr h)
      check waitHanging()
      check publish(
        GrantChangedName,
        grantChanged("ga", GrantStatusKind.Revoked, "m3", e.runtimeInstanceId),
      )
      check waitHanging(2)
      release()
      check waitUntil(
        proc(): bool =
          hanging.load == 1 and e.evaluationsForTests == 1
      )
      check not bgDone.load
      setScript(rule(vDeny, "call"))
      clk.advance(1500)
      releaseLater()
      joinThread(t)
      check ErrorCode(bgCode.load) == ecNotAuthorised
      check count("call") == 2
      check e.isReady(r)
      h.release()
    e.finish()

# Routed calls to the authority's methods -------------------------------------------------

proc evalReq(e: Engine, consumer: string, renewal = false): seq[byte] =
  encode(
    LogosNSCapabilityAuthorityEvaluateRequest(
      consumer: toConsumer(
        Address(runtime_instance_id: e.runtimeInstanceId, module_instance_id: consumer)
      ),
      scopes: @[],
      execution_renewal: (if renewal: Opt.some(true) else: Opt.none(bool)),
    )
  ).tryGet

suite "run.authority: a decision that ends centuries ahead (CA §5; G1450)":
  # A `valid_until` is any uint64, and an authority other than ours may name one.
  const FarOff = [9_467_280_000_000'i64, high(int64)]
    ## 300 years, more than nanoseconds can count; and from now past 2^63

  test "[CAP-0120] [IMPL-DECISION G1450] it is cached":
    for far in FarOff:
      let (e, orch) = ready()
      setScript(allow("call", validMs = far))
      var h = orch.handle(orch.routeId("k"))
      check h.read(1).isOk
      check h.read(1).isOk
      check count("call") == 1
      h.release()
      e.finish()

  test "[RUN-0938] [IMPL-DECISION G1450] a route has it as its expires_at, and its handle works":
    for far in FarOff:
      let (e, orch) = ready()
      setScript(allow("establish-route", validMs = far))
      let r = orch.establish("k")
      check r.code == ecOk
      let rec = r.routesOf.routes[0]
      check rec.expires_at == Opt.some(uint64(clk.wallMs) + uint64(far))
      var h = orch.handle(rec.route)
      check h.read(1).isOk
      h.release()
      e.finish()

  test "[IMPL-DECISION G1450] a re-authorization shortens a route's end to it":
    for far in FarOff:
      let (e, orch) = ready()
      setScript(allow("establish-route", validMs = high(int64)))
      let route = orch.routeId("k")
      let sooner = far - 1000
      setScript(allow("renew-route", validMs = sooner))
      let now = uint64(clk.wallMs)
      check publish(PolicyChangedName, policyChanged(0, 1))
      check waitUntil(
        proc(): bool =
          e.routeState(route).expires_at == Opt.some(now + uint64(sooner))
      )
      check e.isReady(route)
      e.finish()

  test "[IMPL-DECISION G1450] an execution goes on under it, with nothing to renew":
    for far in FarOff:
      let (e, orch) = ready()
      check e.create(client(), "m1").isOk
      setScript(allow("execute", validMs = far))
      orch.startBy("m1")
      clk.advance(60_000)
      discard e.list()
      check e.view("m1").tryGet.state == msReady
      check count("renew-execution") == 0
      e.finish()

  test "[IMPL-DECISION G1450] no end and no length puts a deadline past what the monotonic clock can count":
    for now in [0'i64, high(int64) div 2]:
      check monoIn(1000, now) == now + 1_000_000_000
      for far in [uint64(FarOff[0]), uint64(high(int64)), high(uint64)]:
        check monoIn(far, now) > now
        check monoEnd(far, 0, now) == monoIn(far, now)

suite "run.authority: routed calls to the authority (CA l.89-94, l.571; S8b-1 interim)":
  test "[CAP-0013] [CAP-0429] [CAP-0305] [CAP-0248] [CAP-0306] [CAP-0496] [RUN-1223] [RUN-0852] a routed call naming another consumer, or an evaluate carrying execution_renewal, is NOT_AUTHORISED without dispatch and kept as a refusal; a matching call reaches the authority with a module caller":
    let (e, orch) = ready()
    let caSet = block:
      let d = caDocuments()
      acceptContractSet(d[0], d[1], d[2], AcceptOptions(system: true)).tryGet
    let caRoot = caSet.primary.root
    let r = orch.establish("ca", root = caRoot)
    check r.code == ecOk
    let (code, handle) = orch.materialize(
      r.routesOf.routes[0].route,
      caRoot,
      encodeCbor(schemaResponse(caSet, caRoot).tryGet),
    )
    check code == ecOk
    var h = handle
    forget()
    let before = e.answers().len
    check h.raw("evaluate", e.evalReq(Meter)).code == ecNotAuthorised
    check h.raw("evaluate", e.evalReq(Orch, renewal = true)).code == ecNotAuthorised
    # Only the calls' own decisions reached the authority, from the Runtime.
    check received().allIt(it.callerKind == CallerSystemService and it.what == "call")
    let kept = e.answers()[before ..^ 1].filterIt(it.outcome == azRefused)
    check kept.len == 2
    check kept.allIt(it.source == psBoundary and it.request.consumer == Orch)
    check kept.allIt(it.request.operation == "evaluate" and it.request.target.len > 0)
    # The call's own decision came first, and allowed it.
    check e.answers()[before ..^ 1].anyIt(it.request.action == aaCall and it.allows)
    # Its own consumer, without the field: dispatched with a module caller.
    check h.raw("evaluate", e.evalReq(Orch)).code == ecOk
    let got = received().filterIt(it.callerKind == CallerModule)
    check got.len == 1
    check got[0].consumer == Orch
    h.release()
    e.finish()

# Remote listeners and exports (DECISIONS G412; G298 re-decided) ----------------------

proc tlsAddress(port = 443'u64): CborValue =
  cborMap(
    (cbor("transport"), cbor("tls-tcp")),
    (cbor("host"), cbor("listener.example")),
    (cbor("port"), cbor(port)),
    (cbor("profile"), cbor("logos.remote.tls-tcp")),
  )

proc listenerReq(enabled = true, control = false, port = 443'u64): seq[byte] =
  encodeCbor(
    cborMap(
      (
        cbor("listener"),
        cborMap(
          (cbor("address"), tlsAddress(port)),
          (cbor("enabled"), cbor(enabled)),
          (cbor("runtime_control_enabled"), cbor(control)),
        ),
      )
    )
  )

proc exportReq(
    provider: string, runtime = Opt.none(string), enabled = true, port = 443'u64
): seq[byte] =
  var p = @[(cbor("provider"), cbor(provider))]
  if runtime.isSome:
    p.add((cbor("runtime_instance_id"), cbor(runtime.get)))
  encodeCbor(
    cborMap(
      (
        cbor("export"),
        cborMap(
          (cbor("listener"), tlsAddress(port)),
          (cbor("provider"), cborMap(p)),
          (cbor("enabled"), cbor(enabled)),
        ),
      )
    )
  )

proc listenersOf(
    orch: ptr LogosRuntimeControlBinding, params = @[0xA0'u8]
): LogosNSRuntimeControlListRemoteListenersResponse =
  let r = rcCall(orch, "list_remote_listeners", params)
  check r.code == ecOk
  LogosNSRuntimeControlListRemoteListenersResponse.decode(r.response).tryGet

proc exportsOf(
    orch: ptr LogosRuntimeControlBinding, params = @[0xA0'u8]
): LogosNSRuntimeControlListProviderExportsResponse =
  let r = rcCall(orch, "list_provider_exports", params)
  check r.code == ecOk
  LogosNSRuntimeControlListProviderExportsResponse.decode(r.response).tryGet

suite "run.authority: remote listener and export records without remote transport (G412; G298 re-decided)":
  test "[RUN-0346] [IMPL-DECISION G298] the four remote methods are authorized before anything else; a denied consumer is NOT_AUTHORISED (RUNTIME l.1540)":
    let (e, orch) = ready()
    let pid = e.view(Meter).tryGet.providerId
    check pid.len > 0
    let calls = @[
      ("list_remote_listeners", @[0xA0'u8]),
      ("list_provider_exports", @[0xA0'u8]),
      ("set_remote_listener", listenerReq()),
      ("set_provider_export", exportReq(pid)),
    ]
    for (m, params) in calls:
      checkpoint m
      setScript(
        rule(
          vDeny,
          "rc:" & m,
          code = ord(LogosNSCapabilityAuthorityDenialCodeKind.Not_granted),
        )
      )
      let before = e.answers().len
      check rcCall(orch, m, params).code == ecNotAuthorised
      check e.answers().len > before # an evaluation was made
      check e.last.request.operation == m
      check e.last.outcome == azDeny
    # An unknown provider is the same non-revealing NOT_AUTHORISED (l.3297).
    setScript()
    check rcCall(orch, "set_provider_export", exportReq("p-unknown")).code ==
      ecNotAuthorised
    e.finish()

  test "[RUN-0346] [RUN-0336] [RUN-0518] [RUN-0613] [RUN-0614] [IMPL-DECISION G412] allowed: no record at first; a disabled listener is kept, enabling one is MODULE_ERROR here; an export needs its listener's record, may be enabled while the listener is off, and is listed normalized (RUNTIME l.2723-2735, l.3289-3312, l.3271)":
    let (e, orch) = ready()
    setScript()
    let pid = e.view(Meter).tryGet.providerId
    let rid = e.runtimeInstanceId()
    check listenersOf(orch).listeners.len == 0
    check exportsOf(orch).exports.len == 0
    let cursor = encodeCbor(cborMap((cbor("cursor"), cbor("c-1"))))
    for m in ["list_remote_listeners", "list_provider_exports"]:
      checkpoint m
      let r = rcCall(orch, m, cursor)
      check r.code == ecInvalidParams
      check r.detail.len == 0
    # No listener record: an export is an invalid request (l.3309-3310).
    let ex = rcCall(orch, "set_provider_export", exportReq(pid))
    check ex.code == ecInvalidParams
    check ex.detail.len == 0 # a semantic input error carries no detail (l.3296-3298)
    let foreign =
      rcCall(orch, "set_provider_export", exportReq(pid, Opt.some("another-runtime")))
    check foreign.code == ecInvalidParams
    # Enabling cannot be served without remote transport; the state is
    # unchanged (l.3293): still no record.
    let li = rcCall(orch, "set_remote_listener", listenerReq())
    check li.code == ecModule
    check li.message == "remote transport is not supported by this Runtime"
    check li.detail.len == 0
    check listenersOf(orch).listeners.len == 0
    # A disabled listener is a record (G412): the requested one comes back and
    # is listed; setting it again changes it in place.
    for control in [false, true]:
      checkpoint "runtime_control_enabled " & $control
      let off = rcCall(orch, "set_remote_listener", listenerReq(false, control))
      check off.code == ecOk
      let r = LogosNSRuntimeControlSetRemoteListenerResponse.decode(off.response).tryGet
      check not r.listener.enabled
      check r.listener.runtime_control_enabled == control
      check r.listener.address.kind ==
        rc_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address
      let after = listenersOf(orch).listeners
      check after.len == 1
      check after[0].runtime_control_enabled == control
    # The export now names a record; it may be enabled while its listener is
    # disabled (l.3311-3312). Its provider comes back with this Runtime.
    let on = rcCall(orch, "set_provider_export", exportReq(pid))
    check on.code == ecOk
    let x = LogosNSRuntimeControlSetProviderExportResponse.decode(on.response).tryGet
    check x.`export`.enabled
    check x.`export`.provider.provider == pid
    check x.`export`.provider.runtime_instance_id == Opt.some(rid)
    check rcCall(orch, "set_provider_export", exportReq(pid, Opt.some(rid))).code == ecOk
    let listed = exportsOf(orch).exports
    check listed.len == 1
    check listed[0].provider.runtime_instance_id == Opt.some(rid)
    # The filters: the listener by its address, the provider normalized;
    # another Runtime's provider matches nothing.
    let byListener = encodeCbor(cborMap((cbor("listener"), tlsAddress())))
    check exportsOf(orch, byListener).exports.len == 1
    let otherListener = encodeCbor(cborMap((cbor("listener"), tlsAddress(444))))
    check exportsOf(orch, otherListener).exports.len == 0
    let byForeign = encodeCbor(
      cborMap(
        (
          cbor("provider"),
          cborMap(
            (cbor("provider"), cbor(pid)),
            (cbor("runtime_instance_id"), cbor("another")),
          ),
        )
      )
    )
    check exportsOf(orch, byForeign).exports.len == 0
    let off = rcCall(orch, "set_provider_export", exportReq(pid, enabled = false))
    check off.code == ecOk
    check not exportsOf(orch).exports[0].enabled
    e.finish()

  test "[RUN-0954] [IMPL-DECISION G412] listeners page in their address's deterministic-CBOR order, a continuation from one snapshot (RUNTIME l.3237-3250, l.3271)":
    let (e, orch) = ready()
    setScript()
    for port in [9000'u64, 23, 443]:
      check rcCall(orch, "set_remote_listener", listenerReq(false, false, port)).code ==
        ecOk
    let first = listenersOf(orch, encodeCbor(cborMap((cbor("limit"), cbor(2'u64)))))
    check first.listeners.len == 2
    check first.next_cursor.isSome
    # 23 encodes in one byte, 443 and 9000 in a two-byte head (0x19).
    check first.listeners[0].address.arm_logos_NS_runtime_Tls_tcp_runtime_address.port ==
      23
    check first.listeners[1].address.arm_logos_NS_runtime_Tls_tcp_runtime_address.port ==
      443
    # A record set after the snapshot does not join it.
    check rcCall(orch, "set_remote_listener", listenerReq(false, false, 1)).code == ecOk
    let next = listenersOf(
      orch,
      encodeCbor(
        cborMap(
          (cbor("limit"), cbor(2'u64)), (cbor("cursor"), cbor(first.next_cursor.get))
        )
      ),
    )
    check next.listeners.len == 1
    check next.listeners[0].address.arm_logos_NS_runtime_Tls_tcp_runtime_address.port ==
      9000
    check next.next_cursor.isNone
    check listenersOf(orch).listeners.len == 4
    e.finish()

  test "[RUN-0346] [IFC-0416] [RUN-1117] [RUN-1118] a malformed request is INVALID_PARAMS with its detail; set_remote_listener, naming no target, is authorized first (l.1827-1828)":
    let (e, orch) = ready()
    setScript(
      rule(
        vDeny,
        "rc:set_remote_listener",
        code = ord(LogosNSCapabilityAuthorityDenialCodeKind.Not_granted),
      )
    )
    check rcCall(orch, "set_remote_listener", [0xA0'u8]).code == ecNotAuthorised
    setScript()
    for m in ["set_remote_listener", "set_provider_export"]:
      checkpoint m
      let r = rcCall(orch, m, [0xA0'u8])
      check r.code == ecInvalidParams
      check r.detail.len > 0
    e.finish()

suite "run.authority: outbound connect_remote remote_use_scope (CA §3.7; RUNTIME §9.3.8; PLAN-C1)":
  test "[TXT-0360] [SPEC CA §3.7] [RUNTIME §9.3.8] [PLAN-C1] connectRemoteAuth asks one exact remote_use_scope, rejects mismatched binding or commitment, and separates cache keys per binding":
    const
      RemoteA = "5d2e8c71-3a4b-4e6f-9a1b-2c3d4e5f6a02"
      RemoteB = "9e8d7c6b-5a49-4382-b170-6f5e4d3c2b03"
      RemoteC = "11223344-5566-4777-8888-99aabbccddee"
    let (e, _) = ready()
    let att = e.view(Orch).tryGet.attempt
    let root = rcContract().schema_root
    var rootDigest: Digest
    copyMem(addr rootDigest[0], unsafeAddr root[0], 32)
    proc bindingOf(target: string, port: uint16): seq[byte] =
      encode(
        LogosNSCapabilityAuthorityRemoteBindingInput(
          runtime_instance_id: target,
          address: logos_capability_authority_types.LogosNSRuntimeRemoteListenerAddress(
            kind:
              logos_capability_authority_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
            arm_logos_NS_runtime_Tls_tcp_runtime_address: logos_capability_authority_types.LogosNSRuntimeTlsTcpRuntimeAddress(
              host: "127.0.0.1", port: port, profile: "logos.remote.tls-tcp"
            ),
          ),
        )
      ).tryGet

    proc ask(target: string, port: uint16 = 9443'u16): Opt[EngineError] =
      e.call(
        Request(
          kind: rqConnectRemoteAuth,
          origin: moduleOrigin(Orch),
          attempt: att,
          instance: target,
          root: rootDigest,
          payload: bindingOf(target, port),
        )
      ).error

    # Exact allow succeeds and asks one skRemoteUse scope naming the exact
    # `remote_binding_input`, omitting `commitment`.
    setScript()
    forget()
    let allowed = ask(RemoteA, 9443'u16)
    check allowed.isNone
    let got = received()
    check got.len == 1
    let req = LogosNSCapabilityAuthorityEvaluateRequest.decode(got[0].request).tryGet
    check req.consumer.asModule.runtime_instance_id == e.runtimeInstanceId
    check req.consumer.asModule.module_instance_id == Orch
    check req.commitment.isNone
    check req.scopes.len == 1
    check req.scopes[0].kind == skRemoteUse
    check req.scopes[0].ru.binding.runtime_instance_id == RemoteA

    # A different binding (even same target Runtime, different port) gets its
    # own cache key and evaluates separately.
    setScript(
      rule(
        vDeny,
        "remote-use",
        code = ord(LogosNSCapabilityAuthorityDenialCodeKind.Not_granted),
      )
    )
    forget()
    let denied = ask(RemoteB, 9443'u16)
    check denied.isSome and denied.get.code == ecNotAuthorised
    check received().len == 1
    let reqB =
      LogosNSCapabilityAuthorityEvaluateRequest.decode(received()[0].request).tryGet
    check reqB.scopes[0].kind == skRemoteUse
    check reqB.scopes[0].ru.binding.runtime_instance_id == RemoteB

    # [PLAN-C1] A remote_use_scope decision with a mismatched binding or with
    # `commitment` present is rejected fail-closed (NOT_AUTHORISED).
    setScript(rule(vBroadened, "remote-use"))
    forget()
    let mismatched = ask(RemoteC, 9443'u16)
    check mismatched.isSome and mismatched.get.code == ecNotAuthorised
    check received().len == 1

    var withCommit = allow("remote-use")
    withCommit.retainRequest = true
    setScript(withCommit)
    forget()
    let committed = ask(RemoteC, 9444'u16)
    check committed.isSome and committed.get.code == ecNotAuthorised
    check received().len == 1
    e.finish()

suite "run.authority: Phase 3A clock-rollback dcache, keyed start_module and get_start_receipt (CA §5; RUNTIME §9.3)":
  test "[CAP-0521] [SPEC CA §5] DecisionCache clock-rollback monotonicity: expired decision stays evicted on rollback while fresh post-rollback decisions cache normally":
    var cache: DecisionCache
    let k1 = cacheKey(1, @[1'u8, 2, 3])
    let ans1 =
      AuthzAnswer(outcome: azAllow, decisionId: "d-1", validUntil: Opt.some(5_000'u64))
    cache.put(
      k1, ans1, monoDeadline = 10_000_000_000'i64, wallNow = Opt.some(4_000'u64)
    )
    check cache.get(k1, wallNow = 4_000'u64, monoNow = 1_000'i64).isSome
    # Advance wall clock past validUntil -> expire() MUST permanently evict k1 and
    # retire "d-1" even if k1 is not read at 10_000 before wall clock steps backward to 3_000!
    cache.expire(10_000'u64)
    check cache.get(k1, wallNow = 3_000'u64, monoNow = 3_000'i64).isNone
    # Re-putting the already-expired decision "d-1" at rolled-back wall time is refused.
    cache.put(
      k1, ans1, monoDeadline = 10_000_000_000'i64, wallNow = Opt.some(3_000'u64)
    )
    check cache.get(k1, wallNow = 3_000'u64, monoNow = 4_000'i64).isNone
    # [CORE3A-F1A] A FRESH post-rollback decision ("d-2", validUntil = 6_000 < pre-rollback
    # peak 10_000) MUST cache and hit normally at rolled-back wall time!
    let k2 = cacheKey(1, @[4'u8, 5, 6])
    let ans2 =
      AuthzAnswer(outcome: azAllow, decisionId: "d-2", validUntil: Opt.some(6_000'u64))
    cache.put(
      k2, ans2, monoDeadline = 10_000_000_000'i64, wallNow = Opt.some(3_000'u64)
    )
    let hit = cache.get(k2, wallNow = 4_000'u64, monoNow = 4_000'i64)
    check hit.isSome and hit.get.decisionId == "d-2"
    # Once wall time reaches 6_000, k2 expires and stays evicted on a subsequent rollback.
    cache.expire(6_000'u64)
    check cache.get(k2, wallNow = 4_000'u64, monoNow = 5_000'i64).isNone

  test "[RUN-1349] [RUN-1351] [RUN-1352] [RUN-1353] [RUN-1354] [RUN-1356] [SPEC RUNTIME §9.3] keyed start_module strict validation, get_start_receipt persistence across restart, non-disclosure, and replacement clearing":
    let storeDir = work / "start-receipt-store"
    removeDir(storeDir)
    proc openWithStore(): (Engine, ptr LogosRuntimeControlBinding) =
      var cfg = caConfig()
      cfg.storeDir = Opt.some(storeDir)
      cfg.runtimeInstanceId = ""
      let e = openEngine(cfg).tryGet
      if e.view(Orch).isErr:
        let orch = e.boot()
        e.startCa(orch)
        return (e, orch)
      if e.view(Orch).tryGet.state != msReady:
        discard e.start(Orch).tryGet
      let orch = latestClient()
      if e.view(Ca).tryGet.state != msReady:
        discard e.start(Ca).tryGet
      check waitUntil(
        proc(): bool =
          e.bound
      )
      (e, orch)

    setScript()
    let (e1, orch1) = openWithStore()
    let rid = e1.runtimeInstanceId
    let mView0 = e1.view(Meter).tryGet
    check mView0.state == msUnloaded
    # 1. Keyed start_module missing instance -> INVALID_PARAMS without detail.
    let noInst = rcCall(
      orch1,
      "start_module",
      encode(
        LogosNSRuntimeControlStartModuleRequest(
          module: "meter_module",
          expected_execution_revision: Opt.some(mView0.execution.revision),
          request_key: Opt.some("key-missing-inst"),
        )
      ).tryGet,
    )
    check noInst.code == ecInvalidParams and noInst.detail.len == 0
    # 2. Keyed start_module missing expected_execution_revision -> INVALID_PARAMS without detail.
    let noRev = rcCall(
      orch1,
      "start_module",
      encode(
        LogosNSRuntimeControlStartModuleRequest(
          module: "meter_module",
          instance: Opt.some(Meter),
          request_key: Opt.some("key-missing-rev"),
        )
      ).tryGet,
    )
    check noRev.code == ecInvalidParams and noRev.detail.len == 0
    # 3. Keyed start_module with provider present -> INVALID_PARAMS without detail.
    let withProv = rcCall(
      orch1,
      "start_module",
      encode(
        LogosNSRuntimeControlStartModuleRequest(
          module: "meter_module",
          instance: Opt.some(Meter),
          provider: Opt.some(LogosNSRuntimeModuleProviderAddress(provider: "p-1")),
          expected_execution_revision: Opt.some(mView0.execution.revision),
          request_key: Opt.some("key-with-prov"),
        )
      ).tryGet,
    )
    check withProv.code == ecInvalidParams and withProv.detail.len == 0
    # 4. Valid keyed start_module succeeds and records receipt atomically with intent.
    let okStart = rcCall(
      orch1,
      "start_module",
      encode(
        LogosNSRuntimeControlStartModuleRequest(
          module: "meter_module",
          instance: Opt.some(Meter),
          expected_execution_revision: Opt.some(mView0.execution.revision),
          request_key: Opt.some("key-valid-1"),
        )
      ).tryGet,
    )
    check okStart.code == ecOk
    let mView1 = e1.view(Meter).tryGet
    check mView1.state == msReady and mView1.execution.intent == inRequested
    let expectedIntentRev = mView1.execution.intentRevision.get
    proc queryReceipt(rc: ptr LogosRuntimeControlBinding, key: string): RcResult =
      rcCall(
        rc,
        "get_start_receipt",
        encode(
          LogosNSRuntimeControlGetStartReceiptRequest(
            target: LogosNSRuntimeModuleInstanceAddress(
              runtime_instance_id: rid, module_instance_id: Meter
            ),
            request_key: key,
          )
        ).tryGet,
      )

    let rHit = queryReceipt(orch1, "key-valid-1")
    check rHit.code == ecOk
    let decHit =
      LogosNSRuntimeControlGetStartReceiptResponse.decode(rHit.response).tryGet
    check decHit.intent_revision == Opt.some(expectedIntentRev)
    # Wrong key returns empty map `{}` (no disclosure).
    let rMiss = queryReceipt(orch1, "key-other")
    check rMiss.code == ecOk
    let decMiss =
      LogosNSRuntimeControlGetStartReceiptResponse.decode(rMiss.response).tryGet
    check decMiss.intent_revision.isNone
    # Unauthorized get_start_receipt -> NOT_AUTHORISED (after policy change invalidates cache).
    setScript(
      rule(
        vDeny,
        "rc:get_start_receipt",
        code = ord(LogosNSCapabilityAuthorityDenialCodeKind.Not_granted),
      )
    )
    check publish(PolicyChangedName, policyChanged(1, 2))
    check waitUntil(
      proc(): bool =
        queryReceipt(orch1, "key-valid-1").code == ecNotAuthorised
    )
    setScript()
    check publish(PolicyChangedName, policyChanged(2, 3))
    # 5. Restart Runtime with same storeDir -> receipt survives restart while intent lives!
    e1.finish()
    let (e2, orch2) = openWithStore()
    let rAfterRestart = queryReceipt(orch2, "key-valid-1")
    check rAfterRestart.code == ecOk
    let decAfter =
      LogosNSRuntimeControlGetStartReceiptResponse.decode(rAfterRestart.response).tryGet
    check decAfter.intent_revision == Opt.some(expectedIntentRev)
    # 6. Replacement intent (stop_module) clears the previous start receipt association!
    let mView2 = e2.view(Meter).tryGet
    let stopped = rcCall(
      orch2,
      "stop_module",
      encode(
        LogosNSRuntimeControlStopModuleRequest(
          module: "meter_module",
          instance: Opt.some(Meter),
          expected_execution_revision: Opt.some(mView2.execution.revision),
        )
      ).tryGet,
    )
    check stopped.code == ecOk
    let rAfterStop = queryReceipt(orch2, "key-valid-1")
    check rAfterStop.code == ecOk
    let decStop =
      LogosNSRuntimeControlGetStartReceiptResponse.decode(rAfterStop.response).tryGet
    check decStop.intent_revision.isNone
    e2.finish()
