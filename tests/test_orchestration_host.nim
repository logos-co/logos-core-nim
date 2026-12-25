## The reference orchestration module through the Host Embedding API
## (DECISIONS I94, part 4b-5b): a host configuration names an `lcn_orchestrator`
## instance as the orchestration instance, with the module's declaration
## (`orchestratorDeclaration()`) and, when a case provisions one, its value
## (`encodeSettings`), and registers the bindings `lcn_orchestrator` and
## `flaky` (`tests/kit/flaky_impl.nim`). Runtimes keep `store_dir` and
## `state_root`, so a case restarts a Runtime on the same directories. An
## unclean end is a stored snapshot that still shows instances `ready`, as
## `test_persist` writes it (G193).
##
## The preparation cases (Tier 5 wave 3 step W3-S; G562-G565) add `stopper`
## instances (`logos_core/testing/kit/stopper_impl.nim`, direct) and, where a case says, a
## `meter` in a Module Host, and call P7 as a deployment's requester would.
##
## Cases with an external authority use the library's own Capability
## Authority with a policy that lets the orchestration module observe and
## start the flaky instances; it starts the authority itself under the derived
## rules (RUNTIME l.1553-1556, l.1590-1596).

import std/[atomics, locks, monotimes, os, strutils, tables, times, typedthreads]
import unittest2
import logos_sdk_common/testing/[hosttools, repopaths]
from ../src/logos_core/directstatic import DirectStaticOnly
import ./support/requirelog
import ../src/logos_core/runtime/[engine, host, store]
import ../src/logos_core/runtime/host_config_types except
  LcnAuthorityPolicy, LcnAuthorityPolicyAuditMap
import logos_sdk_common/abi/types
import logos_sdk_common/cbor
from logos_sdk_common/contracts/rc_types import LogosNSRuntimeControlRouteStateKind
import logos_sdk_common/iface/outcome
import ../src/logos_core/orchestration
import ../src/logos_core/orchestration/[accounting, testhooks]
import ../src/logos_core/testing/authfixture except
  LogosNSRuntimeModuleInstanceAddress, LogosNSRuntimeModuleInstanceId,
  LogosNSRuntimeModuleName, LogosNSRuntimeModuleProviderAddress,
  LogosNSRuntimeModuleProviderId, LogosNSRuntimeModuleStateAssignmentId,
  LogosNSRuntimeRouteId, LogosNSRuntimeRuntimeInstanceId
import ./kit/flaky_impl
import ../src/logos_core/testing/kit/stopper_impl
import ../src/logos_core/testing/generated/stopper_module_types
import ../src/logos_core/testing/kittree
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/accept
import logos_sdk_common/testing/[specdata, tunerconfig], logos_sdk/testing/kitbuild
import logos_sdk/testing/generated/meter_module_types
import ../src/logos_core/testing/[modulehostbuild, sanitizerenv, shortdir]

let
  repo = repoRoot(1)
  work = scratchBase(repo / "build") / "orchestration_host"
removeDir(work)
createDir(work)

const
  RtId = "rt-orch"
  Orch = "orch"
  Ca = "ca"
  OrchState = "orch-state"
  CaState = "ca-state"
  Flaky = "flaky_module"
  CaModule = "logos_capability_authority"

# Diagnostics: plain bytes behind a lock, written on the module's threads -------------

var
  diagLock: Lock
  diagBuf: ptr UncheckedArray[char]
  diagLen: int
const DiagCap = 1 shl 20
initLock(diagLock)
diagBuf = cast[ptr UncheckedArray[char]](allocShared0(DiagCap))

proc sink(line: string) {.nimcall, gcsafe, raises: [].} =
  withLock diagLock:
    for c in line & "\n":
      if diagLen < DiagCap:
        diagBuf[diagLen] = c
        inc diagLen

proc diagText(): string =
  withLock diagLock:
    result = newString(diagLen)
    for i in 0 ..< diagLen:
      result[i] = diagBuf[i]

proc clearDiag() =
  withLock diagLock:
    diagLen = 0

setOrchestratorDiagnostics(sink)

# The deployment -----------------------------------------------------------------------

proc ms(n: int): int64 =
  int64(n) * Slow

const Patience = 30 * Slow
  ## Seconds a case waits for what will happen. CI's x86 runners ran these
  ## suites 5 to 13 times slower than framework.lan (run 43589472593); only a
  ## failing case waits this long.

proc restart(
    initial = 20, maxMs = 200, mult = 2, attempts = 3, stable = 100
): LcnOrchestratorRestart =
  LcnOrchestratorRestart(
    kind: LcnOrchestratorRestartKind.Backoff,
    arm_Backoff: LcnOrchestratorRestartARBackoffMap(
      initial_delay_ms: uint32(ms(initial)),
      max_delay_ms: uint32(ms(maxMs)),
      multiplier: uint32(mult),
      max_attempts: Opt.some(uint32(attempts)),
      stable_ms: uint32(ms(stable)),
    ),
  )

func disabled(): LcnOrchestratorRestart =
  LcnOrchestratorRestart(
    kind: LcnOrchestratorRestartKind.Disabled,
    arm_Disabled: LcnOrchestratorRestartARDisabledMap(),
  )

proc starts(slots: varargs[int]): Opt[seq[LcnOrchestratorDefault]] =
  var ds: seq[LcnOrchestratorDefault]
  for s in slots:
    ds.add(LcnOrchestratorDefault(module: Flaky, instance: flakyInstance(s)))
  Opt.some(ds)

proc value(
    defaults = Opt.none(seq[LcnOrchestratorDefault]),
    restart = Opt.some(restart()),
    authority = false,
): OrchestratorSettings =
  OrchestratorSettings(
    authority: (
      if authority:
        Opt.some(LcnOrchestratorTarget(module: CaModule, instance: Ca))
      else:
        Opt.none(LcnOrchestratorTarget)
    ),
    defaults: defaults,
    restart: restart,
    resync_ms: Opt.some(uint32(ms(200))),
  )

proc module(instance, module, binding: string): LcnAppModule =
  LcnAppModule(
    instance: instance,
    module: module,
    implementation: LcnAppImplementation(
      kind: LcnAppImplementationKind.Direct_static,
      arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: binding),
    ),
  )

proc caPolicy(): host_config_types.LcnAuthorityPolicy =
  ## The orchestration module may use Runtime Control and start or stop the
  ## flaky instances; nothing else.
  let bytes = policyBytes(
    @[
      allowRule(
        subject(modules = @[OrchestratorModule]),
        @[
          rcPattern(),
          mePattern(
            subject(modules = @[Flaky]),
            @[
              policy_types.LcnApModuleExecutionActionsLIChoiceKind.Start,
              policy_types.LcnApModuleExecutionActionsLIChoiceKind.Stop,
            ],
          ),
        ],
      )
    ]
  )
  host_config_types.LcnAuthorityPolicy.fromCbor(decodeCbor(bytes).tryGet).tryGet

proc deployment(
    dir: string,
    v: Opt[OrchestratorSettings],
    slots: seq[int],
    authority = false,
    recovery = false,
    stateDir = true,
): LcnAppConfig =
  var orch = module(Orch, OrchestratorModule, OrchestratorBinding)
  orch.configuration = Opt.some(orchestratorDeclaration().tryGet)
  if v.isSome:
    orch.provisioned_configuration = Opt.some(encodeSettings(v.get).tryGet)
  if stateDir:
    orch.state_assignment = Opt.some(OrchState)
  var modules = @[orch]
  for s in slots:
    modules.add(module(flakyInstance(s), Flaky, "flaky"))
  result = LcnAppConfig(
    runtime: LcnAppRuntime(
      work_dir: dir / "w",
      state_root: Opt.some(dir / "state"),
      store_dir: Opt.some(dir / "store"),
      runtime_instance_id: Opt.some(RtId),
      stop_deadline_ms: Opt.some(uint32(ms(3_000))),
    ),
    policy: LcnAppPolicy(kind: LcnAppPolicyKind.Allow_all),
    orchestration: Orch,
    modules: modules,
  )
  if authority:
    var ca = module(Ca, CaModule, CaModule)
    ca.state_assignment = Opt.some(CaState)
    result.modules.add(ca)
    result.policy = LcnAppPolicy(
      kind: LcnAppPolicyKind.Capability_authority,
      arm_Capability_authority: LcnAppPolicyARCapabilityAuthorityMap(
        authority: Ca,
        policy: caPolicy(),
        evaluation_deadline_ms: Opt.some(60_000'u32),
        recovery: (if recovery: Opt.some(true) else: Opt.none(bool)),
      ),
    )

# Host calls ---------------------------------------------------------------------------

proc ec(r: LogosResult): ErrorCode =
  errorCode(int64(r.code)).get

proc text(r: LogosResult): string =
  if r.message.isNil:
    ""
  else:
    $r.message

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

var live: ptr LogosRuntimeHandle ## the Runtime the teardown ends, if any

proc registered(c: LcnAppConfig): ptr LogosRuntimeHandle =
  result = create(c)
  check result.register(OrchestratorBinding, orchestratorStaticSymbols()) == ecOk
  check result.register("flaky", flakyModuleStaticSymbols()) == ecOk
  live = result

proc boot(c: LcnAppConfig): (ptr LogosRuntimeHandle, Engine) =
  let rt = registered(c)
  let r = runtimeStart(rt)
  check r.ec == ecOk
  (rt, engineOf(rt))

proc finish(rt: ptr LogosRuntimeHandle) =
  ## Request, wait and destroy, each OK. Destroy is retried while a worker is
  ## still leaving module code after shutdown (RUN-0761), as `Engine.close`
  ## does for the engine-level tests.
  if live == rt:
    live = nil
  for i in 0 ..< FlakySlots:
    flaky[i].initGate.store(false)
    flaky[i].destroyGate.store(false)
  check runtimeRequestShutdown(rt).ec == ecOk
  check runtimeWaitForShutdown(rt).ec == ecOk
  let until = getMonoTime() + initDuration(seconds = Patience)
  var r = runtimeDestroy(rt)
  while r.ec == ecNotReady and "still running" in r.text and getMonoTime() < until:
    sleep(1)
    r = runtimeDestroy(rt)
  check r.ec == ecOk

proc waitUntil(cond: proc(): bool {.closure.}, seconds = Patience): bool =
  let until = getMonoTime() + initDuration(seconds = seconds)
  while getMonoTime() < until:
    if cond():
      return true
    sleep(2)
  cond()

proc state(e: Engine, id: string): ModuleState =
  e.view(id).tryGet.state

proc isReady(e: Engine, id: string): proc(): bool =
  result = proc(): bool =
    e.state(id) == msReady

proc recovers(id: string): int =
  callsForTests("recover_module", id)

proc reportFailure(e: Engine, id: string) =
  let v = e.view(id).tryGet
  check e.reportFailure(id, v.attempt, "test").isOk

proc stateFile(dir: string): string =
  dir / "state" / OrchState / StateFileName

proc entryOf(dir, id: string): Opt[Entry] =
  ## The instance's open episode, as the module last wrote it.
  let path = stateFile(dir)
  if not fileExists(path):
    return Opt.none(Entry)
  let s = readFile(path)
  let a = decodeState(s.toOpenArrayByte(0, s.high)).tryGet
  if id in a.entries:
    Opt.some(a.entries.getOrDefault(id))
  else:
    Opt.none(Entry)

proc crash(dir: string, ids: openArray[string]) =
  ## The store as an unclean end leaves it: `ids` still `ready` (G193).
  var (s, snap) = openStore(dir / "store").tryGet
  var x = snap.get
  for i in 0 ..< x.instances.len:
    if x.instances[i].instance in ids:
      x.instances[i].state = msReady
      x.instances[i].failure = Opt.none(Failure)
  s.write(x).tryGet
  s.close()

# A configurable module ----------------------------------------------------------------

var
  tunerLock: Lock
  tunerRoot: Digest ## of the latest configuration input
  tunerInits: Atomic[int]
initLock(tunerLock)

proc tunerName(): cstring {.cdecl.} =
  "tuner_module"

proc tunerInit(
    input: ptr LogosModuleInitInput, outContext: ptr ptr LogosModuleContext
): LogosResult {.cdecl.} =
  withLock tunerLock:
    tunerRoot = blake3(
      input.configurationCbor.toOpenArray(0, int(input.configurationCborLen) - 1)
    )
  tunerInits += 1
  outContext[] = cast[ptr LogosModuleContext](allocShared0(16))

proc tunerDestroy(module: ptr LogosModuleContext) {.cdecl.} =
  deallocShared(module)

let TunerTable = [
  ("logos_tuner_module_MODULE_name", cast[pointer](tunerName)),
  ("logos_tuner_module_MODULE_init", cast[pointer](tunerInit)),
  ("logos_tuner_module_MODULE_destroy", cast[pointer](tunerDestroy)),
]

proc tunerHolds(input: seq[byte]): bool =
  ## Whether the latest `_MODULE_init` was given `input`.
  withLock tunerLock:
    result = tunerRoot == blake3(input)

suite "orch.host: the reference orchestration module behind the Host Embedding API (I94) [IMPL-DECISION G288] [IMPL-DECISION G289] [IMPL-DECISION G290]":
  setup:
    resetFlaky()
    clearOrchestratorFaultsForTests()
    clearDiag()

  teardown:
    if live != nil:
      live.finish()

  test "[RUN-1063] [RUN-1064] a clean restart: every instance with requested intent is resumed once, uncharged":
    let dir = work / "clean"
    let c = deployment(dir, Opt.some(value(defaults = starts(0, 1))), @[0, 1])
    var (rt, e) = boot(c)
    check waitUntil(e.isReady(flakyInstance(0)))
    check waitUntil(e.isReady(flakyInstance(1)))
    rt.finish()
    clearOrchestratorFaultsForTests()
    (rt, e) = boot(c)
    check waitUntil(e.isReady(flakyInstance(0)))
    check waitUntil(e.isReady(flakyInstance(1)))
    for s in [0, 1]:
      let id = flakyInstance(s)
      check recovers(id) == 1
      check callsForTests("start_module", id) == 0 # requested: no default
      check entryOf(dir, id).isNone # a resumption is never charged
      check e.view(id).tryGet.intentOrigin.instance == Orch
    rt.finish()

  test "[RUN-1063] [RUN-1064] [RUN-0686] [TXT-0307] [IMPL-DECISION G289] an unclean end: a survivor is resumed once, uncharged; an open episode continues charged and ends at max_attempts":
    let dir = work / "unclean"
    flaky[1].failInits.store(1000)
    let c = deployment(
      dir,
      Opt.some(
        value(
          defaults = starts(0, 1),
          restart =
            Opt.some(restart(initial = 125, maxMs = 2000, mult = 16, attempts = 4)),
        )
      ),
      @[0, 1],
    )
    var (rt, e) = boot(c)
    check waitUntil(e.isReady(flakyInstance(0)))
    # Two charged recoveries 125 ms apart; the third would be 2 s later. The poll has
    # those 2 s to see two (320 ms missed them once in 5 at Mac background QoS, under
    # orc, where Slow is 1); the attempts after the restart wait 2 s each.
    check waitUntil(
      proc(): bool =
        let x = entryOf(dir, flakyInstance(1))
        x.isSome and x.get.attempts == 2 and x.get.pending.isNone and
          e.state(flakyInstance(1)) == msError
    )
    rt.finish()
    crash(dir, [Orch, flakyInstance(0)])
    clearOrchestratorFaultsForTests()
    (rt, e) = boot(c)
    check waitUntil(e.isReady(flakyInstance(0)))
    check recovers(flakyInstance(0)) == 1
    check entryOf(dir, flakyInstance(0)).isNone
    check waitUntil(
      proc(): bool =
        "restart attempts exhausted after 4 of 4" in diagText()
    )
    check recovers(flakyInstance(1)) == 2 # attempts 3 and 4: the episode went on
    let x = entryOf(dir, flakyInstance(1)).get # written before it is reported
    check x.attempts == 4 and x.exhausted
    sleep(int(ms(500)))
    check recovers(flakyInstance(1)) == 2
    rt.finish()

  test "[RUN-0685] the restart policy is protected input: disabled is never retried; with none provisioned the package default applies":
    flaky[0].failInits.store(1)
    let dir = work / "disabled"
    var (rt, e) = boot(
      deployment(
        dir, Opt.some(value(defaults = starts(0), restart = Opt.some(disabled()))), @[0]
      )
    )
    # The note is the module's decision on the failure; the state alone can
    # come first, before the start call's answer reaches the module.
    check waitUntil(
      proc(): bool =
        "the restart policy is disabled" in diagText()
    )
    check e.state(flakyInstance(0)) == msError
    sleep(int(ms(300)))
    check recovers(flakyInstance(0)) == 0
    rt.finish()
    # No provisioned value: the declaration's default, 1 s doubling, 8 attempts.
    flaky[1].failInits.store(1000)
    clearOrchestratorFaultsForTests()
    clearDiag() # the first Runtime's "operational" must not satisfy the wait below
    (rt, e) = boot(deployment(work / "package", Opt.none(OrchestratorSettings), @[1]))
    # Operational first: a failure it finds at its first pass would be resumed.
    check waitUntil(
      proc(): bool =
        "operational" in diagText()
    )
    let t0 = getMonoTime().ticks
    check e.start(flakyInstance(1)).isOk
    check waitUntil(
      proc(): bool =
        "recover_module flaky-1: attempt 1 of 8" in diagText()
    )
    let t = callTimesForTests("recover_module", flakyInstance(1))
    check t.len == 1 and (t[0] - t0) div 1_000_000 >= 1000 - 2
    rt.finish()

  test "[RUN-0312] [RUN-1063] [IMPL-DECISION G290] with an external authority the module starts it under the derived rules, then, once it is bound, its defaults":
    let dir = work / "authority"
    let (rt, e) = boot(
      deployment(
        dir,
        Opt.some(value(defaults = starts(0), authority = true)),
        @[0],
        authority = true,
      )
    )
    check waitUntil(e.isReady(flakyInstance(0)))
    check e.authorityBound()[0]
    check e.view(Ca).tryGet.intentOrigin.instance == Orch
    check e.view(flakyInstance(0)).tryGet.intentOrigin.instance == Orch
    # Every call that names an instance before the first naming flaky-0 names
    # the authority; flaky-0's start follows the authority's.
    let targets = targetsForTests()
    let first = targets.find(flakyInstance(0))
    check first > 0
    for i in 0 ..< first:
      check targets[i] == Ca
    let caStarts = callTimesForTests("start_module", Ca)
    let flakyStarts = callTimesForTests("start_module", flakyInstance(0))
    check caStarts.len == 1 and flakyStarts.len == 1
    check flakyStarts[0] > caStarts[0]
    check callsForTests("list_modules") >= 1
    rt.finish()

  test "[RUN-0696] [RUN-1063] [RUN-1065] recovery: the authority fails; the module recovers it under the derived rules, then resumes what its loss stopped, intent and origin kept":
    let dir = work / "recovery"
    let (rt, e) = boot(
      deployment(
        dir,
        Opt.some(value(defaults = starts(0), authority = true)),
        @[0],
        authority = true,
        recovery = true,
      )
    )
    check waitUntil(e.isReady(flakyInstance(0)))
    check waitUntil(
      proc(): bool =
        e.authorityBound()[0]
    )
    let before = flaky[0].inits.load
    e.reportFailure(Ca)
    # The executions it authorized end; then the module brings it back.
    check waitUntil(
      proc(): bool =
        recovers(Ca) >= 1
    )
    check waitUntil(e.isReady(Ca))
    check waitUntil(
      proc(): bool =
        flaky[0].inits.load > before and e.state(flakyInstance(0)) == msReady
    )
    let v = e.view(flakyInstance(0)).tryGet
    check v.execution.intent == inRequested
    check v.intentOrigin.instance == Orch
    check recovers(flakyInstance(0)) >= 1
    check entryOf(dir, flakyInstance(0)).isNone # resumed, never charged
    rt.finish()

  test "[RUN-0686] without a state directory under an enabled policy, or with a corrupt state file, the start fails and says why; disabled needs no directory":
    var rt =
      registered(deployment(work / "nodir", Opt.some(value()), @[], stateDir = false))
    check runtimeStart(rt).ec == ecModule
    check "needs a state directory" in diagText()
    rt.finish()
    # A corrupt file is never overwritten: the start fails naming it.
    let dir = work / "corrupt"
    let c = deployment(dir, Opt.some(value(defaults = starts(0))), @[0])
    var (r2, e) = boot(c)
    check waitUntil(e.isReady(flakyInstance(0)))
    r2.finish()
    writeFile(stateFile(dir), "not a state file")
    clearDiag()
    rt = registered(c)
    check runtimeStart(rt).ec == ecModule
    check StateFileName in diagText() and "remove the file" in diagText()
    check readFile(stateFile(dir)) == "not a state file"
    rt.finish()
    # Disabled everywhere: nothing is counted, no directory is needed.
    (rt, e) = boot(
      deployment(
        work / "nodir-disabled",
        Opt.some(value(defaults = starts(0), restart = Opt.some(disabled()))),
        @[0],
        stateDir = false,
      )
    )
    check waitUntil(e.isReady(flakyInstance(0)))
    rt.finish()

  test "[RUN-1063] [RUN-1064] [RUN-0684] [IMPL-DECISION G289] disabled, an unclean end: every requested survivor in error, the authority too, is resumed once; a later failure is not retried":
    let dir = work / "disabled-unclean"
    let c = deployment(
      dir,
      Opt.some(
        value(defaults = starts(0), authority = true, restart = Opt.some(disabled()))
      ),
      @[0],
      authority = true,
    )
    var (rt, e) = boot(c)
    check waitUntil(e.isReady(flakyInstance(0)))
    rt.finish()
    crash(dir, [Orch, Ca, flakyInstance(0)])
    clearOrchestratorFaultsForTests()
    (rt, e) = boot(c)
    check waitUntil(e.isReady(Ca))
    check waitUntil(e.isReady(flakyInstance(0)))
    check recovers(Ca) == 1
    check recovers(flakyInstance(0)) == 1
    e.reportFailure(flakyInstance(0))
    check waitUntil(
      proc(): bool =
        e.state(flakyInstance(0)) == msError
    )
    sleep(int(ms(300)))
    check recovers(flakyInstance(0)) == 1
    rt.finish()

  test "[IMPL-DECISION G954] [IMPL-DECISION G955] with builtin_orchestrator the library registers the module, and a sink the Nim host set is kept":
    # The host registers flaky only. The lines reach this suite's sink, set
    # before `start`, not standard error (G955's default for a C host).
    let dir = work / "builtin"
    var c = deployment(dir, Opt.some(value(defaults = starts(0))), @[0])
    c.builtin_orchestrator = Opt.some(true)
    let rt = create(c)
    check rt.register("flaky", flakyModuleStaticSymbols()) == ecOk
    live = rt
    check runtimeStart(rt).ec == ecOk
    let e = engineOf(rt)
    check waitUntil(e.isReady(flakyInstance(0)))
    check waitUntil(
      proc(): bool =
        "lcn_orchestrator: operational" in diagText()
    )
    check not setOrchestratorDiagnosticsIfNone(standardErrorDiagnostics)
    rt.finish()

  test "[RUN-1063] [SPEC CONFIG §4 l.141, §6] runtimeUpdateProvisionedConfiguration: the running instance keeps its value, and the orchestrator's recovery after a failure delivers the new one":
    let dir = work / "provisioned"
    let (a, b) = (tunerValue("a"), tunerValue("b"))
    tunerInits.store(0)
    var settings = value()
    settings.defaults =
      Opt.some(@[LcnOrchestratorDefault(module: "tuner_module", instance: "tuner-1")])
    var c = deployment(dir, Opt.some(settings), @[])
    var tuner = module("tuner-1", "tuner_module", "tuner")
    tuner.configuration = Opt.some(tunerDeclBytes())
    tuner.provisioned_configuration = Opt.some(a)
    c.modules.add(tuner)
    let rt = registered(c)
    check rt.register("tuner", TunerTable) == ecOk
    check runtimeUpdateProvisionedConfiguration(nil, "tuner-1", b).error.code ==
      ecInvalidParams
    check runtimeUpdateProvisionedConfiguration(rt, "", b).error.code == ecInvalidParams
    check runtimeUpdateProvisionedConfiguration(rt, "tuner-1", b).error.code ==
      ecNotReady # not started
    check runtimeStart(rt).ec == ecOk
    let e = engineOf(rt)
    check waitUntil(e.isReady("tuner-1"))
    check tunerInits.load == 1 and tunerHolds(tunerInput(a, 1))
    let attempt = e.view("tuner-1").tryGet.attempt
    check runtimeUpdateProvisionedConfiguration(rt, Orch, b).error.code ==
      ecInvalidParams
    check runtimeUpdateProvisionedConfiguration(rt, "tuner-1", b).isOk
    check runtimeUpdateProvisionedConfiguration(rt, "tuner-1", b).isOk
    sleep(50)
    check e.view("tuner-1").tryGet.attempt == attempt and tunerInits.load == 1
    e.reportFailure("tuner-1")
    check waitUntil(
      proc(): bool =
        tunerInits.load == 2 and e.state("tuner-1") == msReady
    )
    check recovers("tuner-1") == 1
    check tunerHolds(tunerInput(b, 3))
    rt.finish()

  test "docs/HOST-CONFIG.md carries the module's configuration schema verbatim":
    let doc = readFile(repo / "docs" / "HOST-CONFIG.md")
    check (
      "```cddl\n" & readFile(repo / "src/logos_core/orchestration/config.cddl") & "```"
    ) in doc

# The preparation service (W3-S) -----------------------------------------------------------

const
  StopperModule = "stopper_module"
  MeterModule = "meter_module"
  HostedMeter = "hm"

let
  stopperRoot =
    acceptContractSet(readFile(coreKitDir / "stopper_module.cddl")).tryGet.primary.root
  meterRoot = acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet.primary.root

var
  shortBase = "" ## made at the first hosted case
  meterLib = ""
  bases = 0

proc digestOfFile(path: string): seq[byte] =
  var h: Blake3Hasher
  h.init()
  let bytes = readFile(path)
  h.update(bytes.toOpenArrayByte(0, bytes.high))
  @(h.finish())

proc startDefaults(ids: openArray[(string, string)]): Opt[seq[LcnOrchestratorDefault]] =
  var ds: seq[LcnOrchestratorDefault]
  for (module, instance) in ids:
    ds.add(LcnOrchestratorDefault(module: module, instance: instance))
  Opt.some(ds)

proc order(pairs: openArray[(string, string)]): Opt[seq[LcnOrchestratorOrder]] =
  ## (dependent, prerequisite) pairs.
  var os: seq[LcnOrchestratorOrder]
  for (d, p) in pairs:
    os.add(LcnOrchestratorOrder(dependent: d, prerequisite: p))
  Opt.some(os)

proc prepDeployment(
    dir: string,
    stoppers: seq[int],
    flakies: seq[int] = @[],
    ordering = Opt.none(seq[LcnOrchestratorOrder]),
    hosted = false,
    authority = false,
): LcnAppConfig =
  ## `stoppers` (and `flakies`, and with `hosted` the meter `hm` in a Module
  ## Host) started by the orchestrator, with `ordering`.
  var ids: seq[(string, string)]
  for s in stoppers:
    ids.add((StopperModule, stopperInstance(s)))
  for s in flakies:
    ids.add((Flaky, flakyInstance(s)))
  if hosted:
    ids.add((MeterModule, HostedMeter))
  var v = value(defaults = startDefaults(ids), authority = authority)
  v.ordering = ordering
  result = deployment(dir, Opt.some(v), flakies, authority = authority)
  for s in stoppers:
    var m = module(stopperInstance(s), StopperModule, "stopper")
    m.primary_contract = Opt.some(SchemaCommitment(schema_root: @stopperRoot))
    result.modules.add(m)
  if hosted:
    when defined(posix):
      if shortBase.len == 0:
        shortBase = makeShortBase("lcnoh", "/e99/12345678/logos_meter_module.sock")
        meterLib = buildKitLibrary("meter_impl.nim", "ohmeter")
      inc bases
      result.runtime.module_host = Opt.some(moduleHostProgram())
      result.runtime.module_host_env = Opt.some(@SanitizerEnv)
      result.runtime.endpoint_dir = Opt.some(shortBase / ("e" & $bases))
      result.transport =
        Opt.some(LcnAppTransport(hello_timeout_ms: Opt.some(uint32(ms(10_000)))))
      createDir(dir / "state" / "hm-state")
      result.modules.add(
        LcnAppModule(
          instance: HostedMeter,
          module: MeterModule,
          primary_contract: Opt.some(SchemaCommitment(schema_root: @meterRoot)),
          state_assignment: Opt.some("hm-state"),
          implementation: LcnAppImplementation(
            kind: LcnAppImplementationKind.Process_hosted_dynamic,
            arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
              artifact: LcnAppArtifact(
                id: "meter", local_path: meterLib, hash: digestOfFile(meterLib)
              )
            ),
          ),
        )
      )

proc bootPrep(c: LcnAppConfig): (ptr LogosRuntimeHandle, Engine) =
  let rt = create(c)
  check rt.register(OrchestratorBinding, orchestratorStaticSymbols()) == ecOk
  check rt.register("flaky", flakyModuleStaticSymbols()) == ecOk
  check rt.register("stopper", stopperModuleStaticSymbols()) == ecOk
  live = rt
  check runtimeStart(rt).ec == ecOk
  (rt, engineOf(rt))

proc waitService(): bool =
  ## The orchestrator is operational and registered: a probe of an instance
  ## with no entry is answered.
  result = waitUntil(
    proc(): bool =
      prepareForStop(RtId, StopperModule, "no-such-instance", []).available
  )
  clearDiag()

proc stopperPrep(
    slot = -1,
    holdMs = 0,
    fail = false,
    deadline = 5000,
    undo = true,
    methodName = "prepare",
    request = Opt.none(seq[byte]),
): Preparation =
  ## The stopper's `prepare` for one instance (`slot`), or for its module.
  var x = StopperPrepareRequest()
  if holdMs > 0:
    x.hold_ms = Opt.some(uint32(ms(holdMs)))
  if fail:
    x.fail = Opt.some(true)
  let req = request.get(encode(x).tryGet)
  result = Preparation(
    methodName: methodName,
    request: (if req == @[0xA0'u8]: @[] else: req),
    deadlineMs: ms(deadline),
  )
  if slot >= 0:
    result.instance = stopperInstance(slot)
  else:
    result.module = StopperModule
  if undo:
    result.undo =
      Opt.some(PreparationUndo(methodName: "resume", deadlineMs: ms(deadline)))

proc outcomeOf(r: PreparationReport, instance: string): Opt[PreparationOutcome] =
  for o in r.outcomes:
    if o.instance == instance:
      return Opt.some(o)
  Opt.none(PreparationOutcome)

proc kindOf(r: PreparationReport, instance: string): Opt[PreparationOutcomeKind] =
  let o = r.outcomeOf(instance)
  if o.isSome:
    Opt.some(o.get.kind)
  else:
    Opt.none(PreparationOutcomeKind)

proc noRoutes(e: Engine): bool =
  ## Every preparation route was closed. Its record stays (I80): the Runtime
  ## keeps each consumer's newest ended ones.
  waitUntil(
    proc(): bool =
      for r in e.routes():
        if r.state.kind == LogosNSRuntimeControlRouteStateKind.Ready:
          return false
      true,
    seconds = 5 * Slow,
  )

proc msSince(ns: int64): int64 =
  (getMonoTime().ticks - ns) div 1_000_000

var
  phaseKind: Atomic[int]
    ## the threaded phase's outcome for stopper-0: -1 none, -2 unavailable
  phaseAll: Atomic[int] ## how many outcomes it reported
  phaseDone: Atomic[bool]

proc phaseThread(arg: (int, int)) {.thread.} =
  ## `prepareForShutdown` from another thread: stopper-0 holds `arg[0]` ms,
  ## within a phase of `arg[1]` ms.
  let r = prepareForShutdown(
    RtId,
    [stopperPrep(0, holdMs = arg[0], deadline = 60_000)],
    prepareGraceMs = ms(arg[1]),
  )
  if not r.available:
    phaseKind.store(-2)
  else:
    let k = r.kindOf(stopperInstance(0))
    phaseKind.store(
      if k.isSome:
        ord(k.get)
      else:
        -1
    )
  phaseAll.store(r.outcomes.len)
  phaseDone.store(true)

proc startPhase(t: var Thread[(int, int)], holdMs, graceMs: int) =
  phaseKind.store(-1)
  phaseAll.store(0)
  phaseDone.store(false)
  createThread(t, phaseThread, (holdMs, graceMs))

proc holding(slot: int): bool =
  waitUntil(
    proc(): bool =
      stopper[slot].holding.load > 0
  )

proc prepPolicy(route: bool): host_config_types.LcnAuthorityPolicy =
  ## The orchestration module may use Runtime Control, start or stop the
  ## stoppers and discover their contract (`describe_provider`); with `route`,
  ## it may also establish routes to that contract and call it, as P5's needs
  ## say (`preparationNeeds`).
  var scopes = @[
    rcPattern(),
    mePattern(
      subject(modules = @[StopperModule]),
      @[
        policy_types.LcnApModuleExecutionActionsLIChoiceKind.Start,
        policy_types.LcnApModuleExecutionActionsLIChoiceKind.Stop,
      ],
    ),
  ]
  for n in preparationNeeds([stopperPrep()]):
    check n.module == StopperModule and n.methodName == "prepare"
    # `discover` asks with no provider (CA l.293-305), so its rule names none.
    scopes.add(
      paPattern(
        @[policy_types.LcnApActionKind.Discover],
        exact = SchemaCommitment(schema_root: @stopperRoot),
      )
    )
    if route:
      scopes.add(
        paPattern(
          @[
            policy_types.LcnApActionKind.Establish_route,
            policy_types.LcnApActionKind.Call,
          ],
          exact = SchemaCommitment(schema_root: @stopperRoot),
          providers = Opt.some(subject(modules = @[n.module])),
        )
      )
  let bytes =
    policyBytes(@[allowRule(subject(modules = @[OrchestratorModule]), scopes)])
  host_config_types.LcnAuthorityPolicy.fromCbor(decodeCbor(bytes).tryGet).tryGet

const PrepHandoffMs = HandoffMs * Slow

suite "orch.host: the preparation service (W3-S) [IMPL-DECISION G562] [IMPL-DECISION G563] [IMPL-DECISION G564] [IMPL-DECISION G565]":
  setup:
    resetFlaky()
    resetStopper()
    clearOrchestratorFaultsForTests()
    setHandoffMsForTests(PrepHandoffMs)
    clearDiag()

  teardown:
    if live != nil:
      for i in 0 ..< StopperSlots:
        stopper[i].destroyGate.store(false)
      openStallForTests()
      live.finish()

  when defined(posix):
    # C3's first test (planning's C3 go). Fable's open limit, that a
    # `direct_static` consumer in the Runtime's process can hold a transported
    # route to a hosted provider, was already evidenced by three cases that
    # route that way (Fable's check §9): P-1 (`test_hosted_routes`, the
    # Runtime-made provider endpoint), MX-4 (`test_kit_mixed`, prepared calls
    # to a hosted deferred surface) and W-7 (`test_wipe_routes`, every method,
    # rejection and Cancel to a hosted provider). This case is the same path
    # taken by the orchestrator itself, through `openPreparation`.
    test "[IMPL-DECISION G562] the open limit (Fable): the orchestrator, direct_static in the Runtime's process, calls a hosted_dynamic provider over its own route":
      when deviceTarget or DirectStaticOnly:
        skipWithout "logos-module-host and a module library, which the host's nim builds; a direct-static build refuses hosted_dynamic (G900)"
      else:
        let (rt, e) = bootPrep(prepDeployment(work / "prep-hosted", @[], hosted = true))
        check waitUntil(e.isReady(HostedMeter))
        check waitService()
        let read = Preparation(
          instance: HostedMeter,
          methodName: "read",
          request: encode(MeterReadRequest(channel: 5)).tryGet,
          deadlineMs: ms(20_000),
        )
        let r = prepareForStop(RtId, MeterModule, HostedMeter, [read])
        check r.available
        check r.kindOf(HostedMeter) == Opt.some(poPrepared)
        check "preparation hm read: prepared" in diagText()
        check e.noRoutes()
        check e.state(HostedMeter) == msReady
        rt.finish()

  test "[IMPL-DECISION G564] prepareForStop: the method runs before the stop's destroy, which sees it; the route is closed":
    let (rt, e) = bootPrep(prepDeployment(work / "prep-stop", @[0]))
    check waitUntil(e.isReady(stopperInstance(0)))
    check waitService()
    let r = prepareForStop(RtId, StopperModule, stopperInstance(0), [stopperPrep(0)])
    check r.available
    check r.kindOf(stopperInstance(0)) == Opt.some(poPrepared)
    check e.noRoutes()
    # The preparation did go over a route, which it closed.
    check e.routes().len == 1
    for x in e.routes():
      check x.state.kind == LogosNSRuntimeControlRouteStateKind.Closed
    check e.stop(stopperInstance(0)).tryGet.state == msUnloaded
    check stopper[0].destroySaw.load == 1
    let t = prepareTimesNs(0)
    check t.len == 1 and t[0] < stopper[0].destroyNs.load
    check "preparation stopper-0 prepare: prepared" in diagText()
    rt.finish()

  test "[IMPL-DECISION G565] unavailable at once: no orchestrator for that Runtime, invalid entries, or the orchestrator stopped; the stop or shutdown that follows completes":
    # Timed: the answers and the stop, not the boot between them. The bound
    # stays under the 30 s default grace, so no answer may wait it out.
    let t0 = getMonoTime()
    check not prepareForShutdown("no-such-runtime", []).available
    var took = getMonoTime() - t0
    let (rt, e) = bootPrep(prepDeployment(work / "prep-unavailable", @[0]))
    check waitUntil(e.isReady(stopperInstance(0)))
    check waitService()
    var bad = stopperPrep(0)
    bad.module = StopperModule # both module and instance
    let t1 = getMonoTime()
    check not prepareForStop(RtId, StopperModule, stopperInstance(0), [bad]).available
    check "the preparations are invalid" in diagText()
    check not prepareForShutdown(RtId, [stopperPrep(0)], prepareGraceMs = 0).available
    check e.stop(Orch).tryGet.state == msUnloaded
    check not prepareForShutdown(RtId, [stopperPrep(0)]).available
    took += getMonoTime() - t1
    check took.inMilliseconds < 5_000 * Slow
    check stopper[0].prepares.load == 0
    rt.finish()

  test "[IMPL-DECISION G564] a stop refused after `prepared`: undoPreparation calls the undo and the instance stays ready; with no undo the line says it stays prepared; anything else is not-applicable":
    let (rt, e) = bootPrep(prepDeployment(work / "prep-undo", @[0, 1]))
    check waitUntil(e.isReady(stopperInstance(0)))
    check waitUntil(e.isReady(stopperInstance(1)))
    check waitService()
    let es = [stopperPrep(0), stopperPrep(1, undo = false)]
    let s0 = stopperInstance(0)
    let s1 = stopperInstance(1)
    check prepareForStop(RtId, StopperModule, s0, es).kindOf(s0) == Opt.some(poPrepared)
    # The requester's stop was refused: the core sees only its report.
    let u = undoPreparation(RtId, StopperModule, s0)
    check u.available and u.kindOf(s0) == Opt.some(poPrepared)
    check stopper[0].resumes.load == 1
    check e.state(s0) == msReady
    check "undo stopper-0 resume: prepared" in diagText()
    let again = undoPreparation(RtId, StopperModule, s0)
    require again.available
    let againOut = again.outcomeOf(s0)
    require againOut.isSome
    check againOut.get.kind == poNotApplicable
    check againOut.get.note == "no preparation to undo"
    check stopper[0].resumes.load == 1
    check prepareForStop(RtId, StopperModule, s1, es).kindOf(s1) == Opt.some(poPrepared)
    let none = undoPreparation(RtId, StopperModule, s1)
    check none.kindOf(s1) == Opt.some(poNotApplicable)
    check "no undo is configured: the module stays prepared" in diagText()
    check stopper[1].resumes.load == 0
    check e.noRoutes()
    rt.finish()

  test "[IMPL-DECISION G564] the undo after `timed-out`, and after an accepted stop taken as unknown: one line each, nothing else changes":
    let (rt, e) = bootPrep(prepDeployment(work / "prep-undo-late", @[0]))
    let s0 = stopperInstance(0)
    check waitUntil(e.isReady(s0))
    check waitService()
    var slow = stopperPrep(0, holdMs = 10_000, deadline = 1_500)
    let t0 = getMonoTime()
    let r = prepareForStop(RtId, StopperModule, s0, [slow])
    check r.kindOf(s0) == Opt.some(poTimedOut)
    check (getMonoTime() - t0).inMilliseconds < ms(1_500) + PrepHandoffMs + 2_000 * Slow
    check waitUntil(
      proc(): bool =
        stopper[0].cancelled.load == 1
    )
    check undoPreparation(RtId, StopperModule, s0).kindOf(s0) == Opt.some(poPrepared)
    check stopper[0].resumes.load == 1
    # A stop accepted whose answer was lost: the undo finds the instance gone.
    check prepareForStop(RtId, StopperModule, s0, [stopperPrep(0)]).kindOf(s0) ==
      Opt.some(poPrepared)
    check e.stop(s0).tryGet.state == msUnloaded
    # The worker either has seen the stop, which ends the kept preparation
    # (Fable's check §9), or not yet, and the undo finds the instance gone.
    let u = undoPreparation(RtId, StopperModule, s0)
    require u.available
    let uOut = u.outcomeOf(s0)
    require uOut.isSome
    let k = uOut.get
    check k.kind == poNotReady or
      (k.kind == poNotApplicable and k.note == "no preparation to undo")
    check "undo stopper-0 resume: not-ready" in diagText() or
      "undo stopper-0 : not-applicable (no preparation to undo)" in diagText()
    check stopper[0].resumes.load == 1
    check e.noRoutes()
    rt.finish()

  test "[IMPL-DECISION G565] a stop's entry is kept until its phase ends: undoPreparation passes none, its wait is the kept undo's deadline, and a shutdown phase ends what a stop kept":
    let (rt, e) = bootPrep(prepDeployment(work / "prep-kept", @[0]))
    let s0 = stopperInstance(0)
    check waitUntil(e.isReady(s0))
    check waitService()
    check prepareForStop(RtId, StopperModule, s0, [stopperPrep(0, deadline = 1_500)])
      .kindOf(s0) == Opt.some(poPrepared)
    # A worker that hangs: the caller's own wait is the kept undo's 1500 ms.
    setOrchestratorFaultsForTests(OrchestratorFaults(stallPreparations: true))
    let t0 = getMonoTime()
    let u = undoPreparation(RtId, StopperModule, s0)
    let took = (getMonoTime() - t0).inMilliseconds
    check took >= ms(1_500) + PrepHandoffMs - 5 and
      took < ms(1_500) + PrepHandoffMs + 2_000 * Slow
    check u.available and u.kindOf(s0) == Opt.some(poTimedOut)
    openStallForTests()
    # The undo began: the entry is no longer kept, and nothing was called.
    check undoPreparation(RtId, StopperModule, s0).outcomeOf(s0).get.note ==
      "no preparation to undo"
    check stopper[0].resumes.load == 0
    # A shutdown phase ends the stop's: the undo after it has nothing to undo.
    check prepareForStop(RtId, StopperModule, s0, [stopperPrep(0)]).kindOf(s0) ==
      Opt.some(poPrepared)
    check prepareForShutdown(RtId, [stopperPrep(0)], prepareGraceMs = ms(5_000)).kindOf(
      s0
    ) == Opt.some(poPrepared)
    check undoPreparation(RtId, StopperModule, s0).outcomeOf(s0).get.note ==
      "no preparation to undo"
    # The phase's own entry undoes it.
    check endPreparation(RtId, prepareGraceMs = ms(5_000)).kindOf(s0) ==
      Opt.some(poPrepared)
    check stopper[0].resumes.load == 1
    check e.noRoutes()
    rt.finish()

  test "[RUN-1079] [IMPL-DECISION G563] a shutdown phase: dependents first, an independent instance alongside; the shutdown requested after it completes":
    let (rt, e) = bootPrep(
      prepDeployment(
        work / "prep-order",
        @[0, 1, 2],
        ordering = order([(stopperInstance(0), stopperInstance(1))]),
      )
    )
    for s in 0 .. 2:
      check waitUntil(e.isReady(stopperInstance(s)))
    check waitService()
    let r = prepareForShutdown(
      RtId, [stopperPrep(holdMs = 1_000)], prepareGraceMs = ms(10_000)
    )
    check r.available and r.outcomes.len == 3
    for s in 0 .. 2:
      check r.kindOf(stopperInstance(s)) == Opt.some(poPrepared)
    let t0 = prepareTimesNs(0)[0]
    let t1 = prepareTimesNs(1)[0]
    let t2 = prepareTimesNs(2)[0]
    check (t1 - t0) div 1_000_000 >= ms(1_000) - 5 # the prerequisite after its dependent
    check abs(t2 - t0) div 1_000_000 < ms(1_000) # the independent one alongside
    check "quiescing: no start or recovery until the shutdown" in diagText()
    check e.noRoutes()
    rt.finish()
    for s in 0 .. 2:
      check stopper[s].destroySaw.load == 1

  test "[RUN-1079] [IMPL-DECISION G563] the bound: a preparation past prepare_grace_ms is cancelled and `timed-out`; the shutdown after it completes":
    let (rt, e) = bootPrep(prepDeployment(work / "prep-bound", @[0]))
    check waitUntil(e.isReady(stopperInstance(0)))
    check waitService()
    let t0 = getMonoTime()
    let r = prepareForShutdown(
      RtId,
      [stopperPrep(0, holdMs = 10_000, deadline = 60_000)],
      prepareGraceMs = ms(1_500),
    )
    let took = (getMonoTime() - t0).inMilliseconds
    check r.kindOf(stopperInstance(0)) == Opt.some(poTimedOut)
    check took >= ms(1_500) - 5 and took < ms(1_500) + PrepHandoffMs + 2_000 * Slow
    check waitUntil(
      proc(): bool =
        stopper[0].cancelled.load == 1
    )
    check e.noRoutes()
    rt.finish()

  test "[RUN-1079] [IMPL-DECISION G565] a stalled worker: P7 returns at its bound with every outcome `timed-out`, and the shutdown after it completes":
    let (rt, e) = bootPrep(prepDeployment(work / "prep-stall", @[0, 1]))
    check waitUntil(e.isReady(stopperInstance(0)))
    check waitUntil(e.isReady(stopperInstance(1)))
    check waitService()
    setOrchestratorFaultsForTests(OrchestratorFaults(stallPreparations: true))
    let t0 = getMonoTime()
    let r = prepareForShutdown(RtId, [stopperPrep()], prepareGraceMs = ms(300))
    let took = (getMonoTime() - t0).inMilliseconds
    check took >= ms(300) + PrepHandoffMs - 5 and
      took < ms(300) + PrepHandoffMs + 2_000 * Slow
    check r.available and r.outcomes.len == 2
    for o in r.outcomes:
      check o.kind == poTimedOut
    check stalledForTests() == 1
    check stopper[0].prepares.load == 0 and stopper[1].prepares.load == 0
    openStallForTests()
    rt.finish()

  test "[IMPL-DECISION G563] cancelPreparation during the phase: the waiting call returns at once, its calls are cancelled, and the shutdown completes":
    let (rt, e) = bootPrep(prepDeployment(work / "prep-cancel", @[0]))
    check waitUntil(e.isReady(stopperInstance(0)))
    check waitService()
    var t: Thread[(int, int)]
    startPhase(t, 20_000, 30_000)
    check holding(0)
    let t0 = getMonoTime()
    cancelPreparation(RtId)
    check waitUntil(
      proc(): bool =
        phaseDone.load,
      seconds = 5 * Slow,
    )
    check (getMonoTime() - t0).inMilliseconds < 1_000 * Slow
    joinThread(t)
    check phaseKind.load == ord(poTimedOut)
    check waitUntil(
      proc(): bool =
        stopper[0].cancelled.load == 1
    )
    check e.noRoutes()
    rt.finish()

  test "[IMPL-DECISION G565] a second prepareForShutdown joins the first and returns its report; nothing is called twice":
    let (rt, e) = bootPrep(prepDeployment(work / "prep-join", @[0]))
    check waitUntil(e.isReady(stopperInstance(0)))
    check waitService()
    var t: Thread[(int, int)]
    startPhase(t, 500, 30_000)
    check holding(0)
    let r = prepareForShutdown(RtId, [stopperPrep(0)], prepareGraceMs = ms(30_000))
    check r.kindOf(stopperInstance(0)) == Opt.some(poPrepared)
    joinThread(t)
    check phaseKind.load == ord(poPrepared)
    check stopper[0].prepares.load == 1
    rt.finish()

  test "[IMPL-DECISION G562] what is refused or fails is one line and skipped: an invalid request, an unknown method, an instance not ready; the stop after it proceeds":
    # The refusal of a marked method is test_orchestration's case: the stopper
    # marks no payload, since a refc build refuses every route to a contract
    # that does (DECISIONS G277).
    let (rt, e) = bootPrep(prepDeployment(work / "prep-refused", @[0, 1]))
    let s0 = stopperInstance(0)
    let s1 = stopperInstance(1)
    check waitUntil(e.isReady(s0))
    check waitUntil(e.isReady(s1))
    check waitService()
    let bogus = stopperPrep(
      0,
      request = Opt.some(
        @[0xA1'u8, 0x65, byte('b'), byte('o'), byte('g'), byte('u'), byte('s'), 0x01]
      ),
    )
    let b = prepareForStop(RtId, StopperModule, s0, [bogus]).outcomeOf(s0).get
    check b.kind == poFailed and b.code == ecInvalidParams
    let n = prepareForStop(
        RtId, StopperModule, s0, [stopperPrep(0, methodName = "nope", undo = false)]
      )
      .outcomeOf(s0).get
    check n.kind == poFailed and n.code == ecModule and n.note == "no such method"
    check stopper[0].prepares.load == 0
    check e.stop(s1).tryGet.state == msUnloaded
    let nr = prepareForStop(RtId, StopperModule, s1, [stopperPrep(1)]).outcomeOf(s1).get
    check nr.kind == poNotReady
    check "preparation stopper-1 prepare: not-ready" in diagText()
    check e.stop(s0).tryGet.state == msUnloaded
    check e.noRoutes()
    rt.finish()

  test "[IMPL-DECISION G563] quiescing: a module that fails during the phase gets no recovery until the shutdown; with no shutdown, quiescing ends at its limit and it is recovered":
    var (rt, e) = bootPrep(prepDeployment(work / "prep-quiesce", @[0], flakies = @[0]))
    check waitUntil(e.isReady(stopperInstance(0)))
    check waitUntil(e.isReady(flakyInstance(0)))
    check waitService()
    var t: Thread[(int, int)]
    startPhase(t, 600, 30_000)
    check holding(0)
    e.reportFailure(flakyInstance(0))
    check waitUntil(
      proc(): bool =
        e.state(flakyInstance(0)) == msError
    )
    joinThread(t)
    check phaseKind.load == ord(poPrepared)
    sleep(int(ms(500)))
    check recovers(flakyInstance(0)) == 0
    rt.finish()
    check recovers(flakyInstance(0)) == 0
    # No shutdown follows: quiescing ends at its limit, and the failure is
    # recovered then.
    resetFlaky()
    resetStopper()
    clearOrchestratorFaultsForTests()
    setQuiesceLimitForTests(ms(300))
    (rt, e) =
      bootPrep(prepDeployment(work / "prep-quiesce-limit", @[0], flakies = @[0]))
    check waitUntil(e.isReady(stopperInstance(0)))
    check waitUntil(e.isReady(flakyInstance(0)))
    check waitService()
    startPhase(t, 400, 30_000)
    check holding(0)
    e.reportFailure(flakyInstance(0))
    joinThread(t)
    check recovers(flakyInstance(0)) == 0
    check waitUntil(
      proc(): bool =
        "quiescing ended: no shutdown followed" in diagText()
    )
    check waitUntil(
      proc(): bool =
        recovers(flakyInstance(0)) >= 1
    )
    # The phase ended with its limit: nothing is left to end.
    check endPreparation(RtId).outcomes.len == 0
    check stopper[0].resumes.load == 0
    rt.finish()

  test "[IMPL-DECISION G563] endPreparation after a phase no shutdown followed: quiescing ends, each prepared instance is undone, prerequisites first; a later failure is recovered":
    let (rt, e) = bootPrep(
      prepDeployment(
        work / "prep-end",
        @[0, 1],
        flakies = @[0],
        ordering = order([(stopperInstance(0), stopperInstance(1))]),
      )
    )
    for id in [stopperInstance(0), stopperInstance(1), flakyInstance(0)]:
      check waitUntil(e.isReady(id))
    check waitService()
    let es = [stopperPrep()]
    let r = prepareForShutdown(RtId, es, prepareGraceMs = ms(10_000))
    check r.outcomes.len == 2
    let u = endPreparation(RtId, prepareGraceMs = ms(10_000))
    check u.available and u.outcomes.len == 2
    check u.kindOf(stopperInstance(0)) == Opt.some(poPrepared)
    check u.kindOf(stopperInstance(1)) == Opt.some(poPrepared)
    check resumeTimesNs(1)[0] < resumeTimesNs(0)[0] # the prerequisite first
    check "quiescing ended: the shutdown was not accepted" in diagText()
    # Nothing left to end.
    check endPreparation(RtId).outcomes.len == 0
    e.reportFailure(flakyInstance(0))
    check waitUntil(
      proc(): bool =
        recovers(flakyInstance(0)) >= 1
    )
    check e.noRoutes()
    rt.finish()

  test "[IMPL-DECISION G562] under capability-authority: with P5's route grant the preparation runs; without it `failed NOT_AUTHORISED`, skipped with its line, and nothing else is refused":
    for route in [true, false]:
      resetStopper()
      clearDiag()
      var c = prepDeployment(work / ("prep-ca-" & $route), @[0], authority = true)
      c.policy.arm_Capability_authority.policy = prepPolicy(route)
      let (rt, e) = bootPrep(c)
      check waitUntil(e.isReady(stopperInstance(0)))
      check waitService()
      let r = prepareForStop(RtId, StopperModule, stopperInstance(0), [stopperPrep(0)])
      let o = r.outcomeOf(stopperInstance(0)).get
      if route:
        check o.kind == poPrepared
        if o.kind != poPrepared:
          echo "    outcome: ", o.kind, " ", o.code, " ", o.note
        check stopper[0].prepares.load == 1
      else:
        check o.kind == poFailed and o.code == ecNotAuthorised
        check o.note.startsWith("establish_route: ")
        check "preparation stopper-0 prepare: failed NOT_AUTHORISED" in diagText()
        check stopper[0].prepares.load == 0
      check e.stop(stopperInstance(0)).isOk
      check e.noRoutes()
      rt.finish()

  test "[IMPL-DECISION G1248] P8 setExternalRecoveryPredicate (D2-C4): intercepts stepRecover across 4f/4g/4h while leaving stepStart (intentUninitialized) and non-matching instances intact":
    let dir = work / "ext-recovery-p8"
    let s = value(
      defaults = starts(0, 1),
      restart = Opt.some(restart(initial = 15, maxMs = 60, attempts = 5)),
    )
    proc extPred(
        runtimeId, module, instance: string
    ): bool {.nimcall, gcsafe, raises: [].} =
      runtimeId == RtId and instance == flakyInstance(0)

    setExternalRecoveryPredicate(RtId, extPred)
    defer:
      setExternalRecoveryPredicate(RtId, nil)

    # Phase 1: intentUninitialized -> stepStart MUST still run for BOTH flaky-0
    # (matching predicate) and flaky-1 (non-matching)!
    resetFlaky()
    clearDiag()
    let (rt1, e1) = boot(deployment(dir, Opt.some(s), @[0, 1]))
    check waitUntil(e1.isReady(flakyInstance(0)))
    check waitUntil(e1.isReady(flakyInstance(1)))

    # Phase 2 (branch 4h live error): reportFailure on BOTH flaky-0 and flaky-1 ->
    # flaky-1 MUST be auto-recovered by lcn_orchestrator, while flaky-0 MUST stay
    # in error (stepRecover intercepted by P8, 0 recover attempts!).
    e1.reportFailure(flakyInstance(0))
    e1.reportFailure(flakyInstance(1))
    check waitUntil(
      proc(): bool =
        recovers(flakyInstance(1)) >= 1 and e1.isReady(flakyInstance(1))()
    )
    sleep(ms(180))
    check recovers(flakyInstance(0)) == 0
    check e1.view(flakyInstance(0)).tryGet.state == msError
    rt1.finish()

    # Phase 3 (branch 4f firstPass & 4g not live after clean restart): both
    # flaky-0 (persisted error/requested) and flaky-1 (persisted unloaded/requested
    # after shutdown) restart. flaky-1 recovers on firstPass; flaky-0 MUST NOT be
    # recovered by lcn_orchestrator!
    resetFlaky()
    clearDiag()
    let (rt2, e2) = boot(deployment(dir, Opt.some(s), @[0, 1]))
    check waitUntil(e2.isReady(flakyInstance(1)))
    sleep(ms(180))
    check recovers(flakyInstance(0)) == 0
    check e2.view(flakyInstance(0)).tryGet.state != msReady
    rt2.finish()
