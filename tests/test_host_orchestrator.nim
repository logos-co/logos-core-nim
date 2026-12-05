## The library's reference orchestrator for a C host (DECISIONS G954-G956;
## RUNTIME §13, §10.1): `liblogos_runtime` built as `test_host_dylib` builds
## it, and `host/orch_host.c`, a program that includes only `logos_runtime.h`,
## links against it and never registers the orchestrator. Its configurations
## set `builtin_orchestrator`, so the library registers `lcn_orchestrator` at
## `start`; the program registers only its own C modules, `stopper` among them.
##
## Each case starts the program, writes its commands and reads its results.
## The program points its standard error at a file before
## `logos_runtime_create`, as an app points it at its log, and the
## orchestrator's lines are read there. The Runtime's store is read as
## `runtime/store` writes it: whole, by atomic replace.
##
## A case's configuration is this suite's Nim code, as the app's generator is
## at build time: the orchestrator's settings, its declaration and, under
## `capability-authority`, its grants from `orchestratorNeeds` (P3-P5).

import std/[monotimes, os, osproc, sequtils, streams, strutils, times]
import unittest2
import logos_sdk_common/testing/repopaths
import logos_sdk_common/abi/host
import logos_sdk_common/cbor
import ../src/logos_core/runtime/host_config_types except
  LcnAuthorityPolicy, LcnAuthorityPolicyAuditMap
import ../src/logos_core/runtime/store_types
import ../src/logos_core/orchestration
import ../src/logos_core/testing/authfixture except
  LogosNSRuntimeModuleInstanceAddress, LogosNSRuntimeModuleInstanceId,
  LogosNSRuntimeModuleName, LogosNSRuntimeModuleProviderAddress,
  LogosNSRuntimeModuleProviderId, LogosNSRuntimeModuleStateAssignmentId,
  LogosNSRuntimeRouteId, LogosNSRuntimeRuntimeInstanceId
import ../src/logos_core/testing/slowdown
import ./support/[hostbuild, withoutloader]
import logos_sdk_common/testing/testdirs, logos_sdk/testing/kitbuild

let
  repo = repoRoot(1)
  work = scratchBase(repo / "build") / "host-orchestrator" / kitVariant
  library = buildRuntimeLibrary()
  program = buildHostProgram(library, "orch_host")
removeDir(work)
createDir(work)

const
  Orch = "orch"
  Ca = "ca"
  CaModule = "logos_capability_authority"
  RtId = "rt-c1"
  Patience = 60 * Slow
    ## Seconds a case waits for what will happen; only a failing case waits
    ## this long.
  Prefix = "lcn_orchestrator: "

# The deployment -----------------------------------------------------------------------

proc staticModule(instance, module, binding: string): LcnAppModule =
  LcnAppModule(
    instance: instance,
    module: module,
    implementation: LcnAppImplementation(
      kind: LcnAppImplementationKind.Direct_static,
      arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: binding),
    ),
  )

proc idle(instance: string): LcnAppModule =
  staticModule(instance, "idle_module", "idle")

proc backoff(initialMs = 50, maxMs = 400): LcnOrchestratorRestart =
  LcnOrchestratorRestart(
    kind: LcnOrchestratorRestartKind.Backoff,
    arm_Backoff: LcnOrchestratorRestartARBackoffMap(
      initial_delay_ms: uint32(initialMs * Slow),
      max_delay_ms: uint32(maxMs * Slow),
      multiplier: 2,
      max_attempts: Opt.some(8'u32),
      stable_ms: uint32(200 * Slow),
    ),
  )

func disabled(): LcnOrchestratorRestart =
  ## The kind a phone's settings give storage, delivery and rln (G956).
  LcnOrchestratorRestart(
    kind: LcnOrchestratorRestartKind.Disabled,
    arm_Disabled: LcnOrchestratorRestartARDisabledMap(),
  )

proc orchValue(
    starts: seq[(string, string)],
    overrides: seq[(string, LcnOrchestratorRestart)] = @[],
    authority = false,
): OrchestratorSettings =
  ## Startup defaults that start each (module, instance), the back-off policy,
  ## and `overrides` per instance.
  result = OrchestratorSettings(
    restart: Opt.some(backoff()), resync_ms: Opt.some(uint32(500 * Slow))
  )
  if starts.len > 0:
    result.defaults =
      Opt.some(starts.mapIt(LcnOrchestratorDefault(module: it[0], instance: it[1])))
  if overrides.len > 0:
    result.overrides = Opt.some(
      overrides.mapIt(LcnOrchestratorOverride(instance: it[0], restart: it[1]))
    )
  if authority:
    result.authority = Opt.some(LcnOrchestratorTarget(module: CaModule, instance: Ca))

proc orchestrator(s: OrchestratorSettings): LcnAppModule =
  ## The orchestration instance on the library's own binding: its declaration
  ## (P3) and value (P4), as an app's generator writes them.
  result = staticModule(Orch, OrchestratorModule, OrchestratorBinding)
  result.state_assignment = Opt.some("orch-state")
  result.configuration = Opt.some(orchestratorDeclaration().tryGet)
  result.provisioned_configuration = Opt.some(encodeSettings(s).tryGet)

proc policyFor(
    s: OrchestratorSettings, stopper: string, stops: seq[string]
): host_config_types.LcnAuthorityPolicy =
  ## The orchestrator's grants from `orchestratorNeeds(s)` (P5): its methods
  ## and `start_module` on every instance, with every subscription, and the
  ## execution of the instances it starts. `stopper` may stop `stops`; nothing
  ## else is granted.
  let n = orchestratorNeeds(s).tryGet
  var methods = n.everyInstance
  methods.add("start_module")
  var starts: seq[string]
  for o in n.origins:
    check o.methodName == "start_module"
    starts.add(o.instance)
  let bytes = policyBytes(
    @[
      allowRule(
        subject(instances = @[Orch]),
        @[
          rcPattern(methods = decls(methods.mapIt(declName(it)))),
          mePattern(
            subject(instances = starts),
            @[policy_types.LcnApModuleExecutionActionsLIChoiceKind.Start],
          ),
        ],
      ),
      allowRule(
        subject(instances = @[stopper]),
        @[
          rcPattern(methods = decls(@[declName("stop_module")])),
          mePattern(
            subject(instances = stops),
            @[policy_types.LcnApModuleExecutionActionsLIChoiceKind.Stop],
          ),
        ],
      ),
    ]
  )
  host_config_types.LcnAuthorityPolicy.fromCbor(decodeCbor(bytes).tryGet).tryGet

proc deployment(
    dir: string, s: OrchestratorSettings, modules: seq[LcnAppModule], builtin = true
): LcnAppConfig =
  ## `orchestration` names the instance on `lcn_orchestrator`; `store_dir`
  ## keeps intents across a start, `state_root` the orchestrator's accounting.
  result = LcnAppConfig(
    runtime: LcnAppRuntime(
      work_dir: dir / "w",
      state_root: Opt.some(dir / "state"),
      store_dir: Opt.some(dir / "store"),
      runtime_instance_id: Opt.some(RtId),
      stop_deadline_ms: Opt.some(uint32(2_000 * Slow)),
    ),
    policy: LcnAppPolicy(kind: LcnAppPolicyKind.Allow_all),
    orchestration: Orch,
    modules: @[orchestrator(s)] & modules,
  )
  if builtin:
    result.builtin_orchestrator = Opt.some(true)

proc withAuthority(c: var LcnAppConfig, policy: host_config_types.LcnAuthorityPolicy) =
  ## The library's own Capability Authority, which `policy` selects.
  var ca = staticModule(Ca, CaModule, CaModule)
  ca.state_assignment = Opt.some("ca-state")
  c.modules.add(ca)
  c.policy = LcnAppPolicy(
    kind: LcnAppPolicyKind.Capability_authority,
    arm_Capability_authority: LcnAppPolicyARCapabilityAuthorityMap(
      authority: Ca, policy: policy, evaluation_deadline_ms: Opt.some(10_000'u32)
    ),
  )

# The program ---------------------------------------------------------------------------

type Host = object
  p: Process
  err: string ## the file its standard error goes to

var launches = 0

proc launch(c: LcnAppConfig, dir: string, mode = "run"): Host =
  inc launches
  createDir(dir)
  let path = dir / ("config-" & $launches & ".cbor")
  writeFile(path, c.encode.get)
  result.err = dir / ("stderr-" & $launches & ".txt")
  result.p = startProcess(program, args = [path, result.err, mode], options = {})

proc next(h: Host): (string, int, string) =
  ## The program's next result line: what, the code and the message.
  var line = ""
  if not h.p.outputStream.readLine(line):
    return ("eof", -1, "")
  let parts = line.split(' ', maxsplit = 2)
  checkpoint "orch_host: " & line
  (
    parts[0],
    (if parts.len > 1: parseInt(parts[1]) else: -1),
    (if parts.len > 2: parts[2] else: ""),
  )

proc expect(h: Host, what: string): (int, string) =
  ## The code and message of the next result, which must be `what`'s.
  let (w, code, message) = h.next()
  check w == what
  (code, message)

proc send(h: Host, command: string) =
  h.p.inputStream.write(command & "\n")
  h.p.inputStream.flush()

proc ask(h: Host, command, what: string): int =
  h.send(command)
  h.expect(what)[0]

proc finish(h: var Host) =
  ## `end`: request, wait and destroy, each OK, and the program exits 0.
  h.send("end")
  check h.expect("request_shutdown")[0] == 0
  check h.expect("wait_for_shutdown")[0] == 0
  check h.expect("destroy")[0] == 0
  check h.p.waitForExit() == 0
  h.p.close()

proc diagnostics(h: Host): string =
  try:
    readFile(h.err)
  except IOError:
    ""

proc waitUntil(cond: proc(): bool {.closure.}, seconds = Patience): bool =
  let until = getMonoTime() + initDuration(seconds = seconds)
  while getMonoTime() < until:
    if cond():
      return true
    sleep(5)
  cond()

proc says(h: Host, text: string): proc(): bool =
  result = proc(): bool =
    (Prefix & text) in h.diagnostics

# The store ---------------------------------------------------------------------------

proc stored(dir, instance: string): Opt[LcnRsInstance] =
  ## The instance as the store last recorded it; none before it was written.
  let path = dir / "store" / "runtime-state.cbor"
  let text =
    try:
      readFile(path)
    except IOError:
      return Opt.none(LcnRsInstance)
  let s = LcnRsState.decode(text.toOpenArrayByte(0, text.high)).valueOr:
    return Opt.none(LcnRsInstance)
  for x in s.instances.withoutLoader:
    if x.instance == instance:
      return Opt.some(x)
  Opt.none(LcnRsInstance)

proc isReady(dir, instance: string): proc(): bool =
  result = proc(): bool =
    let x = stored(dir, instance)
    x.isSome and x.get.state.kind == LcnRsInstanceStateChoiceKind.Ready

proc isStopped(dir, instance: string): proc(): bool =
  result = proc(): bool =
    let x = stored(dir, instance)
    x.isSome and x.get.intent.kind == LcnRsInstanceIntentChoiceKind.Stopped and
      x.get.state.kind == LcnRsInstanceStateChoiceKind.Unloaded

proc all(conds: varargs[proc(): bool]): proc(): bool =
  let cs = @conds
  result = proc(): bool =
    for c in cs:
      if not c():
        return false
    true

# The cases ---------------------------------------------------------------------------

suite "run.host-orchestrator: the built-in orchestrator for a C host (G954-G956)":
  test "[RUN-0025] [IMPL-DECISION G954] killed and started again on the same store: the kept instance runs again, and a stopped one is not started by its default again; ten runs":
    # [SPEC RUNTIME l.185] Startup defaults apply only while the intent is
    # `uninitialized`. Two instances have start defaults; `stopper`, a C
    # module, stops one through Runtime Control under its grant in the
    # policy. With `store_dir` the intents survive SIGKILL, so the second
    # start finds `a` requested (recovered: it was running) and `b` stopped
    # (left alone: its default is not applied again).
    let starts = @[("idle_module", "a"), ("idle_module", "b"), ("stopper", "stopper")]
    let s = orchValue(starts, authority = true)
    for run in 1 .. 10:
      checkpoint "run " & $run
      let dir = work / "kill" / $run
      removeDir(dir)
      var c = deployment(
        dir, s, @[idle("a"), idle("b"), staticModule("stopper", "stopper", "stopper")]
      )
      c.withAuthority(policyFor(s, "stopper", @["b"]))
      var h = launch(c, dir)
      check h.expect("create")[0] == 0
      check h.expect("start")[0] == 0
      check waitUntil(
        all(isReady(dir, "a"), isReady(dir, "b"), isReady(dir, "stopper"))
      )
      check h.ask("stop idle_module b", "stop") == 0
      check waitUntil(isStopped(dir, "b"))
      # `store.cddl` keeps `intent_revision` with a requested intent only: a
      # stopped one is the bare `stopped`, and that is what must survive.
      check stored(dir, "b").get.intent.kind == LcnRsInstanceIntentChoiceKind.Stopped
      h.p.kill()
      discard h.p.waitForExit()
      h.p.close()
      # The same configuration and directories.
      h = launch(c, dir)
      check h.expect("create")[0] == 0
      check h.expect("start")[0] == 0
      check waitUntil(all(h.says("recover_module a: answered"), isReady(dir, "a")))
      # The first reconciliation pass decided every instance before it
      # recovered `a`; a start of `b` would have been asked in that pass.
      sleep(300 * Slow)
      let after = stored(dir, "b").get
      check after.intent.kind == LcnRsInstanceIntentChoiceKind.Stopped
      check after.intent_revision.isNone
      check after.state.kind == LcnRsInstanceStateChoiceKind.Unloaded
      check (Prefix & "start_module b") notin h.diagnostics
      h.finish()

  test "[RUN-0684] [IMPL-DECISION G956] under a \"disabled\" override a failed instance gets no recover_module; under back-off its twin does":
    let dir = work / "disabled"
    let failing = staticModule("f-off", "failing_module", "failing")
    var twin = staticModule("f-on", "failing_module", "failing")
    let s = orchValue(
      @[("failing_module", "f-off"), ("failing_module", "f-on")],
      overrides = @[("f-off", disabled())],
    )
    var h = launch(deployment(dir, s, @[failing, twin]), dir)
    check h.expect("create")[0] == 0
    check h.expect("start")[0] == 0
    check waitUntil(
      all(
        h.says("f-off: the restart policy is disabled: no recovery"),
        h.says("recover_module f-on: answered"),
      )
    )
    check (Prefix & "recover_module f-off") notin h.diagnostics
    h.finish()

  test "[IMPL-DECISION G954] with the flag the host's own registration of lcn_orchestrator is refused, naming the flag":
    let dir = work / "refused"
    var h = launch(deployment(dir, orchValue(@[]), @[]), dir, "register")
    check h.expect("create")[0] == 0
    let (code, message) = h.expect("register")
    check code == 2 # LOGOS_ERR_INVALID_PARAMS
    check "builtin_orchestrator" in message
    check h.expect("destroy")[0] == 0
    check h.p.waitForExit() == 0
    h.p.close()

  test "[IMPL-DECISION G954] without the flag nothing is implied: an instance on lcn_orchestrator the host did not register is refused at start, as before":
    let dir = work / "unregistered"
    var h = launch(deployment(dir, orchValue(@[]), @[], builtin = false), dir)
    check h.expect("create")[0] == 0
    let (code, message) = h.expect("start")
    check code == 2 # LOGOS_ERR_INVALID_PARAMS
    check "names static binding lcn_orchestrator, which is not registered" in message
    check h.expect("request_shutdown")[0] == 0
    check h.expect("wait_for_shutdown")[0] == 0
    check h.expect("destroy")[0] == 0
    check h.p.waitForExit() == 0
    h.p.close()

  test "[IMPL-DECISION G955] with no sink set, the orchestrator's lines reach standard error":
    let dir = work / "stderr"
    var h =
      launch(deployment(dir, orchValue(@[("idle_module", "a")]), @[idle("a")]), dir)
    check h.expect("create")[0] == 0
    check h.expect("start")[0] == 0
    check waitUntil(
      all(h.says("operational"), h.says("start_module a: answered ready"))
    )
    h.finish()
    for line in h.diagnostics.splitLines:
      if line.len > 0:
        check line.startsWith(Prefix)

  test "[RUN-0724] [IMPL-DECISION G954] start returns once orchestration is ready, while a module it starts is still initializing":
    # [SPEC RUNTIME l.3836-3837] Startup does not wait for every ordinary
    # module: `gated` stays in its initialization until the host opens it.
    let dir = work / "readiness"
    var h = launch(
      deployment(
        dir,
        orchValue(@[("gated_module", "g")]),
        @[staticModule("g", "gated_module", "gated")],
      ),
      dir,
    )
    check h.expect("create")[0] == 0
    check h.expect("start")[0] == 0
    check h.ask("entered", "entered") == 1
    check not isReady(dir, "g")()
    check h.ask("open", "open") == 0
    check waitUntil(isReady(dir, "g"))
    h.finish()
