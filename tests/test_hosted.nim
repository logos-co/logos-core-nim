## Hosted realization at engine level (Tier 4b step 4b-3, part 4b-3.1a;
## DECISIONS I91, G264-G268, G271, G272; plan §4.3): an engine with a Module
## Host program (`EngineConfig.moduleHost`), 4b-1's Module Loader realizing
## `hosted_dynamic` records through real `logos-module-host` processes, and
## the probe module (`tests/kit/probe_impl.nim`), consumer-only, which reads
## what to do from its state directory and writes what it saw there.
##
## The same library realized `direct_dynamic` on an engine with the same
## Runtime instance id is the reference: what the probe sees through Runtime
## Control in a host is what it sees in process (RUNTIME l.905).
##
## S-1 (the Loader's capabilities with and without a host program) is in
## `test_loader`. Part 4b-3.1b adds S-4's request after the attempt ended and
## the ends of a host, S-7 to S-16 (G268-G270, G275); S-18, a stopping hosted
## consumer's calls, is in `test_hosted_routes` (part 4b-3.3). S-19 shows the
## release waiting for a handler still running (G267). After every case no
## host of this build is left.

when defined(posix) or defined(windows):
  import std/[atomics, monotimes, os, sequtils, strutils, tables, times, typedthreads]
  when defined(posix):
    import std/posix except Time
    import ../src/logos_core/testing/childbuild
  import unittest2
  import logos_sdk_common/testing/repopaths
  import ./kit/notes
  import ../src/logos_core/testing/sanitizerenv
  when defined(linux):
    import ../src/logos_core/testing/corelimits
  import ../src/logos_core/runtime/engine
  import ../src/logos_core/sandbox
  import ../src/logos_core/runtime/[carrierid, hostlock, hostsup, store]
  import logos_sdk_common/abi/types
  import logos_sdk_common/cbor
  import logos_sdk_common/commitment
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/iface/[accept, outcome, surface]
  import logos_sdk_common/codegen/common_types
  import ../src/logos_core/authority/scopes except
    LogosNSRuntimeModuleInstanceAddress, LogosNSRuntimeModuleInstanceId,
    LogosNSRuntimeModuleName, LogosNSRuntimeModuleProviderAddress,
    LogosNSRuntimeModuleProviderId, LogosNSRuntimeModuleStateAssignmentId,
    LogosNSRuntimeRouteId, LogosNSRuntimeRuntimeInstanceId
  import ../src/logos_core/loader/contract
  import logos_sdk_common/pins
  import
    ./support/[coretuner, fakeca, withoutloader],
    ../src/logos_core/testing/[modulehostbuild, shortdir, signals],
    logos_sdk_common/testing/kitruntime,
    logos_sdk/testing/kitbuild
  when defined(windows):
    import ./support/winproc
  import logos_sdk/testing/fixtures/meter_impl
  import logos_sdk/testing/generated/meter_module_calls

  let
    repo = repoRoot(1)
    work = scratchBase(repo / "build") / hostFormDir("hosted") / kitVariant
  removeDir(work)
  createDir(work)

  include ./support/routefixture
  include ./support/configrc

  # [R10] A route with a hosted end is local-transport: its endpoints go
  # under a short private base, `<base>/e<n>/<8 hex>/logos_meter_module.sock`.
  let shortBase = makeShortBase("lcnhs", "/e999/12345678/logos_meter_module.sock")

  const
    RuntimeId = "0b6f2d4e-8a1c-4f3b-9d2e-7c5a1b3e9f40"
      ## both engines of a comparison: the probe's own address is the same
    ModuleStateEv = "logos.runtime_control.module_state_changed_event"

  let
    hostProgram = moduleHostProgram()
    probeLib = buildKitLibrary("probe_impl.nim", "probe")

  # Set-up -------------------------------------------------------------------------------

  proc digestOf(path: string): array[32, byte] =
    var h: Blake3Hasher
    h.init()
    let bytes = readFile(path)
    h.update(bytes.toOpenArrayByte(0, bytes.high))
    h.finish()

  let probeDigest = digestOf(probeLib)

  proc probe(
      hosted = true, placement = "process", digest = probeDigest, state = "p"
  ): ModuleRecord =
    ## The probe library, `hosted_dynamic` or `direct_dynamic`, with state
    ## assignment `state`.
    ModuleRecord(
      module: "probe_module",
      strategy: (if hosted: stHostedDynamic else: stDirectDynamic),
      placement: (if hosted: placement else: ""),
      artifact: ArtifactRecord(
        id: "probe", localPath: probeLib, hash: digest, hashSuite: HashSuiteId
      ),
      stateAssignment: Opt.some(state),
    )

  proc hostedConfig(host = true, extra: seq[StaticRegistration] = @[]): EngineConfig =
    ## The fixture's configuration with a state root, the fixed Runtime
    ## instance id, and with `host` the Module Host program.
    result = config(extra = extra)
    result.runtimeInstanceId = RuntimeId
    result.stateRoot = Opt.some(result.workDir / "state")
    result.endpointDir = shortBase / ("e" & $engines)
    if host:
      result.moduleHost = Opt.some(hostProgram)
      result.moduleHostEnv = @SanitizerEnv

  proc prepareAt(cfg: EngineConfig, state: string, commands: varargs[string]): string =
    ## The state directory `state`, holding the probe's `commands`.
    result = cfg.stateRoot.get / state
    createDir(result)
    writeFile(result / "probe.cmd", commands.join("\n") & "\n")

  proc prepare(cfg: EngineConfig, commands: varargs[string]): string =
    ## The probe's state directory, holding `commands` before its start.
    cfg.prepareAt("p", commands)

  proc lines(dir, file: string): seq[string] =
    notesOf(dir, file)

  func hex(b: openArray[byte]): string =
    for x in b:
      result.add(toHex(x, 2).toLowerAscii)

  func text(b: openArray[byte]): string =
    result = newString(b.len)
    for i, x in b:
      result[i] = char(x)

  proc hostsLeft(): seq[int] =
    hostPids(hostProgram)

  proc noHostLeft(): bool =
    waitUntil(
      proc(): bool =
        hostsLeft().len == 0
    )

  proc failureOf(v: InstanceView): string =
    if v.failure.isSome: v.failure.get.classification else: ""

  proc address(e: Engine, instance: string): LogosNSRuntimeModuleInstanceAddress =
    LogosNSRuntimeModuleInstanceAddress(
      runtime_instance_id: e.runtimeInstanceId, module_instance_id: instance
    )

  proc summary(
      rc: ptr LogosRuntimeControlBinding, e: Engine, instance: string
  ): LogosNSRuntimeControlGetExecutionSummaryResponse =
    let r = rcCall(
      rc,
      "get_execution_summary",
      encode(
        LogosNSRuntimeControlGetExecutionSummaryRequest(target: e.address(instance))
      ).tryGet,
    )
    check r.code == ecOk
    LogosNSRuntimeControlGetExecutionSummaryResponse.decode(r.response).tryGet

  proc realizations(e: Engine): int =
    e.loaderJournalForTests().countIt(it.meth == $lmRealize)

  proc settled(dir, file: string, atLeast: int): seq[string] =
    ## `file`'s lines once there are `atLeast` and no more arrive for a while.
    ## [IMPL] The wait is bounded per line, not for all of them: each of a
    ## host's deliveries crosses the carrier and two threads on each side, one
    ## at a time (G178), about 135 ms on a loaded Mac, and a CI runner five
    ## times slower than framework.lan passed one bound for all of S-5's
    ## (2026-11-15).
    var seen = lines(dir, file).len
    while seen < atLeast:
      let before = seen
      if not waitUntil(
        proc(): bool =
          lines(dir, file).len > before
      ):
        break
      seen = lines(dir, file).len
    var last = -1
    while true:
      result = lines(dir, file)
      if result.len == last:
        return
      last = result.len
      sleep(150 * Slow)

  type Transition = (string, string, string) ## instance, state, failure

  proc transitions(e: Engine): seq[Transition] =
    for c in e.changes().withoutLoader:
      result.add((c.view.instance, $c.view.state, c.view.failureOf))

  proc byInstance(t: seq[Transition]): seq[Transition] =
    ## Each instance's transitions, in their order, instance after instance.
    ## A stop is answered once accepted (RUNTIME l.3551-3556), so its
    ## completion may come before or after another instance's transition.
    var order: seq[string]
    for x in t:
      if x[0] notin order:
        order.add(x[0])
    for i in order:
      for x in t:
        if x[0] == i:
          result.add(x)

  # S-2, S-3 ---------------------------------------------------------------------------

  suite "run.hosted: a hosted consumer (RUNTIME §4.2.1; LOADER §5.2, §12)":
    teardown:
      leftover()
      check noHostLeft()

    test "[RUN-0169] [LDR-0045] [LDR-0149] [IMPL-DECISION G442] S-2 a hosted consumer-only probe is ready in a process of its own, with the Runtime's five sanitizer variables; no record or answer names the host program, the artifact, the work directory or the host's process":
      let want = deliverySettings()
      let cfg = hostedConfig()
      let dir = cfg.prepare("env", "env-of " & SanitizerEnv.join(" "))
      let e = fixtureEngine(cfg)
      let (_, rc) = e.startClient("c")
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      check lines(dir, "inits") == @["init"]
      let pids = hostsLeft()
      check pids.len == 1
      # [plan R4] The host's environment holds allow-listed names only (on
      # macOS, CoreFoundation sets its own in the process when it is absent;
      # H-14 shows the spawn passes none).
      for name in lines(dir, "env"):
        check name in SanitizerEnv or
          (defined(macosx) and name == "__CF_USER_TEXT_ENCODING") or
          (defined(windows) and name.toLowerAscii in ["systemroot", "path"])
      # [G442] All five, each with the value the Runtime's process has: a
      # sanitizer check's `log_path` reaches the host.
      check lines(dir, "envof") == want.mapIt(it[0] & "=" & it[1])
      let s = rc.summary(e, "p")
      type
        R = LogosNSRuntimeControlGetExecutionSummaryResponseRealizationChoiceKind
        K = LogosNSRuntimeControlExecutionSelectionImplementationChoiceKind
        P =
          LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicPlacementChoiceKind

      check s.realization.kind == R.Current
      check s.selection.isSome
      let impl = s.selection.get.implementation
      check impl.kind == K.Hosted_dynamic
      if impl.kind == K.Hosted_dynamic:
        check impl.arm_Hosted_dynamic.placement.kind == P.Process
      let answers = @[
        rcCall(
          rc,
          "get_execution_summary",
          encode(
            LogosNSRuntimeControlGetExecutionSummaryRequest(target: e.address("p"))
          ).tryGet,
        ),
        rcCall(
          rc, "list_modules", encode(LogosNSRuntimeControlListModulesRequest()).tryGet
        ),
        rc.readiness("probe_module", Opt.some("p")),
      ]
      for a in answers:
        check a.code == ecOk
        let t = text(a.response)
        for secret in [hostProgram, probeLib, cfg.workDir, dir]:
          check secret notin t
      for line in e.diagnostics():
        for secret in @[hostProgram, probeLib, cfg.workDir, dir] & pids.mapIt($it):
          check secret notin line
      check e.stop("p").tryGet.state == msUnloaded
      check lines(dir, "destroyed") == @["destroyed"]
      check rc.summary(e, "p").realization.kind == R.Absent
      check noHostLeft()
      e.finish()

    when defined(linux):
      test "[IMPL] [IMPL-DECISION G795] the Runtime passes the core dump switch on: a host's command line and its limits with it off and on; this process's own do not change":
        let inherited = inheritedSettings()
        for allowed in [false, true]:
          var cfg = hostedConfig()
          cfg.allowCoreDumps = allowed
          discard cfg.prepare()
          let e = fixtureEngine(cfg)
          discard e.create(probe(), "p").tryGet
          check e.start("p").tryGet.state == msReady
          let pids = hostsLeft()
          check pids.len == 1
          if pids.len == 1:
            var want = @["logos-module-host", "--parent=" & $getCurrentProcessId()]
            if allowed:
              want.add("--allow-core-dumps")
              check coreSettings(pids[0]).restored(inherited)
            else:
              check coreSettings(pids[0]) == inherited.offUnder
            check commandLine(pids[0]) == want
          check coreSettings(getCurrentProcessId()) == inherited
          check e.stop("p").tryGet.state == msUnloaded
          check noHostLeft()
          e.finish()

    when defined(windows):
      test "[IMPL-DECISION G332] [IMPL-DECISION G745] a Module Host runs without SeBackup and SeRestore, which an elevated Runtime's token may hold enabled":
        let cfg = hostedConfig()
        discard cfg.prepare("quiet", "")
        let e = fixtureEngine(cfg)
        discard e.create(probe(), "p").tryGet
        check e.start("p").tryGet.state == msReady
        let pids = hostsLeft()
        check pids.len == 1
        for pid in pids:
          for name in ["SeBackupPrivilege", "SeRestorePrivilege"]:
            checkpoint name & " of the Runtime: " &
              $privilegeEnabled(getCurrentProcessId(), name)
            check not privilegeEnabled(pid, name)
        check e.stop("p").tryGet.state == msUnloaded
        check noHostLeft()
        e.finish()

    test "[IMPL-DECISION G442] a hosted probe's stack trace lands in the sanitizer check's report directory (the canary)":
      when not Sanitized:
        skip()
      else:
        let reports = reportsDir()
        if reports.len == 0:
          checkpoint(
            "no log_path here: this suite was not run by tools/sanitizer/reports.sh"
          )
          skip()
        else:
          let cfg = hostedConfig()
          let dir = cfg.prepare("sanitizer-trace")
          let e = fixtureEngine(cfg)
          discard e.create(probe(), "p").tryGet
          check e.start("p").tryGet.state == msReady
          check lines(dir, "inits") == @["init", "sanitizer-trace"]
          let pids = hostsLeft()
          check pids.len == 1
          check e.stop("p").tryGet.state == msUnloaded
          # Its end confirmed: nothing more can land in its file.
          check noHostLeft()
          e.finish()
          if pids.len == 1:
            check takeCanary(reports, pids[0]) == coMoved

    test "[RUN-0170] [RUN-0171] [RUN-0172] [RUN-0180] S-3 Runtime Control from the host gives the probe the values, errors and transitions it gets in process":
      proc requests(): seq[string] =
        let
          self = encode(
            LogosNSRuntimeControlGetReadinessRequest(
              module: "probe_module", instance: Opt.some("p")
            )
          ).tryGet
          client = encode(
            LogosNSRuntimeControlGetReadinessRequest(
              module: "client_module", instance: Opt.some("c")
            )
          ).tryGet
          unknown = encode(
            LogosNSRuntimeControlGetReadinessRequest(module: "nope_module")
          ).tryGet
          startC = encode(
            LogosNSRuntimeControlStartModuleRequest(
              module: "client_module", instance: Opt.some("c")
            )
          ).tryGet
          stopM = encode(
            LogosNSRuntimeControlStopModuleRequest(
              module: "meter_module", instance: Opt.some("m")
            )
          ).tryGet
        @[
          "rc get_self a0",
          "rc get_readiness " & hex(self),
          "rc get_readiness " & hex(client),
          "rc get_readiness " & hex(unknown),
          "rc get_self ff",
          "rc no_such_method a0",
          "rc get_execution_permissions a0",
          "rc start_module " & hex(startC),
          "rc stop_module " & hex(stopM),
          "rc get_readiness " & hex(self),
        ]

      proc run(hosted: bool): (seq[string], seq[Transition]) =
        let cfg = hostedConfig(hosted)
        let dir = cfg.prepare(requests())
        let e = fixtureEngine(cfg)
        discard e.startClient("c")
        discard e.started(meter(), "m")
        discard e.create(probe(hosted), "p").tryGet
        check e.start("p").tryGet.state == msReady
        # Stopped by the probe; the stop answered once accepted, so its
        # completion is waited for (RUNTIME l.3551-3556).
        check waitUntil(
          proc(): bool =
            e.view("m").tryGet.state == msUnloaded
        )
        result = (lines(dir, "rc"), e.transitions)
        e.finish()

      let (direct, directChanges) = run(false)
      let (hosted, hostedChanges) = run(true)
      check direct.len == requests().len
      # get_self: the probe's own address, from the Runtime's launch state.
      let selfBytes = direct[0].split(' ')[^1].parseHexStr.mapIt(byte(it))
      let self = LogosNSRuntimeControlGetSelfResponse.decode(selfBytes)
      check self.isOk
      if self.isOk:
        check self.get.consumer.runtime_instance_id == RuntimeId
        check self.get.consumer.module_instance_id == "p"
      check direct[4].startsWith($ord(ecInvalidParams) & " ")
      check hosted == direct
      check hostedChanges.byInstance == directChanges.byInstance

    test "[IMPL-DECISION G1427] a start that finds its restart lock file gone goes on, and says once what it cannot see":
      let cfg = hostedConfig()
      discard cfg.prepare()
      let e = fixtureEngine(cfg)
      discard e.create(probe(), "p").tryGet
      let lock = lockPath(cfg.workDir, "p")
      const Heading = "A restart lock file that is missing"
      proc told(): int =
        e.diagnostics().countIt(
          "the restart lock file of p is missing: " & lock in it and
            "HOST-CONFIG.md, \"" & Heading & "\"" in it
        )

      check "**" & Heading & "**" in readFile(repo / "docs/HOST-CONFIG.md")
      # Before the first start no host can have run, so nothing is said there.
      for (lost, said) in [(true, 0), (false, 0), (true, 1), (false, 1), (true, 2)]:
        if lost:
          check waitUntil(
            proc(): bool =
              lockFree(cfg.workDir, "p")
          )
          removeFile(lock)
        check e.start("p").tryGet.state == msReady
        check told() == said
        check fileExists(lock)
        check e.stop("p").tryGet.state == msUnloaded
      e.finish()

  # S-5 ---------------------------------------------------------------------------------

  suite "run.hosted: Runtime Control Events in a host (RUNTIME §9.3; G178, G225)":
    teardown:
      leftover()
      check noHostLeft()

    test "[IMPL-DECISION G178] S-5 a host's subscription sees the committed order, one handler at a time, and its handler calls Runtime Control, as in process":
      proc run(hosted: bool): seq[string] =
        let cfg = hostedConfig(hosted)
        let dir = cfg.prepare("subscribe " & ModuleStateEv)
        let e = fixtureEngine(cfg)
        discard e.create(probe(hosted), "p").tryGet
        check e.start("p").tryGet.state == msReady
        discard e.create(slow(), "s").tryGet
        for i in 0 ..< 3:
          check e.start("s").tryGet.state == msReady
          check e.stop("s").tryGet.state == msUnloaded
        # The probe's own start, then two transitions per start and per stop.
        result = settled(dir, "events", 1 + 1 + 1 + 12)
        e.finish()

      let direct = run(false)
      let hosted = run(true)
      check direct.len >= 15
      check "overlap" notin direct
      check direct.anyIt(it.startsWith("rc "))
      check hosted == direct

    test "[TXT-0096] [IMPL-DECISION I106] S-5 a host's Runtime Control subscribe refuses a name that fails INTERFACE §1.5 with INVALID_PARAMS and an unknown one with NOT_AUTHORISED, as in process":
      proc run(hosted: bool): seq[string] =
        let cfg = hostedConfig(hosted)
        let dir = cfg.prepare(
          "subscribe module_state_changed",
          "subscribe logos.runtime_control.module_state_changed",
          "subscribe logos.runtime_control.nothing_changed_event",
        )
        let e = fixtureEngine(cfg)
        discard e.create(probe(hosted), "p").tryGet
        check e.start("p").tryGet.state == msReady
        result = lines(dir, "events")
        e.finish()

      let direct = run(false)
      let hosted = run(true)
      check direct.len == 3
      check direct[0].startsWith("subscribed " & $ord(ecInvalidParams) & " ")
      check direct[1].startsWith("subscribed " & $ord(ecInvalidParams) & " ")
      check direct[2].startsWith("subscribed " & $ord(ecNotAuthorised) & " ")
      check hosted == direct

    proc registered(dir: string) =
      ## The probe's `serve` thread ran `sub-end rc t1` (`cmd-1`).
      check waitUntil(
        proc(): bool =
          fileExists(dir / "out-1")
      )
      check readFile(dir / "out-1").strip == "0"

    proc loseHeld(e: Engine, dir: string) =
      ## The probe's own `loaded` to `ready` is held in its handler; four
      ## starts and stops of `s` pass the queue bound (4) behind it.
      check waitUntil(
        proc(): bool =
          lines(dir, "events").anyIt(it.startsWith(ModuleStateEv))
      )
      discard e.create(slow(), "s").tryGet
      for i in 0 ..< 4:
        check e.start("s").tryGet.state == msReady
        check e.stop("s").tryGet.state == msUnloaded
      check waitUntil(
        proc(): bool =
          e.diagnostics().anyIt(" of p lost: its handler fell behind (G225)" in it)
      )

    test "[TXT-0086] [IMPL-DECISION G225] S-5 a host's handler past the queue bound loses its subscription with the in-process diagnostic, and the host's binding reports it once with MODULE_ERROR, as in process":
      proc run(hosted: bool): seq[string] =
        var cfg = hostedConfig(hosted)
        cfg.limits.rcQueue = 4
        let dir = cfg.prepare("subscribe " & ModuleStateEv, "block-handler", "serve")
        writeFile(dir / "cmd-1", "sub-end rc t1")
        let e = fixtureEngine(cfg)
        discard e.create(probe(hosted), "p").tryGet
        check e.start("p").tryGet.state == msReady
        registered(dir)
        e.loseHeld(dir)
        result = settled(dir, "subends", 1)
        writeFile(dir / "go-handler", "")
        sleep(150 * Slow)
        let delivered = lines(dir, "events").countIt(it.startsWith(ModuleStateEv))
        check delivered == 1 # the one held; the queue went
        check e.start("s").tryGet.state == msReady
        sleep(150 * Slow)
        check lines(dir, "events").countIt(it.startsWith(ModuleStateEv)) == delivered
        check lines(dir, "subends") == result
        e.finish()

      let direct = run(false)
      let hosted = run(true)
      check direct == @["t1 1 " & $ord(ecModule)]
      check hosted == direct

    test "[TXT-0087] [IMPL-DECISION G225] S-5 an end during `_MODULE_init` before the module registers on its binding, later in the same init, is never reported, as in process":
      proc run(hosted: bool): seq[string] =
        let cfg = hostedConfig(hosted)
        let dir = cfg.prepare(
          "subscribe " & ModuleStateEv, "block-init", "rc get_self a0", "sub-end-rc t0"
        )
        let e = fixtureEngine(cfg)
        discard e.create(probe(hosted), "p").tryGet
        var starting: Thread[(Engine, string)]
        proc startOn(arg: (Engine, string)) {.thread.} =
          discard arg[0].start(arg[1])

        createThread(starting, startOn, (e, "p"))
        check waitUntil(
          proc(): bool =
            lines(dir, "events").anyIt(it.startsWith("subscribed 0 "))
        )
        check e.loseRcForTests("p", 0).isOk
        check waitUntil(
          proc(): bool =
            e.diagnostics().anyIt(" of p lost: a test ended it (G225)" in it)
        )
        # [Fable §12.2] The host's sender has written the end before the
        # module goes on, and the module's Runtime Control call before it
        # registers is answered on the same carrier after it: the host's main
        # thread, which reads frames in order, has read the end by then. That
        # is what makes this exact; the transit window itself stays G225's
        # reading.
        check waitUntil(
          proc(): bool =
            hostOrdersWrittenForTests()
        )
        writeFile(dir / "go", "")
        joinThread(starting)
        check e.view("p").tryGet.state == msReady
        check lines(dir, "inits") == @["init", "sub-end-rc 0 "]
        check lines(dir, "rc").len == 1 and lines(dir, "rc")[0].startsWith("0 ")
        sleep(300 * Slow)
        result = lines(dir, "subends")
        e.finish()

      let direct = run(false)
      let hosted = run(true)
      check direct.len == 0
      check hosted == direct

    test "[IMPL-DECISION G1543] S-19a an Event handler that does not return holds up no handler of another subscription":
      const Subs = 4 # the host's `MaxEventWorkers`
      let cfg = hostedConfig()
      let dir = cfg.prepare(
        "subscribe " & ModuleStateEv,
        "subscribe " & ModuleStateEv,
        "subscribe " & ModuleStateEv,
        "subscribe " & ModuleStateEv,
        "block-handler",
      )
      let e = fixtureEngine(cfg)
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      # Each handler writes its line and then waits.
      proc begun(): int =
        lines(dir, "events").countIt(it.startsWith(ModuleStateEv))

      check waitUntil(
        proc(): bool =
          begun() == Subs
      )
      writeFile(dir / "go-handler", "")
      e.finish()

    test "[IMPL-DECISION G1543] S-19c with as many Event handlers waiting as the host runs at once, the next one waits, and begins as soon as one returns":
      const Most = 4 # the host's `MaxEventWorkers`
      let cfg = hostedConfig()
      let dir = cfg.prepare(
        "subscribe " & ModuleStateEv,
        "subscribe " & ModuleStateEv,
        "subscribe " & ModuleStateEv,
        "subscribe " & ModuleStateEv,
        "subscribe " & ModuleStateEv,
        "block-handler",
      )
      let e = fixtureEngine(cfg)
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      proc begun(): int =
        lines(dir, "events").countIt(it.startsWith(ModuleStateEv))

      check waitUntil(
        proc(): bool =
          begun() == Most
      )
      sleep(300)
      check begun() == Most
      # One of the four returns, the others go on waiting.
      writeFile(dir / "go-handler-0", "")
      check waitUntil(
        proc(): bool =
          begun() == Most + 1
      )
      writeFile(dir / "go-handler", "")
      e.finish()

    test "[IMPL-DECISION G1543] S-19b Runtime Control calls of a module that begin at once: one that is not answered yet holds up no other":
      const Calls = 8
      let cfg = hostedConfig()
      let dir = cfg.prepare("serve")
      let e = fixtureEngine(cfg)
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      var
        dirs: seq[string]
        line = "burst start_module"
      for i in 0 ..< Calls:
        let m = "b" & $i
        dirs.add cfg.prepareAt(m, "block-init")
        discard e.create(probe(hosted = false, state = m), m).tryGet
        line.add " " &
          hex(
            encode(
              LogosNSRuntimeControlStartModuleRequest(
                module: "probe_module", instance: Opt.some(m)
              )
            ).tryGet
          )
      writeFile(dir / "cmd-1.tmp", line)
      moveFile(dir / "cmd-1.tmp", dir / "cmd-1")
      # Each start waits in its module's `_MODULE_init`.
      proc begun(): int =
        dirs.countIt(fileExists(it / "inits"))

      check waitUntil(
        proc(): bool =
          begun() == Calls
      )
      for d in dirs:
        writeFile(d / "go", "")
      check waitUntil(
        proc(): bool =
          lines(dir, "bursts").len == Calls
      )
      check lines(dir, "bursts").allIt(it.split(' ')[1] == "0")
      e.finish()

    test "[IMPL-DECISION G267] S-19 a stop releases the host only once an event handler still running has returned: `_MODULE_destroy` comes after it":
      var cfg = hostedConfig()
      let dir = cfg.prepare("subscribe " & ModuleStateEv, "block-handler")
      let e = fixtureEngine(cfg)
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      # The probe's own `loaded` to `ready` is held in its handler.
      check waitUntil(
        proc(): bool =
          lines(dir, "events").anyIt(it.startsWith(ModuleStateEv))
      )
      var stopping: Thread[(Engine, string)]
      proc stopOn(arg: (Engine, string)) {.thread.} =
        discard arg[0].stop(arg[1])

      createThread(stopping, stopOn, (e, "p"))
      sleep(300 * Slow)
      check lines(dir, "destroyed").len == 0
      check e.view("p").tryGet.state == msStopping
      writeFile(dir / "go-handler", "")
      joinThread(stopping)
      check e.view("p").tryGet.state == msUnloaded
      check lines(dir, "destroyed") == @["destroyed"]
      e.finish()

    test "[IFC-0970] [TXT-0089] [IMPL-DECISION G225] S-19 a stop releases the host only once its binding's running subscription-end report has returned, as in process":
      proc run(hosted: bool): seq[string] =
        var cfg = hostedConfig(hosted)
        cfg.limits.rcQueue = 4
        let dir = cfg.prepare(
          "subscribe " & ModuleStateEv, "block-handler", "block-subend", "serve"
        )
        writeFile(dir / "cmd-1", "sub-end rc t1")
        let e = fixtureEngine(cfg)
        discard e.create(probe(hosted), "p").tryGet
        check e.start("p").tryGet.state == msReady
        registered(dir)
        e.loseHeld(dir)
        writeFile(dir / "go-handler", "")
        # The report wrote its line and waits for `go-subend`.
        result = settled(dir, "subends", 1)
        var stopping: Thread[(Engine, string)]
        proc stopOn(arg: (Engine, string)) {.thread.} =
          discard arg[0].stop(arg[1])

        createThread(stopping, stopOn, (e, "p"))
        sleep(300 * Slow)
        check lines(dir, "destroyed").len == 0
        check e.view("p").tryGet.state == msStopping
        writeFile(dir / "go-subend", "")
        joinThread(stopping)
        check e.view("p").tryGet.state == msUnloaded
        check lines(dir, "destroyed") == @["destroyed"]
        check lines(dir, "subends") == result
        e.finish()

      let direct = run(false)
      let hosted = run(true)
      check direct == @["t1 1 " & $ord(ecModule)]
      check hosted == direct

  # S-6 ---------------------------------------------------------------------------------

  suite "run.hosted: the carrier protocol (C1; G1114, G1128)":
    teardown:
      setHelloProtocolForTests("")
      leftover()
      check noHostLeft()

    test "[IMPL-DECISION G1114] [IMPL-DECISION G1128] a Module Host program that speaks another carrier protocol: `loader-realization-failed` naming both identifiers, also when `init` does not fit the socket (1 MiB of configuration)":
      let other = "lcn.carrier/" & repeat('e', 64)
      let said =
        "the Module Host speaks carrier protocol " & carrierProtocol() &
        "; this Runtime speaks " & other & ": build both from one core revision"
      for pad in [0, 1 shl 20]:
        checkpoint("configuration pad " & $pad)
        setHelloProtocolForTests(other)
        let cfg = hostedConfig()
        let dir = cfg.prepare()
        let e = fixtureEngine(cfg)
        var r = probe()
        var accepted = Opt.none(AcceptedConfiguration)
        if pad > 0:
          let a = tunerAccepted(default = Opt.some(tunerValue(pad = pad)))
          r.configuration = Opt.some(a.digest)
          accepted = Opt.some(a)
        discard e.create(r, "p", configuration = accepted).tryGet
        let v = e.start("p").tryGet
        check v.state != msReady
        check v.failureOf == "loader-realization-failed"
        let diag = e.diagnostics().filterIt("the realization of p failed: " in it)
        checkpoint("diagnostics: " & $diag)
        check diag.anyIt(said in it)
        check lines(dir, "inits").len == 0
        e.finish()
        check noHostLeft()

  when defined(posix):
    # C1 M2 (plan §2.10, §2.11, §4): host programs named per module. The
    # stand-in (`support/hostprogstand.nim`) writes a line naming itself, its
    # variables and whether it is responsible for itself, then becomes the
    # host, so the start goes on.
    let progs = work / "host-programs"
    createDir(progs)
    let standIn =
      buildChild("tests/support/hostprogstand.nim", "hostprogstand", "hostprogstand")
    proc standInCopy(name: string): string =
      ## Its own file, so the line names which program ran.
      result = progs / ("hostprog-" & name)
      copyFile(standIn, result)
      doAssert chmod(cstring(result), Mode(0o755)) == 0

    let
      alphaPath = standInCopy("alpha")
      betaPath = standInCopy("beta")
      standOut = progs / "starts.txt"
      standEnv = @SanitizerEnv & @["LCN_STANDIN_OUT", "LCN_STANDIN_HOST"]
    putEnv("LCN_STANDIN_OUT", standOut)
    putEnv("LCN_STANDIN_HOST", hostProgram)
    putEnv("LCN_HP_DEFAULT", "1")
    putEnv("LCN_HP_ALPHA", "1")

    proc starts(): seq[string] =
      lines(progs, "starts.txt")

    proc programsConfig(disclaim = false): EngineConfig =
      ## `hostedConfig` with `alpha` (its own variable added) and `beta`,
      ## `module_host_env` with a variable neither has.
      result = hostedConfig()
      result.moduleHostEnv = @SanitizerEnv & @["LCN_HP_DEFAULT"]
      result.hostPrograms = @[
        HostProgram(
          name: "alpha",
          path: alphaPath,
          env: standEnv & @["LCN_HP_ALPHA"],
          disclaim: disclaim,
        ),
        HostProgram(name: "beta", path: betaPath, env: standEnv),
      ]

    proc ranAs(line, name: string): bool =
      line.split(' ')[0].endsWith("hostprog-" & name)

    proc envOf(line: string): seq[string] =
      for part in line.split(' '):
        if part.startsWith("env="):
          return part["env=".len .. ^1].split(',')

    suite "run.hosted: host programs per module (C1; G1121, G1122, G1126)":
      setup:
        removeFile(standOut)
      teardown:
        leftover()
        check noHostLeft()

      test "[IMPL-DECISION G1121] [IMPL-DECISION G1122] a module's assignment starts its named program with that program's variables in place of module_host_env; the instance's entry wins; one naming the instance under another module does not apply; no assignment runs module_host":
        var cfg = programsConfig()
        cfg.hostAssignments.byModule["probe_module"] = "alpha"
        cfg.hostAssignments.byInstance["q"] = ("probe_module", "beta")
        cfg.hostAssignments.byInstance["r"] = ("other_module", "beta")
        for d in ["p", "q", "r"]:
          discard cfg.prepareAt(d)
        let e = fixtureEngine(cfg)
        for d in ["p", "q", "r"]:
          discard e.create(probe(state = d), d).tryGet
        for (d, want) in [("p", "alpha"), ("q", "beta"), ("r", "alpha")]:
          checkpoint(d)
          let before = starts().len
          check e.start(d).tryGet.state == msReady
          let now = starts()
          check now.len == before + 1
          if now.len == before + 1:
            check now[^1].ranAs(want)
            let env = now[^1].envOf
            check "LCN_STANDIN_OUT" in env
            check "LCN_HP_DEFAULT" notin env
            check ("LCN_HP_ALPHA" in env) == (want == "alpha")
        e.finish()
        check noHostLeft()
        # Without an assignment: module_host, no stand-in.
        let plain = programsConfig()
        discard plain.prepare()
        let e2 = fixtureEngine(plain)
        discard e2.create(probe(), "p").tryGet
        let before = starts().len
        check e2.start("p").tryGet.state == msReady
        check starts().len == before
        e2.finish()

      test "[IMPL-DECISION G1121] an assignment to a program host_programs does not define, in a configuration built in code, fails the start; it never means module_host":
        var cfg = programsConfig()
        cfg.hostAssignments.byModule["probe_module"] = "gamma"
        discard cfg.prepare()
        let e = fixtureEngine(cfg)
        discard e.create(probe(), "p").tryGet
        let v = e.start("p").tryGet
        check v.state != msReady
        check v.failureOf == "other"
        check e.diagnostics().anyIt(
          "the start of p is refused: host program gamma is not one host_programs defines" in
            it
        )
        check starts().len == 0
        check hostsLeft().len == 0
        e.finish()

      test "[IMPL-DECISION G1126] setHostProgram: a program set for a module starts at its next start; a running host keeps its program; none removes it; an undefined program or the Module Loader is refused and changes nothing":
        let cfg = programsConfig()
        discard cfg.prepare()
        let e = fixtureEngine(cfg)
        discard e.create(probe(), "p").tryGet
        let undefinedProgram = e.setHostProgram("probe_module", Opt.some("gamma"))
        check undefinedProgram.isErr
        if undefinedProgram.isErr:
          check undefinedProgram.error.code == ecInvalidParams
          check "gamma" in undefinedProgram.error.message
        check e.setHostProgram(LoaderModuleName, Opt.some("alpha")).isErr
        check e.start("p").tryGet.state == msReady
        check starts().len == 0
        check e.stop("p").tryGet.state == msUnloaded
        check e.setHostProgram("probe_module", Opt.some("alpha")).isOk
        check e.start("p").tryGet.state == msReady
        check starts().len == 1 and starts()[^1].ranAs("alpha")
        # Set while it runs: the running host keeps alpha; the next start is beta.
        check e.setHostProgram("probe_module", Opt.some("beta")).isOk
        check e.view("p").tryGet.state == msReady
        check starts().len == 1
        check e.stop("p").tryGet.state == msUnloaded
        check e.start("p").tryGet.state == msReady
        check starts().len == 2 and starts()[^1].ranAs("beta")
        check e.stop("p").tryGet.state == msUnloaded
        check e.setHostProgram("probe_module", Opt.none(string)).isOk
        check e.start("p").tryGet.state == msReady
        check starts().len == 2
        e.finish()

      test "[IMPL-DECISION G1123] disclaim_responsibility: on macOS the program is spawned responsible for itself, and without the system call the spawn fails closed; elsewhere the configuration refuses it (test_host)":
        when not (defined(macosx) and not defined(ios)):
          skip()
        else:
          var cfg = programsConfig(disclaim = true)
          cfg.hostAssignments.byModule["probe_module"] = "alpha"
          discard cfg.prepare()
          let e = fixtureEngine(cfg)
          discard e.create(probe(), "p").tryGet
          check e.start("p").tryGet.state == msReady
          check starts().len == 1 and "responsible=self" in starts()[^1]
          check e.stop("p").tryGet.state == msUnloaded
          check e.setHostProgram("probe_module", Opt.some("beta")).isOk
          check e.start("p").tryGet.state == msReady
          check starts().len == 2 and "responsible=other" in starts()[^1]
          check e.stop("p").tryGet.state == msUnloaded
          check e.setHostProgram("probe_module", Opt.some("alpha")).isOk
          failNextDisclaimLookup()
          let v = e.start("p").tryGet
          check v.state != msReady
          check v.failureOf == "loader-realization-failed"
          let diag = e.diagnostics().filterIt("the realization of p failed: " in it)
          checkpoint("diagnostics: " & $diag)
          check diag.anyIt("responsibility_spawnattrs_setdisclaim" in it)
          check starts().len == 2
          e.finish()

  suite "run.hosted: what is not hosted (LOADER §3, §6; RUNTIME §8)":
    teardown:
      leftover()
      check noHostLeft()

    test "[LDR-0067] [LDR-0068] S-6 a placement the Loader did not advertise, or no host program, fails `loader-unsupported-strategy` before any code is loaded":
      var cases = @[(true, "container"), (false, "process"), (false, "sandbox")]
      if not sandboxSupported():
        cases.add((true, "sandbox"))
      for (host, placement) in cases:
        let cfg = hostedConfig(host)
        let dir = cfg.prepare()
        let e = fixtureEngine(cfg)
        discard e.create(probe(placement = placement), "p").tryGet
        let v = e.start("p").tryGet
        check v.state != msReady
        check v.failureOf == "loader-unsupported-strategy"
        check lines(dir, "inits").len == 0
        check hostsLeft().len == 0
        e.finish()

    test "[LDR-0025] S-6 an artifact whose bytes do not match its digest fails `loader-artifact-integrity-failed`; no host is started":
      let cfg = hostedConfig()
      let dir = cfg.prepare()
      let e = fixtureEngine(cfg)
      var wrong = probeDigest
      wrong[0] = wrong[0] xor 1
      discard e.create(probe(digest = wrong), "p").tryGet
      let v = e.start("p").tryGet
      check v.failureOf == "loader-artifact-integrity-failed"
      check lines(dir, "inits").len == 0
      check hostsLeft().len == 0
      e.finish()

    test "[IMPL-DECISION G796] S-6 what a failed `_MODULE_init` said is in the host's log, the same hosted and direct; the failure keeps the Runtime's words":
      proc said(hosted: bool, command: string): seq[string] =
        let cfg = hostedConfig(hosted)
        discard cfg.prepare(command)
        let e = fixtureEngine(cfg)
        discard e.create(probe(hosted), "p").tryGet
        let v = e.start("p").tryGet
        check v.failureOf == "initialization-failed"
        check v.failure.get.reason == "_MODULE_init() failed with MODULE_ERROR"
        result = e.diagnostics().filterIt("the initialization of p failed" in it)
        e.finish()

      for hosted in [false, true]:
        check said(hosted, "fail-init") ==
          @[
            "the initialization of p failed: MODULE_ERROR: " &
              "\"the probe refused to start\" (text from p)"
          ]
        # A status that breaks the contract: the check's words, and the hosted
        # module's process made the check.
        let broken = said(hosted, "ok-null")
        check broken.len == 1
        if broken.len == 1:
          check broken[0].startsWith("the initialization of p failed: MODULE_ERROR: ")
          check broken[0].endsWith("\" (text from p)") == hosted

    test "[RUN-0284] S-6 a hosted record with a static binding and no artifact is refused":
      let e = fixtureEngine(hostedConfig())
      let r = e.create(
        ModuleRecord(
          module: "probe_module",
          strategy: stHostedDynamic,
          placement: "process",
          binding: "probe",
        ),
        "p",
      )
      check r.isErr and r.error.code == ecInvalidParams
      e.finish()

  # S-17 --------------------------------------------------------------------------------

  suite "run.hosted: execution authorization (CA §3.3; plan §2.11)":
    teardown:
      leftover()
      check noHostLeft()

    test "[CAP-0065] [CAP-0066] S-17 a hosted start under a Capability Authority asks for `local-transport` in a `process`; a deny refuses before the Loader realizes":
      resetFake()
      var cfg = hostedConfig(extra = @[fakeCaRegistration()])
      cfg.authority = Opt.some(
        AuthorityPolicy(instance: "ca", evaluationDeadline: initDuration(seconds = 60))
      )
      let dir = cfg.prepare()
      let e = fixtureEngine(cfg)
      check e.bootstrap(
        @[
          BootstrapInstance(instance: "orch", record: client()),
          BootstrapInstance(instance: "ca", record: fakeCaRecord()),
        ],
        "orch",
      ).isOk
      let orch = cast[ptr LogosRuntimeControlBinding](clients[
        (clientInits.load - 1) mod MaxClients
      ].load)
      check orch.lifecycle("start_module", CaModuleName, Opt.some("ca")).code == ecOk
      check e.authorityBound()[0]
      discard e.create(probe(), "p").tryGet
      forget()
      check orch.lifecycle("start_module", "probe_module", Opt.some("p")).code == ecOk
      let ex = received().filterIt(it.what == "execute")
      check ex.len == 1
      if ex.len == 1:
        let req = LogosNSCapabilityAuthorityEvaluateRequest.decode(ex[0].request).tryGet
        check req.scopes.len == 1 and req.scopes[0].kind == skExecution
        let me = req.scopes[0].me
        check me.instance == Opt.some("p")
        check me.modes.get(@[]).mapIt(it.kind) == @[ExecModeKind.Local_transport]
        check me.placements.get(@[]).mapIt(it.kind) == @[PlacementKind.Process]
      check lines(dir, "inits") == @["init"]
      check orch.stoppedVia("probe_module", Opt.some("p")).code == ecOk
      check noHostLeft()
      let before = e.realizations
      setScript(
        rule(
          vDeny,
          "execute",
          code = ord(LogosNSCapabilityAuthorityDenialCodeKind.Scope_denied),
        )
      )
      check orch.lifecycle("start_module", "probe_module", Opt.some("p")).code ==
        ecNotAuthorised
      let v = e.view("p").tryGet
      check v.failure.isSome and v.failure.get.kind == fkAuthorityDenied
      check e.realizations == before
      check lines(dir, "inits") == @["init"]
      check hostsLeft().len == 0
      e.finish()
  # 4b-3.1b: the ends of a host ---------------------------------------------------------

  proc hostOf(e: Engine, instance: string): Host =
    ## The instance's Module Host, retained: `dropHost` it.
    e.moduleHostForTests(instance)

  type NoHost = object of CatchableError
    ## [IMPL] An instance without the Module Host its case needs: raised to fail and stop
    ## the case, whose suite's teardown still closes the engine (`leftover`). unittest2's
    ## `require` would quit the process without it.

  proc seenAs(e: Engine, instance: string): string =
    ## The instance's state and failure, for a case's failure message.
    let v = e.view(instance)
    if v.isErr:
      return "no view: " & v.error.message
    result = "state " & $v.get.state
    if v.get.failure.isSome:
      result.add(
        ", " & v.get.failure.get.classification & ": " & v.get.failure.get.reason
      )

  proc liveHostOf(e: Engine, instance: string): Host =
    ## `hostOf` for a case that goes on to use the host. With none, as when its start
    ## failed under load (about 120 on the Mac), the case fails naming the instance and its
    ## state, and stops: given nil, `holdEnd`, `pidOf` and `endReached` crashed the process,
    ## which skipped the teardown. Only where no thread of the case is running.
    result = e.hostOf(instance)
    if result.isNil:
      raise newException(
        NoHost,
        "moduleHostForTests(" & instance & "): no Module Host; " & e.seenAs(instance),
      )

  proc killHost(e: Engine, instance: string): bool =
    ## SIGKILL to the instance's host process, from outside the Runtime.
    let h = e.hostOf(instance)
    if h.isNil:
      return false
    let pid = pidOf(h)
    dropHost(h)
    pid > 0 and signalPid(pid, SIGKILL) == 0

  proc realization(
      rc: ptr LogosRuntimeControlBinding, e: Engine, instance: string
  ): LogosNSRuntimeControlGetExecutionSummaryResponseRealizationChoiceKind =
    rc.summary(e, instance).realization.kind

  type R = LogosNSRuntimeControlGetExecutionSummaryResponseRealizationChoiceKind

  proc errorWith(e: Engine, instance, classification: string): bool =
    waitUntil(
      proc(): bool =
        let v = e.view(instance).tryGet
        v.state == msError and v.failureOf == classification
    )

  proc absentAgain(
      e: Engine, rc: ptr LogosRuntimeControlBinding, instance: string
  ): bool =
    waitUntil(
      proc(): bool =
        rc.realization(e, instance) == R.Absent and not e.cleanupPending(instance)
    )

  proc releases(e: Engine, instance: string): int =
    e.loaderJournalForTests().countIt(it.meth == $lmRelease and it.instance == instance)

  suite "run.hosted: a request after the attempt ended (RUNTIME §4.2.1)":
    teardown:
      leftover()
      check noHostLeft()

    test "[RUN-0172] S-4 a Runtime Control request the host makes from `_MODULE_destroy` is answered as in process":
      let self = encode(
        LogosNSRuntimeControlGetReadinessRequest(
          module: "probe_module", instance: Opt.some("p")
        )
      ).tryGet
      proc run(hosted: bool): seq[string] =
        let cfg = hostedConfig(hosted)
        let dir =
          cfg.prepare("rc-destroy get_readiness " & hex(self), "rc-destroy get_self a0")
        let e = fixtureEngine(cfg)
        discard e.create(probe(hosted), "p").tryGet
        check e.start("p").tryGet.state == msReady
        check e.stop("p").tryGet.state == msUnloaded
        result = lines(dir, "rc-destroy")
        e.finish()

      let direct = run(false)
      check direct.len == 2
      check run(true) == direct

  suite "run.hosted: a host that ends by itself (RUNTIME l.910-911; G268)":
    teardown:
      leftover()
      check noHostLeft()

    test "[IMPL-DECISION G567] a host that ends in order with status 0 logs no line about its exit status":
      when Sanitized:
        # A leak report at exit makes an orderly end nonzero under the
        # sanitizers, and the line is then expected (G567).
        skip()
      else:
        let cfg = hostedConfig()
        discard cfg.prepare()
        let e = fixtureEngine(cfg)
        let before = hostEnds().len
        discard e.create(probe(), "p").tryGet
        check e.start("p").tryGet.state == msReady
        check e.stop("p").tryGet.state == msUnloaded
        check waitUntil(
          proc(): bool =
            hostEnds().len > before
        )
        check hostEnds()[^1].exited and hostEnds()[^1].status == 0
        sleep(100 * Slow) # the end's message reaches the Runtime thread
        check not e.diagnostics().anyIt("ended after its last message" in it)
        e.finish()

    test "[RUN-0812] [RUN-0813] [TXT-0283] [IMPL-DECISION G268] S-7 a host whose module exits, or that is killed from outside: `error` with `host-terminated`, its routes failed, its record released, intent kept, nothing restarted":
      # "unread": killed with a delivery in its socket that it had not read, which
      # ends the carrier with a reset on Linux.
      for how in ["quit", "kill", "unread"]:
        let cfg = hostedConfig()
        var commands = @["rc establish_route " & hex(establishReq("k"))]
        if how != "kill":
          commands.add("subscribe " & ModuleStateEv)
        if how == "quit":
          commands.add("quit-handler")
        let dir = cfg.prepare(commands)
        let e = fixtureEngine(cfg)
        let (_, rc) = e.startClient("c")
        discard e.started(meter(), "m")
        discard e.create(probe(), "p").tryGet
        let v = e.start("p").tryGet
        check v.state in {msReady, msError}
        check lines(dir, "rc").len == 1 and lines(dir, "rc")[0].startsWith("0 ")
        if how == "quit":
          # The probe's first handler call exits the host.
          discard e.started(slow(), "s")
        else:
          when defined(posix):
            if how == "unread":
              discard settled(dir, "events", 1)
              let h = e.liveHostOf("p")
              check signalPid(pidOf(h), SIGSTOP) == 0
              dropHost(h)
              discard e.started(slow(), "s")
              sleep(200 * Slow)
          check e.killHost("p")
        check e.errorWith("p", "host-terminated")
        let realizes = e.realizations
        let after = e.view("p").tryGet
        check after.execution.intent == inRequested
        check e.absentAgain(rc, "p")
        check e.releases("p") == 1
        let mine = e.routes().filterIt(
            it.consumer.arm_logos_NS_runtime_Module_instance_address.module_instance_id ==
              "p"
          )
        check mine.len == 1
        if mine.len == 1:
          check mine[0].state.kind == LogosNSRuntimeControlRouteStateKind.Failed
        check e.diagnostics().anyIt("Module Host of p ended unexpectedly" in it)
        check noHostLeft()
        sleep(200 * Slow)
        check e.realizations == realizes # no restart
        check e.view("p").tryGet.state == msError
        # A later start is a new realization in a new host.
        writeFile(dir / "probe.cmd", "\n")
        check e.start("p").tryGet.state == msReady
        check e.stop("p").tryGet.state == msUnloaded
        e.finish()

    test "[RUN-0812] [IMPL-DECISION G268] S-8 a carrier that breaks: the host is ended at once, `host-terminated` with the carrier's failure":
      let cfg = hostedConfig()
      let dir = cfg.prepare("subscribe " & ModuleStateEv)
      let e = fixtureEngine(cfg)
      let (_, rc) = e.startClient("c")
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      discard settled(dir, "events", 2)
      let h = e.liveHostOf("p")
      breakCarrier(h)
      dropHost(h)
      # The host's next frame (its acknowledgement of a delivery) breaks it.
      discard e.started(slow(), "s")
      check e.errorWith("p", "host-terminated")
      let v = e.view("p").tryGet
      check v.failure.get.reason ==
        "the carrier to the Module Host failed: a malformed frame"
      let ends = e.diagnostics().filterIt(
          "the Module Host of p ended: the carrier to the Module Host failed" in it
        )
      # [G268 (d)] The exit status or signal is named here too.
      let how = (if hostEnds()[^1].exited: "(exit status " else: "(signal ")
      check ends.len == 1 and ends[0].endsWith(how & $hostEnds()[^1].status & ")")
      check hostEnds()[^1].carrierLost.len > 0
      check e.absentAgain(rc, "p")
      e.finish()

  # S-9 to S-11 --------------------------------------------------------------------------

  suite "run.hosted: deadlines end the host (G61; G269)":
    teardown:
      holdEnds(false)
      leftover()
      check noHostLeft()

    test "[RUN-0227] [IMPL-DECISION G269] S-9 past the startup deadline: `error` with `startup-timeout`, `unknown` until the host's end is confirmed, then `absent`; the next start is accepted":
      var cfg = hostedConfig()
      # [IMPL] The first start waits this out, its host spawned before it
      # passes. The next start is not bounded by it (below): within it, a
      # host's start passed 1500 ms × `Slow` on CI (2026-11-15).
      cfg.startupDeadline = initDuration(milliseconds = 1500 * Slow)
      let dir = cfg.prepare("block-init")
      let e = fixtureEngine(cfg)
      let (_, rc) = e.startClient("c")
      discard e.create(probe(), "p").tryGet
      # The host's end is held from before its spawn until the case has looked,
      # so the deadline cannot end it first.
      var started: Thread[(Engine, string)]
      var held: Host
      proc startOn(arg: (Engine, string)) {.thread.} =
        discard arg[0].start(arg[1])

      holdEnds(true)
      createThread(started, startOn, (e, "p"))
      check waitUntil(
        proc(): bool =
          let h = e.hostOf("p")
          if h != nil and pidOf(h) > 0:
            held = h
            return true
          if h != nil:
            dropHost(h)
          false
      )
      joinThread(started)
      if held.isNil:
        # As in `liveHostOf`: `holdEnd` of nil would crash the process. The suite's
        # teardown releases the held ends.
        raise newException(
          NoHost, "moduleHostForTests(p): no spawned Module Host; " & e.seenAs("p")
        )
      let v = e.view("p").tryGet
      check v.state == msError and v.failureOf == "startup-timeout"
      check rc.realization(e, "p") == R.Unknown
      check e.start("p").error.code == ecNotReady
      holdEnds(false)
      holdEnd(held, false) # wakes its supervision
      dropHost(held)
      check e.absentAgain(rc, "p")
      check e.view("p").tryGet.failureOf == "startup-timeout"
      let ends = hostEnds()
      check ends[^1].byRuntime and ends[^1].terminated
      writeFile(dir / "probe.cmd", "\n")
      # The next start is accepted; how long it takes is not this case.
      check e.setStartupDeadlineForTests(DefaultStartupDeadline).isOk
      check e.start("p").tryGet.state == msReady
      e.finish()

    test "[IMPL-DECISION G269] [IMPL-DECISION G180] [RUN-1092] [TXT-0290] S-10 past the stop deadline with `_MODULE_destroy` blocked: `stopping` with `cleanup-timeout`, the host ended, the release succeeds, `absent`, and the stop completes `unloaded`":
      var cfg = hostedConfig()
      cfg.stopDeadline = PassingStop
      let dir = cfg.prepare("block-destroy")
      let e = fixtureEngine(cfg)
      let (_, rc) = e.startClient("c")
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      let v = e.stop("p").tryGet
      check v.state == msStopping and v.failureOf == "cleanup-timeout"
      check e.absentAgain(rc, "p")
      check e.releases("p") == 1
      check lines(dir, "destroyed").len == 0 # ended inside destroy
      check hostEnds()[^1].byRuntime
      # [SPEC RUNTIME l.576] The forced end completed the cleanup, so the stop.
      check waitUntil(
        proc(): bool =
          e.view("p").tryGet.state == msUnloaded
      )
      check e.view("p").tryGet.failure.isNone
      check e.stop("p").tryGet.state == msUnloaded
      e.finish()

    test "[IMPL-DECISION G269] [RUN-1200] [TXT-0583] S-11 shutdown with a host whose `_MODULE_destroy` blocks completes after the grace period with `cleanup-timeout` recorded; the host is ended and the stop completes":
      var cfg = hostedConfig()
      cfg.shutdownGrace = PassingStop
      discard cfg.prepare("block-destroy")
      let e = fixtureEngine(cfg)
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      let began = getMonoTime()
      e.requestShutdown()
      let r = e.awaitShutdown()
      check getMonoTime() - began >= PassingStop
      # [SPEC RUNTIME l.3732] Still `stopping` at expiry: `cleanup-timeout`,
      # a recorded cleanup failure, and its forced cleanup is the host's end.
      check r.isErr and r.error.code == ecModule and "p" in r.error.message
      check noHostLeft()
      check waitUntil(
        proc(): bool =
          e.view("p").tryGet.state == msUnloaded
      )
      check e.view("p").tryGet.failure.isNone
      live = nil
      check e.close(initDuration(seconds = 10 * Slow))

    test "[IMPL-DECISION G269] [IMPL-DECISION G561] [RUN-1092] a module's stop_deadlines entry ends its host at its own figure, not stop_deadline_ms":
      var cfg = hostedConfig()
      cfg.stopDeadline = initDuration(seconds = 30 * Slow)
      cfg.stopDeadlines.byModule["probe_module"] = PassingStop
      discard cfg.prepare("block-destroy")
      let e = fixtureEngine(cfg)
      let (_, rc) = e.startClient("c")
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      let began = getMonoTime()
      let v = e.stop("p").tryGet
      check v.state == msStopping and v.failureOf == "cleanup-timeout"
      check e.absentAgain(rc, "p")
      check getMonoTime() - began < initDuration(seconds = 10 * Slow)
      check hostEnds()[^1].byRuntime
      check waitUntil(
        proc(): bool =
          e.view("p").tryGet.state == msUnloaded
      )
      e.finish()

    test "[IMPL-DECISION G561] [RUN-1198] a stop accepted before the shutdown keeps its own deadline: its host is ended at that figure, not at the grace":
      var cfg = hostedConfig()
      cfg.stopDeadline = initDuration(seconds = 30 * Slow)
      cfg.shutdownGrace = initDuration(seconds = 30 * Slow)
      cfg.stopDeadlines.byInstance["p"] = initDuration(milliseconds = 1500 * Slow)
      discard cfg.prepare("block-destroy")
      let e = fixtureEngine(cfg)
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      var stopping: Thread[(Engine, string)]
      proc stopOn(arg: (Engine, string)) {.thread.} =
        discard arg[0].stop(arg[1])

      let began = getMonoTime()
      createThread(stopping, stopOn, (e, "p"))
      check waitUntil(
        proc(): bool =
          e.view("p").tryGet.state == msStopping
      )
      e.requestShutdown()
      let r = e.awaitShutdown()
      joinThread(stopping)
      # Ended at its own 1.5 s, well inside the 30 s grace: the shutdown's
      # release set no deadline and cleared none (`keepIntent`).
      check getMonoTime() - began < initDuration(seconds = 15 * Slow)
      check hostEnds()[^1].byRuntime
      check noHostLeft()
      check waitUntil(
        proc(): bool =
          e.view("p").tryGet.state == msUnloaded
      )
      discard r
      live = nil
      check e.close(initDuration(seconds = 10 * Slow))

    test "[IMPL-DECISION G561] [RUN-0707] [RUN-1200] inside a shutdown no stop deadline applies: a module entry shorter than the grace does not end its host before the grace":
      var cfg = hostedConfig()
      cfg.stopDeadlines.byModule["probe_module"] = PassingStop
      cfg.shutdownGrace = initDuration(milliseconds = 4 * 300 * Slow)
      discard cfg.prepare("block-destroy")
      let e = fixtureEngine(cfg)
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      let began = getMonoTime()
      e.requestShutdown()
      let r = e.awaitShutdown()
      # [SPEC RUNTIME l.3700, l.3723] Forced cleanup only at the one deadline.
      check getMonoTime() - began >= cfg.shutdownGrace
      check r.isErr and r.error.code == ecModule and "p" in r.error.message
      check noHostLeft()
      check waitUntil(
        proc(): bool =
          e.view("p").tryGet.state == msUnloaded
      )
      live = nil
      check e.close(initDuration(seconds = 10 * Slow))

  # S-12, S-13 ---------------------------------------------------------------------------

  var applyCode: Atomic[int] ## the code of `applyOn`'s call; -2 while it runs

  proc applyOn(
      arg: (ptr LogosRuntimeControlBinding, LogosNSRuntimeModuleInstanceAddress, uint64)
  ) {.thread.} =
    var t = arg[1]
    applyCode.store(ord(arg[0].applyOf(t, arg[2]).code))

  proc liveProbe(a: AcceptedConfiguration): ModuleRecord =
    result = probe()
    result.configuration = Opt.some(a.digest)

  proc staged(rc: ptr LogosRuntimeControlBinding, e: Engine, station: string): uint64 =
    ## A value whose station tells the probe's hook what to do, staged.
    let t = e.target("p")
    rc.stage(t, rc.summary(t).state_revision, tunerValue(station)).updated.state_revision

  proc applyingIn(
      rc: ptr LogosRuntimeControlBinding,
      e: Engine,
      station: string,
      th:
        var Thread[
          (ptr LogosRuntimeControlBinding, LogosNSRuntimeModuleInstanceAddress, uint64)
        ],
  ) =
    let revision = rc.staged(e, station)
    applyCode.store(-2)
    createThread(th, applyOn, (rc, e.target("p"), revision))

  proc liveStart(cfg: EngineConfig): (Engine, ptr LogosRuntimeControlBinding) =
    let a = tunerAccepted(default = Opt.some(tunerValue()), live = true)
    let e = fixtureEngine(cfg)
    let (_, rc) = e.startClient("c")
    discard e.create(liveProbe(a), "p", configuration = Opt.some(a)).tryGet
    check e.start("p").tryGet.state == msReady
    (e, rc)

  suite "run.hosted: live configuration in a host (LOADER §8; CONFIG §8; G269, G270)":
    teardown:
      leftover()
      check noHostLeft()

    test "[LDR-0111] [LDR-0112] [CFG-0156] S-12 a live application runs the hook in the host: applied, or rejected as `configuration-rejected` with nothing changed":
      let cfg = hostedConfig()
      let dir = cfg.prepare()
      let (e, rc) = liveStart(cfg)
      let t = e.target("p")
      let ok = rc.applyOf(t, rc.staged(e, "radio-9"))
      check ok.code == ecOk
      check lines(dir, "applied").len == 1
      check rc.applyOf(t, rc.staged(e, "reject"), refusal = true).rejected
      check lines(dir, "applied").len == 2
      check e.view("p").tryGet.state == msReady
      check e.stop("p").tryGet.state == msUnloaded
      e.finish()

    test "[IMPL-DECISION G269] S-12 past the apply deadline: MODULE_ERROR and `configuration-indeterminate`; a hook that still does not return ends its host a stop deadline later":
      var cfg = hostedConfig()
      cfg.applyDeadline = PassingStop
      cfg.stopDeadline = PassingStop
      let dir = cfg.prepare()
      let (e, rc) = liveStart(cfg)
      var th: Thread[
        (ptr LogosRuntimeControlBinding, LogosNSRuntimeModuleInstanceAddress, uint64)
      ]
      rc.applyingIn(e, "block", th)
      joinThread(th)
      check applyCode.load == ord(ecModule)
      check e.errorWith("p", "configuration-indeterminate")
      check e.absentAgain(rc, "p")
      check hostEnds()[^1].byRuntime
      check e.view("p").tryGet.failureOf == "configuration-indeterminate"
      check lines(dir, "destroyed").len == 0
      e.finish()

    test "[IMPL-DECISION G269] [IMPL-DECISION G561] past the apply deadline, the hook's host is ended at the instance's own stop_deadlines entry":
      var cfg = hostedConfig()
      cfg.applyDeadline = PassingStop
      cfg.stopDeadline = initDuration(seconds = 30 * Slow)
      cfg.stopDeadlines.byInstance["p"] = PassingStop
      let dir = cfg.prepare()
      let (e, rc) = liveStart(cfg)
      var th: Thread[
        (ptr LogosRuntimeControlBinding, LogosNSRuntimeModuleInstanceAddress, uint64)
      ]
      let began = getMonoTime()
      rc.applyingIn(e, "block", th)
      joinThread(th)
      check applyCode.load == ord(ecModule)
      check e.absentAgain(rc, "p")
      check getMonoTime() - began < initDuration(seconds = 10 * Slow)
      check hostEnds()[^1].byRuntime
      check lines(dir, "destroyed").len == 0
      e.finish()

    test "[IMPL-DECISION G270] S-13 a live application whose host ends (killed, its carrier broken, its module exiting in the hook): MODULE_ERROR to the caller, `error` with `host-terminated`":
      for how in ["kill", "carrier", "quit"]:
        let cfg = hostedConfig()
        let dir = cfg.prepare()
        let (e, rc) = liveStart(cfg)
        var th: Thread[
          (ptr LogosRuntimeControlBinding, LogosNSRuntimeModuleInstanceAddress, uint64)
        ]
        rc.applyingIn(e, (if how == "quit": "quit" else: "block"), th)
        check waitUntil(
          proc(): bool =
            lines(dir, "applied").len == 1
        )
        case how
        of "kill":
          check e.killHost("p")
        of "carrier":
          # [IMPL] A check, not `liveHostOf`: `th` runs until `go-apply` releases it.
          let h = e.hostOf("p")
          check h != nil
          breakCarrier(h)
          dropHost(h)
          writeFile(dir / "go-apply", "") # the host's `applied` breaks it
        else:
          discard
        joinThread(th)
        check applyCode.load == ord(ecModule)
        check e.errorWith("p", "host-terminated")
        check e.absentAgain(rc, "p")
        e.finish()

  # S-14, S-15 ---------------------------------------------------------------------------

  suite "run.hosted: the Module Loader's loss with live hosts (RUNTIME l.3675-3689)":
    teardown:
      if live != nil:
        live.clearLoaderFaultsForTests()
      leftover()
      check noHostLeft()

    test "[RUN-1067] [RUN-1069] [RUN-1070] S-14 the Loader fails with two live hosts: both instances `error`, both hosts ended, intent kept, nothing realized; once both ends are confirmed nothing is left to clean":
      let cfg = hostedConfig()
      discard cfg.prepareAt("p1")
      discard cfg.prepareAt("p2")
      let e = fixtureEngine(cfg)
      for id in ["p1", "p2"]:
        discard e.create(probe(state = id), id).tryGet
        check e.start(id).tryGet.state == msReady
      check hostsLeft().len == 2
      let realizes = e.realizations
      check e.setLoaderFaultsForTests(LoaderFaults(reportFailure: true)).isOk
      for id in ["p1", "p2"]:
        let v = e.view(id).tryGet
        check v.state == msError and v.failureOf == "other"
        check v.execution.intent == inRequested
      check noHostLeft()
      check waitUntil(
        proc(): bool =
          not e.cleanupPending("p1") and not e.cleanupPending("p2")
      )
      for id in ["p1", "p2"]:
        check e.start(id).error.code == ecNotReady
        check e.view(id).tryGet.state == msError
      check e.realizations == realizes
      check e.releases("p1") == 0 and e.releases("p2") == 0
      check not e.diagnostics().anyIt("termination required" in it)
      # Owning nothing now, the Loader is released; a shutdown asked for at
      # once waits for that release (G60).
      e.requestShutdown()
      check e.awaitShutdown().isOk
      check not e.cleanupPending(LoaderInstanceId)
      live = nil
      check e.close(initDuration(seconds = 10 * Slow))

    test "[IMPL-DECISION G271] S-14b the Loader fails under a Runtime Control event on its way to a host: the host's records stay until that handler has returned":
      let cfg = hostedConfig()
      discard cfg.prepare("subscribe " & ModuleStateEv)
      let e = fixtureEngine(cfg)
      let freed = hostsFreedForTests()
      let begun = forwardsForTests()
      holdForwardForTests(true)
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      # The probe's own `loaded` to `ready` is held on the Runtime's event worker.
      check waitUntil(
        proc(): bool =
          forwardsForTests() > begun
      )
      check e.setLoaderFaultsForTests(LoaderFaults(reportFailure: true)).isOk
      check e.view("p").tryGet.state == msError
      check noHostLeft()
      check waitUntil(
        proc(): bool =
          not e.cleanupPending("p")
      )
      sleep(300 * Slow)
      check hostsFreedForTests() == freed
      holdForwardForTests(false)
      check waitUntil(
        proc(): bool =
          hostsFreedForTests() == freed + 1
      )
      e.requestShutdown()
      check e.awaitShutdown().isOk
      live = nil
      check e.close(initDuration(seconds = 10 * Slow))

    test "[RUN-1068] [RUN-1070] S-15 the Loader fails while a host's end is not yet confirmed: cleanup stays unresolved and nothing starts until it is":
      let cfg = hostedConfig()
      discard cfg.prepare()
      let e = fixtureEngine(cfg)
      discard e.startClient("c")
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      let h = e.liveHostOf("p")
      holdEnd(h, true)
      check e.setLoaderFaultsForTests(LoaderFaults(reportFailure: true)).isOk
      check e.view("p").tryGet.state == msError
      sleep(200 * Slow)
      # The client is lost with the Loader: the Runtime is asked directly.
      check e.realizationForTests("p") == "rsUnknown"
      check e.cleanupPending("p")
      check e.start("p").error.code == ecNotReady
      holdEnd(h, false)
      dropHost(h)
      check waitUntil(
        proc(): bool =
          not e.cleanupPending("p")
      )
      check e.start("p").error.code == ecNotReady # until a host restart (K4)
      e.confirmTerminationForTests() # the client, realized directly
      e.finish()

    test "[RUN-1110] [TXT-0304] [TXT-0579] [TXT-0288] S-15b a stop of an instance the failed Loader left `error`, its host's end not yet confirmed: `stopping`, nothing released, and the stop completes `unloaded` at that end":
      let cfg = hostedConfig()
      discard cfg.prepare()
      let e = fixtureEngine(cfg)
      discard e.startClient("c")
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      let h = e.liveHostOf("p")
      holdEnd(h, true)
      check e.setLoaderFaultsForTests(LoaderFaults(reportFailure: true)).isOk
      check e.view("p").tryGet.state == msError
      # [SPEC RUNTIME l.526] The stop moves `error` to `stopping`; l.1730 starts
      # no release of the lost realization, whose cleanup is unresolved.
      var t: Thread[(Engine, string)]
      check e.stopping("p", t)
      let v = e.view("p").tryGet
      check v.execution.intent == inStopped
      check v.failure.isSome # kept until the stop completes (l.3611)
      check e.cleanupPending("p")
      check stopReply.load == -2
      # [SPEC RUNTIME l.1730] The host's end resolves that cleanup, so the stop
      # completes.
      holdEnd(h, false)
      dropHost(h)
      joinThread(t)
      check stopReply.load == ord(msUnloaded)
      check e.view("p").tryGet.failure.isNone
      check e.releases("p") == 0
      check not e.cleanupPending("p")
      e.confirmTerminationForTests() # the client, realized directly
      e.finish()

  # M16 item 3 and case 3 (P5 §3.1; IMPL-DECISION G360) ---------------------------------

  var lossStart: Atomic[int] ## the state `lossStartOn` got, or -1; -2 while it waits

  proc lossStartOn(arg: (Engine, string)) {.thread.} =
    let r = arg[0].start(arg[1])
    lossStart.store(
      if r.isOk:
        ord(r.get.state)
      else:
        -1
    )

  proc endReached(e: Engine, h: Host): bool =
    ## `h`'s end is confirmed, and the Runtime thread has handled it: the end
    ## is posted before it is confirmed, and a request after it is answered
    ## after it.
    result = waitUntil(
      proc(): bool =
        h.ended
    )
    discard e.view(LoaderInstanceId)

  suite "run.hosted: a Module Host that ended before its Loader failed (RUNTIME l.3686; G360)":
    teardown:
      if live != nil:
        live.clearLoaderFaultsForTests()
        live.releaseLoaderStallForTests()
      leftover()
      check noHostLeft()

    test "[TXT-0308] [IMPL-DECISION G360] S-15c the Loader fails after a host ended in order under a release it has not answered: the instance resolves at once, nothing is terminated, and the Loader is released":
      var cfg = hostedConfig()
      cfg.stopDeadline = initDuration(seconds = 30 * Slow)
      discard cfg.prepare()
      let e = fixtureEngine(cfg)
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      let h = e.liveHostOf("p")
      # The Loader's release ends the host in order; only its reply is held.
      check e.setLoaderFaultsForTests(LoaderFaults(stall: {lmRelease})).isOk
      var t: Thread[(Engine, string)]
      check e.stopping("p", t)
      check waitUntil(
        proc(): bool =
          e.stalledLoaderCallsForTests() == 1
      )
      check e.endReached(h)
      dropHost(h)
      check e.cleanupPending("p")
      check e.setLoaderFaultsForTests(LoaderFaults(reportFailure: true)).isOk
      joinThread(t)
      let v = e.view("p").tryGet
      check v.state == msError and v.failure.get.reason == "its Module Loader failed"
      # [G360] Its host's end already reached the Runtime: nothing is left.
      check not e.cleanupPending("p")
      check not e.diagnostics().anyIt("termination required" in it)
      # Owning nothing, the Loader is released once its held call returns.
      e.releaseLoaderStallForTests()
      check waitUntil(
        proc(): bool =
          not e.cleanupPending(LoaderInstanceId)
      )
      e.requestShutdown()
      check e.awaitShutdown().isOk
      live = nil
      check e.close(initDuration(seconds = 10 * Slow))

    test "[TXT-0308] [IMPL-DECISION G360] S-15d the Loader fails after a host was killed under a realize it has not answered: the instance resolves at once, and the late answer changes nothing":
      var cfg = hostedConfig()
      cfg.startupDeadline = initDuration(seconds = 30 * Slow)
      discard cfg.prepare()
      let e = fixtureEngine(cfg)
      discard e.create(probe(), "p").tryGet
      check e.setLoaderFaultsForTests(LoaderFaults(stall: {lmRealize})).isOk
      lossStart.store(-2)
      var t: Thread[(Engine, string)]
      createThread(t, lossStartOn, (e, "p"))
      check waitUntil(
        proc(): bool =
          e.stalledLoaderCallsForTests() == 1
      )
      # [IMPL] Checks, not `liveHostOf`: `t` runs until the Loader fails below.
      let h = e.hostOf("p")
      check h != nil
      check e.killHost("p")
      check h != nil and e.endReached(h)
      dropHost(h)
      check e.setLoaderFaultsForTests(LoaderFaults(reportFailure: true)).isOk
      joinThread(t)
      check lossStart.load == ord(msError)
      check e.view("p").tryGet.state == msError
      check not e.cleanupPending("p")
      check not e.diagnostics().anyIt("termination required" in it)
      e.releaseLoaderStallForTests()
      check waitUntil(
        proc(): bool =
          e.stalledLoaderCallsForTests() == 0
      )
      check not e.cleanupPending("p") and e.releases("p") == 0
      check waitUntil(
        proc(): bool =
          not e.cleanupPending(LoaderInstanceId)
      )
      e.requestShutdown()
      check e.awaitShutdown().isOk
      live = nil
      check e.close(initDuration(seconds = 10 * Slow))

    test "[IMPL-DECISION G360] S-15e a hosted instance whose Loader failed is `error` while its carrier still lives; its cleanup resolves at the host's end":
      let cfg = hostedConfig()
      discard cfg.prepare()
      let e = fixtureEngine(cfg)
      discard e.create(probe(), "p").tryGet
      check e.start("p").tryGet.state == msReady
      let h = e.liveHostOf("p")
      holdKill(h, true)
      check e.setLoaderFaultsForTests(LoaderFaults(reportFailure: true)).isOk
      let v = e.view("p").tryGet
      check v.state == msError and v.failure.get.reason == "its Module Loader failed"
      sleep(200 * Slow)
      check hostsLeft().len == 1 # the carrier is alive
      check not h.ended
      check e.cleanupPending("p")
      holdKill(h, false)
      dropHost(h)
      check noHostLeft()
      check waitUntil(
        proc(): bool =
          not e.cleanupPending("p")
      )
      e.requestShutdown()
      check e.awaitShutdown().isOk
      live = nil
      check e.close(initDuration(seconds = 10 * Slow))

  # S-16 ---------------------------------------------------------------------------------

  proc crash(dir: string, ids: openArray[string]) =
    ## The store as an unclean end leaves it: `ids` still `ready` (G193).
    var (s, snap) = openStore(dir).tryGet
    var x = snap.get
    for i in 0 ..< x.instances.len:
      if x.instances[i].instance in ids:
        x.instances[i].state = msReady
        x.instances[i].failure = Opt.none(Failure)
    s.write(x).tryGet
    s.close()

  suite "run.hosted: after an unclean end (RUNTIME l.3634-3637; G275)":
    teardown:
      leftover()
      check noHostLeft()

    test "[RUN-0814] [RUN-1195] [RUN-1197] [IMPL-DECISION G275] S-16 a hosted instance restored with its restart lock held is `unknown` and not started until the lock is free; with the lock free it is `error` with `host-terminated`":
      var cfg = hostedConfig()
      cfg.storeDir = Opt.some(cfg.workDir / "store")
      discard cfg.prepare()
      block:
        let e = openEngine(cfg).tryGet
        live = e
        discard e.create(probe(), "p").tryGet
        check e.start("p").tryGet.state == msReady
        e.finish()
      for held in [true, false]:
        crash(cfg.storeDir.get, ["p"])
        var fd = InvalidHostLock
        if held:
          # A stand-in for a host of the previous run: an open file holding it.
          let (taken, lock) = takeHostLock(cfg.workDir, "p")
          check taken == loTaken
          fd = lock
        let e = openEngine(cfg).tryGet
        live = e
        let (_, rc) = e.startClient("c" & $held)
        let v = e.view("p").tryGet
        check v.state == msError and v.failureOf == "host-terminated"
        if held:
          check rc.realization(e, "p") == R.Unknown
          let r = e.start("p")
          check r.isErr and r.error.code == ecNotReady
          if r.isErr:
            check r.error.message ==
              "a Module Host of the previous run may still be running"
          check e.cleanupPending("p")
          closeLock(fd)
          check waitUntil(
            proc(): bool =
              rc.realization(e, "p") == R.Absent
          )
        else:
          check rc.realization(e, "p") == R.Absent
        check e.start("p").tryGet.state == msReady
        e.finish()

    test "[RUN-1197] [IMPL-DECISION G357] [IMPL-DECISION G275] S-16b a completed shutdown's store with the restart lock held: the host's end is not inferred from it; a `stopping` record completes once the lock is free":
      var cfg = hostedConfig()
      cfg.storeDir = Opt.some(cfg.workDir / "store")
      discard cfg.prepare()
      discard cfg.prepareAt("q")
      block:
        let e = openEngine(cfg).tryGet
        live = e
        discard e.create(probe(), "p").tryGet
        discard e.create(probe(state = "q"), "q").tryGet
        check e.start("p").tryGet.state == msReady
        e.finish()
      # The last snapshot of a completed shutdown: `p` stopped, `q` still
      # `stopping` past the grace, its host ended but not yet confirmed.
      block:
        var (s, snap) = openStore(cfg.storeDir.get).tryGet
        var x = snap.get
        x.completedShutdown = true
        for i in 0 ..< x.instances.len:
          if x.instances[i].instance == "q":
            x.instances[i].state = msStopping
            x.instances[i].failure = Opt.some(
              Failure(
                kind: fkCleanupTimeout, reason: "the shutdown grace period passed"
              )
            )
        s.write(x).tryGet
        s.close()
      var fds: seq[HostLock]
      for id in ["p", "q"]:
        let (taken, lock) = takeHostLock(cfg.workDir, id)
        check taken == loTaken
        fds.add(lock)
      let e = openEngine(cfg).tryGet
      live = e
      let (_, rc) = e.startClient("c")
      # [SPEC RUNTIME l.3637] The record does not confirm that a host outside
      # this process ended: both are `unknown` and NOT_READY while held.
      check e.view("p").tryGet.state == msUnloaded
      let q = e.view("q").tryGet
      check q.state == msStopping and q.failureOf == "cleanup-timeout"
      for id in ["p", "q"]:
        check rc.realization(e, id) == R.Unknown
        check e.start(id).error.code == ecNotReady
        check e.cleanupPending(id)
      for fd in fds:
        closeLock(fd)
      check waitUntil(
        proc(): bool =
          rc.realization(e, "p") == R.Absent and e.view("q").tryGet.state == msUnloaded
      )
      check e.view("q").tryGet.failure.isNone
      check e.view("q").tryGet.execution.intent == inUninitialized
      check e.start("q").tryGet.state == msReady
      e.finish()
else:
  import unittest2

  suite "run.hosted: hosted realization (POSIX only)":
    test "[IMPL] hosted placement is not supported on this platform":
      skip()
