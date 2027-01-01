## Host Groups end-to-end & unit suites (Phase 3 Step C3 + Phase 6 WS6-1;
## DECISIONS D32, G1300-G1306, G1311-G1314): covers all 12 acceptance rules,
## review conditions `C3-C2`–`C3-C7`, `P6-C4`, and `Q-E` Option 1 (`A1`
## clean-start fail-closed check) on POSIX and Windows.

import std/os
import unittest2
import ../src/logos_core/directstatic

when defined(ios) or defined(android) or DirectStaticOnly:
  suite "host.groups: shared Module Hosts (Phase 3 C3, D32)":
    test "[LDR-A004] host groups are for desktop hosted builds":
      skip()
else:
  import
    std/[
      algorithm, atomics, locks, monotimes, osproc, random, sequtils, sets, strtabs,
      strutils, tables, times, typedthreads,
    ]
  when defined(posix):
    import std/posix except Time

    proc killProcess(pid: int): bool =
      posix.kill(Pid(pid), SIGKILL) == 0

    proc isProcessAlive(pid: int): bool =
      posix.kill(Pid(pid), 0) == 0

  elif defined(windows):
    import std/winlean
    import ../src/logos_core/transport/io/[endpoint, winhandoff]
    import ../src/logos_core/transport/io/sock except OsError

    const
      PROCESS_TERMINATE = 0x0001'u32
      PROCESS_QUERY_LIMITED_INFORMATION = 0x1000'u32
      STILL_ACTIVE = 259'u32

    proc openProcessHg(
      dwDesiredAccess: DWORD, bInheritHandle: WINBOOL, dwProcessId: DWORD
    ): Handle {.stdcall, dynlib: "kernel32", importc: "OpenProcess".}

    proc terminateProcessHg(
      hProcess: Handle, uExitCode: uint32
    ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "TerminateProcess".}

    proc getExitCodeProcessHg(
      hProcess: Handle, lpExitCode: ptr DWORD
    ): WINBOOL {.stdcall, dynlib: "kernel32", importc: "GetExitCodeProcess".}

    proc killProcess(pid: int): bool =
      let h = openProcessHg(DWORD(PROCESS_TERMINATE), 0, DWORD(pid))
      if h == 0 or h == INVALID_HANDLE_VALUE:
        return false
      result = terminateProcessHg(h, 0xC000013A'u32) != 0
      discard closeHandle(h)

    proc isProcessAlive(pid: int): bool =
      let h = openProcessHg(DWORD(PROCESS_QUERY_LIMITED_INFORMATION), 0, DWORD(pid))
      if h == 0 or h == INVALID_HANDLE_VALUE:
        return false
      var code: DWORD = 0
      result = getExitCodeProcessHg(h, addr code) != 0 and code == DWORD(STILL_ACTIVE)
      discard closeHandle(h)

  import logos_sdk_common/testing/repopaths
  import ../src/logos_core/testing/sanitizerenv
  from ../src/logos_core/durable import
    refuseWritesForTests, setFlushDelayForTests, writesForTests
  import
    ../src/logos_core/runtime/[
      authscopes, authz, carrier, carrierid, engine, host_config, hostgroups, hostlock,
      hostsup, plumbing, realizer, sidetable, store,
    ]
  from ../src/logos_core/authority/core as caCore import nil
  from ../src/logos_core/authority/provider as caProvider import nil
  from ../src/logos_core/authority/state_types as caState import nil
  from ../src/logos_core/authority/scopes as caScopes import nil
  from ../src/logos_core/loader/core as ldrCore import nil
  from ../src/logos_core/loader/logos_module_loader_types as ldrTypes import nil
  import ../src/logos_core/permissions
  import logos_sdk_common/abi/types
  import logos_sdk_common/cbor
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/iface/outcome
  import logos_sdk_common/codegen/common_types
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/pins
  import
    ./support/[coretuner, fakeca, permfixture],
    ../src/logos_core/testing/[modulehostbuild, shortdir],
    logos_sdk_common/testing/kitruntime,
    logos_sdk/testing/kitbuild
  import logos_sdk/testing/fixtures/meter_impl
  import logos_sdk/testing/generated/meter_module_calls

  let
    repo = repoRoot(1)
    work = scratchBase(repo / "build") / hostFormDir("host_groups") / kitVariant
  let runDir = getEnv("LCN_HG_RUN")
    ## HG-19 runs this program once more, as a Runtime that it can kill. That one takes
    ## what the first one built.
  if runDir.len == 0:
    removeDir(work)
    createDir(work)

  include ./support/routefixture

  proc shared(name: string, make: proc(): string): string =
    if runDir.len > 0:
      getEnv(name)
    else:
      make()

  let
    shortBase = shared(
      "LCN_HG_BASE",
      proc(): string =
        makeShortBase("lcnhg", "/e999/12345678/logos_meter_module.sock"),
    )
    hostProg = shared("LCN_HG_HOST", moduleHostProgram)
    probeLib = shared(
      "LCN_HG_PROBE",
      proc(): string =
        buildKitLibrary("probe_impl.nim", "hgprobe"),
    )
    meterLib = shared(
      "LCN_HG_METER",
      proc(): string =
        buildKitLibrary("meter_impl.nim", "hgmeter"),
    )

  proc digestOf(path: string): array[32, byte] =
    var h: Blake3Hasher
    h.init()
    let bytes = readFile(path)
    h.update(bytes.toOpenArrayByte(0, bytes.high))
    h.finish()

  let
    probeDigest = digestOf(probeLib)
    meterDigest = digestOf(meterLib)

  var seqNum = 0

  proc freshDir(tag: string): string =
    inc seqNum
    result = work / (tag & "_" & $seqNum)
    removeDir(result)
    createDir(result)
    when defined(windows):
      var errBuf: array[256, char]
      doAssert winProtectPath(cstring(result), 1'i32, addr errBuf[0], cint(errBuf.len)) ==
        0, $cast[cstring](addr errBuf[0])

  proc noHostLeft(): bool =
    waitUntil(
      proc(): bool =
        hostPids(hostProg).len == 0
    )

  proc probeRec(state = "p", placement = "process"): ModuleRecord =
    ModuleRecord(
      module: "probe_module",
      strategy: stHostedDynamic,
      placement: placement,
      artifact: ArtifactRecord(
        id: "hgprobe", localPath: probeLib, hash: probeDigest, hashSuite: HashSuiteId
      ),
      stateAssignment: Opt.some(state),
    )

  proc meterRec(state = "m", placement = "process"): ModuleRecord =
    ModuleRecord(
      module: "meter_module",
      strategy: stHostedDynamic,
      placement: placement,
      artifact: ArtifactRecord(
        id: "hgmeter", localPath: meterLib, hash: meterDigest, hashSuite: HashSuiteId
      ),
      primaryContract: Opt.some(meterRoot),
      stateAssignment: Opt.some(state),
    )

  proc probeMember(): HostGroupMember =
    HostGroupMember(module: "probe_module", bootstrapDigest: Opt.some(@probeDigest))

  proc meterMember(): HostGroupMember =
    HostGroupMember(module: "meter_module", bootstrapDigest: Opt.some(@meterDigest))

  proc groupDef(
      name = "ui",
      members: seq[HostGroupMember] = @[probeMember(), meterMember()],
      controls: seq[PermissionSetting] = @[],
      allowSoloFallback = false,
      program = Opt.none(string),
  ): HostGroupDef =
    HostGroupDef(
      name: name,
      placement: "process",
      program: program,
      controls: controls,
      members: members,
      allowSoloFallback: allowSoloFallback,
    )

  proc prepareAt(cfg: EngineConfig, state: string, commands: varargs[string]): string =
    result = cfg.stateRoot.get / state
    createDir(result)
    writeFile(result / "probe.cmd", commands.join("\n") & "\n")

  proc readLinesSafe(path: string): seq[string] =
    if not fileExists(path):
      return @[]
    try:
      for l in readFile(path).splitLines:
        if l.len > 0:
          result.add(l)
    except IOError, OSError:
      discard

  proc baseCfg(
      dir: string,
      groups: seq[HostGroupDef] = @[],
      withStore = false,
      profile: ProfileSource = nil,
      initial: seq[InitialSettings] = @[],
      stopMs = 5000,
      extraStatics: seq[StaticRegistration] = @[],
  ): EngineConfig =
    result = config(extra = extraStatics)
    result.workDir = dir / "work"
    createDir(result.workDir)
    result.stateRoot = Opt.some(dir / "state")
    createDir(result.stateRoot.get)
    if withStore:
      result.storeDir = Opt.some(dir / "store")
      createDir(result.storeDir.get)
      setFilePermissions(result.storeDir.get, {fpUserRead, fpUserWrite, fpUserExec})
      when defined(windows):
        var errBuf: array[256, char]
        doAssert winProtectPath(
          cstring(result.storeDir.get), 1'i32, addr errBuf[0], cint(errBuf.len)
        ) == 0, $cast[cstring](addr errBuf[0])
    result.endpointDir = shortBase / ("g" & $seqNum)
    result.moduleHost = Opt.some(hostProg)
    result.moduleHostEnv = @SanitizerEnv
    result.hostGroups = groups
    result.stopDeadline = initDuration(milliseconds = stopMs)
    result.permissions = profile
    result.initialSettings = initial

  proc ambientSetting(): PermissionSetting =
    PermissionSetting(permission: HostAmbient, constraints: HostAmbientConstraints)

  proc quotaSetting(n: uint64): PermissionSetting =
    PermissionSetting(permission: Quota, constraints: quota(n))

  proc displaySetting(): PermissionSetting =
    PermissionSetting(permission: Display, constraints: encodeCbor(cborMap()))

  proc summaryViaRc(
      rc: ptr LogosRuntimeControlBinding, rtId, targetId: string
  ): Result[LogosNSRuntimeControlGetExecutionSummaryResponse, RcResult] =
    let req = LogosNSRuntimeControlGetExecutionSummaryRequest(
      target: LogosNSRuntimeModuleInstanceAddress(
        runtime_instance_id: rtId, module_instance_id: targetId
      )
    )
    let r = rcCall(rc, "get_execution_summary", encode(req).tryGet)
    if r.code != ecOk:
      return err(r)
    ok(LogosNSRuntimeControlGetExecutionSummaryResponse.decode(r.response).tryGet)

  proc startViaRc(
      rc: ptr LogosRuntimeControlBinding, module, targetId: string
  ): RcResult =
    let req = LogosNSRuntimeControlStartModuleRequest(
      module: module, instance: Opt.some(targetId)
    )
    rcCall(rc, "start_module", encode(req).tryGet)

  proc stopViaRc(
      rc: ptr LogosRuntimeControlBinding, module, targetId: string
  ): RcResult =
    let req = LogosNSRuntimeControlStopModuleRequest(
      module: module, instance: Opt.some(targetId)
    )
    rcCall(rc, "stop_module", encode(req).tryGet)

  proc updatePermsViaRc(
      rc: ptr LogosRuntimeControlBinding,
      rtId, targetId: string,
      rev: uint64,
      perms: seq[PermissionSetting],
  ): Result[LogosNSRuntimeControlUpdatePermissionSettingsResponse, RcResult] =
    var rcPerms: seq[LogosNSRuntimeControlPermissionSetting]
    for p in perms:
      rcPerms.add(
        LogosNSRuntimeControlPermissionSetting(
          permission: p.permission, constraints: p.constraints
        )
      )
    let req = LogosNSRuntimeControlUpdatePermissionSettingsRequest(
      target: LogosNSRuntimeModuleInstanceAddress(
        runtime_instance_id: rtId, module_instance_id: targetId
      ),
      expected_revision: rev,
      permissions: rcPerms,
    )
    let r = rcCall(rc, "update_permission_settings", encode(req).tryGet)
    if r.code != ecOk:
      return err(r)
    ok(LogosNSRuntimeControlUpdatePermissionSettingsResponse.decode(r.response).tryGet)

  proc cborSorted(items: seq[CborValue]): CborValue =
    var sortedItems = items
    sortedItems.sort(
      proc(a, b: CborValue): int =
        let ea = encodeCbor(a)
        let eb = encodeCbor(b)
        let n = min(ea.len, eb.len)
        for i in 0 ..< n:
          if ea[i] != eb[i]:
            return cmp(ea[i], eb[i])
        cmp(ea.len, eb.len)
    )
    cborArray(sortedItems)

  proc policyBytes(rules: seq[CborValue]): seq[byte] =
    encodeCbor(
      cborMap(
        [
          (cbor("format"), cbor("logos-core-nim.authority-policy.v1")),
          (cbor("source"), cbor("hg-test")),
          (cbor("rules"), cborSorted(rules)),
        ]
      )
    )

  proc allowAllRcRule(consumer: string): CborValue =
    cborMap(
      [
        (cbor("kind"), cbor("allow")),
        (cbor("subject"), cborMap([(cbor("instances"), cborArray([cbor(consumer)]))])),
        (
          cbor("scopes"),
          cborArray(
            [
              cborMap(
                [
                  (cbor("kind"), cbor("runtime-control")),
                  (
                    cbor("methods"),
                    cborSorted(
                      @[
                        cbor("get_self"),
                        cbor("start_module"),
                        cbor("stop_module"),
                        cbor("get_execution_summary"),
                        cbor("get_execution_permissions"),
                        cbor("get_permission_settings"),
                        cbor("update_permission_settings"),
                      ]
                    ),
                  ),
                ]
              )
            ]
          ),
        ),
      ]
    )

  proc execRule(
      effect, consumer, targetModule: string,
      actions: seq[string],
      hostGroups: Opt[seq[string]] = Opt.none(seq[string]),
  ): CborValue =
    var scopeEntries = @[
      (cbor("kind"), cbor("module-execution")),
      (cbor("targets"), cborMap([(cbor("modules"), cborArray([cbor(targetModule)]))])),
      (cbor("actions"), cborSorted(actions.mapIt(cbor(it)))),
      (cbor("modes"), cborArray([cbor("local-transport")])),
      (cbor("placements"), cborArray([cbor("process")])),
    ]
    if hostGroups.isSome:
      scopeEntries.add(
        (cbor("host_groups"), cborSorted(hostGroups.get.mapIt(cbor(it))))
      )
    cborMap(
      [
        (cbor("kind"), cbor(effect)),
        (cbor("subject"), cborMap([(cbor("instances"), cborArray([cbor(consumer)]))])),
        (cbor("scopes"), cborArray([cborMap(scopeEntries)])),
      ]
    )

  var p2Came, p1Ready: Atomic[bool]

  proc overlap(instance: cstring) {.nimcall, gcsafe, raises: [].} =
    ## p1 makes the group's host only once p2's attempt has chosen a name of its own,
    ## and p2 goes on, into that host, once p1 is ready.
    if $instance == "p2":
      p2Came.store(true)
      while not p1Ready.load:
        sleep(1)
    else:
      while not p2Came.load:
        sleep(1)

  var
    asks: Atomic[int] ## [G1525] the starts that had to ask for their host's lock
    mayAsk: Atomic[bool]

  proc asking(instance: cstring) {.nimcall, gcsafe, raises: [].} =
    discard asks.fetchAdd(1)
    while not mayAsk.load:
      sleep(1)

  when defined(posix):
    proc runToBeKilled(dir: string) =
      ## The Runtime of HG-19. It never ends by itself in the test.
      seqNum = 900 # an endpoint directory that no test of the first program has
      let cfg = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
      discard cfg.prepareAt("p1", "fork-holder")
      discard cfg.prepareAt("p2", "block-init")
      writeFile(cfg.stateRoot.get / "p2" / "payload.txt", "hello-group-state")
      setJoinGateForTests(overlap)
      let e = openEngine(cfg).tryGet
      for m in ["p1", "p2"]:
        doAssert e.create(probeRec(m), m).isOk
      doAssert e.create(client(), "orch").isOk
      var t: Thread[(Engine, string)]
      createThread(
        t,
        proc(a: (Engine, string)) {.thread.} =
          discard a[0].start(a[1]),
        (e, "p2"),
      )
      doAssert e.start("p1").tryGet.state == msReady
      writeFile(dir / "runtime-id", e.runtimeInstanceId)
      p1Ready.store(true)
      sleep(600_000)

    if runDir.len > 0:
      runToBeKilled(runDir)
      quit(1)

  var atHello, goOn: Atomic[bool]

  proc beforeHello(instance: cstring) {.nimcall, gcsafe, raises: [].} =
    ## HG-39: the start of `m1` waits here, joined and not greeted. HG-43: not joined.
    if $instance == "m1":
      atHello.store(true)
      while not goOn.load:
        sleep(1)

  # HG-20 on: a scripted authority --------------------------------------------------

  let groupClock = newTestClock()
  useClock(groupClock)

  proc scripted(
      dir: string,
      groups: seq[HostGroupDef],
      box: LoaderFaultBox = nil,
      profile: ProfileSource = nil,
      withStore = false,
  ): tuple[cfg: EngineConfig, e: Engine] =
    ## An engine whose Capability Authority is `fakeca`. A module that `ctl_p` or `ctl_m`
    ## started is asked about again with that consumer.
    resetFake()
    var initial: seq[InitialSettings]
    if profile != nil:
      for m in ["probe_module", "meter_module", "client_module", AuthorityModule]:
        initial.add(
          InitialSettings(
            module: m, permissions: @[quotaSetting(100), ambientSetting()]
          )
        )
    result.cfg = baseCfg(
      dir,
      groups = groups,
      withStore = withStore,
      profile = profile,
      initial = initial,
      extraStatics = @[fakeCaRegistration()],
    )
    result.cfg.authority = Opt.some(
      AuthorityPolicy(instance: "ca", evaluationDeadline: initDuration(seconds = 120))
    )
    result.cfg.clock = groupClock
    result.cfg.loaderFaults = box
    let e = openEngine(result.cfg).tryGet
    doAssert e.create(fakeCaRecord(), "ca").isOk
    doAssert e.start("ca").isOk
    doAssert waitUntil(
      proc(): bool =
        e.authorityBound()[0]
    )
    result.e = e

  proc asked(consumer: string, starts = 1): int =
    ## How often a present member that `consumer` started was asked about again.
    received().countIt(it.what == "execute" and it.consumer == consumer) - starts

  proc startedBy(
      e: Engine, rc: ptr LogosRuntimeControlBinding, instance: string
  ): bool =
    ## A client's start is answered once it is accepted.
    startViaRc(rc, e.view(instance).tryGet.module, instance).isAccepted and
      waitUntil(
        proc(): bool =
          e.view(instance).tryGet.state == msReady
      )

  type Starting = object
    engine: Engine
    instance, module: string
    control: ptr LogosRuntimeControlBinding
    code: Atomic[int] ## -1 until the start is answered
    state: Atomic[int] ## of the answer, when the host itself started the module

  proc startThread(s: ptr Starting) {.thread.} =
    let r = s.engine.start(s.instance)
    if r.isOk:
      s.state.store(ord(r.get.state))
    s.code.store(
      if r.isOk:
        ord(ecOk)
      else:
        ord(r.error.code)
    )

  proc startOriginThread(s: ptr Starting) {.thread.} =
    let r = startViaRc(s.control, s.module, s.instance)
    s.code.store(ord(r.code))

  proc startOrigin(
      e: Engine,
      instance: string,
      rc: ptr LogosRuntimeControlBinding,
      s: var Starting,
      t: var Thread[ptr Starting],
  ): bool =
    s.engine = e
    s.instance = instance
    s.module = e.view(instance).tryGet.module
    s.control = rc
    s.code.store(-1)
    createThread(t, startOriginThread, addr s)
    true

  template inBackground(
      s: var Starting, t: var Thread[ptr Starting], e: Engine, i: string
  ) =
    s.engine = e
    s.instance = i
    s.state.store(-1)
    s.code.store(-1)
    createThread(t, startThread, addr s)

  suite "host.groups: shared Module Hosts (Phase 3 C3, D32)":
    test "[LDR-A007] [LDR-A008] [LDR-A012] [LDR-A013] [LDR-A016] [LDR-A019] [LDR-A020] [RUN-A001] [TRN-A001] HG-01: group object, join to running host, shared PID, independent routes, last-member release ends host":
      let dir = freshDir("hg01")
      var cfg = baseCfg(dir, groups = @[groupDef("ui")])
      cfg.routing = @[RoutingRule(callee: "meter_module", mode: rmLocalTransport)]
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()

      let pDir = cfg.prepareAt("p1", "rc get_self a0")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk
      let (_, rcCtl) = startClient(e, "ctl")

      check e.start("p1").isOk
      let pid1 = e.groupPidForTests("p1")
      check pid1.len > 0

      # Second member joins the ALREADY-RUNNING group host with its own provider listener
      check e.start("m1").isOk
      let pid2 = e.groupPidForTests("m1")
      check pid2 == pid1

      # Verify independent identity from probe's get_self
      let outLines = readLinesSafe(pDir / "rc")
      check outLines.len > 0
      let selfParts = outLines[0].splitWhitespace
      check selfParts.len >= 2 and selfParts[0] == "0"
      let selfBytes = parseHexStr(selfParts[1]).mapIt(byte(it))
      let selfResp = LogosNSRuntimeControlGetSelfResponse.decode(selfBytes).tryGet
      check selfResp.consumer.module_instance_id == "p1"

      # Verify m1's transferred listener serves routes cleanly while sharing process with p1
      let rId = rcCtl.routeId("k1")
      var h = rcCtl.handle(rId)
      let reading = h.read(1'u32)
      check reading.isOk
      h.release()

      # Releasing m1 keeps p1 alive in the exact same group host PID
      check e.stop("m1").isOk
      check e.view("m1").get.state == msUnloaded
      check e.view("p1").get.state == msReady
      check e.groupPidForTests("p1") == pid1

      # Releasing p1 (last member) ends the shared host process
      check e.stop("p1").isOk
      check e.view("p1").get.state == msUnloaded
      check noHostLeft()

    test "[LDR-A001] [LDR-A002] [LDR-A004] [LDR-A005] HG-02: capabilities advertise host_groups & force_release; Loader refuses unadvertised or unknown group":
      let dir = freshDir("hg02")
      var rNoGroup = newRealizer(dir / "w1", Opt.none(string))
      check rNoGroup.registerDriver(
        StrategyDriver(
          strategy: stHostedDynamic,
          placements: @["process"],
          hostGroups: false,
          forceRelease: true,
        )
      ).isOk
      var reqUnadv = RealizeRequest(
        moduleInstance: "x1",
        descriptor: probeRec("s1").descriptor,
        hostGroup: Opt.some("ui"),
      )
      let resUnadv = rNoGroup.begin(reqUnadv)
      check resUnadv.isErr
      check resUnadv.error.code == lecUnsupportedStrategy

      let reg = newSharedGroupRegistry(@[groupDef("known")])
      defer:
        reg.destroy()
      let side = newSideTable()
      defer:
        freeSideTable(side)
      let lc = ldrCore.openCore(
        ldrCore.CoreConfig(
          workDir: dir / "w2", side: side, hosted: true, groupRegistry: reg
        )
      ).tryGet
      defer:
        ldrCore.closeCore(lc)
      let caps = ldrCore.capabilities(lc).get
      check caps.forceRelease
      check caps.hostedHostGroups
      let badReq = RealizeRequest(
        moduleInstance: "x2",
        descriptor: probeRec("s2").descriptor,
        hostGroup: Opt.some("nonexistent"),
      )
      let badRes = ldrCore.beginRealize(lc, badReq, handoff = true)
      check badRes.kind == ldrCore.pkDone
      check badRes.outcome.isErr
      check badRes.outcome.error.code == lecRealizationFailed

    test "[LDR-A009] [LDR-A015] [RUN-A011] [RUN-A012] HG-03: shared fate on SIGKILL and C3-C4 bystander host-terminated + kept intent on offender overrun":
      # Part A: SIGKILL of shared host fails all members with host-terminated + kept intent
      block:
        let dir = freshDir("hg03a")
        let cfg = baseCfg(dir, groups = @[groupDef("ui")])
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          discard e.close()
          check noHostLeft()

        discard cfg.prepareAt("p1")
        discard cfg.prepareAt("p2")
        check e.create(probeRec("p1"), "p1").isOk
        check e.create(probeRec("p2"), "p2").isOk
        check e.start("p1").isOk
        check e.start("p2").isOk
        let pidStr = e.groupPidForTests("p1")
        check pidStr == e.groupPidForTests("p2")
        let pid = parseInt(pidStr)
        check killProcess(pid)

        check waitUntil(
          proc(): bool =
            e.view("p1").get.state == msError and e.view("p2").get.state == msError
        )
        let v1 = e.view("p1").get
        let v2 = e.view("p2").get
        check v1.failure.isSome and v1.failure.get.kind == fkHostTerminated
        check v2.failure.isSome and v2.failure.get.kind == fkHostTerminated
        check v1.execution.intent == inRequested
        check v2.execution.intent == inRequested

      # Part B (C3-C4): offender p2 hangs in _MODULE_destroy past stopDeadline;
      # Runtime terminates the group host -> bystander p1 MUST get msError +
      # fkHostTerminated + kept intent, while offender p2 finishes stopping.
      block:
        let dir = freshDir("hg03b")
        let cfg = baseCfg(dir, groups = @[groupDef("ui")], stopMs = 250)
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          discard e.close()
          check noHostLeft()

        discard cfg.prepareAt("p1")
        discard cfg.prepareAt("p2", "block-destroy")
        check e.create(probeRec("p1"), "p1").isOk
        check e.create(probeRec("p2"), "p2").isOk
        check e.start("p1").isOk
        check e.start("p2").isOk
        check e.groupPidForTests("p1") == e.groupPidForTests("p2")

        discard e.stop("p2")
        check waitUntil(
          proc(): bool =
            e.view("p1").get.state == msError and e.view("p2").get.state == msUnloaded
        )
        let v1 = e.view("p1").get
        check v1.failure.isSome and v1.failure.get.kind == fkHostTerminated
        check v1.execution.intent == inRequested
        check v1.intentOrigin.host == true

    test "[CAP-A001] [CAP-A002] [CAP-A003] [CAP-A004] [LDR-A021] [RUN-A007] HG-04: shared_host, absent=none, denial naming group, C3-C2 aaStop, and C3-C3 solo fallback & fitsSoloExecution":
      let pBytes = policyBytes(
        @[
          allowAllRcRule("ctl_no_grp"),
          allowAllRcRule("ctl_with_grp"),
          allowAllRcRule("ctl_denied"),
          execRule("allow", "ctl_no_grp", "probe_module", @["start", "stop"]),
          execRule(
            "allow",
            "ctl_with_grp",
            "probe_module",
            @["start", "stop"],
            hostGroups = Opt.some(@["ui"]),
          ),
          execRule("allow", "ctl_denied", "probe_module", @["start", "stop"]),
          execRule("deny", "ctl_denied", "probe_module", @["start"]),
        ]
      )
      let dir2 = freshDir("hg04")
      var cfg2 = baseCfg(
        dir2,
        groups =
          @[groupDef("ui", members = @[probeMember()], allowSoloFallback = false)],
        extraStatics = @[caProvider.caStaticRegistration()],
      )
      let caStateDir = cfg2.stateRoot.get / "ca_s"
      createDir(caStateDir)
      setFilePermissions(caStateDir, {fpUserRead, fpUserWrite, fpUserExec})
      cfg2.authority = Opt.some(AuthorityPolicy(instance: "ca"))
      let caFacts2 = newSharedFacts(cfg2.runtimeInstanceId)
      cfg2.facts = caFacts2
      check caProvider.wireAuthority(
        caStateDir,
        caProvider.AuthorityWiring(
          runtimeId: cfg2.runtimeInstanceId, policy: pBytes, facts: caFacts2
        ),
      ).isOk
      defer:
        caProvider.unwireAuthority(caStateDir)
        freeSharedFacts(caFacts2)

      let e2 = openEngine(cfg2).tryGet
      defer:
        e2.shutdown()
        discard e2.close()
        check noHostLeft()

      let caModRec = ModuleRecord(
        module: AuthorityModule,
        strategy: stDirectStatic,
        binding: AuthorityModule,
        primaryContract: Opt.some(toDigest(caRoots().contract).get),
        stateAssignment: Opt.some("ca_s"),
      )
      check e2.create(caModRec, "ca").isOk
      check e2.start("ca").isOk
      check waitUntil(
        proc(): bool =
          e2.authorityBound()[0]
      )

      let (_, rcNoGrp) = startClient(e2, "ctl_no_grp")
      let (_, rcWithGrp) = startClient(e2, "ctl_with_grp")
      let (_, rcDenied) = startClient(e2, "ctl_denied")
      let rtId = e2.runtimeInstanceId

      discard cfg2.prepareAt("p1")
      check e2.create(probeRec("p1"), "p1").isOk

      # Rule 4: ctl_no_grp has absent host_groups -> denied, message names "ui"!
      let deniedStart = startViaRc(rcNoGrp, "probe_module", "p1")
      check deniedStart.code == ecNotAuthorised
      check "ui" in deniedStart.message

      # ctl_with_grp has host_groups: ["ui"] -> allowed!
      let okStart = startViaRc(rcWithGrp, "probe_module", "p1")
      check okStart.isAccepted
      check waitUntil(
        proc(): bool =
          e2.view("p1").get.state == msReady
      )

      # Rule 3: get_execution_summary reports shared_host: true while in group
      let sumLive = summaryViaRc(rcWithGrp, rtId, "p1").tryGet
      check sumLive.selection.isSome
      let impLive = sumLive.selection.get.implementation
      check impLive.kind ==
        LogosNSRuntimeControlExecutionSelectionImplementationChoiceKind.Hosted_dynamic
      check impLive.arm_Hosted_dynamic.shared_host == Opt.some(true)

      # C3-C2: ctl_no_grp (without host_groups: ["ui"] on stop) MUST NOT stop p1!
      let deniedStop = stopViaRc(rcNoGrp, "probe_module", "p1")
      check deniedStop.code == ecNotAuthorised
      check e2.view("p1").get.state == msReady

      # C3-C2: ctl_with_grp (with host_groups: ["ui"] on stop) CAN stop p1!
      check stopViaRc(rcWithGrp, "probe_module", "p1").isAccepted
      check waitUntil(
        proc(): bool =
          e2.view("p1").get.state == msUnloaded
      )

      # Rule 3: once unloaded, shared_host is absent!
      let sumUnloaded = summaryViaRc(rcWithGrp, rtId, "p1").tryGet
      check sumUnloaded.selection.get.implementation.arm_Hosted_dynamic.shared_host.isNone

      # C3-C3 (built-in CA azDeny solo fallback): enable allow_solo_fallback on "ui"
      check e2.updateHostGroup(
        groupDef("ui", members = @[probeMember()], allowSoloFallback = true)
      ).isOk
      # ctl_no_grp gets azDeny on group "ui" -> falls back to solo process!
      check startViaRc(rcNoGrp, "probe_module", "p1").isAccepted
      check waitUntil(
        proc(): bool =
          e2.view("p1").get.state == msReady
      )
      let sumSolo = summaryViaRc(rcWithGrp, rtId, "p1").tryGet
      check sumSolo.selection.get.implementation.arm_Hosted_dynamic.shared_host.isNone
      check e2.groupPidForTests("p1").len == 0
      check stopViaRc(rcNoGrp, "probe_module", "p1").isAccepted
      check waitUntil(
        proc(): bool =
          e2.view("p1").get.state == msUnloaded
      )

      # C3-C3 (explicit deny blocks solo fallback!): ctl_denied has module-wide deny
      let deniedFb = startViaRc(rcDenied, "probe_module", "p1")
      check deniedFb.code == ecNotAuthorised

      # C3-C3 (unit check of fitsSoloExecution for narrowed-Allow external/mock CA):
      let q = AuthzRequest(
        action: aaExecute,
        operation: "execute",
        consumer: "ctl_no_grp",
        target: "p1",
        instance: "p1",
        module: "probe_module",
        hosted: true,
        placement: "process",
        hostGroup: "ui",
      )
      let qBytes = encodeRequest(q, rtId).tryGet
      let soloQ = AuthzRequest(
        action: aaExecute,
        operation: "execute",
        consumer: "ctl_no_grp",
        target: "p1",
        instance: "p1",
        module: "probe_module",
        hosted: true,
        placement: "process",
        hostGroup: "",
      )
      let soloEv = evaluateRequest(soloQ, rtId).tryGet
      let ansSoloNarrow = AuthzAnswer(
        outcome: azAllow,
        narrowed: true,
        allowed: soloEv.scopes.mapIt(caScopes.encode(it).tryGet),
      )
      check fitsSoloExecution(ansSoloNarrow, qBytes, rtId)
      let wrongPlaceQ = AuthzRequest(
        action: aaExecute,
        operation: "execute",
        consumer: "ctl_no_grp",
        target: "p1",
        instance: "p1",
        module: "probe_module",
        hosted: true,
        placement: "sandbox",
        hostGroup: "",
      )
      let wrongEv = evaluateRequest(wrongPlaceQ, rtId).tryGet
      let ansWrongPlace = AuthzAnswer(
        outcome: azAllow,
        narrowed: true,
        allowed: wrongEv.scopes.mapIt(caScopes.encode(it).tryGet),
      )
      check not fitsSoloExecution(ansWrongPlace, qBytes, rtId)

    test "[RUN-A011] HG-05: member ending alone (carrier lost while shared host continues) classifies as other; peer stays ready":
      let dir = freshDir("hg05")
      let cfg = baseCfg(dir, groups = @[groupDef("ui")])
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()

      discard cfg.prepareAt("p1")
      discard cfg.prepareAt("p2")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(probeRec("p2"), "p2").isOk
      check e.start("p1").isOk
      check e.start("p2").isOk
      let pid = e.groupPidForTests("p1")
      check pid == e.groupPidForTests("p2")

      # Break ONLY p2's member carrier while group host stays running
      check e.breakMemberCarrierForTests("p2").isOk

      check waitUntil(
        proc(): bool =
          e.view("p2").get.state == msUnloaded and e.view("p2").get.failure.isSome
      )
      let v2 = e.view("p2").get
      check v2.failure.get.kind == fkOther
      check v2.execution.intent == inRequested
      # Peer p1 is untouched in the exact same shared host PID!
      check e.view("p1").get.state == msReady
      check e.groupPidForTests("p1") == pid

    test "[RUN-A002] [RUN-A007] [RUN-A014] [IMPL-DECISION G1477] HG-06: changed-definition rule: a module that a change adds joins the running host":
      let dir = freshDir("hg06")
      let cfg = baseCfg(dir, groups = @[groupDef("ui", members = @[probeMember()])])
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()

      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk
      check e.start("p1").isOk
      let pid = e.groupPidForTests("p1")
      check pid.len > 0

      # The change alone moves nothing: the members stand on the first definition.
      check e.updateHostGroup(groupDef("ui", members = @[probeMember(), meterMember()])).isOk
      check e.view("p1").get.state == msReady
      let before = e.hostGroupStatus("ui").tryGet
      check before.definitionRevision > before.standingRevision
      check not before.needsNewHost

      check e.start("m1").isOk
      check e.groupPidForTests("m1") == pid
      check e.groupPidForTests("p1") == pid
      check e.view("p1").get.state == msReady
      let after = e.hostGroupStatus("ui").tryGet
      check after.hostGeneration == before.hostGeneration
      check after.standingRevision == after.definitionRevision
      check not after.needsNewHost

    test "[RUN-A014] [RUN-A007] [IMPL-DECISION G1477] HG-20: every present member is asked about again; a no stops that member, no answer refuses the newcomer only":
      let (cfg, e) =
        scripted(freshDir("hg20"), @[groupDef("ui", members = @[probeMember()])])
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()
      let (_, rcP) = startClient(e, "ctl_p")
      let (_, rcQ) = startClient(e, "ctl_q")
      for p in ["p1", "p2"]:
        discard cfg.prepareAt(p)
        check e.create(probeRec(p), p).isOk
      check e.create(meterRec("m1"), "m1").isOk
      check e.startedBy(rcP, "p1")
      check e.startedBy(rcQ, "p2")
      let pid = e.groupPidForTests("p1")
      check pid.len > 0 and pid == e.groupPidForTests("p2")
      let created = e.hostGroupStatus("ui").tryGet.standingRevision
      check e.updateHostGroup(groupDef("ui")).isOk
      check asked("ctl_p") == 0

      # No decision for one of them: nobody stops, and nothing moved.
      setScript(rule(vError, "execute", "ctl_q"))
      let unsure = e.start("m1")
      check unsure.isErr and unsure.error.code == ecNotReady
      check "could not be asked for again" in unsure.error.message
      check asked("ctl_p") == 1 and asked("ctl_q") == 1
      check e.view("p1").get.state == msReady and e.view("p2").get.state == msReady
      check e.hostGroupStatus("ui").tryGet.standingRevision == created

      # A no for one of them: it stops, the other goes on, and the newcomer waits until
      # the stopped one is gone.
      setScript(rule(vDeny, "execute", "ctl_q"))
      let blocked = e.start("m1")
      check blocked.isErr and blocked.error.code == ecNotReady
      check "is stopping" in blocked.error.message
      # The answer of the round before counts for nothing: `p1` was asked again.
      check asked("ctl_p") == 2 and asked("ctl_q") == 2
      check waitUntil(
        proc(): bool =
          e.view("p2").get.state == msUnloaded
      )
      check e.view("p2").get.failure.get.kind == fkAuthorityRevoked
      check e.view("p2").get.execution.intent == inRequested
      check e.view("p1").get.state == msReady
      check e.hostGroupStatus("ui").tryGet.standingRevision == created

      check waitUntil(
        proc(): bool =
          e.start("m1").isOk
      )
      check e.groupPidForTests("m1") == pid and e.groupPidForTests("p1") == pid
      let moved = e.hostGroupStatus("ui").tryGet
      check moved.standingRevision == moved.definitionRevision

      # A module that every member's definition admits asks nobody again.
      setScript()
      let before = asked("ctl_p")
      check e.startedBy(rcQ, "p2")
      check e.groupPidForTests("p2") == pid
      check asked("ctl_p") == before

    test "[IMPL-DECISION G1477] HG-21: other controls or another program need a new host, and nobody is asked":
      let first = groupDef("ui", controls = @[ambientSetting()])
      let (cfg, e) =
        scripted(freshDir("hg21"), @[first], profile = ProfileSource(testProfile))
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()
      let (_, rcP) = startClient(e, "ctl_p")
      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk
      check e.startedBy(rcP, "p1")
      let pid = e.groupPidForTests("p1")
      check e.updateHostGroup(
        groupDef("ui", controls = @[quotaSetting(50), ambientSetting()])
      ).isOk
      check e.hostGroupStatus("ui").tryGet.needsNewHost
      let r = e.start("m1")
      check r.isErr and r.error.code == ecNotReady
      check "predates the group's current definition" in r.error.message
      check asked("ctl_p") == 0
      check e.view("p1").get.state == msReady and e.groupPidForTests("p1") == pid
      # Back to what the host was made with: the module joins it.
      check e.updateHostGroup(first).isOk
      check not e.hostGroupStatus("ui").tryGet.needsNewHost
      check e.start("m1").isOk
      check e.groupPidForTests("m1") == pid

    test "[RUN-A007] [RUN-A014] [IMPL-DECISION G1477] HG-22: a second change while the members are asked: nothing of the first round is used":
      let (cfg, e) =
        scripted(freshDir("hg22"), @[groupDef("ui", members = @[probeMember()])])
      defer:
        release()
        e.shutdown()
        discard e.close()
        check noHostLeft()
      let (_, rcP) = startClient(e, "ctl_p")
      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk
      check e.startedBy(rcP, "p1")
      let pid = e.groupPidForTests("p1")
      check e.updateHostGroup(groupDef("ui")).isOk
      hanging.store(0)
      hold()
      setScript(rule(vHang, "execute", "ctl_p"))
      var s: Starting
      var t: Thread[ptr Starting]
      s.inBackground(t, e, "m1")
      check waitUntil(
        proc(): bool =
          hanging.load == 1
      )
      check e.updateHostGroup(groupDef("ui", allowSoloFallback = true)).isOk
      check s.code.load == -1
      release()
      joinThread(t)
      check s.code.load == ord(ecOk)
      check asked("ctl_p") == 2
      check e.groupPidForTests("m1") == pid
      let st = e.hostGroupStatus("ui").tryGet
      check st.standingRevision == st.definitionRevision

    test "[RUN-A014] [IMPL-DECISION G1477] HG-23: two newcomers at once":
      let (cfg, e) =
        scripted(freshDir("hg23"), @[groupDef("ui", members = @[probeMember()])])
      defer:
        release()
        e.shutdown()
        discard e.close()
        check noHostLeft()
      let (_, rcP) = startClient(e, "ctl_p")
      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      for m in ["m1", "m2"]:
        check e.create(meterRec(m), m).isOk
      check e.startedBy(rcP, "p1")
      let pid = e.groupPidForTests("p1")
      check e.updateHostGroup(groupDef("ui")).isOk
      hanging.store(0)
      hold()
      setScript(rule(vHang, "execute", "ctl_p"))
      var s: array[2, Starting]
      var t: array[2, Thread[ptr Starting]]
      s[0].inBackground(t[0], e, "m1")
      s[1].inBackground(t[1], e, "m2")
      check waitUntil(
        proc(): bool =
          hanging.load == 2
      )
      release()
      for i in 0 .. 1:
        joinThread(t[i])
        check s[i].code.load == ord(ecOk)
      for i in ["p1", "m1", "m2"]:
        check e.view(i).get.state == msReady
        check e.groupPidForTests(i) == pid

    test "[RUN-A002] [RUN-A014] [IMPL-DECISION G1477] HG-24: a member that was accepted but is not placed yet is a present member":
      let box = newLoaderFaultBox()
      let (cfg, e) =
        scripted(freshDir("hg24"), @[groupDef("ui", members = @[probeMember()])], box)
      defer:
        release()
        box.clearFaults()
        e.shutdown()
        discard e.close()
        check noHostLeft()
        freeLoaderFaultBox(box)
      let (_, rcP) = startClient(e, "ctl_p")
      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk

      # `p1` was accepted under the first definition, and the Loader has not seen it.
      box.setFaults(LoaderFaults(hold: {lmRealize}))
      var s: Starting
      var t: Thread[ptr Starting]
      check e.startOrigin("p1", rcP, s, t)
      check waitUntil(
        proc(): bool =
          box.stalledCalls == 1
      )
      check e.groupPidForTests("p1").len == 0
      check e.updateHostGroup(groupDef("ui")).isOk
      check e.start("m1").isOk
      check asked("ctl_p") == 1
      let pid = e.groupPidForTests("m1")
      check pid.len > 0
      # The Loader refuses the older revision; the start is decided again and joins.
      # A supervisor that looks in between sees no crash.
      let decided = received().countIt(it.what == "execute" and it.consumer == "ctl_p")
      hanging.store(0)
      hold()
      setScript(rule(vHang, "execute", "ctl_p"))
      box.releaseStall()
      check waitUntil(
        proc(): bool =
          hanging.load == 1
      )
      check e.view("p1").get.state == msError
      check e.view("p1").get.failure.get.kind == fkAuthorityRevoked
      release()
      joinThread(t)
      check s.code.load == ord(ecOk)
      check waitUntil(
        proc(): bool =
          e.view("p1").get.state == msReady
      )
      check received().countIt(it.what == "execute" and it.consumer == "ctl_p") ==
        decided + 1
      check e.view("p1").get.failure.isNone
      check e.groupPidForTests("p1") == pid

      # The embedding host's own start waits for the module, so it gets the answer of the
      # start that was decided again, and never the error in between.
      check e.stop("m1").isOk
      check e.stop("p1").isOk
      check e.updateHostGroup(groupDef("ui", members = @[probeMember()])).isOk
      box.setFaults(LoaderFaults(hold: {lmRealize}))
      s.inBackground(t, e, "p1")
      check waitUntil(
        proc(): bool =
          box.stalledCalls == 1
      )
      check e.updateHostGroup(groupDef("ui")).isOk
      check s.code.load == -1
      box.releaseStall()
      joinThread(t)
      check s.code.load == ord(ecOk)
      check s.state.load == ord(msReady)
      check e.view("p1").get.state == msReady

      # The same with a no: it is not placed any more, and the newcomer goes on alone.
      check e.stop("p1").isOk
      check e.updateHostGroup(groupDef("ui", members = @[probeMember()])).isOk
      box.setFaults(LoaderFaults(hold: {lmRealize}))
      check e.startOrigin("p1", rcP, s, t)
      check waitUntil(
        proc(): bool =
          box.stalledCalls == 1
      )
      check e.updateHostGroup(groupDef("ui")).isOk
      setScript(rule(vDeny, "execute", "ctl_p"))
      let r = e.start("m1")
      check r.isErr and r.error.code == ecNotReady
      box.releaseStall()
      joinThread(t)
      check waitUntil(
        proc(): bool =
          e.view("p1").get.state == msUnloaded
      )
      check e.view("p1").get.failure.get.kind == fkAuthorityRevoked
      check e.start("m1").isOk

    test "[RUN-A007] [IMPL-DECISION G1477] HG-27: a module that fails by itself while the definition changes has failed":
      let box = newLoaderFaultBox()
      let (cfg, e) =
        scripted(freshDir("hg27"), @[groupDef("ui", members = @[probeMember()])], box)
      defer:
        box.clearFaults()
        e.shutdown()
        discard e.close()
        check noHostLeft()
        freeLoaderFaultBox(box)
      let (_, rcP) = startClient(e, "ctl_p")
      discard cfg.prepareAt("p1", "fail-init")
      check e.create(probeRec("p1"), "p1").isOk
      # The Loader has its answer already when the definition changes.
      box.setFaults(LoaderFaults(stall: {lmRealize}))
      var s: Starting
      var t: Thread[ptr Starting]
      check e.startOrigin("p1", rcP, s, t)
      check waitUntil(
        proc(): bool =
          box.stalledCalls == 1
      )
      check e.updateHostGroup(groupDef("ui")).isOk
      let decided = received().countIt(it.what == "execute" and it.consumer == "ctl_p")
      box.releaseStall()
      joinThread(t)
      check waitUntil(
        proc(): bool =
          e.view("p1").get.state == msError
      )
      check e.view("p1").get.failure.get.kind == fkInitializationFailed
      check received().countIt(it.what == "execute" and it.consumer == "ctl_p") ==
        decided

    test "[RUN-A014] [IMPL-DECISION G1477] HG-28: a member that ends while the members are asked no longer counts":
      let (cfg, e) =
        scripted(freshDir("hg28"), @[groupDef("ui", members = @[probeMember()])])
      defer:
        release()
        e.shutdown()
        discard e.close()
        check noHostLeft()
      let (_, rcP) = startClient(e, "ctl_p")
      for p in ["p1", "p2"]:
        discard cfg.prepareAt(p)
        check e.create(probeRec(p), p).isOk
      check e.create(meterRec("m1"), "m1").isOk

      proc joinsWhile(ends: seq[string], asks: int) =
        ## `m1` starts, and the members of `ends` stop while `asks` questions are out.
        check e.updateHostGroup(groupDef("ui")).isOk
        hanging.store(0)
        hold()
        setScript(rule(vHang, "execute", "ctl_p"))
        var s: Starting
        var t: Thread[ptr Starting]
        s.inBackground(t, e, "m1")
        check waitUntil(
          proc(): bool =
            hanging.load == asks
        )
        for p in ends:
          check e.stop(p).tryGet.state == msUnloaded
        check s.code.load == -1
        release()
        joinThread(t)
        check s.code.load == ord(ecOk)
        check e.view("m1").get.state == msReady
        for p in ends:
          check e.view(p).get.state == msUnloaded
          check e.view(p).get.failure.isNone

      # One of two: the other one's host takes the newcomer.
      check e.startedBy(rcP, "p1")
      check e.startedBy(rcP, "p2")
      let pid = e.groupPidForTests("p1")
      joinsWhile(@["p2"], 2)
      check e.groupPidForTests("p1") == pid and e.groupPidForTests("m1") == pid

      # The last one: its host ends, and the newcomer has one of its own.
      check e.stop("m1").isOk
      check e.stop("p1").isOk
      check e.updateHostGroup(groupDef("ui", members = @[probeMember()])).isOk
      setScript()
      check e.startedBy(rcP, "p1")
      let last = e.groupPidForTests("p1")
      joinsWhile(@["p1"], 1)
      check e.groupPidForTests("m1").len > 0 and e.groupPidForTests("m1") != last

    test "[RUN-A014] [IMPL-DECISION G1477] HG-29: a second newcomer's answers come after the first one moved the group: a no still stops the member, no answer refuses nobody":
      let (cfg, e) =
        scripted(freshDir("hg29"), @[groupDef("ui", members = @[probeMember()])])
      defer:
        release()
        e.shutdown()
        discard e.close()
        check noHostLeft()
      let (_, rcP) = startClient(e, "ctl_p")
      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      for m in ["m1", "m2"]:
        check e.create(meterRec(m), m).isOk

      for late in [vHangError, vHangDeny]:
        setScript()
        check e.updateHostGroup(groupDef("ui", members = @[probeMember()])).isOk
        check e.startedBy(rcP, "p1")
        let pid = e.groupPidForTests("p1")
        check e.updateHostGroup(groupDef("ui")).isOk
        hanging.store(0)
        hold()
        # The question that `m2` asks waits, and the one that `m1` asks is answered.
        setScript(rule(late, "execute", "ctl_p"))
        var s: Starting
        var t: Thread[ptr Starting]
        s.inBackground(t, e, "m2")
        check waitUntil(
          proc(): bool =
            hanging.load == 1
        )
        setScript()
        check e.start("m1").tryGet.state == msReady
        check e.groupPidForTests("m1") == pid
        check s.code.load == -1
        release()
        joinThread(t)
        check s.code.load == ord(ecOk)
        check s.state.load == ord(msReady)
        check e.groupPidForTests("m2") == pid
        if late == vHangError:
          check e.view("p1").get.state == msReady
        else:
          check waitUntil(
            proc(): bool =
              e.view("p1").get.state == msUnloaded
          )
          check e.view("p1").get.failure.get.kind == fkAuthorityRevoked
        check e.view("m1").get.state == msReady
        for i in ["p1", "m1", "m2"]:
          check e.stop(i).isOk

    test "[RUN-A014] [CAP-0260] [CAP-0342] [IMPL-DECISION G1477] HG-30: a member's yes that expires while another member's answer is out is no answer":
      let (cfg, e) =
        scripted(freshDir("hg30"), @[groupDef("ui", members = @[probeMember()])])
      defer:
        release()
        e.shutdown()
        discard e.close()
        check noHostLeft()
      let (_, rcP) = startClient(e, "ctl_p")
      let (_, rcQ) = startClient(e, "ctl_q")
      for p in ["p1", "p2"]:
        discard cfg.prepareAt(p)
        check e.create(probeRec(p), p).isOk
      check e.create(meterRec("m1"), "m1").isOk
      check e.startedBy(rcP, "p1")
      check e.startedBy(rcQ, "p2")
      check e.updateHostGroup(groupDef("ui")).isOk
      hanging.store(0)
      hold()
      setScript(
        Rule(what: "execute", consumer: "ctl_p", verdict: vAllow, validMs: 60_000),
        rule(vHang, "execute", "ctl_q"),
      )
      var s: Starting
      var t: Thread[ptr Starting]
      s.inBackground(t, e, "m1")
      check waitUntil(
        proc(): bool =
          hanging.load == 1 and
            e.answers().anyIt(it.request.present and it.outcome == azAllow)
      )
      groupClock.advance(61_000)
      release()
      joinThread(t)
      check s.code.load == ord(ecNotReady)
      for p in ["p1", "p2"]:
        check e.view(p).get.state == msReady
      let st = e.hostGroupStatus("ui").tryGet
      check st.standingRevision < st.definitionRevision
      setScript()
      check e.start("m1").isOk

    test "[RUN-A014] [IMPL-DECISION G1477] HG-31: a member that runs no more and cannot leave its host: the group needs a new one":
      let (cfg, e) =
        scripted(freshDir("hg31"), @[groupDef("ui", members = @[probeMember()])])
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()
      let (_, rcP) = startClient(e, "ctl_p")
      for p in ["p1", "p2"]:
        discard cfg.prepareAt(p)
        check e.create(probeRec(p), p).isOk
      check e.create(meterRec("m1"), "m1").isOk
      check e.startedBy(rcP, "p1")
      check e.startedBy(rcP, "p2")
      let pid = e.groupPidForTests("p1")
      # Its forced release waits for `p1`.
      check e.forceReleaseForTests("p2").isOk
      check waitUntil(
        proc(): bool =
          e.hostGroupStatus("ui").tryGet.members.anyIt(
            it.instance == "p2" and it.pendingForce
          )
      )
      check not e.hostGroupStatus("ui").tryGet.needsNewHost
      check e.updateHostGroup(groupDef("ui")).isOk
      check e.hostGroupStatus("ui").tryGet.needsNewHost
      let refused = e.start("m1")
      check refused.isErr and refused.error.code == ecNotReady
      check "running Module Host for host group ui predates the group's current definition" in
        refused.error.message
      check "p2 cannot leave it" in refused.error.message
      check asked("ctl_p", 2) == 0
      check e.view("p1").get.state == msReady and e.groupPidForTests("p1") == pid

      # With the last one that runs, the host ends.
      check e.stop("p1").isOk
      check waitUntil(
        proc(): bool =
          not e.hostGroupStatus("ui").tryGet.hostAlive
      )
      check not e.hostGroupStatus("ui").tryGet.needsNewHost
      check e.start("m1").isOk
      check e.groupPidForTests("m1").len > 0 and e.groupPidForTests("m1") != pid

    test "[RUN-A014] [IMPL-DECISION G1477] HG-32: a member that joined after the change stands on a fresh authorization and is not asked about":
      let (cfg, e) =
        scripted(freshDir("hg32"), @[groupDef("ui", members = @[probeMember()])])
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()
      let (_, rcP) = startClient(e, "ctl_p")
      let (_, rcQ) = startClient(e, "ctl_q")
      for p in ["p1", "p2"]:
        discard cfg.prepareAt(p)
        check e.create(probeRec(p), p).isOk
      check e.create(meterRec("m1"), "m1").isOk
      check e.startedBy(rcP, "p1")
      let pid = e.groupPidForTests("p1")
      check e.updateHostGroup(groupDef("ui")).isOk
      # The definition that `p1` was started under admits `p2` too: nobody is asked.
      check e.startedBy(rcQ, "p2")
      check asked("ctl_p") == 0
      check e.start("m1").isOk
      check asked("ctl_p") == 1 and asked("ctl_q") == 0
      for i in ["p1", "p2", "m1"]:
        check e.groupPidForTests(i) == pid

    test "[LDR-A015] [RUN-0200] [IMPL-DECISION G1432] HG-35: a module that offers a service is stopped at any moment of its start: its group host goes on, and it can start there again":
      let cfg = baseCfg(freshDir("hg35"), groups = @[groupDef("ui")])
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()
      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk
      check e.start("p1").isOk
      let pid = e.groupPidForTests("p1")
      proc startM1(e: Engine) {.thread.} =
        discard e.start("m1")

      # The stop comes ever later: before the host has the module, while the module is
      # loaded and initialized, as it begins to serve, and after that.
      for round in 0 ..< 30:
        checkpoint "round " & $round
        var t: Thread[Engine]
        createThread(t, startM1, e)
        sleep(round div 2)
        check e.stop("m1").isOk
        joinThread(t)
        # The start may have come after the stop.
        check e.stop("m1").isOk
        let m = e.view("m1").get
        check m.state == msUnloaded and m.failure.isNone
        # Its last word came: no carrier ended without one.
        check not e.diagnostics().anyIt("the member carrier of m1 ended alone" in it)
        let p = e.view("p1").get
        if p.failure.isSome:
          checkpoint "p1: " & p.failure.get.classification & ": " & p.failure.get.reason
        check p.state == msReady
        check e.groupPidForTests("p1") == pid
      check e.start("m1").tryGet.state == msReady
      check e.groupPidForTests("m1") == pid

    test "[LDR-A015] [LDR-0086] [IMPL-DECISION G1436] HG-39: a module is stopped after it joined its group's host and before anything was sent to it: its `_MODULE_init` is never called, and the host goes on for its neighbour":
      proc startM1(e: Engine) {.thread.} =
        discard e.start("m1")

      proc stopM1(e: Engine) {.thread.} =
        discard e.stop("m1")

      # The meter offers a service, so its stop is also an order to its host.
      for provides in [true, false]:
        checkpoint "offers a service: " & $provides
        let cfg = baseCfg(freshDir("hg39-" & $provides), groups = @[groupDef("ui")])
        let e = openEngine(cfg).tryGet
        defer:
          setHelloGateForTests(nil)
          e.shutdown()
          discard e.close()
          check noHostLeft()
        discard cfg.prepareAt("p1")
        let dir = cfg.prepareAt("m1")
        check e.create(probeRec("p1"), "p1").isOk
        check e.create((if provides: meterRec("m1") else: probeRec("m1")), "m1").isOk
        check e.start("p1").isOk
        let pid = e.groupPidForTests("p1")
        atHello.store(false)
        goOn.store(false)
        setHelloGateForTests(beforeHello)
        var starting, stopping: Thread[Engine]
        createThread(starting, startM1, e)
        check waitUntil(
          proc(): bool =
            atHello.load
        )
        createThread(stopping, stopM1, e)
        check waitUntil(
          proc(): bool =
            e.view("m1").get.state == msStopping
        )
        # The order is given. Where nothing holds it back, it is written now.
        discard waitUntil(
          proc(): bool =
            hostOrdersWrittenForTests(),
          1,
        )
        goOn.store(true)
        joinThread(starting)
        joinThread(stopping)
        setHelloGateForTests(nil)
        let p = e.view("p1").get
        checkpoint "p1: " &
          (if p.failure.isSome: p.failure.get.reason else: "no failure")
        check p.state == msReady
        check e.groupPidForTests("p1") == pid
        let m = e.view("m1").get
        check m.state == msUnloaded and m.failure.isNone
        if not provides:
          check readLinesSafe(dir / "inits").len == 0
        check e.start("m1").tryGet.state == msReady
        check e.groupPidForTests("m1") == pid

    test "[RUN-0705] [LDR-A015] [IMPL-DECISION G1436] HG-40: a shutdown while a member's `_MODULE_init` does not return: its neighbours are released, also one that it depends on, then the shared host is ended, and the shutdown is a clean one":
      proc startP2(e: Engine) {.thread.} =
        discard e.start("p2")

      for tied in [false, true]:
        checkpoint "p2 depends on p1: " & $tied
        var cfg = baseCfg(freshDir("hg40-" & $tied), groups = @[groupDef("ui")])
        if tied:
          cfg.ordering = @[("p1", "p2")]
        let e = openEngine(cfg).tryGet
        defer:
          discard e.close()
          check noHostLeft()
        let before = cfg.prepareAt("p1")
        let dir = cfg.prepareAt("p2", "block-init")
        for p in ["p1", "p2"]:
          check e.create(probeRec(p), p).isOk
        check e.start("p1").isOk
        var starting: Thread[Engine]
        createThread(starting, startP2, e)
        check waitUntil(
          proc(): bool =
            fileExists(dir / "inits")
        )
        let began = getMonoTime()
        e.requestShutdown()
        let down = e.awaitShutdown()
        let took = getMonoTime() - began
        joinThread(starting)
        checkpoint "the shutdown took " & $took
        if down.isErr:
          checkpoint "shutdown: " & down.error.message
        check down.isOk
        check took < cfg.shutdownGrace div 2
        check readLinesSafe(before / "destroyed").len == 1 # its `_MODULE_destroy` ran
        check readLinesSafe(dir / "destroyed").len == 0 # none is owed
        writeFile(dir / "go", "") # for a host that this case failed to end

    test "[RUN-0358] [RUN-0705] [LDR-A015] [IMPL-DECISION G1436] HG-42: two members whose `_MODULE_init` does not return, in one shared host: each is named once as the cause of its end, and none as one that ended because of the other":
      proc startIt(a: (Engine, string)) {.thread.} =
        discard a[0].start(a[1])

      proc stopIt(a: (Engine, string)) {.thread.} =
        discard a[0].stop(a[1])

      const Hung = ["p1", "p2"]
      for whole in [true, false]:
        checkpoint "a shutdown: " & $whole
        let cfg = baseCfg(freshDir("hg42-" & $whole), groups = @[groupDef("ui")])
        let e = openEngine(cfg).tryGet
        var closed = false
        defer:
          if not closed:
            e.shutdown()
          discard e.close()
          check noHostLeft()
        var starting, stopping: array[2, Thread[(Engine, string)]]
        for i, p in Hung:
          let dir = cfg.prepareAt(p, "block-init")
          check e.create(probeRec(p), p).isOk
          createThread(starting[i], startIt, (e, p))
          check waitUntil(
            proc(): bool =
              fileExists(dir / "inits")
          )
        check e.groupPidForTests("p1") == e.groupPidForTests("p2")
        if whole:
          e.requestShutdown()
          check e.awaitShutdown().isOk
          closed = true
        else:
          for i, p in Hung:
            createThread(stopping[i], stopIt, (e, p))
          joinThreads(stopping)
        joinThreads(starting)
        let diag = e.diagnostics()
        checkpoint diag.join(" | ")
        for p in Hung:
          let v = e.view(p).get
          check v.state == msUnloaded and v.failure.isNone
          check diag.countIt("the initialization of " & p & " did not return" in it) == 1
          check not diag.anyIt("the Module Host of " & p & " ended" in it)
          writeFile(cfg.stateRoot.get / p / "go", "") # for a host that was not ended

    test "[RUN-0358] [LDR-0086] [LDR-A015] [IMPL-DECISION G1436] HG-43: a member is stopped before it joins its group's host, and the time after that stop is over: it joins none and none is started for it, the stop completes without a failure, and it can start again":
      proc startM1(e: Engine) {.thread.} =
        discard e.start("m1")

      proc stopM1(e: Engine) {.thread.} =
        discard e.stop("m1")

      for beside in [false, true]:
        checkpoint "a neighbour runs: " & $beside
        var cfg = baseCfg(freshDir("hg43-" & $beside), groups = @[groupDef("ui")])
        cfg.cancelledStart = initDuration(milliseconds = 100)
        cfg.stopDeadline = initDuration(seconds = 20 * Slow)
        let e = openEngine(cfg).tryGet
        defer:
          setJoinGateForTests(nil)
          e.shutdown()
          discard e.close()
          check noHostLeft()
        for p in ["p1", "m1"]:
          discard cfg.prepareAt(p)
          check e.create(probeRec(p), p).isOk
        if beside:
          check e.start("p1").isOk
        let pid = e.groupPidForTests("p1")
        let ends = hostEnds().len
        atHello.store(false)
        goOn.store(false)
        setJoinGateForTests(beforeHello)
        var starting, stopping: Thread[Engine]
        createThread(starting, startM1, e)
        check waitUntil(
          proc(): bool =
            atHello.load
        )
        createThread(stopping, stopM1, e)
        check waitUntil(
          proc(): bool =
            e.view("m1").get.state == msStopping
        )
        sleep(400) # four times that limit
        goOn.store(true)
        joinThread(starting)
        joinThread(stopping)
        setJoinGateForTests(nil)
        let diag = e.diagnostics().filterIt("m1" in it)
        checkpoint diag.join(" | ")
        let m = e.view("m1").get
        check m.state == msUnloaded and m.failure.isNone
        # Nothing is ended for it, and nothing failed: its start gives itself up.
        check diag.len == 0
        check hostEnds().len == ends
        check not fileExists(cfg.stateRoot.get / "m1" / "inits")
        if beside:
          check e.view("p1").get.state == msReady
          check e.groupPidForTests("p1") == pid
        check e.start("m1").tryGet.state == msReady
        if beside:
          check e.groupPidForTests("m1") == pid

    test "[LDR-A015] [IMPL-DECISION G1114] [IMPL-DECISION G1436] HG-41: a member whose first message is not this build's hello is refused with both identifiers, which its failure names, and its group host goes on":
      let other = "lcn.carrier/" & repeat('e', 64)
      let said =
        "the realization of p2 failed: loader-realization-failed: \"the Module Host speaks " &
        "carrier protocol " & carrierProtocol() & "; this Runtime speaks " & other
      # With 1 MiB of configuration `init` does not fit the socket, so its write fails.
      for pad in [0, 1 shl 20]:
        checkpoint "configuration pad " & $pad
        let cfg = baseCfg(freshDir("hg41-" & $pad), groups = @[groupDef("ui")])
        let e = openEngine(cfg).tryGet
        defer:
          setHelloProtocolForTests("")
          e.shutdown()
          discard e.close()
          check noHostLeft()
        var r2 = probeRec("p2")
        var accepted = Opt.none(AcceptedConfiguration)
        if pad > 0:
          let a = tunerAccepted(default = Opt.some(tunerValue(pad = pad)))
          r2.configuration = Opt.some(a.digest)
          accepted = Opt.some(a)
        for p in ["p1", "p2"]:
          discard cfg.prepareAt(p)
        check e.create(probeRec("p1"), "p1").isOk
        check e.create(r2, "p2", configuration = accepted).isOk
        check e.start("p1").isOk
        let pid = e.groupPidForTests("p1")
        for i in 1 .. 8:
          setHelloProtocolForTests(other)
          let v = e.start("p2").tryGet
          setHelloProtocolForTests("")
          check v.state == msError
          check v.failure.isSome and
            v.failure.get.classification == "loader-realization-failed"
          let diag = e.diagnostics().filterIt("p2" in it)
          checkpoint "round " & $i & ": " & $diag
          check diag.countIt(said in it) == i
          check e.view("p1").get.state == msReady
        check e.start("p2").tryGet.state == msReady
        for p in ["p1", "p2"]:
          check e.groupPidForTests(p) == pid

    test "[LDR-A015] [IMPL-DECISION G1432] HG-36: the start of a module that offers a service fails: its group host goes on":
      let other =
        HostGroupMember(module: "other_module", bootstrapDigest: Opt.some(@meterDigest))
      let cfg = baseCfg(
        freshDir("hg36"), groups = @[groupDef("ui", members = @[probeMember(), other])]
      )
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()
      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      var rec = meterRec("o1")
      rec.module = "other_module" # the library says `meter_module`: it is refused
      check e.create(rec, "o1").isOk
      check e.start("p1").isOk
      let pid = e.groupPidForTests("p1")
      for round in 1 .. 10:
        checkpoint "round " & $round
        discard e.start("o1")
        check e.view("o1").get.state == msError
        check e.view("p1").get.state == msReady
        check e.groupPidForTests("p1") == pid

    test "[RUN-A011] [IMPL-DECISION G1432] HG-37: an order that a member cannot have ends that member, and its group host goes on":
      let cfg = baseCfg(freshDir("hg37"), groups = @[groupDef("ui")])
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()
      for p in ["p1", "p2"]:
        discard cfg.prepareAt(p)
        check e.create(probeRec(p), p).isOk
        check e.start(p).isOk
      let pid = e.groupPidForTests("p1")
      check e.strayOrderForTests("p2").isOk
      check waitUntil(
        proc(): bool =
          e.view("p2").get.state == msUnloaded and e.view("p2").get.failure.isSome
      )
      check e.view("p1").get.state == msReady
      check e.groupPidForTests("p1") == pid

    test "[RUN-A007] [CAP-0343] [IMPL-DECISION G1477] HG-26: the policy changes when one answer has come and another has not: none of them is used":
      let (cfg, e) =
        scripted(freshDir("hg26"), @[groupDef("ui", members = @[probeMember()])])
      defer:
        release()
        e.shutdown()
        discard e.close()
        check noHostLeft()
      let (_, rcP) = startClient(e, "ctl_p")
      let (_, rcM) = startClient(e, "ctl_m")
      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk
      check e.startedBy(rcP, "p1")
      let pid = e.groupPidForTests("p1")
      check e.updateHostGroup(groupDef("ui")).isOk
      hanging.store(0)
      hold()
      forget()
      setScript(rule(vHang, "execute", "ctl_p"))
      var s: Starting
      var t: Thread[ptr Starting]
      check e.startOrigin("m1", rcM, s, t)
      check waitUntil(
        proc(): bool =
          hanging.load == 1 and
            e.answers().anyIt(
              it.request.consumer == "ctl_m" and it.request.action == aaExecute
            )
      )
      # `m1` has its yes. The new policy says no to it and leaves the running ones alone.
      setScript(rule(vDeny, "execute", "ctl_m"))
      check publish(
        PolicyChangedName, policyChanged(0, 1, Opt.some(newSeq[(string, string)]()))
      )
      release()
      joinThread(t)
      check s.code.load == ord(ecNotAuthorised)
      check received().countIt(it.what == "execute" and it.consumer == "ctl_m") == 2
      check e.view("m1").get.state == msUnloaded
      check e.view("p1").get.state == msReady and e.groupPidForTests("p1") == pid
      let st = e.hostGroupStatus("ui").tryGet
      check st.standingRevision < st.definitionRevision

    test "[RUN-A014] [IMPL-DECISION G1477] HG-25: the built-in Capability Authority is asked about each member's own origin":
      var cfg = baseCfg(
        freshDir("hg25"),
        groups = @[groupDef("ui", members = @[probeMember()])],
        extraStatics = @[caProvider.caStaticRegistration()],
      )
      let caDir = cfg.stateRoot.get / "ca_s"
      createDir(caDir)
      setFilePermissions(caDir, {fpUserRead, fpUserWrite, fpUserExec})
      cfg.authority = Opt.some(AuthorityPolicy(instance: "ca"))
      let caFacts = newSharedFacts(cfg.runtimeInstanceId)
      cfg.facts = caFacts
      var rules: seq[CborValue]
      for (ctl, module) in [("ctl_p", "probe_module"), ("ctl_m", "meter_module")]:
        rules.add(allowAllRcRule(ctl))
        rules.add(
          execRule(
            "allow", ctl, module, @["start", "stop"], hostGroups = Opt.some(@["ui"])
          )
        )
      check caProvider.wireAuthority(
        caDir,
        caProvider.AuthorityWiring(
          runtimeId: cfg.runtimeInstanceId, policy: policyBytes(rules), facts: caFacts
        ),
      ).isOk
      defer:
        caProvider.unwireAuthority(caDir)
        freeSharedFacts(caFacts)
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()
      check e.create(
        ModuleRecord(
          module: AuthorityModule,
          strategy: stDirectStatic,
          binding: AuthorityModule,
          primaryContract: Opt.some(toDigest(caRoots().contract).get),
          stateAssignment: Opt.some("ca_s"),
        ),
        "ca",
      ).isOk
      check e.start("ca").isOk
      check waitUntil(
        proc(): bool =
          e.authorityBound()[0]
      )
      let (_, rcP) = startClient(e, "ctl_p")
      let (_, rcM) = startClient(e, "ctl_m")
      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk
      check e.startedBy(rcP, "p1")
      let pid = e.groupPidForTests("p1")
      check e.updateHostGroup(groupDef("ui")).isOk
      check e.startedBy(rcM, "m1")
      check pid.len > 0 and e.groupPidForTests("m1") == pid
      let renewed = e.answers().filterIt(it.request.present)
      check renewed.len == 1
      check renewed[0].request.consumer == "ctl_p" and
        renewed[0].request.instance == "p1"
      check renewed[0].outcome == azAllow and renewed[0].request.hostGroup == "ui"
      let st = e.hostGroupStatus("ui").tryGet
      check renewed[0].request.groupDefRev == st.definitionRevision
      check st.standingRevision == st.definitionRevision

    test "[LDR-A017] [LDR-A018] [RUN-A013] HG-07: pending-force rule (C3-C5 Runtime retry loop + live direct retained failed record)":
      # Part A (C3-C5 end-to-end Runtime retry loop):
      block:
        let dir = freshDir("hg07a")
        let cfg = baseCfg(dir, groups = @[groupDef("ui")])
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          discard e.close()
          check noHostLeft()

        discard cfg.prepareAt("p1")
        discard cfg.prepareAt("p2")
        check e.create(probeRec("p1"), "p1").isOk
        check e.create(probeRec("p2"), "p2").isOk
        check e.start("p1").isOk
        check e.start("p2").isOk
        let pid = e.groupPidForTests("p1")
        check pid == e.groupPidForTests("p2")

        # Force release p2 while p1 is still live -> Loader records p2 pendingForce
        # and returns failed record; Runtime retains p2 (NOT cleanup-failed!), p1 stays ready!
        check e.forceReleaseForTests("p2").isOk
        sleep(100)
        check e.view("p1").get.state == msReady
        check e.groupPidForTests("p1") == pid
        let v2Mid = e.view("p2").get
        check v2Mid.failure.isNone or v2Mid.failure.get.kind != fkCleanupFailed

        # Now stop p1 normally -> Loader terminates group host on p1's finishRelease
        # and Runtime automatically retries p2's pending force release -> both absent!
        check e.stop("p1").isOk
        check waitUntil(
          proc(): bool =
            not e.cleanupPending("p2") and noHostLeft()
        )
        check e.view("p1").get.state == msUnloaded

      # Part B (direct Realizer unit check: live direct force retains failed record):
      block:
        let dir = freshDir("hg07b")
        var r = newRealizer(dir / "w", Opt.none(string))
        check r.registerDriver(
          StrategyDriver(
            strategy: stHostedDynamic,
            placements: @["process"],
            hostGroups: true,
            forceRelease: true,
          )
        ).isOk
        let stReg = checkStaticRegistration("client", clientTable()).tryGet
        check r.registerStatic(stReg).isOk
        var svc = InitServices(
          runtimeControl: addr rcBinding,
          publish: publishOp,
          publishUserData: addr publishState,
          invocationAccess:
            LogosInvocationAccess(state: addr accessState, current: currentOp),
        )
        let req = RealizeRequest(
          moduleInstance: "d1", descriptor: client().descriptor, services: svc
        )
        let step = r.begin(req).tryGet
        let binding =
          case step.kind
          of skBind:
            let br = runBind(step.spec)
            r.storeBinding(br).tryGet
          of skInit:
            step.binding
          else:
            raiseAssert "unexpected step kind"
        let h = r.prepareInit(req, binding).tryGet
        let fakeCtx = cast[ptr LogosModuleContext](0x1000'u)
        var orphan: ptr LogosModuleContext
        let made = r.completeInit(h, LogosResult(code: 0), fakeCtx, orphan)
        check made.isOk
        let td = r.beginRelease(made.get.id, "d1", force = true).tryGet
        check td.isSome and td.get.pendingFailed.isSome
        let stRec = r.getStatus("d1", Opt.none(string)).tryGet
        check stRec.status == rsFailed

      # Part C (C3-R1 regression): force_release of p2 (and graceful release of
      # p3) MUST NOT SIGKILL the shared GroupHost while peer p1 is executing
      # graceful `_MODULE_destroy` (`x.releasing == true, not x.pendingForce`).
      block:
        let dir = freshDir("hg07c")
        let cfg = baseCfg(dir, groups = @[groupDef("ui")], stopMs = 5000)
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          discard e.close()
          check noHostLeft()

        let p1Dir = cfg.prepareAt("p1", "block-destroy")
        discard cfg.prepareAt("p2")
        discard cfg.prepareAt("p3")
        check e.create(probeRec("p1"), "p1").isOk
        check e.create(probeRec("p2"), "p2").isOk
        check e.create(probeRec("p3"), "p3").isOk
        let (_, rcCtl) = startClient(e, "ctl")
        check e.start("p1").isOk
        check e.start("p2").isOk
        check e.start("p3").isOk
        let pid = e.groupPidForTests("p1")
        check pid == e.groupPidForTests("p2")
        check pid == e.groupPidForTests("p3")

        # Begin graceful stop on p1 via RC (returns `stopping` immediately while
        # p1 blocks inside `_MODULE_destroy` waiting on `p1Dir / "go"`).
        let stopP1 = stopViaRc(rcCtl, "probe_module", "p1")
        check stopP1.code == ecOk
        check waitUntil(
          proc(): bool =
            e.view("p1").get.state == msStopping
        )
        sleep(100)

        # Force release p2 while p1 is gracefully destroying and p3 is ready ->
        # p2 becomes pendingForce, GroupHost stays alive.
        check e.forceReleaseForTests("p2").isOk
        sleep(80)
        check isProcessAlive(parseInt(pid))

        # Stop p3 gracefully -> now ONLY p1 (releasing=true, pendingForce=false)
        # and p2 (pendingForce=true) remain on GroupHost. GroupHost MUST NOT be
        # SIGKILLed while p1 is still in graceful `_MODULE_destroy`!
        check e.stop("p3").isOk
        check e.view("p3").get.state == msUnloaded
        sleep(120)
        check isProcessAlive(parseInt(pid))
        check e.view("p1").get.state == msStopping

        # Unblock p1's graceful `_MODULE_destroy` -> p1 completes cleanly as
        # msUnloaded (NOT msError), then GroupHost terminates and p2's pending
        # force release completes!
        writeFile(p1Dir / "go", "")
        check waitUntil(
          proc(): bool =
            e.view("p1").get.state == msUnloaded and not e.cleanupPending("p2") and
              noHostLeft()
        )
        check e.view("p1").get.failure.isNone

    test "[RUN-A015] [RUN-A011] HG-08: member stopped with authority-revoked when its group no longer admits it; peer keeps running":
      let dir = freshDir("hg08")
      let cfg = baseCfg(dir, groups = @[groupDef("ui")])
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()

      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk
      check e.start("p1").isOk
      check e.start("m1").isOk
      let pid = e.groupPidForTests("p1")
      check pid == e.groupPidForTests("m1")

      # Update group "ui" removing meter_module while keeping probe_module
      check e.updateHostGroup(groupDef("ui", members = @[probeMember()])).isOk

      check waitUntil(
        proc(): bool =
          e.view("m1").get.state == msUnloaded
      )
      let vm = e.view("m1").get
      check vm.failure.isSome and vm.failure.get.kind == fkAuthorityRevoked
      check vm.execution.intent == inRequested

      # Peer p1 stays running in the same shared host!
      check e.view("p1").get.state == msReady
      check e.groupPidForTests("p1") == pid

      # Remove group "ui" altogether -> p1 stops with authority-revoked & host exits
      check e.removeHostGroup("ui").isOk
      check waitUntil(
        proc(): bool =
          e.view("p1").get.state == msUnloaded
      )
      let vp = e.view("p1").get
      check vp.failure.isSome and vp.failure.get.kind == fkAuthorityRevoked
      check vp.execution.intent == inRequested
      check noHostLeft()

    test "[LDR-A006] [RUN-A003] [RUN-A005] HG-09: signer/digest XOR check, wrong digest refused admission, forbidden system/orchestration modules rejected (C3-R3)":
      let dir = freshDir("hg09")
      var wrongDigest: array[32, byte]
      wrongDigest[0] = 0xFF'u8
      let wrongMember =
        HostGroupMember(module: "probe_module", bootstrapDigest: Opt.some(@wrongDigest))
      let cfg = baseCfg(dir, groups = @[groupDef("ui", members = @[wrongMember])])
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()

      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      check e.start("p1").isOk
      check e.groupPidForTests("p1").len == 0

      var fakeSigner = newSeq[byte](48)
      fakeSigner[0] = 0xAA'u8
      let signerOnly =
        HostGroupMember(module: "probe_module", signer: Opt.some(fakeSigner))
      check not groupDef("g", members = @[signerOnly]).admitsMember(
        "probe_module",
        packageBacked = false,
        signerKey = fakeSigner,
        artifactHash = @probeDigest,
      )
      check not groupDef("g", members = @[probeMember()]).admitsMember(
        "probe_module",
        packageBacked = true,
        signerKey = fakeSigner,
        artifactHash = @probeDigest,
      )

      var forbidden = initHashSet[string]()
      forbidden.incl(LoaderModuleName)
      forbidden.incl(AuthorityModule)
      forbidden.incl("orch_mod")
      for badMod in [LoaderModuleName, AuthorityModule, "orch_mod"]:
        let badDef = HostGroupDef(
          name: "bad",
          placement: "process",
          members:
            @[HostGroupMember(module: badMod, bootstrapDigest: Opt.some(@probeDigest))],
        )
        check validateHostGroupDef(
          badDef, NoProfile, true, initHashSet[string](), forbidden
        ).isErr

      check checkCrossGroupUniqueness(
        @[
          groupDef("g1", members = @[probeMember()]),
          groupDef("g2", members = @[probeMember()]),
        ]
      ).isErr

      # [C3-R3] Custom authority / packageManager / orchestration modules are
      # forbidden in openEngine+create and updateHostGroup.
      block:
        let dirC3 = freshDir("hg09_c3r3")
        var cfgC3 =
          baseCfg(dirC3, groups = @[groupDef("ui", members = @[probeMember()])])
        cfgC3.packageManager = Opt.some("pm_custom")
        let eC3 = openEngine(cfgC3).tryGet
        defer:
          eC3.shutdown()
          discard eC3.close()
        # Creating a custom packageManager instance whose module is already in host_groups fails closed
        check eC3.create(probeRec("pm_custom"), "pm_custom").isErr
        # Creating a distinct custom packageManager instance, then trying to add its module via updateHostGroup fails closed
        check eC3.create(meterRec("pm_custom"), "pm_custom").isOk
        let badUpdate =
          eC3.updateHostGroup(groupDef("ui", members = @[probeMember(), meterMember()]))
        check badUpdate.isErr
        check badUpdate.error.code == ecInvalidParams

    test "[LDR-A003] [CAP-A002] HG-10: refusal of every placement other than process (config, CA scope, Loader realize)":
      for badPlace in ["sandbox", "container", ""]:
        let badDef =
          HostGroupDef(name: "g", placement: badPlace, members: @[probeMember()])
        check validateHostGroupDef(
          badDef, NoProfile, true, initHashSet[string](), initHashSet[string]()
        ).isErr

      var meBadPlace = caScopes.LogosNSCapabilityAuthorityModuleExecutionScope(
        runtime: "0b6f2d4e-8a1c-4f3b-9d2e-7c5a1b3e9f40",
        module: "probe_module",
        actions: @[
          caScopes.LogosNSCapabilityAuthorityModuleExecutionScopeActionsLIChoice(
            kind:
              caScopes.LogosNSCapabilityAuthorityModuleExecutionScopeActionsLIChoiceKind.Start
          )
        ],
        modes: Opt.some(
          @[
            caScopes.LogosNSCapabilityAuthorityExecutionMode(
              kind: caScopes.LogosNSCapabilityAuthorityExecutionModeKind.Local_transport
            )
          ]
        ),
        placements: Opt.some(
          @[
            caScopes.LogosNSCapabilityAuthorityHostedPlacement(
              kind: caScopes.LogosNSCapabilityAuthorityHostedPlacementKind.Sandbox
            )
          ]
        ),
        host_groups: Opt.some(@["ui"]),
      )
      check caScopes.checkScope(caScopes.toScope(meBadPlace)).isErr

      var meDirect = meBadPlace
      meDirect.modes = Opt.some(
        @[
          caScopes.LogosNSCapabilityAuthorityExecutionMode(
            kind: caScopes.LogosNSCapabilityAuthorityExecutionModeKind.Direct
          )
        ]
      )
      meDirect.placements =
        Opt.none(seq[caScopes.LogosNSCapabilityAuthorityHostedPlacement])
      check caScopes.checkScope(caScopes.toScope(meDirect)).isErr

      let dir = freshDir("hg10")
      var r = newRealizer(dir / "w", Opt.none(string))
      check r.registerDriver(
        StrategyDriver(
          strategy: stHostedDynamic,
          placements: @["process", "sandbox"],
          hostGroups: true,
          forceRelease: true,
        )
      ).isOk
      let reqSandbox = RealizeRequest(
        moduleInstance: "s1",
        descriptor: probeRec("s1", placement = "sandbox").descriptor,
        hostGroup: Opt.some("ui"),
      )
      let resSandbox = r.begin(reqSandbox)
      check resSandbox.isErr
      check resSandbox.error.code == lecInvalidRequest

      let reqDirect = RealizeRequest(
        moduleInstance: "d1", descriptor: client().descriptor, hostGroup: Opt.some("ui")
      )
      let resDirect = r.begin(reqDirect)
      check resDirect.isErr
      check resDirect.error.code == lecInvalidRequest

    test "[RUN-A008] HG-11: state transfer quiescence (C3-C7) — refused while live, refused if grp-*.lock missing after unclean restart, succeeds after clean host exit for group-only instance":
      let dir = freshDir("hg11")
      let cfg = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
      let e = openEngine(cfg).tryGet
      let rtId = e.runtimeInstanceId
      discard cfg.prepareAt("p1")
      discard cfg.prepareAt("p2")
      writeFile(cfg.stateRoot.get / "p1" / "payload.txt", "hello-group-state")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(probeRec("p2"), "p2").isOk
      check e.create(client(), "orch").isOk
      check e.start("p1").isOk
      check e.start("p2").isOk
      let lockFile = e.groupLockForTests("p1")
      check lockFile.startsWith("grp-") and lockFile.endsWith(".lock")
      check fileExists(groupLockPath(cfg.workDir, lockFile))
      # Made with the instance [IMPL-DECISION G1427], and no host ever took it.
      check fileExists(lockPath(cfg.workDir, "p1")) and lockFree(cfg.workDir, "p1")

      check e.stop("p1").isOk
      check e.view("p1").get.state == msUnloaded
      check e.stop("p2").isOk
      e.shutdown()
      discard e.close()
      check noHostLeft()

      var biOrch = BootstrapInstance(instance: "orch", record: client())
      var biP2 = BootstrapInstance(instance: "p2", record: probeRec("p2"))
      var biP3 = BootstrapInstance(instance: "p3", record: probeRec("p3"))

      # Persist groupLocks = @[lockFile] (simulating unclean restart before pruning)
      var (st, snapOpt) = openStore(cfg.storeDir.get).tryGet
      var snap = snapOpt.get
      for inst in snap.instances.mitems:
        if inst.instance == "p1":
          inst.groupLocks = @[lockFile]
          inst.groupHosted = true
          inst.soloHosted = false
      check st.write(snap).isOk
      st.close()

      # Case A: flock held on grp-*.lock -> transfer MUST be NOT_READY
      let (taken, heldFd) = takeGroupLock(cfg.workDir, lockFile)
      check taken == loTaken
      block:
        var cfgA = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
        cfgA.runtimeInstanceId = rtId
        let eA = openEngine(cfgA).tryGet
        defer:
          eA.shutdown()
          discard eA.close()
        let brA = eA.bootstrap(
          @[biOrch, biP2, biP3],
          "orch",
          @[StateTransfer(source: "p1", target: "p3", mode: tmCopy)],
        )
        check brA.isErr
        check brA.error.code == ecNotReady
      closeLock(heldFd)

      # Case B (C3-C7 missing grp-*.lock after unclean restart): remove grp-*.lock -> MUST be NOT_READY!
      removeFile(groupLockPath(cfg.workDir, lockFile))
      check not fileExists(groupLockPath(cfg.workDir, lockFile))
      block:
        var cfgB = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
        cfgB.runtimeInstanceId = rtId
        let eB = openEngine(cfgB).tryGet
        defer:
          eB.shutdown()
          discard eB.close()
        let brB = eB.bootstrap(
          @[biOrch, biP2, biP3],
          "orch",
          @[StateTransfer(source: "p1", target: "p3", mode: tmCopy)],
        )
        check brB.isErr
        check brB.error.code == ecNotReady

      # Case C (C3-C7 group-only instance after host exited cleanly): lock file exists & is free,
      # NO solo lock file exists -> transfer SUCCEEDS!
      writeFile(groupLockPath(cfg.workDir, lockFile), "")
      removeFile(lockPath(cfg.workDir, "p1"))
      block:
        var cfgC = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
        cfgC.runtimeInstanceId = rtId
        let eC = openEngine(cfgC).tryGet
        defer:
          eC.shutdown()
          discard eC.close()
        let brC = eC.bootstrap(
          @[biOrch, biP2, biP3],
          "orch",
          @[StateTransfer(source: "p1", target: "p3", mode: tmCopy)],
        )
        check brC.isOk
        check readFile(cfgC.stateRoot.get / "p3" / "payload.txt") == "hello-group-state"

    test "[RUN-A008] [IMPL-DECISION G1427] HG-17: a member whose first attempt ended before its group had a host is moved":
      let dir = freshDir("hg17")
      let cfg = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
      var broken = probeRec("p1")
      broken.artifact.localPath = dir / "missing"
      let e = openEngine(cfg).tryGet
      let rtId = e.runtimeInstanceId
      var names: seq[string]
      discard cfg.prepareAt("p1")
      writeFile(cfg.stateRoot.get / "p1" / "payload.txt", "hello-group-state")
      check e.create(broken, "p1").isOk
      check e.create(client(), "orch").isOk
      for attempt in 1 .. 3:
        check e.start("p1").tryGet.state == msError
      e.shutdown()
      discard e.close()
      check noHostLeft()
      block:
        # The store names a lock that no host ever held; its file is there.
        var (st, snap) = openStore(cfg.storeDir.get).tryGet
        st.close()
        let p1 = snap.get.instances.filterIt(it.instance == "p1")[0]
        check p1.groupHosted and not p1.soloHosted and p1.groupLocks.len == 1
        for name in p1.groupLocks:
          check lockExistsAndFree(groupLockPath(cfg.workDir, name))
        names = p1.groupLocks
      block:
        # The next start takes it off the list, which does not grow with the attempts.
        var next = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
        next.runtimeInstanceId = rtId
        let g = openEngine(next).tryGet
        check g.bootstrap(
          @[
            BootstrapInstance(instance: "orch", record: client()),
            BootstrapInstance(instance: "p1", record: broken),
          ],
          "orch",
          @[],
        ).isOk
        proc stored(): seq[string] =
          let text = readFile(cfg.storeDir.get / SnapshotName)
          for x in decodeSnapshot(text.toOpenArrayByte(0, text.high)).tryGet.instances:
            if x.instance == "p1":
              return x.groupLocks

        check stored().len == 0
        check g.start("p1").tryGet.state == msError
        check stored().len == 1 and stored() != names
        # A name whose file is gone stays on it, and the next attempt says so.
        let gone = groupLockPath(cfg.workDir, stored()[0])
        proc told(): int =
          g.diagnostics.countIt(
            "the restart lock file of a host group of p1 is missing: " & gone in it
          )

        check told() == 0
        removeFile(gone)
        check g.start("p1").tryGet.state == msError
        check told() == 1
        check stored().len == 2
        # Once for each loss, however many attempts follow.
        check g.start("p1").tryGet.state == msError
        check told() == 1
        check stored().len == 2 and gone.extractFilename in stored()
        writeFile(gone, "")
        g.shutdown()
        discard g.close()
      var again = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
      again.runtimeInstanceId = rtId
      let f = openEngine(again).tryGet
      let r = f.bootstrap(
        @[
          BootstrapInstance(instance: "orch", record: client()),
          BootstrapInstance(instance: "p3", record: probeRec("p3")),
        ],
        "orch",
        @[StateTransfer(source: "p1", target: "p3", mode: tmCopy)],
      )
      checkpoint(if r.isErr: r.error.message else: "")
      check r.isOk
      check fileExists(cfg.stateRoot.get / "p3" / "payload.txt")
      f.shutdown()
      discard f.close()

    test "[RUN-A008] [IMPL-DECISION G1465] HG-18: a member whose start had not ended when the Runtime did waits for a host that its store does not name":
      let dir = freshDir("hg18")
      let cfg = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
      let e = openEngine(cfg).tryGet
      let rtId = e.runtimeInstanceId
      for m in ["p1", "p2"]:
        discard cfg.prepareAt(m)
        check e.create(probeRec(m), m).isOk
      check e.create(client(), "orch").isOk
      check e.start("p1").tryGet.state == msReady
      let theirs = e.groupLockForTests("p1")
      check e.stop("p1").tryGet.state == msUnloaded
      e.shutdown()
      discard e.close()
      check noHostLeft()

      # As two starts that overlap leave it: p2 joined the host of p1, and its store has
      # the name that its own attempt chose, which no host took.
      let unused = "grp-11111111-1111-4111-8111-111111111111.lock"
      check makeGroupLock(cfg.workDir, unused)
      proc left(state: ModuleState, names: seq[string]) =
        var (st, was) = openStore(cfg.storeDir.get).tryGet
        var snap = was.get
        for inst in snap.instances.mitems:
          if inst.instance == "p2":
            inst.state = state
            inst.failure =
              if state == msError:
                Opt.some(
                  Failure(kind: fkInitializationFailed, reason: "as the test says")
                )
              else:
                Opt.none(Failure)
            inst.groupHosted = true
            inst.soloHosted = false
            inst.groupLocks = names
        check st.write(snap).isOk
        st.close()

      proc opened(transfers: seq[StateTransfer] = @[]): Result[Engine, EngineError] =
        var next = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
        next.runtimeInstanceId = rtId
        let g = openEngine(next).tryGet
        var all = @[
          BootstrapInstance(instance: "orch", record: client()),
          BootstrapInstance(instance: "p1", record: probeRec("p1")),
        ]
        if transfers.len == 0:
          all.add(BootstrapInstance(instance: "p2", record: probeRec("p2")))
        else:
          all.add(BootstrapInstance(instance: "p3", record: probeRec("p3")))
        let r = g.bootstrap(all, "orch", transfers)
        if r.isErr:
          g.shutdown()
          discard g.close()
          return err(r.error)
        ok(g)

      # A name whose file is gone holds nobody, at the opening or later.
      let gone = "grp-22222222-2222-4222-8222-222222222222.lock"
      let file = groupLockPath(cfg.workDir, theirs)
      for (state, names) in [
        (msLoaded, @[unused]),
        (msStopping, @[unused]),
        (msError, @[unused]),
        (msError, @[unused, gone]),
      ]:
        checkpoint($state & " " & $names)
        let (taken, held) = takeGroupLock(cfg.workDir, theirs)
        check taken == loTaken
        left(state, names)
        let moved = opened(@[StateTransfer(source: "p2", target: "p3", mode: tmCopy)])
        check moved.isErr
        if moved.isErr:
          # One file is named at a time, in the order of the list.
          let named = if gone in names: gone else: theirs
          check moved.error.code == ecNotReady and named in moved.error.message
        left(state, names)
        let g = opened().tryGet
        let early = g.start("p2")
        check early.isErr
        if early.isErr:
          check early.error.code == ecNotReady
        check g.diagnostics.anyIt(it.startsWith("p2 waits until") and file in it)
        # A member that was ready or stopped has its host's name: nothing is added.
        check g.start("p1").tryGet.state == msReady
        closeLock(held)
        check waitUntil(
          proc(): bool =
            g.start("p2").isOk
        )
        check g.view("p2").tryGet.state == msReady
        if gone in names:
          check g.diagnostics.anyIt("is missing" in it and gone in it)
        g.shutdown()
        discard g.close()
        check noHostLeft()
        if gone in names:
          # It stays on the list, and p2 cannot be the source of a transfer (G1427).
          let after = opened(@[StateTransfer(source: "p2", target: "p3", mode: tmCopy)])
          check after.isErr
          if after.isErr:
            check after.error.code == ecNotReady and gone in after.error.message

    when defined(posix):
      # On Windows the Runtime's job ends each process of its hosts with it.
      test "[RUN-A008] [IMPL-DECISION G1465] HG-19: the Runtime is killed while a member initializes in a host that another member's start made":
        let dir = freshDir("hg19")
        let cfg = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
        var env = newStringTable(modeCaseSensitive)
        for k, v in envPairs():
          env[k] = v
        env["LCN_HG_RUN"] = dir
        env["LCN_HG_BASE"] = shortBase
        env["LCN_HG_HOST"] = hostProg
        env["LCN_HG_PROBE"] = probeLib
        env["LCN_HG_METER"] = meterLib
        let run = startProcess(getAppFilename(), env = env, options = {poParentStreams})
        defer:
          for pid in hostPids(hostProg):
            discard killProcess(pid)
        check waitUntil(
          proc(): bool =
            fileExists(dir / "runtime-id") and
              fileExists(cfg.stateRoot.get / "p2" / "inits")
        )
        check run.running
        run.kill()
        discard run.waitForExit()
        run.close()

        # The store has p2 in its start, with a name that no host took first.
        var theirs: string
        block:
          var (st, was) = openStore(cfg.storeDir.get).tryGet
          st.close()
          for inst in was.get.instances:
            if inst.instance == "p1":
              check inst.state == msReady and inst.groupLocks.len == 1
              theirs = groupLockPath(cfg.workDir, inst.groupLocks[0])
            elif inst.instance == "p2":
              # [IMPL-DECISION G1525] And behind it the name of the host that it is in.
              check inst.state == msLoaded and inst.groupLocks.len == 2
              let unused = groupLockPath(cfg.workDir, inst.groupLocks[0])
              check unused != theirs and lockExistsAndFree(unused)
              if inst.groupLocks.len == 2:
                check groupLockPath(cfg.workDir, inst.groupLocks[1]) == theirs
        check fileExists(theirs) and not lockExistsAndFree(theirs)
        discard cfg.prepareAt("p1")
        discard cfg.prepareAt("p2")

        proc opened(transfers: seq[StateTransfer] = @[]): Result[Engine, EngineError] =
          var next = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
          next.runtimeInstanceId = readFile(dir / "runtime-id")
          let g = openEngine(next).tryGet
          let last = if transfers.len > 0: "p3" else: "p2"
          let r = g.bootstrap(
            @[
              BootstrapInstance(instance: "orch", record: client()),
              BootstrapInstance(instance: "p1", record: probeRec("p1")),
              BootstrapInstance(instance: last, record: probeRec(last)),
            ],
            "orch",
            transfers,
          )
          if r.isErr:
            g.shutdown()
            discard g.close()
            return err(r.error)
          ok(g)

        let move = @[StateTransfer(source: "p2", target: "p3", mode: tmCopy)]
        let early = opened(move)
        check early.isErr
        if early.isErr:
          check early.error.code == ecNotReady
          check theirs in early.error.message
        block:
          let g = opened().tryGet
          for m in ["p1", "p2"]:
            let r = g.start(m)
            check r.isErr
            if r.isErr:
              check r.error.code == ecNotReady
            check g.diagnostics.anyIt(
              it.startsWith(m & " waits until") and theirs in it
            )
          for pid in hostPids(hostProg):
            check killProcess(pid)
          for member in ["p1", "p2"]:
            let m = member
            check waitUntil(
              proc(): bool =
                g.start(m).isOk
            )
            check g.view(m).tryGet.state == msReady
            check g.stop(m).tryGet.state == msUnloaded
          g.shutdown()
          discard g.close()
        let g = opened(move).tryGet
        check readFile(cfg.stateRoot.get / "p3" / "payload.txt") == "hello-group-state"
        g.shutdown()
        discard g.close()

    # [IMPL-DECISION G1525] The name of the host that a member joined -------------------

    proc storedLocks(cfg: EngineConfig, instance: string): seq[string] =
      let text = readFile(cfg.storeDir.get / SnapshotName)
      let snap = decodeSnapshot(text.toOpenArrayByte(0, text.high)).tryGet
      for inst in snap.instances:
        if inst.instance == instance:
          return inst.groupLocks

    proc heldBeside(e: Engine, s: var Starting, t: var Thread[ptr Starting]): string =
      ## p2's start has stored a name of its own and waits, and p1 is ready in a host that
      ## its own start made, whose lock this is. `p1Ready` lets p2 go on into that host.
      p2Came.store(false)
      p1Ready.store(false)
      asks.store(0)
      mayAsk.store(true)
      setJoinGateForTests(overlap)
      setLockGateForTests(asking)
      s.inBackground(t, e, "p2")
      check waitUntil(
        proc(): bool =
          p2Came.load
      )
      check e.start("p1").tryGet.state == msReady
      e.groupLockForTests("p1")

    proc goesOn(s: var Starting, t: Thread[ptr Starting]): int =
      ## p2's start goes on to its end, and its answer.
      p1Ready.store(true)
      joinThread(t)
      setJoinGateForTests(nil)
      setLockGateForTests(nil)
      s.code.load

    proc twoOfUi(dir: string): tuple[cfg: EngineConfig, e: Engine] =
      result.cfg = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
      result.e = openEngine(result.cfg).tryGet
      for m in ["p1", "p2"]:
        discard result.cfg.prepareAt(m)
        check result.e.create(probeRec(m), m).isOk

    test "[RUN-A008] [IMPL-DECISION G1525] HG-44: a member whose initialization fails in a host that another start made: the store has that host's name, and the member's state is not moved while the host may run":
      let dir = freshDir("hg44")
      let (cfg, e) = twoOfUi(dir)
      let rtId = e.runtimeInstanceId
      check e.create(client(), "orch").isOk
      discard cfg.prepareAt("p2", "fail-init")
      writeFile(cfg.stateRoot.get / "p2" / "payload.txt", "hello-group-state")
      var s: Starting
      var t: Thread[ptr Starting]
      let theirs = e.heldBeside(s, t)
      check theirs notin cfg.storedLocks("p2")
      check s.goesOn(t) == ord(ecOk)
      check asks.load == 1
      check e.view("p2").get.state == msError
      check readLinesSafe(cfg.stateRoot.get / "p2" / "inits").len > 0
      check theirs in cfg.storedLocks("p2")
      # Stopped, it is no member any more that waits for every group's host (G1465).
      check e.stop("p2").isOk
      check theirs in cfg.storedLocks("p2")
      check e.view("p1").get.state == msReady
      e.shutdown()
      discard e.close()
      check noHostLeft()

      for isHeld in [true, false]: # as if the Runtime had ended and the host had not
        checkpoint "held: " & $isHeld
        var fd = InvalidHostLock
        if isHeld:
          let (taken, got) = takeGroupLock(cfg.workDir, theirs)
          check taken == loTaken
          fd = got
        var again = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
        again.runtimeInstanceId = rtId
        let f = openEngine(again).tryGet
        let moved = f.bootstrap(
          @[
            BootstrapInstance(instance: "orch", record: client()),
            BootstrapInstance(instance: "p1", record: probeRec("p1")),
            BootstrapInstance(instance: "p3", record: probeRec("p3")),
          ],
          "orch",
          @[StateTransfer(source: "p2", target: "p3", mode: tmCopy)],
        )
        check moved.isErr == isHeld
        if moved.isErr:
          check moved.error.code == ecNotReady
          check groupLockPath(cfg.workDir, theirs) in moved.error.message
        else:
          check readFile(cfg.stateRoot.get / "p3" / "payload.txt") == "hello-group-state"
        f.shutdown()
        discard f.close()
        closeLock(fd)

    test "[RUN-A008] [RUN-0358] [IMPL-DECISION G1525] HG-45: the name of the joined host cannot be stored: the member is not initialized and its start fails, the others go on, and it can start again":
      let dir = freshDir("hg45")
      let (cfg, e) = twoOfUi(dir)
      var s: Starting
      var t: Thread[ptr Starting]
      let theirs = e.heldBeside(s, t)
      let pid = e.groupPidForTests("p1")
      refuseWritesForTests(true)
      check s.goesOn(t) != ord(ecOk)
      refuseWritesForTests(false)
      # Nothing that is not stored is shown, the failure neither.
      check waitUntil(
        proc(): bool =
          e.diagnostics.anyIt("the execution state is persisted again" in it)
      )
      let v = e.view("p2").get
      checkpoint $v.state & " " & $v.failure
      check v.state == msError and v.failure.isSome
      if v.failure.isSome:
        check "could not store which Module Host it joined" in v.failure.get.reason
      check readLinesSafe(cfg.stateRoot.get / "p2" / "inits").len == 0
      check e.view("p1").get.state == msReady
      # Not kept in memory either: p2 left that host without an initialization.
      check theirs notin cfg.storedLocks("p2")
      check e.start("p2").tryGet.state == msReady
      check e.groupPidForTests("p2") == pid
      check theirs in cfg.storedLocks("p2")
      e.shutdown()
      discard e.close()
      check noHostLeft()

    test "[RUN-A008] [LDR-0086] [IMPL-DECISION G1525] HG-46: a stop, or the Runtime's shutdown, while a start waits for the name of its host to be stored":
      type Way = enum
        stopFirst
        askedFirst
        shutdownFirst

      proc stopP2(e: Engine) {.thread.} =
        discard e.stop("p2")

      proc endsAll(e: Engine) {.thread.} =
        e.shutdown()

      for way in Way:
        checkpoint $way
        let (cfg, e) = twoOfUi(freshDir("hg46-" & $way))
        var s: Starting
        var t: Thread[ptr Starting]
        discard e.heldBeside(s, t)
        mayAsk.store(false)
        p1Ready.store(true)
        check waitUntil(
          proc(): bool =
            asks.load == 1
        )
        # The start needs the Runtime's thread for its answer, so the engine stays.
        check e.tryClose().isErr
        e.holdPassForTests()
        var other: Thread[Engine]

        proc posted(n: int) =
          check waitUntil(
            proc(): bool =
              e.postedForTests >= n
          )

        if way == askedFirst:
          mayAsk.store(true)
          posted(1)
          createThread(other, stopP2, e)
        else:
          createThread(other, (if way == stopFirst: stopP2 else: endsAll), e)
          posted(1)
          mayAsk.store(true)
        posted(2)
        e.endPassForTests()
        # As for any start that a stop ends: the instance as it is then.
        check s.goesOn(t) == ord(ecOk)
        joinThread(other)
        let v = e.view("p2").get
        checkpoint $v.state & " " & $v.failure
        check v.state == msUnloaded and v.failure.isNone
        if way != askedFirst:
          check readLinesSafe(cfg.stateRoot.get / "p2" / "inits").len == 0
        if way != shutdownFirst:
          check e.view("p1").get.state == msReady
          e.shutdown()
        check e.close()
        check noHostLeft()

    test "[IMPL-DECISION G1525] HG-47: a member that joins the host its own start found asks for nothing, and no start writes more files than before":
      let (cfg, e) = twoOfUi(freshDir("hg47"))
      setLockGateForTests(asking)
      asks.store(0)
      mayAsk.store(true)
      check e.start("p1").isOk
      var writes = writesForTests()
      check e.start("p2").isOk
      let usual = writesForTests() - writes
      check asks.load == 0
      check cfg.storedLocks("p2") == @[e.groupLockForTests("p1")]
      check e.stop("p2").isOk
      check e.stop("p1").isOk
      check noHostLeft()

      # Into the host of another start: one write more, as at the end of a start before.
      var s: Starting
      var t: Thread[ptr Starting]
      writes = writesForTests()
      discard e.heldBeside(s, t)
      let before = writesForTests() - writes # of p1's start and the first part of p2's
      check s.goesOn(t) == ord(ecOk)
      check asks.load == 1
      let all = writesForTests() - writes
      checkpoint "usual " & $usual & ", before " & $before & ", all " & $all
      check all <= 2 * usual + 1
      e.shutdown()
      discard e.close()
      check noHostLeft()

    test "[RUN-A008] [IMPL-DECISION G1430] HG-16: a member that was retired while its group ran on is not moved before the host ended":
      let dir = freshDir("hg16")
      let cfg = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
      let e = openEngine(cfg).tryGet
      let rtId = e.runtimeInstanceId
      discard cfg.prepareAt("p1")
      discard cfg.prepareAt("p2")
      writeFile(cfg.stateRoot.get / "p1" / "payload.txt", "hello-group-state")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(probeRec("p2"), "p2").isOk
      check e.create(client(), "orch").isOk
      let (_, rc) = startClient(e, "ctl")
      check e.start("p1").isOk
      check e.start("p2").isOk
      let lockFile = e.groupLockForTests("p1")
      check e.stop("p1").isOk
      check e.view("p2").get.state == msReady
      # An app is removed while the others of its group run: allowed as before.
      let r = rcCall(
        rc,
        "retire_module",
        encode(
          LogosNSRuntimeControlRetireModuleRequest(
            target: LogosNSRuntimeModuleInstanceAddress(
              runtime_instance_id: rtId, module_instance_id: "p1"
            ),
            expected_execution_revision: e.view("p1").get.execution.revision,
          )
        ).tryGet,
      )
      check r.code == ecOk
      block:
        let text = readFile(cfg.storeDir.get / SnapshotName)
        let snap = decodeSnapshot(text.toOpenArrayByte(0, text.high)).tryGet
        check snap.retired.filterIt(it.instance == "p1").mapIt(it.hostLocks) ==
          @[@[lockFile]]
      e.shutdown()
      discard e.close()
      check noHostLeft()

      let path = groupLockPath(cfg.workDir, lockFile)
      for way in ["held", "missing", "free"]:
        checkpoint(way)
        var fd = InvalidHostLock
        case way
        of "held": # as after an unclean end of this Runtime, with p2 running on
          let (taken, got) = takeGroupLock(cfg.workDir, lockFile)
          check taken == loTaken
          fd = got
        of "missing":
          removeFile(path)
        else:
          writeFile(path, "")
        var again = baseCfg(dir, groups = @[groupDef("ui")], withStore = true)
        again.runtimeInstanceId = rtId
        let f = openEngine(again).tryGet
        let moved = f.bootstrap(
          @[
            BootstrapInstance(instance: "orch", record: client()),
            BootstrapInstance(instance: "p2", record: probeRec("p2")),
            BootstrapInstance(instance: "p3", record: probeRec("p3")),
          ],
          "orch",
          @[StateTransfer(source: "p1", target: "p3", mode: tmCopy)],
        )
        if way == "free":
          check moved.isOk
          check readFile(cfg.stateRoot.get / "p3" / "payload.txt") == "hello-group-state"
        else:
          check moved.isErr and moved.error.code == ecNotReady
          if moved.isErr:
            check path in moved.error.message
        f.shutdown()
        discard f.close()
        closeLock(fd)

    proc startedInOnePass(e: Engine, ids: openArray[string]) =
      ## One pass of the Runtime thread takes all the starts.
      var s = newSeq[Starting](ids.len)
      var t = newSeq[Thread[ptr Starting]](ids.len)
      e.holdPassForTests()
      for i, id in ids:
        s[i].inBackground(t[i], e, id)
      let n = ids.len
      check waitUntil(
        proc(): bool =
          e.postedForTests >= n
      )
      e.endPassForTests()
      for i in 0 .. ids.high:
        joinThread(t[i])
        check s[i].code.load == ord(ecOk)

    test "[RUN-1196] [IMPL-DECISION G1431] HG-34: modules in Module Hosts of their own that start in one pass: the store names each host's owner before its realization is requested":
      let dir = freshDir("hg34")
      let cfg = baseCfg(dir, withStore = true)
      let e = openEngine(cfg).tryGet
      defer:
        setFlushDelayForTests(0)
        e.shutdown()
        discard e.close()
        check noHostLeft()
      let ids = ["p1", "p2", "m1"]
      for id in ids:
        discard cfg.prepareAt(id)
        check e.create((if id == "m1": meterRec(id) else: probeRec(id)), id).isOk
      setFlushDelayForTests(5)
      let (owned, writes) = (e.ownedForTests, writesForTests())
      e.startedInOnePass(ids)
      check e.ownedForTests == owned + ids.len
      # Before, each start made four: the intent, the attempt, the host's lock, `ready`.
      check writesForTests() - writes < 3 * ids.len
      let text = readFile(cfg.storeDir.get / SnapshotName)
      let snap = decodeSnapshot(text.toOpenArrayByte(0, text.high)).tryGet
      for id in ids:
        check snap.instances.countIt(
          it.instance == id and it.state == msReady and it.soloHosted
        ) == 1

    test "[RUN-A014] [CAP-0260] [CAP-0342] [IMPL-DECISION G1431] HG-38: a member's yes that expires while the start waits for the end of the pass is not used: all are asked again":
      let (cfg, e) = scripted(
        freshDir("hg38"),
        @[groupDef("ui", members = @[probeMember()])],
        withStore = true,
      )
      defer:
        release()
        e.shutdown()
        discard e.close()
        check noHostLeft()
      let (_, rcP) = startClient(e, "ctl_p")
      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk
      check e.startedBy(rcP, "p1")
      let pid = e.groupPidForTests("p1")
      check e.updateHostGroup(groupDef("ui")).isOk
      hanging.store(0)
      hold()
      setScript(
        Rule(what: "execute", consumer: "ctl_p", verdict: vHang, validMs: 60_000)
      )
      proc asked(): int =
        e.answers().countIt(it.request.present and it.outcome == azAllow)

      let before = asked()
      var s: Starting
      var t: Thread[ptr Starting]
      s.inBackground(t, e, "m1")
      check waitUntil(
        proc(): bool =
          hanging.load == 1
      )
      e.holdPassForTests()
      check waitUntil(
        proc(): bool =
          e.postedForTests == 0
      )
      # After the answer was judged as it came, and before the start's turn.
      e.atTurnsForTests(
        proc() =
          {.cast(gcsafe).}:
            groupClock.advance(61_000)
      )
      release()
      check waitUntil(
        proc(): bool =
          e.postedForTests >= 2
      )
      e.endPassForTests()
      joinThread(t)
      check s.code.load == ord(ecOk)
      check asked() == before + 2
      for id in ["p1", "m1"]:
        check e.view(id).get.state == msReady
        check e.groupPidForTests(id) == pid

    test "[RUN-A007] [RUN-1196] [IMPL-DECISION G1431] HG-33: members of one group that start and stop while state writes are slow: each start is judged by the members before it":
      let (cfg, e) = scripted(freshDir("hg33"), @[groupDef("ui")], withStore = true)
      defer:
        setFlushDelayForTests(0)
        release()
        e.shutdown()
        discard e.close()
        check noHostLeft()
      discard cfg.prepareAt("p1")
      check e.create(probeRec("p1"), "p1").isOk
      for m in ["m1", "m2"]:
        check e.create(meterRec(m), m).isOk
      let ids = ["p1", "m1", "m2"]
      setFlushDelayForTests(5)
      let owned = e.ownedForTests
      e.startedInOnePass(ids)
      check e.ownedForTests == owned + ids.len
      let pid = e.groupPidForTests("p1")
      check pid.len > 0
      for id in ids:
        check e.view(id).get.state == msReady
        check e.groupPidForTests(id) == pid
      # At random: what is stopped and started again meets changes that are being written.
      type Player = tuple[e: Engine, seed: int]
      var players: array[4, Thread[Player]]
      proc play(p: Player) {.thread.} =
        var rng = initRand(p.seed)
        for _ in 1 .. 12:
          let id = ["p1", "m1", "m2"][rng.rand(2)]
          if rng.rand(1) == 0:
            discard p.e.start(id)
          else:
            discard p.e.stop(id)

      for i, t in players.mpairs:
        createThread(t, play, (e, 1431 + i))
      joinThreads(players)
      setFlushDelayForTests(0)
      for id in ids:
        check e.stop(id).get.state == msUnloaded
      for id in ids:
        check e.start(id).get.state == msReady
      check e.groupPidForTests("m1") == e.groupPidForTests("p1")
      check e.groupPidForTests("m2") == e.groupPidForTests("p1")

    test "[LDR-A020] HG-12: join racing the last member's release / host end succeeds cleanly":
      let dir = freshDir("hg12")
      let cfg = baseCfg(dir, groups = @[groupDef("ui")])
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()

      discard cfg.prepareAt("p1")
      discard cfg.prepareAt("p2")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(probeRec("p2"), "p2").isOk

      type RaceArg = object
        eng: Engine
        inst: string
        ok: bool

      proc startWorker(arg: ptr RaceArg) {.thread.} =
        arg.ok = arg.eng.start(arg.inst).isOk

      proc stopWorker(arg: ptr RaceArg) {.thread.} =
        arg.ok = arg.eng.stop(arg.inst).isOk

      for round in 1 .. 4:
        check e.start("p1").isOk
        var aStop = RaceArg(eng: e, inst: "p1")
        var aStart = RaceArg(eng: e, inst: "p2")
        var t1, t2: Thread[ptr RaceArg]
        createThread(t1, stopWorker, addr aStop)
        createThread(t2, startWorker, addr aStart)
        joinThread(t1)
        joinThread(t2)
        check aStop.ok
        check aStart.ok
        check e.view("p2").get.state == msReady
        check e.stop("p2").isOk
        check noHostLeft()

    test "[LDR-A010] [LDR-A011] [RUN-A004] [RUN-A009] [RUN-A010] HG-13: group controls snapshot, permission narrowing stops member, and A1 (Q-E Option 1) clean-start fail-closed on old CA root":
      # Part A: group controls + permission narrowing / widening
      block:
        let dir = freshDir("hg13a")
        let q50 = PermissionSetting(permission: Quota, constraints: quota(50'u64))
        let q10 = PermissionSetting(permission: Quota, constraints: quota(10'u64))
        let q25 = PermissionSetting(permission: Quota, constraints: quota(25'u64))
        let q80 = PermissionSetting(permission: Quota, constraints: quota(80'u64))
        let q100 = PermissionSetting(permission: Quota, constraints: quota(100'u64))
        let grp = groupDef(
          "ui",
          members = @[probeMember(), meterMember()],
          controls = @[q50, ambientSetting()],
        )
        let cfg = baseCfg(
          dir,
          groups = @[grp],
          profile = ProfileSource(testProfile),
          initial = @[
            InitialSettings(
              module: "probe_module",
              instance: "p1",
              permissions: @[q100, ambientSetting()],
            ),
            InitialSettings(
              module: "probe_module",
              instance: "p_low",
              permissions: @[q10, ambientSetting()],
            ),
            InitialSettings(
              module: "meter_module",
              instance: "m1",
              permissions: @[q50, ambientSetting()],
            ),
            InitialSettings(
              module: "client_module", instance: "ctl", permissions: @[ambientSetting()]
            ),
          ],
        )
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          discard e.close()
          check noHostLeft()

        let p1Dir = cfg.prepareAt("p1", "rc get_execution_permissions a0")
        discard cfg.prepareAt("p_low")
        check e.create(probeRec("p1"), "p1").isOk
        check e.create(probeRec("p_low"), "p_low").isOk
        check e.create(meterRec("m1"), "m1").isOk
        let (_, rcCtl) = startClient(e, "ctl")
        let rtId = e.runtimeInstanceId

        # p_low has saved [Quota(10), HostAmbient] which does not cover group controls [Quota(50), HostAmbient] -> refused!
        let lowStart = e.start("p_low")
        check lowStart.isErr
        check lowStart.error.code == ecNotAuthorised
        check e.view("p_low").get.failure.isSome
        check e.view("p_low").get.failure.get.kind == fkPermissionEnforcementFailed

        # p1 (saved [Quota(100), HostAmbient]) and m1 (saved [Quota(50), HostAmbient]) join group "ui"
        check e.start("p1").isOk
        check e.start("m1").isOk
        let pid = e.groupPidForTests("p1")
        check pid == e.groupPidForTests("m1")

        # p1's get_execution_permissions sees ONLY G.controls ([Quota(50), HostAmbient]), NOT Quota(100)!
        let rcLines = readLinesSafe(p1Dir / "rc")
        check rcLines.len > 0
        # Decode the CBOR response payload from `probe_impl`'s rc line (`0 <hex>`)
        let parts = rcLines[0].splitWhitespace
        check parts.len >= 2 and parts[0] == "0"
        let respBytes = parseHexStr(parts[1]).mapIt(byte(it))
        let permResp =
          LogosNSRuntimeControlGetExecutionPermissionsResponse.decode(respBytes).tryGet
        check permResp.kind ==
          LogosNSRuntimeControlGetExecutionPermissionsResponseKind.Available
        let installedPerms = permResp.arm_Available.permissions
        check installedPerms.len == 2
        check installedPerms[0].permission == Quota
        check installedPerms[0].constraints == quota(50'u64)

        # Updating p1's saved settings to [Quota(80), HostAmbient] (still covers G.controls 50) -> saApplied, p1 stays ready
        let uKeep =
          updatePermsViaRc(rcCtl, rtId, "p1", 1'u64, @[q80, ambientSetting()]).tryGet
        check uKeep.kind ==
          LogosNSRuntimeControlUpdatePermissionSettingsResponseKind.Map_state_target
        check uKeep.arm_Map_state_target.state.application.kind ==
          LogosNSRuntimeControlPermissionSettingsStateApplicationChoiceKind.Applied
        check e.view("p1").get.state == msReady

        # Narrowing p1's saved settings below G.controls ([Quota(25), HostAmbient]) -> stops ONLY p1; m1 stays ready!
        let uNarrow =
          updatePermsViaRc(rcCtl, rtId, "p1", 2'u64, @[q25, ambientSetting()]).tryGet
        check uNarrow.kind ==
          LogosNSRuntimeControlUpdatePermissionSettingsResponseKind.Map_state_target
        check waitUntil(
          proc(): bool =
            e.view("p1").get.state == msUnloaded
        )
        check e.view("m1").get.state == msReady
        check e.groupPidForTests("m1") == pid

      # Part B (A1 / Q-E Option 1): clean-start fail-closed on a pre-amendment CA meta.cbor
      block:
        let dir = freshDir("hg13b")
        let caDir = dir / "ca_old"
        createDir(caDir)
        setFilePermissions(caDir, {fpUserRead, fpUserWrite, fpUserExec})
        when defined(windows):
          var errBuf: array[256, char]
          check winProtectPath(cstring(caDir), 1'i32, addr errBuf[0], cint(errBuf.len)) ==
            0
        let rtId = "0b6f2d4e-8a1c-4f3b-9d2e-7c5a1b3e9f40"
        let pBytes = policyBytes(@[allowAllRcRule("ctl")])
        var bh: Blake3Hasher
        bh.init()
        bh.update(pBytes)
        let pd = bh.finish()
        let oldRoot = newSeq[byte](32)
        var meta = caState.LcnAsMeta(
          runtime_instance_id: rtId,
          contract: oldRoot,
          policy: caState.LcnAsPolicy(digest: @pd, revision: 1'u64, changed_at: 1'u64),
          audit_floor: 0'u64,
          policy_records: @[],
        )
        writeFile(caDir / "meta.cbor", caState.encode(meta).tryGet)
        when defined(windows):
          var fErrBuf: array[256, char]
          check winProtectPath(
            cstring(caDir / "meta.cbor"), 0'i32, addr fErrBuf[0], cint(fErrBuf.len)
          ) == 0
        let opened = caCore.openAuthority(
          caCore.AuthorityConfig(stateDir: caDir, runtimeId: rtId, policy: pBytes)
        )
        check opened.isErr
        check "contract" in opened.error.toLowerAscii or
          "root" in opened.error.toLowerAscii

      # Part C (C3-R3): omitted `controls` under a selected profile defaults to
      # `prof.minimumFor("process")` via `openEngine` (normalized `validatedGroups`
      # retained on EngineConfig, never discarded as `@[]`).
      block:
        let dir = freshDir("hg13c")
        let grpDefaultControls =
          groupDef("ui", members = @[probeMember()], controls = @[])
        let cfg = baseCfg(
          dir,
          groups = @[grpDefaultControls],
          profile = ProfileSource(testProfile),
          initial = @[
            InitialSettings(
              module: "probe_module", instance: "p1", permissions: @[ambientSetting()]
            )
          ],
        )
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          discard e.close()
          check noHostLeft()
        let p1Dir = cfg.prepareAt("p1", "rc get_execution_permissions a0")
        check e.create(probeRec("p1"), "p1").isOk
        check e.start("p1").isOk
        let rcLines = readLinesSafe(p1Dir / "rc")
        check rcLines.len > 0
        let parts = rcLines[0].splitWhitespace
        check parts.len >= 2 and parts[0] == "0"
        let respBytes = parseHexStr(parts[1]).mapIt(byte(it))
        let permResp =
          LogosNSRuntimeControlGetExecutionPermissionsResponse.decode(respBytes).tryGet
        check permResp.kind ==
          LogosNSRuntimeControlGetExecutionPermissionsResponseKind.Available
        check permResp.arm_Available.permissions.len == 1
        check permResp.arm_Available.permissions[0].permission == HostAmbient

    test "[IMPL-DECISION G1301] [IMPL-DECISION G1248] HG-14: C3-R4 multi-cycle thread reaping churn + G1248 hostGroupStatus/managedInstances/setHostGroupHook/forceStopHostGroup (D2-C2, D2-C4)":
      # Part A (C3-R4): 10 open/close member churn cycles inside one long-lived GroupHost
      block:
        let dir = freshDir("hg14a")
        let cfg = baseCfg(dir, groups = @[groupDef("ui")])
        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          discard e.close()
          check noHostLeft()
        discard cfg.prepareAt("p_anchor")
        discard cfg.prepareAt("p_churn")
        check e.create(probeRec("p_anchor"), "p_anchor").isOk
        check e.create(probeRec("p_churn"), "p_churn").isOk
        check e.start("p_anchor").isOk
        let anchorPid = e.groupPidForTests("p_anchor")
        check anchorPid.len > 0
        for _ in 0 ..< 10:
          check e.start("p_churn").isOk
          check e.groupPidForTests("p_churn") == anchorPid
          check e.stop("p_churn").isOk
          check e.view("p_churn").get.state == msUnloaded
        check e.view("p_anchor").get.state == msReady
        check e.groupPidForTests("p_anchor") == anchorPid
        check e.stop("p_anchor").isOk
        check noHostLeft()

      # Part B (G1248 + D2-C2 + D2-C4): hostGroupStatus, managedInstances
      # disambiguating solo-fallback, setHostGroupHook, and forceStopHostGroup
      # ending every live/stopping member cleanly in msUnloaded (NEVER msError).
      block:
        type HookLog = object
          lock: Lock
          cond: Cond
          hostEndedCount: int
          lastUnexpected: bool
          lastGroup: array[64, char]
          lastGroupLen: int
          memberFailedCount: int

        let hlog = createShared(HookLog)
        initLock(hlog.lock)
        initCond(hlog.cond)
        defer:
          deinitCond(hlog.cond)
          deinitLock(hlog.lock)
          freeShared(hlog)

        proc onGrpEvt(
            userData: pointer,
            kind: HostGroupEventKind,
            groupName: string,
            generation: uint64,
            unexpected: bool,
        ) {.nimcall, gcsafe, raises: [].} =
          let l = cast[ptr HookLog](userData)
          withLock l.lock:
            case kind
            of hgeHostEnded:
              inc l.hostEndedCount
              l.lastUnexpected = unexpected
              l.lastGroupLen = min(groupName.len, l.lastGroup.len)
              for i in 0 ..< l.lastGroupLen:
                l.lastGroup[i] = groupName[i]
              broadcast(l.cond)
            of hgeMemberFailed:
              inc l.memberFailedCount

        let pBytes = policyBytes(
          @[
            allowAllRcRule("ctl_grp"),
            allowAllRcRule("ctl_solo"),
            execRule(
              "allow",
              "ctl_grp",
              "probe_module",
              @["start", "stop"],
              hostGroups = Opt.some(@["ui"]),
            ),
            execRule("allow", "ctl_solo", "probe_module", @["start", "stop"]),
          ]
        )
        let dir = freshDir("hg14b")
        var cfg = baseCfg(
          dir,
          groups =
            @[groupDef("ui", members = @[probeMember()], allowSoloFallback = true)],
          extraStatics = @[caProvider.caStaticRegistration()],
          stopMs = 5000,
        )
        let caStateDir = cfg.stateRoot.get / "ca_s"
        createDir(caStateDir)
        setFilePermissions(caStateDir, {fpUserRead, fpUserWrite, fpUserExec})
        cfg.authority = Opt.some(AuthorityPolicy(instance: "ca"))
        let caFacts = newSharedFacts(cfg.runtimeInstanceId)
        cfg.facts = caFacts
        check caProvider.wireAuthority(
          caStateDir,
          caProvider.AuthorityWiring(
            runtimeId: cfg.runtimeInstanceId, policy: pBytes, facts: caFacts
          ),
        ).isOk
        defer:
          caProvider.unwireAuthority(caStateDir)
          freeSharedFacts(caFacts)

        let e = openEngine(cfg).tryGet
        defer:
          e.shutdown()
          discard e.close()
          check noHostLeft()
        check e.setHostGroupHook(onGrpEvt, hlog).isOk

        discard cfg.prepareAt("p_grp1")
        discard cfg.prepareAt("p_grp2", "block-destroy")
        discard cfg.prepareAt("p_solo")
        let caModRec = ModuleRecord(
          module: AuthorityModule,
          strategy: stDirectStatic,
          binding: AuthorityModule,
          primaryContract: Opt.some(toDigest(caRoots().contract).get),
          stateAssignment: Opt.some("ca_s"),
        )
        check e.create(caModRec, "ca").isOk
        check e.start("ca").isOk
        check waitUntil(
          proc(): bool =
            e.authorityBound()[0]
        )
        check e.create(probeRec("p_grp1"), "p_grp1").isOk
        check e.create(probeRec("p_grp2"), "p_grp2").isOk
        check e.create(probeRec("p_solo"), "p_solo").isOk
        let (_, rcGrp) = startClient(e, "ctl_grp")
        let (_, rcSolo) = startClient(e, "ctl_solo")

        # Start p_grp1 and p_grp2 in group "ui"; start p_solo via allow_solo_fallback
        check startViaRc(rcGrp, "probe_module", "p_grp1").code == ecOk
        check waitUntil(
          proc(): bool =
            e.view("p_grp1").get.state == msReady
        )
        check startViaRc(rcGrp, "probe_module", "p_grp2").code == ecOk
        check waitUntil(
          proc(): bool =
            e.view("p_grp2").get.state == msReady
        )
        check startViaRc(rcSolo, "probe_module", "p_solo").code == ecOk
        check waitUntil(
          proc(): bool =
            e.view("p_solo").get.state == msReady
        )
        check e.groupPidForTests("p_grp1").len > 0
        check e.groupPidForTests("p_grp1") == e.groupPidForTests("p_grp2")
        check e.groupPidForTests("p_solo").len == 0

        # G1248 + D2-C4: hostGroupStatus reports live members AND exact managedInstances
        # (including p_grp1 & p_grp2, EXCLUDING solo-fallback p_solo of the same module!)
        let st1 = e.hostGroupStatus("ui").tryGet
        check st1.hostAlive
        check st1.hostPid > 0
        check st1.hostGeneration > 0
        check st1.members.len == 2
        check st1.managedInstances == @["p_grp1", "p_grp2"]
        check "p_solo" notin st1.managedInstances

        # Begin graceful stop on p_grp2 (hangs in block-destroy), while p_grp1 stays running;
        # then invoke forceStopHostGroup("ui") (D2-C2): BOTH p_grp1 AND p_grp2 MUST finish
        # cleanly in msUnloaded with inStopped and NO failure (NEVER msError!), and
        # hgeHostEnded fires once with unexpected == false.
        check stopViaRc(rcGrp, "probe_module", "p_grp2").code == ecOk
        check waitUntil(
          proc(): bool =
            e.view("p_grp2").get.state == msStopping
        )
        sleep(80)
        let forced = e.forceStopHostGroup("ui").tryGet
        check forced
        check e.view("p_grp1").get.state == msUnloaded
        check e.view("p_grp1").get.execution.intent == inStopped
        check e.view("p_grp1").get.failure.isNone
        check e.view("p_grp2").get.state == msUnloaded
        check e.view("p_grp2").get.execution.intent == inStopped
        check e.view("p_grp2").get.failure.isNone
        # Solo peer was untouched
        check e.view("p_solo").get.state == msReady
        check e.hostGroupStatus("ui").tryGet.hostAlive == false
        # Calling forceStopHostGroup again when already ended returns ok(false)
        check e.forceStopHostGroup("ui").tryGet == false
        var ends1 = 0
        var unexp1 = true
        withLock hlog.lock:
          ends1 = hlog.hostEndedCount
          unexp1 = hlog.lastUnexpected
        check ends1 == 1
        check not unexp1

        # Start BOTH p_grp1 and p_grp2 again and SIGKILL the GroupHost ->
        # hgeHostEnded(unexpected = true) + hgeMemberFailed fire, AND
        # hostGroupStatus("ui").hostAlive MUST ALREADY be false as soon as
        # hgeHostEnded fires (strictly before confirmGroup finishes confirming
        # every remaining member / setting g.confirmed).
        check startViaRc(rcGrp, "probe_module", "p_grp1").code == ecOk
        check waitUntil(
          proc(): bool =
            e.view("p_grp1").get.state == msReady
        )
        check startViaRc(rcGrp, "probe_module", "p_grp2").code == ecOk
        check waitUntil(
          proc(): bool =
            e.view("p_grp2").get.state == msReady
        )
        let killPid = parseInt(e.groupPidForTests("p_grp1"))
        check killProcess(killPid)
        withLock hlog.lock:
          while hlog.hostEndedCount < 2:
            wait(hlog.cond, hlog.lock)
        # Immediately on hgeHostEnded (before waiting for every member or
        # releaseRealization), hostAlive MUST already be false (regression guard
        # for confirmGroup hostGone race).
        let stOnHook = e.hostGroupStatus("ui").tryGet
        check not stOnHook.hostAlive
        check waitUntil(
          proc(): bool =
            e.view("p_grp1").get.state == msError and
              e.view("p_grp2").get.state == msError
        )
        var ends2 = 0
        var unexp2 = false
        var failed2 = 0
        withLock hlog.lock:
          ends2 = hlog.hostEndedCount
          unexp2 = hlog.lastUnexpected
          failed2 = hlog.memberFailedCount
        check ends2 == 2
        check unexp2
        check failed2 >= 2
        # Even after crash in msError, managedInstances STILL contains p_grp1 & p_grp2 (D2-C4)
        let stAfterCrash = e.hostGroupStatus("ui").tryGet
        check not stAfterCrash.hostAlive
        check "p_grp1" in stAfterCrash.managedInstances
        check "p_grp2" in stAfterCrash.managedInstances
        check "p_solo" notin stAfterCrash.managedInstances
        check e.stop("p_solo").isOk

    when defined(windows):
      test "[IMPL-DECISION G1311] HG-15 (NC-P6-3): Windows groupRun rejects corrupted win_carrier_proto and listening socket in win_carrier_proto with exit 70":
        let dir = freshDir("hg15_win_proto")
        let cdir = dir / "cdir"
        createDir(cdir)
        var errBuf: array[256, char]
        check winProtectPath(cstring(cdir), 1'i32, addr errBuf[0], cint(errBuf.len)) == 0

        var winEnv: seq[string]
        for k in ["SYSTEMROOT", "PATH", "TEMP", "TMP"]:
          let v = getEnv(k)
          if v.len > 0:
            winEnv.add(k & "=" & v)

        # Sub-case A: corrupted win_carrier_proto (1 byte flipped) -> exit 70
        block:
          let ctlPair = createCarrierPair(cdir).tryGet
          defer:
            discard fdClose(ctlPair[0])
          let mPair = createCarrierPair(cdir).tryGet
          defer:
            discard fdClose(mPair[0])
            discard fdClose(mPair[1])
          var job = createKillOnCloseJob().tryGet
          defer:
            discard terminateJob(job, 1'u32)
            closeJob(job)
          var wp = winSpawnHostProc(
            hostProg,
            winEnv,
            ctlPair[1],
            args = Opt.some(@["--parent=" & $getCurrentProcessId(), GroupFlag]),
            job = job,
          ).tryGet
          discard fdClose(ctlPair[1])
          defer:
            closeProcess(wp)
          var w: CarrierWriter
          w.initWriter(ctlPair[0])
          defer:
            w.deinitWriter()
          check w.send(toMessage(LcnCarrierGroupHello(protocol: carrierProtocol()))).isOk
          var badProto = duplicateSocketForHost(mPair[1], wp.procHandle).tryGet
          for i in 0 ..< badProto.len:
            badProto[i] = badProto[i] xor 0xFF'u8
          check w.send(
            toMessage(
              LcnCarrierGroupAddMember(
                member_seq: 1'u64,
                module: "probe_module",
                module_instance: "p1",
                with_listener: false,
                win_carrier_proto: Opt.some(badProto),
              )
            )
          ).isOk
          let exitCode = waitProcess(wp, 10_000'u32).tryGet
          check exitCode == 70'u32

        # Sub-case B: listening AF_UNIX socket passed in win_carrier_proto -> exit 70
        block:
          let ctlPair = createCarrierPair(cdir).tryGet
          defer:
            discard fdClose(ctlPair[0])
          let epBase = shortBase / "hg15l"
          createDir(epBase)
          check protectEndpointBase(epBase).isOk
          let ep = createEndpoint(epBase, "probe").tryGet
          defer:
            discard removeEndpoint(ep)
          var job = createKillOnCloseJob().tryGet
          defer:
            discard terminateJob(job, 1'u32)
            closeJob(job)
          var wp = winSpawnHostProc(
            hostProg,
            winEnv,
            ctlPair[1],
            args = Opt.some(@["--parent=" & $getCurrentProcessId(), GroupFlag]),
            job = job,
          ).tryGet
          discard fdClose(ctlPair[1])
          defer:
            closeProcess(wp)
          var w: CarrierWriter
          w.initWriter(ctlPair[0])
          defer:
            w.deinitWriter()
          check w.send(toMessage(LcnCarrierGroupHello(protocol: carrierProtocol()))).isOk
          let listenProto = duplicateListenerForHost(ep.listener, wp.procHandle).tryGet
          check w.send(
            toMessage(
              LcnCarrierGroupAddMember(
                member_seq: 1'u64,
                module: "probe_module",
                module_instance: "p1",
                with_listener: false,
                win_carrier_proto: Opt.some(listenProto),
              )
            )
          ).isOk
          let exitCode = waitProcess(wp, 10_000'u32).tryGet
          check exitCode == 70'u32
