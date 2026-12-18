## C host-group API tests (`LCN_MEMBER_API_VERSION 3`, `lcn_group_run`,
## `lcn_group_hooks_t`, `lcn_current_member_host_data`; Phase 3 Step C3, C3-C6).

import std/os
import unittest2
import ../src/logos_core/directstatic

when defined(windows) or defined(ios) or defined(android) or DirectStaticOnly:
  suite "host.groups.c: liblcn_member v3 group host API (C3-C6)":
    test "[LDR-A004] liblcn_member v3 group host API is for POSIX hosted builds":
      skip()
else:
  putEnv("LCN_TEST_HOST_FORM", "c")

  import std/[monotimes, sequtils, strutils, times]
  import std/posix except Time
  import logos_sdk_common/testing/repopaths
  import ../src/logos_core/testing/sanitizerenv
  import ../src/logos_core/runtime/[engine, hostgroups, hostsup]
  import logos_sdk_common/abi/types
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/iface/outcome
  import logos_sdk_common/pins
  import
    ../src/logos_core/testing/[modulehostbuild, shortdir],
    logos_sdk_common/testing/kitruntime,
    logos_sdk/testing/kitbuild
  import logos_sdk/testing/fixtures/meter_impl
  import logos_sdk/testing/generated/meter_module_calls

  let
    repo = repoRoot(1)
    work = scratchBase(repo / "build") / "host_groups_c" / kitVariant
  removeDir(work)
  createDir(work)

  include ./support/routefixture

  let shortBase = makeShortBase("lcnhgc", "/e999/12345678/logos_meter_module.sock")

  let
    cmemberProg = moduleHostProgram()
    probeLib = buildKitLibrary("probe_impl.nim", "hgcprobe")
    meterLib = buildKitLibrary("meter_impl.nim", "hgcmeter")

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

  proc makeWrapper(dir, name: string, extraArgs: openArray[string]): string =
    result = dir / ("wrap_" & name & ".sh")
    var argStr = ""
    for a in extraArgs:
      argStr.add(" '" & a.replace("'", "'\\''") & "'")
    writeFile(result, "#!/bin/sh\nexec '" & cmemberProg & "' \"$@\"" & argStr & "\n")
    doAssert chmod(cstring(result), Mode(0o755)) == 0

  proc readLinesSafe(path: string): seq[string] =
    if not fileExists(path):
      return @[]
    try:
      for l in readFile(path).splitLines:
        if l.len > 0:
          result.add(l)
    except IOError, OSError:
      discard

  proc noHostLeft(): bool =
    waitUntil(
      proc(): bool =
        hostPids(cmemberProg).len == 0
    )

  proc probeRec(state = "p"): ModuleRecord =
    ModuleRecord(
      module: "probe_module",
      strategy: stHostedDynamic,
      placement: "process",
      artifact: ArtifactRecord(
        id: "hgcprobe", localPath: probeLib, hash: probeDigest, hashSuite: HashSuiteId
      ),
      stateAssignment: Opt.some(state),
    )

  proc meterRec(state = "m"): ModuleRecord =
    ModuleRecord(
      module: "meter_module",
      strategy: stHostedDynamic,
      placement: "process",
      artifact: ArtifactRecord(
        id: "hgcmeter", localPath: meterLib, hash: meterDigest, hashSuite: HashSuiteId
      ),
      primaryContract: Opt.some(meterRoot),
      stateAssignment: Opt.some(state),
    )

  proc probeMember(): HostGroupMember =
    HostGroupMember(module: "probe_module", bootstrapDigest: Opt.some(@probeDigest))

  proc meterMember(): HostGroupMember =
    HostGroupMember(module: "meter_module", bootstrapDigest: Opt.some(@meterDigest))

  proc groupCfg(dir, progPath: string): EngineConfig =
    result = config()
    result.workDir = dir / "work"
    createDir(result.workDir)
    result.stateRoot = Opt.some(dir / "state")
    createDir(result.stateRoot.get)
    result.endpointDir = shortBase / ("c" & $seqNum)
    result.moduleHost = Opt.some(cmemberProg)
    result.moduleHostEnv = @SanitizerEnv
    result.hostPrograms =
      @[HostProgram(name: "c_grp", path: progPath, env: @SanitizerEnv)]
    result.hostGroups = @[
      HostGroupDef(
        name: "ui_c",
        placement: "process",
        program: Opt.some("c_grp"),
        members: @[probeMember(), meterMember()],
      )
    ]

  suite "host.groups.c: liblcn_member v3 group host API (C3-C6)":
    test "[LDR-A007] [LDR-A012] [LDR-A019] [TRN-A001] C3-C6: lcn_group_run + lcn_group_hooks_t + lcn_current_member_host_data on --main-loop across two interleaved members":
      let dir = freshDir("hgc01")
      let recFile = dir / "record.txt"
      let wrap = makeWrapper(
        dir, "main", @["--main-loop", "--on-channel", "--record=" & recFile]
      )
      var cfg = groupCfg(dir, wrap)
      cfg.routing = @[RoutingRule(callee: "meter_module", mode: rmLocalTransport)]
      cfg.hostChannels = @[
        HostChannelRule(
          name: "shared_ch", module: "probe_module", targetModule: "meter_module"
        )
      ]
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()

      createDir(cfg.stateRoot.get / "p1")
      writeFile(cfg.stateRoot.get / "p1" / "probe.cmd", "rc get_self\n")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk
      let (_, rcCtl) = startClient(e, "ctl")

      check e.start("p1").isOk
      check e.start("m1").isOk
      let pid1 = e.groupPidForTests("p1")
      check pid1.len > 0
      check pid1 == e.groupPidForTests("m1")

      # Route call to m1 works inside C group host on main loop
      let rId = rcCtl.routeId("k1")
      var h = rcCtl.handle(rId)
      check h.read(1'u32).isOk
      h.release()

      check e.stop("m1").isOk
      check e.view("p1").get.state == msReady
      check e.stop("p1").isOk
      check noHostLeft()

      let logLines = readLinesSafe(recFile)
      checkpoint logLines.join("\n")
      check logLines.anyIt(it == "start sandbox=0 group=1")
      check logLines.anyIt("group_add " in it and " probe_module p1" in it)
      check logLines.anyIt("group_add " in it and " meter_module m1" in it)
      check logLines.anyIt(it == "group_before_load probe_module p1 match=1 on_main=0")
      check logLines.anyIt(it == "group_before_load meter_module m1 match=1 on_main=0")
      check logLines.anyIt("group_run_on_main probe_module p1 caller_match=1" in it)
      check logLines.anyIt("group_run_on_main meter_module m1 caller_match=1" in it)
      check logLines.anyIt(it == "on_main 1")
      check logLines.anyIt(it == "on_main_tls before_null=1 after_null=1")
      check logLines.anyIt(it == "group_on_channel shared_ch probe_module p1 match=1")
      check logLines.anyIt(it == "group_on_channel shared_ch meter_module m1 match=1")
      check logLines.anyIt("group_remove " in it and " meter_module m1 status=0" in it)
      check logLines.anyIt("group_remove " in it and " probe_module p1 status=0" in it)
      check logLines.anyIt("group_exit 0 -" in it)

    test "[LDR-A012] [LDR-A016] C3-C6: on_member_add refusal of second member fails only that member and leaves first member running":
      let dir = freshDir("hgc02")
      let recFile = dir / "record.txt"
      let wrap =
        makeWrapper(dir, "refuse_add", @["--record=" & recFile, "--refuse-member=m1"])
      let cfg = groupCfg(dir, wrap)
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()

      createDir(cfg.stateRoot.get / "p1")
      writeFile(cfg.stateRoot.get / "p1" / "probe.cmd", "")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk

      check e.start("p1").isOk
      let pid1 = e.groupPidForTests("p1")
      check pid1.len > 0

      let mRes = e.start("m1")
      check mRes.isOk
      check e.view("m1").get.state == msError
      check e.view("p1").get.state == msReady
      check e.groupPidForTests("p1") == pid1

      check e.stop("p1").isOk
      check noHostLeft()
      let logLines = readLinesSafe(recFile)
      check logLines.anyIt("group_add_refused " in it and " meter_module m1" in it)

    test "[LDR-A012] [LDR-A016] C3-C6: before_load refusal of second member fails only that member and leaves first member running":
      let dir = freshDir("hgc03")
      let recFile = dir / "record.txt"
      let wrap = makeWrapper(
        dir, "refuse_load", @["--record=" & recFile, "--refuse-load-instance=m1"]
      )
      let cfg = groupCfg(dir, wrap)
      let e = openEngine(cfg).tryGet
      defer:
        e.shutdown()
        discard e.close()
        check noHostLeft()

      createDir(cfg.stateRoot.get / "p1")
      writeFile(cfg.stateRoot.get / "p1" / "probe.cmd", "")
      check e.create(probeRec("p1"), "p1").isOk
      check e.create(meterRec("m1"), "m1").isOk

      check e.start("p1").isOk
      let pid1 = e.groupPidForTests("p1")
      check pid1.len > 0

      let mRes = e.start("m1")
      check mRes.isOk
      check e.view("m1").get.state == msError
      check e.view("p1").get.state == msReady
      check e.groupPidForTests("p1") == pid1

      check e.stop("p1").isOk
      check noHostLeft()
      let logLines = readLinesSafe(recFile)
      check logLines.anyIt("group_before_load meter_module m1 match=1" in it)
      check logLines.anyIt("group_remove " in it and " meter_module m1" in it)
