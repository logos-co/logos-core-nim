## Generic host channels (`host_channels`, `lcn.carrier_channel_open`,
## `lcn_member_hooks_t.on_channel`, `LCN_MEMBER_API_VERSION 2`), `resource_folders`,
## and `logos-core-nim.display` (`permission-profile.v3`) end-to-end tests
## (Phase 2 Step C2; DECISIONS G1129-G1138).

import std/os
import unittest2
import ../src/logos_core/directstatic

when defined(windows) or defined(ios) or defined(android) or DirectStaticOnly:
  suite "host.channels: generic host channels (C2, G1129-G1133)":
    test "[IMPL-DECISION G1129] host channels are for POSIX hosted builds":
      skip()
else:
  putEnv("LCN_TEST_HOST_FORM", "c")

  import std/[atomics, monotimes, sequtils, strutils, tables, times, typedthreads]
  import std/posix except Time
  import logos_sdk_common/testing/repopaths
  import ../src/logos_core/testing/sanitizerenv
  import ../src/logos_core/runtime/engine
  import ../src/logos_core/sandbox
  import ../src/logos_core/permissions
  import ../src/logos_core/runtime/hostsup
  import logos_sdk_common/abi/types
  import logos_sdk_common/cbor
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/iface/outcome
  import logos_sdk_common/codegen/common_types
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/pins
  import
    ../src/logos_core/testing/[modulehostbuild, shortdir],
    logos_sdk_common/testing/kitruntime,
    logos_sdk/testing/kitbuild
  import logos_sdk/testing/fixtures/meter_impl
  import logos_sdk/testing/generated/meter_module_calls

  let
    repo = repoRoot(1)
    work = scratchBase(repo / "build") / "host_channels" / kitVariant
  removeDir(work)
  createDir(work)

  include ./support/routefixture

  let shortBase = makeShortBase("lcnhc", "/e999/12345678/logos_meter_module.sock")

  let
    cmemberProg = moduleHostProgram()
    probeLib = buildKitLibrary("probe_impl.nim", "hcprobe")
    sbProbeLib = buildKitLibrary("sandbox_probe_impl.nim", "hcsbprobe")

  proc digestOf(path: string): array[32, byte] =
    var h: Blake3Hasher
    h.init()
    let bytes = readFile(path)
    h.update(bytes.toOpenArrayByte(0, bytes.high))
    h.finish()

  let
    probeDigest = digestOf(probeLib)
    sbProbeDigest = digestOf(sbProbeLib)

  var seqNum = 0

  proc freshDir(tag: string): string =
    inc seqNum
    result = work / (tag & "_" & $seqNum)
    removeDir(result)
    createDir(result)

  proc makeWrapper(dir, name: string, extraArgs: openArray[string]): string =
    ## Tiny POSIX exec wrapper around `cmember_host` so `host_programs` can
    ## configure role/record/barrier flags while preserving exact PID/PPID and
    ## inherited carrier fds 3..6.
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

  proc waitLine(path, substr: string, timeoutMs = 5000): bool =
    let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
    while getMonoTime() < deadline:
      for l in readLinesSafe(path):
        if substr in l:
          return true
      sleep(15)
    false

  proc ambientSetting(): PermissionSetting =
    PermissionSetting(permission: HostAmbient, constraints: HostAmbientConstraints)

  proc displaySetting(): PermissionSetting =
    PermissionSetting(permission: Display, constraints: encodeCbor(cborMap()))

  proc noHostLeft(): bool =
    waitUntil(
      proc(): bool =
        hostPids(cmemberProg).len == 0
    )

  proc target(e: Engine, id: string): LogosNSRuntimeModuleInstanceAddress =
    LogosNSRuntimeModuleInstanceAddress(
      runtime_instance_id: e.runtimeInstanceId, module_instance_id: id
    )

  proc embedderRecord(state = "emb"): ModuleRecord =
    ModuleRecord(
      module: "probe_module",
      strategy: stHostedDynamic,
      placement: "process",
      artifact: ArtifactRecord(
        id: "probe", localPath: probeLib, hash: probeDigest, hashSuite: HashSuiteId
      ),
      stateAssignment: Opt.some(state),
    )

  proc viewRecord(placement = "process", state = ""): ModuleRecord =
    ModuleRecord(
      module: "sandbox_probe_module",
      strategy: stHostedDynamic,
      placement: placement,
      artifact: ArtifactRecord(
        id: "sbprobe",
        localPath: sbProbeLib,
        hash: sbProbeDigest,
        hashSuite: HashSuiteId,
      ),
      stateAssignment: (if state.len > 0: Opt.some(state)
      else: Opt.none(string)),
    )

  proc baseCfg(
      dir: string,
      progs: seq[HostProgram] = @[],
      channels: seq[HostChannelRule] = @[],
      viewPerms: seq[PermissionSetting] = @[ambientSetting()],
      viewInstancePerms: seq[InitialSettings] = @[],
  ): EngineConfig =
    result = config(allowAll())
    result.workDir = dir / "work"
    result.stateRoot = Opt.some(dir / "state")
    result.endpointDir = shortBase / ("hc" & $seqNum)
    createDir(result.workDir)
    createDir(result.stateRoot.get)
    createDir(result.endpointDir)
    result.moduleHost = Opt.some(cmemberProg)
    result.moduleHostEnv = @SanitizerEnv
    result.hostPrograms = progs
    result.hostChannels = channels
    result.permissions = ProfileSource(profileV3)
    result.initialSettings =
      @[
        InitialSettings(module: "probe_module", permissions: @[ambientSetting()]),
        InitialSettings(module: "sandbox_probe_module", permissions: viewPerms),
      ] & viewInstancePerms

  type StopArg = object
    e: Engine
    id: string
    done: ptr Atomic[bool]

  proc stopWorker(arg: StopArg) {.thread.} =
    discard arg.e.stop(arg.id)
    arg.done[].store(true, moRelease)

  suite "host.channels: generic host channels & runtime APIs (C2, G1129-G1138)":
    teardown:
      leftover()
      check noHostLeft()

    test "[IMPL-DECISION G1129] [IMPL-DECISION G1130] [IMPL-DECISION G1131] end-to-end channel open with bytes + SCM_RIGHTS fd between embedder and sandboxed/process view":
      let dir = freshDir("e2e")
      let embRec = dir / "emb.rec"
      let viewRec = dir / "view.rec"
      let secretFile = dir / "picked.txt"
      writeFile(secretFile, "hello-scm-rights")

      let useSandbox = defined(linux) and sandboxSupported()
      let viewPlacement = if useSandbox: "sandbox" else: "process"
      let viewPerms =
        if useSandbox:
          @[displaySetting()]
        else:
          @[ambientSetting()]

      let embWrap = makeWrapper(
        dir,
        "emb",
        @[
          "--record=" & embRec,
          "--channel-role=send",
          "--channel-send-file=" & secretFile,
        ],
      )
      # In sandbox mode, cmember_host cannot open viewRec on disk, so report via kept socket!
      let viewWrap =
        if useSandbox:
          makeWrapper(dir, "view", @["--channel-role=recv"])
        else:
          makeWrapper(dir, "view", @["--record=" & viewRec, "--channel-role=recv"])

      var cfg = baseCfg(
        dir,
        progs = @[
          HostProgram(name: "emb", path: embWrap, env: @SanitizerEnv),
          HostProgram(name: "view", path: viewWrap, env: @SanitizerEnv),
        ],
        channels = @[
          HostChannelRule(
            name: "surface",
            module: "sandbox_probe_module",
            targetModule: "probe_module",
            requireDisplay: true,
          )
        ],
        viewPerms = viewPerms,
      )
      cfg.hostAssignments.byModule["probe_module"] = "emb"
      cfg.hostAssignments.byModule["sandbox_probe_module"] = "view"
      createDir(cfg.stateRoot.get / "emb")

      let e = fixtureEngine(cfg)
      discard e.create(embedderRecord("emb"), "emb").tryGet
      discard e.create(viewRecord(placement = viewPlacement), "view_1").tryGet
      check e.start("emb").tryGet.state == msReady
      check e.start("view_1").tryGet.state == msReady

      # Embedder received peer identity (`sandbox_probe_module`, `view_1`), sent
      # `picked.txt` via SCM_RIGHTS, and sandboxed/process view read it and replied!
      check waitLine(embRec, "channel surface sandbox_probe_module view_1")
      check waitLine(
        embRec, "channel_io surface view_1 ok=1 reply=pong:hello-scm-rights"
      )
      if not useSandbox:
        check waitLine(viewRec, "channel surface probe_module emb")
        check waitLine(
          viewRec, "channel_io surface emb got=ping fd=hello-scm-rights ok=1"
        )
      e.finish()

    test "[IMPL-DECISION G1130] symmetric startup pairing: view starting before embedder pairs once embedder reaches Ready":
      let dir = freshDir("sym")
      let embRec = dir / "emb.rec"
      let viewRec = dir / "view.rec"
      let embWrap =
        makeWrapper(dir, "emb", @["--record=" & embRec, "--channel-role=send"])
      let viewWrap =
        makeWrapper(dir, "view", @["--record=" & viewRec, "--channel-role=recv"])

      var cfg = baseCfg(
        dir,
        progs = @[
          HostProgram(name: "emb", path: embWrap, env: @SanitizerEnv),
          HostProgram(name: "view", path: viewWrap, env: @SanitizerEnv),
        ],
        channels = @[
          HostChannelRule(
            name: "surface",
            module: "sandbox_probe_module",
            targetModule: "probe_module",
            requireDisplay: false,
          )
        ],
      )
      cfg.hostAssignments.byModule["probe_module"] = "emb"
      cfg.hostAssignments.byModule["sandbox_probe_module"] = "view"
      createDir(cfg.stateRoot.get / "emb")

      let e = fixtureEngine(cfg)
      discard e.create(embedderRecord("emb"), "emb").tryGet
      discard e.create(viewRecord(placement = "process"), "view_1").tryGet

      # Start view FIRST while embedder is unloaded: initializes cleanly with no channel
      check e.start("view_1").tryGet.state == msReady
      sleep(80)
      check readLinesSafe(viewRec).filterIt(it.startsWith("channel ")).len == 0

      # Now start embedder: symmetric pairing opens the channel once embedder is Ready!
      check e.start("emb").tryGet.state == msReady
      check waitLine(embRec, "channel surface sandbox_probe_module view_1")
      check waitLine(embRec, "channel_io surface view_1 ok=1 reply=pong")
      check waitLine(viewRec, "channel surface probe_module emb")
      check waitLine(viewRec, "channel_io surface emb got=ping fd=- ok=1")
      e.finish()

    test "[IMPL-DECISION G1130] failed before_load never opens a channel to the running target":
      let dir = freshDir("fail_load")
      let embRec = dir / "emb.rec"
      let embWrap = makeWrapper(dir, "emb", @["--record=" & embRec, "--on-channel"])
      let badWrap = makeWrapper(dir, "bad", @["--refuse-load=nope", "--on-channel"])

      var cfg = baseCfg(
        dir,
        progs = @[
          HostProgram(name: "emb", path: embWrap, env: @SanitizerEnv),
          HostProgram(name: "bad", path: badWrap, env: @SanitizerEnv),
        ],
        channels = @[
          HostChannelRule(
            name: "surface",
            module: "sandbox_probe_module",
            targetModule: "probe_module",
            requireDisplay: false,
          )
        ],
      )
      cfg.hostAssignments.byModule["probe_module"] = "emb"
      cfg.hostAssignments.byModule["sandbox_probe_module"] = "bad"
      createDir(cfg.stateRoot.get / "emb")

      let e = fixtureEngine(cfg)
      discard e.create(embedderRecord("emb"), "emb").tryGet
      discard e.create(viewRecord(placement = "process"), "view_bad").tryGet
      check e.start("emb").tryGet.state == msReady
      check e.start("view_bad").tryGet.state != msReady
      sleep(100)
      check readLinesSafe(embRec).filterIt(it.startsWith("channel ")).len == 0
      e.finish()

    when defined(linux):
      test "[IMPL-DECISION G1131] require_display gates sandboxed initiator on installed logos-core-nim.display snapshot":
        if not sandboxSupported():
          skip()
        else:
          let dir = freshDir("req_disp")
          let embRec = dir / "emb.rec"
          let embWrap = makeWrapper(dir, "emb", @["--record=" & embRec, "--on-channel"])
          let viewWrap = makeWrapper(dir, "view", @["--on-channel"])

          var cfg = baseCfg(
            dir,
            progs = @[
              HostProgram(name: "emb", path: embWrap, env: @SanitizerEnv),
              HostProgram(name: "view", path: viewWrap, env: @SanitizerEnv),
            ],
            channels = @[
              HostChannelRule(
                name: "surface",
                module: "sandbox_probe_module",
                targetModule: "probe_module",
                requireDisplay: true,
              )
            ],
            viewPerms = @[], # default: NO display permission
            viewInstancePerms = @[
              InitialSettings(
                module: "sandbox_probe_module",
                instance: "view_with",
                permissions: @[displaySetting()],
              )
            ],
          )
          cfg.hostAssignments.byModule["probe_module"] = "emb"
          cfg.hostAssignments.byModule["sandbox_probe_module"] = "view"
          createDir(cfg.stateRoot.get / "emb")

          let e = fixtureEngine(cfg)
          discard e.create(embedderRecord("emb"), "emb").tryGet
          discard e.create(viewRecord(placement = "sandbox"), "view_without").tryGet
          discard e.create(viewRecord(placement = "sandbox"), "view_with").tryGet
          check e.start("emb").tryGet.state == msReady

          # Sandboxed view WITHOUT display: starts cleanly, NO channel opened
          check e.start("view_without").tryGet.state == msReady
          sleep(120)
          check readLinesSafe(embRec).filterIt("view_without" in it).len == 0

          # Sandboxed view WITH display: channel IS opened
          check e.start("view_with").tryGet.state == msReady
          check waitLine(embRec, "channel surface sandbox_probe_module view_with")
          e.finish()

    test "[IMPL-DECISION G1129] on_channel == NULL closes received fds cleanly without crashing the host":
      let dir = freshDir("null_hook")
      let embRec = dir / "emb.rec"
      let embWrap =
        makeWrapper(dir, "emb", @["--record=" & embRec, "--channel-role=eof"])
      # viewWrap omits --on-channel so hooks.on_channel == NULL
      let viewWrap = makeWrapper(dir, "view", @["--record=" & (dir / "view.rec")])

      var cfg = baseCfg(
        dir,
        progs = @[
          HostProgram(name: "emb", path: embWrap, env: @SanitizerEnv),
          HostProgram(name: "view", path: viewWrap, env: @SanitizerEnv),
        ],
        channels = @[
          HostChannelRule(
            name: "surface",
            module: "sandbox_probe_module",
            targetModule: "probe_module",
          )
        ],
      )
      cfg.hostAssignments.byModule["probe_module"] = "emb"
      cfg.hostAssignments.byModule["sandbox_probe_module"] = "view"
      createDir(cfg.stateRoot.get / "emb")

      let e = fixtureEngine(cfg)
      discard e.create(embedderRecord("emb"), "emb").tryGet
      discard e.create(viewRecord(placement = "process"), "view_1").tryGet
      check e.start("emb").tryGet.state == msReady
      check e.start("view_1").tryGet.state == msReady
      # Because view closed the received fd immediately, embedder observes immediate EOF (n=0)!
      check waitLine(embRec, "channel_eof surface view_1 n=0")
      # And view stays healthy and stops cleanly with status 0
      check e.stop("view_1").tryGet.state == msUnloaded
      check waitLine(dir / "view.rec", "status 0 0")
      e.finish()

    test "[IMPL-DECISION G1129] [C2-C2] release() drains and joins an in-flight on_channel callback strictly BEFORE _MODULE_destroy":
      let dir = freshDir("drain")
      let viewRec = dir / "view.rec"
      let barrier = dir / "chan.barrier"
      let embWrap = makeWrapper(dir, "emb", @["--on-channel"])
      let viewWrap = makeWrapper(
        dir,
        "view",
        @["--record=" & viewRec, "--main-loop", "--channel-barrier=" & barrier],
      )

      var cfg = baseCfg(
        dir,
        progs = @[
          HostProgram(name: "emb", path: embWrap, env: @SanitizerEnv),
          HostProgram(name: "view", path: viewWrap, env: @SanitizerEnv),
        ],
        channels = @[
          HostChannelRule(
            name: "surface",
            module: "sandbox_probe_module",
            targetModule: "probe_module",
          )
        ],
      )
      cfg.hostAssignments.byModule["probe_module"] = "emb"
      cfg.hostAssignments.byModule["sandbox_probe_module"] = "view"
      createDir(cfg.stateRoot.get / "emb")

      let e = fixtureEngine(cfg)
      discard e.create(embedderRecord("emb"), "emb").tryGet
      discard e.create(viewRecord(placement = "process"), "view_1").tryGet
      check e.start("emb").tryGet.state == msReady
      check e.start("view_1").tryGet.state == msReady

      # Wait until on_channel is actively blocked inside the barrier
      let deadline = getMonoTime() + initDuration(milliseconds = 5000)
      while not fileExists(barrier) and getMonoTime() < deadline:
        sleep(10)
      check fileExists(barrier)

      # Initiate stop("view_1") concurrently while on_channel is in flight
      var stopDone: Atomic[bool]
      stopDone.store(false, moRelaxed)
      var stThread: Thread[StopArg]
      createThread(
        stThread, stopWorker, StopArg(e: e, id: "view_1", done: addr stopDone)
      )
      sleep(120)
      # While barrier is held, _MODULE_destroy (on_main_seq 2) MUST NOT have begun!
      check not stopDone.load(moAcquire)
      check readLinesSafe(viewRec).filterIt("on_main_seq 2" in it).len == 0

      # Release the barrier -> on_channel finishes, THEN _MODULE_destroy runs!
      writeFile(barrier & ".go", "")
      joinThread(stThread)
      check stopDone.load(moAcquire)
      let recLines = readLinesSafe(viewRec)
      checkpoint("viewRec: " & $recLines)
      let idxChanDone = recLines.find("channel_barrier_done surface")
      let idxDestroy = recLines.find("on_main_seq 2")
      check idxChanDone >= 0
      check idxDestroy >= 0
      check idxChanDone < idxDestroy
      e.finish()

    test "[IMPL-DECISION G1132] [IMPL-DECISION G1133] peer stop gives EOF; setHostChannel/removeHostChannel apply to next Ready; setResourceFolder validates overlap and grants RO dir":
      let dir = freshDir("runtime_api")
      let embRec = dir / "emb.rec"
      let viewRec = dir / "view.rec"
      let embWrap =
        makeWrapper(dir, "emb", @["--record=" & embRec, "--channel-role=hold"])
      let viewWrap =
        makeWrapper(dir, "view", @["--record=" & viewRec, "--channel-role=eof"])

      var cfg = baseCfg(
        dir,
        progs = @[
          HostProgram(name: "emb", path: embWrap, env: @SanitizerEnv),
          HostProgram(name: "view", path: viewWrap, env: @SanitizerEnv),
        ],
      )
      cfg.hostAssignments.byModule["probe_module"] = "emb"
      cfg.hostAssignments.byModule["sandbox_probe_module"] = "view"
      createDir(cfg.stateRoot.get / "emb")

      let e = fixtureEngine(cfg)
      discard e.create(embedderRecord("emb"), "emb").tryGet
      discard e.create(viewRecord(placement = "process"), "view_1").tryGet
      check e.start("emb").tryGet.state == msReady
      check e.start("view_1").tryGet.state == msReady

      # Calling setHostChannel while both are already Ready does NOT push retroactively (G1132)
      check e.setHostChannel(
        HostChannelRule(
          name: "surface", module: "sandbox_probe_module", targetModule: "probe_module"
        )
      ).isOk
      sleep(80)
      check readLinesSafe(viewRec).filterIt(it.startsWith("channel ")).len == 0

      # Restart view_1 -> channel opens!
      check e.stop("view_1").tryGet.state == msUnloaded
      check e.start("view_1").tryGet.state == msReady
      check waitLine(viewRec, "channel surface probe_module emb")

      # Stop embedder -> view observes EOF (n=0)!
      check e.stop("emb").tryGet.state == msUnloaded
      check waitLine(viewRec, "channel_eof surface emb n=0")

      # Remove channel -> restart both -> NO channel opened
      check e.removeHostChannel("surface", "sandbox_probe_module").isOk
      let countBefore = readLinesSafe(viewRec).filterIt(it.startsWith("channel ")).len
      check e.start("emb").tryGet.state == msReady
      check e.stop("view_1").tryGet.state == msUnloaded
      check e.start("view_1").tryGet.state == msReady
      sleep(80)
      check readLinesSafe(viewRec).filterIt(it.startsWith("channel ")).len == countBefore

      # [C2-R1] setHostChannel rejects invalid channel names (NUL, uppercase, slash, space)
      for badName in ["bad\0name", "Surface", "a/b", "a b"]:
        check e.setHostChannel(
          HostChannelRule(
            name: badName, module: "sandbox_probe_module", targetModule: "probe_module"
          )
        ).isErr

      # setResourceFolder rejects overlap with state_root/work_dir, symlinks, non-dirs, and accepts clean canonical dir
      check e.setResourceFolder(
        "sandbox_probe_module", Opt.some(cfg.stateRoot.get / "sub")
      ).isErr
      check e.setResourceFolder("sandbox_probe_module", Opt.some(cfg.workDir / "sub")).isErr
      check e.setResourceFolder("sandbox_probe_module", Opt.some("/")).isErr
      let resDir = dir / "pkg_res"
      createDir(resDir)
      let canonRes = realpathCanonical(resDir).tryGet
      writeFile(canonRes / "hello.txt", "pkg-resource-ok")
      # [C2-R3] Reject regular file and symlink
      check e.setResourceFolder(
        "sandbox_probe_module", Opt.some(canonRes / "hello.txt")
      ).isErr
      let symRes = dir / "pkg_res_link"
      createSymlink(canonRes, symRes)
      check e.setResourceFolder("sandbox_probe_module", Opt.some(symRes)).isErr
      check e.setResourceFolder("sandbox_probe_module", Opt.some(canonRes)).isOk

      if sandboxSupported():
        let stPath = cfg.stateRoot.get / "sb_res"
        createDir(stPath)
        writeFile(stPath / "sandbox.cmd", "read " & (canonRes / "hello.txt") & "\n")
        discard e.create(
          viewRecord(placement = "sandbox", state = "sb_res"), "view_res"
        ).tryGet
        # Give view_res empty permissions (default-deny sandbox) — resource_dir alone lets it read!
        # Update permissions via config: sandbox_probe_module had ambientSetting which is invalid in sandbox;
        # create a dedicated instance or verify resource_dir via clean engine below.
      check e.setResourceFolder("sandbox_probe_module", Opt.none(string)).isOk
      e.finish()

      # Clean sandbox engine test proving setResourceFolder works end-to-end with sandbox_probe_module
      if sandboxSupported():
        let dir2 = freshDir("runtime_res_live")
        var cfg2 = baseCfg(dir2, viewPerms = @[])
        let res2 = dir2 / "res2"
        createDir(res2)
        let canonRes2 = realpathCanonical(res2).tryGet
        writeFile(canonRes2 / "asset.txt", "from-resource-dir")
        let st2 = cfg2.stateRoot.get / "sr"
        createDir(st2)
        writeFile(st2 / "sandbox.cmd", "read " & (canonRes2 / "asset.txt") & "\n")
        let e2 = fixtureEngine(cfg2)
        check e2.setResourceFolder("sandbox_probe_module", Opt.some(canonRes2)).isOk
        discard
          e2.create(viewRecord(placement = "sandbox", state = "sr"), "v_res").tryGet
        check e2.start("v_res").tryGet.state == msReady
        let outLines = readLinesSafe(st2 / "sandbox.out")
        checkpoint("sandbox.out: " & $outLines)
        check outLines.anyIt(it.startsWith("read ok"))
        e2.finish()

    when defined(linux) and not defined(android):
      test "[IMPL-DECISION G1134] [IMPL-DECISION G1135] revoking logos-core-nim.display via update_permission_settings stops the running sandboxed host (rvStopExecution) and withdraws require_display channels on restart":
        if not sandboxSupported() or not sandboxCapabilities().supportsDisplay:
          if existsEnv("LCN_SANDBOX_LIVE_REQUIRED"):
            fail()
          else:
            skip()
        else:
          let dir = freshDir("display_revoke")
          let embRec = dir / "emb.rec"
          let embWrap = makeWrapper(dir, "emb", @["--record=" & embRec, "--on-channel"])
          let viewWrap = makeWrapper(dir, "view", @["--on-channel"])

          var cfg = baseCfg(
            dir,
            progs = @[
              HostProgram(name: "emb", path: embWrap, env: @SanitizerEnv),
              HostProgram(name: "view", path: viewWrap, env: @SanitizerEnv),
            ],
            channels = @[
              HostChannelRule(
                name: "surface",
                module: "sandbox_probe_module",
                targetModule: "probe_module",
                requireDisplay: true,
              )
            ],
            viewPerms = @[displaySetting()],
            viewInstancePerms = @[
              InitialSettings(module: "client_module", permissions: @[ambientSetting()])
            ],
          )
          cfg.hostAssignments.byModule["probe_module"] = "emb"
          cfg.hostAssignments.byModule["sandbox_probe_module"] = "view"
          createDir(cfg.stateRoot.get / "emb")

          let e = fixtureEngine(cfg)
          let (_, rc) = e.startClient("client")
          discard e.create(embedderRecord("emb"), "emb").tryGet
          discard e.create(viewRecord(placement = "sandbox"), "view_rev").tryGet
          check e.start("emb").tryGet.state == msReady
          check e.start("view_rev").tryGet.state == msReady
          check waitLine(embRec, "channel surface sandbox_probe_module view_rev")

          # Read current permission settings revision via Runtime Control
          let curR = rcCall(
            rc,
            "get_permission_settings",
            encode(
              LogosNSRuntimeControlGetPermissionSettingsRequest(
                target: e.target("view_rev")
              )
            ).tryGet,
          )
          check curR.code == ecOk
          let curState = LogosNSRuntimeControlGetPermissionSettingsResponse.decode(
            curR.response
          ).tryGet.state
          check curState.permissions.len == 1
          check curState.permissions[0].permission == Display

          # Revoke logos-core-nim.display -> rvStopExecution stops view_rev!
          let updR = rcCall(
            rc,
            "update_permission_settings",
            encode(
              LogosNSRuntimeControlUpdatePermissionSettingsRequest(
                target: e.target("view_rev"),
                expected_revision: curState.revision,
                permissions: @[],
              )
            ).tryGet,
          )
          check updR.code == ecOk
          check waitUntil(
            proc(): bool =
              e.view("view_rev").tryGet.state == msUnloaded
          )
          let afterR = rcCall(
            rc,
            "get_permission_settings",
            encode(
              LogosNSRuntimeControlGetPermissionSettingsRequest(
                target: e.target("view_rev")
              )
            ).tryGet,
          )
          check afterR.code == ecOk
          let afterState = LogosNSRuntimeControlGetPermissionSettingsResponse.decode(
            afterR.response
          ).tryGet.state
          check ($afterState.application.kind).toLowerAscii == "applied"
          check afterState.permissions.len == 0

          # Restart view_rev without display -> require_display channel MUST NOT open
          let beforeCount =
            readLinesSafe(embRec).filterIt(it.startsWith("channel ")).len
          check e.start("view_rev").tryGet.state == msReady
          sleep(80)
          check readLinesSafe(embRec).filterIt(it.startsWith("channel ")).len ==
            beforeCount
          e.finish()

    test "[IMPL-DECISION G1139] [D1-C1] PM installed resource dir carve-out allows read-only <pmState>/install/r/<32-hex>/a/<subdir> while rejecting parent/sibling dirs and fs-write":
      let dir = freshDir("pm_res_carveout")
      var cfg = baseCfg(dir, viewPerms = @[])
      cfg.packageManager = Opt.some("pm")
      let pmStateRel = "pm"
      let pmStatePath = cfg.stateRoot.get / pmStateRel
      let validRid = "0123456789abcdef0123456789abcdef"
      let validSubdir = pmStatePath / "install" / "r" / validRid / "a" / "ui"
      # Distinct hex prefix from validRid so case-insensitive APFS creates a
      # separate directory preserving uppercase letters in realpath.
      let badRidSubdir =
        pmStatePath / "install" / "r" / "fedcba9876543210FEDCBA9876543210" / "a" / "ui"
      let otherStateSubdir =
        cfg.stateRoot.get / "other" / "install" / "r" / validRid / "a" / "ui"
      createDir(validSubdir)
      createDir(badRidSubdir)
      createDir(otherStateSubdir)
      let canonValid = realpathCanonical(validSubdir).tryGet
      let canonPmState = realpathCanonical(pmStatePath).tryGet
      let canonStateRoot = realpathCanonical(cfg.stateRoot.get).tryGet
      writeFile(canonValid / "asset.txt", "pkg-resource")
      let pmRec = ModuleRecord(
        module: "logos_package_manager",
        strategy: stHostedDynamic,
        placement: "process",
        stateAssignment: Opt.some(pmStateRel),
        artifact: ArtifactRecord(
          id: "pm-fake",
          localPath: probeLib,
          hash: digestOf(probeLib),
          hashSuite: HashSuiteId,
        ),
      )

      let e = fixtureEngine(cfg)
      discard e.create(pmRec, "pm").tryGet
      # Valid PM installed artifact subdir is accepted!
      check e.setResourceFolder("sandbox_probe_module", Opt.some(canonValid)).isOk

      # Parent directories, malformed rid, and sibling module state dirs are ALL rejected!
      for badPath in [
        canonStateRoot,
        canonPmState,
        canonPmState / "install",
        canonPmState / "install" / "r",
        canonPmState / "install" / "r" / validRid,
        canonPmState / "install" / "r" / validRid / "a",
        realpathCanonical(badRidSubdir).tryGet,
        realpathCanonical(otherStateSubdir).tryGet,
      ]:
        check e.setResourceFolder("sandbox_probe_module", Opt.some(badPath)).isErr

      # fs-write on the EXACT same valid PM resource dir is STILL refused unconditionally!
      let fsWriteSetting = PermissionSetting(
        permission: FsWrite,
        constraints:
          encodeCbor(cborMap((cbor("paths"), cborArray(@[cbor(canonValid)])))),
      )
      check compileSandboxPolicy(
        @[fsWriteSetting],
        @[cfg.workDir, cfg.endpointDir],
        stateRoot = canonStateRoot,
        allowedPmStateDir = canonPmState,
      ).isErr

      # Live sandboxed read from the PM resource dir succeeds with zero permissions!
      if sandboxSupported():
        let stPath = cfg.stateRoot.get / "sb_pm_res"
        createDir(stPath)
        writeFile(stPath / "sandbox.cmd", "read " & (canonValid / "asset.txt") & "\n")
        discard e.create(
          viewRecord(placement = "sandbox", state = "sb_pm_res"), "v_pm_res"
        ).tryGet
        check e.start("v_pm_res").tryGet.state == msReady
        let outLines = readLinesSafe(stPath / "sandbox.out")
        checkpoint("sandbox.out: " & $outLines)
        check outLines.anyIt(it.startsWith("read ok"))
      e.finish()
