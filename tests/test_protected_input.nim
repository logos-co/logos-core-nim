## The protected realization input (Tier 5 step 5-3b-2; DECISIONS G400; docs/HOST-CONFIG.md,
## `protected_inputs` and "The Module Loader"): an engine whose configuration carries an
## instance's bytes, the Module Loader writing them to `<state_dir>/.lcn-protected-input` before
## each realization attempt's `_MODULE_init` and removing them after, with the probe module
## (`tests/kit/probe_impl.nim`, command `protected`) recording what the file holds while it
## initializes, `direct_dynamic` and `hosted_dynamic`.
##
## Every case leaves no Module Host of this build behind.

when defined(posix):
  import std/[atomics, monotimes, os, sequtils, strutils, tables, times, typedthreads]
  import unittest2
  import logos_sdk_common/testing/repopaths
  import
    ../src/logos_core/runtime/[engine, host, host_config, host_config_types, sidetable]
  import logos_sdk_common/abi/[checks, types]
  import logos_sdk_common/cbor
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/iface/outcome
  import logos_sdk_common/codegen/common_types
  import logos_sdk_common/pins
  import
    ../src/logos_core/testing/[modulehostbuild, sanitizerenv, shortdir],
    logos_sdk_common/testing/kitruntime,
    logos_sdk/testing/kitbuild
  import logos_sdk/testing/fixtures/meter_impl
  import logos_sdk/testing/generated/meter_module_calls
  from ../src/logos_core/runtime/hostsup import traceMarkers, traced
  from ../src/logos_core/runtime/protinput import
    ProtectedInputName, MaxProtectedInputBytes, writeProtectedInput, readProtectedInput
  from ../src/logos_core/runtime/statexfer import copyTree

  let
    repo = repoRoot(1)
    work = scratchBase(repo / "build") / "protected-input" / kitVariant
  removeDir(work)
  createDir(work)

  include ./support/routefixture

  proc target(e: Engine, id: string): LogosNSRuntimeModuleInstanceAddress =
    LogosNSRuntimeModuleInstanceAddress(
      runtime_instance_id: e.runtimeInstanceId(), module_instance_id: id
    )

  let shortBase = makeShortBase("lcnpi", "/e999/12345678/logos_meter_module.sock")

  const Marker = "lcn-protected-input-marker-7d41c09e"
    ## the bytes every case hands over: found in no frame, log line or diagnostic

  let
    hostProgram = moduleHostProgram()
    probeLib = buildKitLibrary("probe_impl.nim", "probe")

  proc digestOf(path: string): array[32, byte] =
    let bytes = readFile(path)
    blake3(bytes.toOpenArrayByte(0, bytes.high))

  let probeDigest = digestOf(probeLib)

  func bytesOf(s: string): seq[byte] =
    @(s.toOpenArrayByte(0, s.high))

  func hex(s: string): string =
    for c in s:
      result.add(toHex(ord(c), 2).toLowerAscii)

  proc probe(hosted: bool, state = "p"): ModuleRecord =
    ModuleRecord(
      module: "probe_module",
      strategy: (if hosted: stHostedDynamic else: stDirectDynamic),
      placement: (if hosted: "process" else: ""),
      artifact: ArtifactRecord(
        id: "probe", localPath: probeLib, hash: probeDigest, hashSuite: HashSuiteId
      ),
      stateAssignment: Opt.some(state),
    )

  proc piConfig(hosted: bool, input = Opt.some(Marker)): EngineConfig =
    ## The fixture's configuration with a state root, the Module Host for `hosted`, and
    ## `input` as instance `pi`'s protected realization input.
    result = config()
    result.stateRoot = Opt.some(result.workDir / "state")
    result.endpointDir = shortBase / ("e" & $engines)
    if hosted:
      result.moduleHost = Opt.some(hostProgram)
      result.moduleHostEnv = @SanitizerEnv
    if input.isSome:
      result.protectedInputs = @[("pi", bytesOf(input.get))]

  proc prepare(cfg: EngineConfig, commands: varargs[string]): string =
    result = cfg.stateRoot.get / "p"
    createDir(result)
    writeFile(result / "probe.cmd", commands.join("\n") & "\n")

  proc lines(dir, file: string): seq[string] =
    try:
      readFile(dir / file).splitLines.filterIt(it.len > 0)
    except IOError:
      @[]

  proc reservedLeft(dir: string): seq[string] =
    ## The reserved name and its temporary names still in `dir`.
    for kind, path in walkDir(dir, relative = true):
      if path == ProtectedInputName or path.startsWith(ProtectedInputName & "."):
        result.add(path)

  proc noHostLeft(): bool =
    waitUntil(
      proc(): bool =
        hostPids(hostProgram).len == 0
    )

  proc failed(e: Engine, instance: string): string =
    let v = e.view(instance).tryGet
    if v.failure.isSome: v.failure.get.reason else: ""

  suite "the protected realization input (G400)":
    for hosted in [false, true]:
      let placement = (if hosted: "hosted" else: "direct")
      test "[IMPL-DECISION G400] " & placement &
        ": the module reads the bytes during _MODULE_init, and the file is gone after it":
        let cfg = piConfig(hosted)
        let dir = cfg.prepare("protected")
        if hosted:
          traceMarkers([bytesOf(Marker)])
        let e = fixtureEngine(cfg)
        discard e.started(probe(hosted), "pi")
        check lines(dir, "protected") == @["file " & hex(Marker)]
        check reservedLeft(dir).len == 0
        # Stopped and started again: a new attempt writes it again.
        check e.stop("pi").tryGet.state == msUnloaded
        check e.start("pi").tryGet.state == msReady
        check lines(dir, "protected") == @["file " & hex(Marker), "file " & hex(Marker)]
        check reservedLeft(dir).len == 0
        for d in e.diagnostics():
          check Marker notin d
        e.finish()
        if hosted:
          # No carrier frame held the bytes: the Loader writes the file before the host
          # starts, and the host never sends it.
          let (frames, hits) = traced()
          check frames > 0
          check hits == 0
          traceMarkers([])
          check noHostLeft()

    test "[IMPL-DECISION G400] an attempt without input removes a leftover first":
      let cfg = piConfig(false, input = Opt.none(string))
      let dir = cfg.prepare("protected")
      writeFile(dir / ProtectedInputName, "left by an earlier run")
      let e = fixtureEngine(cfg)
      discard e.started(probe(false), "pi")
      check lines(dir, "protected") == @["absent"]
      check reservedLeft(dir).len == 0
      e.finish()

    test "[IMPL-DECISION G400] a planted file is replaced by the configured bytes":
      let cfg = piConfig(false)
      let dir = cfg.prepare("protected")
      writeFile(dir / ProtectedInputName, "planted")
      let e = fixtureEngine(cfg)
      discard e.started(probe(false), "pi")
      check lines(dir, "protected") == @["file " & hex(Marker)]
      e.finish()

    test "[IMPL-DECISION G400] a link at the reserved name or at a temporary name is removed, never followed":
      let cfg = piConfig(false)
      let dir = cfg.prepare("protected")
      let target = work / "outside-target"
      writeFile(target, "outside")
      createSymlink(target, dir / ProtectedInputName)
      let temp = ProtectedInputName & "." & "0".repeat(32)
      createSymlink(target, dir / temp)
      let e = fixtureEngine(cfg)
      discard e.started(probe(false), "pi")
      check lines(dir, "protected") == @["file " & hex(Marker)]
      check readFile(target) == "outside"
      check reservedLeft(dir).len == 0
      e.finish()

    test "[IMPL-DECISION G400] a directory at the reserved name fails the realization":
      let cfg = piConfig(false)
      let dir = cfg.prepare("protected")
      createDir(dir / ProtectedInputName)
      let e = fixtureEngine(cfg)
      let v = e.create(probe(false), "pi").tryGet
      let s = e.start(v.instance)
      check s.isErr or s.get.state != msReady
      check "the protected realization input cannot be written" in e.failed("pi")
      check Marker notin e.failed("pi")
      check lines(dir, "inits").len == 0 # `_MODULE_init` never ran
      check dirExists(dir / ProtectedInputName)
      e.finish()

    test "[IMPL-DECISION G400] retirement removes a leftover file and keeps the directory":
      let cfg = piConfig(false)
      let dir = cfg.prepare("protected")
      let e = fixtureEngine(cfg)
      let (_, rc) = e.startClient()
      discard e.started(probe(false), "pi")
      check e.stop("pi").tryGet.state == msUnloaded
      writeProtectedInput(dir, bytesOf("as if a removal had failed")).tryGet
      let v = e.view("pi").tryGet
      let r = rcCall(
        rc,
        "retire_module",
        encode(
          LogosNSRuntimeControlRetireModuleRequest(
            target: e.target("pi"), expected_execution_revision: v.execution.revision
          )
        ).tryGet,
      )
      check r.code == ecOk
      check reservedLeft(dir).len == 0
      check dirExists(dir)
      check fileExists(dir / "inits")
      e.finish()

    test "[IMPL-DECISION G400] create_module cannot carry it: an extra field is refused":
      let e = fixtureEngine(piConfig(false))
      let (_, rc) = e.startClient()
      var req = decodeCbor(
        encode(
          LogosNSRuntimeControlCreateModuleRequest(
            module: "probe_module", request_key: "k-1"
          )
        ).tryGet
      ).tryGet
      req.entries.add((cbor("protected_input"), cbor(bytesOf(Marker))))
      let r = rcCall(rc, "create_module", encodeCbor(req))
      check r.code == ecInvalidParams
      e.finish()

    test "[IMPL-DECISION G400] a state copy skips the reserved name and its temporary names":
      let src = work / "copy-src"
      removeDir(src)
      createDir(src)
      writeFile(src / "kept", "state")
      writeProtectedInput(src, bytesOf(Marker)).tryGet
      writeFile(src / (ProtectedInputName & "." & "a".repeat(32)), Marker)
      let dst = work / "copy-dst"
      removeDir(dst)
      discard copyTree(src, dst, 1 shl 20).tryGet
      check readFile(dst / "kept") == "state"
      check reservedLeft(dst).len == 0
      check readProtectedInput(src).tryGet.isSome # the source is not changed

    test "[IMPL-DECISION G400] the host configuration's protected_inputs: each refusal names the instance, never the bytes":
      proc module(instance: string, state = true): LcnAppModule =
        result = LcnAppModule(
          instance: instance,
          module: "probe_module",
          implementation: LcnAppImplementation(
            kind: LcnAppImplementationKind.Direct_static,
            arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: "probe"),
          ),
        )
        if state:
          result.state_assignment = Opt.some(instance)

      proc refusal(
          inputs: seq[LcnAppProtectedInput], modules: seq[LcnAppModule]
      ): string =
        let c = LcnAppConfig(
          runtime:
            LcnAppRuntime(work_dir: work / "hc-w", state_root: Opt.some(work / "hc-s")),
          policy: LcnAppPolicy(),
          orchestration: "a",
          modules: modules,
          protected_inputs: Opt.some(inputs),
        )
        let r = parseHostConfig(AppConfigFormat, encodeCbor(toCbor(c)))
        if r.isOk: "" else: r.error.message

      let input = LcnAppProtectedInput(instance: "a", input: bytesOf(Marker))
      check refusal(@[input], @[module("a")]) == ""
      check refusal(@[], @[module("a")]) == "protected_inputs is present but empty"
      check refusal(
        @[LcnAppProtectedInput(instance: "b", input: bytesOf(Marker))], @[module("a")]
      ) == "protected_inputs: b is not listed in modules"
      check refusal(@[input], @[module("a", state = false)]) ==
        "protected_inputs: a has no state_assignment"
      check refusal(@[input, input], @[module("a")]) ==
        "protected_inputs: a has two entries"

  suite "SideTable.replaceProtected & runtimeReplaceProtectedInput (BC-C7 / O-BC1 / BC-C6)":
    const
      MarkerV2 = "lcn-protected-input-marker-updated-9f12e30b"
      MarkerV3 = "lcn-protected-input-marker-host-c481a72d"

    test "(BC-C7) SideTable.replaceProtected atomically updates or inserts and refuses active inbound handoffs":
      let st = newSideTable()
      defer:
        freeSideTable(st)
      check st.addProtected("pm", bytesOf(Marker)).isOk
      block:
        let (p, n) = st.protectedOf("pm")
        check p != nil and n == Marker.len
        check @(p.toOpenArray(0, n - 1)) == bytesOf(Marker)
      # Refuses empty data and out-of-bounds instance id.
      check st.replaceProtected("pm", @[]).isErr
      check st.replaceProtected("", bytesOf(MarkerV2)).isErr
      check st.replaceProtected("a".repeat(129), bytesOf(MarkerV2)).isErr
      # Refuses while an inbound handoff is active (prevents dangling pointer in realization).
      check st.putInbound("pm", InboundHandoff()).isOk
      check st.replaceProtected("pm", bytesOf(MarkerV2)).isErr
      block:
        let (p, n) = st.protectedOf("pm")
        check @(p.toOpenArray(0, n - 1)) == bytesOf(Marker)
      check st.withdrawInbound("pm").isSome
      # Succeeds once no inbound handoff is active.
      check st.replaceProtected("pm", bytesOf(MarkerV2)).isOk
      block:
        let (p, n) = st.protectedOf("pm")
        check p != nil and n == MarkerV2.len
        check @(p.toOpenArray(0, n - 1)) == bytesOf(MarkerV2)
      # Inserts cleanly when the instance had no prior protected input.
      check st.replaceProtected("fresh", bytesOf(MarkerV3)).isOk
      block:
        let (p, n) = st.protectedOf("fresh")
        check p != nil and n == MarkerV3.len
        check @(p.toOpenArray(0, n - 1)) == bytesOf(MarkerV3)

    for hosted in [false, true]:
      let placement = (if hosted: "hosted" else: "direct")
      test "(BC-C7) " & placement &
        ": engine.replaceProtectedInput refuses while ready, succeeds while unloaded, and next start reads new bytes":
        let cfg = piConfig(hosted)
        let dir = cfg.prepare("protected")
        if hosted:
          traceMarkers([bytesOf(Marker), bytesOf(MarkerV2)])
        let e = fixtureEngine(cfg)
        discard e.started(probe(hosted), "pi")
        check lines(dir, "protected") == @["file " & hex(Marker)]

        # Refused with ecNotReady while instance is msReady.
        let whileReady = e.replaceProtectedInput("pi", bytesOf(MarkerV2))
        check whileReady.isErr
        check whileReady.error.code == ecNotReady

        # Refused with ecNotReady for unknown instance.
        let unknown = e.replaceProtectedInput("no-such-instance", bytesOf(MarkerV2))
        check unknown.isErr
        check unknown.error.code == ecNotReady

        # Refused with ecInvalidParams for empty or oversize bytes.
        let emptyRes = e.replaceProtectedInput("pi", @[])
        check emptyRes.isErr
        check emptyRes.error.code == ecInvalidParams

        # Stop instance -> msUnloaded: replaceProtectedInput now succeeds.
        check e.stop("pi").tryGet.state == msUnloaded
        check e.replaceProtectedInput("pi", bytesOf(MarkerV2)).isOk

        # Next start delivers the updated protected input bytes.
        check e.start("pi").tryGet.state == msReady
        check lines(dir, "protected") ==
          @["file " & hex(Marker), "file " & hex(MarkerV2)]
        check reservedLeft(dir).len == 0
        for d in e.diagnostics():
          check Marker notin d
          check MarkerV2 notin d
        e.finish()
        if hosted:
          let (frames, hits) = traced()
          check frames > 0
          check hits == 0
          traceMarkers([])
          check noHostLeft()

    test "(BC-C7) engine.replaceProtectedInput refuses an instance without state_assignment":
      let cfg = piConfig(false, input = Opt.none(string))
      let e = fixtureEngine(cfg)
      var rec = probe(false)
      rec.stateAssignment = Opt.none(string)
      discard e.create(rec, "no-state").tryGet
      let r = e.replaceProtectedInput("no-state", bytesOf(MarkerV2))
      check r.isErr
      check r.error.code == ecInvalidParams
      e.finish()

    test "(BC-C7) host.runtimeReplaceProtectedInput enforces unloaded state and delivers new bytes on next start_module":
      # Null handle is ecInvalidParams.
      let nilRes = runtimeReplaceProtectedInput(nil, "pi", bytesOf(MarkerV3))
      check nilRes.isErr
      check nilRes.error.code == ecInvalidParams

      let hostWork = work / "host-replace"
      let hostState = hostWork / "state"
      removeDir(hostWork)
      let piDir = hostState / "p"
      createDir(piDir)
      writeFile(piDir / "probe.cmd", "protected\n")

      let appCfg = LcnAppConfig(
        runtime:
          LcnAppRuntime(work_dir: hostWork / "w", state_root: Opt.some(hostState)),
        policy: LcnAppPolicy(),
        orchestration: "client",
        modules: @[
          LcnAppModule(
            instance: "client",
            module: "client_module",
            implementation: LcnAppImplementation(
              kind: LcnAppImplementationKind.Direct_static,
              arm_Direct_static:
                LcnAppImplementationARDirectStaticMap(binding: "client"),
            ),
          ),
          LcnAppModule(
            instance: "pi",
            module: "probe_module",
            state_assignment: Opt.some("p"),
            implementation: LcnAppImplementation(
              kind: LcnAppImplementationKind.Direct_dynamic,
              arm_Direct_dynamic: LcnAppImplementationARDirectDynamicMap(
                artifact: LcnAppArtifact(
                  id: "probe",
                  local_path: probeLib,
                  hash: @probeDigest,
                  hash_suite: HashSuiteId,
                )
              ),
            ),
          ),
        ],
        protected_inputs:
          Opt.some(@[LcnAppProtectedInput(instance: "pi", input: bytesOf(Marker))]),
      )

      let cfgBytes = appCfg.encode.tryGet
      var rCfg = LogosRuntimeConfig(
        abiVersion: RuntimeHostAbiVersion,
        structSize: csize_t(sizeof(LogosRuntimeConfig)),
        configurationFormat: cstring(AppConfigFormat),
        configuration: cast[ptr UncheckedArray[uint8]](unsafeAddr cfgBytes[0]),
        configurationLen: csize_t(cfgBytes.len),
      )
      var rt: ptr LogosRuntimeHandle
      check ErrorCode(runtimeCreate(addr rCfg, addr rt).code) == ecOk

      # Before runtimeStart: ecNotReady.
      let beforeStart = runtimeReplaceProtectedInput(rt, "pi", bytesOf(MarkerV3))
      check beforeStart.isErr
      check beforeStart.error.code == ecNotReady

      let syms = clientTable()
      var symNames: seq[string]
      for (n, _) in syms:
        symNames.add(n)
      var cSyms = newSeq[LogosRuntimeNativeSymbol](syms.len)
      for i in 0 ..< syms.len:
        cSyms[i] = LogosRuntimeNativeSymbol(
          name: cstring(symNames[i]),
          address: cast[LogosRuntimeSymbolAddress](syms[i][1]),
        )
      var bnd = LogosRuntimeNativeBinding(
        abiVersion: RuntimeHostAbiVersion,
        structSize: csize_t(sizeof(LogosRuntimeNativeBinding)),
        binding: cstring("client"),
        symbols: cast[ptr UncheckedArray[LogosRuntimeNativeSymbol]](addr cSyms[0]),
        symbolCount: csize_t(cSyms.len),
      )
      check ErrorCode(runtimeRegisterBinding(rt, addr bnd).code) == ecOk
      let prevInits = clientInits.load
      check ErrorCode(runtimeStart(rt).code) == ecOk
      defer:
        discard runtimeRequestShutdown(rt)
        discard runtimeWaitForShutdown(rt)
        discard runtimeDestroy(rt)

      check clientInits.load > prevInits
      let rc = cast[ptr LogosRuntimeControlBinding](clients[
        (clientInits.load - 1) mod MaxClients
      ].load)
      check rc != nil

      # Start `pi` -> reads initial Marker.
      let startReq = encode(
        LogosNSRuntimeControlStartModuleRequest(
          module: "probe_module", instance: Opt.some("pi")
        )
      ).tryGet
      check rcCall(rc, "start_module", startReq).isAccepted
      check lines(piDir, "protected") == @["file " & hex(Marker)]

      # Refused while msReady (ecNotReady).
      let whileReady = runtimeReplaceProtectedInput(rt, "pi", bytesOf(MarkerV3))
      check whileReady.isErr
      check whileReady.error.code == ecNotReady

      # Stop `pi` -> wait for msUnloaded, replace protected input, restart -> reads MarkerV3.
      let stopReq = encode(
        LogosNSRuntimeControlStopModuleRequest(
          module: "probe_module", instance: Opt.some("pi")
        )
      ).tryGet
      check rcCall(rc, "stop_module", stopReq).isAccepted
      let listReq =
        encode(LogosNSRuntimeControlListModulesRequest(instance: Opt.some("pi"))).tryGet
      check waitUntil(
        proc(): bool =
          let l = rcCall(rc, "list_modules", listReq)
          if l.code != ecOk:
            return false
          let dec = LogosNSRuntimeControlListModulesResponse.decode(l.response)
          dec.isOk and dec.get.modules.len == 1 and
            dec.get.modules[0].state.kind == LogosNSRuntimeControlStateKind.Unloaded
      )
      check runtimeReplaceProtectedInput(rt, "pi", bytesOf(MarkerV3)).isOk

      check rcCall(rc, "start_module", startReq).isAccepted
      check lines(piDir, "protected") ==
        @["file " & hex(Marker), "file " & hex(MarkerV3)]
      check reservedLeft(piDir).len == 0

    test "[RUN-0849] (BC-C6) liblogos_runtime keeps strictly its 6 canonical RUN §13.3 exports":
      let src = readFile(repo / "src" / "liblogos_runtime.nim")
      var exported: seq[string] = @[]
      for line in src.splitLines:
        let tag = "{.exportc: \""
        let pos = line.find(tag)
        if pos >= 0 and "dynlib" in line:
          let start = pos + tag.len
          let stop = line.find('"', start)
          if stop > start:
            exported.add(line[start ..< stop])
      check exported ==
        @[
          "logos_runtime_create", "logos_runtime_register_binding",
          "logos_runtime_start", "logos_runtime_request_shutdown",
          "logos_runtime_wait_for_shutdown", "logos_runtime_destroy",
        ]
