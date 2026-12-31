## End-to-end verification of `docs/STANDALONE-APP.md` ("Hosting Logos Core in a
## Standalone C++20 Application") [IMPL].
##
## Extracts every contract (`counter_module.cddl`, `tally_module.cddl`), Rust
## module (`Cargo.toml`, `Cargo.lock`, `src/lib.rs`), C++20 module
## (`CMakeLists.txt`, `src/tally_impl.cpp`), C++20 host programs
## (`src/host_app.cpp`, `src/serve_app.cpp`, `src/runtime_host.hpp`), C++20 deployment
## config generator (`src/gen_config.cpp`), and `flake.nix` directly from
## `docs/STANDALONE-APP.md`:
##
## 1. Audits the extracted Rust, C++20 (the programs, `tally_impl.cpp`,
##    `gen_config.cpp`), and Nix blocks for contract, safety, CBOR config, and
##    Host Embedding ABI consistency, and runs `lcn-common describe` (including
##    `lcn_orchestrator.config`), `lcn-common exports`,
##    `lcn-common static-table`, `lcn-common logos-types`, and
##    `lcn-common logos-runtime` against the extracted contracts. The guide's
##    generator is compared with the stand-in that writes the configurations here:
##    the words both use, for whom it writes rules and with which lists, and the kind and
##    form of key. The guide's bridges are generated (DECISIONS G1438), so what the
##    generator copies from the files of `lcn-app-config` is left out of that, and it must
##    read every value of them. `lcn-node`, which can build the generator, compares the
##    rules that it writes by hand with those of `lcn-app-config`.
##    This test does not build the guide's C++ and Rust sources. It cannot check the
##    Rust SDK's version in the guide's `Cargo.lock` either: core does not pin that SDK.
## 2. Builds `liblogos_runtime` (`-d:lcnInProcessRemote`), builds
##    contract-identical `counter_module`, `tally_module`, and
##    `app_bridge` binaries plus a strict C++20 (`-std=c++20`) `host_app`
##    linking `liblogos_runtime` and `app_bridge_static.o`, generates the
##    tutorial's `app-config.cbor` and ML-DSA-65 `trust.cbor` bundles, and executes
##    both tutorial topologies.
##    The stand-in's bridge is a Nim module, and `host_app --serve` is the guide's
##    `serve_app`. It asks for the lists the generated class asks for, and
##    `tally_module` for the method it calls. All their rules, in both Runtimes, are the
##    ones that `bridgeNeeds` makes from a `.bridge` file with the guide's lists. Both
##    examples:
##    - Example 1 (All-Local): `app_bridge` (`direct_static`),
##      `tally_module` (`direct_dynamic`), and `counter_module`
##      (`hosted_dynamic` inside `logos-module-host`), delivering live
##      `counter.ticked_event` callbacks and typed results to `host_app`.
##    - Example 2 (Two Separate Runtimes): `--serve` Runtime exporting
##      `counter_module` over `logos.remote.tls-tcp`, consumed transparently via
##      `remote.facades` across two client runs (`40 -> 80`), followed by a
##      clean `SIGTERM` shutdown.

when defined(linux) or defined(macosx):
  import
    std/[algorithm, os, osproc, posix, sequtils, sets, streams, strutils, tables, times]
  import results
  import unittest2
  import ./support/[bridgepolicy, requirelog, roomytransport]
  import logos_sdk_common/base/hex
  import logos_sdk_common/cbor
  import logos_sdk_common/codegen/describe
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/iface/accept
  import logos_sdk_common/testing/testdirs
  import logos_sdk/testing/[kitbuild, kitdirs]
  import ../src/logos_core/orchestration
  import ../src/logos_core/remote/carrier_types
  import ../src/logos_core/runtime/host_config_types
  from ../src/logos_core/runtime/plumbing import newRuntimeInstanceId
  import ../src/logos_core/testing/[modulehostbuild, sanitizerenv, shortdir, slowdown]
  import ../src/logos_core/transport/tls/mldsa65

  const LibExt = (when defined(macosx): "dylib" else: "so")

  let
    repo = repoRoot(1)
    guidePath = repo / "docs" / "STANDALONE-APP.md"
    work = scratchBase(repo / "build") / "host-tutorial" / kitVariant
    nimExe = getCurrentCompilerExe()

  proc cCompiler(): string =
    when defined(macosx) and (defined(asan) or defined(tsan)):
      let (path, code) = execCmdEx("env -u DEVELOPER_DIR /usr/bin/xcrun --find clang")
      doAssert code == 0, "sanitizer builds on macOS need Xcode"
      path.strip
    elif defined(msan):
      "clang"
    else:
      getEnv("CC", "cc")

  proc cxxCompiler(): string =
    when defined(macosx) and (defined(asan) or defined(tsan)):
      let (path, code) = execCmdEx("env -u DEVELOPER_DIR /usr/bin/xcrun --find clang++")
      doAssert code == 0, "sanitizer builds on macOS need Xcode"
      path.strip
    elif defined(msan):
      "clang++"
    else:
      getEnv("CXX", "c++")

  proc sanitizerNimFlags(source: string): seq[string] =
    ## [IMPL] A source under the checkout reads the root config.nims, which turns `-d:asan`
    ## or `-d:tsan` into the sanitizer flags and compiles `tests/support/sanitizers.c`
    ## itself (hostbuild and kitbuild pass only the define for that reason). Naming
    ## sanitizers.c here too linked it twice ("multiple definition of
    ## `__asan_default_options'"). A source outside the checkout (`LCN_TMP_DIR`
    ## elsewhere) reads no such file and gets the flags from here.
    when defined(asan) or defined(tsan):
      if source.absolutePath.isRelativeTo(repo):
        return @[(when defined(asan): "-d:asan" else: "-d:tsan")]
    when defined(asan):
      @[
        "-d:asan",
        "-d:useMalloc",
        "--debugger:native",
        "--compile:" & (repo / "tests" / "support" / "sanitizers.c"),
        "--passC:-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -O1",
        "--passL:-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -O1",
      ]
    elif defined(tsan):
      @[
        "-d:tsan",
        "-d:useMalloc",
        "--debugger:native",
        "--compile:" & (repo / "tests" / "support" / "sanitizers.c"),
        "--passC:-fsanitize=thread -fno-sanitize-recover=all -fno-omit-frame-pointer -O1",
        "--passL:-fsanitize=thread -fno-sanitize-recover=all -fno-omit-frame-pointer -O1",
      ]
    else:
      @[]

  proc sanitizerLinkFlags(): seq[string] =
    when defined(asan):
      @[
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
        "-fno-omit-frame-pointer",
      ]
    elif defined(tsan):
      @["-fsanitize=thread", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
    else:
      @[]

  proc macosXcodeNimFlags(): seq[string] =
    when defined(macosx) and (defined(asan) or defined(tsan)):
      let cc = cCompiler()
      @["--cc:clang", "--clang.exe:" & cc, "--clang.linkerexe:" & cc]
    else:
      @[]

  proc nimPathsFromRepo(): seq[string] =
    let pf = repo / "nimble.paths"
    if fileExists(pf):
      for raw in readFile(pf).splitLines:
        var line = raw.strip
        if line.startsWith("--path:"):
          line.removePrefix("--path:")
          line = line.strip(chars = {'"'})
          result.add("--path:" & line)
    let srcFlag = "--path:" & (repo / "src")
    if srcFlag notin result:
      result.add(srcFlag)

  proc extractBlocks(mdPath: string): Table[string, string] =
    var
      info = ""
      text = ""
      inside = false
    for line in readFile(mdPath).splitLines:
      let trimmed = line.strip
      if trimmed.startsWith("```"):
        if inside:
          if info.len > 0:
            result[info] = text
          inside = false
        else:
          info = trimmed[3 .. ^1].strip
          text = ""
          inside = true
      elif inside:
        text.add(line & "\n")

  proc runArgs(args: seq[string], dir: string): tuple[output: string, code: int] =
    let (output, code) =
      execCmdEx(quoteShellCommand(args), options = {poStdErrToStdOut}, workingDir = dir)
    checkpoint(args.join(" ") & "\n" & output)
    (output, code)

  proc freePort(): uint16 =
    let fd = socket(posix.AF_INET, posix.SOCK_STREAM, 0)
    doAssert fd.cint >= 0
    defer:
      discard posix.close(fd)
    var one: cint = 1
    discard setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, addr one, SockLen(sizeof(one)))
    var sa: Sockaddr_in
    sa.sin_family = TSa_Family(posix.AF_INET)
    sa.sin_port = posix.htons(0'u16)
    sa.sin_addr.s_addr = posix.htonl(0x7f000001'u32)
    doAssert bindSocket(fd, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) == 0
    var ln = SockLen(sizeof(sa))
    doAssert getsockname(fd, cast[ptr SockAddr](addr sa), addr ln) == 0
    posix.ntohs(sa.sin_port)

  proc fileBytes(path: string): seq[byte] =
    let s = readFile(path)
    if s.len == 0:
      @[]
    else:
      @(s.toOpenArrayByte(0, s.high))

  proc writeFileMode(path: string, data: openArray[byte], mode: Mode) =
    createDir(path.parentDir)
    if fileExists(path) or symlinkExists(path):
      removeFile(path)
    var f: File
    doAssert open(f, path, fmWrite)
    if data.len > 0:
      doAssert f.writeBytes(data, 0, data.len) == data.len
    f.close()
    doAssert chmod(cstring(path), mode) == 0

  proc contractRoot(cddlPath: string): seq[byte] =
    @(acceptContractSet(readFile(cddlPath)).tryGet.primary.root)

  proc cmpBytes(a, b: seq[byte]): int =
    for i in 0 ..< min(a.len, b.len):
      if a[i] != b[i]:
        return cmp(int(a[i]), int(b[i]))
    cmp(a.len, b.len)

  proc cset[T](xs: openArray[T]): seq[T] =
    result = @xs
    result.sort(
      proc(x, y: T): int =
        cmpBytes(encodeCbor(toCbor(x)), encodeCbor(toCbor(y)))
    )

  proc csetStrings(xs: openArray[string]): seq[string] =
    result = @xs
    result.sort(
      proc(x, y: string): int =
        cmpBytes(encodeCbor(cbor(x)), encodeCbor(cbor(y)))
    )

  proc declName(s: string): LcnApDecl =
    LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: s)

  proc exactContract(root: seq[byte]): LcnApProviderAccessContractChoice =
    LcnApProviderAccessContractChoice(
      kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
      arm_logos_Schema_commitment: SchemaCommitment(schema_root: root),
    )

  proc paScope(
      contract: LcnApProviderAccessContractChoice,
      actions: openArray[LcnApActionKind],
      access = Opt.none(LcnApAccess),
  ): LcnApScope =
    var acts: seq[LcnApAction]
    for a in actions:
      acts.add(LcnApAction(kind: a))
    LcnApScope(
      kind: LcnApScopeKind.lcn_Ap_provider_access,
      arm_lcn_Ap_provider_access:
        LcnApProviderAccess(contract: contract, actions: cset(acts), access: access),
    )

  proc rcScope(methods: seq[LcnApDecl]): LcnApScope =
    LcnApScope(
      kind: LcnApScopeKind.lcn_Ap_runtime_control,
      arm_lcn_Ap_runtime_control: LcnApRuntimeControl(methods: Opt.some(methods)),
    )

  proc allowRule(subject: LcnApSubject, scopes: openArray[LcnApScope]): LcnApRule =
    LcnApRule(
      kind: LcnApRuleKind.lcn_Ap_allow,
      arm_lcn_Ap_allow: LcnApAllow(subject: subject, scopes: cset(scopes)),
    )

  type Asking = enum
    ## The guide's modules that open routes.
    AppBridge ## of `host_app`
    ServeBridge ## of `serve_app`
    Tally ## no bridge, but its rules are of the same form

  proc needsOf(
      who: Asking,
      counterCddl, tallyCddl: string,
      runtime = "",
      counter = localProvider("counter", "counter"),
  ): LcnAppBridge =
    ## What `lcn-common bridge` with the guide's lists and then `lcn-app-config bridge`
    ## make for `who`, in the Runtime `runtime`, with counter_module at `counter`.
    proc described(cddl: string): Described =
      described(acceptContractSet(readFile(cddl)).tryGet)

    proc counterBound(lists: string): BridgeBinding =
      let reach = if counter.facade: "facade" else: "local"
      bound(
        "counter=counter_module.lcnbd,reach=" & reach & "," & lists,
        described(counterCddl),
      )

    let b =
      case who
      of AppBridge:
        makeBridge(
          "app_bridge",
          @[
            counterBound("methods=get"),
            bound("tally=tally_module.lcnbd", described(tallyCddl)),
          ],
          newSeq[string](),
        ).tryGet
      of ServeBridge:
        makeBridge(
          "app_bridge",
          @[counterBound("methods=get,events=")],
          @["list_modules", "set_provider_export"],
        ).tryGet
      of Tally:
        makeBridge(
          "tally_module", @[counterBound("methods=increment,events=")], newSeq[string]()
        ).tryGet
    var providers = @[counter]
    if who == AppBridge:
      providers.add(localProvider("tally", "tally"))
    bridgeNeeds(
      readBridge(encodeBridge(b).tryGet).tryGet,
      BridgePlace(
        instance: (if who == Tally: "tally" else: "bridge"),
        runtime: runtime,
        providers: providers,
      ),
    ).tryGet

  proc defaultsWith(
      own: seq[LcnOrchestratorDefault], bridge: Opt[LcnAppBridge]
  ): OrchestratorSettings =
    ## The orchestrator's settings with `own`, and the bridge's default after them.
    result = OrchestratorSettings(
      authority: Opt.some(
        LcnOrchestratorTarget(module: "logos_capability_authority", instance: "ca")
      ),
      defaults: Opt.some(own),
    )
    if bridge.isSome:
      let d = bridge.get.orchestrator_default
      result.defaults.get.add(
        LcnOrchestratorDefault(module: d.module, instance: d.instance)
      )

  proc baseCaAndOrchRules(
      s: OrchestratorSettings, bridge = Opt.none(LcnAppBridge)
  ): seq[LcnApRule] =
    ## With `bridge`, its generated scope lets the orchestrator start it.
    let needs = orchestratorNeeds(s).tryGet
    var orchMethods: seq[LcnApDecl]
    var seen: seq[string]
    for m in needs.everyInstance:
      if m notin seen:
        seen.add(m)
        orchMethods.add(declName(m))
    var starts: seq[string]
    for o in needs.origins:
      if o.methodName notin seen:
        seen.add(o.methodName)
        orchMethods.add(declName(o.methodName))
      if o.methodName == "start_module" and o.instance notin starts and
          (bridge.isNone or o.instance != bridge.get.orchestrator_default.instance):
        starts.add(o.instance)
    var orchScopes = @[
      rcScope(cset(orchMethods)),
      LcnApScope(
        kind: LcnApScopeKind.lcn_Ap_module_execution,
        arm_lcn_Ap_module_execution: LcnApModuleExecution(
          targets: LcnApSelector(instances: Opt.some(csetStrings(starts))),
          actions: @[
            LcnApModuleExecutionActionsLIChoice(
              kind: LcnApModuleExecutionActionsLIChoiceKind.Start
            )
          ],
        ),
      ),
    ]
    if bridge.isSome:
      orchScopes.add(bridge.get.orchestrator_scope)
    @[
      allowRule(
        LcnApSubject(modules: Opt.some(@["logos_capability_authority"])),
        [
          paScope(
            LcnApProviderAccessContractChoice(
              kind: LcnApProviderAccessContractChoiceKind.Capability_authority
            ),
            [LcnApActionKind.Publish_event],
            access = Opt.some(
              LcnApAccess(publish_events: Opt.some(@[declName("observed_change")]))
            ),
          )
        ],
      ),
      allowRule(LcnApSubject(instances: Opt.some(@["orch"])), orchScopes),
    ]

  proc staticModule(instance, module, binding: string): LcnAppModule =
    LcnAppModule(
      instance: instance,
      module: module,
      implementation: LcnAppImplementation(
        kind: LcnAppImplementationKind.Direct_static,
        arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: binding),
      ),
      state_assignment: Opt.some(instance),
    )

  proc dynamicModule(
      instance, module, libPath: string, root: seq[byte], hosted = false
  ): LcnAppModule =
    let realLib = expandFilename(libPath)
    let art = LcnAppArtifact(
      id: instance, local_path: realLib, hash: @(blake3(fileBytes(realLib)))
    )
    let impl =
      if hosted:
        LcnAppImplementation(
          kind: LcnAppImplementationKind.Process_hosted_dynamic,
          arm_Process_hosted_dynamic:
            LcnAppImplementationARProcessHostedDynamicMap(artifact: art),
        )
      else:
        LcnAppImplementation(
          kind: LcnAppImplementationKind.Direct_dynamic,
          arm_Direct_dynamic: LcnAppImplementationARDirectDynamicMap(artifact: art),
        )
    LcnAppModule(
      instance: instance,
      module: module,
      implementation: impl,
      primary_contract: Opt.some(SchemaCommitment(schema_root: root)),
      state_assignment: Opt.some(instance),
    )

  proc orchModule(s: OrchestratorSettings): LcnAppModule =
    result = staticModule("orch", OrchestratorModule, OrchestratorBinding)
    result.configuration = Opt.some(orchestratorDeclaration().tryGet)
    result.provisioned_configuration = Opt.some(encodeSettings(s).tryGet)

  type TutorialIdentity = object
    id: string
    pkcs8: seq[byte]
    cert: seq[byte]
    spki: seq[byte]
    anchorId: string

  proc makeTutorialIdentity(): TutorialIdentity =
    let id = newRuntimeInstanceId()
    let key = newMlDsa65Key().tryGet
    defer:
      key.free()
    let nowSec = getTime().toUnix()
    let cert = key.selfSignedCertificate(
      CertificateOptions(
        commonName: "logos runtime " & id,
        notBefore: nowSec - 3600,
        notAfter: nowSec + 365 * 86400,
        keyUsage: "critical,digitalSignature",
        extendedKeyUsage: "",
      )
    ).tryGet
    TutorialIdentity(
      id: id,
      pkcs8: key.toPkcs8().tryGet,
      cert: cert,
      spki: key.spkiDer().tryGet,
      anchorId: blake3(cert).toHex,
    )

  proc snapshotForPeer(peer: TutorialIdentity): seq[byte] =
    LcnRchMessage(
      kind: LcnRchMessageKind.lcn_Rch_snapshot,
      arm_lcn_Rch_snapshot: LcnRchSnapshot(
        revision: 1'u64,
        anchors: @[LcnRchAnchor(id: peer.anchorId, certificate: peer.cert)],
        records: @[
          LcnRchRecord(
            runtime_instance_id: peer.id,
            revision: 1'u64,
            status: LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Active),
            anchor: Opt.some(peer.anchorId),
            keys: @[peer.spki],
          )
        ],
      ),
    ).encode().tryGet

  proc writeLocalTutorialConfig(
      outDir, stateBase, counterCddl, tallyCddl, counterLib, tallyLib, moduleHost:
        string,
      copied = true,
  ) =
    ## Without `copied`, only what the guide's generator writes by itself, and not what it
    ## copies from the files of `lcn-app-config`.
    createDir(outDir)
    createDir(stateBase)
    let
      outAbs = expandFilename(outDir)
      baseAbs = expandFilename(stateBase)
      counterRoot = contractRoot(counterCddl)
      tallyRoot = contractRoot(tallyCddl)
      bridge =
        if copied:
          Opt.some(needsOf(AppBridge, counterCddl, tallyCddl))
        else:
          Opt.none(LcnAppBridge)
      orchSet = defaultsWith(
        @[
          LcnOrchestratorDefault(module: "counter_module", instance: "counter"),
          LcnOrchestratorDefault(module: "tally_module", instance: "tally"),
        ],
        bridge,
      )
    var rules = baseCaAndOrchRules(orchSet, bridge)
    rules.add(needsOf(Tally, counterCddl, tallyCddl).rules)
    if bridge.isSome:
      rules.add(bridge.get.rules)
    let rt = LcnAppRuntime(
      work_dir: baseAbs / "work",
      state_root: Opt.some(baseAbs / "state"),
      store_dir: Opt.some(baseAbs / "store"),
      module_host: Opt.some(expandFilename(moduleHost)),
      module_host_env: Opt.some(@SanitizerEnv),
    )
    var cfg = LcnAppConfig(
      runtime: rt,
      policy: LcnAppPolicy(
        kind: LcnAppPolicyKind.Capability_authority,
        arm_Capability_authority: LcnAppPolicyARCapabilityAuthorityMap(
          authority: "ca",
          policy: LcnAuthorityPolicy(
            source: "tutorial.local",
            decision_validity_ms: Opt.some(600_000'u64),
            rules: cset(rules),
          ),
        ),
      ),
      orchestration: "orch",
      # [IMPL] The test's own deployments: a route to the hosted counter and the
      # remote legs run a Hello (`roomytransport`).
      transport:
        Opt.some(LcnAppTransport(hello_timeout_ms: Opt.some(uint32(RoomyHelloMs)))),
      builtin_orchestrator: Opt.some(true),
      modules: @[
        orchModule(orchSet),
        staticModule("ca", "logos_capability_authority", "logos_capability_authority"),
        dynamicModule(
          "counter", "counter_module", counterLib, counterRoot, hosted = true
        ),
        dynamicModule("tally", "tally_module", tallyLib, tallyRoot, hosted = false),
      ],
    )
    if bridge.isSome:
      cfg.core_version = Opt.some(bridge.get.core_version)
      cfg.modules.add(bridge.get.module)
    writeFileMode(outAbs / "app-config.cbor", cfg.encode().tryGet, Mode(0o644))

  proc writeRemoteTutorialConfigs(
      outDir, stateBase, counterCddl, tallyCddl, counterLib, tallyLib, host: string,
      port: uint16,
      copied = true,
  ) =
    ## Without `copied`, only what the guide's generator writes by itself. The rules of
    ## the client's modules are in both: they name the Runtimes, which it makes.
    createDir(outDir)
    createDir(stateBase)
    let
      outAbs = expandFilename(outDir)
      baseAbs = expandFilename(stateBase)
      counterRoot = contractRoot(counterCddl)
      tallyRoot = contractRoot(tallyCddl)
      clientId = makeTutorialIdentity()
      serverId = makeTutorialIdentity()
      srvDir = outAbs / "server"
      cliDir = outAbs / "client"
      srvBase = baseAbs / "server"
      cliBase = baseAbs / "client"

    writeFileMode(srvDir / "key.p8", serverId.pkcs8, Mode(0o600))
    writeFileMode(srvDir / "cert.der", serverId.cert, Mode(0o644))
    writeFileMode(srvDir / "trust.cbor", snapshotForPeer(clientId), Mode(0o600))

    writeFileMode(cliDir / "key.p8", clientId.pkcs8, Mode(0o600))
    writeFileMode(cliDir / "cert.der", clientId.cert, Mode(0o644))
    writeFileMode(cliDir / "trust.cbor", snapshotForPeer(serverId), Mode(0o600))

    let tlsAddr = LcnRtRemoteListenerAddress(
      kind: LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address,
      arm_lcn_Rt_tls_tcp_runtime_address: LcnRtTlsTcpRuntimeAddress(
        host: host, port: port, profile: "logos.remote.tls-tcp"
      ),
    )

    # The server's one listener is that of its Runtime Control too.
    let
      listener = LcnApRemoteAddress(
        kind: LcnApRemoteAddressKind.Tls_tcp,
        arm_Tls_tcp: LcnApRemoteAddressARTlsTcpMap(
          profile: "logos.remote.tls-tcp", host: host, port: port
        ),
      )
      there = facadeProvider(
        "counter",
        "counter_module",
        LcnAppProvider(
          runtime_instance_id: serverId.id,
          instance: "counter",
          module: Opt.some("counter_module"),
          control: listener,
          listener: listener,
        ),
      )
      app = needsOf(AppBridge, counterCddl, tallyCddl, clientId.id, there)
      tally = needsOf(Tally, counterCddl, tallyCddl, clientId.id, there)
      (appCopied, serve) =
        if copied:
          (Opt.some(app), Opt.some(needsOf(ServeBridge, counterCddl, tallyCddl)))
        else:
          (Opt.none(LcnAppBridge), Opt.none(LcnAppBridge))

    let srvOrch = defaultsWith(
      @[LcnOrchestratorDefault(module: "counter_module", instance: "counter")], serve
    )
    var srvRules = baseCaAndOrchRules(srvOrch, serve)
    # What `lcn-app-config` asks of the server's operator, for the client's two modules.
    for needs in [app, tally]:
      srvRules.add(needs.operators.get[0].rules)
    if serve.isSome:
      srvRules.add(serve.get.rules)
    var srvCfg = LcnAppConfig(
      runtime: LcnAppRuntime(
        work_dir: srvBase / "work",
        state_root: Opt.some(srvBase / "state"),
        store_dir: Opt.some(srvBase / "store"),
        runtime_instance_id: Opt.some(serverId.id),
      ),
      policy: LcnAppPolicy(
        kind: LcnAppPolicyKind.Capability_authority,
        arm_Capability_authority: LcnAppPolicyARCapabilityAuthorityMap(
          authority: "ca",
          policy: LcnAuthorityPolicy(
            source: "tutorial.remote-server",
            decision_validity_ms: Opt.some(600_000'u64),
            rules: cset(srvRules),
          ),
        ),
      ),
      orchestration: "orch",
      transport:
        Opt.some(LcnAppTransport(hello_timeout_ms: Opt.some(uint32(RoomyHelloMs)))),
      builtin_orchestrator: Opt.some(true),
      modules: @[
        orchModule(srvOrch),
        staticModule("ca", "logos_capability_authority", "logos_capability_authority"),
        dynamicModule(
          "counter", "counter_module", counterLib, counterRoot, hosted = false
        ),
      ],
      remote: Opt.some(
        LcnAppRemote(
          snapshot_file: Opt.some(srvDir / "trust.cbor"),
          in_process: Opt.some(
            LcnAppRemoteInProcess(
              key_file: srvDir / "key.p8",
              certificate_file: Opt.some(srvDir / "cert.der"),
            )
          ),
          listeners: Opt.some(
            @[
              LcnRcRemoteListenerRecord(
                address: tlsAddr, enabled: true, runtime_control_enabled: true
              )
            ]
          ),
        )
      ),
    )
    if serve.isSome:
      srvCfg.core_version = Opt.some(serve.get.core_version)
      srvCfg.modules.add(serve.get.module)
    writeFileMode(srvDir / "app-config.cbor", srvCfg.encode().tryGet, Mode(0o644))

    let cliOrch = defaultsWith(
      @[LcnOrchestratorDefault(module: "tally_module", instance: "tally")], appCopied
    )
    let cliRules = baseCaAndOrchRules(cliOrch, appCopied) & app.rules & tally.rules
    var cliCfg = LcnAppConfig(
      runtime: LcnAppRuntime(
        work_dir: cliBase / "work",
        state_root: Opt.some(cliBase / "state"),
        store_dir: Opt.some(cliBase / "store"),
        runtime_instance_id: Opt.some(clientId.id),
      ),
      policy: LcnAppPolicy(
        kind: LcnAppPolicyKind.Capability_authority,
        arm_Capability_authority: LcnAppPolicyARCapabilityAuthorityMap(
          authority: "ca",
          policy: LcnAuthorityPolicy(
            source: "tutorial.remote-client",
            decision_validity_ms: Opt.some(600_000'u64),
            rules: cset(cliRules),
          ),
        ),
      ),
      orchestration: "orch",
      transport:
        Opt.some(LcnAppTransport(hello_timeout_ms: Opt.some(uint32(RoomyHelloMs)))),
      builtin_orchestrator: Opt.some(true),
      modules: @[
        orchModule(cliOrch),
        staticModule("ca", "logos_capability_authority", "logos_capability_authority"),
        dynamicModule("tally", "tally_module", tallyLib, tallyRoot, hosted = false),
      ],
      remote: Opt.some(
        LcnAppRemote(
          snapshot_file: Opt.some(cliDir / "trust.cbor"),
          in_process: Opt.some(
            LcnAppRemoteInProcess(
              key_file: cliDir / "key.p8",
              certificate_file: Opt.some(cliDir / "cert.der"),
            )
          ),
          # [IMPL; G1200, G797] Each call of the facade's refresh waits up to 5 s times
          # `min(Slow, 3)`, as the remote pair's do: under ASan on a shared CI runner the
          # client's `wait_ready` ran out (45 s), its last error this call's 5 s.
          facade_refresh_timeout_ms: Opt.some(uint32(5_000 * min(Slow, 3))),
          facades: Opt.some(
            @[
              LcnAppRemoteFacade(
                provider: "remote-counter",
                module: "counter_module",
                primary_contract: SchemaCommitment(schema_root: counterRoot),
                target: LcnAppRemoteFacadeTarget(
                  runtime_instance_id: serverId.id,
                  address: tlsAddr,
                  module: Opt.some("counter_module"),
                ),
                started: Opt.some(true),
              )
            ]
          ),
        )
      ),
    )
    if appCopied.isSome:
      cliCfg.core_version = Opt.some(app.core_version)
      cliCfg.modules.add(app.module)
    writeFileMode(cliDir / "app-config.cbor", cliCfg.encode().tryGet, Mode(0o644))

  proc cppStrings(source: string): HashSet[string] =
    ## The string literals of a C++ source, without its `//` comments. The guide's
    ## sources have no raw strings and no quote character literals.
    for raw in source.splitLines:
      var i = 0
      while i < raw.len:
        if raw[i] == '/' and i + 1 < raw.len and raw[i + 1] == '/':
          break
        if raw[i] == '"':
          var word = ""
          inc i
          while i < raw.len and raw[i] != '"':
            if raw[i] == '\\':
              inc i
            if i < raw.len:
              word.add(raw[i])
            inc i
          result.incl(word)
        inc i

  proc field(v: CborValue, name: string): CborValue =
    for (key, value) in v.entries:
      if key.text == name:
        return value
    raiseAssert "no field " & name

  proc fixedWords(config: CborValue): HashSet[string] =
    ## The map keys and text values of a stand-in's file that the guide's generator must
    ## write too. Left out: what differs per run (paths, ids, digests, the host), the
    ## commitment's three names, which the generator takes from its generated header, and
    ## the settings that only this test needs (longer waits, the sanitizers' variables).
    const own = [
      "hello_timeout_ms", "facade_refresh_timeout_ms", "commitment_model",
      "hash_profile",
    ]
    var words: HashSet[string]
    var todo = @[config]
    while todo.len > 0:
      let v = todo.pop()
      case v.kind
      of ckArray:
        todo.add(v.items)
      of ckMap:
        for (key, value) in v.entries:
          if key.text notin own:
            words.incl(key.text)
            todo.add(value)
      of ckText:
        if '/' notin v.text and v.text notin SanitizerEnv and v.text != "127.0.0.1" and
            v.text.count('-') != 4 and not v.text.allCharsInSet(HexDigits):
          words.incl(v.text)
      else:
        discard
    words

  proc between(s, first, last: string, start = 0): string =
    let a = s.find(first, start)
    doAssert a >= 0, "the guide no longer has " & first
    let b = s.find(last, a + first.len)
    doAssert b >= 0, "the guide has no " & last & " after " & first
    s[a + first.len ..< b]

  const
    CounterStandinNim = """
import std/[locks, tables]
import results
import ../generated/counter_module_kit

type Counter = ref object
  services: ModuleServices
  lock: Lock
  totals: Table[string, uint64]

proc initModule(
    _: type Counter, init: ModuleInit
): Result[Counter, InvocationFailure] {.gcsafe, raises: [].} =
  let m = Counter(services: init.services)
  initLock(m.lock)
  ok(m)

proc destroyModule(m: Counter) {.gcsafe, raises: [].} =
  deinitLock(m.lock)

proc increment(
    m: Counter, req: CounterIncrementRequest
): Result[CounterIncrementResponse, InvocationFailure] {.gcsafe, raises: [].} =
  if req.step == 0:
    return err(failure(ecInvalidParams, "step must be positive"))
  var nextTotal: uint64
  withLock(m.lock):
    nextTotal = m.totals.getOrDefault(req.key, 0'u64) + req.step
    m.totals[req.key] = nextTotal
  discard m.services.publish(CounterTickedEvent(key: req.key, total: nextTotal))
  ok(CounterIncrementResponse(key: req.key, total: nextTotal))

proc get(
    m: Counter, req: CounterGetRequest
): Result[CounterGetResponse, InvocationFailure] {.gcsafe, raises: [].} =
  var cur: uint64
  withLock(m.lock):
    cur = m.totals.getOrDefault(req.key, 0'u64)
  ok(CounterGetResponse(key: req.key, total: cur))

exportCounterModule(Counter)
"""

    TallyStandinNim = """
import std/locks
import results
import logos_sdk_common/cbor
import logos_sdk_common/iface/accept
import logos_sdk/kit/routes
import ./asks
import ../generated/[counter_module_calls, tally_module_kit]

const CounterCddl = staticRead("../contracts/counter_module.cddl")

proc schemaBytes(cddl: string): seq[byte] {.gcsafe, raises: [].} =
  encodeCbor(
    cborMap(
      [
        (cbor("schema"), cbor(cddl)),
        (cbor("interface_schemas"), cborArray()),
        (cbor("supporting_schemas"), cborArray()),
      ]
    )
  )

type Tally = ref object
  lock: Lock
  routes: RouteSet
  counter: RouteHandle
  hasCounter: bool
  counterRoot: ContractRoot
  counterSchema: seq[byte]

proc initModule(
    _: type Tally, init: ModuleInit
): Result[Tally, InvocationFailure] {.gcsafe, raises: [].} =
  let cs = acceptContractSet(CounterCddl).valueOr:
    return err(failure(ecInvalidParams, error))
  let rs = newRouteSet(init.services).valueOr:
    return err(error)
  let m = Tally(
    routes: rs,
    counterRoot: cs.primary.root,
    counterSchema: schemaBytes(CounterCddl),
  )
  initLock(m.lock)
  ok(m)

proc destroyModule(m: Tally) {.gcsafe, raises: [].} =
  withLock(m.lock):
    m.hasCounter = false
    m.counter = nil
  discard m.routes.close()
  deinitLock(m.lock)

proc ensureRoute(m: Tally): Result[RouteHandle, InvocationFailure] {.gcsafe, raises: [].} =
  if m.hasCounter:
    return ok(m.counter)
  let opened = m.routes.openRoute(
    m.counterRoot, m.counterSchema, access = asks(CounterCddl, @["counter.increment"], @[])
  ).valueOr:
    return err(error)
  if opened.routes.len != 1 or opened.routes[0].handle.isErr:
    return err(failure(ecNotReady, "expected 1 counter_module provider"))
  m.counter = opened.routes[0].handle.get
  m.hasCounter = true
  ok(m.counter)

proc record_batch(
    m: Tally, req: TallyRecordBatchRequest
): Result[TallyRecordBatchResponse, InvocationFailure] {.gcsafe, raises: [].} =
  if req.steps.len == 0:
    return err(failure(ecInvalidParams, "steps must not be empty"))
  var latest = 0'u64
  withLock(m.lock):
    let route = m.ensureRoute().valueOr:
      return err(error)
    for step in req.steps:
      let resp = invoke(
        route, CounterIncrementRequest(key: req.key, step: step)
      ).valueOr:
        return err(error)
      latest = resp.total
  ok(
    TallyRecordBatchResponse(
      key: req.key, count: uint64(req.steps.len), latest_total: latest
    )
  )

exportTallyModule(Tally)
"""

    AppBridgeHeader = """
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*app_bridge_tick_cb_t)(
    const char* key, uint64_t total, void* userdata);

void app_bridge_set_tick_callback(app_bridge_tick_cb_t cb, void* userdata);

int32_t app_bridge_wait_ready(uint32_t timeout_ms, char* err, size_t err_cap);

int32_t app_bridge_record_batch(
    const char* key,
    const uint64_t* steps,
    size_t steps_len,
    uint64_t* out_count,
    uint64_t* out_latest_total,
    char* err,
    size_t err_cap);

int32_t app_bridge_get_counter(
    const char* key, uint64_t* out_total, char* err, size_t err_cap);

int32_t app_bridge_export_counter(
    const char* listen_host,
    uint16_t port,
    uint32_t timeout_ms,
    char* out_provider,
    size_t provider_cap,
    char* err,
    size_t err_cap);

#ifdef __cplusplus
}
#endif
"""

    AsksNim = """
import results
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, surface]

proc asks*(
    cddl: string, methods, events: seq[string]
): LogosNSRuntimeControlRouteAccess {.gcsafe, raises: [].} =
  ## Exactly these declarations of the contract, as a generated bridge asks for its
  ## file's lists, and the guide's `tally_module` for the method it calls: the rules
  ## allow a route with no other list.
  proc roots(names: seq[string]): Opt[seq[seq[byte]]] {.gcsafe, raises: [].} =
    var found: seq[seq[byte]]
    let cs = acceptContractSet(cddl)
    for name in names:
      if cs.isOk and cs.get.primary.model.find(name).isSome:
        found.add(
          @(declarationRoot(cs.get.primary.model, cs.get.primary.model.find(name).get))
        )
    Opt.some(found)

  LogosNSRuntimeControlRouteAccess(
    methods: roots(methods), publish_events: roots(events), subscribe_events: roots(events)
  )
"""

    AppBridgeStandinNim = """
import std/[locks, os, times]
import results
import logos_sdk_common/cbor
import logos_sdk_common/iface/accept
import logos_sdk/kit/routes
import ./asks
import ../generated/[
  app_bridge_kit,
  counter_module_calls,
  tally_module_calls,
]

const
  CounterCddl = staticRead("../contracts/counter_module.cddl")
  TallyCddl = staticRead("../contracts/tally_module.cddl")

proc schemaBytes(cddl: string): seq[byte] {.gcsafe, raises: [].} =
  encodeCbor(
    cborMap(
      [
        (cbor("schema"), cbor(cddl)),
        (cbor("interface_schemas"), cborArray()),
        (cbor("supporting_schemas"), cborArray()),
      ]
    )
  )

type
  TickCb = proc(key: cstring, total: uint64, userdata: pointer) {.
    cdecl, gcsafe, raises: []
  .}

  BridgeShared = object
    active: bool
    routes: RouteSet
    counter: RouteHandle
    tally: RouteHandle
    sub: Subscription
    hasCounter: bool
    hasTally: bool
    hasSub: bool
    counterRoot: ContractRoot
    tallyRoot: ContractRoot

  AppBridge = ref object
    routes: RouteSet

var
  gLock: Lock
  gState {.guard: gLock.}: BridgeShared
  gCbLock: Lock
  gTickCb {.guard: gCbLock.}: TickCb
  gTickUser {.guard: gCbLock.}: pointer

initLock(gLock)
initLock(gCbLock)

proc writeCStr(buf: cstring, cap: csize_t, s: string) {.gcsafe, raises: [].} =
  if buf.isNil or cap == 0:
    return
  let n = min(s.len, int(cap) - 1)
  var dst = cast[ptr UncheckedArray[char]](buf)
  for i in 0 ..< n:
    dst[i] = s[i]
  dst[n] = '\0'

proc onTick(ev: CounterTickedEvent, user: pointer) {.nimcall, gcsafe, raises: [].} =
  discard user
  var cb: TickCb
  var ud: pointer
  withLock(gCbLock):
    cb = gTickCb
    ud = gTickUser
  if not cb.isNil:
    cb(cstring(ev.key), ev.total, ud)

proc initModule(
    _: type AppBridge, init: ModuleInit
): Result[AppBridge, InvocationFailure] {.gcsafe, raises: [].} =
  let ccs = acceptContractSet(CounterCddl).valueOr:
    return err(failure(ecInvalidParams, error))
  let tcs = acceptContractSet(TallyCddl).valueOr:
    return err(failure(ecInvalidParams, error))
  let rs = newRouteSet(init.services).valueOr:
    return err(error)
  withLock(gLock):
    gState = BridgeShared(
      active: true,
      routes: rs,
      counterRoot: ccs.primary.root,
      tallyRoot: tcs.primary.root,
    )
  ok(AppBridge(routes: rs))

proc destroyModule(m: AppBridge) {.gcsafe, raises: [].} =
  var sub: Subscription
  var hasSub = false
  withLock(gLock):
    if gState.routes == m.routes:
      sub = gState.sub
      hasSub = gState.hasSub
      gState = BridgeShared()
  if hasSub:
    discard sub.unsubscribe()
  discard m.routes.close()

exportAppBridge(AppBridge)

proc app_bridge_set_tick_callback(
    cb: TickCb, userdata: pointer
) {.exportc, cdecl, dynlib, gcsafe, raises: [].} =
  kitEnter()
  withLock(gCbLock):
    gTickCb = cb
    gTickUser = userdata

proc app_bridge_wait_ready(
    timeout_ms: uint32, errBuf: cstring, errCap: csize_t
): int32 {.exportc, cdecl, dynlib, gcsafe, raises: [].} =
  kitEnter()
  let counterSchema = schemaBytes(CounterCddl)
  let tallySchema = schemaBytes(TallyCddl)
  let start = epochTime()
  let deadline = start + float(timeout_ms) / 1000.0
  var lastErr = "app_bridge did not initialize"
  # [IMPL] What a failed wait reports besides its last error (Fable's review of the C1
  # refresh-cap change): the counter route's tries, when the bridge became active and when
  # the last error came, in ms from the wait's start (-1: never), since `lastErr` can be old.
  var counterTries = 0
  var activeAtMs = -1
  var lastErrAtMs = -1
  template sinceStart(): int =
    int((epochTime() - start) * 1000.0)

  while epochTime() < deadline:
    var ready = false
    withLock(gLock):
      if gState.active:
        if activeAtMs < 0:
          activeAtMs = sinceStart()
        if not gState.hasCounter:
          inc counterTries
          let opened = gState.routes.openRoute(
            gState.counterRoot,
            counterSchema,
            asks(CounterCddl, @["counter.get"], @["counter.ticked_event"]),
          )
          if opened.isOk and opened.get.routes.len == 1 and
              opened.get.routes[0].handle.isOk:
            gState.counter = opened.get.routes[0].handle.get
            gState.hasCounter = true
          elif opened.isErr:
            lastErr = "counter route: " & $opened.error
            lastErrAtMs = sinceStart()
          else:
            lastErr =
              "counter route: opened, no usable handle (" & $opened.get.routes.len &
              " routes)"
            lastErrAtMs = sinceStart()
        if gState.hasCounter and not gState.hasSub:
          let s = subscribe(gState.counter, CounterTickedEvent, onTick)
          if s.isOk:
            gState.sub = s.get
            gState.hasSub = true
          else:
            lastErr = "subscribe ticked_event: " & $s.error
            lastErrAtMs = sinceStart()
        if gState.hasCounter and gState.hasSub and not gState.hasTally:
          let opened = gState.routes.openRoute(
            gState.tallyRoot,
            tallySchema,
            asks(TallyCddl, @["tally.record_batch"], @[]),
          )
          if opened.isOk and opened.get.routes.len == 1 and
              opened.get.routes[0].handle.isOk:
            gState.tally = opened.get.routes[0].handle.get
            gState.hasTally = true
          elif opened.isErr:
            lastErr = "tally route: " & $opened.error
            lastErrAtMs = sinceStart()
          else:
            lastErr =
              "tally route: opened, no usable handle (" & $opened.get.routes.len &
              " routes)"
            lastErrAtMs = sinceStart()
        ready = gState.hasCounter and gState.hasSub and gState.hasTally
    if ready:
      return 0
    sleep(50)
  # The counts first: the host's buffer is 256 bytes, so a long error is what gets cut.
  writeCStr(
    errBuf,
    errCap,
    "tries=" & $counterTries & " active=" & $activeAtMs & "ms lastErrAt=" & $lastErrAtMs &
      "ms waited=" & $sinceStart() & "ms: " & lastErr,
  )
  -1

proc app_bridge_record_batch(
    key: cstring,
    steps: ptr uint64,
    steps_len: csize_t,
    out_count: ptr uint64,
    out_latest_total: ptr uint64,
    errBuf: cstring,
    errCap: csize_t,
): int32 {.exportc, cdecl, dynlib, gcsafe, raises: [].} =
  kitEnter()
  var route: RouteHandle
  var okRoute = false
  withLock(gLock):
    if gState.active and gState.hasTally:
      route = gState.tally
      okRoute = true
  if not okRoute:
    writeCStr(errBuf, errCap, "tally route not ready")
    return -1
  let arr = cast[ptr UncheckedArray[uint64]](steps)
  var stepSeq = newSeq[uint64](int(steps_len))
  for i in 0 ..< int(steps_len):
    stepSeq[i] = arr[i]
  let resp = invoke(
    route, TallyRecordBatchRequest(key: $key, steps: stepSeq)
  ).valueOr:
    writeCStr(errBuf, errCap, $error)
    return int32(error.code)
  if not out_count.isNil:
    out_count[] = resp.count
  if not out_latest_total.isNil:
    out_latest_total[] = resp.latest_total
  0

proc app_bridge_get_counter(
    key: cstring, out_total: ptr uint64, errBuf: cstring, errCap: csize_t
): int32 {.exportc, cdecl, dynlib, gcsafe, raises: [].} =
  kitEnter()
  var route: RouteHandle
  var okRoute = false
  withLock(gLock):
    if gState.active and gState.hasCounter:
      route = gState.counter
      okRoute = true
  if not okRoute:
    writeCStr(errBuf, errCap, "counter route not ready")
    return -1
  let resp = invoke(route, CounterGetRequest(key: $key)).valueOr:
    writeCStr(errBuf, errCap, $error)
    return int32(error.code)
  if not out_total.isNil:
    out_total[] = resp.total
  0

proc app_bridge_export_counter(
    listen_host: cstring,
    port: uint16,
    timeout_ms: uint32,
    out_provider: cstring,
    provider_cap: csize_t,
    errBuf: cstring,
    errCap: csize_t,
): int32 {.exportc, cdecl, dynlib, gcsafe, raises: [].} =
  kitEnter()
  let deadline = epochTime() + float(timeout_ms) / 1000.0
  var lastErr = "counter_module did not reach ready state"
  while epochTime() < deadline:
    var rs: RouteSet
    withLock(gLock):
      if gState.active:
        rs = gState.routes
    if not rs.isNil:
      let listed = call(
        rs.binding,
        "list_modules",
        LogosNSRuntimeControlListModulesRequest(),
        LogosNSRuntimeControlListModulesResponse,
      )
      if listed.isOk:
        for m in listed.get.modules:
          if m.module == "counter_module" and
              m.state.kind == LogosNSRuntimeControlStateKind.Ready and
              m.provider.isSome:
            let pid = m.provider.get.provider
            let exp = call(
              rs.binding,
              "set_provider_export",
              LogosNSRuntimeControlSetProviderExportRequest(
                `export`: LogosNSRuntimeControlProviderExportRecord(
                  enabled: true,
                  listener: LogosNSRuntimeRemoteListenerAddress(
                    kind: LogosNSRuntimeRemoteListenerAddressKind
                      .logos_NS_runtime_Tls_tcp_runtime_address,
                    arm_logos_NS_runtime_Tls_tcp_runtime_address:
                      LogosNSRuntimeTlsTcpRuntimeAddress(
                        host: $listen_host,
                        port: port,
                        profile: "logos.remote.tls-tcp",
                      ),
                  ),
                  provider: LogosNSRuntimeModuleProviderAddress(provider: pid),
                )
              ),
              LogosNSRuntimeControlSetProviderExportResponse,
            )
            if exp.isOk:
              writeCStr(out_provider, provider_cap, pid)
              return 0
            lastErr = "set_provider_export: " & $exp.error
    sleep(50)
  writeCStr(errBuf, errCap, lastErr)
  -1
"""

    HostAppCpp = """
#include <logos_runtime.h>
extern "C" {
#include "app_bridge_static.h"
}
#include "app_bridge.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

// How long the host waits for its modules: the doc's 15 s. The test passes a
// longer bound for sanitizer builds.
#ifndef HOST_WAIT_MS
#define HOST_WAIT_MS 15000
#endif

namespace {

volatile std::sig_atomic_t g_stop_server = 0;
void handle_stop_signal(int) noexcept { g_stop_server = 1; }

// One whole line to stdout. The tick callback runs on a Runtime thread while
// main() prints its results, and the `<<` pieces of two lines would interleave.
std::mutex g_out_mutex;

template <typename... Parts>
void say(const Parts&... parts) {
    std::lock_guard<std::mutex> lock(g_out_mutex);
    (std::cout << ... << parts) << std::endl;
}

struct EventState {
    std::atomic<std::uint64_t> count{0};
    std::atomic<std::uint64_t> last_total{0};
};

void on_counter_tick(const char* key, std::uint64_t total, void* userdata) {
    auto* st = static_cast<EventState*>(userdata);
    st->last_total.store(total, std::memory_order_seq_cst);
    const auto n = st->count.fetch_add(1, std::memory_order_seq_cst) + 1;
    say("[host event #", n, "] counter.ticked_event: key=", key, " total=", total);
}

std::optional<std::vector<std::uint8_t>> read_file_bytes(const char* path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return std::nullopt;
    const auto sz = in.tellg();
    if (sz <= 0) return std::nullopt;
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(sz));
    in.seekg(0);
    if (!in.read(reinterpret_cast<char*>(buf.data()), sz)) return std::nullopt;
    return buf;
}

bool check_logos(const char* step, logos_result_t r) {
    if (r.code == LOGOS_OK) return true;
    std::cerr << "host_app: " << step << " failed (code=" << static_cast<int>(r.code)
              << "): " << (r.message != nullptr ? r.message : "") << "\n";
    return false;
}

}  // namespace

int main(int argc, char** argv) {
    bool serve_mode = false;
    std::string listen_host;
    std::uint16_t listen_port = 0;
    const char* config_path = nullptr;

    if (argc == 2) {
        config_path = argv[1];
    } else if (argc == 5 && std::strcmp(argv[1], "--serve") == 0) {
        serve_mode = true;
        listen_host = argv[2];
        listen_port = static_cast<std::uint16_t>(std::strtoul(argv[3], nullptr, 10));
        config_path = argv[4];
    } else {
        return 2;
    }

    struct sigaction sa_pipe{};
    sa_pipe.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa_pipe, nullptr);

    auto cfg_bytes = read_file_bytes(config_path);
    if (!cfg_bytes.has_value()) return 1;

    logos_runtime_config_t config{
        .abi_version = LOGOS_RUNTIME_HOST_ABI_VERSION,
        .struct_size = sizeof(config),
        .configuration_format = LCN_RUNTIME_CONFIG_FORMAT_APP_V1,
        .configuration = cfg_bytes->data(),
        .configuration_len = cfg_bytes->size(),
    };

    logos_runtime_t* runtime = nullptr;
    if (!check_logos("logos_runtime_create", logos_runtime_create(&config, &runtime))) {
        return 1;
    }

    if (!check_logos("logos_runtime_register_binding",
                     logos_runtime_register_binding(
                         runtime, &lcn_app_bridge_static_binding))) {
        logos_runtime_destroy(runtime);
        return 1;
    }

    EventState ev_state{};
    app_bridge_set_tick_callback(on_counter_tick, &ev_state);

    int exit_code = 1;
    if (check_logos("logos_runtime_start", logos_runtime_start(runtime))) {
        char err[256] = {0};
        if (serve_mode) {
            struct sigaction sa_stop{};
            sa_stop.sa_handler = handle_stop_signal;
            sigaction(SIGINT, &sa_stop, nullptr);
            sigaction(SIGTERM, &sa_stop, nullptr);

            char provider_id[128] = {0};
            if (app_bridge_export_counter(listen_host.c_str(), listen_port, HOST_WAIT_MS,
                                          provider_id, sizeof(provider_id),
                                          err, sizeof(err)) == 0) {
                say("SERVER_READY ", listen_host, ":", listen_port, " provider=", provider_id);
                while (!g_stop_server) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
                exit_code = 0;
            } else {
                std::cerr << "host_app: export_counter failed: " << err << "\n";
            }
        } else if (app_bridge_wait_ready(HOST_WAIT_MS, err, sizeof(err)) != 0) {
            std::cerr << "host_app: wait_ready failed: " << err << "\n";
        } else {
            const std::uint64_t batch[3] = {10, 25, 5};
            std::uint64_t batch_count = 0;
            std::uint64_t latest_total = 0;
            if (app_bridge_record_batch("orders", batch, 3, &batch_count, &latest_total,
                                        err, sizeof(err)) != 0) {
                std::cerr << "host_app: record_batch failed: " << err << "\n";
            } else {
                say("[host result] tally.record_batch: key=orders count=", batch_count,
                    " latest_total=", latest_total);

                std::uint64_t current_total = 0;
                if (app_bridge_get_counter("orders", &current_total, err, sizeof(err)) != 0) {
                    std::cerr << "host_app: get_counter failed: " << err << "\n";
                } else {
                    say("[host result] counter.get: key=orders total=", current_total);
                    for (int i = 0; i < 40 && ev_state.count.load() < 3; ++i) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    }
                    say("[host summary] events_received=", ev_state.count.load(),
                        " last_event_total=", ev_state.last_total.load());
                    exit_code = 0;
                }
            }
        }
    }

    app_bridge_set_tick_callback(nullptr, nullptr);
    if (!check_logos("logos_runtime_request_shutdown",
                     logos_runtime_request_shutdown(runtime))) {
        exit_code = 1;
    }
    if (!check_logos("logos_runtime_wait_for_shutdown",
                     logos_runtime_wait_for_shutdown(runtime))) {
        exit_code = 1;
    }
    if (!check_logos("logos_runtime_destroy", logos_runtime_destroy(runtime))) {
        exit_code = 1;
    }
    return exit_code;
}
"""

  suite "run.host_tutorial: standalone C++20 host app tutorial (docs/STANDALONE-APP.md) [IMPL]":
    teardown:
      endCaseBases(testStatusIMPL == TestStatus.FAILED)

    test "[IMPL] the guide's gen_config writes what the stand-in configurations hold, with the key type the Runtime takes":
      when defined(msan):
        skip()
      else:
        let guide = readFile(guidePath).toLowerAscii
        let blocks = extractBlocks(guidePath)
        let genCfg = blocks["cpp host-app/src/gen_config.cpp"]
        var wrong: seq[string]

        # [SPEC TRANSPORT §8.4; D33] The Runtime takes ML-DSA-65 credentials only.
        for word in ["P-256", "prime256", "EVP_PKEY_EC", "EVP_sha", "Ed25519"]:
          if word.toLowerAscii in guide:
            wrong.add("the guide names " & word)

        let dir = work & "-words"
        removeDir(dir)
        createDir(dir)
        for name in ["counter", "tally"]:
          writeFile(
            dir / name & ".cddl", blocks["cddl contracts/" & name & "_module.cddl"]
          )
          writeFile(dir / name & ".lib", name)
        writeFile(dir / "module-host", "")
        writeLocalTutorialConfig(
          outDir = dir / "local",
          stateBase = dir / "base",
          counterCddl = dir / "counter.cddl",
          tallyCddl = dir / "tally.cddl",
          counterLib = dir / "counter.lib",
          tallyLib = dir / "tally.lib",
          moduleHost = dir / "module-host",
          copied = false,
        )
        writeRemoteTutorialConfigs(
          outDir = dir / "remote",
          stateBase = dir / "base",
          counterCddl = dir / "counter.cddl",
          tallyCddl = dir / "tally.cddl",
          counterLib = dir / "counter.lib",
          tallyLib = dir / "tally.lib",
          host = "127.0.0.1",
          port = 19443,
          copied = false,
        )

        let written = genCfg.cppStrings()
        for file in [
          "local" / "app-config.cbor",
          "remote" / "server" / "app-config.cbor",
          "remote" / "client" / "app-config.cbor",
          "remote" / "client" / "trust.cbor",
        ]:
          let config = decodeCbor(fileBytes(dir / file)).tryGet
          for word in config.fixedWords():
            if word notin written:
              wrong.add(file & ": gen_config.cpp never writes \"" & word & "\"")
        # Whose rules it writes by hand, and with the lists of `needsOf`. The rules' own
        # form is in the words above: leaving out the deny, or a scope, loses one.
        for line in [
          "Roots get{CounterModuleClient::method_root_get};",
          "Roots increment{CounterModuleClient::method_root_increment};",
          "Roots ticked{CounterModuleClient::event_root_ticked_event};",
          "Roots record_batch{TallyModuleClient::method_root_record_batch};",
          "add_route(tally_scopes, counter_root, counter_here, increment, {});",
          "add_caller(rules, tally_here, std::move(tally_scopes));",
          "add_route(tally_scopes, counter_root, counter_there, increment, {});",
          "add_caller(cli_rules, tally_here, std::move(tally_scopes));",
          "add_route(bridge_scopes, counter_root, counter_there, get, ticked);",
          "add_route(bridge_scopes, tally_root, tally_here, record_batch, {});",
          "add_caller(cli_rules, bridge_here, std::move(bridge_scopes));",
          "add_route(tally_there, counter_root, counter_here, increment, {});",
          "add_caller(srv_rules, of_client(\"tally\"), std::move(tally_there));",
          "add_route(bridge_there, counter_root, counter_here, get, ticked);",
          "add_caller(srv_rules, of_client(\"bridge\"), std::move(bridge_there));",
        ]:
          if line notin genCfg:
            wrong.add("gen_config.cpp has no line " & line)
        # What the bridge needs comes from the two files of `lcn-app-config bridge`. The
        # generator checks their format, and uses each value of them that has a place in
        # a configuration without a facade.
        for word in [
          AppBridgeFormat, "app-bridge.cbor", "serve-bridge.cbor", "core_version",
          "module", "rules", "orchestrator_default", "orchestrator_scope",
        ]:
          if word notin written:
            wrong.add("gen_config.cpp never names \"" & word & "\"")
        for name in ["bridge", "serve"]:
          for member in [
            "core_version", "module", "rules", "default_module", "default_instance",
            "orchestrator_scope",
          ]:
            if name & "." & member notin genCfg:
              wrong.add("gen_config.cpp never uses " & name & "." & member)
        check wrong == newSeq[string]()

        # The guide writes the head of its PKCS#8 key by hand and puts the seed after it.
        # Core's own writer made the stand-in's key.
        let
          key = fileBytes(dir / "remote" / "server" / "key.p8")
          head = genCfg
            .between("std::vector<std::uint8_t> pkcs8{", "};")
            .split(',')
            .mapIt(byte(parseHexInt(it.strip)))
        check key.len == 54
        check head.len == 22
        check head == key[0 ..< min(22, key.len)]
        check "std::array<std::uint8_t, 32> seed{};" in genCfg

    test "[IMPL] docs/STANDALONE-APP.md contracts, Nix/Rust/C++20 sources, gen_config, and local + two-Runtime remote.facades examples pass end-to-end":
      when defined(msan):
        skip()
      else:
        let b = extractBlocks(guidePath)
        for key in [
          "cddl contracts/counter_module.cddl", "cddl contracts/tally_module.cddl",
          "toml rust-counter/Cargo.toml", "toml rust-counter/Cargo.lock",
          "rust rust-counter/src/lib.rs", "cmake cpp-tally/CMakeLists.txt",
          "cpp cpp-tally/src/tally_impl.cpp", "cpp host-app/src/runtime_host.hpp",
          "cpp host-app/src/host_app.cpp", "cpp host-app/src/serve_app.cpp",
          "cpp host-app/src/gen_config.cpp", "nix flake.nix",
        ]:
          require key in b

        # Audit extracted Rust, C++20, and Nix tutorial files for structural & safety rules.
        let cargoToml = b["toml rust-counter/Cargo.toml"]
        check "crate-type = [\"cdylib\"]" in cargoToml
        check "panic = \"unwind\"" in cargoToml

        let rustLib = b["rust rust-counter/src/lib.rs"]
        check "#![deny(unsafe_code)]" in rustLib
        check "#[forbid(unsafe_code)]" in rustLib
        check "impl Provider for Counter" in rustLib
        check "services.publish(&TickedEvent" in rustLib

        let cmakeTxt = b["cmake cpp-tally/CMakeLists.txt"]
        check "find_package(LogosSdk REQUIRED)" in cmakeTxt
        check "logos_configure_module_target(" in cmakeTxt

        let tallyCpp = b["cpp cpp-tally/src/tally_impl.cpp"]
        check "class TallyModule final : public TallyModuleBase" in tallyCpp
        check "CounterModuleClient counter(*counter_route_);" in tallyCpp
        check "access({CounterModuleClient::method_root_increment});" in tallyCpp
        check "rr.access.publish_events.emplace();" in tallyCpp
        check "rr.access.subscribe_events.emplace();" in tallyCpp
        check "create_tally_module(" in tallyCpp

        let sharedCpp = b["cpp host-app/src/runtime_host.hpp"]
        for sym in [
          "SIGPIPE", "logos_runtime_create(", "logos_runtime_register_binding(",
          "logos_runtime_start(", "logos_runtime_request_shutdown(",
          "logos_runtime_wait_for_shutdown(", "logos_runtime_destroy(", "std::_Exit(1)",
        ]:
          check sym in sharedCpp

        let hostCpp = b["cpp host-app/src/host_app.cpp"]
        for sym in [
          "#include \"app_bridge_host.hpp\"", "AppBridge::create(", "wait_ready(",
          "app.counter().subscribe_ticked_event(", "app.tally().record_batch(",
          "app.counter().get(",
        ]:
          check sym in hostCpp

        let serveCpp = b["cpp host-app/src/serve_app.cpp"]
        for sym in [
          "#include \"serve_bridge_host.hpp\"", "ServeBridge::create(", "wait_ready(",
          "app.runtime_control().list_modules(",
          "app.runtime_control().set_provider_export(",
          "logos::runtime::Tls_tcp_runtime_address address;",
          "address.profile = \"logos.remote.tls-tcp\";", "SERVER_READY ",
        ]:
          check sym in serveCpp

        let genCfgCpp = b["cpp host-app/src/gen_config.cpp"]
        for sym in [
          "#include <logos/sdk/cbor.hpp>", "desc_lcn_orchestrator::configuration_roots",
          "::logos::sdk::encode(cfg)", "doc_counter::document.root",
          "doc_tally::document.root", "\"ML-DSA-65\"", "blake3_hasher",
          "logos-core-nim.authority-policy.v1", "remote-counter", "fs::canonical(",
        ]:
          check sym in genCfgCpp

        let flakeNix = b["nix flake.nix"]
        for sym in [
          "-d:lcnInProcessRemote", "lcn-common describe", "lcn_orchestrator.config",
          "logos-sdk-gen render", "logos-cpp-gen render", "logos-cpp-gen client",
          "mkLogosRustModule", "mkLogosCppModule", "mkLogosCppHostBridge",
          "moduleName = \"app_bridge\";", "moduleName = \"serve_bridge\";",
          "lcn-app-config bridge", "app-bridge.cbor", "serve-bridge.cbor", "-std=c++20",
          "src/gen_config.cpp", "-lcrypto",
        ]:
          check sym in flakeNix

        removeDir(work)
        for sub in [
          "bin", "lib", "include", "contracts", "modules", "desc", "generated", "link",
          "deploy",
        ]:
          createDir(work / sub)

        writeFile(
          work / "contracts" / "counter_module.cddl",
          b["cddl contracts/counter_module.cddl"],
        )
        writeFile(
          work / "contracts" / "tally_module.cddl",
          b["cddl contracts/tally_module.cddl"],
        )
        writeFile(work / "modules" / "counter_impl.nim", CounterStandinNim)
        writeFile(work / "modules" / "asks.nim", AsksNim)
        writeFile(work / "modules" / "tally_impl.nim", TallyStandinNim)
        writeFile(work / "include" / "app_bridge.h", AppBridgeHeader)
        writeFile(work / "modules" / "app_bridge_impl.nim", AppBridgeStandinNim)
        writeFile(work / "host_app.cpp", HostAppCpp)

        let nimPaths = nimPathsFromRepo()
        let binDir = work / "bin"
        let lcnCommon = binDir / "lcn-common"
        let lcnGen = binDir / "lcn-gen"
        let hostExe = moduleHostProgram()

        # 1. Build lcn-common and lcn-gen, and run the tutorial's contract description & static-table steps.
        require runArgs(
          @[
            nimExe,
            "c",
            "--hints:off",
            "--noNimblePath",
            "--nimcache:" & (work / "nc-lcn-common"),
            "-o:" & lcnCommon,
          ] & nimPaths & @[commonSrcDir / "lcn_common.nim"],
          work,
        ).code == 0

        require runArgs(
          @[
            nimExe,
            "c",
            "--hints:off",
            "--noNimblePath",
            "--nimcache:" & (work / "nc-lcn-gen"),
            "-o:" & lcnGen,
          ] & nimPaths & @[kitSrcDir / "lcn_gen.nim"],
          work,
        ).code == 0

        require runArgs(
          @[lcnCommon, "describe", "--out:desc", "contracts/counter_module.cddl"], work
        ).code == 0
        require runArgs(
          @[lcnCommon, "describe", "--out:desc", "contracts/tally_module.cddl"], work
        ).code == 0
        require runArgs(
          @[lcnCommon, "describe", "--out:desc", "--module:app_bridge"], work
        ).code == 0
        require runArgs(
          @[
            lcnCommon,
            "describe",
            "--configuration:" &
              (repo / "src" / "logos_core" / "orchestration" / "config.cddl"),
            "--configuration-root:lcn_orchestrator.config",
            "--module:lcn_orchestrator",
            "--out:desc",
          ],
          work,
        ).code == 0
        check fileExists(work / "desc" / "counter_module.lcnbd")
        check fileExists(work / "desc" / "tally_module.lcnbd")
        check fileExists(work / "desc" / "app_bridge.lcnbd")
        check fileExists(work / "desc" / "lcn_orchestrator.lcnbd")

        require runArgs(@[lcnCommon, "logos-types", "--out:include"], work).code == 0
        require runArgs(@[lcnCommon, "logos-runtime", "--out:include"], work).code == 0
        check fileExists(work / "include" / "logos_types.h")
        check fileExists(work / "include" / "logos_runtime.h")

        require runArgs(
          @[lcnCommon, "exports", "--out:link", "--module:app_bridge"], work
        ).code == 0
        let listExt = (when defined(macosx): "exports" else: "map")
        require runArgs(
          @[
            lcnCommon,
            "static-table",
            "--out:generated",
            "--module:app_bridge",
            "link/app_bridge." & listExt,
          ],
          work,
        ).code == 0
        check fileExists(work / "generated" / "app_bridge_static.h")
        check fileExists(work / "generated" / "app_bridge_static.c")

        # 2. Build liblogos_runtime (-d:lcnInProcessRemote).
        let runtimeLib = work / "lib" / ("liblogos_runtime." & LibExt)
        var rtCmd =
          @[
            nimExe,
            "c",
            "--hints:off",
            "--mm:" & kitMm,
            "--app:lib",
            "--nimMainPrefix:liblogos_runtime",
            "-d:noSignalHandler",
            "-d:lcnInProcessRemote",
            "--noNimblePath",
            "--nimcache:" & (work / "nc-runtime"),
          ] & sanitizerNimFlags(repo / "src" / "liblogos_runtime.nim") &
          macosXcodeNimFlags() & nimPaths
        when defined(release):
          rtCmd.add("-d:release")
        when defined(macosx):
          rtCmd.add("--passL:-Wl,-install_name,@rpath/liblogos_runtime.dylib")
        rtCmd.add(["-o:" & runtimeLib, repo / "src" / "liblogos_runtime.nim"])
        require runArgs(rtCmd, work).code == 0

        # 3. Generate kits & typed calls for the tutorial's exact CDDL contracts and compile stand-ins + C++20 host_app.
        for cmd in [
          @[lcnGen, "kit", "--out:generated", "contracts/counter_module.cddl"],
          @[lcnGen, "kit", "--out:generated", "contracts/tally_module.cddl"],
          @[lcnGen, "calls", "--out:generated", "contracts/counter_module.cddl"],
          @[lcnGen, "calls", "--out:generated", "contracts/tally_module.cddl"],
          @[lcnGen, "kit", "--out:generated", "--module:app_bridge"],
        ]:
          require runArgs(cmd, work).code == 0

        proc buildSharedMod(stem, src, linkFlag: string) =
          var args =
            @[
              nimExe,
              "c",
              "--hints:off",
              "--mm:" & kitMm,
              "--app:lib",
              "--nimMainPrefix:" & stem,
              "-d:noSignalHandler",
              "--noNimblePath",
              "--nimcache:" & (work / ("nc-" & stem)),
            ] & sanitizerNimFlags(work / src) & macosXcodeNimFlags() & nimPaths
          when defined(release):
            args.add("-d:release")
          if linkFlag.len > 0:
            args.add(linkFlag)
          args.add(["-o:" & (work / "lib" / ("lib" & stem & "." & LibExt)), src])
          require runArgs(args, work).code == 0

        when defined(macosx):
          buildSharedMod(
            "counter_module",
            "modules/counter_impl.nim",
            "--passL:-Wl,-exported_symbols_list," &
              (work / "generated" / "counter_module_kit.exports"),
          )
          buildSharedMod(
            "tally_module",
            "modules/tally_impl.nim",
            "--passL:-Wl,-exported_symbols_list," &
              (work / "generated" / "tally_module_kit.exports"),
          )
          buildSharedMod(
            "app_bridge", "modules/app_bridge_impl.nim",
            "--passL:-Wl,-install_name,@rpath/libapp_bridge.dylib",
          )
        else:
          buildSharedMod(
            "counter_module",
            "modules/counter_impl.nim",
            "--passL:-Wl,--version-script=" &
              (work / "generated" / "counter_module_kit.map"),
          )
          buildSharedMod(
            "tally_module",
            "modules/tally_impl.nim",
            "--passL:-Wl,--version-script=" &
              (work / "generated" / "tally_module_kit.map"),
          )
          buildSharedMod("app_bridge", "modules/app_bridge_impl.nim", "")

        let staticObj = work / "app_bridge_static.o"
        require runArgs(
          @[
            cCompiler(), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Iinclude",
            "-Igenerated", "-c", "generated/app_bridge_static.c", "-o", staticObj,
          ],
          work,
        ).code == 0

        var extraObjs = @[staticObj]
        when defined(asan) or defined(tsan):
          let sanObj = work / "sanitizers.o"
          require runArgs(
            @[
              cCompiler(),
              "-std=c11",
              "-O1",
              "-c",
              repo / "tests" / "support" / "sanitizers.c",
              "-o",
              sanObj,
            ],
            work,
          ).code == 0
          extraObjs.add(sanObj)

        let hostApp = work / "host_app"
        # [IMPL] The host's waits for its modules: the doc's 15 s, times `Slow`.
        # Under TSan the Runtime's start, the authority's and the counter's Module
        # Host take most of 15 s on an idle machine (11.8 s measured on Linux).
        let waitMs = "-DHOST_WAIT_MS=" & $(30_000 * Slow)
        var cxxCmd =
          @[
            cxxCompiler(), "-std=c++20", "-O2", "-Wall", "-Wextra", "-Wpedantic",
            "-Werror", "-pthread", "-Iinclude", "-Igenerated", waitMs, "host_app.cpp",
          ] & extraObjs &
          @[
            "-L" & (work / "lib"),
            "-llogos_runtime",
            "-lapp_bridge",
            "-Wl,-rpath," & (work / "lib"),
            "-o",
            hostApp,
          ] & sanitizerLinkFlags()
        require runArgs(cxxCmd, work).code == 0

        # 4. Example 1: All-local standalone C++20 app (`direct_static` + `direct_dynamic` + `hosted_dynamic`).
        let localBase = makeShortBase(
          "htloc",
          deepest = "/work/endpoints/12345678/logos_counter_module.sock",
          perCase = true,
        )
        writeLocalTutorialConfig(
          outDir = work / "deploy" / "local",
          stateBase = localBase,
          counterCddl = work / "contracts" / "counter_module.cddl",
          tallyCddl = work / "contracts" / "tally_module.cddl",
          counterLib = work / "lib" / ("libcounter_module." & LibExt),
          tallyLib = work / "lib" / ("libtally_module." & LibExt),
          moduleHost = hostExe,
        )

        let ex1 =
          runArgs(@[hostApp, work / "deploy" / "local" / "app-config.cbor"], work)
        require ex1.code == 0
        check "[host event #1] counter.ticked_event: key=orders total=10" in ex1.output
        check "[host event #2] counter.ticked_event: key=orders total=35" in ex1.output
        check "[host event #3] counter.ticked_event: key=orders total=40" in ex1.output
        check "[host result] tally.record_batch: key=orders count=3 latest_total=40" in
          ex1.output
        check "[host result] counter.get: key=orders total=40" in ex1.output
        check "[host summary] events_received=3 last_event_total=40" in ex1.output

        # 5. Example 2: Separate remote Runtime (`--serve`) + client C++20 `host_app` via `remote.facades`.
        let remBase =
          makeShortBase("htrem", deepest = "/server/work/ep", perCase = true)
        let port = freePort()
        writeRemoteTutorialConfigs(
          outDir = work / "deploy" / "remote",
          stateBase = remBase,
          counterCddl = work / "contracts" / "counter_module.cddl",
          tallyCddl = work / "contracts" / "tally_module.cddl",
          counterLib = work / "lib" / ("libcounter_module." & LibExt),
          tallyLib = work / "lib" / ("libtally_module." & LibExt),
          host = "127.0.0.1",
          port = port,
        )

        let serverProc = startProcess(
          hostApp,
          workingDir = work,
          args = [
            "--serve",
            "127.0.0.1",
            $port,
            work / "deploy" / "remote" / "server" / "app-config.cbor",
          ],
          options = {poStdErrToStdOut},
        )
        var serverStopped = false
        defer:
          if not serverStopped:
            if serverProc.running:
              discard posix.kill(Pid(serverProc.processID), SIGKILL)
            discard serverProc.waitForExit()
          serverProc.close()

        var readyLine = ""
        var sawReady = false
        let outStream = serverProc.outputStream
        while outStream.readLine(readyLine):
          checkpoint("server: " & readyLine)
          if readyLine.startsWith("SERVER_READY 127.0.0.1:" & $port):
            sawReady = true
            break
        require sawReady

        # First client run against the separate Runtime: 0 -> 10 -> 35 -> 40.
        let ex2a = runArgs(
          @[hostApp, work / "deploy" / "remote" / "client" / "app-config.cbor"], work
        )
        require ex2a.code == 0
        check "[host event #1] counter.ticked_event: key=orders total=10" in ex2a.output
        check "[host event #2] counter.ticked_event: key=orders total=35" in ex2a.output
        check "[host event #3] counter.ticked_event: key=orders total=40" in ex2a.output
        check "[host result] tally.record_batch: key=orders count=3 latest_total=40" in
          ex2a.output
        check "[host result] counter.get: key=orders total=40" in ex2a.output
        check "[host summary] events_received=3 last_event_total=40" in ex2a.output

        # Second client run against the still-running separate Runtime: 40 -> 50 -> 75 -> 80.
        let ex2b = runArgs(
          @[hostApp, work / "deploy" / "remote" / "client" / "app-config.cbor"], work
        )
        require ex2b.code == 0
        check "[host event #1] counter.ticked_event: key=orders total=50" in ex2b.output
        check "[host event #2] counter.ticked_event: key=orders total=75" in ex2b.output
        check "[host event #3] counter.ticked_event: key=orders total=80" in ex2b.output
        check "[host result] tally.record_batch: key=orders count=3 latest_total=80" in
          ex2b.output
        check "[host result] counter.get: key=orders total=80" in ex2b.output
        check "[host summary] events_received=3 last_event_total=80" in ex2b.output

        # Clean SIGTERM shutdown of the separate server Runtime.
        check posix.kill(Pid(serverProc.processID), SIGTERM) == 0
        let srvExit = serverProc.waitForExit(30_000 * Slow)
        serverStopped = true
        check srvExit == 0
else:
  import unittest2

  suite "run.host_tutorial: standalone C++20 host app tutorial (docs/STANDALONE-APP.md) [IMPL]":
    test "[IMPL] the tutorial's Nix and POSIX build targets Linux and macOS":
      skip()
