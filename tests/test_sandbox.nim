## Desktop Sandboxing (`placement: "sandbox"` & OS-enforced permissions;
## Track B; CAP-0084, LDR-0028, LDR-0030, LDR-0051, LDR-0067, LDR-0141,
## LDR-0165, SEC-0021, SEC-0037, SEC-0039).
##
## Covers:
## - Permission Profile v2 (`logos-core-nim.permission-profile.v2`) schema,
##   strict det-CBOR set ordering, containment, and placement rules (B-C5, Q2).
## - Fail-closed admission & Loader handoff rules (CAP-0084, LDR-0067, B-C3,
##   B-C6, Q7) — runs everywhere including inside Nix's macOS build sandbox.
## - Live OS-enforced breakout probes (Linux Landlock+seccomp, macOS Seatbelt)
##   whenever `sandboxSupported()` is true:
##   - default-deny `permissions: []` blocks external FS read/write, store_dir
##     write, state_dir exec, direct AF_UNIX connect, TCP/UDP, fork, netlink;
##     allows state_dir R/W, pthreads, and `get_execution_permissions == []`;
##   - constructor breakout (`__attribute__((constructor))`) is blocked during
##     `dlopen()` BEFORE `_MODULE_init` runs (B-C2);
##   - carrier-brokered Logos IPC (`SCM_RIGHTS`) succeeds for a sandboxed
##     consumer with `permissions: []` while direct AF_UNIX connect to the
##     provider's endpoint fails with `EPERM`/`EACCES` (B-C1);
##   - `fs-read`, `fs-write`, `store_dir` overlap refusal, live revocation via
##     `update_permission_settings`, `net-outbound`, `net-listen`,
##     `process-spawn`, `resources`, and Engine restart persistence;
##   - what Fable's Track B review (2026-12-09) added: x32 call numbers,
##     signals and limits outside the host, metadata by path and
##     `TIOCSTI`/`TIOCLINUX` refused (findings 1, 2, 4, 6); a `sandbox` start
##     whose host carries no policy fails (finding 3); a granted path with a
##     symbolic link on it refused by the Runtime and again by the host
##     (finding 5);
##   - a module's `socketpair` makes `AF_UNIX` stream and sequenced-packet
##     pairs only, with no grant and with UDP outbound, so no datagram or raw
##     pair reaches a path-named socket outside, nor a sequenced-packet pair
##     given its path (G1070; Fable's Track B finding 12 and the addendum).
## - `LCN_SANDBOX_LIVE_REQUIRED=1` turns a live case's skip into a failure:
##   CI's `nimble` jobs on Linux and macOS set it (G999), so a probe that
##   wrongly says "unsupported" cannot leave the run green (finding 10).

when defined(posix) or defined(windows):
  import std/[atomics, monotimes, os, sequtils, strutils, tables, times]
  when defined(posix):
    import std/posix
  import unittest2
  import logos_sdk_common/testing/repopaths
  import ../src/logos_core/testing/sanitizerenv
  import ../src/logos_core/permissions
  import ../src/logos_core/sandbox
  import ../src/logos_core/authority/facts
  import ../src/logos_core/runtime/engine
  import ../src/logos_core/runtime/[carrierid, hostsup, settings, store]
  import ../src/logos_core/loader/core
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
  import logos_sdk_common/pins
  import
    ./support/fakeca,
    ../src/logos_core/testing/[childbuild, modulehostbuild, shortdir],
    logos_sdk_common/testing/kitruntime,
    logos_sdk/testing/kitbuild
  import logos_sdk/testing/fixtures/meter_impl
  import logos_sdk/testing/generated/meter_module_calls

  let
    repo = repoRoot(1)
    work0 = scratchBase(repo / "build") / hostFormDir("sandbox") / kitVariant
  removeDir(work0)
  createDir(work0)
  let work = realpathCanonical(work0).tryGet
    ## [Fable's finding 5] a granted path must be canonical, and macOS's `/var`
    ## and `/tmp` are links

  include ./support/routefixture
  when defined(posix):
    import ./support/hostowner
    from ../src/logos_core/host/state import ExitCarrierLost, ExitProtocolRefused

  let shortBase = makeShortBase("lcnsb", "/e999/12345678/logos_meter_module.sock")

  const
    RuntimeId = "9c3a7e10-4b2f-4e61-8c4d-2a9f1e7b6c41"
    ProbeModule = "sandbox_probe_module"
    CtorModule = "sandbox_ctor_module"
    MeterModule = "meter_module"
    ConsumerProbeModule = "probe_module"

  let
    hostProgram = moduleHostProgram()
    sandboxProbeLib = buildKitLibrary("sandbox_probe_impl.nim", "sbprobe")
    sandboxCtorLib = buildKitLibrary("sandbox_ctor_impl.nim", "sbctor")
    meterLib = buildKitLibrary("meter_impl.nim", "sbmeter")
    probeLib = buildKitLibrary("probe_impl.nim", "probe")

  proc digestOf(path: string): array[32, byte] =
    var h: Blake3Hasher
    h.init()
    let bytes = readFile(path)
    h.update(bytes.toOpenArrayByte(0, bytes.high))
    h.finish()

  let
    sandboxProbeDigest = digestOf(sandboxProbeLib)
    sandboxCtorDigest = digestOf(sandboxCtorLib)
    meterDigest = digestOf(meterLib)
    probeDigest = digestOf(probeLib)

  # CBOR constraint builders -------------------------------------------------------------

  func cborBytes(v: CborValue): seq[byte] =
    encodeCbor(v)

  func cborStrArray(xs: openArray[string]): CborValue =
    var items: seq[CborValue]
    for s in xs:
      items.add(cbor(s))
    CborValue(kind: ckArray, items: items)

  func cborUintArray(xs: openArray[uint16]): CborValue =
    var items: seq[CborValue]
    for u in xs:
      items.add(cbor(uint64(u)))
    CborValue(kind: ckArray, items: items)

  func ambientSetting(): PermissionSetting =
    PermissionSetting(permission: HostAmbient, constraints: HostAmbientConstraints)

  func fsReadSetting(paths: openArray[string]): PermissionSetting =
    PermissionSetting(
      permission: FsRead,
      constraints: cborBytes(cborMap((cbor("paths"), cborStrArray(paths)))),
    )

  func fsWriteSetting(paths: openArray[string]): PermissionSetting =
    PermissionSetting(
      permission: FsWrite,
      constraints: cborBytes(cborMap((cbor("paths"), cborStrArray(paths)))),
    )

  func netSetting(
      perm: string,
      protocols: openArray[string] = @[],
      scope = "",
      tcpPorts: openArray[uint16] = @[],
  ): PermissionSetting =
    var entries: seq[(CborValue, CborValue)]
    if protocols.len > 0:
      entries.add((cbor("protocols"), cborStrArray(protocols)))
    if scope.len > 0:
      entries.add((cbor("scope"), cbor(scope)))
    if tcpPorts.len > 0:
      entries.add((cbor("tcp_ports"), cborUintArray(tcpPorts)))
    PermissionSetting(
      permission: perm, constraints: cborBytes(CborValue(kind: ckMap, entries: entries))
    )

  func processSpawnSetting(maxProcs = 0'u16): PermissionSetting =
    var entries: seq[(CborValue, CborValue)]
    if maxProcs > 0'u16:
      entries.add((cbor("max_processes"), cbor(uint64(maxProcs))))
    PermissionSetting(
      permission: ProcessSpawn,
      constraints: cborBytes(CborValue(kind: ckMap, entries: entries)),
    )

  func resourcesSetting(
      maxMemoryBytes = 0'u64,
      maxOpenFiles = 0'u32,
      maxFileSizeBytes = 0'u64,
      maxCpuSeconds = 0'u64,
  ): PermissionSetting =
    var entries: seq[(CborValue, CborValue)]
    if maxMemoryBytes > 0'u64:
      entries.add((cbor("max_memory_bytes"), cbor(maxMemoryBytes)))
    if maxOpenFiles > 0'u32:
      entries.add((cbor("max_open_files"), cbor(uint64(maxOpenFiles))))
    if maxFileSizeBytes > 0'u64:
      entries.add((cbor("max_file_size_bytes"), cbor(maxFileSizeBytes)))
    if maxCpuSeconds > 0'u64:
      entries.add((cbor("max_cpu_seconds"), cbor(maxCpuSeconds)))
    PermissionSetting(
      permission: Resources,
      constraints: cborBytes(CborValue(kind: ckMap, entries: entries)),
    )

  func toRc(
      xs: openArray[PermissionSetting]
  ): seq[LogosNSRuntimeControlPermissionSetting] =
    for x in xs:
      result.add(
        LogosNSRuntimeControlPermissionSetting(
          permission: x.permission, constraints: x.constraints
        )
      )

  func hexOf(xs: openArray[byte]): string =
    const Digits = "0123456789abcdef"
    result = newString(xs.len * 2)
    for i, b in xs:
      result[i * 2] = Digits[int(b shr 4)]
      result[i * 2 + 1] = Digits[int(b and 0x0F)]

  # Fixture helpers ----------------------------------------------------------------------

  proc sbProbeRecord(placement = "sandbox", state = "sp"): ModuleRecord =
    ModuleRecord(
      module: ProbeModule,
      strategy: stHostedDynamic,
      placement: placement,
      artifact: ArtifactRecord(
        id: "sbprobe",
        localPath: sandboxProbeLib,
        hash: sandboxProbeDigest,
        hashSuite: HashSuiteId,
      ),
      stateAssignment: Opt.some(state),
    )

  proc sbCtorRecord(placement = "sandbox", state = "sc"): ModuleRecord =
    ModuleRecord(
      module: CtorModule,
      strategy: stHostedDynamic,
      placement: placement,
      artifact: ArtifactRecord(
        id: "sbctor",
        localPath: sandboxCtorLib,
        hash: sandboxCtorDigest,
        hashSuite: HashSuiteId,
      ),
      stateAssignment: Opt.some(state),
    )

  proc sbMeterRecord(placement = "sandbox", state = "sm"): ModuleRecord =
    ModuleRecord(
      module: MeterModule,
      strategy: stHostedDynamic,
      placement: placement,
      artifact: ArtifactRecord(
        id: "sbmeter", localPath: meterLib, hash: meterDigest, hashSuite: HashSuiteId
      ),
      primaryContract: Opt.some(meterRoot),
      stateAssignment: Opt.some(state),
    )

  proc sbConsumerProbeRecord(placement = "sandbox", state = "cp"): ModuleRecord =
    ModuleRecord(
      module: ConsumerProbeModule,
      strategy: stHostedDynamic,
      placement: placement,
      artifact: ArtifactRecord(
        id: "probe", localPath: probeLib, hash: probeDigest, hashSuite: HashSuiteId
      ),
      stateAssignment: Opt.some(state),
    )

  proc sbConfig(
      probeSettings: seq[PermissionSetting] = @[],
      extraSettings: seq[InitialSettings] = @[],
      policy = allowAll(),
  ): EngineConfig =
    result = config(policy)
    result.runtimeInstanceId = RuntimeId
    result.stateRoot = Opt.some(result.workDir / "state")
    result.endpointDir = shortBase / ("e" & $engines)
    result.moduleHost = Opt.some(hostProgram)
    result.moduleHostEnv = @SanitizerEnv
    result.permissions = profileV2
    result.initialSettings =
      @[
        InitialSettings(module: "client_module", permissions: @[ambientSetting()]),
        InitialSettings(module: CaModuleName, permissions: @[ambientSetting()]),
        InitialSettings(module: ProbeModule, permissions: probeSettings),
        InitialSettings(module: CtorModule, permissions: @[]),
        InitialSettings(module: MeterModule, permissions: @[]),
        InitialSettings(module: ConsumerProbeModule, permissions: @[]),
      ] & extraSettings

  proc writeCmds(cfg: EngineConfig, state: string, cmds: varargs[string]): string =
    result = cfg.stateRoot.get / state
    createDir(result)
    writeFile(result / "sandbox.cmd", cmds.join("\n") & "\n")

  proc readLinesSafe(path: string): seq[string] =
    try:
      readFile(path).splitLines.filterIt(it.len > 0)
    except IOError, OSError:
      @[]

  proc noHostLeft(): bool =
    waitUntil(
      proc(): bool =
        hostPids(hostProgram).len == 0
    )

  proc failureOf(v: InstanceView): string =
    if v.failure.isSome: v.failure.get.classification else: ""

  proc target(e: Engine, id: string): LogosNSRuntimeModuleInstanceAddress =
    LogosNSRuntimeModuleInstanceAddress(
      runtime_instance_id: e.runtimeInstanceId, module_instance_id: id
    )

  proc settingsOf(
      rc: ptr LogosRuntimeControlBinding, e: Engine, id: string
  ): LogosNSRuntimeControlPermissionSettingsState =
    let r = rcCall(
      rc,
      "get_permission_settings",
      encode(LogosNSRuntimeControlGetPermissionSettingsRequest(target: e.target(id))).tryGet,
    )
    check r.code == ecOk
    if r.code == ecOk:
      result = LogosNSRuntimeControlGetPermissionSettingsResponse.decode(r.response).tryGet.state

  proc replaceSettings(
      rc: ptr LogosRuntimeControlBinding,
      e: Engine,
      id: string,
      revision: uint64,
      xs: seq[PermissionSetting],
  ): LogosNSRuntimeControlPermissionSettingsState =
    let r = rcCall(
      rc,
      "update_permission_settings",
      encode(
        LogosNSRuntimeControlUpdatePermissionSettingsRequest(
          target: e.target(id), expected_revision: revision, permissions: xs.toRc
        )
      ).tryGet,
    )
    check r.code == ecOk
    if r.code == ecOk:
      result = r.accepted(LogosNSRuntimeControlUpdatePermissionSettingsResponse).state

  template requireLive() =
    ## A live case needs the OS sandbox. Without it the case is skipped, or
    ## fails when `LCN_SANDBOX_LIVE_REQUIRED` is set (Fable's finding 10).
    ## unittest2 0.3.0 runs a test's body inside its `runTest` proc, whose
    ## result is the status: a bare `return` would report the case OK, so the
    ## case returns the status `skip()` or `fail()` set.
    if not sandboxSupported():
      if existsEnv("LCN_SANDBOX_LIVE_REQUIRED"):
        checkpoint(
          "LCN_SANDBOX_LIVE_REQUIRED is set, and the OS sandbox probe says " &
            "unsupported (" & sandboxCapabilities().backend & ")"
        )
        fail()
      else:
        skip()
      return testStatusIMPL

  func parseErrno(line: string): int =
    let idx = line.find("errno=")
    if idx < 0:
      return -1
    try:
      parseInt(line[idx + 6 ..^ 1].splitWhitespace[0])
    except ValueError:
      -1

  func refusedBy(line, cmd: string, errnos: openArray[int]): bool =
    line.startsWith(cmd & " err ") and parseErrno(line) in errnos

  func unhex(s: string): seq[byte] =
    var i = 0
    while i + 1 < s.len:
      result.add(byte(fromHex[uint8](s[i .. i + 1])))
      i += 2

  when defined(posix):
    proc openLoopbackTcpListener(): tuple[fd: cint, port: uint16] =
      let fd = posix.socket(AF_INET, SOCK_STREAM, 0)
      doAssert cint(fd) >= 0
      var one: cint = 1
      discard setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, addr one, SockLen(sizeof(one)))
      var sa: Sockaddr_in
      sa.sin_family = TSa_Family(AF_INET)
      sa.sin_addr.s_addr = htonl(0x7F000001'u32)
      sa.sin_port = 0
      doAssert bindSocket(fd, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) == 0
      doAssert posix.listen(fd, 8) == 0
      var alen = SockLen(sizeof(sa))
      doAssert getsockname(fd, cast[ptr SockAddr](addr sa), addr alen) == 0
      (cint(fd), ntohs(sa.sin_port))

    proc openUnixListener(path: string): cint =
      if fileExists(path):
        removeFile(path)
      let fd = posix.socket(AF_UNIX, SOCK_STREAM, 0)
      doAssert cint(fd) >= 0
      var sa: Sockaddr_un
      sa.sun_family = TSa_Family(AF_UNIX)
      for i, ch in path:
        sa.sun_path[i] = ch
      doAssert bindSocket(fd, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) == 0
      doAssert posix.listen(fd, 4) == 0
      cint(fd)

    proc openUnixDgram(path: string): cint =
      ## A path-named datagram socket the host binds outside every grant.
      if fileExists(path):
        removeFile(path)
      let fd = posix.socket(AF_UNIX, SOCK_DGRAM, 0)
      doAssert cint(fd) >= 0
      var sa: Sockaddr_un
      sa.sun_family = TSa_Family(AF_UNIX)
      for i, ch in path:
        sa.sun_path[i] = ch
      doAssert bindSocket(fd, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) == 0
      cint(fd)

  # ======================================================================================
  # Suite 1: Permission Profile v2, strict det-CBOR sets, containment & policy compilation
  # ======================================================================================

  suite "sandbox.profile-v2: schema, set ordering, containment & placement rules [Track B; B-C5, Q2]":
    test "ProfileV1 stays frozen and ProfileV2 has all 7 sorted definitions":
      let p1 = profileV1()
      check p1.name == ProfileV1
      check p1.definitions.len == 1
      check p1.definitions[0].name == HostAmbient
      check p1.minimum.len == 1

      let p2 = profileV2()
      check p2.name == ProfileV2
      check p2.definitions.len == 7
      for i in 1 ..< p2.definitions.len:
        check p2.definitions[i - 1].name < p2.definitions[i].name
      # Placement-dependent active & minimum checks (Q2 / CAP-0084)
      check p2.activeInFor(HostAmbient, "process")
      check p2.activeInFor(HostAmbient, "")
      check not p2.activeInFor(HostAmbient, "sandbox")
      for osPerm in [FsRead, FsWrite, NetOutbound, NetListen, ProcessSpawn, Resources]:
        check p2.activeInFor(osPerm, "sandbox")
        check not p2.activeInFor(osPerm, "process")
        check not p2.activeInFor(osPerm, "")
      check p2.minimumFor("sandbox").len == 0
      check p2.minimumFor("process").len == 1
      check p2.minimumFor("").len == 1

    test "conforms() rejects unsorted/duplicate sets, non-normalized paths, private scope, bad bounds [B-C5, B-C2, Q3]":
      let p2 = profileV2()
      proc conformsOk(name: string, bytes: openArray[byte]): bool =
        p2.validate(name, bytes).isOk

      # Valid normalized, strictly ascending paths (det-CBOR order: shorter first!)
      check conformsOk(FsRead, fsReadSetting(["/a", "/b", "/aa"]).constraints)
      # Unsorted in det-CBOR order ("/aa" is longer than "/b", so "/b" must come before "/aa")
      check not conformsOk(FsRead, fsReadSetting(["/aa", "/b"]).constraints)
      # Duplicate
      check not conformsOk(FsRead, fsReadSetting(["/a", "/a"]).constraints)
      # Empty array
      check not conformsOk(FsRead, fsReadSetting([]).constraints)
      # Relative path, dot-dot, trailing slash
      check not conformsOk(FsRead, fsReadSetting(["relative/path"]).constraints)
      check not conformsOk(FsRead, fsReadSetting(["/a/../b"]).constraints)
      check not conformsOk(FsRead, fsReadSetting(["/a/"]).constraints)
      check not conformsOk(FsRead, fsReadSetting(["/a//b"]).constraints)
      check conformsOk(FsRead, fsReadSetting(["/"]).constraints)

      # Network: Q3 forbids "private", requires strict ascending protocols and tcp_ports
      check conformsOk(NetOutbound, netSetting(NetOutbound).constraints)
      check conformsOk(
        NetOutbound,
        netSetting(NetOutbound, ["tcp", "udp"], "loopback", [80'u16, 443'u16]).constraints,
      )
      check not conformsOk(
        NetOutbound, netSetting(NetOutbound, scope = "private").constraints
      )
      check not conformsOk(
        NetOutbound, netSetting(NetOutbound, ["udp", "tcp"]).constraints
      )
      check not conformsOk(
        NetOutbound, netSetting(NetOutbound, ["tcp", "tcp"]).constraints
      )
      check not conformsOk(
        NetOutbound, netSetting(NetOutbound, tcpPorts = [443'u16, 80'u16]).constraints
      )
      check not conformsOk(
        NetOutbound, netSetting(NetOutbound, tcpPorts = [443'u16, 443'u16]).constraints
      )

      # process-spawn: 1..1024
      check conformsOk(ProcessSpawn, processSpawnSetting().constraints)
      check conformsOk(ProcessSpawn, processSpawnSetting(1'u16).constraints)
      check conformsOk(ProcessSpawn, processSpawnSetting(1024'u16).constraints)
      check not conformsOk(ProcessSpawn, processSpawnSetting(1025'u16).constraints)
      check not conformsOk(
        ProcessSpawn, cborBytes(cborMap((cbor("max_processes"), cbor(0'u64))))
      )

      # resources: max_open_files >= 128 (B-C2)
      check conformsOk(Resources, resourcesSetting(maxOpenFiles = 128'u32).constraints)
      check not conformsOk(
        Resources, resourcesSetting(maxOpenFiles = 64'u32).constraints
      )
      check not conformsOk(
        Resources, resourcesSetting(maxOpenFiles = 127'u32).constraints
      )

    test "containment rules: subpath, absent broad = unconstrained, numeric bounds [B-C5]":
      let p2 = profileV2()
      # Subpath containment
      check p2.contained(
        FsRead, fsReadSetting(["/a/b/c"]).constraints, fsReadSetting(["/a"]).constraints
      )
      check not p2.contained(
        FsRead, fsReadSetting(["/ab"]).constraints, fsReadSetting(["/a"]).constraints
      )
      check p2.contained(
        FsRead, fsReadSetting(["/a/b"]).constraints, fsReadSetting(["/"]).constraints
      )
      check not p2.contained(
        FsRead, fsReadSetting(["/a"]).constraints, fsReadSetting(["/a/b"]).constraints
      )

      # Network: absent field in broad = unconstrained
      let anyNet = netSetting(NetOutbound).constraints
      let narrowNet =
        netSetting(NetOutbound, ["tcp"], "loopback", [443'u16]).constraints
      let broaderNet =
        netSetting(NetOutbound, ["tcp", "udp"], "any", [80'u16, 443'u16]).constraints
      check p2.contained(NetOutbound, narrowNet, anyNet)
      check not p2.contained(NetOutbound, anyNet, narrowNet)
      check p2.contained(NetOutbound, narrowNet, broaderNet)
      check not p2.contained(NetOutbound, broaderNet, narrowNet)

      # process-spawn & resources
      check p2.contained(
        ProcessSpawn,
        processSpawnSetting(4'u16).constraints,
        processSpawnSetting().constraints,
      )
      check p2.contained(
        ProcessSpawn,
        processSpawnSetting(4'u16).constraints,
        processSpawnSetting(8'u16).constraints,
      )
      check not p2.contained(
        ProcessSpawn,
        processSpawnSetting(10'u16).constraints,
        processSpawnSetting(8'u16).constraints,
      )
      check not p2.contained(
        ProcessSpawn,
        processSpawnSetting().constraints,
        processSpawnSetting(8'u16).constraints,
      )
      check p2.contained(
        Resources,
        resourcesSetting(maxOpenFiles = 256'u32, maxCpuSeconds = 10'u64).constraints,
        resourcesSetting(maxOpenFiles = 512'u32).constraints,
      )
      check not p2.contained(
        Resources,
        resourcesSetting(maxOpenFiles = 1024'u32).constraints,
        resourcesSetting(maxOpenFiles = 512'u32).constraints,
      )

    test "[Fable's findings 3, 8] one probe answers every caller; Windows does not advertise sandbox":
      let first = sandboxCapabilities()
      check sandboxCapabilities() == first
      check sandboxSupported() == first.supported
      when defined(windows) and not defined(lcnWindowsSandbox):
        check not first.supported
        check first.backend == "none"
      when defined(linux) and not defined(android):
        echo "sandbox: ", first.backend, ", Landlock ABI ", first.landlockAbi
      elif defined(macosx):
        echo "sandbox: ", first.backend

    test "compileSandboxPolicy rejects Runtime store/work/endpoint overlap including symlinks [B-C5] and unenforceable constraints [B-C6, Q7]":
      let base = work / "compile_unit"
      createDir(base / "store")
      createDir(base / "work")
      createDir(base / "ep")
      createDir(base / "allowed")
      let symlinkToStore = base / "alias_store"
      when defined(posix):
        createSymlink(base / "store", symlinkToStore)
      let protected = @[base / "store", base / "work", base / "ep"]

      # Test policy compilation using an explicit supported capability set so
      # this pure unit test runs identically inside Nix's outer macOS sandbox.
      let unitCaps = SandboxCapabilities(
        supported: true,
        backend: "unit",
        supportsLoopbackScope: defined(macosx),
        supportsTcpPorts: true,
        supportsMemoryLimit: false,
        supportsMaxProcesses: false,
        supportsOpenFilesLimit: true,
        supportsFileSizeLimit: true,
        supportsCpuLimit: true,
      )

      # Valid default-deny
      let emptyRes = compileSandboxPolicy(@[], protected, unitCaps)
      check emptyRes.isOk

      # Allowed fs-write outside protected dirs succeeds
      let okWrite =
        compileSandboxPolicy(@[fsWriteSetting([base / "allowed"])], protected, unitCaps)
      check okWrite.isOk

      # Direct overlap with store_dir rejected
      let badDirect =
        compileSandboxPolicy(@[fsWriteSetting([base / "store"])], protected, unitCaps)
      check badDirect.isErr
      # Enclosing parent of store_dir rejected
      let badParent =
        compileSandboxPolicy(@[fsWriteSetting([base])], protected, unitCaps)
      check badParent.isErr
      # Symlink aliasing store_dir rejected post-realpath (B-C5)
      when defined(posix):
        let badSymlink =
          compileSandboxPolicy(@[fsWriteSetting([symlinkToStore])], protected, unitCaps)
        check badSymlink.isErr

      # [Fable's finding 5] A granted path with a symbolic link on it is refused
      # though it overlaps nothing: whoever can replace a directory on it would
      # move the grant. Its canonical form is granted.
      when defined(posix):
        let aliasAllowed = base / "alias_allowed"
        createSymlink(base / "allowed", aliasAllowed)
        for setting in [fsReadSetting([aliasAllowed]), fsWriteSetting([aliasAllowed])]:
          let viaLink = compileSandboxPolicy(@[setting], protected, unitCaps)
          check viaLink.isErr
          if viaLink.isErr:
            check "is not canonical" in viaLink.error
        # A link on a parent directory counts as well.
        createDir(base / "allowed" / "inner")
        let viaParentLink = compileSandboxPolicy(
          @[fsReadSetting([aliasAllowed / "inner"])], protected, unitCaps
        )
        check viaParentLink.isErr
        if viaParentLink.isErr:
          check "is not canonical" in viaParentLink.error
        let direct = compileSandboxPolicy(
          @[
            fsReadSetting([base / "allowed"]),
            fsWriteSetting([base / "allowed" / "inner"]),
          ],
          protected,
          unitCaps,
        )
        check direct.isOk
        if direct.isOk:
          check direct.get.fsRead == @[base / "allowed"]

      # Unenforceable constraints on Linux/macOS fail closed (B-C6, Q7)
      when defined(linux) or defined(macosx):
        check compileSandboxPolicy(
          @[resourcesSetting(maxMemoryBytes = 1024'u64 * 1024'u64)], protected, unitCaps
        ).isErr
        check compileSandboxPolicy(@[processSpawnSetting(4'u16)], protected, unitCaps).isErr
      when defined(linux):
        check compileSandboxPolicy(
          @[netSetting(NetOutbound, ["tcp"], "loopback")], protected, unitCaps
        ).isErr

      # Snapshot digest changes when permissions change (B-C3)
      check sandboxSnapshotDigest(@[]) !=
        sandboxSnapshotDigest(@[fsReadSetting([base / "allowed"])])

      # [Fix 2] Additive-exec W^X fail-closed checks on Linux & Windows when
      # process-spawn is combined with fs-read enclosing state_dir or fs-write.
      let linuxAbi4 = SandboxCapabilities(
        supported: true,
        backend: "linux-landlock-seccomp",
        landlockAbi: 4,
        supportsTcpPorts: true,
        supportsLoopbackScope: false,
        supportsOpenFilesLimit: true,
        supportsFileSizeLimit: true,
        supportsCpuLimit: true,
      )
      let linuxAbi3 = SandboxCapabilities(
        supported: true,
        backend: "linux-landlock-seccomp",
        landlockAbi: 3,
        supportsTcpPorts: false,
        supportsLoopbackScope: false,
        supportsOpenFilesLimit: true,
        supportsFileSizeLimit: true,
        supportsCpuLimit: true,
      )
      let winCaps = SandboxCapabilities(
        supported: true,
        backend: "windows-appcontainer",
        supportsTcpPorts: false,
        supportsLoopbackScope: false,
        supportsMemoryLimit: true,
        supportsMaxProcesses: true,
        supportsCpuLimit: true,
      )
      let wxDir = base / "wx_root"
      let wxState = wxDir / "state"
      let wxWrite = wxDir / "write"
      let wxRead = base / "wx_read_only"
      createDir(wxState)
      createDir(wxWrite)
      createDir(wxRead)
      # Disjoint fs-read + fs-write + process-spawn succeeds on Linux & Windows
      check compileSandboxPolicy(
        @[fsReadSetting([wxRead]), fsWriteSetting([wxWrite]), processSpawnSetting()],
        protected,
        linuxAbi4,
        stateDir = wxState,
      ).isOk
      check compileSandboxPolicy(
        @[fsReadSetting([wxRead]), fsWriteSetting([wxWrite]), processSpawnSetting()],
        protected,
        winCaps,
        stateDir = wxState,
      ).isOk
      # fs-read enclosing state_dir with process-spawn fails closed on Linux & Windows
      check compileSandboxPolicy(
        @[fsReadSetting([wxDir]), processSpawnSetting()],
        protected,
        linuxAbi4,
        stateDir = wxState,
      ).isErr
      check compileSandboxPolicy(
        @[fsReadSetting([wxDir]), processSpawnSetting()],
        protected,
        winCaps,
        stateDir = wxState,
      ).isErr
      # fs-read enclosing fs-write with process-spawn fails closed on Linux & Windows
      check compileSandboxPolicy(
        @[fsReadSetting([wxDir]), fsWriteSetting([wxWrite]), processSpawnSetting()],
        protected,
        linuxAbi4,
      ).isErr
      check compileSandboxPolicy(
        @[fsReadSetting([wxDir]), fsWriteSetting([wxWrite]), processSpawnSetting()],
        protected,
        winCaps,
      ).isErr

      # [Fix 5] Unenforceable Linux & Windows UDP / asymmetric-protocol combinations
      # Linux ABI 4:
      # - net-listen UDP without net-outbound UDP -> fail closed
      check checkSandboxEnforceable(@[netSetting(NetListen, ["udp"], "any")], linuxAbi4).isErr
      check checkSandboxEnforceable(
        @[netSetting(NetListen, ["tcp", "udp"], "any")], linuxAbi4
      ).isErr
      # - net-outbound UDP + TCP-only net-listen -> fail closed
      check checkSandboxEnforceable(
        @[
          netSetting(NetListen, ["tcp"], "any"), netSetting(NetOutbound, ["udp"], "any")
        ],
        linuxAbi4,
      ).isErr
      # - symmetric UDP (outbound + listen) -> allowed
      check checkSandboxEnforceable(
        @[
          netSetting(NetListen, ["udp"], "any"), netSetting(NetOutbound, ["udp"], "any")
        ],
        linuxAbi4,
      ).isOk
      # Linux ABI < 4: asymmetric TCP direction combined with UDP -> fail closed
      check checkSandboxEnforceable(
        @[netSetting(NetOutbound, ["tcp", "udp"], "any")], linuxAbi3
      ).isErr
      check checkSandboxEnforceable(
        @[
          netSetting(NetListen, ["tcp", "udp"], "any"),
          netSetting(NetOutbound, ["tcp", "udp"], "any"),
        ],
        linuxAbi3,
      ).isOk
      # Windows: TCP-only, UDP-only, or net-listen without net-outbound -> fail closed
      check checkSandboxEnforceable(@[netSetting(NetOutbound, ["tcp"], "any")], winCaps).isErr
      check checkSandboxEnforceable(@[netSetting(NetOutbound, ["udp"], "any")], winCaps).isErr
      check checkSandboxEnforceable(
        @[netSetting(NetListen, ["tcp", "udp"], "any")], winCaps
      ).isErr
      check checkSandboxEnforceable(
        @[netSetting(NetOutbound, ["tcp", "udp"], "any")], winCaps
      ).isOk
      check checkSandboxEnforceable(
        @[
          netSetting(NetListen, ["tcp", "udp"], "any"),
          netSetting(NetOutbound, ["tcp", "udp"], "any"),
        ],
        winCaps,
      ).isOk

  # ======================================================================================
  # Suite 2: Fail-closed CAP-0084, LDR-0067, B-C3 (runs even inside Nix macOS sandbox!)
  # ======================================================================================

  suite "sandbox.fail-closed: CAP-0084, LDR-0067, and private-handoff B-C3 [Track B]":
    teardown:
      leftover()
      check noHostLeft()

    test "CAP-0084 & Fix 4: initialSettings with inactive placement permissions report failed before start":
      # host-ambient is inactive on sandbox: initial settings are marked `failed`
      # BEFORE start, admission fails closed with NOT_AUTHORISED, and
      # update_permission_settings replacing [] -> [host-ambient] settles `failed`.
      var cfg = sbConfig(probeSettings = @[ambientSetting()])
      let e = fixtureEngine(cfg)
      let (_, rc) = e.startClient("client")
      discard e.create(sbProbeRecord(placement = "sandbox"), "probe").tryGet
      let pre = settingsOf(rc, e, "probe")
      check ($pre.application.kind).toLowerAscii == "failed"
      let r1 = e.start("probe")
      check r1.isErr and r1.error.code == ecNotAuthorised
      check e.view("probe").tryGet.state == msUnloaded
      check failureOf(e.view("probe").tryGet) == "permission-enforcement-failed"
      e.finish()

      var cfg1b = sbConfig(probeSettings = @[])
      let e1b = fixtureEngine(cfg1b)
      let (_, rc1b) = e1b.startClient("client")
      discard e1b.create(sbProbeRecord(placement = "sandbox"), "probe").tryGet
      let cur1b = settingsOf(rc1b, e1b, "probe")
      let st1b =
        replaceSettings(rc1b, e1b, "probe", cur1b.revision, @[ambientSetting()])
      check ($st1b.application.kind).toLowerAscii == "failed"
      e1b.finish()

      # fs-read on placement: "process" fails closed (CAP-0084) before start too;
      # note UTF-8 ascending order: logos-core-nim.fs-read < logos-core-nim.host-ambient.
      let dir = work / "cap0084_dir"
      createDir(dir)
      var cfg2 = sbConfig(probeSettings = @[fsReadSetting([dir]), ambientSetting()])
      let e2 = fixtureEngine(cfg2)
      let (_, rc2) = e2.startClient("client")
      discard e2.create(sbProbeRecord(placement = "process"), "probe").tryGet
      let pre2 = settingsOf(rc2, e2, "probe")
      check ($pre2.application.kind).toLowerAscii == "failed"
      let r2 = e2.start("probe")
      check r2.isErr and r2.error.code == ecNotAuthorised
      check e2.view("probe").tryGet.state == msUnloaded
      check failureOf(e2.view("probe").tryGet) == "permission-enforcement-failed"
      e2.finish()

      var cfg2b = sbConfig(probeSettings = @[ambientSetting()])
      let e2b = fixtureEngine(cfg2b)
      let (_, rc2b) = e2b.startClient("client")
      discard e2b.create(sbProbeRecord(placement = "process"), "probe").tryGet
      let cur2b = settingsOf(rc2b, e2b, "probe")
      let st2b = replaceSettings(
        rc2b, e2b, "probe", cur2b.revision, @[fsReadSetting([dir]), ambientSetting()]
      )
      check ($st2b.application.kind).toLowerAscii == "failed"
      e2b.finish()

    test "Fix 3: package-backed placement: sandbox records Sandbox in CA SharedFacts and get_execution_summary":
      let facts = newSharedFacts(RuntimeId)
      defer:
        freeSharedFacts(facts)
      var cfg = sbConfig()
      cfg.facts = facts
      let e = fixtureEngine(cfg)
      let (_, rc) = e.startClient("client")
      let pkgRec = ModuleRecord(
        module: ProbeModule,
        strategy: stHostedDynamic,
        placement: "sandbox",
        pendingPackage: Opt.some(PackagePin(package: "logos.sbpkg", version: "1.0.0")),
        stateAssignment: Opt.some("pkgsp"),
      )
      discard e.create(pkgRec, "pkg_inst").tryGet
      # 1. Verify CA SharedFacts attribute source reports Sandbox (not Process!)
      let fl = facts.lookup("pkg_inst")
      check fl.kind == flFound
      if fl.kind == flFound:
        check fl.facts.selection.isSome
        if fl.facts.selection.isSome:
          let impl = fl.facts.selection.get.implementation
          check impl.kind ==
            LogosNSRuntimeControlExecutionSelectionImplementationChoiceKind.Hosted_dynamic
          check impl.arm_Hosted_dynamic.placement.kind ==
            LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicPlacementChoiceKind.Sandbox
      # 2. Verify get_execution_summary reports Sandbox as well
      let sumRes = rcCall(
        rc,
        "get_execution_summary",
        encode(
          LogosNSRuntimeControlGetExecutionSummaryRequest(target: e.target("pkg_inst"))
        ).tryGet,
      )
      check sumRes.code == ecOk
      if sumRes.code == ecOk:
        let sum = LogosNSRuntimeControlGetExecutionSummaryResponse.decode(
          sumRes.response
        ).tryGet
        check sum.selection.isSome
        if sum.selection.isSome:
          let impl = sum.selection.get.implementation
          check impl.kind ==
            LogosNSRuntimeControlExecutionSelectionImplementationChoiceKind.Hosted_dynamic
          check impl.arm_Hosted_dynamic.placement.kind ==
            LogosNSRuntimeControlExecutionSelectionImplementationARHostedDynamicPlacementChoiceKind.Sandbox
      e.finish()

    when defined(linux) and not defined(android):
      test "[G996] below Landlock ABI 3 the probe does not advertise sandbox, the Loader omits it, and a sandbox start is refused":
        # Owner 2026-12-09, "Kernel 6.2+ only": the floor is ABI 3.
        check minLandlockAbi() == 3
        for abi in [1, 2]:
          setLandlockAbiForTests(abi)
          defer:
            setLandlockAbiForTests(0)
          let caps = sandboxCapabilities()
          checkpoint("forced ABI " & $abi & ": " & $caps)
          check not caps.supported
          check caps.backend == "none"
          check caps.landlockAbi == abi
          check not sandboxSupported()
          var cfg = sbConfig(probeSettings = @[])
          let e = fixtureEngine(cfg)
          # [Fable's Track B fixes recheck, point 1] The host's log names the
          # floor once, at the start, before any `sandbox` start is refused.
          let said =
            e.diagnostics.filterIt("the sandbox placement is not offered here: " in it)
          checkpoint("diagnostics: " & $said)
          check said.len == 1
          check said.anyIt(
            ("Landlock ABI " & $abi & " is below 3, the sandbox's floor (Linux 6.2)") in
              it
          )
          discard e.create(sbProbeRecord(placement = "sandbox"), "probe").tryGet
          discard e.start("probe")
          let v = e.view("probe").tryGet
          check v.state == msError
          check failureOf(v) == "loader-unsupported-strategy"
          e.finish()
          check noHostLeft()
        setLandlockAbiForTests(3)
        check sandboxCapabilities().supported
        check sandboxCapabilities().backend == "linux-landlock-seccomp"
        check sandboxUnsupportedReason() == ""
        block:
          var cfg = sbConfig(probeSettings = @[])
          let e = fixtureEngine(cfg)
          check not e.diagnostics.anyIt("the sandbox placement is not offered" in it)
          e.finish()
        setLandlockAbiForTests(0)

      test "[G996] the host's check refuses a Landlock ABI below 3, naming the floor":
        check landlockAbiCheck(0).isErr
        check "unavailable" in landlockAbiCheck(0).error
        for abi in [1, 2]:
          let r = landlockAbiCheck(abi)
          check r.isErr
          if r.isErr:
            check ("Landlock ABI " & $abi & " is below 3") in r.error
            check "O_TRUNC" in r.error
        for abi in [3, 4, 8]:
          check landlockAbiCheck(abi).isOk

    test "LDR-0067: when OS sandbox is unsupported, Loader omits sandbox and returns loader-unsupported-strategy":
      setSandboxUnsupportedForTests(true)
      defer:
        setSandboxUnsupportedForTests(false)
      check not sandboxSupported()

      var cfg = sbConfig(probeSettings = @[])
      let e = fixtureEngine(cfg)
      # [Fable's Track B fixes recheck, point 1] Said once, with the reason.
      check e.diagnostics.countIt(
        "the sandbox placement is not offered here: a test hook makes the OS sandbox probe answer unsupported" in
          it
      ) == 1
      discard e.create(sbProbeRecord(placement = "sandbox"), "probe").tryGet
      discard e.start("probe")
      let v = e.view("probe").tryGet
      check v.state == msError
      check failureOf(v) == "loader-unsupported-strategy"
      e.finish()
      check noHostLeft()

    test "B-C3: Loader realize with same public descriptor but changed sandboxDigest returns instance-conflict":
      let r = newRealizer(work / "bc3_realizer")
      r.registerDriver(
        StrategyDriver(
          strategy: stHostedDynamic, kind: dkHosted, placements: @["process", "sandbox"]
        )
      ).tryGet
      let desc = RealizationDescriptor(
        strategy: stHostedDynamic,
        module: ProbeModule,
        placement: "sandbox",
        artifact: ArtifactRecord(
          id: "sbprobe",
          localPath: sandboxProbeLib,
          hash: sandboxProbeDigest,
          hashSuite: HashSuiteId,
        ),
      )
      let req1 = RealizeRequest(
        moduleInstance: "inst-bc3",
        descriptor: desc,
        sandboxDigest: sandboxSnapshotDigest(@[]),
      )
      let step1 = r.begin(req1)
      check step1.isOk and step1.get.kind == skHosted
      discard r.completeHosted(req1, HostedInit(), nil)

      # Exact same descriptor & sandboxDigest -> idempotent skLive
      let same = r.begin(req1)
      check same.isOk and same.get.kind == skLive

      # Same public descriptor, DIFFERENT private sandboxDigest -> lecInstanceConflict!
      var req2 = req1
      req2.sandboxDigest = sandboxSnapshotDigest(@[fsReadSetting(["/tmp"])])
      let conflict = r.begin(req2)
      check conflict.isErr
      if conflict.isErr:
        check conflict.error.code == lecInstanceConflict

  # ======================================================================================
  # Suite 3: Live OS-enforced sandbox breakout tests (Linux Landlock+seccomp / macOS Seatbelt)
  # ======================================================================================

  when defined(posix):
    suite "sandbox.live: real OS-enforced breakout & IPC tests [Track B; B-C1..B-C6]":
      teardown:
        leftover()
        check noHostLeft()

      test "default-deny sandbox blocks external FS, store_dir, state_dir exec, AF_UNIX, TCP, fork, netlink; allows state_dir, pthreads, empty snapshot":
        requireLive()
        let extDir = work / "ext_deny"
        createDir(extDir)
        let canary = extDir / "secret.txt"
        writeFile(canary, "top-secret-canary")
        let unixSockPath = shortBase / "deny_unix.sock"
        let unixFd = openUnixListener(unixSockPath)
        defer:
          discard posix.close(unixFd)
          if fileExists(unixSockPath):
            removeFile(unixSockPath)
        let (tcpFd, tcpPort) = openLoopbackTcpListener()
        defer:
          discard posix.close(tcpFd)

        var cfg = sbConfig(probeSettings = @[])
        cfg.storeDir = Opt.some(cfg.workDir / "store")
        let stateDir = cfg.stateRoot.get / "sp"
        createDir(stateDir)
        let scriptPath = stateDir / "runme.sh"
        writeFile(scriptPath, "#!/bin/sh\nexit 0\n")
        inclFilePermissions(scriptPath, {fpUserExec, fpGroupExec, fpOthersExec})

        discard writeCmds(
          cfg,
          "sp",
          "read /etc/passwd",
          "read " & canary,
          "write " & (extDir / "escape.txt") & " nope",
          "write " & (cfg.storeDir.get / "escape.txt") & " nope",
          "write " & (stateDir / "inside.txt") & " okdata",
          "read " & (stateDir / "inside.txt"),
          "spawn-exec " & scriptPath,
          "unix-connect " & unixSockPath,
          "tcp-connect 127.0.0.1 " & $tcpPort,
          "tcp-listen 127.0.0.1 0",
          "fork",
          "pthread",
          "netlink-route",
          "rc-perms",
        )

        let e = openEngine(cfg).tryGet
        defer:
          e.finish()
        discard
          e.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
        discard e.start("probe").tryGet
        check e.view("probe").tryGet.state == msReady

        let outLines = readLinesSafe(stateDir / "sandbox.out")
        check outLines.len == 14
        # 0: read /etc/passwd -> denied
        check outLines[0].startsWith("read err ")
        check parseErrno(outLines[0]) in [int(EACCES), int(EPERM)]
        # 1: read external canary -> denied
        check outLines[1].startsWith("read err ")
        check parseErrno(outLines[1]) in [int(EACCES), int(EPERM)]
        # 2: write external -> denied
        check outLines[2].startsWith("write err ")
        check parseErrno(outLines[2]) in [int(EACCES), int(EPERM)]
        # 3: write Runtime store_dir -> denied
        check outLines[3].startsWith("write err ")
        check parseErrno(outLines[3]) in [int(EACCES), int(EPERM)]
        # 4 & 5: write & read inside state_dir -> OK
        check outLines[4] == "write ok"
        check outLines[5] == "read ok bytes=6"
        # 6: exec inside state_dir -> denied (noexec & no process-spawn)
        check outLines[6].startsWith("spawn-exec err ")
        check parseErrno(outLines[6]) in [int(EACCES), int(EPERM)]
        # 7: direct AF_UNIX connect -> denied (B-C1)
        check outLines[7].startsWith("unix-connect err ")
        check parseErrno(outLines[7]) in [int(EACCES), int(EPERM)]
        # 8: TCP connect -> denied
        check outLines[8].startsWith("tcp-connect err ")
        check parseErrno(outLines[8]) in [int(EACCES), int(EPERM)]
        # 9: TCP listen -> denied
        check outLines[9].startsWith("tcp-listen err ")
        check parseErrno(outLines[9]) in [int(EACCES), int(EPERM)]
        # 10: fork -> denied
        check outLines[10].startsWith("fork err ")
        check parseErrno(outLines[10]) in [int(EACCES), int(EPERM)]
        # 11: pthread -> OK
        check outLines[11] == "pthread ok"
        # 12: netlink-route -> denied on Linux (Q8)
        when defined(linux):
          check outLines[12].startsWith("netlink-route err ")
          check parseErrno(outLines[12]) in [int(EACCES), int(EPERM)]
        # 13: get_execution_permissions -> available, permissions == [] (B-C3)
        check outLines[13].startsWith("rc-perms ok ")
        let rawResp = unhex(outLines[13]["rc-perms ok ".len ..^ 1])
        let resp =
          LogosNSRuntimeControlGetExecutionPermissionsResponse.decode(rawResp).tryGet
        check resp.kind ==
          LogosNSRuntimeControlGetExecutionPermissionsResponseKind.Available
        check resp.arm_Available.permissions.len == 0

      test "B-C2: C __attribute__((constructor)) breakout is blocked during dlopen() BEFORE _MODULE_init":
        requireLive()
        var cfg = sbConfig()
        let stateDir = cfg.stateRoot.get / "sc"
        createDir(stateDir)
        let e = fixtureEngine(cfg)
        discard
          e.create(sbCtorRecord(placement = "sandbox", state = "sc"), "ctor").tryGet
        discard e.start("ctor").tryGet
        check e.view("ctor").tryGet.state == msReady

        let lines = readLinesSafe(stateDir / "ctor.out")
        check lines.len == 5
        check lines[0] == "ran=1"
        check lines[1] == "open_ok=0"
        check parseInt(lines[2]["open_errno=".len ..^ 1]) in [int(EACCES), int(EPERM)]
        check lines[3] == "sock_ok=0"
        check parseInt(lines[4]["sock_errno=".len ..^ 1]) in [int(EACCES), int(EPERM)]
        e.finish()

      test "B-C1: carrier-brokered Logos IPC succeeds with permissions: [] while direct AF_UNIX to endpoint_dir is blocked":
        requireLive()
        var cfg = sbConfig()
        let probeState = cfg.stateRoot.get / "cp"
        createDir(probeState)
        writeFile(probeState / "probe.cmd", "serve\n")

        let e = fixtureEngine(cfg)
        discard
          e.create(sbMeterRecord(placement = "sandbox", state = "sm"), "meter").tryGet
        discard e.create(
          sbConsumerProbeRecord(placement = "sandbox", state = "cp"), "consumer"
        ).tryGet
        discard e.start("meter").tryGet
        discard e.start("consumer").tryGet
        check e.view("meter").tryGet.state == msReady
        check e.view("consumer").tryGet.state == msReady

        # Helper to drive probe_module's command thread
        var cmdSeq = 0
        proc runConsumerCmd(cmd: string): string =
          inc cmdSeq
          let tmpPath = probeState / (".cmd-" & $cmdSeq & ".tmp")
          let cmdPath = probeState / ("cmd-" & $cmdSeq)
          writeFile(tmpPath, cmd)
          moveFile(tmpPath, cmdPath)
          let outPath = probeState / ("out-" & $cmdSeq)
          # [IMPL] Longer than the Hello deadline (`roomytransport`): a late Hello
          # then answers with the Runtime's reason, not a missing file.
          let answered = proc(): bool =
            fileExists(outPath)
          check waitUntil(answered, seconds = RoomyHelloMs div 1000 + 10 * Slow)
          readFile(outPath).strip

        # Establish route from sandboxed consumer to sandboxed meter provider
        let estReq = establishReq("sb-route-1", meterRoot)
        let estOut = runConsumerCmd("rc establish_route " & hexOf(estReq))
        check estOut.startsWith("0 ")
        let estResp = LogosNSRuntimeControlEstablishRouteResponse.decode(
          unhex(estOut[2 ..^ 1])
        ).tryGet
        check estResp.routes.len == 1
        let routeId = estResp.routes[0].route

        # Materialize route (triggers carrier connect_route -> Runtime SCM_RIGHTS!)
        let matOut = runConsumerCmd(
          "materialize 0 " & routeId & " " & hexOf(meterRoot) & " " & hexOf(meterSchema)
        )
        check matOut == "0"

        # Call meter.read(4) over the brokered local-transport route!
        let rdReq = encode(MeterReadRequest(channel: 4'u32)).tryGet
        let callOut = runConsumerCmd("call 0 read " & hexOf(rdReq))
        check callOut.startsWith("0 ")
        let rdResp = MeterReadResponse.decode(unhex(callOut[2 ..^ 1])).tryGet
        check rdResp.label == "ch4"
        check rdResp.reading.value == 40

        # Subscribe to meter.changed_event over the brokered route and verify delivery
        let subOut = runConsumerCmd("subscribe 0 meter.changed_event ev1")
        check subOut.startsWith("0 ")
        let rdReq21 = encode(MeterReadRequest(channel: 21'u32)).tryGet
        let callOut2 = runConsumerCmd("call 0 read " & hexOf(rdReq21))
        check callOut2.startsWith("0 ")
        check waitUntil(
          proc(): bool =
            readLinesSafe(probeState / "deliveries").len >= 1
        )
        let delivs = readLinesSafe(probeState / "deliveries")
        check delivs.len >= 1
        check delivs[0].startsWith("ev1 meter.changed_event ")
        let ev = MeterChangedEvent.decode(unhex(delivs[0].split(' ')[2]))
        check ev.isOk and ev.get.value == 210

        # Verify direct AF_UNIX connect to meter's actual endpoint_dir socket is DENIED!
        var epSock = ""
        for kind, path in walkDir(cfg.endpointDir, relative = false):
          if kind in {pcFile, pcLinkToFile} or path.endsWith(".sock"):
            epSock = path
            break
          if kind == pcDir:
            for k2, p2 in walkDir(path, relative = false):
              if p2.endsWith(".sock"):
                epSock = p2
                break
        if epSock.len > 0:
          discard writeCmds(cfg, "sp", "unix-connect " & epSock)
          discard e.create(
            sbProbeRecord(placement = "sandbox", state = "sp"), "direct_probe"
          ).tryGet
          discard e.start("direct_probe").tryGet
          let probeOut = readLinesSafe(cfg.stateRoot.get / "sp" / "sandbox.out")
          check probeOut.len == 1
          check probeOut[0].startsWith("unix-connect err ")
          check parseErrno(probeOut[0]) in [int(EACCES), int(EPERM)]
        check runConsumerCmd("release 0") == "0"
        e.finish()

      test "fs-read & fs-write granted and live-revoked via update_permission_settings":
        requireLive()
        let base = work / "fs_grant_revoke"
        createDir(base / "read_real")
        createDir(base / "write_real")
        let canary = base / "read_real" / "hello.txt"
        writeFile(canary, "hello-sandbox")

        # [Fable's finding 5] the canonical path; a link is refused (below).
        let grantRead = fsReadSetting([base / "read_real"])
        let grantWrite = fsWriteSetting([base / "write_real"])
        var cfg =
          sbConfig(probeSettings = @[grantRead, grantWrite], policy = allowAll())
        let stateDir = writeCmds(
          cfg,
          "sp",
          "read " & canary,
          "write " & (base / "write_real" / "created.txt") & " written",
          "read /etc/passwd",
        )
        let e = fixtureEngine(cfg)
        let (_, rc) = e.startClient("client")
        discard
          e.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
        discard e.start("probe").tryGet
        check e.view("probe").tryGet.state == msReady

        let out1 = readLinesSafe(stateDir / "sandbox.out")
        check out1.len == 3
        check out1[0] == "read ok bytes=13"
        check out1[1] == "write ok"
        check readFile(base / "write_real" / "created.txt") == "written"
        # /etc/passwd still denied!
        check out1[2].startsWith("read err ")
        check parseErrno(out1[2]) in [int(EACCES), int(EPERM)]

        # Live revocation: update_permission_settings -> [] stops host and settles applied
        let cur = settingsOf(rc, e, "probe")
        let upd = replaceSettings(rc, e, "probe", cur.revision, @[])
        check ($upd.application.kind).toLowerAscii in ["pending", "applied"]
        check waitUntil(
          proc(): bool =
            ($settingsOf(rc, e, "probe").application.kind).toLowerAscii == "applied"
        )
        # Re-start probe with revoked settings -> reads & writes to those dirs now fail!
        removeFile(stateDir / "sandbox.out")
        discard e.start("probe").tryGet
        check e.view("probe").tryGet.state == msReady
        let out2 = readLinesSafe(stateDir / "sandbox.out")
        check out2.len == 3
        check out2[0].startsWith("read err ")
        check parseErrno(out2[0]) in [int(EACCES), int(EPERM)]
        check out2[1].startsWith("write err ")
        check parseErrno(out2[1]) in [int(EACCES), int(EPERM)]
        e.finish()

      test "fs-write overlapping Runtime store_dir via symlink fails closed [B-C5]":
        requireLive()
        var cfg = sbConfig()
        cfg.storeDir = Opt.some(cfg.workDir / "store")
        createDir(cfg.storeDir.get)
        setFilePermissions(cfg.storeDir.get, {fpUserRead, fpUserWrite, fpUserExec})
        let alias = work / "store_alias_live"
        if symlinkExists(alias) or dirExists(alias):
          removeFile(alias)
        createSymlink(cfg.storeDir.get, alias)
        cfg.initialSettings = @[
          InitialSettings(module: "client_module", permissions: @[ambientSetting()]),
          InitialSettings(module: CaModuleName, permissions: @[ambientSetting()]),
          InitialSettings(module: ProbeModule, permissions: @[fsWriteSetting([alias])]),
        ]
        let e = openEngine(cfg).tryGet
        defer:
          e.finish()
        discard
          e.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
        discard e.start("probe")
        check e.view("probe").tryGet.state == msError

      test "net-outbound & net-listen allow permitted TCP ports and block others; Linux allows AF_NETLINK when net granted [Q8]":
        requireLive()
        let caps = sandboxCapabilities()
        let (fd1, port1) = openLoopbackTcpListener()
        defer:
          discard posix.close(fd1)
        let (fd2, port2) = openLoopbackTcpListener()
        defer:
          discard posix.close(fd2)

        let scopeVal = if caps.supportsLoopbackScope: "loopback" else: "any"
        let outPerm =
          if caps.supportsTcpPorts:
            netSetting(NetOutbound, ["tcp"], scopeVal, [port1])
          else:
            netSetting(NetOutbound, ["tcp"], scopeVal)

        var cfg = sbConfig(probeSettings = @[outPerm])
        let stateDir = writeCmds(
          cfg,
          "sp",
          "tcp-connect 127.0.0.1 " & $port1,
          "tcp-connect 127.0.0.1 " & $port2,
          "tcp-listen 127.0.0.1 0",
          "netlink-route",
        )
        let e = fixtureEngine(cfg)
        discard
          e.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
        discard e.start("probe").tryGet
        check e.view("probe").tryGet.state == msReady

        let lines = readLinesSafe(stateDir / "sandbox.out")
        check lines.len == 4
        check lines[0] == "tcp-connect ok"
        if caps.supportsTcpPorts:
          check lines[1].startsWith("tcp-connect err ")
          check parseErrno(lines[1]) in [int(EACCES), int(EPERM)]
        # net-listen not granted -> still blocked
        check lines[2].startsWith("tcp-listen err ")
        check parseErrno(lines[2]) in [int(EACCES), int(EPERM)]
        # Linux Q8: AF_NETLINK NETLINK_ROUTE allowed when net-outbound is granted
        when defined(linux):
          check lines[3] == "netlink-route ok"
        e.finish()

        # Now test net-listen granted
        var cfg2 = sbConfig(probeSettings = @[netSetting(NetListen, ["tcp"], scopeVal)])
        let stateDir2 = writeCmds(cfg2, "sp", "tcp-listen 127.0.0.1 0")
        let e2 = fixtureEngine(cfg2)
        discard
          e2.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
        discard e2.start("probe").tryGet
        check e2.view("probe").tryGet.state == msReady
        let lines2 = readLinesSafe(stateDir2 / "sandbox.out")
        check lines2.len == 1
        check lines2[0].startsWith("tcp-listen ok port=")
        e2.finish()

      test "process-spawn allows fork and fs-read binary exec while state_dir and fs-write stay noexec [Fix 1, Fix 2]":
        requireLive()
        let base = work / "proc_spawn_wx"
        let readBinDir = base / "read_bin"
        let writeDir = base / "write_dir"
        createDir(readBinDir)
        createDir(writeDir)
        # On macOS prefer /usr/bin/true (links only /usr/lib, zero /nix/store
        # dependency); on Linux use findExe("true") (works both inside and
        # outside Nix sandbox).
        let trueExe =
          when defined(macosx):
            if fileExists("/usr/bin/true"):
              "/usr/bin/true"
            else:
              findExe("true")
          else:
            findExe("true")
        doAssert trueExe.len > 0, "true executable required for process-spawn exec test"
        # Keep basename "true" so multicall coreutils (e.g. Nixpkgs Linux)
        # recognizes argv[0] and exits 0.
        let readBin = readBinDir / "true"
        let writeBin = writeDir / "true"
        copyFileWithPermissions(trueExe, readBin)
        copyFileWithPermissions(trueExe, writeBin)
        inclFilePermissions(readBin, {fpUserExec, fpGroupExec, fpOthersExec})
        inclFilePermissions(writeBin, {fpUserExec, fpGroupExec, fpOthersExec})

        var cfg = sbConfig(
          probeSettings = @[
            fsReadSetting([readBinDir]),
            fsWriteSetting([writeDir]),
            processSpawnSetting(),
          ]
        )
        let stateDir = cfg.stateRoot.get / "sp"
        createDir(stateDir)
        let stateBin = stateDir / "true"
        copyFileWithPermissions(trueExe, stateBin)
        inclFilePermissions(stateBin, {fpUserExec, fpGroupExec, fpOthersExec})
        discard writeCmds(
          cfg,
          "sp",
          "fork",
          "spawn-exec " & stateBin,
          "spawn-exec " & writeBin,
          "spawn-exec " & readBin,
        )

        let e = fixtureEngine(cfg)
        discard
          e.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
        discard e.start("probe").tryGet
        check e.view("probe").tryGet.state == msReady
        let lines = readLinesSafe(stateDir / "sandbox.out")
        check lines.len == 4
        check lines[0] == "fork ok"
        # state_dir is ALWAYS noexec even when process-spawn is granted!
        check lines[1].startsWith("spawn-exec err ")
        check parseErrno(lines[1]) in [int(EACCES), int(EPERM)]
        # fs-write is ALWAYS noexec even when process-spawn is granted (Fix 1)!
        check lines[2].startsWith("spawn-exec err ")
        check parseErrno(lines[2]) in [int(EACCES), int(EPERM)]
        # Real binary inside fs-read outside /nix/store executes when process-spawn is granted (Fix 2)!
        check lines[3] == "spawn-exec ok exit=0"
        e.finish()

      test "resources: max_open_files=256 succeeds; unenforceable max_memory_bytes fails closed [B-C6, Q7]":
        requireLive()
        var cfg = sbConfig(
          probeSettings =
            @[resourcesSetting(maxOpenFiles = 256'u32, maxCpuSeconds = 60'u64)]
        )
        let stateDir = writeCmds(cfg, "sp", "pthread")
        let e = fixtureEngine(cfg)
        discard
          e.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
        discard e.start("probe").tryGet
        check e.view("probe").tryGet.state == msReady
        check readLinesSafe(stateDir / "sandbox.out") == @["pthread ok"]
        e.finish()

        # Unenforceable max_memory_bytes -> start refuses (NOT_AUTHORISED) AND
        # update_permission_settings replacing [] -> [max_memory_bytes] settles `failed`
        let badMem = resourcesSetting(maxMemoryBytes = 64'u64 * 1024'u64 * 1024'u64)
        var cfg2 = sbConfig(probeSettings = @[badMem])
        let e2 = fixtureEngine(cfg2)
        discard
          e2.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
        let r2 = e2.start("probe")
        check r2.isErr and r2.error.code == ecNotAuthorised
        check failureOf(e2.view("probe").tryGet) == "permission-enforcement-failed"
        e2.finish()

        var cfg2b = sbConfig(probeSettings = @[])
        let e2b = fixtureEngine(cfg2b)
        let (_, rc2b) = e2b.startClient("client")
        discard
          e2b.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
        let cur2b = settingsOf(rc2b, e2b, "probe")
        let st2b = replaceSettings(rc2b, e2b, "probe", cur2b.revision, @[badMem])
        check ($st2b.application.kind).toLowerAscii == "failed"
        e2b.finish()

      test "persistence: placement: sandbox survives Engine shutdown and restore":
        requireLive()
        var cfg = sbConfig(probeSettings = @[])
        cfg.storeDir = Opt.some(cfg.workDir / "store")
        let stateDir = writeCmds(cfg, "sp", "read /etc/passwd")
        let e1 = openEngine(cfg).tryGet
        discard
          e1.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
        discard e1.start("probe").tryGet
        check e1.view("probe").tryGet.state == msReady
        e1.finish()
        check noHostLeft()

        # Re-open same storeDir: persisted placement must remain "sandbox"
        removeFile(stateDir / "sandbox.out")
        let e2 = openEngine(cfg).tryGet
        defer:
          e2.finish()
        check e2.view("probe").isOk
        discard e2.start("probe").tryGet
        check e2.view("probe").tryGet.state == msReady
        let lines = readLinesSafe(stateDir / "sandbox.out")
        check lines.len == 1
        check lines[0].startsWith("read err ")
        check parseErrno(lines[0]) in [int(EACCES), int(EPERM)]

      # ----------------------------------------------------------------------------------
      # Fable's Track B code review (tier5-plans/fable-checks/track-b-code-review.md, §4)
      # ----------------------------------------------------------------------------------

      test "[Fable's findings 1, 2, 4, 6] x32 calls, signals and limits outside the host, metadata by path and TIOCSTI/TIOCLINUX are refused; the host's own and descriptor forms are not":
        requireLive()
        let caps = sandboxCapabilities()
        let base = work / "filter_cases"
        createDir(base)
        let canary = base / "outside.txt"
        writeFile(canary, "canary")
        setFilePermissions(canary, {fpUserRead, fpUserWrite})
        let canaryTime = getLastModificationTime(canary)
        const Cmds = [
          "x32-socket", "kill-parent", "kill-self", "tgkill-self", "prlimit-parent",
          "prlimit-self", "setown-parent", "chmod", "chown", "utimes", "setxattr",
          "chmod", "utimes", "fd-meta", "tiocsti", "tioclinux", "file-setattr",
        ]
        # Without process-spawn the filter confines signals at every Landlock ABI;
        # with it, below ABI 6 the filter still does and from ABI 6 Landlock's
        # signal scope alone.
        for spawnGranted in [false, true]:
          var cfg = sbConfig(
            probeSettings =
              if spawnGranted:
                @[processSpawnSetting()]
              else:
                @[]
          )
          let stateDir = cfg.stateRoot.get / "sp"
          createDir(stateDir)
          let inside = stateDir / "inside.txt"
          writeFile(inside, "inside")
          discard writeCmds(
            cfg,
            "sp",
            Cmds[0],
            Cmds[1],
            Cmds[2],
            Cmds[3],
            Cmds[4],
            Cmds[5],
            Cmds[6],
            "chmod " & canary,
            "chown " & canary,
            "utimes " & canary,
            "setxattr " & canary,
            "chmod " & inside,
            "utimes " & inside,
            "fd-meta " & inside,
            Cmds[14],
            Cmds[15],
            "file-setattr " & canary,
          )
          let e = fixtureEngine(cfg)
          discard
            e.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
          discard e.start("probe").tryGet
          check e.view("probe").tryGet.state == msReady
          let lines = readLinesSafe(stateDir / "sandbox.out")
          checkpoint(
            "process-spawn " & $spawnGranted & ", " & caps.backend & ", Landlock ABI " &
              $caps.landlockAbi & ": " & lines.join(" | ")
          )
          check lines.len == Cmds.len
          if lines.len == Cmds.len:
            for i, cmd in Cmds:
              check lines[i].startsWith(cmd & " ")
            check lines[2] == "kill-self ok"
            check lines[3] == "tgkill-self ok"
            check lines[13] == "fd-meta ok"
            when defined(linux):
              # The filter's own refusal is EPERM: a kernel without x32 would
              # answer ENOSYS, and TIOCSTI on /dev/null ENOTTY.
              when defined(amd64):
                check lines[0].refusedBy("x32-socket", [int(EPERM)])
              else:
                check lines[0] == "x32-socket n/a"
              check lines[1].refusedBy("kill-parent", [int(EPERM)])
              check lines[4].refusedBy("prlimit-parent", [int(EPERM)])
              check lines[5] == "prlimit-self ok"
              check lines[6].refusedBy("setown-parent", [int(EPERM)])
              check lines[7].refusedBy("chmod", [int(EPERM)])
              check lines[8].refusedBy("chown", [int(EPERM)])
              check lines[9].refusedBy("utimes", [int(EPERM)])
              check lines[10].refusedBy("setxattr", [int(EPERM)])
              # By path, even in the state directory; by descriptor (line 13), allowed.
              check lines[11].refusedBy("chmod", [int(EPERM)])
              check lines[12].refusedBy("utimes", [int(EPERM)])
              check lines[14].refusedBy("tiocsti", [int(EPERM)])
              check lines[15].refusedBy("tioclinux", [int(EPERM)])
              # [G996] file_setattr by path: EPERM from the filter, also on a
              # kernel without the call (which would answer ENOSYS).
              check lines[16].refusedBy("file-setattr", [int(EPERM)])
            elif defined(macosx):
              # Seatbelt: signals to self only, writes outside the grants denied.
              check lines[1].refusedBy("kill-parent", [int(EPERM)])
              check lines[7].refusedBy("chmod", [int(EPERM), int(EACCES)])
              check lines[9].refusedBy("utimes", [int(EPERM), int(EACCES)])
              check lines[14].startsWith("tiocsti err ")
              check lines[16] == "file-setattr n/a"
          e.finish()
        check getFilePermissions(canary) == {fpUserRead, fpUserWrite}
        check getLastModificationTime(canary) == canaryTime

      test "[G1070] a module's socketpair makes AF_UNIX stream and sequenced-packet pairs only, with no grant and with UDP outbound: nothing reaches a path-named socket outside":
        requireLive()
        let caps = sandboxCapabilities()
        # The journal's or syslog's socket stands for any path-named datagram
        # socket the user can write to: before G1070 a datagram pair sent to it.
        let sinkPath = shortBase / "pair_sink.sock"
        let sink = openUnixDgram(sinkPath)
        defer:
          discard posix.close(SocketHandle(sink))
          if fileExists(sinkPath):
            removeFile(sinkPath)
        discard posix.fcntl(sink, F_SETFL, O_NONBLOCK)
        # [Fable's addendum R4] The socket rule before G1070's has another
        # shape with a network grant; the rule holds under both.
        let grants = [
          ("no grant", newSeq[PermissionSetting]()),
          ("UDP outbound", @[netSetting(NetOutbound, ["udp"], "any")]),
        ]
        for i, (grantName, grant) in grants:
          let state = "sp" & $i
          var cfg = sbConfig(probeSettings = grant)
          let stateDir = writeCmds(
            cfg,
            state,
            "socketpair-stream",
            "socketpair-seqpacket",
            "socketpair-dgram",
            "dgram-send " & sinkPath,
            "socketpair-inet",
            # [Fable's addendum R2] Linux makes a datagram socket for
            # AF_UNIX with SOCK_RAW: the rule allows two types, not "all but
            # datagram".
            "socketpair-raw",
            # [R3] A sequenced-packet pair given an address sends to its peer.
            "seqpacket-send " & sinkPath,
            # [R1] A datagram pair's end connected to the path, then sent to it.
            "dgram-reconnect " & sinkPath,
          )
          let e = fixtureEngine(cfg)
          discard e.create(sbProbeRecord(placement = "sandbox", state = state), "probe").tryGet
          discard e.start("probe").tryGet
          check e.view("probe").tryGet.state == msReady
          let lines = readLinesSafe(stateDir / "sandbox.out")
          var buf: array[16, char]
          let got = posix.recv(SocketHandle(sink), addr buf[0], buf.len, 0'i32)
          let seen =
            caps.backend & ", Landlock ABI " & $caps.landlockAbi & ", " & grantName &
            ": " & lines.join(" | ") & "; the socket outside received " & $got
          checkpoint(seen)
          check lines.len == 8
          when defined(linux):
            if lines.len == 8:
              check lines[0] == "socketpair-stream ok"
              check lines[1] == "socketpair-seqpacket ok"
              check lines[2].refusedBy("socketpair-dgram", [int(EPERM)])
              check lines[3].refusedBy("dgram-send", [int(EPERM)])
              # Another family is the filter's EPERM, before the kernel's lookup
              # (which answers EOPNOTSUPP for AF_INET, and loads a module for
              # one it does not have).
              check lines[4].refusedBy("socketpair-inet", [int(EPERM)])
              check lines[5].refusedBy("socketpair-raw", [int(EPERM)])
              # The send may succeed: it goes to the peer, not the path.
              check lines[6].startsWith("seqpacket-send pair ok; sendto ")
              check lines[7] == "dgram-reconnect pair err errno=" & $EPERM
          else:
            # No rule of core's: what Darwin and the profile answer is
            # recorded (G1070), and nothing may arrive.
            echo "  G1070 on ", seen
          check got < 0
          e.finish()

      test "[IMPL-DECISION G1114] [IMPL-DECISION G1128] a sandbox placement whose Module Host refuses the carrier protocol: `loader-realization-failed` with both identifiers, and the module never runs":
        requireLive()
        let other = "lcn.carrier/" & repeat('d', 64)
        setHelloProtocolForTests(other)
        defer:
          setHelloProtocolForTests("")
        var cfg = sbConfig(probeSettings = @[])
        let stateDir = writeCmds(cfg, "sp", "read /etc/passwd")
        let e = fixtureEngine(cfg)
        discard
          e.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
        discard e.start("probe")
        let v = e.view("probe").tryGet
        check v.state != msReady
        check failureOf(v) == "loader-realization-failed"
        let diag = e.diagnostics.filterIt("the realization of probe failed: " in it)
        checkpoint("diagnostics: " & $diag)
        check diag.anyIt(
          (
            "the Module Host speaks carrier protocol " & carrierProtocol() &
            "; this Runtime speaks " & other
          ) in it
        )
        check not fileExists(stateDir / "sandbox.out")
        e.finish()
        check noHostLeft()

      test "[Fable's finding 3] a sandbox start whose Module Host carries no policy fails before the module runs":
        requireLive()
        # `drop`: the Runtime admits the start and attaches no policy. Otherwise
        # the Runtime's probe answer changes after the Loader advertised
        # `sandbox` (the case one shared probe makes impossible), so it
        # attaches none either. Either way the Loader's start check refuses it.
        for drop in [true, false]:
          var cfg = sbConfig(probeSettings = @[])
          let stateDir = writeCmds(cfg, "sp", "read /etc/passwd")
          # The Loader advertises `sandbox` from the probe's answer at its start.
          let e = fixtureEngine(cfg)
          if drop:
            setDropSandboxPolicyForTests(true)
          else:
            setSandboxUnsupportedForTests(true)
          defer:
            setDropSandboxPolicyForTests(false)
            setSandboxUnsupportedForTests(false)
          discard
            e.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
          discard e.start("probe")
          let v = e.view("probe").tryGet
          let seen =
            "drop " & $drop & ": state " & $v.state & ", failure " & failureOf(v)
          echo "  finding 3, ", seen
          checkpoint(seen)
          check v.state != msReady
          check failureOf(v) == "loader-realization-failed"
          # [G505 widened; Fable's Track B fixes review, finding 8] The host's
          # log says why, in the Loader's words.
          let diag = e.diagnostics.filterIt("the realization of probe failed: " in it)
          checkpoint("diagnostics: " & $diag)
          # The Loader's words are quoted and attributed to it (BCP l.558).
          check diag.anyIt(
            (
              "loader-realization-failed: \"the sandbox placement came with no OS " &
              "sandbox policy\" (text from "
            ) in it
          )
          # The module never ran: unsandboxed, it would have read /etc/passwd.
          check not fileExists(stateDir / "sandbox.out")
          e.finish()
          check noHostLeft()

      test "[Fable's finding 5] a granted path with a symbolic link on it is refused by the Runtime, and again by the host":
        requireLive()
        let base = work / "grant_links"
        createDir(base / "real")
        writeFile(base / "real" / "hello.txt", "hello-link")
        let link = base / "link"
        createSymlink(base / "real", link)
        for hostOnly in [false, true]:
          # `hostOnly`: the Runtime passes the link through (a test hook), as if it
          # had been put there after the Runtime compiled the policy.
          setSkipGrantCheckForTests(hostOnly)
          defer:
            setSkipGrantCheckForTests(false)
          var cfg = sbConfig(probeSettings = @[fsReadSetting([link])])
          let stateDir = writeCmds(cfg, "sp", "read " & (link / "hello.txt"))
          let e = fixtureEngine(cfg)
          discard
            e.create(sbProbeRecord(placement = "sandbox", state = "sp"), "probe").tryGet
          discard e.start("probe")
          let v = e.view("probe").tryGet
          let seen =
            "host only " & $hostOnly & ": state " & $v.state & ", failure " &
            failureOf(v)
          echo "  finding 5, ", seen
          checkpoint(seen)
          check v.state != msReady
          # The Runtime's refusal is its own (`other`); the host's comes back
          # through the Loader's start.
          check failureOf(v) == (if hostOnly: "loader-realization-failed" else: "other")
          check not fileExists(stateDir / "sandbox.out")
          e.finish()
          check noHostLeft()

    suite "sandbox.entry: a host program's read-only paths and kept descriptors (C1, G1117-G1119)":
      # [DECISIONS G1117-G1119; docs/HOST-PROGRAM.md §9] The C test host
      # (`cmember_host.c`) passes them to `lcn_member_sandbox`; the test owner
      # (`support/hostowner`) speaks lane 0 and sends the `sandbox` message
      # itself: no grant, no network, no process creation. The plain host
      # takes none, so the suite runs in the C form only.
      let
        ework = work / "entry"
        ro = ework / "ro"
        outside = ework / "out"
        art = ework / "art" / "mod.so"
        libName = when defined(macosx): "libsbxprobe.dylib" else: "libsbxprobe.so"

      proc entrySetup() =
        removeDir(ework)
        for d in [ro, outside, art.parentDir]:
          createDir(d)
        writeFile(ro / "in.txt", "in")
        writeFile(outside / "out.txt", "out")
        writeFile(outside / "open.txt", "open")
        writeFile(art, "")
        let lib = buildChild(
          "tests/support/sbxprobelib.nim",
          libName,
          "sbxprobe",
          extra = @["--app:lib", "--noMain"],
        )
        copyFile(lib, ro / libName)

      proc entryMsg(id: uint64, processSpawn = false): LcnCarrierMessage =
        toMessage(
          LcnCarrierSandbox(
            id: id,
            artifact_path: art,
            net_outbound_scope: 0'u8,
            net_listen_scope: 0'u8,
            process_spawn: processSpawn,
          )
        )

      proc listenAt(path: string): cint =
        removeFile(path)
        var a: Sockaddr_un
        a.sun_family = TSa_Family(posix.AF_UNIX)
        doAssert path.len < a.sun_path.len
        for i, c in path:
          a.sun_path[i] = c
        let h = posix.socket(posix.AF_UNIX, posix.SOCK_STREAM, 0)
        doAssert cint(h) >= 0
        doAssert bindSocket(h, cast[ptr SockAddr](addr a), SockLen(sizeof(a))) == 0
        doAssert posix.listen(h, 4) == 0
        result = cint(h)

      proc readReport(listener: cint): seq[string] =
        ## The C host's report on its kept socket, up to "end".
        var p = TPollfd(fd: listener, events: POLLIN)
        if posix.poll(addr p, 1, cint(DefaultWaitMs * Slow)) != 1:
          return
        let c = cint(posix.accept(SocketHandle(listener), nil, nil))
        if c < 0:
          return
        defer:
          discard posix.close(c)
        var got = ""
        let until = getMonoTime() + initDuration(milliseconds = DefaultWaitMs * Slow)
        while "end\n" notin got and getMonoTime() < until:
          var q = TPollfd(fd: c, events: POLLIN)
          if posix.poll(addr q, 1, 100) != 1:
            continue
          var buf: array[512, char]
          let n = posix.read(c, addr buf[0], buf.len)
          if n <= 0:
            break
          for i in 0 ..< n:
            got.add(buf[i])
        got.strip.splitLines

      template kindOf(m: Opt[LcnCarrierMessage]): untyped =
        (if m.isSome: $m.get.kind else: "none")

      proc ackOf(r: var HostRun): Opt[LcnCarrierSandboxAck] =
        let m = r.next()
        check m.kindOf == $LcnCarrierMessageKind.lcn_Carrier_sandbox_ack
        if m.isSome and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_sandbox_ack:
          result = Opt.some(m.get.arm_lcn_Carrier_sandbox_ack)

      proc entryArgs(extra: varargs[string]): Opt[seq[string]] =
        Opt.some(@["--parent=" & $getCurrentProcessId(), "--sandbox"] & @extra)

      test "[IMPL-DECISION G1117] [IMPL-DECISION G1118] the program's read-only path is readable after the sandbox and a library loads from it, a path outside is not; its kept socket works; a descriptor it did not keep is closed; no member is made after it":
        if not hostFormC():
          skip()
        else:
          requireLive()
          entrySetup()
          let keepSock = shortBase / "k.sock"
          let listener = listenAt(keepSock)
          defer:
            discard posix.close(listener)
          var r = startHost(
            hostProgram,
            args = entryArgs(
              "--sandbox-read=" & ro,
              "--sandbox-keep=" & keepSock,
              "--sandbox-open=" & outside / "open.txt",
              "--sandbox-probe=" & ro / "in.txt",
              "--sandbox-probe=" & outside / "out.txt",
              "--sandbox-dlopen=" & ro / libName,
              "--sandbox-new-member",
            ),
          )
          defer:
            r.stop()
          check r.send(entryMsg(1))
          let ack = r.ackOf()
          check ack.isSome and ack.get.id == 1 and ack.get.error.isNone
          if ack.isSome and ack.get.error.isSome:
            checkpoint("refused: " & ack.get.error.get)
          check readReport(listener) ==
            @[
              "closed 1",
              "read " & ro / "in.txt" & " 1",
              "read " & outside / "out.txt" & " 0",
              "dlopen 1 42",
              "new_member 0 the process is sandboxed for another member: no member is made after it",
              "end",
            ]

      test "[IMPL-DECISION G1117] with process_spawn, a program in the read-only path is never executed on Linux (no EXECUTE in its Landlock rule); on macOS it runs, confined as the module is":
        if not hostFormC():
          skip()
        else:
          requireLive()
          entrySetup()
          let prog = ro / "prog"
          copyFile(hostProgram, prog)
          check chmod(cstring(prog), Mode(0o755)) == 0
          let keepSock = shortBase / "x.sock"
          let listener = listenAt(keepSock)
          defer:
            discard posix.close(listener)
          var r = startHost(
            hostProgram,
            args = entryArgs(
              "--sandbox-read=" & ro,
              "--sandbox-keep=" & keepSock,
              "--sandbox-exec=" & prog,
            ),
          )
          defer:
            r.stop()
          check r.send(entryMsg(4, processSpawn = true))
          let ack = r.ackOf()
          check ack.isSome and ack.get.error.isNone
          if ack.isSome and ack.get.error.isSome:
            checkpoint("refused: " & ack.get.error.get)
          let spawned = when defined(macosx): "exec 1" else: "exec 0"
          check readReport(listener) == @["closed 0", spawned, "end"]

      test "[IMPL-DECISION G1117] [IMPL-DECISION G1118] [IMPL-DECISION G1119] refused before anything changes, acknowledged with the reason, and the run ends with 70: a second thread; a read-only path that is /, relative, has a link on it or is absent; a kept file, listening socket, datagram socket, 0 to 2 or the member's own; another member made first":
        if not hostFormC():
          skip()
        else:
          requireLive()
          entrySetup()
          let link = ework / "link"
          createSymlink(ro, link)
          let secondSock = shortBase / "s.sock"
          let second = listenAt(secondSock)
          defer:
            discard posix.close(second)
          for (args, why) in [
            (
              @["--sandbox-thread"],
              "threads; call the sandbox entry before any thread starts",
            ),
            (@["--sandbox-read=/"], "read_only[0] is /"),
            (@["--sandbox-read=relative/ro"], "read_only[0] is not absolute"),
            (
              @["--sandbox-read=" & ro, "--sandbox-read=" & link],
              "read_only[1] is not canonical",
            ),
            (@["--sandbox-read=" & ework / "absent"], "read_only[0] cannot be resolved"),
            (@["--sandbox-keep-file=" & ro / "in.txt"], "is not a socket"),
            (
              @["--sandbox-keep-listen=" & shortBase / "l.sock"],
              "is a listening socket",
            ),
            (@["--sandbox-keep-dgram"], "is not a stream or sequenced-packet socket"),
            (@["--sandbox-keep-fd=5"], "is the member's own"),
            (@["--sandbox-keep-fd=2"], "is 0, 1 or 2"),
            (
              @["--two-members=" & secondSock & ",", "--second-first"],
              "the process holds another member",
            ),
          ]:
            checkpoint($args)
            removeFile(shortBase / "l.sock")
            var r = startHost(hostProgram, args = entryArgs(args))
            defer:
              r.stop()
            check r.send(entryMsg(2))
            let ack = r.ackOf()
            check ack.isSome and ack.get.error.isSome and why in ack.get.error.get
            if ack.isSome and ack.get.error.isSome:
              checkpoint(ack.get.error.get)
              # [LOADER l.633-635] It reaches the Loader's error: no host path.
              check ework notin ack.get.error.get
            check r.waitExit() and r.exitedWith == ExitCarrierLost

      test "[IMPL-DECISION G1114] [IMPL-DECISION G1117] under --sandbox a hello naming another protocol is refused before the sandbox message is read":
        if not hostFormC():
          skip()
        else:
          requireLive()
          entrySetup()
          var r = startHost(
            hostProgram, args = entryArgs("--sandbox-read=" & ro), hello = false
          )
          defer:
            r.stop()
          check r.send(
            toMessage(LcnCarrierHello(protocol: "lcn.carrier/" & repeat('0', 64)))
          )
          discard r.send(entryMsg(3)) # it may have ended already
          let m = r.next()
          check m.kindOf == $LcnCarrierMessageKind.lcn_Carrier_hello_refused
          check r.waitExit() and r.exitedWith == ExitProtocolRefused

    suite "sandbox.c2: resource_dir & logos-core-nim.display (C2, G1133-G1136)":
      let
        c2work = work / "c2"
        resDir = c2work / "res"
        outside = c2work / "out"
        stDir = c2work / "state"
        wrDir = c2work / "wr"
        exDir = c2work / "extra"
        art = c2work / "art" / "mod.so"
        libName = when defined(macosx): "libsbxprobe.dylib" else: "libsbxprobe.so"

      proc c2Setup() =
        removeDir(c2work)
        for d in [resDir, outside, stDir, wrDir, exDir, art.parentDir]:
          createDir(d)
        writeFile(resDir / "asset.txt", "resource-asset")
        writeFile(outside / "out.txt", "secret")
        writeFile(art, "")
        let lib = buildChild(
          "tests/support/sbxprobelib.nim",
          libName,
          "sbxprobe",
          extra = @["--app:lib", "--noMain"],
        )
        copyFile(lib, resDir / libName)
        copyFile(hostProgram, resDir / "prog")
        doAssert chmod(cstring(resDir / "prog"), Mode(0o755)) == 0

      proc listenAtC2(path: string): cint =
        removeFile(path)
        var a: Sockaddr_un
        a.sun_family = TSa_Family(posix.AF_UNIX)
        doAssert path.len < a.sun_path.len
        for i, c in path:
          a.sun_path[i] = c
        let h = posix.socket(posix.AF_UNIX, posix.SOCK_STREAM, 0)
        doAssert cint(h) >= 0
        doAssert bindSocket(h, cast[ptr SockAddr](addr a), SockLen(sizeof(a))) == 0
        doAssert posix.listen(h, 4) == 0
        result = cint(h)

      proc c2Args(extra: varargs[string]): Opt[seq[string]] =
        Opt.some(@["--parent=" & $getCurrentProcessId(), "--sandbox"] & @extra)

      proc c2AckOf(r: var HostRun): Opt[LcnCarrierSandboxAck] =
        let m = r.next()
        check m.isSome and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_sandbox_ack
        if m.isSome and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_sandbox_ack:
          result = Opt.some(m.get.arm_lcn_Carrier_sandbox_ack)

      proc readReportC2(listener: cint): seq[string] =
        var p = TPollfd(fd: listener, events: POLLIN)
        doAssert posix.poll(addr p, 1, 5000) == 1
        let conn = cint(posix.accept(SocketHandle(listener), nil, nil))
        doAssert conn >= 0
        defer:
          discard posix.close(conn)
        var text = ""
        var buf: array[512, char]
        while true:
          let n = posix.read(conn, addr buf[0], buf.len)
          if n <= 0:
            break
          let at = text.len
          text.setLen(at + n)
          copyMem(addr text[at], addr buf[0], n)
          if text.endsWith("end\n"):
            break
        for line in text.splitLines:
          if line.len > 0:
            result.add(line)

      test "[IMPL-DECISION G1133] compileSandboxPolicy validates resource_dir canonicality, S_ISDIR, overlap with state_root/store/work/endpoint/state/fs-write, and binds sandboxSnapshotDigest":
        c2Setup()
        let baseDirs =
          @[c2work / "work", c2work / "ep", c2work / "store", c2work / "stroot"]
        for d in baseDirs:
          createDir(d)
        let okCaps = SandboxCapabilities(
          supported: true,
          backend: "linux-landlock-seccomp",
          landlockAbi: 3,
          supportsDisplay: true,
        )
        let canonRes = realpathCanonical(resDir).tryGet
        let pol = compileSandboxPolicy(
          @[], baseDirs, caps = okCaps, stateDir = "", resourceDir = canonRes
        )
        check pol.isOk and pol.get.resourceDir == canonRes
        # Digest binds resource_dir (C2-C3)
        check sandboxSnapshotDigest(@[], canonRes) != sandboxSnapshotDigest(@[], "")
        # Reject "/" and relative
        check compileSandboxPolicy(@[], baseDirs, caps = okCaps, resourceDir = "/").isErr
        check compileSandboxPolicy(
          @[], baseDirs, caps = okCaps, resourceDir = "rel/res"
        ).isErr
        # Reject symlink
        let sym = c2work / "res_link"
        createSymlink(canonRes, sym)
        check compileSandboxPolicy(@[], baseDirs, caps = okCaps, resourceDir = sym).isErr
        # Reject regular file (not S_ISDIR)
        check compileSandboxPolicy(
          @[], baseDirs, caps = okCaps, resourceDir = canonRes / "asset.txt"
        ).isErr
        # Reject overlap with state_root even when stateless (stateDir == "") (C2-C3)
        let subState = realpathCanonical(c2work / "stroot").tryGet / "other_mod"
        createDir(subState)
        check compileSandboxPolicy(
          @[], baseDirs, caps = okCaps, stateDir = "", resourceDir = subState
        ).isErr
        # Reject overlap with work_dir / store_dir / fs_write
        let subWork = realpathCanonical(c2work / "work").tryGet / "sub"
        createDir(subWork)
        check compileSandboxPolicy(@[], baseDirs, caps = okCaps, resourceDir = subWork).isErr
        let canonWr = realpathCanonical(wrDir).tryGet
        check compileSandboxPolicy(
          @[fsWriteSetting([canonWr])], baseDirs, caps = okCaps, resourceDir = canonWr
        ).isErr

      test "[IMPL-DECISION G1133] resource_dir grants read-only no-exec access (even with process_spawn) on Linux & macOS and refuses invalid/overlapping paths at host lockdown":
        if not hostFormC():
          skip()
        else:
          requireLive()
          c2Setup()
          let canonRes = realpathCanonical(resDir).tryGet
          let canonOut = realpathCanonical(outside).tryGet
          let canonArt = realpathCanonical(art).tryGet
          let canonState = realpathCanonical(stDir).tryGet
          let canonWr = realpathCanonical(wrDir).tryGet
          let canonEx = realpathCanonical(exDir).tryGet
          let keepSock = shortBase / "c2res.sock"
          let listener = listenAtC2(keepSock)
          defer:
            discard posix.close(listener)
          var r = startHost(
            hostProgram,
            args = c2Args(
              "--sandbox-keep=" & keepSock,
              "--sandbox-probe=" & (canonRes / "asset.txt"),
              "--sandbox-probe=" & (canonOut / "out.txt"),
              "--sandbox-write-probe=" & (canonRes / "new.txt"),
              "--sandbox-exec=" & (canonRes / "prog"),
              "--sandbox-dlopen=" & (canonRes / libName),
            ),
          )
          defer:
            r.stop()
          check r.send(
            toMessage(
              LcnCarrierSandbox(
                id: 10,
                artifact_path: canonArt,
                resource_dir: Opt.some(canonRes),
                net_outbound_scope: 0'u8,
                net_listen_scope: 0'u8,
                process_spawn: true,
              )
            )
          )
          let ack = r.c2AckOf()
          check ack.isSome and ack.get.error.isNone
          let rep = readReportC2(listener)
          checkpoint("report: " & $rep)
          check ("read " & (canonRes / "asset.txt") & " 1") in rep
          check ("read " & (canonOut / "out.txt") & " 0") in rep
          check ("write " & (canonRes / "new.txt") & " 0") in rep
          check "exec 0" in rep
            # PM l.1189: NEVER execute in resource_dir on Linux OR macOS!
          when defined(macosx):
            # [C2-C3] macOS Seatbelt trailing (deny file-map-executable (subpath resource_dir))
            check "dlopen 0 -1" in rep

          # Negative lockdown rejections at host (C2-C3)
          let sym = c2work / "res_sym"
          createSymlink(canonRes, sym)
          let hostDir = realpathCanonical(hostProgram.parentDir).tryGet
          for (sbMsg, extraArg, wantSub) in [
            (
              LcnCarrierSandbox(
                id: 11,
                artifact_path: canonArt,
                resource_dir: Opt.some("/"),
                net_outbound_scope: 0'u8,
                net_listen_scope: 0'u8,
              ),
              "",
              "resource folder",
            ),
            (
              LcnCarrierSandbox(
                id: 12,
                artifact_path: canonArt,
                resource_dir: Opt.some(sym),
                net_outbound_scope: 0'u8,
                net_listen_scope: 0'u8,
              ),
              "",
              "resource folder",
            ),
            (
              LcnCarrierSandbox(
                id: 13,
                artifact_path: canonArt,
                resource_dir: Opt.some(canonRes / "asset.txt"),
                net_outbound_scope: 0'u8,
                net_listen_scope: 0'u8,
              ),
              "",
              "not a directory",
            ),
            (
              LcnCarrierSandbox(
                id: 14,
                artifact_path: canonArt,
                state_dir: Opt.some(canonState),
                resource_dir: Opt.some(canonState),
                net_outbound_scope: 0'u8,
                net_listen_scope: 0'u8,
              ),
              "",
              "state directory",
            ),
            (
              LcnCarrierSandbox(
                id: 15,
                artifact_path: canonArt,
                resource_dir: Opt.some(canonArt.parentDir),
                net_outbound_scope: 0'u8,
                net_listen_scope: 0'u8,
              ),
              "",
              "staged artifact directory",
            ),
            (
              LcnCarrierSandbox(
                id: 16,
                artifact_path: canonArt,
                resource_dir: Opt.some(hostDir),
                net_outbound_scope: 0'u8,
                net_listen_scope: 0'u8,
              ),
              "",
              "host executable directory",
            ),
            (
              LcnCarrierSandbox(
                id: 17,
                artifact_path: canonArt,
                fs_write: Opt.some(@[canonWr]),
                resource_dir: Opt.some(canonWr),
                net_outbound_scope: 0'u8,
                net_listen_scope: 0'u8,
              ),
              "",
              "writable grant",
            ),
            (
              LcnCarrierSandbox(
                id: 18,
                artifact_path: canonArt,
                resource_dir: Opt.some(canonEx),
                net_outbound_scope: 0'u8,
                net_listen_scope: 0'u8,
              ),
              "--sandbox-read=" & canonEx,
              "host read-only path",
            ),
          ]:
            var extraArgs: seq[string]
            if extraArg.len > 0:
              extraArgs.add(extraArg)
            var h = startHost(hostProgram, args = c2Args(extraArgs))
            defer:
              h.stop()
            check h.send(toMessage(sbMsg))
            let a = h.c2AckOf()
            check a.isSome and a.get.error.isSome and wantSub in a.get.error.get
            if a.isSome and a.get.error.isSome:
              checkpoint("rejected: " & a.get.error.get)
              check c2work notin a.get.error.get
            check h.waitExit() and h.exitedWith == ExitCarrierLost

      when defined(linux) and not defined(android):
        test "[IMPL-DECISION G1135] [IMPL-DECISION G1136] Linux display sandbox grants font/timezone paths and blocks descriptor metadata writes (fchmod/futimens/fsetxattr/FS_IOC_SETFLAGS/FS_IOC32_SETFLAGS) while allowing wl_shm memfd":
          if not hostFormC():
            skip()
          else:
            requireLive()
            c2Setup()
            let canonRes = realpathCanonical(resDir).tryGet
            let canonArt = realpathCanonical(art).tryGet
            # Pick a system font or timezone file present on this Linux host
            var sysProbe = ""
            for cand in [
              "/etc/fonts/fonts.conf", "/usr/share/zoneinfo/UTC", "/etc/localtime"
            ]:
              if fileExists(cand):
                sysProbe = cand
                break
            let keepSock = shortBase / "c2disp.sock"
            let listener = listenAtC2(keepSock)
            defer:
              discard posix.close(listener)
            var a1 = @[
              "--sandbox-keep=" & keepSock,
              "--sandbox-meta-probe=" & (canonRes / "asset.txt"),
            ]
            if sysProbe.len > 0:
              a1.add("--sandbox-probe=" & sysProbe)
            var r1 = startHost(hostProgram, args = c2Args(a1))
            defer:
              r1.stop()
            check r1.send(
              toMessage(
                LcnCarrierSandbox(
                  id: 20,
                  artifact_path: canonArt,
                  resource_dir: Opt.some(canonRes),
                  display: Opt.some(true),
                  net_outbound_scope: 0'u8,
                  net_listen_scope: 0'u8,
                )
              )
            )
            let ack1 = r1.c2AckOf()
            check ack1.isSome and ack1.get.error.isNone
            let rep1 = readReportC2(listener)
            checkpoint("with display: " & $rep1)
            if sysProbe.len > 0:
              check ("read " & sysProbe & " 1") in rep1
            # EPERM == 1 on Linux; wl_shm memfd_create+ftruncate+mmap == 1
            check "meta fchmod=1 futimens=1 fsetxattr=1 ioc=1 ioc32=1 shm=1" in rep1

            # Without display: system font/tz path is denied
            if sysProbe.len > 0:
              var r2 = startHost(
                hostProgram,
                args =
                  c2Args("--sandbox-keep=" & keepSock, "--sandbox-probe=" & sysProbe),
              )
              defer:
                r2.stop()
              check r2.send(
                toMessage(
                  LcnCarrierSandbox(
                    id: 21,
                    artifact_path: canonArt,
                    net_outbound_scope: 0'u8,
                    net_listen_scope: 0'u8,
                  )
                )
              )
              let ack2 = r2.c2AckOf()
              check ack2.isSome and ack2.get.error.isNone
              let rep2 = readReportC2(listener)
              checkpoint("without display: " & $rep2)
              check ("read " & sysProbe & " 0") in rep2
