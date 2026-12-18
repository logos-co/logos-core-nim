## Desktop OS sandboxing (`placement: "sandbox"`; Track B; CAP-0084, LDR-0030,
## LDR-0051, LDR-0067, LDR-0141, SEC-0021, SEC-0037, SEC-0039).
##
## - Startup probe (`sandboxCapabilities`) detects whether this OS/kernel/build
##   can enforce `placement: "sandbox"` and which optional constraints it can
##   enforce. Loader advertises `sandbox: true` ONLY when `supported == true`.
##   The operating system is probed once per process and every caller gets
##   that answer: the Loader's advertisement, the Runtime's policy handoff and
##   the authority's `enforceable` cannot disagree (Fable's review, finding 3).
## - Windows does not advertise `sandbox` (finding 8): its backend has never
##   passed a live suite. `-d:lcnWindowsSandbox` restores the probe for whoever
##   works on it.
## - `compileSandboxPolicy` parses the installed `epOperatingSystem` permission
##   snapshot, enforces platform capability checks (fail-closed on unsupported
##   constraints, B-C6/Q3/Q7), refuses a granted path that is not its own
##   `realpath` (finding 5; the host checks again at lockdown), and verifies
##   no `fs-write` grant aliases or encloses Runtime `store_dir`, `work_dir`,
##   or `endpoint_dir`.
## - `applySandbox` installs OS controls on the single-threaded Module Host
##   BEFORE spawning any threads or calling `dlopen()` (B-C2).

{.push raises: [], gcsafe.}

import std/[algorithm, os, strutils]
import results
import logos_sdk_common/cbor
import logos_sdk_common/crypto/blake3
import ./[directstatic, permissions]

when defined(posix):
  proc cRealpath(
    path: cstring, resolved: cstring
  ): cstring {.importc: "realpath", header: "<stdlib.h>".}

  proc cFree(p: pointer) {.importc: "free", header: "<stdlib.h>".}

when defined(linux) and not defined(android) and not DirectStaticOnly:
  {.compile: "host/sandbox_linux.c".}
  const SandboxLinuxHeader = currentSourcePath().parentDir / "host/sandbox_linux.h"

  type SandboxLinuxCfg {.
    importc: "lcn_sandbox_linux_cfg_t", header: SandboxLinuxHeader, bycopy
  .} = object
    artifact_path: cstring
    state_dir: cstring
    resource_dir: cstring
    display: cint
    fs_read: cstringArray
    fs_read_len: cint
    fs_write: cstringArray
    fs_write_len: cint
    extra_read: cstringArray
    extra_read_len: cint
    net_outbound_tcp: cint
    net_outbound_udp: cint
    net_outbound_scope: cint
    net_outbound_tcp_ports: ptr uint16
    net_outbound_tcp_ports_len: cint
    net_listen_tcp: cint
    net_listen_udp: cint
    net_listen_scope: cint
    net_listen_tcp_ports: ptr uint16
    net_listen_tcp_ports_len: cint
    process_spawn: cint
    max_processes: uint16
    max_memory_bytes: uint64
    max_open_files: uint32
    max_file_size_bytes: uint64
    max_cpu_seconds: uint64

  proc cSandboxLinuxProbe(): cint {.
    importc: "lcn_sandbox_linux_probe", header: SandboxLinuxHeader
  .}

  var cSandboxLinuxMinAbi {.
    importc: "LCN_SANDBOX_LINUX_MIN_ABI", header: SandboxLinuxHeader
  .}: cint

  proc cSandboxLinuxAbiCheck(
    abi: cint, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_sandbox_linux_abi_check", header: SandboxLinuxHeader.}

  proc minLandlockAbi*(): int =
    ## [G996; owner 2026-12-09, "Kernel 6.2+ only"] The lowest Landlock ABI
    ## the sandbox runs on (`LCN_SANDBOX_LINUX_MIN_ABI`, one value for the
    ## Runtime's probe and the host's apply).
    int(cSandboxLinuxMinAbi)

  proc landlockAbiCheck*(abi: int): Result[void, string] =
    ## [G996] The host's check before it applies anything: the reason when
    ## `abi` is below the floor.
    var buf: array[256, char]
    if cSandboxLinuxAbiCheck(cint(abi), addr buf[0], cint(buf.len)) == 0:
      ok()
    else:
      err($cast[cstring](addr buf[0]))

  proc cSandboxLinuxApply(
    cfg: ptr SandboxLinuxCfg, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_sandbox_linux_apply", header: SandboxLinuxHeader.}

elif defined(macosx) and not defined(ios) and not DirectStaticOnly:
  {.compile: "host/sandbox_darwin.c".}
  const SandboxDarwinHeader = currentSourcePath().parentDir / "host/sandbox_darwin.h"

  type SandboxDarwinCfg {.
    importc: "lcn_sandbox_darwin_cfg_t", header: SandboxDarwinHeader, bycopy
  .} = object
    artifact_path: cstring
    state_dir: cstring
    resource_dir: cstring
    fs_read: cstringArray
    fs_read_len: cint
    fs_write: cstringArray
    fs_write_len: cint
    extra_read: cstringArray
    extra_read_len: cint
    net_outbound_tcp: cint
    net_outbound_udp: cint
    net_outbound_scope: cint
    net_outbound_tcp_ports: ptr uint16
    net_outbound_tcp_ports_len: cint
    net_listen_tcp: cint
    net_listen_udp: cint
    net_listen_scope: cint
    net_listen_tcp_ports: ptr uint16
    net_listen_tcp_ports_len: cint
    process_spawn: cint
    max_processes: uint16
    max_memory_bytes: uint64
    max_open_files: uint32
    max_file_size_bytes: uint64
    max_cpu_seconds: uint64

  proc cSandboxDarwinProbe(): cint {.
    importc: "lcn_sandbox_darwin_probe", header: SandboxDarwinHeader
  .}

  proc cSandboxDarwinApply(
    cfg: ptr SandboxDarwinCfg, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_sandbox_darwin_apply", header: SandboxDarwinHeader.}

elif defined(windows) and not DirectStaticOnly:
  from ./transport/io/sock import unixStreamSupported, winFinalPathRaw, winSandboxProbe

export results

type
  SandboxCapabilities* = object
    supported*: bool
    backend*: string
    landlockAbi*: int
    supportsTcpPorts*: bool
    supportsLoopbackScope*: bool
    supportsMemoryLimit*: bool
    supportsMaxProcesses*: bool
    supportsOpenFilesLimit*: bool
    supportsFileSizeLimit*: bool
    supportsCpuLimit*: bool
    supportsDisplay*: bool ## [G1134] Linux Landlock+seccomp (ABI >= 3) only

  NetScope* = enum
    nsNone = 0
    nsLoopback = 1
    nsAny = 2

  NetRule* = object
    tcp*: bool
    udp*: bool
    scope*: NetScope
    tcpPorts*: seq[uint16] ## empty = unconstrained

  SandboxPolicy* = object
    resourceDir*: string
      ## [G1133] canonical packaged resource directory (read-only, noexec)
    display*: bool ## [G1134] `logos-core-nim.display` granted
    displayFeatures*: seq[string] ## [G1134] requested optional UI features
    fsRead*: seq[string]
    fsWrite*: seq[string]
    netOutbound*: NetRule
    netListen*: NetRule
    processSpawn*: bool
    maxProcesses*: uint16
    maxMemoryBytes*: uint64
    maxOpenFiles*: uint32
    maxFileSizeBytes*: uint64
    maxCpuSeconds*: uint64

import std/atomics

when defined(lcnTestHooks):
  var forceUnsupportedForTests: Atomic[bool]
  var landlockAbiForTests: Atomic[int]
  var skipGrantCheckForTests: Atomic[bool]
  var dropPolicyForTests: Atomic[bool]

  proc setSandboxUnsupportedForTests*(on: bool) =
    ## The answer every caller gets from now on, the Loader's advertisement
    ## excepted when it was made earlier: a test makes the two disagree with
    ## it (Fable's finding 3).
    forceUnsupportedForTests.store(on)

  proc setLandlockAbiForTests*(abi: int) =
    ## [G996] The Landlock ABI the Runtime's probe answers from now on, in
    ## place of the kernel's; 0 restores the kernel's. The host process is not
    ## affected: it probes for itself.
    landlockAbiForTests.store(abi)

  proc setSkipGrantCheckForTests*(on: bool) =
    ## The Runtime passes a non-canonical granted path through, as it is, so a
    ## test can show the host refuses it (finding 5).
    skipGrantCheckForTests.store(on)

  proc setDropSandboxPolicyForTests*(on: bool) =
    ## The Runtime admits a `sandbox` start but attaches no policy to its
    ## host, so a test reaches the Loader's start check (finding 3).
    dropPolicyForTests.store(on)

proc sandboxPolicyDroppedForTests*(): bool =
  ## False outside test builds.
  when defined(lcnTestHooks): dropPolicyForTests.load else: false

var probed: Atomic[int]
  ## 0: not probed yet; otherwise the probe's answer plus one. Two threads may
  ## both probe first: the answer is the same, so either store is right.

proc probeOnce(): int =
  ## [Fable's finding 3] The operating system's answer, asked once per process.
  let p = probed.load
  if p != 0:
    return p - 1
  let v =
    when DirectStaticOnly:
      0
    elif defined(linux) and not defined(android):
      int(cSandboxLinuxProbe())
    elif defined(macosx) and not defined(ios):
      int(cSandboxDarwinProbe())
    elif defined(windows) and defined(lcnWindowsSandbox):
      (if unixStreamSupported() and winSandboxProbe() != 0: 1 else: 0)
    else:
      0
  probed.store(v + 1)
  v

proc sandboxCapabilities*(): SandboxCapabilities =
  ## The OS sandbox capability of this process and deployment.
  when defined(lcnTestHooks):
    if forceUnsupportedForTests.load:
      return SandboxCapabilities(supported: false, backend: "forced-unsupported")
  when DirectStaticOnly:
    SandboxCapabilities(supported: false, backend: "none")
  elif defined(linux) and not defined(android):
    var abi = probeOnce()
    when defined(lcnTestHooks):
      if landlockAbiForTests.load != 0:
        abi = landlockAbiForTests.load
    # [G996; owner 2026-12-09, "Kernel 6.2+ only"] Below the floor (ABI 3,
    # Linux 6.2) `sandbox` is not advertised, and a `sandbox` start is refused.
    if abi >= minLandlockAbi():
      SandboxCapabilities(
        supported: true,
        backend: "linux-landlock-seccomp",
        landlockAbi: abi,
        supportsTcpPorts: abi >= 4,
        supportsLoopbackScope: false,
        supportsMemoryLimit: false,
        supportsMaxProcesses: false,
        supportsOpenFilesLimit: true,
        supportsFileSizeLimit: true,
        supportsCpuLimit: true,
        supportsDisplay: true,
      )
    else:
      SandboxCapabilities(supported: false, backend: "none", landlockAbi: abi)
  elif defined(macosx) and not defined(ios):
    if probeOnce() != 0:
      SandboxCapabilities(
        supported: true,
        backend: "darwin-seatbelt",
        supportsTcpPorts: true,
        supportsLoopbackScope: true,
        supportsMemoryLimit: false,
        supportsMaxProcesses: false,
        supportsOpenFilesLimit: true,
        supportsFileSizeLimit: true,
        supportsCpuLimit: true,
        supportsDisplay: false,
      )
    else:
      SandboxCapabilities(supported: false, backend: "none")
  elif defined(windows) and not DirectStaticOnly:
    # [Fable's finding 8] Not advertised until a live suite passes on Windows:
    # without `-d:lcnWindowsSandbox` the probe answers 0.
    if probeOnce() != 0:
      SandboxCapabilities(
        supported: true,
        backend: "windows-appcontainer",
        supportsTcpPorts: false,
        supportsLoopbackScope: false,
        supportsMemoryLimit: true,
        supportsMaxProcesses: true,
        supportsOpenFilesLimit: false,
        supportsFileSizeLimit: false,
        supportsCpuLimit: true,
      )
    else:
      SandboxCapabilities(supported: false, backend: "none")
  else:
    SandboxCapabilities(supported: false, backend: "none")

proc sandboxSupported*(): bool =
  sandboxCapabilities().supported

proc sandboxUnsupportedReason*(): string =
  ## [G996; Fable's Track B fixes recheck, point 1] Why `sandbox` is not
  ## advertised here, for the host's log; empty when it is. Below the floor
  ## the Runtime refuses a `sandbox` start before any host is made, so the
  ## host's own message, which names the floor, is never reached.
  let caps = sandboxCapabilities()
  if caps.supported:
    return ""
  when defined(lcnTestHooks):
    if caps.backend == "forced-unsupported":
      return "a test hook makes the OS sandbox probe answer unsupported"
  when DirectStaticOnly:
    result = "this build hosts no module (direct_static only)"
  elif defined(linux) and not defined(android):
    # The probe answers 0 for either.
    result = "Landlock or seccomp-bpf is not available on this kernel or architecture"
    if caps.landlockAbi >= 1:
      let r = landlockAbiCheck(caps.landlockAbi)
      if r.isErr:
        result = r.error
  elif defined(macosx) and not defined(ios):
    result =
      "this process already runs inside a Seatbelt sandbox, which cannot be nested"
  elif defined(windows):
    when defined(lcnWindowsSandbox):
      result = "the AppContainer backend's probe failed"
    else:
      result = "Windows does not advertise it until a live Windows suite passes (G998)"
  else:
    result = "this platform has no OS sandbox backend"

proc realpathCanonical*(path: string): Result[string, string] =
  ## [B-C5] Resolves symlinks (such as macOS `/var -> /private/var`,
  ## `/tmp -> /private/tmp`) to the canonical path. Fails closed if the path
  ## cannot be resolved.
  if path.len == 0 or '\0' in path:
    return err("empty or invalid path")
  when defined(posix):
    let p = cRealpath(cstring(path), nil)
    if p == nil:
      return err("cannot canonicalize path: " & path)
    let s = $p
    cFree(p)
    ok(s)
  elif defined(windows) and not DirectStaticOnly:
    var buf: array[4096, char]
    let n = winFinalPathRaw(cstring(path), addr buf[0], cint(buf.len))
    if n <= 0:
      return err("cannot canonicalize path: " & path)
    var s = newString(n)
    copyMem(addr s[0], addr buf[0], n)
    ok(s)
  else:
    ok(path)

proc parseNetRule(v: CborValue): Result[NetRule, string] =
  var r = NetRule(tcp: true, udp: true, scope: nsAny)
  let protos = v.lookup("protocols")
  if protos.isSome:
    if protos.get.kind != ckArray or protos.get.items.len == 0:
      return err("invalid net protocols")
    r.tcp = false
    r.udp = false
    for item in protos.get.items:
      if item.kind != ckText:
        return err("invalid protocol entry")
      case item.text
      of "tcp":
        r.tcp = true
      of "udp":
        r.udp = true
      else:
        return err("unknown protocol " & item.text)
  let sc = v.lookup("scope")
  if sc.isSome:
    if sc.get.kind != ckText:
      return err("invalid net scope")
    case sc.get.text
    of "loopback":
      r.scope = nsLoopback
    of "any":
      r.scope = nsAny
    else:
      return err("unsupported net scope " & sc.get.text)
  let ports = v.lookup("tcp_ports")
  if ports.isSome:
    if ports.get.kind != ckArray or ports.get.items.len == 0:
      return err("invalid tcp_ports")
    for item in ports.get.items:
      if item.kind != ckUint or item.uint > uint64(high(uint16)):
        return err("tcp port out of range")
      r.tcpPorts.add(uint16(item.uint))
  ok(r)

proc parseSandboxPolicy*(
    settings: openArray[PermissionSetting]
): Result[SandboxPolicy, string] =
  ## Parses an instance's installed sandbox permission settings into a
  ## `SandboxPolicy`. Rejects `host-ambient` or any non-OS permission.
  var pol = SandboxPolicy()
  for s in settings:
    let v = decodeCbor(s.constraints).valueOr:
      return err("cannot decode constraints of " & s.permission)
    case s.permission
    of Display:
      # [G1134; C2-C4] Strict key/value parsing; absent `features` = {}.
      if v.kind != ckMap:
        return err("display constraints must be a map")
      for (k, _) in v.entries:
        if k.kind != ckText or k.text != "features":
          return err("display contains unknown constraint field")
      pol.display = true
      let feats = v.lookup("features")
      if feats.isSome:
        if feats.get.kind != ckArray or feats.get.items.len == 0:
          return err("display features must be a non-empty array")
        for item in feats.get.items:
          if item.kind != ckText or
              item.text notin ["clipboard", "input-method", "notifications"]:
            return err("display contains unknown feature")
          if item.text notin pol.displayFeatures:
            pol.displayFeatures.add(item.text)
    of FsRead:
      let arr = v.lookup("paths")
      if arr.isNone or arr.get.kind != ckArray or arr.get.items.len == 0:
        return err("fs-read requires non-empty paths")
      for item in arr.get.items:
        if item.kind != ckText or not isNormalizedAbsPath(item.text):
          return err("fs-read contains invalid path")
        pol.fsRead.add(item.text)
    of FsWrite:
      let arr = v.lookup("paths")
      if arr.isNone or arr.get.kind != ckArray or arr.get.items.len == 0:
        return err("fs-write requires non-empty paths")
      for item in arr.get.items:
        if item.kind != ckText or not isNormalizedAbsPath(item.text):
          return err("fs-write contains invalid path")
        pol.fsWrite.add(item.text)
    of NetOutbound:
      pol.netOutbound = ?parseNetRule(v)
    of NetListen:
      pol.netListen = ?parseNetRule(v)
    of ProcessSpawn:
      pol.processSpawn = true
      let mp = v.lookup("max_processes")
      if mp.isSome:
        if mp.get.kind != ckUint or mp.get.uint < 1'u64 or
            mp.get.uint > uint64(MaxSandboxProcesses):
          return err("max_processes out of range")
        pol.maxProcesses = uint16(mp.get.uint)
    of Resources:
      let mem = v.lookup("max_memory_bytes")
      if mem.isSome:
        if mem.get.kind != ckUint or mem.get.uint < 1'u64:
          return err("max_memory_bytes must be positive")
        pol.maxMemoryBytes = mem.get.uint
      let ofiles = v.lookup("max_open_files")
      if ofiles.isSome:
        if ofiles.get.kind != ckUint or ofiles.get.uint < uint64(MinSandboxOpenFiles) or
            ofiles.get.uint > uint64(high(uint32)):
          return err("max_open_files must be at least 128")
        pol.maxOpenFiles = uint32(ofiles.get.uint)
      let fsize = v.lookup("max_file_size_bytes")
      if fsize.isSome:
        if fsize.get.kind != ckUint or fsize.get.uint < 1'u64:
          return err("max_file_size_bytes must be positive")
        pol.maxFileSizeBytes = fsize.get.uint
      let cpu = v.lookup("max_cpu_seconds")
      if cpu.isSome:
        if cpu.get.kind != ckUint or cpu.get.uint < 1'u64:
          return err("max_cpu_seconds must be positive")
        pol.maxCpuSeconds = cpu.get.uint
    of HostAmbient:
      return err("logos-core-nim.host-ambient is forbidden under placement 'sandbox'")
    else:
      return err(
        "permission " & s.permission & " is not enforceable under placement 'sandbox'"
      )
  ok(pol)

proc checkPolicyEnforceable*(
    pol: SandboxPolicy, caps = sandboxCapabilities()
): Result[void, string] =
  ## [CAP-0084, SEC-0021, B-C2, B-C6, Q3, Q7] Fails closed whenever the current
  ## OS sandbox backend cannot enforce a requested constraint.
  if not caps.supported:
    return err("OS sandboxing is not supported in this deployment")
  if pol.netOutbound.scope == nsLoopback and not caps.supportsLoopbackScope:
    return err("net-outbound scope 'loopback' is not enforceable on " & caps.backend)
  if pol.netListen.scope == nsLoopback and not caps.supportsLoopbackScope:
    return err("net-listen scope 'loopback' is not enforceable on " & caps.backend)
  if pol.netOutbound.tcpPorts.len > 0 and not caps.supportsTcpPorts:
    return err("net-outbound tcp_ports is not enforceable on " & caps.backend)
  if pol.netListen.tcpPorts.len > 0 and not caps.supportsTcpPorts:
    return err("net-listen tcp_ports is not enforceable on " & caps.backend)
  if pol.maxProcesses > 0 and not caps.supportsMaxProcesses:
    return err("process-spawn max_processes is not enforceable on " & caps.backend)
  if pol.maxMemoryBytes > 0 and not caps.supportsMemoryLimit:
    return err("resources max_memory_bytes is not enforceable on " & caps.backend)
  if pol.maxOpenFiles > 0:
    if pol.maxOpenFiles < MinSandboxOpenFiles:
      return err("resources max_open_files must be at least 128")
    if not caps.supportsOpenFilesLimit:
      return err("resources max_open_files is not enforceable on " & caps.backend)
  if pol.maxFileSizeBytes > 0 and not caps.supportsFileSizeLimit:
    return err("resources max_file_size_bytes is not enforceable on " & caps.backend)
  if pol.maxCpuSeconds > 0 and not caps.supportsCpuLimit:
    return err("resources max_cpu_seconds is not enforceable on " & caps.backend)
  if pol.display:
    # [G1134; C2-C4; CAP-0084] Fail closed when OS backend cannot enforce
    # display or any listed UI integration feature.
    if not caps.supportsDisplay or caps.backend != "linux-landlock-seccomp":
      return err("logos-core-nim.display is not enforceable on " & caps.backend)
    if pol.displayFeatures.len > 0:
      return err(
        "display feature '" & pol.displayFeatures[0] & "' is not enforceable on " &
          caps.backend
      )

  # [CAP-0084; Fix 5] Fail closed on unenforceable Linux & Windows UDP /
  # asymmetric-protocol combinations.
  if caps.backend == "linux-landlock-seccomp":
    if pol.netListen.udp and not pol.netOutbound.udp:
      return err(
        "net-listen UDP without net-outbound UDP is not enforceable on " & caps.backend
      )
    if pol.netOutbound.udp and pol.netListen.tcp and not pol.netListen.udp:
      return err(
        "net-outbound UDP with TCP-only net-listen is not enforceable on " & caps.backend
      )
    if caps.landlockAbi < 4 and (pol.netOutbound.tcp != pol.netListen.tcp) and
        (pol.netOutbound.udp or pol.netListen.udp):
      return err(
        "asymmetric TCP direction combined with UDP requires Linux Landlock ABI >= 4"
      )
  elif caps.backend == "windows-appcontainer":
    let outAny = pol.netOutbound.tcp or pol.netOutbound.udp
    let inAny = pol.netListen.tcp or pol.netListen.udp
    if (outAny and (pol.netOutbound.tcp != pol.netOutbound.udp)) or
        (inAny and (pol.netListen.tcp != pol.netListen.udp)):
      return
        err("protocol-specific TCP/UDP filtering is not enforceable on " & caps.backend)
    if inAny and not outAny:
      return
        err("net-listen without net-outbound is not enforceable on " & caps.backend)
  ok()

proc checkSandboxEnforceable*(
    settings: openArray[PermissionSetting], caps = sandboxCapabilities()
): Result[void, string] =
  let pol = ?parseSandboxPolicy(settings)
  checkPolicyEnforceable(pol, caps)

proc canonicalGrant(p: string): Result[string, string] =
  ## [Fable's finding 5] A granted path must be its own `realpath`: with a
  ## symbolic link on it, whoever can replace a directory on it moves the grant
  ## at the next start. On macOS an operator writes `/private/var/...`.
  let c = ?realpathCanonical(p)
  when defined(lcnTestHooks):
    if skipGrantCheckForTests.load:
      return ok(p)
  let same =
    when defined(windows):
      cmpIgnoreCase(c, p) == 0
    else:
      c == p
  if not same:
    return err("granted path " & p & " is not canonical: it resolves to " & c)
  ok(c)

func pathsOverlap(a, b: string): bool =
  ## True when `a` is inside/equal to `b`, OR `b` is inside/equal to `a` (so
  ## granting write on `a` would grant write on `b`).
  pathSubpath(a, b) or pathSubpath(b, a)

func isLowerHex32(s: string): bool =
  if s.len != 32:
    return false
  for c in s:
    if c notin {'0' .. '9', 'a' .. 'f'}:
      return false
  true

func isAllowedPmResourceDir*(resourceDir, pmStateDir: string): bool =
  ## [G1133, G1139; D1-C1] True iff `resourceDir` is a strict subdirectory of
  ## `<pmStateDir>/install/r/<32-lowercase-hex-rid>/a/<non-empty-subdir>`
  ## (matching `pm/store.nim` G444 layout: `InstallDir="install"`, `RecordsDir="r"`,
  ## `ArtifactsDir="a"`). Never allows `<pmStateDir>`, `install/`, `r/`,
  ## `r/<rid>/`, `r/<rid>/a/` itself, or any sibling state directory under
  ## `state_root`.
  if pmStateDir.len == 0 or resourceDir.len == 0:
    return false
  let base = normalizedPath(pmStateDir / "install" / "r")
  let norm = normalizedPath(resourceDir)
  if not pathSubpath(norm, base) or norm.len <= base.len:
    return false
  var rel = norm[base.len .. ^1]
  while rel.len > 0 and rel[0] in {'/', '\\'}:
    rel = rel[1 .. ^1]
  if rel.len == 0:
    return false
  var parts: seq[string]
  var cur = ""
  for c in rel:
    if c in {'/', '\\'}:
      if cur.len > 0:
        parts.add(cur)
        cur.setLen(0)
    else:
      cur.add(c)
  if cur.len > 0:
    parts.add(cur)
  # Must be `[<32-hex-rid>, "a", <subdir-part>, ...]`.
  if parts.len < 3:
    return false
  if not isLowerHex32(parts[0]) or parts[1] != "a":
    return false
  for i in 2 ..< parts.len:
    if parts[i].len == 0 or parts[i] == "." or parts[i] == "..":
      return false
  true

proc canonicalBestEffort(p: string): string =
  let r = realpathCanonical(p)
  if r.isOk:
    r.get
  else:
    normalizedPath(p)

proc validateResourceFolder*(
    resourceDir: string,
    excludedDirs: openArray[string],
    stateRoot = "",
    allowedPmStateDir = "",
): Result[string, string] =
  ## [G1133, G1139; C2-C3, C2-R3, D1-C1; PM l.1181-1190] Verifies a protected
  ## read-only resource folder is a normalized absolute non-root canonical
  ## directory (`O_NOFOLLOW` / `S_ISDIR`) disjoint from `excludedDirs`
  ## (canonicalized) and from `stateRoot` except for the strict read-only
  ## Package Manager carve-out `<allowedPmStateDir>/install/r/<32-hex>/a/<subdir>`.
  if not isNormalizedAbsPath(resourceDir) or resourceDir == "/":
    return err("the resource folder is invalid")
  let rc = canonicalGrant(resourceDir).valueOr:
    return err("the resource folder is not canonical")
  try:
    if getFileInfo(rc, followSymlink = false).kind != pcDir:
      return err("the resource folder is not a directory")
  except OSError:
    return err("the resource folder cannot be inspected")
  for ex in excludedDirs:
    if ex.len == 0:
      continue
    let canonEx = canonicalBestEffort(ex)
    if pathsOverlap(rc, canonEx):
      return err("the resource folder overlaps a protected Runtime directory")
  if stateRoot.len > 0:
    let canonStateRoot = canonicalBestEffort(stateRoot)
    if pathsOverlap(rc, canonStateRoot):
      let canonPm =
        if allowedPmStateDir.len > 0:
          canonicalBestEffort(allowedPmStateDir)
        else:
          ""
      if not (
        pathSubpath(rc, canonStateRoot) and rc != canonStateRoot and
        isAllowedPmResourceDir(rc, canonPm)
      ):
        return err("the resource folder overlaps a protected Runtime directory")
  ok(rc)

proc compileSandboxPolicy*(
    settings: openArray[PermissionSetting],
    excludedWriteDirs: openArray[string],
    caps = sandboxCapabilities(),
    stateDir = "",
    resourceDir = "",
    stateRoot = "",
    allowedPmStateDir = "",
): Result[SandboxPolicy, string] =
  ## [B-C5, B-C6, G1133, G1139; C2-C3, D1-C1] Parses settings, checks platform
  ## enforceability, refuses a granted path or `resourceDir` that is not its own
  ## `realpath` (`canonicalGrant`), rejects any `fs-write` grant that aliases or
  ## encloses Runtime `store_dir`, `work_dir`, `endpoint_dir`, or `state_root`
  ## (unconditionally), rejects any `resourceDir` overlapping `store_dir`,
  ## `work_dir`, `endpoint_dir`, `state_dir`, `fs-write`, or `state_root`
  ## (except `<allowedPmStateDir>/install/r/<32-hex>/a/<subdir>`), and on
  ## additive-exec platforms (Linux Landlock, Windows NTFS) rejects
  ## `process-spawn` combined with an `fs-read` path enclosing `state_dir` or
  ## any `fs-write` path (W^X).
  var pol = ?parseSandboxPolicy(settings)
  ?checkPolicyEnforceable(pol, caps)

  var canonExcluded: seq[string]
  for d in excludedWriteDirs:
    if d.len == 0:
      continue
    canonExcluded.add(canonicalBestEffort(d))

  # `state_root` is ALWAYS excluded from `fs-write` (never carved out for writes).
  var canonWriteExcluded = canonExcluded
  if stateRoot.len > 0:
    canonWriteExcluded.add(canonicalBestEffort(stateRoot))

  var canonRead: seq[string]
  for p in pol.fsRead:
    let c = ?canonicalGrant(p)
    if c notin canonRead:
      canonRead.add(c)
  canonRead.sort()
  pol.fsRead = canonRead

  var canonWrite: seq[string]
  for p in pol.fsWrite:
    let c = ?canonicalGrant(p)
    for ex in canonWriteExcluded:
      if pathsOverlap(c, ex):
        return err("fs-write path " & p & " overlaps protected Runtime directory")
    if c notin canonWrite:
      canonWrite.add(c)
  canonWrite.sort()
  pol.fsWrite = canonWrite

  var canonState = ""
  if stateDir.len > 0:
    canonState = canonicalBestEffort(stateDir)

  if resourceDir.len > 0:
    # [G1133, G1139; C2-C3, D1-C1; PM l.1181-1190] Protected read-only packaged
    # resource folder: normalized absolute, non-root, canonical directory,
    # disjoint from protected Runtime dirs, `state_dir`, `fs-write`, and
    # `state_root` (except `<allowedPmStateDir>/install/r/<32-hex>/a/<subdir>`).
    let rc = ?validateResourceFolder(
      resourceDir,
      canonExcluded,
      stateRoot = stateRoot,
      allowedPmStateDir = allowedPmStateDir,
    )
    if canonState.len > 0 and pathsOverlap(rc, canonState):
      return err("the resource folder overlaps the state directory")
    for wp in pol.fsWrite:
      if pathsOverlap(rc, wp):
        return err("the resource folder overlaps a writable grant")
    pol.resourceDir = rc

  # [CAP-0084; Fix 2] Additive-exec platforms (Linux Landlock, Windows NTFS):
  # granting RX on fs-read when process-spawn is enabled must fail closed if
  # any fs-read path equals or encloses state_dir or any fs-write path.
  if pol.processSpawn and pol.fsRead.len > 0 and
      caps.backend in ["linux-landlock-seccomp", "windows-appcontainer"]:
    for rp in pol.fsRead:
      if canonState.len > 0 and pathSubpath(canonState, rp):
        return err(
          "process-spawn with fs-read enclosing state_dir violates W^X on " &
            caps.backend
        )
      for wp in pol.fsWrite:
        if pathSubpath(wp, rp):
          return err(
            "process-spawn with fs-read enclosing fs-write violates W^X on " &
              caps.backend
          )

  ok(pol)

proc canonicalSnapshotBytes*(
    settings: openArray[PermissionSetting], resourceDir = ""
): seq[byte] =
  ## [B-C3; C2-C3] Canonical deterministic-CBOR encoding of an ordered permission
  ## snapshot (plus optional `resourceDir` when set), used as part of
  ## private-handoff equality in the Loader.
  var items: seq[CborValue]
  for s in settings:
    items.add(
      cborMap(
        (cbor("constraints"), cbor(s.constraints)),
        (cbor("permission"), cbor(s.permission)),
      )
    )
  if resourceDir.len > 0:
    return encodeCbor(
      cborMap(
        (cbor("permissions"), CborValue(kind: ckArray, items: items)),
        (cbor("resource_dir"), cbor(resourceDir)),
      )
    )
  encodeCbor(CborValue(kind: ckArray, items: items))

proc sandboxSnapshotDigest*(
    settings: openArray[PermissionSetting], resourceDir = ""
): string =
  ## [B-C3; C2-C3] Hex BLAKE3-256 of the canonical permission snapshot (and
  ## `resource_dir` when set) for a sandboxed attempt.
  let bytes = canonicalSnapshotBytes(settings, resourceDir)
  let d = blake3(bytes)
  result = newStringOfCap(64)
  for b in d:
    result.add(toHex(int(b), 2).toLowerAscii)

proc applySandbox*(
    artifactPath: string,
    stateDir: Opt[string],
    pol: SandboxPolicy,
    extraRead: openArray[string] = [],
): Result[void, string] =
  ## [B-C2] Installs OS sandbox controls on the current (single-threaded)
  ## Module Host process BEFORE spawning any threads or calling `dlopen()`.
  ## [G1117] `extraRead`: the host program's own read-only paths (the sandbox
  ## entry's), read only. Linux never executes a program there; macOS can,
  ## confined, when `pol` allows process creation (Fable's M2 code review,
  ## finding 3).
  when DirectStaticOnly:
    err("sandboxing is not supported in direct-static-only builds")
  elif defined(linux) and not defined(android):
    var readArr = newSeq[cstring](pol.fsRead.len)
    for i in 0 ..< pol.fsRead.len:
      readArr[i] = cstring(pol.fsRead[i]) # into `pol.fsRead`, not a loop copy (ORC)
    var writeArr = newSeq[cstring](pol.fsWrite.len)
    for i in 0 ..< pol.fsWrite.len:
      writeArr[i] = cstring(pol.fsWrite[i]) # into `pol.fsWrite`, not a loop copy (ORC)
    var extraArr = newSeq[cstring](extraRead.len)
    for i in 0 ..< extraRead.len:
      extraArr[i] = cstring(extraRead[i]) # into `extraRead`, not a loop copy (ORC)
    var outPorts = pol.netOutbound.tcpPorts
    var inPorts = pol.netListen.tcpPorts
    let sd = stateDir.get("")
    let rd = pol.resourceDir
    var cfg = SandboxLinuxCfg(
      artifact_path: cstring(artifactPath),
      state_dir: (if stateDir.isSome: cstring(sd) else: nil),
      resource_dir: (if rd.len > 0: cstring(rd) else: nil),
      display: cint(if pol.display: 1 else: 0),
      fs_read: (if readArr.len > 0: cast[cstringArray](addr readArr[0])
      else: nil),
      fs_read_len: cint(readArr.len),
      fs_write: (if writeArr.len > 0: cast[cstringArray](addr writeArr[0])
      else: nil),
      fs_write_len: cint(writeArr.len),
      extra_read: (if extraArr.len > 0: cast[cstringArray](addr extraArr[0])
      else: nil),
      extra_read_len: cint(extraArr.len),
      net_outbound_tcp: cint(if pol.netOutbound.tcp: 1 else: 0),
      net_outbound_udp: cint(if pol.netOutbound.udp: 1 else: 0),
      net_outbound_scope: cint(ord(pol.netOutbound.scope)),
      net_outbound_tcp_ports: (if outPorts.len > 0: addr outPorts[0]
      else: nil),
      net_outbound_tcp_ports_len: cint(outPorts.len),
      net_listen_tcp: cint(if pol.netListen.tcp: 1 else: 0),
      net_listen_udp: cint(if pol.netListen.udp: 1 else: 0),
      net_listen_scope: cint(ord(pol.netListen.scope)),
      net_listen_tcp_ports: (if inPorts.len > 0: addr inPorts[0] else: nil),
      net_listen_tcp_ports_len: cint(inPorts.len),
      process_spawn: cint(if pol.processSpawn: 1 else: 0),
      max_processes: pol.maxProcesses,
      max_memory_bytes: pol.maxMemoryBytes,
      max_open_files: pol.maxOpenFiles,
      max_file_size_bytes: pol.maxFileSizeBytes,
      max_cpu_seconds: pol.maxCpuSeconds,
    )
    var errBuf: array[512, char]
    if cSandboxLinuxApply(addr cfg, addr errBuf[0], cint(errBuf.len)) != 0:
      return err($cast[cstring](addr errBuf[0]))
    ok()
  elif defined(macosx) and not defined(ios):
    var readArr = newSeq[cstring](pol.fsRead.len)
    for i in 0 ..< pol.fsRead.len:
      readArr[i] = cstring(pol.fsRead[i]) # into `pol.fsRead`, not a loop copy (ORC)
    var writeArr = newSeq[cstring](pol.fsWrite.len)
    for i in 0 ..< pol.fsWrite.len:
      writeArr[i] = cstring(pol.fsWrite[i]) # into `pol.fsWrite`, not a loop copy (ORC)
    var extraArr = newSeq[cstring](extraRead.len)
    for i in 0 ..< extraRead.len:
      extraArr[i] = cstring(extraRead[i]) # into `extraRead`, not a loop copy (ORC)
    var outPorts = pol.netOutbound.tcpPorts
    var inPorts = pol.netListen.tcpPorts
    let sd = stateDir.get("")
    let rd = pol.resourceDir
    var cfg = SandboxDarwinCfg(
      artifact_path: cstring(artifactPath),
      state_dir: (if stateDir.isSome: cstring(sd) else: nil),
      resource_dir: (if rd.len > 0: cstring(rd) else: nil),
      fs_read: (if readArr.len > 0: cast[cstringArray](addr readArr[0])
      else: nil),
      fs_read_len: cint(readArr.len),
      fs_write: (if writeArr.len > 0: cast[cstringArray](addr writeArr[0])
      else: nil),
      fs_write_len: cint(writeArr.len),
      extra_read: (if extraArr.len > 0: cast[cstringArray](addr extraArr[0])
      else: nil),
      extra_read_len: cint(extraArr.len),
      net_outbound_tcp: cint(if pol.netOutbound.tcp: 1 else: 0),
      net_outbound_udp: cint(if pol.netOutbound.udp: 1 else: 0),
      net_outbound_scope: cint(ord(pol.netOutbound.scope)),
      net_outbound_tcp_ports: (if outPorts.len > 0: addr outPorts[0]
      else: nil),
      net_outbound_tcp_ports_len: cint(outPorts.len),
      net_listen_tcp: cint(if pol.netListen.tcp: 1 else: 0),
      net_listen_udp: cint(if pol.netListen.udp: 1 else: 0),
      net_listen_scope: cint(ord(pol.netListen.scope)),
      net_listen_tcp_ports: (if inPorts.len > 0: addr inPorts[0] else: nil),
      net_listen_tcp_ports_len: cint(inPorts.len),
      process_spawn: cint(if pol.processSpawn: 1 else: 0),
      max_processes: pol.maxProcesses,
      max_memory_bytes: pol.maxMemoryBytes,
      max_open_files: pol.maxOpenFiles,
      max_file_size_bytes: pol.maxFileSizeBytes,
      max_cpu_seconds: pol.maxCpuSeconds,
    )
    var errBuf: array[512, char]
    if cSandboxDarwinApply(addr cfg, addr errBuf[0], cint(errBuf.len)) != 0:
      return err($cast[cstring](addr errBuf[0]))
    ok()
  elif defined(windows) and not DirectStaticOnly:
    # On Windows, AppContainer + Job Object + Mitigation Policy are installed by
    # the parent Runtime at CreateProcessW time.
    ok()
  else:
    err("OS sandboxing is not supported on this platform")
