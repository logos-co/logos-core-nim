## TRANSPORT §8.2.1 (TRN-0351..TRN-0367); DECISIONS G329-G333:
## the Windows local-transport profile (`logos.local.unix-stream`) on
## G333-qualified builds (10.0.26300/26100, 10.0.26200/26100, 10.0.26100/26100,
## 10.0.20348/20348)
## and fail-closed refusal on unsupported placements and unqualified builds.
##
## Evidence runs on the Windows CI leg (G334) and on winvm.lan / winvm-other.
## Elsewhere (POSIX) this suite compiles and skips.

when defined(windows):
  import std/[algorithm, monotimes, os, osproc, sequtils, strutils, tables, times]
  import unittest2
  import logos_sdk_common/base/hex
  import logos_sdk_common/cbor
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/pins
  from ../src/logos_core/durable import ensurePrivateDir
  import ../src/logos_core/loader/logos_module_loader_types
  import ../src/logos_core/runtime/[engine, hostsup]
  import ../src/logos_core/sandbox
  from ../src/logos_core/runtime/artifact import ArtifactRecord
  from ../src/logos_core/runtime/routing import RoutingRule, rmLocalTransport
  from ../src/logos_core/transport/io/watch import
    watchAddAccept, watchRegister, watchRemoveAccept, watchUnregister
  from chronos import nil
  import ../src/logos_core/transport/io/[api, endpoint, peercred, sock, winhandoff]
  import logos_sdk/testing/kitbuild
  import ../src/logos_core/testing/[childbuild, loaderharness, shortdir]
  from ../src/logos_core/testing/modulehostbuild import moduleHostProgram
  from ../src/logos_core/testing/remotebuild import remoteProgram
  import ./support/[trnowner, winproc]

  const repo = sourceDir(1)

  let work = makeShortBase("lcnwp", deepest = "/12345678/logos_storage_module.sock")
  let epBase = work / "ep"
  createDir(epBase)
  doAssert protectEndpointBase(epBase).isOk

  let markerLib = buildKitLibrary("load_marker.nim", "wpmarker")

  proc buildWinPeer(): string =
    let outExe = work / "winpeer.exe"
    if fileExists(outExe):
      return outExe
    let src = repo / "tests" / "support" / "winpeer.nim"
    var args = @[
      getCurrentCompilerExe(),
      "c",
      "--hints:off",
      "--threads:on",
      "--mm:" & kitMm,
      "-d:lcnTestHooks",
    ]
    when defined(release):
      args.add("-d:release")
    args.add(hostPathArgs(src))
    args.add(["--nimcache:" & (work / "wpnc"), "-o:" & outExe, src])
    let (output, code) = execCmdEx(quoteShellCommand(args), workingDir = repo)
    doAssert code == 0, "building winpeer.exe failed:\n" & output
    outExe

  let winPeerExe = buildWinPeer()

  proc loadLibraryExW(
    name: WideCString, file: pointer, flags: uint32
  ): pointer {.importc: "LoadLibraryExW", header: "<windows.h>", stdcall.}

  proc findResourceW(
    module, name, kind: pointer
  ): pointer {.importc: "FindResourceW", header: "<windows.h>", stdcall.}

  proc sizeofResource(
    module, resource: pointer
  ): uint32 {.importc: "SizeofResource", header: "<windows.h>", stdcall.}

  proc loadResource(
    module, resource: pointer
  ): pointer {.importc: "LoadResource", header: "<windows.h>", stdcall.}

  proc manifestOf(exe: string): string =
    ## The manifest that Windows finds in a program: resource type 24, name 1.
    const LoadLibraryAsDatafile = 2'u32
    let module = loadLibraryExW(newWideCString(exe), nil, LoadLibraryAsDatafile)
    doAssert module != nil, exe & ": " & osErrorMsg(osLastError())
    let its = findResourceW(module, cast[pointer](1), cast[pointer](24))
    if its != nil:
      result = newString(int(sizeofResource(module, its)))
      # `LockResource` gives the same address back.
      copyMem(addr result[0], loadResource(module, its), result.len)

  proc digestOfFile(path: string): array[32, byte] =
    var h: Blake3Hasher
    h.init()
    let bytes = readFile(path)
    h.update(bytes.toOpenArrayByte(0, bytes.high))
    h.finish()

  proc hosted(placement: string): ModuleRecord =
    ModuleRecord(
      module: "marker_module",
      strategy: stHostedDynamic,
      placement: placement,
      artifact: ArtifactRecord(
        id: "marker",
        localPath: markerLib,
        hash: digestOfFile(markerLib),
        hashSuite: HashSuiteId,
      ),
    )

  proc filesUnder(dir: string): seq[string] =
    if dirExists(dir):
      for f in walkDirRec(dir):
        result.add(f)

  proc carrierWrite(fd: cint, data: string): bool =
    var off = 0
    let deadline = getMonoTime() + initDuration(seconds = 10)
    while off < data.len:
      let r = sockSend(fd, unsafeAddr data[off], csize_t(data.len - off))
      if r > 0:
        off += int(r)
      elif wouldBlock(r):
        if getMonoTime() >= deadline:
          return false
        sleep(2)
      else:
        return false
    true

  proc carrierWriteBytes(fd: cint, data: openArray[byte]): bool =
    var off = 0
    let deadline = getMonoTime() + initDuration(seconds = 10)
    while off < data.len:
      let r = sockSend(fd, unsafeAddr data[off], csize_t(data.len - off))
      if r > 0:
        off += int(r)
      elif wouldBlock(r):
        if getMonoTime() >= deadline:
          return false
        sleep(2)
      else:
        return false
    true

  proc carrierReadLine(fd: cint, timeoutMs = 15_000): string =
    var acc = ""
    var ch: char
    let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
    while getMonoTime() < deadline:
      let r = sockRecv(fd, addr ch, 1)
      if r == 1:
        if ch == '\n':
          return acc.strip(chars = {'\r', '\n'})
        acc.add(ch)
      elif r == 0:
        return acc.strip(chars = {'\r', '\n'})
      elif wouldBlock(r):
        sleep(2)
      else:
        return acc.strip(chars = {'\r', '\n'})
    acc.strip(chars = {'\r', '\n'})

  proc decodeTicketHex(h: string): RouteTicket =
    let decoded = hex.fromHex(h)
    doAssert decoded.isOk and decoded.get.len == result.len
    for i in 0 ..< result.len:
      result[i] = decoded.get[i]

  proc runCmdOk(cmd: string): bool =
    let (_, rc) = execCmdEx(cmd)
    rc == 0

  proc makeJunction(linkPath, targetPath: string): bool =
    runCmdOk("cmd /c mklink /J " & quoteShell(linkPath) & " " & quoteShell(targetPath))

  proc sddlToDescriptor(
    sddl: cstring, revision: uint32, sd: ptr pointer, size: ptr uint32
  ): cint {.
    importc: "ConvertStringSecurityDescriptorToSecurityDescriptorA",
    stdcall,
    dynlib: "advapi32"
  .}

  proc setFileSecurity(
    path: cstring, what: uint32, sd: pointer
  ): cint {.importc: "SetFileSecurityA", stdcall, dynlib: "advapi32".}

  proc trySetDacl(path, sddl: string): bool =
    ## The DACL of `path`, as written: entries `icacls` cannot make included.
    var sd: pointer
    doAssert sddlToDescriptor(cstring(sddl), 1, addr sd, nil) != 0, sddl
    # DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
    setFileSecurity(cstring(path), 0x80000004'u32, sd) != 0

  proc setDacl(path, sddl: string) =
    doAssert trySetDacl(path, sddl), path

  proc moveFileEx(
    src, dst: cstring, flags: uint32
  ): cint {.importc: "MoveFileExA", stdcall, dynlib: "kernel32".}

  proc selfSid(): string =
    var sid: array[256, char]
    doAssert winSelfSidRaw(addr sid[0], cint(sid.len)) > 0
    $cast[cstring](addr sid[0])

  proc connected(fd: cint): bool =
    ## The end of a connection `sockConnect` left in progress.
    var f = fd
    var ready: uint8
    winPollSockets(0, addr f, 1, 1, 5_000, addr ready, nil) == 1 and
      connectResult(fd) == 0

  proc currentProcess(): uint {.
    importc: "GetCurrentProcess", stdcall, dynlib: "kernel32"
  .}

  proc openProcessToken(
    p: uint, access: uint32, tok: ptr uint
  ): cint {.importc: "OpenProcessToken", stdcall, dynlib: "advapi32".}

  proc sddlToSid(
    text: cstring, sid: ptr pointer
  ): cint {.importc: "ConvertStringSidToSidA", stdcall, dynlib: "advapi32".}

  proc createRestrictedToken(
    tok: uint,
    flags, nDisable: uint32,
    disable: pointer,
    nDelete: uint32,
    delete: pointer,
    nRestrict: uint32,
    restrict: pointer,
    restricted: ptr uint,
  ): cint {.importc: "CreateRestrictedToken", stdcall, dynlib: "advapi32".}

  proc impersonateLoggedOnUser(
    tok: uint
  ): cint {.importc: "ImpersonateLoggedOnUser", stdcall, dynlib: "advapi32".}

  proc revertToSelf(): cint {.importc: "RevertToSelf", stdcall, dynlib: "advapi32".}

  proc impersonateStranger() =
    ## This thread becomes a principal whose token has this user and
    ## Administrators for denials only and no privilege but to pass directories.
    const DisableMaxPrivilege = 0x1'u32
    var tok, restricted: uint
    # TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_QUERY
    doAssert openProcessToken(currentProcess(), 0xE'u32, addr tok) != 0
    var sids: array[2, tuple[sid: pointer, attributes: uint]]
    doAssert sddlToSid(cstring(selfSid()), addr sids[0].sid) != 0
    doAssert sddlToSid("S-1-5-32-544", addr sids[1].sid) != 0
    doAssert createRestrictedToken(
      tok, DisableMaxPrivilege, 2, addr sids[0], 0, nil, 0, nil, addr restricted
    ) != 0
    doAssert impersonateLoggedOnUser(restricted) != 0
    discard winCloseHandle(tok)
    discard winCloseHandle(restricted)

  proc revertStranger() =
    doAssert revertToSelf() != 0

  suite "trn.windows: Windows local-transport profile (TRANSPORT §8.2.1; G329-G333)":
    test "[TRN-0351] multi-process process-placement round-trip: protected endpoint, inherited listener transfer, held Runtime handle verification, Hello, RPC, event, close":
      check unixStreamSupported()
      let ep = createEndpoint(epBase, Provider).expect("createEndpoint")
      defer:
        discard removeEndpoint(ep)
      let pair = createCarrierPair(ep.dir.path).expect("carrier pair")
      let parentCtl = pair[0]
      let childCtl = pair[1]
      defer:
        discard fdClose(parentCtl)

      let job = createKillOnCloseJob().expect("job")
      var jobMut = job
      defer:
        closeJob(jobMut)

      let cmdline =
        quoteShell(winPeerExe) & " host-inherit " & $uint64(ep.listener) & " " &
        $uint64(childCtl)
      var child = spawnWith(
          winPeerExe, cmdline, [uint64(ep.listener), uint64(childCtl)], job
        )
        .expect("spawn host-inherit")
      discard fdClose(childCtl)
      defer:
        closeProcess(child)

      let readyLine = carrierReadLine(parentCtl)
      check readyLine.startsWith("READY ")
      let ticket = decodeTicketHex(readyLine.split(' ')[1])

      # Re-validate endpoint after transfer and before connecting (T l.1125)
      check validateEndpoint(ep).isOk

      var selfId = selfPeerIdentity().expect("selfPeerIdentity")
      defer:
        closePeerIdentity(selfId)

      let caller = newOwner()
      defer:
        caller.stop()

      caller.connectPeer(1'u64, ep.path, ticket, selfId)
      let connEv = caller.expectKind(evConnected, 1'u64)
      check connEv.isSome
      if connEv.isSome:
        check connEv.get.connectedPeer.sid == selfId.expectedSid

      # RPC round-trip
      caller.callExists(1'u64, 10'u64, "bafywin")
      let respEv = caller.expectKind(evResponse, 1'u64)
      check respEv.isSome and respEv.get.outcome.ok

      # Subscription + Event delivery
      caller.subscribe(1'u64, 1'u64, "storage.upload_progress_event")
      let subEv = caller.expectKind(evSubscription, 1'u64)
      check subEv.isSome and subEv.get.subscriptionFailure.isNone
      check carrierWrite(parentCtl, "PUB\n")
      check carrierReadLine(parentCtl) == "PUB_OK"
      let ev = caller.expectKind(evEvent, 1'u64)
      check ev.isSome and ev.get.eventName == "storage.upload_progress_event"

      caller.send(IoCommand(conn: 1'u64, kind: cmdClose))
      check caller.expectKind(evClosed, 1'u64).isSome
      check carrierWrite(parentCtl, "STOP\n")
      check carrierReadLine(parentCtl) == "BYE"
      check waitProcess(child, 10_000).isOk

    test "[TRN-0352] [LDR-0033] unsupported hosted placements and forced unqualified Windows build fail closed with zero files or sockets":
      # On a G333-qualified Windows build, HostSupervisor is available and Loader
      # advertises hosted_dynamic["process"] (never sandbox/container) when hosted=true.
      # [G442] sanitizer-env: a supervisor made and closed, no host starts
      let sup = newSupervisor(getAppFilename(), [])
      check not sup.isNil
      sup.closeSupervisor()

      block:
        var hDirect = openHarness(@[], work / "harness-direct", hosted = false).expect(
            "the direct Loader"
          )
        defer:
          hDirect.close()
        let cd = hDirect.at.typed(
          "list_capabilities",
          LogosNSModuleLoaderListCapabilitiesRequest(),
          LogosNSModuleLoaderListCapabilitiesResponse,
        ).get.capabilities
        check cd.direct_static == Opt.some(true) and cd.direct_dynamic == Opt.some(true)
        check cd.hosted_dynamic.isNone and cd.force_release.isNone

      block:
        var hHosted = openHarness(@[], work / "harness-hosted", hosted = true).expect(
            "the hosted Loader"
          )
        defer:
          hHosted.close()
        let ch = hHosted.at.typed(
          "list_capabilities",
          LogosNSModuleLoaderListCapabilitiesRequest(),
          LogosNSModuleLoaderListCapabilitiesResponse,
        ).get.capabilities
        check ch.direct_static == Opt.some(true) and ch.direct_dynamic == Opt.some(true)
        check ch.hosted_dynamic.isSome
        if ch.hosted_dynamic.isSome:
          check ch.hosted_dynamic.get.process == Opt.some(true)
          check ch.hosted_dynamic.get.sandbox ==
            (if sandboxSupported(): Opt.some(true) else: Opt.none(bool))
          check ch.hosted_dynamic.get.container.isNone

      let marker = work / "marker"
      removeFile(marker)
      putEnv("LCN_LOAD_MARKER", marker)
      defer:
        delEnv("LCN_LOAD_MARKER")
      var cfg = defaultConfig(work / "engine-unsup")
      cfg.moduleHost = Opt.some(getAppFilename())
      let e = newEngine(cfg)
      defer:
        e.shutdown()
        check e.close(initDuration(seconds = 30))
      var unsupPlacements = @["container"]
      if not sandboxSupported():
        unsupPlacements.add("sandbox")
      for placement in unsupPlacements:
        let id = "h-" & placement
        check e.create(hosted(placement), id).isOk
        let s = e.start(id)
        check s.isOk
        if s.isOk:
          check s.get.state != msReady
          check s.get.failure.isSome
          if s.get.failure.isSome:
            check s.get.failure.get.classification == "loader-unsupported-strategy"
        let realized =
          e.loaderJournalForTests().filterIt(it.meth == "realize" and it.instance == id)
        check realized.len >= 1
        check realized.allIt(it.strategy == "hosted_dynamic")
      check not fileExists(marker)
      check filesUnder(cfg.workDir).filterIt(it.toLowerAscii.endsWith(".dll")).len == 0

      # Forced unqualified Windows build fails closed everywhere and leaves nothing behind.
      let unsupBase = work / "unsup-ep"
      createDir(unsupBase)
      setForceUnsupportedBuildForTests(true)
      defer:
        setForceUnsupportedBuildForTests(false)
      check not unixStreamSupported()
      # [G442] sanitizer-env: refused, no host starts
      check newSupervisor(getAppFilename(), []).isNil
      var hUnsup = openHarness(
          @[],
          work / "harness-unsup",
          # [G442] sanitizer-env: refused, no host starts
          hosted = not newSupervisor(getAppFilename(), []).isNil,
        )
        .expect("the unqualified Loader")
      defer:
        hUnsup.close()
      let cu = hUnsup.at.typed(
        "list_capabilities",
        LogosNSModuleLoaderListCapabilitiesRequest(),
        LogosNSModuleLoaderListCapabilitiesResponse,
      ).get.capabilities
      check cu.hosted_dynamic.isNone
      let chk = checkEndpointBase(unsupBase)
      check chk.isErr and chk.error.kind == eeUnsupported
      let made = makeEndpointDir(unsupBase)
      check made.isErr and made.error.kind == eeUnsupported
      check filesUnder(unsupBase).len == 0
      check toSeq(walkDirs(unsupBase / "*")).len == 0
      var rcfg = defaultConfig(work / "routed-unsup")
      rcfg.endpointDir = unsupBase
      rcfg.routing = @[RoutingRule(callee: "meter_module", mode: rmLocalTransport)]
      let opened = openEngine(rcfg)
      check opened.isErr
      if opened.isErr:
        check opened.error.code == ecInvalidParams
        check "not supported on this platform" in opened.error.message
      check filesUnder(unsupBase).len == 0

    test "[TRN-0353] [TRN-0354] protected non-null self-only DACLs, and permissive parent/ancestor rejection":
      # Endpoint created under protected base carries explicit owner + protected self-only DACL
      let ep = createEndpoint(epBase, Provider).expect("createEndpoint")
      defer:
        discard removeEndpoint(ep)
      var dInfo, sInfo: WinFileInfo
      check winFileInfo(cstring(ep.dir.path), addr dInfo) == 0
      check dInfo.is_dir == 1 and dInfo.is_reparse == 0
      check dInfo.is_owner_self == 1 and dInfo.dacl_protected_self_only == 1
      check winFileInfo(cstring(ep.path), addr sInfo) == 0
      check sInfo.is_af_unix == 1 and sInfo.reparse_tag == 0x80000023'u32
      check sInfo.is_owner_self == 1 and sInfo.dacl_protected_self_only == 1

      # Permissive base directory (Everyone Full Control) is refused
      let openDir = work / "open-base"
      createDir(openDir)
      check runCmdOk("icacls " & quoteShell(openDir) & " /grant *S-1-1-0:(OI)(CI)F")
      let badBase = checkEndpointBase(openDir)
      check badBase.isErr and badBase.error.kind == eeBase
      check "writable by others" in badBase.error.msg
      let badMake = makeEndpointDir(openDir)
      check badMake.isErr and badMake.error.kind == eeBase

      # Protected child created under a permissive ancestor is still rejected by ancestor walk
      let underOpen = openDir / "child"
      createDir(underOpen)
      check protectEndpointBase(underOpen).isOk
      let badAnc = checkEndpointBase(underOpen)
      check badAnc.isErr and badAnc.error.kind == eeBase

      # Ancestor junction is rejected
      let realTarget = work / "jtarget"
      let jLink = work / "jlink"
      createDir(realTarget)
      check protectEndpointBase(realTarget).isOk
      check makeJunction(jLink, realTarget)
      defer:
        discard winRemoveDir(cstring(jLink))
      let badJunc = checkEndpointBase(jLink)
      check badJunc.isErr and badJunc.error.kind == eeBase
      check "reparse" in badJunc.error.msg.toLowerAscii

      # TRN-0354: adding a non-owner ACE breaks protected self-only validation.
      let ep2 = createEndpoint(epBase, Provider).expect("ep2")
      defer:
        discard removeEndpoint(ep2)
      check runCmdOk("icacls " & quoteShell(ep2.path) & " /grant *S-1-1-0:(W)")
      let v2 = validateEndpoint(ep2)
      check v2.isErr and v2.error.kind == eeInvalid

    test "[TRN-0355] another principal can do nothing to an endpoint, nor connect; given the right to use it alone, it connects, and still cannot delete, rename or replace it, or change its security or its directory's":
      let ep = createEndpoint(epBase, Provider).expect("ep")
      defer:
        discard removeEndpoint(ep)
      let dir = ep.dir.path

      proc attempts(): seq[string] =
        ## What succeeded, done by a principal that is neither this user nor an
        ## administrator.
        impersonateStranger()
        defer:
          revertStranger()
        let fd = unixSocket()
        let r = sockConnect(fd, cstring(ep.path))
        if r == 0 or (r == -EINPROGRESS and connected(fd)):
          result.add("connect")
        discard fdClose(fd)
        if trySetDacl(ep.path, "D:P(A;;FA;;;WD)"):
          result.add("socket security")
        if trySetDacl(dir, "D:P(A;;FA;;;WD)"):
          result.add("directory security")
        if moveFileEx(cstring(ep.path), cstring(ep.path & ".x"), 1) != 0:
          result.add("rename")
        if moveFileEx(cstring(dir), cstring(dir & "x"), 0) != 0:
          result.add("directory rename")
        let other = unixSocket()
        if sockBind(other, cstring(dir / "o.sock")) == 0:
          result.add("bind beside it")
        discard fdClose(other)
        if winDeleteFile(cstring(ep.path)) == 0:
          result.add("delete")

      check attempts() == newSeq[string]()
      check validateEndpoint(ep).isOk
      # FILE_WRITE_DATA | SYNCHRONIZE: what `connect` needs (winprobe Q6), for
      # everyone. No endpoint of a Runtime has such an entry, and validation
      # refuses it.
      setDacl(ep.path, "D:P(A;;FA;;;" & selfSid() & ")(A;;0x100002;;;WD)")
      check attempts() == @["connect"]
      check validateEndpoint(ep).isErr
      # The same attempts by this user succeed: they are real.
      check winDeleteFile(cstring(ep.path)) == 0

    test "[TRN-0353] [IMPL-DECISION G744] an ancestor another principal owns is refused, whatever its DACL; so is one whose DACL gives others a right by an entry of another form":
      let parent = work / "owned-parent"
      createDir(parent)
      let base = parent / "base"
      createDir(base)
      check protectEndpointBase(base).isOk
      let mine = "(A;OICI;FA;;;" & selfSid() & ")"
      setDacl(parent, "D:P" & mine)
      check checkEndpointBase(base).isOk
      # Others may read it and look through it: no right to replace anything.
      setDacl(parent, "D:P" & mine & "(A;OICI;0x1200a9;;;BU)")
      check checkEndpointBase(base).isOk
      # Nor does the entry that names the owner, who is this user.
      setDacl(parent, "D:P" & mine & "(A;OICI;FA;;;OW)")
      check checkEndpointBase(base).isOk
      # A conditional entry (a "callback" one) grants like a plain one.
      let others = "(XA;OICI;0x1f01ff;;;BU;(@USER.lcn==\"x\"))"
      setDacl(parent, "D:P" & mine & others)
      let x = checkEndpointBase(base)
      check x.isErr and x.error.kind == eeBase and "writable by others" in x.error.msg
      # The same for the endpoint's own directory, a private directory and a
      # program the Runtime starts.
      setDacl(parent, "D:P" & mine)
      let ep = createEndpoint(base, Provider).expect("ep")
      check validateEndpoint(ep).isOk
      setDacl(ep.dir.path, "D:P" & mine & others)
      let v = validateEndpoint(ep)
      check v.isErr and v.error.kind == eeInvalid
      setDacl(ep.dir.path, "D:P" & mine)
      check removeEndpoint(ep).isOk
      let store = work / "conditional-store"
      check ensurePrivateDir(store).isOk
      setDacl(store, "D:P" & mine & others)
      check ensurePrivateDir(store).isErr
      let program = work / "conditional.exe"
      writeFile(program, "x")
      var errBuf: array[256, char]
      setDacl(program, "D:P" & mine)
      check winCheckProgramFile(cstring(program), addr errBuf[0], cint(errBuf.len)) == 0
      setDacl(program, "D:P" & mine & others)
      check winCheckProgramFile(cstring(program), addr errBuf[0], cint(errBuf.len)) < 0
      # The owner: it may change the DACL at any time (it holds WRITE_DAC).
      if not runCmdOk("icacls " & quoteShell(parent) & " /setowner *S-1-5-19"):
        skip() # only an elevated process can give a directory away
      else:
        let o = checkEndpointBase(base)
        check o.isErr and o.error.kind == eeBase and
          "owned by another user" in o.error.msg
        check runCmdOk("icacls " & quoteShell(parent) & " /setowner *S-1-5-32-544")
        check checkEndpointBase(base).isOk

    proc freeLetter(): string =
      for c in countdown('Z', 'H'):
        if not dirExists(c & ":\\"):
          return c & ":"
      doAssert false, "no free drive letter"

    # What Windows gives every signed-in user at the root of a drive that it formats: all
    # but delete-child and the rights to change the security.
    const modify = "(A;;0x1301bf;;;AU)"

    test "[TRN-0353] [IMPL-DECISION G1466] behind a letter of subst, the real folder and those above it are looked at, and a link there is refused":
      let mine = "(A;OICI;FA;;;" & selfSid() & ")"
      block: # A letter of `subst` names a plain folder, which others could rename here.
        let above = work / "above"
        let folder = above / "behind"
        createDir(above)
        createDir(folder)
        createDir(folder / "b")
        check protectEndpointBase(folder / "b").isOk
        let letter = freeLetter()
        check runCmdOk("subst " & letter & " " & quoteShell(folder))
        defer:
          check runCmdOk("subst " & letter & " /D")
        setDacl(folder, "D:P" & mine)
        check checkEndpointBase(letter & "\\b").isOk
        setDacl(folder, "D:P" & mine & modify)
        let r = checkEndpointBase(letter & "\\b")
        check r.isErr
        if r.isErr:
          check letter & "\\ is writable by others" in r.error.msg
        # So could they the folder above it, which the letter hides.
        setDacl(folder, "D:P" & mine)
        setDacl(above, "D:P" & mine & modify)
        let hidden = checkEndpointBase(letter & "\\b")
        check hidden.isErr
        if hidden.isErr:
          check "\\above is writable by others" in hidden.error.msg
          check hidden.error.msg.endsWith(
            "the path's letter stands for " & folder.replace('/', '\\')
          )
        setDacl(above, "D:P" & mine)
        # A letter over a folder of that letter hides as much.
        let second = freeLetter()
        createDir(folder / "b" / "c")
        check protectEndpointBase(folder / "b" / "c").isOk
        check runCmdOk("subst " & second & " " & letter & "\\b")
        check checkEndpointBase(second & "\\c").isOk
        setDacl(above, "D:P" & mine & modify)
        let twice = checkEndpointBase(second & "\\c")
        check twice.isErr
        if twice.isErr:
          check "\\above is writable by others" in twice.error.msg
        check runCmdOk("subst " & second & " /D")
        setDacl(above, "D:P" & mine)
        check runCmdOk("subst " & letter & " /D")
        # A link in the letter's path can be made to lead elsewhere, like one in a path.
        check makeJunction(work / "link", above)
        for (via, rest, named) in [
          (work / "link", "\\behind\\b", letter & "\\"),
          (work / "link" / "behind", "\\b", "\\link"),
        ]:
          checkpoint(via)
          check runCmdOk("subst " & letter & " " & quoteShell(via))
          let linked = checkEndpointBase(letter & rest)
          check linked.isErr
          if linked.isErr:
            check named & " is a reparse point" in linked.error.msg
          check runCmdOk("subst " & letter & " /D")
        # So is a link to the root of a volume: through it the letter would pass for a whole
        # drive, above which nothing is looked at. Nothing leaves that link in the folder.
        let toRoot = work / "toroot"
        check makeJunction(toRoot, epBase[0 .. 1] & "\\")
        try:
          check runCmdOk("subst " & letter & " " & quoteShell(toRoot))
          let asRoot = checkEndpointBase(letter & epBase[2 .. ^1])
          check asRoot.isErr
          if asRoot.isErr:
            check letter & "\\ is a reparse point" in asRoot.error.msg
          check runCmdOk("subst " & letter & " /D")
        finally:
          check runCmdOk("cmd /c rmdir " & quoteShell(toRoot)) # the link alone
        # Letters whose folder is gone, the second by way of the first: refused at once.
        let gone = work / "gone"
        createDir(gone)
        createDir(gone / "b")
        check runCmdOk("subst " & letter & " " & quoteShell(gone))
        check runCmdOk("subst " & second & " " & letter & "\\b")
        removeDir(gone)
        for lost in [letter, second]:
          checkpoint(lost)
          check checkEndpointBase(lost & "\\c").isErr
          var why: array[512, char]
          let r =
            winCheckAncestors(cstring(lost & "\\c"), 1, addr why[0], cint(why.len))
          check r < 0
          check lost & "\\: cannot open ancestor" in $cast[cstring](addr why[0])
        check runCmdOk("subst " & second & " /D")
        check runCmdOk("subst " & letter & " /D")
        # A letter for a whole drive names its root.
        check runCmdOk("subst " & letter & " " & epBase[0 .. 1] & "\\")
        check checkEndpointBase(letter & epBase[2 .. ^1]).isOk

    proc defineDosDeviceW(
      flags: uint32, name, target: WideCString
    ): cint {.importc: "DefineDosDeviceW", stdcall, dynlib: "kernel32".}

    proc queryDosDeviceW(
      name: WideCString, target: ptr Utf16Char, size: uint32
    ): uint32 {.importc: "QueryDosDeviceW", stdcall, dynlib: "kernel32".}

    proc createDirectoryW(
      path: WideCString, security: pointer
    ): cint {.importc: "CreateDirectoryW", stdcall, dynlib: "kernel32".}

    proc removeDirectoryW(
      path: WideCString
    ): cint {.importc: "RemoveDirectoryW", stdcall, dynlib: "kernel32".}

    test "[TRN-0353] [IMPL-DECISION G1466] a letter whose definition is not the plain path of a folder is refused, and so is one that leads through too many others":
      const
        Raw = 1'u32
        RawRemove = Raw or 6 # the definition that is exactly this one
      let mine = "(A;OICI;FA;;;" & selfSid() & ")"
      let base = work.replace('/', '\\')
      let folder = base & "\\raw"
      createDir(folder)
      createDir(folder & "\\b")
      setDacl(folder, "D:P" & mine)
      check protectEndpointBase(folder & "\\b").isOk
      template withLetter(letter, target: string, body: untyped) =
        check defineDosDeviceW(Raw, newWideCString(letter), newWideCString(target)) != 0
        try:
          body
        finally:
          check defineDosDeviceW(
            RawRemove, newWideCString(letter), newWideCString(target)
          ) != 0

      proc refusedAs(path, why: string) =
        let r = checkEndpointBase(path)
        check r.isErr
        if r.isErr:
          checkpoint r.error.msg
          check why in r.error.msg

      let letter = freeLetter()
      # The drive's letter may be written small: the definition is compared as it is.
      let small = folder[0 .. 0].toLowerAscii & folder[1 .. ^1]
      withLetter(letter, "\\??\\" & small):
        check checkEndpointBase(letter & "\\b").isOk
      let unknown = "it is not known what " & letter & "\\ stands for"
      # By the device below the drive, which no rule for paths can follow.
      var device: array[512, Utf16Char]
      check queryDosDeviceW(
        newWideCString(folder[0 .. 1]), addr device[0], uint32(device.len)
      ) > 0
      let onDevice = $cast[WideCString](addr device[0]) & folder[2 .. ^1]
      withLetter(letter, onDevice):
        refusedAs(letter & "\\b", unknown)
      # By a name that the rules for paths change: they would walk the folder beside it.
      let dotted = base & "\\dotted."
      createDir(base & "\\dotted")
      setDacl(base & "\\dotted", "D:P" & mine)
      check createDirectoryW(newWideCString("\\\\?\\" & dotted), nil) != 0
      withLetter(letter, "\\??\\" & dotted):
        createDir(letter & "\\b")
        setDacl(letter & "\\", "D:P" & mine)
        setDacl(letter & "\\b", "D:P" & mine)
        refusedAs(letter & "\\b", unknown)
        removeDir(letter & "\\b")
      check removeDirectoryW(newWideCString("\\\\?\\" & dotted)) != 0
      # Eight letters in a row are followed, and nine are not.
      var row: seq[string]
      var target = folder
      try:
        for i in 1 .. 9:
          let next = freeLetter()
          check defineDosDeviceW(
            Raw, newWideCString(next), newWideCString("\\??\\" & target)
          ) != 0
          row.add(next)
          target = next & "\\"
          if i == 8:
            check checkEndpointBase(next & "\\b").isOk
          elif i == 9:
            refusedAs(next & "\\b", "its letter leads through too many others")
      finally:
        for i in countdown(row.high, 0):
          let what =
            if i == 0:
              folder
            else:
              row[i - 1] & "\\"
          check defineDosDeviceW(
            RawRemove, newWideCString(row[i]), newWideCString("\\??\\" & what)
          ) != 0

    test "[TRN-0353] [IMPL-DECISION G1466] the root of a second drive as Windows formats it is no obstacle; more rights there are":
      let mine = "(A;OICI;FA;;;" & selfSid() & ")"
      if not runCmdOk("net session"):
        skip() # only an elevated process can make a drive
      else:
        let letter = freeLetter()
        # The service that formats a drive runs as SYSTEM and opens the drive's file.
        let place = work / "second"
        createDir(place)
        setDacl(place, "D:P" & mine & "(A;OICI;FA;;;SY)")
        let disk = place / "second.vhdx"
        proc diskpart(lines: varargs[string]): bool =
          let script = work / "second.txt"
          writeFile(script, lines.join("\r\n") & "\r\n")
          let (said, rc) = execCmdEx("diskpart /s " & quoteShell(script))
          if rc != 0:
            echo said
          rc == 0

        let select = "select vdisk file=\"" & disk & "\""
        # A run that is killed here leaves the drive, until a restart or `detach vdisk`.
        defer:
          # Once, on a GitHub machine, the disk service called the disk "already detached"
          # while its letter was there and its file in use. Why is not known. So the service
          # looks for disks first, and if the letter stays, the system is asked without it.
          let limit = getMonoTime() + initDuration(seconds = 30)
          while true:
            discard diskpart("rescan", select, "detach vdisk")
            if dirExists(letter & "\\"):
              echo "the disk service left the drive there"
              discard execCmdEx(
                quoteShellCommand(
                  [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Dismount-DiskImage -ImagePath '" & disk & "'",
                  ]
                )
              )
            # No exception here: it would hide what the test itself found.
            if (not dirExists(letter & "\\") and tryRemoveFile(disk)) or
                getMonoTime() > limit:
              break
            sleep(500)
          check not dirExists(letter & "\\")
          check not fileExists(disk)
        let made = diskpart(
          "create vdisk file=\"" & disk & "\" maximum=200 type=expandable",
          select,
          "attach vdisk",
          "create partition primary",
          "format fs=ntfs quick",
          "assign letter=" & letter[0],
        )
        if not made:
          echo "no drive could be made here: the rest is skipped"
          skip()
        else:
          let root = letter & "\\"
          createDir(root & "b")
          check protectEndpointBase(root & "b").isOk
          check checkEndpointBase(root & "b").isOk # with the rights Windows gave
          # What somebody copied there has the drive's list, until its user closes the
          # folder. Then the folders below only inherit theirs. (No `/T`: it goes through
          # a junction in the folder and changes the files behind it.)
          let copied = root & "copied"
          createDir(copied)
          createDir(copied / "state")
          check ensurePrivateDir(copied / "state").isErr
          check runCmdOk("icacls " & quoteShell(copied) & " /reset")
          check runCmdOk(
            "icacls " & quoteShell(copied) & " /inheritance:r /grant:r \"*" & selfSid() &
              ":(OI)(CI)F\""
          )
          check ensurePrivateDir(copied / "state").isOk
          check checkEndpointBase(copied / "state").isOk
          setDacl(root, "D:P" & mine & modify)
          check checkEndpointBase(root & "b").isOk
          for more in ["0x40", "WD", "WO", "FA"]:
            checkpoint("others have " & more & " at the root")
            setDacl(root, "D:P" & mine & modify & "(A;;" & more & ";;;AU)")
            let r = checkEndpointBase(root & "b")
            check r.isErr
            if r.isErr:
              check root & " is writable by others" in r.error.msg
          # A folder below the root is a folder like any other.
          setDacl(root, "D:P" & mine & modify)
          createDir(root & "Users")
          createDir(root & "Users\\b")
          check protectEndpointBase(root & "Users\\b").isOk
          setDacl(root & "Users", "D:P" & mine & modify)
          let r = checkEndpointBase(root & "Users\\b")
          check r.isErr
          if r.isErr:
            check root & "Users is writable by others" in r.error.msg

    test "[TRN-0356] IO_REPARSE_TAG_AF_UNIX, 128-bit FileIdInfo, normalized final path, and rejection of leaf substitution":
      let ep = createEndpoint(epBase, Provider).expect("ep")
      check validateEndpoint(ep).isOk
      # Pre-existing object at path is refused without replacement
      let dupBind = bindEndpoint(ep.dir, Provider)
      check dupBind.isErr and dupBind.error.kind == eeExists

      # Substitute regular file at socket path
      let savedListener = ep.listener
      discard winDeleteFile(cstring(ep.path))
      writeFile(ep.path, "not-a-socket")
      let vFile = validateEndpoint(ep)
      check vFile.isErr and vFile.error.kind == eeInvalid
      removeFile(ep.path)

      # Substitute directory at socket path
      createDir(ep.path)
      let vDir = validateEndpoint(ep)
      check vDir.isErr and vDir.error.kind == eeInvalid
      removeDir(ep.path)

      # Substitute leaf junction at socket path
      let jt = work / "leaf-jt"
      createDir(jt)
      check makeJunction(ep.path, jt)
      let vLeafJ = validateEndpoint(ep)
      check vLeafJ.isErr and vLeafJ.error.kind == eeInvalid
      discard winRemoveDir(cstring(ep.path))

      # Substitute another freshly bound AF_UNIX socket at the same path (FileIdInfo mismatch)
      let otherFd = unixSocket()
      check otherFd >= 0
      check sockBind(otherFd, cstring(ep.path)) == 0
      check sockListen(otherFd, 8) == 0
      var errBuf: array[256, char]
      check winProtectPath(cstring(ep.path), 0, addr errBuf[0], cint(errBuf.len)) == 0
      let vRebound = validateEndpoint(ep)
      check vRebound.isErr and vRebound.error.kind == eeInvalid
      # removeEndpoint leaves the replaced object untouched and reports eeReplaced
      let rem = removeEndpoint(ep)
      check rem.isErr and rem.error.kind == eeReplaced
      check fileExists(ep.path)
      discard fdClose(otherFd)
      discard winDeleteFile(cstring(ep.path))
      discard winRemoveDir(cstring(ep.dir.path))
      discard savedListener

    test "[IMPL-DECISION G331] handle-list hygiene, targeted WSADuplicateSocketW handoff, third-process/exited-target refusal, and no fallback bind":
      # 1. Handle-list hygiene: unlisted inheritable Event is ABSENT in child
      let ep = createEndpoint(epBase, Provider).expect("ep")
      defer:
        discard removeEndpoint(ep)
      let unlistedEv = winCreateEvent()
      check unlistedEv != 0
      check winSetInherit(unlistedEv, 1) == 0
      defer:
        discard winCloseHandle(unlistedEv)

      let hygOut = work / "hygiene.txt"
      let hygCmd =
        quoteShell(winPeerExe) & " hygiene " & $uint64(unlistedEv) & " " &
        $uint64(ep.listener) & " " & quoteShell(hygOut)
      var hygProc =
        spawnWith(winPeerExe, hygCmd, [uint64(ep.listener)]).expect("spawn hygiene")
      check waitProcess(hygProc, 10_000).get == 0'u32
      closeProcess(hygProc)
      let hygText = readFile(hygOut).strip()
      check "unlisted=absent" in hygText
      check "listed=present" in hygText

      # 2. Target-specific WSADuplicateSocketW handoff over Q12 carrier
      let pair = createCarrierPair(ep.dir.path).expect("carrier pair")
      let parentCtl = pair[0]
      let childCtl = pair[1]
      defer:
        discard fdClose(parentCtl)

      let dupCmd = quoteShell(winPeerExe) & " host-dup " & $uint64(childCtl)
      var hostProc =
        spawnWith(winPeerExe, dupCmd, [uint64(childCtl)]).expect("spawn host-dup")
      discard fdClose(childCtl)
      defer:
        closeProcess(hostProc)

      let protoBytes = duplicateListenerForHost(ep.listener, hostProc.procHandle).expect(
          "duplicateListenerForHost"
        )
      check carrierWriteBytes(parentCtl, protoBytes)
      let readyLine = carrierReadLine(parentCtl)
      check readyLine.startsWith("READY ")
      let ticket = decodeTicketHex(readyLine.split(' ')[1])

      # Third process handed the SAME WSAPROTOCOL_INFOW MUST fail adoption
      let thirdPair = createCarrierPair(ep.dir.path).expect("third carrier")
      let thirdCmd = quoteShell(winPeerExe) & " third-dup " & $uint64(thirdPair[1])
      var thirdProc = spawnWith(winPeerExe, thirdCmd, [uint64(thirdPair[1])]).expect(
          "spawn third-dup"
        )
      discard fdClose(thirdPair[1])
      check carrierWriteBytes(thirdPair[0], protoBytes)
      check carrierReadLine(thirdPair[0]) == "REJECTED"
      check waitProcess(thirdProc, 10_000).get == 0'u32
      closeProcess(thirdProc)
      discard fdClose(thirdPair[0])

      # Connect to the duplicated listener and verify full RPC round-trip
      var selfId = selfPeerIdentity().expect("selfPeerIdentity")
      defer:
        closePeerIdentity(selfId)
      let caller = newOwner()
      defer:
        caller.stop()
      caller.connectPeer(1'u64, ep.path, ticket, selfId)
      check caller.expectKind(evConnected, 1'u64).isSome
      caller.callExists(1'u64, 1'u64, "bafydup")
      let resp = caller.expectKind(evResponse, 1'u64)
      check resp.isSome and resp.get.outcome.ok
      caller.send(IoCommand(conn: 1'u64, kind: cmdClose))
      check caller.expectKind(evClosed, 1'u64).isSome
      check carrierWrite(parentCtl, "STOP\n")
      check carrierReadLine(parentCtl) == "BYE"
      check waitProcess(hostProc, 10_000).isOk

      # 3. Exited target handle is refused by duplicateListenerForHost
      var shortProc = spawnWith(winPeerExe, quoteShell(winPeerExe) & " sleep 10", [])
        .expect("spawn sleep")
      check waitProcess(shortProc, 10_000).isOk
      let dupDead = duplicateListenerForHost(ep.listener, shortProc.procHandle)
      check dupDead.isErr
      closeProcess(shortProc)

      # 4. Failed handoff never binds a fallback listener
      let unbound = unixSocket()
      check unbound >= 0
      let adoptBad = adoptListener(unbound)
      check adoptBad.isErr and adoptBad.error.kind == eeInvalid
      discard fdClose(unbound)

      let failDir = makeEndpointDir(epBase).expect("failDir")
      defer:
        discard removeDir(failDir)
      let badPair = createCarrierPair(failDir.path).expect("bad carrier")
      let badCmd = quoteShell(winPeerExe) & " host-dup " & $uint64(badPair[1])
      var badHost =
        spawnWith(winPeerExe, badCmd, [uint64(badPair[1])]).expect("spawn bad host-dup")
      discard fdClose(badPair[1])
      let bogusProto = newSeq[byte](int(winProtocolInfoSize()))
      check carrierWriteBytes(badPair[0], bogusProto)
      check carrierReadLine(badPair[0]) == "ADOPT_ERR"
      check waitProcess(badHost, 10_000).get == 3'u32
      closeProcess(badHost)
      discard fdClose(badPair[0])
      # Zero fallback sockets bound in failDir
      check filesUnder(failDir.path).len == 0

    test "[TRN-0360] [TRN-0361] [TRN-0362] [TRN-0363] [TRN-0364] [TRN-0365] minimal handle rights, creator-exit, wrong-process/SID/missing-handle reject before Hello with 0 bytes and unconsumed ticket":
      # 1. TRN-0364: verify duplicateRuntimeHandle carries EXACTLY 0x00101000
      # (PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) via NtQueryObject
      let rh = duplicateRuntimeHandle(inherit = true).expect("duplicateRuntimeHandle")
      defer:
        discard winCloseHandle(uint(rh))
      let rightsOut = work / "rights.txt"
      let rightsCmd =
        quoteShell(winPeerExe) & " check-handle-rights " & $rh & " " &
        quoteShell(rightsOut)
      var rightsProc =
        spawnWith(winPeerExe, rightsCmd, [rh]).expect("spawn rights check")
      check waitProcess(rightsProc, 10_000).get == 0'u32
      closeProcess(rightsProc)
      check readFile(rightsOut).strip().toLowerAscii == "access=0x00101000"

      # 2. TRN-0363: verify zero calls to OpenProcess( in src/logos_core/transport/io/
      for path in walkDirRec(repo / "src" / "logos_core" / "transport" / "io"):
        if path.endsWith(".c") or path.endsWith(".h") or path.endsWith(".nim"):
          check "OpenProcess(" notin readFile(path)

      let caller = newOwner()
      defer:
        caller.stop()

      var selfId = selfPeerIdentity().expect("selfPeerIdentity")
      defer:
        closePeerIdentity(selfId)

      # 3. TRN-0361 + TRN-0365: creator-exit — creator binds & hands off listener, then exits.
      # SIO_AF_UNIX_GETPEERPID still reports the dead creator PID, but WaitForSingleObject
      # sees WAIT_OBJECT_0 -> rejected BEFORE Hello, raw acceptor reads 0 bytes!
      let ceDir = makeEndpointDir(epBase).expect("ceDir")
      defer:
        discard removeDir(ceDir)
      let ceSock = ceDir.path & "\\logos_storage_module.sock"
      let ceOut = work / "ce_bytes.txt"
      let cePair = createCarrierPair(ceDir.path).expect("ce carrier")
      let ceCmd =
        quoteShell(winPeerExe) & " creator-exit " & quoteShell(ceSock) & " " &
        $uint64(cePair[1]) & " " & quoteShell(ceOut)
      var ceProc =
        spawnWith(winPeerExe, ceCmd, [uint64(cePair[1])]).expect("spawn creator-exit")
      discard fdClose(cePair[1])
      # Duplicate a minimal handle to the creator while it is alive/exiting, hold it across exit
      let deadCreatorHandle =
        duplicateRuntimeHandle(srcProc = ceProc.procHandle).expect("dup creator handle")
      defer:
        discard winCloseHandle(uint(deadCreatorHandle))
      check carrierReadLine(cePair[0]) == "READY"
      check waitProcess(ceProc, 10_000).isOk
      closeProcess(ceProc)
      discard fdClose(cePair[0])

      let deadExpected = PeerIdentity(
        uid: 0, runtimeHandle: deadCreatorHandle, expectedSid: selfId.expectedSid
      )
      let deadTicket = caller.issue()
      caller.connectPeer(10'u64, ceSock, deadTicket, deadExpected)
      let deadFail = caller.expectKind(evConnectFailed, 10'u64)
      check deadFail.isSome
      if deadFail.isSome:
        check deadFail.get.failCause == cfPeerMismatch
        check deadFail.get.failCode == ecTransport
        check "ended" in deadFail.get.failMsg
      # Wait for raw-accept grandchild to finish and verify 0 bytes received
      for _ in 0 ..< 100:
        if fileExists(ceOut):
          break
        sleep(20)
      check fileExists(ceOut) and readFile(ceOut).strip() == "bytes=0"
      discard winDeleteFile(cstring(ceSock))

      # 4. TRN-0362 + TRN-0363 + TRN-0365: wrong-process rogue listener -> rejected before
      # Hello, 0 bytes received, ticket stays live
      let rDir = makeEndpointDir(epBase).expect("rDir")
      defer:
        discard removeDir(rDir)
      let rSock = rDir.path & "\\logos_storage_module.sock"
      let rOut = work / "rogue_bytes.txt"
      let rPair = createCarrierPair(rDir.path).expect("rogue carrier")
      let rCmd =
        quoteShell(winPeerExe) & " rogue-listener " & quoteShell(rSock) & " " &
        $uint64(rPair[1]) & " " & quoteShell(rOut)
      var rProc = spawnWith(winPeerExe, rCmd, [uint64(rPair[1])]).expect("spawn rogue")
      discard fdClose(rPair[1])
      check carrierReadLine(rPair[0]) == "READY"
      discard fdClose(rPair[0])

      let rogueTicket = caller.issue()
      caller.connectPeer(11'u64, rSock, rogueTicket, selfId)
      let rogueFail = caller.expectKind(evConnectFailed, 11'u64)
      check rogueFail.isSome
      if rogueFail.isSome:
        check rogueFail.get.failCause == cfPeerMismatch
        check rogueFail.get.failCode == ecTransport
        check "attribution mismatch" in rogueFail.get.failMsg
      check waitProcess(rProc, 10_000).isOk
      closeProcess(rProc)
      check fileExists(rOut) and readFile(rOut).strip() == "bytes=0"
      check caller.live(rogueTicket)
      discard winDeleteFile(cstring(rSock))

      # 5. TRN-0360 + TRN-0362 + TRN-0363 + TRN-0365: missing runtimeHandle (0) AND wrong SID
      # against a real local endpoint -> rejected before Hello, ticket stays live!
      let ep = createEndpoint(epBase, Provider).expect("ep")
      defer:
        discard removeEndpoint(ep)
      let srv = newOwner()
      defer:
        srv.stop()
      check srv.serve(1'u64, dupFd(ep.listener))
      let tMissing = srv.issue()
      caller.connectPeer(
        12'u64,
        ep.path,
        tMissing,
        PeerIdentity(uid: 0, runtimeHandle: 0, expectedSid: selfId.expectedSid),
      )
      let missFail = caller.expectKind(evConnectFailed, 12'u64)
      check missFail.isSome and missFail.get.failCause == cfPeerMismatch and
        missFail.get.failCode == ecTransport
      srv.settle(100)
      check srv.live(tMissing)

      let tWrongSid = srv.issue()
      caller.connectPeer(
        13'u64,
        ep.path,
        tWrongSid,
        PeerIdentity(
          uid: 0, runtimeHandle: selfId.runtimeHandle, expectedSid: "S-1-5-18"
        ),
      )
      let sidFail = caller.expectKind(evConnectFailed, 13'u64)
      check sidFail.isSome and sidFail.get.failCause == cfPeerMismatch and
        sidFail.get.failCode == ecTransport
      srv.settle(100)
      check srv.live(tWrongSid)

    test "[TRN-0366] [TRN-0367] build allowlist backed by winprobe facts; acceptor handle rejected (never accepted opportunistically)":
      # 1. TRN-0366: current build is qualified, every allowlisted pair has committed facts,
      # and Windows 10 / unknown builds are rejected.
      let info = currentWindowsBuild().expect("currentWindowsBuild")
      check isQualifiedBuild(info)
      check not isQualifiedBuild(19045'u32, 19045'u32) # Windows 10
      check not isQualifiedBuild(26200'u32, 19045'u32) # mismatched driver build
      check not isQualifiedBuild(99999'u32, 99999'u32) # unknown future build
      # What was established is what the committed runs of the probe say: the
      # peer query names the process that listened, not the one that accepts
      # (variant 1 is the Runtime's launch: the host inherits the listener), and
      # the inherited listener works.
      let factsDir = repo / "tools" / "winprobe" / "facts"
      var established: seq[tuple[osBuild, afunixBuild: uint32]]
      for path in walkFiles(factsDir / "*-winprobe.txt"):
        checkpoint path
        var facts: Table[string, string]
        for line in lines(path):
          let parts = line.split(' ', 2)
          if parts.len == 3 and parts[0] == "fact" and ':' in parts[1]:
            facts[parts[1]] = parts[2]
        for run in ["elevated", "standard"]:
          template fact(name: string): string =
            facts.getOrDefault(run & ":" & name)

          if fact("Q15.version").len == 0:
            continue
          let
            os = fact("Q15.version").split('.')
            afunix = fact("Q15.afunix_sys").split('.')
            runtime = fact("Q2.v1.consumer_peerpid")
          check fact("Q2.v1.spawn_host").startsWith("ok runtime_pid=")
          check runtime ==
            fact("Q2.v1.spawn_host").split("runtime_pid=")[1].split(' ')[0] & " err=0"
          check runtime != fact("Q2.v1.host_pid") & " err=0"
          check fact("Q2.v1.consumer_peerpid_after_accept") == runtime
          check fact("Q2.v1.consumer_served") == "ok"
          check fact("Q3.v1.host_acceptconn") == "1"
          established.add((uint32(parseUInt(os[2])), uint32(parseUInt(afunix[2]))))
      check established.deduplicate.sorted == @QualifiedWindowsBuilds.sorted
      # The probe of the real transport loop ran on the same builds.
      for pair in QualifiedWindowsBuilds:
        check toSeq(walkFiles(factsDir / ($pair.osBuild & ".*-loopprobe.txt"))).len > 0

      # 2. TRN-0367: listener created by parent Runtime, served by child host.
      # Passing the ACCEPTOR's process handle instead of the CREATOR's handle MUST fail!
      let ep = createEndpoint(epBase, Provider).expect("ep")
      defer:
        discard removeEndpoint(ep)
      let pair = createCarrierPair(ep.dir.path).expect("carrier")
      let cmdline =
        quoteShell(winPeerExe) & " host-inherit " & $uint64(ep.listener) & " " &
        $uint64(pair[1])
      var hostProc = spawnWith(
          winPeerExe, cmdline, [uint64(ep.listener), uint64(pair[1])]
        )
        .expect("spawn host")
      discard fdClose(pair[1])
      defer:
        closeProcess(hostProc)
      let readyLine = carrierReadLine(pair[0])
      check readyLine.startsWith("READY ")
      let ticket = decodeTicketHex(readyLine.split(' ')[1])

      let acceptorHandle = duplicateRuntimeHandle(srcProc = hostProc.procHandle).expect(
          "dup acceptor handle"
        )
      defer:
        discard winCloseHandle(uint(acceptorHandle))
      var selfId = selfPeerIdentity().expect("selfId")
      defer:
        closePeerIdentity(selfId)

      let caller = newOwner()
      defer:
        caller.stop()
      let wrongAcceptor = PeerIdentity(
        uid: 0, runtimeHandle: acceptorHandle, expectedSid: selfId.expectedSid
      )
      caller.connectPeer(20'u64, ep.path, ticket, wrongAcceptor)
      let accFail = caller.expectKind(evConnectFailed, 20'u64)
      check accFail.isSome
      if accFail.isSome:
        check accFail.get.failCause == cfPeerMismatch
        check accFail.get.failCode == ecTransport
        check "attribution mismatch" in accFail.get.failMsg

      # Ticket MUST still be live in the host because peer check closed before Hello
      check carrierWrite(pair[0], "TICKET_LIVE\n")
      check carrierReadLine(pair[0]) == "LIVE"
      check carrierWrite(pair[0], "STOP\n")
      check carrierReadLine(pair[0]) == "BYE"
      check waitProcess(hostProc, 10_000).isOk
      discard fdClose(pair[0])

    test "[IMPL] G329 Windows readiness backend: backpressure, unhold after credit pause, abrupt disconnect, and concurrent connections":
      proc waitKind(
          target, other: Owner,
          kind: IoEventKind,
          conn = high(uint64),
          timeoutMs = 10_000,
      ): Opt[IoEvent] =
        let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
        while true:
          for i in target.cursor ..< target.log.len:
            let ev = target.log[i]
            if ev.kind == kind and (conn == high(uint64) or ev.conn == conn):
              target.cursor = i + 1
              return Opt.some(ev)
          if getMonoTime() >= deadline:
            return Opt.none(IoEvent)
          discard other.pump(0)
          discard target.pump(5)

      let ep = createEndpoint(epBase, Provider).expect("ep")
      defer:
        discard removeEndpoint(ep)
      var selfId = selfPeerIdentity().expect("selfId")
      defer:
        closePeerIdentity(selfId)

      # 1. Backpressure & unhold: default 16 MiB callerUndeliveredBytes pauses reading once
      # 16 MiB of Events are undelivered (and 64 KiB socket buffers trigger FD_WRITE
      # backpressure); releasing credits resumes FD_READ cleanly and delivers all Events!
      var cfg = fastConfig()
      cfg.callerUndeliveredBytes = int(cfg.frameLimit)
      # Longer than `waitKind`'s 15 s on purpose: at this deadline the callee tries
      # a write before it closes, so a shorter one would restart the output after a
      # lost FD_WRITE and hide it. It must also outlast the hold, in which the callee
      # writes nothing until this thread has taken the held Events. Under refc, Nim's
      # Channel copies a payload one byte at a time (512 KiB: about 0.25 s each way in
      # a Windows debug build), so the hold can last tens of seconds.
      cfg.writeStallTimeout = 120_000 * Ms * Slow
      let srv = newOwner(cfg)
      let cli = newOwner(cfg)
      defer:
        cli.stop()
        srv.stop()
      check srv.serve(1'u64, dupFd(ep.listener))
      cli.autoRelease = false

      let t = srv.issue()
      cli.connectPeer(1'u64, ep.path, t, selfId)
      check waitKind(cli, srv, evConnected, 1'u64).isSome
      cli.subscribe(1'u64, 1'u64, "storage.upload_progress_event")
      check waitKind(cli, srv, evSubscription, 1'u64).isSome

      # Publish 40 events of 512 KiB each (~20 MiB > 16 MiB credit cap, >> 64 KiB sock buf)
      let bigSession = repeat('x', 512 * 1024)
      for i in 1'u64 .. 40'u64:
        srv.publish(1'u64, "storage.upload_progress_event", progress(i, bigSession))
      var got = 0
      var heldCredits: seq[int]
      while got < 40:
        let ev = waitKind(cli, srv, evEvent, 1'u64, 15_000)
        check ev.isSome
        if ev.isNone:
          break
        inc got
        heldCredits.add(ev.get.credit)
        # Holding the first 32 events (~16 MiB + CBOR overhead >= 16 MiB cap)
        # engages hCredit pause; confirm no 33rd event arrives while held, then
        # release all held credits so unhold() re-arms FD_READ for the rest!
        if got == 32:
          check waitKind(cli, srv, evEvent, 1'u64, 150).isNone
          for cr in heldCredits:
            cli.release(1'u64, cr)
          heldCredits.setLen(0)
        elif got > 32:
          cli.release(1'u64, ev.get.credit)
      for cr in heldCredits:
        cli.release(1'u64, cr)
      check got == 40

      # 2. Abrupt disconnect triggers FD_CLOSE cleanly on peer
      cli.send(IoCommand(conn: 1'u64, kind: cmdClose))
      check waitKind(cli, srv, evClosed, 1'u64).isSome
      check waitKind(srv, cli, evClosed).isSome

      # 3. 32 concurrent connections each exchanging an RPC over G329 watch.nim
      let srv2 = newOwner()
      let cli2 = newOwner()
      defer:
        cli2.stop()
        srv2.stop()
      let ep2 = createEndpoint(epBase, Provider).expect("ep2")
      defer:
        discard removeEndpoint(ep2)
      check srv2.serve(1'u64, dupFd(ep2.listener))
      const N = 32
      for i in 1'u64 .. uint64(N):
        cli2.connectPeer(i, ep2.path, srv2.issue(), selfId)
      var conns: seq[uint64]
      for _ in 0 ..< N:
        let ev = waitKind(cli2, srv2, evConnected, timeoutMs = 10_000)
        if ev.isSome:
          conns.add(ev.get.conn)
      check conns.len == N
      for c in conns:
        cli2.callExists(c, c, "cid-" & $c)
      var answered = 0
      for _ in 0 ..< N:
        let ev = waitKind(cli2, srv2, evResponse, timeoutMs = 10_000)
        if ev.isSome and ev.get.outcome.ok:
          inc answered
      check answered == N

    test "[IMPL-DECISION G747] a carrier pair joins this process to itself: another process that connects to the pair's socket first never becomes an end of it":
      let dir = work / "pairs"
      check ensurePrivateDir(dir).isOk
      let stop = work / "pairs.stop"
      removeFile(stop)
      let rusher =
        startProcess(winPeerExe, args = ["pair-rusher", dir, stop], options = {})
      sleep(300)
      var pairs, strangers, refused = 0
      let until = getMonoTime() + initDuration(seconds = 4)
      while getMonoTime() < until:
        let p = createCarrierPair(dir).valueOr:
          inc refused
          continue
        inc pairs
        for fd in p:
          var pid: uint32
          check winPeerPid(fd, addr pid) == 0
          if int(pid) != getCurrentProcessId():
            inc strangers
          discard fdClose(fd)
      writeFile(stop, "")
      check rusher.waitForExit(20_000) == 0
      rusher.close()
      check strangers == 0
      check pairs > 0
      checkpoint $pairs & " pairs, " & $refused & " refused, the other process made " &
        readFile(stop & ".made") & " connections"
      check parseInt(readFile(stop & ".made")) > 0

    test "[IMPL-DECISION G748] a poll of more sockets than one select takes sees the last one":
      let dir = work / "poll"
      check ensurePrivateDir(dir).isOk
      let quiet = createCarrierPair(dir).expect("pair")
      let busy = createCarrierPair(dir).expect("pair")
      var fds = newSeq[cint]()
      for _ in 0 ..< 1100:
        let d = dupFd(quiet[0])
        doAssert d >= 0, $d
        fds.add(d)
      fds.add(busy[0])
      var b = [byte 1]
      check sockSend(busy[1], addr b[0], 1) == 1
      let ev = winCreateEvent()
      for wake in [0'u, ev]:
        var ready = newSeq[uint8](fds.len)
        var woke: cint
        let n = winPollSockets(
          wake, addr fds[0], cint(fds.len), 0, 1000, addr ready[0], addr woke
        )
        check n == 1
        check ready[^1] == 1
        check ready.count(1'u8) == 1
      # Nothing is ready: it waits as long as it was told to.
      var ready = newSeq[uint8](fds.len)
      var woke: cint
      check sockRecv(busy[0], addr b[0], 1) == 1
      let start = getMonoTime()
      check winPollSockets(
        0, addr fds[0], cint(fds.len), 0, 200, addr ready[0], addr woke
      ) == 0
      check getMonoTime() - start >= initDuration(milliseconds = 180)
      discard winCloseHandle(ev)
      for fd in fds:
        discard fdClose(fd)
      for fd in [quiet[0], quiet[1], busy[1]]:
        discard fdClose(fd)

    test "[IMPL-DECISION G750] a process that ends while it starts children leaves none behind: each is in its job from its first moment":
      # The storm runs in a job of the test's own. The job it starts its children
      # in nests inside that one and neither lets a process break away, so this
      # one counts every process the storm started. It holds the storm too, and
      # any console host Windows starts for them, but no older process, as a
      # parent PID can: Windows reuses PIDs.
      for round in 0 ..< 5:
        var outer = createKillOnCloseJob().expect("job")
        try:
          var storm = spawnWith(
              winPeerExe, quoteShell(winPeerExe) & " spawn-storm", [], outer
            )
            .expect("spawn spawn-storm")
          let stormCreated = createdAt(storm.procHandle)
          # 3: no child started in 10 s.
          let code = waitProcess(storm, 30_000).get
          check code == 0'u32
          closeProcess(storm)
          var active = jobActiveCount(outer).expect("count")
          let until = getMonoTime() + initDuration(seconds = 10)
          while active > 0 and getMonoTime() < until:
            sleep(100)
            active = jobActiveCount(outer).expect("count")
          # Its children were counted here.
          let held = jobTotalProcesses(outer)
          check held > 1
          if active > 0:
            checkpoint "round " & $round & ": the storm, created " &
              fileTimeText(stormCreated) & "; " & $held &
              " processes in the job in all, " & $active & " still:"
            let ids = jobProcessIds(outer)
            for pid in ids:
              checkpoint "  " & describeInJob(pid, outer, stormCreated, "the storm")
            if ids.len < int(active):
              checkpoint "  (the job's process-id list names " & $ids.len & ")"
          check active == 0
          if code != 0 or held <= 1 or active > 0:
            break
        finally:
          discard terminateJob(outer)
          closeJob(outer)

    test "[IMPL-DECISION G742] ensurePrivateDir: a directory an elevated process made is accepted, elevated and unelevated; one that gives others a right, or that another principal owns, is refused; an endpoint's owner stays the user":
      proc judged(dir: string, unelevated: bool): string =
        ## What `ensurePrivateDir` says in a process of this user.
        let outFile = work / "private.txt"
        removeFile(outFile)
        let (output, rc) = execCmdEx(
          quoteShell(winPeerExe) & (if unelevated: " unelevated" else: "") &
            " private-dir " & quoteShell(dir) & " " & quoteShell(outFile)
        )
        doAssert rc == 0, "winpeer private-dir: " & $rc & " " & output
        readFile(outFile)

      proc icacls(dir, what: string): bool =
        runCmdOk("icacls " & quoteShell(dir) & " " & what)

      const
        Admins = "*S-1-5-32-544"
        Users = "*S-1-5-32-545"
        LocalService = "*S-1-5-19"
      let old = work / "elevated-store"
      createDir(old)
      if not icacls(old, "/setowner " & Admins):
        # Only an elevated process can give a directory to Administrators.
        skip()
      else:
        # As v0.4 made it: a plain directory, its DACL inherited.
        check judged(old, unelevated = false) == "accepted"
        check judged(old, unelevated = true) == "accepted"
        # The entries a user profile's directories have.
        check icacls(
          old,
          "/inheritance:r /grant " & quoteShell(getEnv("USERNAME") & ":(OI)(CI)F") &
            " *S-1-5-18:(OI)(CI)F " & Admins & ":(OI)(CI)F *S-1-3-0:(OI)(CI)(IO)F " &
            "*S-1-3-4:(OI)(CI)F",
        )
        for unelevated in [false, true]:
          check judged(old, unelevated) == "accepted"
        # What others may not have: any right on it, or on what is made in it.
        for grant in ["(RX)", "(AD)", "(OI)(CI)(IO)(R)", "(CI)(IO)(RX)"]:
          checkpoint grant
          let dir = work / "shared-store"
          check ensurePrivateDir(dir).isOk
          check icacls(dir, "/grant " & Users & ":" & grant)
          for unelevated in [false, true]:
            check "accessible to group or other" in judged(dir, unelevated)
          check icacls(dir, "/remove:g " & Users)
          check judged(dir, unelevated = false) == "accepted"
          removeDir(dir)
        # The same rights through inheritance, as under `D:\` (2026-12-02's CI).
        let open = work / "open-parent"
        createDir(open)
        check icacls(open, "/grant " & Users & ":(OI)(CI)(M)")
        createDir(open / "copied")
        check "accessible to group or other" in
          judged(open / "copied", unelevated = false)
        # Another owner.
        check icacls(old, "/setowner " & LocalService)
        for unelevated in [false, true]:
          check "owned by another user" in judged(old, unelevated)

        # [G332] An endpoint's directory and socket: the owner is the Runtime's
        # user under any token, never Administrators.
        let ep = createEndpoint(epBase, Provider).expect("ep")
        defer:
          discard removeEndpoint(ep)
        check validateEndpoint(ep).isOk
        for path in [ep.path, ep.dir.path]:
          check icacls(path, "/setowner " & Admins)
          check validateEndpoint(ep).error.kind == eeInvalid
          check icacls(path, "/setowner " & quoteShell(getEnv("USERNAME")))
          check validateEndpoint(ep).isOk

    test "[IMPL-DECISION G741] a one-shot accept watch on an idle listener is not called again and again, and an accept event that came without a callback is not lost":
      var calls {.global.}: int
      let ep = createEndpoint(epBase, Provider).expect("ep")
      defer:
        discard removeEndpoint(ep)
      let fd = ep.listener
      check watchRegister(fd)
      defer:
        watchUnregister(fd)
      # As the accept loops of `remote/target` and `transport/tls/stream`: one
      # callback per wait, registered again after `accept` had nothing left.
      proc again(arg: pointer) {.gcsafe, raises: [].} =
        inc calls
        let lfd = cast[cint](cast[int](arg))
        watchRemoveAccept(lfd)
        while true:
          let c = sockAccept(lfd)
          if c < 0:
            break
          discard fdClose(c)
        discard watchAddAccept(lfd, again, arg)

      proc polled(ms: int) =
        chronos.waitFor chronos.sleepAsync(chronos.milliseconds(ms))

      proc connected(): cint =
        result = unixSocket()
        doAssert result >= 0 and setFlags(result) == 0
        let r = sockConnect(result, cstring(ep.path))
        doAssert r == 0 or r == -EINPROGRESS, $r

      let arg = cast[pointer](int(fd))
      check watchAddAccept(fd, again, arg)
      polled(100)
      calls = 0
      polled(300)
      check calls <= 1
      # A connection is still reported.
      calls = 0
      let one = connected()
      polled(300 * Slow)
      check calls >= 1
      discard fdClose(one)
      # Its event comes with no callback registered: the next registration
      # reports it.
      watchRemoveAccept(fd)
      let two = connected()
      polled(300 * Slow)
      calls = 0
      check watchAddAccept(fd, again, arg)
      polled(300 * Slow)
      check calls >= 1
      discard fdClose(two)

    test "[IMPL-DECISION G1464] a program that imports utf8codepage runs with UTF-8 as its code page, and both programs of this repository do":
      let probe =
        buildChild("tests/support/codepageprobe.nim", "codepageprobe", "codepageprobe")
      check execCmdEx(quoteShell(probe)).output.strip == "65001"
      for exe in [moduleHostProgram(), remoteProgram()]:
        let said = manifestOf(exe)
        checkpoint(exe & ": " & said)
        check "<activeCodePage" in said and ">UTF-8</activeCodePage>" in said
else:
  import unittest2

  suite "trn.windows: Windows local-transport profile (TRANSPORT §8.2.1; G329-G333)":
    test "[IMPL] unix-stream is POSIX on this platform: the Windows profile cases do not apply":
      skip()
