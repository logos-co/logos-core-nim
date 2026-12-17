## Child-process peer helper for `tests/test_windows_profile.nim` (TRANSPORT
## §8.2.1; DECISIONS G329-G333). Windows only; compiles as a no-op elsewhere.
##
## Roles (`paramStr(1)`):
##   host-inherit <listenerFd> <carrierFd> <ticketHex>
##   host-dup <carrierFd> <ticketHex>
##   third-dup <carrierFd>
##   hygiene <unlistedEventHandle> <listedHandle> <outFile>
##   check-handle-rights <runtimeHandle> <outFile>
##   creator-exit <sockPath> <carrierFd> <outFile>
##   raw-accept <listenerFd> <carrierFd> <outFile>
##   rogue-listener <sockPath> <carrierFd> <outFile>
##   sleep <ms>
##   private-dir <path> <outFile>
##   pair-rusher <dir> <stopFile>: connects to every socket file that appears in
##     <dir>, until <stopFile> exists; writes how many connections it made there
##   spawn-storm: many threads start children in one kill-on-close job, and the
##     process ends while they do, 400 ms after the first child started; with 3
##     when none started in 10 s
##   unelevated <role> <args...>: runs that role with this user's unelevated
##     token (Administrators deny-only, no administrative privileges), and ends
##     with its exit code

when defined(windows):
  import std/[atomics, monotimes, os, strutils, times, widestrs]
  import logos_sdk_common/base/hex
  import ../../src/logos_core/durable
  import ../../src/logos_core/transport/io/[endpoint, sock, winhandoff]
  import ./[trnowner, winproc]

  type
    StartupInfoW = object ## STARTUPINFOW
      cb: uint32
      reserved, desktop, title: pointer
      x, y, xSize, ySize, xChars, yChars, fill, flags: uint32
      showWindow, cbReserved2: uint16
      reserved2: pointer
      stdIn, stdOut, stdErr: uint

    ProcessInformation = object ## PROCESS_INFORMATION
      process, thread: uint
      pid, tid: uint32

  type ObjectBasicInformation = object
    attributes: uint32
    grantedAccess: uint32
    handleCount: uint32
    pointerCount: uint32
    pagedPoolCharge: uint32
    nonPagedPoolCharge: uint32
    reserved: array[3, uint32]
    nameInfoSize: uint32
    typeInfoSize: uint32
    securityDescriptorSize: uint32
    creationTime: int64

  proc getHandleInformation(
    h: uint, flags: ptr uint32
  ): cint {.importc: "GetHandleInformation", stdcall, dynlib: "kernel32".}

  proc ntQueryObject(
    handle: uint, infoClass: uint32, info: pointer, infoLen: uint32, retLen: ptr uint32
  ): int32 {.importc: "NtQueryObject", stdcall, dynlib: "ntdll".}

  proc parseU64(s: string): uint64 =
    uint64(parseBiggestUInt(s))

  proc writeExact(fd: cint, data: string): bool =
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

  proc writeFinal(fd: cint, data: string) =
    ## Writes final response and gracefully half-closes so Windows AF_UNIX
    ## delivers buffered bytes before process exit instead of resetting.
    discard writeExact(fd, data)
    discard shutdownWrite(fd)
    var b: byte
    let deadline = getMonoTime() + initDuration(milliseconds = 500)
    while getMonoTime() < deadline:
      let r = sockRecv(fd, addr b, 1)
      if r == 0 or (r < 0 and not wouldBlock(r)):
        break
      sleep(5)
    discard fdClose(fd)

  proc readExact(fd: cint, n: int, timeoutMs = 10_000): seq[byte] =
    result = newSeq[byte](n)
    var got = 0
    let deadline = getMonoTime() + initDuration(milliseconds = timeoutMs)
    while got < n:
      let r = sockRecv(fd, addr result[got], csize_t(n - got))
      if r > 0:
        got += int(r)
      elif r == 0:
        result.setLen(got)
        return
      elif wouldBlock(r):
        if getMonoTime() >= deadline:
          result.setLen(got)
          return
        sleep(2)
      else:
        result.setLen(got)
        return

  proc readLineNonblock(fd: cint, buf: var string): string =
    var tmp: array[256, char]
    while true:
      let nl = buf.find('\n')
      if nl >= 0:
        result = buf[0 ..< nl].strip(chars = {'\r', '\n'})
        buf = buf[nl + 1 ..^ 1]
        return
      let r = sockRecv(fd, addr tmp[0], csize_t(tmp.len))
      if r > 0:
        for i in 0 ..< int(r):
          buf.add(tmp[i])
      else:
        return ""

  proc serveLoop(listenerFd, carrierFd: cint): int =
    let o = newOwner()
    defer:
      o.stop()
    let t = o.issue()
    if not o.serve(1'u64, listenerFd):
      discard writeExact(carrierFd, "SERVE_ERR\n")
      return 3
    if not writeExact(carrierFd, "READY " & hex.toHex(t) & "\n"):
      return 4
    var rxBuf = ""
    let deadline = getMonoTime() + initDuration(seconds = 30)
    while getMonoTime() < deadline:
      discard o.pump(10)
      let line = readLineNonblock(carrierFd, rxBuf)
      if line == "PUB":
        o.publish(1'u64, "storage.upload_progress_event", progress(42'u64, "win"))
        discard writeExact(carrierFd, "PUB_OK\n")
      elif line == "TICKET_LIVE":
        discard writeExact(carrierFd, if o.live(t): "LIVE\n" else: "GONE\n")
      elif line == "STOP":
        writeFinal(carrierFd, "BYE\n")
        return 0
    0

  proc roleHostInherit(): int =
    let listenerFd = cint(parseU64(paramStr(2)))
    let carrierFd = cint(parseU64(paramStr(3)))
    discard setFlags(carrierFd)
    if adoptListener(listenerFd).isErr:
      writeFinal(carrierFd, "ADOPT_ERR\n")
      return 2
    serveLoop(listenerFd, carrierFd)

  proc roleHostDup(): int =
    let carrierFd = cint(parseU64(paramStr(2)))
    discard setFlags(carrierFd)
    let sz = int(winProtocolInfoSize())
    let raw = readExact(carrierFd, sz, 10_000)
    if raw.len != sz:
      writeFinal(carrierFd, "READ_ERR\n")
      return 2
    let adopted = adoptDuplicatedListener(raw)
    if adopted.isErr:
      # [TRN-0359] Never bind a replacement listener on handoff failure.
      writeFinal(carrierFd, "ADOPT_ERR\n")
      return 3
    serveLoop(adopted.get, carrierFd)

  proc roleThirdDup(): int =
    let carrierFd = cint(parseU64(paramStr(2)))
    discard setFlags(carrierFd)
    let sz = int(winProtocolInfoSize())
    let raw = readExact(carrierFd, sz, 10_000)
    if raw.len != sz:
      writeFinal(carrierFd, "READ_ERR\n")
      return 2
    let adopted = adoptDuplicatedListener(raw)
    if adopted.isOk:
      discard fdClose(adopted.get)
      writeFinal(carrierFd, "UNEXPECTED_OK\n")
      return 4
    writeFinal(carrierFd, "REJECTED\n")
    0

  proc roleHygiene(): int =
    let unlisted = uint(parseU64(paramStr(2)))
    let listed = cint(parseU64(paramStr(3)))
    let outFile = paramStr(4)
    var fl: uint32 = 0
    let unlistedPresent = getHandleInformation(unlisted, addr fl) != 0
    let listedPresent = fdOpen(listed) == 0
    writeFile(
      outFile,
      "unlisted=" & (if unlistedPresent: "present" else: "absent") & " listed=" &
        (if listedPresent: "present" else: "absent") & "\n",
    )
    0

  proc roleCheckHandleRights(): int =
    let rh = uint(parseU64(paramStr(2)))
    let outFile = paramStr(3)
    var info: ObjectBasicInformation
    var retLen: uint32 = 0
    let status = ntQueryObject(rh, 0'u32, addr info, uint32(sizeof(info)), addr retLen)
    if status != 0:
      writeFile(outFile, "err=0x" & toHex(status, 8) & "\n")
      return 2
    writeFile(outFile, "access=0x" & toHex(info.grantedAccess, 8) & "\n")
    0

  proc acceptAndCountBytes(listenerFd, carrierFd: cint, outFile: string): int =
    discard setFlags(listenerFd)
    discard setFlags(carrierFd)
    discard writeExact(carrierFd, "READY\n")
    var afd: cint = -1
    let acceptDeadline = getMonoTime() + initDuration(seconds = 10)
    while getMonoTime() < acceptDeadline:
      afd = sockAccept(listenerFd)
      if afd >= 0:
        break
      sleep(5)
    if afd < 0:
      writeFile(outFile, "accept=timeout\n")
      return 2
    var total = 0
    var buf: array[512, byte]
    let readDeadline = getMonoTime() + initDuration(milliseconds = 500)
    while getMonoTime() < readDeadline:
      let r = sockRecv(afd, addr buf[0], csize_t(buf.len))
      if r > 0:
        total += int(r)
      elif r == 0:
        break
      elif wouldBlock(r):
        sleep(5)
      else:
        break
    discard fdClose(afd)
    writeFile(outFile, "bytes=" & $total & "\n")
    0

  proc roleRawAccept(): int =
    let listenerFd = cint(parseU64(paramStr(2)))
    let carrierFd = cint(parseU64(paramStr(3)))
    let outFile = paramStr(4)
    let rc = acceptAndCountBytes(listenerFd, carrierFd, outFile)
    discard fdClose(listenerFd)
    rc

  proc roleCreatorExit(): int =
    let sockPath = paramStr(2)
    let carrierFd = cint(parseU64(paramStr(3)))
    let outFile = paramStr(4)
    discard setFlags(carrierFd)
    let lfd = unixSocket()
    if lfd < 0 or sockBind(lfd, cstring(sockPath)) < 0 or sockListen(lfd, 8) < 0:
      discard writeExact(carrierFd, "BIND_ERR\n")
      return 2
    # Hand the listener to a raw-accept grandchild via handle list, then exit immediately
    let selfExe = getAppFilename()
    let cmdline =
      quoteShell(selfExe) & " raw-accept " & $uint64(lfd) & " " & $uint64(carrierFd) &
      " " & quoteShell(outFile)
    let spawned = spawnWith(selfExe, cmdline, [uint64(lfd), uint64(carrierFd)])
    discard fdClose(lfd)
    if spawned.isErr:
      discard writeExact(carrierFd, "SPAWN_ERR\n")
      return 3
    var p = spawned.get
    closeProcess(p)
    # Exit now while the grandchild stays alive holding the listener!
    0

  proc roleRogueListener(): int =
    let sockPath = paramStr(2)
    let carrierFd = cint(parseU64(paramStr(3)))
    let outFile = paramStr(4)
    let lfd = unixSocket()
    if lfd < 0 or sockBind(lfd, cstring(sockPath)) < 0 or sockListen(lfd, 8) < 0:
      discard writeExact(carrierFd, "BIND_ERR\n")
      return 2
    let rc = acceptAndCountBytes(lfd, carrierFd, outFile)
    discard fdClose(lfd)
    rc

  proc rolePrivateDir(): int =
    let r = ensurePrivateDir(paramStr(2))
    writeFile(paramStr(3), (if r.isOk: "accepted" else: r.error))
    0

  proc currentProcess(): uint {.
    importc: "GetCurrentProcess", stdcall, dynlib: "kernel32"
  .}

  proc rolePairRusher(): int =
    let dir = paramStr(2)
    let stopFile = paramStr(3)
    var made = 0
    var held: seq[cint]
    while not fileExists(stopFile):
      for path in walkFiles(dir / "*.s"):
        let fd = unixSocket()
        if fd < 0:
          break
        # A connection that waits for the accept counts too: it is in the queue.
        let r = sockConnect(fd, cstring(path))
        if r == 0 or r == -EINPROGRESS:
          held.add(fd)
        else:
          discard fdClose(fd)
    for fd in held:
      if connectResult(fd) == 0:
        inc made
      discard fdClose(fd)
    writeFile(stopFile & ".made", $made)
    0

  proc terminateProcess(
    h: uint, code: uint32
  ): cint {.importc: "TerminateProcess", stdcall, dynlib: "kernel32".}

  var stormJob: WinJob
  var stormStarted: Atomic[int]

  proc storm(x: int) {.thread.} =
    {.cast(gcsafe).}:
      let exe = getAppFilename()
      while true:
        let child = spawnProcessEx(
          exe,
          quoteShellCommand([exe, "sleep", "20000"]),
          [],
          inheritEnv = true,
          [],
          job = stormJob,
        )
        if child.isOk:
          stormStarted.atomicInc()

  proc roleSpawnStorm(): int =
    stormJob = createKillOnCloseJob().valueOr:
      return 1
    var threads: array[12, Thread[int]]
    for i in 0 ..< threads.len:
      createThread(threads[i], storm, i)
    # A storm that started no child would show nothing: it ends with 3 then.
    let until = getMonoTime() + initDuration(seconds = 10)
    while stormStarted.load == 0 and getMonoTime() < until:
      sleep(5)
    if stormStarted.load == 0:
      discard terminateProcess(currentProcess(), 3)
    sleep(400)
    discard terminateProcess(currentProcess(), 0)
    0

  proc openProcessToken(
    p: uint, access: uint32, tok: ptr uint
  ): cint {.importc: "OpenProcessToken", stdcall, dynlib: "advapi32".}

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

  proc setTokenInformation(
    tok: uint, class: uint32, info: pointer, size: uint32
  ): cint {.importc: "SetTokenInformation", stdcall, dynlib: "advapi32".}

  proc sddlToDescriptor(
    sddl: cstring, revision: uint32, sd: ptr pointer, size: ptr uint32
  ): cint {.
    importc: "ConvertStringSecurityDescriptorToSecurityDescriptorA",
    stdcall,
    dynlib: "advapi32"
  .}

  proc getDescriptorDacl(
    sd: pointer, present: ptr cint, dacl: ptr pointer, defaulted: ptr cint
  ): cint {.importc: "GetSecurityDescriptorDacl", stdcall, dynlib: "advapi32".}

  proc createProcessAsUserW(
    tok: uint,
    app, cmdline: WideCString,
    procAttr, threadAttr: pointer,
    inherit: cint,
    flags: uint32,
    env: pointer,
    dir: WideCString,
    si: ptr StartupInfoW,
    pi: ptr ProcessInformation,
  ): cint {.importc: "CreateProcessAsUserW", stdcall, dynlib: "advapi32".}

  proc roleUnelevated(): int =
    const LuaToken = 0x4'u32
    var tok, restricted: uint
    # TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT
    if openProcessToken(currentProcess(), 0x8B'u32, addr tok) == 0:
      return 90
    if createRestrictedToken(tok, LuaToken, 0, nil, 0, nil, 0, nil, addr restricted) == 0:
      return 91
    # An elevated token's default DACL names Administrators, which the new token
    # has for denials only: the process could not open its own objects.
    var sid: array[256, char]
    var sd, dacl: pointer
    var present, defaulted: cint
    if winSelfSidRaw(addr sid[0], cint(sid.len)) <= 0 or
        sddlToDescriptor(
          cstring("D:(A;;GA;;;" & $cast[cstring](addr sid[0]) & ")(A;;GA;;;SY)"),
          1,
          addr sd,
          nil,
        ) == 0 or getDescriptorDacl(sd, addr present, addr dacl, addr defaulted) == 0 or
        setTokenInformation(restricted, 6, addr dacl, uint32(sizeof(dacl))) == 0:
      return 94 # TokenDefaultDacl
    var args: seq[string]
    for i in 2 .. paramCount():
      args.add(paramStr(i))
    let cmdline = quoteShell(getAppFilename()) & " " & quoteShellCommand(args)
    var si: StartupInfoW
    si.cb = uint32(sizeof(si))
    var pi: ProcessInformation
    if createProcessAsUserW(
      restricted,
      newWideCString(getAppFilename()),
      newWideCString(cmdline),
      nil,
      nil,
      0,
      0x08000000'u32, # CREATE_NO_WINDOW
      nil,
      nil,
      addr si,
      addr pi,
    ) == 0:
      return 92
    var code: uint32 = 93
    discard winWaitProcess(pi.process, 30_000, addr code)
    if code > 0xFFFF'u32:
      stdout.writeLine("ended with 0x" & toHex(code))
      return 95
    int(code)

  proc main() =
    if paramCount() < 1:
      quit(1)
    let role = paramStr(1)
    let rc =
      case role
      of "host-inherit":
        roleHostInherit()
      of "host-dup":
        roleHostDup()
      of "third-dup":
        roleThirdDup()
      of "hygiene":
        roleHygiene()
      of "check-handle-rights":
        roleCheckHandleRights()
      of "raw-accept":
        roleRawAccept()
      of "creator-exit":
        roleCreatorExit()
      of "rogue-listener":
        roleRogueListener()
      of "sleep":
        sleep(parseInt(paramStr(2)))
        0
      of "private-dir":
        rolePrivateDir()
      of "pair-rusher":
        rolePairRusher()
      of "spawn-storm":
        roleSpawnStorm()
      of "unelevated":
        roleUnelevated()
      else:
        2
    quit(rc)

  main()
