## TRANSPORT §8.2.1 l.1159-1161; DECISIONS G331, G108: Windows listener transfer,
## restricted handle inheritance, Job Object containment, and Q12 carrier pair.
##
## - At launch: `spawnProcessEx` passes ONLY the explicitly listed handles
##   via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (never inherit-all; TRN-0357,
##   TRN-0358), and creates the child in its `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
##   Job Object (G750).
## - Runtime identity handle: `duplicateRuntimeHandle` creates a handle carrying
##   ONLY `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` (`0x00101000`, TRN-0364).
## - To a running host: `duplicateListenerForHost` calls `WSADuplicateSocketW`
##   targeted at a live, independently held process handle; `adoptDuplicatedListener`
##   reconstructs and validates the listening AF_UNIX socket via `adoptListener`
##   and never binds a replacement. No product code calls them: every listener
##   goes at launch (G331).
## - Carrier pair (G108(a) / Q12): `createCarrierPair` builds a connected AF_UNIX
##   pair in a protected per-instance directory and deletes the path immediately.

{.push raises: [], gcsafe.}

import results
import ./[endpoint, sock]

export results

type
  WinSpawnedProcess* = object
    procHandle*: uint64
    threadHandle*: uint64
    pid*: uint32

  WinJob* = object
    handle*: uint64

when defined(windows):
  import std/locks

  var winAcDaclLock: Lock
  initLock(winAcDaclLock)

  proc createCarrierPair*(protectedDir: string): Result[array[2, cint], string] =
    ## [DECISIONS G108, G331; Q12] Creates a connected AF_UNIX stream pair inside
    ## `protectedDir` and unlinks the temporary socket path immediately.
    if not unixStreamSupported():
      return err("unix-stream is not supported on this Windows build (§8.2.1)")
    var fds: array[2, cint] = [-1'i32, -1'i32]
    let r = winSocketPair(cstring(protectedDir), addr fds)
    if r < 0:
      return err("carrier socket pair failed: " & errText(r))
    ok(fds)

  proc createKillOnCloseJob*(): Result[WinJob, string] =
    ## Creates a Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    var h: uint
    let r = winCreateJob(addr h)
    if r < 0:
      return err("CreateJobObject failed: " & errText(r))
    ok(WinJob(handle: uint64(h)))

  proc createSandboxJob*(
      maxProcesses: uint16,
      maxMemoryBytes: uint64,
      maxCpuSeconds: uint64,
      allowSpawn: bool,
  ): Result[WinJob, string] =
    ## [Track B Phase 4] Extended Job Object with ActiveProcessLimit,
    ## JobMemoryLimit, PerJobUserTimeLimit, and UI restrictions.
    var h: uint
    let r = winCreateSandboxJob(
      maxProcesses,
      maxMemoryBytes,
      maxCpuSeconds,
      (if allowSpawn: 1'i32 else: 0'i32),
      addr h,
    )
    if r < 0:
      return err("CreateJobObject(sandbox) failed: " & errText(r))
    ok(WinJob(handle: uint64(h)))

  proc createAppContainer*(profileName: string): Result[string, string] =
    var buf: array[256, char]
    let r = winAcCreate(cstring(profileName), addr buf[0], cint(buf.len))
    if r < 0:
      return err("CreateAppContainerProfile failed: " & errText(r))
    ok($cast[cstring](addr buf[0]))

  proc deleteAppContainer*(profileName: string) =
    discard winAcDelete(cstring(profileName))

  proc grantAppContainerPath*(sid, path: string, mode: cint): Result[void, string] =
    ## [Track B; Fix 7] Serialized across concurrent spawns/cleanups to avoid
    ## lost updates in NTFS DACL read-modify-write.
    var r: cint
    withLock winAcDaclLock:
      r = winAcGrantPath(cstring(sid), cstring(path), mode)
    if r < 0:
      return err("AppContainer ACL grant failed for " & path & ": " & errText(r))
    ok()

  proc revokeAppContainerPath*(sid, path: string) =
    withLock winAcDaclLock:
      discard winAcRevokePath(cstring(sid), cstring(path))

  proc spawnSandboxProcessEx*(
      exe, cmdline: string,
      env: openArray[string],
      handles: openArray[uint64],
      job: WinJob,
      acSid: string,
      allowNetOutbound, allowNetListen, allowSpawn: bool,
      extraFlags = 0'u32,
  ): Result[WinSpawnedProcess, string] =
    if not unixStreamSupported():
      return err("unix-stream is not supported on this Windows build (§8.2.1)")
    var list: seq[uint]
    for h in handles:
      if h != 0'u64:
        list.add(uint(h))
    let ptrList =
      if list.len > 0:
        addr list[0]
      else:
        nil
    var envPtrs = newSeq[cstring](env.len)
    for i in 0 ..< env.len:
      envPtrs[i] = cstring(env[i])
    let envArr =
      if env.len > 0:
        cast[cstringArray](addr envPtrs[0])
      else:
        nil
    var ph, th: uint
    var pid: uint32
    let r = winSpawnSandbox(
      cstring(exe),
      cstring(cmdline),
      envArr,
      cint(env.len),
      nil,
      ptrList,
      cint(list.len),
      uint(job.handle),
      1'i32,
      0,
      0,
      0,
      extraFlags,
      cstring(acSid),
      (if allowNetOutbound: 1'i32 else: 0'i32),
      (if allowNetListen: 1'i32 else: 0'i32),
      (if allowSpawn: 1'i32 else: 0'i32),
      addr ph,
      addr th,
      addr pid,
    )
    if r < 0:
      return err("CreateProcessW(AppContainer) failed: " & errText(r))
    ok(WinSpawnedProcess(procHandle: uint64(ph), threadHandle: uint64(th), pid: pid))

  proc terminateJob*(j: WinJob, exitCode = 1'u32): Result[void, string] =
    if j.handle == 0'u64:
      return err("invalid job handle")
    let r = winTerminateJob(uint(j.handle), exitCode)
    if r < 0:
      return err("TerminateJobObject failed: " & errText(r))
    ok()

  proc jobActiveCount*(j: WinJob): Result[uint32, string] =
    if j.handle == 0'u64:
      return err("invalid job handle")
    var cnt: uint32
    let r = winJobActiveCount(uint(j.handle), addr cnt)
    if r < 0:
      return err("QueryInformationJobObject failed: " & errText(r))
    ok(cnt)

  proc closeJob*(j: var WinJob) =
    if j.handle != 0'u64:
      discard winCloseHandle(uint(j.handle))
      j.handle = 0'u64

  proc clearInherit*(h: uint64) =
    if h != 0'u64:
      discard winSetInherit(uint(h), 0'i32)

  proc duplicateRuntimeHandle*(
      srcProc = 0'u64, dstProc = 0'u64, inherit = false
  ): Result[uint64, string] =
    ## [SPEC TRANSPORT §8.2.1; TRN-0364] Duplicates a process handle carrying
    ## ONLY `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` (`0x00101000`).
    var h: uint
    let r = winDupRuntimeHandle(
      uint(srcProc), uint(dstProc), if inherit: 1'i32 else: 0'i32, addr h
    )
    if r < 0:
      return err("DuplicateHandle failed: " & errText(r))
    ok(uint64(h))

  proc spawnProcessEx*(
      exe, cmdline: string,
      env: openArray[string],
      inheritEnv: bool,
      handles: openArray[uint64],
      job = WinJob(),
      workdir = "",
      useStdHandles = true,
      stdinH = 0'u64,
      stdoutH = 0'u64,
      stderrH = 0'u64,
      extraFlags = 0'u32,
  ): Result[WinSpawnedProcess, string] =
    ## [SPEC TRANSPORT §8.2.1; TRN-0357, TRN-0358; G331] Spawns `exe` with
    ## `cmdline`, optional explicit environment (`inheritEnv = false`), optional
    ## working directory, optional standard handles, optional Job Object, and
    ## restricted `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
    if not unixStreamSupported():
      return err("unix-stream is not supported on this Windows build (§8.2.1)")
    var list: seq[uint]
    for h in handles:
      if h != 0'u64:
        list.add(uint(h))
    let ptrList =
      if list.len > 0:
        addr list[0]
      else:
        nil
    var envPtrs: seq[cstring]
    var nenv: cint
    var envArr: cstringArray = nil
    if inheritEnv:
      nenv = -1
    else:
      nenv = cint(env.len)
      if env.len > 0:
        envPtrs = newSeq[cstring](env.len)
        for i in 0 ..< env.len:
          envPtrs[i] = cstring(env[i])
        envArr = cast[cstringArray](addr envPtrs[0])
    var ph, th: uint
    var pid: uint32
    let r = winSpawnEx(
      cstring(exe),
      cstring(cmdline),
      envArr,
      nenv,
      (if workdir.len > 0: cstring(workdir) else: nil),
      ptrList,
      cint(list.len),
      uint(job.handle),
      (if useStdHandles: 1'i32 else: 0'i32),
      uint(stdinH),
      uint(stdoutH),
      uint(stderrH),
      extraFlags,
      addr ph,
      addr th,
      addr pid,
    )
    if r < 0:
      return err("CreateProcessW failed: " & errText(r))
    ok(WinSpawnedProcess(procHandle: uint64(ph), threadHandle: uint64(th), pid: pid))

  proc waitProcess*(
      p: WinSpawnedProcess, timeoutMs = 15_000'u32
  ): Result[uint32, string] =
    var code: uint32
    let r = winWaitProcess(uint(p.procHandle), timeoutMs, addr code)
    if r < 0:
      return err("wait failed: " & errText(r))
    ok(code)

  proc closeProcess*(p: var WinSpawnedProcess) =
    if p.threadHandle != 0'u64:
      discard winCloseHandle(uint(p.threadHandle))
      p.threadHandle = 0'u64
    if p.procHandle != 0'u64:
      discard winCloseHandle(uint(p.procHandle))
      p.procHandle = 0'u64

  proc duplicateSocketForHost*(
      sockFd: cint, targetProcHandle: uint64
  ): Result[seq[byte], string] =
    ## [SPEC TRANSPORT §8.2.1; TRN-0357, TRN-0358; G331, G1311] Produces a
    ## target-specific `WSAPROTOCOL_INFOW` record for `sockFd` (connected or
    ## listening AF_UNIX stream socket) bound to the live process identified by
    ## `targetProcHandle`. Fails if the target handle is invalid or has ended.
    if not unixStreamSupported():
      return err("unix-stream is not supported on this Windows build (§8.2.1)")
    let sz = int(winProtocolInfoSize())
    if sz <= 0:
      return err("invalid WSAPROTOCOL_INFOW size")
    var buf = newSeq[byte](sz)
    let r =
      winDuplicateSocketForHandle(sockFd, uint(targetProcHandle), addr buf[0], cint(sz))
    if r < 0:
      return err("WSADuplicateSocketW failed: " & errText(r))
    buf.setLen(int(r))
    ok(buf)

  proc duplicateListenerForHost*(
      listenerFd: cint, targetProcHandle: uint64
  ): Result[seq[byte], string] =
    ## [SPEC TRANSPORT §8.2.1; TRN-0357, TRN-0358; G331] Produces a target-specific
    ## `WSAPROTOCOL_INFOW` record for `listenerFd` bound to the live process
    ## identified by `targetProcHandle`. Fails if the target handle is invalid
    ## or the target process has ended.
    duplicateSocketForHost(listenerFd, targetProcHandle)

  proc adoptDuplicatedCarrier*(protoInfo: openArray[byte]): Result[cint, string] =
    ## [DECISIONS G1311; TRN-0358] Reconstructs a duplicated connected AF_UNIX
    ## stream carrier socket from `protoInfo`, verifies it is a non-listening
    ## AF_UNIX SOCK_STREAM socket, and ensures it is non-blocking.
    if not unixStreamSupported():
      return err("unix-stream is not supported on this Windows build (§8.2.1)")
    if protoInfo.len == 0:
      return err("empty WSAPROTOCOL_INFOW")
    let fd = winAdoptDuplicatedSocket(unsafeAddr protoInfo[0], cint(protoInfo.len))
    if fd < 0:
      return err("WSASocketW(FROM_PROTOCOL_INFO) failed: " & errText(fd))
    var typ, domain, listening: cint
    if sockInfo(fd, addr typ, addr domain, addr listening) != 0 or typ != sock.SockStream or
        domain != sock.AfUnix or listening != 0:
      discard fdClose(fd)
      return err("duplicated socket is not a connected AF_UNIX stream socket")
    if setNonblock(fd) < 0:
      discard fdClose(fd)
      return err("duplicated carrier cannot be made non-blocking")
    ok(fd)

  proc adoptDuplicatedListener*(protoInfo: openArray[byte]): Result[cint, string] =
    ## [SPEC TRANSPORT §8.2.1; TRN-0357..TRN-0359; G331] Reconstructs a
    ## duplicated listening AF_UNIX socket from `protoInfo` and validates it
    ## via `adoptListener`. Never binds a replacement on failure.
    if not unixStreamSupported():
      return err("unix-stream is not supported on this Windows build (§8.2.1)")
    if protoInfo.len == 0:
      return err("empty WSAPROTOCOL_INFOW")
    let fd = winAdoptDuplicatedSocket(unsafeAddr protoInfo[0], cint(protoInfo.len))
    if fd < 0:
      return err("WSASocketW(FROM_PROTOCOL_INFO) failed: " & errText(fd))
    let adopted = adoptListener(fd)
    if adopted.isErr:
      discard fdClose(fd)
      return err(adopted.error.msg)
    ok(fd)

  proc childConsoleFlags*(): uint32 =
    ## [DECISIONS G746] `extraFlags` for a child of the Runtime. A Runtime that
    ## writes to a console keeps the child on it, so its output shows there, in a
    ## process group of its own; else the child has a console of its own without
    ## a window. The child calls `ignoreConsoleSignals`.
    winChildConsoleFlags()

  proc ignoreConsoleSignals*(): Result[void, string] =
    ## [DECISIONS G746] Ctrl+C and Ctrl+Break on the Runtime's console are the
    ## Runtime's, as a process group of its own gives on POSIX.
    let r = winIgnoreConsoleSignals()
    if r < 0:
      return err("cannot ignore the console's signals: " & errText(r))
    ok()

  proc disableBackupPrivileges*(): Result[void, string] =
    ## [DECISIONS G332] Disables `SeBackupPrivilege` and `SeRestorePrivilege` on
    ## the current process token so filesystem DACLs are never bypassed.
    let r = winDisableBackupPrivileges()
    if r < 0:
      return err("cannot adjust token privileges: " & errText(r))
    ok()

else:
  proc createCarrierPair*(protectedDir: string): Result[array[2, cint], string] =
    err("winhandoff is Windows only")

  proc duplicateRuntimeHandle*(
      srcProc = 0'u64, dstProc = 0'u64, inherit = false
  ): Result[uint64, string] =
    err("winhandoff is Windows only")

  proc duplicateSocketForHost*(
      sockFd: cint, targetProcHandle: uint64
  ): Result[seq[byte], string] =
    err("winhandoff is Windows only")

  proc duplicateListenerForHost*(
      listenerFd: cint, targetProcHandle: uint64
  ): Result[seq[byte], string] =
    err("winhandoff is Windows only")

  proc adoptDuplicatedCarrier*(protoInfo: openArray[byte]): Result[cint, string] =
    err("winhandoff is Windows only")

  proc adoptDuplicatedListener*(protoInfo: openArray[byte]): Result[cint, string] =
    err("winhandoff is Windows only")
