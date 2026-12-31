## TRANSPORT §8.2, §8.2.1: the system calls of `logos.local.unix-stream`, bound
## from `sock.c` (POSIX) or `sock_win.c` (Windows, DECISIONS G329-G333) so that
## socket and filesystem structures have the platform's exact layout. Every call
## returns a non-negative result or a negated errno.
##
## `unixStream` is true on every platform that compiles the unix-stream code;
## `unixStreamSupported()` checks at runtime whether this OS build has the
## profile: on POSIX, whether `sock.c` can read a listener's listening state
## (false on the Apple systems other than macOS, iOS among them; DECISIONS
## G904); on Windows, G333's OS + `afunix.sys` allowlist.

{.push raises: [], gcsafe.}

when defined(windows):
  import std/[atomics, os]
import results
import ../../orconly
import ./winbuild

export results, winbuild

const unixStream* = true ## Whether this platform compiles the unix-stream profile.

type
  StatInfo* = object ## `struct stat`'s identity, type and owner (POSIX)
    dev*, ino*: uint64
    mode*, uid*: uint32

  OsError* = distinct cint ## a positive errno value

  TcpOption* = enum
    ## [IMPL; G1353] What `tcpSet` sets on a TCP socket, named as Linux names
    ## it; `sock.c` and `sock_win.c` go by the position. Times are in
    ## milliseconds.
    tcKeepAlive = "SO_KEEPALIVE" ## 1: probe a silent peer
    tcKeepIdle = "TCP_KEEPIDLE" ## the silence before the first probe
    tcKeepInterval = "TCP_KEEPINTVL" ## between probes
    tcKeepCount = "TCP_KEEPCNT" ## probes without an answer that end it
    tcUserTimeout = "TCP_USER_TIMEOUT"
      ## how long sent data may stay unacknowledged; macOS and iOS
      ## `TCP_RXT_CONNDROPTIME`, Windows `TCP_MAXRT`

func `==`*(a, b: OsError): bool {.borrow.}

when defined(posix):
  {.compile: "sock.c".}

  proc sunPathMax*(): cint {.importc: "lcn_sun_path_max", cdecl.}
  proc setFlags*(fd: cint): cint {.importc: "lcn_set_flags", cdecl.}
  proc unixSocket*(): cint {.importc: "lcn_unix_socket", cdecl.}
  proc sockBind*(fd: cint, path: cstring): cint {.importc: "lcn_bind", cdecl.}
  proc sockListen*(fd, backlog: cint): cint {.importc: "lcn_listen", cdecl.}
  proc sockConnect*(fd: cint, path: cstring): cint {.importc: "lcn_connect", cdecl.}
  proc connectResult*(fd: cint): cint {.importc: "lcn_connect_result", cdecl.}
  proc tcpSetRaw(fd, which, value: cint): cint {.importc: "lcn_tcp_set", cdecl.}
  proc sockAccept*(fd: cint): cint {.importc: "lcn_accept", cdecl.}
  proc sockSend*(fd: cint, p: pointer, n: csize_t): clong {.importc: "lcn_send", cdecl.}
  proc sockRecv*(fd: cint, p: pointer, n: csize_t): clong {.importc: "lcn_recv", cdecl.}
  proc sockSendWithFd*(
    fd: cint, p: pointer, n: csize_t, passFd: cint
  ): clong {.importc: "lcn_send_with_fd", cdecl.}

  proc sockRecvWithFds*(
    fd: cint,
    p: pointer,
    n: csize_t,
    fdsOut: ptr cint,
    maxFds: cint,
    nfdsOut: ptr cint,
    ctruncOut: ptr cint,
  ): clong {.importc: "lcn_recv_with_fds", cdecl.}

  proc shutdownWrite*(fd: cint): cint {.importc: "lcn_shutdown_write", cdecl.}
  proc fdClose*(fd: cint): cint {.importc: "lcn_close", cdecl.}
  proc dupFd*(fd: cint): cint {.importc: "lcn_dup_cloexec", cdecl.}
    ## A close-on-exec copy of `fd`, or a negated errno.

  proc peerCredRaw*(
    fd: cint, uid, gid: ptr uint32, pid: ptr int32
  ): cint {.importc: "lcn_peercred", cdecl.}

  proc sockInfo*(
    fd: cint, typ, domain, listening: ptr cint
  ): cint {.importc: "lcn_sock_info", cdecl.}

  proc sockNameRaw(
    fd: cint, buf: ptr char, cap: cint
  ): cint {.importc: "lcn_sock_name", cdecl.}

  proc setNonblock*(fd: cint): cint {.importc: "lcn_set_nonblock", cdecl.}
  proc isNonblock*(fd: cint): cint {.importc: "lcn_is_nonblock", cdecl.}
  proc fdOpen*(fd: cint): cint {.importc: "lcn_fd_open", cdecl.}
  proc geteuid*(): uint32 {.importc: "lcn_geteuid", cdecl.}
  proc openDir*(dfd: cint, path: cstring): cint {.importc: "lcn_open_dir", cdecl.}
  proc mkdirAt*(
    dfd: cint, name: cstring, mode: cint
  ): cint {.importc: "lcn_mkdirat", cdecl.}

  proc fchmodFd*(fd, mode: cint): cint {.importc: "lcn_fchmod", cdecl.}
  proc fchmodAt*(
    dfd: cint, name: cstring, mode: cint
  ): cint {.importc: "lcn_fchmodat", cdecl.}

  proc fstatFd*(fd: cint, st: ptr StatInfo): cint {.importc: "lcn_fstat", cdecl.}
  proc lstatPath*(path: cstring, st: ptr StatInfo): cint {.importc: "lcn_lstat", cdecl.}
  proc fstatAt*(
    dfd: cint, name: cstring, st: ptr StatInfo
  ): cint {.importc: "lcn_fstatat", cdecl.}

  proc unlinkAt*(
    dfd: cint, name: cstring, dir: cint
  ): cint {.importc: "lcn_unlinkat", cdecl.}

  proc socketPair*(fds: ptr array[2, cint]): cint {.importc: "lcn_socketpair", cdecl.}

  proc cEagain(): cint {.importc: "lcn_c_eagain", cdecl.}
  proc cEwouldblock(): cint {.importc: "lcn_c_ewouldblock", cdecl.}
  proc cEinprogress(): cint {.importc: "lcn_c_einprogress", cdecl.}
  proc cEaddrinuse(): cint {.importc: "lcn_c_eaddrinuse", cdecl.}
  proc cEexist(): cint {.importc: "lcn_c_eexist", cdecl.}
  proc cEnoent(): cint {.importc: "lcn_c_enoent", cdecl.}
  proc cEnametoolong(): cint {.importc: "lcn_c_enametoolong", cdecl.}
  proc cSockStream(): cint {.importc: "lcn_c_sock_stream", cdecl.}
  proc cAfUnix(): cint {.importc: "lcn_c_af_unix", cdecl.}
  proc cIfmt(): cint {.importc: "lcn_c_s_ifmt", cdecl.}
  proc cIfsock(): cint {.importc: "lcn_c_s_ifsock", cdecl.}
  proc cIfdir(): cint {.importc: "lcn_c_s_ifdir", cdecl.}
  proc cIflnk(): cint {.importc: "lcn_c_s_iflnk", cdecl.}

  let
    EAGAIN* = cEagain()
    EWOULDBLOCK* = cEwouldblock()
    EINPROGRESS* = cEinprogress()
    EADDRINUSE* = cEaddrinuse()
    EEXIST* = cEexist()
    ENOENT* = cEnoent()
    ENAMETOOLONG* = cEnametoolong()
    SockStream* = cSockStream()
    AfUnix* = cAfUnix()
    SIfmt = uint32(cIfmt())
    SIfsock = uint32(cIfsock())
    SIfdir = uint32(cIfdir())
    SIflnk = uint32(cIflnk())

  proc isSocket*(s: StatInfo): bool =
    (s.mode and SIfmt) == SIfsock

  proc isDir*(s: StatInfo): bool =
    (s.mode and SIfmt) == SIfdir

  proc isLink*(s: StatInfo): bool =
    (s.mode and SIfmt) == SIflnk

  func perm*(s: StatInfo): uint32 =
    s.mode and 0o7777'u32

  proc unixStreamProfile(): cint {.importc: "lcn_unix_stream_profile", cdecl.}

  proc unixStreamSupported*(): bool =
    ## [SPEC TRANSPORT §8.2 l.1106; DECISIONS G904] Whether `lcn_sock_info`
    ## reads a listener's listening state here, which the profile's validation
    ## needs. `sock.c` answers, from the branches of `lcn_sock_info` itself.
    unixStreamProfile() != 0

  const unixStreamAbsent* = "TRANSPORT §8.2, l.1106"
    ## Where the specification puts a POSIX system without the profile: a
    ## listening state that cannot be read (DECISIONS G904).
elif defined(windows):
  const winHeader = currentSourcePath().parentDir() / "sock_win.h"

  {.compile: "sock_win.c".}
  {.passl: "-lws2_32 -ladvapi32 -lversion".}

  type WinFileInfo* {.importc: "lcn_win_file_info_t", header: winHeader, bycopy.} = object
    vol_serial*: uint64
    file_id*: array[16, byte]
    attrs*: uint32
    reparse_tag*: uint32
    is_dir*: cint
    is_reparse*: cint
    is_af_unix*: cint
    is_owner_self*: cint
    dacl_protected_self_only*: cint

  proc sunPathMax*(): cint {.importc: "lcn_win_sun_path_max", header: winHeader.}
  proc setFlags*(fd: cint): cint {.importc: "lcn_win_set_flags", header: winHeader.}
  proc unixSocket*(): cint {.importc: "lcn_win_unix_socket", header: winHeader.}
  proc sockBind*(
    fd: cint, path: cstring
  ): cint {.importc: "lcn_win_bind", header: winHeader.}

  proc sockListen*(
    fd, backlog: cint
  ): cint {.importc: "lcn_win_listen", header: winHeader.}

  proc sockConnect*(
    fd: cint, path: cstring
  ): cint {.importc: "lcn_win_connect", header: winHeader.}

  proc connectResult*(
    fd: cint
  ): cint {.importc: "lcn_win_connect_result", header: winHeader.}

  proc sockAccept*(fd: cint): cint {.importc: "lcn_win_accept", header: winHeader.}
  proc sockSend*(
    fd: cint, p: pointer, n: csize_t
  ): clong {.importc: "lcn_win_send", header: winHeader.}

  proc sockRecv*(
    fd: cint, p: pointer, n: csize_t
  ): clong {.importc: "lcn_win_recv", header: winHeader.}

  proc shutdownWrite*(
    fd: cint
  ): cint {.importc: "lcn_win_shutdown_write", header: winHeader.}

  proc shutdownBoth*(
    fd: cint
  ): cint {.importc: "lcn_win_shutdown_both", header: winHeader.}

  proc fdClose*(fd: cint): cint {.importc: "lcn_win_close", header: winHeader.}
  proc dupFd*(fd: cint): cint {.importc: "lcn_win_dup_socket", header: winHeader.}
  proc sockInfo*(
    fd: cint, typ, domain, listening: ptr cint
  ): cint {.importc: "lcn_win_sock_info", header: winHeader.}

  proc sockNameRaw(
    fd: cint, buf: ptr char, cap: cint
  ): cint {.importc: "lcn_win_sock_name", header: winHeader.}

  proc setNonblock*(
    fd: cint
  ): cint {.importc: "lcn_win_set_nonblock", header: winHeader.}

  proc fdOpen*(fd: cint): cint {.importc: "lcn_win_fd_open", header: winHeader.}
  proc winFionread*(
    fd: cint, avail: ptr uint32
  ): cint {.importc: "lcn_win_fionread", header: winHeader.}

  proc winCreateEvent*(): uint {.importc: "lcn_win_create_event", header: winHeader.}
  proc winSetEvent*(ev: uint): cint {.importc: "lcn_win_set_event", header: winHeader.}
  proc winResetEvent*(
    ev: uint
  ): cint {.importc: "lcn_win_reset_event", header: winHeader.}

  proc winEventSelect*(
    fd: cint, ev: uint, mask: cint
  ): cint {.importc: "lcn_win_event_select", header: winHeader.}

  proc winEnumEvents*(
    fd: cint, ev: uint, errConnect, errRead, errWrite, errClose, errAccept: ptr cint
  ): cint {.importc: "lcn_win_enum_events", header: winHeader.}

  proc winPollSockets*(
    wakeEv: uint,
    fds: ptr cint,
    nfds: cint,
    writeMode: cint,
    timeoutMs: cint,
    readyOut: ptr uint8,
    wakeOut: ptr cint,
  ): cint {.importc: "lcn_win_poll_sockets", header: winHeader.}

  proc winPeerPid*(
    fd: cint, pid: ptr uint32
  ): cint {.importc: "lcn_win_peer_pid", header: winHeader.}

  proc winSelfSidRaw*(
    buf: ptr char, cap: cint
  ): cint {.importc: "lcn_win_self_sid", header: winHeader.}

  proc winDupRuntimeHandle*(
    srcProc, dstProc: uint, inherit: cint, outHandle: ptr uint
  ): cint {.importc: "lcn_win_dup_runtime_handle", header: winHeader.}

  proc winCloseHandle*(
    h: uint
  ): cint {.importc: "lcn_win_close_handle", header: winHeader.}

  proc winVerifyPeerHandle*(
    fd: cint,
    runtimeHandle: uint,
    expectedSid: cstring,
    outPeerPid: ptr uint32,
    outSid: ptr char,
    outSidCap: cint,
    errbuf: ptr char,
    errcap: cint,
  ): cint {.importc: "lcn_win_verify_peer_handle", header: winHeader.}

  proc winSocketPair*(
    protectedDir: cstring, fds: ptr array[2, cint]
  ): cint {.importc: "lcn_win_socket_pair", header: winHeader.}

  proc winSetInherit*(
    h: uint, inherit: cint
  ): cint {.importc: "lcn_win_set_inherit", header: winHeader.}

  proc winCreateJob*(
    outJob: ptr uint
  ): cint {.importc: "lcn_win_create_job", header: winHeader.}

  proc winAssignJob*(
    job, procHandle: uint
  ): cint {.importc: "lcn_win_assign_job", header: winHeader.}

  proc winTerminateJob*(
    job: uint, exitCode: uint32
  ): cint {.importc: "lcn_win_terminate_job", header: winHeader.}

  proc winJobActiveCount*(
    job: uint, outCount: ptr uint32
  ): cint {.importc: "lcn_win_job_active_count", header: winHeader.}

  proc winSpawnEx*(
    exe, cmdline: cstring,
    envEntries: cstringArray,
    nenv: cint,
    workdir: cstring,
    handles: ptr uint,
    nhandles: cint,
    job: uint,
    useStdHandles: cint,
    stdinH, stdoutH, stderrH: uint,
    extraFlags: uint32,
    outProc, outThread: ptr uint,
    outPid: ptr uint32,
  ): cint {.importc: "lcn_win_spawn_ex", header: winHeader.}

  proc winWaitProcess*(
    procHandle: uint, timeoutMs: uint32, outExitCode: ptr uint32
  ): cint {.importc: "lcn_win_wait_process", header: winHeader.}

  proc winLockExclusiveOpen*(
    path: cstring, inherit: cint, outHandle: ptr uint
  ): cint {.importc: "lcn_win_lock_exclusive_open", header: winHeader.}

  proc winLockProbe*(
    path: cstring
  ): cint {.importc: "lcn_win_lock_probe", header: winHeader.}

  proc winCheckProgramFile*(
    path: cstring, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_win_check_program_file", header: winHeader.}

  proc winTcpBindListen*(
    host: cstring, port: uint16, backlog: cint, outFd: ptr cint, outPort: ptr uint16
  ): cint {.importc: "lcn_win_tcp_bind_listen", header: winHeader.}

  proc winTcpAcceptNoDelay*(
    lfd: cint
  ): cint {.importc: "lcn_win_tcp_accept_nodelay", header: winHeader.}

  proc tcpSetRaw(
    fd, which, value: cint
  ): cint {.importc: "lcn_win_tcp_set", header: winHeader.}

  proc winSockLocalPort*(
    fd: cint, outPort: ptr uint16
  ): cint {.importc: "lcn_win_sock_local_port", header: winHeader.}

  proc winProtocolInfoSize*(): cint {.
    importc: "lcn_win_protocol_info_size", header: winHeader
  .}

  proc winDuplicateSocketForHandle*(
    sockFd: cint, targetProcHandle: uint, protoInfoOut: pointer, protoInfoCap: cint
  ): cint {.importc: "lcn_win_duplicate_socket_for_handle", header: winHeader.}

  proc winAdoptDuplicatedSocket*(
    protoInfo: pointer, protoInfoLen: cint
  ): cint {.importc: "lcn_win_adopt_duplicated_socket", header: winHeader.}

  proc winDisableBackupPrivileges*(): cint {.
    importc: "lcn_win_disable_backup_privileges", header: winHeader
  .}

  proc winChildConsoleFlags*(): uint32 {.
    importc: "lcn_win_child_console_flags", header: winHeader
  .}

  proc winIgnoreConsoleSignals*(): cint {.
    importc: "lcn_win_ignore_console_signals", header: winHeader
  .}

  proc winCheckVolume*(
    path: cstring, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_win_check_volume", header: winHeader.}

  proc winMkdirProtected*(
    path: cstring, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_win_mkdir_protected", header: winHeader.}

  proc winProtectPath*(
    path: cstring, isDir: cint, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_win_protect_path", header: winHeader.}

  proc winFileInfo*(
    path: cstring, info: ptr WinFileInfo
  ): cint {.importc: "lcn_win_file_info", header: winHeader.}

  proc winCheckPrivateDir*(
    path: cstring, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_win_check_private_dir", header: winHeader.}

  proc winCheckPrivateFile*(
    path: cstring, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_win_check_private_file", header: winHeader.}

  proc winCheckPrivateHandle*(
    handle: uint, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_win_check_private_handle", header: winHeader.}
    ## `winCheckPrivateFile` for the file that `handle` has open.

  proc winCreatePrivateFile*(
    path: cstring, data: pointer, len: cint, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_win_create_private_file", header: winHeader.}

  proc winFinalPathRaw*(
    path: cstring, buf: ptr char, cap: cint
  ): cint {.importc: "lcn_win_final_path", header: winHeader.}

  proc winPathsEqual*(
    a, b: cstring
  ): cint {.importc: "lcn_win_paths_equal", header: winHeader.}

  proc winCheckAncestors*(
    path: cstring, checkLeafWrite: cint, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_win_check_ancestors", header: winHeader.}

  proc winDeleteFile*(
    path: cstring
  ): cint {.importc: "lcn_win_delete_file", header: winHeader.}

  proc winRemoveDir*(
    path: cstring
  ): cint {.importc: "lcn_win_remove_dir", header: winHeader.}

  proc winBuildInfoRaw*(
    osMajor, osMinor, osBuild, afunixMajor, afunixMinor, afunixBuild, afunixRev:
      ptr uint32
  ): cint {.importc: "lcn_win_build_info", header: winHeader.}

  proc winSandboxProbe*(): cint {.importc: "lcn_win_sandbox_probe", header: winHeader.}

  proc winCreateSandboxJob*(
    maxProcesses: uint16,
    maxMemoryBytes: uint64,
    maxCpuSeconds: uint64,
    allowSpawn: cint,
    outJob: ptr uint,
  ): cint {.importc: "lcn_win_create_sandbox_job", header: winHeader.}

  proc winAcCreate*(
    profileName: cstring, sidOut: ptr char, sidCap: cint
  ): cint {.importc: "lcn_win_ac_create", header: winHeader.}

  proc winAcDelete*(
    profileName: cstring
  ): cint {.importc: "lcn_win_ac_delete", header: winHeader.}

  proc winAcGrantPath*(
    sidStr, path: cstring, accessMode: cint
  ): cint {.importc: "lcn_win_ac_grant_path", header: winHeader.}

  proc winAcRevokePath*(
    sidStr, path: cstring
  ): cint {.importc: "lcn_win_ac_revoke_path", header: winHeader.}

  proc winSpawnSandbox*(
    exe, cmdline: cstring,
    envEntries: cstringArray,
    nenv: cint,
    workdir: cstring,
    handles: ptr uint,
    nhandles: cint,
    job: uint,
    useStdHandles: cint,
    stdinH, stdoutH, stderrH: uint,
    extraFlags: uint32,
    acSidStr: cstring,
    allowNetOutbound, allowNetListen, allowSpawn: cint,
    outProc, outThread: ptr uint,
    outPid: ptr uint32,
  ): cint {.importc: "lcn_win_spawn_sandbox", header: winHeader.}

  proc cEagain(): cint {.importc: "lcn_win_c_eagain", header: winHeader.}
  proc cEwouldblock(): cint {.importc: "lcn_win_c_ewouldblock", header: winHeader.}
  proc cEinprogress(): cint {.importc: "lcn_win_c_einprogress", header: winHeader.}
  proc cEaddrinuse(): cint {.importc: "lcn_win_c_eaddrinuse", header: winHeader.}
  proc cEexist(): cint {.importc: "lcn_win_c_eexist", header: winHeader.}
  proc cEnoent(): cint {.importc: "lcn_win_c_enoent", header: winHeader.}
  proc cEconnreset(): cint {.importc: "lcn_win_c_econnreset", header: winHeader.}
  proc cEnametoolong(): cint {.importc: "lcn_win_c_enametoolong", header: winHeader.}
  proc cSockStream(): cint {.importc: "lcn_win_c_sock_stream", header: winHeader.}
  proc cAfUnix(): cint {.importc: "lcn_win_c_af_unix", header: winHeader.}

  let
    EAGAIN* = cEagain()
    EWOULDBLOCK* = cEwouldblock()
    EINPROGRESS* = cEinprogress()
    EADDRINUSE* = cEaddrinuse()
    EEXIST* = cEexist()
    ENOENT* = cEnoent()
    ECONNRESET* = cEconnreset()
    ENAMETOOLONG* = cEnametoolong()
    SockStream* = cSockStream()
    AfUnix* = cAfUnix()

  proc geteuid*(): uint32 =
    0'u32

  proc currentWindowsBuild*(): Result[WinBuildInfo, string] =
    ## Queries OS build (`RtlGetVersion`) and `afunix.sys` driver version (G333).
    var info: WinBuildInfo
    let r = winBuildInfoRaw(
      addr info.osMajor,
      addr info.osMinor,
      addr info.osBuild,
      addr info.afunixMajor,
      addr info.afunixMinor,
      addr info.afunixBuild,
      addr info.afunixRev,
    )
    if r < 0:
      return err("cannot query Windows / afunix.sys build version")
    ok(info)

  var cachedBuildState: Atomic[int] # 0 = unknown, 1 = unsupported, 2 = qualified

  proc unixStreamSupported*(): bool =
    ## [SPEC TRANSPORT §8.2.1; DECISIONS G333] True iff this Windows build and
    ## `afunix.sys` build are in `QualifiedWindowsBuilds`.
    when defined(lcnTestHooks):
      if forceUnsupportedBuildForTests():
        return false
    let s = cachedBuildState.load(moAcquire)
    if s != 0:
      return s == 2
    let info = currentWindowsBuild()
    let qualified = info.isOk and isQualifiedBuild(info.get)
    cachedBuildState.store(if qualified: 2 else: 1, moRelease)
    qualified

  const unixStreamAbsent* = "TRANSPORT §8.2.1"
    ## Where the specification puts a Windows build outside G333's allowlist.

proc wouldBlock*(r: SomeInteger): bool =
  ## A negated EAGAIN or EWOULDBLOCK.
  r < 0 and (cint(-r) == EAGAIN or cint(-r) == EWOULDBLOCK)

proc sockName*(fd: cint): Result[string, cint] =
  var buf: array[256, char]
  let n = sockNameRaw(fd, addr buf[0], cint(buf.len))
  if n < 0:
    return err(-n)
  var s = newString(n)
  for i in 0 ..< n:
    s[i] = buf[i]
  ok(s)

proc fitsSunPath*(path: string): bool =
  ## [SPEC RUNTIME l.297; G58] The path and its NUL fit `sun_path`, the
  ## host's limit. It only checks: an endpoint's socket name is cut to fit
  ## before it is bound (`endpoint.fittedSocketName`, G58 amended).
  path.len > 0 and path.len + 1 <= int(sunPathMax())

proc errText*(code: cint): string =
  ## `strerror` of a negated errno, for diagnostics.
  proc strerror(e: cint): cstring {.importc, header: "<string.h>".}
  $strerror(
    if code < 0:
      -code
    else:
      code
  )

proc tcpSet*(fd: cint, option: TcpOption, value: int): Result[void, string] =
  let r = tcpSetRaw(fd, cint(ord(option)), cint(value))
  if r < 0:
    return err(errText(r))
  ok()
