## The target role of `logos_remote` (Tier 5 step 5-7a-4; DECISIONS G411,
## G416, G572; 5-7a plan §3.1, §3.13) [IMPL]. One process per remote Runtime
## this node holds a binding or route to. Process-only lifecycle
## (`commandLineParams`, `watchParent`, `posix.signal`, `writePid`, `exitnow`,
## `quit`, and the fd 4 unix-stream local-leg listener) lives here; the TLS,
## framing, FailFold, dial/Hello, RC and session relay core is shared with
## `runtime/remoteinproc.nim` via `target_core.nim`.

{.push raises: [].}

from std/cmdline import commandLineParams
when defined(posix):
  from std/posix import nil
elif defined(windows):
  from std/os import getCurrentProcessId
  import std/[strutils, winlean]
  import ../transport/io/[watch, winasync]
  from ../transport/io/winhandoff import disableBackupPrivileges, ignoreConsoleSignals
import chronos
import results
import logos_sdk_common/base/[parentwatch, testhooks]
import ../transport/io/[endpoint, sock]
import ../transport/tls/[engine, params, signing, trust]
import ./[carrier, leg, target_core]

const TestKey = defined(logosTestSigning) and defined(lcnTestHooks)

when TestKey:
  import ../transport/tls/[mldsa65, testsigner]

testHooksMarker("remote_target")

const
  ControlFd* = cint(3)
  ListenFd* = cint(4)
  LockFd* = cint(5)
  RoleTarget* = "target"
  ExitUsage = 2
  ExitLost = 70

type
  Phase = enum
    phSnapshot
    phInit
    phServing

  Target = ref object
    ctl: LegTransport
    listenFd: cint
    reader: FrameReader
    phase: Phase
    trust: TrustSnapshot
    client: SignClient
    core: TargetCore
    lastWrite: Future[int].Raising([TransportError, CancelledError])
    closeWaitMs: int
    closing: bool
    acceptTask: Future[void].Raising([])
    when TestKey:
      key: MlDsa65Key

when defined(posix):
  var targetWatcher: Thread[ParentWatch]
elif defined(windows):
  var targetWinWatcher: Thread[uint]
  proc cExit(code: cint) {.importc: "_exit", header: "<stdlib.h>", noreturn.}
  proc winGetProcessId(
    hProcess: Handle
  ): DWORD {.stdcall, dynlib: "kernel32", importc: "GetProcessId".}

proc say(msg: string) =
  try:
    stderr.writeLine("logos_remote: " & msg)
  except IOError:
    discard

proc ended(msg: string, code: int) {.noreturn.} =
  if msg.len > 0:
    say(msg)
  quit(code)

proc lost(msg: string) {.noreturn.} =
  if msg.len > 0:
    say(msg)
  when defined(posix):
    posix.exitnow(ExitLost)
  elif defined(windows):
    cExit(ExitLost)
  else:
    quit(ExitLost)

when defined(posix):
  proc watcherMain(w: ParentWatch) {.thread.} =
    waitParentEnd(w, ControlFd)
    posix.exitnow(ExitLost)

  proc writePid(fd: cint) =
    let text = $posix.getpid() & "\n"
    discard posix.ftruncate(fd, 0)
    discard posix.pwrite(fd, unsafeAddr text[0], text.len, 0)

elif defined(windows):
  proc winWatcherMain(parentH: uint) {.thread.} =
    var code: uint32 = 0
    discard winWaitProcess(parentH, 0xFFFFFFFF'u32, addr code)
    cExit(ExitLost)

  proc writePidWin(lockH: uint) =
    let text = $getCurrentProcessId() & "\n"
    var written: int32 = 0
    discard
      writeFile(Handle(lockH), unsafeAddr text[0], int32(text.len), addr written, nil)

  proc parseUintFlag(args: seq[string], prefix: string): Opt[uint] =
    for a in args:
      if a.startsWith(prefix):
        try:
          return Opt.some(uint(parseBiggestUInt(a[prefix.len .. ^1])))
        except ValueError:
          return Opt.none(uint)
    Opt.none(uint)

proc send(r: Target, m: LcnRchMessage) =
  let f = frameOf(m).valueOr:
    lost(error)
  let w = r.ctl.write(f)
  r.lastWrite = w
  w.addCallback(
    proc(udata: pointer) {.gcsafe, raises: [].} =
      if w.failed:
        lost("the control channel failed")
  )

# Local-leg unix-stream listener (fd 4; G416, TRN-0231) -------------------------------------

when defined(posix):
  proc waitReadable(fd: AsyncFD): Future[void] {.async: (raises: [CancelledError]).} =
    let ready = Future[void].Raising([CancelledError]).init("remote.target.accept")
    let cb = proc(udata: pointer) {.gcsafe, raises: [].} =
      if not ready.finished:
        ready.complete()
    if addReader2(fd, cb).isErr:
      return
    try:
      await ready
    finally:
      discard removeReader2(fd)

elif defined(windows):
  proc waitWinAccept(
      fd: cint
  ): Future[void] {.async: (raw: true, raises: [CancelledError]).} =
    let f = Future[void].Raising([CancelledError]).init("remote.target.winAccept")
    proc onAccept(udata: pointer) {.gcsafe, raises: [].} =
      watchRemoveAccept(fd)
      if not f.finished:
        f.complete()

    if not watchAddAccept(fd, onAccept, nil):
      f.complete()
    f.cancelCallback = proc(udata: pointer) {.gcsafe, raises: [].} =
      watchRemoveAccept(fd)
    f

proc acceptLegs(r: Target) {.async: (raises: []).} =
  when defined(posix):
    let afd = AsyncFD(r.listenFd)
    if register2(afd).isErr:
      lost("cannot register local-leg listener fd 4")
    defer:
      discard unregister2(afd)
    let myUid = geteuid()
    while not r.closing:
      while not r.closing:
        let cfd = sockAccept(r.listenFd)
        if cfd < 0:
          if wouldBlock(cfd):
            break
          if r.closing:
            return
          break
        var uid, gid: uint32
        var pid: int32
        if peerCredRaw(cfd, addr uid, addr gid, addr pid) != 0 or uid != myUid:
          discard fdClose(cfd)
          continue
        let t = fromPipe2(AsyncFD(cfd))
        if t.isErr:
          discard fdClose(cfd)
          continue
        r.core.trackTask(r.core.serveLeg(t.get))
      if r.closing:
        return
      try:
        await waitReadable(afd)
      except CancelledError:
        return
  elif defined(windows):
    if not watchRegister(r.listenFd):
      lost("cannot register local-leg listener socket")
    defer:
      watchUnregister(r.listenFd)
    while not r.closing:
      while not r.closing:
        let cfd = sockAccept(r.listenFd)
        if cfd < 0:
          if wouldBlock(cfd):
            break
          if r.closing:
            return
          break
        # [G330] No identity is read from the connection: the endpoint's DACL lets
        # this user alone connect, and the ticket decides (`serveLeg`).
        var peerPid: uint32 = 0
        if winPeerPid(cfd, addr peerPid) != 0 or peerPid == 0:
          discard fdClose(cfd)
          continue
        let t = adoptWinSocket(cfd)
        if t.isErr:
          discard fdClose(cfd)
          continue
        r.core.trackTask(r.core.serveLeg(t.get))
      if r.closing:
        return
      try:
        await waitWinAccept(r.listenFd)
      except CancelledError:
        return

proc initTarget(r: Target, m: LcnRchTargetInit) =
  let cfg = configOf(m.limits).valueOr:
    lost("target_init: " & error)
  let ctx = newTlsContext(tlsClient, m.certificate).valueOr:
    lost("target_init: " & error)
  adoptListener(r.listenFd).isOkOr:
    lost("target_init: " & error.msg)
  var sign: Signer
  when TestKey:
    if r.key != nil:
      sign = keySigner(r.key, tlsClient)
  if sign == nil:
    sign = r.client.signer
  r.closeWaitMs = cfg.closeWaitMs
  let emitFn: TargetEmitFn = proc(msg: LcnRchMessage) {.gcsafe, raises: [].} =
    r.send(msg)
  let sayFn: TargetSayFn = proc(msg: string) {.gcsafe, raises: [].} =
    say(msg)
  r.core = newTargetCore(r.trust, m.runtime, cfg, ctx, sign, emitFn, say = sayFn)
  r.acceptTask = r.acceptLegs()
  r.send(toMessage(LcnRchTargetReady()))
  r.phase = phServing

proc stop(r: Target) {.async: (raises: []).} =
  r.closing = true
  if r.acceptTask != nil and not r.acceptTask.finished:
    try:
      await r.acceptTask.cancelAndWait()
    except CancelledError:
      discard
  if r.listenFd >= 0:
    discard fdClose(r.listenFd)
    r.listenFd = -1
  if r.core != nil:
    await r.core.stop()
  if r.lastWrite != nil and not r.lastWrite.finished:
    try:
      discard await r.lastWrite.withTimeout(milliseconds(r.closeWaitMs))
    except CancelledError:
      discard

proc handle(r: Target, m: LcnRchMessage): bool =
  type K = LcnRchMessageKind
  case r.phase
  of phSnapshot:
    if m.kind != K.lcn_Rch_snapshot:
      lost("the first control message is not the snapshot")
    r.trust = snapshotOf(m.arm_lcn_Rch_snapshot).valueOr:
      lost("the snapshot does not check: " & error)
    r.phase = phInit
  of phInit:
    case m.kind
    of K.lcn_Rch_test_key:
      when TestKey:
        r.key = fromPkcs8(m.arm_lcn_Rch_test_key.pkcs8).valueOr:
          lost("the test key does not load: " & error)
      else:
        lost("a test key reached a build without test signing")
    of K.lcn_Rch_target_init:
      r.initTarget(m.arm_lcn_Rch_target_init)
    of K.lcn_Rch_snapshot:
      r.trust = snapshotOf(m.arm_lcn_Rch_snapshot).valueOr:
        lost("a live trust snapshot update does not check: " & error)
    else:
      lost("a control message before target_init that is not test_key")
  of phServing:
    case m.kind
    of K.lcn_Rch_signed, K.lcn_Rch_sign_refused:
      if not r.client.deliver(m.answerId, m.answerOf):
        lost("logosd answered a sign request this process never sent")
    of K.lcn_Rch_open_rc:
      r.core.spawnOpenRc(m.arm_lcn_Rch_open_rc)
    of K.lcn_Rch_open_session:
      r.core.spawnOpenSession(m.arm_lcn_Rch_open_session)
    of K.lcn_Rch_rc_out:
      r.core.sendRcOut(m.arm_lcn_Rch_rc_out)
    of K.lcn_Rch_close_conn:
      r.core.closeConn(m.arm_lcn_Rch_close_conn.id)
    of K.lcn_Rch_snapshot:
      let snap = snapshotOf(m.arm_lcn_Rch_snapshot).valueOr:
        lost("a live trust snapshot update does not check: " & error)
      r.trust = snap
      asyncSpawn r.core.applyTrust(snap)
    of K.lcn_Rch_stop:
      return true
    else:
      lost("an unexpected control message")
  false

proc run(r: Target) {.async: (raises: []).} =
  var buf = newSeq[byte](64 * 1024)
  while true:
    var n = 0
    try:
      n = await r.ctl.readOnce(addr buf[0], buf.len)
    except CancelledError, TransportError:
      lost("the control channel failed")
    if n == 0:
      lost("")
    let frames = r.reader.feed(buf.toOpenArray(0, n - 1)).valueOr:
      lost("a control frame over the channel's limit")
    for body in frames:
      let m = carrier.decodeMessage(body).valueOr:
        lost("a control frame that is not a channel message: " & error)
      if r.handle(m):
        await r.stop()
        return

proc runTarget*() {.noreturn.} =
  when defined(posix):
    discard posix.signal(posix.SIGPIPE, posix.SIG_IGN)
    let args = commandLineParams()
    if args.len == 0 or args[0] != RoleTarget:
      ended("usage: logos_remote target --parent=<pid> (started by logosd)", ExitUsage)
    let parent = parentArg(args).valueOr:
      ended("no --parent=<pid> argument", ExitUsage)
    let w = watchParent(parent).valueOr:
      ended(error, ExitLost)
    for fd in [ControlFd, ListenFd, LockFd]:
      if posix.fcntl(fd, posix.F_GETFD) < 0:
        ended("no descriptor " & $fd & ": not started by logosd", ExitUsage)
      discard posix.fcntl(fd, posix.F_SETFD, posix.FD_CLOEXEC)
    writePid(LockFd)
    try:
      createThread(targetWatcher, watcherMain, w)
    except ResourceExhaustedError:
      ended("cannot start the watcher thread", ExitLost)
    let fl = posix.fcntl(ControlFd, posix.F_GETFL)
    if fl < 0 or posix.fcntl(ControlFd, posix.F_SETFL, fl or posix.O_NONBLOCK) < 0:
      ended("the control channel cannot be used", ExitLost)
    let ctl = fromPipe2(AsyncFD(ControlFd)).valueOr:
      ended("the control channel cannot be used", ExitLost)
    let listenFd = ListenFd
  elif defined(windows):
    if not unixStreamSupported():
      ended("the remote profiles require a G333-qualified Windows build", ExitUsage)
    # [G745] As a Module Host: no access control of G332 may be bypassed here.
    disableBackupPrivileges().isOkOr:
      ended(error, ExitLost)
    ignoreConsoleSignals().isOkOr:
      ended(error, ExitLost)
    let args = commandLineParams()
    if args.len == 0 or args[0] != RoleTarget:
      ended(
        "usage: logos_remote target --parent=<pid> --parent-handle=<h> --ctl=<fd> --listen=<fd> --lock=<h>",
        ExitUsage,
      )
    let parent = parentArg(args).valueOr:
      ended("no --parent=<pid> argument", ExitUsage)
    let parentH = parseUintFlag(args, "--parent-handle=").valueOr:
      ended("no --parent-handle=<h> argument", ExitUsage)
    let ctlU = parseUintFlag(args, "--ctl=").valueOr:
      ended("no --ctl=<fd> argument", ExitUsage)
    let listenU = parseUintFlag(args, "--listen=").valueOr:
      ended("no --listen=<fd> argument", ExitUsage)
    let lockH = parseUintFlag(args, "--lock=").valueOr:
      ended("no --lock=<h> argument", ExitUsage)
    let ctlFd = cint(ctlU)
    let listenFd = cint(listenU)
    discard winSetInherit(parentH, 0)
    discard winSetInherit(ctlU, 0)
    discard winSetInherit(listenU, 0)
    discard winSetInherit(lockH, 0)
    if winGetProcessId(Handle(parentH)) != DWORD(parent):
      ended("parent handle does not match --parent pid", ExitLost)
    var pcode: uint32 = 0
    if winWaitProcess(parentH, 0'u32, addr pcode) == 0:
      ended("parent already exited", ExitLost)
    writePidWin(lockH)
    try:
      createThread(targetWinWatcher, winWatcherMain, parentH)
    except ResourceExhaustedError:
      ended("cannot start the watcher thread", ExitLost)
    let ctl = adoptWinSocket(ctlFd).valueOr:
      ended("the control channel cannot be used: " & error, ExitLost)
  else:
    ended("not supported on this platform", ExitUsage)
  let r =
    Target(ctl: ctl, listenFd: listenFd, reader: newRchReader(), phase: phSnapshot)
  r.client = newSignClient(
    tlsClient,
    proc(id: uint64, alg: uint16, input: seq[byte]): bool {.gcsafe, raises: [].} =
      r.send(signRequest(id, alg, input))
      true,
  )
  waitFor r.run()
  quit(0)

{.pop.}
