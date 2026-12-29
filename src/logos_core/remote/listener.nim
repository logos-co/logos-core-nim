## The listener role of `logos_remote` (Tier 5 step 5-7a-2; DECISIONS G411,
## G413; 5-7a plan §3.1, §3.9) [IMPL]. One process per enabled listener
## record. Process-only lifecycle (`commandLineParams`, `watchParent`,
## `posix.signal`, `writePid`, `exitnow`, `quit`) lives here; the TLS,
## framing, FailFold, Hello, RC and session relay core is shared with
## `runtime/remoteinproc.nim` via `listener_core.nim`.

{.push raises: [].}

from std/os import getEnv, sleep, getCurrentProcessId
from std/cmdline import commandLineParams
when defined(posix):
  from std/posix import nil
elif defined(windows):
  import std/[strutils, winlean]
  import ../transport/io/[sock, winasync]
  from ../transport/io/winhandoff import disableBackupPrivileges, ignoreConsoleSignals
import chronos
import results
import logos_sdk_common/base/[parentwatch, testhooks]
import ../transport/io/peercred
import ../transport/tls/[engine, params, signing, trust]
import ./[carrier, leg, listener_core]
when defined(lcnTestHooks):
  from ../transport/tls/stream import setRefusedPauseForTests

const TestKey = defined(logosTestSigning) and defined(lcnTestHooks)

when TestKey:
  import ../transport/tls/[mldsa65, testsigner]

testHooksMarker("remote_listener")

const
  ControlFd* = cint(3) ## the control channel to logosd
  ListenFd* = cint(4) ## the TCP listener logosd bound
  LockFd* = cint(5) ## the restart lock (G275's mechanism)
  RoleListener* = "listener"
  ExitUsage* = 2 ## not started by logosd: a missing argument or descriptor
  ExitLost* = 70 ## the parent or the control channel is gone
  WedgeVar* = "LCN_REMOTE_TEST_WEDGE_MS"
    ## [plan §3.1; lcnTestHooks builds only] block the event loop this long,
    ## from 200 ms after `listening` (sent by then), for the wedged-loop test
  LegPeerVar* = "LCN_REMOTE_TEST_LEG_PEER"
    ## [G740; lcnTestHooks builds only] when set, each leg expects another
    ## operating-system identity than the Runtime's, for the mismatch test
  VerdictVar* = "LCN_REMOTE_TEST_VERDICT_MS"
    ## [G1343; lcnTestHooks builds only] the verdict wait in place of
    ## `VerdictWaitMs`, for the test of a verdict that comes too late
  LeaveVar* = "LCN_REMOTE_TEST_LEAVE"
    ## [G1433; lcnTestHooks builds only] what an orderly end leaves in the control
    ## channel: `half`, the beginning of a message; `held`, another process that has the
    ## channel's end; `written`, one that also goes on writing there (POSIX)
  RefusedVar* = "LCN_REMOTE_TEST_REFUSED_MS"
    ## [G1433; lcnTestHooks builds only] how long the listener waits after each moment from
    ## which a peer can know that it was refused (`setRefusedPauseForTests`)

type
  Phase = enum
    phSnapshot ## waiting for the snapshot
    phListen ## waiting for `test_key` or `listen`
    phServing

  Remote = ref object
    ctl: LegTransport
    listenFd: cint
    reader: FrameReader
    phase: Phase
    trust: TrustSnapshot
    client: SignClient
    core: ListenerCore
    legPeer: LegPeer ## [G740] whom a leg's endpoint must be
    lastWrite: Future[int].Raising([TransportError, CancelledError])
    closeWaitMs: int ## the served limits' (`listen`)
    when TestKey:
      key: MlDsa65Key

when defined(posix):
  var watcher: Thread[ParentWatch]
elif defined(windows):
  var winWatcher: Thread[uint]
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
  ## [plan §3.1 item 1] The channel or the parent is gone: every connection
  ## is dropped, no drain, no grace.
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
    ## [plan §3.1, the watcher thread] Blocks, then ends the process at once.
    waitParentEnd(w, ControlFd)
    posix.exitnow(ExitLost)

  proc writePid(fd: cint) =
    ## [plan §3.1 item 3] The pid, so a refused start can name it.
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

proc send(r: Remote, m: LcnRchMessage) =
  ## One message on the control channel, after every earlier one; a failed
  ## write ends the process.
  let f = frameOf(m).valueOr:
    lost(error)
  let w = r.ctl.write(f)
  r.lastWrite = w
  w.addCallback(
    proc(udata: pointer) {.gcsafe, raises: [].} =
      if w.failed:
        lost("the control channel failed")
  )

when defined(lcnTestHooks):
  proc millisIn(name: string): int =
    ## The digits of the test variable `name`; 0 when it is not set.
    for ch in getEnv(name):
      if ch in {'0' .. '9'}:
        result = result * 10 + (ord(ch) - ord('0'))

proc listen(r: Remote, m: LcnRchListen) =
  var cfg = configOf(m.limits).valueOr:
    lost("listen: " & error)
  let profile = m.profile.get(TlsTcpProfile)
  let isOpen = profile == TlsOpenTcpProfile
  let ctx =
    if isOpen:
      cfg.alpn = TlsOpenTcpProfile
      cfg.firstFrameLimit = OpenFirstFrameLimit
      newOpenServerTlsContext(m.certificate, alpn = TlsOpenTcpProfile).valueOr:
        lost("listen: " & error)
    else:
      newTlsContext(tlsServer, m.certificate).valueOr:
        lost("listen: " & error)
  var sign: Signer
  when TestKey:
    if r.key != nil:
      sign = keySigner(r.key, tlsServer)
  if sign == nil:
    sign = r.client.signer
  r.closeWaitMs = cfg.closeWaitMs
  let peer = r.legPeer
  let emitFn: ListenerEmitFn = proc(msg: LcnRchMessage) {.gcsafe, raises: [].} =
    r.send(msg)
  let openLegFn: ListenerOpenLegFn = proc(
      l: LcnRchLeg
  ): Future[Result[LegTransport, LegFailure]] {.
      async: (raises: [CancelledError]), gcsafe
  .} =
    await openLeg(l.path, peer)
  let sayFn: ListenerSayFn = proc(msg: string) {.gcsafe, raises: [].} =
    say(msg)
  r.core = startAdopted(
    r.listenFd,
    ctx,
    r.trust,
    sign,
    cfg,
    emitFn,
    openLegFn,
    sayFn,
    openAdmission = isOpen,
  ).valueOr:
    lost("listen: " & error)
  r.send(toMessage(LcnRchListening()))
  when defined(lcnTestHooks):
    let verdictMs = millisIn(VerdictVar)
    if verdictMs > 0:
      r.core.verdictWaitMs = verdictMs
    setRefusedPauseForTests(tlsServer, millisIn(RefusedVar))
    let ms = millisIn(WedgeVar)
    if ms > 0:
      discard setTimer(
        Moment.fromNow(milliseconds(200)),
        proc(udata: pointer) {.gcsafe, raises: [].} =
          sleep(ms), # blocks the event loop: only the watcher thread can act
      )
  r.phase = phServing

when defined(lcnTestHooks):
  proc writeRaw(r: Remote, bytes: seq[byte]) =
    r.lastWrite = r.ctl.write(bytes)

  when defined(posix):
    proc leaveHolder(writes: bool) =
      ## A process of its own group with this end of the channel and nothing else. It ends
      ## when logosd closes its end, or after a minute. Between `fork` and its end it calls
      ## the system only. One that writes has begun a message when this returns, and each
      ## of its writes ends within one: wherever logosd stops reading, one is cut off.
      let f = frameOf(toMessage(LcnRchRcIn(id: 1, frame: newSeq[byte](64 * 1024)))).valueOr:
        return
      let two = f & f
      var begun: array[2, cint]
      if posix.pipe(begun) != 0:
        return
      if posix.fork() != 0:
        discard posix.close(begun[1])
        var b: byte
        while posix.read(begun[0], addr b, 1) < 0 and posix.errno == posix.EINTR:
          discard
        discard posix.close(begun[0])
        return
      discard posix.setsid()
      for fd in 0 ..< 256:
        if cint(fd) != ControlFd and (cint(fd) != begun[1] or not writes):
          discard posix.close(cint(fd))
      var at = 0
      var size = f.len div 2
      for _ in 0 ..< 60_000:
        var p = posix.TPollfd(
          fd: ControlFd, events: (if writes: posix.POLLOUT else: cshort(0))
        )
        discard posix.poll(addr p, 1, 1)
        if (p.revents and (posix.POLLHUP or posix.POLLERR)) != 0:
          break
        while writes:
          let n = posix.write(ControlFd, unsafeAddr two[at], size)
          if n <= 0:
            break
          at = (at + n) mod f.len
          if size != f.len:
            size = f.len
            discard posix.close(begun[1])
      posix.exitnow(0)

  proc leaveForTests(r: Remote) =
    case getEnv(LeaveVar)
    of "half":
      r.writeRaw(@[0'u8, 0, 1, 0, 0xA1])
    of "held", "written":
      when defined(posix):
        leaveHolder(getEnv(LeaveVar) == "written")
    else:
      discard

proc stop(r: Remote) {.async: (raises: []).} =
  ## [plan §3.1 item 5] An orderly end: what the fold holds is sent [G571, G1433]; no new
  ## connection, those open closed; the last write waited for (within `closeWaitMs`), so
  ## the process exits with it delivered.
  if r.core != nil:
    await r.core.stop()
  when defined(lcnTestHooks):
    r.leaveForTests()
  if r.lastWrite != nil and not r.lastWrite.finished:
    try:
      discard await r.lastWrite.withTimeout(milliseconds(r.closeWaitMs))
    except CancelledError:
      discard

proc handle(r: Remote, m: LcnRchMessage): bool =
  ## One control message; true once the process is to end in order.
  type K = LcnRchMessageKind
  case r.phase
  of phSnapshot:
    if m.kind != K.lcn_Rch_snapshot:
      lost("the first control message is not the snapshot")
    r.trust = snapshotOf(m.arm_lcn_Rch_snapshot).valueOr:
      lost("the snapshot does not check: " & error)
    r.phase = phListen
  of phListen:
    case m.kind
    of K.lcn_Rch_test_key:
      when TestKey:
        r.key = fromPkcs8(m.arm_lcn_Rch_test_key.pkcs8).valueOr:
          lost("the test key does not load: " & error)
      else:
        lost("a test key reached a build without test signing")
    of K.lcn_Rch_listen:
      r.listen(m.arm_lcn_Rch_listen)
    of K.lcn_Rch_snapshot:
      r.trust = snapshotOf(m.arm_lcn_Rch_snapshot).valueOr:
        lost("a live trust snapshot update does not check: " & error)
    else:
      lost("a control message before listen that is not test_key")
  of phServing:
    case m.kind
    of K.lcn_Rch_signed, K.lcn_Rch_sign_refused:
      if not r.client.deliver(m.answerId, m.answerOf):
        lost("logosd answered a sign request this process never sent")
    of K.lcn_Rch_hello_admit:
      r.core.admitHello(m.arm_lcn_Rch_hello_admit)
    of K.lcn_Rch_hello_refuse:
      r.core.refuseHello(m.arm_lcn_Rch_hello_refuse)
    of K.lcn_Rch_rc_out:
      r.core.sendRcOut(m.arm_lcn_Rch_rc_out)
    of K.lcn_Rch_rc_taken:
      r.core.takenRc(m.arm_lcn_Rch_rc_taken.id)
    of K.lcn_Rch_close_conn:
      r.core.closeConn(m.arm_lcn_Rch_close_conn.id)
    of K.lcn_Rch_export_key:
      r.core.exportKey(m.arm_lcn_Rch_export_key)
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

proc run(r: Remote) {.async: (raises: []).} =
  var buf = newSeq[byte](64 * 1024)
  while true:
    var n = 0
    try:
      n = await r.ctl.readOnce(addr buf[0], buf.len)
    except CancelledError, TransportError:
      lost("the control channel failed")
    if n == 0:
      lost("") # logosd closed the channel, or ended
    let frames = r.reader.feed(buf.toOpenArray(0, n - 1)).valueOr:
      lost("a control frame over the channel's limit")
    for body in frames:
      let m = decodeMessage(body).valueOr:
        lost("a control frame that is not a channel message: " & error)
      if r.handle(m):
        await r.stop()
        return

proc expectedLegPeer(parentHandle: uint64): LegPeer =
  ## [SPEC TRANSPORT §8.2, §8.2.1; G740] The Runtime that started this process
  ## creates every endpoint it names, under the operating-system user both run
  ## as. `parentHandle`: its inherited process handle, held for this process's
  ## life (Windows; unused elsewhere).
  when defined(posix):
    result = LegPeer(uid: effectiveUid())
  elif defined(windows):
    var sid: array[256, char]
    if winSelfSidRaw(addr sid[0], cint(sid.len)) <= 0:
      ended("cannot read this process's user SID", ExitLost)
    result =
      LegPeer(runtimeHandle: parentHandle, expectedSid: $cast[cstring](addr sid[0]))
  when defined(lcnTestHooks):
    if getEnv(LegPeerVar).len > 0:
      when defined(posix):
        result.uid = result.uid + 1
      elif defined(windows):
        result.expectedSid = "S-1-5-18"

proc runRemote*() {.noreturn.} =
  ## The whole program.
  var parentHandle = 0'u64
  when defined(posix):
    discard posix.signal(posix.SIGPIPE, posix.SIG_IGN)
    let args = commandLineParams()
    if args.len == 0 or args[0] != RoleListener:
      ended(
        "usage: logos_remote listener --parent=<pid> (started by logosd)", ExitUsage
      )
    let parent = parentArg(args).valueOr:
      ended("no --parent=<pid> argument", ExitUsage)
    # [plan §3.1 item 2] The watch first, then the comparison, before fd 3 is read.
    let w = watchParent(parent).valueOr:
      ended(error, ExitLost)
    for fd in [ControlFd, ListenFd, LockFd]:
      if posix.fcntl(fd, posix.F_GETFD) < 0:
        ended("no descriptor " & $fd & ": not started by logosd", ExitUsage)
      discard posix.fcntl(fd, posix.F_SETFD, posix.FD_CLOEXEC)
    writePid(LockFd)
    try:
      createThread(watcher, watcherMain, w)
    except ResourceExhaustedError:
      ended("cannot start the watcher thread", ExitLost)
    # Non-blocking, as chronos reads a pipe transport until EAGAIN: a blocking
    # descriptor would hold the event loop in its second read.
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
    if args.len == 0 or args[0] != RoleListener:
      ended(
        "usage: logos_remote listener --parent=<pid> --parent-handle=<h> --ctl=<fd> --listen=<fd> --lock=<h>",
        ExitUsage,
      )
    let parent = parentArg(args).valueOr:
      ended("no --parent=<pid> argument", ExitUsage)
    let parentH = parseUintFlag(args, "--parent-handle=").valueOr:
      ended("no --parent-handle=<h> argument", ExitUsage)
    parentHandle = uint64(parentH)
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
      createThread(winWatcher, winWatcherMain, parentH)
    except ResourceExhaustedError:
      ended("cannot start the watcher thread", ExitLost)
    let ctl = adoptWinSocket(ctlFd).valueOr:
      ended("the control channel cannot be used: " & error, ExitLost)
  else:
    ended("not supported on this platform", ExitUsage)
  let r = Remote(
    ctl: ctl,
    listenFd: listenFd,
    reader: newRchReader(),
    phase: phSnapshot,
    legPeer: expectedLegPeer(parentHandle),
  )
  r.client = newSignClient(
    tlsServer,
    proc(id: uint64, alg: uint16, input: seq[byte]): bool {.gcsafe, raises: [].} =
      r.send(signRequest(id, alg, input))
      true,
  )
  waitFor r.run()
  quit(0)

{.pop.}
