## In-process remote transport supervisor for mobile / direct-static builds
## (DECISIONS G125 (b), G409, G410, G413, G414, G416, G571, G572; Carbon
## review conditions A-C3, A-C5, A-C6, A-C7).
##
## Realizes `logos.remote.tls-tcp` inside `liblogos_runtime` without spawning
## `logos_remote` or `logos_keyholder`:
## - 1 chronos event-loop thread (`inprocThread`) owning all in-process
##   `ListenerCore`s and `TargetCore`s, driven via `Channel[InProcCmd]` +
##   `ThreadSignalPtr` (no `fork`/`exec`/`posix_spawn`, no `parentwatch`, no
##   process-wide signal disposition changes).
## - 1 signing thread (`signThread`) answering CertificateVerify requests via
##   `signsvc` (`checkSignInput` + distinct per-listener / per-target `procId`
##   `RateLimit`, A-C5).
## - Anonymous `socketpair(AF_UNIX, SOCK_STREAM)` local legs (`lcn_socketpair`)
##   paired with socketless virtual `ServedEndpoint`s (`cmdServeVirtual`,
##   `cmdAdoptCallee`, `cmdAdoptCaller`, A-C3), eliminating filesystem unix-stream
##   endpoints so both iOS and Android SELinux domains work identically.
## - Chronos dispatcher teardown (`watchCloseDispatcher`, A-C6): the loop's
##   own epoll/kqueue descriptor is closed when its thread ends; a test counts
##   the process's descriptors across repeated create/destroy. A TLS close
##   that was started (`close_notify`) and not yet finished when the loop
##   stops is not awaited, so its descriptor can stay until the process ends
##   (G1006).
## - Immediate close of active TLS streams and `socketpair` legs on
##   listener/export disable, route revocation, live trust updates (SPKI /
##   trust-anchor revocation), and stop-deadline cancellation (A-C7).
## - What the form gives up (G1003; owner decision B1 on mobile): the ML-DSA-65
##   key, the signer, the TLS record parser and every `direct_static` module
##   share one address space, so a memory error in any of them reaches the
##   key (SECURITY l.203-204). Desktop keeps G410: no TLS process holds it.

{.push raises: [].}

from ../directstatic import InProcessRemote

when not InProcessRemote:
  {.
    error:
      "remoteinproc.nim may only be imported when lcnInProcessRemote is enabled (G409)"
  .}

import std/[atomics, locks, strutils, tables, typedthreads]
when defined(posix):
  import std/posix
import chronos
import chronos/threadsync
import results
import logos_sdk_common/base/[perthread, utf8clip]
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/iface/outcome
import ../remote/[carrier, leg, listener_core, target_core]
import ../transport/io/[api, peercred, sock, watch]
import ../transport/tls/[engine, params, signing, trust]
import ./rcaddress
import ./plumbing except Request
import ./tport

const
  InProcReplyMessageMax* = 512
  InProcTargetIdleMs = 2_000 ## [G572] 2 s idle grace for unpinned targets
  StopTickMs = 5 ## [IMPL] poll interval while stopping

type
  InProcSignFn* = proc(
    data: pointer, process: uint64, role: TlsRole, alg: uint16, input: seq[byte]
  ): SignResult {.nimcall, gcsafe, raises: [].}

  InProcSignEndFn* = proc(data: pointer) {.nimcall, gcsafe, raises: [].}

  InProcSignDropFn* =
    proc(data: pointer, process: uint64) {.nimcall, gcsafe, raises: [].}

  InProcNoteFn* = proc(data: pointer, text: string) {.nimcall, gcsafe, raises: [].}

  InProcInbound* = object
    data*: pointer
    frame*: proc(data: pointer, key: seq[byte], run: uint64, body: seq[byte]) {.
      nimcall, gcsafe, raises: []
    .}
    ended*:
      proc(data: pointer, key: seq[byte], run: uint64) {.nimcall, gcsafe, raises: [].}

  InProcOutbound* = object
    data*: pointer
    frame*: proc(data: pointer, runtime: string, run: uint64, body: seq[byte]) {.
      nimcall, gcsafe, raises: []
    .}
    ended*:
      proc(data: pointer, runtime: string, run: uint64) {.nimcall, gcsafe, raises: [].}

  InProcReply = object ## Synchronously waited reply; no GC fields (refc + ORC safe).
    done: Atomic[bool]
    code: ErrorCode
    run: uint64
    count: int
    messageLen: int
    message: array[InProcReplyMessageMax, char]

  InProcCmdKind = enum
    ## First kind carries no fields for Nim 2.2.14 `=wasMoved` safety.
    icShutdown
    icStartListener
    icStopListener
    icTargetAcquire
    icTargetRelease
    icFacadeStop
    icTargetDrop
    icPost
    icUpdateTrust

  InProcCmd = object
    case kind: InProcCmdKind
    of icShutdown:
      discard
    of icStartListener:
      lKey: seq[byte]
      lHost: string
      lPort: uint16
      lReply: ptr InProcReply
    of icStopListener:
      stopKey: seq[byte]
    of icTargetAcquire:
      tKey: string
      tRuntime: string
      tFacadeProvider: string
      tIsFacade: bool
      tReply: ptr InProcReply
    of icTargetRelease:
      relKey: string
      relRun: uint64
    of icFacadeStop:
      facStopKey: string
    of icTargetDrop:
      dropKey: string
      dropIsFacade: bool
      dropFacadeProvider: string
    of icPost:
      postRun: uint64
      postBodies: seq[seq[byte]]
    of icUpdateTrust:
      uSnap: seq[byte]

  InProcSignJob = object
    stop: bool
    dropProc: bool
    procId: uint64
    role: TlsRole
    id: uint64
    alg: uint16
    input: seq[byte]

  InProcSignDone = object
    procId: uint64
    id: uint64
    res: SignResult

  SessionFdNode = object
    ## Manually-managed shared-heap node for caller-side `socketpair` fds so
    ## `takeSessionFd` works safely across threads under both ORC and refc.
    run, connId: uint64
    fd: cint
    next: ptr SessionFdNode

  InProcListener = ref object
    id: uint64 ## distinct `procId` for `signThread` RateLimit (A-C5)
    key: seq[byte]
    name: string
    client: SignClient
    core: ListenerCore
    stopping: bool

  InProcTarget = ref object
    id: uint64 ## distinct `procId` for `signThread` RateLimit (A-C5)
    key: string ## `runtime` or `"facade:" & facadeProvider`
    runtime: string
    facadeProvider: string
    pinned: bool
    uses: int
    idleTimer: TimerCallback
    client: SignClient
    core: TargetCore
    stopping: bool

  InProcSupervisorObj* = object
    lock: Lock
    cond: Cond
    fdLock: Lock
    sessionFds: ptr SessionFdNode
    cmds: Channel[InProcCmd]
    signJobs: Channel[InProcSignJob]
    signed: Channel[InProcSignDone]
    signal: ThreadSignalPtr
    closing: Atomic[bool]
    users: Atomic[int]
    stopDone: Atomic[bool]
    exitLoop: Atomic[bool]
    inprocThread: Thread[ptr InProcSupervisorObj]
    signThread: Thread[ptr InProcSupervisorObj]
    snapshotPtr: ptr byte
    snapshotLen: int
    certPtr: ptr byte
    certLen: int
    tls: TlsConfig
    signFn: InProcSignFn
    signData: pointer
    signEndFn: InProcSignEndFn
    signDropFn: InProcSignDropFn
    noteFn: InProcNoteFn
    noteData: pointer
    inbound: InProcInbound
    outbound: InProcOutbound
    engine: Engine

  InProcSupervisor* = ptr InProcSupervisorObj

# Shared-heap session fd table (zero cross-thread GC refs) ----------------------------------

proc putSessionFd(s: InProcSupervisor, run, connId: uint64, fd: cint) =
  let node = createShared(SessionFdNode)
  node.run = run
  node.connId = connId
  node.fd = fd
  withLock s.fdLock:
    node.next = s.sessionFds
    s.sessionFds = node

proc takeSessionFd*(s: InProcSupervisor, run, connId: uint64): cint =
  ## Atomically extracts and returns the caller-side `socketpair` fd for an
  ## outbound in-process provider session, or -1 if absent.
  if s == nil:
    return -1
  result = -1
  withLock s.fdLock:
    var prev: ptr SessionFdNode = nil
    var cur = s.sessionFds
    while cur != nil:
      if cur.run == run and cur.connId == connId:
        result = cur.fd
        if prev == nil:
          s.sessionFds = cur.next
        else:
          prev.next = cur.next
        freeShared(cur)
        return
      prev = cur
      cur = cur.next

proc dropSessionFd(s: InProcSupervisor, run, connId: uint64) =
  let fd = s.takeSessionFd(run, connId)
  if fd >= 0:
    discard fdClose(fd)

proc closeAllSessionFds(s: InProcSupervisor) =
  withLock s.fdLock:
    var cur = s.sessionFds
    s.sessionFds = nil
    while cur != nil:
      let next = cur.next
      if cur.fd >= 0:
        discard fdClose(cur.fd)
      freeShared(cur)
      cur = next

# Helpers -----------------------------------------------------------------------------------

proc note(s: InProcSupervisor, text: string) =
  if s.noteFn != nil:
    s.noteFn(s.noteData, "remote: " & text)

proc answerReply(
    s: InProcSupervisor,
    r: ptr InProcReply,
    code: ErrorCode,
    run = 0'u64,
    message = "",
    count = 0,
) =
  if r == nil:
    return
  r.code = code
  r.run = run
  r.count = count
  let m = clipUtf8(message, r.message.len)
  if m.len > 0:
    copyMem(addr r.message[0], unsafeAddr m[0], m.len)
  r.messageLen = m.len
  r.done.store(true, moRelease)
  withLock s.lock:
    broadcast(s.cond)

proc waitReply(
    s: InProcSupervisor, r: ptr InProcReply
): tuple[code: ErrorCode, run: uint64, message: string, count: int] =
  acquire(s.lock)
  while not r.done.load(moAcquire):
    wait(s.cond, s.lock)
  release(s.lock)
  result.code = r.code
  result.run = r.run
  result.count = r.count
  result.message = newString(r.messageLen)
  if r.messageLen > 0:
    copyMem(addr result.message[0], addr r.message[0], r.messageLen)
  freeShared(r)

proc fireSignal(s: InProcSupervisor): bool =
  ## Guards `s.signal.fireSync()` against concurrent shutdown closing the signal.
  discard s.users.fetchAdd(1)
  if s.closing.load(moAcquire):
    discard s.users.fetchSub(1)
    return false
  discard s.signal.fireSync()
  discard s.users.fetchSub(1)
  true

proc sendCmd(s: InProcSupervisor, cmd: sink InProcCmd): bool =
  discard s.users.fetchAdd(1)
  if s.closing.load(moAcquire):
    discard s.users.fetchSub(1)
    return false
  s.cmds.send(move cmd)
  discard s.signal.fireSync()
  discard s.users.fetchSub(1)
  true

func failedListenerText(listener: string, f: HandshakeFailure, count: uint64): string =
  result = "remote listener " & listener & ": " & $count
  if f.cause == fcOverBound:
    result.add(
      (if count == 1: " connection" else: " connections") &
        " closed unread over the handshake or connection bound"
    )
  else:
    result.add(
      (if count == 1: " TLS handshake" else: " TLS handshakes") & " failed (" & $f.cause
    )
    if f.step.isSome:
      result.add(", step " & $f.step.get)
    result.add(")")

func failedTargetText(f: HandshakeFailure, count: uint64): string =
  result = "remote target: " & $count
  result.add(
    (if count == 1: " TLS handshake" else: " TLS handshakes") & " failed (" & $f.cause
  )
  if f.step.isSome:
    result.add(", step " & $f.step.get)
  result.add(")")

when defined(posix):
  proc bindTcpListener(host: string, port: uint16): Result[cint, string] =
    ## [SPEC RUNTIME l.3291, l.3299] Binds and listens on TCP `host:port`.
    var hints: AddrInfo
    hints.ai_family = AF_UNSPEC
    hints.ai_socktype = posix.SOCK_STREAM
    hints.ai_flags = AI_PASSIVE
    var res: ptr AddrInfo
    let service = $port
    let g = getaddrinfo(cstring(host), cstring(service), addr hints, res)
    if g != 0:
      return err("cannot resolve " & host & ": " & $gai_strerror(g))
    defer:
      freeAddrInfo(res)
    var why = "no address"
    var ai = res
    while ai != nil:
      let fd = cint(socket(ai.ai_family, ai.ai_socktype, ai.ai_protocol))
      if fd >= 0:
        discard fcntl(fd, F_SETFD, FD_CLOEXEC)
        var one: cint = 1
        discard setsockopt(
          SocketHandle(fd), SOL_SOCKET, SO_REUSEADDR, addr one, SockLen(sizeof(one))
        )
        if bindSocket(SocketHandle(fd), ai.ai_addr, ai.ai_addrlen) == 0 and
            listen(SocketHandle(fd), 128) == 0:
          return ok(fd)
        why = $strerror(errno)
        discard posix.close(fd)
      else:
        why = $strerror(errno)
      ai = ai.ai_next
    err("cannot listen at " & host & ":" & $port & ": " & why)

# Signing thread (A-C5: distinct procId per listener & per target) --------------------------

proc signMain(s: InProcSupervisor) {.thread.} =
  while true:
    let j = s.signJobs.recv()
    if j.stop:
      if s.signEndFn != nil:
        s.signEndFn(s.signData)
      return
    if j.dropProc:
      if s.signDropFn != nil:
        s.signDropFn(s.signData, j.procId)
      continue
    let r =
      if s.signFn == nil:
        unavailable()
      else:
        s.signFn(s.signData, j.procId, j.role, j.alg, j.input)
    s.signed.send(InProcSignDone(procId: j.procId, id: j.id, res: r))
    # Wake `inprocThread` if it is still running; `closing` check avoids
    # touching `s.signal` after `inprocThread` begins teardown.
    discard s.fireSignal()

# Chronos event-loop thread (`inprocThread`) ------------------------------------------------

type LoopState = ref object
  sup: InProcSupervisor
  trust: TrustSnapshot
  hasCredential: bool
    ## [G1540] without one the three contexts are nil, and only a connection under Open
    ## Admission can be made: it has a context of its own in `TargetCore`
  serverCtx: TlsContext
  openServerCtx: TlsContext
  clientCtx: TlsContext
  nextRunId: uint64
  listeners: Table[seq[byte], InProcListener]
  targets: Table[string, InProcTarget]
  listenerByRun: Table[uint64, InProcListener]
  targetByRun: Table[uint64, InProcTarget]
  stoppingTasks: seq[Future[void].Raising([])]
  shutting: bool
  stopTimer: TimerCallback

var curLoopState {.threadvar.}: LoopState

proc trackStopTask(st: LoopState, f: Future[void].Raising([])) =
  if f.finished:
    return
  st.stoppingTasks.add(f)
  f.addCallback(
    proc(udata: pointer) {.gcsafe, raises: [].} =
      for i in 0 ..< st.stoppingTasks.len:
        if st.stoppingTasks[i] == f:
          st.stoppingTasks.del(i)
          return
  )

proc openInProcLeg(
    s: InProcSupervisor, l: LcnRchLeg
): Future[Result[LegTransport, LegFailure]] {.async: (raises: [CancelledError]).} =
  ## [G125 (b) A-C3] Opens an inbound local leg to a provider's served endpoint:
  ## virtual `inproc:<id>` uses an anonymous `socketpair` adopted via
  ## `cmdAdoptCallee` (zero filesystem sockets); real paths fall back to
  ## `leg.openLeg`.
  const Prefix = "inproc:"
  if l.path.startsWith(Prefix):
    var epNum: BiggestUInt
    try:
      epNum = parseBiggestUInt(l.path[Prefix.len .. ^1])
    except ValueError:
      return err(LegFailure(msg: "invalid in-process endpoint id"))
    if s.engine == nil or s.engine.tport == nil:
      return err(LegFailure(msg: "the transport is not running"))
    when defined(posix):
      var fds: array[2, cint]
      let sr = socketPair(addr fds)
      if sr < 0:
        return err(LegFailure(msg: "socketpair failed: " & errText(sr)))
      let sub = s.engine.tport.submit(
        IoCommand(
          kind: IoCommandKind.cmdAdoptCallee,
          adoptEndpoint: EndpointId(epNum),
          adoptCalleeFd: fds[1],
        )
      )
      if sub != SubmitResult.sbOk:
        discard fdClose(fds[0])
        discard fdClose(fds[1])
        return err(LegFailure(msg: "the transport is stopping"))
      let t = fromPipe2(AsyncFD(fds[0]))
      if t.isErr:
        discard fdClose(fds[0])
        return err(LegFailure(msg: "the dispatcher refused the in-process leg"))
      return ok(t.get)
    else:
      return err(LegFailure(msg: "in-process legs require POSIX socketpair"))
  when defined(posix):
    return await openLeg(l.path, LegPeer(uid: effectiveUid()))
  else:
    return err(LegFailure(msg: "unix-stream legs are not supported on this platform"))

proc handleListenerEmit(st: LoopState, lst: InProcListener, m: LcnRchMessage) =
  type K = LcnRchMessageKind
  case m.kind
  of K.lcn_Rch_handshake_failed:
    let r = failureOf(m.arm_lcn_Rch_handshake_failed)
    if r.isOk and st.sup.engine != nil:
      let text = failedListenerText(lst.name, r.get.failure, r.get.count)
      if isOpenListenerKey(lst.key):
        # [IMPL; G1357] Anyone can fail one here (`openlog.nim`).
        st.sup.engine.diagnoseOpen(
          onHandshakeFailed, $r.get.failure.cause, text, r.get.count
        )
      else:
        st.sup.engine.diagnose(text)
  of K.lcn_Rch_hello_judge, K.lcn_Rch_rc_in, K.lcn_Rch_conn_closed,
      K.lcn_Rch_exported_key:
    if lst.stopping:
      return
    let body = m.encode().valueOr:
      return
    if st.sup.inbound.frame != nil:
      st.sup.inbound.frame(st.sup.inbound.data, lst.key, lst.id, body)
    elif m.kind == K.lcn_Rch_hello_judge:
      lst.core.refuseHello(
        LcnRchHelloRefuse(id: m.arm_lcn_Rch_hello_judge.id, response: @[])
      )
  else:
    discard

proc handleTargetEmit(st: LoopState, tgt: InProcTarget, m: LcnRchMessage) =
  type K = LcnRchMessageKind
  case m.kind
  of K.lcn_Rch_handshake_failed:
    let r = failureOf(m.arm_lcn_Rch_handshake_failed)
    if r.isOk and st.sup.engine != nil:
      st.sup.engine.diagnose(failedTargetText(r.get.failure, r.get.count))
  of K.lcn_Rch_rc_opened, K.lcn_Rch_session_ready, K.lcn_Rch_open_failed,
      K.lcn_Rch_rc_in, K.lcn_Rch_conn_closed:
    if tgt.stopping:
      return
    let body = m.encode().valueOr:
      return
    if st.sup.outbound.frame != nil:
      st.sup.outbound.frame(st.sup.outbound.data, tgt.key, tgt.id, body)
  else:
    discard

proc stopOneListener(st: LoopState, lst: InProcListener) {.async: (raises: []).} =
  if lst.stopping:
    return
  lst.stopping = true
  if lst.client != nil:
    lst.client.close()
  if lst.core != nil:
    await lst.core.stop()
  st.sup.signJobs.send(InProcSignJob(dropProc: true, procId: lst.id))
  if st.listeners.getOrDefault(lst.key) == lst:
    st.listeners.del(lst.key)
  st.listenerByRun.del(lst.id)
  if st.sup.inbound.ended != nil:
    st.sup.inbound.ended(st.sup.inbound.data, lst.key, lst.id)

proc stopOneTarget(
    st: LoopState, tgt: InProcTarget, notifyFacadeCrash = false
) {.async: (raises: []).} =
  if tgt.stopping:
    return
  tgt.stopping = true
  if tgt.idleTimer != nil:
    clearTimer(tgt.idleTimer)
    tgt.idleTimer = nil
  let wasPinned = tgt.pinned
  tgt.pinned = false
  if tgt.client != nil:
    tgt.client.close()
  if tgt.core != nil:
    await tgt.core.stop()
  st.sup.signJobs.send(InProcSignJob(dropProc: true, procId: tgt.id))
  if st.targets.getOrDefault(tgt.key) == tgt:
    st.targets.del(tgt.key)
  st.targetByRun.del(tgt.id)
  if st.sup.outbound.ended != nil:
    st.sup.outbound.ended(st.sup.outbound.data, tgt.key, tgt.id)
  if notifyFacadeCrash and tgt.facadeProvider.len > 0 and wasPinned and
      st.sup.engine != nil:
    st.sup.engine.post(
      Msg(
        kind: mkFacadeProcEnded,
        facadeProvider: tgt.facadeProvider,
        facadeRun: tgt.id,
        facadeHow: "stopped in-process (test drop)",
      )
    )

proc startOneListener(
    st: LoopState, key: seq[byte], host: string, port: uint16, reply: ptr InProcReply
) =
  if st.shutting:
    st.sup.answerReply(reply, ecNotReady, message = "the Runtime is closing")
    return
  let existing = st.listeners.getOrDefault(key)
  if existing != nil and not existing.stopping:
    st.sup.answerReply(reply, ecOk, run = existing.id)
    return
  if not st.hasCredential:
    st.sup.answerReply(reply, ecTransport, message = "a listener " & NeedsCredential)
    return
  if st.trust.isNil or st.serverCtx.isNil:
    st.sup.answerReply(
      reply, ecTransport, message = "in-process TLS listener context is not initialized"
    )
    return
  when defined(posix):
    let fdRes = bindTcpListener(host, port)
    if fdRes.isErr:
      st.sup.answerReply(reply, ecTransport, message = fdRes.error)
      return
    let listenFd = fdRes.get
    inc st.nextRunId
    let runId = st.nextRunId
    let lst = InProcListener(id: runId, key: key, name: host & ":" & $port)
    let sup = st.sup
    lst.client = newSignClient(
      tlsServer,
      proc(id: uint64, alg: uint16, input: seq[byte]): bool {.gcsafe, raises: [].} =
        if sup.closing.load(moAcquire) or lst.stopping:
          return false
        sup.signJobs.send(
          InProcSignJob(procId: runId, role: tlsServer, id: id, alg: alg, input: input)
        )
        true,
    )
    let emitFn: ListenerEmitFn = proc(m: LcnRchMessage) {.gcsafe, raises: [].} =
      st.handleListenerEmit(lst, m)
    let openLegFn: ListenerOpenLegFn = proc(
        l: LcnRchLeg
    ): Future[Result[LegTransport, LegFailure]] {.
        async: (raises: [CancelledError]), gcsafe
    .} =
      await sup.openInProcLeg(l)
    let sayFn: ListenerSayFn = proc(msg: string) {.gcsafe, raises: [].} =
      sup.note(msg)
    var listenerProfile = TlsTcpProfile
    let decodedAddr = LogosNSRuntimeRemoteListenerAddress.decode(key)
    if decodedAddr.isOk:
      listenerProfile = profileOf(decodedAddr.get)
    let isOpen = listenerProfile == TlsOpenTcpProfile
    var lstCfg = sup.tls
    var lstCtx = st.serverCtx
    if isOpen:
      if st.openServerCtx.isNil:
        discard fdClose(listenFd)
        lst.client.close()
        st.sup.answerReply(
          reply,
          ecTransport,
          message = "in-process Open Admission TLS context unavailable",
        )
        return
      lstCtx = st.openServerCtx
      lstCfg.alpn = TlsOpenTcpProfile
      lstCfg.firstFrameLimit = OpenFirstFrameLimit
    let coreRes = startAdopted(
      listenFd,
      lstCtx,
      st.trust,
      lst.client.signer,
      lstCfg,
      emitFn,
      openLegFn,
      sayFn,
      openAdmission = isOpen,
    )
    if coreRes.isErr:
      discard fdClose(listenFd)
      lst.client.close()
      st.sup.answerReply(reply, ecTransport, message = coreRes.error)
      return
    lst.core = coreRes.get
    st.listeners[key] = lst
    st.listenerByRun[runId] = lst
    st.sup.answerReply(reply, ecOk, run = runId)
  else:
    st.sup.answerReply(
      reply, ecTransport, message = "in-process listeners require POSIX"
    )

proc acquireOneTarget(
    st: LoopState,
    targetKey, runtime, facadeProvider: string,
    isFacade: bool,
    reply: ptr InProcReply,
) =
  if st.shutting:
    st.sup.answerReply(reply, ecNotReady, message = "the Runtime is closing")
    return
  let tk = if targetKey.len > 0: targetKey else: runtime
  let existing = st.targets.getOrDefault(tk)
  if existing != nil and not existing.stopping:
    if existing.idleTimer != nil:
      clearTimer(existing.idleTimer)
      existing.idleTimer = nil
    if isFacade:
      existing.pinned = true
    else:
      inc existing.uses
    st.sup.answerReply(reply, ecOk, run = existing.id)
    return
  if isFacade and not st.hasCredential:
    # a facade is always a mutual one (RUNTIME §9.3.10)
    st.sup.answerReply(reply, ecTransport, message = "a facade " & NeedsCredential)
    return
  if st.trust.isNil or (st.hasCredential and st.clientCtx.isNil):
    st.sup.answerReply(
      reply, ecTransport, message = "in-process TLS client context is not initialized"
    )
    return
  inc st.nextRunId
  let runId = st.nextRunId
  let tgt = InProcTarget(
    id: runId,
    key: tk,
    runtime: runtime,
    facadeProvider: facadeProvider,
    pinned: isFacade,
    uses: (if isFacade: 0 else: 1),
  )
  let sup = st.sup
  tgt.client = newSignClient(
    tlsClient,
    proc(id: uint64, alg: uint16, input: seq[byte]): bool {.gcsafe, raises: [].} =
      if sup.closing.load(moAcquire) or tgt.stopping:
        return false
      sup.signJobs.send(
        InProcSignJob(procId: runId, role: tlsClient, id: id, alg: alg, input: input)
      )
      true,
  )
  let emitFn: TargetEmitFn = proc(m: LcnRchMessage) {.gcsafe, raises: [].} =
    st.handleTargetEmit(tgt, m)
  let makeLegFn: TargetMakeLegFn = proc(
      connId: uint64
  ): Result[LegTransport, string] {.gcsafe, raises: [].} =
    when defined(posix):
      var fds: array[2, cint]
      let sr = socketPair(addr fds)
      if sr < 0:
        return err("socketpair failed: " & errText(sr))
      let t = fromPipe2(AsyncFD(fds[0]))
      if t.isErr:
        discard fdClose(fds[0])
        discard fdClose(fds[1])
        return err("the dispatcher refused the outbound leg")
      sup.putSessionFd(runId, connId, fds[1])
      ok(t.get)
    else:
      err("in-process outbound legs require POSIX socketpair")
  let dropLegFn: TargetDropLegFn = proc(connId: uint64) {.gcsafe, raises: [].} =
    sup.dropSessionFd(runId, connId)
  let sayFn: TargetSayFn = proc(msg: string) {.gcsafe, raises: [].} =
    sup.note(msg)
  tgt.core = newTargetCore(
    st.trust, runtime, sup.tls, st.clientCtx, tgt.client.signer, emitFn, makeLegFn,
    dropLegFn, sayFn,
  )
  st.targets[tk] = tgt
  st.targetByRun[runId] = tgt
  st.sup.answerReply(reply, ecOk, run = runId)

proc releaseOneTarget(st: LoopState, targetKey: string, run: uint64) =
  let tgt = st.targets.getOrDefault(targetKey)
  if tgt == nil or tgt.id != run or tgt.stopping:
    return
  if tgt.uses > 0:
    dec tgt.uses
  if tgt.uses == 0 and not tgt.pinned and tgt.idleTimer == nil:
    tgt.idleTimer = setTimer(
      Moment.fromNow(milliseconds(InProcTargetIdleMs)),
      proc(udata: pointer) {.gcsafe, raises: [].} =
        tgt.idleTimer = nil
        if not st.shutting and not tgt.stopping and tgt.uses == 0 and not tgt.pinned:
          st.trackStopTask(st.stopOneTarget(tgt))
      ,
    )

proc handlePost(st: LoopState, run: uint64, bodies: seq[seq[byte]]) =
  type K = LcnRchMessageKind
  let lst = st.listenerByRun.getOrDefault(run)
  if lst != nil and not lst.stopping:
    for body in bodies:
      let m = carrier.decodeMessage(body).valueOr:
        continue
      case m.kind
      of K.lcn_Rch_hello_admit:
        lst.core.admitHello(m.arm_lcn_Rch_hello_admit)
      of K.lcn_Rch_hello_refuse:
        lst.core.refuseHello(m.arm_lcn_Rch_hello_refuse)
      of K.lcn_Rch_rc_out:
        lst.core.sendRcOut(m.arm_lcn_Rch_rc_out)
      of K.lcn_Rch_rc_taken:
        lst.core.takenRc(m.arm_lcn_Rch_rc_taken.id)
      of K.lcn_Rch_close_conn:
        lst.core.closeConn(m.arm_lcn_Rch_close_conn.id)
      of K.lcn_Rch_export_key:
        lst.core.exportKey(m.arm_lcn_Rch_export_key)
      else:
        discard
    return
  let tgt = st.targetByRun.getOrDefault(run)
  if tgt != nil and not tgt.stopping:
    for body in bodies:
      let m = carrier.decodeMessage(body).valueOr:
        continue
      case m.kind
      of K.lcn_Rch_open_rc:
        tgt.core.spawnOpenRc(m.arm_lcn_Rch_open_rc)
      of K.lcn_Rch_open_session:
        tgt.core.spawnOpenSession(m.arm_lcn_Rch_open_session)
      of K.lcn_Rch_rc_out:
        tgt.core.sendRcOut(m.arm_lcn_Rch_rc_out)
      of K.lcn_Rch_close_conn:
        tgt.core.closeConn(m.arm_lcn_Rch_close_conn.id)
      else:
        discard

proc stopAll(st: LoopState) {.async: (raises: []).} =
  var lsts: seq[InProcListener]
  for lst in st.listeners.values:
    lsts.add(lst)
  var tgts: seq[InProcTarget]
  for tgt in st.targets.values:
    tgts.add(tgt)
  for lst in lsts:
    await st.stopOneListener(lst)
  for tgt in tgts:
    await st.stopOneTarget(tgt)
  let pending = st.stoppingTasks
  for t in pending:
    if not t.finished:
      try:
        await t
      except CancelledError:
        discard
  st.listeners.clear()
  st.targets.clear()
  st.listenerByRun.clear()
  st.targetByRun.clear()
  st.sup.closeAllSessionFds()
  if st.serverCtx != nil:
    st.serverCtx.free()
    st.serverCtx = nil
  if st.openServerCtx != nil:
    st.openServerCtx.free()
    st.openServerCtx = nil
  if st.clientCtx != nil:
    st.clientCtx.free()
    st.clientCtx = nil
  st.sup.stopDone.store(true, moRelease)
  withLock st.sup.lock:
    broadcast(st.sup.cond)

proc drainSigned(st: LoopState) =
  while true:
    let (got, d) = st.sup.signed.tryRecv()
    if not got:
      break
    let lst = st.listenerByRun.getOrDefault(d.procId)
    if lst != nil and lst.client != nil:
      discard lst.client.deliver(d.id, d.res)
    else:
      let tgt = st.targetByRun.getOrDefault(d.procId)
      if tgt != nil and tgt.client != nil:
        discard tgt.client.deliver(d.id, d.res)

proc onStopTick(arg: pointer) {.gcsafe, raises: [].}

proc armStopTick(st: LoopState) =
  if st.stopTimer != nil:
    return
  st.stopTimer = setTimer(Moment.fromNow(milliseconds(StopTickMs)), onStopTick)

proc drainCmds(st: LoopState) =
  while true:
    let (got, cmd) = st.sup.cmds.tryRecv()
    if not got:
      break
    case cmd.kind
    of icShutdown:
      if not st.shutting:
        st.shutting = true
        st.armStopTick()
        asyncSpawn st.stopAll()
    of icStartListener:
      st.startOneListener(cmd.lKey, cmd.lHost, cmd.lPort, cmd.lReply)
    of icStopListener:
      let lst = st.listeners.getOrDefault(cmd.stopKey)
      if lst != nil and not lst.stopping:
        st.trackStopTask(st.stopOneListener(lst))
    of icTargetAcquire:
      st.acquireOneTarget(
        cmd.tKey, cmd.tRuntime, cmd.tFacadeProvider, cmd.tIsFacade, cmd.tReply
      )
    of icTargetRelease:
      st.releaseOneTarget(cmd.relKey, cmd.relRun)
    of icFacadeStop:
      let tgt = st.targets.getOrDefault(cmd.facStopKey)
      if tgt != nil and not tgt.stopping:
        tgt.pinned = false
        st.trackStopTask(st.stopOneTarget(tgt))
    of icTargetDrop:
      let tgt = st.targets.getOrDefault(cmd.dropKey)
      if tgt != nil and not tgt.stopping:
        st.trackStopTask(st.stopOneTarget(tgt, notifyFacadeCrash = cmd.dropIsFacade))
    of icPost:
      if not st.shutting:
        st.handlePost(cmd.postRun, cmd.postBodies)
    of icUpdateTrust:
      if not st.shutting:
        let snapMsg = LcnRchMessage.decode(cmd.uSnap)
        if snapMsg.isOk and snapMsg.get.kind == LcnRchMessageKind.lcn_Rch_snapshot:
          let parsed = snapshotOf(snapMsg.get.arm_lcn_Rch_snapshot)
          if parsed.isOk:
            let snap = parsed.get
            st.trust = snap
            for lst in st.listeners.values:
              if lst.core != nil and not lst.stopping:
                asyncSpawn lst.core.applyTrust(snap)
            for tgt in st.targets.values:
              if tgt.core != nil and not tgt.stopping:
                asyncSpawn tgt.core.applyTrust(snap)

proc onStopTick(arg: pointer) {.gcsafe, raises: [].} =
  let st = curLoopState
  if st.isNil:
    return
  st.stopTimer = nil
  st.drainSigned()
  st.drainCmds()
  if not st.sup.exitLoop.load(moAcquire):
    st.armStopTick()

proc onSignal(arg: pointer) {.gcsafe, raises: [].}

proc armPump(st: LoopState) =
  st.sup.signal.wait().addCallback(onSignal)

proc onSignal(arg: pointer) {.gcsafe, raises: [].} =
  let st = curLoopState
  if st.isNil:
    return
  st.drainSigned()
  st.drainCmds()
  # While shutting down, `onStopTick` drives polling so no `signal.wait()` is
  # left pending when `s.signal.close()` runs (A-C6).
  if not st.shutting:
    st.armPump()

proc copySharedBytes(data: openArray[byte]): tuple[p: ptr byte, n: int] =
  if data.len == 0:
    return (nil, 0)
  let p = cast[ptr byte](allocShared(data.len))
  copyMem(p, unsafeAddr data[0], data.len)
  (p, data.len)

proc readSharedBytes(p: ptr byte, n: int): seq[byte] =
  if p == nil or n <= 0:
    return @[]
  result = newSeq[byte](n)
  copyMem(addr result[0], p, n)

proc freeSharedBytes(p: var ptr byte, n: var int) =
  if p != nil:
    if n > 0:
      zeroMem(p, n)
    deallocShared(p)
    p = nil
  n = 0

proc runInProcLoop(s: InProcSupervisor) =
  ## Every GC `ref` of the chronos loop lives inside this frame and dies before
  ## the dispatcher is closed (A-C6).
  let snapBytes = readSharedBytes(s.snapshotPtr, s.snapshotLen)
  let certBytes = readSharedBytes(s.certPtr, s.certLen)
  var trust: TrustSnapshot = nil
  let snapMsg = LcnRchMessage.decode(snapBytes)
  if snapMsg.isOk and snapMsg.get.kind == LcnRchMessageKind.lcn_Rch_snapshot:
    trust = snapshotOf(snapMsg.get.arm_lcn_Rch_snapshot).get(nil)
  let hasCredential = certBytes.len > 0
  var serverCtx, openServerCtx, clientCtx: TlsContext
  if hasCredential:
    serverCtx = newTlsContext(tlsServer, certBytes).get(nil)
    openServerCtx =
      newOpenServerTlsContext(certBytes, alpn = TlsOpenTcpProfile).get(nil)
    clientCtx = newTlsContext(tlsClient, certBytes).get(nil)
  let st = LoopState(
    sup: s,
    trust: trust,
    hasCredential: hasCredential,
    serverCtx: serverCtx,
    openServerCtx: openServerCtx,
    clientCtx: clientCtx,
  )
  curLoopState = st
  st.armPump()
  while not (s.stopDone.load(moAcquire) and s.exitLoop.load(moAcquire)):
    try:
      poll()
    except CatchableError:
      discard
  st.drainCmds() # [G799] one sent just before the close is refused, not left waiting
  if st.stopTimer != nil:
    clearTimer(st.stopTimer)
    st.stopTimer = nil
  curLoopState = nil
  if serverCtx != nil:
    free(serverCtx)
  if openServerCtx != nil:
    free(openServerCtx)
  if clientCtx != nil:
    free(clientCtx)

proc teardownInProcLoop(s: InProcSupervisor) =
  ## [A-C6] Closes the signal and chronos dispatcher kqueue/epoll fd cleanly so
  ## repeated Runtime create/destroy cycles leak zero descriptors.
  discard s.signal.close()
  let disp = getThreadDispatcher()
  watchCloseDispatcher()
  disp.callbacks.clear()
  setThreadDispatcher(nil)

proc inprocMain(s: InProcSupervisor) {.thread.} =
  runInProcLoop(s)
  teardownInProcLoop(s)
  releasePerThread()

# Public handle API -------------------------------------------------------------------------

proc newInProcSupervisor*(
    snapshot, certificate: seq[byte],
    signFn: InProcSignFn,
    signData: pointer,
    signEndFn: InProcSignEndFn,
    signDropFn: InProcSignDropFn,
    noteFn: InProcNoteFn,
    noteData: pointer,
    tls = defaultTlsConfig(),
): InProcSupervisor =
  ## Starts `inprocThread` (1 chronos loop) and `signThread` (1 signing worker).
  ## `tls`: the listeners' and targets' limits (G1200). An empty `certificate`: no
  ## credential, for connections under Open Admission alone (G1540).
  let sig = ThreadSignalPtr.new().valueOr:
    return nil
  let s = createShared(InProcSupervisorObj)
  initLock(s.lock)
  initCond(s.cond)
  initLock(s.fdLock)
  s.cmds.open()
  s.signJobs.open()
  s.signed.open()
  s.signal = sig
  (s.snapshotPtr, s.snapshotLen) = copySharedBytes(snapshot)
  (s.certPtr, s.certLen) = copySharedBytes(certificate)
  s.tls = tls
  s.signFn = signFn
  s.signData = signData
  s.signEndFn = signEndFn
  s.signDropFn = signDropFn
  s.noteFn = noteFn
  s.noteData = noteData
  var inprocStarted = false
  try:
    createThread(s.inprocThread, inprocMain, s)
    inprocStarted = true
    createThread(s.signThread, signMain, s)
  except ResourceExhaustedError:
    if inprocStarted:
      s.closing.store(true, moRelease)
      s.cmds.send(InProcCmd(kind: icShutdown))
      discard s.signal.fireSync()
      acquire(s.lock)
      while not s.stopDone.load(moAcquire):
        wait(s.cond, s.lock)
      release(s.lock)
      s.exitLoop.store(true, moRelease)
      joinThread(s.inprocThread)
    else:
      discard sig.close()
    s.cmds.close()
    s.signJobs.close()
    s.signed.close()
    freeSharedBytes(s.snapshotPtr, s.snapshotLen)
    freeSharedBytes(s.certPtr, s.certLen)
    deinitLock(s.fdLock)
    deinitCond(s.cond)
    deinitLock(s.lock)
    freeShared(s)
    return nil
  s

proc setInbound*(s: InProcSupervisor, inbound: InProcInbound) =
  if s != nil:
    s.inbound = inbound

proc setOutbound*(s: InProcSupervisor, outbound: InProcOutbound) =
  if s != nil:
    s.outbound = outbound

proc setEngine*(s: InProcSupervisor, e: Engine) =
  if s != nil:
    s.engine = e

proc post*(s: InProcSupervisor, run: uint64, msgs: openArray[LcnRchMessage]) =
  if s == nil:
    return
  var bodies: seq[seq[byte]]
  for m in msgs:
    let b = m.encode()
    if b.isOk:
      bodies.add(b.get)
  if bodies.len > 0:
    discard s.sendCmd(InProcCmd(kind: icPost, postRun: run, postBodies: move bodies))

proc startListener*(
    s: InProcSupervisor, key: seq[byte], host: string, port: uint16
): Result[void, EngineError] =
  if s == nil:
    return
      err(engineError(ecModule, "remote transport is not supported by this Runtime"))
  let r = createShared(InProcReply)
  if not s.sendCmd(
    InProcCmd(kind: icStartListener, lKey: key, lHost: host, lPort: port, lReply: r)
  ):
    freeShared(r)
    return err(engineError(ecNotReady, "the Runtime is closing"))
  let ans = s.waitReply(r)
  if ans.code != ecOk:
    return err(engineError(ans.code, ans.message))
  ok()

proc stopListener*(s: InProcSupervisor, key: seq[byte]) =
  if s != nil:
    discard s.sendCmd(InProcCmd(kind: icStopListener, stopKey: key))

proc updateTrust*(s: InProcSupervisor, snapshot: seq[byte]) =
  if s != nil:
    discard s.sendCmd(InProcCmd(kind: icUpdateTrust, uSnap: snapshot))

proc acquireTarget*(
    s: InProcSupervisor, runtime: string, key = ""
): Result[tuple[run: uint64, legPath: string], EngineError] =
  if s == nil:
    return
      err(engineError(ecModule, "remote transport is not supported by this Runtime"))
  let r = createShared(InProcReply)
  if not s.sendCmd(
    InProcCmd(
      kind: icTargetAcquire, tKey: key, tRuntime: runtime, tIsFacade: false, tReply: r
    )
  ):
    freeShared(r)
    return err(engineError(ecNotReady, "the Runtime is closing"))
  let ans = s.waitReply(r)
  if ans.code != ecOk:
    return err(engineError(ans.code, ans.message))
  ok((ans.run, ""))

proc releaseTarget*(s: InProcSupervisor, runtime: string, run: uint64, key = "") =
  if s != nil:
    let tk = if key.len > 0: key else: runtime
    discard s.sendCmd(InProcCmd(kind: icTargetRelease, relKey: tk, relRun: run))

proc startFacade*(
    s: InProcSupervisor, provider, targetRuntime, targetKey: string
): Result[uint64, EngineError] =
  if s == nil:
    return
      err(engineError(ecModule, "remote transport is not supported by this Runtime"))
  let r = createShared(InProcReply)
  if not s.sendCmd(
    InProcCmd(
      kind: icTargetAcquire,
      tKey: targetKey,
      tRuntime: targetRuntime,
      tFacadeProvider: provider,
      tIsFacade: true,
      tReply: r,
    )
  ):
    freeShared(r)
    return err(engineError(ecNotReady, "the Runtime is closing"))
  let ans = s.waitReply(r)
  if ans.code != ecOk:
    return err(engineError(ans.code, ans.message))
  ok(ans.run)

proc stopFacade*(s: InProcSupervisor, targetKey: string) =
  if s != nil:
    discard s.sendCmd(InProcCmd(kind: icFacadeStop, facStopKey: targetKey))

proc dropTargetForTest*(
    s: InProcSupervisor, key: string, isFacade = false, provider = ""
) =
  if s != nil:
    discard s.sendCmd(
      InProcCmd(
        kind: icTargetDrop,
        dropKey: key,
        dropIsFacade: isFacade,
        dropFacadeProvider: provider,
      )
    )

proc drainClose[T](ch: var Channel[T]) =
  while true:
    try:
      let (ok, _) = ch.tryRecv()
      if not ok:
        break
    except Exception:
      break
  ch.close()

proc stopInProcSupervisor*(s: InProcSupervisor) =
  ## [A-C6, A-C7] Shuts down every listener, target, TLS stream, and `socketpair`
  ## leg, joins `signThread` and `inprocThread`, and tears down the chronos
  ## dispatcher cleanly. [IMPL-DECISION G799] `s` stays and refuses (`sendCmd`), until
  ## `freeInProcSupervisor`.
  if s == nil:
    return
  if not s.closing.exchange(true, moAcquireRelease):
    s.cmds.send(InProcCmd(kind: icShutdown))
    discard s.signal.fireSync()
  # Wait for `inprocThread` to finish stopping all listeners/targets so no new
  # `signJobs` will be submitted.
  acquire(s.lock)
  while not s.stopDone.load(moAcquire):
    wait(s.cond, s.lock)
  release(s.lock)
  # Stop and join `signThread` before closing `s.signal` or channels.
  s.signJobs.send(InProcSignJob(stop: true))
  joinThread(s.signThread)
  # Wait for any concurrent external `sendCmd`/`fireSignal` to leave.
  while s.users.load(moAcquire) > 0:
    discard
  s.exitLoop.store(true, moRelease)
  joinThread(s.inprocThread)
  s.closeAllSessionFds()

proc freeInProcSupervisor*(s: InProcSupervisor) =
  ## [IMPL-DECISION G799] After `stopInProcSupervisor`, once nobody holds `s` any more:
  ## drains the channels and frees the shared state.
  if s == nil:
    return
  s.cmds.drainClose()
  s.signJobs.drainClose()
  s.signed.drainClose()
  freeSharedBytes(s.snapshotPtr, s.snapshotLen)
  freeSharedBytes(s.certPtr, s.certLen)
  deinitLock(s.fdLock)
  deinitCond(s.cond)
  deinitLock(s.lock)
  freeShared(s)

{.pop.}
