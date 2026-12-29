## Shared async core of the `logos.remote.tls-tcp` listener (DECISIONS G411,
## G413, G414, G571, G125 (b)).
##
## Owns no OS-process assumptions (`commandLineParams`, `parentwatch`, `signal`,
## `writePid`, `exitnow`, `quit`): both the `logos_remote listener` subprocess
## (`listener.nim`) and the in-process mobile remote supervisor
## (`runtime/remoteinproc.nim`) drive this core on their chronos event loop.

{.push raises: [].}

import std/[monotimes, tables]
import chronos
import results
import logos_sdk_common/base/wipe
import logos_sdk_common/cbor
import logos_sdk_common/iface/outcome
from ../transport/envelope import Message, MessageKind, toCbor
from ../transport/hello import readHello
import ../transport/tls/[engine, params, signing, stream, trust, verify]
import ./[carrier, failfold, leg]

when defined(windows):
  import ../transport/io/winasync

export results, chronos, carrier, failfold, leg, stream, trust, params, signing

const VerdictWaitMs* = 90_000
  ## [IMPL; G1343] How long a Hello waits for the Runtime's verdict. Longer than
  ## an authority evaluation can take: its deadline is 60 s at most
  ## (`authority.evaluation_deadline_ms`), and the rest is for its wait for a
  ## worker. A shorter one would cut honest peers whenever the authority is slow.

const RuntimeControlModule = "logos_runtime_control"

type
  ListenerEmitFn* = proc(m: LcnRchMessage) {.gcsafe, raises: [].}
  ListenerOpenLegFn* = proc(leg: LcnRchLeg): Future[Result[LegTransport, LegFailure]] {.
    async: (raises: [CancelledError]), gcsafe
  .}
  ListenerSayFn* = proc(msg: string) {.gcsafe, raises: [].}

  ListenerConn = ref object
    id: uint64
    s: TlsStream
    verdict: Future[Opt[seq[byte]]].Raising([CancelledError])
      ## some: admitted, with the Hello response; none: refused or stopping
    refusal: seq[byte] ## the ProtocolError to send when refused; empty: none
    leg: Opt[LcnRchLeg] ## [G414] the local leg an admit named, until opened
    legConn: LegTransport ## [G414] the open leg; nil: none
    taken: AsyncEvent
      ## Open Admission: the Runtime took the last frame handed to it, or the
      ## connection ended
    ended: bool ## `close_conn` arrived

  ListenerCore* = ref object
    listener*: TlsListener
    trustBox*: TrustBox
    openAdmission*: bool
    legLimit*: uint32 ## [G414] the largest frame a leg may relay: the peer's
    closeWaitMs*: int
    firstFrameMs: int
      ## [SPEC TRANSPORT §8.6 (TRN-0378); G1343] how long a connection may take
      ## for its whole first frame: `handshakeTimeoutMs` again
    verdictWaitMs*: int ## `VerdictWaitMs`; only a test sets another
    conns: Table[uint64, ListenerConn]
    next: uint64
    fold: FailFold ## [G571] failed handshakes not yet reported
    foldTimer: TimerCallback ## the fold's next window end; nil: none armed
    foldAt: int64 ## when `foldTimer` fires
    emit: ListenerEmitFn
    openLeg: ListenerOpenLegFn
    say: ListenerSayFn
    closing: bool

func protocolError(code: ErrorCode): seq[byte] =
  encodeCbor(
    toCbor(Message(kind: mkProtocolError, protocolError: InvocationFailure(code: code)))
  )

proc nowMs(): int64 =
  getMonoTime().ticks div 1_000_000

proc sendReports(c: ListenerCore, reports: openArray[FoldReport]) =
  for x in reports:
    c.emit(handshakeFailed(x.failure, x.count))

proc armFold(c: ListenerCore) {.gcsafe.} =
  ## [G571] The timer for the fold's next window end, moved earlier when a
  ## new key's window ends first.
  if c.closing:
    return
  let due = c.fold.due()
  if due.isNone:
    return
  if c.foldTimer != nil:
    if c.foldAt <= due.get:
      return
    clearTimer(c.foldTimer)
    c.foldTimer = nil
  c.foldAt = due.get
  c.foldTimer = setTimer(
    Moment.fromNow(milliseconds(max(due.get - nowMs(), 0))),
    proc(udata: pointer) {.gcsafe, raises: [].} =
      c.foldTimer = nil
      c.sendReports(c.fold.tick(nowMs()))
      c.armFold(),
  )

proc failed(c: ListenerCore, f: HandshakeFailure) =
  ## [RUN-0587; G571] One failed handshake, or a connection closed unread.
  let now = c.fold.add(f, nowMs())
  if now.isSome:
    c.sendReports([now.get])
  c.armFold()

proc sayAll(c: ListenerCore, msgs: seq[string]) =
  if c.say != nil:
    for x in msgs:
      c.say(x)

proc asksForControl(frame: openArray[byte]): bool =
  ## Whether a first frame is a Runtime Control Hello; any other redeems a
  ## ticket. The token's copy is erased (G276).
  var (hello, _) = readHello(frame).valueOr:
    return false
  wipe(hello.token)
  hello.module == RuntimeControlModule

proc handOver(
    core: ListenerCore, c: ListenerConn, frame: sink seq[byte]
): Future[void] {.async: (raises: [CancelledError], raw: true).} =
  ## One frame of an admitted connection for the Runtime; no copy of it stays
  ## here. The connection's next frame is read once the result completes.
  ##
  ## [SPEC TRANSPORT §8.6 (TRN-0378, TRN-0379); IMPL] A stranger's next frame is
  ## read once the Runtime has taken this one (`rc_taken`). Until then it stays
  ## counted in `sharedLimit`, as the last frame `readFrame` gave, and what
  ## follows it waits in the caller's own network. An enrolled Runtime's frames
  ## are not held back here.
  c.taken.clear()
  core.emit(toMessage(LcnRchRcIn(id: c.id, frame: frame)))
  if not core.openAdmission:
    c.taken.fire()
  c.taken.wait()

proc serveConn(core: ListenerCore, s: TlsStream) {.async: (raises: []).} =
  ## One accepted, authenticated connection: its Hello judged by the Runtime,
  ## then its frames relayed. The listener closes the stream when this returns.
  ##
  ## [SPEC TRANSPORT §8.6 (TRN-0378, TRN-0383); G1343] Until the Hello is
  ## admitted each wait has an end, so that no peer holds a connection's place
  ## without one. The first frame's is one deadline for the whole of it, which
  ## no byte moves; past it the connection is closed without a ProtocolError
  ## [IMPL], as a local one is (G61).
  inc core.next
  let c = ListenerConn(
    id: core.next,
    s: s,
    verdict: Future[Opt[seq[byte]]].Raising([CancelledError]).init("remote.verdict"),
    taken: newAsyncEvent(),
  )
  core.conns[c.id] = c
  if core.openAdmission:
    core.sayAll(s.keepAlive())
  block serve:
    var first: Result[Opt[TlsFrame], string]
    try:
      first = await s.readFrame().wait(milliseconds(core.firstFrameMs))
    except AsyncTimeoutError, CancelledError:
      break serve
    if first.isErr or first.get.isNone or c.ended:
      break serve
    let binding = s.takeChannelBinding().valueOr:
      break serve
    let peer = s.peer
    core.emit(
      toMessage(
        LcnRchHelloJudge(
          id: c.id,
          runtime: peer.runtime,
          revision: peer.revision,
          binding: binding,
          hello: first.get.get.body,
          cert_deadline_ms: s.certDeadlineMs(),
        )
      )
    )
    var v = Opt.none(seq[byte])
    try:
      v = await c.verdict.wait(milliseconds(core.verdictWaitMs))
    except AsyncTimeoutError:
      # [SPEC TRANSPORT §3.1 (TRN-0276, TRN-0420)] A check that could not be
      # completed: MODULE_ERROR, but for an Open Admission Control Hello, whose
      # refusals are all alike. A verdict that still comes finds no connection
      # here, and `conn_closed` below makes the Runtime drop what it admitted
      # ([SPEC RUNTIME §9.3.9.1] an abandoned one leaves no usable admission).
      let uniform = core.openAdmission and first.get.get.body.asksForControl
      c.refusal = protocolError(if uniform: ecNotAuthorised else: ecModule)
    except CancelledError:
      break serve
    if c.ended:
      break serve
    if v.isNone:
      if c.refusal.len > 0:
        try:
          discard await s.writeFrame(c.refusal).wait(milliseconds(RefusalMs))
        except AsyncTimeoutError, CancelledError:
          discard
      break serve
    if c.leg.isSome:
      # [G414] A remote provider session: the leg answers the Hello.
      let l = c.leg.get
      c.leg = Opt.none(LcnRchLeg)
      var t: Result[LegTransport, LegFailure]
      try:
        t = await core.openLeg(l)
      except CancelledError:
        break serve
      if t.isErr:
        # [SPEC TRANSPORT §8.2] A peer mismatch is reported as TRANSPORT_ERROR
        # (TRN-0190). `conn_closed` below then ends the session in the Runtime,
        # which revokes the leg's unused ticket (TRN-0191).
        var answer = v.get
        if t.error.mismatch:
          if core.say != nil:
            core.say("a provider session's local leg was refused: " & t.error.msg)
          answer = protocolError(ecTransport)
        try:
          discard await s.writeFrame(answer)
        except CancelledError:
          discard
        break serve
      if c.ended or s.isClosed:
        await t.get.closeWait()
        break serve
      c.legConn = t.get
      let onCtrl: RelayControlFn = proc(
          body: seq[byte]
      ): Future[void] {.async: (raises: [CancelledError]), gcsafe.} =
        if not c.ended and not core.closing:
          await core.handOver(c, body)
      await relay(
        s, t.get, l.hello, core.legLimit, onTlsControl = onCtrl, rejectLegControl = true
      )
      break serve
    if core.openAdmission: # a Control connection: a provider session has a leg
      core.sayAll(s.limitUnacknowledged())
    var sent: Result[void, string]
    try:
      sent = await s.writeFrame(v.get)
    except CancelledError:
      break serve
    if sent.isErr:
      break serve
    while true:
      var f: Result[Opt[TlsFrame], string]
      try:
        f = await s.readFrame()
      except CancelledError:
        break
      # [SPEC TRANSPORT §8.4 (TRN-0465)] A frame read before the connection was
      # ended is not taken after it.
      if f.isErr or f.get.isNone or c.ended:
        break
      try:
        await core.handOver(c, move f.get.get.body)
      except CancelledError:
        break
  if c.legConn != nil:
    let lc = c.legConn
    c.legConn = nil
    await lc.closeWait()
  core.conns.del(c.id)
  if not core.closing:
    core.emit(toMessage(LcnRchConnClosed(id: c.id)))

proc relayOut(s: TlsStream, frame: seq[byte]) {.async: (raises: []).} =
  ## One `rc_out` frame on its connection; called at once, so frames keep the
  ## order the Runtime sent them in (`writeFrame` seals before it returns). A
  ## failed write ends the connection.
  try:
    if (await s.writeFrame(frame)).isErr:
      await s.close()
  except CancelledError:
    discard

proc startAdopted*(
    fd: cint,
    ctx: TlsContext,
    trust: TrustSnapshot,
    signer: Signer,
    cfg: TlsConfig,
    emit: ListenerEmitFn,
    openLeg: ListenerOpenLegFn,
    say: ListenerSayFn = nil,
    openAdmission = false,
): Result[ListenerCore, string] =
  var cfg = cfg
  if openAdmission:
    # [SPEC TRANSPORT §8.6 (TRN-0379); G1344] Strangers share one memory limit.
    if cfg.sharedLimit == 0:
      cfg.sharedLimit =
        max(OpenSharedLimit, 2 * int(max(cfg.frameLimit, cfg.peerFrameLimit)))
    if cfg.progressWaitMs == 0:
      cfg.progressWaitMs = OpenProgressWaitMs
  let core = ListenerCore(
    trustBox: newTrustBox(trust),
    openAdmission: openAdmission,
    legLimit: cfg.peerFrameLimit,
    closeWaitMs: cfg.closeWaitMs,
    firstFrameMs: cfg.handshakeTimeoutMs,
    verdictWaitMs: VerdictWaitMs,
    emit: emit,
    openLeg: openLeg,
    say: say,
  )
  let handler = proc(s: TlsStream): Future[void] {.async: (raises: []), gcsafe.} =
    await core.serveConn(s)
  let check: PeerCheck =
    if openAdmission:
      nil
    else:
      anyEnrolledBox(core.trustBox)
  core.listener = ?serveAdopted(fd, ctx, check, signer, cfg, handler)
  # Set before any accept: the acceptor runs only once this returns.
  core.listener.onFailure = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
    core.failed(f)
  ok(core)

proc exportKey*(core: ListenerCore, req: LcnRchExportKey) =
  ## [SPEC TRANSPORT §8.4.3.4; PLAN-C3] Derives RFC 8446 §7.5 TLS 1.3 exporter
  ## bytes from a live Open Admission Control TLS stream on this listener.
  let c = core.conns.getOrDefault(req.conn_id)
  if c == nil or c.ended or c.s == nil or c.s.isClosed or req.context.len != 32:
    core.emit(toMessage(LcnRchExportedKey(id: req.id, ok: false)))
    return
  let res = c.s.exportKeyingMaterial(
    OpenProviderExporterLabel, req.context, OpenProviderProofLen
  )
  if res.isErr:
    core.emit(toMessage(LcnRchExportedKey(id: req.id, ok: false)))
    return
  core.emit(toMessage(LcnRchExportedKey(id: req.id, ok: true, key: Opt.some(res.get))))

proc admitHello*(core: ListenerCore, a: LcnRchHelloAdmit) =
  let c = core.conns.getOrDefault(a.id)
  if c != nil and not c.verdict.finished:
    c.leg = a.leg
    c.verdict.complete(Opt.some(a.response))

proc refuseHello*(core: ListenerCore, a: LcnRchHelloRefuse) =
  let c = core.conns.getOrDefault(a.id)
  if c != nil and not c.verdict.finished:
    c.refusal = a.response
    c.verdict.complete(Opt.none(seq[byte]))

proc sendRcOut*(core: ListenerCore, a: LcnRchRcOut) =
  let c = core.conns.getOrDefault(a.id)
  if c != nil and not c.s.isClosed:
    asyncSpawn relayOut(c.s, a.frame)

proc takenRc*(core: ListenerCore, id: uint64) =
  ## `rc_taken`: the Runtime has dealt with the last frame of connection `id`.
  let c = core.conns.getOrDefault(id)
  if c != nil:
    c.taken.fire()

proc endTogether(victims: seq[ListenerConn]) {.async: (raises: []).} =
  ## [SPEC TRANSPORT §8.4 (TRN-0465); A-C7] Ends each connection, its TLS stream
  ## and its local leg. All of them stop taking frames, Runtime Control's and a
  ## provider session's, before the first wait: `ended` is set and both closes
  ## are begun. Then they are waited for together, so a peer that does not read
  ## delays no other's end.
  var ends: seq[FutureBase]
  for c in victims:
    c.ended = true
    c.taken.fire()
    if not c.verdict.finished:
      c.verdict.complete(Opt.none(seq[byte]))
    if c.legConn != nil:
      let lc = c.legConn
      c.legConn = nil
      ends.add(lc.closeWait())
    ends.add(c.s.close())
  await noCancel allFutures(ends)

proc closeConn*(core: ListenerCore, id: uint64) =
  ## [G125 (b) A-C7] Immediately closes both the active TLS stream and its
  ## local leg (`socketpair` or unix-stream).
  let c = core.conns.getOrDefault(id)
  if c != nil:
    asyncSpawn endTogether(@[c])

proc closePeer*(
    core: ListenerCore, runtime: string
): Future[int] {.async: (raises: []).} =
  ## [SPEC TRANSPORT §8.4.1 l.1261-1262; A-C7] Immediately closes every open
  ## TLS stream and local leg belonging to `runtime`.
  if core == nil or core.listener == nil:
    return 0
  var victims: seq[ListenerConn]
  for c in core.conns.values:
    if c.s != nil and c.s.peer.runtime == runtime:
      victims.add(c)
  let ends = endTogether(victims)
  discard await core.listener.registry.closePeer(runtime)
  await ends
  victims.len

proc updateTrust*(
    core: ListenerCore, snap: TrustSnapshot
): Future[int] {.async: (raises: []).} =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7] Applies a live protected trust
  ## update: updates the verifier for new handshakes and immediately closes
  ## every open TLS stream and local leg whose authenticated peer SPKI or trust
  ## anchor is no longer authorized, preserving unaffected connections (e.g.,
  ## pure revision bumps).
  if core == nil or snap == nil:
    return 0
  if core.trustBox != nil:
    core.trustBox.snap = snap
  if core.openAdmission:
    return 0
  var victims: seq[ListenerConn]
  for c in core.conns.values:
    if c.s != nil:
      let p = c.s.peer
      if not snap.stillAuthorizes(p.runtime, p.anchor, p.spki, p.certDer):
        victims.add(c)
  let ends = endTogether(victims)
  if core.listener != nil:
    discard await core.listener.registry.recheckTrust(snap)
  await ends
  victims.len

proc applyTrust*(core: ListenerCore, snap: TrustSnapshot) {.async: (raises: []).} =
  discard await core.updateTrust(snap)

proc stop*(core: ListenerCore) {.async: (raises: []).} =
  ## [plan §3.1 item 5; G571; A-C7] An orderly end: no new connection, all open
  ## TLS streams and local legs closed. What the fold holds is sent first: a peer that
  ## reads nothing can make the closing last longer than logosd waits, and no handshake
  ## that ends from here on is recorded (`report` in
  ## `transport/tls/stream.nim`) [IMPL-DECISION G1433].
  if core == nil or core.closing:
    return
  core.closing = true
  if core.foldTimer != nil:
    clearTimer(core.foldTimer)
    core.foldTimer = nil
  core.sendReports(core.fold.flush())
  var conns: seq[ListenerConn]
  for c in core.conns.values:
    conns.add(c)
  for c in conns:
    c.ended = true
    c.taken.fire()
    if not c.verdict.finished:
      c.verdict.complete(Opt.none(seq[byte]))
    if c.legConn != nil:
      let lc = c.legConn
      c.legConn = nil
      asyncSpawn lc.closeWait()
  if core.listener != nil:
    await core.listener.close()

{.pop.}
