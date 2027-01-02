## Shared async core of the `logos.remote.tls-tcp` outbound target (DECISIONS
## G411, G416, G572, G125 (b)).
##
## Owns no OS-process assumptions (`commandLineParams`, `parentwatch`, `signal`,
## `writePid`, `exitnow`, `quit`): both the `logos_remote target` subprocess
## (`target.nim`) and the in-process mobile remote supervisor
## (`runtime/remoteinproc.nim`) drive this core on their chronos event loop.

{.push raises: [].}

import std/[monotimes, tables]
from std/times import getTime, toUnix, nanosecond
import chronos
import results
import logos_sdk_common/base/wipe
import logos_sdk_common/cbor
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/outcome
import ../transport/[envelope, hello, limits, openproof]
import ../transport/tls/[engine, params, signing, stream, trust, verify]
import ./[carrier, failfold, leg]

when defined(windows):
  import ../transport/io/winasync

export results, chronos, carrier, failfold, leg, stream, trust, params, signing

const
  RuntimeControlModule* = "logos_runtime_control"
  PendingLegTtlMs* = 60_000 ## [IMPL] pending local leg ticket redemption window

type
  TargetEmitFn* = proc(m: LcnRchMessage) {.gcsafe, raises: [].}
  TargetMakeLegFn* =
    proc(id: uint64): Result[LegTransport, string] {.gcsafe, raises: [].}
    ## [G125 (b)] When non-nil (in-process mode), `openSession` creates a
    ## pre-connected `socketpair` leg via this hook and spawns `serveLeg` directly
    ## instead of waiting on a filesystem unix-stream listener.

  TargetDropLegFn* = proc(id: uint64) {.gcsafe, raises: [].}
    ## [G125 (b)] Cleans up any unclaimed caller-side `socketpair` fd if a
    ## pending session closes or expires before `materializeRemote` takes it.

  TargetSayFn* = proc(msg: string) {.gcsafe, raises: [].}

  PendingLeg = ref object
    id: uint64
    s: TlsStream
    provider: string
    expectedRoot: Digest
    channelBinding: seq[byte]
      ## [SPEC TRANSPORT l.1265-1273; TRN-0231] RFC 9266 `tls-exporter` bound
      ## to this local leg; wiped on session end
    helloResp: seq[byte]
    digest: Digest
    timer: TimerCallback

  TargetConn = ref object
    id: uint64
    s: TlsStream
    profile: string
    openControlConn: uint64
      ## Non-zero for an Open Admission provider session bound to a live Control connection.
    isSession: bool
    once: bool
    pendingDigest: Opt[Digest]
    legConn: LegTransport
    channelBinding: seq[byte]
    ended: bool

  TargetCore* = ref object
    trust*: TrustSnapshot
    trustBox*: TrustBox
    runtime*: string ## the one target Runtime this core serves
    cfg*: TlsConfig
    ctx*: TlsContext ## nil: no credential, so no mutual connection is made (G1540)
    openCtx*: TlsContext
      ## [SPEC TRANSPORT §8.4.3] Client-cert-free PQ TLS 1.3 context for
      ## `logos.remote.open.tls-tcp` (ALPN `"logos.remote.open.tls-tcp"`).
    signer*: Signer
    legLimit*: uint32
    closeWaitMs*: int
    conns: Table[uint64, TargetConn]
    pending: Table[Digest, PendingLeg]
    streams*: StreamRegistry
    tasks: seq[Future[void].Raising([])]
    fold: FailFold
    foldTimer: TimerCallback
    foldAt: int64
    emit: TargetEmitFn
    makeLeg: TargetMakeLegFn
    dropLeg: TargetDropLegFn
    say: TargetSayFn
    closing*: bool

proc nowMs(): int64 =
  getMonoTime().ticks div 1_000_000

proc sendReports(r: TargetCore, reports: openArray[FoldReport]) =
  for x in reports:
    r.emit(handshakeFailed(x.failure, x.count))

proc armFold(r: TargetCore) {.gcsafe.} =
  if r.closing:
    return
  let due = r.fold.due()
  if due.isNone:
    return
  if r.foldTimer != nil:
    if r.foldAt <= due.get:
      return
    clearTimer(r.foldTimer)
    r.foldTimer = nil
  r.foldAt = due.get
  r.foldTimer = setTimer(
    Moment.fromNow(milliseconds(max(due.get - nowMs(), 0))),
    proc(udata: pointer) {.gcsafe, raises: [].} =
      r.foldTimer = nil
      r.sendReports(r.fold.tick(nowMs()))
      r.armFold(),
  )

proc failed(r: TargetCore, f: HandshakeFailure) =
  ## [RUN-0587; G571] Dial-side failed handshake fold; names no peer.
  let now = r.fold.add(f, nowMs())
  if now.isSome:
    r.sendReports([now.get])
  r.armFold()

proc sayAll(r: TargetCore, msgs: seq[string]) =
  if r.say != nil:
    for x in msgs:
      r.say(x)

func protocolError(code: ErrorCode): seq[byte] =
  encodeCbor(
    toCbor(Message(kind: mkProtocolError, protocolError: InvocationFailure(code: code)))
  )

func toDigest(b: openArray[byte]): Digest =
  for i in 0 ..< min(b.len, result.len):
    result[i] = b[i]

func clipErr(s: string): string =
  if s.len <= 512:
    s
  else:
    s[0 ..< 512]

func dialErrorCode(f: Opt[HandshakeFailure]): ErrorCode =
  ## [SPEC TRANSPORT §8.4; IFC-0941, RUN-0508, TRN-0222] Preserve version/PQ
  ## negotiation mismatch, authentication/enrollment, and transport error classes.
  if f.isSome:
    case f.get.cause
    of fcVersionMismatch:
      return ecVersionMismatch
    of fcAuthentication, fcEnrollment:
      return ecNotAuthorised
    else:
      discard
  ecTransport

proc removeTask(r: TargetCore, f: Future[void].Raising([])) =
  for i in 0 ..< r.tasks.len:
    if r.tasks[i] == f:
      r.tasks.del(i)
      return

proc trackTask*(r: TargetCore, f: Future[void].Raising([])) =
  if f.finished:
    return
  r.tasks.add(f)
  f.addCallback(
    proc(udata: pointer) {.gcsafe, raises: [].} =
      r.removeTask(f)
  )

proc closeConn*(r: TargetCore, id: uint64) {.gcsafe.}

proc sayNotAuthorised(leg: LegTransport) {.async: (raises: []).} =
  try:
    discard await leg.writeLeg(protocolError(ecNotAuthorised))
  except CancelledError:
    discard

proc tellAdmissionEnd(r: TargetCore, id: uint64) =
  ## [SPEC RUNTIME §7.5 (l.1273-1276), §9.3.9.2; IMPL-DECISION G1457] The consumer's end
  ## of a provider session whose Open Admission ended gets the ProtocolError
  ## NOT_AUTHORISED that the target sends for it too, before it closes. The target's
  ## own can come later than the end of the Control connection, and the handle would
  ## have ended with TRANSPORT_ERROR by then. One try, which waits for nothing.
  let c = r.conns.getOrDefault(id)
  if c != nil and not c.ended and c.legConn != nil:
    asyncSpawn sayNotAuthorised(c.legConn)

proc finishConn(r: TargetCore, id: uint64) =
  let c = r.conns.getOrDefault(id)
  if c == nil:
    return
  let closeDeps = not c.isSession and c.profile == TlsOpenTcpProfile
  if c.pendingDigest.isSome:
    let d = c.pendingDigest.get
    if d in r.pending:
      let p = r.pending.getOrDefault(d)
      if p != nil:
        if p.timer != nil:
          clearTimer(p.timer)
          p.timer = nil
        wipe(p.channelBinding)
      r.pending.del(d)
    c.pendingDigest = Opt.none(Digest)
  if r.dropLeg != nil:
    r.dropLeg(id)
  wipe(c.channelBinding)
  r.conns.del(id)
  if not r.closing:
    r.emit(toMessage(LcnRchConnClosed(id: id)))
  if closeDeps:
    # [SPEC TRANSPORT §8.4.3.1; RUNTIME §9.3.9.2] Loss of the Open Admission
    # Control connection immediately terminates all dependent provider sessions.
    var deps: seq[uint64]
    for otherId, oc in r.conns:
      if oc.openControlConn == id:
        deps.add(otherId)
    for depId in deps:
      r.tellAdmissionEnd(depId)
      r.closeConn(depId)

proc sendOpenFailed(r: TargetCore, id: uint64, code: ErrorCode, msg: string) =
  if not r.closing:
    r.emit(
      toMessage(LcnRchOpenFailed(id: id, code: uint8(ord(code)), message: clipErr(msg)))
    )

proc tlsLimits(r: TargetCore): TransportLimits =
  defaultLimits()

proc dialAndHello(
    r: TargetCore,
    host: string,
    port: uint16,
    serverName: string,
    moduleName: string,
    expectedRoot: Digest,
    hello: seq[byte],
    profile = TlsTcpProfile,
    expectedExport = newSeq[byte](),
    openControlConn = 0'u64,
    openProof = Opt.none(LcnRchOpenProof),
): Future[
    Result[
      tuple[s: TlsStream, cb: seq[byte], resp: seq[byte], respToken: seq[byte]],
      tuple[code: ErrorCode, msg: string],
    ]
] {.async: (raises: [CancelledError]).} =
  let isOpen = profile == TlsOpenTcpProfile
  var dialCfg = r.cfg
  var dialCtx = r.ctx
  var dialSigner = r.signer
  if isOpen:
    if r.openCtx == nil:
      return err((ecModule, "Open Admission TLS client context unavailable"))
    dialCtx = r.openCtx
    dialSigner = nil
    dialCfg.alpn = TlsOpenTcpProfile
    dialCfg.firstFrameLimit = OpenFirstFrameLimit
  elif dialCtx == nil:
    # [SPEC TRANSPORT §8.4] no private key to prove the possession of
    return err((ecNotAuthorised, "no credential for a mutual connection"))
  var lastFail = Opt.none(HandshakeFailure)
  let onFail = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
    lastFail = Opt.some(f)
    if not r.closing:
      r.failed(f)
  let addrObj =
    TlsTcpAddress(host: host, port: port, serverName: serverName, profile: profile)
  let sr = await connect(
    addrObj,
    dialCtx,
    expectRuntimeBox(r.trustBox, r.runtime, profile = profile),
    dialSigner,
    dialCfg,
    r.streams,
    onFailure = onFail,
  )
  if sr.isErr:
    return err((dialErrorCode(lastFail), sr.error))
  let s = sr.get
  if isOpen: # as the listener on its end
    r.sayAll(s.keepAlive())
    if moduleName == RuntimeControlModule:
      r.sayAll(s.limitUnacknowledged())
  let cb = s.takeChannelBinding().valueOr:
    await s.close()
    return err((ecTransport, "missing tls-exporter channel binding"))
  var outboundHello = hello
  if isOpen and openProof.isSome:
    # [SPEC TRANSPORT §8.4.3.4; PLAN-C3] Derive 32-byte exporter proof from the
    # live Control TLS connection bound to this provider connection's RFC 9266
    # channel binding, and wrap in `logos.transport.open-provider-token`.
    var op = openProof.get
    defer:
      wipe(op.raw_ticket)
    let ctrl = r.conns.getOrDefault(openControlConn)
    if ctrl == nil or ctrl.ended or ctrl.s == nil or ctrl.s.isClosed or
        ctrl.profile != TlsOpenTcpProfile:
      var tmpCb = cb
      wipe(tmpCb)
      await s.close()
      return err((ecNotAuthorised, "Open Admission Control association is not active"))
    let ticketDigest = blake3(op.raw_ticket)
    let ctxDigest = openProviderProofContextDigest(
      op.admission, op.export_ref, op.route, expectedRoot, op.access, ticketDigest, cb
    ).valueOr:
      var tmpCb = cb
      wipe(tmpCb)
      await s.close()
      return
        err((ecNotAuthorised, "cannot construct open-provider-proof-context: " & error))
    let proof = ctrl.s.exportKeyingMaterial(
      OpenProviderExporterLabel, ctxDigest, OpenProviderProofLen
    ).valueOr:
      var tmpCb = cb
      wipe(tmpCb)
      await s.close()
      return
        err((ecNotAuthorised, "cannot export Open Admission provider proof: " & error))
    let tokenBytes = encodeOpenProviderToken(op.raw_ticket, proof).valueOr:
      var tmpCb = cb
      wipe(tmpCb)
      await s.close()
      return err((ecNotAuthorised, "cannot encode open-provider-token: " & error))
    outboundHello = helloRequest(
      moduleName, tokenBytes, expectedRoot, peerLimit = OpenFirstFrameLimit
    ).valueOr:
      var tmpCb = cb
      wipe(tmpCb)
      await s.close()
      return err((ecModule, "cannot encode Open Admission provider Hello"))
  let sent = await s.writeFrame(outboundHello)
  wipe(outboundHello)
  if sent.isErr:
    var tmpCb = cb
    wipe(tmpCb)
    await s.close()
    return err((ecTransport, sent.error))
  var first = Result[Opt[TlsFrame], string].err("timeout")
  try:
    first = await s.readFrame().wait(milliseconds(r.cfg.handshakeTimeoutMs))
  except AsyncTimeoutError:
    var tmpCb = cb
    wipe(tmpCb)
    await s.close()
    return err((ecTimeout, "timed out waiting for remote Hello response"))
  if first.isErr or first.get.isNone:
    var tmpCb = cb
    wipe(tmpCb)
    await s.close()
    let why = if first.isErr: first.error else: "peer closed before Hello response"
    return err((ecTransport, why))
  let body = first.get.get.body
  var respToken: seq[byte] = @[]
  if isOpen and moduleName == RuntimeControlModule:
    # [SPEC TRANSPORT §3.1 step 5; RUNTIME §9.3.9.1; PLAN-C2]
    # Validate response in exact order: module -> token (open_admission_result) -> schema.
    let parsed = readHello(body, r.tlsLimits())
    if parsed.isErr:
      var tmpCb = cb
      wipe(tmpCb)
      if not parsed.error.peer:
        try:
          discard await s.writeFrame(protocolError(parsed.error.code)).wait(
            milliseconds(RefusalMs)
          )
        except AsyncTimeoutError:
          discard
      await s.close()
      return err((parsed.error.code, parsed.error.msg))
    let (rh, schemaOk) = parsed.get
    if rh.module != moduleName:
      var tmpCb = cb
      wipe(tmpCb)
      try:
        discard await s.writeFrame(protocolError(ecInvalidParams)).wait(
          milliseconds(RefusalMs)
        )
      except AsyncTimeoutError:
        discard
      await s.close()
      return err((ecInvalidParams, "the response names another module"))
    let admCheck = validateOpenAdmissionResult(
      rh.token, r.runtime, expectedExport, TlsOpenTcpProfile
    )
    if admCheck.isErr:
      var tmpCb = cb
      wipe(tmpCb)
      try:
        discard await s.writeFrame(protocolError(ecNotAuthorised)).wait(
          milliseconds(RefusalMs)
        )
      except AsyncTimeoutError:
        discard
      await s.close()
      return err((ecNotAuthorised, admCheck.error))
    if not schemaOk or rh.schema != expectedRoot:
      var tmpCb = cb
      wipe(tmpCb)
      try:
        discard await s.writeFrame(protocolError(ecVersionMismatch)).wait(
          milliseconds(RefusalMs)
        )
      except AsyncTimeoutError:
        discard
      await s.close()
      return err((ecVersionMismatch, "the response names another contract"))
    respToken = rh.token
  else:
    let check = acceptHelloResponse(
      Hello(module: moduleName, schema: expectedRoot), body, r.tlsLimits()
    )
    if check.isErr:
      var tmpCb = cb
      wipe(tmpCb)
      if not check.error.peer:
        try:
          discard await s.writeFrame(protocolError(check.error.code)).wait(
            milliseconds(RefusalMs)
          )
        except AsyncTimeoutError:
          discard
      await s.close()
      return err((check.error.code, check.error.msg))
  ok((s, cb, body, respToken))

proc openRc*(r: TargetCore, m: LcnRchOpenRc) {.async: (raises: []).} =
  let root = toDigest(m.expected_root)
  let profile = m.profile.get(TlsTcpProfile)
  var res: Result[
    tuple[s: TlsStream, cb: seq[byte], resp: seq[byte], respToken: seq[byte]],
    tuple[code: ErrorCode, msg: string],
  ]
  try:
    res = await r.dialAndHello(
      m.host,
      m.port,
      m.server_name.get(""),
      RuntimeControlModule,
      root,
      m.hello,
      profile = profile,
      expectedExport = m.expected_export.get(@[]),
    )
  except CancelledError:
    r.sendOpenFailed(m.id, ecTransport, "cancelled")
    return
  if res.isErr:
    r.sendOpenFailed(m.id, res.error.code, res.error.msg)
    return
  let (s, cb, _, respToken) = res.get
  if r.closing:
    var tmpCb = cb
    wipe(tmpCb)
    await s.close()
    return
  let c = TargetConn(
    id: m.id, s: s, profile: profile, isSession: false, once: m.once, channelBinding: cb
  )
  r.conns[m.id] = c
  let tokOpt =
    if profile == TlsOpenTcpProfile:
      Opt.some(respToken)
    else:
      Opt.none(seq[byte])
  r.emit(
    toMessage(
      LcnRchRcOpened(id: m.id, token: tokOpt, cert_deadline_ms: s.certDeadlineMs())
    )
  )
  while not c.ended and not r.closing:
    var f: Result[Opt[TlsFrame], string]
    try:
      f = await s.readFrame()
    except CancelledError:
      break
    if f.isErr or f.get.isNone:
      break
    if not c.ended and not r.closing:
      r.emit(toMessage(LcnRchRcIn(id: c.id, frame: f.get.get.body)))
  await s.close()
  r.finishConn(c.id)

proc expirePending(r: TargetCore, digest: Digest) =
  if digest notin r.pending:
    return
  let p = r.pending.getOrDefault(digest)
  r.pending.del(digest)
  if p == nil:
    return
  p.timer = nil
  let c = r.conns.getOrDefault(p.id)
  if c != nil:
    c.pendingDigest = Opt.none(Digest)
    c.ended = true
    if c.legConn != nil:
      let lc = c.legConn
      c.legConn = nil
      asyncSpawn lc.closeWait()
  wipe(p.channelBinding)
  asyncSpawn p.s.close()
  r.finishConn(p.id)

proc serveLeg*(r: TargetCore, legConn: LegTransport) {.async: (raises: []).} =
  var first = Opt.none(seq[byte])
  try:
    first = await readLeg(legConn, r.legLimit).wait(milliseconds(LegConnectMs))
  except AsyncTimeoutError, CancelledError:
    await legConn.closeWait()
    return
  if first.isNone:
    await legConn.closeWait()
    return
  let parsed = readHello(first.get, r.tlsLimits())
  if parsed.isErr:
    try:
      discard await legConn.writeLeg(protocolError(parsed.error.code))
    except CancelledError:
      discard
    await legConn.closeWait()
    return
  let (h, schemaOk) = parsed.get
  if h.token.len != 32:
    try:
      discard await legConn.writeLeg(protocolError(ecNotAuthorised))
    except CancelledError:
      discard
    await legConn.closeWait()
    return
  let digest = blake3(h.token)
  var p: PendingLeg = nil
  if digest in r.pending:
    p = r.pending.getOrDefault(digest)
    r.pending.del(digest)
  if p == nil:
    try:
      discard await legConn.writeLeg(protocolError(ecNotAuthorised))
    except CancelledError:
      discard
    await legConn.closeWait()
    return
  if p.timer != nil:
    clearTimer(p.timer)
    p.timer = nil
  let c = r.conns.getOrDefault(p.id)
  if c != nil:
    c.pendingDigest = Opt.none(Digest)
  var mismatch = Opt.none(ErrorCode)
  if h.module != p.provider:
    mismatch = Opt.some(ecInvalidParams)
  elif not schemaOk or h.schema != p.expectedRoot:
    mismatch = Opt.some(ecVersionMismatch)
  elif p.channelBinding.len != 32 or p.s.isClosed or c == nil or c.ended or r.closing:
    mismatch = Opt.some(ecNotAuthorised)
  if mismatch.isSome:
    try:
      discard await legConn.writeLeg(protocolError(mismatch.get))
    except CancelledError:
      discard
    await legConn.closeWait()
    await p.s.close()
    wipe(p.channelBinding)
    r.finishConn(p.id)
    return
  c.legConn = legConn
  c.channelBinding = p.channelBinding
  var sent = false
  try:
    sent = await legConn.writeLeg(p.helloResp)
  except CancelledError:
    sent = false
  if sent and not c.ended and not r.closing:
    let connId = p.id
    let onCtrl: RelayControlFn = proc(
        body: seq[byte]
    ): Future[void] {.async: (raises: [CancelledError]), gcsafe.} =
      if not c.ended and not r.closing:
        r.emit(toMessage(LcnRchRcIn(id: connId, frame: body)))
    await relayStreams(
      p.s, legConn, r.legLimit, onTlsControl = onCtrl, rejectLegControl = true
    )
  else:
    await legConn.closeWait()
    await p.s.close()
  c.legConn = nil
  r.finishConn(p.id)

proc openSession*(r: TargetCore, m: LcnRchOpenSession) {.async: (raises: []).} =
  let root = toDigest(m.expected_root)
  let digest = blake3(m.local_ticket)
  let profile = m.profile.get(TlsTcpProfile)
  let isOpen = profile == TlsOpenTcpProfile
  if isOpen and (m.control_conn_id.isNone or m.open_proof.isNone):
    r.sendOpenFailed(
      m.id, ecNotAuthorised, "Open Admission provider session requires exporter proof"
    )
    return
  var res: Result[
    tuple[s: TlsStream, cb: seq[byte], resp: seq[byte], respToken: seq[byte]],
    tuple[code: ErrorCode, msg: string],
  ]
  try:
    res = await r.dialAndHello(
      m.host,
      m.port,
      m.server_name.get(""),
      m.provider,
      root,
      m.hello,
      profile = profile,
      openControlConn = m.control_conn_id.get(0'u64),
      openProof = m.open_proof,
    )
  except CancelledError:
    r.sendOpenFailed(m.id, ecTransport, "cancelled")
    return
  if res.isErr:
    r.sendOpenFailed(m.id, res.error.code, res.error.msg)
    return
  let (s, cb, resp, _) = res.get
  if r.closing:
    var tmpCb = cb
    wipe(tmpCb)
    await s.close()
    return
  var legConn: LegTransport = nil
  if r.makeLeg != nil:
    let legRes = r.makeLeg(m.id)
    if legRes.isErr:
      var tmpCb = cb
      wipe(tmpCb)
      await s.close()
      r.sendOpenFailed(m.id, ecTransport, legRes.error)
      return
    legConn = legRes.get
  let p = PendingLeg(
    id: m.id,
    s: s,
    provider: m.provider,
    expectedRoot: root,
    channelBinding: cb,
    helloResp: resp,
    digest: digest,
  )
  p.timer = setTimer(
    Moment.fromNow(milliseconds(PendingLegTtlMs)),
    proc(udata: pointer) {.gcsafe, raises: [].} =
      r.expirePending(digest),
  )
  r.pending[digest] = p
  let c = TargetConn(
    id: m.id,
    s: s,
    profile: profile,
    openControlConn: (if isOpen: m.control_conn_id.get(0'u64) else: 0'u64),
    isSession: true,
    pendingDigest: Opt.some(digest),
    legConn: legConn,
  )
  r.conns[m.id] = c
  if legConn != nil:
    r.trackTask(r.serveLeg(legConn))
  r.emit(toMessage(LcnRchSessionReady(id: m.id, cert_deadline_ms: s.certDeadlineMs())))

proc relayOut(s: TlsStream, frame: seq[byte]) {.async: (raises: []).} =
  try:
    if (await s.writeFrame(frame)).isErr:
      await s.close()
  except CancelledError:
    discard

proc newTargetCore*(
    trust: TrustSnapshot,
    runtime: string,
    cfg: TlsConfig,
    ctx: TlsContext,
    signer: Signer,
    emit: TargetEmitFn,
    makeLeg: TargetMakeLegFn = nil,
    dropLeg: TargetDropLegFn = nil,
    say: TargetSayFn = nil,
): TargetCore =
  TargetCore(
    trust: trust,
    trustBox: newTrustBox(trust),
    runtime: runtime,
    cfg: cfg,
    ctx: ctx,
    openCtx: newOpenClientTlsContext(TlsOpenTcpProfile).get(nil),
    signer: signer,
    legLimit: cfg.peerFrameLimit,
    closeWaitMs: cfg.closeWaitMs,
    streams: newStreamRegistry(),
    emit: emit,
    makeLeg: makeLeg,
    dropLeg: dropLeg,
    say: say,
  )

proc spawnOpenRc*(r: TargetCore, m: LcnRchOpenRc) =
  r.trackTask(r.openRc(m))

proc spawnOpenSession*(r: TargetCore, m: LcnRchOpenSession) =
  r.trackTask(r.openSession(m))

proc sendRcOut*(r: TargetCore, a: LcnRchRcOut) =
  let c = r.conns.getOrDefault(a.id)
  if c != nil and c.s != nil and not c.s.isClosed:
    asyncSpawn relayOut(c.s, a.frame)

proc closeConn*(r: TargetCore, id: uint64) {.gcsafe.} =
  ## [G125 (b) A-C7] Immediately closes both the TLS stream and local leg.
  let c = r.conns.getOrDefault(id)
  if c != nil:
    c.ended = true
    if c.pendingDigest.isSome:
      let d = c.pendingDigest.get
      if d in r.pending:
        let p = r.pending.getOrDefault(d)
        if p != nil:
          if p.timer != nil:
            clearTimer(p.timer)
            p.timer = nil
          wipe(p.channelBinding)
        r.pending.del(d)
      c.pendingDigest = Opt.none(Digest)
    if r.dropLeg != nil:
      r.dropLeg(id)
    if c.legConn != nil:
      let lc = c.legConn
      c.legConn = nil
      asyncSpawn lc.closeWait()
    if c.s != nil:
      asyncSpawn c.s.close()
    if not c.isSession and c.profile == TlsOpenTcpProfile:
      var deps: seq[uint64]
      for otherId, oc in r.conns:
        if oc.openControlConn == id and not oc.ended:
          deps.add(otherId)
      for depId in deps:
        r.closeConn(depId)

proc closePeer*(r: TargetCore, runtime: string): Future[int] {.async: (raises: []).} =
  ## [SPEC TRANSPORT §8.4.1 l.1261-1262; A-C7] Immediately closes every open
  ## TLS stream and local leg to `runtime`.
  if r == nil or r.runtime != runtime:
    return 0
  var victims: seq[TargetConn]
  for c in r.conns.values:
    victims.add(c)
  for c in victims:
    r.closeConn(c.id)
  if r.streams != nil:
    discard await r.streams.closePeer(runtime)
  victims.len

proc updateTrust*(
    r: TargetCore, snap: TrustSnapshot
): Future[int] {.async: (raises: []).} =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7] Applies a live protected trust
  ## update: updates the verifier for new dials and immediately closes every
  ## open connection whose authenticated peer SPKI or trust anchor is no longer
  ## authorized, preserving unaffected connections (e.g., pure revision bumps).
  if r == nil or snap == nil:
    return 0
  r.trust = snap
  if r.trustBox != nil:
    r.trustBox.snap = snap
  var victims: seq[TargetConn]
  for c in r.conns.values:
    if c.s != nil:
      let p = c.s.peer
      let prof = if c.profile.len > 0: c.profile else: TlsTcpProfile
      if not snap.stillAuthorizes(p.runtime, p.anchor, p.spki, p.certDer, prof):
        victims.add(c)
  for c in victims:
    r.closeConn(c.id)
  if r.streams != nil:
    discard await r.streams.recheckTrust(snap)
  victims.len

proc applyTrust*(r: TargetCore, snap: TrustSnapshot) {.async: (raises: []).} =
  discard await r.updateTrust(snap)

proc stop*(r: TargetCore) {.async: (raises: []).} =
  ## As `ListenerCore.stop`: what the fold holds is sent first [IMPL-DECISION G1433].
  if r == nil or r.closing:
    return
  r.closing = true
  if r.foldTimer != nil:
    clearTimer(r.foldTimer)
    r.foldTimer = nil
  r.sendReports(r.fold.flush())
  var pendingKeys: seq[Digest]
  for k in r.pending.keys:
    pendingKeys.add(k)
  for k in pendingKeys:
    let p = r.pending.getOrDefault(k)
    r.pending.del(k)
    if p != nil:
      if p.timer != nil:
        clearTimer(p.timer)
        p.timer = nil
      wipe(p.channelBinding)
      await p.s.close()
  var conns: seq[TargetConn]
  for c in r.conns.values:
    conns.add(c)
  r.conns.clear()
  for c in conns:
    c.ended = true
    if r.dropLeg != nil:
      r.dropLeg(c.id)
    wipe(c.channelBinding)
    if c.legConn != nil:
      let lc = c.legConn
      c.legConn = nil
      await lc.closeWait()
    if c.s != nil:
      await c.s.close()
  if r.streams != nil:
    await r.streams.closeAll()
  let tasks = r.tasks
  for t in tasks:
    if not t.finished:
      try:
        await t.cancelAndWait()
      except CancelledError:
        discard
  if r.openCtx != nil:
    r.openCtx.free()
    r.openCtx = nil

{.pop.}
