## TRANSPORT §8.4, §8.4.1; I99: authenticated TLS streams over chronos. The
## driver moves ciphertext between an engine (`engine.nim`) and a chronos
## `StreamTransport` (TCP), with the rules the spike found (step5-2-spike.md
## §4): one reader task per connection, bounded by `readBound`; one flush
## routine that a reader never waits for; teardown by closing the transport
## first; one acceptor per listening socket; a deadline on every handshake.
##
## A `TlsStream` exists only once its handshake completed and the peer check
## passed, so no Transport frame is sent or read before (T l.1224-1225,
## l.1282-1283). It carries TRANSPORT §2.1 frames, gives its channel binding
## once, and carries one provider session (T l.1274-1275): its owner closes it
## when that session ends.

{.push raises: [].}

import std/[atomics, deques]
from std/times import getTime, toUnix, nanosecond
import chronos
import results
import ../framing
from ../envelope import Message, MessageKind, toCbor
import logos_sdk_common/base/[testhooks, wipe]
import logos_sdk_common/cbor
from logos_sdk_common/iface/outcome import ErrorCode, InvocationFailure
import ./[engine, params, signing, trust]
import ../io/sock
when defined(windows):
  import ../io/[watch, winasync]

export chronos, results, engine, params, signing

testHooksMarker("tls_stream")

type
  TlsError* = object of CatchableError

  StreamRegistry* = ref object
    ## The open streams of one process, so that every connection of a peer
    ## Runtime can be closed when its enrollment is revoked or conflicting
    ## (T l.1261-1262).
    streams: seq[TlsStream]

  SharedUse = ref object
    ## [SPEC TRANSPORT §8.6 (TRN-0379); G1344] What the connections of one
    ## listener hold together, against `TlsConfig.sharedLimit`.
    limit: int
    used: int

  TlsStream* = ref object
    engine: TlsEngine
    tr: StreamTransport
    when defined(windows):
      winTr: WinSocketStream
    cfg: TlsConfig
    signer: Signer
    inEvent: AsyncEvent
    spaceEvent: AsyncEvent
    fed: int ## input chunks fed so far: a wait for input is for one more
    eof: bool
    reader: Future[void].Raising([])
    outLock: AsyncLock
    inFlight: int ## ciphertext handed to the transport and not yet sent
    prefix: array[4, byte] ## a frame's length prefix, as it arrives
    prefixLen: int
    body: seq[byte] ## the frame being read, grown as its bytes arrive
    bodyLen: int ## bytes of `body` filled
    bodyWant: int ## the frame's declared length
    inBody: bool
    firstReadPending: bool
      ## [SPEC TRANSPORT §2.1, §8.4.3] Enforce `cfg.firstFrameLimit` (8 KiB) on
      ## the first frame received before restoring `cfg.frameLimit`.
    firstWritePending: bool
      ## [SPEC TRANSPORT §2.1, §8.4.3] Enforce `cfg.firstFrameLimit` (8 KiB) on
      ## the first frame sent before restoring `cfg.peerFrameLimit`.
    profile: string
      ## Transport profile (`TlsTcpProfile` or `TlsOpenTcpProfile`) for trust rechecks.
    framingError: string
    ready: Deque[TlsFrame]
    readyLen: int ## bytes of the bodies in `ready`
    handedLen: int
      ## the body `readFrame` gave last, held by the caller until it asks for
      ## the next
    comingLen: int ## `expectFrame`: a body read elsewhere, to be written here
    shared: SharedUse ## the listener's count; nil: no `sharedLimit`
    charged: int ## this stream's part of `shared.used`
    readBuf: seq[byte]
    binding: seq[byte]
    bindingTaken: bool
    closing: bool
    closed: bool
    registry: StreamRegistry
    onFailure: FailureHook ## [G571] told once why the handshake failed (`fails`)
    expiryTimer: TimerCallback ## [SPEC TRANSPORT §8.4] continuous `notAfter` timer
    expiresMono: Moment
      ## the same deadline on the monotonic clock, fixed once at establishment
      ## and so immune to wall-clock rollback; meaningful with `deadlineSec`
    deadlineSec: int64 ## earliest `notAfter` (POSIX seconds), 0 if none
    certExpired: bool

  TlsFrame* = ref object
    ## One TRANSPORT §2.1 frame body read from a stream. It is handed over by
    ## reference, so the stream and its futures keep no copy: the body is the
    ## caller's to erase when it holds a marked payload (`wipe`).
    body*: seq[byte]

  StreamHandler* = proc(s: TlsStream): Future[void] {.async: (raises: []), gcsafe.}
    ## Owns an accepted stream; the listener closes it when this returns.

  FailureHook* = proc(f: HandshakeFailure) {.gcsafe, raises: [].}
    ## [G571] Told of each handshake a listener saw fail, and of each
    ## connection it closed unread over a bound (`fcOverBound`). It names no
    ## peer: no failed handshake authenticated one (RUN-0587).

  TlsListener* = ref object
    server: StreamServer
    adopted: cint
      ## [G411] a listening socket another process bound (`serveAdopted`);
      ## -1 for `server`
    ctx: TlsContext
    check: PeerCheck
    signer: Signer
    cfg: TlsConfig
    onStream: StreamHandler
    acceptor: Future[void].Raising([])
    tasks: seq[Future[void].Raising([])]
    handshaking: seq[TlsStream]
    registry: StreamRegistry
    shared: SharedUse
    closing: bool
    refusedOverBound: int
    failedHandshakes: int
    lastFailure: string
    onFailure: FailureHook

# The registry ------------------------------------------------------------------------

proc newStreamRegistry*(): StreamRegistry =
  StreamRegistry(streams: @[])

proc add(r: StreamRegistry, s: TlsStream) =
  if r != nil:
    r.streams.add(s)

proc remove(r: StreamRegistry, s: TlsStream) =
  if r == nil:
    return
  for i in 0 ..< r.streams.len:
    if r.streams[i] == s:
      r.streams.del(i)
      return

proc len*(r: StreamRegistry): int =
  if r == nil: 0 else: r.streams.len

# What a stream holds -----------------------------------------------------------------

proc newSharedUse(cfg: TlsConfig): SharedUse =
  if cfg.sharedLimit > 0:
    SharedUse(limit: cfg.sharedLimit)
  else:
    nil

proc outputRetained*(s: TlsStream): int =
  ## Ciphertext sealed and not yet sent: what `writeBound` limits.
  s.engine.pendingOutput + s.inFlight

proc charge(s: TlsStream, input = 0, output = 0): int =
  ## What the stream draws on the shared limit, with `input` and `output` bytes
  ## on top: the Transport input and output it holds, beyond its own
  ## `FirstPieceLen`. Output counts at its buffer's peak, which is what the
  ## buffer holds until it is empty; new output first fills that.
  let held =
    s.body.len + s.readyLen + s.handedLen + s.comingLen + input +
    max(s.engine.outputPeak, s.outputRetained + output)
  max(held - FirstPieceLen, 0)

proc hasRoom(s: TlsStream, input = 0, output = 0): bool =
  ## [SPEC TRANSPORT §8.6 (TRN-0381)] Whether the stream may hold `input` and
  ## `output` bytes more; asked before they are allocated.
  if s.shared == nil:
    return true
  let wanted = s.charge(input, output)
  wanted <= s.charged or s.shared.used - s.charged + wanted <= s.shared.limit

proc account(s: TlsStream) =
  ## Brings the shared count up to what the stream holds now.
  if s.shared != nil:
    let now = s.charge()
    s.shared.used += now - s.charged
    s.charged = now

# The driver --------------------------------------------------------------------------

proc newStream(
    e: TlsEngine, tr: StreamTransport, cfg: TlsConfig, signer: Signer
): TlsStream =
  TlsStream(
    engine: e,
    tr: tr,
    cfg: cfg,
    signer: signer,
    inEvent: newAsyncEvent(),
    spaceEvent: newAsyncEvent(),
    outLock: newAsyncLock(),
    firstReadPending: cfg.firstFrameLimit > 0,
    firstWritePending: cfg.firstFrameLimit > 0,
    profile: (if cfg.alpn.len > 0: cfg.alpn else: TlsTcpProfile),
    ready: initDeque[TlsFrame](),
    readBuf: newSeq[byte](16 * 1024),
    binding: @[],
  )

proc release(s: TlsStream) {.async: (raises: []).}

proc pump(s: TlsStream) {.async: (raises: []).} =
  ## The one reader of the transport: ciphertext into the engine, holding back
  ## while `readBound` bytes wait unconsumed. Teardown ends that wait.
  var buf = newSeq[byte](16 * 1024)
  try:
    while true:
      while s.engine.inputBuffered >= s.cfg.readBound and not s.closed:
        s.spaceEvent.clear()
        await s.spaceEvent.wait()
      if s.closed:
        break
      let n =
        when defined(windows):
          if s.winTr != nil:
            await s.winTr.readOnce(addr buf[0], buf.len)
          else:
            await s.tr.readOnce(addr buf[0], buf.len)
        else:
          await s.tr.readOnce(addr buf[0], buf.len)
      if n == 0:
        break
      s.engine.feed(buf.toOpenArray(0, n - 1))
      inc s.fed
      s.inEvent.fire()
  except CancelledError:
    discard
  except TransportError:
    discard
  s.eof = true
  s.engine.feedEnd()
  s.inEvent.fire()

proc waitIn(s: TlsStream, seen: int) {.async: (raises: [CancelledError]).} =
  ## Until input fed after `seen`, the end of the input, certificate expiry, or close.
  while s.fed == seen and not s.eof and not s.certExpired and not s.closed and
      not s.closing:
    s.inEvent.clear()
    await s.inEvent.wait()

proc flush(s: TlsStream, wait = false) {.async: (raises: [CancelledError, TlsError]).} =
  ## Sends what the engine produced, in order. A flush that finds another one
  ## running returns: that one drains what was added meanwhile (it looks again
  ## before it lets go, with no await between), so a reader never waits on a
  ## writer that waits on the peer. `wait` waits for its turn instead (writers,
  ## shutdown), which is the writers' backpressure. A peer that takes no
  ## `ProgressLen` bytes within `progressWaitMs` ends the stream.
  if s.engine.pendingOutput == 0 and not wait:
    return
  if s.outLock.locked and not wait:
    return
  await s.outLock.acquire()
  template written(sent: untyped) =
    if s.cfg.progressWaitMs > 0:
      discard await sent.wait(milliseconds(s.cfg.progressWaitMs))
    else:
      discard await sent

  try:
    if s.closed: # its engine is freed, or soon is, and then says nothing waits
      raise newException(TlsError, "write: closed")
    while true:
      let chunk = s.engine.takeOutput(ProgressLen)
      if chunk.len == 0:
        break
      s.inFlight = chunk.len
      when defined(windows):
        if s.winTr != nil:
          written s.winTr.write(chunk)
        else:
          written s.tr.write(chunk)
      else:
        written s.tr.write(chunk)
      s.inFlight = 0
      s.account()
  except TransportError as x:
    raise newException(TlsError, "write: " & x.msg)
  except AsyncTimeoutError:
    asyncSpawn s.release() # part of a record may be sent: nothing can follow it
    raise newException(TlsError, "write: the peer does not read")
  finally:
    s.inFlight = 0
    s.account()
    try:
      s.outLock.release()
    except AsyncLockError:
      discard

proc fails(s: TlsStream, f: HandshakeFailure) =
  ## [G571] The handshake failed: said once, with the first cause. [IMPL-DECISION G1433]
  ## This comes before the alert goes out and before the connection is closed. So whoever
  ## stops a listener after a peer learned of its refusal finds the failure counted.
  let tell = s.onFailure
  s.onFailure = nil
  if tell != nil:
    tell(f)

when defined(lcnTestHooks):
  var refusedPauseMsForTests: array[TlsRole, Atomic[int]]

  proc setRefusedPauseForTests*(role: TlsRole, ms: int) =
    ## Test hook [G1433]: a stream of `role` waits so long after the alert, and again after
    ## its connection's close, as when the machine takes the processor away there. From
    ## these two moments on the peer can know that its handshake failed. What was not
    ## counted before them is lost to a stop.
    refusedPauseMsForTests[role].store(ms)

  proc peerKnows(s: TlsStream) {.async: (raises: []).} =
    let ms = refusedPauseMsForTests[s.engine.role].load
    if ms > 0:
      await noCancel sleepAsync(milliseconds(ms))

proc handshake(s: TlsStream) {.async: (raises: [CancelledError, TlsError]).} =
  while true:
    if s.closed or s.closing:
      raise newException(TlsError, "handshake: closed")
    let seen = s.fed
    case s.engine.advance()
    of prEstablished:
      s.spaceEvent.fire()
      await s.flush()
      return
    of prNeedInput:
      s.spaceEvent.fire()
      await s.flush()
      await s.waitIn(seen)
    of prNeedSignature:
      await s.flush()
      let (role, alg, input) = s.engine.signRequest()
      let answer = await s.signer(role, alg, input)
      s.engine.answerSignature(answer)
    of prFailed:
      let why = s.engine.failure
      s.fails(s.engine.failureCause())
      try:
        await s.flush() # the alert, if there is one
      except TlsError:
        discard
      when defined(lcnTestHooks):
        await s.peerKnows()
      raise newException(TlsError, why)

proc wipePlaintext(s: TlsStream) =
  ## [DECISIONS G276; INTERFACE l.361] The carrier's own copies of decrypted
  ## data, erased before they are released: the read buffer, a partial frame
  ## and frames read but not taken. A frame `readFrame` returned is the
  ## caller's.
  wipe(s.readBuf)
  wipe(s.body)
  for f in s.ready:
    wipe(f.body)
  s.ready.clear()
  s.readyLen = 0
  s.handedLen = 0
  s.comingLen = 0
  s.inBody = false
  s.bodyLen = 0
  s.prefixLen = 0

proc release(s: TlsStream) {.async: (raises: []).} =
  ## Closes the transport first (that ends the reader), waits for the reader
  ## within `closeWaitMs`, then frees the engine. Safe to repeat.
  if s.closed:
    return
  s.closed = true
  s.onFailure = nil
  if s.expiryTimer != nil:
    clearTimer(s.expiryTimer)
    s.expiryTimer = nil
  s.registry.remove(s)
  s.inEvent.fire()
  s.spaceEvent.fire() # a reader held back by `readBound` has no input to end it
  when defined(windows):
    if s.winTr != nil:
      await s.winTr.closeWait()
    elif s.tr != nil:
      await s.tr.closeWait()
  else:
    await s.tr.closeWait()
  when defined(lcnTestHooks):
    await s.peerKnows()
  if s.reader != nil and not s.reader.finished:
    try:
      discard await s.reader.withTimeout(milliseconds(s.cfg.closeWaitMs))
    except CancelledError:
      discard
  wipe(s.binding)
  s.wipePlaintext()
  s.engine.free()
  s.account() # nothing is held any more

proc startDriver(s: TlsStream) =
  s.reader = s.pump()

proc close*(s: TlsStream) {.async: (raises: []).}

const
  MaxCertTimerStepMs = 86_400_000'i64 ## 24 h step so timers never overflow
  MaxCertLeftMs = 100 * 365 * 86_400_000'i64
    ## [IMPL; G1340] the longest monotonic deadline set, 100 years: until a
    ## `notAfter` in the year 9999 there are more nanoseconds than an int64 holds

when defined(lcnTestHooks):
  var
    wallOffsetMsForTests: Atomic[int64]
    certTimerStepMsForTests: Atomic[int64] ## 0: `MaxCertTimerStepMs`

  proc setTlsWallOffsetMsForTests*(ms: int64) =
    ## Test hook: moves the wall clock the certificate expiry reads.
    wallOffsetMsForTests.store(ms)

  proc setCertTimerStepMsForTests*(ms: int64) =
    ## Test hook: the expiry timer's step, so that a certificate can have
    ## more than one step left without a day passing; 0 restores the default.
    certTimerStepMsForTests.store(ms)

proc nowWallMs(): int64 =
  let t = getTime()
  result = t.toUnix() * 1000 + int64(t.nanosecond div 1_000_000)
  when defined(lcnTestHooks):
    result += wallOffsetMsForTests.load

proc certTimerStepMs(): int64 =
  result = MaxCertTimerStepMs
  when defined(lcnTestHooks):
    if certTimerStepMsForTests.load > 0:
      result = certTimerStepMsForTests.load

proc certLeftMs(s: TlsStream): int64 =
  ## [SPEC TRANSPORT §8.4 (TRN-0462)] What is left until the earlier `notAfter`
  ## by the clock that says less: the wall clock may be set back without
  ## keeping the stream longer, and set forward it ends the stream sooner.
  min((s.expiresMono - Moment.now()).milliseconds, s.deadlineSec * 1000 - nowWallMs())

proc armCertExpiry(s: TlsStream): bool {.gcsafe.} =
  ## [SPEC TRANSPORT §8.4] Computes earliest `notAfter` across verified peer
  ## cert chain + own certificate and arms a monotonic timer that terminates
  ## the stream no later than `notAfter` (immune to wall-clock rollback).
  var deadline = 0'i64
  if s.engine.peer.notAfter > 0:
    deadline = s.engine.peer.notAfter
  if s.engine.ownNotAfter > 0 and (deadline == 0 or s.engine.ownNotAfter < deadline):
    deadline = s.engine.ownNotAfter
  if deadline <= 0:
    return true
  s.deadlineSec = deadline
  let remMs = min(deadline * 1000 - nowWallMs(), MaxCertLeftMs)
  if remMs <= 0:
    s.certExpired = true
    return false
  s.expiresMono = Moment.fromNow(milliseconds(remMs))
  proc onTick(udata: pointer) {.gcsafe, raises: [].} =
    s.expiryTimer = nil
    if s.closed or s.closing:
      return
    let left = s.certLeftMs
    if left <= 0:
      s.certExpired = true
      s.inEvent.fire()
      asyncSpawn s.close()
      return
    s.expiryTimer =
      setTimer(Moment.fromNow(milliseconds(min(left, certTimerStepMs()))), onTick)

  s.expiryTimer =
    setTimer(Moment.fromNow(milliseconds(min(remMs, certTimerStepMs()))), onTick)
  true

proc certHasExpired(s: TlsStream): bool =
  if not s.certExpired and s.deadlineSec > 0 and s.certLeftMs <= 0:
    s.certExpired = true
  s.certExpired

proc establish(
    s: TlsStream
): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
  ## The handshake within the deadline; on failure the cause is said (`fails`) and the
  ## stream is released.
  s.startDriver()
  var failure = ""
  try:
    await s.handshake().wait(milliseconds(s.cfg.handshakeTimeoutMs))
    if not s.armCertExpiry():
      failure = "certificate expired at handshake completion"
      s.fails(HandshakeFailure(cause: fcAuthentication, step: Opt.some(6)))
    else:
      let b = s.engine.channelBinding()
      if b.isErr:
        failure = b.error
        s.fails(HandshakeFailure(cause: fcLocal))
      else:
        s.binding = b.get
  except AsyncTimeoutError:
    failure = "handshake: no answer within " & $s.cfg.handshakeTimeoutMs & " ms"
    s.fails(HandshakeFailure(cause: fcTimeout))
  except TlsError as x:
    failure = x.msg
    s.fails(s.engine.failureCause())
  except CancelledError as x:
    await s.release()
    raise x
  if failure.len > 0:
    await s.release()
    return err(failure)
  ok()

proc enter(s: TlsStream, r: StreamRegistry): Result[void, string] =
  ## [SPEC TRANSPORT §8.4 (TRN-0463, TRN-0464)] Registers an established stream
  ## after judging its peer once more: trust may have changed since the check
  ## in the handshake, and a trust update sweeps registered streams only. There
  ## is no wait between the two, so an update finds the stream registered or
  ## is what it is judged against. On a refusal the cause is said (`fails`) and the
  ## stream is to be released.
  let judged = s.engine.recheckPeer()
  if judged.isErr:
    s.fails(s.engine.failureCause())
    return judged
  s.onFailure = nil
  s.registry = r
  r.add(s)
  ok()

# Streams -----------------------------------------------------------------------------

proc peer*(s: TlsStream): PeerIdentity =
  ## [SPEC TRANSPORT §8.4.1] who the peer authenticated as (5-7a checks it
  ## against the route, l.1195-1196).
  s.engine.peer

proc engine*(s: TlsStream): TlsEngine =
  ## The connection's engine, for what it reports (version, algorithms).
  s.engine

proc isClosed*(s: TlsStream): bool =
  s.closed

proc certDeadlineMs*(s: TlsStream): Opt[uint64] =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.16] Earliest verified peer
  ## leaf/intermediate or own certificate `notAfter` in whole Unix milliseconds.
  if s != nil and s.deadlineSec > 0:
    Opt.some(uint64(s.deadlineSec) * 1000'u64)
  else:
    Opt.none(uint64)

proc takeChannelBinding*(s: TlsStream): Result[seq[byte], string] =
  ## [SPEC TRANSPORT §8.4.1] l.1264-1275: the connection's 32-byte
  ## `tls-exporter` value, given once: to the provider's ticket redemption or
  ## the caller's route session. It lives in this stream only and is wiped at
  ## close; nothing moves it to another connection (l.1269).
  if s.closed:
    return err("closed")
  if s.bindingTaken:
    return err("the channel binding was already taken")
  s.bindingTaken = true
  ok(s.binding)

proc exportKeyingMaterial*(
    s: TlsStream, label: string, context: openArray[byte], outLen = OpenProviderProofLen
): Result[seq[byte], string] =
  ## [SPEC TRANSPORT §8.4.3.4; PLAN-C3] Derives RFC 8446 §7.5 TLS 1.3 exporter
  ## bytes from this live established TLS stream.
  if s == nil or s.closed or s.closing or s.certHasExpired():
    return err("closed")
  s.engine.exportKeyingMaterial(label, context, outLen)

proc profile*(s: TlsStream): string =
  if s == nil: TlsTcpProfile else: s.profile

# A silent peer ------------------------------------------------------------------------

var optionSaid: array[TcpOption, Atomic[bool]]
  ## [G1353] the options this process already said it could not set

when defined(lcnTestHooks):
  var refusedOptionForTests: Atomic[int] ## 1 + a `TcpOption`; 0: none

  proc refuseTcpOptionForTests*(o: Opt[TcpOption]) =
    ## Test hook: `o` is refused, as by a system without it, and what this
    ## process said about refused options is forgotten.
    refusedOptionForTests.store(
      if o.isSome:
        1 + ord(o.get)
      else:
        0
    )
    for said in optionSaid.mitems:
      said.store(false)

proc setOption(fd: cint, o: TcpOption, value: int): Result[void, string] =
  when defined(lcnTestHooks):
    if refusedOptionForTests.load == 1 + ord(o):
      return err("refused by the test")
  tcpSet(fd, o, value)

proc setOptions(s: TlsStream, options: openArray[(TcpOption, int)]): seq[string] =
  ## Sets each of `options`. One that the system does not have, or refuses, ends
  ## nothing: the answer names it, once a process.
  if s.closed:
    return # the descriptor may be another connection's by now
  let fd =
    when defined(windows):
      if s.winTr != nil:
        s.winTr.fd
      else:
        cint(s.tr.fd)
    else:
      cint(s.tr.fd)
  for (o, value) in options:
    let r = setOption(fd, o, value)
    if r.isErr and not optionSaid[o].exchange(true):
      result.add(
        "the socket option " & $o & " cannot be set (" & r.error &
          "): a peer that no longer answers is found later"
      )

proc keepAlive*(s: TlsStream): seq[string] =
  ## [SPEC TRANSPORT §8.4.3.1; PLAN-C4; G1353] TCP keep-alive, for both ends
  ## of an Open Admission connection: an idle one is kept up, and one whose peer
  ## no longer answers ends. Returns what to say about options that could not be
  ## set (`setOptions`).
  s.setOptions(
    [
      (tcKeepIdle, s.cfg.keepAliveIdleMs),
      (tcKeepInterval, s.cfg.keepAliveIntervalMs),
      (tcKeepCount, s.cfg.keepAliveProbes),
      (tcKeepAlive, 1),
    ]
  )

proc limitUnacknowledged*(s: TlsStream): seq[string] =
  ## [IMPL; G1353] Ends the connection when data sent stays unacknowledged for
  ## `unacknowledgedMs`: Linux sends no keep-alive probe meanwhile. For a Control
  ## connection only. On Linux the limit also ends a connection whose peer
  ## answers but has no room for more, and a provider session's consumer may take
  ## its events that late. Returns what `keepAlive` does.
  s.setOptions([(tcUserTimeout, s.cfg.unacknowledgedMs)])

proc close*(s: TlsStream) {.async: (raises: []).} =
  ## close_notify when the connection is still sound, then the transport.
  if s.closed or s.closing:
    return
  s.closing = true
  if s.engine.established and s.engine.failure.len == 0:
    s.engine.shutdown()
    try:
      await s.flush(wait = true).wait(milliseconds(s.cfg.closeWaitMs))
    except CatchableError:
      discard
  await s.release()

func protocolErrorBody*(code: ErrorCode): seq[byte] =
  ## [SPEC TRANSPORT §1.3, §2.3] A ProtocolError without message or detail.
  encodeCbor(
    toCbor(Message(kind: mkProtocolError, protocolError: InvocationFailure(code: code)))
  )

proc wipe*(f: TlsFrame) =
  ## Erases a frame's body.
  if f != nil:
    wipe(f.body)

proc growBody(s: TlsStream): bool =
  ## [SPEC TRANSPORT §8.6 (TRN-0381); G1344] Allocates the next piece of the body
  ## being read: `FirstPieceLen` at first, then as much again as has arrived,
  ## and never past the declared length. The bytes move to it and the piece they
  ## were in is erased before it is released, so no unerased copy is left behind
  ## (G276). The shared count has only the new piece: one listener copies one
  ## body at a time. False, with nothing changed, when there is no room.
  let size = min(s.bodyWant, max(FirstPieceLen, 2 * s.body.len))
  if not s.hasRoom(size - s.body.len):
    return false
  var piece = newSeq[byte](size)
  if s.bodyLen > 0:
    copyMem(addr piece[0], addr s.body[0], s.bodyLen)
  swap(s.body, piece)
  wipe(piece)
  s.account()
  true

type InputRefusal = tuple[code: ErrorCode, why: string]

proc absorb(s: TlsStream, data: openArray[byte]): Result[void, InputRefusal] =
  ## Splits decrypted bytes into frames. A length over `frameLimit` fails before
  ## anything is allocated (TRANSPORT §2.1, §8.3); one within it is only a claim,
  ## so the body grows as its bytes arrive (`growBody`).
  const noRoom: InputRefusal =
    (ecTransport, "the listener's connections hold all the memory they share")
  var i = 0
  while i < data.len:
    if not s.inBody:
      let take = min(4 - s.prefixLen, data.len - i)
      copyMem(addr s.prefix[s.prefixLen], unsafeAddr data[i], take)
      s.prefixLen += take
      i += take
      if s.prefixLen < 4:
        break
      s.prefixLen = 0
      let activeLimit =
        if s.firstReadPending: s.cfg.firstFrameLimit else: s.cfg.frameLimit
      let n = parsePrefix(s.prefix, activeLimit)
      if n.isErr:
        return err(
          (
            ecInvalidParams,
            "a frame of " & $n.error.declared & " bytes is over the limit",
          )
        )
      s.firstReadPending = false
      s.bodyWant = int(n.get)
      s.bodyLen = 0
      s.inBody = true
      if not s.growBody():
        return err(noRoom)
    else:
      if s.bodyLen == s.body.len and not s.growBody():
        return err(noRoom)
      let take = min(s.body.len - s.bodyLen, data.len - i)
      if take > 0:
        copyMem(addr s.body[s.bodyLen], unsafeAddr data[i], take)
        s.bodyLen += take
        i += take
    if s.inBody and s.bodyLen == s.bodyWant:
      s.ready.addLast(TlsFrame(body: move s.body))
      s.body = @[]
      s.readyLen += s.bodyWant
      s.inBody = false
  ok()

proc sealFrame(s: TlsStream, body: openArray[byte]): Result[void, string] {.gcsafe.}

proc refuseInput(s: TlsStream, r: InputRefusal) =
  ## The stream reads no further: what it held of the frame is erased, and
  ## ProtocolError `r.code` is the last frame sealed, which `close` sends.
  wipe(s.body)
  s.inBody = false
  s.account()
  discard s.sealFrame(protocolErrorBody(r.code))
  s.framingError = r.why # after the frames before it

proc readFrame*(
    s: TlsStream
): Future[Result[Opt[TlsFrame], string]] {.async: (raises: [CancelledError]).} =
  ## The next TRANSPORT §2.1 frame; none at a clean end (close_notify). An end
  ## without close_notify, a TLS failure or a frame over `frameLimit` is an
  ## error, after which the stream is to be closed. The frame is the caller's,
  ## to erase when it holds a marked payload.
  ##
  ## [SPEC TRANSPORT l.367-368 (TRN-0054, TRN-0055)] Of a frame over `frameLimit`
  ## nothing is read but its prefix. ProtocolError INVALID_PARAMS is the last
  ## frame sealed, which `close` sends.
  ##
  ## [SPEC TRANSPORT §8.6 (TRN-0378, TRN-0383); G1344] A body that `sharedLimit`
  ## has no room for, or that stops arriving (`progressWaitMs`, counted while
  ## this waits for input), ends the stream the same way with TRANSPORT_ERROR,
  ## as the local carrier's bounds do.
  ##
  ## [SPEC TRANSPORT §8.4 (TRN-0465)] Once the stream is closing it hands over
  ## no frame, those already read included.
  var
    mark = -1 ## `bodyLen` at the start of the progress window; -1: none begun
    due: Moment ## when it ends
  s.handedLen = 0
  s.account()
  while true:
    if s.certHasExpired():
      asyncSpawn s.close()
      return err("certificate expired")
    if s.closed or s.closing:
      return err("closed")
    if s.ready.len > 0:
      let f = s.ready.popFirst()
      s.readyLen -= f.body.len
      s.handedLen = f.body.len
      return ok(Opt.some(f))
    if s.framingError.len > 0:
      return err(s.framingError)
    let seen = s.fed
    let o = s.engine.readApp(s.readBuf)
    s.spaceEvent.fire()
    case o.kind
    of rdData:
      let got = s.absorb(s.readBuf.toOpenArray(0, o.n - 1))
      if got.isErr:
        s.refuseInput(got.error)
    of rdNeedInput:
      try:
        await s.flush()
      except TlsError as x:
        return err(x.msg)
      if s.cfg.progressWaitMs == 0 or not s.inBody:
        await s.waitIn(seen)
        continue
      let now = Moment.now()
      if mark < 0 or (now >= due and s.bodyLen - mark >= ProgressLen):
        mark = s.bodyLen
        due = now + milliseconds(s.cfg.progressWaitMs)
      elif now >= due:
        s.refuseInput((ecTransport, "the rest of a frame does not arrive"))
        continue
      try:
        await s.waitIn(seen).wait(due - now)
      except AsyncTimeoutError:
        discard # looked at above
    of rdClosed:
      if s.inBody or s.prefixLen > 0:
        return err("the peer closed inside a frame")
      return ok(Opt.none(TlsFrame))
    of rdFailed:
      return err(s.engine.failure)

proc expectFrame*(s: TlsStream, len: int): bool =
  ## [SPEC TRANSPORT §8.6 (TRN-0381); G1344] Counts a frame of `len` bytes that
  ## is about to be read elsewhere and written here, a local leg's, in place of
  ## the one before it. False: `sharedLimit` has no room for it, or the stream
  ## has ended and gives nothing back any more.
  s.comingLen = 0
  s.account()
  if s.closed or not s.hasRoom(len):
    return false
  s.comingLen = len
  s.account()
  true

proc sealFrame(s: TlsStream, body: openArray[byte]): Result[void, string] =
  ## Hands one frame to the engine, which seals it into records, and erases
  ## the framed copy. [SPEC TRANSPORT §8.6] A frame that would pass `writeBound`
  ## while earlier output waits, or that `sharedLimit` has no room for, is
  ## refused before anything is sealed.
  if s.certHasExpired():
    asyncSpawn s.close()
    return err("certificate expired")
  if s.closed or s.closing:
    return err("closed")
  if s.framingError.len > 0:
    return err(s.framingError)
  let activePeerLimit =
    if s.firstWritePending: s.cfg.firstFrameLimit else: s.cfg.peerFrameLimit
  if not fits(body.len, activePeerLimit):
    return err("a frame of " & $body.len & " bytes is over the peer's limit")
  let retained = s.outputRetained
  if retained > 0 and retained + body.len > s.cfg.writeBound:
    return err("output bound: " & $retained & " bytes wait to be sent")
  if not s.hasRoom(output = 4 + body.len):
    return err("the listener's connections hold all the memory they share")
  var f = frame(body, activePeerLimit)
  if f.isErr:
    return err("a frame of " & $body.len & " bytes is over the peer's limit")
  s.firstWritePending = false
  let written = s.engine.writeApp(f.get)
  wipe(f.get)
  s.account()
  written

proc flushWritten(
    s: TlsStream
): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
  try:
    await s.flush(wait = true)
  except TlsError as x:
    return err(x.msg)
  ok()

proc writeFrame*(
    s: TlsStream, body: openArray[byte]
): Future[Result[void, string]].Raising([CancelledError]) =
  ## One TRANSPORT §2.1 frame; the future completes once earlier output has
  ## been sent. `body` is sealed before this returns, so the carrier keeps no
  ## plaintext copy of it; `body` stays the caller's. Past `writeBound` it
  ## fails with nothing sealed, and the stream stays usable.
  let sealed = s.sealFrame(body)
  if sealed.isErr:
    let failed =
      Future[Result[void, string]].Raising([CancelledError]).init("tls.writeFrame")
    failed.complete(sealed)
    return failed
  s.flushWritten()

# Connecting --------------------------------------------------------------------------

when defined(posix):
  from std/posix as px import nil

  when defined(macosx) or defined(ios):
    var SO_NOSIGPIPE {.importc: "SO_NOSIGPIPE", header: "<sys/socket.h>".}: cint

  proc setNoSigpipe(fd: cint) =
    ## [G340, G125 (b)] On Darwin/iOS, keep TCP writes from raising SIGPIPE
    ## without altering the process's signal disposition.
    when defined(macosx) or defined(ios):
      if fd >= 0:
        var one: cint = 1
        discard px.setsockopt(
          px.SocketHandle(fd),
          px.SOL_SOCKET,
          SO_NOSIGPIPE,
          addr one,
          px.SockLen(sizeof(one)),
        )
    else:
      discard fd

proc connectTcp(
    address: TlsTcpAddress
): Future[Result[StreamTransport, string]] {.async: (raises: [CancelledError]).} =
  ## Tries `host`'s addresses in resolver order while TCP connect fails.
  var addrs: seq[TransportAddress] = @[]
  try:
    addrs = resolveTAddress(address.host, Port(address.port))
  except TransportAddressError as x:
    return err("cannot resolve " & address.host & ": " & x.msg)
  var last = "no address for " & address.host
  for ta in addrs:
    try:
      let tr = await connect(ta, flags = {SocketFlags.TcpNoDelay})
      when defined(posix):
        setNoSigpipe(cint(tr.fd))
      return ok(tr)
    except TransportError as x:
      last = "cannot connect to " & $ta & ": " & x.msg
  err(last)

proc connect*(
    address: TlsTcpAddress,
    ctx: TlsContext,
    peerCheck: PeerCheck,
    signer: Signer,
    config: TlsConfig,
    registry: StreamRegistry = nil,
    onFailure: FailureHook = nil,
): Future[Result[TlsStream, string]] {.async: (raises: [CancelledError]).} =
  ## [SPEC TRANSPORT §8.4.1] A client stream to `address`, authenticated by
  ## `peerCheck` (which names the Runtime it must be, l.1226-1227). Any TLS failure
  ## ends the attempt: nothing else is tried (l.1202-1204).
  ?config.check()
  ?address.check()
  if ctx == nil or ctx.role != tlsClient:
    return err("a client stream needs a client context")
  let e = newEngine(ctx, peerCheck, address.serverName).valueOr:
    if onFailure != nil:
      onFailure(HandshakeFailure(cause: fcLocal))
    return err(error)
  var trr = Result[StreamTransport, string].err("not connected")
  var timedOut = false
  try:
    trr = await connectTcp(address).wait(milliseconds(config.handshakeTimeoutMs))
  except AsyncTimeoutError:
    timedOut = true
    trr = Result[StreamTransport, string].err(
      "cannot connect within " & $config.handshakeTimeoutMs & " ms"
    )
  except CancelledError as x:
    e.free()
    raise x
  if trr.isErr:
    e.free()
    if onFailure != nil:
      onFailure(HandshakeFailure(cause: if timedOut: fcTimeout else: fcTls))
    return err(trr.error)
  let s = newStream(e, trr.get, config, signer)
  s.onFailure = onFailure
  let est = await s.establish()
  if est.isErr:
    return err(est.error)
  let entered = s.enter(registry)
  if entered.isErr:
    await s.release()
    return err(entered.error)
  ok(s)

# Listening ---------------------------------------------------------------------------

proc removeTask(l: TlsListener, f: Future[void].Raising([])) =
  for i in 0 ..< l.tasks.len:
    if l.tasks[i] == f:
      l.tasks.del(i)
      return

proc trackTask(l: TlsListener, f: Future[void].Raising([])) =
  ## A connection's place, held until its own task ends. The callback has this
  ## call's `f`: one made in an accept loop would share the loop's variable,
  ## which names a later connection by then.
  l.tasks.add(f)
  f.addCallback(
    proc(udata: pointer) {.gcsafe, raises: [].} =
      l.removeTask(f)
  )

proc removeHandshaking(l: TlsListener, s: TlsStream) =
  for i in 0 ..< l.handshaking.len:
    if l.handshaking[i] == s:
      l.handshaking.del(i)
      return

proc report(l: TlsListener, f: HandshakeFailure) =
  ## [G571] Tells `onFailure`, unless the listener is closing: a handshake its
  ## close ended is not a failure to report.
  if l.onFailure != nil and not l.closing:
    l.onFailure(f)

proc serveOne(l: TlsListener, tr: StreamTransport) {.async: (raises: []).} =
  let er = newEngine(l.ctx, l.check)
  if er.isErr:
    inc l.failedHandshakes
    l.lastFailure = er.error
    l.report(HandshakeFailure(cause: fcLocal))
    await tr.closeWait()
    return
  let s = newStream(er.get, tr, l.cfg, l.signer)
  s.shared = l.shared
  s.onFailure = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
    l.report(f)
  l.handshaking.add(s)
  var done = Result[void, string].err("cancelled")
  try:
    done = await s.establish()
  except CancelledError:
    discard
  l.removeHandshaking(s)
  if done.isOk:
    if l.closing:
      await s.close()
      return
    done = s.enter(l.registry)
    if done.isErr:
      await s.release()
  if done.isErr:
    inc l.failedHandshakes
    l.lastFailure = done.error
    return
  await l.onStream(s)
  await s.close()

proc acceptLoop(l: TlsListener) {.async: (raises: []).} =
  while not l.closing:
    var tr: StreamTransport = nil
    try:
      tr = await l.server.accept()
    except CancelledError:
      return
    except TransportError:
      if l.closing:
        return
      continue
    if l.closing:
      await tr.closeWait()
      return
    when defined(posix):
      setNoSigpipe(cint(tr.fd))
    if l.handshaking.len >= l.cfg.maxHandshakes or l.tasks.len >= l.cfg.maxConnections:
      # Over a bound (TRANSPORT §8.6): closed at once, unread.
      inc l.refusedOverBound
      l.report(HandshakeFailure(cause: fcOverBound))
      await tr.closeWait()
      continue
    l.trackTask(l.serveOne(tr))

when defined(posix):
  proc readable(
      fd: AsyncFD
  ): Future[void] {.async: (raw: true, raises: [CancelledError]).} =
    ## Completes once `fd` can be read (a connection waits to be accepted).
    let f = Future[void].Raising([CancelledError]).init("tls.readable")
    proc ready(udata: pointer) {.gcsafe, raises: [].} =
      discard removeReader2(fd)
      if not f.finished:
        f.complete()

    if addReader2(fd, ready).isErr:
      f.complete()
    f.cancelCallback = proc(udata: pointer) {.gcsafe, raises: [].} =
      discard removeReader2(fd)
    f

  proc acceptAdopted(l: TlsListener) {.async: (raises: []).} =
    ## As `acceptLoop`, on a socket this process did not bind: each accepted
    ## connection becomes a stream transport of its own descriptor.
    let fd = AsyncFD(l.adopted)
    while not l.closing:
      try:
        await readable(fd)
      except CancelledError:
        return
      while not l.closing:
        let c = px.accept(px.SocketHandle(l.adopted), nil, nil)
        if cint(c) < 0:
          break # EAGAIN, or a connection that went away before its accept
        let one: cint = 1
        discard px.setsockopt(
          c, px.IPPROTO_TCP, px.TCP_NODELAY, unsafeAddr one, px.SockLen(sizeof(one))
        )
        setNoSigpipe(cint(c))
        discard px.fcntl(cint(c), px.F_SETFD, px.FD_CLOEXEC)
        # Linux does not pass O_NONBLOCK on from the listening socket.
        let fl = px.fcntl(cint(c), px.F_GETFL)
        if fl < 0 or px.fcntl(cint(c), px.F_SETFL, fl or px.O_NONBLOCK) < 0:
          discard px.close(cint(c))
          continue
        if l.handshaking.len >= l.cfg.maxHandshakes or
            l.tasks.len >= l.cfg.maxConnections:
          inc l.refusedOverBound
          l.report(HandshakeFailure(cause: fcOverBound))
          discard px.close(cint(c))
          continue
        let tr = fromPipe2(AsyncFD(c)).valueOr:
          discard px.close(cint(c))
          continue
        l.trackTask(l.serveOne(tr))

elif defined(windows):
  proc newStreamWin(
      e: TlsEngine, tr: WinSocketStream, cfg: TlsConfig, signer: Signer
  ): TlsStream =
    TlsStream(
      engine: e,
      winTr: tr,
      cfg: cfg,
      signer: signer,
      inEvent: newAsyncEvent(),
      spaceEvent: newAsyncEvent(),
      outLock: newAsyncLock(),
      firstReadPending: cfg.firstFrameLimit > 0,
      firstWritePending: cfg.firstFrameLimit > 0,
      profile: (if cfg.alpn.len > 0: cfg.alpn else: TlsTcpProfile),
      ready: initDeque[TlsFrame](),
      readBuf: newSeq[byte](16 * 1024),
      binding: @[],
    )

  proc serveOneWin(l: TlsListener, tr: WinSocketStream) {.async: (raises: []).} =
    let er = newEngine(l.ctx, l.check)
    if er.isErr:
      inc l.failedHandshakes
      l.lastFailure = er.error
      l.report(HandshakeFailure(cause: fcLocal))
      await tr.closeWait()
      return
    let s = newStreamWin(er.get, tr, l.cfg, l.signer)
    s.shared = l.shared
    s.onFailure = proc(f: HandshakeFailure) {.gcsafe, raises: [].} =
      l.report(f)
    l.handshaking.add(s)
    var done = Result[void, string].err("cancelled")
    try:
      done = await s.establish()
    except CancelledError:
      discard
    l.removeHandshaking(s)
    if done.isOk:
      if l.closing:
        await s.close()
        return
      done = s.enter(l.registry)
      if done.isErr:
        await s.release()
    if done.isErr:
      inc l.failedHandshakes
      l.lastFailure = done.error
      return
    await l.onStream(s)
    await s.close()

  proc waitWinAccept(
      fd: cint
  ): Future[void] {.async: (raw: true, raises: [CancelledError]).} =
    let f = Future[void].Raising([CancelledError]).init("tls.winAccept")
    proc onAccept(udata: pointer) {.gcsafe, raises: [].} =
      watchRemoveAccept(fd)
      if not f.finished:
        f.complete()

    if not watchAddAccept(fd, onAccept, nil):
      f.complete()
    f.cancelCallback = proc(udata: pointer) {.gcsafe, raises: [].} =
      watchRemoveAccept(fd)
    f

  proc acceptAdopted(l: TlsListener) {.async: (raises: []).} =
    while not l.closing:
      while not l.closing:
        let c = winTcpAcceptNoDelay(l.adopted)
        if c < 0:
          break
        if l.handshaking.len >= l.cfg.maxHandshakes or
            l.tasks.len >= l.cfg.maxConnections:
          inc l.refusedOverBound
          l.report(HandshakeFailure(cause: fcOverBound))
          discard fdClose(c)
          continue
        let tr = adoptWinSocket(c).valueOr:
          discard fdClose(c)
          continue
        l.trackTask(l.serveOneWin(tr))
      if l.closing:
        return
      try:
        await waitWinAccept(l.adopted)
      except CancelledError:
        return

proc serveAdopted*(
    fd: cint,
    ctx: TlsContext,
    peerCheck: PeerCheck,
    signer: Signer,
    config: TlsConfig,
    onStream: StreamHandler,
    registry: StreamRegistry = nil,
): Result[TlsListener, string] =
  ## [G411] As `serve`, on a listening TCP socket the parent bound and passed
  ## down (a remote listener process's fd 4). The socket is made
  ## non-blocking; the listener owns it from here.
  ?config.check()
  if ctx == nil or ctx.role != tlsServer:
    return err("a listener needs a server context")
  if (ctx.requireClientCert and peerCheck == nil) or signer == nil or onStream == nil:
    return err("a listener needs a peer check, a signer and a handler")
  when defined(posix):
    let flags = px.fcntl(fd, px.F_GETFL)
    if flags < 0 or px.fcntl(fd, px.F_SETFL, flags or px.O_NONBLOCK) < 0:
      return err("the listening socket is not usable")
    register2(AsyncFD(fd)).isOkOr:
      return err("the listening socket cannot be watched: " & $int(error))
    let l = TlsListener(
      adopted: fd,
      ctx: ctx,
      check: peerCheck,
      signer: signer,
      cfg: config,
      onStream: onStream,
      tasks: @[],
      handshaking: @[],
      registry: (if registry == nil: newStreamRegistry() else: registry),
      shared: newSharedUse(config),
    )
    l.acceptor = l.acceptAdopted()
    ok(l)
  elif defined(windows):
    if fd < 0:
      return err("the listening socket is not usable")
    if not watchRegister(fd):
      return err("the listening socket cannot be watched")
    let l = TlsListener(
      adopted: fd,
      ctx: ctx,
      check: peerCheck,
      signer: signer,
      cfg: config,
      onStream: onStream,
      tasks: @[],
      handshaking: @[],
      registry: (if registry == nil: newStreamRegistry() else: registry),
      shared: newSharedUse(config),
    )
    l.acceptor = l.acceptAdopted()
    ok(l)
  else:
    err("not supported on this platform")

proc serve*(
    host: string,
    port: uint16,
    ctx: TlsContext,
    peerCheck: PeerCheck,
    signer: Signer,
    config: TlsConfig,
    onStream: StreamHandler,
    registry: StreamRegistry = nil,
): Result[TlsListener, string] =
  ## A listener on `host`:`port` (0: any free port) that hands each
  ## authenticated stream to `onStream`.
  ?config.check()
  if ctx == nil or ctx.role != tlsServer:
    return err("a listener needs a server context")
  if (ctx.requireClientCert and peerCheck == nil) or signer == nil or onStream == nil:
    return err("a listener needs a peer check, a signer and a handler")
  var server: StreamServer = nil
  try:
    let ta = initTAddress(host, Port(port))
    server = createStreamServer(ta, flags = {ServerFlags.ReuseAddr})
  except CatchableError as x:
    return err("cannot listen on " & host & ":" & $port & ": " & x.msg)
  let l = TlsListener(
    server: server,
    adopted: -1,
    ctx: ctx,
    check: peerCheck,
    signer: signer,
    cfg: config,
    onStream: onStream,
    tasks: @[],
    handshaking: @[],
    registry: (if registry == nil: newStreamRegistry() else: registry),
    shared: newSharedUse(config),
  )
  l.acceptor = l.acceptLoop()
  ok(l)

proc localPort*(l: TlsListener): uint16 =
  if l.server == nil:
    when defined(posix):
      var a: px.Sockaddr_storage
      var n = px.SockLen(sizeof(a))
      if px.getsockname(
        px.SocketHandle(l.adopted), cast[ptr px.SockAddr](addr a), addr n
      ) != 0:
        return 0
      if cint(a.ss_family) == px.AF_INET:
        return px.ntohs(uint16(cast[ptr px.Sockaddr_in](addr a).sin_port))
      if cint(a.ss_family) == px.AF_INET6:
        return px.ntohs(uint16(cast[ptr px.Sockaddr_in6](addr a).sin6_port))
    elif defined(windows):
      var port: uint16 = 0
      if l.adopted >= 0 and winSockLocalPort(l.adopted, addr port) == 0:
        return port
    return 0
  uint16(l.server.localAddress().port)

proc registry*(l: TlsListener): StreamRegistry =
  l.registry

proc refusedOverBound*(l: TlsListener): int =
  ## Connections closed unread because `maxHandshakes` or `maxConnections` was
  ## reached.
  l.refusedOverBound

proc connectionsHeld*(l: TlsListener): int =
  ## Connections that count against `maxConnections`, until their teardown ends.
  l.tasks.len

proc sharedUsed*(l: TlsListener): int =
  ## The bytes the listener's connections hold against `sharedLimit`.
  if l.shared == nil: 0 else: l.shared.used

proc failedHandshakes*(l: TlsListener): int =
  l.failedHandshakes

proc `onFailure=`*(l: TlsListener, hook: FailureHook) =
  ## [G571] Sets the hook a remote listener process reports failures through
  ## (`remote/listener.nim`); only that process and the TLS suite set it.
  l.onFailure = hook

proc lastFailure*(l: TlsListener): string =
  l.lastFailure

proc handshakesInProgress*(l: TlsListener): int =
  l.handshaking.len

proc closeTogether(victims: seq[TlsStream]) {.async: (raises: []).} =
  ## [SPEC TRANSPORT §8.4 (TRN-0465)] Every stream stops before the first wait:
  ## `close` marks it at once. Then all are waited for together, so a peer that
  ## does not read delays no other's end.
  var ends: seq[FutureBase]
  for s in victims:
    ends.add(s.close())
  await noCancel allFutures(ends)

proc closePeer*(
    r: StreamRegistry, runtime: string
): Future[int] {.async: (raises: []).} =
  ## [SPEC TRANSPORT §8.4.1] Closes every open stream of `runtime`; returns
  ## the number closed.
  if r == nil:
    return 0
  var victims: seq[TlsStream] = @[]
  for s in r.streams:
    if s.engine.peer.runtime == runtime:
      victims.add(s)
  await closeTogether(victims)
  victims.len

proc recheckTrust*(
    r: StreamRegistry,
    snap: TrustSnapshot,
    profile = TlsTcpProfile,
    requireUniqueSpki = true,
): Future[int] {.async: (raises: []).} =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7] Sweeps every open stream against an
  ## updated `TrustSnapshot`, immediately closing streams whose peer SPKI or
  ## trust anchor is no longer authorized while leaving unaffected streams
  ## (e.g., pure revision bump or key overlap) open.
  if r == nil:
    return 0
  var victims: seq[TlsStream] = @[]
  for s in r.streams:
    let p = s.engine.peer
    if p.runtime.len == 0:
      # Server-side Open Admission stream: client is unauthenticated (no trust record).
      continue
    let streamProf = if s.profile.len > 0: s.profile else: profile
    if not snap.stillAuthorizes(
      p.runtime, p.anchor, p.spki, p.certDer, streamProf, requireUniqueSpki
    ):
      victims.add(s)
  await closeTogether(victims)
  victims.len

proc closeAll*(r: StreamRegistry) {.async: (raises: []).} =
  if r != nil:
    await closeTogether(r.streams)

when defined(lcnTestHooks):
  proc abortForTests*(s: TlsStream) {.async: (raises: []).} =
    ## Test hook (D27): the transport ends with no close_notify, as when TCP
    ## is lost.
    await s.release()

  proc bodiesReservedForTests*(r: StreamRegistry): int =
    ## Test hook: the bytes allocated for the frame bodies being read.
    for s in r.streams:
      result += s.body.len

  proc fdForTests*(s: TlsStream): AsyncFD =
    ## Test hook: the connection's socket, for its buffer sizes.
    s.tr.fd

proc close*(l: TlsListener) {.async: (raises: []).} =
  ## Stops accepting, ends handshakes in progress and closes the streams it
  ## accepted.
  if l.closing:
    return
  l.closing = true
  if l.server != nil:
    try:
      l.server.stop()
    except TransportOsError:
      discard
    await l.server.closeWait()
  else:
    when defined(posix):
      if l.acceptor != nil and not l.acceptor.finished:
        await l.acceptor.cancelAndWait()
      discard unregisterAndCloseFd(AsyncFD(l.adopted))
    elif defined(windows):
      if l.acceptor != nil and not l.acceptor.finished:
        await l.acceptor.cancelAndWait()
      if l.adopted >= 0:
        watchUnregister(l.adopted)
        discard fdClose(l.adopted)
        l.adopted = -1
  if l.acceptor != nil and not l.acceptor.finished:
    try:
      discard await l.acceptor.withTimeout(milliseconds(l.cfg.closeWaitMs))
    except CancelledError:
      discard
  let pending = l.handshaking
  for s in pending:
    await s.release()
  await l.registry.closeAll()
  let tasks = l.tasks
  for t in tasks:
    if not t.finished:
      try:
        discard await t.withTimeout(milliseconds(l.cfg.closeWaitMs))
      except CancelledError:
        discard

{.pop.}
