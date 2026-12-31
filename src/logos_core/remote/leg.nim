## A remote provider session's local leg, in the listener process (Tier 5
## step 5-7a-3; DECISIONS G414; LDR §5.4; 5-7a plan §3.11) [IMPL].
##
## Once logosd redeemed a provider session's ticket, it names a local leg in
## `hello_admit`: the provider's served endpoint (a Module Host's listener, or
## logosd's own endpoint for a direct provider) and the Hello to open it
## with, which carries a one-time local ticket. The process connects there,
## sends that Hello, and from then on relays frames both ways: every frame of
## the TLS connection to the leg, and every frame of the leg, its answer to
## the Hello first, back to the connection. It judges nothing: the provider's
## endpoint asks the Runtime to judge the leg and each call on it, as for any
## local session, so the route's access, expiry and revocation keep one
## enforcement point (RUNTIME l.2789-2793). Neither side's frames reach
## logosd.
##
## The leg connects as the local caller does (`transport/io/caller.nim`):
## exactly the path given, never shortened (G58), a full backlog retried
## every 10 ms for at most `LegConnectMs`. [SPEC TRANSPORT §8.2, §8.2.1; G740]
## Like that caller it verifies the connected peer before it writes a byte:
## the endpoint must be one the Runtime that started this process created
## (`LegPeer`). On a mismatch it closes, sends nothing, and the caller reports
## TRANSPORT_ERROR; the leg's ticket is unused, and the Runtime revokes it when
## the connection's end is reported.
##
## One leg per connection; the end of either ends both (TRANSPORT
## l.1274-1277), once what the leg's other end wrote before it closed is passed
## on (G1457). A frame from the leg over the peer's frame limit ends them
## too, as a frame over the TLS side's own limit does, and is answered
## INVALID_PARAMS as that one is (l.367-368). Frames are relayed one
## at a time, each written before the next is read, so neither side's
## retained output grows past one frame.
##
## Like the rest of the process it erases no buffer: the TLS library keeps
## its decrypted records unerased anyway (G327), no route that permits a
## marked method reaches a remote profile (G277, `remotemarked`), and the
## leg's ticket is spent by its one use.

{.push raises: [].}

import chronos
import results
from logos_sdk_common/iface/outcome import ErrorCode
from ../transport/envelope import MessageKind, peekKind
import ../transport/framing
import ../transport/io/[api, peercred, sock]
import ../transport/tls/stream

when defined(windows):
  import ../transport/io/[watch, winasync]
when defined(lcnTestHooks):
  import std/atomics

when defined(windows):
  type LegTransport* = WinSocketStream
else:
  type LegTransport* = StreamTransport

type
  LegPeer* = api.PeerIdentity
    ## [SPEC TRANSPORT §8.2, §8.2.1] The Runtime operating-system identity a
    ## leg's endpoint must have. It comes from the Runtime that started this
    ## process, never from the leg's path (TRN-0187, TRN-0360): on POSIX the
    ## uid it runs this process as, on Windows its process handle, inherited
    ## at launch, with this process's own user SID (G330).

  LegFailure* = object
    mismatch*: bool ## the connected peer is not `LegPeer`: TRANSPORT_ERROR (TRN-0190)
    msg*: string

  RelayControlFn* =
    proc(body: seq[byte]): Future[void] {.async: (raises: [CancelledError]), gcsafe.}
    ## [SPEC TRANSPORT §3.5] Intercepts established remote provider session
    ## renewal control frames (`SessionRenewal` / `SessionRenewalResult`) so
    ## they go to the Runtime control plane rather than the local provider/module leg.
    ## The next frame is read once it returns.

func isRenewalControlFrame*(body: openArray[byte]): bool =
  let k = peekKind(body)
  k == Opt.some(uint64(ord(mkSessionRenewal))) or
    k == Opt.some(uint64(ord(mkSessionRenewalResult)))

const
  LegConnectMs* = 10_000
    ## [IMPL] how long the leg's connect is waited for and a full backlog
    ## retried: the local caller's Hello deadline (G61)
  LegRetryMs = 10 ## [IMPL] between attempts at a full backlog, as the caller
  RefusalMs* = 500
    ## [IMPL] for a ProtocolError before a close: a peer that reads nothing holds
    ## it up no longer

when defined(posix):
  proc waitConnected(
      fd: cint, until: Moment
  ): Future[bool] {.async: (raises: [CancelledError]).} =
    ## The outcome of a connect that returned EINPROGRESS.
    let afd = AsyncFD(fd)
    if register2(afd).isErr:
      return false
    let ready = Future[void].Raising([CancelledError]).init("remote.leg.connect")
    let onReady = proc(udata: pointer) {.gcsafe, raises: [].} =
      if not ready.finished:
        ready.complete()
    if addWriter2(afd, onReady).isErr:
      discard unregister2(afd)
      return false
    var done = false
    try:
      done = await ready.withTimeout(until - Moment.now())
    finally:
      discard removeWriter2(afd)
      discard unregister2(afd)
    return done and connectResult(fd) == 0

elif defined(windows):
  proc waitConnected(
      fd: cint, until: Moment
  ): Future[bool] {.async: (raises: [CancelledError]).} =
    if not watchRegister(fd):
      return false
    let ready = Future[void].Raising([CancelledError]).init("remote.leg.winConnect")
    let onReady = proc(udata: pointer) {.gcsafe, raises: [].} =
      if not ready.finished:
        ready.complete()
    if not watchAddConnect(fd, onReady, nil):
      watchUnregister(fd)
      return false
    var done = false
    var errCode: cint = -1
    try:
      done = await ready.withTimeout(until - Moment.now())
      errCode = watchConnectError(fd)
    finally:
      watchRemoveConnect(fd)
      watchUnregister(fd)
    return done and errCode == 0

proc openLeg*(
    path: string, expected: LegPeer
): Future[Result[LegTransport, LegFailure]] {.async: (raises: [CancelledError]).} =
  ## [G414, G740] The leg's connection to the provider's endpoint at `path`,
  ## its peer verified against `expected`. Nothing was written on it yet.
  func no(msg: string): LegFailure =
    LegFailure(msg: msg)

  when defined(posix) or defined(windows):
    if not fitsSunPath(path):
      return err(no("the leg's endpoint does not fit sun_path"))
    let until = Moment.fromNow(milliseconds(LegConnectMs))
    while true:
      let fd = unixSocket()
      if fd < 0:
        return err(no("socket: " & errText(fd)))
      let r = sockConnect(fd, cstring(path))
      if r < 0 and -r == EINPROGRESS:
        var connected = false
        try:
          connected = await waitConnected(fd, until)
        except CancelledError as x:
          discard fdClose(fd)
          raise x
        if not connected:
          discard fdClose(fd)
          return err(no("cannot connect the leg: the connect did not complete"))
      elif r < 0:
        discard fdClose(fd)
        if not wouldBlock(r) or Moment.now() >= until:
          return err(no("cannot connect the leg: " & errText(r)))
        await sleepAsync(milliseconds(LegRetryMs))
        continue
      # [SPEC TRANSPORT §8.2, §8.2.1] Before any byte (TRN-0189, TRN-0365).
      let verified = verifyPeer(fd, expected)
      if verified.isErr:
        discard fdClose(fd)
        return err(LegFailure(mismatch: true, msg: verified.error))
      when defined(posix):
        let t = fromPipe2(AsyncFD(fd))
        if t.isErr:
          discard fdClose(fd)
          return err(no("the dispatcher refused the leg"))
        return ok(t.get)
      else:
        let t = adoptWinSocket(fd)
        if t.isErr:
          discard fdClose(fd)
          return err(no("the dispatcher refused the leg: " & t.error))
        return ok(t.get)
  else:
    return err(no("the unix-stream profile is not built on this platform"))

proc writeLeg*(
    leg: LegTransport, body: seq[byte]
): Future[bool] {.async: (raises: [CancelledError]).} =
  ## One frame on the leg; false once it cannot be written.
  var f = newSeqOfCap[byte](4 + body.len)
  f.add(prefixOf(body.len))
  f.add(body)
  try:
    return (await leg.write(f)) == f.len
  except TransportError:
    return false

proc readLeg*(
    leg: LegTransport, limit: uint32, onward: TlsStream = nil
): Future[Opt[seq[byte]]] {.async: (raises: [CancelledError]).} =
  ## The leg's next frame body; none at its end, a failure, or a length over
  ## `limit`. [SPEC TRANSPORT l.367-368 (TRN-0054, TRN-0055)] Nothing of such a
  ## body is read, and ProtocolError INVALID_PARAMS goes back; the caller closes.
  ## [G1344] A frame to be written to `onward` is counted there before it is
  ## allocated; none when it has no room for it.
  if onward != nil:
    discard onward.expectFrame(0)
  var prefix: array[4, byte]
  try:
    await leg.readExactly(addr prefix[0], 4)
  except TransportError:
    return Opt.none(seq[byte])
  let n = parsePrefix(prefix, limit).valueOr:
    try:
      discard await leg.writeLeg(protocolErrorBody(ecInvalidParams)).wait(
        milliseconds(RefusalMs)
      )
    except AsyncTimeoutError:
      discard
    return Opt.none(seq[byte])
  if onward != nil and not onward.expectFrame(int(n)):
    return Opt.none(seq[byte])
  var body = newSeq[byte](int(n))
  if n > 0:
    try:
      await leg.readExactly(addr body[0], int(n))
    except TransportError:
      return Opt.none(seq[byte])
  return Opt.some(body)

when defined(lcnTestHooks):
  var relayPauseMsForTests: Atomic[int]

  proc setRelayPauseMsForTests*(ms: int) =
    ## A relay passes each frame of its leg on this much later.
    relayPauseMsForTests.store(ms, moRelease)

proc up(
    s: TlsStream,
    leg: LegTransport,
    down: Future[void].Raising([]),
    onTlsControl: RelayControlFn = nil,
) {.async: (raises: []).} =
  ## The connection's frames to the leg, until either ends. `down` is the relay the
  ## other way.
  while true:
    var f: Result[Opt[TlsFrame], string]
    try:
      f = await s.readFrame()
    except CancelledError:
      break
    if f.isErr or f.get.isNone:
      break
    let body = f.get.get.body
    if onTlsControl != nil and isRenewalControlFrame(body):
      try:
        await onTlsControl(body)
      except CancelledError:
        break
      continue
    var sent = false
    try:
      sent = await leg.writeLeg(body)
    except CancelledError:
      discard
    if not sent:
      # [SPEC TRANSPORT §8.1; IMPL-DECISION G1457] The leg was closed at its other
      # end. What was written there before is still to be passed on, the ProtocolError
      # that names the reason with it. A peer that reads nothing holds it up no longer.
      try:
        discard await race(down, sleepAsync(milliseconds(RefusalMs)))
      except CancelledError, ValueError:
        discard
      break
  await leg.closeWait()
  await s.close()

proc down(
    s: TlsStream, leg: LegTransport, limit: uint32, rejectLegControl = false
) {.async: (raises: []).} =
  ## The leg's frames to the connection, its Hello answer first, until either
  ## ends.
  while true:
    var body = Opt.none(seq[byte])
    try:
      body = await leg.readLeg(limit, s)
    except CancelledError:
      break
    if body.isNone:
      break
    if rejectLegControl and isRenewalControlFrame(body.get):
      # [SPEC TRANSPORT §3.5] A local leg must never emit SessionRenewal or
      # SessionRenewalResult onto the remote TLS stream.
      break
    var sent: Result[void, string]
    try:
      when defined(lcnTestHooks):
        # Only when it is set: a sleep of no length gives the turn away too.
        let pause = relayPauseMsForTests.load(moAcquire)
        if pause > 0:
          await sleepAsync(milliseconds(pause))
      sent = await s.writeFrame(body.get)
    except CancelledError:
      break
    if sent.isErr:
      break
  await s.close()
  await leg.closeWait()

proc relayStreams*(
    s: TlsStream,
    leg: LegTransport,
    limit: uint32,
    onTlsControl: RelayControlFn = nil,
    rejectLegControl = false,
) {.async: (raises: []).} =
  ## [G414, G416] Relays frames both ways between `s` and `leg` until either
  ## side ends; both are closed when this returns.
  let d = down(s, leg, limit, rejectLegControl)
  let u = up(s, leg, d, onTlsControl)
  await u
  await d

proc relay*(
    s: TlsStream,
    leg: LegTransport,
    hello: seq[byte],
    limit: uint32,
    onTlsControl: RelayControlFn = nil,
    rejectLegControl = false,
) {.async: (raises: []).} =
  ## [G414] Sends `hello` on the leg, then relays both ways until either side
  ## ends; both are closed when this returns. `limit` bounds a frame read
  ## from the leg: the peer's frame limit, past which the TLS side could not
  ## send it.
  var sent = false
  try:
    sent = await leg.writeLeg(hello)
  except CancelledError:
    discard
  if not sent:
    await leg.closeWait()
    return
  await relayStreams(s, leg, limit, onTlsControl, rejectLegControl)

{.pop.}
