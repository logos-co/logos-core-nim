## TRANSPORT §1.4, §2.1, §2.3, §3.2–§3.4, §4, §5.1, §6, §7, §8.1, §8.6: one
## established connection, for each side, as a pure state machine. Each
## received frame body yields actions (dispatch, send these bytes, stop,
## close); each local operation yields the bytes to send, or a local failure
## when nothing may be sent. No I/O, no clocks. The per-connection limits and
## their behaviour on exhaustion are documented in `limits.nim`.

{.push raises: [].}

import std/[algorithm, sets, tables]
import results
import logos_sdk_common/base/wipe
import logos_sdk_common/cbor
import ./[boundary, envelope, framing, limits, ticket]

export results, boundary, envelope, framing, limits, ticket

type
  ConnState* = enum
    csOpen
    csTerminating
      ## callee only: the route's authority or readiness ended; admission has
      ## stopped and `finishTermination` closes (§8.1)
    csClosed

  CloseReason* = object
    ## Why a connection closed. `send` is the ProtocolError to send first when
    ## the connection is still writable; none when the peer closed or reported.
    send*: Opt[seq[byte]]
    code*: ErrorCode
    msg*: string

  LocalFailure* = object
    ## A local operation that sent nothing and consumed no identifier: the
    ## caller's invocation or subscription fails with `code`.
    code*: ErrorCode
    msg*: string

func protocolError(code: ErrorCode): seq[byte] =
  ## [SPEC TRANSPORT §1.3, §2.3] A ProtocolError without message or detail, so
  ## a depth rejection never carries detail and an authorization one discloses
  ## nothing (§8.1).
  encodeCbor(
    toCbor(Message(kind: mkProtocolError, protocolError: InvocationFailure(code: code)))
  )

func closing(code: ErrorCode, msg: string): CloseReason =
  CloseReason(send: Opt.some(protocolError(code)), code: code, msg: msg)

func peerClosed(code: ErrorCode, msg: string): CloseReason =
  CloseReason(code: code, msg: msg)

func failureOf(code: ErrorCode, msg = ""): InvocationFailure =
  var f = InvocationFailure(code: code)
  if msg.len > 0 and msg.len <= MaxMessageBytes:
    f.message = Opt.some(msg)
  f

func localFailure(code: ErrorCode, msg: string): LocalFailure =
  LocalFailure(code: code, msg: msg)

func encoded(m: Message): seq[byte] =
  ## [DECISIONS G276] The wrapper tree is zeroed once encoded; it shares the
  ## payload, which its owner answers for.
  let t = toCbor(m)
  result = encodeCbor(t)
  wipeEnvelope(t)

func responseErr(id: uint64, f: InvocationFailure): seq[byte] =
  encoded(Message(kind: mkResponse, response: Response(id: id, ok: false, failure: f)))

func subResult(id: uint64, op: MessageKind, f: Opt[InvocationFailure]): seq[byte] =
  encoded(
    Message(
      kind: mkSubscriptionResult,
      subscriptionResult: SubscriptionResult(id: id, operation: op, failure: f),
    )
  )

# Established remote provider session renewal (TRANSPORT §3.5) ---------------------

const AllowedRenewalRefusalCodes* = {ecNotAuthorised, ecNotReady, ecModule}
  ## [SPEC TRANSPORT §3.5 l.678-679] The only refusal codes SessionRenewalResult
  ## may carry; any other refusal code is an invalid message under §2.3.

type
  RenewalCalleeActionKind* = enum
    rcaEvaluate ## well-formed current SessionRenewal: evaluate & atomically redeem
    rcaClose ## protocol violation (§2.3, §3.5): ProtocolError INVALID_PARAMS + close

  RenewalCalleeAction* = object
    case kind*: RenewalCalleeActionKind
    of rcaEvaluate:
      exchange*: uint64
      revision*: uint64
      ticket*: seq[byte]
    of rcaClose:
      close*: CloseReason

  CalleeRenewal* = object
    ## [SPEC TRANSPORT §3.5] Callee-side state machine for established remote
    ## provider session renewal (exchange and revision start at 0; at most one
    ## exchange pending; no counter wrap past uint64.high).
    enabled*: bool
    exchange*: uint64
    revision*: uint64
    inFlight*: bool
    closed*: bool

  RenewalCallerEventKind* = enum
    rceOk ## valid SessionRenewalResult-ok: exchange & revision advanced
    rceRefused ## valid SessionRenewalResult-err: exchange advanced, revision unchanged
    rceClose ## protocol violation (§2.3, §3.5): ProtocolError INVALID_PARAMS + close

  RenewalCallerEvent* = object
    case kind*: RenewalCallerEventKind
    of rceOk:
      exchange*: uint64
      revision*: uint64
      expiresAt*: uint64
    of rceRefused:
      refusedExchange*: uint64
      refusedRevision*: uint64
      failure*: InvocationFailure
    of rceClose:
      close*: CloseReason

  CallerRenewal* = object
    ## [SPEC TRANSPORT §3.5] Caller-side state machine for established remote
    ## provider session renewal.
    enabled*: bool
    exchange*: uint64
    revision*: uint64
    inFlight*: bool
    closed*: bool

func calleeRenewal*(enabled = true): CalleeRenewal =
  CalleeRenewal(enabled: enabled)

func callerRenewal*(enabled = true): CallerRenewal =
  CallerRenewal(enabled: enabled)

proc close*(r: var CalleeRenewal) =
  r.closed = true
  r.inFlight = false

proc close*(r: var CallerRenewal) =
  r.closed = true
  r.inFlight = false

proc acceptMessage*(
    r: var CalleeRenewal, req: var SessionRenewal
): RenewalCalleeAction =
  ## [SPEC TRANSPORT §3.5 l.663-672] Validates a decoded SessionRenewal against
  ## the callee's current counters and pending state.
  if r.closed or not r.enabled:
    wipe(req.ticket)
    r.closed = true
    return RenewalCalleeAction(
      kind: rcaClose,
      close:
        closing(ecInvalidParams, "session renewal is not permitted on this session"),
    )
  if r.inFlight:
    wipe(req.ticket)
    r.closed = true
    return RenewalCalleeAction(
      kind: rcaClose,
      close: closing(ecInvalidParams, "overlapping SessionRenewal exchange"),
    )
  if req.exchange != r.exchange or req.revision != r.revision:
    wipe(req.ticket)
    r.closed = true
    return RenewalCalleeAction(
      kind: rcaClose,
      close:
        closing(ecInvalidParams, "SessionRenewal with mismatched exchange or revision"),
    )
  if r.exchange == high(uint64) or r.revision == high(uint64):
    wipe(req.ticket)
    r.closed = true
    return RenewalCalleeAction(
      kind: rcaClose,
      close: closing(
        ecInvalidParams, "SessionRenewal counter cannot advance without wrapping"
      ),
    )
  r.inFlight = true
  RenewalCalleeAction(
    kind: rcaEvaluate,
    exchange: r.exchange,
    revision: r.revision,
    ticket: move req.ticket,
  )

proc receive*(
    r: var CalleeRenewal, frame: openArray[byte], limits = defaultLimits()
): RenewalCalleeAction =
  ## [SPEC TRANSPORT §2.3, §3.5] Decodes and checks a control frame received on
  ## an established remote provider session's callee side.
  var m = decodeMessage(frame, limits.payloadDepth).valueOr:
    r.closed = true
    return RenewalCalleeAction(kind: rcaClose, close: closing(ecInvalidParams, $error))
  if m.kind == mkSessionRenewal:
    return r.acceptMessage(m.sessionRenewal)
  r.closed = true
  RenewalCalleeAction(
    kind: rcaClose, close: closing(ecInvalidParams, "a message in the wrong direction")
  )

proc commitOk*(r: var CalleeRenewal, expiresAt: uint64): Opt[seq[byte]] =
  ## [SPEC TRANSPORT §3.5 l.669-676] Encodes SessionRenewalResult-ok and
  ## advances both exchange and revision at ordered output commitment.
  if r.closed or not r.inFlight:
    return Opt.none(seq[byte])
  let ex = r.exchange
  let nextRev = r.revision + 1
  inc r.exchange
  r.revision = nextRev
  r.inFlight = false
  Opt.some(
    encoded(
      Message(
        kind: mkSessionRenewalResult,
        sessionRenewalResult: SessionRenewalResult(
          exchange: ex, revision: nextRev, ok: true, expiresAt: expiresAt
        ),
      )
    )
  )

proc commitErr*(r: var CalleeRenewal, failure: InvocationFailure): Opt[seq[byte]] =
  ## [SPEC TRANSPORT §3.5 l.669-680] Encodes SessionRenewalResult-err (enforcing
  ## the §3.5 refusal code set) and advances exchange while leaving revision and
  ## predecessor authorization unchanged.
  if r.closed or not r.inFlight:
    return Opt.none(seq[byte])
  var f = failure
  if f.code notin AllowedRenewalRefusalCodes or checkFailure(f).isErr:
    wipe(f)
    f = failureOf(ecModule)
  let ex = r.exchange
  let rev = r.revision
  inc r.exchange
  r.inFlight = false
  let bytes = encoded(
    Message(
      kind: mkSessionRenewalResult,
      sessionRenewalResult:
        SessionRenewalResult(exchange: ex, revision: rev, ok: false, failure: f),
    )
  )
  wipe(f)
  Opt.some(bytes)

func canStart*(r: CallerRenewal): bool =
  ## [SPEC TRANSPORT §3.5 l.667, l.671] Whether the caller may start a new
  ## SessionRenewal exchange without overlapping or wrapping counters.
  r.enabled and not r.closed and not r.inFlight and r.exchange < high(uint64) and
    r.revision < high(uint64)

proc start*(
    r: var CallerRenewal, ticket: openArray[byte]
): Result[seq[byte], LocalFailure] =
  ## [SPEC TRANSPORT §3.5 l.664-671] Starts one SessionRenewal exchange carrying
  ## the current (exchange, revision) and 32-byte raw route ticket.
  if not r.enabled or r.closed:
    return
      err(localFailure(ecNotReady, "session renewal is unavailable on this session"))
  if r.inFlight:
    return
      err(localFailure(ecInvalidParams, "a SessionRenewal exchange is already pending"))
  if r.exchange == high(uint64) or r.revision == high(uint64):
    return err(
      localFailure(
        ecNotReady, "session renewal counter cannot advance without wrapping"
      )
    )
  if ticket.len != TicketBytes:
    return err(localFailure(ecInvalidParams, "a route ticket must be 32 bytes"))
  var msg = Message(
    kind: mkSessionRenewal,
    sessionRenewal:
      SessionRenewal(exchange: r.exchange, revision: r.revision, ticket: @ticket),
  )
  let bytes = encoded(msg)
  wipe(msg.sessionRenewal.ticket)
  r.inFlight = true
  ok(bytes)

proc acceptMessage*(
    r: var CallerRenewal, res: var SessionRenewalResult
): RenewalCallerEvent =
  ## [SPEC TRANSPORT §3.5 l.669-679] Correlates and validates a received
  ## SessionRenewalResult against the caller's pending exchange and counters.
  if r.closed or not r.enabled:
    if not res.ok:
      wipe(res.failure)
    r.closed = true
    return RenewalCallerEvent(
      kind: rceClose, close: closing(ecInvalidParams, "unexpected SessionRenewalResult")
    )
  if not r.inFlight:
    if not res.ok:
      wipe(res.failure)
    r.closed = true
    return RenewalCallerEvent(
      kind: rceClose,
      close: closing(ecInvalidParams, "unsolicited or duplicate SessionRenewalResult"),
    )
  if res.exchange != r.exchange:
    if not res.ok:
      wipe(res.failure)
    r.closed = true
    return RenewalCallerEvent(
      kind: rceClose,
      close: closing(ecInvalidParams, "SessionRenewalResult with mismatched exchange"),
    )
  if res.ok:
    if r.revision == high(uint64) or res.revision != r.revision + 1:
      r.closed = true
      return RenewalCallerEvent(
        kind: rceClose,
        close:
          closing(ecInvalidParams, "SessionRenewalResult-ok with mismatched revision"),
      )
    let ex = r.exchange
    inc r.exchange
    r.revision = res.revision
    r.inFlight = false
    return RenewalCallerEvent(
      kind: rceOk, exchange: ex, revision: r.revision, expiresAt: res.expiresAt
    )
  if res.revision != r.revision:
    wipe(res.failure)
    r.closed = true
    return RenewalCallerEvent(
      kind: rceClose,
      close:
        closing(ecInvalidParams, "SessionRenewalResult-err with mismatched revision"),
    )
  if res.failure.code notin AllowedRenewalRefusalCodes:
    wipe(res.failure)
    r.closed = true
    return RenewalCallerEvent(
      kind: rceClose,
      close: closing(
        ecInvalidParams, "SessionRenewalResult with disallowed refusal error code"
      ),
    )
  let ex = r.exchange
  inc r.exchange
  r.inFlight = false
  RenewalCallerEvent(
    kind: rceRefused,
    refusedExchange: ex,
    refusedRevision: r.revision,
    failure: move res.failure,
  )

proc receive*(
    r: var CallerRenewal, frame: openArray[byte], limits = defaultLimits()
): RenewalCallerEvent =
  ## [SPEC TRANSPORT §2.3, §3.5] Decodes and validates a control frame received
  ## on an established remote provider session's caller side.
  var m = decodeMessage(frame, limits.payloadDepth).valueOr:
    r.closed = true
    return RenewalCallerEvent(kind: rceClose, close: closing(ecInvalidParams, $error))
  if m.kind == mkSessionRenewalResult:
    return r.acceptMessage(m.sessionRenewalResult)
  r.closed = true
  RenewalCallerEvent(
    kind: rceClose, close: closing(ecInvalidParams, "a message in the wrong direction")
  )

# Callee ----------------------------------------------------------------------------

type
  CalleeActionKind* = enum
    caDispatch ## run `request` (envelope and boundary checks passed)
    caSend ## send `bytes`: a committed Response or SubscriptionResult
    caStop ## try to stop request `id`: its CANCELLED Response is committed (§6)
    caSubscribe ## decide Subscribe `id` for `event`, then `subscriptionResult`
    caUnsubscribe ## decide Unsubscribe `id`, then `subscriptionResult`
    caSessionRenewal
      ## decide SessionRenewal (`renewalExchange`, `renewalRevision`, `renewalTicket`)
    caClose ## close, after sending `close.send` when writable

  CalleeAction* = object
    case kind*: CalleeActionKind
    of caDispatch:
      request*: Request
      introspection*: bool ## `logos.schema`: answered by the provider-side boundary
    of caSend:
      bytes*: seq[byte]
    of caStop, caUnsubscribe:
      id*: uint64
    of caSubscribe:
      subId*: uint64
      event*: string
    of caSessionRenewal:
      renewalExchange*: uint64
      renewalRevision*: uint64
      renewalTicket*: seq[byte]
    of caClose:
      close*: CloseReason

  CalleeSub = object
    event: string
    active: bool ## its subscription-result-ok is committed
    pending: Opt[MessageKind] ## an operation whose result is not committed yet
    ended: bool
      ## a SubscriptionEnd is committed while its Unsubscribe was outstanding:
      ## that Unsubscribe succeeds (§5.1)

  PublishErrorKind* = enum
    ## Why an Event was not committed. `code` maps each to the INTERFACE §2.9.3
    ## outcome of a publication boundary that has a result.
    peClosed ## the connection is closed
    peEnded ## the route's access ended: the session is terminating (§8.1)
    peNoDestination
      ## no active subscription with that id, or (scoped) the invocation's
      ## terminal Response or CANCELLED is already committed (§6)
    peNotInContract ## the event is not in the selected contract
    peInvalid ## the data fails its declaration, holds a float or nests deeper than P
    peTooLarge ## the Event does not fit the peer's frame maximum: not committed (§2.1)

  PublishError* = object
    kind*: PublishErrorKind
    msg*: string
    ended*: ErrorCode ## `peEnded`: the termination code (§8.1)

  SlotPool* = ref object
    ## [SPEC TRANSPORT §8.6] The execution slots shared by the connections of
    ## one transport I/O thread (`maxTotalExecuting`). Used on that thread only.
    cap*, used*: int

  Delayed = object
    request: Request
    bytes: int ## the Request's frame body

  CalleeConn* = object ## The callee side of one established provider session.
    boundary*: Boundary
    state*: ConnState
    limits: TransportLimits
    highestId: Opt[uint64] ## the highest Request id received (§7)
    inFlight: Table[uint64, string]
      ## Request id -> method, until its terminal Response or CANCELLED is
      ## committed; queued Requests included (A21)
    executing: HashSet[uint64]
      ## [SPEC TRANSPORT §6, §8.6] execution slots: held from dispatch until
      ## `workEnded`, even after CANCELLED or close (I52 as revised by A21)
    delayed: seq[Delayed] ## the delayed-admission queue, in arrival order
    delayedBytes: int
    pastCapFrames, pastCapBytes: int ## frames read while at the cap
    pool: SlotPool ## nil: no aggregate (sans-I/O use)
    publishScope: Opt[HashSet[string]]
      ## [SPEC TRANSPORT §8.1] the route's `publish_events`, as event names;
      ## none: every event of the selected contract
    subs: Table[uint64, CalleeSub]
    usedSubIds: HashSet[uint64]
      ## every id of a valid Subscribe on this connection (§5.1)
    ended: HashSet[uint64]
      ## ids ended by a committed SubscriptionEnd whose Unsubscribe has not come
      ## yet: a subset of `usedSubIds`, so bounded by the same history (§5.1)
    termCode: ErrorCode
      ## while terminating: NOT_AUTHORISED (authority ended) or NOT_READY
      ## (readiness ended) (§8.1)
    deferPayload: bool
      ## [SPEC RUNTIME l.1835; G413] a Request is dispatched once its method
      ## resolves and is in scope; its owner checks its payload
      ## (`checkRequestPayload`) after the method's authorization
    renewal*: CalleeRenewal
      ## [SPEC TRANSPORT §3.5] enabled only on established remote provider sessions

func code*(e: PublishError): ErrorCode =
  ## [SPEC INTERFACE §2.9.3] The result of a publication boundary that has one;
  ## an oversized Event is MODULE_ERROR there, as an oversized Request is
  ## (TRANSPORT §2.1) [IMPL]. On the ordinary path (`logos_publish_fn`) a
  ## failure for one subscriber route does not change the publisher's result
  ## (RUNTIME §7.3 l.1149); an oversized Event follows TRANSPORT §2.1 for that
  ## destination (RUNTIME l.1150): ProtocolError TRANSPORT_ERROR and close (G165).
  case e.kind
  of peClosed: ecTransport
  of peEnded: e.ended
  of peNoDestination: ecNotReady
  of peNotInContract: ecNotAuthorised
  of peInvalid: ecInvalidParams
  of peTooLarge: ecModule

func publishError(kind: PublishErrorKind, msg: string): PublishError =
  PublishError(kind: kind, msg: msg)

func termFailure(c: CalleeConn): InvocationFailure =
  failureOf(c.termCode)

func calleeConn*(
    b: Boundary,
    limits = defaultLimits(),
    publishScope = Opt.none(HashSet[string]),
    pool: SlotPool = nil,
    deferPayload = false,
    allowRenewal = false,
): CalleeConn =
  ## `b` carries the route's method and subscription scope (`withAccess`),
  ## `publishScope` its publication scope; `pool` the loop's execution slots.
  ## `deferPayload`: the owner checks each Request's payload itself.
  ## `allowRenewal`: true only on established remote provider sessions (§3.5).
  CalleeConn(
    boundary: b,
    state: csOpen,
    limits: limits,
    publishScope: publishScope,
    pool: pool,
    deferPayload: deferPayload,
    renewal: calleeRenewal(allowRenewal),
  )

func limits*(c: CalleeConn): TransportLimits =
  c.limits

func inFlight*(c: CalleeConn): int =
  c.inFlight.len

func isInFlight*(c: CalleeConn, id: uint64): bool =
  ## Whether request `id` was accepted (dispatched or queued) and its terminal
  ## Response (or CANCELLED) is not committed yet.
  id in c.inFlight

func executing*(c: CalleeConn): int =
  ## Execution slots held: Requests dispatched whose work has not ended.
  c.executing.len

func isExecuting*(c: CalleeConn, id: uint64): bool =
  id in c.executing

func executingIds*(c: CalleeConn): seq[uint64] =
  ## The slots held, in id order (the work a closed connection still owns).
  for id in c.executing:
    result.add(id)
  result.sort()

func delayedRequests*(c: CalleeConn): int =
  c.delayed.len

func delayedBytes*(c: CalleeConn): int =
  ## The frame bytes of the queued Requests (held by the carrier until dispatch).
  c.delayedBytes

func subscribersOf*(c: CalleeConn, event: string): seq[uint64] =
  ## The active subscriptions to `event`, in id order.
  for id, s in c.subs:
    if s.active and s.event == event:
      result.add(id)
  result.sort()

func subscriptions*(c: CalleeConn): int =
  ## Subscriptions held: active, or with a Subscribe outstanding.
  c.subs.len

func usedSubscriptionIds*(c: CalleeConn): int =
  c.usedSubIds.len

func admitsInput*(c: CalleeConn): bool =
  ## [SPEC TRANSPORT §6, §8.6] Whether the carrier should read the next frame:
  ## until the connection closes. At `maxInFlight` reading continues under the
  ## past-cap budget, so a Cancel never needs the cancelled request's slot
  ## (A21); the carrier's input pools pause reading instead.
  c.state != csClosed

func slotFree(c: CalleeConn): bool =
  c.executing.len < c.limits.maxInFlight and (c.pool.isNil or c.pool.used < c.pool.cap)

func atCap(c: CalleeConn): bool =
  c.delayed.len > 0 or not c.slotFree

proc take(c: var CalleeConn, id: uint64) =
  c.executing.incl(id)
  if not c.pool.isNil:
    inc c.pool.used

func dispatch(c: CalleeConn, r: Request): CalleeAction =
  CalleeAction(
    kind: caDispatch,
    request: r,
    introspection: c.boundary.isIntrospection(r.methodName),
  )

func marked*(c: CalleeConn, methodName: string): tuple[request, response: bool] =
  c.boundary.marked(methodName)

proc dropParams(c: CalleeConn, r: Request) =
  ## [DECISIONS G276] A marked Request's params tree, once nothing will
  ## dispatch it.
  if c.boundary.marked(r.methodName).request:
    wipe(r.params)

proc dropDelayed(c: var CalleeConn) =
  for d in c.delayed.mitems:
    c.dropParams(d.request)
    wipe(d.request.commitment)
  c.delayed = @[]
  c.delayedBytes = 0

func send(bytes: seq[byte]): CalleeAction =
  CalleeAction(kind: caSend, bytes: bytes)

proc close(c: var CalleeConn, r: CloseReason): seq[CalleeAction] =
  ## [SPEC TRANSPORT §3.2] Closing ends every subscription; in-flight and
  ## queued requests are abandoned (their callers see TRANSPORT_ERROR). The
  ## execution slots stay held until `workEnded` (§6, §8.6).
  c.state = csClosed
  c.renewal.close()
  c.inFlight.clear()
  c.subs.clear()
  c.ended.clear()
  c.dropDelayed()
  @[CalleeAction(kind: caClose, close: r)]

proc lose*(c: var CalleeConn) =
  ## The carrier closed the connection (loss, a stall, a local close): as
  ## `close`, with nothing to send.
  if c.state != csClosed:
    discard c.close(peerClosed(ecTransport, "the connection closed"))

func pendingOp(c: CalleeConn, id: uint64): bool =
  var p = false
  c.subs.withValue(id, s):
    p = s.pending.isSome
  p

proc onRequest(c: var CalleeConn, r: Request, size: int): seq[CalleeAction] =
  # [SPEC TRANSPORT §7] Request ids strictly increase on a connection.
  if c.highestId.isSome and r.id <= c.highestId.get:
    c.dropParams(r)
    return c.close(closing(ecInvalidParams, "a Request id did not increase"))
  c.highestId = Opt.some(r.id)
  if c.state == csTerminating:
    # [SPEC TRANSPORT §8.1] Committed now, without dispatch, with the
    # termination code and nothing that discloses its condition.
    c.dropParams(r)
    return @[send(responseErr(r.id, c.termFailure))]
  let checked =
    if c.deferPayload:
      c.boundary.resolveRequest(r)
    else:
      c.boundary.acceptRequest(r)
  if checked.isErr:
    let rj = checked.error
    case rj.kind
    of rjClose:
      c.dropParams(r)
      return c.close(closing(rj.failure.code, rj.msg))
    of rjRespond:
      # Committed now: nothing runs and no slot is needed.
      c.dropParams(r)
      return @[send(responseErr(r.id, rj.failure))]
    of rjOwner:
      # [SPEC RUNTIME l.1827-1828; re-pin P4b] The params fail their schema:
      # dispatched as any Request, so that the call's authorization comes
      # first; its owner then fails it as in direct mode. No value root was
      # computed for it.
      discard
  if c.delayed.len == 0 and c.slotFree:
    c.inFlight[r.id] = r.methodName
    c.take(r.id)
    return @[c.dispatch(r)]
  # [SPEC TRANSPORT §8.6 l.1336-1337; I52 as revised by A21] No slot: the
  # Request waits, in flight, in the bounded delayed-admission queue. A full
  # queue closes the connection; there is no overload response (l.1343).
  if c.delayed.len >= c.limits.maxDelayedRequests or
      c.delayedBytes + size > c.limits.maxDelayedBytes:
    c.dropParams(r)
    return c.close(closing(ecTransport, "the delayed-admission queue is full"))
  c.inFlight[r.id] = r.methodName
  c.delayed.add(Delayed(request: r, bytes: size))
  c.delayedBytes += size
  @[]

proc onCancel(c: var CalleeConn, id: uint64): seq[CalleeAction] =
  ## [SPEC TRANSPORT §6] Before the terminal Response: commit exactly one
  ## CANCELLED Response at once, without waiting for the provider to stop, and
  ## try to stop the operation; its scoped publication ends. A queued Request
  ## is never dispatched and holds no slot (§8.6 l.1337); a dispatched one
  ## keeps its slot until `workEnded` (l.874). Otherwise ignore it, with no
  ## reply and no state change.
  if id notin c.inFlight:
    return @[]
  c.inFlight.del(id)
  for i, d in c.delayed:
    if d.request.id == id:
      c.delayedBytes -= d.bytes
      c.dropParams(d.request)
      wipe(c.delayed[i].request.commitment)
      c.delayed.delete(i)
      return @[send(responseErr(id, failureOf(ecCancelled)))]
  @[send(responseErr(id, failureOf(ecCancelled))), CalleeAction(kind: caStop, id: id)]

proc admitDelayed*(c: var CalleeConn, max = high(int)): seq[CalleeAction] =
  ## [SPEC TRANSPORT §8.6] Dispatches up to `max` queued Requests, in order,
  ## while slots are free; never while terminating or closed (F2). The carrier
  ## calls it, round-robin over its connections, when a slot of the loop's
  ## pool frees.
  while c.state == csOpen and c.delayed.len > 0 and c.slotFree and result.len < max:
    let d = c.delayed[0]
    c.delayed.delete(0)
    c.delayedBytes -= d.bytes
    c.take(d.request.id)
    result.add(c.dispatch(d.request))

proc workEnded*(c: var CalleeConn, id: uint64): seq[CalleeAction] =
  ## [SPEC TRANSPORT §6, §8.6] The provider's work for request `id` ended:
  ## its slot is released and, while the connection is open, the next queued
  ## Requests are dispatched; with a shared pool the carrier does that instead,
  ## round-robin (`admitDelayed`). Works after close, when only the slot is
  ## left.
  if id notin c.executing:
    return @[]
  c.executing.excl(id)
  if not c.pool.isNil:
    dec c.pool.used
    return @[]
  c.admitDelayed()

proc onSubscribe(c: var CalleeConn, s: Subscribe): seq[CalleeAction] =
  ## [SPEC TRANSPORT §5.1] The overlap check, then the identifier check, before
  ## the event name is resolved or its access checked. The id is used from here
  ## on, whatever the outcome. [SPEC TRANSPORT §8.1 l.972; P3 ruling F8] During
  ## termination the result is the termination code, right after the overlap
  ## check, and nothing is recorded.
  if c.pendingOp(s.id):
    return
      c.close(closing(ecInvalidParams, "a Subscribe overlaps an uncommitted result"))
  if c.state == csTerminating:
    return @[send(subResult(s.id, mkSubscribe, Opt.some(c.termFailure)))]
  if s.id in c.usedSubIds:
    return @[send(subResult(s.id, mkSubscribe, Opt.some(failureOf(ecInvalidParams))))]
  if c.usedSubIds.len >= c.limits.maxSubscriptionIds:
    # [SPEC TRANSPORT §5.1, §8.6] Close rather than forget an id.
    return c.close(closing(ecTransport, "the subscription-id history is full"))
  c.usedSubIds.incl(s.id)
  if not c.boundary.knowsEvent(s.event) or not c.boundary.allowsEvent(s.event):
    # Resolved under the selected contract only, then the route's subscription
    # scope (§8.1).
    return @[send(subResult(s.id, mkSubscribe, Opt.some(failureOf(ecNotAuthorised))))]
  c.subs[s.id] = CalleeSub(event: s.event, pending: Opt.some(mkSubscribe))
  @[CalleeAction(kind: caSubscribe, subId: s.id, event: s.event)]

proc onUnsubscribe(c: var CalleeConn, id: uint64): seq[CalleeAction] =
  ## [SPEC TRANSPORT §5.1] An operation over an uncommitted result closes; an
  ## id with no active subscription fails with INVALID_PARAMS and changes
  ## nothing. During termination the result is the termination code and
  ## nothing changes (§8.1 l.972). The first Unsubscribe of a subscription the
  ## callee ended with a SubscriptionEnd succeeds (l.755); it then names no
  ## active subscription [P3 reading].
  if c.pendingOp(id):
    return
      c.close(closing(ecInvalidParams, "an Unsubscribe overlaps an uncommitted result"))
  if c.state == csTerminating:
    return @[send(subResult(id, mkUnsubscribe, Opt.some(c.termFailure)))]
  if id in c.ended:
    c.ended.excl(id)
    return @[send(subResult(id, mkUnsubscribe, Opt.none(InvocationFailure)))]
  var found = false
  c.subs.withValue(id, s):
    if s.active:
      s.pending = Opt.some(mkUnsubscribe)
      found = true
  if not found:
    return @[send(subResult(id, mkUnsubscribe, Opt.some(failureOf(ecInvalidParams))))]
  @[CalleeAction(kind: caUnsubscribe, id: id)]

proc frameFailed*(c: var CalleeConn, e: FrameError): seq[CalleeAction] =
  ## [SPEC TRANSPORT §2.1, §8.3] The frame reader refused a length prefix: send
  ## INVALID_PARAMS when writable, then close.
  if c.state == csClosed:
    return @[]
  c.close(closing(ecInvalidParams, "frame of " & $e.declared & " bytes over the limit"))

proc receive*(c: var CalleeConn, frame: openArray[byte]): seq[CalleeAction] =
  ## One frame body from the caller.
  if c.state == csClosed:
    return @[]
  if c.atCap:
    # [SPEC TRANSPORT §6, §8.6; A21] Every frame read while at the cap counts,
    # in number and in bytes (a Request can be 16 MiB), until the connection
    # is below the cap again.
    inc c.pastCapFrames
    c.pastCapBytes += frame.len
    if c.pastCapFrames > c.limits.maxPastCapFrames or
        c.pastCapBytes > c.limits.maxPastCapBytes:
      return c.close(closing(ecTransport, "the past-cap input budget is exhausted"))
  else:
    c.pastCapFrames = 0
    c.pastCapBytes = 0
  var m = decodeMessage(frame, c.limits.payloadDepth).valueOr:
    # [SPEC TRANSPORT §2.3, §8.3, §10] A float anywhere and a payload deeper
    # than P included; the ProtocolError carries no detail.
    return c.close(closing(ecInvalidParams, $error))
  case m.kind
  of mkRequest:
    c.onRequest(m.request, frame.len)
  of mkCancel:
    c.onCancel(m.cancel.id)
  of mkSubscribe:
    c.onSubscribe(m.subscribe)
  of mkUnsubscribe:
    c.onUnsubscribe(m.unsubscribe.id)
  of mkHello:
    # [SPEC TRANSPORT §3.3]
    c.close(closing(ecInvalidParams, "a Hello after establishment"))
  of mkProtocolError:
    # [SPEC TRANSPORT §2.3] Close without sending another ProtocolError.
    c.close(peerClosed(m.protocolError.code, "the caller reported an error"))
  of mkResponse, mkEvent, mkSubscriptionResult, mkSubscriptionEnd,
      mkSessionRenewalResult:
    # [SPEC TRANSPORT §1.4, §2.3] A callee-to-caller kind from the caller.
    c.close(closing(ecInvalidParams, "a message in the wrong direction"))
  of mkSessionRenewal:
    # [SPEC TRANSPORT §3.5] Valid only on established remote provider sessions.
    let act = c.renewal.acceptMessage(m.sessionRenewal)
    case act.kind
    of rcaClose:
      c.close(act.close)
    of rcaEvaluate:
      if c.state == csTerminating:
        var t = act.ticket
        wipe(t)
        let bytes = c.renewal.commitErr(c.termFailure)
        if bytes.isSome:
          @[send(bytes.get)]
        else:
          @[]
      else:
        @[
          CalleeAction(
            kind: caSessionRenewal,
            renewalExchange: act.exchange,
            renewalRevision: act.revision,
            renewalTicket: act.ticket,
          )
        ]

proc respond*(c: var CalleeConn, id: uint64, outcome: Outcome): Opt[seq[byte]] =
  ## [SPEC TRANSPORT §2.1, §4.1, §6] The one terminal Response of request `id`,
  ## or none when its Response is already committed (CANCELLED) or the
  ## connection is closed. A provider response outside its schema (a float or a
  ## payload deeper than P included) is MODULE_ERROR, as in direct mode
  ## (INTERFACE §4.3). A success Response that does not fit the peer's frame
  ## maximum is replaced by response-err MODULE_ERROR without detail and the
  ## session stays; an error Response always fits (a code, at most 512 bytes of
  ## message and 4096 of detail). During termination in-flight Requests can
  ## still be answered (§8.1, RUNTIME §9.3). The slot stays held until
  ## `workEnded`; a queued Request was never dispatched, so nothing can answer
  ## it yet.
  ##
  ## [DECISIONS G276] The response tree is the transport's decoded copy: zeroed
  ## once encoded when marked, and whenever it is not sent; the encoding is
  ## the caller's to zero once framed.
  if c.state == csClosed or id notin c.executing:
    if outcome.ok:
      wipe(outcome.response)
    return Opt.none(seq[byte])
  var methodName: string
  if not c.inFlight.pop(id, methodName):
    if outcome.ok:
      wipe(outcome.response)
    return Opt.none(seq[byte])
  let marked = outcome.ok and c.boundary.marked(methodName).response
  defer:
    if marked:
      wipe(outcome.response)
  var resp: Response
  if outcome.ok:
    checkPayload(outcome.response, c.limits.payloadDepth).isOkOr:
      wipe(outcome.response)
      return Opt.some(responseErr(id, failureOf(ecModule)))
    let commitment = c.boundary.commitResponse(methodName, outcome.response).valueOr:
      wipe(outcome.response)
      return Opt.some(responseErr(id, failureOf(ecModule)))
    resp =
      Response(id: id, ok: true, resultMap: outcome.response, commitment: commitment)
  elif checkFailure(outcome.failure).isOk:
    resp = Response(id: id, ok: false, failure: outcome.failure)
  else:
    # A failure the envelope cannot carry (code 0, an over-long message,
    # detail its code does not allow) is the module's fault [IMPL].
    resp = Response(id: id, ok: false, failure: failureOf(ecModule))
  var bytes = encoded(Message(kind: mkResponse, response: resp))
  if resp.ok:
    wipe(resp.commitment)
  else:
    wipe(resp.failure)
  if not fits(bytes.len, c.limits.peerFrameLimit):
    wipe(bytes)
    return Opt.some(responseErr(id, failureOf(ecModule)))
  Opt.some(move bytes)

proc sessionRenewalResultOk*(c: var CalleeConn, expiresAt: uint64): Opt[seq[byte]] =
  ## [SPEC TRANSPORT §3.5] Commits SessionRenewalResult-ok on an open session.
  if c.state == csClosed:
    return Opt.none(seq[byte])
  c.renewal.commitOk(expiresAt)

proc sessionRenewalResultErr*(
    c: var CalleeConn, failure: InvocationFailure
): Opt[seq[byte]] =
  ## [SPEC TRANSPORT §3.5] Commits SessionRenewalResult-err, leaving predecessor
  ## authorization unchanged.
  if c.state == csClosed:
    return Opt.none(seq[byte])
  c.renewal.commitErr(failure)

proc subscriptionResult*(
    c: var CalleeConn, id: uint64, failure = Opt.none(InvocationFailure)
): Opt[seq[byte]] =
  ## [SPEC TRANSPORT §5.1] Completes the outstanding operation of `id`. A failure
  ## leaves the active subscription state unchanged; the id stays used. The
  ## Unsubscribe of a subscription ended while it was outstanding succeeds
  ## (l.755).
  if c.state == csClosed:
    return Opt.none(seq[byte])
  var op = Opt.none(MessageKind)
  var drop = false
  var failure = failure
  c.subs.withValue(id, s):
    op = s.pending
    s.pending = Opt.none(MessageKind)
    if s.ended:
      failure = Opt.none(InvocationFailure)
    if op.isSome and failure.isNone:
      if op.get == mkSubscribe:
        s.active = true
      else:
        drop = true
    elif op == Opt.some(mkSubscribe):
      drop = true # a failed Subscribe leaves no subscription
  if op.isNone:
    return Opt.none(seq[byte])
  if drop:
    c.subs.del(id)
  Opt.some(subResult(id, op.get, failure))

proc endSubscription*(c: var CalleeConn, id: uint64): Opt[seq[byte]] =
  ## [SPEC TRANSPORT §5.1 l.752-756] Ends active subscription `id` while the
  ## session continues: a SubscriptionEnd NOT_AUTHORISED, the only cause this
  ## revision defines (the caller's authority to receive the event ended),
  ## committed after the last Event committed for `id`; none is committed after
  ## it. The id stays used, and the next Unsubscribe for it succeeds. With an
  ## Unsubscribe outstanding the end is still sent and that Unsubscribe then
  ## succeeds. None when `id` is not active (a Subscribe whose result is not
  ## committed is failed by its own result) or the session is not open.
  if c.state != csOpen:
    return Opt.none(seq[byte])
  var active, pending = false
  c.subs.withValue(id, s):
    active = s.active
    pending = s.pending.isSome
    if active and pending:
      s.active = false
      s.ended = true
  if not active:
    return Opt.none(seq[byte])
  if not pending:
    c.subs.del(id)
    c.ended.incl(id)
  Opt.some(
    encoded(
      Message(
        kind: mkSubscriptionEnd,
        subscriptionEnd: SubscriptionEnd(id: id, failure: failureOf(ecNotAuthorised)),
      )
    )
  )

func eventBytes(
    c: CalleeConn, sub: uint64, event: string, data: CborValue, cm: PayloadCommitment
): Result[seq[byte], PublishError] =
  let bytes = encoded(
    Message(
      kind: mkEvent, event: Event(sub: sub, event: event, data: data, commitment: cm)
    )
  )
  if not fits(bytes.len, c.limits.peerFrameLimit):
    return err(
      publishError(
        peTooLarge,
        "an Event of " & $bytes.len & " bytes does not fit the peer's frame maximum",
      )
    )
  ok(bytes)

func commitData(
    c: CalleeConn, event: string, data: CborValue
): Result[PayloadCommitment, PublishError] =
  checkPayload(data, c.limits.payloadDepth).isOkOr:
    return err(publishError(peInvalid, error.msg))
  let cm = c.boundary.commitEvent(event, data).valueOr:
    return err(
      publishError(
        if error.cause == rcUnknownTarget: peNotInContract else: peInvalid, error.msg
      )
    )
  ok(cm)

func checkOpen(c: CalleeConn): Result[void, PublishError] =
  case c.state
  of csClosed:
    err(publishError(peClosed, "the connection is closed"))
  of csTerminating:
    err(
      PublishError(
        kind: peEnded, msg: "the route's access has ended", ended: c.termCode
      )
    )
  of csOpen:
    ok()

func checkScope(c: CalleeConn, event: string): Result[void, PublishError] =
  ## [SPEC TRANSPORT §8.1; RUNTIME §9.3 l.2923] The route's `publish_events`.
  if c.publishScope.isSome and event notin c.publishScope.get:
    return err(
      publishError(peNotInContract, event & " is outside the route's publish scope")
    )
  ok()

proc publish*(
    c: var CalleeConn, id: uint64, data: CborValue
): Result[seq[byte], PublishError] =
  ## [SPEC TRANSPORT §2.1, §4.1, §5.1] An Event for active subscription `id`,
  ## with its payload commitment. Nothing is committed before the successful
  ## result, after a successful Unsubscribe or once the route's access ended,
  ## and an Event that does not fit the peer's frame maximum is not committed
  ## (`peTooLarge`). An event outside the route's publish scope is never
  ## committed (`peNotInContract`).
  ?c.checkOpen()
  var event = ""
  var active = false
  c.subs.withValue(id, s):
    active = s.active
    event = s.event
  if not active:
    return err(publishError(peNoDestination, "no active subscription " & $id))
  ?c.checkScope(event)
  let cm = ?c.commitData(event, data)
  c.eventBytes(id, event, data, cm)

proc publishScoped*(
    c: var CalleeConn, reqId: uint64, event: string, data: CborValue
): Result[seq[seq[byte]], PublishError] =
  ## [SPEC TRANSPORT §5.2, §6; RUNTIME §7.3.1] Invocation-scoped publication
  ## through the destination of request `reqId`: one Event per active
  ## subscription to `event` on this connection, in subscription-id order, and
  ## none when there is no such subscription. The destination closes when the
  ## request's terminal Response or CANCELLED is committed: later publications
  ## fail (`peNoDestination`), and earlier Events stay committed. The Events
  ## carry no request id. Every Event must fit, or none is committed on this
  ## connection (`peTooLarge`). An event outside the route's publish scope is
  ## never committed (`peNotInContract`).
  ?c.checkOpen()
  if reqId notin c.inFlight or reqId notin c.executing:
    return err(
      publishError(peNoDestination, "request " & $reqId & " is no longer in flight")
    )
  ?c.checkScope(event)
  let cm = ?c.commitData(event, data)
  var ids: seq[uint64]
  for id, s in c.subs:
    if s.active and s.event == event:
      ids.add(id)
  ids.sort()
  var frames: seq[seq[byte]]
  for id in ids:
    frames.add(?c.eventBytes(id, event, data, cm))
  ok(frames)

func terminationCode*(c: CalleeConn): ErrorCode =
  ## While terminating: NOT_AUTHORISED or NOT_READY.
  c.termCode

func risen(a, b: ErrorCode): ErrorCode =
  ## [SPEC RUNTIME l.1267] An authority end outranks a readiness end; the code
  ## never falls back.
  if a == ecNotAuthorised or b == ecNotAuthorised: ecNotAuthorised else: a

proc beginTermination*(c: var CalleeConn, code = ecNotAuthorised): seq[CalleeAction] =
  ## [SPEC TRANSPORT §8.1, §8.1.2] The route (or system-service binding) ended:
  ## `code` is NOT_AUTHORISED when its authority expired or was revoked,
  ## NOT_READY when its readiness ended (l.977). Admission stops: a new Request
  ## gets a committed response-err with the code without dispatch; a new
  ## Subscribe or Unsubscribe a failed result with the code, and no state
  ## changes (l.972). Every subscription ends and no Event is committed after
  ## this; an outstanding Subscribe or Unsubscribe fails with the code, so each
  ## operation still gets its one result (§5.1), except the Unsubscribe of a
  ## subscription already ended by a SubscriptionEnd, which succeeds (l.755).
  ## In-flight Requests stay for the Runtime's in-flight policy (RUNTIME §9.3):
  ## they can still be answered or cancelled. Queued Requests had not been
  ## dispatched when admission stopped: each gets response-err with the code
  ## and is never dispatched (F2). `finishTermination` then closes; it waits for
  ## no further input. On a session already terminating, an authority end
  ## raises a readiness code to NOT_AUTHORISED (RUNTIME l.1267).
  case c.state
  of csClosed:
    return @[]
  of csTerminating:
    c.termCode = risen(c.termCode, code)
    return @[]
  of csOpen:
    discard
  c.state = csTerminating
  c.termCode = code
  var acts: seq[CalleeAction]
  for d in c.delayed:
    c.inFlight.del(d.request.id)
    acts.add(send(responseErr(d.request.id, c.termFailure)))
  c.dropDelayed()
  var ops: seq[(uint64, MessageKind, bool)]
  for id, s in c.subs:
    if s.pending.isSome:
      ops.add((id, s.pending.get, s.ended))
  ops.sort()
  for (id, op, ended) in ops:
    acts.add(
      send(
        if ended:
          subResult(id, op, Opt.none(InvocationFailure))
        else:
          subResult(id, op, Opt.some(c.termFailure))
      )
    )
  c.subs.clear()
  c.ended.clear()
  acts

proc finishTermination*(c: var CalleeConn, code = ecNotAuthorised): seq[CalleeAction] =
  ## [SPEC TRANSPORT §8.1] ProtocolError with the termination code (`code`
  ## raised by the code `beginTermination` set), with no message or detail,
  ## when writable, then close. Callable at once after `beginTermination`:
  ## termination neither waits for another Request nor reads the unread ones.
  ## Requests still in flight are abandoned; their callers get TRANSPORT_ERROR
  ## (§3.2).
  let ending =
    case c.state
    of csClosed:
      return @[]
    of csTerminating:
      risen(c.termCode, code)
    of csOpen:
      code
  c.close(
    closing(
      ending,
      if ending == ecNotAuthorised:
        "the route's authorization ended"
      else:
        "the route is no longer ready",
    )
  )

# Caller ----------------------------------------------------------------------------

type
  CallerEventKind* = enum
    ceResponse ## request `id` finished with `outcome`
    ceEvent ## an Event for subscription `id`
    ceSubscription ## the operation `op` on subscription `id` completed
    ceSubscriptionEnd
      ## the callee ended subscription `id` (§5.1): `op` is mkSubscriptionEnd,
      ## `failure` is strictly NOT_AUTHORISED
    ceSessionRenewalResult ## the callee completed a SessionRenewal exchange (§3.5)
    ceClose ## the connection closed; pending calls are reported as ceResponse

  CallerEvent* = object
    id*: uint64
    case kind*: CallerEventKind
    of ceResponse:
      outcome*: Outcome
      marked*: bool ## a marked result: its tree is zeroed once re-encoded
    of ceEvent:
      event*: string
      data*: CborValue
    of ceSubscription, ceSubscriptionEnd:
      op*: MessageKind
      failure*: Opt[InvocationFailure]
    of ceSessionRenewalResult:
      renewalOk*: bool
      renewalExchange*: uint64
      renewalRevision*: uint64
      renewalExpiresAt*: uint64
      renewalFailure*: Opt[InvocationFailure]
    of ceClose:
      close*: CloseReason

  CallerSub = object
    event: string
    active: bool
    pending: Opt[MessageKind]
    abandoned: bool ## local delivery given up: Events are validated, not delivered

  CallerConn* = object ## The caller side of one established provider session.
    boundary*: Boundary
    state*: ConnState
    limits: TransportLimits
    lastId: Opt[uint64] ## the last Request id transmitted
    pending: Table[uint64, string] ## Request id -> method, awaited
    abandoned: Table[uint64, string]
      ## Request id -> method: transmitted, no longer awaited, no terminal
      ## Response received yet (§3.4)
    subs: Table[uint64, CallerSub]
    usedSubIds: HashSet[uint64] ## every id sent in a Subscribe (§5.1)
    renewal*: CallerRenewal
      ## [SPEC TRANSPORT §3.5] enabled only on established remote provider sessions

func callerConn*(
    b: Boundary, firstId = 0'u64, limits = defaultLimits(), allowRenewal = false
): CallerConn =
  ## `firstId` is the first Request id; later ones are each one larger.
  var c = CallerConn(
    boundary: b, state: csOpen, limits: limits, renewal: callerRenewal(allowRenewal)
  )
  if firstId > 0:
    c.lastId = Opt.some(firstId - 1)
  c

func limits*(c: CallerConn): TransportLimits =
  c.limits

func pendingCalls*(c: CallerConn): int =
  ## Calls whose terminal Response is awaited.
  c.pending.len

func outstandingCalls*(c: CallerConn): int =
  ## Transmitted Requests with no terminal Response received, abandoned ones
  ## included: the correlation state `maxCalls` bounds.
  c.pending.len + c.abandoned.len

func usedSubscriptionIds*(c: CallerConn): int =
  ## The subscription-id history `maxSubscriptionIds` bounds (§5.1).
  c.usedSubIds.len

proc shut(c: var CallerConn, r: CloseReason): seq[CallerEvent] =
  ## [SPEC TRANSPORT §3.2] Every pending call fails with a synthetic
  ## TRANSPORT_ERROR and every subscription ends. Requests are not replayed.
  var ids: seq[uint64]
  for id, _ in c.pending:
    ids.add(id)
  ids.sort()
  var events: seq[CallerEvent]
  for id in ids:
    events.add(
      CallerEvent(
        id: id,
        kind: ceResponse,
        outcome: Outcome(ok: false, failure: failureOf(ecTransport)),
      )
    )
  c.state = csClosed
  c.renewal.close()
  c.pending.clear()
  c.abandoned.clear()
  c.subs.clear()
  events.add(CallerEvent(kind: ceClose, close: r))
  events

proc close*(c: var CallerConn): seq[CallerEvent] =
  ## Closes the connection locally (or after the carrier dropped).
  if c.state == csClosed:
    return @[]
  c.shut(peerClosed(ecTransport, "closed"))

proc request*(
    c: var CallerConn, methodName: string, params: CborValue
): Result[(uint64, seq[byte]), LocalFailure] =
  ## [SPEC TRANSPORT §2.1, §4.1, §7, §8.6] A Request with the next id and the
  ## commitment of its validated params. Nothing is sent, and no id consumed,
  ## when the connection is closed (NOT_READY, [IMPL-DECISION G22]), `maxCalls`
  ## calls are outstanding (MODULE_ERROR), the method is not in the selected
  ## contract (METHOD_NOT_FOUND), the params fail it (INVALID_PARAMS), or the
  ## Request does not fit the peer's frame maximum (MODULE_ERROR). With no
  ## larger id left, the connection closes and nothing is sent.
  if c.state == csClosed:
    return err(localFailure(ecNotReady, "the connection is closed"))
  if c.outstandingCalls >= c.limits.maxCalls:
    return err(localFailure(ecModule, "maxCalls calls are outstanding"))
  checkPayload(params, c.limits.payloadDepth).isOkOr:
    return err(localFailure(ecInvalidParams, error.msg))
  var commitment = c.boundary.commitRequest(methodName, params).valueOr:
    return err(localFailure(error.failure.code, error.msg))
  defer:
    wipe(commitment) # [DECISIONS G276]
  if c.lastId == Opt.some(high(uint64)):
    discard c.shut(peerClosed(ecTransport, "no larger Request id"))
    return
      err(localFailure(ecTransport, "no larger Request id: the connection is closed"))
  let id =
    if c.lastId.isSome:
      c.lastId.get + 1
    else:
      0'u64
  var bytes = encoded(
    Message(
      kind: mkRequest,
      request:
        Request(id: id, methodName: methodName, params: params, commitment: commitment),
    )
  )
  if not fits(bytes.len, c.limits.peerFrameLimit):
    wipe(bytes) # [DECISIONS G276]
    return err(
      localFailure(
        ecModule,
        "a Request of " & $bytes.len & " bytes does not fit the peer's frame maximum",
      )
    )
  c.lastId = Opt.some(id)
  c.pending[id] = methodName
  ok((id, move bytes))

func cancel*(c: CallerConn, id: uint64): Opt[seq[byte]] =
  ## [SPEC TRANSPORT §6] A Cancel for a transmitted request with no terminal
  ## Response yet, awaited or abandoned. It still gets exactly one Response:
  ## CANCELLED or the one already committed.
  if c.state == csClosed or (id notin c.pending and id notin c.abandoned):
    return Opt.none(seq[byte])
  Opt.some(encoded(Message(kind: mkCancel, cancel: Cancel(id: id))))

proc abandon*(c: var CallerConn, id: uint64): bool =
  ## [SPEC TRANSPORT §3.4] Gives up on a pending request (a local timeout). Its
  ## protocol state stays: the first late Response is still validated, then
  ## discarded, and only then is the id retired.
  var methodName: string
  if not c.pending.pop(id, methodName):
    return false
  c.abandoned[id] = methodName
  true

proc abandonSubscription*(c: var CallerConn, id: uint64): bool =
  ## [SPEC TRANSPORT §3.4] Gives up local delivery for subscription `id`: its
  ## Events are still validated, then discarded instead of reported, and its
  ## SubscriptionResults still update the protocol state. Only `unsubscribe`
  ## (once no operation is outstanding) or closing stops it.
  var found = false
  c.subs.withValue(id, s):
    s.abandoned = true
    found = true
  found

proc subscribe*(
    c: var CallerConn, id: uint64, event: string
): Result[seq[byte], LocalFailure] =
  ## [SPEC TRANSPORT §5.1] A Subscribe with an id unused on this connection for
  ## an event of the selected contract. Nothing is sent when the connection is
  ## closed (NOT_READY), the id was ever used (INVALID_PARAMS), the id history is
  ## full (MODULE_ERROR), or the event is not in the selected contract
  ## (NOT_AUTHORISED, the callee's answer) [IMPL].
  if c.state == csClosed:
    return err(localFailure(ecNotReady, "the connection is closed"))
  if id in c.usedSubIds:
    return
      err(localFailure(ecInvalidParams, "subscription id " & $id & " was already used"))
  if c.usedSubIds.len >= c.limits.maxSubscriptionIds:
    return err(localFailure(ecModule, "the subscription-id history is full"))
  if not c.boundary.knowsEvent(event):
    return err(
      localFailure(ecNotAuthorised, event & " is not an event of the selected contract")
    )
  c.usedSubIds.incl(id)
  c.subs[id] = CallerSub(event: event, pending: Opt.some(mkSubscribe))
  ok(encoded(Message(kind: mkSubscribe, subscribe: Subscribe(id: id, event: event))))

proc unsubscribe*(c: var CallerConn, id: uint64): Result[seq[byte], LocalFailure] =
  ## [SPEC TRANSPORT §5.1] At most one control operation per id is outstanding.
  if c.state == csClosed:
    return err(localFailure(ecNotReady, "the connection is closed"))
  var found = false
  c.subs.withValue(id, s):
    if s.active and s.pending.isNone:
      s.pending = Opt.some(mkUnsubscribe)
      found = true
  if not found:
    return err(
      localFailure(
        ecInvalidParams,
        "subscription " & $id & " is not active or has an operation outstanding",
      )
    )
  ok(encoded(Message(kind: mkUnsubscribe, unsubscribe: Unsubscribe(id: id))))

proc sessionRenewal*(
    c: var CallerConn, ticket: openArray[byte]
): Result[seq[byte], LocalFailure] =
  ## [SPEC TRANSPORT §3.5] Starts one SessionRenewal exchange on an established
  ## remote provider session.
  if c.state == csClosed:
    return err(localFailure(ecNotReady, "the connection is closed"))
  c.renewal.start(ticket)

proc onResponse(c: var CallerConn, r: var Response): seq[CallerEvent] =
  ## [SPEC TRANSPORT §3.4, §4.1] A Response must name a transmitted Request with
  ## no terminal Response received. One no longer awaited is still validated,
  ## then discarded, and its id retired; a later one is a duplicate.
  ## [DECISIONS G276] Its value root is zeroed once checked; a result that is
  ## not delivered is zeroed, and a delivered marked one once re-encoded
  ## (`marked`, read by the I/O carrier). `r` is the decoded message's own:
  ## a failure is moved into the event, so no copy of its text is left.
  defer:
    if r.ok:
      wipe(r.commitment)
  var methodName: string
  var awaited = true
  if not c.pending.pop(r.id, methodName):
    if not c.abandoned.pop(r.id, methodName):
      if r.ok:
        wipe(r.resultMap)
      else:
        wipe(r.failure) # its method is not known: the text may quote a payload
      return c.shut(closing(ecInvalidParams, "a Response for no outstanding request"))
    awaited = false
  let checked = c.boundary.acceptResponse(methodName, r)
  if checked.isErr or not awaited:
    if r.ok:
      wipe(r.resultMap)
    else:
      wipe(r.failure)
  if checked.isErr:
    # The waiting call gets TRANSPORT_ERROR (from `shut`).
    if awaited:
      c.pending[r.id] = methodName
    return c.shut(closing(checked.error.failure.code, checked.error.msg))
  if not awaited:
    return @[]
  let outcome =
    if r.ok:
      Outcome(ok: true, response: r.resultMap)
    else:
      Outcome(ok: false, failure: move r.failure)
  @[
    CallerEvent(
      id: r.id,
      kind: ceResponse,
      outcome: outcome,
      marked: r.ok and c.boundary.marked(methodName).response,
    )
  ]

proc onEvent(c: var CallerConn, e: Event): seq[CallerEvent] =
  ## [SPEC TRANSPORT §3.4, §4.1] An Event must name an active subscription and
  ## its event, and pass the receiving checks; an abandoned subscription's
  ## Event is then discarded.
  var found, abandoned = false
  c.subs.withValue(e.sub, s):
    found = s.active and s.event == e.event
    abandoned = s.abandoned
  if not found:
    return c.shut(closing(ecInvalidParams, "an Event for no active subscription"))
  c.boundary.acceptEvent(e).isOkOr:
    return c.shut(closing(error.failure.code, error.msg))
  if abandoned:
    return @[]
  @[CallerEvent(id: e.sub, kind: ceEvent, event: e.event, data: e.data)]

proc onSubscriptionEnd(c: var CallerConn, e: var SubscriptionEnd): seq[CallerEvent] =
  ## [SPEC TRANSPORT §3.4, §5.1 l.847-852] A SubscriptionEnd must carry error
  ## code NOT_AUTHORISED and name an active subscription; any other error code
  ## or inactive subscription is an invalid message under §2.3 (ProtocolError
  ## INVALID_PARAMS + close). With an Unsubscribe outstanding the end is valid
  ## and that operation stays, so its result still matches. An abandoned
  ## subscription's valid end updates the state only.
  if e.failure.code != ecNotAuthorised:
    wipe(e.failure)
    return c.shut(
      closing(
        ecInvalidParams, "a SubscriptionEnd with a code other than NOT_AUTHORISED"
      )
    )
  var active, abandoned, pending = false
  c.subs.withValue(e.id, s):
    active = s.active
    abandoned = s.abandoned
    pending = s.pending.isSome
    s.active = false
  if not active:
    wipe(e.failure)
    return
      c.shut(closing(ecInvalidParams, "a SubscriptionEnd for no active subscription"))
  if not pending:
    c.subs.del(e.id)
  if abandoned:
    wipe(e.failure)
    return @[]
  @[
    CallerEvent(
      id: e.id,
      kind: ceSubscriptionEnd,
      op: mkSubscriptionEnd,
      failure: Opt.some(move e.failure),
    )
  ]

proc onSubscriptionResult(c: var CallerConn, r: SubscriptionResult): seq[CallerEvent] =
  ## [SPEC TRANSPORT §3.4, §5.1] It must match the id and operation of an
  ## outstanding Subscribe or Unsubscribe; it updates the protocol state even
  ## for an abandoned subscription.
  var matched = false
  var drop = false
  c.subs.withValue(r.id, s):
    if s.pending == Opt.some(r.operation):
      matched = true
      s.pending = Opt.none(MessageKind)
      if r.failure.isNone:
        if r.operation == mkSubscribe:
          s.active = true
        else:
          drop = true
      elif r.operation == mkSubscribe:
        drop = true
  if not matched:
    return c.shut(closing(ecInvalidParams, "a SubscriptionResult for no operation"))
  if drop:
    c.subs.del(r.id)
  @[CallerEvent(id: r.id, kind: ceSubscription, op: r.operation, failure: r.failure)]

proc frameFailed*(c: var CallerConn, e: FrameError): seq[CallerEvent] =
  ## [SPEC TRANSPORT §2.1, §8.3] As for the callee; pending calls fail with
  ## TRANSPORT_ERROR.
  if c.state == csClosed:
    return @[]
  c.shut(closing(ecInvalidParams, "frame of " & $e.declared & " bytes over the limit"))

proc receive*(c: var CallerConn, frame: openArray[byte]): seq[CallerEvent] =
  ## One frame body from the callee.
  if c.state == csClosed:
    return @[]
  var m = decodeMessage(frame, c.limits.payloadDepth).valueOr:
    # [SPEC TRANSPORT §2.3, §8.3, §10]
    return c.shut(closing(ecInvalidParams, $error))
  case m.kind
  of mkResponse:
    c.onResponse(m.response)
  of mkEvent:
    c.onEvent(m.event)
  of mkSubscriptionResult:
    c.onSubscriptionResult(m.subscriptionResult)
  of mkSubscriptionEnd:
    c.onSubscriptionEnd(m.subscriptionEnd)
  of mkHello:
    # [SPEC TRANSPORT §3.3]
    c.shut(closing(ecInvalidParams, "a Hello after establishment"))
  of mkProtocolError:
    # [SPEC TRANSPORT §2.3, §3.2, §8.1] Close without a reply; pending calls
    # get TRANSPORT_ERROR whatever the code.
    c.shut(peerClosed(m.protocolError.code, "the callee reported an error"))
  of mkRequest, mkSubscribe, mkUnsubscribe, mkCancel, mkSessionRenewal:
    # [SPEC TRANSPORT §1.4, §2.3]
    c.shut(closing(ecInvalidParams, "a message in the wrong direction"))
  of mkSessionRenewalResult:
    let ev = c.renewal.acceptMessage(m.sessionRenewalResult)
    case ev.kind
    of rceClose:
      c.shut(ev.close)
    of rceOk:
      @[
        CallerEvent(
          id: ev.exchange,
          kind: ceSessionRenewalResult,
          renewalOk: true,
          renewalExchange: ev.exchange,
          renewalRevision: ev.revision,
          renewalExpiresAt: ev.expiresAt,
        )
      ]
    of rceRefused:
      @[
        CallerEvent(
          id: ev.refusedExchange,
          kind: ceSessionRenewalResult,
          renewalOk: false,
          renewalExchange: ev.refusedExchange,
          renewalRevision: ev.refusedRevision,
          renewalFailure: Opt.some(ev.failure),
        )
      ]
