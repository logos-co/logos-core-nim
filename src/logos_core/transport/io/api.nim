## TRANSPORT §2.1, §3, §8.2, §8.6; G77(a): the public types of the unix-stream
## transport I/O layer. One Runtime-owned I/O thread per process runs a chronos
## dispatcher (`loop.nim`); an owner on any other thread talks to it only through
## values: `IoCommand`s in, `IoEvent`s out. Neither type holds a `ref`, a `ptr`
## or a closure (checked below at compile time): payloads cross as deterministic
## CBOR bytes and are decoded again on the receiving thread, because a cyclic
## `ref` graph moved between threads crashes ORC (DECISIONS I75).

{.push raises: [].}

import std/macros
import results
import logos_sdk_common/cbor
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/outcome
import ../[envelope, framing, hello, limits, session, ticket]

export results, hashinput, outcome, hello, limits, ticket, PublishErrorKind, MessageKind

type
  ConnId* = uint64
    ## One connection. An owner picks the ids of its outbound connections below
    ## `AcceptedConnBase`; accepted connections get ids from it upward.
  EndpointId* = uint64 ## one served endpoint, chosen by the owner

const AcceptedConnBase* = 1'u64 shl 62

type
  PeerIdentity* = object
    ## [SPEC TRANSPORT §8.2, §8.2.1; DECISIONS G330] The operating-system
    ## identity a caller expects at the endpoint, from its protected Runtime
    ## context, never from the descriptor (TRN-0187, TRN-0360). On Windows,
    ## `runtimeHandle` carries the independently held
    ## `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` HANDLE value and
    ## `expectedSid` the expected Runtime token user SID.
    uid*: uint32
    runtimeHandle*: uint64
    expectedSid*: string

  PeerCred* = object
    ## What `SO_PEERCRED` or `getpeereid` (POSIX) or `SIO_AF_UNIX_GETPEERPID`
    ## with held-handle verification (Windows, G330) reports for a connected
    ## socket: the identity of the process that created the listener (for a
    ## caller) or that connected (for a callee). `pid` is for diagnostics on
    ## POSIX and verified against the held handle on Windows.
    uid*, gid*: uint32
    pid*: Opt[int32]
    sid*: string

  ContractInput* = object
    ## The construction input a thread rebuilds a contract from: the encoded
    ## `logos.schema_response` whose primary contract is `root` (INTERFACE §5.1).
    ## A callee gives its provider's primary contract, so any contract it serves
    ## can be selected; a caller gives the route's selected contract.
    root*: Digest
    schema*: seq[byte]
    system*: bool ## a Logos-defined contract, which may use reserved names

  TransportConfig* = object
    ## Every limit of one I/O thread, documented with its scope and exhaustion
    ## behaviour in `aggregate.nim` and `docs/CONFORMANCE.md` [SPEC TRANSPORT
    ## §8.6]. Times are nanoseconds. Checked by `validate` before a loop starts.
    frameLimit*, peerFrameLimit*: uint32 ## per connection (§2.1, I52)
    maxPayloadDepth*: int ## P for every decoder (INTERFACE §4.5.1; C36)
    maxInFlight*, maxCalls*, maxSubscriptionIds*: int ## per connection (I52)
    maxDelayedRequests*, maxDelayedBytes*: int ## per connection (A21)
    maxPastCapFrames*, maxPastCapBytes*: int ## per connection (A21)
    maxTotalExecuting*: int ## execution slots, all connections
    maxTotalCalls*: int ## outstanding outbound calls, all connections
    maxTotalSubscriptions*: int ## callee subscriptions held, all connections
    maxTotalSubscriptionIds*: int ## subscription-id history, all connections
    callerUndeliveredBytes*: int
      ## per connection: Event frames handed to the owner and not released
    maxPendingOutputBytes*: int
      ## Response and Event payloads submitted and not yet committed (F8)
    terminationDrain*: int64
      ## after `beginTermination`, how long in-flight work may finish before
      ## `finishTermination`; 0: at once
    helloTimeout*: int64 ## the whole Hello exchange (G61)
    admissionTimeout*: int64 ## how long a frame waits for input bytes
    writeStallTimeout*: int64 ## pending output and no byte written
    closeLinger*: int64 ## flushing a final ProtocolError before close
    connOutputBytes*: int ## one connection's committed output
    controlReserve*: int ## of `connOutputBytes`, for control frames only
    maxInbound*: int ## accepted connections, pending Hellos included
    maxPendingHellos*: int
    maxOutbound*: int
    maxHelloInputBytes*: int ## frame bodies read before establishment
    maxInputBytes*: int ## frame bodies held after establishment
    maxOutputBytes*: int ## committed output, all connections
    listenBacklog*: int

  SubmitResult* = enum
    sbOk ## queued for the I/O thread
    sbBusy
      ## not queued: `maxPendingOutputBytes` is full; submit again later, or
      ## use `submitWait`
    sbStopped ## not queued: the loop has stopped
    sbRefused
      ## `submitWait` was called on the I/O thread or an owner thread, where
      ## waiting could deadlock; nothing was queued

  TooLargeAction* = enum
    ## What a publication does with an Event that does not fit the peer's
    ## frame maximum (TRANSPORT §2.1; G165): it is never committed.
    tlReport ## report `evPublishFailed` and keep the connection
    tlClose ## ProtocolError TRANSPORT_ERROR and close (G165(a))

  AdmitVerdictKind* = enum
    ## [IMPL] The first kind carries no fields, as `IoCommandKind`.
    avUnavailable
      ## the owner could not evaluate the Hello: ProtocolError MODULE_ERROR,
      ## close, and the ticket stays live (§3.1 step 3)
    avEstablished ## the Hello passed and its ticket was redeemed
    avFailed ## a Hello check failed: send `code` (unless the peer sent it) and close

  AdmitVerdict* = object
    case kind*: AdmitVerdictKind
    of avUnavailable:
      discard
    of avEstablished:
      response*: seq[byte] ## the encoded Hello response
      binding*: RouteBinding ## never the ticket
      endsIn*: Opt[int64] ## when the session's authorization ends, from now
      earlier*: Opt[ContractInput]
        ## [G394; synthesis §3] with a session on an earlier contract: that
        ## contract's input, accepted at the endpoint's first such session
        ## and kept; [IMPL] it rides every one, so a first session that ends
        ## before its verdict lands leaves nothing unaccepted
    of avFailed:
      code*: ErrorCode
      peer*: bool ## the caller reported it with a ProtocolError: send nothing

  CallOutcome* = object
    ## A call's terminal outcome: the encoded result map when `ok`, else
    ## `failure`. [IMPL] Not a case object: a `bool` discriminator cannot have
    ## a first branch without fields (`IoCommandKind`).
    ok*: bool
    result*: seq[byte]
    failure*: InvocationFailure

  IoCommandKind* = enum
    ## [IMPL] The first kind carries no fields (as the runtime's `MsgKind`).
    ## Nim 2.2.14's `=wasMoved` for a case object resets the active branch,
    ## sets the discriminator to its first value and resets that branch too,
    ## reading the discriminators of case objects nested in it from bytes
    ## another branch wrote: undefined behaviour (UBSan: `Channel.send` of a
    ## `cmdCall`, with `cmdServe` first). A field-less first branch leaves
    ## nothing to reset.
    cmdShutdown ## internal: `stopTransport`
    cmdServe ## accept on `listener` for `served`
    cmdServeVirtual
      ## [G125 (b)] register a socketless virtual endpoint for in-process remote legs
    cmdAdoptCallee
      ## [G125 (b)] adopt a pre-connected in-process `socketpair` fd on a served endpoint
    cmdStopServing ## stop accepting; established connections stay
    cmdAdmit ## the verdict on an `evHello`
    cmdRespond ## the terminal Response of a dispatched Request
    cmdConnect ## open an outbound connection and run the Hello
    cmdAdoptCaller
      ## [Track B; B-C1; G125 (b)] adopt an already-connected fd (brokered
      ## local-transport socket or in-process `socketpair` leg) and run Hello
    cmdCall ## send a Request
    cmdCancel ## send Cancel for a call
    cmdAbandon ## stop awaiting a call (§3.4)
    cmdClose ## close a connection
    cmdTerminate
      ## callee: the route's authority or readiness ended; terminate the
      ## session with `termCode` (§8.1), in the phases `termPhase` names
    cmdEndSubscription
      ## callee: end active subscription `subId` with a SubscriptionEnd
      ## NOT_AUTHORISED while the session continues (§5.1)
    cmdWorkEnded ## callee: the provider's work for a Request ended
    cmdSubscriptionResult ## callee: the result of an `evSubscribe` or `evUnsubscribe`
    cmdPublish ## callee: an Event to every subscriber at an endpoint
    cmdPublishScoped ## callee: an invocation-scoped Event (§5.2, §6)
    cmdSubscribe ## caller: a Subscribe
    cmdUnsubscribe ## caller: an Unsubscribe
    cmdAbandonSubscription ## caller: stop delivering a subscription's Events (§3.4)
    cmdRelease ## caller: the owner is done with `evEvent` bytes (credits)
    cmdPublishConn
      ## callee: an ordinary Event to the subscriptions of one connection
      ## (E1, DECISIONS I90): the owner authorizes each route's delivery
    cmdIntrospect
      ## callee: answer a dispatched `logos.schema` Request from the selected
      ## contract, once the owner authorized it (E3, DECISIONS I90)

  TermPhase* = enum
    ## [SPEC TRANSPORT §8.1] Which part of a termination `cmdTerminate` runs.
    tpWhole ## stop admission, then, after `terminationDrain`, ProtocolError and close
    tpBegin
      ## stop admission only: the owner bounds the in-flight work's completion
      ## and sends `tpFinish` (G174)
    tpFinish ## ProtocolError and close, admission stopped or not

  IoCommand* = object
    conn*: ConnId
    case kind*: IoCommandKind
    of cmdShutdown, cmdClose:
      discard
    of cmdTerminate:
      termCode*: ErrorCode
        ## NOT_READY for a readiness end (§8.1 l.977); any other value,
        ## the zero default included, is an authority end: NOT_AUTHORISED
      termPhase*: TermPhase
    of cmdServe, cmdServeVirtual:
      endpoint*: EndpointId
      listener*: cint ## an adopted listening fd (`cmdServe`); -1 for `cmdServeVirtual`
      served*: CalleeEndpoint
      contract*: ContractInput ## the provider's primary contract
      serveSystem*: bool
        ## [DECISIONS G504; PKG-0559] system-service listener: reserves output
        ## headroom in both pools for connections accepted here
    of cmdAdoptCallee:
      adoptEndpoint*: EndpointId
      adoptCalleeFd*: cint
    of cmdStopServing:
      stopEndpoint*: EndpointId
    of cmdAdmit:
      verdict*: AdmitVerdict
    of cmdRespond:
      requestId*: uint64
      outcome*: CallOutcome
      workEnded*: bool ## also `cmdWorkEnded`: the common case
      system*: bool
        ## [DECISIONS G504; PKG-0559] response on a system-service session:
        ## may use the reserved headroom of `maxPendingOutputBytes`
    of cmdConnect:
      path*: string ## the exact endpoint path (§9.1)
      expected*: PeerIdentity
      module*: string
      ticket*: RouteTicket ## taken by value; zeroed once written
      selected*: ContractInput ## the route's selected contract
      firstId*: uint64 ## the first Request id
    of cmdAdoptCaller:
      adoptFd*: cint ## already-connected socket fd; the I/O thread owns it
      adoptExpected*: PeerIdentity
      adoptSelfPeer*: bool
        ## true for in-process `socketpair` legs (G125 (b)): bypasses
        ## `verifyPeer` (`getpeereid` returns `EINVAL` on XNU `socketpair`)
        ## and populates `selfPeerCred()`
      adoptModule*: string
      adoptTicket*: RouteTicket ## taken by value; zeroed once written
      adoptSelected*: ContractInput ## the route's selected contract
      adoptFirstId*: uint64 ## the first Request id
    of cmdCall:
      tag*: uint64 ## owner-chosen, unique on the connection
      methodName*: string
      params*: seq[byte] ## the encoded params map
    of cmdCancel, cmdAbandon:
      callTag*: uint64
    of cmdWorkEnded:
      endedId*: uint64
    of cmdSubscriptionResult, cmdSubscribe, cmdUnsubscribe, cmdAbandonSubscription,
        cmdEndSubscription:
      subId*: uint64
      subEvent*: string ## cmdSubscribe: the event
      subFailure*: Opt[InvocationFailure]
        ## cmdSubscriptionResult: none commits the successful result
    of cmdPublish, cmdPublishScoped, cmdPublishConn:
      pubEndpoint*: EndpointId ## cmdPublish: every established connection there
      pubRequest*: uint64 ## cmdPublishScoped: the invocation (on `conn`)
      pubTag*: uint64
        ## cmdPublishScoped: owner-chosen, echoed by its `evPublishResult` (E2)
      event*: string
      data*: seq[byte] ## the encoded data
      tooLarge*: TooLargeAction
    of cmdRelease:
      releaseBytes*: int
    of cmdIntrospect:
      introspectId*: uint64

  PublishFailure* = object
    ## Why a publication was not committed (I54's mapping in `code`).
    kind*: PublishErrorKind
    code*: ErrorCode
    msg*: string

  CloseCause* = enum
    ccPeerClosed ## end of input or a reset from the peer
    ccPeerError ## the peer sent ProtocolError `code`
    ccProtocol ## this side sent (or tried to send) ProtocolError `code`
    ccNotWritable ## the peer stopped reading (write stall) or a write failed
    ccHelloTimeout ## no complete Hello exchange within `helloTimeout`
    ccOwner ## `cmdClose`
    ccShutdown ## `stopTransport`
    ccOverflow ## Event output overflow: ProtocolError TRANSPORT_ERROR (§5.2)
    ccTerminated
      ## the route ended: ProtocolError NOT_AUTHORISED or NOT_READY, in `code`
      ## (§8.1)

  ConnectFailure* = enum
    cfCapacity ## `maxOutbound` connections are open: nothing was opened
    cfConnect ## the exact path could not be connected to
    cfPeerMismatch ## the peer is not the expected identity: nothing was sent
    cfHello ## the Hello exchange failed or timed out
    cfContract ## the selected contract's construction input is invalid
    cfUnsupported ## this platform has no unix-stream profile (§8.2.1)
    cfShutdown ## the loop is stopping

  IoEventKind* = enum
    ## [IMPL] The first kind's branch holds no case object (`IoCommandKind`).
    evListening ## accepting for an endpoint
    evServeFailed ## the listener or the contract input was refused
    evHello ## a Hello to admit: answer with `cmdAdmit`
    evEstablished ## a callee session: route binding and peer
    evDispatch ## run a Request
    evStop ## try to stop a Request whose CANCELLED Response is committed
    evConnected ## a caller session is established
    evConnectFailed
    evResponse ## a call's terminal outcome
    evLocalFailure
      ## a command refused locally; nothing was sent. A Subscribe or an
      ## Unsubscribe: an `evSubscription`
    evClosed ## the connection closed
    evStopped ## the loop has stopped; the last event
    evSubscribe ## callee: a Subscribe; answer with `cmdSubscriptionResult`
    evUnsubscribe ## callee: an Unsubscribe; answer with `cmdSubscriptionResult`
    evPublishFailed
      ## callee: an ordinary publication (`cmdPublish`, `cmdPublishConn`) was
      ## not committed on `conn`
    evEvent ## caller: an Event; release its `credit` with `cmdRelease`
    evSubscription
      ## caller: a Subscribe or Unsubscribe completed, or was refused locally
    evSubscriptionEnd
      ## caller: the callee ended a subscription (§5.1): its failure is
      ## strictly NOT_AUTHORISED
    evPublishResult
      ## callee: the outcome of one `cmdPublishScoped`, committed or not (E2,
      ## DECISIONS I90)

  IoEvent* = object
    conn*: ConnId
    case kind*: IoEventKind
    of evListening:
      listening*: EndpointId
    of evServeFailed:
      failedEndpoint*: EndpointId
      serveError*: string
    of evHello:
      helloEndpoint*: EndpointId
      frame*: seq[byte] ## the first frame body, for `acceptHello`
      helloPeer*: Opt[PeerCred] ## diagnostics only
    of evEstablished:
      endpoint*: EndpointId
      binding*: RouteBinding
      peer*: Opt[PeerCred]
    of evDispatch:
      requestId*: uint64
      methodName*: string
      params*: seq[byte] ## the encoded, validated params map
      introspection*: bool
        ## `logos.schema` (E3): authorize it as any call, then answer with
        ## `cmdIntrospect` (or a failed `cmdRespond`); the I/O thread builds
        ## the answer from the selected contract only
    of evStop:
      stopId*: uint64
    of evConnected:
      connectedPeer*: PeerCred
    of evConnectFailed:
      failCode*: ErrorCode
      failCause*: ConnectFailure
      observed*: Opt[PeerCred] ## the peer's identity on a mismatch
      failMsg*: string ## never contains the ticket
    of evResponse:
      tag*: uint64
      outcome*: CallOutcome
    of evLocalFailure:
      localTag*: uint64
      localCode*: ErrorCode
      localMsg*: string
    of evClosed:
      cause*: CloseCause
      code*: ErrorCode ## the ProtocolError code for ccPeerError and ccProtocol
      ids*: seq[uint64]
        ## callee: the Requests dispatched and not answered; caller: the tags
        ## of the calls that failed with TRANSPORT_ERROR (each also reported
        ## as an `evResponse`)
    of evStopped:
      discard
    of evSubscribe, evUnsubscribe:
      subscribeId*: uint64
      subscribeEvent*: string ## evSubscribe: the event
    of evPublishFailed:
      pubFailKind*: PublishErrorKind
      pubFailCode*: ErrorCode ## I54's mapping (`PublishError.code`)
      pubFailEvent*: string
      pubFailRequest*: Opt[uint64] ## [IMPL] always none since E2
      pubFailMsg*: string
    of evEvent:
      eventSub*: uint64
      eventName*: string
      eventData*: seq[byte] ## the encoded, validated data
      credit*: int ## bytes held until `cmdRelease`
    of evSubscription, evSubscriptionEnd:
      subscriptionId*: uint64
      subscriptionOp*: MessageKind
        ## mkSubscribe or mkUnsubscribe; mkSubscriptionEnd for evSubscriptionEnd
      subscriptionFailure*: Opt[InvocationFailure]
    of evPublishResult:
      pubResultTag*: uint64 ## the command's `pubTag`
      pubResultRequest*: uint64 ## the invocation
      pubResultFailure*: Opt[PublishFailure] ## none: committed

  IoSink* = proc(ev: sink IoEvent, ctx: pointer) {.nimcall, gcsafe, raises: [].}
    ## Called on the I/O thread with every event, in order (per connection, the
    ## wire order). It must not block and must not call `stopTransport`.

# The no-ref check ------------------------------------------------------------------

proc refFree(t: NimNode, seen: var seq[string]): string =
  ## The name of the first `ref`, `ptr`, closure or pointer type reachable from
  ## `t`; empty when there is none.
  case t.kind
  of nnkSym:
    let name = t.strVal
    case name
    of "string", "bool", "char", "int", "int8", "int16", "int32", "int64", "uint",
        "uint8", "uint16", "uint32", "uint64", "float", "float32", "float64", "cint",
        "byte":
      return ""
    of "pointer", "cstring":
      return name
    else:
      discard
    if name in seen:
      return ""
    seen.add(name)
    let impl = t.getTypeImpl
    if impl.kind == nnkSym and impl.strVal == name:
      return ""
    return refFree(impl, seen)
  of nnkRefTy, nnkPtrTy, nnkProcTy:
    return t.repr
  of nnkObjectTy:
    for c in t:
      let r = refFree(c, seen)
      if r.len > 0:
        return r
  of nnkRecList, nnkRecCase, nnkOfBranch, nnkElse:
    for c in t:
      if c.kind in {nnkIdentDefs, nnkRecList, nnkRecCase, nnkOfBranch, nnkElse}:
        let r = refFree(c, seen)
        if r.len > 0:
          return r
  of nnkIdentDefs:
    let r = refFree(t[^2], seen)
    if r.len > 0:
      return r
  of nnkBracketExpr:
    if t[0].kind == nnkSym and t[0].strVal in ["ref", "ptr"]:
      return t.repr
    for i in 1 ..< t.len:
      if t[i].kind in {nnkSym, nnkBracketExpr, nnkObjectTy, nnkTupleTy}:
        let r = refFree(t[i], seen)
        if r.len > 0:
          return r
    if t[0].kind == nnkSym and t[0].strVal notin ["seq", "array", "set", "range"]:
      return refFree(t.getTypeImpl, seen)
  of nnkTupleTy, nnkTupleConstr:
    for c in t:
      let r = refFree(c, seen)
      if r.len > 0:
        return r
  of nnkDistinctTy:
    return refFree(t[0], seen)
  else:
    discard
  ""

macro assertValueOnly(t: typedesc): untyped =
  var seen: seq[string]
  let r = refFree(t.getTypeInst[1], seen)
  if r.len > 0:
    error($t & " must cross threads by value, but holds " & r, t)
  newEmptyNode()

assertValueOnly(IoCommand)
assertValueOnly(IoEvent)

# Configuration ---------------------------------------------------------------------

const
  Millisecond = 1_000_000'i64
  Second = 1000 * Millisecond
  MiB = 1024 * 1024

func systemOutputReserve*(budget, frameLimit: int): int =
  ## [DECISIONS G504; PKG-0559] Output-pool headroom reserved for
  ## system-service sessions: one maximal frame (`frameLimit`) whenever the
  ## pool budget exceeds it, else half the budget.
  if budget > frameLimit:
    frameLimit
  else:
    budget div 2

# Erasure ([DECISIONS G276]) --------------------------------------------------------

proc wipe*(o: var CallOutcome) =
  ## A call's encoded result, or its failure's diagnostics.
  wipe(o.result)
  wipe(o.failure)

proc wipe*(c: var IoCommand) =
  ## The payload bytes a command carries, once it is not queued.
  case c.kind
  of cmdRespond:
    wipe(c.outcome)
  of cmdCall:
    wipe(c.params)
  else:
    discard

proc wipe*(e: var IoEvent) =
  ## The payload bytes an event carries, once handled.
  case e.kind
  of evDispatch:
    wipe(e.params)
  of evResponse:
    wipe(e.outcome)
  else:
    discard

func defaultTransportConfig*(): TransportConfig =
  ## The [IMPL] defaults of the table in `aggregate.nim`.
  TransportConfig(
    frameLimit: MinFrameLimit,
    peerFrameLimit: MinFrameLimit,
    maxPayloadDepth: DefaultMaxDepth,
    maxInFlight: DefaultMaxInFlight,
    maxCalls: DefaultMaxCalls,
    maxSubscriptionIds: DefaultMaxSubscriptionIds,
    maxDelayedRequests: DefaultMaxDelayedRequests,
    maxDelayedBytes: DefaultMaxDelayedBytes,
    maxPastCapFrames: DefaultMaxPastCapFrames,
    maxPastCapBytes: DefaultMaxPastCapBytes,
    maxTotalExecuting: 4096,
    maxTotalCalls: 16384,
    maxTotalSubscriptions: 16384,
    maxTotalSubscriptionIds: 65536,
    callerUndeliveredBytes: 32 * MiB,
    maxPendingOutputBytes: 64 * MiB,
    terminationDrain: 0,
    helloTimeout: 10 * Second,
    admissionTimeout: 10 * Second,
    writeStallTimeout: 30 * Second,
    closeLinger: 1 * Second,
    connOutputBytes: 2 * MinFrameLimit + 64 * 1024,
    controlReserve: 64 * 1024,
    maxInbound: 1024,
    maxPendingHellos: 64,
    maxOutbound: 1024,
    maxHelloInputBytes: 32 * MiB,
    maxInputBytes: 256 * MiB,
    maxOutputBytes: 256 * MiB,
    listenBacklog: 128,
  )

func connLimits*(c: TransportConfig): Result[TransportLimits, string] =
  ## The per-connection limits (I52) the session state machines run under.
  transportLimits(
    c.frameLimit, c.peerFrameLimit, c.maxPayloadDepth, c.maxInFlight, c.maxCalls,
    c.maxSubscriptionIds, c.maxDelayedRequests, c.maxDelayedBytes, c.maxPastCapFrames,
    c.maxPastCapBytes,
  )

func validate*(c: TransportConfig): Result[void, string] =
  ## [SPEC TRANSPORT §2.1, §8.6] Every limit finite and positive; the output
  ## budget holds one maximal frame and the control reserve; each input pool
  ## admits one maximal frame, so the active frame maximum stays at least
  ## 16 MiB (F10).
  discard ?c.connLimits()
  for (name, v) in [
    ("helloTimeout", c.helloTimeout),
    ("admissionTimeout", c.admissionTimeout),
    ("writeStallTimeout", c.writeStallTimeout),
    ("closeLinger", c.closeLinger),
  ]:
    if v <= 0:
      return err(name & " is not positive (TRANSPORT §8.6)")
  if c.terminationDrain < 0:
    return err("terminationDrain is negative")
  for (name, v) in [
    ("maxTotalExecuting", c.maxTotalExecuting),
    ("maxTotalCalls", c.maxTotalCalls),
    ("maxTotalSubscriptions", c.maxTotalSubscriptions),
    ("maxTotalSubscriptionIds", c.maxTotalSubscriptionIds),
    ("callerUndeliveredBytes", c.callerUndeliveredBytes),
    ("maxPendingOutputBytes", c.maxPendingOutputBytes),
    ("connOutputBytes", c.connOutputBytes),
    ("controlReserve", c.controlReserve),
    ("maxInbound", c.maxInbound),
    ("maxPendingHellos", c.maxPendingHellos),
    ("maxOutbound", c.maxOutbound),
    ("maxHelloInputBytes", c.maxHelloInputBytes),
    ("maxInputBytes", c.maxInputBytes),
    ("maxOutputBytes", c.maxOutputBytes),
    ("listenBacklog", c.listenBacklog),
  ]:
    if v <= 0:
      return err(name & " is not positive (TRANSPORT §8.6)")
  if c.controlReserve < 4096:
    return err("controlReserve is below 4096 bytes: it must hold control frames")
  if int64(c.connOutputBytes) < int64(c.peerFrameLimit) + int64(c.controlReserve) + 4:
    return err("connOutputBytes cannot hold a maximal frame and the control reserve")
  if c.maxOutputBytes < c.connOutputBytes:
    return err("maxOutputBytes is below connOutputBytes")
  for (name, v) in [
    ("maxHelloInputBytes", c.maxHelloInputBytes),
    ("maxInputBytes", c.maxInputBytes),
    ("callerUndeliveredBytes", c.callerUndeliveredBytes),
  ]:
    if int64(v) < int64(c.frameLimit):
      return err(
        name & " is below frameLimit: a maximal frame could never be admitted " &
          "(TRANSPORT §2.1)"
      )
  if c.maxPendingHellos > c.maxInbound:
    return err("maxPendingHellos is above maxInbound")
  ok()
