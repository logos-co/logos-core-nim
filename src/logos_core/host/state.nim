## The Module Host's state (Tier 4b step 4b-3; DECISIONS G264, G266; plan
## §2.1, §2.2) [IMPL], per member (C1; DECISIONS G1110): everything a module
## instance's host holds is one `MemberObj` in shared memory, so a process can
## hold more than one member (docs/HOST-PROGRAM.md §5).
##
## - **The current member.** Code finds its member through a thread variable:
##   a kit thread sets it when it starts, an ABI entry sets it from the pointer
##   it is handed (`memberScope`) and restores the previous one at its end.
##   Each host module keeps its state in a part of the member (`parts`) and
##   reads it through templates with the old globals' names. Code that runs
##   with no member is a bug: it ends the process with 70, in every build.
## - **The handle.** A member's `MemberHandle` outlives it: the binding's
##   `state` and the publish callback's user data point at it, so a call after
##   the member ended finds `ended` instead of freed memory.
##
## - **The carrier.** The main thread is its only reader; any thread writes a
##   whole frame under the writer's lock. Losing it ends the process with
##   status 70 at once, without destroying the context (RUNTIME l.911).
## - **Waiting.** A thread that sends a request waits on a slot of its own
##   (one `Channel` of plain answers); the main thread decodes the reply and
##   hands it over, so no generated case object crosses threads. Slots are
##   reused, never closed: a sender signals a channel after releasing its
##   lock (Nim 2.2.14 `channels_builtin.sendImpl`), so a slot closed and
##   freed once its answer was read could still be signalled (the Runtime's
##   reply slots, `plumbing.ReplySlot`, for the same reason).
## - **Host threads.** The threads the host runs module code on (the
##   lifecycle thread and the callback workers) mark themselves; a Runtime
##   Control call from one tells the Runtime so (RUNTIME l.3950), as a direct
##   module's call from a Runtime-owned thread does.

{.push raises: [], gcsafe.}

import std/[atomics, locks]
when defined(posix):
  import std/posix
elif defined(windows):
  import ../transport/io/sock
  proc exitnow*(code: cint) {.importc: "_exit", header: "<stdlib.h>", noreturn.}
import results
import logos_sdk_common/iface/outcome
import ../runtime/carrier
import ./steptrace

export carrier

const
  ExitNotStartedByLoader* = 2 ## [plan §2.2 step 3] fd 3 is not a carrier
  ExitProtocolRefused* = 3
    ## [G1114] the Runtime speaks another carrier protocol, or sent no `hello`
  ExitCarrierLost* = 70
    ## [plan §2.9; RUN-0812] the carrier failed or broke the protocol
  ExitWipeAudit* = 97
    ## [DECISIONS I92] test builds only: an armed audit host found a pattern
    ## in a released block, and ended gracefully otherwise

type
  Answer* = object
    ## A reply as plain values: `failed` with `code`, `message` and `detail`,
    ## or a success with `value`, `sub`, `targets` or `admitted` (lane 1) or
    ## `ready` and `tag` (a scoped step, lane 2).
    failed*: bool
    code*: uint8
    hasMessage*: bool
    message*: string
    hasDetail*: bool
    detail*: seq[byte]
    value*: seq[byte]
    sub*: uint64
    targets*: seq[(uint64, seq[byte])] ## an `rc_publish`'s sessions and contracts
    admitted*: seq[uint64] ## an `rc_deliver`'s sessions
    ready*: bool
    hasTag*: bool
    tag*: uint64
    hasLink*: bool ## an `rc_materialize`'s handle: `link`, `uid`, `module`
    link*: uint64
    hasSharedConn*: bool
      ## [SPEC RUNTIME §4.1] attach to existing live shared remote `ioConn`
    sharedConn*: uint64
    uid*: uint32
    module*: string
    hasCode*: bool ## an `rc_link_closed`'s first terminal cause
    code8*: uint8
    hasRemote*: bool ## an `rc_connect_remote`'s remote binding handle
    remote*: uint64
    validUntil*: uint64 ## an Open Admission `rc_connect_remote` deadline (0 for Mutual)
    hasPath*: bool ## a remote `rc_materialize`'s target local-leg path
    path*: string
    hasTicket*: bool ## a remote `rc_materialize`'s one-time local ticket
    ticket*: seq[byte]
    passedFd*: cint ## [Track B; B-C1] brokered socket fd (-1 if none)
    protoInfo*: seq[byte] ## [Track B; B-C1] Windows WSAPROTOCOL_INFOW bytes

  SlotObj = object
    id: uint64
    ch: Channel[Answer]
    next: ptr SlotObj ## in `slots` while a request waits, in `free` after

  Slot* = ptr SlotObj

  HostShared* = object
    fd*: cint ## the carrier, moved above 64 on POSIX
    when defined(windows):
      parentHandle*: uint64
      selfSid*: array[256, char]
      sharedWakeEv*: Atomic[uint]
        ## Windows wake event handle (0 if none) to wake carrierLoop on shared loss
    writer*: CarrierWriter
    nextId: Atomic[uint64]
    lock: Lock
    slots: ptr SlotObj ## waiting requests, under `lock`
    free: ptr SlotObj ## slots no request uses, under `lock`
    stopping*: Atomic[bool] ## the release completed: the carrier's end is expected
    shared*: bool
      ## [AMEND RUNTIME §4.2.1] LCN_MEMBER_SHARED: per-member carrier loss ends
      ## only this member (returning 70) without calling `_exit(70)`
    carrierLost*: Atomic[bool]
      ## set when a shared member's own carrier failed while the group host lives
    sharedWakeWrite*: cint
      ## POSIX wake pipe write fd (-1 if none) to wake carrierLoop on shared loss
    ended: bool
      ## [G1110, G1112] under `lock`: the member ended (the kit's return mode);
      ## a request gets NOT_READY at once

  MemberPart* = enum
    ## The part of a member each host module keeps its state in.
    mpLife ## `main.nim`: the lifecycle
    mpMaterials ## `consumer.nim`: retained route material
    mpConsumer ## `consumer.nim`: handles, its loop, workers, timer
    mpBinding ## `rcbinding.nim`: subscriptions, prepared calls, pools
    mpEndpoint ## `endpoint.nim`: the served endpoint
    mpSelected ## `selected.nim`: the selected contracts' inputs

  MemberObj* = object
    ## [G1110] One module instance's host: its carrier and reply slots, and the
    ## state of every host module.
    shared*: HostShared
    parts*: array[MemberPart, pointer]
    handle*: ptr MemberHandle
    id*: uint64 ## unique in the process, never reused (a thread's caches key on it)

  Member* = ptr MemberObj

  MemberHandle* = object
    ## [G1110] Kept for the life of the process, so a module thread that calls
    ## after its member ended reads `ended`, never freed memory.
    member*: Member
    ended*: Atomic[bool]

var current {.threadvar.}: Member
var memberIds: Atomic[uint64]

proc membersMade*(): uint64 =
  ## [G1118] How many members this process has made: a sandboxed host
  ## program runs one (the sandbox confines the whole process).
  memberIds.load

var hostOwned {.threadvar.}: bool

proc noMember*() {.noreturn.} =
  ## [G1110] Host code ran with no member: a bug in the kit. Ends the process
  ## with 70 and says so, in every build.
  try:
    stderr.writeLine("logos-module-host: host code ran with no member (G1110)")
  except IOError:
    discard
  exitnow(ExitCarrierLost)

proc currentMember*(): Member {.inline.} =
  ## The member of the code running on this thread.
  result = current
  if result == nil:
    noMember()

proc currentMemberOrNil*(): Member {.inline.} =
  current

proc swapMember*(m: Member): Member {.inline.} =
  ## Makes `m` current on this thread and returns the one it replaces.
  result = current
  current = m

proc enterMember*(m: Member) =
  ## A kit thread's first act: its member, for the rest of its life.
  current = m

template memberScope*(m: Member) =
  ## `m` is the current member until the enclosing proc returns; the previous
  ## one comes back then. For an ABI entry a module calls on its own thread.
  let prevMember = swapMember(m)
  defer:
    discard swapMember(prevMember)

template hs*(): ptr HostShared =
  ## The current member's carrier and reply slots.
  addr currentMember().shared

template part*(T: typedesc, p: MemberPart): ptr T =
  ## The current member's state of one host module.
  cast[ptr T](currentMember().parts[p])

proc memberOf*(handle: pointer): Member =
  ## [G1110] The live member a `MemberHandle` names; nil once it ended.
  let h = cast[ptr MemberHandle](handle)
  if h == nil or h.ended.load:
    return nil
  h.member

proc newMember*(fd: cint, parentHandle = 0'u64, selfSid = ""): Member =
  ## A member on carrier `fd`, with its handle; its parts are each module's
  ## to fill (`initBinding`, `initConsumer`, ...). Not made current.
  result = createShared(MemberObj)
  result.id = memberIds.fetchAdd(1) + 1
  result.handle = createShared(MemberHandle)
  result.handle.member = result
  let h = addr result.shared
  h.fd = fd
  h.sharedWakeWrite = -1
  when defined(windows):
    h.parentHandle = parentHandle
    let n = min(selfSid.len, h.selfSid.len - 1)
    for i in 0 ..< n:
      h.selfSid[i] = selfSid[i]
    h.selfSid[n] = '\0'
  h.writer.initWriter(fd)
  initLock(h.lock)

proc markHostThread*() =
  hostOwned = true

proc swapHostOwned*(v: bool): bool =
  ## Sets this thread's mark and returns the one it replaces (`run_on_main`,
  ## G1116).
  result = hostOwned
  hostOwned = v

proc onHostThread*(): bool =
  hostOwned

proc carrierLost*(why: string) {.noreturn.} =
  ## [SPEC RUNTIME RUN-0812, l.911] Terminal: no destroy, no exit handlers.
  try:
    stderr.writeLine("logos-module-host: " & why)
  except IOError:
    discard
  exitnow(ExitCarrierLost)

proc nextId*(): uint64 =
  hs.nextId.fetchAdd(1) + 1

proc endMember*(m: Member)

proc memberCarrierLost*(why: string) =
  ## [AMEND RUNTIME §4.2.1] Per-member carrier loss in a shared host group:
  ## marks ONLY this member as carrier-lost, unblocks waiting reply slots, and
  ## wakes this member's carrier loop so `memberRun` tears down this member and
  ## returns 70 while peer members keep running. In solo mode exits 70 at once.
  if not hs.shared:
    carrierLost(why)
  try:
    stderr.writeLine("logos-module-host (member): " & why)
  except IOError:
    discard
  hs.carrierLost.store(true)
  hs.stopping.store(true)
  endMember(currentMember())
  when defined(posix):
    let wfd = hs.sharedWakeWrite
    if wfd >= 0:
      var b = 1'u8
      discard posix.write(wfd, addr b, 1)
  elif defined(windows):
    let ev = hs.sharedWakeEv.load
    if ev != 0'u:
      discard winSetEvent(ev)

proc send*(m: LcnCarrierMessage) =
  ## One message to the Runtime; a carrier that cannot take it is lost.
  hs.writer.send(m).isOkOr:
    if hs.stopping.load:
      return
    memberCarrierLost("the carrier failed: " & error)

proc released(): Answer =
  ## [G1110] The answer of a request to an ended member.
  Answer(
    failed: true,
    code: uint8(ord(ecNotReady)),
    hasMessage: true,
    message: "the module instance is released",
    passedFd: -1,
  )

proc openSlot*(id: uint64): Slot =
  ## Nil once the member ended.
  withLock hs.lock:
    if hs.ended:
      return nil
    result = hs.free
    if result != nil:
      hs.free = result.next
    else:
      result = createShared(SlotObj)
      result.ch.open()
    result.id = id
    result.next = hs.slots
    hs.slots = result

proc await*(s: Slot): Answer =
  ## The answer to the slot's request; the slot is free for another after.
  try:
    result = s.ch.recv()
  except Exception:
    carrierLost("a reply slot failed")
  withLock hs.lock:
    s.next = hs.free
    hs.free = s

func traceKind*(m: LcnCarrierMessage): string =
  ## [core-pm-stop] a message's kind, for the step trace
  const prefix = "lcn_Carrier_"
  let k = $m.kind
  if k.len > prefix.len and k[0 ..< prefix.len] == prefix:
    k[prefix.len .. ^1]
  else:
    k

proc request*(m: LcnCarrierMessage, id: uint64): Answer =
  ## Sends `m` (whose request id is `id`) and waits for its reply.
  let s = openSlot(id)
  if s == nil:
    return released()
  send(m)
  stepTrace("request " & $id & " " & traceKind(m) & ": wait begins")
  result = s.await()
  stepTrace(
    "request " & $id & ": wait ends" &
      (if result.failed: " (failed " & $result.code & ")" else: "")
  )

proc endMember*(m: Member) =
  ## [G1110, G1112] The kit's return mode, after `released`: the member's
  ## handle reads ended, so its binding, publish callback and route handles
  ## refuse; a request still waiting for its reply, and any later one, gets
  ## NOT_READY. A module thread left running after `_MODULE_destroy` (a fault
  ## of the module's) gets errors, not a carrier write.
  m.handle.ended.store(true)
  var waiting: seq[Slot]
  withLock m.shared.lock:
    m.shared.ended = true
    var p = m.shared.slots
    while p != nil:
      waiting.add(p)
      p = p.next
    m.shared.slots = nil
  for s in waiting:
    try:
      s.ch.send(released())
    except Exception:
      discard

proc liveMember*(m: Member): Member =
  ## `m`, or nil once it ended.
  if m == nil or m.handle.ended.load: nil else: m

template enterLive*(m: Member, refused: untyped) =
  ## An entry's start: `m` current until the entry returns, or `refused` (a
  ## `return`) once it ended [G1110].
  let liveM = liveMember(m)
  if liveM == nil:
    refused
  memberScope(liveM)

proc answered*(id: uint64, a: sink Answer) =
  ## Main thread: the reply to request `id`. One no request waits for is a
  ## protocol violation.
  var s: Slot
  withLock hs.lock:
    var p = addr hs.slots
    while p[] != nil:
      if p[].id == id:
        # Out of `slots` now: a second reply to `id` answers no request.
        s = p[]
        p[] = s.next
        s.next = nil
        break
      p = addr p[].next
  if s == nil:
    var ended: bool
    withLock hs.lock:
      ended = hs.ended
    if ended:
      return # [G1110] its request was answered NOT_READY when the member ended
    memberCarrierLost("a reply to no request (" & $id & ")")
    return
  try:
    s.ch.send(a)
  except Exception:
    memberCarrierLost("a reply slot failed")

func answerOf*(r: LcnCarrierRcReply): Answer =
  result.passedFd = -1
  if r.failure.isSome:
    let f = r.failure.get
    result.failed = true
    result.code = f.code
    if f.message.isSome:
      result.hasMessage = true
      result.message = f.message.get
    if f.detail.isSome:
      result.hasDetail = true
      result.detail = f.detail.get
  else:
    result.value = r.value.get(@[])
    result.sub = r.sub.get(0)
    for t in r.targets.get(@[]):
      result.targets.add((t.conn, t.contract))
    result.admitted = r.admitted.get(@[])
    if r.link.isSome:
      result.hasLink = true
      result.link = r.link.get
      result.uid = r.uid.get(0)
      result.module = r.module.get("")
    if r.shared_conn.isSome:
      result.hasSharedConn = true
      result.sharedConn = r.shared_conn.get
    if r.code.isSome:
      result.hasCode = true
      result.code8 = r.code.get
    if r.remote.isSome:
      result.hasRemote = true
      result.remote = r.remote.get
    if r.valid_until.isSome:
      result.validUntil = r.valid_until.get
    if r.path.isSome:
      result.hasPath = true
      result.path = r.path.get
    if r.ticket.isSome:
      result.hasTicket = true
      result.ticket = r.ticket.get

func answerOf*(f: LcnCarrierFailure): Answer =
  answerOf(LcnCarrierRcReply(failure: Opt.some(f)))

func answerOf*(r: LcnCarrierScopedResult): Answer =
  result.passedFd = -1
  if r.failure.isSome:
    return answerOf(r.failure.get)
  result.ready = r.ready.get(false)
  if r.tag.isSome:
    result.hasTag = true
    result.tag = r.tag.get

func answerOf*(r: LcnCarrierConnectRouteReply, fd: cint = -1): Answer =
  result.passedFd = fd
  if r.failure.isSome:
    let f = r.failure.get
    result.failed = true
    result.code = f.code
    if f.message.isSome:
      result.hasMessage = true
      result.message = f.message.get
    if f.detail.isSome:
      result.hasDetail = true
      result.detail = f.detail.get
  elif r.proto_info.isSome:
    result.protoInfo = r.proto_info.get

func failureOf*(a: Answer): InvocationFailure =
  ## A failed answer's status, as the module reads it.
  result = InvocationFailure(code: ecModule)
  if a.code > 0 and a.code <= uint8(high(ErrorCode)):
    result.code = ErrorCode(a.code)
  if a.hasMessage:
    result.message = Opt.some(a.message)
  if a.hasDetail:
    result.detail = Opt.some(a.detail)
