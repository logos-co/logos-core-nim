## Module events on direct routes (`runtime/events.nim`, `runtime/engine.nim`):
## route subscriptions (INTERFACE §2.5; RUNTIME §4.4), direct publication
## (RUNTIME §7.3, §7.4; INTERFACE §2.8) and invocation-scoped publication
## (RUNTIME §7.3.1; INTERFACE §2.9.3).
##
## The provider is the meter kit module: channel 15 publishes
## `meter.changed_event` with its publish callback, channel 17 in the
## invocation's scope. The deferred variant (`kit/deferred_adapter`) also keeps
## its publish callback, so a test can publish as the meter with any payload.
## Handlers record into `Seen` slots, which are atomics: they run on whichever
## thread publishes.

import std/[atomics, monotimes, os, sequtils, strutils, times, typedthreads]
import unittest2
import logos_sdk_common/testing/repopaths
import ./support/requirelog
import ../src/logos_core/runtime/engine
import ../src/logos_core/runtime/[bindings, callside, events, native, realizer]
from ../src/logos_core/runtime/rcevents import setReportDelayForTests
from ../src/logos_core/runtime/subend import
  SubscriptionEndSlot, installed, register, suppress
import logos_sdk_common/hash/hashinput
import logos_sdk_common/abi/types
import logos_sdk_common/cbor
import logos_sdk_common/commitment
import logos_sdk_common/iface/[accept, outcome, surface]
import logos_sdk_common/codegen/common_types
import logos_sdk_common/testing/kitruntime, logos_sdk/testing/kitbuild
import ./kit/deferred_adapter, logos_sdk/testing/fixtures/meter_impl
import logos_sdk/testing/generated/meter_module_calls

let
  repo = repoRoot(1)
  work = scratchBase(repo / "build") / "events" / kitVariant
removeDir(work)
createDir(work)

include ./support/routefixture

const
  Changed = "meter.changed_event"
  MaxPayload = 64

let dmeterStatic = checkStaticRegistration("dmeter", deferredMeterSymbols()).tryGet

proc dmeter(): ModuleRecord =
  ModuleRecord(
    module: "meter_module",
    strategy: stDirectStatic,
    binding: "dmeter",
    primaryContract: Opt.some(meterRoot),
  )

# Handlers -----------------------------------------------------------------------------

type Seen = object
  count: Atomic[int] ## handler invocations that returned
  inside: Atomic[int]
  overlaps: Atomic[int] ## invocations begun while another was active
  thread: Atomic[int]
  sawContext: Atomic[int] ## invocations that found an invocation context current
  hold: Atomic[bool] ## the handler waits while it is true
  payloadLen: Atomic[int]
  payload: array[MaxPayload, byte]
  # Re-entry, each at most once: unsubscribe itself, close a route, call or
  # publish again.
  selfRoute: ptr LogosRouteHandle
  selfId: LogosSubscriptionId
  selfCode: Atomic[int]
  closeRc: ptr LogosRuntimeControlBinding
  closeRoute: array[64, char]
  callRoute: ptr LogosRouteHandle
  callChannel: uint32
  callCode: Atomic[int]
  armed: Atomic[bool]

var seen: array[4, Seen]

proc clear(s: var Seen) =
  s.count.store(0)
  s.inside.store(0)
  s.overlaps.store(0)
  s.thread.store(0)
  s.sawContext.store(0)
  s.hold.store(false)
  s.payloadLen.store(0)
  s.selfRoute = nil
  s.selfCode.store(-1)
  s.closeRc = nil
  s.callRoute = nil
  s.callCode.store(-1)
  s.armed.store(true)

proc clearAll() =
  for s in seen.mitems:
    s.clear()

proc onEvent(
    name: cstring, data: ptr UncheckedArray[uint8], len: csize_t, userData: pointer
) {.cdecl, gcsafe, raises: [].} =
  let s = cast[ptr Seen](userData)
  if s.inside.fetchAdd(1) > 0 and s.thread.load != getThreadId():
    s.overlaps += 1
  s.thread.store(getThreadId())
  let n = min(int(len), MaxPayload)
  for i in 0 ..< n:
    s.payload[i] = data[i]
  s.payloadLen.store(n)
  if clientContext() != nil:
    s.sawContext += 1
  while s.hold.load:
    sleep(1)
  var first = true
  if s.armed.compareExchange(first, false):
    if s.selfRoute != nil:
      let r = s.selfRoute.vtable.unsubscribe(s.selfRoute, s.selfId)
      s.selfCode.store(int(r.code))
    {.cast(gcsafe).}:
      try:
        if s.closeRc != nil:
          discard s.closeRc.close($cast[cstring](addr s.closeRoute[0]))
        if s.callRoute != nil:
          let r = invoke(s.callRoute, MeterReadRequest(channel: s.callChannel))
          s.callCode.store(
            if r.isOk:
              0
            else:
              ord(r.error.code)
          )
      except CatchableError:
        discard
  s.inside -= 1
  s.count += 1

proc reaches(s: ptr Seen, n: int): bool =
  ## The handler has returned `n` times, once it has run (`arrives`).
  discard arrives(
    proc(): bool =
      s.count.load >= n
  )
  s.count.load == n

type Ends = object ## [G225] What a handle's subscription-end handler saw.
  count: Atomic[int] ## reports that returned
  id: Atomic[uint64]
  reason: Atomic[int]
  thread: Atomic[int]
  running: Atomic[bool]
  hold: Atomic[bool] ## the handler waits while it is true

var ends: array[2, Ends]

proc clearEnds() =
  for e in ends.mitems:
    e.count.store(0)
    e.id.store(0)
    e.reason.store(0)
    e.thread.store(0)
    e.running.store(false)
    e.hold.store(false)

proc onSubEnd(
    id: LogosSubscriptionId, reason: CErrorCode, userData: pointer
) {.cdecl, gcsafe, raises: [].} =
  let e = cast[ptr Ends](userData)
  e.running.store(true)
  e.thread.store(getThreadId())
  while e.hold.load:
    sleep(1)
  e.id.store(uint64(id))
  e.reason.store(int(reason))
  e.count += 1
  e.running.store(false)

proc observeSubEnd(h: var LogosRouteHandle, e: ptr Ends): ErrorCode =
  toResult(h.vtable.observeSubscriptionEnd(addr h, onSubEnd, e)).code

proc reported(e: ptr Ends, n: int): bool =
  ## The subscription-end handler has returned `n` times. A report runs on a
  ## Runtime event worker on every route kind, so this always waits for it.
  discard waitUntil(
    proc(): bool =
      e.count.load >= n
  )
  settled()
  e.count.load == n

proc payloadOf(s: var Seen): seq[byte] =
  s.payload[0 ..< s.payloadLen.load]

proc refusal(r: Result[MeterReadResponse, InvocationFailure]): Opt[ErrorCode] =
  ## The code of a publication the meter's channel 17 reports refused.
  if r.isOk and r.get.label == "refused":
    errorCode(int64(r.get.reading.value))
  else:
    Opt.none(ErrorCode)

proc subscribe(
    h: var LogosRouteHandle,
    s: ptr Seen,
    id: var LogosSubscriptionId,
    name = Changed,
    handler: LogosEventHandler = onEvent,
): ErrorCode =
  toResult(h.vtable.subscribe(addr h, cstring(name), handler, s, addr id)).code

proc unsubscribe(h: var LogosRouteHandle, id: LogosSubscriptionId): ErrorCode =
  toResult(h.vtable.unsubscribe(addr h, id)).code

proc closeFrom(s: var Seen, rc: ptr LogosRuntimeControlBinding, route: string) =
  s.closeRc = rc
  for i, c in route:
    s.closeRoute[i] = c
  s.closeRoute[route.len] = '\0'

proc published(e: Engine, fragment: string): bool =
  e.diagnostics().anyIt(fragment in it)

var
  nestedRoute: ptr LogosRouteHandle ## where `onNested` calls the provider again
  nestedWho: array[64, char] ## the caller its nested entry saw (channel 18)
  nestedWhoLen: Atomic[int] ## its length; -1 before the call, -2 if it failed

proc onNested(
    name: cstring, data: ptr UncheckedArray[uint8], len: csize_t, userData: pointer
) {.cdecl, gcsafe, raises: [].} =
  ## Enters the publishing provider again through `nestedRoute`: a nested
  ## provider entry on the publishing thread, with that route's consumer.
  {.cast(gcsafe).}:
    try:
      let r = invoke(nestedRoute, MeterReadRequest(channel: 18))
      if r.isOk:
        let who = r.get.label
        for i, c in who:
          nestedWho[i] = c
        nestedWhoLen.store(who.len)
      else:
        nestedWhoLen.store(-2)
    except CatchableError:
      nestedWhoLen.store(-2)

proc nestedCaller(): string =
  for i in 0 ..< max(nestedWhoLen.load, 0):
    result.add(nestedWho[i])

# Threads ------------------------------------------------------------------------------

type Job = object
  route: ptr LogosRouteHandle
  channel: uint32
  times: int
  id: LogosSubscriptionId
  code: Atomic[int]
  done: Atomic[bool]
  doneAt: ptr Atomic[int] ## a handler's returned invocations, read on return
  doneSeen: Atomic[int]

proc reads(j: ptr Job) {.thread.} =
  var code = 0
  for _ in 0 ..< j.times:
    let r = invoke(j.route, MeterReadRequest(channel: j.channel))
    if r.isErr:
      code = ord(r.error.code)
  j.code.store(code)
  j.done.store(true)

proc unsubscribes(j: ptr Job) {.thread.} =
  j.code.store(int(j.route.vtable.unsubscribe(j.route, j.id).code))
  if j.doneAt != nil:
    j.doneSeen.store(j.doneAt[].load)
  j.done.store(true)

proc releases(j: ptr Job) {.thread.} =
  j.route.vtable.release(j.route)
  j.done.store(true)

proc stillRunning(j: var Job, ms = 100): bool =
  sleep(ms)
  not j.done.load

# Tests --------------------------------------------------------------------------------

suite "run.events: route subscriptions (INTERFACE §2.5; RUNTIME §4.4)":
  setup:
    clearAll()

  test "[IFC-0174] [IFC-0175] [RUN-0191] [RUN-0549] [TXT-0096] subscribe resolves the event under the selected contract and the route's subscribe scope":
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    var all = rc.handle(rc.routeId("all"))
    let none =
      rc.establish("none", scope = access(subscribe = Opt.some(newSeq[seq[byte]]())))
    var narrow = rc.handle(none.routesOf.routes[0].route)
    let listed =
      rc.establish("listed", scope = access(subscribe = Opt.some(@[declRoot(Changed)])))
    var wide = rc.handle(listed.routesOf.routes[0].route)
    var id: LogosSubscriptionId
    check all.subscribe(addr seen[0], id, "meter.unknown_event") == ecNotAuthorised
    # [SPEC INTERFACE l.2156; DECISIONS I106] A name that fails §1.5 is
    # malformed, not unknown: no `_event` suffix, no namespace, a capital,
    # doubled underscores, a byte outside ASCII.
    for bad in [
      "meter.reading", "changed_event", "Meter.changed_event", "meter.x__y_event",
      "meter._event", "meter.chang\xC3\xA9d_event",
    ]:
      check all.subscribe(addr seen[0], id, bad) == ecInvalidParams
    check narrow.subscribe(addr seen[0], id) == ecNotAuthorised
    check wide.subscribe(addr seen[0], id) == ecOk
    check all.subscribe(addr seen[1], id) == ecOk
    # Malformed input never reaches the Runtime thread.
    check all.subscribe(addr seen[1], id, "") == ecInvalidParams
    check all.subscribe(addr seen[1], id, handler = nil) == ecInvalidParams
    check toResult(all.vtable.subscribe(addr all, cstring(Changed), onEvent, nil, nil)).code ==
      ecInvalidParams
    all.release()
    narrow.release()
    wide.release()
    e.finish()

  test "[IFC-0176] [IFC-0180] [IFC-0179] [IFC-0178] the id is written on success only, and subscribe runs no handler on its thread":
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    var h = rc.handle(rc.routeId("k"))
    var id = LogosSubscriptionId(77)
    check h.subscribe(addr seen[0], id, "meter.unknown_event") == ecNotAuthorised
    check id == 77
    check h.subscribe(addr seen[0], id) == ecOk
    check id != 77
    var second = LogosSubscriptionId(0)
    check h.subscribe(addr seen[1], second) == ecOk
    check second != id # scoped to the route: distinct
    check seen[0].count.load == 0 and seen[1].count.load == 0
    check h.read(15).isOk
    check reaches(addr seen[0], 1) and reaches(addr seen[1], 1)
    h.release()
    e.finish()

  test "[IFC-0962] [IFC-0187] [IFC-0652] [IFC-0653] [IFC-0654] [TXT-0081] unsubscribe waits for a handler on another thread, returns at once from its own handler, and a failure changes nothing":
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    let route = rc.routeId("k")
    var h = rc.handle(route)
    var other = rc.handle(route) # same route, another path generation
    var publisher = rc.handle(route)
    var a, b: LogosSubscriptionId
    check h.subscribe(addr seen[0], a) == ecOk
    check h.subscribe(addr seen[1], b) == ecOk
    # An id this handle never issued, or one issued through another handle
    # [X3 reading]: INVALID_PARAMS, and delivery goes on.
    check h.unsubscribe(a + b + 100) == ecInvalidParams
    check other.unsubscribe(a) == ecInvalidParams
    check h.read(15).isOk
    check reaches(addr seen[0], 1)
    # A handler held on another thread: unsubscribe waits for it.
    seen[0].hold.store(true)
    var pub = Job(route: addr publisher, channel: 15, times: 1)
    var t1: Thread[ptr Job]
    createThread(t1, reads, addr pub)
    check waitUntil(
      proc(): bool =
        seen[0].inside.load == 1
    )
    var unsub = Job(route: addr h, id: a)
    var t2: Thread[ptr Job]
    createThread(t2, unsubscribes, addr unsub)
    check unsub.stillRunning()
    seen[0].hold.store(false)
    joinThread(t2)
    joinThread(t1)
    check unsub.code.load == ord(ecOk)
    check pub.code.load == 0
    check seen[0].count.load == 2
    check h.read(15).isOk
    check reaches(addr seen[1], 3) # the same Event would carry both
    check seen[0].count.load == 2 # inactive
    check h.unsubscribe(a) == ecInvalidParams # already inactive
    # From its own handler, through the same handle: deactivated at once.
    seen[1].selfRoute = addr h
    seen[1].selfId = b
    seen[1].armed.store(true)
    let before = seen[1].count.load
    check h.read(15).isOk
    check reaches(addr seen[1], before + 1)
    check seen[1].selfCode.load == ord(ecOk)
    check h.read(15).isOk
    settled()
    check seen[1].count.load == before + 1
    publisher.release()
    other.release()
    h.release()
    e.finish()

  test "[IFC-0188] [IFC-0189] [RUN-0193] [IFC-0669] a route that ends deactivates its subscriptions; handle release waits for an active handler":
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    let first = rc.routeId("k1")
    let second = rc.routeId("k2")
    var h1 = rc.handle(first)
    var h2 = rc.handle(second)
    var driver = rc.handle(second)
    var a, b: LogosSubscriptionId
    check h1.subscribe(addr seen[0], a) == ecOk
    check h2.subscribe(addr seen[1], b) == ecOk
    check rc.close(first).code == ecOk
    check driver.read(15).isOk
    check reaches(addr seen[1], 1)
    check seen[0].count.load == 0
    # Release waits for a handler running on another thread.
    seen[1].hold.store(true)
    var pub = Job(route: addr driver, channel: 15, times: 1)
    var t1: Thread[ptr Job]
    createThread(t1, reads, addr pub)
    check waitUntil(
      proc(): bool =
        seen[1].inside.load == 1
    )
    var rel = Job(route: addr h2)
    var t2: Thread[ptr Job]
    createThread(t2, releases, addr rel)
    check rel.stillRunning()
    seen[1].hold.store(false)
    joinThread(t2)
    joinThread(t1)
    check seen[1].count.load == 2
    check driver.read(15).isOk
    settled()
    check seen[1].count.load == 2 # released with its handle
    driver.release()
    h1.release()
    e.finish()

  test "[RUN-0256] [RUN-0836] [RUN-0837] subscribe and unsubscribe through a revoked route are NOT_AUTHORISED, through a closed one NOT_READY":
    let e = fixtureEngine(
      config(denying(deny(action = Opt.some(aaRoute), operation = "renew_route")))
    )
    discard e.started(meter())
    let (_, rc) = e.startClient()
    let revoked = rc.routeId("k1")
    let closed = rc.routeId("k2")
    var hr = rc.handle(revoked)
    var hc = rc.handle(closed)
    var a, b: LogosSubscriptionId
    check hr.subscribe(addr seen[0], a) == ecOk
    check hc.subscribe(addr seen[1], b) == ecOk
    check rc.renew("r", revoked).code == ecNotAuthorised
    check rc.close(closed).code == ecOk
    var id = LogosSubscriptionId(5)
    check hr.subscribe(addr seen[2], id) == ecNotAuthorised
    check hc.subscribe(addr seen[2], id) == ecNotReady
    check id == 5
    # The route's own code first, even for an id that exists.
    check hr.unsubscribe(a) == ecNotAuthorised
    check hc.unsubscribe(b) == ecNotReady
    check hc.unsubscribe(b + 100) == ecNotReady
    hr.release()
    hc.release()
    e.finish()

suite "run.events: publication (RUNTIME §7.3, §7.4; INTERFACE §2.8)":
  setup:
    clearAll()

  test "[RUN-0249] [IFC-0210] every initialization gets the engine's non-null publish callback":
    let e = fixtureEngine(config(extra = @[dmeterStatic]))
    resetDeferred()
    let before = clientPublishes.load
    discard e.started(dmeter())
    discard e.startClient()
    discard e.startClient()
    check publishes.load == 1
    check clientPublishes.load == before + 2
    e.finish()

  test "[IFC-0279] [IFC-0280] [RUN-0233] [IFC-0775] the handler runs on the publishing thread before publish returns, with no invocation context":
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    var h = rc.handle(rc.routeId("k"))
    var id: LogosSubscriptionId
    check h.subscribe(addr seen[0], id) == ecOk
    let r = h.read(15)
    check r.isOk
    when declared(transportParity):
      # [plan §2.13, difference 5] Over local transport the handler runs on an
      # event worker once the Event arrives: after publish returned, and not
      # on this thread (IF l.1930-1932 hold for direct delivery).
      check reaches(addr seen[0], 1)
      check seen[0].thread.load != getThreadId()
    else:
      check seen[0].count.load == 1
      check seen[0].thread.load == getThreadId()
    # The meter published from inside its provider entry on this thread; the
    # handler does not inherit it.
    check seen[0].sawContext.load == 0
    check seen[0].payloadOf == encodeCbor(parseDiag("{\"value\": 150}").get)
    h.release()
    e.finish()

  test "[RUN-0243] [RUN-0244] [RUN-0245] [IFC-0184] [TXT-0099] [TXT-0077] a publication that cannot be validated is refused with a diagnostic; a valid one arrives byte for byte":
    let e = fixtureEngine(config(extra = @[dmeterStatic]))
    resetDeferred()
    discard e.started(dmeter())
    let (_, rc) = e.startClient()
    var h = rc.handle(rc.routeId("k"))
    var id: LogosSubscriptionId
    check h.subscribe(addr seen[0], id) == ecOk
    let valid = encodeCbor(parseDiag("{\"value\": 7}").get)
    check publishRaw(cstring(Changed), valid) == CErrorCode(ord(ecOk))
    check reaches(addr seen[0], 1)
    check seen[0].payloadOf == valid
    # [SPEC INTERFACE §5.2 l.3351; RUNTIME l.1148; DECISIONS I106] The
    # publisher's own result, before any subscriber route: data that is not a
    # value of the event's type, an event its contracts do not declare, a
    # malformed name, no payload.
    let refused = CErrorCode(ord(ecInvalidParams))
    check publishRaw(
      cstring(Changed), encodeCbor(parseDiag("{\"value\": \"seven\"}").get)
    ) == refused
    check publishRaw(cstring(Changed), encodeCbor(parseDiag("[7]").get)) == refused
    check publishRaw(cstring(Changed), [0xA1'u8, 0x65]) == refused # truncated
    check publishRaw(cstring("meter.unknown_event"), valid) == refused
    check publishRaw(cstring(Changed), []) == refused
    check publishRaw(cstring(""), valid) == refused
    check publishRaw(nil, valid) == refused
    settled()
    check seen[0].count.load == 1
    check e.published("no payload")
    check e.published("is not declared by the publisher's contracts")
    check not e.published("was not delivered on route")
    check e.published("was refused")
    h.release()
    e.finish()

  test "[TXT-0099] [TXT-0077] the publish callback's result: an undeclared event and a nonconforming payload are INVALID_PARAMS, a declared valid one LOGOS_OK; it reports no delivery":
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    var h = rc.handle(rc.routeId("k"))
    var id: LogosSubscriptionId
    check h.subscribe(addr seen[0], id) == ecOk
    # Channel 26: bit 0 the undeclared event refused, bit 1 the text value
    # refused, bit 2 the valid one taken.
    let r = h.read(26)
    check r.isOk and r.get.reading.value == 7
    check reaches(addr seen[0], 1)
    settled()
    check seen[0].count.load == 1
    check seen[0].payloadOf == encodeCbor(parseDiag("{\"value\": 260}").get)
    check e.published(
      "meter.unknown_event is not declared by the publisher's contracts"
    )
    h.release()
    e.finish()

  when not declared(transportParity):
    test "[TXT-0099] [IMPL-DECISION I106] the publisher's contracts are its primary and every implemented interface: an interface's event, an interface-only provider, a module with none":
      let e = fixtureEngine(config())
      let
        watchIface = "_interface = \"watch\"\nwatch.tick_event = {\n  n: uint64,\n}\n"
        watchRoot = acceptContractSet(watchIface).get.primary.root
        watchModule =
          "_module = \"watcher\"\n_implements = [\n  h'" &
          watchRoot.mapIt(it.toHex(2)).join.toLowerAscii &
          "',\n]\nwatcher.alarm_event = {}\n"
        tick = encodeCbor(parseDiag("{\"n\": 1}").get)
        empty = encodeCbor(parseDiag("{}").get)
      proc declaring(b: ModuleBinding): ptr AttemptServices =
        result = newAttemptServices(e, "w", "a")
        var services = InitServices()
        services.fill(result)
        check declareContracts(services, NativeBinding(provider: true, contracts: b)).isOk

      # The primary contract and the interface it implements declare an event
      # each; `extends` adds none.
      let full =
        declaring(acceptBinding("watcher", Opt.some(watchModule), [watchIface]).get)
      check full.publishedBy("watch.tick_event", tick).isOk
      check full.publishedBy("watcher.alarm_event", empty).isOk
      check full.publishedBy("watch.tick_event", empty).error.code == ecInvalidParams
      check full.publishedBy("watch.tock_event", tick).error.code == ecInvalidParams
      # A provider with no primary contract: its interface's event only.
      let only = declaring(acceptBinding("ticker", Opt.none(string), [watchIface]).get)
      check only.publishedBy("watch.tick_event", tick).isOk
      check only.publishedBy("watcher.alarm_event", empty).isErr
      # A module with no provider contract declares no event; the callback
      # refuses before the Runtime thread hears of the publication.
      let none = newAttemptServices(e, "c", "a")
      check none.publishedBy("watch.tick_event", tick).error.code == ecInvalidParams
      check events.publishOp(
        none,
        cstring("watch.tick_event"),
        cast[ptr UncheckedArray[uint8]](unsafeAddr tick[0]),
        csize_t(tick.len),
      ) == CErrorCode(ord(ecInvalidParams))
      for s in [full, only, none]:
        freeAttemptServices(s)
      e.finish()

  test "[RUN-0819] [CAP-0288] [CAP-0289] [RUN-1094] [IMPL-DECISION G175] delivery is authorized for each subscriber route: publish-event and subscribe-event, and both event lists":
    let e = fixtureEngine(config(extra = @[dmeterStatic]))
    resetDeferred()
    let m = e.started(dmeter())
    let (c1, rc1) = e.startClient()
    let (c2, rc2) = e.startClient()
    var h1 = rc1.handle(rc1.routeId("k"))
    var h2 = rc2.handle(rc2.routeId("k"))
    # Subscribing is allowed, publishing on the route is not.
    let quiet =
      rc1.establish("q", scope = access(publish = Opt.some(newSeq[seq[byte]]())))
    var h3 = rc1.handle(quiet.routesOf.routes[0].route)
    var a, b, c: LogosSubscriptionId
    check h1.subscribe(addr seen[0], a) == ecOk
    check h2.subscribe(addr seen[1], b) == ecOk
    check h3.subscribe(addr seen[2], c) == ecOk
    publishRaw(cstring(Changed), encodeCbor(parseDiag("{\"value\": 1}").get))
    check reaches(addr seen[0], 1)
    check reaches(addr seen[1], 1)
    settled()
    check seen[2].count.load == 0
    # Both decisions were asked for each delivery, with the publisher as the
    # consumer of publish-event and the subscriber's route.
    let asked = e.answers()
    check asked.anyIt(
      it.request.action == aaPublishEvent and it.request.consumer == m.instance and
        it.request.target == c2.instance and it.request.operation == Changed
    )
    check asked.anyIt(
      it.request.action == aaSubscribeEvent and it.request.consumer == c1.instance and
        it.request.operation == Changed and it.request.route.len > 0
    )
    h1.release()
    h2.release()
    h3.release()
    e.finish()
    # A denied publish-event skips that subscriber only.
    clearAll()
    let e3 = fixtureEngine(
      config(
        denying(deny(action = Opt.some(aaPublishEvent), target = "second")),
        extra = @[dmeterStatic],
      )
    )
    discard e3.started(dmeter())
    let (_, re1) = e3.startClient("first")
    let (_, re2) = e3.startClient("second")
    var k1 = re1.handle(re1.routeId("k"))
    var k2 = re2.handle(re2.routeId("k"))
    check k1.subscribe(addr seen[0], a) == ecOk
    check k2.subscribe(addr seen[1], b) == ecOk
    publishRaw(cstring(Changed), encodeCbor(parseDiag("{\"value\": 2}").get))
    check reaches(addr seen[0], 1)
    settled()
    check seen[1].count.load == 0
    k1.release()
    k2.release()
    e3.finish()
    # A denied subscribe-event refuses the subscription itself.
    let e4 = fixtureEngine(
      config(
        denying(deny(action = Opt.some(aaSubscribeEvent), consumer = "second")),
        extra = @[dmeterStatic],
      )
    )
    discard e4.started(dmeter())
    let (_, rf1) = e4.startClient("first")
    let (_, rf2) = e4.startClient("second")
    var f1 = rf1.handle(rf1.routeId("k"))
    var f2 = rf2.handle(rf2.routeId("k"))
    check f1.subscribe(addr seen[2], c) == ecOk
    check f2.subscribe(addr seen[3], c) == ecNotAuthorised
    f1.release()
    f2.release()
    e4.finish()

  test "[IFC-0181] [IFC-0182] [IFC-0183] [IFC-0277] [IFC-0278] one subscription's handler never overlaps across publishing threads; distinct subscriptions all receive":
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    let route = rc.routeId("k")
    var h = rc.handle(route)
    var a, b: LogosSubscriptionId
    check h.subscribe(addr seen[0], a) == ecOk
    check h.subscribe(addr seen[1], b) == ecOk
    const Threads = 4
    const Times = 25
    var handles: array[Threads, LogosRouteHandle]
    var jobs: array[Threads, Job]
    var threads: array[Threads, Thread[ptr Job]]
    for i in 0 ..< Threads:
      handles[i] = rc.handle(route)
      jobs[i] = Job(route: addr handles[i], channel: 15, times: Times)
    for i in 0 ..< Threads:
      createThread(threads[i], reads, addr jobs[i])
    joinThreads(threads)
    for i in 0 ..< Threads:
      check jobs[i].code.load == 0
      handles[i].release()
    check reaches(addr seen[0], Threads * Times)
    check reaches(addr seen[1], Threads * Times)
    check seen[0].overlaps.load == 0
    check seen[1].overlaps.load == 0
    h.release()
    e.finish()

  test "[IFC-0281] [IFC-0181] a handler may call the publishing provider again and publish again on the same thread":
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    let route = rc.routeId("k")
    var h = rc.handle(route)
    var again = rc.handle(route)
    var a, b: LogosSubscriptionId
    check h.subscribe(addr seen[0], a) == ecOk
    check h.subscribe(addr seen[1], b) == ecOk
    seen[0].callRoute = addr again
    seen[0].callChannel = 5
    seen[1].callRoute = addr again
    seen[1].callChannel = 15 # a nested publication re-enters both subscriptions
    check h.read(15).isOk
    check reaches(addr seen[0], 2)
    check reaches(addr seen[1], 2)
    check seen[0].callCode.load == 0
    check seen[1].callCode.load == 0
    again.release()
    h.release()
    e.finish()

  test "[IFC-0774] a nested provider entry restores the caller's context when it returns (INTERFACE §2.9.3 l.2121)":
    # [plan §2.13, difference 5] Over local transport the handler runs on an
    # event worker after the publication returned: no provider entry nests
    # on the publishing thread.
    directOnly()
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (c1, rc1) = e.startClient("c1")
    let (c2, rc2) = e.startClient("c2")
    var h1 = rc1.handle(rc1.routeId("k1"))
    var h2 = rc2.handle(rc2.routeId("k2"))
    var id: LogosSubscriptionId
    check h1.subscribe(nil, id, handler = onNested) == ecOk
    nestedRoute = addr h2
    nestedWhoLen.store(-1)
    # Channel 21 publishes, so the handler enters the meter again as c2 on this
    # thread, and then reads its own caller once that nested entry returned.
    let r = h1.read(21)
    check r.isOk
    check nestedCaller() == c2.instance
    check r.get.label == c1.instance
    h1.release()
    h2.release()
    e.finish()

suite "run.events: invocation-scoped publication (RUNTIME §7.3.1; INTERFACE §2.9.3)":
  setup:
    clearAll()

  test "[RUN-0821] [RUN-0825] [RUN-0826] [IFC-0984] only subscriptions on the calling handle receive a scoped event, each before publish returns":
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    let route = rc.routeId("k1")
    var h = rc.handle(route)
    var sibling = rc.handle(route)
    var elsewhere = rc.handle(rc.routeId("k2"))
    # No subscriber at all: still OK.
    let quiet = h.read(17)
    check quiet.isOk
    var a, b, c, d: LogosSubscriptionId
    check h.subscribe(addr seen[0], a) == ecOk
    check h.subscribe(addr seen[3], d) == ecOk
    check sibling.subscribe(addr seen[1], b) == ecOk
    check elsewhere.subscribe(addr seen[2], c) == ecOk
    check h.read(17).isOk
    # Over local transport each arrives after publish returned (plan §2.13,
    # difference 5).
    check reaches(addr seen[0], 1)
    check reaches(addr seen[3], 1)
    settled()
    check seen[1].count.load == 0
    check seen[2].count.load == 0
    check seen[0].payloadOf == encodeCbor(parseDiag("{\"value\": 170}").get)
    check seen[0].sawContext.load == 0
    h.release()
    sibling.release()
    elsewhere.release()
    e.finish()

  test "[RUN-0824] [RUN-0549] [IMPL-DECISION G175] an event outside the route's publish_events is NOT_AUTHORISED and reaches no one":
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    let r = rc.establish("k", scope = access(publish = Opt.some(newSeq[seq[byte]]())))
    var h = rc.handle(r.routesOf.routes[0].route)
    var a: LogosSubscriptionId
    check h.subscribe(addr seen[0], a) == ecOk
    # The meter reports the publication's code (a provider may not return it).
    check h.read(17).refusal == Opt.some(ecNotAuthorised)
    settled()
    check seen[0].count.load == 0
    h.release()
    e.finish()

  test "[RUN-0831] [RUN-0830] [RUN-0834] a handler that closes the destination stops later admissions, and publish reports NOT_READY":
    # [plan §2.13, difference 5] Over local transport the handler runs after
    # the scoped publication was committed and returned: there is no later
    # admission in that publication for it to stop.
    directOnly()
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    let route = rc.routeId("k")
    var h = rc.handle(route)
    var a, b: LogosSubscriptionId
    check h.subscribe(addr seen[0], a) == ecOk
    check h.subscribe(addr seen[1], b) == ecOk
    seen[0].closeFrom(rc, route)
    # [G174] The call itself completes; the meter reports publish's NOT_READY.
    check h.read(17).refusal == Opt.some(ecNotReady)
    check seen[0].count.load == 1
    check seen[1].count.load == 0
    h.release()
    e.finish()

  test "[CAP-0376] each scoped delivery commitment asks publish-event and subscribe-event; a denied publish-event reaches no handler (CA §8.1 l.999)":
    let e = fixtureEngine(config())
    let m = e.started(meter())
    let (c, rc) = e.startClient()
    var h = rc.handle(rc.routeId("k"))
    var a: LogosSubscriptionId
    check h.subscribe(addr seen[0], a) == ecOk
    let (provider, consumer) = (m.instance, c.instance)
    proc decisions(e: Engine): (int, int) =
      let asked = e.answers()
      (
        asked.countIt(
          it.request.action == aaPublishEvent and it.request.consumer == provider and
            it.request.target == consumer
        ),
        asked.countIt(
          it.request.action == aaSubscribeEvent and it.request.consumer == consumer and
            it.request.route.len > 0
        ),
      )

    let (pub0, sub0) = e.decisions()
    check h.read(17).isOk
    check h.read(17).isOk
    check reaches(addr seen[0], 2)
    when not declared(caParity):
      # Two deliveries, two of each decision: none is carried from activation.
      # Under the Capability Authority each delivery is decided through its
      # cache instead (the suite below counts what reaches the authority).
      check e.decisions() == (pub0 + 2, sub0 + 2)
    h.release()
    e.finish()
    clearAll()
    let d = fixtureEngine(
      config(denying(deny(action = Opt.some(aaPublishEvent), target = "denied")))
    )
    discard d.started(meter())
    let (_, rd) = d.startClient("denied")
    var k = rd.handle(rd.routeId("k"))
    check k.subscribe(addr seen[1], a) == ecOk
    # The meter reports the publication's NOT_AUTHORISED.
    check k.read(17).refusal == Opt.some(ecNotAuthorised)
    settled()
    check seen[1].count.load == 0
    k.release()
    d.finish()

# Queued delivery (G176) ---------------------------------------------------------------

type Trace = object
  ## [G176] What one subscription's handler saw, in the order it began.
  started: Atomic[int] ## invocations begun
  done: Atomic[int] ## invocations that returned
  inside: Atomic[int]
  current: Atomic[int] ## the thread of the latest invocation begun
  overlaps: Atomic[int] ## invocations begun while another thread's was active
  values: array[16, int] ## each invocation's `value` (a payload `{"value": n}`)
  threads: array[16, int] ## and its thread
  hold: Atomic[bool] ## an invocation waits while it is true
  nestOf: array[24, int]
    ## > 0: the invocation of value `v` publishes `nestOf[v]` when let go,
    ## set before the publications
  nestCode: array[24, int] ## the nested publication of `n`: its result
  afterNest: array[24, int] ## and the invocations returned when it did
  partner: ptr Trace ## [TF-21] the other crossing handler
  holding: Atomic[bool] ## the first invocation is inside, crossing
  sawPartner: Atomic[bool] ## it found its partner inside too

var traces: array[2, Trace]

proc clearTraces() =
  for t in traces.mitems:
    t.started.store(0)
    t.done.store(0)
    t.inside.store(0)
    t.current.store(0)
    t.overlaps.store(0)
    t.hold.store(false)
    for v in 0 ..< t.nestOf.len:
      t.nestOf[v] = 0
      t.nestCode[v] = -1
      t.afterNest[v] = -1
    t.partner = nil
    t.holding.store(false)
    t.sawPartner.store(false)

proc valuePayload(n: int): seq[byte] =
  ## `{"value": n}` for n < 24, in deterministic CBOR.
  @[0xA1'u8, 0x65, byte('v'), byte('a'), byte('l'), byte('u'), byte('e'), byte(n)]

proc onTrace(
    name: cstring, data: ptr UncheckedArray[uint8], len: csize_t, userData: pointer
) {.cdecl, gcsafe, raises: [].} =
  let t = cast[ptr Trace](userData)
  # Same-thread re-entry through nested publication is no overlap (l.1404).
  if t.inside.fetchAdd(1) > 0 and t.current.load != getThreadId():
    t.overlaps += 1
  t.current.store(getThreadId())
  let i = t.started.fetchAdd(1)
  let v = int(data[int(len) - 1])
  if i < t.values.len:
    t.values[i] = v
    t.threads[i] = getThreadId()
  while t.hold.load:
    sleep(1)
  if v < t.nestOf.len and t.nestOf[v] > 0:
    let n = t.nestOf[v]
    let code = publishRaw(cstring(Changed), valuePayload(n))
    t.nestCode[n] = int(code)
    t.afterNest[n] = t.done.load
  if i == 0:
    if t.partner != nil:
      # [TF-21] Inside, wait for the partner to be inside its own handler,
      # then publish into both subscriptions.
      t.holding.store(true)
      let until = getMonoTime() + initDuration(seconds = 5)
      while not t.partner.holding.load and getMonoTime() < until:
        sleep(1)
      t.sawPartner.store(t.partner.holding.load)
      discard publishRaw(cstring(Changed), valuePayload(9))
  t.inside -= 1
  t.done += 1

proc subscribeTrace(
    h: var LogosRouteHandle, t: ptr Trace, id: var LogosSubscriptionId
): ErrorCode =
  toResult(h.vtable.subscribe(addr h, cstring(Changed), onTrace, t, addr id)).code

type Pub = object
  value: int
  code: Atomic[int]
  done: Atomic[bool]

proc publishes(p: ptr Pub) {.thread.} =
  p.code.store(int(publishRaw(cstring(Changed), valuePayload(p.value))))
  p.done.store(true)

proc publishedOk(n: int): bool =
  publishRaw(cstring(Changed), valuePayload(n)) == CErrorCode(ord(ecOk))

suite "run.events: routes to an earlier contract (RUNTIME §8 l.1347; INTERFACE §1.2) [IMPL-DECISION G394]":
  setup:
    clearAll()

  test "[TXT-0551] a route to an earlier view resolves only that contract's events: A2 refuses the event it drops and delivers the one it keeps, A1 delivers both; the provider publishes under B (RUNTIME l.1347; G394 r16)":
    let e = fixtureEngine(config(extra = @[relayStatic()]))
    discard e.started(relayRecord(), "r")
    let (_, rc) = e.startClient()
    var (c1, a1) = rc.relayHandle("a1", relayA1Root)
    var (c2, a2) = rc.relayHandle("a2", relayA2Root)
    require c1 == ecOk and c2 == ecOk
    var id: LogosSubscriptionId
    check a2.subscribe(addr seen[0], id, ClearedDecl) == ecNotAuthorised
    check a2.subscribe(addr seen[0], id, ChangedDecl) == ecOk
    check a1.subscribe(addr seen[1], id, ChangedDecl) == ecOk
    check a1.subscribe(addr seen[2], id, ClearedDecl) == ecOk
    check relayPublish(ChangedDecl, 4) == CErrorCode(ord(ecOk))
    check relayPublish(ClearedDecl, 5) == CErrorCode(ord(ecOk))
    check reaches(addr seen[0], 1)
    check reaches(addr seen[1], 1)
    check reaches(addr seen[2], 1)
    settled()
    check seen[0].count.load == 1
    check seen[0].payloadOf == encodeCbor(cborMap((cbor("channel"), cbor(4'u64))))
    check seen[2].payloadOf == encodeCbor(cborMap((cbor("channel"), cbor(5'u64))))
    a1.release()
    a2.release()
    e.finish()

suite "run.events: queued delivery (INTERFACE §2.5 l.1402-1408, l.1472-1473; G176)":
  setup:
    clearAll()
    clearTraces()
    clearEnds()
    holdQueueBoundForTests(false)

  test "[IFC-0960] [IFC-0961] [IFC-0280] [IFC-0279] [IFC-0181] [IFC-0182] [IMPL-DECISION G176] a publication reaching a handler active on another thread queues a copy and returns; that thread runs the queue in publication order before it lets go, and a nested publication behind it runs the queue up to its own handler before it returns":
    # [plan §2.13, difference 5] Over local transport handlers run on event
    # workers: no publication reaches a handler on another publishing thread.
    directOnly()
    let e = fixtureEngine(config(extra = @[dmeterStatic]))
    resetDeferred()
    discard e.started(dmeter())
    let (_, rc) = e.startClient()
    var h = rc.handle(rc.routeId("k"))
    var id: LogosSubscriptionId
    check h.subscribeTrace(addr traces[0], id) == ecOk
    traces[0].hold.store(true)
    traces[0].nestOf[1] = 4
    var first = Pub(value: 1)
    var t: Thread[ptr Pub]
    createThread(t, publishes, addr first)
    check waitUntil(
      proc(): bool =
        traces[0].started.load == 1
    )
    # Two more publications from this thread: each returns LOGOS_OK at once,
    # its delivery queued while the handler is held on `t` (IF l.1405).
    check publishedOk(2)
    check publishedOk(3)
    check traces[0].started.load == 1
    check not first.done.load
    traces[0].hold.store(false)
    joinThread(t)
    # `t`'s publication returned only after it ran the queue (l.1406-1407).
    # The handler's own nested publication (4) came after 2 and 3 were
    # queued: it took its place behind them and ran 2, 3 and then its own
    # handler before it returned (l.1402, l.1918-1920; P3 §10.1), with the
    # handler of 1 still active.
    check first.code.load == ord(ecOk)
    check traces[0].done.load == 4
    check traces[0].values[0 .. 3] == @[1, 2, 3, 4]
    check traces[0].nestCode[4] == ord(ecOk)
    check traces[0].afterNest[4] == 3
    for i in 1 .. 3:
      check traces[0].threads[i] == traces[0].threads[0]
    check traces[0].threads[0] != getThreadId()
    check traces[0].overlaps.load == 0
    # Nothing waits now: a publication from this thread runs here, before
    # publish returns (IFC-0280).
    check publishedOk(5)
    check traces[0].done.load == 5
    check traces[0].threads[4] == getThreadId()
    h.release()
    e.finish()

  test "[IFC-0181] [IFC-0279] [IFC-0280] [IMPL-DECISION G176] nested publications behind queued deliveries, one inside the other, run in publication order, each handler before its own publish returns (P3 §10.1)":
    directOnly() # as above
    let e = fixtureEngine(config(extra = @[dmeterStatic]))
    resetDeferred()
    discard e.started(dmeter())
    let (_, rc) = e.startClient()
    var h = rc.handle(rc.routeId("k"))
    var id: LogosSubscriptionId
    check h.subscribeTrace(addr traces[0], id) == ecOk
    # 1 runs on `t`, 2 and 3 queue behind it; the handler of 1 publishes 4,
    # which runs 2, whose handler publishes 5. 5 runs 3, then 4 for the
    # publication below it, then itself; 4 then finds its own begun.
    traces[0].hold.store(true)
    traces[0].nestOf[1] = 4
    traces[0].nestOf[2] = 5
    var first = Pub(value: 1)
    var t: Thread[ptr Pub]
    createThread(t, publishes, addr first)
    check waitUntil(
      proc(): bool =
        traces[0].started.load == 1
    )
    check publishedOk(2)
    check publishedOk(3)
    traces[0].hold.store(false)
    joinThread(t)
    check first.code.load == ord(ecOk)
    check traces[0].done.load == 5
    check traces[0].values[0 .. 4] == @[1, 2, 3, 4, 5]
    for i in 1 .. 4:
      check traces[0].threads[i] == traces[0].threads[0]
    check traces[0].overlaps.load == 0
    # When 5 returned, 3, 4 and 5 had returned (1 and 2 still active); when
    # 4 returned, 2 to 5 had.
    check traces[0].nestCode[5] == ord(ecOk)
    check traces[0].afterNest[5] == 3
    check traces[0].nestCode[4] == ord(ecOk)
    check traces[0].afterNest[4] == 4
    h.release()
    e.finish()

  test "[IFC-0984] [IFC-0181] [IMPL-DECISION G176] a scoped event from a nested call behind queued deliveries is delivered while its call is open (P3 §10.1)":
    directOnly() # as above
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    let route = rc.routeId("k")
    var h = rc.handle(route)
    var other = rc.handle(route)
    var id: LogosSubscriptionId
    check h.subscribe(addr seen[0], id) == ecOk
    # An ordinary publication (channel 15) holds the handler on `t`; once let
    # go, the handler calls the provider through `h` on channel 17, which
    # publishes into that call's destination: this subscription.
    seen[0].hold.store(true)
    seen[0].callRoute = addr h
    seen[0].callChannel = 17
    var pub = Job(route: addr other, channel: 15, times: 1)
    var t: Thread[ptr Job]
    createThread(t, reads, addr pub)
    check waitUntil(
      proc(): bool =
        seen[0].inside.load == 1
    )
    # A second ordinary publication from this thread queues behind it.
    check other.read(15).isOk
    check seen[0].count.load == 0
    seen[0].hold.store(false)
    joinThread(t)
    # The scoped event joined the queue behind the second publication and
    # ran inside the nested call, before it returned: admitted while its
    # call was open (RUNTIME l.1196-1200), so all three were delivered.
    check pub.code.load == 0
    check seen[0].callCode.load == 0
    check seen[0].count.load == 3
    check seen[0].overlaps.load == 0
    other.release()
    h.release()
    e.finish()

  test "[TXT-0082] [IFC-0187] [IMPL-DECISION G176] deactivation discards the queued deliveries; unsubscribe from another thread waits only for the active invocation":
    directOnly() # as above
    let e = fixtureEngine(config(extra = @[dmeterStatic]))
    resetDeferred()
    discard e.started(dmeter())
    let (_, rc) = e.startClient()
    var h = rc.handle(rc.routeId("k"))
    var id: LogosSubscriptionId
    check h.subscribeTrace(addr traces[0], id) == ecOk
    traces[0].hold.store(true)
    var first = Pub(value: 1)
    var t: Thread[ptr Pub]
    createThread(t, publishes, addr first)
    check waitUntil(
      proc(): bool =
        traces[0].started.load == 1
    )
    check publishedOk(2)
    check publishedOk(3)
    var unsub = Job(route: addr h, id: id)
    var u: Thread[ptr Job]
    createThread(u, unsubscribes, addr unsub)
    check unsub.stillRunning()
    traces[0].hold.store(false)
    joinThread(u)
    joinThread(t)
    check unsub.code.load == ord(ecOk)
    check traces[0].done.load == 1 # 2 and 3 went with the subscription
    check publishedOk(4)
    check traces[0].done.load == 1
    h.release()
    e.finish()

  test "[IFC-0963] [IFC-0964] [IFC-0187] [IMPL-DECISION G176] [IMPL-DECISION G225] a queue at its bound ends the subscription with MODULE_ERROR, reported once while the handler is active, and the queue goes; an unsubscribe from another thread answers LOGOS_OK once that handler returned; the first queued delivery is taken whatever its size":
    directOnly() # as above
    for bytes in [false, true]:
      clearTraces()
      clearEnds()
      var cfg = config(extra = @[dmeterStatic])
      if bytes:
        cfg.limits.eventQueueBytes = 1
      else:
        cfg.limits.eventQueue = 2
      let e = fixtureEngine(cfg)
      resetDeferred()
      discard e.started(dmeter())
      let (_, rc) = e.startClient()
      var h = rc.handle(rc.routeId("k"))
      check h.observeSubEnd(addr ends[0]) == ecOk
      var id: LogosSubscriptionId
      check h.subscribeTrace(addr traces[0], id) == ecOk
      traces[0].hold.store(true)
      var first = Pub(value: 1)
      var t: Thread[ptr Pub]
      createThread(t, publishes, addr first)
      check waitUntil(
        proc(): bool =
          traces[0].started.load == 1
      )
      # Two queued deliveries, or one of 8 bytes past a 1-byte bound: the
      # first is always taken. The next one ends the subscription.
      check publishedOk(2)
      if not bytes:
        check publishedOk(3)
      check ends[0].count.load == 0
      check publishedOk(4)
      # [IF l.1478-1479] Reported with MODULE_ERROR on an event worker, while
      # the handler is still held.
      check reported(addr ends[0], 1)
      check ends[0].id.load == uint64(id)
      check ends[0].reason.load == ord(ecModule)
      check ends[0].thread.load != getThreadId()
      check e.published(
        "subscription " & $id & " to " & Changed & " on route " & rc.routeId("k") &
          " ended: its delivery queue reached"
      )
      # [IF l.1418, l.1436, l.1482; P3 §10.3] The report does not wait for
      # the handler; what keeps the handler's state valid is unsubscribe,
      # which answers LOGOS_OK once, only after that handler returned.
      var unsub = Job(route: addr h, id: id, doneAt: addr traces[0].done)
      var u: Thread[ptr Job]
      createThread(u, unsubscribes, addr unsub)
      check unsub.stillRunning()
      traces[0].hold.store(false)
      joinThread(u)
      joinThread(t)
      check unsub.code.load == ord(ecOk)
      check unsub.doneSeen.load == 1
      check traces[0].done.load == 1 # the queue went with the subscription
      check publishedOk(5)
      check traces[0].done.load == 1
      check ends[0].count.load == 1
      check h.unsubscribe(id) == ecInvalidParams
      h.release()
      e.finish()

  test "[IFC-0963] [IFC-0964] [IMPL-DECISION G176] [IMPL-DECISION G225] the publisher that finds the bound deactivates the subscription at once; an unsubscribe before the Runtime thread ends it answers LOGOS_OK and the end is reported once (P3 §10.2, §12.1)":
    directOnly() # as above
    var cfg = config(extra = @[dmeterStatic])
    cfg.limits.eventQueue = 2
    let e = fixtureEngine(cfg)
    resetDeferred()
    discard e.started(dmeter())
    let (_, rc) = e.startClient()
    var h = rc.handle(rc.routeId("k"))
    check h.observeSubEnd(addr ends[0]) == ecOk
    var id: LogosSubscriptionId
    check h.subscribeTrace(addr traces[0], id) == ecOk
    traces[0].hold.store(true)
    var first = Pub(value: 1)
    var t: Thread[ptr Pub]
    createThread(t, publishes, addr first)
    check waitUntil(
      proc(): bool =
        traces[0].started.load == 1
    )
    check publishedOk(2)
    check publishedOk(3)
    # 4 finds the bound: the subscription is inactive from then on, and its
    # publisher is held before the Runtime thread hears of it.
    holdQueueBoundForTests(true)
    var over = Pub(value: 4)
    var p: Thread[ptr Pub]
    createThread(p, publishes, addr over)
    check waitUntil(
      proc(): bool =
        queueBoundHeldForTests()
    )
    # Nothing published after the refused delivery reaches the handler
    # (IF l.1472).
    check publishedOk(5)
    check ends[0].count.load == 0
    # The unsubscribe ends it as the bound would have, reported once with
    # MODULE_ERROR while the handler is held, and waits for that handler.
    var unsub = Job(route: addr h, id: id, doneAt: addr traces[0].done)
    var u: Thread[ptr Job]
    createThread(u, unsubscribes, addr unsub)
    check reported(addr ends[0], 1)
    check ends[0].id.load == uint64(id)
    check ends[0].reason.load == ord(ecModule)
    check unsub.stillRunning()
    traces[0].hold.store(false)
    joinThread(u)
    joinThread(t)
    check unsub.code.load == ord(ecOk)
    check unsub.doneSeen.load == 1
    # The held bound request then finds nothing left to end.
    holdQueueBoundForTests(false)
    joinThread(p)
    check over.code.load == ord(ecOk)
    check first.code.load == ord(ecOk)
    check ends[0].count.load == 1
    check e.diagnostics().countIt("ended: its delivery queue reached" in it) == 1
    check traces[0].done.load == 1
    check h.unsubscribe(id) == ecInvalidParams
    h.release()
    e.finish()

  test "[IFC-0960] [IMPL-DECISION G176] two publishers, each inside one subscription's handler, publish into the other's: both queue, and both return (TF-21)":
    directOnly() # as above
    let e = fixtureEngine(config(extra = @[dmeterStatic]))
    resetDeferred()
    discard e.started(dmeter())
    let (_, rc) = e.startClient()
    var h = rc.handle(rc.routeId("k"))
    var s, u: LogosSubscriptionId
    check h.subscribeTrace(addr traces[0], s) == ecOk
    check h.subscribeTrace(addr traces[1], u) == ecOk
    traces[0].partner = addr traces[1]
    traces[1].partner = addr traces[0]
    # `a` reaches the first subscription's handler and waits there for the
    # second's; `b`'s delivery to the first is queued, so it reaches the
    # second's handler. Each then publishes into both subscriptions.
    var a = Pub(value: 1)
    var b = Pub(value: 2)
    var ta, tb: Thread[ptr Pub]
    createThread(ta, publishes, addr a)
    check waitUntil(
      proc(): bool =
        traces[0].holding.load
    )
    createThread(tb, publishes, addr b)
    joinThread(ta)
    joinThread(tb)
    check traces[0].sawPartner.load
    check traces[1].sawPartner.load
    check a.code.load == ord(ecOk)
    check b.code.load == ord(ecOk)
    # Four publications, each delivered to both subscriptions once.
    check traces[0].done.load == 4
    check traces[1].done.load == 4
    check traces[0].overlaps.load == 0
    check traces[1].overlaps.load == 0
    check not e.published("G176")
    h.release()
    e.finish()

  test "[IMPL-DECISION G176] a scoped delivery queued behind another thread's handler is not delivered once its call has returned (P3 F1)":
    # The queued copy names the call by number, never by its ticket, which
    # the call's return frees: under ASan this would be a use after free.
    directOnly() # as above
    let e = fixtureEngine(config())
    discard e.started(meter())
    let (_, rc) = e.startClient()
    let route = rc.routeId("k")
    var h = rc.handle(route)
    var other = rc.handle(route)
    var id: LogosSubscriptionId
    check h.subscribeTrace(addr traces[0], id) == ecOk
    traces[0].hold.store(true)
    # An ordinary publication (channel 15) holds the handler on `t`.
    var pub = Job(route: addr other, channel: 15, times: 1)
    var t: Thread[ptr Job]
    createThread(t, reads, addr pub)
    check waitUntil(
      proc(): bool =
        traces[0].started.load == 1
    )
    # The scoped one (channel 17, through `h`) is queued; the call returns.
    check h.read(17).isOk
    check traces[0].started.load == 1
    traces[0].hold.store(false)
    joinThread(t)
    check pub.code.load == 0
    check traces[0].done.load == 1
    # A scoped publication with nothing queued is delivered as before.
    check h.read(17).isOk
    check traces[0].done.load == 2
    other.release()
    h.release()
    e.finish()

when declared(caParity):
  proc evaluations(what: string): int =
    received().countIt(it.what == what)

  type Typed = object
    count, ends, reason: Atomic[int]

  var typed: Typed

  proc onTyped(ev: MeterChangedEvent, user: pointer) {.nimcall, gcsafe, raises: [].} =
    discard typed.count.fetchAdd(1)

  proc onTypedEnd(
      sub: Subscription, reason: ErrorCode, user: pointer
  ) {.nimcall, gcsafe, raises: [].} =
    typed.reason.store(ord(reason))
    discard typed.ends.fetchAdd(1)

  suite "run.events: under the Capability Authority (G175; CA l.931-944)":
    setup:
      clearAll()

    test "[RUN-0819] [RUN-0822] [CAP-0288] [CAP-0289] [CAP-0191] [RUN-1095] [TRN-0392] [IFC-0965] [TXT-0088] [TXT-0123] [IMPL-DECISION G175] activation and each delivery are decided by the authority through its cache; after policy_changed the next delivery is decided afresh; a subscribe-event deny or failed evaluation at delivery ends the subscription, reported once with NOT_AUTHORISED":
      let e = fixtureEngine(config(extra = @[dmeterStatic]))
      resetDeferred()
      discard e.started(dmeter())
      let (_, rc) = e.startClient()
      var h = rc.handle(rc.routeId("k"))
      forget()
      var id: LogosSubscriptionId
      check h.subscribe(addr seen[0], id) == ecOk
      check evaluations("subscribe-event") == 1
      let payload = encodeCbor(parseDiag("{\"value\": 7}").get)
      publishRaw(cstring(Changed), payload)
      publishRaw(cstring(Changed), payload)
      check reaches(addr seen[0], 2)
      # The activation decision is the delivery's too, while it is valid.
      check evaluations("subscribe-event") == 1
      check evaluations("publish-event") == 1
      check publish(PolicyChangedName, policyChanged(0, 1))
      publishRaw(cstring(Changed), payload)
      check reaches(addr seen[0], 3)
      check evaluations("subscribe-event") == 2
      check evaluations("publish-event") == 2
      # Denied for the subscriber: the Event is not delivered and the
      # subscription ends, on a direct route and over local transport (the
      # provider's session sends a SubscriptionEnd, TRANSPORT l.750-756). The
      # handle reports it once with NOT_AUTHORISED, on a Runtime event worker,
      # never on the publishing thread (G175 amended, G225).
      clearEnds()
      check h.observeSubEnd(addr ends[0]) == ecOk
      setScript(rule(vDeny, "subscribe-event"))
      check publish(PolicyChangedName, policyChanged(1, 2))
      publishRaw(cstring(Changed), payload)
      check reported(addr ends[0], 1)
      check seen[0].count.load == 3
      check ends[0].id.load == uint64(id)
      check ends[0].reason.load == ord(ecNotAuthorised)
      check ends[0].thread.load != getThreadId()
      check evaluations("subscribe-event") == 3
      setScript()
      check publish(PolicyChangedName, policyChanged(2, 3))
      publishRaw(cstring(Changed), payload)
      settled()
      # Ended, it is neither delivered to nor decided again, and reported
      # once.
      check seen[0].count.load == 3
      check evaluations("subscribe-event") == 3
      check ends[0].count.load == 1
      # [IF l.1482] Its unsubscribe is LOGOS_OK once; then the id names no
      # active subscription.
      check h.unsubscribe(id) == ecOk
      check h.unsubscribe(id) == ecInvalidParams
      # A new subscription, allowed again, delivers.
      var id2: LogosSubscriptionId
      check h.subscribe(addr seen[1], id2) == ecOk
      publishRaw(cstring(Changed), payload)
      check reaches(addr seen[1], 1)
      check seen[0].count.load == 3
      # [IF l.1479; P3 ruling 1] A subscribe-event decision that cannot be
      # established ends it too, with NOT_AUTHORISED.
      setScript(rule(vStatus, "subscribe-event"))
      check publish(PolicyChangedName, policyChanged(3, 4))
      publishRaw(cstring(Changed), payload)
      check reported(addr ends[0], 2)
      check seen[1].count.load == 1
      check ends[0].id.load == uint64(id2)
      check ends[0].reason.load == ord(ecNotAuthorised)
      setScript()
      h.release()
      e.finish()

    test "[IMPL-DECISION G339] through the typed helper (`consumert`): a subscription the authority stops allowing reaches its onEnd with NOT_AUTHORISED after its earlier deliveries, and a later unsubscribe is OK (INTERFACE l.1479, l.1482)":
      let e = fixtureEngine(config(extra = @[dmeterStatic]))
      resetDeferred()
      discard e.started(dmeter())
      let (_, rc) = e.startClient()
      let route = wrapRoute(rc.handle(rc.routeId("k"))).tryGet
      forget()
      typed.count.store(0)
      typed.ends.store(0)
      typed.reason.store(0)
      let sub = route.subscribe(MeterChangedEvent, onTyped, onTypedEnd).tryGet
      let payload = encodeCbor(parseDiag("{\"value\": 7}").get)
      publishRaw(cstring(Changed), payload)
      check waitUntil(
        proc(): bool =
          typed.count.load == 1
      )
      setScript(rule(vDeny, "subscribe-event"))
      check publish(PolicyChangedName, policyChanged(0, 1))
      publishRaw(cstring(Changed), payload)
      check waitUntil(
        proc(): bool =
          typed.ends.load == 1
      )
      check typed.reason.load == ord(ecNotAuthorised)
      check typed.count.load == 1
      setScript()
      check sub.unsubscribe().isOk
      check route.release().isOk
      e.finish()

    test "[IFC-0669] [TXT-0087] [IMPL-DECISION G225] an end with no registration is not reported later; release waits for a running subscription-end report and suppresses one not begun":
      let e = fixtureEngine(config(extra = @[dmeterStatic]))
      resetDeferred()
      discard e.started(dmeter())
      let (_, rc) = e.startClient()
      clearEnds()
      let payload = encodeCbor(parseDiag("{\"value\": 7}").get)
      # [IF l.1481] Ended while no registration is installed: never reported.
      var h = rc.handle(rc.routeId("k"))
      var id: LogosSubscriptionId
      check h.subscribe(addr seen[0], id) == ecOk
      setScript(rule(vDeny, "subscribe-event"))
      check publish(PolicyChangedName, policyChanged(0, 1))
      publishRaw(cstring(Changed), payload)
      settled()
      sleep(200) # over local transport the end arrives on the wire
      check seen[0].count.load == 0
      check h.observeSubEnd(addr ends[0]) == ecOk
      check h.unsubscribe(id) == ecOk
      settled()
      check ends[0].count.load == 0
      # [IF l.1484] A report that is running: release waits for it.
      setScript()
      check publish(PolicyChangedName, policyChanged(1, 2))
      check h.subscribe(addr seen[1], id) == ecOk
      ends[0].hold.store(true)
      setScript(rule(vDeny, "subscribe-event"))
      check publish(PolicyChangedName, policyChanged(2, 3))
      publishRaw(cstring(Changed), payload)
      check waitUntil(
        proc(): bool =
          ends[0].running.load
      )
      var j = Job(route: addr h)
      var t: Thread[ptr Job]
      createThread(t, releases, addr j)
      check j.stillRunning()
      ends[0].hold.store(false)
      joinThread(t)
      check ends[0].count.load == 1
      # A report that has not begun when the handle is released never runs.
      setScript()
      check publish(PolicyChangedName, policyChanged(3, 4))
      var h2 = rc.handle(rc.routeId("k"))
      check h2.observeSubEnd(addr ends[1]) == ecOk
      check h2.subscribe(addr seen[2], id) == ecOk
      setReportDelayForTests(1500)
      setScript(rule(vDeny, "subscribe-event"))
      check publish(PolicyChangedName, policyChanged(4, 5))
      publishRaw(cstring(Changed), payload)
      sleep(300) # over local transport the end arrives on the wire
      h2.release()
      sleep(1700)
      settled()
      check ends[1].count.load == 0
      check not ends[1].running.load
      setReportDelayForTests(0)
      setScript()
      e.finish()

    test "a registration after a release says that, not that one is there already [IMPL]":
      var ends: Ends
      var taken, closed: SubscriptionEndSlot
      check toResult(taken.register(onSubEnd, addr ends)).code == ecOk
      let second = taken.register(onSubEnd, addr ends)
      check second.code == CErrorCode(ord(ecInvalidParams))
      check "already registered" in $second.message
      closed.suppress()
      let late = closed.register(onSubEnd, addr ends)
      check late.code == CErrorCode(ord(ecInvalidParams))
      check "already registered" notin $late.message
      check "released" in $late.message
      check not closed.installed

    test "releasing a route handle from its own observe_subscription_end or event handler does not deadlock [IMPL]":
      type SelfRelCtx = object
        h: ptr LogosRouteHandle
        done: Atomic[int]

      proc onSubEndSelfRel(
          id: LogosSubscriptionId, reason: CErrorCode, userData: pointer
      ) {.cdecl, gcsafe, raises: [].} =
        let ctx = cast[ptr SelfRelCtx](userData)
        ctx.h.vtable.release(ctx.h)
        ctx.done.atomicInc

      proc onEventSelfRel(
          eventName: cstring,
          data: ptr UncheckedArray[uint8],
          len: csize_t,
          userData: pointer,
      ) {.cdecl, gcsafe, raises: [].} =
        let ctx = cast[ptr SelfRelCtx](userData)
        ctx.h.vtable.release(ctx.h)
        ctx.done.atomicInc

      let e = fixtureEngine(config(extra = @[dmeterStatic]))
      resetDeferred()
      discard e.started(dmeter())
      let (_, rc) = e.startClient()
      let payload = encodeCbor(parseDiag("{\"value\": 7}").get)

      # 1. Self-release from observe_subscription_end callback
      var h1 = rc.handle(rc.routeId("k"))
      var ctx1 = SelfRelCtx(h: addr h1)
      check toResult(
        h1.vtable.observeSubscriptionEnd(addr h1, onSubEndSelfRel, addr ctx1)
      ).code == ecOk
      var id1: LogosSubscriptionId
      check h1.subscribe(addr seen[0], id1) == ecOk
      setScript(rule(vDeny, "subscribe-event"))
      check publish(PolicyChangedName, policyChanged(0, 1))
      publishRaw(cstring(Changed), payload)
      check waitUntil(
        proc(): bool =
          ctx1.done.load == 1
      )
      h1.release()

      # 2. Self-release from event handler
      setScript()
      check publish(PolicyChangedName, policyChanged(1, 2))
      var h2 = rc.handle(rc.routeId("k"))
      var ctx2 = SelfRelCtx(h: addr h2)
      var id2: LogosSubscriptionId
      check toResult(
        h2.vtable.subscribe(
          addr h2, cstring(Changed), onEventSelfRel, addr ctx2, addr id2
        )
      ).code == ecOk
      publishRaw(cstring(Changed), payload)
      check waitUntil(
        proc(): bool =
          ctx2.done.load == 1
      )
      h2.release()
      setScript()
      e.finish()

    test "[SPEC RUNTIME §9.3.16] Phase 3C same-Runtime in-place renew_route omits session, preserves allowed subscriptions, and immediately terminates newly-disallowed subscriptions with NOT_AUTHORISED":
      let e = fixtureEngine(config())
      defer:
        setScript()
        e.finish()
      discard e.started(meter())
      let (_, rc) = e.startClient()
      setScript()
      clear(seen[0])
      clearEnds()
      let rid = rc.routeId("p3c-inplace")
      var h = rc.handle(rid)
      defer:
        h.release()
      check h.observeSubEnd(addr ends[0]) == ecOk
      var id: LogosSubscriptionId
      check h.subscribe(addr seen[0], id) == ecOk
      check h.read(15).isOk
      check waitUntil(
        proc(): bool =
          seen[0].count.load == 1
      )

      # Renew while still allowed: response MUST omit `session`, subscription continues!
      let ren1 = rc.renew("p3c-r1", rid)
      check ren1.code == ecOk
      let resp1 = LogosNSRuntimeControlRenewRouteResponse.decode(ren1.response).tryGet
      check resp1.session.isNone
      check h.read(15).isOk
      check waitUntil(
        proc(): bool =
          seen[0].count.load == 2
      )
      check ends[0].count.load == 0

      # Narrow authority: deny subscribe-event and call while allowing renew-route.
      # Renewing in place MUST omit `session`, immediately terminate the active
      # subscription with NOT_AUTHORISED (without publishing another event!),
      # and reject subsequent `read` with NOT_AUTHORISED.
      setScript(rule(vDeny, "subscribe-event"), rule(vDeny, "call"))
      check publish(PolicyChangedName, policyChanged(0, 1))
      let ren2 = rc.renew("p3c-r2", rid)
      check ren2.code == ecOk
      let resp2 = LogosNSRuntimeControlRenewRouteResponse.decode(ren2.response).tryGet
      check resp2.session.isNone
      check reported(addr ends[0], 1)
      check ends[0].id.load == uint64(id)
      check ends[0].reason.load == ord(ecNotAuthorised)
      check h.read(1).error.code == ecNotAuthorised
