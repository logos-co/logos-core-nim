## What keeps an open remote provider session and what ends it, while each of
## the source's `remote_use_scope` decisions for it is short (RUNTIME §9.3.8;
## G1368): `heldCase`, for a consumer in this process (`DirectHold`) and one in
## a Module Host (`HostedHold`, over `kit/probe_impl`'s commands), under Mutual
## Runtime Enrollment (`test_remote_source.nim`, `test_hosted_routes.nim`) and
## Open Admission (`test_remote_open_admission.nim`). The source's Capability
## Authority is `support/fakeca`.
##
## Under Open Admission the target's can be the same `fakeca` (`admitted`): then
## the target's decisions on the session's admission are as short as the source's
## on its remote use, so both Runtimes must ask for fresh ones (RUNTIME §9.3.9.2;
## CA §8), and what fails in a round fails for both.
##
## The decisions end in real time, and this process asks for each a fifth of its
## time ahead of the last one's end. A machine that keeps the process from running
## for longer than that ends a session that nothing is wrong with. So a round that
## failed shows nothing if `beat` saw such a stop in it: `heldRounds` starts it
## again with twice the time, as `support/realend` does, and twice at most. Then
## the case fails, and says that the machine is the cause. Any other failure
## stands, however long a call took.
##
## The Runtime asks for the next decision while the session is being opened too,
## but a loaded machine can bring it too late, and then the opening is refused, as
## it must be. So a refusal for that reason, when the decision can be over, starts
## the round again in the same way (`openedLate`), and any other one stands.

when defined(posix) or defined(windows):
  import std/[atomics, monotimes, os, sequtils, strutils, times]
  import results
  import logos_sdk_common/abi/types
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/iface/outcome
  import logos_sdk/testing/generated/meter_module_types
  import ../../src/logos_core/runtime/[authz, remotesrc]
  import ../../src/logos_core/testing/slowdown
  import ./fakeca

  type
    HeldSession* = object
      ## A handle on a remote route to the meter, with a subscription to the
      ## meter's event and an observer of the handle's end.
      consumer*: string
      call*: proc(channel: uint32): Opt[ErrorCode]
        ## `read` through the handle; on channel 15 the meter publishes one event
      events*: proc(): int ## the events its handler got
      ended*: proc(): Opt[ErrorCode] ## what its observer got
      unsubscribe*: proc(): Opt[ErrorCode]
      route*: proc(): string ## the Runtime's record of its route, for `heldCase`
      settled*: proc(): bool ## `remotepair.settled` of its Runtime, for `heldCase`
      revision*: uint64 ## the policy's
      decisions*: int
        ## how many it depends on: one for its route, and under Open Admission
        ## one for the admission's own connection
      admitted*: proc(): int
        ## how many Open Admissions the target has made, if `fakeca` is its
        ## authority too; else nil
      setBack*: proc() ## sets the wall clock of both Runtimes back, or nil

    DirectHold* = ref object ## What a consumer in this process holds.
      handle*: LogosRouteHandle
      heard, code: Atomic[int]

    HostedHold* = ref object ## A serving probe's command files.
      dir*: string ## its state directory
      n: int ## the commands posted

    HeldEnd* = enum
      heDenied = "a policy change that denies"
      heSilent = "an authority that no longer answers"
      heFailing = "an authority that answers with an error"
      heRefused = "the target's authority refuses the admission at its next refresh"
      heUnanswered = "the target's authority no longer answers"

  const
    SourceEnds* = {heDenied .. heFailing}
    TargetEnds = {heRefused, heUnanswered}
    FirstMs =
      (when defined(windows): 8_000
      elif defined(macosx): 4_000
      else: 2_000) * min(Slow, 4) ## what each decision is valid for at first
    LongestMs = 4 * FirstMs ## and in a round that is never started again
    SoonMs = (when defined(windows): 4_000 else: 1_000) * Slow
      ## how long after its cause an end may show on a loaded machine at first: a
      ## wrong one takes a minute at least (an unanswered evaluation) or never
      ## comes
    RemoteUse = "remote-use"
    Admission = "admission"
    DecisionOver = "the remote-use decision has expired"
      ## why an opening is refused whose decision ran out meanwhile
    MeterEvent = "meter.changed_event"

  var
    decisionMs = FirstMs
      ## what each decision of this round is valid for; the next is asked a fifth
      ## of it earlier
    again: bool ## the machine held the round up
    decided: MonoTime ## the opening's decision is no older than this
    beating: Atomic[bool]
    longestStop: Atomic[int] ## ms for which `beat` did not run though it was due

  proc openingMs(): int =
    ## The validity that a session is opened under, which must not end while its
    ## handle connects (G1368): a loaded sanitized build can need 20 s to open it,
    ## and seldom longer (`openedLate`).
    5 * decisionMs

  proc soonMs(): int =
    ## `SoonMs`, longer in a round that is started again.
    SoonMs * (decisionMs div FirstMs)

  proc until(cond: proc(): bool, ms = 10_000 * Slow): bool =
    let dl = getMonoTime() + initDuration(milliseconds = ms)
    while getMonoTime() < dl:
      if cond():
        return true
      sleep(2)
    cond()

  # A consumer in this process ----------------------------------------------------------------

  proc onHeldEvent(
      name: cstring, data: ptr UncheckedArray[uint8], len: csize_t, userData: pointer
  ) {.cdecl, gcsafe, raises: [].} =
    discard cast[ptr Atomic[int]](userData)[].fetchAdd(1)

  proc onHeldEnd(code: CErrorCode, userData: pointer) {.cdecl, gcsafe, raises: [].} =
    cast[ptr Atomic[int]](userData)[].store(int(code))

  proc read(d: DirectHold, channel: uint32): Opt[ErrorCode] =
    let params = encode(MeterReadRequest(channel: channel)).tryGet
    let h = addr d.handle
    var bytes: ptr UncheckedArray[uint8]
    var len: csize_t
    let r = h.vtable.call(
      h,
      "read",
      cast[ptr UncheckedArray[uint8]](unsafeAddr params[0]),
      csize_t(params.len),
      addr bytes,
      addr len,
    )
    if bytes != nil:
      h.vtable.releaseResponse(h, bytes, len)
    errorCode(r.code)

  proc held*(d: DirectHold, consumer: string): HeldSession =
    ## Subscribes and observes through `d.handle`.
    d.heard.store(0)
    d.code.store(-1)
    let h = addr d.handle
    var id: LogosSubscriptionId
    doAssert h.vtable.observeEnd(h, onHeldEnd, addr d.code).code == 0
    doAssert h.vtable.subscribe(h, MeterEvent, onHeldEvent, addr d.heard, addr id).code ==
      0
    HeldSession(
      consumer: consumer,
      decisions: 1,
      call: proc(channel: uint32): Opt[ErrorCode] =
        d.read(channel),
      events: proc(): int =
        d.heard.load,
      ended: proc(): Opt[ErrorCode] =
        if d.code.load < 0:
          Opt.none(ErrorCode)
        else:
          errorCode(d.code.load),
      unsubscribe: proc(): Opt[ErrorCode] =
        let h = addr d.handle
        errorCode(h.vtable.unsubscribe(h, id).code),
    )

  proc observed*(d: DirectHold): HeldSession =
    ## Observes only.
    d.code.store(-1)
    let h = addr d.handle
    doAssert h.vtable.observeEnd(h, onHeldEnd, addr d.code).code == 0
    HeldSession(
      ended: proc(): Opt[ErrorCode] =
        if d.code.load < 0:
          Opt.none(ErrorCode)
        else:
          errorCode(d.code.load)
    )

  proc letGo*(d: DirectHold) =
    d.handle.vtable.release(addr d.handle)

  # A consumer in a Module Host ---------------------------------------------------------------

  func hex(b: openArray[byte]): string =
    for x in b:
      result.add(toHex(x, 2).toLowerAscii)

  proc run*(h: HostedHold, line: string): string =
    ## The probe's answer to a command, `<code> <hex value or message>`.
    inc h.n
    let command = h.dir / ("cmd-" & $h.n)
    let answer = h.dir / ("out-" & $h.n)
    writeFile(command & ".tmp", line)
    moveFile(command & ".tmp", command)
    doAssert until(
      proc(): bool =
        fileExists(answer),
      openingMs() + 40_000 * Slow, # an opening may outlast its decision (`openedLate`)
    ), "no answer to " & line
    for attempt in 0 ..< 50:
      try:
        return readFile(answer)
      except IOError:
        sleep(2) # Windows: the probe still closes it

  proc ran(h: HostedHold, line: string): string =
    ## The value of a command that must succeed.
    let answer = h.run(line)
    doAssert answer.startsWith("0"), line.split(' ')[0] & ": " & answer
    answer.split(' ', 1)[^1]

  func codeOf(answer: string): Opt[ErrorCode] =
    try:
      errorCode(parseBiggestInt(answer.split(' ', 1)[0]))
    except ValueError:
      Opt.none(ErrorCode)

  proc lines(h: HostedHold, file, tag: string): seq[string] =
    ## What a callback of the probe wrote under `tag`.
    try:
      readFile(h.dir / file).splitLines.filterIt(it.startsWith(tag & " "))
    except IOError:
      @[]

  proc answered*(h: HostedHold, name: string, params: openArray[byte]): seq[byte] =
    ## The response to a call over the binding that `established` kept.
    cast[seq[byte]](parseHexStr(h.ran("rrc 0 " & name & " " & hex(params))))

  proc established*(
      h: HostedHold,
      endpoint: seq[byte],
      rcRoot: openArray[byte],
      establish: seq[byte], ## the request for the one route
  ): string =
    ## A new route over a new binding to the target, which the probe keeps.
    discard h.ran("connect-remote-keep 0 " & hex(endpoint) & " " & hex(rcRoot))
    LogosNSRuntimeControlEstablishRouteResponse.decode(
      h.answered("establish_route", establish)
    ).tryGet.routes[0].route

  proc control*(h: HostedHold, name: string, params: openArray[byte]): Opt[ErrorCode] =
    ## What a call over the binding that `established` kept gives.
    codeOf(h.run("rrc 0 " & name & " " & hex(params)))

  proc materialize(
      h: HostedHold, slot: int, route: string, root, schema: openArray[byte]
  ): string =
    h.run("rmaterialize 0 " & $slot & " " & route & " " & hex(root) & " " & hex(schema))

  proc materialized*(
      h: HostedHold, slot: int, route: string, root, schema: openArray[byte]
  ): Opt[ErrorCode] =
    ## What the probe gets for its handle `slot` on `route`.
    codeOf(h.materialize(slot, route, root, schema))

  proc opened*(
      h: HostedHold,
      slot: int,
      endpoint: seq[byte],
      rcRoot: openArray[byte],
      establish: seq[byte], ## the request for the one route
      root, schema: openArray[byte],
  ): tuple[route: string, code: Opt[ErrorCode], msg: string] =
    ## The probe's handle `slot` on a new route, whose binding to the target it
    ## released; the route, and what the probe got for the handle.
    result.route = h.established(endpoint, rcRoot, establish)
    let answer = h.materialize(slot, result.route, root, schema)
    result.code = codeOf(answer)
    result.msg = answer.split(' ', 1)[^1]
    discard h.run("rrelease 0")

  proc held*(h: HostedHold, slot: int, consumer: string): HeldSession =
    ## Subscribes and observes through the probe's handle `slot`.
    let (subscribed, observed) = ("s" & $slot, "e" & $slot)
    discard h.ran("observe-end " & $slot & " " & observed)
    let id = h.ran("subscribe " & $slot & " " & MeterEvent & " " & subscribed)
    HeldSession(
      consumer: consumer,
      decisions: 1,
      call: proc(channel: uint32): Opt[ErrorCode] =
        let params = encode(MeterReadRequest(channel: channel)).tryGet
        codeOf(h.run("call " & $slot & " read " & hex(params))),
      events: proc(): int =
        h.lines("deliveries", subscribed).len,
      ended: proc(): Opt[ErrorCode] =
        let ends = h.lines("ends", observed)
        if ends.len == 0:
          Opt.none(ErrorCode)
        else:
          codeOf(ends[0].split(' ', 1)[1]),
      unsubscribe: proc(): Opt[ErrorCode] =
        codeOf(h.run("unsubscribe " & $slot & " " & id)),
    )

  proc observed*(h: HostedHold, slot: int): HeldSession =
    ## Observes only.
    let tag = "e" & $slot
    discard h.ran("observe-end " & $slot & " " & tag)
    HeldSession(
      ended: proc(): Opt[ErrorCode] =
        let ends = h.lines("ends", tag)
        if ends.len == 0:
          Opt.none(ErrorCode)
        else:
          codeOf(ends[0].split(' ', 1)[1])
    )

  proc callAside*(h: HostedHold, slot: int, channel: uint32) =
    ## `read` on a thread of its own, one at a time; `asideEnd` gives its outcome.
    let params = encode(MeterReadRequest(channel: channel)).tryGet
    discard h.ran("aside call " & $slot & " read " & hex(params))

  proc asideEnd*(h: HostedHold): Opt[ErrorCode] =
    codeOf(h.run("aside-end"))

  proc letGo*(h: HostedHold, slot: int) =
    discard h.run("release " & $slot)

  # The cases ---------------------------------------------------------------------------------

  proc msSince(t: MonoTime): int =
    int((getMonoTime() - t).inMilliseconds)

  proc asked*(consumer: string): int =
    ## The evaluations of its remote use since `forget`.
    received().countIt(it.what == RemoteUse and it.consumer == consumer)

  proc askedAt(consumer: string, start: MonoTime): string =
    ## When each of them came, in ms after `start`.
    received()
      .filterIt(it.what == RemoteUse and it.consumer == consumer)
      .mapIt($((it.ticks - start.ticks) div 1_000_000))
      .join(", ")

  proc admissionsAsked(): int =
    ## The target's evaluations of any admission since `forget`.
    received().countIt(it.what == Admission)

  proc allowFor(consumer: string, validMs: int) =
    ## Each decision on its remote use, and on its admission if `fakeca` makes
    ## that too, is valid for `validMs`.
    setScript(
      allow(RemoteUse, consumer, validMs = validMs), allow(Admission, validMs = validMs)
    )

  proc decideShortly*(consumer: string) =
    ## Each decision on its remote use is valid for `decisionMs` from now on.
    consumer.allowFor(decisionMs)

  proc decideForOpening*(consumer: string) =
    ## The same for `openingMs`, for a session that is opened next.
    decided = getMonoTime()
    consumer.allowFor(openingMs())

  proc awaitEnd*(s: HeldSession): Opt[ErrorCode] =
    ## What the observer of the handle's end got; none if it got nothing in time.
    let ended = s.ended
    discard until(
      proc(): bool =
        ended().isSome,
      decisionMs + 10_000 * Slow,
    )
    ended()

  proc awaitEvents*(s: HeldSession, n: int): bool =
    ## Whether its handler got `n` events, waiting for them if needed.
    let events = s.events
    until(
      proc(): bool =
        events() == n
    )

  proc newPolicy(s: var HeldSession) =
    ## The authority says that its policy changed: every decision is asked again.
    discard publish(
      PolicyChangedName,
      policyChanged(s.revision, s.revision + 1, Opt.some(newSeq[(string, string)]())),
    )
    inc s.revision

  proc decideAnew(
      s: var HeldSession
  ): tuple[code: Opt[ErrorCode], first, last: MonoTime] =
    ## New decisions under the current script, made between `first` and `last`:
    ## the call waits for the route's. None is still asked for when this returns:
    ## the question for the admission's own connection can come seconds after the
    ## change on a loaded machine, and must not get the answer of the next script.
    let consumer = s.consumer
    forget()
    result.first = getMonoTime()
    s.newPolicy()
    result.code = s.call(1)
    result.last = getMonoTime()
    var n = 0
    while n < s.decisions or msSince(result.last) < decisionMs div 10 or not s.settled():
      if asked(consumer) > n:
        n = asked(consumer)
        result.last = getMonoTime()
      elif msSince(result.first) > 10_000 * Slow:
        echo "  the Runtime did not come to rest after the change: ",
          n, " questions for the consumer, settled: ", s.settled()
        break
      sleep(2)

  proc livesOn(s: HeldSession, decisions: int): seq[string] =
    ## Uses the session for `decisions` validities; what is not as it must be.
    let start = getMonoTime()
    let events = s.events
    let before = events()
    forget()
    var calls = 0
    while msSince(start) < decisions * decisionMs:
      let code = s.call(15)
      if code != Opt.some(ecOk):
        return @[
          "a call gave " & $code & " after " & $msSince(start) &
            " ms, with decisions asked for at " & askedAt(s.consumer, start) & " ms"
        ]
      inc calls
      sleep(decisionMs div 10)
    if s.ended().isSome:
      result.add("the handle ended with " & $s.ended())
    if not until(
      proc(): bool =
        events() == before + calls
    ):
      result.add($(events() - before) & " events of " & $calls)
    if asked(s.consumer) < decisions:
      result.add(
        "only " & $asked(s.consumer) & " decisions were asked for, at " &
          askedAt(s.consumer, start) & " ms of " & $msSince(start) & ", with " & $calls &
          " calls"
      )
    if s.admitted != nil and admissionsAsked() < decisions:
      result.add("the target asked for only " & $admissionsAsked() & " decisions")

  proc outlives(s: var HeldSession, how: Verdict, validMs: int): seq[string] =
    ## One evaluation ahead of the end of a decision valid for `validMs`, which
    ## leaves time for another on a loaded machine, ends by `how`, and the next
    ## succeeds. So too at the target, if `fakeca` is its authority.
    let atTarget = s.admitted != nil
    forget()
    s.consumer.allowFor(validMs)
    if atTarget and
        not until(
          proc(): bool =
            admissionsAsked() > 0,
          openingMs(),
        ):
      return @["the target asked for no decision ahead of the end"]
    let (code, first, _) = s.decideAnew()
    if code != Opt.some(ecOk):
      return @["the session does not carry a call: " & $code]
    forget()
    let consumer = s.consumer
    if how == vHang:
      hold()
    setScript(rule(how, RemoteUse, consumer), rule(how, Admission))
    if not until(
      proc(): bool =
        asked(consumer) > 0 and (not atTarget or admissionsAsked() > 0),
      validMs,
    ):
      return @["no decision was asked for ahead of the end"]
    let failed = askedAt(consumer, first)
    decideShortly(consumer)
    defer:
      release()
    s.livesOn(2).mapIt(
      "after an evaluation with " & $how & " (asked for " & failed &
        " ms after the change): " & it
    )

  proc endsWith(s: var HeldSession, how: HeldEnd): seq[string] =
    ## Brings `how` about; what of the session's end is not as it must be.
    var bad: seq[string]
    template expect(cond: bool, what: string) =
      if not cond:
        bad.add(what)

    if how == heDenied:
      setScript(allow(RemoteUse, s.consumer)) # its own end is far away
    elif how in TargetEnds:
      # The source's decisions reach far, and the target's do not.
      setScript(allow(RemoteUse, s.consumer), allow(Admission, validMs = decisionMs))
    var (code, first, last) = s.decideAnew()
    if code != Opt.some(ecOk):
      return @["the session does not carry a call: " & $code]
    if how in TargetEnds:
      forget()
      if not until(
        proc(): bool =
          admissionsAsked() > 0,
        openingMs(),
      ):
        return @["the target asked for no decision ahead of the end"]
      # When the target asked for the decision that is the last.
      last = getMonoTime()
      let ticks = received().filterIt(it.what == Admission)[0].ticks
      first = last - initDuration(nanoseconds = last.ticks - ticks)
    forget()
    var since = last
    case how
    of heDenied:
      setScript(rule(vDeny, RemoteUse, s.consumer))
      since = getMonoTime()
      s.newPolicy()
    of heSilent:
      setScript(rule(vHang, RemoteUse, s.consumer))
      hold()
    of heFailing:
      setScript(rule(vError, RemoteUse, s.consumer))
    of heRefused:
      setScript(rule(vDeny, Admission))
    of heUnanswered:
      setScript(rule(vHang, Admission))
      hold()
    let ended = s.awaitEnd()
    let (atLeast, atMost) = (msSince(first), msSince(since))
    expect ended == Opt.some(ecNotAuthorised), "the handle ended with " & $ended
    if how == heDenied:
      expect atMost <= soonMs(), "it took " & $atMost & " ms to end"
    elif how == heRefused:
      # With the question for the next decision, a fifth of the time ahead.
      expect atMost <= decisionMs + soonMs(), "it ended after " & $atMost & " ms"
      expect admissionsAsked() == 1, $admissionsAsked() & " decisions were asked for"
    else:
      # Not before the last decision's end, and not after it: an evaluation
      # that is not answered goes on for a minute in these fixtures. The end is
      # counted from the whole millisecond in which the decision was made.
      expect atLeast >= decisionMs - 1, "it ended after " & $atLeast & " ms"
      expect atMost <= decisionMs + soonMs(), "it ended after " & $atMost & " ms"
      let n =
        if how == heUnanswered:
          admissionsAsked()
        else:
          asked(s.consumer)
      expect n in 1 .. 40, $n & " decisions were asked for"
    let after = s.call(1)
    expect after == Opt.some(ecNotAuthorised), "a later call gave " & $after
    bad

  proc livesAndEnds(s: var HeldSession, how: HeldEnd): seq[string] =
    let before = sessionEndsForTests()
    let consumer = s.consumer
    let admissions =
      if s.admitted != nil:
        s.admitted()
      else:
        0
    forget()
    decideShortly(consumer)
    if how == heDenied:
      if not until(
        proc(): bool =
          asked(consumer) > 0,
        openingMs(),
      ):
        return @["no decision was asked for ahead of the end of the first"]
      var bad = s.livesOn(3)
      if bad.len == 0:
        bad = s.outlives(vError, 3 * decisionMs)
      if bad.len == 0 and s.admitted != nil:
        # Given up after half of what is left; the next question, half of the rest
        # later, still leaves a fortieth of this for its answer.
        bad = s.outlives(vHang, openingMs())
      if bad.len == 0 and s.setBack != nil:
        s.setBack()
        bad = s.livesOn(3).mapIt("after the wall clocks were set back: " & it)
      if bad.len > 0:
        return bad
      if sessionEndsForTests() != before:
        return @["the session was replaced"]
      if s.admitted != nil and s.admitted() != admissions:
        return @["the target made another admission"]
    result = s.endsWith(how)
    if not until(
      proc(): bool =
        sessionEndsForTests() == before + 1
    ):
      result.add($(sessionEndsForTests() - before) & " sessions ended")

  proc deny(s: var HeldSession) =
    ## Ends the session and its route, whatever state this round left them in. The
    ## case fails unless they ended and a policy change makes nobody ask for a
    ## decision any more: the next round would count it as its own.
    release()
    setScript(rule(vDeny, RemoteUse, s.consumer))
    let began = getMonoTime()
    while true:
      forget()
      s.newPolicy()
      sleep(decisionMs div 10)
      let n = asked(s.consumer)
      let route = s.route()
      if n == 0 and not route.startsWith("ready"):
        break
      doAssert msSince(began) < 40_000 * Slow,
        "a denial did not end what this round left: the route is " & route & ", and " &
          $n & " decisions were asked for"
    doAssert s.awaitEnd().isSome, "a denial did not end the handle"

  proc openedLate*(
      consumer: string,
      code: Opt[ErrorCode], ## what the opening after `decideForOpening` gave,
      msg: string, ## with its message
      route: proc(): string, ## as in `HeldSession`
      revision: var uint64, ## the policy's
  ): bool =
    ## Whether that opening says nothing: it was refused because its decision had
    ## run out, and that can have been so by then. What is left of it is ended, and
    ## `heldRounds` starts the round again. Any other refusal fails the case.
    if code == Opt.some(ecOk):
      return false
    let ms = msSince(decided)
    let what = "the opening gave " & $code & " (" & msg & ") after " & $ms & " ms"
    doAssert code == Opt.some(ecNotAuthorised) and msg == DecisionOver and
      ms >= openingMs(), what & ", under a decision valid for " & $openingMs() & " ms"
    doAssert decisionMs < LongestMs,
      what & ", when its decision was over, as in each round before: it says nothing " &
        "about the session"
    echo "    ", what, ", when its decision was over, so again"
    var s = HeldSession(
      consumer: consumer,
      route: route,
      ended: proc(): Opt[ErrorCode] =
        code,
      revision: revision,
    )
    s.deny()
    revision = s.revision
    again = true
    true

  proc beat() {.thread.} =
    ## Only sleeps, and measures how much longer than asked for.
    var last = getMonoTime()
    while beating.load:
      sleep(10)
      longestStop.store(max(longestStop.load, msSince(last) - 10))
      last = getMonoTime()

  proc heldCase*(s: var HeldSession, how: HeldEnd): seq[string] =
    ## The session, opened after `decideForOpening`, lives on over that decision,
    ## several others and one failed evaluation, and ends by `how`; what is not as
    ## it must be, and nothing if the round is started again (`heldUp`). The
    ## authority is still silent after `heSilent`, but not in such a round.
    var beater: Thread[void]
    beating.store(true)
    longestStop.store(0)
    createThread(beater, beat)
    result = s.livesAndEnds(how)
    beating.store(false)
    joinThread(beater)
    if result.len == 0:
      return
    let ms = longestStop.load
    let what = "the machine held this process up for " & $ms & " ms"
    if ms <= decisionMs div 5:
      result.add(what & " at most, which does not explain it")
    elif decisionMs == LongestMs:
      result.add(what & ", as in each round before: it says nothing about the session")
    else:
      echo "    ", how, ": ", what, ", so again; ", result
      result = @[]
      again = true
      s.deny()

  proc heldUp*(): bool =
    ## Whether the last `heldCase` says nothing, so that `heldRounds` starts the
    ## round again, which needs another session.
    again

  iterator heldRounds*(ends = SourceEnds): tuple[how: HeldEnd, n: int] =
    ## Each end, with a number of its own for each round.
    var n = 0
    for how in ends:
      while true:
        again = false
        yield (how, n)
        inc n
        if not again:
          break
        decisionMs *= 2
      decisionMs = FirstMs
