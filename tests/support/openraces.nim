## What may change while a remote route is opened, for a consumer in this
## process (`test_remote_source.nim`) and one in a Module Host
## (`test_hosted_routes.nim`): each wait between the first look at the route and
## its first call, and each change that may come in it (RUNTIME §9.3.8, §9.3.13,
## §9.3.16; TRANSPORT §8.1.1). The consumer's own steps are an `Opener`; the
## Runtime opened to is three scripted targets of one identity: one for Runtime
## Control and two for provider sessions, since a renewal may name another
## address.

when defined(posix) or defined(windows):
  import std/[atomics, monotimes, os, sequtils, strutils, times]
  import results
  import logos_sdk_common/abi/types
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/iface/outcome
  from ../../src/logos_core/authority/scopes import GrantStatusKind
  import ../../src/logos_core/remote/carrier
  import ../../src/logos_core/runtime/[authz, engine, remotesrc, remotesup]
  from ../../src/logos_core/testing/pmfixture import nil
  import ../../src/logos_core/testing/[slowdown, tls_fixtures]
  import ./[fakeca, realend, remotepair, scriptedtarget]

  type
    OpenWait* = enum
      owEvaluation = "the evaluation"
      owDecided = "the gap between the decision and the ticket"
      owPopped = "the gap between the ticket and the engine"
      owDial = "the dial"
      owOpened = "the gap between the dial and the materialization"

    OpenChange* = enum
      ocMoved = "a renewal naming another endpoint"
      ocExtended = "a renewal with a later expiry"
      ocPolicy = "a policy that refuses it"
      ocGrant = "the revocation of its grant"
      ocSigner = "the end of the trust in its consumer's signer, which refuses it"
      ocUnresolved =
        "the end of the trust in its consumer's signer, which leaves it undecided"
      ocAllowed = "a policy that still allows it"
      ocEnded = "the end of the route"
      ocUnanswered = "a close of the route that its Runtime does not answer"
      ocUntrusted = "the end of its Runtime's enrollment"

    LostAddress* = enum
      ## What the authority no longer allows of a route whose Runtime Control
      ## address is not its invocation address.
      laControl = "its Control address, while the binding is open"
      laReleased = "its Control address, after the binding was released"
      laInvocation = "its invocation address"

    Opener* = object ## One consumer's steps. `begin` returns at once.
      consumer*: string
      provider*: string ## its establish_route names it; empty: none
      connect*: proc(port: uint16): Opt[ErrorCode]
      control*: proc(meth: string, params: seq[byte]): Opt[ErrorCode]
        ## a request on the binding `connect` made
      begin*: proc(route: string) ## `materialize_route` on that binding
      finish*: proc(): Opt[ErrorCode] ## and its outcome
      call*: proc(): tuple[code: Opt[ErrorCode], alive: bool]
        ## a call through the handle; `alive`: the provider answered it
      letGo*: proc() ## releases the handle
      leave*: proc() ## releases the binding

    OpenWorld* = object
      p*: RemotePair ## with `srcFakeCa`
      control*, first*, second*: ScriptedTarget
        ## in smProviderSession, with no `routeId` in the config: a route gets
        ## the next one
      revision*: uint64 ## the policy's
      cases*: int

  const
    RemoteUse = "remote-use"
    Grant = "g-open"

  proc until(cond: proc(): bool, ms = 10_000 * Slow): bool =
    let dl = getMonoTime() + initDuration(milliseconds = ms)
    while getMonoTime() < dl:
      if cond():
        return true
      sleep(5)
    cond()

  func holds(bytes, part: seq[byte]): bool =
    for i in 0 .. bytes.len - part.len:
      if bytes[i ..< i + part.len] == part:
        return true

  proc askedFor(w: OpenWorld, t: ScriptedTarget): bool =
    ## The authority was asked for the use of `t`'s address since `forget`.
    let binding = encodeBindingInput(w.p.dstParty.id, "127.0.0.1", t.port)
    received().anyIt(it.what == RemoteUse and it.request.holds(binding))

  proc distrustSigner*(p: RemotePair, consumer: string): bool =
    ## `consumer` runs as a package whose signer is no longer trusted from now on.
    const Package = "logos.consumer"
    let signer = newSeq[byte](pmfixture.PublicKeyBytes)
    p.src.setPackageSignerForTests(consumer, Package, signer)
    let trust = pmfixture.trustOf([pmfixture.anchorOf("other", [Package])])
    p.src.invalidatePackageTrust(pmfixture.trustBytes(trust)).isOk

  proc newPolicy(w: var OpenWorld) =
    ## The authority says that its policy changed, and names nobody affected.
    discard publish(
      PolicyChangedName,
      policyChanged(w.revision, w.revision + 1, Opt.some(newSeq[(string, string)]())),
    )
    inc w.revision

  proc establish*(w: var OpenWorld, o: Opener, route: string): Opt[ErrorCode] =
    ## The next route of `w.control`, which is `route`.
    inc w.cases
    var req = LogosNSRuntimeControlEstablishRouteRequest(
      request_key: "open-" & route,
      contract: SchemaCommitment(schema_root: @(w.p.meterRoot)),
      cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
        kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
      ),
    )
    if o.provider.len > 0:
      req.provider = Opt.some(LogosNSRuntimeModuleProviderAddress(provider: o.provider))
    o.control("establish_route", encode(req).tryGet)

  proc openOnce(
      w: var OpenWorld, o: Opener, wait: OpenWait, change: OpenChange, life: var RealEnd
  ): seq[string] =
    ## `openCase`, once; the route lives for `life` before the renewal of
    ## `ocExtended`.
    var bad: seq[string]
    template expect(cond: bool, what: string) =
      if not cond:
        bad.add(what)

    let p = w.p
    let control = w.control
    let first = w.first
    let second = w.second
    let route = "route-scripted-" & $(w.cases + 1)
    let changes = proc(): uint64 =
      p.srcRsrc.authorityChangesForTests
    setScript(allow(RemoteUse, o.consumer, grants = @[Grant]))
    # No decision of an earlier case answers for this one.
    let before = changes()
    w.newPolicy()
    expect until(
      proc(): bool =
        changes() > before
    ), "the Runtime did not hear of the policy"
    forget()
    control.movedPort.store(int(first.port))
    control.nextExpiryOffsetMs.store(
      if change == ocExtended:
        int64(life.ms)
      else:
        0
    )
    let offered1 = first.ticketOffers.load
    let offered2 = second.ticketOffers.load
    let state = proc(): string =
      p.src.srcRouteForTests(o.consumer, route)
    let renew = proc(): Opt[ErrorCode] =
      o.control(
        "renew_route",
        encode(
          LogosNSRuntimeControlRenewRouteRequest(
            request_key: "renew-" & route, route: route
          )
        ).tryGet,
      )
    let close = proc(): Opt[ErrorCode] =
      o.control(
        "close_route",
        encode(LogosNSRuntimeControlCloseRouteRequest(route: route)).tryGet,
      )
    let distrust = proc() =
      ## The processes that hold the connections hear of the end of the enrollment.
      p.srcSup.updateTrust(snapshotMessage(enrolled([p.extraParty])).encode.tryGet)
      expect until(
        proc(): bool =
          control.activeConns.load == 0
      ), "the connection to a Runtime no longer enrolled stayed"
    if o.connect(control.port) != Opt.some(ecOk):
      return @["the control connection was refused"]
    life.begin()
    let established = w.establish(o, route)
    if established != Opt.some(ecOk):
      return @["establish_route gave " & $established]

    let held = first.held.load
    let pauses = openPausesForTests()
    case wait
    of owEvaluation:
      var hang = rule(vHang, RemoteUse, o.consumer)
      hang.grants = @[Grant]
      setScript(hang)
      hold()
    of owDecided:
      pauseOpenForTests(osDecided)
    of owPopped:
      pauseOpenForTests(osPopped)
    of owDial:
      first.holdProvHello.store(true)
    of owOpened:
      pauseOpenForTests(osOpened)
    o.begin(route)
    expect until(
      proc(): bool =
        case wait
        of owEvaluation:
          hanging.load > 0
        of owDial:
          first.held.load > held
        else:
          openPausesForTests() > pauses
    ), "the opening did not reach this wait"

    case change
    of ocMoved:
      control.movedPort.store(int(second.port))
      expect renew() == Opt.some(ecOk), "the renewal failed"
    of ocExtended:
      control.nextExpiryOffsetMs.store(600_000)
      expect renew() == Opt.some(ecOk), "the renewal failed"
    of ocPolicy, ocGrant, ocSigner, ocUnresolved, ocAllowed:
      if change == ocUnresolved:
        setScript(rule(vError, RemoteUse, o.consumer))
      elif change != ocAllowed:
        setScript(rule(vDeny, RemoteUse, o.consumer))
      let seen = changes()
      case change
      of ocGrant:
        discard publish(
          GrantChangedName,
          grantChanged(Grant, GrantStatusKind.Revoked, o.consumer, p.srcParty.id),
        )
      of ocSigner, ocUnresolved:
        expect p.distrustSigner(o.consumer), "the trust was not changed"
      else:
        w.newPolicy()
      expect until(
        proc(): bool =
          changes() > seen
      ), "the Runtime did not hear of the change"
    of ocEnded:
      expect close() == Opt.some(ecOk), "the close failed"
    of ocUnanswered:
      control.muteClose.store(true)
      setLateCloseMsForTests(300 * Slow)
      expect close() == Opt.some(ecTimeout), "the close was answered"
      setLateCloseMsForTests(0)
      control.muteClose.store(false)
    of ocUntrusted:
      # The source part acts on it after everything else (G1457).
      setLateTrustMsForTests(300 * Slow)
      p.srcRsrc.updateTrust(@[])
      expect p.src.updateRemoteEnrolled(@[], @[]).isOk, "the Runtime did not hear of it"
      if wait in {owDial, owOpened}:
        distrust()

    release()
    pauseOpenForTests(osNone)
    first.holdProvHello.store(false)
    let code = o.finish()
    let tried =
      if code == Opt.some(ecOk):
        o.call()
      else:
        (code, false)
    if change == ocUntrusted:
      if wait notin {owDial, owOpened}:
        # Told only now: they would refuse the dial by themselves (G1457).
        distrust()
      setLateTrustMsForTests(0)
    let again = change == ocExtended and life.tooSoon
    let offers1 = first.ticketOffers.load - offered1
    let offers2 = second.ticketOffers.load - offered2
    let seen =
      " (materialize_route " & $code & ", call " & $tried.code & ", offers " & $offers1 &
      " and " & $offers2 & ", record \"" & state() & "\")"

    case change
    of ocMoved, ocExtended, ocAllowed:
      expect tried.alive, "the route does not carry a call" & seen
    of ocPolicy, ocGrant, ocSigner:
      # [SPEC RUNTIME §9.3.8] Applied before the route's first call.
      expect not tried.alive, "a call went through after the refusal" & seen
      expect tried.code == Opt.some(ecNotAuthorised), "not NOT_AUTHORISED" & seen
      expect until(
        proc(): bool =
          state() == "" or state().startsWith("revoked")
      ), "the refusal did not end the route" & seen
    of ocUnresolved:
      expect not tried.alive, "a call went through without a decision" & seen
      expect tried.code == Opt.some(ecNotAuthorised), "not NOT_AUTHORISED" & seen
      if wait in {owDial, owOpened}:
        # [IMPL-DECISION G1350] The engine had the route when the trust ended.
        expect until(
          proc(): bool =
            state() == "revoked authority-revoked"
        ), "the route was kept without a decision" & seen
    of ocEnded:
      expect code == Opt.some(ecNotReady), "an ended route was opened" & seen
      expect not state().startsWith("ready"), "an ended route has a ready record" & seen
    of ocUnanswered:
      # [IMPL-DECISION G1352] The engine closes its record after the call ended.
      expect code == Opt.some(ecNotReady), "an ended route was opened" & seen
      expect until(
        proc(): bool =
          not state().startsWith("ready")
      ), "an ended route has a ready record" & seen
    of ocUntrusted:
      expect not tried.alive, "a call went to a Runtime no longer enrolled" & seen
      if wait in {owEvaluation, owDecided, owPopped}:
        # [IMPL-DECISION G1457] The Runtime knew of it before the dial.
        expect tried.code == Opt.some(ecNotAuthorised), "not NOT_AUTHORISED" & seen
        expect offers1 == 0, "the ticket was offered after it" & seen
    # [SPEC RUNTIME §9.3.13] No address without the authority to use it, and one
    # opening offers one ticket.
    if offers1 > 0:
      expect w.askedFor(first), "an address nobody was asked for was contacted" & seen
    if offers2 > 0:
      expect w.askedFor(second), "an address nobody was asked for was contacted" & seen
    if wait in {owEvaluation, owDecided}:
      expect offers1 == (if change in {ocExtended, ocAllowed}: 1 else: 0),
        "the ticket of an earlier state was offered" & seen
      expect offers2 == (if change == ocMoved: 1 else: 0),
        "the renewed address was not the one opened" & seen
    else:
      expect offers1 <= 1 and offers2 == 0, "more than one session was opened" & seen
    if wait == owPopped and change in {ocPolicy, ocGrant, ocSigner, ocUnresolved}:
      # [SPEC CA l.922, l.927] The engine knew of the refusal before the dial.
      expect offers1 == 0, "the ticket was offered after the refusal" & seen
    if change == ocExtended:
      let nowMs = uint64(getTime().toUnixFloat * 1000)
      expect p.src.srcRouteExpiryForTests(o.consumer, route) > nowMs + 300_000,
        "the route keeps the expiry it was opened with" & seen
      if wait notin {owEvaluation, owDecided} and code == Opt.some(ecOk) and not again:
        # [SPEC RUNTIME §9.3.16] The session has its own ticket's bound.
        expect until(
          proc(): bool =
            o.call().code == Opt.some(ecNotAuthorised),
          ms = life.ms + 10_000 * Slow,
        ), "the session outlives the authorization it was opened with" & seen
    if code == Opt.some(ecOk):
      o.letGo()
    if change in {ocMoved, ocExtended} and wait notin {owEvaluation, owDecided}:
      # The renewal's ticket is still there, and nothing holds the route.
      o.begin(route)
      let reopened = o.finish()
      expect reopened == Opt.some(ecOk) and o.call().alive,
        "the renewed route cannot be opened again: " & $reopened
      if reopened == Opt.some(ecOk):
        o.letGo()

    if change == ocUntrusted:
      p.srcRsrc.updateTrust(@[p.dstParty.id])
      expect p.src.updateRemoteEnrolled(@[p.dstParty.id], @[]).isOk,
        "the Runtime did not hear of it"
      p.srcSup.updateTrust(snapshotMessage(enrolled([p.dstParty])).encode.tryGet)
    if change notin {ocEnded, ocUnanswered}:
      discard close()
    o.leave()
    expect until(
      proc(): bool =
        control.activeConns.load + first.activeConns.load + second.activeConns.load == 0
    ), "a connection stayed open"
    expect until(
      proc(): bool =
        p.srcRsrc.routeEndsForTests == 0
    ), "the cause of an end the engine knows was kept"
    bad

  proc openCase*(
      w: var OpenWorld, o: Opener, wait: OpenWait, change: OpenChange
  ): seq[string] =
    ## Opens a new route, makes `change` during `wait`, and gives what of the
    ## outcome is not as it must be.
    var life = realEnd(FirstExpiryMs)
    while true:
      let ms = life.ms
      result = w.openOnce(o, wait, change, life)
      if life.ms == ms:
        return

  proc decide*(w: var OpenWorld, rules: varargs[Rule]): seq[string] =
    ## The authority decides by `rules` from now on, and says so.
    let src = w.p.srcRsrc
    let before = src.authorityChangesForTests
    setScript(rules)
    w.newPolicy()
    if not until(
      proc(): bool =
        src.authorityChangesForTests > before
    ):
      result.add("the Runtime did not hear of the policy")

  proc forgetSettled(w: OpenWorld): seq[string] =
    ## Forgets the questions so far, once no other can come of what was before:
    ## one that a change overtakes is asked again, also when what needed it is
    ## gone by then, as the binding of the case before; and a change asks again
    ## for each route that an earlier case left, though its Runtime's enrolment
    ## has ended. No clock tells: a worker that starts late asks late.
    let (rsrc, src) = (w.p.srcRsrc, w.p.src)
    if not until(
      proc(): bool =
        # The source part's once more: the end of one in the engine may have made
        # it ask between the two.
        rsrc.reevaluatedForTests and src.evaluationsForTests == 0 and
          rsrc.reevaluatedForTests
    ):
      result.add("an evaluation asked for before is still under way")
    forget()

  proc openMoved*(
      w: var OpenWorld, o: Opener, route: string, rules: varargs[Rule]
  ): seq[string] =
    ## A session of the new `route` of `w.control`, to a provider at `w.first`,
    ## under `rules`; none: all allowed.
    w.control.movedPort.store(int(w.first.port))
    w.control.nextExpiryOffsetMs.store(0)
    result =
      if rules.len > 0:
        w.decide(rules)
      else:
        w.decide(allow(RemoteUse, o.consumer))
    result.add w.forgetSettled()
    if o.connect(w.control.port) != Opt.some(ecOk):
      return @["the control connection was refused"]
    let established = w.establish(o, route)
    if established != Opt.some(ecOk):
      return @["establish_route gave " & $established]
    o.begin(route)
    let opened = o.finish()
    if opened != Opt.some(ecOk):
      return @["materialize_route gave " & $opened]
    if not o.call().alive:
      result.add("the session carries no call")

  proc refused*(w: var OpenWorld, o: Opener, route: string, port: uint16): seq[string] =
    ## The authority refuses the address with `port` alone, which ends `route`.
    result = w.decide(
      rule(vDeny, RemoteUse, o.consumer, port = port), allow(RemoteUse, o.consumer)
    )
    let code = o.call().code
    if code != Opt.some(ecNotAuthorised):
      result.add("after the refusal of an address a call gave " & $code)
    let src = w.p.src
    if not until(
      proc(): bool =
        src.srcRouteForTests(o.consumer, route) == "revoked authority-denied"
    ):
      result.add("the route is " & src.srcRouteForTests(o.consumer, route))

  proc addressCase*(w: var OpenWorld, o: Opener, lost: LostAddress): seq[string] =
    ## [SPEC RUNTIME §9.3.8 l.2834-2841, §9.3.13; CA §3.7 l.488; G1379] A session
    ## of a new route whose two addresses the authority decides each for itself,
    ## until it no longer allows `lost`; what is not as it must be.
    let consumer = o.consumer
    let route = "route-scripted-" & $(w.cases + 1)
    let ports = [w.control.port, w.first.port]
    let port = ports[ord(lost == laInvocation)]
    var bad = w.openMoved(o, route)
    template expect(cond: bool, what: string) =
      if not cond:
        bad.add(what)

    if bad.len > 0:
      return bad
    let questions = received()
    for i, each in ports:
      let asks = questions.countIt(
        it.what == RemoteUse and it.consumer == consumer and it.port == each
      )
      expect asks == 1,
        "opening it asked " & $asks & " times for the " & RemoteUse & " of its " &
          ["Control", "invocation"][i] & " address, port " & $each &
          "; all questions, in order: " &
          questions.mapIt(it.what & " of " & it.consumer & ", port " & $it.port).join(
            "; "
          )
    if lost == laReleased:
      o.leave()
      expect o.call().alive, "the session ended with the binding"
    bad.add w.decide(
      rule(vError, RemoteUse, consumer, port = port), allow(RemoteUse, consumer)
    )
    let undecided = o.call().code
    expect undecided == Opt.some(ecNotAuthorised),
      "without a decision for one address a call gave " & $undecided
    let kept = w.p.src.srcRouteForTests(consumer, route)
    expect kept == "ready", "without that decision the route is " & kept
    bad.add w.decide(allow(RemoteUse, consumer))
    expect o.call().alive, "the session carries no call after the next decision"
    bad.add w.refused(o, route, port)
    o.letGo()
    if lost != laReleased:
      o.leave()
    bad

  proc returnedCase*(w: var OpenWorld, o: Opener, continued: bool): seq[string] =
    ## [SPEC RUNTIME §9.3.8, §9.3.16; G1379] The session of a route that a
    ## binding to `w.second` returned last, `continued` by that renewal or not,
    ## depends on that Control address, and no longer on `w.control`'s.
    let consumer = o.consumer
    let route = "route-scripted-" & $(w.cases + 1)
    var bad = w.openMoved(o, route)
    template expect(cond: bool, what: string) =
      if not cond:
        bad.add(what)

    if bad.len > 0:
      return bad
    o.leave()
    w.second.movedPort.store(
      if continued:
        int(w.first.port)
      else:
        0
    )
    if o.connect(w.second.port) != Opt.some(ecOk):
      return @["the second control connection was refused"]
    let renewed = o.control(
      "renew_route",
      encode(
        LogosNSRuntimeControlRenewRouteRequest(
          request_key: "renew-" & route, route: route
        )
      ).tryGet,
    )
    expect renewed == Opt.some(ecOk), "the renewal gave " & $renewed
    bad.add w.decide(
      rule(vDeny, RemoteUse, consumer, port = w.control.port),
      allow(RemoteUse, consumer),
    )
    expect o.call().alive, "the session depends on the first Control address still"
    bad.add w.refused(o, route, w.second.port)
    o.letGo()
    o.leave()
    bad
