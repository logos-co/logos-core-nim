## The consumer stand-in against this Runtime (SDK-2a, I181;
## `tier5-plans/stepSDK-2a-plan.md` §8.2; Fable's conditions in
## `tier5-plans/fable-checks/stepSDK-2a-plan.md` §10-§11) [IMPL]. The stand-in
## (`logos_sdk_common/testing/standin`) copies the Runtime's choices (its plan §3).
## If one is wrong, a module's suite passes there and fails here (SDK plan §13
## R9), so these cases hold it to them in core's own CI, the side that can
## drift.
##
## - **The copied bounds** (row 9): the stage's 1024 deliveries, 16 MiB and
##   256 Runtime Control events against `effective(EngineLimits())`.
## - **Parity.** `watch` (`logos_sdk/testing/fixtures/watch_impl.nim`, a
##   plain-kit consumer) against the meter, twice: on the stand-in's stage
##   under `Order.runtime`, in a child, with both libraries loaded by path; and
##   on this process's Runtime, with `watch` realized `direct_dynamic` from the
##   same source, the meter static, and a client module reaching `watch`
##   through a route. **One table** (`Expected`) holds each case's
##   observations, from the stand-in plan's §3 rows, and each side is asserted
##   against it, never against the other. Each wait is for the expected count
##   with a deadline, followed by a quiet period, so a count that keeps moving
##   is seen.
## - **A row with two results.** A consumer's stop: the Runtime dispatches the
##   end report before destroy but does not wait for it to begin, and a release
##   in destroy suppresses one not begun (INTERFACE l.1461), so either result
##   is the Runtime's. The stand-in gives the first under `runtime` and the
##   second under `endLast`; the Runtime's side may give either.
## - **A revoked route** is the stage's `endRoute` with NOT_AUTHORISED on the
##   stand-in's side, and on the Runtime's a renewal its policy denies, which
##   revokes the route (DECISIONS G260).
## - **Not covered:** the stand-in's other orders (but `endLast` at the stop),
##   its forced windows and its witness. The Runtime shows none of them.
## - **After the lift (L-2)** these cases run against the pinned SDK. A
##   deliberate change of a copied choice is then two steps: the stand-in
##   first, as an option, then core with the new pin.
##
## POSIX only, as the stand-in is.

when defined(posix):
  import std/[atomics, monotimes, os, strutils, tables, times, typedthreads]
  import unittest2
  import logos_sdk_common/testing/repopaths
  import results
  import ../src/logos_core/runtime/engine
  import ../src/logos_core/runtime/plumbing
  import logos_sdk_common/abi/types
  import logos_sdk_common/cbor
  import logos_sdk_common/commitment
  import logos_sdk_common/crypto/blake3
  import logos_sdk_common/pins
  import logos_sdk_common/iface/[accept, outcome, provider, surface]
  import logos_sdk_common/codegen/common_types
  import logos_sdk_common/testing/[kitruntime, standin], logos_sdk/testing/kitbuild
  import logos_sdk/testing/fixtures/meter_impl
  import ../src/logos_core/testing/slowdown
  import
    logos_sdk/testing/generated/
      [meter_module_calls, meter_module_types, watch_module_types]

  const
    meterVar = "LCN_SR_METER"
    watchVar = "LCN_SR_WATCH"
    stateVar = "LCN_SR_STATE"
    Quiet = 200 ## ms: how long a settled count must stay as it is
    Bound = 20_000 * Slow ## ms: a wait for what the table says comes
    Timeout = 2_000 * Slow
      ## ms: the timeout case's call. It must reach the meter before its
      ## deadline, and a thread's first call through a route builds the
      ## route's contract: on CI's MSan runner (run 50066781820) the
      ## stand-in's call took more than 300 ms to get there, and timed out
      ## before the meter saw it.

  # One table, two drivers -------------------------------------------------------------

  type Driver = object
    ## One side: `watch`'s `probe`, its stop, the meter's stop, and the two
    ## state directories.
    probe: proc(r: WatchProbeRequest): WatchProbeResponse {.closure.}
    stopWatch, stopMeter: proc() {.closure.}
    revoke: proc() {.closure.} ## revokes `watch`'s route to the meter
    meterDir, watchDir: string

  proc p(
      d: Driver, op: uint32, route = 0'u32, slot = 0'u32, channel = 0'u32, value = 0'u64
  ): WatchProbeResponse =
    d.probe(
      WatchProbeRequest(
        op: op, route: route, slot: slot, channel: channel, value: value
      )
    )

  proc field(note, name: string): string =
    ## One part of `watch`'s counts (op 13's note): `done`, `heard`,
    ## `holding`, `ends` or `subends`.
    for part in note.split(" | "):
      if part == name or part.startsWith(name & " "):
        return part[name.len .. ^1].strip
    "?"

  proc counted(d: Driver, name, want: string): string =
    ## Counts' part `name` once it reads `want`, then after the quiet period:
    ## what it reads then (or at the deadline).
    let until = getMonoTime() + initDuration(milliseconds = Bound)
    while getMonoTime() < until:
      if d.p(13).note.field(name) == want:
        sleep(Quiet)
        break
      sleep(1)
    d.p(13).note.field(name)

  proc settled(d: Driver, slot: uint64): WatchProbeResponse =
    ## Slot `slot` once its completion ran (op 14 answers 255 before).
    let until = getMonoTime() + initDuration(milliseconds = Bound)
    while getMonoTime() < until:
      result = d.p(14, slot = uint32(slot))
      if result.code != 255:
        return
      sleep(1)

  proc seen(cond: proc(): bool {.closure.}): bool =
    let until = getMonoTime() + initDuration(milliseconds = Bound)
    while getMonoTime() < until:
      if cond():
        return true
      sleep(1)

  proc lines(path: string): int =
    try:
      readFile(path).countLines - 1
    except IOError:
      0

  proc holds(d: Driver): bool =
    ## The meter's channel 22, 23 or 27 holds a call.
    seen(
      proc(): bool =
        lines(d.meterDir / "held") >= 1
    )

  proc letGo(d: Driver) =
    ## Lets the meter's held channels answer.
    writeFile(d.meterDir / "open", "")

  # The cases: each returns what it saw, in the table's words.

  proc caseRead(d: Driver): seq[string] =
    # [rows 1, 2] a synchronous read and a prepared one
    let r = d.p(2, channel = 4)
    result.add "read " & $r.code & " " & $r.value
    let a = d.p(3, channel = 5)
    result.add "prepare " & $a.code
    let c = d.settled(a.value)
    result.add "prepared " & $c.code & " " & $c.value
    result.add "done " & d.counted("done", "0:1")

  proc caseTimeout(d: Driver): seq[string] =
    # [row 3] TIMEOUT without waiting for the provider, the invocation
    # cancelled; the late answer, once the case lets channel 23 go, dropped.
    # `held` first, so a call that missed its deadline says so.
    let a = d.p(3, channel = 23, value = uint64(Timeout))
    result.add "held " & $d.holds()
    result.add "timeout " & $d.settled(a.value).code
    result.add "cancel seen " &
      $seen(
        proc(): bool =
          fileExists(d.meterDir / "cancelled")
      )
    d.letGo()
    sleep(Quiet)
    result.add "after " & $d.p(14, slot = uint32(a.value)).code
    result.add "done " & d.counted("done", "6:1")

  proc caseRelease(d: Driver): seq[string] =
    # [row 4] a submitted call released while the meter holds it: CANCELLED,
    # and the release returns once the completion ran
    let a = d.p(3, channel = 22)
    result.add "held " & $d.holds()
    result.add "release " & $d.p(5, slot = uint32(a.value)).code
    result.add "released " & $d.p(14, slot = uint32(a.value)).code
    d.letGo()
    result.add "done " & d.counted("done", "9:1")

  proc caseCancelFirst(d: Driver): seq[string] =
    # [row 3] a cancel before `submit`: CANCELLED at submit, never dispatched
    # (channel 20 counts the meter's reads, its own included)
    let before = d.p(2, channel = 20).value
    let a = d.p(16, channel = 4)
    result.add "early " & $d.settled(a.value).code
    result.add "dispatched " & $(d.p(2, channel = 20).value - before - 1)
    result.add "done " & d.counted("done", "9:1")

  proc casePublication(d: Driver): seq[string] =
    # [row 5] one publication heard; none after the unsubscription
    let sub = d.p(6)
    result.add "subscribe " & $sub.code
    result.add "publish " & $d.p(2, channel = 15).code
    result.add "heard " & d.counted("heard", "1")
    result.add "unsubscribe " & $d.p(7, slot = uint32(sub.value)).code
    result.add "publish " & $d.p(2, channel = 15).code
    sleep(Quiet)
    result.add "heard after " & d.p(13).note.field("heard")

  proc caseClosure(d: Driver): seq[string] =
    # [row 7] close_route while a call is admitted: the invocation is marked
    # cancelled and the meter's channel 22 then answers, value 1, which is no
    # CANCELLED, so the call completes as it is (not TRANSPORT_ERROR); the
    # end report NOT_READY
    let a = d.p(3, channel = 22)
    result.add "held " & $d.holds()
    result.add "close " & $d.p(10).code
    let c = d.settled(a.value)
    result.add "completed " & $c.code & " " & $c.value
    result.add "ends " & d.counted("ends", "8:1")
    d.letGo()

  proc caseClosureCancelled(d: Driver): seq[string] =
    # [row 7] close_route while a call is admitted, and the meter's channel 27
    # answers CANCELLED once it sees its invocation cancelled: an answer to
    # the closure's own cancellation completes TRANSPORT_ERROR (RUNTIME
    # l.1271); the end report NOT_READY
    let a = d.p(3, channel = 27)
    result.add "held " & $d.holds()
    result.add "close " & $d.p(10).code
    result.add "completed " & $d.settled(a.value).code
    result.add "ends " & d.counted("ends", "8:1")
    d.letGo()

  proc caseRevoked(d: Driver): seq[string] =
    # [row 7] a revoked route: the admitted call ends TRANSPORT_ERROR at once,
    # while the meter's channel 23 still holds it, its invocation marked
    # cancelled; the meter's answer, once the case lets it go, dropped; the
    # end report NOT_AUTHORISED
    let a = d.p(3, channel = 23)
    result.add "held " & $d.holds()
    d.revoke()
    result.add "completed " & $d.settled(a.value).code
    result.add "cancel seen " &
      $seen(
        proc(): bool =
          fileExists(d.meterDir / "cancelled")
      )
    result.add "ends " & d.counted("ends", "4:1")
    d.letGo()
    sleep(Quiet)
    result.add "after " & $d.p(14, slot = uint32(a.value)).code
    result.add "done " & d.counted("done", "5:1")

  proc caseStop(d: Driver): seq[string] =
    # [row 13] a consumer's stop: its end report NOT_READY before destroy, or
    # none when destroy's release suppressed it (l.1461); no subscription-end
    # report; `watch` writes its counts as destroy ends
    let sub = d.p(6)
    result.add "subscribe " & $sub.code
    d.stopWatch()
    var after = ""
    try:
      after = readFile(d.watchDir / "watch.counts").splitLines()[0]
    except IOError:
      discard
    result.add "ends " & after.field("ends")
    result.add "subends " & after.field("subends")
    result.add "heard " & after.field("heard")

  proc caseProviderStop(d: Driver): seq[string] =
    # [row 13] a provider's stop: its routes end NOT_READY first; a read then
    # is refused NOT_READY. A route request then, with no provider ready, is
    # refused NOT_READY, not answered with no routes [SPEC RUNTIME l.3063;
    # Fable's conform-route-refusal decision S1].
    d.stopMeter()
    result.add "ends " & d.counted("ends", "8:1")
    result.add "read " & $d.p(2, channel = 4).code
    result.add "reopen " & $d.p(1).code

  let
    Cases = {
      "read": caseRead,
      "timeout": caseTimeout,
      "release": caseRelease,
      "cancel first": caseCancelFirst,
      "publication": casePublication,
      "closure": caseClosure,
      "closure cancelled": caseClosureCancelled,
      "revoked": caseRevoked,
      "stop": caseStop,
      "provider stop": caseProviderStop,
    }
    Expected = {
      # Each case's results: the Runtime gives one of them; the stand-in, under
      # the i-th of `ordersOf`, the i-th.
      "read": @[@["read 0 40", "prepare 0", "prepared 0 50", "done 0:1"]],
      "timeout":
        @[@["held true", "timeout 6", "cancel seen true", "after 6", "done 6:1"]],
      "release": @[@["held true", "release 0", "released 9", "done 9:1"]],
      "cancel first": @[@["early 9", "dispatched 0", "done 9:1"]],
      "publication": @[
        @[
          "subscribe 0", "publish 0", "heard 1", "unsubscribe 0", "publish 0",
          "heard after 1",
        ]
      ],
      "closure": @[@["held true", "close 0", "completed 0 1", "ends 8:1"]],
      "closure cancelled": @[@["held true", "close 0", "completed 5", "ends 8:1"]],
      "revoked": @[
        @[
          "held true", "completed 5", "cancel seen true", "ends 4:1", "after 5",
          "done 5:1",
        ]
      ],
      "stop": @[
        @["subscribe 0", "ends 8:1", "subends ", "heard 0"],
        @["subscribe 0", "ends ", "subends ", "heard 0"],
      ],
      "provider stop": @[@["ends 8:1", "read 8", "reopen 8"]],
    }.toTable

  proc ordersOf(name: string): seq[Order] =
    ## The stand-in's orders for case `name`: `runtime`, and for the stop
    ## `endLast` too, whose release in destroy suppresses the end report.
    if name == "stop":
      @[Order.runtime, Order.endLast]
    else:
      @[Order.runtime]

  proc hex(b: openArray[byte]): string =
    for x in b:
      result.add toHex(x, 2)

  proc watchCmd(root: openArray[byte], schema: seq[byte]): string =
    ## `watch.cmd`: the meter's root and construction input; its routes open
    ## at init.
    hex(root) & "\n" & hex(schema) & "\n\n"

  # The stand-in's side: a child per case ------------------------------------------------

  proc failed(code: ErrorCode): WatchProbeResponse =
    ## A probe the stage's call refused: 1000 + its code.
    WatchProbeResponse(code: 1000'u32 + uint32(ord(code)))

  proc onStage(
      name: string, order: Order, body: proc(d: Driver): seq[string]
  ): seq[string] =
    let s = newStage(order, caseMs = 60_000 * Slow) # past the waits (`Bound`)
    let mdir = getEnv(stateVar) / (name & "-" & $order & "-m")
    let wdir = getEnv(stateVar) / (name & "-" & $order & "-w")
    for dir in [mdir, wdir]:
      createDir(dir)
      setFilePermissions(dir, {fpUserRead, fpUserWrite, fpUserExec})
    let m = s.provider(load(getEnv(meterVar), "meter_module"), stateDir = mdir)
    let (root, schema) = s.contract(m)
    writeFile(wdir / "watch.cmd", watchCmd(root, schema))
    let w = s.consumer(load(getEnv(watchVar), "watch_module"), stateDir = wdir)
    s.start()
    let d = Driver(
      probe: proc(r: WatchProbeRequest): WatchProbeResponse =
        let o = s.call(w, "probe", encode(r).get)
        if o.status.isErr:
          failed(o.status.error.code)
        else:
          WatchProbeResponse.decode(o.response).get,
      stopWatch: proc() =
        s.stopConsumer(w),
      stopMeter: proc() =
        s.stopProvider(m),
      revoke: proc() =
        s.endRoute(s.routeIds(w)[0], ecNotAuthorised),
      meterDir: mdir,
      watchDir: wdir,
    )
    result = body(d)
    s.stop()

  for (name, run) in Cases:
    standinCase "parity " & name:
      let saw = onStage(name.replace(' ', '-'), order, run)
      let k = ordersOf(name).find(order)
      need(
        k >= 0 and saw == Expected[name][k],
        "the stand-in under " & $order & " saw " & $saw,
      )

  if caseName().len > 0:
    failCase("no case is named " & caseName())

  # The Runtime's side, in this process ----------------------------------------------------

  let
    repo = repoRoot(1)
    work = scratchBase(repo / "build") / "standin-runtime" / kitVariant
  removeDir(work)
  createDir(work)

  include ./support/routefixture

  let
    meterPath = buildKitLibrary("meter_impl.nim", "srmeter", exports = "meter_module")
    watchPath = buildKitLibrary("watch_impl.nim", "srwatch", exports = "watch_module")
    watchDigest = block:
      var h: Blake3Hasher
      h.init()
      let bytes = readFile(watchPath)
      h.update(bytes.toOpenArrayByte(0, bytes.high))
      h.finish()
    watchSet = block:
      # From the documents compiled into watch's generated types: a path into
      # the SDK's tree would read across packages.
      let (primary, interfaces, supporting) = watchDocuments()
      acceptContractSet(primary, interfaces, supporting).tryGet
    watchRoot = watchSet.primary.root
    watchSchema = encodeCbor(schemaResponse(watchSet, watchRoot).tryGet)
    stateBase = work / "stage"
  createDir(stateBase)

  proc watchRecord(): ModuleRecord =
    ModuleRecord(
      module: "watch_module",
      strategy: stDirectDynamic,
      artifact: ArtifactRecord(
        id: "srwatch", localPath: watchPath, hash: watchDigest, hashSuite: HashSuiteId
      ),
      primaryContract: Opt.some(watchRoot),
      stateAssignment: Opt.some("w"),
    )

  proc onRuntime(body: proc(d: Driver): seq[string]): seq[string] =
    # [G260] A renewal the policy denies revokes the route: the revoked case's
    # way in.
    var cfg =
      config(denying(deny(action = Opt.some(aaRoute), operation = "renew_route")))
    cfg.stateRoot = Opt.some(cfg.workDir / "state")
    let mdir = cfg.workDir / "state" / "m"
    let wdir = cfg.workDir / "state" / "w"
    for dir in [mdir, wdir]:
      createDir(dir)
      setFilePermissions(dir, {fpUserRead, fpUserWrite, fpUserExec})
    writeFile(wdir / "watch.cmd", watchCmd(meterRoot, meterSchema))
    let e = fixtureEngine(cfg)
    var m = meter()
    m.stateAssignment = Opt.some("m")
    discard e.started(m, "m")
    discard e.started(watchRecord(), "w")
    let (_, rc) = e.startClient("c")
    let made = rc.establish("kw", watchRoot)
    check made.code == ecOk
    var hw = LogosRouteHandle()
    if made.code == ecOk:
      let (code, h) =
        rc.materialize(made.routesOf.routes[0].route, watchRoot, watchSchema)
      check code == ecOk
      hw = h
    proc probe(r: WatchProbeRequest): WatchProbeResponse =
      let res = hw.raw("probe", encode(r).tryGet)
      if res.code != ecOk:
        WatchProbeResponse(code: 1000'u32 + uint32(ord(res.code)), note: res.message)
      else:
        WatchProbeResponse.decode(res.response).tryGet

    proc stopWatch() =
      check e.stop("w").tryGet.state == msUnloaded

    proc stopMeter() =
      check e.stop("m").tryGet.state == msUnloaded

    proc revoke() =
      # `watch` renews its route; the policy denies it (NOT_AUTHORISED)
      check probe(WatchProbeRequest(op: 11)).code == uint32(ord(ecNotAuthorised))

    let d = Driver(
      probe: probe,
      stopWatch: stopWatch,
      stopMeter: stopMeter,
      revoke: revoke,
      meterDir: mdir,
      watchDir: wdir,
    )
    result = body(d)
    if hw.vtable != nil:
      hw.release()
    e.finish()

  let env = {meterVar: meterPath, watchVar: watchPath, stateVar: stateBase}

  suite "standin-runtime: the consumer stand-in holds to this Runtime's choices (SDK-2a §8.2; SDK plan §13 R9) [IMPL]":
    teardown:
      leftover()

    test "the copied bounds (stand-in plan §3 row 9): 1024 deliveries, 16 MiB, 256 Runtime Control events":
      let e = effective(EngineLimits())
      let s = runtimeLimits()
      check s.eventQueue == e.eventQueue
      check s.eventQueueBytes == e.eventQueueBytes
      check s.rcQueue == e.rcQueue

    for (name, run) in Cases:
      test "parity, " & name &
        ": the stand-in and the Runtime each see one of the table's results":
        var orders: set[Order]
        for o in ordersOf(name):
          orders.incl o
        for (o, c) in runOrders("parity " & name, orders, env, 180_000 * Slow):
          checkpoint("the stand-in under " & $o & ": " & c.describe)
          check c.passed
        let saw = onRuntime(run)
        checkpoint("the Runtime saw " & $saw)
        check saw in Expected[name]

  removeDir(stateBase)
else:
  import unittest2

  suite "standin-runtime: the consumer stand-in against this Runtime (SDK-2a §8.2) [IMPL]":
    test "[IMPL] the consumer stand-in is POSIX only":
      skip()
