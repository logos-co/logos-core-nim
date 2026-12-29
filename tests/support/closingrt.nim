## A Runtime that closes while its inbound Runtime Control still has peers' messages to
## handle [IMPL-DECISION G799]. Through the Host Embedding API, for both forms of the
## remote side: processes (`test_host`) and in-process (`test_remote_inproc`).

when defined(posix):
  import std/[atomics, monotimes, os, times]
  from chronos import waitFor
  import results
  import logos_sdk_common/abi/[host, types]
  import logos_sdk_common/contracts/rc_types
  import logos_sdk_common/iface/surface
  import ../../src/logos_core/remote/[carrier, carrier_types]
  import ../../src/logos_core/runtime/[host, remoterc, remotesup]
  import ../../src/logos_core/testing/tls_fixtures
  import ../../src/logos_core/transport/hello

  const
    Peers = 8
    HandlingMs = 2_000
    BacklogMs* = Peers * HandlingMs
      ## what handling every peer's message would take: a closing drops them, and
      ## takes no longer than the one in hand

  type Closing* = object
    waiting*: int ## the peers' messages when the closing began, none of them handled
    codes*: seq[ErrorCode] ## of each `wait_for_shutdown`, then of `destroy`
    early*: int ## the waits that returned while the remote side was still stopping
    tookMs*: int64 ## until the last wait returned, or `destroy` without one
    unanswered*: int ## those that asked the remote side while it stopped, in vain
    late*: seq[string] ## what asked the stopped remote side, with its answers

  proc greet(port: uint16, me, server: Party): seq[TlsStream] =
    ## `Peers` connections of `me`, each with a Hello for a contract that nobody
    ## has: the session thread itself answers it.
    for _ in 0 ..< Peers:
      result.add(
        waitFor(
          connect(
            TlsTcpAddress(host: "127.0.0.1", port: port),
            clientContext(me),
            pinnedCheck([server]),
            keySigner(me.key, tlsClient),
            fastConfig(),
          )
        ).tryGet
      )
    let token =
      LogosNSRuntimeModuleInstanceAddress(
        runtime_instance_id: me.id, module_instance_id: "m1"
      ).encode.tryGet
    var nobodys: Digest
    let hello = helloRequest("logos_runtime_control", token, nobodys).tryGet
    for s in result:
      waitFor(s.writeFrame(hello)).tryGet

  type Waiter = object
    rt: ptr LogosRuntimeHandle
    code: ErrorCode
    early: bool

  func ec(r: LogosResult): ErrorCode =
    errorCode(int64(r.code)).get

  proc waitMain(w: ptr Waiter) {.thread.} =
    w.code = runtimeWaitForShutdown(w.rt).ec
    w.early = remoteStoppingForTests(w.rt)

  type Asker = object
    sup: RemoteSupervisor
    key: byte
    done: Atomic[bool]

  proc askMain(a: ptr Asker) {.thread.} =
    ## Asks for a listener at an address that is not this machine's, over and over,
    ## until the remote side closes.
    while true:
      let r = a.sup.startListener(@[a.key], "192.0.2.1", 1)
      if r.isErr and r.error.code == ecNotReady:
        break
      sleep(1)
    a.done.store(true)

  proc closeBusy*(
      rt: ptr LogosRuntimeHandle, port: uint16, me, server: Party, waits: int
  ): Closing =
    ## Requests the shutdown of `rt`, waits for it on `waits` threads at once and
    ## destroys it, while the Hellos of `Peers` connections wait to be judged and
    ## four threads ask the remote side. With no wait nobody asks, and `destroy` is
    ## repeated until its answer is not NOT_READY.
    let sup = remoteSupervisorOf(rt)
    holdSessionForTests(true)
    let before = framesInForTests()
    let peers = greet(port, me, server)
    var until = getMonoTime() + initDuration(seconds = 30)
    while framesInForTests() - before < Peers and getMonoTime() < until:
      sleep(1)
    result.waiting = framesInForTests() - before
    setSessionDelayForTests(HandlingMs)
    holdSessionForTests(false)
    let begun = getMonoTime()
    until = begun + initDuration(seconds = 60)
    result.codes.add(runtimeRequestShutdown(rt).ec)
    if waits > 0:
      var
        waiters = newSeq[Waiter](waits)
        threads = newSeq[Thread[ptr Waiter]](waits)
        askers: array[4, Asker]
        asking: array[4, Thread[ptr Asker]]
      for i in 0 ..< askers.len:
        askers[i].sup = sup
        askers[i].key = byte(i)
        createThread(asking[i], askMain, addr askers[i])
      for i in 0 ..< waits:
        waiters[i].rt = rt
        createThread(threads[i], waitMain, addr waiters[i])
      joinThreads(threads)
      result.tookMs = (getMonoTime() - begun).inMilliseconds
      for w in waiters:
        result.codes.add(w.code)
        result.early += ord(w.early)
      for a in askers.mitems:
        while not a.done.load and getMonoTime() < until:
          sleep(1)
        result.unanswered += ord(not a.done.load)
      if result.unanswered > 0: # they still use what `destroy` would free
        return
      joinThreads(asking)
      # The engine still has the supervisor as its driver: whoever comes is
      # refused at once, or not heard.
      sup.post(1, [toMessage(LcnRchCloseConn(id: 1))])
      let listener = sup.startListener(@[1'u8], "127.0.0.1", 0)
      result.late.add(
        "listener: " & (if listener.isOk: "ok" else: listener.error.message)
      )
      let target = sup.acquireTarget(me.id)
      result.late.add("target: " & (if target.isOk: "ok" else: target.error.message))
      let facade = sup.startFacadeProc("provider", me.id)
      result.late.add("facade: " & (if facade.isOk: "ok" else: facade.error.message))
      result.codes.add(runtimeDestroy(rt).ec)
    else:
      while true:
        let code = runtimeDestroy(rt).ec
        if code != ecNotReady or getMonoTime() >= until:
          result.codes.add(code)
          break
        sleep(1)
      result.tookMs = (getMonoTime() - begun).inMilliseconds
    setSessionDelayForTests(0)
    for s in peers:
      waitFor s.close()
    freeContexts()

  type Overtaken* = object
    start*, wait*, destroy*: ErrorCode
    text*: string ## what `start` said
    left*: int ## the remote sides that still ran when `destroy` freed the engine

  var
    gapAt: Atomic[StartGap]
    gapWhole: Atomic[bool]
    gapWait: Atomic[int] ## the code of the hook's `wait_for_shutdown`; -1: none yet

  proc overtake(
      rt: ptr LogosRuntimeHandle, at: StartGap
  ) {.nimcall, gcsafe, raises: [].} =
    if at == gapAt.load:
      discard runtimeRequestShutdown(rt)
      if gapWhole.load:
        gapWait.store(int(runtimeWaitForShutdown(rt).ec))

  proc startOvertaken*(
      rt: ptr LogosRuntimeHandle, at: StartGap, whole: bool
  ): Overtaken =
    ## Starts `rt`, whose shutdown is requested when `start` is at `at`; `whole`: the
    ## shutdown also ends there. Then destroys it.
    let before = engineFreedBeforeRemoteForTests()
    gapAt.store(at)
    gapWhole.store(whole)
    gapWait.store(-1)
    rt.setStartGapForTests(overtake)
    let r = runtimeStart(rt)
    result.start = r.ec
    result.text =
      if r.message == nil:
        ""
      else:
        $r.message
    result.wait = runtimeWaitForShutdown(rt).ec
    if whole and gapWait.load != int(ecOk):
      result.wait = ErrorCode(max(gapWait.load, 1))
    result.destroy = runtimeDestroy(rt).ec
    result.left = engineFreedBeforeRemoteForTests() - before
