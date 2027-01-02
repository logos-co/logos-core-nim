## The Module Host program (`src/logos_module_host.nim`, `src/logos_core/host/`;
## Tier 4b step 4b-3, DECISIONS G264, G266; plan §2.2, §4.3) against a test
## owner of its carrier (`support/hostowner.nim`), with no engine: startup,
## lane 0 (init, apply, release), the ends of the carrier, and the spawn
## (`hostsup.spawnProcess`, through a stand-in program), and the parent the
## spawn names (`--parent=<pid>`, G264 amended 2026-11-21; Tier 5 step 5-7a-1).
## And the supervisor's side of a lane-1 Runtime Control call, through a fake
## binding (`hostsup.rcCallReply`; INTERFACE §5.2 l.3860-3864, DECISIONS I135),
## and of a prepared call's submit, cancel and release (INTERFACE l.2038-2045).
##
## The module is `tests/kit/probe_impl.nim`, a consumer-only library that reads
## what to do from its state directory and writes what it saw there. The host
## is built without test hooks (plan R20), under this suite's memory manager
## and sanitizer.

when defined(posix) or defined(windows):
  import std/[algorithm, atomics, monotimes, os, sequtils, strutils, times]
  from std/unicode import validateUtf8
  when defined(posix):
    import std/posix
  elif defined(windows):
    import std/osproc
  import unittest2
  import logos_sdk_common/testing/repopaths
  import ./kit/notes
  import results
  import logos_sdk_common/abi/types
  import logos_sdk_common/iface/outcome
  import logos_sdk_common/base/parentwatch
  import ../src/logos_core/runtime/[carrier, hostio, hostsup]
  import ../src/logos_core/transport/io/endpoint
  when defined(posix):
    from ../src/logos_core/transport/io/sock import
      connectResult, fdClose, socketPair, sockAccept, sockBind, sockConnect, sockListen,
      unixSocket, wouldBlock
  elif defined(windows):
    from ../src/logos_core/transport/io/sock import
      EINPROGRESS, connectResult, fdClose, sockConnect, unixSocket, winCloseHandle,
      winCreateEvent, winDeleteFile, winMkdirProtected, winSetInherit, winWaitProcess,
      wouldBlock
    import ../src/logos_core/runtime/hostlock
    from ../src/logos_core/transport/io/winhandoff import createCarrierPair
  from ../src/logos_core/host/state import
    ExitCarrierLost, ExitNotStartedByLoader, ExitProtocolRefused
  import
    ../src/logos_core/testing/[childbuild, modulehostbuild, shortdir],
    ./support/hostowner
  import ./support/[roomytransport, trnowner]

  let
    work =
      scratchBase(repoRoot(1) / "build") / hostFormDir("module-host-suite") / kitVariant
    host = moduleHostProgram()
    probe = buildKitLibrary("probe_impl.nim", "probe")
    meter = buildKitLibrary("meter_impl.nim", "mhmeter")
    shortBase = makeShortBase("lcnmh", "/e999/12345678/logos_meter_module.sock")
  removeDir(work)
  createDir(work)

  var dirs = 0

  proc stateDir(commands: varargs[string]): string =
    ## A fresh state directory whose `probe.cmd` holds `commands`.
    inc dirs
    result = work / ("s" & $dirs)
    createDir(result)
    writeFile(result / "probe.cmd", commands.join("\n") & "\n")

  proc lines(dir, file: string): seq[string] =
    notesOf(dir, file)

  proc initMsg(
      dir: string, module = "probe_module", path = probe, live = false
  ): LcnCarrierMessage =
    var m = LcnCarrierInit(
      id: 1,
      module: module,
      artifact_path: path,
      artifact_hash: newSeq[byte](32), # [G1115] the host passes it on, no more
      live: live,
      max_payload_depth: 1024,
    )
    if dir.len > 0:
      m.state_dir = Opt.some(dir)
    toMessage(m)

  template kindOf(m: Opt[LcnCarrierMessage]): untyped =
    (if m.isSome: $m.get.kind else: "none")

  proc initialized(r: var HostRun, dir: string, live = false): bool =
    check r.send(initMsg(dir, live = live))
    let m = r.next()
    check m.kindOf == $LcnCarrierMessageKind.lcn_Carrier_initialized
    m.isSome and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_initialized

  proc initFailure(r: var HostRun, m: LcnCarrierMessage): LcnCarrierInitFailed =
    check r.send(m)
    let got = r.next()
    check got.kindOf == $LcnCarrierMessageKind.lcn_Carrier_init_failed
    if got.isSome and got.get.kind == LcnCarrierMessageKind.lcn_Carrier_init_failed:
      result = got.get.arm_lcn_Carrier_init_failed

  proc released(r: var HostRun): bool =
    check r.send(toMessage(LcnCarrierRelease(id: 9)))
    let m = r.next()
    check m.kindOf == $LcnCarrierMessageKind.lcn_Carrier_released
    check r.waitExit()
    m.isSome and r.exitedWith == 0

  proc shellStatus(command: string): int =
    ## The exit status of `sh -c command`.
    when defined(ios):
      # Nim 2.2.14's `execShellCmd` calls C's `system`, which the iOS SDK marks
      # unavailable; this suite does not run on a phone (tests/mobile.list).
      raiseAssert "no shell on iOS: " & command
    else:
      let st = execShellCmd(command)
      st

  type Noting = object
    dir: cstring
    thread: int
    go: ptr Atomic[bool]

  proc noting(n: Noting) {.thread.} =
    # Keep it relaxed: TSan takes a lock of its own for any other atomic read, and readers
    # pass a waiting writer there. With 24 threads on four processors the store below had
    # not returned after 20 s; with relaxed reads it took no measurable time, also with 64.
    while not n.go[].load(moRelaxed):
      cpuRelax()
    addNote($n.dir, "many", "line " & $n.thread)

  suite "host.module: the lines that a test's module writes down (tests/kit/notes.nim)":
    test "[IMPL] lines of 64 threads at once are all there, in each of 30 rounds":
      var short: seq[string]
      for round in 1 .. 30:
        let dir = stateDir()
        var
          go: Atomic[bool]
          threads: array[64, Thread[Noting]]
        for i in 0 .. threads.high:
          createThread(
            threads[i], noting, Noting(dir: cstring(dir), thread: i, go: addr go)
          )
        go.store(true)
        joinThreads(threads)
        let want = (0 .. threads.high).toSeq.mapIt("line " & $it)
        if dir.notesOf("many").sorted != want.sorted:
          short.add($round & ": " & $dir.notesOf("many").len)
      check short.len == 0

    test "[IMPL] a line that cannot be written down fails the suite that reads, with its words":
      let dir = stateDir()
      addNote(dir, "events", "one")
      check dir.notesOf("events") == @["one"] and dir.notesOf("inits").len == 0
      createDir(dir / "inits") # no file of that name can be opened
      addNote(dir, "inits", "init")
      var said = ""
      try:
        discard dir.notesOf("events")
      except AssertionDefect as e:
        said = e.msg
      check "could not write down: inits [init]: " in said

  suite "host.module: startup (plan §2.2)":
    test "[IMPL] H-1 started without a carrier on fd 3, or with fd 3 not a socket: exit 2":
      when defined(posix):
        # `$PPID` is this process: `sh` execs the host in its own place.
        let named = quoteShell(host) & " --parent=$PPID"
        check shellStatus("exec 3<&- ; exec " & named & " 2>/dev/null") == 2
        check shellStatus("exec " & named & " 3</dev/null 2>/dev/null") == 2
      elif defined(windows):
        let (_, c1) = execCmdEx(quoteShell(host))
        check c1 == 2
        let (_, c2) = execCmdEx(
          quoteShell(host) & " --parent=" & $getCurrentProcessId() &
            " --parent-handle=1 --carrier=999999"
        )
        check c2 == 2

    test "[IMPL-DECISION G1111] H-23 an open fd 4 or 6 that is not a listening local stream socket, or an open fd 5 that is not a regular file: exit 2 at start; in the C form, `--sandbox` reaches the program, and a program that never calls the sandbox entry under it ends with 70":
      when defined(posix):
        var sv: array[2, cint]
        check socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0
        let file = posix.open("/dev/null", O_RDONLY)
        check file >= 0
        for (listener, lock, system) in [
          (sv[0], InvalidHostLock, cint(-1)),
          (file, InvalidHostLock, cint(-1)),
          (cint(-1), HostLock(sv[0]), cint(-1)),
          (cint(-1), InvalidHostLock, sv[0]),
        ]:
          var r = startHost(host, listener = listener, lock = lock, system = system)
          defer:
            r.stop()
          check r.waitExit() and r.exitedWith == ExitNotStartedByLoader
        for fd in [sv[0], sv[1], file]:
          discard posix.close(fd)
        if hostFormC():
          # [G1111] `lcn_host_start` reports `--sandbox` to the program.
          for (args, want) in [(@["--sandbox"], 1), (newSeq[string](), 0)]:
            let rec = work / ("record-start-" & $want)
            var r = startHost(
              host,
              args = Opt.some(
                @["--parent=" & $getCurrentProcessId(), "--record=" & rec] & args
              ),
            )
            defer:
              r.stop()
            let until =
              getMonoTime() + initDuration(milliseconds = DefaultWaitMs * Slow)
            while lines(work, rec.extractFilename).len == 0 and getMonoTime() < until:
              sleep(5)
            check lines(work, rec.extractFilename) == @["start sandbox=" & $want]
          # [G1111] Under `--sandbox` no member runs unsandboxed: a program that
          # never calls the sandbox entry ends with 70 at `lcn_member_run`.
          var r = startHost(
            host,
            args = Opt.some(
              @["--parent=" & $getCurrentProcessId(), "--sandbox", "--skip-sandbox"]
            ),
          )
          defer:
            r.stop()
          check r.waitExit() and r.exitedWith == ExitCarrierLost

    test "[IMPL-DECISION G264] H-16 started with a carrier but no valid --parent=<pid>: exit 2":
      for args in [
        newSeq[string](),
        @["--parent="],
        @["--parent=12x"],
        @["--parent=0"],
        @["parent=1"],
      ]:
        var r = startHost(host, args = Opt.some(args))
        defer:
          r.stop()
        check r.waitExit() and r.exitedWith == ExitNotStartedByLoader

    test "[IMPL-DECISION G264] H-17 a --parent that is not the host's parent, as when the Runtime ended before the host set its watch and the host was adopted: exit 70":
      # A live pid that is never the host's parent.
      let wrongPid =
        when defined(posix):
          $getppid()
        else:
          "4"
      var r = startHost(host, args = Opt.some(@[ParentFlag & wrongPid]))
      defer:
        r.stop()
      check r.waitExit() and r.exitedWith == ExitCarrierLost

    test "[IMPL-DECISION G264] H-18 parentArg: the first --parent=<pid>, a positive decimal that fits pid_t":
      check parentArg(["--parent=1234"]) == Opt.some(1234)
      check parentArg(["x", "--parent=7", "--parent=8"]) == Opt.some(7)
      check parentArg(["--parent=2147483647"]) == Opt.some(2147483647)
      for bad in [
        "--parent=", "--parent=0", "--parent=-1", "--parent=+1", "--parent= 1",
        "--parent=1 ", "--parent=2147483648", "--parent=99999999999", "--parent=0x10",
      ]:
        check parentArg([bad]).isNone
      check parentArg(newSeq[string]()).isNone
      check parentArg(["--parent", "1"]).isNone

  suite "host.module: the carrier protocol (C1, G1114)":
    proc refusedWith(r: var HostRun): Opt[LcnCarrierHelloRefused] =
      let m = r.next()
      check m.kindOf == $LcnCarrierMessageKind.lcn_Carrier_hello_refused
      if m.isSome and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_hello_refused:
        result = Opt.some(m.get.arm_lcn_Carrier_hello_refused)
      check r.waitExit() and r.exitedWith == ExitProtocolRefused

    test "[IMPL-DECISION G1114] H-19 a hello naming another protocol: hello_refused with both identifiers, exit 3, nothing loaded":
      let dir = stateDir()
      let other = "lcn.carrier/" & repeat('0', 64)
      var r = startHost(host, hello = false)
      defer:
        r.stop()
      check r.send(toMessage(LcnCarrierHello(protocol: other)))
      discard r.send(initMsg(dir)) # it may have ended already
      let got = r.refusedWith()
      if got.isSome:
        check got.get.host == carrierProtocol()
        check got.get.runtime == other
      check lines(dir, "inits").len == 0

    test "[IMPL-DECISION G1114] H-20 init first, as a Runtime from before the rule sends: refused, exit 3, nothing loaded":
      let dir = stateDir()
      var r = startHost(host, hello = false)
      defer:
        r.stop()
      check r.send(initMsg(dir))
      let got = r.refusedWith()
      if got.isSome:
        check got.get.host == carrierProtocol()
        check got.get.runtime == "(none: init)"
      check lines(dir, "inits").len == 0

    test "[IMPL-DECISION G1114] H-21 a first frame that does not decode: refused, exit 3":
      var r = startHost(host, hello = false)
      defer:
        r.stop()
      check r.sendRaw([0'u8, 0, 0, 1, 0xff])
      let got = r.refusedWith()
      if got.isSome:
        check got.get.runtime == "(none: a frame that does not decode)"

    test "[IMPL-DECISION G1114] H-22 a second hello is a carrier violation: exit 70":
      var r = startHost(host)
      defer:
        r.stop()
      check r.send(toMessage(LcnCarrierHello(protocol: carrierProtocol())))
      check r.next().isNone
      check r.waitExit() and r.exitedWith == ExitCarrierLost

  suite "host.module: lane 0 init (LOADER §6)":
    test "[LDR-0040] [LDR-0042] [LDR-0192] [IMPL-DECISION G442] H-2 a consumer-only module: initialized without a call surface; its state directory and only the given environment reach it, with this process's five sanitizer variables beside it":
      putEnv("LCN_PROBE_SECRET", "not for the host")
      let want = deliverySettings()
      let dir = stateDir("env", "env-of " & SanitizerEnv.join(" "))
      var r = startHost(host, env = @["LCN_PROBE_PASSED=1"])
      defer:
        r.stop()
      check r.send(initMsg(dir))
      let m = r.next()
      check m.kindOf == $LcnCarrierMessageKind.lcn_Carrier_initialized
      if m.isSome and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_initialized:
        check m.get.arm_lcn_Carrier_initialized.call_surface.isNone
      check lines(dir, "inits") == @["init"]
      let env = lines(dir, "env")
      check "LCN_PROBE_PASSED" in env
      check "LCN_PROBE_SECRET" notin env
      check env.filterIt(it.startsWith("LCN_")) == @["LCN_PROBE_PASSED"]
      check lines(dir, "envof") == want.mapIt(it[0] & "=" & it[1])
      check r.released()
      check lines(dir, "destroyed") == @["destroyed"]

    test "[LDR-0072] [LDR-0073] H-3 a module whose name does not match, or no library: init_failed in the bind phase, no init":
      let dir = stateDir()
      block:
        var r = startHost(host)
        defer:
          r.stop()
        let f = r.initFailure(initMsg(dir, module = "other_module"))
        check f.code.kind == LcnCarrierInitFailedCodeChoiceKind.Abi_invalid
        check f.phase.kind == LcnCarrierInitFailedPhaseChoiceKind.Bind
        r.closeCarrier()
        check r.waitExit() and r.exitedWith == 0
      block:
        var r = startHost(host)
        defer:
          r.stop()
        let f = r.initFailure(initMsg(dir, path = work / "missing.so"))
        check f.code.kind == LcnCarrierInitFailedCodeChoiceKind.Artifact_unavailable
        check f.phase.kind == LcnCarrierInitFailedPhaseChoiceKind.Bind
      check lines(dir, "inits").len == 0

    test "[LDR-0078] [LDR-0079] H-4 a failed _MODULE_init, or an invalid result: init_failed in the init phase, no destroy":
      # A failure status is forwarded as the cause; with a context, or LOGOS_OK
      # without one, the result is invalid and nothing it wrote is forwarded.
      for (command, cause, message) in [
        ("fail-init", true, true),
        ("fail-init-context", true, false),
        ("ok-null", false, false),
      ]:
        let dir = stateDir(command)
        var r = startHost(host)
        defer:
          r.stop()
        let f = r.initFailure(initMsg(dir))
        check f.code.kind == LcnCarrierInitFailedCodeChoiceKind.Realization_failed
        check f.phase.kind == LcnCarrierInitFailedPhaseChoiceKind.Init
        if cause:
          check f.cause.isSome and f.cause.get.code == uint8(ord(ecModule))
          check f.cause.get.message ==
            (if message: Opt.some("the probe refused to start")
            else: Opt.none(string))
        check lines(dir, "inits") == @["init"]
        check lines(dir, "destroyed").len == 0

  # H-5, H-6 ------------------------------------------------------------------------------

  var endpoints = 0

  proc providerInit(
      path: string, module = "meter_module", system = Opt.none(string)
  ): LcnCarrierMessage =
    ## `init` for the meter library as a provider whose endpoint is `path`; with `system`,
    ## as the marked provider whose system-service endpoint is that path (G492).
    toMessage(
      LcnCarrierInit(
        id: 1,
        module: module,
        artifact_path: meter,
        artifact_hash: newSeq[byte](32),
        live: false,
        max_payload_depth: 1024,
        endpoint: Opt.some(path),
        transport: Opt.some(transportWords(roomyTransport())),
        runtime_id: Opt.some("7f3a2c1e-5b4d-4e6f-8a9b-0c1d2e3f4a5b"),
        system: (if system.isSome: Opt.some(true) else: Opt.none(bool)),
        system_endpoint: system,
      )
    )

  proc newEndpoint(): Endpoint =
    ## An endpoint as the Runtime makes one, under a fresh private base.
    inc endpoints
    let base = shortBase / ("e" & $endpoints)
    when defined(posix):
      doAssert posix.mkdir(cstring(base), 0o700) == 0
    elif defined(windows):
      var errBuf: array[256, char]
      doAssert winMkdirProtected(cstring(base), addr errBuf[0], cint(errBuf.len)) == 0,
        "mkdir protected: " & $cast[cstring](addr errBuf[0])
    createEndpoint(base, "meter_module").tryGet

  proc makePair(ep: Endpoint): array[2, cint] =
    when defined(posix):
      doAssert socketPair(addr result) == 0
    elif defined(windows):
      result = createCarrierPair(ep.dir.path).expect("carrier pair")

  proc removeSocket(path: string) =
    when defined(windows):
      doAssert winDeleteFile(cstring(path)) == 0
    else:
      removeFile(path)

  proc takesConnections(path: string): bool =
    ## Somebody listens at `path`: a connection is made, or waits to be taken.
    let fd = unixSocket()
    doAssert fd >= 0
    defer:
      discard fdClose(fd)
    let r = sockConnect(fd, cstring(path))
    if r == 0 or wouldBlock(r):
      return true
    if -r == EINPROGRESS:
      sleep(50)
      return connectResult(fd) == 0
    false

  proc nextKind(r: var HostRun): string =
    ## The kind of the host's next message (`kindOf` reads its argument twice).
    let m = r.next()
    m.kindOf

  proc kinds(r: var HostRun, until: LcnCarrierMessageKind): seq[LcnCarrierMessageKind] =
    ## The host's messages up to and including the first `until`.
    while true:
      let m = r.next()
      if m.isNone:
        return
      result.add(m.get.kind)
      if m.get.kind == until:
        return

  suite "host.module: a provider's listener (LOADER §5.3, §6, §12; TRANSPORT §8.2)":
    test "[LDR-0081] [LDR-0082] [LDR-0146] [TRN-A001] H-5 the host holds the listener it was given and accepts nothing until _MODULE_init succeeded; then it serves that listener, and after a failed init never":
      type K = LcnCarrierMessageKind
      block served:
        let ep = newEndpoint()
        defer:
          removeDir(ep.dir.base)
        var r = startHost(host, listener = ep.listener)
        defer:
          r.stop()
        discard fdClose(ep.listener) # the host's copy is the only one
        let o = newOwner()
        defer:
          o.stop()
        # A connection made before `init`: its Hello waits in the listener's
        # queue and the host forwards nothing.
        o.connect(1, ep.path, o.issue(), module = "meter_module")
        check r.next(300).isNone
        # `initialized` once it listens on that listener (G267), and that
        # connection's Hello, accepted there. The loop serves fd 4 before
        # `initialized` is sent (`host/main.nim`), so the Hello may come
        # first: it did on macOS CI (1ca4710).
        check r.send(providerInit(ep.path))
        var got: seq[K]
        while K.lcn_Carrier_initialized notin got or K.lcn_Carrier_io_hello notin got:
          let m = r.next()
          if m.isNone:
            break
          got.add(m.get.kind)
        checkpoint "the host's messages: " & $got
        check got.len == 2
        check got.count(K.lcn_Carrier_initialized) == 1
        check got.count(K.lcn_Carrier_io_hello) == 1
        # It serves the path it was given and binds nothing else.
        check toSeq(walkDirRec(ep.dir.path, yieldFilter = {pcFile, pcLinkToFile})) ==
          @[ep.path]
        check r.send(toMessage(LcnCarrierRelease(id: 9)))
        check K.lcn_Carrier_released in r.kinds(K.lcn_Carrier_released)
        check r.waitExit() and r.exitedWith == 0
      block failed:
        let ep = newEndpoint()
        defer:
          removeDir(ep.dir.base)
        var r = startHost(host, listener = ep.listener)
        defer:
          r.stop()
        discard fdClose(ep.listener)
        let o = newOwner()
        defer:
          o.stop()
        o.connect(1, ep.path, o.issue(), module = "meter_module")
        let f = r.initFailure(providerInit(ep.path, module = "other_module"))
        check f.code.kind == LcnCarrierInitFailedCodeChoiceKind.Abi_invalid
        r.closeCarrier()
        check r.waitExit() and r.exitedWith == 0
        # The connection ends with the host; no Hello was ever forwarded.
        let ended = o.expect(
          proc(ev: IoEvent): bool =
            ev.conn == 1 and ev.kind in {evConnectFailed, evClosed}
        )
        check ended.isSome

    test "[TRN-0186] [TRN-0359] [LDR-0089] [IMPL-DECISION G1111] H-6 a provider's init with no listener on fd 4: init_failed realization-failed, the module destroyed, and no other listener bound in its place; a socket that is not listening on fd 4 ends the host at start with 2":
      let ep = newEndpoint()
      let pair = makePair(ep)
      # A host that bound a listener of its own could: the endpoint's name is free.
      check fdClose(ep.listener) == 0
      removeSocket(ep.path)
      block:
        var r = startHost(host, listener = cint(-1))
        defer:
          r.stop()
        let f = r.initFailure(providerInit(ep.path))
        check f.code.kind == LcnCarrierInitFailedCodeChoiceKind.Realization_failed
        check f.phase.kind == LcnCarrierInitFailedPhaseChoiceKind.Bind
        check "listener" in f.message
        check toSeq(walkDir(ep.dir.path)).len == 0
        r.closeCarrier()
        check r.waitExit()
        check toSeq(walkDir(ep.dir.path)).len == 0
      when defined(posix):
        # [G1111] The process duties check an open fd 4's kind before anything
        # else: the placement fails as TRN-0186 asks, before `init`.
        var r = startHost(host, listener = pair[0])
        defer:
          r.stop()
        check r.waitExit() and r.exitedWith == ExitNotStartedByLoader
        check toSeq(walkDir(ep.dir.path)).len == 0
      elif defined(windows):
        var r = startHost(host, listener = pair[0])
        defer:
          r.stop()
        let f = r.initFailure(providerInit(ep.path))
        check f.code.kind == LcnCarrierInitFailedCodeChoiceKind.Realization_failed
        check "listener" in f.message
        r.closeCarrier()
        check r.waitExit()
        check toSeq(walkDir(ep.dir.path)).len == 0
      discard fdClose(pair[0])
      discard fdClose(pair[1])
      removeDir(ep.dir.base)

    test "[TRN-0186] [IMPL-DECISION G492] [IMPL-DECISION G1111] H-6b the marked provider's init naming a system-service endpoint, with no listener on fd 6: init_failed realization-failed, the module destroyed; a socket there that is not listening ends the host at start with 2":
      let ep = newEndpoint()
      let pair = makePair(ep)
      block:
        # fd 4 is the endpoint's own listener: only fd 6 is wrong.
        var r = startHost(host, listener = ep.listener)
        defer:
          r.stop()
        let f =
          r.initFailure(providerInit(ep.path, system = Opt.some(ep.path & ".sys")))
        check f.code.kind == LcnCarrierInitFailedCodeChoiceKind.Realization_failed
        check f.phase.kind == LcnCarrierInitFailedPhaseChoiceKind.Bind
        check "system-service listener" in f.message
        r.closeCarrier()
        check r.waitExit()
      when defined(posix):
        # [G1111] The process duties check an open fd 6's kind first.
        var r = startHost(host, listener = ep.listener, system = pair[0])
        defer:
          r.stop()
        check r.waitExit() and r.exitedWith == ExitNotStartedByLoader
      elif defined(windows):
        # The Windows host takes its handles by argument and checks them when
        # it serves: the placement fails at `init`.
        var r = startHost(host, listener = ep.listener, system = pair[0])
        defer:
          r.stop()
        let f =
          r.initFailure(providerInit(ep.path, system = Opt.some(ep.path & ".sys")))
        check f.code.kind == LcnCarrierInitFailedCodeChoiceKind.Realization_failed
        check "system-service listener" in f.message
        r.closeCarrier()
        check r.waitExit()
      discard fdClose(pair[0])
      discard fdClose(pair[1])
      discard fdClose(ep.listener)
      removeDir(ep.dir.base)

    test "[RUN-0200] [TRN-0186] [IMPL-DECISION G1432] H-29 the Runtime ends the endpoint while the module starts, at any moment: the module is initialized as ever, then nothing takes a connection any more, on neither endpoint, and its release is answered":
      type K = LcnCarrierMessageKind
      let stopServing = toMessage(LcnCarrierIoStopServing())
      # `first`: the order is there before `init`. `before`, `begun`: the host is held just
      # before and just after the step in which it begins to serve. A number: so many
      # milliseconds after `init`, with nothing held.
      var cases = @["first", "before", "begun"]
      for ms in 0 .. 9:
        cases.add($ms)
      for withSystem in [false, true]:
        for i, at in cases:
          checkpoint "case " & at & ", system " & $withSystem
          let held = at in ["before", "begun"]
          if held and hostFormC():
            continue # the seam is the plain host's, built with test hooks
          var eps = @[newEndpoint()]
          if withSystem:
            eps.add(newEndpoint())
          defer:
            for ep in eps:
              removeDir(ep.dir.base)
          let marker = work / ("serve-" & $withSystem & "-" & at)
          var r = startHost(
            (if held: moduleHostProgramWithHooks() else: host),
            listener = eps[0].listener,
            system = (if withSystem: eps[1].listener else: cint(-1)),
            env = (if held: @["LCN_TEST_SERVE=" & at & "," & marker] else: @[]),
          )
          defer:
            r.stop()
          for ep in eps:
            discard fdClose(ep.listener) # the host's copies are the only ones
          let init = providerInit(
            eps[0].path,
            system = (if withSystem: Opt.some(eps[1].path)
            else: Opt.none(string)),
          )
          if at == "first":
            check r.send(stopServing)
          check r.send(init)
          if held:
            let until =
              getMonoTime() + initDuration(milliseconds = DefaultWaitMs * Slow)
            while not fileExists(marker) and getMonoTime() < until:
              sleep(2)
            check fileExists(marker)
            check r.send(stopServing)
            sleep(50) # the main thread has read it
            writeFile(marker & ".go", "")
          elif at != "first":
            sleep(parseInt(at))
            check r.send(stopServing)
          check r.nextKind() == $K.lcn_Carrier_initialized
          # Nothing takes a connection as soon as the loop has applied the order.
          let until = getMonoTime() + initDuration(milliseconds = DefaultWaitMs * Slow)
          for ep in eps:
            var refused = false
            while not refused and getMonoTime() < until:
              refused = not takesConnections(ep.path)
              if not refused:
                sleep(2)
            check refused
          check r.send(toMessage(LcnCarrierRelease(id: 9)))
          check K.lcn_Carrier_released in r.kinds(K.lcn_Carrier_released)
          check r.waitExit() and r.exitedWith == 0

    test "[IMPL-DECISION G1432] H-30 the Runtime ends the endpoint of a module that serves no more: after its start failed, after a step of its serve failed, and right after its release was asked for; nothing listens, and each host ends as ever":
      type K = LcnCarrierMessageKind
      let stopServing = toMessage(LcnCarrierIoStopServing())
      for why in ["no listener", "no such module", "submit", "fail", "thread"]:
        checkpoint why
        let isServe = why in ["submit", "fail", "thread"]
        if isServe and hostFormC():
          continue # the seam is the plain host's, built with test hooks
        let ep = newEndpoint()
        defer:
          removeDir(ep.dir.base)
        let marker = work / "serve-fails"
        writeFile(marker & ".go", "")
        var r = startHost(
          (if isServe: moduleHostProgramWithHooks() else: host),
          listener = (if why == "no listener": cint(-1)
          else: ep.listener),
          env = (if isServe: @["LCN_TEST_SERVE=" & why & "," & marker] else: @[]),
        )
        defer:
          r.stop()
        discard fdClose(ep.listener)
        discard r.initFailure(
          providerInit(
            ep.path,
            module = (if why == "no such module": "other_module" else: "meter_module"),
          )
        )
        if isServe:
          # The loop is closed before the failure is reported.
          check not takesConnections(ep.path)
        check r.send(stopServing)
        check not r.waitExit(200) # it waits for the Runtime, which ends it
        r.closeCarrier()
        check r.waitExit() and r.exitedWith == 0
      for round in 1 .. 10:
        let ep = newEndpoint()
        defer:
          removeDir(ep.dir.base)
        var r = startHost(host, listener = ep.listener)
        defer:
          r.stop()
        discard fdClose(ep.listener)
        check r.send(providerInit(ep.path))
        check r.nextKind() == $K.lcn_Carrier_initialized
        check r.send(toMessage(LcnCarrierRelease(id: 9)))
        discard r.send(stopServing) # the host may have ended by now
        check K.lcn_Carrier_released in r.kinds(K.lcn_Carrier_released)
        check r.waitExit() and r.exitedWith == 0

    test "[RUN-0812] [IMPL-DECISION G1432] H-31 any other order while nothing is served ends the host with 70":
      var r = startHost(host)
      defer:
        r.stop()
      check r.send(toMessage(LcnCarrierIoClose(conn: AcceptedConnBase)))
      check r.waitExit() and r.exitedWith == ExitCarrierLost

  suite "host.module: a host program's members and hooks (docs/HOST-PROGRAM.md §5, §6)":
    type K = LcnCarrierMessageKind
    var records = 0

    proc recordPath(): string =
      inc records
      work / ("record-" & $records)

    proc hookLines(path: string): seq[string] =
      ## What the C test host's hooks and members noted (`--record`), without
      ## its start line.
      lines(path.parentDir, path.extractFilename).filterIt(not it.startsWith("start "))

    proc hostArgs(extra: varargs[string]): Opt[seq[string]] =
      Opt.some(@["--parent=" & $getCurrentProcessId()] & @extra)

    test "[IMPL-DECISION G1113] [IMPL-DECISION G1115] H-24 before_load is given the module, the hash suite, the accepted digest and the staged path; its refusal is init_failed realization-failed in the bind phase with the reason, and the library is never mapped":
      if not hostFormC():
        skip()
      else:
        when defined(posix):
          let marker = buildKitLibrary("load_marker.nim", "mhmarker")
          var digest = newSeq[byte](32)
          for i in 0 ..< digest.len:
            digest[i] = byte(i * 7 + 1)
          var hexd = ""
          for b in digest:
            hexd.add(toHex(int(b), 2).toLowerAscii)
          let markerInit = toMessage(
            LcnCarrierInit(
              id: 1,
              module: "probe_module",
              artifact_path: marker,
              artifact_hash: digest,
              max_payload_depth: 1024,
            )
          )
          block allowed:
            # The control: allowed, the library is mapped (its load-time code
            # leaves the mark), then fails the bind for want of a module.
            let rec = recordPath()
            let mark = work / ("mark-" & $records)
            var r = startHost(
              host,
              env = @["LCN_LOAD_MARKER=" & mark],
              args = hostArgs("--record=" & rec),
            )
            defer:
              r.stop()
            let f = r.initFailure(markerInit)
            check f.phase.kind == LcnCarrierInitFailedPhaseChoiceKind.Bind
            check fileExists(mark)
            check hookLines(rec) ==
              @[
                "before_load probe_module logos.hash-suite.blake3-256 " & hexd & " " &
                  marker
              ]
            r.closeCarrier()
            check r.waitExit() and r.exitedWith == 0
          for (reason, whole) in [
            ("not on this host", true),
            # Not UTF-8 and longer than init_failed's message may be.
            ("\xff\xfe" & repeat('x', 600), false),
          ]:
            let rec = recordPath()
            let mark = work / ("mark-" & $records)
            var r = startHost(
              host,
              env = @["LCN_LOAD_MARKER=" & mark],
              args = hostArgs("--record=" & rec, "--refuse-load=" & reason),
            )
            defer:
              r.stop()
            let f = r.initFailure(markerInit)
            check f.code.kind == LcnCarrierInitFailedCodeChoiceKind.Realization_failed
            check f.phase.kind == LcnCarrierInitFailedPhaseChoiceKind.Bind
            check f.message.startsWith(
              "the host program refused to load probe_module: "
            )
            check f.message.len <= 512
            check validateUtf8(f.message) == -1
            if whole:
              check f.message.endsWith(": " & reason)
            else:
              check "\uFFFD\uFFFDxxx" in f.message
            check not fileExists(mark)
            check hookLines(rec).len == 1
            r.closeCarrier()
            check r.waitExit() and r.exitedWith == 0

    test "[IMPL-DECISION G1116] H-25 run_on_main: _MODULE_init, the apply and _MODULE_destroy run on the host program's main thread, marked as the host's (a Runtime Control call from init says runtime_thread); the destroy after an invalid init result goes through it too":
      if not hostFormC():
        skip()
      else:
        when defined(posix):
          block lifecycle:
            let rec = recordPath()
            let dir = stateDir("rc lcn.test.on_main")
            var r = startHost(host, args = hostArgs("--record=" & rec, "--main-loop"))
            defer:
              r.stop()
            check r.send(initMsg(dir, live = true))
            let call = r.next()
            check call.kindOf == $K.lcn_Carrier_rc_call
            if call.isSome and call.get.kind == K.lcn_Carrier_rc_call:
              let c = call.get.arm_lcn_Carrier_rc_call
              check c.runtime_thread
              check r.send(
                toMessage(
                  LcnCarrierRcReply(
                    id: c.id,
                    failure: Opt.some(
                      LcnCarrierFailure(
                        code: uint8(ord(ecMethodNotFound)),
                        message: Opt.some("no such method"),
                      )
                    ),
                  )
                )
              )
            check r.nextKind() == $K.lcn_Carrier_initialized
            check lines(dir, "rc") == @["1 no such method"]
            check r.send(
              toMessage(LcnCarrierApply(id: 2, configuration: @[byte('o'), byte('k')]))
            )
            check r.nextKind() == $K.lcn_Carrier_applied
            check r.released()
            check lines(dir, "destroyed") == @["destroyed"]
            check hookLines(rec).filterIt(not it.startsWith("before_load ")) ==
              @["on_main 1", "on_main 1", "on_main 1", "status 0 0"]
          block invalid:
            let rec = recordPath()
            let dir = stateDir("ok-message")
            var r = startHost(host, args = hostArgs("--record=" & rec, "--main-loop"))
            defer:
              r.stop()
            let f = r.initFailure(initMsg(dir))
            check f.phase.kind == LcnCarrierInitFailedPhaseChoiceKind.Init
            check lines(dir, "destroyed") == @["destroyed"]
            r.closeCarrier()
            check r.waitExit() and r.exitedWith == 0
            check hookLines(rec).filterIt(not it.startsWith("before_load ")) ==
              @["on_main 1", "on_main 1", "status 0 0"]

    test "[IMPL-DECISION G1110] [IMPL-DECISION G1112] H-26 two members in one host program, each on its own carrier: a Runtime Control call reaches its own member's carrier only; the first released with LCN_MEMBER_RETURN while the second keeps serving its endpoint; a thread of the first module calling its binding after its member ended is refused with NOT_READY; both statuses 0":
      if not hostFormC():
        skip()
      else:
        when defined(posix):
          let rec = recordPath()
          let base = shortBase / ("tm" & $records)
          doAssert posix.mkdir(cstring(base), 0o700) == 0
          defer:
            removeDir(base)
          let carrierPath = base / "c.sock"
          let servePath = base / "m.sock"
          # The second carrier: the host program connects to the case's socket.
          let lsock = unixSocket()
          doAssert lsock >= 0
          defer:
            discard fdClose(lsock)
          doAssert sockBind(lsock, cstring(carrierPath)) == 0
          doAssert sockListen(lsock, 4) == 0
          let dir = stateDir("rc lcn.test.first", "late-rc lcn.test.late")
          var first = startHost(
            host,
            args = hostArgs(
              "--record=" & rec, "--two-members=" & carrierPath & "," & servePath
            ),
          )
          defer:
            first.stop()
          var p = TPollfd(fd: lsock, events: POLLIN)
          check posix.poll(addr p, 1, cint(DefaultWaitMs * Slow)) == 1
          let c2 = sockAccept(lsock)
          check c2 >= 0
          var second = attachCarrier(c2)
          defer:
            second.stop()
          # The first member: its Runtime Control call comes on its own carrier.
          check first.send(initMsg(dir))
          let call = first.next()
          check call.kindOf == $K.lcn_Carrier_rc_call
          if call.isSome and call.get.kind == K.lcn_Carrier_rc_call:
            check first.send(
              toMessage(
                LcnCarrierRcReply(
                  id: call.get.arm_lcn_Carrier_rc_call.id,
                  failure:
                    Opt.some(LcnCarrierFailure(code: uint8(ord(ecMethodNotFound)))),
                )
              )
            )
          check first.nextKind() == $K.lcn_Carrier_initialized
          check second.next(300).isNone
          # The second member: a provider on the endpoint the program bound.
          check second.send(providerInit(servePath))
          check second.nextKind() == $K.lcn_Carrier_initialized
          let o = newOwner()
          defer:
            o.stop()
          o.connect(1, servePath, o.issue(), module = "meter_module")
          check second.nextKind() == $K.lcn_Carrier_io_hello
          # The first is released; the program goes on.
          check first.send(toMessage(LcnCarrierRelease(id: 9)))
          check first.nextKind() == $K.lcn_Carrier_released
          check first.next().isNone # its carrier closed
          check not first.waitExit(300)
          check lines(dir, "destroyed") == @["destroyed"]
          # Its module's thread calls the binding of the ended member.
          writeFile(dir / "go-late", "")
          let until = getMonoTime() + initDuration(milliseconds = DefaultWaitMs * Slow)
          while lines(dir, "late").len == 0 and getMonoTime() < until:
            sleep(5)
          check lines(dir, "late") ==
            @[$ord(ecNotReady) & " the module instance is released"]
          # The second still serves.
          o.connect(2, servePath, o.issue(), module = "meter_module")
          check second.nextKind() == $K.lcn_Carrier_io_hello
          check second.send(toMessage(LcnCarrierRelease(id: 9)))
          check K.lcn_Carrier_released in second.kinds(K.lcn_Carrier_released)
          check first.waitExit() and first.exitedWith == 0
          check hookLines(rec).filterIt(it.startsWith("status ")).sorted ==
            @["status 0 0", "status 1 0"]

    test "[IMPL-DECISION G1114] [IMPL-DECISION G1436] H-32 two members that share a host program, and the first message of one is not this build's hello: it is refused with both identifiers and ends alone":
      if not hostFormC():
        skip()
      else:
        when defined(posix):
          let other = "lcn.carrier/" & repeat('0', 64)
          for (first, theirs) in [
            (toMessage(LcnCarrierHello(protocol: other)), other),
            (toMessage(LcnCarrierIoStopServing()), "(none: io_stop_serving)"),
          ]:
            checkpoint "its first message: " & theirs
            let rec = recordPath()
            let base = shortBase / ("sh" & $records)
            doAssert posix.mkdir(cstring(base), 0o700) == 0
            defer:
              removeDir(base)
            let carrierPath = base / "c.sock"
            let lsock = unixSocket()
            doAssert lsock >= 0
            defer:
              discard fdClose(lsock)
            doAssert sockBind(lsock, cstring(carrierPath)) == 0
            doAssert sockListen(lsock, 4) == 0
            let dir = stateDir()
            var good = startHost(
              host,
              args = hostArgs(
                "--record=" & rec, "--shared", "--two-members=" & carrierPath & ","
              ),
            )
            defer:
              good.stop()
            var p = TPollfd(fd: lsock, events: POLLIN)
            check posix.poll(addr p, 1, cint(DefaultWaitMs * Slow)) == 1
            let c2 = sockAccept(lsock)
            check c2 >= 0
            var bad = attachCarrier(c2, hello = false)
            defer:
              bad.stop()
            check good.send(initMsg(dir))
            check good.nextKind() == $K.lcn_Carrier_initialized
            check bad.send(first)
            let m = bad.next()
            check m.kindOf == $K.lcn_Carrier_hello_refused
            if m.isSome and m.get.kind == K.lcn_Carrier_hello_refused:
              check m.get.arm_lcn_Carrier_hello_refused.host == carrierProtocol()
              check m.get.arm_lcn_Carrier_hello_refused.runtime == theirs
            check bad.next().isNone # its carrier closed
            check not good.waitExit(300)
            check good.send(toMessage(LcnCarrierRelease(id: 9)))
            check good.nextKind() == $K.lcn_Carrier_released
            # The program's own rule: it ends with the status of a member that failed.
            check good.waitExit() and good.exitedWith == ExitCarrierLost
            check lines(dir, "destroyed") == @["destroyed"]
            check hookLines(rec).filterIt(it.startsWith("status ")).sorted ==
              @["status 0 0", "status 1 " & $ExitCarrierLost]

    test "[IMPL-DECISION G1110] H-27 host code on a thread with no member ends the process with 70 (a test seam)":
      if hostFormC():
        skip() # the seam is the plain host's, built with test hooks
      else:
        var r = startHost(
          moduleHostProgramWithHooks(), env = @["LCN_TEST_NO_MEMBER_THREAD=1"]
        )
        defer:
          r.stop()
        check r.waitExit() and r.exitedWith == ExitCarrierLost

    test "[IMPL-DECISION G1112] H-28 once _MODULE_destroy returned, no callback of the module's begins: a submitted call's completion, an Event of a remote binding's subscription and that subscription's end, which come once the callouts closed (a test seam), reach none of the module's callbacks; the Event is still acknowledged, then released and exit 0":
      ## The probe leaves the call and the remote binding open at destroy, a
      ## module's fault (INTERFACE l.3891). The seam
      ## (`LCN_TEST_AFTER_CALLOUTS`, in the plain host built with test hooks)
      ## holds the release once the callouts closed, and lets it go on only
      ## after every job the case's frames made has run.
      if hostFormC():
        skip() # the seam is the plain host's, built with test hooks
      else:
        when defined(posix):
          let dir = stateDir("serve")
          let marker = dir / "after-callouts"
          var r = startHost(
            moduleHostProgramWithHooks(), env = @["LCN_TEST_AFTER_CALLOUTS=" & marker]
          )
          defer:
            r.stop()
          check r.initialized(dir)
          var n = 0
          proc post(line: string) =
            ## One command for the probe's command thread, written whole.
            inc n
            let path = dir / ("cmd-" & $n)
            writeFile(path & ".tmp", line)
            moveFile(path & ".tmp", path)

          proc answer(): string =
            ## The probe's answer to the last command.
            let path = dir / ("out-" & $n)
            let until =
              getMonoTime() + initDuration(milliseconds = DefaultWaitMs * Slow)
            while not fileExists(path) and getMonoTime() < until:
              sleep(5)
            try:
              readFile(path)
            except IOError:
              "none"

          # A prepared Runtime Control call, submitted.
          post("prepare rc 0 get_self a0 -")
          let prep = r.next()
          check prep.kindOf == $K.lcn_Carrier_rc_prepare
          var call = 0'u64
          if prep.isSome and prep.get.kind == K.lcn_Carrier_rc_prepare:
            call = prep.get.arm_lcn_Carrier_rc_prepare.call
            check r.send(
              toMessage(LcnCarrierRcReply(id: prep.get.arm_lcn_Carrier_rc_prepare.id))
            )
          check answer().startsWith("0 ")
          post("submit 0")
          check r.nextKind() == $K.lcn_Carrier_rc_async_submit
          check answer().startsWith("0 ")
          # A remote binding, a subscription on it and its end observed.
          post("connect-remote-keep 0 a0 " & repeat("00", 32))
          let conn = r.next()
          check conn.kindOf == $K.lcn_Carrier_rc_connect_remote
          if conn.isSome and conn.get.kind == K.lcn_Carrier_rc_connect_remote:
            check r.send(
              toMessage(
                LcnCarrierRcReply(
                  id: conn.get.arm_lcn_Carrier_rc_connect_remote.id,
                  remote: Opt.some(77'u64),
                )
              )
            )
          check answer().startsWith("0 ")
          post("subscribe r0 meter.changed_event t1")
          let sub = r.next()
          check sub.kindOf == $K.lcn_Carrier_rc_subscribe
          var local = 0'u64
          if sub.isSome and sub.get.kind == K.lcn_Carrier_rc_subscribe:
            local = sub.get.arm_lcn_Carrier_rc_subscribe.local
            check r.send(
              toMessage(
                LcnCarrierRcReply(
                  id: sub.get.arm_lcn_Carrier_rc_subscribe.id, sub: Opt.some(5'u64)
                )
              )
            )
          check answer() == "0 5"
          post("sub-end r0 e1")
          check answer().startsWith("0 ")
          # The release, held once the callouts closed.
          check r.send(toMessage(LcnCarrierRelease(id: 9)))
          let until = getMonoTime() + initDuration(milliseconds = DefaultWaitMs * Slow)
          while not fileExists(marker) and getMonoTime() < until:
            sleep(5)
          check fileExists(marker)
          check lines(dir, "destroyed") == @["destroyed"]
          check r.send(
            toMessage(LcnCarrierAsyncDone(call: call, value: Opt.some(@[0xa0'u8])))
          )
          check r.send(
            toMessage(
              LcnCarrierRcSubscriptionEnded(
                sub: 5, code: uint8(ord(ecModule)), remote: Opt.some(77'u64)
              )
            )
          )
          check r.send(
            toMessage(
              LcnCarrierRcDelivery(
                local: local, seq: 1, name: "meter.changed_event", data: @[0xa0'u8]
              )
            )
          )
          let ack = r.next()
          check ack.kindOf == $K.lcn_Carrier_rc_delivered
          if ack.isSome and ack.get.kind == K.lcn_Carrier_rc_delivered:
            check ack.get.arm_lcn_Carrier_rc_delivered.local == local
          writeFile(marker & ".go", "")
          check r.nextKind() == $K.lcn_Carrier_released
          check r.waitExit() and r.exitedWith == 0
          check lines(dir, "done").len == 0
          check lines(dir, "deliveries").len == 0
          check lines(dir, "subends").len == 0
        else:
          skip() # the probe's command files and the seam are checked on POSIX

  suite "host.module: release and the carrier's end (LOADER §9; RUNTIME l.911)":
    test "[LDR-0117] [LDR-0119] [LDR-0138] H-7 release: destroy exactly once, released, exit 0; a release before init breaks the protocol":
      let dir = stateDir()
      var r = startHost(host)
      defer:
        r.stop()
      check r.initialized(dir)
      check r.released()
      check lines(dir, "destroyed") == @["destroyed"]
      var early = startHost(host)
      defer:
        early.stop()
      check early.send(toMessage(LcnCarrierRelease(id: 1)))
      check early.waitExit() and early.exitedWith == ExitCarrierLost

    test "[RUN-0812] H-8 the carrier closes while module code blocks: the host ends at once, the context is not destroyed":
      let dir = stateDir("block-init")
      var r = startHost(host)
      defer:
        r.stop()
      check r.send(initMsg(dir))
      while lines(dir, "inits").len == 0:
        sleep(5)
      r.closeCarrier()
      check r.waitExit(2000) and r.exitedWith == ExitCarrierLost
      writeFile(dir / "go", "")
      check lines(dir, "destroyed").len == 0

  suite "host.module: live apply (LOADER §8)":
    test "[LDR-0113] H-9 apply: succeeded, rejected, an invalid status; for a startup-only realization no hook runs":
      let dir = stateDir()
      var r = startHost(host)
      defer:
        r.stop()
      check r.initialized(dir, live = true)
      proc apply(r: var HostRun, text: string): Opt[LcnCarrierFailure] =
        var b: seq[byte]
        for c in text:
          b.add(byte(c))
        check r.send(toMessage(LcnCarrierApply(id: 2, configuration: b)))
        let m = r.next()
        check m.kindOf == $LcnCarrierMessageKind.lcn_Carrier_applied
        if m.isSome and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_applied:
          return m.get.arm_lcn_Carrier_applied.failure

      check r.apply("ok").isNone
      let rejected = r.apply("reject")
      check rejected.isSome and rejected.get.code == uint8(ord(ecInvalidParams))
      check rejected.get.message == Opt.some("the probe rejects it")
      check rejected.get.reason.isNone
      let bad = r.apply("bad")
      check bad.isSome and bad.get.code == uint8(ord(ecModule))
      check bad.get.message.isNone and bad.get.reason.isSome
      check lines(dir, "applied").len == 3
      check r.released()
      # Startup only: the apply breaks the protocol and calls no hook.
      let quiet = stateDir()
      var s = startHost(host)
      defer:
        s.stop()
      check s.initialized(quiet)
      check s.send(
        toMessage(LcnCarrierApply(id: 2, configuration: @[byte('o'), byte('k')]))
      )
      check s.waitExit() and s.exitedWith == ExitCarrierLost
      check lines(quiet, "applied").len == 0

  suite "host.module: carrier violations (RUNTIME RUN-0812)":
    test "[RUN-0812] H-13 a frame that does not decode, one over the limit, an unexpected message, a reply to no request: exit 70":
      let garbage = @[0'u8, 0, 0, 3, 0xFF, 0xFF, 0xFF]
      let oversize = @[0xFF'u8, 0xFF, 0xFF, 0xFF, 0]
      var frames = @[garbage, oversize]
      frames.add(frameOf(toMessage(LcnCarrierInitialized(id: 1))).get)
      frames.add(
        frameOf(toMessage(LcnCarrierRcReply(id: 77, value: Opt.some(@[0xA0'u8])))).get
      )
      for f in frames:
        var r = startHost(host)
        defer:
          r.stop()
        check r.sendRaw(f)
        check r.waitExit() and r.exitedWith == ExitCarrierLost

    test "[IMPL-DECISION I92] H-15 an init that carries wipe_audit to a host that is no audit build: exit 70, before the module is bound":
      # Test support only (the test-hook rule): a host that cannot scan is not
      # one a test may believe armed.
      when kitAudit:
        skip()
      else:
        let dir = stateDir("serve")
        var m = initMsg(dir)
        m.arm_lcn_Carrier_init.wipe_audit = Opt.some(@[newSeq[byte](16)])
        var r = startHost(host)
        defer:
          r.stop()
        check r.send(m)
        check r.waitExit() and r.exitedWith == ExitCarrierLost
        check toSeq(walkDir(dir)).len == 1 # `probe.cmd` alone: no init ran

  when defined(windows):
    suite "host.module: spawn (plan §2.3, R4, R5)":
      test "[TRN-0357] [TRN-0358] [IMPL-DECISION G331] H-14 the supervision starts a host in its Job Object with the Runtime's handle, the carrier, the bound listener and the lock, only the allow-listed environment, an empty standard input, and no other inheritable handle of the Runtime's":
        let program =
          buildChild("tests/support/spawnprobe.nim", "spawnprobe", "spawnprobe")
        # Inheritable, as a handle of the Runtime's or of a library it loaded may be.
        let unlisted = winCreateEvent()
        check winSetInherit(unlisted, 1) == 0
        putEnv("LCN_SPAWN_PASSED", $unlisted)
        putEnv("LCN_SPAWN_SECRET", "no")
        let ep = newEndpoint()
        let (taken, lock) = takeHostLock(work / "h14", "h")
        check taken == loTaken
        let s = newSupervisor(
          program, @["LCN_SPAWN_PASSED", "LCN_SPAWN_UNSET"] & @SanitizerEnv
        )
        let h = s.newHost(nil, nil, nil, 1024).get
        check h.spawn(listener = ep.listener, lock = lock).isOk
        let m = h.awaitLane0()
        check m.isSome and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_fatal
        let report =
          if m.isSome and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_fatal:
            m.get.arm_lcn_Carrier_fatal.message.splitLines.filterIt(it.len > 0)
          else:
            @[]
        checkpoint report.join(" | ")
        # The names of what it is given, and nothing else.
        let args = report.filterIt(it.startsWith("arg "))
        check args.mapIt(it.split('=')[0]) ==
          @[
            "arg --parent", "arg --parent-handle", "arg --carrier", "arg --listener",
            "arg --lock",
          ]
        check ("arg --parent=" & $getCurrentProcessId()) in args
        check "parent right" in report
        check "listener listening" in report
        check report.filterIt(it.startsWith("env LCN_")) == @["env LCN_SPAWN_PASSED"]
        check "fd0 null" in report
        check "job yes" in report
        let e = h.awaitEnd()
        check e.exited and e.status == 0
        # It set the event whose handle it was told: not this process's event.
        check wouldBlock(winWaitProcess(uint(unlisted), 0, nil))
        discard winCloseHandle(unlisted)
        h.dropHost()
        s.closeSupervisor()
        check removeEndpoint(ep).isOk
        removeDir(ep.dir.base)

      test "[IMPL-DECISION G746] Ctrl+C and Ctrl+Break on the Runtime's console do not end a Module Host, whose output still shows there; a Runtime that writes elsewhere, or has no console, starts it on a console of its own without a window":
        let owner =
          buildChild("tests/support/winconsole.nim", "winconsole", "winconsole")
        for (mode, want) in [
          (
            "console",
            @[
              "host shares the console yes", "host after the signals alive",
              "host at the end 0",
            ],
          ),
          (
            "file",
            @[
              "host shares the console no", "host after the signals alive",
              "host at the end 0",
            ],
          ),
          (
            "none",
            @["host's window no", "host after the signals alive", "host at the end 0"],
          ),
        ]:
          let outFile = work / ("console-" & mode & ".txt")
          let (output, rc) = execCmdEx(quoteShellCommand([owner, host, outFile, mode]))
          checkpoint mode & ": " & output
          check rc == 0
          check lines(work, extractFilename(outFile)) == want

      test "[IMPL-DECISION G275] [IMPL-DECISION G749] no restart lock is taken under a hosts directory others may use, whoever made it":
        let base = work / "lockdir"
        createDir(base)
        let (first, lock) = takeHostLock(base, "h")
        check first == loTaken
        closeLock(lock)
        let (_, rc) = execCmdEx(
          "icacls " & quoteShell(base / "hosts") & " /grant *S-1-5-32-545:(OI)(CI)M"
        )
        check rc == 0
        let (then, other) = takeHostLock(base, "h")
        check then == loFailed
        check not other.isValid

  when defined(posix):
    suite "host.module: spawn (plan §2.3, R4, R5)":
      test "[IMPL] [IMPL-DECISION G492] H-14 the child starts with --parent=<the Runtime's pid> as its one argument, an empty signal mask, default actions, only the allow-listed environment, /dev/null on fd 0, the lock on fd 5 and nothing above it, not even the daemon's own fd 6 left open and inheritable":
        # Built without Nim's own signal handlers, which would replace the
        # dispositions the spawn set before the probe could read them.
        let program = buildChild(
          "tests/support/spawnprobe.nim",
          "spawnprobe",
          "spawnprobe",
          @["noSignalHandler"],
        )
        putEnv("LCN_SPAWN_PASSED", "yes")
        putEnv("LCN_SPAWN_SECRET", "no")
        # The supervision thread starts on this thread's first spawn and inherits
        # its mask; SIGPIPE ignored is this process's.
        var blocked, old: Sigset
        discard sigemptyset(blocked)
        discard sigaddset(blocked, SIGINT)
        discard sigaddset(blocked, SIGTERM)
        discard pthread_sigmask(SIG_BLOCK, blocked, old)
        discard signal(SIGPIPE, SIG_IGN)
        let lockPath = work / "h14.lock"
        writeFile(lockPath, "")
        let lockFd = posix.open(cstring(lockPath), O_RDWR or O_CLOEXEC)
        var lockStat: Stat
        discard fstat(lockFd, lockStat)
        let want = deliverySettings()
        # [G492] This process's fd 6, open and inheritable during the spawn: a host given no
        # system endpoint must not keep it. Where the spawn closes inherited descriptors
        # (Darwin's flag, glibc's closefrom); bionic relies on close-on-exec alone.
        const inheritedSix =
          defined(macosx) or (defined(linux) and not defined(android))
        let sixFlags = fcntl(6, F_GETFD)
        when inheritedSix:
          if sixFlags < 0:
            let f = posix.open(cstring(lockPath), O_RDONLY)
            check f >= 0 and dup2(f, 6) == 6
            discard posix.close(f)
          else:
            discard fcntl(6, F_SETFD, sixFlags and not FD_CLOEXEC)
          check fcntl(6, F_GETFD) == 0
        let s = newSupervisor(
          program, @["LCN_SPAWN_PASSED", "LCN_SPAWN_UNSET"] & @SanitizerEnv
        )
        let h = s.newHost(nil, nil, nil, 1024).get
        check h.spawn(lock = lockFd).isOk
        when inheritedSix:
          if sixFlags < 0:
            discard posix.close(6)
          else:
            discard fcntl(6, F_SETFD, sixFlags)
        discard pthread_sigmask(SIG_SETMASK, old, blocked)
        discard posix.close(lockFd)
        let m = h.awaitLane0()
        check m.isSome and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_fatal
        let report =
          if m.isSome and m.get.kind == LcnCarrierMessageKind.lcn_Carrier_fatal:
            m.get.arm_lcn_Carrier_fatal.message.splitLines.filterIt(it.len > 0)
          else:
            @[]
        check report.filterIt(it.startsWith("arg ")) == @["arg --parent=" & $getpid()]
        check "mask 0" in report
        for sig in ["pipe", "term", "int", "hup"]:
          check (sig & " dfl") in report
        check report.filterIt(it.startsWith("env LCN_")) == @["env LCN_SPAWN_PASSED"]
        for (name, _) in want:
          check ("env " & name) in report
        check "fd0 null" in report
        check ("fd5 " & $lockStat.st_dev & ":" & $lockStat.st_ino) in report
        check "fd6 closed" in report
        let e = h.awaitEnd()
        check e.exited and e.status == 0
        h.dropHost()
        s.closeSupervisor()

      test "[IMPL-DECISION I147] a spawn that reports success with its pid left at -1 (what a stale declaration of hostspawn.c's spawn gave) fails cleanly, the host suites' spawn and the supervisor's alike, and signals nothing; a group signal to a pid of 1 or less is refused unsent":
        let sent = groupSignalsSent()
        failNextSpawnPid()
        # [G442] sanitizer-env: the hook starts no process
        let direct = spawnProcess(host, @[], -1)
        check direct.isErr
        if direct.isErr:
          check direct.error == "the spawn reported no process id"
        let s = newSupervisor(host, @SanitizerEnv)
        let h = s.newHost(nil, nil, nil, 1024).get
        failNextSpawnPid()
        let spawned = h.spawn()
        check spawned.isErr
        if spawned.isErr:
          check spawned.error ==
            "the Module Host cannot be started: the spawn reported no process id"
        check h.pidOf() <= 0
        h.dropHost()
        s.closeSupervisor()
        for leader in [cint(-1), 0, 1]:
          check signalGroup(leader, 0) == gsRefused
        check groupSignalsSent() == sent
        # A real group is still signalled.
        var r = startHost(host)
        check signalGroup(cint(r.pid), 0) == gsSent
        check groupSignalsSent() == sent + 1
        r.stop()

  suite "host.module: sanitizer reports from a host (DECISIONS G442)":
    test "[IMPL-DECISION G442] the canary checker: a file of one stack trace moves to the canary directory once its process is reaped; anything else stays, so the check fails on it":
      when not defined(posix):
        skip()
      else:
        let reports = work / "checker" / "sanitizer-reports"
        removeDir(reports)
        createDir(reports)
        check logDirOf("halt_on_error=1:log_path=" & reports / "report:log_exe_name=1") ==
          reports
        check logDirOf("log_path=/a/report:log_path=" & reports / "report") == reports
        check logDirOf("log_path=stderr") == ""
        check logDirOf("halt_on_error=1") == ""
        const
          trace =
            "    #0 0x1 in __sanitizer_print_stack_trace\n" &
            "    #1 0x2 (h1.so+0xef521)\n    #2 0x3 in main\n\n"
          report =
            "WARNING: ThreadSanitizer: data race\n    #0 f\n" &
            "SUMMARY: ThreadSanitizer: data race a.nim:1 in f\n"
        check isOneTrace(trace)
        check isOneTrace("#0 f\n")
        check not isOneTrace("")
        check not isOneTrace(trace & trace) # two traces: a report came after
        check not isOneTrace(trace & report)
        check not isOneTrace("    #1 0x2 in f\n") # not from #0
        check not isOneTrace("    #0f\n")
        writeFile(reports / "report.logos_module_host.41", trace)
        writeFile(reports / "report.logos_module_host.42", trace & report)
        writeFile(reports / "report.logos_module_host.431", trace)
        check reportFileOf(reports, 43) == ""
        check takeCanary(reports, 43) == coMissing
        check takeCanary(reports, 42) == coNotATrace
        check fileExists(reports / "report.logos_module_host.42")
        check takeCanary(reports, 41) == coMoved
        check not fileExists(reports / "report.logos_module_host.41")
        check readFile(reports / CanaryDir / "report.logos_module_host.41") == trace
        removeDir(work / "checker")

    test "[IMPL-DECISION G442] a direct host's stack trace lands in the sanitizer check's report directory (the canary)":
      when not Sanitized:
        skip()
      else:
        let reports = reportsDir()
        if reports.len == 0:
          checkpoint(
            "no log_path here: this suite was not run by tools/sanitizer/reports.sh"
          )
          skip()
        else:
          let dir = stateDir("sanitizer-trace")
          var r = startHost(host)
          defer:
            r.stop()
          check r.initialized(dir)
          check lines(dir, "inits") == @["init", "sanitizer-trace"]
          check r.released()
          r.closeCarrier()
          check r.waitExit() and r.exitedWith == 0
          # Reaped: nothing more can land in its file.
          check takeCanary(reports, r.pid) == coMoved

    test "[IMPL-DECISION G442] a direct host started without the sanitizer settings writes no file there (the control; its trace goes to the suite's stderr)":
      when not Sanitized:
        skip()
      else:
        let reports = reportsDir()
        if reports.len == 0:
          checkpoint(
            "no log_path here: this suite was not run by tools/sanitizer/reports.sh"
          )
          skip()
        else:
          let dir = stateDir("sanitizer-trace")
          # [G442] sanitizer-env: the control, a host without them
          var r = startHost(host, sanitizerEnv = false)
          defer:
            r.stop()
          check r.initialized(dir)
          check lines(dir, "inits") == @["init", "sanitizer-trace"]
          check r.released()
          r.closeCarrier()
          check r.waitExit() and r.exitedWith == 0
          check reportFileOf(reports, r.pid) == ""

  # The supervisor's lane-1 Runtime Control call (`hostsup.rcCallReply`; DECISIONS
  # I135) through a fake binding whose `call` leaves a chosen result and
  # outputs, and whose `release_response` counts.
  var
    fakeCode: int32
    fakeBuf: ptr UncheckedArray[uint8]
    fakeLen: csize_t
    fakeReleases: int
    fakeReleased: (pointer, csize_t)
    fakeBytes = [0xa0'u8, 0xa0, 0xa0, 0xa0] # empty CBOR maps

  proc fakeCall(
      binding: ptr LogosRuntimeControlBinding,
      `method`: cstring,
      paramsCbor: ptr UncheckedArray[uint8],
      paramsCborLen: csize_t,
      outResponseCbor: ptr ptr UncheckedArray[uint8],
      outResponseCborLen: ptr csize_t,
  ): LogosResult {.cdecl, gcsafe, raises: [].} =
    {.cast(gcsafe).}:
      outResponseCbor[] = fakeBuf
      outResponseCborLen[] = fakeLen
      LogosResult(code: CErrorCode(fakeCode))

  proc fakeRelease(
      binding: ptr LogosRuntimeControlBinding,
      responseCbor: ptr UncheckedArray[uint8],
      responseCborLen: csize_t,
  ) {.cdecl, gcsafe, raises: [].} =
    {.cast(gcsafe).}:
      fakeReleases += 1
      fakeReleased = (pointer(responseCbor), responseCborLen)

  var
    fakeVtable = LogosRuntimeControlVtable(call: fakeCall, releaseResponse: fakeRelease)
    fakeRc = LogosRuntimeControlBinding(vtable: addr fakeVtable)

  proc fakeReply(code: ErrorCode, buf: pointer, len: int): LcnCarrierRcReply =
    ## One call through the fake binding, its outputs `buf` and `len`.
    fakeCode = (if code == ecOk: 0'i32 else: int32(ord(code)))
    fakeBuf = cast[ptr UncheckedArray[uint8]](buf)
    fakeLen = csize_t(len)
    fakeReleases = 0
    fakeReleased = (nil, 0)
    rcCallReply(
      addr fakeRc,
      LcnCarrierRcCall(
        id: 7, `method`: @(toOpenArrayByte("list_modules", 0, 11)), params: @[0xa0'u8]
      ),
    )

  proc refusedAsModuleError(r: LcnCarrierRcReply): bool =
    r.id == 7 and r.value.isNone and r.failure.isSome and
      r.failure.get.code == uint8(ord(ecModule)) and r.failure.get.message.isNone and
      r.failure.get.detail.isNone

  suite "host.supervisor: a Runtime Control call's outcome (INTERFACE §5.2 l.3860-3864; DECISIONS I135)":
    test "[SPEC INTERFACE §5.2] a failure that also hands back a buffer is MODULE_ERROR, and the buffer is not released":
      let r = fakeReply(ecNotAuthorised, addr fakeBytes[0], 1)
      check r.refusedAsModuleError
      check fakeReleases == 0

    test "[SPEC INTERFACE §5.2] LOGOS_OK with a zero length is MODULE_ERROR, and the buffer it handed over is released once":
      let r = fakeReply(ecOk, addr fakeBytes[0], 0)
      check r.refusedAsModuleError
      check fakeReleases == 1
      check fakeReleased == (pointer(addr fakeBytes[0]), csize_t(0))

    test "[SPEC INTERFACE §5.2] LOGOS_OK with no buffer and a nonzero length is MODULE_ERROR, with nothing read or released":
      let r = fakeReply(ecOk, nil, 5)
      check r.refusedAsModuleError
      check fakeReleases == 0

    test "[SPEC INTERFACE §5.2] a success is copied, then released once; a failure with no outputs keeps its code":
      let ok = fakeReply(ecOk, addr fakeBytes[0], 2)
      check ok.failure.isNone and ok.value == Opt.some(@[0xa0'u8, 0xa0])
      check fakeReleases == 1
      check fakeReleased == (pointer(addr fakeBytes[0]), csize_t(2))
      let refused = fakeReply(ecNotAuthorised, nil, 0)
      check refused.value.isNone and refused.failure.isSome
      check refused.failure.get.code == uint8(ord(ecNotAuthorised))
      check fakeReleases == 0

  # A host's prepared call through a fake binding: `cancel` stays inside it while
  # `cancelHeld`, then uses the call's state, which `release` frees.
  var
    cancelHeld: Atomic[bool]
    submits, cancels, callReleases, inside, overlaps: Atomic[int]

  proc heldSubmit(call: ptr LogosAsyncCall) {.cdecl, gcsafe, raises: [].} =
    discard submits.fetchAdd(1)

  proc heldCancel(call: ptr LogosAsyncCall) {.cdecl, gcsafe, raises: [].} =
    let uses = cast[ptr int](call.state)
    discard inside.fetchAdd(1)
    discard cancels.fetchAdd(1)
    while cancelHeld.load:
      sleep(1)
    uses[] += 1
    discard inside.fetchSub(1)

  proc heldRelease(call: ptr LogosAsyncCall) {.cdecl, gcsafe, raises: [].} =
    if inside.load > 0:
      discard overlaps.fetchAdd(1)
    discard callReleases.fetchAdd(1)
    freeShared(cast[ptr int](call.state))

  var heldCall =
    LogosAsyncCallVtable(submit: heldSubmit, cancel: heldCancel, release: heldRelease)

  proc heldPrepare(
      binding: ptr LogosRuntimeControlBinding,
      `method`: cstring,
      paramsCbor: ptr UncheckedArray[uint8],
      paramsCborLen: csize_t,
      options: ptr LogosAsyncOptions,
      callbacks: ptr LogosAsyncCallbacks,
      outCall: ptr LogosAsyncCall,
  ): LogosResult {.cdecl, gcsafe, raises: [].} =
    {.cast(gcsafe).}:
      outCall[] = LogosAsyncCall(vtable: addr heldCall, state: createShared(int))

  # A remote binding the host releases, by the id it is about to get, while the
  # proxy worker that connected it registers its subscription-end handler.
  var
    guessing: Host
    remoteReleases, releasedWithin: Atomic[int]

  proc guessedRelease(
      binding: ptr LogosRuntimeControlBinding
  ) {.cdecl, gcsafe, raises: [].} =
    discard remoteReleases.fetchAdd(1)

  proc guessedObserve(
      binding: ptr LogosRuntimeControlBinding,
      handler: LogosSubscriptionEndHandler,
      userData: pointer,
  ): LogosResult {.cdecl, gcsafe, raises: [].} =
    {.cast(gcsafe).}:
      guessing.proxyForTests(toMessage(LcnCarrierRcReleaseRemote(id: 2, remote: 1)))
    releasedWithin.store(remoteReleases.load)

  var guessedVtable = LogosRuntimeControlVtable(
    release: guessedRelease, observeSubscriptionEnd: guessedObserve
  )

  proc guessedConnect(
      binding: ptr LogosRuntimeControlBinding,
      endpointCbor: ptr UncheckedArray[uint8],
      endpointCborLen: csize_t,
      expectedRoot: ptr ContractRoot,
      outBinding: ptr LogosRuntimeControlBinding,
  ): LogosResult {.cdecl, gcsafe, raises: [].} =
    {.cast(gcsafe).}:
      outBinding[] = LogosRuntimeControlBinding(vtable: addr guessedVtable)

  var
    heldVtable =
      LogosRuntimeControlVtable(prepareCall: heldPrepare, connectRemote: guessedConnect)
    heldRc = LogosRuntimeControlBinding(vtable: addr heldVtable)

  proc cancelling(h: Host) {.thread.} =
    h.proxyForTests(toMessage(LcnCarrierRcAsyncCancel(call: 7)))

  proc releasing(h: Host) {.thread.} =
    h.proxyForTests(toMessage(LcnCarrierRcAsyncRelease(id: 2, call: 7)))

  proc eventually(a: var Atomic[int], n: int): bool =
    for _ in 0 ..< 5000 * Slow:
      if a.load == n:
        return true
      sleep(1)
    false

  suite "host.supervisor: a host's prepared call (INTERFACE §2.9.1 l.2038-2045)":
    test "[SPEC INTERFACE l.2039, l.2044] a host's release waits for its cancel inside the binding; a submit, cancel or release the host sends with or after it reaches no call, and no record of the call stays":
      let s = newSupervisor(host, @SanitizerEnv)
      let h = s.newHost(addr heldRc, nil, nil, 1024).get
      h.proxyForTests(
        toMessage(
          LcnCarrierRcPrepare(
            id: 1, call: 7, `method`: @(toOpenArrayByte("get_self", 0, 7))
          )
        )
      )
      check h.preparedForTests == 1
      cancelHeld.store(true)
      var a, b: Thread[Host]
      createThread(a, cancelling, h)
      check cancels.eventually(1)
      createThread(b, releasing, h)
      sleep(200 * Slow)
      check callReleases.load == 0
      h.proxyForTests(toMessage(LcnCarrierRcAsyncSubmit(call: 7)))
      check submits.load == 0
      cancelHeld.store(false)
      joinThread(a)
      joinThread(b)
      check callReleases.load == 1 and overlaps.load == 0
      check h.preparedForTests == 0
      cancelling(h)
      releasing(h)
      check cancels.load == 1 and callReleases.load == 1
      h.dropHost()
      s.closeSupervisor()

  suite "host.supervisor: a host's remote binding (INTERFACE §5.2 l.3891-3896)":
    test "[SPEC INTERFACE l.3893] the host's release of a remote binding, sent before its connect_remote was answered, waits for the operation that worker has on it":
      let s = newSupervisor(host, @SanitizerEnv)
      let h = s.newHost(addr heldRc, nil, nil, 1024).get
      guessing = h
      h.proxyForTests(
        toMessage(
          LcnCarrierRcConnectRemote(
            id: 1, endpoint: @[0xa0'u8], expected_root: newSeq[byte](32)
          )
        )
      )
      check releasedWithin.load == 0 and remoteReleases.load == 1
      h.dropHost()
      check remoteReleases.load == 1
      s.closeSupervisor()
else:
  import unittest2

  suite "host.module: the Module Host (POSIX only)":
    test "[IMPL] hosted placement is not supported on this platform; the host is a stub":
      skip()

# [DECISIONS I146] The dispatch pool's counting, on every platform: pure, so every order of posts,
# the workers' receives and the jobs' ends is walked, where a timed test would see only the orders
# its host runs. `claim` and `finished` are the ones `host/endpoint.nim`'s `post` and `poolLoop`
# call; the worker's side (nothing counted at a receive, `finished` once after each job) is this
# model's, as `poolLoop` has it.
import std/sets
import ../src/logos_core/host/dispatchcount

type
  PoolModel = object
    ## Posts into the pool's queue, the workers that take them, and the jobs' ends. `old`: the
    ## counting before I146, which made a worker idle when started and claimed it only once it
    ## had taken a job.
    counts: DispatchCounts
    old: bool
    oldIdle, oldCount: int
    posted, receiving, queued, running, ended: int

  Walked = object
    ok: bool ## every state kept the invariant, and every order ended with every job done
    claims: set[DispatchClaim] ## the claim kinds some order made
    tookWaiting, wentIdle: bool ## `finished`'s two outcomes, each seen in some order

proc post(m: var PoolModel, cap: int, w: var Walked) =
  inc m.posted
  inc m.queued
  if m.old:
    if m.oldIdle == 0 and m.oldCount < cap:
      inc m.oldCount
      inc m.oldIdle
      inc m.receiving
  else:
    let c = m.counts.claim(cap)
    w.claims.incl c.kind
    if c.kind == dcGrow:
      doAssert c.index == m.counts.count - 1
      inc m.receiving

proc take(m: var PoolModel) =
  dec m.receiving
  dec m.queued
  inc m.running
  if m.old:
    dec m.oldIdle

proc finish(m: var PoolModel, w: var Walked) =
  ## A running job ends; its worker goes back to its receive.
  dec m.running
  inc m.ended
  inc m.receiving
  if m.old:
    inc m.oldIdle
  elif m.counts.finished():
    w.tookWaiting = true
  else:
    w.wentIdle = true

func holds(m: PoolModel): bool =
  ## [Fable §13.4] With A the workers not running a job (a new one from its claim) and Q the
  ## jobs claimed and not yet received: A - Q = idle - waiting, and never both idle and waiting.
  m.receiving - m.queued == m.counts.idle - m.counts.waiting and
    not (m.counts.idle > 0 and m.counts.waiting > 0)

proc walk(cap, jobs: int, ends: bool, old = false): Walked =
  ## Every order of `jobs` posts, the workers' receives and, with `ends`, the running jobs'
  ## ends. Done means every job running (`ends` false: each blocks for ever) or ended.
  var w = Walked(ok: true)
  var seen: HashSet[array[10, int]]
  proc step(m: PoolModel) =
    if not w.ok:
      return
    let key = [
      m.posted, m.receiving, m.queued, m.running, m.ended, m.counts.idle,
      m.counts.waiting, m.counts.count, m.oldIdle, m.oldCount,
    ]
    if key in seen:
      return
    seen.incl key
    if not m.old and not m.holds:
      w.ok = false
      return
    var moved = false
    if m.posted < jobs:
      var n = m
      n.post(cap, w)
      step(n)
      moved = true
    if m.receiving > 0 and m.queued > 0:
      var n = m
      n.take()
      step(n)
      moved = true
    if ends and m.running > 0:
      var n = m
      n.finish(w)
      step(n)
      moved = true
    if not moved and (if ends: m.ended else: m.running) != jobs:
      w.ok = false

  step(PoolModel(old: old))
  w

suite "host.module: the dispatch pool's counts (DECISIONS I146)":
  test "[IMPL-DECISION I146] two posts before any worker has taken a job start two workers, at distinct indexes; a worker whose job ended is the next post's":
    var c: DispatchCounts
    let a = c.claim(64)
    let b = c.claim(64)
    check a.kind == dcGrow and a.index == 0
    check b.kind == dcGrow and b.index == 1
    check c.count == 2 and c.idle == 0
    check not c.finished()
    check c.idle == 1
    check c.claim(64).kind == dcIdle
    check c.count == 2 and c.idle == 0

  test "[IMPL-DECISION I146] at the cap a job waits, and the next worker to finish takes it before it counts idle":
    var c: DispatchCounts
    check c.claim(2).kind == dcGrow
    check c.claim(2).kind == dcGrow
    check c.claim(2).kind == dcWaiting
    check c.count == 2 and c.waiting == 1
    check c.finished()
    check c.waiting == 0 and c.idle == 0
    check not c.finished()
    check not c.finished()
    check c.idle == 2 and c.count == 2 and c.waiting == 0

  test "[IMPL-DECISION G1543] the job of a worker whose thread does not start goes to one that became idle meanwhile, else it waits for the next to finish":
    var c: DispatchCounts
    check c.claim(2).kind == dcGrow
    check c.claim(2).kind == dcGrow
    check not c.finished() # the first worker is idle before the second's thread fails
    c.notStarted()
    check c.count == 1 and c.idle == 0 and c.waiting == 0
    let again = c.claim(2)
    check again.kind == dcGrow and again.index == 1
    c.notStarted()
    check c.count == 1 and c.idle == 0 and c.waiting == 1
    check c.finished()
    check not c.finished()
    check c.idle == 1 and c.waiting == 0

  test "[IMPL-DECISION I146] in every order of four posts and the workers' receives, four blocking calls all run; the counting before I146 leaves one queued in some order":
    check walk(cap = 64, jobs = 4, ends = false).ok
    check walk(cap = 4, jobs = 4, ends = false).ok
    check not walk(cap = 64, jobs = 4, ends = false, old = true).ok

  test "[IMPL-DECISION I146] in every order of five posts, the workers' receives and the jobs' ends under a cap of 2, every state keeps A - Q = idle - waiting with never both idle and waiting, and every job runs and ends; the walk reaches every claim and both ends of a job":
    let w = walk(cap = 2, jobs = 5, ends = true)
    check w.ok
    check w.claims == {dcIdle, dcGrow, dcWaiting}
    check w.tookWaiting and w.wentIdle
