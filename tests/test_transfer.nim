## State transfer to a replacement instance (`runtime/engine.nim`
## `sweepTransfers`, `checkTransfers`, `applyTransfers`; `runtime/statexfer.nim`;
## DECISIONS I96, G92 as re-decided 2026-11-15, G305-G307): a replacement gets
## a fresh state assignment, filled from the source's preserved storage by
## `move` or `copy` at a Runtime start, and the source is retired in the same
## write.
## Engine level, with persistent engines in the worktree's `build/` (renames,
## modes and locks need POSIX semantics). `holder_module` records the state
## directory it is given and appends to `inits` there.

import
  std/[
    algorithm, atomics, monotimes, os, osproc, random, sequtils, strutils, times,
    typedthreads,
  ]
when defined(posix):
  import std/posix
elif defined(windows):
  import std/osproc
  import ../src/logos_core/transport/io/sock except OsError
import unittest2
import logos_sdk_common/testing/repopaths
import
  ../src/logos_core/runtime/[artifact, engine, store, store_types, hostlock, statexfer]
from ../src/logos_core/runtime/stateadmin import purgeState, stopPurgeForTests
from ../src/logos_core/durable import
  DiskOp, DiskOpKind, flushesForTests, noteDiskForTests, notedDiskForTests,
  refuseFlushesForTests, refuseWritesForTests, TmpSuffix
import logos_sdk_common/pins
import logos_sdk_common/abi/types
import logos_sdk_common/cbor
import logos_sdk_common/commitment
import logos_sdk_common/iface/[accept, outcome, surface]
import logos_sdk_common/codegen/common_types
import
  logos_sdk_common/testing/kitruntime,
  logos_sdk/testing/kitbuild,
  ./support/[coretuner, permfixture, powercut, withoutloader]
import logos_sdk/testing/fixtures/meter_impl
import logos_sdk/testing/generated/meter_module_calls

let
  repo = repoRoot(1)
  work = scratchBase(repo / "build") / "transfer" / kitVariant
removeDir(work)
createDir(work)

include ./support/routefixture

# The holder module ------------------------------------------------------------------

var
  holderInits: Atomic[int]
  seenDir: array[1024, char] ## the state directory of the latest initialization
  seenDirLen: Atomic[int]

proc holderName(): cstring {.cdecl.} =
  "holder_module"

proc holderInit(
    input: ptr LogosModuleInitInput, outContext: ptr ptr LogosModuleContext
): LogosResult {.cdecl.} =
  {.cast(gcsafe).}:
    let dir = (if input.stateDir == nil: "" else: $input.stateDir)
    for i, c in dir:
      seenDir[i] = c
    seenDirLen.store(dir.len)
    if dir.len > 0:
      try:
        let f = open(dir / "inits", fmAppend)
        f.write("init\n")
        f.close()
      except CatchableError:
        discard
  holderInits += 1
  outContext[] = cast[ptr LogosModuleContext](allocShared0(16))

proc holderDestroy(module: ptr LogosModuleContext) {.cdecl.} =
  deallocShared(module)

proc holderTable(): seq[(string, pointer)] =
  @[
    ("logos_holder_module_MODULE_name", cast[pointer](holderName)),
    ("logos_holder_module_MODULE_init", cast[pointer](holderInit)),
    ("logos_holder_module_MODULE_destroy", cast[pointer](holderDestroy)),
  ]

func holder(assignment: string, module = "holder_module"): ModuleRecord =
  ModuleRecord(
    module: module,
    strategy: stDirectStatic,
    binding: "holder",
    stateAssignment: Opt.some(assignment),
  )

proc lastDir(): string =
  result = newString(seenDirLen.load)
  for i in 0 ..< result.len:
    result[i] = seenDir[i]

# Persistent engines -----------------------------------------------------------------

var bases = 0

proc freshBase(): string =
  inc bases
  work / ("t" & $bases)

proc storeOf(base: string): string =
  base / "store"

proc stateOf(base, assignment: string): string =
  base / "state" / assignment

proc pconfig(base: string): EngineConfig =
  result = config(
    allowAll(),
    @[
      checkStaticRegistration("holder", holderTable()).tryGet,
      checkStaticRegistration("holder_two", holderTable()).tryGet,
    ],
  )
  result.runtimeInstanceId = ""
  result.storeDir = Opt.some(storeOf(base))
  result.stateRoot = Opt.some(base / "state")
  result.workDir = base / "work"

proc openAt(base: string): Engine =
  openEngine(pconfig(base)).tryGet

proc stored(base: string): Snapshot =
  let text = readFile(storeOf(base) / SnapshotName)
  decodeSnapshot(text.toOpenArrayByte(0, text.high)).tryGet

proc storedIds(base: string): seq[string] =
  ## The stored instances but the Module Loader's.
  for s in stored(base).instances:
    if s.instance != LoaderInstanceId:
      result.add(s.instance)
  result.sort()

proc retiredOf(base: string): seq[RetiredId] =
  stored(base).retired

proc writeSnapshot(base: string, snap: Snapshot) =
  var (s, _) = openStore(storeOf(base)).tryGet
  s.write(snap).tryGet
  s.close()

func hosted(assignment: string): ModuleRecord =
  ## A process-hosted instance whose library is not there: it never gets a host.
  result = holder(assignment)
  result.strategy = stHostedDynamic
  result.binding = ""
  result.placement = "process"
  result.artifact = ArtifactRecord(
    id: "holder", localPath: "/nonexistent/libholder.so", hashSuite: HashSuiteId
  )

proc writeHosted(base: string, intent: Intent, soloHosted = false) =
  ## A store with the hosted instance `a` and its state, and no restart lock.
  createDir(stateOf(base, "a-state"))
  writeFile(stateOf(base, "a-state") / "data", "a's state")
  writeSnapshot(
    base,
    Snapshot(
      runtimeInstanceId: "rt-hosted",
      epoch: 2_200_000,
      instances: @[
        StoredInstance(
          instance: "a",
          record: hosted("a-state"),
          state: msUnloaded,
          revision: (2_200_000'u64 shl 32) + 1,
          intent: intent,
          soloHosted: soloHosted,
        )
      ],
    ),
  )

proc makeByHand(workDir, lock: string) =
  ## The commands that HOST-CONFIG.md gives a person once no Module Host runs.
  let hosts = workDir / "hosts"
  proc ran(command: string) =
    let (output, code) = execCmdEx(
      when defined(windows):
        quoteShellCommand(["powershell", "-NoProfile", "-Command", command])
      else:
        # The PATH of a process in the iOS Simulator has no folder with `mkdir`.
        "PATH=\"$PATH:/usr/bin:/bin\"; umask 022; " & command
    )
    doAssert code == 0, command & ": " & output

  when defined(windows):
    if not dirExists(hosts):
      ran("mkdir \"" & hosts & "\"")
      ran("icacls \"" & hosts & "\" /inheritance:r /grant:r \"$(whoami):(OI)(CI)F\"")
    ran("New-Item -ItemType File \"" & lock & "\"")
  else:
    ran("mkdir -p -m 700 \"" & hosts & "\"")
    ran("(umask 077; : > \"" & lock & "\")")

proc xferOn(base, instance: string): Opt[XferRecord] =
  ## `instance`'s `xfer` record, read from the files without the store lock
  ## (the engine may hold it).
  for f in walkDir(storeOf(base), relative = true):
    if f.path.startsWith(XferSide & "-") and f.path.endsWith(".cbor"):
      let text = readFile(storeOf(base) / f.path)
      let side = LcnRsSide.decode(text.toOpenArrayByte(0, text.high)).tryGet
      if side.instance == instance:
        return Opt.some(xferOf(side.value).tryGet)
  Opt.none(XferRecord)

proc putXfer(base, instance: string, r: XferRecord) =
  var (s, _) = openStore(storeOf(base)).tryGet
  s.putSide(XferSide, instance, xferBytes(r).tryGet).tryGet
  s.close()

proc setMode(dir: string, mode: int) =
  when defined(posix):
    doAssert chmod(cstring(dir), Mode(mode)) == 0

proc fifoRefused(path: string): bool =
  ## Makes a FIFO at `path`. True only on Android when the system refuses it:
  ## adb shell's SELinux domain (`shell`) may not make one (EACCES).
  when defined(posix):
    if mkfifo(cstring(path), Mode(0o600)) == 0:
      return false
    when defined(android):
      if errno == EACCES:
        return true
    raiseAssert "mkfifo " & path & ": " & $strerror(errno)
  else:
    raiseAssert "no FIFO on this platform"

proc asRoot(): bool =
  when defined(posix):
    getuid() == 0
  else:
    true

proc diagnosed(e: Engine, text: string): bool =
  e.diagnostics.anyIt(text in it)

proc contents(dir: string): seq[(string, string)] =
  var found: seq[(string, string)] = @[]
  for f in walkDirRec(dir, relative = true):
    found.add((f, readFile(dir / f)))
  found.sort()
  found

let orch = BootstrapInstance(instance: "orch", record: client())

proc mv(source, target: string): StateTransfer =
  StateTransfer(source: source, target: target, mode: tmMove)

proc boot(
    e: Engine, more: seq[BootstrapInstance], transfers: seq[StateTransfer] = @[]
): Result[InstanceView, EngineError] =
  e.bootstrap(@[orch] & more, "orch", transfers)

proc seeded(base: string, assignment = "a-state"): Engine =
  ## A persistent engine whose configured `a` ran once and wrote `data`.
  result = openAt(base)
  check result.boot(@[BootstrapInstance(instance: "a", record: holder(assignment))]).isOk
  check result.start("a").tryGet.state == msReady
  writeFile(stateOf(base, assignment) / "data", "a's state")
  check result.stop("a").tryGet.state == msUnloaded

proc restart(e: var Engine, base: string) =
  e.finish()
  e = openAt(base)

proc storeBytes(base: string): string =
  readFile(storeOf(base) / SnapshotName)

# Tests ------------------------------------------------------------------------------

suite "run.transfer: a replacement instance filled by move (I96; RUNTIME l.3411-3418)":
  teardown:
    leftover()

  test "[RUN-0998] [RUN-0925] [RUN-0272] [IMPL-DECISION G92] move: the source is retired, the target gets its directory under its own assignment":
    let base = freshBase()
    var e = seeded(base)
    e.restart(base)
    let b = BootstrapInstance(instance: "b", record: holder("b-state"))
    check e.boot(@[b], @[mv("a", "b")]).isOk
    # `a` is gone; its tombstone keeps `a-state`; `b` is new and has its own.
    check e.view("a").isErr
    check e.list.allIt(it.instance != "a")
    check storedIds(base) == @["b", "orch"]
    check retiredOf(base).anyIt(
      it.instance == "a" and it.stateAssignment == Opt.some("a-state")
    )
    let v = e.view("b").tryGet
    check v.state == msUnloaded
    check v.execution.intent == inUninitialized
    check v.stateAssignment == Opt.some("b-state")
    check not dirExists(stateOf(base, "a-state"))
    check readFile(stateOf(base, "b-state") / "data") == "a's state"
    check e.diagnosed("state transfer: a (a-state) to b (b-state), move")
    let x = xferOn(base, "b")
    check x.isSome
    check x.get.source == "a" and x.get.sourceAssignment == "a-state"
    check x.get.mode == tmMove
    # `b` starts on the moved directory.
    check e.start("b").tryGet.state == msReady
    check lastDir() == stateOf(base, "b-state")
    check readFile(stateOf(base, "b-state") / "inits") == "init\ninit\n"
    e.finish()

  test "[RUN-0998] the source's retained requested intent is cancelled by its retirement in the same write":
    let base = freshBase()
    var e = openAt(base)
    check e.boot(@[BootstrapInstance(instance: "a", record: holder("a-state"))]).isOk
    check e.start("a").tryGet.state == msReady
    e.restart(base)
    check e.view("a").tryGet.execution.intent == inRequested
    check e.boot(
      @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv("a", "b")]
    ).isOk
    let snap = stored(base)
    check snap.instances.allIt(it.instance != "a")
    check snap.instances.anyIt(it.instance == "b" and it.intent == inUninitialized)
    check snap.retired.anyIt(it.instance == "a")
    e.finish()

  test "[RUN-0923] [RUN-0924] the replacement gets nothing else of the source: no intent, its own assignment":
    let base = freshBase()
    var e = seeded(base)
    let aProvider = e.view("a").tryGet.providerId
    e.restart(base)
    check e.boot(
      @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv("a", "b")]
    ).isOk
    let v = e.view("b").tryGet
    check v.execution.intent == inUninitialized
    check v.execution.intentRevision.isNone
    check v.stateAssignment == Opt.some("b-state")
    check v.providerId == aProvider # both empty: no contract
    check stored(base).instances.allIt(it.record.stateAssignment != Opt.some("a-state"))
    e.finish()

  test "[RUN-0999] names transfer nothing; an entry between different module names applies":
    let base = freshBase()
    var e = seeded(base)
    e.restart(base)
    # The same module name and binding, without an entry: empty.
    check e.boot(@[BootstrapInstance(instance: "c", record: holder("c-state"))]).isOk
    check e.start("c").tryGet.state == msReady
    check contents(stateOf(base, "c-state")) == @[("inits", "init\n")]
    check readFile(stateOf(base, "a-state") / "data") == "a's state"
    discard e.stop("c").tryGet
    e.restart(base)
    # Another module name, with an entry: applied.
    var other = holder("d-state", module = "holder_two_module")
    other.binding = "holder_two"
    check e.boot(
      @[
        BootstrapInstance(instance: "c", record: holder("c-state")),
        BootstrapInstance(instance: "d", record: other),
      ],
      @[mv("a", "d")],
    ).isOk
    check readFile(stateOf(base, "d-state") / "data") == "a's state"
    e.finish()

  test "[RUN-0998] [RUN-1009] a retained requested intent whose origin is the source refuses the transfer, changing nothing":
    let base = freshBase()
    let ep = 2_000_000'u64
    createDir(stateOf(base, "a-state"))
    writeFile(stateOf(base, "a-state") / "data", "a's state")
    writeSnapshot(
      base,
      Snapshot(
        runtimeInstanceId: "rt-t7",
        epoch: ep,
        instances: @[
          StoredInstance(
            instance: "a",
            record: holder("a-state"),
            state: msUnloaded,
            revision: (ep shl 32) + 1,
            intent: inUninitialized,
          ),
          StoredInstance(
            instance: "c",
            record: holder("c-state"),
            state: msUnloaded,
            revision: (ep shl 32) + 2,
            intent: inRequested,
            intentRevision: (ep shl 32) + 2,
            origin: Origin(host: false, instance: "a"),
          ),
        ],
      ),
    )
    var e = openAt(base)
    let before = storeBytes(base)
    let r = e.boot(
      @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv("a", "b")]
    )
    check r.isErr and r.error.code == ecNotReady
    check "origin of retained execution intent" in r.error.message
    check storeBytes(base) == before
    check readFile(stateOf(base, "a-state") / "data") == "a's state"
    check not dirExists(stateOf(base, "b-state"))
    check xferOn(base, "b").isNone
    e.finish()

  test "[RUN-0998] [RUN-0927] a source restored after an unclean end is quiescent by the store lock; the transfer applies":
    let base = freshBase()
    let ep = 2_100_000'u64
    createDir(stateOf(base, "a-state"))
    writeFile(stateOf(base, "a-state") / "data", "a's state")
    writeSnapshot(
      base,
      Snapshot(
        runtimeInstanceId: "rt-t8",
        epoch: ep,
        instances: @[
          StoredInstance(
            instance: "a",
            record: holder("a-state"),
            state: msReady,
            revision: (ep shl 32) + 4,
            intent: inRequested,
            intentRevision: (ep shl 32) + 2,
            origin: hostOrigin(),
          )
        ],
      ),
    )
    var e = openAt(base)
    check e.view("a").tryGet.state == msError
    check e.boot(
      @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv("a", "b")]
    ).isOk
    check readFile(stateOf(base, "b-state") / "data") == "a's state"
    e.finish()

  test "[IMPL-DECISION I96] refusals are INVALID_PARAMS and change nothing":
    let base = freshBase()
    var e = seeded(base)
    e.finish()
    let b = BootstrapInstance(instance: "b", record: holder("b-state"))
    proc refused(
        more: seq[BootstrapInstance], t: seq[StateTransfer], text: string
    ): bool =
      let e = openAt(base)
      let before = storeBytes(base)
      let r = e.boot(more, t)
      let same = storeBytes(base) == before
      e.finish()
      result =
        r.isErr and r.error.code == ecInvalidParams and text in r.error.message and same and
        dirExists(stateOf(base, "a-state")) and xferOn(base, "b").isNone
      if not result:
        echo "refused: ", r

    # An unknown source.
    check refused(@[b], @[mv("zz", "b")], "unknown or kept no state assignment")
    # A source still configured.
    check refused(
      @[b, BootstrapInstance(instance: "a", record: holder("a-state"))],
      @[mv("a", "b")],
      "not a valid transfer",
    )
    # A target whose directory exists.
    createDir(stateOf(base, "b-state"))
    check refused(@[b], @[mv("a", "b")], "already exists")
    removeDir(stateOf(base, "b-state"))
    check not dirExists(stateOf(base, "b-state"))
    # A source without a directory.
    moveDir(stateOf(base, "a-state"), stateOf(base, "a-aside"))
    let e2 = openAt(base)
    let r2 = e2.boot(@[b], @[mv("a", "b")])
    e2.finish()
    check r2.isErr and r2.error.code == ecInvalidParams
    check "has no state directory" in r2.error.message
    moveDir(stateOf(base, "a-aside"), stateOf(base, "a-state"))
    # A target retained without provenance.
    let e3 = openAt(base)
    check e3.boot(@[b]).isOk
    e3.finish()
    removeDir(stateOf(base, "b-state"))
    let e4 = openAt(base)
    let r4 = e4.boot(@[b], @[mv("a", "b")])
    e4.finish()
    check r4.isErr and r4.error.code == ecInvalidParams
    check "populates only a new instance" in r4.error.message
    check dirExists(stateOf(base, "a-state"))

  test "[IMPL-DECISION I96] an applied entry left in the configuration is satisfied: nothing changes again":
    let base = freshBase()
    var e = seeded(base)
    e.restart(base)
    let b = BootstrapInstance(instance: "b", record: holder("b-state"))
    check e.boot(@[b], @[mv("a", "b")]).isOk
    let x = xferOn(base, "b").get
    e.restart(base)
    check e.boot(@[b], @[mv("a", "b")]).isOk
    check not e.diagnosed("state transfer:")
    check xferOn(base, "b").get == x
    check readFile(stateOf(base, "b-state") / "data") == "a's state"
    check storedIds(base) == @["b", "orch"]
    e.finish()

  test "[IMPL-DECISION I96] a crash after the commit: the next start renames before anything starts":
    let base = freshBase()
    var e = seeded(base)
    e.restart(base)
    let b = BootstrapInstance(instance: "b", record: holder("b-state"))
    check e.boot(@[b], @[mv("a", "b")]).isOk
    e.finish()
    # As if the rename had not happened.
    moveDir(stateOf(base, "b-state"), stateOf(base, "a-state"))
    e = openAt(base)
    check e.boot(@[b]).isOk
    check e.diagnosed("completed the state transfer to b")
    check readFile(stateOf(base, "b-state") / "data") == "a's state"
    check not dirExists(stateOf(base, "a-state"))
    e.finish()

  test "[IMPL-DECISION I96] a crash before the commit: the record of an unknown target is reaped":
    let base = freshBase()
    var e = seeded(base)
    e.finish()
    putXfer(
      base,
      "b",
      XferRecord(source: "a", sourceAssignment: "a-state", mode: tmMove, epoch: 1),
    )
    e = openAt(base)
    check e.diagnosed("removed the side records of unknown instance b")
    check xferOn(base, "b").isNone
    check readFile(stateOf(base, "a-state") / "data") == "a's state"
    check e.view("a").isOk
    e.finish()

  test "[IMPL-DECISION I96] the commit's write fails: the source stays, nothing is created, MODULE_ERROR":
    if asRoot():
      skip()
      break
    let base = freshBase()
    var e = seeded(base)
    e.restart(base)
    let before = e.view("a").tryGet
    # The snapshot's temporary name is taken by a directory: every write fails.
    createDir(storeOf(base) / (SnapshotName & ".tmp"))
    let r = e.boot(
      @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv("a", "b")]
    )
    check r.isErr and r.error.code == ecModule
    check e.view("a").tryGet.execution == before.execution
    check e.view("b").isErr
    check xferOn(base, "b").isNone
    check readFile(stateOf(base, "a-state") / "data") == "a's state"
    check not dirExists(stateOf(base, "b-state"))
    e.finish()
    removeDir(storeOf(base) / (SnapshotName & ".tmp"))

  test "[RUN-1020] move from a retired instance: its tombstone's assignment is the source":
    let base = freshBase()
    var e = seeded(base)
    # Retirement refuses an instance the host configuration names.
    e.restart(base)
    check e.boot(@[]).isOk
    let (_, rc) = e.startClient("c")
    let v = e.view("a").tryGet
    let r = rcCall(
      rc,
      "retire_module",
      encode(
        LogosNSRuntimeControlRetireModuleRequest(
          target: LogosNSRuntimeModuleInstanceAddress(
            runtime_instance_id: e.runtimeInstanceId, module_instance_id: "a"
          ),
          expected_execution_revision: v.execution.revision,
        )
      ).tryGet,
    )
    check r.code == ecOk
    discard e.stop("c").tryGet
    e.restart(base)
    check e.boot(
      @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv("a", "b")]
    ).isOk
    check readFile(stateOf(base, "b-state") / "data") == "a's state"
    e.finish()

  test "[RUN-1020] [IMPL] move from a retired create_module instance: its tombstone keeps its state assignment":
    let base = freshBase()
    var cfg = pconfig(base)
    cfg.declarations = @[
      ModuleDeclaration(
        record: ModuleRecord(
          module: "holder_module", strategy: stDirectStatic, binding: "holder"
        ),
        persistentState: true,
      ),
      ModuleDeclaration(
        record: ModuleRecord(
          module: "stateless_module", strategy: stDirectStatic, binding: "holder"
        ),
        persistentState: false,
      ),
    ]
    var e = openEngine(cfg).tryGet
    check e.boot(@[]).isOk
    let (_, rc) = e.startClient("c")
    # Create one stateful and one stateless instance via create_module.
    let cr = rcCall(
      rc,
      "create_module",
      encode(
        LogosNSRuntimeControlCreateModuleRequest(
          module: "holder_module", request_key: "k-stateful"
        )
      ).tryGet,
    )
    check cr.code == ecOk
    let created = LogosNSRuntimeControlCreateModuleResponse.decode(cr.response).tryGet
    let cid = created.arm_Map_instance_module.instance
    let cass = e.view(cid).tryGet.stateAssignment.get
    check e.start(cid).tryGet.state == msReady
    writeFile(stateOf(base, cass) / "data", "created's state")
    check e.stop(cid).tryGet.state == msUnloaded

    let crNoState = rcCall(
      rc,
      "create_module",
      encode(
        LogosNSRuntimeControlCreateModuleRequest(
          module: "stateless_module", request_key: "k-stateless"
        )
      ).tryGet,
    )
    check crNoState.code == ecOk
    let statelessId = LogosNSRuntimeControlCreateModuleResponse.decode(
      crNoState.response
    ).tryGet.arm_Map_instance_module.instance

    # Retire both created instances.
    for targetId in [cid, statelessId]:
      let v = e.view(targetId).tryGet
      let rr = rcCall(
        rc,
        "retire_module",
        encode(
          LogosNSRuntimeControlRetireModuleRequest(
            target: LogosNSRuntimeModuleInstanceAddress(
              runtime_instance_id: e.runtimeInstanceId, module_instance_id: targetId
            ),
            expected_execution_revision: v.execution.revision,
          )
        ).tryGet,
      )
      check rr.code == ecOk

    # Stateful created instance kept a tombstone reserving its assignment;
    # stateless created instance left no tombstone.
    check retiredOf(base).anyIt(
      it.instance == cid and it.stateAssignment == Opt.some(cass)
    )
    check not retiredOf(base).anyIt(it.instance == statelessId)

    discard e.stop("c").tryGet
    e.restart(base)
    check e.boot(
      @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv(cid, "b")]
    ).isOk
    check readFile(stateOf(base, "b-state") / "data") == "created's state"
    e.finish()

  test "[RUN-0998] [IMPL] move from a live create_module instance retires it with a tombstone and transfers its state":
    let base = freshBase()
    var cfg = pconfig(base)
    cfg.declarations = @[
      ModuleDeclaration(
        record: ModuleRecord(
          module: "holder_module", strategy: stDirectStatic, binding: "holder"
        ),
        persistentState: true,
      )
    ]
    var e = openEngine(cfg).tryGet
    check e.boot(@[]).isOk
    let (_, rc) = e.startClient("c")
    let cr = rcCall(
      rc,
      "create_module",
      encode(
        LogosNSRuntimeControlCreateModuleRequest(
          module: "holder_module", request_key: "k-live"
        )
      ).tryGet,
    )
    check cr.code == ecOk
    let cid = LogosNSRuntimeControlCreateModuleResponse.decode(cr.response).tryGet.arm_Map_instance_module.instance
    let cass = e.view(cid).tryGet.stateAssignment.get
    check e.start(cid).tryGet.state == msReady
    writeFile(stateOf(base, cass) / "data", "live created state")
    check e.stop(cid).tryGet.state == msUnloaded
    discard e.stop("c").tryGet
    e.restart(base)
    check e.boot(
      @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv(cid, "b")]
    ).isOk
    check readFile(stateOf(base, "b-state") / "data") == "live created state"
    check retiredOf(base).anyIt(
      it.instance == cid and it.stateAssignment == Opt.some(cass)
    )
    e.finish()

  test "[RUN-0998] [RUN-0927] a hosted source whose restart lock file is absent is refused":
    when not (defined(posix) or defined(windows)):
      skip()
      break
    # `solo_hosted` came after the lock: a store from before it has neither flag. A
    # store that says both, no start and a host, contradicts itself.
    for (intent, flagged) in [
      (inStopped, false), (inStopped, true), (inUninitialized, true)
    ]:
      let base = freshBase()
      writeHosted(base, intent, soloHosted = flagged)
      var e = openAt(base)
      let before = storeBytes(base)
      let r = e.boot(
        @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv("a", "b")]
      )
      check r.isErr and r.error.code == ecNotReady
      check "restart lock is missing" in r.error.message
      check lockPath(base / "work", "a") in r.error.message
      check storeBytes(base) == before
      check dirExists(stateOf(base, "a-state"))
      check not dirExists(stateOf(base, "b-state"))
      e.finish()
      makeByHand(base / "work", lockPath(base / "work", "a"))
      e = openAt(base)
      check e.boot(
        @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv("a", "b")]
      ).isOk
      check readFile(stateOf(base, "b-state") / "data") == "a's state"
      e.finish()

  test "[RUN-0998] [RUN-0927] [IMPL-DECISION G1427] a hosted source that never accepted a start needs no restart lock":
    when not (defined(posix) or defined(windows)):
      skip()
      break
    let base = freshBase()
    writeHosted(base, inUninitialized)
    check not fileExists(lockPath(base / "work", "a"))
    var e = openAt(base)
    check e.boot(
      @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv("a", "b")]
    ).isOk
    check readFile(stateOf(base, "b-state") / "data") == "a's state"
    e.finish()

  test "[RUN-0998] [RUN-0927] [IMPL-DECISION G1427] a hosted target that never ran is moved again":
    when not (defined(posix) or defined(windows)):
      skip()
      break
    for started in [false, true]:
      let base = freshBase()
      writeHosted(base, inUninitialized)
      var e = openAt(base)
      check e.boot(
        @[BootstrapInstance(instance: "b", record: hosted("b-state"))], @[mv("a", "b")]
      ).isOk
      check fileExists(lockPath(base / "work", "b"))
      if started:
        # Accepted, so its intent is `requested`, and over before any host.
        check e.start("b").tryGet.state == msError
      e.finish()
      check stored(base).instances.anyIt(
        it.instance == "b" and not it.soloHosted and
          it.intent == (if started: inRequested else: inUninitialized)
      )
      e = openAt(base)
      let r = e.boot(
        @[BootstrapInstance(instance: "c", record: hosted("c-state"))], @[mv("b", "c")]
      )
      checkpoint("started: " & $started & (if r.isErr: ", " & r.error.message
        else: ""))
      check r.isOk
      if r.isOk:
        check readFile(stateOf(base, "c-state") / "data") == "a's state"
      e.finish()

  test "[RUN-0998] [IMPL-DECISION G1427] the restart lock of a new hosted instance cannot be made: nothing is created or moved":
    when not (defined(posix) or defined(windows)):
      skip()
      break
    let base = freshBase()
    writeHosted(base, inUninitialized)
    var e = openAt(base)
    let before = storeBytes(base)
    createDir(base / "work")
    writeFile(base / "work" / "hosts", "not a directory")
    let r = e.boot(
      @[BootstrapInstance(instance: "b", record: hosted("b-state"))], @[mv("a", "b")]
    )
    check r.isErr and r.error.code == ecModule
    if r.isErr:
      check "restart lock cannot be made" in r.error.message
    check storeBytes(base) == before
    check xferOn(base, "b").isNone
    check dirExists(stateOf(base, "a-state"))
    check not dirExists(stateOf(base, "b-state"))
    e.finish()
    removeFile(base / "work" / "hosts")
    e = openAt(base)
    check e.boot(
      @[BootstrapInstance(instance: "b", record: hosted("b-state"))], @[mv("a", "b")]
    ).isOk
    e.finish()

  test "[RUN-1020] [RUN-0927] [IMPL-DECISION G1430] the restart lock of a retired hosted source is asked as a live one's":
    when not (defined(posix) or defined(windows)):
      skip()
      break
    type Left = enum
      ended ## no Module Host is left when it is retired
      held ## what the module forked, say, still holds the lock
      lost ## the lock's file is gone, which says neither
      older ## held, and an older core retired it, which wrote no name

    for left in Left:
      checkpoint($left)
      let base = freshBase()
      writeHosted(base, inStopped, soloHosted = true)
      let lock = lockPath(base / "work", "a")
      # What a start leaves: the lock, held by nobody, in a folder of this user alone,
      # also where the folders above it are open to others.
      let (made, started) = takeHostLock(base / "work", "a")
      check made == loTaken
      closeLock(started)
      check fileExists(lock)
      var e = openAt(base)
      check e.boot(@[]).isOk
      let (_, rc) = e.startClient("c")
      var fd = InvalidHostLock
      if left in {held, older}:
        let (taken, got) = takeHostLock(base / "work", "a")
        check taken == loTaken
        fd = got
      elif left == lost:
        removeFile(lock)
      let r = rcCall(
        rc,
        "retire_module",
        encode(
          LogosNSRuntimeControlRetireModuleRequest(
            target: LogosNSRuntimeModuleInstanceAddress(
              runtime_instance_id: e.runtimeInstanceId, module_instance_id: "a"
            ),
            expected_execution_revision: e.view("a").tryGet.execution.revision,
          )
        ).tryGet,
      )
      check r.code == ecOk
      discard e.stop("c").tryGet
      e.finish()
      check retiredOf(base).mapIt(it.hostLocks) ==
        @[
          if left == ended:
            @[]
          else:
            @[lock.extractFilename]
        ]
      if left == ended:
        removeFile(lock) # it was asked in time
      elif left == older:
        var snap = stored(base)
        snap.retired[0].hostLocks.setLen(0)
        writeSnapshot(base, snap)
      let to = @[BootstrapInstance(instance: "b", record: holder("b-state"))]
      for mode in [tmMove, tmCopy]:
        if left == ended:
          break
        e = openAt(base)
        let refused = e.boot(to, @[StateTransfer(source: "a", target: "b", mode: mode)])
        check refused.isErr and refused.error.code == ecNotReady
        if refused.isErr:
          check lock in refused.error.message
          check (
            if left == lost: "a restart lock is missing"
            else: "may still hold the retired transfer source's state"
          ) in refused.error.message
        check dirExists(stateOf(base, "a-state"))
        check not dirExists(stateOf(base, "b-state"))
        e.finish()
      closeLock(fd)
      if left == lost:
        removeDir(base / "work" / "hosts") # the directory with it
        makeByHand(base / "work", lock)
      e = openAt(base)
      check e.boot(to, @[mv("a", "b")]).isOk
      check readFile(stateOf(base, "b-state") / "data") == "a's state"
      e.finish()
      check retiredOf(base).allIt(it.hostLocks.len == 0)

  test "[RUN-0998] [RUN-0927] a hosted source whose lock is held is refused until the holder ends":
    when not (defined(posix) or defined(windows)):
      skip()
      break
    let base = freshBase()
    let ep = 2_300_000'u64
    createDir(stateOf(base, "a-state"))
    writeFile(stateOf(base, "a-state") / "data", "a's state")
    var rec = holder("a-state")
    rec.strategy = stHostedDynamic
    rec.binding = ""
    rec.placement = "process"
    rec.artifact = ArtifactRecord(
      id: "holder", localPath: "/nonexistent/libholder.so", hashSuite: HashSuiteId
    )
    writeSnapshot(
      base,
      Snapshot(
        runtimeInstanceId: "rt-t20",
        epoch: ep,
        instances: @[
          StoredInstance(
            instance: "a",
            record: rec,
            state: msUnloaded,
            revision: (ep shl 32) + 1,
            intent: inUninitialized,
          )
        ],
      ),
    )
    # As a surviving Module Host of an earlier run would.
    let (taken, fd) = takeHostLock(base / "work", "a")
    check taken == loTaken
    var e = openAt(base)
    let r = e.boot(
      @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv("a", "b")]
    )
    check r.isErr and r.error.code == ecNotReady
    check "may still hold the transfer source's state" in r.error.message
    check lockPath(base / "work", "a") in r.error.message
    check dirExists(stateOf(base, "a-state"))
    e.finish()
    closeLock(fd)
    e = openAt(base)
    check e.boot(
      @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv("a", "b")]
    ).isOk
    check readFile(stateOf(base, "b-state") / "data") == "a's state"
    e.finish()

  test "[IMPL-DECISION I96] a target whose transferred directory is missing is not realized on an empty one":
    let base = freshBase()
    var e = seeded(base)
    e.restart(base)
    let b = BootstrapInstance(instance: "b", record: holder("b-state"))
    check e.boot(@[b], @[mv("a", "b")]).isOk
    e.finish()
    removeDir(stateOf(base, "b-state"))
    e = openAt(base)
    check e.boot(@[b]).isOk
    check e.diagnosed("the state directory of b is missing")
    let inits = holderInits.load
    let s = e.start("b")
    let failed =
      if s.isOk:
        s.get
      else:
        e.view("b").tryGet
    check failed.state == msError
    check failed.failure.get.kind == fkOther
    check e.diagnosed("the state transferred to b is missing")
    check holderInits.load == inits
    check not dirExists(stateOf(base, "b-state"))
    # Made by hand (restored from a backup), `b` starts.
    createDir(stateOf(base, "b-state"))
    check e.recover("b", e.view("b").tryGet.execution.revision).tryGet.state == msReady
    e.finish()

  test "[IMPL-DECISION I96] a retired target keeps its transfer record; a record of an unknown id is reaped":
    let base = freshBase()
    var e = seeded(base)
    e.restart(base)
    check e.boot(
      @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[mv("a", "b")]
    ).isOk
    e.restart(base)
    check e.boot(@[]).isOk
    let (_, rc) = e.startClient("c")
    let r = rcCall(
      rc,
      "retire_module",
      encode(
        LogosNSRuntimeControlRetireModuleRequest(
          target: LogosNSRuntimeModuleInstanceAddress(
            runtime_instance_id: e.runtimeInstanceId, module_instance_id: "b"
          ),
          expected_execution_revision: e.view("b").tryGet.execution.revision,
        )
      ).tryGet,
    )
    check r.code == ecOk
    discard e.stop("c").tryGet
    e.finish()
    putXfer(
      base,
      "zz",
      XferRecord(source: "q", sourceAssignment: "q-state", mode: tmMove, epoch: 1),
    )
    e = openAt(base)
    check xferOn(base, "b").isSome
    check xferOn(base, "zz").isNone
    e.finish()

# One bootstrap's records (G1435) ------------------------------------------------------

type Group = object ## A start after an update: what it finds, and what it is to make.
  base: string
  more: seq[BootstrapInstance]
  transfers: seq[StateTransfer]

proc groupConfig(base: string): EngineConfig =
  ## With permission settings for every instance.
  result = pconfig(base)
  result.permissions = testProfile
  for m in ["client_module", "holder_module"]:
    result.initialSettings.add(InitialSettings(module: m, permissions: @[ambient()]))

proc configured(id: string): BootstrapInstance =
  ## A hosted instance with a configuration, which never runs: it has all four files, its
  ## `cfg`, `prm` and, when its state was moved, `xfer` record, and its restart lock.
  let a = tunerAccepted()
  result = BootstrapInstance(
    instance: id, record: hosted(id & "-state"), configuration: Opt.some(a)
  )
  result.record.configuration = Opt.some(a.digest)

proc updated(sources: int, fresh = 1): Group =
  ## `sources` instances `a1`, … that an earlier start made, each with a state, and a
  ## configuration that replaces each by `b1`, … and adds `c1`, …
  result.base = freshBase()
  var old: seq[BootstrapInstance]
  for i in 1 .. sources:
    old.add(configured("a" & $i))
    createDir(stateOf(result.base, "a" & $i & "-state"))
    writeFile(stateOf(result.base, "a" & $i & "-state") / "data", "state " & $i)
    result.more.add(configured("b" & $i))
    result.transfers.add(mv("a" & $i, "b" & $i))
  for i in 1 .. fresh:
    result.more.add(configured("c" & $i))
  var e = openEngine(groupConfig(result.base)).tryGet
  check e.boot(old).isOk
  e.finish()

proc start(g: Group, base: string): (Engine, Result[InstanceView, EngineError]) =
  let e = openEngine(groupConfig(base)).tryGet
  (e, e.boot(g.more, g.transfers))

type Sides = seq[(string, string, string)]

proc sidesIn(base: string): Sides =
  ## Each side record: its instance, its file and its bytes.
  for f in walkDir(storeOf(base), relative = true):
    if f.path.endsWith(".cbor") and f.path != SnapshotName:
      let text = readFile(storeOf(base) / f.path)
      let side = LcnRsSide.decode(text.toOpenArrayByte(0, text.high)).tryGet
      result.add((side.instance, f.path, text))
  result.sort()

proc asText(bytes: openArray[byte]): string =
  for b in bytes:
    result.add(char(b))

proc isUpdated(g: Group, base: string) =
  ## The start made all of it: each new instance with its files, each source retired, its
  ## state moved.
  check storedIds(base) == sorted(g.more.mapIt(it.instance) & "orch")
  check retiredOf(base).mapIt(it.instance).sorted == g.transfers.mapIt(it.source).sorted
  let sides = sidesIn(base)
  for b in g.more:
    check sides.filterIt(it[0] == b.instance).len ==
      (if g.transfers.anyIt(it.target == b.instance): 3 else: 2)
    check fileExists(lockPath(base / "work", b.instance))
  for t in g.transfers:
    check sides.allIt(it[0] != t.source)
    check not dirExists(stateOf(base, t.source & "-state"))
    check readFile(stateOf(base, t.target & "-state") / "data") ==
      "state " & t.target[1 ..^ 1]
  check toSeq(walkDir(storeOf(base), relative = true)).allIt(
    not it.path.endsWith(TmpSuffix)
  )

suite "run.transfer.group: the records of one bootstrap go to the disk together (G1435)":
  teardown:
    refuseFlushesForTests(false)
    refuseWritesForTests(false)
    noteDiskForTests(false)
    leftover()

  proc cutEverywhere(g: Group, disk: var Disk, ops: seq[DiskOp], old, fresh: Sides) =
    ## Each image that a power cut after any of `ops` may leave: whoever the state names
    ## has all of its files, with the bytes that were meant, before anything opens them.
    ## `old` and `fresh` are the records before and after. A start on some of the images
    ## ends as one without a cut.
    let
      targets = g.more.mapIt(it.instance)
      sources = g.transfers.mapIt(it.source)
      at = work / "cut"
    var
      rng = initRand(1435)
      isNew = 0
      isOld = 0
      cuts = 0
    for i in 0 .. ops.len:
      if i > 0:
        disk.apply(ops[i - 1])
      for image in disk.images(rng):
        inc cuts
        checkpoint "image " & $cuts & ", after " & $i & " of " & $ops.len & " operations"
        let (isThere, bytes) = image.bytesAt("store" / SnapshotName)
        check isThere or sources.len == 0
        var ids: seq[string]
        if isThere:
          let snap = decodeSnapshot(bytes)
          check snap.isOk
          if snap.isErr:
            continue
          ids = snap.get.instances.mapIt(it.instance)
        let hasNew = targets[0] in ids
        check targets.allIt((it in ids) == hasNew)
        check sources.allIt((it in ids) != hasNew)
        if hasNew:
          inc isNew
        else:
          inc isOld
        for (instance, name, text) in (if hasNew: fresh else: old):
          if instance in targets or instance in sources:
            let (isRecord, found) = image.bytesAt("store" / name)
            if instance in ids and (not isRecord or found.asText != text):
              checkpoint "the record " & name & " of " & instance
              fail()
        for id in ids:
          if (id in targets or id in sources) and
              not image.bytesAt("work" / "hosts" / lockName(id)).isThere:
            checkpoint "the lock of " & id
            fail()
        # A start costs some writes.
        if cuts mod (if Slow > 1: 60 else: 20) == 0:
          image.putUnder(at)
          let (again, r) = g.start(at)
          check r.isOk
          again.finish()
          g.isUpdated(at)
    echo "  ",
      cuts, " images, ", isOld, " old and ", isNew, " new, of ", ops.len, " operations"
    check isOld > 50 and isNew > 10
    removeDir(at)

  test "[RUN-0631] [IMPL-DECISION G1435] a power cut at any moment of a start after an update leaves the old state or the new one, whole, and the next start ends as one without a cut":
    let g = updated(sources = 2)
    let old = sidesIn(g.base)
    var disk = loadDisk(g.base)
    var e = openEngine(groupConfig(g.base)).tryGet
    noteDiskForTests(true)
    check e.boot(g.more, g.transfers).isOk
    let ops = notedDiskForTests()
    noteDiskForTests(false)
    e.finish()
    g.isUpdated(g.base)
    g.cutEverywhere(disk, ops, old, sidesIn(g.base))

  test "[RUN-0631] [IMPL-DECISION G1435] the same for the first instances of all, when a start before was killed and left names that no flush has covered":
    let g = Group(base: freshBase(), more: @[configured("c1"), configured("c2")])
    var e = openEngine(groupConfig(g.base)).tryGet
    createDir(g.base / "work") # the host's own
    let old = sidesIn(g.base)
    var disk = loadDisk(g.base)
    noteDiskForTests(true)
    # The killed start came to its first lock file, and made the directory for it.
    check makeHostLockFile(g.base / "work", "c1").isSome
    check e.boot(g.more).isOk
    let ops = notedDiskForTests()
    noteDiskForTests(false)
    e.finish()
    g.isUpdated(g.base)
    g.cutEverywhere(disk, ops, old, sidesIn(g.base))

  test "[IMPL-DECISION G1435] a lock that is made outside a start has the names of its directories flushed too, when a killed process had made those":
    when defined(posix):
      let workDir = freshBase() / "work"
      createDir(workDir / "hosts")
      for make in [makeHostLock, makeGroupLock]:
        noteDiskForTests(true)
        check make(workDir, "one")
        let ops = notedDiskForTests()
        noteDiskForTests(false)
        for dir in [workDir / "hosts", workDir]:
          check ops.anyIt(it.kind == doFlushDir and it.path == dir)
    else:
      skip()

  test "[RUN-0633] [IMPL-DECISION G1435] a write or a flush that fails at any point of it makes nothing and retires nothing, and the next start makes all of it":
    for flushes in [false, true]:
      var
        after = 0
        refused = 0
      while true:
        let g = updated(sources = 2)
        let before = sidesIn(g.base)
        let hadStates = contents(g.base / "state")
        var e = openEngine(groupConfig(g.base)).tryGet
        let listed = e.list.mapIt(it.instance)
        if flushes:
          refuseFlushesForTests(true, after)
        else:
          refuseWritesForTests(true, after)
        let r = e.boot(g.more, g.transfers)
        refuseFlushesForTests(false)
        refuseWritesForTests(false)
        let isMade = e.view("b1").isOk
        if not isMade:
          inc refused
          check r.isErr and r.error.code == ecModule
          # The inventory in its old order.
          check e.list.mapIt(it.instance) == listed
          check e.view("b2").isErr and e.view("c1").isErr
          check sidesIn(g.base) == before
          check contents(g.base / "state") == hadStates
          check toSeq(walkDir(storeOf(g.base), relative = true)).allIt(
            not it.path.endsWith(TmpSuffix)
          )
        else:
          # The moves' flush, or the orchestration instance's own first write.
          check r.isErr
        e.finish()
        check ("b1" in storedIds(g.base)) == isMade
        let (again, s) = g.start(g.base)
        check s.isOk
        again.finish()
        g.isUpdated(g.base)
        if isMade:
          break
        inc after
      # Writes: eight records and the state. Flushes: one or more for the records, those of
      # the three directories and the two of the state write; on Windows none of a directory.
      checkpoint $refused & " refused starts"
      check refused >= (if flushes: 5 else: 9)

  test "[IMPL-DECISION G1435] a refused instance, the last of them, leaves those before it unmade and the transfers unmade":
    let g = updated(sources = 2)
    let before = (sidesIn(g.base), contents(g.base / "state"), storedIds(g.base))
    var e = openEngine(groupConfig(g.base)).tryGet
    var bad = configured("d")
    bad.instance = 'i'.repeat(200)
    let r = e.boot(g.more & bad, g.transfers)
    check r.isErr and r.error.code == ecInvalidParams
    for id in ["b1", "b2", "c1", "orch"]:
      check e.view(id).isOk == (id == "orch")
    check e.view("a1").isOk and e.view("a2").isOk
    e.finish()
    check (sidesIn(g.base), contents(g.base / "state"), storedIds(g.base)) == before
    let (again, s) = g.start(g.base)
    check s.isOk
    again.finish()
    g.isUpdated(g.base)

  test "[IMPL-DECISION G1435] how many flushes a start after an update takes":
    proc flushesOf(sources, fresh: int): int =
      let g = updated(sources, fresh)
      var e = openEngine(groupConfig(g.base)).tryGet
      let before = flushesForTests()
      let began = getMonoTime()
      check e.boot(g.more, g.transfers).isOk
      result = flushesForTests() - before
      echo "  ",
        sources,
        " moved and ",
        fresh,
        " new: ",
        result,
        " flushes, ",
        (getMonoTime() - began).inMilliseconds,
        " ms"
      e.finish()
      g.isUpdated(g.base)

    # The group: its records, and one flush each for the store's directory, that of the
    # locks, its parent and the state root. Then four state writes: its own, and three
    # that start the orchestration instance.
    const StateWrites = 4 * 2
    let few = flushesOf(1, 1) # 5 records
    let many = flushesOf(3, 3) # 15 records
    when defined(windows):
      # A flush and a rename written through for each record, and none for a directory.
      check few <= 2 * 5 + StateWrites and many - few == 2 * 10
    elif defined(macosx):
      # On APFS one flush serves all records. Elsewhere each has its own.
      check (few <= 1 + 4 + StateWrites and many == few) or
        (few <= 5 + 4 + StateWrites and many - few == 10)
    else:
      check few <= 5 + 4 + StateWrites and many - few == 10

# Copy (part 7b) -----------------------------------------------------------------------

proc cp(source, target: string, maxBytes = 0'u64): StateTransfer =
  StateTransfer(source: source, target: target, mode: tmCopy, maxBytes: maxBytes)

proc reserved(base: string): seq[string] =
  ## The names in `state_root` only a transfer or a purge makes.
  var found: seq[string] = @[]
  for f in walkDir(base / "state", relative = true):
    if isReserved(f.path):
      found.add(f.path)
  found

suite "run.transfer: a replacement instance filled by copy (I96; RUNTIME l.3411-3418)":
  teardown:
    leftover()

  test "[RUN-0998] [RUN-1020] copy: the source's directory is unchanged; a copy from the retired source rolls back":
    when not (defined(posix) or defined(windows)):
      let base = freshBase()
      var e = seeded(base)
      e.restart(base)
      let r = e.boot(
        @[BootstrapInstance(instance: "b", record: holder("b-state"))], @[cp("a", "b")]
      )
      check r.isErr and r.error.code == ecModule
      check "not supported on this platform" in r.error.message
      check e.view("a").isOk
      e.finish()
    else:
      let base = freshBase()
      var e = seeded(base)
      createDir(stateOf(base, "a-state") / "sub" / "deeper")
      writeFile(stateOf(base, "a-state") / "sub" / "deeper" / "leaf", "leaf")
      writeFile(stateOf(base, "a-state") / "empty", "")
      setFilePermissions(
        stateOf(base, "a-state") / "sub" / "deeper" / "leaf", {fpUserRead}
      )
      let leafPerms =
        getFilePermissions(stateOf(base, "a-state") / "sub" / "deeper" / "leaf")
      let before = contents(stateOf(base, "a-state"))
      e.restart(base)
      let b = BootstrapInstance(instance: "b", record: holder("b-state"))
      check e.boot(@[b], @[cp("a", "b")]).isOk
      check e.view("a").isErr
      check retiredOf(base).anyIt(
        it.instance == "a" and it.stateAssignment == Opt.some("a-state")
      )
      check contents(stateOf(base, "a-state")) == before
      check contents(stateOf(base, "b-state")) == before
      check getFilePermissions(stateOf(base, "b-state") / "sub" / "deeper" / "leaf") ==
        leafPerms
      let x = xferOn(base, "b").get
      check x.mode == tmCopy
      check x.files == 4 # data, inits, empty, leaf
      check x.bytes == uint64(before.mapIt(it[1].len).foldl(a + b, 0))
      check e.diagnosed(
        "state transfer: a (a-state) to b (b-state), copy, " & $x.bytes &
          " bytes in 4 files"
      )
      check reserved(base).len == 0
      # `b` runs and writes; `a`'s directory stays as it was.
      check e.start("b").tryGet.state == msReady
      check readFile(stateOf(base, "b-state") / "inits") == "init\ninit\n"
      check contents(stateOf(base, "a-state")) == before
      check e.stop("b").tryGet.state == msUnloaded
      # Rolling back: `c` from the retired `a` gets the state as it was.
      e.restart(base)
      let c = BootstrapInstance(instance: "c", record: holder("c-state"))
      check e.boot(@[b, c], @[cp("a", "c")]).isOk
      check contents(stateOf(base, "c-state")) == before
      check xferOn(base, "c").get.source == "a"
      e.finish()

  test "[IMPL-DECISION I96] copy refusals: other entries are INVALID_PARAMS, bounds MODULE_ERROR; nothing is staged":
    when not (defined(posix) or defined(windows)):
      skip()
      break
    let base = freshBase()
    var e = seeded(base)
    e.finish()
    let b = BootstrapInstance(instance: "b", record: holder("b-state"))
    proc refused(t: StateTransfer, code: ErrorCode, text: string): bool =
      let e = openAt(base)
      let before = storeBytes(base)
      let r = e.boot(@[b], @[t])
      let same = storeBytes(base) == before
      e.finish()
      result =
        r.isErr and r.error.code == code and text in r.error.message and same and
        reserved(base).len == 0 and not dirExists(stateOf(base, "b-state")) and
        xferOn(base, "b").isNone
      if not result:
        echo "refused: ", r

    # A symbolic link (or Windows directory junction) inside, named by its relative path.
    createDir(stateOf(base, "a-state") / "sub")
    when defined(windows):
      createDir(base / "target-dir")
      doAssert execCmd(
        "cmd /c mklink /J " & quoteShell(stateOf(base, "a-state") / "sub" / "ln") & " " &
          quoteShell(base / "target-dir")
      ) == 0
    else:
      createSymlink(
        stateOf(base, "a-state") / "data", stateOf(base, "a-state") / "sub" / "ln"
      )
    check refused(
      cp("a", "b"), ecInvalidParams, "other than a directory or a regular file: sub/ln"
    )
    when defined(windows):
      doAssert execCmd(
        "cmd /c rmdir " & quoteShell(stateOf(base, "a-state") / "sub" / "ln")
      ) == 0
    else:
      removeFile(stateOf(base, "a-state") / "sub" / "ln")
    when defined(posix):
      # A FIFO. Where the system refuses one (Android's adb shell), the check is
      # left out and the log says so.
      if fifoRefused(stateOf(base, "a-state") / "sub" / "pipe"):
        echo "  left out: a FIFO, which this process may not make (EACCES)"
      else:
        check refused(cp("a", "b"), ecInvalidParams, "sub/pipe")
        removeFile(stateOf(base, "a-state") / "sub" / "pipe")
    # Over `max_bytes`: `data` and `inits` hold 14 bytes.
    check refused(cp("a", "b", 13), ecModule, "more than max_bytes (13)")
    # Deeper than `MaxTransferDepth`.
    var deep = stateOf(base, "a-state") / "sub"
    for i in 0 ..< MaxTransferDepth:
      deep = deep / "d"
    createDir(deep)
    check refused(
      cp("a", "b"), ecModule, "deeper than " & $MaxTransferDepth & " levels"
    )
    removeDir(stateOf(base, "a-state") / "sub")
    # Within the bounds, exactly, it applies.
    e = openAt(base)
    check e.boot(@[b], @[cp("a", "b", 14)]).isOk
    check readFile(stateOf(base, "b-state") / "data") == "a's state"
    e.finish()

  test "[IMPL-DECISION I96] a copy that cannot read a file: the staging is removed, nothing is committed, MODULE_ERROR":
    when not (defined(posix) or defined(windows)):
      skip()
      break
    when defined(posix):
      if asRoot():
        skip()
        break
    let base = freshBase()
    var e = seeded(base)
    e.finish()
    let secret = stateOf(base, "a-state") / "secret"
    writeFile(secret, "unreadable")
    when defined(windows):
      var holdH: uint = 0
      doAssert winLockExclusiveOpen(cstring(secret), 0, addr holdH) == 0
    else:
      setMode(secret, 0)
    let b = BootstrapInstance(instance: "b", record: holder("b-state"))
    e = openAt(base)
    let before = storeBytes(base)
    let r = e.boot(@[b], @[cp("a", "b")])
    check r.isErr and r.error.code == ecModule
    check "cannot open secret" in r.error.message
    check storeBytes(base) == before
    check reserved(base).len == 0
    check not dirExists(stateOf(base, "b-state"))
    check e.view("a").isOk and e.view("b").isErr
    check xferOn(base, "b").isNone
    e.finish()
    # Readable again, the next start applies it.
    when defined(windows):
      discard winCloseHandle(holdH)
    else:
      setMode(secret, 0o600)
    e = openAt(base)
    check e.boot(@[b], @[cp("a", "b")]).isOk
    check readFile(stateOf(base, "b-state") / "secret") == "unreadable"
    e.finish()

  test "[IMPL-DECISION I96] crash completion for copy: a committed staging is renamed; an uncommitted one and a purge's are removed; other names are kept":
    when not (defined(posix) or defined(windows)):
      skip()
      break
    let base = freshBase()
    var e = seeded(base)
    e.restart(base)
    let b = BootstrapInstance(instance: "b", record: holder("b-state"))
    check e.boot(@[b], @[cp("a", "b")]).isOk
    e.finish()
    # As if the commit had happened and the rename had not.
    moveDir(stateOf(base, "b-state"), stateOf(base, stagingName("b-state")))
    # An uncommitted copy's staging, an interrupted purge, an operator's name.
    createDir(stateOf(base, stagingName("z-state")) / "half")
    writeFile(stateOf(base, stagingName("z-state")) / "half" / "f", "x")
    createDir(stateOf(base, PurgePrefix & "0123456789abcdef"))
    createDir(stateOf(base, "operator-notes"))
    e = openAt(base)
    check e.boot(@[b]).isOk
    check e.diagnosed("completed the state transfer to b")
    check readFile(stateOf(base, "b-state") / "data") == "a's state"
    check reserved(base).len == 0
    check dirExists(stateOf(base, "operator-notes"))
    check dirExists(stateOf(base, "a-state"))
    e.finish()

when defined(posix) or defined(windows):
  suite "run.transfer: a start after a purge (G1524)":
    teardown:
      stopPurgeForTests(0)
      leftover()

    proc purge(base, instance: string): bool =
      purgeState(storeOf(base), base / "state", instance = Opt.some(instance)).isOk

    proc withRetired(base: string): BootstrapInstance =
      ## `a` is retired and its state is there; `b`, configured, has a copy.
      var e = seeded(base)
      e.restart(base)
      result = BootstrapInstance(instance: "b", record: holder("b-state"))
      check e.boot(@[result], @[cp("a", "b")]).isOk
      e.finish()

    test "[IMPL-DECISION G1524] a purge that ended before its record: the next start puts the directory back; after it: the next start removes it, and the record stays":
      for step in [1, 2]:
        checkpoint "after step " & $step
        let
          base = freshBase()
          b = withRetired(base)
          dir = stateOf(base, "a-state")
        stopPurgeForTests(step)
        check not base.purge("a")
        stopPurgeForTests(0)
        check reserved(base) == @[purgingName("a-state")]
        var e = openAt(base)
        check e.boot(@[b]).isOk
        check reserved(base).len == 0
        let a = retiredOf(base).filterIt(it.instance == "a")[0]
        check a.stateAssignment == Opt.some("a-state")
        if step == 1:
          check e.diagnosed("put " & dir & " back")
          check readFile(dir / "data") == "a's state"
          check a.purgedAt.isNone
          check e.retiredStates.tryGet.anyIt(it.instance == "a" and it.present)
        else:
          check e.diagnosed("finished the purge of " & dir)
          check not dirExists(dir)
          check a.purgedAt.isSome
        check readFile(stateOf(base, "b-state") / "data") == "a's state"
        # The Runtime's own writes keep it.
        check e.start("b").tryGet.state == msReady
        check e.stop("b").tryGet.state == msUnloaded
        e.restart(base)
        check retiredOf(base).filterIt(it.instance == "a")[0].purgedAt == a.purgedAt
        e.finish()

    test "[IMPL-DECISION G1524] the directory of an interrupted purge stays as it is while its state has another one; the start says so":
      let
        base = freshBase()
        b = withRetired(base)
        dir = stateOf(base, "a-state")
      stopPurgeForTests(1)
      check not base.purge("a")
      stopPurgeForTests(0)
      createDir(dir)
      var e = openAt(base)
      check e.boot(@[b]).isOk
      check e.diagnosed(dir & " is there again")
      check readFile(stateOf(base, purgingName("a-state")) / "data") == "a's state"
      check dirExists(dir)
      e.finish()

    test "[IMPL-DECISION G1524] a state whose purge ended before its record can go to another instance in the very next start; after the record that is refused":
      for step in [1, 2]:
        checkpoint "after step " & $step
        let
          base = freshBase()
          b = withRetired(base)
          c = BootstrapInstance(instance: "c", record: holder("c-state"))
        stopPurgeForTests(step)
        check not base.purge("a")
        stopPurgeForTests(0)
        var e = openAt(base)
        let booted = e.boot(@[b, c], @[mv("a", "c")])
        check booted.isOk == (step == 1)
        if booted.isOk:
          check readFile(stateOf(base, "c-state") / "data") == "a's state"
          check not dirExists(stateOf(base, "a-state"))
          check e.start("c").tryGet.state == msReady
          check e.stop("c").tryGet.state == msUnloaded
        else:
          check booted.error.code == ecInvalidParams
          check "has no state directory" in booted.error.message
          check not dirExists(stateOf(base, "c-state"))
        check reserved(base).len == 0
        e.finish()

    test "[IMPL-DECISION G1524] the record of a name that no instance had goes when an instance takes the name":
      let base = freshBase()
      var e = seeded(base)
      e.finish()
      createDir(stateOf(base, "old-state"))
      check purgeState(
        storeOf(base), base / "state", assignment = Opt.some("old-state")
      ).tryGet.removed
      check stored(base).purged.mapIt(it.assignment) == @["old-state"]
      let a = BootstrapInstance(instance: "a", record: holder("a-state"))
      e = openAt(base)
      check e.boot(@[a]).isOk
      check stored(base).purged.len == 1
      e.finish()
      let c = BootstrapInstance(instance: "c", record: holder("old-state"))
      e = openAt(base)
      check e.boot(@[a, c]).isOk
      check stored(base).purged.len == 0
      check e.start("c").tryGet.state == msReady
      check e.stop("c").tryGet.state == msUnloaded
      e.restart(base)
      # `c` goes, and its state is there: no purge of an earlier one is said of it.
      let d = BootstrapInstance(instance: "d", record: holder("d-state"))
      check e.boot(@[a, d], @[cp("c", "d")]).isOk
      let was = retiredOf(base).filterIt(it.instance == "c")
      check was.len == 1 and was[0].purgedAt.isNone
      check stored(base).purged.len == 0
      e.finish()

    test "[RUN-1194] [IMPL-DECISION G1524] a purge between a completed shutdown and the next start leaves the shutdown a completed one":
      for isPurged in [false, true]:
        let
          base = freshBase()
          ep = 2_300_000'u64
        createDir(base / "state")
        createDir(stateOf(base, "r-state"))
        writeSnapshot(
          base,
          Snapshot(
            runtimeInstanceId: "rt-purge",
            epoch: ep,
            instances: @[
              StoredInstance(
                instance: "x",
                record: holder("x-state"),
                state: msStopping,
                failure: Opt.some(
                  Failure(kind: fkCleanupTimeout, reason: "the stop deadline passed")
                ),
                revision: (ep shl 32) + 9,
                intent: inRequested,
                intentRevision: (ep shl 32) + 2,
                origin: hostOrigin(),
                enforced: Opt.some(Failure(kind: fkAuthorityRevoked)),
              )
            ],
            retired: @[RetiredId(instance: "r", stateAssignment: Opt.some("r-state"))],
            completedShutdown: true,
          ),
        )
        if isPurged:
          check base.purge("r")
        var e = openAt(base)
        let v = e.view("x").tryGet
        check v.state == msUnloaded and v.failure.get.kind == fkAuthorityRevoked
        check retiredOf(base)[0].purgedAt.isSome == isPurged
        check not stored(base).completedShutdown
        e.finish()
