## Persistent Runtime state across engine restarts (`runtime/engine.nim`,
## `runtime/store.nim`; DECISIONS I82): every change is written before it is
## exposed or its attempt runs, revisions after a restart pass every earlier
## one, a failed write holds changes back without delaying withdrawal, and
## identities, intent, origins and state assignments stay with their
## instances. Static modules only: the route fixture's consumer and meter,
## plus `keeper_module`, which records the state directory it is given and
## what the store shows when it starts.

import
  std/[
    algorithm, atomics, monotimes, os, osproc, random, sequtils, strtabs, strutils,
    times, typedthreads,
  ]
when defined(posix):
  import std/posix
import unittest2
import logos_sdk_common/testing/[hosttools, repopaths]
from ../src/logos_core/directstatic import DirectStaticOnly
from ../src/logos_core/durable import
  refuseWritesForTests, setFlushDelayForTests, writesForTests
import ../src/logos_core/runtime/[engine, store, store_types]
from logos_sdk_common/base/logtext import ForeignTextLimit
from logos_sdk_common/pins import HashSuiteId
import logos_sdk_common/abi/types
import logos_sdk_common/cbor
import logos_sdk_common/crypto/blake3
import logos_sdk_common/commitment
import logos_sdk_common/iface/[accept, outcome, surface]
import logos_sdk_common/codegen/common_types
import
  logos_sdk_common/testing/kitruntime,
  logos_sdk/testing/kitbuild,
  ./support/withoutloader
import logos_sdk/testing/fixtures/meter_impl
import logos_sdk/testing/generated/meter_module_calls

let
  repo = repoRoot(1)
  work = scratchBase(repo / "build") / "persist" / kitVariant
  killedBase = getEnv("LCN_PERSIST_RUN")
    ## This program run once more, as a Runtime in this directory that a test kills
if killedBase.len == 0:
  removeDir(work)
  createDir(work)

include ./support/routefixture

# The keeper module --------------------------------------------------------------------

var
  keeperInits, keeperDestroys: Atomic[int]
  keeperHold: Atomic[bool] ## `_MODULE_destroy` waits while true
  keeperDestroyCalls: Atomic[int] ## destroys begun
  seenDir: array[1024, char] ## the state directory of the latest initialization
  seenDirLen: Atomic[int]
  probe: array[1024, char] ## a store file `keeper` reads at initialization
  probeLen: Atomic[int]
  probeLoaded: Atomic[int]
    ## at the latest initialization: keeper instances the store showed `loaded`
    ## with `requested` intent, or -1

proc keeperName(): cstring {.cdecl.} =
  "keeper_module"

proc keeperInit(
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
    if probeLen.load > 0:
      var path = newString(probeLen.load)
      for i in 0 ..< path.len:
        path[i] = probe[i]
      var n = -1
      try:
        let text = readFile(path)
        let snap = decodeSnapshot(text.toOpenArrayByte(0, text.high))
        if snap.isOk:
          n = 0
          for s in snap.get.instances:
            if s.record.module == "keeper_module" and s.state == msLoaded and
                s.intent == inRequested:
              inc n
      except CatchableError:
        discard
      probeLoaded.store(n)
  keeperInits += 1
  outContext[] = cast[ptr LogosModuleContext](allocShared0(16))

proc keeperDestroy(module: ptr LogosModuleContext) {.cdecl.} =
  keeperDestroyCalls += 1
  while keeperHold.load:
    sleep(1)
  keeperDestroys += 1
  deallocShared(module)

proc keeperTable(): seq[(string, pointer)] =
  @[
    ("logos_keeper_module_MODULE_name", cast[pointer](keeperName)),
    ("logos_keeper_module_MODULE_init", cast[pointer](keeperInit)),
    ("logos_keeper_module_MODULE_destroy", cast[pointer](keeperDestroy)),
  ]

func keeper(assignment = Opt.none(string)): ModuleRecord =
  ModuleRecord(
    module: "keeper_module",
    strategy: stDirectStatic,
    binding: "keeper",
    stateAssignment: assignment,
  )

proc lastDir(): string =
  result = newString(seenDirLen.load)
  for i in 0 ..< result.len:
    result[i] = seenDir[i]

proc probeStore(path: string) =
  for i, c in path:
    probe[i] = c
  probeLen.store(path.len)

# Persistent engines ---------------------------------------------------------------------

var bases = 0

proc freshBase(): string =
  inc bases
  work / ("p" & $bases)

proc storeOf(base: string): string =
  base / "store"

proc pconfig(base: string, policy = allowAll(), budget = 0'u64): EngineConfig =
  result = config(policy, @[checkStaticRegistration("keeper", keeperTable()).tryGet])
  result.runtimeInstanceId = ""
  result.storeDir = Opt.some(storeOf(base))
  result.stateRoot = Opt.some(base / "state")
  result.revisionBudget = budget

proc openAt(base: string, policy = allowAll(), budget = 0'u64): Engine =
  openEngine(pconfig(base, policy, budget)).tryGet

proc stored(base: string): Snapshot =
  let text = readFile(storeOf(base) / SnapshotName)
  decodeSnapshot(text.toOpenArrayByte(0, text.high)).tryGet

proc storedOf(base, instance: string): StoredInstance =
  for s in stored(base).instances:
    if s.instance == instance:
      return s
  check false

proc restart(e: var Engine, base: string, policy = allowAll()) =
  e.finish()
  e = openAt(base, policy)

proc writeSnapshot(base: string, snap: Snapshot) =
  var (s, _) = openStore(storeOf(base)).tryGet
  s.write(snap).tryGet
  s.close()

proc setMode(dir: string, mode: int) =
  when defined(posix):
    doAssert chmod(cstring(dir), Mode(mode)) == 0

proc asRoot(): bool =
  when defined(posix):
    getuid() == 0
  else:
    true

proc diagnosed(e: Engine, text: string): bool =
  e.diagnostics.anyIt(text in it)

var
  startReply: Atomic[int] ## the state `startOn` got, or -1; -2 while it waits
  recovered: Atomic[int] ## what `recoverOn` got [G1397]
  streaming: Atomic[bool] ## the streams of the [G1397] bound go on

proc startOn(arg: (Engine, string)) {.thread.} =
  let r = arg[0].start(arg[1])
  startReply.store(
    if r.isOk:
      ord(r.get.state)
    else:
      -1
  )

func hexOf(d: array[32, byte]): string =
  for b in d:
    result.add(toHex(int(b), 2).toLowerAscii)

func dynRecord(
    hash: array[32, byte], id = "dyn", path = "/nonexistent/dyn.lib"
): ModuleRecord =
  ModuleRecord(
    module: "dyn_module",
    strategy: stDirectDynamic,
    artifact:
      ArtifactRecord(id: id, localPath: path, hash: hash, hashSuite: HashSuiteId),
  )

func hashOf(b: byte): array[32, byte] =
  result[0] = b

proc retainDyn(base: string, instances: openArray[(string, ModuleRecord)]) =
  ## A store retaining each `(id, record)`, never started.
  var kept: seq[StoredInstance]
  for i, (id, r) in instances:
    kept.add(
      StoredInstance(
        instance: id,
        record: r,
        state: msUnloaded,
        revision: (5'u64 shl 32) + uint64(i + 1),
        intent: inUninitialized,
      )
    )
  writeSnapshot(base, Snapshot(runtimeInstanceId: "rt-g505", epoch: 5, instances: kept))

proc adopting(base: string, listed: seq[string]): Engine =
  ## [G505] An engine whose host lists `listed` in `artifact_adoption`.
  var c = pconfig(base)
  c.artifactAdoption = listed
  openEngine(c).tryGet

proc bootWith(
    e: Engine, more: seq[BootstrapInstance]
): Result[InstanceView, EngineError] =
  e.bootstrap(@[BootstrapInstance(instance: "orch", record: client())] & more, "orch")

func prefixOf(id: string): string =
  ## The random part of a Runtime-assigned name: `m-<32 hex>-<n>`.
  id[2 .. 33]

const
  Unclean = "the Runtime ended without completing shutdown"
  NotPersisted = "the execution state could not be persisted"

# Tests ----------------------------------------------------------------------------------

# A Runtime that a test kills ------------------------------------------------------------

const
  KilledInstances = 6
  KilledThreads = 4

proc shownFile(base: string, by: int): string =
  ## What was seen of the Runtime: by 0 its exposed changes, by the others the answers
  ## that one thread got. A line is an instance, a revision and a state.
  base / ("shown-" & $by)

type Restless = object
  e: Engine
  base: string
  by: int
  seed: int

proc restless(p: Restless) {.thread.} =
  ## Starts and stops until the process ends; notes each answer once it has it.
  {.cast(gcsafe).}:
    var rng = initRand(p.seed)
    try:
      let f = open(shownFile(p.base, p.by), fmAppend)
      while true:
        let id = "k" & $rng.rand(1 .. KilledInstances)
        let r =
          if rng.rand(1) == 0:
            p.e.start(id)
          else:
            p.e.stop(id)
        if r.isOk:
          let v = r.get
          f.write(v.instance & " " & $v.execution.revision & " " & $ord(v.state) & "\n")
          f.flushFile()
    except IOError:
      discard

proc runToBeKilled(base: string) =
  logExposedForTests(shownFile(base, 0))
  let e = openAt(base)
  for i in 1 .. KilledInstances:
    if e.view("k" & $i).isErr:
      discard e.create(keeper(), "k" & $i).tryGet
  setFlushDelayForTests(2)
  writeFile(base / "running", "")
  var threads: array[KilledThreads, Thread[Restless]]
  for i, t in threads.mpairs:
    createThread(
      t,
      restless,
      Restless(e: e, base: base, by: i + 1, seed: getCurrentProcessId() + i),
    )
  joinThreads(threads)

if killedBase.len > 0:
  runToBeKilled(killedBase)
  quit(1)

suite "run.persist: execution state across a restart (RUNTIME §9.3 l.3364-3371)":
  test "[RUN-0631] [RUN-1183] [RUN-1196] a change is in the store before it is exposed or its attempt runs":
    let base = freshBase()
    var e = openAt(base)
    let v = e.create(keeper(), "k1").tryGet
    check storedOf(base, "k1").revision == v.execution.revision
    check storedOf(base, "k1").state == msUnloaded
    # The attempt starts only once the store shows it accepted.
    probeStore(storeOf(base) / SnapshotName)
    let s = e.start("k1").tryGet
    probeLen.store(0)
    check probeLoaded.load == 1
    check s.state == msReady
    check storedOf(base, "k1").state == msReady
    check storedOf(base, "k1").revision == s.execution.revision
    check storedOf(base, "k1").intent == inRequested
    let t = e.stop("k1").tryGet
    check storedOf(base, "k1").state == msUnloaded
    check storedOf(base, "k1").revision == t.execution.revision
    check storedOf(base, "k1").intent == inStopped
    # Every exposed change of k1: positive revisions, none past the store's.
    let last = storedOf(base, "k1").revision
    var previous = 0'u64
    for c in e.changes.withoutLoader:
      check c.view.execution.revision > previous
      check c.view.execution.revision <= last
      previous = c.view.execution.revision
    e.finish()

  test "[RUN-0632] after a restart every revision passes the values exposed before, a restored older store included":
    let base = freshBase()
    var e = openAt(base)
    discard e.create(keeper(), "k1").tryGet
    let older = readFile(storeOf(base) / SnapshotName)
    discard e.start("k1").tryGet
    discard e.stop("k1").tryGet
    var exposed = 0'u64
    for c in e.changes:
      exposed = max(exposed, c.view.execution.revision)
    e.restart(base)
    let first = e.view("k1").tryGet.execution.revision
    check first > exposed
    discard e.start("k1").tryGet
    for c in e.changes:
      exposed = max(exposed, c.view.execution.revision)
    let epoch2 = stored(base).epoch
    e.finish()
    # [IMPL] A store restored from a backup: the wall clock carries the epoch
    # past every run since, once it has passed theirs (docs/HOST-CONFIG.md).
    check waitUntil(
      proc(): bool =
        uint64(getTime().toUnix) > epoch2
    )
    writeFile(storeOf(base) / SnapshotName, older)
    e = openAt(base)
    check e.view("k1").tryGet.execution.revision > exposed
    e.finish()

  test "[RUN-0633] [TXT-0158] [IMPL] a failed write holds changes back and refuses new attempts, and withdrawal does not wait":
    if asRoot():
      skip()
    else:
      let base = freshBase()
      var e = openAt(base)
      let (c, rc) = e.startClient("c")
      discard c
      let m = e.started(meter(), "m")
      let route = rc.routeId("r")
      let k3 = e.started(keeper(), "k3")
      discard e.create(keeper(), "k2").tryGet
      let k2 = e.view("k2").tryGet
      let entries = e.changes.len
      let destroyedBefore = destroyed.load
      setMode(storeOf(base), 0o500)
      # A new attempt is refused, and nothing changes.
      let r = e.start("k2")
      check r.isErr and r.error.code == ecModule
      check e.view("k2").tryGet.execution == k2.execution
      check e.changes.len == entries
      check e.diagnosed(NotPersisted)
      # [I95 amended 2026-11-16] A failed requirement: logosd logs it as a
      # warning.
      check e.diagnosticsAfter(0).entries.anyIt(it.warn and NotPersisted in it.text)
      # [SPEC RUNTIME l.1812, row 7] Through Runtime Control the same.
      let viaRc = rc.lifecycle("start_module", "keeper_module", Opt.some("k2"))
      check viaRc.code == ecModule and NotPersisted in viaRc.message
      check e.view("k2").tryGet.execution == k2.execution
      check e.changes.len == entries
      # A stop still withdraws and cleans at once; its answer is MODULE_ERROR.
      let s = e.stop("m")
      check s.isErr and s.error.code == ecModule and NotPersisted in s.error.message
      check destroyed.load == destroyedBefore + 1
      check e.routes.filterIt(it.route == route)[0].state.kind ==
        LogosNSRuntimeControlRouteStateKind.Failed
      # Observers see the last written state.
      check e.view("m").tryGet.state == msReady
      check e.view("m").tryGet.execution == m.execution
      # A reported failure still takes effect.
      check e.reportFailure("k3", k3.attempt).isOk
      check e.view("k3").tryGet.state == msReady
      check e.changes.len == entries
      # The store comes back: the next write, at most a second later, exposes
      # each change held back once.
      setMode(storeOf(base), 0o700)
      check waitUntil(
        proc(): bool =
          e.view("m").tryGet.state == msUnloaded
      )
      check e.view("k3").tryGet.state == msError
      let after = e.changes[entries ..^ 1]
      check after.len == 2
      check after.mapIt(it.view.instance).toSeq.len == 2
      check e.diagnosed("persisted again")
      check e.diagnosticsAfter(0).entries.anyIt(
        not it.warn and "persisted again" in it.text
      )
      check e.start("k2").tryGet.state == msReady
      # A shutdown whose final state cannot be written says so.
      setMode(storeOf(base), 0o500)
      e.requestShutdown()
      let w = e.awaitShutdown()
      check w.isErr and w.error.code == ecModule and NotPersisted in w.error.message
      setMode(storeOf(base), 0o700)
      check e.close()
      # The last state written showed k2 ready: an unclean end (G193).
      e = openAt(base)
      check e.view("k2").tryGet.state == msError
      check e.view("k2").tryGet.failure.get.reason == Unclean
      e.finish()

  test "[IMPL] [I95 amended 2026-11-16] diagnostics read with a cursor: numbered, one line each, text the Runtime did not write cut and attributed, and those the ring dropped counted (RUNTIME l.1149)":
    let base = freshBase()
    var e = openAt(base)
    discard e.create(keeper(), "k2").tryGet
    let (before, missed) = e.diagnosticsAfter(0)
    check missed == 0
    var cursor = (if before.len > 0: before[^1].serial else: 0'u64)
    check e.diagnosticsAfter(cursor).entries.len == 0
    # One line however the text breaks it; cut, quoted and attributed.
    e.diagnoseForTests(
      "first\nlogosd[1]: error: forged\r\x1b[2J\xc2\x9b" & repeat('x', 400), "k2", 1
    )
    var (got, dropped) = e.diagnosticsAfter(cursor)
    check dropped == 0
    check got.len == 1
    if got.len == 1:
      let t = got[0].text
      checkpoint(t)
      check got[0].serial == cursor + 1
      check not got[0].warn
      check "first logosd[1]: error: forged" in t
      check t.allIt(it >= ' ' and it != '\x7f')
      check "\xc2\x9b" notin t
      check t.endsWith("...\" (text from k2)")
      check t.len < ForeignTextLimit + 100
      cursor = got[0].serial
    # A wrap: the ring keeps `MaxDiagnostics`, and the reader learns how many
    # after its cursor it dropped.
    e.diagnoseForTests("filler", "k2", MaxDiagnostics + 5)
    (got, dropped) = e.diagnosticsAfter(cursor)
    check dropped >= 5
    check got.len == MaxDiagnostics
    if got.len > 0:
      check got[0].serial == cursor + dropped + 1
      check got[^1].serial - got[0].serial == uint64(MaxDiagnostics - 1)
      check e.diagnosticsAfter(got[^1].serial) ==
        (entries: newSeq[Diagnostic](), overwritten: 0'u64)
      # A cursor past the end reads nothing.
      check e.diagnosticsAfter(high(uint64)).entries.len == 0
    e.finish()

  test "[RUN-0631] [RUN-0633] [IMPL] ready is written before it is exposed; until then the instance stays loaded":
    if asRoot():
      skip()
    else:
      let base = freshBase()
      var e = openAt(base)
      discard e.create(slow(), "s").tryGet
      slowGate.store(true)
      startReply.store(-2)
      var t: Thread[(Engine, string)]
      createThread(t, startOn, (e, "s"))
      check waitUntil(
        proc(): bool =
          e.view("s").tryGet.state == msLoaded
      )
      setMode(storeOf(base), 0o500)
      slowGate.store(false)
      check waitUntil(
        proc(): bool =
          e.diagnosed(NotPersisted)
      )
      sleep(300)
      check e.view("s").tryGet.state == msLoaded
      check startReply.load == -2
      setMode(storeOf(base), 0o700)
      joinThread(t)
      check startReply.load == ord(msReady)
      check storedOf(base, "s").state == msReady
      e.finish()

  test "[RUN-0633] [IMPL] the startup deadline ends an attempt whose ready cannot be written":
    if asRoot():
      skip()
    else:
      let base = freshBase()
      var cfg = pconfig(base)
      cfg.startupDeadline = initDuration(milliseconds = 1500)
      var e = openEngine(cfg).tryGet
      discard e.create(slow(), "s").tryGet
      slowGate.store(true)
      startReply.store(-2)
      var t: Thread[(Engine, string)]
      createThread(t, startOn, (e, "s"))
      check waitUntil(
        proc(): bool =
          e.view("s").tryGet.state == msLoaded
      )
      setMode(storeOf(base), 0o500)
      slowGate.store(false)
      joinThread(t)
      check startReply.load == -1 # MODULE_ERROR: the failure is not written
      setMode(storeOf(base), 0o700)
      # `error` comes before the abandoned attempt's cleanup ends; a start
      # until then is NOT_READY.
      check waitUntil(
        proc(): bool =
          e.view("s").tryGet.state == msError and not e.cleanupPending("s")
      )
      check e.view("s").tryGet.failure.get.kind == fkStartupTimeout
      check e.start("s").tryGet.state == msReady
      e.finish()

  test "[RUN-0633] [TXT-0158] [IMPL] an exhausted revision refuses new attempts, not their withdrawal":
    let base = freshBase()
    var e = openAt(base, budget = 4)
    let (_, rc) = e.startClient("c")
    discard e.create(keeper(), "k").tryGet
    check e.start("k").tryGet.state == msReady
    check e.stop("k").tryGet.state == msUnloaded
    let r = e.start("k")
    check r.isErr and r.error.code == ecModule and "exhausted" in r.error.message
    # [SPEC RUNTIME l.1812, row 7] Through Runtime Control the same.
    let viaRc = rc.lifecycle("start_module", "keeper_module", Opt.some("k"))
    check viaRc.code == ecModule and "exhausted" in viaRc.message
    check e.view("k").tryGet.execution.intent == inStopped
    # A new start brings a new epoch, and the budget is whole again.
    e.restart(base)
    check e.start("k").tryGet.state == msReady
    e.finish()

  test "[IMPL-DECISION G160] [RUN-0258] [RUN-0486] [RUN-0919] [RUN-0920] [RUN-0921] [RUN-0924] [RUN-1103] a configured instance keeps its id while its declaration facts are equal":
    let base = freshBase()
    var old = keeper(Opt.some("gone-state"))
    var k1 = keeper()
    k1.requestedPermissions = @[
      RequestedPermission(
        permission: "net", constraints: encodeCbor(cbor(1'u64)), reason: Opt.some("a")
      )
    ]
    writeSnapshot(
      base,
      Snapshot(
        runtimeInstanceId: "rt-g160",
        epoch: 7,
        instances: @[
          StoredInstance(
            instance: "k1",
            record: k1,
            state: msUnloaded,
            revision: (7'u64 shl 32) + 3,
            intent: inUninitialized,
          )
        ],
        retired: @[RetiredId(instance: "gone", stateAssignment: Opt.some("gone-state"))],
      ),
    )
    let before = storedOf(base, "k1").record
    proc boot(more: seq[BootstrapInstance]): Result[InstanceView, EngineError] =
      let e = openAt(base)
      result = e.bootstrap(
        @[BootstrapInstance(instance: "orch", record: client())] & more, "orch"
      )
      e.finish()

    # A retired id cannot come back.
    let gone = boot(@[BootstrapInstance(instance: "gone", record: keeper())])
    check gone.isErr and gone.error.code == ecInvalidParams
    check "gone was retired" in gone.error.message
    # Nor can the assignment a retired instance keeps.
    let held = boot(@[BootstrapInstance(instance: "k9", record: old)])
    check held.isErr and held.error.code == ecInvalidParams
    check "held by gone" in held.error.message
    # Other facts of a static instance: not refused but mismatched [SPEC
    # RUNTIME l.1319-1321; M14]; the retained record stays.
    var changed = k1
    changed.requires =
      @[ProviderRequirement(contract: meterRoot, cardinality: cardSingle)]
    let differs = boot(@[BootstrapInstance(instance: "k1", record: changed)])
    check differs.isOk
    check recordBytes(storedOf(base, "k1").record) == recordBytes(before)
    # Equal facts: the same instance, which takes the configured reason.
    var reason = k1
    reason.requestedPermissions[0].reason = Opt.some("another reason")
    check boot(@[BootstrapInstance(instance: "k1", record: reason)]).isOk
    check storedOf(base, "k1").record.requestedPermissions[0].reason ==
      Opt.some("another reason")
    check stored(base).runtimeInstanceId == "rt-g160"
    # [RUN-0258] R l.1303 adds `extends` to the preserved facts: the stored
    # record carries it, an equal set keeps the instance's facts equal, and a
    # changed set is a changed declaration fact (the retained record stays).
    let base2 = freshBase()
    var earlier, other: Digest
    earlier[0] = 1
    other[0] = 2
    var k2 = keeper()
    k2.primaryContract = Opt.some(meterRoot)
    k2.extends = @[earlier]
    writeSnapshot(
      base2,
      Snapshot(
        runtimeInstanceId: "rt-g160-extends",
        epoch: 2,
        instances: @[
          StoredInstance(
            instance: "k2",
            providerId: "p-g160-k2",
            record: k2,
            state: msUnloaded,
            revision: (2'u64 shl 32) + 1,
            intent: inUninitialized,
          )
        ],
      ),
    )
    let kept = storedOf(base2, "k2").record
    check kept.extends == @[earlier]
    proc boot2(r: ModuleRecord): Result[InstanceView, EngineError] =
      let e = openAt(base2)
      result = e.bootstrap(
        @[
          BootstrapInstance(instance: "orch", record: client()),
          BootstrapInstance(instance: "k2", record: r),
        ],
        "orch",
      )
      e.finish()

    var same = k2
    check factBytes(same) == factBytes(kept)
    check boot2(same).isOk
    check storedOf(base2, "k2").providerId == "p-g160-k2"
    var moved = k2
    moved.extends = @[earlier, other]
    check factBytes(moved) != factBytes(kept)
    check boot2(moved).isOk
    check recordBytes(storedOf(base2, "k2").record) == recordBytes(kept)
    # A record without `extends` keeps the bytes it had before P8.
    check toRs(keeper()).extends.isNone and toRs(k2).extends.isSome

  test "[IMPL-DECISION G160] [RUN-1103] a retained dynamic instance whose configured facts changed is still refused, naming it (P5 reading B4: l.1319-1322 name static bindings only)":
    let base = freshBase()
    var hash: array[32, byte]
    hash[0] = 9
    let dyn = ModuleRecord(
      module: "dyn_module",
      strategy: stDirectDynamic,
      artifact: ArtifactRecord(
        id: "dyn", localPath: "/nonexistent/dyn.lib", hash: hash, hashSuite: HashSuiteId
      ),
    )
    writeSnapshot(
      base,
      Snapshot(
        runtimeInstanceId: "rt-b4",
        epoch: 3,
        instances: @[
          StoredInstance(
            instance: "d1",
            record: dyn,
            state: msUnloaded,
            revision: (3'u64 shl 32) + 1,
            intent: inUninitialized,
          )
        ],
      ),
    )
    var changed = dyn
    changed.primaryContract = Opt.some(meterRoot)
    let e = openAt(base)
    let r = e.bootstrap(
      @[
        BootstrapInstance(instance: "orch", record: client()),
        BootstrapInstance(instance: "d1", record: changed),
      ],
      "orch",
    )
    check r.isErr and r.error.code == ecInvalidParams and
      "instance d1" in r.error.message
    e.finish()
    check recordBytes(storedOf(base, "d1").record) == recordBytes(dyn)

  test "[IMPL-DECISION G505] a listed dynamic instance whose facts differ only in the artifact hash is adopted: one write advancing its revision, one diagnostic naming both digests, an upgrade and a downgrade; a restart after it writes nothing":
    let base = freshBase()
    let (h1, h2) = (hashOf(1), hashOf(2))
    retainDyn(base, [("d1", dynRecord(h1))])
    let r0 = storedOf(base, "d1").revision
    proc adopt(
        hash: array[32, byte], path = "/nonexistent/dyn.lib"
    ): (Result[InstanceView, EngineError], seq[string]) =
      let e = adopting(base, @["d1"])
      let r = e.bootWith(
        @[BootstrapInstance(instance: "d1", record: dynRecord(hash, path = path))]
      )
      result = (r, e.diagnostics.filterIt("adopted" in it))
      e.finish()

    # An upgrade, with a new place too: the record takes both.
    let (up, upLines) = adopt(h2, "/nonexistent/dyn-2.lib")
    check up.isOk
    let afterUp = storedOf(base, "d1")
    check afterUp.record.artifact.hash == h2
    check afterUp.record.artifact.localPath == "/nonexistent/dyn-2.lib"
    check afterUp.revision > r0
    check upLines ==
      @[
        "instance d1 adopted artifact dyn with digest " & hexOf(h2) & " in place of " &
          hexOf(h1)
      ]
    # The same configuration again is a normal start: no line, and the record as it was
    # (each open moves every revision past the earlier ones, RUN-0632).
    let (again, againLines) = adopt(h2, "/nonexistent/dyn-2.lib")
    check again.isOk and againLines.len == 0
    check recordBytes(storedOf(base, "d1").record) == recordBytes(afterUp.record)
    # A downgrade is the same assertion, the other way.
    let (down, downLines) = adopt(h1)
    check down.isOk
    check storedOf(base, "d1").record.artifact.hash == h1
    check storedOf(base, "d1").revision > afterUp.revision
    check downLines ==
      @[
        "instance d1 adopted artifact dyn with digest " & hexOf(h1) & " in place of " &
          hexOf(h2)
      ]

  test "[IMPL-DECISION G505] [IMPL-DECISION G160] adoption takes a new hash only: another changed fact, another artifact id, or an unlisted instance is refused, and the stored record is unchanged":
    let base = freshBase()
    let (h1, h2) = (hashOf(1), hashOf(2))
    retainDyn(base, [("d1", dynRecord(h1)), ("d2", dynRecord(h1))])
    let kept1 = recordBytes(storedOf(base, "d1").record)
    let kept2 = recordBytes(storedOf(base, "d2").record)
    proc refusal(instance: string, r: ModuleRecord): string =
      let e = adopting(base, @["d1"])
      let got = e.bootWith(@[BootstrapInstance(instance: instance, record: r)])
      check got.isErr
      if got.isErr:
        check got.error.code == ecInvalidParams
        result = got.error.message
      check e.diagnostics.filterIt("adopted" in it).len == 0
      e.finish()

    let differs =
      "the configured declaration of instance d1 differs from the retained one"
    let inPlace =
      differs &
      " beyond its artifact hash; this session cannot be upgraded in place (G505)"
    var contract = dynRecord(h2)
    contract.primaryContract = Opt.some(meterRoot)
    var requires = dynRecord(h2)
    requires.requires =
      @[ProviderRequirement(contract: meterRoot, cardinality: cardSingle)]
    var permissions = dynRecord(h2)
    permissions.requestedPermissions =
      @[RequestedPermission(permission: "net", constraints: encodeCbor(cbor(1'u64)))]
    var configured = dynRecord(h2)
    var binding: Digest
    binding[0] = 7
    configured.configuration = Opt.some(binding)
    var suite = dynRecord(h2)
    suite.artifact.hashSuite = "logos.hash-suite.other"
    var placement = dynRecord(h2)
    placement.strategy = stHostedDynamic
    placement.placement = "process"
    for (what, r) in [
      ("primary_contract", contract),
      ("requires", requires),
      ("requested_permissions", permissions),
      ("the configuration binding", configured),
      ("hash_suite", suite),
      ("the strategy", placement),
    ]:
      checkpoint what
      check refusal("d1", r) == inPlace
      check recordBytes(storedOf(base, "d1").record) == kept1
    # Another artifact id, with or without a new hash: both ids are named.
    for hash in [h1, h2]:
      check refusal("d1", dynRecord(hash, id = "dyn2")) ==
        differs & ": the configured artifact id is dyn2, the retained one dyn"
    check recordBytes(storedOf(base, "d1").record) == kept1
    # An instance the host does not list keeps G160's refusal.
    check refusal("d2", dynRecord(h2)) ==
      "the configured declaration of instance d2 differs from the retained one"
    check recordBytes(storedOf(base, "d2").record) == kept2

  test "[IMPL-DECISION G505] [RUN-1030] an adopted consumer-only record gets no provider record from a library that exports a call surface, and a Loader refusal names the hash the record expects":
    when deviceTarget or DirectStaticOnly:
      skipWithout "direct_dynamic, which a direct-static build refuses (G900), and module libraries the host's nim builds"
    else:
      # lcn_call's shape: no contract fact, so the provider check passes over what
      # the module exports (RUNTIME §8 l.1350-1351).
      let lib = buildKitLibrary("sensor_impl.nim", "persensor")
      let base = freshBase()
      createDir(base)
      let src = base / ("sensor" & LibraryExtension)
      copyFile(lib, src)
      proc digest(path: string): array[32, byte] =
        var h: Blake3Hasher
        h.init()
        let bytes = readFile(path)
        h.update(bytes.toOpenArrayByte(0, bytes.high))
        h.finish()

      proc sensor(hash: array[32, byte]): ModuleRecord =
        ModuleRecord(
          module: "sensor_module",
          strategy: stDirectDynamic,
          artifact: ArtifactRecord(
            id: "sensor", localPath: src, hash: hash, hashSuite: HashSuiteId
          ),
        )

      let real = digest(src)
      retainDyn(base, [("s1", sensor(hashOf(3)))])
      var e = adopting(base, @["s1"])
      check e.bootWith(@[BootstrapInstance(instance: "s1", record: sensor(real))]).isOk
      check e.diagnosed(
        "instance s1 adopted artifact sensor with digest " & hexOf(real)
      )
      let v = e.start("s1").tryGet
      check v.state == msReady
      check not v.provider
      check storedOf(base, "s1").providerId == ""
      e.finish()
      # The bytes change after the record took their hash: the Loader refuses them,
      # naming the hash it expected.
      let f = open(src, fmAppend)
      f.write("x")
      f.close()
      e = adopting(base, @["s1"])
      check e.bootWith(@[BootstrapInstance(instance: "s1", record: sensor(real))]).isOk
      let failed = e.start("s1").tryGet
      check failed.failure.isSome
      if failed.failure.isSome:
        check failed.failure.get.loader == lecArtifactIntegrityFailed
        check (
          "the accepted digest " & hexOf(real) & "; they hash to " & hexOf(digest(src))
        ) in failed.failure.get.reason
      # The host's log has it too.
      check e.diagnosed(
        "the realization of s1 failed: loader-artifact-integrity-failed: "
      )
      check e.diagnosed("the accepted digest " & hexOf(real))
      e.finish()

  test "[RUN-0922] [RUN-0947] [RUN-0948] [RUN-0949] names made after a restart never repeat earlier ones":
    let base = freshBase()
    var e = openAt(base)
    var earlier: seq[string]
    let (c, rc) = e.startClient()
    let m = e.started(meter())
    earlier.add(m.instance)
    earlier.add(m.providerId)
    let route = rc.routeId("r")
    for i in 0 ..< 3:
      let v = e.create(meter()).tryGet
      earlier.add(v.instance)
      earlier.add(v.providerId)
    let decisions = e.answers.mapIt(it.decisionId)
    let firstPrefix = prefixOf(earlier[0])
    e.restart(base)
    var later: seq[string]
    for i in 0 ..< 100:
      let v = e.create(meter()).tryGet
      later.add(v.instance)
      later.add(v.providerId)
    for id in later:
      check id notin earlier
      check prefixOf(id) != firstPrefix
    # The consumer comes back with a new binding; its old route id is unknown,
    # and nothing revived it.
    check e.start(c.instance).tryGet.state == msReady
    let rc2 = cast[ptr LogosRuntimeControlBinding](clients[
      (clientInits.load - 1) mod MaxClients
    ].load)
    check rc2.renew("r2", route).code == ecNotAuthorised
    check e.routes.allIt(it.route != route)
    check e.start(m.instance).tryGet.state == msReady
    let fresh = rc2.establish("r3", provider = Opt.some(providerAddress(m.providerId)))
    check fresh.code == ecOk
    check fresh.routesOf.routes[0].route != route
    for d in e.answers.mapIt(it.decisionId):
      check d notin decisions
      check d.startsWith("d-") and d[2 .. 33] != decisions[0][2 .. 33]
    e.finish()

  test "[RUN-0931] [RUN-0932] [RUN-0933] [RUN-0934] provider ids stay with their instance":
    let base = freshBase()
    var e = openAt(base)
    let m = e.started(meter(), "m")
    let p = m.providerId
    check p.len > 0
    discard e.stop("m").tryGet
    check e.start("m").tryGet.providerId == p
    let v = e.view("m").tryGet
    check e.reportFailure("m", v.attempt).isOk
    check waitUntil(
      proc(): bool =
        e.view("m").tryGet.state == msError and not e.cleanupPending("m")
    )
    let r = e.recover("m", e.view("m").tryGet.execution.revision).tryGet
    check r.state == msReady and r.providerId == p
    e.restart(base)
    check e.view("m").tryGet.providerId == p
    check e.start("m").tryGet.providerId == p
    let n = e.create(meter(), "n").tryGet
    check n.providerId.len > 0 and n.providerId != p
    e.finish()

  test "[RUN-0270] [RUN-0271] [RUN-0272] [RUN-0273] [RUN-0274] [RUN-0275] [RUN-0276] [RUN-0924] [LDR-0039] a state assignment stays with its instance across a restart (RUN-0923)":
    let base = freshBase()
    var e = openAt(base)
    discard e.create(keeper(Opt.some("k1-state")), "k1").tryGet
    check e.start("k1").tryGet.state == msReady
    let dir = lastDir()
    check dir == base / "state" / "k1-state"
    e.restart(base)
    check e.start("k1").tryGet.state == msReady
    check lastDir() == dir
    check readFile(dir / "inits") == "init\ninit\n"
    # The same module name attaches nothing; the assignment is not shared.
    check e.started(keeper(), "k2").state == msReady
    check lastDir() == ""
    let shared = e.create(keeper(Opt.some("k1-state")), "k3")
    check shared.isErr and shared.error.code == ecInvalidParams
    e.finish()

  test "[RUN-0999] [RUN-0924] a configured instance with the module name, binding and contract of a retained one gets none of its state":
    let base = freshBase()
    let orch = BootstrapInstance(instance: "orch", record: client())
    var e = openAt(base)
    check e.bootstrap(
      @[orch, BootstrapInstance(instance: "a", record: keeper(Opt.some("a-state")))],
      "orch",
    ).isOk
    check e.start("a").tryGet.state == msReady
    let aDir = lastDir()
    check aDir == base / "state" / "a-state"
    writeFile(aDir / "data", "a's state")
    proc contents(dir: string): seq[(string, string)] =
      for f in walkDirRec(dir, relative = true):
        result.add((f, readFile(dir / f)))
      result.sort()

    let before = contents(aDir)
    e.restart(base)
    # `a` is no longer configured (it stays retained); `b` is, with the same
    # module name, binding and (absent) primary contract and its own assignment.
    check e.bootstrap(
      @[orch, BootstrapInstance(instance: "b", record: keeper(Opt.some("b-state")))],
      "orch",
    ).isOk
    check e.start("b").tryGet.state == msReady
    let bDir = lastDir()
    check bDir == base / "state" / "b-state"
    # Empty when `b` was initialized: only its own first write is there.
    check contents(bDir) == @[("inits", "init\n")]
    check contents(aDir) == before
    check e.view("a").tryGet.state == msUnloaded
    e.finish()

  test "[RUN-0646] intent, its revision and its origin survive a restart (RUN-0923)":
    let base = freshBase()
    var e = openAt(base)
    let (c, rc) = e.startClient("c")
    discard e.create(keeper(), "k1").tryGet
    check rc.lifecycle("start_module", "keeper_module", Opt.some("k1")).code == ecOk
    discard e.started(keeper(), "k2")
    discard e.stop("k2").tryGet
    let before = @[e.view("c").tryGet, e.view("k1").tryGet, e.view("k2").tryGet]
    e.restart(base)
    let after = @[e.view("c").tryGet, e.view("k1").tryGet, e.view("k2").tryGet]
    for i in 0 ..< 3:
      check after[i].execution.intent == before[i].execution.intent
      check after[i].execution.intentRevision == before[i].execution.intentRevision
    check after[0].intentOrigin.host
    check after[1].intentOrigin.instance == c.instance
    check after[2].execution.intent == inStopped
    check after[2].execution.intentRevision.isNone
    for v in after:
      check v.state == msUnloaded
    e.finish()

  test "[RUN-1194] [RUN-1195] an unclean end leaves error with host-terminated, intent kept, and nothing to clean":
    let base = freshBase()
    let ep = 1_000_000'u64
    proc inst(id: string, s: ModuleState, intent: Intent): StoredInstance =
      result = StoredInstance(
        instance: id,
        record: keeper(),
        state: s,
        revision: (ep shl 32) + 9,
        intent: intent,
      )
      if intent == inRequested:
        result.intentRevision = (ep shl 32) + 2
        result.origin = hostOrigin()

    var e5 = inst("e", msError, inRequested)
    e5.failure = Opt.some(Failure(kind: fkStartupTimeout, reason: "slow"))
    writeSnapshot(
      base,
      Snapshot(
        runtimeInstanceId: "rt-g193",
        epoch: ep,
        instances: @[
          inst("r", msReady, inRequested),
          inst("l", msLoaded, inRequested),
          inst("s", msStopping, inStopped),
          e5,
          inst("u", msUnloaded, inUninitialized),
        ],
      ),
    )
    let inits = keeperInits.load
    var e = openAt(base)
    for id in ["r", "l", "s"]:
      let v = e.view(id).tryGet
      check v.state == msError
      check v.failure.get.kind == fkHostTerminated and v.failure.get.reason == Unclean
      check v.execution.revision > (ep + 1) shl 32
    check e.view("r").tryGet.execution.intentRevision == Opt.some((ep shl 32) + 2)
    check e.view("s").tryGet.execution.intent == inStopped
    check e.view("e").tryGet.failure.get.kind == fkStartupTimeout
    check e.view("u").tryGet.state == msUnloaded
    # Nothing ran; each can be started or recovered at once.
    check keeperInits.load == inits
    for id in ["r", "l", "e"]:
      check e.recover(id, e.view(id).tryGet.execution.revision).tryGet.state == msReady
    check e.start("s").tryGet.state == msReady
    check e.start("u").tryGet.state == msReady
    check e.view("r").tryGet.execution.intentRevision == Opt.some((ep shl 32) + 2)
    e.finish()

  test "[RUN-1030] [RUN-1103] a retained static instance no longer configured has no facts to compare, so it is not realized; configured again with the same facts it starts from its stored record (P5 reading B5)":
    let base = freshBase()
    var e = openAt(base)
    let configured = @[
      BootstrapInstance(instance: "orch", record: client()),
      BootstrapInstance(instance: "k1", record: keeper(Opt.some("k1-a"))),
    ]
    check e.bootstrap(configured, "orch").isOk
    e.restart(base)
    check e.bootstrap(@[BootstrapInstance(instance: "orch", record: client())], "orch").isOk
    # [SPEC RUNTIME l.1321] Nothing supplies its declaration facts this run.
    let r = e.start("k1")
    check r.isErr and r.error.code == ecNotReady
    var v = e.view("k1").tryGet
    check v.state == msUnloaded and v.failure.get.kind == fkStaticBindingMismatch
    check v.execution.intent == inRequested
    e.restart(base)
    check e.bootstrap(configured, "orch").isOk
    v = e.start("k1").tryGet
    check v.state == msReady and v.failure.isNone
    check lastDir() == base / "state" / "k1-a"
    e.finish()

  test "[RUN-0698] [RUN-0646] [RUN-1108] [RUN-1109] [IMPL-DECISION G191] bootstrap resumes host-origin orchestration and re-establishes any other":
    let base = freshBase()
    var e = openAt(base)
    let first = e.bootstrap(
      @[BootstrapInstance(instance: "orch", record: client())], "orch"
    ).tryGet
    let revision = first.execution.intentRevision
    e.restart(base)
    let resumed = e.bootstrap(
      @[BootstrapInstance(instance: "orch", record: client())], "orch"
    ).tryGet
    check resumed.state == msReady
    check resumed.execution.intentRevision == revision
    check resumed.intentOrigin.host
    check not e.diagnosed("re-established")
    discard e.stop("orch").tryGet
    e.restart(base)
    let again = e.bootstrap(
      @[BootstrapInstance(instance: "orch", record: client())], "orch"
    ).tryGet
    check again.state == msReady
    check again.execution.intentRevision.get > revision.get
    check again.intentOrigin.host
    check e.diagnosed("re-established orchestration whose intent was stopped")
    e.finish()

  test "[TXT-0168] [IMPL-DECISION G192] the store keeps the Runtime's identity":
    let base = freshBase()
    var e = openAt(base)
    let id = e.runtimeInstanceId
    check id.len == 36 and id[14] == '4'
    e.restart(base)
    check e.runtimeInstanceId == id
    # One store, one engine.
    let second = openEngine(pconfig(base))
    check second.isErr and second.error.code == ecModule
    check "in use" in second.error.message
    e.finish()
    # Another configured identity is refused, and nothing is written.
    let bytes = readFile(storeOf(base) / SnapshotName)
    var other = pconfig(base)
    other.runtimeInstanceId = "rt-other"
    let r = openEngine(other)
    check r.isErr and r.error.code == ecInvalidParams
    check readFile(storeOf(base) / SnapshotName) == bytes
    # A new store takes the configured identity.
    var named = pconfig(freshBase())
    named.runtimeInstanceId = "rt-named"
    e = openEngine(named).tryGet
    check e.runtimeInstanceId == "rt-named"
    e.finish()

  test "[RUN-0697] [RUN-0693] the engine restarts nothing on its own":
    let base = freshBase()
    var e = openAt(base)
    let k = e.started(keeper(), "k")
    let inits = keeperInits.load
    check e.reportFailure("k", k.attempt).isOk
    check waitUntil(
      proc(): bool =
        e.view("k").tryGet.state == msError
    )
    sleep(1200)
    check e.view("k").tryGet.state == msError
    check keeperInits.load == inits
    # Nor after a restart: retained `requested` intent waits for orchestration.
    e.restart(base)
    sleep(1200)
    check e.view("k").tryGet.state == msError
    check e.view("k").tryGet.execution.intent == inRequested
    check keeperInits.load == inits
    e.finish()

suite "run.persist: the completed-shutdown record (RUNTIME l.3634-3637, l.3702, l.3732) [IMPL-DECISION G357]":
  setup:
    keeperHold.store(false)

  test "[RUN-1200] [TXT-0583] [TXT-0312] [IMPL-DECISION G357] at shutdown expiry a release the ordering held is initiated and every instance still stopping reports cleanup-timeout; a restart from that store completes their stops":
    let base = freshBase()
    var cfg = pconfig(base)
    cfg.ordering = @[("a", "b")]
    cfg.shutdownGrace = initDuration(milliseconds = 300 * Slow)
    var e = openEngine(cfg).tryGet
    discard e.started(keeper(), "a")
    discard e.started(keeper(), "b")
    let calls = keeperDestroyCalls.load
    keeperHold.store(true)
    e.shutdown()
    # `b`, the dependent, was released first and its destroy is held, so the
    # ordering held `a` back until the grace ended; then `a`'s release was
    # initiated anyway (l.3732), and it overran too (releases are
    # asynchronous). Both stay `stopping` with `cleanup-timeout` (l.3702).
    check waitUntil(
      proc(): bool =
        keeperDestroyCalls.load == calls + 2
    )
    for id in ["a", "b"]:
      let v = e.view(id).tryGet
      check v.state == msStopping and v.failure.get.kind == fkCleanupTimeout
      check v.execution.intent == inRequested
    let r = e.awaitShutdown()
    check r.isErr and r.error.code == ecModule
    check "a" in r.error.message and "b" in r.error.message
    check "is requested: the host process must end" in r.error.message
    # The last snapshot of the completed shutdown carries the record, beside
    # the `stopping` records.
    check stored(base).completedShutdown
    check storedOf(base, "a").state == msStopping
    check storedOf(base, "b").state == msStopping
    let atShutdown = readFile(storeOf(base) / SnapshotName)
    keeperHold.store(false)
    check waitUntil(
      proc(): bool =
        e.view("a").tryGet.state == msUnloaded and e.view("b").tryGet.state == msUnloaded
    )
    # [SPEC RUNTIME l.576] Each stop completed when its destroy returned, and
    # the later writes of that run keep the record.
    check e.view("b").tryGet.failure.isNone
    check stored(base).completedShutdown
    e.finish()
    # The process ends with the store as the shutdown left it (direct
    # cleanup ends with the process, l.3635): the stops complete at open,
    # intent kept.
    writeFile(storeOf(base) / SnapshotName, atShutdown)
    var next = pconfig(base)
    next.stopDeadline = initDuration(milliseconds = 100)
    e = openEngine(next).tryGet
    for id in ["a", "b"]:
      let v = e.view(id).tryGet
      check v.state == msUnloaded and v.failure.isNone
      check v.execution.intent == inRequested
    # [§0.9 item 1] The first write of this run dropped the record, so a
    # `stopping` record written later never sits beside it.
    check not stored(base).completedShutdown
    check e.recover("a", e.view("a").tryGet.execution.revision).tryGet.state == msReady
    keeperHold.store(true)
    check e.stop("a").tryGet.state == msStopping
    check storedOf(base, "a").state == msStopping
    check not stored(base).completedShutdown
    keeperHold.store(false)
    check waitUntil(
      proc(): bool =
        e.view("a").tryGet.state == msUnloaded
    )
    e.finish()

  test "[RUN-1194] [RUN-1195] [IMPL-DECISION G357] a stop that overran, then an unclean end: error with host-terminated":
    let base = freshBase()
    var cfg = pconfig(base)
    cfg.stopDeadline = initDuration(milliseconds = 100)
    var e = openEngine(cfg).tryGet
    discard e.started(keeper(), "k")
    keeperHold.store(true)
    check e.stop("k").tryGet.state == msStopping
    check storedOf(base, "k").state == msStopping
    let crashed = readFile(storeOf(base) / SnapshotName)
    check not stored(base).completedShutdown
    keeperHold.store(false)
    e.finish()
    writeFile(storeOf(base) / SnapshotName, crashed)
    e = openAt(base)
    let v = e.view("k").tryGet
    check v.state == msError and v.failure.get.kind == fkHostTerminated
    check v.failure.get.reason == Unclean
    check v.execution.intent == inStopped
    check not e.cleanupPending("k")
    check e.start("k").tryGet.state == msReady
    e.finish()

  test "[RUN-1194] [IMPL-DECISION G357] a stored enforcement classification is kept by a stop completed at open after a completed shutdown; after an unclean end, or from a v1 store, the instance is error with host-terminated":
    let ep = 1_000_000'u64
    proc snap(done: bool): Snapshot =
      var x = StoredInstance(
        instance: "x",
        record: keeper(),
        state: msStopping,
        failure:
          Opt.some(Failure(kind: fkCleanupTimeout, reason: "the stop deadline passed")),
        revision: (ep shl 32) + 9,
        intent: inRequested,
        intentRevision: (ep shl 32) + 2,
        origin: hostOrigin(),
        enforced: Opt.some(Failure(kind: fkAuthorityRevoked)),
      )
      var y = x
      y.instance = "y"
      y.state = msReady
      y.failure = Opt.none(Failure)
      y.enforced = Opt.none(Failure)
      Snapshot(
        runtimeInstanceId: "rt-g357",
        epoch: ep,
        instances: @[x, y],
        completedShutdown: done,
      )

    # After a completed shutdown: the stop completes with its classification
    # (l.3613); a `ready` record is an unclean end of that instance (l.3606).
    var base = freshBase()
    writeSnapshot(base, snap(true))
    var e = openAt(base)
    var v = e.view("x").tryGet
    check v.state == msUnloaded and v.failure.get.kind == fkAuthorityRevoked
    check v.execution.intent == inRequested
    v = e.view("y").tryGet
    check v.state == msError and v.failure.get.kind == fkHostTerminated
    e.finish()
    # After an unclean end.
    base = freshBase()
    writeSnapshot(base, snap(false))
    e = openAt(base)
    for id in ["x", "y"]:
      v = e.view(id).tryGet
      check v.state == msError and v.failure.get.kind == fkHostTerminated
      check v.execution.intent == inRequested
    e.finish()
    # A store an earlier build wrote (v1) has no record: an unclean end.
    base = freshBase()
    var old = snap(false)
    old.instances[0].enforced = Opt.none(Failure)
    writeSnapshot(base, old)
    var raw = LcnRsState.decode(encodeSnapshot(old).tryGet).tryGet
    raw.format = LcnRsStateFormatChoice(kind: LcnRsStateFormatChoiceKind.Case0)
    let bytes = encodeCbor(toCbor(raw))
    var text = newString(bytes.len)
    for i, b in bytes:
      text[i] = char(b)
    writeFile(storeOf(base) / SnapshotName, text)
    e = openAt(base)
    v = e.view("x").tryGet
    check v.state == msError and v.failure.get.kind == fkHostTerminated
    # It is written back as v2.
    let back = readFile(storeOf(base) / SnapshotName)
    check LcnRsState.decode(back.toOpenArrayByte(0, back.high)).tryGet.format.kind ==
      LcnRsStateFormatChoiceKind.Case1
    e.finish()

suite "run.persist: the changes of one pass share a state write during a shutdown (RUNTIME l.3668, l.3670, l.3672) [IMPL-DECISION G1397]":
  setup:
    keeperHold.store(false)
    keeperDestroys.store(0)

  teardown:
    setFlushDelayForTests(0)
    refuseWritesForTests(false)
    keeperHold.store(false)
    slowGate.store(false)
    clientDestroyGate.store(false)

  proc openWith(base: string, grace: Duration): Engine =
    var cfg = pconfig(base)
    cfg.shutdownGrace = grace
    openEngine(cfg).tryGet

  proc roomy(): Duration =
    ## A grace that only bounds a wait.
    initDuration(seconds = 20 * Slow)

  proc recoverOn(arg: (Engine, string, uint64)) {.thread.} =
    ## `recovered`: the revision a stale answer names, 0 for any other.
    let r = arg[0].recover(arg[1], arg[2])
    recovered.store(
      if r.isErr and r.error.typed.isSome and r.error.typed.get.code == recStaleRevision:
        int(r.error.typed.get.currentRevision.get(0))
      else:
        0
    )

  proc seenOf(e: Engine, instance: string, after: int): seq[InstanceView] =
    ## The changes of `instance` exposed after the first `after` ones.
    for c in e.changes[after ..^ 1]:
      if c.view.instance == instance:
        result.add(c.view)

  test "twelve modules stop within the grace on a store whose every flush takes 100 ms longer, with fewer state writes than modules":
    # A write for each change would take 5 s.
    const n = 12
    let base = freshBase()
    var e = openWith(base, initDuration(milliseconds = 4000 * Slow))
    for i in 1 .. n:
      discard e.started(keeper(), "k" & $i)
    # Outside a shutdown each change has its own write: the intent, `stopping`
    # and `unloaded`.
    discard e.started(keeper(), "other")
    var writes = writesForTests()
    check e.stop("other").tryGet.state == msUnloaded
    check writesForTests() - writes == 3
    writes = writesForTests()
    setFlushDelayForTests(100 * Slow)
    e.shutdown()
    setFlushDelayForTests(0)
    let r = e.awaitShutdown()
    checkpoint((if r.isErr: r.error.message else: "ok"))
    check r.isOk
    check writesForTests() - writes < n
    for i in 1 .. n:
      let k = storedOf(base, "k" & $i)
      check k.state == msUnloaded and k.intent == inRequested
      check e.view("k" & $i).tryGet.execution.revision == k.revision
    check stored(base).completedShutdown
    e.finish()

  test "two changes of one instance in one pass are exposed one by one, in the order of their commits, after one write":
    const n = 12
    let base = freshBase()
    var e = openWith(base, roomy())
    for i in 1 .. n:
      discard e.started(keeper(), "k" & $i)
    let before = e.changes.len
    let writes = writesForTests()
    e.shutdownInOnePassForTests(ends = n)
    check e.awaitShutdown().isOk
    check writesForTests() - writes < n
    # Both changes of each instance waited for the same one, and the `stopping` of
    # the Module Loader, which nothing needs once the last of them is `unloaded`.
    check e.changesInOneWriteForTests >= 2 * n + 1
    let all = e.changes[before ..^ 1]
    for i in 1 ..< all.len:
      check all[i].serial == all[i - 1].serial + 1
    for i in 1 .. n:
      let v = e.seenOf("k" & $i, before)
      check v.mapIt(it.state) == @[msStopping, msUnloaded]
      check v[1].execution.revision == v[0].execution.revision + 1
      check storedOf(base, "k" & $i).revision == v[1].execution.revision
    # All stops were committed before any ended.
    check all.filterIt(it.view.module == "keeper_module").mapIt(it.view.state) ==
      msStopping.repeat(n) & msUnloaded.repeat(n)
    e.finish()

  test "a stop accepted before the shutdown is answered with the state it reached, and a start that the shutdown ends with `stopping`":
    var e = openWith(freshBase(), roomy())
    discard e.started(keeper(), "k1")
    discard e.started(keeper(), "k2")
    discard e.create(slow(), "s").tryGet
    slowGate.store(true)
    startReply.store(-2)
    var starter: Thread[(Engine, string)]
    createThread(starter, startOn, (e, "s"))
    check waitUntil(
      proc(): bool =
        e.view("s").tryGet.state == msLoaded
    )
    keeperHold.store(true)
    var stopper: Thread[(Engine, string)]
    check e.stopping("k1", stopper)
    e.requestShutdown()
    joinThread(starter)
    check startReply.load == ord(msStopping)
    check stopReply.load == -2
    keeperHold.store(false)
    joinThread(stopper)
    check stopReply.load == ord(msUnloaded)
    slowGate.store(false)
    check e.awaitShutdown().isOk
    e.finish()

  test "a stop accepted before the shutdown is answered with `stopping` when the grace ends, and the result says how long the state writes took":
    var e = openWith(freshBase(), initDuration(milliseconds = 400 * Slow))
    discard e.started(keeper(), "k1")
    keeperHold.store(true)
    var stopper: Thread[(Engine, string)]
    check e.stopping("k1", stopper)
    setFlushDelayForTests(50 * Slow)
    discard e.started(slow(), "s")
    e.shutdown()
    setFlushDelayForTests(0)
    joinThread(stopper)
    check stopReply.load == ord(msStopping)
    check e.view("k1").tryGet.failure.get.kind == fkCleanupTimeout
    let r = e.awaitShutdown()
    checkpoint((if r.isErr: r.error.message else: "ok"))
    check r.isErr and "k1" in r.error.message
    check " state write(s) took " in r.error.message
    keeperHold.store(false)
    e.finish()

  test "a request with a stale revision is answered with the revision that is written, not as after a failed write":
    let base = freshBase()
    var e = openWith(base, roomy())
    let old = e.started(keeper(), "k1").execution.revision
    # The stops are written while the destroys end and `recover` is sent: the
    # next pass handles `unloaded`, then the request.
    setFlushDelayForTests(150 * Slow)
    e.requestShutdown()
    check waitUntil(
      proc(): bool =
        keeperDestroys.load == 1
    )
    sleep(50 * Slow)
    recovered.store(-1)
    var asking: Thread[(Engine, string, uint64)]
    createThread(asking, recoverOn, (e, "k1", old))
    joinThread(asking)
    setFlushDelayForTests(0)
    # `unloaded`, or `stopping` when the end of the destroy came later still.
    check recovered.load in [int(old) + 1, int(old) + 2]
    check e.awaitShutdown().isOk
    check storedOf(base, "k1").revision == old + 2
    e.finish()

  test "[RUN-0633] while the shared write fails nothing is exposed, who waits is told so, and the modules stop all the same":
    let base = freshBase()
    var e = openWith(base, roomy())
    let v = e.started(keeper(), "k1")
    discard e.started(keeper(), "k2")
    keeperHold.store(true)
    var stopper: Thread[(Engine, string)]
    check e.stopping("k2", stopper)
    let before = e.changes.len
    refuseWritesForTests(true)
    e.requestShutdown()
    check waitUntil(
      proc(): bool =
        e.diagnosed(NotPersisted)
    )
    check stopReply.load == -2
    keeperHold.store(false)
    joinThread(stopper)
    check stopReply.load == -1
    let r = e.awaitShutdown()
    check r.isErr and r.error.code == ecModule and NotPersisted in r.error.message
    check keeperDestroys.load == 2
    check e.changes.len == before
    check e.view("k1").tryGet.execution == v.execution
    check storedOf(base, "k1").state == msReady
    refuseWritesForTests(false)
    # The next write exposes each instance's last change, once.
    check waitUntil(
      proc(): bool =
        e.view("k1").tryGet.state == msUnloaded
    )
    check e.seenOf("k1", before).len == 1
    check e.seenOf("k2", before).len == 1
    e.finish()

  test "[RUN-0633] a shared write that succeeds after one that failed exposes what was held back, and the shutdown ends clean":
    var e = openWith(freshBase(), roomy())
    discard e.started(keeper(), "k1")
    keeperHold.store(true)
    let before = e.changes.len
    refuseWritesForTests(true)
    e.requestShutdown()
    check waitUntil(
      proc(): bool =
        e.diagnosed(NotPersisted)
    )
    check e.view("k1").tryGet.state == msReady
    refuseWritesForTests(false)
    check waitUntil(
      proc(): bool =
        e.view("k1").tryGet.state == msStopping
    )
    check e.diagnosed("persisted again")
    keeperHold.store(false)
    check e.awaitShutdown().isOk
    check e.seenOf("k1", before).mapIt(it.state) == @[msStopping, msUnloaded]
    e.finish()

  test "[RUN-0633] the changes that a failed shared write held back are exposed in the order of the commits: a module's after that of the one that needs it, which stopped first":
    var cfg = pconfig(freshBase())
    cfg.shutdownGrace = roomy()
    cfg.ordering = @[("k1", "k2")] # `k1` runs until `k2` has stopped
    var e = openEngine(cfg).tryGet
    discard e.started(keeper(), "k1")
    discard e.started(keeper(), "k2")
    let before = e.changes.len
    refuseWritesForTests(true)
    e.shutdown()
    check e.awaitShutdown().isErr
    check keeperDestroys.load == 2
    refuseWritesForTests(false)
    check waitUntil(
      proc(): bool =
        e.view("k1").tryGet.state == msUnloaded
    )
    check e.changes[before ..^ 1].withoutLoader.mapIt(it.view.instance) == @["k2", "k1"]
    e.finish()

  test "[RUN-0633] after a failed write an instance is exposed where its last change stands in the order of the commits, in a shutdown and outside one":
    for during in [false, true]:
      checkpoint "in a shutdown: " & $during
      var e = openWith(freshBase(), roomy())
      discard e.startClient("c") # created first, and it ends last
      discard e.started(keeper(), "k")
      clientDestroyGate.store(true)
      keeperHold.store(true)
      var stopC, stopK: Thread[(Engine, string)]
      check e.stopping("k", stopK)
      if not during:
        check e.stopping("c", stopC)
      let before = e.changes.len
      refuseWritesForTests(true)
      if during:
        e.requestShutdown()
        check waitUntil(
          proc(): bool =
            e.diagnosed(NotPersisted) # that `c` is `stopping` was not written
        )
      keeperHold.store(false)
      joinThread(stopK) # answered once `unloaded` is committed
      clientDestroyGate.store(false)
      if during:
        check e.awaitShutdown().isErr
      else:
        joinThread(stopC)
      refuseWritesForTests(false)
      check waitUntil(
        proc(): bool =
          e.view("c").tryGet.state == msUnloaded
      )
      check e.changes[before ..^ 1].withoutLoader.mapIt(it.view.instance) == @["k", "c"]
      e.finish()

  test "messages that never cease do not put the shared write off":
    var e = openWith(freshBase(), roomy())
    discard e.started(keeper(), "k1")
    keeperHold.store(true)
    # Two threads keep the Runtime thread in one pass: while the message of one
    # is handled, that of the other waits.
    streaming.store(true)
    var streams: array[2, Thread[Engine]]
    for t in streams.mitems:
      createThread(
        t,
        proc(e: Engine) {.thread.} =
          while streaming.load:
            e.occupyForTests(20),
        e,
      )
    sleep(50 * Slow)
    e.requestShutdown()
    let exposed = waitUntil(
      proc(): bool =
        e.view("k1").tryGet.state == msStopping,
      3 * Slow,
    )
    streaming.store(false)
    joinThreads(streams)
    check exposed
    keeperHold.store(false)
    check e.awaitShutdown().isOk
    e.finish()

suite "run.persist: what permits something shares a state write as well (RUNTIME l.3668, l.3670 at 513c8faa) [IMPL-DECISION G1431]":
  setup:
    keeperHold.store(false)
    keeperInits.store(0)
    keeperDestroys.store(0)
    probeLen.store(0)

  teardown:
    setFlushDelayForTests(0)
    refuseWritesForTests(false)
    keeperHold.store(false)
    probeLen.store(0)

  type
    Ask = enum
      askStart
      askStop
      askRecover
      askWithdraw

    Asked = object ## A request from a thread of its own.
      e: Engine
      ask: Ask
      instance: string
      revision: uint64
      at: int ## where its answer goes

  const
    Waits = -2
    Withdrawn = 100 ## `askWithdraw`: the request is gone
    LeftAlone = 101 ## `askWithdraw`: nothing was changed

  var answers: array[64, Atomic[int]]
    ## by request: the state of the answer, `-10 - code` of an error, `Waits`

  proc asking(a: Asked) {.thread.} =
    if a.ask == askWithdraw:
      let done = a.e.withdrawRequest(a.instance, a.revision)
      answers[a.at].store(
        if done.isErr:
          -10 - ord(done.error.code)
        elif done.get:
          Withdrawn
        else:
          LeftAlone
      )
      return
    let r =
      case a.ask
      of askStart:
        a.e.start(a.instance)
      of askStop:
        a.e.stop(a.instance)
      of askRecover:
        a.e.recover(a.instance, 0)
      of askWithdraw:
        raiseAssert "handled above"
    answers[a.at].store(
      if r.isOk:
        ord(r.get.state)
      else:
        -10 - ord(r.error.code)
    )

  type Asking = ref object ## Requests that one pass of the Runtime thread handles.
    e: Engine
    threads: seq[ref Thread[Asked]]

  proc hold(e: Engine): Asking =
    ## The pass begins and handles nothing until `release`.
    e.holdPassForTests()
    check waitUntil(
      proc(): bool =
        e.postedForTests == 0
    )
    Asking(e: e)

  proc ask(a: Asking, ask: Ask, instance: string, revision = 0'u64) =
    ## The next request of the pass, after the one before.
    let at = a.threads.len
    answers[at].store(Waits)
    var t: ref Thread[Asked]
    new(t)
    a.threads.add(t)
    createThread(
      t[],
      asking,
      Asked(e: a.e, ask: ask, instance: instance, revision: revision, at: at),
    )
    let e = a.e
    check waitUntil(
      proc(): bool =
        e.postedForTests == at + 1
    )

  proc release(a: Asking): seq[int] =
    ## The answers, in the order of the requests.
    a.e.endPassForTests()
    for i, t in a.threads:
      joinThread(t[])
      result.add(answers[i].load)

  proc createdAll(e: Engine, n: int): seq[string] =
    for i in 1 .. n:
      result.add(e.create(keeper(), "k" & $i).tryGet.instance)

  proc readWhileReplaced(path: string): string =
    ## On Windows a file cannot be opened at the moment when another replaces it.
    for _ in 1 .. 200:
      try:
        return readFile(path)
      except IOError:
        sleep(1)
    readFile(path)

  proc changesOf(e: Engine, instance: string, after: int): seq[InstanceView] =
    for c in e.changes[after ..^ 1]:
      if c.view.instance == instance:
        result.add(c.view)

  test "[RUN-0631] starts of one pass are accepted by one write, their attempts by the next, and no attempt runs before that":
    const n = 8
    let base = freshBase()
    var e = openAt(base)
    let ids = e.createdAll(n)
    let before = e.changes.len
    probeStore(storeOf(base) / SnapshotName)
    let writes = writesForTests()
    let a = e.hold
    for id in ids:
      a.ask(askStart, id)
    check a.release == ord(msReady).repeat(n)
    # Three for each before. How many of them become `ready` in one pass, the machine
    # decides.
    let made = writesForTests() - writes
    checkpoint $made & " writes"
    check made in 3 .. n + 2
    check e.changesInOneWriteForTests >= n
    # The one that ran last still saw itself `loaded` in the store.
    check probeLoaded.load >= 1
    check keeperInits.load == n
    for id in ids:
      let v = e.changesOf(id, before)
      check v.mapIt(it.state) == @[msUnloaded, msLoaded, msReady]
      check v.allIt(it.execution.intent == inRequested)
      for i in 1 .. 2:
        check v[i].execution.revision == v[i - 1].execution.revision + 1
      check storedOf(base, id).revision == v[2].execution.revision
    # Each change on its own, and in the order the requests came.
    let all = e.changes[before ..^ 1]
    for i in 1 ..< all.len:
      check all[i].serial == all[i - 1].serial + 1
    check all[0 ..< n].mapIt(it.view.instance) == ids
    check all[n ..< 2 * n].mapIt(it.view.instance) == ids
    check all[n ..< 2 * n].allIt(it.view.state == msLoaded)
    e.finish()

  test "[RUN-0633] when the write that starts share fails, each is refused, none begins and nothing is changed":
    const n = 4
    let base = freshBase()
    var e = openAt(base)
    let ids = e.createdAll(n)
    let before = e.changes.len
    let kept = stored(base)
    let a = e.hold
    for id in ids:
      a.ask(askStart, id)
    refuseWritesForTests(true)
    check a.release == (-10 - ord(ecModule)).repeat(n)
    check keeperInits.load == 0
    check e.changes.len == before
    for id in ids:
      let v = e.view(id).tryGet
      check v.state == msUnloaded and v.execution.intent == inUninitialized
    refuseWritesForTests(false)
    for id in ids:
      check storedOf(base, id).revision == e.view(id).tryGet.execution.revision
      check storedOf(base, id).intent == inUninitialized
    check stored(base).instances.len == kept.instances.len
    # Each can be started at once.
    for id in ids:
      check e.start(id).tryGet.state == msReady
    e.finish()

  test "[RUN-0633] when the write of the attempts fails, the intents that the write before it holds stay, and no attempt begins":
    const n = 4
    let base = freshBase()
    var e = openAt(base)
    let ids = e.createdAll(n)
    let a = e.hold
    for id in ids:
      a.ask(askStart, id)
    refuseWritesForTests(true, after = 1)
    check a.release == (-10 - ord(ecModule)).repeat(n)
    check keeperInits.load == 0
    refuseWritesForTests(false)
    for id in ids:
      let v = e.view(id).tryGet
      check v.state == msUnloaded and v.execution.intent == inRequested
      check storedOf(base, id).intent == inRequested
      check storedOf(base, id).state == msUnloaded
      check e.recover(id, v.execution.revision).tryGet.state == msReady
    check keeperInits.load == n
    e.finish()

  test "[RUN-0357] [IMPL-DECISION G1499] a request is not withdrawn under a start that came before in the same pass":
    let base = freshBase()
    var e = openAt(base)
    discard e.createdAll(1)

    proc left(): uint64 =
      ## `k1` with a request that nobody works on: the write of its attempt failed.
      let a = e.hold
      a.ask(askStart, "k1")
      refuseWritesForTests(true, after = 1)
      check a.release == @[-10 - ord(ecModule)]
      refuseWritesForTests(false)
      let v = e.view("k1").tryGet
      check v.state == msUnloaded and v.execution.intent == inRequested
      v.execution.revision

    var a: Asking
    let read = left()
    a = e.hold
    a.ask(askStart, "k1")
    a.ask(askWithdraw, "k1", read)
    check a.release == @[ord(msReady), LeftAlone]
    check e.view("k1").tryGet.state == msReady
    check e.stop("k1").tryGet.state == msUnloaded
    # The other way round, the start is the later order.
    let again = left()
    a = e.hold
    a.ask(askWithdraw, "k1", again)
    a.ask(askStart, "k1")
    check a.release == @[Withdrawn, ord(msReady)]
    # With nobody else: gone, on the disk too.
    check e.stop("k1").tryGet.state == msUnloaded
    check e.withdrawRequest("k1", left()).tryGet
    check e.view("k1").tryGet.execution.intent == inStopped
    check storedOf(base, "k1").intent == inStopped
    e.finish()

  test "[RUN-0633] [IMPL-DECISION G1499] a request whose withdrawal could not be written is not answered as gone, whether its write is shared or not":
    let base = freshBase()
    var e = openAt(base)
    discard e.createdAll(1)

    proc left(): uint64 =
      let a = e.hold
      a.ask(askStart, "k1")
      refuseWritesForTests(true, after = 1)
      check a.release == @[-10 - ord(ecModule)]
      refuseWritesForTests(false)
      let v = e.view("k1").tryGet
      check v.state == msUnloaded and v.execution.intent == inRequested
      v.execution.revision

    proc gone(): bool =
      e.view("k1").tryGet.execution.intent == inStopped

    let read = left()
    refuseWritesForTests(true)
    let r = e.withdrawRequest("k1", read)
    check r.isErr and r.error.code == ecModule and NotPersisted in r.error.message
    check not gone()
    check storedOf(base, "k1").intent == inRequested
    refuseWritesForTests(false)
    # The next write shows it.
    check waitUntil(gone)
    check storedOf(base, "k1").intent == inStopped
    let again = left()
    let a = e.hold
    a.ask(askWithdraw, "k1", again)
    refuseWritesForTests(true)
    check a.release == @[-10 - ord(ecModule)]
    check not gone()
    refuseWritesForTests(false)
    check waitUntil(gone)
    e.finish()

  test "[RUN-0633] when the write of `ready` fails, each stays `loaded` and becomes `ready` once a write succeeds":
    const n = 3
    let base = freshBase()
    var e = openAt(base)
    let ids = e.createdAll(n)
    let a = e.hold
    for id in ids:
      a.ask(askStart, id)
    refuseWritesForTests(true, after = 2)
    e.endPassForTests()
    check waitUntil(
      proc(): bool =
        e.diagnosed(NotPersisted) and keeperInits.load == n
    )
    for i, id in ids:
      check e.view(id).tryGet.state == msLoaded
      check answers[i].load == Waits
    refuseWritesForTests(false)
    for i, t in a.threads:
      joinThread(t[])
      check answers[i].load == ord(msReady)
    check keeperInits.load == n
    e.finish()

  test "a shutdown accepted in the pass where starts wait for its end refuses them, and nothing begins":
    let base = freshBase()
    var e = openAt(base)
    let ids = e.createdAll(3)
    let before = e.changes.len
    let a = e.hold
    for id in ids:
      a.ask(askStart, id)
    var ends: Thread[Engine]
    createThread(
      ends,
      proc(e: Engine) {.thread.} =
        e.requestShutdown(),
      e,
    )
    check waitUntil(
      proc(): bool =
        e.postedForTests == ids.len + 1
    )
    check a.release == (-10 - ord(ecNotReady)).repeat(3)
    joinThread(ends)
    check e.awaitShutdown().isOk
    check keeperInits.load == 0
    check e.changes[before ..^ 1].withoutLoader.len == 0
    for id in ids:
      check storedOf(base, id).intent == inUninitialized
    e.finish()

  test "two starts of one instance in one pass make one attempt, and both get its answer":
    var e = openAt(freshBase())
    discard e.createdAll(2)
    let a = e.hold
    a.ask(askStart, "k1")
    a.ask(askStart, "k1")
    a.ask(askStart, "k2")
    a.ask(askStart, "k1")
    check a.release == ord(msReady).repeat(4)
    check keeperInits.load == 2
    e.finish()

  test "the requests for one instance keep their order in a pass: a stop after a start is the last word, and a start after a stop":
    var e = openAt(freshBase())
    discard e.createdAll(3)
    var a = e.hold
    a.ask(askStart, "k1")
    a.ask(askStop, "k1")
    a.ask(askStart, "k2")
    var got = a.release
    check got[1] == ord(msUnloaded)
    # The stop ended it before it was `ready`: it gets the state after that.
    check got[0] in [ord(msStopping), ord(msUnloaded)]
    check got[2] == ord(msReady)
    var v = e.view("k1").tryGet
    check v.state == msUnloaded and v.execution.intent == inStopped
    a = e.hold
    a.ask(askStop, "k2")
    a.ask(askStart, "k3")
    a.ask(askStop, "k3")
    a.ask(askStart, "k3")
    got = a.release
    check got[0] == ord(msUnloaded)
    v = e.view("k3").tryGet
    check v.execution.intent == inRequested
    check got[1] in [ord(msStopping), ord(msUnloaded)]
    check got[2] == ord(msUnloaded)
    e.finish()

  test "a start is judged only when what the pass accepted for the other instances has begun, although writes in the middle of the pass took them apart":
    let base = freshBase()
    var e = openAt(base)
    discard e.createdAll(3)
    # The last start of each of the first two follows its stop, so a write of its own
    # comes before it, while the start before waits for its judgement. `k3` is accepted
    # after both. Every test build checks the order (`actOnOutcomes`).
    let a = e.hold
    for id in ["k1", "k2"]:
      for what in [askStart, askStop, askStart]:
        a.ask(what, id)
    a.ask(askStart, "k3")
    let r = a.release
    check r[2] == ord(msReady) and r[5] == ord(msReady) and r[6] == ord(msReady)
    check r[1] == ord(msUnloaded) and r[4] == ord(msUnloaded)
    check keeperInits.load == 3
    e.finish()

  test "a request after a change sees it: what a pass has changed is written before the next request is handled":
    let base = freshBase()
    var cfg = pconfig(base)
    cfg.ordering = @[("k1", "k2")]
    var e = openEngine(cfg).tryGet
    discard e.createdAll(2)
    # The start of `k2` is refused: `k1` does not run. The change that says so is one that
    # only follows, and the next question is in the same pass.
    for _ in 1 .. 20:
      check e.start("k2").isErr
      let v = e.view("k2").tryGet
      check v.failure.isSome and v.failure.get.kind == fkPrerequisiteUnavailable
      check storedOf(base, "k2").failure.isSome
    e.finish()

  test "messages that never cease do not put a start or a stop off":
    var e = openAt(freshBase())
    discard e.createdAll(1)
    # As in the suite before: the message of one thread waits while the other's is handled.
    streaming.store(true)
    var streams: array[2, Thread[Engine]]
    for t in streams.mitems:
      createThread(
        t,
        proc(e: Engine) {.thread.} =
          while streaming.load:
            e.occupyForTests(20),
        e,
      )
    sleep(50 * Slow)
    let began = getMonoTime()
    let started = e.start("k1")
    let stopped = e.stop("k1")
    let took = getMonoTime() - began
    streaming.store(false)
    joinThreads(streams)
    check started.tryGet.state == msReady
    check stopped.tryGet.state == msUnloaded
    checkpoint $took
    check took < initDuration(seconds = 3 * Slow)
    e.finish()

  test "[RUN-0631] whenever the power goes, the store holds at least what was exposed, and what it holds can be opened again":
    # Copies of the store in the middle of starts and stops, on a slow disk.
    const n = 6
    let base = freshBase()
    var e = openAt(base)
    let ids = e.createdAll(n)
    setFlushDelayForTests(5)
    var copies: seq[(string, seq[(string, uint64)])]
    # Each round gives one copy at least, and a fast machine no more.
    var round = 0
    while round < 3 or copies.len < 9:
      inc round
      let a = e.hold
      for i, id in ids:
        a.ask((if round mod 2 == 0: askStop else: askStart), id)
      e.endPassForTests()
      while true:
        # First what is exposed, then the disk.
        var exposed: seq[(string, uint64)]
        for id in ids:
          exposed.add((id, e.view(id).tryGet.execution.revision))
        let text = readWhileReplaced(storeOf(base) / SnapshotName)
        let snap = decodeSnapshot(text.toOpenArrayByte(0, text.high)).tryGet
        for (id, revision) in exposed:
          for s in snap.instances:
            if s.instance == id:
              check s.revision >= revision
        if copies.len < 40:
          let to = freshBase()
          var (made, _) = openStore(storeOf(to)).tryGet # with a store's own rights
          made.close()
          writeFile(storeOf(to) / SnapshotName, text)
          copies.add((to, exposed))
        var waiting = 0
        for i in 0 ..< n:
          if answers[i].load == Waits:
            inc waiting
        if waiting == 0:
          break
      for t in a.threads:
        joinThread(t[])
    setFlushDelayForTests(0)
    e.finish()
    for i, (at, exposed) in copies:
      if i mod 4 != 0:
        continue
      var again = openAt(at)
      for (id, revision) in exposed:
        let v = again.view(id).tryGet
        check v.execution.revision > revision
        check v.state in {msUnloaded, msError}
        if v.state == msError:
          check v.failure.get.kind == fkHostTerminated
      again.finish()

  when not (defined(ios) or defined(android)):
    test "[RUN-0631] [RUN-0632] a Runtime killed at any moment has on the disk all that it showed or answered, and the next one goes on from there":
      # On a slow disk, so that nearly every kill falls between two changes that share
      # a write. The same store lives through all the kills.
      let base = freshBase()
      createDir(base)
      var env = newStringTable(modeCaseSensitive)
      for k, v in envPairs():
        env[k] = v
      env["LCN_PERSIST_RUN"] = base
      var
        rng = initRand(1431)
        seen = 0
      for round in 1 .. 8:
        for by in 0 .. KilledThreads:
          removeFile(shownFile(base, by))
        removeFile(base / "running")
        let run = startProcess(getAppFilename(), env = env, options = {poParentStreams})
        check waitUntil(
          proc(): bool =
            fileExists(base / "running")
        )
        let enough = readFile(shownFile(base, 0)).countLines + rng.rand(12 .. 30)
        check waitUntil(
          proc(): bool =
            readFile(shownFile(base, 0)).countLines >= enough
        )
        sleep(rng.rand(20))
        check run.running
        run.kill()
        discard run.waitForExit()
        run.close()

        let snap = stored(base)
        var ahead: seq[string] ## of the disk
        for by in 0 .. KilledThreads:
          if not fileExists(shownFile(base, by)):
            continue
          for line in readFile(shownFile(base, by)).splitLines:
            let part = line.split(' ')
            # The kill may have cut the last line.
            if part.len != 3 or part[2].len == 0:
              continue
            inc seen
            let
              revision = parseBiggestUInt(part[1])
              had = snap.instances.filterIt(it.instance == part[0])
            if had.len != 1 or had[0].revision < revision or
                (had[0].revision == revision and ord(had[0].state) != parseInt(part[2])):
              ahead.add("by " & $by & ": " & line)
        check ahead.len == 0

        # What the disk holds is a state that a start understands.
        var e = openAt(base)
        for i in 1 .. KilledInstances:
          let
            id = "k" & $i
            was = snap.instances.filterIt(it.instance == id)[0]
            v = e.view(id).tryGet
          check v.execution.revision > was.revision
          check v.execution.intent == was.intent
          check v.state in {msUnloaded, msError}
          if v.state == msError:
            check v.failure.get.kind == fkHostTerminated
          check e.start(id).tryGet.state == msReady
        e.finish()
      check seen > 100

  test "[RUN-0633] the instances that a bootstrap makes share one write; if it fails none is made and the bootstrap is refused":
    proc boot(e: Engine, n: int): Result[InstanceView, EngineError] =
      var more: seq[BootstrapInstance]
      for i in 1 .. n:
        more.add(BootstrapInstance(instance: "k" & $i, record: keeper()))
      e.bootWith(more)

    var made: seq[int]
    for n in [1, 9]:
      let base = freshBase()
      var e = openAt(base)
      let writes = writesForTests()
      check e.boot(n).tryGet.state == msReady
      made.add(writesForTests() - writes)
      check stored(base).instances.withoutLoader.len == n + 1
      e.finish()
    check made[0] == made[1]
    let base = freshBase()
    var e = openAt(base)
    let before = e.changes.len
    refuseWritesForTests(true)
    let r = e.boot(4)
    check r.isErr and r.error.code == ecModule and NotPersisted in r.error.message
    check e.changes.len == before
    refuseWritesForTests(false)
    check e.view("k1").isErr and e.view("orch").isErr
    e.finish()
    # [IMPL-DECISION G1435] One is refused: those before it are not made either.
    let bad = BootstrapInstance(instance: 'i'.repeat(200), record: keeper())
    for written in [false, true]:
      e = openAt(base)
      refuseWritesForTests(not written)
      let r = e.bootWith(@[BootstrapInstance(instance: "k1", record: keeper()), bad])
      check r.isErr and r.error.code == ecInvalidParams
      refuseWritesForTests(false)
      check e.view("k1").isErr and e.view("orch").isErr
      check stored(base).instances.withoutLoader.len == 0
      e.finish()
    e = openAt(base)
    check e.boot(4).tryGet.state == msReady
    check e.view("k4").tryGet.state == msUnloaded
    e.finish()

  test "starts, stops and recoveries at random from several threads: every instance ends as its last change says, each change follows the one before":
    const
      threads = 6
      instances = 3
    let base = freshBase()
    var e = openAt(base)
    let ids = e.createdAll(instances)
    let before = e.changes.len
    setFlushDelayForTests(1)
    type Player = tuple[e: Engine, seed: int]
    proc play(p: Player) {.thread.} =
      var rng = initRand(p.seed)
      for _ in 1 .. 60:
        let id = "k" & $(1 + rng.rand(instances - 1))
        case rng.rand(4)
        of 0, 1:
          discard p.e.start(id)
        of 2, 3:
          discard p.e.stop(id)
        else:
          let v = p.e.view(id)
          if v.isOk:
            discard p.e.recover(id, v.get.execution.revision)

    var players: array[threads, Thread[Player]]
    for i, t in players.mpairs:
      createThread(t, play, (e, 1431 + i))
    joinThreads(players)
    setFlushDelayForTests(0)
    var last: seq[InstanceView]
    for id in ids:
      let v = e.changesOf(id, before)
      # At most `MaxRetainedChanges` are kept, all from the end.
      for i in 1 ..< v.len:
        check v[i].execution.revision == v[i - 1].execution.revision + 1
      last.add(e.view(id).tryGet)
      if v.len > 0:
        check v[^1].execution == last[^1].execution and v[^1].state == last[^1].state
      check last[^1].state in {msUnloaded, msReady}
      check (last[^1].state == msReady) <= (last[^1].execution.intent == inRequested)
      check storedOf(base, id).revision == last[^1].execution.revision
      check storedOf(base, id).state == last[^1].state
    check keeperInits.load - keeperDestroys.load == last.countIt(it.state == msReady)
    e.finish()
