## The Runtime state store (`runtime/store.nim`, `durable.nim`; DECISIONS I82):
## the snapshot's format and invariants, atomic replace, the lock, directory
## modes, side records. No engine runs here.

import std/[os, sets, strutils, tables]
when defined(posix):
  import std/posix
elif defined(windows):
  import std/osproc
  from ../src/logos_core/transport/io/sock import
    WinFileInfo, winFileInfo, winProtectPath
import unittest2
import logos_sdk_common/testing/repopaths
import logos_sdk_common/cbor
import ../src/logos_core/durable
import ../src/logos_core/runtime/[plumbing, store, store_types]
import logos_sdk/testing/kitbuild

let
  repo = repoRoot(1)
  work = scratchBase(repo / "build") / "store" / kitVariant
removeDir(work)
createDir(work)

var dirs = 0

when defined(windows):
  var heldOpen: File

  proc closeHeldAfter(ms: int) {.thread.} =
    sleep(ms)
    {.cast(gcsafe).}:
      close(heldOpen)

proc freshDir(): string =
  inc dirs
  work / ("s" & $dirs)

func meterRecord(assignment = Opt.none(string)): ModuleRecord =
  var root: Digest
  root[0] = 7
  ModuleRecord(
    module: "meter_module",
    strategy: stDirectStatic,
    binding: "meter",
    primaryContract: Opt.some(root),
    stateAssignment: assignment,
  )

func dynRecord(path: string, reason = Opt.none(string)): ModuleRecord =
  var h: array[32, byte]
  h[3] = 9
  ModuleRecord(
    module: "sensor_module",
    strategy: stDirectDynamic,
    artifact: ArtifactRecord(
      id: "sensor", localPath: path, hash: h, hashSuite: "logos.hash-suite.blake3-256"
    ),
    requestedPermissions: @[
      RequestedPermission(
        permission: "net", constraints: encodeCbor(cbor(1'u64)), reason: reason
      )
    ],
  )

proc sample(): Snapshot =
  Snapshot(
    runtimeInstanceId: "rt-1",
    epoch: 1_800_000_000'u64,
    instances: @[
      StoredInstance(
        instance: "meter-1",
        providerId: "p-00-1",
        record: meterRecord(Opt.some("meter-state")),
        state: msReady,
        revision: (1_800_000_000'u64 shl 32) + 5,
        intent: inRequested,
        intentRevision: (1_800_000_000'u64 shl 32) + 2,
        origin: hostOrigin(),
      ),
      StoredInstance(
        instance: "sensor-1",
        record: dynRecord("/opt/sensor.so"),
        state: msError,
        failure: Opt.some(Failure(kind: fkOther, reason: "why")),
        revision: 3,
        intent: inRequested,
        intentRevision: 2,
        origin: moduleOrigin("meter-1"),
      ),
      StoredInstance(
        instance: "m-x",
        created: true,
        record: meterRecord(),
        providerId: "p-00-2",
        state: msUnloaded,
        revision: 1,
        intent: inStopped,
      ),
    ],
    retired: @[RetiredId(instance: "old", stateAssignment: Opt.some("old-state"))],
    createKeys: @[
      CreateKey(consumer: "meter-1", key: "k1", module: "meter_module", instance: "m-x")
    ],
  )

when defined(windows):
  proc makePrivate(dir: string) =
    var errBuf: array[256, char]
    doAssert winProtectPath(cstring(dir), 1, addr errBuf[0], cint(errBuf.len)) == 0,
      $cast[cstring](addr errBuf[0])

  proc icacls(dir, what: string) =
    let (output, rc) = execCmdEx("icacls " & quoteShell(dir) & " " & what)
    doAssert rc == 0, output

proc writeRaw(dir: string, bytes: seq[byte]) =
  createDir(dir)
  when defined(posix):
    discard chmod(cstring(dir), 0o700)
  elif defined(windows):
    # [G742] The counterpart of 0700: `build/` may be writable by others.
    makePrivate(dir)
  var s = newString(bytes.len)
  for i, b in bytes:
    s[i] = char(b)
  writeFile(dir / SnapshotName, s)

proc rawOf(dir: string): string =
  readFile(dir / SnapshotName)

proc reopen(dir: string): Snapshot =
  var (s, snap) = openStore(dir).tryGet
  s.close()
  snap.get

suite "run.store: the Runtime state store [IMPL]":
  test "a snapshot round-trips as deterministic CBOR":
    let a = sample()
    let bytes = encodeSnapshot(a).tryGet
    let b = decodeSnapshot(bytes).tryGet
    check encodeSnapshot(b).tryGet == bytes
    check b.instances.len == 3
    check b.instances[0].origin.host
    check b.instances[1].origin.instance == "meter-1"
    check b.instances[1].failure.get.classification == "other"
    check b.instances[1].failure.get.reason == "why"
    check b.instances[2].created
    check b.instances[2].intent == inStopped
    check b.retired[0].stateAssignment == Opt.some("old-state")
    check b.createKeys[0].instance == "m-x"
    # Written and read through the store.
    let dir = freshDir()
    var (s, none) = openStore(dir).tryGet
    check none.isNone
    s.write(a).tryGet
    s.close()
    check encodeSnapshot(reopen(dir)).tryGet == bytes

  test "[IMPL-DECISION G357] v2: completed_shutdown and enforced round-trip; a v1 store reads without them":
    var a = sample()
    a.completedShutdown = true
    a.instances[0].state = msStopping
    a.instances[0].enforced = Opt.some(Failure(kind: fkAuthorityDenied, reason: "gone"))
    let bytes = encodeSnapshot(a).tryGet
    let x = LcnRsState.decode(bytes).tryGet
    check x.format.kind == LcnRsStateFormatChoiceKind.Case1
    check x.completed_shutdown == Opt.some(true)
    let b = decodeSnapshot(bytes).tryGet
    check b.completedShutdown
    check b.instances[0].enforced.get.kind == fkAuthorityDenied
    check b.instances[0].enforced.get.reason == "gone"
    check b.instances[1].enforced.isNone
    # Without the record the field is absent, not false.
    a.completedShutdown = false
    check LcnRsState.decode(encodeSnapshot(a).tryGet).tryGet.completed_shutdown.isNone
    # A store an earlier build wrote (format v1) reads as v2 without them, and
    # is written back as v2.
    var v1 = LcnRsState.decode(encodeSnapshot(sample()).tryGet).tryGet
    v1.format = LcnRsStateFormatChoice(kind: LcnRsStateFormatChoiceKind.Case0)
    let old = decodeSnapshot(encodeCbor(toCbor(v1))).tryGet
    check not old.completedShutdown
    check old.instances.len == 3
    check LcnRsState.decode(encodeSnapshot(old).tryGet).tryGet.format.kind ==
      LcnRsStateFormatChoiceKind.Case1

  test "[TXT-0203] every classification RUNTIME l.3605 lists, in its order, is stored and read back":
    # [SPEC RUNTIME l.3605] The list as the re-pin's frozen baseline holds
    # the sentence (spec/repin-baseline.toml, TXT-0203), not typed here.
    let text = readFile(repo / "spec" / "repin-baseline.toml")
    let at = text.find("id = \"TXT-0203\"")
    let w = text.find("what = \"", at)
    check at >= 0 and w > at
    let sentence = text[w ..< text.find('\n', w)]
    var listed: seq[string]
    var i = 0
    while true:
      let a = sentence.find('`', i)
      if a < 0:
        break
      let b = sentence.find('`', a + 1)
      listed.add(sentence[a + 1 ..< b])
      i = b + 1
    var ours: seq[string]
    for k in FailureKind:
      if k != fkLoader:
        ours.add($k)
        check classificationOf($k).tryGet.kind == k
    check listed.len == 17
    check ours == listed
    # [I89] `loader-<code>` for each typed Module Loader error (l.3607).
    for c in LoaderErrorCode:
      let f = classificationOf("loader-" & $c).tryGet
      check f.kind == fkLoader and f.loader == c
    check classificationOf($fkLoader).isErr
    check classificationOf("loader-").isErr
    check classificationOf("loader-crashed").isErr
    check classificationOf("crashed").isErr

  test "[IMPL] a Module Loader's failure text, which may name host paths, is not stored":
    var a = sample()
    a.instances[1].failure = Opt.some(
      Failure(kind: fkLoader, loader: lecAbiInvalid, reason: "/opt/x", internal: true)
    )
    let b = decodeSnapshot(encodeSnapshot(a).tryGet).tryGet
    check b.instances[1].failure.get.classification == "loader-abi-invalid"
    check b.instances[1].failure.get.reason == ""

  test "a leftover temporary file is removed and the earlier snapshot read":
    let dir = freshDir()
    var (s, _) = openStore(dir).tryGet
    s.write(sample()).tryGet
    s.close()
    let before = rawOf(dir)
    writeFile(dir / (SnapshotName & ".tmp"), "torn")
    check encodeSnapshot(reopen(dir)).tryGet.len == before.len
    check not fileExists(dir / (SnapshotName & ".tmp"))
    check rawOf(dir) == before

  test "corrupt or foreign content fails to open and is left as it is":
    let good = encodeSnapshot(sample()).tryGet
    var cases: seq[(string, seq[byte])]
    cases.add(("truncated", good[0 ..< good.len - 3]))
    # A non-deterministic encoding of the same value: the top-level map's
    # length in two bytes.
    var nd = @[0xB9'u8, 0x00'u8, good[0] and 0x1F'u8]
    nd.add(good[1 ..^ 1])
    cases.add(("non-deterministic", nd))
    cases.add(
      ("schema mismatch", encodeCbor(cborMap(@[(cbor("format"), cbor(1'u64))])))
    )
    var v3 = LcnRsState.decode(good).tryGet
    let v3bytes = encodeCbor(
      cborMap(
        @[
          (cbor("format"), cbor("logos-core-nim.runtime-state.v3")),
          (cbor("runtime_instance_id"), cbor(v3.runtime_instance_id)),
          (cbor("epoch"), cbor(v3.epoch)),
          (cbor("instances"), cborArray(@[])),
          (cbor("retired"), cborArray(@[])),
          (cbor("create_keys"), cborArray(@[])),
        ]
      )
    )
    cases.add(("another format", v3bytes))
    # Hand-built invariant failures, encoded without the store's checks.
    proc raw(s: Snapshot): seq[byte] =
      var x = LcnRsState.decode(encodeSnapshot(sample()).tryGet).tryGet
      x.instances.setLen(0)
      for i in s.instances:
        var one = sample()
        one.instances = @[i]
        one.createKeys.setLen(0)
        x.instances.add(
          LcnRsState.decode(encodeSnapshot(one).tryGet).tryGet.instances[0]
        )
      x.retired.setLen(0)
      x.create_keys.setLen(0)
      for k in s.createKeys:
        x.create_keys.add(
          LcnRsCreateKey(
            consumer: k.consumer, key: k.key, module: k.module, instance: k.instance
          )
        )
      encodeCbor(toCbor(x))

    var twice = sample()
    twice.createKeys.setLen(0)
    twice.instances.add(twice.instances[1])
    cases.add(("an instance listed twice", raw(twice)))
    var twoProviders = sample()
    twoProviders.createKeys.setLen(0)
    twoProviders.instances[2].providerId = "p-00-1"
    cases.add(("a provider id used twice", raw(twoProviders)))
    var ahead = sample()
    ahead.createKeys.setLen(0)
    ahead.instances[0].revision = (ahead.epoch + 1) shl 32
    cases.add(("a revision from a later epoch", raw(ahead)))
    var shared = sample()
    shared.createKeys.setLen(0)
    shared.instances[2].record.stateAssignment = Opt.some("meter-state")
    cases.add(("a shared assignment", raw(shared)))
    var unknownKey = sample()
    unknownKey.createKeys[0].instance = "nobody"
    cases.add(("a key naming an unknown instance", raw(unknownKey)))
    var stray = LcnRsState.decode(good).tryGet
    stray.instances[2].intent_revision = Opt.some(1'u64)
    cases.add(
      ("an intent revision without requested intent", encodeCbor(toCbor(stray)))
    )
    var errNoFailure = LcnRsState.decode(good).tryGet
    errNoFailure.instances[1].failure = Opt.none(LcnRsFailure)
    cases.add(("error without a failure", encodeCbor(toCbor(errNoFailure))))
    # [G357] `enforced` only beside `stopping`; neither v2 field in a v1 store.
    var strayEnforced = LcnRsState.decode(good).tryGet
    strayEnforced.instances[0].enforced =
      Opt.some(LcnRsFailure(classification: "authority-denied"))
    cases.add(("enforced out of stopping", encodeCbor(toCbor(strayEnforced))))
    var v1Done = LcnRsState.decode(good).tryGet
    v1Done.format = LcnRsStateFormatChoice(kind: LcnRsStateFormatChoiceKind.Case0)
    v1Done.completed_shutdown = Opt.some(true)
    cases.add(("a v1 store with completed_shutdown", encodeCbor(toCbor(v1Done))))
    var v1Enforced = LcnRsState.decode(good).tryGet
    v1Enforced.format = LcnRsStateFormatChoice(kind: LcnRsStateFormatChoiceKind.Case0)
    v1Enforced.instances[0].state =
      LcnRsInstanceStateChoice(kind: LcnRsInstanceStateChoiceKind.Stopping)
    v1Enforced.instances[0].enforced =
      Opt.some(LcnRsFailure(classification: "authority-denied"))
    cases.add(("a v1 store with enforced", encodeCbor(toCbor(v1Enforced))))
    # [G1430] The locks of a retired instance: names in one directory, not in a v1 store.
    var v1Locks = LcnRsState.decode(good).tryGet
    v1Locks.format = LcnRsStateFormatChoice(kind: LcnRsStateFormatChoiceKind.Case0)
    v1Locks.retired[0].host_locks = Opt.some(@["x.lock"])
    cases.add(("a v1 store with host_locks", encodeCbor(toCbor(v1Locks))))
    var noLocks = LcnRsState.decode(good).tryGet
    noLocks.retired[0].host_locks = Opt.some(newSeq[string]())
    cases.add(("host_locks without a name", encodeCbor(toCbor(noLocks))))
    var strayLock = LcnRsState.decode(good).tryGet
    strayLock.retired[0].host_locks = Opt.some(@["x.lock", "../x.lock"])
    cases.add(("a host_locks entry outside", encodeCbor(toCbor(strayLock))))
    let expected = {
      "truncated": "malformed-cbor",
      "non-deterministic": "non-deterministic-cbor",
      "schema mismatch": "not a lcn.rs_state value at []",
      "another format": "at [\"format\"]",
      "an instance listed twice": "listed twice",
      "a provider id used twice": "provider p-00-1 is listed twice",
      "a revision from a later epoch": "past the stored epoch",
      "a shared assignment": "share the state assignment",
      "a key naming an unknown instance": "unknown instance",
      "an intent revision without requested intent": "without requested intent",
      "error without a failure": "error without a failure",
      "enforced out of stopping": "an enforced classification out of stopping",
      "a v1 store with completed_shutdown":
        "a v1 state store carries completed_shutdown",
      "a v1 store with enforced": "a v1 state store carries an enforced classification",
      "a v1 store with host_locks":
        "a v1 state store carries the restart locks of a retired instance",
      "host_locks without a name": "old: host_locks is present but empty",
      "a host_locks entry outside": "old: invalid host_locks entry",
    }.toTable
    check expected.len == cases.len
    for (name, bytes) in cases:
      checkpoint name
      let dir = freshDir()
      writeRaw(dir, bytes)
      let before = rawOf(dir)
      let r = openStore(dir)
      check r.isErr and expected[name] in r.error
      check rawOf(dir) == before
      # The failed open left the lock free.
      var (s2, _) = openStore(dir & "-other").tryGet
      s2.close()

  test "the directory is made 0700 and the snapshot 0600; group access is refused":
    when defined(posix):
      let dir = freshDir() / "nested"
      var (s, _) = openStore(dir).tryGet
      s.write(sample()).tryGet
      s.close()
      var st: Stat
      check stat(cstring(dir), st) == 0
      check (st.st_mode.cint and 0o777) == 0o700
      check stat(cstring(dir / SnapshotName), st) == 0
      check (st.st_mode.cint and 0o777) == 0o600
      check chmod(cstring(dir), 0o750) == 0
      let r = openStore(dir)
      check r.isErr
      check "group or other" in r.error
      check chmod(cstring(dir), 0o700) == 0
      check openStore(dir).isOk
    elif defined(windows):
      # [G742] The user as owner and a protected DACL for that user alone.
      let dir = freshDir() / "nested"
      var (s, _) = openStore(dir).tryGet
      s.write(sample()).tryGet
      s.close()
      var info: WinFileInfo
      check winFileInfo(cstring(dir), addr info) == 0
      check info.is_owner_self == 1 and info.dacl_protected_self_only == 1
      icacls(dir, "/grant *S-1-5-32-545:(RX)")
      let r = openStore(dir)
      check r.isErr
      check "group or other" in r.error
      icacls(dir, "/remove:g *S-1-5-32-545")
      check openStore(dir).isOk

  test "a second open of one directory is refused while the first holds it":
    let dir = freshDir()
    var (a, _) = openStore(dir).tryGet
    let b = openStore(dir)
    check b.isErr
    check "in use" in b.error
    a.close()
    var (c, _) = openStore(dir).tryGet
    c.close()

  test "a snapshot over MaxStoreBytes is refused and the old one stays":
    let dir = freshDir()
    var (s, _) = openStore(dir).tryGet
    s.write(sample()).tryGet
    let before = rawOf(dir)
    var big = sample()
    let constraints = encodeCbor(cbor(newSeq[byte](1_048_000)))
    for i in 0 ..< 70:
      var x = StoredInstance(
        instance: "big-" & $i,
        record: dynRecord("/opt/x.so"),
        state: msUnloaded,
        revision: 1,
        intent: inUninitialized,
      )
      x.record.requestedPermissions[0].constraints = constraints
      big.instances.add(x)
    let r = s.write(big)
    check r.isErr
    check "exceed" in r.error
    s.close()
    check rawOf(dir) == before

  test "a write the file system refuses fails and the old snapshot stays":
    when defined(posix):
      if getuid() != 0:
        let dir = freshDir()
        var (s, _) = openStore(dir).tryGet
        s.write(sample()).tryGet
        let before = rawOf(dir)
        check chmod(cstring(dir), 0o500) == 0
        var changed = sample()
        changed.epoch += 1
        check s.write(changed).isErr
        check chmod(cstring(dir), 0o700) == 0
        s.close()
        check rawOf(dir) == before

  test "side records: put, get, list, delete, and reaping at open":
    for persistent in [true, false]:
      checkpoint $persistent
      let dir = (if persistent: freshDir() else: "")
      var (s, _) = openStore(dir).tryGet
      check s.isPersistent == persistent
      let odd = "inst/with:oddéchars"
      s.putSide("cfg", odd, [1'u8, 2, 3]).tryGet
      s.putSide("cfg", "b", [4'u8]).tryGet
      s.putSide("other", "b", [5'u8]).tryGet
      check s.getSide("cfg", odd).tryGet == Opt.some(@[1'u8, 2, 3])
      check s.getSide("cfg", "none").tryGet.isNone
      s.putSide("cfg", odd, [9'u8]).tryGet
      check s.getSide("cfg", odd).tryGet == Opt.some(@[9'u8])
      var names: seq[string]
      for (i, _) in s.listSide("cfg").tryGet:
        names.add(i)
      check names.len == 2 and odd in names and "b" in names
      s.deleteSide("cfg", "b").tryGet
      check s.getSide("cfg", "b").tryGet.isNone
      check s.reapSides(toHashSet(["b"])).tryGet == @[odd]
      check s.getSide("cfg", odd).tryGet.isNone
      check s.getSide("other", "b").tryGet == Opt.some(@[5'u8])
      s.close()

  test "[IMPL-DECISION G1435] staged side records count as present, and are on the disk before the snapshot":
    proc onDisk(dir, suffix: string): int =
      for name in fileNames(dir):
        if name.endsWith(suffix) and name != SnapshotName:
          inc result

    let dir = freshDir()
    var (s, _) = openStore(dir).tryGet
    s.putSide("cfg", "old", [1'u8]).tryGet
    s.gather(true)
    check s.gathers
    s.putSide("cfg", "a", [2'u8]).tryGet
    s.putSide("cfg", "a", [3'u8, 3]).tryGet
    s.putSide("cfg", "b", [4'u8]).tryGet
    s.putSide("prm", "b", [5'u8]).tryGet
    # Each has its name at once, and no file of it counts yet.
    check onDisk(dir, ".cbor") == 1 and onDisk(dir, TmpSuffix) == 3
    check s.getSide("cfg", "a").tryGet == Opt.some(@[3'u8, 3])
    check s.listSide("cfg").tryGet.len == 3
    s.deleteSide("cfg", "b").tryGet
    check s.getSide("cfg", "b").tryGet.isNone
    check onDisk(dir, TmpSuffix) == 2
    s.deleteSide("cfg", "old").tryGet
    check s.getSide("cfg", "old").tryGet.isNone
    when defined(lcnTestHooks):
      # A flush fails: no snapshot, no temporary file, and the next try writes all anew.
      refuseFlushesForTests(true)
      check s.write(sample()).isErr
      refuseFlushesForTests(false)
      check onDisk(dir, TmpSuffix) == 0 and not fileExists(dir / SnapshotName)
      check s.getSide("cfg", "a").tryGet == Opt.some(@[3'u8, 3])
    s.write(sample()).tryGet
    check onDisk(dir, ".cbor") == 2 and onDisk(dir, TmpSuffix) == 0
    s.gather(false)
    s.putSide("cfg", "c", [6'u8]).tryGet
    check onDisk(dir, ".cbor") == 3
    s.close()
    var (t, snap) = openStore(dir).tryGet
    check snap.isSome
    check t.getSide("cfg", "a").tryGet == Opt.some(@[3'u8, 3])
    check t.getSide("prm", "b").tryGet == Opt.some(@[5'u8])
    # Several that nothing names any more go with one flush.
    when defined(lcnTestHooks) and not defined(windows):
      let before = flushesForTests()
      check t.reapSides(toHashSet(["x"])).tryGet.len == 3
      check flushesForTests() - before == 1
    t.close()
    # In memory there is nothing to stage.
    var (m, _) = openStore("").tryGet
    m.gather(true)
    check not m.gathers
    m.putSide("cfg", "a", [1'u8]).tryGet
    check m.getSide("cfg", "a").tryGet == Opt.some(@[1'u8])

  test "a side record whose name does not match its instance fails":
    let dir = freshDir()
    var (s, _) = openStore(dir).tryGet
    s.putSide("cfg", "a", [1'u8]).tryGet
    s.putSide("cfg", "b", [2'u8]).tryGet
    var a, b: string
    for name in fileNames(dir):
      if name.startsWith("cfg-"):
        if a.len == 0:
          a = name
        else:
          b = name
    # Each record now sits under the other instance's name.
    moveFile(dir / a, dir / "swap")
    moveFile(dir / b, dir / a)
    moveFile(dir / "swap", dir / b)
    check s.listSide("cfg").isErr
    s.close()

  test "[IMPL] names the store did not write are neither read nor reaped":
    # An exFAT or network volume adds AppleDouble `._<name>` files beside each
    # file; they are not side records, whatever they hold (I88).
    let dir = freshDir()
    var (s, _) = openStore(dir).tryGet
    s.putSide("cfg", "a", [1'u8]).tryGet
    var a: string
    for name in fileNames(dir):
      if name.startsWith("cfg-"):
        a = name
    let strangers = [
      "._" & a,
      "._runtime-state.cbor",
      "cfg-0000.cbor",
      "cfg-.cbor",
      a[0 ..^ 7] & ".cbor",
      "notes.txt",
    ]
    for name in strangers:
      writeFile(dir / name, "\x00\x05\x16\x07not cbor")
    var names: seq[string]
    for (i, _) in s.listSide("cfg").tryGet:
      names.add(i)
    check names == @["a"]
    check s.reapSides(initHashSet[string]()).tryGet == @["a"]
    for name in strangers:
      check fileExists(dir / name)
    s.close()

  test "[IMPL-DECISION I96] a transfer record round-trips; a malformed one is refused":
    let r = XferRecord(
      source: "a",
      sourceAssignment: "a-state",
      mode: tmMove,
      bytes: 0,
      files: 0,
      epoch: 1_800_000_000'u64,
      at: 1_800_000_123'u64,
    )
    let bytes = xferBytes(r).tryGet
    check xferOf(bytes).tryGet == r
    var c = r
    c.mode = tmCopy
    c.bytes = 4096
    c.files = 3
    check xferOf(xferBytes(c).tryGet).tryGet == c
    check xferOf([0xA0'u8]).isErr
    check xferOf(bytes[0 ..< bytes.len - 1]).isErr
    var empty = LcnXferRecord.decode(bytes).tryGet
    empty.`from` = ""
    check xferOf(encodeCbor(toCbor(empty))).isErr

  test "[IMPL-DECISION I96] a retired instance's transfer record is kept at open; its other records are reaped":
    let dir = freshDir()
    var (s, _) = openStore(dir).tryGet
    s.putSide(XferSide, "gone", [1'u8]).tryGet
    s.putSide("cfg", "gone", [2'u8]).tryGet
    s.putSide(XferSide, "stray", [3'u8]).tryGet
    let reaped = s.reapSides(initHashSet[string](), toHashSet(["gone"])).tryGet
    check "gone" in reaped and "stray" in reaped
    check s.getSide(XferSide, "gone").tryGet == Opt.some(@[1'u8])
    check s.getSide("cfg", "gone").tryGet.isNone
    check s.getSide(XferSide, "stray").tryGet.isNone
    s.close()

  test "[IMPL-DECISION G160] declaration facts leave out local_path and reason text":
    let a = dynRecord("/opt/a/sensor.so", Opt.some("to measure"))
    let b = dynRecord("/srv/b/sensor.so")
    check recordBytes(a) != recordBytes(b)
    check factBytes(a) == factBytes(b)
    var c = b
    c.artifact.hash[0] = 1
    check factBytes(c) != factBytes(b)
    var d = b
    d.requestedPermissions[0].constraints = encodeCbor(cbor(2'u64))
    check factBytes(d) != factBytes(b)

  test "[IMPL] on Windows a reader that holds the file open delays a replace and does not fail it":
    when defined(windows):
      let dir = freshDir()
      check ensurePrivateDir(dir).isOk
      check writeAtomic(dir, "state", [1'u8]).isOk
      check heldOpen.open(dir / "state", fmRead)
      var closer: Thread[int]
      createThread(closer, closeHeldAfter, 200)
      check writeAtomic(dir, "state", [2'u8]).isOk
      joinThread(closer)
      check readBounded(dir / "state", 16).get.get == @[2'u8]
    else:
      skip()

  test "[IMPL] on Windows a reader that never closes the file fails the replace within its bound and keeps the old bytes":
    when defined(windows):
      let dir = freshDir()
      check ensurePrivateDir(dir).isOk
      check writeAtomic(dir, "state", [1'u8]).isOk
      check heldOpen.open(dir / "state", fmRead)
      let r = writeAtomic(dir, "state", [2'u8])
      close(heldOpen)
      check r.isErr
      check "cannot replace" in r.error
      check not fileExists(dir / ("state" & TmpSuffix))
      check readBounded(dir / "state", 16).get.get == @[1'u8]
    else:
      skip()

  test "[IMPL-DECISION G160] [G394] a record's extends round-trips, is written only when non-empty, and is a declaration fact":
    var earlier, other: Digest
    earlier[0] = 1
    other[0] = 2
    var a = sample()
    a.instances[0].record.extends = @[earlier, other]
    let bytes = encodeSnapshot(a).tryGet
    let b = decodeSnapshot(bytes).tryGet
    check b.instances[0].record.extends == @[earlier, other]
    check encodeSnapshot(b).tryGet == bytes
    # A record without it keeps its bytes.
    check toRs(meterRecord()).extends.isNone
    check encodeSnapshot(sample()).tryGet != bytes
    # A changed set is a changed declaration fact.
    var c = a.instances[0].record
    c.extends = @[earlier]
    check factBytes(c) != factBytes(a.instances[0].record)
    # A present but empty array is refused when read.
    var empty = toRs(meterRecord())
    empty.extends = Opt.some(newSeq[typeof(empty.implements.get[0])]())
    check fromRs(empty).error == "a record's extends is present but empty"

  test "[5-8] package-backed pending and resolved selections round-trip and enforce invariants":
    # Pending form (a) package-backed instance before first handoff.
    var pendingRec = ModuleRecord(
      module: "alpha_module",
      strategy: stHostedDynamic,
      placement: "process",
      pendingPackage: Opt.some(PackagePin(package: "logos.alpha", version: "1.2.3")),
      stateAssignment: Opt.some("a-state"),
    )
    var s1 = sample()
    s1.createKeys = @[]
    s1.instances = @[
      StoredInstance(
        instance: "alpha-1",
        record: pendingRec,
        state: msUnloaded,
        revision: 1'u64 shl 32,
        intent: inUninitialized,
        packagePin: Opt.some(PackagePin(package: "logos.alpha", version: "1.2.3")),
      )
    ]
    let b1 = encodeSnapshot(s1).tryGet
    let d1 = decodeSnapshot(b1).tryGet
    check d1.instances.len == 1
    check d1.instances[0].record.pendingPackage ==
      Opt.some(PackagePin(package: "logos.alpha", version: "1.2.3"))
    check d1.instances[0].packagePin ==
      Opt.some(PackagePin(package: "logos.alpha", version: "1.2.3"))
    check d1.instances[0].packageSelection.isNone
    check encodeSnapshot(d1).tryGet == b1

    # Resolved package-backed instance with manifest commitment and signer.
    var mc = ManifestCommitment(
      commitmentModel: "logos.commitment-model.2026-10",
      hashProfile: "logos.hash-profile.2026-08.choice-index",
      hashSuite: "logos.hash-suite.blake3-256",
    )
    mc.schemaRoot[0] = 0x11
    mc.schemaSubtreeRoot[0] = 0x22
    mc.valueRoot[0] = 0x33
    let pubKey = newSeqWith(PackageSignerKeyBytes, 0xAB'u8)
    let sel = RetainedPackageSelection(
      package: "logos.alpha",
      version: "1.2.3",
      manifestCommitment: mc,
      signerProfile: PackageSigningProfileId,
      signerPublicKey: pubKey,
    )
    var resolvedRec = meterRecord()
    resolvedRec.module = "alpha_module"
    resolvedRec.strategy = stHostedDynamic
    resolvedRec.placement = "process"
    resolvedRec.binding = ""
    resolvedRec.artifact = ArtifactRecord(
      id: "alpha",
      localPath: "/tmp/libalpha.so",
      hash: default(array[32, byte]),
      hashSuite: "logos.hash-suite.blake3-256",
    )
    var s2 = sample()
    s2.createKeys = @[]
    s2.instances = @[
      StoredInstance(
        instance: "alpha-1",
        providerId: "p-1",
        record: resolvedRec,
        state: msUnloaded,
        revision: 2'u64 shl 32,
        intent: inRequested,
        intentRevision: 1'u64 shl 32,
        origin: hostOrigin(),
        packagePin: Opt.some(PackagePin(package: "logos.alpha", version: "1.2.3")),
        packageSelection: Opt.some(sel),
      )
    ]
    let b2 = encodeSnapshot(s2).tryGet
    let d2 = decodeSnapshot(b2).tryGet
    check d2.instances[0].record.pendingPackage.isNone
    check d2.instances[0].packagePin ==
      Opt.some(PackagePin(package: "logos.alpha", version: "1.2.3"))
    check d2.instances[0].packageSelection == Opt.some(sel)
    check encodeSnapshot(d2).tryGet == b2

    # [G1430] What a retired instance left: written only where there is something.
    check "host_locks" notin cast[string](b2)
    var left = s2
    left.retired = @[RetiredId(instance: "gone", hostLocks: @["0a.lock", "grp-1.lock"])]
    let b3 = encodeSnapshot(left).tryGet
    check decodeSnapshot(b3).tryGet.retired == left.retired
    check encodeSnapshot(decodeSnapshot(b3).tryGet).tryGet == b3

    # Invariant: mismatched package_pin vs package_selection refused.
    var bad = s2
    bad.instances[0].packagePin =
      Opt.some(PackagePin(package: "logos.alpha", version: "9.9.9"))
    let badBytes = encodeSnapshot(bad).tryGet
    check decodeSnapshot(badBytes).isErr

    # Invariant: resolved package_pin without package_selection refused.
    var missingSel = s2
    missingSel.instances[0].packageSelection = Opt.none(RetainedPackageSelection)
    check decodeSnapshot(encodeSnapshot(missingSel).tryGet).isErr

    # Invariant: pending package record with non-unloaded state refused.
    var badPending = s1
    badPending.instances[0].state = msReady
    check decodeSnapshot(encodeSnapshot(badPending).tryGet).isErr

  test "[IMPL-DECISION G1504] the facts of kept state round-trip, a store without them is as before, and one that contradicts itself is refused":
    var commitment = ManifestCommitment(
      commitmentModel: "logos.commitment-model.2026-10",
      hashProfile: "logos.hash-profile.2026-08.choice-index",
      hashSuite: "logos.hash-suite.blake3-256",
    )
    commitment.valueRoot[0] = 7
    let sel = RetainedPackageSelection(
      package: "logos.alpha",
      version: "1.2.3",
      manifestCommitment: commitment,
      signerProfile: PackageSigningProfileId,
      signerPublicKey: newSeq[byte](PackageSignerKeyBytes),
    )
    func facts(serial: uint64): Opt[RetiredFacts] =
      Opt.some(
        RetiredFacts(
          module: "meter_module",
          selection: sel,
          floor: Opt.some("1.2.3-rc.1"),
          retiredSeq: serial,
          retiredAt: 1_798_761_600,
        )
      )

    var record = meterRecord(Opt.some("s-1"))
    record.strategy = stHostedDynamic
    record.placement = "process"
    record.binding = ""
    record.artifact = ArtifactRecord(
      id: "alpha",
      localPath: "/tmp/libalpha.so",
      hash: default(array[32, byte]),
      hashSuite: "logos.hash-suite.blake3-256",
    )
    var s = Snapshot(
      runtimeInstanceId: "0e5e1b7c-7c0c-4c4e-9f5e-1a2b3c4d5e6f",
      epoch: 3,
      instances: @[
        StoredInstance(
          instance: "m-1",
          created: true,
          providerId: "p-1",
          record: record,
          state: msUnloaded,
          intent: inUninitialized,
          packagePin: Opt.some(PackagePin(package: "logos.alpha", version: "1.2.3")),
          packageSelection: Opt.some(sel),
          neverStarted: true,
          stateFloor: Opt.some("1.0.0"),
        )
      ],
      retired: @[
        RetiredId(instance: "m-0", stateAssignment: Opt.some("s-0"), facts: facts(2)),
        RetiredId(instance: "old", stateAssignment: Opt.some("s-old")),
      ],
      retirements: 2,
    )
    let bytes = encodeSnapshot(s).tryGet
    let back = decodeSnapshot(bytes).tryGet
    check back.retired == s.retired and back.retirements == 2
    check back.instances[0].neverStarted
    check back.instances[0].stateFloor == Opt.some("1.0.0")
    check encodeSnapshot(back).tryGet == bytes

    # As an earlier build wrote it: nothing is known, so the instance counts as started.
    var before = s
    before.instances[0].neverStarted = false
    before.instances[0].stateFloor = Opt.none(string)
    before.retired[0].facts = Opt.none(RetiredFacts)
    before.retirements = 0
    let oldBytes = encodeSnapshot(before).tryGet
    let old = cast[string](oldBytes)
    for name in ["never_started", "state_floor", "facts", "retirements"]:
      check name notin old
    check not decodeSnapshot(oldBytes).tryGet.instances[0].neverStarted

    proc refused(change: proc(s: var Snapshot)): bool =
      var bad = s
      change(bad)
      decodeSnapshot(encodeSnapshot(bad).tryGet).isErr

    check refused(
      proc(s: var Snapshot) =
        s.retired[0].facts = facts(0)
    )
    check refused(
      proc(s: var Snapshot) =
        s.retired[0].facts = facts(3)
    )
    check refused(
      proc(s: var Snapshot) =
        s.retired[1].facts = facts(2)
    )
    check refused(
      proc(s: var Snapshot) =
        s.retired[0].stateAssignment = Opt.none(string)
    )
    check refused(
      proc(s: var Snapshot) =
        s.retired[0].facts.get.floor = Opt.some("one")
    )
    check refused(
      proc(s: var Snapshot) =
        s.instances[0].created = false
    )
    check refused(
      proc(s: var Snapshot) =
        s.instances[0].record.stateAssignment = Opt.none(string)
    )
    check refused(
      proc(s: var Snapshot) =
        s.instances[0].stateFloor = Opt.some("v1")
    )
    check refused(
      proc(s: var Snapshot) =
        s.instances[0].intent = inRequested
        s.instances[0].origin = hostOrigin()
        s.instances[0].revision = (3'u64 shl 32) + 1
        s.instances[0].intentRevision = (3'u64 shl 32) + 1
    )

  test "[IMPL-DECISION G1524] the record of a purge round-trips, a store without one is as before, and one that contradicts itself is refused":
    var s = sample()
    let without = encodeSnapshot(s).tryGet
    check "purged" notin cast[string](without)
    s.retired[0].purgedAt = Opt.some(1_798_761_600'u64)
    s.purged = @[
      PurgedName(assignment: "part-a", purgedAt: 1_798_761_601),
      PurgedName(assignment: "part-b", purgedAt: 0),
    ]
    let
      bytes = encodeSnapshot(s).tryGet
      back = decodeSnapshot(bytes).tryGet
    check back.retired == s.retired and back.purged == s.purged
    check encodeSnapshot(back).tryGet == bytes

    proc refused(change: proc(s: var Snapshot)): bool =
      var bad = s
      change(bad)
      decodeSnapshot(encodeSnapshot(bad).tryGet).isErr

    check refused(
      proc(s: var Snapshot) =
        s.retired[0].stateAssignment = Opt.none(string)
    )
    check refused(
      proc(s: var Snapshot) =
        s.purged[1].assignment = "part-a"
    )
    check refused(
      proc(s: var Snapshot) =
        s.purged[0].assignment = "meter-state" # a known instance's
    )
    check refused(
      proc(s: var Snapshot) =
        s.purged[0].assignment = "old-state" # a retired one's
    )
    # The first format has neither field.
    for byName in [false, true]:
      var old = sample()
      if byName:
        old.purged = s.purged
      else:
        old.retired = s.retired
      var raw = LcnRsState.decode(encodeSnapshot(old).tryGet).tryGet
      raw.format = LcnRsStateFormatChoice(kind: LcnRsStateFormatChoiceKind.Case0)
      let r = decodeSnapshot(encodeCbor(toCbor(raw)))
      check r.isErr and "a v1 state store carries the record of a purge" in r.error

  test "[IMPL-DECISION G1505] which package may take a state: the same one, under its first key, at a version not below its floor":
    var f = RetiredFacts(
      module: "meter_module",
      selection: RetainedPackageSelection(
        package: "logos.alpha", version: "2.0.0", signerPublicKey: @[1'u8]
      ),
      floor: Opt.some("1.10.0"),
    )
    for (package, version, signer, answer) in [
      ("logos.alpha", "2.0.0", @[1'u8], Opt.none(StateRefusal)),
      ("logos.alpha", "1.10.0", @[1'u8], Opt.none(StateRefusal)),
      ("logos.alpha", "1.10.0-rc.1", @[1'u8], Opt.some(srFloor)),
      ("logos.alpha", "1.9.9", @[1'u8], Opt.some(srFloor)),
      ("logos.alpha", "newest", @[1'u8], Opt.some(srFloor)),
      ("logos.alpha", "2.0.0", @[2'u8], Opt.some(srOtherPublisher)),
      ("logos.beta", "2.0.0", @[1'u8], Opt.some(srOtherPackage)),
    ]:
      check f.stateRefusal(package, version, signer) == answer
    f.floor = Opt.none(string)
    check f.stateRefusal("logos.alpha", "0.0.1", @[1'u8]).isNone
