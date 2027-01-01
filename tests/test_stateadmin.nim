## Offline administration of module state (`runtime/stateadmin.nim`; Tier 4b
## step 4b-7, part 7c; DECISIONS G143 as re-decided 2026-11-15, I96, I245, G1524): what
## `logosctl state list`, `state show` and `state purge` do. Stores are written directly
## (`store.nim`), as a stopped Runtime leaves them; state directories live in
## the worktree's `build/` (renames and modes need POSIX semantics).

import std/[os, random, sequtils, strutils, times]
when defined(posix):
  import std/posix
elif defined(windows):
  import std/osproc
import unittest2
import logos_sdk_common/cbor
import logos_sdk_common/commitment
import logos_sdk_common/crypto/blake3
import logos_sdk_common/testing/repopaths
import
  ../src/logos_core/runtime/[
    config, configcheck, plumbing, records, settings, stateadmin, statexfer, store,
    store_types,
  ]
from ../src/logos_core/runtime/hostlock import lockName
from ../src/logos_core/durable import
  noteDiskForTests, notedDiskForTests, refuseFlushesForTests, refuseWritesForTests
import ./support/[coretuner, powercut]
import logos_sdk/testing/kitbuild

let work = scratchBase(repoRoot(1) / "build") / "stateadmin" / kitVariant
removeDir(work)
createDir(work)

var bases = 0

proc freshBase(): string =
  inc bases
  result = work / ("s" & $bases)
  createDir(result / "state")

proc storeOf(base: string): string =
  base / "store"

proc rootOf(base: string): string =
  base / "state"

proc stateOf(base, assignment: string): string =
  base / "state" / assignment

func rec(assignment: string): ModuleRecord =
  ModuleRecord(
    module: "holder_module",
    strategy: stDirectStatic,
    binding: "holder",
    stateAssignment: Opt.some(assignment),
  )

proc live(id, assignment: string, n: uint64): StoredInstance =
  let ep = 3_000_000'u64
  StoredInstance(
    instance: id,
    record: rec(assignment),
    state: msUnloaded,
    revision: (ep shl 32) + n,
    intent: inUninitialized,
  )

proc writeStore(
    base: string,
    instances: seq[StoredInstance],
    retired: seq[RetiredId],
    xfers: seq[(string, XferRecord)] = @[],
) =
  var (s, _) = openStore(storeOf(base)).tryGet
  s.write(
    Snapshot(
      runtimeInstanceId: "rt-admin",
      epoch: 3_000_000,
      instances: instances,
      retired: retired,
    )
  ).tryGet
  for (id, r) in xfers:
    s.putSide(XferSide, id, xferBytes(r).tryGet).tryGet
  s.close()

proc snapshotBytes(base: string): string =
  readFile(storeOf(base) / SnapshotName)

proc stored(base: string): Snapshot =
  let text = snapshotBytes(base)
  decodeSnapshot(text.toOpenArrayByte(0, text.high)).tryGet

proc fill(dir: string, files: openArray[(string, string)]) =
  createDir(dir)
  for (name, text) in files:
    createDir(parentDir(dir / name))
    writeFile(dir / name, text)

proc asRoot(): bool =
  when defined(posix):
    getuid() == 0
  else:
    true

proc setMode(path: string, mode: int) =
  when defined(posix):
    doAssert chmod(cstring(path), Mode(mode)) == 0

proc reserved(base: string): seq[string] =
  var found: seq[string] = @[]
  for f in walkDir(rootOf(base), relative = true):
    if isReserved(f.path):
      found.add(f.path)
  found

proc layout(): string =
  ## `a` live with `a-state`; `r` retired with `r-state`; `m` retired, its
  ## state moved to the live `b`; `gone` retired without a directory; `c`
  ## retired after `r`'s state was copied to it (its record kept with its
  ## tombstone); an operator's `orphan`; an unfinished staging name; and the record of a
  ## move of `a`'s state to `d`, which a start left that was cut off before its commit.
  let base = freshBase()
  writeStore(
    base,
    @[live("a", "a-state", 1), live("b", "b-state", 2)],
    @[
      RetiredId(instance: "r", stateAssignment: Opt.some("r-state")),
      RetiredId(instance: "m", stateAssignment: Opt.some("m-state")),
      RetiredId(instance: "gone", stateAssignment: Opt.some("gone-state")),
      RetiredId(instance: "nothing", stateAssignment: Opt.none(string)),
      RetiredId(instance: "c", stateAssignment: Opt.some("c-state")),
    ],
    @[
      (
        "b",
        XferRecord(
          source: "m", sourceAssignment: "m-state", mode: tmMove, epoch: 3_000_000
        ),
      ),
      (
        "c",
        XferRecord(
          source: "r",
          sourceAssignment: "r-state",
          mode: tmCopy,
          bytes: 5,
          files: 1,
          epoch: 3_000_000,
        ),
      ),
      (
        "d",
        XferRecord(
          source: "a", sourceAssignment: "a-state", mode: tmMove, epoch: 3_000_000
        ),
      ),
    ],
  )
  fill(stateOf(base, "a-state"), [("data", "aaaa")])
  fill(stateOf(base, "b-state"), [("data", "bb"), ("sub/more", "bbb")])
  fill(stateOf(base, "r-state"), [("data", "rrrrr")])
  fill(stateOf(base, "c-state"), [("data", "rrrrr")])
  fill(stateOf(base, "orphan"), [])
  fill(stateOf(base, stagingName("z-state")), [("half", "x")])
  base

suite "run.state: offline state list and purge (G143; I96, part 7c)":
  test "[IMPL-DECISION G143] state list: every assignment and directory with its holder, size and provenance":
    let base = layout()
    let before = snapshotBytes(base)
    let xs = listState(storeOf(base), rootOf(base)).tryGet
    check xs.mapIt(it.name) ==
      @[
        stagingName("z-state"), "a-state", "b-state", "c-state", "gone-state",
        "m-state", "orphan", "r-state",
      ]
    proc at(name: string): StateEntry =
      for x in xs:
        if x.name == name:
          return x

    check at("a-state").holder == hoLive and at("a-state").instance == "a"
    check at("a-state").present and at("a-state").bytes == 4 and at("a-state").files == 1
    # [IMPL-DECISION G1435] The state does not name `d`, so nothing was moved.
    check at("a-state").moved == ""
    check at("b-state").bytes == 5 and at("b-state").files == 2
    check at("b-state").origin == "from m (m-state), move"
    check at("m-state").holder == hoRetired and at("m-state").instance == "m"
    check not at("m-state").present
    check at("m-state").moved == "to b, move"
    check at("r-state").holder == hoRetired and at("r-state").present
    # A retired target keeps its provenance (owner's condition 4).
    check at("c-state").holder == hoRetired and at("c-state").instance == "c"
    check at("c-state").origin == "from r (r-state), copy"
    check at("r-state").moved == "to c, copy"
    check at("gone-state").holder == hoRetired and not at("gone-state").present
    check at("orphan").holder == hoNone and at("orphan").instance == ""
    check at(stagingName("z-state")).holder == hoUnfinished
    # Nothing written.
    check snapshotBytes(base) == before

  test "[IMPL-DECISION G143] state list and purge: refused while a Runtime holds the store, and without one":
    let base = layout()
    var (held, _) = openStore(storeOf(base)).tryGet
    let r = listState(storeOf(base), rootOf(base))
    check r.isErr and r.error.code == ecModule and "in use" in r.error.message
    let p = purgeState(storeOf(base), rootOf(base), instance = Opt.some("r"))
    check p.isErr and p.error.code == ecModule
    held.close()
    check dirExists(stateOf(base, "r-state"))
    let none = listState(base / "no-store", rootOf(base))
    check none.isErr and none.error.code == ecInvalidParams
    check not dirExists(base / "no-store")

  test "[IMPL-DECISION G143] [RUN-1020] [BCP-0092] state purge: a retired instance's directory is removed; its tombstone keeps the assignment":
    when not (defined(posix) or defined(windows)):
      let base = layout()
      let r = purgeState(storeOf(base), rootOf(base), instance = Opt.some("r"))
      check r.isErr and r.error.code == ecModule
      check dirExists(stateOf(base, "r-state"))
    else:
      let base = layout()
      # `c`, the copy's target, is retired and its directory gone: no rename
      # is owed to it, so `r` stays purgeable.
      removeDir(stateOf(base, "c-state"))
      let p = purgeState(storeOf(base), rootOf(base), instance = Opt.some("r")).tryGet
      check p.removed and p.assignment == "r-state"
      check p.bytes == 5 and p.files == 1
      check not dirExists(stateOf(base, "r-state"))
      check reserved(base) == @[stagingName("z-state")]
      check stored(base).retired.anyIt(
        it.instance == "r" and it.stateAssignment == Opt.some("r-state")
      )
      # Again: nothing left to remove.
      let again =
        purgeState(storeOf(base), rootOf(base), instance = Opt.some("r")).tryGet
      check not again.removed
      # A directory no instance names.
      let o =
        purgeState(storeOf(base), rootOf(base), assignment = Opt.some("orphan")).tryGet
      check o.removed and not dirExists(stateOf(base, "orphan"))

  test "[IMPL-DECISION G143] state purge refusals: live state, unknown names, configured assignments, links":
    when not (defined(posix) or defined(windows)):
      skip()
      break
    let base = layout()
    proc refused(
        instance = Opt.none(string),
        assignment = Opt.none(string),
        configured: seq[string] = @[],
        text: string,
    ): bool =
      let r = purgeState(storeOf(base), rootOf(base), instance, assignment, configured)
      result = r.isErr and r.error.code == ecInvalidParams and text in r.error.message
      if not result:
        echo "purge: ", r

    check refused(instance = Opt.some("a"), text = "is live: retire it first")
    check refused(instance = Opt.some("zz"), text = "was never retired")
    check refused(instance = Opt.some("nothing"), text = "kept no state assignment")
    check refused(assignment = Opt.some("a-state"), text = "live instance a's")
    check refused(assignment = Opt.some("r-state"), text = "purge it by its instance")
    check refused(assignment = Opt.some("../x"), text = "not a state assignment")
    check refused(
      assignment = Opt.some(stagingName("z-state")), text = "not a state assignment"
    )
    check refused(
      instance = Opt.some("r"),
      configured = @["r-state"],
      text = "the configuration names",
    )
    check refused(text = "name an instance or an assignment")
    check refused(
      instance = Opt.some("r"),
      assignment = Opt.some("orphan"),
      text = "name an instance",
    )
    # A link (or Windows directory junction): its target is the operator's to remove.
    let elsewhere = base / "elsewhere"
    fill(elsewhere, [("data", "kept")])
    removeDir(stateOf(base, "r-state"))
    when defined(windows):
      doAssert execCmd(
        "cmd /c mklink /J " & quoteShell(stateOf(base, "r-state")) & " " &
          quoteShell(elsewhere)
      ) == 0
    else:
      createSymlink(elsewhere, stateOf(base, "r-state"))
    check refused(instance = Opt.some("r"), text = "is a symbolic link")
    check readFile(elsewhere / "data") == "kept"
    when defined(windows):
      doAssert execCmd("cmd /c rmdir " & quoteShell(stateOf(base, "r-state"))) == 0
    check dirExists(stateOf(base, "a-state")) and dirExists(stateOf(base, "orphan"))

  test "[IMPL-DECISION I96] state purge is refused while a state transfer from the assignment is owed (owner's condition 3)":
    when not (defined(posix) or defined(windows)):
      skip()
      break
    let base = layout()
    # The rename to `b` is owed: `b-state` is missing and `m-state` is there.
    removeDir(stateOf(base, "b-state"))
    fill(stateOf(base, "m-state"), [("data", "m's")])
    let r = purgeState(storeOf(base), rootOf(base), instance = Opt.some("m"))
    check r.isErr and r.error.code == ecNotReady
    check "the next start of b completes it" in r.error.message
    check readFile(stateOf(base, "m-state") / "data") == "m's"
    # Once `b`'s directory is there, `m`'s leftover may go.
    fill(stateOf(base, "b-state"), [])
    check purgeState(storeOf(base), rootOf(base), instance = Opt.some("m")).tryGet.removed

  test "[IMPL-DECISION G143] state purge removes what the module locked itself out of, and follows no link inside":
    when not (defined(posix) or defined(windows)):
      skip()
      break
    when defined(posix):
      if asRoot():
        skip()
        break
    let base = layout()
    let dir = stateOf(base, "r-state")
    fill(dir, [("locked/inner/f", "x"), ("closed/g", "y")])
    let outside = base / "outside"
    fill(outside, [("keep", "kept")])
    when defined(windows):
      doAssert execCmd(
        "cmd /c mklink /J " & quoteShell(dir / "link") & " " & quoteShell(outside)
      ) == 0
      setFilePermissions(dir / "locked" / "inner" / "f", {fpUserRead})
      setFilePermissions(dir / "closed" / "g", {fpUserRead})
    else:
      createSymlink(outside, dir / "link")
      setMode(dir / "locked" / "inner", 0o500)
      setMode(dir / "closed", 0)
    check purgeState(storeOf(base), rootOf(base), instance = Opt.some("r")).tryGet.removed
    check not dirExists(dir)
    check readFile(outside / "keep") == "kept"
    check reserved(base) == @[stagingName("z-state")]

# The record of a purge (G1524) ------------------------------------------------------

func keptFacts(serial: uint64): Opt[RetiredFacts] =
  Opt.some(
    RetiredFacts(
      module: "holder_module",
      selection: RetainedPackageSelection(
        package: "logos.alpha",
        version: "1.2.3",
        manifestCommitment: ManifestCommitment(
          commitmentModel: "logos.commitment-model.2026-10",
          hashProfile: "logos.hash-profile.2026-08.choice-index",
          hashSuite: "logos.hash-suite.blake3-256",
        ),
        signerProfile: PackageSigningProfileId,
        signerPublicKey: newSeq[byte](PackageSignerKeyBytes),
      ),
      floor: Opt.some("1.0.0"),
      retiredSeq: serial,
      retiredAt: 1_798_761_600,
    )
  )

proc bytesOf(s: Snapshot): string =
  for b in encodeSnapshot(s).tryGet:
    result.add(char(b))

proc afterShutdown(): (string, Snapshot) =
  ## The state that a completed shutdown left, with something in each of its fields: `x`,
  ## whose stop was still under way; `r` and `q`, retired with their states there; and
  ## `orphan`, a directory that no instance had.
  let base = freshBase()
  var x = live("x", "x-state", 7)
  x.state = msStopping
  x.failure = Opt.some(Failure(kind: fkCleanupTimeout, reason: "the deadline passed"))
  x.enforced = Opt.some(Failure(kind: fkAuthorityRevoked))
  x.intent = inRequested
  x.intentRevision = (3_000_000'u64 shl 32) + 2
  x.origin = hostOrigin()
  var made = live("made", "made-state", 3)
  made.created = true
  let snap = Snapshot(
    runtimeInstanceId: "rt-admin",
    epoch: 3_000_000,
    instances: @[x, made],
    retired: @[
      RetiredId(
        instance: "r",
        stateAssignment: Opt.some("r-state"),
        hostLocks: @[lockName("r")],
        facts: keptFacts(2),
      ),
      RetiredId(
        instance: "q",
        stateAssignment: Opt.some("q-state"),
        hostLocks: @[lockName("q")],
        facts: keptFacts(1),
      ),
    ],
    createKeys:
      @[CreateKey(consumer: "x", key: "k", module: "holder_module", instance: "made")],
    retirements: 2,
    completedShutdown: true,
  )
  var (s, _) = openStore(storeOf(base)).tryGet
  s.write(snap).tryGet
  s.close()
  for name in ["x-state", "made-state", "r-state", "q-state", "orphan"]:
    fill(stateOf(base, name), [("data", name), ("sub/more", "more")])
  (base, snap)

proc entry(base, name: string): StateEntry =
  for x in listState(storeOf(base), rootOf(base)).tryGet:
    if x.name == name:
      return x
  doAssert false, name & " is not in the list"

proc purge(base, name: string): Result[Purged, StateError] =
  ## `r` by its instance, anything else by its assignment.
  if name == "r-state":
    purgeState(storeOf(base), rootOf(base), instance = Opt.some("r"))
  else:
    purgeState(storeOf(base), rootOf(base), assignment = Opt.some(name))

func purgeOf(s: Snapshot, name: string): Opt[uint64] =
  for r in s.retired:
    if r.stateAssignment == Opt.some(name):
      return r.purgedAt
  for p in s.purged:
    if p.assignment == name:
      return Opt.some(p.purgedAt)
  Opt.none(uint64)

proc isWhole(dir, name: string): bool =
  fileExists(dir / "data") and readFile(dir / "data") == name and
    fileExists(dir / "sub" / "more") and readFile(dir / "sub" / "more") == "more"

when defined(posix) or defined(windows):
  suite "run.state: what a purge leaves in the Runtime's state (G1524)":
    teardown:
      stopPurgeForTests(0)
      refuseWritesForTests(false)
      refuseFlushesForTests(false)
      noteDiskForTests(false)

    test "[IMPL-DECISION G1524] the state says that the directory was purged and when, and everything else in it stays as it was read":
      let (base, before) = afterShutdown()
      let began = uint64(getTime().toUnix)
      check base.purge("r-state").tryGet.removed
      check base.purge("orphan").tryGet.removed
      let ended = uint64(getTime().toUnix)
      let now = stored(base)
      check now.retired[0].purgedAt.get in began .. ended
      check now.purged.len == 1 and now.purged[0].purgedAt in began .. ended
      var wanted = before
      wanted.retired[0].purgedAt = now.retired[0].purgedAt
      # Nothing is left that they describe.
      wanted.retired[0].facts = Opt.none(RetiredFacts)
      wanted.purged =
        @[PurgedName(assignment: "orphan", purgedAt: now.purged[0].purgedAt)]
      check snapshotBytes(base) == bytesOf(wanted)
      check now.completedShutdown

      let r = base.entry("r-state")
      check r.holder == hoPurged and r.instance == "r" and not r.present
      check r.purgedAt == now.retired[0].purgedAt
      let o = base.entry("orphan")
      check o.holder == hoPurged and o.instance == "" and not o.present
      check o.purgedAt.isSome
      check base.entry("q-state").holder == hoRetired
      check base.entry("q-state").purgedAt.isNone

      # A directory that comes back by another hand is shown as what it is.
      for name in ["r-state", "orphan"]:
        fill(stateOf(base, name), [("data", "copied back")])
      check base.entry("r-state").holder == hoRetired
      check base.entry("orphan").holder == hoNone
      check base.entry("r-state").purgedAt.isNone and
        base.entry("orphan").purgedAt.isNone
      check base.purge("orphan").tryGet.removed
      check stored(base).purged.len == 1
      check base.entry("orphan").holder == hoPurged

    test "[IMPL-DECISION G1524] no record of what was not there, and never a first state":
      let (base, _) = afterShutdown()
      removeDir(stateOf(base, "r-state"))
      let before = snapshotBytes(base)
      check not base.purge("r-state").tryGet.removed
      check not base.purge("never-was").tryGet.removed
      check snapshotBytes(base) == before
      check base.entry("r-state").holder == hoRetired

      let empty = freshBase()
      var (s, none) = openStore(storeOf(empty)).tryGet
      check none.isNone
      s.close()
      fill(stateOf(empty, "orphan"), [("data", "x")])
      let p = empty.purge("orphan").tryGet
      check p.removed and p.files == 1
      check not dirExists(stateOf(empty, "orphan")) and reserved(empty).len == 0
      check not fileExists(storeOf(empty) / SnapshotName)
      check listState(storeOf(empty), rootOf(empty)).tryGet.len == 0
      # The Runtime still finds a new store (G1002).
      (s, none) = openStore(storeOf(empty)).tryGet
      check none.isNone and s.wasNew
      s.close()

    test "[IMPL-DECISION G1524] a purge that ends after any of its steps: the list says what is so, and the next purge of that state finishes it":
      for name in ["r-state", "orphan"]:
        checkpoint name
        let (base, before) = afterShutdown()
        let
          aside = stateOf(base, purgingName(name))
          size = uint64(name.len + 4)

        # The directory has its other name, and nothing says that it was purged.
        stopPurgeForTests(1)
        check base.purge(name).isErr
        check not dirExists(stateOf(base, name)) and aside.isWhole(name)
        check snapshotBytes(base) == bytesOf(before)
        check base.entry(purgingName(name)).holder == hoUnfinished
        check base.entry(purgingName(name)).origin ==
          "from " & name & ", an interrupted purge: the next start puts it back"
        if name == "r-state":
          check base.entry(name).holder == hoRetired and not base.entry(name).present
        # The purge of another state leaves it alone.
        stopPurgeForTests(0)
        check purgeState(storeOf(base), rootOf(base), instance = Opt.some("q")).tryGet.removed
        check aside.isWhole(name)

        # Once more; then it ends with the record written.
        stopPurgeForTests(2)
        check base.purge(name).isErr
        check not dirExists(stateOf(base, name)) and aside.isWhole(name)
        let recorded = snapshotBytes(base)
        check stored(base).purgeOf(name).isSome
        check base.entry(name).holder == hoPurged
        check base.entry(purgingName(name)).origin ==
          "from " & name & ", an interrupted purge: the next start removes it"

        stopPurgeForTests(0)
        let p = base.purge(name).tryGet
        check p.removed and p.assignment == name and p.files == 2 and p.bytes == size
        check p.dir == stateOf(base, name)
        check reserved(base).len == 0 and not dirExists(stateOf(base, name))
        check snapshotBytes(base) == recorded
        check not base.purge(name).tryGet.removed

    test "[IMPL-DECISION G1524] an interrupted purge whose state has a directory again is the operator's to decide":
      let (base, before) = afterShutdown()
      stopPurgeForTests(1)
      check base.purge("r-state").isErr
      stopPurgeForTests(0)
      fill(stateOf(base, "r-state"), [("data", "another")])
      check base.entry(purgingName("r-state")).origin ==
        "from r-state, an interrupted purge: the next start leaves it, since r-state " &
        "has a directory again: remove the one that is not needed"
      let again = base.purge("r-state")
      check again.isErr and again.error.code == ecInvalidParams
      check "is there again" in again.error.message
      check stateOf(base, purgingName("r-state")).isWhole("r-state")
      check readFile(stateOf(base, "r-state") / "data") == "another"
      check snapshotBytes(base) == bytesOf(before)
      removeDir(stateOf(base, purgingName("r-state")))
      check base.purge("r-state").tryGet.removed
      check stored(base).purgeOf("r-state").isSome

    test "[IMPL-DECISION G1524] a purge that cannot be recorded purges nothing":
      let (base, before) = afterShutdown()
      refuseWritesForTests(true)
      let p = base.purge("r-state")
      refuseWritesForTests(false)
      check p.isErr and p.error.code == ecModule
      check "cannot be recorded" in p.error.message
      check "nothing was purged" in p.error.message
      check stateOf(base, "r-state").isWhole("r-state")
      check reserved(base).len == 0
      check snapshotBytes(base) == bytesOf(before)
      check base.purge("r-state").tryGet.removed

      # Each flush of a purge once.
      var
        after = 0
        failed = 0
      while true:
        checkpoint "after " & $after & " flushes"
        let (base, before) = afterShutdown()
        refuseFlushesForTests(true, after)
        let p = base.purge("r-state")
        refuseFlushesForTests(false)
        let
          aside = stateOf(base, purgingName("r-state"))
          isRecorded = stored(base).purgeOf("r-state").isSome
        if p.isOk:
          check isRecorded and reserved(base).len == 0
          break
        inc failed
        if isRecorded:
          check not dirExists(stateOf(base, "r-state"))
        else:
          check snapshotBytes(base) == bytesOf(before)
          check aside.isWhole("r-state") or stateOf(base, "r-state").isWhole("r-state")
        discard base.purge("r-state").tryGet
        check stored(base).purgeOf("r-state").isSome
        check reserved(base).len == 0 and not dirExists(stateOf(base, "r-state"))
        inc after
      # Windows flushes no directory.
      check failed >= (when defined(windows): 1 else: 3)

    test "[IMPL-DECISION G1524] a state that this build cannot write back as it was read is not written, and nothing is purged":
      let (base, before) = afterShutdown()
      var raw = LcnRsState.decode(encodeSnapshot(before).tryGet).tryGet

      proc refusedWith(bytes: seq[byte], code: ErrorCode, text: string) =
        var file = newString(bytes.len)
        for i, b in bytes:
          file[i] = char(b)
        writeFile(storeOf(base) / SnapshotName, file)
        let p = base.purge("r-state")
        check p.isErr and p.error.code == code and text in p.error.message
        if p.isErr and text notin p.error.message:
          echo p.error.message
        check stateOf(base, "r-state").isWhole("r-state") and reserved(base).len == 0
        check snapshotBytes(base) == file

      # A field that only a later build knows.
      var later = toCbor(raw)
      later.entries.add((cbor("zz_later"), cbor(1'u64)))
      refusedWith(encodeCbor(later), ecModule, "does not decode")
      # A format that only a later build knows: the last character of its name.
      var bytes = encodeSnapshot(before).tryGet
      let at = bytesOf(before).find(StoreFormat) + StoreFormat.high
      check char(bytes[at]) == '2'
      bytes[at] = byte('3')
      refusedWith(bytes, ecModule, "does not decode")
      # The first format: a start of the Runtime brings it up to date.
      raw = LcnRsState.decode(
        encodeSnapshot(
          Snapshot(
            runtimeInstanceId: "rt-admin",
            epoch: 1,
            retired: @[RetiredId(instance: "r", stateAssignment: Opt.some("r-state"))],
          )
        ).tryGet
      ).tryGet
      raw.format = LcnRsStateFormatChoice(kind: LcnRsStateFormatChoiceKind.Case0)
      refusedWith(encodeCbor(toCbor(raw)), ecNotReady, "start the Runtime once")

    test "[IMPL-DECISION G1524] a power cut at any moment of a purge leaves the whole state without a record, or the record without the state":
      for name in ["r-state", "orphan"]:
        let (base, _) = afterShutdown()
        var disk = loadDisk(base)
        noteDiskForTests(true)
        check base.purge(name).tryGet.removed
        let ops = notedDiskForTests()
        noteDiskForTests(false)
        let at = work / "cut"
        var
          rng = initRand(1524)
          cuts = 0
          isPurged = 0
        for i in 0 .. ops.len:
          if i > 0:
            disk.apply(ops[i - 1])
          for image in disk.images(rng):
            inc cuts
            checkpoint name & ", image " & $cuts & ", after " & $i & " of " & $ops.len
            let (isThere, bytes) = image.bytesAt("store" / SnapshotName)
            check isThere
            let snap = decodeSnapshot(bytes)
            check snap.isOk
            if snap.isErr:
              continue
            let
              hasDir = image.bytesAt("state" / name / "data").isThere
              hasAside = image.bytesAt("state" / purgingName(name) / "data").isThere
            check hasDir != hasAside
            if snap.get.purgeOf(name).isSome:
              inc isPurged
              check not hasDir
            image.putUnder(at)
            check at.purge(name).tryGet.removed
            check stored(at).purgeOf(name).isSome
            check reserved(at).len == 0 and not dirExists(stateOf(at, name))
        echo "  ", cuts, " images, ", isPurged, " with the record"
        check cuts - isPurged >= 3 and isPurged >= 1
        removeDir(at)

# state show -------------------------------------------------------------------------

func root(name: string): Digest =
  blake3(name.toOpenArrayByte(0, name.high))

let
  tuned = tunerAccepted(provisioned = Opt.some(tunerValue("file")))
  tunedLive = tunerAccepted(live = true)

proc tunedInstance(id: string, n: uint64): StoredInstance =
  result = live(id, id & "-state", n)
  result.record.module = "tuner_module"
  result.record.configuration = Opt.some(tuned.digest)

proc packaged(id: string, n: uint64, resolved: bool): StoredInstance =
  let pin = PackagePin(package: "example.tuner", version: "1.2.3")
  result = live(id, id & "-state", n)
  result.created = true
  result.packagePin = Opt.some(pin)
  result.record = ModuleRecord(
    module: "tuner_module",
    strategy: stHostedDynamic,
    placement: "process",
    stateAssignment: Opt.some(id & "-state"),
  )
  if resolved:
    result.record.artifact = ArtifactRecord(
      id: "tuner",
      localPath: "/opt/libtuner.so",
      hashSuite: "logos.hash-suite.blake3-256",
    )
    result.packageSelection = Opt.some(
      RetainedPackageSelection(
        package: pin.package,
        version: pin.version,
        manifestCommitment: ManifestCommitment(
          commitmentModel: "logos.commitment-model.2026-10",
          hashProfile: "logos.hash-profile.2026-08.choice-index",
          hashSuite: "logos.hash-suite.blake3-256",
        ),
        signerProfile: PackageSigningProfileId,
        signerPublicKey: newSeqWith(PackageSignerKeyBytes, 0xAB'u8),
      )
    )
  else:
    result.record.pendingPackage = Opt.some(pin)

proc stage(s: var ConfigState, value: seq[byte], provenance = pvRuntimeControlUpdate) =
  ## Stages `value` as `update_configuration` does.
  let root = checkValue(
    s.binding.digest, s.binding.document, s.binding.root,
    s.binding.commitment.subtreeRoot, value,
  ).tryGet
  let b = newBlob(value)
  s.adopt(s.withStaged(b, root, provenance))
  drop(b)

proc promote(s: var ConfigState) =
  s.adopt(s.withAttempt(s.staged.get))
  s.adopt(s.promoted)

proc putConfig(base, id: string, s: var ConfigState) =
  ## Writes the `cfg` record and lets go of the state.
  var (st, _) = openStore(storeOf(base)).tryGet
  st.putSide(ConfigSide, id, configBytes(s).tryGet).tryGet
  st.close()
  s.release()

proc putSettings(base, id: string, s: SettingsState) =
  var (st, _) = openStore(storeOf(base)).tryGet
  st.putSide(PrmSide, id, prmBytes(s).tryGet).tryGet
  st.close()

proc named(xs: seq[ShownInstance], id: string): ShownInstance =
  for x in xs:
    if x.instance == id:
      return x

proc heldTuner(id: string, value: seq[byte], live = false): HeldValue =
  HeldValue(
    instance: id, declaration: Opt.some(tunerDeclBytes(live = live)), value: value
  )

suite "run.state: offline state show (I245)":
  setup:
    let blobs = liveConfigBlobs()

  teardown:
    check liveConfigBlobs() == blobs

  test "[IMPL] [I245] what an instance does not have is absent, never empty":
    let base = freshBase()
    var full = live("full", "full-state", 1)
    full.providerId = "p-1"
    full.record.primaryContract = Opt.some(root("primary"))
    full.record.implements = @[root("interface")]
    full.record.extends = @[root("earlier")]
    var only = live("interfaces", "interfaces-state", 2)
    only.providerId = "p-2"
    only.record.implements = @[root("interface")]
    writeStore(
      base,
      @[
        only,
        live("bare", "bare-state", 3),
        full,
        packaged("new", 4, resolved = false),
        packaged("done", 5, resolved = true),
      ],
      @[],
    )
    putSettings(base, "full", initialSettings(@[]))
    putSettings(
      base,
      "interfaces",
      SettingsState(
        revision: 7,
        permissions: @[PermissionSetting(permission: "a.b", constraints: @[0xA0'u8])],
        application: saPending,
      ),
    )
    let before = snapshotBytes(base)
    let xs = showState(storeOf(base)).tryGet
    check xs.mapIt(it.instance) == @["bare", "done", "full", "interfaces", "new"]
    let bare = xs.named("bare")
    check bare.module == "holder_module" and not bare.created
    check bare.stateAssignment == Opt.some("bare-state")
    check bare.settings.isNone and bare.configuration.isNone
    check bare.provider.isNone and bare.provided.isNone and bare.package.isNone
    # No permission at all is a list, at a revision.
    let f = xs.named("full")
    check f.settings.isSome and f.settings.get.permissions.len == 0
    check f.settings.get.revision == 1 and f.settings.get.application == saApplied
    check f.provider.get.id == "p-1"
    check f.provider.get.primaryContract == Opt.some(root("primary"))
    check f.provider.get.implements == @[root("interface")]
    check f.provider.get.extends == @[root("earlier")]
    # A module of interfaces only has a provider record without a primary contract;
    # a pending status is given as stored.
    let i = xs.named("interfaces")
    check i.provider.get.id == "p-2" and i.provider.get.primaryContract.isNone
    check i.settings.get.revision == 7 and i.settings.get.application == saPending
    check i.settings.get.permissions[0].constraints == @[0xA0'u8]
    for (id, resolved) in [("new", false), ("done", true)]:
      let p = xs.named(id)
      check p.created and p.packageResolved == resolved
      check p.package == Opt.some(
        PackagePin(package: "example.tuner", version: "1.2.3")
      )
      check p.provider.isNone and p.configuration.isNone
    check snapshotBytes(base) == before

  test "[IMPL] [I245] [CFG-0047] both records are given as stored, with what a start selects: staged, current, none or ineligible":
    let base = freshBase()
    writeStore(
      base,
      @[
        tunedInstance("staged", 1),
        tunedInstance("current", 2),
        tunedInstance("none", 3),
        tunedInstance("ineligible", 4),
      ],
      @[],
    )
    var s = tuned.initialState
    s.promote()
    s.stage(tunerValue("mine"))
    putConfig(base, "staged", s)
    s = tuned.initialState
    s.promote()
    putConfig(base, "current", s)
    s = tuned.initialState
    s.adopt(s.discarded)
    putConfig(base, "none", s)
    s = tuned.initialState
    s.promote()
    s.stage(tunerValue("mine"))
    s.staged.get.commitment.schemaRoot = root("another schema")
    putConfig(base, "ineligible", s)
    let provided = tuned.provisioned.get.valueRoot

    let xs = showState(storeOf(base)).tryGet
    for x in xs:
      checkpoint x.instance
      let c = x.configuration.get
      check $c.selected == x.instance
      check c.root == TunerRoot and c.commitment == tuned.roots
      check c.lastProvisioned == Opt.some(provided)
      # [O-1] The values are left out unless the instance is named.
      for rec in [c.current, c.staged]:
        if rec.isSome:
          check rec.get.value.isNone and rec.get.bytes > 0
    let w = xs.named("staged").configuration.get
    check w.current.get.valueRoot == provided
    check w.current.get.provenance == pvProtectedProvisioning
    check w.staged.get.provenance == pvRuntimeControlUpdate
    check w.staged.get.valueRoot != provided
    check w.staged.get.valueRevision == w.stateRevision
    check w.current.get.eligible and w.staged.get.eligible
    let n = xs.named("none").configuration.get
    check n.current.isNone and n.staged.isNone and n.stateRevision == 2
    let i = xs.named("ineligible").configuration.get
    check i.current.get.eligible and not i.staged.get.eligible
    check i.staged.get.commitment.schemaRoot == root("another schema")

    let one = showState(storeOf(base), Opt.some("staged")).tryGet
    check one.len == 1
    check one[0].configuration.get.staged.get.value == Opt.some(tunerValue("mine"))
    check one[0].configuration.get.current.get.value == Opt.some(tunerValue("file"))

  test "[IMPL] [I245] what a start refuses is refused, naming the instance":
    proc refused(base: string, code: ErrorCode, texts: varargs[string]): bool =
      result = true
      for instance in [Opt.none(string), Opt.some("t")]:
        let r = showState(storeOf(base), instance)
        result = result and r.isErr and r.error.code == code
        for text in texts:
          result = result and r.isErr and text in r.error.message
        if not result:
          echo "state show: ", (if r.isErr: r.error.message else: "answered")

    block missing:
      let base = freshBase()
      writeStore(base, @[tunedInstance("t", 1)], @[])
      check refused(base, ecModule, "configuration of instance t", "is missing")
    block another:
      let base = freshBase()
      writeStore(base, @[tunedInstance("t", 1)], @[])
      var s = tunedLive.initialState
      putConfig(base, "t", s)
      check refused(base, ecModule, "configuration of instance t", "cannot be restored")
    block malformed:
      let base = freshBase()
      writeStore(base, @[live("t", "t-state", 1)], @[])
      var (st, _) = openStore(storeOf(base)).tryGet
      st.putSide(PrmSide, "t", [0x01'u8]).tryGet
      st.close()
      check refused(base, ecModule, "permission settings of instance t")
    block held:
      let base = freshBase()
      writeStore(base, @[live("t", "t-state", 1)], @[])
      var (st, _) = openStore(storeOf(base)).tryGet
      check refused(base, ecModule, "in use")
      st.close()
      check showState(storeOf(base)).isOk
    block nothing:
      let base = freshBase()
      check refused(base, ecInvalidParams, "there is no Runtime store")
      check not dirExists(storeOf(base))
    block unknown:
      let base = freshBase()
      writeStore(
        base,
        @[live("t", "t-state", 1)],
        @[RetiredId(instance: "old", stateAssignment: Opt.none(string))],
      )
      let gone = showState(storeOf(base), Opt.some("old"))
      check gone.isErr and gone.error.code == ecInvalidParams
      check "old is retired" in gone.error.message
      let none = showState(storeOf(base), Opt.some("never"))
      check none.isErr and none.error.code == ecInvalidParams
      check "no instance never" in none.error.message

  test "[IMPL] [I245] [G141] the root of what the held configuration provides, under the declaration that the instance has":
    let base = freshBase()
    var ready = packaged("ready", 3, resolved = true)
    ready.record.configuration = Opt.some(tuned.digest)
    writeStore(
      base,
      @[
        tunedInstance("t", 1),
        live("bare", "bare-state", 2),
        ready,
        packaged("new", 4, resolved = false),
        packaged("plain", 5, resolved = true),
      ],
      @[],
    )
    for id in ["t", "ready"]:
      var s = tuned.initialState
      putConfig(base, id, s)

    proc given(h: HeldValue): Result[ShownInstance, StateError] =
      ok((?showState(storeOf(base), Opt.some(h.instance), [h]))[0])

    let (same, other) = (tunerValue("file"), tunerValue("other"))
    let last = Opt.some(tuned.provisioned.get.valueRoot)
    for h in [heldTuner("t", same), HeldValue(instance: "ready", value: same)]:
      checkpoint h.instance
      let x = given(h).tryGet
      check x.provided.get.kind == pkAccepted and x.provided.get.valueRoot == last
      check x.configuration.get.lastProvisioned == last
    for h in [heldTuner("t", other), HeldValue(instance: "ready", value: other)]:
      checkpoint h.instance
      let x = given(h).tryGet
      check x.provided.get.kind == pkAccepted
      check x.provided.get.valueRoot.isSome and x.provided.get.valueRoot != last
    # Another declaration, and one that is not known yet: no root to compare.
    for (h, kind) in [
      (heldTuner("t", same, live = true), pkOtherDeclaration),
      (heldTuner("bare", same), pkOtherDeclaration),
      (HeldValue(instance: "t", value: same), pkOtherDeclaration),
      (heldTuner("ready", same), pkOtherDeclaration),
      (HeldValue(instance: "new", value: same), pkNoDeclaration),
    ]:
      checkpoint h.instance
      let x = given(h).tryGet
      check x.provided.get.kind == kind and x.provided.get.valueRoot.isNone
    # What a start refuses is an answer too, with the reason.
    proc refusal(h: HeldValue): string =
      let p = given(h).tryGet.provided.get
      if p.kind == pkRefused and p.valueRoot.isNone: p.refusal else: ""

    for (h, why) in [
      (heldTuner("t", @[0x01'u8]), "is not a complete value of"),
      (HeldValue(instance: "ready", value: @[0x01'u8]), "is not a complete value of"),
      (HeldValue(instance: "plain", value: same), "declares no configuration"),
    ]:
      checkpoint h.instance & ": " & h.refusal
      check "instance " & h.instance in h.refusal and why in h.refusal
    # A value that a start cannot stage: no revision is left, or it does not fit
    # beside the current one. One that is already accepted needs neither.
    var s = tuned.initialState
    s.revision = high(uint64) - s.headroom
    putConfig(base, "t", s)
    let worn = heldTuner("t", other).refusal
    check "instance t" in worn and "is exhausted" in worn
    check given(heldTuner("t", same)).tryGet.provided.get.valueRoot == last
    let (big, bigger) =
      (tunerValue("a", pad = 8_388_500), tunerValue("b", pad = 8_388_500))
    s = tunerAccepted(provisioned = Opt.some(big)).initialState
    s.promote()
    putConfig(base, "t", s)
    let wide = heldTuner("t", bigger).refusal
    check "instance t" in wide and "would not fit" in wide
    check given(heldTuner("t", big)).tryGet.provided.get.kind == pkAccepted
    # A value for an instance that the store does not have says nothing here.
    check showState(storeOf(base), held = [heldTuner("later", same)]).tryGet.allIt(
      it.provided.isNone
    )

  test "[IMPL] [I245] a held value that a start refuses leaves the other instances' answers whole; a fault of the store is still a failure":
    let base = freshBase()
    writeStore(base, @[tunedInstance("bad", 1), tunedInstance("good", 2)], @[])
    for id in ["bad", "good"]:
      var s = tuned.initialState
      putConfig(base, id, s)
    let value = tunerValue("file")
    let last = Opt.some(tuned.provisioned.get.valueRoot)
    let held = [heldTuner("bad", @[0x01'u8]), heldTuner("good", value)]
    let xs = showState(storeOf(base), held = held).tryGet
    check xs.mapIt(it.instance) == @["bad", "good"]
    let (bad, good) = (xs.named("bad"), xs.named("good"))
    check bad.provided.get.kind == pkRefused and bad.provided.get.valueRoot.isNone
    check "instance bad" in bad.provided.get.refusal
    # What the store holds of it is there all the same: the old value can be read.
    check bad.configuration.get.lastProvisioned == last
    let named = showState(storeOf(base), Opt.some("bad"), held).tryGet[0]
    check named.configuration.get.staged.get.value == Opt.some(value)
    check good.provided.get.kind == pkAccepted and good.provided.get.valueRoot == last
    check good.provided.get.refusal.len == 0
    # The store's own fault, with either value held.
    var (st, _) = openStore(storeOf(base)).tryGet
    st.putSide(ConfigSide, "bad", [0x01'u8]).tryGet
    st.close()
    for h in [held[0], heldTuner("bad", value)]:
      let r = showState(storeOf(base), held = [h])
      check r.isErr and r.error.code == ecModule
      check "configuration of instance bad" in r.error.message
