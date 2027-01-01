## Offline administration of module state (Tier 4b step 4b-7, part 7c;
## DECISIONS G143 as re-decided 2026-11-15, I96, I245): what `logosctl state
## list`, `state show` and `state purge` do, with the Runtime stopped.
##
## All read the Runtime's store under its lock (`store.openStore`: refused
## while a Runtime holds it). A purge writes one record into its snapshot, with the
## engine's own writer (`store.write`): that the state of one assignment was purged, and
## when (DECISIONS G1524). Nothing else here writes the store, and a snapshot that this
## build would not write byte for byte as it was read is left alone.
##
## A purge removes the preserved state directory of a
## retired instance (RUNTIME l.3452-3453: retirement is not deletion; this is
## the separately authorized disposal, BCP l.399-400), in three steps: the directory is
## renamed to `+purging-<assignment>` and `state_root` flushed; the record is written;
## the directory is removed without following any link. When it is interrupted, the next
## purge of that state or the next start (`engine.sweepTransfers`) goes by the record: it
## removes the rest, or puts the directory back (`statexfer.settlePurge`). The tombstone
## keeps reserving the assignment: it is never reused.
##
## `showState` reads the records with the engine's own procs (`configOf`,
## `settingsOf`, `config.select`, and `configcheck` for a provided value), so
## it cannot say another thing than the next start does.
##
## Every proc returns its failure; none raises.

{.push raises: [], gcsafe.}

import std/[algorithm, os, strutils, sysrand, tables, times]
import results
import logos_sdk_common/cbor
import logos_sdk_common/iface/outcome
import ./[config, configcheck, records, settings, statexfer, store]

export results, outcome
export
  config.Digest, config.Provenance, config.SchemaRoots, config.Selection,
  records.PackagePin, settings.SettingsState, settings.SettingsApplication

type
  Holder* = enum
    hoLive = "live" ## a known instance's assignment
    hoRetired = "retired" ## a tombstone's, kept reserved
    hoNone = "none" ## a directory no instance and no tombstone names
    hoPurged = "purged"
      ## [G1524] no directory: the operator purged it. `instance` is the retired one that
      ## had it, if any
    hoUnfinished = "unfinished" ## a `+transfer-…`, `+purging-…` or `+purge-…` name

  StateEntry* = object ## One line of `state list`.
    name*: string ## the assignment, or the reserved name
    holder*: Holder
    instance*: string ## the live or retired holder; empty for none
    present*: bool ## a directory (or a link to one) is there
    link*: bool ## it is a symbolic link
    bytes*: uint64 ## regular files' bytes; links inside are not followed
    files*: uint64
    origin*: string ## "from a (a-state), move": how its state came
    moved*: string ## "to b, move": where its state went
    purgedAt*: Opt[uint64] ## [G1524] of `hoPurged`: Unix seconds

  StateError* = object
    code*: ErrorCode
      ## INVALID_PARAMS: refused; NOT_READY: a transfer is owed; MODULE_ERROR: the
      ## store or the file system failed
    message*: string

  Purged* = object
    assignment*: string
    dir*: string
    removed*: bool ## false: there was no directory
    bytes*: uint64
    files*: uint64

  HeldValue* = object
    ## [I245] One instance's provisioned value in the configuration that the
    ## session holds: what the next start provides.
    instance*: string
    declaration*: Opt[seq[byte]]
      ## its entry's configuration declaration; none for an entry that names a
      ## package, whose handoff supplies it
    value*: seq[byte]

  ProvidedKind* = enum
    ## [I245] What a start makes of a provided value.
    pkAccepted = "accepted"
      ## a value of the instance's own declaration. A start that leaves a static
      ## instance out for another reason than its configuration stages nothing;
      ## the store does not show that
    pkOtherDeclaration = "other-declaration"
      ## the entry declares another configuration than the instance has, so no
      ## root compares: a start leaves a static instance's records as they are,
      ## and is refused for any other one, and for an entry that names a package
      ## where the instance has none, or the reverse
    pkNoDeclaration = "no-declaration"
      ## the instance's package has not supplied its declaration yet
    pkRefused = "refused"
      ## a start is refused for this value (`ProvidedValue.refusal`). An answer
      ## and no failure: who corrects the configuration reads the store first

  ProvidedValue* = object
    kind*: ProvidedKind
    valueRoot*: Opt[Digest]
      ## with `pkAccepted`: a start stages the value when this differs from
      ## `ShownConfiguration.lastProvisioned`
    refusal*: string ## with `pkRefused`: why, naming the instance

  ShownRecord* = object ## [I245] One configuration record as stored.
    valueRoot*: Digest
    valueRevision*: uint64
    provenance*: Provenance
    commitment*: SchemaRoots
    eligible*: bool
      ## [SPEC CONFIG l.145] under the instance's own commitment: only such a
      ## record may start it
    bytes*: int
    value*: Opt[seq[byte]] ## none unless the instance was named

  ShownConfiguration* = object ## [I245] One instance's `cfg` record.
    root*: string ## the declaration's root type
    commitment*: SchemaRoots
    stateRevision*: uint64
    current*, staged*: Opt[ShownRecord]
    selected*: Selection ## what a start uses
    lastProvisioned*: Opt[Digest] ## the root of the last provisioned value

  ShownProvider* = object
    ## [I245] An instance's provider record. `primaryContract` is none for a
    ## module that provides interfaces only.
    id*: string
    primaryContract*: Opt[Digest]
    implements*, extends*: seq[Digest]

  ShownInstance* = object
    ## [I245] A live instance as the store has it. What is none is not there;
    ## it never stands for something empty.
    instance*: string
    module*: string
    created*: bool ## made by `create_module`, not by the host's configuration
    stateAssignment*: Opt[string]
    package*: Opt[PackagePin]
    packageResolved*: bool ## the package's first handoff supplied its facts
    provider*: Opt[ShownProvider] ## none: it provides no contract
    settings*: Opt[SettingsState]
      ## as stored: not checked against a profile, and a `pending` status not
      ## settled. None: no profile was selected when a start last wrote it
    configuration*: Opt[ShownConfiguration]
      ## none: its module declares no configuration, or its package has not
      ## supplied the declaration yet
    provided*: Opt[ProvidedValue]
      ## what the held configuration provides now; none: no value

func stateError(code: ErrorCode, message: string): StateError =
  StateError(code: code, message: message)

type Opened = object
  store: Store
  snap: Snapshot
  hasSnap: bool ## a Runtime has written its state here
  xfers: OrderedTable[string, XferRecord] ## target → record

proc open(storeDir: string): Result[Opened, StateError] =
  ## The store, locked, and what the snapshot and the transfer records say.
  ## A missing store is not created.
  if not dirExists(storeDir):
    return err(stateError(ecInvalidParams, "there is no Runtime store at " & storeDir))
  let (st, snap) = openStore(storeDir).valueOr:
    return err(stateError(ecModule, "the Runtime store: " & error))
  var o = Opened(store: st, snap: snap.get(Snapshot()), hasSnap: snap.isSome)
  let sides = o.store.listSide(XferSide).valueOr:
    o.store.close()
    return err(stateError(ecModule, "the Runtime store cannot be read: " & error))
  for (id, data) in sides:
    let r = xferOf(data).valueOr:
      o.store.close()
      return err(
        stateError(ecModule, "the transfer record of " & id & " is malformed: " & error)
      )
    o.xfers[id] = r
  ok(o)

proc usage(dir: string): (uint64, uint64) =
  ## Regular files' bytes and count under `dir`; links inside are not
  ## followed, and what cannot be read is left out.
  var bytes, files = 0'u64
  try:
    for f in walkDirRec(dir, yieldFilter = {pcFile}, followFilter = {pcDir}):
      bytes += uint64(max(getFileSize(f), 0))
      inc files
  except CatchableError:
    discard
  (bytes, files)

func assignmentOf(o: Opened, instance: string, retired = false): Opt[string] =
  ## A live instance's assignment; with `retired`, a tombstone's too (a
  ## target's transfer record is kept with its tombstone: owner's condition 4).
  for x in o.snap.instances:
    if x.instance == instance:
      return x.record.stateAssignment
  if retired:
    for r in o.snap.retired:
      if r.instance == instance:
        return r.stateAssignment
  Opt.none(string)

func purgedAt(o: Opened, assignment: string): Opt[uint64] =
  ## [G1524]
  for r in o.snap.retired:
    if r.stateAssignment == Opt.some(assignment):
      return r.purgedAt
  for p in o.snap.purged:
    if p.assignment == assignment:
      return Opt.some(p.purgedAt)
  Opt.none(uint64)

proc listState*(storeDir, stateRoot: string): Result[seq[StateEntry], StateError] =
  ## [G143] Every assignment the store names and every directory in
  ## `state_root`, by name: its holder, size and transfer provenance.
  var o = ?open(storeDir)
  defer:
    o.store.close()
  var byName = initOrderedTable[string, StateEntry]()
  template at(n: string): var StateEntry =
    byName.mgetOrPut(n, StateEntry(name: n, holder: hoNone))

  for x in o.snap.instances:
    if x.record.stateAssignment.isSome:
      let n = x.record.stateAssignment.get
      at(n).holder = hoLive
      at(n).instance = x.instance
  for r in o.snap.retired:
    if r.stateAssignment.isSome:
      let n = r.stateAssignment.get
      if at(n).holder == hoNone:
        at(n).holder = hoRetired
        at(n).instance = r.instance
  for p in o.snap.purged:
    at(p.assignment).name = p.assignment
  var names: seq[string] = @[]
  try:
    for f in walkDir(stateRoot, relative = true):
      names.add(f.path)
  except CatchableError as e:
    return err(stateError(ecModule, "the state root cannot be read: " & e.msg))
  for n in names:
    if isReserved(n):
      at(n).holder = hoUnfinished
      if n.purgingOf.isSome:
        let assignment = n.purgingOf.get
        at(n).origin =
          "from " & assignment & ", an interrupted purge: the next start " & (
            if o.purgedAt(assignment).isSome:
              "removes it"
            elif entryKind(dirOf(stateRoot, assignment)) != ekMissing:
              "leaves it, since " & assignment &
                " has a directory again: remove the one that is not needed"
            else:
              "puts it back"
          )
      elif n.startsWith(PurgePrefix):
        at(n).origin = "an interrupted purge: the next start removes it"
    else:
      at(n).name = n # a directory no instance names: `none`
  for target, r in o.xfers:
    let to = o.assignmentOf(target, retired = true)
    let mode = $r.mode
    if to.isNone:
      # [G1435] A start was cut off before the state named the target: the next one
      # removes this record, and nothing was moved.
      continue
    if to.get in byName:
      at(to.get).origin = "from " & r.source & " (" & r.sourceAssignment & "), " & mode
    if r.sourceAssignment in byName:
      at(r.sourceAssignment).moved = "to " & target & ", " & mode
  var found: seq[StateEntry] = @[]
  for name, e in byName:
    var e = e
    let kind = entryKind(dirOf(stateRoot, name))
    e.present = kind in {ekDir, ekLinkToDir}
    e.link = kind == ekLinkToDir
    if e.present:
      (e.bytes, e.files) = usage(dirOf(stateRoot, name))
    elif kind == ekMissing and e.holder in {hoRetired, hoNone}:
      # [G1524] A directory that came back by another hand is shown as what it is.
      e.purgedAt = o.purgedAt(name)
      if e.purgedAt.isSome:
        e.holder = hoPurged
    found.add(e)
  found.sort(
    proc(a, b: StateEntry): int =
      cmp(a.name, b.name)
  )
  ok(found)

func `$`*(s: Selection): string =
  ## [I245] The words `state show` uses for what a start selects.
  case s
  of selNone: "none"
  of selIneligible: "ineligible"
  of selStaged: "staged"
  of selCurrent: "current"

proc shown(s: ConfigState, r: ValueRecord, values: bool): ShownRecord =
  ShownRecord(
    valueRoot: r.valueRoot,
    valueRevision: r.valueRevision,
    provenance: r.provenance,
    commitment: r.commitment,
    eligible: s.eligible(r),
    bytes: r.value.len,
    value:
      if values:
        Opt.some(r.value.toBytes)
      else:
        Opt.none(seq[byte]),
  )

proc restored(o: Opened, x: StoredInstance): Result[Opt[ConfigState], StateError] =
  ## [SPEC CONFIG §4 l.142-146; §7] The records as a start restores them
  ## (`engine.restoreConfigs`), refused where it refuses: a missing record,
  ## or one that does not hold the binding the instance names, is not the
  ## absence of a configuration. The caller releases them.
  if x.record.configuration.isNone:
    return ok(Opt.none(ConfigState))
  let what = "the configuration of instance " & x.instance
  let data = o.store.getSide(ConfigSide, x.instance).valueOr:
    return err(stateError(ecModule, what & " cannot be read: " & error))
  if data.isNone:
    return err(stateError(ecModule, what & " is missing"))
  let s = configOf(data.get, x.record.configuration.get).valueOr:
    return err(stateError(ecModule, what & " cannot be restored: " & error))
  ok(Opt.some(s))

proc shownConfiguration(s: ConfigState, values: bool): ShownConfiguration =
  result = ShownConfiguration(
    root: s.binding.root,
    commitment: s.binding.commitment,
    stateRevision: s.revision,
    selected: s.select,
    lastProvisioned: s.lastProvisioned,
  )
  if s.current.isSome:
    result.current = Opt.some(s.shown(s.current.get, values))
  if s.staged.isSome:
    result.staged = Opt.some(s.shown(s.staged.get, values))

proc shownSettings(
    o: Opened, x: StoredInstance
): Result[Opt[SettingsState], StateError] =
  ## [SPEC RUNTIME l.2542-2552] The saved settings (`engine.restoreSettings`).
  let what = "the permission settings of instance " & x.instance
  let data = o.store.getSide(PrmSide, x.instance).valueOr:
    return err(stateError(ecModule, what & " cannot be read: " & error))
  if data.isNone:
    return ok(Opt.none(SettingsState))
  let s = settingsOf(data.get).valueOr:
    return err(stateError(ecModule, what & " cannot be restored: " & error))
  ok(Opt.some(s))

proc providedValue(
    x: StoredInstance, records: Opt[ConfigState], h: HeldValue, depth: int
): ProvidedValue =
  ## [G141] What `engine.reprovision` makes of `h` at the next start, its two
  ## refusals to stage a value included. `records`: the instance's, restored.
  template refused(why: string): ProvidedValue =
    ProvidedValue(
      kind: pkRefused,
      refusal: "the provisioned configuration of instance " & x.instance & why,
    )

  let packaged = x.packagePin.isSome
  var root: Digest
  if h.declaration.isSome:
    let a = acceptConfiguration(h.declaration.get, Opt.some(h.value), depth).valueOr:
      return refused(": " & error)
    if packaged or x.record.configuration != Opt.some(a.digest):
      return ProvidedValue(kind: pkOtherDeclaration)
    root = a.provisioned.get.valueRoot
  elif not packaged:
    return ProvidedValue(kind: pkOtherDeclaration)
  elif x.packageSelection.isNone:
    return ProvidedValue(kind: pkNoDeclaration)
  if records.isNone:
    return refused(": its package declares no configuration")
  let s = records.get
  if h.declaration.isNone:
    root = checkValue(
      s.binding.digest, s.binding.document, s.binding.root,
      s.binding.commitment.subtreeRoot, h.value, depth,
    ).valueOr:
      return refused(" is not a complete value of " & s.binding.root)
  if s.lastProvisioned != Opt.some(root):
    if not s.canMutate:
      return refused(": the configuration revision is exhausted")
    let blob = newBlob(h.value)
    let fits = s.withStaged(blob, root, pvProtectedProvisioning).admissible
    drop(blob)
    if not fits:
      return refused(" would not fit a get_configuration response")
  ProvidedValue(kind: pkAccepted, valueRoot: Opt.some(root))

proc shownInstance(
    o: Opened, x: StoredInstance, held: openArray[HeldValue], values: bool, depth: int
): Result[ShownInstance, StateError] =
  let settings = ?o.shownSettings(x)
  var records = ?o.restored(x)
  defer:
    if records.isSome:
      records.get.release()
  var s = ShownInstance(
    instance: x.instance,
    module: x.record.module,
    created: x.created,
    stateAssignment: x.record.stateAssignment,
    package: x.packagePin,
    packageResolved: x.packageSelection.isSome,
    settings: settings,
  )
  if records.isSome:
    s.configuration = Opt.some(records.get.shownConfiguration(values))
  if x.providerId.len > 0:
    s.provider = Opt.some(
      ShownProvider(
        id: x.providerId,
        primaryContract: x.record.primaryContract,
        implements: x.record.implements,
        extends: x.record.extends,
      )
    )
  for h in held:
    if h.instance == x.instance:
      s.provided = Opt.some(x.providedValue(records, h, depth))
  ok(s)

proc showState*(
    storeDir: string,
    instance = Opt.none(string),
    held: openArray[HeldValue] = [],
    depth = DefaultMaxDepth,
): Result[seq[ShownInstance], StateError] =
  ## [I245] The live instances of the store by name, the Module Loader's
  ## included, or `instance` alone: their permission settings, configuration
  ## records and provider record, and the root of what `held` provides for
  ## them. The values themselves only for a named instance: one may have
  ## 8 MiB. Where a start refuses an instance's records, this fails and names
  ## it; a value of `held` that a start refuses is an answer (`pkRefused`), the
  ## other instances' answers with it. Nothing is written.
  ##
  ## [SPEC CONFIG l.268] Reading is the act of who may read the store; it
  ## authorizes nothing for a replacement instance.
  var o = ?open(storeDir)
  defer:
    o.store.close()
  var found: seq[ShownInstance] = @[]
  for x in o.snap.instances:
    if instance.isSome and x.instance != instance.get:
      continue
    found.add(?o.shownInstance(x, held, values = instance.isSome, depth))
  if instance.isSome and found.len == 0:
    for r in o.snap.retired:
      if r.instance == instance.get:
        return err(
          stateError(
            ecInvalidParams,
            "instance " & r.instance &
              " is retired: its settings, configuration and provider record ended with it",
          )
        )
    return err(stateError(ecInvalidParams, "the store has no instance " & instance.get))
  found.sort(
    proc(a, b: ShownInstance): int =
      cmp(a.instance, b.instance)
  )
  ok(found)

proc purgeName(): Result[string, string] =
  ## For a store without a state: the next start removes what has such a name.
  var b: array[16, byte]
  if not urandom(b):
    return err("no random bytes for the purge's name")
  var s = PurgePrefix
  for x in b:
    s.add(toHex(int(x), 2).toLowerAscii)
  ok(s)

proc recordPurge(s: var Snapshot, assignment: string) =
  ## [IMPL-DECISION G1524] The purge in the state, and nothing else of it changed: on the
  ## tombstone that has the assignment, else under its name. What was kept for a move of
  ## this state (G1504) goes with it.
  let now = uint64(max(getTime().toUnix, 0))
  for r in s.retired.mitems:
    if r.stateAssignment == Opt.some(assignment):
      r.purgedAt = Opt.some(now)
      r.facts = Opt.none(RetiredFacts)
      return
  for p in s.purged.mitems:
    if p.assignment == assignment:
      p.purgedAt = now
      return
  s.purged.add(PurgedName(assignment: assignment, purgedAt: now))

proc takeBack(stateRoot, name, aside, why: string): StateError =
  ## [IMPL-DECISION G1524] A purge failed before its record: the directory keeps its name.
  if entryKind(dirOf(stateRoot, aside)) != ekMissing:
    moveDir(stateRoot, aside, name).isOkOr:
      if entryKind(dirOf(stateRoot, aside)) != ekMissing:
        return stateError(
          ecModule,
          why & "; nothing was purged, but the directory has the name " &
            dirOf(stateRoot, aside) & " now: " & error &
            ". The list of the states says what the next start does with it",
        )
  stateError(ecModule, why & "; nothing was purged")

when defined(lcnTestHooks):
  var stopsAfter: int

  proc stopPurgeForTests*(step: int) =
    ## [G1524] Each purge ends after this step as a killed process would: 1, the
    ## directory has its other name; 2, the record is written. 0: none does.
    stopsAfter = step

proc purgeState*(
    storeDir, stateRoot: string,
    instance = Opt.none(string),
    assignment = Opt.none(string),
    configured: seq[string] = @[],
): Result[Purged, StateError] =
  ## [G143; I96; owner's condition 3] Removes the preserved state directory
  ## of the retired `instance`, or, with `assignment`, a directory that no
  ## instance and no tombstone holds. Refused for a live instance, for an
  ## assignment one of `configured` (the deployment's own) names, for a
  ## symbolic link, and while a state transfer from it is owed.
  ## [IMPL-DECISION G1524] The Runtime's state then says that it was purged, unless there
  ## was nothing to remove, or the Runtime has no state yet.
  when not (defined(posix) or defined(windows)):
    return err(stateError(ecModule, "purge is not supported on this platform"))
  else:
    if instance.isSome == assignment.isSome:
      return err(stateError(ecInvalidParams, "name an instance or an assignment"))
    var o = ?open(storeDir)
    defer:
      o.store.close()
    var name = ""
    if instance.isSome:
      let id = instance.get
      for x in o.snap.instances:
        if x.instance == id:
          return err(
            stateError(
              ecInvalidParams,
              "instance " & id & " is live: retire it first (retirement is not deletion)",
            )
          )
      for r in o.snap.retired:
        if r.instance == id:
          if r.stateAssignment.isNone:
            return err(
              stateError(
                ecInvalidParams, "instance " & id & " kept no state assignment"
              )
            )
          name = r.stateAssignment.get
      if name.len == 0:
        return
          err(stateError(ecInvalidParams, "instance " & id & " was never retired here"))
    else:
      name = assignment.get
      if not name.isAssignment:
        return err(stateError(ecInvalidParams, "not a state assignment: " & name))
      for x in o.snap.instances:
        if x.record.stateAssignment == Opt.some(name):
          return err(
            stateError(
              ecInvalidParams,
              "the assignment " & name & " is live instance " & x.instance &
                "'s: retire it first (retirement is not deletion)",
            )
          )
      for r in o.snap.retired:
        if r.stateAssignment == Opt.some(name):
          return err(
            stateError(
              ecInvalidParams,
              "the assignment " & name & " is retired instance " & r.instance &
                "'s: purge it by its instance",
            )
          )
    if name in configured:
      return err(
        stateError(
          ecInvalidParams,
          "the configuration names the assignment " & name & " for one of its instances",
        )
      )
    for target, r in o.xfers:
      # [owner's condition 3] The next start still owes this transfer's rename.
      # Only a live target is owed one: a retired target's directory may be
      # purged, and its source must stay purgeable.
      let to = o.assignmentOf(target)
      if r.sourceAssignment == name and to.isSome and
          entryKind(dirOf(stateRoot, to.get)) == ekMissing:
        return err(
          stateError(
            ecNotReady,
            "the state transfer from " & name & " to " & target &
              " is not complete: the next start of " & target &
              " completes it, once its directory can be moved",
          )
        )
    let dir = dirOf(stateRoot, name)
    var done = Purged(assignment: name, dir: dir)
    let left = dirOf(stateRoot, purgingName(name))
    if entryKind(left) != ekMissing:
      # [G1524] An earlier purge of this state was interrupted.
      let (bytes, files) = usage(left)
      let settled = settlePurge(stateRoot, name, o.purgedAt(name).isSome).valueOr:
        return err(stateError(ecModule, error))
      case settled
      of plRemoved:
        done =
          Purged(assignment: name, dir: dir, removed: true, bytes: bytes, files: files)
      of plPutBack:
        discard
      of plBoth:
        return err(
          stateError(
            ecInvalidParams,
            "an interrupted purge left " & left & ", and " & dir &
              " is there again: remove the one that is not needed yourself",
          )
        )
    case entryKind(dir)
    of ekMissing:
      return ok(done)
    of ekLinkToDir:
      return err(
        stateError(
          ecInvalidParams,
          dir & " is a symbolic link: remove it and its target yourself",
        )
      )
    of ekOther:
      return err(stateError(ecInvalidParams, dir & " is not a directory"))
    of ekDir:
      discard
    let (bytes, files) = usage(dir)
    var aside = purgingName(name)
    let before = o.snap
    if o.hasSnap:
      # A file that holds more than this build can write back is not written at all.
      let isOurs = o.store.holds(before).valueOr:
        return err(stateError(ecModule, "the Runtime store: " & error))
      if not isOurs:
        return err(
          stateError(
            ecNotReady,
            "the Runtime's state is in an earlier format: start the Runtime once, stop " &
              "it, and purge then",
          )
        )
    else:
      # A store that knows nothing calls nothing missing, and a first state is the
      # Runtime's to write.
      aside = purgeName().valueOr:
        return err(stateError(ecModule, error))
    moveDir(stateRoot, name, aside).isOkOr:
      return err(takeBack(stateRoot, name, aside, error))
    when defined(lcnTestHooks):
      if stopsAfter == 1:
        return err(stateError(ecModule, "a test stops the purge after step 1"))
    if o.hasSnap:
      o.snap.recordPurge(name)
      o.store.write(o.snap).isOkOr:
        let why = "the purge cannot be recorded: " & error
        if o.store.holds(before) == Result[bool, string].ok(true):
          return err(takeBack(stateRoot, name, aside, why))
        # The new state may be there already, only not for sure. Whichever the disk has,
        # it says what becomes of the directory.
        return err(
          stateError(
            ecModule,
            why & "; the next start finishes the purge or puts " &
              dirOf(stateRoot, aside) & " back to its name",
          )
        )
    when defined(lcnTestHooks):
      if stopsAfter == 2:
        return err(stateError(ecModule, "a test stops the purge after step 2"))
    removeTree(stateRoot, aside).isOkOr:
      return err(
        stateError(
          ecModule,
          error & "; the rest is removed at the next start (" & dirOf(stateRoot, aside) &
            ")",
        )
      )
    ok(
      Purged(
        assignment: name,
        dir: dir,
        removed: true,
        bytes: done.bytes + bytes,
        files: done.files + files,
      )
    )
