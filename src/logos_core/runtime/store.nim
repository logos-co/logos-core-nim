## The Runtime's persistent state store (RUNTIME §9.2 l.2551-2568, §9.3
## l.3368-3371, l.3402-3408, l.3450-3453, l.3496-3502). [IMPL] (DECISIONS I82)
##
## One snapshot, `<store_dir>/runtime-state.cbor`: one Logos deterministic-CBOR
## `lcn.rs_state` value (`store.cddl`, codecs generated into `store_types.nim`).
## The Runtime thread rewrites it whole, by atomic replace (`durable.nim`),
## before it exposes a change. Side records (`putSide`) live next to it, one
## file each, for state that should not be in every snapshot (step 9's
## configuration); at open, side records of instances the snapshot does not
## know are removed. The directory's lock is held from `openStore` to `close`:
## taking it is the evidence that no earlier holder, and none of its direct
## realizations, is still running.
##
## Corruption (bytes that do not decode deterministically, a schema mismatch,
## another format, or a broken invariant) fails `openStore`, and nothing is
## modified. There is no repair: the host restores a backup or starts a new
## store (docs/HOST-CONFIG.md).
##
## Without a directory the store is in memory: nothing is written, and side
## records are kept in a table.

{.push raises: [].}

import std/[os, sets, strutils, tables]
import results
import logos_sdk_common/cbor
import logos_sdk_common/cbor/utf8
import logos_sdk_common/base/utf8clip
import logos_sdk_common/crypto/blake3
import ../durable
import logos_sdk_common/codegen/common_types
import ../package/semver
import ./[forwarded, plumbing, store_types]

export results

const
  StoreFormat* = "logos-core-nim.runtime-state.v2"
    ## [IMPL] (DECISIONS G357) what `write` writes; a v1 store is read as a v2
    ## store without `completed_shutdown` and `enforced`
  StoreFormatV1* = "logos-core-nim.runtime-state.v1"
  SnapshotName* = "runtime-state.cbor"
  MaxStoreBytes* = 64 * 1024 * 1024
    ## [IMPL] the largest snapshot or side record written or read; records may
    ## carry 1 MiB permission constraints (`records.MaxConstraintsBytes`)
  SideSuffix = ".cbor"

type
  StoredInstance* = object ## One `lcn.rs_instance`, as the engine uses it.
    instance*: string
    providerId*: string ## empty when the record expects no contract
    created*: bool ## made by `create_module` (else by the host)
    record*: ModuleRecord
    state*: ModuleState
    failure*: Opt[Failure]
    revision*: uint64
    intent*: Intent
    intentRevision*: uint64 ## when `intent` is `requested`
    origin*: Origin ## when `intent` is `requested`
    startReceipt*: Opt[StartReceipt]
      ## [SPEC RUNTIME §9.3] keyed start receipt, present only when `intent` is `requested`
    enforced*: Opt[Failure]
      ## [G357] when `state` is `stopping`: the classification an enforcement
      ## stop leaves when it completes (RUNTIME l.3613)
    packagePin*: Opt[PackagePin]
      ## [5-8 D2] Exact package pin when this instance is package-backed
    packageSelection*: Opt[RetainedPackageSelection]
      ## [5-8 D2] Retained handoff selection facts once resolved; none before
      ## first handoff for a configured package-backed instance
    groupLocks*: seq[string]
      ## [AMEND RUNTIME §9.3; C3-C7] Persisted `grp-<uuid>.lock` basenames of
      ## shared Module Hosts that ever held this instance; pruned only when
      ## confirmed ended (in-run or via `lockExistsAndFree` on recovery).
    groupHosted*: bool
      ## [C3-C7] True once this instance has ever been realized in a shared host.
    soloHosted*: bool
      ## [C3-C7] True once this instance has ever been realized in a solo host.
    neverStarted*: bool ## [G1504] `keepsState`, and no start of it was ever accepted
    stateFloor*: Opt[string]
      ## [G1504] the highest version whose start was accepted on the state moved into it

  RetiredId* = object
    ## A tombstone: a retired host-assigned instance id, or a retired
    ## `create_module` instance id that keeps its state assignment reserved.
    instance*: string
    stateAssignment*: Opt[string] ## the assignment it keeps reserved
    hostLocks*: seq[string]
      ## [G1430] the restart locks whose Module Hosts were not confirmed ended
    facts*: Opt[RetiredFacts] ## [G1504] of an instance that `keepsState`
    purgedAt*: Opt[uint64]
      ## [G1524] when the offline purge removed its state directory, Unix seconds

  PurgedName* = object
    ## [G1524] A state assignment of no instance and no tombstone, whose directory the
    ## offline purge removed.
    assignment*: string
    purgedAt*: uint64 ## Unix seconds

  CreateKey* = object ## One `create_module` key association.
    consumer*: string
    key*: string
    module*: string
    instance*: string

  Snapshot* = object
    runtimeInstanceId*: string
    epoch*: uint64
    instances*: seq[StoredInstance]
    retired*: seq[RetiredId]
    createKeys*: seq[CreateKey]
    retirements*: uint64 ## [G1504] the last `retiredSeq` given
    purged*: seq[PurgedName] ## [G1524]
    completedShutdown*: bool
      ## [G357] this snapshot is the last one of a completed shutdown (RUNTIME
      ## l.3637): its `stopping` records ended cleanly. Only the snapshot
      ## `finishShutdown` writes carries it; the next run's first write drops it.

  Store* = object
    dir: string ## empty: in memory
    lock: DurableLock
    wasNew*: bool
      ## [G1002] the directory did not exist, or held nothing but the lock
      ## file, when this open took the lock: nothing was ever retained in it
    memory: Table[string, seq[byte]] ## in-memory side records, by file name
    gathering: bool ## [G1435] `putSide` only stages
    staged: OrderedTable[string, seq[byte]]
      ## [G1435] side records, by file name, that no write has put on the disk yet
    owedFlushes: seq[string]
      ## [G1435] directories with names that the next snapshot counts on

func isPersistent*(s: Store): bool =
  s.dir.len > 0

func dir*(s: Store): string =
  s.dir

# Conversions ------------------------------------------------------------------------

func commitment(d: Digest): SchemaCommitment =
  SchemaCommitment(schema_root: @d)

func digestOf(c: SchemaCommitment): Result[Digest, string] =
  if c.schema_root.len != 32:
    return err("a schema root is not 32 bytes")
  var d: Digest
  for i in 0 ..< 32:
    d[i] = c.schema_root[i]
  ok(d)

func rsArtifact(a: ArtifactRecord): LcnRsArtifact =
  LcnRsArtifact(
    id: a.id, local_path: a.localPath, hash: @(a.hash), hash_suite: a.hashSuite
  )

func artifactOf(a: LcnRsArtifact): Result[ArtifactRecord, string] =
  if a.hash.len != 32:
    return err("an artifact hash is not 32 bytes")
  var h: array[32, byte]
  for i in 0 ..< 32:
    h[i] = a.hash[i]
  ok(
    ArtifactRecord(id: a.id, localPath: a.local_path, hash: h, hashSuite: a.hash_suite)
  )

func toRs*(r: ModuleRecord): LcnRsRecord =
  ## The persisted form of a record: `lcn.rs_record`.
  result = LcnRsRecord(module: r.module, state_assignment: r.stateAssignment)
  if r.pendingPackage.isSome:
    let pin = r.pendingPackage.get
    if r.placement == "sandbox":
      result.implementation = LcnRsImplementation(
        kind: LcnRsImplementationKind.Sandbox_package,
        arm_Sandbox_package: LcnRsImplementationARSandboxPackageMap(
          package: LcnRsPackagePin(package: pin.package, version: pin.version)
        ),
      )
    else:
      result.implementation = LcnRsImplementation(
        kind: LcnRsImplementationKind.Process_package,
        arm_Process_package: LcnRsImplementationARProcessPackageMap(
          package: LcnRsPackagePin(package: pin.package, version: pin.version)
        ),
      )
    return
  case r.strategy
  of stDirectStatic:
    result.implementation = LcnRsImplementation(
      kind: LcnRsImplementationKind.Direct_static,
      arm_Direct_static: LcnRsImplementationARDirectStaticMap(binding: r.binding),
    )
  of stDirectDynamic:
    result.implementation = LcnRsImplementation(
      kind: LcnRsImplementationKind.Direct_dynamic,
      arm_Direct_dynamic:
        LcnRsImplementationARDirectDynamicMap(artifact: rsArtifact(r.artifact)),
    )
  of stHostedDynamic:
    # [plan §2.13] The selection only: nothing about a Module Host (LDR-0149).
    if r.placement == "sandbox":
      result.implementation = LcnRsImplementation(
        kind: LcnRsImplementationKind.Sandbox_hosted_dynamic,
        arm_Sandbox_hosted_dynamic:
          LcnRsImplementationARSandboxHostedDynamicMap(artifact: rsArtifact(r.artifact)),
      )
    else:
      result.implementation = LcnRsImplementation(
        kind: LcnRsImplementationKind.Process_hosted_dynamic,
        arm_Process_hosted_dynamic:
          LcnRsImplementationARProcessHostedDynamicMap(artifact: rsArtifact(r.artifact)),
      )
  if r.primaryContract.isSome:
    result.primary_contract = Opt.some(commitment(r.primaryContract.get))
  if r.implements.len > 0:
    var s: seq[SchemaCommitment]
    for d in r.implements:
      s.add(commitment(d))
    result.implements = Opt.some(s)
  if r.extends.len > 0:
    # [plan §2.1] Written only when non-empty, so a record without `extends`
    # keeps its bytes and its fact bytes (G160).
    var s: seq[SchemaCommitment]
    for d in r.extends:
      s.add(commitment(d))
    result.extends = Opt.some(s)
  if r.requires.len > 0:
    var s: seq[LcnRsRequirement]
    for q in r.requires:
      s.add(
        LcnRsRequirement(
          contract: commitment(q.contract),
          cardinality: LcnRsRequirementCardinalityChoice(
            kind: (
              if q.cardinality == cardSingle:
                LcnRsRequirementCardinalityChoiceKind.Single
              else:
                LcnRsRequirementCardinalityChoiceKind.All_runtime_visible
            )
          ),
        )
      )
    result.requires = Opt.some(s)
  if r.requestedPermissions.len > 0:
    var s: seq[LcnRsPermission]
    for p in r.requestedPermissions:
      s.add(
        LcnRsPermission(
          permission: p.permission, constraints: p.constraints, reason: p.reason
        )
      )
    result.requested_permissions = Opt.some(s)
  if r.configuration.isSome:
    result.configuration_commitment = Opt.some(@(r.configuration.get))

func fromRs*(r: LcnRsRecord): Result[ModuleRecord, string] =
  ## A record read back; it must pass `checkRecord`, and a present array is
  ## non-empty (the writer never writes an empty one).
  var m = ModuleRecord(module: r.module, stateAssignment: r.state_assignment)
  case r.implementation.kind
  of LcnRsImplementationKind.Direct_static:
    m.strategy = stDirectStatic
    m.binding = r.implementation.arm_Direct_static.binding
  of LcnRsImplementationKind.Direct_dynamic:
    m.strategy = stDirectDynamic
    m.artifact = ?artifactOf(r.implementation.arm_Direct_dynamic.artifact)
  of LcnRsImplementationKind.Process_hosted_dynamic:
    m.strategy = stHostedDynamic
    m.placement = "process"
    m.artifact = ?artifactOf(r.implementation.arm_Process_hosted_dynamic.artifact)
  of LcnRsImplementationKind.Sandbox_hosted_dynamic:
    m.strategy = stHostedDynamic
    m.placement = "sandbox"
    m.artifact = ?artifactOf(r.implementation.arm_Sandbox_hosted_dynamic.artifact)
  of LcnRsImplementationKind.Process_package:
    let pin = r.implementation.arm_Process_package.package
    m.strategy = stHostedDynamic
    m.placement = "process"
    m.pendingPackage = Opt.some(PackagePin(package: pin.package, version: pin.version))
  of LcnRsImplementationKind.Sandbox_package:
    let pin = r.implementation.arm_Sandbox_package.package
    m.strategy = stHostedDynamic
    m.placement = "sandbox"
    m.pendingPackage = Opt.some(PackagePin(package: pin.package, version: pin.version))
  if r.primary_contract.isSome:
    m.primaryContract = Opt.some(?digestOf(r.primary_contract.get))
  if r.implements.isSome:
    if r.implements.get.len == 0:
      return err("a record's implements is present but empty")
    for c in r.implements.get:
      m.implements.add(?digestOf(c))
  if r.extends.isSome:
    if r.extends.get.len == 0:
      return err("a record's extends is present but empty")
    for c in r.extends.get:
      m.extends.add(?digestOf(c))
  if r.requires.isSome:
    if r.requires.get.len == 0:
      return err("a record's requires is present but empty")
    for q in r.requires.get:
      let contract = ?digestOf(q.contract)
      m.requires.add(
        ProviderRequirement(
          contract: contract,
          cardinality: (
            if q.cardinality.kind == LcnRsRequirementCardinalityChoiceKind.Single:
              cardSingle
            else:
              cardAllVisible
          ),
        )
      )
  if r.requested_permissions.isSome:
    if r.requested_permissions.get.len == 0:
      return err("a record's requested_permissions is present but empty")
    for p in r.requested_permissions.get:
      m.requestedPermissions.add(
        RequestedPermission(
          permission: p.permission, constraints: p.constraints, reason: p.reason
        )
      )
  if r.configuration_commitment.isSome:
    # [IMPL-DECISION I87] the accepted binding's digest; the binding and the
    # state are the instance's `cfg` side record.
    let c = r.configuration_commitment.get
    if c.len != 32:
      return err("a configuration commitment is not 32 bytes")
    var d: Digest
    for i in 0 ..< 32:
      d[i] = c[i]
    m.configuration = Opt.some(d)
  ?checkRecord(m)
  ok(m)

proc recordBytes*(r: ModuleRecord): seq[byte] =
  ## The deterministic CBOR of a record's persisted form.
  encodeCbor(toCbor(toRs(r)))

proc factBytes*(r: ModuleRecord): seq[byte] =
  ## [IMPL-DECISION G160, interim (TF-08)] The declaration facts of a record:
  ## its persisted form without the artifact's `local_path` (where the accepted
  ## artifact is found, not what it is) and without permission `reason` text.
  var x = r
  x.artifact.localPath = ""
  for p in x.requestedPermissions.mitems:
    p.reason = Opt.none(string)
  recordBytes(x)

proc adoptionBytes*(r: ModuleRecord): seq[byte] =
  ## [IMPL-DECISION G505] `factBytes` without the artifact's `hash` as well:
  ## what must stay equal for an instance the host lists in
  ## `artifact_adoption` to take a new library. The artifact id and its
  ## `hash_suite` stay facts.
  var x = r
  x.artifact.hash = default(typeof(x.artifact.hash))
  factBytes(x)

const ConfigSide* = "cfg" ## [I87] the side-record kind of an instance's configuration

proc configBytes*(s: ConfigState): Result[seq[byte], string] =
  ## [IMPL-DECISION I87] The `cfg` side record of one configurable instance:
  ## its whole binding and its state, never the in-flight attempt.
  let (binding, state) = encodeStored(s)
  var r = LcnCfgRecord(binding: binding, state: state)
  if s.lastProvisioned.isSome:
    r.last_provisioned = Opt.some(@(s.lastProvisioned.get))
  encode(r)

proc configOf*(data: openArray[byte], digest: Digest): Result[ConfigState, string] =
  ## A `cfg` side record read back, for an instance whose record names the
  ## binding `digest`; the result owns new blobs.
  let r = ?LcnCfgRecord.decode(data)
  var last: Opt[Digest]
  if r.last_provisioned.isSome:
    var d: Digest
    for i in 0 ..< 32:
      d[i] = r.last_provisioned.get[i]
    last = Opt.some(d)
  decodeStored(r.binding, r.state, digest, last)

const XferSide* = "xfer"
  ## [I96] the side-record kind of a transferred instance's provenance

type XferRecord* = object
  ## [IMPL-DECISION I96; G306] One `lcn.xfer_record`: where a transferred
  ## instance's state came from, as the deployment's entry was applied.
  source*: string ## the transfer's source instance
  sourceAssignment*: string ## its state assignment
  mode*: TransferMode
  bytes*: uint64 ## copied; 0 for a move, which reads nothing
  files*: uint64
  epoch*: uint64 ## the revision epoch of the start that applied it
  at*: uint64 ## Unix seconds

proc xferBytes*(r: XferRecord): Result[seq[byte], string] =
  encode(
    LcnXferRecord(
      `from`: r.source,
      from_assignment: r.sourceAssignment,
      mode:
        case r.mode
        of tmMove:
          LcnXferRecordModeChoice(kind: LcnXferRecordModeChoiceKind.Move)
        of tmCopy:
          LcnXferRecordModeChoice(kind: LcnXferRecordModeChoiceKind.Copy),
      bytes: r.bytes,
      files: r.files,
      epoch: r.epoch,
      at: r.at,
    )
  )

proc xferOf*(data: openArray[byte]): Result[XferRecord, string] =
  ## An `xfer` side record read back.
  let r = ?LcnXferRecord.decode(data)
  ok(
    XferRecord(
      source: r.`from`,
      sourceAssignment: r.from_assignment,
      mode:
        case r.mode.kind
        of LcnXferRecordModeChoiceKind.Move: tmMove
        of LcnXferRecordModeChoiceKind.Copy: tmCopy
      ,
      bytes: r.bytes,
      files: r.files,
      epoch: r.epoch,
      at: r.at,
    )
  )

func classificationOf*(text: string): Result[Failure, string] =
  ## The failure a stored classification names (RUNTIME l.3605, l.3607).
  if text.startsWith("loader-"):
    let code = text[7 ..^ 1]
    for c in LoaderErrorCode:
      if $c == code:
        return ok(Failure(kind: fkLoader, loader: c))
    return err("unknown failure classification " & text)
  for k in FailureKind:
    if k != fkLoader and $k == text:
      return ok(Failure(kind: k))
  err("unknown failure classification " & text)

func rsFailure(f: Failure): LcnRsFailure =
  # [IMPL] A realizer's text may name host paths: it is not stored.
  var reason = (if f.internal: "" else: f.reason)
  # `lcn.rs_failure.reason`: cut at a character boundary.
  reason = clipUtf8(reason, 512)
  LcnRsFailure(
    classification: f.classification,
    reason: (if reason.len > 0: Opt.some(reason) else: Opt.none(string)),
  )

func failureOf(f: LcnRsFailure): Result[Failure, string] =
  var r = ?classificationOf(f.classification)
  r.reason = f.reason.get("")
  ok(r)

func originArm(o: Origin): LcnRsOriginARInstanceMap =
  ## [G413] A forwarded consumer's origin keeps its Runtime.
  if o.instance.isForwarded:
    let p = o.instance.forwardedParts
    LcnRsOriginARInstanceMap(instance: p.instance, runtime: Opt.some(p.runtime))
  else:
    LcnRsOriginARInstanceMap(instance: o.instance)

func rsPackagePin(p: PackagePin): LcnRsPackagePin =
  LcnRsPackagePin(package: p.package, version: p.version)

func packagePinOf(p: LcnRsPackagePin): Result[PackagePin, string] =
  let pin = PackagePin(package: p.package, version: p.version)
  ?checkPackagePin(pin)
  ok(pin)

func rsPackageSelection(s: RetainedPackageSelection): LcnRsPackageSelection =
  let c = s.manifestCommitment
  LcnRsPackageSelection(
    package: s.package,
    version: s.version,
    manifest_commitment: LcnRsManifestCommitment(
      commitment_model: c.commitmentModel,
      schema_root: @(c.schemaRoot),
      schema_subtree_root: @(c.schemaSubtreeRoot),
      value_root: @(c.valueRoot),
      hash_profile: c.hashProfile,
      hash_suite: c.hashSuite,
    ),
    signer: LcnRsPackageSigner(profile: s.signerProfile, public_key: s.signerPublicKey),
  )

func digestBytes(b: seq[byte], what: string): Result[Digest, string] =
  if b.len != 32:
    return err(what & " is not 32 bytes")
  var d: Digest
  for i in 0 ..< 32:
    d[i] = b[i]
  ok(d)

func packageSelectionOf(
    s: LcnRsPackageSelection
): Result[RetainedPackageSelection, string] =
  let c = s.manifest_commitment
  let schemaRoot = ?digestBytes(c.schema_root, "manifest_commitment.schema_root")
  let schemaSubtreeRoot =
    ?digestBytes(c.schema_subtree_root, "manifest_commitment.schema_subtree_root")
  let valueRoot = ?digestBytes(c.value_root, "manifest_commitment.value_root")
  let mc = ManifestCommitment(
    commitmentModel: c.commitment_model,
    schemaRoot: schemaRoot,
    schemaSubtreeRoot: schemaSubtreeRoot,
    valueRoot: valueRoot,
    hashProfile: c.hash_profile,
    hashSuite: c.hash_suite,
  )
  let sel = RetainedPackageSelection(
    package: s.package,
    version: s.version,
    manifestCommitment: mc,
    signerProfile: s.signer.profile,
    signerPublicKey: s.signer.public_key,
  )
  ?checkPackageSelection(sel)
  ok(sel)

func keepsState*(
    created: bool, record: ModuleRecord, selection: Opt[RetainedPackageSelection]
): bool =
  ## [IMPL-DECISION G1504] Whether the state of an instance can be moved into another one
  ## after its retirement: a package gave its code, it has state, and the host did not
  ## configure it. A configured instance's state is the operator's (`state_transfers`).
  created and selection.isSome and record.stateAssignment.isSome

func checkFloor(floor: string): Result[void, string] =
  if parseSemVer(floor).isErr:
    return err("its floor is no package version")
  ok()

func toRs(x: StoredInstance): LcnRsInstance =
  result = LcnRsInstance(
    instance: x.instance,
    record: toRs(x.record),
    revision: x.revision,
    source: LcnRsInstanceSourceChoice(
      kind: (
        if x.created: LcnRsInstanceSourceChoiceKind.Create_module
        else: LcnRsInstanceSourceChoiceKind.Host
      )
    ),
    state: LcnRsInstanceStateChoice(
      kind:
        case x.state
        of msUnloaded: LcnRsInstanceStateChoiceKind.Unloaded
        of msLoaded: LcnRsInstanceStateChoiceKind.Loaded
        of msReady: LcnRsInstanceStateChoiceKind.Ready
        of msStopping: LcnRsInstanceStateChoiceKind.Stopping
        of msError: LcnRsInstanceStateChoiceKind.Error
    ),
    intent: LcnRsInstanceIntentChoice(
      kind:
        case x.intent
        of inUninitialized: LcnRsInstanceIntentChoiceKind.Uninitialized
        of inRequested: LcnRsInstanceIntentChoiceKind.Requested
        of inStopped: LcnRsInstanceIntentChoiceKind.Stopped
    ),
  )
  if x.providerId.len > 0:
    result.provider = Opt.some(x.providerId)
  if x.failure.isSome:
    result.failure = Opt.some(rsFailure(x.failure.get))
  if x.enforced.isSome:
    result.enforced = Opt.some(rsFailure(x.enforced.get))
  if x.packagePin.isSome:
    result.package_pin = Opt.some(rsPackagePin(x.packagePin.get))
  if x.packageSelection.isSome:
    result.package_selection = Opt.some(rsPackageSelection(x.packageSelection.get))
  if x.groupLocks.len > 0:
    result.group_locks = Opt.some(x.groupLocks)
  if x.groupHosted:
    result.group_hosted = Opt.some(true)
  if x.soloHosted:
    result.solo_hosted = Opt.some(true)
  if x.neverStarted:
    result.never_started = Opt.some(true)
  result.state_floor = x.stateFloor
  if x.intent == inRequested:
    result.intent_revision = Opt.some(x.intentRevision)
    result.origin = Opt.some(
      if x.origin.host:
        LcnRsOrigin(kind: LcnRsOriginKind.Host, arm_Host: LcnRsOriginARHostMap())
      else:
        LcnRsOrigin(kind: LcnRsOriginKind.Instance, arm_Instance: originArm(x.origin))
    )
    if x.startReceipt.isSome:
      let sr = x.startReceipt.get
      if sr.consumer.isForwarded:
        let p = sr.consumer.forwardedParts
        result.start_receipt = Opt.some(
          LcnRsStartReceipt(
            consumer: p.instance, consumer_runtime: Opt.some(p.runtime), key: sr.key
          )
        )
      else:
        result.start_receipt =
          Opt.some(LcnRsStartReceipt(consumer: sr.consumer, key: sr.key))

func consumerOf(instance: string, runtime: Opt[string]): Result[string, string] =
  ## [G413] The engine's id of a stored consumer: a forwarded one's from its
  ## Runtime and instance id.
  if runtime.isNone:
    return ok(instance)
  let id = forwardedId(runtime.get, instance)
  if id.len == 0:
    return err("a forwarded consumer's Runtime id is not valid")
  ok(id)

func isHostLockName(name: string): bool =
  ## A file in `<work_dir>/hosts/`, and nothing beside it.
  name.len in 1 .. 128 and '/' notin name and '\\' notin name and '\0' notin name and
    name != "." and name != ".."

func fromRs(x: LcnRsInstance): Result[StoredInstance, string] =
  let record = ?fromRs(x.record)
  var s = StoredInstance(
    instance: x.instance,
    providerId: x.provider.get(""),
    created: x.source.kind == LcnRsInstanceSourceChoiceKind.Create_module,
    record: record,
    revision: x.revision,
  )
  s.state =
    case x.state.kind
    of LcnRsInstanceStateChoiceKind.Unloaded: msUnloaded
    of LcnRsInstanceStateChoiceKind.Loaded: msLoaded
    of LcnRsInstanceStateChoiceKind.Ready: msReady
    of LcnRsInstanceStateChoiceKind.Stopping: msStopping
    of LcnRsInstanceStateChoiceKind.Error: msError
  s.intent =
    case x.intent.kind
    of LcnRsInstanceIntentChoiceKind.Uninitialized: inUninitialized
    of LcnRsInstanceIntentChoiceKind.Requested: inRequested
    of LcnRsInstanceIntentChoiceKind.Stopped: inStopped
  if x.failure.isSome:
    s.failure = Opt.some(?failureOf(x.failure.get))
  if x.enforced.isSome:
    if s.state != msStopping:
      return
        err("instance " & x.instance & ": an enforced classification out of stopping")
    s.enforced = Opt.some(?failureOf(x.enforced.get))
  if s.intent == inRequested:
    if x.intent_revision.isNone or x.origin.isNone:
      return err(
        "instance " & x.instance & ": requested intent without its revision or origin"
      )
    s.intentRevision = x.intent_revision.get
    let o = x.origin.get
    if o.kind == LcnRsOriginKind.Host:
      s.origin = hostOrigin()
    else:
      let c = consumerOf(o.arm_Instance.instance, o.arm_Instance.runtime)
      if c.isErr:
        return err("instance " & x.instance & ": " & c.error)
      s.origin = moduleOrigin(c.get)
    if s.intentRevision > s.revision:
      return err("instance " & x.instance & ": an intent revision past the revision")
    if x.start_receipt.isSome:
      let sr = x.start_receipt.get
      let c = consumerOf(sr.consumer, sr.consumer_runtime)
      if c.isErr:
        return err("instance " & x.instance & ": " & c.error)
      s.startReceipt = Opt.some(StartReceipt(consumer: c.get, key: sr.key))
  elif x.intent_revision.isSome or x.origin.isSome or x.start_receipt.isSome:
    return err("instance " & x.instance & ": intent fields without requested intent")
  if s.state == msError and s.failure.isNone:
    return err("instance " & x.instance & ": error without a failure") # l.3612
  let expects = s.record.primaryContract.isSome or s.record.implements.len > 0
  if expects != (s.providerId.len > 0):
    return
      err("instance " & x.instance & ": its provider record does not match its record")
  if x.package_pin.isSome:
    let pin = packagePinOf(x.package_pin.get).valueOr:
      return err("instance " & x.instance & ": " & error)
    s.packagePin = Opt.some(pin)
  if x.package_selection.isSome:
    let sel = packageSelectionOf(x.package_selection.get).valueOr:
      return err("instance " & x.instance & ": " & error)
    s.packageSelection = Opt.some(sel)
  if s.record.pendingPackage.isSome:
    if s.packagePin != s.record.pendingPackage:
      return err(
        "instance " & x.instance & ": pending package record does not match package_pin"
      )
    if s.packageSelection.isSome:
      return err(
        "instance " & x.instance &
          ": pending package record cannot carry package_selection"
      )
    if s.state != msUnloaded:
      return err("instance " & x.instance & ": pending package record is not unloaded")
  elif s.packageSelection.isSome:
    if s.packagePin.isNone:
      return err("instance " & x.instance & ": package_selection without package_pin")
    let pin = s.packagePin.get
    let sel = s.packageSelection.get
    if pin.package != sel.package or pin.version != sel.version:
      return err(
        "instance " & x.instance &
          ": package_selection identity differs from package_pin"
      )
    if s.record.strategy != stHostedDynamic or
        s.record.placement notin ["process", "sandbox"]:
      return err(
        "instance " & x.instance &
          ": package-backed instance must use hosted_dynamic with placement process or sandbox"
      )
    if s.record.module.startsWith("logos_"):
      return err(
        "instance " & x.instance & ": package-backed instance names a reserved module"
      )
  elif s.packagePin.isSome:
    return err(
      "instance " & x.instance &
        ": resolved package-backed instance is missing package_selection"
    )
  if x.group_locks.isSome:
    if x.group_locks.get.len == 0:
      return err("instance " & x.instance & ": group_locks is present but empty")
    for lk in x.group_locks.get:
      if not isHostLockName(lk):
        return err("instance " & x.instance & ": invalid group_locks entry")
      s.groupLocks.add(lk)
  s.groupHosted = x.group_hosted.isSome
  s.soloHosted = x.solo_hosted.isSome
  s.neverStarted = x.never_started.isSome
  s.stateFloor = x.state_floor
  if s.neverStarted or s.stateFloor.isSome:
    if not keepsState(s.created, s.record, s.packageSelection):
      return err(
        "instance " & x.instance &
          ": never_started or state_floor on one that keeps no state"
      )
    if s.neverStarted and s.intent == inRequested:
      return err("instance " & x.instance & ": never_started with requested intent")
    if s.stateFloor.isSome:
      checkFloor(s.stateFloor.get).isOkOr:
        return err("instance " & x.instance & ": " & error)
  ok(s)

func factsOf(f: LcnRsRetiredFacts): Result[RetiredFacts, string] =
  if f.floor.isSome:
    ?checkFloor(f.floor.get)
  if f.retired_seq == 0:
    return err("its retired_seq is 0")
  let selection = ?packageSelectionOf(f.selection)
  ok(
    RetiredFacts(
      module: f.module,
      selection: selection,
      floor: f.floor,
      retiredSeq: f.retired_seq,
      retiredAt: f.retired_at,
    )
  )

proc encodeSnapshot*(snap: Snapshot): Result[seq[byte], string] =
  var x = LcnRsState(
    format: LcnRsStateFormatChoice(kind: LcnRsStateFormatChoiceKind.Case1),
    runtime_instance_id: snap.runtimeInstanceId,
    epoch: snap.epoch,
  )
  if snap.completedShutdown:
    x.completed_shutdown = Opt.some(true)
  if snap.retirements > 0:
    x.retirements = Opt.some(snap.retirements)
  for i in snap.instances:
    x.instances.add(toRs(i))
  for r in snap.retired:
    x.retired.add(
      LcnRsRetired(
        instance: r.instance,
        state_assignment: r.stateAssignment,
        host_locks:
          if r.hostLocks.len > 0:
            Opt.some(r.hostLocks)
          else:
            Opt.none(seq[string]),
        facts:
          if r.facts.isSome:
            let f = r.facts.get
            Opt.some(
              LcnRsRetiredFacts(
                module: f.module,
                selection: rsPackageSelection(f.selection),
                floor: f.floor,
                retired_seq: f.retiredSeq,
                retired_at: f.retiredAt,
              )
            )
          else:
            Opt.none(LcnRsRetiredFacts),
        purged_at: r.purgedAt,
      )
    )
  if snap.purged.len > 0:
    var purged: seq[LcnRsPurged]
    for p in snap.purged:
      purged.add(LcnRsPurged(assignment: p.assignment, purged_at: p.purgedAt))
    x.purged = Opt.some(purged)
  for k in snap.createKeys:
    x.create_keys.add(
      LcnRsCreateKey(
        consumer: (
          if k.consumer.isForwarded: k.consumer.forwardedParts.instance else: k.consumer
        ),
        consumer_runtime:
          if k.consumer.isForwarded:
            Opt.some(k.consumer.forwardedParts.runtime)
          else:
            Opt.none(string),
        key: k.key,
        module: k.module,
        instance: k.instance,
      )
    )
  encode(x)

proc checkInvariants(s: Snapshot): Result[void, string] =
  ## What the schema cannot say.
  var
    ids = initHashSet[string]()
    providers = initHashSet[string]()
    assignments = initHashSet[string]()
  for x in s.instances:
    if x.instance in ids:
      return err("instance " & x.instance & " is listed twice")
    ids.incl(x.instance)
    if x.providerId.len > 0:
      if x.providerId in providers:
        return err("provider " & x.providerId & " is listed twice")
      providers.incl(x.providerId)
    if x.record.stateAssignment.isSome:
      let a = x.record.stateAssignment.get
      if a in assignments:
        return err("two instances share the state assignment " & a)
      assignments.incl(a)
    if (x.revision shr 32) > s.epoch:
      return err("instance " & x.instance & ": a revision past the stored epoch")
  var retired = initHashSet[string]()
  var serials = initHashSet[uint64]()
  for r in s.retired:
    if r.instance in ids or r.instance in retired:
      return err("retired instance " & r.instance & " is listed twice")
    retired.incl(r.instance)
    if r.stateAssignment.isSome:
      if r.stateAssignment.get in assignments:
        return err("a retired state assignment is in use: " & r.stateAssignment.get)
      assignments.incl(r.stateAssignment.get)
    if r.facts.isSome:
      if r.stateAssignment.isNone:
        return
          err("retired instance " & r.instance & ": facts without a state assignment")
      let serial = r.facts.get.retiredSeq
      if serial > s.retirements or serial in serials:
        return
          err("retired instance " & r.instance & ": its retired_seq is not one of ours")
      serials.incl(serial)
    if r.purgedAt.isSome and r.stateAssignment.isNone:
      return err("retired instance " & r.instance & ": a purge without an assignment")
  for p in s.purged:
    if p.assignment in assignments:
      return err("the purged state assignment " & p.assignment & " is listed twice")
    assignments.incl(p.assignment)
  var keys = initHashSet[(string, string)]()
  for k in s.createKeys:
    if (k.consumer, k.key) in keys:
      return err("a create_module key is listed twice")
    keys.incl((k.consumer, k.key))
    if k.instance notin ids:
      return err("a create_module key names an unknown instance")
  if not isValidUtf8(s.runtimeInstanceId):
    return err("the Runtime identity is not UTF-8")
  ok()

proc decodeSnapshot*(data: openArray[byte]): Result[Snapshot, string] =
  ## One snapshot: deterministic CBOR, `lcn.rs_state`, and its invariants.
  let x = LcnRsState.decode(data).valueOr:
    return err("the state store does not decode: " & error)
  var s = Snapshot(
    runtimeInstanceId: x.runtime_instance_id,
    epoch: x.epoch,
    completedShutdown: x.completed_shutdown.isSome,
    retirements: x.retirements.get(0),
  )
  for i in x.instances:
    s.instances.add(?fromRs(i))
  if x.format.kind == LcnRsStateFormatChoiceKind.Case0:
    # [G357] v1 has neither field.
    if s.completedShutdown:
      return err("a v1 state store carries completed_shutdown")
    for i in s.instances:
      if i.enforced.isSome:
        return err("a v1 state store carries an enforced classification")
      if i.packagePin.isSome or i.packageSelection.isSome or
          i.record.pendingPackage.isSome:
        return err("a v1 state store carries package-backed selection state")
      if i.groupLocks.len > 0 or i.groupHosted or i.soloHosted:
        return err("a v1 state store carries host-group quiescence state")
      if i.neverStarted or i.stateFloor.isSome:
        return err("a v1 state store carries the facts of kept state")
    if x.retirements.isSome:
      return err("a v1 state store carries the facts of kept state")
    if x.purged.isSome:
      return err("a v1 state store carries the record of a purge")
  for r in x.retired:
    var retired = RetiredId(instance: r.instance, stateAssignment: r.state_assignment)
    if r.host_locks.isSome:
      if x.format.kind == LcnRsStateFormatChoiceKind.Case0:
        return err("a v1 state store carries the restart locks of a retired instance")
      if r.host_locks.get.len == 0:
        return
          err("retired instance " & r.instance & ": host_locks is present but empty")
      for lk in r.host_locks.get:
        if not isHostLockName(lk):
          return err("retired instance " & r.instance & ": invalid host_locks entry")
        retired.hostLocks.add(lk)
    if r.facts.isSome:
      if x.format.kind == LcnRsStateFormatChoiceKind.Case0:
        return err("a v1 state store carries the facts of kept state")
      let facts = factsOf(r.facts.get).valueOr:
        return err("retired instance " & r.instance & ": " & error)
      retired.facts = Opt.some(facts)
    if r.purged_at.isSome:
      if x.format.kind == LcnRsStateFormatChoiceKind.Case0:
        return err("a v1 state store carries the record of a purge")
      retired.purgedAt = r.purged_at
    s.retired.add(retired)
  for p in x.purged.get(@[]):
    s.purged.add(PurgedName(assignment: p.assignment, purgedAt: p.purged_at))
  for k in x.create_keys:
    let consumer = ?consumerOf(k.consumer, k.consumer_runtime)
    s.createKeys.add(
      CreateKey(consumer: consumer, key: k.key, module: k.module, instance: k.instance)
    )
  ?checkInvariants(s)
  ok(s)

# The store --------------------------------------------------------------------------

proc openStore*(dir: string): Result[(Store, Opt[Snapshot]), string] =
  ## Takes the lock on `dir` (created 0700 when missing), removes leftover
  ## temporary files (torn writes; the files they were replacing are whole)
  ## and reads the snapshot, if there is one. An empty `dir` is an in-memory
  ## store. On an error nothing is modified and the lock is not held.
  if dir.len == 0:
    return ok((Store(), Opt.none(Snapshot)))
  ?ensurePrivateDir(dir)
  var lock = ?acquire(dir)
  # [G1002] Judged under the lock, before anything here writes to it.
  let wasNew = holdsOnly(dir, [LockName])
  var snap = Opt.none(Snapshot)
  block reading:
    let data = readBounded(dir / SnapshotName, MaxStoreBytes).valueOr:
      lock.release()
      return err(error)
    if data.isSome:
      let s = decodeSnapshot(data.get).valueOr:
        lock.release()
        return err(error)
      snap = Opt.some(s)
  for name in fileNames(dir):
    if name.isTmp:
      removeIfPresent(dir / name).isOkOr:
        lock.release()
        return err(error)
  ok((Store(dir: dir, lock: lock, wasNew: wasNew), snap))

proc gather*(s: var Store, on: bool) =
  ## [IMPL-DECISION G1435] From now on, or no longer, side records are staged: the next
  ## snapshot's write puts them on the disk before itself, all with the same flushes.
  s.gathering = on and s.isPersistent

func gathers*(s: Store): bool =
  s.gathering

proc flushBefore*(s: var Store, dirs: openArray[string]) =
  ## [G1435] The next snapshot counts on names in `dirs`: they are flushed before it.
  for d in dirs:
    if d notin s.owedFlushes:
      s.owedFlushes.add(d)

proc writeStaged(s: var Store): Result[void, string] =
  ## [IMPL-DECISION G1435] What the snapshot to be written may name is on the disk first:
  ## the staged side records, and the directories of `flushBefore`. They stay staged when
  ## that fails, and the next try writes them anew.
  if s.staged.len == 0 and s.owedFlushes.len == 0:
    return ok()
  var files: seq[NamedBytes]
  for name, bytes in s.staged:
    files.add((name, bytes))
  ?writeTogether(s.dir, files, s.owedFlushes)
  s.staged.clear()
  s.owedFlushes.setLen(0)
  ok()

proc write*(s: var Store, snap: Snapshot): Result[void, string] =
  ## Replaces the snapshot durably, after what it may name (`writeStaged`); an in-memory
  ## store writes nothing.
  let bytes = ?encodeSnapshot(snap)
  if bytes.len > MaxStoreBytes:
    return err("the state store would exceed " & $MaxStoreBytes & " bytes")
  if not s.isPersistent:
    return ok()
  ?s.writeStaged()
  writeAtomic(s.dir, SnapshotName, bytes)

proc holds*(s: Store, snap: Snapshot): Result[bool, string] =
  ## [IMPL-DECISION G1524] The snapshot on the disk has exactly the bytes that `write`
  ## makes of `snap`; of a store in memory, always.
  if not s.isPersistent:
    return ok(true)
  let
    wanted = ?encodeSnapshot(snap)
    found = ?readBounded(s.dir / SnapshotName, MaxStoreBytes)
  ok(found.isSome and found.get == wanted)

proc close*(s: var Store) =
  ## Releases the lock.
  s.lock.release()

# Side records -----------------------------------------------------------------------

func hexOf(d: openArray[byte]): string =
  const digits = "0123456789abcdef"
  for b in d:
    result.add(digits[int(b shr 4)])
    result.add(digits[int(b and 0x0F)])

func sideName(kind, instance: string): string =
  ## [IMPL] An instance id may hold any UTF-8 text, so the file is named by its
  ## hash and holds the id itself.
  kind & "-" & hexOf(blake3(instance.toOpenArrayByte(0, instance.high))) & SideSuffix

func validKind(kind: string): bool =
  kind.len in 1 .. 16 and kind.allCharsInSet({'a' .. 'z'})

proc putSide*(
    s: var Store, kind, instance: string, value: openArray[byte]
): Result[void, string] =
  ## Replaces the side record `kind` of `instance`, durably; while the store `gathers`,
  ## with the next snapshot.
  doAssert kind.validKind, "a side-record kind is 1 to 16 lowercase letters"
  let bytes = ?encode(LcnRsSide(instance: instance, value: @value))
  if bytes.len > MaxStoreBytes:
    return err("a side record would exceed " & $MaxStoreBytes & " bytes")
  let name = sideName(kind, instance)
  if not s.isPersistent:
    s.memory[name] = bytes
    return ok()
  if s.gathering:
    # Its name is there at once: a launcher that waits for a start sees by the change of
    # this directory that the start goes on. It is always a new record: to take it back,
    # `deleteSide` removes its final name as well, so one that replaces another on the disk
    # cannot be staged.
    ?makeTmp(s.dir, name)
    s.staged[name] = bytes
    return ok()
  writeAtomic(s.dir, name, bytes)

proc readSide(s: Store, name: string): Result[Opt[LcnRsSide], string] =
  let data =
    if name in s.staged:
      Opt.some(s.staged.getOrDefault(name))
    elif s.isPersistent:
      ?readBounded(s.dir / name, MaxStoreBytes)
    elif name in s.memory:
      Opt.some(s.memory.getOrDefault(name))
    else:
      Opt.none(seq[byte])
  if data.isNone:
    return ok(Opt.none(LcnRsSide))
  let side = LcnRsSide.decode(data.get).valueOr:
    return err("side record " & name & " does not decode: " & error)
  let kind = name.split('-')[0]
  if sideName(kind, side.instance) != name:
    return err("side record " & name & " names another instance")
  ok(Opt.some(side))

proc getSide*(s: Store, kind, instance: string): Result[Opt[seq[byte]], string] =
  ## The side record `kind` of `instance`, if there is one.
  doAssert kind.validKind, "a side-record kind is 1 to 16 lowercase letters"
  let side = ?s.readSide(sideName(kind, instance))
  if side.isNone:
    return ok(Opt.none(seq[byte]))
  ok(Opt.some(side.get.value))

proc deleteSide*(s: var Store, kind, instance: string): Result[void, string] =
  doAssert kind.validKind, "a side-record kind is 1 to 16 lowercase letters"
  let name = sideName(kind, instance)
  if not s.isPersistent:
    s.memory.del(name)
    return ok()
  if name in s.staged:
    # Nothing names it yet. The file itself may be there from a write that failed; the
    # next open would remove it (`reapSides`).
    s.staged.del(name)
    ?removeIfPresent(s.dir / name & TmpSuffix)
    return removeIfPresent(s.dir / name)
  if s.gathering:
    # The flush of the next snapshot covers it. Until then a power cut may bring it back,
    # and the next open removes it, as its instance is not there any more.
    return removeIfPresent(s.dir / name)
  removeDurably(s.dir, name)

func isSideName(name: string): bool =
  ## [IMPL] Exactly the names `sideName` writes: `<kind>-<64 hex>.cbor`.
  ## Anything else in the directory (an AppleDouble `._*` file an exFAT or
  ## network volume adds, an editor's backup) is not ours and is left alone.
  if not name.endsWith(SideSuffix):
    return false
  let dash = name.find('-')
  if dash < 0:
    return false
  let hex = name[dash + 1 ..< name.len - SideSuffix.len]
  name[0 ..< dash].validKind and hex.len == 64 and
    hex.allCharsInSet({'0' .. '9', 'a' .. 'f'})

proc sideNames(s: Store): seq[string] =
  if s.isPersistent:
    for name in fileNames(s.dir):
      if name != SnapshotName and name.isSideName and name notin s.staged:
        result.add(name)
    for name in s.staged.keys:
      result.add(name)
  else:
    for name in s.memory.keys:
      result.add(name)

proc listSide*(s: Store, kind: string): Result[seq[(string, seq[byte])], string] =
  ## Every side record of `kind`, as (instance, value).
  doAssert kind.validKind, "a side-record kind is 1 to 16 lowercase letters"
  var found: seq[(string, seq[byte])]
  for name in s.sideNames:
    if name.startsWith(kind & "-"):
      let side = ?s.readSide(name)
      if side.isSome:
        found.add((side.get.instance, side.get.value))
  ok(found)

proc reapSides*(
    s: var Store, known: HashSet[string], retired = initHashSet[string]()
): Result[seq[string], string] =
  ## [IMPL] Removes the side records of instances that are not known (retired,
  ## or a crash between a side write and the snapshot commit); returns their
  ## instances. A side record that does not decode fails the open.
  ## [I96; RUNTIME l.3453] An `xfer` record of a `retired` instance is kept
  ## with its tombstone: retirement erases no audit history.
  ## [G1435] One flush for all: a record that a power cut brings back is removed again.
  var reaped: seq[string]
  for name in s.sideNames:
    let side = ?s.readSide(name)
    if side.isSome and side.get.instance notin known and
        not (name.startsWith(XferSide & "-") and side.get.instance in retired):
      if s.isPersistent:
        ?removeIfPresent(s.dir / name)
      else:
        s.memory.del(name)
      reaped.add(side.get.instance)
  if s.isPersistent and reaped.len > 0:
    ?syncDir(s.dir)
  ok(reaped)
