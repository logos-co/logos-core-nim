## Durable persistence and strict private-file loading for in-process remote
## transport (DECISIONS G125 (b), G408, G412 Q4; RUNTIME §9.3.7 l.2650-2675;
## Carbon review conditions A-C1 and A-C4).
##
## Libssl-free and mldsa65-free (pure deterministic CBOR + `durable.nim`):
## - `readPrivateFile` / `readCertificateFile`: `O_NOFOLLOW` + `fstat` regular
##   file, owned by `geteuid()`, exact mode `0600` for secrets/snapshots (A-C4).
## - `<store_dir>/remote-trust-mark.cbor` (`G408`, A-C1): retains highest
##   accepted trust snapshot revision, complete anchor set, and per-`(runtime,
##   profile)` enrollment monotonicity/conflict state; rejects rollback and
##   same-revision conflicts before a snapshot becomes effective at
##   `logos_runtime_start`.
## - `<store_dir>/remote-exposure.cbor` (`G412` Q4, A-C1): persists Runtime
##   Control `set_remote_listener` / `set_provider_export` disables via
##   `RemoteHooks.persist` and re-applies them across Runtime restarts.

{.push raises: [], gcsafe.}

import std/[algorithm, os, tables, times]
when defined(posix):
  import std/posix
import results
import logos_sdk_common/cbor
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/crypto/blake3
import ../durable
import ../remote/[carrier, carrier_types]
import ../transport/tls/trust
import ./plumbing
from ./remoterecords import addressKey

export results

const
  RemoteTrustMarkName* = "remote-trust-mark.cbor"
  RemoteTrustMarkFormat* = "logos-core-nim.remote-trust-mark.v2"
    ## [SPEC TRANSPORT §8.4; Owner A3] v2 rejects pre-513c8faa P-256 v1 marks fail-closed.
  RemoteExposureName* = "remote-exposure.cbor"
  RemoteExposureFormat* = "logos-core-nim.remote-exposure.v2"
    ## [Owner A3] v2 rejects pre-513c8faa v1 exposure stores fail-closed.
  RemoteTlsTcpProfile* = "logos.remote.tls-tcp"
  RemoteOpenTlsTcpProfile* = "logos.remote.open.tls-tcp"
  MaxRemoteTrustBytes* = 16_842_752 ## matches lcn.app_remote snapshot max
  MaxExposureBytes* = 16 * 1024 * 1024

when defined(posix):
  var ONoFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

# Strict file readers (A-C4) ---------------------------------------------------------------

proc readCheckedFile(
    what, path: string, maxBytes: int, exact0600: bool
): Result[seq[byte], string] =
  if not path.isAbsolute:
    return err(what & " must be an absolute path")
  when defined(posix):
    let fd = posix.open(cstring(path), O_RDONLY or ONoFollow or O_CLOEXEC)
    if fd < 0:
      if errno == ELOOP:
        return err(what & " is a symbolic link")
      return err(what & " cannot be opened: " & $strerror(errno))
    defer:
      discard posix.close(fd)
    var st: Stat
    if fstat(fd, st) != 0:
      return err(what & " cannot be inspected: " & $strerror(errno))
    if not S_ISREG(st.st_mode):
      return err(what & " is not a regular file")
    if st.st_uid != geteuid():
      return err(what & " is not owned by this process's user")
    let perm = int(st.st_mode) and 0o777
    if exact0600:
      if perm != 0o600:
        return err(what & " mode must be 0600")
    else:
      if (perm and 0o022) != 0:
        return err(what & " is writable by group or other")
    if st.st_size <= 0:
      return err(what & " is empty")
    if st.st_size > maxBytes:
      return err(what & " is larger than " & $maxBytes & " bytes")
    var data = newSeq[byte](int(st.st_size))
    proc failWiped(data: var seq[byte], message: string): Result[seq[byte], string] =
      # [G1009] The file may be the TLS key: what was read of it is erased
      # before the buffer is dropped on an error. Only an end of file shortens
      # it, and nothing is read past that.
      if data.len > 0:
        zeroMem(addr data[0], data.len)
      err(message)

    var off = 0
    while off < data.len:
      let n = posix.read(fd, addr data[off], data.len - off)
      if n < 0:
        if errno == EINTR:
          continue
        return failWiped(data, what & " cannot be read: " & $strerror(errno))
      if n == 0:
        data.setLen(off)
        break
      off += n
    if data.len == 0:
      return err(what & " is empty")
    var extra: byte
    while true:
      let n = posix.read(fd, addr extra, 1)
      if n < 0:
        if errno == EINTR:
          continue
        return failWiped(data, what & " cannot be read: " & $strerror(errno))
      if n > 0:
        extra = 0
        return failWiped(data, what & " grew while being read")
      break
    ok(data)
  else:
    let got = readBounded(path, maxBytes).valueOr:
      return err(what & ": " & error)
    if got.isNone or got.get.len == 0:
      return err(what & " cannot be read or is empty")
    ok(got.get)

proc readPrivateFile*(what, path: string, maxBytes: int): Result[seq[byte], string] =
  ## [A-C4] Reads a private file: absolute path, regular non-symlink, owned by
  ## `geteuid()`, exact mode `0600`, size `1..maxBytes`.
  readCheckedFile(what, path, maxBytes, exact0600 = true)

proc readCertificateFile*(
    what, path: string, maxBytes: int
): Result[seq[byte], string] =
  ## Reads a DER certificate file: absolute path, regular non-symlink, owned by
  ## `geteuid()`, not group/world-writable, size `1..maxBytes`.
  readCheckedFile(what, path, maxBytes, exact0600 = false)

# Helpers ----------------------------------------------------------------------------------

func cmpBytes(a, b: openArray[byte]): int =
  for i in 0 ..< min(a.len, b.len):
    if a[i] != b[i]:
      return cmp(a[i], b[i])
  cmp(a.len, b.len)

func statusStr(s: LcnRchRecordStatusChoice): string =
  case s.kind
  of LcnRchRecordStatusChoiceKind.Active: "active"
  of LcnRchRecordStatusChoiceKind.Revoked: "revoked"
  of LcnRchRecordStatusChoiceKind.Conflicting: "conflicting"

func parseStatus(s: string): Result[LcnRchRecordStatusChoice, string] =
  case s
  of "active":
    ok(LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Active))
  of "revoked":
    ok(LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Revoked))
  of "conflicting":
    ok(LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Conflicting))
  else:
    err("unknown enrollment status: " & s)

func canonAnchor(a: LcnRchAnchor): LcnRchAnchor =
  a

func sortAnchors(xs: seq[LcnRchAnchor]): seq[LcnRchAnchor] =
  result = xs
  result.sort(
    proc(a, b: LcnRchAnchor): int =
      cmp(a.id, b.id)
  )

func sortKeys(xs: seq[seq[byte]]): seq[seq[byte]] =
  result = xs
  result.sort(
    proc(a, b: seq[byte]): int =
      cmpBytes(a, b)
  )

func unionKeys(a, b: seq[seq[byte]]): seq[seq[byte]] =
  result = a
  for k in b:
    if k notin result:
      result.add(k)
  result = sortKeys(result)

func sameAnchorList(a, b: seq[LcnRchAnchor]): bool =
  if a.len != b.len:
    return false
  for i in 0 ..< a.len:
    if a[i].id != b[i].id or a[i].certificate != b[i].certificate:
      return false
  true

func sameRecord(a, b: LcnRchRecord): bool =
  a.runtime_instance_id == b.runtime_instance_id and a.revision == b.revision and
    a.status.kind == b.status.kind and a.anchor == b.anchor and
    a.profile.get(RemoteTlsTcpProfile) == b.profile.get(RemoteTlsTcpProfile) and
    sortKeys(a.keys) == sortKeys(b.keys)

# Remote trust mark (<store_dir>/remote-trust-mark.cbor; G408, A-C1) -----------------------

type
  MarkRecord = object
    profile: string
    rec: LcnRchRecord

  TrustMark = object
    revision: uint64
    digest: seq[byte]
    anchors: seq[LcnRchAnchor]
    records: seq[MarkRecord]

  TrustPlan* = object
    effectiveSnapshot*: seq[byte] ## encoded `LcnRchMessage` (`lcn_Rch_snapshot`)
    effectiveEnrolled*: seq[string]
      ## ascending `rsActive` runtime ids (Mutual Enrollment)
    effectiveOpenTrusted*: seq[string]
      ## ascending `rsActive` runtime ids (Open Admission)
    needsWrite*: bool
    markBytes*: seq[byte]

func cmpMarkRecord(a, b: MarkRecord): int =
  result = cmp(a.rec.runtime_instance_id, b.rec.runtime_instance_id)
  if result == 0:
    result = cmp(a.profile, b.profile)

func sameMarkRecordList(a, b: seq[MarkRecord]): bool =
  if a.len != b.len:
    return false
  for i in 0 ..< a.len:
    if a[i].profile != b[i].profile or not sameRecord(a[i].rec, b[i].rec):
      return false
  true

func encodeTrustMark(m: TrustMark): seq[byte] =
  var anchorsArr: seq[CborValue]
  for a in sortAnchors(m.anchors):
    anchorsArr.add(
      cborMap((cbor("certificate"), cbor(a.certificate)), (cbor("id"), cbor(a.id)))
    )
  var recs = m.records
  recs.sort(cmpMarkRecord)
  var recsArr: seq[CborValue]
  for mr in recs:
    var keysArr: seq[CborValue]
    for k in sortKeys(mr.rec.keys):
      keysArr.add(cbor(k))
    var entries: seq[CborEntry] = @[
      (cbor("keys"), cborArray(keysArr)),
      (cbor("profile"), cbor(mr.profile)),
      (cbor("revision"), cbor(mr.rec.revision)),
      (cbor("runtime_instance_id"), cbor(mr.rec.runtime_instance_id)),
      (cbor("status"), cbor(statusStr(mr.rec.status))),
    ]
    if mr.rec.anchor.isSome:
      entries.add((cbor("anchor"), cbor(mr.rec.anchor.get)))
    recsArr.add(cborMap(entries))
  encodeCbor(
    cborMap(
      (cbor("anchors"), cborArray(anchorsArr)),
      (cbor("digest"), cbor(m.digest)),
      (cbor("format"), cbor(RemoteTrustMarkFormat)),
      (cbor("records"), cborArray(recsArr)),
      (cbor("revision"), cbor(m.revision)),
    )
  )

proc decodeTrustMark(bytes: openArray[byte]): Result[TrustMark, string] =
  let v = decodeCbor(bytes).valueOr:
    return err(RemoteTrustMarkName & " is not deterministic CBOR: " & $error)
  if v.kind != ckMap:
    return err(RemoteTrustMarkName & " is not a map")
  let fmt = v.lookup("format")
  if fmt.isNone or fmt.get.kind != ckText or fmt.get.text != RemoteTrustMarkFormat:
    return err(RemoteTrustMarkName & " has unsupported format")
  let rev = v.lookup("revision")
  if rev.isNone or rev.get.kind != ckUint:
    return err(RemoteTrustMarkName & " missing uint revision")
  let dig = v.lookup("digest")
  if dig.isNone or dig.get.kind != ckBytes or dig.get.bytes.len != 32:
    return err(RemoteTrustMarkName & " missing 32-byte digest")
  let ancV = v.lookup("anchors")
  if ancV.isNone or ancV.get.kind != ckArray:
    return err(RemoteTrustMarkName & " missing anchors array")
  var anchors: seq[LcnRchAnchor]
  for item in ancV.get.items:
    if item.kind != ckMap:
      return err(RemoteTrustMarkName & ": anchor is not a map")
    let idV = item.lookup("id")
    let certV = item.lookup("certificate")
    if idV.isNone or idV.get.kind != ckText or certV.isNone or certV.get.kind != ckBytes:
      return err(RemoteTrustMarkName & ": malformed anchor entry")
    anchors.add(LcnRchAnchor(id: idV.get.text, certificate: certV.get.bytes))
  let recV = v.lookup("records")
  if recV.isNone or recV.get.kind != ckArray:
    return err(RemoteTrustMarkName & " missing records array")
  var records: seq[MarkRecord]
  for item in recV.get.items:
    if item.kind != ckMap:
      return err(RemoteTrustMarkName & ": record is not a map")
    let rtV = item.lookup("runtime_instance_id")
    let profV = item.lookup("profile")
    let rrevV = item.lookup("revision")
    let stV = item.lookup("status")
    let keysV = item.lookup("keys")
    if rtV.isNone or rtV.get.kind != ckText or profV.isNone or profV.get.kind != ckText or
        rrevV.isNone or rrevV.get.kind != ckUint or stV.isNone or stV.get.kind != ckText or
        keysV.isNone or keysV.get.kind != ckArray:
      return err(RemoteTrustMarkName & ": malformed enrollment record")
    let st = ?parseStatus(stV.get.text)
    var anchorOpt = Opt.none(string)
    let aV = item.lookup("anchor")
    if aV.isSome:
      if aV.get.kind != ckText:
        return err(RemoteTrustMarkName & ": anchor field is not text")
      anchorOpt = Opt.some(aV.get.text)
    var keys: seq[seq[byte]]
    for kv in keysV.get.items:
      if kv.kind != ckBytes:
        return err(RemoteTrustMarkName & ": key entry is not bytes")
      keys.add(kv.bytes)
    records.add(
      MarkRecord(
        profile: profV.get.text,
        rec: LcnRchRecord(
          runtime_instance_id: rtV.get.text,
          revision: rrevV.get.uint,
          status: st,
          anchor: anchorOpt,
          keys: sortKeys(keys),
          profile: Opt.some(profV.get.text),
        ),
      )
    )
  records.sort(cmpMarkRecord)
  ok(
    TrustMark(
      revision: rev.get.uint,
      digest: dig.get.bytes,
      anchors: sortAnchors(anchors),
      records: records,
    )
  )

proc readTrustMark(storeDir: string): Result[Opt[TrustMark], string] =
  let data = ?readBounded(storeDir / RemoteTrustMarkName, MaxRemoteTrustBytes)
  if data.isNone:
    return ok(Opt.none(TrustMark))
  ok(Opt.some(?decodeTrustMark(data.get)))

proc storeLooksNew*(storeDir: string): bool =
  ## [G1002] Before the store lock: the directory does not exist, or holds
  ## nothing but the lock file. Only a first judgement: the start judges again
  ## under the lock (`Engine.storeWasNew`).
  not dirExists(storeDir) or holdsOnly(storeDir, [LockName])

proc planTrustMark*(
    storeDir: string,
    snapshotBytes: openArray[byte],
    storeNew: bool,
    reestablish = Opt.none(uint64),
): Result[TrustPlan, string] =
  ## [G408, A-C1; RUNTIME §9.3.7 l.2650-2675] Validates `snapshotBytes` against
  ## `<store_dir>/remote-trust-mark.cbor` without writing anything yet; the
  ## caller persists `plan.markBytes` via `commitTrustMark` under the store
  ## lock before making the snapshot effective.
  ##
  ## [G1002; RUNTIME l.2680-2682] A missing mark is a first start only when
  ## the whole store is new (`storeNew`: the directory did not exist, or held
  ## nothing but the lock file, when this start took the lock). Otherwise the
  ## retained state was lost, and the start is refused until the
  ## configuration names the snapshot revision to re-establish it at
  ## (`reestablish`, `remote.in_process.trust_reestablish_revision`), which
  ## must be the snapshot's own. The field is for a lost mark only: a start
  ## that carries it while the mark exists is refused, so a field left set
  ## cannot take a snapshot the mark would order out (G1005) after a later
  ## loss.
  let msg = LcnRchMessage.decode(snapshotBytes).valueOr:
    return err("remote snapshot does not decode: " & error)
  if msg.kind != LcnRchMessageKind.lcn_Rch_snapshot:
    return err("remote snapshot is not an lcn.rch_snapshot")
  let snap = msg.arm_lcn_Rch_snapshot
  discard snapshotOf(snap).valueOr:
    return err("remote snapshot does not check: " & error)
  let canonAnchors = sortAnchors(snap.anchors)
  var incoming: seq[MarkRecord]
  for r in snap.records:
    let prof = r.profile.get(RemoteTlsTcpProfile)
    incoming.add(
      MarkRecord(
        profile: prof,
        rec: LcnRchRecord(
          runtime_instance_id: r.runtime_instance_id,
          revision: r.revision,
          status: r.status,
          anchor: r.anchor,
          keys: sortKeys(r.keys),
          profile: Opt.some(prof),
        ),
      )
    )
  incoming.sort(cmpMarkRecord)
  let digest = @(blake3(snapshotBytes))

  let existingOpt = ?readTrustMark(storeDir)
  var effectiveRecords: seq[MarkRecord]
  var needsWrite = false

  if existingOpt.isNone:
    if not storeNew:
      if reestablish.isNone:
        return err(
          "remote trust refused: " & RemoteTrustMarkName &
            " is missing from a store that is not new, so the retained trust state " &
            "was lost; to re-establish it from this snapshot, set " &
            "remote.in_process.trust_reestablish_revision to its revision " &
            $snap.revision
        )
      if reestablish.get != snap.revision:
        return err(
          "remote trust refused: remote.in_process.trust_reestablish_revision is " &
            $reestablish.get & " but the snapshot's revision is " & $snap.revision
        )
    effectiveRecords = incoming
    needsWrite = true
  else:
    if reestablish.isSome:
      return err(
        "remote trust refused: remote.in_process.trust_reestablish_revision is set but " &
          RemoteTrustMarkName & " exists; the field re-establishes a lost mark only, " &
          "remove it from the configuration"
      )
    let mark = existingOpt.get
    if snap.revision < mark.revision:
      return err(
        "remote trust rollback refused: snapshot revision " & $snap.revision &
          " is below retained revision " & $mark.revision
      )
    if snap.revision == mark.revision and not sameAnchorList(canonAnchors, mark.anchors):
      return err(
        "remote trust conflict refused: trust-anchor set at retained revision " &
          $snap.revision & " differs from retained trust mark"
      )
    # Trust-anchor set revision is independent of per-(runtime, profile) enrollment
    # revisions (RUNTIME §9.3.7 l.2650-2656, G408): always merge retained enrollment
    # records when `snap.revision >= mark.revision`, preserving idempotency across
    # restarts after a synthesized `conflicting` record and allowing enrollment
    # updates without bumping the anchor-set revision.
    var byKey = initTable[(string, string), LcnRchRecord]()
    for mr in incoming:
      byKey[(mr.rec.runtime_instance_id, mr.profile)] = mr.rec
    var seen = initTable[(string, string), bool]()
    for oldMr in mark.records:
      let k = (oldMr.rec.runtime_instance_id, oldMr.profile)
      seen[k] = true
      if k notin byKey:
        return err(
          "remote trust refused: retained enrollment for Runtime " & k[0] & " (" & k[1] &
            ") is missing from snapshot revision " & $snap.revision
        )
      let newRec = byKey.getOrDefault(k)
      if newRec.revision < oldMr.rec.revision:
        return err(
          "remote trust rollback refused: enrollment revision for Runtime " & k[0] &
            " decreased from " & $oldMr.rec.revision & " to " & $newRec.revision
        )
      elif newRec.revision == oldMr.rec.revision:
        if sameRecord(oldMr.rec, newRec):
          effectiveRecords.add(oldMr)
        else:
          # Conflict at same enrollment revision (RUNTIME l.2653-2654):
          # reject this identity until a higher enrollment revision arrives.
          let merged = LcnRchRecord(
            runtime_instance_id: k[0],
            revision: oldMr.rec.revision,
            status:
              LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Conflicting),
            anchor: Opt.none(string),
            keys: unionKeys(oldMr.rec.keys, newRec.keys),
            profile: Opt.some(k[1]),
          )
          effectiveRecords.add(MarkRecord(profile: k[1], rec: merged))
      else:
        effectiveRecords.add(MarkRecord(profile: k[1], rec: newRec))
    for mr in incoming:
      let k = (mr.rec.runtime_instance_id, mr.profile)
      if k notin seen:
        effectiveRecords.add(mr)
    effectiveRecords.sort(cmpMarkRecord)
    needsWrite =
      (snap.revision > mark.revision) or
      not sameMarkRecordList(effectiveRecords, mark.records)

  var effSnapRecs: seq[LcnRchRecord]
  for mr in effectiveRecords:
    if mr.profile in [RemoteTlsTcpProfile, RemoteOpenTlsTcpProfile]:
      effSnapRecs.add(mr.rec)
  let effSnap =
    LcnRchSnapshot(revision: snap.revision, anchors: canonAnchors, records: effSnapRecs)
  let parsedEff = snapshotOf(effSnap).valueOr:
    return err("effective remote snapshot failed validation: " & error)
  let effBytes = toMessage(effSnap).encode().valueOr:
      return err("effective remote snapshot failed encoding: " & error)
  var enrolled: seq[string]
  for id in parsedEff.runtimes(RemoteTlsTcpProfile):
    let rec = parsedEff.record(id, RemoteTlsTcpProfile)
    if rec.isSome and rec.get.status == rsActive:
      enrolled.add(id)
  var openTrusted: seq[string]
  for id in parsedEff.runtimes(RemoteOpenTlsTcpProfile):
    let rec = parsedEff.record(id, RemoteOpenTlsTcpProfile)
    if rec.isSome and rec.get.status == rsActive:
      openTrusted.add(id)
  let mark = TrustMark(
    revision: snap.revision,
    digest: @(blake3(effBytes)),
    anchors: canonAnchors,
    records: effectiveRecords,
  )
  discard digest
  ok(
    TrustPlan(
      effectiveSnapshot: effBytes,
      effectiveEnrolled: enrolled,
      effectiveOpenTrusted: openTrusted,
      needsWrite: needsWrite,
      markBytes: (if needsWrite: encodeTrustMark(mark) else: @[]),
    )
  )

proc commitTrustMark*(storeDir: string, plan: TrustPlan): Result[void, string] =
  if not plan.needsWrite:
    return ok()
  ?ensurePrivateDir(storeDir)
  writeAtomic(storeDir, RemoteTrustMarkName, plan.markBytes)

# Durable remote exposure (<store_dir>/remote-exposure.cbor; G412 Q4, A-C1) ----------------

type
  ExposureKey* = tuple[listener: seq[byte], provider: string]

  ExposureEntry* = object
    listener*: seq[byte]
    provider*: Opt[string]
    off*: set[ExposureField]
    by*: string
    atMs*: uint64
    config*: Opt[seq[byte]]

  ExposurePlan* = object
    listeners*: seq[LogosNSRuntimeControlRemoteListenerRecord]
    exports*: seq[LogosNSRuntimeControlProviderExportRecord]
    digests*: Table[ExposureKey, seq[byte]]
    keptEntries*: seq[ExposureEntry]
    needsRewrite*: bool

  InProcExposureSinkObj = object
    storeDir: string
    digests: Table[ExposureKey, seq[byte]]

  InProcExposureSink* = ptr InProcExposureSinkObj

func keyOf(e: ExposureEntry): ExposureKey =
  (e.listener, e.provider.get(""))

func cmpExposureKey(a, b: ExposureKey): int =
  result = cmpBytes(a.listener, b.listener)
  if result == 0:
    result = cmp(a.provider, b.provider)

func encodeExposure(entries: openArray[ExposureEntry]): seq[byte] =
  var sorted = @entries
  sorted.sort(
    proc(a, b: ExposureEntry): int =
      cmpExposureKey(a.keyOf, b.keyOf)
  )
  var arr: seq[CborValue]
  for e in sorted:
    var offs: seq[CborValue]
    if efEnabled in e.off:
      offs.add(cbor("enabled"))
    if efRuntimeControl in e.off:
      offs.add(cbor("runtime_control_enabled"))
    var fields: seq[CborEntry] = @[
      (cbor("at_ms"), cbor(e.atMs)),
      (cbor("by"), cbor(e.by)),
      (cbor("listener"), cbor(e.listener)),
      (cbor("off"), cborArray(offs)),
    ]
    if e.config.isSome:
      fields.add((cbor("config"), cbor(e.config.get)))
    if e.provider.isSome:
      fields.add((cbor("provider"), cbor(e.provider.get)))
    arr.add(cborMap(fields))
  encodeCbor(
    cborMap(
      (cbor("entries"), cborArray(arr)), (cbor("format"), cbor(RemoteExposureFormat))
    )
  )

proc decodeExposure(bytes: openArray[byte]): Result[seq[ExposureEntry], string] =
  let v = decodeCbor(bytes).valueOr:
    return err(RemoteExposureName & " is not deterministic CBOR: " & $error)
  if v.kind != ckMap:
    return err(RemoteExposureName & " is not a map")
  let fmt = v.lookup("format")
  if fmt.isNone or fmt.get.kind != ckText or fmt.get.text != RemoteExposureFormat:
    return err(RemoteExposureName & " has unsupported format")
  let entV = v.lookup("entries")
  if entV.isNone or entV.get.kind != ckArray:
    return err(RemoteExposureName & " missing entries array")
  var res: seq[ExposureEntry]
  for i, item in entV.get.items:
    if item.kind != ckMap:
      return err(RemoteExposureName & ": entry is not a map")
    let lV = item.lookup("listener")
    let oV = item.lookup("off")
    let bV = item.lookup("by")
    let tV = item.lookup("at_ms")
    if lV.isNone or lV.get.kind != ckBytes or lV.get.bytes.len == 0 or oV.isNone or
        oV.get.kind != ckArray or oV.get.items.len == 0 or bV.isNone or
        bV.get.kind != ckText or tV.isNone or tV.get.kind != ckUint:
      return err(RemoteExposureName & ": malformed entry")
    if LogosNSRuntimeRemoteListenerAddress.decode(lV.get.bytes).isErr:
      return err(RemoteExposureName & ": invalid listener address bytes")
    var prov = Opt.none(string)
    let pV = item.lookup("provider")
    if pV.isSome:
      if pV.get.kind != ckText or pV.get.text.len == 0:
        return err(RemoteExposureName & ": invalid provider field")
      prov = Opt.some(pV.get.text)
    var cfg = Opt.none(seq[byte])
    let cV = item.lookup("config")
    if cV.isSome:
      if cV.get.kind != ckBytes or cV.get.bytes.len != 32:
        return err(RemoteExposureName & ": config digest must be 32 bytes")
      cfg = Opt.some(cV.get.bytes)
    var off: set[ExposureField]
    var prevOrd = -1
    for fv in oV.get.items:
      if fv.kind != ckText:
        return err(RemoteExposureName & ": off field is not text")
      let f =
        case fv.text
        of "enabled":
          efEnabled
        of "runtime_control_enabled":
          efRuntimeControl
        else:
          return err(RemoteExposureName & ": unknown exposure field " & fv.text)
      if ord(f) <= prevOrd:
        return err(RemoteExposureName & ": off fields are not ascending")
      prevOrd = ord(f)
      off.incl(f)
    if prov.isSome and off != {efEnabled}:
      return err(RemoteExposureName & ": export entry may only turn off enabled")
    let e = ExposureEntry(
      listener: lV.get.bytes,
      provider: prov,
      off: off,
      by: bV.get.text,
      atMs: tV.get.uint,
      config: cfg,
    )
    if i > 0 and cmpExposureKey(res[i - 1].keyOf, e.keyOf) >= 0:
      return err(RemoteExposureName & ": entries are not strictly ascending by key")
    res.add(e)
  ok(res)

proc readExposureEntries*(storeDir: string): Result[seq[ExposureEntry], string] =
  let data = ?readBounded(storeDir / RemoteExposureName, MaxExposureBytes)
  if data.isNone:
    return ok(newSeq[ExposureEntry]())
  decodeExposure(data.get)

proc writeExposureEntries*(
    storeDir: string, entries: openArray[ExposureEntry]
): Result[void, string] =
  ?ensurePrivateDir(storeDir)
  if entries.len == 0:
    return removeDurably(storeDir, RemoteExposureName)
  writeAtomic(storeDir, RemoteExposureName, encodeExposure(entries))

proc configDigests(
    listeners: openArray[LogosNSRuntimeControlRemoteListenerRecord],
    exports: openArray[LogosNSRuntimeControlProviderExportRecord],
): Result[Table[ExposureKey, seq[byte]], string] =
  var t = initTable[ExposureKey, seq[byte]]()
  for l in listeners:
    t[(addressKey(l.address), "")] = @(blake3(?l.encode))
  for e in exports:
    t[(addressKey(e.listener), e.provider.provider)] = @(blake3(?e.encode))
  ok(t)

proc planExposure*(
    storeDir: string,
    listeners: seq[LogosNSRuntimeControlRemoteListenerRecord],
    exports: seq[LogosNSRuntimeControlProviderExportRecord],
): Result[ExposurePlan, string] =
  ## [G412 Q4, A-C1] Applies retained disables from `<store_dir>/remote-exposure.cbor`
  ## whose configuration digest matches this start's entry; drops stale entries.
  let digests = ?configDigests(listeners, exports)
  let entries = ?readExposureEntries(storeDir)
  var ls = listeners
  var xs = exports
  var kept: seq[ExposureEntry]
  var dropped = false
  for e in entries:
    let want = digests.getOrDefault(e.keyOf, @[])
    if e.config.isNone or want.len == 0 or e.config.get != want:
      dropped = true
      continue
    if e.provider.isNone:
      for i in 0 ..< ls.len:
        if addressKey(ls[i].address) == e.listener:
          if efEnabled in e.off:
            ls[i].enabled = false
          if efRuntimeControl in e.off:
            ls[i].runtime_control_enabled = false
    else:
      for i in 0 ..< xs.len:
        if addressKey(xs[i].listener) == e.listener and
            xs[i].provider.provider == e.provider.get:
          xs[i].enabled = false
    kept.add(e)
  ok(
    ExposurePlan(
      listeners: ls,
      exports: xs,
      digests: digests,
      keptEntries: kept,
      needsRewrite: dropped,
    )
  )

proc commitExposurePlan*(storeDir: string, plan: ExposurePlan): Result[void, string] =
  if not plan.needsRewrite:
    return ok()
  writeExposureEntries(storeDir, plan.keptEntries)

proc nowMsUtc(): uint64 =
  let t = getTime()
  uint64(t.toUnix) * 1000 + uint64(t.nanosecond div 1_000_000)

proc recordExposure(
    storeDir: string,
    digests: Table[ExposureKey, seq[byte]],
    listener: seq[byte],
    provider: string,
    off: set[ExposureField],
    consumer: string,
): Result[void, string] =
  var entries = ?readExposureEntries(storeDir)
  let key: ExposureKey = (listener, provider)
  var kept: seq[ExposureEntry]
  for e in entries:
    if cmpExposureKey(e.keyOf, key) != 0:
      kept.add(e)
  if off.len > 0:
    var e = ExposureEntry(
      listener: listener,
      provider: (if provider.len > 0: Opt.some(provider)
      else: Opt.none(string)),
      off: off,
      by: (if consumer.len > 0: consumer else: "an unnamed consumer"),
      atMs: nowMsUtc(),
    )
    let d = digests.getOrDefault(key, @[])
    if d.len > 0:
      e.config = Opt.some(d)
    kept.add(e)
  writeExposureEntries(storeDir, kept)

proc inProcPersistHook(
    data: pointer,
    listener: seq[byte],
    provider: string,
    off: set[ExposureField],
    consumer: string,
): Result[void, string] {.nimcall, gcsafe, raises: [].} =
  let sink = cast[InProcExposureSink](data)
  {.cast(gcsafe).}:
    recordExposure(sink.storeDir, sink.digests, listener, provider, off, consumer)

proc newInProcExposureSink*(
    storeDir: string, digests: Table[ExposureKey, seq[byte]]
): InProcExposureSink =
  let s = createShared(InProcExposureSinkObj)
  s.storeDir = storeDir
  s.digests = digests
  s

func persist*(sink: InProcExposureSink): RemotePersist =
  if sink == nil: nil else: inProcPersistHook

proc closeInProcExposureSink*(sink: InProcExposureSink) =
  if sink != nil:
    `=destroy`(sink[])
    freeShared(sink)

{.pop.}
