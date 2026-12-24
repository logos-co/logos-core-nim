## Step 8b-3 (DECISIONS I85): call commitments and `call` audit records at the
## Runtime-controlled invocation boundary (CA §4, §9 l.1215-1260).
##
## - Commitments, always. Every route call and Runtime Control call computes
##   its request commitment and, for a successful response, its response
##   commitment (RUN-0332), retained or not. `CallTrail` keeps them for the
##   call; the call scope in the same record binds them to the route,
##   provider, contract, method and exact type (RUN-0333).
## - Capture at admission. When the allow decision applied to a call requires
##   retention, the Runtime thread captures its decision id, the enforced call
##   scope and the retention as one snapshot (`CallCapture`; CAP-0389,
##   CAP-0390). A cached call decision is named as itself (CAP-0391); a route
##   decision never authorizes a call. Nothing later changes the capture
##   (CAP-0392). [IMPL] The enforced scope is the call's own request scope:
##   it already names one route, one provider, the selected contract and one
##   method (or, for Runtime Control, the Runtime, the contract, one method and
##   the selectors the operation determines, `events` absent: CAP-0209), so an
##   allowed scope that admits the call covers it whole and has no narrowing
##   left to add (CA l.1221).
## - The record after the outcome (`callRecord`). A side appears only when it
##   was required, produced and committed (CAP-0210, CAP-0214); `success` only
##   when the call succeeded and every required side was committed (CAP-0212),
##   otherwise `failure`, with `commitments` omitted when none was retained
##   (CAP-0211, CAP-0213). Each commitment is the boundary's own, computed
##   from the schema-typed value under the method's defining contract, never a
##   root a party supplied (RUN-0335); for `logos.schema` that is the common
##   schema (CA l.1248-1249).
## - Retention (`AuditLog`). A ring of encoded records in shared memory,
##   appended from any thread under one lock, the oldest dropped first.
##   Retention duration and storage are deployment policy (CA l.1202) and the
##   Runtime may retain call records directly (CA l.1374): [IMPL] the last
##   `call_audit.call_records` records (default 4096), in memory, lost at
##   exit. The records of consumers without an enrollment (Open Admission),
##   which can call as often as they like, have a ring of their own, of
##   `call_audit.admission_call_records` (default 1024): they drop none of the
##   others. One index counts the records of both. Records hold no ticket, key
##   or secret (CAP-0244, CAP-0257, CAP-0264): a capture holds ids, a scope and
##   flags only.
## - The sink (`setSink`; DECISIONS G301, G304). An in-process host may also
##   be handed each record as it is retained, to keep it elsewhere: logosd's
##   call-evidence store (`logos_daemon/evstore.nim`). `append` calls it after the
##   ring holds the record, outside the ring lock, on the appending thread;
##   the sink must return at once and never call into the engine.

{.push raises: [].}

import std/locks
import results
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
import logos_sdk_common/pins as sdk_pins
import ../authority/scopes
from ../transport/envelope import PayloadCommitment, wipe
import ./forwarded

export PayloadCommitment

proc currentCommonSchema*(): SchemaCommitment =
  ## [SPEC CA §9.1] The Logos common schema commitment, recomputed from pinned root.
  let root = fromHex(sdk_pins.CommonSchemaRoot).expect("pinned CommonSchemaRoot hex")
  SchemaCommitment(schema_root: root)

const
  DefaultCallRecords* = 4096 ## [IMPL] `call_audit.call_records` when absent
  DefaultAdmissionCallRecords* = 1024
    ## [IMPL; G1357] `call_audit.admission_call_records` when absent
  MaxCallRecords* = 1_000_000 ## [IMPL; G1357] the upper bound of both

type
  CallCapture* = object
    ## [SPEC CA l.1219-1220] The snapshot taken at admission; empty (nothing
    ## retained) for a decision without `retain-root`. Plain values only.
    decisionId*: string
    scope*: seq[byte] ## the enforced call scope, deterministic CBOR
    retainRequest*, retainResponse*: bool
    runtimeId*: string
    consumer*: string ## the consumer instance (empty when admission)
    admissionTargetRuntime*: string
    admissionId*: seq[byte]

  CallTrail* = object
    ## [SPEC RUNTIME l.785-792; RUN-0332] What the boundary committed for one
    ## call: the request once it validated, the response once it validated.
    request*: Opt[PayloadCommitment]
    response*: Opt[PayloadCommitment]
    succeeded*: bool ## the call returned a success to its caller

  RetainedRecord* = object
    index*: uint64 ## [IMPL] counts every record appended, from 0
    bytes*: seq[byte] ## the `audit_record`, deterministic CBOR
    commonSchema*: SchemaCommitment
      ## [SPEC CA §9.1] Logos common schema commitment active when recorded
    authoritySchemaRoot*: seq[byte]
      ## [SPEC CA §9.1] 32-byte Capability Authority schema root active when recorded

proc wipe*(t: var CallTrail) =
  ## [DECISIONS G276] The value roots a call committed, once recorded: zeroed,
  ## whether or not the capture kept them (SECURITY-CONSIDERATIONS l.402-404).
  if t.request.isSome:
    wipe(t.request.get)
  if t.response.isSome:
    wipe(t.response.get)

func retains*(c: CallCapture): bool =
  ## Whether the applied decision requires a call record.
  c.retainRequest or c.retainResponse

# The record ---------------------------------------------------------------------------

func valueCommitment(c: PayloadCommitment): ValueCommitment =
  ValueCommitment(schema_subtree_root: @(c.subtreeRoot), value_root: @(c.valueRoot))

func retained(
    c: CallCapture, t: CallTrail
): Opt[LogosNSCapabilityAuthorityCallCommitments] =
  ## [SPEC CA l.1235-1243] The sides required and committed, or none.
  let request = c.retainRequest and t.request.isSome
  let response = c.retainResponse and t.response.isSome
  if request:
    Opt.some(
      LogosNSCapabilityAuthorityCallCommitments(
        kind: LogosNSCapabilityAuthorityCallCommitmentsKind.Map_request,
        arm_Map_request: LogosNSCapabilityAuthorityCallCommitmentsARMapRequestMap(
          request: valueCommitment(t.request.get),
          response:
            if response:
              Opt.some(valueCommitment(t.response.get))
            else:
              Opt.none(ValueCommitment),
        ),
      )
    )
  elif response:
    Opt.some(
      LogosNSCapabilityAuthorityCallCommitments(
        kind: LogosNSCapabilityAuthorityCallCommitmentsKind.Map_response,
        arm_Map_response: LogosNSCapabilityAuthorityCallCommitmentsARMapResponseMap(
          response: valueCommitment(t.response.get)
        ),
      )
    )
  else:
    Opt.none(LogosNSCapabilityAuthorityCallCommitments)

proc callRecord*(
    c: CallCapture, t: CallTrail, timestamp: uint64
): Result[AuditRecord, string] =
  ## [SPEC CA l.1215-1243] The `call` record of one call whose capture
  ## retains something, after its outcome.
  if not c.retains:
    return err("the applied decision requires no call record")
  let scope = Scope.decode(c.scope).valueOr:
    return err("the captured scope does not decode: " & error)
  let commitments = retained(c, t)
  let complete =
    (not c.retainRequest or t.request.isSome) and
    (not c.retainResponse or t.response.isSome)
  let consumer =
    if c.admissionId.len == 32:
      toConsumer(
        AdmissionRef(
          target_runtime: c.admissionTargetRuntime, admission_id: c.admissionId
        )
      )
    else:
      let parts = consumerParts(c.runtimeId, c.consumer) # [G413] forwarded too
      toConsumer(
        Address(runtime_instance_id: parts.runtime, module_instance_id: parts.instance)
      )
  if t.succeeded and complete and commitments.isSome:
    ok(
      AuditRecord(
        kind: AuditKind.Call_success,
        arm_Call_success: LogosNSCapabilityAuthorityAuditRecordARCallSuccessMap(
          commitments: commitments.get,
          consumer: consumer,
          decision_id: c.decisionId,
          scopes: (scope,),
          timestamp: timestamp,
        ),
      )
    )
  else:
    ok(
      AuditRecord(
        kind: AuditKind.Call_failure,
        arm_Call_failure: LogosNSCapabilityAuthorityAuditRecordARCallFailureMap(
          commitments: commitments,
          consumer: consumer,
          decision_id: c.decisionId,
          scopes: (scope,),
          timestamp: timestamp,
        ),
      )
    )

# A capture handed to another thread ----------------------------------------------------

type SharedCapture* = object
  ## [IMPL] A capture and the request commitment in shared memory, for a call
  ## whose outcome is decided on another thread (a deferred provider's
  ## completion). Plain memory only: no garbage-collected value crosses.
  data: ptr UncheckedArray[byte]
  len: int
  request: PayloadCommitment
  hasRequest: bool

proc share*(c: CallCapture, t: CallTrail): ptr SharedCapture =
  ## Nil when `c` retains nothing.
  if not c.retains:
    return nil
  let bytes = encodeCbor(
    cborArray(
      cbor(c.decisionId),
      cbor(c.scope),
      cbor(c.retainRequest),
      cbor(c.retainResponse),
      cbor(c.runtimeId),
      cbor(c.consumer),
      cbor(c.admissionTargetRuntime),
      cbor(c.admissionId),
    )
  )
  result = createShared(SharedCapture)
  result.data = cast[ptr UncheckedArray[byte]](allocShared0(bytes.len))
  for i, b in bytes:
    result.data[i] = b
  result.len = bytes.len
  if t.request.isSome and c.retainRequest:
    # [DECISIONS G276] Only a root the capture keeps crosses threads.
    result.request = t.request.get
    result.hasRequest = true

proc unshare*(p: ptr SharedCapture): (CallCapture, CallTrail) =
  ## The capture and a trail with its request commitment; frees `p`.
  if p == nil:
    return
  var bytes = newSeq[byte](p.len)
  for i in 0 ..< p.len:
    bytes[i] = p.data[i]
  if p.hasRequest:
    result[1].request = Opt.some(p.request)
  wipe(p.request)
  deallocShared(p.data)
  freeShared(p)
  let v = decodeCbor(bytes).valueOr:
    return
  if v.kind != ckArray or v.items.len != 8:
    return
  result[0] = CallCapture(
    decisionId: v.items[0].getText.get(""),
    scope: v.items[1].getBytes.get(@[]),
    retainRequest: v.items[2].getBool.get(false),
    retainResponse: v.items[3].getBool.get(false),
    runtimeId: v.items[4].getText.get(""),
    consumer: v.items[5].getText.get(""),
    admissionTargetRuntime: v.items[6].getText.get(""),
    admissionId: v.items[7].getBytes.get(@[]),
  )

# Retention ----------------------------------------------------------------------------

type
  Slot = object
    index: uint64
    data: ptr UncheckedArray[byte]
    len: int
    commonSchemaRoot: array[32, byte]
    authoritySchemaRoot: array[32, byte]

  Ring = object
    capacity: int
    slots: ptr UncheckedArray[Slot]
    first: int ## the oldest record's slot
    count: int

  AuditLogObj = object
    lock: Lock
    rings: array[bool, Ring]
      ## `true`: the records of Open Admission consumers; `false`: all others
    next: uint64 ## the index the next record gets, in either ring
    sink: CallRecordSink ## set before the engine runs; nil: none
    sinkData: pointer

  AuditLog* = ptr AuditLogObj
    ## Shared by every thread of one engine; created and freed with it.

  CallRecordSink* = proc(data: pointer, index: uint64, bytes: openArray[byte]) {.
    nimcall, gcsafe, raises: []
  .}
    ## [IMPL-DECISION G304] Handed each record as it is retained, with its
    ## index, on the appending thread, outside the ring's lock. It must not
    ## block, take an engine lock or call into the engine; `bytes` is valid
    ## during the call only.

proc newRing(capacity, default: int): Ring =
  let n = (if capacity <= 0: default else: min(capacity, MaxCallRecords))
  Ring(
    capacity: n, slots: cast[ptr UncheckedArray[Slot]](allocShared0(n * sizeof(Slot)))
  )

proc newAuditLog*(capacity: int, admissions = 0): AuditLog =
  ## Rings of `capacity` records (`DefaultCallRecords` when 0) and, for Open
  ## Admission consumers, of `admissions` (`DefaultAdmissionCallRecords`).
  result = createShared(AuditLogObj)
  initLock(result.lock)
  result.rings[false] = newRing(capacity, DefaultCallRecords)
  result.rings[true] = newRing(admissions, DefaultAdmissionCallRecords)

proc setSink*(log: AuditLog, sink: CallRecordSink, data: pointer) =
  ## Before any record is appended: the engine sets it at open.
  if log != nil:
    log.sink = sink
    log.sinkData = data

proc freeAuditLog*(log: AuditLog) =
  if log == nil:
    return
  for ring in log.rings:
    for i in 0 ..< ring.capacity:
      if ring.slots[i].data != nil:
        deallocShared(ring.slots[i].data)
    deallocShared(ring.slots)
  deinitLock(log.lock)
  freeShared(log)

proc append*(log: AuditLog, bytes: openArray[byte], admission = false): uint64 =
  ## Keeps `bytes` as the newest record along with the active `(common_schema,
  ## authority_schema_root)` (`CA §9.1`), dropping the oldest of its ring when
  ## that is full; `admission`: it is an Open Admission consumer's. Returns its
  ## index. Then hands it to the sink, if one is set.
  let data = cast[ptr UncheckedArray[byte]](allocShared0(max(bytes.len, 1)))
  for i, b in bytes:
    data[i] = b
  let commonRoot = currentCommonSchema().schema_root
  let authRoot = caContract().schema_root
  var cArr, aArr: array[32, byte]
  for i in 0 ..< 32:
    cArr[i] = commonRoot[i]
    aArr[i] = authRoot[i]
  var gone: ptr UncheckedArray[byte] = nil
  withLock log.lock:
    result = log.next
    inc log.next
    let ring = addr log.rings[admission]
    var at: int
    if ring.count < ring.capacity:
      at = (ring.first + ring.count) mod ring.capacity
      inc ring.count
    else:
      at = ring.first
      gone = ring.slots[at].data
      ring.first = (ring.first + 1) mod ring.capacity
    ring.slots[at] = Slot(
      index: result,
      data: data,
      len: bytes.len,
      commonSchemaRoot: cArr,
      authoritySchemaRoot: aArr,
    )
  if gone != nil:
    deallocShared(gone)
  if log.sink != nil:
    log.sink(log.sinkData, result, bytes)

proc copyOut(s: Slot): seq[byte] =
  result = newSeq[byte](s.len)
  for i in 0 ..< s.len:
    result[i] = s.data[i]

proc toRetained(s: Slot): RetainedRecord =
  RetainedRecord(
    index: s.index,
    bytes: copyOut(s),
    commonSchema: SchemaCommitment(schema_root: @(s.commonSchemaRoot)),
    authoritySchemaRoot: @(s.authoritySchemaRoot),
  )

proc records*(log: AuditLog): seq[RetainedRecord] =
  ## The retained records, oldest first.
  if log == nil:
    return
  withLock log.lock:
    var at: array[bool, int] # how many of each ring are taken
    while true:
      var oldest = Opt.none((bool, Slot))
      for which, ring in log.rings:
        if at[which] < ring.count:
          let s = ring.slots[(ring.first + at[which]) mod ring.capacity]
          if oldest.isNone or s.index < oldest.get[1].index:
            oldest = Opt.some((which, s))
      if oldest.isNone:
        break
      inc at[oldest.get[0]]
      result.add(toRetained(oldest.get[1]))

proc find(log: AuditLog, index: uint64): Opt[Slot] =
  ## The slot of record `index` while it is retained, under the lock: the
  ## indices of each ring ascend.
  for ring in log.rings:
    var lo = 0
    var hi = ring.count
    while lo < hi:
      let mid = (lo + hi) div 2
      if ring.slots[(ring.first + mid) mod ring.capacity].index < index:
        lo = mid + 1
      else:
        hi = mid
    if lo < ring.count:
      let s = ring.slots[(ring.first + lo) mod ring.capacity]
      if s.index == index:
        return Opt.some(s)

proc recordAt*(log: AuditLog, index: uint64): Opt[seq[byte]] =
  ## The record appended as `index`, while it is retained.
  if log == nil:
    return Opt.none(seq[byte])
  withLock log.lock:
    let s = log.find(index)
    if s.isSome:
      result = Opt.some(copyOut(s.get))

proc retainedAt*(log: AuditLog, index: uint64): Opt[RetainedRecord] =
  ## [SPEC CA §9.1] The retained record and its bound schemas at `index`.
  if log == nil:
    return Opt.none(RetainedRecord)
  withLock log.lock:
    let s = log.find(index)
    if s.isSome:
      result = Opt.some(toRetained(s.get))

proc keep*(
    log: AuditLog, c: CallCapture, t: CallTrail, timestamp: uint64
): Result[uint64, string] =
  ## [SPEC CA l.1216-1218] The call's record after its outcome, retained;
  ## nothing when its capture retains nothing.
  if log == nil or not c.retains:
    return err("nothing to retain")
  let r = ?callRecord(c, t, timestamp)
  let bytes = ?encode(r)
  ok(log.append(bytes, admission = c.admissionId.len == 32))
