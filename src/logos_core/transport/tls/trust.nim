## [SPEC TRANSPORT §8.4, §8.4.1; RUNTIME §9.3.7; Owner A3] The trust snapshot
## (`logos.runtime_trust`) a remote profile verifier checks a peer against.
## Built from protected deployment input or authorized provisioning; nothing a
## peer presents adds an anchor or a trust record. Supports live trust updates
## (`stillAuthorizes` + `TrustBox`) that terminate connections whose SPKI or
## trust anchor is no longer accepted while preserving connections on pure
## revision bumps. No BoringSSL here.

{.push raises: [].}

import std/[algorithm, tables]
import results
import ./params

export results

type
  RecordStatus* = enum
    rsActive ## the current record is `active`
    rsRevoked ## the current record is `revoked`: no new or existing session
    rsConflicting ## two different records at the current revision

  TrustRecord* = object
    ## [SPEC RUNTIME §9.3.7] The current `logos.runtime_trust.trust_record` for
    ## one `(runtime_instance_id, profile)` key: the loader keeps the highest
    ## revision, so a stale record never gets here.
    runtime*: string ## the Runtime's id (lowercase UUIDv4)
    profile*: string ## transport profile (empty defaults to `TlsTcpProfile`)
    revision*: uint64
    status*: RecordStatus
    anchor*: string ## `active`: the trust anchor's identifier
    spkis*: seq[seq[byte]]
      ## `active`: one or two DER `SubjectPublicKeyInfo`;
      ## `conflicting`: every key either record names, so that an inbound key
      ## held by a conflicting identity fails

  TrustSnapshot* = ref object
    ## The anchors of the remote trust-anchor set (identifier to certificate
    ## DER) at one set revision, and the current trust record of each
    ## `(runtime, profile)` key. Immutable.
    anchorRevision: uint64
    anchors: Table[string, seq[byte]]
    records: Table[(string, string), TrustRecord]

  TrustBox* = ref object
    ## Live mutable holder of the current `TrustSnapshot` so listeners and
    ## targets can apply protected trust updates atomically to new handshakes
    ## while sweeping open connections against the updated snapshot.
    snap*: TrustSnapshot

proc newTrustBox*(t: TrustSnapshot): TrustBox =
  TrustBox(snap: t)

func isRuntimeId*(s: string): bool =
  ## [SPEC RUNTIME §9.3.7] For the remote profiles a Runtime id is a lowercase
  ## canonical UUIDv4 (8-4-4-4-12 hex digits, version 4, RFC 9562 variant).
  if s.len != 36:
    return false
  for i, c in s:
    if i in [8, 13, 18, 23]:
      if c != '-':
        return false
    elif c notin {'0' .. '9', 'a' .. 'f'}:
      return false
  s[14] == '4' and s[19] in {'8', '9', 'a', 'b'}

proc newTrustSnapshot*(
    anchorRevision: uint64,
    anchors: openArray[(string, seq[byte])],
    records: openArray[TrustRecord],
): Result[TrustSnapshot, string] =
  ## Checks and freezes protected input: anchor identifiers unique and
  ## non-empty, each `(runtime, profile)` once, its id a lowercase UUIDv4, an
  ## `active` record holding one or two distinct keys. An `active` record may
  ## name an anchor outside the set after a withdrawal: it is kept, and the
  ## verifier fails it closed at step 5.
  let snap = TrustSnapshot(anchorRevision: anchorRevision)
  for (id, der) in anchors:
    if id.len == 0 or id.len > 128:
      return err("a trust anchor identifier must be 1 to 128 octets")
    if der.len == 0:
      return err("trust anchor " & id & " has no certificate")
    if id in snap.anchors:
      return err("trust anchor " & id & " is listed twice")
    snap.anchors[id] = der
  for rawRec in records:
    var r = rawRec
    if r.profile.len == 0:
      r.profile = TlsTcpProfile
    if not isRuntimeId(r.runtime):
      return err("not a lowercase UUIDv4 Runtime id: " & r.runtime)
    let key = (r.runtime, r.profile)
    if key in snap.records:
      return
        err("Runtime " & r.runtime & " (" & r.profile & ") has two current records")
    case r.status
    of rsActive:
      if r.spkis.len notin 1 .. 2:
        return err("Runtime " & r.runtime & " must hold one or two keys")
      if r.spkis.len == 2 and r.spkis[0] == r.spkis[1]:
        return err("Runtime " & r.runtime & " holds the same key twice")
      for k in r.spkis:
        if k.len == 0:
          return err("Runtime " & r.runtime & " holds an empty key")
    of rsRevoked, rsConflicting:
      discard
    snap.records[key] = r
  ok(snap)

func anchorRevision*(t: TrustSnapshot): uint64 =
  t.anchorRevision

func anchorCount*(t: TrustSnapshot): int =
  t.anchors.len

func recordCount*(t: TrustSnapshot): int =
  t.records.len

func anchor*(t: TrustSnapshot, id: string): Opt[seq[byte]] =
  ## The certificate DER of anchor `id`.
  if id in t.anchors:
    Opt.some(t.anchors.getOrDefault(id))
  else:
    Opt.none(seq[byte])

func record*(
    t: TrustSnapshot, runtime: string, profile = TlsTcpProfile
): Opt[TrustRecord] =
  ## The current trust record of `(runtime, profile)`.
  let key = (runtime, profile)
  if key in t.records:
    Opt.some(t.records.getOrDefault(key))
  else:
    Opt.none(TrustRecord)

func anchorIds*(t: TrustSnapshot): seq[string] =
  ## Every anchor identifier, ascending.
  for id in t.anchors.keys:
    result.add(id)
  result.sort()

func runtimes*(t: TrustSnapshot, profile = TlsTcpProfile): seq[string] =
  ## Every Runtime holding a current record for `profile`, ascending.
  for (rt, prof) in t.records.keys:
    if prof == profile:
      result.add(rt)
  result.sort()

func allRecords*(t: TrustSnapshot): seq[TrustRecord] =
  ## Every current trust record across all profiles, sorted by `(runtime, profile)`.
  for r in t.records.values:
    result.add(r)
  result.sort(
    proc(a, b: TrustRecord): int =
      result = cmp(a.runtime, b.runtime)
      if result == 0:
        result = cmp(a.profile, b.profile)
  )

func holdersOf*(
    t: TrustSnapshot, spki: seq[byte], profile = TlsTcpProfile
): seq[TrustRecord] =
  ## Every current record for `profile`, of any status, that names the key `spki`.
  result = @[]
  for r in t.records.values:
    if r.profile != profile:
      continue
    for k in r.spkis:
      if k == spki:
        result.add(r)
        break

func stillAuthorizes*(
    t: TrustSnapshot,
    runtime, anchor: string,
    spki, certDer: openArray[byte],
    profile = TlsTcpProfile,
    requireUniqueSpki = true,
): bool =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7] Rechecks an already-authenticated
  ## connection against an updated trust snapshot. True iff the peer's trust
  ## record remains active for `profile`, still accepts the authenticated leaf
  ## SPKI (uniquely under Mutual Enrollment), and still trusts the connection's
  ## trust anchor (including exact direct-anchor DER when present). A pure
  ## revision bump or key-overlap addition preserving these returns true.
  if t == nil or runtime.len == 0 or spki.len == 0:
    return false
  let recOpt = t.record(runtime, profile)
  if recOpt.isNone:
    return false
  let rec = recOpt.get
  if rec.status != rsActive:
    return false
  let spkiSeq = @spki
  if spkiSeq notin rec.spkis:
    return false
  if requireUniqueSpki and t.holdersOf(spkiSeq, profile).len != 1:
    return false
  if rec.anchor != anchor:
    return false
  let ancOpt = t.anchor(anchor)
  if ancOpt.isNone:
    return false
  if certDer.len > 0 and ancOpt.get != @certDer:
    return false
  true

{.pop.}
