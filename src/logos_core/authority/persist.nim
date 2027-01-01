## The Capability Authority's state files [IMPL] (DECISIONS I84; on step 6's
## `durable.nim`, I82).
##
## The CA's state lives in its own state assignment, not in the Runtime's
## snapshot: grants and audit are the CA instance's state, the Runtime thread
## alone writes its snapshot, and the CA never waits on that thread. Every
## file is one deterministic-CBOR value of `state.cddl`:
##
## | File | Content | Written |
## |---|---|---|
## | `lock` | the exclusive lock (a second CA on the directory fails, G111 (a)) | at open |
## | `meta.cbor` | format, runtime id, CA contract root, policy digest/revision/time, audit floor, the policy-change records | at open, at a policy change, when a segment goes |
## | `grants/<id>.cbor` | the grant, its target's facts, its issue, revoke and expiry records | before each transition takes effect |
## | `audit/<16 hex>.cbor` | up to `segmentRecords` other records from the named sequence number | behind, within a second |
##
## A change of a file is a `Step`. The open of the authority does its own (`perform`);
## after it only the writing thread does any (`writer.nim`, G1526). A failed one is
## reported to the authority, which fails closed (`core.nim`).

{.push raises: [].}

import std/[os, strutils]
import results
import ../durable
import ./state_types

export results, state_types

const
  MetaName* = "meta.cbor"
  GrantsDir* = "grants"
  AuditDir* = "audit"
  StateFormat* = "logos-core-nim.authority-state.v1"
  MaxMetaBytes = 64 * 1024 * 1024
  MaxGrantBytes = 64 * 1024 * 1024
  MaxSegmentBytes = 512 * 1024 * 1024

type
  Store* = object
    dir*: string
    lock: DurableLock

  Step* = object ## One file to write or to remove, in a directory of the store.
    sub, name: string
    data: seq[byte]
    removes: bool

  Loaded* = object
    meta*: Opt[LcnAsMeta]
    grants*: seq[LcnAsGrant]
    segments*: seq[LcnAsSegment]

func segmentName*(first: uint64): string =
  const digits = "0123456789abcdef"
  result = newString(16)
  var x = first
  for i in countdown(15, 0):
    result[i] = digits[int(x and 0xF)]
    x = x shr 4
  result.add ".cbor"

proc openStore*(dir: string): Result[Store, string] =
  ## Creates the directories (0700), takes the lock and removes leftover
  ## temporary files.
  ?ensurePrivateDir(dir)
  var s = Store(dir: dir)
  s.lock = ?acquire(dir)
  for sub in [GrantsDir, AuditDir]:
    let r = ensurePrivateDir(dir / sub)
    if r.isErr:
      s.lock.release()
      return err(r.error)
  for d in [dir, dir / GrantsDir, dir / AuditDir]:
    for name in fileNames(d):
      if isTmp(name):
        discard removeIfPresent(d / name)
  ok(s)

proc close*(s: var Store) =
  if s.lock.isHeld:
    s.lock.release()

proc perform*(dir: string, s: Step): Result[void, string] =
  ## Does `s` under the store's directory `dir`, durably.
  let at =
    if s.sub.len == 0:
      dir
    else:
      dir / s.sub
  if s.removes:
    removeDurably(at, s.name)
  else:
    writeAtomic(at, s.name, s.data)

proc perform*(s: Store, step: Step): Result[void, string] =
  perform(s.dir, step)

proc metaWrite*(m: LcnAsMeta): Result[Step, string] =
  let data = ?encode(m)
  ok(Step(name: MetaName, data: data))

proc grantWrite*(id: string, g: LcnAsGrant): Result[Step, string] =
  let data = ?encode(g)
  ok(Step(sub: GrantsDir, name: id & ".cbor", data: data))

func grantRemoval*(id: string): Step =
  Step(sub: GrantsDir, name: id & ".cbor", removes: true)

proc segmentWrite*(seg: LcnAsSegment): Result[Step, string] =
  let data = ?encode(seg)
  ok(Step(sub: AuditDir, name: segmentName(seg.first), data: data))

func segmentRemoval*(first: uint64): Step =
  Step(sub: AuditDir, name: segmentName(first), removes: true)

proc load*(s: Store): Result[Loaded, string] =
  ## Every file, decoded. Anything that does not decode fails the load: the
  ## CA then does not open, and nothing is changed.
  var r: Loaded
  let meta = ?readBounded(s.dir / MetaName, MaxMetaBytes)
  if meta.isSome:
    let m = decode(LcnAsMeta, meta.get).valueOr:
      return err(MetaName & ": " & error)
    r.meta = Opt.some(m)
  for name in fileNames(s.dir / GrantsDir):
    if not name.endsWith(".cbor"):
      return err(GrantsDir & "/" & name & ": an unexpected file")
    let data = ?readBounded(s.dir / GrantsDir / name, MaxGrantBytes)
    if data.isSome:
      let g = decode(LcnAsGrant, data.get).valueOr:
        return err(GrantsDir & "/" & name & ": " & error)
      r.grants.add g
  for name in fileNames(s.dir / AuditDir):
    if not name.endsWith(".cbor"):
      return err(AuditDir & "/" & name & ": an unexpected file")
    let data = ?readBounded(s.dir / AuditDir / name, MaxSegmentBytes)
    if data.isSome:
      let seg = decode(LcnAsSegment, data.get).valueOr:
        return err(AuditDir & "/" & name & ": " & error)
      if segmentName(seg.first) != name:
        return err(AuditDir & "/" & name & ": does not hold its named records")
      r.segments.add seg
  ok(r)
