## The private handoffs between the Runtime and its Module Loader instance
## (Tier 4b step 4b-1; DECISIONS I89; D14, C-10) [IMPL].
##
## LOADER l.304-316, l.427 and l.703 keep the instance-bound bindings and the
## native results of a realization out of the contract: they cross "only
## through a private Runtime-to-Loader handoff". This is that handoff: one
## table per engine, in shared memory under one lock, holding plain pointers
## only, so any thread may read it under either memory manager.
##
## - **Inbound**, keyed by module instance, one entry per attempt: the
##   initialization services the Runtime supplies for the instance's
##   `_MODULE_init` (its Runtime Control binding, publish callback and
##   invocation access; LOADER §6 steps 5-6). The Runtime puts it before it
##   sends `realize` and withdraws it when the reply arrives. The Loader writes
##   back `failedPhase`: `fpInit` when the error it returns came from
##   `_MODULE_init` itself (RUNTIME l.1486-1488; G250), and then what that
##   failure said, for the host's log only (G796); `fpGroupMoved` when it began
##   nothing because the host group has another definition by now (G1477). A hosted attempt's
##   entry also names its Module Host (4b-3; `hostsup.Host`, C-10). An
##   instance with protected realization input (G400) has its bytes here too.
## - **Outbound**, keyed by realization id: what the Runtime needs to call an
##   active direct provider and to publish for it (its dispatch, free and
##   asynchronous entries, its context, whether it declares events). The
##   Loader writes it when a realization becomes active and withdraws it once
##   `_MODULE_destroy` has returned (LDR-0152).
## - **Protected inputs** ([IMPL-DECISION G400]; [G965]), keyed by module
##   instance: each instance's protected realization input, copied in once when
##   the engine is made (or atomically replaced via `replaceProtected` while
##   the instance is `unloaded` with no inbound handoff active), and freed with
##   the table. Each attempt's inbound entry points at its instance's copy.
## - **Journal** (a test hook, only under `lcnTestHooks`; plan §2.12): each
##   request the Loader served, as plain values, in order.

{.push raises: [], gcsafe.}

import std/locks
import results
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/base/[logtext, testhooks]

export results

testHooksMarker("sidetable")

const MaxKeyBytes = 128
  ## [SPEC RUNTIME §8; LOADER §7] module instance and realization ids

type
  Key = object
    bytes: array[MaxKeyBytes, char]
    len: int

  LogText = object
    ## [G796] One log line's text: `logtext.ForeignTextLimit` bytes at most.
    bytes: array[ForeignTextLimit, char]
    len: int

when defined(lcnTestHooks):
  type
    JournalEntry* = object
      ## [plan §2.12] One request the Loader served, as plain values.
      meth*: string ## the method's name
      instance*: string ## the module instance it names
      realization*: string ## the realization id it names; empty: none
      module*: string ## `realize`: the descriptor's module name
      strategy*: string ## `realize`: the descriptor's implementation strategy
      source*: string ## `realize`: the static binding id or the artifact id

    JournalSlot = object
      fields: array[6, Key]
      next: ptr JournalSlot

type
  FailedPhase* = enum
    ## [IMPL-DECISION G250] Where an attempt's realization error came from.
    fpNone ## anything before `_MODULE_init` ran (the default)
    fpInit ## `_MODULE_init` failed, rejected its input or broke its contract
    fpGroupMoved
      ## [G1477] nothing was begun: the host group's definition is no longer the one that
      ## the start was accepted under

  InboundHandoff* = object
    ## [SPEC LOADER §6 steps 5-6] The instance-bound bindings for one attempt.
    runtimeControl*: ptr LogosRuntimeControlBinding
    publish*: LogosPublishFn
    publishUserData*: pointer
    invocationAccess*: LogosInvocationAccess
    declareContract*: pointer
      ## [DECISIONS I106] the realizer's `InitServices.declareContract`
    host*: pointer
      ## [plan §2.4, §2.5; C-10] a hosted attempt's `hostsup.Host`: its
      ## carrier, launch state and (4b-3.2) transferred listener; nil for a
      ## direct attempt
    protectedInput*: ptr UncheckedArray[byte]
      ## [G400] the instance's protected realization input, which the Loader
      ## writes to `<state_dir>/.lcn-protected-input` (`protinput`): the
      ## engine's copy in shared memory, kept for the instance's life; nil:
      ## none
    protectedInputLen*: int
    sandboxDigest*: array[64, char]
      ## [Track B; B-C3] hex BLAKE3-256 of the canonical permission snapshot for
      ## a `placement: "sandbox"` attempt, included in private-handoff equality
      ## (`realizer.keyOf` -> `instance-conflict` on mismatch)
    sandboxDigestLen*: int
    groupDefRev*: uint64
      ## [AMEND LOADER §6.1] Runtime's accepted SharedGroupRegistry revision
    groupProgramIdx*: int
      ## index in `supervisor.programs` (-1 for default `module_host`)
    groupLockName*: array[128, char]
      ## [C3-C7] pre-persisted `grp-<hex>.lock` filename for this attempt
    groupLockNameLen*: int

  OutboundHandoff* = object
    ## [SPEC LOADER l.703] What the Runtime calls an active direct
    ## realization through. Valid until the realization is released.
    dispatch*: ModuleDispatchFn ## nil for a consumer-only module
    free*: ModuleFreeFn
    asyncApi*: ptr LogosAsyncProviderApi ## nil: the synchronous provider ABI
    context*: ptr LogosModuleContext
    declaresEvents*: bool
    host*: pointer ## [plan §2.5] a hosted realization's `hostsup.Host`; nil: direct
    groupHost*: pointer
      ## [AMEND LOADER §6.1] a group-hosted realization's `hostsup.GroupHost`; nil: solo/direct

  InitNote = object
    ## [G796] What a failed `_MODULE_init` said (`AbiFailure` without its
    ## detail), as plain values.
    present: bool
    code: ErrorCode
    message: LogText ## empty: none
    reason: LogText

  InEntry = object
    key: Key
    handoff: InboundHandoff
    phase: FailedPhase
    note: InitNote
    next: ptr InEntry

  OutEntry = object
    key: Key
    handoff: OutboundHandoff
    next: ptr OutEntry

  ProtEntry = object
    key: Key
    data: ptr UncheckedArray[byte]
    len: int
    next: ptr ProtEntry

  SideTableObj = object
    lock: Lock
    inbound: ptr InEntry
    outbound: ptr OutEntry
    protected: ptr ProtEntry
    when defined(lcnTestHooks):
      journal: ptr JournalSlot
      journalTail: ptr JournalSlot

  SideTable* = ptr SideTableObj

proc toKey(s: string): Opt[Key] =
  if s.len == 0 or s.len > MaxKeyBytes:
    return Opt.none(Key)
  var k = Key(len: s.len)
  copyMem(addr k.bytes[0], unsafeAddr s[0], s.len)
  Opt.some(k)

func toLogText(s: string): LogText =
  let t = capped(oneLine(s), ForeignTextLimit)
  result.len = t.len
  if t.len > 0:
    copyMem(addr result.bytes[0], unsafeAddr t[0], t.len)

func text(t: LogText): string =
  result = newString(t.len)
  if t.len > 0:
    copyMem(addr result[0], unsafeAddr t.bytes[0], t.len)

func `==`(a, b: Key): bool =
  if a.len != b.len:
    return false
  for i in 0 ..< a.len:
    if a.bytes[i] != b.bytes[i]:
      return false
  true

proc newSideTable*(): SideTable =
  result = createShared(SideTableObj)
  initLock(result.lock)

proc freeSideTable*(t: SideTable) =
  ## Frees the table and every entry still in it.
  if t == nil:
    return
  var i = t.inbound
  while i != nil:
    let n = i.next
    freeShared(i)
    i = n
  var o = t.outbound
  while o != nil:
    let n = o.next
    freeShared(o)
    o = n
  var q = t.protected
  while q != nil:
    let n = q.next
    if q.data != nil:
      if q.len > 0:
        zeroMem(q.data, q.len)
      deallocShared(q.data)
    freeShared(q)
    q = n
  when defined(lcnTestHooks):
    var j = t.journal
    while j != nil:
      let n = j.next
      freeShared(j)
      j = n
  deinitLock(t.lock)
  freeShared(t)

proc findIn(t: SideTable, k: Key): ptr InEntry =
  var p = t.inbound
  while p != nil:
    if p.key == k:
      return p
    p = p.next
  nil

proc findOut(t: SideTable, k: Key): ptr OutEntry =
  var p = t.outbound
  while p != nil:
    if p.key == k:
      return p
    p = p.next
  nil

# Protected inputs (G400) --------------------------------------------------------------

proc addProtected*(
    t: SideTable, instance: string, data: openArray[byte]
): Result[void, string] =
  ## [G400] Keeps a copy of `instance`'s protected realization input for the
  ## table's life. Called before any thread starts; a second for one instance
  ## is refused.
  let k = toKey(instance).valueOr:
    return err("the module instance id has 1 to 128 bytes")
  if data.len == 0:
    return err("the protected input is empty")
  var p = t.protected
  while p != nil:
    if p.key == k:
      return err("the instance already has a protected input")
    p = p.next
  let e = createShared(ProtEntry)
  e.key = k
  e.len = data.len
  e.data = cast[ptr UncheckedArray[byte]](allocShared(data.len))
  copyMem(e.data, unsafeAddr data[0], data.len)
  withLock t.lock:
    e.next = t.protected
    t.protected = e
  ok()

proc replaceProtected*(
    t: SideTable, instance: string, data: openArray[byte]
): Result[void, string] =
  ## [G965] Atomically replaces (or inserts) `instance`'s protected
  ## realization input bytes. Refuses while an inbound handoff is active for
  ## `instance` so a realization in flight never observes a freed buffer.
  let k = toKey(instance).valueOr:
    return err("the module instance id has 1 to 128 bytes")
  if data.len == 0:
    return err("the protected input is empty")
  let buf = cast[ptr UncheckedArray[byte]](allocShared(data.len))
  copyMem(buf, unsafeAddr data[0], data.len)
  let fresh = createShared(ProtEntry)
  var
    busy = false
    usedFresh = false
    old: ptr UncheckedArray[byte] = nil
    oldLen = 0
  withLock t.lock:
    if t.findIn(k) != nil:
      busy = true
    else:
      var p = t.protected
      while p != nil:
        if p.key == k:
          old = p.data
          oldLen = p.len
          p.data = buf
          p.len = data.len
          break
        p = p.next
      if p == nil:
        fresh.key = k
        fresh.data = buf
        fresh.len = data.len
        fresh.next = t.protected
        t.protected = fresh
        usedFresh = true
  if busy:
    zeroMem(buf, data.len)
    deallocShared(buf)
    freeShared(fresh)
    return err("the instance has an active inbound handoff")
  if not usedFresh:
    freeShared(fresh)
  if old != nil:
    if oldLen > 0:
      zeroMem(old, oldLen)
    deallocShared(old)
  ok()

proc protectedOf*(t: SideTable, instance: string): (ptr UncheckedArray[byte], int) =
  ## [G400] Where `instance`'s copy is and its length; (nil, 0): none.
  let k = toKey(instance).valueOr:
    return (nil, 0)
  withLock t.lock:
    var p = t.protected
    while p != nil:
      if p.key == k:
        return (p.data, p.len)
      p = p.next
  (nil, 0)

# Inbound ------------------------------------------------------------------------------

proc putInbound*(
    t: SideTable, instance: string, h: InboundHandoff
): Result[void, string] =
  ## The Runtime's handoff for the attempt it is about to send `realize` for.
  ## One per instance at a time: a second is refused.
  let k = toKey(instance).valueOr:
    return err("the module instance id has 1 to 128 bytes")
  let e = createShared(InEntry)
  e.key = k
  e.handoff = h
  var taken = false
  withLock t.lock:
    if t.findIn(k) != nil:
      taken = true
    else:
      e.next = t.inbound
      t.inbound = e
  if taken:
    freeShared(e)
    return err("the instance already has an inbound handoff")
  ok()

proc inbound*(t: SideTable, instance: string): Opt[InboundHandoff] =
  ## The Loader's read of the instance's handoff; none when the Runtime put
  ## none.
  let k = toKey(instance).valueOr:
    return Opt.none(InboundHandoff)
  withLock t.lock:
    let e = t.findIn(k)
    if e != nil:
      return Opt.some(e.handoff)
  Opt.none(InboundHandoff)

proc setFailedPhase*(
    t: SideTable, instance: string, phase: FailedPhase, cause = Opt.none(AbiFailure)
) =
  ## [G250] The Loader's note, before it returns an error, of where the error
  ## came from, and with `cause` what a failed `_MODULE_init` said [G796]: its
  ## message and reason cut to one log line's bound, its detail left out.
  ## Nothing happens when the entry is gone.
  let k = toKey(instance).valueOr:
    return
  var note = InitNote()
  if cause.isSome:
    let f = cause.get
    note = InitNote(
      present: true,
      code: f.code,
      message: toLogText(f.message.get("")),
      reason: toLogText(f.reason),
    )
  withLock t.lock:
    let e = t.findIn(k)
    if e != nil:
      e.phase = phase
      e.note = note

proc initFailure*(t: SideTable, instance: string): Opt[AbiFailure] =
  ## [G796] What the Loader noted of the instance's failed `_MODULE_init`, for
  ## the host's log; none when it noted nothing. `withdrawInbound` drops it.
  let k = toKey(instance).valueOr:
    return Opt.none(AbiFailure)
  var note = InitNote()
  withLock t.lock:
    let e = t.findIn(k)
    if e != nil:
      note = e.note
  if not note.present:
    return Opt.none(AbiFailure)
  Opt.some(
    AbiFailure(
      code: note.code,
      message:
        (if note.message.len > 0: Opt.some(note.message.text)
        else: Opt.none(string)),
      reason: note.reason.text,
    )
  )

proc withdrawInbound*(t: SideTable, instance: string): Opt[FailedPhase] =
  ## Removes the instance's handoff once the reply arrived; returns the phase
  ## the Loader wrote, none when there was no entry.
  let k = toKey(instance).valueOr:
    return Opt.none(FailedPhase)
  var gone: ptr InEntry
  withLock t.lock:
    var p = addr t.inbound
    while p[] != nil:
      if p[].key == k:
        gone = p[]
        p[] = gone.next
        break
      p = addr p[].next
  if gone == nil:
    return Opt.none(FailedPhase)
  result = Opt.some(gone.phase)
  freeShared(gone)

# Outbound -----------------------------------------------------------------------------

proc putOutbound*(
    t: SideTable, realization: string, h: OutboundHandoff
): Result[void, string] =
  ## The Loader's handoff for a realization that has become active. A
  ## realization id is never issued twice, so a second is refused.
  let k = toKey(realization).valueOr:
    return err("the realization id has 1 to 128 bytes")
  let e = createShared(OutEntry)
  e.key = k
  e.handoff = h
  var taken = false
  withLock t.lock:
    if t.findOut(k) != nil:
      taken = true
    else:
      e.next = t.outbound
      t.outbound = e
  if taken:
    freeShared(e)
    return err("the realization already has an outbound handoff")
  ok()

proc outbound*(t: SideTable, realization: string): Opt[OutboundHandoff] =
  let k = toKey(realization).valueOr:
    return Opt.none(OutboundHandoff)
  withLock t.lock:
    let e = t.findOut(k)
    if e != nil:
      return Opt.some(e.handoff)
  Opt.none(OutboundHandoff)

proc withdrawOutbound*(t: SideTable, realization: string) =
  ## The Loader's removal once `_MODULE_destroy` has returned.
  let k = toKey(realization).valueOr:
    return
  var gone: ptr OutEntry
  withLock t.lock:
    var p = addr t.outbound
    while p[] != nil:
      if p[].key == k:
        gone = p[]
        p[] = gone.next
        break
      p = addr p[].next
  if gone != nil:
    freeShared(gone)

proc counts*(t: SideTable): (int, int) =
  ## The inbound and outbound entries held, for tests.
  withLock t.lock:
    var p = t.inbound
    while p != nil:
      inc result[0]
      p = p.next
    var o = t.outbound
    while o != nil:
      inc result[1]
      o = o.next

# Journal (test hook) ------------------------------------------------------------------

when defined(lcnTestHooks):
  proc textKey(s: string): Key =
    ## `s`, cut at `MaxKeyBytes`.
    result.len = min(s.len, MaxKeyBytes)
    if result.len > 0:
      copyMem(addr result.bytes[0], unsafeAddr s[0], result.len)

  proc text(k: Key): string =
    result = newString(k.len)
    if k.len > 0:
      copyMem(addr result[0], unsafeAddr k.bytes[0], k.len)

  proc journal*(t: SideTable, e: JournalEntry) =
    ## Appends `e`; the Loader calls it for each request it serves.
    let slot = createShared(JournalSlot)
    slot.fields = [
      textKey(e.meth),
      textKey(e.instance),
      textKey(e.realization),
      textKey(e.module),
      textKey(e.strategy),
      textKey(e.source),
    ]
    withLock t.lock:
      if t.journalTail == nil:
        t.journal = slot
      else:
        t.journalTail.next = slot
      t.journalTail = slot

  proc journalOf*(t: SideTable): seq[JournalEntry] =
    ## Every entry so far, copied onto the calling thread's heap.
    withLock t.lock:
      var p = t.journal
      while p != nil:
        result.add(
          JournalEntry(
            meth: p.fields[0].text,
            instance: p.fields[1].text,
            realization: p.fields[2].text,
            module: p.fields[3].text,
            strategy: p.fields[4].text,
            source: p.fields[5].text,
          )
        )
        p = p.next
