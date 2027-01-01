## Which Runtime Control bindings of a test's own modules still exist. A module's binding
## is valid until its `_MODULE_destroy` returns (INTERFACE l.1597), and a test that keeps
## the pointer does not hear of it: a machine too slow to renew a decision of a few
## seconds is enough to end the module. Then a call through the pointer would read freed
## memory. `through` refuses it, and says why.
##
## A module calls `bindingMade` in its `_MODULE_init`, and `bindingGone` at the end of
## its `_MODULE_destroy` and of an initialization that fails. Each module must whose
## binding goes `through`: a later binding can lie where an earlier one was. Bindings
## whose storage is the test's own, as one from `connect_remote`, pass.
##
## A route handle that the test uses for its module is the module's to release, before
## its `_MODULE_destroy` returns (INTERFACE l.3951): `keepFor` gives it to the module's
## end, and `releaseKept` releases it earlier.

{.push raises: [].}

import std/[locks, os]
import logos_sdk_common/abi/types

const MaxKept = 4

type
  BindingGone* = object of CatchableError ## its module has been destroyed

  Entry = object
    rc: pointer
    calls: int ## inside `through`
    gone: bool
    kept: array[MaxKept, LogosRouteHandle] ## without a vtable: none

var
  lock: Lock
  entries {.guard: lock.}: array[64, Entry]
  next {.guard: lock.}: int ## the entry made longest ago

initLock(lock)

proc bindingMade*(rc: ptr LogosRuntimeControlBinding) {.gcsafe.} =
  withLock lock:
    # Its storage may be that of an earlier one.
    for e in entries.mitems:
      if e.rc == rc:
        e = Entry(rc: rc)
        return
    # The one made longest ago, rather of a destroyed module: not every module is.
    for live in [false, true]:
      for _ in 0 ..< entries.len:
        let i = next
        next = (next + 1) mod entries.len
        let free = entries[i].rc == nil or entries[i].gone or live
        if free and entries[i].calls == 0:
          entries[i] = Entry(rc: rc)
          return

proc takeKept(rc: ptr LogosRuntimeControlBinding, at: int): LogosRouteHandle =
  withLock lock:
    for e in entries.mitems:
      if e.rc == rc:
        result = e.kept[at]
        e.kept[at] = LogosRouteHandle()
        return

proc insideNow(rc: ptr LogosRuntimeControlBinding): int =
  withLock lock:
    for e in entries.mitems:
      if e.rc == rc:
        e.gone = true
        return e.calls

proc bindingGone*(rc: ptr LogosRuntimeControlBinding, waitMs = high(int)) {.gcsafe.} =
  ## No call begins from now on. Waits for those that are inside, `waitMs` at most: the
  ## Runtime ends a call that hangs at a remote target only after the module's end, and
  ## keeps until then what the call needs. Then the module's route handles are released.
  var waited = 0
  while rc.insideNow > 0 and waited < waitMs:
    sleep(1)
    inc waited
  for at in 0 ..< MaxKept:
    var h = rc.takeKept(at)
    if h.vtable != nil:
      h.vtable.release(addr h)

proc stillHeld*(rc: ptr LogosRuntimeControlBinding) {.gcsafe.} =
  ## The module of `rc` is destroyed, and the Runtime keeps the binding, as a test that
  ## holds back the Loader's answer knows: calls pass again.
  withLock lock:
    for e in entries.mitems:
      if e.rc == rc:
        e.gone = false
        return

proc refuse() {.noreturn, raises: [BindingGone].} =
  raise newException(
    BindingGone, "the module that this Runtime Control binding was for is destroyed"
  )

proc keepFor*(
    rc: ptr LogosRuntimeControlBinding, handle: LogosRouteHandle
) {.gcsafe, raises: [BindingGone].} =
  ## `rc`'s module releases `handle` at its end, if nobody has before.
  withLock lock:
    for e in entries.mitems:
      if e.rc == rc:
        if e.gone:
          refuse()
        for k in e.kept.mitems:
          if k.vtable == nil:
            k = handle
            return
  raiseAssert "no module, or no room, to keep the route handle for"

proc releaseKept*(handle: var LogosRouteHandle) {.gcsafe.} =
  ## Releases a handle of `keepFor`, unless its module has.
  var mine = false
  withLock lock:
    for e in entries.mitems:
      for k in e.kept.mitems:
        if k.vtable != nil and k.state == handle.state:
          k = LogosRouteHandle()
          mine = true
  if mine:
    handle.vtable.release(addr handle)
  handle = LogosRouteHandle()

proc enter*(rc: ptr LogosRuntimeControlBinding) {.gcsafe, raises: [BindingGone].} =
  withLock lock:
    for e in entries.mitems:
      if e.rc == rc:
        if not e.gone:
          inc e.calls
          return
        refuse()

proc leave*(rc: ptr LogosRuntimeControlBinding) {.gcsafe.} =
  withLock lock:
    for e in entries.mitems:
      if e.rc == rc and e.calls > 0:
        dec e.calls
        return

{.pop.}

template through*(rc: ptr LogosRuntimeControlBinding, body: untyped) =
  ## A call over `rc`, up to the release of its response.
  enter(rc)
  try:
    body
  finally:
    leave(rc)
