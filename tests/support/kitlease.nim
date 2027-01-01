## The Nim kit's route lease (logos-sdk-common docs/ROUTE-LEASE.md R11) over a
## `connect_remote` binding of a Runtime in this process, with one subscription to
## the meter's event. It keeps what its callbacks heard, in order.

import std/[atomics, locks]
import results
import logos_sdk_common/abi/types
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/iface/outcome
import logos_sdk/codegen/kitrt
import logos_sdk/kit/[lease, remote, remotereg, routes]
import logos_sdk/testing/generated/meter_module_calls

type
  LeaseRefused* = object of CatchableError ## `newKitLease` could not open it.

  Told = enum
    toReplaced
    toSubEnd
    toEnd

  Shared = object
    lock: Lock
    events: Atomic[int]
    told: array[64, tuple[what: Told, code: ErrorCode]]
    tolds: int

  KitLease* = ref object
    registry: pointer
    remote: RemoteBinding
    set: RouteSet
    lease: RouteLease
    s: ptr Shared

proc tell(user: pointer, what: Told, code: ErrorCode) =
  let s = cast[ptr Shared](user)
  acquire(s.lock)
  if s.tolds < s.told.len:
    s.told[s.tolds] = (what, code)
    inc s.tolds
  release(s.lock)

proc onEvent(ev: MeterChangedEvent, user: pointer) {.nimcall, gcsafe, raises: [].} =
  discard cast[ptr Shared](user).events.fetchAdd(1)

proc onSubEnd(
    sub: LeaseSubscription, reason: ErrorCode, user: pointer
) {.nimcall, gcsafe, raises: [].} =
  user.tell(toSubEnd, reason)

proc onEnd(code: ErrorCode, user: pointer) {.nimcall, gcsafe, raises: [].} =
  user.tell(toEnd, code)

proc onReplaced(
    old, new: RouteHandle, reopened: bool, user: pointer
) {.nimcall, gcsafe, raises: [].} =
  user.tell(toReplaced, ecOk)

proc forget(l: KitLease) =
  endRegistry(l.registry)
  deinitLock(l.s.lock)
  freeShared(l.s)

proc close*(l: KitLease) =
  ## As a module's stop: the binding's release, which ends all over it.
  doAssert l.remote.release().isOk
  doAssert l.set.close().isOk
  l.forget()

proc newKitLease*(
    rc: ptr LogosRuntimeControlBinding,
    endpoint: seq[byte],
    rcRoot, root: ContractRoot,
    schema: seq[byte],
    provider: LogosNSRuntimeModuleProviderAddress,
): KitLease =
  ## The lease, subscribed: its route is open. Raises `LeaseRefused`, with nothing left
  ## of it, if the Runtime refuses the binding or the route.
  result = KitLease(registry: newRegistry(), s: createShared(Shared))
  initLock(result.s.lock)
  var input = LogosModuleInitInput(runtimeControl: rc)
  let services = moduleServices(addr input).withRemotes(result.registry)
  let remote = connectRemote(services, endpoint, rcRoot)
  if remote.isErr:
    result.forget()
    raise newException(LeaseRefused, "the remote binding: " & $remote.error)
  result.remote = remote.get
  result.set = newRouteSet(result.remote).expect("a route set")
  result.lease = newLease(
      result.set,
      root,
      schema,
      provider = Opt.some(provider),
      onReplaced = onReplaced,
      onEnd = onEnd,
      user = result.s,
    )
    .expect("a lease")
  let subscribed =
    result.lease.subscribe(MeterChangedEvent, onEvent, onSubEnd, user = result.s)
  if subscribed.isErr:
    result.close()
    raise newException(LeaseRefused, "the subscription: " & $subscribed.error)

proc read*(l: KitLease, channel: uint32): ErrorCode =
  let r = l.lease.invoke(MeterReadRequest(channel: channel))
  if r.isOk: ecOk else: r.error.code

proc look*(l: KitLease): ErrorCode =
  ## What a consumer that only listens calls from time to time.
  let r = l.lease.renewIfDue()
  if r.isOk: ecOk else: r.error.code

proc renew*(l: KitLease): ErrorCode =
  let r = l.lease.renewNow()
  if r.isOk: ecOk else: r.error.code

proc route*(l: KitLease): string =
  l.lease.routeId

proc events*(l: KitLease): int =
  l.s.events.load

proc told*(l: KitLease): seq[string] =
  ## What the lease's own callbacks heard, in order.
  acquire(l.s.lock)
  for t in l.s.told.toOpenArray(0, l.s.tolds - 1):
    result.add(
      case t.what
      of toReplaced:
        "another handle"
      of toSubEnd:
        "the subscription ended with " & $t.code
      of toEnd:
        "the lease ended with " & $t.code
    )
  release(l.s.lock)
