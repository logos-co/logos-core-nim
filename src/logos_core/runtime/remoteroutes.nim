## Remote routes on the target side (Tier 5 step 5-7a-3; DECISIONS G414,
## G417; 5-7a plan §3.10-§3.12) [IMPL]: the pieces of a `remote-transport`
## route that are data, for the engine, which owns the state.
##
## - **The route** (RUNTIME l.2755-2766, l.2879-2904): made for a forwarded
##   consumer only, to a provider with an enabled export through an enabled
##   listener; its descriptor names this Runtime, the provider, the listener
##   address (with its `profile`) and a one-time ticket (`remoteDescriptor`).
##   It always has an `expires_at`: the authority's validity end, else
##   `RemoteRouteValidityMs` from the decision [IMPL].
## - **The ticket** (TRANSPORT §8.1.1, §8.4): 32 random bytes in the engine's
##   ticket store, at most 60 s, kept as its BLAKE3 digest with the route's
##   fields, the listener (`listenerEndpoint`) and the source Runtime that
##   must present it (`remoteBindingOf`). The listener process relays the
##   Hello; the engine redeems it once (`hello.acceptRemoteHello`) and binds
##   the session to the connection's `tls-exporter` value.
## - **The local leg** (LDR §5.4; plan §3.11): on admission the engine mints a
##   local ticket for the provider's served endpoint, bound like the remote
##   one (its decision, access and expiry kept) and to the remote session
##   (`legBindingOf`). The listener process presents it there and relays the
##   payload; the endpoint asks the Runtime to judge the leg as it judges any
##   local session, so access, expiry and revocation keep one enforcement
##   point.
## - **A remote session** (`RemoteSession`) lives from the redemption until
##   its connection or its leg ends; its route's end, its own expiry, or a
##   listener or export disable ends it. Its channel binding is never logged
##   or stored.

{.push raises: [].}

import results
import logos_sdk_common/contracts/rc_types
import ../transport/[hello, ticket]
import ./[rcaddress, routes, sessionauth]
from ./remoterecords import isQuic, tlsTcp

export rcaddress.profileOf

const
  RemoteRouteValidityMs* = 3_600_000'u64
    ## [IMPL; G414; plan §3.10] A remote route's `expires_at` when its
    ## decision has no validity end of its own: one hour after the decision.
    ## `renew_route` gives a fresh one. Core's fixed default, with no knob
    ## (planning, 2026-11-26). The authority's validity end always wins and is
    ## never shortened (RUNTIME l.2894); a Capability Authority route allow
    ## always has one (l.3068), so this is a backstop.
  ChannelBindingBytes* = 32 ## [SPEC TRANSPORT l.1265-1267] RFC 9266 `tls-exporter`

type RemoteSession* = ref object
  ## [G414] One remote provider session, from its ticket's redemption.
  token*: string ## the engine's name for it ("rs-N"), never reused
  route*: string
  key*: seq[byte] ## its listener, as the address's bytes
  binding*: RouteBinding
    ## the redeemed ticket's: its decision, access and expiry stay the
    ## session's after a renewal (RUNTIME l.3337-3340)
  channel*: seq[byte]
    ## [SPEC TRANSPORT l.1270-1272] the connection's `tls-exporter` value, to
    ## which the redemption bound the session; in memory only
  leg*: Opt[uint64] ## the local leg's session (`ConnId`) once admitted
  certDeadlineMs*: Opt[uint64]
    ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.16] earliest peer/own TLS cert `notAfter`
    ## in whole Unix milliseconds, bounding session renewal expiry
  expiresAtWallMs*: Opt[uint64]
    ## [SPEC RUNTIME §9.3.16] effective wall-clock expiry in whole Unix ms
  ended*: bool

func listenerEndpoint*(key: openArray[byte]): string =
  ## The endpoint a remote ticket is bound to: the listener at `key`.
  const hex = "0123456789abcdef"
  result = "listener:"
  for b in key:
    result.add(hex[int(b shr 4)])
    result.add(hex[int(b and 15)])

func withProfile*(
    a: LogosNSRuntimeRemoteListenerAddress
): LogosNSRuntimeRemoteListenerAddress =
  ## [SPEC RUNTIME l.2886-2887] `profile` is required in `513c8faa`; preserve it
  ## if non-empty, otherwise fill the Mutual profile for its transport.
  result = a
  if a.isQuic:
    if result.arm_logos_NS_runtime_Quic_runtime_address.profile.len == 0:
      result.arm_logos_NS_runtime_Quic_runtime_address.profile = RemoteQuic
  else:
    if result.arm_logos_NS_runtime_Tls_tcp_runtime_address.profile.len == 0:
      result.arm_logos_NS_runtime_Tls_tcp_runtime_address.profile = RemoteTlsTcp

func remoteBindingOf*(r: Route, key: openArray[byte], source: string): RouteBinding =
  ## [SPEC TRANSPORT l.1032-1034; RUNTIME l.2902-2904] What a remote ticket
  ## for `r` binds: the route's fields, the listener at `key`, and the source
  ## Runtime `source` that must present it (the route consumer's).
  result = bindingOf(r, listenerEndpoint(key), r.selected.module)
  result.sourceRuntime = Opt.some(source)

func remoteOpenBindingOf*(
    r: Route, key: openArray[byte], openAdmissionToken: string
): RouteBinding =
  ## [SPEC TRANSPORT §8.4.3.4; RUNTIME §9.3.9] What an Open Admission remote
  ## ticket binds: the route's fields, the invocation listener at `key`, no
  ## source Runtime (client is unauthenticated), and the live Open Admission
  ## Control association token.
  result = bindingOf(r, listenerEndpoint(key), r.selected.module)
  result.sourceRuntime = Opt.none(string)
  result.openAdmissionToken = openAdmissionToken

func legBindingOf*(b: RouteBinding, endpoint, module, session: string): RouteBinding =
  ## [LDR §5.4; G414] The local leg's ticket of remote session `session`,
  ## redeemed under `b`: the same route, decision, access and expiry, at the
  ## provider's served endpoint, with no source Runtime (a local endpoint has
  ## none).
  result = b
  result.endpoint = endpoint
  result.provider = module
  result.sourceRuntime = Opt.none(string)
  result.leg = session

func remoteDescriptor*(
    address: LogosNSRuntimeRemoteListenerAddress,
    runtimeId, provider: string,
    t: RouteTicket,
): LogosNSRuntimeControlInvocationDescriptor =
  ## [SPEC RUNTIME l.2879-2890] The `remote-transport` descriptor: the Runtime
  ## the caller must authenticate, the provider, the listener with its
  ## profile, and the ticket.
  LogosNSRuntimeControlInvocationDescriptor(
    kind: LogosNSRuntimeControlInvocationDescriptorKind.Case1,
    arm_1: LogosNSRuntimeControlInvocationDescriptorAR1Map(
      endpoint: withProfile(address), provider: provider, runtime: runtimeId, ticket: @t
    ),
  )

func liveRemote*(
    rec: LogosNSRuntimeControlRouteRecord,
    address: LogosNSRuntimeRemoteListenerAddress,
    runtimeId: string,
    t: RouteTicket,
): LogosNSRuntimeControlRouteRecord =
  ## The record of a live answer for a remote route: `rec` with its
  ## `invocation`.
  result = rec
  result.invocation =
    Opt.some(remoteDescriptor(address, runtimeId, rec.target_provider.provider, t))

{.pop.}
