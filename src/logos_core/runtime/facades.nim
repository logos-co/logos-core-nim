## Remote-module facade provider records and NL-07 state model
## (Tier 5 step 5-7b; DECISIONS G355, B4, B6; RUNTIME §8 l.1450, §9.3.10,
## §9.3.14, §9.3.17-§9.3.19).
##
## A facade is a provider record (routing state), never a local module
## instance, never realized by Module Loader, and never persisted as local
## execution intent (RUN-0286, RUN-0628, RUN-0992, RUN-1050).
##
## Runtime thread only; pure data and state projection, no I/O.

{.push raises: [].}

import results
import logos_sdk_common/contracts/rc_types
import logos_sdk_common/hash/hashinput
import ./[plumbing, remoteroutes, routes]
from ./remoterecords import isQuic, tlsTcp

export rc_types, plumbing

type
  FacadeFailure* = enum
    ## [SPEC RUNTIME §9.3.19 l.3602-3616; G355 / NL-07; TXT-0205; RUN-0607,
    ## RUN-0608] Exact module-level failure classifications for a remote-module
    ## facade provider.
    ffRemoteStateUnknown = "remote-state-unknown"
    ffFacadeFailed = "facade-failed"
    ffRemoteUnreachable = "remote-unreachable"
    ffRemoteNotReady = "remote-not-ready"
    ffRemoteStopped = "remote-stopped"
    ffRemoteFailed = "remote-failed"
    ffContractMismatch = "contract-mismatch"
    ffAuthorityDenied = "authority-denied"

  ReflectedState* = object
    ## [SPEC RUNTIME §9.3.14, §9.3.19; RUN-1054, RUN-1058, RUN-1059, RUN-1061,
    ## RUN-1062, RUN-1174, RUN-1175, RUN-1190] Last accepted consumer-attributed
    ## reflection of the remote target.
    valid*: bool
    ready*: bool
    failure*: Opt[FacadeFailure]
    reason*: Opt[string]
    refreshedAtNs*: int64
    observedNs*: int64 ## `FacadeRefreshCommit.observedNs`
    remoteProvider*: Opt[string]
    learnedBy*: string ## the consumer whose refresh learned `remoteProvider`
    surface*: seq[byte]
    surfaceContracts*: seq[Digest]

  Facade* = ref object
    ## [B4; RUN-0286, RUN-0603, RUN-0604, RUN-0935, RUN-1045..1050] One
    ## configured remote-module facade provider record, kept completely
    ## separate from `State.instances` and `store.nim`.
    providerId*: string
    module*: string
    primaryContract*: Digest
    implements*: seq[Digest]
    extends*: seq[Digest]
    target*: RemoteFacadeTarget
    localStarted*: bool
    procFailed*: bool
    procFailReason*: Opt[string]
    procRun*: uint64
    configGen*: uint64
    stops*: uint64 ## the accepted `stop_module` requests
    stoppedAt*: uint64 ## [G1520] the place by arrival of the latest of them
    reflected*: ReflectedState
    seenState*: ModuleState
    seenFailure*: Opt[FacadeFailure]

func newFacade*(cfg: RemoteFacadeConfig): Facade =
  ## Initializes a facade provider record from protected configuration.
  ## A configured `started` facade starts in `localStarted = true` once its
  ## target process has been activated; before activation it is `msUnloaded`.
  Facade(
    providerId: cfg.provider,
    module: cfg.module,
    primaryContract: cfg.primaryContract,
    implements: cfg.implements,
    extends: cfg.extends,
    target: cfg.target,
    localStarted: false,
    configGen: 1,
    seenState: msUnloaded,
  )

func facadeExpects*(f: Facade, root: Digest): bool =
  ## Whether `f` declares `root` as its primary, implemented, or extended
  ## contract commitment.
  if f.primaryContract == root:
    return true
  for d in f.implements:
    if d == root:
      return true
  for d in f.extends:
    if d == root:
      return true
  false

func facadeAllContracts*(f: Facade): seq[Digest] =
  result.add(f.primaryContract)
  for d in f.implements:
    result.add(d)
  for d in f.extends:
    result.add(d)

func toRuntimeAddress*(
    a: LogosNSRuntimeRemoteListenerAddress
): LogosNSRuntimeControlRuntimeAddress =
  let w = withProfile(a)
  if w.isQuic:
    LogosNSRuntimeControlRuntimeAddress(
      kind:
        LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_Quic_runtime_address,
      arm_logos_NS_runtime_Quic_runtime_address:
        w.arm_logos_NS_runtime_Quic_runtime_address,
    )
  else:
    LogosNSRuntimeControlRuntimeAddress(
      kind:
        LogosNSRuntimeControlRuntimeAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
      arm_logos_NS_runtime_Tls_tcp_runtime_address: w.tlsTcp,
    )

func facadeRemoteProvider*(f: Facade): Opt[string] =
  ## [RUN-0529, RUN-1175] The concrete remote provider id when known from
  ## configuration, or else from a reflection.
  if f.target.provider.isSome: f.target.provider else: f.reflected.remoteProvider

func forgetProvider*(f: Facade) =
  ## [RUN-1175; G697] The target no longer lists the provider learned from it;
  ## its surface goes too.
  f.reflected.remoteProvider = Opt.none(string)
  f.reflected.learnedBy = ""
  f.reflected.surface.setLen(0)
  f.reflected.surfaceContracts.setLen(0)

func facadeRemoteTarget*(f: Facade): LogosNSRuntimeControlRemoteProviderTarget =
  ## [RUN-0529, RUN-0530, RUN-0604, RUN-1175] The `remote` field of a facade's
  ## `module_record` and `route_continuation`.
  LogosNSRuntimeControlRemoteProviderTarget(
    runtime: LogosNSRuntimeControlRuntimeEndpoint(
      runtime_instance_id: Opt.some(f.target.runtimeInstanceId),
      address: toRuntimeAddress(f.target.address),
    ),
    provider: facadeRemoteProvider(f),
    module: f.target.module,
  )

func facadeProviderAddress*(
    f: Facade, localRuntimeId: string
): LogosNSRuntimeModuleProviderAddress =
  ## [RUN-0603, RUN-0992] The facade's exact local `provider` address with
  ## `runtime_instance_id`.
  LogosNSRuntimeModuleProviderAddress(
    runtime_instance_id: Opt.some(localRuntimeId), provider: f.providerId
  )

func facadeState*(
    f: Facade, nowNs: int64, freshnessMs: uint32
): tuple[state: ModuleState, failure: Opt[FacadeFailure], reason: Opt[string]] =
  ## [SPEC RUNTIME §9.3.14, §9.3.19; G355 / NL-07; TXT-0205, TXT-0206;
  ## RUN-0605, RUN-0607, RUN-0608, RUN-0611, RUN-1048, RUN-1054, RUN-1058,
  ## RUN-1059, RUN-1061, RUN-1062, RUN-1174, RUN-1176, RUN-1190]
  ##
  ## Exact NL-07 mapping:
  ## - Not started locally (`not f.localStarted`): `msUnloaded`, `failure = none`.
  ## - Local facade process failed: `msError`, `facade-failed`.
  ## - Started without fresh reflected evidence (or older than `freshnessMs`):
  ##   `msError`, `remote-state-unknown`.
  ## - Fresh reflected evidence confirms target ready + contract match:
  ##   `msReady`, `failure = none`.
  ## - Fresh reflected evidence classifies target not-ready / stopped / unloaded
  ##   (`remote-not-ready`, `remote-stopped`): `msLoaded`.
  ## - Every other classified cause (`remote-state-unknown`, `facade-failed`,
  ##   `remote-unreachable`, `remote-failed`, `contract-mismatch`,
  ##   `authority-denied`): `msError`.
  if not f.localStarted:
    return (msUnloaded, Opt.none(FacadeFailure), Opt.none(string))
  if f.procFailed:
    return (msError, Opt.some(ffFacadeFailed), f.procFailReason)
  if not f.reflected.valid:
    return (
      msError,
      Opt.some(ffRemoteStateUnknown),
      Opt.some("remote state has not been established"),
    )
  let ttlNs = int64(freshnessMs) * 1_000_000'i64
  if nowNs - f.reflected.refreshedAtNs > ttlNs:
    return (
      msError,
      Opt.some(ffRemoteStateUnknown),
      Opt.some("reflected remote state exceeded freshness policy"),
    )
  if f.reflected.ready:
    return (msReady, Opt.none(FacadeFailure), Opt.none(string))
  let code = f.reflected.failure.get(ffRemoteStateUnknown)
  case code
  of ffRemoteNotReady, ffRemoteStopped:
    (msLoaded, Opt.some(code), f.reflected.reason)
  of ffRemoteStateUnknown, ffFacadeFailed, ffRemoteUnreachable, ffRemoteFailed,
      ffContractMismatch, ffAuthorityDenied:
    (msError, Opt.some(code), f.reflected.reason)

func toRouteFailureCode*(f: FacadeFailure): RouteFailureCode =
  case f
  of ffFacadeFailed: rfFacadeFailed
  of ffRemoteUnreachable: rfRemoteUnreachable
  of ffRemoteNotReady: rfRemoteNotReady
  of ffRemoteStopped: rfRemoteStopped
  of ffRemoteFailed: rfRemoteFailed
  of ffContractMismatch: rfContractMismatch
  of ffAuthorityDenied: rfAuthorityDenied
  of ffRemoteStateUnknown: rfProviderUnavailable

func rcStateOf*(s: ModuleState): LogosNSRuntimeControlState =
  LogosNSRuntimeControlState(
    kind:
      case s
      of msUnloaded: LogosNSRuntimeControlStateKind.Unloaded
      of msLoaded: LogosNSRuntimeControlStateKind.Loaded
      of msReady: LogosNSRuntimeControlStateKind.Ready
      of msStopping: LogosNSRuntimeControlStateKind.Stopping
      of msError: LogosNSRuntimeControlStateKind.Error
  )

func commitmentOf(d: Digest): SchemaCommitment =
  SchemaCommitment(schema_root: @d)

func facadeModuleRecord*(
    f: Facade, localRuntimeId: string, nowNs: int64, freshnessMs: uint32
): LogosNSRuntimeControlModuleRecord =
  ## [SPEC RUNTIME §9.3.14, §9.3.17; RUN-0286, RUN-0603, RUN-0604, RUN-0628,
  ## RUN-0992, RUN-1175] Omits `instance`, `execution`, and `state_assignment`;
  ## sets exact local `provider`, `mode = remote-transport`, `remote`,
  ## contracts, `state`, `failure`, and `reason`.
  let (st, fail, rsn) = facadeState(f, nowNs, freshnessMs)
  var r = LogosNSRuntimeControlModuleRecord(
    module: f.module,
    provider: Opt.some(facadeProviderAddress(f, localRuntimeId)),
    mode:
      LogosNSRuntimeControlMode(kind: LogosNSRuntimeControlModeKind.Remote_transport),
    remote: Opt.some(facadeRemoteTarget(f)),
    primary_contract: Opt.some(commitmentOf(f.primaryContract)),
    state: rcStateOf(st),
  )
  if f.implements.len > 0:
    var xs: seq[SchemaCommitment]
    for d in f.implements:
      xs.add(commitmentOf(d))
    r.implements = Opt.some(xs)
  if f.extends.len > 0:
    var xs: seq[SchemaCommitment]
    for d in f.extends:
      xs.add(commitmentOf(d))
    r.extends = Opt.some(xs)
  if fail.isSome:
    r.failure = Opt.some($fail.get)
    r.reason = rsn
  r

func facadeReadinessResponse*(
    f: Facade, localRuntimeId: string, nowNs: int64, freshnessMs: uint32
): LogosNSRuntimeControlGetReadinessResponse =
  ## [SPEC RUNTIME §9.3.17, §9.3.19; RUN-0628, RUN-0992, RUN-1190]
  ## Omits `instance` and `execution`; sets exact local `provider`, `state`,
  ## `failure`, and `reason`.
  let (st, fail, rsn) = facadeState(f, nowNs, freshnessMs)
  var r = LogosNSRuntimeControlGetReadinessResponse(
    module: f.module,
    provider: Opt.some(facadeProviderAddress(f, localRuntimeId)),
    state: rcStateOf(st),
  )
  if fail.isSome:
    r.failure = Opt.some($fail.get)
    r.reason = rsn
  r

func facadeStateChangedEvent*(
    f: Facade,
    localRuntimeId: string,
    oldState, newState: ModuleState,
    failure: Opt[FacadeFailure],
    reason: Opt[string],
): LogosNSRuntimeControlModuleStateChangedEvent =
  ## [SPEC RUNTIME §9.3.19; RUN-0992] Facade `module_state_changed_event`:
  ## carries exact local `provider`, omits `instance`.
  var ev = LogosNSRuntimeControlModuleStateChangedEvent(
    module: f.module,
    provider: Opt.some(facadeProviderAddress(f, localRuntimeId)),
    old_state: rcStateOf(oldState),
    new_state: rcStateOf(newState),
  )
  if failure.isSome:
    ev.failure = Opt.some($failure.get)
    ev.reason = reason
  ev

func facadeContinuation*(
    f: Facade, localRuntimeId: string
): Opt[LogosNSRuntimeControlRouteContinuation] =
  ## [SPEC RUNTIME §9.3.13; RUN-0560, RUN-0561] Continuation for a forwarded
  ## consumer when the target Runtime id and target provider id are known.
  let rp = facadeRemoteProvider(f)
  if rp.isNone:
    return Opt.none(LogosNSRuntimeControlRouteContinuation)
  Opt.some(
    LogosNSRuntimeControlRouteContinuation(
      provider: facadeProviderAddress(f, localRuntimeId),
      target: LogosNSRuntimeControlRemoteProviderTarget(
        runtime: LogosNSRuntimeControlRuntimeEndpoint(
          runtime_instance_id: Opt.some(f.target.runtimeInstanceId),
          address: toRuntimeAddress(f.target.address),
        ),
        provider: rp,
        module: f.target.module,
      ),
    )
  )

{.pop.}
