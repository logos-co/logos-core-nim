## RUNTIME §13: the Host Embedding API. `liblogos_runtime` exports these six
## procs under their C names; a Nim host can call them directly.
##
## The handle (`HostRuntime`) lives on the shared heap and holds plain values
## only: the configuration bytes and the registered symbol tables as copies, a
## lock and condition, the call-order flags, the stored shutdown result and,
## once started, the engine. Everything decoded from them is decoded again on
## the thread that needs it, so no thread frees memory another thread's heap
## made (refc).
##
## Results [SPEC RUNTIME §13.4]. A message and detail live in this thread's
## storage until its next call into this API (RUN-0764), never in the handle,
## so a result of `logos_runtime_destroy` stays readable. `LOGOS_OK` carries
## none. [IMPL] A thread's storage ends when the thread does (reading R4).
##
## Validation order in every function [IMPL, the G171 class]: null pointers,
## then the structure's version and size, then call order, then content.
##
## [IMPL] Readings of §13.4 (DECISIONS I81):
## - R1: a `request_shutdown` that overlaps `start` (which l.3949 forbids) is
##   still accepted, and `start` returns CANCELLED.
## - R2: a `start` that fails before the engine exists is still the one
##   attempt: registration is closed, and `destroy` needs a request first.
## - R3: `wait_for_shutdown` from a Runtime-owned thread or from inside module
##   code is NOT_READY.

{.push raises: [].}

import std/[atomics, locks, os, sequtils, sets, strutils]
when defined(posix):
  import std/posix
else:
  from ../transport/io/sock import EEXIST, winMkdirProtected
import results
import logos_sdk_common/abi/[host, types]
import logos_sdk_common/iface/outcome
import
  ./[
    bindings, callside, engine, evidence, host_config, invoke, native, plumbing,
    remoterc, remotepersist, remotesrc, remotesup, routing,
  ]
from ../directstatic import InProcessRemote
when InProcessRemote:
  import std/tables
  import logos_sdk_common/base/wipe
  from ../transport/tls/mldsa65 import MlDsa65Key, fromPkcs8, spkiDer, free
  from ../transport/tls/signing import TlsRole, SignResult, unavailable
  from ../transport/tls/signsvc import
    ProcessSigning, SignCount, newProcessSigning, signWith, monoNs
  from ../transport/tls/x509 import readCertificate
from ../remote/carrier import LcnRchMessage, LcnRchMessageKind, decode, snapshotOf
from ../transport/tls/trust import RecordStatus, isRuntimeId, rsActive, runtimes, record
from ./remoterecords import addressKey, addressText, isQuic, tlsTcp
from ../transport/tls/params import defaultTlsConfig, TlsTcpProfile, TlsOpenTcpProfile
from ../crypto/cose import MaxCoseKidBytes
from ../authority/facts import SharedFacts, newSharedFacts, freeSharedFacts
from ../authority/provider import
  Address, AuthorityNotes, AuthorityWiring, CaCode, CaError, CommitmentRequirements,
  Grant, Scope, caError, caStaticRegistration, issueProtectedFor, policyRevisionFor,
  replacePolicyFor, revokeProtectedFor, unwireAuthority, updateEnrolledFor,
  wireAuthority
from ../package/trustdoc import LcnPackageTrust, acceptedSigning, decodeTrust, encode
from ./authscopes import AuthorityModule
from ../orchestration import
  OrchestratorBinding, OrchestratorSettings, encodeSettings, orchestratorStaticSymbols,
  setOrchestratorDiagnosticsIfNone, standardErrorDiagnostics, updateOrchestratorSettings
import logos_sdk_common/base/testhooks

export
  host, outcome.ErrorCode, plumbing.EngineError, plumbing.TerminationHook,
  plumbing.RetireHook, plumbing.HostGroupEventKind, plumbing.HostGroupEventHook,
  plumbing.HostGroupMemberStatus, plumbing.HostGroupLiveStatus,
  plumbing.InstanceHandoffInfo, CallRecordSink, Diagnostic, PackagePin,
  RetainedPackageSelection, HostGroupDef, HostGroupMember
export
  remotesup.RemoteHooks, RemoteSign, RemoteNote, remoteLockDir, lockFileName,
  plumbing.RemotePersist, plumbing.ExposureField, plumbing.RemoteFacadeConfig,
  plumbing.RemoteFacadeTarget, plumbing.ModuleDeclaration, routing.RoutingRule,
  routing.RouteMode, LcnPackageTrust, OrchestratorSettings
export Address, CaCode, CaError, CommitmentRequirements, Grant, Scope

testHooksMarker("host")

const
  MaxConfigurationBytes* = 64 * 1024 * 1024
    ## [IMPL] the largest configuration `create` reads
  MaxSymbols* = 65_536 ## [IMPL] the most entries one binding table may have
  CancelledStart = "shutdown was requested before bootstrap completed"

when defined(lcnTestHooks):
  type PolicyHook* = proc(): AuthzPolicy {.nimcall, gcsafe, raises: [].}
    ## A test hook (D27 revised; I89): the authority policy `start` gives the
    ## engine in place of the configured one. Neither the C API nor the
    ## configuration can reach it (SECURITY l.533).

  type BeforeStoreLockHook* = proc(storeDir: string) {.nimcall, gcsafe, raises: [].}
    ## [G1002] A test hook: runs in `start` after the remote state's first
    ## plan and before the engine takes the store lock, as another writer of
    ## the store could.

  type StartGap* = enum
    ## [G799] Where in `start` a `StartGapHook` runs.
    sgOpen ## the engine is open, the inbound and source sides are not made yet
    sgAttached ## the engine has the source side; no listener, no module yet

  type StartGapHook* =
    proc(rt: ptr LogosRuntimeHandle, at: StartGap) {.nimcall, gcsafe, raises: [].}
    ## [G799] A test hook: runs in `start` at each `StartGap`, as another thread could.

type
  SymbolCopy = object
    name: cstring
    address: pointer

  BindingCopy = object
    id: cstring
    symbols: ptr UncheckedArray[SymbolCopy]
    count: int
    next: ptr BindingCopy

  EvidenceKeyBox = object
    ## [SPEC CA l.1316-1320; CAP-0230] The call-evidence key, read at
    ## `create`; overwritten at `destroy`.
    key: SecretKey
    kid: array[MaxCoseKidBytes, byte]
    kidLen: int

  InProcCredBox = object
    ## [G125 (b); CAP-0230, CAP-0401] The in-process remote transport's credential,
    ## loaded and validated at `create`; key freed/wiped at `destroy`. There is none
    ## where the configuration gives none (G1540).
    when InProcessRemote:
      key: MlDsa65Key
      certificate: seq[byte]

  InProcSignBox = object
    ## [G125 (b) A-C5] Per-process signing rate-limit table owned by the
    ## in-process remote supervisor's `signThread` and cleared on `signEnd`.
    when InProcessRemote:
      key: MlDsa65Key ## borrowed from `HostRuntime.inProcCred`; nil: none (G1540)
      limits: Table[uint64, ProcessSigning]
      count: SignCount

  HostRuntime = object
    lock: Lock
    cond: Cond
    config: ptr UncheckedArray[byte]
    configLen: int
    bindings: ptr BindingCopy
    builtinOrchestrator: bool
      ## [IMPL-DECISION G954] the configuration's `builtin_orchestrator`, kept
      ## at `create` for `register_binding`; never changed after
    startAttempted: bool
    shutdownRequested: bool
    shutdownDone: bool
    resultCode: ErrorCode
    resultMessage: array[MaxMessageBytes + 1, char]
    engine: Engine
    when defined(lcnTestHooks):
      policyHook: PolicyHook
      beforeStoreLock: BeforeStoreLockHook
      startGap: StartGapHook
      refuseEnrolled: Atomic[bool]
    facts: SharedFacts
      ## [I85] under `capability-authority`, the attribute source the engine
      ## feeds and the authority reads; freed at `destroy`
    wired: cstring
      ## [I85] the authority's state directory while it is wired; nil otherwise
    evidence: ptr EvidenceKeyBox ## [I85] `call_audit.evidence`; nil: none
    producer: cstring
      ## [I85] the Runtime identity the engine settled: the evidence producer
    terminationHook: TerminationHook
      ## [G304; G249] the in-process host's notice of a Loader loss; nil: none
    terminationData: pointer
    recordSink: CallRecordSink
      ## [G304; G301] the in-process host's receiver of call records; nil: none
    recordSinkData: pointer
    retireHook: RetireHook
      ## [5-8] the in-process host's notice when an instance is retired; nil: none
    retireData: pointer
    hostGroupEventHook: HostGroupEventHook
      ## [G1248] the in-process host's notice of host-group exits & member failures
    hostGroupEventData: pointer
    remoteHooks: RemoteHooks
      ## [G410, G411] the in-process host's TLS certificate and signer
    remoteHooked: bool
    openAdmissionOff: bool
      ## [SPEC RUNTIME §9.3.9] under `lock`: the Open Admission switch as set
      ## before the engine existed, which the engine is opened with
    remote: RemoteSupervisor
      ## [G411] made at start with `runtime.remote_program`, the remote
      ## section and the hooks; closed once shutdown completed
    remoteRc: RemoteRc
      ## [G413] the inbound Runtime Control of `remote`'s listeners, made once
      ## the engine exists; closed with `remote`, before the engine
    stoppedRemote: RemoteSupervisor
      ## [G799] `remote` and `remoteRc` once they are stopped: the engine still has them
      ## as its driver, so their memory goes after it
    stoppedRemoteRc: RemoteRc
    stoppingRemote: bool
      ## [G799] under `lock`: a thread is in `closeRemote`; another waits on `cond`
    remoteSrc: RemoteSrc
      ## [G416, G572, G575] the source-side remote routes & target supervision
      ## state, made once the engine exists; closed after `remote`, before engine
    when InProcessRemote:
      inProcCred: ptr InProcCredBox
      inProcSign: ptr InProcSignBox
      inProcExposure: InProcExposureSink

# Per-thread results ---------------------------------------------------------------

var
  hostMessage {.threadvar.}: array[MaxMessageBytes + 1, char]
  hostDetail {.threadvar.}: array[MaxDetailBytes, uint8]

proc answer(code: ErrorCode, message = "", detail = Opt.none(seq[byte])): LogosResult =
  ## [SPEC RUNTIME §13.4] A result whose message and detail live in this
  ## thread's storage.
  result = LogosResult(code: CErrorCode(ord(code)))
  if code == ecOk:
    return
  if message.len > 0:
    let m = clip(message)
    for i, c in m:
      hostMessage[i] = c
    hostMessage[m.len] = '\0'
    result.message = cast[cstring](addr hostMessage[0])
  if code == ecInvalidParams and detail.isSome and detail.get.len in 1 .. MaxDetailBytes:
    let d = detail.get
    for i, b in d:
      hostDetail[i] = b
    result.detail = cast[ptr UncheckedArray[uint8]](addr hostDetail[0])
    result.detailLen = csize_t(d.len)

template entry() =
  ## Every function: the thread is registered with this library's runtime,
  ## and its previous result ends here.
  bindingEnter()
  hostMessage[0] = '\0'

# Shared-heap copies ---------------------------------------------------------------

proc copyText(s: string): cstring =
  let p = cast[ptr UncheckedArray[char]](allocShared(s.len + 1))
  for i, c in s:
    p[i] = c
  p[s.len] = '\0'
  cast[cstring](p)

proc freeBindings(b: ptr BindingCopy) =
  var b = b
  while b != nil:
    let next = b.next
    for i in 0 ..< b.count:
      deallocShared(b.symbols[i].name)
    if b.symbols != nil:
      deallocShared(b.symbols)
    deallocShared(b.id)
    deallocShared(b)
    b = next

proc entries(b: ptr BindingCopy): seq[(string, pointer)] =
  for i in 0 ..< b.count:
    result.add(($b.symbols[i].name, b.symbols[i].address))

proc hostOf(rt: ptr LogosRuntimeHandle): ptr HostRuntime =
  cast[ptr HostRuntime](rt)

proc storeResult(h: ptr HostRuntime, code: ErrorCode, message: string) =
  ## Under `h.lock`.
  h.resultCode = code
  let m = clip(message)
  for i, c in m:
    h.resultMessage[i] = c
  h.resultMessage[m.len] = '\0'

proc storedResult(h: ptr HostRuntime): LogosResult =
  ## Under `h.lock`: the stored result in this thread's storage.
  answer(h.resultCode, $cast[cstring](addr h.resultMessage[0]))

# Construction -----------------------------------------------------------------------

proc runtimeCreate*(
    config: ptr LogosRuntimeConfig, outRuntime: ptr ptr LogosRuntimeHandle
): LogosResult =
  ## [SPEC RUNTIME §13.2, §13.3] Validates the configuration and makes a handle;
  ## starts no thread and runs no module code. [I85] The one file it opens is
  ## `call_audit.evidence`'s key, whose checks are part of the configuration's.
  entry()
  if outRuntime == nil:
    return answer(ecInvalidParams, "out_runtime is null")
  outRuntime[] = nil # [SPEC RUNTIME §13.4] before anything else (RUN-0755)
  if config == nil:
    return answer(ecInvalidParams, "config is null")
  # [SPEC RUNTIME §13.1] The version and size before any other field
  # (RUN-0719); nothing past version 1's fields is read (RUN-0720, RUN-0721).
  if config.abiVersion != RuntimeHostAbiVersion:
    return answer(ecVersionMismatch, "unsupported logos_runtime_config_t abi_version")
  if config.structSize < csize_t(RuntimeConfigV1Extent):
    return answer(
      ecVersionMismatch, "logos_runtime_config_t struct_size is below version 1's"
    )
  if config.configurationFormat == nil:
    return answer(ecInvalidParams, "configuration_format is null")
  let format = $config.configurationFormat
  if format.len == 0:
    return answer(ecInvalidParams, "configuration_format is empty")
  if config.configuration == nil and config.configurationLen != 0:
    return
      answer(ecInvalidParams, "configuration is null and configuration_len is not 0")
  if config.configurationLen > csize_t(MaxConfigurationBytes):
    return answer(ecInvalidParams, "the configuration is larger than 64 MiB")
  let n = int(config.configurationLen)
  var bytes = newSeq[byte](n)
  for i in 0 ..< n:
    bytes[i] = config.configuration[i]
  let c = parseHostConfig(format, bytes).valueOr:
    return answer(ecInvalidParams, error.message, error.detail)
  var box: ptr EvidenceKeyBox = nil
  if c.evidence.isSome:
    let setting = c.evidence.get
    var key = loadEvidenceKey(setting.secretKeyFile).valueOr:
      return answer(ecInvalidParams, "call_audit.evidence: " & error)
    box = createShared(EvidenceKeyBox)
    box.key = key
    clear(key)
    for i, b in setting.kid:
      box.kid[i] = b
    box.kidLen = setting.kid.len
  when InProcessRemote:
    var credBox: ptr InProcCredBox = nil
    if c.remote.isSome and c.remote.get.inProcess.isSome and
        c.remote.get.inProcess.get.keyFile.isSome:
      let ip = c.remote.get.inProcess.get
      let certBytes =
        if ip.certificate.isSome:
          ip.certificate.get
        else:
          readCertificateFile(
            "remote.in_process.certificate_file", ip.certificateFile.get, 16384
          ).valueOr:
            if box != nil:
              clear(box.key)
              freeShared(box)
            return answer(ecInvalidParams, error)
      let certInfo = readCertificate(certBytes).valueOr:
        if box != nil:
          clear(box.key)
          freeShared(box)
        return answer(ecInvalidParams, "remote.in_process certificate: " & error)
      var keyBytes = readPrivateFile("remote.in_process.key_file", ip.keyFile.get, 8192).valueOr:
        if box != nil:
          clear(box.key)
          freeShared(box)
        return answer(ecInvalidParams, error)
      let keyRes = fromPkcs8(keyBytes)
      wipe(keyBytes)
      if keyRes.isErr:
        if box != nil:
          clear(box.key)
          freeShared(box)
        return answer(ecInvalidParams, "remote.in_process.key_file: " & keyRes.error)
      let pkey = keyRes.get
      let keySpki = spkiDer(pkey).valueOr:
        pkey.free()
        if box != nil:
          clear(box.key)
          freeShared(box)
        return answer(ecInvalidParams, "remote.in_process.key_file: " & error)
      if keySpki != certInfo.spki:
        pkey.free()
        if box != nil:
          clear(box.key)
          freeShared(box)
        return answer(
          ecInvalidParams,
          "remote.in_process.key_file public key does not match certificate SPKI",
        )
      credBox = createShared(InProcCredBox)
      credBox.key = pkey
      credBox.certificate = certBytes
  let h = createShared(HostRuntime)
  h.evidence = box
  when InProcessRemote:
    h.inProcCred = credBox
  h.builtinOrchestrator = c.builtinOrchestrator
  initLock(h.lock)
  initCond(h.cond)
  if n > 0:
    h.config = cast[ptr UncheckedArray[byte]](allocShared(n))
    copyMem(h.config, addr bytes[0], n)
  h.configLen = n
  outRuntime[] = cast[ptr LogosRuntimeHandle](h)
  answer(ecOk)

when defined(lcnTestHooks):
  proc setPolicyForTests*(rt: ptr LogosRuntimeHandle, hook: PolicyHook) =
    ## A test hook: the policy the next `start` installs (`PolicyHook`).
    if rt != nil:
      hostOf(rt).policyHook = hook

  proc setBeforeStoreLockForTests*(
      rt: ptr LogosRuntimeHandle, hook: BeforeStoreLockHook
  ) =
    ## [G1002] A test hook: `BeforeStoreLockHook` for the next `start`.
    if rt != nil:
      hostOf(rt).beforeStoreLock = hook

  proc setStartGapForTests*(rt: ptr LogosRuntimeHandle, hook: StartGapHook) =
    ## [G799] A test hook: `StartGapHook` for the next `start`.
    if rt != nil:
      hostOf(rt).startGap = hook

  proc refuseEnrolledForTests*(rt: ptr LogosRuntimeHandle, refuse: bool) =
    ## A test hook: whether the authority's part of a remote trust update
    ## (`runtimeUpdateRemoteTrust`) fails.
    if rt != nil:
      hostOf(rt).refuseEnrolled.store(refuse)

  proc remoteRouteEndsForTests*(rt: ptr LogosRuntimeHandle): int =
    ## A test hook: `routeEndsForTests` of its source part.
    hostOf(rt).remoteSrc.routeEndsForTests

proc policyOf(h: ptr HostRuntime, c: HostConfig): AuthzPolicy =
  ## The configured policy, or a test's (`setPolicyForTests`).
  when defined(lcnTestHooks):
    if h.policyHook != nil:
      return h.policyHook()
  c.policy

proc runtimeSetTerminationHook*(
    rt: ptr LogosRuntimeHandle, hook: TerminationHook, data: pointer
): LogosResult =
  ## [IMPL-DECISION G304; G249] In-process hosts only (no C export, as
  ## `auditRecords`): the procedure the engine calls once, on a Runtime
  ## thread, when the Module Loader failed and in-process realizations it
  ## owned are left unresolved (RUNTIME l.3685-3688). It must not call into
  ## the Runtime; logosd raises a signal and ends the process (DAEMON.md
  ## §15). Set before `start`: NOT_READY once a start was attempted; a nil
  ## hook is INVALID_PARAMS.
  entry()
  if rt == nil:
    return answer(ecInvalidParams, "runtime is null")
  if hook == nil:
    return answer(ecInvalidParams, "the termination hook is null")
  let h = hostOf(rt)
  withLock h.lock:
    if h.startAttempted:
      return answer(ecNotReady, "start was already attempted")
    h.terminationHook = hook
    h.terminationData = data
  answer(ecOk)

proc runtimeSetCallRecordSink*(
    rt: ptr LogosRuntimeHandle, sink: CallRecordSink, data: pointer
): LogosResult =
  ## [IMPL-DECISION G304; G301] In-process hosts only (no C export, as
  ## `auditRecords`): the procedure handed each call record as the engine
  ## retains it, with its index, on the appending thread (`callaudit.nim`).
  ## It must return at once and never call into the Runtime; logosd's
  ## call-evidence store queues the record (DAEMON.md §9). With none, nothing
  ## changes. Set before `start`: NOT_READY once a start was attempted; a nil
  ## sink is INVALID_PARAMS.
  entry()
  if rt == nil:
    return answer(ecInvalidParams, "runtime is null")
  if sink == nil:
    return answer(ecInvalidParams, "the call record sink is null")
  let h = hostOf(rt)
  withLock h.lock:
    if h.startAttempted:
      return answer(ecNotReady, "start was already attempted")
    h.recordSink = sink
    h.recordSinkData = data
  answer(ecOk)

proc runtimeSetOnRetire*(
    rt: ptr LogosRuntimeHandle, hook: RetireHook, data: pointer
): LogosResult =
  ## [5-8] In-process hosts only (no C export): the procedure called on the
  ## Runtime thread right after an instance is retired (`retireCommitted`).
  ## Must return promptly and never call into the Runtime or Capability
  ## Authority synchronously. Set before `start`; nil hook is INVALID_PARAMS.
  entry()
  if rt == nil:
    return answer(ecInvalidParams, "runtime is null")
  if hook == nil:
    return answer(ecInvalidParams, "the retire hook is null")
  let h = hostOf(rt)
  withLock h.lock:
    if h.startAttempted:
      return answer(ecNotReady, "start was already attempted")
    h.retireHook = hook
    h.retireData = data
  answer(ecOk)

proc runtimeSetRemoteHooks*(
    rt: ptr LogosRuntimeHandle, hooks: RemoteHooks
): LogosResult =
  ## [IMPL-DECISION G304; G410, G411] In-process hosts only (no C export, as
  ## `auditRecords`): the TLS certificate the listener processes serve with,
  ## the signer that answers their sign requests (on the remote supervisor's
  ## sign thread; it must not call into the Runtime), the record of durable
  ## disables (Q4) and a log line sink. Without them no listener can be
  ## enabled here (G298). Set before `start`: NOT_READY once a start was
  ## attempted; no certificate, or neither a signer nor a test key, is
  ## INVALID_PARAMS.
  entry()
  if rt == nil:
    return answer(ecInvalidParams, "runtime is null")
  if hooks.certificate.len == 0:
    return answer(ecInvalidParams, "the remote hooks give no certificate")
  if hooks.sign == nil and hooks.testKey.len == 0:
    return answer(ecInvalidParams, "the remote hooks give no signer")
  let h = hostOf(rt)
  withLock h.lock:
    if h.startAttempted:
      return answer(ecNotReady, "start was already attempted")
    h.remoteHooks = hooks
    h.remoteHooked = true
  answer(ecOk)

proc closeRemote(h: ptr HostRuntime) =
  ## [plan §3.1 item 5; G714, G799] The source side stopped, which uses the
  ## supervisor (G416), then every remote process ended and reaped and the
  ## inbound Runtime Control's workers joined (G413; `stopRemote`). All three
  ## stopped sides go after the engine, which still names them. Whoever comes
  ## while another thread does this waits for its end: they are stopped when it
  ## returns.
  acquire(h.lock)
  while h.stoppingRemote:
    wait(h.cond, h.lock)
  let sup = h.remote
  let rrc = h.remoteRc
  if sup == nil and rrc == nil: # none, or stopped before
    release(h.lock)
    return
  let rsrc = h.remoteSrc # made with `rrc`
  # A `start` that a shutdown overtook can make `rrc` after `sup` has stopped.
  if sup != nil:
    h.stoppedRemote = sup
  if rrc != nil:
    h.stoppedRemoteRc = rrc
  h.remote = nil
  h.remoteRc = nil
  h.stoppingRemote = true
  release(h.lock)
  stopRemoteSrc(rsrc)
  stopRemote(sup, rrc)
  withLock h.lock:
    h.stoppingRemote = false
    broadcast(h.cond)

when defined(lcnTestHooks):
  var engineFreedBeforeRemote: Atomic[int]

  proc engineFreedBeforeRemoteForTests*(): int =
    ## [G1001] Test hook: how many destroys freed an engine while a remote
    ## part (the supervisor or the inbound Runtime Control) was still open.
    engineFreedBeforeRemote.load

  proc remoteSupervisorOf*(rt: ptr LogosRuntimeHandle): RemoteSupervisor =
    ## Test hook: the host's RemoteSupervisor, for killing a target process
    ## (RUN-0045).
    if rt == nil:
      return nil
    let h = hostOf(rt)
    withLock h.lock:
      result = h.remote

  proc remoteStoppingForTests*(rt: ptr LogosRuntimeHandle): bool =
    ## [G799] Test hook: whether a thread is still ending the remote side.
    let h = hostOf(rt)
    withLock h.lock:
      result = h.stoppingRemote

proc engineOf*(rt: ptr LogosRuntimeHandle): Engine =
  ## In-process hosts and tests: the engine, for observation; nil before
  ## `start` made one.
  if rt == nil:
    return nil
  let h = hostOf(rt)
  withLock h.lock:
    result = h.engine

# Registration -----------------------------------------------------------------------

proc runtimeRegisterBinding*(
    rt: ptr LogosRuntimeHandle, binding: ptr LogosRuntimeNativeBinding
): LogosResult =
  ## [SPEC RUNTIME §13.3] Checks the table's own properties without calling
  ## module code (RUN-1085) and keeps a copy only when every check passed
  ## (RUN-0749, RUN-0756). Creates no instance and grants nothing (RUN-0747).
  entry()
  if rt == nil:
    return answer(ecInvalidParams, "runtime is null")
  if binding == nil:
    return answer(ecInvalidParams, "binding is null")
  if binding.abiVersion != RuntimeHostAbiVersion:
    return answer(
      ecVersionMismatch, "unsupported logos_runtime_native_binding_t abi_version"
    )
  if binding.structSize < csize_t(NativeBindingV1Extent):
    return answer(
      ecVersionMismatch,
      "logos_runtime_native_binding_t struct_size is below version 1's",
    )
  let h = hostOf(rt)
  withLock h.lock:
    if h.startAttempted:
      return answer(ecNotReady, "bindings are registered before start")
    if h.shutdownRequested:
      return answer(ecNotReady, "shutdown has been requested")
  if binding.binding == nil:
    return answer(ecInvalidParams, "the binding identifier is null")
  if binding.symbols == nil and binding.symbolCount != 0:
    return answer(ecInvalidParams, "symbols is null and symbol_count is not 0")
  if binding.symbolCount > csize_t(MaxSymbols):
    return answer(ecInvalidParams, "the symbol table has more than 65536 entries")
  var table: seq[(string, pointer)]
  for i in 0 ..< int(binding.symbolCount):
    let s = binding.symbols[i]
    if s.name == nil:
      return answer(ecInvalidParams, "a symbol name is null")
    table.add(($s.name, cast[pointer](s.address)))
  let id = $binding.binding
  if id == LoaderBindingId:
    # [IMPL-DECISION G246] Only the Runtime's bootstrap holds the Module
    # Loader's registration (BOOTSTRAP l.292, K4; LDR-0006).
    return
      answer(ecInvalidParams, "binding " & id & " is reserved for the Module Loader")
  if h.builtinOrchestrator and id == OrchestratorBinding:
    # [IMPL-DECISION G954] The configuration selected this library's own
    # orchestrator, which `start` registers: never a silent winner.
    return answer(
      ecInvalidParams,
      "binding " & id &
        " is this library's reference orchestrator, which builtin_orchestrator selects",
    )
  # [SPEC RUNTIME §13.3] RUN-0748, RUN-1084: checked on the copy.
  discard checkStaticRegistration(id, table).valueOr:
    return answer(ecInvalidParams, error)
  withLock h.lock:
    var b = h.bindings
    while b != nil:
      if $b.id == id:
        return answer(ecInvalidParams, "binding " & id & " is already registered")
      b = b.next
    let c = createShared(BindingCopy)
    c.id = copyText(id)
    c.count = table.len
    c.symbols =
      cast[ptr UncheckedArray[SymbolCopy]](allocShared0(sizeof(SymbolCopy) * table.len))
    for i, (name, address) in table:
      c.symbols[i] = SymbolCopy(name: copyText(name), address: address)
    # Appended, so `start` sees registrations in order.
    if h.bindings == nil:
      h.bindings = c
    else:
      var last = h.bindings
      while last.next != nil:
        last = last.next
      last.next = c
  answer(ecOk)

# Startup ----------------------------------------------------------------------------

proc privateDir(path: string): Result[void, string] =
  ## [IMPL; G753] Creates `path` with mode 0700 (Windows: a protected DACL for
  ## this user alone) when it is missing; its parents get the usual mode. One
  ## that exists is taken as it is.
  try:
    if dirExists(path):
      return ok()
    createDir(path.parentDir)
    when defined(posix):
      if mkdir(cstring(path), 0o700) != 0 and errno != EEXIST:
        return err($strerror(errno))
    else:
      var errBuf: array[256, char]
      let r = winMkdirProtected(cstring(path), addr errBuf[0], cint(errBuf.len))
      # One made since the look above is taken too; a file there is not.
      if r < 0 and not (r == -EEXIST and dirExists(path)):
        return err($cast[cstring](addr errBuf[0]))
    ok()
  except CatchableError as e:
    err(e.msg)

when InProcessRemote:
  proc inProcSignHook(
      data: pointer, process: uint64, role: TlsRole, alg: uint16, input: seq[byte]
  ): SignResult {.nimcall, gcsafe, raises: [].} =
    ## [G125 (b) A-C5] Runs on the in-process supervisor's `signThread`;
    ## maintains an independent `ProcessSigning` rate limit per `process` id.
    let sb = cast[ptr InProcSignBox](data)
    if sb.key == nil:
      return unavailable()
    {.cast(gcsafe).}:
      var p = sb.limits.getOrDefault(process, newProcessSigning(role))
      result = signWith(sb.key, p.role, alg, input, p.limit, sb.count, signsvc.monoNs())
      sb.limits[process] = p

  proc inProcSignEndHook(data: pointer) {.nimcall, gcsafe, raises: [].} =
    let sb = cast[ptr InProcSignBox](data)
    {.cast(gcsafe).}:
      reset(sb.limits)

  proc inProcSignDropHook(
      data: pointer, process: uint64
  ) {.nimcall, gcsafe, raises: [].} =
    let sb = cast[ptr InProcSignBox](data)
    {.cast(gcsafe).}:
      sb.limits.del(process)

proc sameListenerRecords(
    a, b: openArray[LogosNSRuntimeControlRemoteListenerRecord]
): bool =
  if a.len != b.len:
    return false
  for i in 0 ..< a.len:
    if a[i].enabled != b[i].enabled or
        a[i].runtime_control_enabled != b[i].runtime_control_enabled or
        addressKey(a[i].address) != addressKey(b[i].address):
      return false
  true

proc sameExportRecords(
    a, b: openArray[LogosNSRuntimeControlProviderExportRecord]
): bool =
  if a.len != b.len:
    return false
  for i in 0 ..< a.len:
    if a[i].enabled != b[i].enabled or a[i].provider.provider != b[i].provider.provider or
        a[i].provider.runtime_instance_id != b[i].provider.runtime_instance_id or
        addressKey(a[i].listener) != addressKey(b[i].listener):
      return false
  true

proc sayForAuthority(
    env: pointer, text: string, warn: bool
) {.nimcall, gcsafe, raises: [].} =
  ## [IMPL-DECISION G1526] A line of the Capability Authority for the operator. Its instance
  ## is destroyed before the engine is.
  cast[Engine](env).diagnose(text, warn)

proc failedStart(h: ptr HostRuntime, code: ErrorCode, message: string): LogosResult =
  ## What `start` answers when a part of the remote side failed: CANCELLED if a
  ## shutdown was requested, which is then why (as RUNTIME l.3938 has it for one through
  ## Runtime Control).
  withLock h.lock:
    if h.shutdownRequested:
      return answer(ecCancelled, CancelledStart)
  answer(code, message)

proc launch(h: ptr HostRuntime): LogosResult =
  ## `start` after its call-order checks.
  var bytes = newSeq[byte](h.configLen)
  if h.configLen > 0:
    copyMem(addr bytes[0], h.config, h.configLen)
  let c = parseHostConfig(AppConfigFormat, bytes).valueOr:
    return answer(ecModule, "the stored configuration no longer decodes")
  var
    statics: seq[StaticRegistration]
    ids: HashSet[string]
  var b = h.bindings
  while b != nil:
    let reg = checkStaticRegistration($b.id, b.entries).valueOr:
      return answer(ecModule, "a registered binding no longer checks: " & error)
    if c.authority.isSome and reg.binding == AuthorityModule:
      # [IMPL] The authority's binding is the library's own (`parseHostConfig`).
      return answer(
        ecInvalidParams,
        "binding " & AuthorityModule & " is this library's Capability Authority",
      )
    statics.add(reg)
    ids.incl(reg.binding)
    b = b.next
  if c.authority.isSome:
    # [I85; I84] 8a's Capability Authority, linked into this library: the one
    # registration that may use the reserved `logos` names.
    statics.add(caStaticRegistration())
    ids.incl(AuthorityModule)
  if c.builtinOrchestrator:
    # [IMPL-DECISION G954] The reference orchestrator, linked into this
    # library, as a Nim host registers it (P2): the same table, with no
    # `system` mark. It selects code only: the role is `orchestration`'s and
    # the grants the policy's (RUNTIME l.180-183).
    let reg = checkStaticRegistration(OrchestratorBinding, orchestratorStaticSymbols()).valueOr:
      return
        answer(ecModule, "the built-in orchestrator's table does not check: " & error)
    statics.add(reg)
    ids.incl(OrchestratorBinding)
    # [IMPL-DECISION G955] P6: its lines go to standard error unless the host
    # set a sink, before anything of it can run.
    discard setOrchestratorDiagnosticsIfNone(standardErrorDiagnostics)
  # [IMPL-DECISION S4 changed] A declaration naming a static binding that was
  # never registered: what `create_module` may create (G55) is inconsistent
  # before anything runs. A configured instance's binding is checked by the
  # engine once the store is open, where retained instances are known: a new
  # one is refused there, a retained one is mismatched (RUNTIME l.1321).
  for d in c.declarations:
    if d.record.strategy == stDirectStatic and d.record.binding notin ids:
      return answer(
        ecInvalidParams,
        "the declaration of " & d.record.module & " names static binding " &
          d.record.binding & ", which is not registered",
      )
  privateDir(c.workDir).isOkOr:
    return answer(ecModule, "cannot create work_dir: " & error)
  if c.stateRoot.isSome:
    privateDir(c.stateRoot.get).isOkOr:
      return answer(ecModule, "cannot create state_root: " & error)
  var cfg = EngineConfig(
    # [IMPL-DECISION G192, interim (TF-27)] Without a store, a fresh UUIDv4
    # per start; with one, the configured identity or the one generated with
    # the store. Choosing this format is the host's acceptance of it
    # (docs/HOST-CONFIG.md).
    runtimeInstanceId:
      (if c.storeDir.isSome: c.runtimeInstanceId
      else: newRuntimeInstanceId()),
    workDir: c.workDir,
    stateRoot: c.stateRoot,
    storeDir: c.storeDir,
    statics: statics,
    policy: h.policyOf(c),
    ordering: c.ordering,
    declarations: c.declarations,
    startupDeadline: c.startupDeadline,
    loaderStartupDeadline: DefaultLoaderStartupDeadline,
      # [IMPL-DECISION G61, amended 2026-11-14] not in `lcn.app_config`
    stopDeadline: c.stopDeadline,
    stopDeadlines: c.stopDeadlines,
    shutdownGrace: c.shutdownGrace,
    cancelledStart: c.cancelledStart,
    applyDeadline: c.applyDeadline,
    maxPayloadDepth: c.maxPayloadDepth,
    endedRoutes: DefaultEndedRoutes,
    authority: c.authority,
    callRecords: c.callRecords,
    admissionCallRecords: c.admissionCallRecords,
    routing: c.routing,
    transport: Opt.some(c.transport),
    endpointDir: c.endpointDir,
    moduleHost: c.moduleHost,
    moduleHostEnv: c.moduleHostEnv,
    allowCoreDumps: c.allowCoreDumps,
    hostPrograms: c.hostPrograms,
    hostAssignments: c.hostAssignments,
    requireHostAssignment: c.requireHostAssignment,
    hostChannels: c.hostChannels,
    resourceFolders: c.resourceFolders,
    hostGroups: c.hostGroups,
    permissions: c.permissions,
    initialSettings: c.initialSettings,
    defaultPackagePermissions: c.defaultPackagePermissions,
    protectedInputs: c.protectedInputs.mapIt((it.instance, it.input)),
    packageManager: c.packageManager,
    artifactAdoption: c.artifactAdoption,
    onTerminationRequired: h.terminationHook,
    terminationData: h.terminationData,
    callRecordSink: h.recordSink,
    callRecordSinkData: h.recordSinkData,
    onRetire: h.retireHook,
    retireData: h.retireData,
    onHostGroupEvent: h.hostGroupEventHook,
    hostGroupEventData: h.hostGroupEventData,
  )
  var sup: RemoteSupervisor = nil
  var effectiveSnapshot: seq[byte]
  var effectiveEnrolled: seq[string]
  var effectiveOpenTrusted: seq[string]
  var effectiveListeners: seq[LogosNSRuntimeControlRemoteListenerRecord]
  var effectiveExports: seq[LogosNSRuntimeControlProviderExportRecord]
  var hasInProcPersistence = false
  if c.remote.isSome:
    # [G411, G412, G125 (b)] The records as the host configuration checked them,
    # with either a subprocess supervisor (`remote_program` + host hooks) or
    # the in-process mobile supervisor (`remote.in_process`). Without either no
    # listener can be enabled (G298), so an enabled one in the configuration
    # fails the start.
    let rc = c.remote.get
    # [G1200, G1353] The remote handshake deadline, and how a peer that no
    # longer answers is noticed, for the listeners and targets of either
    # supervisor.
    var remoteTls = defaultTlsConfig()
    remoteTls.handshakeTimeoutMs = int(rc.handshakeTimeoutMs)
    remoteTls.keepAliveIdleMs = int(rc.keepAliveIdleMs)
    remoteTls.keepAliveIntervalMs = int(rc.keepAliveIntervalMs)
    remoteTls.keepAliveProbes = int(rc.keepAliveProbes)
    remoteTls.unacknowledgedMs = int(rc.unacknowledgedMs)
    cfg.limits = rc.openLimits
    effectiveSnapshot = rc.snapshot
    effectiveEnrolled = rc.enrolled
    effectiveOpenTrusted = rc.openTrusted
    effectiveListeners = rc.listeners
    effectiveExports = rc.exports
    when InProcessRemote:
      if rc.inProcess.isSome:
        let hasCredential = rc.inProcess.get.keyFile.isSome
        if hasCredential != (h.inProcCred != nil):
          return answer(ecModule, "in-process remote credential was not loaded")
        let storeDir = c.storeDir.get
        # [G1002] A first judgement of the store's newness; the start judges
        # again under the store lock, below.
        let trustPlan = planTrustMark(
          storeDir,
          rc.snapshot,
          storeLooksNew(storeDir),
          rc.inProcess.get.trustReestablishRevision,
        ).valueOr:
          return answer(ecInvalidParams, error)
        let expPlan = planExposure(storeDir, rc.listeners, rc.exports).valueOr:
          return answer(ecModule, error)
        effectiveSnapshot = trustPlan.effectiveSnapshot
        effectiveEnrolled = trustPlan.effectiveEnrolled
        effectiveOpenTrusted = trustPlan.effectiveOpenTrusted
        effectiveListeners = expPlan.listeners
        effectiveExports = expPlan.exports
        hasInProcPersistence = true
        let sb = createShared(InProcSignBox)
        if hasCredential:
          sb.key = h.inProcCred.key
        let expSink = newInProcExposureSink(storeDir, expPlan.digests)
        let hooks = RemoteHooks(
          certificate: (if hasCredential: h.inProcCred.certificate
          else: newSeq[byte]()),
          sign: inProcSignHook,
          signData: sb,
          signEnd: inProcSignEndHook,
          signDrop: inProcSignDropHook,
          persist: expSink.persist,
          persistData: expSink,
        )
        sup = newInProcessRemoteSupervisor(effectiveSnapshot, hooks, remoteTls)
        if sup == nil:
          closeInProcExposureSink(expSink)
          `=destroy`(sb[])
          freeShared(sb)
          return answer(ecModule, "the in-process remote supervision cannot start")
        withLock h.lock:
          h.inProcSign = sb
          h.inProcExposure = expSink
    if sup == nil and c.remoteProgram.isSome and h.remoteHooked:
      sup = newRemoteSupervisor(
        c.remoteProgram.get,
        c.workDir,
        effectiveSnapshot,
        h.remoteHooks,
        endpointDir = c.endpointDir,
        allowCoreDumps = c.allowCoreDumps,
        tls = remoteTls,
        startTimeoutMs = int(rc.processStartTimeoutMs),
      )
      if sup == nil:
        return answer(ecModule, "the remote supervision cannot start")
    elif sup == nil:
      for l in effectiveListeners:
        if l.enabled:
          return answer(
            ecModule,
            "remote listener " & addressText(l.address) &
              ": remote transport is not supported by this Runtime",
          )
      for f in rc.facades:
        if f.started:
          return answer(
            ecModule,
            "remote facade " & f.provider &
              ": remote transport is not supported by this Runtime",
          )
    cfg.remote = Opt.some(
      RemoteSetup(
        listeners: effectiveListeners,
        exports: effectiveExports,
        facades: rc.facades,
        facadeFreshnessMs: rc.facadeFreshnessMs,
        maxContinuationHops: rc.maxContinuationHops,
        driver: sup.driver,
      )
    )
    withLock h.lock:
      h.remote = sup
  if c.authority.isSome:
    # [I85; G47] The attribute source exists before the engine opens, since
    # restoring the store fills it. Its own copy of the Runtime id is not read
    # (the wiring's is), so a store-generated identity can stay empty here.
    h.facts = newSharedFacts(cfg.runtimeInstanceId)
    cfg.facts = h.facts
  var instances: seq[BootstrapInstance]
  for m in c.modules:
    var bi = BootstrapInstance(
      instance: m.instance, record: m.record, configuration: m.configuration
    )
    bi.pendingProvisioned = m.pendingProvisioned
    instances.add(bi)
  var e: Engine
  var failed = Opt.none(EngineError)
  var earlyCancelled = false
  when defined(lcnTestHooks):
    if hasInProcPersistence and h.beforeStoreLock != nil:
      h.beforeStoreLock(c.storeDir.get)
  withLock h.lock:
    if h.shutdownRequested:
      # [IMPL] R1: a request that overlapped `start` before the engine existed.
      h.remote = nil
      earlyCancelled = true
    else:
      # Bootstrap policy is the engine's from its first request (RUN-0305).
      # [IMPL] A store the configuration names another identity for is
      # INVALID_PARAMS; one that cannot be used is MODULE_ERROR (I82).
      # The switch is read under the lock that publishes the engine, so a
      # setter finds either the handle's value unread or the engine; no
      # listener is open before `openEngine` has returned.
      cfg.openAdmissionOff = h.openAdmissionOff
      let opened = openEngine(cfg)
      if opened.isErr:
        h.remote = nil
        failed = Opt.some(opened.error)
      else:
        e = opened.get
        h.engine = e
        broadcast(h.cond) # a waiter parked before the engine existed
  if earlyCancelled:
    closeRemoteSupervisor(sup)
    return answer(ecCancelled, CancelledStart)
  if failed.isSome:
    closeRemoteSupervisor(sup) # nothing of it reached the engine
    return answer(failed.get.code, failed.get.message)
  if hasInProcPersistence:
    # [G125 (b) A-C1] Under the exclusive store lock (held by `openEngine`),
    # re-plan against the locked store to close the TOCTOU window, verify that
    # the effective trust and exposure state still match what `sup` and
    # `cfg.remote` were initialized with, and durably persist BEFORE listeners,
    # targets, or modules become active.
    let storeDir = c.storeDir.get
    let rc = c.remote.get
    # [G1002] Whether the store was new is the engine's judgement, made when
    # it took the store lock and before anything was written there.
    let lockedTrust = planTrustMark(
      storeDir, rc.snapshot, e.storeWasNew(), rc.inProcess.get.trustReestablishRevision
    ).valueOr:
      return answer(ecInvalidParams, error)
    let lockedExp = planExposure(storeDir, rc.listeners, rc.exports).valueOr:
      return answer(ecModule, error)
    if lockedTrust.effectiveSnapshot != effectiveSnapshot or
        lockedTrust.effectiveEnrolled != effectiveEnrolled or
        lockedTrust.effectiveOpenTrusted != effectiveOpenTrusted or
        not sameListenerRecords(lockedExp.listeners, effectiveListeners) or
        not sameExportRecords(lockedExp.exports, effectiveExports):
      return answer(
        ecInvalidParams,
        "remote trust or exposure state changed concurrently before the store lock was acquired",
      )
    commitTrustMark(storeDir, lockedTrust).isOkOr:
      return answer(ecModule, "cannot persist remote trust mark: " & error)
    commitExposurePlan(storeDir, lockedExp).isOkOr:
      return answer(ecModule, "cannot persist remote exposure: " & error)
  let runtimeId = e.runtimeInstanceId()
  h.producer = copyText(runtimeId)
  if sup != nil:
    when defined(lcnTestHooks):
      if h.startGap != nil:
        h.startGap(cast[ptr LogosRuntimeHandle](h), sgOpen)
    # [G413] Inbound Runtime Control, before any listener can relay a Hello.
    let rrc = newRemoteRc(e, sup, effectiveSnapshot)
    if rrc == nil:
      return answer(ecModule, "the remote Runtime Control cannot start")
    # `sup` exists only with a `remote` configuration.
    let rsrc = newRemoteSrc(
      e,
      sup,
      runtimeId,
      effectiveEnrolled,
      openTrusted = effectiveOpenTrusted,
      refreshCapMs = int(c.remote.get.facadeRefreshTimeoutMs),
      openTimeoutMs = int(c.remote.get.openTimeoutMs),
    )
    var overtaken = false
    withLock h.lock:
      h.remoteRc = rrc
      h.remoteSrc = rsrc
      overtaken = h.remote == nil
    if overtaken:
      # [G799] A whole shutdown has run since the engine opened, and did not find
      # these two.
      h.closeRemote()
      return answer(ecCancelled, CancelledStart)
    if e.attachRemoteSrc(rsrc, makeRemoteSrcHooks()).isErr:
      # [G799] A shutdown has begun; its end stops them.
      return answer(ecCancelled, CancelledStart)
    when defined(lcnTestHooks):
      if h.startGap != nil:
        h.startGap(cast[ptr LogosRuntimeHandle](h), sgAttached)
    # [SPEC RUNTIME l.3291-3292, l.3319-3321] The configuration's enabled
    # listeners activated before anything runs, as Runtime Control would;
    # one that cannot listen fails the start (TRANSPORT_ERROR).
    for l in effectiveListeners:
      if l.enabled and not l.address.isQuic:
        let t = l.address.tlsTcp
        sup.startListener(addressKey(l.address), t.host, uint16(t.port)).isOkOr:
          return h.failedStart(
            error.code,
            "remote listener " & addressText(l.address) & ": " & error.message,
          )
    # [5-7b; B1/B4, RUN-1050] Start configured `started: true` facade processes
    # without creating local execution intent.
    for f in c.remote.get.facades:
      if f.started:
        let run = sup.startFacadeProc(f.provider, f.target.runtimeInstanceId).valueOr:
          return h.failedStart(
            error.code, "remote facade " & f.provider & ": " & error.message
          )
        e.activateConfiguredFacade(f.provider, run).isOkOr:
          return h.failedStart(
            error.code, "remote facade " & f.provider & ": " & error.message
          )
  if c.authority.isSome:
    # [C9] Wired before bootstrap initializes the authority, at the directory
    # the realizer gives its state assignment, with the identity the engine
    # settled (the configured one or the store's). The engine exists, so a
    # failure here is a failed start (RUNTIME l.3939, l.3955).
    let a = c.authority.get
    var dir = ""
    for m in c.modules:
      if m.instance == a.instance:
        dir = c.stateRoot.get / m.record.stateAssignment.get
    wireAuthority(
      dir,
      AuthorityWiring(
        policy: c.authorityPolicy,
        runtimeId: runtimeId,
        facts: h.facts,
        enrolled:
          if c.remote.isSome:
            effectiveEnrolled
          else:
            @[],
        profile: c.permissions,
        notes: AuthorityNotes(env: e, say: sayForAuthority),
      ),
    ).isOkOr:
      return answer(ecModule, "cannot wire the Capability Authority: " & error)
    h.wired = cast[cstring](allocShared0(dir.len + 1))
    copyMem(h.wired, unsafeAddr dir[0], dir.len)
  let r = e.bootstrap(instances, c.orchestration, c.transfers)
  if r.isErr:
    # [SPEC RUNTIME l.3939-3940, l.3955] A failed start stops and destroys
    # nothing (RUN-0737); its code is the engine's (`checkBootstrap`).
    return answer(r.error.code, r.error.message)
  answer(ecOk)

proc runtimeStart*(rt: ptr LogosRuntimeHandle): LogosResult =
  ## [SPEC RUNTIME §13.2, §13.4; l.1553] Bootstraps the configured deployment
  ## and returns once the orchestration instance is `ready`, or with why it is
  ## not (RUNTIME l.3838, l.3939-3940). Attempted once per handle; never after
  ## a shutdown request.
  entry()
  if rt == nil:
    return answer(ecInvalidParams, "runtime is null")
  let h = hostOf(rt)
  withLock h.lock:
    if h.startAttempted:
      return answer(ecNotReady, "start was already attempted")
    if h.shutdownRequested:
      return answer(ecNotReady, "shutdown has been requested")
    h.startAttempted = true
  h.launch()

# Shutdown and destruction ---------------------------------------------------------

proc runtimeRequestShutdown*(rt: ptr LogosRuntimeHandle): LogosResult =
  ## [SPEC RUNTIME §13.2, §10.2] Accepts shutdown and returns; the procedure
  ## continues on the Runtime's own threads (RUN-0726). Repeats join it
  ## (RUN-0727). Before `start` made an engine, shutdown completes at once.
  entry()
  if rt == nil:
    return answer(ecInvalidParams, "runtime is null")
  let h = hostOf(rt)
  var e: Engine
  withLock h.lock:
    if h.shutdownRequested:
      return answer(ecOk)
    h.shutdownRequested = true
    if h.engine == nil:
      h.storeResult(ecOk, "")
      h.shutdownDone = true
      broadcast(h.cond)
      return answer(ecOk)
    e = h.engine
  e.requestShutdown()
  answer(ecOk)

proc runtimeWaitForShutdown*(rt: ptr LogosRuntimeHandle): LogosResult =
  ## [SPEC RUNTIME §13.2, §13.4] Blocks until shutdown, however it was
  ## initiated, completes; never initiates it (RUN-0728). Every wait reports the
  ## one stored result (RUN-0760): OK, or MODULE_ERROR when cleanup was left
  ## unresolved or failed (G60).
  entry()
  if rt == nil:
    return answer(ecInvalidParams, "runtime is null")
  if inRuntimeCallback():
    # [IMPL] R3: RUN-0763 is the host's duty; what can be seen is refused.
    return answer(ecNotReady, "wait_for_shutdown was called from Runtime-owned code")
  let h = hostOf(rt)
  var e: Engine
  acquire(h.lock)
  while not h.shutdownDone and h.engine == nil:
    wait(h.cond, h.lock)
  if h.shutdownDone:
    result = h.storedResult()
    release(h.lock)
    return
  e = h.engine
  release(h.lock)
  let r = e.awaitShutdown()
  h.closeRemote()
  withLock h.lock:
    if not h.shutdownDone:
      if r.isOk:
        h.storeResult(ecOk, "")
      else:
        h.storeResult(r.error.code, r.error.message)
      h.shutdownDone = true
      broadcast(h.cond)
    result = h.storedResult()

proc runtimeDestroy*(rt: ptr LogosRuntimeHandle): LogosResult =
  ## [SPEC RUNTIME §13.2, §13.4] Before the first start attempt, or once
  ## shutdown completed and no module code can still use what the handle
  ## holds; otherwise NOT_READY with the handle still valid (RUN-0733,
  ## RUN-0734, RUN-0761).
  entry()
  if rt == nil:
    return answer(ecInvalidParams, "runtime is null")
  let h = hostOf(rt)
  var e: Engine
  withLock h.lock:
    e = h.engine
  # [G1001] The remote parts (the source side, the supervisor and its
  # in-process threads, the inbound Runtime Control) use the engine: they stop
  # before it is freed, also when destroy comes after `request_shutdown`
  # without `wait_for_shutdown`. The engine's own word that its shutdown
  # completed is enough; until then the engine stays and destroy is NOT_READY.
  let remoteClosed =
    h.startAttempted and (e == nil or h.shutdownDone or e.shutdownCompletedNow())
  if remoteClosed:
    h.closeRemote()
  withLock h.lock:
    if h.startAttempted:
      if h.engine == nil:
        if not h.shutdownDone:
          # [IMPL] R2: a start that failed before the engine existed.
          return answer(ecNotReady, "the Runtime has not shut down")
      else:
        if not remoteClosed:
          return answer(ecNotReady, "the Runtime has not shut down")
        h.engine.tryClose().isOkOr:
          return answer(ecNotReady, error.message)
        when defined(lcnTestHooks):
          if h.remote != nil or h.remoteRc != nil:
            discard engineFreedBeforeRemote.fetchAdd(1)
        h.engine = nil
  # [G1001] Before any start nothing remote ran; after one, the remote parts
  # closed above, before the engine was freed. A repeat is a no-op.
  h.closeRemote()
  freeRemoteSrc(h.remoteSrc)
  h.remoteSrc = nil
  freeRemote(h.stoppedRemote, h.stoppedRemoteRc)
  h.stoppedRemote = nil
  h.stoppedRemoteRc = nil
  # [C9] Every instance is destroyed: no thread reads the wiring or the facts.
  if h.wired != nil:
    unwireAuthority($h.wired)
    deallocShared(h.wired)
  freeSharedFacts(h.facts)
  if h.evidence != nil:
    clear(h.evidence.key)
    freeShared(h.evidence)
  when InProcessRemote:
    if h.inProcSign != nil:
      `=destroy`(h.inProcSign[])
      freeShared(h.inProcSign)
      h.inProcSign = nil
    if h.inProcExposure != nil:
      closeInProcExposureSink(h.inProcExposure)
      h.inProcExposure = nil
    if h.inProcCred != nil:
      if h.inProcCred.key != nil:
        h.inProcCred.key.free()
      wipe(h.inProcCred.certificate)
      `=destroy`(h.inProcCred[])
      freeShared(h.inProcCred)
      h.inProcCred = nil
  if h.producer != nil:
    deallocShared(h.producer)
  freeBindings(h.bindings)
  if h.config != nil:
    deallocShared(h.config)
  deinitCond(h.cond)
  deinitLock(h.lock)
  # [IMPL] `deallocShared` frees the object's own bytes only: the managed fields
  # (the remote hooks' certificate and test key) are destroyed first, as
  # `closeRemoteSupervisor` does with its copy. The engine is nil by now.
  `=destroy`(h[])
  deallocShared(h)
  answer(ecOk)

# Call audit (in-process hosts) ----------------------------------------------------------

proc auditRecords*(rt: ptr LogosRuntimeHandle): seq[RetainedRecord] =
  ## [SPEC CA l.1202, l.1374; I85] The retained call records, oldest first,
  ## each with its index; none before `start`. In-process only: Tier 4 has no
  ## C export.
  let e = engineOf(rt)
  if e == nil:
    return
  e.audit.records

proc runtimeDiagnosticsAfter*(
    rt: ptr LogosRuntimeHandle, cursor: uint64
): tuple[entries: seq[Diagnostic], overwritten: uint64] =
  ## [SPEC RUNTIME l.1149; IMPL-DECISION G304; I95 amended 2026-11-16]
  ## In-process hosts only (no C export, as `auditRecords`): the retained
  ## diagnostics after `cursor` (the serial of the last one read; 0: none),
  ## oldest first, each one line, and how many after `cursor` the Runtime's
  ## ring (`MaxDiagnostics`) dropped before this read. Nothing before `start`.
  ## logosd drains them into its log (DAEMON.md §12).
  let e = engineOf(rt)
  if e == nil:
    return
  e.diagnosticsAfter(cursor)

proc exportCallEvidence*(
    rt: ptr LogosRuntimeHandle, recordIndex: uint64
): Result[seq[byte], string] =
  ## [SPEC CA l.1360-1372; CAP-0415 to CAP-0418; I85] The protected export
  ## integration (docs/HOST-CONFIG.md): a container for the retained record
  ## `recordIndex`, complete and with no proofs, signed with the configured
  ## evidence key; its producer is this Runtime's identity. Calling it is the
  ## host's authorization to disclose the complete record; a record no longer
  ## retained cannot be exported. The container never authorizes anything
  ## (CAP-0256).
  if rt == nil:
    return err("runtime is null")
  let h = hostOf(rt)
  if h.evidence == nil:
    return err("call_audit.evidence is not configured")
  let e = engineOf(rt)
  if e == nil or h.producer == nil:
    return err("the Runtime has not started")
  let rec = e.audit.retainedAt(recordIndex).valueOr:
    return err("no retained call record has index " & $recordIndex)
  var signer = newEvidenceSigner(
    h.evidence.kid.toOpenArray(0, h.evidence.kidLen - 1), $h.producer, h.evidence.key
  ).valueOr:
    return err(error)
  result = signer.exportRecord(
    rec.bytes,
    commonSchema = rec.commonSchema,
    authoritySchemaRoot = rec.authoritySchemaRoot,
  )
  clear(signer)

# Package-backed selection & protected grants (in-process hosts) -------------------------

proc runtimeSetPackagePin*(
    rt: ptr LogosRuntimeHandle,
    module, package, version: string,
    placement: string,
    persistentState = true,
): LogosResult =
  ## [5-8 D1(b); G1139; D1-C1; RUNTIME l.3490] In-process hosts only: pins
  ## `module` to exact `package@version` and `placement` (`"process"` or
  ## `"sandbox"`) for subsequent `create_module` calls.
  entry()
  if rt == nil:
    return answer(ecInvalidParams, "runtime is null")
  let e = engineOf(rt)
  if e == nil:
    return answer(ecNotReady, "the Runtime has not started")
  e.setPackagePin(module, package, version, placement, persistentState).isOkOr:
    return answer(error.code, error.message)
  answer(ecOk)

proc runtimeClearPackagePin*(rt: ptr LogosRuntimeHandle, module: string): LogosResult =
  ## [5-8 D1(b); RUNTIME l.3490] In-process hosts only: clears the runtime pin
  ## for `module`. Never alters existing instances.
  entry()
  if rt == nil:
    return answer(ecInvalidParams, "runtime is null")
  let e = engineOf(rt)
  if e == nil:
    return answer(ecNotReady, "the Runtime has not started")
  e.clearPackagePin(module).isOkOr:
    return answer(error.code, error.message)
  answer(ecOk)

proc runtimeInstanceHandoff*(
    rt: ptr LogosRuntimeHandle, instance: string
): Result[InstanceHandoffInfo, EngineError] =
  ## [5-8; logosd Option 2; G1139] In-process hosts only: returns verified
  ## package-backed handoff facts (package, version, placement, signer,
  ## manifest commitment, contracts, providerId) for `instance`.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.instanceHandoff(instance)

proc runtimeSetHostProgram*(
    rt: ptr LogosRuntimeHandle, module: string, program: Opt[string]
): Result[void, EngineError] =
  ## [IMPL-DECISION G1126] In-process hosts only (not exported in
  ## `liblogos_runtime`): `module`'s Module Hosts started afterwards (starts,
  ## restarts, created instances) run `program`, which `host_programs` must
  ## define; none removes the module's assignment. Module-wide only: an
  ## instance's assignment stays the configuration's. A running host keeps its
  ## program, and nothing is written: the caller writes the configuration
  ## entry too, which is the truth after a restart. Anything refused changes
  ## nothing.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.setHostProgram(module, program)

proc runtimeSetHostChannel*(
    rt: ptr LogosRuntimeHandle,
    name, module, targetModule: string,
    targetInstance: Opt[string] = Opt.none(string),
    requireDisplay = false,
): Result[void, EngineError] =
  ## [IMPL-DECISION G1132; C2-C5] In-process hosts only (not exported in
  ## `liblogos_runtime`): upserts a module-wide host channel rule for subsequent
  ## `Ready` transitions (does not retroactively push to already-running pairs).
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  var rule: HostChannelRule
  rule.name = name
  rule.module = module
  rule.targetModule = targetModule
  if targetInstance.isSome:
    rule.targetInstance = Opt.some(targetInstance.get)
  rule.requireDisplay = requireDisplay
  e.setHostChannel(rule)

proc runtimeRemoveHostChannel*(
    rt: ptr LogosRuntimeHandle, name, module: string
): Result[void, EngineError] =
  ## [IMPL-DECISION G1132; C2-C5] In-process hosts only (not exported in
  ## `liblogos_runtime`): removes module-wide host channel rules matching
  ## `(name, module)`.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.removeHostChannel(name, module)

proc runtimeSetResourceFolder*(
    rt: ptr LogosRuntimeHandle, module: string, path: Opt[string]
): Result[void, EngineError] =
  ## [IMPL-DECISION G1133; C2-C5] In-process hosts only (not exported in
  ## `liblogos_runtime`): sets or clears `module`'s read-only packaged resource
  ## folder for future sandboxed starts.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.setResourceFolder(module, path)

proc runtimeUpdateHostGroup*(
    rt: ptr LogosRuntimeHandle, def: HostGroupDef
): Result[uint64, EngineError] =
  ## [AMEND RUNTIME §5.3; D32] In-process hosts only (not exported in
  ## `liblogos_runtime`): validates and upserts a host-group definition,
  ## invalidates cached execution decisions for the group, and triggers an
  ## enforcement stop on any live/starting member no longer admitted.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.updateHostGroup(def)

proc runtimeRemoveHostGroup*(
    rt: ptr LogosRuntimeHandle, name: string
): Result[uint64, EngineError] =
  ## [AMEND RUNTIME §5.3; D32] In-process hosts only (not exported in
  ## `liblogos_runtime`): removes host-group `name`, invalidates cached
  ## execution decisions for it, and triggers an enforcement stop on every
  ## live/starting member of the group.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.removeHostGroup(name)

proc runtimeHostGroupStatus*(
    rt: ptr LogosRuntimeHandle, name: string
): Result[HostGroupLiveStatus, EngineError] =
  ## [IMPL-DECISION G1248; D2-C4] In-process hosts only (not exported in
  ## `liblogos_runtime`): returns authoritative live status and exact
  ## per-instance `managedInstances` for host group `name`.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.hostGroupStatus(name)

proc runtimeForceStopHostGroup*(
    rt: ptr LogosRuntimeHandle, name: string
): Result[bool, EngineError] =
  ## [IMPL-DECISION G1248; D2-C2] In-process hosts only (not exported in
  ## `liblogos_runtime`): marks every live/starting member of `name`
  ## `inStopped` (`keepIntent = false`), terminates the shared GroupHost with
  ## `operatorGroupStop = true` so members finish cleanly in `msUnloaded`
  ## (never `msError`), and awaits confirmed OS process reap before returning.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.forceStopHostGroup(name)

proc runtimeWithdrawRequest*(
    rt: ptr LogosRuntimeHandle, instance: string, revision: uint64
): Result[bool, EngineError] =
  ## [IMPL-DECISION G1499] In-process hosts only (not exported in `liblogos_runtime`), for
  ## a supervisor that must not end a start that somebody asked for: stops `instance`, as
  ## `stop_module` does, only if its start is requested, its execution revision is still
  ## the `revision` that the caller read, and no start or recovery of it is under way.
  ## True: it was stopped and its request is gone. False: nothing was changed.
  ## MODULE_ERROR: it was stopped, but that could not be written; the next write that
  ## succeeds holds it, and shows it. It asks no authority, as `runtimeForceStopHostGroup`
  ## asks none.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.withdrawRequest(instance, revision)

proc runtimeSetHostGroupHook*(
    rt: ptr LogosRuntimeHandle, hook: HostGroupEventHook, userData: pointer
): Result[void, EngineError] =
  ## [IMPL-DECISION G1248] In-process hosts only (not exported in
  ## `liblogos_runtime`): sets or clears the non-blocking host-group lifecycle
  ## event hook (`hgeHostEnded`, `hgeMemberFailed`). Safe to call before or
  ## after `runtimeStart`.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let h = hostOf(rt)
  var e: Engine = nil
  withLock h.lock:
    h.hostGroupEventHook = hook
    h.hostGroupEventData = userData
    e = h.engine
  if e != nil:
    return e.setHostGroupHook(hook, userData)
  ok()

proc runtimeUpgradeInstance*(
    rt: ptr LogosRuntimeHandle, request: UpgradeRequest
): Result[Upgraded, UpgradeRefused] =
  ## [SPEC RUNTIME l.3762; IMPL-DECISION G1505] In-process hosts only (not exported in
  ## `liblogos_runtime`): makes a new instance of a module on a package and moves the state
  ## of one named retired instance into it, in one write. The package is the state's own,
  ## under `requireSigner`, at a version that is not below one started on that state.
  ## Nothing else of the retired instance comes with it. It asks no authority: who may ask
  ## for it is the host's to decide.
  if rt == nil:
    return err(UpgradeRefused(error: engineError(ecInvalidParams, "runtime is null")))
  let e = engineOf(rt)
  if e == nil:
    return
      err(UpgradeRefused(error: engineError(ecNotReady, "the Runtime has not started")))
  e.upgradeInstance(request)

proc runtimeReplacementOf*(
    rt: ptr LogosRuntimeHandle, source: string
): Result[Opt[string], EngineError] =
  ## [IMPL-DECISION G1505] In-process hosts only: the live instance that the state of the
  ## retired `source` was moved into, if any. It answers what an `UpgradeRefused.unknown`
  ## left open, also in a later run.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.replacementOf(source)

proc runtimeRetiredStates*(
    rt: ptr LogosRuntimeHandle, module = ""
): Result[seq[RetiredState], EngineError] =
  ## [IMPL-DECISION G1505] In-process hosts only: what the retired instances of `module`
  ## left, in the order in which they were retired; without `module` of all, also of those
  ## that a build before G1504 retired, whose module nobody knows.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.retiredStates(module)

proc runtimeInstanceFacts*(
    rt: ptr LogosRuntimeHandle, instance: string
): Result[StateFacts, EngineError] =
  ## [IMPL-DECISION G1505] In-process hosts only: what a retirement of the live `instance`
  ## would keep of it, so that a host can tell before it whether the state could be moved.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.instanceFacts(instance)

proc runtimeReplaceProtectedInput*(
    rt: ptr LogosRuntimeHandle, instance: string, data: openArray[byte]
): Result[void, EngineError] =
  ## [G965] In-process hosts only (not exported in `liblogos_runtime`):
  ## atomically replaces `instance`'s protected realization input bytes while
  ## the instance is `unloaded` with no active transition or stop in flight, so
  ## the next `start_module` delivers the updated input.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.replaceProtectedInput(instance, data)

proc runtimeIssueProtectedGrant*(
    rt: ptr LogosRuntimeHandle,
    source: string,
    target: Address,
    scopes: seq[Scope],
    expiresAt: Opt[uint64] = Opt.none(uint64),
    commitment: Opt[CommitmentRequirements] = Opt.none(CommitmentRequirements),
): Result[Grant, CaError] =
  ## [SPEC CA l.688; 5-8] In-process hosts only: issues a protected grant via
  ## the Runtime's wired Capability Authority (`Authority.issueProtected`).
  if rt == nil:
    return err(caError(CaCode.Invalid_request))
  let h = hostOf(rt)
  var dir = ""
  withLock h.lock:
    if h.wired != nil:
      dir = $h.wired
  if dir.len == 0:
    return err(caError(CaCode.Authority_unavailable))
  issueProtectedFor(dir, source, target, scopes, expiresAt, commitment)

proc runtimeRevokeProtectedGrant*(
    rt: ptr LogosRuntimeHandle, source, grantId: string, reason = Opt.none(string)
): Result[Grant, CaError] =
  ## [SPEC CA l.688; 5-8] In-process hosts only: revokes a protected grant via
  ## the Runtime's wired Capability Authority (`Authority.revokeProtected`).
  if rt == nil:
    return err(caError(CaCode.Invalid_request))
  let h = hostOf(rt)
  var dir = ""
  withLock h.lock:
    if h.wired != nil:
      dir = $h.wired
  if dir.len == 0:
    return err(caError(CaCode.Authority_unavailable))
  revokeProtectedFor(dir, source, grantId, reason)

type
  RemoteTrustAction* = enum
    ## [SPEC CA §3.4] What a change does to one remote trust record.
    rtaProvision = "provision" ## active trust where no active record is in effect
    rtaRefresh = "refresh" ## an active record replaces an active one
    rtaRevoke = "revoke" ## a revoked record

  RemoteTrustChange* = object
    runtimeId*, profile*: string ## the record's key
    action*: RemoteTrustAction

proc runtimeAuthorizeRemoteTrust*(
    rt: ptr LogosRuntimeHandle, consumer: string, changes: openArray[RemoteTrustChange]
): Result[void, EngineError] =
  ## [SPEC RUNTIME l.1733; CA §3.4; G1363] In-process hosts only: asks the
  ## authority once per change, with its `remote_trust_scope`, for the running
  ## module instance `consumer` of this Runtime. Changes nothing. The first
  ## refusal answers for all: NOT_AUTHORISED when the authority does not allow
  ## the change, NOT_READY when it gives no decision, INVALID_PARAMS for an
  ## instance that is not running, a malformed key or a record of this Runtime.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  for c in changes:
    if not isRuntimeId(c.runtimeId):
      return err(
        engineError(
          ecInvalidParams, "not a lowercase UUIDv4 Runtime id: " & c.runtimeId
        )
      )
    if c.profile.len notin 1 .. 128:
      return err(engineError(ecInvalidParams, "a transport profile has 1..128 bytes"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  for c in changes:
    ?e.authorizeRemoteTrust(consumer, c.runtimeId, c.profile, $c.action)
  ok()

proc runtimeUpdateRemoteTrust*(
    rt: ptr LogosRuntimeHandle, snapshot: openArray[byte]
): Result[void, EngineError] =
  ## [SPEC TRANSPORT §8.4; RUNTIME §9.3.7] In-process hosts only: validates and
  ## applies a live protected `lcn.rch_snapshot` trust update to the running
  ## remote listeners, targets, inbound RC verifier, and outbound source actor,
  ## immediately closing open connections whose peer SPKI or trust anchor is no
  ## longer authorized while preserving unaffected connections. [G1364] An error
  ## of one part (the authority, the engine) is reported once every part was
  ## told: the others apply the new trust, and what the failed one still holds
  ## admits nothing they refuse. The caller must not go back to the old trust.
  ## Nor may it let two calls overlap: the parts are told one after the other,
  ## and could end with different trust.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let msg = LcnRchMessage.decode(snapshot).valueOr:
    return
      err(engineError(ecInvalidParams, "remote snapshot does not decode: " & error))
  if msg.kind != LcnRchMessageKind.lcn_Rch_snapshot:
    return
      err(engineError(ecInvalidParams, "remote snapshot is not an lcn.rch_snapshot"))
  let parsed = snapshotOf(msg.arm_lcn_Rch_snapshot).valueOr:
    return err(engineError(ecInvalidParams, "remote snapshot does not check: " & error))
  var enrolled: seq[string]
  for id in parsed.runtimes(TlsTcpProfile):
    let rec = parsed.record(id, TlsTcpProfile)
    if rec.isSome and rec.get.status == rsActive:
      enrolled.add(id)
  var openTrusted: seq[string]
  for id in parsed.runtimes(TlsOpenTcpProfile):
    let rec = parsed.record(id, TlsOpenTcpProfile)
    if rec.isSome and rec.get.status == rsActive:
      openTrusted.add(id)
  let h = hostOf(rt)
  var
    e: Engine = nil
    dir = ""
    sup: RemoteSupervisor = nil
    rrc: RemoteRc = nil
    rsrc: RemoteSrc = nil
  withLock h.lock:
    if h.engine == nil:
      return err(engineError(ecNotReady, "the Runtime has not started"))
    e = h.engine
    if h.wired != nil:
      dir = $h.wired
    sup = h.remote
    rrc = h.remoteRc
    rsrc = h.remoteSrc
  if sup == nil:
    return err(engineError(ecNotReady, "remote transport is not active"))
  # [SPEC RUNTIME §9.3.7; RDC-F4] Serialize `enrolled` update onto the CA actor
  # queue before refreshing inbound/outbound remote state and evicting revoked
  # forwarded consumers from the engine cache, active routes, and RC subs.
  var first = Result[void, EngineError].ok()
  if dir.len > 0:
    var told = updateEnrolledFor(dir, enrolled)
    when defined(lcnTestHooks):
      if h.refuseEnrolled.load:
        told = Result[void, string].err("refused by a test")
    if told.isErr:
      first = err(
        engineError(
          ecNotReady, "the authority did not take the enrolled Runtimes: " & told.error
        )
      )
  let snapCopy = @snapshot
  if rrc != nil:
    rrc.updateTrust(snapCopy)
  if rsrc != nil:
    rsrc.updateTrust(enrolled, openTrusted)
  # [IMPL-DECISION G1457] The engine before the supervisor, whose processes close
  # the connections: the handles of their routes have the cause then.
  let engineTold = e.updateRemoteEnrolled(enrolled, openTrusted)
  if engineTold.isErr and first.isOk:
    first = engineTold
  sup.updateTrust(snapCopy)
  first

proc runtimeReplacePolicy*(
    rt: ptr LogosRuntimeHandle, policy: openArray[byte]
): Result[uint64, EngineError] =
  ## [SPEC CA §8 l.939-960; RDC-F1] Replaces the active Capability Authority
  ## policy live, returning the new policy revision. Emits provably complete
  ## `affected_executions` (or omits it fail-closed) on `policy_changed`.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let h = hostOf(rt)
  var dir = ""
  withLock h.lock:
    if h.engine == nil:
      return err(engineError(ecNotReady, "the Runtime has not started"))
    if h.wired != nil:
      dir = $h.wired
  if dir.len == 0:
    return err(engineError(ecNotReady, "capability authority is not configured"))
  replacePolicyFor(dir, policy).mapErr(
    proc(msg: string): EngineError =
      if msg.startsWith("authority-unavailable"):
        engineError(ecNotReady, msg)
      else:
        engineError(ecInvalidParams, msg)
  )

proc runtimePolicyRevision*(rt: ptr LogosRuntimeHandle): Result[uint64, EngineError] =
  ## [SPEC CA §8] Returns the live Capability Authority's current policy revision.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let h = hostOf(rt)
  var dir = ""
  withLock h.lock:
    if h.engine == nil:
      return err(engineError(ecNotReady, "the Runtime has not started"))
    if h.wired != nil:
      dir = $h.wired
  if dir.len == 0:
    return err(engineError(ecNotReady, "capability authority is not configured"))
  policyRevisionFor(dir).mapErr(
    proc(msg: string): EngineError =
      engineError(ecNotReady, msg)
  )

proc runtimeInvalidatePackageTrust*(
    rt: ptr LogosRuntimeHandle, trustBytes: openArray[byte]
): Result[void, EngineError] =
  ## [SPEC PM §4.1 l.407-410; AMEND RUNTIME §5.3 l.337; RDC-F3] Validates
  ## `trustBytes` (`logos-core-nim.trust.v2`) and invalidates withdrawn package
  ## signers on the Runtime engine thread (clearing `activeSigner`, aborting
  ## withdrawn in-flight handoffs, stopping unadmitted `[D32]` grouped members,
  ## and re-evaluating/revoking signer-dependent executions and routes). Call
  ## AFTER stopping `package_manager` so no concurrent handoff can race.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let doc = decodeTrust(trustBytes).valueOr:
    return err(engineError(ecInvalidParams, "package trust does not decode: " & error))
  discard acceptedSigning(doc).valueOr:
    return err(engineError(ecInvalidParams, "package trust does not check: " & error))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.invalidatePackageTrust(trustBytes)

proc runtimeInvalidatePackageTrust*(
    rt: ptr LogosRuntimeHandle, acceptedTrust: LcnPackageTrust
): Result[void, EngineError] =
  ## [SPEC PM §4.1 l.407-410; RDC-F3] Overload accepting a typed
  ## `LcnPackageTrust` value.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let bytes = encode(acceptedTrust).valueOr:
    return err(engineError(ecInvalidParams, "package trust does not encode: " & error))
  runtimeInvalidatePackageTrust(rt, bytes)

proc runtimeSetOpenAdmissionEnabled*(
    rt: ptr LogosRuntimeHandle, enabled: bool
): Result[void, EngineError] =
  ## [SPEC RUNTIME §9.3.9 l.2901-2904] Toggles the Runtime-wide Open Admission
  ## switch live; turning off immediately blocks new admissions and withdraws
  ## active ones (`authority-revoked`) without affecting Mutual Enrollment.
  ## [G1365] Before `start` the value is kept, and is in force before any listener
  ## opens. An error means that the switch did not change.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let h = hostOf(rt)
  var e: Engine
  withLock h.lock:
    if h.engine == nil:
      if h.shutdownRequested:
        return err(engineError(ecNotReady, "shutdown has been requested"))
      h.openAdmissionOff = not enabled
      return ok()
    e = h.engine
  e.setOpenAdmissionEnabled(enabled)

proc runtimeOpenAdmissionEnabled*(rt: ptr LogosRuntimeHandle): bool =
  ## [SPEC RUNTIME §9.3.9] Reports whether Runtime-wide Open Admission is
  ## enabled; before `start`, what it will start with. False for a null handle.
  if rt == nil:
    return false
  let h = hostOf(rt)
  var e: Engine
  withLock h.lock:
    if h.engine == nil:
      return not h.openAdmissionOff
    e = h.engine
  e.openAdmissionEnabled()

proc runtimeAddFacade*(
    rt: ptr LogosRuntimeHandle, facade: RemoteFacadeConfig
): Result[void, EngineError] =
  ## [SPEC RUNTIME §9.3.10; RDC-F5] Registers a remote-module facade live.
  ## Enforces Mutual Runtime Enrollment (`logos.remote.tls-tcp`), collision,
  ## and tombstone guards.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.addFacade(facade)

proc runtimeRemoveFacade*(
    rt: ptr LogosRuntimeHandle, provider: string
): Result[void, EngineError] =
  ## [SPEC RUNTIME §9.3.9 l.2953, §9.3.10; RDC-F5] Removes a remote-module
  ## facade live, stopping any dedicated target process, cleaning exports/cache/
  ## routes, emitting `inventory_changed`, and tombstoning `provider`.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.removeFacade(provider)

proc runtimeSetRouting*(
    rt: ptr LogosRuntimeHandle, rules: seq[RoutingRule]
): Result[void, EngineError] =
  ## [SPEC RUNTIME §4.2.1 l.909; RDC-F5] Replaces routing rules for subsequent
  ## route establishments only; never retargets existing routes or handles.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.setRouting(rules)

proc runtimeSetOrdering*(
    rt: ptr LogosRuntimeHandle, ordering: seq[(string, string)]
): Result[void, EngineError] =
  ## [SPEC RUNTIME §3.7; RDC-F5] Replaces lifecycle ordering rules after
  ## checking system-instance guards and acyclicity.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.setOrdering(ordering)

proc runtimeSetStopDeadline*(
    rt: ptr LogosRuntimeHandle,
    module = "",
    instance = "",
    deadlineMs: Opt[uint64] = Opt.none(uint64),
): Result[void, EngineError] =
  ## [SPEC RUNTIME §10.2; RDC-F5] Updates default, module, or instance stop
  ## deadline for subsequent explicit and enforcement stops.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.setStopDeadline(module, instance, deadlineMs)

proc runtimeRegisterDeclaration*(
    rt: ptr LogosRuntimeHandle, decl: ModuleDeclaration
): Result[void, EngineError] =
  ## [SPEC CFG §7 l.256-260; RDC-F5] Registers a new non-package declaration
  ## for future `create_module` calls; strictly rejects mutating existing ones.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.registerDeclaration(decl)

proc runtimeUpdateOrchestration*(
    rt: ptr LogosRuntimeHandle, settings: OrchestratorSettings
): Result[void, EngineError] =
  ## [RDC-F5] Protected live orchestration update: validates `settings`, pushes
  ## them directly to the operational `lcn_orchestrator` worker, and
  ## stages the same value as the stored orchestrator configuration, for its next
  ## start (keeping S5's denial of raw RC `update_configuration` on
  ## `OrchestratorModule` intact). [G1366] The running orchestrator so follows a
  ## staged value: a known deviation from CONFIG l.120.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  let bytes = encodeSettings(settings).valueOr:
    return err(engineError(ecInvalidParams, "orchestration settings: " & error))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  let rid = e.runtimeInstanceId()
  updateOrchestratorSettings(rid, settings).isOkOr:
    return err(engineError(ecNotReady, error))
  e.updateProvisionedConfig("", bytes)

proc runtimeUpdateProvisionedConfiguration*(
    rt: ptr LogosRuntimeHandle, instance: string, configuration: openArray[byte]
): Result[void, EngineError] =
  ## [SPEC CONFIG §4 l.139-142, §6; G1366] Protected host input (no Runtime
  ## Control path): one complete value for `instance`, which the host
  ## configuration declares. It is stored as the staged value,
  ## `protected-provisioning`: the running realization keeps the current one,
  ## and the next start of the instance, whoever requests it and for whatever
  ## reason, uses the new one without any `apply_configuration`. The value given
  ## last, while the next start would still use it, changes nothing. The host
  ## writes its own configuration file first: a value there that differs from
  ## the last one accepted is staged at the next start of the Runtime (G141).
  ## INVALID_PARAMS: a null handle, an instance the host configuration does not
  ## declare (or the orchestration instance, which has
  ## `runtimeUpdateOrchestration`), one without a configuration, or a value its
  ## schema does not admit. NOT_READY: not started, or shutting down.
  ## MODULE_ERROR: not written, or no room for it; nothing changed.
  if rt == nil:
    return err(engineError(ecInvalidParams, "runtime is null"))
  if instance.len == 0:
    return err(engineError(ecInvalidParams, "no instance is named"))
  let e = engineOf(rt)
  if e == nil:
    return err(engineError(ecNotReady, "the Runtime has not started"))
  e.updateProvisionedConfig(instance, configuration)
