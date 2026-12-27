## The realizer: the in-process ABI caller for the two direct strategies
## (LOADER §3-§7, §9-§11; DECISIONS I89). Since Tier 4b step 4b-1 it serves two
## mechanisms:
##
## - the Module Loader instance `logos_module_loader` keeps one, on its own
##   thread (`loader/core.nim`), and realizes every other module instance
##   through it when the Runtime calls the Loader's contract;
## - the Runtime's bootstrap mechanism keeps one whose only static
##   registration is the Loader's own, and realizes the Loader instance
##   through it (RUNTIME l.203, l.1554; BCP l.292; G57).
##
## A realizer is shaped like the Loader contract (realize, release,
## get_status, its descriptors, records and error codes). Its strategy
## drivers say what it can realize (`StrategyDriver`, §4): the two direct
## strategies by default; a strategy without a driver, `hosted_dynamic` in
## 4b-1, is refused with `unsupported-strategy` before any artifact code is
## loaded, and `force` with `invalid-request` (§4, §9).
##
## Direct realization is the ABI caller (§6): it binds the module code once per
## static registration or per verified artifact (`native.nim`, `artifact.nim`),
## initializes one context per module instance, and calls `_MODULE_destroy`
## exactly once on release. Bindings and libraries are kept for the realizer's
## lifetime (RUNTIME §2.2; TF-03).
##
## [IMPL-DECISION G250] No failed realization is retained at `realize`: every
## direct realization failure is cleaned up before `realize` returns, and what
## a module that broke the init contract left behind (a failure status with a
## context) cannot be cleaned by the Loader at all, so it is never destroyed
## (I88). The one failed realization retained is an indeterminate live
## configuration (§8): it stays, failed, until it is released.
## The configuration handoff (CONFIG §6; I87) carries the encoded
## `configuration_input` into `_MODULE_init`; a request without one gets the
## absent representation (INTERFACE l.3945).
## [IMPL] A realizer is owned by one thread; calls on it are serialized, which
## gives LOADER §11's per-instance total order. Module code runs in separate
## phases (`runBind`, `initModule`, a `Teardown`, an `ApplyHook`) that take
## plain values only, so the owner can run them on other threads while its
## own keeps serving requests; `realize` and `release` run every phase on the
## calling thread.

{.push raises: [].}

import std/[os, strutils, sysrand, tables]
import results
import logos_sdk_common/abi/[checks, types]
import logos_sdk_common/cbor
import logos_sdk_common/cbor/utf8
import logos_sdk_common/base/utf8clip
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/[accept, names, outcome, surface]
import logos_sdk_common/pins
import ./[artifact, config, native]
from ../directstatic import DirectStaticOnly, DirectStaticRule

export artifact, native

const
  MaxInstanceIdBytes* = 128 ## [SPEC RUNTIME §8] `module_instance_id`
  MaxAssignmentIdBytes* = 128 ## [SPEC RUNTIME §8] `module_state_assignment_id`
  MaxArtifactIdBytes* = 128 ## [SPEC LOADER §3]
  MaxLocalPathBytes* = 4096 ## [SPEC LOADER §3]
  MaxLoaderMessageBytes* = 512 ## [SPEC LOADER §10]
  HostedPlacements* = ["process", "sandbox", "container"] ## [SPEC LOADER §3]

type
  Strategy* = enum
    stDirectStatic = "direct_static"
    stDirectDynamic = "direct_dynamic"
    stHostedDynamic = "hosted_dynamic"

  RealizationDescriptor* = object
    ## [SPEC LOADER §3] `logos.module_loader.realization_descriptor`
    strategy*: Strategy
    module*: string
    binding*: string ## `static_binding.binding` (direct_static)
    artifact*: ArtifactRecord ## direct_dynamic and hosted_dynamic
    placement*: string ## hosted_dynamic

  LoaderErrorCode* = enum
    ## [SPEC LOADER §10] `logos.module_loader.error_code`
    lecInvalidRequest = "invalid-request"
    lecUnsupportedStrategy = "unsupported-strategy"
    lecArtifactUnavailable = "artifact-unavailable"
    lecArtifactIntegrityFailed = "artifact-integrity-failed"
    lecAbiInvalid = "abi-invalid"
    lecRealizationFailed = "realization-failed"
    lecInstanceConflict = "instance-conflict"
    lecRealizationNotFound = "realization-not-found"
    lecConfigurationRejected = "configuration-rejected"

  LoaderError* = object
    ## [SPEC LOADER §10] `logos.module_loader.error`, plus what the module's own
    ## failure status said, for the Runtime's diagnostics only.
    code*: LoaderErrorCode
    message*: string ## at most 512 bytes; names no host path
    cause*: Opt[AbiFailure]

  DeclareContractFn* = proc(
    publishUserData: pointer,
    root: ptr ContractRoot,
    schema: ptr UncheckedArray[uint8],
    schemaLen: csize_t,
  ) {.cdecl, gcsafe, raises: [].}
    ## [SPEC INTERFACE l.3351; DECISIONS I106] Before `_MODULE_init`: one
    ## contract the module's validated call surface exposes (its primary or an
    ## implemented interface), as its `logos.schema_response` construction
    ## input, for the publish callback's check. Borrowed for the call.

  InitServices* = object
    ## [SPEC LOADER §6 steps 5-6] The instance-bound bindings the Runtime
    ## supplies: they must stay valid until `_MODULE_destroy` returns.
    runtimeControl*: ptr LogosRuntimeControlBinding
    publish*: LogosPublishFn
    publishUserData*: pointer
    invocationAccess*: LogosInvocationAccess
    declareContract*: DeclareContractFn
      ## [DECISIONS I106] nil: the publish callback needs no contracts (a
      ## Module Host keeps its own; test doubles)

  ConfigurationHandoff* = object
    ## [SPEC LOADER §5.2, §6; CONFIG §6] The attempt's configuration snapshot:
    ## one deterministic `configuration_input` and what the binding must
    ## provide for it. Never copied into a realization record or a Loader
    ## error (LDR-0045, LDR-0149).
    input*: Blob
      ## the encoded input, owned by the attempt (the engine drops it once
      ## `_MODULE_init` has returned); borrowed here
    live*: bool ## the binding declares live reconfiguration
    commitment*: SchemaRoots
    valueRevision*: uint64

  RealizeRequest* = object ## [SPEC LOADER §6] `logos.module_loader.realize_request`
    moduleInstance*: string
    descriptor*: RealizationDescriptor
    state*: Opt[string] ## `state.assignment`
    services*: InitServices
    configuration*: Opt[ConfigurationHandoff]
    protectedDigest*: string
      ## [G400] the hex BLAKE3-256 of the attempt's protected realization
      ## input, part of the private handoff L l.368-370 compares; empty: none
    sandboxDigest*: string
      ## [Track B; B-C3] the hex BLAKE3-256 of the canonical sandbox permission
      ## snapshot, part of the private handoff L l.368-374 compares; empty: none
    hostGroup*: Opt[string]
      ## [AMEND LOADER §6] optional host-group name (`process` placement only)
    groupDefRev*: uint64
      ## [AMEND LOADER §6.1] SharedGroupRegistry revision checked by Loader

  RealizationStatus* = enum
    rsActive = "active"
    rsFailed = "failed"

  Realization* = ref object
    ## [SPEC LOADER §7] One retained realization and what the ABI caller keeps
    ## for it: the shared binding and the instance's context.
    id*: string
    moduleInstance*: string
    status*: RealizationStatus
    failure*: LoaderError
    binding*: ref NativeBinding
    context*: ptr LogosModuleContext ## nil once destruction has begun
    stateDir*: Opt[string]
    live*: bool ## [SPEC LOADER §8] its startup handoff declared live reconfiguration
    initCommitment*: Opt[SchemaRoots]
      ## [SPEC CONFIG §8 l.301] the schema commitment of the configuration it
      ## was initialized with; none without a configuration
    hosted*: bool
      ## [plan §2.5] a `hosted_dynamic` realization: its context lives in a
      ## Module Host, reached through `host`
    host*: pointer
      ## the `hostsup.Host` of a hosted realization (opaque here); nil once its
      ## release has begun
    hostGroup*: Opt[string] ## [AMEND LOADER §6.1] group name if group-hosted
    groupHost*: pointer ## [AMEND LOADER §6.1] `hostsup.GroupHost`
    pendingForce*: bool ## [AMEND LOADER §9] force release recorded as pending
    surface*: Opt[seq[byte]] ## a hosted provider's exact call surface
    key: string
    releasing: bool ## `_MODULE_destroy` has been handed out
    applying: bool
      ## [SPEC LOADER §11] `_MODULE_apply_configuration` has been handed out
      ## and has not returned

  RealizationRecord* = object
    ## [SPEC LOADER §7] The public record: no descriptor, handoff or path.
    realization*: string
    moduleInstance*: string
    status*: RealizationStatus
    callSurface*: Opt[seq[byte]] ## an active provider realization only
    failure*: Opt[LoaderError]

  Capabilities* = object ## [SPEC LOADER §4] `logos.module_loader.capabilities`
    directStatic*: bool
    directDynamic*: bool
    hostedPlacements*: seq[string]
    hostedHostGroups*: bool ## [AMEND LOADER §4] `hosted_dynamic.host_groups`
    forceRelease*: bool

  DriverKind* = enum
    dkInProcess
      ## bound and initialized in this process (the direct strategies): the
      ## phases below
    dkHosted
      ## [plan §2.5] started, initialized, applied and released in a Module
      ## Host the Loader's caller drives (`skHosted`)

  StrategyDriver* = object
    ## [SPEC LOADER §4; plan §2.15] One strategy this realizer can satisfy in
    ## full. `capabilities` is computed from the registered drivers, so a
    ## strategy is advertised exactly when a driver serves it.
    strategy*: Strategy
    kind*: DriverKind
    placements*: seq[string] ## the hosted placements served (hosted only)
    hostGroups*: bool ## [AMEND LOADER §4] serves `host_groups` (POSIX & Windows hosted)
    forceRelease*: bool ## [AMEND LOADER §4] serves `force_release`

  BindSpec* = object ## What binding module code needs, as plain values (`runBind`).
    key*: string
    module*: string
    case kind*: CodeKind
    of codeStatic:
      symbols*: Table[string, pointer]
      system*: bool ## a Logos-defined system module (`StaticRegistration`)
    of codeDynamic:
      artifact*: ArtifactRecord
      dir*: string ## the private artifact directory
      name*: string ## the staged copy's file name

  BindResult* = object
    ## Plain values only: no `ref` built on one thread reaches another (ORC
    ## keeps cycle candidates per thread).
    key*: string
    module*: string
    code*: ModuleCode
    probe*: Result[NativeProbe, LoaderError]
    cache*: bool ## a final outcome: the code was found or mapped
    system*: bool ## the call surface may use the reserved `logos` names

  StepKind* = enum
    skLive ## the instance already has this realization
    skBind ## run `runBind`, then `storeBinding`
    skInit ## the binding is ready: `prepareInit`
    skHosted ## [plan §2.5] start a Module Host for `hosted`, then `completeHosted`

  HostedSpec* = object
    ## [plan §2.5 steps 3-4] What starting a hosted realization needs, as plain
    ## values: the artifact to stage in `dir` as `name`, and the state
    ## directory already established.
    module*: string
    moduleInstance*: string ## [C3-C6] authenticated instance id for group_add_member
    artifact*: ArtifactRecord
    dir*: string
    name*: string
    workDir*: string ## `<work_dir>` for host-group restart lock files (C3-C7)
    stateDir*: Opt[string]
    placement*: string
      ## the descriptor's: the start checks the host carries a sandbox policy
      ## exactly when it is `sandbox` (Fable's Track B review, finding 3)
    hostGroup*: Opt[string] ## [AMEND LOADER §6.1] host-group name, if any

  HostedInit* = object ## [plan §2.5 step 8] A Module Host's successful initialization.
    surface*: Opt[seq[byte]] ## a provider's exact call surface
    groupHost*: pointer ## [AMEND LOADER §6.1] `hostsup.GroupHost` (retained ref)

  Step* = object
    case kind*: StepKind
    of skLive:
      realization*: Realization
    of skBind:
      spec*: BindSpec
    of skInit:
      binding*: ref NativeBinding
    of skHosted:
      hosted*: HostedSpec

  InitHandoff* = ref object
    ## The initialization input and what it points to: neither moves nor
    ## changes until `_MODULE_init` has returned.
    request*: RealizeRequest
    binding*: ref NativeBinding
    input*: LogosModuleInitInput
    stateDir: Opt[string]
    stateDirText: string

  Teardown* = object
    ## The one `_MODULE_destroy(context)` call a release hands out, or, for a
    ## hosted realization, its host (`destroy` nil), which the caller releases.
    destroy*: ModuleDestroyFn
    context*: ptr LogosModuleContext
    host*: pointer
    stateDir*: Opt[string]
      ## [G400] the realization's state directory, where the caller removes
      ## the protected realization input's file again once it is released
    force*: bool ## [AMEND LOADER §9] forced release
    inGroup*: bool ## realization belongs to a host group
    terminateGroup*: bool
      ## [AMEND LOADER §9] every live member of `groupHost` has pendingForce;
      ## caller terminates `groupHost` and awaits confirmed end
    groupHost*: pointer ## `hostsup.GroupHost`
    pendingFailed*: Opt[RealizationRecord]
      ## [AMEND LOADER §9] when set: release retains this failed realization
      ## (`{ status: "failed", realization }`) without destroying/terminating

  ApplyHook* = object
    ## [SPEC LOADER §8] The one `_MODULE_apply_configuration` call an apply
    ## hands out, through the retained context, or, for a hosted realization,
    ## its host (`apply` nil), which runs the hook.
    apply*: ModuleApplyConfigurationFn
    context*: ptr LogosModuleContext
    host*: pointer

  Realizer* = ref object
    drivers: array[Strategy, Opt[StrategyDriver]]
    statics: Table[string, StaticRegistration] ## by binding identifier
    bindings: Table[string, Result[ref NativeBinding, LoaderError]]
      ## final binding outcomes: `s:` and the static binding identifier, or
      ## `d:`, the hash suite, the artifact digest and the module name
    live: Table[string, Realization] ## by module instance
    prefix: string
    issued: int
    staged: int
    workDir: string
    artifactDir: string
    stateRoot: Opt[string]

func hexOf(bytes: openArray[byte]): string =
  for b in bytes:
    result.add(toHex(int(b), 2).toLowerAscii)

func clipMessage*(s: string): string =
  ## At most 512 bytes, cut at a UTF-8 boundary.
  clipUtf8(s, MaxLoaderMessageBytes)

func repairUtf8*(s: string): string =
  ## `s` with each byte that does not begin valid UTF-8 replaced by U+FFFD, by the same
  ## check as a decoder's: what passes here is a `tstr`.
  if isValidUtf8(s.toOpenArrayByte(0, s.high)):
    return s
  var i = 0
  while i < s.len:
    var n = 1
    while n <= min(4, s.len - i) and not isValidUtf8(s.toOpenArrayByte(i, i + n - 1)):
      inc n
    if n > min(4, s.len - i):
      result.add("\xEF\xBF\xBD")
      inc i
    else:
      result.add(s[i ..< i + n])
      i += n

func loaderError*(
    code: LoaderErrorCode, message: string, cause = Opt.none(AbiFailure)
): LoaderError =
  ## [IMPL-DECISION G1464] The platform loader's words repeat names that it read in the
  ## library, a symbol for example: bytes of whoever made it. They are repaired here,
  ## before the message stands in a log, on a carrier or in a record.
  LoaderError(code: code, message: clipMessage(repairUtf8(message)), cause: cause)

template fail(code: LoaderErrorCode, message: string): untyped =
  err(loaderError(code, message))

proc newRealizer*(workDir: string, stateRoot = Opt.none(string)): Realizer =
  ## `workDir` holds the private directory for verified library copies;
  ## `stateRoot` the module state directories, one per assignment [G143].
  ## The two direct drivers are registered (K7, K10); with
  ## `lcnDirectStaticOnly` only `direct_static`'s [G900].
  var rnd: array[8, byte]
  doAssert urandom(rnd), "no system randomness"
  result = Realizer(prefix: hexOf(rnd), workDir: workDir, stateRoot: stateRoot)
  for s in [stDirectStatic, stDirectDynamic]:
    if s == stDirectStatic or not DirectStaticOnly:
      result.drivers[s] = Opt.some(StrategyDriver(strategy: s, kind: dkInProcess))

proc registerDriver*(r: Realizer, d: StrategyDriver): Result[void, string] =
  ## Adds the driver of a strategy no driver serves yet. With
  ## `lcnDirectStaticOnly` none is added [G900].
  if DirectStaticOnly:
    return err(DirectStaticRule)
  if r.drivers[d.strategy].isSome:
    return err("the strategy " & $d.strategy & " already has a driver")
  if d.strategy == stHostedDynamic:
    for p in d.placements:
      if p notin HostedPlacements:
        return err("unknown hosted placement " & p)
  elif d.placements.len > 0:
    return err("only hosted_dynamic has placements")
  r.drivers[d.strategy] = Opt.some(d)
  ok()

func capabilities*(r: Realizer): Capabilities =
  ## [SPEC LOADER §4; AMEND LOADER §4] Only what this Loader can satisfy in
  ## full: the strategies of its drivers, plus `host_groups` and `force_release`
  ## when the hosted driver supports them.
  result.directStatic = r.drivers[stDirectStatic].isSome
  result.directDynamic = r.drivers[stDirectDynamic].isSome
  if r.drivers[stHostedDynamic].isSome:
    let d = r.drivers[stHostedDynamic].get
    result.hostedPlacements = d.placements
    result.hostedHostGroups = d.hostGroups
    result.forceRelease = d.forceRelease

proc registerStatic*(r: Realizer, reg: StaticRegistration): Result[void, string] =
  ## [SPEC RUNTIME §13.3] A duplicate binding identifier leaves the existing
  ## registration unchanged.
  if reg.binding in r.statics:
    return err("binding " & reg.binding & " is already registered")
  r.statics[reg.binding] = reg
  ok()

proc registerStatic*(
    r: Realizer, binding: string, entries: openArray[(string, pointer)]
): Result[void, string] =
  r.registerStatic(?checkStaticRegistration(binding, entries))

# Requests ---------------------------------------------------------------------

func sized(s: string, lo, hi: int): bool =
  s.len >= lo and s.len <= hi and isValidUtf8(s)

func pathSafe*(s: string): bool =
  s notin [".", ".."] and
    s.allCharsInSet({'a' .. 'z', 'A' .. 'Z', '0' .. '9', '.', '_', '-'})

func checkRequest(req: RealizeRequest): Result[void, LoaderError] =
  ## [SPEC LOADER §3, §6] What makes a request semantically invalid.
  let d = req.descriptor
  if not req.moduleInstance.sized(1, MaxInstanceIdBytes):
    return fail(lecInvalidRequest, "module_instance must have 1 to 128 UTF-8 bytes")
  checkModuleName(d.module, system = true).isOkOr:
    return fail(lecInvalidRequest, error)
  case d.strategy
  of stDirectStatic:
    if not d.binding.sized(1, MaxBindingIdBytes):
      return fail(lecInvalidRequest, "static_binding.binding must have 1 to 128 bytes")
  of stDirectDynamic, stHostedDynamic:
    let a = d.artifact
    if not a.id.sized(1, MaxArtifactIdBytes):
      return fail(lecInvalidRequest, "artifact.id must have 1 to 128 bytes")
    if not a.localPath.sized(1, MaxLocalPathBytes):
      return fail(lecInvalidRequest, "artifact.local_path must have 1 to 4096 bytes")
    if "://" in a.localPath or '\0' in a.localPath:
      return fail(lecInvalidRequest, "artifact.local_path does not name a local file")
    if a.hashSuite != HashSuiteId:
      return fail(lecInvalidRequest, "artifact.hash_suite is not " & HashSuiteId)
    if d.strategy == stHostedDynamic and d.placement notin HostedPlacements:
      return fail(lecInvalidRequest, "unknown hosted placement")
  if req.state.isSome:
    let s = req.state.get
    # [IMPL] An assignment becomes one path component under the state root.
    if not s.sized(1, MaxAssignmentIdBytes) or not s.pathSafe:
      return fail(
        lecInvalidRequest, "state.assignment must be 1 to 128 bytes of [A-Za-z0-9._-]"
      )
  if req.hostGroup.isSome:
    # [AMEND LOADER §6] `host_group` requires `hosted_dynamic` + `process`.
    let g = req.hostGroup.get
    if not g.sized(1, MaxInstanceIdBytes):
      return fail(lecInvalidRequest, "host_group must have 1 to 128 UTF-8 bytes")
    if d.strategy != stHostedDynamic or d.placement != "process":
      return fail(
        lecInvalidRequest,
        "host_group requires hosted_dynamic strategy with process placement",
      )
  ok()

func addressText(p: pointer): string =
  toHex(cast[uint](p).BiggestInt, 2 * sizeof(pointer))

func keyOf(req: RealizeRequest): string =
  ## The descriptor and private handoffs that make two requests the same (§6):
  ## the initialization services are part of the request (LOADER l.370-372).
  let d = req.descriptor
  let s = req.services
  result =
    addressText(s.runtimeControl) & addressText(cast[pointer](s.publish)) &
    addressText(s.publishUserData) & addressText(s.invocationAccess.state) &
    addressText(cast[pointer](s.invocationAccess.current)) & "\0"
  result.add($d.strategy & "\0" & d.module & "\0")
  case d.strategy
  of stDirectStatic:
    result.add(d.binding)
  of stDirectDynamic, stHostedDynamic:
    result.add(
      d.artifact.id & "\0" & d.artifact.localPath & "\0" & hexOf(d.artifact.hash) & "\0" &
        d.placement
    )
  result.add("\0" & req.state.get("-"))
  # [G400] The protected realization input is a private handoff too.
  result.add("\0" & req.protectedDigest)
  # [Track B; B-C3] The canonical sandbox permission snapshot is a private
  # handoff too (LOADER §6 l.368-374).
  result.add("\0" & req.sandboxDigest)
  # [AMEND LOADER §6] `host_group` (or its absence) is part of the request key.
  result.add("\0" & req.hostGroup.get("") & "\0" & $req.groupDefRev)
  if req.configuration.isSome:
    # [SPEC LOADER §6] A retry with another snapshot is another request.
    let c = req.configuration.get
    result.add(
      "\0" & hexOf(c.commitment.schemaRoot) & hexOf(c.commitment.subtreeRoot) & "\0" &
        $c.valueRevision & "\0" & $c.live
    )

func dynamicKey(d: RealizationDescriptor): string =
  "d:" & d.artifact.hashSuite & ":" & hexOf(d.artifact.hash) & "/" & d.module

# Bindings ---------------------------------------------------------------------
#
# [IMPL] Binding runs artifact code (the platform loader, `_MODULE_name()`,
# `_MODULE_call_surface()`, RUNTIME §3.6), so it is a separate phase: `begin`
# returns a `BindSpec` of plain values, any thread may run `runBind` on it, and
# the owning thread caches the result with `storeBinding`. The Runtime runs it
# on a worker thread under the startup deadline; `realize` runs it inline.

proc staticSpec(r: Realizer, d: RealizationDescriptor): Result[BindSpec, LoaderError] =
  if d.binding notin r.statics:
    # [IMPL] An unknown identifier is a request the Loader can never satisfy.
    return fail(lecInvalidRequest, "no static registration has that binding identifier")
  let reg = r.statics.getOrDefault(d.binding)
  if reg.module != d.module:
    return fail(lecAbiInvalid, "the registration holds another module's ABI symbols")
  ok(
    BindSpec(
      key: "s:" & d.binding,
      module: d.module,
      kind: codeStatic,
      symbols: reg.symbols,
      system: reg.system,
    )
  )

proc dynamicSpec(r: Realizer, d: RealizationDescriptor): Result[BindSpec, LoaderError] =
  ## [SPEC LOADER §3; RUNTIME §3.6 step 4] One verified copy and one mapping
  ## per artifact digest and module; a later instance reuses them (§2.2).
  if r.artifactDir.len == 0:
    r.artifactDir = privateDir(r.workDir).valueOr:
      return fail(lecRealizationFailed, "no private artifact directory: " & error)
  inc r.staged
  ok(
    BindSpec(
      key: dynamicKey(d),
      module: d.module,
      kind: codeDynamic,
      artifact: d.artifact,
      dir: r.artifactDir,
      name: "a" & $r.staged,
    )
  )

# [plan §2.2; G266] The ABI caller's phases a Module Host runs too: mapping a
# staged copy, probing it, completing the binding, the live-reconfiguration
# check and the initialization input. Direct and hosted realization share
# them, so both make the same symbol, name, call-surface and init-input
# checks with the same errors (LOADER l.388-403).

proc stageArtifact*(
    a: ArtifactRecord, dir, name: string
): Result[string, LoaderError] {.gcsafe.} =
  ## [SPEC LOADER §3 l.212-214] The verified, read-only private copy. A staging
  ## control that cannot be established is `realization-failed` [SPEC LOADER
  ## l.625; C-08].
  let path = stage(a, dir, name).valueOr:
    return err(
      loaderError(
        (
          case error.kind
          of sfUnavailable: lecArtifactUnavailable
          of sfIntegrity: lecArtifactIntegrityFailed
          of sfControls: lecRealizationFailed
        ),
        error.msg,
      )
    )
  ok(path)

proc mapStaged*(path: string): Result[ModuleCode, LoaderError] {.gcsafe.} =
  ## [SPEC RUNTIME §2.1] Maps a verified staged copy; runs its load-time code.
  when DirectStaticOnly: # G900; `begin` refuses the strategy before this
    fail(lecUnsupportedStrategy, DirectStaticRule)
  else:
    let lib = mapLibrary(path).valueOr:
      const Refused = "the platform loader refused the library"
      return fail(
        lecArtifactUnavailable,
        if error.len > 0:
          Refused & ": " & error
        else:
          Refused,
      )
    ok(ModuleCode(kind: codeDynamic, library: lib))

proc probeCode*(
    code: ModuleCode, module: string
): Result[NativeProbe, LoaderError] {.gcsafe.} =
  ## `probeNative`: runs `_MODULE_name()` and `_MODULE_call_surface()`.
  let p = probeNative(code, module)
  if p.isErr:
    return fail(lecAbiInvalid, p.error)
  ok(p.get)

proc completeProbe*(
    code: ModuleCode, probe: Result[NativeProbe, LoaderError], system: bool
): Result[ref NativeBinding, LoaderError] {.gcsafe.} =
  ## `completeNative`: validates the probe; runs no module code.
  if probe.isErr:
    return err(probe.error)
  let c = completeNative(code, probe.get, AcceptOptions(system: system))
  if c.isErr:
    return fail(lecAbiInvalid, c.error)
  let b = new NativeBinding
  b[] = c.get
  ok(b)

func checkLive*(live: bool, b: NativeBinding): Result[void, LoaderError] =
  ## [SPEC RUNTIME l.3918 (RUN-1086); CONFIG l.283 (CFG-0091)] A live
  ## declaration needs the apply hook; checked per instance, since bindings
  ## are shared.
  if live and b.applyConfiguration.isNil:
    return fail(
      lecAbiInvalid,
      "the module declares live reconfiguration but exports no apply_configuration",
    )
  ok()

proc initInputFor*(
    services: InitServices,
    stateDir: cstring,
    configuration: ptr UncheckedArray[uint8],
    configurationLen: int,
    declaresEvents: bool,
): Result[LogosModuleInitInput, LoaderError] =
  ## [SPEC LOADER §6 steps 4-7; INTERFACE §2.6] The initialization input:
  ## `stateDir` and `configuration` must stay where they are until
  ## `_MODULE_init` has returned. No configuration: NULL and 0.
  var input = LogosModuleInitInput(
    abiVersion: ModuleInitAbiVersion,
    structSize: csize_t(sizeof(LogosModuleInitInput)),
    runtimeControl: services.runtimeControl,
    publishUserData: services.publishUserData,
    publish: services.publish,
    stateDir: stateDir,
    invocationAccess: services.invocationAccess,
  )
  if configuration != nil:
    # [SPEC CONFIG l.227-229 (CFG-0066, CFG-0067); RUNTIME RUN-0291] The
    # snapshot's bytes, borrowed for the call.
    input.configurationCbor = configuration
    input.configurationCborLen = csize_t(configurationLen)
  checkInitInput(addr input, declaresEvents).isOkOr:
    return fail(
      lecRealizationFailed,
      "the Runtime's initialization services are invalid: " & error.message.get(""),
    )
  ok(input)

func initFailure*(f: AbiFailure): LoaderError =
  ## [SPEC LOADER §6, §10] What a failed `_MODULE_init` is to the Loader.
  loaderError(
    lecRealizationFailed, "_MODULE_init() failed with " & $f.code, Opt.some(f)
  )

proc runBind*(spec: BindSpec): BindResult {.gcsafe.} =
  ## Maps and probes the module code `spec` names (`probeNative`). Runs
  ## artifact code; any thread may call it, and it touches no realizer
  ## state.
  result.key = spec.key
  result.module = spec.module
  let code =
    case spec.kind
    of codeStatic:
      result.system = spec.system
      ModuleCode(kind: codeStatic, table: spec.symbols)
    of codeDynamic:
      let path = stageArtifact(spec.artifact, spec.dir, spec.name).valueOr:
        # Not cached: a later request may find the artifact readable.
        result.probe.err(error)
        return
      mapStaged(path).valueOr:
        result.probe.err(error)
        return
  result.cache = true # the code is mapped: its binding outcome is final
  result.code = code
  result.probe = probeCode(code, spec.module)

proc storeBinding*(
    r: Realizer, res: sink BindResult
): Result[ref NativeBinding, LoaderError] =
  ## Validates a probe on the owning thread (`completeNative`, no module
  ## code) and caches a final outcome; an earlier cached outcome for the same
  ## key wins.
  if res.key in r.bindings:
    return r.bindings.getOrDefault(res.key)
  let x = completeProbe(res.code, res.probe, res.system)
  if res.cache:
    r.bindings[res.key] = x
  x

# Realize and release ----------------------------------------------------------

when defined(windows):
  from ../transport/io/sock import winCheckPrivateDir, winProtectPath

proc stateDirFor(r: Realizer, assignment: string): Result[string, LoaderError] =
  ## [SPEC LOADER §5.1] Established before native initialization [G143], and
  ## private to the Runtime's user, as `setFilePermissions` leaves it on POSIX.
  if r.stateRoot.isNone:
    return fail(lecRealizationFailed, "no state root is configured")
  let dir = r.stateRoot.get / assignment
  try:
    when defined(windows):
      createDir(dir)
      # [G743] A directory that cannot be made private, a junction included (its
      # own DACL protects nothing behind it), is no state directory.
      var errBuf: array[256, char]
      if winProtectPath(cstring(dir), 1'i32, addr errBuf[0], cint(errBuf.len)) < 0 or
          winCheckPrivateDir(cstring(dir), addr errBuf[0], cint(errBuf.len)) < 0:
        return fail(lecRealizationFailed, "the state directory cannot be made private")
    else:
      createDir(dir)
      when defined(posix):
        setFilePermissions(dir, {fpUserRead, fpUserWrite, fpUserExec})
  except OSError, IOError:
    return fail(lecRealizationFailed, "the state directory cannot be established")
  ok(dir)

proc admissible*(r: Realizer, req: RealizeRequest): Result[void, LoaderError] =
  ## [SPEC LOADER §3, §4, §6; AMEND LOADER §6] The checks of a request that
  ## touch nothing: its form, then whether a driver serves its strategy and
  ## `host_group` (`unsupported-strategy` before any artifact is read, l.364).
  ?checkRequest(req)
  if r.drivers[req.descriptor.strategy].isNone:
    return fail(lecUnsupportedStrategy, $req.descriptor.strategy & " is not advertised")
  if req.hostGroup.isSome and not r.capabilities.hostedHostGroups:
    return fail(lecUnsupportedStrategy, "host_groups is not advertised")
  ok()

proc begin*(r: Realizer, req: RealizeRequest): Result[Step, LoaderError] =
  ## [SPEC LOADER §6] The first phase of `realize`: the request checks, then
  ## the instance's current realization, a cached binding, or the binding work
  ## still to do. The caller runs one realization at a time per instance.
  ?checkRequest(req)
  let key = keyOf(req)
  if req.moduleInstance in r.live:
    let x = r.live.getOrDefault(req.moduleInstance)
    if x.key == key and not x.releasing:
      return ok(Step(kind: skLive, realization: x)) # §6: already realized
    return fail(lecInstanceConflict, "the instance has another realization")
  let d = req.descriptor
  if r.drivers[d.strategy].isNone:
    # [SPEC LOADER l.364 (LDR-0067)] Before any artifact is read.
    return fail(lecUnsupportedStrategy, $d.strategy & " is not advertised")
  let spec =
    case d.strategy
    of stHostedDynamic:
      # [plan §2.5] The hosted driver starts the module in a Module Host.
      if r.drivers[d.strategy].get.kind != dkHosted or
          d.placement notin r.drivers[d.strategy].get.placements:
        # [SPEC LOADER l.364 (LDR-0067, LDR-0068)] Before any artifact is read.
        return fail(
          lecUnsupportedStrategy, "the placement " & d.placement & " is not advertised"
        )
      if req.hostGroup.isSome and not r.drivers[d.strategy].get.hostGroups:
        return fail(lecUnsupportedStrategy, "host_groups is not advertised")
      if r.artifactDir.len == 0:
        r.artifactDir = privateDir(r.workDir).valueOr:
          return fail(lecRealizationFailed, "no private artifact directory: " & error)
      inc r.staged
      var h = HostedSpec(
        module: d.module,
        moduleInstance: req.moduleInstance,
        artifact: d.artifact,
        dir: r.artifactDir,
        name: "h" & $r.staged,
        workDir: r.workDir,
        placement: d.placement,
      )
      if req.hostGroup.isSome:
        h.hostGroup = Opt.some(req.hostGroup.get)
      if req.state.isSome:
        # [SPEC LOADER §5.1; G143] Established before the host initializes.
        h.stateDir = Opt.some(?r.stateDirFor(req.state.get))
      return ok(Step(kind: skHosted, hosted: h))
    of stDirectStatic:
      ?r.staticSpec(d)
    of stDirectDynamic:
      if dynamicKey(d) in r.bindings:
        # A cached binding needs no new staged copy.
        BindSpec(key: dynamicKey(d), module: d.module, kind: codeDynamic)
      else:
        ?r.dynamicSpec(d)
  if spec.key in r.bindings:
    let b = ?r.bindings.getOrDefault(spec.key)
    return ok(Step(kind: skInit, binding: b))
  ok(Step(kind: skBind, spec: spec))

func providerRoots*(c: ModuleBinding): seq[Digest] =
  ## [SPEC INTERFACE l.1712-1717] The exact contract set a provider exposes:
  ## its primary contract, then each implemented interface.
  if c.primary.isSome:
    result.add(c.primary.get.root)
  for i in c.interfaces:
    result.add(i.root)

proc declareContracts*(
    services: InitServices, b: NativeBinding
): Result[void, LoaderError] =
  ## [SPEC INTERFACE l.3351; DECISIONS I106] Before `_MODULE_init`, so that a
  ## declared event published during initialization is not refused: each
  ## contract the call surface exposes, to the services' `declareContract`.
  if services.declareContract.isNil or not b.provider:
    return ok()
  for root in providerRoots(b.contracts):
    let v = schemaResponse(b.contracts, root).valueOr:
      return fail(
        lecRealizationFailed,
        "a contract's construction input cannot be built: " & error,
      )
    var schema = encodeCbor(v)
    var r = ContractRoot(root)
    services.declareContract(
      services.publishUserData,
      addr r,
      cast[ptr UncheckedArray[uint8]](addr schema[0]),
      csize_t(schema.len),
    )
  ok()

proc prepareInit*(
    r: Realizer, req: RealizeRequest, b: ref NativeBinding
): Result[InitHandoff, LoaderError] =
  ## [SPEC LOADER §6 steps 4-7] The state directory and the initialization
  ## input, which stay where they are until `_MODULE_init` has returned.
  ?checkLive(req.configuration.isSome and req.configuration.get.live, b[])
  let h = InitHandoff(request: req, binding: b)
  if req.state.isSome:
    h.stateDir = Opt.some(?r.stateDirFor(req.state.get))
    h.stateDirText = h.stateDir.get
  var cfg: ptr UncheckedArray[uint8] = nil
  var cfgLen = 0
  if req.configuration.isSome:
    let input = req.configuration.get.input
    cfg = cast[ptr UncheckedArray[uint8]](input.address)
    cfgLen = input.len
  h.input = ?initInputFor(
    req.services,
    (if h.stateDir.isSome: cstring(h.stateDirText) else: nil),
    cfg,
    cfgLen,
    b.declaresEvents,
  )
  ?declareContracts(req.services, b[])
  ok(h)

proc initModule*(
    init: ModuleInitFn, input: ptr LogosModuleInitInput
): (LogosResult, ptr LogosModuleContext) {.gcsafe.} =
  ## [SPEC INTERFACE §2.6; LOADER §6 step 8] The one `_MODULE_init` call, with
  ## `*out_context` set to null first. Plain values only, so a Runtime can run
  ## it on a thread of its choosing.
  var ctx: ptr LogosModuleContext = nil
  let res = init(input, addr ctx)
  (res, ctx)

proc initInstance*(h: InitHandoff): (LogosResult, ptr LogosModuleContext) =
  initModule(h.binding.init, addr h.input)

proc nextId(r: Realizer): string =
  ## [SPEC LOADER §7] Never issued before by this Loader: a random prefix per
  ## realizer and a counter.
  inc r.issued
  "r-" & r.prefix & "-" & $r.issued

proc completeInitChecked*(
    r: Realizer,
    h: InitHandoff,
    outcome: Result[void, AbiFailure],
    returnedOk: bool,
    ctx: ptr LogosModuleContext,
    orphan: var ptr LogosModuleContext,
): Result[Realization, LoaderError] =
  ## [SPEC LOADER §6, §7] Applies what `_MODULE_init` returned, checked where
  ## it ran (`checkInit`): `outcome` and whether its code was LOGOS_OK. A
  ## failure is not retained (§7 allows it; nothing about it can be cleaned
  ## later). [IMPL] LOGOS_OK with a context but an invalid status: the
  ## instance exists, so `orphan` names the context the caller must destroy
  ## exactly once.
  orphan = nil
  if outcome.isErr:
    if returnedOk and ctx != nil:
      orphan = ctx
    return err(initFailure(outcome.error))
  let x = Realization(
    id: r.nextId(),
    moduleInstance: h.request.moduleInstance,
    status: rsActive,
    binding: h.binding,
    context: ctx,
    stateDir: h.stateDir,
    key: keyOf(h.request),
  )
  if h.request.configuration.isSome:
    let c = h.request.configuration.get
    x.live = c.live
    x.initCommitment = Opt.some(c.commitment)
  r.live[h.request.moduleInstance] = x
  ok(x)

proc checkInit*(
    res: LogosResult, ctx: ptr LogosModuleContext
): (Result[void, AbiFailure], bool) =
  ## [SPEC INTERFACE §2.6, §2.7] What `_MODULE_init` returned, as plain values
  ## for `completeInitChecked`. Its message lives in the calling thread's
  ## storage until the next call into the module on that thread (INTERFACE
  ## l.1786-1788), so it is checked before any: here on the thread that
  ## called it, and in a Module Host on the lifecycle thread once the host
  ## program's main thread ran it (G1116), which makes no other call first.
  (checkOutcome(res, contextShape(ctx)), int64(res.code) == 0)

proc completeInit*(
    r: Realizer,
    h: InitHandoff,
    res: LogosResult,
    ctx: ptr LogosModuleContext,
    orphan: var ptr LogosModuleContext,
): Result[Realization, LoaderError] =
  ## `completeInitChecked` with the result checked here.
  let (outcome, returnedOk) = checkInit(res, ctx)
  r.completeInitChecked(h, outcome, returnedOk, ctx, orphan)

proc completeHosted*(
    r: Realizer, req: RealizeRequest, init: HostedInit, host: pointer
): Realization =
  ## [SPEC LOADER §6 step 8, §7; plan §2.5] A Module Host initialized the
  ## instance: the active realization, holding `host`.
  result = Realization(
    id: r.nextId(),
    moduleInstance: req.moduleInstance,
    status: rsActive,
    hosted: true,
    host: host,
    groupHost: init.groupHost,
    surface: init.surface,
    key: keyOf(req),
  )
  if req.hostGroup.isSome:
    result.hostGroup = Opt.some(req.hostGroup.get)
  if req.state.isSome and r.stateRoot.isSome:
    result.stateDir = Opt.some(r.stateRoot.get / req.state.get)
  if req.configuration.isSome:
    let c = req.configuration.get
    result.live = c.live
    result.initCommitment = Opt.some(c.commitment)
  r.live[req.moduleInstance] = result

proc realize*(r: Realizer, req: RealizeRequest): Result[Realization, LoaderError] =
  ## [SPEC LOADER §6] Every phase on the calling thread. Returns the active
  ## realization, or an error after every partial context it can clean is
  ## cleaned.
  let step = ?r.begin(req)
  let b =
    case step.kind
    of skLive:
      return ok(step.realization)
    of skHosted:
      return fail(lecUnsupportedStrategy, "hosted_dynamic needs a Module Host driver")
    of skBind:
      ?r.storeBinding(runBind(step.spec))
    of skInit:
      step.binding
  let h = ?r.prepareInit(req, b)
  let (res, ctx) = initInstance(h)
  var orphan: ptr LogosModuleContext
  result = r.completeInit(h, res, ctx, orphan)
  if orphan != nil:
    b.destroy(orphan)

proc groupHostAllPending*(
    r: Realizer, groupHost: pointer, hasLiveAttemptInGroup = false
): bool =
  ## [AMEND LOADER §2, §9; C3-R1] True when `groupHost` still has >= 1 live
  ## realization with `pendingForce == true` (not already releasing) and NO
  ## retained realization on `groupHost` has `pendingForce == false` (including
  ## peers currently executing graceful `_MODULE_destroy` with `releasing == true`),
  ## and no in-progress attempt is establishing in that group.
  if groupHost == nil or hasLiveAttemptInGroup:
    return false
  var pendingCount = 0
  for x in r.live.values:
    if x.groupHost == groupHost:
      if not x.pendingForce:
        return false
      if not x.releasing:
        inc pendingCount
  pendingCount > 0

proc hasOtherNonPendingMember*(
    r: Realizer, target: Realization, hasLiveAttemptInGroup = false
): bool =
  ## [AMEND LOADER §2, §9; C3-R1] True when another retained live member
  ## (including one currently executing graceful `_MODULE_destroy`) or
  ## establishing attempt of `target.groupHost` does not have `pendingForce == true`.
  if hasLiveAttemptInGroup:
    return true
  if target.groupHost == nil:
    return false
  for x in r.live.values:
    if x.id != target.id and x.groupHost == target.groupHost and not x.pendingForce:
      return true
  false

proc groupHostOf*(r: Realizer, moduleInstance: string): (pointer, string) =
  let x = r.live.getOrDefault(moduleInstance)
  if x.isNil:
    return (nil, "")
  (x.groupHost, x.hostGroup.get(""))

func record*(x: Realization): RealizationRecord

proc beginRelease*(
    r: Realizer,
    realization, moduleInstance: string,
    force = false,
    groupAlreadyEnded = false,
    hasLiveAttemptInGroup = false,
): Result[Opt[Teardown], LoaderError] =
  ## [SPEC LOADER §9; AMEND LOADER §9] Graceful or forced release, first phase.
  if force and not r.capabilities.forceRelease:
    return fail(lecInvalidRequest, "force_release is not advertised")
  var found: Realization = nil
  for x in r.live.values:
    if x.id == realization:
      found = x
  if found.isNil:
    return ok(Opt.none(Teardown)) # idempotent; touches no other realization
  if found.moduleInstance != moduleInstance:
    return fail(lecRealizationNotFound, "no realization matches both identifiers")
  if found.applying:
    # [SPEC LOADER §11 (LDR-0136)] Application is excluded from release.
    return fail(lecInvalidRequest, "a configuration is being applied")
  if force:
    if not found.hosted:
      # [LOADER §9 l.584-585; RUNTIME l.3705-3706] Direct realization with live
      # context cannot be force-released safely: mark failed and retain record.
      if found.context != nil:
        found.status = rsFailed
        found.failure = loaderError(
          lecRealizationFailed, "direct realization cannot be force-released while live"
        )
        return ok(Opt.some(Teardown(pendingFailed: Opt.some(found.record))))
      found.releasing = true
      return ok(Opt.none(Teardown))
    if found.hostGroup.isNone:
      # Solo hosted: terminate host process group immediately, await end, remove.
      found.releasing = true
      if found.host == nil:
        return ok(Opt.none(Teardown))
      var t = Teardown(host: found.host, force: true)
      if found.stateDir.isSome:
        t.stateDir = Opt.some(found.stateDir.get)
      found.host = nil
      return ok(Opt.some(t))
    # [AMEND LOADER §9] Host-group member force release:
    if groupAlreadyEnded:
      found.releasing = true
      var t = Teardown(
        host: found.host, force: true, inGroup: true, groupHost: found.groupHost
      )
      if found.stateDir.isSome:
        t.stateDir = Opt.some(found.stateDir.get)
      found.host = nil
      return ok(Opt.some(t))
    if r.hasOtherNonPendingMember(found, hasLiveAttemptInGroup):
      # Record pending force; retain failed record; do NOT terminate host!
      found.pendingForce = true
      found.status = rsFailed
      found.failure = loaderError(
        lecRealizationFailed,
        "force release pending while other members of host group remain live",
      )
      return ok(Opt.some(Teardown(pendingFailed: Opt.some(found.record))))
    # Every live member of this group host now has pendingForce -> terminate!
    found.pendingForce = true
    found.releasing = true
    var t = Teardown(
      host: found.host,
      force: true,
      inGroup: true,
      terminateGroup: true,
      groupHost: found.groupHost,
    )
    if found.stateDir.isSome:
      t.stateDir = Opt.some(found.stateDir.get)
    found.host = nil
    return ok(Opt.some(t))

  # Graceful release (force == false):
  found.releasing = true
  if found.hosted:
    if found.host == nil:
      return ok(Opt.none(Teardown))
    var t = Teardown(
      host: found.host, inGroup: found.hostGroup.isSome, groupHost: found.groupHost
    )
    if found.stateDir.isSome:
      t.stateDir = Opt.some(found.stateDir.get)
    found.host = nil # the caller ends the host (or leaves the group)
    return ok(Opt.some(t))
  if found.context == nil:
    return ok(Opt.none(Teardown))
  var t = Teardown(destroy: found.binding.destroy, context: found.context)
  if found.stateDir.isSome:
    t.stateDir = Opt.some(found.stateDir.get)
  found.context = nil # destruction begins: the context is consumed
  ok(Opt.some(t))

proc finishRelease*(r: Realizer, moduleInstance: string): (pointer, string) =
  ## [SPEC LOADER §9] `_MODULE_destroy` has returned: the record is gone. The
  ## binding stays (never unloaded). Returns `(groupHost, hostGroupName)` of
  ## the released member so the caller can check if all remaining members now
  ## have `pendingForce == true` ([AMEND LOADER §9]).
  let x = r.live.getOrDefault(moduleInstance)
  if not x.isNil and x.releasing:
    result = (x.groupHost, x.hostGroup.get(""))
    r.live.del(moduleInstance)

proc release*(
    r: Realizer, realization, moduleInstance: string, force = false
): Result[void, LoaderError] =
  ## [SPEC LOADER §9] Both phases on the calling thread: `_MODULE_destroy`
  ## exactly once, then the record is gone.
  let t = ?r.beginRelease(realization, moduleInstance, force)
  if t.isSome:
    if t.get.pendingFailed.isSome:
      return err(
        t.get.pendingFailed.get.failure.get(
          loaderError(lecRealizationFailed, "force release failed")
        )
      )
    t.get.destroy(t.get.context)
  discard r.finishRelease(moduleInstance)
  ok()

proc beginApply*(
    r: Realizer, realization, moduleInstance: string
): Result[ApplyHook, LoaderError] =
  ## [SPEC LOADER §8, §11] Live application, first phase: the hook to call
  ## once on the retained context. An unknown, nonmatching, or failed
  ## realization is `realization-not-found`; a matching active realization
  ## whose startup handoff declared no live reconfiguration, or one releasing
  ## or already applying, is `invalid-request`. Neither invokes module
  ## behavior (LDR-0113). Release is refused until `completeApply`.
  let x = r.live.getOrDefault(moduleInstance)
  if x.isNil or x.id != realization:
    return fail(lecRealizationNotFound, "no realization matches both identifiers")
  if x.status == rsFailed:
    return fail(lecRealizationNotFound, "the realization has already failed")
  if x.hosted:
    # [plan §2.10] The host checked the hook at initialization (`checkLive`).
    if not x.live:
      return
        fail(lecInvalidRequest, "the realization did not declare live reconfiguration")
    if x.status != rsActive or x.releasing or x.host == nil:
      return fail(lecInvalidRequest, "the realization is not active")
    if x.applying:
      return fail(lecInvalidRequest, "a configuration is already being applied")
    x.applying = true
    return ok(ApplyHook(host: x.host))
  if not x.live or x.binding.applyConfiguration.isNil:
    return
      fail(lecInvalidRequest, "the realization did not declare live reconfiguration")
  if x.status != rsActive or x.releasing or x.context == nil:
    return fail(lecInvalidRequest, "the realization is not active")
  if x.applying:
    return fail(lecInvalidRequest, "a configuration is already being applied")
  x.applying = true
  ok(ApplyHook(apply: x.binding.applyConfiguration, context: x.context))

proc completeApplyChecked*(
    r: Realizer,
    moduleInstance: string,
    status: Result[void, AbiFailure],
    established = true,
): Result[void, LoaderError] =
  ## [SPEC LOADER §8] The hook has returned, its status read where it ran
  ## (`readStatus`): release may go on. LOGOS_OK is `succeeded`; a valid
  ## failure status, `configuration-rejected`, the realization still active;
  ## anything else, or a result the caller no longer accepts (`established`
  ## false: its deadline passed), is `realization-failed` and the realization
  ## becomes `failed`, owned until its release. The hook's own diagnostics
  ## stay in `cause`, never forwarded (CFG-0146).
  let x = r.live.getOrDefault(moduleInstance)
  if x.isNil or not x.applying:
    return fail(lecRealizationNotFound, "no application is in progress")
  x.applying = false
  if established and status.isOk:
    return ok()
  if established and status.error.reason.len == 0:
    return err(
      loaderError(
        lecConfigurationRejected,
        "the module rejected the configuration",
        Opt.some(status.error),
      )
    )
  let e = loaderError(
    lecRealizationFailed,
    (
      if established: "_MODULE_apply_configuration() returned an invalid result"
      else: "the application outcome was not established in time"
    ),
  )
  x.status = rsFailed
  x.failure = e
  err(e)

proc completeApply*(
    r: Realizer, moduleInstance: string, res: LogosResult, established = true
): Result[void, LoaderError] =
  ## `completeApplyChecked` with the status read here.
  r.completeApplyChecked(moduleInstance, readStatus(res), established)

proc applyConfiguration*(
    r: Realizer, realization, moduleInstance: string, input: Blob
): Result[void, LoaderError] =
  ## [SPEC LOADER §8] Both phases on the calling thread.
  let h = ?r.beginApply(realization, moduleInstance)
  let res = h.apply(
    h.context, cast[ptr UncheckedArray[uint8]](input.address), csize_t(input.len)
  )
  r.completeApply(moduleInstance, res)

func record*(x: Realization): RealizationRecord =
  ## [SPEC LOADER §7] A provider's active record carries its exact call surface.
  result = RealizationRecord(
    realization: x.id, moduleInstance: x.moduleInstance, status: x.status
  )
  case x.status
  of rsActive:
    if x.hosted:
      result.callSurface = x.surface
    elif x.binding.provider:
      result.callSurface = Opt.some(x.binding.callSurface)
  of rsFailed:
    result.failure = Opt.some(x.failure)

proc getStatus*(
    r: Realizer, moduleInstance: string, realization = Opt.none(string)
): Result[RealizationRecord, LoaderError] =
  ## [SPEC LOADER §7] The retained record for the instance, which must also
  ## carry `realization` when one is given.
  let x = r.live.getOrDefault(moduleInstance)
  if x.isNil or (realization.isSome and realization.get != x.id):
    return fail(lecRealizationNotFound, "no realization matches")
  ok(x.record)

func liveCount*(r: Realizer): int =
  r.live.len

proc failEndedHosts*(
    r: Realizer, ended: proc(host: pointer): bool {.nimcall, gcsafe, raises: [].}
) =
  ## [SPEC LOADER l.496-498] An active hosted realization whose Module Host
  ## ended without a release is `failed`, owned until its release.
  if ended.isNil:
    return
  for x in r.live.values:
    if x.hosted and x.status == rsActive and not x.releasing and x.host != nil and
        ended(x.host):
      x.status = rsFailed
      x.failure = loaderError(lecRealizationFailed, "the Module Host ended")

proc takeHosts*(r: Realizer): seq[pointer] =
  ## [plan §2.9] The hosts of the hosted realizations still retained, now the
  ## caller's to end: the Loader is stopping.
  for x in r.live.values:
    if x.hosted and x.host != nil:
      result.add(x.host)
      x.host = nil
