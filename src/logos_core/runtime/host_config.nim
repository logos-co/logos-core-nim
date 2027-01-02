## RUNTIME §13.3; G76: `logos-core-nim.app-config.v1`, the one configuration
## format `logos_runtime_create` accepts. Its schema is `host_config.cddl`
## (generated codecs in `host_config_types.nim`); `docs/HOST-CONFIG.md`
## documents it, as RUNTIME l.3898 requires.
##
## Everything here runs at `create`: no file is opened, no thread started and no
## module code run. Every failure is INVALID_PARAMS (RUN-0741); only the two
## CBOR failures carry a `logos.invalid_params_detail`, since `schema-mismatch`
## names a request schema and `configuration-schema-mismatch` CONFIG's
## (INTERFACE l.3292-3297), and the detail is optional.

{.push raises: [].}

import std/[os, sets, strutils, tables, times]
when defined(posix):
  import std/posix
elif defined(windows):
  from ../transport/io/sock import winCheckProgramFile
import results
import logos_sdk_common/cbor
import logos_sdk_common/iface/outcome
import logos_sdk_common/abi/host
import ./[artifact, configcheck, hostgroups, plumbing]
import ./host_config_types
import ../transport/io/api
from ../transport/tls/params import
  DefaultHandshakeTimeoutMs, DefaultKeepAliveIdleMs, DefaultKeepAliveIntervalMs,
  DefaultKeepAliveProbes, DefaultUnacknowledgedMs, MinSilenceMs, MaxSilenceMs,
  MinKeepAliveProbes, MaxKeepAliveProbes
from ../transport/io/sock import unixStreamSupported
from ../transport/framing import MinFrameLimit
from ../authority/policy import
  isRuntimeIdV4, loadPolicy, remoteControlReport, runtimeRefs, unenrolledReport
from logos_sdk_common/codegen/descnames import shown
from logos_sdk_common/iface/names import checkModuleName
from ./authscopes import AuthorityModule, caRoots
import ../permissions
from ../remote/carrier import snapshotOf
import ../remote/carrier_types
import ../transport/tls/trust
import logos_sdk_common/contracts/rc_types
from ./rcaddress import
  mismatching, isOpenAdmissionProfile, profileOf, RemoteTlsTcp, RemoteOpenTlsTcp
from ./remoterecords import addressKey, isQuic
from ./remotepersist import MaxRemoteTrustBytes, readPrivateFile
from ../directstatic import DirectStaticOnly, DirectStaticRule, InProcessRemote
from ../version import CoreVersion
from ../sandbox import isAllowedPmResourceDir

export results, HostGroupDef, HostGroupMember

const
  MinDeadlineMs* = 1'u32 ## [IMPL] the shortest deadline the format accepts
  MaxDeadlineMs* = 3_600_000'u32 ## [IMPL] the longest: one hour
  MaxEvaluationDeadlineMs* = 60_000'u32
    ## [IMPL] the longest evaluation deadline: one minute (DECISIONS I85)

type
  HostModule* = object
    instance*: string ## the protected module instance identity
    record*: ModuleRecord
    configuration*: Opt[AcceptedConfiguration]
      ## [SPEC CONFIG §2; G141] its accepted declaration and provisioned value
    pendingProvisioned*: Opt[seq[byte]]
      ## [5-8 D1(a)] for a package-backed module, its configured
      ## `provisioned_configuration` bytes validated once handoff supplies the
      ## configuration declaration (and used for reprovisioning)

  EvidenceKeySetting* = object
    ## [SPEC CA §9.1] The call-evidence signing key's configuration; `create`
    ## reads the file (`host.nim`, `evidence.loadEvidenceKey`).
    kid*: seq[byte] ## `logos.capability_authority.evidence_key_id`
    secretKeyFile*: string

  HostConfig* = object ## A decoded and validated `lcn.app_config`.
    workDir*: string
    stateRoot*: Opt[string]
    storeDir*: Opt[string] ## [IMPL] the persistent Runtime state (I82)
    runtimeInstanceId*: string ## [G192 interim (TF-27)] empty: the store's own identity
    startupDeadline*: Duration
    stopDeadline*: Duration
    stopDeadlines*: StopDeadlines ## [IMPL-DECISION G561] `stop_deadlines`, checked
    shutdownGrace*: Duration
    cancelledStart*: Duration ## [IMPL-DECISION G1436] zero: not given
    applyDeadline*: Duration ## [G61, fourth deadline; I87] `apply_configuration`
    maxPayloadDepth*: int
      ## [SPEC INTERFACE §4.5.1 l.3104; IF-02, I88] `max_payload_depth`: 128 to
      ## 1024, default 1024
    policy*: AuthzPolicy ## the internal policy: allow-all
    authority*: Opt[AuthorityPolicy]
      ## [I85] `capability-authority`: the instance whose binding decides
    authorityPolicy*: seq[byte]
      ## [I85; C9] its `lcn.authority_policy`, as deterministic CBOR, for the
      ## authority's wiring
    callRecords*: int ## [I85] the call-record ring's capacity
    admissionCallRecords*: int ## the same for Open Admission consumers' records
    callAudit*: bool ## [I85] `call_audit` is configured
    evidence*: Opt[EvidenceKeySetting]
    orchestration*: string ## [G53] the instance holding the orchestration role
    modules*: seq[HostModule] ## in configuration order
    ordering*: seq[(string, string)] ## (prerequisite, dependent), RUNTIME §3.7
    declarations*: seq[ModuleDeclaration] ## [G55] what `create_module` may create
    routing*: seq[RoutingRule] ## [IMPL-DECISION G254; I90]
    transport*: TransportConfig
      ## [SPEC TRANSPORT §8.6; I90] `defaultTransportConfig()` with the
      ## configured limits, validated; its depth is `maxPayloadDepth` (G241)
    endpointDir*: string
      ## [SPEC TRANSPORT §8.2; G58; I90] `<work_dir>/endpoints` unless set
    moduleHost*: Opt[string]
      ## [plan §2.2; G264] the `logos-module-host` program; none: hosted
      ## realization is not advertised, and a hosted record is refused here
    moduleHostEnv*: seq[string]
      ## [R4; G264] the variables every Module Host gets from the daemon's
      ## environment
    allowCoreDumps*: bool
      ## [IMPL-DECISION G795] `allow_core_dumps`: Module Hosts and remote
      ## processes are started with `AllowCoreDumpsFlag`
    hostPrograms*: seq[HostProgram] ## [IMPL-DECISION G1121] `runtime.host_programs`
    hostAssignments*: HostAssignments
      ## [IMPL-DECISION G1122] `host_program_assignments`, checked
    requireHostAssignment*: bool
      ## [IMPL-DECISION G1127] `runtime.require_host_assignment`
    hostChannels*: seq[HostChannelRule]
      ## [IMPL-DECISION G1130, G1131] `host_channels`, checked
    resourceFolders*: ResourceFolders
      ## [IMPL-DECISION G1133] `resource_folders`, checked
    hostGroups*: seq[HostGroupDef]
      ## [AMEND LOADER §6.1, RUNTIME §5.3] `host_groups`, validated & normalized
    permissions*: ProfileSource
      ## [I93; G279] `permissions.profile`, resolved to a profile this
      ## library ships; nil: none (G229)
    initialSettings*: seq[InitialSettings]
      ## [SPEC RUNTIME l.2470; I93] `permissions.initial`, checked
    defaultPackagePermissions*: Opt[seq[PermissionSetting]]
      ## [5-8 D4/D1] `permissions.default_package_permissions`, checked
    transfers*: seq[StateTransfer]
      ## [SPEC RUNTIME l.3411-3418; I96; G306] `state_transfers`, checked as
      ## far as the configuration alone allows; bootstrap checks the rest
      ## against the store
    remoteProgram*: Opt[string]
      ## [G411, G412] the `logos_remote` program; none: no remote profile is
      ## enabled here, and enabling a listener is MODULE_ERROR
    remote*: Opt[RemoteConfig] ## [G412] `remote`
    policyRuntimes: seq[tuple[what, id: string]]
      ## [G415] the Runtimes the authority policy names, with where
    policyRemoteControl: seq[string]
      ## [G1395] its runtime-control patterns with `runtimes` that allow nothing
    policyReport*: seq[string]
      ## [G415, G1395] the policy's load report, made when the configuration is
      ## read: each Runtime it names that is not actively enrolled, and each allow
      ## or issue pattern in the old form of a remote use
    protectedInputs*: seq[ProtectedInput]
      ## [IMPL-DECISION G400] `protected_inputs`, in configuration order: each
      ## names a listed instance with a state assignment, at most once
    packageManager*: Opt[string]
      ## [IMPL-DECISION G490] the top-level `package_manager` mark: the instance
      ## holding the Package Manager responsibility (RUNTIME l.293), a
      ## `hosted_dynamic` `logos_package_manager`; its host accepts the reserved
      ## name and the Runtime its reserved surface
    artifactAdoption*: seq[string]
      ## [IMPL-DECISION G505] `artifact_adoption`: the dynamic instances whose
      ## retained record may take a new artifact hash at a start, every other
      ## fact equal; empty when the field is absent
    builtinOrchestrator*: bool
      ## [IMPL-DECISION G954] `builtin_orchestrator`: `start` registers this
      ## library's static binding `lcn_orchestrator`, and a host's
      ## registration of it is refused; false when the field is absent

  RemoteInProcessConfig* = object
    ## [G125 (b)] The in-process remote transport and its credential.
    keyFile*: Opt[string]
      ## [G1540] absent: no credential, and then no certificate is given either
    certificate*: Opt[seq[byte]]
    certificateFile*: Opt[string]
    trustReestablishRevision*: Opt[uint64]
      ## [G1002] the snapshot revision a lost remote trust mark is
      ## re-established at; read only when the mark is missing from a store
      ## that is not new

  RemoteConfig* = object
    ## [G408, G412, G415, G125 (b); Tier 5 step 5-7a-2, 5-7b] `remote`, checked:
    ## the trust snapshot as the remote processes take it, the Runtimes it
    ## actively enrolls, optional in-process credentials, the deployment's
    ## listener and export records as Runtime Control holds them, and the
    ## configured remote-module facade provider records.
    snapshot*: seq[byte] ## the `lcn.rch_snapshot` body
    inProcess*: Opt[RemoteInProcessConfig]
    enrolled*: seq[string] ## ascending (`logos.remote.tls-tcp`)
    openTrusted*: seq[string] ## ascending (`logos.remote.open.tls-tcp`)
    listeners*: seq[LogosNSRuntimeControlRemoteListenerRecord]
    exports*: seq[LogosNSRuntimeControlProviderExportRecord]
    facades*: seq[RemoteFacadeConfig]
    facadeFreshnessMs*: uint32
    maxContinuationHops*: uint8
    facadeRefreshTimeoutMs*: uint32
      ## [IMPL; G797, G1200] the most each call of a facade's refresh waits
    handshakeTimeoutMs*: uint32
      ## [IMPL; G61, G1200] each remote handshake's deadline, both sides
    openTimeoutMs*: uint32
      ## [IMPL; G1200] a target's `open_rc` or `open_session`, a dial included
    processStartTimeoutMs*: uint32
      ## [IMPL; G1200] a remote listener or target process's start
    keepAliveIdleMs*, keepAliveIntervalMs*, keepAliveProbes*, unacknowledgedMs*: uint32
      ## [IMPL; G1353] `TlsConfig`'s of the same names
    openLimits*: EngineLimits
      ## [IMPL; G1355 to G1361, G1370] the limits of Open Admission that
      ## `open_admission` sets; the others are 0, their defaults

  ProtectedInput* = object
    ## [IMPL-DECISION G400] One instance's protected realization input: the
    ## Loader writes `input` to `<state_dir>/.lcn-protected-input` at each
    ## realization attempt (`protinput`). Never in a record, an error, a log
    ## line or an event.
    instance*: string
    input*: seq[byte]

  ConfigError* = object
    message*: string
    detail*: Opt[seq[byte]] ## an encoded `logos.invalid_params_detail`

func configError(message: string): ConfigError =
  ConfigError(message: message)

func checkPath(name, p: string): Result[void, ConfigError] =
  ## [IMPL] Absolute, so the meaning does not depend on the host's working
  ## directory. (Logos text holds no NUL, so the schema has refused a path a C
  ## call would cut short.)
  if not p.isAbsolute:
    return err(configError(name & " must be an absolute path"))
  ok()

func deadline(
    name: string, ms: Opt[uint32], default: Duration
): Result[Duration, ConfigError] =
  if ms.isNone:
    return ok(default)
  let v = ms.get
  if v < MinDeadlineMs or v > MaxDeadlineMs:
    return err(configError(name & " must be 1 to 3600000 milliseconds"))
  ok(initDuration(milliseconds = int64(v)))

func within(path, dir: string): bool =
  ## `path` is `dir` or below it, lexically. Normalizing leaves only the
  ## platform's separator (`\` on Windows).
  let p = normalizedPath(path)
  let d = normalizedPath(dir)
  p == d or p.startsWith(d.strip(leading = false, chars = {DirSep}) & DirSep)

func checkStore(c: HostConfig): Result[void, ConfigError] =
  ## [IMPL] The store directory holds `runtime-state.cbor`, its side records
  ## and `lock`, so no module state or artifact copy may land in it (I82).
  ## Without one nothing persists, and a configured identity would repeat
  ## addresses and revisions across starts (RUN-0632).
  if c.storeDir.isNone:
    if c.runtimeInstanceId.len > 0:
      return err(configError("runtime_instance_id needs store_dir"))
    return ok()
  let s = c.storeDir.get
  ?checkPath("store_dir", s)
  if within(s, c.workDir) or within(c.workDir, s):
    return err(configError("store_dir and work_dir must be apart"))
  if c.stateRoot.isSome and (within(s, c.stateRoot.get) or within(c.stateRoot.get, s)):
    return err(configError("store_dir and state_root must be apart"))
  ok()

func rootOf(c: SchemaCommitment): Digest =
  ## The schema checked `schema_root` as a 32-byte string.
  var d: Digest
  for i in 0 ..< d.len:
    d[i] = c.schema_root[i]
  d

func record(m: LcnAppModule | LcnAppDeclaration): Result[ModuleRecord, ConfigError] =
  ## The resolved module record a configured module or a declaration stands
  ## for (RUNTIME §8).
  var r = ModuleRecord(module: m.module)
  when m is LcnAppModule:
    r.stateAssignment = m.state_assignment
  case m.implementation.kind
  of LcnAppImplementationKind.Direct_static:
    r.strategy = stDirectStatic
    r.binding = m.implementation.arm_Direct_static.binding
  of LcnAppImplementationKind.Direct_dynamic:
    let a = m.implementation.arm_Direct_dynamic.artifact
    ?checkPath("an artifact local_path", a.local_path)
    r.strategy = stDirectDynamic
    var hash: array[32, byte]
    for i in 0 ..< hash.len:
      hash[i] = a.hash[i]
    r.artifact = ArtifactRecord(
      id: a.id, localPath: a.local_path, hash: hash, hashSuite: a.hash_suite
    )
  of LcnAppImplementationKind.Process_hosted_dynamic,
      LcnAppImplementationKind.Sandbox_hosted_dynamic:
    # [plan §3; Track B] A Module Host realizes it; RUN-0284 holds by shape.
    let (a, pl) =
      if m.implementation.kind == LcnAppImplementationKind.Sandbox_hosted_dynamic:
        (m.implementation.arm_Sandbox_hosted_dynamic.artifact, "sandbox")
      else:
        (m.implementation.arm_Process_hosted_dynamic.artifact, "process")
    ?checkPath("an artifact local_path", a.local_path)
    r.strategy = stHostedDynamic
    r.placement = pl
    var hash: array[32, byte]
    for i in 0 ..< hash.len:
      hash[i] = a.hash[i]
    r.artifact = ArtifactRecord(
      id: a.id, localPath: a.local_path, hash: hash, hashSuite: a.hash_suite
    )
  of LcnAppImplementationKind.Process_package, LcnAppImplementationKind.Sandbox_package:
    # [5-8 D1(a), D1(a2); Track B] Package-backed hosted_dynamic selection:
    # artifact, contracts, requirements, requested_permissions and configuration
    # come exclusively from the authenticated Package Manager handoff (PM §12).
    if m.primary_contract.isSome or m.implements.isSome or m.extends.isSome or
        m.requires.isSome or m.requested_permissions.isSome or m.configuration.isSome:
      return err(
        configError(
          "a package-backed entry cannot set primary_contract, implements, extends, " &
            "requires, requested_permissions or configuration"
        )
      )
    let (p, pl) =
      if m.implementation.kind == LcnAppImplementationKind.Sandbox_package:
        (m.implementation.arm_Sandbox_package.package, "sandbox")
      else:
        (m.implementation.arm_Process_package.package, "process")
    let pin = PackagePin(package: p.package, version: p.version)
    checkPackagePin(pin).isOkOr:
      return err(configError(error))
    r.strategy = stHostedDynamic
    r.placement = pl
    r.pendingPackage = Opt.some(pin)
    checkRecord(r).isOkOr:
      return err(configError(error))
    return ok(r)
  if m.primary_contract.isSome:
    r.primaryContract = Opt.some(rootOf(m.primary_contract.get))
  # [SPEC RUNTIME §8 l.1357] A present array is non-empty.
  if m.implements.isSome:
    if m.implements.get.len == 0:
      return err(configError("implements is present but empty"))
    for c in m.implements.get:
      r.implements.add(rootOf(c))
  if m.extends.isSome:
    if m.extends.get.len == 0:
      return err(configError("extends is present but empty"))
    for c in m.extends.get:
      r.extends.add(rootOf(c))
  if m.requires.isSome:
    if m.requires.get.len == 0:
      return err(configError("requires is present but empty"))
    for q in m.requires.get:
      r.requires.add(
        ProviderRequirement(
          contract: rootOf(q.contract),
          cardinality:
            case q.cardinality.kind
            of LcnAppRequirementCardinalityChoiceKind.Single:
              cardSingle
            of LcnAppRequirementCardinalityChoiceKind.All_runtime_visible:
              cardAllVisible,
        )
      )
  if m.requested_permissions.isSome:
    if m.requested_permissions.get.len == 0:
      return err(configError("requested_permissions is present but empty"))
    for p in m.requested_permissions.get:
      r.requestedPermissions.add(
        RequestedPermission(
          permission: p.permission, constraints: p.constraints, reason: p.reason
        )
      )
  checkRecord(r).isOkOr:
    return err(configError(error))
  ok(r)

func checkOrdering(c: HostConfig, ids: HashSet[string]): Result[void, ConfigError] =
  ## [SPEC RUNTIME §3.7] Every constraint names listed instances and the
  ## constraints form no cycle. [IMPL] Nothing starts the orchestration
  ## instance's prerequisites before bootstrap (there is no Loader or CA module
  ## to), so it is never a dependent.
  var
    indegree = initTable[string, int]()
    next = initTable[string, seq[string]]()
  for (pre, dep) in c.ordering:
    if pre notin ids or dep notin ids:
      return err(configError("an ordering constraint names an instance not in modules"))
    if pre == dep:
      return err(configError("an ordering constraint names one instance twice"))
    if dep == c.orchestration:
      return
        err(configError("the orchestration instance cannot be an ordering dependent"))
    next.mgetOrPut(pre, @[]).add(dep)
    indegree.mgetOrPut(dep, 0).inc
  var ready: seq[string]
  for id in ids:
    if indegree.getOrDefault(id) == 0:
      ready.add(id)
  var seen = 0
  while ready.len > 0:
    let id = ready.pop()
    inc seen
    for d in next.getOrDefault(id):
      let left = indegree.getOrDefault(d) - 1
      indegree[d] = left
      if left == 0:
        ready.add(d)
  if seen != ids.len:
    return err(configError("the ordering constraints form a cycle"))
  ok()

proc configurationOf(
    what: string, declaration, provisioned: Opt[seq[byte]], depth: int
): Result[Opt[AcceptedConfiguration], ConfigError] =
  ## [SPEC RUNTIME §8 l.1308-1309 (RUN-0259); CONFIG §2] A configuration
  ## declaration, accepted before any record names it, with the instance's
  ## protected value (CONFIG l.142; G141). An invalid declaration, default or
  ## provisioned value is INVALID_PARAMS at create (RUN-0741).
  if declaration.isNone:
    if provisioned.isSome:
      return err(configError(what & ": provisioned_configuration needs configuration"))
    return ok(Opt.none(AcceptedConfiguration))
  let a = acceptConfiguration(declaration.get, provisioned, depth).valueOr:
    return err(configError(what & ": " & error))
  ok(Opt.some(a))

func cborFailure(e: CborError): ConfigError =
  let reason =
    case e.kind
    of cekNonDeterministic:
      Opt.some(iprNonDeterministicCbor)
    of cekMalformed, cekInvalidUtf8:
      Opt.some(iprMalformedCbor)
    of cekTooDeep:
      Opt.none(outcome.InvalidParamsReason)
  ConfigError(
    message: "the configuration is not one deterministic-CBOR value: " & $e,
    detail:
      if reason.isSome:
        Opt.some(invalidParamsDetail(reason.get))
      else:
        Opt.none(seq[byte]),
  )

proc checkAuthority(
    c: var HostConfig,
    p: LcnAppPolicyARCapabilityAuthorityMap,
    profile: PermissionProfile,
): Result[void, ConfigError] =
  ## [I85; plan §3.2] The `capability-authority` policy's checks at `create`.
  var found = false
  var r: ModuleRecord
  for m in c.modules:
    if m.instance == p.authority:
      found = true
      r = m.record
  if not found:
    return err(configError("policy.authority names no instance in modules"))
  # [SPEC CA l.145] The Capability Authority's module. A configured module is
  # direct_static or direct_dynamic, so a local module instance (CAP-0003,
  # CAP-0006).
  if r.module != AuthorityModule:
    return err(configError("policy.authority's module is not " & AuthorityModule))
  # [IMPL] The authority is the Capability Authority this library links (8a),
  # wired in process (RUNTIME l.1597): its `direct_static` binding
  # `logos_capability_authority`, which the library registers itself, since a
  # host-registered table cannot use the reserved `logos` names (I84). A
  # library loaded apart would not see the wiring.
  if r.strategy != stDirectStatic or r.binding != AuthorityModule:
    return err(
      configError(
        "policy.authority must be the direct_static binding " & AuthorityModule
      )
    )
  # [SPEC RUNTIME l.1568-1571; RUN-0316] The realized contract is checked
  # again at binding.
  if r.primaryContract.isSome and @(r.primaryContract.get) != caRoots().contract:
    return err(
      configError(
        "policy.authority's primary_contract is not the pinned Capability Authority contract"
      )
    )
  # [SPEC RUNTIME l.156-164, l.1563; DECISIONS I88] A system service provider
  # is a provider backed by its instance, and a record that declares no
  # contract gets no provider record (l.1349-1350): an authority record
  # without `primary_contract` declares the pinned contract.
  if r.primaryContract.isNone:
    for m in c.modules.mitems:
      if m.instance == p.authority:
        m.record.primaryContract =
          Opt.some(rootOf(SchemaCommitment(schema_root: caRoots().contract)))
  # [SPEC RUNTIME l.1550] A candidate does not bind or authorize itself: the
  # authority is never the orchestration instance, whose module name is outside
  # the reserved prefix (checked above).
  # [C8] The authority keeps grants and audit in its state; the Runtime keeps
  # its identity, so decisions and grants name the same Runtime across starts.
  if c.storeDir.isNone:
    return err(configError("capability-authority needs store_dir"))
  if r.stateAssignment.isNone:
    return err(configError("the authority instance needs a state_assignment"))
  if c.stateRoot.isNone:
    return err(configError("capability-authority needs state_root"))
  var deadline = DefaultEvaluationDeadline
  if p.evaluation_deadline_ms.isSome:
    let v = p.evaluation_deadline_ms.get
    if v < MinDeadlineMs or v > MaxEvaluationDeadlineMs:
      return err(configError("evaluation_deadline_ms must be 1 to 60000 milliseconds"))
    deadline = initDuration(milliseconds = int64(v))
  # [C34(a)] An evaluation never outlasts the start it decides.
  if deadline >= c.startupDeadline:
    return err(configError("evaluation_deadline_ms must be below startup_deadline_ms"))
  # [C9] 8a's policy format, checked as the authority will load it.
  let bytes = encodeCbor(toCbor(p.policy))
  let loaded = loadPolicy(bytes, profile, c.runtimeInstanceId).valueOr:
    return err(configError(error))
  c.policyRuntimes = loaded.runtimeRefs
  c.policyRemoteControl = loaded.remoteControlReport
  c.authority = Opt.some(
    AuthorityPolicy(
      instance: p.authority,
      evaluationDeadline: deadline,
      recovery: p.recovery.get(false),
    )
  )
  c.authorityPolicy = bytes
  ok()

const PackageManagerModule* = "logos_package_manager"
  ## [SPEC RUNTIME l.293; PM App A] the module name the responsibility assigns

func checkPackageManagerMark(
    c: var HostConfig, mark: Opt[string]
): Result[void, ConfigError] =
  ## [IMPL-DECISION G490; Q1 (a)] The top-level `package_manager` mark, as
  ## `orchestration` and `policy.authority` name theirs: a listed instance of
  ## exactly `logos_package_manager`, `hosted_dynamic` with placement `process`
  ## (C1; a direct one would be PKG-0006's case), and neither the orchestration
  ## nor the authority instance. Without it no hosted module may use the reserved
  ## prefix: its host refuses the name, and the Runtime the surface.
  if mark.isNone:
    for m in c.modules:
      if m.record.pendingPackage.isSome:
        return err(
          configError(
            "module instance " & m.instance &
              ": package-backed entries need package_manager"
          )
        )
    for d in c.declarations:
      if d.record.pendingPackage.isSome:
        return err(
          configError(
            "declaration " & d.record.module &
              ": package-backed entries need package_manager"
          )
        )
    return ok()
  let id = mark.get
  var found = false
  var r: ModuleRecord
  for m in c.modules:
    if m.instance == id:
      found = true
      r = m.record
  if not found:
    return err(configError("package_manager names no instance in modules"))
  if r.module != PackageManagerModule:
    return err(configError("package_manager's module is not " & PackageManagerModule))
  if r.strategy != stHostedDynamic or r.placement notin ["process", "sandbox"]:
    return err(
      configError(
        "package_manager must be a hosted_dynamic instance with placement process or sandbox"
      )
    )
  if id == c.orchestration:
    return err(configError("package_manager names the orchestration instance"))
  if c.authority.isSome and c.authority.get.instance == id:
    return err(configError("package_manager names the authority instance"))
  c.packageManager = Opt.some(id)
  ok()

func checkArtifactAdoption(
    c: var HostConfig, list: Opt[seq[string]]
): Result[void, ConfigError] =
  ## [IMPL-DECISION G505] The top-level `artifact_adoption` list: present, it is
  ## not empty and names each instance once, and each is a listed dynamic
  ## instance (`direct_dynamic` or `hosted_dynamic`) that is neither the
  ## orchestration nor the authority instance. Listing one is the host's
  ## assertion that it keeps its state, grants and settings across a new
  ## library: reconcile then takes a new artifact hash for it at a start when
  ## every other fact is equal.
  if list.isNone:
    return ok()
  if list.get.len == 0:
    return err(configError("artifact_adoption is present but empty"))
  var ids: seq[string]
  for id in list.get:
    if id in ids:
      return err(configError("artifact_adoption names " & id & " twice"))
    ids.add(id)
    var found = false
    var r: ModuleRecord
    for m in c.modules:
      if m.instance == id:
        found = true
        r = m.record
    if not found:
      return
        err(configError("artifact_adoption names " & id & ", which is not in modules"))
    if id == c.orchestration:
      return err(configError("artifact_adoption names the orchestration instance"))
    if c.authority.isSome and c.authority.get.instance == id:
      return err(configError("artifact_adoption names the authority instance"))
    if r.strategy notin {stDirectDynamic, stHostedDynamic}:
      return err(
        configError(
          "artifact_adoption names " & id & ", which is not a dynamic instance"
        )
      )
    if r.pendingPackage.isSome:
      return err(
        configError(
          "artifact_adoption names " & id & ", which is a package-backed instance (G505)"
        )
      )
  c.artifactAdoption = ids
  ok()

proc checkPermissions(
    c: var HostConfig, p: Opt[LcnAppPermissions], profile: var PermissionProfile
): Result[void, ConfigError] =
  ## [I93; G110, G279, G253; plan §2.2] `permissions`: the profile this
  ## library ships under that name, and the protected initial settings of new
  ## instances. Each entry is unique by (module, instance); an `instance`
  ## names a configured instance of that module; neither names the Module
  ## Loader, whose settings are its construction's (G246, G253); each array is
  ## ascending, defined and conforming (R l.2462-2463) and names only
  ## permissions the Runtime enforces (G280). [Rev R3] The orchestration
  ## instance, and under `capability-authority` the authority instance, are
  ## provisioned with the profile's minimum, since bootstrap starts them
  ## through the precheck (G284).
  if p.isNone:
    return ok()
  let profileName =
    case p.get.profile.kind
    of LcnAppPermissionsProfileChoiceKind.Case0: ProfileV1
    of LcnAppPermissionsProfileChoiceKind.Case1: ProfileV2
    of LcnAppPermissionsProfileChoiceKind.Case2: ProfileV3
  let source = builtinProfile(profileName).valueOr:
    return err(configError("permissions.profile names no profile this library ships"))
  profile = build(source)
  checkProfile(profile).isOkOr:
    return err(configError("the permission profile is not valid: " & error))
  c.permissions = source
  if p.get.default_package_permissions.isSome:
    var xs: seq[PermissionSetting]
    for s in p.get.default_package_permissions.get:
      xs.add(PermissionSetting(permission: s.permission, constraints: s.constraints))
    profile.checkSettings(xs).isOkOr:
      return err(
        configError(
          "permissions.default_package_permissions" & (
            case error
            of peUnordered: " is not ascending by permission name"
            of peUnknown: " names a permission the profile does not define"
            of peInvalid: " has constraints the permission does not admit"
          )
        )
      )
    for s in xs:
      if not profile.activeIn(s.permission):
        return err(
          configError(
            "permissions.default_package_permissions names " & s.permission &
              ", which is not enforced"
          )
        )
    c.defaultPackagePermissions = Opt.some(xs)
  if p.get.initial.isSome:
    let initial = p.get.initial.get
    if initial.len == 0:
      return err(configError("permissions.initial is present but empty"))
    var seen = initHashSet[(string, string)]()
    for e in initial:
      let instance = e.instance.get("")
      let what =
        "permissions.initial entry for " &
        (if instance.len > 0: "instance " & instance
        else: "module " & e.module)
      if (e.module, instance) in seen:
        return err(configError(what & " is listed twice"))
      seen.incl((e.module, instance))
      if e.module == LoaderModuleName or instance == LoaderInstanceId:
        return err(configError(what & " names the reserved Module Loader"))
      var instPlacement = ""
      if instance.len > 0:
        var found = false
        for m in c.modules:
          if m.instance == instance:
            found = true
            instPlacement = m.record.placement
            if m.record.module != e.module:
              return err(configError(what & " names an instance of another module"))
        if not found:
          return err(configError(what & " names no instance in modules"))
      var xs: seq[PermissionSetting]
      for s in e.permissions:
        xs.add(PermissionSetting(permission: s.permission, constraints: s.constraints))
      profile.checkSettings(xs).isOkOr:
        return err(
          configError(
            what & (
              case error
              of peUnordered: " is not ascending by permission name"
              of peUnknown: " names a permission the profile does not define"
              of peInvalid: " has constraints the permission does not admit"
            )
          )
        )
      for s in xs:
        let okActive =
          if instance.len > 0:
            profile.activeInFor(s.permission, instPlacement)
          else:
            profile.activeIn(s.permission)
        if not okActive:
          return err(
            configError(what & " names " & s.permission & ", which is not enforced")
          )
      c.initialSettings.add(
        InitialSettings(module: e.module, instance: instance, permissions: xs)
      )
  # [CAP-0084; Track B Fix 4] Verify every configured module instance's
  # resolved initial settings (instance override, else module-level entry, else
  # default_package_permissions) are active for its placement.
  for m in c.modules:
    var resolved = Opt.none(seq[PermissionSetting])
    for e in c.initialSettings:
      if e.module == m.record.module and e.instance == m.instance:
        resolved = Opt.some(e.permissions)
        break
    if resolved.isNone:
      for e in c.initialSettings:
        if e.module == m.record.module and e.instance.len == 0:
          resolved = Opt.some(e.permissions)
          break
    if resolved.isNone and m.record.pendingPackage.isSome and
        m.record.placement != "sandbox" and c.defaultPackagePermissions.isSome:
      resolved = Opt.some(c.defaultPackagePermissions.get)
    if resolved.isSome:
      for s in resolved.get:
        if not profile.activeInFor(s.permission, m.record.placement):
          return err(
            configError(
              "permissions for instance " & m.instance & " name " & s.permission &
                ", which is not enforced for placement " &
                (if m.record.placement.len > 0: m.record.placement else: "direct")
            )
          )
  ok()

func provisioned(c: HostConfig, profile: PermissionProfile, instance: string): bool =
  ## [Rev R3; Q2] The instance's initial settings hold the profile's minimum
  ## for its placement.
  var module = ""
  var placement = ""
  for m in c.modules:
    if m.instance == instance:
      module = m.record.module
      placement = m.record.placement
  var settings = Opt.none(seq[PermissionSetting])
  for e in c.initialSettings:
    if e.module == module and e.instance == instance:
      settings = Opt.some(e.permissions)
  if settings.isNone:
    for e in c.initialSettings:
      if e.module == module and e.instance.len == 0:
        settings = Opt.some(e.permissions)
  profile.missingFor(settings.get(newSeq[PermissionSetting]()), placement).len == 0

proc checkCallAudit(c: var HostConfig, a: LcnAppCallAudit): Result[void, ConfigError] =
  ## [I85; plan §3.2] `call_audit` (CA §9, §9.1).
  c.callAudit = true
  if a.call_records.isSome:
    let v = a.call_records.get
    if v < 1 or v > uint32(MaxCallRecords):
      return err(configError("call_audit.call_records must be 1 to 1000000"))
    c.callRecords = int(v)
  if a.admission_call_records.isSome:
    let v = a.admission_call_records.get
    if v < 1 or v > uint32(MaxCallRecords):
      return err(configError("call_audit.admission_call_records must be 1 to 1000000"))
    c.admissionCallRecords = int(v)
  if a.evidence.isSome:
    let k = a.evidence.get
    ?checkPath("call_audit.evidence.secret_key_file", k.secret_key_file)
    # [C8] Evidence names this Runtime, so its identity persists.
    if c.storeDir.isNone:
      return err(configError("call_audit.evidence needs store_dir"))
    c.evidence =
      Opt.some(EvidenceKeySetting(kid: k.kid, secretKeyFile: k.secret_key_file))
  ok()

const
  MsNanos = 1_000_000'i64
  MiB = 1024 * 1024

proc checkTransport(
    c: var HostConfig, t: Opt[LcnAppTransport]
): Result[void, ConfigError] =
  ## [SPEC TRANSPORT §2.1, §5.2, §8.6; I90] The configured limits over
  ## `defaultTransportConfig()`. A larger `frame_limit` raises the limits that
  ## must hold one maximal frame, unless they are configured too [IMPL]; then
  ## `TransportConfig.validate` runs, and its refusal names the limit.
  var x = defaultTransportConfig()
  x.maxPayloadDepth = c.maxPayloadDepth
  if t.isSome:
    let a = t.get
    if a.frame_limit.isSome:
      let f = a.frame_limit.get
      if f < MinFrameLimit:
        return err(configError("transport.frame_limit must be at least 16777216"))
      x.frameLimit = f
      x.peerFrameLimit = f
      let n = int(f)
      x.connOutputBytes = max(x.connOutputBytes, 2 * n + 64 * 1024)
      x.callerUndeliveredBytes = max(x.callerUndeliveredBytes, 2 * n)
      x.maxHelloInputBytes = max(x.maxHelloInputBytes, 2 * n)
      x.maxInputBytes = max(x.maxInputBytes, 4 * n)
      x.maxOutputBytes = max(x.maxOutputBytes, 4 * x.connOutputBytes)
    template millis(field: untyped, v: Opt[uint32], name: string) =
      if v.isSome:
        if v.get < MinDeadlineMs or v.get > MaxDeadlineMs:
          return
            err(configError("transport." & name & " must be 1 to 3600000 milliseconds"))
        x.field = int64(v.get) * MsNanos

    millis(helloTimeout, a.hello_timeout_ms, "hello_timeout_ms")
    millis(writeStallTimeout, a.write_stall_timeout_ms, "write_stall_timeout_ms")
    if a.max_pending_output_bytes.isSome:
      let v = a.max_pending_output_bytes.get
      if v == 0 or v > uint64(high(int32)) * 16:
        return err(configError("transport.max_pending_output_bytes is out of range"))
      x.maxPendingOutputBytes = int(v)
    if a.conn_output_bytes.isSome:
      x.connOutputBytes = int(a.conn_output_bytes.get)
      x.maxOutputBytes = max(x.maxOutputBytes, x.connOutputBytes)
    if a.caller_undelivered_bytes.isSome:
      x.callerUndeliveredBytes = int(a.caller_undelivered_bytes.get)
    if a.max_inbound.isSome:
      x.maxInbound = int(a.max_inbound.get)
      x.maxPendingHellos = min(x.maxPendingHellos, x.maxInbound)
    if a.max_outbound.isSome:
      x.maxOutbound = int(a.max_outbound.get)
    if a.max_calls.isSome:
      x.maxCalls = int(a.max_calls.get)
    if a.max_in_flight.isSome:
      x.maxInFlight = int(a.max_in_flight.get)
  x.validate().isOkOr:
    return err(configError("transport: " & error))
  c.transport = x
  ok()

proc checkRouting(
    c: var HostConfig, rules: Opt[seq[LcnAppRoutingRule]]
): Result[void, ConfigError] =
  ## [IMPL-DECISION G254; I90] `routing`, as `routing.checkRules`.
  if rules.isNone:
    return ok()
  if rules.get.len == 0:
    return err(configError("routing is present but empty"))
  for r in rules.get:
    c.routing.add(
      RoutingRule(
        caller: r.caller,
        callee: r.callee,
        mode:
          case r.mode.kind
          of LcnAppRoutingRuleModeChoiceKind.Direct: rmDirect
          of LcnAppRoutingRuleModeChoiceKind.Local_transport: rmLocalTransport
        ,
      )
    )
  checkRules(c.routing, unixStreamSupported()).isOkOr:
    return err(configError("routing: " & error))
  ok()

proc checkProgramFile*(field, path: string): Result[void, string] =
  ## [plan §2.2; G264; G410] A program the Runtime's host starts is protected
  ## deployment input (LOADER l.107-108): an absolute path to a regular
  ## executable file, owned by the daemon's user or by root, writable by its
  ## owner only, and no symbolic link at its last component. Its directories
  ## are the deployment's. `field` names the setting in each message.
  if not path.isAbsolute:
    return err(field & " must be an absolute path")
  when defined(posix):
    var st: posix.Stat
    if posix.lstat(cstring(path), st) != 0:
      return err(field & " does not exist")
    if posix.S_ISLNK(st.st_mode):
      return err(field & " is a symbolic link")
    if not posix.S_ISREG(st.st_mode):
      return err(field & " is not a regular file")
    if st.st_uid != posix.geteuid() and st.st_uid != 0:
      return err(field & " is owned by another user")
    let mode = uint32(st.st_mode)
    if (mode and 0o022'u32) != 0:
      return err(field & " is writable by its group or others")
    if (mode and 0o100'u32) == 0:
      return err(field & " is not executable")
    ok()
  elif defined(windows):
    if not unixStreamSupported():
      return err(field & " is not supported on this platform")
    var errBuf: array[256, char]
    if winCheckProgramFile(cstring(path), addr errBuf[0], cint(errBuf.len)) != 0:
      return err(field & " " & $cast[cstring](addr errBuf[0]))
    ok()
  else:
    # [plan §2.1] Nothing is started as a separate program here.
    err(field & " is not supported on this platform")

proc checkDirectStatic(c: HostConfig, r: LcnAppRuntime): Result[void, ConfigError] =
  ## [IMPL; G900] With `lcnDirectStaticOnly`: no module or declaration of another
  ## strategy, and neither program, whatever the path names.
  for m in c.modules:
    if m.record.strategy != stDirectStatic:
      return err(
        configError(
          "module instance " & m.instance & ": " & $m.record.strategy & " is refused: " &
            DirectStaticRule
        )
      )
  for d in c.declarations:
    if d.record.strategy != stDirectStatic:
      return err(
        configError(
          "declaration " & d.record.module & ": " & $d.record.strategy & " is refused: " &
            DirectStaticRule
        )
      )
  if r.module_host.isSome:
    return err(configError("module_host is refused: " & DirectStaticRule))
  if r.host_programs.isSome:
    return err(configError("host_programs is refused: " & DirectStaticRule))
  if r.remote_program.isSome:
    return err(configError("remote_program is refused: " & DirectStaticRule))
  ok()

proc checkHostProgram(path: string): Result[void, ConfigError] =
  ## The Module Host's program (`checkProgramFile`).
  checkProgramFile("module_host", path).isOkOr:
    return err(configError(error))
  ok()

proc checkModuleHost(c: var HostConfig, r: LcnAppRuntime): Result[void, ConfigError] =
  ## [plan §2.2, §3; R4] `module_host`, `module_host_env`, and no hosted
  ## record without a program [IMPL]: the mistake is named where it was made.
  if r.module_host.isSome:
    ?checkHostProgram(r.module_host.get)
    c.moduleHost = Opt.some(r.module_host.get)
  if r.module_host_env.isSome:
    if r.module_host_env.get.len == 0:
      return err(configError("module_host_env is present but empty"))
    var seen = initHashSet[string]()
    for n in r.module_host_env.get:
      if '=' in n or n in seen:
        return err(configError("module_host_env names " & n & " badly or twice"))
      seen.incl(n)
      c.moduleHostEnv.add(n)
  c.allowCoreDumps = r.allow_core_dumps.get(false)
  if c.moduleHost.isNone:
    for m in c.modules:
      if m.record.strategy == stHostedDynamic:
        return err(
          configError(
            "module instance " & m.instance & ": hosted_dynamic needs module_host"
          )
        )
    for d in c.declarations:
      if d.record.strategy == stHostedDynamic:
        return err(
          configError(
            "declaration " & d.record.module & ": hosted_dynamic needs module_host"
          )
        )
  var hosted: seq[string]
  for m in c.modules:
    if m.record.strategy == stHostedDynamic:
      hosted.add(m.record.module)
  for d in c.declarations:
    if d.record.strategy == stHostedDynamic:
      hosted.add(d.record.module)
  checkHostedRules(c.routing, hosted).isOkOr:
    return err(configError("routing: " & error))
  ok()

proc asRc[A, B](x: A, _: typedesc[B]): Result[B, ConfigError] =
  ## [G412] A configuration's copy of a Runtime Control record as the record:
  ## the rules are the mirrored contract's, renamed (`rcRecordRules`), so the
  ## bytes are the same.
  let bytes = encode(x).valueOr:
    return err(configError("remote: " & error))
  let v = B.decode(bytes).valueOr:
    return err(configError("remote: " & error))
  ok(v)

proc checkRemote(
    c: var HostConfig, r: Opt[LcnAppRemote], rt: LcnAppRuntime
): Result[void, ConfigError] =
  ## [G408, G412, G415; SPEC RUNTIME l.2721-2738, l.3289-3322] `remote` and
  ## `runtime.remote_program`. The snapshot is one trust snapshot as the
  ## remote processes take it. The deployment's records are validated as
  ## Runtime Control validates them (l.3319-3321): an address whose profile
  ## its transport does not select (l.2704-2705), a listener given twice, an
  ## export naming no listener here or a provider of another Runtime, or an
  ## export given twice, is refused. Enabling a listener needs the remote
  ## program and the `tls-tcp` profile, the one this build has (G298 as G412
  ## re-decides it). Whether each export's provider is this Runtime's own is
  ## checked against the state at bootstrap.
  if rt.remote_program.isSome:
    checkProgramFile("remote_program", rt.remote_program.get).isOkOr:
      return err(configError(error))
    c.remoteProgram = Opt.some(rt.remote_program.get)
  if r.isNone:
    return ok()
  let x = r.get
  if x.snapshot.isSome == x.snapshot_file.isSome:
    return err(configError("remote requires exactly one of snapshot and snapshot_file"))
  var snapBytes: seq[byte]
  if x.snapshot_file.isSome:
    ?checkPath("remote.snapshot_file", x.snapshot_file.get)
    snapBytes = readPrivateFile(
      "remote.snapshot_file", x.snapshot_file.get, MaxRemoteTrustBytes
    ).valueOr:
      return err(configError(error))
  else:
    snapBytes = x.snapshot.get
  let m = LcnRchMessage.decode(snapBytes).valueOr:
    return err(configError("remote.snapshot: " & error))
  if m.kind != LcnRchMessageKind.lcn_Rch_snapshot:
    return err(configError("remote.snapshot is not a trust snapshot"))
  let t = snapshotOf(m.arm_lcn_Rch_snapshot).valueOr:
    return err(configError("remote.snapshot: " & error))
  var rc = RemoteConfig(
    snapshot: snapBytes,
    facadeFreshnessMs: DefaultFacadeFreshnessMs,
    maxContinuationHops: DefaultMaxContinuationHops,
    facadeRefreshTimeoutMs: DefaultFacadeRefreshTimeoutMs,
    handshakeTimeoutMs: uint32(DefaultHandshakeTimeoutMs),
    openTimeoutMs: DefaultOpenTimeoutMs,
    processStartTimeoutMs: DefaultProcessStartTimeoutMs,
    keepAliveIdleMs: uint32(DefaultKeepAliveIdleMs),
    keepAliveIntervalMs: uint32(DefaultKeepAliveIntervalMs),
    keepAliveProbes: uint32(DefaultKeepAliveProbes),
    unacknowledgedMs: uint32(DefaultUnacknowledgedMs),
  )
  if x.in_process.isSome:
    if not InProcessRemote:
      return err(
        configError(
          "remote.in_process is not supported by this build (lcnInProcessRemote)"
        )
      )
    if c.remoteProgram.isSome:
      return err(
        configError(
          "remote.in_process and runtime.remote_program are mutually exclusive"
        )
      )
    if c.authority.isNone:
      return err(
        configError(
          "remote.in_process is refused under policy.kind allow-all; capability-authority is required"
        )
      )
    if c.storeDir.isNone:
      return err(configError("remote.in_process requires runtime.store_dir"))
    if c.runtimeInstanceId.len == 0 or not isRuntimeIdV4(c.runtimeInstanceId):
      return err(
        configError(
          "remote.in_process requires an explicit canonical lowercase UUIDv4 runtime.runtime_instance_id"
        )
      )
    let ip = x.in_process.get
    # [IMPL-DECISION G1540] A key and its certificate, or neither of them.
    if ip.key_file.isSome:
      ?checkPath("remote.in_process.key_file", ip.key_file.get)
      if ip.certificate.isSome == ip.certificate_file.isSome:
        return err(
          configError(
            "remote.in_process.key_file requires exactly one of certificate and certificate_file"
          )
        )
    elif ip.certificate.isSome or ip.certificate_file.isSome:
      return
        err(configError("remote.in_process gives a certificate and no key_file for it"))
    if ip.certificate_file.isSome:
      ?checkPath("remote.in_process.certificate_file", ip.certificate_file.get)
    rc.inProcess = Opt.some(
      RemoteInProcessConfig(
        keyFile: ip.key_file,
        certificate: ip.certificate,
        certificateFile: ip.certificate_file,
        trustReestablishRevision: ip.trust_reestablish_revision,
      )
    )
  let hasRemoteBackend = c.remoteProgram.isSome or rc.inProcess.isSome
  # [IMPL-DECISION G1540] Only an in-process Runtime can be without one: a host with
  # `remote_program` gives its certificate with the hooks.
  let hasCredential = rc.inProcess.isNone or rc.inProcess.get.keyFile.isSome
  if x.facade_freshness_ms.isSome:
    let ms = x.facade_freshness_ms.get
    if ms < MinFacadeFreshnessMs or ms > MaxFacadeFreshnessMs:
      return err(
        configError(
          "remote.facade_freshness_ms must be " & $MinFacadeFreshnessMs & " to " &
            $MaxFacadeFreshnessMs & " milliseconds"
        )
      )
    rc.facadeFreshnessMs = ms
  if x.max_continuation_hops.isSome:
    let hops = x.max_continuation_hops.get
    if hops < MinContinuationHops or hops > MaxContinuationHops:
      return err(
        configError(
          "remote.max_continuation_hops must be " & $MinContinuationHops & " to " &
            $MaxContinuationHops
        )
      )
    rc.maxContinuationHops = hops
  # [IMPL; G1200] The four remote timeouts: an absent field keeps its default.
  template remoteTimeout(field: untyped, name: string, lo, hi: uint32, dest: untyped) =
    if x.field.isSome:
      let ms = x.field.get
      if ms < lo or ms > hi:
        return err(
          configError(
            "remote." & name & " must be " & $lo & " to " & $hi & " milliseconds"
          )
        )
      dest = ms

  remoteTimeout(
    facade_refresh_timeout_ms, "facade_refresh_timeout_ms", MinFacadeRefreshTimeoutMs,
    MaxFacadeRefreshTimeoutMs, rc.facadeRefreshTimeoutMs,
  )
  remoteTimeout(
    handshake_timeout_ms, "handshake_timeout_ms", MinHandshakeTimeoutMs,
    MaxHandshakeTimeoutMs, rc.handshakeTimeoutMs,
  )
  remoteTimeout(
    open_timeout_ms, "open_timeout_ms", MinOpenTimeoutMs, MaxOpenTimeoutMs,
    rc.openTimeoutMs,
  )
  remoteTimeout(
    process_start_timeout_ms, "process_start_timeout_ms", MinProcessStartTimeoutMs,
    MaxProcessStartTimeoutMs, rc.processStartTimeoutMs,
  )
  # [IMPL; G1353] How a peer that no longer answers is noticed.
  remoteTimeout(
    keep_alive_idle_ms,
    "keep_alive_idle_ms",
    uint32(MinSilenceMs),
    uint32(MaxSilenceMs),
    rc.keepAliveIdleMs,
  )
  remoteTimeout(
    keep_alive_interval_ms,
    "keep_alive_interval_ms",
    uint32(MinSilenceMs),
    uint32(MaxSilenceMs),
    rc.keepAliveIntervalMs,
  )
  remoteTimeout(
    unacknowledged_ms,
    "unacknowledged_ms",
    uint32(MinSilenceMs),
    uint32(MaxSilenceMs),
    rc.unacknowledgedMs,
  )
  if x.keep_alive_probes.isSome:
    let n = x.keep_alive_probes.get
    if n < uint32(MinKeepAliveProbes) or n > uint32(MaxKeepAliveProbes):
      return err(
        configError(
          "remote.keep_alive_probes must be " & $MinKeepAliveProbes & " to " &
            $MaxKeepAliveProbes
        )
      )
    rc.keepAliveProbes = n
  if x.open_admission.isSome:
    for name, value in x.open_admission.get.fieldPairs:
      for o in OpenLimit:
        if $o == name and value.isSome:
          let b = OpenLimitBounds[o]
          if value.get < uint32(b.least) or value.get > uint32(b.most):
            return err(
              configError(
                "remote.open_admission." & name & " must be " & $b.least & " to " &
                  $b.most
              )
            )
          rc.openLimits.open(o) = int(value.get)
  for id in t.runtimes(RemoteTlsTcp):
    let e = t.record(id, RemoteTlsTcp)
    if e.isSome and e.get.status == rsActive:
      rc.enrolled.add(id)
  for id in t.runtimes(RemoteOpenTlsTcp):
    let e = t.record(id, RemoteOpenTlsTcp)
    if e.isSome and e.get.status == rsActive:
      rc.openTrusted.add(id)
  var seen = initHashSet[seq[byte]]()
  for l in x.listeners.get(@[]):
    let v = ?asRc(l, LogosNSRuntimeControlRemoteListenerRecord)
    let key = addressKey(v.address)
    if v.address.mismatching:
      return err(
        configError(
          "remote.listeners: an address whose profile its transport does not select"
        )
      )
    if key in seen:
      return err(configError("remote.listeners: an address is given twice"))
    seen.incl(key)
    if v.enabled:
      if not hasRemoteBackend:
        return err(
          configError(
            "remote.listeners: an enabled listener needs runtime.remote_program or remote.in_process"
          )
        )
      if not hasCredential:
        return
          err(configError("remote.listeners: an enabled listener " & NeedsCredential))
      if v.address.isQuic:
        return err(
          configError(
            "remote.listeners: remote transport is not supported by this Runtime for quic"
          )
        )
    rc.listeners.add(v)
  var exported = initHashSet[(seq[byte], string)]()
  for e in x.exports.get(@[]):
    let v = ?asRc(e, LogosNSRuntimeControlProviderExportRecord)
    let key = addressKey(v.listener)
    if key notin seen:
      return err(configError("remote.exports: an export names no listener here"))
    if v.provider.runtime_instance_id.isSome and c.runtimeInstanceId.len > 0 and
        v.provider.runtime_instance_id.get != c.runtimeInstanceId:
      return
        err(configError("remote.exports: an export names another Runtime's provider"))
    let pair = (key, v.provider.provider)
    if pair in exported:
      return err(configError("remote.exports: an export is given twice"))
    exported.incl(pair)
    rc.exports.add(v)
  if x.facades.isSome:
    let facades = x.facades.get
    if facades.len == 0:
      return err(configError("remote.facades is present but empty"))
    var seenFacades = initHashSet[string]()
    var instanceIds = initHashSet[string]()
    for m in c.modules:
      instanceIds.incl(m.instance)
    for f in facades:
      let what = "remote.facades (" & f.provider & ")"
      if f.provider.startsWith("logos_"):
        return err(configError(what & ": provider id uses reserved logos_ prefix"))
      if isRuntimeForm(f.provider):
        return
          err(configError(what & ": provider id uses a Runtime-assigned name form"))
      if f.provider in seenFacades:
        return err(configError(what & ": duplicate facade provider id"))
      if f.provider in instanceIds or f.provider == LoaderInstanceId:
        return err(configError(what & ": provider id collides with a local instance"))
      seenFacades.incl(f.provider)
      checkModuleName(f.module, system = false).isOkOr:
        return err(configError(what & ": " & error))
      if not isRuntimeIdV4(f.target.runtime_instance_id):
        return err(
          configError(
            what & ": target.runtime_instance_id must be a canonical lowercase UUIDv4"
          )
        )
      if c.runtimeInstanceId.len > 0 and
          f.target.runtime_instance_id == c.runtimeInstanceId:
        return err(
          configError(what & ": target.runtime_instance_id must not be this Runtime")
        )
      let tAddr = ?asRc(f.target.address, LogosNSRuntimeRemoteListenerAddress)
      if tAddr.mismatching:
        return err(
          configError(what & ": target.address profile does not match its transport")
        )
      if isOpenAdmissionProfile(tAddr.profileOf):
        return err(
          configError(
            what &
              ": remote-module facades require Mutual Runtime Enrollment, not Open Admission"
          )
        )
      if f.target.module.isSome:
        checkModuleName(f.target.module.get, system = false).isOkOr:
          return err(configError(what & ": target.module: " & error))
      let primary = rootOf(f.primary_contract)
      var impls: seq[Digest]
      var exts: seq[Digest]
      if f.implements.isSome:
        if f.implements.get.len == 0:
          return err(configError(what & ": implements is present but empty"))
        for cmt in f.implements.get:
          impls.add(rootOf(cmt))
      if f.extends.isSome:
        if f.extends.get.len == 0:
          return err(configError(what & ": extends is present but empty"))
        for cmt in f.extends.get:
          exts.add(rootOf(cmt))
      var seenContracts = initHashSet[Digest]()
      for d in impls & exts:
        if d in seenContracts:
          return err(
            configError(what & ": an implemented or extended schema commitment repeats")
          )
        seenContracts.incl(d)
      let started = f.started.get(false)
      if started and not hasRemoteBackend:
        return err(
          configError(
            what & ": a started facade needs runtime.remote_program or remote.in_process"
          )
        )
      if started and not hasCredential:
        return err(configError(what & ": a started facade " & NeedsCredential))
      if started and tAddr.isQuic:
        return err(
          configError(
            what & ": remote transport is not supported by this Runtime for quic"
          )
        )
      rc.facades.add(
        RemoteFacadeConfig(
          provider: f.provider,
          module: f.module,
          primaryContract: primary,
          implements: impls,
          extends: exts,
          target: RemoteFacadeTarget(
            runtimeInstanceId: f.target.runtime_instance_id,
            address: tAddr,
            provider: f.target.provider,
            module: f.target.module,
          ),
          started: started,
        )
      )
  c.remote = Opt.some(rc)
  ok()

proc checkHostGroups(
    c: var HostConfig,
    entries: Opt[seq[LcnAppHostGroup]],
    profile: PermissionProfile,
    orchestrationModule: string,
): Result[void, ConfigError] =
  ## [AMEND LOADER §6.1, RUNTIME §5.3; G1311-G1314] `host_groups`: POSIX and
  ## Windows, needs `module_host`, `"process"` placement only, valid controls,
  ## non-empty members excluding system services and orchestration, exact XOR
  ## of `signer` vs `bootstrap_digest`, and cross-group identity uniqueness.
  if entries.isNone:
    return ok()
  if entries.get.len == 0:
    return err(configError("host_groups is present but empty"))
  if DirectStaticOnly:
    return err(configError("host_groups is refused: " & DirectStaticRule))
  var programNames = initHashSet[string]()
  for p in c.hostPrograms:
    programNames.incl(p.name)
  var forbidden = initHashSet[string]()
  if orchestrationModule.len > 0:
    forbidden.incl(orchestrationModule)
  if c.authority.isSome:
    for m in c.modules:
      if m.instance == c.authority.get.instance:
        forbidden.incl(m.record.module)
  if c.packageManager.isSome:
    for m in c.modules:
      if m.instance == c.packageManager.get:
        forbidden.incl(m.record.module)
  for e in entries.get:
    var def: HostGroupDef
    def.name = e.name
    def.placement = e.placement
    if e.program.isSome:
      def.program = Opt.some(e.program.get)
    if e.controls.isSome:
      for s in e.controls.get:
        def.controls.add(
          PermissionSetting(permission: s.permission, constraints: s.constraints)
        )
    for m in e.members:
      var gm: HostGroupMember
      gm.module = m.module
      if m.signer.isSome:
        gm.signer = Opt.some(m.signer.get)
      if m.bootstrap_digest.isSome:
        gm.bootstrapDigest = Opt.some(m.bootstrap_digest.get)
      def.members.add(gm)
    def.allowSoloFallback = e.allow_solo_fallback.get(false)
    let checked =
      validateHostGroupDef(def, profile, c.moduleHost.isSome, programNames, forbidden)
    if checked.isErr:
      return err(configError(checked.error))
    c.hostGroups.add(checked.get)
  let uniq = checkCrossGroupUniqueness(c.hostGroups)
  if uniq.isErr:
    return err(configError(uniq.error))
  ok()

proc checkTransfers(
    c: var HostConfig, entries: Opt[seq[LcnAppStateTransfer]]
): Result[void, ConfigError] =
  ## [SPEC RUNTIME l.3411-3418; IMPL-DECISION I96; G305-G307] `state_transfers`
  ## as far as the configuration decides it: a store and a state root; `to`
  ## a listed instance with a state assignment and `from` not listed (RUNTIME
  ## l.3446), so no chain; one entry per instance on each side; never the
  ## authority instance (wired to its directory before bootstrap) nor the
  ## Loader; `to` never a name of the Runtime's form (`from` may name an
  ## instance created by `create_module`, live or retired); `max_bytes` only
  ## with `copy`. Bootstrap checks the rest against the store (engine
  ## `checkTransfers`).
  if entries.isNone:
    return ok()
  if entries.get.len == 0:
    return err(configError("state_transfers is present but empty"))
  if c.storeDir.isNone or c.stateRoot.isNone:
    return err(configError("state_transfers needs store_dir and state_root"))
  var
    listed = initTable[string, ModuleRecord]()
    sources = initHashSet[string]()
    targets = initHashSet[string]()
  for m in c.modules:
    listed[m.instance] = m.record
  for e in entries.get:
    let what = "state_transfers: " & e.`from` & " to " & e.to
    for id in [e.`from`, e.to]:
      if id == LoaderInstanceId:
        return err(configError(what & " names the reserved Module Loader"))
      if c.authority.isSome and id == c.authority.get.instance:
        return err(configError(what & " names the Capability Authority instance"))
    if isRuntimeForm(e.to):
      return err(configError(what & " uses a Runtime-assigned name form"))
    if e.`from` == e.to:
      return err(configError(what & ": from and to are the same instance"))
    if e.`from` in listed:
      # [SPEC RUNTIME l.3446] The source is retired by the transfer.
      return err(configError(what & ": from is listed in modules"))
    if e.to notin listed:
      return err(configError(what & ": to is not listed in modules"))
    if listed.getOrDefault(e.to).stateAssignment.isNone:
      return err(configError(what & ": to has no state_assignment"))
    if e.`from` in sources:
      return err(configError(what & ": " & e.`from` & " is the source of two entries"))
    if e.to in targets:
      return err(configError(what & ": " & e.to & " is the target of two entries"))
    sources.incl(e.`from`)
    targets.incl(e.to)
    let mode =
      case e.mode.kind
      of LcnAppStateTransferModeChoiceKind.Move: tmMove
      of LcnAppStateTransferModeChoiceKind.Copy: tmCopy
    var limit = 0'u64
    if e.max_bytes.isSome:
      if mode != tmCopy:
        return err(configError(what & ": max_bytes is for copy only"))
      limit = e.max_bytes.get
      if limit < 1 or limit > MaxTransferBytes:
        return err(configError(what & ": max_bytes must be 1 to " & $MaxTransferBytes))
    c.transfers.add(
      StateTransfer(source: e.`from`, target: e.to, mode: mode, maxBytes: limit)
    )
  # [IMPL] No chain: every target is listed and no source is, so no instance
  # is both, and one start never reads a state it has just moved.
  ok()

proc checkProtectedInputs(
    c: var HostConfig, entries: Opt[seq[LcnAppProtectedInput]]
): Result[void, ConfigError] =
  ## [IMPL-DECISION G400] Each entry names a listed instance with a state
  ## assignment, and no instance has two. Messages name the instance, never
  ## the bytes.
  if entries.isNone:
    return ok()
  if entries.get.len == 0:
    return err(configError("protected_inputs is present but empty"))
  var listed = initTable[string, ModuleRecord]()
  for m in c.modules:
    listed[m.instance] = m.record
  var seen = initHashSet[string]()
  for e in entries.get:
    let what = "protected_inputs: " & e.instance
    if e.instance notin listed:
      return err(configError(what & " is not listed in modules"))
    if listed.getOrDefault(e.instance).stateAssignment.isNone:
      return err(configError(what & " has no state_assignment"))
    if e.instance in seen:
      return err(configError(what & " has two entries"))
    seen.incl(e.instance)
    c.protectedInputs.add(ProtectedInput(instance: e.instance, input: e.input))
  ok()

proc checkHostPrograms(c: var HostConfig, r: LcnAppRuntime): Result[void, ConfigError] =
  ## [IMPL-DECISION G1121, G1123, G1127] `host_programs`: names unique, each
  ## path checked as `module_host` is, `env` as `module_host_env` (absent: its
  ## names), `disclaim_responsibility` on macOS only; they need `module_host`.
  ## `require_host_assignment`.
  c.requireHostAssignment = r.require_host_assignment.get(false)
  if r.host_programs.isNone:
    return ok()
  let programs = r.host_programs.get
  if programs.len == 0:
    return err(configError("host_programs is present but empty"))
  if c.moduleHost.isNone:
    return err(configError("host_programs needs module_host"))
  var names = initHashSet[string]()
  for p in programs:
    let field = "host_programs " & p.name
    if p.name in names:
      return err(configError("host_programs names " & p.name & " twice"))
    names.incl(p.name)
    checkProgramFile(field, p.path).isOkOr:
      return err(configError(error))
    var env: seq[string]
    if p.env.isSome:
      if p.env.get.len == 0:
        return err(configError(field & ": env is present but empty"))
      var seen = initHashSet[string]()
      for n in p.env.get:
        if '=' in n or n in seen:
          return err(configError(field & ": env names " & n & " badly or twice"))
        seen.incl(n)
        env.add(n)
    else:
      env = c.moduleHostEnv
    let disclaim = p.disclaim_responsibility.get(false)
    when not (defined(macosx) and not defined(ios)):
      if disclaim:
        return err(configError(field & ": disclaim_responsibility is macOS only"))
    c.hostPrograms.add(
      HostProgram(name: p.name, path: p.path, env: env, disclaim: disclaim)
    )
  ok()

proc checkHostAssignments(
    c: var HostConfig, entries: Opt[seq[LcnAppHostProgramAssignment]]
): Result[void, ConfigError] =
  ## [IMPL-DECISION G1122] `host_program_assignments`: each module's entry
  ## once and each instance's entry once, each program one `host_programs`
  ## defines, never the Module Loader. An instance entry names its module too:
  ## it applies only to that module's instance of that id, a created one as
  ## well; for an instance `modules` lists, its module must be that one.
  if entries.isNone:
    return ok()
  if entries.get.len == 0:
    return err(configError("host_program_assignments is present but empty"))
  for e in entries.get:
    if e.module == LoaderModuleName:
      return
        err(configError("host_program_assignments names the reserved Module Loader"))
    var defined = false
    for p in c.hostPrograms:
      if p.name == e.program:
        defined = true
    if not defined:
      return err(
        configError(
          "host_program_assignments names program " & e.program &
            ", which host_programs does not define"
        )
      )
    if e.instance.isSome:
      let i = e.instance.get
      if i == LoaderInstanceId:
        return
          err(configError("host_program_assignments names the reserved Module Loader"))
      if i in c.hostAssignments.byInstance:
        return
          err(configError("host_program_assignments names instance " & i & " twice"))
      for m in c.modules:
        if m.instance == i and m.record.module != e.module:
          # A mistake in the configuration: the entry could never apply
          # (Fable's M2 code review, finding 6).
          return err(
            configError(
              "host_program_assignments names instance " & i & " under module " &
                e.module & ", but modules lists it with module " & m.record.module
            )
          )
      c.hostAssignments.byInstance[i] = (e.module, e.program)
    else:
      if e.module in c.hostAssignments.byModule:
        return err(
          configError("host_program_assignments names module " & e.module & " twice")
        )
      c.hostAssignments.byModule[e.module] = e.program
  ok()

func checkHostChannels(
    c: var HostConfig, entries: Opt[seq[LcnAppHostChannel]], profile: PermissionProfile
): Result[void, ConfigError] =
  ## [IMPL-DECISION G1130, G1131; C2-C5] `host_channels`: POSIX only, needs
  ## `module_host`, never the Module Loader, no self-channel on the same
  ## `(module, instance)`, no duplicates, `require_display: true` requires
  ## `logos-core-nim.permission-profile.v3`.
  if entries.isNone:
    return ok()
  if entries.get.len == 0:
    return err(configError("host_channels is present but empty"))
  when not defined(posix):
    return err(configError("host_channels is only supported on POSIX platforms"))
  if c.moduleHost.isNone:
    return err(configError("host_channels needs module_host"))
  var seen = initHashSet[string]()
  for e in entries.get:
    if not isValidHostChannelName(e.name):
      return err(
        configError("host_channels entry name must be 1..64 bytes matching [a-z0-9._-]")
      )
    if e.module == LoaderModuleName or e.target_module == LoaderModuleName:
      return err(configError("host_channels names the reserved Module Loader"))
    if (e.instance.isSome and e.instance.get == LoaderInstanceId) or
        (e.target_instance.isSome and e.target_instance.get == LoaderInstanceId):
      return err(configError("host_channels names the reserved Module Loader"))
    if e.module == e.target_module and e.instance == e.target_instance:
      return err(
        configError(
          "host_channels entry " & e.name & " cannot connect a module to itself"
        )
      )
    if e.instance.isSome:
      let inst = e.instance.get
      for m in c.modules:
        if m.instance == inst and m.record.module != e.module:
          return err(
            configError(
              "host_channels names instance " & inst & " under module " & e.module &
                ", but modules lists it with module " & m.record.module
            )
          )
    if e.target_instance.isSome:
      let inst = e.target_instance.get
      for m in c.modules:
        if m.instance == inst and m.record.module != e.target_module:
          return err(
            configError(
              "host_channels names target_instance " & inst & " under target_module " &
                e.target_module & ", but modules lists it with module " & m.record.module
            )
          )
    let reqDisp = e.require_display.get(false)
    if reqDisp and profile.name != ProfileV3:
      return err(
        configError(
          "host_channels entry " & e.name & " sets require_display, which requires " &
            "permissions.profile " & ProfileV3
        )
      )
    let key =
      e.name & "\0" & e.module & "\0" & e.instance.get("") & "\0" & e.target_module &
      "\0" & e.target_instance.get("")
    if key in seen:
      return err(configError("host_channels repeats entry " & e.name))
    seen.incl(key)
    var rule: HostChannelRule
    rule.name = e.name
    rule.module = e.module
    if e.instance.isSome:
      rule.instance = Opt.some(e.instance.get)
    rule.targetModule = e.target_module
    if e.target_instance.isSome:
      rule.targetInstance = Opt.some(e.target_instance.get)
    rule.requireDisplay = reqDisp
    c.hostChannels.add(rule)
  ok()

func checkResourceFolders(
    c: var HostConfig, entries: Opt[seq[LcnAppResourceFolder]]
): Result[void, ConfigError] =
  ## [IMPL-DECISION G1133; C2-C3] `resource_folders`: normalized absolute,
  ## non-root paths disjoint from `work_dir`, `endpoint_dir`, `store_dir`, and
  ## `state_root`; never the Module Loader; each instance/module once.
  if entries.isNone:
    return ok()
  if entries.get.len == 0:
    return err(configError("resource_folders is present but empty"))
  var pmStateDir = ""
  if c.packageManager.isSome and c.stateRoot.isSome:
    for m in c.modules:
      if m.instance == c.packageManager.get and m.record.stateAssignment.isSome:
        pmStateDir = c.stateRoot.get / m.record.stateAssignment.get
        break
  for e in entries.get:
    if e.module == LoaderModuleName:
      return err(configError("resource_folders names the reserved Module Loader"))
    if not isNormalizedAbsPath(e.path) or e.path == "/":
      return err(
        configError(
          "resource_folders for " & e.module &
            ": path must be a normalized absolute non-root path"
        )
      )
    if within(e.path, c.workDir) or within(c.workDir, e.path):
      return err(configError("resource_folders path must not overlap work_dir"))
    if within(e.path, c.endpointDir) or within(c.endpointDir, e.path):
      return err(configError("resource_folders path must not overlap endpoint_dir"))
    if c.storeDir.isSome and
        (within(e.path, c.storeDir.get) or within(c.storeDir.get, e.path)):
      return err(configError("resource_folders path must not overlap store_dir"))
    if c.stateRoot.isSome and
        (within(e.path, c.stateRoot.get) or within(c.stateRoot.get, e.path)):
      # [G1139; D1-C1] Allow read-only packaged resource folders strictly below
      # `<state_root>/<pmState>/install/r/<32-hex>/a/<subdir>` when package_manager
      # is configured with `state_assignment`.
      if not (
        within(e.path, c.stateRoot.get) and e.path != c.stateRoot.get and
        isAllowedPmResourceDir(e.path, pmStateDir)
      ):
        return err(configError("resource_folders path must not overlap state_root"))
    if e.instance.isSome:
      let i = e.instance.get
      if i == LoaderInstanceId:
        return err(configError("resource_folders names the reserved Module Loader"))
      if i in c.resourceFolders.byInstance:
        return err(configError("resource_folders names instance " & i & " twice"))
      for m in c.modules:
        if m.instance == i and m.record.module != e.module:
          return err(
            configError(
              "resource_folders names instance " & i & " under module " & e.module &
                ", but modules lists it with module " & m.record.module
            )
          )
      c.resourceFolders.byInstance[i] = (e.module, e.path)
    else:
      if e.module in c.resourceFolders.byModule:
        return err(configError("resource_folders names module " & e.module & " twice"))
      c.resourceFolders.byModule[e.module] = e.path
  ok()

func checkStopDeadlines(
    c: var HostConfig, entries: Opt[seq[LcnAppStopDeadline]]
): Result[void, ConfigError] =
  ## [IMPL-DECISION G561] `stop_deadlines`: exactly one of `module` and
  ## `instance`, each at most once, an instance listed in `modules`, never the
  ## Module Loader, and a deadline as every deadline.
  if entries.isNone:
    return ok()
  if entries.get.len == 0:
    return err(configError("stop_deadlines is present but empty"))
  for e in entries.get:
    if e.module.isSome == e.instance.isSome:
      return err(
        configError("a stop_deadlines entry names exactly one of module and instance")
      )
    let ms = Opt.some(e.deadline_ms)
    if e.module.isSome:
      let m = e.module.get
      if m == LoaderModuleName:
        return err(configError("stop_deadlines names the reserved Module Loader"))
      if m in c.stopDeadlines.byModule:
        return err(configError("stop_deadlines names module " & m & " twice"))
      c.stopDeadlines.byModule[m] =
        ?deadline("stop_deadlines module " & m & " deadline_ms", ms, c.stopDeadline)
    else:
      let i = e.instance.get
      if i == LoaderInstanceId:
        return err(configError("stop_deadlines names the reserved Module Loader"))
      if i in c.stopDeadlines.byInstance:
        return err(configError("stop_deadlines names instance " & i & " twice"))
      var listed = false
      for m in c.modules:
        if m.instance == i:
          listed = true
      if not listed:
        return err(
          configError(
            "stop_deadlines names instance " & i & ", which is not in modules"
          )
        )
      c.stopDeadlines.byInstance[i] =
        ?deadline("stop_deadlines instance " & i & " deadline_ms", ms, c.stopDeadline)
  ok()

proc decodeHostConfig*(
    format: string, data: openArray[byte]
): Result[HostConfig, ConfigError] =
  ## [SPEC RUNTIME §13.3] Decodes and validates one configuration; RUN-0741.
  ## Every check, without `parseHostConfig`'s refusal of what is not built
  ## yet: for tests of the checks themselves.
  if format != AppConfigFormat:
    return err(configError("unsupported configuration format"))
  # [SPEC RUNTIME §8 l.1336-1337] One deterministic-CBOR value, nothing after it.
  let v = decodeCbor(data).valueOr:
    return err(cborFailure(error))
  # [IMPL-DECISION G1423] Before the schema: a configuration made for another
  # version may not match this one's, and that answer would not say why.
  let madeFor = v.lookup("core_version")
  if madeFor.isSome and madeFor.get.kind == ckText and madeFor.get.text.len in 1 .. 64 and
      madeFor.get.text != CoreVersion:
    return err(
      configError(
        "core_version is " & shown(madeFor.get.text) & ", but this library is " &
          "logos-core-nim " & CoreVersion & ": make the generated rules again with " &
          "this version's lcn-app-config"
      )
    )
  # [S5] Name an unknown policy kind before the schema's generic answer.
  let policy = v.lookup("policy")
  if policy.isSome:
    let kind = policy.get.lookup("kind")
    if kind.isSome and kind.get.kind == ckText and
        kind.get.text notin ["allow-all", "capability-authority"]:
      return err(configError("this policy kind is not supported yet"))
  let cfg = LcnAppConfig.fromCbor(v).valueOr:
    return err(configError("the configuration does not match lcn.app_config: " & error))
  var c = HostConfig(
    workDir: cfg.runtime.work_dir,
    stateRoot: cfg.runtime.state_root,
    storeDir: cfg.runtime.store_dir,
    runtimeInstanceId: cfg.runtime.runtime_instance_id.get(""),
    policy: allowAll(),
    orchestration: cfg.orchestration,
    callRecords: DefaultCallRecords,
    admissionCallRecords: DefaultAdmissionCallRecords,
  )
  ?checkPath("work_dir", c.workDir)
  if c.stateRoot.isSome:
    ?checkPath("state_root", c.stateRoot.get)
  ?checkStore(c)
  c.startupDeadline = ?deadline(
    "startup_deadline_ms", cfg.runtime.startup_deadline_ms, DefaultStartupDeadline
  )
  c.stopDeadline =
    ?deadline("stop_deadline_ms", cfg.runtime.stop_deadline_ms, DefaultStopDeadline)
  c.shutdownGrace =
    ?deadline("shutdown_grace_ms", cfg.runtime.shutdown_grace_ms, DefaultShutdownGrace)
  c.cancelledStart =
    ?deadline("cancelled_start_ms", cfg.runtime.cancelled_start_ms, DurationZero)
  c.applyDeadline =
    ?deadline("apply_deadline_ms", cfg.runtime.apply_deadline_ms, DefaultApplyDeadline)
  # [SPEC INTERFACE §4.5.1 l.3104; IF-02, I88] The one payload depth setting.
  c.maxPayloadDepth = int(cfg.runtime.max_payload_depth.get(uint16(DefaultMaxDepth)))
  if c.maxPayloadDepth < MinMaxDepth or c.maxPayloadDepth > DefaultMaxDepth:
    return err(
      configError(
        "max_payload_depth must be " & $MinMaxDepth & " to " & $DefaultMaxDepth
      )
    )
  if cfg.modules.len == 0:
    return err(configError("modules is empty"))
  var
    ids = initHashSet[string]()
    assignments = initHashSet[string]()
  for m in cfg.modules:
    var r = record(m).valueOr:
      return err(configError("module instance " & m.instance & ": " & error.message))
    if m.instance in ids:
      return err(configError("module instance " & m.instance & " is listed twice"))
    ids.incl(m.instance)
    if namesLoader(m.instance, r):
      # [IMPL-DECISION G246] The Loader's names are the Runtime's own (LDR-0006).
      return err(
        configError(
          "module instance " & m.instance & " names the reserved Module Loader"
        )
      )
    if isRuntimeForm(m.instance) or
        (r.stateAssignment.isSome and isRuntimeForm(r.stateAssignment.get)):
      # [IMPL] Names of this form are the Runtime's own (I82).
      return err(
        configError(
          "module instance " & m.instance & " uses a Runtime-assigned name form"
        )
      )
    if r.stateAssignment.isSome:
      # [SPEC RUNTIME §8 l.1383] Distinct instances do not share one.
      if r.stateAssignment.get in assignments:
        return err(configError("two module instances share a state assignment"))
      assignments.incl(r.stateAssignment.get)
    if r.pendingPackage.isSome:
      if m.provisioned_configuration.isSome:
        decodeCbor(m.provisioned_configuration.get).isOkOr:
          return err(
            configError(
              "module instance " & m.instance &
                ": provisioned_configuration is not one deterministic-CBOR value: " &
                $error
            )
          )
      var hm = HostModule(instance: m.instance, record: r)
      hm.pendingProvisioned = m.provisioned_configuration
      c.modules.add(hm)
    else:
      let accepted = ?configurationOf(
        "module instance " & m.instance,
        m.configuration,
        m.provisioned_configuration,
        c.maxPayloadDepth,
      )
      if accepted.isSome:
        r.configuration = Opt.some(accepted.get.digest)
      c.modules.add(
        HostModule(instance: m.instance, record: r, configuration: accepted)
      )
  # [G53] The role is named explicitly, on a listed instance whose module name
  # is outside the reserved prefix; no name confers it (RUN-0784, RUN-0785).
  if c.orchestration == LoaderInstanceId:
    # [IMPL-DECISION G246]
    return err(configError("orchestration names the reserved Module Loader instance"))
  var orchestrationModule = ""
  var orchestrationPackage = false
  for m in c.modules:
    if m.instance == c.orchestration:
      orchestrationModule = m.record.module
      orchestrationPackage = m.record.pendingPackage.isSome
  if orchestrationModule.len == 0:
    return err(configError("orchestration names no instance in modules"))
  if orchestrationPackage:
    return err(configError("the orchestration instance cannot be package-backed"))
  if orchestrationModule.startsWith("logos_"):
    return err(
      configError(
        "the orchestration instance's module name is in the reserved logos_ prefix"
      )
    )
  if cfg.ordering.isSome:
    if cfg.ordering.get.len == 0:
      return err(configError("ordering is present but empty"))
    for o in cfg.ordering.get:
      c.ordering.add((o.prerequisite, o.dependent))
  ?checkOrdering(c, ids)
  if cfg.declarations.isSome:
    # [G55] One accepted declaration per module name (RUNTIME l.3481).
    if cfg.declarations.get.len == 0:
      return err(configError("declarations is present but empty"))
    var modules = initHashSet[string]()
    for d in cfg.declarations.get:
      var r = record(d).valueOr:
        return err(configError("declaration " & d.module & ": " & error.message))
      if namesLoader("", r):
        # [IMPL-DECISION G246]
        return err(
          configError("declaration " & d.module & " names the reserved Module Loader")
        )
      if d.module in modules:
        return err(configError("module " & d.module & " is declared twice"))
      modules.incl(d.module)
      let persistent = d.persistent_state.get(false)
      if persistent and c.stateRoot.isNone:
        return err(
          configError("declaration " & d.module & ": persistent_state needs state_root")
        )
      let accepted = ?configurationOf(
        "declaration " & d.module,
        d.configuration,
        Opt.none(seq[byte]),
        c.maxPayloadDepth,
      )
      if accepted.isSome:
        r.configuration = Opt.some(accepted.get.digest)
      c.declarations.add(
        ModuleDeclaration(
          record: r, configuration: accepted, persistentState: persistent
        )
      )
  var profile = NoProfile
  ?checkPermissions(c, cfg.permissions, profile)
  case cfg.policy.kind
  of LcnAppPolicyKind.Allow_all:
    discard
  of LcnAppPolicyKind.Capability_authority:
    ?checkAuthority(c, cfg.policy.arm_Capability_authority, profile)
  if profile.selected:
    # [Rev R3] Bootstrap starts these through the settings precheck.
    if not c.provisioned(profile, c.orchestration):
      return err(
        configError(
          "permissions.initial does not provision the orchestration instance with the profile's minimum"
        )
      )
    if c.authority.isSome and not c.provisioned(profile, c.authority.get.instance):
      return err(
        configError(
          "permissions.initial does not provision the authority instance with the profile's minimum"
        )
      )
  ?checkPackageManagerMark(c, cfg.package_manager)
  ?checkArtifactAdoption(c, cfg.artifact_adoption)
  # [IMPL-DECISION G954] Selects this library's reference orchestrator, whose
  # binding `start` registers, as `policy` selects its Capability Authority:
  # code only, never the role (`orchestration`'s) nor a grant (the policy's).
  c.builtinOrchestrator = cfg.builtin_orchestrator.get(false)
  ?checkStopDeadlines(c, cfg.stop_deadlines)
  if cfg.call_audit.isSome:
    ?checkCallAudit(c, cfg.call_audit.get)
  # [I90] Transported routes: the routing rules, the I/O thread's limits and
  # the endpoint directory.
  ?checkRouting(c, cfg.routing)
  ?checkTransport(c, cfg.transport)
  c.endpointDir = cfg.runtime.endpoint_dir.get(c.workDir / "endpoints")
  ?checkPath("endpoint_dir", c.endpointDir)
  if DirectStaticOnly:
    ?checkDirectStatic(c, cfg.runtime)
  ?checkModuleHost(c, cfg.runtime)
  ?checkHostPrograms(c, cfg.runtime)
  ?checkHostAssignments(c, cfg.host_program_assignments)
  ?checkHostChannels(c, cfg.host_channels, profile)
  ?checkResourceFolders(c, cfg.resource_folders)
  ?checkHostGroups(c, cfg.host_groups, profile, orchestrationModule)
  ?checkTransfers(c, cfg.state_transfers)
  ?checkProtectedInputs(c, cfg.protected_inputs)
  ?checkRemote(c, cfg.remote, cfg.runtime)
  c.policyReport = unenrolledReport(
    c.policyRuntimes,
    if c.remote.isSome:
      c.remote.get.enrolled
    else:
      @[],
  )
  c.policyReport.add(c.policyRemoteControl)
  ok(c)

proc parseHostConfig*(
    format: string, data: openArray[byte]
): Result[HostConfig, ConfigError] =
  ## [SPEC RUNTIME §13.3] Decodes and validates one configuration; RUN-0741.
  ## [I85] Every kind the format has is built (8b-3); [I96] `copy` included,
  ## which the engine refuses on a platform without it, at `start`.
  decodeHostConfig(format, data)
