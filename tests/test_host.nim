## The Host Embedding API in process (RUNTIME §13; `runtime/host.nim`): the
## `logos-core-nim.app-config.v1` configuration (G76), the §13.1 version and
## size checks, the §13.4 call order, registration, the start path to the
## orchestration instance's `ready` (RUNTIME l.3838), shutdown, waiting and destruction,
## and Runtime Control `get_readiness`.

import
  std/[
    algorithm, atomics, monotimes, os, sequtils, strutils, tables, times, typedthreads,
    unicode,
  ]
import unittest2
import logos_sdk_common/testing/[hosttools, repopaths, specdata]
from logos_sdk_common/iface/accept import AcceptOptions, acceptContractSet
from ../src/logos_core/directstatic import DirectStaticOnly
from ../src/logos_core/version import CoreVersion
import ./support/requirelog
import logos_sdk_common/cbor
import logos_sdk_common/abi/[host, types]
import logos_sdk_common/crypto/blake3
import logos_sdk_common/iface/outcome
from logos_sdk_common/contracts/rc_arms import accepted, refusal
import
  ../src/logos_core/runtime/[engine, host, host_config, host_config_types],
  logos_sdk_common/contracts/rc_types
import ../src/logos_core/authority/logos_capability_authority_types as ca_types
from ../src/logos_core/runtime/authscopes import AuthorityModule, caRoots
from ../src/logos_core/loader/contract import LoaderInstanceId, LoaderModuleName
from ../src/logos_core/runtime/plumbing import
  LoaderFaults, StateTransfer, TransferMode, MaxTransferBytes, EngineConfig,
  stopDeadlineFor, HostProgram, HostAssignments
import ../src/logos_core/permissions
import ../src/logos_core/orchestration
from ../src/logos_core/runtime/rcaddress import RemoteTlsTcp, RemoteOpenTlsTcp
from ../src/logos_core/crypto/slhdsa import Seed, keyPairFromSeeds
from std/posix import Mode, chmod
when defined(windows):
  import std/osproc
  from ../src/logos_core/transport/io/sock import
    WinFileInfo, winCheckPrivateDir, winFileInfo, winProtectPath, unixStreamSupported,
    unixStreamAbsent
else:
  from ../src/logos_core/transport/io/sock import unixStreamSupported, unixStreamAbsent
from ../src/logos_core/transport/framing import MinFrameLimit
import
  logos_sdk_common/testing/tunerconfig,
  logos_sdk/testing/kitbuild,
  ./support/[permfixture, withoutloader],
  ../src/logos_core/testing/[shortdir, slowdown]
import logos_sdk/testing/fixtures/meter_impl
when not DirectStaticOnly and defined(posix):
  # [G1200] the remote timeouts' cases: a Runtime with `remote_program`
  from ../src/logos_core/testing/remotebuild import remoteProgram
  from ../src/logos_core/testing/tls_fixtures import
    Party, newParty, free, enrolled, IdA, IdB
  from ../src/logos_core/remote/carrier import snapshotMessage
  from ../src/logos_core/remote/carrier_types import LcnRchMessage, encode
  from ../src/logos_core/runtime/remotesup import RemoteHooks
  from ../src/logos_core/transport/tls/signing import
    TlsRole, SignResult, signed, refused, unavailable, checkSignInput
  from ../src/logos_core/transport/tls/mldsa65 import MlDsa65Key, signMlDsa65
  from std/posix import SockAddr, Sockaddr_in, SockLen, SocketHandle, TSa_Family
  import ./support/closingrt

let work = scratchBase(repoRoot(1) / "build") / "host" / kitVariant
removeDir(work)
createDir(work)

# Configurations -------------------------------------------------------------------

proc staticModule(instance, module, binding: string): LcnAppModule =
  LcnAppModule(
    instance: instance,
    module: module,
    implementation: LcnAppImplementation(
      kind: LcnAppImplementationKind.Direct_static,
      arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: binding),
    ),
  )

proc baseConfig(): LcnAppConfig =
  LcnAppConfig(
    runtime: LcnAppRuntime(work_dir: work / "w"),
    policy: LcnAppPolicy(),
    orchestration: "orch",
    modules: @[
      staticModule("orch", "test_orchestrator", "orchestrator"),
      staticModule("meter-1", "meter_module", "meter"),
    ],
  )

proc parse(c: LcnAppConfig): Result[HostConfig, ConfigError] =
  ## The configuration encoded as it is, schema-valid or not.
  parseHostConfig(AppConfigFormat, encodeCbor(toCbor(c)))

proc parseValue(v: CborValue): Result[HostConfig, ConfigError] =
  parseHostConfig(AppConfigFormat, encodeCbor(v))

proc rejects(r: Result[HostConfig, ConfigError], fragment: string): bool =
  if r.isOk:
    checkpoint "accepted"
    return false
  checkpoint r.error.message
  fragment in r.error.message

proc withEntry(v: CborValue, key: string, x: CborValue): CborValue =
  ## `v` with one more map entry, keys kept in deterministic order.
  var entries = v.entries
  entries.add((cbor(key), x))
  cborMap(entries)

proc root(b: byte): SchemaCommitment =
  SchemaCommitment(schema_root: newSeqWith(32, b))

func rootOf(c: SchemaCommitment): Digest =
  for i in 0 ..< result.len:
    result[i] = c.schema_root[i]

proc authorityPolicy(source = "test"): LcnAuthorityPolicy =
  ## The smallest policy 8a loads: anyone may observe.
  LcnAuthorityPolicy.fromCbor(
    cborMap(
      (cbor("format"), cbor("logos-core-nim.authority-policy.v1")),
      (cbor("source"), cbor(source)),
      (
        cbor("rules"),
        cborArray(
          cborMap(
            (cbor("kind"), cbor("allow")),
            (cbor("subject"), cborMap()),
            (
              cbor("scopes"),
              cborArray(cborMap((cbor("kind"), cbor("runtime-control")))),
            ),
          )
        ),
      ),
    )
  ).tryGet

proc caConfig(): LcnAppConfig =
  ## `baseConfig` with a Capability Authority instance `ca` deciding.
  result = baseConfig()
  result.runtime.store_dir = Opt.some(work / "store")
  result.runtime.state_root = Opt.some(work / "state")
  var ca = staticModule("ca", AuthorityModule, "logos_capability_authority")
  ca.state_assignment = Opt.some("ca-state")
  result.modules.add(ca)
  result.policy = LcnAppPolicy(
    kind: LcnAppPolicyKind.Capability_authority,
    arm_Capability_authority:
      LcnAppPolicyARCapabilityAuthorityMap(authority: "ca", policy: authorityPolicy()),
  )

template authorityArm(c: LcnAppConfig): untyped =
  c.policy.arm_Capability_authority

proc decoded(c: LcnAppConfig): Result[HostConfig, ConfigError] =
  ## Every check, without the refusal of what is not built yet.
  decodeHostConfig(AppConfigFormat, encodeCbor(toCbor(c)))

suite "run.host-config: logos-core-nim.app-config.v1 (RUNTIME §13.3; G76)":
  test "[RUN-0260] [RUN-0741] a valid configuration decodes into records, in order, with the default deadlines":
    var c = baseConfig()
    c.modules[1].primary_contract = Opt.some(root(7))
    c.ordering = Opt.some(@[LcnAppOrdering(prerequisite: "orch", dependent: "meter-1")])
    let r = parseHostConfig(AppConfigFormat, c.encode.get)
    check r.isOk
    let h = r.get
    check h.workDir == work / "w"
    check h.stateRoot.isNone
    check h.orchestration == "orch"
    check h.modules.len == 2
    check h.modules[0].instance == "orch"
    check h.modules[0].record.module == "test_orchestrator"
    check h.modules[0].record.binding == "orchestrator"
    check h.modules[1].record.primaryContract.get[0] == 7
    check h.ordering == @[("orch", "meter-1")]
    check h.startupDeadline == DefaultStartupDeadline
    check h.stopDeadline == DefaultStopDeadline
    check h.shutdownGrace == DefaultShutdownGrace
    check h.applyDeadline == DefaultApplyDeadline
    check h.cancelledStart == DurationZero # the engine's own default [G1436]

  test "[RUN-0741] an unsupported configuration format identifier is rejected":
    let bytes = baseConfig().encode.get
    for f in ["logos-core-nim.daemon-config.v1", "logos-core-nim.app-config.v2", "x"]:
      check parseHostConfig(f, bytes).rejects("unsupported configuration format")

  test "[RUN-0264] [RUN-0741] malformed and non-deterministic CBOR are rejected with their detail":
    let bad = parseHostConfig(AppConfigFormat, [0xff'u8])
    check bad.rejects("deterministic-CBOR")
    check bad.error.detail == Opt.some(invalidParamsDetail(iprMalformedCbor))
    var trailing = baseConfig().encode.get
    trailing.add(0x00)
    check parseHostConfig(AppConfigFormat, trailing).error.detail ==
      Opt.some(invalidParamsDetail(iprMalformedCbor))
    # 5 as a two-byte integer: well formed, not deterministic.
    let nd = parseHostConfig(AppConfigFormat, [0x18'u8, 0x05])
    check nd.rejects("deterministic-CBOR")
    check nd.error.detail == Opt.some(invalidParamsDetail(iprNonDeterministicCbor))
    # Schema failures carry a message only.
    check parseValue(cbor(5'u64)).error.detail.isNone

  test "[RUN-0741] unknown keys and values outside the schema are rejected":
    let v = toCbor(baseConfig())
    check parseValue(v.withEntry("zzz", cbor(1'u64))).rejects("lcn.app_config")
    var rt = toCbor(baseConfig().runtime)
    var cv = toCbor(baseConfig())
    for e in cv.entries.mitems:
      if e[0].text == "runtime":
        e[1] = rt.withEntry("zzz", cbor(true))
    check parseValue(cv).rejects("lcn.app_config")
    var c = baseConfig()
    c.modules[0].instance = ""
    check parse(c).rejects("lcn.app_config")
    c = baseConfig()
    c.modules[0].module = repeat('a', 65)
    check parse(c).rejects("lcn.app_config")

  test "[RUN-0741] [RUN-0267] present arrays are non-empty (RUNTIME §8 l.1357)":
    var c = baseConfig()
    c.modules = @[]
    check parse(c).rejects("modules is empty")
    c = baseConfig()
    c.ordering = Opt.some(newSeq[LcnAppOrdering]())
    check parse(c).rejects("ordering is present but empty")
    c = baseConfig()
    c.modules[1].implements = Opt.some(newSeq[SchemaCommitment]())
    check parse(c).rejects("implements is present but empty")
    c = baseConfig()
    c.modules[1].primary_contract = Opt.some(root(7))
    c.modules[1].extends = Opt.some(newSeq[SchemaCommitment]())
    check parse(c).rejects("extends is present but empty")
    c = baseConfig()
    c.modules[1].requires = Opt.some(newSeq[LcnAppRequirement]())
    check parse(c).rejects("requires is present but empty")
    c = baseConfig()
    c.modules[1].requested_permissions = Opt.some(newSeq[LcnAppPermission]())
    check parse(c).rejects("requested_permissions is present but empty")

  test "[RUN-1105] [TXT-0548] [TXT-0552] [G394] the expected contract facts are the input's, and each set is checked":
    # [TXT-0548] `primary_contract`, `implements` and `extends` are carried
    # into the record as the configuration states them, for an instance and
    # for a declaration.
    var c = baseConfig()
    c.modules[1].primary_contract = Opt.some(root(7))
    c.modules[1].implements = Opt.some(@[root(8)])
    c.modules[1].extends = Opt.some(@[root(9), root(10)])
    var decl = LcnAppDeclaration(
      module: "other_module",
      implementation: c.modules[1].implementation,
      primary_contract: Opt.some(root(11)),
      extends: Opt.some(@[root(12)]),
    )
    c.declarations = Opt.some(@[decl])
    let h = parse(c).get
    let r = h.modules[1].record
    check r.primaryContract == Opt.some(rootOf(root(7)))
    check r.implements == @[rootOf(root(8))]
    check r.extends == @[rootOf(root(9)), rootOf(root(10))]
    check h.declarations[0].record.extends == @[rootOf(root(12))]
    check h.declarations[0].record.implements.len == 0
    # [RUN-1105; G394 r10] Unique over `implements` and `extends` together.
    c = baseConfig()
    c.modules[1].primary_contract = Opt.some(root(7))
    c.modules[1].implements = Opt.some(@[root(8)])
    c.modules[1].extends = Opt.some(@[root(8)])
    check parse(c).rejects("an implemented or extended schema commitment repeats")
    # [G394 r11] `extends` needs a contract the module provides.
    c = baseConfig()
    c.modules[1].extends = Opt.some(@[root(9)])
    check parse(c).rejects("extends needs a primary_contract or implements")
    # [TXT-0552] Each `requires` entry names a distinct contract.
    c = baseConfig()
    c.modules[1].requires = Opt.some(
      @[
        LcnAppRequirement(
          contract: root(7),
          cardinality: LcnAppRequirementCardinalityChoice(
            kind: LcnAppRequirementCardinalityChoiceKind.Single
          ),
        ),
        LcnAppRequirement(
          contract: root(7),
          cardinality: LcnAppRequirementCardinalityChoice(
            kind: LcnAppRequirementCardinalityChoiceKind.All_runtime_visible
          ),
        ),
      ]
    )
    check parse(c).rejects("two requires entries name one contract")

  test "[S5] a policy kind other than allow-all is not supported yet":
    var cv = toCbor(baseConfig())
    for e in cv.entries.mitems:
      if e[0].text == "policy":
        e[1] = cborMap(@[(cbor("kind"), cbor("deny-all"))])
    check parseValue(cv).rejects("policy kind is not supported yet")

  test "[IMPL-DECISION G1423] core_version refuses a configuration made for another version, before anything else in it is checked":
    var c = baseConfig()
    check parse(c).isOk # absent: nothing is compared
    c.core_version = Opt.some(CoreVersion)
    check parse(c).isOk
    c.core_version = Opt.some("0.0.1")
    let refused = parse(c)
    check refused.rejects("core_version is \"0.0.1\"")
    check refused.rejects("this library is logos-core-nim " & CoreVersion)
    check refused.rejects("lcn-app-config")
    # A longer version that starts with this one's is another version.
    c.core_version = Opt.some(CoreVersion & "-rc.1")
    check parse(c).rejects("core_version is \"" & CoreVersion & "-rc.1\"")
    # It answers before the schema, which would only say that something in the
    # other version's configuration does not match.
    c.core_version = Opt.some("0.0.1")
    check parseValue(toCbor(c).withEntry("zzz", cbor(true))).rejects("core_version is")
    # What is no version is the schema's to refuse.
    for x in [cbor(7'u64), cbor(""), cbor(repeat('9', 65))]:
      check parseValue(toCbor(baseConfig()).withEntry("core_version", x)).rejects(
        "lcn.app_config"
      )

  test "[IMPL-DECISION G1423] the library's version is the one in logos_core.nimble":
    var version = ""
    for line in lines(repoRoot(1) / "logos_core.nimble"):
      if line.startsWith("version = "):
        version = line["version = ".len .. ^1].strip(chars = {'"'})
    check version.len > 0
    check CoreVersion == version

  test "[RUN-0304] [RUN-0305] [RUN-0018] [CAP-0003] [CAP-0006] [I85] a capability-authority policy names this library's Capability Authority instance and 8a's policy":
    let ok = caConfig().decoded
    check ok.isOk
    let a = ok.get.authority.get
    check a.instance == "ca"
    # [I88] The statically linked authority is a direct-mode instance whose
    # record declares the pinned contract, so it has a provider record.
    for m in ok.get.modules:
      if m.instance == "ca":
        check m.record.primaryContract.isSome
        check @(m.record.primaryContract.get) == caRoots().contract
    check a.evaluationDeadline == DefaultEvaluationDeadline
    check not a.recovery
    check ok.get.authorityPolicy == encodeCbor(toCbor(authorityPolicy()))
    check parse(caConfig()).isOk
    var c = caConfig()
    c.authorityArm.authority = "nobody"
    check c.decoded.rejects("policy.authority names no instance in modules")
    c = caConfig()
    c.authorityArm.authority = "meter-1"
    check c.decoded.rejects(
      "policy.authority's module is not logos_capability_authority"
    )
    # [IMPL] The library's own binding, wired in process.
    c = caConfig()
    c.modules[2] = staticModule("ca", AuthorityModule, "my_authority")
    c.modules[2].state_assignment = Opt.some("ca-state")
    check c.decoded.rejects(
      "policy.authority must be the direct_static binding logos_capability_authority"
    )
    c.modules[2].implementation = LcnAppImplementation(
      kind: LcnAppImplementationKind.Direct_dynamic,
      arm_Direct_dynamic: LcnAppImplementationARDirectDynamicMap(
        artifact: LcnAppArtifact(
          id: "ca", local_path: work / "libca.so", hash: newSeq[byte](32)
        )
      ),
    )
    check c.decoded.rejects(
      "policy.authority must be the direct_static binding logos_capability_authority"
    )
    c = caConfig()
    c.modules[2].primary_contract = Opt.some(root(7))
    check c.decoded.rejects("is not the pinned Capability Authority contract")
    c.modules[2].primary_contract =
      Opt.some(SchemaCommitment(schema_root: caRoots().contract))
    check c.decoded.isOk
    # [RUNTIME l.1550] The orchestration instance is never the authority.
    c = caConfig()
    c.orchestration = "ca"
    check c.decoded.rejects("reserved logos_ prefix")
    # [C8]
    c = caConfig()
    c.runtime.store_dir = Opt.none(string)
    check c.decoded.rejects("capability-authority needs store_dir")
    c = caConfig()
    c.modules[2].state_assignment = Opt.none(string)
    check c.decoded.rejects("the authority instance needs a state_assignment")
    c = caConfig()
    c.runtime.state_root = Opt.none(string)
    check c.decoded.rejects("capability-authority needs state_root")
    # The evaluation deadline: 1..60000, below the startup deadline (C34(a)).
    for ms in [0'u32, 60_001]:
      c = caConfig()
      c.authorityArm.evaluation_deadline_ms = Opt.some(ms)
      check c.decoded.rejects("evaluation_deadline_ms must be 1 to 60000 milliseconds")
    c = caConfig()
    c.runtime.startup_deadline_ms = Opt.some(5000'u32)
    check c.decoded.rejects("evaluation_deadline_ms must be below startup_deadline_ms")
    c.authorityArm.evaluation_deadline_ms = Opt.some(4999'u32)
    c.authorityArm.recovery = Opt.some(true)
    let short = c.decoded.get.authority.get
    check short.evaluationDeadline == initDuration(milliseconds = 4999)
    check short.recovery
    # The policy is checked as the authority will load it.
    c = caConfig()
    c.authorityArm.policy = authorityPolicy("Not A Source")
    check c.decoded.rejects("policy: source does not match")

  test "[I85] call_audit sets the record ring and the evidence key":
    var c = baseConfig()
    c.call_audit = Opt.some(LcnAppCallAudit())
    let ok = c.decoded
    check ok.isOk
    check ok.get.callAudit
    check ok.get.callRecords == DefaultCallRecords
    check ok.get.evidence.isNone
    check parse(c).isOk
    check baseConfig().decoded.get.callRecords == DefaultCallRecords
    check not baseConfig().decoded.get.callAudit
    for n in [0'u32, 1_000_001]:
      c.call_audit = Opt.some(LcnAppCallAudit(call_records: Opt.some(n)))
      check c.decoded.rejects("call_audit.call_records must be 1 to 1000000")
    c.call_audit = Opt.some(LcnAppCallAudit(call_records: Opt.some(7'u32)))
    check c.decoded.get.callRecords == 7
    check c.decoded.get.admissionCallRecords == DefaultAdmissionCallRecords
    for n in [0'u32, 1_000_001]:
      c.call_audit = Opt.some(LcnAppCallAudit(admission_call_records: Opt.some(n)))
      check c.decoded.rejects("call_audit.admission_call_records must be 1 to 1000000")
    c.call_audit = Opt.some(LcnAppCallAudit(admission_call_records: Opt.some(7'u32)))
    check c.decoded.get.admissionCallRecords == 7
    let key = LcnAppEvidenceKey(kid: @[1'u8, 2], secret_key_file: "key")
    c.call_audit = Opt.some(LcnAppCallAudit(evidence: Opt.some(key)))
    check c.decoded.rejects(
      "call_audit.evidence.secret_key_file must be an absolute path"
    )
    c.call_audit.get.evidence.get.secret_key_file = work / "key"
    check c.decoded.rejects("call_audit.evidence needs store_dir")
    c.runtime.store_dir = Opt.some(work / "store")
    let e = c.decoded.get.evidence.get
    check e.kid == @[1'u8, 2]
    check e.secretKeyFile == work / "key"

  test "[RUN-0784] [RUN-0785] [G53] orchestration names a listed instance outside the logos_ prefix":
    var c = baseConfig()
    c.orchestration = "nobody"
    check parse(c).rejects("orchestration names no instance")
    c = baseConfig()
    c.modules[0].module = "logos_orchestrator"
    check parse(c).rejects("reserved logos_ prefix")
    # The module name does not matter otherwise: the role follows the instance.
    c = baseConfig()
    c.orchestration = "meter-1"
    check parse(c).get.orchestration == "meter-1"

  test "[LDR-0006] [IMPL-DECISION G246] no configuration names the Module Loader's instance, module or binding":
    var c = baseConfig()
    c.modules[1].instance = LoaderInstanceId
    check parse(c).rejects("names the reserved Module Loader")
    c = baseConfig()
    c.modules[1].module = LoaderModuleName
    check parse(c).rejects("names the reserved Module Loader")
    c = baseConfig()
    c.modules[1] = staticModule("meter-1", "meter_module", LoaderBindingId)
    check parse(c).rejects("names the reserved Module Loader")
    c = baseConfig()
    c.orchestration = LoaderInstanceId
    check parse(c).rejects("orchestration names the reserved Module Loader instance")

  test "[IMPL-DECISION G279] [IMPL-DECISION G110] [IMPL-DECISION G253] [I93] permissions: the shipped profile by name, and protected initial settings by module or by instance":
    let amb = LcnAppPermissionSetting(permission: HostAmbient, constraints: @[0xA0'u8])
    var c = baseConfig()
    # Absent: no profile, the constant form (G229).
    check c.decoded.get.permissions == nil
    c.permissions = Opt.some(LcnAppPermissions())
    # [Rev R3] Bootstrap starts the orchestration instance through the precheck.
    check c.decoded.rejects(
      "permissions.initial does not provision the orchestration instance with the profile's minimum"
    )
    c.permissions.get.initial = Opt.some(
      @[
        LcnAppInitialSettings(module: "test_orchestrator", permissions: @[amb]),
        LcnAppInitialSettings(
          module: "meter_module", instance: Opt.some("meter-1"), permissions: @[]
        ),
      ]
    )
    let h = c.decoded
    check h.isOk
    check parse(c).isOk
    check build(h.get.permissions).name == ProfileV1
    check h.get.initialSettings ==
      @[
        InitialSettings(module: "test_orchestrator", permissions: @[ambient()]),
        InitialSettings(module: "meter_module", instance: "meter-1"),
      ]
    # Only the shipped identifier is a profile.
    check parseValue(
      toCbor(baseConfig()).withEntry(
        "permissions", cborMap((cbor("profile"), cbor("lcn-test.profile.v1")))
      )
    ).isErr
    # Present arrays are non-empty.
    c.permissions.get.initial = Opt.some(newSeq[LcnAppInitialSettings]())
    check c.decoded.rejects("permissions.initial is present but empty")
    proc entries(xs: varargs[LcnAppInitialSettings]): LcnAppConfig =
      result = baseConfig()
      result.permissions = Opt.some(
        LcnAppPermissions(
          initial: Opt.some(
            @[LcnAppInitialSettings(module: "test_orchestrator", permissions: @[amb])] &
              @xs
          )
        )
      )

    let other =
      LcnAppPermissionSetting(permission: "lcn-test.quota", constraints: @[0xA0'u8])
    check entries(LcnAppInitialSettings(module: "meter_module", permissions: @[other])).decoded
      .rejects(
        "permissions.initial entry for module meter_module names a permission the profile does not define"
      )
    let bad = LcnAppPermissionSetting(permission: HostAmbient, constraints: @[0x01'u8])
    check entries(LcnAppInitialSettings(module: "meter_module", permissions: @[bad])).decoded
      .rejects("has constraints the permission does not admit")
    check entries(
      LcnAppInitialSettings(module: "meter_module", permissions: @[amb, amb])
    ).decoded
      .rejects("is not ascending by permission name")
    check entries(LcnAppInitialSettings(module: "test_orchestrator", permissions: @[])).decoded
      .rejects("permissions.initial entry for module test_orchestrator is listed twice")
    check entries(
      LcnAppInitialSettings(
        module: "test_orchestrator", instance: Opt.some("meter-1"), permissions: @[]
      )
    ).decoded
      .rejects("names an instance of another module")
    check entries(
      LcnAppInitialSettings(
        module: "meter_module", instance: Opt.some("meter-2"), permissions: @[]
      )
    ).decoded
      .rejects("names no instance in modules")
    check entries(LcnAppInitialSettings(module: LoaderModuleName, permissions: @[])).decoded
      .rejects("names the reserved Module Loader")
    check entries(
      LcnAppInitialSettings(
        module: "meter_module", instance: Opt.some(LoaderInstanceId), permissions: @[]
      )
    ).decoded
      .rejects("names the reserved Module Loader")
    # An instance entry overrides its module's: the orchestration instance
    # left without the minimum.
    check entries(
      LcnAppInitialSettings(
        module: "test_orchestrator", instance: Opt.some("orch"), permissions: @[]
      )
    ).decoded
      .rejects("does not provision the orchestration instance")

  test "[IMPL-DECISION G415] [IMPL-DECISION G1395] the policy's load report has a line for each Runtime it names as a consumer without an enrollment, and one for each allow pattern in the old form of a remote use; none for a deny's":
    const
      Consumer = "2b1c7a7e-5a1f-4c3e-9d2a-0f6b8e4d1c2a"
      Target = "7d0e3f1a-9b2c-4a5d-8e6f-1a2b3c4d5e6f"

    proc rule(kind, consumer, target: string): CborValue =
      ## `kind` for the modules of `consumer`, on Runtime Control of `target`; an
      ## empty one is left out.
      proc runtimes(id: string): seq[(CborValue, CborValue)] =
        if id.len > 0:
          @[(cbor("runtimes"), cborArray(cbor(id)))]
        else:
          @[]

      let scope = cborMap(@[(cbor("kind"), cbor("runtime-control"))] & runtimes(target))
      cborMap(
        (cbor("kind"), cbor(kind)),
        (cbor("scopes"), cborArray(scope)),
        (cbor("subject"), cborMap(runtimes(consumer))),
      )

    var c = caConfig()
    c.authorityArm.policy = LcnAuthorityPolicy.fromCbor(
      cborMap(
        (
          cbor("rules"),
          cborArray(
            rule("deny", "", Target),
            rule("allow", Consumer, ""),
            rule("allow", "", Target),
          ),
        ),
        (cbor("format"), cbor("logos-core-nim.authority-policy.v1")),
        (cbor("source"), cbor("test")),
      )
    ).tryGet
    let report = c.decoded.tryGet.policyReport
    check report.len == 2
    if report.len == 2:
      check report[0].startsWith("rules[1].subject names Runtime " & Consumer)
      check report[1].startsWith("rules[2].scopes[0] names Runtime " & Target)
      check "allows nothing" in report[1]
    check caConfig().decoded.tryGet.policyReport.len == 0

  test "[IMPL-DECISION G279] [I93] under capability-authority the authority instance is provisioned too, and the policy is loaded against the selected profile":
    let amb = LcnAppPermissionSetting(permission: HostAmbient, constraints: @[0xA0'u8])
    var c = caConfig()
    c.permissions = Opt.some(
      LcnAppPermissions(
        initial: Opt.some(
          @[LcnAppInitialSettings(module: "test_orchestrator", permissions: @[amb])]
        )
      )
    )
    check c.decoded.rejects(
      "permissions.initial does not provision the authority instance with the profile's minimum"
    )
    c.permissions.get.initial.get.add(
      LcnAppInitialSettings(module: AuthorityModule, permissions: @[amb])
    )
    check c.decoded.isOk
    # A rule naming host-ambient: loaded with the profile, refused without.
    var v = toCbor(authorityPolicy())
    var rules = v.entries
    for e in rules.mitems:
      if e[0].text == "rules":
        e[1] = cborArray(
          cborMap(
            (cbor("kind"), cbor("allow")),
            (cbor("subject"), cborMap()),
            (
              cbor("scopes"),
              cborArray(
                cborMap(
                  (cbor("kind"), cbor("permission")),
                  (cbor("permission"), cbor(HostAmbient)),
                )
              ),
            ),
          )
        )
    c.authorityArm.policy = LcnAuthorityPolicy.fromCbor(cborMap(rules)).tryGet
    check c.decoded.isOk
    c.permissions = Opt.none(LcnAppPermissions)
    check c.decoded.isErr

  test "records: each passes the RUNTIME §8 checks; ids and state assignments are unique":
    var c = baseConfig()
    c.modules[1].module = "Meter"
    check parse(c).rejects("module instance meter-1:")
    c = baseConfig()
    c.modules[1].instance = "orch"
    check parse(c).rejects("listed twice")
    c = baseConfig()
    c.modules[0].state_assignment = Opt.some("s1")
    c.modules[1].state_assignment = Opt.some("s1")
    check parse(c).rejects("share a state assignment")
    c = baseConfig()
    c.modules[1].state_assignment = Opt.some("..")
    check parse(c).rejects("state assignment")
    c = baseConfig()
    c.modules[1].requested_permissions = Opt.some(
      @[
        LcnAppPermission(permission: "p", constraints: @[0xa0'u8]),
        LcnAppPermission(permission: "p", constraints: @[0xa0'u8]),
      ]
    )
    check parse(c).rejects("repeats")
    c = baseConfig()
    c.modules[1].implements = Opt.some(@[root(1), root(1)])
    check parse(c).rejects("repeats")

  test "ordering names listed instances, without a self edge, a cycle or the orchestration instance as a dependent":
    proc ordered(pairs: openArray[(string, string)]): LcnAppConfig =
      result = baseConfig()
      result.modules.add(staticModule("meter-2", "meter_module", "meter"))
      var o: seq[LcnAppOrdering]
      for (p, d) in pairs:
        o.add(LcnAppOrdering(prerequisite: p, dependent: d))
      result.ordering = Opt.some(o)

    check parse(ordered([("meter-1", "ghost")])).rejects("not in modules")
    check parse(ordered([("meter-1", "meter-1")])).rejects("one instance twice")
    check parse(ordered([("meter-1", "meter-2"), ("meter-2", "meter-1")])).rejects(
      "cycle"
    )
    check parse(ordered([("meter-1", "orch")])).rejects("orchestration instance")
    check parse(ordered([("meter-1", "meter-2"), ("orch", "meter-2")])).isOk

  test "[IFC-0923] [IMPL-DECISION G241] max_payload_depth is 128 to 1024, 1024 when absent":
    check parse(baseConfig()).get.maxPayloadDepth == DefaultMaxDepth
    var c = baseConfig()
    for (d, ok) in [
      (127'u16, false), (128'u16, true), (1024'u16, true), (1025'u16, false)
    ]:
      c.runtime.max_payload_depth = Opt.some(d)
      if ok:
        check parse(c).get.maxPayloadDepth == int(d)
      else:
        check parse(c).rejects("max_payload_depth must be 128 to 1024")

  test "[RUN-0741] [IMPL-DECISION G254] routing: one rule per caller and callee, none for the Loader or as Runtime Control, local-transport only with unix-stream":
    proc rule(
        callee: string, direct = false, caller = Opt.none(string)
    ): LcnAppRoutingRule =
      LcnAppRoutingRule(
        callee: callee,
        caller: caller,
        mode: LcnAppRoutingRuleModeChoice(
          kind: (
            if direct: LcnAppRoutingRuleModeChoiceKind.Direct
            else: LcnAppRoutingRuleModeChoiceKind.Local_transport
          )
        ),
      )

    check parse(baseConfig()).get.routing.len == 0
    var c = baseConfig()
    c.routing = Opt.some(newSeq[LcnAppRoutingRule]())
    check parse(c).rejects("routing is present but empty")
    c.routing = Opt.some(
      @[
        rule("meter_module"),
        rule("meter_module", direct = true, Opt.some("test_orchestrator")),
      ]
    )
    if unixStreamSupported():
      let h = parse(c).get
      check h.routing.len == 2
      # The rule naming the caller wins; then the rule for any caller; else direct.
      check selectMode(
        h.routing,
        RouteEnds(consumerModule: "test_orchestrator", providerModule: "meter_module"),
      ) == rmDirect
      check selectMode(
        h.routing, RouteEnds(consumerModule: "other", providerModule: "meter_module")
      ) == rmLocalTransport
      check selectMode(
        h.routing, RouteEnds(consumerModule: "other", providerModule: "other_module")
      ) == rmDirect
      c.routing = Opt.some(@[rule(AuthorityModule)]) # an ordinary consumer's route
      check parse(c).isOk
    else:
      # [G904] No profile here: iOS, or a Windows build G333 does not list.
      check parse(c).rejects(
        "local-transport is not supported on this platform (" & unixStreamAbsent & ")"
      )
    c.routing = Opt.some(@[rule("meter_module", direct = true), rule("meter_module")])
    check parse(c).rejects("two routing rules name the same caller and callee")
    c.routing = Opt.some(@[rule(LoaderModuleName, direct = true)])
    check parse(c).rejects("names the reserved Module Loader")
    c.routing =
      Opt.some(@[rule("meter_module", direct = true, Opt.some(LoaderModuleName))])
    check parse(c).rejects("names the reserved Module Loader")
    c.routing = Opt.some(@[rule("logos_runtime_control", direct = true)])
    check parse(c).rejects("logos_runtime_control as a callee")
    c.routing = Opt.some(@[rule("", direct = true)]) # the schema's .size (1..64)
    check parse(c).isErr

  test "[RUN-0741] [I90] transport: defaults, the one payload depth, frame_limit with what it raises, refusals naming the limit":
    let d = parse(baseConfig()).get.transport
    check int(d.frameLimit) == MinFrameLimit and int(d.peerFrameLimit) == MinFrameLimit
    check d.maxPayloadDepth == DefaultMaxDepth
    check d.terminationDrain == 0
    var c = baseConfig()
    c.runtime.max_payload_depth = Opt.some(200'u16)
    check parse(c).get.transport.maxPayloadDepth == 200 # [G241]
    c = baseConfig()
    c.transport =
      Opt.some(LcnAppTransport(frame_limit: Opt.some(uint32(MinFrameLimit) - 1)))
    check parse(c).rejects("transport.frame_limit must be at least 16777216")
    let big = 2'u32 * uint32(MinFrameLimit)
    c.transport = Opt.some(LcnAppTransport(frame_limit: Opt.some(big)))
    let t = parse(c).get.transport
    check t.frameLimit == big and t.peerFrameLimit == big
    check t.connOutputBytes >= 2 * int(big) and t.maxOutputBytes >= t.connOutputBytes
    check t.maxInputBytes >= int(big) and t.maxHelloInputBytes >= int(big)
    check t.callerUndeliveredBytes >= int(big)
    c.transport = Opt.some(LcnAppTransport(hello_timeout_ms: Opt.some(0'u32)))
    check parse(c).rejects("transport.hello_timeout_ms must be 1 to 3600000")
    c.transport =
      Opt.some(LcnAppTransport(write_stall_timeout_ms: Opt.some(3_600_001'u32)))
    check parse(c).rejects("transport.write_stall_timeout_ms must be 1 to 3600000")
    c.transport = Opt.some(LcnAppTransport(write_stall_timeout_ms: Opt.some(250'u32)))
    check parse(c).get.transport.writeStallTimeout == 250_000_000
    c.transport = Opt.some(LcnAppTransport(max_pending_output_bytes: Opt.some(0'u64)))
    check parse(c).rejects("transport.max_pending_output_bytes is out of range")
    c.transport = Opt.some(LcnAppTransport(conn_output_bytes: Opt.some(1024'u32)))
    check parse(c).rejects("transport: connOutputBytes cannot hold a maximal frame")
    c.transport =
      Opt.some(LcnAppTransport(caller_undelivered_bytes: Opt.some(1024'u32)))
    check parse(c).rejects("transport: callerUndeliveredBytes is below frameLimit")
    c.transport = Opt.some(LcnAppTransport(max_inbound: Opt.some(0'u16)))
    check parse(c).rejects("transport: ")
    c.transport = Opt.some(LcnAppTransport(max_in_flight: Opt.some(0'u32)))
    check parse(c).rejects("transport: ")
    c.transport = Opt.some(
      LcnAppTransport(
        max_inbound: Opt.some(8'u16),
        max_outbound: Opt.some(4'u16),
        max_calls: Opt.some(16'u32),
        max_in_flight: Opt.some(32'u32),
      )
    )
    let u = parse(c).get.transport
    check u.maxInbound == 8 and u.maxPendingHellos <= 8 and u.maxOutbound == 4
    check u.maxCalls == 16 and u.maxInFlight == 32

  test "[I90] [IMPL] endpoint_dir is an absolute path, <work_dir>/endpoints when absent":
    check parse(baseConfig()).get.endpointDir == work / "w" / "endpoints"
    var c = baseConfig()
    c.runtime.endpoint_dir = Opt.some("relative/e")
    check parse(c).rejects("endpoint_dir must be an absolute path")
    c.runtime.endpoint_dir = Opt.some(work / "e")
    check parse(c).get.endpointDir == work / "e"

  test "deadlines are 1 ms to 1 h and paths are absolute [IMPL]":
    var c = baseConfig()
    c.runtime.startup_deadline_ms = Opt.some(0'u32)
    check parse(c).rejects("startup_deadline_ms")
    c = baseConfig()
    c.runtime.stop_deadline_ms = Opt.some(3_600_001'u32)
    check parse(c).rejects("stop_deadline_ms")
    c = baseConfig()
    c.runtime.cancelled_start_ms = Opt.some(0'u32)
    check parse(c).rejects("cancelled_start_ms")
    c.runtime.cancelled_start_ms = Opt.some(5000'u32)
    check parse(c).get.cancelledStart == initDuration(seconds = 5)
    c = baseConfig()
    c.runtime.shutdown_grace_ms = Opt.some(250'u32)
    check parse(c).get.shutdownGrace.inMilliseconds == 250
    # [G61, fourth deadline; I87] live configuration application
    c = baseConfig()
    c.runtime.apply_deadline_ms = Opt.some(0'u32)
    check parse(c).rejects("apply_deadline_ms")
    c.runtime.apply_deadline_ms = Opt.some(3_600_001'u32)
    check parse(c).rejects("apply_deadline_ms")
    c.runtime.apply_deadline_ms = Opt.some(1500'u32)
    check parse(c).get.applyDeadline.inMilliseconds == 1500
    c = baseConfig()
    c.runtime.work_dir = "relative/w"
    check parse(c).rejects("work_dir must be an absolute path")
    c = baseConfig()
    # Logos text never holds NUL, so the schema already refuses it.
    c.runtime.state_root = Opt.some(work / "s\0x")
    check parse(c).isErr
    c = baseConfig()
    c.modules[1].implementation = LcnAppImplementation(
      kind: LcnAppImplementationKind.Direct_dynamic,
      arm_Direct_dynamic: LcnAppImplementationARDirectDynamicMap(
        artifact:
          LcnAppArtifact(id: "a", local_path: "libsensor.so", hash: newSeq[byte](32))
      ),
    )
    check parse(c).rejects("local_path must be an absolute path")

  test "[RUN-0741] [IMPL] store_dir is absolute and apart from work_dir and state_root; an identity needs it":
    var c = baseConfig()
    c.runtime.store_dir = Opt.some(work / "store")
    c.runtime.runtime_instance_id = Opt.some("rt-1")
    let ok = parse(c).get
    check ok.storeDir == Opt.some(work / "store")
    check ok.runtimeInstanceId == "rt-1"
    c.runtime.store_dir = Opt.some("relative/store")
    check parse(c).rejects("store_dir must be an absolute path")
    c.runtime.store_dir = Opt.some(work / "w")
    check parse(c).rejects("store_dir and work_dir must be apart")
    c.runtime.store_dir = Opt.some(work / "w" / "store")
    check parse(c).rejects("store_dir and work_dir must be apart")
    c.runtime.store_dir = Opt.some(work)
    check parse(c).rejects("store_dir and work_dir must be apart")
    c.runtime.store_dir = Opt.some(work / "s" / "store")
    c.runtime.state_root = Opt.some(work / "s")
    check parse(c).rejects("store_dir and state_root must be apart")
    c = baseConfig()
    c.runtime.runtime_instance_id = Opt.some("rt-1")
    check parse(c).rejects("runtime_instance_id needs store_dir")

  test "[RUN-0741] [IMPL-DECISION G55] declarations: one per module name, each a valid record":
    proc declaration(module, binding: string): LcnAppDeclaration =
      LcnAppDeclaration(
        module: module,
        implementation: LcnAppImplementation(
          kind: LcnAppImplementationKind.Direct_static,
          arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: binding),
        ),
      )

    var c = baseConfig()
    c.runtime.state_root = Opt.some(work / "state")
    var keep = declaration("meter_module", "meter")
    keep.persistent_state = Opt.some(true)
    c.declarations = Opt.some(@[keep, declaration("other_module", "other")])
    let ok = parse(c).get
    check ok.declarations.len == 2
    check ok.declarations[0].record.module == "meter_module"
    check ok.declarations[0].record.binding == "meter"
    check ok.declarations[0].persistentState
    check not ok.declarations[1].persistentState
    c.declarations = Opt.some(newSeq[LcnAppDeclaration]())
    check parse(c).rejects("declarations is present but empty")
    c.declarations = Opt.some(
      @[declaration("meter_module", "meter"), declaration("meter_module", "x")]
    )
    check parse(c).rejects("module meter_module is declared twice")
    var empty = declaration("meter_module", "meter")
    empty.implements = Opt.some(newSeq[SchemaCommitment]())
    c.declarations = Opt.some(@[empty])
    check parse(c).rejects("declaration meter_module: implements is present but empty")
    c.declarations = Opt.some(@[keep])
    c.runtime.state_root = Opt.none(string)
    check parse(c).rejects("persistent_state needs state_root")

  test "[RUN-0259] [RUN-0741] [CFG-0016] [CFG-0017] [CFG-0018] [CFG-0019] [I87] a configuration declaration is accepted before any record names it, with the instance's provisioned value":
    var c = baseConfig()
    c.runtime.state_root = Opt.some(work / "state")
    c.modules[1].configuration =
      Opt.some(tunerDeclBytes(default = Opt.some(tunerValue())))
    c.modules[1].provisioned_configuration = Opt.some(tunerValue("p"))
    let h = parse(c).get
    let m = h.modules[1]
    check m.configuration.isSome
    check m.record.configuration == Opt.some(m.configuration.get.digest)
    check m.configuration.get.defaultValue.get.bytes == tunerValue()
    check m.configuration.get.provisioned.get.bytes == tunerValue("p")
    check not m.configuration.get.live
    check h.modules[0].configuration.isNone and h.modules[0].record.configuration.isNone
    # [G141] A provisioned value belongs to an instance whose module declares
    # a configuration.
    c.modules[1].configuration = Opt.none(seq[byte])
    check parse(c).rejects(
      "module instance meter-1: provisioned_configuration needs configuration"
    )
    c.modules[1].configuration = Opt.some(@[0x01'u8])
    check parse(c).rejects(
      "module instance meter-1: the configuration declaration is not one"
    )
    c.modules[1].configuration = Opt.some(tunerDeclBytes())
    c.modules[1].provisioned_configuration =
      Opt.some(encodeCbor(cborMap((cbor("station"), cbor("x")))))
    check parse(c).rejects(
      "module instance meter-1: the provisioned configuration is not a complete value of " &
        TunerRoot
    )
    c.modules[1].provisioned_configuration = Opt.none(seq[byte])
    c.modules[1].configuration =
      Opt.some(tunerDeclBytes(default = Opt.some(encodeCbor(cbor(1'u64)))))
    check parse(c).rejects("the default value is not a complete value of " & TunerRoot)
    var d = tunerDecl()
    d.schema.schema_commitment.schema_root[0] =
      d.schema.schema_commitment.schema_root[0] xor 1
    c.modules[1].configuration = Opt.some(encode(d).tryGet)
    check parse(c).rejects("the configuration schema root is not the declared one")
    d = tunerDecl()
    d.schema.root = "tuner.missing"
    c.modules[1].configuration = Opt.some(encode(d).tryGet)
    check parse(c).rejects(
      "the configuration root tuner.missing is not a type of its schema"
    )
    # A declaration carries the binding for instances created later; a
    # provisioned value is never given to a module name (RUN-0923).
    c = baseConfig()
    c.declarations = Opt.some(
      @[
        LcnAppDeclaration(
          module: "tuner_module",
          implementation: LcnAppImplementation(
            kind: LcnAppImplementationKind.Direct_static,
            arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: "tuner"),
          ),
          configuration: Opt.some(tunerDeclBytes(live = true)),
        )
      ]
    )
    let declared = parse(c).get.declarations[0]
    check declared.configuration.get.live
    check declared.record.configuration == Opt.some(declared.configuration.get.digest)
    check declared.configuration.get.provisioned.isNone
    c.declarations.get[0].configuration = Opt.some(@[0xa0'u8])
    check parse(c).rejects(
      "declaration tuner_module: the configuration declaration is not one"
    )

  test "[IMPL] the names the Runtime assigns are refused in the configuration":
    let form = "m-" & repeat("0a", 16) & "-1"
    check isRuntimeForm(form)
    check not isRuntimeForm("m-" & repeat("0A", 16) & "-1")
    check not isRuntimeForm("m-" & repeat("0a", 16) & "-")
    check not isRuntimeForm("meter-1")
    var c = baseConfig()
    c.modules[1].instance = form
    check parse(c).rejects("Runtime-assigned name form")
    c = baseConfig()
    c.modules[1].state_assignment = Opt.some("s-" & repeat("0a", 16) & "-7")
    check parse(c).rejects("Runtime-assigned name form")
    c = baseConfig()
    c.modules[1].instance = "p-" & repeat("0a", 16) & "-2"
    check parse(c).rejects("Runtime-assigned name form")

  test "[IMPL-DECISION I96] [IMPL-DECISION G306] state_transfers: between a source not listed and a listed target with its own assignment, with a store and a state root; move only in this build":
    proc transfer(
        source, target: string, copy = false, maxBytes = Opt.none(uint64)
    ): LcnAppStateTransfer =
      LcnAppStateTransfer(
        `from`: source,
        to: target,
        mode: LcnAppStateTransferModeChoice(
          kind: (
            if copy: LcnAppStateTransferModeChoiceKind.Copy
            else: LcnAppStateTransferModeChoiceKind.Move
          )
        ),
        max_bytes: maxBytes,
      )

    proc withTransfers(t: seq[LcnAppStateTransfer]): LcnAppConfig =
      result = baseConfig()
      result.runtime.store_dir = Opt.some(work / "store")
      result.runtime.state_root = Opt.some(work / "state")
      result.modules[1].state_assignment = Opt.some("meter-2-state")
      result.state_transfers = Opt.some(t)

    let ok1 = parse(withTransfers(@[transfer("meter-0", "meter-1")])).tryGet
    check ok1.transfers ==
      @[StateTransfer(source: "meter-0", target: "meter-1", mode: tmMove)]
    # The schema: mode is required, with no default.
    let noMode = cborMap((cbor("from"), cbor("meter-0")), (cbor("to"), cbor("meter-1")))
    let v = toCbor(withTransfers(@[transfer("meter-0", "meter-1")]))
    var entries: seq[CborEntry]
    for e in v.entries:
      if e.key == cbor("state_transfers"):
        entries.add((e.key, cborArray(noMode)))
      else:
        entries.add(e)
    check parseValue(cborMap(entries)).rejects("does not match lcn.app_config")
    check parse(withTransfers(@[])).rejects("state_transfers is present but empty")
    var noStore = withTransfers(@[transfer("meter-0", "meter-1")])
    noStore.runtime.store_dir = Opt.none(string)
    check parse(noStore).rejects("needs store_dir and state_root")
    var noRoot = withTransfers(@[transfer("meter-0", "meter-1")])
    noRoot.runtime.state_root = Opt.none(string)
    check parse(noRoot).rejects("needs store_dir and state_root")
    let form = "m-" & repeat("0a", 16) & "-1"
    # `from` may name an instance created by `create_module` (live or retired);
    # `to` is always a host-assigned listed instance.
    let okCreated = parse(withTransfers(@[transfer(form, "meter-1")])).tryGet
    check okCreated.transfers ==
      @[StateTransfer(source: form, target: "meter-1", mode: tmMove)]
    for (t, fragment) in [
      (transfer(LoaderInstanceId, "meter-1"), "reserved Module Loader"),
      (transfer("meter-0", form), "Runtime-assigned name form"),
      (transfer("meter-1", "meter-1"), "same instance"),
      (transfer("orch", "meter-1"), "from is listed in modules"),
      (transfer("meter-0", "meter-9"), "to is not listed in modules"),
      (transfer("meter-0", "orch"), "to has no state_assignment"),
      (transfer("meter-0", "meter-1", maxBytes = Opt.some(5'u64)), "for copy only"),
    ]:
      check parse(withTransfers(@[t])).rejects(fragment)
    var two = withTransfers(@[])
    two.modules.add(staticModule("meter-3", "meter_module", "meter"))
    two.modules[2].state_assignment = Opt.some("meter-3-state")
    two.state_transfers =
      Opt.some(@[transfer("x", "meter-1"), transfer("x", "meter-3")])
    check parse(two).rejects("x is the source of two entries")
    two.state_transfers =
      Opt.some(@[transfer("x", "meter-1"), transfer("y", "meter-1")])
    check parse(two).rejects("meter-1 is the target of two entries")
    # A source that is also a target is a listed instance: no chain.
    two.state_transfers =
      Opt.some(@[transfer("x", "meter-1"), transfer("meter-1", "meter-3")])
    check parse(two).rejects("from is listed in modules")
    # Copy bounds.
    for n in [0'u64, MaxTransferBytes + 1]:
      check decoded(withTransfers(@[transfer("meter-0", "meter-1", true, Opt.some(n))]))
        .rejects("max_bytes must be 1 to")
    let copy =
      withTransfers(@[transfer("meter-0", "meter-1", true, Opt.some(MaxTransferBytes))])
    let parsed = parse(copy).tryGet.transfers[0]
    check parsed.mode == tmCopy and parsed.maxBytes == MaxTransferBytes
    check parse(withTransfers(@[transfer("meter-0", "meter-1", true)])).tryGet.transfers[
      0
    ].maxBytes == 0 # the default, `DefaultTransferBytes`, applies
    # Never the authority instance, wired to its directory before bootstrap.
    var ca = caConfig()
    ca.modules[1].state_assignment = Opt.some("meter-2-state")
    ca.state_transfers = Opt.some(@[transfer("ca", "meter-1")])
    check parse(ca).rejects("names the Capability Authority instance")
    ca.state_transfers = Opt.some(@[transfer("meter-0", "ca")])
    check parse(ca).rejects("names the Capability Authority instance")

  test "[IMPL] [IMPL-DECISION G795] allow_core_dumps is off unless the configuration turns it on":
    var c = baseConfig()
    check not parse(c).get.allowCoreDumps
    for v in [false, true]:
      c.runtime.allow_core_dumps = Opt.some(v)
      check parse(c).get.allowCoreDumps == v

  test "[IMPL] [IMPL-DECISION G272] module_host is an absolute regular executable, of this user or root and writable by its owner only; module_host_env names each variable once; a hosted record needs module_host; no direct routing rule names a hosted module":
    when DirectStaticOnly:
      skipWithout "a build that realizes strategies other than direct_static, which a direct-static build refuses (G900)"
    else:
      # Tier 4b step 4b-3 (plan §2.2, §3, R4; DECISIONS G264).
      let dir = work / "module-host"
      createDir(dir)
      let program = dir / "logos-module-host"
      writeFile(program, "#!/bin/sh\nexit 2\n")
      when defined(posix):
        check chmod(cstring(program), Mode(0o755)) == 0
      elif defined(windows):
        var errBuf: array[256, char]
        check winProtectPath(cstring(program), 0'i32, addr errBuf[0], cint(errBuf.len)) ==
          0
      let hosted = LcnAppModule(
        instance: "probe-1",
        module: "probe_module",
        implementation: LcnAppImplementation(
          kind: LcnAppImplementationKind.Process_hosted_dynamic,
          arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
            artifact: LcnAppArtifact(
              id: "probe", local_path: dir / "libprobe.so", hash: newSeq[byte](32)
            )
          ),
        ),
      )
      var c = baseConfig()
      c.modules.add(hosted)
      check parse(c).rejects(
        "module instance probe-1: hosted_dynamic needs module_host"
      )
      c.runtime.module_host = Opt.some(program)
      when not (defined(posix) or defined(windows)):
        # [plan §2.1] The host is a stub here.
        check parse(c).rejects("module_host is not supported on this platform")
      else:
        let accepted = parse(c)
        check accepted.isOk
        if accepted.isOk:
          check accepted.get.moduleHost == Opt.some(program)
          check accepted.get.moduleHostEnv.len == 0
          let r = accepted.get.modules[^1].record
          check r.strategy == stHostedDynamic and r.placement == "process"
        c.runtime.module_host = Opt.some("logos-module-host")
        check parse(c).rejects("module_host must be an absolute path")
        c.runtime.module_host = Opt.some(program)
        when defined(posix):
          check chmod(cstring(program), Mode(0o775)) == 0
          check parse(c).rejects("module_host is writable by its group or others")
          check chmod(cstring(program), Mode(0o644)) == 0
          check parse(c).rejects("module_host is not executable")
          check chmod(cstring(program), Mode(0o755)) == 0
          let link = dir / "link"
          removeFile(link)
          createSymlink(program, link)
          c.runtime.module_host = Opt.some(link)
          check parse(c).rejects("module_host is a symbolic link")
        elif defined(windows):
          check execCmdEx("icacls " & quoteShell(program) & " /grant *S-1-1-0:(W)")[1] ==
            0
          check parse(c).rejects("module_host is writable by its group or others")
          check winProtectPath(
            cstring(program), 0'i32, addr errBuf[0], cint(errBuf.len)
          ) == 0
        c.runtime.module_host = Opt.some(dir)
        check parse(c).rejects("module_host is not a regular file")
        c.runtime.module_host = Opt.some(dir / "missing")
        check parse(c).rejects("module_host does not exist")
        c.runtime.module_host = Opt.some(program)
        # [G442] sanitizer-env: parsed only, no host starts
        c.runtime.module_host_env = Opt.some(newSeq[string]())
        check parse(c).rejects("module_host_env is present but empty")
        # [G442] sanitizer-env: parsed only, no host starts
        c.runtime.module_host_env = Opt.some(@["A=B"])
        check parse(c).rejects("module_host_env names A=B badly or twice")
        # [G442] sanitizer-env: parsed only, no host starts
        c.runtime.module_host_env = Opt.some(@["TSAN_OPTIONS", "TSAN_OPTIONS"])
        check parse(c).rejects("module_host_env names TSAN_OPTIONS badly or twice")
        # [G442] sanitizer-env: parsed only, no host starts
        c.runtime.module_host_env = Opt.some(@["TSAN_OPTIONS", "ASAN_OPTIONS"])
        check parse(c).get.moduleHostEnv == @["TSAN_OPTIONS", "ASAN_OPTIONS"]
        # A declaration needs it as a module does.
        c = baseConfig()
        c.declarations = Opt.some(
          @[
            LcnAppDeclaration(
              module: "probe_module", implementation: hosted.implementation
            )
          ]
        )
        check parse(c).rejects(
          "declaration probe_module: hosted_dynamic needs module_host"
        )
        # [Rev R10] A direct routing rule naming a hosted_dynamic module, as
        # callee or as caller, is refused; local-transport is accepted.
        c = baseConfig()
        c.runtime.module_host = Opt.some(program)
        c.modules.add(hosted)
        proc rule(
            callee: string,
            mode: LcnAppRoutingRuleModeChoiceKind,
            caller = Opt.none(string),
        ): LcnAppRoutingRule =
          LcnAppRoutingRule(
            callee: callee,
            caller: caller,
            mode: LcnAppRoutingRuleModeChoice(kind: mode),
          )

        type M = LcnAppRoutingRuleModeChoiceKind
        c.routing = Opt.some(@[rule("probe_module", M.Direct)])
        check parse(c).rejects(
          "routing: the direct routing rule any -> probe_module names probe_module, which is hosted_dynamic"
        )
        c.routing =
          Opt.some(@[rule("meter_module", M.Direct, Opt.some("probe_module"))])
        check parse(c).rejects(
          "routing: the direct routing rule probe_module -> meter_module names probe_module, which is hosted_dynamic"
        )
        c.routing = Opt.some(
          @[
            rule("probe_module", M.Local_transport),
            rule("meter_module", M.Direct, Opt.some("client_module")),
          ]
        )
        check parse(c).isOk

  test "[IMPL-DECISION G1121] [IMPL-DECISION G1122] [IMPL-DECISION G1123] [IMPL-DECISION G1127] host_programs: names once, each path checked as module_host is, env in place of module_host_env, only with module_host, disclaim_responsibility on macOS only; host_program_assignments: each module or instance once, each program defined, never the Module Loader":
    when DirectStaticOnly:
      skipWithout "a build that realizes strategies other than direct_static, which a direct-static build refuses (G900)"
    elif not defined(posix):
      skipWithout "a POSIX build: the programs here are shell scripts with a mode"
    else:
      # C1 M2 (plan §2.10, §2.11).
      let dir = work / "host-programs"
      createDir(dir)
      var paths: seq[string]
      for name in ["logos-module-host", "alpha", "beta"]:
        let p = dir / name
        writeFile(p, "#!/bin/sh\nexit 2\n")
        check chmod(cstring(p), Mode(0o755)) == 0
        paths.add(p)
      proc prog(
          name, path: string, env = Opt.none(seq[string]), disclaim = Opt.none(bool)
      ): LcnAppHostProgram =
        LcnAppHostProgram(
          name: name, path: path, env: env, disclaim_responsibility: disclaim
        )

      proc assign(
          module, program: string, instance = Opt.none(string)
      ): LcnAppHostProgramAssignment =
        LcnAppHostProgramAssignment(
          module: module, instance: instance, program: program
        )

      var c = baseConfig()
      c.runtime.host_programs = Opt.some(@[prog("alpha", paths[1])])
      check parse(c).rejects("host_programs needs module_host")
      c.runtime.module_host = Opt.some(paths[0])
      # [G442] sanitizer-env: parsed only
      c.runtime.module_host_env = Opt.some(@["LCN_HP_DEFAULT"])
      c.runtime.host_programs = Opt.some(
        @[
          prog("alpha", paths[1]),
          prog("beta", paths[2], env = Opt.some(@["LCN_HP_BETA"])),
        ]
      )
      c.host_program_assignments = Opt.some(
        @[
          assign("probe_module", "alpha"),
          assign("probe_module", "beta", Opt.some("probe-2")),
          assign("other_module", "beta"),
        ]
      )
      let accepted = parse(c)
      check accepted.isOk
      if accepted.isOk:
        let h = accepted.get
        check h.hostPrograms.len == 2
        check h.hostPrograms[0] ==
          HostProgram(name: "alpha", path: paths[1], env: @["LCN_HP_DEFAULT"])
        check h.hostPrograms[1] ==
          HostProgram(name: "beta", path: paths[2], env: @["LCN_HP_BETA"])
        check h.hostAssignments.byModule.len == 2
        check h.hostAssignments.byModule.getOrDefault("probe_module") == "alpha"
        check h.hostAssignments.byModule.getOrDefault("other_module") == "beta"
        check h.hostAssignments.byInstance.getOrDefault("probe-2") ==
          ("probe_module", "beta")
        check not h.requireHostAssignment
      c.runtime.require_host_assignment = Opt.some(true)
      check parse(c).get.requireHostAssignment
      # The programs.
      let good = c.runtime.host_programs
      c.runtime.host_programs = Opt.some(newSeq[LcnAppHostProgram]())
      check parse(c).rejects("host_programs is present but empty")
      c.runtime.host_programs =
        Opt.some(@[prog("alpha", paths[1]), prog("alpha", paths[2])])
      check parse(c).rejects("host_programs names alpha twice")
      c.runtime.host_programs = Opt.some(@[prog("alpha", "alpha")])
      check parse(c).rejects("host_programs alpha must be an absolute path")
      c.runtime.host_programs = Opt.some(@[prog("alpha", dir / "missing")])
      check parse(c).rejects("host_programs alpha does not exist")
      check chmod(cstring(paths[1]), Mode(0o775)) == 0
      c.runtime.host_programs = Opt.some(@[prog("alpha", paths[1])])
      check parse(c).rejects("host_programs alpha is writable by its group or others")
      check chmod(cstring(paths[1]), Mode(0o755)) == 0
      c.runtime.host_programs =
        Opt.some(@[prog("alpha", paths[1], env = Opt.some(newSeq[string]()))])
      check parse(c).rejects("host_programs alpha: env is present but empty")
      c.runtime.host_programs =
        Opt.some(@[prog("alpha", paths[1], env = Opt.some(@["A", "A"]))])
      check parse(c).rejects("host_programs alpha: env names A badly or twice")
      c.runtime.host_programs =
        Opt.some(@[prog("alpha", paths[1], disclaim = Opt.some(true))])
      c.host_program_assignments = Opt.some(@[assign("probe_module", "alpha")])
      when defined(macosx) and not defined(ios):
        check parse(c).get.hostPrograms[0].disclaim
      else:
        check parse(c).rejects(
          "host_programs alpha: disclaim_responsibility is macOS only"
        )
      c.runtime.host_programs = good
      # The assignments.
      c.host_program_assignments = Opt.some(newSeq[LcnAppHostProgramAssignment]())
      check parse(c).rejects("host_program_assignments is present but empty")
      c.host_program_assignments = Opt.some(@[assign("probe_module", "gamma")])
      check parse(c).rejects(
        "host_program_assignments names program gamma, which host_programs does not define"
      )
      c.host_program_assignments =
        Opt.some(@[assign("probe_module", "alpha"), assign("probe_module", "beta")])
      check parse(c).rejects("host_program_assignments names module probe_module twice")
      c.host_program_assignments = Opt.some(
        @[
          assign("probe_module", "alpha", Opt.some("probe-2")),
          assign("other_module", "beta", Opt.some("probe-2")),
        ]
      )
      check parse(c).rejects("host_program_assignments names instance probe-2 twice")
      # A listed instance under another module could never apply: refused.
      c.host_program_assignments =
        Opt.some(@[assign("probe_module", "alpha", Opt.some("meter-1"))])
      check parse(c).rejects(
        "host_program_assignments names instance meter-1 under module probe_module, but modules lists it with module meter_module"
      )
      c.host_program_assignments =
        Opt.some(@[assign("meter_module", "alpha", Opt.some("meter-1"))])
      check parse(c).isOk
      c.host_program_assignments = Opt.some(@[assign(LoaderModuleName, "alpha")])
      check parse(c).rejects(
        "host_program_assignments names the reserved Module Loader"
      )
      c.host_program_assignments =
        Opt.some(@[assign("probe_module", "alpha", Opt.some(LoaderInstanceId))])
      check parse(c).rejects(
        "host_program_assignments names the reserved Module Loader"
      )
      c.host_program_assignments = Opt.some(@[assign("probe_module", "gamma")])
      c.runtime.host_programs = Opt.none(seq[LcnAppHostProgram])
      check parse(c).rejects(
        "host_program_assignments names program gamma, which host_programs does not define"
      )

  test "[IMPL-DECISION G1130] [IMPL-DECISION G1131] [IMPL-DECISION G1133] host_channels and resource_folders validation in app-config.v1":
    when DirectStaticOnly:
      skipWithout "a build that realizes strategies other than direct_static (G900)"
    else:
      let dir = work / "c2-host-cfg"
      createDir(dir)
      let mh = dir / "mh"
      writeFile(mh, "#!/bin/sh\n")
      when defined(posix):
        doAssert chmod(cstring(mh), Mode(0o755)) == 0
      elif defined(windows):
        var errBuf: array[256, char]
        check winProtectPath(cstring(mh), 0'i32, addr errBuf[0], cint(errBuf.len)) == 0
      var c = baseConfig()
      c.runtime.module_host = Opt.some(mh)
      c.permissions = Opt.some(
        LcnAppPermissions(
          profile: LcnAppPermissionsProfileChoice(
            kind: LcnAppPermissionsProfileChoiceKind.Case2 # ProfileV3
          ),
          initial: Opt.some(
            @[
              LcnAppInitialSettings(
                module: "test_orchestrator",
                permissions: @[
                  LcnAppPermissionSetting(
                    permission: HostAmbient, constraints: HostAmbientConstraints
                  )
                ],
              )
            ]
          ),
        )
      )
      proc ch(
          name, m, tm: string,
          inst = Opt.none(string),
          tinst = Opt.none(string),
          reqDisp = Opt.none(bool),
      ): LcnAppHostChannel =
        LcnAppHostChannel(
          name: name,
          module: m,
          instance: inst,
          target_module: tm,
          target_instance: tinst,
          require_display: reqDisp,
        )

      when defined(posix):
        c.host_channels =
          Opt.some(@[ch("surface", "view_a", "embedder", reqDisp = Opt.some(true))])
        let okRes = parse(c)
        check okRes.isOk
        if okRes.isOk:
          check okRes.get.hostChannels.len == 1
          check okRes.get.hostChannels[0].requireDisplay
        # Empty host_channels refused
        c.host_channels = Opt.some(newSeq[LcnAppHostChannel]())
        check parse(c).rejects("host_channels is present but empty")
        # Duplicate refused
        c.host_channels = Opt.some(@[ch("s", "a", "b"), ch("s", "a", "b")])
        check parse(c).rejects("host_channels repeats entry s")
        # Self-channel refused
        c.host_channels = Opt.some(@[ch("s", "a", "a")])
        check parse(c).rejects("cannot connect a module to itself")
        # Loader refused
        c.host_channels = Opt.some(@[ch("s", LoaderModuleName, "b")])
        check parse(c).rejects("host_channels names the reserved Module Loader")
        # [C2-R1] Invalid channel names: NUL rejected at schema, bad chars by checkHostChannels
        c.host_channels = Opt.some(@[ch("bad\0name", "a", "b")])
        check parse(c).rejects("not a lcn.app_config value")
        for badName in ["Surface", "a/b", "a b", "bad:name"]:
          c.host_channels = Opt.some(@[ch(badName, "a", "b")])
          check parse(c).rejects("matching [a-z0-9._-]")
        # require_display requires ProfileV3
        var cV2 = c
        cV2.permissions.get.profile = LcnAppPermissionsProfileChoice(
          kind: LcnAppPermissionsProfileChoiceKind.Case1 # ProfileV2
        )
        cV2.host_channels = Opt.some(@[ch("s", "a", "b", reqDisp = Opt.some(true))])
        check parse(cV2).rejects("requires permissions.profile " & ProfileV3)
        # host_channels needs module_host
        var cNoMh = c
        cNoMh.runtime.module_host = Opt.none(string)
        cNoMh.host_channels = Opt.some(@[ch("s", "a", "b")])
        check parse(cNoMh).rejects("host_channels needs module_host")
      else:
        c.host_channels = Opt.some(@[ch("s", "a", "b")])
        check parse(c).rejects("host_channels is only supported on POSIX")

      # resource_folders validation
      c.host_channels = Opt.none(seq[LcnAppHostChannel])
      c.runtime.state_root = Opt.some(dir / "stroot")
      c.runtime.store_dir = Opt.some(dir / "store")
      let rfOk = dir / "res_ok"
      c.resource_folders =
        Opt.some(@[LcnAppResourceFolder(module: "view_a", path: rfOk)])
      check parse(c).isOk
      c.resource_folders = Opt.some(newSeq[LcnAppResourceFolder]())
      check parse(c).rejects("resource_folders is present but empty")
      c.resource_folders =
        Opt.some(@[LcnAppResourceFolder(module: "view_a", path: "/")])
      check parse(c).rejects("normalized absolute non-root path")
      c.resource_folders =
        Opt.some(@[LcnAppResourceFolder(module: "view_a", path: "relative/path")])
      check parse(c).rejects("normalized absolute non-root path")
      c.resource_folders = Opt.some(
        @[LcnAppResourceFolder(module: "view_a", path: dir / "stroot" / "sub")]
      )
      check parse(c).rejects("must not overlap state_root")
      c.resource_folders =
        Opt.some(@[LcnAppResourceFolder(module: "view_a", path: dir / "store" / "sub")])
      check parse(c).rejects("must not overlap store_dir")
      c.resource_folders = Opt.some(
        @[LcnAppResourceFolder(module: "view_a", path: c.runtime.work_dir / "sub")]
      )
      check parse(c).rejects("must not overlap work_dir")
      c.resource_folders =
        Opt.some(@[LcnAppResourceFolder(module: LoaderModuleName, path: rfOk)])
      check parse(c).rejects("resource_folders names the reserved Module Loader")

      # [G1139; D1-C1] PM installed resource subdir carve-out under state_root
      let pmArt =
        LcnAppArtifact(id: "pm", local_path: dir / "libpm.so", hash: newSeq[byte](32))
      var cPm = c
      cPm.modules.add(
        LcnAppModule(
          instance: "pm",
          module: "logos_package_manager",
          state_assignment: Opt.some("pm"),
          implementation: LcnAppImplementation(
            kind: LcnAppImplementationKind.Process_hosted_dynamic,
            arm_Process_hosted_dynamic: LcnAppImplementationARProcessHostedDynamicMap(
              strategy: "hosted_dynamic", placement: "process", artifact: pmArt
            ),
          ),
        )
      )
      cPm.package_manager = Opt.some("pm")
      let rid = "0123456789abcdef0123456789abcdef"
      let pmResOk = dir / "stroot" / "pm" / "install" / "r" / rid / "a" / "ui"
      cPm.resource_folders =
        Opt.some(@[LcnAppResourceFolder(module: "view_a", path: pmResOk)])
      check parse(cPm).isOk
      for badPmRes in [
        dir / "stroot" / "pm",
        dir / "stroot" / "pm" / "install" / "r" / rid,
        dir / "stroot" / "pm" / "install" / "r" / rid / "a",
        dir / "stroot" / "other" / "install" / "r" / rid / "a" / "ui",
      ]:
        cPm.resource_folders =
          Opt.some(@[LcnAppResourceFolder(module: "view_a", path: badPmRes)])
        check parse(cPm).rejects("must not overlap state_root")

  test "[AMEND LOADER §6.1] [AMEND RUNTIME §5.3] [IMPL-DECISION G1300] [IMPL-DECISION G1311] host_groups CBOR decodeHostConfig validation (POSIX/Windows valid + negative, DirectStaticOnly refusal)":
    let dir = work / "host-groups-cbor"
    createDir(dir)
    var c = baseConfig()
    let fakeProg = dir / "fake_grp_host"
    writeFile(fakeProg, "#!/bin/sh\nexit 0\n")
    when defined(posix):
      doAssert chmod(cstring(fakeProg), Mode(0o755)) == 0
    elif defined(windows):
      var errBuf: array[256, char]
      check winProtectPath(cstring(fakeProg), 0'i32, addr errBuf[0], cint(errBuf.len)) ==
        0
    when not DirectStaticOnly: # which refuses a module_host before it reads host_groups
      c.runtime.module_host = Opt.some(fakeProg)
      c.runtime.host_programs =
        Opt.some(@[LcnAppHostProgram(name: "ui_prog", path: fakeProg)])
    var dig = newSeq[byte](32)
    dig[0] = 0x11'u8
    var sig = newSeq[byte](48)
    sig[0] = 0x22'u8
    func grp(
        name: string,
        members: seq[LcnAppHostGroupMember],
        placement = "process",
        prog = Opt.none(string),
        fallback = Opt.none(bool),
    ): LcnAppHostGroup =
      LcnAppHostGroup(
        name: name,
        placement: placement,
        program: prog,
        members: members,
        allow_solo_fallback: fallback,
      )

    let mDig = LcnAppHostGroupMember(module: "view_a", bootstrap_digest: Opt.some(dig))
    let mSig = LcnAppHostGroupMember(module: "view_b", signer: Opt.some(sig))

    when DirectStaticOnly:
      c.host_groups = Opt.some(@[grp("ui", @[mDig])])
      check parse(c).rejects("host_groups is refused")
    elif not (defined(posix) or defined(windows)):
      c.host_groups = Opt.some(@[grp("ui", @[mDig])])
      check parse(c).rejects("host_groups is only supported on POSIX and Windows")
    else:
      # Valid host_groups with bootstrap_digest, signer, program, and allow_solo_fallback
      c.host_groups = Opt.some(
        @[
          grp(
            "ui", @[mDig, mSig], prog = Opt.some("ui_prog"), fallback = Opt.some(true)
          )
        ]
      )
      let okRes = parse(c)
      check okRes.isOk
      check okRes.get.hostGroups.len == 1
      check okRes.get.hostGroups[0].name == "ui"
      check okRes.get.hostGroups[0].program == Opt.some("ui_prog")
      check okRes.get.hostGroups[0].allowSoloFallback
      check okRes.get.hostGroups[0].members.len == 2

      # Empty host_groups refused
      c.host_groups = Opt.some(newSeq[LcnAppHostGroup]())
      check parse(c).rejects("host_groups is present but empty")

      # Empty members refused
      c.host_groups = Opt.some(@[grp("ui", @[])])
      check parse(c).rejects("members must be non-empty")

      # Signer/bootstrap_digest XOR: neither or both refused
      c.host_groups = Opt.some(@[grp("ui", @[LcnAppHostGroupMember(module: "view_a")])])
      check parse(c).rejects("must specify exactly one of signer or bootstrap_digest")
      c.host_groups = Opt.some(
        @[
          grp(
            "ui",
            @[
              LcnAppHostGroupMember(
                module: "view_a", signer: Opt.some(sig), bootstrap_digest: Opt.some(dig)
              )
            ],
          )
        ]
      )
      check parse(c).rejects("must specify exactly one of signer or bootstrap_digest")

      # Duplicate group name refused
      c.host_groups = Opt.some(@[grp("ui", @[mDig]), grp("ui", @[mSig])])
      check parse(c).rejects("names \"ui\" twice")

      # Cross-group duplicate identity refused
      c.host_groups = Opt.some(@[grp("g1", @[mDig]), grp("g2", @[mDig])])
      check parse(c).rejects("both admit module")

      # Unknown program refused
      c.host_groups = Opt.some(@[grp("ui", @[mDig], prog = Opt.some("no_such_prog"))])
      check parse(c).rejects("is not defined in runtime.host_programs")

      # Forbidden modules: Loader, CA, orchestration, package_manager
      for badMod in [LoaderModuleName, AuthorityModule, c.modules[0].module]:
        c.host_groups = Opt.some(
          @[
            grp(
              "ui",
              @[LcnAppHostGroupMember(module: badMod, bootstrap_digest: Opt.some(dig))],
            )
          ]
        )
        check parse(c).isErr

      # Missing module_host refused
      var cNoMh = c
      cNoMh.runtime.module_host = Opt.none(string)
      cNoMh.runtime.host_programs = Opt.none(seq[LcnAppHostProgram])
      cNoMh.host_groups = Opt.some(@[grp("ui", @[mDig])])
      check parse(cNoMh).rejects("host_groups needs module_host")

  test "[PKG-0003] [PKG-0007] [PKG-0008] [IMPL-DECISION G490] package_manager marks a listed hosted_dynamic logos_package_manager instance; a mark naming no instance, another module, a direct instance, the orchestration or the authority instance is refused":
    when DirectStaticOnly:
      skipWithout "a build that realizes strategies other than direct_static, which a direct-static build refuses (G900)"
    else:
      # Tier 5 step 5-6a-1 (Q1 (a)). Refused at `logos_runtime_create`, whose decode this is.
      when defined(posix):
        let dir = work / "module-host-pm"
        createDir(dir)
        let program = dir / "logos-module-host"
        writeFile(program, "#!/bin/sh\nexit 2\n")
        check chmod(cstring(program), Mode(0o755)) == 0
        let artifact =
          LcnAppArtifact(id: "pm", local_path: dir / "libpm.so", hash: newSeq[byte](32))
        proc hostedEntry(instance, module: string): LcnAppModule =
          LcnAppModule(
            instance: instance,
            module: module,
            implementation: LcnAppImplementation(
              kind: LcnAppImplementationKind.Process_hosted_dynamic,
              arm_Process_hosted_dynamic:
                LcnAppImplementationARProcessHostedDynamicMap(artifact: artifact),
            ),
          )

        var c = caConfig()
        c.runtime.module_host = Opt.some(program)
        c.modules.add(hostedEntry("pm", PackageManagerModule))
        c.modules.add(hostedEntry("probe-1", "probe_module"))
        c.modules.add(
          LcnAppModule(
            instance: "pm-direct",
            module: PackageManagerModule,
            implementation: LcnAppImplementation(
              kind: LcnAppImplementationKind.Direct_dynamic,
              arm_Direct_dynamic:
                LcnAppImplementationARDirectDynamicMap(artifact: artifact),
            ),
          )
        )
        # Unmarked, the configuration is accepted: its host refuses the reserved name at
        # the start, and the Runtime the surface (test_pm_module).
        check c.decoded.isOk
        check c.decoded.get.packageManager.isNone
        c.package_manager = Opt.some("pm")
        let marked = c.decoded
        check marked.isOk
        if marked.isOk:
          check marked.get.packageManager == Opt.some("pm")
        c.package_manager = Opt.some("nowhere")
        check c.decoded.rejects("package_manager names no instance in modules")
        c.package_manager = Opt.some("probe-1")
        check c.decoded.rejects("package_manager's module is not logos_package_manager")
        c.package_manager = Opt.some("pm-direct")
        check c.decoded.rejects(
          "package_manager must be a hosted_dynamic instance with placement process"
        )
        # The orchestration and authority instances are other modules; one that were the
        # Package Manager's would be refused for its reserved name first.
        c.package_manager = Opt.some("orch")
        check c.decoded.rejects("package_manager's module is not logos_package_manager")
        c.package_manager = Opt.some("ca")
        check c.decoded.rejects("package_manager's module is not logos_package_manager")
        c.package_manager = Opt.some("pm")
        c.orchestration = "pm"
        check c.decoded.rejects("reserved logos_ prefix")

  test "[IMPL-DECISION G505] artifact_adoption lists dynamic instances: refused when empty, on a duplicate, and on an unknown, static, orchestration or authority instance":
    when DirectStaticOnly:
      skipWithout "a build that realizes strategies other than direct_static, which a direct-static build refuses (G900)"
    else:
      # Tier 5 step 5-6 G160. Refused at `logos_runtime_create`, whose decode this is.
      when defined(posix):
        let dir = work / "module-host-adoption"
        createDir(dir)
        let program = dir / "logos-module-host"
        writeFile(program, "#!/bin/sh\nexit 2\n")
        check chmod(cstring(program), Mode(0o755)) == 0
        let artifact = LcnAppArtifact(
          id: "probe", local_path: dir / "libprobe.so", hash: newSeq[byte](32)
        )
        var c = caConfig()
        c.runtime.module_host = Opt.some(program)
        c.modules.add(
          LcnAppModule(
            instance: "probe-1",
            module: "probe_module",
            implementation: LcnAppImplementation(
              kind: LcnAppImplementationKind.Process_hosted_dynamic,
              arm_Process_hosted_dynamic:
                LcnAppImplementationARProcessHostedDynamicMap(artifact: artifact),
            ),
          )
        )
        c.modules.add(
          LcnAppModule(
            instance: "probe-2",
            module: "probe_module",
            implementation: LcnAppImplementation(
              kind: LcnAppImplementationKind.Direct_dynamic,
              arm_Direct_dynamic:
                LcnAppImplementationARDirectDynamicMap(artifact: artifact),
            ),
          )
        )
        check c.decoded.isOk
        check c.decoded.get.artifactAdoption.len == 0
        c.artifact_adoption = Opt.some(@["probe-1", "probe-2"])
        let listed = c.decoded
        check listed.isOk
        if listed.isOk:
          check listed.get.artifactAdoption == @["probe-1", "probe-2"]
        c.artifact_adoption = Opt.some(newSeq[string]())
        check c.decoded.rejects("artifact_adoption is present but empty")
        c.artifact_adoption = Opt.some(@["probe-1", "probe-1"])
        check c.decoded.rejects("artifact_adoption names probe-1 twice")
        c.artifact_adoption = Opt.some(@["nowhere"])
        check c.decoded.rejects(
          "artifact_adoption names nowhere, which is not in modules"
        )
        c.artifact_adoption = Opt.some(@["orch"])
        check c.decoded.rejects("artifact_adoption names the orchestration instance")
        c.artifact_adoption = Opt.some(@["ca"])
        check c.decoded.rejects("artifact_adoption names the authority instance")
        c.artifact_adoption = Opt.some(@["meter-1"])
        check c.decoded.rejects(
          "artifact_adoption names meter-1, which is not a dynamic instance"
        )

  test "[IMPL-DECISION G561] stop_deadlines: the instance's entry, else its module's, else stop_deadline_ms; refused when empty, ambiguous, repeated, unlisted, the Loader's, or out of range":
    proc entry(
        ms: uint32, module = Opt.none(string), instance = Opt.none(string)
    ): LcnAppStopDeadline =
      LcnAppStopDeadline(deadline_ms: ms, module: module, instance: instance)

    var c = baseConfig()
    c.runtime.stop_deadline_ms = Opt.some(4000'u32)
    c.modules.add(staticModule("meter-2", "meter_module", "meter"))
    check c.decoded.isOk
    if c.decoded.isOk:
      check c.decoded.get.stopDeadlines.byInstance.len == 0
      check c.decoded.get.stopDeadlines.byModule.len == 0
    c.stop_deadlines = Opt.some(
      @[
        entry(15000, module = Opt.some("meter_module")),
        entry(300, instance = Opt.some("meter-2")),
      ]
    )
    let listed = c.decoded
    check listed.isOk
    if listed.isOk:
      var e = EngineConfig(
        stopDeadline: listed.get.stopDeadline, stopDeadlines: listed.get.stopDeadlines
      )
      check e.stopDeadlineFor("meter-2", "meter_module") ==
        initDuration(milliseconds = 300)
      check e.stopDeadlineFor("meter-1", "meter_module") ==
        initDuration(milliseconds = 15000)
      check e.stopDeadlineFor("meter-9", "meter_module") ==
        initDuration(milliseconds = 15000) # created later: its module's entry
      check e.stopDeadlineFor("orch", "test_orchestrator") ==
        initDuration(milliseconds = 4000)
    c.stop_deadlines = Opt.some(newSeq[LcnAppStopDeadline]())
    check c.decoded.rejects("stop_deadlines is present but empty")
    c.stop_deadlines = Opt.some(@[entry(10)])
    check c.decoded.rejects(
      "a stop_deadlines entry names exactly one of module and instance"
    )
    c.stop_deadlines = Opt.some(
      @[entry(10, module = Opt.some("meter_module"), instance = Opt.some("meter-1"))]
    )
    check c.decoded.rejects(
      "a stop_deadlines entry names exactly one of module and instance"
    )
    c.stop_deadlines = Opt.some(
      @[
        entry(10, module = Opt.some("meter_module")),
        entry(20, module = Opt.some("meter_module")),
      ]
    )
    check c.decoded.rejects("stop_deadlines names module meter_module twice")
    c.stop_deadlines = Opt.some(
      @[
        entry(10, instance = Opt.some("meter-1")),
        entry(20, instance = Opt.some("meter-1")),
      ]
    )
    check c.decoded.rejects("stop_deadlines names instance meter-1 twice")
    c.stop_deadlines = Opt.some(@[entry(10, instance = Opt.some("nowhere"))])
    check c.decoded.rejects(
      "stop_deadlines names instance nowhere, which is not in modules"
    )
    c.stop_deadlines = Opt.some(@[entry(10, module = Opt.some("logos_module_loader"))])
    check c.decoded.rejects("stop_deadlines names the reserved Module Loader")
    c.stop_deadlines =
      Opt.some(@[entry(10, instance = Opt.some("logos_module_loader"))])
    check c.decoded.rejects("stop_deadlines names the reserved Module Loader")
    c.stop_deadlines = Opt.some(@[entry(0, module = Opt.some("meter_module"))])
    check c.decoded.rejects(
      "stop_deadlines module meter_module deadline_ms must be 1 to 3600000 milliseconds"
    )
    c.stop_deadlines = Opt.some(@[entry(3_600_001, instance = Opt.some("meter-1"))])
    check c.decoded.rejects(
      "stop_deadlines instance meter-1 deadline_ms must be 1 to 3600000 milliseconds"
    )

  test "[RUN-0284] a hosted_dynamic implementation is an artifact in a placement, never a static binding":
    var c = baseConfig()
    c.runtime.module_host = Opt.some(work / "module-host" / "logos-module-host")
    let artifact = LcnAppArtifact(
      id: "probe", local_path: work / "libprobe.so", hash: newSeq[byte](32)
    )
    c.modules.add(
      LcnAppModule(
        instance: "probe-1",
        module: "probe_module",
        implementation: LcnAppImplementation(
          kind: LcnAppImplementationKind.Process_hosted_dynamic,
          arm_Process_hosted_dynamic:
            LcnAppImplementationARProcessHostedDynamicMap(artifact: artifact),
        ),
      )
    )
    var cv = toCbor(c)
    for e in cv.entries.mitems:
      if e[0].text == "modules":
        for m in e[1].items.mitems:
          for f in m.entries.mitems:
            if f[0].text == "implementation" and
                f[1].entries.anyIt(it[0].text == "placement"):
              f[1] = f[1].withEntry("binding", cbor("probe"))
    check parseValue(cv).rejects("lcn.app_config")
    # With a placement not accepted by lcn.app_config (`container`), or without placement.
    for placement in ["container"]:
      var pv = toCbor(c)
      for e in pv.entries.mitems:
        if e[0].text == "modules":
          for m in e[1].items.mitems:
            for f in m.entries.mitems:
              if f[0].text == "implementation":
                for g in f[1].entries.mitems:
                  if g[0].text == "placement":
                    g[1] = cbor(placement)
      check parseValue(pv).rejects("lcn.app_config")

  test "[RUN-0740] docs/HOST-CONFIG.md names the identifier and carries the schema verbatim":
    let root = repoRoot(1)
    let doc = readFile(root / "docs" / "HOST-CONFIG.md")
    check ("# Host configuration: `" & AppConfigFormat & "`") in doc
    check (
      "```cddl\n" &
      readFile(root / "src" / "logos_core" / "runtime" / "host_config.cddl") & "```"
    ) in doc

# The test orchestrator --------------------------------------------------------------
#
# A consumer-only module for the orchestration role. Module code runs on the
# engine's workers, so its state is in atomics.

type OrchMode = enum
  omPlain ## LOGOS_OK at once
  omShutdown ## `shutdown_runtime` from its own initialization
  omStartBroken ## `start_module` on `broken-1` from its own initialization
  omWaitProbe ## `logos_runtime_wait_for_shutdown` from its own initialization
  omAutostart ## after initialization, its own thread starts the deployment

const Targets = [
  ("test_orchestrator", "orch"),
  ("meter_module", "meter-1"),
  ("sensor_module", "sensor-1"),
]

const AlreadyRequested = 1000 ## an orchestrator result: intent was not uninitialized

var
  orchMode: Atomic[int]
  orchFail: Atomic[bool] ## MODULE_ERROR at the end of initialization
  orchGate, orchDestroyGate: Atomic[bool] ## true while closed
  orchNames, orchInits, orchDestroys: Atomic[int]
  orchRc: Atomic[pointer] ## the latest initialization's Runtime Control binding
  orchHandle: Atomic[pointer] ## the host handle, for omWaitProbe
  orchInitCode: Atomic[int] ## what its own call from initialization returned
  orchResults: array[Targets.len + 1, Atomic[int]]
    ## per target, the start's code or AlreadyRequested; then a stale start
  orchThreadLive, orchThreadDone: Atomic[bool]
  orchCalls: Atomic[int]
    ## calls through its binding not yet past `release_response`: a module
    ## releases every response before its `_MODULE_destroy` returns (INTERFACE
    ## l.1592, l.3862), so the destroy waits for these, the test's own included
  orchThread: Thread[ptr LogosRuntimeControlBinding]

proc copyBytes(p: ptr UncheckedArray[uint8], n: csize_t): seq[byte] =
  result = newSeq[byte](int(n))
  for i in 0 ..< int(n):
    result[i] = p[i]

proc ec(r: LogosResult): ErrorCode =
  errorCode(int64(r.code)).get

proc text(r: LogosResult): string =
  if r.message.isNil:
    ""
  else:
    $r.message

proc rcCall(
    rc: ptr LogosRuntimeControlBinding, name: string, params: openArray[byte]
): (ErrorCode, seq[byte]) {.gcsafe.} =
  discard orchCalls.fetchAdd(1)
  defer:
    discard orchCalls.fetchSub(1)
  var buf: ptr UncheckedArray[uint8]
  var len: csize_t
  let r = rc.vtable.call(
    rc,
    cstring(name),
    cast[ptr UncheckedArray[uint8]](unsafeAddr params[0]),
    csize_t(params.len),
    addr buf,
    addr len,
  )
  result[0] = r.ec
  if buf != nil:
    result[1] = copyBytes(buf, len)
    rc.vtable.releaseResponse(rc, buf, len)

const StaleAnswer = -4
  ## [re-pin P4a] a start answered with the typed `stale-revision`: a
  ## successful call whose response holds the error arm

proc startModule(
    rc: ptr LogosRuntimeControlBinding, module, instance: string, expected: Opt[uint64]
): int {.gcsafe.} =
  ## The start's code, or `StaleAnswer`.
  let (code, response) = rcCall(
    rc,
    "start_module",
    encode(
      LogosNSRuntimeControlStartModuleRequest(
        module: module,
        instance: Opt.some(instance),
        expected_execution_revision: expected,
      )
    ).tryGet,
  )
  if code == ecOk and
      LogosNSRuntimeControlStartModuleResponse.decode(response).tryGet.refusal.isSome:
    return StaleAnswer
  ord(code)

proc readiness(
    rc: ptr LogosRuntimeControlBinding, module, instance: string
): Result[LogosNSRuntimeControlGetReadinessResponse, ErrorCode] {.gcsafe.} =
  let (c, response) = rcCall(
    rc,
    "get_readiness",
    encode(
      LogosNSRuntimeControlGetReadinessRequest(
        module: module, instance: Opt.some(instance)
      )
    ).tryGet,
  )
  if c != ecOk:
    return err(c)
  ok(LogosNSRuntimeControlGetReadinessResponse.decode(response).tryGet)

proc orchestrate(rc: ptr LogosRuntimeControlBinding) {.thread.} =
  ## [SPEC RUNTIME l.185; RUN-0025] The orchestrator's own logic: a
  ## conditional start of every target that was never started.
  var meterRevision = 0'u64
  for i, (module, instance) in Targets:
    let g = rc.readiness(module, instance)
    if g.isErr:
      orchResults[i].store(ord(g.error))
      continue
    let x = g.get.execution.get
    if instance == "meter-1":
      meterRevision = x.revision
    if x.intent.kind != LogosNSRuntimeControlExecutionStateIntentChoiceKind.Uninitialized:
      orchResults[i].store(AlreadyRequested)
      continue
    orchResults[i].store(rc.startModule(module, instance, Opt.some(x.revision)))
  # The revision read before the start is stale now.
  orchResults[Targets.len].store(
    rc.startModule("meter_module", "meter-1", Opt.some(meterRevision))
  )
  orchThreadDone.store(true)

proc orchName(): cstring {.cdecl.} =
  orchNames.atomicInc
  "test_orchestrator"

proc orchInit(
    input: ptr LogosModuleInitInput, outContext: ptr ptr LogosModuleContext
): LogosResult {.cdecl.} =
  orchInits.atomicInc
  orchRc.store(input.runtimeControl)
  while orchGate.load:
    sleep(1)
  {.cast(gcsafe).}:
    case OrchMode(orchMode.load)
    of omPlain:
      discard
    of omShutdown:
      orchInitCode.store(
        ord(rcCall(input.runtimeControl, "shutdown_runtime", [0xA0'u8])[0])
      )
    of omStartBroken:
      orchInitCode.store(
        input.runtimeControl.startModule("meter_module", "broken-1", Opt.none(uint64))
      )
    of omWaitProbe:
      orchInitCode.store(
        ord(runtimeWaitForShutdown(cast[ptr LogosRuntimeHandle](orchHandle.load)).ec)
      )
    of omAutostart:
      orchThreadLive.store(true)
      createThread(orchThread, orchestrate, input.runtimeControl)
  if orchFail.load:
    result.code = CErrorCode(ord(ecModule))
    result.message = "cannot orchestrate"
    return
  outContext[] = cast[ptr LogosModuleContext](allocShared0(16))

proc orchDestroy(module: ptr LogosModuleContext) {.cdecl.} =
  while orchDestroyGate.load:
    sleep(1)
  if orchThreadLive.load:
    joinThread(orchThread) # its calls end before the binding does
    orchThreadLive.store(false)
  while orchCalls.load > 0:
    sleep(1)
  deallocShared(module)
  orchDestroys.atomicInc

proc orchTable(): seq[(string, pointer)] =
  @[
    ("logos_test_orchestrator_MODULE_name", cast[pointer](orchName)),
    ("logos_test_orchestrator_MODULE_init", cast[pointer](orchInit)),
    ("logos_test_orchestrator_MODULE_destroy", cast[pointer](orchDestroy)),
  ]

proc resetOrchestrator() =
  orchMode.store(ord(omPlain))
  orchFail.store(false)
  orchGate.store(false)
  orchDestroyGate.store(false)
  orchNames.store(0)
  orchInits.store(0)
  orchDestroys.store(0)
  orchRc.store(nil)
  orchHandle.store(nil)
  orchInitCode.store(-1)
  for r in orchResults.mitems:
    r.store(-1)
  orchThreadDone.store(false)

# Host calls ---------------------------------------------------------------------------

let sensorLib =
  when deviceTarget:
    "" # the one case of direct_dynamic is skipped on a phone
  else:
    buildKitLibrary("sensor_impl.nim", "hostsensor")

proc digestOfFile(path: string): seq[byte] =
  var h: Blake3Hasher
  h.init()
  let bytes = readFile(path)
  h.update(bytes.toOpenArrayByte(0, bytes.high))
  @(h.finish())

var handles = 0

proc deployment(extra: seq[LcnAppModule] = @[]): LcnAppConfig =
  ## The orchestrator and the meter, each in its own work directory.
  inc handles
  result = baseConfig()
  result.runtime.work_dir = work / ("h" & $handles)
  result.runtime.state_root = Opt.some(work / ("h" & $handles) / "state")
  result.modules.add(extra)

proc broken(): LcnAppModule =
  ## A meter whose expected primary contract it does not have.
  result = staticModule("broken-1", "meter_module", "meter")
  result.primary_contract = Opt.some(root(0))

proc sensor(): LcnAppModule =
  LcnAppModule(
    instance: "sensor-1",
    module: "sensor_module",
    implementation: LcnAppImplementation(
      kind: LcnAppImplementationKind.Direct_dynamic,
      arm_Direct_dynamic: LcnAppImplementationARDirectDynamicMap(
        artifact: LcnAppArtifact(
          id: "sensor", local_path: sensorLib, hash: digestOfFile(sensorLib)
        )
      ),
    ),
  )

proc runtimeConfig(
    bytes: openArray[byte], format: cstring = AppConfigFormat
): LogosRuntimeConfig =
  LogosRuntimeConfig(
    abiVersion: RuntimeHostAbiVersion,
    structSize: csize_t(sizeof(LogosRuntimeConfig)),
    configurationFormat: format,
    configuration:
      if bytes.len > 0:
        cast[ptr UncheckedArray[uint8]](unsafeAddr bytes[0])
      else:
        nil,
    configurationLen: csize_t(bytes.len),
  )

proc create(c: LcnAppConfig): ptr LogosRuntimeHandle =
  let bytes = c.encode.get
  var cfg = runtimeConfig(bytes)
  check runtimeCreate(addr cfg, addr result).ec == ecOk

proc nativeBinding(
    id: cstring, symbols: var seq[LogosRuntimeNativeSymbol]
): LogosRuntimeNativeBinding =
  LogosRuntimeNativeBinding(
    abiVersion: RuntimeHostAbiVersion,
    structSize: csize_t(sizeof(LogosRuntimeNativeBinding)),
    binding: id,
    symbols:
      if symbols.len > 0:
        cast[ptr UncheckedArray[LogosRuntimeNativeSymbol]](addr symbols[0])
      else:
        nil,
    symbolCount: csize_t(symbols.len),
  )

proc register(
    rt: ptr LogosRuntimeHandle, id: string, table: openArray[(string, pointer)]
): LogosResult =
  var names: seq[string]
  for (n, _) in table:
    names.add(n)
  var symbols = newSeq[LogosRuntimeNativeSymbol](table.len)
  for i in 0 ..< table.len:
    symbols[i] = LogosRuntimeNativeSymbol(
      name: cstring(names[i]), address: cast[LogosRuntimeSymbolAddress](table[i][1])
    )
  var b = nativeBinding(cstring(id), symbols)
  runtimeRegisterBinding(rt, addr b)

proc registered(c: LcnAppConfig): ptr LogosRuntimeHandle =
  ## A handle for `c` with the orchestrator and meter bindings registered.
  result = create(c)
  check result.register("orchestrator", orchTable()).ec == ecOk
  check result.register("meter", meterModuleStaticSymbols()).ec == ecOk

proc waitUntil(cond: proc(): bool {.closure.}, seconds = 20): bool =
  let until = getMonoTime() + initDuration(seconds = seconds)
  while getMonoTime() < until:
    if cond():
      return true
    sleep(2)
  cond()

proc finish(rt: ptr LogosRuntimeHandle) =
  ## Request, wait and destroy, each OK.
  orchGate.store(false)
  orchDestroyGate.store(false)
  check runtimeRequestShutdown(rt).ec == ecOk
  check runtimeWaitForShutdown(rt).ec == ecOk
  check runtimeDestroy(rt).ec == ecOk

proc state(rt: ptr LogosRuntimeHandle, instance: string): ModuleState =
  engineOf(rt).view(instance).tryGet.state

when not DirectStaticOnly and defined(posix):
  # [G1200] A Runtime made from an `lcn.app_config` with `remote_program`, as
  # logosd makes one: its own TLS identity signs through the remote hooks, and
  # its trust snapshot enrolls one peer, which a case listens for or not.
  type RemoteParties = object
    self: Party ## the Runtime's identity
    peer: Party ## the one enrolled peer

  proc newRemoteParties(): RemoteParties =
    ## A case's own, freed by it once its Runtime is finished: their keys are
    ## BoringSSL's, which LeakSanitizer reports when nothing frees them.
    RemoteParties(self: newParty(IdA), peer: newParty(IdB))

  proc free(p: RemoteParties) =
    p.self.free()
    p.peer.free()

  proc remoteSign(
      data: pointer, process: uint64, role: TlsRole, alg: uint16, input: seq[byte]
  ): SignResult {.nimcall, gcsafe, raises: [].} =
    ## Signs with the key `data` is, as logosd's key holder would.
    if checkSignInput(role, alg, input).isErr:
      return refused()
    let key {.cursor.} = cast[MlDsa65Key](data)
    let sig = signMlDsa65(key, input)
    if sig.isErr:
      unavailable()
    else:
      signed(sig.get)

  proc remoteDeployment(
      parties: RemoteParties,
      program: string,
      handshakeMs = Opt.none(uint32),
      openMs = Opt.none(uint32),
      startMs = Opt.none(uint32),
  ): LcnAppConfig =
    ## `deployment()` with `remote_program` and the given `remote` timeouts.
    result = deployment()
    # [G58 amended 2026-11-21] With `remote`, the start makes the endpoint
    # directory and checks that it leaves `sun_path` room for an endpoint.
    # Under `work`, in a Darwin build sandbox (`/nix/var/nix/builds/nix-<n>/…`,
    # macOS's 104 bytes), it does not: the work directory is a short one, its
    # own per case, so a failed case's kept base outlives the next case.
    let short = makeShortBase(
      "lcrem" & $handles,
      deepest = "/w/endpoints/12345678/logos_meter_module.sock",
      perCase = true,
    )
    result.runtime.work_dir = short / "w"
    result.runtime.state_root = Opt.some(short / "w" / "state")
    # a configured identity needs a store, apart from the work directory
    result.runtime.store_dir = Opt.some(work / ("h" & $handles & "-store"))
    result.runtime.runtime_instance_id = Opt.some(parties.self.id)
    result.runtime.remote_program = Opt.some(program)
    result.remote = Opt.some(
      LcnAppRemote(
        snapshot: Opt.some(snapshotMessage(enrolled([parties.peer])).encode.get),
        handshake_timeout_ms: handshakeMs,
        open_timeout_ms: openMs,
        process_start_timeout_ms: startMs,
      )
    )

  proc remoteRegistered(
      parties: RemoteParties, c: LcnAppConfig
  ): ptr LogosRuntimeHandle =
    ## `c` registered and given the remote hooks.
    result = registered(c)
    check runtimeSetRemoteHooks(
      result,
      RemoteHooks(
        certificate: parties.self.cert,
        sign: remoteSign,
        signData: cast[pointer](parties.self.key),
      ),
    ).ec == ecOk

  proc remoteStarted(parties: RemoteParties, c: LcnAppConfig): ptr LogosRuntimeHandle =
    ## `remoteRegistered`, and started.
    result = parties.remoteRegistered(c)
    let r = runtimeStart(result)
    checkpoint "runtimeStart: " & r.text # a refusal says why
    check r.ec == ecOk

  proc silentPort(): tuple[fd: SocketHandle, port: uint16] =
    ## A loopback TCP listener nobody accepts on: each connection's TCP
    ## handshake completes, and nothing is ever sent on it. Close `fd`.
    let fd = posix.socket(posix.AF_INET, posix.SOCK_STREAM, 0)
    doAssert fd.cint >= 0
    var sa: Sockaddr_in
    sa.sin_family = TSa_Family(posix.AF_INET)
    sa.sin_port = posix.htons(0'u16)
    sa.sin_addr.s_addr = posix.htonl(0x7f000001'u32)
    doAssert posix.bindSocket(fd, cast[ptr SockAddr](addr sa), SockLen(sizeof(sa))) == 0
    doAssert posix.listen(fd, 16) == 0
    var ln = SockLen(sizeof(sa))
    doAssert posix.getsockname(fd, cast[ptr SockAddr](addr sa), addr ln) == 0
    (fd, posix.ntohs(sa.sin_port))

  proc listeningDeployment(
      parties: RemoteParties
  ): tuple[cfg: LcnAppConfig, port: uint16] =
    ## `remoteDeployment` with one enabled listener, for Runtime Control too.
    let free = silentPort() # nobody else has it now
    discard posix.close(free.fd)
    result = (parties.remoteDeployment(remoteProgram()), free.port)
    result.cfg.remote.get.listeners = Opt.some(
      @[
        LcnRcRemoteListenerRecord(
          address: LcnRtRemoteListenerAddress(
            kind: LcnRtRemoteListenerAddressKind.lcn_Rt_tls_tcp_runtime_address,
            arm_lcn_Rt_tls_tcp_runtime_address: LcnRtTlsTcpRuntimeAddress(
              host: "127.0.0.1", port: free.port, profile: RemoteTlsTcp
            ),
          ),
          enabled: true,
          runtime_control_enabled: true,
        )
      ]
    )

  proc connectPeer(
      parties: RemoteParties, port: uint16
  ): tuple[code: ErrorCode, msg: string, ms: int64] =
    ## `connect_remote` from the orchestrator to `parties.peer` at `port`, timed.
    let rc = cast[ptr LogosRuntimeControlBinding](orchRc.load)
    doAssert rc != nil and rc.vtable != nil and rc.vtable.connectRemote != nil
    let docs = rcDocuments()
    var root = ContractRoot(
      acceptContractSet(docs[0], docs[1], docs[2], AcceptOptions(system: true)).tryGet.primary.root
    )
    let ep = ca_types.encode(
      ca_types.LogosNSCapabilityAuthorityRemoteBindingInput(
        runtime_instance_id: parties.peer.id,
        address: ca_types.LogosNSRuntimeRemoteListenerAddress(
          kind:
            ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
          arm_logos_NS_runtime_Tls_tcp_runtime_address: ca_types.LogosNSRuntimeTlsTcpRuntimeAddress(
            host: "127.0.0.1", port: port, profile: "logos.remote.tls-tcp"
          ),
        ),
      )
    ).tryGet
    var outB: LogosRuntimeControlBinding
    var validUntil: uint64 = 0
    let t0 = getMonoTime()
    let r = rc.vtable.connectRemote(
      rc,
      cast[ptr UncheckedArray[uint8]](unsafeAddr ep[0]),
      csize_t(ep.len),
      addr root,
      addr outB,
      addr validUntil,
    )
    result.ms = (getMonoTime() - t0).inMilliseconds
    result.code = ErrorCode(r.code)
    result.msg = (if r.message == nil: "" else: $r.message)
    if outB.vtable != nil:
      outB.vtable.release(addr outB)

proc failureOf(rt: ptr LogosRuntimeHandle, instance: string): string =
  let v = engineOf(rt).view(instance).tryGet
  if v.failure.isSome: v.failure.get.classification else: ""

var
  startCode, waitCode: Atomic[int] ## the call's code, -1 while it runs
  otherThreadCode: Atomic[int]

proc startOn(rt: ptr LogosRuntimeHandle) {.thread.} =
  startCode.store(ord(runtimeStart(rt).ec))

proc waitOn(rt: ptr LogosRuntimeHandle) {.thread.} =
  waitCode.store(ord(runtimeWaitForShutdown(rt).ec))

proc failOn(rt: ptr LogosRuntimeHandle) {.thread.} =
  otherThreadCode.store(ord(runtimeStart(nil).ec))

# Structures and results ---------------------------------------------------------------

suite "run.host-api: structures and results (RUNTIME §13.1, §13.2, §13.4)":
  setup:
    resetOrchestrator()

  test "[RUN-0719] [RUN-0720] [RUN-0721] the version and size come first; past version 1's fields nothing is read":
    let bytes = deployment().encode.get
    var rt = cast[ptr LogosRuntimeHandle](1)
    var cfg = runtimeConfig(bytes, nil) # a null format is not reached
    cfg.abiVersion = 2
    check runtimeCreate(addr cfg, addr rt).ec == ecVersionMismatch
    check rt == nil
    cfg = runtimeConfig(bytes, nil)
    cfg.structSize = csize_t(RuntimeConfigV1Extent - 1)
    check runtimeCreate(addr cfg, addr rt).ec == ecVersionMismatch
    cfg.structSize = 0
    check runtimeCreate(addr cfg, addr rt).ec == ecVersionMismatch
    # A later version's larger structure, its tail filled with garbage.
    var larger = newSeq[byte](sizeof(LogosRuntimeConfig) + 64)
    for b in larger.mitems:
      b = 0xFF
    cfg = runtimeConfig(bytes)
    cfg.structSize = csize_t(larger.len)
    copyMem(addr larger[0], addr cfg, sizeof(cfg))
    check runtimeCreate(cast[ptr LogosRuntimeConfig](addr larger[0]), addr rt).ec == ecOk
    check rt != nil
    check runtimeDestroy(rt).ec == ecOk
    # The binding structure has the same two checks.
    rt = create(deployment())
    var symbols = @[
      LogosRuntimeNativeSymbol(
        name: "logos_test_orchestrator_MODULE_name",
        address: cast[LogosRuntimeSymbolAddress](orchName),
      )
    ]
    var b = nativeBinding(nil, symbols) # a null identifier is not reached
    b.abiVersion = 0
    check runtimeRegisterBinding(rt, addr b).ec == ecVersionMismatch
    b = nativeBinding(nil, symbols)
    b.structSize = csize_t(NativeBindingV1Extent - 1)
    check runtimeRegisterBinding(rt, addr b).ec == ecVersionMismatch
    check runtimeDestroy(rt).ec == ecOk

  test "[RUN-0753] [RUN-0755] null arguments are INVALID_PARAMS, and the output handle is cleared first":
    var rt = cast[ptr LogosRuntimeHandle](1)
    check runtimeCreate(nil, addr rt).ec == ecInvalidParams
    check rt == nil
    let bytes = deployment().encode.get
    var cfg = runtimeConfig(bytes)
    check runtimeCreate(addr cfg, nil).ec == ecInvalidParams
    check runtimeRegisterBinding(nil, nil).ec == ecInvalidParams
    check runtimeStart(nil).ec == ecInvalidParams
    check runtimeRequestShutdown(nil).ec == ecInvalidParams
    check runtimeWaitForShutdown(nil).ec == ecInvalidParams
    check runtimeDestroy(nil).ec == ecInvalidParams
    rt = create(deployment())
    check runtimeRegisterBinding(rt, nil).ec == ecInvalidParams
    check runtimeDestroy(rt).ec == ecOk

  test "[RUN-0741] [RUN-0742] the format and the bytes: every failure is INVALID_PARAMS and creates nothing":
    let bytes = deployment().encode.get
    var rt = cast[ptr LogosRuntimeHandle](1)
    for f in [cstring(nil), cstring(""), cstring("logos-core-nim.app-config.v2")]:
      var cfg = runtimeConfig(bytes, f)
      check runtimeCreate(addr cfg, addr rt).ec == ecInvalidParams
      check rt == nil
    var cfg = runtimeConfig(bytes)
    cfg.configuration = nil
    check runtimeCreate(addr cfg, addr rt).ec == ecInvalidParams
    check rt == nil
    # No bytes at all, malformed and non-deterministic CBOR carry their detail.
    cfg.configurationLen = 0
    var r = runtimeCreate(addr cfg, addr rt)
    check r.ec == ecInvalidParams
    check copyBytes(r.detail, r.detailLen) == invalidParamsDetail(iprMalformedCbor)
    let nd = @[0x18'u8, 0x05]
    cfg = runtimeConfig(nd)
    r = runtimeCreate(addr cfg, addr rt)
    check r.ec == ecInvalidParams
    check copyBytes(r.detail, r.detailLen) ==
      invalidParamsDetail(iprNonDeterministicCbor)
    # A semantic failure has a message and no detail.
    var c = deployment()
    c.orchestration = "nobody"
    let sem = c.encode.get
    cfg = runtimeConfig(sem)
    r = runtimeCreate(addr cfg, addr rt)
    check r.ec == ecInvalidParams and "orchestration names no instance" in r.text
    check r.detail == nil and r.detailLen == 0
    check rt == nil
    # [IMPL] create opened nothing: no work directory yet.
    c = deployment()
    rt = create(c)
    check not dirExists(c.runtime.work_dir)
    check runtimeDestroy(rt).ec == ecOk

  test "[CAP-0230] [I85] create reads the call-evidence key file: one it cannot use fails INVALID_PARAMS naming call_audit.evidence and creates nothing; no evidence is exported before start":
    createDir(work)
    var seed: Seed
    let (sk, _) = keyPairFromSeeds(seed, seed, seed)
    let path = work / "evidence.key"
    proc put(mode: int) =
      removeFile(path)
      # The byte overload: a seq cast to a string has no terminating NUL, and
      # Windows writes a string with fprintf("%s"), which runs past its end.
      writeFile(path, sk)
      check chmod(cstring(path), Mode(mode)) == 0
      when defined(windows): # [G752] the counterpart of the mode
        var errBuf: array[256, char]
        check winProtectPath(cstring(path), 0, addr errBuf[0], cint(errBuf.len)) == 0
        if (mode and 0o077) != 0:
          check execCmdEx("icacls " & quoteShell(path) & " /grant *S-1-5-32-545:(R)")[1] ==
            0

    var c = deployment()
    c.runtime.store_dir = Opt.some(work / "evidence-store")
    c.call_audit = Opt.some(
      LcnAppCallAudit(
        evidence: Opt.some(LcnAppEvidenceKey(kid: @[1'u8], secret_key_file: path))
      )
    )
    let bytes = c.encode.get
    var rt = cast[ptr LogosRuntimeHandle](1)
    proc refused(fragment: string): bool =
      var cfg = runtimeConfig(bytes)
      let r = runtimeCreate(addr cfg, addr rt)
      checkpoint r.text
      r.ec == ecInvalidParams and "call_audit.evidence" in r.text and fragment in r.text and
        rt == nil

    removeFile(path)
    check refused("cannot be read")
    put(0o644)
    when defined(windows): # [G752]
      check refused("accessible to group or other")
    else:
      check refused("0600")
    put(0o600)
    rt = create(c)
    check rt.auditRecords.len == 0
    check rt.exportCallEvidence(0).isErr
    check runtimeDestroy(rt).ec == ecOk
    removeFile(path)

  test "[RUN-0764] a result's message lives in its thread until that thread's next call; OK has none; 512 bytes at most":
    var rt: ptr LogosRuntimeHandle
    let bad = runtimeCreate(nil, addr rt)
    let p = bad.message
    check $p == "config is null"
    otherThreadCode.store(-1)
    var t: Thread[ptr LogosRuntimeHandle]
    createThread(t, failOn, nil)
    joinThread(t)
    check otherThreadCode.load == ord(ecInvalidParams)
    check bad.message == p and $p == "config is null" # another thread's call
    rt = create(deployment())
    let good = runtimeRequestShutdown(rt)
    check good.ec == ecOk and good.message.isNil and good.detail.isNil
    check good.detailLen == 0
    # A message is cut to 512 bytes before a continuation byte.
    let long = "logos_" & repeat("é", 600) & "_MODULE_init"
    let r = rt.register("x", [(long, nil.pointer)])
    check r.ec == ecNotReady # shutdown was requested: call order first
    check runtimeWaitForShutdown(rt).ec == ecOk
    check runtimeDestroy(rt).ec == ecOk
    rt = create(deployment())
    let cut = rt.register("x", [(long, nil.pointer)])
    check cut.ec == ecInvalidParams
    check cut.text.startsWith("symbol logos_é")
    check cut.text.len <= 512 and cut.text.len > 500
    check validateUtf8(cut.text) == -1
    check runtimeDestroy(rt).ec == ecOk

# Registration -------------------------------------------------------------------------

suite "run.host-api: registration (RUNTIME §13.3)":
  setup:
    resetOrchestrator()

  test "[RUN-0748] [RUN-1084] a table's own properties are checked; nothing invalid is kept":
    let rt = create(deployment())
    var t = orchTable()
    check rt.register("orch-bad", @[t[0], t[0]] & t[1 .. 2]).text.contains(
      "appears twice"
    )
    check rt.register("orch-bad", []).text.contains("the symbol table is empty")
    check rt.register("orch-bad", @[(t[0][0], nil.pointer)] & t[1 .. 2]).text.contains(
      "null address"
    )
    check rt.register("orch-bad", t & @[("not_a_symbol", t[0][1])]).ec == ecInvalidParams
    check rt.register("orch-bad", t & meterModuleStaticSymbols()).text.contains(
      "two modules"
    )
    check rt.register("orch-bad", @[t[0], t[2]]).text.contains("lacks")
    check rt.register("", t).ec == ecInvalidParams
    check rt.register(repeat('b', 129), t).ec == ecInvalidParams
    # Null pointers inside the structure.
    var symbols = @[
      LogosRuntimeNativeSymbol(
        name: nil, address: cast[LogosRuntimeSymbolAddress](orchName)
      )
    ]
    var b = nativeBinding("orch-bad", symbols)
    check runtimeRegisterBinding(rt, addr b).text == "a symbol name is null"
    b = nativeBinding(nil, symbols)
    check runtimeRegisterBinding(rt, addr b).ec == ecInvalidParams
    b = nativeBinding("orch-bad", symbols)
    b.symbols = nil
    check runtimeRegisterBinding(rt, addr b).ec == ecInvalidParams
    # [RUN-0756] None of these was kept: the identifier is still free.
    check rt.register("orch-bad", t).ec == ecOk
    check rt.register("orch-bad", t).text.contains("already registered")
    check runtimeDestroy(rt).ec == ecOk

  test "[LDR-0006] [IMPL-DECISION G246] the Module Loader's binding id cannot be registered":
    let rt = create(deployment())
    let r = rt.register(LoaderBindingId, orchTable())
    check r.ec == ecInvalidParams and "reserved for the Module Loader" in r.text
    check rt.register("orchestrator", orchTable()).ec == ecOk
    check runtimeDestroy(rt).ec == ecOk

  test "[RUN-1085] [RUN-0747] registering runs no module code and creates no instance":
    var c = deployment()
    let rt = registered(c)
    check rt.register("spare", orchTable()).ec == ecOk # never named by a record
    check orchNames.load == 0 and orchInits.load == 0
    check engineOf(rt) == nil
    check runtimeStart(rt).ec == ecOk
    let ids = engineOf(rt).list().mapIt(it.instance)
    # [I89] The Module Loader, established first, is the only other instance.
    check ids == @[LoaderInstanceId, "orch", "meter-1"]
    rt.finish()

  test "[RUN-0749] the table is copied: the caller's storage may change once the call returns":
    let rt = create(deployment())
    var names = orchTable().mapIt(it[0])
    var symbols = newSeq[LogosRuntimeNativeSymbol]()
    for i, (_, p) in orchTable():
      symbols.add(
        LogosRuntimeNativeSymbol(
          name: cstring(names[i]), address: cast[LogosRuntimeSymbolAddress](p)
        )
      )
    var id = "orchestrator"
    var b = nativeBinding(cstring(id), symbols)
    check runtimeRegisterBinding(rt, addr b).ec == ecOk
    for n in names.mitems:
      for ch in n.mitems:
        ch = 'z'
    for s in symbols.mitems:
      s.address = nil
    id[0] = 'x'
    check rt.register("meter", meterModuleStaticSymbols()).ec == ecOk
    check runtimeStart(rt).ec == ecOk
    check rt.state("orch") == msReady
    rt.finish()

  test "[RUN-0758] registration after start, or after a shutdown request, is NOT_READY":
    var rt = registered(deployment())
    check runtimeStart(rt).ec == ecOk
    check rt.register("late", orchTable()).ec == ecNotReady
    rt.finish()
    rt = create(deployment())
    check runtimeRequestShutdown(rt).ec == ecOk
    check rt.register("late", orchTable()).ec == ecNotReady
    check runtimeWaitForShutdown(rt).ec == ecOk
    check runtimeDestroy(rt).ec == ecOk

  test "[RUN-1086] a table without a call symbol the surface needs registers, and its instance fails binding":
    let rt = create(deployment())
    var t = meterModuleStaticSymbols()
    var dropped = false
    var kept: seq[(string, pointer)]
    for e in t:
      if not dropped and "_CALL_" in e[0]:
        dropped = true
      else:
        kept.add(e)
    check dropped
    check rt.register("orchestrator", orchTable()).ec == ecOk
    check rt.register("meter", kept).ec == ecOk
    check runtimeStart(rt).ec == ecOk
    check engineOf(rt).start("meter-1").tryGet.state == msError
    check rt.failureOf("meter-1") == "loader-abi-invalid" # a typed Loader error (I89)
    rt.finish()

# Startup ------------------------------------------------------------------------------

suite "run.host-api: startup (RUNTIME §13.2, l.1553, l.3838-3940) [G191]":
  setup:
    resetOrchestrator()

  teardown:
    # A case's short work directories: kept if it failed (`shortdir`).
    endCaseBases(testStatusIMPL == TestStatus.FAILED)

  test "[RUN-0309] [RUN-0023] [RUN-0784] [RUN-0724] [RUN-0746] [IMPL-DECISION G191] start realizes the orchestration instance only, with intent requested":
    let rt = registered(deployment())
    check runtimeStart(rt).ec == ecOk
    # [I89] The Module Loader is established and ready before orchestration.
    let loader = engineOf(rt).list()[0]
    check loader.instance == LoaderInstanceId and loader.state == msReady
    check loader.intentOrigin.host and not loader.orchestration
    let all = engineOf(rt).list().withoutLoader
    check all.len == 2
    check all[0].instance == "orch" and all[0].state == msReady and all[0].orchestration
    check all[0].intentOrigin.host
    check all[1].instance == "meter-1" and all[1].state == msUnloaded
    check all[1].execution.intent == inUninitialized and not all[1].orchestration
    # What the orchestrator itself observes (G191 interim).
    let rc = cast[ptr LogosRuntimeControlBinding](orchRc.load)
    let g = rc.readiness("test_orchestrator", "orch").get
    check g.execution.get.intent.kind ==
      LogosNSRuntimeControlExecutionStateIntentChoiceKind.Requested
    check g.execution.get.intent_revision == all[0].execution.intentRevision
    check g.execution.get.intent_revision.isSome
    rt.finish()

  test "[RUN-0725] [RUN-0025] with no further host call, the orchestrator starts the deployment by conditional start":
    when deviceTarget or DirectStaticOnly:
      skipWithout "direct_dynamic, which a direct-static build refuses (G900), and module libraries the host's nim builds"
    else:
      orchMode.store(ord(omAutostart))
      let rt = registered(deployment(@[sensor()]))
      check runtimeStart(rt).ec == ecOk
      check waitUntil(
        proc(): bool =
          orchThreadDone.load
      )
      check orchResults[0].load == AlreadyRequested # itself: not restarted
      check orchResults[1].load == ord(ecOk)
      check orchResults[2].load == ord(ecOk)
      check orchResults[3].load == StaleAnswer # a stale revision
      check rt.state("meter-1") == msReady
      check rt.state("sensor-1") == msReady # direct_dynamic, verified by its digest
      rt.finish()

  test "[RUN-0757] start is attempted once, and never after a shutdown request":
    var rt = registered(deployment())
    check runtimeStart(rt).ec == ecOk
    check runtimeStart(rt).ec == ecNotReady
    rt.finish()
    rt = registered(deployment())
    check runtimeRequestShutdown(rt).ec == ecOk
    check runtimeStart(rt).ec == ecNotReady
    check engineOf(rt) == nil
    check runtimeWaitForShutdown(rt).ec == ecOk
    check runtimeDestroy(rt).ec == ecOk

  test "[RUN-0759] [RUN-1202] a shutdown accepted before ready is CANCELLED, and stays CANCELLED when the init then fails":
    for fail in [false, true]:
      resetOrchestrator()
      orchMode.store(ord(omShutdown))
      orchFail.store(fail)
      let rt = registered(deployment())
      check runtimeStart(rt).ec == ecCancelled
      check waitUntil(
        proc(): bool =
          orchInitCode.load != -1
      )
      check orchInitCode.load == ord(ecOk) # the request was accepted
      check runtimeWaitForShutdown(rt).ec == ecOk
      check runtimeDestroy(rt).ec == ecOk

  test "[IMPL] R1: a shutdown request overlapping start is accepted, and start is CANCELLED":
    orchGate.store(true)
    let rt = registered(deployment())
    startCode.store(-1)
    var t: Thread[ptr LogosRuntimeHandle]
    createThread(t, startOn, rt)
    check waitUntil(
      proc(): bool =
        orchInits.load == 1
    )
    check runtimeRequestShutdown(rt).ec == ecOk
    check waitUntil(
      proc(): bool =
        startCode.load != -1
    )
    check startCode.load == ord(ecCancelled)
    orchGate.store(false)
    joinThread(t)
    check runtimeWaitForShutdown(rt).ec == ecOk
    check runtimeDestroy(rt).ec == ecOk

  test "[RUN-1201] [RUN-0737] [RUN-0765] a failed start: MODULE_ERROR, TIMEOUT for the startup deadline, or NOT_AUTHORISED; nothing stopped, and the handle shuts down":
    orchFail.store(true)
    var rt = registered(deployment())
    var r = runtimeStart(rt)
    check r.ec == ecModule and "initialization-failed" in r.text
    check rt.state("orch") == msError
    check engineOf(rt).start("meter-1").tryGet.state == msReady # still running
    rt.finish()
    resetOrchestrator()
    orchGate.store(true)
    var c = deployment()
    # [I89] The deadline also bounds the Module Loader's own start, which this
    # test is not about: scaled by `Slow`. The gated init passes it whatever
    # its length.
    c.runtime.startup_deadline_ms = Opt.some(uint32(250 * Slow))
    rt = registered(c)
    r = runtimeStart(rt)
    check r.ec == ecTimeout and "startup-timeout" in r.text
    rt.finish()
    resetOrchestrator()
    rt = registered(deployment())
    rt.setPolicyForTests(
      proc(): AuthzPolicy =
        denying(AuthzRule(action: Opt.some(aaExecute), target: "orch", outcome: azDeny))
    )
    check runtimeStart(rt).ec == ecNotAuthorised
    check orchInits.load == 0
    rt.finish()

  test "[RUN-0682] a dependent that fails to start leaves start OK":
    orchMode.store(ord(omStartBroken))
    let rt = registered(deployment(@[broken()]))
    check runtimeStart(rt).ec == ecOk
    check orchInitCode.load != -1
    check rt.state("broken-1") == msError
    check rt.state("orch") == msReady
    rt.finish()

  test "[IMPL-DECISION G243] [IMPL-DECISION S4] [IMPL] R2: a static binding never registered fails start before any module runs":
    let rt = create(deployment())
    check rt.register("orchestrator", orchTable()).ec == ecOk
    let r = runtimeStart(rt)
    check r.ec == ecInvalidParams
    check "meter-1" in r.text and "meter" in r.text
    # [S4 changed] The engine refuses it once the store is open, since only
    # there is a retained instance told apart (RUNTIME l.1321).
    check orchNames.load == 0 and orchInits.load == 0
    # The attempt is spent: registration is closed and destroy needs a shutdown.
    check rt.register("meter", meterModuleStaticSymbols()).ec == ecNotReady
    check runtimeDestroy(rt).ec == ecNotReady
    check runtimeStart(rt).ec == ecNotReady
    check runtimeRequestShutdown(rt).ec == ecOk
    check runtimeWaitForShutdown(rt).ec == ecOk
    check runtimeDestroy(rt).ec == ecOk

  test "[IMPL-DECISION G243] [IMPL-DECISION G55] a declaration naming a static binding never registered fails start too":
    var c = deployment()
    c.declarations = Opt.some(
      @[
        LcnAppDeclaration(
          module: "spare_module",
          implementation: LcnAppImplementation(
            kind: LcnAppImplementationKind.Direct_static,
            arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: "spare"),
          ),
        )
      ]
    )
    let rt = registered(c)
    let r = runtimeStart(rt)
    check r.ec == ecInvalidParams
    check "spare_module" in r.text and "spare" in r.text
    check engineOf(rt) == nil and orchNames.load == 0
    check runtimeRequestShutdown(rt).ec == ecOk
    check runtimeWaitForShutdown(rt).ec == ecOk
    check runtimeDestroy(rt).ec == ecOk

  test "[IMPL] the work directory and state root are made private when missing":
    let c = deployment()
    let rt = registered(c)
    check runtimeStart(rt).ec == ecOk
    check dirExists(c.runtime.work_dir) and dirExists(c.runtime.state_root.get)
    when defined(posix):
      check getFilePermissions(c.runtime.work_dir) ==
        {fpUserRead, fpUserWrite, fpUserExec}
    rt.finish()

  when defined(windows):
    test "[IMPL-DECISION G753] below a directory others may change, a work directory and a state root made at start give nobody else a right; one that exists is taken as it is, and a file in its place fails the start":
      let open = work / "open"
      createDir(open)
      # What `D:\` gives everything made below it.
      check execCmdEx(
        "icacls " & quoteShell(open) & " /grant *S-1-5-32-545:(OI)(CI)(M)"
      )[1] == 0
      var errBuf: array[256, char]
      proc isPrivate(dir: string): bool =
        winCheckPrivateDir(cstring(dir), addr errBuf[0], cint(errBuf.len)) == 0

      var c = deployment()
      c.runtime.work_dir = open / "w"
      c.runtime.state_root = Opt.some(open / "s")
      var rt = registered(c)
      check runtimeStart(rt).ec == ecOk
      check isPrivate(open / "w") and isPrivate(open / "s")
      rt.finish()
      resetOrchestrator()
      c = deployment()
      c.runtime.work_dir = open / "old"
      c.runtime.state_root = Opt.some(open / "olds")
      for dir in ["old", "olds"]:
        createDir(open / dir)
      rt = registered(c)
      check runtimeStart(rt).ec == ecOk
      check not isPrivate(open / "old") and not isPrivate(open / "olds")
      rt.finish()
      resetOrchestrator()
      c = deployment()
      c.runtime.work_dir = open / "file"
      writeFile(open / "file", "")
      rt = registered(c)
      let r = runtimeStart(rt)
      check r.ec == ecModule and "cannot create work_dir" in r.text
      rt.finish()

  test "[I90] [IMPL] with a local-transport rule, the endpoint directory is made private at start; an unsafe one fails start":
    let rule = LcnAppRoutingRule(
      callee: "meter_module",
      mode: LcnAppRoutingRuleModeChoice(
        kind: LcnAppRoutingRuleModeChoiceKind.Local_transport
      ),
    )
    if unixStreamSupported():
      # [G58 amended 2026-11-21] The endpoint base must leave `sun_path` room
      # for an endpoint, so the work directories with a rule are short.
      let short = makeShortBase(
        "lchost", deepest = "/u/open/12345678/logos_meter_module.sock", perCase = true
      )
      var c = deployment()
      c.routing = Opt.some(@[rule])
      c.runtime.work_dir = short / "c"
      let rt = registered(c)
      check runtimeStart(rt).ec == ecOk
      let dir = c.runtime.work_dir / "endpoints"
      check dirExists(dir)
      when defined(posix):
        check getFilePermissions(dir) == {fpUserRead, fpUserWrite, fpUserExec}
      elif defined(windows):
        var info: WinFileInfo
        check winFileInfo(cstring(dir), addr info) == 0
        check info.is_owner_self == 1 and info.dacl_protected_self_only == 1
      rt.finish()
      # Without a rule, no endpoint directory is made.
      let plain = deployment()
      let rt2 = registered(plain)
      check runtimeStart(rt2).ec == ecOk
      check not dirExists(plain.runtime.work_dir / "endpoints")
      rt2.finish()
      # One that others can write to is refused: the start fails, nothing runs.
      var u = deployment()
      u.routing = Opt.some(@[rule])
      u.runtime.work_dir = short / "u"
      let open = u.runtime.work_dir / "open"
      createDir(open)
      when defined(posix):
        check chmod(cstring(open), Mode(0o777)) == 0
      elif defined(windows):
        let (_, rc) =
          execCmdEx("icacls " & quoteShell(open) & " /grant *S-1-1-0:(OI)(CI)F")
        check rc == 0
      u.runtime.endpoint_dir = Opt.some(open)
      let rt3 = registered(u)
      let r = runtimeStart(rt3)
      checkpoint r.text
      check r.ec == ecModule and "the endpoint directory" in r.text
      check "writable by others" in r.text
      rt3.finish()
    else:
      # [G904] No profile here (iOS, or a Windows build G333 does not list):
      # create refuses the rule, so no endpoint directory is ever made.
      var c = deployment()
      c.routing = Opt.some(@[rule])
      var cfg = runtimeConfig(c.encode.get)
      var rt = cast[ptr LogosRuntimeHandle](1)
      let r = runtimeCreate(addr cfg, addr rt)
      checkpoint r.text
      check r.ec == ecInvalidParams and rt == nil
      check "local-transport is not supported on this platform (" & unixStreamAbsent &
        ")" in r.text
      check not dirExists(c.runtime.work_dir / "endpoints")

# Persistent Runtime state ---------------------------------------------------------------

proc persistent(c: LcnAppConfig, base: string, id = Opt.none(string)): LcnAppConfig =
  ## `c` with the store and state root under `base`, shared by every run.
  result = c
  result.runtime.store_dir = Opt.some(base / "store")
  result.runtime.state_root = Opt.some(base / "state")
  result.runtime.runtime_instance_id = id

proc orchBinding(): ptr LogosRuntimeControlBinding =
  cast[ptr LogosRuntimeControlBinding](orchRc.load)

proc recoverRequest(instance: string, v: InstanceView): seq[byte] =
  encode(
    LogosNSRuntimeControlRecoverModuleRequest(
      module: v.module,
      instance: instance,
      expected_execution_revision: v.execution.revision,
    )
  ).tryGet

proc selfId(): string =
  let rc = cast[ptr LogosRuntimeControlBinding](orchRc.load)
  let (code, response) = rcCall(rc, "get_self", [0xA0'u8])
  check code == ecOk
  LogosNSRuntimeControlGetSelfResponse.decode(response).tryGet.consumer.runtime_instance_id

suite "run.host-api: persistent Runtime state (I82) [G191] [G192]":
  setup:
    resetOrchestrator()

  test "[RUN-0698] [RUN-0646] [RUN-0632] [IMPL-DECISION G191] a restart resumes orchestration; retained intent waits for it":
    let base = work / "restart-1"
    orchMode.store(ord(omAutostart))
    var rt = registered(persistent(deployment(), base))
    check runtimeStart(rt).ec == ecOk
    check waitUntil(
      proc(): bool =
        orchThreadDone.load
    )
    check rt.state("meter-1") == msReady
    let orch1 = engineOf(rt).view("orch").tryGet
    let meter1 = engineOf(rt).view("meter-1").tryGet
    check meter1.intentOrigin.instance == "orch"
    rt.finish()
    resetOrchestrator()
    rt = registered(persistent(deployment(), base))
    check runtimeStart(rt).ec == ecOk
    let orch2 = engineOf(rt).view("orch").tryGet
    check orch2.state == msReady
    check orch2.intentOrigin.host
    check orch2.execution.intentRevision == orch1.execution.intentRevision
    check orch2.execution.revision > orch1.execution.revision
    let meter2 = engineOf(rt).view("meter-1").tryGet
    check meter2.state == msUnloaded
    check meter2.execution.intent == inRequested
    check meter2.intentOrigin.instance == "orch"
    check meter2.execution.intentRevision == meter1.execution.intentRevision
    # The orchestrator resumes it, keeping its origin and intent revision.
    check rcCall(orchBinding(), "recover_module", recoverRequest("meter-1", meter2))[0] ==
      ecOk
    let meter3 = engineOf(rt).view("meter-1").tryGet
    check meter3.state == msReady
    check meter3.intentOrigin.instance == "orch"
    check meter3.execution.intentRevision == meter1.execution.intentRevision
    rt.finish()

  test "[RUN-0698] [RUN-1109] [IMPL-DECISION G191] orchestration stopped before shutdown is started again, with a diagnostic":
    let base = work / "restart-2"
    var rt = registered(persistent(deployment(), base))
    check runtimeStart(rt).ec == ecOk
    let before = engineOf(rt).view("orch").tryGet
    check engineOf(rt).stop("orch").tryGet.state == msUnloaded
    rt.finish()
    rt = registered(persistent(deployment(), base))
    check runtimeStart(rt).ec == ecOk
    let after = engineOf(rt).view("orch").tryGet
    check after.state == msReady and after.intentOrigin.host
    check after.execution.intentRevision.get > before.execution.intentRevision.get
    check engineOf(rt).diagnostics.anyIt("whose intent was stopped" in it)
    rt.finish()

  test "[TXT-0168] [IMPL-DECISION G192] the Runtime's identity is the store's, or the configured one":
    let base = work / "restart-3"
    var rt = registered(persistent(deployment(), base))
    check runtimeStart(rt).ec == ecOk
    let id = selfId()
    check id.len == 36
    rt.finish()
    rt = registered(persistent(deployment(), base))
    check runtimeStart(rt).ec == ecOk
    check selfId() == id
    rt.finish()
    # Another configured identity for this store: refused before anything runs.
    rt = registered(persistent(deployment(), base, Opt.some("rt-other")))
    let r = runtimeStart(rt)
    check r.ec == ecInvalidParams
    check orchInits.load == 2
    rt.finish()
    # A new store takes the configured one.
    rt = registered(persistent(deployment(), work / "restart-4", Opt.some("rt-named")))
    check runtimeStart(rt).ec == ecOk
    check selfId() == "rt-named"
    rt.finish()

  test "[RUN-1103] [TXT-0299] [TXT-0300] [IMPL-DECISION G160] a configured static instance whose declaration changed is not refused: start is OK, its retained record stays, and it remains `unloaded` with `static-binding-mismatch`":
    let base = work / "restart-5"
    orchMode.store(ord(omAutostart))
    var rt = registered(persistent(deployment(), base))
    check runtimeStart(rt).ec == ecOk
    check waitUntil(
      proc(): bool =
        orchThreadDone.load
    )
    check rt.state("meter-1") == msReady
    rt.finish()
    resetOrchestrator()
    var c = persistent(deployment(), base)
    c.modules[1].primary_contract = Opt.some(root(7))
    rt = registered(c)
    check runtimeStart(rt).ec == ecOk
    check orchInits.load == 1
    let v = engineOf(rt).view("meter-1").tryGet
    check v.state == msUnloaded and v.execution.intent == inRequested
    check rt.failureOf("meter-1") == "static-binding-mismatch"
    check v.primaryContract.isNone # the retained record, not the changed one
    let (code, _) =
      rcCall(orchBinding(), "recover_module", recoverRequest("meter-1", v))
    check code == ecNotReady
    check rt.state("meter-1") == msUnloaded
    rt.finish()
    # The same facts again: the same instance is realizable.
    rt = registered(persistent(deployment(), base))
    check runtimeStart(rt).ec == ecOk
    let w = engineOf(rt).view("meter-1").tryGet
    let (again, _) =
      rcCall(orchBinding(), "recover_module", recoverRequest("meter-1", w))
    check again == ecOk
    check rt.state("meter-1") == msReady
    check rt.failureOf("meter-1") == ""
    rt.finish()

  test "[RUN-1103] [RUN-1191] [TXT-0300] a retained instance whose static binding is no longer registered: start is OK, its recovery is NOT_READY with `static-binding-mismatch`, never a `loader-` classification":
    let base = work / "restart-unbound"
    orchMode.store(ord(omAutostart))
    var rt = registered(persistent(deployment(), base))
    check runtimeStart(rt).ec == ecOk
    check waitUntil(
      proc(): bool =
        orchThreadDone.load
    )
    check rt.state("meter-1") == msReady
    rt.finish()
    resetOrchestrator()
    # The next configuration drops meter-1, and its binding is not registered.
    var c = persistent(deployment(), base)
    c.modules = c.modules.filterIt(it.instance != "meter-1")
    rt = create(c)
    check rt.register("orchestrator", orchTable()).ec == ecOk
    check runtimeStart(rt).ec == ecOk
    let v = engineOf(rt).view("meter-1").tryGet
    check v.state == msUnloaded and v.execution.intent == inRequested
    check rt.failureOf("meter-1") == "static-binding-mismatch"
    let (code, _) =
      rcCall(orchBinding(), "recover_module", recoverRequest("meter-1", v))
    check code == ecNotReady
    # [SPEC RUNTIME l.3607] The more specific classification; the Loader is
    # never asked.
    check rt.failureOf("meter-1") == "static-binding-mismatch"
    check rt.state("meter-1") == msUnloaded
    rt.finish()

  test "[RUN-1102] [RUN-1103] [TXT-0300] an implementation incompatible with the retained state, registered under another binding id for a replacement instance: the replacement starts; the retained instance keeps its record, `unloaded` with `static-binding-mismatch`":
    let base = work / "restart-replaced"
    orchMode.store(ord(omAutostart))
    var rt = registered(persistent(deployment(), base))
    check runtimeStart(rt).ec == ecOk
    check waitUntil(
      proc(): bool =
        orchThreadDone.load
    )
    check rt.state("meter-1") == msReady
    rt.finish()
    resetOrchestrator()
    # The deployment registers the new implementation as `meter-v2` and
    # configures the replacement `meter-2` on it; `meter` is not registered,
    # and meter-1 is still configured on it.
    let c = persistent(
      deployment(@[staticModule("meter-2", "meter_module", "meter-v2")]), base
    )
    rt = create(c)
    check rt.register("orchestrator", orchTable()).ec == ecOk
    check rt.register("meter-v2", meterModuleStaticSymbols()).ec == ecOk
    check runtimeStart(rt).ec == ecOk
    let v = engineOf(rt).view("meter-1").tryGet
    check v.state == msUnloaded and v.execution.intent == inRequested
    check rt.failureOf("meter-1") == "static-binding-mismatch"
    let r = engineOf(rt).view("meter-2").tryGet
    check r.state == msUnloaded and r.failure.isNone
    check orchBinding().startModule(
      "meter_module", "meter-2", Opt.some(r.execution.revision)
    ) == ord(ecOk)
    check rt.state("meter-2") == msReady
    check rt.failureOf("meter-2") == ""
    check rt.state("meter-1") == msUnloaded
    check rt.failureOf("meter-1") == "static-binding-mismatch"
    rt.finish()

  test "[IMPL] two handles on one store: the second start is MODULE_ERROR":
    let base = work / "restart-6"
    let a = registered(persistent(deployment(), base))
    check runtimeStart(a).ec == ecOk
    let b = registered(persistent(deployment(), base))
    let r = runtimeStart(b)
    check r.ec == ecModule and "in use" in r.text
    b.finish()
    a.finish()

# Shutdown and destruction -------------------------------------------------------------

suite "run.host-api: shutdown and destruction (RUNTIME §13.2, §10.2) [G60]":
  setup:
    resetOrchestrator()

  test "[RUN-0726] [RUN-0727] [RUN-0728] [RUN-0729] [RUN-0760] [RUN-0705] [RUN-0706] a request accepts at once; a wait initiates nothing; every wait gets the one result":
    let rt = registered(deployment())
    check runtimeStart(rt).ec == ecOk
    waitCode.store(-1)
    var t: Thread[ptr LogosRuntimeHandle]
    createThread(t, waitOn, rt)
    sleep(50)
    check waitCode.load == -1 # waiting alone starts nothing
    check rt.state("orch") == msReady
    orchDestroyGate.store(true)
    check runtimeRequestShutdown(rt).ec == ecOk # returns while the destroy is held
    check runtimeRequestShutdown(rt).ec == ecOk
    sleep(20)
    check waitCode.load == -1
    check runtimeDestroy(rt).ec == ecNotReady # [RUN-0761] not shut down yet
    orchDestroyGate.store(false)
    joinThread(t)
    check waitCode.load == ord(ecOk)
    check runtimeWaitForShutdown(rt).ec == ecOk
    check runtimeWaitForShutdown(rt).ec == ecOk
    check engineOf(rt).view("orch").tryGet.execution.intent == inRequested # kept
    check runtimeDestroy(rt).ec == ecOk

  test "[RUN-0730] a shutdown through Runtime Control is the one a wait sees":
    let rt = registered(deployment())
    check runtimeStart(rt).ec == ecOk
    waitCode.store(-1)
    var t: Thread[ptr LogosRuntimeHandle]
    createThread(t, waitOn, rt)
    let rc = cast[ptr LogosRuntimeControlBinding](orchRc.load)
    check rcCall(rc, "shutdown_runtime", [0xA0'u8])[0] == ecOk
    joinThread(t)
    check waitCode.load == ord(ecOk)
    check runtimeRequestShutdown(rt).ec == ecOk # joins the completed one
    check runtimeDestroy(rt).ec == ecOk

  test "[IMPL-DECISION G60] [RUN-0733] [RUN-0734] cleanup past the grace is MODULE_ERROR; destroy waits for module code and can be retried":
    var c = deployment()
    c.runtime.shutdown_grace_ms = Opt.some(100'u32)
    let rt = registered(c)
    check runtimeStart(rt).ec == ecOk
    check runtimeDestroy(rt).text == "the Runtime has not shut down"
    orchDestroyGate.store(true)
    check runtimeRequestShutdown(rt).ec == ecOk
    let r = runtimeWaitForShutdown(rt)
    check r.ec == ecModule and "orch" in r.text
    check runtimeWaitForShutdown(rt).ec == ecModule
    let refused = runtimeDestroy(rt)
    check refused.ec == ecNotReady and "still running" in refused.text
    check runtimeWaitForShutdown(rt).ec == ecModule # the handle is still valid
    orchDestroyGate.store(false)
    var destroyed = false
    for _ in 0 ..< 10_000:
      if runtimeDestroy(rt).ec == ecOk:
        destroyed = true
        break
      sleep(1)
    check destroyed
    check orchDestroys.load == 1

  test "[RUN-0736] destroy before start, and after a shutdown that had no Runtime":
    var rt = create(deployment())
    check runtimeDestroy(rt).ec == ecOk
    rt = registered(deployment())
    check runtimeRequestShutdown(rt).ec == ecOk
    check runtimeWaitForShutdown(rt).ec == ecOk
    check runtimeDestroy(rt).ec == ecOk

  test "[RUN-0763] [IMPL] R3: a wait from module code is NOT_READY":
    orchMode.store(ord(omWaitProbe))
    let rt = registered(deployment())
    orchHandle.store(rt)
    check runtimeStart(rt).ec == ecOk
    check orchInitCode.load == ord(ecNotReady)
    rt.finish()

  test "100 rounds: a request against a wait on another thread, and destroy retried against completion":
    for _ in 0 ..< 100:
      resetOrchestrator()
      var rt = registered(deployment())
      check runtimeStart(rt).ec == ecOk
      waitCode.store(-1)
      var t: Thread[ptr LogosRuntimeHandle]
      createThread(t, waitOn, rt)
      check runtimeRequestShutdown(rt).ec == ecOk
      joinThread(t)
      check waitCode.load == ord(ecOk)
      check runtimeDestroy(rt).ec == ecOk
      rt = registered(deployment())
      check runtimeStart(rt).ec == ecOk
      check runtimeRequestShutdown(rt).ec == ecOk
      # [G1001] A refused destroy is one atomic load, so only the first try
      # after the engine's flag flips races completion. The first 100 000 tries
      # go back to back to meet that flip; a slower shutdown then gets tries
      # 1 ms apart, up to a 30 s deadline.
      var tries = 0
      var destroyed = runtimeDestroy(rt).ec == ecOk
      while not destroyed and tries < 100_000:
        inc tries
        destroyed = runtimeDestroy(rt).ec == ecOk
      let deadline = getMonoTime() + initDuration(seconds = 30)
      while not destroyed and getMonoTime() < deadline:
        sleep(1)
        destroyed = runtimeDestroy(rt).ec == ecOk
      check destroyed

var
  hookCalls: Atomic[int] ## termination hook calls
  hookNames: Atomic[int] ## how many instances the last call named
  hookData: Atomic[pointer] ## the data the last call carried

proc onTermination(
    data: pointer, unresolved: seq[string]
) {.nimcall, gcsafe, raises: [].} =
  discard hookCalls.fetchAdd(1)
  hookNames.store(unresolved.len)
  hookData.store(data)

suite "run.host-api: the termination hook (RUNTIME l.3685-3688) [IMPL-DECISION G304] [IMPL-DECISION G249]":
  setup:
    resetOrchestrator()
    hookCalls.store(0)
    hookNames.store(0)
    hookData.store(nil)

  teardown:
    # A case's short work directories (G1200's): kept if it failed (`shortdir`).
    endCaseBases(testStatusIMPL == TestStatus.FAILED)

  test "[IMPL-DECISION G304] a null handle or hook is INVALID_PARAMS; set before start OK; after a start attempt NOT_READY":
    check runtimeSetTerminationHook(nil, onTermination, nil).ec == ecInvalidParams
    let rt = registered(deployment())
    check runtimeSetTerminationHook(rt, nil, nil).ec == ecInvalidParams
    check runtimeSetTerminationHook(rt, onTermination, nil).ec == ecOk
    check runtimeSetTerminationHook(rt, onTermination, nil).ec == ecOk # replaced
    check runtimeStart(rt).ec == ecOk
    let late = runtimeSetTerminationHook(rt, onTermination, nil)
    check late.ec == ecNotReady and late.text == "start was already attempted"
    rt.finish()
    check hookCalls.load == 0

  test "[IMPL-DECISION G304] [IMPL-DECISION G249] a Loader loss calls the hook once with its data; the wait says the host process must end; destroy waits for the confirmation":
    let rt = registered(deployment())
    var marker = 7
    check runtimeSetTerminationHook(rt, onTermination, addr marker).ec == ecOk
    check runtimeStart(rt).ec == ecOk
    check setLoaderFaultsForTests(engineOf(rt), LoaderFaults(reportFailure: true)).isOk
    check waitUntil(
      proc(): bool =
        hookCalls.load == 1
    )
    check hookData.load == cast[pointer](addr marker)
    check hookNames.load >= 1
    orchGate.store(false)
    orchDestroyGate.store(false)
    check runtimeRequestShutdown(rt).ec == ecOk
    let r = runtimeWaitForShutdown(rt)
    check r.ec == ecModule and "the host process must end" in r.text
    let refused = runtimeDestroy(rt)
    check refused.ec == ecNotReady and "the host process must end" in refused.text
    check hookCalls.load == 1
    confirmTerminationForTests(engineOf(rt))
    var destroyed = false
    for _ in 0 ..< 10_000:
      if runtimeDestroy(rt).ec == ecOk:
        destroyed = true
        break
      sleep(1)
    check destroyed
    check hookCalls.load == 1

  test "[IMPL-DECISION G416] C Host Embedding API does not wire remote hooks: connect_remote validates endpoint shape then returns NOT_AUTHORISED":
    let rt = registered(deployment())
    check runtimeStart(rt).ec == ecOk
    defer:
      rt.finish()
    let rc = cast[ptr LogosRuntimeControlBinding](orchRc.load)
    require rc != nil and rc.vtable != nil and rc.vtable.connectRemote != nil
    # Malformed CBOR endpoint -> INVALID_PARAMS with validation detail.
    let bad = @[0xFF'u8]
    var root: ContractRoot
    var outBinding: LogosRuntimeControlBinding
    var validUntil: uint64 = 0
    let rBad = rc.vtable.connectRemote(
      rc,
      cast[ptr UncheckedArray[uint8]](unsafeAddr bad[0]),
      csize_t(bad.len),
      addr root,
      addr outBinding,
      addr validUntil,
    )
    check ErrorCode(rBad.code) == ecInvalidParams
    check rBad.detail != nil and rBad.detailLen > 0
    check outBinding.vtable == nil
    # Well-formed remote tls-tcp endpoint -> NOT_AUTHORISED (no remote hooks).
    let ep = ca_types.encode(
      ca_types.LogosNSCapabilityAuthorityRemoteBindingInput(
        runtime_instance_id: "5d2e8c71-3a4b-4e6f-9a1b-2c3d4e5f6a02",
        address: ca_types.LogosNSRuntimeRemoteListenerAddress(
          kind:
            ca_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
          arm_logos_NS_runtime_Tls_tcp_runtime_address: ca_types.LogosNSRuntimeTlsTcpRuntimeAddress(
            host: "127.0.0.1", port: 4443, profile: "logos.remote.tls-tcp"
          ),
        ),
      )
    ).tryGet
    # Wrong expected_contract_root fails Step 5 (VERSION_MISMATCH) before Step 6.
    validUntil = 0
    let rWrongRoot = rc.vtable.connectRemote(
      rc,
      cast[ptr UncheckedArray[uint8]](unsafeAddr ep[0]),
      csize_t(ep.len),
      addr root,
      addr outBinding,
      addr validUntil,
    )
    check ErrorCode(rWrongRoot.code) == ecVersionMismatch
    check outBinding.vtable == nil

    # Well-formed remote tls-tcp endpoint + valid RC root -> NOT_AUTHORISED (no remote hooks).
    let rcDocs = rcDocuments()
    let rcRootDigest = acceptContractSet(
      rcDocs[0], rcDocs[1], rcDocs[2], AcceptOptions(system: true)
    ).tryGet.primary.root
    var rcRootArr = ContractRoot(rcRootDigest)
    validUntil = 0
    let rDenied = rc.vtable.connectRemote(
      rc,
      cast[ptr UncheckedArray[uint8]](unsafeAddr ep[0]),
      csize_t(ep.len),
      addr rcRootArr,
      addr outBinding,
      addr validUntil,
    )
    check ErrorCode(rDenied.code) == ecNotAuthorised
    check outBinding.vtable == nil

  test "[IMPL-DECISION G1200] remote.handshake_timeout_ms reaches the remote_program target process: a peer that never answers the TLS handshake ends connect_remote at the configured 1000 ms, and the answer names it":
    when DirectStaticOnly:
      skipWithout "logos_remote, which the host's nim builds (a direct-static build refuses remote_program, G900)"
    elif not defined(posix):
      skipWithout "a POSIX host for the silent listener"
    else:
      let silent = silentPort()
      defer:
        discard posix.close(silent.fd)
      let parties = newRemoteParties()
      defer:
        parties.free() # after `rt.finish()`, below
      let rt = parties.remoteStarted(
        parties.remoteDeployment(remoteProgram(), handshakeMs = Opt.some(1_000'u32))
      )
      defer:
        rt.finish()
      let r = parties.connectPeer(silent.port)
      checkpoint("connect_remote: " & $r.code & " " & r.msg & " after " & $r.ms & " ms")
      echo "  connect_remote to a silent peer answered after ", r.ms, " ms"
      check r.code == ecTransport
      # the configured value, not the 10 s default
      check "1000 ms" in r.msg

  test "[IMPL-DECISION G1200] remote.open_timeout_ms reaches the Runtime's source with remote_program: with the handshake at its 10 s default, an open whose peer never answers ends at the configured 1000 ms as the open's own timeout":
    when DirectStaticOnly:
      skipWithout "logos_remote, which the host's nim builds (a direct-static build refuses remote_program, G900)"
    elif not defined(posix):
      skipWithout "a POSIX host for the silent listener"
    else:
      let silent = silentPort()
      defer:
        discard posix.close(silent.fd)
      let parties = newRemoteParties()
      defer:
        parties.free() # after `rt.finish()`, below
      let rt = parties.remoteStarted(
        parties.remoteDeployment(remoteProgram(), openMs = Opt.some(1_000'u32))
      )
      defer:
        rt.finish()
      let r = parties.connectPeer(silent.port)
      checkpoint("connect_remote: " & $r.code & " " & r.msg & " after " & $r.ms & " ms")
      echo "  connect_remote's open answered after ", r.ms, " ms"
      check r.code == ecTransport
      check r.msg == "timed out opening remote connection"

  test "[IMPL-DECISION G1200] remote.process_start_timeout_ms reaches the remote supervisor: a remote program that never reports ready fails connect_remote at the configured 1000 ms, not at the 10 s default":
    when DirectStaticOnly:
      skipWithout "a remote program the host starts (a direct-static build refuses remote_program, G900)"
    elif not defined(posix):
      skipWithout "a POSIX host for the stand-in program, a shell script"
    else:
      let silent = silentPort()
      defer:
        discard posix.close(silent.fd)
      # spawned with the supervisor's descriptors, it never answers on fd 3. The
      # child has no PATH, and a Nix sandbox's /bin/sh has no `sleep` of its
      # own, so the script names it by its absolute path: the link's, since
      # Nix's `sleep` links to the multi-call `coreutils`, which picks the
      # program from the name it is run by.
      let sleepExe = findExe("sleep", followSymlinks = false)
      doAssert sleepExe.len > 0
      let neverReady = work / "g1200-never-ready"
      writeFile(neverReady, "#!/bin/sh\nexec " & sleepExe & " 60\n")
      setFilePermissions(neverReady, {fpUserRead, fpUserWrite, fpUserExec})
      let parties = newRemoteParties()
      defer:
        parties.free() # after `rt.finish()`, below
      let rt = parties.remoteStarted(
        parties.remoteDeployment(neverReady, startMs = Opt.some(1_000'u32))
      )
      defer:
        rt.finish()
      let r = parties.connectPeer(silent.port)
      checkpoint("connect_remote: " & $r.code & " " & r.msg & " after " & $r.ms & " ms")
      echo "  connect_remote answered after ", r.ms, " ms"
      check r.code == ecTransport
      check "did not become ready" in r.msg
      check r.ms < 10_000

  test "[IMPL-DECISION G799] a Runtime with a remote_program that closes while eight peers' Hellos wait: they cost it no time, two waits at once return once its remote side has stopped, and what still asks that side is refused":
    when DirectStaticOnly:
      skipWithout "logos_remote, which the host's nim builds (a direct-static build refuses remote_program, G900)"
    elif not defined(posix):
      skipWithout "a POSIX host for the remote hooks' parties"
    else:
      let parties = newRemoteParties() # for both: the TLS contexts are kept by id
      defer:
        parties.free()
      for waits in [2, 0]:
        let (cfg, port) = parties.listeningDeployment()
        let rt = parties.remoteStarted(cfg)
        let c = rt.closeBusy(port, parties.peer, parties.self, waits)
        checkpoint($c)
        check c.waiting >= 8
        check c.codes == newSeqWith(waits + 2, ecOk)
        check c.early == 0
        check c.unanswered == 0
        check c.tookMs < BacklogMs div 2
        for l in c.late:
          check l.endsWith(": the Runtime is closing")

  test "[IMPL-DECISION G799] with a remote_program, a shutdown that overtakes start, before or after the engine has the source side: start is CANCELLED, and nothing of the remote side still runs when the engine goes":
    when DirectStaticOnly:
      skipWithout "logos_remote, which the host's nim builds (a direct-static build refuses remote_program, G900)"
    elif not defined(posix):
      skipWithout "a POSIX host for the remote hooks' parties"
    else:
      let parties = newRemoteParties()
      defer:
        parties.free()
      for at in StartGap:
        for whole in [true, false]:
          let rt = parties.remoteRegistered(parties.listeningDeployment().cfg)
          let o = rt.startOvertaken(at, whole)
          checkpoint($at & " " & $whole & " " & $o)
          check [o.start, o.wait, o.destroy] == [ecCancelled, ecOk, ecOk]
          check o.left == 0

  test "[5-8] host_config validates package-backed modules, declarations, default_package_permissions, and runtimeSetOnRetire":
    when DirectStaticOnly:
      skipWithout "a build that realizes strategies other than direct_static, which a direct-static build refuses (G900)"
    else:
      # Build a minimal valid package-backed host config with package_manager + module_host.
      let baseDir = work / "pkg-config-checks"
      createDir(baseDir)
      let fakeHost = baseDir / "fake-host"
      writeFile(fakeHost, "#!/bin/sh\nexit 0\n")
      when defined(posix):
        setFilePermissions(fakeHost, {fpUserRead, fpUserWrite, fpUserExec})

      let pmMod = cborMap(
        (cbor("instance"), cbor("pm")),
        (cbor("module"), cbor("logos_package_manager")),
        (
          cbor("implementation"),
          cborMap(
            (cbor("strategy"), cbor("hosted_dynamic")),
            (cbor("placement"), cbor("process")),
            (
              cbor("artifact"),
              cborMap(
                (cbor("id"), cbor("pm")),
                (cbor("local_path"), cbor("/tmp/libpm.so")),
                (cbor("hash"), cbor(newSeq[byte](32))),
                (cbor("hash_suite"), cbor("logos.hash-suite.blake3-256")),
              ),
            ),
          ),
        ),
      )
      let orchMod = cborMap(
        (cbor("instance"), cbor("orch")),
        (cbor("module"), cbor("orch_mod")),
        (
          cbor("implementation"),
          cborMap(
            (cbor("strategy"), cbor("direct_static")), (cbor("binding"), cbor("orch"))
          ),
        ),
      )
      proc pkgMod(
          inst, module, pkg, ver: string,
          extra: seq[(CborValue, CborValue)] = @[],
          placement = "process",
      ): CborValue =
        var entries = @[
          (cbor("instance"), cbor(inst)),
          (cbor("module"), cbor(module)),
          (
            cbor("implementation"),
            cborMap(
              (cbor("strategy"), cbor("package")),
              (cbor("placement"), cbor(placement)),
              (
                cbor("package"),
                cborMap((cbor("package"), cbor(pkg)), (cbor("version"), cbor(ver))),
              ),
            ),
          ),
        ]
        for e in extra:
          entries.add(e)
        CborValue(kind: ckMap, entries: entries)

      proc buildCfg(
          mods: seq[CborValue],
          withPm = true,
          withHost = true,
          decls: seq[CborValue] = @[],
          extra: seq[(CborValue, CborValue)] = @[],
      ): Result[HostConfig, ConfigError] =
        var rtEntries = @[(cbor("work_dir"), cbor(baseDir / "work"))]
        if withHost:
          rtEntries.add((cbor("module_host"), cbor(fakeHost)))
        var entries = @[
          (cbor("runtime"), CborValue(kind: ckMap, entries: rtEntries)),
          (cbor("policy"), cborMap((cbor("kind"), cbor("allow-all")))),
          (cbor("orchestration"), cbor("orch")),
          (cbor("modules"), CborValue(kind: ckArray, items: mods)),
        ]
        if withPm:
          entries.add((cbor("package_manager"), cbor("pm")))
        if decls.len > 0:
          entries.add((cbor("declarations"), CborValue(kind: ckArray, items: decls)))
        for e in extra:
          entries.add(e)
        parseHostConfig(
          AppConfigFormat, encodeCbor(CborValue(kind: ckMap, entries: entries))
        )

      when defined(posix):
        # Valid form (a) and form (a2).
        let decl = cborMap(
          (cbor("module"), cbor("beta_mod")),
          (
            cbor("implementation"),
            cborMap(
              (cbor("strategy"), cbor("package")),
              (cbor("placement"), cbor("process")),
              (
                cbor("package"),
                cborMap(
                  (cbor("package"), cbor("logos.beta")),
                  (cbor("version"), cbor("2.0.0")),
                ),
              ),
            ),
          ),
        )
        let okCfg = buildCfg(
          @[orchMod, pmMod, pkgMod("app1", "alpha_mod", "logos.alpha", "1.0.0")],
          decls = @[decl],
        )
        check okCfg.isOk
        if okCfg.isOk:
          check okCfg.get.modules[2].record.pendingPackage ==
            Opt.some(PackagePin(package: "logos.alpha", version: "1.0.0"))
          check okCfg.get.declarations[0].record.pendingPackage ==
            Opt.some(PackagePin(package: "logos.beta", version: "2.0.0"))

        # Missing package_manager refused.
        let noPm = buildCfg(
          @[orchMod, pkgMod("app1", "alpha_mod", "logos.alpha", "1.0.0")],
          withPm = false,
        )
        check noPm.isErr and "package_manager" in noPm.error.message

        # Missing module_host refused.
        let noHost = buildCfg(
          @[orchMod, pmMod, pkgMod("app1", "alpha_mod", "logos.alpha", "1.0.0")],
          withHost = false,
        )
        check noHost.isErr and "module_host" in noHost.error.message

        # Invalid SemVer refused.
        let badVer = buildCfg(
          @[orchMod, pmMod, pkgMod("app1", "alpha_mod", "logos.alpha", "v1.0.0")]
        )
        check badVer.isErr and "SemVer" in badVer.error.message

        # Reserved logos_ module name refused.
        let badMod = buildCfg(
          @[orchMod, pmMod, pkgMod("app1", "logos_evil", "logos.alpha", "1.0.0")]
        )
        check badMod.isErr

        # Explicit primary_contract refused on package-backed entry.
        let badContract = buildCfg(
          @[
            orchMod,
            pmMod,
            pkgMod(
              "app1",
              "alpha_mod",
              "logos.alpha",
              "1.0.0",
              @[
                (
                  cbor("primary_contract"),
                  cborMap(
                    (cbor("commitment_model"), cbor("logos.commitment-model.2026-10")),
                    (cbor("schema_root"), cbor(newSeq[byte](32))),
                    (
                      cbor("hash_profile"),
                      cbor("logos.hash-profile.2026-08.choice-index"),
                    ),
                    (cbor("hash_suite"), cbor("logos.hash-suite.blake3-256")),
                  ),
                )
              ],
            ),
          ]
        )
        check badContract.isErr and "package-backed" in badContract.error.message

        # artifact_adoption cannot name a package-backed instance.
        let badAdopt = buildCfg(
          @[orchMod, pmMod, pkgMod("app1", "alpha_mod", "logos.alpha", "1.0.0")],
          extra = @[(cbor("artifact_adoption"), cborArray(cbor("app1")))],
        )
        check badAdopt.isErr and "artifact_adoption" in badAdopt.error.message

        # permissions.default_package_permissions validated.
        let okPerms = buildCfg(
          @[orchMod, pmMod, pkgMod("app1", "alpha_mod", "logos.alpha", "1.0.0")],
          extra = @[
            (
              cbor("permissions"),
              cborMap(
                (cbor("profile"), cbor("logos-core-nim.permission-profile.v1")),
                (
                  cbor("initial"),
                  cborArray(
                    cborMap(
                      (cbor("module"), cbor("orch_mod")),
                      (
                        cbor("permissions"),
                        cborArray(
                          cborMap(
                            (cbor("permission"), cbor("logos-core-nim.host-ambient")),
                            (cbor("constraints"), cbor(encodeCbor(cborMap()))),
                          )
                        ),
                      ),
                    )
                  ),
                ),
                (
                  cbor("default_package_permissions"),
                  cborArray(
                    cborMap(
                      (cbor("permission"), cbor("logos-core-nim.host-ambient")),
                      (cbor("constraints"), cbor(encodeCbor(cborMap()))),
                    )
                  ),
                ),
              ),
            )
          ],
        )
        check okPerms.isOk
        if okPerms.isOk:
          check okPerms.get.defaultPackagePermissions.isSome
          check okPerms.get.defaultPackagePermissions.get.len == 1
          check okPerms.get.defaultPackagePermissions.get[0].permission ==
            "logos-core-nim.host-ambient"

        # [G1139; D1C1-R1] sandbox_package omits default_package_permissions
        # (host-ambient), while an explicit initial entry giving host-ambient to
        # a sandbox_package instance is still refused.
        let okSandboxPkgDefault = buildCfg(
          @[
            orchMod,
            pmMod,
            pkgMod("sb1", "alpha_mod", "logos.alpha", "1.0.0", placement = "sandbox"),
          ],
          extra = @[
            (
              cbor("permissions"),
              cborMap(
                (cbor("profile"), cbor("logos-core-nim.permission-profile.v2")),
                (
                  cbor("initial"),
                  cborArray(
                    cborMap(
                      (cbor("module"), cbor("orch_mod")),
                      (
                        cbor("permissions"),
                        cborArray(
                          cborMap(
                            (cbor("permission"), cbor("logos-core-nim.host-ambient")),
                            (cbor("constraints"), cbor(encodeCbor(cborMap()))),
                          )
                        ),
                      ),
                    )
                  ),
                ),
                (
                  cbor("default_package_permissions"),
                  cborArray(
                    cborMap(
                      (cbor("permission"), cbor("logos-core-nim.host-ambient")),
                      (cbor("constraints"), cbor(encodeCbor(cborMap()))),
                    )
                  ),
                ),
              ),
            )
          ],
        )
        check okSandboxPkgDefault.isOk
        let badSandboxPkgExplicit = buildCfg(
          @[
            orchMod,
            pmMod,
            pkgMod("sb1", "alpha_mod", "logos.alpha", "1.0.0", placement = "sandbox"),
          ],
          extra = @[
            (
              cbor("permissions"),
              cborMap(
                (cbor("profile"), cbor("logos-core-nim.permission-profile.v2")),
                (
                  cbor("initial"),
                  cborArray(
                    cborMap(
                      (cbor("module"), cbor("orch_mod")),
                      (
                        cbor("permissions"),
                        cborArray(
                          cborMap(
                            (cbor("permission"), cbor("logos-core-nim.host-ambient")),
                            (cbor("constraints"), cbor(encodeCbor(cborMap()))),
                          )
                        ),
                      ),
                    ),
                    cborMap(
                      (cbor("module"), cbor("alpha_mod")),
                      (
                        cbor("permissions"),
                        cborArray(
                          cborMap(
                            (cbor("permission"), cbor("logos-core-nim.host-ambient")),
                            (cbor("constraints"), cbor(encodeCbor(cborMap()))),
                          )
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            )
          ],
        )
        check badSandboxPkgExplicit.isErr and
          "not enforced for placement sandbox" in badSandboxPkgExplicit.error.message

      # runtimeSetOnRetire validation: nil handle/hook refused; setting after start refused.
      check runtimeSetOnRetire(nil, nil, nil).ec == ecInvalidParams
      let rt = registered(deployment())
      check runtimeSetOnRetire(rt, nil, nil).ec == ecInvalidParams
      proc dummyRetire(
          data: pointer, instance: string
      ) {.nimcall, gcsafe, raises: [].} =
        discard

      check runtimeSetOnRetire(rt, dummyRetire, nil).ec == ecOk
      check runtimeStart(rt).ec == ecOk
      check runtimeSetOnRetire(rt, dummyRetire, nil).ec == ecNotReady
      rt.finish()

suite "run.host-api: Phase 1 live primitives (RDC-F1, RDC-F5, Open Admission switch)":
  setup:
    resetOrchestrator()

  test "[SPEC CA §8 l.945-960] [RDC-F1] [NC-P1-1] runtimeReplacePolicy keeps unaffected modules running, stops exact affected instances, and fails closed on wildcard/permission deny":
    let d = work / "rdc-f1-live-policy"
    removeDir(d)
    let stateDir = d / "state"
    let meterRoot =
      acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet.primary.root

    proc ruleCbor(kind: string, subj: CborValue, scopes: seq[CborValue]): CborValue =
      cborMap(
        (cbor("kind"), cbor(kind)),
        (cbor("subject"), subj),
        (cbor("scopes"), cborArray(scopes)),
      )

    proc meScopeCbor(targets: CborValue): CborValue =
      cborMap(
        (cbor("kind"), cbor("module-execution")),
        (cbor("targets"), targets),
        (cbor("actions"), cborArray(cbor("stop"), cbor("start"))),
      )

    proc paScopeCbor(actions: varargs[string]): CborValue =
      var acts: seq[CborValue]
      for a in actions:
        acts.add(cbor(a))
      cborMap(
        (cbor("kind"), cbor("provider-access")),
        (cbor("contract"), toCbor(SchemaCommitment(schema_root: @meterRoot))),
        (cbor("actions"), cborArray(acts)),
      )

    proc rcScopeCbor(): CborValue =
      cborMap((cbor("kind"), cbor("runtime-control")))

    proc makePolicyBytes(rules: seq[CborValue], validityMs = 60_000'u64): seq[byte] =
      var sortedRules = rules
      sortedRules.sort(
        proc(a, b: CborValue): int =
          let ba = encodeCbor(a)
          let bb = encodeCbor(b)
          for i in 0 ..< min(ba.len, bb.len):
            if ba[i] != bb[i]:
              return cmp(ba[i], bb[i])
          cmp(ba.len, bb.len)
      )
      encodeCbor(
        cborMap(
          (cbor("format"), cbor("logos-core-nim.authority-policy.v1")),
          (cbor("source"), cbor("test")),
          (cbor("decision_validity_ms"), cbor(validityMs)),
          (cbor("rules"), cborArray(sortedRules)),
        )
      )

    let orchSubj = cborMap((cbor("instances"), cborArray(cbor("orch"))))
    let m1Exec = ruleCbor(
      "allow",
      orchSubj,
      @[meScopeCbor(cborMap((cbor("instances"), cborArray(cbor("meter-1")))))],
    )
    let m2Exec = ruleCbor(
      "allow",
      orchSubj,
      @[meScopeCbor(cborMap((cbor("instances"), cborArray(cbor("meter-2")))))],
    )
    let orchRc = ruleCbor("allow", orchSubj, @[rcScopeCbor()])
    let allowCall =
      ruleCbor("allow", orchSubj, @[paScopeCbor("call", "discover", "establish-route")])

    let p1Bytes = makePolicyBytes(@[orchRc, m1Exec, m2Exec, allowCall])
    let p1Doc = LcnAuthorityPolicy.fromCbor(decodeCbor(p1Bytes).tryGet).tryGet

    var c = deployment()
    c.runtime.work_dir = d / "w"
    c.runtime.store_dir = Opt.some(d / "store")
    c.runtime.state_root = Opt.some(stateDir)
    var caMod = staticModule("ca", AuthorityModule, AuthorityModule)
    caMod.state_assignment = Opt.some("ca")
    caMod.primary_contract =
      Opt.some(SchemaCommitment(schema_root: @(caRoots().contract)))
    var m1 = staticModule("meter-1", "meter_module", "meter")
    m1.primary_contract = Opt.some(SchemaCommitment(schema_root: @meterRoot))
    var m2 = staticModule("meter-2", "meter_module", "meter")
    m2.primary_contract = Opt.some(SchemaCommitment(schema_root: @meterRoot))
    c.modules =
      @[staticModule("orch", "test_orchestrator", "orchestrator"), caMod, m1, m2]
    c.policy = LcnAppPolicy(
      kind: LcnAppPolicyKind.Capability_authority,
      arm_Capability_authority:
        LcnAppPolicyARCapabilityAuthorityMap(authority: "ca", policy: p1Doc),
    )

    let parsed = parse(c)
    checkpoint(
      if parsed.isErr:
        "parse(c): " & parsed.error.message
      else:
        "parse(c): ok"
    )
    require parsed.isOk
    let rt = registered(c)
    let startRes = runtimeStart(rt)
    checkpoint "runtimeStart: " & $startRes.ec & " " & $startRes.message
    require startRes.ec == ecOk
    defer:
      rt.finish()

    let e = engineOf(rt)
    check e.start("ca").isOk
    let rc = orchBinding()
    # Start meter-1 and meter-2 via orch's RC binding (CA-authorized!).
    for inst in ["meter-1", "meter-2"]:
      let (stCode, _) = rcCall(
        rc,
        "start_module",
        encode(
          LogosNSRuntimeControlStartModuleRequest(
            module: "meter_module", instance: Opt.some(inst)
          )
        ).tryGet,
      )
      check stCode == ecOk
    let rev1Before = e.view("meter-1").tryGet.execution.revision
    let rev2Before = e.view("meter-2").tryGet.execution.revision
    check runtimePolicyRevision(rt).tryGet == 1'u64

    # 1. Replace policy removing ONLY `provider-access` (zero execution rules changed ->
    #    affected_executions == Some(@[])). BOTH meter-1 and meter-2 MUST stay msReady!
    let p2Bytes = makePolicyBytes(@[orchRc, m1Exec, m2Exec])
    check runtimeReplacePolicy(rt, p2Bytes).tryGet == 2'u64
    check runtimePolicyRevision(rt).tryGet == 2'u64
    sleep(100)
    check e.view("meter-1").tryGet.state == msReady
    check e.view("meter-2").tryGet.state == msReady
    check e.view("meter-1").tryGet.execution.revision == rev1Before
    check e.view("meter-2").tryGet.execution.revision == rev2Before

    # 2. Replace policy removing `m1Exec` ONLY -> affected_executions == Some(@["meter-1"]).
    #    meter-1 MUST stop `authority-revoked`, while meter-2 MUST stay `msReady`!
    let p3Bytes = makePolicyBytes(@[orchRc, m2Exec])
    check runtimeReplacePolicy(rt, p3Bytes).tryGet == 3'u64
    let m1Stopped = block:
      var okStop = false
      let dl = getMonoTime() + initDuration(seconds = 5 * Slow)
      while getMonoTime() < dl:
        if e.view("meter-1").tryGet.state == msUnloaded:
          okStop = true
          break
        sleep(20)
      okStop
    check m1Stopped
    check e.view("meter-1").tryGet.failure.get.kind == fkAuthorityRevoked
    check e.view("meter-2").tryGet.state == msReady
    check e.view("meter-2").tryGet.execution.revision == rev2Before

    # 3. The rule meter-2 was started under gains an instance, then a pattern,
    #    and a wildcard allow rule is added: nothing is taken from meter-2, which
    #    keeps its realization.
    let instances = cborArray(cbor("meter-2"), cbor("meter-3"))
    let more = meScopeCbor(cborMap((cbor("instances"), instances)))
    let others = meScopeCbor(cborMap((cbor("modules"), cborArray(cbor("other")))))
    let attemptBefore = e.view("meter-2").tryGet.attempt
    for i, rules in [
      @[orchRc, ruleCbor("allow", orchSubj, @[more])],
      @[orchRc, ruleCbor("allow", orchSubj, @[others, more])],
      @[
        orchRc,
        ruleCbor("allow", orchSubj, @[others, more]),
        ruleCbor("allow", orchSubj, @[others]),
      ],
    ]:
      checkpoint "addition " & $i
      check runtimeReplacePolicy(rt, makePolicyBytes(rules)).tryGet == uint64(4 + i)
      sleep(100)
      check e.view("meter-2").tryGet.state == msReady
      check e.view("meter-2").tryGet.attempt == attemptBefore
      check e.view("meter-2").tryGet.execution.revision == rev2Before

    # 4. Replace policy adding a wildcard `module-execution` deny (`modules: ["other"]`) ->
    #    affected_executions == None (fail closed, NC-P1-1!) -> meter-2 MUST stop!
    let wildDeny = ruleCbor("deny", orchSubj, @[others])
    let p4Bytes =
      makePolicyBytes(@[orchRc, ruleCbor("allow", orchSubj, @[others, more]), wildDeny])
    check runtimeReplacePolicy(rt, p4Bytes).tryGet == 7'u64
    let m2Stopped = block:
      var okStop = false
      let dl = getMonoTime() + initDuration(seconds = 5 * Slow)
      while getMonoTime() < dl:
        if e.view("meter-2").tryGet.state == msUnloaded:
          okStop = true
          break
        sleep(20)
      okStop
    check m2Stopped
    check e.view("meter-2").tryGet.failure.get.kind == fkAuthorityRevoked

  test "[SPEC RUNTIME §3.7, §4.2.1, §9.3.9, §9.3.10, §10.2] [SPEC CFG §7] [RDC-F5] [NC-P1-5] live facades, routing, ordering, stop deadlines, declarations, Open Admission switch":
    let d = work / "rdc-f5-live"
    removeDir(d)
    let epDir = makeShortBase("rdcf5", perCase = false)
    var c = deployment()
    c.runtime.work_dir = d
    c.runtime.state_root = Opt.some(d / "state")
    c.runtime.endpoint_dir = Opt.some(epDir)
    let meterRoot =
      acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet.primary.root
    var m1 = staticModule("meter-1", "meter_module", "meter")
    m1.primary_contract = Opt.some(SchemaCommitment(schema_root: @meterRoot))
    var m2 = staticModule("meter-2", "meter_module", "meter")
    m2.primary_contract = Opt.some(SchemaCommitment(schema_root: @meterRoot))
    c.modules = @[staticModule("orch", "test_orchestrator", "orchestrator"), m1, m2]

    let rt = registered(c)
    check runtimeStart(rt).ec == ecOk
    defer:
      rt.finish()

    let e = engineOf(rt)
    let rc = orchBinding()

    # --- Open Admission switch wrappers ---
    check runtimeOpenAdmissionEnabled(rt)
    check runtimeSetOpenAdmissionEnabled(rt, false).isOk
    check not runtimeOpenAdmissionEnabled(rt)
    check runtimeSetOpenAdmissionEnabled(rt, true).isOk
    check runtimeOpenAdmissionEnabled(rt)

    # --- Facades: Open Admission profile rejection + tombstone reuse guard (NC-P1-5) ---
    const PeerRt = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    let badOpenFac = RemoteFacadeConfig(
      provider: "fac-open",
      module: "remote_meter",
      primaryContract: meterRoot,
      target: RemoteFacadeTarget(
        runtimeInstanceId: PeerRt,
        address: rc_types.LogosNSRuntimeRemoteListenerAddress(
          kind:
            rc_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
          arm_logos_NS_runtime_Tls_tcp_runtime_address: rc_types.LogosNSRuntimeTlsTcpRuntimeAddress(
            host: "127.0.0.1", port: 9443'u16, profile: RemoteOpenTlsTcp
          ),
        ),
      ),
      started: false,
    )
    let openFacRes = runtimeAddFacade(rt, badOpenFac)
    check openFacRes.isErr and openFacRes.error.code == ecInvalidParams

    let goodFac = RemoteFacadeConfig(
      provider: "fac-live-1",
      module: "remote_meter",
      primaryContract: meterRoot,
      target: RemoteFacadeTarget(
        runtimeInstanceId: PeerRt,
        address: rc_types.LogosNSRuntimeRemoteListenerAddress(
          kind:
            rc_types.LogosNSRuntimeRemoteListenerAddressKind.logos_NS_runtime_Tls_tcp_runtime_address,
          arm_logos_NS_runtime_Tls_tcp_runtime_address: rc_types.LogosNSRuntimeTlsTcpRuntimeAddress(
            host: "127.0.0.1", port: 9443'u16, profile: RemoteTlsTcp
          ),
        ),
      ),
      started: false,
    )
    check runtimeAddFacade(rt, goodFac).isOk
    # Duplicate active facade rejected.
    check runtimeAddFacade(rt, goodFac).isErr
    # Remove facade -> tombstones "fac-live-1"!
    check runtimeRemoveFacade(rt, "fac-live-1").isOk
    # Reusing tombstoned provider id MUST be rejected (SPEC RUNTIME §9.3.9 l.2953; NC-P1-5)!
    let reuseRes = runtimeAddFacade(rt, goodFac)
    check reuseRes.isErr and reuseRes.error.code == ecInvalidParams
    # Reserved prefix and local collision rejected.
    var badPrefix = goodFac
    badPrefix.provider = "logos_evil"
    check runtimeAddFacade(rt, badPrefix).isErr
    var badCollide = goodFac
    badCollide.provider = "meter-1"
    check runtimeAddFacade(rt, badCollide).isErr

    # --- Ordering: valid live ordering + cycle rejection + system-instance guards (NC-P1-5) ---
    check runtimeSetOrdering(rt, @[("meter-1", "meter-2")]).isOk
    # meter-2 cannot start while prerequisite meter-1 is unloaded!
    check e.start("meter-2").isErr
    check e.start("meter-1").isOk
    check e.start("meter-2").isOk
    # Cycle rejected cleanly without clobbering existing valid ordering!
    let cycRes =
      runtimeSetOrdering(rt, @[("meter-1", "meter-2"), ("meter-2", "meter-1")])
    check cycRes.isErr and cycRes.error.code == ecInvalidParams
    # System-instance guards: Loader and orchestration cannot be ordering dependents!
    check runtimeSetOrdering(rt, @[("meter-1", LoaderInstanceId)]).isErr
    check runtimeSetOrdering(rt, @[("meter-1", "orch")]).isErr
    check runtimeSetOrdering(rt, @[("meter-1", "meter-1")]).isErr
    check runtimeSetOrdering(rt, @[("meter-1", "nonexistent")]).isErr

    # --- Routing: applies ONLY to subsequent route establishments, never retargets existing ---
    when defined(posix):
      let (est1Code, est1Bytes) = rcCall(
        rc,
        "establish_route",
        encode(
          LogosNSRuntimeControlEstablishRouteRequest(
            contract: SchemaCommitment(schema_root: @meterRoot),
            cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
              kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
            ),
            provider: Opt.some(
              rc_types.LogosNSRuntimeModuleProviderAddress(
                provider: e.view("meter-1").tryGet.providerId
              )
            ),
            access: LogosNSRuntimeControlRouteAccess(),
            request_key: "rt-direct-1",
          )
        ).tryGet,
      )
      require est1Code == ecOk
      let r1 =
        LogosNSRuntimeControlEstablishRouteResponse.decode(est1Bytes).tryGet.routes[0]
      check r1.invocation.isNone

      # [DECISIONS G254, G904] Refused where the platform has no unix-stream
      # profile (iOS); then the rules stay as they were.
      let localRule = runtimeSetRouting(
        rt, @[RoutingRule(callee: "meter_module", mode: rmLocalTransport)]
      )
      if unixStreamSupported():
        check localRule.isOk
      else:
        check localRule.isErr and localRule.error.code == ecInvalidParams and
          "local-transport is not supported on this platform (" & unixStreamAbsent & ")" in
          localRule.error.message
      # Existing route r1 stays Ready (not torn down or retargeted)!
      let (lrCode, lrBytes) = rcCall(
        rc, "list_routes", encode(LogosNSRuntimeControlListRoutesRequest()).tryGet
      )
      require lrCode == ecOk
      let routesBefore =
        LogosNSRuntimeControlListRoutesResponse.decode(lrBytes).tryGet.routes
      var r1FoundReady = false
      for rec in routesBefore:
        if rec.route == r1.route:
          check rec.state.kind == LogosNSRuntimeControlRouteStateKind.Ready
          r1FoundReady = true
      check r1FoundReady
      # New route established afterward gets Local_transport! Not on a phone: iOS has
      # no such profile, and adb's shell may create no unix-stream endpoint on Android
      # (tests/mobile.list).
      when not deviceTarget:
        let (est2Code, est2Bytes) = rcCall(
          rc,
          "establish_route",
          encode(
            LogosNSRuntimeControlEstablishRouteRequest(
              contract: SchemaCommitment(schema_root: @meterRoot),
              cardinality: LogosNSRuntimeControlProviderRequirementCardinality(
                kind: LogosNSRuntimeControlProviderRequirementCardinalityKind.Single
              ),
              provider: Opt.some(
                rc_types.LogosNSRuntimeModuleProviderAddress(
                  provider: e.view("meter-2").tryGet.providerId
                )
              ),
              access: LogosNSRuntimeControlRouteAccess(),
              request_key: "rt-lt-2",
            )
          ).tryGet,
        )
        require est2Code == ecOk
        let r2 =
          LogosNSRuntimeControlEstablishRouteResponse.decode(est2Bytes).tryGet.routes[0]
        check r2.invocation.isSome and
          r2.invocation.get.kind == LogosNSRuntimeControlInvocationDescriptorKind.Case0
      # Invalid routing rule (Loader) rejected.
      check runtimeSetRouting(
        rt, @[RoutingRule(callee: LoaderModuleName, mode: rmDirect)]
      ).isErr

    # --- Stop deadlines: valid updates + system-instance guards ---
    check runtimeSetStopDeadline(
      rt, instance = "meter-1", deadlineMs = Opt.some(2_500'u64)
    ).isOk
    check runtimeSetStopDeadline(
      rt, module = "meter_module", deadlineMs = Opt.some(3_000'u64)
    ).isOk
    check runtimeSetStopDeadline(rt, deadlineMs = Opt.some(4_000'u64)).isOk
    check runtimeSetStopDeadline(
      rt, instance = "meter-1", deadlineMs = Opt.none(uint64)
    ).isOk
    check runtimeSetStopDeadline(
      rt, instance = LoaderInstanceId, deadlineMs = Opt.some(1_000'u64)
    ).isErr
    check runtimeSetStopDeadline(
      rt, instance = "orch", deadlineMs = Opt.some(1_000'u64)
    ).isErr
    check runtimeSetStopDeadline(
      rt, module = LoaderModuleName, deadlineMs = Opt.some(1_000'u64)
    ).isErr
    check runtimeSetStopDeadline(rt, instance = "meter-1", deadlineMs = Opt.some(0'u64)).isErr

    # --- Declaration registration: new works for create_module; mutating existing rejected ---
    let decl1 = ModuleDeclaration(
      record: ModuleRecord(
        module: "meter_module",
        strategy: stDirectStatic,
        binding: "meter",
        primaryContract: Opt.some(meterRoot),
      ),
      persistentState: false,
    )
    check runtimeRegisterDeclaration(rt, decl1).isOk
    # Byte-identical re-registration is idempotent.
    check runtimeRegisterDeclaration(rt, decl1).isOk
    # Mutating existing declaration MUST be rejected (SPEC CFG §7 l.256-260)!
    var declMut = decl1
    declMut.record.primaryContract = Opt.none(Digest)
    let mutRes = runtimeRegisterDeclaration(rt, declMut)
    check mutRes.isErr and mutRes.error.code == ecInvalidParams
    # create_module now succeeds using the live-registered declaration!
    let (crCode, crBytes) = rcCall(
      rc,
      "create_module",
      encode(
        LogosNSRuntimeControlCreateModuleRequest(
          module: "meter_module", request_key: "live-decl-1"
        )
      ).tryGet,
    )
    check crCode == ecOk
    let crResp = LogosNSRuntimeControlCreateModuleResponse.decode(crBytes).tryGet
    check crResp.kind ==
      LogosNSRuntimeControlCreateModuleResponseKind.Map_instance_module

  test "[SPEC RUNTIME §9.3.9] the Open Admission switch: set before start it is kept and in force from the start; once the Runtime shuts down it answers NOT_READY, never ok":
    check not runtimeOpenAdmissionEnabled(nil)
    check runtimeSetOpenAdmissionEnabled(nil, true).error.code == ecInvalidParams
    for off in [true, false]:
      checkpoint "switched off before start: " & $off
      let rt = registered(deployment())
      check runtimeOpenAdmissionEnabled(rt) # the default
      check runtimeSetOpenAdmissionEnabled(rt, false).isOk
      check not runtimeOpenAdmissionEnabled(rt)
      if not off:
        check runtimeSetOpenAdmissionEnabled(rt, true).isOk
        check runtimeOpenAdmissionEnabled(rt)
      check runtimeStart(rt).ec == ecOk
      check runtimeOpenAdmissionEnabled(rt) == not off
      check runtimeSetOpenAdmissionEnabled(rt, off).isOk
      check runtimeOpenAdmissionEnabled(rt) == off
      check runtimeRequestShutdown(rt).ec == ecOk
      let late = runtimeSetOpenAdmissionEnabled(rt, not off)
      check late.isErr and late.error.code == ecNotReady
      check runtimeOpenAdmissionEnabled(rt) == off # unchanged
      rt.finish()
    # Shut down without a start: no engine will ever read the value.
    let never = registered(deployment())
    check runtimeRequestShutdown(never).ec == ecOk
    let r = runtimeSetOpenAdmissionEnabled(never, false)
    check r.isErr and r.error.code == ecNotReady
    never.finish()

  test "[RDC-F5] runtimeUpdateOrchestration pushes updated OrchestratorSettings live to builtin lcn_orchestrator without restart":
    let d = work / "rdc-f5-orch"
    removeDir(d)
    let stateDir = d / "state"
    let meterRoot =
      acceptContractSet(mirror("IFC/3.9.1.module.cddl")).tryGet.primary.root
    let initSettings = OrchestratorSettings(resync_ms: Opt.some(200'u32))
    let initValBytes = encodeSettings(initSettings).tryGet

    var orchMod = staticModule("orch", OrchestratorModule, OrchestratorBinding)
    orchMod.state_assignment = Opt.some("orch")
    orchMod.configuration = Opt.some(orchestratorDeclaration().tryGet)
    orchMod.provisioned_configuration = Opt.some(initValBytes)

    var m1 = staticModule("meter-1", "meter_module", "meter")
    m1.primary_contract = Opt.some(SchemaCommitment(schema_root: @meterRoot))

    var c = deployment()
    c.runtime.work_dir = d
    c.runtime.state_root = Opt.some(stateDir)
    c.builtin_orchestrator = Opt.some(true)
    c.modules = @[orchMod, m1]

    let rt = create(c)
    check rt.register("meter", meterModuleStaticSymbols()).ec == ecOk
    check runtimeStart(rt).ec == ecOk
    defer:
      rt.finish()

    let e = engineOf(rt)
    # Wait for lcn_orchestrator to become operational (takes longer under ASan/TSan).
    let orchReady = block:
      var okReady = false
      let dl = getMonoTime() + initDuration(seconds = 15 * Slow)
      while getMonoTime() < dl:
        if runtimeUpdateOrchestration(rt, initSettings).isOk:
          okReady = true
          break
        sleep(25)
      okReady
    require orchReady
    # With no start default, meter-1 stays unloaded.
    sleep(200)
    check e.view("meter-1").tryGet.state == msUnloaded

    # Push live orchestration update adding meter-1 to defaults (start)!
    let nextSettings = OrchestratorSettings(
      defaults: Opt.some(
        @[
          LcnOrchestratorDefault(
            module: "meter_module",
            instance: "meter-1",
            action: Opt.some(
              LcnOrchestratorDefaultActionChoice(
                kind: LcnOrchestratorDefaultActionChoiceKind.Start
              )
            ),
          )
        ]
      ),
      resync_ms: Opt.some(100'u32),
    )
    let upd = runtimeUpdateOrchestration(rt, nextSettings)
    checkpoint(if upd.isErr: upd.error.message else: "ok")
    check upd.isOk

    # lcn_orchestrator starts meter-1 live without restarting!
    let becameReady = block:
      var okReady = false
      let dl = getMonoTime() + initDuration(seconds = 15 * Slow)
      while getMonoTime() < dl:
        if e.view("meter-1").tryGet.state == msReady:
          okReady = true
          break
        sleep(20)
      okReady
    check becameReady
