## RUNTIME §8, §9.3; PACKAGE MANAGER §12; Tier 5 step 5-8 (D2 / TF-44, D3, D7):
## Independent verification of `get_runtime_handoff` responses from the Package
## Manager system-service binding, construction of a resolved `ModuleRecord`,
## and exact D2 re-verification against a retained package selection.
##
## The Runtime never trusts the Package Manager blindly: every handoff is
## decoded deterministically, checked against the expected exact package pin
## and module name, checked for a valid manifest commitment, signer, artifact
## hash/suite/path, configuration declaration (via `configcheck.acceptConfiguration`),
## and `records.checkRecord` before any Runtime state is created or mutated.

{.push raises: [], gcsafe.}

import std/os
import results
import logos_sdk_common/cbor
import logos_sdk_common/cbor/utf8
import logos_sdk_common/iface/names
import logos_sdk_common/pins
import ../pm/logos_package_manager_types as pm_types
import ../transport/io/api
import ./[configcheck, plumbing, records, store]

export results, records, configcheck
export plumbing.HandoffFailureKind, plumbing.HandoffFailure, plumbing.VerifiedHandoff

func fail(
    kind: HandoffFailureKind, reason: string, pmCode = Opt.none(string)
): HandoffFailure =
  HandoffFailure(kind: kind, reason: reason, pmCode: pmCode)

func pmErrorCodeText(k: pm_types.LogosNSPackageManagerPackageErrorCodeKind): string =
  case k
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Artifact_integrity_failed:
    "artifact-integrity-failed"
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Denied:
    "denied"
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Dependency_unavailable:
    "dependency-unavailable"
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Incompatible_platform:
    "incompatible-platform"
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Invalid_package:
    "invalid-package"
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Invalid_request:
    "invalid-request"
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Package_conflict:
    "package-conflict"
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Package_in_use:
    "package-in-use"
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Package_not_installed:
    "package-not-installed"
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Package_unavailable:
    "package-unavailable"
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Signature_verification_failed:
    "signature-verification-failed"
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Unsupported_manifest:
    "unsupported-manifest"
  of pm_types.LogosNSPackageManagerPackageErrorCodeKind.Unsupported_source:
    "unsupported-source"

func digest32(bytes: openArray[byte], what: string): Result[Digest, HandoffFailure] =
  if bytes.len != 32:
    return err(fail(hfInvalid, what & " must be 32 bytes"))
  var d: Digest
  for i in 0 ..< 32:
    d[i] = bytes[i]
  ok(d)

func commitmentDigest(
    c: pm_types.SchemaCommitment, what: string
): Result[Digest, HandoffFailure] =
  if c.commitment_model != CommitmentModelId:
    return err(fail(hfInvalid, what & " has unknown commitment_model"))
  if c.hash_profile != HashProfileId:
    return err(fail(hfInvalid, what & " has unknown hash_profile"))
  if c.hash_suite != HashSuiteId:
    return err(fail(hfInvalid, what & " has unknown hash_suite"))
  digest32(c.schema_root, what & ".schema_root")

proc verifyHandoff*(
    outcome: CallOutcome,
    expectedPin: PackagePin,
    expectedModule: string,
    expectedPlacement: string,
    stateAssignment = Opt.none(string),
    provisioned = Opt.none(seq[byte]),
    maxPayloadDepth = DefaultMaxDepth,
): Result[VerifiedHandoff, HandoffFailure] =
  ## [SPEC PM §12; RUNTIME §8, §9.3; PKG-0335, PKG-0345, PKG-0354; 5-8]
  ## Decodes and independently validates a `get_runtime_handoff` outcome. The
  ## engine calls it on the handoff worker (G730): a legal handoff is under
  ## 14 MiB and takes seconds at worst (G492). `expectedPlacement` is the
  ## instance's declared placement, `process` or `sandbox`, which the record
  ## keeps (G992).
  when defined(lcnTestHooks):
    waitAtHandoffHold()
  if not outcome.ok:
    let msg = outcome.failure.message.get($outcome.failure.code)
    let kind =
      case outcome.failure.code
      of ecNotReady, ecTimeout, ecCancelled, ecTransport: hfNotReady
      else: hfRefused
    return err(fail(kind, "Package Manager handoff failed: " & msg))

  let resp = pm_types.decode(
    pm_types.LogosNSPackageManagerGetRuntimeHandoffResponse, outcome.result
  ).valueOr:
    return err(fail(hfInvalid, "malformed runtime handoff response: " & error))

  case resp.kind
  of pm_types.LogosNSPackageManagerGetRuntimeHandoffResponseKind.Map_error:
    let e = resp.arm_Map_error.error
    let code = pmErrorCodeText(e.code.kind)
    let detail = e.message.get("")
    let reason =
      "Package Manager refused handoff (" & code & ")" &
      (if detail.len > 0: ": " & detail else: "")
    return err(fail(hfRefused, reason, Opt.some(code)))
  of pm_types.LogosNSPackageManagerGetRuntimeHandoffResponseKind.Map_handoff:
    let h = resp.arm_Map_handoff.handoff
    # [SPEC RUNTIME l.3483; RUN-1023..1025] Exact package pin match; never substitute.
    checkPackagePin(expectedPin).isOkOr:
      return err(fail(hfInvalid, "invalid expected package pin: " & error))
    if h.package.package != expectedPin.package or
        h.package.version != expectedPin.version:
      return err(
        fail(
          hfInvalid,
          "handoff package identity " & h.package.package & "@" & h.package.version &
            " does not match pinned " & expectedPin.package & "@" & expectedPin.version,
        )
      )
    if h.module != expectedModule:
      return err(
        fail(
          hfInvalid,
          "handoff module " & h.module & " does not match expected " & expectedModule,
        )
      )
    # Package-backed modules can never claim reserved logos_* names.
    checkModuleName(h.module, system = false).isOkOr:
      return err(fail(hfInvalid, "handoff module name is invalid: " & error))

    let schemaRoot =
      ?digest32(h.manifest_commitment.schema_root, "manifest_commitment.schema_root")
    let schemaSubtreeRoot = ?digest32(
      h.manifest_commitment.schema_subtree_root,
      "manifest_commitment.schema_subtree_root",
    )
    let valueRoot =
      ?digest32(h.manifest_commitment.value_root, "manifest_commitment.value_root")
    let mc = ManifestCommitment(
      commitmentModel: h.manifest_commitment.commitment_model,
      schemaRoot: schemaRoot,
      schemaSubtreeRoot: schemaSubtreeRoot,
      valueRoot: valueRoot,
      hashProfile: h.manifest_commitment.hash_profile,
      hashSuite: h.manifest_commitment.hash_suite,
    )
    let selection = RetainedPackageSelection(
      package: h.package.package,
      version: h.package.version,
      manifestCommitment: mc,
      signerProfile: h.signer.profile,
      signerPublicKey: h.signer.public_key,
    )
    checkPackageSelection(selection).isOkOr:
      return err(fail(hfInvalid, "handoff selection is invalid: " & error))

    # [PKG-0354] Artifact verification inputs: suite, 32-byte digest, non-empty absolute path.
    if h.artifact.hash_suite != HashSuiteId:
      return err(fail(hfInvalid, "handoff artifact hash_suite is unsupported"))
    let artHash = ?digest32(h.artifact.hash, "artifact.hash")
    if h.artifact.local_path.len == 0 or not isValidUtf8(h.artifact.local_path) or
        not h.artifact.local_path.isAbsolute:
      return err(
        fail(hfInvalid, "handoff artifact local_path must be a non-empty absolute path")
      )

    # [G992; Track B] The placement is the instance's own: a configured
    # `sandbox_package` entry stays `sandbox` from its first start on. The
    # handoff names no placement, and the record replaces the instance's at
    # the first resolution (`engine.handoffResolved`).
    if expectedPlacement notin ["process", "sandbox"]:
      return
        err(fail(hfInvalid, "a package-backed placement must be process or sandbox"))
    var rec = ModuleRecord(
      module: h.module,
      strategy: stHostedDynamic,
      placement: expectedPlacement,
      artifact: ArtifactRecord(
        id: h.artifact.id,
        localPath: h.artifact.local_path,
        hash: artHash,
        hashSuite: h.artifact.hash_suite,
      ),
      stateAssignment: stateAssignment,
    )
    if h.primary_contract.isSome:
      rec.primaryContract =
        Opt.some(?commitmentDigest(h.primary_contract.get, "primary_contract"))
    if h.implements.isSome:
      if h.implements.get.len == 0:
        return err(fail(hfInvalid, "handoff implements is present but empty"))
      for c in h.implements.get:
        rec.implements.add(?commitmentDigest(c, "implements"))
    if h.extends.isSome:
      if h.extends.get.len == 0:
        return err(fail(hfInvalid, "handoff extends is present but empty"))
      for c in h.extends.get:
        rec.extends.add(?commitmentDigest(c, "extends"))
    if h.requires.isSome:
      # [D3] requires stays advisory: preserved on the record, never enforced for selection.
      if h.requires.get.len == 0:
        return err(fail(hfInvalid, "handoff requires is present but empty"))
      for q in h.requires.get:
        let c = ?commitmentDigest(q.contract, "requires.contract")
        let card =
          case q.cardinality.kind
          of pm_types.LogosNSPackageManifestProviderRequirementCardinalityChoiceKind.Single:
            cardSingle
          of pm_types.LogosNSPackageManifestProviderRequirementCardinalityChoiceKind.All_runtime_visible:
            cardAllVisible
        rec.requires.add(ProviderRequirement(contract: c, cardinality: card))
    if h.requested_permissions.isSome:
      # [PKG-0335] requested_permissions kept as declared; reason is explanatory only.
      if h.requested_permissions.get.len == 0:
        return
          err(fail(hfInvalid, "handoff requested_permissions is present but empty"))
      for p in h.requested_permissions.get:
        rec.requestedPermissions.add(
          RequestedPermission(
            permission: p.permission, constraints: p.constraints, reason: p.reason
          )
        )

    var acceptedCfg = Opt.none(AcceptedConfiguration)
    if h.configuration.isSome:
      # [PKG-0345] Independently re-verify configuration schema roots and default/provisioned value.
      let cfgBytes = pm_types.encode(h.configuration.get).valueOr:
        return err(fail(hfInvalid, "handoff configuration failed to encode: " & error))
      let accepted = acceptConfiguration(cfgBytes, provisioned, maxPayloadDepth).valueOr:
        return err(fail(hfInvalid, "handoff configuration was not accepted: " & error))
      rec.configuration = Opt.some(accepted.digest)
      acceptedCfg = Opt.some(accepted)
    elif provisioned.isSome:
      return err(
        fail(
          hfInvalid,
          "provisioned_configuration was configured, but the package module declares no configuration",
        )
      )

    checkRecord(rec).isOkOr:
      return err(fail(hfInvalid, "handoff module record is invalid: " & error))

    var verified = VerifiedHandoff(record: rec, selection: selection)
    verified.configuration = acceptedCfg
    ok(verified)

proc matchesRetainedHandoff*(
    retainedRecord: ModuleRecord,
    retainedSelection: RetainedPackageSelection,
    freshRecord: ModuleRecord,
    freshSelection: RetainedPackageSelection,
): Result[void, string] =
  ## [5-8 D2 / TF-44; owner row 38; RUNTIME l.3384-3386]
  ## Verifies a fresh Package Manager handoff against a retained package-backed
  ## selection before every start, restart, and recovery.
  ##
  ## Exact match is required on package, version, manifest_commitment (all 6
  ## fields), artifact.id, artifact.hash, artifact.hash_suite, and declaration
  ## facts (`factBytes`). ONLY `artifact.local_path` (adopted on match) and
  ## `signer` when `manifest_commitment` is equal (owner row 38; retained
  ## selection keeps the original accepted signer per R l.3384-3386) may differ.
  if freshSelection.package != retainedSelection.package or
      freshSelection.version != retainedSelection.version:
    return err("handoff package identity differs from retained selection")
  if freshSelection.manifestCommitment != retainedSelection.manifestCommitment:
    return err("handoff manifest_commitment differs from retained selection")
  if freshRecord.artifact.id != retainedRecord.artifact.id:
    return err("handoff artifact.id differs from retained selection")
  if freshRecord.artifact.hash != retainedRecord.artifact.hash:
    return err("handoff artifact.hash differs from retained selection")
  if freshRecord.artifact.hashSuite != retainedRecord.artifact.hashSuite:
    return err("handoff artifact.hash_suite differs from retained selection")
  if factBytes(freshRecord) != factBytes(retainedRecord):
    return err("handoff declaration facts differ from retained selection")
  ok()

{.pop.}
