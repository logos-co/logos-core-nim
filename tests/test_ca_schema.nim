## The Capability Authority contract (CAPABILITY AUTHORITY §3-§9), rule by
## rule (DECISIONS I88, W2): values built from the accepted model validate and
## round-trip byte for byte through
## `authority/logos_capability_authority_types.nim`; values outside a bound are
## refused (`support/schemasuite`). One test per rule, named by its requirement
## id.

import std/[os, strutils]
import unittest2
import logos_sdk_common/testing/repopaths
import ../src/logos_core/authority/logos_capability_authority_types
import logos_sdk_common/iface/accept
import logos_sdk_common/testing/schemasuite

const Rules = [
  "logos.capability_authority.decision_id", "logos.capability_authority.route_access",
  "logos.capability_authority.execution_mode",
  "logos.capability_authority.hosted_placement",
  "logos.capability_authority.artifact_id",
  "logos.capability_authority.provider_access_scope",
  "logos.capability_authority.runtime_control_scope",
  "logos.capability_authority.module_execution_scope",
  "logos.capability_authority.remote_trust_scope",
  "logos.capability_authority.remote_binding_input",
  "logos.capability_authority.remote_use_scope",
  "logos.capability_authority.admission_scope",
  "logos.capability_authority.permission_scope", "logos.capability_authority.scope",
  "logos.capability_authority.commitment_retention",
  "logos.capability_authority.commitment_requirements",
  "logos.capability_authority.timestamp", "logos.capability_authority.grant_id",
  "logos.capability_authority.cursor", "logos.capability_authority.decision_result",
  "logos.capability_authority.denial_code", "logos.capability_authority.denial",
  "logos.capability_authority.evaluate_request", "logos.capability_authority.decision",
  "logos.capability_authority.evaluate_response",
  "logos.capability_authority.grant_status", "logos.capability_authority.grant",
  "logos.capability_authority.issue_grant_request",
  "logos.capability_authority.issue_grant_response",
  "logos.capability_authority.revoke_grant_request",
  "logos.capability_authority.revoke_grant_response",
  "logos.capability_authority.get_grant_request",
  "logos.capability_authority.get_grant_response",
  "logos.capability_authority.list_grants_request",
  "logos.capability_authority.list_grants_response",
  "logos.capability_authority.error_code", "logos.capability_authority.error",
  "logos.capability_authority.grant_changed_event",
  "logos.capability_authority.policy_changed_event",
  "logos.capability_authority.call_commitments",
  "logos.capability_authority.audit_record",
  "logos.capability_authority.query_audit_request",
  "logos.capability_authority.query_audit_response",
  "logos.capability_authority.call_evidence_profile",
  "logos.capability_authority.evidence_key_id",
  "logos.capability_authority.call_evidence_proofs",
  "logos.capability_authority.call_evidence_claim",
  "logos.capability_authority.grant_issuer",
  "logos.capability_authority.watch_changes_request",
  "logos.capability_authority.watch_changes_response",
  "logos.capability_authority.observed_change_event",
]

let
  model = ruleModel(caDocuments())
  codec = codecTable("LogosNS", Rules)

template holds(name: string) =
  let problems = model.checkRule(name, codec)
  for p in problems:
    checkpoint name & ": " & p
  check problems.len == 0

suite "cap.schema: the Capability Authority contract (CAPABILITY AUTHORITY §3-§9)":
  test "[CAP-0446] [CAP-0447] [CAP-0448] [CAP-0449] [CAP-0450] [CAP-0451] [CAP-0452] [CAP-0453] [CAP-0454] [CAP-0539] [CAP-0540] [CAP-0541] [CAP-0542] [CAP-0456] [CAP-0457] [CAP-0458] [CAP-0459] [CAP-0460] [CAP-0461] [CAP-0462] [CAP-0463] [CAP-0464] [CAP-0465] [CAP-0466] [CAP-0467] [CAP-0468] [CAP-0469] [CAP-0470] [CAP-0471] [CAP-0472] [CAP-0473] [CAP-0474] [CAP-0475] [CAP-0476] [CAP-0477] [CAP-0478] [CAP-0479] [CAP-0480] [CAP-0481] [CAP-0482] [CAP-0483] [CAP-0484] [CAP-0485] [CAP-0486] [CAP-0488] [CAP-0489] [CAP-0490] [CAP-0491] [CAP-0492] [CAP-0493] [CAP-0494] [CAP-0495] [TXT-0358] [TXT-0404] [TXT-0405] [TXT-0406] [TXT-0575] Appendix A is the contract: the section blocks are its excerpts, in order, and it accepts to the same root and rules":
    # [SPEC CA l.1512-1514] The appendix governs; the nine section blocks,
    # from which the types are generated, are its excerpts in the same order.
    let mirrors = repoRoot(1) / "spec" / "mirrors" / "CAP"
    proc lines(text: string): seq[string] =
      for l in text.splitLines:
        if l.strip.len > 0:
          result.add l.strip

    let appendix = readFile(mirrors / "app-a.contract.cddl")
    var body: seq[string]
    for part in [
      "3.scopes", "4.commitments", "5.evaluate", "6.grants", "7.errors", "8.events",
      "8.1.watch", "9.audit", "9.1.evidence",
    ]:
      body.add lines(readFile(mirrors / (part & ".cddl")))
    check lines(appendix) == body
    let (primary, interfaces, supporting) = caDocuments()
    let generated = acceptContractSet(
      primary, interfaces, supporting, AcceptOptions(system: true)
    ).get
    let app = acceptContractSet(
      appendix, interfaces, supporting, AcceptOptions(system: true)
    ).get
    check app.primary.root == generated.primary.root
    var a, g: seq[string]
    for d in app.primary.model.declarations:
      a.add d.name
    for d in generated.primary.model.declarations:
      g.add d.name
    check a == g and a.len > 0

  test "every rule of the contract has its test here":
    for r in model.names:
      checkpoint r
      check r in Rules
    # The codec half is exercised: every map or choice rule declared by
    # this contract has a generated type that round-trips.
    var objects = 0
    for r in Rules:
      if r in model.names and model.composite(r):
        checkpoint r
        check codec(r, model.samples(r)[0]).isSome
        inc objects
    check objects > 0

  test "[CAP-0026] the contract is the logos_capability_authority module (§3 l.145)":
    check model.moduleName == "logos_capability_authority"

  test "[CAP-0027] logos.capability_authority.decision_id (§3 l.147)":
    holds "logos.capability_authority.decision_id"

  test "[CAP-0028] logos.capability_authority.route_access (§3 l.149)":
    holds "logos.capability_authority.route_access"

  test "[CAP-0029] logos.capability_authority.execution_mode (§3 l.155)":
    holds "logos.capability_authority.execution_mode"

  test "[CAP-0030] logos.capability_authority.hosted_placement (§3 l.159)":
    holds "logos.capability_authority.hosted_placement"

  test "[CAP-0031] logos.capability_authority.artifact_id (§3 l.164)":
    holds "logos.capability_authority.artifact_id"

  test "[CAP-0032] logos.capability_authority.provider_access_scope (§3 l.166)":
    holds "logos.capability_authority.provider_access_scope"

  test "[CAP-0033] logos.capability_authority.runtime_control_scope (§3 l.182)":
    holds "logos.capability_authority.runtime_control_scope"

  test "[CAP-0034] logos.capability_authority.module_execution_scope (§3 l.194)":
    holds "logos.capability_authority.module_execution_scope"

  test "[CAP-0504] logos.capability_authority.remote_trust_scope (§3.4)":
    holds "logos.capability_authority.remote_trust_scope"

  test "[CAP-0505] logos.capability_authority.remote_binding_input (§3.7)":
    holds "logos.capability_authority.remote_binding_input"

  test "[CAP-0506] logos.capability_authority.remote_use_scope (§3.7)":
    holds "logos.capability_authority.remote_use_scope"

  test "[CAP-0507] logos.capability_authority.admission_scope (§3.6)":
    holds "logos.capability_authority.admission_scope"

  test "[CAP-0036] logos.capability_authority.permission_scope (§3 l.214)":
    holds "logos.capability_authority.permission_scope"

  test "[CAP-0037] logos.capability_authority.scope (§3 l.220)":
    holds "logos.capability_authority.scope"

  test "[CAP-0087] logos.capability_authority.commitment_retention (§4 l.431)":
    holds "logos.capability_authority.commitment_retention"

  test "[CAP-0088] logos.capability_authority.commitment_requirements (§4 l.433)":
    holds "logos.capability_authority.commitment_requirements"

  test "[CAP-0099] logos.capability_authority.timestamp (§5 l.491)":
    holds "logos.capability_authority.timestamp"

  test "[CAP-0100] logos.capability_authority.grant_id (§5 l.492)":
    holds "logos.capability_authority.grant_id"

  test "[CAP-0101] logos.capability_authority.cursor (§5 l.493)":
    holds "logos.capability_authority.cursor"

  test "[CAP-0102] logos.capability_authority.decision_result (§5 l.495)":
    holds "logos.capability_authority.decision_result"

  test "[CAP-0103] logos.capability_authority.denial_code (§5 l.497)":
    holds "logos.capability_authority.denial_code"

  test "[CAP-0104] logos.capability_authority.denial (§5 l.506)":
    holds "logos.capability_authority.denial"

  test "[CAP-0105] logos.capability_authority.evaluate_request (§5 l.511)":
    holds "logos.capability_authority.evaluate_request"

  test "[CAP-0106] logos.capability_authority.decision (§5 l.518)":
    holds "logos.capability_authority.decision"

  test "[CAP-0107] logos.capability_authority.evaluate_response (§5 l.532)":
    holds "logos.capability_authority.evaluate_response"

  test "[CAP-0123] logos.capability_authority.grant_status (§6 l.610)":
    holds "logos.capability_authority.grant_status"

  test "[CAP-0124] logos.capability_authority.grant (§6 l.622)":
    holds "logos.capability_authority.grant"

  test "[CAP-0125] logos.capability_authority.issue_grant_request (§6 l.635)":
    holds "logos.capability_authority.issue_grant_request"

  test "[CAP-0126] logos.capability_authority.issue_grant_response (§6 l.643)":
    holds "logos.capability_authority.issue_grant_response"

  test "[CAP-0127] logos.capability_authority.revoke_grant_request (§6 l.648)":
    holds "logos.capability_authority.revoke_grant_request"

  test "[CAP-0128] logos.capability_authority.revoke_grant_response (§6 l.654)":
    holds "logos.capability_authority.revoke_grant_response"

  test "[CAP-0129] logos.capability_authority.get_grant_request (§6 l.658)":
    holds "logos.capability_authority.get_grant_request"

  test "[CAP-0130] logos.capability_authority.get_grant_response (§6 l.663)":
    holds "logos.capability_authority.get_grant_response"

  test "[CAP-0131] logos.capability_authority.list_grants_request (§6 l.667)":
    holds "logos.capability_authority.list_grants_request"

  test "[CAP-0132] logos.capability_authority.list_grants_response (§6 l.675)":
    holds "logos.capability_authority.list_grants_response"

  test "[CAP-0150] logos.capability_authority.error_code (§7 l.759)":
    holds "logos.capability_authority.error_code"

  test "[CAP-0151] logos.capability_authority.error (§7 l.770)":
    holds "logos.capability_authority.error"

  test "[CAP-0158] logos.capability_authority.grant_changed_event (§8 l.826)":
    holds "logos.capability_authority.grant_changed_event"

  test "[CAP-0159] logos.capability_authority.policy_changed_event (§8 l.830)":
    holds "logos.capability_authority.policy_changed_event"

  test "[CAP-0198] logos.capability_authority.call_commitments (§9 l.1034)":
    holds "logos.capability_authority.call_commitments"

  test "[CAP-0199] logos.capability_authority.audit_record (§9 l.1041)":
    holds "logos.capability_authority.audit_record"

  test "[CAP-0200] logos.capability_authority.query_audit_request (§9 l.1142)":
    holds "logos.capability_authority.query_audit_request"

  test "[CAP-0201] logos.capability_authority.query_audit_response (§9 l.1152)":
    holds "logos.capability_authority.query_audit_response"

  test "[CAP-0217] logos.capability_authority.call_evidence_profile (§9.1 l.1273)":
    holds "logos.capability_authority.call_evidence_profile"

  test "[CAP-0218] logos.capability_authority.evidence_key_id (§9.1 l.1276)":
    holds "logos.capability_authority.evidence_key_id"

  test "[CAP-0219] logos.capability_authority.call_evidence_proofs (§9.1 l.1278)":
    holds "logos.capability_authority.call_evidence_proofs"

  test "[CAP-0220] logos.capability_authority.call_evidence_claim (§9.1 l.1283)":
    holds "logos.capability_authority.call_evidence_claim"

  test "[CAP-0322] logos.capability_authority.grant_issuer (§6 l.612)":
    holds "logos.capability_authority.grant_issuer"

  test "[CAP-0361] logos.capability_authority.watch_changes_request (§8.1 l.958)":
    holds "logos.capability_authority.watch_changes_request"

  test "[CAP-0362] logos.capability_authority.watch_changes_response (§8.1 l.962)":
    holds "logos.capability_authority.watch_changes_response"

  test "[CAP-0363] logos.capability_authority.observed_change_event (§8.1 l.966)":
    holds "logos.capability_authority.observed_change_event"
