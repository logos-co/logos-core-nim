## Policies for the suites of an app's bridge (DECISIONS G1422 to G1424). Each is
## made from what `bridgeNeeds` returns, with one rule for the orchestrator, and a
## case that shows what goes wrong without a rule edits that output. So the cases
## test the function's rules, not rules written beside it.

import std/[os, sequtils, strutils]
import results
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
import logos_sdk_common/codegen/[bridge, common_types, describe]
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/accept
import logos_sdk_common/testing/testdirs
import ../../src/logos_core/authority/scopes
import ../../src/logos_core/orchestration/bridgeneeds
import ../../src/logos_core/runtime/host_config_types

export bridgeneeds

proc descriptionIn*(file: string): Described =
  ## A packaged binding description of logos-sdk-common.
  let data = readFile(generatedDir / file)
  readDescription(data.toOpenArrayByte(0, data.high)).tryGet[0]

proc bound*(text: string, d: Described): BridgeBinding =
  ## `text` as `lcn-common bridge --bind` takes it, for the contract `d`.
  bindingOf(parseBind(text).tryGet, d).tryGet.binding

proc named*(text: string, descriptions: openArray[Described]): string =
  ## `text` with each commitment and declaration root of these replaced by its name.
  result = text
  for d in descriptions:
    let c = SchemaCommitment(schema_root: @(d.primary.get.root))
    result =
      result.replace(toDiag(toCbor(c)), "contract " & d.primary.get.model.namespace)
    for doc in d.documents:
      for decl in doc.model.declarations:
        result = result.replace(
          "h'" & toHex(declarationRoot(doc.model, decl)) & "'", "<" & decl.name & ">"
        )

proc shownRule*(r: LcnApRule): string =
  ## The functions make allow and deny rules; an issue rule has neither arm.
  let (kind, subject, scopes) =
    if r.kind == LcnApRuleKind.lcn_Ap_allow:
      ("allow ", r.arm_lcn_Ap_allow.subject, r.arm_lcn_Ap_allow.scopes)
    else:
      ("deny ", r.arm_lcn_Ap_deny.subject, r.arm_lcn_Ap_deny.scopes)
  result = kind & toDiag(toCbor(subject)) & "\n"
  for s in scopes:
    result.add("    " & toDiag(toCbor(s)) & "\n")

proc edited*(
    rules: seq[LcnApRule], edit: proc(r: LcnApRule): seq[LcnApRule]
): seq[LcnApRule] =
  for r in rules:
    result.add(edit(r))

proc withScopes*(
    rules: seq[LcnApRule], edit: proc(s: LcnApScope): seq[LcnApScope]
): seq[LcnApRule] =
  ## `rules` with each scope of an allow rule replaced by what `edit` makes of it;
  ## a rule left without a scope is gone.
  for r in rules:
    var x = r
    if r.kind == LcnApRuleKind.lcn_Ap_allow:
      var scopes: seq[LcnApScope]
      for s in r.arm_lcn_Ap_allow.scopes:
        scopes.add(edit(s))
      if scopes.len == 0:
        continue
      sortSet(scopes)
      x.arm_lcn_Ap_allow.scopes = scopes
    result.add(x)

func isAllow*(r: LcnApRule): bool =
  r.kind == LcnApRuleKind.lcn_Ap_allow

func allowed*(rules: seq[LcnApRule]): seq[LcnApScope] =
  ## The scopes of the allow rules in `rules`.
  for r in rules:
    if r.isAllow:
      result.add(r.arm_lcn_Ap_allow.scopes)

func has*(s: LcnApScope, action: LcnApActionKind): bool =
  ## A provider-access scope that allows `action`.
  s.kind == LcnApScopeKind.lcn_Ap_provider_access and
    s.arm_lcn_Ap_provider_access.actions.anyIt(it.kind == action)

proc without*(rules: seq[LcnApRule], action: LcnApActionKind): seq[LcnApRule] =
  ## `rules` with no scope that allows `action`.
  rules.withScopes(
    proc(s: LcnApScope): seq[LcnApScope] =
      if s.has(action):
        @[]
      else:
        @[s]
  )

proc merged*(rules: seq[LcnApRule]): seq[LcnApRule] =
  ## `rules` with the bridge's scope for a route and those for its calls and events as
  ## one: the first with every action. The authority compares each list of a request.
  rules.withScopes(
    proc(s: LcnApScope): seq[LcnApScope] =
      if s.has(LcnApActionKind.Establish_route):
        var one = s
        for a in [LcnApActionKind.Call, LcnApActionKind.Subscribe_event]:
          one.arm_lcn_Ap_provider_access.actions.add(LcnApAction(kind: a))
        sortSet(one.arm_lcn_Ap_provider_access.actions)
        @[one]
      elif s.has(LcnApActionKind.Call) or s.has(LcnApActionKind.Subscribe_event):
        @[]
      else:
        @[s]
  )

proc naming*(rules: seq[LcnApRule], provider: LcnApSelector): seq[LcnApRule] =
  ## `rules` with `provider` wherever a scope names one.
  rules.withScopes(
    proc(s: LcnApScope): seq[LcnApScope] =
      var x = s
      if s.kind == LcnApScopeKind.lcn_Ap_provider_access and
          s.arm_lcn_Ap_provider_access.providers.isSome:
        x.arm_lcn_Ap_provider_access.providers = Opt.some(provider)
      @[x]
  )

proc denying*(like: LcnApRule, scopes: seq[LcnApScope]): LcnApRule =
  ## A deny rule for the subject of `like`.
  LcnApRule(
    kind: LcnApRuleKind.lcn_Ap_deny,
    arm_lcn_Ap_deny: LcnApDeny(subject: like.arm_lcn_Ap_allow.subject, scopes: scopes),
  )

proc orchestratorRule*(
    orchestration: string, own: seq[LcnApScope], needs: seq[LcnApScope]
): LcnApRule =
  ## The orchestrator's rule: any Runtime Control method, the starts in `own`, and
  ## what a bridge's needs add to it.
  var scopes =
    @[
      LcnApScope(
        kind: LcnApScopeKind.lcn_Ap_runtime_control,
        arm_lcn_Ap_runtime_control: LcnApRuntimeControl(),
      )
    ] & own & needs
  sortSet(scopes)
  LcnApRule(
    kind: LcnApRuleKind.lcn_Ap_allow,
    arm_lcn_Ap_allow: LcnApAllow(
      subject: LcnApSubject(instances: Opt.some(@[orchestration])), scopes: scopes
    ),
  )

proc mayStart*(instances: seq[string]): LcnApScope =
  var xs = instances
  sortSet(xs)
  LcnApScope(
    kind: LcnApScopeKind.lcn_Ap_module_execution,
    arm_lcn_Ap_module_execution: LcnApModuleExecution(
      targets: LcnApSelector(instances: Opt.some(xs)),
      actions: @[
        LcnApModuleExecutionActionsLIChoice(
          kind: LcnApModuleExecutionActionsLIChoiceKind.Start
        )
      ],
    ),
  )

proc policyOf*(rules: seq[LcnApRule], validityMs = 600_000'u64): LcnAuthorityPolicy =
  var xs = rules
  sortSet(xs)
  LcnAuthorityPolicy(
    source: "bridge.test", rules: xs, decision_validity_ms: Opt.some(validityMs)
  )
