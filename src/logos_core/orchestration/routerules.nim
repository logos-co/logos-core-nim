## The policy scopes and rules that a module needs to use another one through a
## route, in the policy's own types (DECISIONS G1422, G1539) [IMPL]: for an app's
## bridge (`bridgeneeds`), and for everyone who uses a public provider
## (`remoteneeds`).

{.push raises: [].}

import std/sequtils
import results
import logos_sdk_common/cbor
import logos_sdk_common/codegen/[bridge, common_types]
from ../authority/scopes import sortSet
import ../runtime/host_config_types

func commitment*(b: BridgeBinding): SchemaCommitment =
  SchemaCommitment(schema_root: @(b.contract))

proc asSet*[T](xs: seq[T]): seq[T] =
  ## `xs` as the policy format's sets are: strictly ascending by encoding.
  var
    sorted = xs
    last: seq[byte]
  sortSet(sorted)
  for x in sorted:
    let e = encodeCbor(toCbor(x))
    if e != last:
      result.add(x)
    last = e

func roots(xs: seq[Digest]): Opt[seq[LcnApDecl]] =
  ## The list of these declarations, in the order that `readBridge` checks and
  ## `bindingOf` makes: that of their encodings too, all being 32 bytes long.
  Opt.some(xs.mapIt(LcnApDecl(kind: LcnApDeclKind.Bstr, arm_Bstr: @it)))

proc access(
    b: BridgeBinding,
    actions: seq[LcnApActionKind],
    providers = Opt.none(LcnApSelector),
    lists = Opt.none(LcnApAccess),
): LcnApScope =
  LcnApScope(
    kind: LcnApScopeKind.lcn_Ap_provider_access,
    arm_lcn_Ap_provider_access: LcnApProviderAccess(
      contract: LcnApProviderAccessContractChoice(
        kind: LcnApProviderAccessContractChoiceKind.logos_Schema_commitment,
        arm_logos_Schema_commitment: b.commitment,
      ),
      actions: asSet(actions.mapIt(LcnApAction(kind: it))),
      providers: providers,
      access: lists,
    ),
  )

proc bindingScopes*(b: BridgeBinding, provider: LcnApSelector): seq[LcnApScope] =
  ## Scopes 2 to 4 of G1422 for `b`, whose provider the rules know as `provider`.
  let p = Opt.some(provider)
  result.add(
    b.access(
      @[LcnApActionKind.Establish_route, LcnApActionKind.Renew_route],
      p,
      Opt.some(
        LcnApAccess(
          methods: roots(b.methods),
          publish_events: roots(b.events),
          subscribe_events: roots(b.events),
        )
      ),
    )
  )
  if b.methods.len > 0:
    result.add(
      b.access(
        @[LcnApActionKind.Call], p, Opt.some(LcnApAccess(methods: roots(b.methods)))
      )
    )
  if b.events.len > 0:
    result.add(
      b.access(
        @[LcnApActionKind.Subscribe_event],
        p,
        Opt.some(LcnApAccess(subscribe_events: roots(b.events))),
      )
    )

proc discovers*(b: BridgeBinding): LcnApScope =
  ## Scope 5 of G1422 for `b`.
  b.access(@[LcnApActionKind.Discover])

proc runtimeControl*(
    methods: openArray[string], targets = Opt.none(LcnApSelector)
): LcnApScope =
  LcnApScope(
    kind: LcnApScopeKind.lcn_Ap_runtime_control,
    arm_lcn_Ap_runtime_control: LcnApRuntimeControl(
      methods: Opt.some(
        asSet(methods.mapIt(LcnApDecl(kind: LcnApDeclKind.Tstr, arm_Tstr: it)))
      ),
      targets: targets,
    ),
  )

func remoteUse*(binding: LcnApRemoteBinding): LcnApScope =
  LcnApScope(
    kind: LcnApScopeKind.lcn_Ap_remote_use,
    arm_lcn_Ap_remote_use: LcnApRemoteUse(binding: binding),
  )

proc allow*(subject: LcnApSubject, scopes: seq[LcnApScope]): LcnApRule =
  LcnApRule(
    kind: LcnApRuleKind.lcn_Ap_allow,
    arm_lcn_Ap_allow: LcnApAllow(subject: subject, scopes: asSet(scopes)),
  )

proc noControlEvent*(subject: LcnApSubject): LcnApRule =
  ## Rule 6 of G1422 for `subject`. A pattern with an empty method list and no event list
  ## matches each request for an event and none for a method (G701).
  LcnApRule(
    kind: LcnApRuleKind.lcn_Ap_deny,
    arm_lcn_Ap_deny: LcnApDeny(subject: subject, scopes: @[runtimeControl([])]),
  )

proc publishes*(b: BridgeBinding, instance: string): seq[LcnApRule] =
  ## Rule 7 of G1422 for `b`, whose provider is `instance` in the policy's own Runtime.
  ## The contract is the route's, which is the binding's own, also where the
  ## provider's is a later one that extends it.
  if b.events.len > 0:
    result.add(
      allow(
        LcnApSubject(instances: Opt.some(@[instance])),
        @[
          b.access(
            @[LcnApActionKind.Publish_event],
            lists = Opt.some(LcnApAccess(publish_events: roots(b.events))),
          )
        ],
      )
    )

{.pop.}
