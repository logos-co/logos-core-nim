## What a module needs to use a provider that is there for everyone, on a Runtime
## that does not know the app (Open Admission: RUNTIME §9.3.9; DECISIONS G1539,
## G1542; docs/APP-BRIDGE.md) [IMPL].
##
## Two people write this down. The provider's operator makes one file with
## `publicProvider` and gives it to everyone; the same call makes the rules for
## that Runtime's own policy. The app's developer makes the app's part from the
## file with `remoteModule`. So an address, a provider's id and a key are typed
## once, and the endpoint a module connects to is, byte for byte, the one its rule
## names, without which the authority refuses it. `lcn-app-config` does both for an
## app that is not written in Nim.
##
## [IMPL-DECISION G1539] The app's policy has one rule for the module, with one
## `remote-use` scope: the other Runtime, the listener of its Runtime Control, and
## as its `admission` the provider with the listener that it is exported through.
## Two scopes with an address each, which Mutual Runtime Enrollment takes (G1424),
## are refused here (CAPABILITY-AUTHORITY §3.7). The provider's policy has, for the
## subject `admission`, which is everyone:
## 1. `admission` of that export;
## 2. the Runtime Control methods of a route, and no others;
## 3. scopes 2 to 4 of G1422: the contract's methods and events at the provider. Not
##    scope 5, `discover`: an admission names its provider, so there is nothing to
##    discover, and the answers are the same without it;
## and then rules 6 and 7 of G1422: no Runtime Control event for anybody, which
## matters most here, and `publish-event` for the provider.

{.push raises: [].}

import std/[sequtils, strutils]
import results
import logos_sdk_common/cbor
import logos_sdk_common/base/hex
import logos_sdk_common/crypto/blake3
import logos_sdk_common/codegen/[bridge, describe]
import logos_sdk_common/codegen/descnames
import ../authority/logos_capability_authority_types as ca_types
from ../authority/policy import isRuntimeIdV4, loadPolicy
import ../remote/carrier_types
from ../remote/carrier import snapshotOf
import ../runtime/host_config_types
from ../runtime/rcaddress import RemoteOpenTlsTcp
from ../transport/tls/signing import TlsRole
from ../transport/tls/trust import TrustSnapshot
from ../transport/tls/verify import checkPeer, systemClock
from ../transport/tls/x509 import readCertificate
import ../version
import ./routerules

export results, bridge

const
  PublicProviderFormat* = "logos-core-nim.public-provider.v1"
  RemoteModuleFormat* = "logos-core-nim.remote-module.v1"
  MaxRevision* = 1_000_000_000'u64 ## [IMPL] of one file
  MaxFormer* = 64 ## [IMPL] Runtimes that earlier versions of an app used

type PublicPlace* = object ## What only the provider's operator knows.
  runtime*: string ## its Runtime's `runtime_instance_id`
  instance*: string ## the provider's instance there, for that Runtime's rules
  provider*: string ## and its provider id, for everyone else
  control*: LcnApRemoteAddress ## the listener of Runtime Control
  listener*: LcnApRemoteAddress ## the one the provider is exported through
  certificate*: seq[byte] ## the Runtime's own, DER
  revision*: uint64

proc openAddress*(text: string): Result[LcnApRemoteAddress, string] =
  ## `HOST:PORT[,SERVER_NAME]` as an address of `logos.remote.open.tls-tcp`, the one
  ## profile of Open Admission this version serves.
  let
    comma = text.find(',')
    place =
      if comma < 0:
        text
      else:
        text[0 ..< comma]
    colon = place.rfind(':')
  template refuse() =
    return err("an address is HOST:PORT or HOST:PORT,SERVER_NAME, not " & shown(text))

  if colon < 1 or comma == text.high:
    refuse()
  let digits = place[colon + 1 .. ^1]
  if digits.len notin 1 .. 5 or not digits.allCharsInSet({'0' .. '9'}) or
      digits[0] == '0':
    refuse()
  var port = 0
  for c in digits:
    port = port * 10 + (ord(c) - ord('0'))
  if port > int(high(uint16)):
    refuse()
  ok(
    LcnApRemoteAddress(
      kind: LcnApRemoteAddressKind.Tls_tcp,
      arm_Tls_tcp: LcnApRemoteAddressARTlsTcpMap(
        profile: RemoteOpenTlsTcp,
        host: place[0 ..< colon],
        port: uint16(port),
        server_name:
          if comma < 0:
            Opt.none(string)
          else:
            Opt.some(text[comma + 1 .. ^1]),
      ),
    )
  )

func profile(a: LcnApRemoteAddress): string =
  case a.kind
  of LcnApRemoteAddressKind.Tls_tcp: a.arm_Tls_tcp.profile
  of LcnApRemoteAddressKind.Quic: a.arm_Quic.profile

proc trustOf(
    p: LcnPublicProvider, former: openArray[LcnPublicProvider] = []
): Result[tuple[bytes: seq[byte], read: TrustSnapshot], string] =
  ## The trust snapshot that holds `p`'s Runtime as a target under Open Admission: its
  ## certificate is its own trust anchor (G324), named as the reference daemon names
  ## one. The Runtimes of `former` are in it as revoked: a Runtime that once took an
  ## enrollment does not start with a snapshot that leaves it out (G408).
  let cert = readCertificate(p.certificate).valueOr:
    return err("the certificate: " & error)
  let anchor = toHex(blake3(p.certificate))
  var m = LcnRchSnapshot(
    revision: p.revision,
    anchors: @[LcnRchAnchor(id: anchor, certificate: p.certificate)],
    records: @[
      LcnRchRecord(
        runtime_instance_id: p.runtime_instance_id,
        profile: Opt.some(RemoteOpenTlsTcp),
        revision: p.revision,
        status: LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Active),
        anchor: Opt.some(anchor),
        keys: @[cert.spki],
      )
    ],
  )
  for x in former:
    if m.records.anyIt(it.runtime_instance_id == x.runtime_instance_id):
      return err(
        "two of the files are of the Runtime " & x.runtime_instance_id &
          ": a former one is of a Runtime that the app no longer uses"
      )
    let revoked = x.revision + 1
    m.records.add(
      LcnRchRecord(
        runtime_instance_id: x.runtime_instance_id,
        profile: Opt.some(RemoteOpenTlsTcp),
        revision: revoked,
        status: LcnRchRecordStatusChoice(kind: LcnRchRecordStatusChoiceKind.Revoked),
      )
    )
    # [IMPL-DECISION G1539] The sum of the enrollments' revisions. It goes up with each
    # new file, as long as every former one is given, so nobody counts it by hand.
    m.revision += revoked
  let read = ?snapshotOf(m)
  ok(
    (
      ?LcnRchMessage(kind: LcnRchMessageKind.lcn_Rch_snapshot, arm_lcn_Rch_snapshot: m).encode(),
      read,
    )
  )

proc loads(rules: seq[LcnApRule]): Result[void, string] =
  ## Whether a policy with these rules loads.
  discard
    ?loadPolicy(?LcnAuthorityPolicy(source: "lcn-app-config", rules: rules).encode())
  ok()

func bindingInput(p: LcnPublicProvider): LcnApRemoteBinding =
  LcnApRemoteBinding(
    runtime_instance_id: p.runtime_instance_id,
    address: p.control,
    admission:
      Opt.some(LcnApExportReference(listener: p.listener, provider: p.provider)),
  )

# The provider's file ---------------------------------------------------------------

proc checkFields(p: LcnPublicProvider): Result[void, string] =
  if not isRuntimeIdV4(p.runtime_instance_id):
    return err("the Runtime's id is not a lowercase UUID version 4")
  if p.revision notin 1'u64 .. MaxRevision:
    return err("the revision is not in 1 .. " & $MaxRevision)
  for (what, a) in [("Runtime Control", p.control), ("the provider", p.listener)]:
    if a.profile != RemoteOpenTlsTcp:
      return err(
        "the address of " & what & " is of the profile " & shown(a.profile) & ", not " &
          RemoteOpenTlsTcp
      )
  ok()

proc check(p: LcnPublicProvider): Result[void, string] =
  ?checkFields(p)
  # [IMPL-DECISION G1542] The check that an app's Runtime makes when it connects, so
  # that a certificate which no app accepts never leaves the operator's machine.
  let trust = ?trustOf(p)
  checkPeer(
    trust.read,
    @[p.certificate],
    tlsServer,
    p.runtime_instance_id,
    systemClock()(),
    RemoteOpenTlsTcp,
  ).isOkOr:
    return err("no app would accept the certificate: " & error.reason)
  ok()

proc encodeProvider*(p: LcnPublicProvider): Result[seq[byte], string] =
  ## [IMPL-DECISION G1542] The provider's file, checked.
  ?check(p)
  p.encode()

proc readPublicProvider*(
    data: openArray[byte], former = false
): Result[LcnPublicProvider, string] =
  ## [IMPL-DECISION G1542] The provider's file `data`. The certificate of a `former`
  ## one may have ended: nobody connects with it any more.
  let v = decodeCbor(data).valueOr:
    return err("not a public provider's file: " & $error)
  let format = v.lookup("format")
  if v.kind != ckMap or format.isNone or format.get.kind != ckText or
      format.get.text != PublicProviderFormat:
    return err("not a public provider's file of format " & PublicProviderFormat)
  let p = ?LcnPublicProvider.fromCbor(v)
  if former:
    ?checkFields(p)
  else:
    ?check(p)
  ok(p)

type Offered* = object ## What `publicProvider` makes.
  file*: LcnPublicProvider ## for everyone
  rules*: seq[LcnApRule] ## for the provider's own Runtime
  leftOut*: seq[string]
    ## the contract's methods with a marked payload, which no route to another
    ## Runtime carries [SPEC RUNTIME §9.3.8]

proc publicProvider*(
    d: Described, ask: BindRequest, at: PublicPlace
): Result[Offered, string] =
  ## [IMPL-DECISION G1539, G1542] The provider's file, and the rules with which its
  ## Runtime lets everyone use the methods and events of `d` that `ask` names.
  if not d.acceptsAdmissionReference:
    return err(
      "the description of " & ask.path & " does not say accepts_admission_reference, " &
        "so its Runtime refuses everyone that it does not know: build the module with it " &
        "(lcn-common describe --accepts-admission-reference)"
    )
  if at.instance.len notin 1 .. 128:
    return err("the provider's instance is not an instance id of 1 to 128 bytes")
  var far = ask
  far.reach = reachOpenAdmission
  let (b, leftOut) = ?bindingOf(far, d)
  var made = Offered(
    file: LcnPublicProvider(
      runtime_instance_id: at.runtime,
      control: at.control,
      listener: at.listener,
      provider: at.provider,
      contract: b.commitment,
      certificate: at.certificate,
      revision: at.revision,
    ),
    leftOut: leftOut,
  )
  discard ?encodeProvider(made.file)
  let everyone = LcnApSubject(admission: Opt.some(true))
  let admission = LcnApScope(
    kind: LcnApScopeKind.lcn_Ap_admission,
    arm_lcn_Ap_admission: LcnApAdmission(
      `export`: LcnApExportReference(listener: at.listener, provider: at.provider)
    ),
  )
  made.rules = asSet(
    @[
      allow(
        everyone,
        @[admission, runtimeControl(BridgeRouteMethods)] &
          b.bindingScopes(LcnApSelector(instances: Opt.some(@[at.instance]))),
      ),
      noControlEvent(everyone),
    ] & b.publishes(at.instance)
  )
  ?loads(made.rules)
  ok(made)

# The app's part --------------------------------------------------------------------

proc remoteModule*(
    p: LcnPublicProvider, instance: string, former: openArray[LcnPublicProvider] = []
): Result[LcnRemoteModule, string] =
  ## [IMPL-DECISION G1539] What an app's configuration needs for its module
  ## `instance`, which uses `p`. `former` has the last file of each other Runtime whose
  ## provider an earlier version of the app used: without them the app does not start on
  ## a device that ran that version (`trustOf`).
  if instance.len notin 1 .. 128:
    return err("the module's instance is not an instance id of 1 to 128 bytes")
  if former.len > MaxFormer:
    return err("more than " & $MaxFormer & " former files")
  ?check(p)
  let binding = p.bindingInput
  let rules =
    @[allow(LcnApSubject(instances: Opt.some(@[instance])), @[remoteUse(binding)])]
  ?loads(rules)
  # The bytes that a module gives to connect_remote are those of the same value, as
  # the contract of the Capability Authority has it.
  let endpoint =
    ?ca_types.LogosNSCapabilityAuthorityRemoteBindingInput.fromCbor(toCbor(binding))
  let snapshot = ?trustOf(p, former)
  let encoded = ?ca_types.encode(endpoint)
  let made = LcnRemoteModule(
    core_version: CoreVersion,
    core_revision:
      if CoreRevision.len > 0:
        Opt.some(CoreRevision)
      else:
        Opt.none(string),
    rules: rules,
    snapshot: snapshot.bytes,
    endpoint: encoded,
  )
  discard ?made.encode()
  ok(made)

{.pop.}
