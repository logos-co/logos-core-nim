## What a module needs to use a provider for everyone (DECISIONS G1539, G1542;
## `orchestration/remoteneeds`, `lcn-app-config public-provider` and `remote-module`),
## without a Runtime: the rules of both sides exactly, as text beside the contract's own
## names, the two files, and the refusals. That the rules work, and that each of them is
## needed, is `test_remote_inproc`'s to show, with two Runtimes.

import std/[os, sequtils, strutils]
import unittest2
import results
import logos_sdk_common/cbor
import logos_sdk_common/codegen/[bridge, common_types, describe]
import logos_sdk_common/testing/[repopaths, testdirs]
import ../src/lcn_app_config
import ../src/logos_core/authority/policy
import ../src/logos_core/authority/logos_capability_authority_types as ca_types
import ../src/logos_core/orchestration/[bridgeneeds, remoteneeds]
import ../src/logos_core/remote/[carrier, carrier_types]
import ../src/logos_core/runtime/[host_config_types, remotepersist]
import ../src/logos_core/testing/tls_fixtures
import ../src/logos_core/transport/tls/trust
import ../src/logos_core/version
import ./support/bridgepolicy

const
  Runtime1 = "1b1b1b1b-0000-4000-8000-00000000000b"
  Runtime2 = "2c2c2c2c-0000-4000-8000-00000000000c"
  Runtime3 = "3d3d3d3d-0000-4000-8000-00000000000d"
  Provider = "p-5f0c"
  Open = "logos.remote.open.tls-tcp"

let work =
  scratchBase(repoRoot(1) / "build") / ("remote_needs" & $getCurrentProcessId())
removeDir(work)
createDir(work)

proc bytesOf(s: string): seq[byte] =
  @(s.toOpenArrayByte(0, s.high))

proc opted(file: string): Described =
  ## A packaged description, of a provider that takes callers it does not know.
  result = descriptionIn(file)
  result.acceptsAdmissionReference = true

let
  meter = opted("meter_module.lcnbd")
  party = newParty(Runtime1)
  control = openAddress("provider.example:7001").tryGet
  listener = openAddress("provider.example:7002,meter.example").tryGet

proc place(): PublicPlace =
  PublicPlace(
    runtime: Runtime1,
    instance: "meter-1",
    provider: Provider,
    control: control,
    listener: listener,
    certificate: party.cert,
    revision: 1,
  )

proc ask(bindText = "provider=meter.lcnbd"): BindRequest =
  parseBind(bindText).tryGet

func withCertificate(p: LcnPublicProvider, owner: Party): LcnPublicProvider =
  result = p
  result.runtime_instance_id = owner.id
  result.certificate = owner.cert

proc refusalOf[T](r: Result[T, string]): string =
  check r.isErr
  if r.isErr: r.error else: ""

proc rulesText(rules: seq[LcnApRule]): string =
  named(rules.mapIt(shownRule(it)).join(""), [meter])

const
  ControlAddress =
    """{"host": "provider.example", "port": 7001, "profile": "logos.remote.open.tls-tcp", "transport": "tls-tcp"}"""
  ListenerAddress =
    """{"host": "provider.example", "port": 7002, "profile": "logos.remote.open.tls-tcp", "server_name": "meter.example", "transport": "tls-tcp"}"""
  AppRule =
    "allow {\"instances\": [\"relay-1\"]}\n    {\"binding\": {\"address\": " &
    ControlAddress & ", \"admission\": {\"listener\": " & ListenerAddress &
    ", \"provider\": \"" & Provider & "\"}, \"runtime_instance_id\": \"" & Runtime1 &
    "\"}, \"kind\": \"remote-use\"}\n"

suite "public provider: its file and its Runtime's rules (DECISIONS G1539, G1542)":
  test "the rules for everyone are exactly these":
    let path = repoRoot(1) / "tests" / "golden" / "public_provider_rules.txt"
    let text = rulesText(publicProvider(meter, ask(), place()).tryGet.rules)
    if text != readFile(path):
      writeFile(work / "public_provider_rules.txt", text)
      checkpoint("the new text is in " & work / "public_provider_rules.txt")
    check text == readFile(path)

  test "an empty list takes none, and a policy loads with a method alone or an event alone":
    for (text, calls, publishes) in [
      ("provider=x,methods=read,events=", true, false),
      ("provider=x,methods=,events=meter.changed_event", false, true),
    ]:
      let made = publicProvider(meter, ask(text), place()).tryGet
      check made.rules.allowed.anyIt(it.has(LcnApActionKind.Call)) == calls
      check made.rules.allowed.anyIt(it.has(LcnApActionKind.Publish_event)) == publishes
      check made.rules.allowed.anyIt(it.has(LcnApActionKind.Subscribe_event)) ==
        publishes
      check loadPolicy(policyOf(made.rules).encode.tryGet).isOk

  test "the file holds what an app needs, without the instance, and reads back":
    let made = publicProvider(meter, ask(), place()).tryGet
    let bytes = encodeProvider(made.file).tryGet
    check readPublicProvider(bytes).tryGet.encode == made.file.encode
    check made.file.runtime_instance_id == Runtime1
    check made.file.provider == Provider
    check made.file.contract.schema_root == @(meter.primary.get.root)
    check made.file.certificate == party.cert
    check "meter-1" notin toDiag(toCbor(made.file))
    # The bridge's reader and this one do not take each other's files.
    check "not a provider file" in bridgeneeds.readProvider(bytes).refusalOf
    check PublicProviderFormat in
      readPublicProvider(encodeCbor(cborMap((cbor("format"), cbor(AppProviderFormat))))).refusalOf
    check "not a public provider's file" in readPublicProvider([0xff'u8]).refusalOf

  test "a method with a marked payload is left out and named; asked for, it is refused":
    let ledger = opted("ledger_module.lcnbd")
    let made = publicProvider(ledger, ask(), place()).tryGet
    check made.leftOut == @["seal"]
    check made.rules.allowed.anyIt(it.has(LcnApActionKind.Call))
    check "seal has a marked payload" in
      publicProvider(ledger, ask("provider=x,methods=seal"), place()).refusalOf

  test "a provider that does not take unknown callers is refused, with how to build it":
    check "--accepts-admission-reference" in
      publicProvider(descriptionIn("meter_module.lcnbd"), ask(), place()).refusalOf

  test "a place that no app could use is refused, naming what is wrong":
    template refused(edit: untyped): string =
      block:
        var at {.inject.} = place()
        edit
        publicProvider(meter, ask(), at).refusalOf

    let noId = refused:
      at.runtime = "b"
    check "UUID" in noId
    let noInstance = refused:
      at.instance = ""
    check "instance" in noInstance
    let noProvider = refused:
      at.provider = ""
    check noProvider.len > 0
    for other in ["logos.remote.tls-tcp", "logos.remote.open.quic"]:
      let control = refused:
        at.control.arm_Tls_tcp.profile = other
      check Open in control and "Runtime Control" in control
      let listener = refused:
        at.listener.arm_Tls_tcp.profile = other
      check Open in listener and "the provider" in listener
    for other in [0'u64, MaxRevision + 1]:
      let revision = refused:
        at.revision = other
      check "revision" in revision

  test "a certificate that no app would accept is refused here, before anybody gets the file":
    proc refused(cert: seq[byte]): string =
      var at = place()
      at.certificate = cert
      publicProvider(meter, ask(), at).refusalOf

    let
      old =
        newParty(Runtime1, notBefore = nowPosix() - 7200, notAfter = nowPosix() - 60)
      early = newParty(Runtime1, notBefore = nowPosix() + 86400)
      client = newParty(Runtime1, extendedKeyUsage = "clientAuth")
    check "validity" in refused(old.cert)
    check "validity" in refused(early.cert)
    check "extended key usage" in refused(client.cert)
    check "extension" in refused(withCriticalExtension(party))
    check "certificate" in refused(@[1'u8, 2, 3])

  test "an address is HOST:PORT, with a server name after a comma":
    for (text, host, port, name) in [
      ("provider.example:7001", "provider.example", 7001'u16, ""),
      ("203.0.113.7:65535,meter.example", "203.0.113.7", 65535'u16, "meter.example"),
      ("[2001:db8::1]:443", "[2001:db8::1]", 443'u16, ""),
    ]:
      let a = openAddress(text).tryGet.arm_Tls_tcp
      check a.host == host and a.port == port and a.profile == Open
      check a.server_name.get("") == name
    for text in [
      "", "provider.example", ":7001", "provider.example:", "provider.example:0",
      "provider.example:07001", "provider.example:65536", "provider.example:7001,",
      "provider.example:70a",
    ]:
      check "HOST:PORT" in openAddress(text).refusalOf

suite "remote module: what the app's configuration needs (DECISIONS G1539)":
  let file = publicProvider(meter, ask(), place()).tryGet.file

  test "one rule, whose remote-use is the endpoint byte for byte":
    let needs = remoteModule(file, "relay-1").tryGet
    check needs.rules.len == 1
    let r = needs.rules[0]
    check shownRule(r) == AppRule
    let binding = r.arm_lcn_Ap_allow.scopes[0].arm_lcn_Ap_remote_use.binding
    check needs.endpoint == encodeCbor(toCbor(binding))
    check ca_types.LogosNSCapabilityAuthorityRemoteBindingInput.decode(needs.endpoint).isOk
    check loadPolicy(policyOf(needs.rules).encode.tryGet).isOk
    check needs.core_version == CoreVersion
    check LcnRemoteModule.decode(needs.encode.tryGet).tryGet.encode == needs.encode

  proc trustIn(needs: LcnRemoteModule): TrustSnapshot =
    let m = LcnRchMessage.decode(needs.snapshot).tryGet
    carrier.snapshotOf(m.arm_lcn_Rch_snapshot).tryGet

  proc fileOf(p: Party, revision = 1'u64): LcnPublicProvider =
    var at = place()
    at.runtime = p.id
    at.certificate = p.cert
    at.revision = revision
    publicProvider(meter, ask(), at).tryGet.file

  test "the snapshot trusts that Runtime as a target for everyone, and nothing else":
    let t = remoteModule(file, "relay-1").tryGet.trustIn
    check t.anchorRevision == 1 and t.anchorCount == 1 and t.recordCount == 1
    check t.runtimes(Open) == @[Runtime1]
    check t.runtimes(TlsTcpProfile).len == 0
    let record = t.record(Runtime1, Open).get
    check record.spkis == @[party.spki] and record.revision == 1
    check t.anchor(record.anchor) == Opt.some(party.cert)

  test "an app whose versions go from one provider to the next starts on the same store each time; without the former file it does not":
    let
      store = work / "store" # the first start makes it, private
      renewed = newParty(Runtime1)
      other = newParty(Runtime2)
      third = newParty(Runtime3)
      versions = [
        remoteModule(file, "relay-1"),
        remoteModule(fileOf(renewed, 2), "relay-1"), # another certificate
        remoteModule(fileOf(other), "relay-1", [fileOf(renewed, 2)]), # another Runtime
        remoteModule(fileOf(third), "relay-1", [fileOf(renewed, 2), fileOf(other)]),
      ]
      used = [Runtime1, Runtime1, Runtime2, Runtime3]
    var last = 0'u64
    for i, v in versions:
      checkpoint("version " & $(i + 1))
      for start in 1 .. 2:
        let plan = planTrustMark(
          store, v.tryGet.snapshot, storeNew = i == 0 and start == 1
        ).tryGet
        check plan.effectiveOpenTrusted == @[used[i]]
        check plan.effectiveEnrolled.len == 0
        check commitTrustMark(store, plan).isOk
      let revision = v.tryGet.trustIn.anchorRevision
      check revision > last
      last = revision
    # What the former files are for, and the earlier version over the later one.
    let alone = remoteModule(fileOf(third, 9), "relay-1").tryGet
    check "missing from snapshot" in
      planTrustMark(store, alone.snapshot, storeNew = false).refusalOf
    check planTrustMark(store, versions[2].tryGet.snapshot, storeNew = false).isErr

  test "a former file of the Runtime in use is refused; one whose certificate has ended is not":
    check Runtime1 in remoteModule(file, "relay-1", [file]).refusalOf
    let ended = fileOf(party).withCertificate(
        newParty(Runtime2, notBefore = nowPosix() - 7200, notAfter = nowPosix() - 60)
      )
    check readPublicProvider(ended.encode.tryGet).isErr
    let former = readPublicProvider(ended.encode.tryGet, former = true).tryGet
    check remoteModule(file, "relay-1", [former]).isOk

  test "an instance id that is none is refused":
    check "instance" in remoteModule(file, "").refusalOf
    check "instance" in remoteModule(file, 'x'.repeat(129)).refusalOf

  test "docs/APP-BRIDGE.md carries the schema verbatim":
    let repo = repoRoot(1)
    let schema = readFile(repo / "src/logos_core/orchestration/app_remote.cddl")
    check ("```cddl\n" & schema & "```") in readFile(repo / "docs" / "APP-BRIDGE.md")

suite "lcn-app-config public-provider and remote-module (DECISIONS G1539, G1542)":
  let
    description = work / "meter.lcnbd"
    certificate = work / "cert.der"
  writeFile(description, describe(meter).tryGet)
  writeFile(certificate, party.cert)

  proc asked(): PublicAsk =
    PublicAsk(
      runtime: Runtime1,
      instance: "meter-1",
      provider: Provider,
      control: "provider.example:7001",
      listener: "provider.example:7002,meter.example",
      certificate: certificate,
    )

  test "the operator's file, then the app's: both are the functions' results, and the text has the rules":
    let
      provider = work / "meter.provider"
      output = work / "relay.cbor"
      rules = work / "rules"
    var a = asked()
    a.rules = rules
    a.revision = "3"
    let said = publicProviderCmd(description, a, provider).tryGet
    var at = place()
    at.revision = 3
    let made = publicProvider(meter, ask(), at).tryGet
    check bytesOf(readFile(provider)) == encodeProvider(made.file).tryGet
    check "note:" notin said and "revision         3" in said
    check "for everyone" in said and "Open Admission on" in said
    for i, r in made.rules:
      check toDiag(toCbor(r)) in said
      check bytesOf(readFile(rules / "rule-" & $(i + 1) & ".cbor")) ==
        encodeCbor(toCbor(r))
    check toSeq(walkDir(rules)).len == made.rules.len
    # A second run does not mix its rules with the first one's.
    check "not empty" in publicProviderCmd(description, a, provider).refusalOf

    let text = remoteModuleCmd(provider, "relay-1", @[], output).tryGet
    check bytesOf(readFile(output)) ==
      remoteModule(made.file, "relay-1").tryGet.encode.tryGet
    check Provider in text and "no longer used" notin text
    check "no key and no certificate" in text
    # The app's next version uses another Runtime's provider.
    let next = work / "next.provider"
    var b = asked()
    b.runtime = Runtime2
    check publicProviderCmd(description, b, next).isOk
    let after = remoteModuleCmd(next, "relay-1", @[provider], output).tryGet
    check "no longer used   " & Runtime1 in after
    check Runtime2 in remoteModuleCmd(next, "relay-1", @[next], output).refusalOf

  test "a list of methods or events is taken, an empty one too":
    let provider = work / "narrow.provider"
    var a = asked()
    a.methods = Opt.some("read")
    a.events = Opt.some("")
    let said = publicProviderCmd(description, a, provider).tryGet
    check "publish-event" notin said
    a.methods = Opt.some("nothing")
    check "nothing" in publicProviderCmd(description, a, provider).refusalOf

  test "a wrong file or option is refused, naming it":
    let output = work / "none.cbor"
    check "missing.lcnbd" in
      publicProviderCmd(work / "missing.lcnbd", asked(), output).refusalOf
    check certificate in publicProviderCmd(certificate, asked(), output).refusalOf
    for (option, edit) in {
      "--runtime": (
        proc(a: var PublicAsk) =
          a.runtime = ""
      ),
      "--instance": (
        proc(a: var PublicAsk) =
          a.instance = ""
      ),
      "--provider": (
        proc(a: var PublicAsk) =
          a.provider = ""
      ),
      "--control": (
        proc(a: var PublicAsk) =
          a.control = "nowhere"
      ),
      "--listener": (
        proc(a: var PublicAsk) =
          a.listener = "nowhere"
      ),
      "--certificate": (
        proc(a: var PublicAsk) =
          a.certificate = ""
      ),
      "--revision": (
        proc(a: var PublicAsk) =
          a.revision = "-1"
      ),
    }:
      var a = asked()
      edit(a)
      check option in publicProviderCmd(description, a, output).refusalOf
    check "--instance" in remoteModuleCmd(description, "", @[], output).refusalOf
    check description in remoteModuleCmd(description, "r", @[], output).refusalOf
    check not fileExists(output)
