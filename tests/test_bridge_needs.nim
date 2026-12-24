## What an app's configuration needs for its bridge (DECISIONS G1422 to G1424;
## `orchestration/bridgeneeds`, `lcn-app-config`), without a Runtime: the rules exactly,
## as text beside each contract's own names, the refusals, and the provider file. That
## the rules work is `test_bridge_rules`' to show and, for a facade, `test_remote_inproc`'s.

import std/[algorithm, os, sequtils, strutils]
import unittest2
import results
import logos_sdk_common/base/hex
import logos_sdk_common/cbor
import logos_sdk_common/codegen/[bridge, common_types, describe]
import logos_sdk_common/hash/hashinput
import logos_sdk_common/iface/accept
import logos_sdk_common/testing/[repopaths, testdirs]
import ../src/lcn_app_config
import ../src/logos_core/authority/[policy, scopes]
import ../src/logos_core/runtime/[host_config, host_config_types]
import ../src/logos_core/version
import ./support/bridgepolicy

const
  AppRuntime = "0a0a0a0a-0000-4000-8000-00000000000a"
  Runtime1 = "1b1b1b1b-0000-4000-8000-00000000000b"
  Runtime2 = "2c2c2c2c-0000-4000-8000-00000000000c"

let work =
  scratchBase(repoRoot(1) / "build") / ("bridge_needs" & $getCurrentProcessId())
removeDir(work)
createDir(work)

proc bytesOf(s: string): seq[byte] =
  @(s.toOpenArrayByte(0, s.high))

proc address(
    port: uint16,
    host = "provider.example",
    server = Opt.none(string),
    profile = "logos.remote.tls-tcp",
): LcnApRemoteAddress =
  LcnApRemoteAddress(
    kind: LcnApRemoteAddressKind.Tls_tcp,
    arm_Tls_tcp: LcnApRemoteAddressARTlsTcpMap(
      host: host, port: port, server_name: server, profile: profile
    ),
  )

proc providerFile(
    runtime = Runtime1,
    instance = "ledger-1",
    control = address(7001),
    listener = address(7002),
    module = Opt.none(string),
): LcnAppProvider =
  LcnAppProvider(
    runtime_instance_id: runtime,
    instance: instance,
    module: module,
    control: control,
    listener: listener,
  )

let
  meterDescription = descriptionIn("meter_module.lcnbd")
  ledgerDescription = descriptionIn("ledger_module.lcnbd")
  probeDescription = descriptionIn("conform_probe.lcnbd") # an interface
  meterAll = bound("meter=x", meterDescription)
  ledgerFar = bound("ledger=x,reach=facade", ledgerDescription)

proc bridgeOf(
    bindings: openArray[BridgeBinding], runtimeControl: seq[string] = @[]
): Bridge =
  makeBridge("app_bridge", @bindings, runtimeControl).tryGet

proc place(
    providers: openArray[BridgeProvider], runtime = AppRuntime, instance = "bridge"
): BridgePlace =
  BridgePlace(instance: instance, runtime: runtime, providers: @providers)

proc refusalOf[T](r: Result[T, string]): string =
  check r.isErr
  if r.isErr: r.error else: ""

# The rules as text --------------------------------------------------------------------

proc named(text: string): string =
  ## `text` with each commitment and declaration root replaced by its name.
  result = text
  for d in [meterDescription, ledgerDescription, probeDescription]:
    let c = SchemaCommitment(schema_root: @(d.primary.get.root))
    result =
      result.replace(toDiag(toCbor(c)), "contract " & d.primary.get.model.namespace)
    for doc in d.documents:
      for decl in doc.model.declarations:
        result = result.replace(
          "h'" & toHex(declarationRoot(doc.model, decl)) & "'", "<" & decl.name & ">"
        )

proc shownNeeds(n: LcnAppBridge): string =
  ## Without the version and revision, which are the build's.
  proc rule(r: LcnApRule): string =
    # The function makes allow and deny rules; an issue rule has neither arm.
    let (kind, subject, scopes) =
      if r.isAllow:
        ("allow ", r.arm_lcn_Ap_allow.subject, r.arm_lcn_Ap_allow.scopes)
      else:
        ("deny ", r.arm_lcn_Ap_deny.subject, r.arm_lcn_Ap_deny.scopes)
    result = kind & toDiag(toCbor(subject)) & "\n"
    for s in scopes:
      result.add("    " & toDiag(toCbor(s)) & "\n")

  var text = "module " & toDiag(toCbor(n.module)) & "\n"
  text.add("orchestrator_default " & toDiag(toCbor(n.orchestrator_default)) & "\n")
  text.add("orchestrator_scope " & toDiag(toCbor(n.orchestrator_scope)) & "\n")
  for f in n.facades.get(@[]):
    text.add("facade " & toDiag(toCbor(f)) & "\n")
  for r in n.rules:
    text.add(rule(r))
  for o in n.operators.get(@[]):
    text.add("operator of " & o.runtime_instance_id & "\n")
    for r in o.rules:
      text.add("  " & rule(r))
    text.add("  optional\n")
    for r in o.optional:
      text.add("  " & rule(r))
  named(text)

proc goldenNeeds(): LcnAppBridge =
  ## A provider in the app's Runtime, two behind facades to one other Runtime, and a
  ## Runtime Control method of the app's.
  bridgeNeeds(
    bridgeOf(
      [
        meterAll,
        ledgerFar,
        bound("probe=x,reach=facade,methods=counts,events=", probeDescription),
      ],
      runtimeControl = @["list_modules"],
    ),
    place(
      [
        localProvider("meter", "meter-1"),
        # The app's own name for the facade; the target has the other Runtime's.
        facadeProvider(
          "ledger", "far_ledger", providerFile(module = Opt.some("ledger_module"))
        ),
        facadeProvider(
          "probe",
          "conform_probe_module",
          providerFile(instance = "probe-1", listener = address(7001)),
        ),
      ]
    ),
  ).tryGet

suite "app bridge: what its configuration needs (DECISIONS G1422, G1424)":
  test "the rules and entries are exactly these":
    let path = repoRoot(1) / "tests" / "golden" / "app_bridge_needs.txt"
    let text = shownNeeds(goldenNeeds())
    if text != readFile(path):
      writeFile(work / "app_bridge_needs.txt", text)
      checkpoint("the new text is in " & work / "app_bridge_needs.txt")
    check text == readFile(path)

  test "the committed bridge file of logos-sdk-common gives rules that a policy loads":
    # Its binding with the reach open-admission is refused by name; the rest is not.
    let golden =
      readBridge(bytesOf(readFile(generatedDir / "app_bridge.bridge"))).tryGet
    let open = golden.bindings.filterIt(it.reach == reachOpenAdmission)
    check open.len == 1
    let providers = @[
      localProvider("meter", "meter-1"),
      localProvider("probe", "probe-1"),
      localProvider("sensor", "sensor-1"),
      facadeProvider("ledger", "ledger_module", providerFile()),
    ]
    let refused = bridgeNeeds(golden, place(providers)).refusalOf
    check open[0].alias in refused and "open-admission" in refused
    var rest = golden
    rest.bindings.keepItIf(it.reach != reachOpenAdmission)
    let needs = bridgeNeeds(rest, place(providers)).tryGet
    check loadPolicy(policyOf(needs.rules).encode.tryGet, NoProfile, AppRuntime).isOk
    for o in needs.operators.get:
      check loadPolicy(
        policyOf(o.rules & o.optional).encode.tryGet, NoProfile, o.runtime_instance_id
      ).isOk

  test "the result holds the library's version, and reads back as its format":
    let needs = goldenNeeds()
    check needs.core_version == CoreVersion
    check LcnAppBridge.decode(needs.encode.tryGet).tryGet.encode == needs.encode

  test "a binding without methods has no scope for a call, and one without events none for events":
    for (text, methods, events) in [
      ("meter=x", true, true),
      ("meter=x,methods=", false, true),
      ("meter=x,events=", true, false),
    ]:
      checkpoint(text)
      let rules = bridgeNeeds(
        bridgeOf([bound(text, meterDescription)]),
        place([localProvider("meter", "meter-1")]),
      ).tryGet.rules
      let scopes = rules.allowed
      check scopes.anyIt(it.has(LcnApActionKind.Call)) == methods
      check scopes.anyIt(it.has(LcnApActionKind.Subscribe_event)) == events
      check scopes.anyIt(it.has(LcnApActionKind.Publish_event)) == events

  test "docs/APP-BRIDGE.md carries the schema verbatim":
    let repo = repoRoot(1)
    let schema = readFile(repo / "src/logos_core/orchestration/app_bridge.cddl")
    check ("```cddl\n" & schema & "```") in readFile(repo / "docs" / "APP-BRIDGE.md")

  test "one address needs one scope; two providers behind it do not repeat it":
    proc uses(n: LcnAppBridge): seq[LcnApScope] =
      n.rules.allowed.filterIt(it.kind == LcnApScopeKind.lcn_Ap_remote_use)

    let same = providerFile(listener = address(7001))
    check bridgeNeeds(
      bridgeOf([ledgerFar]), place([facadeProvider("ledger", "ledger_module", same)])
    ).tryGet.uses.len == 1
    # Another server name is another address.
    let named = providerFile(
      control = address(7001),
      listener = address(7001, server = Opt.some("runtime.example")),
    )
    check bridgeNeeds(
      bridgeOf([ledgerFar]), place([facadeProvider("ledger", "ledger_module", named)])
    ).tryGet.uses.len == 2
    check goldenNeeds().uses.len == 2

  test "each other Runtime's operator gets the rules for its own providers":
    let needs = bridgeNeeds(
      bridgeOf(
        [ledgerFar, bound("probe=x,reach=facade,methods=counts", probeDescription)]
      ),
      place(
        [
          facadeProvider("ledger", "ledger_module", providerFile(runtime = Runtime2)),
          facadeProvider(
            "probe", "conform_probe_module", providerFile(instance = "probe-1")
          ),
        ]
      ),
    ).tryGet
    let o = needs.operators.get
    check o.mapIt(it.runtime_instance_id) == @[Runtime1, Runtime2]
    let first = named(o[0].rules.mapIt(toDiag(toCbor(it))).join)
    let second = named(o[1].rules.mapIt(toDiag(toCbor(it))).join)
    check "contract conform_probe" in first and "ledger" notin first
    check "contract ledger" in second and "conform_probe" notin second
    # What the app may read of a provider's state is held to that provider.
    check "probe-1" in first and "ledger-1" notin first
    for (i, own, other) in [(0, "probe-1", "ledger-1"), (1, "ledger-1", "probe-1")]:
      let text = o[i].optional.mapIt(toDiag(toCbor(it))).join
      check own in text and other notin text
    # Each facade's target is its own provider's.
    let targets = needs.facades.get
    check targets.mapIt((it.module, it.target.runtime_instance_id)).sorted ==
      @[("conform_probe_module", Runtime1), ("ledger_module", Runtime2)]

  test "a place that does not fit the file is refused, naming the binding":
    let
      local = bridgeOf([meterAll])
      far = bridgeOf([ledgerFar])
      there = facadeProvider("ledger", "ledger_module", providerFile())
      here = localProvider("meter", "meter-1")
    check "binding meter" in
      bridgeNeeds(local, place(newSeq[BridgeProvider]())).refusalOf
    check "facade" in bridgeNeeds(far, place(newSeq[BridgeProvider]())).refusalOf
    check "binding ledger" in
      bridgeNeeds(far, place([localProvider("ledger", "l")])).refusalOf
    check "binding meter" in
      bridgeNeeds(local, place([facadeProvider("meter", "m", providerFile())])).refusalOf
    check "two providers" in bridgeNeeds(local, place([here, here])).refusalOf
    check "no binding" in
      bridgeNeeds(local, place([here, localProvider("x", "y")])).refusalOf
    check "instance" in bridgeNeeds(local, place([localProvider("meter", "")])).refusalOf
    check "instance" in bridgeNeeds(local, place([here], instance = "")).refusalOf
    check "runtime_instance_id" in
      bridgeNeeds(far, place([there], runtime = "")).refusalOf
    check "runtime_instance_id" in
      bridgeNeeds(far, place([there], runtime = AppRuntime.toUpperAscii)).refusalOf
    check "app's own Runtime" in
      bridgeNeeds(far, place([there], runtime = Runtime1)).refusalOf
    check "facade's module" in
      bridgeNeeds(far, place([facadeProvider("ledger", "Ledger", providerFile())])).refusalOf
    # One facade has one target.
    let both = bridgeOf([ledgerFar, bound("probe=x,reach=facade", probeDescription)])
    proc behind(module: string, p: LcnAppProvider): BridgePlace =
      place([there, facadeProvider("probe", module, p)])

    let other = providerFile(instance = "probe-1")
    check "another provider file" in
      bridgeNeeds(both, behind("ledger_module", other)).refusalOf
    check bridgeNeeds(both, behind("probe_module", other)).tryGet.facades.get.len == 2
    check bridgeNeeds(both, behind("ledger_module", providerFile())).tryGet.facades.get.len ==
      1
    # Only a facade's rules name the app's Runtime.
    check bridgeNeeds(local, place([here], runtime = "")).isOk

  test "a Runtime Control method that this version does not have is refused":
    # `makeBridge` refuses it too; a file made by a later version is only read.
    var later = bridgeOf([meterAll])
    later.runtimeControl = @["brand_new_method"]
    let file = encodeBridge(later).tryGet
    check "brand_new_method" in
      bridgeNeeds(readBridge(file).tryGet, place([localProvider("meter", "m")])).refusalOf

# The provider file --------------------------------------------------------------------

proc configOf(
    listeners: seq[tuple[a: LcnApRemoteAddress, enabled, control: bool]]
): LcnAppConfig =
  result = LcnAppConfig(
    runtime: LcnAppRuntime(work_dir: "/w", runtime_instance_id: Opt.some(Runtime1)),
    policy: LcnAppPolicy(),
    orchestration: "orch",
    remote: Opt.some(LcnAppRemote()),
  )
  var xs: seq[LcnRcRemoteListenerRecord]
  for (a, enabled, control) in listeners:
    xs.add(
      LcnRcRemoteListenerRecord(
        address: LcnRtRemoteListenerAddress.fromCbor(toCbor(a)).tryGet,
        enabled: enabled,
        runtime_control_enabled: control,
      )
    )
  result.remote.get.listeners = Opt.some(xs)

proc same(a, b: LcnApRemoteAddress): bool =
  toCbor(a) == toCbor(b)

suite "app bridge: the provider file (DECISIONS G1424)":
  test "one listener serves both; its address is the configuration's, whole":
    let a = address(7001, server = Opt.some("runtime.example"))
    let p = providerOf(configOf(@[(a, true, true)]), "ledger-1").tryGet
    check p.runtime_instance_id == Runtime1 and p.instance == "ledger-1"
    check p.control.same(a) and p.listener.same(a)
    check readProvider(encodeProvider(p).tryGet).tryGet.listener.same(a)

  test "with several listeners the operator names one, and never types an address":
    let c = configOf(@[(address(7001), true, true), (address(7002), true, false)])
    let unclear = providerOf(c, "ledger-1").refusalOf
    check "--listener" in unclear
    check "provider.example:7001" in unclear and "provider.example:7002" in unclear
    let p = providerOf(c, "ledger-1", listener = "provider.example:7002").tryGet
    check p.listener.same(address(7002)) and p.control.same(address(7001))
    # A listener that serves Runtime Control is its own Control address.
    let both = configOf(@[(address(7001), true, true), (address(7003), true, true)])
    let q = providerOf(both, "ledger-1", listener = "provider.example:7003").tryGet
    check q.listener.same(address(7003)) and q.control.same(address(7003))
    let r = providerOf(
      both, "ledger-1", "provider.example:7003", control = "provider.example:7001"
    ).tryGet
    check r.control.same(address(7001))
    check "provider.example:9" in providerOf(c, "l", "provider.example:9").refusalOf

  test "two listeners that serve Runtime Control beside the provider's own: one is named":
    let c = configOf(
      @[
        (address(7001), true, true),
        (address(7002), true, false),
        (address(7003), true, true),
      ]
    )
    check "--control" in providerOf(c, "l", "provider.example:7002").refusalOf

  test "a disabled listener and one of Open Admission do not count":
    let open = address(7009, profile = "logos.remote.open.tls-tcp")
    let c = configOf(
      @[(address(7001), true, true), (address(7002), false, true), (open, true, false)]
    )
    check providerOf(c, "ledger-1").tryGet.listener.same(address(7001))
    check "no enabled listener" in
      providerOf(configOf(@[(address(7001), false, true)]), "l").refusalOf
    check "Runtime Control" in
      providerOf(configOf(@[(address(7001), true, false)]), "l").refusalOf
    check "Open Admission" in encodeProvider(providerFile(listener = open)).refusalOf

  test "a configuration without a Runtime id has none to give":
    var c = configOf(@[(address(7001), true, true)])
    c.runtime.runtime_instance_id = Opt.none(string)
    check "runtime_instance_id" in providerOf(c, "ledger-1").refusalOf

  test "another file is not a provider file":
    check "app-provider" in readProvider(goldenNeeds().encode.tryGet).refusalOf
    check readProvider(@[0xff'u8]).isErr
    let id = providerFile(runtime = Runtime1.toUpperAscii)
    check "version 4" in readProvider(id.encode.tryGet).refusalOf
    let module = providerFile(module = Opt.some("Ledger"))
    check "the module" in readProvider(module.encode.tryGet).refusalOf

# The program --------------------------------------------------------------------------

suite "lcn-app-config (DECISIONS G1422, G1424)":
  test "provider, then bridge: the files are the functions' results, and the operator's text has the rules":
    let
      config = work / "provider-config.cbor"
      provider = work / "ledger.provider"
      file = work / "app.bridge"
      output = work / "app-bridge.cbor"
      b = bridgeOf([meterAll, ledgerFar])
    var c = configOf(@[(address(7001), true, true)])
    c.modules = @[
      LcnAppModule(
        instance: "orch",
        module: "m",
        implementation: LcnAppImplementation(
          kind: LcnAppImplementationKind.Direct_static,
          arm_Direct_static: LcnAppImplementationARDirectStaticMap(binding: "m"),
        ),
      )
    ]
    writeFile(config, c.encode.tryGet)
    writeFile(file, encodeBridge(b).tryGet)
    let said = providerCmd(config, "ledger-1", "", "", provider).tryGet
    check Runtime1 in said and "provider.example:7001" in said
    # The configuration does not have that instance, which may be created later.
    check "no module instance \"ledger-1\"" in said
    check "note" notin providerCmd(config, "orch", "", "", work / "orch.provider").tryGet
    for (path, module) in [
      (provider, Opt.none(string)), (work / "orch.provider", Opt.some("m"))
    ]:
      check readProvider(bytesOf(readFile(path))).tryGet.module == module
    let text = bridgeCmd(
      file,
      "bridge",
      AppRuntime,
      @["meter=meter-1"],
      @["ledger=ledger_module," & provider],
      output,
    ).tryGet
    let needs = LcnAppBridge.decode(bytesOf(readFile(output))).tryGet
    let expected = bridgeNeeds(
      b,
      place(
        [
          localProvider("meter", "meter-1"),
          facadeProvider(
            "ledger", "ledger_module", readProvider(bytesOf(readFile(provider))).tryGet
          ),
        ]
      ),
    ).tryGet
    check needs.encode == expected.encode
    check Runtime1 in text
    for r in needs.operators.get[0].rules & needs.operators.get[0].optional:
      check toDiag(toCbor(r)) in text
    # What the deny is for, and what the rules do not cover, is said.
    check "The deny rule" in text and CoreVersion in text
    # The provider file has no module, which the developer has to add.
    check "the provider file of ledger has no module" in text
    let whole = "ledger=ledger_module," & work / "orch.provider"
    check "note:" notin
      bridgeCmd(file, "bridge", AppRuntime, @["meter=meter-1"], @[whole], output).tryGet
    check "make that file again" in text and "third Runtime" in text
    check "every module of your Runtime" in text

  test "a bridge with local providers alone prints nothing for an operator":
    let file = work / "local.bridge"
    writeFile(file, encodeBridge(bridgeOf([meterAll])).tryGet)
    let text =
      bridgeCmd(file, "bridge", "", @["meter=meter-1"], @[], work / "local.cbor").tryGet
    check "operator" notin text and CoreVersion in text

  test "a wrong file or option is refused, naming it":
    let file = work / "local.bridge"
    let output = work / "none.cbor"
    check "missing.bridge" in
      bridgeCmd(work / "missing.bridge", "b", "", @[], @[], output).refusalOf
    check file in providerCmd(file, "l", "", "", output).refusalOf
    check "--local" in bridgeCmd(file, "b", "", @["meter"], @[], output).refusalOf
    check "--facade" in
      bridgeCmd(file, "b", "", @[], @["meter=module_only"], output).refusalOf
    check "--instance" in bridgeCmd(file, "", "", @[], @[], output).refusalOf
    check not fileExists(output)
