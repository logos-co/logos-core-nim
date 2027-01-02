## lcn-app-config: what the configuration of an app that contains the Runtime
## needs for its bridge module (DECISIONS G1422 to G1424), and for a module of it
## that uses a provider which is there for everyone (G1539, G1542;
## docs/APP-BRIDGE.md). The rules are `orchestration/bridgeneeds`' and
## `orchestration/remoteneeds`'; this program reads the files, writes them, and
## prints what the operator of another Runtime must be told.

import std/[os, parseopt, sequtils, strutils]
import results
import logos_sdk_common/cbor
import logos_sdk_common/codegen/[descnames, describe]
import ./logos_core/[coredumps, orconly, version]
import ./logos_core/orchestration/[bridgeneeds, remoteneeds]
import ./logos_core/runtime/host_config_types

const usage = """
Usage:
  lcn-app-config bridge MODULE.bridge --instance:ID --out:FILE [--runtime:UUID]
                 [--local:ALIAS=INSTANCE]... [--facade:ALIAS=MODULE,PROVIDER_FILE]...
  lcn-app-config provider APP_CONFIG.cbor --instance:ID --out:FILE
                 [--listener:HOST:PORT] [--control:HOST:PORT]
  lcn-app-config public-provider MODULE.lcnbd --runtime:UUID --instance:ID --provider:ID
                 --control:HOST:PORT[,NAME] --listener:HOST:PORT[,NAME]
                 --certificate:FILE --out:FILE [--methods:A,B] [--events:A,B]
                 [--revision:N] [--rules:DIRECTORY]
  lcn-app-config remote-module PUBLIC_PROVIDER_FILE --instance:ID --out:FILE
                 [--former:PUBLIC_PROVIDER_FILE]...
  lcn-app-config --version

bridge    writes what an app's configuration needs for the bridge module that
          MODULE.bridge describes (lcn-common bridge): core_version, the
          module's entry, the policy's rules, the orchestrator's default and
          scope for it, and the target of each facade. --instance is the
          bridge's instance id. Every binding takes one --local, the provider's
          instance id, or one --facade, the module name of the app's
          remote.facades entry and the file made by "provider" on the other
          Runtime's side. With a --facade, --runtime is the app's own
          runtime_instance_id, and the rules that the other Runtime's operator
          must add are printed too
provider  writes the file that an app's --facade needs for one instance of the
          Runtime that APP_CONFIG.cbor configures: the Runtime's id, the
          instance's module, and the exact addresses of two listeners, that of
          its Runtime Control and the one the instance is exported through. With
          several listeners, name them with --control and --listener
public-provider
          writes the file with which an app that the Runtime does not know uses one
          of its providers (Open Admission), and prints the rules that the Runtime's
          own policy needs for it. MODULE.lcnbd is the provider's description,
          --instance its instance and --provider its provider id there. --control
          is the listener of Runtime Control and --listener the one the provider is
          exported through, each with its server name if it has one. --certificate
          is the Runtime's own, DER. Without --methods or --events everyone may use
          all of the contract's; an empty list takes none. --revision is 1, and
          higher in each file with another certificate. --rules writes each rule
          to a file of its own too, in an empty or new directory
remote-module
          writes what an app's configuration needs for its module --instance, which
          uses such a provider: core_version, the policy's rule, the trust snapshot,
          and the endpoint that the module gives to connect_remote. Each --former
          is the last file of another Runtime whose provider an earlier version of
          the app used: an app that ran that version does not start without it"""

const operatorNotes = """
- The deny rule goes with the allow rule that has the same subject, the app's
  bridge. An allow of Runtime Control methods also lets the bridge observe every
  Runtime Control event of your Runtime, about every module, and no allow can
  leave them out. The deny refuses those events and no method. It wins over any
  other rule you have for the bridge.
- describe_provider shows the app what its own providers here offer.
- list_modules shows the app every module of your Runtime: a list cannot be
  limited. Without it the app does not find a provider that has a new id until
  the app starts again. A provider keeps its id when your Runtime restarts. It
  gets a new one if your Runtime's stored state is lost or the instance is made
  again.
- The rules hold for the addresses in the provider file. If you add, remove or
  change a listener, make that file again and send it: a route may then use an
  address the app has no rule for, and the app is refused.
- They do not cover a provider that your Runtime only passes on, a facade of its
  own. The app would need rules for that third Runtime too."""

const publicNotes = """
- Your Runtime needs more than these rules: both listeners, enabled, for
  logos.remote.open.tls-tcp; Runtime Control on the first; the enabled export of
  the provider through the second; and Open Admission on.
- The deny rule goes with the allow rule for everyone. An allow of Runtime Control
  methods also lets everyone observe every Runtime Control event of your Runtime,
  about every module, and no allow can leave them out. The deny refuses those
  events and no method.
- The file has no secret. Give it to every app that should use the provider. Make
  it again, and give it again, when an address, the certificate or the provider's
  id changes: until then those apps are refused. With another certificate give a
  higher --revision. A provider keeps its id when your Runtime restarts. It gets a
  new one if your Runtime's stored state is lost or the instance is made again."""

const remoteNotes = """
- rules go into the app's policy, snapshot is the value of remote.snapshot, and
  endpoint is for the module: what it gives to connect_remote, byte for byte.
- With remote.in_process the app needs no key and no certificate for this: {} is
  enough.
- After you got another file from the provider's operator, make this one again. If
  it is of another Runtime, give the last one of the old Runtime as --former, now
  and from then on."""

proc fail(msg: string): int =
  try:
    stderr.writeLine("lcn-app-config: " & msg)
  except IOError:
    discard
  1

proc readBytes(path: string): Result[seq[byte], string] =
  try:
    let s = readFile(path)
    ok(@(s.toOpenArrayByte(0, s.high)))
  except IOError as e:
    err("cannot read " & path & ": " & e.msg)

proc writeBytes(path: string, data: seq[byte]): Result[void, string] =
  try:
    writeFile(path, data)
    ok()
  except IOError as e:
    err("cannot write " & path & ": " & e.msg)

func pair(option, text: string): Result[(string, string), string] =
  ## `ALIAS=REST`.
  let at = text.find('=')
  if at < 1 or at == text.high:
    return err("--" & option & " takes ALIAS=..., not " & shown(text))
  ok((text[0 ..< at], text[at + 1 .. ^1]))

proc operatorText*(o: LcnAppBridgeOperator): string =
  ## What to send to the operator of the Runtime `o` names.
  proc rules(xs: seq[LcnApRule]): string =
    for r in xs:
      result.add("  " & toDiag(toCbor(r)) & "\n")

  "For the operator of the Runtime " & o.runtime_instance_id &
    ". Add these rules to its authority policy. They are written for logos-core-nim " &
    CoreVersion & ", and another version may read them differently:\n" & rules(o.rules) &
    "Calls work without the next rules. The app's Runtime makes these requests by itself:\n" &
    rules(o.optional) & operatorNotes & "\n"

proc bridgeCmd*(
    file, instance, runtime: string, local, facade: seq[string], output: string
): Result[string, string] =
  ## Writes `output` and returns what to print.
  if file.len == 0 or instance.len == 0 or output.len == 0:
    return err("bridge takes MODULE.bridge, --instance and --out")
  let b = readBridge(?readBytes(file)).valueOr:
    return err(file & ": " & error)
  var at = BridgePlace(instance: instance, runtime: runtime)
  for x in local:
    let (alias, id) = ?pair("local", x)
    at.providers.add(localProvider(alias, id))
  for x in facade:
    let (alias, rest) = ?pair("facade", x)
    let comma = rest.find(',')
    if comma < 1 or comma == rest.high:
      return err("--facade takes ALIAS=MODULE,PROVIDER_FILE, not " & shown(x))
    let path = rest[comma + 1 .. ^1]
    let p = readProvider(?readBytes(path)).valueOr:
      return err(path & ": " & error)
    at.providers.add(facadeProvider(alias, rest[0 ..< comma], p))
  let needs = ?bridgeNeeds(b, at)
  ?writeBytes(output, ?needs.encode())
  var text = "wrote " & output & " for logos-core-nim " & needs.core_version & "\n"
  for p in at.providers:
    if p.facade and p.provider.module.isNone:
      text.add(
        "note: the provider file of " & p.alias & " has no module. If " & p.module &
          " is not the module's name on the other Runtime, add that name to the " &
          "facade's target as module.\n"
      )
  for o in needs.operators.get(@[]):
    text.add("\n" & operatorText(o))
  ok(text)

proc providerCmd*(
    file, instance, listener, control, output: string
): Result[string, string] =
  ## Writes `output` and returns what to print.
  if file.len == 0 or instance.len == 0 or output.len == 0:
    return err("provider takes APP_CONFIG.cbor, --instance and --out")
  let c = LcnAppConfig.decode(?readBytes(file)).valueOr:
    return err(file & " is not a logos-core-nim.app-config.v1 configuration: " & error)
  let p = ?providerOf(c, instance, listener, control)
  ?writeBytes(output, ?encodeProvider(p))
  var text =
    "wrote " & output & "\n  Runtime          " & p.runtime_instance_id &
    "\n  instance         " & p.instance & "\n  module           " &
    p.module.get("not in the configuration") & "\n  Runtime Control  " &
    p.control.hostPort & "\n  exported through " & p.listener.hostPort & "\n"
  if not c.modules.anyIt(it.instance == instance):
    # Not an error: an instance can also be created while the Runtime runs.
    text.add(
      "note: the configuration has no module instance " & shown(instance) &
        ". If the id is wrong, the rules made from this file allow nothing.\n"
    )
  ok(text)

func list(text: Opt[string]): Opt[seq[string]] =
  ## The names of `--methods` or `--events`; none: the option is not there.
  if text.isNone:
    return Opt.none(seq[string])
  Opt.some(
    if text.get.len == 0:
      newSeq[string]()
    else:
      text.get.split(',')
  )

func number(option, text: string): Result[uint64, string] =
  if text.len notin 1 .. 18 or not text.allCharsInSet({'0' .. '9'}):
    return err("--" & option & " takes a number, not " & shown(text))
  var n = 0'u64
  for c in text:
    n = n * 10 + uint64(ord(c) - ord('0'))
  ok(n)

type PublicAsk* = object ## The options of `public-provider`, as typed.
  runtime*, instance*, provider*, control*, listener*, certificate*: string
  methods*, events*: Opt[string]
  revision*, rules*: string

proc publicProviderCmd*(
    file: string, ask: PublicAsk, output: string
): Result[string, string] =
  ## Writes `output`, and the rules where asked, and returns what to print.
  for (name, text) in [
    ("runtime", ask.runtime),
    ("instance", ask.instance),
    ("provider", ask.provider),
    ("control", ask.control),
    ("listener", ask.listener),
    ("certificate", ask.certificate),
    ("out", output),
  ]:
    if text.len == 0:
      return err("public-provider takes MODULE.lcnbd and --" & name)
  let d = readDescription(?readBytes(file)).valueOr:
    return err(file & ": " & error)
  template address(option, text: string): untyped =
    openAddress(text).valueOr:
      return err("--" & option & ": " & error)

  let certificate = ?readBytes(ask.certificate)
  let revision =
    if ask.revision.len > 0:
      ?number("revision", ask.revision)
    else:
      1'u64
  let made = ?publicProvider(
    d[0],
    BindRequest(
      alias: "provider",
      path: file,
      methods: list(ask.methods),
      events: list(ask.events),
    ),
    PublicPlace(
      runtime: ask.runtime,
      instance: ask.instance,
      provider: ask.provider,
      control: address("control", ask.control),
      listener: address("listener", ask.listener),
      certificate: certificate,
      revision: revision,
    ),
  )
  if ask.rules.len > 0:
    try:
      createDir(ask.rules)
      for _ in walkDir(ask.rules):
        return err("the directory " & ask.rules & " is not empty")
    except IOError, OSError:
      return err("cannot write to " & ask.rules & ": " & getCurrentExceptionMsg())
    for i, r in made.rules:
      ?writeBytes(ask.rules / "rule-" & $(i + 1) & ".cbor", encodeCbor(toCbor(r)))
  ?writeBytes(output, ?encodeProvider(made.file))
  var text =
    "wrote " & output & "\n  Runtime          " & made.file.runtime_instance_id &
    "\n  provider         " & made.file.provider & "\n  Runtime Control  " &
    made.file.control.hostPort & "\n  exported through " & made.file.listener.hostPort &
    "\n  revision         " & $made.file.revision & "\n"
  for name in made.leftOut:
    text.add(
      "note: the method " & name & " has a marked payload, which no route to another " &
        "Runtime carries. Nobody can call it from there.\n"
    )
  text.add(
    "\nAdd these rules to the authority policy of that Runtime. They let everyone use " &
      "the provider. They are written for logos-core-nim " & CoreVersion &
      ", and another version may read them differently:\n"
  )
  for r in made.rules:
    text.add("  " & toDiag(toCbor(r)) & "\n")
  if ask.rules.len > 0:
    text.add("Each of them is a file in " & ask.rules & " too.\n")
  ok(text & publicNotes & "\n")

proc remoteModuleCmd*(
    file, instance: string, former: seq[string], output: string
): Result[string, string] =
  ## Writes `output` and returns what to print.
  if file.len == 0 or instance.len == 0 or output.len == 0:
    return err("remote-module takes PUBLIC_PROVIDER_FILE, --instance and --out")
  proc read(path: string, former = false): Result[LcnPublicProvider, string] =
    let p = readPublicProvider(?readBytes(path), former).valueOr:
      return err(path & ": " & error)
    ok(p)

  let p = ?read(file)
  var earlier: seq[LcnPublicProvider]
  for path in former:
    earlier.add(?read(path, former = true))
  let needs = ?remoteModule(p, instance, earlier)
  ?writeBytes(output, ?needs.encode())
  var text =
    "wrote " & output & " for logos-core-nim " & needs.core_version &
    "\n  Runtime          " & p.runtime_instance_id & "\n  provider         " &
    p.provider & "\n  contract         " & toDiag(cbor(p.contract.schema_root)) &
    "\n  Runtime Control  " & p.control.hostPort & "\n  exported through " &
    p.listener.hostPort & "\n"
  for x in earlier:
    text.add("  no longer used   " & x.runtime_instance_id & "\n")
  ok(text & remoteNotes & "\n")

proc main(): int =
  var
    args: seq[string]
    opts: seq[(string, string)]
  for kind, key, val in getopt():
    case kind
    of cmdArgument:
      args.add(key)
    of cmdLongOption, cmdShortOption:
      if key in ["help", "h"]:
        echo usage
        return 0
      if key == "version":
        echo "lcn-app-config " & CoreVersion &
          (if CoreRevision.len > 0: " (" & CoreRevision & ")"
          else: "")
        return 0
      opts.add((key, val))
    of cmdEnd:
      discard
  func all(name: string): seq[string] =
    for (k, v) in opts:
      if k == name:
        result.add(v)

  if args.len != 2 or
      args[0] notin ["bridge", "provider", "public-provider", "remote-module"]:
    return fail("a command and its file are needed\n" & usage)
  let known =
    case args[0]
    of "bridge":
      @["instance", "out", "runtime", "local", "facade"]
    of "provider":
      @["instance", "out", "listener", "control"]
    of "public-provider":
      @[
        "instance", "out", "runtime", "provider", "listener", "control", "certificate",
        "methods", "events", "revision", "rules",
      ]
    else:
      @["instance", "out", "former"]
  for (k, v) in opts:
    if k notin known:
      return fail(args[0] & " has no option --" & k & "\n" & usage)
    if v.len == 0 and k notin ["methods", "events"]:
      return fail("--" & k & " needs a value, as in --" & k & ":VALUE")
    if k notin ["local", "facade", "former"] and all(k).len > 1:
      return fail("--" & k & " is given twice")
  func one(name: string): string =
    let xs = all(name)
    if xs.len > 0:
      xs[0]
    else:
      ""

  func asked(name: string): Opt[string] =
    let xs = all(name)
    if xs.len > 0:
      Opt.some(xs[0])
    else:
      Opt.none(string)

  let done =
    case args[0]
    of "bridge":
      bridgeCmd(
        args[1],
        one("instance"),
        one("runtime"),
        all("local"),
        all("facade"),
        one("out"),
      )
    of "provider":
      providerCmd(args[1], one("instance"), one("listener"), one("control"), one("out"))
    of "public-provider":
      publicProviderCmd(
        args[1],
        PublicAsk(
          runtime: one("runtime"),
          instance: one("instance"),
          provider: one("provider"),
          control: one("control"),
          listener: one("listener"),
          certificate: one("certificate"),
          methods: asked("methods"),
          events: asked("events"),
          revision: one("revision"),
          rules: one("rules"),
        ),
        one("out"),
      )
    else:
      remoteModuleCmd(args[1], one("instance"), all("former"), one("out"))
  if done.isErr:
    return fail(done.error)
  stdout.write(done.get)
  0

when isMainModule:
  # [IMPL-DECISION G795] An app's configuration may hold protected inputs.
  guardCoreDumps("lcn-app-config")
  quit(main())
