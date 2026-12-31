## lcn-app-config: what the configuration of an app that contains the Runtime
## needs for its bridge module (DECISIONS G1422 to G1424; docs/APP-BRIDGE.md).
## The rules are `orchestration/bridgeneeds`'; this program reads the files,
## writes one, and prints what the operator of another Runtime must be told.

import std/[parseopt, sequtils, strutils]
import results
import logos_sdk_common/cbor
import logos_sdk_common/codegen/descnames
import ./logos_core/[coredumps, orconly, version]
import ./logos_core/orchestration/bridgeneeds
import ./logos_core/runtime/host_config_types

const usage = """
Usage:
  lcn-app-config bridge MODULE.bridge --instance:ID --out:FILE [--runtime:UUID]
                 [--local:ALIAS=INSTANCE]... [--facade:ALIAS=MODULE,PROVIDER_FILE]...
  lcn-app-config provider APP_CONFIG.cbor --instance:ID --out:FILE
                 [--listener:HOST:PORT] [--control:HOST:PORT]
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
          several listeners, name them with --control and --listener"""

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

  if args.len != 2 or args[0] notin ["bridge", "provider"]:
    return fail("a command and its file are needed\n" & usage)
  let known =
    if args[0] == "bridge":
      @["instance", "out", "runtime", "local", "facade"]
    else:
      @["instance", "out", "listener", "control"]
  for (k, v) in opts:
    if k notin known:
      return fail(args[0] & " has no option --" & k & "\n" & usage)
    if v.len == 0:
      return fail("--" & k & " needs a value, as in --" & k & ":VALUE")
    if k notin ["local", "facade"] and all(k).len > 1:
      return fail("--" & k & " is given twice")
  func one(name: string): string =
    let xs = all(name)
    if xs.len > 0:
      xs[0]
    else:
      ""

  let done =
    if args[0] == "bridge":
      bridgeCmd(
        args[1],
        one("instance"),
        one("runtime"),
        all("local"),
        all("facade"),
        one("out"),
      )
    else:
      providerCmd(args[1], one("instance"), one("listener"), one("control"), one("out"))
  if done.isErr:
    return fail(done.error)
  stdout.write(done.get)
  0

when isMainModule:
  # [IMPL-DECISION G795] An app's configuration may hold protected inputs.
  guardCoreDumps("lcn-app-config")
  quit(main())
