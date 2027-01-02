## The documents core's generated types are made from, for each package whose generated types
## reuse them (stepW2-X-plan §4 X0.5; DECISIONS G459): core's own `nimble regen`
## (`tests/support/genfixtures_core.nim`), and the daemon's, whose configuration document holds
## core's host configuration and Package Manager input (G293, G399).
##
## Nothing here is a working-directory path, so a generator in another repository reads the same
## text from an installed core. Core's schemas are absolute paths below core's root as compiled
## (`schemas.coreSchemaDir`'s place), in a checkout and an installed package alike, and on a phone
## the same place below `LCN_CORE_ROOT` (`coreroot`; DECISIONS G901). The SDK's mirrors
## go through `mirror()`, which reads the working directory's `spec/` and then the installed SDK's.

import std/[os, strutils]
import logos_sdk_common/testing/specdata
import ../schemas
import ./coreroot

template coreSchemas(): string =
  ## `logos_core/`, as `schemas.coreSchemaDir` names it
  coreDirAt(coreSchemaDir)

template hostConfigPrimary*(): string =
  coreSchemas / "runtime" / "host_config.cddl"

template appBridgePrimary*(): string =
  ## the files `lcn-app-config` writes (G1422), whose types name the host
  ## configuration's
  coreSchemas / "orchestration" / "app_bridge.cddl"

template appRemotePrimary*(): string =
  ## likewise, for a module that uses a provider for everyone (G1539)
  coreSchemas / "orchestration" / "app_remote.cddl"

template policyPrimary*(): string =
  coreSchemas / "authority" / "policy.cddl"

template pmInputPrimary*(): string =
  ## the Package Manager's protected input (G399)
  coreSchemas / "pm" / "input.cddl"

const
  rcMirror* = "RNT/9.3.runtime-control.cddl"
    ## RUNTIME §9.3's Runtime Control contract, mirrored (the SDK's, through `mirror()`)
  runtimeTypesMirror* = "RNT/9.2.runtime-types.cddl"
    ## RUNTIME §9.2's supporting types, mirrored (the SDK's, through `mirror()`)
  RcRecordRoots* = [
    "logos.runtime_control.remote_listener_record",
    "logos.runtime_control.provider_export_record",
  ] ## [G412] the records a configuration holds as Runtime Control has them
  RenamedNamespaces* =
    [("logos.runtime_control.", "lcn.rc_"), ("logos.runtime.", "lcn.rt_")]
    ## what each of their names becomes in a configuration document

func cddlRules*(doc: string): seq[(string, string)] =
  ## The top-level rules of a mirrored document, in order: each rule's name
  ## and its text, from its first line to the line before the next rule, a
  ## comment or a metadata line at the start of a line.
  var name = ""
  var text: seq[string] = @[] # firstwrite: `flush()` after the loop writes it
  template flush() =
    if name.len > 0:
      while text.len > 0 and text[^1].strip.len == 0:
        text.setLen(text.len - 1)
      result.add((name, text.join("\n")))
    name = ""
    text = @[]

  for line in doc.splitLines:
    if line.len > 0 and line[0] in {'a' .. 'z'} and '=' in line:
      flush()
      name = line.split('=')[0].strip
      text = @[line]
    elif line.startsWith(";") or line.startsWith("_"):
      flush()
    elif name.len > 0:
      text.add(line)
  flush()

func referencedRules(text: string, namespaces: openArray[string]): seq[string] =
  ## The names in `text` that start with one of `namespaces`.
  var i = 0
  while i < text.len:
    var hit = ""
    for ns in namespaces:
      if text.continuesWith(ns, i) and (i == 0 or text[i - 1] notin IdentChars + {'.'}):
        hit = ns
        break
    if hit.len == 0:
      inc i
      continue
    var j = i + hit.len
    while j < text.len and text[j] in IdentChars:
      inc j
    result.add(text[i ..< j])
    i = j

func rcRecordRules*(rc, runtimeTypes: string): string =
  ## [IMPL-DECISION G412] RUNTIME §9.3's listener and export records, with
  ## every rule they reach in the Runtime Control contract and in §9.2's
  ## supporting types, as rules of a configuration document. A document holds
  ## one namespace's rules beside `lcn`'s only by renaming (COMMITMENT §3.1),
  ## and every name sits one segment below its namespace, so
  ## `logos.runtime_control.x` becomes `lcn.rc_x` and `logos.runtime.x`
  ## becomes `lcn.rt_x` (`RenamedNamespaces`). Nothing else changes: the
  ## records are generated from the spec's text, never retyped, and encode to
  ## the same bytes as the Runtime Control types (CBOR carries no rule name).
  var all: seq[(string, string)]
  for doc in [rc, runtimeTypes]:
    all.add(cddlRules(doc))
  var wanted = @RcRecordRoots
  var seen: seq[string]
  while wanted.len > 0:
    let n = wanted.pop()
    if n in seen:
      continue
    seen.add(n)
    for (name, text) in all:
      if name == n:
        for r in referencedRules(text, ["logos.runtime_control.", "logos.runtime."]):
          if r notin seen:
            wanted.add(r)
  var lines: seq[string]
  for (name, text) in all:
    if name in seen:
      var t = text
      for (a, b) in RenamedNamespaces:
        t = t.replace(a, b)
      lines.add(t)
  lines.join("\n\n") & "\n"

proc mirrored(rel: string): string {.raises: [IOError].} =
  ## The SDK's mirror `rel`, with `mirror()`'s other failures (no working directory) as an
  ## IOError, as a document read fails here.
  try:
    mirror(rel)
  except IOError as e:
    raise e
  except CatchableError as e:
    raise newException(IOError, e.msg)

proc hostConfigDocument*(): string {.raises: [IOError].} =
  ## The host configuration schema, then the authority policy schema its
  ## `capability-authority` arm holds (DECISIONS I85), then the Runtime
  ## Control records its `remote` section holds (`rcRecordRules`, G412): one
  ## primary document in the `lcn` namespace.
  readFile(hostConfigPrimary) & "\n" & readFile(policyPrimary) & "\n" &
    rcRecordRules(mirrored(rcMirror), mirrored(runtimeTypesMirror))

proc pmInputDocument*(): string {.raises: [IOError].} =
  ## The Package Manager's protected input schema (`logos-core-nim.pm-input.v1`, G399).
  readFile(pmInputPrimary)
