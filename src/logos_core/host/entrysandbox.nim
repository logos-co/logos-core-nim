## [DECISIONS G1117-G1119; C1 plan §2.9; docs/HOST-PROGRAM.md §9] The sandbox
## entry's own part: what a host program adds to the policy, the checks it
## makes before anything changes, and the closing of every other descriptor,
## over `member_sandbox.c`. `main.applyInitialSandbox` runs them between the
## `sandbox` message and the platform's sandbox.

{.push raises: [], gcsafe.}

import std/algorithm
import results

type SandboxExtra* = object
  ## [G1117] What a host program adds: its own install files it reads after
  ## the sandbox (read only; never executed as a program on Linux, while on
  ## macOS one there can run, confined, when the settings allow process
  ## creation), and descriptors it
  ## opened before and keeps. Network, process creation and limits are the
  ## permission settings' alone: nothing here widens or narrows them.
  readOnly*: seq[string]
  keepFds*: seq[cint]

const MaxExtra* = 64 ## `LCN_MSB_MAX`: read-only paths, and kept descriptors, each

const EntrySupported* =
  (defined(linux) and not defined(android)) or (defined(macosx) and not defined(ios))

when EntrySupported:
  from std/os import parentDir
  {.compile: "member_sandbox.c".}
  const Header = currentSourcePath().parentDir & "/member_sandbox.h"

  proc cOneThread(
    errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_msb_one_thread", header: Header.}

  proc cCheckRead(
    index: cint, path: cstring, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_msb_check_read", header: Header.}

  proc cCheckKeep(
    fd: cint, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_msb_check_keep", header: Header.}

  proc cCloseOthers(
    keep: ptr cint, n: cint, errbuf: ptr char, errcap: cint
  ): cint {.importc: "lcn_msb_close_others", header: Header.}

  template cCall(call: untyped): Result[void, string] =
    var errBuf {.inject.}: array[512, char]
    if call != 0:
      err($cast[cstring](addr errBuf[0]))
    else:
      ok()

proc isEmpty*(extra: SandboxExtra): bool =
  extra.readOnly.len == 0 and extra.keepFds.len == 0

proc checkEntry*(extra: SandboxExtra, own: openArray[cint]): Result[void, string] =
  ## [G1117, G1119] Changes nothing. One thread in the process; each read-only
  ## path absolute, its own canonical form, present and not `/`; each kept
  ## descriptor above 2, none of the member's own (`own`: the carrier and fds 4
  ## to 6), named once, and a connected local stream or sequenced-packet socket
  ## that is not listening. Fd 3 is free once `hostStart` moved the carrier
  ## above 64: a program's first descriptor lands there.
  if extra.readOnly.len > MaxExtra:
    return err("more than " & $MaxExtra & " read-only paths")
  if extra.keepFds.len > MaxExtra:
    return err("more than " & $MaxExtra & " kept descriptors")
  when EntrySupported:
    ?cCall(cOneThread(addr errBuf[0], cint(errBuf.len)))
    for i, p in extra.readOnly:
      ?cCall(cCheckRead(cint(i), cstring(p), addr errBuf[0], cint(errBuf.len)))
    var seen: seq[cint]
    for fd in extra.keepFds:
      if fd <= 2:
        return err("kept descriptor " & $fd & " is 0, 1 or 2, which are kept anyway")
      if fd in own:
        return err(
          "kept descriptor " & $fd & " is the member's own (the carrier and fds 4 to 6)"
        )
      if fd in seen:
        return err("kept descriptor " & $fd & " is named twice")
      seen.add(fd)
      ?cCall(cCheckKeep(fd, addr errBuf[0], cint(errBuf.len)))
    ok()
  else:
    if extra.isEmpty:
      ok()
    else:
      err("read-only paths and kept descriptors are taken on Linux and macOS only")

proc closeOthers*(keep: openArray[cint]): Result[void, string] =
  ## [G1118] Closes every descriptor but 0 to 2 and `keep` (any order;
  ## numbers below 3 and repeats are ignored).
  when EntrySupported:
    var ks: seq[cint]
    for fd in keep:
      if fd >= 3 and fd notin ks:
        ks.add(fd)
    ks.sort()
    let first =
      if ks.len > 0:
        addr ks[0]
      else:
        nil
    cCall(cCloseOthers(first, cint(ks.len), addr errBuf[0], cint(errBuf.len)))
  else:
    ok()
