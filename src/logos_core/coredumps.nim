## Core dumps, off in every program of ours (DECISIONS G795) [IMPL]. A process
## of ours that crashes must not leave marked payloads or keys in a core image
## (the purpose of INTERFACE l.361-362 and l.375).
##
## **Who.** Each program calls this first, for itself, and does not rely on what
## it inherited: logosd, logosctl, `logos_keyholder`, `logos-module-host` before
## it loads a module, `logos_remote` in every role, `lcn-pkg` and `lcn-app-config`. A library
## never calls it, since it would change its host process: an application that
## embeds `liblogos_runtime` decides for itself (docs/HOST-CONFIG.md).
##
## **Linux.** Two measures, since neither covers every `core_pattern`:
## - `RLIMIT_CORE` soft and hard at 1. The kernel does not apply the limit to a
##   pattern that pipes (core(5)), so 0 stops nothing there, but it aborts such
##   a dump when the soft limit is exactly 1. That is a convention of the
##   kernel's `coredump.c`, which core(5) does not state. For a pattern that
##   names a file, 1 is below the smallest dump. An inherited hard limit of 0
##   cannot be raised, so it stays 0.
## - `/proc/self/coredump_filter` at 0: whatever the pattern and the limit, a
##   dump holds no heap, stack or static data. It covers a library that sets the
##   limit back to 0 and an inherited hard limit of 0.
##
## **macOS.** `RLIMIT_CORE` soft and hard at 0. **Windows.** Nothing: the dumps
## of Windows Error Reporting are the operator's setting.
##
## **The switch** (`runtime.allow_core_dumps`, docs/HOST-CONFIG.md). A hard limit
## cannot be raised again, and logosd reads its configuration after it starts, so
## logosd takes two steps: `holdCoreDumps` at its start (the soft limit and the
## filter off, the hard limit left), then `settleCoreDumps` once the
## configuration is read and before any key is. The Runtime passes the switch to
## each Module Host and `logos_remote` as `AllowCoreDumpsFlag`, and only when it
## is on.

{.push raises: [], gcsafe.}

import std/strutils
import results
when defined(posix):
  import std/posix

export results

const
  AllowCoreDumpsFlag* = "--allow-core-dumps"
  CoreDumpsAllowed* =
    "core dumps are allowed (runtime.allow_core_dumps): marked values can reach a core image"

when defined(posix):
  var RLIMIT_CORE {.importc, header: "<sys/resource.h>".}: cint

  var
    found: RLimit ## `RLIMIT_CORE` as `holdCoreDumps` found it
    limitHeld: bool

  proc offLimit(hard: int): int =
    ## What stops a dump under the hard limit `hard` (RLIM_INFINITY is not 0).
    when defined(linux):
      if hard == 0: 0 else: 1
    else:
      0

  proc failed(what: string, code: cint): string =
    what & " cannot be set: " & $strerror(code)

when defined(linux):
  const FilterPath = "/proc/self/coredump_filter"

  var
    foundFilter: array[32, char] ## as read, after "0x"
    filterLen: int ## 0: `holdCoreDumps` changed nothing

  proc writeFilter(value: openArray[char]): cint =
    ## 0, or the errno of what failed.
    let fd = posix.open(FilterPath, O_WRONLY or O_CLOEXEC)
    if fd < 0:
      return errno
    if posix.write(fd, unsafeAddr value[0], value.len) != value.len:
      result = errno
    discard posix.close(fd)

  proc holdFilter(): cint =
    ## The filter kept, then 0 written; 0, or the errno of what failed.
    filterLen = 0
    let fd = posix.open(FilterPath, O_RDONLY or O_CLOEXEC)
    if fd < 0:
      return errno
    # The kernel prints bare hexadecimal digits, and reads a number by C's prefixes.
    foundFilter[0] = '0'
    foundFilter[1] = 'x'
    let n = posix.read(fd, addr foundFilter[2], foundFilter.len - 2)
    if n < 0:
      result = errno
    discard posix.close(fd)
    if n <= 0:
      return
    result = writeFilter("0")
    if result == 0:
      filterLen = n + 2

proc holdCoreDumps*(): Result[void, string] =
  ## [G795] Core dumps off for now, so that `settleCoreDumps` can still allow
  ## them: the soft limit and Linux's filter are off, the hard limit is as it
  ## was. An error names what could not be set. The caller logs it and goes on.
  var problems: seq[string]
  when defined(posix):
    limitHeld = false
    if getrlimit(RLIMIT_CORE, found) != 0:
      problems.add("RLIMIT_CORE cannot be read: " & $strerror(errno))
    else:
      var l = found
      l.rlim_cur = offLimit(found.rlim_max)
      limitHeld = setrlimit(RLIMIT_CORE, l) == 0
      if not limitHeld:
        problems.add(failed("RLIMIT_CORE", errno))
  when defined(linux):
    let code = holdFilter()
    if code != 0:
      problems.add(failed(FilterPath, code))
  if problems.len > 0:
    return err("core dumps are not fully off: " & problems.join("; "))
  ok()

proc settleCoreDumps*(allow: bool): Result[void, string] =
  ## [G795] After `holdCoreDumps`. `allow`: the soft limit and the filter as it
  ## found them. Otherwise core dumps stay off for this process's life and its
  ## children's: the hard limit goes down too. What `holdCoreDumps` could not
  ## set is left and not reported again.
  when defined(posix):
    if limitHeld:
      var l = found
      if not allow:
        l.rlim_cur = offLimit(found.rlim_max)
        l.rlim_max = l.rlim_cur
      if setrlimit(RLIMIT_CORE, l) != 0:
        return err(failed("RLIMIT_CORE", errno))
  when defined(linux):
    if allow and filterLen > 0:
      let code = writeFilter(foundFilter.toOpenArray(0, filterLen - 1))
      if code != 0:
        return err(failed(FilterPath, code))
  ok()

proc coreDumpsOff*(): Result[void, string] =
  ## [G795] Both steps at once, for a program with no switch of its own.
  let held = holdCoreDumps()
  ?settleCoreDumps(allow = false)
  held

proc guardCoreDumps*(program: string, args: openArray[string] = []) =
  ## [G795] The first call of a program whose choice is in its arguments: off,
  ## or with `AllowCoreDumpsFlag` among `args` as inherited, with a warning.
  ## A program without the switch gives no `args`.
  let note =
    if AllowCoreDumpsFlag in args:
      CoreDumpsAllowed
    else:
      let r = coreDumpsOff()
      if r.isErr: r.error else: ""
  if note.len > 0:
    try:
      stderr.writeLine(program & ": " & note)
    except IOError:
      discard

{.pop.}
