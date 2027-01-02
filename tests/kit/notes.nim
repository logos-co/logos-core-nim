## Lines that a test's module writes down in its state directory (`probe_impl`,
## `listener_impl`), and how the suite reads them.
##
## A line that cannot be written must not look like something that never happened. So a
## failure is kept in `note-failed`, and `notesOf` fails with its words.

{.push raises: [].}

import std/[os, sequtils, strutils]
when defined(windows):
  import std/locks

  var noteLock: Lock
  initLock(noteLock)

const NoteFailed = "note-failed"

# Nim drops the result of a flush, also of the one in `close`.
proc cFlush(f: File): cint {.importc: "fflush", header: "<stdio.h>".}

proc append(path, line: string): string =
  ## Why `line` is not in the file at `path`; empty if it is.
  try:
    let f = open(path, fmAppend)
    defer:
      f.close()
    f.writeLine(line)
    if cFlush(f) != 0:
      return osErrorMsg(osLastError())
  except IOError, OSError:
    let e = getCurrentException()
    return $e.name & ": " & e.msg

proc addNote*(dir, file, line: string) =
  ## [IMPL] Adds `line` to `file` in the state directory `dir`, on any thread. On Windows
  ## one line at a time, as the vault fixture does: an append is a seek to the end and
  ## then a write there, so of two callbacks at once one could write over the other's
  ## line. Elsewhere `O_APPEND` makes it one step, and a lock could hide a race from TSan.
  when defined(windows):
    acquire(noteLock)
    defer:
      release(noteLock)
  let why = append(dir / file, line)
  if why.len == 0 or not dirExists(dir): # without its directory nobody reads it
    return
  let lost = file & " [" & line & "]: " & why
  for attempt in 0 ..< 50:
    if append(dir / NoteFailed, lost).len == 0:
      return
    sleep(2)
  try:
    stderr.writeLine("a test module's line is lost: " & lost)
  except IOError:
    discard

proc notesOf*(dir, file: string): seq[string] =
  ## The lines of `file`, none if it is not there.
  let failed = dir / NoteFailed
  try:
    if fileExists(failed):
      raiseAssert "the test's module could not write down: " & readFile(failed).strip
    readFile(dir / file).splitLines.filterIt(it.len > 0)
  except IOError:
    @[]
