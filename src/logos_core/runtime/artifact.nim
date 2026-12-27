## LOADER §3, §12; RUNTIME §3.6: a dynamic-library artifact verified and mapped
## without a path-replacement gap.
##
## [IMPL] The Loader copies the accepted library into a private directory it
## created (mode 0700, `mkdtemp`; on Windows a protected DACL for this user
## alone, which the copy inherits [G753]), makes the copy read-only, hashes the
## copy's bytes as they are on disk, and maps that copy. Only the Runtime's own
## user can write there, so the bytes mapped are the bytes verified (LOADER §3
## l.205-207 names "a protected immutable artifact location"). The source path
## is read once and never mapped. Error messages name no host path (§10).
##
## Libraries are mapped with `RTLD_NOW | RTLD_LOCAL` (RUNTIME §2.1) and never
## unloaded: `dlclose` does not undo code that already ran (§3.6), a binding
## must outlive every context made from it (§2.2), and unloading a library
## whose runtime started threads is unsafe (TF-03).

{.push raises: [].}

import std/[os, strutils]
from ../directstatic import DirectStaticOnly
when not DirectStaticOnly:
  import std/dynlib
when defined(posix):
  import std/posix
  # macOS declares `mkdtemp` in <unistd.h>, glibc and musl in <stdlib.h>.
  when defined(macosx):
    proc cMkdtemp(tmpl: cstring): cstring {.importc: "mkdtemp", header: "<unistd.h>".}
  else:
    proc cMkdtemp(tmpl: cstring): cstring {.importc: "mkdtemp", header: "<stdlib.h>".}
else:
  from ../transport/io/sock import EEXIST, winMkdirProtected
import results
import logos_sdk_common/crypto/blake3
import logos_sdk_common/pins

export results

type
  ArtifactRecord* = object ## [SPEC LOADER §3] `logos.module_loader.artifact`
    id*: string
    localPath*: string
    hash*: array[32, byte]
    hashSuite*: string

  StageFailure* = enum
    sfUnavailable ## `artifact-unavailable`: the source cannot be read
    sfIntegrity ## `artifact-integrity-failed`
    sfControls
      ## [SPEC LOADER l.625; C-08, I88] `realization-failed`: the private copy,
      ## the control that maps the verified bytes without a path-replacement
      ## gap (l.214), cannot be created, written, protected or hashed

  StageError* = object
    kind*: StageFailure
    msg*: string

const LibraryExtension* =
  when defined(windows):
    ".dll"
  elif defined(macosx):
    ".dylib"
  else:
    ".so"

proc privateDir*(base: string): Result[string, string] =
  ## A new directory under `base` that only this user can enter (0700; Windows:
  ## a protected DACL [G753]).
  try:
    createDir(base)
  except OSError, IOError:
    return err("cannot create the artifact base directory")
  when defined(posix):
    var tmpl = base / "lcn-artifacts-XXXXXX"
    if cMkdtemp(cstring(tmpl)) == nil:
      return err("mkdtemp failed: " & $strerror(errno))
    ok(tmpl)
  else:
    # [IMPL] A new directory per call, as mkdtemp gives: a second Realizer in the
    # process must not reuse the first one's, whose mapped copies Windows cannot
    # replace or remove (I100). [G753] The call that makes it gives it its DACL,
    # and fails for a name that is there.
    var errBuf: array[256, char]
    for n in 1 .. 1000:
      let dir = base / ("lcn-artifacts-" & $getCurrentProcessId() & "-" & $n)
      let r = winMkdirProtected(cstring(dir), addr errBuf[0], cint(errBuf.len))
      if r == 0:
        return ok(dir)
      if r != -EEXIST:
        return
          err("cannot create the artifact directory: " & $cast[cstring](addr errBuf[0]))
    err("cannot create a new artifact directory")

func hexOf(b: openArray[byte]): string =
  const digits = "0123456789abcdef"
  for x in b:
    result.add(digits[int(x shr 4)])
    result.add(digits[int(x and 0x0F)])

proc fail(kind: StageFailure, msg: string): Result[string, StageError] =
  err(StageError(kind: kind, msg: msg))

proc digestOf(path: string): Result[Blake3Digest, string] =
  var f: File
  if not open(f, path, fmRead):
    return err("cannot reopen the staged copy")
  defer:
    close(f)
  var h: Blake3Hasher
  h.init()
  var buf = newSeq[byte](1 shl 16)
  try:
    while true:
      let n = f.readBuffer(addr buf[0], buf.len)
      if n <= 0:
        break
      h.update(buf.toOpenArray(0, n - 1))
  except IOError:
    return err("cannot read the staged copy")
  ok(h.finish())

proc stage*(a: ArtifactRecord, dir, name: string): Result[string, StageError] =
  ## [SPEC LOADER §3 l.208-214] Copies `a.localPath` to `dir/name` (read-only)
  ## and checks the copy against `a.hash` under `a.hashSuite`, which the caller
  ## has already checked is the pinned BLAKE3-256 suite. Returns the copy's
  ## path; a mismatching copy is removed. A source that cannot be read is
  ## `sfUnavailable` (LOADER l.619); a copy that cannot be made, written,
  ## protected or hashed is `sfControls` (l.625).
  doAssert a.hashSuite == HashSuiteId
  let dest = dir / (name & LibraryExtension)
  var src, dst: File
  if not open(src, a.localPath, fmRead):
    return fail(sfUnavailable, "the artifact cannot be read")
  try:
    if fileExists(dest) or not open(dst, dest, fmWrite):
      close(src)
      return fail(sfControls, "cannot create the staged copy")
  except OSError, IOError:
    close(src)
    return fail(sfControls, "cannot create the staged copy")
  var failed = Opt.none(StageFailure)
  var buf = newSeq[byte](1 shl 16)
  while failed.isNone:
    var n = 0
    try:
      n = src.readBuffer(addr buf[0], buf.len)
    except IOError:
      failed = Opt.some(sfUnavailable)
      break
    if n <= 0:
      break
    try:
      if dst.writeBuffer(addr buf[0], n) != n:
        failed = Opt.some(sfControls)
    except IOError:
      failed = Opt.some(sfControls)
  close(src)
  try:
    flushFile(dst)
  except IOError:
    if failed.isNone:
      failed = Opt.some(sfControls)
  close(dst)
  if failed.isSome:
    discard tryRemoveFile(dest)
    return
      if failed.get == sfUnavailable:
        fail(sfUnavailable, "the artifact cannot be read")
      else:
        fail(sfControls, "cannot write the staged copy")
  try:
    setFilePermissions(dest, {fpUserRead, fpUserExec})
  except OSError:
    discard tryRemoveFile(dest)
    return fail(sfControls, "cannot protect the staged copy")
  let d = digestOf(dest).valueOr:
    discard tryRemoveFile(dest)
    return fail(sfControls, error)
  if d != a.hash:
    discard tryRemoveFile(dest)
    # [IMPL-DECISION G505] Both digests, so a start that adopted a new hash
    # and then failed here says which bytes it expected.
    return fail(
      sfIntegrity,
      "the artifact bytes do not match the accepted digest " & hexOf(a.hash) &
        "; they hash to " & hexOf(d),
    )
  ok(dest)

when defined(posix):
  let MapFlags* = RTLD_NOW or RTLD_LOCAL
    ## [IMPL] What `mapLibrary` passes to `dlopen`: every symbol bound at load,
    ## none made global. `logos_sdk_common/testing/bypath` loads with the same, and
    ## `tests/test_bypath_flags.nim` compares the two (N-5d T1).

func withoutPaths*(said, path: string): string =
  ## [IMPL-DECISION G1464] What the platform loader said of `path`, without a host path
  ## (LOADER §10): `path` by its file name, and `...` for a quoted text or a word that
  ## has a slash.
  let parts = said.replace(path, path.extractFilename).split('\'')
  for i, part in parts:
    if i > 0:
      result.add('\'')
    if i mod 2 == 1 and i < parts.high and '/' in part: # between two quotes
      result.add("...")
      continue
    for word, isSep in part.tokenize:
      result.add(if not isSep and '/' in word: "..." else: word)

when not DirectStaticOnly: # G900: no library is mapped
  when defined(windows):
    proc loadLibraryW(
      name: WideCString
    ): LibHandle {.importc: "LoadLibraryW", header: "<windows.h>", stdcall.}

  proc mapLibrary*(path: string): Result[LibHandle, string] =
    ## [SPEC RUNTIME §2.1] Maps the staged copy; the platform loader's words, without
    ## a host path, when it refuses it. Runs the library's load-time code.
    ## [IMPL-DECISION G1464] On Windows by the wide call: Nim's `loadLib` takes the path
    ## in the program's code page, which has no form for each user's name.
    when defined(posix):
      let lib = dlopen(cstring(path), MapFlags)
      if lib == nil:
        let said = dlerror()
        return err(
          if said == nil:
            ""
          else:
            withoutPaths($said, path)
        )
      ok(cast[LibHandle](lib))
    else:
      let wide = newWideCString(path) # freed after the error is read
      let lib = loadLibraryW(wide)
      if lib == nil:
        let e = osLastError()
        return err("Windows error " & $e & ", " & osErrorMsg(e).strip)
      ok(lib)
