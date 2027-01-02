## [IMPL-DECISION G1435] What a power cut may leave of the files under one directory.
##
## A killed process loses no bytes that it wrote, so a kill shows nothing about flushes.
## Here a test takes the file operations that the code under test noted
## (`durable.noteDiskForTests`), stops after any of them, and gets images of what may be on
## the disk then. Whatever was not flushed may be there or not, in any combination: each
## new name, each rename, each removal, and the bytes of each file, which may also be cut
## short. A file that is made again counts as empty, never as still holding its old bytes.
##
## On Windows a flush of any file, and a rename with write-through, takes every earlier
## change of a name with it: NTFS keeps those in one log and writes it in order. No
## directory is flushed there. That is how NTFS works, not a promise in its documentation.

import std/[algorithm, hashes, os, random, sets, strutils, tables]
import ../../src/logos_core/durable
when defined(windows):
  from ../../src/logos_core/transport/io/sock import winProtectPath

type
  Node = ref object
    isDir: bool
    bytes: seq[byte]
    isSure: bool ## the bytes are on the medium
    onDrive: bool ## they are with the drive, and wait for its flush
    names: OrderedTable[string, Node] ## as the running system sees the directory
    kept: OrderedTable[string, Node] ## what the medium has of it for sure
    late: seq[Change] ## not flushed yet

  Change = object
    gone: string ## this name is no more; empty: none
    name: string ## this one is `node`; empty: none
    node: Node

  Disk* = object
    root: string
    top: Node

  Image* = seq[tuple[path: string, isDir: bool, bytes: seq[byte]]]

  PickKind = enum
    pkAll ## all that was not flushed is there
    pkNone
    pkOnly ## the one numbered `one`
    pkAllBut
    pkBits ## those whose bit is set in `one`
    pkRandom

  Pick = object
    kind: PickKind
    one: int
    asked: int ## the decisions so far

proc load(path: string, isDir: bool): Node =
  result = Node(isDir: isDir, isSure: true)
  if isDir:
    for kind, name in walkDir(path, relative = true):
      result.names[name] = load(path / name, kind == pcDir)
    result.kept = result.names
  elif path.extractFilename != LockName:
    # Nothing is ever written to a store's lock file, and on Windows nobody else can
    # read it while an engine is open.
    for c in readFile(path):
      result.bytes.add(byte(c))

proc loadDisk*(root: string): Disk =
  ## What is under `root` now, all of it on the medium.
  Disk(root: root, top: load(root, isDir = true))

proc partsOf(d: Disk, path: string): seq[string] =
  let rel = relativePath(path, d.root)
  if rel != ".":
    for p in rel.split({DirSep, AltSep}):
      result.add(p)

proc nodeAt(d: Disk, parts: openArray[string]): Node =
  result = d.top
  for p in parts:
    doAssert p in result.names, "no " & p & " in the noted operations"
    result = result.names[p]

proc dirOf(d: Disk, path: string): (Node, string) =
  let parts = d.partsOf(path)
  (d.nodeAt(parts[0 ..< parts.high]), parts[^1])

proc drain(n: Node) =
  if n.onDrive:
    n.isSure = true
    n.onDrive = false
  for x in n.names.values:
    x.drain()

when defined(windows):
  proc keepNames(n: Node) =
    n.kept = n.names
    n.late.setLen(0)
    for x in n.names.values:
      if x.isDir:
        x.keepNames()

proc isUnder(path, root: string): bool =
  path == root or path.startsWith(root & DirSep)

proc apply*(d: var Disk, op: DiskOp) =
  if not op.path.isUnder(d.root):
    return
  case op.kind
  of doMake, doMakeDir:
    let (dir, name) = d.dirOf(op.path)
    if name in dir.names:
      if op.kind == doMake and dir.names[name].bytes.len > 0:
        dir.names[name].bytes.setLen(0)
        dir.names[name].isSure = false
    else:
      let n = Node(isDir: op.kind == doMakeDir, isSure: true)
      dir.names[name] = n
      dir.late.add(Change(name: name, node: n))
  of doWrite:
    let n = d.nodeAt(d.partsOf(op.path))
    n.bytes = op.data
    n.isSure = false
    n.onDrive = false
  of doToDrive:
    d.nodeAt(d.partsOf(op.path)).onDrive = true
  of doDrive:
    d.top.drain()
  of doFlush:
    d.nodeAt(d.partsOf(op.path)).isSure = true
    when defined(windows):
      d.top.keepNames()
  of doRename:
    let (dir, a) = d.dirOf(op.path)
    let (other, b) = d.dirOf(op.to)
    doAssert dir == other, "a rename from one directory into another"
    let n = dir.names[a]
    dir.names.del(a)
    dir.names[b] = n
    dir.late.add(Change(gone: a, name: b, node: n))
    when defined(windows):
      d.top.keepNames()
  of doRemove:
    let (dir, name) = d.dirOf(op.path)
    dir.names.del(name)
    dir.late.add(Change(gone: name))
  of doFlushDir:
    let n = d.nodeAt(d.partsOf(op.path))
    n.kept = n.names
    n.late.setLen(0)

proc takes(p: var Pick, rng: var Rand): bool =
  let i = p.asked
  inc p.asked
  case p.kind
  of pkAll:
    true
  of pkNone:
    false
  of pkOnly:
    i == p.one
  of pkAllBut:
    i != p.one
  of pkBits:
    (p.one shr i and 1) == 1
  of pkRandom:
    rng.rand(1) == 1

proc build(n: Node, at: string, p: var Pick, rng: var Rand, image: var Image) =
  var names = n.kept
  for c in n.late:
    if p.takes(rng):
      if c.gone.len > 0:
        names.del(c.gone)
      if c.name.len > 0:
        names[c.name] = c.node
  var sorted: seq[string]
  for name in names.keys:
    sorted.add(name)
  sorted.sort()
  for name in sorted:
    let x = names[name]
    let path = (if at.len == 0: name else: at / name)
    if x.isDir:
      image.add((path, true, @[]))
      x.build(path, p, rng, image)
    elif x.isSure or p.takes(rng):
      image.add((path, false, x.bytes))
    else:
      # Nothing of them, or a part.
      image.add(
        (path, false, x.bytes[0 ..< (if p.takes(rng): x.bytes.len div 2
            else: 0)])
      )

proc images*(d: Disk, rng: var Rand, atRandom = 24): seq[Image] =
  ## The images of a power cut now, each once: every combination while there are few things
  ## that may be there or not; otherwise all of them, none, each alone, all but each one,
  ## and `atRandom` others.
  var seen: HashSet[Hash]
  var found: seq[Image]
  proc add(p: Pick, rng: var Rand): int =
    var p = p
    var image: Image
    d.top.build("", p, rng, image)
    let h = hash(image)
    if not seen.containsOrIncl(h):
      found.add(image)
    p.asked

  let n = max(add(Pick(kind: pkAll), rng), add(Pick(kind: pkNone), rng))
  if n <= 7:
    for bits in 0 ..< 1 shl n:
      discard add(Pick(kind: pkBits, one: bits), rng)
  else:
    for i in 0 ..< n:
      discard add(Pick(kind: pkOnly, one: i), rng)
      discard add(Pick(kind: pkAllBut, one: i), rng)
    for _ in 1 .. atRandom:
      discard add(Pick(kind: pkRandom), rng)
  found

proc putUnder*(image: Image, root: string) =
  ## Makes the files of `image` under `root`, which is new.
  proc makeDir(path: string) =
    createDir(path)
    when defined(posix):
      setFilePermissions(path, {fpUserRead, fpUserWrite, fpUserExec})
    elif defined(windows):
      var errBuf: array[256, char]
      doAssert winProtectPath(cstring(path), 1, addr errBuf[0], cint(errBuf.len)) == 0,
        $cast[cstring](addr errBuf[0])

  removeDir(root)
  makeDir(root)
  for x in image:
    if x.isDir:
      makeDir(root / x.path)
    else:
      var text = newString(x.bytes.len)
      for i, b in x.bytes:
        text[i] = char(b)
      writeFile(root / x.path, text)
      when defined(posix):
        setFilePermissions(root / x.path, {fpUserRead, fpUserWrite})

func bytesAt*(image: Image, path: string): tuple[isThere: bool, bytes: seq[byte]] =
  for x in image:
    if x.path == path and not x.isDir:
      return (true, x.bytes)
