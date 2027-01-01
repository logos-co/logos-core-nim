## The Capability Authority's writing thread [IMPL] (DECISIONS G1526).
##
## The authority decides on one thread and writes on this one, so a disk that stands still
## holds no decision. It hands over jobs: lists of steps, each one file to write or to
## remove. They are done in order, one at a time, and a job ends at its first step that
## fails. Each has one answer, which comes in the same order.
##
## One thread does all writing once the authority is open. So no older state of a file can
## land after a newer one. What goes over is bytes and numbers, never a reference.

{.push raises: [].}

import std/atomics
when defined(lcnTestHooks):
  from std/os import sleep
import results
import ../runtime/bell
import ./persist

export persist

type
  Job = object
    steps: seq[Step]
    isLast: bool

  Done* = object
    made*: int ## the steps that were done, from the first
    isGood*: bool ## all of them

  WriterShared = object
    jobs: Channel[Job]
    answers: Channel[Done]
    bell: Bell ## of the authority: rung for each answer
    thread: Thread[ptr WriterShared]
    dir: cstring
    failAfter, failNext, failAll: Atomic[int] ## `failForTests`

  Writer* = ptr WriterShared

when defined(lcnTestHooks):
  var
    held, atOnce: Atomic[bool]
    keptSegment: Atomic[int64] ## + 1; 0: none

  proc holdAuthorityWritesForTests*(on: bool) =
    ## A disk that stands still for every authority of this process, while `on`.
    held.store(on)

  proc answerAtOnceForTests*(on: bool) =
    ## A disk that takes no time: while `on`, whoever looks for an answer finds it there.
    atOnce.store(on)

  proc keepSegmentForTests*(first: int64) =
    ## No removal of the segment that begins with the record `first` succeeds, as when
    ## another program has its file open on Windows; -1: each does.
    keptSegment.store(first + 1)

proc fails(w: Writer): bool =
  if w.failAll.load > 0:
    return true
  if w.failAfter.load > 0:
    w.failAfter -= 1
    return false
  if w.failNext.load > 0:
    w.failNext -= 1
    return true
  false

proc work(w: ptr WriterShared) {.thread.} =
  let dir = $w.dir
  while true:
    var job: Job
    try:
      job = w.jobs.recv()
    except Exception:
      return # [IMPL] cannot happen for these value-only messages
    if job.isLast:
      return
    var done: Done
    for s in job.steps:
      when defined(lcnTestHooks):
        while held.load:
          sleep(1)
        let kept = keptSegment.load
        if kept > 0 and s == segmentRemoval(uint64(kept - 1)):
          break
      if w.fails or perform(dir, s).isErr:
        break
      inc done.made
    done.isGood = done.made == job.steps.len
    try:
      w.answers.send(done)
    except Exception:
      discard
    w.bell.ring()

proc startWriter*(dir: string, bell: Bell): Result[Writer, string] =
  ## Writes under `dir`, whose lock the caller holds until after `stop`.
  let w = createShared(WriterShared)
  w.jobs.open()
  w.answers.open()
  w.bell = bell
  w.dir = cast[cstring](allocShared0(dir.len + 1))
  if dir.len > 0:
    copyMem(w.dir, unsafeAddr dir[0], dir.len)
  try:
    createThread(w.thread, work, w)
  except Exception as e:
    w.jobs.close()
    w.answers.close()
    deallocShared(w.dir)
    deallocShared(w)
    return err("cannot start the authority's writing thread: " & e.msg)
  ok(w)

proc hand*(w: Writer, steps: sink seq[Step]) =
  try:
    w.jobs.send(Job(steps: steps))
  except Exception:
    discard # [IMPL] cannot happen for these value-only messages

proc tryNext*(w: Writer): Opt[Done] =
  ## The next answer, if it is there. The bell is rung after each. A job is out.
  try:
    when defined(lcnTestHooks):
      if atOnce.load:
        return Opt.some(w.answers.recv())
    let (isThere, d) = w.answers.tryRecv()
    if isThere:
      return Opt.some(d)
  except Exception:
    discard
  Opt.none(Done)

proc failForTests*(w: Writer, after, next: int, all: bool) =
  ## After `after` more steps the next `next` fail, or every one does while `all`. No job
  ## is out.
  w.failAfter.store(after)
  w.failNext.store(next)
  w.failAll.store(ord(all))

proc stop*(w: Writer) =
  ## Waits for the jobs that are out, then ends the thread. Every answer was taken.
  try:
    w.jobs.send(Job(isLast: true))
    joinThread(w.thread)
  except Exception:
    discard
  w.jobs.close()
  w.answers.close()
  deallocShared(w.dir)
  deallocShared(w)
