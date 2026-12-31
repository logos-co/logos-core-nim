## A test clock that runs as the real one does, so that what waits on the real
## monotonic clock and what reads this one agree, and whose wall time a test can
## set back while it runs. For the engines and `support/fakeca` of one test.

{.push raises: [].}

import std/[atomics, monotimes, os, times]
import logos_sdk_common/base/clock

type
  Ticking = object
    clock: Clock
    done: Atomic[bool]

  RunningClock* = object
    ticking: ptr Ticking
    thread: Thread[ptr Ticking]

proc tick(t: ptr Ticking) {.thread.} =
  ## Whole milliseconds, counted from one start, so that nothing adds up.
  let start = getMonoTime()
  var gone = 0'i64
  while not t.done.load:
    sleep(1)
    let now = (getMonoTime() - start).inMilliseconds
    if now > gone:
      t.clock.advance(now - gone)
      gone = now

proc start*(c: var RunningClock) =
  ## At the machine's wall time.
  c.ticking = createShared(Ticking)
  c.ticking.clock = newTestClock(systemClock().wallMs)
  try:
    createThread(c.thread, tick, c.ticking)
  except ResourceExhaustedError as e:
    doAssert false, e.msg

func clock*(c: RunningClock): Clock =
  c.ticking.clock

proc setBack*(c: RunningClock, ms: int64) =
  ## The wall time alone. A tick at the same moment may be lost.
  c.clock.setWall(c.clock.wallMs - ms)

proc finish*(c: var RunningClock) =
  ## Once nothing reads the clock any more.
  c.ticking.done.store(true)
  joinThread(c.thread)
  var clock = c.ticking.clock
  freeClock(clock)
  deallocShared(c.ticking)
  c.ticking = nil

{.pop.}
