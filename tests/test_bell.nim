## The Runtime thread's sleep (`runtime/bell.nim`; DECISIONS G1439): it ends at its deadline
## and at a ring, whatever the wall clock does meanwhile.

import std/[monotimes, os, times, typedthreads]
import unittest2
import results
import ../src/logos_core/runtime/bell
import ../src/logos_core/testing/slowdown

when defined(posix):
  {.passc: "-D_GNU_SOURCE".}
  when defined(linux):
    {.passl: "-ldl".}
  # This program's own `clock_gettime`: the wall clock is `lcnWallAhead` seconds ahead of the
  # kernel's. Who reads it and then hands the kernel a wall time to wait for is where a
  # program is whose clock is set back by as much right after the reading.
  {.
    emit: """
#include <dlfcn.h>
#include <string.h>
#include <time.h>
static volatile long lcnWallAhead;
int clock_gettime(clockid_t id, struct timespec *t) {
  static int (*real)(clockid_t, struct timespec *);
  if (!real) real = (int (*)(clockid_t, struct timespec *))dlsym(RTLD_NEXT, "clock_gettime");
  memset(t, 0, sizeof *t);
  int r = real(id, t);
  if (r == 0 && id == CLOCK_REALTIME) t->tv_sec += lcnWallAhead;
  return r;
}
"""
  .}
  var wallAhead {.importc: "lcnWallAhead", nodecl, volatile.}: clong

proc msSince(t: MonoTime): int64 =
  (getMonoTime() - t).inMilliseconds

type Late = tuple[bell: Bell, ms: int]

proc ringLate(x: Late) {.thread.} =
  sleep(x.ms)
  x.bell.ring()

suite "run.bell: the Runtime thread's sleep":
  # A wait ends when less than a millisecond is left.
  test "a wait ends at its deadline, and at a ring before it":
    let b = newBell()
    for ms in [0, 1, 150, 1100]:
      let t = getMonoTime()
      b.wait(Opt.some(t + initDuration(milliseconds = ms)))
      check msSince(t) >= ms - 1 and msSince(t) < ms + 1000 * Slow
    # A ring before the wait is not lost, and is taken once.
    b.ring()
    var t = getMonoTime()
    b.wait(Opt.some(t + initDuration(seconds = 30)))
    check msSince(t) < 1000 * Slow
    t = getMonoTime()
    b.wait(Opt.some(t + initDuration(milliseconds = 50)))
    check msSince(t) >= 49
    var late: Thread[Late]
    createThread(late, ringLate, (b, 100))
    t = getMonoTime()
    b.wait(Opt.some(t + initDuration(seconds = 30)))
    check msSince(t) < 10_000 * Slow
    joinThread(late)
    createThread(late, ringLate, (b, 100))
    b.wait()
    joinThread(late)
    b.freeBell()

  test "[IMPL-DECISION G1439] a wall clock that is set back or forward during a wait does not move its end":
    when not defined(posix):
      skip() # a wait takes a span there
    else:
      for ahead in [3600, -3600]:
        checkpoint $ahead
        let b = newBell()
        # Without the cure the wait would last an hour: this ends it.
        var late: Thread[Late]
        createThread(late, ringLate, (b, 3000 * Slow))
        wallAhead = clong(ahead)
        let t = getMonoTime()
        b.wait(Opt.some(t + initDuration(milliseconds = 200)))
        let took = msSince(t)
        wallAhead = 0
        checkpoint $took & " ms"
        check took >= 199 and took < 2000 * Slow
        joinThread(late)
        b.freeBell()
