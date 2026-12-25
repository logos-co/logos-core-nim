## For a case about an end in real time (a `valid_until`, a `notAfter`) that no
## test clock can bring about: what has that end must be opened, and used, before
## it comes, for which a loaded machine may need seconds. So the case measures
## its opening, and starts again with twice the time when that took more than
## half of it.

import std/[monotimes, times]

const LongestMs = 600_000 ## then the case goes on, and shows what is wrong

type RealEnd* = object
  ms*: int ## how long after `begin` the end comes
  began: MonoTime

proc realEnd*(ms: int): RealEnd =
  RealEnd(ms: ms)

proc begin*(e: var RealEnd) =
  ## Just before what ends after `ms` is made.
  e.began = getMonoTime()

proc notAfter*(e: RealEnd): int64 =
  ## The same as a certificate's, in whole seconds and never before `ms`.
  getTime().toUnix + int64(e.ms div 1_000) + 1

proc tooSoon*(e: var RealEnd): bool =
  ## After the opening, which may have failed for this reason: whether it took
  ## more than half of `ms`. Then `ms` is twice as long, and the case starts again.
  result = e.ms < LongestMs and (getMonoTime() - e.began).inMilliseconds > e.ms div 2
  if result:
    e.ms *= 2
