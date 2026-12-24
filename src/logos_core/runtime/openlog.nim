## [IMPL; SPEC RUNTIME l.3427-3440 (RUN-1325 to RUN-1328)] What the Runtime
## writes among its diagnostics about consumers without an enrollment (Open
## Admission), which anyone who reaches such a listener can cause at will. Pure:
## the caller gives the time, in nanoseconds of a monotonic clock, and writes
## what comes back.
##
## The first `lines` things that happen are written as lines of their own, with
## everything known of them. What follows is counted, by what happened and why,
## and becomes one line for each `interval`, however much it was. An interval in
## which nothing happened ends the counting, and the next thing is a line of
## its own again.
##
## A count keeps what a line of its own tells apart: a refusal from an end, an
## end's cause, and an exhausted limit from every other refusal. `cause` is the
## Runtime's own words, never the caller's; past `MaxCauses` different ones the
## others are counted together.

{.push raises: [].}

import std/[algorithm, tables]
import results

export results

type
  OpenNews* = enum
    ## What happened, as a count names it.
    onHandshakeFailed = "failed handshakes"
    onHelloRefused = "refused Hellos"
    onAdmitted = "admissions"
    onEnded = "ended admissions"
    onRouteFailed = "failed route requests"
    onSessionRefused = "refused provider connections"
    onSession = "provider sessions"
    onSessionEnded = "ended provider sessions"
    onSessionFault = "faults of provider sessions"

  OpenLog* = object
    own: int ## lines of their own since the last quiet interval
    counting: bool ## the interval before this one was not quiet
    held: Table[(OpenNews, string), uint64]
    warn: bool ## something counted is a warning
    since: int64
    endsAt: Opt[int64] ## the running interval's end; none: nothing happened

  OpenCount* = tuple[text: string, warn: bool] ## the line of one interval

const
  MaxCauses* = 64 ## [IMPL] different (what, why) in one count
  OtherCauses = "other causes"

func plus(a, b: uint64): uint64 =
  ## [IMPL] Saturating.
  if a > high(uint64) - b:
    high(uint64)
  else:
    a + b

proc note*(
    log: var OpenLog,
    news: OpenNews,
    cause: string,
    count: uint64,
    now, interval: int64,
    lines: int,
    warn = false,
): bool =
  ## `count` things that happened at `now`: true when they get a line of their
  ## own, false when they are counted.
  if log.endsAt.isNone:
    log.since = now
    log.endsAt = Opt.some(now + interval)
  if not log.counting and log.own < lines:
    inc log.own
    return true
  var k = (news, cause)
  if k notin log.held and log.held.len >= MaxCauses:
    k = (news, OtherCauses)
  log.held[k] = log.held.getOrDefault(k).plus(count)
  if warn:
    log.warn = true
  false

func due*(log: OpenLog): Opt[int64] =
  ## When the running interval ends.
  log.endsAt

proc counted(log: var OpenLog, now: int64): Opt[OpenCount] =
  ## The one line of what was counted; none when nothing was.
  if log.held.len == 0:
    return Opt.none(OpenCount)
  var line =
    "Open Admission, counted over " & $((now - log.since) div 1_000_000_000) & " s: "
  var first = true
  for news in OpenNews:
    var total = 0'u64
    var causes: seq[(uint64, string)]
    for k, n in log.held:
      if k[0] == news:
        total = total.plus(n)
        if k[1].len > 0:
          causes.add((n, k[1]))
    if total == 0:
      continue
    causes.sort(
      proc(a, b: (uint64, string)): int =
        if a[0] != b[0]:
          cmp(b[0], a[0])
        else:
          cmp(a[1], b[1])
    )
    if not first:
      line.add("; ")
    first = false
    line.add($total & " " & $news)
    for i, (n, why) in causes:
      line.add((if i == 0: " (" else: ", ") & $n & ": " & why)
    if causes.len > 0:
      line.add(")")
  result = Opt.some((line, log.warn))
  log.held.clear()
  log.warn = false

proc ended*(log: var OpenLog, now, interval: int64): Opt[OpenCount] =
  ## At `now`: the count's line when the interval ended and something was
  ## counted in it. The next one begins then; after a quiet interval none does.
  if log.endsAt.isNone or now < log.endsAt.get:
    return Opt.none(OpenCount)
  result = log.counted(now)
  if result.isSome:
    log.counting = true
    log.since = now
    log.endsAt = Opt.some(now + interval)
  else:
    log = OpenLog()

proc rest*(log: var OpenLog, now: int64): Opt[OpenCount] =
  ## At a stop: what is counted and not written yet.
  result = log.counted(now)
  log = OpenLog()

{.pop.}
