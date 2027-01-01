## For a case that lives over several decisions, each valid for a few seconds of real
## time. The Runtime asks for the next one only a part of that time ahead, and a machine
## that needs longer for it ends what nothing is wrong with. So the case runs in rounds.
## One that failed when a decision of it was over says nothing, and the next has twice
## the time, as in `support/realend`. The third is the last: what fails in it stands, as
## does in any round what failed while every decision was still valid.

import std/[strutils, times]
export strutils.contains
import ../../src/logos_core/runtime/engine
import ../../src/logos_core/testing/slowdown

const Rounds = 3

type
  Wrong* = object of CatchableError ## What `need` found, and the end of a round.

  Round* = object
    validMs*: int ## how long each decision is valid
    wrong*: string ## what was not as it must be
    over*: string ## which decision was over by then, if any

proc wrongly*(what, detail: string) {.noreturn.} =
  raise newException(Wrong, (if detail.len > 0: what & ": " & detail
    else: what))

template need*(cond: untyped, detail = "") =
  if not cond:
    wrongly(astToStr(cond), detail)

template needCode*(got, want: untyped) =
  ## The same for an error code, which it names.
  let code = got
  if code != want:
    wrongly(astToStr(got), $code & " and not " & $want)

template attempt*(r: var Round, whatIsOver: string, body: untyped) =
  ## `body`, up to the first thing that is not as it must be. Only then, and before the
  ## caller closes anything, is `whatIsOver` evaluated.
  try:
    body
  except CatchableError as e:
    r.wrong = e.msg
    r.over = whatIsOver
    if r.over.len == 0 and "has expired" in e.msg:
      r.over = "the Runtime said so. "

proc expiredIn*(e: Engine): string =
  ## Which execution or admission `e` has ended because its validity was over, if any.
  if e != nil:
    for d in e.diagnostics:
      if "ended" in d and "authority-expired" in d:
        return d & ". "

proc expired*(what: string, at: uint64): string =
  ## Whether `what`, valid until `at` (Unix time in ms; 0: no end), is over.
  let now = uint64(getTime().toUnixFloat * 1000)
  if at > 0 and now >= at:
    result = what & " was over " & $(now - at) & " ms ago. "

proc routeOver*(e: Engine, consumer, route: string): string =
  ## Whether a decision on `consumer`'s remote route is over, or has ended it.
  if e != nil and route.len > 0:
    let record = e.srcRouteForTests(consumer, route)
    if "authority-expired" in record:
      result = "the route: " & record & ". "
    result.add(
      expired(
        "the route's `remote_use_scope` decision",
        e.srcRemoteUseForTests(consumer, route),
      )
    )
    result.add(expired("the route", e.srcRouteExpiryForTests(consumer, route)))

proc inRounds*(firstMs: int, round: proc(r: var Round)): string =
  ## What was not as it must be in the round that counts; empty if nothing.
  for n in 0 ..< Rounds:
    var r = Round(validMs: (firstMs * min(Slow, 4)) shl n)
    round(r)
    if r.over.len == 0:
      # `return r.wrong` leaves the earlier round's sentence allocated (Nim 2.2.14).
      result = r.wrong
      return
    result =
      r.wrong & ", with decisions valid for " & $r.validMs &
      " ms, of which one was over: " & r.over
    if n + 1 < Rounds:
      echo "    ", result, "So again, with twice the time."
  result.add("It was so in each round before: that is hardly the machine.")
