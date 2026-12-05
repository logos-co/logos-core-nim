## A Module Host's step trace, for a diagnosis only [IMPL; core-pm-stop]: in a
## build with `-d:lcnStepTrace` (a suite compiled with it builds its Module Host
## and Package Manager library with it too: `modulehostbuild`, `pmbuild`) and
## `LCN_TEST_STEP_TRACE` set in the host's environment, one stderr line per
## traced step, `step-trace <wall clock> <thread> <text>`, so a case that
## points the host's stderr at a file (`test_pm_module`'s `startedLogging`)
## can tell where the module thread was when a stop ran out of time. The text
## holds names and counts, never a payload. Otherwise it compiles to nothing:
## the host itself has no test hooks.

when defined(lcnStepTrace):
  import std/[os, times]

  proc stepTrace*(text: string) {.gcsafe, raises: [].} =
    if not existsEnv("LCN_TEST_STEP_TRACE"):
      return
    {.cast(gcsafe).}:
      try:
        let at = now().format("HH:mm:ss'.'fff")
        stderr.write("step-trace " & at & " t" & $getThreadId() & " " & text & "\n")
        stderr.flushFile()
      except CatchableError:
        discard

else:
  template stepTrace*(text: string) =
    discard
