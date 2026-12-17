## A library the sandbox entry's case loads, after the sandbox, from a host
## program's read-only path (DECISIONS G1117; `test_sandbox`, "sandbox.entry").
## Built with `--app:lib --noMain`: nothing runs at load.

proc lcnProbeValue(): cint {.exportc: "lcn_probe_value", dynlib, cdecl.} =
  42
