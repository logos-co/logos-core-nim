## A Windows program that says which code page it runs with [IMPL-DECISION G1464].

import ../../src/logos_core/utf8codepage

when defined(windows):
  proc getACP(): cuint {.importc: "GetACP", header: "<windows.h>", stdcall.}
  echo getACP()
