## [IMPL-DECISION G1464] A Windows program that imports this runs with UTF-8 as its code
## page: its resource has a manifest that says so (`activeCodePage`; Windows 10 1903 and
## later, older ones pass it over). A call that takes a text in the code page then takes
## ours, also in a library that the program loads: a module's own, or the C library's
## `fopen`. Our own calls take wide text and do not need it.
##
## For the main module of a program alone. A library has the code page of the program
## that loads it.

{.used.}

when defined(windows):
  {.compile: "utf8codepage.c".}
