## [IMPL-DECISION G1503] Core, and every program and library that is built from its source, is
## compiled with `--mm:orc` only. A module, and a host app that embeds the built library
## `liblogos_runtime`, may use refc or ORC: they do not compile core.
##
## Each of core's and logosd's programs and libraries imports this file, and so does
## `transport/io/sock`, which most code that compiles a part of core reaches.
## `tests/test_orc_only.nim` checks that each of core's refuses.

when not compileOption("mm", "orc"):
  {.
    error:
      "logos_core is built with --mm:orc only (DECISIONS G1503): build this program with " &
      "it, and a module that needs --mm:refc as a library of its own"
  .}
