## [IMPL-DECISION G1503] Imported into each module library that the `-kit-refc` checks build
## (`nix/core.nix`), so that a check whose modules are not refc after all does not compile.

when not compileOption("mm", "refc"):
  {.error: "a module library of a -kit-refc check is not built with --mm:refc".}
