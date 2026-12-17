## `test_hosted_routes` in the C form (C1 plan §2.8; DECISIONS G1125): every case
## against the C test host (`tests/support/cmember_host.c`), a program written
## against `include/lcn/member.h` whose members run with `LCN_MEMBER_RETURN`.
## `testing/modulehostbuild` builds it for `LCN_TEST_HOST_FORM=c`. Linux and
## macOS: the library is not published for Windows or a phone.

when defined(windows) or defined(ios) or defined(android):
  import unittest2

  suite "host.form: the C form of test_hosted_routes":
    test "[IMPL-DECISION G1125] the C test host is for Linux and macOS":
      skip()
else:
  import std/os
  putEnv("LCN_TEST_HOST_FORM", "c")
  include ./test_hosted_routes
