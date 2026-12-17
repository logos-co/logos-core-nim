## The C test host's build (C1 plan §2.8; DECISIONS G1125): the `main` of
## `cmember_host.c`, a program written against `lcn/member.h`, with the kit's
## C entry points (`liblcn_member`) linked in from the tree under test.
## `testing/modulehostbuild` builds it from `coreSrcDir` (G459) with the
## suite's memory manager and sanitizer, `--noMain` and `-d:noSignalHandler`.

{.passc: "-DLCN_TEST_STATIC_KIT".}
{.compile: "cmember_host.c".}

import ../../liblcn_member
