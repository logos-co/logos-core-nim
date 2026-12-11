# Windows AF_UNIX probes (step 5-4, G107)

What TRANSPORT §8.2.1 (T l.1129-1153) makes Windows support depend on, measured. These are `[IMPL]`
tools, not tests: nothing here is part of `nimble test`, and nothing here builds on POSIX.

| File | Measures |
|---|---|
| `winprobe.c` | Q1-Q10, Q12-Q15 of the step 5-4 plan: AF_UNIX basics and paths, peer-query attribution, listener transfer and handle hygiene, the held process reference, DACLs, the reparse-tag check, ancestors, the G108 carrier, Job Objects, the build |
| `loopprobe.nim`, `loopprobe.c` | Q11: four ways to drive AF_UNIX sockets from chronos 4.4.1's Windows dispatcher without a fork |
| `facts/<build>.<ubr>-<machine>-<probe>.txt` | The raw output per measured build: the evidence TRANSPORT l.1151 asks for before support is claimed on a build. A build qualifies by its OS build and its `afunix.sys` build (G333, owner 2026-11-17); the patch level (UBR) is recorded, not keyed. Measured: 26300 and 26200 (the Windows test machine, after and before its 2026-12-09 update), 26100 (`windows-2025`), 20348 (`windows-2022`) |

Two facts in the 26300 files differ from the 26200 ones for reasons other than the build:

- **The profile folder's extra entry is the machine's, not the build's.** In the 26300 facts the first
  account's profile (`C:\Users\<user>`) carries a full-control, inheritable entry for the machine's second,
  standard account (RID 1002, the account of `26200.9974-winvm-other-standard.txt`), and everything under it
  inherits that entry. The 26200 facts have none. An update does not grant one local account another's
  profile, so it is a setting of the test machine. It does not touch what G333 qualifies, since the product
  sets its own protected DACLs. It does change where the suites run there: the product refuses an ancestor
  that gives another principal such rights (`sock_win.c`, the G332 Q10 ancestor check), so every suite on
  that machine takes `makeShortBase`'s fallback under the drive root (`shortdir.nim`) instead of `%TEMP%`.
- **`Q5.peer_exit.open_exited_pid_after_close` reads `opened` in the elevated column**, where every other
  column of the five files reads `err=87`. It is recorded and not relied on: G330 never opens a process by
  the pid the peer query gives, and keeps a handle it took before.

## Running

The CI leg's `probe` step builds and runs both, writes `build\winprobe\facts\<build>.<ubr>-<machine>-<probe>.txt`
(the SID and user name already replaced) and compares each with the committed file for the same OS build,
ignoring pids, handle values, timings and the scratch path (DECISIONS G334). By hand, from a checkout:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -File tools\ci\windows.ps1 toolchain -ToolDir <dir>
powershell -NoProfile -ExecutionPolicy Bypass -File tools\ci\windows.ps1 setup -ToolDir <dir>
powershell -NoProfile -ExecutionPolicy Bypass -File tools\ci\windows.ps1 probe -ToolDir <dir> -Machine <name>
```

Or directly, with the MinGW-w64 gcc and Nim 2.2.14:

```bat
gcc -O1 -Wall -o winprobe.exe tools\winprobe\winprobe.c -lws2_32 -ladvapi32 -lversion
winprobe.exe > winprobe-facts.txt
nim c -d:release --path:<chronos> --path:<results> --path:<stew> tools\winprobe\loopprobe.nim
tools\winprobe\loopprobe.exe <short scratch dir> > loopprobe-facts.txt
```

- **Rights.** `winprobe` needs no administrator rights and changes no system setting.
- **Two columns.** Run elevated, it runs every question as it is (`elevated`), then again under a filtered
  token (`standard`).
- **Output.** Each line is `fact <run>:<question>.<name> <value>`, so two builds diff line by line.
- **Before committing.** Replace the machine part of the user SID and the user name (`<machine>`,
  `<user>`), since the repository is public.

Do not import user32.dll into `winprobe.c`. A restricted child that imports it does not start under an ssh
logon (0xc0000142).
