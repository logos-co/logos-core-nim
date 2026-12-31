# One case holds a consumer's Runtime whose connections are sockets of the test process, to cut
# their path (`support/tcptimes.losePath`), which only Linux can: DECISIONS G125 (b), G1353.
when defined(linux):
  switch("define", "lcnInProcessRemote")
