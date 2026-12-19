# OpenVPN product comparison: Mihomo v1.19.35 vs STCVRC main

This one-off #10 follow-up reuses the isolated loopback lab from #11 (harness commit
f2d5b217a1cae637dd28bf6c552b9f3f8cfbc5bd) through the existing Network Lab workflow.
The branch-only comparison step is appended to its existing linux-lab job and shares
that job's standard runner with ordinary checks; a shell guard skips fork-owned refs.
It compares fresh products at upstream v1.19.35 commit
af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0 and STCVRC main snapshot
05feeeb440195ba33f499389aaa6229ed455a769. The source SHAs are fixed for this run;
no production patch is copied between trees.

Both binaries are freshly built on one standard Ubuntu runner with Go 1.26.10,
CGO disabled, linux/amd64, and identical flags:
-p=2 -mod=readonly -tags=with_gvisor -trimpath -buildvcs=false. Go is downloaded
from go.dev and checked against the pinned SHA-256. The upstream tag is fetched
and peeled to the pinned commit. Fresh binary SHA-256 values, Go version, and
OpenVPN/server package versions are written to the Actions log and summary.
No release executable, Actions artifact, persistent cache, profile, credential,
or secret is used. The Go toolchain, module cache, builds, logs, and synthetic
test identities stay under a temporary directory removed when the job exits;
the exact harness clone exists only on the disposable runner.

The same isolated cases run once against each core:

- Server-pushed keepalive and idle resume without local timers.
- The same idle case with local ping=1 and ping-restart=5.
- Local timers plus negotiated comp-lzo.
- A 200-line HTTP stream during repeated server-initiated rekey.
- Deferred PUSH_REQUEST in the same test-only TLS-server case as #11, including
  silent, AUTH_PENDING, and multi-part PUSH_REPLY behavior. This test file is
  copied into each temporary source tree; it does not modify production source.

Each traffic case has a direct-path negative control and must establish a valid
baseline. An observed product failure remains FAIL in the comparison table while
the job can still succeed; missing baselines, mismatched source/binary identity,
incomplete test execution, or malformed evidence are INVALID and fail the job.
Measured cases are not retried. Readiness probes happen only before the measured
window.

This scoped comparison does not test URLTest, link-loss recovery, real-server
deferred authentication, Windows/TUN, corporate services, or user acceptance.
A green job means the experiment completed with valid observations; it is not
product acceptance and does not authorize merge or release.
