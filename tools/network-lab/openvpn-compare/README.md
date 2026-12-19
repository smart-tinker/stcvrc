# OpenVPN source-level test comparison: Mihomo v1.19.35 vs STCVRC main

This one-off #10 follow-up compares exact source snapshots: upstream Mihomo tag v1.19.35 at
af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0 and STCVRC main at
05feeeb440195ba33f499389aaa6229ed455a769. The existing Network Lab workflow runs the
comparison in a branch-only step on its single linux-lab runner; ordinary PR checks remain active.

Both source trees use the same Go 1.26.10 toolchain, verified by SHA-256
ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5, and the same flags:
-p=2 -mod=readonly -tags=with_gvisor -trimpath -buildvcs=false. The upstream tag is peeled
and checked against the pinned commit. One test-only overlay is copied into each temporary
source tree; no production source or patch is transferred between the products.

First, the unmodified source trees run the standard OpenVPN Go rekey, SoftReset,
data-channel swap, and shared TestLzo1xSafe unit tests. Only after both baseline runs
does CI copy the existing TLS PUSH observation test and a source-specific test adapter
into temporary trees. Mihomo reuses its existing newTestClient adapter; STCVRC uses its
existing in-memory PacketIO directly. No product source is changed.

The PUSH test records silent, AUTH_PENDING, and multi-part PUSH_REPLY behavior.
Differences are reported as observations; missing observations, adapter/build failures,
and failures in standard Go tests fail CI. The summary records exact source SHAs and
all three PUSH outcomes for each product.

Runtime traffic was not tested: idle and idle-local resume, idle-lzo negotiation, and live
server-initiated rekey remain unrun. This step does not launch OpenVPN, create a TUN device,
or build a full core executable. These source-level Go tests do not establish live-server,
OS networking, Windows, UDP/DNS, or user acceptance.

No release executable, Actions artifact, persistent cache, profile, credential, or secret is used.
The Go toolchain, module cache, source trees, logs, and test identities stay in a temporary
directory removed when the job exits.
