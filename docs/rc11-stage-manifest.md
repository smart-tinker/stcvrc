# RC11 Windows acceptance stage

The draft assembler remains manual on `workflow_dispatch` on `main` and waits for the synthetic `rc11-stage-contract` job. It fails before building or creating a draft if the exact-source `tools/network-lab/windows_idle_preflight.ps1` from #86 is absent. This PR does not dispatch the assembler.

The `RC11-WINDOWS-STAGE.zip` asset contains exactly the tool files enumerated by `SOURCE_FILES` in the [stage packager](../tools/network-lab/rc11_stage_package.py) at the exact `preflightStage.sourceCommit`, plus the fixed payload/data entries listed below. The same packager defines those payload paths and creates the complete root `source-manifest.json` from tool and payload records. The root manifest uses schema 1 and records every other archive file by relative path, byte size, and SHA-256. It excludes itself and the external `RC-MANIFEST.json`, so the digest chain has no recursive reference. Resolve the tool entry list from the exact source commit recorded in `preflightStage.sourceCommit`; do not use a newer packager copy as a substitute.

- `source-manifest.json`
- Every path in `SOURCE_FILES` at `preflightStage.sourceCommit` in the linked stage packager
- `payload/verge-mihomo.exe`
- `payload/Clash.Verge_2.5.8_x64-setup.exe`
- `payload/Clash.Verge_2.5.10_x64-setup.exe`
- `payload/cvr-2.5.8/clash-verge-service-install.exe`
- `payload/cvr-2.5.10/clash-verge-service-install.exe`
- `payload/cvr-2.5.8/clash-verge-service.exe`
- `payload/cvr-2.5.10/clash-verge-service.exe`
- `licenses/clash-verge-service-ipc/LICENSE`
- `provenance/cvr-service-install-helpers.json`

The reviewed stage source inventory includes windows_native_waits.ps1 and windows_idle_runtime_probes.ps1. The same verified ZIP contains the data-only target acceptance function `Invoke-CvrIdlePreflightTargetAcceptance` in `windows_idle_preflight_target_operator.ps1`. It takes protected Capture/Plan/Preflight receipt paths and expected identity, plan, stage-manifest and file-pin data; it revalidates the same stage and loads its internal implementation functions only from manifest-listed files. It does not accept caller-supplied callbacks, callback scripts or command overrides.

The function runs host-only DNS and HTTP challenge checks for the pinned 2.5.10 candidate and recovered 2.5.8 core with TUN disabled. Its separate receipts bind owner, challenge, process identity and core SHA and require confirmed cleanup. PASS also requires restoration of the original 2.5.8 Program Files/service split-core preimages, their SHA/ACL, legacy state and idle intent. Persisted machine-specific inputs and Capture/Plan/Preflight receipts remain under protected target-local `local` storage, outside the release package. Apply verification summaries are not persisted by the operator; if a caller elects to save them, they must also remain there. Hosted synthetic evidence does not replace issue #50 userVM acceptance or establish production TUN/VPN behavior.

The draft's `RC-MANIFEST.json` stays outside the archive and records the exact source commit, core/build identity, installer, Service IPC helper and service-binary pins, IPC license and provenance records, archive size/SHA-256, and external source-manifest SHA-256. The existing `SOURCE-BUILD.json`, notices, source inventory and `SHA256SUMS` remain part of the same byte read-back.

## Verify before Capture

1. Read the release record from the exact unpublished RC11 draft. Record its release ID, tag, `target_commitish`, and reviewed workflow/source SHA. Require the RC11 tag/title and `workflowHeadSha` to match that SHA. Confirm the draft is still unpublished.
2. Verify the downloaded release assets with `SHA256SUMS`. Verify `RC11-WINDOWS-STAGE.zip` size and SHA-256 against both `RC-MANIFEST.json` `files` and `preflightStage.archive`. Verify the exact source commit, RC11 core version/source commit/SHA/size, 2.5.8 recovery and 2.5.10 update installer identities and hashes, both Service IPC helper/service-binary pairs, and the IPC license/provenance records in `RC-MANIFEST.json` and `preflightStage`.
3. Before using any stage file, verify the archive's `source-manifest.json` bytes against `preflightStage.sourceManifest.sha256`. Require schema version 1, unique safe relative paths, and exact archive membership: `source-manifest.json`, every `SOURCE_FILES` path from the packager at `preflightStage.sourceCommit`, and the fixed payload/data entries listed above. Require `manifest.files` to contain every tool and fixed payload/data entry exactly once and no extra paths (it excludes `source-manifest.json` and `RC-MANIFEST.json`). Check each entry's byte size and SHA-256, then compare every tool file with the same path at `preflightStage.sourceCommit`; do not run files from an unverified extraction.
4. Build the accepted stage under a new local directory. Protect the empty root, each empty subdirectory and each empty file before writing/copying bytes. The ACL must be non-inheriting, owned by the current Windows user, and grant FullControl only to that owner, SYSTEM and local Administrators. `Set-CvrIdleCaptureAcl` in the verified `windows_idle_transaction.ps1` applies and checks this policy. Do not use an extracted tree with inherited or unverified ACLs as the stage root.
5. Create `local\capture-seed.json` outside the archive with the approved owner/session/service pins. Run `tools\network-lab\windows_idle_capture_operator.ps1` from Windows PowerShell 5.1 with the stage root and the externally pinned `sourceManifest.sha256`. The operator verifies the stage and fresh observations, then passes the same digest through Capture, Plan and read-only Preflight. A missing receipt or a rejected digest is not a successful handoff.

The archive contains no target identity, observation, profile, credential, host path or user-machine data. The owner/session seed and Capture/Plan/Preflight receipts remain protected under target-local `local` storage. Apply returns candidate and recovery verification summaries to the caller; it does not persist separate Apply receipt files. If a caller saves these summaries, they must remain under protected `local` storage. Package inspection itself does not perform machine-target Capture, Preflight or Apply. Hosted same-ZIP acceptance is synthetic and host-only; it does not replace issue #50 userVM acceptance or prove production TUN/VPN behavior.
