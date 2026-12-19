"""Contract checks for the native Windows acceptance harness.

The end-to-end behavior is exercised by windows-2022 in test.yml. These checks
keep the disposable-runner, route-scope, service identity, and DNS assertions
wired into that native job.
"""
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
INSTALLER_SMOKE = ROOT / "tools" / "network-lab" / "windows_install_update.ps1"
NATIVE_SMOKE = ROOT / "tools" / "network-lab" / "windows_native_acceptance.ps1"
PORT_PLAN = ROOT / "tools" / "network-lab" / "windows_native_port_plan.ps1"


class NativeWindowsAcceptanceContract(unittest.TestCase):
    def test_fresh_windows_core_is_bound_to_rc11_build_report_and_preserves_rc9_pin(self):
        manifest = json.loads((INSTALLER_SMOKE.parents[2] / "candidates" / "cvr-2.5.10" / "inputs.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["windowsNativeCandidate"], {
            "releaseId": 446278043,
            "tag": "stcvrc-1.19.33-rc.9",
            "candidate": "STCVRC 1.19.33 RC9",
            "assetId": 751963784,
            "assetName": "verge-mihomo.exe",
            "assetSize": 60833280,
            "sha256": "1e8648cf8a53a96697bfda5a53bbf3393a042430f5ec4e963c8f19dc83a5523e",
        })
        source = INSTALLER_SMOKE.read_text(encoding="utf-8")
        for identity in (
            "$build.version -cne '1.19.33-STCVRC-rc.11'",
            "$build.core_source_commit -cne 'a884ad53a3999dd35acab979e0bb040c47f6dbc9'",
            "$build.selected_dependency_versions.'github.com/gobwas/ws' -cne 'v1.5.0'",
            "$build.selected_dependency_versions.'github.com/insomniacslk/dhcp' -cne 'v0.0.0-20260719225207-c76316d4aa82'",
            "$coreEntries[0].size",
            "Get-FileHash -LiteralPath $env:CUSTOM_CORE -Algorithm SHA256",
            "windows_core_identity.ps1",
            "$expectedCoreVersion = Get-StcvrcWindowsCoreVersionIdentity -Build $build",
            "Test-StcvrcWindowsCoreVersionOutput -VersionLines",
            "Assert-StcvrcWindowsCoreVersionOutputVectors",
        ):
            with self.subTest(identity=identity):
                self.assertIn(identity, source)
        self.assertNotIn("$manifest.windowsNativeCandidate", source)
        self.assertNotIn("stcvrc-1.19.33-rc.9", source)
        identity = source.split("$coreSha = [string]$coreEntries[0].sha256", 1)[1].split("$installerPaths =", 1)[0]
        self.assertLess(identity.index("(Get-Item -LiteralPath $env:CUSTOM_CORE).Length"),
                        identity.index("$env:CUSTOM_CORE -v"))
        self.assertLess(identity.index("Get-FileHash -LiteralPath $env:CUSTOM_CORE"),
                        identity.index("$env:CUSTOM_CORE -v"))

    def test_core_preimage_backups_require_pinned_path_hash_and_acl(self):
        source = INSTALLER_SMOKE.read_text(encoding="utf-8")
        path_helper = (INSTALLER_SMOKE.parent / "windows_core_preimage_paths.ps1").read_text(encoding="utf-8")
        idle_transaction = (INSTALLER_SMOKE.parent / "windows_idle_transaction.ps1").read_text(encoding="utf-8")
        workflow = (ROOT / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")

        self.assertIn("-Label $target.backupLabel", source)
        self.assertIn("-Label '258-stock'", source)
        self.assertIn("Save-CvrCorePreimageBackup", source)
        self.assertIn("Get-CvrCorePreimageBackupBytes", source)
        self.assertIn("backupPathPin = $backup.backupPathPin", source)
        self.assertIn("backupDirectorySddl = $backup.backupDirectorySddl", source)
        self.assertIn("[IO.Path]::GetFileName($backupPath) -cne 'verge-mihomo.exe'", path_helper)
        self.assertIn("$backupPath -ine $backupPathPin", path_helper)
        self.assertIn("backup SHA256 mismatch", path_helper)
        self.assertIn("Assert-CvrIdleCaptureAcl -Path $backupDirectory -Directory", path_helper)
        self.assertIn("Assert-CvrIdleCaptureAcl -Path $backupPath", path_helper)
        self.assertIn("directory SDDL SHA256 expected=", path_helper)
        self.assertIn("file SDDL SHA256 expected=", path_helper)
        self.assertIn("[IO.Path]::GetFullPath([string]$pinnedFiles[$entryInfo.pin])", idle_transaction)
        self.assertIn("Get-CvrCorePreimageBackupBytes -Entry $entry", idle_transaction)

        restore = source.split("function Restore-CvrCorePairPreimage", 1)[1].split(
            "function Save-CvrSyntheticStockCore", 1
        )[0]
        pf_validation = restore.index("Get-CvrCorePreimageBackupBytes -Entry $Preimage.programFiles")
        service_validation = restore.index("Get-CvrCorePreimageBackupBytes -Entry $Preimage.service")
        first_live_write = restore.index("Restore-CvrCoreFilePreimage -Entry $Preimage.programFiles")
        self.assertLess(pf_validation, first_live_write)
        self.assertLess(service_validation, first_live_write)

        self.assertIn("Test-CvrCorePreimageBackupPathContract", path_helper)
        check = workflow.index("Test-CvrCorePreimageBackupPathContract -Root $env:RUNNER_TEMP")
        build = workflow.index("- name: Fresh native Windows core build")
        self.assertLess(check, build)

    def test_recovery_restores_original_split_core_pair_before_native_check(self):
        source = INSTALLER_SMOKE.read_text(encoding="utf-8")
        self.assertIn("$originalCorePair = $idleBaselineCapture.corePair", source)
        self.assertIn("Restore-CvrCorePairPreimage -Preimage $originalCorePair -HelperVersion '2.5.8'", source)
        self.assertIn("-ExpectedProgramFilesCoreSha $originalCorePair.programFiles.sha256", source)
        self.assertIn("-ExpectedServiceCoreSha $originalCorePair.service.sha256", source)
        self.assertIn("-RecoveryServiceCorePreimagePath $originalCorePair.service.backup", source)
        self.assertIn("-ExpectedProgramFilesCoreSha256 $ExpectedProgramFilesCoreSha", source)
        self.assertIn("-ExpectedServiceCoreSha256 $ExpectedServiceCoreSha", source)
        self.assertIn("if ($originalCorePair.programFiles.sha256 -cne $stockProgramFilesCore.sha256)", source)
        self.assertIn("if ($originalCorePair.programFiles.sha256 -ceq $coreSha)", source)
        self.assertIn("if ($originalCorePair.service.sha256 -cne $coreSha)", source)
        self.assertIn("GetFileName([string]$env:CUSTOM_CORE) -cne 'verge-mihomo.exe'", source)
        self.assertIn("Invoke-CvrPinnedNativeHelper -Version $HelperVersion -FilePath $helpers[0].FullName -ExpectedSha256 $helperPin.sha256", source)
        self.assertIn("-ArgumentList @('--install-core',$installedCore,'--sha256',$coreSha)", source)
        self.assertIn("-OperationTimeoutMilliseconds 60000 -CleanupTimeoutMilliseconds 10000", source)
        native = NATIVE_SMOKE.read_text(encoding="utf-8")
        self.assertIn("$script:expectedProgramFilesCoreSha -cne $coreSha", native)
        self.assertIn("$script:expectedServiceCoreSha -cne $coreSha", native)
        service_identity = native.split("function Assert-LiveCoreIdentity", 1)[1].split(
            "function Assert-LiveSidecarCoreIdentity", 1
        )[0]
        sidecar_identity = native.split("function Assert-LiveSidecarCoreIdentity", 1)[1].split(
            "function Get-RuntimeDnsListen", 1
        )[0]
        self.assertIn("$script:expectedServiceCoreSha", service_identity)
        self.assertIn("$script:expectedProgramFilesCoreSha", sidecar_identity)
        self.assertIn("original pair after native recovery", source)


    def test_positive_intent_refusal_logs_presence_flags_only(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        guard = source.split("function Assert-CvrNativePositiveIntent", 1)[1].split(
            "function Assert-CvrNativeExplicitIdleIntent", 1
        )[0]
        refusal = next(line for line in guard.splitlines() if "outcome=refused" in line)
        for field in (
            "owner_present=$($observation.ActiveOwnerPresent)",
            "owner_matches=$($observation.ActiveOwnerMatches)",
            "desired_present=$($observation.DesiredStatePresent)",
            "running=$($observation.CoreShouldBeRunning)",
            "config_present=$($observation.LastClashConfigPresent)",
            "generation_present=$generationPresent",
            "config_hash_present=$configHashPresent",
        ):
            with self.subTest(field=field):
                self.assertIn(field, refusal)
        for value in ("$observation.Generation", "$observation.LastClashConfigSha256"):
            with self.subTest(value=value):
                self.assertNotIn(value, refusal)
        self.assertIn("outcome=observation-unavailable", guard)

        replay = source.split("function Invoke-CvrNativeServiceIntentReplayAcceptance", 1)[1].split(
            "function Install-CvrRecoveryService", 1
        )[0]
        boundaries = (
            "substep=intent outcome=begin",
            "$intentBeforeReplay = Assert-CvrNativePositiveIntent",
            "substep=intent outcome=pass",
            "substep=service-identity outcome=begin",
            "$beforeReplayService = Get-CvrNativeServiceProcessEvidence",
            "substep=service-identity outcome=pass",
            "substep=core-identity outcome=begin",
            "$beforeReplay = Get-CvrNativeServiceCoreEvidence -ExpectedService $beforeReplayService",
            "substep=core-identity outcome=pass",
        )
        offsets = [replay.index(boundary) for boundary in boundaries]
        self.assertEqual(offsets, sorted(offsets))


    def test_cvr258_restore_evidence_uses_sanitized_phases_and_refusal_controls(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        marker_lines = [line for line in source.splitlines()
                        if "STCVRC_CVR258_RESTORE_EVIDENCE" in line]
        self.assertGreaterEqual(len(marker_lines), 10)
        for line in marker_lines:
            for forbidden in (
                "$TailText", "$ExpectedGeneration", "$serviceData", "$path",
                "$_.", ".Exception", "ProcessId", "StartTime", "Sha256",
            ):
                with self.subTest(forbidden=forbidden, line=line):
                    self.assertNotIn(forbidden, line)

        snapshot = source.split("function Get-CvrNativeServiceLogSnapshot", 1)[1].split(
            "function New-CvrNativeServiceLogCheckpoint", 1
        )[0]
        snapshot_branches = ("metadata-before", "bounded-read", "metadata-after")
        self.assertEqual(
            re.findall(r"\$phase = '([^']+)'", snapshot),
            list(snapshot_branches),
        )
        self.assertIn("phase=service-log-read outcome=refused branch=$phase", snapshot)
        self.assertIn("phase=service-log-read outcome=pass branch=stable-snapshot", snapshot)

        log_read = source.split("function Assert-CvrNativeServiceReplayLog", 1)[1].split(
            "function Assert-CvrNativeServiceReplayLogEvidence", 1
        )[0]
        for branch in (
            "snapshot-read", "post-checkpoint-data", "prefix-hash", "prefix-continuity",
            "partial-line-boundary", "tail-copy", "tail-decode", "restore-line-check",
        ):
            self.assertIn(f"$phase = '{branch}'", log_read)
        self.assertEqual(
            re.findall(r"\$phase = '([^']+)'", log_read),
            [
                "snapshot-read", "post-checkpoint-data", "prefix-hash", "prefix-continuity",
                "partial-line-boundary", "tail-copy", "tail-decode", "restore-line-check",
            ],
        )
        self.assertIn("phase=restore-log-check outcome=refused branch=$phase", log_read)
        self.assertIn("phase=restore-log-check outcome=pass branch=single-generation-restore-line", log_read)

        evidence = source.split("function Assert-CvrNativeServiceReplayLogEvidence", 1)[1].split(
            "function Get-CvrNativeGuardFixtureOutcome", 1
        )[0]
        for branch in (
            "conflicting-marker", "duplicate-restore-line",
            "restore-line-missing-or-generation-mismatch",
        ):
            self.assertIn(f"outcome=refused branch={branch}", evidence)
        self.assertIn("outcome=pass branch=single-generation-restore-line", evidence)

        fixtures = source.split("function Test-CvrNativeServiceReplayEvidenceGuardFixtures", 1)[1].split(
            "function Set-CvrNativeScmServiceState", 1
        )[0]
        for case in (
            "valid-restore-control", "restore-failure", "ipc-start-request", "ipc-start-success",
            "restore-line-missing", "restore-generation-mismatch", "duplicate-restore-line",
            "log-read-valid-control", "log-read-metadata-refusal", "log-read-sharing-refusal",
        ):
            self.assertIn(f"'{case}'", fixtures)
        self.assertIn("[IO.Path]::GetTempPath()", fixtures)
        self.assertIn("[IO.FileShare]::None", fixtures)
        self.assertIn("$_.Exception.GetBaseException()", fixtures)
        self.assertIn("$baseException -is [IO.IOException]", fixtures)
        self.assertIn("$baseException -is [System.UnauthorizedAccessException]", fixtures)
        for category in ("'io'", "'access-denied'", "'other'"):
            self.assertIn(category, fixtures)
        self.assertIn("STCVRC_CVR258_RESTORE_EVIDENCE_FIXTURE", fixtures)
        self.assertIn("WriteAllText($logPath", fixtures)
        self.assertIn("AppendAllText($logPath", fixtures)
        self.assertIn("$script:serviceData = $originalServiceData", fixtures)
        self.assertIn("Remove-Item -LiteralPath $readFixtureRoot -Recurse -Force -ErrorAction Stop", fixtures)
        self.assertIn("cases=13 failures=", fixtures)

        replay = source.split("function Invoke-CvrNativeServiceIntentReplayAcceptance", 1)[1].split(
            "function Install-CvrRecoveryService", 1
        )[0]
        phases = (
            "before-log-core-identity", "before-log-pair-check", "saved-intent-before-log",
            "restore-log-read-check", "after-log-core-identity", "after-log-pair-check",
            "saved-intent-after-log", "complete",
        )
        offsets = [replay.index(f"phase={phase} outcome=begin") if phase != "complete"
                   else replay.index(f"phase={phase} outcome=pass") for phase in phases]
        self.assertEqual(offsets, sorted(offsets))
        self.assertEqual(
            re.findall(r"\$restoreEvidencePhase = '([^']+)'", replay),
            ["not-entered", *phases[:-1]],
        )
        self.assertIn("phase=$restoreEvidencePhase outcome=refused", replay)


    def test_recovery_keeps_helper_service_running_and_checks_service_readiness(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        recovery_install = source.split("function Install-CvrRecoveryService", 1)[1].split(
            "function Assert-LiveSidecarCoreIdentity", 1
        )[0]
        for assertion in (
            "CVR_258_SERVICE_INSTALL_HELPER_PATH",
            "CVR_258_SERVICE_INSTALL_HELPER_SHA256",
            "Invoke-CvrPinnedNativeHelper -Version '2.5.8' -FilePath $helperPath -ExpectedSha256 $helperPin",
            "-ArgumentList @('--install-service','--install-core',$preimagePath,'--sha256',$script:expectedServiceCoreSha)",
            "-OperationTimeoutMilliseconds 60000 -CleanupTimeoutMilliseconds 10000",
            "GetFileName($preimagePath) -cne 'verge-mihomo.exe'",
            "Set-Acl -LiteralPath $serviceCore -AclObject $preimageAcl",
            "Assert-LiveServiceIdentity",
            "service-core ACL SDDL SHA256 expected=",
            "$script:expectedProgramFilesCoreSha",
            "$script:expectedServiceCoreSha",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, recovery_install)
        for forbidden in (
            "Stop-Service -Name $serviceName",
            "Start-Service -Name $serviceName",
            "Assert-LiveServiceIdentity -AllowStopped",
            "Assert-LiveCoreIdentity",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, recovery_install)
        helper = recovery_install.index("Invoke-CvrPinnedNativeHelper")
        running_identity = recovery_install.index("Assert-LiveServiceIdentity", helper)
        self.assertLess(helper, running_identity)

        startup = source.split("function Start-CvrService", 1)[1].split(
            "function Assert-LiveCoreIdentity", 1
        )[0]
        recovery_start = startup.split("if ($Phase -eq 'recovery')", 1)[1].split(
            "$outcome=Invoke-CvrCommand -Command 'install_service'", 1
        )[0]
        for assertion in (
            "$beforeStartSha",
            "$script:expectedServiceCoreSha",
            "if ($existingService.Status -ne 'Running')",
            "Assert-LiveServiceIdentity",
            "Wait-ServiceReady",
            "$serviceIdentity = Get-CvrNativeServiceProcessEvidence",
            "Assert-LiveCoreIdentity -ExpectedServiceProcessId $serviceIdentity.ProcessId -ExpectedServiceStartTimeUtcTicks $serviceIdentity.StartTimeUtcTicks",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, recovery_start)
        for forbidden in ("Start-Service -Name $serviceName", "Assert-LiveServiceIdentity -AllowStopped"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, recovery_start)
        self.assertLess(recovery_start.index("$beforeStartSha"), recovery_start.index("Wait-ServiceReady"))
        self.assertLess(recovery_start.index("Wait-ServiceReady"), recovery_start.index("$serviceIdentity = Get-CvrNativeServiceProcessEvidence"))
        self.assertLess(recovery_start.index("$serviceIdentity = Get-CvrNativeServiceProcessEvidence"), recovery_start.index("Assert-LiveCoreIdentity"))

        live_identity = source.split("function Assert-LiveCoreIdentity", 1)[1].split(
            "function Get-CvrNativeSavedIntentObservation", 1
        )[0]
        for assertion in ("$serviceCore", "ParentProcessId", "$ExpectedServiceProcessId",
                          "$ExpectedServiceStartTimeUtcTicks", "$serviceBefore.ProcessId",
                          "$serviceAfter.ProcessId", "$script:expectedServiceCoreSha",
                          "$script:verifiedCorePid"):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, live_identity)
        self.assertEqual(live_identity.count("Get-CvrNativeServiceProcessEvidence"), 2)
        self.assertLess(live_identity.index("$serviceBefore ="), live_identity.index("$allCores ="))
        self.assertLess(live_identity.index("$allCores ="), live_identity.index("$serviceAfter ="))

        selected_ready = source.split("function Assert-SelectedProfileReady", 1)[1].split(
            "function Assert-SelectedSidecarProfileReady", 1
        )[0]
        self.assertLess(selected_ready.index("Wait-ServiceReady"), selected_ready.index("Assert-LiveCoreIdentity"))

        seed = source.split("if ($Phase -eq 'seed') {", 1)[1].split(
            "} elseif ($Phase -eq 'recovery') {", 1
        )[0]
        recovery = source.split("} elseif ($Phase -eq 'recovery') {", 1)[1].split(
            "} else {", 1
        )[0]
        self.assertIn("Assert-LiveSidecarCoreIdentity", seed)
        self.assertNotIn("Assert-LiveSidecarCoreIdentity", recovery)
        self.assertIn("[string]$profiles.current", recovery)
        self.assertIn("Assert-FixtureNodeSelection", recovery)
        self.assertIn("Assert-ProfileDnsState", recovery)
        self.assertIn("Test-FixtureTraffic -FixtureName 'recovery.native-fixture-a.invalid'", recovery)
        start_service = recovery.index("Start-CvrService")
        patch = recovery.index("Invoke-CvrCommand -Command 'patch_verge_config'")
        restart = recovery.index("Invoke-CvrRestartCore -Phase '2.5.8 functional recovery TUN'")
        ready = recovery.index("Assert-SelectedProfileReady")
        traffic = recovery.index("Test-FixtureTraffic -FixtureName 'recovery.native-fixture-a.invalid'")
        profile_read = recovery.index("$profiles = Invoke-CvrCommand -Command 'get_profiles'")
        global_check = recovery.index("Assert-GlobalUiModesOff")
        self.assertLess(start_service, global_check)
        self.assertLess(start_service, profile_read)
        self.assertLess(start_service, patch)
        self.assertLess(patch, restart)
        self.assertLess(restart, ready)
        self.assertLess(ready, traffic)
        self.assertLess(
            source.index("Install-CvrRecoveryService -CorePreimagePath $RecoveryServiceCorePreimagePath"),
            source.index("Start-CvrNativeJobProcess -Role $guiRole"),
        )

    def test_synthetic_rollback_self_check_precedes_the_long_windows_build(self):
        workflow = (ROOT / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
        helper = (INSTALLER_SMOKE.parent / "windows_legacy_state_transaction.ps1").read_text(encoding="utf-8")
        step = workflow.split("      - name: Check synthetic rollback before native build\n", 1)[1].split(
            "      - name: Fresh native Windows core build", 1
        )[0]
        check = step.index("Test-CvrInstallerActionFailureRollback")
        app_data_checks = [index for index in range(len(step)) if step.startswith("Test-Path -LiteralPath $normalAppDataPath", index)]
        build = workflow.index("- name: Fresh native Windows core build")
        self.assertEqual(len(app_data_checks), 2)
        self.assertLess(app_data_checks[0], check)
        self.assertLess(check, app_data_checks[1])
        self.assertIn("$env:APPDATA = $selfCheckAppDataRoot", step)
        self.assertIn("Remove-Item -LiteralPath $selfCheckAppDataRoot -Recurse -Force -ErrorAction Stop", step)
        self.assertLess(workflow.index("Test-CvrInstallerActionFailureRollback"), build)
        self.assertIn("function Test-CvrInstallerActionFailureRollback", helper)
        self.assertIn("Invoke-CvrStateTransaction -Phase 'intentional action-failure self-check'", helper)
        self.assertNotIn("CVR_258_INSTALLER", helper)
        self.assertNotIn("CUSTOM_CORE", helper)

    def test_install_update_and_recovery_run_native_phases_in_order(self):
        source = INSTALLER_SMOKE.read_text(encoding="utf-8")
        phases = ("-Phase seed", "-Phase exercise", "-Phase recovery")
        positions = [source.index(phase) for phase in phases]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("Invoke-CvrInstaller -Version '2.5.8'", source)
        self.assertIn("Invoke-CvrInstaller -Version '2.5.10'", source)
        self.assertIn("Invoke-NativePhase", source)

    def test_nsis_side_effects_and_split_core_preimages_are_restored(self):
        source = INSTALLER_SMOKE.read_text(encoding="utf-8")
        helper = (INSTALLER_SMOKE.parent / "windows_legacy_state_transaction.ps1").read_text(encoding="utf-8")
        self.assertIn("windows_legacy_state_transaction.ps1", source)
        self.assertIn("Invoke-CvrStateTransaction", helper)
        self.assertIn("Assert-CvrInstallerChangedLegacyPreimage", helper)
        self.assertIn("Restore-CvrLegacyState", helper)
        self.assertIn("$acl.SetSecurityDescriptorSddlForm([string]$entry.sddl)", helper)
        self.assertIn("if ((Get-Acl -LiteralPath $path -ErrorAction Stop).Sddl -cne [string]$entry.sddl)", helper)
        self.assertIn("Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop", helper)
        self.assertIn("Get-CvrCorePairPreimage", source)
        self.assertIn("Restore-CvrCorePairPreimage", source)
        self.assertIn("Set-CvrSyntheticSplitCorePreimage", source)
        self.assertIn("Assert-CvrCorePairPreimage", source)

    def test_native_acceptance_checks_safety_and_real_runtime(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        required = (
            "198.18.0.0/16",
            "Get-NetRoute",
            "get_runtime_state",
            "clash_verge_service",
            "Get-FileHash",
            "Invoke-DnsQuery",
            "set_dns_override",
            "save_dns_config",
            "plugin:mihomo|select_node_for_group",
            "record_selected_node",
            "get_proxy_view",
            "Get-ProfileDnsState",
            "get_profiles",
            "native-fixture",
        )
        for assertion in required:
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, source)

    def test_runtime_dns_listener_requires_exact_loopback_and_core_owner(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        listener = source.split("function Assert-VerifiedRuntimeDnsListener", 1)[1].split(
            "function Get-VerifiedRuntimeDnsEndpoint", 1
        )[0]
        self.assertIn("$allowedAddresses = @($Address)", listener)
        self.assertNotIn("'0.0.0.0'", listener)
        self.assertNotIn("'::'", listener)
        self.assertIn("Get-DnsReceiveDiagnostics", listener)
        self.assertIn("$ownerPids[0] -ne $expectedPid", listener)

    def test_reject_requires_quick_application_close_and_live_controls(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        reject = source.split("function Test-RejectedFixture", 1)[1].split("\n}", 1)[0]
        required = (
            "ConnectAsync",
            "$stream.Write($request",
            "$stream.Read($responseBuffer",
            "Host: $FixtureName",
            "SocketErrorCode",
            "ConnectionRefused",
            "ConnectionReset",
            "ConnectionAborted",
            "NetworkReset",
            "Assert-SelectedProfileReady",
            "Get-NetRoute",
            "Compare-Object",
        )
        for assertion in required:
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, reject)

        before_control = "Test-FixtureTraffic -FixtureName $beforeControlName"
        after_control = "Test-FixtureTraffic -FixtureName $afterControlName"
        self.assertEqual(reject.count(before_control), 1)
        self.assertEqual(reject.count(after_control), 1)
        self.assertIn("$beforeControlName = 'pre-' + [Guid]::NewGuid().ToString('N') + '.' + $AllowedControlName", reject)
        self.assertIn("$afterControlName = 'post-' + [Guid]::NewGuid().ToString('N') + '.' + $AllowedControlName", reject)
        self.assertLess(reject.index(before_control), reject.index("$connectTask ="))
        self.assertLess(reject.index("$connectTask ="), reject.index("$stream.Write($request"))
        self.assertLess(reject.index("$stream.Write($request"), reject.index("$stream.Read($responseBuffer"))
        self.assertLess(reject.index("$stream.Read($responseBuffer"), reject.index(after_control))
        self.assertIn("-AllowedControlName 'native-fixture-b.invalid'", source)
        self.assertIn("-AllowedControlName 'native-fixture-a.invalid'", source)

    def test_fake_ip_resolver_marker_follows_application_and_recovery_traffic(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        fixture = source.split("function Test-FixtureTraffic", 1)[1].split("function Test-RejectedFixture", 1)[0]
        self.assertLess(fixture.index("Invoke-TunHttp"), fixture.index("Assert-DnsResolver"))
        self.assertIn("[switch]$SkipResolverLogAssertion", fixture)
        self.assertIn("if ($ExpectedResolver -and -not $SkipResolverLogAssertion)", fixture)
        ssh_scenario = source.split("function Test-SshPrivateKeyInServiceMode", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("-SkipResolverLogAssertion", ssh_scenario)
        self.assertIn("Get-DnsReceiveDiagnostics", source)
        recovery = source.split("elseif ($Phase -eq 'recovery')", 1)[1].split("\n    } else {", 1)[0]
        self.assertIn("Assert-SelectedProfileReady", recovery)
        self.assertIn("Start-CvrService", recovery)
        self.assertIn("Test-FixtureTraffic -FixtureName 'recovery.native-fixture-a.invalid'", recovery)

    def test_recovery_preserves_and_uses_enabled_profile_dns_override(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        recovery = source.split("elseif ($Phase -eq 'recovery')", 1)[1].split(
            "\n    } else {", 1
        )[0]
        self.assertIn(
            "Assert-ProfileDnsState -Uid ([string]$profileA.uid) -Enabled $true -Phase '2.5.8 recovery'",
            recovery,
        )
        self.assertIn(
            "Test-FixtureTraffic -FixtureName 'recovery.native-fixture-a.invalid' -DnsPort $dnsPort -HttpPort $httpPort -ExpectedResolver 'app'",
            recovery,
        )

    def test_native_phase_uses_real_service_and_recovery_paths(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        service = source.index("Invoke-CvrCommand -Command 'install_service'")
        service_identity = source.index("Assert-LiveServiceIdentity", service)
        fixture = source.index("Assert-SelectedProfileReady", service_identity)
        self.assertLess(service, service_identity)
        self.assertLess(service_identity, fixture)
        self.assertIn("Assert-LiveCoreIdentity", source)
        self.assertIn("Assert-LiveSidecarCoreIdentity", source)
        self.assertIn("if ($Phase -eq 'seed')", source)
        self.assertIn("elseif ($Phase -eq 'recovery')", source)
        self.assertIn("DNS override on/off/confirmation", source)


    def test_core_identity_diagnostic_uses_fixed_substeps(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        identity = source.split("function Assert-LiveCoreIdentity", 1)[1].split(
            "function Get-CvrNativeSavedIntentObservation", 1
        )[0]
        self.assertIn("stage=live-core-identity outcome=failed substep=$substep", identity)
        for substep in (
            "expected-service", "service-before", "service-before-binding", "core-enumeration",
            "core-path-binding", "core-parent-binding", "core-hash-pin", "alpha-core-absence",
            "service-after", "service-after-binding",
        ):
            with self.subTest(substep=substep):
                self.assertIn("$substep = '" + substep + "'", identity)
        parent_diagnostic = next(line for line in identity.splitlines() if "parent_role=$parentRole" in line)
        for field in ("ParentProcessId", "ExecutablePath", "$parentPath", "Sha256", "ProcessId"):
            with self.subTest(field=field):
                self.assertNotIn(field, parent_diagnostic)
        for role in ("missing", "service-image", "gui-image", "other", "unknown"):
            with self.subTest(role=role):
                self.assertIn("$parentRole = '" + role + "'", identity)
        evidence = source.split("function Get-CvrNativeServiceCoreEvidence", 1)[1].split(
            "function Get-CvrNativeServiceLogSnapshot", 1
        )[0]
        self.assertIn("stage=service-core-identity outcome=failed substep=$substep", evidence)
        for substep in (
            "service-recheck", "expected-service-binding", "live-core-identity",
            "core-process-open", "core-process-state", "core-start-time",
        ):
            with self.subTest(substep=substep):
                self.assertIn("$substep = '" + substep + "'", evidence)


    def test_live_core_is_direct_child_of_ready_service(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        readiness = source.split("function Wait-ServiceReady", 1)[1].split("function Assert-LiveServiceIdentity", 1)[0]
        self.assertIn("([string]$lastState.mode).ToLowerInvariant() -eq 'service'", readiness)
        identity = source.split("function Assert-LiveServiceIdentity", 1)[1].split("function Get-RuntimeYaml", 1)[0]
        for assertion in (
            "Get-CimInstance Win32_Service",
            "$ExpectedServiceProcessId",
            "$ExpectedServiceStartTimeUtcTicks",
            "$processes[0].ParentProcessId",
            "$processes[0].ExecutablePath",
            "$serviceCore",
            "Get-FileHash",
            "$script:expectedServiceCoreSha",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, identity)


    def test_http_failure_reports_response_and_resolver_context(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        http = source.split("function Invoke-TunHttp", 1)[1].split(
            "function Wait-ServiceReady", 1
        )[0]
        self.assertIn("$status = ($response -split", http)
        self.assertIn("body='$body'", http)

        traffic = source.split("function Test-FixtureTraffic", 1)[1].split(
            "function Test-RejectedFixture", 1
        )[0]
        self.assertIn("resolverLog=", traffic)
        self.assertIn("Get-NativeStateSnapshot", traffic)

    def test_http_failure_reports_dns_mapping_and_fixture_server_logs(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        snapshot = source.split("function Get-NativeStateSnapshot", 1)[1].split(
            "function Wait-RuntimeRule", 1
        )[0]
        self.assertIn("$snapshot.dnsConfiguration = Get-SafeDnsConfigurationSnapshot", snapshot)
        self.assertIn("$snapshot.fixtureHttpServerStdoutTail = @(Get-BoundedLogTail -Path $script:serverStdoutPath -Count 12)", snapshot)
        self.assertIn("$snapshot.fixtureHttpServerStderrTail = @(Get-BoundedLogTail -Path $script:serverStderrPath -Count 12)", snapshot)

        traffic = source.split("function Test-FixtureTraffic", 1)[1].split(
            "function Test-RejectedFixture", 1
        )[0]
        self.assertIn("dnsEndpoint=$dnsEndpointText; fakeAddress=$fake", traffic)
        self.assertIn("fakeAddress=$fake", traffic)

    def test_core_restart_failure_reports_startup_and_process_state(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        self.assertIn("function Invoke-CvrRestartCore", source)
        restart = source.split("function Invoke-CvrRestartCore", 1)[1].split(
            "\\n}", 1
        )[0]
        self.assertIn("get_core_startup_error", restart)
        self.assertIn("Get-NativeStateSnapshot", restart)
        self.assertEqual(source.count("Invoke-CvrCommand -Command 'restart_core'"), 1)
        self.assertEqual(source.count("Invoke-CvrRestartCore -Phase"), 5)


    def test_tun_cleanup_failure_preserves_primary_restart_failure(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        seed = source.split("if ($Phase -eq 'seed')", 1)[1].split(
            "elseif ($Phase -eq 'recovery')", 1
        )[0]
        self.assertIn("$seedFailure", seed)
        self.assertIn("Add-Failure", seed)
        self.assertIn("2.5.8 pre-update TUN cleanup", seed)


    def test_seed_and_recovery_start_the_service_before_tun(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        startup = source.split("function Start-CvrService", 1)
        self.assertEqual(len(startup), 2)
        startup_body = startup[1].split("function ", 1)[0]
        self.assertIn("Invoke-CvrCommand -Command 'install_service'", startup_body)
        self.assertIn("Assert-LiveServiceIdentity", startup_body)

        seed = source.split("if ($Phase -eq 'seed')", 1)[1].split(
            "elseif ($Phase -eq 'recovery')", 1
        )[0]
        recovery = source.split("elseif ($Phase -eq 'recovery')", 1)[1].split(
            "\\n    } else {", 1
        )[0]
        for phase in (seed, recovery):
            with self.subTest(phase="TUN phase"):
                self.assertIn("Start-CvrService", phase)
                self.assertIn("Assert-SelectedProfileReady", phase)
                self.assertLess(phase.index("Start-CvrService"), phase.index("enable_tun_mode=$true"))



    def test_258_service_identity_is_pinned_from_extracted_payload(self):
        workflow = (ROOT / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
        self.assertIn("$serviceFiles = @($files | Where-Object { $_.Name -ieq 'clash-verge-service.exe' })", workflow)
        self.assertIn("if ($serviceFiles.Count -ne 1)", workflow)
        self.assertIn("CVR_258_SERVICE_SHA256=$serviceHash", workflow)


    def test_dns_traffic_uses_service_owned_core_in_every_native_phase(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        listener = source.split("function Assert-VerifiedRuntimeDnsListener", 1)[1].split(
            "function Get-VerifiedRuntimeDnsEndpoint", 1
        )[0]
        self.assertIn("Assert-LiveCoreIdentity", listener)
        self.assertNotIn("Assert-LiveSidecarCoreIdentity", listener)

    def test_dns_port_plan_is_reused_across_native_phases(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            plan_path = Path(temp_dir) / "native-ports.json"
            env = os.environ.copy()
            env["STCVRC_PORT_PLAN_SCRIPT"] = str(PORT_PLAN)
            env["STCVRC_PORT_PLAN_PATH"] = str(plan_path)
            command = r"""
                $ErrorActionPreference = 'Stop'
                if (-not (Test-Path -LiteralPath $env:STCVRC_PORT_PLAN_SCRIPT -PathType Leaf)) {
                    throw 'Native phase port-plan helper is missing.'
                }
                . $env:STCVRC_PORT_PLAN_SCRIPT
                $first = Get-StcvrcNativePortPlan -Path $env:STCVRC_PORT_PLAN_PATH
                $second = Get-StcvrcNativePortPlan -Path $env:STCVRC_PORT_PLAN_PATH
                $names = @('coreDnsPort', 'profileDnsPort', 'appDnsPort', 'subscriptionDnsPort')
                $ports = @($names | ForEach-Object { [int]$first.$_ })
                if (@($ports | Sort-Object -Unique).Count -ne 4) {
                    throw 'The persistent DNS port plan must use four distinct UDP ports.'
                }
                foreach ($name in $names) {
                    if ([int]$first.$name -ne [int]$second.$name) {
                        throw "DNS port plan changed between native phases: $name."
                    }
                }
            """
            result = subprocess.run(
                ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
            self.assertIn(
                "subscriptionDnsPort",
                plan,
                "the shared UDP port plan must include the subscription DNS listener",
            )
            ports = [plan[name] for name in ("coreDnsPort", "profileDnsPort", "appDnsPort", "subscriptionDnsPort")]
            self.assertEqual(len(set(ports)), 4)
            self.assertTrue(all(0 < int(port) <= 65535 for port in ports))


    def test_subscription_dns_update_resets_override_and_uses_new_profile_resolver(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        self.assertIn("function Test-SubscriptionDnsOverrideAfterUpdate", source)
        self.assertIn("Test-SubscriptionDnsOverrideAfterUpdate -DnsPort $dnsPort", source)
        scenario = source.split("function Test-SubscriptionDnsOverrideAfterUpdate", 1)[1].split(
            "function ", 1
        )[0]
        for assertion in (
            "Invoke-CvrCommand -Command 'import_profile'",
            "Invoke-CvrCommand -Command 'update_profile'",
            "Assert-ProfileDnsState -Uid $uid -Enabled $false",
            "Set-Content",
            "ExpectedResolver 'subscription'",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, scenario)
        self.assertIn("Test-SubscriptionDnsOverrideAfterUpdate", source)


    def test_cvr_2510_overlay_reinstall_starts_with_running_gui(self):
        source = INSTALLER_SMOKE.read_text(encoding="utf-8")
        self.assertIn("function Invoke-CvrOverlayReinstall", source)
        overlay = source.split("function Invoke-CvrOverlayReinstallAction", 1)[1].split(
            "\nfunction ", 1
        )[0]
        for assertion in (
            "Start-CvrNativeJobProcess -Role 'gui-2.5.10'",
            "-ExpectedSha256 $expectedGuiSha",
            "-VisibleWindow",
            "$guiNative.Job.RootProcessId",
            "Get-CimInstance Win32_Process -Filter \"ProcessId = $($gui.Id)\" -OperationTimeoutSec 5",
            "Get-Process -Id $gui.Id",
            "$installerPaths['2.5.10']",
            "Start-CvrNativeJobProcess -Role 'installer-2.5.10'",
            "-ArgumentList @('/S','/P','/UPDATE','/NS')",
            "-ExpectedSha256 ([string]$release[0].assets.installer.sha256)",
            "-DeadlineMilliseconds 120000",
            "while ($installerWatch.ElapsedMilliseconds -lt 120000)",
            "Get-CvrNativeJobProcessSnapshot -NativeProcess $installerNative",
            "if ($nativeSnapshot.TreeStopped) { break }",
            "$guiNative.Job.RootHasExited -and $nativeSnapshot.RootExited",
            "$guiNative.Job.RootExitUtc -ne [DateTime]::MinValue",
            "$installerResult.RootExited",
            "if ($guiNative.Job.RootHasExited -and $installerResult.RootExited -and",
            "$installerResult.RootExitUtc -ne [DateTime]::MinValue",
            "$guiExitTime -ge $installerNative.Job.StartedUtc.ToUniversalTime()",
            "$guiExitTime -lt $nativeSnapshot.RootExitUtc.ToUniversalTime()",
            "Complete-CvrNativeJobProcess -NativeProcess $installerNative -OperationTimeoutMilliseconds 120000",
            "$guiExitTime -lt $installerResult.RootExitUtc.ToUniversalTime()",
            "Expected the pinned CVR GUI process to exit during overlay.",
            "Stop-CvrNativeProcessTree -NativeProcess $guiNative -GraceWaitMilliseconds 5000",
            "if (-not $guiClosure.confirmed)",
            "if ($guiNative) {",
            "if (-not $guiNative.Closed) {",
            "Close-CvrNativeJobProcess -NativeProcess $guiNative",
            "Get-InstalledCvrDirectory -ExpectedVersion '2.5.10'",
            "Stop-CvrNativeJobProcess -NativeProcess $installerNative",
            "if (-not $cleanup.TreeStopped)",
            "if ($treeCleanupFailure) {",
            "if ($script:nativeProcessTreeClosureUnconfirmed) {",
            "throw $script:nativeProcessTreeClosureFailure",
            "if ($otherCleanupFailure) { throw $otherCleanupFailure }",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, overlay)
        self.assertEqual(overlay.count("$guiExitedDuringOverlay = $true"), 2)
        self.assertNotIn("Start-Process -FilePath $guiPath", overlay)
        self.assertLess(
            overlay.index("Stop-CvrNativeProcessTree -NativeProcess $guiNative"),
            overlay.index("Get-InstalledCvrDirectory -ExpectedVersion '2.5.10'"),
        )
        self.assertLess(
            overlay.index("Start-CvrNativeJobProcess -Role 'gui-2.5.10'"),
            overlay.index("Start-CvrNativeJobProcess -Role 'installer-2.5.10'"),
        )
        self.assertLess(
            overlay.index("if ($treeCleanupFailure) {"),
            overlay.index("if ($script:nativeProcessTreeClosureUnconfirmed) {"),
        )
        self.assertLess(
            overlay.index("if ($script:nativeProcessTreeClosureUnconfirmed) {"),
            overlay.index("if ($otherCleanupFailure) { throw $otherCleanupFailure }"),
        )
        polling = overlay.split(
            "while ($installerWatch.ElapsedMilliseconds -lt 120000)", 1
        )[1].split(
            "Complete-CvrNativeJobProcess -NativeProcess $installerNative", 1
        )[0]
        self.assertLess(
            polling.index("Get-CvrNativeJobProcessSnapshot"),
            polling.index("$guiNative.Job.RootHasExited -and $nativeSnapshot.RootExited"),
        )
        self.assertIn("120000 - [int]$installerWatch.ElapsedMilliseconds", polling)
        self.assertIn("[Math]::Min(50,$remainingMilliseconds)", polling)
        overlay_call = "Invoke-CvrOverlayReinstall -InstallDirectory $install2510"
        self.assertIn(overlay_call, source)
        update_stage = source.index("Install-CandidateCore -InstallDirectory $install2510")
        overlay_position = source.index(overlay_call)
        exercise_position = source.index("Invoke-NativePhase -Phase exercise")
        self.assertLess(update_stage, overlay_position)
        self.assertLess(overlay_position, exercise_position)

    def test_service_ssh_key_file_is_used_by_authenticated_loopback_traffic(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        self.assertIn("function Test-SshPrivateKeyInServiceMode", source)
        self.assertIn("Test-SshPrivateKeyInServiceMode -DnsPort $dnsPort -HttpPort $httpPort", source)
        scenario = source.split("function Test-SshPrivateKeyInServiceMode", 1)[1].split(
            "\nfunction ", 1
        )[0]
        for assertion in (
            "Start-SshFixtureServer",
            "Invoke-CvrCommand -Command 'get_app_dir'",
            "private-key:",
            "Assert-LiveCoreIdentity",
            "Test-FixtureTraffic",
            "-Route 'GLOBAL'",
            "$serviceConfigPath = Join-Path $runtimeDirectory 'config.yaml'",
            "$serviceRuntimeYaml = [IO.File]::ReadAllText($serviceConfigPath)",
            "[regex]::Matches($serviceRuntimeYaml, 'cvr-[0-9a-f]{64}')",
            "$runtimeConfigs = @(",
            "$runtimeMatch = $rewrittenConfigs[0]",
            "$stagedKeyPath = Join-Path $runtimeDirectory $assetAlias",
            "sshFixtureDiagnostics=",
            "Stop-StcvrcSshFixtureProcess -Fixture $fixture -TimeoutSeconds 5",
            "Remove-StcvrcSshFixture -Fixture $fixture -TimeoutSeconds 5",
            "SSH fixture cleanup verified: process_exited=true executable_removed=true directory_removed=true",
            "Get-Content -LiteralPath $fixture.StderrPath -Tail 8",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, scenario)
        builder = source.split("function Start-SshFixtureServer", 1)[1].split("\nfunction ", 1)[0]
        for assertion in (
            "Join-Path $coreSource 'go.mod'",
            "Join-Path $coreSource '.ci-build.mod'",
            "Join-Path $coreSource '.ci-build.sum'",
            "Test-Path -LiteralPath $verifiedCandidateModfile -PathType Leaf",
            "Test-Path -LiteralPath $verifiedCandidateModsum -PathType Leaf",
            "$build.modfile_sha256",
            "$build.modsum_sha256",
            "Get-FileHash -LiteralPath $verifiedCandidateModfile -Algorithm SHA256",
            "Get-FileHash -LiteralPath $verifiedCandidateModsum -Algorithm SHA256",
            '"-modfile=$verifiedCandidateModfile"',
            "'-mod=readonly'",
            "'-trimpath'",
            "$fixtureSource",
            "& $go @buildArgs",
            "$env:GOTOOLCHAIN = 'local'",
            "Join-Path $buildRoot 'gomodcache'",
        ):
            with self.subTest(builder_assertion=assertion):
                self.assertIn(assertion, builder)

        self.assertNotIn("$runtimeYaml = Get-RuntimeYaml", scenario)
        self.assertNotIn("ssh-private-key-", scenario)
        self.assertNotIn("SSH_FIXTURE_AUTH_OK", scenario)
        self.assertNotIn("[IO.File]::ReadAllText($fixture.StdoutPath)", scenario)
        helper = ROOT / "tools" / "network-lab" / "ssh_fixture.go"
        self.assertTrue(helper.is_file())


        selector = source.split("function Select-FixtureProfile", 1)[1].split(
            "function Assert-SelectedProfileReady", 1
        )[0]
        self.assertIn("[string]$Route = 'DIRECT'", selector)
        self.assertIn("DOMAIN-SUFFIX,$AllowName,$Route", selector)


    def test_ssh_fixture_cleanup_behavior_runs_before_native_build(self):
        workflow = (ROOT / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
        helper = ROOT / "tools" / "network-lab" / "windows_ssh_fixture_cleanup.ps1"
        behavior = ROOT / "tools" / "network-lab" / "test_windows_ssh_fixture_cleanup.ps1"
        self.assertTrue(helper.is_file())
        self.assertTrue(behavior.is_file())
        self.assertIn("Test SSH fixture cleanup before native build", workflow)
        self.assertIn("test_windows_ssh_fixture_cleanup.ps1", workflow)
        self.assertLess(workflow.index("Test SSH fixture cleanup before native build"), workflow.index("Fresh native Windows core build"))

    def test_ssh_fixture_key_is_inside_profile_config_root(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        scenario = source.split("function Test-SshPrivateKeyInServiceMode", 1)[1].split(
            "\nfunction ", 1
        )[0]
        self.assertIn("$profileDirectory = Join-Path $appHome 'profiles'", scenario)
        self.assertIn("$keyPath = Join-Path $profileDirectory", scenario)


    def test_ssh_key_lookup_avoids_locked_cache_db(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        self.assertIn("function Get-ServiceRuntimeDirectories", source)
        scenario = source.split("function Test-SshPrivateKeyInServiceMode", 1)[1].split(
            "\nfunction ", 1
        )[0]
        self.assertIn("Get-ServiceRuntimeDirectories -ServiceUsersPath $serviceUsers", scenario)
        self.assertNotIn("Get-ChildItem -LiteralPath $serviceUsers -File -Recurse", scenario)
        self.assertNotIn("Get-ChildItem -LiteralPath $serviceUsers -Filter $assetAlias -File -Recurse", scenario)
        self.assertIn("Join-Path $runtimeDirectory $assetAlias", scenario)

        cleanup = source.split("function Invoke-CvrNativeTargetCleanup", 1)[1].split(
            "\nfunction ", 1
        )[0]
        final_cleanup = source[source.rindex("} finally {"):]
        self.assertIn("Invoke-CvrNativeTargetCleanup", final_cleanup)
        server_close = cleanup.index("Stop-CvrNativeProcessTree -NativeProcess $script:serverNativeJob")
        gui_close = cleanup.index("Stop-CvrNativeProcessTree -NativeProcess $script:guiNativeJob")
        close_gate = cleanup.index("if (-not $serverClosed -or -not $guiClosed -or $script:nativeProcessTreeClosureUnconfirmed)")
        self.assertIn("Set-CvrNativeProcessTreeClosureFailure", cleanup)
        stop_runtime = cleanup.index("Stop-CvrRunnerRuntime")
        staged_key_cleanup = cleanup.index("if ($script:fixtureSshKeyHash -and $script:fixtureSshKeyAlias)")
        self.assertLess(server_close, close_gate)
        self.assertLess(gui_close, close_gate)
        self.assertLess(close_gate, stop_runtime)
        self.assertLess(stop_runtime, staged_key_cleanup)
        self.assertIn("Get-ServiceRuntimeDirectories -ServiceUsersPath $serviceUsers", cleanup[staged_key_cleanup:])
        self.assertNotIn("Get-ChildItem -LiteralPath $serviceUsers -File -Recurse", cleanup)
        self.assertIn("Join-Path $runtimeDirectory $script:fixtureSshKeyAlias", cleanup[staged_key_cleanup:])
        self.assertIn("Hash.ToLowerInvariant() -ceq $script:fixtureSshKeyHash", cleanup[staged_key_cleanup:])

    def test_ssh_service_alias_is_independent_of_key_content_hash(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        scenario = source.split("function Test-SshPrivateKeyInServiceMode", 1)[1].split(
            "\nfunction ", 1
        )[0]
        for assertion in (
            "$privateKeyAliasMatches = [regex]::Matches($privateKeyLines[0], 'cvr-[0-9a-f]{64}')",
            "$privateKeyAliasMatches.Count -ne 1",
            "$privateKeyAliasMatches[0].Value -cne $assetAlias",
            "Get-FileHash -LiteralPath $stagedKeyPath -Algorithm SHA256",
            "Hash.ToLowerInvariant() -ne $keyHash",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, scenario)
        self.assertNotIn("$assetAlias -cne $expectedAssetAlias", scenario)


    def test_ssh_alias_failure_reports_only_redacted_private_key_lines(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        scenario = source.split("function Test-SshPrivateKeyInServiceMode", 1)[1].split(
            "\nfunction ", 1
        )[0]
        for assertion in (
            "[regex]::Escape($keyPath)",
            "[regex]::Escape($keyYamlPath)",
            "'<fixture-key>'",
            "$safePrivateKeyLines",
            "private-key-lines=$($safePrivateKeyLines -join ' | ')",
            "$privateKeyAliasMatches",
            "private-key-alias-count=$($privateKeyAliasMatches.Count)",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, scenario)


    def test_service_geo_update_is_synced_before_profile_validation(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        self.assertIn("function Test-GeoDatabaseSyncThroughValidation", source)
        self.assertIn("Test-GeoDatabaseSyncThroughValidation -ProfileUid $uidA", source)
        scenario = source.split("function Test-GeoDatabaseSyncThroughValidation", 1)[1].split(
            "\nfunction ", 1
        )[0]
        for assertion in (
            "get_app_dir",
            "GeoSite.dat",
            "Join-Path $serviceData 'users'",
            "Select-FixtureProfile",
            "ReadAllBytes",
            "$originalAppBytes = [IO.File]::ReadAllBytes($appGeoPath)",
            "$originalAppWriteTime = [IO.File]::GetLastWriteTimeUtc($appGeoPath)",
            "$originalRuntimeBytes = [IO.File]::ReadAllBytes($runtimeGeoPath)",
            "$originalRuntimeWriteTime = [IO.File]::GetLastWriteTimeUtc($runtimeGeoPath)",
            "[IO.File]::WriteAllBytes($appGeoPath, $originalAppBytes)",
            "[IO.File]::WriteAllBytes($runtimeGeoPath, $originalRuntimeBytes)",
            "[IO.File]::SetLastWriteTimeUtc($appGeoPath, $originalAppWriteTime)",
            "[IO.File]::SetLastWriteTimeUtc($runtimeGeoPath, $originalRuntimeWriteTime)",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, scenario)
        self.assertNotIn("refusing to overwrite existing data", scenario)
        selector = source.split("function Select-FixtureProfile", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("Invoke-CvrCommand -Command 'patch_profiles_config'", selector)


    def test_ssh_fixture_is_loopback_only_and_forwards_only_synthetic_http(self):
        helper_path = ROOT / "tools" / "network-lab" / "ssh_fixture.go"
        self.assertTrue(helper_path.is_file())
        helper = helper_path.read_text(encoding="utf-8")
        for assertion in (
            'net.Listen("tcp", "127.0.0.1:0")',
            'case "direct-tcpip":',
            "syntheticAddress := ip != nil && ip[0] == 198 && ip[1] == 18",
            'if !syntheticAddress && req.DestAddr != "service-ssh-fixture.invalid" {',
            "req.Port != uint32(targetPort)",
            'net.JoinHostPort("127.0.0.1", strconv.Itoa(targetPort))',
            "PublicKeyCallback:",
            'bytes.Equal(key.Marshal(), clientSigner.PublicKey().Marshal())',
            "SSH_FIXTURE_AUTH_REJECTED",
            "SSH_FIXTURE_HANDSHAKE_REJECTED",
            "SSH_FIXTURE_UNSUPPORTED_CHANNEL",
            "SSH_FIXTURE_INVALID_CHANNEL",
            "SSH_FIXTURE_TARGET_ADDRESS_REJECTED",
            "SSH_FIXTURE_TARGET_PORT_REJECTED",
            "SSH_FIXTURE_HTTP_TARGET_UNAVAILABLE",
            "SSH_FIXTURE_CHANNEL_ACCEPT_FAILED",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, helper)


        self.assertNotIn("SSH_FIXTURE_AUTH_OK", helper)



    def test_public_installer_runs_candidate_from_captured_idle_baseline_and_restores_it(self):
        source = INSTALLER_SMOKE.read_text(encoding="utf-8")
        helper = (INSTALLER_SMOKE.parent / "windows_legacy_state_transaction.ps1").read_text(encoding="utf-8")
        guard = (INSTALLER_SMOKE.parent / "windows_idle_baseline_guard.ps1").read_text(encoding="utf-8")
        adapter = (INSTALLER_SMOKE.parent / "windows_idle_transaction.ps1").read_text(encoding="utf-8")

        callbacks = source.index("$idleTransactionCallbacks = @{")
        capture_call = source.index(
            "CaptureScript = { New-CvrIdleTransactionCapture",
            callbacks,
        )
        update = source.index("Invoke-CvrInstaller -Version '2.5.10'", capture_call)
        exercise = source.index("Invoke-NativePhase -Phase exercise", update)
        candidate_idle = source.index("Install-CvrIdleService -Version '2.5.10'", exercise)
        candidate_guard = source.index("Assert-CvrIdleBaseline @candidateIdleObservation", candidate_idle)
        recovery = source.index("Invoke-CvrInstaller -Version '2.5.8'", candidate_guard)
        restore_callback = source.index(
            "RestoreScript = { param($capture) Restore-CvrIdleTransaction -Capture $capture }",
            recovery,
        )
        verify_callback = source.index("VerifyScript = {", restore_callback)
        invoke = source.index("Invoke-CvrIdleTransaction @idleTransactionCallbacks", verify_callback)
        self.assertLess(capture_call, update)
        self.assertLess(update, exercise)
        self.assertLess(exercise, candidate_idle)
        self.assertLess(candidate_idle, candidate_guard)
        self.assertLess(candidate_guard, recovery)
        self.assertLess(recovery, restore_callback)
        self.assertLess(restore_callback, verify_callback)
        self.assertLess(verify_callback, invoke)
        for assertion in (
            "$null = Assert-CvrIdleBaseline @restored",
            "Assert-CvrCorePairPreimage -Preimage $capture.corePair",
            "Assert-CvrLegacyState -Expected $capture.legacyState",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, source[verify_callback:invoke])

        action = adapter.index("Invoke-CvrIdleCallback -Callback $ActionScript")
        restore = adapter.index("Invoke-CvrIdleCallback -Callback $RestoreScript")
        verify = adapter.index("Invoke-CvrIdleCallback -Callback $VerifyScript")
        self.assertLess(action, restore)
        self.assertLess(restore, verify)
        self.assertIn("$intent.Value -isnot [bool] -or $intent.Value", adapter)
        self.assertIn("ActionFailure = $actionFailure", adapter)
        self.assertIn("RestoreFailure = $restoreFailure", adapter)

        candidate_program_files_guard = source.index(
            "$candidateProgramFilesCore = Join-Path $install2510 'verge-mihomo.exe'",
            exercise,
        )
        candidate_service_stage = source.index(
            "$candidateServiceHelper = Get-CvrServiceInstallHelper -Version '2.5.10'",
            candidate_program_files_guard,
        )
        candidate_pair = source.index("$candidateCorePair = Get-CvrCorePairPreimage", candidate_service_stage)
        self.assertLess(exercise, candidate_program_files_guard)
        self.assertLess(candidate_program_files_guard, candidate_service_stage)
        candidate_service_core_guard = source.index(
            "$candidateServiceCore = Join-Path $serviceData 'cores\\verge-mihomo.exe'",
            candidate_service_stage,
        )
        self.assertLess(candidate_service_stage, candidate_service_core_guard)
        self.assertLess(candidate_service_core_guard, candidate_pair)
        self.assertIn("Candidate service core SHA256 mismatch before idle preimage capture.", source)
        self.assertIn("Candidate Program Files core changed after the 2.5.10 native exercise.", source)
        self.assertIn("Invoke-CvrPinnedNativeHelper -Version $HelperVersion -FilePath $helpers[0].FullName -ExpectedSha256 $helperPin.sha256", source)
        self.assertIn("-ArgumentList @('--install-core',$installedCore,'--sha256',$coreSha)", source)
        self.assertIn("-OperationTimeoutMilliseconds 60000 -CleanupTimeoutMilliseconds 10000", source)

        capture = source.split("function New-CvrIdleTransactionCapture", 1)[1].split(
            "function Restore-CvrIdleTransaction", 1
        )[0]
        for assertion in (
            "Get-CvrIdleBaselineObservation",
            "Assert-CvrIdleTargetCapture -Capture $capture",
            "Assert-CvrCorePairPreimage -Preimage $CorePair",
            "Assert-CvrLegacyState -Expected $LegacyState",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, capture)
        for mutation in (
            "Get-CvrCorePairPreimage",
            "Get-CvrLegacyState",
            "Install-CvrIdleService",
            "Assert-NoService",
            "Assert-NoCvrProcesses",
            "coreShouldBeRunning = [bool]$false",
        ):
            with self.subTest(mutation=mutation):
                self.assertNotIn(mutation, capture)

        setup = source.split("$idleTransactionCallbacks = @{", 1)[0]
        for assertion in (
            "$script:idleCoreShouldBeRunning = [bool]$false",
            "$script:idleCorePair = Get-CvrCorePairPreimage -InstallDirectory $install258",
            "$script:idleLegacyState = Get-CvrLegacyState",
            "$idleSetupObservation = Install-CvrIdleService -Version '2.5.8'",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, setup)
        self.assertLess(
            source.index("Install-CvrIdleService -Version '2.5.8'", 0, callbacks),
            callbacks,
        )
        self.assertIn("-CoreShouldBeRunning $script:idleCoreShouldBeRunning", source[capture_call:update])
        self.assertIn("-ExpectedTargetIdentity $script:idleTargetIdentity", source[capture_call:update])
        self.assertIn("Restored idle owner intent differs from the captured intent.", source[verify_callback:invoke])

        restore_function = source.split("function Restore-CvrIdleTransaction", 1)[1].split(
            "function Invoke-NativePhase", 1
        )[0]
        for assertion in (
            "Restore-CvrCorePairPreimage",
            "Restore-CvrLegacyState",
            "ProgramFilesEntry $Capture.corePair.programFiles",
            "Assert-CvrCorePairPreimage",
            "Assert-CvrLegacyState",
            "Get-CvrIdleBaselineObservation",
            "Assert-CvrIdleBaseline",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, restore_function)

        transaction = helper.split("function Invoke-CvrStateTransaction", 1)[1].split(
            "function Test-CvrInstallerActionFailureRollback", 1
        )[0]
        self.assertNotIn("Synthetic NSIS preimage fixture was not prepared.", transaction)
        self.assertIn("if ($script:legacyStateFixture)", transaction)
        self.assertIn(
            "if ($CoreShouldBeRunning -isnot [bool] -or $ControllerListening -isnot [bool])",
            guard,
        )
        self.assertIn(
            "$idleBaselineGuardScript = Join-Path $PSScriptRoot 'windows_idle_baseline_guard.ps1'",
            source,
        )
        self.assertIn(". $idleBaselineGuardScript", source)
        self.assertIn(
            "Get-Command -Name Assert-CvrIdleBaseline -CommandType Function",
            source,
        )
        guard_import = source.index(". $idleBaselineGuardScript")
        capture_call = source.index(
            "CaptureScript = { New-CvrIdleTransactionCapture"
        )
        self.assertLess(guard_import, capture_call)



    def test_native_gui_and_server_are_contained_and_transaction_latch_blocks_restore(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        waits = (NATIVE_SMOKE.parent / "windows_native_waits.ps1").read_text(encoding="utf-8")
        runner = INSTALLER_SMOKE.read_text(encoding="utf-8")
        server_code_match = re.search(
            r"(?ms)^\$serverCode[ \t]*=[ \t]*@'\r?\n(.*?)^'@\r?$",
            source,
        )
        self.assertIsNotNone(server_code_match)
        self.assertNotIn("$gui.ExitTime", source)
        server_code = server_code_match.group(1)
        server_conhost = source.split("function Test-CvrNativeServerConhostRow", 1)[1].split(
            "\nfunction Assert-CvrNativeServerJobIdentity", 1
        )[0]
        server_identity = source.split("function Assert-CvrNativeServerJobIdentity", 1)[1].split(
            "foreach ($path in @($script:serverStdoutPath", 1
        )[0]
        self.assertEqual(source.count("Start-CvrNativeJobProcess -Role 'fixture-server'"), 1)
        self.assertEqual(source.count("Start-CvrNativeJobProcess -Role $guiRole"), 1)
        self.assertIn("Wait-StcvrcNativePortPlanReady -PlanPath $env:STCVRC_NATIVE_PORT_PLAN -ReceiptPath $script:nativeReadyReceiptPath -Process $server -TimeoutSeconds 10", source)
        server_launch = source.split(
            "$script:serverNativeJob = Start-CvrNativeJobProcess -Role 'fixture-server'", 1
        )[1].split("$dnsPort = [int]$nativePortPlan.coreDnsPort", 1)[0]
        self.assertLess(
            server_launch.index("Wait-StcvrcNativePortPlanReady -PlanPath $env:STCVRC_NATIVE_PORT_PLAN"),
            server_launch.index("$serverReceipt = Get-Content"),
        )
        self.assertLess(
            server_launch.index("$serverReceipt = Get-Content"),
            server_launch.index("Assert-CvrNativeServerJobIdentity -NativeProcess"),
        )
        self.assertNotIn("Start-Process -FilePath $guiPath", source)
        self.assertNotIn("Start-Process -FilePath $python", source)
        for assertion in (
            'receipt={"schemaVersion":1,"serverPid":os.getpid()}',
            'json.dump(receipt,output,separators=(",",":"))',
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, server_code)
        for assertion in (
            "$Receipt.serverPid -ne $rootPid",
            "Test-CvrNativeServerConhostRow -Process $diagChild",
            "Get-CimInstance -ClassName Win32_Process -Filter \"ProcessId=$rootPid\"",
            "$rows[0].CreationDate -isnot [DateTime]",
            "ConvertTo-CvrNativeProcessCreationFileTimeUtc -CreationDate $rows[0].CreationDate",
            "$actualSha -cne $ExpectedPythonSha256.ToLowerInvariant()",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, server_identity)
        for assertion in (
            "ParentProcessId -ne [uint32]$RootProcessId",
            "GetFullPath($ExpectedConhostPath)",
            "OrdinalIgnoreCase.Equals($actual,$expected)",
            "ReparsePoint",
            "$Process.CreationDate -isnot [DateTime]",
            "ConvertTo-CvrNativeProcessCreationFileTimeUtc -CreationDate $Process.CreationDate",
            "([long]$created -ge ([long]$RootStartedFileTimeUtc-10))",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, server_conhost)
        for assertion in (
            "ConvertTo-CvrNativeProcessCreationFileTimeUtc",
            "if ($CreationDate -is [DateTime])",
            "[Management.ManagementDateTimeConverter]::ToDateTime",
            "STARTF_USESHOWWINDOW",
            "startup.wShowWindow = SW_SHOWNORMAL",
            "if (visibleWindow)",
        ):
            with self.subTest(assertion=assertion):
                self.assertIn(assertion, waits)

        runner_phase = runner.split("function Invoke-NativePhase", 1)[1].split(
            "function Get-CoreStartDecision", 1
        )[0]
        self.assertIn("$script:nativeProcessTreeClosureUnconfirmed = $true", runner_phase)
        self.assertIn("$script:nativeProcessTreeClosureFailure = $_.Exception", runner_phase)
        self.assertIn("throw $_.Exception", runner_phase)
        state_transaction = (
            NATIVE_SMOKE.parent / "windows_legacy_state_transaction.ps1"
        ).read_text(encoding="utf-8")
        state_action_gate = state_transaction.index(
            "if ($actionException -and (Test-CvrLegacyTransactionStopUnconfirmed"
        )
        state_first_restore = state_transaction.index(
            "Restore-CvrLegacyState -State $legacyPreimage"
        )
        self.assertLess(state_action_gate, state_first_restore)
        overlay = runner.split("function Invoke-CvrOverlayReinstallAction", 1)[1].split(
            "\nfunction ", 1
        )[0]
        self.assertIn("$script:nativeProcessTreeClosureUnconfirmed = $true", overlay)
        self.assertIn("throw $_.Exception", overlay)
        self.assertIn("if ($treeCleanupFailure) {", overlay)
        self.assertLess(
            overlay.index("$script:nativeProcessTreeClosureUnconfirmed = $true"),
            overlay.index("throw $_.Exception"),
        )
        overlay_finalizer = overlay.split("if ($treeCleanupFailure) {", 1)[1]
        self.assertIn("if ($script:nativeProcessTreeClosureUnconfirmed)", overlay_finalizer)
        latched_throw = overlay_finalizer.index("throw $script:nativeProcessTreeClosureFailure")
        generic_throw = overlay_finalizer.index("if ($otherCleanupFailure) { throw $otherCleanupFailure }")
        self.assertLess(latched_throw, generic_throw)
        restore = runner.split("function Restore-CvrIdleTransaction", 1)[1].split(
            "function Invoke-NativePhase", 1
        )[0]
        close_latch = restore.index("if ($script:nativeProcessTreeClosureUnconfirmed)")
        first_runtime_write = restore.index("Stop-CvrRunnerRuntime")
        self.assertLess(close_latch, first_runtime_write)
        cleanup = runner.rsplit("if ($script:nativeProcessTreeClosureUnconfirmed) {", 1)[1].split(
            "if ($transactionFailure)", 1
        )[0]
        suppressed, separator, legacy_cleanup = cleanup.partition(
            "} elseif ($script:legacyStateFixture) {"
        )
        self.assertTrue(separator)
        self.assertIn("STCVRC_NATIVE_TRANSACTION_CLEANUP outcome=suppressed", suppressed)
        self.assertNotIn("Remove-CvrSyntheticLegacyPreimage -Fixture", suppressed)
        self.assertIn("Remove-CvrSyntheticLegacyPreimage -Fixture", legacy_cleanup)
        final = source[source.rindex("} finally {"):]
        self.assertIn("Invoke-CvrNativeTargetCleanup", final)
        self.assertIn("if ($script:nativeProcessTreeClosureFailure -is [Stcvrc.CvrNativeProcessException]", source)

    def test_gui_window_timeout_diagnostic_emits_only_allowlisted_state(self):
        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        diagnostic_match = re.search(
            r"(?ms)^function Get-CvrNativeGuiWindowTimeoutDiagnostic \{\n.*?^\}",
            source,
        )
        self.assertIsNotNone(diagnostic_match)
        command = diagnostic_match.group(0) + r"""
$windowUnavailable = [PSCustomObject]@{
    ProcessIdentity = 'same'
    Lookup = 'ok'
    TopLevelWindowPresent = 'false'
    HandleMatch = 'false'
}
$lookupError = [PSCustomObject]@{
    ProcessIdentity = 'same'
    Lookup = 'error'
    TopLevelWindowPresent = 'unknown'
    HandleMatch = 'unknown'
}
$unknown = [PSCustomObject]@{
    ProcessIdentity = 'unknown'
    Lookup = 'unknown'
    TopLevelWindowPresent = 'unknown'
    HandleMatch = 'unknown'
}
Write-Output (Get-CvrNativeGuiWindowTimeoutDiagnostic -ProcessAlive 'true' -SessionMatch 'different' -HandlePresent 'false' -TitlePresent 'true' -WindowObservation $windowUnavailable -ElapsedMilliseconds 40000)
Write-Output (Get-CvrNativeGuiWindowTimeoutDiagnostic -ProcessAlive 'true' -SessionMatch 'same' -HandlePresent 'false' -TitlePresent 'false' -WindowObservation $lookupError -ElapsedMilliseconds 40000)
Write-Output (Get-CvrNativeGuiWindowTimeoutDiagnostic -ProcessAlive 'unknown' -SessionMatch 'unknown' -HandlePresent 'unknown' -TitlePresent 'unknown' -WindowObservation $unknown -ElapsedMilliseconds 40000)
Write-Output (Get-CvrNativeGuiWindowTimeoutDiagnostic -ProcessAlive 'false' -SessionMatch 'unknown' -HandlePresent 'unknown' -TitlePresent 'unknown' -WindowObservation $unknown -ElapsedMilliseconds 40000)
"""
        result = subprocess.run(
            ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, "GUI timeout formatter fixture failed.")
        self.assertEqual(result.stderr, "")
        self.assertEqual(
            result.stdout.strip().splitlines(),
            [
                "STCVRC_GUI_WINDOW_READY outcome=timeout processAlive=true sessionMatch=different handlePresent=false titlePresent=true topLevelWindowPresent=false mainHandleMatch=false windowLookup=ok processIdentity=same reason=session-mismatch elapsedMs=40000",
                "STCVRC_GUI_WINDOW_READY outcome=timeout processAlive=true sessionMatch=same handlePresent=false titlePresent=false topLevelWindowPresent=unknown mainHandleMatch=unknown windowLookup=error processIdentity=same reason=window-lookup-error elapsedMs=40000",
                "STCVRC_GUI_WINDOW_READY outcome=timeout processAlive=unknown sessionMatch=unknown handlePresent=unknown titlePresent=unknown topLevelWindowPresent=unknown mainHandleMatch=unknown windowLookup=unknown processIdentity=unknown reason=unknown elapsedMs=40000",
                "STCVRC_GUI_WINDOW_READY outcome=timeout processAlive=false sessionMatch=unknown handlePresent=unknown titlePresent=unknown topLevelWindowPresent=unknown mainHandleMatch=unknown windowLookup=unknown processIdentity=unknown reason=process-exited elapsedMs=40000",
            ],
        )

    def test_gui_window_timeout_diagnostic_distinguishes_native_window_states_on_powershell_51(self):
        if os.name != "nt":
            self.skipTest("Native GUI window observations require the hosted Windows runner.")
        powershell51 = os.path.join(
            os.environ.get("SystemRoot", r"C:\Windows"),
            "System32",
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe",
        )
        if not os.path.isfile(powershell51):
            self.skipTest("Windows PowerShell 5.1 is unavailable.")

        source = NATIVE_SMOKE.read_text(encoding="utf-8")
        self.assertIn("$deadline=[DateTime]::UtcNow.AddSeconds(40)", source)
        self.assertIn("Initialize-CvrNativeGuiWindowProbe\n    $deadline=[DateTime]::UtcNow.AddSeconds(40)\n    $null=Wait-CvrNativeGuiWindowReady -Process $gui", source)

        command = r"""
$ErrorActionPreference = 'Stop'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $env:STCVRC_GUI_WINDOW_FIXTURE_SOURCE,
    [ref]$tokens,
    [ref]$parseErrors
)
if ($parseErrors.Count) { throw 'Production native acceptance script did not parse on Windows PowerShell 5.1.' }
$requiredFunctions = @(
    'Initialize-CvrNativeGuiWindowProbe',
    'Update-CvrNativeGuiWindowProbeInitialization',
    'Get-CvrNativeGuiWindowObservation',
    'Get-CvrNativeGuiWindowTimeoutDiagnostic',
    'Wait-CvrNativeGuiWindowReady'
)
$functionAsts = @($ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $true))
foreach ($name in $requiredFunctions) {
    $definition = @($functionAsts | Where-Object { $_.Name -eq $name })
    if ($definition.Count -ne 1) { throw "Production function AST was not unique: $name" }
    Invoke-Expression $definition[0].Extent.Text
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace Stcvrc
{
    public static class CvrGuiWindowFixtureNative
    {
        private const uint GW_OWNER = 4;

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateWindowEx(
            uint extendedStyle, string className, string windowName, uint style,
            int x, int y, int width, int height, IntPtr parent, IntPtr menu,
            IntPtr instance, IntPtr parameter);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr window);

        [DllImport("user32.dll")]
        private static extern IntPtr GetWindow(IntPtr window, uint command);

        [DllImport("user32.dll")]
        private static extern bool ShowWindow(IntPtr window, int command);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyWindow(IntPtr window);

        public static IntPtr CreateHiddenOwnerlessWindow(uint expectedProcessId)
        {
            IntPtr window = CreateWindowEx(
                0, "STATIC", "STCVRC hidden GUI fixture", 0x00CF0000,
                10, 10, 160, 80, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (window == IntPtr.Zero)
            {
                throw new InvalidOperationException("Synthetic hidden window creation failed.");
            }

            uint ownerProcessId = 0;
            GetWindowThreadProcessId(window, out ownerProcessId);
            if (IsWindowVisible(window) || GetWindow(window, GW_OWNER) != IntPtr.Zero ||
                ownerProcessId != expectedProcessId)
            {
                DestroyWindow(window);
                throw new InvalidOperationException("Synthetic hidden window shape was invalid.");
            }
            return window;
        }

        public static IntPtr CreateVisibleOwnerlessWindow(uint expectedProcessId)
        {
            IntPtr window = CreateWindowEx(
                0, "STATIC", "STCVRC synthetic GUI fixture", 0x00CF0000,
                10, 10, 160, 80, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (window == IntPtr.Zero)
            {
                throw new InvalidOperationException("Synthetic native window creation failed.");
            }

            ShowWindow(window, 5);
            uint ownerProcessId = 0;
            GetWindowThreadProcessId(window, out ownerProcessId);
            if (!IsWindowVisible(window) || GetWindow(window, GW_OWNER) != IntPtr.Zero ||
                ownerProcessId != expectedProcessId)
            {
                DestroyWindow(window);
                throw new InvalidOperationException("Synthetic native window shape was invalid.");
            }
            return window;
        }

        public static void DestroySyntheticWindow(IntPtr window)
        {
            if (window != IntPtr.Zero)
            {
                DestroyWindow(window);
            }
        }
    }
}
'@ -ErrorAction Stop

$process = [Diagnostics.Process]::GetCurrentProcess()
$syntheticWindow = [IntPtr]::Zero
$hiddenWindow = [IntPtr]::Zero
try {
    $process.Refresh()
    if ($process.HasExited) { throw 'Synthetic process was not live.' }
    $processStartTicks = [long]$process.StartTime.ToUniversalTime().Ticks

    $processView = [PSCustomObject]@{
        Id = [int]$PID
        SessionId = [int]$process.SessionId
        HasExited = $false
        MainWindowHandle = [IntPtr]::Zero
        MainWindowTitle = ''
    }
    $processView | Add-Member -MemberType ScriptMethod -Name Refresh -Value {}

    function Invoke-TimeoutFixture {
        param([string]$CaseName, [long]$ExpectedStartTicks)
        try {
            Wait-CvrNativeGuiWindowReady -Process $processView -ExpectedProcessStartTimeUtcTicks $ExpectedStartTicks -DeadlineUtc ([DateTime]::UtcNow.AddMilliseconds(900))
            throw "Synthetic $CaseName fixture unexpectedly reached GUI readiness."
        } catch {
            if ($_.Exception.Message -ne 'Installed CVR GUI did not expose a native window on windows-2022.') {
                throw
            }
        }
        Write-Output ('STCVRC_GUI_FIXTURE case={0} complete' -f $CaseName)
    }

    $script:nativeGuiWindowProbeAvailable = $false
    $script:nativeGuiWindowProbeType = $null
    $script:nativeGuiWindowProbePowerShell = $null
    $script:nativeGuiWindowProbeAsync = $null
    Invoke-TimeoutFixture -CaseName 'probe-unavailable' -ExpectedStartTicks $processStartTicks

    Initialize-CvrNativeGuiWindowProbe
    $probeInitDeadline = [DateTime]::UtcNow.AddSeconds(10)
    while (-not $script:nativeGuiWindowProbeAvailable -and [DateTime]::UtcNow -lt $probeInitDeadline) {
        [void](Update-CvrNativeGuiWindowProbeInitialization)
        if (-not $script:nativeGuiWindowProbeAvailable) { Start-Sleep -Milliseconds 50 }
    }
    if (-not $script:nativeGuiWindowProbeAvailable) { throw 'Synthetic GUI probe did not initialize.' }

    Invoke-TimeoutFixture -CaseName 'no-window' -ExpectedStartTicks $processStartTicks

    $hiddenWindow = [Stcvrc.CvrGuiWindowFixtureNative]::CreateHiddenOwnerlessWindow([uint32]$PID)
    Invoke-TimeoutFixture -CaseName 'hidden-window' -ExpectedStartTicks $processStartTicks

    $syntheticWindow = [Stcvrc.CvrGuiWindowFixtureNative]::CreateVisibleOwnerlessWindow([uint32]$PID)
    Invoke-TimeoutFixture -CaseName 'handle-snapshot-mismatch' -ExpectedStartTicks $processStartTicks

    Invoke-TimeoutFixture -CaseName 'starttime-mismatch' -ExpectedStartTicks ([long]($processStartTicks + 1))
} finally {
    [Stcvrc.CvrGuiWindowFixtureNative]::DestroySyntheticWindow($hiddenWindow)
    [Stcvrc.CvrGuiWindowFixtureNative]::DestroySyntheticWindow($syntheticWindow)
    $process.Dispose()
}
"""
        fixture_env = os.environ.copy()
        fixture_env["STCVRC_GUI_WINDOW_FIXTURE_SOURCE"] = str(NATIVE_SMOKE)
        result = subprocess.run(
            [powershell51, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
            env=fixture_env,
        )
        self.assertEqual(result.returncode, 0, "Windows PowerShell 5.1 native window fixture failed.")
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout.count("STCVRC_GUI_FIXTURE case="), 5)

        diagnostic_lines = [
            line
            for line in result.stdout.splitlines()
            if line.startswith("STCVRC_GUI_WINDOW_READY ")
        ]
        self.assertEqual(len(diagnostic_lines), 5)
        normalized = [re.sub(r" elapsedMs=\d+$", "", line) for line in diagnostic_lines]
        self.assertEqual(
            normalized[1],
            normalized[2],
            "hidden windows must remain an unavailable-window observation",
        )
        for diagnostic_line in diagnostic_lines:
            elapsed_match = re.search(r" elapsedMs=(\d+)$", diagnostic_line)
            self.assertIsNotNone(elapsed_match)
            self.assertGreater(int(elapsed_match.group(1)), 0)
            self.assertLess(int(elapsed_match.group(1)), 3000)

        self.assertIn("processAlive=true sessionMatch=same handlePresent=false titlePresent=false", diagnostic_lines[0])
        self.assertIn("topLevelWindowPresent=unknown", diagnostic_lines[0])
        self.assertIn("mainHandleMatch=unknown windowLookup=unknown processIdentity=unknown reason=unknown", diagnostic_lines[0])
        self.assertIn("processAlive=true sessionMatch=same", diagnostic_lines[1])
        self.assertIn("topLevelWindowPresent=false", diagnostic_lines[1])
        self.assertIn("reason=window-unavailable", diagnostic_lines[1])
        self.assertIn("topLevelWindowPresent=true", diagnostic_lines[3])
        self.assertIn("mainHandleMatch=false", diagnostic_lines[3])
        self.assertIn("windowLookup=ok", diagnostic_lines[3])
        self.assertIn("reason=unknown", diagnostic_lines[3])
        self.assertNotIn("window-lookup-error", diagnostic_lines[3])
        self.assertIn("topLevelWindowPresent=unknown", diagnostic_lines[4])
        self.assertIn("processIdentity=unknown", diagnostic_lines[4])
        self.assertIn("reason=unknown", diagnostic_lines[4])



if __name__ == "__main__":
    unittest.main()