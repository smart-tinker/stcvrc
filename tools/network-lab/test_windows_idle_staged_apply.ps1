[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$StageRoot,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedPackageManifestSha256
)

$ErrorActionPreference = 'Stop'
$stageManifestSha256 = $ExpectedPackageManifestSha256
$stageBinding = $null
$phase = 'stage-root'
$applyPassed = $false
$fixtureFailureType = $null
$fixtureFailureCommand = 'unknown'
$fixtureFailureParameter = 'unknown'
$fixtureFailureErrorId = 'unknown'
$fixtureFailureLine = 0
$fixtureFailureScriptRole = 'unknown'
$fixtureFailureAssertion = 'unknown'

try {
    $stagePath = [IO.Path]::GetFullPath($StageRoot)
    $stageItem = Get-Item -LiteralPath $stagePath -Force -ErrorAction Stop
    if (-not $stageItem.PSIsContainer -or
        (([int]$stageItem.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw 'stage-root'
    }

    $phase = 'manifest'
    $manifestPath = Join-Path $stagePath 'source-manifest.json'
    $manifestHash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    if ($manifestHash -cne $stageManifestSha256.ToLowerInvariant()) { throw 'manifest-pin' }
    $manifestText = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes($manifestPath))
    $manifest = ConvertFrom-Json -InputObject $manifestText -ErrorAction Stop
    if ([int]$manifest.schemaVersion -ne 1) { throw 'manifest-schema' }

    $requiredFiles = @(
        'tools/network-lab/windows_native_waits.ps1',
        'tools/network-lab/windows_core_preimage_paths.ps1',
        'tools/network-lab/windows_idle_baseline_guard.ps1',
        'tools/network-lab/windows_idle_service_state.ps1',
        'tools/network-lab/windows_legacy_state_transaction.ps1',
        'tools/network-lab/windows_idle_transaction.ps1',
        'tools/network-lab/windows_idle_capture_operator.ps1',
        'tools/network-lab/windows_idle_target_runtime.ps1',
        'tools/network-lab/windows_idle_preflight_target_operator.ps1',
        'tools/network-lab/windows_idle_runtime_probes.ps1'
    )
    foreach ($relativePath in $requiredFiles) {
        $entries = @($manifest.files | Where-Object { [string]$_.path -ceq $relativePath })
        if ($entries.Count -ne 1 -or [string]$entries[0].sha256 -notmatch '^[0-9a-fA-F]{64}$') {
            throw 'required-stage-file'
        }
        $path = Join-Path $stagePath ($relativePath.Replace('/', '\'))
        $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if ($item.PSIsContainer -or
            (([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw 'required-stage-file'
        }
        $actualSha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        if ($actualSha256 -ine ([string]$entries[0].sha256).ToLowerInvariant()) { throw 'required-stage-hash' }
    }

    $networkLabRoot = Join-Path $stagePath 'tools\network-lab'
    $phase = 'load-verified-stage'
    . (Join-Path $networkLabRoot 'windows_native_waits.ps1')
    foreach ($name in @(
        'windows_core_preimage_paths.ps1',
        'windows_idle_baseline_guard.ps1',
        'windows_legacy_state_transaction.ps1',
        'windows_idle_transaction.ps1',
        'windows_idle_service_state.ps1',
        'windows_idle_capture_operator.ps1',
        'windows_idle_target_runtime.ps1',
        'windows_idle_preflight_target_operator.ps1'
    )) {
        . (Join-Path $networkLabRoot $name)
    }

    $phase = 'stage-binding'
    $stageBinding = Get-CvrIdlePackageStageBinding -StageRoot $stagePath -ExpectedStageRoot $stagePath -ExpectedPackageManifestSha256 $stageManifestSha256

    if ($env:GITHUB_ACTIONS -ne 'true' -or $env:GITHUB_REPOSITORY -ne 'smart-tinker/stcvrc' -or
        [IO.Path]::GetFullPath([string]$env:STCVRC_STAGE_ROOT) -ine $stagePath) { throw 'hosted-runner' }
    $script:uninstallRelative = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Clash Verge'
    $script:allowedInstallDirs = @(
        (Join-Path $env:ProgramFiles 'Clash Verge'), (Join-Path $env:LOCALAPPDATA 'Clash Verge')
    ) | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd([char]92) }
    $phase = 'installed-baseline'
    $install = Get-InstalledCvrDirectory -ExpectedVersion '2.5.8'
    $programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
    if ([IO.Path]::GetFullPath($env:ProgramData) -ine [IO.Path]::GetFullPath($programData)) { throw 'program-data' }
    $serviceRoot = Join-Path $programData 'clash-verge-service'
    $local = Join-Path $stagePath 'local'
    $null = Assert-CvrIdleCaptureAcl -Path $local -Directory
    $paths = [ordered]@{
        gui258 = Join-Path $install 'clash-verge.exe'
        serviceExe258 = Join-Path $serviceRoot 'bin\clash-verge-service.exe'
        programFilesCore = Join-Path $install 'verge-mihomo.exe'
        serviceCore = Join-Path $serviceRoot 'cores\verge-mihomo.exe'
    }
    $installer258 = [IO.Path]::GetFullPath([string]$env:CVR_258_INSTALLER)
    $stockFiles = @(Get-ChildItem -LiteralPath (Join-Path ([IO.Path]::GetDirectoryName($installer258)) 'extracted') -File -Recurse -ErrorAction Stop | Where-Object { $_.Name -ieq 'verge-mihomo.exe' })
    if ($stockFiles.Count -ne 1 -or (([int]$stockFiles[0].Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) { throw 'stock-core-source' }
    $stockSha = Get-CvrFileSha256 -LiteralPath $stockFiles[0].FullName
    $pins = [ordered]@{
        gui258 = ([string]$env:CVR_258_GUI_SHA256).ToLowerInvariant()
        serviceExe258 = ([string]$env:CVR_258_SERVICE_SHA256).ToLowerInvariant()
        programFilesCore = $stockSha
        serviceCore = ([string]$env:CUSTOM_CORE_SHA256).ToLowerInvariant()
    }
    if ($pins.programFilesCore -ceq $pins.serviceCore -or
        $pins.serviceCore -cne ([string]$env:CUSTOM_CORE_SHA256).ToLowerInvariant()) { throw 'split-core-pin' }
    $payload = [ordered]@{
        candidateCore = 'payload/verge-mihomo.exe'
        updateInstaller = 'payload/Clash.Verge_2.5.10_x64-setup.exe'
        updateHelper = 'payload/cvr-2.5.10/clash-verge-service-install.exe'
        recoveryInstaller = 'payload/Clash.Verge_2.5.8_x64-setup.exe'
        recoveryHelper = 'payload/cvr-2.5.8/clash-verge-service-install.exe'
    }
    foreach ($name in $payload.Keys) {
        $relative = [string]$payload[$name]
        $entries = @($manifest.files | Where-Object { [string]$_.path -ceq $relative })
        if ($entries.Count -ne 1) { throw 'payload-entry' }
        $paths[$name] = Join-Path $stagePath ($relative.Replace('/', '\'))
        $pins[$name] = ([string]$entries[0].sha256).ToLowerInvariant()
    }
    foreach ($name in $paths.Keys) {
        if ([string]$pins[$name] -notmatch '^[0-9a-f]{64}$' -or
            (Get-CvrFileSha256 -LiteralPath $paths[$name]) -cne [string]$pins[$name]) { throw 'baseline-pin' }
    }
    if ($pins.candidateCore -cne ([string]$env:CUSTOM_CORE_SHA256).ToLowerInvariant()) { throw 'candidate-pin' }
    $pair = @{}
    foreach ($spec in @(
        [PSCustomObject]@{ name='programFiles'; pin='programFilesCore'; label='program-files'; role='Program Files' },
        [PSCustomObject]@{ name='service'; pin='serviceCore'; label='service'; role='service' }
    )) {
        $path = [IO.Path]::GetFullPath([string]$paths[$spec.pin])
        $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
        $backup = Save-CvrCorePreimageBackup -Root $local -Label $spec.label -SourcePath $path -ExpectedSha256 $pins[$spec.pin]
        $pair[$spec.name] = [PSCustomObject]@{
            role=$spec.role; path=$path; pathPin=$path; sha256=$pins[$spec.pin]; sddl=$acl.Sddl
            acl=[PSCustomObject]@{ Sddl=$acl.Sddl }
            backup=$backup.backup; backupPathPin=$backup.backupPathPin; backupRoot=$backup.backupRoot
            backupSddl=$backup.backupSddl; backupDirectorySddl=$backup.backupDirectorySddl
        }
    }
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $identity = [Guid]::NewGuid().ToString('N')
    $seed = [ordered]@{
        Capture = [ordered]@{
            targetIdentity=$identity; installDirectory=$install; guiSha256=$pins.gui258
            coreShouldBeRunning=[bool]$false; corePair=$pair; pinnedFiles=$paths
        }
        ExpectedTargetIdentity=$identity
        ExpectedPins=$pins
        Observer=[ordered]@{
            ExpectedOwnerSid=$owner
            ExpectedSessionId=[int][Diagnostics.Process]::GetCurrentProcess().SessionId
            ExpectedServiceAccountSid='S-1-5-18'
        }
    }
    $seedPath = Join-Path $local 'capture-seed.json'
    $stream = [IO.File]::Open($seedPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $stream.Dispose()
    $null = Set-CvrIdleCaptureAcl -Path $seedPath
    [IO.File]::WriteAllText($seedPath, (ConvertTo-Json -InputObject $seed -Depth 16 -Compress), [Text.UTF8Encoding]::new($false))
    $beforeCaptures = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'capture-idle-*' | ForEach-Object { $_.FullName })
    $beforePlans = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'prepared-idle-*' | ForEach-Object { $_.FullName })
    $beforePreflights = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'preflight-idle-*' | ForEach-Object { $_.FullName })

    $phase = 'capture-plan-preflight'
    $tracePath = Join-Path $local ('capture-phase-' + [Guid]::NewGuid().ToString('N') + '.txt')
    $stream = [IO.File]::Open($tracePath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $stream.Dispose()
    $null = Set-CvrIdleCaptureAcl -Path $tracePath
    $previousTrace = $env:STCVRC_TEST_CAPTURE_PHASE_PATH
    try {
        $env:STCVRC_TEST_CAPTURE_PHASE_PATH = $tracePath
        $captureOutcome = Invoke-CvrIdleCaptureOperator -StageRoot $stagePath -ExpectedPackageManifestSha256 $stageManifestSha256 -RequestPath $seedPath -TimeoutSeconds 30
    } finally {
        if ($null -eq $previousTrace) { Remove-Item Env:STCVRC_TEST_CAPTURE_PHASE_PATH -ErrorAction SilentlyContinue }
        else { $env:STCVRC_TEST_CAPTURE_PHASE_PATH = $previousTrace }
    }
    $result = $captureOutcome.Public
    if ($result.status -cne 'COMPLETE' -or $result.result -cne 'PASS') {
        $null = Assert-CvrIdleCaptureAcl -Path $tracePath
        if ((Get-Item -LiteralPath $tracePath -Force -ErrorAction Stop).Length -le 65536) {
            $lastPhase = 'unknown'
            $lastMs = 'unknown'
            foreach ($line in [IO.File]::ReadAllLines($tracePath, [Text.Encoding]::ASCII)) {
                $record = [regex]::Match($line, '^(?<phase>operator-start|binding-(?:start|complete)|observe-start|capture-guard|rollback-(?:paths|legacy-state|gui-preimage|service-preimage|target-capture|state-validation)|(?:capture|plan|preflight)-(?:start|request-serialize|process-start|stdin-write|stdin-closed|stdin-empty|child-wait|child-exited|output-drain|complete)|post-preflight-observation|complete)\|(?<ms>[0-9]{1,8})$')
                if ($record.Success -and [int]$record.Groups['ms'].Value -le 300000) {
                    $lastPhase = $record.Groups['phase'].Value
                    $lastMs = $record.Groups['ms'].Value
                }
            }
            Write-Host ('STCVRC_STAGE_CAPTURE_PHASE phase={0} elapsed_ms={1}' -f $lastPhase,$lastMs)
        }
    }
    if ($result.status -ceq 'COMPLETE' -and $result.childStopped -is [bool] -and $result.childStopped) {
        $null = Assert-CvrIdleCaptureAcl -Path $tracePath
        Remove-Item -LiteralPath $tracePath -Force -ErrorAction Stop
    }
    if ($result.status -cne 'COMPLETE' -or $result.result -cne 'PASS' -or [int]$result.exitCode -ne 0 -or
        $result.childStopped -isnot [bool] -or -not $result.childStopped -or $result.timedOut -isnot [bool] -or $result.timedOut -or
        [int]$result.childExitCode -ne 0 -or [string]$result.sourceManifestSha256 -cne $stageManifestSha256.ToLowerInvariant() -or
        [string]$result.planSha256 -notmatch '^[0-9a-f]{64}$' -or [string]$result.receiptId -notmatch '^[0-9a-f]{32}$') {
        $safeReason = if ([string]$result.reason -cmatch '^[a-z][a-z0-9-]{0,63}$') { [string]$result.reason } else { 'unknown' }
        throw ('Hosted Capture/Plan/Preflight refused: ' + $safeReason)
    }
    $captures = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'capture-idle-*' | Where-Object { $_.FullName -notin $beforeCaptures })
    $plans = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'prepared-idle-*' | Where-Object { $_.FullName -notin $beforePlans })
    $preflights = @(Get-ChildItem -LiteralPath $local -Directory -Filter 'preflight-idle-*' | Where-Object { $_.FullName -notin $beforePreflights })
    if ($captures.Count -ne 1 -or $plans.Count -ne 1 -or $preflights.Count -ne 1 -or
        $preflights[0].Name -cne ('preflight-idle-' + [string]$result.receiptId)) { throw 'handoff-count' }
    $capturePath = Join-Path $captures[0].FullName 'capture.json'
    $planPath = Join-Path $plans[0].FullName 'plan.json'
    $preflightPath = Join-Path $preflights[0].FullName 'result.json'
    foreach ($path in @($capturePath,$planPath,$preflightPath)) { $null = Assert-CvrIdleCaptureAcl -Path $path }
    if ((Get-CvrFileSha256 -LiteralPath $planPath) -cne [string]$result.planSha256) { throw 'plan-pin' }
    $receipt = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($capturePath, [Text.UTF8Encoding]::new($false,$true)))
    $capture = ConvertTo-CvrIdleTransactionCapture -Receipt $receipt
    $null = Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $pins -ExpectedLocalRoot $local
    if ([string]$capture.corePair.programFiles.sha256 -cne $pins.programFilesCore -or
        [string]$capture.corePair.service.sha256 -cne $pins.serviceCore -or
        [int]$capture.rollbackState.observer.serviceProcessId -le 0) { throw 'capture-identity' }
    $arguments = @{
        CaptureReceiptPath=$capturePath; PlanPath=$planPath; PreflightReceiptPath=$preflightPath
        ExpectedPlanSha256=[string]$result.planSha256; ExpectedStageRoot=$stagePath
        ExpectedPackageManifestSha256=$stageManifestSha256; ExpectedTargetIdentity=$identity
        ExpectedPins=$pins; ExpectedCandidateGuiSha256=([string]$env:CVR_2510_GUI_SHA256).ToLowerInvariant()
        ExpectedCandidateServiceExeSha256=([string]$env:CVR_2510_SERVICE_SHA256).ToLowerInvariant()
    }
    $phase = 'invalid-plan'
    $invalid = @{}; foreach ($key in $arguments.Keys) { $invalid[$key] = $arguments[$key] }
    $invalid.ExpectedPlanSha256 = if ($result.planSha256 -ceq ('0' * 64)) { '1' * 64 } else { '0' * 64 }
    $refusal = $null
    try { $null = Invoke-CvrIdlePreflightTargetAcceptance @invalid } catch { $refusal = $_.Exception.GetBaseException() }
    if (-not $refusal -or $refusal.Message -cne 'Idle handoff Plan or stage pin mismatch.') { throw 'invalid-plan-accepted' }
    $null = Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'issue 135 refused plan'
    $null = Assert-CvrLegacyState -Expected $capture.rollbackState.legacyState -Phase 'issue 135 refused plan'
    $null = Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $pins -ExpectedLocalRoot $local
    $fresh = Get-CvrIdleOperatorFreshObservation -Capture $capture -ExpectedPins $pins
    $null = Assert-CvrIdleFreshObservation -Capture $capture -Fresh $fresh

    $phase = 'apply-recover'
    $applied = Invoke-CvrIdlePreflightTargetAcceptance @arguments
    foreach ($entry in @(
        [PSCustomObject]@{ phase='candidate'; receipt=$applied.candidateTrafficVerification; sha=$pins.candidateCore },
        [PSCustomObject]@{ phase='recovery'; receipt=$applied.recoveryTrafficVerification; sha=$pins.serviceCore }
    )) {
        $r = $entry.receipt
        if ($r.status -cne 'PASS' -or $r.phase -cne $entry.phase -or $r.coreSha256 -cne $entry.sha -or
            $r.challenge -notmatch '^[0-9a-f]{32}$' -or [int]$r.coreProcessId -le 0 -or
            $r.tunEnabled -isnot [bool] -or $r.tunEnabled -or $r.cleanupConfirmed -isnot [bool] -or -not $r.cleanupConfirmed -or
            @($r.protocols | Where-Object { $_ -cin @('dns','http') }).Count -ne 2) { throw 'traffic-receipt' }
    }
    if ($applied.status -cne 'PASS' -or $applied.actionErrorType -or $applied.restoreErrorType) { throw 'apply-result' }
    $null = Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'issue 135 restored'
    $null = Assert-CvrLegacyState -Expected $capture.rollbackState.legacyState -Phase 'issue 135 restored'
    $null = Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $pins -ExpectedLocalRoot $local
    $fresh = Get-CvrIdleOperatorFreshObservation -Capture $capture -ExpectedPins $pins
    $null = Assert-CvrIdleFreshObservation -Capture $capture -Fresh $fresh

    $probeLibrary = Join-Path $networkLabRoot 'windows_idle_runtime_probes.ps1'
    . $probeLibrary -Mode Library -ExpectedStageRoot $stagePath -ExpectedPackageManifestSha256 $stageManifestSha256
    $runtimePath = [IO.Path]::GetFullPath((Join-Path $networkLabRoot 'windows_idle_target_runtime.ps1'))
    $exercise = @(Get-Command -Name Invoke-CvrIdleHostCoreExercise -CommandType Function -All | Where-Object {
        $_.ScriptBlock.File -and [IO.Path]::GetFullPath([string]$_.ScriptBlock.File) -ieq $runtimePath
    })
    if ($exercise.Count -ne 1) { throw 'stage-exercise-binding' }
    $context = [PSCustomObject]@{ Capture=$capture; ExpectedPins=$pins; StageRoot=$stagePath; SourceManifestSha256=$stageManifestSha256 }
    $challenge = [Guid]::NewGuid().ToString('N')
    $started = [DateTime]::UtcNow
    $control = & $exercise[0].ScriptBlock -Context $context -Phase recovery -Challenge $challenge
    $completed = [DateTime]::UtcNow
    $null = Assert-CvrIdleCoreExerciseReceipt -Verification $control -Context $context -Phase recovery -Challenge $challenge -StartedUtc $started -CompletedUtc $completed
    foreach ($mismatch in @('challenge','owner')) {
        $copy = [ordered]@{}
        foreach ($property in $control.PSObject.Properties) { $copy[$property.Name] = $property.Value }
        if ($mismatch -ceq 'challenge') {
            $copy.challenge = if ($challenge -ceq ('0' * 32)) { '1' * 32 } else { '0' * 32 }
        } else {
            $core = [ordered]@{}
            foreach ($property in $control.coreProcess.PSObject.Properties) { $core[$property.Name] = $property.Value }
            $core.ownerSid = 'S-1-0-0'
            $copy.coreProcess = [PSCustomObject]$core
        }
        $refused = $false
        try {
            $null = Assert-CvrIdleCoreExerciseReceipt -Verification ([PSCustomObject]$copy) -Context $context -Phase recovery -Challenge $challenge -StartedUtc $started -CompletedUtc $completed
        } catch {
            $refused = $_.Exception.GetBaseException().Message -ceq 'Host exercise receipt does not bind the expected owner, core, challenge, probes and cleanup.'
        }
        if (-not $refused) { throw 'receipt-mismatch-accepted' }
    }
    $null = Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'issue 135 receipt refusal'
    $null = Assert-CvrLegacyState -Expected $capture.rollbackState.legacyState -Phase 'issue 135 receipt refusal'
    $null = Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $pins -ExpectedLocalRoot $local
    $fresh = Get-CvrIdleOperatorFreshObservation -Capture $capture -ExpectedPins $pins
    $null = Assert-CvrIdleFreshObservation -Capture $capture -Fresh $fresh
    $applyPassed = $true
} catch {
    $errorRecord = $_
    $failure = $errorRecord.Exception.GetBaseException()
    $fixtureFailureType = $failure.GetType().Name

    $commandName = [string]$errorRecord.InvocationInfo.CommandName
    if ($commandName -match '^[A-Za-z][A-Za-z0-9_-]{0,63}$') { $fixtureFailureCommand = $commandName }
    $parameterName = [string]$failure.ParameterName
    if ($parameterName -match '^[A-Za-z][A-Za-z0-9_-]{0,63}$') { $fixtureFailureParameter = $parameterName }
    $errorId = ([string]$errorRecord.FullyQualifiedErrorId -split ',', 2)[0]
    if ($errorId -match '^[A-Za-z][A-Za-z0-9_.-]{0,127}$') { $fixtureFailureErrorId = $errorId }
    $scriptLine = [int]$errorRecord.InvocationInfo.ScriptLineNumber
    if ($scriptLine -ge 0 -and $scriptLine -le 100000) { $fixtureFailureLine = $scriptLine }
    $failureScriptName = [IO.Path]::GetFileName([string]$errorRecord.InvocationInfo.ScriptName)
    switch -CaseSensitive ($failureScriptName) {
        'test_windows_idle_staged_apply.ps1' { $fixtureFailureScriptRole = 'staged-apply-driver' }
        'test_windows_idle_preflight.ps1' { $fixtureFailureScriptRole = 'preflight-fixture' }
        'windows_idle_capture_operator.ps1' { $fixtureFailureScriptRole = 'capture-operator' }
        'windows_idle_preflight_target_operator.ps1' { $fixtureFailureScriptRole = 'target-operator' }
        'windows_idle_transaction.ps1' { $fixtureFailureScriptRole = 'idle-transaction' }
        'windows_legacy_state_transaction.ps1' { $fixtureFailureScriptRole = 'legacy-state' }
        'windows_idle_service_state.ps1' { $fixtureFailureScriptRole = 'service-state' }
        'windows_idle_runtime_probes.ps1' { $fixtureFailureScriptRole = 'runtime-probes' }
        'windows_core_preimage_paths.ps1' { $fixtureFailureScriptRole = 'core-preimage' }
        'windows_idle_baseline_guard.ps1' { $fixtureFailureScriptRole = 'baseline-guard' }
        'windows_native_waits.ps1' { $fixtureFailureScriptRole = 'native-waits' }
        default { $fixtureFailureScriptRole = 'unknown' }
    }
    $failureMessage = [string]$failure.Message
    if ($fixtureFailureType -ceq 'RuntimeException' -and
        $fixtureFailureScriptRole -ceq 'preflight-fixture' -and
        $failureMessage -cmatch "^[A-Za-z][A-Za-z0-9 .,()'_-]{0,159}$") {
        $fixtureFailureAssertion = [regex]::Replace($failureMessage, '\s+', '_')
    }
} finally {
    if ($stageBinding -and $stageBinding.OpenFiles) {
        foreach ($handle in $stageBinding.OpenFiles) {
            if ($handle) {
                try { $handle.Dispose() } catch { $fixtureFailureType = 'IOException' }
            }
        }
    }
}

if ($fixtureFailureType) {
    [Console]::Error.WriteLine(('CVR_ISSUE_135_FIXTURE_INVALID: phase={0} role={1} type={2} command={3} parameter={4} errorId={5} line={6} assertion={7}' -f $phase, $fixtureFailureScriptRole, $fixtureFailureType, $fixtureFailureCommand, $fixtureFailureParameter, $fixtureFailureErrorId, $fixtureFailureLine, $fixtureFailureAssertion))
    exit 2
}
if ($applyPassed) {
    [Console]::Error.WriteLine('CVR_ISSUE_135_PASS: same-stage candidate traffic, pinned recovery, and exact idle rollback verified.')
    exit 0
}
[Console]::Error.WriteLine('CVR_ISSUE_135_FIXTURE_INVALID: verified-stage-apply result was not classified.')
exit 2
