$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows_idle_service_state.ps1')

function Assert-CvrIdlePackagedCandidateIdentity {
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$ActionResult)
    if ([string]$ActionResult.version -cne '2.5.10' -or
        [string]$ActionResult.sourceManifestSha256 -ine [string]$Context.SourceManifestSha256 -or
        [string]$ActionResult.candidateCoreSha256 -ine [string]$Context.ExpectedPins.candidateCore) {
        throw 'Packaged candidate identity does not match the verified stage.'
    }
    return [bool]$true
}

function Assert-CvrIdlePackagedRestoreState {
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Restored)
    $localRoot = Join-Path ([IO.Path]::GetFullPath([string]$Context.StageRoot)) 'local'
    $null = Assert-CvrIdleServiceIntentMatchesCapture -ServiceDataRoot ([IO.Path]::GetFullPath((Join-Path $env:ProgramData 'clash-verge-service'))) -ExpectedOwnerSid ([string]$Context.Capture.rollbackState.observer.ownerSid) -CapturedIntent $Context.Capture.rollbackState.serviceIntent -Mode Semantic
    if ($Restored.CoreShouldBeRunning -isnot [bool] -or $Restored.CoreShouldBeRunning) {
        throw 'Restored idle intent differs from the captured strict false baseline.'
    }
    $null = Assert-CvrIdleBaseline @Restored
    Assert-CvrCorePairPreimage -Preimage $Context.Capture.corePair -Phase 'shared idle transaction verification'
    Assert-CvrLegacyState -Expected $Context.Capture.legacyState -Phase 'shared idle transaction verification'
    $null = Assert-CvrIdleRollbackState -Capture $Context.Capture -ExpectedPins $Context.ExpectedPins -ExpectedLocalRoot $localRoot
    return [bool]$true
}

function Assert-CvrIdleCandidateTrafficVerification {
    param(
        [Parameter(Mandatory)][object]$Verification,
        [Parameter(Mandatory)][object]$Request,
        [Parameter(Mandatory)][DateTime]$StartedUtc,
        [Parameter(Mandatory)][DateTime]$CompletedUtc
    )
    if ($StartedUtc.Kind -ne [DateTimeKind]::Utc -or $CompletedUtc.Kind -ne [DateTimeKind]::Utc -or
        $CompletedUtc -lt $StartedUtc) { throw 'Candidate traffic verification interval is invalid.' }
    if ([string]$Request.challenge -notmatch '^[0-9a-f]{32}$' -or
        [string]$Request.candidateCoreSha256 -notmatch '^[0-9a-f]{64}$' -or
        [string]$Request.candidateGuiSha256 -notmatch '^[0-9a-f]{64}$' -or
        [string]$Request.candidateServiceExeSha256 -notmatch '^[0-9a-f]{64}$') {
        throw 'Candidate traffic request identity is incomplete.'
    }
    $schema = $Verification.PSObject.Properties['schemaVersion']
    $status = $Verification.PSObject.Properties['status']
    $candidateGui = $Verification.PSObject.Properties['candidateGuiSha256']
    $candidateServiceExe = $Verification.PSObject.Properties['candidateServiceExeSha256']
    if (-not $schema -or ($schema.Value -isnot [int] -and $schema.Value -isnot [long]) -or
        [long]$schema.Value -ne 1 -or -not $status -or [string]$status.Value -cne 'PASS' -or
        [string]$Verification.challenge -cne [string]$Request.challenge -or
        [string]$Verification.candidateCoreSha256 -cne [string]$Request.candidateCoreSha256 -or
        -not $candidateGui -or [string]$candidateGui.Value -cne [string]$Request.candidateGuiSha256 -or
        -not $candidateServiceExe -or [string]$candidateServiceExe.Value -cne [string]$Request.candidateServiceExeSha256) {
        throw 'Candidate traffic verification receipt is missing or does not bind to this candidate.'
    }
    $required = @($Request.requiredProbes)
    if (-not $required.Count -or @($required | Where-Object { $_ -cnotin @('dns','http','https','udp') }).Count) {
        throw 'Candidate traffic request contains a noncanonical probe name.'
    }
    $probes = @($Verification.probes)
    if ($required.Count -lt 1 -or $probes.Count -ne $required.Count) {
        throw 'Candidate traffic verification did not cover every approved probe.'
    }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $processIds = [Collections.Generic.List[int]]::new()
    foreach ($probe in $probes) {
        $protocolProperty = $probe.PSObject.Properties['protocol']
        $passedProperty = $probe.PSObject.Properties['passed']
        $timeProperty = $probe.PSObject.Properties['observedAtUtcMs']
        $pidProperty = $probe.PSObject.Properties['processId']
        $hashProperty = $probe.PSObject.Properties['coreSha256']
        $observedAtUtc = $null
        if ($timeProperty -and ($timeProperty.Value -is [int] -or $timeProperty.Value -is [long]) -and [long]$timeProperty.Value -gt 0) {
            try { $observedAtUtc = [DateTimeOffset]::FromUnixTimeMilliseconds([long]$timeProperty.Value).UtcDateTime } catch {
                throw 'Candidate traffic probe observation time is invalid.'
            }
        }
        if (-not $protocolProperty -or $protocolProperty.Value -isnot [string] -or
            $required -cnotcontains [string]$protocolProperty.Value -or
            -not $seen.Add([string]$protocolProperty.Value) -or
            -not $passedProperty -or $passedProperty.Value -isnot [bool] -or -not $passedProperty.Value -or
            -not $observedAtUtc -or $observedAtUtc -lt $StartedUtc -or $observedAtUtc -gt $CompletedUtc -or
            -not $pidProperty -or ($pidProperty.Value -isnot [int] -and $pidProperty.Value -isnot [long]) -or [long]$pidProperty.Value -le 0 -or
            -not $hashProperty -or [string]$hashProperty.Value -cne [string]$Request.candidateCoreSha256) {
            throw 'Candidate traffic probe evidence is incomplete or does not match the candidate.'
        }
        if ($processIds.Count -and $processIds[0] -ne [int]$pidProperty.Value) {
            throw 'Candidate traffic probes were not served by one stable candidate core process.'
        }
        $processIds.Add([int]$pidProperty.Value)
    }
    foreach ($protocol in $required) {
        if (-not $seen.Contains([string]$protocol)) { throw 'Candidate traffic verification omitted an approved probe.' }
    }
    return [PSCustomObject]@{
        status = 'PASS'
        protocols = [string[]]$required
        processIds = [int[]]$processIds.ToArray()
        candidateCoreSha256 = [string]$Request.candidateCoreSha256
        candidateGuiSha256 = [string]$Request.candidateGuiSha256
        candidateServiceExeSha256 = [string]$Request.candidateServiceExeSha256
        verifiedAtUtc = $CompletedUtc
    }
}

function Get-CvrIdleLegacyRestoreDiagnosticDetails {
    [CmdletBinding()]
    param([AllowNull()][string]$Message)

    $stateMismatchPrefix = 'CVR legacy state mismatch: '
    if (-not [string]::IsNullOrEmpty($Message) -and
        $Message.StartsWith($stateMismatchPrefix, [StringComparison]::Ordinal) -and
        $Message.EndsWith('.', [StringComparison]::Ordinal)) {
        $payloadLength = $Message.Length - $stateMismatchPrefix.Length - 1
        if ($payloadLength -le 0) { return $null }
        $payload = $Message.Substring($stateMismatchPrefix.Length, $payloadLength)
        $entries = @($payload -split '; ')
        if ($entries.Count -lt 1 -or $entries.Count -gt 12) { return $null }
        $safeEntries = [Collections.Generic.List[string]]::new()
        $seenEntries = [Collections.Generic.List[string]]::new()
        foreach ($entry in $entries) {
            $fileMismatch = [regex]::Match([string]$entry, '^window-state\[(0|1)\]:(presence|content|acl)$')
            $runMismatch = [regex]::Match([string]$entry, '^run-value\[(0|1|2|3)\]:(presence|kind|data)$')
            if (-not $fileMismatch.Success -and -not $runMismatch.Success) { return $null }
            if (@($seenEntries | Where-Object { $_ -ceq [string]$entry }).Count -gt 0) { return $null }
            $seenEntries.Add([string]$entry)
            $safeEntries.Add([string]$entry)
        }
        return [string]::Join('; ', $safeEntries.ToArray())
    }

    $prefix = 'CVR preimage rollback was incomplete: '
    if ([string]::IsNullOrEmpty($Message) -or
        -not $Message.StartsWith($prefix, [StringComparison]::Ordinal) -or
        -not $Message.EndsWith('.', [StringComparison]::Ordinal)) {
        return $null
    }
    $payloadLength = $Message.Length - $prefix.Length - 1
    if ($payloadLength -le 0) { return $null }
    $payload = $Message.Substring($prefix.Length, $payloadLength)
    $entries = @($payload -split '; ')
    if ($entries.Count -lt 1 -or $entries.Count -gt 6) { return $null }

    $allowedTypes = @(
        'ArgumentException', 'ArgumentNullException', 'ArgumentOutOfRangeException',
        'DirectoryNotFoundException', 'FileNotFoundException', 'FormatException',
        'IOException', 'InvalidOperationException', 'NotSupportedException',
        'ObjectDisposedException', 'PathTooLongException', 'RuntimeException', 'SecurityException',
        'SystemException', 'UnauthorizedAccessException'
    )
    $safeEntries = [Collections.Generic.List[string]]::new()
    $seenEntries = [Collections.Generic.List[string]]::new()
    foreach ($entry in $entries) {
        $fileMatch = [regex]::Match([string]$entry, '^window-state\[(0|1)\]:(path-check|path-identity|delete-check|delete-file|preimage-bytes|acl-descriptor|parent-directory|file-write|acl-read|acl-write|acl-verify):([A-Za-z][A-Za-z0-9_.]{0,63}):(0x[0-9A-F]{8})$')
        if ($fileMatch.Success) {
            $kind = 'window-state'
            $index = $fileMatch.Groups[1].Value
            $stage = $fileMatch.Groups[2].Value
            $errorType = $fileMatch.Groups[3].Value
            $hresult = $fileMatch.Groups[4].Value
        } else {
            $runMatch = [regex]::Match([string]$entry, '^run-value\[(0|1|2|3)\]:(registry-write|registry-delete):([A-Za-z][A-Za-z0-9_.]{0,63}):(0x[0-9A-F]{8})$')
            if ($runMatch.Success) {
                $kind = 'run-value'
                $index = $runMatch.Groups[1].Value
                $stage = $runMatch.Groups[2].Value
                $errorType = $runMatch.Groups[3].Value
                $hresult = $runMatch.Groups[4].Value
            } else {
                $stateMatch = [regex]::Match([string]$entry, '^legacy-state:(shape-check):([A-Za-z][A-Za-z0-9_.]{0,63}):(0x[0-9A-F]{8})$')
                if (-not $stateMatch.Success) { return $null }
                $kind = 'legacy-state'
                $index = $null
                $stage = $stateMatch.Groups[1].Value
                $errorType = $stateMatch.Groups[2].Value
                $hresult = $stateMatch.Groups[3].Value
            }
        }
        if ($allowedTypes -cnotcontains $errorType) { return $null }
        $identity = if ($kind -ceq 'legacy-state') { $kind } else { '{0}[{1}]' -f $kind, $index }
        if (@($seenEntries | Where-Object { $_ -ceq $identity }).Count -gt 0) { return $null }
        $seenEntries.Add($identity)
        if ($kind -ceq 'legacy-state') {
            $safeEntries.Add(('legacy-state:{0}:{1}:{2}' -f $stage, $errorType, $hresult))
        } else {
            $safeEntries.Add(('{0}[{1}]:{2}:{3}:{4}' -f $kind, $index, $stage, $errorType, $hresult))
        }
    }
    return [string]::Join('; ', $safeEntries.ToArray())
}

function Get-CvrIdleRestoreDiagnosticSummary {
    [CmdletBinding()]
    param([AllowEmptyCollection()][string[]]$Errors = @())

    $allowedStages = @(
        'installer',
        'gui-preimage',
        'service-exe-preimage',
        'core-pair-preimage',
        'legacy-preimage',
        'gui-final',
        'service-exe-final',
        'core-pair-final',
        'legacy-final',
        'idle-service-precondition',
        'idle-service-final',
        'core-pair-verify',
        'legacy-verify',
        'file-preimage-verify',
        'idle-baseline-verify',
        'recovery-verification'
    )
    $safeErrors = [Collections.Generic.List[string]]::new()
    foreach ($errorEntry in @($Errors)) {
        $candidate = [string]$errorEntry
        $helperExit = [regex]::Match($candidate, '^idle-service-final:helper-exit=(-?[0-9]{1,10})$')
        if ($helperExit.Success) {
            $safeErrors.Add(('idle-service-final:helper-exit={0}' -f $helperExit.Groups[1].Value))
            continue
        }
        $parsed = [regex]::Match($candidate, '^(?<stage>[a-z][a-z0-9-]{0,63}):(?<type>[A-Za-z][A-Za-z0-9_.-]{0,79})$')
        if ($parsed.Success -and $allowedStages -ccontains $parsed.Groups['stage'].Value) {
            $safeErrors.Add(('{0}:{1}' -f $parsed.Groups['stage'].Value, $parsed.Groups['type'].Value))
        } else {
            $safeErrors.Add('unclassified')
        }
    }
    return [string]::Join(',', $safeErrors.ToArray())
}

function Invoke-CvrIdleStoppedMutation {
    param(
        [Parameter(Mandatory)][scriptblock]$StopScript,
        [Parameter(Mandatory)][scriptblock]$MutationScript,
        [System.Collections.IDictionary]$CallbackFunctions,
        [object[]]$MutationArguments = @()
    )
    if ($null -eq $CallbackFunctions) { $CallbackFunctions = Get-CvrIdleCallbackFunctionContext }
    try { $null = Invoke-CvrIdleCallback -Callback $StopScript -FunctionContext $CallbackFunctions } catch {
        $stopError = $_.Exception.GetBaseException()
        Write-Host ("Idle stopped mutation proof failed type={0} hresult=0x{1}" -f $stopError.GetType().Name,([int]$stopError.HResult).ToString('X8')) -ForegroundColor Red
        if ($stopError.GetType().FullName -ceq 'Stcvrc.CvrNativeProcessException' -and -not [bool]$stopError.TreeStopped) {
            throw $stopError
        }
        throw [System.InvalidOperationException]::new('Rollback stopped-state proof failed.')
    }
    Invoke-CvrIdleCallback -Callback $MutationScript -FunctionContext $CallbackFunctions -Arguments $MutationArguments
}

function Assert-CvrIdleRecoveryFailurePropagates {
    param([Parameter(Mandatory)][System.Exception]$Failure)
    if (Test-CvrNativeJobStopUnconfirmed -ErrorValue $Failure) { throw $Failure }
}

function Invoke-CvrIdleRecoveryInstallerAttempt {
    param(
        [Parameter(Mandatory)][scriptblock]$InstallerScript,
        [Parameter(Mandatory)][AllowEmptyCollection()][Collections.Generic.List[string]]$RestoreErrors
    )
    try { return & $InstallerScript } catch {
        $installerError = $_.Exception.GetBaseException()
        Assert-CvrIdleRecoveryFailurePropagates -Failure $installerError
        $RestoreErrors.Add('installer:' + $installerError.GetType().Name)
    }
}

function Invoke-CvrIdlePreflightTargetAcceptance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$CaptureReceiptPath,
        [Parameter(Mandatory)][string]$PlanPath,
        [Parameter(Mandatory)][string]$PreflightReceiptPath,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedPlanSha256,
        [Parameter(Mandatory)][string]$ExpectedStageRoot,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedPackageManifestSha256,
        [Parameter(Mandatory)][string]$ExpectedTargetIdentity,
        [Parameter(Mandatory)][System.Collections.IDictionary]$ExpectedPins,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedCandidateGuiSha256,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedCandidateServiceExeSha256,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][ValidateSet('dns','http','https','udp')][string[]]$RequiredCandidateProbes,
        [Parameter(Mandatory)][scriptblock]$CandidateTrafficScript,
        [Parameter(Mandatory)][scriptblock]$RecoveryVerificationScript,
        [AllowEmptyCollection()][Collections.Generic.List[string]]$NativeFailures,
        [AllowEmptyCollection()][Collections.Generic.List[object]]$NativeIntervals,
        [AllowEmptyCollection()][Collections.Generic.List[object]]$PhaseBoundaries
    )
    if (@($RequiredCandidateProbes | Where-Object { $_ -cnotin @('dns','http','https','udp') }).Count -or
        @($RequiredCandidateProbes | Select-Object -Unique).Count -ne $RequiredCandidateProbes.Count) {
        throw 'Approved candidate probe names must be canonical and unique.'
    }
    if ($null -eq $NativeFailures) { $NativeFailures = [Collections.Generic.List[string]]::new() }
    if ($null -eq $NativeIntervals) { $NativeIntervals = [Collections.Generic.List[object]]::new() }
    if ($null -eq $PhaseBoundaries) { $PhaseBoundaries = [Collections.Generic.List[object]]::new() }

    $verifiedStageRoot = [IO.Path]::GetFullPath($ExpectedStageRoot)
    $verifiedPackageManifestSha256 = [string]$ExpectedPackageManifestSha256
    $binding = Get-CvrIdlePackageStageBinding -StageRoot $verifiedStageRoot -ExpectedStageRoot $verifiedStageRoot -ExpectedPackageManifestSha256 $verifiedPackageManifestSha256
    try {
        if ($binding.SourceManifestSha256 -ine $verifiedPackageManifestSha256) { throw 'Verified target operator stage binding changed.' }
        $manifestPath = Join-Path $verifiedStageRoot 'source-manifest.json'
        $manifest = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($manifestPath, [Text.UTF8Encoding]::new($false, $true))) -ErrorAction Stop
        foreach ($name in @(
            'windows_core_preimage_paths.ps1',
            'windows_idle_baseline_guard.ps1',
            'windows_legacy_state_transaction.ps1',
            'windows_idle_transaction.ps1',
            'windows_idle_capture_operator.ps1',
            'windows_idle_target_runtime.ps1'
        )) {
            $relative = 'tools/network-lab/' + $name
            if (@($manifest.files | Where-Object { [string]$_.path -ceq $relative }).Count -ne 1) {
                throw 'Verified target operator dependency is absent or duplicated in the source manifest.'
            }
            $path = Join-Path $verifiedStageRoot ('tools\network-lab\' + $name)
            $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
            if ($item.PSIsContainer -or (([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
                throw 'Verified target operator dependency is not a regular stage file.'
            }
            . $path
        }

    $callbackFunctions = @{}
    foreach ($functionInfo in Get-Command -CommandType Function) {
        $callbackFunctions[$functionInfo.Name] = $functionInfo.ScriptBlock
    }
    $runtimeLists = [PSCustomObject]@{
        NativeFailures = $NativeFailures
        NativeIntervals = $NativeIntervals
        PhaseBoundaries = $PhaseBoundaries
    }
    $normalizedExpectedPins = [ordered]@{}
    foreach ($pinName in $ExpectedPins.Keys) { $normalizedExpectedPins[$pinName] = [string]$ExpectedPins[$pinName] }
    $candidateGuiSha = $ExpectedCandidateGuiSha256.ToLowerInvariant()
    $candidateServiceExeSha = $ExpectedCandidateServiceExeSha256.ToLowerInvariant()
    $refreshPins = $normalizedExpectedPins
    $candidateTrafficScript = $CandidateTrafficScript
    $recoveryVerificationScript = $RecoveryVerificationScript
    $requiredCandidateProbes = [string[]]$RequiredCandidateProbes
    $trafficSummary = [PSCustomObject]@{
        value = [PSCustomObject]@{ status='NOT_RUN'; protocols=@(); processIds=@(); candidateCoreSha256=$null; candidateGuiSha256=$null; candidateServiceExeSha256=$null; verifiedAtUtc=$null }
    }
    $progressState = [ordered]@{ ActionStep='not-started'; RestoreStep='not-started' }

    $targetTransactionArguments = @{
        CaptureReceiptPath = $CaptureReceiptPath
        PlanPath = $PlanPath
        PreflightReceiptPath = $PreflightReceiptPath
        ExpectedPlanSha256 = $ExpectedPlanSha256
        ExpectedStageRoot = $verifiedStageRoot
        ExpectedPackageManifestSha256 = $verifiedPackageManifestSha256
        ExpectedTargetIdentity = $ExpectedTargetIdentity
        ExpectedPins = $normalizedExpectedPins
        CallbackFunctions = $callbackFunctions
        ProgressState = $progressState
        RefreshObservationScript = {
            param($capture)
            Get-CvrIdleOperatorFreshObservation -Capture $capture -ExpectedPins $refreshPins
        }.GetNewClosure()
        ActionScript = {
            param($context)
            $progressState.ActionStep = 'action-initialize-runtime'
            $null = Initialize-CvrIdleTargetRuntime -Context $context -ExpectedCandidateGuiSha256 $candidateGuiSha -ExpectedCandidateServiceExeSha256 $candidateServiceExeSha -NativeFailures $runtimeLists.NativeFailures -NativeIntervals $runtimeLists.NativeIntervals -PhaseBoundaries $runtimeLists.PhaseBoundaries
            $progressState.ActionStep = 'action-validate-idle-baseline'
            $capture = $context.Capture
            $installDirectory = [IO.Path]::GetFullPath([string]$capture.installDirectory)
            $candidateCoreSha = [string]$context.ExpectedPins.candidateCore
            if ($capture.coreShouldBeRunning -isnot [bool] -or $capture.coreShouldBeRunning) { throw 'Captured idle intent is not strict false.' }
            $null = Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'before 2.5.10 action'
            if ([string]$capture.corePair.programFiles.sha256 -cne [string]$context.ExpectedPins.programFilesCore -or
                [string]$capture.corePair.service.sha256 -cne [string]$context.ExpectedPins.serviceCore) {
                throw 'Captured 2.5.8 Program Files or service core SHA does not match its independent preimage pin.'
            }
            $progressState.ActionStep = 'action-verify-candidate-core'
            $sourceCore = [string]$capture.pinnedFiles.candidateCore
            if ((Get-CvrFileSha256 -LiteralPath $sourceCore) -cne $candidateCoreSha) {
                throw 'Staged candidate core changed after packaged Capture/Preflight.'
            }
            $progressState.ActionStep = 'action-stop-runtime'
            $null = Stop-CvrRunnerRuntime
            $progressState.ActionStep = 'action-install-2-5-10'
            $install2510 = Invoke-CvrInstaller -Version '2.5.10' -Arguments @('/S','/P','/UPDATE','/NS') -PreserveCorePair
            if ([IO.Path]::GetFullPath($install2510) -ine $installDirectory) { throw 'CVR 2.5.10 update changed the captured install directory.' }
            $progressState.ActionStep = 'action-install-candidate-core'
            $null = Install-CandidateCore -InstallDirectory $install2510 -Phase '2.5.10 update' -HelperVersion '2.5.10' -CorePath $sourceCore -ExpectedSha256 $candidateCoreSha
            $progressState.ActionStep = 'action-overlay-reinstall'
            $null = Invoke-CvrOverlayReinstall -InstallDirectory $install2510
            $progressState.ActionStep = 'action-install-overlay-core'
            $null = Install-CandidateCore -InstallDirectory $install2510 -Phase '2.5.10 overlay' -HelperVersion '2.5.10' -CorePath $sourceCore -ExpectedSha256 $candidateCoreSha

            $progressState.ActionStep = 'action-stop-before-native-exercise'
            $null = Stop-CvrRunnerRuntime

            $progressState.ActionStep = 'action-candidate-traffic'
            $trafficChallenge = [Guid]::NewGuid().ToString('N')
            $trafficRequest = [PSCustomObject]@{
                challenge = $trafficChallenge
                installDirectory = $install2510
                candidateCoreSha256 = $candidateCoreSha
                candidateGuiSha256 = $candidateGuiSha
                candidateServiceExeSha256 = $candidateServiceExeSha
                programFilesCorePath = [IO.Path]::GetFullPath((Join-Path $install2510 'verge-mihomo.exe'))
                serviceCorePath = [IO.Path]::GetFullPath((Join-Path $env:ProgramData 'clash-verge-service\cores\verge-mihomo.exe'))
                requiredProbes = $requiredCandidateProbes
            }
            $callbackRequest = [PSCustomObject]@{
                challenge = [string]$trafficRequest.challenge
                installDirectory = [string]$trafficRequest.installDirectory
                candidateCoreSha256 = [string]$trafficRequest.candidateCoreSha256
                candidateGuiSha256 = [string]$trafficRequest.candidateGuiSha256
                candidateServiceExeSha256 = [string]$trafficRequest.candidateServiceExeSha256
                programFilesCorePath = [string]$trafficRequest.programFilesCorePath
                serviceCorePath = [string]$trafficRequest.serviceCorePath
                requiredProbes = [string[]]@($trafficRequest.requiredProbes)
            }
            $trafficStartedUtc = [DateTime]::UtcNow
            $trafficVerification = $null
            try { $trafficVerification = Invoke-CvrIdleCallback -Callback $candidateTrafficScript -FunctionContext $callbackFunctions -Arguments @($callbackRequest) }
            finally { $trafficCompletedUtc = [DateTime]::UtcNow }
            return [PSCustomObject]@{
                version = '2.5.10'
                sourceManifestSha256 = [string]$context.SourceManifestSha256
                candidateCoreSha256 = $candidateCoreSha
                trafficChallenge = $trafficChallenge
                trafficRequest = $trafficRequest
                trafficVerification = $trafficVerification
                trafficStartedUtc = $trafficStartedUtc
                trafficCompletedUtc = $trafficCompletedUtc
            }
        }.GetNewClosure()
        CandidateCheckScript = {
            param($context,$actionResult)
            $progressState.ActionStep = 'candidate-initialize-runtime'
            $null = Initialize-CvrIdleTargetRuntime -Context $context -ExpectedCandidateGuiSha256 $candidateGuiSha -ExpectedCandidateServiceExeSha256 $candidateServiceExeSha -NativeFailures $runtimeLists.NativeFailures -NativeIntervals $runtimeLists.NativeIntervals -PhaseBoundaries $runtimeLists.PhaseBoundaries
            $progressState.ActionStep = 'candidate-verify-identity'
            $null = Assert-CvrIdlePackagedCandidateIdentity -Context $context -ActionResult $actionResult
            $progressState.ActionStep = 'candidate-verify-traffic'
            $trafficSummary.value = Assert-CvrIdleCandidateTrafficVerification -Verification $actionResult.trafficVerification -Request $actionResult.trafficRequest -StartedUtc $actionResult.trafficStartedUtc -CompletedUtc $actionResult.trafficCompletedUtc
            $capture = $context.Capture
            $installDirectory = [IO.Path]::GetFullPath([string]$capture.installDirectory)
            $candidateCoreSha = [string]$context.ExpectedPins.candidateCore
            $programFilesCore = [IO.Path]::GetFullPath((Join-Path $installDirectory 'verge-mihomo.exe'))
            $serviceCore = [IO.Path]::GetFullPath((Join-Path $env:ProgramData 'clash-verge-service\cores\verge-mihomo.exe'))
            $progressState.ActionStep = 'candidate-stop-runtime'
            $null = Stop-CvrRunnerRuntime
            $programFilesCoreState = 'missing'
            try {
                if (Test-Path -LiteralPath $programFilesCore -PathType Leaf) {
                    $programFilesCoreItem = Get-Item -LiteralPath $programFilesCore -Force -ErrorAction Stop
                    if (([int]$programFilesCoreItem.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) {
                        $programFilesCoreState = 'reparse'
                    } else {
                        $programFilesCoreState = if ((Get-CvrFileSha256 -LiteralPath $programFilesCore) -ceq $candidateCoreSha) { 'match' } else { 'sha-mismatch' }
                    }
                }
            } catch { $programFilesCoreState = 'unreadable' }
            if ($programFilesCoreState -cne 'match') {
                Write-Host ('Candidate Program Files core check failed: programFiles=' + $programFilesCoreState)
                throw 'Candidate 2.5.10 Program Files core differs from its pinned SHA.'
            }
            $progressState.ActionStep = 'candidate-restage-service-core'
            $null = Install-CandidateCore -InstallDirectory $installDirectory -Phase '2.5.10 post-native exercise' -HelperVersion '2.5.10' -CorePath ([string]$capture.pinnedFiles.candidateCore) -ExpectedSha256 $candidateCoreSha
            $progressState.ActionStep = 'candidate-verify-core-pair'
            $candidateCorePairStates = [Collections.Generic.List[string]]::new()
            $candidateCorePairMismatch = $false
            foreach ($entry in @(
                [PSCustomObject]@{ role='programFiles'; path=$programFilesCore; expected=$candidateCoreSha },
                [PSCustomObject]@{ role='service'; path=$serviceCore; expected=$candidateCoreSha }
            )) {
                $state = 'missing'
                try {
                    if (Test-Path -LiteralPath $entry.path -PathType Leaf) {
                        $item = Get-Item -LiteralPath $entry.path -Force -ErrorAction Stop
                        if (([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) {
                            $state = 'reparse'
                        } else {
                            $state = if ((Get-CvrFileSha256 -LiteralPath $entry.path) -ceq $entry.expected) { 'match' } else { 'sha-mismatch' }
                        }
                    }
                } catch { $state = 'unreadable' }
                $candidateCorePairStates.Add("$($entry.role)=$state")
                if ($state -cne 'match') { $candidateCorePairMismatch = $true }
            }
            if ($candidateCorePairMismatch) {
                Write-Host ('Candidate core pair check failed: ' + ($candidateCorePairStates -join ' '))
                throw 'Candidate 2.5.10 Program Files or service core differs from its pinned SHA.'
            }
            if ([IO.Path]::GetFullPath($programFilesCore) -ieq [IO.Path]::GetFullPath($serviceCore)) { throw 'Candidate Program Files and service core paths are not separate.' }
            $progressState.ActionStep = 'candidate-capture-core-preimages'
            $candidateCorePair = Get-CvrCorePairPreimage -InstallDirectory $installDirectory -BackupRoot (Join-Path $context.StageRoot 'local')
            if ($candidateCorePair.programFiles.sha256 -cne $candidateCoreSha -or $candidateCorePair.service.sha256 -cne $candidateCoreSha) {
                throw 'Candidate 2.5.10 core pair did not retain both separately verified candidate SHA values.'
            }
            $progressState.ActionStep = 'candidate-install-idle-service'
            $candidateIdleObservation = Install-CvrIdleService -Version '2.5.10' -InstallDirectory $installDirectory -ProgramFilesEntry $candidateCorePair.programFiles -CoreEntry $candidateCorePair.service -CoreShouldBeRunning $false
            $progressState.ActionStep = 'candidate-verify-idle-service'
            $null = Assert-CvrIdleBaseline @candidateIdleObservation
            $progressState.ActionStep = 'candidate-stop-runtime-final'
            $null = Stop-CvrRunnerRuntime
            return [bool]$true
        }.GetNewClosure()
        RestoreScript = {
            param($context,$actionResult)
            $progressState.RestoreStep = 'restore-initialize-runtime'
            $null = Initialize-CvrIdleTargetRuntime -Context $context -ExpectedCandidateGuiSha256 $candidateGuiSha -ExpectedCandidateServiceExeSha256 $candidateServiceExeSha -NativeFailures $runtimeLists.NativeFailures -NativeIntervals $runtimeLists.NativeIntervals -PhaseBoundaries $runtimeLists.PhaseBoundaries
            $capture = $context.Capture
            $localRoot = Join-Path ([IO.Path]::GetFullPath([string]$context.StageRoot)) 'local'
            $installDirectory = [IO.Path]::GetFullPath([string]$capture.installDirectory)
            $expectedServiceExecutableDirectory = [IO.Path]::GetFullPath((Join-Path $env:ProgramData 'clash-verge-service\bin'))
            $restoreErrors = [Collections.Generic.List[string]]::new()
            $restoreState = [PSCustomObject]@{ recoveryVerificationErrorType=$null }
            $stopScript = { Stop-CvrRunnerRuntime }.GetNewClosure()

            $progressState.RestoreStep = 'restore-stop-before-installer'
            $installRestore = {
                param($restoreProgressState)
                $restoreProgressState.RestoreStep = 'restore-install-2.5.8'
                $installerScript = {
                    $installRecovered = Invoke-CvrInstaller -Version '2.5.8' -Arguments @('/S','/P','/UPDATE','/NS') -PreserveCorePair
                    if ([IO.Path]::GetFullPath($installRecovered) -ine $installDirectory) { throw 'install-directory' }
                    return $installRecovered
                }.GetNewClosure()
                $null = Invoke-CvrIdleRecoveryInstallerAttempt -InstallerScript $installerScript -RestoreErrors $restoreErrors
            }.GetNewClosure()
            $null = Invoke-CvrIdleStoppedMutation -StopScript $stopScript -MutationScript $installRestore -CallbackFunctions $callbackFunctions -MutationArguments @($progressState)

            $progressState.RestoreStep = 'restore-stop-before-preimages'
            $preimageRestore = {
                param(
                    $restoreProgressState,
                    [Parameter(Mandatory = $true)][scriptblock]$recoveryVerificationCallback
                )
                Write-Host 'Idle preimage callback entered.'
                try {
                    Write-Host 'Idle preimage stage=restore-preimage-gui-file'
                $restoreProgressState.RestoreStep = 'restore-preimage-gui-file'
                Write-Host 'Idle preimage marker-set=restore-preimage-gui-file'
                    $null = Restore-CvrIdleFilePreimage -Entry $capture.rollbackState.gui -Role 'gui' -ExpectedPath ([string]$capture.pinnedFiles.gui258) -ExpectedLocalRoot $localRoot -ExpectedDirectory $installDirectory -ExpectedSha256 ([string]$context.ExpectedPins.gui258)
                    Write-Host 'Idle preimage result=restore-preimage-gui-file status=success'
                } catch {
                    $preimageError = $_.Exception.GetBaseException()
                    Write-Host ('Idle preimage result=restore-preimage-gui-file status=failure error_type={0} hresult=0x{1}' -f $preimageError.GetType().Name,([int]$preimageError.HResult).ToString('X8'))
                    $restoreErrors.Add('gui-preimage:' + $preimageError.GetType().Name)
                }
                try {
                    Write-Host 'Idle preimage stage=restore-preimage-service-exe-file'
                $restoreProgressState.RestoreStep = 'restore-preimage-service-exe-file'
                Write-Host 'Idle preimage marker-set=restore-preimage-service-exe-file'
                    $null = Restore-CvrIdleFilePreimage -Entry $capture.rollbackState.serviceExe -Role 'service-exe' -ExpectedPath ([string]$capture.pinnedFiles.serviceExe258) -ExpectedLocalRoot $localRoot -ExpectedDirectory $expectedServiceExecutableDirectory -ExpectedSha256 ([string]$context.ExpectedPins.serviceExe258)
                    Write-Host 'Idle preimage result=restore-preimage-service-exe-file status=success'
                } catch {
                    $preimageError = $_.Exception.GetBaseException()
                    Write-Host ('Idle preimage result=restore-preimage-service-exe-file status=failure error_type={0} hresult=0x{1}' -f $preimageError.GetType().Name,([int]$preimageError.HResult).ToString('X8'))
                    $restoreErrors.Add('service-exe-preimage:' + $preimageError.GetType().Name)
                }
                Write-Host 'Idle preimage stage=restore-preimage-core-pair'
                $restoreProgressState.RestoreStep = 'restore-preimage-core-pair'
                Write-Host 'Idle preimage marker-set=restore-preimage-core-pair'
                try {
                    $null = Restore-CvrCorePairPreimage -Preimage $capture.corePair -HelperVersion '2.5.8'
                    Write-Host 'Idle preimage result=restore-preimage-core-pair status=success'
                } catch {
                    $preimageError = $_.Exception.GetBaseException()
                    Write-Host ('Idle preimage result=restore-preimage-core-pair status=failure error_type={0} hresult=0x{1}' -f $preimageError.GetType().Name,([int]$preimageError.HResult).ToString('X8'))
                    Assert-CvrIdleRecoveryFailurePropagates -Failure $preimageError
                    $restoreErrors.Add('core-pair-preimage:' + $preimageError.GetType().Name)
                }
                Write-Host 'Idle preimage stage=restore-preimage-legacy-state'
                $restoreProgressState.RestoreStep = 'restore-preimage-legacy-state'
                Write-Host 'Idle preimage marker-set=restore-preimage-legacy-state'
                try {
                    $null = Restore-CvrLegacyState -State $capture.legacyState
                    Write-Host 'Idle preimage result=restore-preimage-legacy-state status=success'
                } catch {
                    $preimageError = $_.Exception.GetBaseException()
                    Write-Host ('Idle preimage result=restore-preimage-legacy-state status=failure error_type={0} hresult=0x{1}' -f $preimageError.GetType().Name,([int]$preimageError.HResult).ToString('X8'))
                    $legacyDetails = Get-CvrIdleLegacyRestoreDiagnosticDetails -Message ([string]$preimageError.Message)
                    if ($null -ne $legacyDetails) {
                        Write-Host ('Idle preimage diagnostic stage=restore-preimage-legacy-state details={0}' -f $legacyDetails) -ForegroundColor Red
                    }
                    $restoreErrors.Add('legacy-preimage:' + $preimageError.GetType().Name)
                }

                if ($restoreErrors.Count -eq 0) {
                    try {
                        Write-Host 'Idle preimage stage=restore-preimage-core-pair-verify'
                $restoreProgressState.RestoreStep = 'restore-preimage-core-pair-verify'
                        $null = Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'before native 2.5.8 rollback acceptance'
                        Write-Host 'Idle preimage stage=restore-preimage-legacy-verify'
                $restoreProgressState.RestoreStep = 'restore-preimage-legacy-verify'
                        $null = Assert-CvrLegacyState -Expected $capture.legacyState -Phase 'before native 2.5.8 rollback acceptance'
                        Write-Host 'Idle preimage stage=restore-preimage-file-verify'
                $restoreProgressState.RestoreStep = 'restore-preimage-file-verify'
                        $null = Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $context.ExpectedPins -ExpectedLocalRoot $localRoot
                        Write-Host 'Idle preimage stage=restore-preimage-service-verify'
                $restoreProgressState.RestoreStep = 'restore-preimage-service-verify'
                        $null = Assert-NoService
                        Write-Host 'Idle preimage stage=restore-preimage-process-verify'
                $restoreProgressState.RestoreStep = 'restore-preimage-process-verify'
                        $null = Assert-NoCvrProcesses
                        $restoreProgressState.RestoreStep = 'restore-2-5-8-recovery-acceptance'
                        Write-Host 'Idle preimage stage=restore-preimage-recovery-acceptance'
                $restoreProgressState.RestoreStep = 'restore-preimage-recovery-acceptance'
                        $recoveryRequest = [PSCustomObject]@{
                            installDirectory = [string]$installDirectory
                            expectedProgramFilesCoreSha256 = [string]$capture.corePair.programFiles.sha256
                            expectedServiceCoreSha256 = [string]$capture.corePair.service.sha256
                            recoveryServiceCorePreimagePath = [string]$capture.corePair.service.backup
                        }
                        $recoveryVerified = Invoke-CvrIdleCallback -Callback $recoveryVerificationCallback -FunctionContext $callbackFunctions -Arguments @($recoveryRequest)
                        if ($recoveryVerified -isnot [bool] -or -not $recoveryVerified) { throw 'Recovery acceptance callback did not pass.' }
                    } catch {
                        $recoveryErrorRecord = $_
                        $recoveryException = $recoveryErrorRecord.Exception.GetBaseException()
                        $restoreState.recoveryVerificationErrorType = $recoveryException.GetType().Name
                        $callbackValueType = 'null'
                        if ($null -ne $recoveryVerificationCallback) {
                            $callbackValueType = $recoveryVerificationCallback.GetType().Name
                            if ($callbackValueType -notmatch '^[A-Za-z][A-Za-z0-9_.]{0,63}$') { $callbackValueType = 'unknown' }
                        }
                        $commandName = 'unknown'
                        $commandProperty = $recoveryException.PSObject.Properties['CommandName']
                        if ($commandProperty -and $commandProperty.Value -is [string]) {
                            $candidateCommand = [string]$commandProperty.Value
                            if ($candidateCommand -match '^[A-Za-z][A-Za-z0-9-]{0,63}$') { $commandName = $candidateCommand }
                        }
                        $parameterName = 'unknown'
                        $parameterProperty = $recoveryException.PSObject.Properties['ParameterName']
                        if ($parameterProperty -and $parameterProperty.Value -is [string]) {
                            $candidateParameter = [string]$parameterProperty.Value
                            if ($candidateParameter -match '^[A-Za-z][A-Za-z0-9]{0,63}$') { $parameterName = $candidateParameter }
                        }
                        $callsiteFunction = 'unknown'
                        $callsiteFile = 'unknown'
                        $callsiteLine = '0'
                        $invocationInfo = $recoveryErrorRecord.InvocationInfo
                        if ($invocationInfo) {
                            $invocationCommand = $invocationInfo.MyCommand
                            if ($invocationCommand) {
                                $candidateFunction = [string]$invocationCommand.Name
                                if ($candidateFunction -match '^[A-Za-z][A-Za-z0-9_.-]{0,127}$') { $callsiteFunction = $candidateFunction }
                            }
                            $candidateFile = [IO.Path]::GetFileName([string]$invocationInfo.ScriptName)
                            if ($candidateFile -match '^(?:test_)?windows_[A-Za-z0-9_.-]{1,128}\.ps1$') { $callsiteFile = $candidateFile }
                            $candidateLine = [int]$invocationInfo.ScriptLineNumber
                            if ($candidateLine -gt 0 -and $candidateLine -le 100000) { $callsiteLine = [string]$candidateLine }
                        }
                        Write-Host ('Idle recovery verification diagnostic type={0} command={1} parameter={2} callback={3} callsite={4}@{5}:{6}' -f $restoreState.recoveryVerificationErrorType, $commandName, $parameterName, $callbackValueType, $callsiteFunction, $callsiteFile, $callsiteLine) -ForegroundColor Red
                    }
                } else {
                    $restoreState.recoveryVerificationErrorType = 'PreimageRestoreIncomplete'
                }
            }.GetNewClosure()
            $null = Invoke-CvrIdleStoppedMutation -StopScript $stopScript -MutationScript $preimageRestore -CallbackFunctions $callbackFunctions -MutationArguments @($progressState, $recoveryVerificationScript)

            $progressState.RestoreStep = 'restore-stop-before-final-preimages'
            $finalRestore = {
                param(
                    $restoreProgressState,
                    [Parameter(Mandatory = $true)][scriptblock]$recoveryVerificationCallback
                )
                $restoreProgressState.RestoreStep = 'restore-final-gui-preimage'
                try {
                    $null = Restore-CvrIdleFilePreimage -Entry $capture.rollbackState.gui -Role 'gui' -ExpectedPath ([string]$capture.pinnedFiles.gui258) -ExpectedLocalRoot $localRoot -ExpectedDirectory $installDirectory -ExpectedSha256 ([string]$context.ExpectedPins.gui258)
                } catch { $restoreErrors.Add('gui-final:' + $_.Exception.GetBaseException().GetType().Name) }
                $restoreProgressState.RestoreStep = 'restore-final-service-exe-preimage'
                try {
                    $null = Restore-CvrIdleFilePreimage -Entry $capture.rollbackState.serviceExe -Role 'service-exe' -ExpectedPath ([string]$capture.pinnedFiles.serviceExe258) -ExpectedLocalRoot $localRoot -ExpectedDirectory $expectedServiceExecutableDirectory -ExpectedSha256 ([string]$context.ExpectedPins.serviceExe258)
                } catch { $restoreErrors.Add('service-exe-final:' + $_.Exception.GetBaseException().GetType().Name) }
                $restoreProgressState.RestoreStep = 'restore-final-core-pair-preimage'
                try { $null = Restore-CvrCorePairPreimage -Preimage $capture.corePair -HelperVersion '2.5.8' } catch {
                    $preimageError = $_.Exception.GetBaseException()
                    Assert-CvrIdleRecoveryFailurePropagates -Failure $preimageError
                    $restoreErrors.Add('core-pair-final:' + $preimageError.GetType().Name)
                }
                $restoreProgressState.RestoreStep = 'restore-final-legacy-preimage'
                try { $null = Restore-CvrLegacyState -State $capture.legacyState } catch {
                    $legacyFinalError = $_.Exception.GetBaseException()
                    $restoreErrors.Add('legacy-final:' + $legacyFinalError.GetType().Name)
                    $legacyFinalDetails = Get-CvrIdleLegacyRestoreDiagnosticDetails -Message ([string]$legacyFinalError.Message)
                    if ($null -ne $legacyFinalDetails) {
                        Write-Host ('Idle rollback diagnostic stage=restore-final-legacy-preimage details={0}' -f $legacyFinalDetails) -ForegroundColor Red
                    }
                }
                $restoreProgressState.RestoreStep = 'restore-final-service-precondition'
                $serviceRestoreReady = $true
                try {
                    $verifiedDirectory = Get-InstalledCvrDirectory -ExpectedVersion '2.5.8'
                    if ([IO.Path]::GetFullPath($verifiedDirectory) -ine $installDirectory) { throw 'install-directory' }
                    $null = Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'before restored idle service'
                    $null = Assert-CvrLegacyState -Expected $capture.legacyState -Phase 'before restored idle service'
                    $null = Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $context.ExpectedPins -ExpectedLocalRoot $localRoot
                } catch {
                    $serviceRestoreReady = $false
                    $restoreErrors.Add('idle-service-precondition:' + $_.Exception.GetBaseException().GetType().Name)
                }
                if ($serviceRestoreReady) {
                    try {
                        $restoreProgressState.RestoreStep = 'restore-idle-service'
                        $null = Install-CvrIdleService -Version '2.5.8' -InstallDirectory $installDirectory -ProgramFilesEntry $capture.corePair.programFiles -CoreEntry $capture.corePair.service -CoreShouldBeRunning $false
                    } catch {
                        $idleServiceError = $_.Exception.GetBaseException()
                        Assert-CvrIdleRecoveryFailurePropagates -Failure $idleServiceError
                        $helperExit = [regex]::Match([string]$idleServiceError.Message, '^Pinned CVR 2\.5\.8 idle-service helper exited (-?[0-9]{1,10})\.$')
                        if ($helperExit.Success) {
                            $restoreErrors.Add(('idle-service-final:helper-exit={0}' -f $helperExit.Groups[1].Value))
                        } else {
                            $restoreErrors.Add('idle-service-final:' + $idleServiceError.GetType().Name)
                        }
                    }
                }

                $restoreProgressState.RestoreStep = 'restore-final-core-pair-verify'
                try { $null = Assert-CvrCorePairPreimage -Preimage $capture.corePair -Phase 'final idle rollback' } catch { $restoreErrors.Add('core-pair-verify:' + $_.Exception.GetBaseException().GetType().Name) }
                $restoreProgressState.RestoreStep = 'restore-final-legacy-verify'
                try { $null = Assert-CvrLegacyState -Expected $capture.legacyState -Phase 'final idle rollback' } catch {
                    $legacyVerifyError = $_.Exception.GetBaseException()
                    $restoreErrors.Add('legacy-verify:' + $legacyVerifyError.GetType().Name)
                    $legacyVerifyDetails = Get-CvrIdleLegacyRestoreDiagnosticDetails -Message ([string]$legacyVerifyError.Message)
                    if ($null -ne $legacyVerifyDetails) {
                        Write-Host ('Idle rollback diagnostic stage=restore-final-legacy-verify details={0}' -f $legacyVerifyDetails) -ForegroundColor Red
                    }
                }
                $restoreProgressState.RestoreStep = 'restore-final-file-preimage-verify'
                try { $null = Assert-CvrIdleRollbackState -Capture $capture -ExpectedPins $context.ExpectedPins -ExpectedLocalRoot $localRoot } catch { $restoreErrors.Add('file-preimage-verify:' + $_.Exception.GetBaseException().GetType().Name) }
                $restoreProgressState.RestoreStep = 'restore-final-idle-baseline-verify'
                $restored = $null
                try {
                    $restored = Get-CvrIdleBaselineObservation -Version '2.5.8' -InstallDirectory $installDirectory -CoreShouldBeRunning $false -ExpectedProgramFilesCoreSha256 $capture.corePair.programFiles.sha256 -ExpectedServiceCoreSha256 $capture.corePair.service.sha256
                    $null = Assert-CvrIdleBaseline @restored
                } catch { $restoreErrors.Add('idle-baseline-verify:' + $_.Exception.GetBaseException().GetType().Name) }
                if ($restoreState.recoveryVerificationErrorType) { $restoreErrors.Add('recovery-verification:' + $restoreState.recoveryVerificationErrorType) }
                $restoreProgressState.RestoreStep = 'restore-final-error-summary'
                if ($restoreErrors.Count) {
                    $restoreDiagnostic = Get-CvrIdleRestoreDiagnosticSummary -Errors $restoreErrors.ToArray()
                    Write-Host ("Idle restore diagnostic stage=final-restore errorCount={0} failures={1}" -f $restoreErrors.Count, $restoreDiagnostic) -ForegroundColor Red
                    throw ('RestoreVerificationFailure:' + ($restoreErrors -join ','))
                }
                $restoreProgressState.RestoreStep = 'restore-final-return'
                return $restored
            }.GetNewClosure()
            return Invoke-CvrIdleStoppedMutation -StopScript $stopScript -MutationScript $finalRestore -CallbackFunctions $callbackFunctions -MutationArguments @($progressState, $recoveryVerificationScript)
        }.GetNewClosure()
        VerifyScript = {
            param($context,$restored,$actionResult)
            $progressState.RestoreStep = 'verify-restored-state'
            return Assert-CvrIdlePackagedRestoreState -Context $context -Restored $restored
        }.GetNewClosure()
    }
    $targetTransactionResult = Invoke-CvrIdlePreflightTargetTransaction @targetTransactionArguments
    return [PSCustomObject]@{
        status = [string]$targetTransactionResult.status
        actionErrorType = $targetTransactionResult.actionErrorType
        actionFailurePhase = $targetTransactionResult.actionFailurePhase
        actionFailureStep = $targetTransactionResult.actionFailureStep
        actionFailureLocation = $targetTransactionResult.actionFailureLocation
        actionFailureFrames = $targetTransactionResult.actionFailureFrames
        restoreErrorType = $targetTransactionResult.restoreErrorType
        restoreFailurePhase = $targetTransactionResult.restoreFailurePhase
        restoreFailureStep = $targetTransactionResult.restoreFailureStep
        restoreFailureSummary = $targetTransactionResult.restoreFailureSummary
        restoreFailureLocation = $targetTransactionResult.restoreFailureLocation
        restoreFailureFrames = $targetTransactionResult.restoreFailureFrames
        candidateTrafficVerification = $trafficSummary.value
    }
    } finally {
        foreach ($handle in @($binding.OpenFiles)) { if ($handle) { $handle.Dispose() } }
    }
}
